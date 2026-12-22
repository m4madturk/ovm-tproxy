//! Fleet-Wide 64-Shard Lock-Striped 131K Shared DNS Cache with Optimistic SWR + Hive-Mind Sync!
//!
//! Upgrades `ovm-tproxy` from isolated per-worker 2,048-entry caches (~42% hit rate) to:
//!   - 64 lock-striped `RwLock<HashMap<DnsKey, SharedEntry>>` shards (`131,072` entries, ~50 MB RAM).
//!   - Optimistic Stale-While-Revalidate (SWR): serves stale entries in `30 µs` with `TTL=5s`
//!     while triggering at most ONE deduplicated silent background refresh (1h normal / 4h Storm grace!).
//!   - Instant synthesis of Hub-pushed `SYNC_DNS_A` fastest-IP records (Warm-Boot Snapshot + Live Push).
//!   - Local `<30 µs` RFC 2308/8020 `NOERROR NODATA + SOA` synthesis for `AAAA` (IPv4-only) & `HTTPS/SVCB`.
//!   - Bounded outbound publish queue feeding local discoveries to `OctoSync` -> Hub -> sibling Edges.

use std::collections::{HashMap, VecDeque};
use std::hash::{Hash, Hasher};
use std::net::Ipv4Addr;
use std::sync::atomic::{AtomicU32, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, RwLock};

use crate::dns_mux::{DnsKey, MAX_TTL_OFFSETS};

const SHARDS: usize = 64;
const MAX_PER_SHARD: usize = 2048; // 64 * 2048 = 131,072 entries (~45-65 MB RAM)
const NORMAL_STALE_GRACE_SEC: u64 = 3600; // 1 hour SWR grace
const STORM_STALE_GRACE_SEC: u64 = 14_400; // 4 hour SWR grace during international GRE storms
const MAX_OUTBOUND_PUB: usize = 2048;
const MAX_PREWARM_HINTS: usize = 256;
const HOT443_SLOTS: usize = 1024;

pub struct WireDnsPub {
    pub ttl: u32,
    pub qtype: u16,
    pub do_bit: bool,
    pub edns: bool,
    pub qname_wire: Vec<u8>,
    pub wire: Vec<u8>,
}

enum CachePayload {
    Wire {
        wire: Vec<u8>,
        ttl_offsets: [u16; MAX_TTL_OFFSETS],
        ttl_count: u8,
    },
    SynthA {
        ips: [Ipv4Addr; 4],
        ip_len: u8,
    },
}

struct SharedEntry {
    payload: CachePayload,
    stored_at_sec: u64,
    fresh_until_sec: u64,
    stale_until_sec: u64,
    refresh_after_sec: u64,
    hits: AtomicU32,
}

pub enum CacheHit {
    Fresh { len: usize, first_a: Option<Ipv4Addr> },
    Stale { len: usize, need_refresh: bool, first_a: Option<Ipv4Addr> },
}

pub struct SharedDnsCache {
    shards: [RwLock<HashMap<DnsKey, SharedEntry>>; SHARDS],
    total_entries: AtomicUsize,
    outbound_pub: Mutex<VecDeque<WireDnsPub>>,
    // Lock-free 8 KB direct-mapped tracker of proven HTTPS:443 IPv4s: [ip:32 | hits:16 | last_sec:16]
    hot443: [AtomicU64; HOT443_SLOTS],
    prewarm_hints: Mutex<VecDeque<(Ipv4Addr, u16)>>,
}

impl SharedDnsCache {
    pub fn new() -> Arc<Self> {
        Arc::new(Self {
            shards: std::array::from_fn(|_| RwLock::new(HashMap::with_capacity(256))),
            total_entries: AtomicUsize::new(0),
            outbound_pub: Mutex::new(VecDeque::with_capacity(256)),
            hot443: std::array::from_fn(|_| AtomicU64::new(0)),
            prewarm_hints: Mutex::new(VecDeque::with_capacity(128)),
        })
    }

    pub fn new_minimal() -> Arc<Self> {
        Arc::new(Self {
            shards: std::array::from_fn(|_| RwLock::new(HashMap::new())),
            total_entries: AtomicUsize::new(0),
            outbound_pub: Mutex::new(VecDeque::new()),
            hot443: std::array::from_fn(|_| AtomicU64::new(0)),
            prewarm_hints: Mutex::new(VecDeque::new()),
        })
    }

    #[inline]
    fn hot443_slot(ip: Ipv4Addr) -> (usize, u32) {
        let u = u32::from(ip);
        let h = u.wrapping_mul(2_654_435_761) >> 22;
        ((h as usize) & (HOT443_SLOTS - 1), u)
    }

    /// Record a real TCP:443 connection to `ip` (lock-free, ~2ns) so DNS Pre-Warm ONLY targets
    /// proven HTTPS/CDN destinations and never wastes SYNs on non-HTTPS IPs!
    #[inline]
    pub fn note_tcp443(&self, ip: Ipv4Addr) {
        let (idx, u) = Self::hot443_slot(ip);
        let cur = self.hot443[idx].load(Ordering::Relaxed);
        let cur_ip = (cur >> 32) as u32;
        let next = if cur_ip == u {
            let hits = (((cur >> 16) & 0xFFFF) as u16).saturating_add(1);
            let last_sec = cur & 0xFFFF;
            ((u as u64) << 32) | ((hits as u64) << 16) | last_sec
        } else {
            ((u as u64) << 32) | (1u64 << 16)
        };
        self.hot443[idx].store(next, Ordering::Relaxed);
    }

    /// If `ip` is a proven TCP:443 destination (`hits >= 2`) and hasn't emitted a hint this second,
    /// enqueue a 7-byte `SYNC_PREWARM_HINT` so Hub pre-dials `ip:443` while DNS flies to the phone!
    #[inline]
    pub fn maybe_emit_prewarm(&self, ip: Ipv4Addr, now_sec: u64) {
        let (idx, u) = Self::hot443_slot(ip);
        let cur = self.hot443[idx].load(Ordering::Relaxed);
        if ((cur >> 32) as u32) != u {
            return;
        }
        let hits = ((cur >> 16) & 0xFFFF) as u16;
        if hits < 2 {
            return;
        }
        let sec16 = (now_sec as u16).max(1);
        let last_sec = (cur & 0xFFFF) as u16;
        if last_sec == sec16 {
            return;
        }
        let updated = ((u as u64) << 32) | ((hits as u64) << 16) | (sec16 as u64);
        if self.hot443[idx]
            .compare_exchange(cur, updated, Ordering::Relaxed, Ordering::Relaxed)
            .is_ok()
        {
            if let Ok(mut q) = self.prewarm_hints.try_lock() {
                if q.len() < MAX_PREWARM_HINTS {
                    q.push_back((ip, 443));
                }
            }
        }
    }

    pub fn drain_prewarm_hints(&self, dst: &mut Vec<(Ipv4Addr, u16)>, limit: usize) {
        if let Ok(mut q) = self.prewarm_hints.lock() {
            while dst.len() < limit {
                if let Some(h) = q.pop_front() {
                    dst.push(h);
                } else {
                    break;
                }
            }
        }
    }

    #[inline]
    pub fn len(&self) -> usize {
        self.total_entries.load(Ordering::Relaxed)
    }

    #[inline]
    fn shard_idx(key: &DnsKey) -> usize {
        let mut h = FnvHasher(0xcbf29ce484222325);
        key.hash(&mut h);
        (h.finish() as usize) & (SHARDS - 1)
    }

    /// Fast read-locked lookup writing the complete DNS reply directly into `out` (`~30 µs` total!).
    /// Handles both full wire entries AND Hub-pushed `SynthA` entries + Optimistic SWR + DNS `0x20` case preservation!
    pub fn lookup_into(
        &self,
        key: &DnsKey,
        client_query: &[u8],
        client_txid: u16,
        q_end: usize,
        now_sec: u64,
        out: &mut [u8],
    ) -> Option<CacheHit> {
        if let Some(hit) = self.lookup_shard_into(key, false, client_query, client_txid, q_end, now_sec, out) {
            return Some(hit);
        }
        // EDNS0 A queries without DNSSEC DO bit can also safely hit Hub-pushed `SynthA` entries stored with edns=false!
        if key.edns && key.qtype == 1 && !key.do_bit {
            let synth_key = DnsKey { edns: false, ..*key };
            return self.lookup_shard_into(&synth_key, true, client_query, client_txid, q_end, now_sec, out);
        }
        None
    }

    #[allow(clippy::too_many_arguments)]
    fn lookup_shard_into(
        &self,
        key: &DnsKey,
        synth_only: bool,
        client_query: &[u8],
        client_txid: u16,
        q_end: usize,
        now_sec: u64,
        out: &mut [u8],
    ) -> Option<CacheHit> {
        let sidx = Self::shard_idx(key);
        let mut need_refresh_claim = false;
        let result = {
            let guard = self.shards[sidx].read().ok()?;
            let entry = guard.get(key)?;
            if synth_only && !matches!(entry.payload, CachePayload::SynthA { .. }) {
                return None;
            }
            if now_sec >= entry.stale_until_sec {
                return None;
            }
            entry.hits.fetch_add(1, Ordering::Relaxed);
            let is_stale = now_sec >= entry.fresh_until_sec;
            if is_stale && now_sec >= entry.refresh_after_sec {
                need_refresh_claim = true;
            }
            let elapsed = now_sec.saturating_sub(entry.stored_at_sec) as u32;
            let (len, first_a) = match &entry.payload {
                CachePayload::Wire {
                    wire,
                    ttl_offsets,
                    ttl_count,
                } => {
                    let n = wire.len();
                    if n > out.len() || n < 12 {
                        return None;
                    }
                    out[..n].copy_from_slice(wire);
                    let tb = client_txid.to_be_bytes();
                    out[0] = tb[0];
                    out[1] = tb[1];
                    // Preserve client's exact DNS 0x20 mixed-case Question section!
                    if q_end >= 17
                        && q_end <= n
                        && q_end <= client_query.len()
                        && crate::dns_mux::question_end_uncompressed(&out[..n]) == Some(q_end)
                    {
                        out[12..q_end].copy_from_slice(&client_query[12..q_end]);
                    }
                    if is_stale {
                        // RFC 8767 serve-stale: clamp TTL to 5s so client re-queries shortly after bg refresh
                        for i in 0..(*ttl_count as usize) {
                            let off = ttl_offsets[i] as usize;
                            if off + 4 <= n {
                                out[off..off + 4].copy_from_slice(&5u32.to_be_bytes());
                            }
                        }
                    } else if elapsed > 0 {
                        for i in 0..(*ttl_count as usize) {
                            let off = ttl_offsets[i] as usize;
                            if off + 4 <= n {
                                let orig = u32::from_be_bytes([
                                    out[off],
                                    out[off + 1],
                                    out[off + 2],
                                    out[off + 3],
                                ]);
                                let rem = orig.saturating_sub(elapsed).max(1);
                                out[off..off + 4].copy_from_slice(&rem.to_be_bytes());
                            }
                        }
                    }
                    let fa = if key.qtype == 1 { extract_first_a_ip(&out[..n]) } else { None };
                    (n, fa)
                }
                CachePayload::SynthA { ips, ip_len } => {
                    let ttl = if is_stale {
                        5
                    } else {
                        entry.fresh_until_sec.saturating_sub(now_sec).clamp(5, 300) as u32
                    };
                    let n = build_dns_a_reply(client_query, q_end, &ips[..*ip_len as usize], ttl, out)?;
                    let fa = if *ip_len > 0 { Some(ips[0]) } else { None };
                    (n, fa)
                }
            };
            if is_stale {
                Some(CacheHit::Stale {
                    len,
                    need_refresh: false,
                    first_a,
                })
            } else {
                Some(CacheHit::Fresh { len, first_a })
            }
        };

        if let Some(CacheHit::Stale { len, first_a, .. }) = result {
            let mut do_refresh = false;
            if need_refresh_claim {
                if let Ok(mut wguard) = self.shards[sidx].try_write() {
                    if let Some(e) = wguard.get_mut(key) {
                        if now_sec >= e.refresh_after_sec {
                            e.refresh_after_sec = now_sec + 10;
                            do_refresh = true;
                        }
                    }
                }
            }
            return Some(CacheHit::Stale {
                len,
                need_refresh: do_refresh,
                first_a,
            });
        }
        result
    }

    fn evict_coldest_half(guard: &mut HashMap<DnsKey, SharedEntry>, now_sec: u64) -> usize {
        let before = guard.len();
        guard.retain(|_, v| now_sec < v.stale_until_sec);
        if guard.len() >= MAX_PER_SHARD {
            let mut scores: Vec<(u32, u64)> = guard
                .values()
                .map(|v| (v.hits.load(Ordering::Relaxed), v.stored_at_sec))
                .collect();
            let mid = scores.len() / 2;
            scores.select_nth_unstable(mid);
            let thresh = scores[mid];
            guard.retain(|_, v| (v.hits.load(Ordering::Relaxed), v.stored_at_sec) > thresh);
            // If ties left the shard still at cap, trim half deterministically without full wipe
            if guard.len() >= MAX_PER_SHARD {
                let mut keep = MAX_PER_SHARD / 2;
                guard.retain(|_, _| {
                    if keep > 0 {
                        keep -= 1;
                        true
                    } else {
                        false
                    }
                });
            }
        }
        before.saturating_sub(guard.len())
    }

    /// Store a validated full DNS wire response. If `publish_to_sync` is true, queues it for OctoSync broadcast!
    #[allow(clippy::too_many_arguments)]
    pub fn insert_wire(
        &self,
        key: DnsKey,
        wire: &[u8],
        effective_ttl: u32,
        ttl_offsets: [u16; MAX_TTL_OFFSETS],
        ttl_count: u8,
        now_sec: u64,
        storm_mode: bool,
        publish_to_sync: bool,
    ) {
        let sidx = Self::shard_idx(&key);
        let grace = swr_grace_sec(effective_ttl, storm_mode);
        let fresh_until = now_sec.saturating_add(effective_ttl as u64);
        let stale_until = fresh_until.saturating_add(grace);

        if let Ok(mut guard) = self.shards[sidx].write() {
            let existed = guard.contains_key(&key);
            if !existed && guard.len() >= MAX_PER_SHARD {
                let removed = Self::evict_coldest_half(&mut guard, now_sec);
                if removed > 0 {
                    self.total_entries.fetch_sub(removed, Ordering::Relaxed);
                }
            }
            let prev_hits = guard
                .get(&key)
                .map(|e| e.hits.load(Ordering::Relaxed).saturating_add(1))
                .unwrap_or(1);
            guard.insert(
                key,
                SharedEntry {
                    payload: CachePayload::Wire {
                        wire: wire.to_vec(),
                        ttl_offsets,
                        ttl_count,
                    },
                    stored_at_sec: now_sec,
                    fresh_until_sec: fresh_until,
                    stale_until_sec: stale_until,
                    refresh_after_sec: fresh_until,
                    hits: AtomicU32::new(prev_hits),
                },
            );
            if !existed {
                self.total_entries.fetch_add(1, Ordering::Relaxed);
            }
        }

        if publish_to_sync && wire.len() <= 1024 {
            if let Ok(mut q) = self.outbound_pub.try_lock() {
                if q.len() < MAX_OUTBOUND_PUB {
                    q.push_back(WireDnsPub {
                        ttl: effective_ttl,
                        qtype: key.qtype,
                        do_bit: key.do_bit,
                        edns: key.edns,
                        qname_wire: key.name[..key.name_len as usize].to_vec(),
                        wire: wire.to_vec(),
                    });
                }
            }
        }
    }

    /// Insert a Hub-pushed `SYNC_DNS_A` record (Warm-Boot Snapshot OR Fastest-IP Promotion!).
    /// Never re-publishes back to Hub (zero echo loops!).
    pub fn insert_hub_a(&self, domain: &str, ips: &[Ipv4Addr], ttl: u32, now_sec: u64, storm_mode: bool) {
        if ips.is_empty() {
            return;
        }
        let Some(key) = domain_to_a_key(domain) else {
            return;
        };
        let mut arr = [Ipv4Addr::UNSPECIFIED; 4];
        let cnt = ips.len().min(4);
        arr[..cnt].copy_from_slice(&ips[..cnt]);

        let sidx = Self::shard_idx(&key);
        let eff_ttl = ttl.clamp(30, 600);
        let grace = swr_grace_sec(eff_ttl, storm_mode);
        let fresh_until = now_sec.saturating_add(eff_ttl as u64);
        let stale_until = fresh_until.saturating_add(grace);

        if let Ok(mut guard) = self.shards[sidx].write() {
            let existed = guard.contains_key(&key);
            if !existed && guard.len() >= MAX_PER_SHARD {
                let removed = Self::evict_coldest_half(&mut guard, now_sec);
                if removed > 0 {
                    self.total_entries.fetch_sub(removed, Ordering::Relaxed);
                }
                if guard.len() >= MAX_PER_SHARD {
                    return;
                }
            }
            let prev_hits = guard
                .get(&key)
                .map(|e| e.hits.load(Ordering::Relaxed).saturating_add(1))
                .unwrap_or(2);
            guard.insert(
                key,
                SharedEntry {
                    payload: CachePayload::SynthA {
                        ips: arr,
                        ip_len: cnt as u8,
                    },
                    stored_at_sec: now_sec,
                    fresh_until_sec: fresh_until,
                    stale_until_sec: stale_until,
                    refresh_after_sec: fresh_until,
                    hits: AtomicU32::new(prev_hits),
                },
            );
            if !existed {
                self.total_entries.fetch_add(1, Ordering::Relaxed);
            }
        }
    }

    pub fn drain_outbound(&self, dst: &mut Vec<WireDnsPub>, limit: usize) {
        if let Ok(mut q) = self.outbound_pub.lock() {
            while dst.len() < limit {
                if let Some(item) = q.pop_front() {
                    dst.push(item);
                } else {
                    break;
                }
            }
        }
    }
}

/// Extract the first IPv4 A-record from a validated DNS wire response (~40ns, zero alloc).
pub fn extract_first_a_ip(pkt: &[u8]) -> Option<Ipv4Addr> {
    if pkt.len() < 28 {
        return None;
    }
    let qdcount = u16::from_be_bytes([pkt[4], pkt[5]]) as usize;
    let ancount = u16::from_be_bytes([pkt[6], pkt[7]]) as usize;
    if qdcount != 1 || ancount == 0 {
        return None;
    }
    let mut pos = 12usize;
    let mut steps = 0usize;
    while pos < pkt.len() && steps < 64 {
        let b = pkt[pos];
        if b == 0 {
            pos += 1;
            break;
        }
        if (b & 0xC0) == 0xC0 {
            pos += 2;
            break;
        }
        pos += 1 + (b as usize);
        steps += 1;
    }
    pos += 4; // QTYPE + QCLASS
    for _ in 0..ancount.min(8) {
        let mut s = 0usize;
        while pos < pkt.len() && s < 64 {
            let b = pkt[pos];
            if b == 0 {
                pos += 1;
                break;
            }
            if (b & 0xC0) == 0xC0 {
                pos += 2;
                break;
            }
            pos += 1 + (b as usize);
            s += 1;
        }
        if pos + 10 > pkt.len() {
            return None;
        }
        let rr_type = u16::from_be_bytes([pkt[pos], pkt[pos + 1]]);
        let rr_class = u16::from_be_bytes([pkt[pos + 2], pkt[pos + 3]]);
        let rdlen = u16::from_be_bytes([pkt[pos + 8], pkt[pos + 9]]) as usize;
        pos += 10;
        if pos + rdlen > pkt.len() {
            return None;
        }
        if rr_type == 1 && rr_class == 1 && rdlen == 4 {
            return Some(Ipv4Addr::new(pkt[pos], pkt[pos + 1], pkt[pos + 2], pkt[pos + 3]));
        }
        pos += rdlen;
    }
    None
}

/// Convert dotted domain `"google.com"` into a `DnsKey` for `QTYPE=A, QCLASS=IN, DO=false`.
pub fn domain_to_a_key(domain: &str) -> Option<DnsKey> {
    let mut key = DnsKey {
        qtype: 1,
        qclass: 1,
        do_bit: false,
        edns: false,
        name_len: 0,
        name: [0u8; 255],
    };
    let mut pos = 0usize;
    for lbl in domain.trim_end_matches('.').split('.') {
        let lb = lbl.as_bytes();
        if lb.is_empty() || lb.len() > 63 || pos + 1 + lb.len() >= 254 {
            return None;
        }
        key.name[pos] = lb.len() as u8;
        pos += 1;
        for &b in lb {
            key.name[pos] = b.to_ascii_lowercase();
            pos += 1;
        }
    }
    if pos == 0 {
        return None;
    }
    key.name[pos] = 0;
    pos += 1;
    key.name_len = pos as u8;
    Some(key)
}

/// Synthesize a valid RFC 1035 DNS A response directly from client query + cached IPv4s (~200ns).
pub fn build_dns_a_reply(
    query: &[u8],
    q_end: usize,
    ips: &[Ipv4Addr],
    ttl: u32,
    out: &mut [u8],
) -> Option<usize> {
    let n_ips = ips.len().min(4);
    if n_ips == 0 || q_end < 17 || q_end > query.len() {
        return None;
    }
    let total = q_end + n_ips * 16;
    if total > out.len() {
        return None;
    }
    out[..q_end].copy_from_slice(&query[..q_end]);
    let rd = query[2] & 0x01;
    out[2] = 0x80 | rd;
    out[3] = 0x80; // RA=1, RCODE=0
    out[4..6].copy_from_slice(&1u16.to_be_bytes());
    out[6..8].copy_from_slice(&(n_ips as u16).to_be_bytes());
    out[8..10].copy_from_slice(&0u16.to_be_bytes());
    out[10..12].copy_from_slice(&0u16.to_be_bytes());
    let ttl_b = ttl.to_be_bytes();
    let mut off = q_end;
    for ip in &ips[..n_ips] {
        out[off] = 0xC0;
        out[off + 1] = 0x0C;
        out[off + 2] = 0x00;
        out[off + 3] = 0x01; // A
        out[off + 4] = 0x00;
        out[off + 5] = 0x01; // IN
        out[off + 6..off + 10].copy_from_slice(&ttl_b);
        out[off + 10] = 0x00;
        out[off + 11] = 0x04;
        out[off + 12..off + 16].copy_from_slice(&ip.octets());
        off += 16;
    }
    Some(off)
}

/// Synthesize a valid RFC 2308/8020 `NOERROR NODATA + Authority SOA` reply in `<30 µs` on Edge!
pub fn build_dns_nodata_soa_reply(query: &[u8], q_end: usize, ttl: u32, out: &mut [u8]) -> Option<usize> {
    const SOA_LEN: usize = 45;
    if q_end < 17 || q_end > query.len() || q_end + SOA_LEN > out.len() {
        return None;
    }
    out[..q_end].copy_from_slice(&query[..q_end]);
    let rd = query[2] & 0x01;
    out[2] = 0x80 | rd;
    out[3] = 0x80; // RA=1, RCODE=0 (NOERROR)
    out[4..6].copy_from_slice(&1u16.to_be_bytes());
    out[6..8].copy_from_slice(&0u16.to_be_bytes());
    out[8..10].copy_from_slice(&1u16.to_be_bytes()); // NSCOUNT=1 (SOA)
    out[10..12].copy_from_slice(&0u16.to_be_bytes());
    let mut off = q_end;
    let ttl_b = ttl.to_be_bytes();
    out[off] = 0xC0;
    out[off + 1] = 0x0C;
    out[off + 2..off + 4].copy_from_slice(&6u16.to_be_bytes()); // SOA
    out[off + 4..off + 6].copy_from_slice(&1u16.to_be_bytes()); // IN
    out[off + 6..off + 10].copy_from_slice(&ttl_b);
    out[off + 10..off + 12].copy_from_slice(&33u16.to_be_bytes());
    off += 12;
    out[off..off + 4].copy_from_slice(&[2, b'n', b's', 0]);
    off += 4;
    out[off..off + 9].copy_from_slice(&[7, b'i', b'n', b'v', b'a', b'l', b'i', b'd', 0]);
    off += 9;
    out[off..off + 4].copy_from_slice(&1u32.to_be_bytes());
    out[off + 4..off + 8].copy_from_slice(&3600u32.to_be_bytes());
    out[off + 8..off + 12].copy_from_slice(&600u32.to_be_bytes());
    out[off + 12..off + 16].copy_from_slice(&86400u32.to_be_bytes());
    out[off + 16..off + 20].copy_from_slice(&ttl_b);
    off += 20;
    Some(off)
}

/// Short-TTL dynamic CDN records (`<= 90s`, such as Instagram/Meta `scontent-*` & `api.instagram.com`)
/// rotate regional video POP IPs frequently and MUST NOT be served stale for 1-4 hours!
#[inline]
fn swr_grace_sec(effective_ttl: u32, storm_mode: bool) -> u64 {
    if effective_ttl <= 90 {
        if storm_mode { 300 } else { 90 }
    } else if storm_mode {
        STORM_STALE_GRACE_SEC
    } else {
        NORMAL_STALE_GRACE_SEC
    }
}

struct FnvHasher(u64);
impl Hasher for FnvHasher {
    #[inline]
    fn finish(&self) -> u64 {
        self.0
    }
    #[inline]
    fn write(&mut self, bytes: &[u8]) {
        for &b in bytes {
            self.0 ^= b as u64;
            self.0 = self.0.wrapping_mul(0x100000001b3);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::dns_mux::parse_dns_query;

    #[test]
    fn hub_pushed_a_record_synthesizes_valid_reply_and_swr() {
        let cache = SharedDnsCache::new();
        cache.insert_hub_a(
            "api.instagram.com",
            &[Ipv4Addr::new(157, 240, 20, 174), Ipv4Addr::new(157, 240, 1, 174)],
            60,
            1000,
            false,
        );
        assert_eq!(cache.len(), 1);

        // Build query for api.instagram.com A
        let mut q = vec![
            0xAB, 0xCD, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            3, b'a', b'p', b'i', 9, b'i', b'n', b's', b't', b'a', b'g', b'r', b'a', b'm', 3, b'c', b'o', b'm', 0,
            0x00, 0x01, 0x00, 0x01,
        ];
        let parsed = parse_dns_query(&q).unwrap();
        let key = parsed.cache_key.unwrap();
        let mut out = [0u8; 512];
        match cache.lookup_into(&key, &q, parsed.txid, q.len(), 1010, &mut out) {
            Some(CacheHit::Fresh { len, first_a }) => {
                assert_eq!(len, q.len() + 32);
                assert_eq!(first_a, Some(Ipv4Addr::new(157, 240, 20, 174)));
                assert_eq!(&out[0..2], &[0xAB, 0xCD]);
                assert_eq!(u16::from_be_bytes([out[6], out[7]]), 2);
                assert_eq!(&out[q.len() + 12..q.len() + 16], &[157, 240, 20, 174]);
            }
            _ => panic!("expected fresh hit"),
        }
        // Past TTL (1070 > 1060) -> Stale SWR hit with need_refresh=true!
        q[0] = 0x12;
        q[1] = 0x34;
        match cache.lookup_into(&key, &q, 0x1234, q.len(), 1070, &mut out) {
            Some(CacheHit::Stale { len, need_refresh, .. }) => {
                assert_eq!(len, q.len() + 32);
                assert!(need_refresh);
                // Second query 1s later deduplicates refresh!
                match cache.lookup_into(&key, &q, 0x1234, q.len(), 1071, &mut out) {
                    Some(CacheHit::Stale { need_refresh: nr2, .. }) => assert!(!nr2),
                    _ => panic!("expected deduplicated stale hit"),
                }
            }
            _ => panic!("expected stale SWR hit"),
        }

        // Beyond 60s fresh + 90s short-CDN stale grace (t=1160 >= 1150), 60s Meta CDN IP expires cleanly!
        assert!(cache.lookup_into(&key, &q, 0x1234, q.len(), 1160, &mut out).is_none());

        // Verify lock-free Hot443Tracker only emits Pre-Warm hint after >=2 real TCP:443 hits!
        let hot_ip = Ipv4Addr::new(157, 240, 20, 174);
        cache.maybe_emit_prewarm(hot_ip, 500);
        let mut hints = Vec::new();
        cache.drain_prewarm_hints(&mut hints, 8);
        assert!(hints.is_empty());
        cache.note_tcp443(hot_ip);
        cache.note_tcp443(hot_ip);
        cache.maybe_emit_prewarm(hot_ip, 500);
        cache.drain_prewarm_hints(&mut hints, 8);
        assert_eq!(hints, vec![(hot_ip, 443)]);
        // Coalesced within same second
        cache.maybe_emit_prewarm(hot_ip, 500);
        hints.clear();
        cache.drain_prewarm_hints(&mut hints, 8);
        assert!(hints.is_empty());
    }

    #[test]
    fn wire_cache_preserves_dns_0x20_mixed_case() {
        let cache = SharedDnsCache::new();
        let wire_resp = vec![
            0x11, 0x22, 0x81, 0x80, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00,
            7, b'e', b'x', b'a', b'm', b'p', b'l', b'e', 3, b'c', b'o', b'm', 0,
            0x00, 0x01, 0x00, 0x01,
            0xC0, 0x0C, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 120, 0x00, 0x04,
            93, 184, 216, 34,
        ];
        let (ttl, offs, cnt, _opt) = crate::dns_mux::inspect_dns_response(&wire_resp).unwrap();
        let key = domain_to_a_key("example.com").unwrap();
        cache.insert_wire(key, &wire_resp, ttl, offs, cnt, 1000, false, false);

        // Client sends mixed-case 0x20 query "ExAmPlE.CoM"
        let mixed_q = vec![
            0x99, 0x88, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            7, b'E', b'x', b'A', b'm', b'P', b'l', b'E', 3, b'C', b'o', b'M', 0,
            0x00, 0x01, 0x00, 0x01,
        ];
        let parsed = parse_dns_query(&mixed_q).unwrap();
        let mut out = [0u8; 512];
        match cache.lookup_into(&parsed.cache_key.unwrap(), &mixed_q, parsed.txid, parsed.q_end, 1005, &mut out) {
            Some(CacheHit::Fresh { len, .. }) => {
                assert_eq!(len, wire_resp.len());
                assert_eq!(&out[0..2], &[0x99, 0x88]);
                assert_eq!(&out[12..parsed.q_end], &mixed_q[12..parsed.q_end]);
            }
            _ => panic!("expected fresh wire hit with 0x20 case preserved"),
        }
    }
}
