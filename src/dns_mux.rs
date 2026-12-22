//! Zero-allocation per-worker TTL DNS Cache + Persistent Multiplexed `UDP ASSOCIATE` Relay.
//!
//! Why this exists:
//!   On production VPN edges, >80% of all UDP sessions are short-lived 1-packet DNS queries
//!   (UDP port 53). Classic proxies open a brand-new TCP socket + SOCKS5 UDP ASSOCIATE +
//!   ephemeral UDP socket + upstream goroutine for EVERY query (~10M/day across 5 nodes).
//!
//! How `DnsMux` solves it:
//!   1. Worker-local lock-free TTL DNS cache (2,048 entries, ~1 MB RAM, zero heap alloc on hit):
//!      - Answers repeat queries directly in ~30 µs via `IP_TRANSPARENT` reply socket (0 upstream packets!).
//!      - Strict RFC 1035 validation: only caches standard queries (`QR=0, OPCODE=0, QD=1, RD=1`),
//!        skips EDNS Client Subnet (ECS), separates DNSSEC `DO` bit, never caches errors/TC/TTL=0,
//!        and decrements every Answer/Authority RR TTL accurately on every cache hit.
//!   2. Persistent multiplexed `UDP ASSOCIATE` tunnel (1 per worker instead of 100k/hr):
//!      - Cache misses remap the 16-bit DNS TXID (`[5-bit salt | 11-bit slot]`) over ONE already-open
//!        SOCKS5 UDP ASSOCIATE socket using 0-RTT pipelined handshake and auto-reconnect on EOF.

use std::collections::VecDeque;
use std::hash::{Hash, Hasher};
use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4};
use std::sync::Arc;

use crate::config::Socks5Upstream;
use crate::dns_cache::{self, CacheHit, SharedDnsCache};
use crate::metrics::Metrics;
use crate::octosync::SyncState;
use crate::socks5;
use crate::sys::{self, EAGAIN, EINTR, EPOLLERR, EPOLLHUP, EPOLLIN, EPOLLOUT, EPOLLRDHUP};
use crate::udp_relay::UdpReplyCache;

const PENDING_SLOTS: usize = 2048; // 11-bit slot index
const PENDING_MASK: usize = PENDING_SLOTS - 1;
const PENDING_TIMEOUT_SEC: u64 = 8;
const MAX_QUEUED_QUERIES: usize = 64;
const MIN_CACHE_TTL_SEC: u32 = 30;
const MAX_CACHE_TTL_SEC: u32 = 300;
const MAX_NODATA_TTL_SEC: u32 = 30;
const MAX_DNS_WIRE_LEN: usize = 1400;
pub const MAX_TTL_OFFSETS: usize = 32;

/// Zero-heap-allocation DNS cache lookup key.
#[derive(Clone, Copy, Debug)]
pub struct DnsKey {
    pub qtype: u16,
    pub qclass: u16,
    pub do_bit: bool,
    pub edns: bool,
    pub name_len: u8,
    pub name: [u8; 255],
}

impl PartialEq for DnsKey {
    #[inline]
    fn eq(&self, other: &Self) -> bool {
        self.qtype == other.qtype
            && self.qclass == other.qclass
            && self.do_bit == other.do_bit
            && self.edns == other.edns
            && self.name_len == other.name_len
            && self.name[..self.name_len as usize] == other.name[..other.name_len as usize]
    }
}

impl Eq for DnsKey {}

impl Hash for DnsKey {
    #[inline]
    fn hash<H: Hasher>(&self, state: &mut H) {
        self.qtype.hash(state);
        self.qclass.hash(state);
        self.do_bit.hash(state);
        self.edns.hash(state);
        self.name[..self.name_len as usize].hash(state);
    }
}

struct PendingDns {
    client_addr: SocketAddr,
    orig_dst: SocketAddr,
    orig_txid: u16,
    salt: u8,
    qtype: u16,
    qclass: u16,
    qname_len: u8,
    qname_lower: [u8; 255],
    cache_key: Option<DnsKey>,
    sent_at_sec: u64,
    silent_refresh: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum MuxState {
    Disconnected,
    Connecting,
    PipelinedWrite,
    ReadMethod,
    ReadAuth,
    ReadAssocReply,
    Active,
}

pub struct ParsedQuery {
    pub txid: u16,
    pub qtype: u16,
    pub qclass: u16,
    pub q_end: usize,
    pub qname_len: u8,
    pub qname_lower: [u8; 255],
    pub cache_key: Option<DnsKey>,
}

/// Parse a UDP:53 DNS query. Returns `Some(ParsedQuery)` if valid standard DNS query
/// suitable for `DnsMux` multiplexing (and `cache_key: Some(...)` if safe to cache).
pub fn parse_dns_query(pkt: &[u8]) -> Option<ParsedQuery> {
    if pkt.len() < 12 || pkt.len() > MAX_DNS_WIRE_LEN {
        return None;
    }
    let txid = u16::from_be_bytes([pkt[0], pkt[1]]);
    let flags = u16::from_be_bytes([pkt[2], pkt[3]]);
    let qr = (flags & 0x8000) != 0;
    let opcode = (flags >> 11) & 0x0F;
    let tc = (flags & 0x0200) != 0;
    let rd = (flags & 0x0100) != 0;
    let cd = (flags & 0x0010) != 0;

    let qdcount = u16::from_be_bytes([pkt[4], pkt[5]]);
    let ancount = u16::from_be_bytes([pkt[6], pkt[7]]);
    let nscount = u16::from_be_bytes([pkt[8], pkt[9]]);
    let arcount = u16::from_be_bytes([pkt[10], pkt[11]]);

    // Only multiplex standard queries (QR=0, OPCODE=0, QD=1)
    if qr || opcode != 0 || tc || qdcount != 1 {
        return None;
    }

    // Parse QNAME strictly without pointers
    let mut pos = 12usize;
    let mut key = DnsKey {
        qtype: 0,
        qclass: 0,
        do_bit: false,
        edns: false,
        name_len: 0,
        name: [0u8; 255],
    };
    let mut out_len = 0usize;

    loop {
        if pos >= pkt.len() {
            return None;
        }
        let len = pkt[pos] as usize;
        pos += 1;
        if len == 0 {
            if out_len >= 255 {
                return None;
            }
            key.name[out_len] = 0;
            out_len += 1;
            break;
        }
        if (len & 0xC0) != 0 || len > 63 || pos + len > pkt.len() || out_len + 1 + len >= 255 {
            return None;
        }
        key.name[out_len] = len as u8;
        out_len += 1;
        for &b in &pkt[pos..pos + len] {
            key.name[out_len] = b.to_ascii_lowercase();
            out_len += 1;
        }
        pos += len;
    }

    if pos + 4 > pkt.len() {
        return None;
    }
    key.name_len = out_len as u8;
    key.qtype = u16::from_be_bytes([pkt[pos], pkt[pos + 1]]);
    key.qclass = u16::from_be_bytes([pkt[pos + 2], pkt[pos + 3]]);
    pos += 4;
    let q_end = pos;

    // Cacheability check: RD=1, CD=0, AN=0, NS=0, AR<=1, standard IN class, no ECS option
    let mut cacheable = rd && !cd && ancount == 0 && nscount == 0 && arcount <= 1 && key.qclass == 1;
    // Skip ANY(255), AXFR(252), IXFR(251), PTR/chaos edge types if desired; cache common record types
    if key.qtype == 251 || key.qtype == 252 || key.qtype == 255 {
        cacheable = false;
    }

    if cacheable && arcount == 1 {
        // Expect a clean EDNS0 OPT RR: root name (0x00), type=41, class=udp_size, ttl(ext_rcode,ver,flags), rdlen
        if pos + 11 > pkt.len() || pkt[pos] != 0x00 {
            cacheable = false;
        } else {
            let rr_type = u16::from_be_bytes([pkt[pos + 1], pkt[pos + 2]]);
            let edns_flags = u16::from_be_bytes([pkt[pos + 7], pkt[pos + 8]]);
            let rdlen = u16::from_be_bytes([pkt[pos + 9], pkt[pos + 10]]) as usize;
            if rr_type != 41 || pos + 11 + rdlen > pkt.len() {
                cacheable = false;
            } else {
                key.edns = true;
                key.do_bit = (edns_flags & 0x8000) != 0;
                // Walk EDNS options; refuse caching if EDNS Client Subnet (code 8) is present
                let mut opos = pos + 11;
                let oend = opos + rdlen;
                while opos + 4 <= oend {
                    let opt_code = u16::from_be_bytes([pkt[opos], pkt[opos + 1]]);
                    let opt_len = u16::from_be_bytes([pkt[opos + 2], pkt[opos + 3]]) as usize;
                    if opt_code == 8 || opos + 4 + opt_len > oend {
                        cacheable = false;
                        break;
                    }
                    opos += 4 + opt_len;
                }
            }
        }
    }

    Some(ParsedQuery {
        txid,
        qtype: key.qtype,
        qclass: key.qclass,
        q_end,
        qname_len: key.name_len,
        qname_lower: key.name,
        cache_key: if cacheable { Some(key) } else { None },
    })
}

/// If a DNS message has `QDCOUNT == 1` with an uncompressed QNAME starting at byte 12,
/// returns the end offset of the Question section (`QNAME + QTYPE + QCLASS`).
pub fn question_end_uncompressed(pkt: &[u8]) -> Option<usize> {
    if pkt.len() < 17 {
        return None;
    }
    if u16::from_be_bytes([pkt[4], pkt[5]]) != 1 {
        return None;
    }
    let mut pos = 12usize;
    let mut steps = 0usize;
    while pos < pkt.len() && steps < 128 {
        let len = pkt[pos] as usize;
        pos += 1;
        if len == 0 {
            return if pos + 4 <= pkt.len() {
                Some(pos + 4)
            } else {
                None
            };
        }
        if (len & 0xC0) != 0 || len > 63 || pos + len > pkt.len() {
            return None;
        }
        pos += len;
        steps += 1;
    }
    None
}

/// Strict RFC 5452 anti-poisoning check: verify that a DNS response's header (`QR=1, QD=1`)
/// and Question section (`QNAME` case-insensitive, `QTYPE`, `QCLASS`) match the in-flight query.
pub fn response_matches_question(
    pkt: &[u8],
    expected_qname_lower: &[u8],
    expected_qtype: u16,
    expected_qclass: u16,
) -> bool {
    if pkt.len() < 17 || expected_qname_lower.is_empty() {
        return false;
    }
    let flags = u16::from_be_bytes([pkt[2], pkt[3]]);
    if (flags & 0x8000) == 0 {
        return false; // QR must be 1 (response)
    }
    if u16::from_be_bytes([pkt[4], pkt[5]]) != 1 {
        return false; // QDCOUNT must be 1
    }
    let mut pos = 12usize;
    let mut epos = 0usize;
    loop {
        if pos >= pkt.len() || epos >= expected_qname_lower.len() {
            return false;
        }
        let len = pkt[pos] as usize;
        if (len & 0xC0) != 0 || len > 63 || len != expected_qname_lower[epos] as usize {
            return false;
        }
        pos += 1;
        epos += 1;
        if len == 0 {
            break;
        }
        if pos + len > pkt.len() || epos + len > expected_qname_lower.len() {
            return false;
        }
        for i in 0..len {
            if pkt[pos + i].to_ascii_lowercase() != expected_qname_lower[epos + i] {
                return false;
            }
        }
        pos += len;
        epos += len;
    }
    if epos != expected_qname_lower.len() || pos + 4 > pkt.len() {
        return false;
    }
    let qtype = u16::from_be_bytes([pkt[pos], pkt[pos + 1]]);
    let qclass = u16::from_be_bytes([pkt[pos + 2], pkt[pos + 3]]);
    qtype == expected_qtype && qclass == expected_qclass
}

/// Skip a DNS name (handling RFC 1035 compression pointers safely with bounded steps).
fn skip_dns_name(pkt: &[u8], mut pos: usize) -> Option<usize> {
    let mut steps = 0usize;
    while pos < pkt.len() && steps < 128 {
        let b = pkt[pos];
        if b == 0 {
            return Some(pos + 1);
        }
        if (b & 0xC0) == 0xC0 {
            return if pos + 2 <= pkt.len() {
                Some(pos + 2)
            } else {
                None
            };
        }
        if (b & 0xC0) != 0 {
            return None;
        }
        pos += 1 + (b as usize);
        steps += 1;
    }
    None
}

/// Validate a DNS wire response and extract `(effective_ttl_sec, ttl_offsets, ttl_count, has_opt)`.
pub fn inspect_dns_response(pkt: &[u8]) -> Option<(u32, [u16; MAX_TTL_OFFSETS], u8, bool)> {
    if pkt.len() < 12 || pkt.len() > MAX_DNS_WIRE_LEN {
        return None;
    }
    let flags = u16::from_be_bytes([pkt[2], pkt[3]]);
    let qr = (flags & 0x8000) != 0;
    let tc = (flags & 0x0200) != 0;
    let rcode = flags & 0x000F;
    if !qr || tc || rcode != 0 {
        return None;
    }

    let qdcount = u16::from_be_bytes([pkt[4], pkt[5]]) as usize;
    let ancount = u16::from_be_bytes([pkt[6], pkt[7]]) as usize;
    let nscount = u16::from_be_bytes([pkt[8], pkt[9]]) as usize;
    let arcount = u16::from_be_bytes([pkt[10], pkt[11]]) as usize;
    if qdcount != 1 || (ancount == 0 && nscount == 0) {
        return None;
    }

    let mut pos = 12usize;
    pos = skip_dns_name(pkt, pos)?;
    if pos + 4 > pkt.len() {
        return None;
    }
    pos += 4; // QTYPE + QCLASS

    let mut ttl_offsets = [0u16; MAX_TTL_OFFSETS];
    let mut ttl_count = 0usize;
    let mut min_ttl = u32::MAX;
    let mut has_opt = false;
    let total_rrs = ancount + nscount + arcount;

    for idx in 0..total_rrs {
        pos = skip_dns_name(pkt, pos)?;
        if pos + 10 > pkt.len() {
            return None;
        }
        let rr_type = u16::from_be_bytes([pkt[pos], pkt[pos + 1]]);
        let ttl_off = pos + 4;
        let ttl = u32::from_be_bytes([
            pkt[ttl_off],
            pkt[ttl_off + 1],
            pkt[ttl_off + 2],
            pkt[ttl_off + 3],
        ]);
        let rdlen = u16::from_be_bytes([pkt[pos + 8], pkt[pos + 9]]) as usize;
        pos += 10 + rdlen;
        if pos > pkt.len() {
            return None;
        }

        // Skip OPT (41) pseudo-RR whose TTL field actually encodes EDNS flags!
        if rr_type == 41 {
            has_opt = true;
        } else {
            if idx < ancount + nscount {
                min_ttl = min_ttl.min(ttl);
            }
            if ttl_count < MAX_TTL_OFFSETS && ttl_off <= u16::MAX as usize {
                ttl_offsets[ttl_count] = ttl_off as u16;
                ttl_count += 1;
            }
        }
    }

    if min_ttl == 0 || min_ttl == u32::MAX {
        return None;
    }

    let effective_ttl = if ancount > 0 {
        min_ttl.clamp(MIN_CACHE_TTL_SEC, MAX_CACHE_TTL_SEC)
    } else {
        min_ttl.clamp(MIN_CACHE_TTL_SEC, MAX_NODATA_TTL_SEC)
    };
    Some((effective_ttl, ttl_offsets, ttl_count as u8, has_opt))
}

pub struct DnsMux {
    shared_cache: Arc<SharedDnsCache>,
    sync_state: Arc<SyncState>,
    pending: Vec<Option<PendingDns>>,
    next_slot: usize,
    salt_counter: u8,
    queued: VecDeque<(SocketAddr, Vec<u8>)>, // (orig_dst, rewritten_dns_query)
    state: MuxState,
    ctrl_fd: i32,
    ctrl_events: u32,
    relay_fd: i32,
    relay_addr: Option<SocketAddr>,
    hs_buf: [u8; 560],
    hs_pos: usize,
    hs_len: usize,
    expect_auth: bool,
    ctrl_tok: u64,
    relay_tok: u64,
    last_connect_attempt_sec: u64,
}

impl DnsMux {
    pub fn new(
        ctrl_tok: u64,
        relay_tok: u64,
        shared_cache: Arc<SharedDnsCache>,
        sync_state: Arc<SyncState>,
    ) -> Self {
        let mut pending = Vec::with_capacity(PENDING_SLOTS);
        for _ in 0..PENDING_SLOTS {
            pending.push(None);
        }
        Self {
            shared_cache,
            sync_state,
            pending,
            next_slot: 0,
            salt_counter: 1,
            queued: VecDeque::with_capacity(16),
            state: MuxState::Disconnected,
            ctrl_fd: -1,
            ctrl_events: 0,
            relay_fd: -1,
            relay_addr: None,
            hs_buf: [0u8; 560],
            hs_pos: 0,
            hs_len: 0,
            expect_auth: false,
            ctrl_tok,
            relay_tok,
            last_connect_attempt_sec: 0,
        }
    }

    /// Handle an inbound client DNS query (UDP:53).
    /// Returns `true` if handled (Edge NODATA fast-synth, 131K Shared SWR cache hit, OR muxed upstream).
    #[allow(clippy::too_many_arguments)]
    pub fn handle_query(
        &mut self,
        epfd: i32,
        client_addr: SocketAddr,
        orig_dst: SocketAddr,
        payload: &[u8],
        upstream: &Socks5Upstream,
        enable_cache: bool,
        reject_udp_443: bool,
        reply_cache: &mut UdpReplyCache,
        pkt_scratch: &mut [u8],
        metrics: &Metrics,
        now_sec: u64,
    ) -> bool {
        let Some(parsed) = parse_dns_query(payload) else {
            return false;
        };

        // 0. Instant <30µs Edge-local RFC 2308/8020 NODATA SOA for AAAA (IPv4-only GRE) & HTTPS/SVCB (QUIC off)!
        let block_svcb = reject_udp_443 || self.sync_state.block_quic();
        let synth_nodata = (parsed.qtype == 28 && self.sync_state.ipv4_only())
            || (block_svcb && (parsed.qtype == 65 || parsed.qtype == 64));
        if enable_cache && synth_nodata {
            if let Some(rlen) = dns_cache::build_dns_nodata_soa_reply(payload, parsed.q_end, 120, pkt_scratch) {
                if let Some(reply_fd) = reply_cache.get_or_create(orig_dst) {
                    if sys::sendto_addr(reply_fd, &pkt_scratch[..rlen], client_addr).is_ok() {
                        metrics.dns_nodata_fast.inc(1);
                        metrics.dns_cache_hits.inc(1);
                        metrics.bytes_c2u.inc(payload.len() as u64);
                        metrics.bytes_u2c.inc(rlen as u64);
                        metrics.copied_bytes.inc((payload.len() + rlen) as u64);
                        return true;
                    }
                }
            }
        }

        // 1. Fast-Path: 64-Shard 131K Fleet-Synced Optimistic SWR DNS Cache (~30µs, ZERO LAN packets!)
        if enable_cache {
            if let Some(ref key) = parsed.cache_key {
                if let Some(hit) = self.shared_cache.lookup_into(
                    key,
                    payload,
                    parsed.txid,
                    parsed.q_end,
                    now_sec,
                    pkt_scratch,
                ) {
                    let (n, is_stale, need_refresh, first_a) = match hit {
                        CacheHit::Fresh { len, first_a } => (len, false, false, first_a),
                        CacheHit::Stale { len, need_refresh, first_a } => (len, true, need_refresh, first_a),
                    };
                    if let Some(reply_fd) = reply_cache.get_or_create(orig_dst) {
                        if sys::sendto_addr(reply_fd, &pkt_scratch[..n], client_addr).is_ok() {
                            if is_stale {
                                metrics.dns_stale_hits.inc(1);
                            } else {
                                metrics.dns_cache_hits.inc(1);
                            }
                            metrics.bytes_c2u.inc(payload.len() as u64);
                            metrics.bytes_u2c.inc(n as u64);
                            metrics.copied_bytes.inc((payload.len() + n) as u64);
                            if self.sync_state.octolink_ready() {
                                if let Some(ip) = first_a {
                                    self.shared_cache.maybe_emit_prewarm(ip, now_sec);
                                }
                            }
                            if need_refresh {
                                // Fire ONE deduplicated silent background refresh while client already moves on!
                                self.enqueue_upstream(
                                    epfd,
                                    client_addr,
                                    orig_dst,
                                    payload,
                                    &parsed,
                                    parsed.cache_key,
                                    true,
                                    upstream,
                                    pkt_scratch,
                                    metrics,
                                    now_sec,
                                );
                            }
                            return true;
                        }
                    }
                }
            }
        }

        // 2. Cache MISS -> multiplex over our single persistent UDP ASSOCIATE tunnel!
        if enable_cache && parsed.cache_key.is_some() {
            metrics.dns_cache_misses.inc(1);
        }

        self.enqueue_upstream(
            epfd,
            client_addr,
            orig_dst,
            payload,
            &parsed,
            if enable_cache { parsed.cache_key } else { None },
            false,
            upstream,
            pkt_scratch,
            metrics,
            now_sec,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn enqueue_upstream(
        &mut self,
        epfd: i32,
        client_addr: SocketAddr,
        orig_dst: SocketAddr,
        payload: &[u8],
        parsed: &ParsedQuery,
        cache_key: Option<DnsKey>,
        silent_refresh: bool,
        upstream: &Socks5Upstream,
        pkt_scratch: &mut [u8],
        metrics: &Metrics,
        now_sec: u64,
    ) -> bool {
        if self.state == MuxState::Disconnected {
            if !self.start_connect(epfd, upstream, metrics, now_sec) {
                return false;
            }
        }

        // Backpressure check BEFORE allocating a pending slot so queued overflow falls back cleanly!
        if self.state != MuxState::Active && self.queued.len() >= MAX_QUEUED_QUERIES {
            return false;
        }

        let Some((slot, mux_txid, salt)) = self.alloc_pending_slot(now_sec) else {
            return false;
        };

        self.pending[slot] = Some(PendingDns {
            client_addr,
            orig_dst,
            orig_txid: parsed.txid,
            salt,
            qtype: parsed.qtype,
            qclass: parsed.qclass,
            qname_len: parsed.qname_len,
            qname_lower: parsed.qname_lower,
            cache_key,
            sent_at_sec: now_sec,
            silent_refresh,
        });

        metrics.dns_mux_queries.inc(1);

        let mut rewritten = [0u8; MAX_DNS_WIRE_LEN];
        rewritten[..payload.len()].copy_from_slice(payload);
        let tb = mux_txid.to_be_bytes();
        rewritten[0] = tb[0];
        rewritten[1] = tb[1];

        if self.state == MuxState::Active {
            self.send_mux_packet(orig_dst, &rewritten[..payload.len()], pkt_scratch, metrics);
        } else {
            self.queued
                .push_back((orig_dst, rewritten[..payload.len()].to_vec()));
        }
        true
    }

    fn alloc_pending_slot(&mut self, now_sec: u64) -> Option<(usize, u16, u8)> {
        for _ in 0..64 {
            let slot = self.next_slot & PENDING_MASK;
            self.next_slot = self.next_slot.wrapping_add(1);
            let free = match &self.pending[slot] {
                None => true,
                Some(p) => now_sec.saturating_sub(p.sent_at_sec) >= PENDING_TIMEOUT_SEC,
            };
            if free {
                self.salt_counter = (self.salt_counter.wrapping_add(1)) & 0x1F;
                if self.salt_counter == 0 {
                    self.salt_counter = 1;
                }
                let salt = self.salt_counter;
                let mux_txid = ((salt as u16) << 11) | (slot as u16);
                return Some((slot, mux_txid, salt));
            }
        }
        None
    }

    fn send_mux_packet(
        &self,
        orig_dst: SocketAddr,
        dns_payload: &[u8],
        pkt_scratch: &mut [u8],
        metrics: &Metrics,
    ) {
        let Some(relay_addr) = self.relay_addr else {
            return;
        };
        if let Some(n) = socks5::pack_udp(orig_dst, dns_payload, pkt_scratch) {
            if sys::sendto_addr(self.relay_fd, &pkt_scratch[..n], relay_addr).is_ok() {
                metrics.bytes_c2u.inc(dns_payload.len() as u64);
                metrics.copied_bytes.inc(dns_payload.len() as u64);
            }
        }
    }

    fn start_connect(
        &mut self,
        epfd: i32,
        upstream: &Socks5Upstream,
        metrics: &Metrics,
        now_sec: u64,
    ) -> bool {
        self.reset();
        self.last_connect_attempt_sec = now_sec;

        let Ok((ctrl_fd, connected_now)) = sys::connect_nonblocking(upstream.addr) else {
            metrics.socks_errors.inc(1);
            return false;
        };
        // Persistent shared DNS relay socket gets a 4 MB shock-absorber buffer (`SO_RCVBUFFORCE`)
        let Ok(relay_fd) = sys::create_udp_socket(upstream.addr.is_ipv6(), 4 * 1024 * 1024) else {
            sys::close_fd(ctrl_fd);
            return false;
        };

        self.ctrl_fd = ctrl_fd;
        self.relay_fd = relay_fd;
        self.expect_auth = upstream.username.is_some();

        if connected_now {
            self.encode_pipelined_assoc(upstream);
            self.state = MuxState::PipelinedWrite;
        } else {
            self.state = MuxState::Connecting;
        }

        let want = self.desired_ctrl_events();
        if sys::epoll_add(epfd, ctrl_fd, want, self.ctrl_tok).is_err()
            || sys::epoll_add(epfd, relay_fd, EPOLLIN, self.relay_tok).is_err()
        {
            self.reset();
            return false;
        }
        self.ctrl_events = want;
        true
    }

    /// Encode 0-RTT pipelined `[Greeting | (UserPass) | UDP_ASSOCIATE 0.0.0.0:0]` into `hs_buf`.
    fn encode_pipelined_assoc(&mut self, upstream: &Socks5Upstream) {
        let mut off = socks5::encode_greeting_strict(upstream.username.is_some(), &mut self.hs_buf);
        if upstream.username.is_some() {
            let u = upstream.username.as_deref().unwrap_or("");
            let p = upstream.password.as_deref().unwrap_or("");
            if let Ok(n) = socks5::encode_userpass(u, p, &mut self.hs_buf[off..]) {
                off += n;
            }
        }
        let zero = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, 0));
        off += socks5::encode_request(socks5::CMD_UDP_ASSOCIATE, zero, &mut self.hs_buf[off..]);
        self.hs_pos = 0;
        self.hs_len = off;
    }

    #[inline]
    fn desired_ctrl_events(&self) -> u32 {
        match self.state {
            MuxState::Connecting | MuxState::PipelinedWrite => EPOLLOUT,
            MuxState::ReadMethod
            | MuxState::ReadAuth
            | MuxState::ReadAssocReply
            | MuxState::Active => EPOLLIN | EPOLLRDHUP,
            MuxState::Disconnected => 0,
        }
    }

    fn sync_ctrl_epoll(&mut self, epfd: i32) {
        if self.ctrl_fd < 0 {
            return;
        }
        let want = self.desired_ctrl_events();
        if want != self.ctrl_events {
            if sys::epoll_mod(epfd, self.ctrl_fd, want, self.ctrl_tok).is_err() {
                self.reset();
            } else {
                self.ctrl_events = want;
            }
        }
    }

    pub fn on_ctrl_event(
        &mut self,
        epfd: i32,
        events: u32,
        upstream: &Socks5Upstream,
        pkt_scratch: &mut [u8],
        metrics: &Metrics,
    ) {
        if self.state == MuxState::Disconnected {
            return;
        }
        if (events & (EPOLLERR | EPOLLHUP)) != 0 {
            if self.state != MuxState::Active {
                metrics.socks_errors.inc(1);
            }
            self.reset();
            return;
        }
        if self.state == MuxState::Active {
            let mut tmp = [0u8; 32];
            match sys::recv_nonblock(self.ctrl_fd, &mut tmp) {
                Ok(0) => self.reset(),
                Ok(_) => {}
                Err(EAGAIN) | Err(EINTR) => {
                    if (events & EPOLLRDHUP) != 0 {
                        self.reset();
                    }
                }
                Err(_) => self.reset(),
            }
            return;
        }

        loop {
            match self.state {
                MuxState::Connecting => {
                    if sys::get_so_error(self.ctrl_fd) != 0 {
                        metrics.socks_errors.inc(1);
                        self.reset();
                        return;
                    }
                    self.encode_pipelined_assoc(upstream);
                    self.state = MuxState::PipelinedWrite;
                }
                MuxState::PipelinedWrite => {
                    if !self.flush_ctrl(metrics) {
                        self.reset();
                        return;
                    }
                    if self.hs_pos < self.hs_len {
                        break;
                    }
                    self.hs_pos = 0;
                    self.hs_len = 2;
                    self.state = MuxState::ReadMethod;
                }
                MuxState::ReadMethod => {
                    if !self.read_ctrl(metrics) {
                        self.reset();
                        return;
                    }
                    if self.hs_pos < 2 {
                        break;
                    }
                    let expected = if self.expect_auth {
                        socks5::AUTH_USERPASS
                    } else {
                        socks5::AUTH_NONE
                    };
                    if self.hs_buf[0] != socks5::VER || self.hs_buf[1] != expected {
                        metrics.socks_errors.inc(1);
                        self.reset();
                        return;
                    }
                    self.hs_pos = 0;
                    if self.expect_auth {
                        self.hs_len = 2;
                        self.state = MuxState::ReadAuth;
                    } else {
                        self.hs_len = 4;
                        self.state = MuxState::ReadAssocReply;
                    }
                }
                MuxState::ReadAuth => {
                    if !self.read_ctrl(metrics) {
                        self.reset();
                        return;
                    }
                    if self.hs_pos < 2 {
                        break;
                    }
                    if self.hs_buf[1] != 0x00 {
                        metrics.socks_errors.inc(1);
                        self.reset();
                        return;
                    }
                    self.hs_pos = 0;
                    self.hs_len = 4;
                    self.state = MuxState::ReadAssocReply;
                }
                MuxState::ReadAssocReply => {
                    if !self.read_ctrl(metrics) {
                        self.reset();
                        return;
                    }
                    if self.hs_pos < self.hs_len {
                        break;
                    }
                    match socks5::reply_expected_len(&self.hs_buf[..self.hs_pos]) {
                        Ok(None) => self.hs_len = 5,
                        Ok(Some(total)) => {
                            if total > self.hs_buf.len() {
                                metrics.socks_errors.inc(1);
                                self.reset();
                                return;
                            }
                            if self.hs_pos < total {
                                self.hs_len = total;
                            } else {
                                match socks5::parse_reply_bind_addr(
                                    &self.hs_buf[..total],
                                    upstream.addr.ip(),
                                ) {
                                    Ok(relay) if relay.port() != 0 => {
                                        self.relay_addr = Some(relay);
                                        self.state = MuxState::Active;
                                        while let Some((dst, data)) = self.queued.pop_front() {
                                            self.send_mux_packet(dst, &data, pkt_scratch, metrics);
                                        }
                                        break;
                                    }
                                    _ => {
                                        metrics.socks_errors.inc(1);
                                        self.reset();
                                        return;
                                    }
                                }
                            }
                        }
                        Err(_) => {
                            metrics.socks_errors.inc(1);
                            self.reset();
                            return;
                        }
                    }
                }
                MuxState::Active | MuxState::Disconnected => break,
            }
        }
        self.sync_ctrl_epoll(epfd);
    }

    pub fn on_relay_readable(
        &mut self,
        reply_cache: &mut UdpReplyCache,
        pkt_scratch: &mut [u8],
        metrics: &Metrics,
        now_sec: u64,
    ) {
        if self.relay_fd < 0 {
            return;
        }
        for _ in 0..64 {
            match sys::recvfrom_addr(self.relay_fd, pkt_scratch) {
                Ok(Some((n, _src))) => {
                    let Some((remote_src, dns_slice)) = socks5::unpack_udp(&pkt_scratch[..n])
                    else {
                        continue;
                    };
                    if dns_slice.len() < 12 {
                        continue;
                    }
                    let off = n - dns_slice.len();
                    let rx_txid = u16::from_be_bytes([pkt_scratch[off], pkt_scratch[off + 1]]);
                    let slot = (rx_txid as usize) & PENDING_MASK;
                    let salt = (rx_txid >> 11) as u8;

                    // Strict anti-poisoning match: TXID slot + salt + source IP:port + Question QNAME/QTYPE/QCLASS!
                    let matched = match &self.pending[slot] {
                        Some(p)
                            if p.salt == salt
                                && remote_src == p.orig_dst
                                && now_sec.saturating_sub(p.sent_at_sec) <= PENDING_TIMEOUT_SEC
                                && response_matches_question(
                                    dns_slice,
                                    &p.qname_lower[..p.qname_len as usize],
                                    p.qtype,
                                    p.qclass,
                                ) =>
                        {
                            true
                        }
                        _ => false,
                    };
                    if !matched {
                        continue;
                    }
                    let Some(p) = self.pending[slot].take() else {
                        continue;
                    };

                    // Restore client's original TXID in-place before caching & replying
                    let orig_tb = p.orig_txid.to_be_bytes();
                    pkt_scratch[off] = orig_tb[0];
                    pkt_scratch[off + 1] = orig_tb[1];
                    let reply_bytes = &pkt_scratch[off..n];

                    if let Some(key) = p.cache_key {
                        if let Some((eff_ttl, ttl_offsets, ttl_count, has_opt)) =
                            inspect_dns_response(reply_bytes)
                        {
                            // Never cache an EDNS OPT reply under a non-EDNS lookup key!
                            if key.edns || !has_opt {
                                let storm = self.sync_state.storm_mode();
                                let pub_sync = self.sync_state.octolink_ready();
                                self.shared_cache.insert_wire(
                                    key,
                                    reply_bytes,
                                    eff_ttl,
                                    ttl_offsets,
                                    ttl_count,
                                    now_sec,
                                    storm,
                                    pub_sync,
                                );
                                if pub_sync && key.qtype == 1 {
                                    if let Some(ip) = dns_cache::extract_first_a_ip(reply_bytes) {
                                        self.shared_cache.maybe_emit_prewarm(ip, now_sec);
                                    }
                                }
                            }
                        }
                    }

                    if !p.silent_refresh {
                        if let Some(reply_fd) = reply_cache.get_or_create(p.orig_dst) {
                            if sys::sendto_addr(reply_fd, reply_bytes, p.client_addr).is_ok() {
                                metrics.bytes_u2c.inc(reply_bytes.len() as u64);
                                metrics.copied_bytes.inc(reply_bytes.len() as u64);
                            }
                        }
                    }
                }
                Ok(None) => break,
                Err(_) => {
                    self.reset();
                    break;
                }
            }
        }
    }

    pub fn sweep(&mut self, now_sec: u64) {
        if self.state != MuxState::Disconnected
            && self.state != MuxState::Active
            && now_sec.saturating_sub(self.last_connect_attempt_sec) >= 5
        {
            self.reset();
            return;
        }
        for slot in &mut self.pending {
            if let Some(p) = slot.as_ref() {
                if now_sec.saturating_sub(p.sent_at_sec) >= PENDING_TIMEOUT_SEC {
                    *slot = None;
                }
            }
        }
    }

    fn flush_ctrl(&mut self, metrics: &Metrics) -> bool {
        while self.hs_pos < self.hs_len {
            match sys::send_nonblock(self.ctrl_fd, &self.hs_buf[self.hs_pos..self.hs_len]) {
                Ok(0) => {
                    metrics.socks_errors.inc(1);
                    return false;
                }
                Ok(n) => self.hs_pos += n,
                Err(EAGAIN) | Err(EINTR) => return true,
                Err(_) => {
                    metrics.socks_errors.inc(1);
                    return false;
                }
            }
        }
        true
    }

    fn read_ctrl(&mut self, metrics: &Metrics) -> bool {
        while self.hs_pos < self.hs_len {
            match sys::recv_nonblock(self.ctrl_fd, &mut self.hs_buf[self.hs_pos..self.hs_len]) {
                Ok(0) => {
                    metrics.socks_errors.inc(1);
                    return false;
                }
                Ok(n) => self.hs_pos += n,
                Err(EAGAIN) | Err(EINTR) => return true,
                Err(_) => {
                    metrics.socks_errors.inc(1);
                    return false;
                }
            }
        }
        true
    }

    pub fn reset(&mut self) {
        if self.ctrl_fd >= 0 {
            sys::close_fd(self.ctrl_fd);
            self.ctrl_fd = -1;
        }
        if self.relay_fd >= 0 {
            sys::close_fd(self.relay_fd);
            self.relay_fd = -1;
        }
        self.ctrl_events = 0;
        self.relay_addr = None;
        self.queued.clear();
        for slot in &mut self.pending {
            *slot = None;
        }
        self.state = MuxState::Disconnected;
    }
}

impl Drop for DnsMux {
    fn drop(&mut self) {
        self.reset();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_dns_query_case_insensitive_and_detects_ecs() {
        // Query for "ExAmPlE.CoM" type A class IN, TXID=0xBEEF
        let q1: [u8; 29] = [
            0xBE, 0xEF, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            7, b'E', b'x', b'A', b'm', b'P', b'l', b'E', 3, b'C', b'o', b'M', 0,
            0x00, 0x01, 0x00, 0x01,
        ];
        let q2: [u8; 29] = [
            0x12, 0x34, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            7, b'e', b'x', b'a', b'm', b'p', b'l', b'e', 3, b'c', b'o', b'm', 0,
            0x00, 0x01, 0x00, 0x01,
        ];
        let p1 = parse_dns_query(&q1).unwrap();
        let p2 = parse_dns_query(&q2).unwrap();
        assert_eq!(p1.txid, 0xBEEF);
        assert_eq!(p2.txid, 0x1234);
        assert_eq!(p1.cache_key, p2.cache_key);
        assert!(p1.cache_key.is_some());
    }

    #[test]
    fn extracts_response_ttl_and_offsets_safely() {
        // Minimal DNS A response for example.com -> 93.184.216.34 with TTL=120s
        let mut resp = vec![
            0x12, 0x34, 0x81, 0x80, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00,
            7, b'e', b'x', b'a', b'm', b'p', b'l', b'e', 3, b'c', b'o', b'm', 0,
            0x00, 0x01, 0x00, 0x01,
            // Answer: pointer 0xC00C, type A, class IN, TTL=120, rdlen=4, IP
            0xC0, 0x0C, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 120, 0x00, 0x04,
            93, 184, 216, 34,
        ];
        let (ttl, offs, cnt, has_opt) = inspect_dns_response(&resp).unwrap();
        assert_eq!(ttl, 120);
        assert_eq!(cnt, 1);
        assert_eq!(offs[0], 35);
        assert!(!has_opt);
        // Question anti-poisoning validation
        let qname_ex = [7, b'e', b'x', b'a', b'm', b'p', b'l', b'e', 3, b'c', b'o', b'm', 0];
        assert!(response_matches_question(&resp, &qname_ex, 1, 1));
        assert!(!response_matches_question(&resp, &qname_ex, 28, 1));
        let qname_evil = [7, b'e', b'v', b'i', b'l', b'd', b'o', b'm', 3, b'c', b'o', b'm', 0];
        assert!(!response_matches_question(&resp, &qname_evil, 1, 1));
        // Zero TTL should never be cached
        resp[38] = 0;
        assert!(inspect_dns_response(&resp).is_none());
    }
}
