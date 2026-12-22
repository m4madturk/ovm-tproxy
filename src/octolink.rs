//! OctoLink v1 & OctoSync v1 Client Codec + Traffic DNA Classifier + Retry Detector + Standby Pool.
//!
//! Byte-for-byte compatible with `octocore v0.11.0`:
//!   - `OctoLink v1` (`b"OL"`): 0-RTT binary data-plane OR Pre-Authenticated Standby LAN Socket Pool
//!     carrying Edge-classified Traffic DNA (`Realtime` / `Interactive` / `Bulk`) & `RetryBoost`.
//!   - `OctoSync v1` (`b"OS"`): Persistent Hive-Mind DNS & Telemetry control channel on the same port.

use std::collections::VecDeque;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;

use crate::config::Socks5Upstream;
use crate::metrics::Metrics;
use crate::socks5;
use crate::sys::{self, EAGAIN, EINTR, EPOLLERR, EPOLLHUP, EPOLLIN, EPOLLOUT, EPOLLRDHUP, EPOLLET};

pub const MAGIC_0: u8 = 0x4F; // 'O'
pub const MAGIC_LINK_1: u8 = 0x4C; // 'L'
pub const MAGIC_SYNC_1: u8 = 0x53; // 'S'
pub const PROTO_VER: u8 = 0x01;

pub const OL_FLAG_HAS_AUTH: u8 = 0x01;
pub const OL_FLAG_STANDBY: u8 = 0x02;
pub const OS_FLAG_TELEMETRY_ONLY: u8 = 0x04;

pub const OL_REQ_RETRY_BOOST: u8 = 0x01;
pub const OL_REQ_UDP_SHIELD: u8 = 0x02;

pub const OL_OK: u8 = 0x00;

pub const SYNC_PING: u8 = 0x01;
pub const SYNC_PONG: u8 = 0x02;
pub const SYNC_DNS_A: u8 = 0x10;
pub const SYNC_DNS_WIRE: u8 = 0x11;
pub const SYNC_EDGE_TELEMETRY: u8 = 0x20;
pub const SYNC_HUB_HEALTH: u8 = 0x21;
pub const SYNC_PREWARM_HINT: u8 = 0x30;
pub const SYNC_MAX_PAYLOAD: usize = 2048;

pub const HUB_FLAG_BLOCK_QUIC: u32 = 0x01;
pub const HUB_FLAG_IPV4_ONLY: u32 = 0x02;
pub const HUB_FLAG_STORM_MODE: u32 = 0x04;

pub const STANDBY_TARGET_PER_WORKER: usize = 24;
pub const STANDBY_MAX_AGE_SEC: u64 = 45;
const STANDBY_SLOTS: usize = 48;

#[allow(dead_code)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum TrafficDna {
    Auto = 0,
    Realtime = 1,
    Interactive = 2,
    Bulk = 3,
}

/// Classify a new TPROXY TCP connection's Traffic DNA at birth (zero allocations, nanoseconds).
/// Note: Ookla Speedtest native & CLI clients run multi-stream TCP transfers on `:8080` and `:5060`;
/// tagging them `Bulk` stripes all streams across clean low-loss Hub GRE bridges from byte 0!
#[inline]
pub fn classify_tcp_dna(dst: SocketAddr) -> TrafficDna {
    match dst.port() {
        53 | 22 | 5222 | 5228 | 3074 | 3478..=3497 | 5061 | 1935 => TrafficDna::Realtime,
        8080 | 5060 => TrafficDna::Bulk,
        80 | 443 | 8443 => TrafficDna::Interactive,
        _ => TrafficDna::Auto,
    }
}

/// Classify a non-DNS TPROXY UDP flow's Traffic DNA + whether to force low-threshold UDP Anti-Loss Shield.
#[inline]
pub fn classify_udp_dna(dst: SocketAddr, first_pkt_len: usize) -> (TrafficDna, u8) {
    let p = dst.port();
    if p == 53 {
        return (TrafficDna::Realtime, 0);
    }
    // Small steady UDP packets (<=420B) or known VoIP/gaming ports get Realtime + Forced 1% UDP Shield!
    let is_game_port = matches!(p, 3074 | 3478..=3497 | 5000..=5500 | 7000..=9999 | 27000..=27050);
    if is_game_port || (first_pkt_len >= 16 && first_pkt_len <= 420) {
        (TrafficDna::Realtime, OL_REQ_UDP_SHIELD)
    } else {
        (TrafficDna::Interactive, 0)
    }
}

/// Encode OctoLink v1 Session Preamble `[b'O', b'L', ver=1, flags, (auth?)]`.
pub fn encode_ol_preamble(up: &Socks5Upstream, standby: bool, out: &mut [u8]) -> Option<usize> {
    let has_auth = up.username.is_some();
    let mut flags = 0u8;
    if has_auth {
        flags |= OL_FLAG_HAS_AUTH;
    }
    if standby {
        flags |= OL_FLAG_STANDBY;
    }
    if out.len() < 4 {
        return None;
    }
    out[0] = MAGIC_0;
    out[1] = MAGIC_LINK_1;
    out[2] = PROTO_VER;
    out[3] = flags;
    let mut pos = 4usize;
    if has_auth {
        let u = up.username.as_deref().unwrap_or("").as_bytes();
        let p = up.password.as_deref().unwrap_or("").as_bytes();
        if u.len() > 255 || p.len() > 255 || out.len() < pos + 2 + u.len() + p.len() {
            return None;
        }
        out[pos] = u.len() as u8;
        pos += 1;
        out[pos..pos + u.len()].copy_from_slice(u);
        pos += u.len();
        out[pos] = p.len() as u8;
        pos += 1;
        out[pos..pos + p.len()].copy_from_slice(p);
        pos += p.len();
    }
    Some(pos)
}

/// Encode OctoLink v1 Request Frame `[cmd, dna, req_flags, atyp, addr..., port(2B)]`.
#[inline]
pub fn encode_ol_request(
    cmd: u8,
    dna: TrafficDna,
    req_flags: u8,
    dst: SocketAddr,
    out: &mut [u8],
) -> usize {
    out[0] = cmd;
    out[1] = dna as u8;
    out[2] = req_flags;
    match dst {
        SocketAddr::V4(v4) => {
            out[3] = socks5::ATYP_V4;
            out[4..8].copy_from_slice(&v4.ip().octets());
            out[8..10].copy_from_slice(&v4.port().to_be_bytes());
            10
        }
        SocketAddr::V6(v6) => {
            if let Some(m) = v6.ip().to_ipv4_mapped() {
                out[3] = socks5::ATYP_V4;
                out[4..8].copy_from_slice(&m.octets());
                out[8..10].copy_from_slice(&v6.port().to_be_bytes());
                10
            } else {
                out[3] = socks5::ATYP_V6;
                out[4..20].copy_from_slice(&v6.ip().octets());
                out[20..22].copy_from_slice(&v6.port().to_be_bytes());
                22
            }
        }
    }
}

/// Expected total length of an OctoLink UDP ASSOCIATE reply `[0x4F, rep, atyp, ip..., port(2B)]`.
#[inline]
pub fn ol_udp_reply_len(buf: &[u8]) -> Result<Option<usize>, ()> {
    if buf.len() < 3 {
        return Ok(None);
    }
    if buf[0] != MAGIC_0 || buf[1] != OL_OK {
        return Err(());
    }
    match buf[2] {
        socks5::ATYP_V4 => Ok(Some(9)),
        socks5::ATYP_V6 => Ok(Some(21)),
        _ => Err(()),
    }
}

/// Parse complete OctoLink UDP ASSOCIATE reply bind address.
pub fn parse_ol_udp_reply(buf: &[u8], fallback_ip: IpAddr) -> Result<SocketAddr, ()> {
    if buf.len() < 9 || buf[0] != MAGIC_0 || buf[1] != OL_OK {
        return Err(());
    }
    match buf[2] {
        socks5::ATYP_V4 => {
            let ip = Ipv4Addr::new(buf[3], buf[4], buf[5], buf[6]);
            let port = u16::from_be_bytes([buf[7], buf[8]]);
            let eff = if ip.is_unspecified() { fallback_ip } else { IpAddr::V4(ip) };
            Ok(SocketAddr::new(eff, port))
        }
        socks5::ATYP_V6 if buf.len() >= 21 => {
            let mut oct = [0u8; 16];
            oct.copy_from_slice(&buf[3..19]);
            let ip = Ipv6Addr::from(oct);
            let port = u16::from_be_bytes([buf[19], buf[20]]);
            let eff = if ip.is_unspecified() {
                fallback_ip
            } else if let Some(mapped) = ip.to_ipv4_mapped() {
                if mapped.is_unspecified() {
                    fallback_ip
                } else {
                    IpAddr::V4(mapped)
                }
            } else {
                IpAddr::V6(ip)
            };
            Ok(SocketAddr::new(eff, port))
        }
        _ => Err(()),
    }
}

/// Encode an OctoSync v1 Hello frame `[b'O', b'S', ver=1, flags, (auth?), u8 name_len, name]`.
pub fn encode_os_hello(up: &Socks5Upstream, edge_name: &str, telemetry_only: bool, out: &mut Vec<u8>) {
    let has_auth = up.username.is_some();
    let mut flags = if has_auth { OL_FLAG_HAS_AUTH } else { 0 };
    if telemetry_only {
        flags |= OS_FLAG_TELEMETRY_ONLY;
    }
    out.clear();
    out.push(MAGIC_0);
    out.push(MAGIC_SYNC_1);
    out.push(PROTO_VER);
    out.push(flags);
    if has_auth {
        let u = up.username.as_deref().unwrap_or("").as_bytes();
        let p = up.password.as_deref().unwrap_or("").as_bytes();
        out.push(u.len().min(255) as u8);
        out.extend_from_slice(&u[..u.len().min(255)]);
        out.push(p.len().min(255) as u8);
        out.extend_from_slice(&p[..p.len().min(255)]);
    }
    let nb = edge_name.as_bytes();
    let nlen = nb.len().min(32);
    out.push(nlen as u8);
    out.extend_from_slice(&nb[..nlen]);
}

#[inline]
pub fn push_sync_frame(dst: &mut Vec<u8>, op: u8, payload: &[u8]) {
    if payload.len() > SYNC_MAX_PAYLOAD {
        return;
    }
    dst.push(op);
    dst.extend_from_slice(&(payload.len() as u16).to_be_bytes());
    dst.extend_from_slice(payload);
}

/// Lock-free cross-worker shared Retry Detector (8 KB fixed atomic table):
/// Tracks recent short failed TCP flows (`lifetime <= 4s`, `u2c < 512B`, `c2u > 0`)
/// across ALL `SO_REUSEPORT` workers so reconnects landing on a different CPU core
/// still trigger `OL_REQ_RETRY_BOOST` (120ms Turbo Happy-Eyeballs on cleanest bridge)!
const RETRY_SLOTS: usize = 1024;
const RETRY_MASK: usize = RETRY_SLOTS - 1;

pub struct RetryDetector {
    // Packed u64: [40-bit non-zero hash tag << 24 | 24-bit monotonic timestamp]
    table: [AtomicU64; RETRY_SLOTS],
}

impl RetryDetector {
    pub fn new() -> Arc<Self> {
        Arc::new(Self {
            table: std::array::from_fn(|_| AtomicU64::new(0)),
        })
    }

    #[inline]
    fn hash_pair(client_ip: IpAddr, dst: SocketAddr) -> (usize, u64) {
        let mut h: u64 = 0xcbf29ce484222325;
        match client_ip {
            IpAddr::V4(v4) => {
                for &b in &v4.octets() {
                    h ^= b as u64;
                    h = h.wrapping_mul(0x100000001b3);
                }
            }
            IpAddr::V6(v6) => {
                for &b in &v6.octets() {
                    h ^= b as u64;
                    h = h.wrapping_mul(0x100000001b3);
                }
            }
        }
        match dst {
            SocketAddr::V4(v4) => {
                for &b in &v4.ip().octets() {
                    h ^= b as u64;
                    h = h.wrapping_mul(0x100000001b3);
                }
                h ^= v4.port() as u64;
                h = h.wrapping_mul(0x100000001b3);
            }
            SocketAddr::V6(v6) => {
                for &b in &v6.ip().octets() {
                    h ^= b as u64;
                    h = h.wrapping_mul(0x100000001b3);
                }
                h ^= v6.port() as u64;
                h = h.wrapping_mul(0x100000001b3);
            }
        }
        let idx = (h as usize) & RETRY_MASK;
        let tag = ((h >> 10) & 0xFF_FFFF_FFFF) | 1; // 40-bit non-zero tag
        (idx, tag)
    }

    #[inline]
    pub fn record_short_fail(&self, client_ip: IpAddr, dst: SocketAddr, now_sec: u64) {
        let (idx, tag) = Self::hash_pair(client_ip, dst);
        let packed = (tag << 24) | (now_sec & 0xFF_FFFF);
        self.table[idx].store(packed, Ordering::Relaxed);
    }

    #[inline]
    pub fn check_and_consume(&self, client_ip: IpAddr, dst: SocketAddr, now_sec: u64) -> bool {
        let (idx, tag) = Self::hash_pair(client_ip, dst);
        let cur = self.table[idx].load(Ordering::Relaxed);
        if cur != 0 && (cur >> 24) == tag {
            let delta = ((now_sec & 0xFF_FFFF).wrapping_sub(cur & 0xFF_FFFF)) & 0xFF_FFFF;
            if delta <= 6 {
                return self.table[idx]
                    .compare_exchange(cur, 0, Ordering::Relaxed, Ordering::Relaxed)
                    .is_ok();
            }
        }
        false
    }
}

// ============================================================================
// Per-Worker Pre-Authenticated OctoLink v1 Standby LAN Socket Pool
// ============================================================================

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SbState {
    Connecting,
    WritingPreamble,
    ReadingAck,
    Ready,
}

struct SbSlot {
    fd: i32,
    epoch: u32,
    state: SbState,
    created_sec: u64,
    buf: [u8; 560],
    pos: usize,
    len: usize,
}

/// Lock-free epoll-driven pool of pre-connected, pre-authenticated `OctoLink v1` LAN sockets.
/// Eliminates LAN TCP 3-way handshakes and auth verification on every new TPROXY connection
/// while preserving 100% kernel `splice(2)` zero-copy compatibility!
pub struct StandbyPool {
    slots: [Option<SbSlot>; STANDBY_SLOTS],
    ready_q: VecDeque<(usize, u32)>,
    epoch_gen: u32,
    kind_tok: u8,
    target: usize,
}

impl StandbyPool {
    pub fn new(kind_tok: u8, target: usize) -> Self {
        Self {
            slots: std::array::from_fn(|_| None),
            ready_q: VecDeque::with_capacity(STANDBY_SLOTS),
            epoch_gen: 1,
            kind_tok,
            target: target.min(STANDBY_SLOTS - 2),
        }
    }

    #[inline]
    fn make_tok(&self, slot: usize, epoch: u32) -> u64 {
        ((self.kind_tok as u64) << 60) | (((epoch as u64) & 0x0FFF_FFFF) << 32) | (slot as u64)
    }

    #[inline]
    pub fn ready_count(&self) -> usize {
        self.ready_q.len()
    }

    fn active_slots(&self) -> usize {
        self.slots.iter().filter(|s| s.is_some()).count()
    }

    /// Replenish up to `max_spawn` new pre-authenticated standby sockets toward `self.target`.
    pub fn replenish(&mut self, epfd: i32, up: &Socks5Upstream, max_spawn: usize, now_sec: u64) {
        let cur = self.active_slots();
        if cur >= self.target {
            return;
        }
        let need = (self.target - cur).min(max_spawn);
        let mut spawned = 0usize;
        for idx in 0..STANDBY_SLOTS {
            if spawned >= need {
                break;
            }
            if self.slots[idx].is_some() {
                continue;
            }
            let Ok((fd, connected)) = sys::connect_nonblocking(up.addr) else {
                break;
            };
            self.epoch_gen = (self.epoch_gen.wrapping_add(1)) & 0x0FFF_FFFF;
            if self.epoch_gen == 0 {
                self.epoch_gen = 1;
            }
            let epoch = self.epoch_gen;
            let mut buf = [0u8; 560];
            let Some(len) = encode_ol_preamble(up, true, &mut buf) else {
                sys::close_fd(fd);
                break;
            };
            let tok = self.make_tok(idx, epoch);
            if sys::epoll_add(epfd, fd, EPOLLIN | EPOLLOUT | EPOLLRDHUP | EPOLLET, tok).is_err() {
                sys::close_fd(fd);
                continue;
            }
            let mut sb = SbSlot {
                fd,
                epoch,
                state: if connected {
                    SbState::WritingPreamble
                } else {
                    SbState::Connecting
                },
                created_sec: now_sec,
                buf,
                pos: 0,
                len,
            };
            if connected {
                if !self.drive_slot(idx, &mut sb, EPOLLOUT) {
                    sys::close_fd(sb.fd);
                    continue;
                }
            }
            self.slots[idx] = Some(sb);
            spawned += 1;
        }
    }

    /// Pop a fresh pre-authenticated `Ready` socket fd (caller must `epoll_mod` it to `KIND_TCP_UPSTREAM`!).
    /// Probes with `MSG_PEEK | MSG_DONTWAIT` to evict any `CLOSE_WAIT` / RST / dirty socket immediately!
    pub fn pop_ready(&mut self, now_sec: u64) -> Option<i32> {
        let mut probe = [0u8; 1];
        while let Some((idx, epoch)) = self.ready_q.pop_front() {
            let valid = self.slots[idx]
                .as_ref()
                .map(|s| s.epoch == epoch && s.state == SbState::Ready)
                .unwrap_or(false);
            if !valid {
                continue;
            }
            let sb = self.slots[idx].take().unwrap();
            if now_sec.saturating_sub(sb.created_sec) >= STANDBY_MAX_AGE_SEC {
                sys::close_fd(sb.fd);
                continue;
            }
            // Only an idle open socket returns EAGAIN/EINTR on MSG_PEEK; Ok(0)=CLOSE_WAIT, Ok(1)=dirty, Err(_)=RST!
            match sys::recv_peek_nonblock(sb.fd, &mut probe) {
                Err(EAGAIN) | Err(EINTR) => return Some(sb.fd),
                _ => {
                    sys::close_fd(sb.fd);
                    continue;
                }
            }
        }
        None
    }

    /// Drive epoll readiness on a standby socket (completes auth ACK or evicts dead/closed Hub socket immediately!).
    pub fn on_event(&mut self, slot: usize, epoch: u32, events: u32) {
        let Some(mut sb) = self.slots.get_mut(slot).and_then(|s| s.take()) else {
            return;
        };
        if sb.epoch != epoch {
            self.slots[slot] = Some(sb);
            return;
        }
        if (events & (EPOLLERR | EPOLLHUP | EPOLLRDHUP)) != 0 {
            sys::close_fd(sb.fd);
            self.ready_q.retain(|&(i, e)| !(i == slot && e == epoch));
            return;
        }
        if sb.state == SbState::Ready {
            // Unexpected data or EOF while parked -> evict immediately so we never hand a dirty socket to a user!
            let mut tmp = [0u8; 8];
            match sys::recv_nonblock(sb.fd, &mut tmp) {
                Err(EAGAIN) | Err(EINTR) => {
                    self.slots[slot] = Some(sb);
                }
                _ => {
                    sys::close_fd(sb.fd);
                    self.ready_q.retain(|&(i, e)| !(i == slot && e == epoch));
                }
            }
            return;
        }
        if self.drive_slot(slot, &mut sb, events) {
            self.slots[slot] = Some(sb);
        } else {
            sys::close_fd(sb.fd);
        }
    }

    fn drive_slot(&mut self, slot: usize, sb: &mut SbSlot, _events: u32) -> bool {
        loop {
            match sb.state {
                SbState::Connecting => {
                    if sys::get_so_error(sb.fd) != 0 {
                        return false;
                    }
                    sb.state = SbState::WritingPreamble;
                }
                SbState::WritingPreamble => {
                    while sb.pos < sb.len {
                        match sys::send_nonblock(sb.fd, &sb.buf[sb.pos..sb.len]) {
                            Ok(0) => return false,
                            Ok(n) => sb.pos += n,
                            Err(EINTR) => continue,
                            Err(EAGAIN) => return true,
                            Err(_) => return false,
                        }
                    }
                    sb.pos = 0;
                    sb.len = 2;
                    sb.state = SbState::ReadingAck;
                }
                SbState::ReadingAck => {
                    while sb.pos < 2 {
                        match sys::recv_nonblock(sb.fd, &mut sb.buf[sb.pos..2]) {
                            Ok(0) => return false,
                            Ok(n) => sb.pos += n,
                            Err(EINTR) => continue,
                            Err(EAGAIN) => return true,
                            Err(_) => return false,
                        }
                    }
                    if sb.buf[0] != MAGIC_0 || sb.buf[1] != OL_OK {
                        return false;
                    }
                    sb.state = SbState::Ready;
                    self.ready_q.push_back((slot, sb.epoch));
                    return true;
                }
                SbState::Ready => return true,
            }
        }
    }

    /// Expire sockets older than `STANDBY_MAX_AGE_SEC` (45s < Hub's 120s timeout) or stuck handshakes (>5s).
    pub fn sweep(&mut self, now_sec: u64, hub_supports_octolink: bool) {
        for idx in 0..STANDBY_SLOTS {
            let drop_it = match &self.slots[idx] {
                Some(sb) => {
                    if !hub_supports_octolink {
                        true
                    } else if sb.state == SbState::Ready {
                        now_sec.saturating_sub(sb.created_sec) >= STANDBY_MAX_AGE_SEC
                    } else {
                        now_sec.saturating_sub(sb.created_sec) >= 5
                    }
                }
                None => false,
            };
            if drop_it {
                if let Some(sb) = self.slots[idx].take() {
                    self.ready_q.retain(|&(i, e)| !(i == idx && e == sb.epoch));
                    sys::close_fd(sb.fd);
                }
            }
        }
    }

    pub fn close_all(&mut self) {
        self.ready_q.clear();
        for slot in &mut self.slots {
            if let Some(sb) = slot.take() {
                sys::close_fd(sb.fd);
            }
        }
    }

    #[inline]
    pub fn record_metric_ready(&self, worker_id: usize, metrics: &Metrics) {
        metrics.set_worker_standby(worker_id, self.ready_q.len());
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn retry_detector_flags_quick_reconnect() {
        let rd = RetryDetector::new();
        let cli: IpAddr = "10.11.0.42".parse().unwrap();
        let dst: SocketAddr = "157.240.20.35:443".parse().unwrap();
        assert!(!rd.check_and_consume(cli, dst, 100));
        rd.record_short_fail(cli, dst, 100);
        assert!(rd.check_and_consume(cli, dst, 103));
        // Consumed once -> second check returns false
        assert!(!rd.check_and_consume(cli, dst, 104));
        // Expired after >6s
        rd.record_short_fail(cli, dst, 200);
        assert!(!rd.check_and_consume(cli, dst, 210));
    }

    #[test]
    fn dna_classification_and_codec() {
        assert_eq!(classify_tcp_dna("1.1.1.1:443".parse().unwrap()), TrafficDna::Interactive);
        assert_eq!(classify_tcp_dna("1.1.1.1:22".parse().unwrap()), TrafficDna::Realtime);
        assert_eq!(classify_tcp_dna("1.1.1.1:8080".parse().unwrap()), TrafficDna::Bulk);
        assert_eq!(classify_tcp_dna("1.1.1.1:5060".parse().unwrap()), TrafficDna::Bulk);
        assert_eq!(classify_udp_dna("8.8.8.8:3478".parse().unwrap(), 80), (TrafficDna::Realtime, OL_REQ_UDP_SHIELD));
        assert_eq!(classify_udp_dna("8.8.8.8:5060".parse().unwrap(), 180), (TrafficDna::Realtime, OL_REQ_UDP_SHIELD));

        let mut buf = [0u8; 32];
        let n = encode_ol_request(
            socks5::CMD_CONNECT,
            TrafficDna::Realtime,
            OL_REQ_RETRY_BOOST,
            "1.2.3.4:443".parse().unwrap(),
            &mut buf,
        );
        assert_eq!(n, 10);
        assert_eq!(&buf[..10], &[1, 1, 1, 1, 1, 2, 3, 4, 0x01, 0xBB]);
    }
}
