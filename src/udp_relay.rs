//! Non-blocking TPROXY UDP -> SOCKS5 `UDP ASSOCIATE` (RFC 1928) & Direct UDP relay.
//!
//! Features:
//!   - Runs lock-free inside each worker thread's `epoll` loop
//!   - Queues up to 16 initial datagrams during the ~0.4ms LAN SOCKS5 handshake
//!     so the VERY FIRST DNS or gaming packet is NEVER dropped!
//!   - Caches `IP_TRANSPARENT` reply sockets bound to remote source IP:port
//!   - Cleans up control TCP socket, upstream UDP relay socket, and all reply
//!     sockets automatically on `udp_timeout_sec` (60s) idle or TCP control EOF

use std::collections::{HashMap, VecDeque};
use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4};

use crate::config::Socks5Upstream;
use crate::metrics::Metrics;
use crate::octolink::{self, TrafficDna};
use crate::socks5;
use crate::sys::{self, EAGAIN, EINTR, EPOLLERR, EPOLLHUP, EPOLLIN, EPOLLOUT, EPOLLRDHUP};

const MAX_PENDING_PKTS: usize = 16;

/// Per-worker shared LRU cache of unconnected `IP_TRANSPARENT` UDP reply sockets.
/// Eliminates hundreds of duplicate sockets all bound to `8.8.8.8:53` / `1.1.1.1:53`!
pub struct UdpReplyCache {
    sockets: HashMap<SocketAddr, (i32, u64)>,
    max_entries: usize,
    seq: u64,
}

impl UdpReplyCache {
    pub fn new(max_entries: usize) -> Self {
        Self {
            sockets: HashMap::with_capacity(max_entries.min(256)),
            max_entries: max_entries.max(16),
            seq: 0,
        }
    }

    #[inline]
    pub fn get_or_create(&mut self, spoof_src: SocketAddr) -> Option<i32> {
        self.seq = self.seq.wrapping_add(1);
        let tick = self.seq;
        if let Some(entry) = self.sockets.get_mut(&spoof_src) {
            entry.1 = tick;
            return Some(entry.0);
        }
        if self.sockets.len() >= self.max_entries {
            if let Some((&evict_key, _)) = self.sockets.iter().min_by_key(|(_, (_, ts))| *ts) {
                if let Some((old_fd, _)) = self.sockets.remove(&evict_key) {
                    sys::close_fd(old_fd);
                }
            }
        }
        let fd = sys::create_transparent_udp_reply_socket(spoof_src).ok()?;
        self.sockets.insert(spoof_src, (fd, tick));
        Some(fd)
    }
}

impl Drop for UdpReplyCache {
    fn drop(&mut self) {
        for (_, (fd, _)) in self.sockets.drain() {
            sys::close_fd(fd);
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UdpState {
    ConnectingCtrl,
    OctoLinkWrite,
    OctoLinkReplyRead,
    SocksGreetingWrite,
    SocksGreetingRead,
    SocksAuthWrite,
    SocksAuthRead,
    SocksAssocWrite,
    SocksAssocRead,
    Active,
}

pub struct UdpSession {
    pub client_addr: SocketAddr,
    pub direct: bool,
    pub direct_is_v6: bool,
    pub is_octolink: bool,
    pub dna_lane: TrafficDna,
    pub req_flags: u8,
    pub ctrl_fd: i32,          // -1 when direct
    pub ctrl_events: u32,
    pub relay_fd: i32,         // upstream UDP socket
    pub relay_addr: Option<SocketAddr>, // SOCKS5 BND.ADDR:BND.PORT (None if direct)
    pub state: UdpState,
    pub dns_only: bool,
    pub last_activity_sec: u64,
    pending: VecDeque<(SocketAddr, Vec<u8>)>,
    hs_buf: [u8; 560],
    hs_pos: usize,
    hs_len: usize,
}

impl UdpSession {
    pub fn new_direct(
        client_addr: SocketAddr,
        direct_is_v6: bool,
        relay_fd: i32,
        now_sec: u64,
    ) -> Self {
        Self {
            client_addr,
            direct: true,
            direct_is_v6,
            is_octolink: false,
            dna_lane: TrafficDna::Auto,
            req_flags: 0,
            ctrl_fd: -1,
            ctrl_events: 0,
            relay_fd,
            relay_addr: None,
            state: UdpState::Active,
            dns_only: true,
            last_activity_sec: now_sec,
            pending: VecDeque::new(),
            hs_buf: [0u8; 560],
            hs_pos: 0,
            hs_len: 0,
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub fn new_octolink(
        client_addr: SocketAddr,
        ctrl_fd: i32,
        relay_fd: i32,
        connected_immediately: bool,
        upstream: &Socks5Upstream,
        dna_lane: TrafficDna,
        req_flags: u8,
        now_sec: u64,
    ) -> Self {
        let mut s = Self {
            client_addr,
            direct: false,
            direct_is_v6: false,
            is_octolink: true,
            dna_lane,
            req_flags,
            ctrl_fd,
            ctrl_events: 0,
            relay_fd,
            relay_addr: None,
            state: if connected_immediately {
                UdpState::OctoLinkWrite
            } else {
                UdpState::ConnectingCtrl
            },
            dns_only: true,
            last_activity_sec: now_sec,
            pending: VecDeque::with_capacity(4),
            hs_buf: [0u8; 560],
            hs_pos: 0,
            hs_len: 0,
        };
        if s.state == UdpState::OctoLinkWrite {
            s.encode_octolink_assoc(upstream);
        }
        s
    }

    fn encode_octolink_assoc(&mut self, upstream: &Socks5Upstream) {
        let mut off = octolink::encode_ol_preamble(upstream, false, &mut self.hs_buf).unwrap_or(0);
        let zero = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, 0));
        off += octolink::encode_ol_request(
            socks5::CMD_UDP_ASSOCIATE,
            self.dna_lane,
            self.req_flags,
            zero,
            &mut self.hs_buf[off..],
        );
        self.hs_pos = 0;
        self.hs_len = off;
    }

    pub fn new_socks5(
        client_addr: SocketAddr,
        ctrl_fd: i32,
        relay_fd: i32,
        connected_immediately: bool,
        upstream: &Socks5Upstream,
        now_sec: u64,
    ) -> Self {
        let mut s = Self {
            client_addr,
            direct: false,
            direct_is_v6: false,
            is_octolink: false,
            dna_lane: TrafficDna::Auto,
            req_flags: 0,
            ctrl_fd,
            ctrl_events: 0,
            relay_fd,
            relay_addr: None,
            state: if connected_immediately {
                UdpState::SocksGreetingWrite
            } else {
                UdpState::ConnectingCtrl
            },
            dns_only: true,
            last_activity_sec: now_sec,
            pending: VecDeque::with_capacity(4),
            hs_buf: [0u8; 560],
            hs_pos: 0,
            hs_len: 0,
        };
        if s.state == UdpState::SocksGreetingWrite {
            s.hs_len = socks5::encode_greeting(upstream.username.is_some(), &mut s.hs_buf);
        }
        s
    }

    #[inline]
    pub fn desired_ctrl_events(&self) -> u32 {
        match self.state {
            UdpState::ConnectingCtrl
            | UdpState::OctoLinkWrite
            | UdpState::SocksGreetingWrite
            | UdpState::SocksAuthWrite
            | UdpState::SocksAssocWrite => EPOLLOUT,
            UdpState::OctoLinkReplyRead
            | UdpState::SocksGreetingRead
            | UdpState::SocksAuthRead
            | UdpState::SocksAssocRead
            | UdpState::Active => EPOLLIN | EPOLLRDHUP,
        }
    }

    #[inline]
    pub fn sync_ctrl_epoll(&mut self, epfd: i32, ctrl_tok: u64) -> bool {
        if self.ctrl_fd < 0 {
            return true;
        }
        let want = self.desired_ctrl_events();
        if want != self.ctrl_events {
            if sys::epoll_mod(epfd, self.ctrl_fd, want, ctrl_tok).is_err() {
                return false;
            }
            self.ctrl_events = want;
        }
        true
    }

    /// Forward a datagram from client -> upstream (or queue while SOCKS5 handshake completes).
    pub fn send_client_packet(
        &mut self,
        orig_dst: SocketAddr,
        payload: &[u8],
        pkt_scratch: &mut [u8],
        metrics: &Metrics,
        now_sec: u64,
    ) {
        self.last_activity_sec = now_sec;
        if orig_dst.port() != 53 {
            self.dns_only = false;
        }
        if self.state != UdpState::Active {
            if self.pending.len() < MAX_PENDING_PKTS {
                self.pending.push_back((orig_dst, payload.to_vec()));
            }
            return;
        }
        self.send_now(orig_dst, payload, pkt_scratch, metrics);
    }

    fn send_now(
        &self,
        orig_dst: SocketAddr,
        payload: &[u8],
        pkt_scratch: &mut [u8],
        metrics: &Metrics,
    ) {
        if self.direct {
            if let Ok(n) = sys::sendto_addr(self.relay_fd, payload, orig_dst) {
                metrics.bytes_c2u.inc(n as u64);
                metrics.copied_bytes.inc(n as u64);
            }
        } else if let Some(relay_addr) = self.relay_addr {
            if let Some(n) = socks5::pack_udp(orig_dst, payload, pkt_scratch) {
                if sys::sendto_addr(self.relay_fd, &pkt_scratch[..n], relay_addr).is_ok() {
                    metrics.bytes_c2u.inc(payload.len() as u64);
                    metrics.copied_bytes.inc(payload.len() as u64);
                }
            }
        }
    }

    /// Handle epoll event on SOCKS5 TCP control socket. Returns `false` if session died.
    pub fn on_ctrl_event(
        &mut self,
        events: u32,
        upstream: &Socks5Upstream,
        pkt_scratch: &mut [u8],
        metrics: &Metrics,
        now_sec: u64,
    ) -> bool {
        if (events & (EPOLLERR | EPOLLHUP)) != 0 {
            if self.state != UdpState::Active {
                metrics.socks_errors.inc(1);
            }
            return false;
        }
        if self.state == UdpState::Active {
            // Drain any EOF/data on control TCP socket; RFC 1928 closes UDP relay on EOF
            let mut tmp = [0u8; 32];
            match sys::recv_nonblock(self.ctrl_fd, &mut tmp) {
                Ok(0) => return false,
                Ok(_) => return true,
                Err(EAGAIN) | Err(EINTR) => return (events & EPOLLRDHUP) == 0,
                Err(_) => return false,
            }
        }

        self.last_activity_sec = now_sec;
        loop {
            match self.state {
                UdpState::ConnectingCtrl => {
                    if sys::get_so_error(self.ctrl_fd) != 0 {
                        metrics.socks_errors.inc(1);
                        return false;
                    }
                    if self.is_octolink {
                        self.encode_octolink_assoc(upstream);
                        self.state = UdpState::OctoLinkWrite;
                    } else {
                        self.hs_len = socks5::encode_greeting(upstream.username.is_some(), &mut self.hs_buf);
                        self.hs_pos = 0;
                        self.state = UdpState::SocksGreetingWrite;
                    }
                }
                UdpState::OctoLinkWrite => {
                    if !self.flush_ctrl(metrics) {
                        return false;
                    }
                    if self.hs_pos < self.hs_len {
                        return true;
                    }
                    self.hs_pos = 0;
                    self.hs_len = 3;
                    self.state = UdpState::OctoLinkReplyRead;
                }
                UdpState::OctoLinkReplyRead => {
                    if !self.read_ctrl(metrics) {
                        return false;
                    }
                    if self.hs_pos < self.hs_len {
                        return true;
                    }
                    match octolink::ol_udp_reply_len(&self.hs_buf[..self.hs_pos]) {
                        Ok(None) => return true,
                        Ok(Some(total)) => {
                            if self.hs_pos < total {
                                self.hs_len = total;
                            } else {
                                match octolink::parse_ol_udp_reply(&self.hs_buf[..total], upstream.addr.ip()) {
                                    Ok(relay) if relay.port() != 0 => {
                                        self.relay_addr = Some(relay);
                                        self.state = UdpState::Active;
                                        metrics.octolink_conns.inc(1);
                                        while let Some((dst, data)) = self.pending.pop_front() {
                                            self.send_now(dst, &data, pkt_scratch, metrics);
                                        }
                                        return true;
                                    }
                                    _ => {
                                        metrics.socks_errors.inc(1);
                                        return false;
                                    }
                                }
                            }
                        }
                        Err(()) => {
                            metrics.socks_errors.inc(1);
                            return false;
                        }
                    }
                }
                UdpState::SocksGreetingWrite => {
                    if !self.flush_ctrl(metrics) {
                        return false;
                    }
                    if self.hs_pos < self.hs_len {
                        return true;
                    }
                    self.hs_pos = 0;
                    self.hs_len = 2;
                    self.state = UdpState::SocksGreetingRead;
                }
                UdpState::SocksGreetingRead => {
                    if !self.read_ctrl(metrics) {
                        return false;
                    }
                    if self.hs_pos < 2 {
                        return true;
                    }
                    if self.hs_buf[0] != socks5::VER {
                        metrics.socks_errors.inc(1);
                        return false;
                    }
                    match self.hs_buf[1] {
                        socks5::AUTH_NONE => {
                            let zero = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, 0));
                            self.hs_len = socks5::encode_request(
                                socks5::CMD_UDP_ASSOCIATE,
                                zero,
                                &mut self.hs_buf,
                            );
                            self.hs_pos = 0;
                            self.state = UdpState::SocksAssocWrite;
                        }
                        socks5::AUTH_USERPASS => {
                            let u = upstream.username.as_deref().unwrap_or("");
                            let p = upstream.password.as_deref().unwrap_or("");
                            match socks5::encode_userpass(u, p, &mut self.hs_buf) {
                                Ok(n) => {
                                    self.hs_len = n;
                                    self.hs_pos = 0;
                                    self.state = UdpState::SocksAuthWrite;
                                }
                                Err(_) => {
                                    metrics.socks_errors.inc(1);
                                    return false;
                                }
                            }
                        }
                        _ => {
                            metrics.socks_errors.inc(1);
                            return false;
                        }
                    }
                }
                UdpState::SocksAuthWrite => {
                    if !self.flush_ctrl(metrics) {
                        return false;
                    }
                    if self.hs_pos < self.hs_len {
                        return true;
                    }
                    self.hs_pos = 0;
                    self.hs_len = 2;
                    self.state = UdpState::SocksAuthRead;
                }
                UdpState::SocksAuthRead => {
                    if !self.read_ctrl(metrics) {
                        return false;
                    }
                    if self.hs_pos < 2 {
                        return true;
                    }
                    if self.hs_buf[1] != 0x00 {
                        metrics.socks_errors.inc(1);
                        return false;
                    }
                    let zero = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, 0));
                    self.hs_len =
                        socks5::encode_request(socks5::CMD_UDP_ASSOCIATE, zero, &mut self.hs_buf);
                    self.hs_pos = 0;
                    self.state = UdpState::SocksAssocWrite;
                }
                UdpState::SocksAssocWrite => {
                    if !self.flush_ctrl(metrics) {
                        return false;
                    }
                    if self.hs_pos < self.hs_len {
                        return true;
                    }
                    self.hs_pos = 0;
                    self.hs_len = 4;
                    self.state = UdpState::SocksAssocRead;
                }
                UdpState::SocksAssocRead => {
                    if !self.read_ctrl(metrics) {
                        return false;
                    }
                    if self.hs_pos < self.hs_len {
                        return true;
                    }
                    match socks5::reply_expected_len(&self.hs_buf[..self.hs_pos]) {
                        Ok(None) => self.hs_len = 5,
                        Ok(Some(total)) => {
                            if total > self.hs_buf.len() {
                                metrics.socks_errors.inc(1);
                                return false;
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
                                        self.state = UdpState::Active;
                                        // Flush queued initial packets!
                                        while let Some((dst, data)) = self.pending.pop_front() {
                                            self.send_now(dst, &data, pkt_scratch, metrics);
                                        }
                                        return true;
                                    }
                                    _ => {
                                        metrics.socks_errors.inc(1);
                                        return false;
                                    }
                                }
                            }
                        }
                        Err(_) => {
                            metrics.socks_errors.inc(1);
                            return false;
                        }
                    }
                }
                UdpState::Active => return true,
            }
        }
    }

    /// Drain incoming UDP replies from upstream relay socket and deliver transparently to client.
    pub fn on_relay_readable(
        &mut self,
        reply_cache: &mut UdpReplyCache,
        pkt_scratch: &mut [u8],
        metrics: &Metrics,
        now_sec: u64,
    ) -> bool {
        self.last_activity_sec = now_sec;
        for _ in 0..32 {
            match sys::recvfrom_addr(self.relay_fd, pkt_scratch) {
                Ok(Some((n, src_addr))) => {
                    let (spoof_src, payload_range) = if self.direct {
                        (src_addr, 0..n)
                    } else {
                        match socks5::unpack_udp(&pkt_scratch[..n]) {
                            Some((remote_src, payload)) => {
                                let off = n - payload.len();
                                (remote_src, off..n)
                            }
                            None => continue,
                        }
                    };
                    if spoof_src.port() != 53 {
                        self.dns_only = false;
                    }
                    let payload = &pkt_scratch[payload_range];
                    if let Some(reply_fd) = reply_cache.get_or_create(spoof_src) {
                        if sys::sendto_addr(reply_fd, payload, self.client_addr).is_ok() {
                            metrics.bytes_u2c.inc(payload.len() as u64);
                            metrics.copied_bytes.inc(payload.len() as u64);
                        }
                    }
                }
                Ok(None) => break,
                Err(_) => return false,
            }
        }
        true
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

    pub fn close(self) {
        if self.ctrl_fd >= 0 {
            sys::close_fd(self.ctrl_fd);
        }
        sys::close_fd(self.relay_fd);
    }
}
