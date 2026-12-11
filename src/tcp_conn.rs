//! Zero-copy Linux `splice(2)` bidirectional TCP engine (v0.2 — Zero-`epoll_ctl` `EPOLLET`).
//!
//! v0.2 Kernel Optimizations:
//!   - Both `client_fd` and `upstream_fd` are registered ONCE with
//!     `EPOLLIN | EPOLLOUT | EPOLLRDHUP | EPOLLET` — ZERO `epoll_ctl(MOD)` syscalls
//!     during the entire connection lifetime!
//!   - Eliminates Level-Triggered `EPOLLRDHUP` spin-loops completely!
//!   - Explicit `(c_read, c_write, u_read, u_write)` readiness tracking ensures
//!     zero missed wakeups: readiness bits are cleared ONLY on `EAGAIN`.
//!   - If the 512 KB fairness budget is hit while still ready, returns `Step::Reschedule`
//!     so the worker yields fairly to other connections and resumes immediately.

use std::net::SocketAddr;

use crate::config::{RelayMode, Socks5Upstream};
use crate::metrics::Metrics;
use crate::pipe_pool::{Pipe, PipePool};
use crate::socks5;
use crate::sys::{
    self, EAGAIN, EINTR, EINVAL, EPOLLERR, EPOLLHUP, EPOLLIN, EPOLLOUT, EPOLLRDHUP,
};

const FAIRNESS_BUDGET: usize = 512 * 1024;
const SPLICE_CHUNK: usize = 256 * 1024;
const EARLY_DATA_MAX: usize = 4096;
const AUTO_SPLICE_CHUNK_THRESHOLD: usize = 16 * 1024;
const AUTO_SPLICE_STREAM_THRESHOLD: u32 = 64 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Step {
    Keep,
    Reschedule,
    Close,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TcpState {
    ConnectingUpstream,
    // 0-RTT pipelined SOCKS5 (+ optional client early-data piggyback)
    PipelinedWrite,
    PipelinedMethodRead,
    PipelinedAuthRead,
    // Sequential RFC 1928/1929 fallback (--no-pipeline)
    SocksGreetingWrite,
    SocksGreetingRead,
    SocksAuthWrite,
    SocksAuthRead,
    SocksConnectWrite,
    SocksConnectRead,
    Relaying,
}

pub struct HalfDir {
    pub pipe: Option<Pipe>,
    pub buffered: usize,
    // Small fallback/copy-mode overflow buffer (allocated ONLY when EAGAIN hits in Copy mode)
    pub copy_buf: Vec<u8>,
    pub copy_pos: usize,
    pub copy_stream_bytes: u32,
    pub use_splice: bool,
    pub eof_in: bool,
    pub shut_out: bool,
}

impl HalfDir {
    #[inline]
    pub fn new(start_splice: bool) -> Self {
        Self {
            pipe: None,
            buffered: 0,
            copy_buf: Vec::new(),
            copy_pos: 0,
            copy_stream_bytes: 0,
            use_splice: start_splice,
            eof_in: false,
            shut_out: false,
        }
    }

    #[inline]
    pub fn has_pending(&self) -> bool {
        self.buffered > 0 || self.copy_pos < self.copy_buf.len()
    }

    #[inline]
    pub fn is_done(&self) -> bool {
        self.eof_in && !self.has_pending() && self.shut_out
    }

    pub fn cleanup(&mut self, pool: &mut PipePool, metrics: &Metrics) {
        if let Some(p) = self.pipe.take() {
            if self.buffered == 0 {
                pool.release_clean(p);
            } else {
                pool.discard_dirty(p, metrics);
                self.buffered = 0;
            }
        }
    }
}

pub struct TcpConn {
    pub client_fd: i32,
    pub upstream_fd: i32,
    pub orig_dst: SocketAddr,
    pub direct: bool,
    pub state: TcpState,
    // Edge-triggered readiness state (cleared ONLY on EAGAIN!)
    pub c_read: bool,
    pub c_write: bool,
    pub u_read: bool,
    pub u_write: bool,
    pub c2u: HalfDir,
    pub u2c: HalfDir,
    pub last_activity_sec: u64,
    hs_buf: [u8; 520],
    hs_pos: usize,
    hs_len: usize,
}

impl TcpConn {
    pub fn new(
        client_fd: i32,
        upstream_fd: i32,
        orig_dst: SocketAddr,
        direct: bool,
        connected_immediately: bool,
        relay_mode: RelayMode,
        now_sec: u64,
    ) -> Self {
        let start_splice = relay_mode == RelayMode::Splice;
        Self {
            client_fd,
            upstream_fd,
            orig_dst,
            direct,
            state: if connected_immediately {
                if direct {
                    TcpState::Relaying
                } else {
                    TcpState::ConnectingUpstream
                }
            } else {
                TcpState::ConnectingUpstream
            },
            c_read: true,
            c_write: true,
            u_read: connected_immediately,
            u_write: connected_immediately,
            c2u: HalfDir::new(start_splice),
            u2c: HalfDir::new(start_splice),
            last_activity_sec: now_sec,
            hs_buf: [0u8; 520],
            hs_pos: 0,
            hs_len: 0,
        }
    }

    /// Kickstart SOCKS5 handshake immediately if `connect()` completed synchronously.
    #[allow(clippy::too_many_arguments)]
    pub fn kickstart(
        &mut self,
        upstream_cfg: Option<&Socks5Upstream>,
        relay_mode: RelayMode,
        pipeline: bool,
        client_quickack: bool,
        pool: &mut PipePool,
        scratch: &mut [u8],
        metrics: &Metrics,
    ) -> Step {
        if self.state == TcpState::ConnectingUpstream && self.u_write {
            if !self.advance_handshake(upstream_cfg, pipeline, scratch, metrics) {
                return Step::Close;
            }
        }
        if self.state == TcpState::Relaying {
            return self.drive_relay(relay_mode, client_quickack, pool, scratch, metrics);
        }
        Step::Keep
    }

    /// Handle an edge-triggered epoll event on either client or upstream fd.
    #[allow(clippy::too_many_arguments)]
    pub fn on_event(
        &mut self,
        is_client: bool,
        events: u32,
        upstream_cfg: Option<&Socks5Upstream>,
        relay_mode: RelayMode,
        pipeline: bool,
        client_quickack: bool,
        pool: &mut PipePool,
        scratch: &mut [u8],
        metrics: &Metrics,
        now_sec: u64,
    ) -> Step {
        self.last_activity_sec = now_sec;

        if (events & EPOLLERR) != 0 {
            if self.state != TcpState::Relaying {
                metrics.socks_errors.inc(1);
            }
            return Step::Close;
        }

        if is_client {
            if (events & (EPOLLIN | EPOLLRDHUP | EPOLLHUP)) != 0 {
                self.c_read = true;
            }
            if (events & EPOLLOUT) != 0 {
                self.c_write = true;
            }
            if self.state != TcpState::Relaying {
                return if (events & EPOLLHUP) != 0 {
                    Step::Close
                } else {
                    Step::Keep
                };
            }
        } else {
            if (events & (EPOLLIN | EPOLLRDHUP | EPOLLHUP)) != 0 {
                self.u_read = true;
            }
            if (events & EPOLLOUT) != 0 {
                self.u_write = true;
            }
        }

        if self.state != TcpState::Relaying {
            if !self.advance_handshake(upstream_cfg, pipeline, scratch, metrics) {
                return Step::Close;
            }
            if self.state != TcpState::Relaying {
                return Step::Keep;
            }
            if !self.c2u.eof_in {
                self.c_read = true;
            }
            self.c_write = true;
            self.u_read = true;
            self.u_write = true;
        }

        self.drive_relay(relay_mode, client_quickack, pool, scratch, metrics)
    }

    /// Resume a connection that hit `FAIRNESS_BUDGET` on the previous tick.
    #[inline]
    pub fn on_reschedule(
        &mut self,
        relay_mode: RelayMode,
        client_quickack: bool,
        pool: &mut PipePool,
        scratch: &mut [u8],
        metrics: &Metrics,
        now_sec: u64,
    ) -> Step {
        self.last_activity_sec = now_sec;
        if self.state != TcpState::Relaying {
            return Step::Keep;
        }
        self.drive_relay(relay_mode, client_quickack, pool, scratch, metrics)
    }

    fn drive_relay(
        &mut self,
        relay_mode: RelayMode,
        client_quickack: bool,
        pool: &mut PipePool,
        scratch: &mut [u8],
        metrics: &Metrics,
    ) -> Step {
        let mut need_resched = false;
        let auto_promote = relay_mode == RelayMode::Auto;

        // Propagate any early EOF observed during 0-RTT early-data read once handshake succeeded
        if self.c2u.eof_in && !self.c2u.has_pending() && !self.c2u.shut_out {
            sys::shutdown_wr(self.upstream_fd);
            self.c2u.shut_out = true;
        }

        // Direction 1: client -> upstream
        if self.u_write && (self.c2u.has_pending() || (self.c_read && !self.c2u.eof_in)) {
            let use_splice = match relay_mode {
                RelayMode::Splice => true,
                RelayMode::Copy => false,
                RelayMode::Auto => self.c2u.use_splice,
            };
            let res = if use_splice {
                pump_direction(
                    self.client_fd,
                    self.upstream_fd,
                    &mut self.c2u,
                    &mut self.c_read,
                    &mut self.u_write,
                    true,
                    pool,
                    scratch,
                    metrics,
                )
            } else {
                pump_copy_direct(
                    self.client_fd,
                    self.upstream_fd,
                    &mut self.c2u,
                    &mut self.c_read,
                    &mut self.u_write,
                    true,
                    auto_promote,
                    scratch,
                    metrics,
                )
            };
            match res {
                PumpResult::Ok => {
                    if client_quickack && !self.c2u.eof_in {
                        sys::set_tcp_quickack(self.client_fd);
                    }
                }
                PumpResult::BudgetHit => {
                    if client_quickack && !self.c2u.eof_in {
                        sys::set_tcp_quickack(self.client_fd);
                    }
                    need_resched = true;
                }
                PumpResult::Error => return Step::Close,
            }
        }

        // Direction 2: upstream -> client
        if self.c_write && (self.u2c.has_pending() || (self.u_read && !self.u2c.eof_in)) {
            let use_splice = match relay_mode {
                RelayMode::Splice => true,
                RelayMode::Copy => false,
                RelayMode::Auto => self.u2c.use_splice,
            };
            let res = if use_splice {
                pump_direction(
                    self.upstream_fd,
                    self.client_fd,
                    &mut self.u2c,
                    &mut self.u_read,
                    &mut self.c_write,
                    false,
                    pool,
                    scratch,
                    metrics,
                )
            } else {
                pump_copy_direct(
                    self.upstream_fd,
                    self.client_fd,
                    &mut self.u2c,
                    &mut self.u_read,
                    &mut self.c_write,
                    false,
                    auto_promote,
                    scratch,
                    metrics,
                )
            };
            match res {
                PumpResult::Ok => {
                    if client_quickack && !self.c2u.eof_in {
                        sys::set_tcp_quickack(self.client_fd);
                    }
                }
                PumpResult::BudgetHit => {
                    if client_quickack && !self.c2u.eof_in {
                        sys::set_tcp_quickack(self.client_fd);
                    }
                    need_resched = true;
                }
                PumpResult::Error => return Step::Close,
            }
        }

        if self.c2u.is_done() && self.u2c.is_done() {
            Step::Close
        } else if need_resched {
            Step::Reschedule
        } else {
            Step::Keep
        }
    }

    fn advance_handshake(
        &mut self,
        upstream_cfg: Option<&Socks5Upstream>,
        pipeline: bool,
        scratch: &mut [u8],
        metrics: &Metrics,
    ) -> bool {
        loop {
            match self.state {
                TcpState::ConnectingUpstream => {
                    if !self.u_write {
                        return true;
                    }
                    let err = sys::get_so_error(self.upstream_fd);
                    if err != 0 {
                        metrics.socks_errors.inc(1);
                        return false;
                    }
                    if self.direct {
                        self.state = TcpState::Relaying;
                        return true;
                    }
                    let has_auth = upstream_cfg.and_then(|u| u.username.as_ref()).is_some();
                    if pipeline {
                        if !self.begin_pipelined_write(upstream_cfg, has_auth, scratch, metrics) {
                            return false;
                        }
                        if self.state == TcpState::PipelinedWrite {
                            return true;
                        }
                        continue;
                    }
                    self.hs_len = socks5::encode_greeting(has_auth, &mut self.hs_buf);
                    self.hs_pos = 0;
                    self.state = TcpState::SocksGreetingWrite;
                }
                TcpState::PipelinedWrite => {
                    if !self.flush_pipeline_tail(metrics) {
                        return false;
                    }
                    if self.c2u.copy_pos < self.c2u.copy_buf.len() {
                        return true;
                    }
                    self.c2u.copy_buf.clear();
                    self.c2u.copy_pos = 0;
                    self.hs_pos = 0;
                    self.hs_len = 2;
                    self.u_read = true;
                    self.state = TcpState::PipelinedMethodRead;
                }
                TcpState::PipelinedMethodRead => {
                    if !self.fill_hs_read(metrics) {
                        return false;
                    }
                    if self.hs_pos < 2 {
                        return true;
                    }
                    let has_auth = upstream_cfg.and_then(|u| u.username.as_ref()).is_some();
                    let expected = if has_auth {
                        socks5::AUTH_USERPASS
                    } else {
                        socks5::AUTH_NONE
                    };
                    if self.hs_buf[0] != socks5::VER || self.hs_buf[1] != expected {
                        metrics.socks_errors.inc(1);
                        return false;
                    }
                    self.hs_pos = 0;
                    if has_auth {
                        self.hs_len = 2;
                        self.state = TcpState::PipelinedAuthRead;
                    } else {
                        self.hs_len = 4;
                        self.state = TcpState::SocksConnectRead;
                    }
                }
                TcpState::PipelinedAuthRead => {
                    if !self.fill_hs_read(metrics) {
                        return false;
                    }
                    if self.hs_pos < 2 {
                        return true;
                    }
                    if self.hs_buf[1] != 0x00 {
                        metrics.socks_errors.inc(1);
                        return false;
                    }
                    self.hs_pos = 0;
                    self.hs_len = 4;
                    self.state = TcpState::SocksConnectRead;
                }
                TcpState::SocksGreetingWrite => {
                    if !self.flush_hs_write(metrics) {
                        return false;
                    }
                    if self.hs_pos < self.hs_len {
                        return true;
                    }
                    self.hs_pos = 0;
                    self.hs_len = 2;
                    self.u_read = true;
                    self.state = TcpState::SocksGreetingRead;
                }
                TcpState::SocksGreetingRead => {
                    if !self.fill_hs_read(metrics) {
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
                            self.hs_len = socks5::encode_request(
                                socks5::CMD_CONNECT,
                                self.orig_dst,
                                &mut self.hs_buf,
                            );
                            self.hs_pos = 0;
                            self.state = TcpState::SocksConnectWrite;
                        }
                        socks5::AUTH_USERPASS => {
                            let Some(up) = upstream_cfg else {
                                metrics.socks_errors.inc(1);
                                return false;
                            };
                            let user = up.username.as_deref().unwrap_or("");
                            let pass = up.password.as_deref().unwrap_or("");
                            match socks5::encode_userpass(user, pass, &mut self.hs_buf) {
                                Ok(n) => {
                                    self.hs_len = n;
                                    self.hs_pos = 0;
                                    self.state = TcpState::SocksAuthWrite;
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
                TcpState::SocksAuthWrite => {
                    if !self.flush_hs_write(metrics) {
                        return false;
                    }
                    if self.hs_pos < self.hs_len {
                        return true;
                    }
                    self.hs_pos = 0;
                    self.hs_len = 2;
                    self.u_read = true;
                    self.state = TcpState::SocksAuthRead;
                }
                TcpState::SocksAuthRead => {
                    if !self.fill_hs_read(metrics) {
                        return false;
                    }
                    if self.hs_pos < 2 {
                        return true;
                    }
                    if self.hs_buf[1] != 0x00 {
                        metrics.socks_errors.inc(1);
                        return false;
                    }
                    self.hs_len = socks5::encode_request(
                        socks5::CMD_CONNECT,
                        self.orig_dst,
                        &mut self.hs_buf,
                    );
                    self.hs_pos = 0;
                    self.state = TcpState::SocksConnectWrite;
                }
                TcpState::SocksConnectWrite => {
                    if !self.flush_hs_write(metrics) {
                        return false;
                    }
                    if self.hs_pos < self.hs_len {
                        return true;
                    }
                    self.hs_pos = 0;
                    self.hs_len = 4;
                    self.u_read = true;
                    self.state = TcpState::SocksConnectRead;
                }
                TcpState::SocksConnectRead => {
                    if !self.fill_hs_read(metrics) {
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
                                self.state = TcpState::Relaying;
                                return true;
                            }
                        }
                        Err(_) => {
                            metrics.socks_errors.inc(1);
                            return false;
                        }
                    }
                }
                TcpState::Relaying => return true,
            }
        }
    }

    /// Build and blast 0-RTT pipelined `[Greeting | (UserPass) | CONNECT | early client data]`
    /// in ONE single non-blocking `send()` call using worker's L1-hot `scratch` buffer.
    fn begin_pipelined_write(
        &mut self,
        upstream_cfg: Option<&Socks5Upstream>,
        has_auth: bool,
        scratch: &mut [u8],
        metrics: &Metrics,
    ) -> bool {
        let mut off = socks5::encode_greeting_strict(has_auth, scratch);
        if has_auth {
            let Some(up) = upstream_cfg else {
                metrics.socks_errors.inc(1);
                return false;
            };
            let user = up.username.as_deref().unwrap_or("");
            let pass = up.password.as_deref().unwrap_or("");
            match socks5::encode_userpass(user, pass, &mut scratch[off..]) {
                Ok(n) => off += n,
                Err(_) => {
                    metrics.socks_errors.inc(1);
                    return false;
                }
            }
        }
        off += socks5::encode_request(socks5::CMD_CONNECT, self.orig_dst, &mut scratch[off..]);

        // Piggyback already-buffered client early data (e.g. TLS ClientHello / HTTP GET)
        // without blocking server-speaks-first protocols (SSH/SMTP -> EAGAIN => 0 bytes).
        if self.c_read && !self.c2u.eof_in {
            let max_end = (off + EARLY_DATA_MAX).min(scratch.len());
            match sys::recv_nonblock(self.client_fd, &mut scratch[off..max_end]) {
                Ok(0) => {
                    self.c2u.eof_in = true;
                    self.c_read = false;
                }
                Ok(n) => {
                    off += n;
                    self.c2u.copy_stream_bytes = self.c2u.copy_stream_bytes.saturating_add(n as u32);
                    metrics.tcp_early_bytes.inc(n as u64);
                    record_bytes(true, n as u64, false, metrics);
                }
                Err(EAGAIN) => {
                    self.c_read = false;
                }
                Err(EINTR) => {}
                Err(_) => return false,
            }
        }

        metrics.tcp_pipelined.inc(1);

        let mut sent = 0usize;
        while sent < off {
            match sys::send_nonblock(self.upstream_fd, &scratch[sent..off]) {
                Ok(0) => {
                    metrics.socks_errors.inc(1);
                    return false;
                }
                Ok(w) => sent += w,
                Err(EINTR) => continue,
                Err(EAGAIN) => {
                    self.u_write = false;
                    self.c2u.copy_buf.clear();
                    self.c2u.copy_buf.extend_from_slice(&scratch[sent..off]);
                    self.c2u.copy_pos = 0;
                    self.state = TcpState::PipelinedWrite;
                    return true;
                }
                Err(_) => {
                    metrics.socks_errors.inc(1);
                    return false;
                }
            }
        }

        self.hs_pos = 0;
        self.hs_len = 2;
        self.u_read = true;
        self.state = TcpState::PipelinedMethodRead;
        true
    }

    fn flush_pipeline_tail(&mut self, metrics: &Metrics) -> bool {
        while self.c2u.copy_pos < self.c2u.copy_buf.len() {
            match sys::send_nonblock(self.upstream_fd, &self.c2u.copy_buf[self.c2u.copy_pos..]) {
                Ok(0) => {
                    metrics.socks_errors.inc(1);
                    return false;
                }
                Ok(w) => self.c2u.copy_pos += w,
                Err(EINTR) => continue,
                Err(EAGAIN) => {
                    self.u_write = false;
                    return true;
                }
                Err(_) => {
                    metrics.socks_errors.inc(1);
                    return false;
                }
            }
        }
        true
    }

    fn flush_hs_write(&mut self, metrics: &Metrics) -> bool {
        while self.hs_pos < self.hs_len {
            match sys::send_nonblock(self.upstream_fd, &self.hs_buf[self.hs_pos..self.hs_len]) {
                Ok(0) => {
                    metrics.socks_errors.inc(1);
                    return false;
                }
                Ok(n) => self.hs_pos += n,
                Err(EINTR) => continue,
                Err(EAGAIN) => {
                    self.u_write = false;
                    return true;
                }
                Err(_) => {
                    metrics.socks_errors.inc(1);
                    return false;
                }
            }
        }
        true
    }

    fn fill_hs_read(&mut self, metrics: &Metrics) -> bool {
        while self.hs_pos < self.hs_len {
            match sys::recv_nonblock(self.upstream_fd, &mut self.hs_buf[self.hs_pos..self.hs_len]) {
                Ok(0) => {
                    metrics.socks_errors.inc(1);
                    return false;
                }
                Ok(n) => self.hs_pos += n,
                Err(EINTR) => continue,
                Err(EAGAIN) => {
                    self.u_read = false;
                    return true;
                }
                Err(_) => {
                    metrics.socks_errors.inc(1);
                    return false;
                }
            }
        }
        true
    }

    #[inline]
    pub fn is_half_closed(&self) -> bool {
        self.c2u.eof_in || self.u2c.eof_in
    }

    pub fn close(mut self, pool: &mut PipePool, metrics: &Metrics) {
        self.c2u.cleanup(pool, metrics);
        self.u2c.cleanup(pool, metrics);
        // Closing un-duplicated sockets automatically removes them from epoll on Linux (0 extra syscalls)
        sys::close_fd(self.client_fd);
        sys::close_fd(self.upstream_fd);
    }
}

enum PumpResult {
    Ok,
    BudgetHit,
    Error,
}

#[allow(clippy::too_many_arguments)]
fn drain_pipe(
    out_fd: i32,
    dir: &mut HalfDir,
    out_writable: &mut bool,
    is_c2u: bool,
    pool: &mut PipePool,
    metrics: &Metrics,
) -> bool {
    let Some(pipe) = dir.pipe else {
        return true;
    };
    let mut moved = 0u64;
    while dir.buffered > 0 {
        match sys::splice_nonblock(pipe.rd, out_fd, dir.buffered) {
            Ok(0) => return false,
            Ok(n) => {
                dir.buffered -= n;
                moved += n as u64;
            }
            Err(EINTR) => continue,
            Err(EAGAIN) => {
                *out_writable = false;
                break;
            }
            Err(_) => {
                if moved > 0 {
                    record_bytes(is_c2u, moved, true, metrics);
                }
                return false;
            }
        }
    }
    if moved > 0 {
        record_bytes(is_c2u, moved, true, metrics);
    }
    if dir.buffered == 0 {
        if let Some(p) = dir.pipe.take() {
            pool.release_clean(p);
        }
        if dir.eof_in && !dir.shut_out {
            sys::shutdown_wr(out_fd);
            dir.shut_out = true;
        }
    }
    true
}

#[allow(clippy::too_many_arguments)]
fn pump_direction(
    in_fd: i32,
    out_fd: i32,
    dir: &mut HalfDir,
    in_readable: &mut bool,
    out_writable: &mut bool,
    is_c2u: bool,
    pool: &mut PipePool,
    scratch: &mut [u8],
    metrics: &Metrics,
) -> PumpResult {
    // Drain any fallback copy_buf bytes first to preserve strict FIFO ordering
    if dir.copy_pos < dir.copy_buf.len() {
        let mut drained = 0u64;
        while dir.copy_pos < dir.copy_buf.len() {
            match sys::send_nonblock(out_fd, &dir.copy_buf[dir.copy_pos..]) {
                Ok(0) => {
                    if drained > 0 {
                        record_bytes(is_c2u, drained, false, metrics);
                    }
                    return PumpResult::Error;
                }
                Ok(w) => {
                    dir.copy_pos += w;
                    drained += w as u64;
                }
                Err(EINTR) => continue,
                Err(EAGAIN) => {
                    *out_writable = false;
                    if drained > 0 {
                        record_bytes(is_c2u, drained, false, metrics);
                    }
                    return PumpResult::Ok;
                }
                Err(_) => {
                    if drained > 0 {
                        record_bytes(is_c2u, drained, false, metrics);
                    }
                    return PumpResult::Error;
                }
            }
        }
        if drained > 0 {
            record_bytes(is_c2u, drained, false, metrics);
        }
        dir.copy_buf.clear();
        dir.copy_pos = 0;
        if dir.buffered == 0 && dir.eof_in && !dir.shut_out {
            sys::shutdown_wr(out_fd);
            dir.shut_out = true;
        }
    }

    if dir.buffered > 0 {
        if !drain_pipe(out_fd, dir, out_writable, is_c2u, pool, metrics) {
            return PumpResult::Error;
        }
        // Drain any fallback copy_buf bytes first to preserve strict FIFO ordering
    if dir.copy_pos < dir.copy_buf.len() {
        let mut drained = 0u64;
        while dir.copy_pos < dir.copy_buf.len() {
            match sys::send_nonblock(out_fd, &dir.copy_buf[dir.copy_pos..]) {
                Ok(0) => {
                    if drained > 0 {
                        record_bytes(is_c2u, drained, false, metrics);
                    }
                    return PumpResult::Error;
                }
                Ok(w) => {
                    dir.copy_pos += w;
                    drained += w as u64;
                }
                Err(EINTR) => continue,
                Err(EAGAIN) => {
                    *out_writable = false;
                    if drained > 0 {
                        record_bytes(is_c2u, drained, false, metrics);
                    }
                    return PumpResult::Ok;
                }
                Err(_) => {
                    if drained > 0 {
                        record_bytes(is_c2u, drained, false, metrics);
                    }
                    return PumpResult::Error;
                }
            }
        }
        if drained > 0 {
            record_bytes(is_c2u, drained, false, metrics);
        }
        dir.copy_buf.clear();
        dir.copy_pos = 0;
        if dir.buffered == 0 && dir.eof_in && !dir.shut_out {
            sys::shutdown_wr(out_fd);
            dir.shut_out = true;
        }
    }

    if dir.buffered > 0 {
            return PumpResult::Ok;
        }
    }

    let mut budget = FAIRNESS_BUDGET;
    let mut spliced_total = 0u64;

    while budget > 0 && !dir.eof_in && *in_readable && *out_writable {
        let pipe = match dir.pipe {
            Some(p) => p,
            None => match pool.acquire(metrics) {
                Ok(p) => {
                    dir.pipe = Some(p);
                    p
                }
                Err(_) => {
                    return pump_copy_direct(
                        in_fd,
                        out_fd,
                        dir,
                        in_readable,
                        out_writable,
                        is_c2u,
                        false,
                        scratch,
                        metrics,
                    );
                }
            },
        };

        let chunk = budget.min(SPLICE_CHUNK);
        match sys::splice_nonblock(in_fd, pipe.wr, chunk) {
            Ok(0) => {
                dir.eof_in = true;
                *in_readable = false;
                break;
            }
            Ok(n) => {
                dir.buffered += n;
                budget = budget.saturating_sub(n);

                while dir.buffered > 0 {
                    match sys::splice_nonblock(pipe.rd, out_fd, dir.buffered) {
                        Ok(0) => {
                            if spliced_total > 0 {
                                record_bytes(is_c2u, spliced_total, true, metrics);
                            }
                            return PumpResult::Error;
                        }
                        Ok(w) => {
                            dir.buffered -= w;
                            spliced_total += w as u64;
                        }
                        Err(EINTR) => continue,
                        Err(EAGAIN) => {
                            *out_writable = false;
                            if spliced_total > 0 {
                                record_bytes(is_c2u, spliced_total, true, metrics);
                            }
                            return PumpResult::Ok;
                        }
                        Err(_) => {
                            if spliced_total > 0 {
                                record_bytes(is_c2u, spliced_total, true, metrics);
                            }
                            return PumpResult::Error;
                        }
                    }
                }
            }
            Err(EINTR) => continue,
            Err(EAGAIN) => {
                *in_readable = false;
                break;
            }
            Err(EINVAL) => {
                if dir.buffered == 0 {
                    if let Some(p) = dir.pipe.take() {
                        pool.release_clean(p);
                    }
                }
                if spliced_total > 0 {
                    record_bytes(is_c2u, spliced_total, true, metrics);
                }
                return pump_copy_direct(
                    in_fd,
                    out_fd,
                    dir,
                    in_readable,
                    out_writable,
                    is_c2u,
                    false,
                    scratch,
                    metrics,
                );
            }
            Err(_) => {
                if spliced_total > 0 {
                    record_bytes(is_c2u, spliced_total, true, metrics);
                }
                return PumpResult::Error;
            }
        }
    }

    if spliced_total > 0 {
        record_bytes(is_c2u, spliced_total, true, metrics);
    }

    if dir.buffered == 0 {
        if let Some(p) = dir.pipe.take() {
            pool.release_clean(p);
        }
        if dir.eof_in && !dir.shut_out {
            sys::shutdown_wr(out_fd);
            dir.shut_out = true;
        }
    }

    if budget == 0 && !dir.eof_in && *in_readable && *out_writable {
        PumpResult::BudgetHit
    } else {
        PumpResult::Ok
    }
}

/// Ultra-fast zero-pipe `recv -> send` pump using worker's L1-hot 64KB scratch buffer.
/// Eliminates pipe mutexes & `struct page` refcounts on small/interactive 1KB-16KB VPN packets!
#[allow(clippy::too_many_arguments)]
fn pump_copy_direct(
    in_fd: i32,
    out_fd: i32,
    dir: &mut HalfDir,
    in_readable: &mut bool,
    out_writable: &mut bool,
    is_c2u: bool,
    auto_promote: bool,
    scratch: &mut [u8],
    metrics: &Metrics,
) -> PumpResult {
    let mut moved_total = 0u64;

    // 1. Drain any overflow bytes from a previous EAGAIN
    while dir.copy_pos < dir.copy_buf.len() {
        match sys::send_nonblock(out_fd, &dir.copy_buf[dir.copy_pos..]) {
            Ok(0) => {
                if moved_total > 0 {
                    record_bytes(is_c2u, moved_total, false, metrics);
                }
                return PumpResult::Error;
            }
            Ok(w) => {
                dir.copy_pos += w;
                moved_total += w as u64;
            }
            Err(EINTR) => continue,
            Err(EAGAIN) => {
                *out_writable = false;
                if moved_total > 0 {
                    record_bytes(is_c2u, moved_total, false, metrics);
                }
                return PumpResult::Ok;
            }
            Err(_) => {
                if moved_total > 0 {
                    record_bytes(is_c2u, moved_total, false, metrics);
                }
                return PumpResult::Error;
            }
        }
    }
    if !dir.copy_buf.is_empty() {
        dir.copy_buf.clear();
        dir.copy_pos = 0;
    }

    // 2. Direct recv -> send loop up to FAIRNESS_BUDGET
    let mut budget = FAIRNESS_BUDGET;
    while budget > 0 && !dir.eof_in && *in_readable && *out_writable {
        let want = budget.min(scratch.len());
        match sys::recv_nonblock(in_fd, &mut scratch[..want]) {
            Ok(0) => {
                dir.eof_in = true;
                *in_readable = false;
                break;
            }
            Ok(n) => {
                budget = budget.saturating_sub(n);
                dir.copy_stream_bytes = dir.copy_stream_bytes.saturating_add(n as u32);
                if auto_promote
                    && !dir.use_splice
                    && (n >= AUTO_SPLICE_CHUNK_THRESHOLD
                        || dir.copy_stream_bytes >= AUTO_SPLICE_STREAM_THRESHOLD)
                {
                    dir.use_splice = true;
                    metrics.tcp_promoted_splice.inc(1);
                }
                let mut off = 0usize;
                while off < n {
                    match sys::send_nonblock(out_fd, &scratch[off..n]) {
                        Ok(0) => {
                            if moved_total > 0 {
                                record_bytes(is_c2u, moved_total, false, metrics);
                            }
                            return PumpResult::Error;
                        }
                        Ok(w) => {
                            off += w;
                            moved_total += w as u64;
                        }
                        Err(EINTR) => continue,
                        Err(EAGAIN) => {
                            *out_writable = false;
                            dir.copy_buf.extend_from_slice(&scratch[off..n]);
                            dir.copy_pos = 0;
                            if moved_total > 0 {
                                record_bytes(is_c2u, moved_total, false, metrics);
                            }
                            return PumpResult::Ok;
                        }
                        Err(_) => {
                            if moved_total > 0 {
                                record_bytes(is_c2u, moved_total, false, metrics);
                            }
                            return PumpResult::Error;
                        }
                    }
                }
            }
            Err(EINTR) => continue,
            Err(EAGAIN) => {
                *in_readable = false;
                break;
            }
            Err(_) => {
                if moved_total > 0 {
                    record_bytes(is_c2u, moved_total, false, metrics);
                }
                return PumpResult::Error;
            }
        }
    }

    if moved_total > 0 {
        record_bytes(is_c2u, moved_total, false, metrics);
    }

    if !dir.has_pending() && dir.eof_in && !dir.shut_out {
        sys::shutdown_wr(out_fd);
        dir.shut_out = true;
    }

    if budget == 0 && !dir.eof_in && *in_readable && *out_writable {
        PumpResult::BudgetHit
    } else {
        PumpResult::Ok
    }
}

#[inline]
fn record_bytes(is_c2u: bool, bytes: u64, spliced: bool, metrics: &Metrics) {
    if is_c2u {
        metrics.bytes_c2u.inc(bytes);
    } else {
        metrics.bytes_u2c.inc(bytes);
    }
    if spliced {
        metrics.spliced_bytes.inc(bytes);
    } else {
        metrics.copied_bytes.inc(bytes);
    }
}
