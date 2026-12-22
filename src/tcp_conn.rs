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

use std::collections::VecDeque;
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::Ordering;

use crate::config::{RelayMode, Socks5Upstream};
use crate::metrics::Metrics;
use crate::octolink::{self, TrafficDna};
use crate::pipe_pool::{Pipe, PipePool};
use crate::socks5;
use crate::sys::{
    self, EAGAIN, EINTR, EINVAL, EPOLLERR, EPOLLHUP, EPOLLIN, EPOLLOUT, EPOLLRDHUP,
};
use crate::vip_valve::{
    VipValve, LOWAT_HYSTERESIS_BYTES, STAGE1_ACTIVE_BYTES, STAGE2_BULK_BYTES,
    VALVE_IDLE_PARK_SEC, VALVE_RECHECK_STEP_BYTES,
};

const FAIRNESS_BUDGET: usize = 512 * 1024;
const SPLICE_CHUNK: usize = 256 * 1024;
const EARLY_DATA_MAX: usize = 4096;
const AUTO_SPLICE_CHUNK_THRESHOLD: usize = 16 * 1024;
const AUTO_SPLICE_STREAM_THRESHOLD: u32 = 64 * 1024;

// Phase 3 RAM Split-TCP Absorption Cushion (bulk u2c downloads ONLY — 0 effect on gaming/DNS/chat!)
const CUSHION_ACTIVATE_BYTES: u64 = 256 * 1024;
const CUSHION_MAX_PER_FLOW: usize = 1024 * 1024; // 1 MB max per stalled bulk flow (prevents stale video bloat!)
const CUSHION_CHUNK_CAP: usize = 64 * 1024; // 64 KB coalesced chunks -> 45x fewer allocs & send() syscalls
const CUSHION_DRAIN_BURST: usize = 128 * 1024; // Smooth 128 KB/tick wakeup pacing -> protects ovpn DCO 1-SKB TCP slot!
const CUSHION_GLOBAL_MAX_BYTES: usize = 256 * 1024 * 1024; // 256 MB hard global RAM cap across all workers

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Step {
    Keep,
    Reschedule,
    Close,
    StandbyRetry,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TcpState {
    ConnectingUpstream,
    // OctoLink v1 (Direct 0-RTT OR Pre-Authed Standby Pool -> 2-byte [0x4F, 0x00] reply!)
    OctoLinkWrite,
    OctoLinkReplyRead,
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
    // Phase 3 RAM Split-TCP Absorption Cushion (chunked VecDeque, allocated ONLY on stalled bulk u2c!)
    pub cushion: VecDeque<Vec<u8>>,
    pub cushion_pos: usize,
    pub cushion_bytes: usize,
    pub total_bytes: u64,
    pub copy_stream_bytes: u32,
    pub use_splice: bool,
    pub bulk_lowat_applied: bool,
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
            cushion: VecDeque::new(),
            cushion_pos: 0,
            cushion_bytes: 0,
            total_bytes: 0,
            copy_stream_bytes: 0,
            use_splice: start_splice,
            bulk_lowat_applied: false,
            eof_in: false,
            shut_out: false,
        }
    }

    #[inline]
    pub fn has_pending(&self) -> bool {
        self.buffered > 0 || self.copy_pos < self.copy_buf.len() || self.cushion_bytes > 0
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
        if self.cushion_bytes > 0 {
            metrics.sub_cushion_bytes(self.cushion_bytes);
            self.cushion_bytes = 0;
        }
        self.cushion.clear();
        self.cushion_pos = 0;
    }
}

pub struct TcpConn {
    pub client_fd: i32,
    pub upstream_fd: i32,
    pub client_ip: IpAddr,
    pub orig_dst: SocketAddr,
    pub direct: bool,
    pub is_octolink: bool,
    pub used_standby: bool,
    pub dna_lane: TrafficDna,
    pub req_flags: u8,
    pub state: TcpState,
    // Edge-triggered readiness state (cleared ONLY on EAGAIN!)
    pub c_read: bool,
    pub c_write: bool,
    pub u_read: bool,
    pub u_write: bool,
    pub in_resched: bool,
    pub vip_stage: u8,
    pub applied_lowat: i32,
    pub next_valve_check_bytes: u64,
    pub c2u: HalfDir,
    pub u2c: HalfDir,
    pub created_sec: u64,
    pub last_activity_sec: u64,
    pub last_u2c_active_sec: u64,
    // Preserves client early data across a Standby socket retry until Hub confirms [0x4F, 0x00]
    early_saved: Vec<u8>,
    hs_buf: [u8; 520],
    hs_pos: usize,
    hs_len: usize,
}

impl TcpConn {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        client_fd: i32,
        upstream_fd: i32,
        client_ip: IpAddr,
        orig_dst: SocketAddr,
        direct: bool,
        is_octolink: bool,
        used_standby: bool,
        dna_lane: TrafficDna,
        req_flags: u8,
        connected_immediately: bool,
        relay_mode: RelayMode,
        initial_lowat: u32,
        now_sec: u64,
    ) -> Self {
        let start_splice = relay_mode == RelayMode::Splice;
        Self {
            client_fd,
            upstream_fd,
            client_ip,
            orig_dst,
            direct,
            is_octolink,
            used_standby,
            dna_lane,
            req_flags,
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
            in_resched: false,
            vip_stage: 0,
            applied_lowat: initial_lowat as i32,
            next_valve_check_bytes: STAGE1_ACTIVE_BYTES,
            c2u: HalfDir::new(start_splice),
            u2c: HalfDir::new(start_splice),
            created_sec: now_sec,
            last_activity_sec: now_sec,
            last_u2c_active_sec: now_sec,
            early_saved: Vec::new(),
            hs_buf: [0u8; 520],
            hs_pos: 0,
            hs_len: 0,
        }
    }

    /// True if this flow closed quickly (<=4s) with almost zero server data (<512B) -> RetryDetector signal!
    #[inline]
    pub fn was_short_failed(&self, now_sec: u64) -> bool {
        !self.direct
            && now_sec.saturating_sub(self.created_sec) <= 4
            && self.u2c.total_bytes < 512
            && (self.c2u.total_bytes > 0
                || self.c2u.copy_stream_bytes > 0
                || self.state != TcpState::Relaying)
    }

    /// Automatically release `VipValve` active/bulk slot on persistent HTTP/2 & TLS keep-alive
    /// sockets that have been silent (`0` download bytes) for `>= 5s` so background tabs never
    /// count against a user's active Speedtest or video download!
    #[inline]
    pub fn maybe_park_idle_vip(&mut self, now_sec: u64, vip_valve: &VipValve, metrics: &Metrics) {
        if self.vip_stage > 0 && now_sec.saturating_sub(self.last_u2c_active_sec) >= VALVE_IDLE_PARK_SEC {
            vip_valve.release(self.client_ip, self.vip_stage, metrics);
            self.vip_stage = 0;
        }
    }

    #[inline]
    fn sync_vip_lowat(&mut self, active_dl: u16, metrics: &Metrics) {
        let target = VipValve::recommended_lowat(active_dl, self.vip_stage);
        if (target - self.applied_lowat).abs() >= LOWAT_HYSTERESIS_BYTES {
            let prev = self.applied_lowat;
            self.applied_lowat = target;
            sys::set_tcp_notsent_lowat(self.client_fd, target);
            metrics.vip_valve_adjusts.inc(1);
            if active_dl >= 2 && target < prev {
                metrics.vip_multi_throttles.inc(1);
            }
        }
    }

    /// Kickstart SOCKS5 / OctoLink handshake immediately if `connect()` completed synchronously.
    #[allow(clippy::too_many_arguments)]
    pub fn kickstart(
        &mut self,
        upstream_cfg: Option<&Socks5Upstream>,
        relay_mode: RelayMode,
        pipeline: bool,
        client_quickack: bool,
        pool: &mut PipePool,
        vip_valve: &VipValve,
        scratch: &mut [u8],
        metrics: &Metrics,
    ) -> Step {
        if self.state == TcpState::ConnectingUpstream && self.u_write {
            match self.advance_handshake(upstream_cfg, pipeline, scratch, metrics) {
                HsOutcome::Ok => {}
                HsOutcome::Fail => return Step::Close,
                HsOutcome::StandbyRetry => return Step::StandbyRetry,
            }
        }
        if self.state == TcpState::Relaying {
            let now_sec = self.last_activity_sec;
            return self.drive_relay(relay_mode, client_quickack, pool, vip_valve, scratch, metrics, now_sec);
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
        vip_valve: &VipValve,
        scratch: &mut [u8],
        metrics: &Metrics,
        now_sec: u64,
    ) -> Step {
        self.last_activity_sec = now_sec;

        if (events & EPOLLERR) != 0 {
            if !is_client {
                if self.used_standby
                    && (self.state == TcpState::ConnectingUpstream
                        || (self.state == TcpState::OctoLinkReplyRead && self.hs_pos == 0))
                {
                    return Step::StandbyRetry;
                }
                if self.state != TcpState::Relaying {
                    metrics.socks_errors.inc(1);
                    return Step::Close;
                }
                // Upstream socket errored/reset during Relaying: drain any unread Recv-Q + buffered
                // u2c (copy_buf + 512KB pipe + 2MB RAM cushion) to client instead of truncating!
                self.u_read = true;
                self.u_write = false;
                self.c2u.eof_in = true;
                self.c2u.shut_out = true;
                self.c2u.cleanup(pool, metrics);
                self.c2u.copy_buf.clear();
                self.c2u.copy_pos = 0;
                return self.drive_relay(relay_mode, client_quickack, pool, vip_valve, scratch, metrics, now_sec);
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
            match self.advance_handshake(upstream_cfg, pipeline, scratch, metrics) {
                HsOutcome::Ok => {}
                HsOutcome::Fail => return Step::Close,
                HsOutcome::StandbyRetry => return Step::StandbyRetry,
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

        self.drive_relay(relay_mode, client_quickack, pool, vip_valve, scratch, metrics, now_sec)
    }

    /// Resume a connection that hit `FAIRNESS_BUDGET` on the previous tick.
    #[inline]
    pub fn on_reschedule(
        &mut self,
        relay_mode: RelayMode,
        client_quickack: bool,
        pool: &mut PipePool,
        vip_valve: &VipValve,
        scratch: &mut [u8],
        metrics: &Metrics,
        now_sec: u64,
    ) -> Step {
        self.last_activity_sec = now_sec;
        if self.state != TcpState::Relaying {
            return Step::Keep;
        }
        self.drive_relay(relay_mode, client_quickack, pool, vip_valve, scratch, metrics, now_sec)
    }

    #[allow(clippy::too_many_arguments)]
    fn drive_relay(
        &mut self,
        relay_mode: RelayMode,
        client_quickack: bool,
        pool: &mut PipePool,
        vip_valve: &VipValve,
        scratch: &mut [u8],
        metrics: &Metrics,
        now_sec: u64,
    ) -> Step {
        let mut need_resched = false;
        let auto_promote = relay_mode == RelayMode::Auto;
        let prev_u2c_bytes = self.u2c.total_bytes;

        // Propagate any early EOF observed during 0-RTT early-data read or cushion absorb once drained
        if self.c2u.eof_in && !self.c2u.has_pending() && !self.c2u.shut_out {
            sys::shutdown_wr(self.upstream_fd);
            self.c2u.shut_out = true;
        }
        if self.u2c.eof_in && !self.u2c.has_pending() && !self.u2c.shut_out {
            sys::shutdown_wr(self.client_fd);
            self.u2c.shut_out = true;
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
                    CUSHION_DRAIN_BURST,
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
                PumpResult::DstError => {
                    // Upstream closed/reset on write: close ONLY c2u half so buffered u2c drains cleanly!
                    self.u_write = false;
                    self.c2u.eof_in = true;
                    self.c2u.shut_out = true;
                    self.c2u.cleanup(pool, metrics);
                    self.c2u.copy_buf.clear();
                    self.c2u.copy_pos = 0;
                    if !self.u2c.eof_in {
                        self.u_read = true;
                    }
                }
                PumpResult::SrcError => return Step::Close,
            }
        }

        // Direction 2: upstream -> client (with Phase 3 RAM Split-TCP Absorption Cushion!)
        if self.c_write && (self.u2c.has_pending() || (self.u_read && !self.u2c.eof_in)) {
            let use_splice = match relay_mode {
                RelayMode::Splice => true,
                RelayMode::Copy => false,
                RelayMode::Auto => self.u2c.use_splice,
            };
            let drain_burst = if self.vip_stage > 0 {
                let (a, _) = vip_valve.snapshot(self.client_ip);
                VipValve::recommended_drain_burst(a)
            } else {
                CUSHION_DRAIN_BURST
            };
            let res = if use_splice || self.u2c.cushion_bytes > 0 {
                pump_direction(
                    self.upstream_fd,
                    self.client_fd,
                    &mut self.u2c,
                    &mut self.u_read,
                    &mut self.c_write,
                    false,
                    drain_burst,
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
                PumpResult::Ok => {}
                PumpResult::BudgetHit => {
                    need_resched = true;
                }
                PumpResult::SrcError => {
                    // Upstream hit RST after draining Recv-Q: mark u2c EOF and keep draining buffered data!
                    self.u2c.eof_in = true;
                    self.u_read = false;
                    self.u_write = false;
                    self.c2u.eof_in = true;
                    self.c2u.shut_out = true;
                    self.c2u.cleanup(pool, metrics);
                    self.c2u.copy_buf.clear();
                    self.c2u.copy_pos = 0;
                    if !self.u2c.has_pending() && !self.u2c.shut_out {
                        sys::shutdown_wr(self.client_fd);
                        self.u2c.shut_out = true;
                    }
                }
                PumpResult::DstError => return Step::Close,
            }
        }

        // Per-VIP High-BDP Adaptive Tunnel Valve (`v0.12.1`):
        //   - Stage 0 (< 32 KB): Express Band 0 (`TC_PRIO_INTERACTIVE = 6`) for instant TLS/chat/web handshakes.
        //   - Stage 1/2 (>= 32 KB / >= 256 KB): Normal Fair Band 1 (`TC_PRIO_BESTEFFORT = 0`) — NEVER `TC_PRIO_BULK`,
        //     so downloads & Speedtests compete fairly across shared `tun*`!
        //   - High-BDP Budget: `256 KB` solo, `512 KB / N` multi-stream (`64 KB` floor -> full 100+ Mbps Speedtest!).
        //   - Idle Keep-Alive Auto-Park: only counts streams actively moving `u2c` bytes (parks after 5s idle).
        let u2c_bytes = self.u2c.total_bytes;
        let moved_u2c = u2c_bytes > prev_u2c_bytes;
        if moved_u2c {
            self.last_u2c_active_sec = now_sec;
        }
        if self.vip_stage == 0 && moved_u2c && u2c_bytes >= STAGE1_ACTIVE_BYTES {
            if u2c_bytes >= STAGE2_BULK_BYTES {
                let (a, _) = vip_valve.reenter_stage2(self.client_ip, metrics);
                self.vip_stage = 2;
                if !self.u2c.bulk_lowat_applied {
                    self.u2c.bulk_lowat_applied = true;
                    metrics.bulk_lowat_upgrades.inc(1);
                }
                sys::set_socket_priority(self.client_fd, sys::TC_PRIO_BESTEFFORT);
                self.sync_vip_lowat(a, metrics);
            } else {
                let (a, _) = vip_valve.enter_stage1(self.client_ip, metrics);
                self.vip_stage = 1;
                sys::set_socket_priority(self.client_fd, sys::TC_PRIO_BESTEFFORT);
                self.sync_vip_lowat(a, metrics);
            }
            self.next_valve_check_bytes = u2c_bytes.saturating_add(VALVE_RECHECK_STEP_BYTES);
        } else if self.vip_stage == 1 && u2c_bytes >= STAGE2_BULK_BYTES {
            let (a, _) = vip_valve.enter_stage2(self.client_ip, metrics);
            self.vip_stage = 2;
            if !self.u2c.bulk_lowat_applied {
                self.u2c.bulk_lowat_applied = true;
                metrics.bulk_lowat_upgrades.inc(1);
            }
            sys::set_socket_priority(self.client_fd, sys::TC_PRIO_BESTEFFORT);
            self.sync_vip_lowat(a, metrics);
            self.next_valve_check_bytes = u2c_bytes.saturating_add(VALVE_RECHECK_STEP_BYTES);
        } else if self.vip_stage > 0 && u2c_bytes >= self.next_valve_check_bytes {
            let (a, _) = vip_valve.snapshot(self.client_ip);
            self.sync_vip_lowat(a, metrics);
            self.next_valve_check_bytes = u2c_bytes.saturating_add(VALVE_RECHECK_STEP_BYTES);
        }

        // Phase 3 RAM Split-TCP Absorption Cushion: when mobile client_fd stalls (`!self.c_write`),
        // absorb upstream bursts on proven bulk streams (>= 256 KB) into 512KB pipe + adaptive RAM cap
        // so Germany CDN/Bridge TCP congestion windows NEVER collapse during Iran 4G radio fades!
        if !self.c_write
            && self.u_read
            && !self.u2c.eof_in
            && self.u2c.use_splice
            && self.u2c.copy_pos >= self.u2c.copy_buf.len()
            && self.u2c.total_bytes >= CUSHION_ACTIVATE_BYTES
        {
            let flow_cap = if self.vip_stage >= 2 {
                let (_, b) = vip_valve.snapshot(self.client_ip);
                VipValve::recommended_cushion_cap(b)
            } else {
                CUSHION_MAX_PER_FLOW
            };
            match absorb_u2c_into_cushion(
                self.upstream_fd,
                &mut self.u2c,
                &mut self.u_read,
                flow_cap,
                pool,
                scratch,
                metrics,
            ) {
                PumpResult::Ok => {}
                PumpResult::BudgetHit => need_resched = true,
                PumpResult::SrcError => {
                    // Upstream reset while client was stalled: keep buffered pipe+cushion alive until client drains!
                    self.u2c.eof_in = true;
                    self.u_read = false;
                    self.u_write = false;
                    self.c2u.eof_in = true;
                    self.c2u.shut_out = true;
                    self.c2u.cleanup(pool, metrics);
                    self.c2u.copy_buf.clear();
                    self.c2u.copy_pos = 0;
                }
                PumpResult::DstError => return Step::Close,
            }
        }

        if self.u2c.eof_in && !self.u2c.has_pending() && !self.u2c.shut_out {
            sys::shutdown_wr(self.client_fd);
            self.u2c.shut_out = true;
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
    ) -> HsOutcome {
        loop {
            match self.state {
                TcpState::ConnectingUpstream => {
                    if !self.u_write {
                        return HsOutcome::Ok;
                    }
                    let err = sys::get_so_error(self.upstream_fd);
                    if err != 0 {
                        if self.used_standby {
                            return HsOutcome::StandbyRetry;
                        }
                        metrics.socks_errors.inc(1);
                        return HsOutcome::Fail;
                    }
                    if self.direct {
                        self.state = TcpState::Relaying;
                        return HsOutcome::Ok;
                    }
                    if self.is_octolink {
                        match self.begin_octolink_write(upstream_cfg, scratch, metrics) {
                            HsOutcome::Ok => {
                                if self.state == TcpState::OctoLinkWrite {
                                    return HsOutcome::Ok;
                                }
                                continue;
                            }
                            other => return other,
                        }
                    }
                    let has_auth = upstream_cfg.and_then(|u| u.username.as_ref()).is_some();
                    if pipeline {
                        if !self.begin_pipelined_write(upstream_cfg, has_auth, scratch, metrics) {
                            return HsOutcome::Fail;
                        }
                        if self.state == TcpState::PipelinedWrite {
                            return HsOutcome::Ok;
                        }
                        continue;
                    }
                    self.hs_len = socks5::encode_greeting(has_auth, &mut self.hs_buf);
                    self.hs_pos = 0;
                    self.state = TcpState::SocksGreetingWrite;
                }
                TcpState::OctoLinkWrite => {
                    if !self.flush_pipeline_tail(metrics) {
                        return HsOutcome::Fail;
                    }
                    if self.c2u.copy_pos < self.c2u.copy_buf.len() {
                        return HsOutcome::Ok;
                    }
                    self.c2u.copy_buf.clear();
                    self.c2u.copy_pos = 0;
                    self.hs_pos = 0;
                    self.hs_len = 2;
                    self.u_read = true;
                    self.state = TcpState::OctoLinkReplyRead;
                }
                TcpState::OctoLinkReplyRead => {
                    while self.hs_pos < self.hs_len {
                        match sys::recv_nonblock(self.upstream_fd, &mut self.hs_buf[self.hs_pos..self.hs_len]) {
                            Ok(0) => {
                                if self.used_standby && self.hs_pos == 0 {
                                    return HsOutcome::StandbyRetry;
                                }
                                metrics.socks_errors.inc(1);
                                return HsOutcome::Fail;
                            }
                            Ok(n) => self.hs_pos += n,
                            Err(EINTR) => continue,
                            Err(EAGAIN) => {
                                self.u_read = false;
                                return HsOutcome::Ok;
                            }
                            Err(_) => {
                                if self.used_standby && self.hs_pos == 0 {
                                    return HsOutcome::StandbyRetry;
                                }
                                metrics.socks_errors.inc(1);
                                return HsOutcome::Fail;
                            }
                        }
                    }
                    if self.hs_buf[0] != octolink::MAGIC_0 {
                        metrics.socks_errors.inc(1);
                        return HsOutcome::Fail;
                    }
                    if self.hs_buf[1] != octolink::OL_OK {
                        // Separate remote target rejections (0x02..0x08) from true proxy/auth faults (0x01)
                        if self.hs_buf[1] == 0x01 {
                            metrics.socks_errors.inc(1);
                        } else {
                            metrics.target_rejects.inc(1);
                        }
                        return HsOutcome::Fail;
                    }
                    self.early_saved = Vec::new();
                    self.state = TcpState::Relaying;
                    return HsOutcome::Ok;
                }
                TcpState::PipelinedWrite => {
                    if !self.flush_pipeline_tail(metrics) {
                        return HsOutcome::Fail;
                    }
                    if self.c2u.copy_pos < self.c2u.copy_buf.len() {
                        return HsOutcome::Ok;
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
                        return HsOutcome::Fail;
                    }
                    if self.hs_pos < 2 {
                        return HsOutcome::Ok;
                    }
                    let has_auth = upstream_cfg.and_then(|u| u.username.as_ref()).is_some();
                    let expected = if has_auth {
                        socks5::AUTH_USERPASS
                    } else {
                        socks5::AUTH_NONE
                    };
                    if self.hs_buf[0] != socks5::VER || self.hs_buf[1] != expected {
                        metrics.socks_errors.inc(1);
                        return HsOutcome::Fail;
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
                        return HsOutcome::Fail;
                    }
                    if self.hs_pos < 2 {
                        return HsOutcome::Ok;
                    }
                    if self.hs_buf[1] != 0x00 {
                        metrics.socks_errors.inc(1);
                        return HsOutcome::Fail;
                    }
                    self.hs_pos = 0;
                    self.hs_len = 4;
                    self.state = TcpState::SocksConnectRead;
                }
                TcpState::SocksGreetingWrite => {
                    if !self.flush_hs_write(metrics) {
                        return HsOutcome::Fail;
                    }
                    if self.hs_pos < self.hs_len {
                        return HsOutcome::Ok;
                    }
                    self.hs_pos = 0;
                    self.hs_len = 2;
                    self.u_read = true;
                    self.state = TcpState::SocksGreetingRead;
                }
                TcpState::SocksGreetingRead => {
                    if !self.fill_hs_read(metrics) {
                        return HsOutcome::Fail;
                    }
                    if self.hs_pos < 2 {
                        return HsOutcome::Ok;
                    }
                    if self.hs_buf[0] != socks5::VER {
                        metrics.socks_errors.inc(1);
                        return HsOutcome::Fail;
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
                                return HsOutcome::Fail;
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
                                    return HsOutcome::Fail;
                                }
                            }
                        }
                        _ => {
                            metrics.socks_errors.inc(1);
                            return HsOutcome::Fail;
                        }
                    }
                }
                TcpState::SocksAuthWrite => {
                    if !self.flush_hs_write(metrics) {
                        return HsOutcome::Fail;
                    }
                    if self.hs_pos < self.hs_len {
                        return HsOutcome::Ok;
                    }
                    self.hs_pos = 0;
                    self.hs_len = 2;
                    self.u_read = true;
                    self.state = TcpState::SocksAuthRead;
                }
                TcpState::SocksAuthRead => {
                    if !self.fill_hs_read(metrics) {
                        return HsOutcome::Fail;
                    }
                    if self.hs_pos < 2 {
                        return HsOutcome::Ok;
                    }
                    if self.hs_buf[1] != 0x00 {
                        metrics.socks_errors.inc(1);
                        return HsOutcome::Fail;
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
                        return HsOutcome::Fail;
                    }
                    if self.hs_pos < self.hs_len {
                        return HsOutcome::Ok;
                    }
                    self.hs_pos = 0;
                    self.hs_len = 4;
                    self.u_read = true;
                    self.state = TcpState::SocksConnectRead;
                }
                TcpState::SocksConnectRead => {
                    if !self.fill_hs_read(metrics) {
                        return HsOutcome::Fail;
                    }
                    if self.hs_pos < self.hs_len {
                        return HsOutcome::Ok;
                    }
                    match socks5::reply_expected_len(&self.hs_buf[..self.hs_pos]) {
                        Ok(None) => self.hs_len = 5,
                        Ok(Some(total)) => {
                            if total > self.hs_buf.len() {
                                metrics.socks_errors.inc(1);
                                return HsOutcome::Fail;
                            }
                            if self.hs_pos < total {
                                self.hs_len = total;
                            } else {
                                if !self.early_saved.is_empty() && self.c2u.copy_buf.is_empty() {
                                    self.c2u.copy_buf = std::mem::take(&mut self.early_saved);
                                    self.c2u.copy_pos = 0;
                                }
                                self.state = TcpState::Relaying;
                                return HsOutcome::Ok;
                            }
                        }
                        Err(_) => {
                            metrics.socks_errors.inc(1);
                            return HsOutcome::Fail;
                        }
                    }
                }
                TcpState::Relaying => return HsOutcome::Ok,
            }
        }
    }

    /// Blast OctoLink v1 binary request (+ Preamble if non-standby + Client EarlyData) in ONE `send()`.
    /// If a Standby Pool socket died right as we used it (0 bytes written), preserves early data cleanly
    /// and returns `HsOutcome::StandbyRetry` so `worker.rs` seamlessly retries on a fresh socket!
    fn begin_octolink_write(
        &mut self,
        upstream_cfg: Option<&Socks5Upstream>,
        scratch: &mut [u8],
        metrics: &Metrics,
    ) -> HsOutcome {
        let mut off = 0usize;
        if !self.used_standby {
            let Some(up) = upstream_cfg else {
                metrics.socks_errors.inc(1);
                return HsOutcome::Fail;
            };
            let Some(plen) = octolink::encode_ol_preamble(up, false, scratch) else {
                metrics.socks_errors.inc(1);
                return HsOutcome::Fail;
            };
            off += plen;
        }
        off += octolink::encode_ol_request(
            socks5::CMD_CONNECT,
            self.dna_lane,
            self.req_flags,
            self.orig_dst,
            &mut scratch[off..],
        );
        let hdr_len = off;

        // If we already buffered client early data during a StandbyRetry, reuse it without double-reading!
        if !self.early_saved.is_empty() {
            let take = self.early_saved.len().min(scratch.len().saturating_sub(off));
            scratch[off..off + take].copy_from_slice(&self.early_saved[..take]);
            off += take;
            if !self.used_standby {
                self.early_saved = Vec::new();
            }
        } else if self.c_read && !self.c2u.eof_in {
            let max_end = (off + EARLY_DATA_MAX).min(scratch.len());
            match sys::recv_nonblock(self.client_fd, &mut scratch[off..max_end]) {
                Ok(0) => {
                    self.c2u.eof_in = true;
                    self.c_read = false;
                }
                Ok(n) => {
                    if self.used_standby {
                        self.early_saved.clear();
                        self.early_saved.extend_from_slice(&scratch[off..off + n]);
                    }
                    off += n;
                    self.c2u.copy_stream_bytes = self.c2u.copy_stream_bytes.saturating_add(n as u32);
                    self.c2u.total_bytes = self.c2u.total_bytes.saturating_add(n as u64);
                    metrics.tcp_early_bytes.inc(n as u64);
                    record_bytes(true, n as u64, false, metrics);
                }
                Err(EAGAIN) => {
                    self.c_read = false;
                }
                Err(EINTR) => {}
                Err(_) => return HsOutcome::Fail,
            }
        }

        let mut sent = 0usize;
        while sent < off {
            match sys::send_nonblock(self.upstream_fd, &scratch[sent..off]) {
                Ok(0) => {
                    if self.used_standby && sent == 0 {
                        if off > hdr_len && self.early_saved.is_empty() {
                            self.early_saved.extend_from_slice(&scratch[hdr_len..off]);
                        }
                        return HsOutcome::StandbyRetry;
                    }
                    metrics.socks_errors.inc(1);
                    return HsOutcome::Fail;
                }
                Ok(w) => sent += w,
                Err(EINTR) => continue,
                Err(EAGAIN) => {
                    self.u_write = false;
                    self.c2u.copy_buf.clear();
                    self.c2u.copy_buf.extend_from_slice(&scratch[sent..off]);
                    self.c2u.copy_pos = 0;
                    self.state = TcpState::OctoLinkWrite;
                    metrics.octolink_conns.inc(1);
                    if self.used_standby {
                        metrics.standby_hits.inc(1);
                    }
                    return HsOutcome::Ok;
                }
                Err(_) => {
                    if self.used_standby && sent == 0 {
                        if off > hdr_len && self.early_saved.is_empty() {
                            self.early_saved.extend_from_slice(&scratch[hdr_len..off]);
                        }
                        return HsOutcome::StandbyRetry;
                    }
                    metrics.socks_errors.inc(1);
                    return HsOutcome::Fail;
                }
            }
        }

        metrics.octolink_conns.inc(1);
        if self.used_standby {
            metrics.standby_hits.inc(1);
        }
        self.hs_pos = 0;
        self.hs_len = 2;
        self.u_read = true;
        self.state = TcpState::OctoLinkReplyRead;
        HsOutcome::Ok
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

        // Reuse preserved early data from a StandbyRetry fallback first, otherwise piggyback fresh early data!
        if !self.early_saved.is_empty() {
            let take = self.early_saved.len().min(scratch.len().saturating_sub(off));
            scratch[off..off + take].copy_from_slice(&self.early_saved[..take]);
            off += take;
            self.early_saved = Vec::new();
        } else if self.c_read && !self.c2u.eof_in {
            let max_end = (off + EARLY_DATA_MAX).min(scratch.len());
            match sys::recv_nonblock(self.client_fd, &mut scratch[off..max_end]) {
                Ok(0) => {
                    self.c2u.eof_in = true;
                    self.c_read = false;
                }
                Ok(n) => {
                    off += n;
                    self.c2u.copy_stream_bytes = self.c2u.copy_stream_bytes.saturating_add(n as u32);
                    self.c2u.total_bytes = self.c2u.total_bytes.saturating_add(n as u64);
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

    pub fn close(mut self, pool: &mut PipePool, vip_valve: &VipValve, metrics: &Metrics) {
        if self.vip_stage > 0 {
            vip_valve.release(self.client_ip, self.vip_stage, metrics);
            self.vip_stage = 0;
        }
        self.c2u.cleanup(pool, metrics);
        self.u2c.cleanup(pool, metrics);
        // Closing un-duplicated sockets automatically removes them from epoll on Linux (0 extra syscalls)
        sys::close_fd(self.client_fd);
        sys::close_fd(self.upstream_fd);
    }
}

enum HsOutcome {
    Ok,
    Fail,
    StandbyRetry,
}

enum PumpResult {
    Ok,
    BudgetHit,
    SrcError,
    DstError,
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
            Ok(0) => {
                if moved > 0 {
                    dir.total_bytes = dir.total_bytes.saturating_add(moved);
                    record_bytes(is_c2u, moved, true, metrics);
                }
                return false;
            }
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
                    dir.total_bytes = dir.total_bytes.saturating_add(moved);
                    record_bytes(is_c2u, moved, true, metrics);
                }
                return false;
            }
        }
    }
    if moved > 0 {
        dir.total_bytes = dir.total_bytes.saturating_add(moved);
        record_bytes(is_c2u, moved, true, metrics);
    }
    if dir.buffered == 0 {
        if let Some(p) = dir.pipe.take() {
            pool.release_clean(p);
        }
        if dir.cushion_bytes == 0 && dir.eof_in && !dir.shut_out {
            sys::shutdown_wr(out_fd);
            dir.shut_out = true;
        }
    }
    true
}

/// Drain Stage 3 (`dir.cushion`) to `out_fd` strictly AFTER `copy_buf` and `pipe` are completely empty!
fn drain_cushion(
    out_fd: i32,
    dir: &mut HalfDir,
    out_writable: &mut bool,
    metrics: &Metrics,
    budget: &mut usize,
) -> PumpResult {
    let mut moved = 0u64;
    while dir.cushion_bytes > 0 && *budget > 0 {
        let Some(front) = dir.cushion.front() else {
            metrics.sub_cushion_bytes(dir.cushion_bytes);
            dir.cushion_bytes = 0;
            dir.cushion_pos = 0;
            break;
        };
        if dir.cushion_pos >= front.len() {
            dir.cushion.pop_front();
            dir.cushion_pos = 0;
            continue;
        }
        let slice = &front[dir.cushion_pos..];
        let to_send = slice.len().min(*budget);
        match sys::send_nonblock(out_fd, &slice[..to_send]) {
            Ok(0) => {
                if moved > 0 {
                    dir.total_bytes = dir.total_bytes.saturating_add(moved);
                    record_bytes(false, moved, false, metrics);
                }
                return PumpResult::DstError;
            }
            Ok(w) => {
                dir.cushion_pos += w;
                dir.cushion_bytes = dir.cushion_bytes.saturating_sub(w);
                metrics.sub_cushion_bytes(w);
                moved += w as u64;
                *budget = budget.saturating_sub(w);
                if dir.cushion_pos >= front.len() {
                    dir.cushion.pop_front();
                    dir.cushion_pos = 0;
                }
            }
            Err(EINTR) => continue,
            Err(EAGAIN) => {
                *out_writable = false;
                break;
            }
            Err(_) => {
                if moved > 0 {
                    dir.total_bytes = dir.total_bytes.saturating_add(moved);
                    record_bytes(false, moved, false, metrics);
                }
                return PumpResult::DstError;
            }
        }
    }
    if moved > 0 {
        dir.total_bytes = dir.total_bytes.saturating_add(moved);
        record_bytes(false, moved, false, metrics);
    }
    if dir.cushion_bytes == 0 && dir.buffered == 0 && dir.eof_in && !dir.shut_out {
        sys::shutdown_wr(out_fd);
        dir.shut_out = true;
    }
    if *budget == 0 && dir.cushion_bytes > 0 && *out_writable {
        PumpResult::BudgetHit
    } else {
        PumpResult::Ok
    }
}

/// Phase 3 Split-TCP Burst Absorber: when mobile client_fd stalls (`!c_write`),
/// first packs the zero-copy 512 KB kernel pipe, then absorbs overflow into chunked RAM
/// (strict FIFO: `pipe` holds older bytes, `cushion` holds newer bytes, <= 2MB/flow, <= 256MB global).
///
/// CRITICAL LINUX KERNEL INVARIANT (`v0.10.1`):
/// On real 1500-MTU LAN traffic (`MSS = 1448B`), `splice(tcp_sock -> pipe)` places each TCP
/// segment/frag into one `struct pipe_buffer` slot. A 512 KB pipe has 128 slots, so ALL 128
/// slots fill completely at only `~185 KB` (well below 256 KB!). Therefore, whenever `splice()`
/// returns `EAGAIN` with `dir.buffered > 0`, we MUST NEVER clear `*in_readable = false`!
/// Instead we break straight into `recv_nonblock(in_fd)`:
///   - If `in_fd` is truly empty -> `recv_nonblock` returns `EAGAIN` and safely clears `*in_readable = false`
///   - If the pipe's 128 slots were full -> `recv_nonblock` immediately spills overflow into the RAM cushion!
fn absorb_u2c_into_cushion(
    in_fd: i32,
    dir: &mut HalfDir,
    in_readable: &mut bool,
    flow_cushion_cap: usize,
    pool: &mut PipePool,
    scratch: &mut [u8],
    metrics: &Metrics,
) -> PumpResult {
    let mut budget = FAIRNESS_BUDGET;
    let mut pipe_possibly_full = false;

    // 1. If cushion is still empty, pack zero-copy 512 KB kernel pipe FIRST (0 CPU copy!)
    if dir.cushion_bytes == 0 {
        while budget > 0 && !dir.eof_in && *in_readable {
            let pipe = match dir.pipe {
                Some(p) => p,
                None => match pool.acquire(metrics) {
                    Ok(p) => {
                        dir.pipe = Some(p);
                        p
                    }
                    Err(_) => {
                        pipe_possibly_full = true;
                        break;
                    }
                },
            };
            let chunk = budget.min(SPLICE_CHUNK);
            match sys::splice_nonblock(in_fd, pipe.wr, chunk) {
                Ok(0) => {
                    dir.eof_in = true;
                    *in_readable = false;
                    if dir.buffered == 0 {
                        if let Some(p) = dir.pipe.take() {
                            pool.release_clean(p);
                        }
                    }
                    return PumpResult::Ok;
                }
                Ok(n) => {
                    dir.buffered += n;
                    budget = budget.saturating_sub(n);
                }
                Err(EINTR) => continue,
                Err(EAGAIN) => {
                    // ONLY when `dir.buffered == 0` (0 of 128 pipe slots used) is `in_fd` guaranteed empty!
                    if dir.buffered == 0 {
                        if let Some(p) = dir.pipe.take() {
                            pool.release_clean(p);
                        }
                        *in_readable = false;
                        return PumpResult::Ok;
                    }
                    // Otherwise 128 pipe_buffer slots may be full (e.g. ~185 KB on 1448B MSS) -> probe via recv!
                    pipe_possibly_full = true;
                    break;
                }
                Err(EINVAL) => {
                    pipe_possibly_full = true;
                    break;
                }
                Err(_) => return PumpResult::SrcError,
            }
        }
    }

    // 2. Disambiguate EAGAIN & spill overflow into bounded 64KB-coalesced RAM cushion (strict FIFO after pipe!)
    if dir.cushion_bytes > 0 || pipe_possibly_full {
        let was_empty = dir.cushion_bytes == 0;
        let mut absorbed_now = 0usize;
        while budget > 0 && !dir.eof_in && *in_readable {
            let flow_room = flow_cushion_cap.saturating_sub(dir.cushion_bytes);
            if flow_room == 0 {
                break; // Keep *in_readable = true so we resume as soon as client drains!
            }
            let glob_used = metrics.cushion_ram_bytes.load(Ordering::Relaxed);
            let glob_room = CUSHION_GLOBAL_MAX_BYTES.saturating_sub(glob_used);
            if glob_room < 4096 {
                break;
            }
            let want = budget.min(scratch.len()).min(flow_room).min(glob_room);
            match sys::recv_nonblock(in_fd, &mut scratch[..want]) {
                Ok(0) => {
                    dir.eof_in = true;
                    *in_readable = false;
                    break;
                }
                Ok(n) => {
                    let mut rem = &scratch[..n];
                    if let Some(back) = dir.cushion.back_mut() {
                        let space = back.capacity().saturating_sub(back.len());
                        if space > 0 {
                            let take = rem.len().min(space);
                            back.extend_from_slice(&rem[..take]);
                            rem = &rem[take..];
                        }
                    }
                    if !rem.is_empty() {
                        let cap = rem.len().max(CUSHION_CHUNK_CAP).min(CUSHION_MAX_PER_FLOW);
                        let mut v = Vec::with_capacity(cap);
                        v.extend_from_slice(rem);
                        dir.cushion.push_back(v);
                    }
                    dir.cushion_bytes += n;
                    metrics.add_cushion_bytes(n);
                    absorbed_now += n;
                    budget = budget.saturating_sub(n);
                }
                Err(EINTR) => continue,
                Err(EAGAIN) => {
                    *in_readable = false;
                    break;
                }
                Err(_) => {
                    if absorbed_now > 0 {
                        if was_empty {
                            metrics.cushion_absorbs.inc(1);
                        }
                        metrics.cushion_bytes_absorbed.inc(absorbed_now as u64);
                    }
                    return PumpResult::SrcError;
                }
            }
        }
        if absorbed_now > 0 {
            if was_empty {
                metrics.cushion_absorbs.inc(1);
            }
            metrics.cushion_bytes_absorbed.inc(absorbed_now as u64);
        }
    }

    if budget == 0
        && !dir.eof_in
        && *in_readable
        && dir.cushion_bytes < flow_cushion_cap
        && metrics.cushion_ram_bytes.load(Ordering::Relaxed) + 4096 <= CUSHION_GLOBAL_MAX_BYTES
    {
        PumpResult::BudgetHit
    } else {
        PumpResult::Ok
    }
}

#[allow(clippy::too_many_arguments)]
fn pump_direction(
    in_fd: i32,
    out_fd: i32,
    dir: &mut HalfDir,
    in_readable: &mut bool,
    out_writable: &mut bool,
    is_c2u: bool,
    cushion_drain_burst: usize,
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
                        dir.total_bytes = dir.total_bytes.saturating_add(drained);
                        record_bytes(is_c2u, drained, false, metrics);
                    }
                    return PumpResult::DstError;
                }
                Ok(w) => {
                    dir.copy_pos += w;
                    drained += w as u64;
                }
                Err(EINTR) => continue,
                Err(EAGAIN) => {
                    *out_writable = false;
                    if drained > 0 {
                        dir.total_bytes = dir.total_bytes.saturating_add(drained);
                        record_bytes(is_c2u, drained, false, metrics);
                    }
                    return PumpResult::Ok;
                }
                Err(_) => {
                    if drained > 0 {
                        dir.total_bytes = dir.total_bytes.saturating_add(drained);
                        record_bytes(is_c2u, drained, false, metrics);
                    }
                    return PumpResult::DstError;
                }
            }
        }
        if drained > 0 {
            dir.total_bytes = dir.total_bytes.saturating_add(drained);
            record_bytes(is_c2u, drained, false, metrics);
        }
        dir.copy_buf.clear();
        dir.copy_pos = 0;
        if dir.buffered == 0 && dir.cushion_bytes == 0 && dir.eof_in && !dir.shut_out {
            sys::shutdown_wr(out_fd);
            dir.shut_out = true;
        }
    }

    // Stage 2: Drain any older bytes inside the 512 KB zero-copy kernel pipe FIRST!
    if dir.buffered > 0 {
        if !drain_pipe(out_fd, dir, out_writable, is_c2u, pool, metrics) {
            return PumpResult::DstError;
        }
        if dir.buffered > 0 {
            return PumpResult::Ok;
        }
    }

    // Stage 3: Drain Phase 3 RAM Absorption Cushion strictly BEFORE starting any new pipe splice!
    // Pace wakeup drain at <= 128 KB/tick so waking bulk downloads never microburst ovpn DCO's 1-SKB slot!
    let mut budget = FAIRNESS_BUDGET;
    if dir.cushion_bytes > 0 {
        let mut c_budget = budget.min(cushion_drain_burst);
        let c_start = c_budget;
        match drain_cushion(out_fd, dir, out_writable, metrics, &mut c_budget) {
            PumpResult::Ok => {
                budget = budget.saturating_sub(c_start.saturating_sub(c_budget));
                if dir.cushion_bytes > 0 {
                    return PumpResult::Ok;
                }
            }
            other => return other,
        }
    }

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
                                dir.total_bytes = dir.total_bytes.saturating_add(spliced_total);
                                record_bytes(is_c2u, spliced_total, true, metrics);
                            }
                            return PumpResult::DstError;
                        }
                        Ok(w) => {
                            dir.buffered -= w;
                            spliced_total += w as u64;
                        }
                        Err(EINTR) => continue,
                        Err(EAGAIN) => {
                            *out_writable = false;
                            if spliced_total > 0 {
                                dir.total_bytes = dir.total_bytes.saturating_add(spliced_total);
                                record_bytes(is_c2u, spliced_total, true, metrics);
                            }
                            return PumpResult::Ok;
                        }
                        Err(_) => {
                            if spliced_total > 0 {
                                dir.total_bytes = dir.total_bytes.saturating_add(spliced_total);
                                record_bytes(is_c2u, spliced_total, true, metrics);
                            }
                            return PumpResult::DstError;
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
                    dir.total_bytes = dir.total_bytes.saturating_add(spliced_total);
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
                    dir.total_bytes = dir.total_bytes.saturating_add(spliced_total);
                    record_bytes(is_c2u, spliced_total, true, metrics);
                }
                return PumpResult::SrcError;
            }
        }
    }

    if spliced_total > 0 {
        dir.total_bytes = dir.total_bytes.saturating_add(spliced_total);
        record_bytes(is_c2u, spliced_total, true, metrics);
    }

    if dir.buffered == 0 && dir.cushion_bytes == 0 {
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
                    dir.total_bytes = dir.total_bytes.saturating_add(moved_total);
                    record_bytes(is_c2u, moved_total, false, metrics);
                }
                return PumpResult::DstError;
            }
            Ok(w) => {
                dir.copy_pos += w;
                moved_total += w as u64;
            }
            Err(EINTR) => continue,
            Err(EAGAIN) => {
                *out_writable = false;
                if moved_total > 0 {
                    dir.total_bytes = dir.total_bytes.saturating_add(moved_total);
                    record_bytes(is_c2u, moved_total, false, metrics);
                }
                return PumpResult::Ok;
            }
            Err(_) => {
                if moved_total > 0 {
                    dir.total_bytes = dir.total_bytes.saturating_add(moved_total);
                    record_bytes(is_c2u, moved_total, false, metrics);
                }
                return PumpResult::DstError;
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
                                dir.total_bytes = dir.total_bytes.saturating_add(moved_total);
                                record_bytes(is_c2u, moved_total, false, metrics);
                            }
                            return PumpResult::DstError;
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
                                dir.total_bytes = dir.total_bytes.saturating_add(moved_total);
                                record_bytes(is_c2u, moved_total, false, metrics);
                            }
                            return PumpResult::Ok;
                        }
                        Err(_) => {
                            if moved_total > 0 {
                                dir.total_bytes = dir.total_bytes.saturating_add(moved_total);
                                record_bytes(is_c2u, moved_total, false, metrics);
                            }
                            return PumpResult::DstError;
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
                    dir.total_bytes = dir.total_bytes.saturating_add(moved_total);
                    record_bytes(is_c2u, moved_total, false, metrics);
                }
                return PumpResult::SrcError;
            }
        }
    }

    if moved_total > 0 {
        dir.total_bytes = dir.total_bytes.saturating_add(moved_total);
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

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{Read, Write};
    use std::net::{TcpListener, TcpStream};
    use std::os::fd::IntoRawFd;

    #[test]
    fn phase3_ram_cushion_preserves_exact_fifo_and_zero_ram_leak() {
        // Spawn two real TCP loopback pairs: [upstream_peer <-> upstream_fd] and [client_fd <-> client_peer]
        let l_up = TcpListener::bind("127.0.0.1:0").unwrap();
        let l_cl = TcpListener::bind("127.0.0.1:0").unwrap();
        let up_addr = l_up.local_addr().unwrap();
        let cl_addr = l_cl.local_addr().unwrap();

        let mut up_writer = TcpStream::connect(up_addr).unwrap();
        let (up_rx, _) = l_up.accept().unwrap();
        let mut cl_reader = TcpStream::connect(cl_addr).unwrap();
        let (cl_tx, _) = l_cl.accept().unwrap();

        up_rx.set_nonblocking(true).unwrap();
        cl_tx.set_nonblocking(true).unwrap();
        cl_reader.set_read_timeout(Some(std::time::Duration::from_secs(5))).unwrap();

        let up_fd = up_rx.into_raw_fd();
        let cl_fd = cl_tx.into_raw_fd();

        // Generate 5 MB deterministic pattern (on Linux lo MTU=64K a 128-slot pipe can hold ~2.8MB,
        // so 5MB guarantees BOTH full kernel pipe AND >1.5MB multi-chunk RAM cushion overflow!).
        let total_len = 5 * 1024 * 1024;
        let expected: Vec<u8> = (0..total_len).map(|i| ((i * 31 + (i >> 8)) & 0xFF) as u8).collect();
        let expected_send = expected.clone();
        let sender = std::thread::spawn(move || {
            up_writer.write_all(&expected_send).unwrap();
            let _ = up_writer.shutdown(std::net::Shutdown::Write);
        });

        let metrics = Metrics::new(1);
        let mut pool = PipePool::new(16, 4, 512 * 1024);
        let mut scratch = vec![0u8; 65536];
        let mut dir = HalfDir::new(true);
        dir.total_bytes = CUSHION_ACTIVATE_BYTES; // Simulate proven bulk download
        let mut u_read;
        let mut c_write;

        // Phase A: Client is completely stalled (`c_write = false`) -> absorb into 512KB pipe + 2MB RAM cushion!
        for _ in 0..120 {
            if dir.cushion_bytes >= 1500 * 1024 || dir.eof_in {
                break;
            }
            u_read = true;
            let _ = absorb_u2c_into_cushion(
                up_fd,
                &mut dir,
                &mut u_read,
                CUSHION_MAX_PER_FLOW,
                &mut pool,
                &mut scratch,
                &metrics,
            );
            std::thread::sleep(std::time::Duration::from_millis(2));
        }
        assert!(dir.buffered > 0, "expected kernel pipe packed first");
        assert!(dir.cushion_bytes >= 512 * 1024, "expected RAM cushion >= 512KB (got {}, pipe={})", dir.cushion_bytes, dir.buffered);
        assert!(metrics.cushion_absorbs.load() >= 1);
        assert_eq!(metrics.cushion_ram_bytes.load(Ordering::Relaxed), dir.cushion_bytes);

        // Phase B: Mobile 4G recovers -> drain strictly FIFO (pipe -> cushion -> remaining splice -> EOF)!
        let recv_thread = std::thread::spawn(move || {
            let mut got = Vec::with_capacity(total_len);
            cl_reader.read_to_end(&mut got).unwrap();
            got
        });

        for _ in 0..4000 {
            if dir.is_done() {
                break;
            }
            c_write = true;
            u_read = !dir.eof_in;
            match pump_direction(
                up_fd,
                cl_fd,
                &mut dir,
                &mut u_read,
                &mut c_write,
                false,
                CUSHION_DRAIN_BURST,
                &mut pool,
                &mut scratch,
                &metrics,
            ) {
                PumpResult::SrcError | PumpResult::DstError => panic!("unexpected pump error"),
                _ => {}
            }
            if !dir.is_done() {
                std::thread::sleep(std::time::Duration::from_millis(1));
            }
        }
        sender.join().unwrap();
        let got = recv_thread.join().unwrap();
        dir.cleanup(&mut pool, &metrics);
        sys::close_fd(up_fd);
        sys::close_fd(cl_fd);

        assert_eq!(got.len(), expected.len(), "byte count mismatch across pipe+cushion FIFO!");
        assert_eq!(got, expected, "BYTE CORRUPTION across pipe+cushion FIFO!");
        assert_eq!(metrics.cushion_ram_bytes.load(Ordering::Relaxed), 0, "RAM cushion accounting leaked!");
    }

    #[test]
    fn phase3_small_pipe_slot_full_never_deadlocks_epollet() {
        // Regression test for the v0.10.0 production 128-slot pipe-buffer EPOLLET deadlock:
        // Use a small 64 KB pipe (16 slots) and send 1,448-byte segments with TCP_NODELAY so
        // all pipe slots fill well below 256 KB! Track `u_read` STRICTLY via real EPOLLET
        // (NEVER force-resetting `u_read = true` without an actual kernel epoll edge!).
        let l_up = TcpListener::bind("127.0.0.1:0").unwrap();
        let l_cl = TcpListener::bind("127.0.0.1:0").unwrap();
        let up_addr = l_up.local_addr().unwrap();
        let cl_addr = l_cl.local_addr().unwrap();

        let mut up_writer = TcpStream::connect(up_addr).unwrap();
        up_writer.set_nodelay(true).unwrap();
        let (up_rx, _) = l_up.accept().unwrap();
        let mut cl_reader = TcpStream::connect(cl_addr).unwrap();
        let (cl_tx, _) = l_cl.accept().unwrap();

        up_rx.set_nonblocking(true).unwrap();
        cl_tx.set_nonblocking(true).unwrap();
        cl_reader.set_read_timeout(Some(std::time::Duration::from_secs(5))).unwrap();

        let up_fd = up_rx.into_raw_fd();
        let cl_fd = cl_tx.into_raw_fd();
        let epfd = sys::epoll_create().unwrap();
        sys::epoll_add(epfd, up_fd, EPOLLIN | EPOLLRDHUP | sys::EPOLLET, 1).unwrap();
        sys::epoll_add(epfd, cl_fd, EPOLLOUT | EPOLLRDHUP | sys::EPOLLET, 2).unwrap();

        // Send 2 MB in 1,448-byte chunks (simulating 1500-MTU LAN segments!)
        let total_len = 2 * 1024 * 1024;
        let expected: Vec<u8> = (0..total_len).map(|i| ((i * 17 + (i >> 6)) & 0xFF) as u8).collect();
        let expected_send = expected.clone();
        let sender = std::thread::spawn(move || {
            for chunk in expected_send.chunks(1448) {
                up_writer.write_all(chunk).unwrap();
            }
            let _ = up_writer.shutdown(std::net::Shutdown::Write);
        });

        let metrics = Metrics::new(1);
        let mut pool = PipePool::new(16, 4, 64 * 1024); // Small pipe forces slot-full EAGAIN << 256 KB!
        let mut scratch = vec![0u8; 65536];
        let mut dir = HalfDir::new(true);
        dir.total_bytes = CUSHION_ACTIVATE_BYTES;
        let mut u_read = true;
        let mut evs = [sys::EpollEvent { events: 0, data: 0 }; 8];

        // Phase A: Client stalls completely -> pipe fills (<64KB!) AND cushion MUST absorb >= 512 KB!
        let phase_a_deadline = std::time::Instant::now() + std::time::Duration::from_millis(500);
        while std::time::Instant::now() < phase_a_deadline && dir.cushion_bytes < 512 * 1024 && !dir.eof_in {
            if let Ok(n) = sys::epoll_wait_events(epfd, &mut evs, 5) {
                for ev in &evs[..n] {
                    if ev.data == 1 && (ev.events & (EPOLLIN | EPOLLRDHUP | EPOLLHUP)) != 0 {
                        u_read = true;
                    }
                }
            }
            if u_read && !dir.eof_in {
                let _ = absorb_u2c_into_cushion(
                    up_fd,
                    &mut dir,
                    &mut u_read,
                    CUSHION_MAX_PER_FLOW,
                    &mut pool,
                    &mut scratch,
                    &metrics,
                );
            }
        }
        assert!(dir.buffered > 0 && dir.buffered < 256 * 1024, "pipe should be full below 256KB (got {})", dir.buffered);
        assert!(dir.cushion_bytes >= 256 * 1024, "cushion MUST activate when pipe slots fill below 256KB (got {})!", dir.cushion_bytes);
        assert!(dir.cushion.len() <= 16, "64KB coalescing must prevent tiny-chunk explosion (chunks={})", dir.cushion.len());

        // Phase B: Client wakes up -> MUST drain ALL 2 MB under strict real EPOLLET with ZERO deadlock!
        let recv_thread = std::thread::spawn(move || {
            let mut got = Vec::with_capacity(total_len);
            cl_reader.read_to_end(&mut got).unwrap();
            got
        });

        let mut c_write = true;
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
        while !dir.is_done() {
            assert!(std::time::Instant::now() < deadline, "EPOLLET DEADLOCK! buffered={} cushion={} u_read={} c_write={} eof={}", dir.buffered, dir.cushion_bytes, u_read, c_write, dir.eof_in);
            let timeout = if c_write && (dir.has_pending() || (u_read && !dir.eof_in)) { 0 } else { 10 };
            if let Ok(n) = sys::epoll_wait_events(epfd, &mut evs, timeout) {
                for ev in &evs[..n] {
                    if ev.data == 1 && (ev.events & (EPOLLIN | EPOLLRDHUP | EPOLLHUP)) != 0 {
                        u_read = true;
                    }
                    if ev.data == 2 && (ev.events & EPOLLOUT) != 0 {
                        c_write = true;
                    }
                }
            }
            if c_write && (dir.has_pending() || (u_read && !dir.eof_in)) {
                match pump_direction(
                    up_fd,
                    cl_fd,
                    &mut dir,
                    &mut u_read,
                    &mut c_write,
                    false,
                    CUSHION_DRAIN_BURST,
                    &mut pool,
                    &mut scratch,
                    &metrics,
                ) {
                    PumpResult::SrcError | PumpResult::DstError => panic!("unexpected pump error"),
                    _ => {}
                }
            } else if !c_write && u_read && !dir.eof_in {
                let _ = absorb_u2c_into_cushion(
                    up_fd,
                    &mut dir,
                    &mut u_read,
                    CUSHION_MAX_PER_FLOW,
                    &mut pool,
                    &mut scratch,
                    &metrics,
                );
            }
            if dir.eof_in && !dir.has_pending() && !dir.shut_out {
                sys::shutdown_wr(cl_fd);
                dir.shut_out = true;
            }
        }

        sender.join().unwrap();
        let got = recv_thread.join().unwrap();
        dir.cleanup(&mut pool, &metrics);
        sys::close_fd(epfd);
        sys::close_fd(up_fd);
        sys::close_fd(cl_fd);

        assert_eq!(got.len(), expected.len());
        assert_eq!(got, expected);
        assert_eq!(metrics.cushion_ram_bytes.load(Ordering::Relaxed), 0);
    }

    #[test]
    fn epollerr_on_upstream_drains_buffered_cushion_without_truncation() {
        let l_up = TcpListener::bind("127.0.0.1:0").unwrap();
        let l_cl = TcpListener::bind("127.0.0.1:0").unwrap();
        let up_addr = l_up.local_addr().unwrap();
        let cl_addr = l_cl.local_addr().unwrap();

        let mut up_writer = TcpStream::connect(up_addr).unwrap();
        let (up_rx, _) = l_up.accept().unwrap();
        let mut cl_reader = TcpStream::connect(cl_addr).unwrap();
        let (cl_tx, _) = l_cl.accept().unwrap();

        up_rx.set_nonblocking(true).unwrap();
        cl_tx.set_nonblocking(true).unwrap();
        cl_reader.set_read_timeout(Some(std::time::Duration::from_secs(5))).unwrap();

        let up_fd = up_rx.into_raw_fd();
        let cl_fd = cl_tx.into_raw_fd();

        let payload: Vec<u8> = (0..512 * 1024).map(|i| ((i * 13 + 7) & 0xFF) as u8).collect();
        let payload_send = payload.clone();
        let sender = std::thread::spawn(move || {
            up_writer.write_all(&payload_send).unwrap();
            let _ = up_writer.shutdown(std::net::Shutdown::Write);
        });

        let metrics = Metrics::new(1);
        let vip_valve = VipValve::new();
        let mut pool = PipePool::new(16, 4, 64 * 1024);
        let mut scratch = vec![0u8; 65536];
        let mut conn = TcpConn::new(
            cl_fd,
            up_fd,
            "127.0.0.1".parse().unwrap(),
            up_addr,
            true,
            false,
            false,
            TrafficDna::Auto,
            0,
            true,
            RelayMode::Splice,
            65536,
            10,
        );
        conn.u2c.total_bytes = CUSHION_ACTIVATE_BYTES;
        conn.c_write = false;

        // Absorb into pipe + cushion while client is stalled
        for _ in 0..100 {
            if conn.u2c.cushion_bytes >= 256 * 1024 || conn.u2c.eof_in {
                break;
            }
            conn.u_read = true;
            let _ = absorb_u2c_into_cushion(
                conn.upstream_fd,
                &mut conn.u2c,
                &mut conn.u_read,
                CUSHION_MAX_PER_FLOW,
                &mut pool,
                &mut scratch,
                &metrics,
            );
            std::thread::sleep(std::time::Duration::from_millis(2));
        }
        assert!(conn.u2c.has_pending());

        // Simulate upstream EPOLLERR (e.g. abrupt peer RST after sending payload!)
        let step = conn.on_event(
            false,
            EPOLLERR | EPOLLIN,
            None,
            RelayMode::Splice,
            true,
            false,
            &mut pool,
            &vip_valve,
            &mut scratch,
            &metrics,
            11,
        );
        assert_ne!(step, Step::Close, "EPOLLERR must NOT drop buffered u2c data!");

        // Client wakes up and reads everything cleanly to EOF
        let recv_thread = std::thread::spawn(move || {
            let mut got = Vec::new();
            cl_reader.read_to_end(&mut got).unwrap();
            got
        });

        for _ in 0..4000 {
            let st = conn.on_event(
                true,
                EPOLLOUT,
                None,
                RelayMode::Splice,
                true,
                false,
                &mut pool,
                &vip_valve,
                &mut scratch,
                &metrics,
                12,
            );
            if st == Step::Close {
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(1));
        }

        sender.join().unwrap();
        let got = recv_thread.join().unwrap();
        conn.close(&mut pool, &vip_valve, &metrics);
        assert_eq!(got.len(), payload.len());
        assert_eq!(got, payload);
        assert_eq!(metrics.cushion_ram_bytes.load(Ordering::Relaxed), 0);
        assert_eq!(metrics.vip_active_streams.load(Ordering::Relaxed), 0);
    }

    #[test]
    fn per_vip_adaptive_valve_throttles_parallel_kernel_sockets_and_recovers_solo() {
        let metrics = Metrics::new(1);
        let vip_valve = VipValve::new();
        let mut pool = PipePool::new(32, 8, 256 * 1024);
        let mut scratch = vec![0u8; 65536];
        let vip: IpAddr = "10.8.55.10".parse().unwrap();

        let make_flow = || {
            let l_up = TcpListener::bind("127.0.0.1:0").unwrap();
            let l_cl = TcpListener::bind("127.0.0.1:0").unwrap();
            let up_addr = l_up.local_addr().unwrap();
            let cl_addr = l_cl.local_addr().unwrap();
            let up_writer = TcpStream::connect(up_addr).unwrap();
            let (up_rx, _) = l_up.accept().unwrap();
            let cl_reader = TcpStream::connect(cl_addr).unwrap();
            let (cl_tx, _) = l_cl.accept().unwrap();
            up_rx.set_nonblocking(true).unwrap();
            cl_tx.set_nonblocking(true).unwrap();
            cl_reader.set_nonblocking(true).unwrap();
            let up_fd = up_rx.into_raw_fd();
            let cl_fd = cl_tx.into_raw_fd();
            sys::set_tcp_notsent_lowat(cl_fd, 65536);
            sys::set_socket_priority(cl_fd, sys::TC_PRIO_INTERACTIVE);
            let conn = TcpConn::new(
                cl_fd,
                up_fd,
                vip,
                up_addr,
                true,
                false,
                false,
                TrafficDna::Auto,
                0,
                true,
                RelayMode::Splice,
                65536,
                1,
            );
            (conn, up_writer, cl_reader)
        };

        let mut flows = Vec::new();
        for _ in 0..4 {
            flows.push(make_flow());
        }

        // Initial Stage 0 check: Express Band 0 (SO_PRIORITY == 6) and 64KB lowat
        assert_eq!(
            sys::getsockopt_i32(flows[0].0.client_fd, sys::SOL_SOCKET, sys::SO_PRIORITY).unwrap(),
            sys::TC_PRIO_INTERACTIVE
        );

        let chunk = vec![0xABu8; 300 * 1024]; // > 256 KB pushes flow straight to Stage 2
        let mut sink = vec![0u8; 512 * 1024];

        // 1. Flow #0 starts alone -> reaches Stage 2 solo -> gets FULL 384 KB kernel TCP_NOTSENT_LOWAT & Fair BestEffort prio 0!
        flows[0].1.write_all(&chunk).unwrap();
        std::thread::sleep(std::time::Duration::from_millis(5));
        let _ = flows[0].0.on_event(
            false,
            EPOLLIN,
            None,
            RelayMode::Splice,
            true,
            false,
            &mut pool,
            &vip_valve,
            &mut scratch,
            &metrics,
            2,
        );
        let _ = flows[0].2.read(&mut sink);
        assert_eq!(flows[0].0.vip_stage, 2);
        assert_eq!(
            sys::getsockopt_i32(flows[0].0.client_fd, sys::IPPROTO_TCP, sys::TCP_NOTSENT_LOWAT).unwrap(),
            384 * 1024
        );
        assert_eq!(
            sys::getsockopt_i32(flows[0].0.client_fd, sys::SOL_SOCKET, sys::SO_PRIORITY).unwrap(),
            sys::TC_PRIO_BESTEFFORT
        );

        // 2. Flows #1, #2, #3 join concurrently (4 active streams -> 768KB / 4 = 192 KB each!)
        for idx in 1..4 {
            flows[idx].1.write_all(&chunk).unwrap();
            std::thread::sleep(std::time::Duration::from_millis(3));
            let _ = flows[idx].0.on_event(
                false,
                EPOLLIN,
                None,
                RelayMode::Splice,
                true,
                false,
                &mut pool,
                &vip_valve,
                &mut scratch,
                &metrics,
                3,
            );
            let _ = flows[idx].2.read(&mut sink);
        }
        assert_eq!(vip_valve.snapshot(vip), (4, 4));
        assert_eq!(
            sys::getsockopt_i32(flows[3].0.client_fd, sys::IPPROTO_TCP, sys::TCP_NOTSENT_LOWAT).unwrap(),
            192 * 1024
        );

        // Flow #0 transfers another 160 KB -> hits 128 KB re-check milestone and adjusts 384 KB -> 192 KB!
        flows[0].1.write_all(&vec![0xCDu8; 160 * 1024]).unwrap();
        std::thread::sleep(std::time::Duration::from_millis(3));
        let _ = flows[0].0.on_event(
            false,
            EPOLLIN,
            None,
            RelayMode::Splice,
            true,
            false,
            &mut pool,
            &vip_valve,
            &mut scratch,
            &metrics,
            4,
        );
        let _ = flows[0].2.read(&mut sink);
        assert_eq!(
            sys::getsockopt_i32(flows[0].0.client_fd, sys::IPPROTO_TCP, sys::TCP_NOTSENT_LOWAT).unwrap(),
            192 * 1024
        );
        assert!(metrics.vip_multi_throttles.load() >= 1);

        // 3. Simulate Flows #1, #2, #3 going idle (HTTP/2 keep-alive tabs!) for 6s without closing -> auto-parks!
        for idx in 1..4 {
            flows[idx].0.maybe_park_idle_vip(10, &vip_valve, &metrics);
        }
        assert_eq!(vip_valve.snapshot(vip), (1, 1));

        // Flow #0 remains active -> immediately recovers FULL 384 KB despite 3 open idle keep-alive sockets!
        flows[0].1.write_all(&vec![0xEFu8; 160 * 1024]).unwrap();
        std::thread::sleep(std::time::Duration::from_millis(3));
        let _ = flows[0].0.on_event(
            false,
            EPOLLIN,
            None,
            RelayMode::Splice,
            true,
            false,
            &mut pool,
            &vip_valve,
            &mut scratch,
            &metrics,
            10,
        );
        let _ = flows[0].2.read(&mut sink);
        assert_eq!(
            sys::getsockopt_i32(flows[0].0.client_fd, sys::IPPROTO_TCP, sys::TCP_NOTSENT_LOWAT).unwrap(),
            384 * 1024
        );

        // 4. Close all 4 flows -> zero leak!
        while let Some((c, uw, cr)) = flows.pop() {
            drop(uw);
            drop(cr);
            c.close(&mut pool, &vip_valve, &metrics);
        }
        assert_eq!(vip_valve.snapshot(vip), (0, 0));
        assert_eq!(metrics.vip_active_streams.load(Ordering::Relaxed), 0);
        assert_eq!(metrics.vip_bulk_streams.load(Ordering::Relaxed), 0);
    }
}
