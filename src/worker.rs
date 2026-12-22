//! Thread-per-core Linux `epoll` (`EPOLLET` zero-`epoll_ctl`) + `SO_REUSEPORT` worker event loop.

use std::collections::{HashMap, VecDeque};
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

use crate::config::{self, EngineConfig};
use crate::dns_cache::SharedDnsCache;
use crate::dns_mux::DnsMux;
use crate::metrics::Metrics;
use crate::octolink::{self, RetryDetector, StandbyPool, TrafficDna, OL_REQ_RETRY_BOOST, STANDBY_TARGET_PER_WORKER};
use crate::octosync::SyncState;
use crate::pipe_pool::PipePool;
use crate::sys::{self, EpollEvent, EPOLLET, EPOLLIN, EPOLLOUT, EPOLLRDHUP};
use crate::tcp_conn::{Step, TcpConn, TcpState};
use crate::udp_relay::{UdpReplyCache, UdpSession};
use crate::vip_valve::VipValve;

const KIND_TCP_LISTEN: u8 = 0;
const KIND_UDP_LISTEN: u8 = 1;
const KIND_TCP_CLIENT: u8 = 2;
const KIND_TCP_UPSTREAM: u8 = 3;
const KIND_UDP_CTRL: u8 = 4;
const KIND_UDP_RELAY: u8 = 5;
const KIND_DNS_MUX_CTRL: u8 = 6;
const KIND_DNS_MUX_RELAY: u8 = 7;
const KIND_STANDBY: u8 = 8;

const TCP_ET_MASK: u32 = EPOLLIN | EPOLLOUT | EPOLLRDHUP | EPOLLET;

const MAX_EVENTS: usize = 256;
const ACCEPT_BURST: usize = 256;
const UDP_BURST: usize = 256;
const SWEEP_INTERVAL_SEC: u64 = 5;

#[inline]
fn make_token(kind: u8, epoch: u32, slot: u32) -> u64 {
    ((kind as u64) << 60) | (((epoch as u64) & 0x0FFF_FFFF) << 32) | (slot as u64)
}

#[inline]
fn split_token(tok: u64) -> (u8, u32, u32) {
    let kind = (tok >> 60) as u8;
    let epoch = ((tok >> 32) & 0x0FFF_FFFF) as u32;
    let slot = (tok & 0xFFFF_FFFF) as u32;
    (kind, epoch, slot)
}

struct SlotEntry<T> {
    generation: u32,
    value: Option<T>,
}

struct GenSlab<T> {
    entries: Vec<SlotEntry<T>>,
    free: Vec<u32>,
}

impl<T> GenSlab<T> {
    fn with_capacity(cap: usize) -> Self {
        Self {
            entries: Vec::with_capacity(cap),
            free: Vec::with_capacity(cap),
        }
    }

    #[inline]
    fn allocate(&mut self) -> (u32, u32) {
        if let Some(idx) = self.free.pop() {
            let epoch = self.entries[idx as usize].generation;
            (idx, epoch)
        } else {
            let idx = self.entries.len() as u32;
            self.entries.push(SlotEntry {
                generation: 1,
                value: None,
            });
            (idx, 1)
        }
    }

    #[inline]
    fn put(&mut self, idx: u32, val: T) {
        self.entries[idx as usize].value = Some(val);
    }

    #[inline]
    fn get_mut(&mut self, idx: u32, epoch: u32) -> Option<&mut T> {
        let entry = self.entries.get_mut(idx as usize)?;
        if entry.generation != epoch {
            return None;
        }
        entry.value.as_mut()
    }

    #[inline]
    fn remove(&mut self, idx: u32, epoch: u32) -> Option<T> {
        let entry = self.entries.get_mut(idx as usize)?;
        if entry.generation != epoch {
            return None;
        }
        let val = entry.value.take();
        entry.generation = (entry.generation.wrapping_add(1)) & 0x0FFF_FFFF;
        if entry.generation == 0 {
            entry.generation = 1;
        }
        self.free.push(idx);
        val
    }
}

pub fn run_worker(
    worker_id: usize,
    cfg: Arc<EngineConfig>,
    metrics: Arc<Metrics>,
    dns_cache: Arc<SharedDnsCache>,
    sync_state: Arc<SyncState>,
    retry_det: Arc<RetryDetector>,
    vip_valve: Arc<VipValve>,
    shutdown: Arc<AtomicBool>,
) -> Result<(), String> {
    // Pin each worker 1:1 to its CPU core for L1/L2 locality and minimal p99 tail jitter.
    sys::pin_thread_to_cpu(worker_id);

    let reuseport = cfg.workers > 1;
    let client_tcp = sys::ClientTcpTuning {
        notsent_lowat: cfg.client_notsent_lowat,
        quickack: cfg.client_quickack,
        congestion: cfg.client_cc.clone(),
        maxseg: cfg.client_maxseg,
    };
    let epfd = sys::epoll_create().map_err(|e| format!("epoll_create1 errno={}", e))?;
    let tcp_listen_fd = sys::create_tproxy_tcp_listener(cfg.listen_addr, reuseport, &client_tcp)
        .map_err(|e| format!("tproxy tcp bind {} errno={}", cfg.listen_addr, e))?;
    let udp_listen_fd = sys::create_tproxy_udp_socket(cfg.listen_addr, reuseport, cfg.udp_buf_size)
        .map_err(|e| {
            sys::close_fd(tcp_listen_fd);
            sys::close_fd(epfd);
            format!("tproxy udp bind {} errno={}", cfg.listen_addr, e)
        })?;

    // Listeners stay Level-Triggered so bursts > ACCEPT_BURST / UDP_BURST are never missed!
    sys::epoll_add(epfd, tcp_listen_fd, EPOLLIN, make_token(KIND_TCP_LISTEN, 0, 0))
        .map_err(|e| format!("epoll_add tcp_listen errno={}", e))?;
    sys::epoll_add(epfd, udp_listen_fd, EPOLLIN, make_token(KIND_UDP_LISTEN, 0, 0))
        .map_err(|e| format!("epoll_add udp_listen errno={}", e))?;

    let mut tcp_slab: GenSlab<TcpConn> = GenSlab::with_capacity(1024);
    let mut udp_slab: GenSlab<UdpSession> = GenSlab::with_capacity(256);
    let mut udp_by_client: HashMap<(SocketAddr, bool, bool), (u32, u32)> = HashMap::with_capacity(256);
    let mut udp_reply_cache = UdpReplyCache::new(256);
    let mut dns_mux = DnsMux::new(
        make_token(KIND_DNS_MUX_CTRL, 0, 0),
        make_token(KIND_DNS_MUX_RELAY, 0, 0),
        Arc::clone(&dns_cache),
        Arc::clone(&sync_state),
    );
    let mut standby_pool = StandbyPool::new(KIND_STANDBY, STANDBY_TARGET_PER_WORKER);
    let mut resched_q: VecDeque<(u32, u32)> = VecDeque::with_capacity(128);

    let mut pipe_pool = PipePool::new(128, 24, cfg.pipe_size);
    let mut scratch = vec![0u8; 65536];
    let mut udp_pkt_buf = vec![0u8; 65536];
    let mut events = [EpollEvent { events: 0, data: 0 }; MAX_EVENTS];

    let mut last_sweep = 0u64;
    let mut last_1s = 0u64;

    while !shutdown.load(Ordering::Relaxed) {
        let timeout_ms = if resched_q.is_empty() { 250 } else { 0 };
        let n = match sys::epoll_wait_events(epfd, &mut events, timeout_ms) {
            Ok(n) => n,
            Err(e) => {
                eprintln!("[worker {}] epoll_wait errno={}", worker_id, e);
                break;
            }
        };
        let now_sec = metrics.started_at.elapsed().as_secs();

        // 1. Drain any fairness-yielded connections first (bounded to current queue length)
        let pending_resched = resched_q.len();
        for _ in 0..pending_resched {
            let Some((slot, epoch)) = resched_q.pop_front() else {
                break;
            };
            let step = if let Some(conn) = tcp_slab.get_mut(slot, epoch) {
                conn.in_resched = false;
                conn.on_reschedule(
                    cfg.relay_mode,
                    cfg.client_quickack,
                    &mut pipe_pool,
                    &vip_valve,
                    &mut scratch,
                    &metrics,
                    now_sec,
                )
            } else {
                Step::Keep
            };
            match step {
                Step::Keep => {}
                Step::Reschedule => {
                    if let Some(conn) = tcp_slab.get_mut(slot, epoch) {
                        if !conn.in_resched {
                            conn.in_resched = true;
                            resched_q.push_back((slot, epoch));
                        }
                    }
                }
                Step::Close | Step::StandbyRetry => {
                    if let Some(conn) = tcp_slab.remove(slot, epoch) {
                        if conn.was_short_failed(now_sec) {
                            retry_det.record_short_fail(conn.client_ip, conn.orig_dst, now_sec);
                        }
                        conn.close(&mut pipe_pool, &vip_valve, &metrics);
                        metrics.tcp_active.add(-1);
                    }
                }
            }
        }

        // 2. Dispatch epoll events
        for i in 0..n {
            let ev_flags = events[i].events;
            let tok = events[i].data;
            let (kind, epoch, slot) = split_token(tok);

            match kind {
                KIND_TCP_LISTEN => {
                    for _ in 0..ACCEPT_BURST {
                        match sys::accept_tproxy(tcp_listen_fd) {
                            Ok(Some((client_fd, peer, orig_dst))) => {
                                client_tcp.apply_to_accepted(client_fd);
                                handle_new_tcp(
                                    epfd,
                                    client_fd,
                                    peer.ip(),
                                    orig_dst,
                                    &cfg,
                                    &dns_cache,
                                    &sync_state,
                                    &mut standby_pool,
                                    &retry_det,
                                    &vip_valve,
                                    &mut tcp_slab,
                                    &mut resched_q,
                                    &mut pipe_pool,
                                    &mut scratch,
                                    &metrics,
                                    now_sec,
                                );
                            }
                            Ok(None) => break,
                            Err(_) => break,
                        }
                    }
                }
                KIND_UDP_LISTEN => {
                    for _ in 0..UDP_BURST {
                        match sys::recvmsg_orig_dst(udp_listen_fd, &mut scratch) {
                            Ok(Some((len, client_addr, orig_dst))) => {
                                if cfg.upstream.is_some() && config::is_private_ip(orig_dst.ip()) {
                                    metrics.private_blocked.inc(1);
                                    continue;
                                }
                                if (cfg.reject_udp_443 || sync_state.block_quic()) && orig_dst.port() == 443 {
                                    metrics.quic_dropped.inc(1);
                                    continue;
                                }
                                // Fast-path public DNS (UDP:53) through worker TTL cache + persistent UDP ASSOCIATE mux!
                                if cfg.dns_mux && orig_dst.port() == 53 {
                                    if let Some(up) = cfg.upstream.as_ref() {
                                        if dns_mux.handle_query(
                                            epfd,
                                            client_addr,
                                            orig_dst,
                                            &scratch[..len],
                                            up,
                                            cfg.dns_cache,
                                            cfg.reject_udp_443,
                                            &mut udp_reply_cache,
                                            &mut udp_pkt_buf,
                                            &metrics,
                                            now_sec,
                                        ) {
                                            continue;
                                        }
                                    }
                                }
                                handle_udp_packet(
                                    epfd,
                                    client_addr,
                                    orig_dst,
                                    &scratch[..len],
                                    &mut udp_pkt_buf,
                                    &cfg,
                                    &sync_state,
                                    &mut udp_slab,
                                    &mut udp_by_client,
                                    &metrics,
                                    now_sec,
                                );
                            }
                            Ok(None) => break,
                            Err(_) => break,
                        }
                    }
                }
                KIND_TCP_CLIENT | KIND_TCP_UPSTREAM => {
                    let is_client = kind == KIND_TCP_CLIENT;
                    let mut step = if let Some(conn) = tcp_slab.get_mut(slot, epoch) {
                        conn.on_event(
                            is_client,
                            ev_flags,
                            cfg.upstream.as_ref(),
                            cfg.relay_mode,
                            cfg.socks5_pipeline,
                            cfg.client_quickack,
                            &mut pipe_pool,
                            &vip_valve,
                            &mut scratch,
                            &metrics,
                            now_sec,
                        )
                    } else {
                        Step::Keep
                    };
                    if step == Step::StandbyRetry {
                        if let Some(conn) = tcp_slab.get_mut(slot, epoch) {
                            let utok = make_token(KIND_TCP_UPSTREAM, epoch, slot);
                            step = retry_standby(
                                epfd,
                                utok,
                                conn,
                                &cfg,
                                &sync_state,
                                &mut pipe_pool,
                                &vip_valve,
                                &mut scratch,
                                &metrics,
                            );
                        } else {
                            step = Step::Keep;
                        }
                    }
                    match step {
                        Step::Keep => {}
                        Step::Reschedule => {
                            if let Some(conn) = tcp_slab.get_mut(slot, epoch) {
                                if !conn.in_resched {
                                    conn.in_resched = true;
                                    resched_q.push_back((slot, epoch));
                                }
                            }
                        }
                        Step::Close | Step::StandbyRetry => {
                            if let Some(conn) = tcp_slab.remove(slot, epoch) {
                                if conn.was_short_failed(now_sec) {
                                    retry_det.record_short_fail(conn.client_ip, conn.orig_dst, now_sec);
                                }
                                conn.close(&mut pipe_pool, &vip_valve, &metrics);
                                metrics.tcp_active.add(-1);
                            }
                        }
                    }
                }
                KIND_UDP_CTRL => {
                    let keep = if let (Some(sess), Some(up)) =
                        (udp_slab.get_mut(slot, epoch), cfg.upstream.as_ref())
                    {
                        let ok = sess.on_ctrl_event(ev_flags, up, &mut scratch, &metrics, now_sec);
                        if ok {
                            sess.sync_ctrl_epoll(epfd, make_token(KIND_UDP_CTRL, epoch, slot))
                        } else {
                            false
                        }
                    } else {
                        true
                    };
                    if !keep {
                        close_udp_slot(slot, epoch, &mut udp_slab, &mut udp_by_client, &metrics);
                    }
                }
                KIND_UDP_RELAY => {
                    let keep = if let Some(sess) = udp_slab.get_mut(slot, epoch) {
                        sess.on_relay_readable(&mut udp_reply_cache, &mut scratch, &metrics, now_sec)
                    } else {
                        true
                    };
                    if !keep {
                        close_udp_slot(slot, epoch, &mut udp_slab, &mut udp_by_client, &metrics);
                    }
                }
                KIND_DNS_MUX_CTRL => {
                    if let Some(up) = cfg.upstream.as_ref() {
                        dns_mux.on_ctrl_event(epfd, ev_flags, up, &mut scratch, &metrics);
                    }
                }
                KIND_DNS_MUX_RELAY => {
                    dns_mux.on_relay_readable(&mut udp_reply_cache, &mut scratch, &metrics, now_sec);
                }
                KIND_STANDBY => {
                    standby_pool.on_event(slot as usize, epoch, ev_flags);
                }
                _ => {}
            }
        }

        // 2b. 1-second Standby Pool warm replenishment & telemetry gauge update
        if now_sec != last_1s {
            last_1s = now_sec;
            let ol_on = cfg.octolink_enabled && sync_state.octolink_ready();
            if ol_on {
                if let Some(up) = cfg.upstream.as_ref() {
                    standby_pool.replenish(epfd, up, 4, now_sec);
                }
            }
            standby_pool.record_metric_ready(worker_id, &metrics);
            pipe_pool.replenish_step(2);
            metrics.set_worker_warm_pipes(worker_id, pipe_pool.cached_len());
            if worker_id == 0 {
                metrics.dns_entries_gauge.store(dns_cache.len(), Ordering::Relaxed);
            }
        }

        // 3. Periodic idle sweep (every 5 seconds)
        if now_sec.saturating_sub(last_sweep) >= SWEEP_INTERVAL_SEC {
            last_sweep = now_sec;
            sweep_idle(
                now_sec,
                &cfg,
                &mut tcp_slab,
                &mut udp_slab,
                &mut udp_by_client,
                &mut pipe_pool,
                &vip_valve,
                &metrics,
            );
            dns_mux.sweep(now_sec);
            standby_pool.sweep(now_sec, cfg.octolink_enabled && sync_state.octolink_ready());
        }
    }

    standby_pool.close_all();

    for idx in 0..tcp_slab.entries.len() as u32 {
        let epoch = tcp_slab.entries[idx as usize].generation;
        if let Some(conn) = tcp_slab.remove(idx, epoch) {
            conn.close(&mut pipe_pool, &vip_valve, &metrics);
            metrics.tcp_active.add(-1);
        }
    }
    for idx in 0..udp_slab.entries.len() as u32 {
        let epoch = udp_slab.entries[idx as usize].generation;
        close_udp_slot(idx, epoch, &mut udp_slab, &mut udp_by_client, &metrics);
    }
    sys::close_fd(tcp_listen_fd);
    sys::close_fd(udp_listen_fd);
    sys::close_fd(epfd);
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn retry_standby(
    epfd: i32,
    utok: u64,
    conn: &mut TcpConn,
    cfg: &EngineConfig,
    sync_state: &SyncState,
    pipe_pool: &mut PipePool,
    vip_valve: &VipValve,
    scratch: &mut [u8],
    metrics: &Metrics,
) -> Step {
    // CRITICAL: set upstream_fd = -1 IMMEDIATELY after close_fd to prevent multithreaded FD double-close!
    sys::close_fd(conn.upstream_fd);
    conn.upstream_fd = -1;
    let Some(up) = cfg.upstream.as_ref() else {
        return Step::Close;
    };
    match sys::connect_nonblocking(up.addr) {
        Ok((new_fd, new_conn_now)) if sys::epoll_add(epfd, new_fd, TCP_ET_MASK, utok).is_ok() => {
            conn.upstream_fd = new_fd;
            conn.used_standby = false;
            conn.is_octolink = cfg.octolink_enabled && sync_state.octolink_ready();
            conn.u_write = new_conn_now;
            conn.u_read = new_conn_now;
            conn.state = TcpState::ConnectingUpstream;
            conn.kickstart(
                cfg.upstream.as_ref(),
                cfg.relay_mode,
                cfg.socks5_pipeline,
                cfg.client_quickack,
                pipe_pool,
                vip_valve,
                scratch,
                metrics,
            )
        }
        Ok((new_fd, _)) => {
            sys::close_fd(new_fd);
            Step::Close
        }
        Err(_) => {
            metrics.socks_errors.inc(1);
            Step::Close
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn handle_new_tcp(
    epfd: i32,
    client_fd: i32,
    client_ip: IpAddr,
    orig_dst: SocketAddr,
    cfg: &EngineConfig,
    dns_cache: &SharedDnsCache,
    sync_state: &SyncState,
    standby_pool: &mut StandbyPool,
    retry_det: &RetryDetector,
    vip_valve: &VipValve,
    tcp_slab: &mut GenSlab<TcpConn>,
    resched_q: &mut VecDeque<(u32, u32)>,
    pipe_pool: &mut PipePool,
    scratch: &mut [u8],
    metrics: &Metrics,
    now_sec: u64,
) {
    // STRICT OPSEC INVARIANT (`v0.12.0`): when tunneling (`upstream.is_some()`), NEVER allow ANY
    // user connection to exit directly from the Iran Edge or touch internal RFC1918/loopback LAN!
    if cfg.upstream.is_some() && config::is_private_ip(orig_dst.ip()) {
        metrics.private_blocked.inc(1);
        sys::close_fd(client_fd);
        return;
    }
    let direct = cfg.upstream.is_none();

    if !direct && orig_dst.port() == 443 {
        if let IpAddr::V4(v4) = orig_dst.ip() {
            dns_cache.note_tcp443(v4);
        }
    }

    let use_octolink = !direct && cfg.octolink_enabled && sync_state.octolink_ready();
    let dna_lane = if use_octolink {
        octolink::classify_tcp_dna(orig_dst)
    } else {
        TrafficDna::Auto
    };
    let mut req_flags = 0u8;
    if use_octolink && retry_det.check_and_consume(client_ip, orig_dst, now_sec) {
        req_flags |= OL_REQ_RETRY_BOOST;
        metrics.retry_boosts.inc(1);
    }
    if use_octolink {
        match dna_lane {
            TrafficDna::Realtime => metrics.dna_realtime.inc(1),
            TrafficDna::Interactive => metrics.dna_interactive.inc(1),
            TrafficDna::Bulk => metrics.dna_bulk.inc(1),
            _ => {}
        }
    }

    let (slot, epoch) = tcp_slab.allocate();
    let ctok = make_token(KIND_TCP_CLIENT, epoch, slot);
    let utok = make_token(KIND_TCP_UPSTREAM, epoch, slot);

    if sys::epoll_add(epfd, client_fd, TCP_ET_MASK, ctok).is_err() {
        sys::close_fd(client_fd);
        tcp_slab.free.push(slot);
        return;
    }

    // Try Pre-Authenticated Standby LAN Socket Pool first (0ms LAN connect, 0 auth overhead!)
    let mut used_standby = false;
    let (mut upstream_fd, mut connected_now) = if use_octolink {
        if let Some(sb_fd) = standby_pool.pop_ready(now_sec) {
            if sys::epoll_mod(epfd, sb_fd, TCP_ET_MASK, utok).is_ok() {
                used_standby = true;
                // Keep warm pool topped up during active bursts
                if standby_pool.ready_count() < 4 {
                    if let Some(up) = cfg.upstream.as_ref() {
                        standby_pool.replenish(epfd, up, 2, now_sec);
                    }
                }
                (sb_fd, true)
            } else {
                sys::close_fd(sb_fd);
                (-1, false)
            }
        } else {
            (-1, false)
        }
    } else {
        (-1, false)
    };

    if upstream_fd < 0 {
        let connect_target = if direct {
            orig_dst
        } else {
            cfg.upstream.as_ref().unwrap().addr
        };
        match sys::connect_nonblocking(connect_target) {
            Ok((fd, conn_now)) => {
                if sys::epoll_add(epfd, fd, TCP_ET_MASK, utok).is_err() {
                    sys::close_fd(fd);
                    sys::close_fd(client_fd);
                    tcp_slab.free.push(slot);
                    return;
                }
                upstream_fd = fd;
                connected_now = conn_now;
            }
            Err(_) => {
                metrics.socks_errors.inc(1);
                sys::close_fd(client_fd);
                tcp_slab.free.push(slot);
                return;
            }
        }
    }

    let mut conn = TcpConn::new(
        client_fd,
        upstream_fd,
        client_ip,
        orig_dst,
        direct,
        use_octolink,
        used_standby,
        dna_lane,
        req_flags,
        connected_now,
        cfg.relay_mode,
        cfg.client_notsent_lowat,
        now_sec,
    );

    metrics.tcp_total.inc(1);
    metrics.tcp_active.add(1);
    if direct {
        metrics.direct_conns.inc(1);
    }

    let step = match conn.kickstart(
        cfg.upstream.as_ref(),
        cfg.relay_mode,
        cfg.socks5_pipeline,
        cfg.client_quickack,
        pipe_pool,
        vip_valve,
        scratch,
        metrics,
    ) {
        Step::StandbyRetry => retry_standby(
            epfd,
            utok,
            &mut conn,
            cfg,
            sync_state,
            pipe_pool,
            vip_valve,
            scratch,
            metrics,
        ),
        other => other,
    };

    match step {
        Step::Keep => tcp_slab.put(slot, conn),
        Step::Reschedule => {
            conn.in_resched = true;
            tcp_slab.put(slot, conn);
            resched_q.push_back((slot, epoch));
        }
        Step::Close | Step::StandbyRetry => {
            conn.close(pipe_pool, vip_valve, metrics);
            tcp_slab.free.push(slot);
            metrics.tcp_active.add(-1);
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn handle_udp_packet(
    epfd: i32,
    client_addr: SocketAddr,
    orig_dst: SocketAddr,
    payload: &[u8],
    pkt_scratch: &mut [u8],
    cfg: &EngineConfig,
    sync_state: &SyncState,
    udp_slab: &mut GenSlab<UdpSession>,
    udp_by_client: &mut HashMap<(SocketAddr, bool, bool), (u32, u32)>,
    metrics: &Metrics,
    now_sec: u64,
) {
    if cfg.upstream.is_some() && config::is_private_ip(orig_dst.ip()) {
        metrics.private_blocked.inc(1);
        return;
    }
    let direct = cfg.upstream.is_none();
    let direct_is_v6 = direct && orig_dst.is_ipv6();
    let sess_key = (client_addr, direct, direct_is_v6);

    if let Some(&(slot, epoch)) = udp_by_client.get(&sess_key) {
        if let Some(sess) = udp_slab.get_mut(slot, epoch) {
            sess.send_client_packet(orig_dst, payload, pkt_scratch, metrics, now_sec);
            return;
        }
        udp_by_client.remove(&sess_key);
    }

    let (slot, epoch) = udp_slab.allocate();
    let mut sess = if direct {
        let Ok(relay_fd) = sys::create_udp_socket(direct_is_v6, 0) else {
            udp_slab.free.push(slot);
            return;
        };
        if sys::epoll_add(epfd, relay_fd, EPOLLIN, make_token(KIND_UDP_RELAY, epoch, slot)).is_err() {
            sys::close_fd(relay_fd);
            udp_slab.free.push(slot);
            return;
        }
        UdpSession::new_direct(client_addr, direct_is_v6, relay_fd, now_sec)
    } else {
        let up = cfg.upstream.as_ref().unwrap();
        let Ok((ctrl_fd, connected_now)) = sys::connect_nonblocking(up.addr) else {
            metrics.socks_errors.inc(1);
            udp_slab.free.push(slot);
            return;
        };
        // Ephemeral per-session relay socket uses kernel default 212KB buffer (only shared TPROXY listener needs 2MB)
        let Ok(relay_fd) = sys::create_udp_socket(up.addr.is_ipv6(), 0) else {
            sys::close_fd(ctrl_fd);
            udp_slab.free.push(slot);
            return;
        };
        let mut s = if cfg.octolink_enabled && sync_state.octolink_ready() {
            let (dna, rflags) = octolink::classify_udp_dna(orig_dst, payload.len());
            if dna == TrafficDna::Realtime {
                metrics.dna_realtime.inc(1);
            }
            UdpSession::new_octolink(client_addr, ctrl_fd, relay_fd, connected_now, up, dna, rflags, now_sec)
        } else {
            UdpSession::new_socks5(client_addr, ctrl_fd, relay_fd, connected_now, up, now_sec)
        };
        let want_ctrl = s.desired_ctrl_events();
        if sys::epoll_add(epfd, ctrl_fd, want_ctrl, make_token(KIND_UDP_CTRL, epoch, slot)).is_err()
            || sys::epoll_add(epfd, relay_fd, EPOLLIN, make_token(KIND_UDP_RELAY, epoch, slot)).is_err()
        {
            s.close();
            udp_slab.free.push(slot);
            return;
        }
        s.ctrl_events = want_ctrl;
        s
    };

    sess.send_client_packet(orig_dst, payload, pkt_scratch, metrics, now_sec);
    udp_slab.put(slot, sess);
    udp_by_client.insert(sess_key, (slot, epoch));
    metrics.udp_total.inc(1);
    metrics.udp_active.add(1);
}

fn close_udp_slot(
    slot: u32,
    epoch: u32,
    udp_slab: &mut GenSlab<UdpSession>,
    udp_by_client: &mut HashMap<(SocketAddr, bool, bool), (u32, u32)>,
    metrics: &Metrics,
) {
    if let Some(sess) = udp_slab.remove(slot, epoch) {
        let sess_key = (sess.client_addr, sess.direct, sess.direct_is_v6);
        if udp_by_client.get(&sess_key) == Some(&(slot, epoch)) {
            udp_by_client.remove(&sess_key);
        }
        sess.close();
        metrics.udp_active.add(-1);
    }
}

#[allow(clippy::too_many_arguments)]
fn sweep_idle(
    now_sec: u64,
    cfg: &EngineConfig,
    tcp_slab: &mut GenSlab<TcpConn>,
    udp_slab: &mut GenSlab<UdpSession>,
    udp_by_client: &mut HashMap<(SocketAddr, bool, bool), (u32, u32)>,
    pipe_pool: &mut PipePool,
    vip_valve: &VipValve,
    metrics: &Metrics,
) {
    let mut expired_udp = Vec::new();
    for (idx, entry) in udp_slab.entries.iter().enumerate() {
        if let Some(ref s) = entry.value {
            let limit = if s.dns_only {
                cfg.udp_dns_timeout_sec
            } else {
                cfg.udp_timeout_sec
            };
            if now_sec.saturating_sub(s.last_activity_sec) >= limit {
                expired_udp.push((idx as u32, entry.generation, s.dns_only));
            }
        }
    }
    for (slot, epoch, is_dns) in expired_udp {
        close_udp_slot(slot, epoch, udp_slab, udp_by_client, metrics);
        if is_dns {
            metrics.udp_dns_swept.inc(1);
        }
    }

    let mut expired_tcp = Vec::new();
    for (idx, entry) in tcp_slab.entries.iter_mut().enumerate() {
        if let Some(ref mut c) = entry.value {
            let (limit, is_hc) = if c.state != TcpState::Relaying {
                (15, false)
            } else if c.is_half_closed() {
                (cfg.tcp_half_close_timeout_sec, true)
            } else {
                (cfg.tcp_idle_timeout_sec, false)
            };
            if now_sec.saturating_sub(c.last_activity_sec) >= limit {
                expired_tcp.push((idx as u32, entry.generation, is_hc));
            } else {
                // Release VipValve slot on open HTTP/2 keep-alive tabs idle for >= 5s!
                c.maybe_park_idle_vip(now_sec, vip_valve, metrics);
            }
        }
    }
    for (slot, epoch, is_hc) in expired_tcp {
        if let Some(conn) = tcp_slab.remove(slot, epoch) {
            conn.close(pipe_pool, vip_valve, metrics);
            metrics.tcp_active.add(-1);
            if is_hc {
                metrics.tcp_half_closed_swept.inc(1);
            }
        }
    }
}
