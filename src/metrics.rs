//! Cache-line-padded atomic metrics + ultra-lightweight HTTP telemetry server (:9090).
//!
//! Uses `#[repr(align(64))]` per counter group to eliminate cross-core cache-line
//! bouncing (false sharing) across multi-core pinned workers.

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::os::fd::AsRawFd;
use std::sync::atomic::{AtomicBool, AtomicI64, AtomicU64, AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use crate::sys;

#[repr(align(64))]
pub struct PaddedU64(pub AtomicU64);

#[repr(align(64))]
pub struct PaddedI64(pub AtomicI64);

impl PaddedU64 {
    pub const fn new() -> Self {
        Self(AtomicU64::new(0))
    }
    #[inline]
    pub fn inc(&self, v: u64) {
        self.0.fetch_add(v, Ordering::Relaxed);
    }
    #[inline]
    pub fn load(&self) -> u64 {
        self.0.load(Ordering::Relaxed)
    }
}

impl PaddedI64 {
    pub const fn new() -> Self {
        Self(AtomicI64::new(0))
    }
    #[inline]
    pub fn add(&self, v: i64) {
        self.0.fetch_add(v, Ordering::Relaxed);
    }
    #[inline]
    pub fn load(&self) -> i64 {
        self.0.load(Ordering::Relaxed)
    }
}

pub struct Metrics {
    pub started_at: Instant,
    pub workers: usize,
    pub tcp_active: PaddedI64,
    pub tcp_total: PaddedU64,
    pub udp_active: PaddedI64,
    pub udp_total: PaddedU64,
    pub quic_dropped: PaddedU64,
    pub bytes_c2u: PaddedU64,
    pub bytes_u2c: PaddedU64,
    pub spliced_bytes: PaddedU64,
    pub copied_bytes: PaddedU64,
    pub pipe_pool_hits: PaddedU64,
    pub pipe_pool_misses: PaddedU64,
    pub pipe_pool_discards: PaddedU64,
    pub socks_errors: PaddedU64,
    pub target_rejects: PaddedU64,
    pub direct_conns: PaddedU64,
    pub tcp_half_closed_swept: PaddedU64,
    pub udp_dns_swept: PaddedU64,
    pub dns_cache_hits: PaddedU64,
    pub dns_stale_hits: PaddedU64,
    pub dns_nodata_fast: PaddedU64,
    pub dns_cache_misses: PaddedU64,
    pub dns_mux_queries: PaddedU64,
    pub dns_sync_rx: PaddedU64,
    pub dns_sync_tx: PaddedU64,
    pub tcp_pipelined: PaddedU64,
    pub tcp_early_bytes: PaddedU64,
    pub tcp_promoted_splice: PaddedU64,
    pub octolink_conns: PaddedU64,
    pub standby_hits: PaddedU64,
    pub retry_boosts: PaddedU64,
    pub dna_realtime: PaddedU64,
    pub dna_interactive: PaddedU64,
    pub dna_bulk: PaddedU64,
    pub prewarm_hints_tx: PaddedU64,
    pub cushion_absorbs: PaddedU64,
    pub cushion_bytes_absorbed: PaddedU64,
    pub bulk_lowat_upgrades: PaddedU64,
    pub vip_valve_adjusts: PaddedU64,
    pub vip_multi_throttles: PaddedU64,
    pub private_blocked: PaddedU64,
    pub vip_active_streams: AtomicUsize,
    pub vip_bulk_streams: AtomicUsize,
    pub ovpn_online: AtomicUsize,
    pub v2ray_online: AtomicUsize,
    pub cushion_ram_bytes: AtomicUsize,
    pub octosync_connected: AtomicBool,
    pub dns_entries_gauge: AtomicUsize,
    pub worker_standby: [AtomicUsize; 32],
    pub worker_warm_pipes: [AtomicUsize; 32],
}

impl Metrics {
    pub fn new(workers: usize) -> Arc<Self> {
        Arc::new(Self {
            started_at: Instant::now(),
            workers,
            tcp_active: PaddedI64::new(),
            tcp_total: PaddedU64::new(),
            udp_active: PaddedI64::new(),
            udp_total: PaddedU64::new(),
            quic_dropped: PaddedU64::new(),
            bytes_c2u: PaddedU64::new(),
            bytes_u2c: PaddedU64::new(),
            spliced_bytes: PaddedU64::new(),
            copied_bytes: PaddedU64::new(),
            pipe_pool_hits: PaddedU64::new(),
            pipe_pool_misses: PaddedU64::new(),
            pipe_pool_discards: PaddedU64::new(),
            socks_errors: PaddedU64::new(),
            target_rejects: PaddedU64::new(),
            direct_conns: PaddedU64::new(),
            tcp_half_closed_swept: PaddedU64::new(),
            udp_dns_swept: PaddedU64::new(),
            dns_cache_hits: PaddedU64::new(),
            dns_stale_hits: PaddedU64::new(),
            dns_nodata_fast: PaddedU64::new(),
            dns_cache_misses: PaddedU64::new(),
            dns_mux_queries: PaddedU64::new(),
            dns_sync_rx: PaddedU64::new(),
            dns_sync_tx: PaddedU64::new(),
            tcp_pipelined: PaddedU64::new(),
            tcp_early_bytes: PaddedU64::new(),
            tcp_promoted_splice: PaddedU64::new(),
            octolink_conns: PaddedU64::new(),
            standby_hits: PaddedU64::new(),
            retry_boosts: PaddedU64::new(),
            dna_realtime: PaddedU64::new(),
            dna_interactive: PaddedU64::new(),
            dna_bulk: PaddedU64::new(),
            prewarm_hints_tx: PaddedU64::new(),
            cushion_absorbs: PaddedU64::new(),
            cushion_bytes_absorbed: PaddedU64::new(),
            bulk_lowat_upgrades: PaddedU64::new(),
            vip_valve_adjusts: PaddedU64::new(),
            vip_multi_throttles: PaddedU64::new(),
            private_blocked: PaddedU64::new(),
            vip_active_streams: AtomicUsize::new(0),
            vip_bulk_streams: AtomicUsize::new(0),
            ovpn_online: AtomicUsize::new(0),
            v2ray_online: AtomicUsize::new(0),
            cushion_ram_bytes: AtomicUsize::new(0),
            octosync_connected: AtomicBool::new(false),
            dns_entries_gauge: AtomicUsize::new(0),
            worker_standby: std::array::from_fn(|_| AtomicUsize::new(0)),
            worker_warm_pipes: std::array::from_fn(|_| AtomicUsize::new(0)),
        })
    }

    #[inline]
    pub fn set_worker_standby(&self, worker_id: usize, ready: usize) {
        self.worker_standby[worker_id % 32].store(ready, Ordering::Relaxed);
    }

    #[inline]
    pub fn total_standby_ready(&self) -> usize {
        self.worker_standby.iter().map(|a| a.load(Ordering::Relaxed)).sum()
    }

    #[inline]
    pub fn set_worker_warm_pipes(&self, worker_id: usize, cached: usize) {
        self.worker_warm_pipes[worker_id % 32].store(cached, Ordering::Relaxed);
    }

    #[inline]
    pub fn total_warm_pipes(&self) -> usize {
        self.worker_warm_pipes.iter().map(|a| a.load(Ordering::Relaxed)).sum()
    }

    #[inline]
    pub fn add_cushion_bytes(&self, n: usize) {
        self.cushion_ram_bytes.fetch_add(n, Ordering::Relaxed);
    }

    #[inline]
    pub fn sub_cushion_bytes(&self, n: usize) {
        let _ = self.cushion_ram_bytes.fetch_update(Ordering::Relaxed, Ordering::Relaxed, |cur| {
            Some(cur.saturating_sub(n))
        });
    }

    pub fn render_metrics_json(&self) -> String {
        let (rss_kb, fds) = read_proc_self();
        let uptime = self.started_at.elapsed().as_secs();
        let spliced = self.spliced_bytes.load();
        let copied = self.copied_bytes.load();
        let zero_copy_pct = if spliced + copied > 0 {
            (spliced as f64) * 100.0 / ((spliced + copied) as f64)
        } else {
            100.0
        };
        let dhits = self.dns_cache_hits.load();
        let dstale = self.dns_stale_hits.load();
        let dmisses = self.dns_cache_misses.load();
        let dns_hit_pct = if dhits + dstale + dmisses > 0 {
            ((dhits + dstale) as f64) * 100.0 / ((dhits + dstale + dmisses) as f64)
        } else {
            0.0
        };
        format!(
            concat!(
                "{{\"engine\":\"ovm-tproxy-rs\",\"version\":\"",
                env!("CARGO_PKG_VERSION"),
                "\",",
                "\"workers\":{},\"uptime_sec\":{},",
                "\"tcp_active\":{},\"tcp_total\":{},\"tcp_half_closed_swept\":{},",
                "\"tcp_pipelined\":{},\"tcp_early_bytes\":{},\"tcp_promoted_splice\":{},",
                "\"octosync_connected\":{},\"octolink_conns\":{},\"standby_hits\":{},\"standby_ready\":{},\"retry_boosts\":{},\"dna_realtime\":{},\"dna_interactive\":{},\"dna_bulk\":{},\"prewarm_hints_tx\":{},",
                "\"cushion_ram_kb\":{},\"cushion_absorbs\":{},\"cushion_bytes_absorbed\":{},\"bulk_lowat_upgrades\":{},\"vip_active_streams\":{},\"vip_bulk_streams\":{},\"vip_valve_adjusts\":{},\"vip_multi_throttles\":{},\"ovpn_online\":{},\"v2ray_online\":{},\"warm_pipes\":{},",
                "\"udp_active\":{},\"udp_total\":{},\"udp_dns_swept\":{},\"quic_dropped\":{},",
                "\"dns_cache_hits\":{},\"dns_stale_hits\":{},\"dns_nodata_fast\":{},\"dns_cache_misses\":{},\"dns_cache_hit_pct\":{:.2},\"dns_entries\":{},\"dns_mux_queries\":{},\"dns_sync_rx\":{},\"dns_sync_tx\":{},",
                "\"direct_conns\":{},\"private_blocked\":{},\"socks_errors\":{},\"target_rejects\":{},",
                "\"bytes_c2u\":{},\"bytes_u2c\":{},",
                "\"spliced_bytes\":{},\"copied_bytes\":{},\"zero_copy_pct\":{:.2},",
                "\"pipe_pool_hits\":{},\"pipe_pool_misses\":{},\"pipe_pool_discards\":{},",
                "\"rss_kb\":{},\"fds\":{}}}\n"
            ),
            self.workers,
            uptime,
            self.tcp_active.load().max(0),
            self.tcp_total.load(),
            self.tcp_half_closed_swept.load(),
            self.tcp_pipelined.load(),
            self.tcp_early_bytes.load(),
            self.tcp_promoted_splice.load(),
            self.octosync_connected.load(Ordering::Relaxed),
            self.octolink_conns.load(),
            self.standby_hits.load(),
            self.total_standby_ready(),
            self.retry_boosts.load(),
            self.dna_realtime.load(),
            self.dna_interactive.load(),
            self.dna_bulk.load(),
            self.prewarm_hints_tx.load(),
            self.cushion_ram_bytes.load(Ordering::Relaxed) / 1024,
            self.cushion_absorbs.load(),
            self.cushion_bytes_absorbed.load(),
            self.bulk_lowat_upgrades.load(),
            self.vip_active_streams.load(Ordering::Relaxed),
            self.vip_bulk_streams.load(Ordering::Relaxed),
            self.vip_valve_adjusts.load(),
            self.vip_multi_throttles.load(),
            self.ovpn_online.load(Ordering::Relaxed),
            self.v2ray_online.load(Ordering::Relaxed),
            self.total_warm_pipes(),
            self.udp_active.load().max(0),
            self.udp_total.load(),
            self.udp_dns_swept.load(),
            self.quic_dropped.load(),
            dhits,
            dstale,
            self.dns_nodata_fast.load(),
            dmisses,
            dns_hit_pct,
            self.dns_entries_gauge.load(Ordering::Relaxed),
            self.dns_mux_queries.load(),
            self.dns_sync_rx.load(),
            self.dns_sync_tx.load(),
            self.direct_conns.load(),
            self.private_blocked.load(),
            self.socks_errors.load(),
            self.target_rejects.load(),
            self.bytes_c2u.load(),
            self.bytes_u2c.load(),
            spliced,
            copied,
            zero_copy_pct,
            self.pipe_pool_hits.load(),
            self.pipe_pool_misses.load(),
            self.pipe_pool_discards.load(),
            rss_kb,
            fds,
        )
    }

    /// Clash-compatible `/connections` summary (zero lock overhead).
    pub fn render_clash_connections(&self) -> String {
        format!(
            "{{\"downloadTotal\":{},\"uploadTotal\":{},\"tcpActive\":{},\"udpActive\":{},\"connections\":[]}}\n",
            self.bytes_u2c.load(),
            self.bytes_c2u.load(),
            self.tcp_active.load().max(0),
            self.udp_active.load().max(0),
        )
    }
}

fn read_proc_self() -> (u64, usize) {
    let mut rss_kb = 0u64;
    if let Ok(s) = std::fs::read_to_string("/proc/self/status") {
        for line in s.lines() {
            if let Some(rest) = line.strip_prefix("VmRSS:") {
                if let Some(num) = rest.split_whitespace().next() {
                    rss_kb = num.parse().unwrap_or(0);
                }
                break;
            }
        }
    }
    let fds = std::fs::read_dir("/proc/self/fd")
        .map(|it| it.count())
        .unwrap_or(0);
    (rss_kb, fds)
}

/// Spawn a tiny background HTTP stats server on `addr` (e.g. `127.0.0.1:9090`).
pub fn spawn_http_server(addr: SocketAddr, metrics: Arc<Metrics>, shutdown: Arc<AtomicBool>) {
    std::thread::Builder::new()
        .name("ovm-metrics".to_string())
        .spawn(move || {
            let listener = match TcpListener::bind(addr) {
                Ok(l) => l,
                Err(e) => {
                    eprintln!("[ovm-tproxy] metrics bind {} failed: {}", addr, e);
                    return;
                }
            };
            let _ = listener.set_nonblocking(true);
            let lfd = listener.as_raw_fd();
            while !shutdown.load(Ordering::Relaxed) {
                if !sys::poll_readable(lfd, 250) {
                    continue;
                }
                while let Ok((stream, _)) = listener.accept() {
                    handle_client(stream, &metrics);
                }
            }
        })
        .ok();
}

fn handle_client(mut stream: TcpStream, metrics: &Metrics) {
    let _ = stream.set_read_timeout(Some(Duration::from_secs(2)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(2)));
    let mut req = [0u8; 1024];
    let n = match stream.read(&mut req) {
        Ok(n) if n > 0 => n,
        _ => return,
    };
    let line = std::str::from_utf8(&req[..n])
        .unwrap_or("")
        .lines()
        .next()
        .unwrap_or("");
    let path = line.split_whitespace().nth(1).unwrap_or("/");
    let (status, body) = match path {
        "/metrics" | "/" => ("200 OK", metrics.render_metrics_json()),
        "/connections" => ("200 OK", metrics.render_clash_connections()),
        "/health" => ("200 OK", "{\"ok\":true}\n".to_string()),
        _ => ("404 Not Found", "{\"error\":\"not found\"}\n".to_string()),
    };
    let resp = format!(
        "HTTP/1.1 {}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
        status,
        body.len(),
        body
    );
    let _ = stream.write_all(resp.as_bytes());
}
