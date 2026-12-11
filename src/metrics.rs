//! Cache-line-padded atomic metrics + ultra-lightweight HTTP telemetry server (:9090).
//!
//! Uses `#[repr(align(64))]` per counter group to eliminate cross-core cache-line
//! bouncing (false sharing) across multi-core pinned workers.

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::os::fd::AsRawFd;
use std::sync::atomic::{AtomicBool, AtomicI64, AtomicU64, Ordering};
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
    pub direct_conns: PaddedU64,
    pub tcp_half_closed_swept: PaddedU64,
    pub udp_dns_swept: PaddedU64,
    pub dns_cache_hits: PaddedU64,
    pub dns_cache_misses: PaddedU64,
    pub dns_mux_queries: PaddedU64,
    pub tcp_pipelined: PaddedU64,
    pub tcp_early_bytes: PaddedU64,
    pub tcp_promoted_splice: PaddedU64,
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
            direct_conns: PaddedU64::new(),
            tcp_half_closed_swept: PaddedU64::new(),
            udp_dns_swept: PaddedU64::new(),
            dns_cache_hits: PaddedU64::new(),
            dns_cache_misses: PaddedU64::new(),
            dns_mux_queries: PaddedU64::new(),
            tcp_pipelined: PaddedU64::new(),
            tcp_early_bytes: PaddedU64::new(),
            tcp_promoted_splice: PaddedU64::new(),
        })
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
        let dmisses = self.dns_cache_misses.load();
        let dns_hit_pct = if dhits + dmisses > 0 {
            (dhits as f64) * 100.0 / ((dhits + dmisses) as f64)
        } else {
            0.0
        };
        format!(
            concat!(
                "{{\"engine\":\"ovm-tproxy-rs\",\"version\":\"0.6.0\",",
                "\"workers\":{},\"uptime_sec\":{},",
                "\"tcp_active\":{},\"tcp_total\":{},\"tcp_half_closed_swept\":{},",
                "\"tcp_pipelined\":{},\"tcp_early_bytes\":{},\"tcp_promoted_splice\":{},",
                "\"udp_active\":{},\"udp_total\":{},\"udp_dns_swept\":{},\"quic_dropped\":{},",
                "\"dns_cache_hits\":{},\"dns_cache_misses\":{},\"dns_cache_hit_pct\":{:.2},\"dns_mux_queries\":{},",
                "\"direct_conns\":{},\"socks_errors\":{},",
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
            self.udp_active.load().max(0),
            self.udp_total.load(),
            self.udp_dns_swept.load(),
            self.quic_dropped.load(),
            dhits,
            dmisses,
            dns_hit_pct,
            self.dns_mux_queries.load(),
            self.direct_conns.load(),
            self.socks_errors.load(),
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
