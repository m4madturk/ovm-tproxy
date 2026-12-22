//! OctoSync v1 Edge Agent — Persistent Control-Plane Link to Hub (`octocore v0.11.0`).
//!
//! Features:
//!   - Auto-negotiates on `upstream.addr` (same SOCKS5 port!) with zero config edits:
//!     if Hub replies `[0x4F, 0x00]`, flips `hub_supports_octolink = true` across all workers!
//!     If pointed at a legacy SOCKS5 proxy, stays quiet and leaves workers in pure SOCKS5 mode.
//!   - Receives Hub's Warm-Boot DNS Snapshot + live `SYNC_DNS_A` & sibling-Edge `SYNC_DNS_WIRE`
//!     pushes directly into the 64-shard `SharedDnsCache` (instant 95-99% local hit rate!).
//!   - Publishes fresh local Edge DNS misses up to Hub for cross-fleet Hive-Mind fan-out.
//!   - Streams live 2s Edge telemetry (`CPU%`, `load1`, `avail RAM`, `RSS`, `DNS hit%`, `Standby Pool`)
//!     into the central Octopus Web NOC UI and ingests Hub's `SYNC_HUB_HEALTH` flags (`STORM_MODE`,
//!     `IPV4_ONLY`, `BLOCK_QUIC`).

use std::collections::HashSet;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{Ipv4Addr, Ipv6Addr, TcpStream};
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime};

use crate::config::Socks5Upstream;
use crate::dns_cache::{SharedDnsCache, WireDnsPub};
use crate::dns_mux::{inspect_dns_response, DnsKey};
use crate::metrics::Metrics;
use crate::octolink::{
    self, HUB_FLAG_BLOCK_QUIC, HUB_FLAG_IPV4_ONLY, HUB_FLAG_STORM_MODE, MAGIC_0, OL_OK, SYNC_DNS_A,
    SYNC_DNS_WIRE, SYNC_EDGE_TELEMETRY, SYNC_HUB_HEALTH, SYNC_MAX_PAYLOAD, SYNC_PING, SYNC_PONG,
    SYNC_PREWARM_HINT,
};

/// Lock-free runtime state shared between the `ovm-octosync` agent and all pinned workers.
pub struct SyncState {
    pub hub_supports_octolink: AtomicBool,
    pub hub_flags: AtomicU32,
    pub hub_pool_loss_x10: AtomicU32,
    pub hub_dns_entries: AtomicU32,
}

impl SyncState {
    pub fn new() -> Arc<Self> {
        Arc::new(Self {
            hub_supports_octolink: AtomicBool::new(false),
            hub_flags: AtomicU32::new(0),
            hub_pool_loss_x10: AtomicU32::new(0),
            hub_dns_entries: AtomicU32::new(0),
        })
    }

    #[inline]
    pub fn octolink_ready(&self) -> bool {
        self.hub_supports_octolink.load(Ordering::Relaxed)
    }

    #[inline]
    pub fn storm_mode(&self) -> bool {
        (self.hub_flags.load(Ordering::Relaxed) & HUB_FLAG_STORM_MODE) != 0
    }

    #[inline]
    pub fn ipv4_only(&self) -> bool {
        (self.hub_flags.load(Ordering::Relaxed) & HUB_FLAG_IPV4_ONLY) != 0
    }

    #[inline]
    pub fn block_quic(&self) -> bool {
        (self.hub_flags.load(Ordering::Relaxed) & HUB_FLAG_BLOCK_QUIC) != 0
    }

    #[inline]
    pub fn reset_on_disconnect(&self) {
        self.hub_supports_octolink.store(false, Ordering::Relaxed);
        self.hub_flags.store(0, Ordering::Relaxed);
        self.hub_pool_loss_x10.store(0, Ordering::Relaxed);
        self.hub_dns_entries.store(0, Ordering::Relaxed);
    }
}

pub fn spawn_octosync_agent(
    upstream: Socks5Upstream,
    telemetry_only: bool,
    dns_cache: Arc<SharedDnsCache>,
    sync_state: Arc<SyncState>,
    metrics: Arc<Metrics>,
    shutdown: Arc<AtomicBool>,
) -> Option<std::thread::JoinHandle<()>> {
    let edge_name = read_hostname();
    std::thread::Builder::new()
        .name("ovm-octosync".into())
        .spawn(move || {
            let mut backoff_ms = 500u64;
            let mut user_scanner = OnlineUserScanner::new();
            user_scanner.refresh_metrics(&metrics);
            while !shutdown.load(Ordering::Relaxed) {
                match run_sync_session(
                    &upstream,
                    &edge_name,
                    telemetry_only,
                    &dns_cache,
                    &sync_state,
                    &metrics,
                    &mut user_scanner,
                    &shutdown,
                ) {
                    Ok(()) => backoff_ms = 500,
                    Err(unsupported) => {
                        sync_state.reset_on_disconnect();
                        metrics.octosync_connected.store(false, Ordering::Relaxed);
                        backoff_ms = if unsupported { 15_000 } else { (backoff_ms * 2).min(5_000) };
                    }
                }
                user_scanner.refresh_metrics(&metrics);
                let mut waited = 0u64;
                while waited < backoff_ms && !shutdown.load(Ordering::Relaxed) {
                    std::thread::sleep(Duration::from_millis(100));
                    waited += 100;
                }
            }
            sync_state.reset_on_disconnect();
            metrics.octosync_connected.store(false, Ordering::Relaxed);
        })
        .ok()
}

/// Returns `Err(true)` if remote does not support OctoSync (backoff 15s silently),
/// or `Err(false)` on transient disconnect (fast reconnect).
#[allow(clippy::too_many_arguments)]
fn run_sync_session(
    upstream: &Socks5Upstream,
    edge_name: &str,
    telemetry_only: bool,
    dns_cache: &SharedDnsCache,
    sync_state: &SyncState,
    metrics: &Metrics,
    user_scanner: &mut OnlineUserScanner,
    shutdown: &AtomicBool,
) -> Result<(), bool> {
    let mut stream = TcpStream::connect_timeout(&upstream.addr, Duration::from_secs(3)).map_err(|_| false)?;
    let _ = stream.set_nodelay(true);
    let _ = stream.set_read_timeout(Some(Duration::from_secs(3)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(3)));

    let mut hello = Vec::with_capacity(128);
    octolink::encode_os_hello(upstream, edge_name, telemetry_only, &mut hello);
    stream.write_all(&hello).map_err(|_| false)?;

    let mut ack = [0u8; 2];
    if stream.read_exact(&mut ack).is_err() {
        return Err(true);
    }
    if ack[0] != MAGIC_0 || ack[1] != OL_OK {
        return Err(true);
    }

    // Connected to OctoCore v0.11.0+! Enable OctoLink v1 + Standby Pool fleet-wide!
    let _ = stream.set_nonblocking(true);
    sync_state.hub_supports_octolink.store(true, Ordering::Relaxed);
    metrics.octosync_connected.store(true, Ordering::Relaxed);

    let mut rx_buf: Vec<u8> = Vec::with_capacity(64 * 1024);
    let mut rx_pos = 0usize;
    let mut tx_buf: Vec<u8> = Vec::with_capacity(32 * 1024);
    let mut tx_pos = 0usize;
    let mut tmp = [0u8; 16 * 1024];
    let mut out_pub: Vec<WireDnsPub> = Vec::with_capacity(64);
    let mut pw_batch: Vec<(Ipv4Addr, u16)> = Vec::with_capacity(32);
    let mut last_tel: Option<Instant> = None;
    let mut last_user_scan: Option<Instant> = None;
    let mut last_ping = Instant::now();
    let mut last_rx = Instant::now();
    let mut prev_cpu = read_host_cpu_ticks();
    let mut prev_tel_inst = Instant::now();

    while !shutdown.load(Ordering::Relaxed) {
        let now = Instant::now();
        let now_sec = metrics.started_at.elapsed().as_secs();

        // 1. Read incoming frames from Hub (Warm-Boot Snapshot, Live DNS, Hub Health)
        loop {
            match stream.read(&mut tmp) {
                Ok(0) => return Err(false),
                Ok(n) => {
                    rx_buf.extend_from_slice(&tmp[..n]);
                    last_rx = now;
                    if rx_buf.len().saturating_sub(rx_pos) > 512 * 1024 {
                        break;
                    }
                }
                Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => break,
                Err(ref e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                Err(_) => return Err(false),
            }
        }

        // Parse complete frames
        let storm = sync_state.storm_mode();
        loop {
            let rem = &rx_buf[rx_pos..];
            if rem.len() < 3 {
                break;
            }
            let op = rem[0];
            let plen = u16::from_be_bytes([rem[1], rem[2]]) as usize;
            if plen > SYNC_MAX_PAYLOAD {
                return Err(false);
            }
            if rem.len() < 3 + plen {
                break;
            }
            let payload = &rem[3..3 + plen];
            match op {
                SYNC_PING => octolink::push_sync_frame(&mut tx_buf, SYNC_PONG, &[]),
                SYNC_PONG => {}
                SYNC_HUB_HEALTH => {
                    if payload.len() >= 12 {
                        let loss_x10 = u16::from_be_bytes([payload[0], payload[1]]) as u32;
                        let flags = u32::from_be_bytes([payload[4], payload[5], payload[6], payload[7]]);
                        let hdns = u32::from_be_bytes([payload[8], payload[9], payload[10], payload[11]]);
                        sync_state.hub_pool_loss_x10.store(loss_x10, Ordering::Relaxed);
                        sync_state.hub_flags.store(flags, Ordering::Relaxed);
                        sync_state.hub_dns_entries.store(hdns, Ordering::Relaxed);
                    }
                }
                SYNC_DNS_A if !telemetry_only => {
                    // [u32 ttl][u8 cnt][4*cnt IPv4][u8 dlen][dom]
                    if payload.len() >= 7 {
                        let ttl = u32::from_be_bytes([payload[0], payload[1], payload[2], payload[3]]);
                        let raw_cnt = payload[4] as usize;
                        let dlen_off = 5 + raw_cnt * 4;
                        if raw_cnt > 0 && dlen_off < payload.len() {
                            let dlen = payload[dlen_off] as usize;
                            if dlen_off + 1 + dlen == payload.len() {
                                if let Ok(dom) = std::str::from_utf8(&payload[dlen_off + 1..]) {
                                    let cnt = raw_cnt.min(4);
                                    let mut ips = [Ipv4Addr::UNSPECIFIED; 4];
                                    for i in 0..cnt {
                                        let o = 5 + i * 4;
                                        ips[i] = Ipv4Addr::new(payload[o], payload[o + 1], payload[o + 2], payload[o + 3]);
                                    }
                                    dns_cache.insert_hub_a(dom, &ips[..cnt], ttl, now_sec, storm);
                                    metrics.dns_sync_rx.inc(1);
                                }
                            }
                        }
                    }
                }
                SYNC_DNS_WIRE if !telemetry_only => {
                    // [u32 ttl][u16 qtype][u8 flags(bit0=do,bit1=edns)][u8 qnlen][qname][u16 wlen][wire]
                    if payload.len() >= 12 {
                        let ttl = u32::from_be_bytes([payload[0], payload[1], payload[2], payload[3]]);
                        let qtype = u16::from_be_bytes([payload[4], payload[5]]);
                        let do_bit = (payload[6] & 0x01) != 0;
                        let flag_edns = (payload[6] & 0x02) != 0;
                        let qnlen = payload[7] as usize;
                        if qnlen > 0 && qnlen <= 255 && 8 + qnlen + 2 <= payload.len() {
                            let qn = &payload[8..8 + qnlen];
                            let wlen = u16::from_be_bytes([payload[8 + qnlen], payload[9 + qnlen]]) as usize;
                            let woff = 10 + qnlen;
                            if woff + wlen == payload.len() && wlen >= 12 {
                                let wire = &payload[woff..woff + wlen];
                                if let Some((eff_ttl, ttl_offsets, ttl_count, has_opt)) =
                                    inspect_dns_response(wire)
                                {
                                    let mut name = [0u8; 255];
                                    for i in 0..qnlen {
                                        name[i] = qn[i].to_ascii_lowercase();
                                    }
                                    let key = DnsKey {
                                        qtype,
                                        qclass: 1,
                                        do_bit,
                                        edns: flag_edns || has_opt,
                                        name_len: qnlen as u8,
                                        name,
                                    };
                                    // publish_to_sync = false (NEVER echo back!)
                                    dns_cache.insert_wire(
                                        key,
                                        wire,
                                        eff_ttl.min(ttl.max(15)),
                                        ttl_offsets,
                                        ttl_count,
                                        now_sec,
                                        storm,
                                        false,
                                    );
                                    metrics.dns_sync_rx.inc(1);
                                }
                            }
                        }
                    }
                }
                _ => {}
            }
            rx_pos += 3 + plen;
        }
        if rx_pos >= rx_buf.len() {
            rx_buf.clear();
            rx_pos = 0;
        } else if rx_pos > 32768 {
            rx_buf.drain(..rx_pos);
            rx_pos = 0;
        }

        // 2. Drain fresh local Edge DNS discoveries and publish to Hub (bounded to 256 KB tx_buf!)
        if tx_buf.len().saturating_sub(tx_pos) < 256 * 1024 {
            out_pub.clear();
            dns_cache.drain_outbound(&mut out_pub, 64);
            for item in out_pub.drain(..) {
                if item.qname_wire.len() > 255 || item.wire.len() > 1024 {
                    continue;
                }
                let mut p = Vec::with_capacity(10 + item.qname_wire.len() + item.wire.len());
                p.extend_from_slice(&item.ttl.to_be_bytes());
                p.extend_from_slice(&item.qtype.to_be_bytes());
                let flags = (if item.do_bit { 0x01 } else { 0 }) | (if item.edns { 0x02 } else { 0 });
                p.push(flags);
                p.push(item.qname_wire.len() as u8);
                p.extend_from_slice(&item.qname_wire);
                p.extend_from_slice(&(item.wire.len() as u16).to_be_bytes());
                p.extend_from_slice(&item.wire);
                octolink::push_sync_frame(&mut tx_buf, SYNC_DNS_WIRE, &p);
                metrics.dns_sync_tx.inc(1);
            }

            // 2b. Drain Predictive DNS->TCP:443 Pre-Warm hints and fire 7-byte frames to Hub!
            pw_batch.clear();
            dns_cache.drain_prewarm_hints(&mut pw_batch, 32);
            for (ip, port) in pw_batch.drain(..) {
                let oct = ip.octets();
                let pb = port.to_be_bytes();
                let payload = [oct[0], oct[1], oct[2], oct[3], pb[0], pb[1], 2];
                octolink::push_sync_frame(&mut tx_buf, SYNC_PREWARM_HINT, &payload);
                metrics.prewarm_hints_tx.inc(1);
            }
        }

        // 3. Push live 2s Edge Telemetry to Hub's Octopus Web NOC!
        if last_tel.map_or(true, |t| now.duration_since(t) >= Duration::from_secs(2)) {
            last_tel = Some(now);
            if last_user_scan.map_or(true, |t| now.duration_since(t) >= Duration::from_secs(6)) {
                last_user_scan = Some(now);
                user_scanner.refresh_metrics(metrics);
            }
            let cur_cpu = read_host_cpu_ticks();
            let dtot = cur_cpu.0.saturating_sub(prev_cpu.0);
            let didle = cur_cpu.1.saturating_sub(prev_cpu.1);
            let cpu_pct_x10 = if dtot > 0 && prev_tel_inst.elapsed() >= Duration::from_millis(200) {
                (((dtot.saturating_sub(didle)) as f64) * 1000.0 / (dtot as f64)).clamp(0.0, 1000.0) as u16
            } else {
                0
            };
            prev_cpu = cur_cpu;
            prev_tel_inst = now;

            let load1_x100 = read_load1_x100();
            let mem_avail_mb = read_mem_avail_mb();
            let rss_kb = read_self_rss_kb();
            let dh = metrics.dns_cache_hits.load() + metrics.dns_stale_hits.load();
            let dm = metrics.dns_cache_misses.load();
            let dns_hit_x10 = if dh + dm > 0 {
                ((dh * 1000) / (dh + dm)).min(1000) as u16
            } else {
                0
            };
            let ovpn_u16 = metrics.ovpn_online.load(Ordering::Relaxed).min(u16::MAX as usize) as u16;
            let v2ray_u16 = metrics.v2ray_online.load(Ordering::Relaxed).min(u16::MAX as usize) as u16;
            let mut tel = [0u8; 64];
            tel[0..2].copy_from_slice(&cpu_pct_x10.to_be_bytes());
            tel[2..4].copy_from_slice(&load1_x100.to_be_bytes());
            tel[4..8].copy_from_slice(&mem_avail_mb.to_be_bytes());
            tel[8..12].copy_from_slice(&rss_kb.to_be_bytes());
            tel[12..16].copy_from_slice(&(metrics.tcp_active.load().max(0) as u32).to_be_bytes());
            tel[16..20].copy_from_slice(&(metrics.udp_active.load().max(0) as u32).to_be_bytes());
            tel[20..22].copy_from_slice(&dns_hit_x10.to_be_bytes());
            tel[22..26].copy_from_slice(&(dns_cache.len() as u32).to_be_bytes());
            tel[26..28].copy_from_slice(&(metrics.total_standby_ready().min(65535) as u16).to_be_bytes());
            tel[28..36].copy_from_slice(&metrics.octolink_conns.load().to_be_bytes());
            tel[36..44].copy_from_slice(&metrics.retry_boosts.load().to_be_bytes());
            tel[44..52].copy_from_slice(&metrics.dns_sync_rx.load().to_be_bytes());
            let cushion_kb = (metrics.cushion_ram_bytes.load(Ordering::Relaxed) / 1024).min(u32::MAX as usize) as u32;
            let cushion_abs = metrics.cushion_absorbs.load().min(u32::MAX as u64) as u32;
            tel[52..56].copy_from_slice(&cushion_kb.to_be_bytes());
            tel[56..60].copy_from_slice(&cushion_abs.to_be_bytes());
            tel[60..62].copy_from_slice(&ovpn_u16.to_be_bytes());
            tel[62..64].copy_from_slice(&v2ray_u16.to_be_bytes());
            octolink::push_sync_frame(&mut tx_buf, SYNC_EDGE_TELEMETRY, &tel);
        }

        if now.duration_since(last_ping) >= Duration::from_secs(10) {
            last_ping = now;
            octolink::push_sync_frame(&mut tx_buf, SYNC_PING, &[]);
        }

        // 4. Flush TX non-blocking
        while tx_pos < tx_buf.len() {
            match stream.write(&tx_buf[tx_pos..]) {
                Ok(0) => return Err(false),
                Ok(n) => tx_pos += n,
                Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => break,
                Err(ref e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                Err(_) => return Err(false),
            }
        }
        if tx_pos >= tx_buf.len() {
            tx_buf.clear();
            tx_pos = 0;
        } else if tx_pos > 32768 {
            tx_buf.drain(..tx_pos);
            tx_pos = 0;
        }

        if now.duration_since(last_rx) > Duration::from_secs(25) {
            return Err(false);
        }

        std::thread::sleep(Duration::from_millis(10));
    }
    Ok(())
}

fn read_hostname() -> String {
    std::fs::read_to_string("/etc/hostname")
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "edge".into())
}

fn read_host_cpu_ticks() -> (u64, u64) {
    if let Ok(s) = std::fs::read_to_string("/proc/stat") {
        if let Some(rest) = s.lines().next().and_then(|l| l.strip_prefix("cpu ")) {
            let (mut tot, mut idle) = (0u64, 0u64);
            for (i, tok) in rest.split_whitespace().enumerate() {
                let v: u64 = tok.parse().unwrap_or(0);
                tot = tot.saturating_add(v);
                if i == 3 || i == 4 {
                    idle = idle.saturating_add(v);
                }
            }
            return (tot, idle);
        }
    }
    (0, 0)
}

fn read_load1_x100() -> u16 {
    std::fs::read_to_string("/proc/loadavg")
        .ok()
        .and_then(|s| s.split_whitespace().next().and_then(|v| v.parse::<f64>().ok()))
        .map(|v| (v * 100.0).clamp(0.0, 65000.0) as u16)
        .unwrap_or(0)
}

fn read_mem_avail_mb() -> u32 {
    if let Ok(s) = std::fs::read_to_string("/proc/meminfo") {
        for line in s.lines() {
            if let Some(rest) = line.strip_prefix("MemAvailable:") {
                if let Some(kb) = rest.split_whitespace().next().and_then(|v| v.parse::<u64>().ok()) {
                    return (kb / 1024) as u32;
                }
            }
        }
    }
    0
}

fn read_self_rss_kb() -> u32 {
    if let Ok(s) = std::fs::read_to_string("/proc/self/status") {
        for line in s.lines() {
            if let Some(rest) = line.strip_prefix("VmRSS:") {
                if let Some(kb) = rest.split_whitespace().next().and_then(|v| v.parse::<u32>().ok()) {
                    return kb;
                }
            }
        }
    }
    0
}

/// Zero-fork, allocation-reusing scanner for live OpenVPN and V2Ray (`xray`) online users.
struct OnlineUserScanner {
    xray_cfg_mtime: Option<SystemTime>,
    xray_ports: Vec<u16>,
    ovpn_set: HashSet<String>,
    v2ray_ip_set: HashSet<u128>,
    line_buf: String,
}

impl OnlineUserScanner {
    fn new() -> Self {
        Self {
            xray_cfg_mtime: None,
            xray_ports: Vec::new(),
            ovpn_set: HashSet::with_capacity(512),
            v2ray_ip_set: HashSet::with_capacity(512),
            line_buf: String::with_capacity(512),
        }
    }

    fn refresh_metrics(&mut self, metrics: &Metrics) {
        let ovpn = self.scan_openvpn_online();
        let v2ray = self.scan_v2ray_online();
        metrics.ovpn_online.store(ovpn, Ordering::Relaxed);
        metrics.v2ray_online.store(v2ray, Ordering::Relaxed);
    }

    fn scan_openvpn_online(&mut self) -> usize {
        self.ovpn_set.clear();
        let now = SystemTime::now();
        for dir in ["/var/log/openvpn", "/run/openvpn-server", "/run/openvpn"] {
            let Ok(entries) = std::fs::read_dir(dir) else {
                continue;
            };
            for ent in entries.flatten() {
                let name = ent.file_name();
                let Some(s) = name.to_str() else {
                    continue;
                };
                if !s.contains("status") || !s.ends_with(".log") {
                    continue;
                }
                if let Ok(meta) = ent.metadata() {
                    if let Ok(mtime) = meta.modified() {
                        if let Ok(age) = now.duration_since(mtime) {
                            if age > Duration::from_secs(120) {
                                continue;
                            }
                        }
                    }
                }
                if let Ok(file) = std::fs::File::open(ent.path()) {
                    let mut rdr = BufReader::new(file);
                    parse_ovpn_status_reader(&mut rdr, &mut self.ovpn_set, &mut self.line_buf);
                }
            }
        }
        self.ovpn_set.len()
    }

    fn refresh_xray_ports(&mut self) {
        const XRAY_CFGS: [&str; 2] = ["/usr/local/x-ui/bin/config.json", "/etc/xray/config.json"];
        for cfg_path in XRAY_CFGS {
            let Ok(meta) = std::fs::metadata(cfg_path) else {
                continue;
            };
            let mtime = meta.modified().ok();
            if mtime.is_some() && mtime == self.xray_cfg_mtime {
                return;
            }
            if let Ok(raw) = std::fs::read_to_string(cfg_path) {
                self.xray_ports = extract_xray_public_inbound_ports(&raw);
                self.xray_cfg_mtime = mtime;
            }
            return;
        }
        self.xray_ports.clear();
        self.xray_cfg_mtime = None;
    }

    fn scan_v2ray_online(&mut self) -> usize {
        self.refresh_xray_ports();
        if self.xray_ports.is_empty() {
            return 0;
        }
        self.v2ray_ip_set.clear();
        for proc_path in ["/proc/net/tcp", "/proc/net/tcp6"] {
            if let Ok(file) = std::fs::File::open(proc_path) {
                let mut rdr = BufReader::new(file);
                parse_proc_tcp_reader(
                    &mut rdr,
                    &self.xray_ports,
                    &mut self.v2ray_ip_set,
                    &mut self.line_buf,
                );
            }
        }
        self.v2ray_ip_set.len()
    }
}

fn parse_ovpn_status_reader<R: BufRead>(
    rdr: &mut R,
    out: &mut HashSet<String>,
    line_buf: &mut String,
) {
    loop {
        line_buf.clear();
        match rdr.read_line(line_buf) {
            Ok(0) | Err(_) => break,
            Ok(_) => {
                let line = line_buf.trim_end_matches(['\r', '\n']);
                let sep = if line.starts_with("CLIENT_LIST,") {
                    ','
                } else if line.starts_with("CLIENT_LIST\t") {
                    '\t'
                } else {
                    continue;
                };
                let mut it = line.split(sep);
                let _ = it.next();
                let cn = it.next().unwrap_or("").trim();
                let real_addr = it.next().unwrap_or("").trim();
                let key = if !cn.is_empty() && cn != "UNDEF" {
                    cn
                } else if !real_addr.is_empty() {
                    real_addr.rsplit_once(':').map(|(ip, _)| ip).unwrap_or(real_addr)
                } else {
                    continue;
                };
                if !key.is_empty() && !out.contains(key) {
                    out.insert(key.to_string());
                }
            }
        }
    }
}

fn parse_proc_tcp_reader<R: BufRead>(
    rdr: &mut R,
    ports: &[u16],
    out_ips: &mut HashSet<u128>,
    line_buf: &mut String,
) {
    loop {
        line_buf.clear();
        match rdr.read_line(line_buf) {
            Ok(0) | Err(_) => break,
            Ok(_) => {
                let mut it = line_buf.split_ascii_whitespace();
                let _sl = it.next();
                let Some(local) = it.next() else { continue };
                let Some(rem) = it.next() else { continue };
                let Some(st) = it.next() else { continue };
                if st != "01" {
                    continue; // 01 = TCP_ESTABLISHED
                }
                let Some((_, lport_hex)) = local.split_once(':') else {
                    continue;
                };
                let Ok(lport) = u16::from_str_radix(lport_hex, 16) else {
                    continue;
                };
                if !ports.contains(&lport) {
                    continue;
                }
                let Some((rip_hex, _)) = rem.split_once(':') else {
                    continue;
                };
                if let Some(ip_key) = parse_proc_remote_ip_key(rip_hex) {
                    out_ips.insert(ip_key);
                }
            }
        }
    }
}

/// Converts a kernel `/proc/net/tcp` (8-hex) or `/proc/net/tcp6` (32-hex) remote address
/// into a canonical `u128` client IP key, unifying IPv4 and IPv4-mapped IPv6 (`::ffff:a.b.c.d`)
/// and excluding loopback / unspecified addresses.
fn parse_proc_remote_ip_key(hex: &str) -> Option<u128> {
    if hex.len() == 8 {
        let w = u32::from_str_radix(hex, 16).ok()?;
        let v4 = Ipv4Addr::from(w.to_ne_bytes());
        if v4.is_loopback() || v4.is_unspecified() {
            return None;
        }
        Some((1u128 << 96) | (u32::from(v4) as u128))
    } else if hex.len() == 32 {
        let w0 = u32::from_str_radix(&hex[0..8], 16).ok()?.to_ne_bytes();
        let w1 = u32::from_str_radix(&hex[8..16], 16).ok()?.to_ne_bytes();
        let w2 = u32::from_str_radix(&hex[16..24], 16).ok()?.to_ne_bytes();
        let w3 = u32::from_str_radix(&hex[24..32], 16).ok()?.to_ne_bytes();
        let mut oct = [0u8; 16];
        oct[0..4].copy_from_slice(&w0);
        oct[4..8].copy_from_slice(&w1);
        oct[8..12].copy_from_slice(&w2);
        oct[12..16].copy_from_slice(&w3);
        let v6 = Ipv6Addr::from(oct);
        if v6.is_loopback() || v6.is_unspecified() {
            return None;
        }
        if let Some(v4) = v6.to_ipv4_mapped() {
            if v4.is_loopback() || v4.is_unspecified() {
                return None;
            }
            Some((1u128 << 96) | (u32::from(v4) as u128))
        } else {
            Some(u128::from(v6))
        }
    } else {
        None
    }
}

#[derive(Debug, PartialEq, Eq)]
enum JTok<'a> {
    LBrace,
    RBrace,
    LBracket,
    RBracket,
    Colon,
    Comma,
    Str(&'a str),
    Num(i64),
    Other,
}

struct JLexer<'a> {
    b: &'a [u8],
    i: usize,
}

impl<'a> JLexer<'a> {
    fn new(s: &'a str) -> Self {
        Self { b: s.as_bytes(), i: 0 }
    }

    fn next_tok(&mut self) -> Option<JTok<'a>> {
        while self.i < self.b.len() && self.b[self.i].is_ascii_whitespace() {
            self.i += 1;
        }
        if self.i >= self.b.len() {
            return None;
        }
        let c = self.b[self.i];
        self.i += 1;
        match c {
            b'{' => Some(JTok::LBrace),
            b'}' => Some(JTok::RBrace),
            b'[' => Some(JTok::LBracket),
            b']' => Some(JTok::RBracket),
            b':' => Some(JTok::Colon),
            b',' => Some(JTok::Comma),
            b'"' => {
                let start = self.i;
                while self.i < self.b.len() {
                    let ch = self.b[self.i];
                    if ch == b'\\' {
                        self.i = (self.i + 2).min(self.b.len());
                    } else if ch == b'"' {
                        let slice = std::str::from_utf8(&self.b[start..self.i]).unwrap_or("");
                        self.i += 1;
                        return Some(JTok::Str(slice));
                    } else {
                        self.i += 1;
                    }
                }
                None
            }
            b'-' | b'0'..=b'9' => {
                let start = self.i - 1;
                while self.i < self.b.len()
                    && (self.b[self.i].is_ascii_digit() || matches!(self.b[self.i], b'.' | b'e' | b'E' | b'+' | b'-'))
                {
                    self.i += 1;
                }
                let s = std::str::from_utf8(&self.b[start..self.i]).unwrap_or("");
                if let Ok(n) = s.parse::<i64>() {
                    Some(JTok::Num(n))
                } else {
                    Some(JTok::Other)
                }
            }
            _ => {
                while self.i < self.b.len() && (self.b[self.i].is_ascii_alphanumeric() || self.b[self.i] == b'_') {
                    self.i += 1;
                }
                Some(JTok::Other)
            }
        }
    }
}

/// Extracts public proxy inbound TCP ports from `3x-ui` / `xray` `config.json`,
/// skipping internal gRPC API (`tag == "api"`), `dokodemo-door`, and `127.0.0.1` / `::1` listeners.
fn extract_xray_public_inbound_ports(json: &str) -> Vec<u16> {
    let mut lex = JLexer::new(json);
    let mut ports = Vec::new();
    let mut root_depth = 0i32;

    while let Some(tok) = lex.next_tok() {
        match tok {
            JTok::LBrace => root_depth += 1,
            JTok::RBrace => root_depth -= 1,
            JTok::Str("inbounds") if root_depth == 1 => {
                if lex.next_tok() != Some(JTok::Colon) {
                    continue;
                }
                if lex.next_tok() != Some(JTok::LBracket) {
                    continue;
                }
                let mut arr_bracket_depth = 1i32;
                while arr_bracket_depth > 0 {
                    let Some(at) = lex.next_tok() else { break };
                    match at {
                        JTok::LBracket => arr_bracket_depth += 1,
                        JTok::RBracket => arr_bracket_depth -= 1,
                        JTok::LBrace if arr_bracket_depth == 1 => {
                            let mut obj_brace_depth = 1i32;
                            let mut port_list: Vec<u16> = Vec::new();
                            let mut listen = "";
                            let mut tag = "";
                            let mut protocol = "";
                            while obj_brace_depth > 0 {
                                let Some(ot) = lex.next_tok() else { break };
                                match ot {
                                    JTok::LBrace => obj_brace_depth += 1,
                                    JTok::RBrace => obj_brace_depth -= 1,
                                    JTok::LBracket => arr_bracket_depth += 1,
                                    JTok::RBracket => arr_bracket_depth -= 1,
                                    JTok::Str(key) if obj_brace_depth == 1 && arr_bracket_depth == 1 => {
                                        if lex.next_tok() != Some(JTok::Colon) {
                                            continue;
                                        }
                                        let Some(vt) = lex.next_tok() else { break };
                                        match vt {
                                            JTok::LBrace => obj_brace_depth += 1,
                                            JTok::RBrace => obj_brace_depth -= 1,
                                            JTok::LBracket => arr_bracket_depth += 1,
                                            JTok::RBracket => arr_bracket_depth -= 1,
                                            JTok::Num(n) if key == "port" && (1..=65535).contains(&n) => {
                                                port_list.push(n as u16);
                                            }
                                            JTok::Str(val) => match key {
                                                "port" => {
                                                    if let Ok(p) = val.parse::<u16>() {
                                                        if p > 0 {
                                                            port_list.push(p);
                                                        }
                                                    } else if let Some((a, b)) = val.split_once('-') {
                                                        if let (Ok(pa), Ok(pb)) = (a.trim().parse::<u16>(), b.trim().parse::<u16>()) {
                                                            if pa > 0 && pb >= pa && (pb - pa) <= 32 {
                                                                for p in pa..=pb {
                                                                    port_list.push(p);
                                                                }
                                                            }
                                                        }
                                                    }
                                                }
                                                "listen" => listen = val,
                                                "tag" => tag = val,
                                                "protocol" => protocol = val,
                                                _ => {}
                                            },
                                            _ => {}
                                        }
                                    }
                                    _ => {}
                                }
                            }
                            let is_local = listen == "127.0.0.1"
                                || listen == "::1"
                                || listen.starts_with("127.")
                                || listen.starts_with('/');
                            let is_internal = tag.eq_ignore_ascii_case("api")
                                || protocol.eq_ignore_ascii_case("dokodemo-door");
                            if !is_local && !is_internal {
                                for p in port_list {
                                    if !ports.contains(&p) {
                                        ports.push(p);
                                    }
                                }
                            }
                        }
                        _ => {}
                    }
                }
                break;
            }
            _ => {}
        }
    }
    ports.sort_unstable();
    ports
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    #[test]
    fn ovpn_status_deduplicates_common_names_and_handles_undef() {
        let sample = "\
TITLE,OpenVPN 2.6.12
TIME,2026-12-13 22:00:00,1797200000
HEADER,CLIENT_LIST,Common Name,Real Address,Virtual Address,Virtual IPv6 Address,Bytes Received,Bytes Sent
CLIENT_LIST,user_alpha,5.120.10.11:53120,10.8.0.2,,120400,840200
CLIENT_LIST,user_beta,91.98.44.12:41922,10.8.0.3,,98111,452000
CLIENT_LIST,user_alpha,5.120.10.11:53199,10.9.0.4,,4100,9200
CLIENT_LIST,UNDEF,185.14.22.9:60112,10.8.0.9,,1024,2048
ROUTING_TABLE,10.8.0.2,user_alpha,5.120.10.11:53120
";
        let mut set = HashSet::new();
        let mut buf = String::new();
        let mut cur = Cursor::new(sample.as_bytes());
        parse_ovpn_status_reader(&mut cur, &mut set, &mut buf);
        assert_eq!(set.len(), 3);
        assert!(set.contains("user_alpha"));
        assert!(set.contains("user_beta"));
        assert!(set.contains("185.14.22.9"));
    }

    #[test]
    fn xray_config_extracts_only_public_proxy_inbound_ports() {
        let cfg = r#"{
          "log": { "loglevel": "warning" },
          "inbounds": [
            {
              "listen": "127.0.0.1",
              "port": 62789,
              "protocol": "dokodemo-door",
              "settings": { "address": "127.0.0.1" },
              "tag": "api"
            },
            {
              "listen": null,
              "port": 8443,
              "protocol": "vless",
              "settings": {
                "clients": [
                  { "id": "1111-2222", "email": "alice@test", "port": 9999 }
                ],
                "decryption": "none"
              },
              "streamSettings": { "network": "tcp", "security": "none" },
              "tag": "inbound-8443"
            },
            {
              "listen": "0.0.0.0",
              "port": "3389",
              "protocol": "vless",
              "tag": "inbound-3389"
            }
          ]
        }"#;
        let ports = extract_xray_public_inbound_ports(cfg);
        assert_eq!(ports, vec![3389, 8443]);
    }

    #[test]
    fn proc_tcp_unifies_ipv4_and_v4mapped_ipv6_and_skips_non_established() {
        // 5.120.10.11 -> [5, 120, 10, 11] -> ne_bytes hex
        let ip1_ne = u32::from_ne_bytes([5, 120, 10, 11]);
        let ip2_ne = u32::from_ne_bytes([91, 98, 44, 12]);
        let lo_ne = u32::from_ne_bytes([127, 0, 0, 1]);
        let ffff_ne = u32::from_ne_bytes([0, 0, 0xff, 0xff]);

        // Port 8443 = 0x20FB, Port 3389 = 0x0D3D, Port 443 = 0x01BB
        let proc_v4 = format!(
            "  sl  local_address rem_address   st tx_queue rx_queue\n\
               0: 00000000:20FB {:08X}:D100 01 00000000:00000000\n\
               1: 00000000:20FB {:08X}:D101 06 00000000:00000000\n\
               2: 00000000:20FB {:08X}:D102 01 00000000:00000000\n\
               3: 00000000:01BB {:08X}:D103 01 00000000:00000000\n",
            ip1_ne, // established on 8443 -> count!
            ip2_ne, // TIME_WAIT (06) -> ignore!
            lo_ne,  // 127.0.0.1 -> ignore!
            ip2_ne, // port 443 (not xray inbound) -> ignore!
        );
        // Same ip1 via ::ffff:5.120.10.11 on port 3389 (must dedup with ip1!), plus ip2 via ::ffff:91.98.44.12 on 8443
        let proc_v6 = format!(
            "  sl  local_address                         rem_address                        st\n\
               0: 00000000000000000000000000000000:0D3D 0000000000000000{:08X}{:08X}:E201 01\n\
               1: 00000000000000000000000000000000:20FB 0000000000000000{:08X}{:08X}:E202 01\n",
            ffff_ne, ip1_ne,
            ffff_ne, ip2_ne,
        );

        let mut set = HashSet::new();
        let mut buf = String::new();
        parse_proc_tcp_reader(&mut Cursor::new(proc_v4.as_bytes()), &[3389, 8443], &mut set, &mut buf);
        parse_proc_tcp_reader(&mut Cursor::new(proc_v6.as_bytes()), &[3389, 8443], &mut set, &mut buf);
        assert_eq!(set.len(), 2);
    }
}
