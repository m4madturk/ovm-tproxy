//! `ovm-tproxy` — Ultra-High-Performance Thread-per-Core Zero-Copy Rust TPROXY -> SOCKS5 Engine.
//!
//! Drop-in CLI compatibility with `/etc/sing-box/config.json`:
//!   ovm-tproxy run -c /etc/sing-box/config.json [--workers N]
//!   ovm-tproxy check -c /etc/sing-box/config.json
//!   ovm-tproxy version

mod config;
mod dns_cache;
mod dns_mux;
mod json;
mod metrics;
mod octolink;
mod octosync;
mod pipe_pool;
mod socks5;
mod sys;
mod tcp_conn;
mod udp_relay;
mod vip_valve;
mod worker;

use std::env;
use std::io::{Read, Write};
use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4, TcpStream, UdpSocket};
use std::path::PathBuf;
use std::process;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use config::{EngineConfig, RelayMode};
use metrics::Metrics;

static GLOBAL_SHUTDOWN: AtomicBool = AtomicBool::new(false);

extern "C" fn handle_term_signal(_sig: i32) {
    GLOBAL_SHUTDOWN.store(true, Ordering::Relaxed);
}

fn print_usage() {
    eprintln!(
        "{}\n{}\n{}\n{}\n{}\n{}",
        concat!(
            "ovm-tproxy ",
            env!("CARGO_PKG_VERSION"),
            " — Swiss-Watch Hardened Symbiotic Dual-Core Rust TPROXY Engine (OpenVPN DCO Burst-Paced 128KB/1MB RAM Cushion + Anti-Poison DNS + Standby Retry + OctoLink v1 + OctoSync 131K Hive-Mind DNS)"
        ),
        "Usage:",
        "  ovm-tproxy run -c <config.json> [--workers N] [--mode auto|splice|copy] [--telemetry-only] [--client-notsent-lowat BYTES] [--client-cc ALGO] [--client-maxseg BYTES] [--no-client-quickack] [--no-pipeline] [--no-dns-cache] [--no-dns-mux] [--no-octolink] [--metrics 127.0.0.1:9090]",
        "  ovm-tproxy check -c <config.json>",
        "  ovm-tproxy selftest -c <config.json>",
        "  ovm-tproxy version"
    );
}

fn main() {
    let args: Vec<String> = env::args().collect();
    let mut mode = "run".to_string();
    let mut cfg_path = PathBuf::from("/etc/sing-box/config.json");
    let mut workers_override: Option<usize> = None;
    let mut metrics_override: Option<String> = None;
    let mut relay_mode_override: Option<RelayMode> = None;
    let mut disable_pipeline = false;
    let mut disable_dns_cache = false;
    let mut disable_dns_mux = false;
    let mut disable_octolink = false;
    let mut force_telemetry_only = false;
    let mut client_lowat_override: Option<u32> = None;
    let mut client_cc_override: Option<String> = None;
    let mut client_maxseg_override: Option<u32> = None;
    let mut disable_client_quickack = false;

    let mut i = 1;
    while i < args.len() {
        match args[i].as_str() {
            "run" | "check" | "selftest" | "version" => {
                mode = args[i].clone();
            }
            "-c" | "--config" => {
                i += 1;
                if let Some(p) = args.get(i) {
                    cfg_path = PathBuf::from(p);
                }
            }
            "-C" => {
                i += 1;
                if let Some(d) = args.get(i) {
                    cfg_path = PathBuf::from(d).join("config.json");
                }
            }
            "-D" => {
                i += 1;
            }
            "--workers" | "-w" => {
                i += 1;
                if let Some(w) = args.get(i) {
                    workers_override = w.parse().ok();
                }
            }
            "--mode" => {
                i += 1;
                if let Some(m) = args.get(i) {
                    relay_mode_override = match m.as_str() {
                        "auto" => Some(RelayMode::Auto),
                        "splice" => Some(RelayMode::Splice),
                        "copy" => Some(RelayMode::Copy),
                        other => {
                            eprintln!("invalid --mode '{}' (use auto, splice, or copy)", other);
                            process::exit(2);
                        }
                    };
                }
            }
            "--no-pipeline" => disable_pipeline = true,
            "--no-dns-cache" => disable_dns_cache = true,
            "--no-dns-mux" => disable_dns_mux = true,
            "--no-octolink" => disable_octolink = true,
            "--telemetry-only" => force_telemetry_only = true,
            "--no-client-quickack" => disable_client_quickack = true,
            "--client-notsent-lowat" => {
                i += 1;
                if let Some(v) = args.get(i) {
                    client_lowat_override = v.parse().ok();
                }
            }
            "--client-cc" => {
                i += 1;
                if let Some(v) = args.get(i) {
                    client_cc_override = Some(v.clone());
                }
            }
            "--client-maxseg" => {
                i += 1;
                if let Some(v) = args.get(i) {
                    client_maxseg_override = v.parse().ok();
                }
            }
            "--metrics" => {
                i += 1;
                if let Some(m) = args.get(i) {
                    metrics_override = Some(m.clone());
                }
            }
            "-h" | "--help" => {
                print_usage();
                return;
            }
            other => {
                eprintln!("unknown argument: {}", other);
                print_usage();
                process::exit(2);
            }
        }
        i += 1;
    }

    if mode == "version" {
        println!(
            concat!(
                "ovm-tproxy ",
                env!("CARGO_PKG_VERSION"),
                " (Swiss-Watch Hardened: OpenVPN DCO Burst-Paced 128KB/1MB RAM Cushion + Zero-Truncation EPOLLERR + Anti-Poison RFC5452 DNS + Lock-Free Cross-Worker RetryDetector + Standby Early-Data Recovery)"
            )
        );
        return;
    }

    let mut cfg = match EngineConfig::from_singbox_file(&cfg_path) {
        Ok(c) => c,
        Err(e) => {
            eprintln!("config error: {}", e);
            process::exit(1);
        }
    };

    if let Some(w) = workers_override {
        cfg.workers = w.max(1);
    }
    if let Some(rm) = relay_mode_override {
        cfg.relay_mode = rm;
    }
    if disable_pipeline {
        cfg.socks5_pipeline = false;
    }
    if disable_dns_cache {
        cfg.dns_cache = false;
    }
    if disable_dns_mux {
        cfg.dns_mux = false;
    }
    if disable_octolink {
        cfg.octolink_enabled = false;
    }
    if force_telemetry_only {
        cfg.telemetry_only = true;
        cfg.dns_cache = false;
        cfg.dns_mux = false;
    }
    if disable_client_quickack {
        cfg.client_quickack = false;
    }
    if let Some(v) = client_lowat_override {
        cfg.client_notsent_lowat = v;
    }
    if let Some(cc) = client_cc_override {
        cfg.client_cc = if cc.is_empty() || cc == "default" || cc == "inherit" {
            None
        } else {
            Some(cc)
        };
    }
    if let Some(ms) = client_maxseg_override {
        cfg.client_maxseg = ms;
    }
    if let Some(m) = metrics_override {
        cfg.metrics_addr = if m == "off" || m == "none" {
            None
        } else {
            match m.parse() {
                Ok(a) => Some(a),
                Err(e) => {
                    eprintln!("invalid --metrics addr '{}': {}", m, e);
                    process::exit(2);
                }
            }
        };
    }

    if mode == "check" {
        println!(
            "OK: listen={} workers={} mode={:?} udp_timeout={}s quic_reject={} private_direct={} upstream={:?}",
            cfg.listen_addr,
            cfg.workers,
            cfg.relay_mode,
            cfg.udp_timeout_sec,
            cfg.reject_udp_443,
            cfg.bypass_private_ip,
            cfg.upstream.as_ref().map(|u| (u.tag.as_str(), u.addr))
        );
        return;
    }

    if mode == "selftest" {
        if let Err(e) = run_live_upstream_selftest(&cfg) {
            eprintln!("SELFTEST_FAIL: {}", e);
            process::exit(1);
        }
        return;
    }

    // Production runtime initialization
    sys::ignore_sigpipe();
    sys::raise_nofile_limit(524_288);
    sys::install_signal_handler(sys::SIGINT, handle_term_signal);
    sys::install_signal_handler(sys::SIGTERM, handle_term_signal);

    let cfg = Arc::new(cfg);
    let metrics = Metrics::new(if cfg.telemetry_only { 1 } else { cfg.workers });
    let dns_cache = if cfg.telemetry_only || !cfg.dns_cache {
        dns_cache::SharedDnsCache::new_minimal()
    } else {
        dns_cache::SharedDnsCache::new()
    };
    let sync_state = octosync::SyncState::new();
    let retry_det = octolink::RetryDetector::new();
    let vip_valve = vip_valve::VipValve::new();
    let shutdown = Arc::new(AtomicBool::new(false));

    // Propagate async-signal-safe GLOBAL_SHUTDOWN into Arc<AtomicBool>
    {
        let sd = Arc::clone(&shutdown);
        std::thread::Builder::new()
            .name("ovm-sigwatch".into())
            .spawn(move || {
                while !GLOBAL_SHUTDOWN.load(Ordering::Relaxed) {
                    std::thread::sleep(std::time::Duration::from_millis(100));
                }
                sd.store(true, Ordering::Relaxed);
            })
            .ok();
    }

    if let Some(maddr) = cfg.metrics_addr {
        metrics::spawn_http_server(maddr, Arc::clone(&metrics), Arc::clone(&shutdown));
    }

    let mut sync_handle = None;
    if cfg.octolink_enabled {
        if let Some(ref up) = cfg.upstream {
            sync_handle = octosync::spawn_octosync_agent(
                up.clone(),
                cfg.telemetry_only,
                Arc::clone(&dns_cache),
                Arc::clone(&sync_state),
                Arc::clone(&metrics),
                Arc::clone(&shutdown),
            );
        }
    }

    if cfg.telemetry_only {
        eprintln!(
            concat!(
                "[ovm-tproxy] starting ",
                env!("CARGO_PKG_VERSION"),
                " | TELEMETRY-ONLY MODE (0 TPROXY workers, 0 DNS cache RAM, 0 standby sockets) | upstream={}"
            ),
            cfg.upstream
                .as_ref()
                .map(|u| format!("octosync://{}", u.addr))
                .unwrap_or_else(|| "none".to_string()),
        );
        if let Some(sh) = sync_handle {
            let _ = sh.join();
        } else {
            while !shutdown.load(Ordering::Relaxed) {
                std::thread::sleep(Duration::from_millis(250));
            }
        }
        eprintln!("[ovm-tproxy] shutdown complete");
        return;
    }

    eprintln!(
        concat!(
            "[ovm-tproxy] starting ",
            env!("CARGO_PKG_VERSION"),
            " | listen={} | workers={} | mode={:?} | octolink={} | vip_valve=128KB-adaptive | client_tcp=(lowat={}B cc={} quickack={} maxseg={}) | pipeline={} | dns_mux={}(131K-SWR-cache={}) | upstream={} | quic_reject={} | udp_timeout={}s(dns={}s) | tcp_hc={}s | pipe={}KB"
        ),
        cfg.listen_addr,
        cfg.workers,
        cfg.relay_mode,
        cfg.octolink_enabled,
        cfg.client_notsent_lowat,
        cfg.client_cc.as_deref().unwrap_or("inherit"),
        cfg.client_quickack,
        cfg.client_maxseg,
        cfg.socks5_pipeline,
        cfg.dns_mux,
        cfg.dns_cache,
        cfg.upstream
            .as_ref()
            .map(|u| format!("socks5://{}", u.addr))
            .unwrap_or_else(|| "direct".to_string()),
        cfg.reject_udp_443,
        cfg.udp_timeout_sec,
        cfg.udp_dns_timeout_sec,
        cfg.tcp_half_close_timeout_sec,
        cfg.pipe_size / 1024,
    );

    let mut handles = Vec::with_capacity(cfg.workers);
    for wid in 0..cfg.workers {
        let c = Arc::clone(&cfg);
        let m = Arc::clone(&metrics);
        let dc = Arc::clone(&dns_cache);
        let ss = Arc::clone(&sync_state);
        let rd = Arc::clone(&retry_det);
        let vv = Arc::clone(&vip_valve);
        let s = Arc::clone(&shutdown);
        let h = std::thread::Builder::new()
            .name(format!("ovm-w{}", wid))
            .spawn(move || {
                if let Err(e) = worker::run_worker(wid, c, m, dc, ss, rd, vv, s) {
                    eprintln!("[ovm-tproxy] worker {} fatal: {}", wid, e);
                    GLOBAL_SHUTDOWN.store(true, Ordering::Relaxed);
                }
            })
            .expect("failed to spawn worker thread");
        handles.push(h);
    }

    for h in handles {
        let _ = h.join();
    }
    eprintln!("[ovm-tproxy] shutdown complete");
}

/// Live upstream interop selftest against a configured SOCKS5 server:
/// Tests BOTH TCP CONNECT (HTTP 204 to 1.1.1.1:80) AND UDP ASSOCIATE (DNS A query to 1.1.1.1:53).
fn run_live_upstream_selftest(cfg: &EngineConfig) -> Result<(), String> {
    let Some(up) = cfg.upstream.as_ref() else {
        return Err("no socks5 upstream configured".into());
    };
    let mut buf = [0u8; 520];

    let do_auth = |s: &mut TcpStream| -> Result<(), String> {
        let mut b = [0u8; 520];
        let n = socks5::encode_greeting(up.username.is_some(), &mut b);
        s.write_all(&b[..n]).map_err(|e| format!("greeting write: {}", e))?;
        let mut rep = [0u8; 2];
        s.read_exact(&mut rep).map_err(|e| format!("greeting read: {}", e))?;
        if rep[0] != socks5::VER {
            return Err(format!("bad socks ver {}", rep[0]));
        }
        if rep[1] == socks5::AUTH_USERPASS {
            let n = socks5::encode_userpass(
                up.username.as_deref().unwrap_or(""),
                up.password.as_deref().unwrap_or(""),
                &mut b,
            )
            .map_err(String::from)?;
            s.write_all(&b[..n]).map_err(|e| format!("auth write: {}", e))?;
            s.read_exact(&mut rep).map_err(|e| format!("auth read: {}", e))?;
            if rep[1] != 0 {
                return Err("socks5 auth rejected".into());
            }
        } else if rep[1] != socks5::AUTH_NONE {
            return Err(format!("unsupported auth method {}", rep[1]));
        }
        Ok(())
    };

    let read_reply = |s: &mut TcpStream| -> Result<Vec<u8>, String> {
        let mut r = vec![0u8; 4];
        s.read_exact(&mut r).map_err(|e| format!("reply hdr read: {}", e))?;
        let exp = match socks5::reply_expected_len(&r).map_err(String::from)? {
            Some(l) => l,
            None => {
                let mut dlen = [0u8; 1];
                s.read_exact(&mut dlen).map_err(|e| format!("reply dlen: {}", e))?;
                r.push(dlen[0]);
                socks5::reply_expected_len(&r)
                    .map_err(String::from)?
                    .ok_or("bad domain len")?
            }
        };
        let mut rest = vec![0u8; exp - r.len()];
        s.read_exact(&mut rest).map_err(|e| format!("reply body: {}", e))?;
        r.extend_from_slice(&rest);
        Ok(r)
    };

    // 1. Live TCP CONNECT -> 1.1.1.1:80 HTTP HEAD/GET
    let t0 = Instant::now();
    let mut s_tcp = TcpStream::connect_timeout(&up.addr, Duration::from_secs(5))
        .map_err(|e| format!("tcp connect upstream {}: {}", up.addr, e))?;
    s_tcp.set_read_timeout(Some(Duration::from_secs(8))).ok();
    s_tcp.set_write_timeout(Some(Duration::from_secs(5))).ok();
    do_auth(&mut s_tcp)?;
    let target_http = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::new(1, 1, 1, 1), 80));
    let n = socks5::encode_request(socks5::CMD_CONNECT, target_http, &mut buf);
    s_tcp.write_all(&buf[..n]).map_err(|e| format!("connect write: {}", e))?;
    let _ = read_reply(&mut s_tcp)?;
    s_tcp
        .write_all(b"HEAD / HTTP/1.1\r\nHost: 1.1.1.1\r\nConnection: close\r\n\r\n")
        .map_err(|e| format!("http write: {}", e))?;
    let mut http_resp = [0u8; 128];
    let hn = s_tcp.read(&mut http_resp).map_err(|e| format!("http read: {}", e))?;
    let first_line = std::str::from_utf8(&http_resp[..hn])
        .unwrap_or("")
        .lines()
        .next()
        .unwrap_or("");
    if !first_line.starts_with("HTTP/1.") {
        return Err(format!("unexpected HTTP response: {:?}", first_line));
    }
    let tcp_ms = t0.elapsed().as_millis();
    println!("SELFTEST_LIVE_XRAY_TCP=PASS|upstream={}|http='{}'|rtt={}ms", up.addr, first_line, tcp_ms);

    // 2. Live UDP ASSOCIATE -> 1.1.1.1:53 DNS query for "example.com"
    let t1 = Instant::now();
    let mut s_udp = TcpStream::connect_timeout(&up.addr, Duration::from_secs(5))
        .map_err(|e| format!("udp ctrl connect: {}", e))?;
    s_udp.set_read_timeout(Some(Duration::from_secs(5))).ok();
    do_auth(&mut s_udp)?;
    let zero = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, 0));
    let n = socks5::encode_request(socks5::CMD_UDP_ASSOCIATE, zero, &mut buf);
    s_udp.write_all(&buf[..n]).map_err(|e| format!("assoc write: {}", e))?;
    let rep = read_reply(&mut s_udp)?;
    let relay_addr = socks5::parse_reply_bind_addr(&rep, up.addr.ip()).map_err(String::from)?;

    // Standard DNS A query for example.com (ID=0x1337)
    let dns_query: [u8; 29] = [
        0x13, 0x37, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        7, b'e', b'x', b'a', b'm', b'p', b'l', b'e', 3, b'c', b'o', b'm', 0,
        0x00, 0x01, 0x00, 0x01,
    ];
    let dns_dst = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::new(1, 1, 1, 1), 53));
    let mut pkt = [0u8; 512];
    let pn = socks5::pack_udp(dns_dst, &dns_query, &mut pkt).ok_or("pack_udp failed")?;
    let usock = UdpSocket::bind("0.0.0.0:0").map_err(|e| format!("udp bind: {}", e))?;
    usock.set_read_timeout(Some(Duration::from_secs(6))).ok();
    usock.send_to(&pkt[..pn], relay_addr).map_err(|e| format!("udp send: {}", e))?;
    let mut rbuf = [0u8; 1024];
    let (rn, _) = usock.recv_from(&mut rbuf).map_err(|e| format!("udp recv: {}", e))?;
    let (remote_src, dns_ans) = socks5::unpack_udp(&rbuf[..rn]).ok_or("unpack_udp failed")?;
    if dns_ans.len() < 12 || dns_ans[0] != 0x13 || dns_ans[1] != 0x37 {
        return Err("invalid DNS answer ID".into());
    }
    let udp_ms = t1.elapsed().as_millis();
    println!(
        "SELFTEST_LIVE_XRAY_UDP=PASS|relay={}|src={}|dns_ans_bytes={}|rtt={}ms",
        relay_addr,
        remote_src,
        dns_ans.len(),
        udp_ms
    );
    Ok(())
}
