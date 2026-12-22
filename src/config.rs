//! Native `/etc/sing-box/config.json` configuration loader & routing policy.

use std::fs;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::path::Path;

use crate::json::{self, Value};

#[derive(Debug, Clone)]
pub struct Socks5Upstream {
    pub tag: String,
    pub addr: SocketAddr,
    pub username: Option<String>,
    pub password: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RelayMode {
    Auto,
    Splice,
    Copy,
}

#[derive(Debug, Clone)]
pub struct EngineConfig {
    pub listen_addr: SocketAddr,
    pub udp_timeout_sec: u64,
    pub udp_dns_timeout_sec: u64,
    pub tcp_idle_timeout_sec: u64,
    pub tcp_half_close_timeout_sec: u64,
    pub upstream: Option<Socks5Upstream>, // None => direct
    pub bypass_private_ip: bool,
    pub reject_udp_443: bool,
    pub metrics_addr: Option<SocketAddr>,
    pub workers: usize,
    pub pipe_size: usize,
    pub udp_buf_size: usize,
    pub relay_mode: RelayMode,
    pub socks5_pipeline: bool,
    pub dns_mux: bool,
    pub dns_cache: bool,
    pub octolink_enabled: bool,
    pub telemetry_only: bool,
    pub client_notsent_lowat: u32,
    pub client_quickack: bool,
    pub client_cc: Option<String>,
    pub client_maxseg: u32,
}

impl EngineConfig {
    pub fn from_singbox_file(path: &Path) -> Result<Self, String> {
        let raw = fs::read_to_string(path)
            .map_err(|e| format!("failed to read {}: {}", path.display(), e))?;
        Self::from_singbox_str(&raw)
    }

    pub fn from_singbox_str(raw: &str) -> Result<Self, String> {
        let root = json::parse(raw)?;

        // 1. Parse tproxy inbound
        let inbounds = root
            .get("inbounds")
            .and_then(Value::as_arr)
            .ok_or_else(|| "missing 'inbounds' array".to_string())?;
        let tproxy = inbounds
            .iter()
            .find(|ib| ib.get("type").and_then(Value::as_str) == Some("tproxy"))
            .ok_or_else(|| "no inbound with type == 'tproxy'".to_string())?;

        let listen_ip_str = tproxy
            .get("listen")
            .and_then(Value::as_str)
            .unwrap_or("0.0.0.0");
        let listen_ip: IpAddr = listen_ip_str
            .parse()
            .map_err(|e| format!("invalid listen IP '{}': {}", listen_ip_str, e))?;
        let listen_port_u64 = tproxy
            .get("listen_port")
            .and_then(Value::as_u64)
            .ok_or_else(|| "missing tproxy listen_port".to_string())?;
        if listen_port_u64 == 0 || listen_port_u64 > 65535 {
            return Err(format!("invalid tproxy listen_port {}", listen_port_u64));
        }
        let listen_port = listen_port_u64 as u16;

        let udp_timeout_sec = tproxy
            .get("udp_timeout")
            .and_then(Value::as_str)
            .map(parse_duration_sec)
            .transpose()?
            .unwrap_or(60);

        // 2. Parse route rules & final tag
        let route = root.get("route");
        let final_tag = route
            .and_then(|r| r.get("final"))
            .and_then(Value::as_str)
            .unwrap_or("direct");

        let mut bypass_private_ip = false;
        let mut reject_udp_443 = false;
        if let Some(rules) = route.and_then(|r| r.get("rules")).and_then(Value::as_arr) {
            for rule in rules {
                if rule.get("ip_is_private").and_then(Value::as_bool) == Some(true)
                    && rule.get("outbound").and_then(Value::as_str) == Some("direct")
                {
                    bypass_private_ip = true;
                }
                if rule.get("network").and_then(Value::as_str) == Some("udp")
                    && rule.get("port").and_then(Value::as_u64) == Some(443)
                    && rule.get("action").and_then(Value::as_str) == Some("reject")
                {
                    reject_udp_443 = true;
                }
            }
        }

        // 3. Parse chosen outbound
        let outbounds = root
            .get("outbounds")
            .and_then(Value::as_arr)
            .ok_or_else(|| "missing 'outbounds' array".to_string())?;

        let chosen = outbounds
            .iter()
            .find(|ob| ob.get("tag").and_then(Value::as_str) == Some(final_tag))
            .ok_or_else(|| format!("route.final outbound '{}' not found", final_tag))?;

        let ob_type = chosen
            .get("type")
            .and_then(Value::as_str)
            .unwrap_or("direct");

        let upstream = match ob_type {
            "direct" => None,
            "socks" => {
                let server = chosen
                    .get("server")
                    .and_then(Value::as_str)
                    .ok_or_else(|| "socks outbound missing 'server'".to_string())?;
                let port_u64 = chosen
                    .get("server_port")
                    .and_then(Value::as_u64)
                    .ok_or_else(|| "socks outbound missing 'server_port'".to_string())?;
                if port_u64 == 0 || port_u64 > 65535 {
                    return Err(format!("invalid socks server_port {}", port_u64));
                }
                let port = port_u64 as u16;
                let ip: IpAddr = server
                    .parse()
                    .map_err(|e| format!("socks server must be IP ('{}'): {}", server, e))?;
                let username = chosen
                    .get("username")
                    .and_then(Value::as_str)
                    .filter(|s| !s.is_empty())
                    .map(String::from);
                let password = chosen
                    .get("password")
                    .and_then(Value::as_str)
                    .map(String::from);
                if username.as_deref().map_or(false, |u| u.len() > 255)
                    || password.as_deref().map_or(false, |p| p.len() > 255)
                {
                    return Err("socks5 username/password exceeds 255 bytes".to_string());
                }
                Some(Socks5Upstream {
                    tag: final_tag.to_string(),
                    addr: SocketAddr::new(ip, port),
                    username,
                    password,
                })
            }
            other => {
                return Err(format!("unsupported outbound type '{}'", other));
            }
        };

        // 4. Optional clash_api / metrics controller
        let metrics_addr = root
            .get("experimental")
            .and_then(|e| e.get("clash_api"))
            .and_then(|c| c.get("external_controller"))
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
            .map(|s| {
                s.parse::<SocketAddr>()
                    .map_err(|e| format!("invalid external_controller '{}': {}", s, e))
            })
            .transpose()?;

        let cpus = std::thread::available_parallelism()
            .map(|n| n.get())
            .unwrap_or(4);

        let telemetry_only = root
            .get("telemetry_only")
            .and_then(Value::as_bool)
            .unwrap_or(false);

        Ok(EngineConfig {
            listen_addr: SocketAddr::new(listen_ip, listen_port),
            udp_timeout_sec: udp_timeout_sec.max(5),
            udp_dns_timeout_sec: udp_timeout_sec.clamp(5, 10),
            tcp_idle_timeout_sec: 300,
            tcp_half_close_timeout_sec: 15,
            upstream,
            bypass_private_ip,
            reject_udp_443,
            metrics_addr,
            workers: cpus,
            pipe_size: 512 * 1024,
            udp_buf_size: 4 * 1024 * 1024,
            relay_mode: RelayMode::Auto,
            socks5_pipeline: true,
            dns_mux: !telemetry_only,
            dns_cache: !telemetry_only,
            octolink_enabled: true,
            telemetry_only,
            client_notsent_lowat: 65536,
            client_quickack: true,
            client_cc: None,
            client_maxseg: 1200,
        })
    }
}

pub fn parse_duration_sec(s: &str) -> Result<u64, String> {
    let s = s.trim();
    if let Some(v) = s.strip_suffix('s') {
        v.parse::<u64>()
            .map_err(|_| format!("invalid duration '{}'", s))
    } else if let Some(v) = s.strip_suffix('m') {
        v.parse::<u64>()
            .ok()
            .and_then(|m| m.checked_mul(60))
            .ok_or_else(|| format!("invalid duration '{}'", s))
    } else if let Some(v) = s.strip_suffix('h') {
        v.parse::<u64>()
            .ok()
            .and_then(|h| h.checked_mul(3600))
            .ok_or_else(|| format!("invalid duration '{}'", s))
    } else {
        s.parse::<u64>()
            .map_err(|_| format!("invalid duration '{}'", s))
    }
}

#[inline]
pub fn is_private_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => is_private_v4(v4),
        IpAddr::V6(v6) => {
            if let Some(mapped) = v6.to_ipv4_mapped() {
                is_private_v4(mapped)
            } else {
                is_private_v6(v6)
            }
        }
    }
}

#[inline]
fn is_private_v4(ip: Ipv4Addr) -> bool {
    let o = ip.octets();
    o[0] == 10
        || o[0] == 127
        || o[0] == 0
        || (o[0] == 172 && (16..=31).contains(&o[1]))
        || (o[0] == 192 && o[1] == 168)
        || (o[0] == 169 && o[1] == 254)
        || (o[0] == 100 && (64..=127).contains(&o[1]))
        || o[0] >= 224
}

#[inline]
fn is_private_v6(ip: Ipv6Addr) -> bool {
    let s = ip.segments();
    ip.is_loopback()
        || ip.is_unspecified()
        || (s[0] & 0xfe00) == 0xfc00
        || (s[0] & 0xffc0) == 0xfe80
        || (s[0] & 0xff00) == 0xff00
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_singbox_tproxy_config() {
        let cfg_str = r#"{
          "inbounds": [{"type": "tproxy", "listen": "0.0.0.0", "listen_port": 12345, "udp_timeout": "60s"}],
          "outbounds": [
            {"type": "direct", "tag": "direct"},
            {"type": "socks", "tag": "socks-upstream", "version": "5", "server": "10.0.0.2", "server_port": 1080, "username": "u1", "password": "p1"}
          ],
          "route": {
            "rules": [
              {"network": "udp", "port": 443, "action": "reject"},
              {"ip_is_private": true, "outbound": "direct"}
            ],
            "final": "socks-upstream"
          },
          "experimental": {"clash_api": {"external_controller": "127.0.0.1:9090"}}
        }"#;
        let cfg = EngineConfig::from_singbox_str(cfg_str).unwrap();
        assert_eq!(cfg.listen_addr.port(), 12345);
        assert_eq!(cfg.udp_timeout_sec, 60);
        assert_eq!(cfg.udp_buf_size, 4 * 1024 * 1024);
        assert!(cfg.bypass_private_ip);
        assert!(cfg.reject_udp_443);
        let up = cfg.upstream.unwrap();
        assert_eq!(up.addr, "10.0.0.2:1080".parse().unwrap());
        assert_eq!(up.username.as_deref(), Some("u1"));
        assert_eq!(up.password.as_deref(), Some("p1"));
    }

    #[test]
    fn private_ip_detection() {
        assert!(is_private_ip("10.0.0.2".parse().unwrap()));
        assert!(is_private_ip("192.168.1.1".parse().unwrap()));
        assert!(is_private_ip("172.16.0.1".parse().unwrap()));
        assert!(is_private_ip("127.0.0.1".parse().unwrap()));
        assert!(!is_private_ip("1.1.1.1".parse().unwrap()));
        assert!(!is_private_ip("8.8.8.8".parse().unwrap()));
    }
}
