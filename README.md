# ovm-tproxy

**Ultra-lightweight, zero-dependency, thread-per-core Linux `splice(2)` zero-copy `TPROXY -> SOCKS5` engine written in Rust.**

Built as a drop-in replacement for heavy general-purpose proxy cores (such as `sing-box` / Go-based proxies) on high-concurrency Linux VPN edge routers. It natively reads standard `/etc/sing-box/config.json` files and forwards both **TCP** and **UDP** transparent proxy traffic over **RFC 1928 / RFC 1929 SOCKS5** (`CONNECT` & `UDP ASSOCIATE`) with minimal memory footprint and near-zero user-space CPU.

---

## Real Production Benchmarks (`sing-box 1.13.13` vs `ovm-tproxy v0.5.0`)

Measured live on production Linux 7.0 VPN edge nodes (~210–240 concurrent OpenVPN DCO users, ~300 Mbps per node, 6–8 vCPU Xeon E5-2697 v2):

### Single-Node Head-to-Head (~220 users, ~110–300 Mbps)

| Metric | `sing-box 1.13.13` (Go) | `ovm-tproxy v0.5.0` (Rust) | Improvement |
|---|---:|---:|---:|
| **Process RAM (`VmRSS`)** | `129 – 158 MB` | **`6.2 – 6.8 MB`** | **`21× – 25×` less RAM** |
| **Peak RAM (`VmHWM`)** | `164 – 190 MB` | **`6.2 – 6.8 MB`** | **`25× – 30×` less Peak RAM** |
| **Total Cgroup RAM (User + Kernel)** | `162 – 180 MB` | **`49 – 77 MB`** | **`2.4× – 3.3×` less memory** |
| **Engine CPU (Total `USR + SYS`)** | `112.6 – 120.7%` | **`52.6 – 69.6%`** | **`-42% to -53%` CPU** |
| **User-Space CPU (`USR`)** | `15.5 – 19.4%` | **`2.7 – 3.7%`** | **`5× – 6.3×` less User CPU** |
| **Open File Descriptors (`FD`)** | `18,065 – 21,761` | **`6,453 – 7,575`** | **`2.7× – 3.4×` fewer FDs** |
| **Threads** | `21 – 25` | **`9 – 11`** (1:1 CPU-pinned) | **`2.5×` fewer threads** |
| **Zero-Copy TCP Data Plane** | `0%` (userspace copy) | **`~98%` (`splice(2)`)** | **Zero userspace payload copy** |
| **UDP Packet Loss (`RcvbufErrors`)** | `0` | **`0` (`0.000%`)** | **Zero drops (`SO_REUSEPORT`)** |
| **Static Stripped Binary Size** | `66.0 MB` | **`529 KB`** | **`128×` smaller binary** |

### 4-Node Live Fleet Rollout (~865 users, ~1.17 Gbps combined)

| Fleet Aggregate (4 Edge Nodes) | Before (`sing-box`) | After (`ovm-tproxy v0.5.0`) | Delta |
|---|---:|---:|---:|
| **Total Engine CPU** | `411.7%` | **`318.9%`** | **`-92.8%` (~1 full core saved)** |
| **User-Space CPU (`USR`)** | `69.5%` | **`13.0%`** | **`-81.3%` (`5.35×` lower)** |
| **Process RAM (`RSS`)** | `590.6 MB` | **`26.0 MB`** | **`-95.6%` (`22.7×` lower)** |
| **Cgroup Total RAM** | `692.6 MB` | **`240.2 MB`** | **`-65.3%` (`2.88×` lower)** |
| **Open FDs** | `78,154` | **`28,737`** | **`-63.2%` (`49,417` fewer FDs)** |

---

## Architecture & Highlights

- **Zero External Crates:** Pure Rust (`std` + direct Linux x86_64 libc FFI) — no `tokio`, no `serde`, no runtime bloat, zero garbage collection pauses.
- **Thread-per-Core `SO_REUSEPORT` + 1:1 CPU Affinity:** Each worker pins to a dedicated CPU core with its own lock-free `epoll`, generational slab (`GenSlab`), and `PipePool`.
- **Zero-`epoll_ctl(MOD)` Edge-Triggered Loop (`EPOLLET`):** Sockets are registered once per lifetime; explicit readiness tracking eliminates spin loops and redundant syscalls.
- **Kernel Zero-Copy TCP (`splice(2)`):** Streams TCP payloads directly between sockets through a thread-local pool of reusable 256 KB kernel pipes (`>99.98%` pool hit rate) with clean half-close (`SHUT_WR`) propagation and automatic `15s` idle half-close sweeping.
- **High-Throughput Transparent UDP:** Full RFC 1928 `UDP ASSOCIATE` with initial packet queuing (zero first-packet drop during handshake), per-worker shared LRU `IP_TRANSPARENT` reply socket cache, automatic `udp:443` QUIC rejection, and smart `10s` DNS-only idle expiry (`60s` for gaming/VoIP/general UDP).
- **Drop-In Compatibility:** Reads `/etc/sing-box/config.json` directly (`tproxy` inbound, `socks` / `direct` outbounds, `ip_is_private`, `udp:443` reject) and serves lightweight JSON telemetry on `:9090` (`/metrics`, `/connections`, `/health`).

---

## Build

Requires Rust 2024 edition (`rustc >= 1.85`) on Linux x86_64:

```bash
RUSTFLAGS="-C target-cpu=native" cargo build --release
cargo test
```

Output binary: `target/release/ovm-tproxy` (~`530 KB`, LTO + stripped).

---

## Usage

```bash
# Validate an existing sing-box config
ovm-tproxy check -c /etc/sing-box/config.json

# Verify live upstream SOCKS5 TCP + UDP connectivity (HTTP + DNS probe)
ovm-tproxy selftest -c /etc/sing-box/config.json

# Run production engine (auto-detects CPU cores)
ovm-tproxy run -c /etc/sing-box/config.json

# Optional overrides
ovm-tproxy run -c /etc/sing-box/config.json --workers 6 --mode splice --metrics 127.0.0.1:9090
```

### Live Telemetry

```bash
curl -s http://127.0.0.1:9090/metrics
```

Returns active/total TCP & UDP connections, zero-copy `splice(2)` percentage, byte counters, pipe pool hit/miss/discard counts, half-close & DNS sweep stats, RSS memory, and open FDs.

### Systemd Deployment

See [`systemd/ovm-tproxy.service`](systemd/ovm-tproxy.service). Grant `CAP_NET_ADMIN`, `CAP_NET_BIND_SERVICE`, and `CAP_SYS_RESOURCE` (so non-root `256 KB` splice pipes bypass `fs.pipe-user-pages-soft` downgrading) with `LimitNOFILE=524288`.

---

## License

[MIT](LICENSE)
