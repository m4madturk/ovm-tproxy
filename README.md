# ovm-tproxy

**Ultra-lightweight, zero-dependency, thread-per-core Linux `TPROXY -> SOCKS5` engine written in Rust.**

Built as a drop-in replacement for heavy general-purpose proxy cores (such as `sing-box` / Go-based proxies) on high-concurrency Linux VPN edge routers. It natively reads standard `/etc/sing-box/config.json` files and forwards both **TCP** and **UDP** transparent proxy traffic over **RFC 1928 / RFC 1929 SOCKS5** (`CONNECT` & `UDP ASSOCIATE`) with an **adaptive `L1-Copy -> splice(2)` data plane**, **0-RTT pipelined SOCKS5 + early-data piggybacking**, and a **zero-allocation TTL DNS cache + persistent multiplexed `UDP ASSOCIATE` DNS relay**.

---

## Real Production Benchmarks (`sing-box 1.13.13` vs `ovm-tproxy v0.6.0`)

Measured live on production Linux 7.0 VPN edge nodes (~210–240 concurrent OpenVPN DCO users, ~250–350 Mbps per node, 6–8 vCPU Xeon E5-2697 v2):

### Live Head-to-Head Comparison (Same Fleet, 30s Steady-State)

| Metric | `sing-box 1.13.13` (Go) | `ovm-tproxy v0.5.0` (Pure `splice`) | **`ovm-tproxy v0.6.0` (Hybrid + 0-RTT + DNS Mux)** | Gain vs `sing-box` |
|---|---:|---:|---:|---:|
| **CPU Efficiency (`%CPU / 100 Mbps`)** | `39.8%` | `27.2%` | **`22.4%`** | **`1.78×` (`-43.7%`) more efficient** |
| **Engine Total CPU (`USR + SYS`)** | `96.6 – 120.7%` | `75.1 – 91.0%` | **`70.1%` (@ `313 Mbps`)** | **`-27% to -42%` CPU** |
| **User-Space CPU (`USR`)** | `16.4 – 19.4%` | `3.3 – 3.9%` | **`3.5%`** | **`4.7× – 5.5×` less User CPU** |
| **Process RAM (`VmRSS` / `Peak HWM`)** | `155.3 / 281.9 MB` | `11.5 – 13.8 MB` | **`12.7 / 12.7 MB`** | **`12× – 22×` less RAM** |
| **Total Cgroup RAM (User + Kernel)** | `184.5 – 238.8 MB` | `55.9 – 124.9 MB` | **`58.9 MB`** | **`3.1× – 4.0×` less total memory** |
| **Open File Descriptors (`FD`)** | `22,340 – 25,070` | `8,215 – 9,432` | **`6,834`** | **`3.3× – 3.7×` fewer FDs** |
| **Active UDP Sessions** | `188 – 228` | `132 – 326` | **`64`** | **`3× – 5×` fewer UDP sessions** |
| **DNS Resolution** | Per-query TCP+UDP | 10s expiry | **`~30 µs` RAM cache hit (`42%+` in 3m) + 1 persistent mux** | **Eliminates `~99.98%` DNS SOCKS5 handshakes** |
| **TCP Handshake** | 3–4 RTT sequential | 3–4 RTT sequential | **0-RTT Pipelined + TLS Early Data (`100%`)** | **1 single write for Greeting+Auth+CONNECT+ClientHello** |
| **UDP Packet Loss (`RcvbufErrors`)** | `0` | `0` | **`0` (`0.000%`, `6× d0`)** | **Zero drops** |
| **Stripped Native Binary Size** | `66.0 MB` | `529 KB` | **`549 KB`** | **`120×` smaller binary** |

---

## Architecture & Highlights (`v0.6.0`)

- **Zero External Crates:** Pure Rust 2024 (`std` + direct Linux x86_64 libc FFI) — no `tokio`, no `serde`, no GC pauses.
- **Adaptive Hybrid TCP Data Plane (`--mode auto`):** Live VPN traffic is `~74%` small packets (`<= 4 KB`). New connections start in lock-free L1-hot `recv -> send` (eliminating `pipe->mutex` and `struct page` refcounts on interactive/chat/TLS traffic) and **automatically promote to kernel zero-copy `splice(2)`** once a stream hits `>= 16 KB` single read or `>= 64 KB` cumulative bytes — carrying `>83%` of total bytes zero-copy with `12×` fewer pipe pool leases.
- **0-RTT Pipelined SOCKS5 + Early Data:** Blasts `[Greeting | UserPass | CONNECT | client early data]` in a single `send()` syscall (piggybacking already-buffered `TLS ClientHello` / HTTP requests without breaking server-speaks-first protocols like SSH/SMTP).
- **Zero-Alloc TTL DNS Cache + Persistent `UDP ASSOCIATE` Mux (`dns_mux.rs`):**
  - Per-worker lock-free DNS cache (2,048 entries, zero heap allocation on hit) with strict RFC 1035 validation, EDNS Client Subnet bypass, DNSSEC `DO`-bit separation, and live per-RR TTL decrement.
  - Cache misses multiplex over **1 persistent `UDP ASSOCIATE` tunnel per worker** using salted 16-bit TXID remapping (`[5-bit salt | 11-bit slot]`) with automatic reconnect on upstream restart.
- **Thread-per-Core `SO_REUSEPORT` + Zero-`epoll_ctl(MOD)` `EPOLLET`:** 1:1 CPU-pinned workers, generational slab (`GenSlab`), shared per-worker LRU `IP_TRANSPARENT` UDP reply socket cache, `15s` half-close TCP zombie sweep, and `udp:443` QUIC drop.
- **Drop-In Compatibility:** Reads `/etc/sing-box/config.json` directly and serves live JSON telemetry on `:9090` (`/metrics`, `/connections`, `/health`).

---

## Build

Requires Rust 2024 edition (`rustc >= 1.85`) on Linux x86_64:

```bash
RUSTFLAGS="-C target-cpu=native" cargo build --release
cargo test
```

Output binary: `target/release/ovm-tproxy` (`~549 KB`, `lto = "fat"`, stripped).

---

## Usage

```bash
# Validate an existing sing-box config
ovm-tproxy check -c /etc/sing-box/config.json

# Verify live upstream SOCKS5 TCP + UDP connectivity (HTTP + DNS probe)
ovm-tproxy selftest -c /etc/sing-box/config.json

# Run production engine (auto-detects CPU cores, default --mode auto)
ovm-tproxy run -c /etc/sing-box/config.json

# Optional flags
ovm-tproxy run -c /etc/sing-box/config.json \
  --workers 6 \
  --mode auto|splice|copy \
  --no-pipeline \
  --no-dns-cache \
  --no-dns-mux \
  --metrics 127.0.0.1:9090
```

### Live Telemetry

```bash
curl -s http://127.0.0.1:9090/metrics
```

Returns active/total TCP & UDP connections, `tcp_pipelined`, `tcp_early_bytes`, `tcp_promoted_splice`, `dns_cache_hits`/`dns_cache_hit_pct`, `dns_mux_queries`, `zero_copy_pct`, pipe pool stats, `vip_active_streams`/`vip_bulk_streams`, live `ovpn_online`/`v2ray_online` subscriber counts, `tcp_half_closed_swept`, RSS memory, and open FDs.

### Systemd Deployment

See [`systemd/ovm-tproxy.service`](systemd/ovm-tproxy.service). Grant `CAP_NET_ADMIN`, `CAP_NET_BIND_SERVICE`, and `CAP_SYS_RESOURCE` with `LimitNOFILE=524288`.

---

## License

[MIT](LICENSE)
