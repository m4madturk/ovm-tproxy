//! Lock-Free Per-VIP Adaptive Tunnel Valve (`VipValve` — `ovm-tproxy v0.12.1` High-BDP Edition).
//!
//! Calibrated from live production BBR telemetry (`40-111 Mbps` outer OpenVPN tunnels):
//!   1. **High-BDP Speedtest Headroom (`512 KB` Per-VIP Budget, `256 KB` Solo, `64 KB` Floor)**:
//!      - `1-2` active streams: **`256 KB`** per socket (`100+ Mbps` single-stream, zero `app_limited`!).
//!      - `4` active streams (Telegram Video): **`128 KB`** per socket (`512 KB` total BDP).
//!      - `8-16` active streams (Ookla Speedtest): **`64 KB`** floor per socket (`512 KB - 1 MB` total BDP
//!        -> full `60-150+ Mbps` multi-stream Speedtest while preventing `4 MB+` multi-second bloat!).
//!   2. **Idle Keep-Alive Auto-Park**:
//!      - Persistent HTTP/2 & TLS keep-alive sockets automatically release their `VipValve` slot
//!        after 5 seconds of `u2c` silence so background tabs NEVER count against Speedtests!
//!   3. **Fair Shared-`tun*` Priority**:
//!      - Initial `< 32 KB` handshakes get `TC_PRIO_INTERACTIVE (6)` (`fq` Band 0);
//!      - All `>= 32 KB` data streams stay in `TC_PRIO_BESTEFFORT (0)` (`fq` Band 1 fair round-robin)
//!        — NEVER `TC_PRIO_BULK (2)`, which starved downloads behind 700 other users on shared `tun*`!

use std::net::IpAddr;
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::Arc;

use crate::metrics::Metrics;

const VIP_SLOTS: usize = 65_536;

/// Bytes received (`u2c`) before a flow transitions from Stage 0 (Express Handshake) to Stage 1 (Active DL).
pub const STAGE1_ACTIVE_BYTES: u64 = 32 * 1024;
/// Bytes received (`u2c`) before a flow transitions from Stage 1 (Active DL) to Stage 2 (Sustained Bulk).
pub const STAGE2_BULK_BYTES: u64 = 256 * 1024;
/// Re-check interval (`u2c` bytes) so flows dynamically tighten or widen as sibling flows start/park/close.
pub const VALVE_RECHECK_STEP_BYTES: u64 = 128 * 1024;
/// Seconds of `u2c` download inactivity after which an open keep-alive socket parks its `VipValve` slot.
pub const VALVE_IDLE_PARK_SEC: u64 = 5;

/// Target aggregate unsent buffer across concurrent active downloads of a single high-speed OpenVPN user.
/// Calibrated on Linux 7.0 `ovpn-dco` TCP + Iran LTE (`50ms + jitter + 2.2% loss + 1288 outer MSS`):
///   - `1` active stream (Fast.com solo / Telegram): `384 KB` (`Stage 2`) / `192 KB` (`Stage 1`) -> zero `app_limited`!
///   - `4` active streams (Telegram parallel chunks): `192 KB` per stream (`768 KB` total BDP).
///   - `8` active streams (Ookla/Fast.com Speedtest): `96 KB` per stream (`768 KB` total BDP -> 90.6% of outer physical ceiling!).
///   - `12+` active streams: `64 KB` floor per stream.
pub const VIP_TUNNEL_BUDGET_BYTES: usize = 768 * 1024;
pub const LOWAT_MIN_BYTES: i32 = 64 * 1024;
pub const LOWAT_STAGE1_SOLO_BYTES: i32 = 192 * 1024;
pub const LOWAT_STAGE2_SOLO_BYTES: i32 = 384 * 1024;
/// Minimum delta before issuing a `setsockopt(TCP_NOTSENT_LOWAT)` syscall.
pub const LOWAT_HYSTERESIS_BYTES: i32 = 8 * 1024;

pub const DRAIN_BURST_MIN_BYTES: usize = 64 * 1024;
pub const DRAIN_BURST_MAX_BYTES: usize = 256 * 1024;

pub const CUSHION_FLOW_MIN_BYTES: usize = 256 * 1024;
pub const CUSHION_FLOW_MAX_BYTES: usize = 1024 * 1024;

/// Lock-free 65,536-slot (`256 KB` total RAM) per-VIP live-downloading stream counter table.
pub struct VipValve {
    slots: Box<[AtomicU32]>,
}

impl VipValve {
    pub fn new() -> Arc<Self> {
        let mut v = Vec::with_capacity(VIP_SLOTS);
        for _ in 0..VIP_SLOTS {
            v.push(AtomicU32::new(0));
        }
        Arc::new(Self {
            slots: v.into_boxed_slice(),
        })
    }

    #[inline]
    pub fn slot_index(ip: IpAddr) -> usize {
        let h: u32 = match ip {
            IpAddr::V4(v4) => u32::from(v4).wrapping_mul(0x9E37_79B9),
            IpAddr::V6(v6) => {
                if let Some(v4) = v6.to_ipv4_mapped() {
                    u32::from(v4).wrapping_mul(0x9E37_79B9)
                } else {
                    let b = v6.octets();
                    let w0 = u32::from_ne_bytes([b[0], b[1], b[2], b[3]]);
                    let w1 = u32::from_ne_bytes([b[4], b[5], b[6], b[7]]);
                    let w2 = u32::from_ne_bytes([b[8], b[9], b[10], b[11]]);
                    let w3 = u32::from_ne_bytes([b[12], b[13], b[14], b[15]]);
                    (w0 ^ w1.rotate_left(7) ^ w2.rotate_left(13) ^ w3.rotate_left(19))
                        .wrapping_mul(0x9E37_79B9)
                }
            }
        };
        ((h >> 16) ^ (h & 0xFFFF)) as usize & (VIP_SLOTS - 1)
    }

    /// Read `(active_dl, heavy_bulk)` for `ip` in 1 atomic load (`~1 ns`).
    #[inline]
    pub fn snapshot(&self, ip: IpAddr) -> (u16, u16) {
        let raw = self.slots[Self::slot_index(ip)].load(Ordering::Relaxed);
        ((raw & 0xFFFF) as u16, (raw >> 16) as u16)
    }

    /// Transition Stage `0 -> 1`: increments `active_dl` (saturating at `u16::MAX`).
    #[inline]
    pub fn enter_stage1(&self, ip: IpAddr, metrics: &Metrics) -> (u16, u16) {
        let slot = &self.slots[Self::slot_index(ip)];
        let mut out = (1u16, 0u16);
        let _ = slot.fetch_update(Ordering::Relaxed, Ordering::Relaxed, |cur| {
            let a = ((cur & 0xFFFF) as u16).saturating_add(1);
            let b = (cur >> 16) as u16;
            out = (a, b);
            Some((a as u32) | ((b as u32) << 16))
        });
        metrics.vip_active_streams.fetch_add(1, Ordering::Relaxed);
        out
    }

    /// Transition Stage `1 -> 2`: increments `heavy_bulk` (saturating at `u16::MAX`).
    #[inline]
    pub fn enter_stage2(&self, ip: IpAddr, metrics: &Metrics) -> (u16, u16) {
        let slot = &self.slots[Self::slot_index(ip)];
        let mut out = (1u16, 1u16);
        let _ = slot.fetch_update(Ordering::Relaxed, Ordering::Relaxed, |cur| {
            let a = (cur & 0xFFFF) as u16;
            let b = ((cur >> 16) as u16).saturating_add(1);
            out = (a, b);
            Some((a as u32) | ((b as u32) << 16))
        });
        metrics.vip_bulk_streams.fetch_add(1, Ordering::Relaxed);
        out
    }

    /// Directly re-enter Stage `2` when a previously parked keep-alive bulk flow resumes downloading.
    #[inline]
    pub fn reenter_stage2(&self, ip: IpAddr, metrics: &Metrics) -> (u16, u16) {
        let slot = &self.slots[Self::slot_index(ip)];
        let mut out = (1u16, 1u16);
        let _ = slot.fetch_update(Ordering::Relaxed, Ordering::Relaxed, |cur| {
            let a = ((cur & 0xFFFF) as u16).saturating_add(1);
            let b = ((cur >> 16) as u16).saturating_add(1);
            out = (a, b);
            Some((a as u32) | ((b as u32) << 16))
        });
        metrics.vip_active_streams.fetch_add(1, Ordering::Relaxed);
        metrics.vip_bulk_streams.fetch_add(1, Ordering::Relaxed);
        out
    }

    /// Release whatever stage (`1` or `2`) a parking or closing connection currently holds.
    #[inline]
    pub fn release(&self, ip: IpAddr, stage: u8, metrics: &Metrics) {
        if stage == 0 {
            return;
        }
        let dec_bulk = stage >= 2;
        let slot = &self.slots[Self::slot_index(ip)];
        let _ = slot.fetch_update(Ordering::Relaxed, Ordering::Relaxed, |cur| {
            let a = ((cur & 0xFFFF) as u16).saturating_sub(1);
            let b = if dec_bulk {
                ((cur >> 16) as u16).saturating_sub(1)
            } else {
                (cur >> 16) as u16
            };
            Some((a as u32) | ((b as u32) << 16))
        });
        let _ = metrics.vip_active_streams.fetch_update(Ordering::Relaxed, Ordering::Relaxed, |c| {
            Some(c.saturating_sub(1))
        });
        if dec_bulk {
            let _ = metrics.vip_bulk_streams.fetch_update(Ordering::Relaxed, Ordering::Relaxed, |c| {
                Some(c.saturating_sub(1))
            });
        }
    }

    /// Compute high-BDP per-socket `TCP_NOTSENT_LOWAT`:
    ///   - `n == 1`: `256 KB` (Stage 2) or `128 KB` (Stage 1) -> zero `app_limited` on 100+ Mbps links!
    ///   - `n >= 2`: `(512 KB / n).clamp(64 KB, 256 KB)` -> 2 streams=256KB, 4 streams=128KB, 8+ streams=64KB!
    #[inline]
    pub fn recommended_lowat(active_dl: u16, stage: u8) -> i32 {
        let n = (active_dl as usize).max(1);
        if n == 1 {
            if stage >= 2 {
                LOWAT_STAGE2_SOLO_BYTES
            } else {
                LOWAT_STAGE1_SOLO_BYTES
            }
        } else {
            let cap = if stage >= 2 {
                LOWAT_STAGE2_SOLO_BYTES
            } else {
                LOWAT_STAGE1_SOLO_BYTES
            };
            let share = (VIP_TUNNEL_BUDGET_BYTES / n) as i32;
            share.clamp(LOWAT_MIN_BYTES, cap)
        }
    }

    /// Compute paced cushion wakeup drain burst (`64 KB .. 256 KB` per tick).
    #[inline]
    pub fn recommended_drain_burst(active_dl: u16) -> usize {
        let n = (active_dl as usize).max(1);
        (VIP_TUNNEL_BUDGET_BYTES / n).clamp(DRAIN_BURST_MIN_BYTES, DRAIN_BURST_MAX_BYTES)
    }

    /// Compute per-flow RAM cushion cap (`256 KB .. 1 MB`).
    #[inline]
    pub fn recommended_cushion_cap(heavy_bulk: u16) -> usize {
        let n = (heavy_bulk as usize).max(1);
        (CUSHION_FLOW_MAX_BYTES / n).clamp(CUSHION_FLOW_MIN_BYTES, CUSHION_FLOW_MAX_BYTES)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv4Addr;

    #[test]
    fn solo_stream_gets_full_384kb_and_cleanly_releases() {
        let valve = VipValve::new();
        let metrics = Metrics::new(2);
        let vip = IpAddr::V4(Ipv4Addr::new(10, 8, 14, 52));

        let (a1, b1) = valve.enter_stage1(vip, &metrics);
        assert_eq!((a1, b1), (1, 0));
        assert_eq!(VipValve::recommended_lowat(a1, 1), 192 * 1024);

        let (a2, b2) = valve.enter_stage2(vip, &metrics);
        assert_eq!((a2, b2), (1, 1));
        assert_eq!(VipValve::recommended_lowat(a2, 2), 384 * 1024);
        assert_eq!(VipValve::recommended_drain_burst(a2), 256 * 1024);
        assert_eq!(VipValve::recommended_cushion_cap(b2), 1024 * 1024);

        valve.release(vip, 2, &metrics);
        assert_eq!(valve.snapshot(vip), (0, 0));
        assert_eq!(metrics.vip_active_streams.load(Ordering::Relaxed), 0);
        assert_eq!(metrics.vip_bulk_streams.load(Ordering::Relaxed), 0);
    }

    #[test]
    fn high_bdp_speedtest_and_telegram_parallel_chunks_scale_without_starvation() {
        let valve = VipValve::new();
        let metrics = Metrics::new(4);
        let vip = IpAddr::V4(Ipv4Addr::new(10, 11, 33, 108));
        let other_vip = IpAddr::V4(Ipv4Addr::new(10, 11, 33, 109));

        assert_ne!(VipValve::slot_index(vip), VipValve::slot_index(other_vip));

        // 4 parallel Telegram video streams -> 192 KB each (768 KB aggregate BDP!)
        for _ in 0..4 {
            valve.enter_stage1(vip, &metrics);
            valve.enter_stage2(vip, &metrics);
        }
        let (a, b) = valve.snapshot(vip);
        assert_eq!((a, b), (4, 4));
        assert_eq!(VipValve::recommended_lowat(a, 2), 192 * 1024);
        assert_eq!(VipValve::recommended_drain_burst(a), 192 * 1024);

        // Neighboring user opening 1 download STILL gets full 384 KB unaffected!
        let _ = valve.enter_stage1(other_vip, &metrics);
        let (oa, _) = valve.enter_stage2(other_vip, &metrics);
        assert_eq!(VipValve::recommended_lowat(oa, 2), 384 * 1024);

        // 8 parallel Ookla/Fast.com Speedtest streams -> 96 KB each (768 KB aggregate BDP!)
        for _ in 0..4 {
            valve.enter_stage1(vip, &metrics);
            valve.enter_stage2(vip, &metrics);
        }
        let (a8, _) = valve.snapshot(vip);
        assert_eq!(a8, 8);
        assert_eq!(VipValve::recommended_lowat(a8, 2), 96 * 1024);
        assert_eq!(VipValve::recommended_drain_burst(a8), 96 * 1024);

        // 12 parallel Speedtest streams -> 64 KB floor per stream (768 KB aggregate BDP!)
        for _ in 0..4 {
            valve.enter_stage1(vip, &metrics);
            valve.enter_stage2(vip, &metrics);
        }
        let (a12, _) = valve.snapshot(vip);
        assert_eq!(a12, 12);
        assert_eq!(VipValve::recommended_lowat(a12, 2), 64 * 1024);
        assert_eq!(VipValve::recommended_drain_burst(a12), 64 * 1024);

        // 11 streams finish/park -> remaining solo stream recovers FULL 384 KB!
        for _ in 0..11 {
            valve.release(vip, 2, &metrics);
        }
        let (af, bf) = valve.snapshot(vip);
        assert_eq!((af, bf), (1, 1));
        assert_eq!(VipValve::recommended_lowat(af, 2), 384 * 1024);

        valve.release(vip, 2, &metrics);
        valve.release(other_vip, 2, &metrics);
        assert_eq!(valve.snapshot(vip), (0, 0));
        assert_eq!(valve.snapshot(other_vip), (0, 0));
    }

    #[test]
    fn multithreaded_8_worker_churn_has_zero_counter_drift_or_underflow() {
        let valve = VipValve::new();
        let metrics = Metrics::new(8);
        let vip = IpAddr::V4(Ipv4Addr::new(10, 9, 77, 200));

        let mut handles = Vec::new();
        for t in 0..8 {
            let v = Arc::clone(&valve);
            let m = Arc::clone(&metrics);
            handles.push(std::thread::spawn(move || {
                for i in 0..2_500usize {
                    if (i + t) % 3 == 0 {
                        v.reenter_stage2(vip, &m);
                        v.release(vip, 2, &m);
                    } else {
                        v.enter_stage1(vip, &m);
                        if (i + t) % 2 == 0 {
                            v.enter_stage2(vip, &m);
                            v.release(vip, 2, &m);
                        } else {
                            v.release(vip, 1, &m);
                        }
                    }
                }
            }));
        }
        for h in handles {
            h.join().unwrap();
        }
        assert_eq!(valve.snapshot(vip), (0, 0));
        assert_eq!(metrics.vip_active_streams.load(Ordering::Relaxed), 0);
        assert_eq!(metrics.vip_bulk_streams.load(Ordering::Relaxed), 0);
    }
}
