//! Lock-Free Per-VIP Adaptive Tunnel Valve (`VipValve` — `ovm-tproxy v0.12.0`).
//!
//! Solves OpenVPN TCP single-tunnel multi-stream self-congestion:
//!   - Every OpenVPN user (`client_ip = 10.x.y.z`) shares ONE outer TCP tunnel (`ovpn` DCO).
//!   - When a user runs a single download (`active_dl == 1`), `VipValve` grants the full
//!     `128 KB` `TCP_NOTSENT_LOWAT`, `128 KB/tick` cushion drain, and `1 MB` RAM cushion.
//!   - When apps like Telegram Video (`4-8` parallel chunk streams), Instagram, or browsers
//!     open `N >= 2` concurrent downloads for the SAME user, `VipValve` divides that user's
//!     `128 KB` tunnel budget across their `N` active streams (`128 KB / N`, floor `16 KB`),
//!     preventing `512 KB - 1 MB` outer OpenVPN `Send-Q` bufferbloat and 3-second lag spikes!
//!   - Simultaneously coordinates Linux `SO_PRIORITY` (`TC_PRIO_INTERACTIVE = 6` -> `fq` Band 0
//!     for initial `< 32 KB` TLS/web/chat handshakes, `TC_PRIO_BESTEFFORT = 0` -> Band 1 for
//!     medium `32..256 KB` flows, and `TC_PRIO_BULK = 2` -> Band 2 for `>= 256 KB` bulk streams).

use std::net::IpAddr;
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::Arc;

use crate::metrics::Metrics;

const VIP_SLOTS: usize = 65_536;

/// Bytes received (`u2c`) before a flow transitions from Stage 0 (Express Handshake) to Stage 1 (Active DL).
pub const STAGE1_ACTIVE_BYTES: u64 = 32 * 1024;
/// Bytes received (`u2c`) before a flow transitions from Stage 1 (Active DL) to Stage 2 (Heavy Bulk).
pub const STAGE2_BULK_BYTES: u64 = 256 * 1024;
/// Re-check interval (`u2c` bytes) so long-lived flows dynamically tighten or widen as sibling flows join/leave.
pub const VALVE_RECHECK_STEP_BYTES: u64 = 128 * 1024;

/// Total target unsent bytes across ALL concurrent downloads of a single OpenVPN user (`client_ip`).
pub const VIP_TUNNEL_BUDGET_BYTES: usize = 128 * 1024;
pub const LOWAT_MIN_BYTES: i32 = 16 * 1024;
pub const LOWAT_STAGE1_SOLO_BYTES: i32 = 64 * 1024;
pub const LOWAT_STAGE2_SOLO_BYTES: i32 = 128 * 1024;
/// Minimum delta before issuing a `setsockopt(TCP_NOTSENT_LOWAT)` syscall.
pub const LOWAT_HYSTERESIS_BYTES: i32 = 4 * 1024;

pub const DRAIN_BURST_MIN_BYTES: usize = 24 * 1024;
pub const DRAIN_BURST_MAX_BYTES: usize = 128 * 1024;

pub const CUSHION_FLOW_MIN_BYTES: usize = 256 * 1024;
pub const CUSHION_FLOW_MAX_BYTES: usize = 1024 * 1024;

/// Lock-free 65,536-slot (`256 KB` total RAM) per-VIP stream counter table.
/// Each `AtomicU32` packs:
///   - bits `0..16`:  `active_dl` (`>= 32 KB` active downloading streams for this VIP)
///   - bits `16..32`: `heavy_bulk` (`>= 256 KB` sustained bulk streams for this VIP)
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

    /// Transition Stage `0 -> 1` (`>= 32 KB`): increments `active_dl` (saturating at `u16::MAX`).
    /// Returns updated `(active_dl, heavy_bulk)`.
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

    /// Transition Stage `1 -> 2` (`>= 256 KB`): increments `heavy_bulk` (saturating at `u16::MAX`).
    /// Returns updated `(active_dl, heavy_bulk)`.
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

    /// Release whatever stage (`1` or `2`) a closing connection reached. Safe & saturating on 0.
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

    /// Compute optimal per-socket `TCP_NOTSENT_LOWAT` for this flow given its VIP's live concurrency.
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
            let share = (VIP_TUNNEL_BUDGET_BYTES / n) as i32;
            share.clamp(LOWAT_MIN_BYTES, LOWAT_STAGE1_SOLO_BYTES)
        }
    }

    /// Compute paced cushion wakeup drain burst (`bytes/tick`) so waking parallel streams
    /// never microburst `ovpn` DCO's 1-SKB outer TCP slot.
    #[inline]
    pub fn recommended_drain_burst(active_dl: u16) -> usize {
        let n = (active_dl as usize).max(1);
        (VIP_TUNNEL_BUDGET_BYTES / n).clamp(DRAIN_BURST_MIN_BYTES, DRAIN_BURST_MAX_BYTES)
    }

    /// Compute per-flow RAM cushion cap so 8 parallel video streams of 1 user stay bounded to ~2MB total.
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
    fn solo_stream_gets_full_128kb_and_cleanly_releases() {
        let valve = VipValve::new();
        let metrics = Metrics::new(2);
        let vip = IpAddr::V4(Ipv4Addr::new(10, 8, 14, 52));

        assert_eq!(valve.snapshot(vip), (0, 0));

        // Stage 1 (>= 32 KB)
        let (a1, b1) = valve.enter_stage1(vip, &metrics);
        assert_eq!((a1, b1), (1, 0));
        assert_eq!(VipValve::recommended_lowat(a1, 1), 64 * 1024);

        // Stage 2 (>= 256 KB solo speedtest / single file download)
        let (a2, b2) = valve.enter_stage2(vip, &metrics);
        assert_eq!((a2, b2), (1, 1));
        assert_eq!(VipValve::recommended_lowat(a2, 2), 128 * 1024);
        assert_eq!(VipValve::recommended_drain_burst(a2), 128 * 1024);
        assert_eq!(VipValve::recommended_cushion_cap(b2), 1024 * 1024);

        // Release
        valve.release(vip, 2, &metrics);
        assert_eq!(valve.snapshot(vip), (0, 0));
        assert_eq!(metrics.vip_active_streams.load(Ordering::Relaxed), 0);
        assert_eq!(metrics.vip_bulk_streams.load(Ordering::Relaxed), 0);
    }

    #[test]
    fn telegram_parallel_video_chunks_share_128kb_tunnel_budget_and_recover() {
        let valve = VipValve::new();
        let metrics = Metrics::new(4);
        let vip = IpAddr::V4(Ipv4Addr::new(10, 11, 33, 108));
        let other_vip = IpAddr::V4(Ipv4Addr::new(10, 11, 33, 109));

        // Neighboring VIP must map to an independent slot!
        assert_ne!(VipValve::slot_index(vip), VipValve::slot_index(other_vip));

        // User opens 4 parallel Telegram video chunk streams
        for _ in 0..4 {
            valve.enter_stage1(vip, &metrics);
            valve.enter_stage2(vip, &metrics);
        }
        let (a, b) = valve.snapshot(vip);
        assert_eq!((a, b), (4, 4));

        // Each of the 4 streams gets 32 KB -> total across all 4 = 128 KB (NOT 512 KB!)
        let lowat_4 = VipValve::recommended_lowat(a, 2);
        assert_eq!(lowat_4, 32 * 1024);
        assert_eq!(lowat_4 as usize * 4, VIP_TUNNEL_BUDGET_BYTES);
        assert_eq!(VipValve::recommended_drain_burst(a), 32 * 1024);
        assert_eq!(VipValve::recommended_cushion_cap(b), 256 * 1024);

        // Neighboring user opening 1 download STILL gets full 128 KB unaffected!
        let _ = valve.enter_stage1(other_vip, &metrics);
        let (oa, _) = valve.enter_stage2(other_vip, &metrics);
        assert_eq!(VipValve::recommended_lowat(oa, 2), 128 * 1024);

        // User opens 4 MORE parallel streams (8 total) -> clamps cleanly at 16 KB floor (8 * 16KB = 128 KB!)
        for _ in 0..4 {
            valve.enter_stage1(vip, &metrics);
        }
        let (a8, _) = valve.snapshot(vip);
        assert_eq!(a8, 8);
        assert_eq!(VipValve::recommended_lowat(a8, 2), 16 * 1024);
        assert_eq!(VipValve::recommended_drain_burst(a8), 24 * 1024);

        // 7 streams finish -> remaining solo stream immediately recovers full 128 KB!
        for _ in 0..4 {
            valve.release(vip, 1, &metrics);
        }
        for _ in 0..3 {
            valve.release(vip, 2, &metrics);
        }
        let (af, bf) = valve.snapshot(vip);
        assert_eq!((af, bf), (1, 1));
        assert_eq!(VipValve::recommended_lowat(af, 2), 128 * 1024);

        // Final cleanup
        valve.release(vip, 2, &metrics);
        valve.release(other_vip, 2, &metrics);
        assert_eq!(valve.snapshot(vip), (0, 0));
        assert_eq!(valve.snapshot(other_vip), (0, 0));
        assert_eq!(metrics.vip_active_streams.load(Ordering::Relaxed), 0);
        assert_eq!(metrics.vip_bulk_streams.load(Ordering::Relaxed), 0);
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
                    v.enter_stage1(vip, &m);
                    if (i + t) % 2 == 0 {
                        v.enter_stage2(vip, &m);
                        let (a, _) = v.snapshot(vip);
                        assert!(a >= 1);
                        v.release(vip, 2, &m);
                    } else {
                        v.release(vip, 1, &m);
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

        // Extra defensive underflow check: releasing stage 0 or extra release never wraps to 65535!
        valve.release(vip, 0, &metrics);
        valve.release(vip, 2, &metrics);
        assert_eq!(valve.snapshot(vip), (0, 0));
    }
}
