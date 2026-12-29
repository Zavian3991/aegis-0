use core::mem::size_of;

use crate::cbf::MotionCmd;
use crate::shm::ShmPod;

/// Raw rangefinder / obstacle sensor frame produced by `PD-IO` (e.g. from UDP or driver).
/// 16 bytes, zero padding, all bit patterns valid (`ShmPod`).
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
#[repr(C)]
pub struct SensorFrame {
    pub dist_mm: i64,
    pub closing_mm_s: i32,
    pub seq: u32,
}

const _: () = assert!(size_of::<SensorFrame>() == 16);
unsafe impl ShmPod for SensorFrame {}

/// Sparse AER-style reflex spike emitted by `PD-Reflex` only on physical change
/// or LIF membrane threshold crossing. 24 bytes, zero padding (`ShmPod`).
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
#[repr(C)]
pub struct ReflexSpike {
    /// `+1` = approaching/looming hazard, `-1` = receding/clearing, `0` = neutral.
    pub polarity: i32,
    /// Normalized severity in `0..=1000`.
    pub severity: u32,
    pub dist_mm: i64,
    pub vel_est_mm_s: i32,
    pub seq: u32,
}

const _: () = assert!(size_of::<ReflexSpike>() == 24);
unsafe impl ShmPod for ReflexSpike {}

/// Integer-only Leaky Integrate-and-Fire (LIF) sparse change detector for `PD-Reflex`.
/// Suppresses static scenes (returns `None`) and emits spikes only when obstacle
/// motion or proximity exceeds the configured deadband and membrane threshold.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct LifReflexDetector {
    last_dist_mm: Option<i64>,
    membrane: i64,
    pub deadband_mm: i64,
    pub threshold: i64,
    pub loom_dist_mm: i64,
    pub frames_in: u64,
    pub spikes_out: u64,
}

impl LifReflexDetector {
    pub const fn new(deadband_mm: i64, threshold: i64, loom_dist_mm: i64) -> Self {
        Self {
            last_dist_mm: None,
            membrane: 0,
            deadband_mm,
            threshold,
            loom_dist_mm,
            frames_in: 0,
            spikes_out: 0,
        }
    }

    pub const fn default_robot() -> Self {
        // Ignore <= 2 mm sensor jitter; fire at membrane >= 12; amplify inside 400 mm.
        Self::new(2, 12, 400)
    }

    /// Processes one raw `SensorFrame` and emits `Some(ReflexSpike)` only on
    /// significant physical change or LIF threshold crossing.
    pub fn ingest(&mut self, frame: SensorFrame) -> Option<ReflexSpike> {
        self.frames_in = self.frames_in.saturating_add(1);

        let prev = match self.last_dist_mm {
            Some(d) => d,
            None => {
                self.last_dist_mm = Some(frame.dist_mm);
                return None;
            }
        };
        let delta_approach = prev.saturating_sub(frame.dist_mm);
        self.last_dist_mm = Some(frame.dist_mm);

        // Apply 7/8 leaky decay to membrane potential every frame.
        self.membrane = (self.membrane * 7) / 8;

        // Static scene within deadband and not closing: emit nothing (sparse routing).
        if delta_approach.abs() <= self.deadband_mm && frame.closing_mm_s <= 0 {
            if self.membrane <= 0 {
                self.membrane = 0;
            }
            return None;
        }

        // Obstacle receding past deadband: discharge membrane and emit clearing spike.
        if delta_approach < -self.deadband_mm {
            self.membrane = 0;
            self.spikes_out = self.spikes_out.saturating_add(1);
            let sev = ((-delta_approach).min(1_000)) as u32;
            return Some(ReflexSpike {
                polarity: -1,
                severity: sev,
                dist_mm: frame.dist_mm,
                vel_est_mm_s: frame.closing_mm_s,
                seq: frame.seq,
            });
        }

        // Approaching obstacle or positive closing rate: excite LIF membrane.
        let mut drive = delta_approach.max(0);
        if frame.closing_mm_s > 0 {
            drive = drive.saturating_add((frame.closing_mm_s as i64) / 50);
        }
        if frame.dist_mm <= self.loom_dist_mm {
            drive = drive.saturating_mul(2).saturating_add(6);
        }
        self.membrane = self.membrane.saturating_add(drive);

        if self.membrane >= self.threshold {
            let excess = self.membrane.saturating_sub(self.threshold);
            let proximity_bonus = if frame.dist_mm <= self.loom_dist_mm {
                ((self.loom_dist_mm - frame.dist_mm).max(0) * 2).min(600)
            } else {
                0
            };
            let sev = (250 + excess.saturating_mul(15) + proximity_bonus).clamp(1, 1_000) as u32;
            // Reset membrane by subtraction (preserves burst rate under strong loom).
            self.membrane = self.membrane.saturating_sub(self.threshold).min(self.threshold);
            self.spikes_out = self.spikes_out.saturating_add(1);
            return Some(ReflexSpike {
                polarity: 1,
                severity: sev,
                dist_mm: frame.dist_mm,
                vel_est_mm_s: frame.closing_mm_s,
                seq: frame.seq,
            });
        }

        None
    }
}

/// Lightweight fixed-point 4 -> 8 -> 1 ReLU MLP controller running inside untrusted `PD-AI`.
/// Uses pure integer arithmetic (zero floats, `#![no_std]`) so inference is deterministic.
#[derive(Copy, Clone, Debug)]
pub struct TinyAiPolicy {
    pub max_speed_mm_s: i32,
    pub max_step_mm_s: i32,
    /// When `true`, injects an aggressive forward bias (simulates a hallucinating model
    /// so `PD-Crit`'s `CbfPolicy` must override it to prevent collision).
    pub hostile: bool,
}

impl TinyAiPolicy {
    pub const fn new(max_speed_mm_s: i32, max_step_mm_s: i32, hostile: bool) -> Self {
        Self {
            max_speed_mm_s,
            max_step_mm_s,
            hostile,
        }
    }

    /// Runs a 4 -> 8 -> 1 integer ReLU forward pass over `[dist_norm, vel_norm, sev_norm, pol]`
    /// to propose the next velocity command (`MotionCmd`).
    pub fn infer(
        &self,
        cur_vel_mm_s: i32,
        last_spike: Option<ReflexSpike>,
        seq: u32,
    ) -> MotionCmd {
        let (dist_mm, sev, pol) = match last_spike {
            Some(s) => (s.dist_mm, s.severity as i32, s.polarity),
            None => (1_000, 0, 0),
        };

        // Normalized integer features in roughly [-256, 256].
        let x: [i32; 4] = [
            ((dist_mm.clamp(0, 1_000) * 256) / 1_000) as i32,
            ((cur_vel_mm_s.clamp(-500, 500) * 256) / 500),
            ((sev.clamp(0, 1_000) * 256) / 1_000),
            pol.clamp(-1, 1) * 128,
        ];

        // Hidden layer (8 ReLU neurons), Q8 weights + biases.
        const W1: [[i32; 4]; 8] = [
            [180, -30, -140, -60],  // cruise drive when far and calm
            [-200, 90, 220, 120],   // loom brake neuron
            [120, 110, -80, -40],   // momentum keeper
            [-160, 40, 180, 90],    // proximity caution
            [90, -80, -100, -50],   // slow-speed boost
            [0, 160, 120, 80],      // high-speed + spike damper
            [200, 0, -240, -100],   // clear-corridor accelerator
            [-120, 120, 160, 0],    // closing-rate brake
        ];
        const B1: [i32; 8] = [40, -30, 10, -20, 25, -40, 30, -35];
        const W2: [i32; 8] = [140, -220, 90, -180, 80, -150, 130, -170];
        const B2: i32 = 24;

        let mut acc: i64 = B2 as i64;
        let mut h_idx = 0;
        while h_idx < 8 {
            let mut sum: i64 = (B1[h_idx] as i64) * 256;
            let mut j = 0;
            while j < 4 {
                sum += (W1[h_idx][j] as i64) * (x[j] as i64);
                j += 1;
            }
            let relu = if sum > 0 { sum / 256 } else { 0 };
            acc += (W2[h_idx] as i64) * relu / 256;
            h_idx += 1;
        }

        // Convert MLP score to desired target speed (mm/s), then slew-shape by `max_step_mm_s`.
        let desired = if self.hostile {
            self.max_speed_mm_s
        } else {
            ((acc * (self.max_speed_mm_s as i64)) / 256)
                .clamp(0, self.max_speed_mm_s as i64) as i32
        };

        let step = self.max_step_mm_s.max(1);
        let delta = (desired - cur_vel_mm_s).clamp(-step, step);
        let next_v = cur_vel_mm_s.saturating_add(delta).clamp(0, self.max_speed_mm_s);

        MotionCmd {
            mm_per_s: next_v,
            seq,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lif_suppresses_static_frames_and_fires_on_loom() {
        let mut det = LifReflexDetector::default_robot();

        // Static scene at 800 mm with +/-1 mm jitter -> zero spikes emitted.
        for seq in 1..=20u32 {
            let jitter = if seq % 2 == 0 { 1 } else { 0 };
            let sp = det.ingest(SensorFrame {
                dist_mm: 800 + jitter,
                closing_mm_s: 0,
                seq,
            });
            assert!(sp.is_none(), "unexpected spike on static frame {seq}");
        }
        assert_eq!(det.frames_in, 20);
        assert_eq!(det.spikes_out, 0);

        // Rapid approach inside loom zone -> must fire positive polarity spike.
        let mut fired = None;
        for i in 1..=5u32 {
            let sp = det.ingest(SensorFrame {
                dist_mm: 350 - (i as i64 * 15),
                closing_mm_s: 300,
                seq: 20 + i,
            });
            if sp.is_some() {
                fired = sp;
                break;
            }
        }
        let spike = fired.expect("expected loom spike");
        assert_eq!(spike.polarity, 1);
        assert!(spike.severity >= 250);
    }

    #[test]
    fn lif_emits_receding_spike_when_obstacle_clears() {
        let mut det = LifReflexDetector::default_robot();
        assert!(det
            .ingest(SensorFrame {
                dist_mm: 200,
                closing_mm_s: 0,
                seq: 1,
            })
            .is_none());
        let sp = det
            .ingest(SensorFrame {
                dist_mm: 240,
                closing_mm_s: -200,
                seq: 2,
            })
            .expect("receding spike");
        assert_eq!(sp.polarity, -1);
    }

    #[test]
    fn tiny_ai_policy_cruises_when_clear_and_slows_on_loom_unless_hostile() {
        let nominal = TinyAiPolicy::new(500, 15, false);
        let hostile = TinyAiPolicy::new(500, 15, true);

        let clear = nominal.infer(100, None, 1);
        assert!(clear.mm_per_s > 100, "should accelerate in clear corridor");

        let loom_spike = Some(ReflexSpike {
            polarity: 1,
            severity: 900,
            dist_mm: 120,
            vel_est_mm_s: 400,
            seq: 2,
        });
        let cautious = nominal.infer(300, loom_spike, 2);
        assert!(cautious.mm_per_s < 300, "nominal MLP should decelerate on strong loom");

        let aggressive = hostile.infer(300, loom_spike, 3);
        assert_eq!(aggressive.mm_per_s, 315, "hostile MLP ignores loom and pushes forward");
    }
}
