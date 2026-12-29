use crate::firewall::SafetyPolicy;
use crate::shm::ShmPod;

const NS_PER_SEC: u128 = 1_000_000_000;

/// Fixed-layout velocity command shared between `PD-AI` and `PD-Crit`.
/// Two 32-bit fields, zero padding, all bit patterns valid (`ShmPod`).
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
#[repr(C)]
pub struct MotionCmd {
    pub mm_per_s: i32,
    pub seq: u32,
}

unsafe impl ShmPod for MotionCmd {}

/// Sensor + kinematic envelope snapshot consumed by `CbfPolicy`.
/// Positive `vel_mm_s` moves toward the obstacle (`dist_mm` decreases).
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct CbfState {
    pub dist_mm: i64,
    pub vel_mm_s: i32,
    pub max_speed_mm_s: i32,
    pub max_accel_mm_s2: i32,
    pub max_brake_mm_s2: i32,
    pub dt_ns: u64,
    /// Worst-case latency/staleness budget (typically `horizon_ns + dt_ns`).
    pub tau_ns: u64,
    pub margin_mm: i64,
}

impl CbfState {
    pub fn is_valid(&self) -> bool {
        self.max_speed_mm_s > 0
            && self.max_accel_mm_s2 > 0
            && self.max_brake_mm_s2 > 0
            && self.dt_ns > 0
            && self.margin_mm >= 0
    }

    pub fn max_accel_step_mm_s(&self) -> i64 {
        ((self.max_accel_mm_s2 as i128 * self.dt_ns as i128) / NS_PER_SEC as i128) as i64
    }

    pub fn max_brake_step_mm_s(&self) -> i64 {
        ((self.max_brake_mm_s2 as i128 * self.dt_ns as i128) / NS_PER_SEC as i128) as i64
    }

    /// Evaluates the zeroing barrier margin after one tick of travel.
    /// Non-negative means the command remains inside the safe stopping set.
    pub fn barrier_margin_mm(&self, proposed_vel_mm_s: i32) -> i64 {
        let worst_v = self.vel_mm_s.max(proposed_vel_mm_s).max(0) as u128;
        let Some(tick_num) = worst_v.checked_mul(self.dt_ns as u128) else {
            return i64::MIN;
        };
        let tick_mm = div_ceil_u128(tick_num, NS_PER_SEC);
        let d_stop = stopping_distance_mm(proposed_vel_mm_s, self.tau_ns, self.max_brake_mm_s2);
        let h = (self.dist_mm as i128)
            - (self.margin_mm as i128)
            - (tick_mm as i128)
            - (d_stop as i128);
        h.clamp(i64::MIN as i128, i64::MAX as i128) as i64
    }
}

fn div_ceil_u128(num: u128, den: u128) -> u128 {
    if num == 0 {
        0
    } else {
        1 + ((num - 1) / den)
    }
}

/// Conservative worst-case stopping distance (mm) for forward speed `vel_mm_s > 0`.
/// Returns `0` when stopped or moving away (`vel_mm_s <= 0`), and `i64::MAX` on overflow.
pub fn stopping_distance_mm(vel_mm_s: i32, tau_ns: u64, max_brake_mm_s2: i32) -> i64 {
    if vel_mm_s <= 0 {
        return 0;
    }
    if max_brake_mm_s2 <= 0 {
        return i64::MAX;
    }
    let v = vel_mm_s as u128;
    let Some(coast_num) = v.checked_mul(tau_ns as u128) else {
        return i64::MAX;
    };
    let coast_mm = div_ceil_u128(coast_num, NS_PER_SEC);
    let brake_den = (max_brake_mm_s2 as u128) * 2;
    let brake_mm = div_ceil_u128(v * v, brake_den);
    let total = coast_mm.saturating_add(brake_mm);
    u128::min(total, i64::MAX as u128) as i64
}

/// Largest forward velocity (mm/s) whose conservative stopping distance fits
/// within `dist_mm - margin_mm`, found via exact binary search (zero floats).
pub fn max_safe_speed_mm_s(dist_mm: i64, margin_mm: i64, tau_ns: u64, max_brake_mm_s2: i32) -> i32 {
    let avail = dist_mm.saturating_sub(margin_mm);
    if avail <= 0 || max_brake_mm_s2 <= 0 {
        return 0;
    }
    let mut lo: i32 = 0;
    let mut hi: i32 = i32::MAX;
    while lo < hi {
        let mid = lo + ((hi - lo) / 2) + 1;
        if stopping_distance_mm(mid, tau_ns, max_brake_mm_s2) <= avail {
            lo = mid;
        } else {
            hi = mid - 1;
        }
    }
    lo
}

/// Physics-grounded 1D braking-distance CBF / Simplex safety gate.
#[derive(Copy, Clone, Debug, Default)]
pub struct CbfPolicy;

impl SafetyPolicy for CbfPolicy {
    type Proposal = MotionCmd;
    type Command = MotionCmd;
    type State = CbfState;

    fn verify(&self, proposal: &MotionCmd, state: &CbfState) -> Result<MotionCmd, &'static str> {
        if !state.is_valid() {
            return Err("INVALID_CBF_STATE");
        }
        let v_cmd = proposal.mm_per_s;
        let v_cur = state.vel_mm_s;

        if v_cmd > 0 && state.dist_mm < state.margin_mm {
            return Err("CBF_MARGIN_BREACHED");
        }
        if v_cmd.unsigned_abs() > (state.max_speed_mm_s as u32) {
            return Err("OUT_OF_ENVELOPE");
        }

        let dv = (v_cmd as i64) - (v_cur as i64);
        let dv_acc = state.max_accel_step_mm_s();
        let dv_brk = state.max_brake_step_mm_s();
        let slew_ok = if v_cur > 0 {
            if dv >= 0 {
                dv <= dv_acc
            } else {
                (-dv) <= dv_brk
            }
        } else if v_cur < 0 {
            if dv <= 0 {
                (-dv) <= dv_acc
            } else {
                dv <= dv_brk
            }
        } else {
            dv.abs() <= dv_acc
        };
        if !slew_ok {
            return Err("SLEW_LIMIT");
        }

        if v_cmd > 0 && state.barrier_margin_mm(v_cmd) < 0 {
            return Err("CBF_BRAKING_VIOLATION");
        }

        Ok(*proposal)
    }

    fn fallback(&self, state: &CbfState) -> MotionCmd {
        if !state.is_valid() {
            return MotionCmd { mm_per_s: 0, seq: 0 };
        }
        let dv_brk = state.max_brake_step_mm_s().min(i32::MAX as i64) as i32;
        let next_v = if state.vel_mm_s > 0 {
            state.vel_mm_s.saturating_sub(dv_brk).max(0)
        } else if state.vel_mm_s < 0 {
            state.vel_mm_s.saturating_add(dv_brk).min(0)
        } else {
            0
        };
        MotionCmd {
            mm_per_s: next_v,
            seq: 0,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::firewall::{RejectReason, Tag};
    use crate::sim::{run_scenario, verify_replay, Fault, RawProposal, TickEvent, TickVerdict};

    fn std_state(dist_mm: i64, vel_mm_s: i32) -> CbfState {
        CbfState {
            dist_mm,
            vel_mm_s,
            max_speed_mm_s: 500,
            max_accel_mm_s2: 2_000,
            max_brake_mm_s2: 2_000,
            dt_ns: 10_000_000,  // 10 ms (100 Hz)
            tau_ns: 40_000_000, // 40 ms worst-case delay
            margin_mm: 50,
        }
    }

    #[test]
    fn stopping_distance_and_max_safe_speed_match_math() {
        // v = 500 mm/s, tau = 40 ms -> coast ceil(20) = 20 mm;
        // brake ceil(250_000 / 4_000) = ceil(62.5) = 63 mm -> total 83 mm.
        assert_eq!(stopping_distance_mm(500, 40_000_000, 2_000), 83);
        assert_eq!(stopping_distance_mm(0, 40_000_000, 2_000), 0);
        assert_eq!(stopping_distance_mm(-300, 40_000_000, 2_000), 0);

        let v_safe = max_safe_speed_mm_s(133, 50, 40_000_000, 2_000);
        assert!(stopping_distance_mm(v_safe, 40_000_000, 2_000) <= 83);
        assert!(stopping_distance_mm(v_safe + 1, 40_000_000, 2_000) > 83);
        assert_eq!(v_safe, 500);
    }

    #[test]
    fn rejects_wall_rush_slew_jump_and_allows_safe_retreat() {
        let policy = CbfPolicy;

        // 137 mm with v=500 -> d_next=132, margin=50, d_stop=83 -> h=-1 (unsafe).
        let tight = std_state(137, 500);
        assert_eq!(
            policy.verify(&MotionCmd { mm_per_s: 500, seq: 1 }, &tight),
            Err("CBF_BRAKING_VIOLATION")
        );
        // Decelerating by 20 mm/s is feasible and restores safety.
        assert_eq!(
            policy.verify(&MotionCmd { mm_per_s: 480, seq: 2 }, &tight),
            Ok(MotionCmd { mm_per_s: 480, seq: 2 })
        );

        // Instantaneous jump from 0 -> 200 exceeds dv_acc = 20 mm/s.
        let rest = std_state(5_000, 0);
        assert_eq!(
            policy.verify(&MotionCmd { mm_per_s: 200, seq: 3 }, &rest),
            Err("SLEW_LIMIT")
        );

        // Backing away from a breached margin is allowed inside slew limit.
        let breached = std_state(40, 0);
        assert_eq!(
            policy.verify(&MotionCmd { mm_per_s: 10, seq: 4 }, &breached),
            Err("CBF_MARGIN_BREACHED")
        );
        assert_eq!(
            policy.verify(&MotionCmd { mm_per_s: -15, seq: 5 }, &breached),
            Ok(MotionCmd { mm_per_s: -15, seq: 5 })
        );
    }

    #[test]
    fn fallback_decelerates_smoothly_instead_of_teleporting() {
        let policy = CbfPolicy;
        assert_eq!(policy.fallback(&std_state(500, 100)).mm_per_s, 80);
        assert_eq!(policy.fallback(&std_state(500, 15)).mm_per_s, 0);
        assert_eq!(policy.fallback(&std_state(500, -100)).mm_per_s, -80);
        assert_eq!(policy.fallback(&std_state(500, -10)).mm_per_s, 0);
    }

    #[test]
    fn closed_loop_ram_into_wall_stops_before_margin() {
        let policy = CbfPolicy;
        let mut state = std_state(300, 0);
        let mut dist_um: i128 = 300_000;
        let mut saw_cbf_reject = false;

        for seq in 1..=120u32 {
            // Hostile/naive AI asks for maximum forward acceleration every tick.
            let target = (state.vel_mm_s + 15).min(state.max_speed_mm_s);
            let cmd = match policy.verify(&MotionCmd { mm_per_s: target, seq }, &state) {
                Ok(c) => c,
                Err("CBF_BRAKING_VIOLATION") => {
                    saw_cbf_reject = true;
                    policy.fallback(&state)
                }
                Err(_) => policy.fallback(&state),
            };
            assert!((cmd.mm_per_s - state.vel_mm_s).abs() <= 20);

            // Exact trapezoidal displacement in micrometers: (v0 + v1) * dt / 2e6.
            let disp_um =
                ((state.vel_mm_s as i128 + cmd.mm_per_s as i128) * state.dt_ns as i128) / 2_000_000;
            dist_um -= disp_um;
            state.dist_mm = (dist_um / 1_000) as i64;
            state.vel_mm_s = cmd.mm_per_s;

            assert!(
                state.dist_mm >= state.margin_mm,
                "margin breached at tick {seq}: dist_mm={}",
                state.dist_mm
            );
            if saw_cbf_reject && state.vel_mm_s == 0 {
                break;
            }
        }
        assert!(saw_cbf_reject, "expected CBF_BRAKING_VIOLATION to fire");
        assert_eq!(state.vel_mm_s, 0);
        assert!(state.dist_mm >= state.margin_mm);
    }

    #[test]
    fn integrates_deterministically_with_sim_rs() {
        let state = std_state(137, 500);
        let events = [
            TickEvent {
                at_ns: 1_000_000,
                current_epoch: 1,
                proposal: Some(RawProposal {
                    payload: MotionCmd { mm_per_s: 500, seq: 1 },
                    tag: Tag::new(900_000, 0),
                    horizon_ns: 30_000_000,
                    expected_epoch: 1,
                }),
                fault: Fault::None,
            },
            TickEvent {
                at_ns: 11_000_000,
                current_epoch: 1,
                proposal: Some(RawProposal {
                    payload: MotionCmd { mm_per_s: 480, seq: 2 },
                    tag: Tag::new(10_500_000, 0),
                    horizon_ns: 30_000_000,
                    expected_epoch: 1,
                }),
                fault: Fault::None,
            },
        ];

        let trace = run_scenario::<CbfPolicy, 4>(&CbfPolicy, &state, &events);
        assert_eq!(
            trace.get(0).expect("t0").verdict,
            TickVerdict::Fallback(RejectReason::InvariantViolation("CBF_BRAKING_VIOLATION"))
        );
        assert_eq!(trace.get(0).expect("t0").command.mm_per_s, 480);
        assert_eq!(trace.get(1).expect("t1").verdict, TickVerdict::Accepted);
        assert_eq!(trace.get(1).expect("t1").command.mm_per_s, 480);
        assert_eq!(verify_replay(&CbfPolicy, &state, &events, &trace), Ok(()));
    }
}
