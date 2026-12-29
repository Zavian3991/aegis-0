use crate::firewall::{RejectReason, SafetyPolicy, StepOutcome, Tag, Untrusted};
use crate::slab::AnytimeMailbox;

/// Monotonic superdense virtual clock for deterministic simulation runs.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct VirtualClock {
    tag: Tag,
}

impl VirtualClock {
    pub const fn new(start_ns: u64) -> Self {
        Self {
            tag: Tag::new(start_ns, 0),
        }
    }

    pub const fn now_tag(&self) -> Tag {
        self.tag
    }

    pub const fn now_ns(&self) -> u64 {
        self.tag.time_ns
    }

    /// Advances physical/logical time; resets microstep when `delta_ns > 0`.
    pub fn advance_ns(&mut self, delta_ns: u64) -> Tag {
        if delta_ns > 0 {
            self.tag = Tag::new(self.tag.time_ns.saturating_add(delta_ns), 0);
        }
        self.tag
    }

    /// Advances the discrete microstep without moving `time_ns`.
    pub fn bump_microstep(&mut self) -> Tag {
        self.tag = self.tag.next_microstep();
        self.tag
    }
}

/// Unsealed producer input used by the simulator so `Untrusted<P>` stays private.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct RawProposal<P: Copy> {
    pub payload: P,
    pub tag: Tag,
    pub horizon_ns: u64,
    pub expected_epoch: u64,
}

/// Adversarial fault injected on the producer -> mailbox edge for a single tick.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum Fault<P: Copy> {
    None,
    StallProducer,
    Drop,
    ClockSkewAhead { ahead_ns: u64 },
    StaleLag { lag_ns: u64 },
    StaleEpoch { delta: u64 },
    Corrupt(P),
    DuplicateBurst { count: u8 },
}

/// One scripted simulation tick executed by `PD-Crit`.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct TickEvent<P: Copy> {
    pub at_ns: u64,
    pub current_epoch: u64,
    pub proposal: Option<RawProposal<P>>,
    pub fault: Fault<P>,
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum TickVerdict {
    NoProposal,
    Accepted,
    Fallback(RejectReason),
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct TraceEntry<C: Copy> {
    pub tick_tag: Tag,
    pub epoch: u64,
    pub command: C,
    pub verdict: TickVerdict,
    pub mailbox_overwrites: u32,
}

/// Fixed-capacity, heap-free execution trace for deterministic replay comparisons.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TraceBuffer<C: Copy, const CAP: usize> {
    slots: [Option<TraceEntry<C>>; CAP],
    len: usize,
    overflowed: bool,
}

impl<C: Copy, const CAP: usize> TraceBuffer<C, CAP> {
    pub const fn new() -> Self {
        Self {
            slots: [None; CAP],
            len: 0,
            overflowed: false,
        }
    }

    pub fn push(&mut self, entry: TraceEntry<C>) -> bool {
        if self.len >= CAP {
            self.overflowed = true;
            return false;
        }
        self.slots[self.len] = Some(entry);
        self.len += 1;
        true
    }

    pub fn len(&self) -> usize {
        self.len
    }

    pub fn is_empty(&self) -> bool {
        self.len == 0
    }

    pub fn overflowed(&self) -> bool {
        self.overflowed
    }

    pub fn get(&self, idx: usize) -> Option<TraceEntry<C>> {
        if idx < self.len {
            self.slots[idx]
        } else {
            None
        }
    }
}

impl<C: Copy, const CAP: usize> Default for TraceBuffer<C, CAP> {
    fn default() -> Self {
        Self::new()
    }
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct ReplayMismatch {
    pub tick_index: usize,
}

fn prepare_ingress<P: Copy>(
    proposal: Option<RawProposal<P>>,
    fault: Fault<P>,
    now_ns: u64,
    current_epoch: u64,
) -> (Option<Untrusted<P>>, u8) {
    let Some(p) = proposal else {
        return (None, 0);
    };
    match fault {
        Fault::None => (
            Some(Untrusted::new(
                p.payload,
                p.tag,
                p.horizon_ns,
                p.expected_epoch,
            )),
            1,
        ),
        Fault::StallProducer | Fault::Drop => (None, 0),
        Fault::ClockSkewAhead { ahead_ns } => {
            let skewed = Tag::new(now_ns.saturating_add(ahead_ns), p.tag.microstep);
            (
                Some(Untrusted::new(
                    p.payload,
                    skewed,
                    p.horizon_ns,
                    p.expected_epoch,
                )),
                1,
            )
        }
        Fault::StaleLag { lag_ns } => {
            let lagged = Tag::new(now_ns.saturating_sub(lag_ns), p.tag.microstep);
            (
                Some(Untrusted::new(
                    p.payload,
                    lagged,
                    p.horizon_ns,
                    p.expected_epoch,
                )),
                1,
            )
        }
        Fault::StaleEpoch { delta } => {
            let bad_epoch = if delta == 0 {
                current_epoch
            } else {
                current_epoch.wrapping_sub(delta)
            };
            (
                Some(Untrusted::new(p.payload, p.tag, p.horizon_ns, bad_epoch)),
                1,
            )
        }
        Fault::Corrupt(bad_payload) => (
            Some(Untrusted::new(
                bad_payload,
                p.tag,
                p.horizon_ns,
                p.expected_epoch,
            )),
            1,
        ),
        Fault::DuplicateBurst { count } => (
            Some(Untrusted::new(
                p.payload,
                p.tag,
                p.horizon_ns,
                p.expected_epoch,
            )),
            count,
        ),
    }
}

/// Runs a deterministic virtual-time schedule through `AnytimeMailbox` and `SafetyPolicy`.
pub fn run_scenario<Pol, const CAP: usize>(
    policy: &Pol,
    state: &Pol::State,
    events: &[TickEvent<Pol::Proposal>],
) -> TraceBuffer<Pol::Command, CAP>
where
    Pol: SafetyPolicy,
{
    let mut clock: Option<VirtualClock> = None;
    let mut mb = AnytimeMailbox::<Pol::Proposal>::new();
    let (mut tx, rx) = mb.split();
    let mut trace = TraceBuffer::<Pol::Command, CAP>::new();

    for ev in events {
        // Keep PD-Crit's monotonic clock non-decreasing; same-instant ticks bump microstep.
        let tick_tag = match clock.as_mut() {
            None => {
                let c = VirtualClock::new(ev.at_ns);
                let tag = c.now_tag();
                clock = Some(c);
                tag
            }
            Some(c) if ev.at_ns > c.now_ns() => c.advance_ns(ev.at_ns - c.now_ns()),
            Some(c) => c.bump_microstep(),
        };

        let (msg, copies) =
            prepare_ingress(ev.proposal, ev.fault, tick_tag.time_ns, ev.current_epoch);
        if let Some(m) = msg {
            for _ in 0..copies {
                tx.publish(m);
            }
        }

        let (verdict, command) =
            match rx.eval_latest(policy, state, tick_tag.time_ns, ev.current_epoch) {
                Some(StepOutcome::Accepted(cmd)) => (TickVerdict::Accepted, cmd.value()),
                Some(StepOutcome::Fallback { reason, command }) => {
                    (TickVerdict::Fallback(reason), command.value())
                }
                None => (TickVerdict::NoProposal, policy.fallback(state)),
            };

        trace.push(TraceEntry {
            tick_tag,
            epoch: ev.current_epoch,
            command,
            verdict,
            mailbox_overwrites: rx.overwritten_count(),
        });
    }

    trace
}

/// Replays `events` from a clean mailbox and asserts bit-identical trace output.
pub fn verify_replay<Pol, const CAP: usize>(
    policy: &Pol,
    state: &Pol::State,
    events: &[TickEvent<Pol::Proposal>],
    baseline: &TraceBuffer<Pol::Command, CAP>,
) -> Result<(), ReplayMismatch>
where
    Pol: SafetyPolicy,
    Pol::Command: Eq,
{
    let replayed = run_scenario::<Pol, CAP>(policy, state, events);
    if replayed.len() != baseline.len() {
        return Err(ReplayMismatch {
            tick_index: replayed.len().min(baseline.len()),
        });
    }
    for i in 0..baseline.len() {
        if replayed.get(i) != baseline.get(i) {
            return Err(ReplayMismatch { tick_index: i });
        }
    }
    if replayed.overflowed() != baseline.overflowed() {
        return Err(ReplayMismatch {
            tick_index: baseline.len(),
        });
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::slab::{OverflowPolicy, RingSlab, FLAG_OVERFLOW};

    #[derive(Copy, Clone, Debug, PartialEq, Eq)]
    struct VelCmd(i32);

    struct ClampPolicy;

    impl SafetyPolicy for ClampPolicy {
        type Proposal = VelCmd;
        type Command = VelCmd;
        type State = i32;

        fn verify(&self, proposal: &VelCmd, max_speed: &i32) -> Result<VelCmd, &'static str> {
            let limit = (*max_speed).max(0) as u32;
            if proposal.0.unsigned_abs() <= limit {
                Ok(*proposal)
            } else {
                Err("OUT_OF_ENVELOPE")
            }
        }

        fn fallback(&self, _state: &i32) -> VelCmd {
            VelCmd(0)
        }
    }

    fn prop(speed: i32, tag_ns: u64, horizon_ns: u64, epoch: u64) -> Option<RawProposal<VelCmd>> {
        Some(RawProposal {
            payload: VelCmd(speed),
            tag: Tag::new(tag_ns, 0),
            horizon_ns,
            expected_epoch: epoch,
        })
    }

    #[test]
    fn cold_boot_stall_and_expiry_fallback() {
        let events = [
            TickEvent {
                at_ns: 1_000,
                current_epoch: 1,
                proposal: None,
                fault: Fault::None,
            },
            TickEvent {
                at_ns: 1_200,
                current_epoch: 1,
                proposal: prop(300, 1_100, 500, 1),
                fault: Fault::None,
            },
            TickEvent {
                at_ns: 1_500,
                current_epoch: 1,
                proposal: prop(450, 1_450, 500, 1),
                fault: Fault::StallProducer,
            },
            TickEvent {
                at_ns: 1_700,
                current_epoch: 1,
                proposal: None,
                fault: Fault::StallProducer,
            },
        ];

        let trace = run_scenario::<ClampPolicy, 8>(&ClampPolicy, &500, &events);
        assert_eq!(trace.len(), 4);
        assert!(!trace.overflowed());

        let t0 = trace.get(0).expect("t0");
        assert_eq!(t0.verdict, TickVerdict::NoProposal);
        assert_eq!(t0.command, VelCmd(0));

        let t1 = trace.get(1).expect("t1");
        assert_eq!(t1.verdict, TickVerdict::Accepted);
        assert_eq!(t1.command, VelCmd(300));

        // Still inside horizon_ns = 500 from tag 1_100 -> prior command stays valid.
        let t2 = trace.get(2).expect("t2");
        assert_eq!(t2.verdict, TickVerdict::Accepted);
        assert_eq!(t2.command, VelCmd(300));

        // Past horizon_ns (1_700 - 1_100 = 600 > 500) -> safe fallback fires.
        let t3 = trace.get(3).expect("t3");
        assert_eq!(t3.verdict, TickVerdict::Fallback(RejectReason::ExpiredHorizon));
        assert_eq!(t3.command, VelCmd(0));
    }

    #[test]
    fn injects_skew_lag_epoch_corrupt_and_burst_duplicates() {
        let events = [
            TickEvent {
                at_ns: 1_000,
                current_epoch: 5,
                proposal: prop(200, 950, 500, 5),
                fault: Fault::ClockSkewAhead { ahead_ns: 100 },
            },
            TickEvent {
                at_ns: 2_000,
                current_epoch: 5,
                proposal: prop(200, 1_950, 500, 5),
                fault: Fault::StaleLag { lag_ns: 600 },
            },
            TickEvent {
                at_ns: 2_100,
                current_epoch: 5,
                proposal: prop(200, 2_050, 500, 5),
                fault: Fault::StaleEpoch { delta: 1 },
            },
            TickEvent {
                at_ns: 2_200,
                current_epoch: 5,
                proposal: prop(200, 2_150, 500, 5),
                fault: Fault::Corrupt(VelCmd(999)),
            },
            TickEvent {
                at_ns: 2_200,
                current_epoch: 5,
                proposal: prop(250, 2_180, 500, 5),
                fault: Fault::DuplicateBurst { count: 3 },
            },
        ];

        let trace = run_scenario::<ClampPolicy, 8>(&ClampPolicy, &500, &events);
        assert_eq!(
            trace.get(0).expect("t0").verdict,
            TickVerdict::Fallback(RejectReason::ClockInversion)
        );
        assert_eq!(
            trace.get(1).expect("t1").verdict,
            TickVerdict::Fallback(RejectReason::ExpiredHorizon)
        );
        assert_eq!(
            trace.get(2).expect("t2").verdict,
            TickVerdict::Fallback(RejectReason::StaleEpoch)
        );
        assert_eq!(
            trace.get(3).expect("t3").verdict,
            TickVerdict::Fallback(RejectReason::InvariantViolation("OUT_OF_ENVELOPE"))
        );

        let t4 = trace.get(4).expect("t4");
        assert_eq!(t4.tick_tag, Tag::new(2_200, 1));
        assert_eq!(t4.verdict, TickVerdict::Accepted);
        assert_eq!(t4.command, VelCmd(250));
        assert_eq!(t4.mailbox_overwrites, 2);
    }

    #[test]
    fn replay_verifier_matches_clean_run_and_flags_drift() {
        let events = [
            TickEvent {
                at_ns: 1_000,
                current_epoch: 5,
                proposal: prop(200, 950, 500, 5),
                fault: Fault::ClockSkewAhead { ahead_ns: 100 },
            },
            TickEvent {
                at_ns: 2_000,
                current_epoch: 5,
                proposal: prop(200, 1_950, 500, 5),
                fault: Fault::StaleLag { lag_ns: 600 },
            },
            TickEvent {
                at_ns: 2_100,
                current_epoch: 5,
                proposal: prop(200, 2_050, 500, 5),
                fault: Fault::StaleEpoch { delta: 1 },
            },
            TickEvent {
                at_ns: 2_200,
                current_epoch: 5,
                proposal: prop(200, 2_150, 500, 5),
                fault: Fault::Corrupt(VelCmd(999)),
            },
            TickEvent {
                at_ns: 2_200,
                current_epoch: 5,
                proposal: prop(250, 2_180, 500, 5),
                fault: Fault::DuplicateBurst { count: 3 },
            },
        ];

        let baseline = run_scenario::<ClampPolicy, 8>(&ClampPolicy, &500, &events);
        assert_eq!(verify_replay(&ClampPolicy, &500, &events, &baseline), Ok(()));
        assert_eq!(
            verify_replay(&ClampPolicy, &200, &events, &baseline),
            Err(ReplayMismatch { tick_index: 4 })
        );
    }

    #[test]
    fn ring_burst_header_feeds_sim_cleanly() {
        let mut ring = RingSlab::<RawProposal<VelCmd>, 2>::new(OverflowPolicy::OverwriteOldest);
        let (mut tx, mut rx) = ring.split();

        tx.push(prop(100, 900, 500, 1).expect("p0"));
        tx.push(prop(200, 1_000, 500, 1).expect("p1"));
        tx.push(prop(300, 1_100, 500, 1).expect("p2"));

        let hdr = tx.snapshot_header(2, Tag::new(1_100, 0), 500, 1);
        assert_eq!(hdr.row_count, 2);
        assert_eq!(hdr.dropped_count, 1);
        assert_eq!(hdr.flags & FLAG_OVERFLOW, FLAG_OVERFLOW);

        let events = [
            TickEvent {
                at_ns: 1_200,
                current_epoch: 1,
                proposal: rx.pop(),
                fault: Fault::None,
            },
            TickEvent {
                at_ns: 1_300,
                current_epoch: 1,
                proposal: rx.pop(),
                fault: Fault::None,
            },
        ];

        let trace = run_scenario::<ClampPolicy, 4>(&ClampPolicy, &500, &events);
        assert_eq!(trace.get(0).expect("t0").verdict, TickVerdict::Accepted);
        assert_eq!(trace.get(0).expect("t0").command, VelCmd(200));
        assert_eq!(trace.get(1).expect("t1").verdict, TickVerdict::Accepted);
        assert_eq!(trace.get(1).expect("t1").command, VelCmd(300));
    }
}
