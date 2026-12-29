#![no_std]

pub mod slab;
pub mod sim;
pub mod wiring;
pub mod shm;
pub mod cbf;
pub mod reflex;
pub mod trading;

pub mod firewall {
    /// Superdense logical tag: monotonic time (ns) + discrete microstep.
    #[derive(Copy, Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
    #[repr(C)]
    pub struct Tag {
        pub time_ns: u64,
        pub microstep: u32,
        pub _pad: u32,
    }

    impl Tag {
        pub const fn new(time_ns: u64, microstep: u32) -> Self {
            Self {
                time_ns,
                microstep,
                _pad: 0,
            }
        }

        pub const fn next_microstep(self) -> Self {
            Self::new(self.time_ns, self.microstep.saturating_add(1))
        }

        pub const fn is_clock_inverted(self, now_ns: u64) -> bool {
            now_ns < self.time_ns
        }

        pub const fn is_expired(self, now_ns: u64, horizon_ns: u64) -> bool {
            now_ns < self.time_ns || (now_ns - self.time_ns) > horizon_ns
        }
    }

    /// 64-byte cache-line-aligned header for static zero-copy rings (Arrow / sDDF layout).
    #[derive(Copy, Clone, Debug, PartialEq, Eq)]
    #[repr(C, align(64))]
    pub struct EventSlabHeader {
        pub domain_id: u16,
        pub flags: u16,
        pub dropped_count: u32,
        pub tag: Tag,
        pub horizon_ns: u64,
        pub expected_epoch: u64,
        pub row_count: u32,
        pub _reserved: [u8; 20],
    }

    const _: () = assert!(core::mem::size_of::<EventSlabHeader>() == 64);

    /// Tainted proposal emitted by an untrusted or probabilistic domain (e.g., PD-AI).
    #[derive(Copy, Clone, Debug, PartialEq, Eq)]
    pub struct Untrusted<P: Copy> {
        payload: P,
        tag: Tag,
        horizon_ns: u64,
        expected_epoch: u64,
    }

    impl<P: Copy> Untrusted<P> {
        pub fn new(payload: P, tag: Tag, horizon_ns: u64, expected_epoch: u64) -> Self {
            Self {
                payload,
                tag,
                horizon_ns,
                expected_epoch,
            }
        }

        pub fn tag(&self) -> Tag {
            self.tag
        }

        pub fn expected_epoch(&self) -> u64 {
            self.expected_epoch
        }
    }

    /// Capability-sealed command: private fields prevent minting outside this module.
    #[derive(Copy, Clone, Debug, PartialEq, Eq)]
    pub struct Validated<C: Copy> {
        value: C,
        tag: Tag,
        validated_at_ns: u64,
    }

    impl<C: Copy> Validated<C> {
        pub fn value(&self) -> C {
            self.value
        }

        pub fn tag(&self) -> Tag {
            self.tag
        }

        pub fn validated_at_ns(&self) -> u64 {
            self.validated_at_ns
        }
    }

    #[derive(Copy, Clone, Debug, PartialEq, Eq)]
    pub enum RejectReason {
        ClockInversion,
        ExpiredHorizon,
        StaleEpoch,
        InvariantViolation(&'static str),
    }

    #[derive(Copy, Clone, Debug, PartialEq, Eq)]
    pub enum StepOutcome<C: Copy> {
        Accepted(Validated<C>),
        Fallback {
            reason: RejectReason,
            command: Validated<C>,
        },
    }

    impl<C: Copy> StepOutcome<C> {
        /// Critical domain always gets a bounded command; never waits on the producer.
        pub fn command(&self) -> Validated<C> {
            match *self {
                Self::Accepted(cmd) => cmd,
                Self::Fallback { command, .. } => command,
            }
        }
    }

    /// Contract for a deterministic Simplex / CBF safety boundary.
    pub trait SafetyPolicy {
        type Proposal: Copy;
        type Command: Copy;
        type State;

        fn verify(
            &self,
            proposal: &Self::Proposal,
            state: &Self::State,
        ) -> Result<Self::Command, &'static str>;

        fn fallback(&self, state: &Self::State) -> Self::Command;
    }

    /// Non-blocking temporal firewall tick (PD-AI -> PD-Crit).
    pub fn evaluate_tick<Pol: SafetyPolicy>(
        policy: &Pol,
        proposal: &Untrusted<Pol::Proposal>,
        state: &Pol::State,
        now_ns: u64,
        current_epoch: u64,
    ) -> StepOutcome<Pol::Command> {
        let fb = |reason: RejectReason| StepOutcome::Fallback {
            reason,
            command: Validated {
                value: policy.fallback(state),
                tag: Tag::new(now_ns, 0),
                validated_at_ns: now_ns,
            },
        };

        if proposal.tag.is_clock_inverted(now_ns) {
            return fb(RejectReason::ClockInversion);
        }
        if proposal.tag.is_expired(now_ns, proposal.horizon_ns) {
            return fb(RejectReason::ExpiredHorizon);
        }
        if proposal.expected_epoch != current_epoch {
            return fb(RejectReason::StaleEpoch);
        }

        match policy.verify(&proposal.payload, state) {
            Ok(cmd) => StepOutcome::Accepted(Validated {
                value: cmd,
                tag: proposal.tag,
                validated_at_ns: now_ns,
            }),
            Err(code) => fb(RejectReason::InvariantViolation(code)),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::firewall::*;

    #[derive(Copy, Clone, Debug, PartialEq, Eq)]
    struct VelCmd(i32); // mm/s

    struct EnvelopePolicy;

    impl SafetyPolicy for EnvelopePolicy {
        type Proposal = VelCmd;
        type Command = VelCmd;
        type State = i32; // max |speed| in mm/s

        fn verify(&self, proposal: &VelCmd, max_speed: &i32) -> Result<VelCmd, &'static str> {
            let limit = (*max_speed).max(0) as u32;
            if proposal.0.unsigned_abs() <= limit {
                Ok(*proposal)
            } else {
                Err("OUT_OF_ENVELOPE")
            }
        }

        fn fallback(&self, _state: &i32) -> VelCmd {
            VelCmd(0) // safe stop
        }
    }

    #[test]
    fn accepts_fresh_in_bounds_proposal() {
        let p = Untrusted::new(VelCmd(400), Tag::new(1_000, 0), 500, 7);
        let out = evaluate_tick(&EnvelopePolicy, &p, &500, 1_200, 7);
        assert!(matches!(out, StepOutcome::Accepted(_)));
        assert_eq!(out.command().value(), VelCmd(400));
    }

    #[test]
    fn rejects_expired_clock_skew_epoch_and_bounds() {
        let p = Untrusted::new(VelCmd(400), Tag::new(1_000, 0), 500, 7);
        assert!(matches!(
            evaluate_tick(&EnvelopePolicy, &p, &500, 1_600, 7),
            StepOutcome::Fallback {
                reason: RejectReason::ExpiredHorizon,
                ..
            }
        ));
        assert!(matches!(
            evaluate_tick(&EnvelopePolicy, &p, &500, 900, 7),
            StepOutcome::Fallback {
                reason: RejectReason::ClockInversion,
                ..
            }
        ));
        assert!(matches!(
            evaluate_tick(&EnvelopePolicy, &p, &500, 1_100, 8),
            StepOutcome::Fallback {
                reason: RejectReason::StaleEpoch,
                ..
            }
        ));

        let fast = Untrusted::new(VelCmd(900), Tag::new(1_000, 0), 500, 7);
        let out = evaluate_tick(&EnvelopePolicy, &fast, &500, 1_100, 7);
        assert!(matches!(
            out,
            StepOutcome::Fallback {
                reason: RejectReason::InvariantViolation("OUT_OF_ENVELOPE"),
                ..
            }
        ));
        assert_eq!(out.command().value(), VelCmd(0));
    }
}
