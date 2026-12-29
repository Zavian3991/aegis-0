use core::marker::PhantomData;

use crate::firewall::{
    evaluate_tick, RejectReason, SafetyPolicy, StepOutcome, Tag, Untrusted, Validated,
};
use crate::slab::{AnytimeMailbox, MailboxReader, MailboxWriter};

mod sealed {
    pub trait Sealed {}

    impl Sealed for super::PdCrit {}
    impl Sealed for super::PdReflex {}
    impl Sealed for super::PdAi {}
    impl Sealed for super::PdIo {}
}

/// Verified actuator loop + Simplex/CBF fallback (`PD-Crit`).
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum PdCrit {}

/// Sparse event/IMU fast-path (`PD-Reflex`).
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum PdReflex {}

/// Untrusted vision/RL/LLM compute (`PD-AI`).
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum PdAi {}

/// Isolated driver/network island (`PD-IO`).
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum PdIo {}

/// Closed set of Aegis-0 trust domains (external crates cannot implement this).
pub trait TrustDomain: sealed::Sealed + Copy + 'static {}

impl TrustDomain for PdCrit {}
impl TrustDomain for PdReflex {}
impl TrustDomain for PdAi {}
impl TrustDomain for PdIo {}

/// Statically permitted non-actuation data/telemetry/alert edge (`Self -> Dst`).
///
/// `PdCrit` has in-degree 0 here: no domain can reach `PD-Crit` via `route_packet`.
pub trait CanRouteTo<Dst: TrustDomain>: TrustDomain {}

impl CanRouteTo<PdAi> for PdIo {}
impl CanRouteTo<PdReflex> for PdIo {}
impl CanRouteTo<PdAi> for PdReflex {}
impl CanRouteTo<PdIo> for PdCrit {}
impl CanRouteTo<PdAi> for PdCrit {}
impl CanRouteTo<PdIo> for PdAi {}

/// Domains allowed to submit `Untrusted<P>` proposals into a `SafetyPolicy` gate.
pub trait CanPropose: TrustDomain {}

impl CanPropose for PdAi {}
impl CanPropose for PdReflex {}

/// Compile-time check that `Src` may route non-actuation data to `Dst`.
#[inline(always)]
pub const fn assert_can_route<Src: CanRouteTo<Dst>, Dst: TrustDomain>() {}

/// Compile-time check that `Src` may submit proposals to a `SafetyPolicy` gate.
#[inline(always)]
pub const fn assert_can_propose<Src: CanPropose>() {}

/// Payload tagged with its owning trust domain at zero runtime cost.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct DomainPacket<D: TrustDomain, T> {
    inner: T,
    _domain: PhantomData<fn() -> D>,
}

impl<D: TrustDomain, T> DomainPacket<D, T> {
    pub const fn new(inner: T) -> Self {
        Self {
            inner,
            _domain: PhantomData,
        }
    }

    pub fn get(&self) -> &T {
        &self.inner
    }

    pub fn into_inner(self) -> T {
        self.inner
    }
}

/// Moves a data or telemetry packet across a statically permitted edge.
///
/// Direct routes into `PD-Crit` fail at compile time:
///
/// ```compile_fail
/// use aegis_core::wiring::{route_packet, DomainPacket, PdAi, PdCrit};
///
/// let pkt = DomainPacket::<PdAi, i32>::new(42);
/// let _leaked = route_packet::<PdAi, PdCrit, i32>(pkt);
/// ```
///
/// ```compile_fail
/// use aegis_core::wiring::{route_packet, DomainPacket, PdCrit, PdIo};
///
/// let pkt = DomainPacket::<PdIo, i32>::new(42);
/// let _leaked = route_packet::<PdIo, PdCrit, i32>(pkt);
/// ```
pub fn route_packet<Src, Dst, T>(pkt: DomainPacket<Src, T>) -> DomainPacket<Dst, T>
where
    Src: CanRouteTo<Dst>,
    Dst: TrustDomain,
{
    DomainPacket {
        inner: pkt.inner,
        _domain: PhantomData,
    }
}

/// Domain-tagged write end of an `AnytimeMailbox` (`PD-AI` or `PD-Reflex` only).
pub struct ProposalTx<'a, Src: CanPropose, P: Copy> {
    writer: MailboxWriter<'a, P>,
    _src: PhantomData<fn() -> Src>,
}

impl<'a, Src: CanPropose, P: Copy> ProposalTx<'a, Src, P> {
    pub fn publish(&mut self, msg: DomainPacket<Src, Untrusted<P>>) {
        self.writer.publish(msg.inner);
    }

    pub fn overwritten_count(&self) -> u32 {
        self.writer.overwritten_count()
    }
}

/// Domain-tagged read end of an `AnytimeMailbox` consumed by `FirewallGate`.
pub struct ProposalRx<'a, Src: CanPropose, P: Copy> {
    reader: MailboxReader<'a, P>,
    _src: PhantomData<fn() -> Src>,
}

impl<'a, Src: CanPropose, P: Copy> ProposalRx<'a, Src, P> {
    pub fn overwritten_count(&self) -> u32 {
        self.reader.overwritten_count()
    }
}

/// Splits a mailbox into domain-bound single-writer / single-reader handles.
///
/// `PD-IO` cannot submit proposals directly into a critical-domain firewall:
///
/// ```compile_fail
/// use aegis_core::slab::AnytimeMailbox;
/// use aegis_core::wiring::{split_proposal_mailbox, PdIo};
///
/// let mut mb = AnytimeMailbox::<i32>::new();
/// let (_tx, _rx) = split_proposal_mailbox::<PdIo, i32>(&mut mb);
/// ```
pub fn split_proposal_mailbox<'a, Src: CanPropose, P: Copy>(
    mb: &'a mut AnytimeMailbox<P>,
) -> (ProposalTx<'a, Src, P>, ProposalRx<'a, Src, P>) {
    let (writer, reader) = mb.split();
    (
        ProposalTx {
            writer,
            _src: PhantomData,
        },
        ProposalRx {
            reader,
            _src: PhantomData,
        },
    )
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum CommandSource {
    /// Proposal passed `SafetyPolicy::verify` and timing/epoch checks.
    Accepted,
    /// Proposal was rejected; `SafetyPolicy::fallback` was emitted.
    Fallback(RejectReason),
    /// Mailbox had no proposal yet; `SafetyPolicy::fallback` was emitted.
    NoProposalFallback,
    /// Lifted from a `firewall::Validated<C>` token (branch provenance not retained).
    ValidatedToken,
}

/// Capability-sealed actuator command minted exclusively via a `SafetyPolicy` gate
/// or lifted from `firewall::Validated<C>`.
///
/// Cannot be constructed directly via struct literal outside this module:
///
/// ```compile_fail
/// use aegis_core::firewall::Tag;
/// use aegis_core::wiring::{ActuatorCmd, CommandSource};
///
/// let _forged = ActuatorCmd {
///     value: 999i32,
///     tag: Tag::new(0, 0),
///     validated_at_ns: 0,
///     source: CommandSource::Accepted,
/// };
/// ```
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct ActuatorCmd<C: Copy> {
    value: C,
    tag: Tag,
    validated_at_ns: u64,
    source: CommandSource,
}

impl<C: Copy> ActuatorCmd<C> {
    pub fn value(&self) -> C {
        self.value
    }

    pub fn tag(&self) -> Tag {
        self.tag
    }

    pub fn validated_at_ns(&self) -> u64 {
        self.validated_at_ns
    }

    pub fn source(&self) -> CommandSource {
        self.source
    }

    pub fn from_validated(cmd: Validated<C>) -> Self {
        Self {
            value: cmd.value(),
            tag: cmd.tag(),
            validated_at_ns: cmd.validated_at_ns(),
            source: CommandSource::ValidatedToken,
        }
    }
}

impl<C: Copy> From<StepOutcome<C>> for ActuatorCmd<C> {
    fn from(outcome: StepOutcome<C>) -> Self {
        match outcome {
            StepOutcome::Accepted(cmd) => Self {
                value: cmd.value(),
                tag: cmd.tag(),
                validated_at_ns: cmd.validated_at_ns(),
                source: CommandSource::Accepted,
            },
            StepOutcome::Fallback { reason, command } => Self {
                value: command.value(),
                tag: command.tag(),
                validated_at_ns: command.validated_at_ns(),
                source: CommandSource::Fallback(reason),
            },
        }
    }
}

/// Non-bypassable temporal/invariant boundary gating `Src` proposals into `PD-Crit`.
pub struct FirewallGate<Src: CanPropose, Pol: SafetyPolicy> {
    policy: Pol,
    _src: PhantomData<fn() -> Src>,
}

impl<Src: CanPropose, Pol: SafetyPolicy> FirewallGate<Src, Pol> {
    pub const fn new(policy: Pol) -> Self {
        Self {
            policy,
            _src: PhantomData,
        }
    }

    pub fn policy(&self) -> &Pol {
        &self.policy
    }

    /// Evaluates a single domain-tagged `Untrusted` packet through `Pol`.
    pub fn verify_packet(
        &self,
        packet: &DomainPacket<Src, Untrusted<Pol::Proposal>>,
        state: &Pol::State,
        now_ns: u64,
        current_epoch: u64,
    ) -> ActuatorCmd<Pol::Command> {
        let outcome = evaluate_tick(&self.policy, &packet.inner, state, now_ns, current_epoch);
        ActuatorCmd::from(outcome)
    }

    /// Evaluates the latest proposal in a `Src`-typed mailbox without blocking.
    /// Empty mailboxes emit `policy.fallback(state)`.
    pub fn step_mailbox(
        &self,
        rx: &ProposalRx<'_, Src, Pol::Proposal>,
        state: &Pol::State,
        now_ns: u64,
        current_epoch: u64,
    ) -> ActuatorCmd<Pol::Command> {
        match rx
            .reader
            .eval_latest(&self.policy, state, now_ns, current_epoch)
        {
            Some(outcome) => ActuatorCmd::from(outcome),
            None => ActuatorCmd {
                value: self.policy.fallback(state),
                tag: Tag::new(now_ns, 0),
                validated_at_ns: now_ns,
                source: CommandSource::NoProposalFallback,
            },
        }
    }

    /// Emits a sealed safe-stop fallback command when no proposal is available
    /// or when transport reports a boundary error.
    pub fn fallback_cmd(&self, state: &Pol::State, now_ns: u64) -> ActuatorCmd<Pol::Command> {
        ActuatorCmd {
            value: self.policy.fallback(state),
            tag: Tag::new(now_ns, 0),
            validated_at_ns: now_ns,
            source: CommandSource::NoProposalFallback,
        }
    }
}

/// `PD-Crit` actuator sink accepting only capability-sealed `ActuatorCmd<C>` values.
///
/// Direct connection from a `PD-AI` `Untrusted` packet fails at compile time:
///
/// ```compile_fail
/// use aegis_core::firewall::{Tag, Untrusted};
/// use aegis_core::wiring::{ActuatorSink, DomainPacket, PdAi};
///
/// let mut sink = ActuatorSink::<i32>::new();
/// let pkt = DomainPacket::<PdAi, _>::new(Untrusted::new(100i32, Tag::new(0, 0), 500, 1));
/// sink.commit(pkt);
/// ```
pub struct ActuatorSink<C: Copy> {
    last: Option<ActuatorCmd<C>>,
    commits: u64,
}

impl<C: Copy> ActuatorSink<C> {
    pub const fn new() -> Self {
        Self {
            last: None,
            commits: 0,
        }
    }

    pub fn commit(&mut self, cmd: ActuatorCmd<C>) {
        self.last = Some(cmd);
        self.commits = self.commits.saturating_add(1);
    }

    pub fn last(&self) -> Option<ActuatorCmd<C>> {
        self.last
    }

    pub fn commit_count(&self) -> u64 {
        self.commits
    }
}

impl<C: Copy> Default for ActuatorSink<C> {
    fn default() -> Self {
        Self::new()
    }
}

/// Declares a static trust-domain edge manifest checked at compile time.
///
/// Valid manifest:
///
/// ```
/// use aegis_core::aegis_topology;
/// use aegis_core::wiring::{PdAi, PdCrit, PdIo, PdReflex};
///
/// aegis_topology! {
///     data: [
///         PdIo => PdAi,
///         PdIo => PdReflex,
///         PdReflex => PdAi,
///         PdCrit => PdIo,
///     ],
///     proposals: [
///         PdAi => Firewall => PdCrit,
///         PdReflex => Firewall => PdCrit,
///     ],
/// }
/// ```
///
/// Forbidden direct `PD-AI => PD-Crit` data edge fails at compile time:
///
/// ```compile_fail
/// use aegis_core::aegis_topology;
/// use aegis_core::wiring::{PdAi, PdCrit};
///
/// aegis_topology! {
///     data: [
///         PdAi => PdCrit,
///     ],
/// }
/// ```
#[macro_export]
macro_rules! aegis_topology {
    (
        data: [ $( $src:ident => $dst:ident ),* $(,)? ]
        $( , proposals: [ $( $psrc:ident => Firewall => $pdst:ident ),* $(,)? ] )?
        $(,)?
    ) => {
        $(
            $crate::aegis_check_data_edge!($src => $dst);
        )*
        $(
            $(
                $crate::aegis_check_proposal_edge!($psrc => $pdst);
            )*
        )?
    };
}

#[doc(hidden)]
#[macro_export]
macro_rules! aegis_check_data_edge {
    (PdAi => PdCrit) => {
        compile_error!(
            "FORBIDDEN EDGE: PD-AI cannot connect directly to PD-Crit; route through `PdAi => Firewall => PdCrit` (SafetyPolicy)"
        );
    };
    (PdIo => PdCrit) => {
        compile_error!(
            "FORBIDDEN EDGE: PD-IO cannot connect directly to PD-Crit; parse in PD-AI/PD-Reflex and gate through SafetyPolicy"
        );
    };
    (PdReflex => PdCrit) => {
        compile_error!(
            "FORBIDDEN EDGE: PD-Reflex cannot drive PD-Crit directly; route through `PdReflex => Firewall => PdCrit` (SafetyPolicy)"
        );
    };
    (PdAi => PdReflex) => {
        compile_error!(
            "FORBIDDEN EDGE: PD-AI cannot route directly into PD-Reflex"
        );
    };
    ($src:ident => $dst:ident) => {
        const _: () = $crate::wiring::assert_can_route::<$src, $dst>();
    };
}

#[doc(hidden)]
#[macro_export]
macro_rules! aegis_check_proposal_edge {
    ($psrc:ident => PdCrit) => {
        const _: () = $crate::wiring::assert_can_propose::<$psrc>();
    };
    ($psrc:ident => $pdst:ident) => {
        compile_error!(
            "INVALID FIREWALL TARGET: proposal firewalls only terminate at PdCrit"
        );
    };
}

#[cfg(test)]
mod tests {
    use super::*;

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

    #[test]
    fn permits_declared_data_edges_and_topology_macro() {
        crate::aegis_topology! {
            data: [
                PdIo => PdAi,
                PdIo => PdReflex,
                PdReflex => PdAi,
                PdCrit => PdIo,
                PdCrit => PdAi,
                PdAi => PdIo,
            ],
            proposals: [
                PdAi => Firewall => PdCrit,
                PdReflex => Firewall => PdCrit,
            ],
        }

        let raw = DomainPacket::<PdIo, u32>::new(7);
        let to_ai: DomainPacket<PdAi, u32> = route_packet(raw);
        let to_io: DomainPacket<PdIo, u32> = route_packet(to_ai);
        assert_eq!(to_io.into_inner(), 7);

        let reflex = DomainPacket::<PdReflex, u8>::new(1);
        let alert_to_ai: DomainPacket<PdAi, u8> = route_packet(reflex);
        assert_eq!(*alert_to_ai.get(), 1);
    }

    #[test]
    fn ai_proposal_routes_through_firewall_into_sink() {
        let gate = FirewallGate::<PdAi, ClampPolicy>::new(ClampPolicy);
        let mut sink = ActuatorSink::<VelCmd>::new();

        let pkt = DomainPacket::<PdAi, _>::new(Untrusted::new(VelCmd(350), Tag::new(1_000, 0), 500, 2));
        let cmd = gate.verify_packet(&pkt, &500, 1_200, 2);
        sink.commit(cmd);

        assert_eq!(sink.commit_count(), 1);
        let last = sink.last().expect("committed");
        assert_eq!(last.value(), VelCmd(350));
        assert_eq!(last.source(), CommandSource::Accepted);
    }

    #[test]
    fn reflex_mailbox_proposal_passes_and_empty_falls_back() {
        let mut mb = AnytimeMailbox::<VelCmd>::new();
        let (mut tx, rx) = split_proposal_mailbox::<PdReflex, VelCmd>(&mut mb);
        let gate = FirewallGate::<PdReflex, ClampPolicy>::new(ClampPolicy);
        let mut sink = ActuatorSink::<VelCmd>::new();

        let c0 = gate.step_mailbox(&rx, &500, 1_000, 1);
        sink.commit(c0);
        assert_eq!(c0.value(), VelCmd(0));
        assert_eq!(c0.source(), CommandSource::NoProposalFallback);

        tx.publish(DomainPacket::new(Untrusted::new(
            VelCmd(200),
            Tag::new(1_100, 0),
            500,
            1,
        )));
        let c1 = gate.step_mailbox(&rx, &500, 1_200, 1);
        sink.commit(c1);
        assert_eq!(c1.value(), VelCmd(200));
        assert_eq!(c1.source(), CommandSource::Accepted);
        assert_eq!(sink.commit_count(), 2);
    }

    #[test]
    fn rejected_proposal_preserves_fallback_reason() {
        let mut mb = AnytimeMailbox::<VelCmd>::new();
        let (mut tx, rx) = split_proposal_mailbox::<PdAi, VelCmd>(&mut mb);
        let gate = FirewallGate::<PdAi, ClampPolicy>::new(ClampPolicy);

        tx.publish(DomainPacket::new(Untrusted::new(
            VelCmd(900),
            Tag::new(1_000, 0),
            500,
            1,
        )));
        let out = gate.step_mailbox(&rx, &500, 1_100, 1);
        assert_eq!(out.value(), VelCmd(0));
        assert_eq!(
            out.source(),
            CommandSource::Fallback(RejectReason::InvariantViolation("OUT_OF_ENVELOPE"))
        );

        let expired = gate.step_mailbox(&rx, &500, 1_600, 1);
        assert_eq!(expired.value(), VelCmd(0));
        assert_eq!(
            expired.source(),
            CommandSource::Fallback(RejectReason::ExpiredHorizon)
        );
    }
}
