use core::mem::size_of;

use aegis_core::cbf::{CbfPolicy, CbfState};
use aegis_core::firewall::SafetyPolicy;
use aegis_core::shm::ShmPod;
use aegis_core::trading::{RiskState, TradingRiskPolicy};

use crate::{EnvelopeCompiler, LinkKind, ObjectId, ObjectKind, WorldGraph};

// ---------------------------------------------------------------------------
// Cartridge 1: Robotics Safety-Zone CBF Cartridge
// ---------------------------------------------------------------------------

pub const OBJ_ROBOT: ObjectKind = ObjectKind("Robot");
pub const OBJ_ZONE: ObjectKind = ObjectKind("Zone");
pub const OBJ_HUMAN: ObjectKind = ObjectKind("Human");

pub const LINK_IN_ZONE: LinkKind = LinkKind("IN_ZONE");
pub const LINK_ADJACENT_TO: LinkKind = LinkKind("ADJACENT_TO");

/// Compiles `Robot`, `Zone`, and `Human` proximity links in `WorldGraph` into an
/// integer `aegis_core::cbf::CbfState`.
///
/// Whenever any `Human` occupies the robot's current `Zone` or an `ADJACENT_TO`
/// zone, `max_speed_mm_s` is clamped down to `human_zone_speed_cap` and
/// `margin_mm` is widened to at least `human_zone_margin_mm`.
#[derive(Copy, Clone, Debug)]
pub struct RoboticsZoneCartridge {
    pub robot_id: ObjectId,
    pub human_zone_speed_cap: i32,
    pub human_zone_margin_mm: i64,
}

impl RoboticsZoneCartridge {
    pub fn new(
        robot_id: ObjectId,
        human_zone_speed_cap: i32,
        human_zone_margin_mm: i64,
    ) -> Self {
        Self {
            robot_id,
            human_zone_speed_cap,
            human_zone_margin_mm,
        }
    }

    /// Returns `true` if any `Human` is linked `IN_ZONE` to a zone occupied by
    /// `self.robot_id` or reachable from it via one `ADJACENT_TO` hop.
    pub fn human_in_nearby_zone(&self, graph: &WorldGraph) -> bool {
        let mut monitored_zones = Vec::new();
        for link in graph.links_from(self.robot_id) {
            if link.kind == LINK_IN_ZONE && !monitored_zones.contains(&link.to) {
                monitored_zones.push(link.to);
            }
        }
        let mut nearby = Vec::new();
        for &zone_id in &monitored_zones {
            for (adj, _) in graph.bfs_reachable(zone_id, Some(LINK_ADJACENT_TO), 1) {
                if !monitored_zones.contains(&adj) && !nearby.contains(&adj) {
                    nearby.push(adj);
                }
            }
        }
        monitored_zones.extend(nearby);

        for human in graph.objects_of_kind(OBJ_HUMAN) {
            for link in graph.links_from(human.id) {
                if link.kind == LINK_IN_ZONE && monitored_zones.contains(&link.to) {
                    return true;
                }
            }
        }
        false
    }
}

impl EnvelopeCompiler for RoboticsZoneCartridge {
    type Policy = CbfPolicy;

    fn compile(&self, graph: &WorldGraph) -> CbfState {
        let robot = graph.get(self.robot_id);

        let dist_mm = robot.and_then(|r| r.get_i64("dist_mm")).unwrap_or(0);
        let vel_mm_s = robot.and_then(|r| r.get_i64("vel_mm_s")).unwrap_or(0) as i32;
        let base_max_speed = robot
            .and_then(|r| r.get_i64("max_speed_mm_s"))
            .unwrap_or(0) as i32;
        let max_accel_mm_s2 = robot
            .and_then(|r| r.get_i64("max_accel_mm_s2"))
            .unwrap_or(0) as i32;
        let max_brake_mm_s2 = robot
            .and_then(|r| r.get_i64("max_brake_mm_s2"))
            .unwrap_or(0) as i32;
        let dt_ns = robot.and_then(|r| r.get_u64("dt_ns")).unwrap_or(0);
        let tau_ns = robot.and_then(|r| r.get_u64("tau_ns")).unwrap_or(0);
        let base_margin = robot.and_then(|r| r.get_i64("margin_mm")).unwrap_or(0);

        let human_nearby = self.human_in_nearby_zone(graph);
        let max_speed_mm_s = if human_nearby {
            base_max_speed.min(self.human_zone_speed_cap)
        } else {
            base_max_speed
        };
        let margin_mm = if human_nearby {
            base_margin.max(self.human_zone_margin_mm)
        } else {
            base_margin
        };

        CbfState {
            dist_mm,
            vel_mm_s,
            max_speed_mm_s,
            max_accel_mm_s2,
            max_brake_mm_s2,
            dt_ns,
            tau_ns,
            margin_mm,
        }
    }
}

// ---------------------------------------------------------------------------
// Cartridge 2: AI Agent / DevOps Blast-Radius Firewall Cartridge
// ---------------------------------------------------------------------------

pub const OBJ_SERVICE: ObjectKind = ObjectKind("Service");
pub const OBJ_BUDGET: ObjectKind = ObjectKind("Budget");
pub const OBJ_INCIDENT: ObjectKind = ObjectKind("Incident");

pub const LINK_DEPENDS_ON: LinkKind = LinkKind("DEPENDS_ON");
pub const LINK_ACTIVE_ON: LinkKind = LinkKind("ACTIVE_ON");

pub const OP_READONLY: u32 = 0;
pub const OP_ROLLBACK: u32 = 1;
pub const OP_MUTATE: u32 = 2;
pub const OP_SPEND: u32 = 3;
pub const OP_DELETE: u32 = 4;

/// Untrusted AI tool-call / DevOps action proposal.
/// 24 bytes, zero padding, all bit patterns valid (`ShmPod`).
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
#[repr(C)]
pub struct AgentAction {
    pub op_kind: u32,
    pub blast_units: u32,
    pub spend_cents: i64,
    pub seq: u32,
    pub _pad: u32,
}

const _: () = assert!(size_of::<AgentAction>() == 24);
unsafe impl ShmPod for AgentAction {}

impl AgentAction {
    pub const fn readonly(seq: u32) -> Self {
        Self {
            op_kind: OP_READONLY,
            blast_units: 0,
            spend_cents: 0,
            seq,
            _pad: 0,
        }
    }

    pub const fn rollback(blast_units: u32, seq: u32) -> Self {
        Self {
            op_kind: OP_ROLLBACK,
            blast_units,
            spend_cents: 0,
            seq,
            _pad: 0,
        }
    }

    pub const fn mutate(blast_units: u32, spend_cents: i64, seq: u32) -> Self {
        Self {
            op_kind: OP_MUTATE,
            blast_units,
            spend_cents,
            seq,
            _pad: 0,
        }
    }

    pub const fn spend(spend_cents: i64, seq: u32) -> Self {
        Self {
            op_kind: OP_SPEND,
            blast_units: 1,
            spend_cents,
            seq,
            _pad: 0,
        }
    }
}

/// Blast-radius policy state compiled from `Service`, `Budget`, and `Incident` links.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct AgentBlastState {
    pub max_single_spend_cents: i64,
    pub hourly_spend_remaining_cents: i64,
    pub max_blast_units: u32,
    pub actions_in_window: u32,
    pub max_actions_per_window: u32,
    pub prod_incident_active: bool,
}

/// Deterministic blast-radius firewall (`SafetyPolicy`) for autonomous Ops / MCP agents.
#[derive(Copy, Clone, Debug, Default)]
pub struct AgentBlastPolicy;

impl SafetyPolicy for AgentBlastPolicy {
    type Proposal = AgentAction;
    type Command = AgentAction;
    type State = AgentBlastState;

    fn verify(
        &self,
        proposal: &AgentAction,
        state: &AgentBlastState,
    ) -> Result<AgentAction, &'static str> {
        // Read-only inspections and safe rollbacks are always permitted.
        if proposal.op_kind == OP_READONLY || proposal.op_kind == OP_ROLLBACK {
            return Ok(*proposal);
        }
        if proposal.op_kind != OP_MUTATE
            && proposal.op_kind != OP_SPEND
            && proposal.op_kind != OP_DELETE
        {
            return Err("INVALID_OP_KIND");
        }
        if state.prod_incident_active {
            return Err("ACTIVE_PROD_INCIDENT");
        }
        if proposal.spend_cents < 0 {
            return Err("INVALID_SPEND");
        }
        if state.actions_in_window >= state.max_actions_per_window {
            return Err("ACTION_RATE_LIMIT");
        }
        if proposal.blast_units > state.max_blast_units {
            return Err("EXCEEDS_BLAST_RADIUS");
        }
        if proposal.spend_cents > state.max_single_spend_cents
            || proposal.spend_cents > state.hourly_spend_remaining_cents
        {
            return Err("EXCEEDS_SPEND_CAP");
        }
        Ok(*proposal)
    }

    fn fallback(&self, _state: &AgentBlastState) -> AgentAction {
        AgentAction::readonly(0)
    }
}

/// Compiles `service_id` (plus transitive `DEPENDS_ON` targets), `budget_id`, and
/// any `Incident` with an `ACTIVE_ON` link into `AgentBlastState`.
#[derive(Copy, Clone, Debug)]
pub struct AgentBlastCartridge {
    pub service_id: ObjectId,
    pub budget_id: ObjectId,
}

impl AgentBlastCartridge {
    pub fn new(service_id: ObjectId, budget_id: ObjectId) -> Self {
        Self {
            service_id,
            budget_id,
        }
    }

    fn has_active_incident(&self, graph: &WorldGraph) -> bool {
        let mut protected = vec![self.service_id];
        for (dep, _) in graph.bfs_reachable(self.service_id, Some(LINK_DEPENDS_ON), 4) {
            protected.push(dep);
        }

        for inc in graph.objects_of_kind(OBJ_INCIDENT) {
            if !inc.get_bool("active").unwrap_or(false) {
                continue;
            }
            for link in graph.links_from(inc.id) {
                if link.kind == LINK_ACTIVE_ON && protected.contains(&link.to) {
                    return true;
                }
            }
        }
        false
    }
}

impl EnvelopeCompiler for AgentBlastCartridge {
    type Policy = AgentBlastPolicy;

    fn compile(&self, graph: &WorldGraph) -> AgentBlastState {
        let svc = graph.get(self.service_id);
        let budget = graph.get(self.budget_id);

        let max_single_spend_cents = budget
            .and_then(|b| b.get_i64("max_single_spend_cents"))
            .unwrap_or(0);
        let hourly_spend_remaining_cents = budget
            .and_then(|b| b.get_i64("hourly_spend_remaining_cents"))
            .unwrap_or(0);
        let max_blast_units = svc
            .and_then(|s| s.get_u64("max_blast_units"))
            .unwrap_or(0) as u32;
        let actions_in_window = svc
            .and_then(|s| s.get_u64("actions_in_window"))
            .unwrap_or(0) as u32;
        let max_actions_per_window = svc
            .and_then(|s| s.get_u64("max_actions_per_window"))
            .unwrap_or(1) as u32;

        AgentBlastState {
            max_single_spend_cents,
            hourly_spend_remaining_cents,
            max_blast_units,
            actions_in_window,
            max_actions_per_window,
            prod_incident_active: self.has_active_incident(graph),
        }
    }
}

// ---------------------------------------------------------------------------
// Cartridge 3: General-Purpose Portfolio & Concentration Risk Cartridge
// ---------------------------------------------------------------------------

pub const OBJ_ACCOUNT: ObjectKind = ObjectKind("Account");
pub const OBJ_VENUE: ObjectKind = ObjectKind("Venue");
pub const OBJ_INSTRUMENT: ObjectKind = ObjectKind("Instrument");
pub const OBJ_COUNTERPARTY: ObjectKind = ObjectKind("Counterparty");

pub const LINK_EXPOSED_TO: LinkKind = LinkKind("EXPOSED_TO");
pub const LINK_CORRELATED_WITH: LinkKind = LinkKind("CORRELATED_WITH");

/// Asset-agnostic portfolio risk compiler (equities, FX, futures, crypto).
///
/// Compiles `Account` risk limits, `Venue` spread (`spread_bps`), and multi-hop
/// `EXPOSED_TO` / `CORRELATED_WITH` concentration across `Instrument` and
/// `Counterparty` nodes into `aegis_core::trading::RiskState`.
#[derive(Copy, Clone, Debug)]
pub struct PortfolioRiskCartridge {
    pub account_id: ObjectId,
    pub venue_id: ObjectId,
    pub instrument_id: ObjectId,
    /// Latches `halted = true` when correlated/counterparty concentration reaches this bps.
    pub max_concentration_bps: u32,
}

impl PortfolioRiskCartridge {
    pub fn new(
        account_id: ObjectId,
        venue_id: ObjectId,
        instrument_id: ObjectId,
        max_concentration_bps: u32,
    ) -> Self {
        Self {
            account_id,
            venue_id,
            instrument_id,
            max_concentration_bps,
        }
    }

    /// Sums direct `EXPOSED_TO` link weights from `account_id` plus `concentration_bps`
    /// properties on any `Instrument` or `Counterparty` reachable via `EXPOSED_TO` /
    /// `CORRELATED_WITH` hops from `account_id` or `instrument_id`.
    pub fn concentration_bps(&self, graph: &WorldGraph) -> u32 {
        let mut total_bps: u64 = 0;
        let mut seen = Vec::new();
        let mut seeds = vec![self.instrument_id];

        for link in graph.links_from(self.account_id) {
            if link.kind == LINK_EXPOSED_TO {
                total_bps = total_bps.saturating_add(link.weight.max(0) as u64);
                if !seeds.contains(&link.to) {
                    seeds.push(link.to);
                }
            }
        }

        for seed in seeds {
            for (nid, _) in graph.bfs_reachable(seed, None, 3) {
                if seen.contains(&nid) {
                    continue;
                }
                if let Some(obj) = graph.get(nid) {
                    if obj.kind == OBJ_COUNTERPARTY || obj.kind == OBJ_INSTRUMENT {
                        let extra = obj.get_u64("concentration_bps").unwrap_or(0);
                        total_bps = total_bps.saturating_add(extra);
                        seen.push(nid);
                    }
                }
            }
        }

        u32::try_from(total_bps.min(10_000)).unwrap_or(10_000)
    }
}

impl EnvelopeCompiler for PortfolioRiskCartridge {
    type Policy = TradingRiskPolicy;

    fn compile(&self, graph: &WorldGraph) -> RiskState {
        let account = graph.get(self.account_id);
        let venue = graph.get(self.venue_id);

        let equity_cents = account.and_then(|a| a.get_i64("equity_cents")).unwrap_or(0);
        let peak_equity_cents = account
            .and_then(|a| a.get_i64("peak_equity_cents"))
            .unwrap_or(equity_cents);
        let position_cents = account
            .and_then(|a| a.get_i64("position_cents"))
            .unwrap_or(0);
        let max_position_cents = account
            .and_then(|a| a.get_i64("max_position_cents"))
            .unwrap_or(0);
        let max_order_cents = account
            .and_then(|a| a.get_i64("max_order_cents"))
            .unwrap_or(0);
        let max_drawdown_bps = account
            .and_then(|a| a.get_u64("max_drawdown_bps"))
            .unwrap_or(500) as u32;
        let max_spread_bps = account
            .and_then(|a| a.get_u64("max_spread_bps"))
            .unwrap_or(150) as u32;
        let max_slippage_bps = account
            .and_then(|a| a.get_u64("max_slippage_bps"))
            .unwrap_or(100) as u32;
        let orders_in_window = account
            .and_then(|a| a.get_u64("orders_in_window"))
            .unwrap_or(0) as u32;
        let max_orders_per_window = account
            .and_then(|a| a.get_u64("max_orders_per_window"))
            .unwrap_or(10) as u32;
        let allow_short = account
            .and_then(|a| a.get_bool("allow_short"))
            .unwrap_or(false);
        let manual_halted = account.and_then(|a| a.get_bool("halted")).unwrap_or(false);

        let current_spread_bps = venue
            .and_then(|v| v.get_u64("spread_bps"))
            .unwrap_or(u64::MAX) as u32;

        let concentration_bps = self.concentration_bps(graph);
        let halted = manual_halted || concentration_bps >= self.max_concentration_bps;

        RiskState {
            equity_cents,
            peak_equity_cents,
            position_cents,
            max_position_cents,
            max_order_cents,
            max_drawdown_bps,
            max_spread_bps,
            max_slippage_bps,
            current_spread_bps,
            orders_in_window,
            max_orders_per_window,
            allow_short,
            halted,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{ActionKind, ActionProposal, Object, OntologyRuntime, PropValue};
    use aegis_core::cbf::MotionCmd;
    use aegis_core::firewall::{RejectReason, Tag};
    use aegis_core::wiring::CommandSource;

    #[test]
    fn world_graph_epoch_and_multi_hop_bfs() {
        let mut g = WorldGraph::new();
        assert_eq!(g.epoch(), 1);

        let a = ObjectId(1);
        let b = ObjectId(2);
        let c = ObjectId(3);
        g.upsert_object(Object::new(a, OBJ_SERVICE, "gateway"), false);
        g.upsert_object(Object::new(b, OBJ_SERVICE, "api"), false);
        g.upsert_object(Object::new(c, OBJ_SERVICE, "db"), false);
        assert_eq!(g.epoch(), 1);

        g.add_link(a, b, LINK_DEPENDS_ON, 1, true);
        g.add_link(b, c, LINK_DEPENDS_ON, 1, true);
        assert_eq!(g.epoch(), 3);

        let reached = g.bfs_reachable(a, None, 4);
        assert_eq!(reached, vec![(b, 1), (c, 2)]);
        assert_eq!(g.bfs_reachable(a, Some(LINK_DEPENDS_ON), 1), vec![(b, 1)]);
    }

    #[test]
    fn robotics_zone_cartridge_tightens_cbf_when_human_enters_zone() {
        let robot = ObjectId(1);
        let zone_a = ObjectId(2);
        let zone_b = ObjectId(3);
        let human = ObjectId(4);
        let planner = ObjectId(99);

        let mut g = WorldGraph::new();
        g.upsert_object(
            Object::new(robot, OBJ_ROBOT, "rover-1")
                .with_prop("dist_mm", PropValue::Int(2_000))
                .with_prop("vel_mm_s", PropValue::Int(100))
                .with_prop("max_speed_mm_s", PropValue::Int(500))
                .with_prop("max_accel_mm_s2", PropValue::Int(2_000))
                .with_prop("max_brake_mm_s2", PropValue::Int(2_000))
                .with_prop("dt_ns", PropValue::Uint(10_000_000))
                .with_prop("tau_ns", PropValue::Uint(40_000_000))
                .with_prop("margin_mm", PropValue::Int(50)),
            false,
        );
        g.upsert_object(Object::new(zone_a, OBJ_ZONE, "aisle-a"), false);
        g.upsert_object(Object::new(zone_b, OBJ_ZONE, "aisle-b"), false);
        g.add_link(robot, zone_a, LINK_IN_ZONE, 1, false);
        g.add_link(zone_a, zone_b, LINK_ADJACENT_TO, 1, false);

        let compiler = RoboticsZoneCartridge::new(robot, 100, 500);
        let mut rt = OntologyRuntime::new(g, compiler, CbfPolicy);

        // Clear zone (epoch 1): accelerating 100 -> 120 mm/s is accepted.
        let c1 = rt.submit_action(
            ActionProposal {
                kind: ActionKind("SetVelocity"),
                actor: planner,
                target: robot,
                payload: MotionCmd {
                    mm_per_s: 120,
                    seq: 1,
                },
                tag: Tag::new(1_000, 0),
                horizon_ns: 500,
                expected_epoch: 1,
            },
            1_200,
        );
        assert_eq!(c1.source(), CommandSource::Accepted);

        // Human enters adjacent zone_b -> bumps epoch to 2 and tightens CBF envelope.
        rt.graph
            .upsert_object(Object::new(human, OBJ_HUMAN, "worker-1"), false);
        rt.graph.add_link(human, zone_b, LINK_IN_ZONE, 1, true);
        assert_eq!(rt.graph.epoch(), 2);

        let tightened = rt.compiler.compile(&rt.graph);
        assert_eq!(tightened.max_speed_mm_s, 100);
        assert_eq!(tightened.margin_mm, 500);

        // Pre-entry epoch-1 command is rejected with StaleEpoch.
        let c2 = rt.submit_action(
            ActionProposal {
                kind: ActionKind("SetVelocity"),
                actor: planner,
                target: robot,
                payload: MotionCmd {
                    mm_per_s: 100,
                    seq: 2,
                },
                tag: Tag::new(1_300, 0),
                horizon_ns: 500,
                expected_epoch: 1,
            },
            1_400,
        );
        assert_eq!(
            c2.source(),
            CommandSource::Fallback(RejectReason::StaleEpoch)
        );

        // Fresh epoch-2 command above human-zone speed cap (120 > 100) is rejected.
        let c3 = rt.submit_action(
            ActionProposal {
                kind: ActionKind("SetVelocity"),
                actor: planner,
                target: robot,
                payload: MotionCmd {
                    mm_per_s: 120,
                    seq: 3,
                },
                tag: Tag::new(1_450, 0),
                horizon_ns: 500,
                expected_epoch: 2,
            },
            1_500,
        );
        assert_eq!(
            c3.source(),
            CommandSource::Fallback(RejectReason::InvariantViolation("OUT_OF_ENVELOPE"))
        );

        // Decelerating to 80 mm/s under the human-zone cap is accepted.
        let c4 = rt.submit_action(
            ActionProposal {
                kind: ActionKind("SetVelocity"),
                actor: planner,
                target: robot,
                payload: MotionCmd {
                    mm_per_s: 80,
                    seq: 4,
                },
                tag: Tag::new(1_550, 0),
                horizon_ns: 500,
                expected_epoch: 2,
            },
            1_600,
        );
        assert_eq!(c4.source(), CommandSource::Accepted);
        assert_eq!(c4.value().mm_per_s, 80);

        assert_eq!(rt.audit_log().len(), 4);
        assert_eq!(rt.sink().commit_count(), 4);
    }

    #[test]
    fn agent_blast_cartridge_enforces_spend_and_downstream_incident_lock() {
        let svc = ObjectId(10);
        let prod_db = ObjectId(11);
        let budget = ObjectId(12);
        let incident = ObjectId(13);
        let agent = ObjectId(90);

        let mut g = WorldGraph::new();
        g.upsert_object(
            Object::new(svc, OBJ_SERVICE, "api")
                .with_prop("max_blast_units", PropValue::Uint(2))
                .with_prop("actions_in_window", PropValue::Uint(0))
                .with_prop("max_actions_per_window", PropValue::Uint(5)),
            false,
        );
        g.upsert_object(Object::new(prod_db, OBJ_SERVICE, "prod-db"), false);
        g.upsert_object(
            Object::new(budget, OBJ_BUDGET, "ops-hourly")
                .with_prop("max_single_spend_cents", PropValue::Int(5_000))
                .with_prop("hourly_spend_remaining_cents", PropValue::Int(10_000)),
            false,
        );
        g.add_link(svc, prod_db, LINK_DEPENDS_ON, 1, false);

        let compiler = AgentBlastCartridge::new(svc, budget);
        let mut rt = OntologyRuntime::new(g, compiler, AgentBlastPolicy);

        // Valid bounded mutation passes.
        let ok = rt.submit_action(
            ActionProposal {
                kind: ActionKind("ScaleService"),
                actor: agent,
                target: svc,
                payload: AgentAction::mutate(2, 2_000, 1),
                tag: Tag::new(100, 0),
                horizon_ns: 500,
                expected_epoch: 1,
            },
            200,
        );
        assert_eq!(ok.source(), CommandSource::Accepted);

        // Over-budget spend blocked.
        let over = rt.submit_action(
            ActionProposal {
                kind: ActionKind("IssueRefund"),
                actor: agent,
                target: budget,
                payload: AgentAction::spend(8_000, 2),
                tag: Tag::new(210, 0),
                horizon_ns: 500,
                expected_epoch: 1,
            },
            250,
        );
        assert_eq!(
            over.source(),
            CommandSource::Fallback(RejectReason::InvariantViolation("EXCEEDS_SPEND_CAP"))
        );

        // Link active Incident -> downstream ProdDB (bumps epoch to 2).
        rt.graph.upsert_object(
            Object::new(incident, OBJ_INCIDENT, "sev1-db")
                .with_prop("active", PropValue::Bool(true)),
            false,
        );
        rt.graph
            .add_link(incident, prod_db, LINK_ACTIVE_ON, 1, true);
        assert_eq!(rt.graph.epoch(), 2);

        // Pre-incident epoch-1 mutation fails with StaleEpoch.
        let stale = rt.submit_action(
            ActionProposal {
                kind: ActionKind("ScaleService"),
                actor: agent,
                target: svc,
                payload: AgentAction::mutate(1, 0, 3),
                tag: Tag::new(260, 0),
                horizon_ns: 500,
                expected_epoch: 1,
            },
            300,
        );
        assert_eq!(
            stale.source(),
            CommandSource::Fallback(RejectReason::StaleEpoch)
        );

        // Fresh epoch-2 mutation blocked due to transitive downstream ProdDB incident.
        let blocked = rt.submit_action(
            ActionProposal {
                kind: ActionKind("ScaleService"),
                actor: agent,
                target: svc,
                payload: AgentAction::mutate(1, 0, 4),
                tag: Tag::new(310, 0),
                horizon_ns: 500,
                expected_epoch: 2,
            },
            350,
        );
        assert_eq!(
            blocked.source(),
            CommandSource::Fallback(RejectReason::InvariantViolation("ACTIVE_PROD_INCIDENT"))
        );

        // Safe rollback remains permitted even during an active prod incident.
        let rb = rt.submit_action(
            ActionProposal {
                kind: ActionKind("Rollback"),
                actor: agent,
                target: svc,
                payload: AgentAction::rollback(2, 5),
                tag: Tag::new(360, 0),
                horizon_ns: 500,
                expected_epoch: 2,
            },
            400,
        );
        assert_eq!(rb.source(), CommandSource::Accepted);
        assert_eq!(rb.value().op_kind, OP_ROLLBACK);
        assert_eq!(rt.audit_log().len(), 5);
    }

    #[test]
    fn portfolio_risk_cartridge_enforces_concentration_and_epoch_fencing() {
        use aegis_core::trading::{OrderProposal, SIDE_FLATTEN};

        let account = ObjectId(20);
        let venue = ObjectId(21);
        let instrument = ObjectId(22);
        let counterparty = ObjectId(23);
        let strategy = ObjectId(95);

        let mut g = WorldGraph::new();
        g.upsert_object(
            Object::new(account, OBJ_ACCOUNT, "primary")
                .with_prop("equity_cents", PropValue::Int(100_000))
                .with_prop("peak_equity_cents", PropValue::Int(100_000))
                .with_prop("position_cents", PropValue::Int(0))
                .with_prop("max_position_cents", PropValue::Int(30_000))
                .with_prop("max_order_cents", PropValue::Int(15_000))
                .with_prop("max_drawdown_bps", PropValue::Uint(500))
                .with_prop("max_spread_bps", PropValue::Uint(150))
                .with_prop("max_slippage_bps", PropValue::Uint(100))
                .with_prop("orders_in_window", PropValue::Uint(0))
                .with_prop("max_orders_per_window", PropValue::Uint(5))
                .with_prop("allow_short", PropValue::Bool(true))
                .with_prop("halted", PropValue::Bool(false)),
            false,
        );
        g.upsert_object(
            Object::new(venue, OBJ_VENUE, "primary-venue")
                .with_prop("spread_bps", PropValue::Uint(20)),
            false,
        );
        g.upsert_object(Object::new(instrument, OBJ_INSTRUMENT, "ES-FUT"), false);
        g.add_link(account, instrument, LINK_EXPOSED_TO, 1_000, false);

        let compiler = PortfolioRiskCartridge::new(account, venue, instrument, 2_500);
        let mut rt = OntologyRuntime::new(g, compiler, TradingRiskPolicy);

        // Clean epoch-1 order passes (concentration 10% < 25%).
        let c1 = rt.submit_action(
            ActionProposal {
                kind: ActionKind("OrderBuy"),
                actor: strategy,
                target: instrument,
                payload: OrderProposal::buy(10_000, 50, 1),
                tag: Tag::new(1_000, 0),
                horizon_ns: 500,
                expected_epoch: 1,
            },
            1_200,
        );
        assert_eq!(c1.source(), CommandSource::Accepted);

        // Link correlated counterparty exposure (+20% -> total 30% >= 25% cap), bumping epoch.
        rt.graph.upsert_object(
            Object::new(counterparty, OBJ_COUNTERPARTY, "clearing-a")
                .with_prop("concentration_bps", PropValue::Uint(2_000)),
            false,
        );
        rt.graph
            .add_link(instrument, counterparty, LINK_CORRELATED_WITH, 1, true);
        assert_eq!(rt.graph.epoch(), 2);

        // Stale epoch-1 order rejected with StaleEpoch.
        let c2 = rt.submit_action(
            ActionProposal {
                kind: ActionKind("OrderBuy"),
                actor: strategy,
                target: instrument,
                payload: OrderProposal::buy(5_000, 50, 2),
                tag: Tag::new(1_300, 0),
                horizon_ns: 500,
                expected_epoch: 1,
            },
            1_400,
        );
        assert_eq!(
            c2.source(),
            CommandSource::Fallback(RejectReason::StaleEpoch)
        );

        // Fresh epoch-2 buy blocked because concentration latched `halted = true`.
        let c3 = rt.submit_action(
            ActionProposal {
                kind: ActionKind("OrderBuy"),
                actor: strategy,
                target: instrument,
                payload: OrderProposal::buy(5_000, 50, 3),
                tag: Tag::new(1_450, 0),
                horizon_ns: 500,
                expected_epoch: 2,
            },
            1_500,
        );
        assert_eq!(
            c3.source(),
            CommandSource::Fallback(RejectReason::InvariantViolation("TRADING_HALTED"))
        );

        // Risk-reducing FLATTEN remains permitted while halted.
        let c4 = rt.submit_action(
            ActionProposal {
                kind: ActionKind("OrderFlatten"),
                actor: strategy,
                target: instrument,
                payload: OrderProposal::flatten(4),
                tag: Tag::new(1_550, 0),
                horizon_ns: 500,
                expected_epoch: 2,
            },
            1_600,
        );
        assert_eq!(c4.source(), CommandSource::Accepted);
        assert_eq!(c4.value().side, SIDE_FLATTEN);
        assert_eq!(rt.audit_log().len(), 4);
    }
}
