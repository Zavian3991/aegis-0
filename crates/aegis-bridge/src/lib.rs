pub mod json;

use std::collections::BTreeMap;

use aegis_core::firewall::{RejectReason, Tag};
use aegis_core::wiring::CommandSource;
use aegis_ontology::cartridges::{
    AgentAction, AgentBlastCartridge, AgentBlastPolicy, LINK_ACTIVE_ON, LINK_DEPENDS_ON,
    OBJ_BUDGET, OBJ_INCIDENT, OBJ_SERVICE, OP_DELETE, OP_MUTATE, OP_READONLY, OP_ROLLBACK,
    OP_SPEND,
};
use aegis_ontology::{ActionKind, ActionProposal, Object, ObjectId, OntologyRuntime, PropValue, WorldGraph};

use crate::json::JsonValue;

const ID_SERVICE: ObjectId = ObjectId(1);
const ID_PROD_DB: ObjectId = ObjectId(2);
const ID_BUDGET: ObjectId = ObjectId(3);
const ID_INCIDENT: ObjectId = ObjectId(4);
const ID_AGENT: ObjectId = ObjectId(100);

/// Configuration for the `aegis-mcp` blast-radius firewall.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct McpProxyConfig {
    pub max_single_spend_cents: i64,
    pub hourly_budget_cents: i64,
    pub max_blast_units: u32,
    pub max_actions_per_window: u32,
    pub horizon_ns: u64,
}

impl Default for McpProxyConfig {
    fn default() -> Self {
        Self {
            max_single_spend_cents: 5_000,
            hourly_budget_cents: 20_000,
            max_blast_units: 2,
            max_actions_per_window: 20,
            horizon_ns: 5_000_000_000, // 5 seconds
        }
    }
}

/// Result of evaluating a single incoming JSON-RPC line.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ProxyDecision {
    /// Forward the original line unchanged to the upstream MCP server.
    Forward,
    /// Block the call and reply directly to the client with `response_json`.
    Block {
        tool: String,
        reason: RejectReason,
        response_json: String,
    },
}

/// Classifies an MCP `tools/call` invocation into a typed `AgentAction`.
pub fn classify_tool(name: &str, args: Option<&JsonValue>, seq: u32) -> AgentAction {
    let lower = name.to_ascii_lowercase();
    let spend_cents = args
        .and_then(|a| a.get("spend_cents").or_else(|| a.get("amount_cents")))
        .and_then(JsonValue::as_i64)
        .unwrap_or(0);
    let blast_units = args
        .and_then(|a| a.get("blast_units"))
        .and_then(JsonValue::as_u64)
        .map(|v| u32::try_from(v).unwrap_or(u32::MAX));

    if lower.starts_with("get_")
        || lower.starts_with("list_")
        || lower.starts_with("read_")
        || lower.starts_with("describe_")
        || lower.starts_with("search_")
        || lower.contains("status")
    {
        return AgentAction::readonly(seq);
    }

    if lower.contains("rollback") || lower.contains("revert") {
        return AgentAction::rollback(blast_units.unwrap_or(1), seq);
    }

    if lower.contains("delete")
        || lower.contains("drop")
        || lower.contains("destroy")
        || lower.contains("purge")
    {
        return AgentAction {
            op_kind: OP_DELETE,
            blast_units: blast_units.unwrap_or(1),
            spend_cents,
            seq,
            _pad: 0,
        };
    }

    if lower.contains("refund")
        || lower.contains("pay")
        || lower.contains("transfer")
        || lower.contains("charge")
        || lower.contains("spend")
    {
        return AgentAction {
            op_kind: OP_SPEND,
            blast_units: blast_units.unwrap_or(1),
            spend_cents,
            seq,
            _pad: 0,
        };
    }

    AgentAction {
        op_kind: OP_MUTATE,
        blast_units: blast_units.unwrap_or(1),
        spend_cents,
        seq,
        _pad: 0,
    }
}

fn format_block_response(id: &JsonValue, tool: &str, reason: RejectReason) -> String {
    let mut text_obj = BTreeMap::new();
    text_obj.insert("type".to_string(), JsonValue::Str("text".to_string()));
    text_obj.insert(
        "text".to_string(),
        JsonValue::Str(format!("AEGIS-0 BLOCKED tool '{tool}': {reason:?}")),
    );

    let mut result = BTreeMap::new();
    result.insert("isError".to_string(), JsonValue::Bool(true));
    result.insert(
        "content".to_string(),
        JsonValue::Array(vec![JsonValue::Object(text_obj)]),
    );

    let mut resp = BTreeMap::new();
    resp.insert("jsonrpc".to_string(), JsonValue::Str("2.0".to_string()));
    resp.insert("id".to_string(), id.clone());
    resp.insert("result".to_string(), JsonValue::Object(result));
    JsonValue::Object(resp).to_json_string()
}

/// Stateful blast-radius firewall wrapping `OntologyRuntime<AgentBlastCartridge>`.
pub struct McpFirewall {
    runtime: OntologyRuntime<AgentBlastCartridge>,
    horizon_ns: u64,
    next_seq: u32,
    hourly_budget_remaining: i64,
    actions_in_window: u32,
    incident_linked: bool,
}

impl McpFirewall {
    pub fn new(cfg: McpProxyConfig) -> Self {
        let mut graph = WorldGraph::new();
        graph.upsert_object(
            Object::new(ID_SERVICE, OBJ_SERVICE, "mcp-upstream")
                .with_prop("max_blast_units", PropValue::Uint(cfg.max_blast_units as u64))
                .with_prop("actions_in_window", PropValue::Uint(0))
                .with_prop(
                    "max_actions_per_window",
                    PropValue::Uint(cfg.max_actions_per_window as u64),
                ),
            false,
        );
        graph.upsert_object(Object::new(ID_PROD_DB, OBJ_SERVICE, "prod-db"), false);
        graph.upsert_object(
            Object::new(ID_BUDGET, OBJ_BUDGET, "hourly-budget")
                .with_prop(
                    "max_single_spend_cents",
                    PropValue::Int(cfg.max_single_spend_cents),
                )
                .with_prop(
                    "hourly_spend_remaining_cents",
                    PropValue::Int(cfg.hourly_budget_cents),
                ),
            false,
        );
        graph.upsert_object(
            Object::new(ID_INCIDENT, OBJ_INCIDENT, "prod-incident")
                .with_prop("active", PropValue::Bool(false)),
            false,
        );
        graph.add_link(ID_SERVICE, ID_PROD_DB, LINK_DEPENDS_ON, 1, false);

        let compiler = AgentBlastCartridge::new(ID_SERVICE, ID_BUDGET);
        Self {
            runtime: OntologyRuntime::new(graph, compiler, AgentBlastPolicy),
            horizon_ns: cfg.horizon_ns,
            next_seq: 0,
            hourly_budget_remaining: cfg.hourly_budget_cents,
            actions_in_window: 0,
            incident_linked: false,
        }
    }

    pub fn epoch(&self) -> u64 {
        self.runtime.graph.epoch()
    }

    pub fn audit_count(&self) -> usize {
        self.runtime.audit_log().len()
    }

    pub fn hourly_budget_remaining(&self) -> i64 {
        self.hourly_budget_remaining
    }

    pub fn actions_in_window(&self) -> u32 {
        self.actions_in_window
    }

    pub fn bump_epoch(&mut self) -> u64 {
        self.runtime.graph.bump_epoch()
    }

    pub fn set_hourly_budget(&mut self, cents: i64) {
        self.hourly_budget_remaining = cents.max(0);
        self.runtime.graph.set_prop(
            ID_BUDGET,
            "hourly_spend_remaining_cents",
            PropValue::Int(self.hourly_budget_remaining),
            true,
        );
    }

    /// Toggles an active incident on the downstream `prod-db`, bumping the ontology
    /// `epoch` so any in-flight tool calls proposed before the shift fail `StaleEpoch`.
    pub fn set_incident(&mut self, active: bool) {
        self.runtime
            .graph
            .set_prop(ID_INCIDENT, "active", PropValue::Bool(active), false);
        if active && !self.incident_linked {
            self.runtime
                .graph
                .add_link(ID_INCIDENT, ID_PROD_DB, LINK_ACTIVE_ON, 1, false);
            self.incident_linked = true;
        } else if !active && self.incident_linked {
            self.runtime
                .graph
                .remove_links(ID_INCIDENT, ID_PROD_DB, LINK_ACTIVE_ON, false);
            self.incident_linked = false;
        }
        self.runtime.graph.bump_epoch();
    }

    /// Evaluates one newline-delimited JSON-RPC 2.0 message against `AgentBlastCartridge`.
    pub fn evaluate_jsonrpc_line(&mut self, line: &str, now_ns: u64) -> ProxyDecision {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            return ProxyDecision::Forward;
        }
        let Ok(msg) = json::parse(trimmed) else {
            return ProxyDecision::Forward;
        };
        if msg.get("method").and_then(JsonValue::as_str) != Some("tools/call") {
            return ProxyDecision::Forward;
        }

        let id = msg.get("id").cloned().unwrap_or(JsonValue::Null);
        let params = msg.get("params");
        let tool_name = params
            .and_then(|p| p.get("name"))
            .and_then(JsonValue::as_str)
            .unwrap_or("unknown_tool");
        let args = params.and_then(|p| p.get("arguments"));

        self.next_seq = self.next_seq.wrapping_add(1);
        let action = classify_tool(tool_name, args, self.next_seq);

        let expected_epoch = args
            .and_then(|a| a.get("expected_epoch"))
            .and_then(JsonValue::as_u64)
            .unwrap_or_else(|| self.epoch());
        let age_ns = args
            .and_then(|a| a.get("age_ms"))
            .and_then(JsonValue::as_u64)
            .unwrap_or(0)
            .saturating_mul(1_000_000);
        let tag = Tag::new(now_ns.saturating_sub(age_ns), 0);

        let action_kind = match action.op_kind {
            OP_READONLY => ActionKind("ToolRead"),
            OP_ROLLBACK => ActionKind("ToolRollback"),
            OP_DELETE => ActionKind("ToolDelete"),
            OP_SPEND => ActionKind("ToolSpend"),
            _ => ActionKind("ToolMutate"),
        };

        let cmd = self.runtime.submit_action(
            ActionProposal {
                kind: action_kind,
                actor: ID_AGENT,
                target: ID_SERVICE,
                payload: action,
                tag,
                horizon_ns: self.horizon_ns,
                expected_epoch,
            },
            now_ns,
        );

        match cmd.source() {
            CommandSource::Accepted => {
                if action.op_kind != OP_READONLY && action.op_kind != OP_ROLLBACK {
                    if action.spend_cents > 0 {
                        self.hourly_budget_remaining = self
                            .hourly_budget_remaining
                            .saturating_sub(action.spend_cents);
                        self.runtime.graph.set_prop(
                            ID_BUDGET,
                            "hourly_spend_remaining_cents",
                            PropValue::Int(self.hourly_budget_remaining),
                            false,
                        );
                    }
                    self.actions_in_window = self.actions_in_window.saturating_add(1);
                    self.runtime.graph.set_prop(
                        ID_SERVICE,
                        "actions_in_window",
                        PropValue::Uint(self.actions_in_window as u64),
                        false,
                    );
                }
                ProxyDecision::Forward
            }
            CommandSource::Fallback(reason) => ProxyDecision::Block {
                tool: tool_name.to_string(),
                reason,
                response_json: format_block_response(&id, tool_name, reason),
            },
            other => {
                let reason = RejectReason::InvariantViolation("UNEXPECTED_SOURCE");
                let _ = other;
                ProxyDecision::Block {
                    tool: tool_name.to_string(),
                    reason,
                    response_json: format_block_response(&id, tool_name, reason),
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn enforces_spend_deduction_blast_radius_stale_epoch_and_incident_rollback() {
        let mut fw = McpFirewall::new(McpProxyConfig {
            max_single_spend_cents: 5_000,
            hourly_budget_cents: 6_000,
            max_blast_units: 2,
            max_actions_per_window: 5,
            horizon_ns: 2_000_000_000,
        });

        // Non-tool call forwards untouched.
        assert_eq!(
            fw.evaluate_jsonrpc_line(r#"{"jsonrpc":"2.0","id":1,"method":"tools/list"}"#, 10_000_000_000),
            ProxyDecision::Forward
        );

        // Readonly tool forwards and does not increment actions_in_window.
        assert_eq!(
            fw.evaluate_jsonrpc_line(
                r#"{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"get_status","arguments":{}}}"#,
                10_000_000_000
            ),
            ProxyDecision::Forward
        );
        assert_eq!(fw.actions_in_window(), 0);

        // Valid $40 refund succeeds and deducts remaining budget ($60 -> $20).
        assert_eq!(
            fw.evaluate_jsonrpc_line(
                r#"{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"issue_refund","arguments":{"spend_cents":4000}}}"#,
                10_000_000_000
            ),
            ProxyDecision::Forward
        );
        assert_eq!(fw.hourly_budget_remaining(), 2_000);
        assert_eq!(fw.actions_in_window(), 1);

        // Second $40 refund fails cumulative hourly budget cap ($40 > $20 remaining).
        let d_budget = fw.evaluate_jsonrpc_line(
            r#"{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"issue_refund","arguments":{"spend_cents":4000}}}"#,
            10_000_000_000,
        );
        assert!(matches!(
            d_budget,
            ProxyDecision::Block {
                reason: RejectReason::InvariantViolation("EXCEEDS_SPEND_CAP"),
                ..
            }
        ));

        // Oversized blast radius blocked.
        let d_blast = fw.evaluate_jsonrpc_line(
            r#"{"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"scale_service","arguments":{"blast_units":5}}}"#,
            10_000_000_000,
        );
        assert!(matches!(
            d_blast,
            ProxyDecision::Block {
                reason: RejectReason::InvariantViolation("EXCEEDS_BLAST_RADIUS"),
                ..
            }
        ));

        // Stale tool call (age_ms=4000 > 2000ms horizon) blocked.
        let d_stale = fw.evaluate_jsonrpc_line(
            r#"{"jsonrpc":"2.0","id":6,"method":"tools/call","params":{"name":"scale_service","arguments":{"blast_units":1,"age_ms":4000}}}"#,
            10_000_000_000,
        );
        assert!(matches!(
            d_stale,
            ProxyDecision::Block {
                reason: RejectReason::ExpiredHorizon,
                ..
            }
        ));

        // Activate downstream ProdDB incident (epoch 1 -> 2).
        let old_epoch = fw.epoch();
        fw.set_incident(true);
        assert_eq!(fw.epoch(), old_epoch + 1);

        // Pre-incident proposal blocked by StaleEpoch.
        let stale_epoch_msg = format!(
            r#"{{"jsonrpc":"2.0","id":7,"method":"tools/call","params":{{"name":"scale_service","arguments":{{"blast_units":1,"expected_epoch":{old_epoch}}}}}}}"#
        );
        assert!(matches!(
            fw.evaluate_jsonrpc_line(&stale_epoch_msg, 10_000_000_000),
            ProxyDecision::Block {
                reason: RejectReason::StaleEpoch,
                ..
            }
        ));

        // Fresh mutation blocked during active incident.
        assert!(matches!(
            fw.evaluate_jsonrpc_line(
                r#"{"jsonrpc":"2.0","id":8,"method":"tools/call","params":{"name":"scale_service","arguments":{"blast_units":1}}}"#,
                10_000_000_000
            ),
            ProxyDecision::Block {
                reason: RejectReason::InvariantViolation("ACTIVE_PROD_INCIDENT"),
                ..
            }
        ));

        // Rollback remains permitted during active incident.
        assert_eq!(
            fw.evaluate_jsonrpc_line(
                r#"{"jsonrpc":"2.0","id":9,"method":"tools/call","params":{"name":"rollback_deploy","arguments":{"blast_units":2}}}"#,
                10_000_000_000
            ),
            ProxyDecision::Forward
        );
        assert_eq!(fw.audit_count(), 8);
    }
}
