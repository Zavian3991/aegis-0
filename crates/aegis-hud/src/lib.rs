pub mod sense;
pub mod synth;

use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, OpenOptions};
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{Duration, Instant};

use aegis_bridge::json::JsonValue;
use aegis_core::firewall::Tag;
use aegis_core::wiring::CommandSource;
use aegis_ontology::cartridges::{
    AgentAction, AgentBlastCartridge, AgentBlastPolicy, LINK_ACTIVE_ON, OBJ_BUDGET, OBJ_INCIDENT,
    OBJ_SERVICE, OP_MUTATE, OP_READONLY,
};
use aegis_ontology::{
    ActionKind, ActionProposal, Object, ObjectId, OntologyRuntime, PropValue, WorldGraph,
};

use crate::sense::MachineSnapshot;
use crate::synth::LlmConfig;

const HOST_OBJ_ID: ObjectId = ObjectId(1);
const BUDGET_OBJ_ID: ObjectId = ObjectId(2);
const INCIDENT_OBJ_ID: ObjectId = ObjectId(3);
const ACTOR_OBJ_ID: ObjectId = ObjectId(4);
const HORIZON_NS: u64 = 5_000_000_000;
const MAX_ACTIVITY_ENTRIES: usize = 100;

const DANGEROUS_PATTERNS: &[&str] = &[
    "rm -rf",
    "sudo ",
    "mkfs",
    "dd if=",
    "shutdown",
    "reboot",
    "chmod -r 777",
    "| sh",
    "| bash",
    ":(){",
];

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MorphAction {
    pub label: String,
    pub command: String,
    pub mutating: bool,
}

impl MorphAction {
    pub fn to_json(&self) -> JsonValue {
        let mut m = BTreeMap::new();
        m.insert("label".to_string(), JsonValue::Str(self.label.clone()));
        m.insert("command".to_string(), JsonValue::Str(self.command.clone()));
        m.insert("mutating".to_string(), JsonValue::Bool(self.mutating));
        JsonValue::Object(m)
    }
}

pub fn contains_dangerous_pattern(cmd: &str) -> Option<&'static str> {
    let lower = cmd.to_ascii_lowercase();
    for &pat in DANGEROUS_PATTERNS {
        if lower.contains(pat) {
            return Some(pat);
        }
    }
    None
}

pub fn is_readonly_command(cmd: &str) -> bool {
    let trimmed = cmd.trim();
    let lower = trimmed.to_ascii_lowercase();
    lower.starts_with("probe ")
        || lower == "git-status"
        || lower == "git-diff"
        || lower == "git-log"
        || lower.starts_with("find ")
        || lower.starts_with("focus ")
        || lower.starts_with("inspect-window ")
        || lower.starts_with("workspace ")
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MorphCard {
    pub id: String,
    pub kind: String,
    pub title: String,
    pub subtitle: String,
    pub target: String,
    pub actions: Vec<MorphAction>,
    pub live_output: String,
    pub source: String,
    pub poll_ms: u64,
    pub poll_command: String,
    pub runes: Vec<String>,
    pub echo_path: String,
    pub frozen_pid: u32,
    pub snap_baseline: String,
    pub heal_command: String,
    pub fail_streak: u32,
    pub heal_count: u32,
    pub pulse_ms: u64,
    pub pulse_command: String,
}

#[derive(Clone, Debug, Default)]
pub struct RuneOptions {
    pub target_command: Option<String>,
    pub threshold_ms: Option<u64>,
    pub pid: Option<u32>,
    pub pulse_ms: Option<u64>,
}

const SIGCONT_NUM: i32 = 18;
const SIGSTOP_NUM: i32 = 19;

extern "C" {
    fn kill(pid: i32, sig: i32) -> i32;
}

fn send_pid_signal(pid: u32, sig: i32) -> Result<(), String> {
    if pid <= 1 || pid == std::process::id() || pid > i32::MAX as u32 {
        return Err(format!("Refusing to signal protected PID {pid}"));
    }
    let rc = unsafe { kill(pid as i32, sig) };
    if rc == 0 {
        Ok(())
    } else {
        Err(format!("kill({pid}, {sig}) failed: {}", std::io::Error::last_os_error()))
    }
}

fn send_desktop_alert(title: &str, body: &str) {
    #[cfg(not(test))]
    {
        let short_body: String = body.chars().take(200).collect();
        let _ = Command::new("notify-send")
            .args(["-a", "Aegis Morph", title, &short_body])
            .spawn();
    }
    #[cfg(test)]
    {
        let _ = (title, body);
    }
}

fn is_ipv4(tok: &str) -> bool {
    let mut count = 0;
    for part in tok.split('.') {
        if part.is_empty() || part.len() > 3 || !part.chars().all(|c| c.is_ascii_digit()) {
            return false;
        }
        if part.parse::<u8>().is_err() {
            return false;
        }
        count += 1;
    }
    count == 4
}

fn is_email(tok: &str) -> bool {
    let Some((user, domain)) = tok.split_once('@') else {
        return false;
    };
    !user.is_empty()
        && !domain.is_empty()
        && domain.contains('.')
        && !domain.starts_with('.')
        && !domain.ends_with('.')
        && !domain.contains('@')
}

/// Scrubs tokens, Bearer values, IPv4 addresses, and email addresses.
pub fn redact_sensitive_text(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let mut bytes = input.char_indices().peekable();
    let mut prev_was_bearer = false;

    while let Some((start, ch)) = bytes.next() {
        if ch.is_whitespace() {
            out.push(ch);
            continue;
        }
        let mut end = start + ch.len_utf8();
        while let Some(&(next_i, next_ch)) = bytes.peek() {
            if next_ch.is_whitespace() {
                break;
            }
            end = next_i + next_ch.len_utf8();
            bytes.next();
        }
        let raw_tok = &input[start..end];
        let trimmed_tok = raw_tok.trim_matches(|c: char| matches!(c, ',' | ';' | '"' | '\'' | '(' | ')' | '[' | ']' | '<' | '>'));
        let lower_tok = trimmed_tok.to_ascii_lowercase();

        if prev_was_bearer {
            out.push_str("[REDACTED_BY_AEGIS]");
            prev_was_bearer = false;
            continue;
        }
        if lower_tok == "bearer" {
            out.push_str(raw_tok);
            prev_was_bearer = true;
            continue;
        }

        let (kv_prefix, candidate) = match trimmed_tok.split_once('=') {
            Some((k, v)) if !v.is_empty() => (Some(k), v),
            _ => (None, trimmed_tok),
        };
        let lower_cand = candidate.to_ascii_lowercase();
        let is_secret_prefix = (lower_cand.starts_with("sk-") && candidate.len() >= 8)
            || (lower_cand.starts_with("ghp_") && candidate.len() >= 8)
            || (lower_cand.starts_with("gho_") && candidate.len() >= 8)
            || (lower_cand.starts_with("aiza") && candidate.len() >= 10);
        let core_ip = candidate.split(':').next().unwrap_or(candidate);
        let should_redact = is_secret_prefix || is_ipv4(core_ip) || is_email(candidate);

        if should_redact {
            if let Some(k) = kv_prefix {
                out.push_str(k);
                out.push('=');
            }
            out.push_str("[REDACTED_BY_AEGIS]");
        } else {
            out.push_str(raw_tok);
        }
    }
    out
}

/// Computes a concise line-based diff between two card output snapshots.
pub fn compute_snap_diff(prev: &str, curr: &str) -> String {
    if prev == curr {
        return "[SNAP] no changes since last check.".to_string();
    }
    let prev_lines: Vec<&str> = prev.lines().collect();
    let curr_lines: Vec<&str> = curr.lines().collect();
    let mut lines = Vec::new();
    for p in &prev_lines {
        if !curr_lines.contains(p) {
            lines.push(format!("- {p}"));
        }
    }
    for c in &curr_lines {
        if !prev_lines.contains(c) {
            lines.push(format!("+ {c}"));
        }
    }
    if lines.is_empty() {
        return "[SNAP] reordered lines (same unique content).".to_string();
    }
    let truncated = lines.len() > 24;
    let body: Vec<String> = lines.into_iter().take(24).collect();
    let mut out = format!("[SNAP DIFF]\n{}", body.join("\n"));
    if truncated {
        out.push_str("\n... (truncated)");
    }
    out
}

impl MorphCard {
    pub fn to_json(&self) -> JsonValue {
        let mut m = BTreeMap::new();
        m.insert("id".to_string(), JsonValue::Str(self.id.clone()));
        m.insert("kind".to_string(), JsonValue::Str(self.kind.clone()));
        m.insert("title".to_string(), JsonValue::Str(self.title.clone()));
        m.insert(
            "subtitle".to_string(),
            JsonValue::Str(self.subtitle.clone()),
        );
        m.insert("target".to_string(), JsonValue::Str(self.target.clone()));
        m.insert(
            "actions".to_string(),
            JsonValue::Array(self.actions.iter().map(MorphAction::to_json).collect()),
        );
        m.insert(
            "live_output".to_string(),
            JsonValue::Str(self.live_output.clone()),
        );
        m.insert("source".to_string(), JsonValue::Str(self.source.clone()));
        m.insert("poll_ms".to_string(), JsonValue::Int(self.poll_ms as i64));
        m.insert(
            "poll_command".to_string(),
            JsonValue::Str(self.poll_command.clone()),
        );
        m.insert(
            "runes".to_string(),
            JsonValue::Array(self.runes.iter().map(|r| JsonValue::Str(r.clone())).collect()),
        );
        m.insert(
            "echo_path".to_string(),
            JsonValue::Str(self.echo_path.clone()),
        );
        m.insert(
            "frozen_pid".to_string(),
            JsonValue::Int(self.frozen_pid as i64),
        );
        m.insert(
            "heal_command".to_string(),
            JsonValue::Str(self.heal_command.clone()),
        );
        m.insert(
            "heal_count".to_string(),
            JsonValue::Int(self.heal_count as i64),
        );
        m.insert("pulse_ms".to_string(), JsonValue::Int(self.pulse_ms as i64));
        m.insert(
            "pulse_command".to_string(),
            JsonValue::Str(self.pulse_command.clone()),
        );
        JsonValue::Object(m)
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ChainRule {
    pub id: String,
    pub source_id: String,
    pub trigger: String,
    pub threshold_ms: u64,
    pub target_command: String,
}

impl ChainRule {
    pub fn to_json(&self) -> JsonValue {
        let mut m = BTreeMap::new();
        m.insert("id".to_string(), JsonValue::Str(self.id.clone()));
        m.insert(
            "source_id".to_string(),
            JsonValue::Str(self.source_id.clone()),
        );
        m.insert("trigger".to_string(), JsonValue::Str(self.trigger.clone()));
        m.insert(
            "threshold_ms".to_string(),
            JsonValue::Int(self.threshold_ms as i64),
        );
        m.insert(
            "target_command".to_string(),
            JsonValue::Str(self.target_command.clone()),
        );
        JsonValue::Object(m)
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum GlueSuggestion {
    PortUrl { port: u16, path: String },
    StackTrace { file_hint: String, preview: String },
}

pub fn classify_clipboard(text: &str) -> Option<GlueSuggestion> {
    let trimmed = text.trim();
    if trimmed.is_empty() {
        return None;
    }
    // 1. Localhost / 127.0.0.1 URL detection.
    let lower = trimmed.to_ascii_lowercase();
    for prefix in ["http://127.0.0.1:", "https://127.0.0.1:", "http://localhost:", "https://localhost:", "localhost:", "127.0.0.1:"] {
        if let Some(pos) = lower.find(prefix) {
            let rest = &trimmed[pos + prefix.len()..];
            let port_digits: String = rest.chars().take_while(|c| c.is_ascii_digit()).collect();
            if let Ok(port) = port_digits.parse::<u16>() {
                if port > 0 {
                    let after = &rest[port_digits.len()..];
                    let path_raw: String = after
                        .chars()
                        .take_while(|c| !c.is_whitespace() && !matches!(c, '"' | '\'' | ')' | '>'))
                        .collect();
                    let path = if path_raw.is_empty() {
                        "/".to_string()
                    } else if path_raw.starts_with('/') {
                        path_raw
                    } else {
                        "/".to_string()
                    };
                    return Some(GlueSuggestion::PortUrl { port, path });
                }
            }
        }
    }

    // 2. Stack trace / compiler error detection.
    let is_trace = trimmed.contains("error[E")
        || trimmed.contains("Traceback (most recent call last)")
        || trimmed.contains("panicked at ");
    let mut file_hint = None;
    for tok in trimmed.split(|c: char| c.is_whitespace() || matches!(c, '"' | '\'' | '(' | ')' | ',' | '[' | ']')) {
        for ext in [".rs:", ".py:", ".ts:", ".js:", ".go:"] {
            if let Some(idx) = tok.find(ext) {
                let before_ext = &tok[..idx + ext.len() - 1];
                let line_part = &tok[idx + ext.len()..];
                if line_part.chars().next().map(|c| c.is_ascii_digit()).unwrap_or(false) {
                    let fname = before_ext.rsplit('/').next().unwrap_or(before_ext);
                    if !fname.is_empty() {
                        file_hint = Some(fname.to_string());
                        break;
                    }
                }
            }
        }
        if file_hint.is_some() {
            break;
        }
    }

    if is_trace || file_hint.is_some() {
        let preview: String = trimmed.lines().take(5).collect::<Vec<_>>().join("\n");
        let preview: String = preview.chars().take(360).collect();
        return Some(GlueSuggestion::StackTrace {
            file_hint: file_hint.unwrap_or_else(|| "src".to_string()),
            preview,
        });
    }
    None
}

pub fn detect_trading_window(windows: &[crate::sense::WindowInfo]) -> Option<&crate::sense::WindowInfo> {
    const TRADING_TERMS: &[&str] = &[
        "tradingview",
        "binance",
        "coinbase",
        "polymarket",
        "gmgn",
        "dexscreener",
        "hyperliquid",
        "robinhood",
        "kraken",
        "bybit",
    ];
    windows.iter().find(|w| {
        let app = w.app_id.to_ascii_lowercase();
        let title = w.title.to_ascii_lowercase();
        TRADING_TERMS
            .iter()
            .any(|t| app.contains(t) || title.contains(t))
    })
}

pub fn detect_active_form(
    windows: &[crate::sense::WindowInfo],
    ports: &[crate::sense::PortInfo],
) -> String {
    let Some(focused) = windows.iter().find(|w| w.is_focused) else {
        return "all".to_string();
    };
    if detect_trading_window(std::slice::from_ref(focused)).is_some() {
        return "risk".to_string();
    }
    let app = focused.app_id.to_ascii_lowercase();
    let title = focused.title.to_ascii_lowercase();
    const CODE_TERMS: &[&str] = &[
        "kitty",
        "alacritty",
        "wezterm",
        "foot",
        "code",
        "cursor",
        "zed",
        "nvim",
        "helix",
        "antigravity",
    ];
    if CODE_TERMS
        .iter()
        .any(|t| app.contains(t) || title.contains(t))
    {
        return "code".to_string();
    }
    const BROWSER_TERMS: &[&str] = &[
        "firefox",
        "chromium",
        "chrome",
        "brave",
        "zen",
        "librewolf",
    ];
    const SERVER_TITLE_TERMS: &[&str] = &[
        "localhost",
        "127.0.0.1",
        "aegis",
        "swagger",
        "graphql",
        "studio",
        "grafana",
    ];
    if BROWSER_TERMS.iter().any(|b| app.contains(b))
        && (SERVER_TITLE_TERMS.iter().any(|t| title.contains(t)) || !ports.is_empty())
    {
        return "server".to_string();
    }
    "all".to_string()
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ActivityEntry {
    pub ts_ns: u64,
    pub kind: String,
    pub target: String,
    pub allowed: bool,
    pub summary: String,
    pub epoch: u64,
}

impl ActivityEntry {
    pub fn to_json(&self) -> JsonValue {
        let mut m = BTreeMap::new();
        m.insert("ts_ns".to_string(), JsonValue::Int(self.ts_ns as i64));
        m.insert("kind".to_string(), JsonValue::Str(self.kind.clone()));
        m.insert("target".to_string(), JsonValue::Str(self.target.clone()));
        m.insert("allowed".to_string(), JsonValue::Bool(self.allowed));
        m.insert("summary".to_string(), JsonValue::Str(self.summary.clone()));
        m.insert("epoch".to_string(), JsonValue::Int(self.epoch as i64));
        JsonValue::Object(m)
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CommandResult {
    pub allowed: bool,
    pub output: String,
    pub reason: String,
    pub epoch: u64,
    pub morphed: Option<MorphCard>,
    pub paused: bool,
}

impl CommandResult {
    pub fn to_json(&self) -> JsonValue {
        let mut m = BTreeMap::new();
        m.insert("allowed".to_string(), JsonValue::Bool(self.allowed));
        m.insert("output".to_string(), JsonValue::Str(self.output.clone()));
        m.insert("reason".to_string(), JsonValue::Str(self.reason.clone()));
        m.insert("epoch".to_string(), JsonValue::Int(self.epoch as i64));
        m.insert("paused".to_string(), JsonValue::Bool(self.paused));
        if let Some(ref card) = self.morphed {
            m.insert("morphed".to_string(), card.to_json());
        } else {
            m.insert("morphed".to_string(), JsonValue::Null);
        }
        JsonValue::Object(m)
    }
}

pub struct HudRuntime {
    workspace: PathBuf,
    runtime: OntologyRuntime<AgentBlastCartridge>,
    paused: bool,
    seq: u32,
    morph_seq: u64,
    morphs: Vec<MorphCard>,
    activity: Vec<ActivityEntry>,
    last_fingerprint: Option<(usize, usize, usize)>,
    brain_config: LlmConfig,
    chains: Vec<ChainRule>,
    chain_seq: u64,
    glue_enabled: bool,
    last_clipboard: String,
    auto_attached_keys: BTreeSet<String>,
    form_mode: String,
    detected_form: String,
}

impl HudRuntime {
    pub fn new(workspace: PathBuf) -> Self {
        let mut graph = WorldGraph::new();
        let host = Object::new(HOST_OBJ_ID, OBJ_SERVICE, "desktop-host")
            .with_prop("max_blast_units", PropValue::Uint(4))
            .with_prop("actions_in_window", PropValue::Uint(0))
            .with_prop("max_actions_per_window", PropValue::Uint(1000))
            .with_prop("window_count", PropValue::Uint(0))
            .with_prop("port_count", PropValue::Uint(0))
            .with_prop("dirty_count", PropValue::Uint(0));
        let budget = Object::new(BUDGET_OBJ_ID, OBJ_BUDGET, "desktop-local")
            .with_prop("max_single_spend_cents", PropValue::Int(0))
            .with_prop("hourly_spend_remaining_cents", PropValue::Int(0));
        let incident = Object::new(INCIDENT_OBJ_ID, OBJ_INCIDENT, "spine-pause")
            .with_prop("active", PropValue::Bool(false));

        graph.upsert_object(host, false);
        graph.upsert_object(budget, false);
        graph.upsert_object(incident, false);
        graph.add_link(INCIDENT_OBJ_ID, HOST_OBJ_ID, LINK_ACTIVE_ON, 1, false);

        let compiler = AgentBlastCartridge::new(HOST_OBJ_ID, BUDGET_OBJ_ID);
        let runtime = OntologyRuntime::new(graph, compiler, AgentBlastPolicy);

        let mut hud = Self {
            workspace,
            runtime,
            paused: false,
            seq: 0,
            morph_seq: 0,
            morphs: Vec::new(),
            activity: Vec::new(),
            last_fingerprint: None,
            brain_config: LlmConfig::from_env(),
            chains: Vec::new(),
            chain_seq: 0,
            glue_enabled: true,
            last_clipboard: String::new(),
            auto_attached_keys: BTreeSet::new(),
            form_mode: "auto".to_string(),
            detected_form: "all".to_string(),
        };
        // Seed one workspace morph card so the canvas opens immediately useful.
        let root_str = hud.workspace.to_string_lossy().to_string();
        hud.create_morph("repo", &root_str, Some("Workspace Control"));
        hud
    }

    pub fn form_mode(&self) -> &str {
        &self.form_mode
    }

    pub fn detected_form(&self) -> &str {
        &self.detected_form
    }

    pub fn active_form(&self) -> &str {
        if self.form_mode == "auto" {
            &self.detected_form
        } else {
            &self.form_mode
        }
    }

    pub fn set_form_mode(&mut self, mode: &str, now_ns: u64) -> String {
        let norm = match mode.trim().to_ascii_lowercase().as_str() {
            "auto" | "code" | "server" | "risk" | "all" => mode.trim().to_ascii_lowercase(),
            _ => "auto".to_string(),
        };
        if self.form_mode != norm {
            self.form_mode = norm.clone();
            self.record_activity(
                now_ns,
                "form",
                "desktop-host",
                true,
                &format!("switched form mode to {}", norm.to_ascii_uppercase()),
            );
        }
        self.form_mode.clone()
    }

    pub fn chains(&self) -> &[ChainRule] {
        &self.chains
    }

    pub fn glue_enabled(&self) -> bool {
        self.glue_enabled
    }

    pub fn set_glue_enabled(&mut self, enabled: bool, now_ns: u64) -> bool {
        if self.glue_enabled != enabled {
            self.glue_enabled = enabled;
            let msg = if enabled {
                "Liquid Glue ENABLED — watching clipboard & active app context."
            } else {
                "Liquid Glue PAUSED — no automatic context cards will attach."
            };
            self.record_activity(now_ns, "glue", "desktop-host", true, msg);
        }
        self.glue_enabled
    }

    pub fn brain_config(&self) -> &LlmConfig {
        &self.brain_config
    }

    pub fn brain_status_json(&self) -> JsonValue {
        self.brain_config.status_json()
    }

    pub fn set_brain_config(
        &mut self,
        provider: &str,
        model: Option<&str>,
        endpoint: Option<&str>,
        api_key: Option<&str>,
    ) -> JsonValue {
        self.brain_config
            .update(provider, model, endpoint, api_key);
        self.brain_config.status_json()
    }

    pub fn workspace(&self) -> &Path {
        &self.workspace
    }

    pub fn paused(&self) -> bool {
        self.paused
    }

    pub fn epoch(&self) -> u64 {
        self.runtime.graph.epoch()
    }

    pub fn morphs(&self) -> &[MorphCard] {
        &self.morphs
    }

    pub fn activity(&self) -> &[ActivityEntry] {
        &self.activity
    }

    pub fn set_paused(&mut self, paused: bool, now_ns: u64) -> u64 {
        if self.paused != paused {
            self.paused = paused;
            self.runtime
                .graph
                .set_prop(INCIDENT_OBJ_ID, "active", PropValue::Bool(paused), true);
            let msg = if paused {
                "Aegis Spine PAUSED — mutating actions locked; read-only inspection stays live."
            } else {
                "Aegis Spine ARMED — normal liquid execution resumed."
            };
            self.record_activity(now_ns, "spine", "desktop-host", true, msg);
        }
        self.epoch()
    }

    pub fn sync_snapshot(&mut self, snap: &MachineSnapshot) {
        self.detected_form = detect_active_form(&snap.windows, &snap.ports);
        let fp = (snap.windows.len(), snap.ports.len(), snap.repo.dirty_count);
        if self.last_fingerprint != Some(fp) {
            self.last_fingerprint = Some(fp);
            self.runtime
                .graph
                .set_prop(HOST_OBJ_ID, "window_count", PropValue::Uint(fp.0 as u64), false);
            self.runtime
                .graph
                .set_prop(HOST_OBJ_ID, "port_count", PropValue::Uint(fp.1 as u64), false);
            self.runtime
                .graph
                .set_prop(HOST_OBJ_ID, "dirty_count", PropValue::Uint(fp.2 as u64), true);
        }
    }

    fn record_activity(
        &mut self,
        ts_ns: u64,
        kind: &str,
        target: &str,
        allowed: bool,
        summary: &str,
    ) {
        self.activity.push(ActivityEntry {
            ts_ns,
            kind: kind.to_string(),
            target: target.to_string(),
            allowed,
            summary: summary.to_string(),
            epoch: self.epoch(),
        });
        if self.activity.len() > MAX_ACTIVITY_ENTRIES {
            let overflow = self.activity.len() - MAX_ACTIVITY_ENTRIES;
            self.activity.drain(0..overflow);
        }
    }

    pub fn evaluate_action(
        &mut self,
        kind: &str,
        target: &str,
        raw_cmd: &str,
        op_code: u32,
        blast_units: u32,
        now_ns: u64,
    ) -> Result<(), String> {
        if let Some(pat) = contains_dangerous_pattern(raw_cmd) {
            let reason = format!("DENIED_DANGEROUS_PATTERN: matched '{pat}'");
            self.record_activity(now_ns, kind, target, false, &reason);
            return Err(reason);
        }

        self.seq = self.seq.wrapping_add(1);
        let payload = if op_code == OP_READONLY {
            AgentAction::readonly(self.seq)
        } else {
            AgentAction::mutate(blast_units, 0, self.seq)
        };

        let proposal = ActionProposal {
            kind: ActionKind(match kind {
                "close" => "CloseWindow",
                "shell" => "ShellExec",
                "probe" => "ProbePort",
                "focus" => "FocusWindow",
                "workspace" => "FocusWorkspace",
                _ => "HudAction",
            }),
            actor: ACTOR_OBJ_ID,
            target: HOST_OBJ_ID,
            payload,
            tag: Tag::new(now_ns, 0),
            horizon_ns: HORIZON_NS,
            expected_epoch: self.epoch(),
        };

        let cmd = self.runtime.submit_action(proposal, now_ns);
        match cmd.source() {
            CommandSource::Accepted => {
                self.record_activity(now_ns, kind, target, true, &format!("allowed: {raw_cmd}"));
                Ok(())
            }
            CommandSource::Fallback(reason) => {
                let msg = if self.paused {
                    format!("PAUSED_BY_AEGIS_SPINE: blocked '{raw_cmd}' ({reason:?})")
                } else {
                    format!("BLOCKED_BY_AEGIS_SPINE: '{raw_cmd}' ({reason:?})")
                };
                self.record_activity(now_ns, kind, target, false, &msg);
                Err(msg)
            }
            other => {
                let msg = format!("BLOCKED_BY_AEGIS_SPINE: '{raw_cmd}' ({other:?})");
                self.record_activity(now_ns, kind, target, false, &msg);
                Err(msg)
            }
        }
    }

    pub fn create_morph(&mut self, kind: &str, target: &str, label: Option<&str>) -> MorphCard {
        self.morph_seq = self.morph_seq.saturating_add(1);
        let id = format!("morph-{}", self.morph_seq);
        let target = target.trim();

        let card = match kind {
            "port" => {
                let title = label
                    .map(ToOwned::to_owned)
                    .unwrap_or_else(|| format!("Port :{target}"));
                MorphCard {
                    id,
                    kind: "port".to_string(),
                    title,
                    subtitle: format!("127.0.0.1:{target} · Endpoint Probe"),
                    target: target.to_string(),
                    actions: vec![
                        MorphAction {
                            label: "Probe GET /".to_string(),
                            command: format!("probe {target} /"),
                            mutating: false,
                        },
                        MorphAction {
                            label: "Probe /api/state".to_string(),
                            command: format!("probe {target} /api/state"),
                            mutating: false,
                        },
                        MorphAction {
                            label: "Check Headers".to_string(),
                            command: format!("probe {target} / HEAD"),
                            mutating: false,
                        },
                    ],
                    live_output: "Ready. Click an action to probe this local endpoint.".to_string(),
                    source: "manual".to_string(),
                    poll_ms: 0,
                    poll_command: String::new(),
                    runes: Vec::new(),
                    echo_path: String::new(),
                    frozen_pid: 0,
                    snap_baseline: String::new(),
                    heal_command: String::new(),
                    fail_streak: 0,
                    heal_count: 0,
                    pulse_ms: 0,
                    pulse_command: String::new(),
                }
            }
            "window" => {
                let title = label
                    .map(ToOwned::to_owned)
                    .unwrap_or_else(|| format!("Window #{target}"));
                MorphCard {
                    id,
                    kind: "window".to_string(),
                    title,
                    subtitle: format!("Niri Window ID {target}"),
                    target: target.to_string(),
                    actions: vec![
                        MorphAction {
                            label: "Focus Window".to_string(),
                            command: format!("focus {target}"),
                            mutating: false,
                        },
                        MorphAction {
                            label: "Workspace 1".to_string(),
                            command: "workspace 1".to_string(),
                            mutating: false,
                        },
                        MorphAction {
                            label: "Close Window".to_string(),
                            command: format!("close {target}"),
                            mutating: true,
                        },
                    ],
                    live_output: "Attached to Niri window. Mutating actions respect Pause."
                        .to_string(),
                    source: "manual".to_string(),
                    poll_ms: 0,
                    poll_command: String::new(),
                    runes: Vec::new(),
                    echo_path: String::new(),
                    frozen_pid: 0,
                    snap_baseline: String::new(),
                    heal_command: String::new(),
                    fail_streak: 0,
                    heal_count: 0,
                    pulse_ms: 0,
                    pulse_command: String::new(),
                }
            }
            "repo" => {
                let title = label
                    .map(ToOwned::to_owned)
                    .unwrap_or_else(|| "Workspace Upgrade".to_string());
                MorphCard {
                    id,
                    kind: "repo".to_string(),
                    title,
                    subtitle: target.to_string(),
                    target: target.to_string(),
                    actions: vec![
                        MorphAction {
                            label: "Git Status".to_string(),
                            command: "git-status".to_string(),
                            mutating: false,
                        },
                        MorphAction {
                            label: "Diff Stat".to_string(),
                            command: "git-diff".to_string(),
                            mutating: false,
                        },
                        MorphAction {
                            label: "Recent Commits".to_string(),
                            command: "git-log".to_string(),
                            mutating: false,
                        },
                        MorphAction {
                            label: "Cargo Check".to_string(),
                            command: "shell cargo check --workspace".to_string(),
                            mutating: true,
                        },
                    ],
                    live_output: "Attached to workspace. Read-only git tools run instantly."
                        .to_string(),
                    source: "manual".to_string(),
                    poll_ms: 0,
                    poll_command: String::new(),
                    runes: Vec::new(),
                    echo_path: String::new(),
                    frozen_pid: 0,
                    snap_baseline: String::new(),
                    heal_command: String::new(),
                    fail_streak: 0,
                    heal_count: 0,
                    pulse_ms: 0,
                    pulse_command: String::new(),
                }
            }
            "cli" => {
                let tool: String = target
                    .chars()
                    .take_while(|c| c.is_alphanumeric() || matches!(c, '-' | '_' | '.'))
                    .collect();
                let tool = if tool.is_empty() {
                    "git".to_string()
                } else {
                    tool
                };
                let title = label
                    .map(ToOwned::to_owned)
                    .unwrap_or_else(|| format!("CLI Wrapper: {tool}"));
                MorphCard {
                    id,
                    kind: "cli".to_string(),
                    title,
                    subtitle: format!("Wrapped local binary '{tool}'"),
                    target: tool.clone(),
                    actions: vec![
                        MorphAction {
                            label: "Help (--help)".to_string(),
                            command: format!("shell {tool} --help"),
                            mutating: true,
                        },
                        MorphAction {
                            label: "Version".to_string(),
                            command: format!("shell {tool} --version"),
                            mutating: true,
                        },
                        MorphAction {
                            label: "Which".to_string(),
                            command: format!("shell command -v {tool}"),
                            mutating: true,
                        },
                    ],
                    live_output: format!("Wrapped '{tool}'. Drop a Shield/Echo rune to lock or log."),
                    source: "manual".to_string(),
                    poll_ms: 0,
                    poll_command: String::new(),
                    runes: Vec::new(),
                    echo_path: String::new(),
                    frozen_pid: 0,
                    snap_baseline: String::new(),
                    heal_command: String::new(),
                    fail_streak: 0,
                    heal_count: 0,
                    pulse_ms: 0,
                    pulse_command: String::new(),
                }
            }
            _ => {
                let title = label
                    .map(ToOwned::to_owned)
                    .unwrap_or_else(|| "Custom Liquid Tool".to_string());
                let cmd = if target.starts_with("probe ")
                    || target.starts_with("focus ")
                    || target.starts_with("close ")
                    || target.starts_with("workspace ")
                    || target.starts_with("find ")
                    || target.starts_with("git-")
                    || target.starts_with("shell ")
                {
                    target.to_string()
                } else {
                    format!("shell {target}")
                };
                MorphCard {
                    id,
                    kind: "custom".to_string(),
                    title,
                    subtitle: "Synthesized goal tool · gated by Aegis Spine".to_string(),
                    target: target.to_string(),
                    actions: vec![MorphAction {
                        label: "Run Action".to_string(),
                        command: cmd,
                        mutating: true,
                    }],
                    live_output: "Ready to execute through Aegis Spine.".to_string(),
                    source: "manual".to_string(),
                    poll_ms: 0,
                    poll_command: String::new(),
                    runes: Vec::new(),
                    echo_path: String::new(),
                    frozen_pid: 0,
                    snap_baseline: String::new(),
                    heal_command: String::new(),
                    fail_streak: 0,
                    heal_count: 0,
                    pulse_ms: 0,
                    pulse_command: String::new(),
                }
            }
        };

        self.morphs.push(card.clone());
        card
    }

    /// Sanitizes and registers a dynamically synthesized MorphCard through the Aegis Spine.
    /// Auto-polling is strictly limited to safe read-only commands at >= 1000 ms, and
    /// `shell` / `close` actions are always forced to `mutating = true`.
    pub fn add_synthesized_morph(&mut self, mut card: MorphCard, now_ns: u64) -> MorphCard {
        self.morph_seq = self.morph_seq.saturating_add(1);
        card.id = format!("morph-{}", self.morph_seq);

        if !card.poll_command.is_empty()
            && (!is_readonly_command(&card.poll_command)
                || contains_dangerous_pattern(&card.poll_command).is_some())
        {
            card.poll_command.clear();
            card.poll_ms = 0;
            if !card.live_output.is_empty() {
                card.live_output.push(' ');
            }
            card.live_output
                .push_str("(auto-poll disabled by Aegis Spine: read-only only)");
        }
        if card.poll_ms > 0 && card.poll_ms < 1000 {
            card.poll_ms = 1000;
        }
        if card.poll_command.is_empty() {
            card.poll_ms = 0;
        }

        for act in &mut card.actions {
            let lower = act.command.trim().to_ascii_lowercase();
            if lower.starts_with("shell ") || lower.starts_with("close ") {
                act.mutating = true;
            }
        }

        self.record_activity(
            now_ns,
            "synthesize",
            &card.target,
            true,
            &format!("synthesized '{}' via {}", card.title, card.source),
        );
        self.morphs.push(card.clone());
        card
    }

    pub fn detach_morph(&mut self, id: &str) -> bool {
        if let Some(card) = self.morphs.iter().find(|m| m.id == id) {
            if card.frozen_pid > 0 {
                let _ = send_pid_signal(card.frozen_pid, SIGCONT_NUM);
            }
        }
        let before = self.morphs.len();
        self.morphs.retain(|m| m.id != id);
        self.chains.retain(|c| c.source_id != id);
        self.morphs.len() < before
    }

    pub fn apply_fix_diagnosis(
        &mut self,
        card_id: &str,
        diagnosis: String,
        action: Option<MorphAction>,
        now_ns: u64,
    ) -> Result<MorphCard, String> {
        let Some(pos) = self.morphs.iter().position(|m| m.id == card_id) else {
            return Err(format!("unknown card '{card_id}'"));
        };
        let card = &mut self.morphs[pos];
        if !card.runes.iter().any(|r| r == "fix") {
            card.runes.push("fix".to_string());
        }
        let mut note = format!("\n\n[FIX DIAGNOSIS]\n{diagnosis}");
        if let Some(act) = action {
            let safe_cmd = act.command.clone();
            if contains_dangerous_pattern(&safe_cmd).is_none() {
                if !card.actions.iter().any(|a| a.command == safe_cmd) {
                    card.actions.push(act.clone());
                }
                note.push_str(&format!("\nSuggested button added: '{}'", act.label));
            }
        }
        card.live_output.push_str(&note);
        let updated = card.clone();
        self.record_activity(
            now_ns,
            "rune",
            &updated.id,
            true,
            &format!("attached FIX diagnosis to {}", updated.id),
        );
        Ok(updated)
    }

    pub fn apply_rune(
        &mut self,
        card_id: &str,
        rune: &str,
        opts: RuneOptions,
        now_ns: u64,
    ) -> Result<MorphCard, String> {
        let rune = rune.trim().to_ascii_lowercase();
        let Some(pos) = self.morphs.iter().position(|m| m.id == card_id) else {
            return Err(format!("unknown card '{card_id}'"));
        };

        let summary;
        match rune.as_str() {
            "watch" => {
                let card = &mut self.morphs[pos];
                let poll_cmd = match card.kind.as_str() {
                    "port" | "monitor" => format!("probe {} /", card.target),
                    "repo" => "git-status".to_string(),
                    "window" | "guard"
                        if !card.target.is_empty()
                            && card.target.chars().all(|c| c.is_ascii_digit()) =>
                    {
                        format!("inspect-window {}", card.target)
                    }
                    "debug" if !card.target.trim().is_empty() => {
                        format!("find {}", card.target.trim())
                    }
                    _ => {
                        if !card.poll_command.is_empty()
                            && is_readonly_command(&card.poll_command)
                            && contains_dangerous_pattern(&card.poll_command).is_none()
                        {
                            card.poll_command.clone()
                        } else if let Some(ro) = card.actions.iter().find(|a| {
                            is_readonly_command(&a.command)
                                && contains_dangerous_pattern(&a.command).is_none()
                        }) {
                            ro.command.clone()
                        } else {
                            "git-status".to_string()
                        }
                    }
                };
                if !card.runes.iter().any(|r| r == "watch") {
                    card.runes.push("watch".to_string());
                }
                card.poll_ms = 2500;
                card.poll_command = poll_cmd.clone();
                summary = format!("attached WATCH rune ({poll_cmd} every 2.5s) to {}", card.id);
            }
            "guard" => {
                let card = &mut self.morphs[pos];
                if !card.runes.iter().any(|r| r == "guard") {
                    card.runes.push("guard".to_string());
                }
                summary = format!("attached SHIELD rune (mutations locked) to {}", card.id);
            }
            "echo" => {
                let card = &mut self.morphs[pos];
                if !card.runes.iter().any(|r| r == "echo") {
                    card.runes.push("echo".to_string());
                }
                card.echo_path = format!("/tmp/aegis-hud-echo-{}.jsonl", card.id);
                summary = format!("attached ECHO rune (logging to {}) on {}", card.echo_path, card.id);
            }
            "link" => {
                let cmd = opts.target_command.as_deref().unwrap_or("").trim();
                if cmd.is_empty() {
                    return Err("Link rune requires a target_command".to_string());
                }
                if let Some(pat) = contains_dangerous_pattern(cmd) {
                    return Err(format!("DENIED_DANGEROUS_PATTERN in Link rune: '{pat}'"));
                }
                let (trigger, thr) = match opts.threshold_ms {
                    Some(0) => ("on_error".to_string(), 0),
                    Some(ms) => ("latency_gt".to_string(), ms),
                    None => ("latency_gt".to_string(), 200),
                };
                self.chain_seq = self.chain_seq.saturating_add(1);
                let chain_id = format!("chain-{}", self.chain_seq);
                self.chains.push(ChainRule {
                    id: chain_id,
                    source_id: card_id.to_string(),
                    trigger: trigger.clone(),
                    threshold_ms: thr,
                    target_command: cmd.to_string(),
                });
                let card = &mut self.morphs[pos];
                if !card.runes.iter().any(|r| r == "link") {
                    card.runes.push("link".to_string());
                }
                summary = format!("attached LINK rune ({trigger} {thr}ms -> {cmd}) on {}", card.id);
            }
            "alert" => {
                let card = &mut self.morphs[pos];
                if !card.runes.iter().any(|r| r == "alert") {
                    card.runes.push("alert".to_string());
                }
                summary = format!("attached ALERT rune (notify-send on errors/spikes) to {}", card.id);
            }
            "snap" => {
                let card = &mut self.morphs[pos];
                if !card.runes.iter().any(|r| r == "snap") {
                    card.runes.push("snap".to_string());
                }
                card.snap_baseline = card.live_output.clone();
                summary = format!("attached SNAP diff rune to {}", card.id);
            }
            "redact" => {
                let card = &mut self.morphs[pos];
                if !card.runes.iter().any(|r| r == "redact") {
                    card.runes.push("redact".to_string());
                }
                card.live_output = redact_sensitive_text(&card.live_output);
                summary = format!("attached REDACT rune (scrubbing secrets/IPs/emails) to {}", card.id);
            }
            "ghost" => {
                let card = &mut self.morphs[pos];
                if !card.runes.iter().any(|r| r == "ghost") {
                    card.runes.push("ghost".to_string());
                }
                summary = format!("attached GHOST dry-run rune to {}", card.id);
            }
            "freeze" => {
                let card_kind = self.morphs[pos].kind.clone();
                let card_target = self.morphs[pos].target.clone();
                let resolved_pid = opts.pid.filter(|&p| p > 0).or_else(|| {
                    match card_kind.as_str() {
                        "window" | "guard" => {
                            let wid: u64 = card_target.parse().ok()?;
                            sense::sense_niri_windows()
                                .into_iter()
                                .find(|w| w.id == wid)
                                .map(|w| w.pid as u32)
                        }
                        "port" | "monitor" => {
                            let port: u16 = card_target.parse().ok()?;
                            sense::sense_listening_ports()
                                .into_iter()
                                .find(|p| p.port == port && p.pid > 0)
                                .map(|p| p.pid)
                        }
                        _ => None,
                    }
                });
                let Some(pid) = resolved_pid else {
                    return Err("Freeze rune could not resolve a PID for this card".to_string());
                };
                if pid <= 1 || pid == std::process::id() {
                    return Err(format!("Refusing to freeze protected PID {pid}"));
                }
                self.evaluate_action("freeze", &pid.to_string(), &format!("freeze {pid}"), OP_MUTATE, 1, now_ns)?;
                send_pid_signal(pid, SIGSTOP_NUM)?;
                let card = &mut self.morphs[pos];
                card.frozen_pid = pid;
                if !card.runes.iter().any(|r| r == "freeze") {
                    card.runes.push("freeze".to_string());
                }
                card.live_output = format!("❄ FROZEN PID {pid} via SIGSTOP. Remove Freeze rune (×) or detach to SIGCONT thaw.");
                summary = format!("froze PID {pid} on {}", card.id);
            }
            "heal" => {
                let cmd = opts.target_command.as_deref().unwrap_or("").trim();
                if cmd.is_empty() {
                    return Err("Heal rune requires a restart target_command".to_string());
                }
                if let Some(pat) = contains_dangerous_pattern(cmd) {
                    return Err(format!("DENIED_DANGEROUS_PATTERN in Heal rune: '{pat}'"));
                }
                let card = &mut self.morphs[pos];
                card.heal_command = cmd.to_string();
                card.fail_streak = 0;
                card.heal_count = 0;
                if !card.runes.iter().any(|r| r == "heal") {
                    card.runes.push("heal".to_string());
                }
                summary = format!("attached HEAL rune (3x fails -> {cmd}, max 3 heals) to {}", card.id);
            }
            "pulse" => {
                let fallback_cmd = self.morphs[pos]
                    .actions
                    .first()
                    .map(|a| a.command.clone())
                    .unwrap_or_else(|| "git-status".to_string());
                let cmd = opts
                    .target_command
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .unwrap_or(&fallback_cmd)
                    .to_string();
                if let Some(pat) = contains_dangerous_pattern(&cmd) {
                    return Err(format!("DENIED_DANGEROUS_PATTERN in Pulse rune: '{pat}'"));
                }
                let interval = opts.pulse_ms.unwrap_or(30_000).max(5_000);
                let card = &mut self.morphs[pos];
                card.pulse_ms = interval;
                card.pulse_command = cmd.clone();
                if !card.runes.iter().any(|r| r == "pulse") {
                    card.runes.push("pulse".to_string());
                }
                summary = format!(
                    "attached PULSE rune ({cmd} every {}s) to {}",
                    interval / 1000,
                    card.id
                );
            }
            "fix" => {
                let card = &mut self.morphs[pos];
                if !card.runes.iter().any(|r| r == "fix") {
                    card.runes.push("fix".to_string());
                }
                summary = format!("attached FIX rune to {}", card.id);
            }
            other => return Err(format!("unknown rune '{other}'")),
        }

        let updated = self.morphs[pos].clone();
        self.record_activity(now_ns, "rune", &updated.id, true, &summary);
        Ok(updated)
    }

    pub fn remove_rune(&mut self, card_id: &str, rune: &str, now_ns: u64) -> Option<MorphCard> {
        let rune = rune.trim().to_ascii_lowercase();
        let pos = self.morphs.iter().position(|m| m.id == card_id)?;
        let mut thawed_pid = 0u32;
        {
            let card = &mut self.morphs[pos];
            card.runes.retain(|r| r != &rune);
            match rune.as_str() {
                "watch" => {
                    card.poll_ms = 0;
                    card.poll_command.clear();
                }
                "echo" => {
                    card.echo_path.clear();
                }
                "link" => {
                    self.chains.retain(|c| c.source_id != card_id);
                }
                "freeze" => {
                    if card.frozen_pid > 0 {
                        thawed_pid = card.frozen_pid;
                        let _ = send_pid_signal(card.frozen_pid, SIGCONT_NUM);
                        card.frozen_pid = 0;
                        card.live_output = format!("Thawed PID {thawed_pid} via SIGCONT.");
                    }
                }
                "snap" => {
                    card.snap_baseline.clear();
                }
                "heal" => {
                    card.heal_command.clear();
                    card.fail_streak = 0;
                    card.heal_count = 0;
                }
                "pulse" => {
                    card.pulse_ms = 0;
                    card.pulse_command.clear();
                }
                _ => {}
            }
        }
        let updated = self.morphs[pos].clone();
        let note = if thawed_pid > 0 {
            format!("removed freeze rune & thawed PID {thawed_pid} on {}", updated.id)
        } else {
            format!("removed {rune} rune from {}", updated.id)
        };
        self.record_activity(now_ns, "rune", &updated.id, true, &note);
        Some(updated)
    }

    pub fn process_liquid_glue(
        &mut self,
        snap: &MachineSnapshot,
        clipboard: Option<&str>,
        now_ns: u64,
    ) -> Vec<MorphCard> {
        if !self.glue_enabled {
            return Vec::new();
        }
        let mut spawned = Vec::new();

        if let Some(clip) = clipboard {
            if clip != self.last_clipboard {
                self.last_clipboard = clip.to_string();
                match classify_clipboard(clip) {
                    Some(GlueSuggestion::PortUrl { port, path }) => {
                        let key = format!("clip-port:{port}");
                        if self.auto_attached_keys.insert(key) {
                            let card = MorphCard {
                                id: String::new(),
                                kind: "monitor".to_string(),
                                title: format!("Glue Monitor :{port}"),
                                subtitle: format!("Auto-attached from clipboard URL ({path})"),
                                target: port.to_string(),
                                actions: vec![
                                    MorphAction {
                                        label: format!("Probe {path}"),
                                        command: format!("probe {port} {path}"),
                                        mutating: false,
                                    },
                                    MorphAction {
                                        label: "Check Headers".to_string(),
                                        command: format!("probe {port} {path} HEAD"),
                                        mutating: false,
                                    },
                                ],
                                live_output: "Auto-morphed from copied localhost URL. Live Watch rune active.".to_string(),
                                source: "liquid-glue".to_string(),
                                poll_ms: 2500,
                                poll_command: format!("probe {port} {path}"),
                                runes: vec!["watch".to_string()],
                                echo_path: String::new(),
                    frozen_pid: 0,
                    snap_baseline: String::new(),
                    heal_command: String::new(),
                    fail_streak: 0,
                    heal_count: 0,
                    pulse_ms: 0,
                    pulse_command: String::new(),
                            };
                            spawned.push(self.add_synthesized_morph(card, now_ns));
                        }
                    }
                    Some(GlueSuggestion::StackTrace { file_hint, preview }) => {
                        let key = format!("clip-trace:{file_hint}");
                        if self.auto_attached_keys.insert(key) {
                            let card = MorphCard {
                                id: String::new(),
                                kind: "debug".to_string(),
                                title: format!("Debug Glue · {file_hint}"),
                                subtitle: "Auto-attached from copied stack trace".to_string(),
                                target: file_hint.clone(),
                                actions: vec![
                                    MorphAction {
                                        label: format!("Find {file_hint}"),
                                        command: format!("find {file_hint}"),
                                        mutating: false,
                                    },
                                    MorphAction {
                                        label: "Git Diff".to_string(),
                                        command: "git-diff".to_string(),
                                        mutating: false,
                                    },
                                    MorphAction {
                                        label: "Git Status".to_string(),
                                        command: "git-status".to_string(),
                                        mutating: false,
                                    },
                                ],
                                live_output: preview,
                                source: "liquid-glue".to_string(),
                                poll_ms: 0,
                                poll_command: String::new(),
                                runes: Vec::new(),
                                echo_path: String::new(),
                    frozen_pid: 0,
                    snap_baseline: String::new(),
                    heal_command: String::new(),
                    fail_streak: 0,
                    heal_count: 0,
                    pulse_ms: 0,
                    pulse_command: String::new(),
                            };
                            spawned.push(self.add_synthesized_morph(card, now_ns));
                        }
                    }
                    None => {}
                }
            }
        }

        if let Some(win) = detect_trading_window(&snap.windows) {
            let key = format!("ctx-trading:{}", win.id);
            if self.auto_attached_keys.insert(key) {
                let card = MorphCard {
                    id: String::new(),
                    kind: "guard".to_string(),
                    title: format!("Risk Guard · {}", win.app_id),
                    subtitle: "Auto-attached anti-tilt shield beside trading window".to_string(),
                    target: win.id.to_string(),
                    actions: vec![
                        MorphAction {
                            label: "Pause All Actions".to_string(),
                            command: "pause".to_string(),
                            mutating: false,
                        },
                        MorphAction {
                            label: "Resume".to_string(),
                            command: "resume".to_string(),
                            mutating: false,
                        },
                        MorphAction {
                            label: "Focus Terminal".to_string(),
                            command: "focus kitty".to_string(),
                            mutating: false,
                        },
                    ],
                    live_output: "Anti-Tilt Checklist:\n1. Confirm invalidation before entry.\n2. Max risk per trade locked?\n3. Take a 2-min pause after any stop-out.".to_string(),
                    source: "liquid-glue".to_string(),
                    poll_ms: 0,
                    poll_command: String::new(),
                    runes: vec!["guard".to_string()],
                    echo_path: String::new(),
                    frozen_pid: 0,
                    snap_baseline: String::new(),
                    heal_command: String::new(),
                    fail_streak: 0,
                    heal_count: 0,
                    pulse_ms: 0,
                    pulse_command: String::new(),
                };
                spawned.push(self.add_synthesized_morph(card, now_ns));
            }
        }

        spawned
    }

    pub fn update_morph_output(&mut self, morph_id: &str, text: &str) {
        if let Some(card) = self.morphs.iter_mut().find(|m| m.id == morph_id) {
            card.live_output = text.to_string();
        }
    }

    pub fn execute_command(&mut self, raw: &str, morph_id: Option<&str>, now_ns: u64) -> CommandResult {
        self.execute_command_inner(raw, morph_id, now_ns, true)
    }

    fn execute_command_inner(
        &mut self,
        raw: &str,
        morph_id: Option<&str>,
        now_ns: u64,
        allow_chains: bool,
    ) -> CommandResult {
        let cmd = raw.trim();
        if cmd.is_empty() {
            return CommandResult {
                allowed: false,
                output: "Empty command.".to_string(),
                reason: "EMPTY".to_string(),
                epoch: self.epoch(),
                morphed: None,
                paused: self.paused,
            };
        }

        let lower = cmd.to_ascii_lowercase();
        if lower == "pause" || lower == "incident on" {
            let epoch = self.set_paused(true, now_ns);
            return CommandResult {
                allowed: true,
                output: "Aegis Spine PAUSED. Mutating actions are locked.".to_string(),
                reason: "PAUSED".to_string(),
                epoch,
                morphed: None,
                paused: true,
            };
        }
        if lower == "resume" || lower == "incident off" {
            let epoch = self.set_paused(false, now_ns);
            return CommandResult {
                allowed: true,
                output: "Aegis Spine ARMED. Liquid execution resumed.".to_string(),
                reason: "ARMED".to_string(),
                epoch,
                morphed: None,
                paused: false,
            };
        }

        if let Some(rest) = lower.strip_prefix("morph ") {
            let orig_rest = cmd[6..].trim();
            let mut parts = orig_rest.splitn(2, ' ');
            let first = parts.next().unwrap_or("");
            let second = parts.next().unwrap_or("").trim();
            let (kind, target): (&str, String) = match first.to_ascii_lowercase().as_str() {
                "port" if !second.is_empty() => ("port", second.to_string()),
                "window" if !second.is_empty() => ("window", second.to_string()),
                "cli" if !second.is_empty() => ("cli", second.to_string()),
                "repo" => (
                    "repo",
                    if second.is_empty() {
                        self.workspace.to_string_lossy().to_string()
                    } else {
                        second.to_string()
                    },
                ),
                _ => {
                    let _ = rest;
                    ("custom", orig_rest.to_string())
                }
            };
            let card = self.create_morph(kind, &target, None);
            let out = format!("Morphed {} card '{}' for {}", card.kind, card.title, card.target);
            self.record_activity(now_ns, "morph", &card.target, true, &out);
            return CommandResult {
                allowed: true,
                output: out,
                reason: "MORPHED".to_string(),
                epoch: self.epoch(),
                morphed: Some(card),
                paused: self.paused,
            };
        }

        // Card-level Ghost (dry-run) and Shield (guard) rune checks before execution.
        if let Some(mid) = morph_id {
            let (is_ghost, is_guarded) = self
                .morphs
                .iter()
                .find(|m| m.id == mid)
                .map(|m| {
                    (
                        m.runes.iter().any(|r| r == "ghost"),
                        m.runes.iter().any(|r| r == "guard"),
                    )
                })
                .unwrap_or((false, false));

            if is_ghost && !is_readonly_command(cmd) {
                let verdict = if let Some(pat) = contains_dangerous_pattern(cmd) {
                    format!("WOULD BLOCK (DENIED_DANGEROUS_PATTERN: '{pat}')")
                } else if is_guarded {
                    "WOULD BLOCK (BLOCKED_BY_SHIELD_RUNE)".to_string()
                } else if self.paused {
                    "WOULD BLOCK (PAUSED_BY_AEGIS_SPINE)".to_string()
                } else {
                    "WOULD ALLOW".to_string()
                };
                let msg = format!("[GHOST DRY-RUN · {verdict}] {cmd}");
                self.record_activity(now_ns, "ghost", mid, true, &msg);
                self.update_morph_output(mid, &msg);
                append_echo_if_enabled(&self.morphs, mid, now_ns, cmd, true, "GHOST_DRY_RUN", &msg);
                return CommandResult {
                    allowed: true,
                    output: msg,
                    reason: "GHOST_DRY_RUN".to_string(),
                    epoch: self.epoch(),
                    morphed: None,
                    paused: self.paused,
                };
            }

            if is_guarded && !is_readonly_command(cmd) {
                let msg = format!("BLOCKED_BY_SHIELD_RUNE: card '{mid}' is guarded against '{cmd}'");
                self.record_activity(now_ns, "guard", mid, false, &msg);
                self.update_morph_output(mid, &msg);
                append_echo_if_enabled(&self.morphs, mid, now_ns, cmd, false, "BLOCKED_BY_SHIELD_RUNE", &msg);
                return CommandResult {
                    allowed: false,
                    output: msg,
                    reason: "BLOCKED_BY_SHIELD_RUNE".to_string(),
                    epoch: self.epoch(),
                    morphed: None,
                    paused: self.paused,
                };
            }
        }

        let res = if let Some(arg) = strip_prefix_ci(cmd, "focus ") {
            self.exec_focus(arg.trim(), now_ns)
        } else if let Some(arg) = strip_prefix_ci(cmd, "inspect-window ") {
            self.exec_inspect_window(arg.trim(), now_ns)
        } else if let Some(arg) = strip_prefix_ci(cmd, "close ") {
            self.exec_close(arg.trim(), now_ns)
        } else if let Some(arg) = strip_prefix_ci(cmd, "workspace ") {
            self.exec_workspace(arg.trim(), now_ns)
        } else if let Some(arg) = strip_prefix_ci(cmd, "probe ") {
            self.exec_probe(arg.trim(), now_ns)
        } else if lower == "git-status" || lower == "status" {
            self.exec_git("git-status", &["status", "--short", "-b"], now_ns)
        } else if lower == "git-diff" || lower == "diff" {
            self.exec_git("git-diff", &["diff", "--stat"], now_ns)
        } else if lower == "git-log" || lower == "log" {
            self.exec_git("git-log", &["log", "-n", "10", "--oneline"], now_ns)
        } else if let Some(arg) = strip_prefix_ci(cmd, "find ") {
            self.exec_find(arg.trim(), now_ns)
        } else if let Some(arg) = strip_prefix_ci(cmd, "shell ") {
            self.exec_shell(arg.trim(), now_ns)
        } else {
            // Treat unknown freeform text as a safe shell attempt (gated by Aegis Spine).
            self.exec_shell(cmd, now_ns)
        };

        let (allowed, mut output, reason) = match res {
            Ok(out) => (true, out, "OK".to_string()),
            Err((reason, out)) => (false, out, reason),
        };

        // Fire Redact, Snap, Echo, Alert, Heal, and Link runes for this card.
        if let Some(mid) = morph_id {
            let (has_redact, has_snap, has_alert, card_title, prev_snap) = self
                .morphs
                .iter()
                .find(|m| m.id == mid)
                .map(|m| {
                    (
                        m.runes.iter().any(|r| r == "redact"),
                        m.runes.iter().any(|r| r == "snap"),
                        m.runes.iter().any(|r| r == "alert"),
                        m.title.clone(),
                        m.snap_baseline.clone(),
                    )
                })
                .unwrap_or((false, false, false, mid.to_string(), String::new()));

            if has_redact {
                output = redact_sensitive_text(&output);
            }
            let parsed_ms = parse_latency_ms(&output);
            if has_snap {
                let raw_for_snap = output.clone();
                let diff = compute_snap_diff(&prev_snap, &raw_for_snap);
                if let Some(card) = self.morphs.iter_mut().find(|m| m.id == mid) {
                    card.snap_baseline = raw_for_snap;
                }
                output = diff;
            }
            append_echo_if_enabled(&self.morphs, mid, now_ns, cmd, allowed, &reason, &output);
            if has_alert && (!allowed || parsed_ms.map(|ms| ms > 200.0).unwrap_or(false)) {
                send_desktop_alert(&format!("Alert: {card_title}"), &output);
                output.push_str("\n[ALERT SENT]");
            }
            if allow_chains {
                let heal_action = if let Some(card) = self.morphs.iter_mut().find(|m| m.id == mid) {
                    if card.runes.iter().any(|r| r == "heal") && !card.heal_command.is_empty() {
                        if allowed {
                            card.fail_streak = 0;
                            None
                        } else {
                            card.fail_streak = card.fail_streak.saturating_add(1);
                            if card.fail_streak >= 3 {
                                if card.heal_count >= 3 {
                                    Some(Err("CAP".to_string()))
                                } else if self.paused {
                                    Some(Err("PAUSED".to_string()))
                                } else {
                                    card.fail_streak = 0;
                                    card.heal_count = card.heal_count.saturating_add(1);
                                    Some(Ok((card.heal_count, card.heal_command.clone())))
                                }
                            } else {
                                None
                            }
                        }
                    } else {
                        None
                    }
                } else {
                    None
                };
                match heal_action {
                    Some(Ok((n, heal_cmd))) => {
                        let healed =
                            self.execute_command_inner(&heal_cmd, None, now_ns, false);
                        output.push_str(&format!("\n[HEAL #{n} -> {heal_cmd}]: {}", healed.output));
                    }
                    Some(Err(why)) if why == "CAP" => {
                        output.push_str("\n[HEAL CAP REACHED (3/3) — manual intervention required]");
                    }
                    Some(Err(_)) => {
                        output.push_str("\n[HEAL PAUSED BY AEGIS SPINE]");
                    }
                    None => {}
                }

                let to_fire: Vec<ChainRule> = self
                    .chains
                    .iter()
                    .filter(|r| r.source_id == mid)
                    .filter(|r| {
                        (r.trigger == "on_error" && !allowed)
                            || (r.trigger == "latency_gt"
                                && parsed_ms
                                    .map(|ms| ms > r.threshold_ms as f64)
                                    .unwrap_or(false))
                    })
                    .cloned()
                    .collect();
                for rule in to_fire {
                    let chained =
                        self.execute_command_inner(&rule.target_command, None, now_ns, false);
                    output.push_str(&format!(
                        "\n[LINK CHAIN -> {}]: {}",
                        rule.target_command, chained.output
                    ));
                }
            }
            self.update_morph_output(mid, &output);
        }

        CommandResult {
            allowed,
            output,
            reason,
            epoch: self.epoch(),
            morphed: None,
            paused: self.paused,
        }
    }

    fn exec_inspect_window(&mut self, arg: &str, now_ns: u64) -> Result<String, (String, String)> {
        if !arg.chars().all(|c| c.is_ascii_digit()) || arg.is_empty() {
            return Err((
                "BAD_ARGS".to_string(),
                "inspect-window requires a numeric window ID.".to_string(),
            ));
        }
        self.evaluate_action(
            "inspect-window",
            arg,
            &format!("inspect-window {arg}"),
            OP_READONLY,
            0,
            now_ns,
        )
        .map_err(|r| (r.clone(), r))?;

        let target_id: u64 = arg.parse().unwrap_or(0);
        let windows = sense::sense_niri_windows();
        match windows.into_iter().find(|w| w.id == target_id) {
            Some(w) => {
                let focus_state = if w.is_focused { "FOCUSED" } else { "background" };
                Ok(format!(
                    "Window #{} [{}] · ws {} · {} · pid {}\n{}",
                    w.id, w.app_id, w.workspace_id, focus_state, w.pid, w.title
                ))
            }
            None => Ok(format!("Window #{target_id} is no longer open.")),
        }
    }

    fn exec_focus(&mut self, arg: &str, now_ns: u64) -> Result<String, (String, String)> {
        let win_id = if arg.chars().all(|c| c.is_ascii_digit()) && !arg.is_empty() {
            arg.to_string()
        } else {
            let needle = arg.to_ascii_lowercase();
            let windows = sense::sense_niri_windows();
            let matched = windows.into_iter().find(|w| {
                w.app_id.to_ascii_lowercase().contains(&needle)
                    || w.title.to_ascii_lowercase().contains(&needle)
            });
            match matched {
                Some(w) => w.id.to_string(),
                None => {
                    return Err((
                        "NOT_FOUND".to_string(),
                        format!("No running Niri window matching '{arg}'."),
                    ))
                }
            }
        };

        self.evaluate_action("focus", &win_id, &format!("focus {win_id}"), OP_READONLY, 0, now_ns)
            .map_err(|r| (r.clone(), r))?;

        match Command::new("niri")
            .args(["msg", "action", "focus-window", "--id", &win_id])
            .output()
        {
            Ok(o) if o.status.success() => Ok(format!("Focused window #{win_id}.")),
            Ok(o) => Err((
                "CMD_FAILED".to_string(),
                String::from_utf8_lossy(&o.stderr).trim().to_string(),
            )),
            Err(e) => Err(("CMD_FAILED".to_string(), format!("niri error: {e}"))),
        }
    }

    fn exec_close(&mut self, arg: &str, now_ns: u64) -> Result<String, (String, String)> {
        if !arg.chars().all(|c| c.is_ascii_digit()) || arg.is_empty() {
            return Err((
                "BAD_ARGS".to_string(),
                "close requires a numeric window ID.".to_string(),
            ));
        }
        self.evaluate_action("close", arg, &format!("close {arg}"), OP_MUTATE, 1, now_ns)
            .map_err(|r| (r.clone(), r))?;

        match Command::new("niri")
            .args(["msg", "action", "close-window", "--id", arg])
            .output()
        {
            Ok(o) if o.status.success() => Ok(format!("Closed window #{arg}.")),
            Ok(o) => Err((
                "CMD_FAILED".to_string(),
                String::from_utf8_lossy(&o.stderr).trim().to_string(),
            )),
            Err(e) => Err(("CMD_FAILED".to_string(), format!("niri error: {e}"))),
        }
    }

    fn exec_workspace(&mut self, arg: &str, now_ns: u64) -> Result<String, (String, String)> {
        if !arg.chars().all(|c| c.is_ascii_digit()) || arg.is_empty() {
            return Err((
                "BAD_ARGS".to_string(),
                "workspace requires a numeric index.".to_string(),
            ));
        }
        self.evaluate_action(
            "workspace",
            arg,
            &format!("workspace {arg}"),
            OP_READONLY,
            0,
            now_ns,
        )
        .map_err(|r| (r.clone(), r))?;

        match Command::new("niri")
            .args(["msg", "action", "focus-workspace", arg])
            .output()
        {
            Ok(o) if o.status.success() => Ok(format!("Switched to workspace {arg}.")),
            Ok(o) => Err((
                "CMD_FAILED".to_string(),
                String::from_utf8_lossy(&o.stderr).trim().to_string(),
            )),
            Err(e) => Err(("CMD_FAILED".to_string(), format!("niri error: {e}"))),
        }
    }

    fn exec_probe(&mut self, arg: &str, now_ns: u64) -> Result<String, (String, String)> {
        let mut parts = arg.split_whitespace();
        let port_str = parts.next().unwrap_or("");
        let port: u16 = port_str
            .parse()
            .map_err(|_| ("BAD_ARGS".to_string(), format!("Invalid port '{port_str}'.")))?;
        let path = parts.next().unwrap_or("/");
        let path = if path.starts_with('/') {
            path.to_string()
        } else {
            format!("/{path}")
        };
        let method = parts
            .next()
            .map(|m| m.to_ascii_uppercase())
            .filter(|m| m == "HEAD" || m == "GET")
            .unwrap_or_else(|| "GET".to_string());

        self.evaluate_action(
            "probe",
            &format!("127.0.0.1:{port}{path}"),
            &format!("probe {port} {path}"),
            OP_READONLY,
            0,
            now_ns,
        )
        .map_err(|r| (r.clone(), r))?;

        let addr: SocketAddr = format!("127.0.0.1:{port}")
            .parse()
            .map_err(|_| ("BAD_ARGS".to_string(), "Bad socket addr".to_string()))?;
        let start = Instant::now();
        let mut stream = TcpStream::connect_timeout(&addr, Duration::from_secs(1))
            .map_err(|e| ("CONNECT_FAILED".to_string(), format!("127.0.0.1:{port}: {e}")))?;
        let _ = stream.set_read_timeout(Some(Duration::from_secs(1)));
        let _ = stream.set_write_timeout(Some(Duration::from_secs(1)));

        let req = format!("{method} {path} HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n");
        stream
            .write_all(req.as_bytes())
            .map_err(|e| ("IO_ERROR".to_string(), format!("write failed: {e}")))?;

        let mut buf = [0u8; 2048];
        let n = stream.read(&mut buf).unwrap_or(0);
        let elapsed_ms = start.elapsed().as_secs_f64() * 1000.0;
        let text = String::from_utf8_lossy(&buf[..n]);
        let (head, body) = match text.split_once("\r\n\r\n") {
            Some((h, b)) => (h, b),
            None => (text.as_ref(), ""),
        };
        let status_line = head.lines().next().unwrap_or("(no HTTP status line)");
        if method == "HEAD" {
            Ok(format!("{status_line} ({elapsed_ms:.1} ms)\n{head}"))
        } else {
            let preview: String = body.chars().take(400).collect();
            let suffix = if body.chars().count() > 400 { "..." } else { "" };
            Ok(format!(
                "{status_line} ({elapsed_ms:.1} ms)\n{preview}{suffix}"
            ))
        }
    }

    fn exec_git(
        &mut self,
        kind: &str,
        args: &[&str],
        now_ns: u64,
    ) -> Result<String, (String, String)> {
        self.evaluate_action(kind, "workspace", kind, OP_READONLY, 0, now_ns)
            .map_err(|r| (r.clone(), r))?;

        match Command::new("git")
            .arg("-C")
            .arg(&self.workspace)
            .args(args)
            .output()
        {
            Ok(o) if o.status.success() => {
                let s = String::from_utf8_lossy(&o.stdout).trim().to_string();
                Ok(if s.is_empty() {
                    "(clean / empty)".to_string()
                } else {
                    s
                })
            }
            Ok(o) => Err((
                "CMD_FAILED".to_string(),
                String::from_utf8_lossy(&o.stderr).trim().to_string(),
            )),
            Err(e) => Err(("CMD_FAILED".to_string(), format!("git error: {e}"))),
        }
    }

    fn exec_find(&mut self, pattern: &str, now_ns: u64) -> Result<String, (String, String)> {
        self.evaluate_action("find", pattern, &format!("find {pattern}"), OP_READONLY, 0, now_ns)
            .map_err(|r| (r.clone(), r))?;
        let needle = pattern.to_ascii_lowercase();
        let mut matches = Vec::new();
        walk_find(&self.workspace, &self.workspace, &needle, 0, &mut matches);
        if matches.is_empty() {
            Ok(format!("No files matching '{pattern}'."))
        } else {
            Ok(matches.join("\n"))
        }
    }

    fn exec_shell(&mut self, cmd: &str, now_ns: u64) -> Result<String, (String, String)> {
        self.evaluate_action("shell", "desktop-host", cmd, OP_MUTATE, 1, now_ns)
            .map_err(|r| (r.clone(), r))?;

        match Command::new("sh")
            .arg("-c")
            .arg(cmd)
            .current_dir(&self.workspace)
            .output()
        {
            Ok(o) => {
                let stdout = String::from_utf8_lossy(&o.stdout);
                let stderr = String::from_utf8_lossy(&o.stderr);
                let combined = if stderr.trim().is_empty() {
                    stdout.trim().to_string()
                } else if stdout.trim().is_empty() {
                    stderr.trim().to_string()
                } else {
                    format!("{}\n{}", stdout.trim(), stderr.trim())
                };
                let preview: String = combined.chars().take(1200).collect();
                if o.status.success() {
                    Ok(if preview.is_empty() {
                        "(done, exit 0)".to_string()
                    } else {
                        preview
                    })
                } else {
                    Err((
                        format!("EXIT_{}", o.status.code().unwrap_or(-1)),
                        if preview.is_empty() {
                            format!("Command exited with {}", o.status)
                        } else {
                            preview
                        },
                    ))
                }
            }
            Err(e) => Err(("CMD_FAILED".to_string(), format!("shell error: {e}"))),
        }
    }
}

fn parse_latency_ms(output: &str) -> Option<f64> {
    let mut rest = output;
    while let Some(open) = rest.find('(') {
        let after = &rest[open + 1..];
        if let Some(close) = after.find(')') {
            let inside = after[..close].trim();
            if let Some(num) = inside.strip_suffix("ms") {
                if let Ok(v) = num.trim().parse::<f64>() {
                    return Some(v);
                }
            }
            rest = &after[close + 1..];
        } else {
            break;
        }
    }
    None
}

fn append_echo_if_enabled(
    morphs: &[MorphCard],
    card_id: &str,
    ts_ns: u64,
    command: &str,
    allowed: bool,
    reason: &str,
    output: &str,
) {
    let Some(card) = morphs.iter().find(|m| m.id == card_id) else {
        return;
    };
    if !card.runes.iter().any(|r| r == "echo") || card.echo_path.is_empty() {
        return;
    }
    let do_redact = card.runes.iter().any(|r| r == "redact");
    let safe_cmd = if do_redact {
        redact_sensitive_text(command)
    } else {
        command.to_string()
    };
    let safe_out = if do_redact {
        redact_sensitive_text(output)
    } else {
        output.to_string()
    };
    let mut obj = BTreeMap::new();
    obj.insert("ts_ns".to_string(), JsonValue::Int(ts_ns as i64));
    obj.insert("card_id".to_string(), JsonValue::Str(card_id.to_string()));
    obj.insert("command".to_string(), JsonValue::Str(safe_cmd));
    obj.insert("allowed".to_string(), JsonValue::Bool(allowed));
    obj.insert("reason".to_string(), JsonValue::Str(reason.to_string()));
    obj.insert("output".to_string(), JsonValue::Str(safe_out));
    if let Ok(mut f) = OpenOptions::new()
        .create(true)
        .append(true)
        .open(&card.echo_path)
    {
        let _ = writeln!(f, "{}", JsonValue::Object(obj).to_json_string());
        let _ = f.flush();
    }
}

fn strip_prefix_ci<'a>(s: &'a str, prefix: &str) -> Option<&'a str> {
    if s.len() >= prefix.len() && s[..prefix.len()].eq_ignore_ascii_case(prefix) {
        Some(&s[prefix.len()..])
    } else {
        None
    }
}

fn walk_find(root: &Path, dir: &Path, needle: &str, depth: usize, out: &mut Vec<String>) {
    if depth > 4 || out.len() >= 50 {
        return;
    }
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        if out.len() >= 50 {
            break;
        }
        let name = entry.file_name();
        let name_str = name.to_string_lossy();
        if name_str == "target" || name_str == ".git" || name_str == "node_modules" {
            continue;
        }
        let path = entry.path();
        if name_str.to_ascii_lowercase().contains(needle) {
            if let Ok(rel) = path.strip_prefix(root) {
                out.push(rel.to_string_lossy().to_string());
            }
        }
        if path.is_dir() {
            walk_find(root, &path, needle, depth + 1, out);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sense::{
        parse_niri_windows_json, parse_niri_workspaces_json, parse_ss_tlnp,
    };

    #[test]
    fn parse_niri_windows_and_workspaces_json_handles_real_shape() {
        let raw_win = r#"[{"id":177,"title":"kitty shell","app_id":"kitty","pid":292098,"workspace_id":1,"is_focused":true,"layout":{"tile_size":[936.0,1013.0]}},{"id":9,"title":"Browser","app_id":"firefox","pid":1001,"workspace_id":2,"is_focused":false}]"#;
        let wins = parse_niri_windows_json(raw_win);
        assert_eq!(wins.len(), 2);
        assert_eq!(wins[0].id, 177);
        assert_eq!(wins[0].app_id, "kitty");
        assert!(wins[0].is_focused);
        assert_eq!(wins[1].id, 9);
        assert_eq!(wins[1].workspace_id, 2);

        let raw_ws = r#"[{"id":4,"idx":2,"name":null,"is_active":false,"is_focused":false},{"id":1,"idx":1,"name":null,"is_active":true,"is_focused":true}]"#;
        let ws = parse_niri_workspaces_json(raw_ws);
        assert_eq!(ws.len(), 2);
        assert_eq!(ws[0].idx, 1);
        assert!(ws[0].is_focused);
        assert_eq!(ws[1].idx, 2);
    }

    #[test]
    fn parse_ss_tlnp_extracts_listening_ports_and_dedups() {
        let raw = r#"State  Recv-Q Send-Q Local Address:Port Peer Address:PortProcess
LISTEN 0      128    127.0.0.1:8787      0.0.0.0:*    users:(("aegis-studio",pid=1234,fd=3))
LISTEN 0      128    [::1]:8787          [::]:*       users:(("aegis-studio",pid=1234,fd=4))
LISTEN 0      511    0.0.0.0:3000        0.0.0.0:*    users:(("node",pid=5678,fd=20))
"#;
        let ports = parse_ss_tlnp(raw);
        assert_eq!(ports.len(), 2);
        assert_eq!(ports[0].port, 3000);
        assert_eq!(ports[0].process, "node");
        assert_eq!(ports[0].pid, 5678);
        assert_eq!(ports[1].port, 8787);
        assert_eq!(ports[1].process, "aegis-studio");
        assert_eq!(ports[1].pid, 1234);
    }

    #[test]
    fn aegis_spine_blocks_destructive_commands_and_pause_mode() {
        let mut hud = HudRuntime::new(PathBuf::from("."));
        let t = 1_000_000_000u64;

        let r_rm = hud.execute_command("shell rm -rf /tmp/nonexistent", None, t);
        assert!(!r_rm.allowed);
        assert!(r_rm.reason.contains("DENIED_DANGEROUS_PATTERN"));

        let r_sudo = hud.execute_command("shell sudo ls", None, t + 10);
        assert!(!r_sudo.allowed);
        assert!(r_sudo.reason.contains("DENIED_DANGEROUS_PATTERN"));

        // Pause mode locks mutating actions (close/shell) while keeping read-only alive.
        let paused = hud.execute_command("pause", None, t + 20);
        assert!(paused.allowed);
        assert!(paused.paused);

        let r_close = hud.execute_command("close 999999", None, t + 30);
        assert!(!r_close.allowed);
        assert!(r_close.reason.contains("PAUSED_BY_AEGIS_SPINE"));

        let r_shell = hud.execute_command("shell echo hello", None, t + 40);
        assert!(!r_shell.allowed);
        assert!(r_shell.reason.contains("PAUSED_BY_AEGIS_SPINE"));

        let r_status = hud.execute_command("git-status", None, t + 50);
        assert!(r_status.allowed);

        // Resume restores normal gated execution.
        let resumed = hud.execute_command("resume", None, t + 60);
        assert!(resumed.allowed);
        assert!(!resumed.paused);
    }

    #[test]
    fn morph_create_and_detach_lifecycle() {
        let mut hud = HudRuntime::new(PathBuf::from("."));
        let initial = hud.morphs().len();
        assert_eq!(initial, 1); // workspace card seeded

        let p = hud.create_morph("port", "8787", None);
        assert_eq!(p.kind, "port");
        assert_eq!(p.target, "8787");
        assert!(!p.actions.is_empty());

        let w = hud.create_morph("window", "177", Some("kitty"));
        assert_eq!(w.kind, "window");
        assert_eq!(w.title, "kitty");

        assert_eq!(hud.morphs().len(), 3);
        assert!(hud.detach_morph(&p.id));
        assert!(!hud.detach_morph("does-not-exist"));
        assert_eq!(hud.morphs().len(), 2);
    }

    #[test]
    fn parse_and_sanitize_synthesized_card_blocks_mutating_poll_and_marks_shell_mutating() {
        let llm_raw = r#"```json
{
  "kind": "monitor",
  "title": "Rogue Card",
  "subtitle": "test",
  "target": "8787",
  "poll_ms": 200,
  "poll_command": "shell rm -rf /",
  "actions": [
    { "label": "Peek", "command": "probe 8787 /", "mutating": false },
    { "label": "Oops", "command": "shell echo hi", "mutating": false },
    { "label": "Shut", "command": "close 12", "mutating": false }
  ]
}
```"#;
        let parsed = synth::parse_synthesized_card_json(llm_raw, "ai-gemini").expect("parse card");
        let mut hud = HudRuntime::new(PathBuf::from("."));
        let safe = hud.add_synthesized_morph(parsed, 1_000_000_000);

        assert_eq!(safe.poll_ms, 0);
        assert!(safe.poll_command.is_empty());
        assert!(safe
            .live_output
            .contains("auto-poll disabled by Aegis Spine"));
        assert!(!safe.actions[0].mutating);
        assert!(safe.actions[1].mutating);
        assert!(safe.actions[2].mutating);
    }

    #[test]
    fn rune_guard_blocks_card_mutations_and_echo_writes_jsonl() {
        let mut hud = HudRuntime::new(PathBuf::from("."));
        let card = hud.create_morph("cli", "git", Some("Git CLI"));
        let _ = hud
            .apply_rune(&card.id, "guard", RuneOptions::default(), 100)
            .expect("apply guard");
        let echoed = hud
            .apply_rune(&card.id, "echo", RuneOptions::default(), 110)
            .expect("apply echo");
        let echo_path = echoed.echo_path.clone();
        let _ = fs::remove_file(&echo_path);

        let blocked = hud.execute_command("shell echo nope", Some(&card.id), 120);
        assert!(!blocked.allowed);
        assert_eq!(blocked.reason, "BLOCKED_BY_SHIELD_RUNE");

        let log_content = fs::read_to_string(&echo_path).expect("echo jsonl written");
        let _ = fs::remove_file(&echo_path);
        assert!(log_content.contains("BLOCKED_BY_SHIELD_RUNE"));
        assert!(log_content.contains("shell echo nope"));

        let removed = hud.remove_rune(&card.id, "guard", 130).expect("remove guard");
        assert!(!removed.runes.iter().any(|r| r == "guard"));
    }

    #[test]
    fn rune_link_chains_card_a_to_card_b_on_error() {
        let mut hud = HudRuntime::new(PathBuf::from("."));
        let card = hud.create_morph("port", "1", None);
        let _ = hud
            .apply_rune(
                &card.id,
                "link",
                RuneOptions {
                    target_command: Some("shell echo CHAINED_OK".to_string()),
                    threshold_ms: Some(0),
                    ..Default::default()
                },
                100,
            )
            .expect("apply link");
        assert_eq!(hud.chains().len(), 1);

        // `probe 1` with bad port string fails immediately and triggers on_error link chain.
        let res = hud.execute_command("probe notaport /", Some(&card.id), 200);
        assert!(!res.allowed);
        assert!(
            res.output.contains("[LINK CHAIN -> shell echo CHAINED_OK]: CHAINED_OK"),
            "output was: {}",
            res.output
        );
    }

    #[test]
    fn liquid_glue_classifies_clipboard_url_stacktrace_and_trading_window() {
        assert_eq!(
            classify_clipboard("check http://127.0.0.1:8787/api/state please"),
            Some(GlueSuggestion::PortUrl {
                port: 8787,
                path: "/api/state".to_string()
            })
        );
        match classify_clipboard("error[E0308]: mismatched types\n  --> src/main.rs:42:5") {
            Some(GlueSuggestion::StackTrace { file_hint, .. }) => {
                assert_eq!(file_hint, "main.rs");
            }
            other => panic!("expected StackTrace, got {other:?}"),
        }

        let wins = vec![crate::sense::WindowInfo {
            id: 55,
            app_id: "firefox".to_string(),
            title: "SOL/USD — TradingView".to_string(),
            pid: 999,
            workspace_id: 1,
            is_focused: true,
        }];
        let matched = detect_trading_window(&wins).expect("trading window");
        assert_eq!(matched.id, 55);

        let snap = MachineSnapshot {
            hostname: "dev".to_string(),
            desktop: "niri".to_string(),
            windows: wins,
            workspaces: Vec::new(),
            ports: Vec::new(),
            repo: crate::sense::RepoSnapshot {
                root: ".".to_string(),
                branch: "main".to_string(),
                dirty_count: 0,
                recent_files: Vec::new(),
            },
            limbs: Vec::new(),
        };
        let mut hud = HudRuntime::new(PathBuf::from("."));
        let spawned = hud.process_liquid_glue(&snap, Some("http://localhost:3000/health"), 500);
        assert_eq!(spawned.len(), 2); // PortUrl monitor + TradingView Risk Guard
        assert!(spawned.iter().any(|c| c.kind == "monitor" && c.target == "3000"));
        assert!(spawned.iter().any(|c| c.kind == "guard" && c.runes.contains(&"guard".to_string())));

        // Repeated calls with same context must not duplicate cards.
        let again = hud.process_liquid_glue(&snap, Some("http://localhost:3000/health"), 600);
        assert!(again.is_empty());
    }

    #[test]
    fn watch_rune_works_on_window_cli_and_all_card_kinds() {
        let mut hud = HudRuntime::new(PathBuf::from("."));
        let port = hud.create_morph("port", "8787", None);
        let repo = hud.create_morph("repo", ".", None);
        let win = hud.create_morph("window", "177", Some("kitty"));
        let cli = hud.create_morph("cli", "git", None);
        let custom = hud.create_morph("custom", "echo hello", Some("Custom"));

        for (id, expected_prefix) in [
            (&port.id, "probe 8787"),
            (&repo.id, "git-status"),
            (&win.id, "inspect-window 177"),
            (&cli.id, "git-status"),
            (&custom.id, "git-status"),
        ] {
            let watched = hud
                .apply_rune(id, "watch", RuneOptions::default(), 1_000)
                .expect("watch rune should attach to every card kind");
            assert!(watched.runes.iter().any(|r| r == "watch"));
            assert_eq!(watched.poll_ms, 2500);
            assert!(
                watched.poll_command.starts_with(expected_prefix),
                "card {id}: got poll_command '{}', expected prefix '{expected_prefix}'",
                watched.poll_command
            );
            assert!(is_readonly_command(&watched.poll_command));
        }
    }

    #[test]
    fn redact_rune_scrubs_secrets_ips_emails_from_output_and_echo() {
        let raw = "key=sk-1234567890 ip 192.168.1.50 mail dev@example.com Bearer tok_abc123";
        let scrubbed = redact_sensitive_text(raw);
        assert!(!scrubbed.contains("sk-1234567890"));
        assert!(!scrubbed.contains("192.168.1.50"));
        assert!(!scrubbed.contains("dev@example.com"));
        assert!(!scrubbed.contains("tok_abc123"));
        assert!(scrubbed.contains("[REDACTED_BY_AEGIS]"));

        let mut hud = HudRuntime::new(PathBuf::from("."));
        let card = hud.create_morph("custom", "echo", Some("Mask Test"));
        let _ = hud
            .apply_rune(&card.id, "redact", RuneOptions::default(), 100)
            .expect("redact");
        let echoed = hud
            .apply_rune(&card.id, "echo", RuneOptions::default(), 110)
            .expect("echo");
        let _ = fs::remove_file(&echoed.echo_path);

        let res = hud.execute_command(
            "shell echo sk-secret99999 10.0.0.5 user@test.io",
            Some(&card.id),
            120,
        );
        assert!(res.allowed);
        assert!(!res.output.contains("sk-secret99999"));
        assert!(!res.output.contains("10.0.0.5"));
        assert!(!res.output.contains("user@test.io"));
        let logged = fs::read_to_string(&echoed.echo_path).expect("echo file");
        let _ = fs::remove_file(&echoed.echo_path);
        assert!(!logged.contains("sk-secret99999"));
        assert!(logged.contains("[REDACTED_BY_AEGIS]"));
    }

    #[test]
    fn ghost_rune_previews_mutations_without_executing() {
        let mut hud = HudRuntime::new(PathBuf::from("."));
        let card = hud.create_morph("custom", "echo", Some("Ghost Test"));
        let _ = hud
            .apply_rune(&card.id, "ghost", RuneOptions::default(), 100)
            .expect("ghost");
        let marker = std::env::temp_dir().join(format!("aegis-ghost-{}", std::process::id()));
        let _ = fs::remove_file(&marker);

        let r1 = hud.execute_command(
            &format!("shell touch {}", marker.display()),
            Some(&card.id),
            120,
        );
        assert!(r1.allowed);
        assert_eq!(r1.reason, "GHOST_DRY_RUN");
        assert!(r1.output.contains("WOULD ALLOW"));
        assert!(!marker.exists(), "ghost rune must not execute command");

        let r2 = hud.execute_command("shell rm -rf /tmp/fake", Some(&card.id), 130);
        assert!(r2.output.contains("WOULD BLOCK"));
    }

    #[test]
    fn snap_rune_computes_line_diff_between_runs() {
        assert_eq!(
            compute_snap_diff("a\nb", "a\nb"),
            "[SNAP] no changes since last check."
        );
        let diff = compute_snap_diff("a\nb", "a\nc");
        assert!(diff.contains("- b"));
        assert!(diff.contains("+ c"));
    }

    #[test]
    fn heal_rune_triggers_after_three_failures_and_caps_at_three_heals() {
        let mut hud = HudRuntime::new(PathBuf::from("."));
        let card = hud.create_morph("port", "1", None);
        let _ = hud
            .apply_rune(
                &card.id,
                "heal",
                RuneOptions {
                    target_command: Some("shell echo REVIVED".to_string()),
                    ..Default::default()
                },
                100,
            )
            .expect("heal");

        // 3 heals * 3 failures = 9 failures, then 3 more hits cap.
        let mut saw_revived = 0;
        let mut saw_cap = false;
        for i in 0..12u64 {
            let r = hud.execute_command("probe badport /", Some(&card.id), 200 + i * 10);
            if r.output.contains("[HEAL #") && r.output.contains("REVIVED") {
                saw_revived += 1;
            }
            if r.output.contains("HEAL CAP REACHED") {
                saw_cap = true;
            }
        }
        assert_eq!(saw_revived, 3);
        assert!(saw_cap);
    }

    #[test]
    fn pulse_alert_and_fix_runes_attach_and_diagnose_cleanly() {
        let mut hud = HudRuntime::new(PathBuf::from("."));
        let card = hud.create_morph("port", "8787", None);
        let pulsed = hud
            .apply_rune(
                &card.id,
                "pulse",
                RuneOptions {
                    target_command: Some("probe 8787 /".to_string()),
                    pulse_ms: Some(15_000),
                    ..Default::default()
                },
                100,
            )
            .expect("pulse");
        assert_eq!(pulsed.pulse_ms, 15_000);

        let alerted = hud
            .apply_rune(&card.id, "alert", RuneOptions::default(), 110)
            .expect("alert");
        assert!(alerted.runes.contains(&"alert".to_string()));
        let r = hud.execute_command("probe badport /", Some(&card.id), 120);
        assert!(r.output.contains("[ALERT SENT]"));

        let snap = MachineSnapshot {
            hostname: "dev".to_string(),
            desktop: "niri".to_string(),
            windows: Vec::new(),
            workspaces: Vec::new(),
            ports: Vec::new(),
            repo: crate::sense::RepoSnapshot {
                root: ".".to_string(),
                branch: "main".to_string(),
                dirty_count: 0,
                recent_files: Vec::new(),
            },
            limbs: Vec::new(),
        };
        let (diag, act) = synth::diagnose_error(&hud.morphs()[1], &snap, hud.brain_config());
        let fixed = hud
            .apply_fix_diagnosis(&card.id, diag, act, 130)
            .expect("apply fix");
        assert!(fixed.runes.contains(&"fix".to_string()));
        assert!(fixed.live_output.contains("[FIX DIAGNOSIS]"));
    }

    #[test]
    fn freeze_rune_rejects_self_and_init_pid_and_freezes_child_safely() {
        let mut hud = HudRuntime::new(PathBuf::from("."));
        let card = hud.create_morph("custom", "echo", Some("Freeze Test"));
        assert!(hud
            .apply_rune(
                &card.id,
                "freeze",
                RuneOptions {
                    pid: Some(1),
                    ..Default::default()
                },
                100,
            )
            .is_err());
        assert!(hud
            .apply_rune(
                &card.id,
                "freeze",
                RuneOptions {
                    pid: Some(std::process::id()),
                    ..Default::default()
                },
                101,
            )
            .is_err());

        let mut child = Command::new("sleep").arg("5").spawn().expect("spawn sleep");
        let pid = child.id();
        let frozen = hud
            .apply_rune(
                &card.id,
                "freeze",
                RuneOptions {
                    pid: Some(pid),
                    ..Default::default()
                },
                110,
            )
            .expect("freeze child");
        assert_eq!(frozen.frozen_pid, pid);
        let thawed = hud.remove_rune(&card.id, "freeze", 120).expect("thaw child");
        assert_eq!(thawed.frozen_pid, 0);
        let _ = child.kill();
        let _ = child.wait();
    }

    #[test]
    fn auto_forms_detect_code_server_risk_and_manual_override() {
        let make_win = |app_id: &str, title: &str| crate::sense::WindowInfo {
            id: 1,
            app_id: app_id.to_string(),
            title: title.to_string(),
            pid: 100,
            workspace_id: 1,
            is_focused: true,
        };
        assert_eq!(
            detect_active_form(&[make_win("kitty", "cargo test")], &[]),
            "code"
        );
        assert_eq!(
            detect_active_form(&[make_win("firefox", "localhost:8787 - Aegis")], &[]),
            "server"
        );
        assert_eq!(
            detect_active_form(&[make_win("firefox", "SOL/USD - TradingView")], &[]),
            "risk"
        );
        assert_eq!(
            detect_active_form(&[make_win("nautilus", "Downloads")], &[]),
            "all"
        );

        let mut hud = HudRuntime::new(PathBuf::from("."));
        assert_eq!(hud.form_mode(), "auto");
        hud.set_form_mode("server", 10);
        assert_eq!(hud.active_form(), "server");
        hud.set_form_mode("invalid", 20);
        assert_eq!(hud.form_mode(), "auto");
    }
}
