use std::collections::BTreeMap;
use std::env;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::os::unix::fs::OpenOptionsExt;
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::time::{SystemTime, UNIX_EPOCH};

use aegis_bridge::json::{self, JsonValue};

use crate::sense::MachineSnapshot;
use crate::{MorphAction, MorphCard};

pub const DEFAULT_GEMINI_ENDPOINT: &str = "https://generativelanguage.googleapis.com/v1beta/models";
pub const DEFAULT_GEMINI_MODEL: &str = "gemini-2.5-flash";
pub const DEFAULT_OPENAI_ENDPOINT: &str = "https://api.openai.com/v1/chat/completions";
pub const DEFAULT_OPENAI_MODEL: &str = "gpt-4o-mini";
pub const DEFAULT_OLLAMA_ENDPOINT: &str = "http://127.0.0.1:11434/api/chat";
pub const DEFAULT_OLLAMA_MODEL: &str = "llama3.2";

#[derive(Clone, Debug)]
pub struct LlmConfig {
    pub provider: String,
    pub endpoint: String,
    pub model: String,
    pub api_key: String,
}

impl LlmConfig {
    pub fn local() -> Self {
        Self {
            provider: "local".to_string(),
            endpoint: String::new(),
            model: "heuristic-v1".to_string(),
            api_key: String::new(),
        }
    }

    pub fn from_env() -> Self {
        if let Ok(key) = env::var("GEMINI_API_KEY") {
            let key = key.trim().to_string();
            if !key.is_empty() {
                return Self {
                    provider: "gemini".to_string(),
                    endpoint: DEFAULT_GEMINI_ENDPOINT.to_string(),
                    model: env::var("GEMINI_MODEL")
                        .ok()
                        .filter(|s| !s.trim().is_empty())
                        .unwrap_or_else(|| DEFAULT_GEMINI_MODEL.to_string()),
                    api_key: key,
                };
            }
        }
        if let Ok(key) = env::var("OPENAI_API_KEY") {
            let key = key.trim().to_string();
            if !key.is_empty() {
                return Self {
                    provider: "openai".to_string(),
                    endpoint: env::var("OPENAI_ENDPOINT")
                        .ok()
                        .filter(|s| !s.trim().is_empty())
                        .unwrap_or_else(|| DEFAULT_OPENAI_ENDPOINT.to_string()),
                    model: env::var("OPENAI_MODEL")
                        .ok()
                        .filter(|s| !s.trim().is_empty())
                        .unwrap_or_else(|| DEFAULT_OPENAI_MODEL.to_string()),
                    api_key: key,
                };
            }
        }
        if let Ok(host) = env::var("OLLAMA_HOST") {
            let host = host.trim().trim_end_matches('/');
            if !host.is_empty() {
                let endpoint = if host.starts_with("http://") || host.starts_with("https://") {
                    format!("{host}/api/chat")
                } else {
                    format!("http://{host}/api/chat")
                };
                return Self {
                    provider: "ollama".to_string(),
                    endpoint,
                    model: env::var("OLLAMA_MODEL")
                        .ok()
                        .filter(|s| !s.trim().is_empty())
                        .unwrap_or_else(|| DEFAULT_OLLAMA_MODEL.to_string()),
                    api_key: String::new(),
                };
            }
        }
        Self::local()
    }

    pub fn update(
        &mut self,
        provider: &str,
        model: Option<&str>,
        endpoint: Option<&str>,
        api_key: Option<&str>,
    ) {
        let norm = provider.trim().to_ascii_lowercase();
        let next_provider = match norm.as_str() {
            "gemini" | "openai" | "ollama" | "local" => norm,
            _ => "local".to_string(),
        };
        let provider_changed = self.provider != next_provider;
        self.provider = next_provider;

        match self.provider.as_str() {
            "gemini" => {
                let default_ep = DEFAULT_GEMINI_ENDPOINT.to_string();
                let default_model = DEFAULT_GEMINI_MODEL.to_string();
                self.endpoint = endpoint
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(ToOwned::to_owned)
                    .unwrap_or_else(|| {
                        if provider_changed || self.endpoint.is_empty() {
                            default_ep
                        } else {
                            self.endpoint.clone()
                        }
                    });
                self.model = model
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(ToOwned::to_owned)
                    .unwrap_or_else(|| {
                        if provider_changed || self.model.is_empty() {
                            default_model
                        } else {
                            self.model.clone()
                        }
                    });
            }
            "openai" => {
                let default_ep = DEFAULT_OPENAI_ENDPOINT.to_string();
                let default_model = DEFAULT_OPENAI_MODEL.to_string();
                self.endpoint = endpoint
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(ToOwned::to_owned)
                    .unwrap_or_else(|| {
                        if provider_changed || self.endpoint.is_empty() {
                            default_ep
                        } else {
                            self.endpoint.clone()
                        }
                    });
                self.model = model
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(ToOwned::to_owned)
                    .unwrap_or_else(|| {
                        if provider_changed || self.model.is_empty() {
                            default_model
                        } else {
                            self.model.clone()
                        }
                    });
            }
            "ollama" => {
                let default_ep = DEFAULT_OLLAMA_ENDPOINT.to_string();
                let default_model = DEFAULT_OLLAMA_MODEL.to_string();
                self.endpoint = endpoint
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(ToOwned::to_owned)
                    .unwrap_or_else(|| {
                        if provider_changed || self.endpoint.is_empty() {
                            default_ep
                        } else {
                            self.endpoint.clone()
                        }
                    });
                self.model = model
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(ToOwned::to_owned)
                    .unwrap_or_else(|| {
                        if provider_changed || self.model.is_empty() {
                            default_model
                        } else {
                            self.model.clone()
                        }
                    });
            }
            _ => {
                self.endpoint.clear();
                self.model = "heuristic-v1".to_string();
            }
        }

        if let Some(k) = api_key {
            let trimmed = k.trim();
            if !trimmed.is_empty() {
                self.api_key = trimmed.to_string();
            }
        }
    }

    /// Returns a public JSON status object that NEVER includes `api_key`.
    pub fn status_json(&self) -> JsonValue {
        let mut m = BTreeMap::new();
        m.insert("provider".to_string(), JsonValue::Str(self.provider.clone()));
        m.insert("model".to_string(), JsonValue::Str(self.model.clone()));
        m.insert("endpoint".to_string(), JsonValue::Str(self.endpoint.clone()));
        m.insert(
            "has_key".to_string(),
            JsonValue::Bool(!self.api_key.is_empty()),
        );
        JsonValue::Object(m)
    }
}

struct TempFileGuard(PathBuf);

impl Drop for TempFileGuard {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.0);
    }
}

fn extract_port_number(text: &str) -> Option<u16> {
    for token in text.split(|c: char| !c.is_ascii_digit()) {
        if token.is_empty() {
            continue;
        }
        if let Ok(port) = token.parse::<u16>() {
            if port >= 1 && port != 0 {
                return Some(port);
            }
        }
    }
    None
}

fn extract_find_keyword(goal: &str) -> Option<String> {
    let lower = goal.to_ascii_lowercase();
    for marker in ["find ", "search ", "locate "] {
        if let Some(idx) = lower.find(marker) {
            let rest = goal[idx + marker.len()..].trim();
            let kw = rest
                .split_whitespace()
                .next()
                .unwrap_or("")
                .trim_matches(|c: char| !c.is_alphanumeric() && c != '_' && c != '-' && c != '.');
            if !kw.is_empty() {
                return Some(kw.to_string());
            }
        }
    }
    None
}

/// Offline heuristic synthesizer that grounds cards in the live `MachineSnapshot`.
pub fn synthesize_local(goal: &str, snap: &MachineSnapshot) -> MorphCard {
    let lower = goal.to_ascii_lowercase();
    let goal_trimmed = goal.trim();

    // 1. Port / HTTP monitor / latency watcher goals.
    if lower.contains("port")
        || lower.contains("watch")
        || lower.contains("monitor")
        || lower.contains("latency")
        || lower.contains("endpoint")
        || lower.contains("server")
        || lower.contains("http")
        || lower.contains("health") && extract_port_number(goal_trimmed).is_some()
    {
        let port = extract_port_number(goal_trimmed)
            .or_else(|| snap.ports.first().map(|p| p.port))
            .unwrap_or(7777);
        let proc_name = snap
            .ports
            .iter()
            .find(|p| p.port == port)
            .map(|p| p.process.as_str())
            .unwrap_or("localhost");
        return MorphCard {
            id: String::new(),
            kind: "monitor".to_string(),
            title: format!("Live Monitor :{port}"),
            subtitle: format!("{proc_name} · 127.0.0.1:{port} · auto-polling every 2.5s"),
            target: port.to_string(),
            actions: vec![
                MorphAction {
                    label: "Probe GET /".to_string(),
                    command: format!("probe {port} /"),
                    mutating: false,
                },
                MorphAction {
                    label: "Probe /api/sense".to_string(),
                    command: format!("probe {port} /api/sense"),
                    mutating: false,
                },
                MorphAction {
                    label: "Probe /api/state".to_string(),
                    command: format!("probe {port} /api/state"),
                    mutating: false,
                },
                MorphAction {
                    label: "Check Headers".to_string(),
                    command: format!("probe {port} / HEAD"),
                    mutating: false,
                },
            ],
            live_output: format!("Synthesized for \"{goal_trimmed}\". Live polling armed."),
            source: "local-synth".to_string(),
            poll_ms: 2500,
            poll_command: format!("probe {port} /"),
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
    }

    // 2. Window / focus / workspace switcher goals.
    if lower.contains("window")
        || lower.contains("focus")
        || lower.contains("workspace")
        || lower.contains("switch")
        || lower.contains("layout")
    {
        let matched = snap.windows.iter().find(|w| {
            let app = w.app_id.to_ascii_lowercase();
            let title = w.title.to_ascii_lowercase();
            (!app.is_empty() && lower.contains(&app))
                || (!title.is_empty()
                    && goal_trimmed
                        .split_whitespace()
                        .any(|tok| tok.len() >= 3 && title.contains(&tok.to_ascii_lowercase())))
        });

        let mut actions = Vec::new();
        let (title, target) = if let Some(w) = matched {
            actions.push(MorphAction {
                label: format!("Focus {}", w.app_id),
                command: format!("focus {}", w.id),
                mutating: false,
            });
            actions.push(MorphAction {
                label: "Workspace 1".to_string(),
                command: "workspace 1".to_string(),
                mutating: false,
            });
            actions.push(MorphAction {
                label: "Workspace 2".to_string(),
                command: "workspace 2".to_string(),
                mutating: false,
            });
            actions.push(MorphAction {
                label: "Close Window".to_string(),
                command: format!("close {}", w.id),
                mutating: true,
            });
            (format!("Window Macro: {}", w.app_id), w.id.to_string())
        } else {
            for w in snap.windows.iter().take(4) {
                actions.push(MorphAction {
                    label: format!("Focus {} (#{})", w.app_id, w.id),
                    command: format!("focus {}", w.id),
                    mutating: false,
                });
            }
            for ws in snap.workspaces.iter().take(3) {
                actions.push(MorphAction {
                    label: format!("WS {}", ws.idx),
                    command: format!("workspace {}", ws.idx),
                    mutating: false,
                });
            }
            if actions.is_empty() {
                actions.push(MorphAction {
                    label: "Workspace 1".to_string(),
                    command: "workspace 1".to_string(),
                    mutating: false,
                });
            }
            ("Desktop Focus Macro".to_string(), "niri".to_string())
        };

        return MorphCard {
            id: String::new(),
            kind: "window".to_string(),
            title,
            subtitle: format!("Niri desktop switcher · {} open windows", snap.windows.len()),
            target,
            actions,
            live_output: format!("Synthesized for \"{goal_trimmed}\"."),
            source: "local-synth".to_string(),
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
    }

    // 3. Repo / git / cargo / find goals.
    if lower.contains("git")
        || lower.contains("repo")
        || lower.contains("branch")
        || lower.contains("diff")
        || lower.contains("commit")
        || lower.contains("cargo")
        || lower.contains("test")
        || lower.contains("find")
        || lower.contains("search")
        || lower.contains("file")
    {
        let mut actions = vec![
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
        ];
        if let Some(kw) = extract_find_keyword(goal_trimmed) {
            actions.push(MorphAction {
                label: format!("Find '{kw}'"),
                command: format!("find {kw}"),
                mutating: false,
            });
        }
        actions.push(MorphAction {
            label: "Cargo Check".to_string(),
            command: "shell cargo check --workspace".to_string(),
            mutating: true,
        });
        return MorphCard {
            id: String::new(),
            kind: "repo".to_string(),
            title: format!("Repo Tool · {}", snap.repo.branch),
            subtitle: format!("{} ({} changed)", snap.repo.root, snap.repo.dirty_count),
            target: snap.repo.root.clone(),
            actions,
            live_output: format!("Synthesized for \"{goal_trimmed}\"."),
            source: "local-synth".to_string(),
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
    }

    // 4. System / CPU / memory / disk / uptime goals.
    if lower.contains("sys")
        || lower.contains("cpu")
        || lower.contains("mem")
        || lower.contains("ram")
        || lower.contains("disk")
        || lower.contains("uptime")
        || lower.contains("health")
        || lower.contains("stat")
    {
        let mut actions = vec![
            MorphAction {
                label: "Uptime & Load".to_string(),
                command: "shell uptime".to_string(),
                mutating: true,
            },
            MorphAction {
                label: "Memory (free -h)".to_string(),
                command: "shell free -h".to_string(),
                mutating: true,
            },
            MorphAction {
                label: "Disk (df -h /)".to_string(),
                command: "shell df -h /".to_string(),
                mutating: true,
            },
        ];
        if let Some(p) = snap.ports.first() {
            actions.push(MorphAction {
                label: format!("Probe :{}", p.port),
                command: format!("probe {} /", p.port),
                mutating: false,
            });
        }
        return MorphCard {
            id: String::new(),
            kind: "system".to_string(),
            title: format!("System Pulse · {}", snap.hostname),
            subtitle: format!("{} · {} ports open", snap.desktop, snap.ports.len()),
            target: snap.hostname.clone(),
            actions,
            live_output: format!("Synthesized for \"{goal_trimmed}\". Gated readouts ready."),
            source: "local-synth".to_string(),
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
    }

    // 5. Generic tailored fallback card.
    MorphCard {
        id: String::new(),
        kind: "custom".to_string(),
        title: if goal_trimmed.chars().count() > 36 {
            let cut: String = goal_trimmed.chars().take(36).collect();
            format!("{cut}...")
        } else {
            goal_trimmed.to_string()
        },
        subtitle: format!("Local goal card · {} ({})", snap.repo.branch, snap.desktop),
        target: goal_trimmed.to_string(),
        actions: vec![
            MorphAction {
                label: "Git Status".to_string(),
                command: "git-status".to_string(),
                mutating: false,
            },
            MorphAction {
                label: "Run as Shell (gated)".to_string(),
                command: format!("shell {goal_trimmed}"),
                mutating: true,
            },
        ],
        live_output: format!(
            "No live LLM connected — built a local card for \"{goal_trimmed}\". Add Gemini/OpenAI/Ollama in the BRAIN bar for full synthesis."
        ),
        source: "local-synth".to_string(),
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

/// Strips optional markdown code fences and returns the first balanced JSON object slice.
pub fn extract_json_object(raw: &str) -> Option<&str> {
    let mut s = raw.trim();
    if let Some(rest) = s.strip_prefix("```") {
        let after_lang = match rest.find('\n') {
            Some(idx) => &rest[idx + 1..],
            None => rest,
        };
        if let Some(end) = after_lang.rfind("```") {
            s = after_lang[..end].trim();
        } else {
            s = after_lang.trim();
        }
    }
    let start = s.find('{')?;
    let mut depth = 0usize;
    let mut in_str = false;
    let mut escape = false;
    for (offset, ch) in s[start..].char_indices() {
        if in_str {
            if escape {
                escape = false;
            } else if ch == '\\' {
                escape = true;
            } else if ch == '"' {
                in_str = false;
            }
            continue;
        }
        match ch {
            '"' => in_str = true,
            '{' => depth += 1,
            '}' => {
                depth = depth.saturating_sub(1);
                if depth == 0 {
                    return Some(&s[start..start + offset + 1]);
                }
            }
            _ => {}
        }
    }
    None
}

pub fn parse_synthesized_card_json(raw: &str, source: &str) -> Result<MorphCard, String> {
    let json_slice = extract_json_object(raw)
        .ok_or_else(|| "LLM response did not contain a JSON object".to_string())?;
    let val = json::parse(json_slice).map_err(|e| format!("invalid card JSON: {e}"))?;

    let kind = val
        .get("kind")
        .and_then(JsonValue::as_str)
        .unwrap_or("custom")
        .to_string();
    let title = val
        .get("title")
        .and_then(JsonValue::as_str)
        .filter(|s| !s.trim().is_empty())
        .unwrap_or("Synthesized Tool")
        .to_string();
    let subtitle = val
        .get("subtitle")
        .and_then(JsonValue::as_str)
        .unwrap_or("AI-generated Morph card")
        .to_string();
    let target = val
        .get("target")
        .and_then(JsonValue::as_str)
        .unwrap_or("")
        .to_string();
    let poll_ms = val.get("poll_ms").and_then(JsonValue::as_u64).unwrap_or(0);
    let poll_command = val
        .get("poll_command")
        .and_then(JsonValue::as_str)
        .unwrap_or("")
        .trim()
        .to_string();

    let mut actions = Vec::new();
    if let Some(JsonValue::Array(items)) = val.get("actions") {
        for item in items.iter().take(6) {
            let label = item
                .get("label")
                .and_then(JsonValue::as_str)
                .unwrap_or("Run")
                .to_string();
            let command = item
                .get("command")
                .and_then(JsonValue::as_str)
                .unwrap_or("")
                .trim()
                .to_string();
            if command.is_empty() {
                continue;
            }
            let mutating = item
                .get("mutating")
                .and_then(JsonValue::as_bool)
                .unwrap_or(true);
            actions.push(MorphAction {
                label,
                command,
                mutating,
            });
        }
    }
    if actions.is_empty() {
        return Err("LLM card JSON contained no valid actions".to_string());
    }

    Ok(MorphCard {
        id: String::new(),
        kind,
        title,
        subtitle,
        target,
        actions,
        live_output: format!("Synthesized by {source}. Ready."),
        source: source.to_string(),
        poll_ms,
        poll_command,
        runes: Vec::new(),
        echo_path: String::new(),
            frozen_pid: 0,
            snap_baseline: String::new(),
            heal_command: String::new(),
            fail_streak: 0,
            heal_count: 0,
            pulse_ms: 0,
            pulse_command: String::new(),
    })
}

fn build_prompt(goal: &str, snap: &MachineSnapshot) -> (String, String) {
    let system = r#"You are the Liquid Synthesizer for Aegis Morph, a Linux/Niri desktop HUD.
Given a user goal and live desktop snapshot, output ONLY a single JSON object matching this schema (no markdown commentary):
{
  "kind": "monitor|window|repo|system|custom",
  "title": "Short card title",
  "subtitle": "Concise subtitle",
  "target": "port, window id, path, or host",
  "poll_ms": 0 or >= 1000 (use 2500 for live endpoint/port watchers),
  "poll_command": "" or a read-only command ("probe <port> /" etc.),
  "actions": [
    {"label": "Button label", "command": "<cmd>", "mutating": false}
  ]
}
Allowed command grammar:
- focus <window_id>
- workspace <idx>
- close <window_id> (mutating: true)
- probe <port> [path] [GET|HEAD]
- git-status | git-diff | git-log
- find <pattern>
- shell <safe_cmd> (mutating: true; never emit rm -rf, sudo, mkfs, dd, shutdown, reboot)
Prefer read-only commands whenever possible and return 2 to 5 useful actions."#;

    let mut wins = String::new();
    for w in snap.windows.iter().take(12) {
        wins.push_str(&format!(
            "- id={} app={} ws={} title=\"{}\"\n",
            w.id, w.app_id, w.workspace_id, w.title
        ));
    }
    let mut ports = String::new();
    for p in snap.ports.iter().take(12) {
        ports.push_str(&format!(
            "- port={} process={} addr={} pid={}\n",
            p.port, p.process, p.addr, p.pid
        ));
    }
    let user = format!(
        "Goal: {goal}\n\nDesktop: {} on {}\nRepo: {} (branch={}, dirty={})\nLimbs: {}\nOpen Windows:\n{}Listening Ports:\n{}",
        snap.desktop,
        snap.hostname,
        snap.repo.root,
        snap.repo.branch,
        snap.repo.dirty_count,
        snap.limbs.join(", "),
        if wins.is_empty() { "(none)\n" } else { &wins },
        if ports.is_empty() { "(none)\n" } else { &ports },
    );
    (system.to_string(), user)
}

fn build_provider_request(cfg: &LlmConfig, system: &str, user: &str) -> Result<(String, Vec<String>, String), String> {
    match cfg.provider.as_str() {
        "gemini" => {
            if cfg.api_key.is_empty() {
                return Err("GEMINI_API_KEY is missing".to_string());
            }
            let url = format!(
                "{}/{}:generateContent",
                cfg.endpoint.trim_end_matches('/'),
                cfg.model.trim()
            );
            let mut sys_part = BTreeMap::new();
            sys_part.insert("text".to_string(), JsonValue::Str(system.to_string()));
            let mut sys_inst = BTreeMap::new();
            sys_inst.insert(
                "parts".to_string(),
                JsonValue::Array(vec![JsonValue::Object(sys_part)]),
            );

            let mut user_part = BTreeMap::new();
            user_part.insert("text".to_string(), JsonValue::Str(user.to_string()));
            let mut content = BTreeMap::new();
            content.insert("role".to_string(), JsonValue::Str("user".to_string()));
            content.insert(
                "parts".to_string(),
                JsonValue::Array(vec![JsonValue::Object(user_part)]),
            );

            let mut gen_cfg = BTreeMap::new();
            gen_cfg.insert(
                "responseMimeType".to_string(),
                JsonValue::Str("application/json".to_string()),
            );

            let mut root = BTreeMap::new();
            root.insert("system_instruction".to_string(), JsonValue::Object(sys_inst));
            root.insert(
                "contents".to_string(),
                JsonValue::Array(vec![JsonValue::Object(content)]),
            );
            root.insert("generationConfig".to_string(), JsonValue::Object(gen_cfg));

            let headers = vec![
                "Content-Type: application/json".to_string(),
                format!("x-goog-api-key: {}", cfg.api_key),
            ];
            Ok((url, headers, JsonValue::Object(root).to_json_string()))
        }
        "openai" => {
            if cfg.api_key.is_empty() {
                return Err("OPENAI_API_KEY is missing".to_string());
            }
            let mut sys_msg = BTreeMap::new();
            sys_msg.insert("role".to_string(), JsonValue::Str("system".to_string()));
            sys_msg.insert("content".to_string(), JsonValue::Str(system.to_string()));

            let mut usr_msg = BTreeMap::new();
            usr_msg.insert("role".to_string(), JsonValue::Str("user".to_string()));
            usr_msg.insert("content".to_string(), JsonValue::Str(user.to_string()));

            let mut root = BTreeMap::new();
            root.insert("model".to_string(), JsonValue::Str(cfg.model.clone()));
            root.insert(
                "messages".to_string(),
                JsonValue::Array(vec![JsonValue::Object(sys_msg), JsonValue::Object(usr_msg)]),
            );
            let mut resp_fmt = BTreeMap::new();
            resp_fmt.insert("type".to_string(), JsonValue::Str("json_object".to_string()));
            root.insert("response_format".to_string(), JsonValue::Object(resp_fmt));

            let headers = vec![
                "Content-Type: application/json".to_string(),
                format!("Authorization: Bearer {}", cfg.api_key),
            ];
            Ok((
                cfg.endpoint.clone(),
                headers,
                JsonValue::Object(root).to_json_string(),
            ))
        }
        "ollama" => {
            let mut sys_msg = BTreeMap::new();
            sys_msg.insert("role".to_string(), JsonValue::Str("system".to_string()));
            sys_msg.insert("content".to_string(), JsonValue::Str(system.to_string()));

            let mut usr_msg = BTreeMap::new();
            usr_msg.insert("role".to_string(), JsonValue::Str("user".to_string()));
            usr_msg.insert("content".to_string(), JsonValue::Str(user.to_string()));

            let mut root = BTreeMap::new();
            root.insert("model".to_string(), JsonValue::Str(cfg.model.clone()));
            root.insert("stream".to_string(), JsonValue::Bool(false));
            root.insert("format".to_string(), JsonValue::Str("json".to_string()));
            root.insert(
                "messages".to_string(),
                JsonValue::Array(vec![JsonValue::Object(sys_msg), JsonValue::Object(usr_msg)]),
            );

            let headers = vec!["Content-Type: application/json".to_string()];
            Ok((
                cfg.endpoint.clone(),
                headers,
                JsonValue::Object(root).to_json_string(),
            ))
        }
        other => Err(format!("unsupported provider '{other}'")),
    }
}

fn extract_provider_text(provider: &str, raw_body: &str) -> Result<String, String> {
    let val = json::parse(raw_body).map_err(|e| format!("invalid provider JSON: {e}"))?;
    match provider {
        "gemini" => val
            .get("candidates")
            .and_then(|c| match c {
                JsonValue::Array(a) => a.first(),
                _ => None,
            })
            .and_then(|c| c.get("content"))
            .and_then(|c| c.get("parts"))
            .and_then(|p| match p {
                JsonValue::Array(a) => a.first(),
                _ => None,
            })
            .and_then(|p| p.get("text"))
            .and_then(JsonValue::as_str)
            .map(ToOwned::to_owned)
            .ok_or_else(|| "missing Gemini candidates[0].content.parts[0].text".to_string()),
        "openai" => val
            .get("choices")
            .and_then(|c| match c {
                JsonValue::Array(a) => a.first(),
                _ => None,
            })
            .and_then(|c| c.get("message"))
            .and_then(|m| m.get("content"))
            .and_then(JsonValue::as_str)
            .map(ToOwned::to_owned)
            .ok_or_else(|| "missing OpenAI choices[0].message.content".to_string()),
        "ollama" => val
            .get("message")
            .and_then(|m| m.get("content"))
            .and_then(JsonValue::as_str)
            .map(ToOwned::to_owned)
            .ok_or_else(|| "missing Ollama message.content".to_string()),
        _ => Err("unsupported provider".to_string()),
    }
}

pub fn synthesize_with_llm(
    goal: &str,
    snap: &MachineSnapshot,
    cfg: &LlmConfig,
) -> Result<MorphCard, String> {
    let (system, user) = build_prompt(goal, snap);
    let (url, headers, body) = build_provider_request(cfg, &system, &user)?;

    // Write auth headers & URL to a 0600 temp curl config file (removed on drop)
    // so keys never appear in process argv (`ps`).
    let nonce = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let cfg_path = env::temp_dir().join(format!("aegis-hud-curl-{}-{nonce}.cfg", std::process::id()));
    {
        let mut f = OpenOptions::new()
            .create_new(true)
            .write(true)
            .mode(0o600)
            .open(&cfg_path)
            .map_err(|e| format!("create temp curl config: {e}"))?;
        let escaped_url = url.replace('\\', "\\\\").replace('"', "\\\"");
        writeln!(f, "url = \"{escaped_url}\"").map_err(|e| format!("write curl cfg: {e}"))?;
        for h in &headers {
            let escaped_h = h.replace('\\', "\\\\").replace('"', "\\\"");
            writeln!(f, "header = \"{escaped_h}\"").map_err(|e| format!("write curl cfg: {e}"))?;
        }
        f.flush().map_err(|e| format!("flush curl cfg: {e}"))?;
    }
    let _guard = TempFileGuard(cfg_path.clone());

    let mut child = Command::new("curl")
        .args([
            "--silent",
            "--show-error",
            "--max-time",
            "25",
            "--fail-with-body",
            "--config",
        ])
        .arg(&cfg_path)
        .args(["--data-binary", "@-"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| format!("spawn curl: {e}"))?;

    if let Some(mut stdin) = child.stdin.take() {
        stdin
            .write_all(body.as_bytes())
            .map_err(|e| format!("write curl stdin: {e}"))?;
    }

    let out = child
        .wait_with_output()
        .map_err(|e| format!("wait curl: {e}"))?;
    if !out.status.success() {
        let stderr = String::from_utf8_lossy(&out.stderr);
        let stdout = String::from_utf8_lossy(&out.stdout);
        let detail = if !stderr.trim().is_empty() {
            stderr.trim()
        } else {
            stdout.trim()
        };
        let short: String = detail.chars().take(240).collect();
        return Err(format!("LLM request failed: {short}"));
    }

    let resp_text = String::from_utf8_lossy(&out.stdout);
    let content = extract_provider_text(&cfg.provider, &resp_text)?;
    let source = format!("ai-{}", cfg.provider);
    parse_synthesized_card_json(&content, &source)
}

pub fn diagnose_error(
    card: &MorphCard,
    snap: &MachineSnapshot,
    cfg: &LlmConfig,
) -> (String, Option<MorphAction>) {
    if cfg.provider != "local" {
        if let Ok(res) = diagnose_with_llm(card, snap, cfg) {
            return res;
        }
    }
    diagnose_local(card, snap)
}

fn diagnose_local(card: &MorphCard, snap: &MachineSnapshot) -> (String, Option<MorphAction>) {
    let lower = card.live_output.to_ascii_lowercase();
    if lower.contains("blocked_by_shield_rune") {
        return (
            "Shield rune is locking mutating actions on this card. Remove the Guard rune to mutate, or run a read-only check.".to_string(),
            Some(MorphAction {
                label: "Git Status (safe)".to_string(),
                command: "git-status".to_string(),
                mutating: false,
            }),
        );
    }
    if lower.contains("paused_by_aegis_spine") {
        return (
            "Aegis Spine is currently PAUSED. Resume it to allow mutating actions.".to_string(),
            Some(MorphAction {
                label: "Resume Spine".to_string(),
                command: "resume".to_string(),
                mutating: false,
            }),
        );
    }
    if lower.contains("connection refused")
        || lower.contains("connect_failed")
        || lower.contains("io_error")
    {
        return (
            "Local endpoint refused connection — verify which ports are currently listening.".to_string(),
            Some(MorphAction {
                label: "Check Open Ports".to_string(),
                command: "shell ss -tlnp".to_string(),
                mutating: true,
            }),
        );
    }
    if lower.contains("error[e") || lower.contains("exit_") || lower.contains("panic") {
        return (
            "Detected a build/runtime failure. Inspect recent changes or re-run cargo check.".to_string(),
            Some(MorphAction {
                label: "Git Diff".to_string(),
                command: "git-diff".to_string(),
                mutating: false,
            }),
        );
    }
    let hint = if !snap.ports.is_empty() {
        Some(MorphAction {
            label: format!("Probe :{}", snap.ports[0].port),
            command: format!("probe {} /", snap.ports[0].port),
            mutating: false,
        })
    } else {
        Some(MorphAction {
            label: "Git Status".to_string(),
            command: "git-status".to_string(),
            mutating: false,
        })
    };
    (
        format!(
            "No fatal pattern matched on '{}'. Check live status or connect an LLM in BRAIN for deeper diagnosis.",
            card.title
        ),
        hint,
    )
}

fn diagnose_with_llm(
    card: &MorphCard,
    snap: &MachineSnapshot,
    cfg: &LlmConfig,
) -> Result<(String, Option<MorphAction>), String> {
    let system = "You are a concise Linux diagnostic assistant for Aegis Morph. Output ONLY JSON: {\"diagnosis\":\"short explanation\",\"label\":\"Fix button\",\"command\":\"<safe cmd>\",\"mutating\":true}. Allowed commands: focus <id>, workspace <idx>, probe <port> [path], git-status, git-diff, git-log, find <pat>, shell <safe_cmd>, resume. Never emit rm -rf, sudo, mkfs, dd, shutdown, or reboot.";
    let user = format!(
        "Card: {} (kind={}, target={})\nBranch: {}\nRecent Output:\n{}",
        card.title,
        card.kind,
        card.target,
        snap.repo.branch,
        card.live_output.chars().take(800).collect::<String>()
    );
    let (url, headers, body) = build_provider_request(cfg, system, &user)?;
    let nonce = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let cfg_path =
        env::temp_dir().join(format!("aegis-hud-fix-{}-{nonce}.cfg", std::process::id()));
    {
        let mut f = OpenOptions::new()
            .create_new(true)
            .write(true)
            .mode(0o600)
            .open(&cfg_path)
            .map_err(|e| format!("create temp cfg: {e}"))?;
        writeln!(
            f,
            "url = \"{}\"",
            url.replace('\\', "\\\\").replace('"', "\\\"")
        )
        .map_err(|e| format!("write cfg: {e}"))?;
        for h in &headers {
            writeln!(
                f,
                "header = \"{}\"",
                h.replace('\\', "\\\\").replace('"', "\\\"")
            )
            .map_err(|e| format!("write cfg: {e}"))?;
        }
        f.flush().map_err(|e| format!("flush cfg: {e}"))?;
    }
    let _guard = TempFileGuard(cfg_path.clone());
    let mut child = Command::new("curl")
        .args([
            "--silent",
            "--show-error",
            "--max-time",
            "20",
            "--fail-with-body",
            "--config",
        ])
        .arg(&cfg_path)
        .args(["--data-binary", "@-"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| format!("spawn curl: {e}"))?;
    if let Some(mut stdin) = child.stdin.take() {
        stdin
            .write_all(body.as_bytes())
            .map_err(|e| format!("write stdin: {e}"))?;
    }
    let out = child
        .wait_with_output()
        .map_err(|e| format!("wait curl: {e}"))?;
    if !out.status.success() {
        return Err("LLM diagnosis request failed".to_string());
    }
    let text = extract_provider_text(&cfg.provider, &String::from_utf8_lossy(&out.stdout))?;
    let slice = extract_json_object(&text).ok_or_else(|| "no JSON in diagnosis".to_string())?;
    let val = json::parse(slice).map_err(|e| format!("bad diagnosis JSON: {e}"))?;
    let diagnosis = val
        .get("diagnosis")
        .and_then(JsonValue::as_str)
        .unwrap_or("Review card output.")
        .to_string();
    let cmd = val
        .get("command")
        .and_then(JsonValue::as_str)
        .unwrap_or("")
        .trim()
        .to_string();
    let action = if !cmd.is_empty() && crate::contains_dangerous_pattern(&cmd).is_none() {
        let lower = cmd.to_ascii_lowercase();
        let mutating = lower.starts_with("shell ")
            || lower.starts_with("close ")
            || val
                .get("mutating")
                .and_then(JsonValue::as_bool)
                .unwrap_or(true);
        let label = val
            .get("label")
            .and_then(JsonValue::as_str)
            .unwrap_or("Suggested Fix")
            .to_string();
        Some(MorphAction {
            label,
            command: cmd,
            mutating,
        })
    } else {
        None
    };
    Ok((diagnosis, action))
}

pub fn synthesize_morph(
    goal: &str,
    snap: &MachineSnapshot,
    cfg: &LlmConfig,
) -> (MorphCard, Option<String>) {
    if cfg.provider == "local" {
        return (synthesize_local(goal, snap), None);
    }
    match synthesize_with_llm(goal, snap, cfg) {
        Ok(card) => (card, None),
        Err(err) => {
            let fallback = synthesize_local(goal, snap);
            (
                fallback,
                Some(format!("{} failed ({err}) — fell back to local-synth.", cfg.provider)),
            )
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sense::{PortInfo, RepoSnapshot, WindowInfo, WorkspaceInfo};

    fn sample_snapshot() -> MachineSnapshot {
        MachineSnapshot {
            hostname: "devbox".to_string(),
            desktop: "niri".to_string(),
            windows: vec![
                WindowInfo {
                    id: 42,
                    app_id: "kitty".to_string(),
                    title: "cargo".to_string(),
                    pid: 100,
                    workspace_id: 1,
                    is_focused: true,
                },
                WindowInfo {
                    id: 7,
                    app_id: "firefox".to_string(),
                    title: "Docs".to_string(),
                    pid: 200,
                    workspace_id: 2,
                    is_focused: false,
                },
            ],
            workspaces: vec![WorkspaceInfo {
                id: 1,
                idx: 1,
                is_active: true,
                is_focused: true,
            }],
            ports: vec![PortInfo {
                port: 8787,
                addr: "127.0.0.1".to_string(),
                process: "aegis-studio".to_string(),
                pid: 300,
            }],
            repo: RepoSnapshot {
                root: "/home/dev/aegis-0".to_string(),
                branch: "main".to_string(),
                dirty_count: 2,
                recent_files: vec!["README.md".to_string()],
            },
            limbs: vec!["niri".to_string(), "git".to_string(), "cargo".to_string()],
        }
    }

    #[test]
    fn extract_json_object_handles_markdown_fences() {
        let raw = "Sure! Here is your card:\n```json\n{\"title\":\"Watch :8787\",\"actions\":[{\"label\":\"Probe\",\"command\":\"probe 8787 /\"}]}\n```\nDone.";
        let slice = extract_json_object(raw).expect("json object");
        assert!(slice.starts_with('{') && slice.ends_with('}'));
        assert!(slice.contains("Watch :8787"));
    }

    #[test]
    fn local_synthesizer_builds_live_port_monitor_and_window_macro() {
        let snap = sample_snapshot();
        let mon = synthesize_local("watch port 7777 latency", &snap);
        assert_eq!(mon.source, "local-synth");
        assert_eq!(mon.kind, "monitor");
        assert_eq!(mon.target, "7777");
        assert!(mon.poll_ms >= 1000);
        assert_eq!(mon.poll_command, "probe 7777 /");

        let win = synthesize_local("focus kitty window", &snap);
        assert_eq!(win.kind, "window");
        assert_eq!(win.target, "42");
        assert!(win.actions.iter().any(|a| a.command == "focus 42"));
    }

    #[test]
    fn brain_status_json_never_leaks_api_key() {
        let mut cfg = LlmConfig::local();
        cfg.update("gemini", Some("gemini-2.5-flash"), None, Some("SUPER_SECRET_KEY"));
        let status = cfg.status_json().to_json_string();
        assert!(status.contains("\"provider\":\"gemini\""));
        assert!(status.contains("\"has_key\":true"));
        assert!(!status.contains("SUPER_SECRET_KEY"));
    }
}
