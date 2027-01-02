use std::collections::BTreeMap;
use std::env;
use std::fs;
use std::path::Path;
use std::process::Command;

use aegis_bridge::json::{self, JsonValue};

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WindowInfo {
    pub id: u64,
    pub app_id: String,
    pub title: String,
    pub pid: u64,
    pub workspace_id: u64,
    pub is_focused: bool,
}

impl WindowInfo {
    pub fn to_json(&self) -> JsonValue {
        let mut m = BTreeMap::new();
        m.insert("id".to_string(), JsonValue::Int(self.id as i64));
        m.insert("app_id".to_string(), JsonValue::Str(self.app_id.clone()));
        m.insert("title".to_string(), JsonValue::Str(self.title.clone()));
        m.insert("pid".to_string(), JsonValue::Int(self.pid as i64));
        m.insert(
            "workspace_id".to_string(),
            JsonValue::Int(self.workspace_id as i64),
        );
        m.insert("is_focused".to_string(), JsonValue::Bool(self.is_focused));
        JsonValue::Object(m)
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WorkspaceInfo {
    pub id: u64,
    pub idx: u64,
    pub is_active: bool,
    pub is_focused: bool,
}

impl WorkspaceInfo {
    pub fn to_json(&self) -> JsonValue {
        let mut m = BTreeMap::new();
        m.insert("id".to_string(), JsonValue::Int(self.id as i64));
        m.insert("idx".to_string(), JsonValue::Int(self.idx as i64));
        m.insert("is_active".to_string(), JsonValue::Bool(self.is_active));
        m.insert("is_focused".to_string(), JsonValue::Bool(self.is_focused));
        JsonValue::Object(m)
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PortInfo {
    pub port: u16,
    pub addr: String,
    pub process: String,
    pub pid: u32,
}

impl PortInfo {
    pub fn to_json(&self) -> JsonValue {
        let mut m = BTreeMap::new();
        m.insert("port".to_string(), JsonValue::Int(self.port as i64));
        m.insert("addr".to_string(), JsonValue::Str(self.addr.clone()));
        m.insert("process".to_string(), JsonValue::Str(self.process.clone()));
        m.insert("pid".to_string(), JsonValue::Int(self.pid as i64));
        JsonValue::Object(m)
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RepoSnapshot {
    pub root: String,
    pub branch: String,
    pub dirty_count: usize,
    pub recent_files: Vec<String>,
}

impl RepoSnapshot {
    pub fn to_json(&self) -> JsonValue {
        let mut m = BTreeMap::new();
        m.insert("root".to_string(), JsonValue::Str(self.root.clone()));
        m.insert("branch".to_string(), JsonValue::Str(self.branch.clone()));
        m.insert(
            "dirty_count".to_string(),
            JsonValue::Int(self.dirty_count as i64),
        );
        m.insert(
            "recent_files".to_string(),
            JsonValue::Array(
                self.recent_files
                    .iter()
                    .map(|f| JsonValue::Str(f.clone()))
                    .collect(),
            ),
        );
        JsonValue::Object(m)
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MachineSnapshot {
    pub hostname: String,
    pub desktop: String,
    pub windows: Vec<WindowInfo>,
    pub workspaces: Vec<WorkspaceInfo>,
    pub ports: Vec<PortInfo>,
    pub repo: RepoSnapshot,
    pub limbs: Vec<String>,
}

impl MachineSnapshot {
    pub fn to_json(&self) -> JsonValue {
        let mut m = BTreeMap::new();
        m.insert(
            "hostname".to_string(),
            JsonValue::Str(self.hostname.clone()),
        );
        m.insert("desktop".to_string(), JsonValue::Str(self.desktop.clone()));
        m.insert(
            "windows".to_string(),
            JsonValue::Array(self.windows.iter().map(WindowInfo::to_json).collect()),
        );
        m.insert(
            "workspaces".to_string(),
            JsonValue::Array(self.workspaces.iter().map(WorkspaceInfo::to_json).collect()),
        );
        m.insert(
            "ports".to_string(),
            JsonValue::Array(self.ports.iter().map(PortInfo::to_json).collect()),
        );
        m.insert("repo".to_string(), self.repo.to_json());
        m.insert(
            "limbs".to_string(),
            JsonValue::Array(self.limbs.iter().map(|s| JsonValue::Str(s.clone())).collect()),
        );
        JsonValue::Object(m)
    }
}

pub fn parse_niri_windows_json(raw: &str) -> Vec<WindowInfo> {
    let Ok(JsonValue::Array(items)) = json::parse(raw.trim()) else {
        return Vec::new();
    };
    let mut out = Vec::with_capacity(items.len());
    for item in items {
        let Some(id) = item.get("id").and_then(JsonValue::as_u64) else {
            continue;
        };
        let app_id = item
            .get("app_id")
            .and_then(JsonValue::as_str)
            .unwrap_or("unknown")
            .to_string();
        let title = item
            .get("title")
            .and_then(JsonValue::as_str)
            .unwrap_or("")
            .to_string();
        let pid = item.get("pid").and_then(JsonValue::as_u64).unwrap_or(0);
        let workspace_id = item
            .get("workspace_id")
            .and_then(JsonValue::as_u64)
            .unwrap_or(0);
        let is_focused = item
            .get("is_focused")
            .and_then(JsonValue::as_bool)
            .unwrap_or(false);
        out.push(WindowInfo {
            id,
            app_id,
            title,
            pid,
            workspace_id,
            is_focused,
        });
    }
    out.sort_by_key(|w| (w.workspace_id, !w.is_focused, w.id));
    out
}

pub fn parse_niri_workspaces_json(raw: &str) -> Vec<WorkspaceInfo> {
    let Ok(JsonValue::Array(items)) = json::parse(raw.trim()) else {
        return Vec::new();
    };
    let mut out = Vec::with_capacity(items.len());
    for item in items {
        let Some(id) = item.get("id").and_then(JsonValue::as_u64) else {
            continue;
        };
        let idx = item.get("idx").and_then(JsonValue::as_u64).unwrap_or(id);
        let is_active = item
            .get("is_active")
            .and_then(JsonValue::as_bool)
            .unwrap_or(false);
        let is_focused = item
            .get("is_focused")
            .and_then(JsonValue::as_bool)
            .unwrap_or(false);
        out.push(WorkspaceInfo {
            id,
            idx,
            is_active,
            is_focused,
        });
    }
    out.sort_by_key(|ws| ws.idx);
    out
}

pub fn parse_ss_tlnp(raw: &str) -> Vec<PortInfo> {
    let mut out = Vec::new();
    for line in raw.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with("State") || !trimmed.starts_with("LISTEN") {
            continue;
        }
        let cols: Vec<&str> = trimmed.split_whitespace().collect();
        if cols.len() < 4 {
            continue;
        }
        let local = cols[3];
        let Some((addr, port_str)) = local.rsplit_once(':') else {
            continue;
        };
        let Ok(port) = port_str.parse::<u16>() else {
            continue;
        };
        let (process, pid) = if let Some(idx) = trimmed.find("users:((") {
            let rest = &trimmed[idx + 8..];
            let proc_name = rest
                .split('"')
                .nth(1)
                .unwrap_or("unknown")
                .to_string();
            let pid = rest
                .split("pid=")
                .nth(1)
                .and_then(|s| s.split(|c: char| !c.is_ascii_digit()).next())
                .and_then(|s| s.parse::<u32>().ok())
                .unwrap_or(0);
            (proc_name, pid)
        } else {
            ("system".to_string(), 0)
        };
        // Avoid duplicating exact (port, process) entries when bound on v4 + v6.
        if !out
            .iter()
            .any(|p: &PortInfo| p.port == port && p.process == process)
        {
            out.push(PortInfo {
                port,
                addr: addr.to_string(),
                process,
                pid,
            });
        }
    }
    out.sort_by_key(|p| p.port);
    out
}

fn run_capture(program: &str, args: &[&str]) -> Option<String> {
    let out = Command::new(program).args(args).output().ok()?;
    if !out.status.success() {
        return None;
    }
    String::from_utf8(out.stdout).ok()
}

pub fn sense_niri_windows() -> Vec<WindowInfo> {
    run_capture("niri", &["msg", "--json", "windows"])
        .map(|raw| parse_niri_windows_json(&raw))
        .unwrap_or_default()
}

pub fn sense_niri_workspaces() -> Vec<WorkspaceInfo> {
    run_capture("niri", &["msg", "--json", "workspaces"])
        .map(|raw| parse_niri_workspaces_json(&raw))
        .unwrap_or_default()
}

pub fn sense_listening_ports() -> Vec<PortInfo> {
    run_capture("ss", &["-tlnp"])
        .map(|raw| parse_ss_tlnp(&raw))
        .unwrap_or_default()
}

pub fn sense_workspace(dir: &Path) -> RepoSnapshot {
    let dir_str = dir.to_string_lossy().to_string();
    let branch = Command::new("git")
        .arg("-C")
        .arg(dir)
        .args(["rev-parse", "--abbrev-ref", "HEAD"])
        .output()
        .ok()
        .filter(|o| o.status.success())
        .and_then(|o| String::from_utf8(o.stdout).ok())
        .map(|s| s.trim().to_string())
        .unwrap_or_else(|| "no-git".to_string());

    let mut dirty_count = 0usize;
    let mut recent_files = Vec::new();
    if branch != "no-git" {
        if let Ok(o) = Command::new("git")
            .arg("-C")
            .arg(dir)
            .args(["status", "--short"])
            .output()
        {
            if o.status.success() {
                if let Ok(s) = String::from_utf8(o.stdout) {
                    for line in s.lines() {
                        if !line.trim().is_empty() {
                            dirty_count += 1;
                            if recent_files.len() < 12 {
                                recent_files.push(line.trim().to_string());
                            }
                        }
                    }
                }
            }
        }
    }

    if recent_files.is_empty() {
        if let Ok(entries) = fs::read_dir(dir) {
            for entry in entries.flatten() {
                if recent_files.len() >= 12 {
                    break;
                }
                if let Some(name) = entry.file_name().to_str() {
                    if !name.starts_with('.') {
                        recent_files.push(name.to_string());
                    }
                }
            }
            recent_files.sort();
        }
    }

    RepoSnapshot {
        root: dir_str,
        branch,
        dirty_count,
        recent_files,
    }
}

pub fn sense_limbs() -> Vec<String> {
    const CANDIDATES: &[&str] = &[
        "niri", "git", "cargo", "python3", "node", "ss", "wl-paste", "qdbus6", "rg", "docker",
        "gh", "curl",
    ];
    let path_var = env::var_os("PATH").unwrap_or_default();
    let dirs: Vec<_> = env::split_paths(&path_var).collect();
    let mut found = Vec::new();
    for &tool in CANDIDATES {
        let present = dirs.iter().any(|dir| {
            let candidate = dir.join(tool);
            candidate.is_file()
        });
        if present {
            found.push(tool.to_string());
        }
    }
    found
}

pub fn sense_hostname() -> String {
    fs::read_to_string("/etc/hostname")
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .or_else(|| env::var("HOSTNAME").ok())
        .unwrap_or_else(|| "localhost".to_string())
}

pub fn sense_desktop() -> String {
    env::var("XDG_CURRENT_DESKTOP")
        .or_else(|_| env::var("DESKTOP_SESSION"))
        .unwrap_or_else(|_| "linux".to_string())
}

/// Reads the Wayland clipboard via `wl-paste --no-newline`, rejecting oversized
/// payloads or anything matching common secret markers.
pub fn sense_clipboard() -> Option<String> {
    let out = Command::new("wl-paste")
        .arg("--no-newline")
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }
    if out.stdout.is_empty() || out.stdout.len() > 2048 {
        return None;
    }
    let text = String::from_utf8(out.stdout).ok()?;
    let trimmed = text.trim();
    if trimmed.is_empty() {
        return None;
    }
    if contains_secret_marker(trimmed) {
        return None;
    }
    Some(trimmed.to_string())
}

pub fn contains_secret_marker(text: &str) -> bool {
    const SECRET_MARKERS: &[&str] = &[
        "sk-",
        "ghp_",
        "gho_",
        "aiza",
        "begin private key",
        "password=",
        "secret=",
        "bearer ",
    ];
    let lower = text.to_ascii_lowercase();
    SECRET_MARKERS.iter().any(|m| lower.contains(m))
}

pub fn sense_machine(workspace: &Path) -> MachineSnapshot {
    MachineSnapshot {
        hostname: sense_hostname(),
        desktop: sense_desktop(),
        windows: sense_niri_windows(),
        workspaces: sense_niri_workspaces(),
        ports: sense_listening_ports(),
        repo: sense_workspace(workspace),
        limbs: sense_limbs(),
    }
}
