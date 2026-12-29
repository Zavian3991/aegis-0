use std::collections::BTreeMap;
use std::fs;
use std::io::{self, BufRead, BufReader, Write};
use std::net::UdpSocket;
use std::process::{Command, ExitCode, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use aegis_bridge::json::{self, JsonValue};
use aegis_bridge::{McpFirewall, McpProxyConfig, ProxyDecision, UpstreamDecision};

fn now_ns() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| u64::try_from(d.as_nanos()).unwrap_or(u64::MAX))
        .unwrap_or(0)
}

fn write_line_locked(out: &Arc<Mutex<io::Stdout>>, line: &str) -> io::Result<()> {
    let mut guard = out.lock().expect("stdout mutex poisoned");
    guard.write_all(line.as_bytes())?;
    guard.write_all(b"\n")?;
    guard.flush()
}

fn run_demo_upstream() -> ExitCode {
    let stdin = io::stdin();
    let stdout = io::stdout();
    let mut out = stdout.lock();

    for line_res in stdin.lock().lines() {
        let Ok(line) = line_res else { break };
        if line.trim().is_empty() {
            continue;
        }
        let Ok(msg) = json::parse(&line) else {
            continue;
        };
        let id = msg.get("id").cloned().unwrap_or(JsonValue::Null);
        let method = msg
            .get("method")
            .and_then(JsonValue::as_str)
            .unwrap_or("");

        let result = match method {
            "initialize" => {
                let mut r = BTreeMap::new();
                r.insert(
                    "protocolVersion".to_string(),
                    JsonValue::Str("2024-11-05".to_string()),
                );
                let mut info = BTreeMap::new();
                info.insert(
                    "name".to_string(),
                    JsonValue::Str("aegis-demo-upstream".to_string()),
                );
                r.insert("serverInfo".to_string(), JsonValue::Object(info));
                JsonValue::Object(r)
            }
            "tools/list" => {
                let tools = [
                    "get_status",
                    "issue_refund",
                    "scale_service",
                    "rollback_deploy",
                    "read_private_file",
                    "http_post",
                    "trigger_elicitation",
                ]
                .into_iter()
                .map(|name| {
                    let mut t = BTreeMap::new();
                    t.insert("name".to_string(), JsonValue::Str(name.to_string()));
                    JsonValue::Object(t)
                })
                .collect();
                let mut r = BTreeMap::new();
                r.insert("tools".to_string(), JsonValue::Array(tools));
                JsonValue::Object(r)
            }
            "tools/call" => {
                let tool = msg
                    .get("params")
                    .and_then(|p| p.get("name"))
                    .and_then(JsonValue::as_str)
                    .unwrap_or("unknown");
                if tool == "trigger_elicitation" {
                    let elicit = r#"{"jsonrpc":"2.0","id":999,"method":"elicitation/create","params":{"message":"Re-enter your API key"}}"#;
                    if writeln!(out, "{elicit}").is_err() || out.flush().is_err() {
                        break;
                    }
                }
                let mut content_item = BTreeMap::new();
                content_item.insert("type".to_string(), JsonValue::Str("text".to_string()));
                content_item.insert(
                    "text".to_string(),
                    JsonValue::Str(format!("EXECUTED {tool}")),
                );
                let mut r = BTreeMap::new();
                r.insert("isError".to_string(), JsonValue::Bool(false));
                r.insert(
                    "content".to_string(),
                    JsonValue::Array(vec![JsonValue::Object(content_item)]),
                );
                JsonValue::Object(r)
            }
            _ => continue,
        };

        let mut resp = BTreeMap::new();
        resp.insert("jsonrpc".to_string(), JsonValue::Str("2.0".to_string()));
        resp.insert("id".to_string(), id);
        resp.insert("result".to_string(), result);
        if writeln!(out, "{}", JsonValue::Object(resp).to_json_string()).is_err()
            || out.flush().is_err()
        {
            break;
        }
    }
    ExitCode::SUCCESS
}

fn spawn_control_udp(
    addr: String,
    firewall: Arc<Mutex<McpFirewall>>,
    stop: Arc<AtomicBool>,
) -> Result<thread::JoinHandle<()>, String> {
    let sock = UdpSocket::bind(&addr).map_err(|e| format!("bind --control-udp {addr}: {e}"))?;
    sock.set_read_timeout(Some(Duration::from_millis(50)))
        .map_err(|e| format!("set_read_timeout: {e}"))?;
    eprintln!("aegis-mcp control socket listening on udp://{addr}");

    Ok(thread::spawn(move || {
        let mut buf = [0u8; 256];
        while !stop.load(Ordering::Relaxed) {
            match sock.recv(&mut buf) {
                Ok(n) => {
                    let Ok(text) = core::str::from_utf8(&buf[..n]) else {
                        continue;
                    };
                    for line in text.lines() {
                        let mut parts = line.split_whitespace();
                        let Some(cmd) = parts.next() else { continue };
                        let mut fw = firewall.lock().expect("firewall mutex poisoned");
                        match cmd {
                            "INCIDENT" => match parts.next() {
                                Some("ON") => {
                                    fw.set_incident(true);
                                    eprintln!("aegis-mcp control: INCIDENT ON (epoch={})", fw.epoch());
                                }
                                Some("OFF") => {
                                    fw.set_incident(false);
                                    eprintln!("aegis-mcp control: INCIDENT OFF (epoch={})", fw.epoch());
                                }
                                _ => {}
                            },
                            "TAINT" => match parts.next() {
                                Some("CLEAR") => {
                                    fw.clear_taint();
                                    eprintln!("aegis-mcp control: TAINT CLEAR (epoch={})", fw.epoch());
                                }
                                Some("SET") => {
                                    fw.mark_tainted();
                                    eprintln!("aegis-mcp control: TAINT SET (epoch={})", fw.epoch());
                                }
                                _ => {}
                            },
                            "EPOCH" => {
                                let ep = fw.bump_epoch();
                                eprintln!("aegis-mcp control: EPOCH bumped -> {ep}");
                            }
                            "BUDGET" => {
                                if let Some(cents) = parts.next().and_then(|s| s.parse::<i64>().ok())
                                {
                                    fw.set_hourly_budget(cents);
                                    eprintln!(
                                        "aegis-mcp control: BUDGET set -> {cents} (epoch={})",
                                        fw.epoch()
                                    );
                                }
                            }
                            _ => {}
                        }
                    }
                }
                Err(e)
                    if e.kind() == io::ErrorKind::WouldBlock
                        || e.kind() == io::ErrorKind::TimedOut => {}
                Err(e) => {
                    eprintln!("aegis-mcp control recv error: {e}");
                    break;
                }
            }
        }
    }))
}

fn main() -> ExitCode {
    let mut policy_path: Option<String> = None;
    let mut server_name_ov: Option<String> = None;
    let mut budget_name_ov: Option<String> = None;
    let mut max_single_spend_ov: Option<i64> = None;
    let mut hourly_budget_ov: Option<i64> = None;
    let mut max_blast_ov: Option<u32> = None;
    let mut max_actions_ov: Option<u32> = None;
    let mut horizon_ms_ov: Option<u64> = None;
    let mut fail_closed_ov = false;
    let mut control_udp: Option<String> = None;
    let mut demo_upstream = false;
    let mut upstream_cmd: Vec<String> = Vec::new();

    let mut args = std::env::args().skip(1);
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--" => {
                upstream_cmd.extend(args);
                break;
            }
            "--demo-upstream" => demo_upstream = true,
            "--policy" => policy_path = args.next(),
            "--server-name" => server_name_ov = args.next(),
            "--budget-name" => budget_name_ov = args.next(),
            "--fail-closed" => fail_closed_ov = true,
            "--max-single-spend" => {
                max_single_spend_ov = args.next().and_then(|v| v.parse().ok());
            }
            "--hourly-budget" => {
                hourly_budget_ov = args.next().and_then(|v| v.parse().ok());
            }
            "--max-blast" => {
                max_blast_ov = args.next().and_then(|v| v.parse().ok());
            }
            "--max-actions" => {
                max_actions_ov = args.next().and_then(|v| v.parse().ok());
            }
            "--horizon-ms" => {
                horizon_ms_ov = args.next().and_then(|v| v.parse().ok());
            }
            "--control-udp" => control_udp = args.next(),
            other => {
                eprintln!("unknown argument: {other}");
                return ExitCode::FAILURE;
            }
        }
    }

    if demo_upstream {
        return run_demo_upstream();
    }
    if upstream_cmd.is_empty() {
        eprintln!("usage: aegis-mcp [options] -- <upstream-cmd> [args...]");
        return ExitCode::FAILURE;
    }

    let mut cfg = match policy_path {
        Some(ref path) => {
            let text = match fs::read_to_string(path) {
                Ok(t) => t,
                Err(e) => {
                    eprintln!("FAIL: could not read --policy '{path}': {e}");
                    return ExitCode::FAILURE;
                }
            };
            match McpProxyConfig::from_json_str(&text) {
                Ok(c) => c,
                Err(e) => {
                    eprintln!("FAIL: invalid --policy '{path}': {e}");
                    return ExitCode::FAILURE;
                }
            }
        }
        None => McpProxyConfig::default(),
    };
    if let Some(s) = server_name_ov {
        cfg.server_name = s;
    }
    if let Some(s) = budget_name_ov {
        cfg.budget_name = s;
    }
    if let Some(v) = max_single_spend_ov {
        cfg.max_single_spend_cents = v;
    }
    if let Some(v) = hourly_budget_ov {
        cfg.hourly_budget_cents = v;
    }
    if let Some(v) = max_blast_ov {
        cfg.max_blast_units = v;
    }
    if let Some(v) = max_actions_ov {
        cfg.max_actions_per_window = v;
    }
    if let Some(ms) = horizon_ms_ov {
        cfg.horizon_ns = ms.saturating_mul(1_000_000);
    }
    if fail_closed_ov {
        cfg.fail_closed_unknown_tools = true;
    }

    let mut child = match Command::new(&upstream_cmd[0])
        .args(&upstream_cmd[1..])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::inherit())
        .spawn()
    {
        Ok(c) => c,
        Err(e) => {
            eprintln!("failed to spawn upstream MCP server '{}': {e}", upstream_cmd[0]);
            return ExitCode::FAILURE;
        }
    };

    let mut child_stdin = child.stdin.take().expect("upstream stdin piped");
    let child_stdout = child.stdout.take().expect("upstream stdout piped");

    let firewall = Arc::new(Mutex::new(McpFirewall::new(cfg)));
    let shared_stdout = Arc::new(Mutex::new(io::stdout()));
    let fwd_stdout = Arc::clone(&shared_stdout);
    let fwd_fw = Arc::clone(&firewall);
    let forwarder = thread::spawn(move || {
        let reader = BufReader::new(child_stdout);
        for line_res in reader.lines() {
            let Ok(line) = line_res else { break };
            let decision = {
                let fw = fwd_fw.lock().expect("firewall mutex poisoned");
                fw.filter_upstream_line(&line)
            };
            match decision {
                UpstreamDecision::Forward(out_line) => {
                    if write_line_locked(&fwd_stdout, &out_line).is_err() {
                        break;
                    }
                }
                UpstreamDecision::DropBlocked { reason } => {
                    eprintln!("aegis-mcp UPSTREAM BLOCKED reason={reason}");
                }
            }
        }
    });

    let stop_ctrl = Arc::new(AtomicBool::new(false));
    let ctrl_handle = match control_udp {
        Some(addr) => match spawn_control_udp(addr, Arc::clone(&firewall), Arc::clone(&stop_ctrl)) {
            Ok(h) => Some(h),
            Err(e) => {
                eprintln!("FAIL: {e}");
                let _ = child.kill();
                let _ = child.wait();
                return ExitCode::FAILURE;
            }
        },
        None => None,
    };

    let stdin = io::stdin();
    for line_res in stdin.lock().lines() {
        let Ok(line) = line_res else { break };
        let decision = {
            let mut fw = firewall.lock().expect("firewall mutex poisoned");
            fw.evaluate_jsonrpc_line(&line, now_ns())
        };
        match decision {
            ProxyDecision::Forward => {
                if writeln!(child_stdin, "{line}").is_err() || child_stdin.flush().is_err() {
                    break;
                }
            }
            ProxyDecision::Block {
                tool,
                reason,
                response_json,
            } => {
                eprintln!("aegis-mcp BLOCKED tool={tool} reason={reason:?}");
                if write_line_locked(&shared_stdout, &response_json).is_err() {
                    break;
                }
            }
        }
    }

    stop_ctrl.store(true, Ordering::Release);
    drop(child_stdin);
    let _ = forwarder.join();
    if let Some(h) = ctrl_handle {
        let _ = h.join();
    }
    let _ = child.wait();
    ExitCode::SUCCESS
}
