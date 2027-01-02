use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpStream;
use std::process::{Child, Command, Stdio};

use aegis_bridge::json::{self, JsonValue};

struct ChildGuard(Child);

impl Drop for ChildGuard {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn http_request(addr: &str, method: &str, path: &str, body: &str) -> (String, String) {
    let mut stream = TcpStream::connect(addr).expect("connect to aegis-hud");
    let req = if body.is_empty() {
        format!("{method} {path} HTTP/1.1\r\nHost: {addr}\r\nConnection: close\r\n\r\n")
    } else {
        format!(
            "{method} {path} HTTP/1.1\r\nHost: {addr}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        )
    };
    stream.write_all(req.as_bytes()).expect("write request");
    let mut resp = String::new();
    stream.read_to_string(&mut resp).expect("read response");
    let (head, body) = resp.split_once("\r\n\r\n").expect("valid http response");
    let status = head.lines().next().unwrap_or("").to_string();
    (status, body.to_string())
}

#[test]
fn hud_http_serves_ui_sense_morph_and_spine_controls() {
    let child = Command::new(env!("CARGO_BIN_EXE_aegis-hud"))
        .args(["--port", "0"])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn aegis-hud");
    let mut guard = ChildGuard(child);

    let stdout = guard.0.stdout.take().expect("stdout pipe");
    let mut reader = BufReader::new(stdout);
    let mut line = String::new();
    reader.read_line(&mut line).expect("read LISTENING line");
    let url = line
        .trim()
        .strip_prefix("LISTENING=")
        .expect("LISTENING= prefix");
    let addr = url.strip_prefix("http://").expect("http:// prefix");

    // 1. GET / serves HTML HUD.
    let (status, html) = http_request(addr, "GET", "/", "");
    assert!(status.contains("200 OK"), "status={status}");
    assert!(html.contains("AEGIS MORPH"), "expected HUD title");

    // 2. GET /api/sense returns snapshot, limbs, and epoch.
    let (status, body) = http_request(addr, "GET", "/api/sense", "");
    assert!(status.contains("200 OK"), "status={status}");
    let sense = json::parse(&body).expect("valid sense json");
    assert!(sense.get("epoch").and_then(JsonValue::as_u64).unwrap_or(0) >= 1);
    assert!(sense
        .get("snapshot")
        .and_then(|s| s.get("limbs"))
        .is_some());

    // 3. POST /api/morph creates a port morph card.
    let (status, body) = http_request(
        addr,
        "POST",
        "/api/morph",
        r#"{"kind":"port","target":"8787","label":"Studio"}"#,
    );
    assert!(status.contains("200 OK"), "status={status}");
    let card = json::parse(&body).expect("valid card json");
    assert_eq!(card.get("kind").and_then(JsonValue::as_str), Some("port"));
    assert_eq!(card.get("target").and_then(JsonValue::as_str), Some("8787"));

    // 4. POST /api/command blocks destructive shell commands.
    let (status, body) = http_request(
        addr,
        "POST",
        "/api/command",
        r#"{"command":"shell rm -rf /tmp/fake"}"#,
    );
    assert!(status.contains("200 OK"), "status={status}");
    let cmd_res = json::parse(&body).expect("valid command json");
    assert_eq!(cmd_res.get("allowed").and_then(JsonValue::as_bool), Some(false));

    // 5. POST /api/spine pauses mutations and blocks close.
    let (status, body) = http_request(addr, "POST", "/api/spine", r#"{"paused":true}"#);
    assert!(status.contains("200 OK"), "status={status}");
    let spine = json::parse(&body).expect("valid spine json");
    assert_eq!(spine.get("paused").and_then(JsonValue::as_bool), Some(true));

    let (status, body) = http_request(addr, "POST", "/api/command", r#"{"command":"close 99999"}"#);
    assert!(status.contains("200 OK"), "status={status}");
    let blocked = json::parse(&body).expect("valid blocked json");
    assert_eq!(blocked.get("allowed").and_then(JsonValue::as_bool), Some(false));
    assert!(blocked
        .get("reason")
        .and_then(JsonValue::as_str)
        .unwrap_or("")
        .contains("PAUSED_BY_AEGIS_SPINE"));

    // 6. POST /api/synthesize creates a live polling monitor card via local-synth.
    let (status, body) = http_request(
        addr,
        "POST",
        "/api/synthesize",
        r#"{"goal":"watch port 7777 latency"}"#,
    );
    assert!(status.contains("200 OK"), "status={status}");
    let synth = json::parse(&body).expect("valid synth json");
    let synth_card = synth.get("card").expect("card field");
    assert_eq!(
        synth_card.get("source").and_then(JsonValue::as_str),
        Some("local-synth")
    );
    assert!(
        synth_card
            .get("poll_ms")
            .and_then(JsonValue::as_u64)
            .unwrap_or(0)
            >= 1000
    );
    assert_eq!(
        synth_card.get("poll_command").and_then(JsonValue::as_str),
        Some("probe 7777 /")
    );

    // 7. POST /api/brain updates provider/model without ever leaking api_key.
    let (status, body) = http_request(
        addr,
        "POST",
        "/api/brain",
        r#"{"provider":"gemini","model":"gemini-2.5-flash","api_key":"TOP_SECRET_123"}"#,
    );
    assert!(status.contains("200 OK"), "status={status}");
    assert!(!body.contains("TOP_SECRET_123"), "api_key leaked in POST /api/brain");

    let (status, sense_body) = http_request(addr, "GET", "/api/sense", "");
    assert!(status.contains("200 OK"), "status={status}");
    assert!(!sense_body.contains("TOP_SECRET_123"), "api_key leaked in GET /api/sense");
    let sense2 = json::parse(&sense_body).expect("valid sense2 json");
    assert_eq!(
        sense2
            .get("brain")
            .and_then(|b| b.get("provider"))
            .and_then(JsonValue::as_str),
        Some("gemini")
    );
    assert_eq!(
        sense2
            .get("brain")
            .and_then(|b| b.get("has_key"))
            .and_then(JsonValue::as_bool),
        Some(true)
    );

    // 8. POST /api/rune applies guard & echo runes, enforces Shield, logs JSONL, then removes guard.
    let card_id = card
        .get("id")
        .and_then(JsonValue::as_str)
        .expect("card id")
        .to_string();
    let (status, body) = http_request(
        addr,
        "POST",
        "/api/rune",
        &format!(r#"{{"card_id":"{card_id}","rune":"guard"}}"#),
    );
    assert!(status.contains("200 OK"), "status={status}");
    assert!(body.contains("guard"));

    let (status, body) = http_request(
        addr,
        "POST",
        "/api/rune",
        &format!(r#"{{"card_id":"{card_id}","rune":"echo"}}"#),
    );
    assert!(status.contains("200 OK"), "status={status}");
    let echo_resp = json::parse(&body).expect("echo json");
    let echo_path = echo_resp
        .get("card")
        .and_then(|c| c.get("echo_path"))
        .and_then(JsonValue::as_str)
        .expect("echo_path")
        .to_string();
    let _ = std::fs::remove_file(&echo_path);

    // Unpause spine so we test card-level Shield rune directly.
    let _ = http_request(addr, "POST", "/api/spine", r#"{"paused":false}"#);

    let (status, body) = http_request(
        addr,
        "POST",
        "/api/command",
        &format!(r#"{{"command":"shell echo hi","morph_id":"{card_id}"}}"#),
    );
    assert!(status.contains("200 OK"), "status={status}");
    let shielded = json::parse(&body).expect("shielded json");
    assert_eq!(shielded.get("allowed").and_then(JsonValue::as_bool), Some(false));
    assert_eq!(
        shielded.get("reason").and_then(JsonValue::as_str),
        Some("BLOCKED_BY_SHIELD_RUNE")
    );

    let logged = std::fs::read_to_string(&echo_path).expect("echo file written");
    let _ = std::fs::remove_file(&echo_path);
    assert!(logged.contains("BLOCKED_BY_SHIELD_RUNE"));

    let (status, body) = http_request(
        addr,
        "POST",
        "/api/rune/remove",
        &format!(r#"{{"card_id":"{card_id}","rune":"guard"}}"#),
    );
    assert!(status.contains("200 OK"), "status={status}");
    assert!(!body.contains("\"guard\""));

    // 9. POST /api/glue toggles glue_enabled.
    let (status, body) = http_request(addr, "POST", "/api/glue", r#"{"enabled":false}"#);
    assert!(status.contains("200 OK"), "status={status}");
    let glue = json::parse(&body).expect("glue json");
    assert_eq!(glue.get("glue_enabled").and_then(JsonValue::as_bool), Some(false));

    // 10. Extended Rune Chips: ghost, redact, snap, alert, pulse, heal, fix.
    let (status, body) = http_request(
        addr,
        "POST",
        "/api/rune",
        &format!(r#"{{"card_id":"{card_id}","rune":"ghost"}}"#),
    );
    assert!(status.contains("200 OK"), "ghost status={status}");
    assert!(body.contains("ghost"));
    let (status, body) = http_request(
        addr,
        "POST",
        "/api/command",
        &format!(r#"{{"command":"shell echo should-not-run","morph_id":"{card_id}"}}"#),
    );
    assert!(status.contains("200 OK"), "status={status}");
    assert!(body.contains("[GHOST DRY-RUN"));
    let _ = http_request(
        addr,
        "POST",
        "/api/rune/remove",
        &format!(r#"{{"card_id":"{card_id}","rune":"ghost"}}"#),
    );

    let _ = http_request(
        addr,
        "POST",
        "/api/rune",
        &format!(r#"{{"card_id":"{card_id}","rune":"redact"}}"#),
    );
    let (_, body) = http_request(
        addr,
        "POST",
        "/api/command",
        &format!(r#"{{"command":"shell echo sk-abc123456789 192.168.1.50","morph_id":"{card_id}"}}"#),
    );
    assert!(!body.contains("sk-abc123456789"));
    assert!(!body.contains("192.168.1.50"));
    assert!(body.contains("[REDACTED_BY_AEGIS]"));

    let _ = http_request(addr, "POST", "/api/brain", r#"{"provider":"local"}"#);
    for payload in [
        format!(r#"{{"card_id":"{card_id}","rune":"snap"}}"#),
        format!(r#"{{"card_id":"{card_id}","rune":"alert"}}"#),
        format!(r#"{{"card_id":"{card_id}","rune":"pulse","target_command":"git-status","pulse_ms":10000}}"#),
        format!(r#"{{"card_id":"{card_id}","rune":"heal","target_command":"shell echo ok"}}"#),
        format!(r#"{{"card_id":"{card_id}","rune":"fix"}}"#),
    ] {
        let (st, resp_body) = http_request(addr, "POST", "/api/rune", &payload);
        assert!(st.contains("200 OK"), "payload={payload} status={st} body={resp_body}");
    }

    // 11. Auto-Shifting Forms: GET /api/sense reports form_mode=auto, POST /api/form overrides.
    let (status, sense3_body) = http_request(addr, "GET", "/api/sense", "");
    assert!(status.contains("200 OK"), "status={status}");
    let sense3 = json::parse(&sense3_body).expect("sense3 json");
    assert_eq!(sense3.get("form_mode").and_then(JsonValue::as_str), Some("auto"));
    assert!(sense3.get("active_form").and_then(JsonValue::as_str).is_some());

    let (status, body) = http_request(addr, "POST", "/api/form", r#"{"mode":"server"}"#);
    assert!(status.contains("200 OK"), "status={status}");
    let f1 = json::parse(&body).expect("form json");
    assert_eq!(f1.get("active_form").and_then(JsonValue::as_str), Some("server"));

    let (status, body) = http_request(addr, "POST", "/api/form", r#"{"mode":"auto"}"#);
    assert!(status.contains("200 OK"), "status={status}");
    let f2 = json::parse(&body).expect("form auto json");
    assert_eq!(f2.get("form_mode").and_then(JsonValue::as_str), Some("auto"));
}
