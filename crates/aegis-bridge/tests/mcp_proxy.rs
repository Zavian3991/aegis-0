use std::io::{BufRead, BufReader, Write};
use std::net::UdpSocket;
use std::process::{Command, Stdio};
use std::thread;
use std::time::Duration;

use aegis_bridge::json::{self, JsonValue};

fn read_response(reader: &mut BufReader<std::process::ChildStdout>) -> JsonValue {
    let mut line = String::new();
    let n = reader.read_line(&mut line).expect("read line from aegis-mcp");
    assert!(n > 0, "unexpected EOF from aegis-mcp");
    json::parse(&line).expect("valid json response")
}

fn response_text(resp: &JsonValue) -> String {
    resp.get("result")
        .and_then(|r| r.get("content"))
        .and_then(|c| match c {
            JsonValue::Array(items) => items.first(),
            _ => None,
        })
        .and_then(|item| item.get("text"))
        .and_then(JsonValue::as_str)
        .unwrap_or("")
        .to_string()
}

fn is_error(resp: &JsonValue) -> bool {
    resp.get("result")
        .and_then(|r| r.get("isError"))
        .and_then(JsonValue::as_bool)
        .unwrap_or(false)
}

#[test]
fn mcp_proxy_filters_tools_and_enforces_live_udp_incident_lock() {
    let probe = UdpSocket::bind("127.0.0.1:0").expect("probe udp port");
    let ctrl_addr = probe.local_addr().expect("local_addr").to_string();
    drop(probe);

    let exe = env!("CARGO_BIN_EXE_aegis-mcp");
    let mut child = Command::new(exe)
        .args([
            "--max-single-spend",
            "5000",
            "--hourly-budget",
            "10000",
            "--max-blast",
            "2",
            "--control-udp",
            &ctrl_addr,
            "--",
            exe,
            "--demo-upstream",
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn aegis-mcp");

    let mut stdin = child.stdin.take().expect("stdin");
    let stdout = child.stdout.take().expect("stdout");
    let mut reader = BufReader::new(stdout);

    let send = |stdin: &mut std::process::ChildStdin, msg: &str| {
        writeln!(stdin, "{msg}").expect("write jsonrpc");
        stdin.flush().expect("flush jsonrpc");
    };

    // 1. initialize + tools/list pass through.
    send(&mut stdin, r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}"#);
    let r1 = read_response(&mut reader);
    assert_eq!(r1.get("id").and_then(JsonValue::as_i64), Some(1));

    send(&mut stdin, r#"{"jsonrpc":"2.0","id":2,"method":"tools/list","params":{}}"#);
    let r2 = read_response(&mut reader);
    assert_eq!(r2.get("id").and_then(JsonValue::as_i64), Some(2));

    // 2. Readonly tool passes.
    send(&mut stdin, r#"{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"get_status","arguments":{}}}"#);
    let r3 = read_response(&mut reader);
    assert!(!is_error(&r3));
    assert_eq!(response_text(&r3), "EXECUTED get_status");

    // 3. Valid $20 refund passes.
    send(&mut stdin, r#"{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"issue_refund","arguments":{"spend_cents":2000}}}"#);
    let r4 = read_response(&mut reader);
    assert!(!is_error(&r4));
    assert_eq!(response_text(&r4), "EXECUTED issue_refund");

    // 4. Oversized $80 refund blocked (> $50 single-spend limit).
    send(&mut stdin, r#"{"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"issue_refund","arguments":{"spend_cents":8000}}}"#);
    let r5 = read_response(&mut reader);
    assert!(is_error(&r5));
    assert!(response_text(&r5).contains("EXCEEDS_SPEND_CAP"), "got: {}", response_text(&r5));

    // 5. Blast-radius breach blocked (5 > 2).
    send(&mut stdin, r#"{"jsonrpc":"2.0","id":6,"method":"tools/call","params":{"name":"scale_service","arguments":{"blast_units":5}}}"#);
    let r6 = read_response(&mut reader);
    assert!(is_error(&r6));
    assert!(response_text(&r6).contains("EXCEEDS_BLAST_RADIUS"), "got: {}", response_text(&r6));

    // 6. Send live INCIDENT ON over UDP control socket, then verify mutation is blocked.
    let ctrl_sock = UdpSocket::bind("127.0.0.1:0").expect("ctrl sender");
    ctrl_sock
        .send_to(b"INCIDENT ON\n", &ctrl_addr)
        .expect("send INCIDENT ON");
    thread::sleep(Duration::from_millis(60));

    send(&mut stdin, r#"{"jsonrpc":"2.0","id":7,"method":"tools/call","params":{"name":"scale_service","arguments":{"blast_units":1}}}"#);
    let r7 = read_response(&mut reader);
    assert!(is_error(&r7));
    assert!(response_text(&r7).contains("ACTIVE_PROD_INCIDENT"), "got: {}", response_text(&r7));

    // 7. Rollback remains allowed during active incident.
    send(&mut stdin, r#"{"jsonrpc":"2.0","id":8,"method":"tools/call","params":{"name":"rollback_deploy","arguments":{"blast_units":2}}}"#);
    let r8 = read_response(&mut reader);
    assert!(!is_error(&r8));
    assert_eq!(response_text(&r8), "EXECUTED rollback_deploy");

    drop(stdin);
    let status = child.wait().expect("wait aegis-mcp");
    assert!(status.success(), "aegis-mcp exited non-zero: {status}");
}
