use std::process::Command;

#[test]
fn pd_crit_holds_deadlines_and_falls_back_on_sigstop() {
    let out = Command::new(env!("CARGO_BIN_EXE_aegis-linux-shm"))
        .output()
        .expect("run aegis-linux-shm");
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        out.status.success(),
        "binary failed:\nstdout:\n{stdout}\nstderr:\n{stderr}"
    );
    assert!(
        stdout.contains("PASS:"),
        "expected PASS line:\nstdout:\n{stdout}"
    );
}
