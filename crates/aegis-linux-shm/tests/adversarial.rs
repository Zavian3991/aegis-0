use std::process::Command;

fn run_mode(args: &[&str]) {
    let out = Command::new(env!("CARGO_BIN_EXE_aegis-linux-shm"))
        .args(args)
        .output()
        .expect("run aegis-linux-shm");
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    print!("{stdout}");
    assert!(
        out.status.success(),
        "args={args:?} failed:\nstdout:\n{stdout}\nstderr:\n{stderr}"
    );
    assert!(stdout.contains("PASS:"), "missing PASS line:\n{stdout}");
}

#[test]
fn cbf_blocks_wall_collision_across_processes() {
    run_mode(&["--mode", "cbf"]);
}

#[test]
fn burst_flood_overflows_ring_without_missing_deadlines() {
    run_mode(&["--mode", "burst"]);
}

#[test]
fn corrupt_state_fails_closed_until_repaired() {
    run_mode(&["--mode", "corrupt"]);
}

#[test]
fn sigkill_recovers_via_free_slot_and_epoch_bump() {
    run_mode(&["--mode", "sigkill"]);
}

#[test]
fn bench_smoke_runs_cleanly() {
    run_mode(&["--mode", "bench", "--ticks", "500", "--period-us", "1000"]);
}

#[test]
fn pipeline_3domain_udp_reflex_mlp_nominal() {
    run_mode(&["--mode", "pipeline"]);
}

#[test]
fn pipeline_3domain_hostile_mlp_blocked_by_cbf() {
    run_mode(&["--mode", "pipeline", "--hostile"]);
}

#[test]
fn trade_paper_gateway_blocks_hostile_and_flattens_on_crash() {
    run_mode(&["--mode", "trade-paper"]);
}
