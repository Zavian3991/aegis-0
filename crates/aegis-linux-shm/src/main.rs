use core::sync::atomic::{AtomicBool, Ordering};
use std::hint::black_box;
use std::net::UdpSocket;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, ExitCode};
use std::sync::Arc;
use std::thread;
use std::time::Duration;

use aegis_core::aegis_topology;
use aegis_core::firewall::{RejectReason, Tag, Untrusted};
use aegis_core::shm::{ShmError, ShmMailboxReader, ShmRingConsumer};
use aegis_core::slab::FLAG_OVERFLOW;
use aegis_core::wiring::{
    ActuatorCmd, ActuatorSink, CommandSource, DomainPacket, FirewallGate, PdAi, PdCrit, PdIo,
    PdReflex,
};
use aegis_linux_shm::{
    now_monotonic_ns, send_signal, sleep_until_ns, try_enable_rt, CbfPolicy, EventSample,
    KinematicPlant, LifReflexDetector, MarketReflexDetector, MarketTick, OrderProposal, RiskState,
    SensorFrame, ShmRegion, TinyAiPolicy, TradingRiskPolicy, VelCmd, AI_PERIOD_NS, CRIT_PERIOD_NS,
    HORIZON_NS, MARGIN_MM, MAX_ACCEL_MM_S2, MAX_SPEED_MM_S, RING_CAP, SIDE_BUY, SIDE_FLATTEN,
    SIDE_SELL, SIGCONT, SIGKILL, SIGSTOP,
};

aegis_topology! {
    data: [
        PdIo => PdReflex,
        PdIo => PdAi,
        PdReflex => PdAi,
        PdCrit => PdIo,
        PdCrit => PdAi,
    ],
    proposals: [
        PdAi => Firewall => PdCrit,
        PdReflex => Firewall => PdCrit,
    ],
}

const EVAL_BUDGET_NS: u64 = 1_000_000; // 1 ms ceiling

struct ChildGuard(Option<Child>);

impl ChildGuard {
    fn id(&self) -> u32 {
        self.0.as_ref().expect("child present").id()
    }

    fn finish(mut self) -> std::io::Result<std::process::ExitStatus> {
        self.0.take().expect("child present").wait()
    }
}

impl Drop for ChildGuard {
    fn drop(&mut self) {
        if let Some(mut c) = self.0.take() {
            let _ = send_signal(c.id(), SIGCONT);
            let _ = c.kill();
            let _ = c.wait();
        }
    }
}

fn unique_shm_path(tag: &str) -> PathBuf {
    PathBuf::from(format!(
        "/dev/shm/aegis-0-{tag}-{}-{}",
        std::process::id(),
        now_monotonic_ns()
    ))
}

fn spawn_child(role: &str, shm_path: &Path, epoch: u64, ai_period_ns: u64, horizon_ns: u64) -> Result<ChildGuard, String> {
    let exe = std::env::current_exe().map_err(|e| format!("current_exe: {e}"))?;
    let child = Command::new(exe)
        .args([
            "--role",
            role,
            "--shm",
            shm_path.to_str().ok_or("non-utf8 shm path")?,
            "--epoch",
            &epoch.to_string(),
            "--ai-period-ns",
            &ai_period_ns.to_string(),
            "--horizon-ns",
            &horizon_ns.to_string(),
        ])
        .spawn()
        .map_err(|e| format!("spawn {role}: {e}"))?;
    Ok(ChildGuard(Some(child)))
}

fn run_ai_role(
    shm_path: &Path,
    epoch: u64,
    ai_period_ns: u64,
    horizon_ns: u64,
    ramp_step: i32,
    cap_speed: i32,
) -> Result<(), String> {
    let region = ShmRegion::open(shm_path).map_err(|e| format!("ai open shm: {e}"))?;
    let mut mb_tx = region
        .arena()
        .proposal_mb
        .attach_writer()
        .map_err(|e| format!("ai attach mailbox: {e:?}"))?;
    let mut ring_tx = region
        .arena()
        .event_ring
        .attach_producer()
        .map_err(|e| format!("ai attach ring: {e:?}"))?;

    let mut seq = 0u32;
    let mut next_tick = now_monotonic_ns();
    while !region.arena().is_stop_requested() {
        let now = now_monotonic_ns();
        seq = seq.wrapping_add(1);
        let cur_v = region.arena().crit_vel_feedback.load(Ordering::Acquire);
        let speed = cur_v.saturating_add(ramp_step).clamp(0, cap_speed);
        let tag = Tag::new(now, 0);

        mb_tx
            .publish(tag, horizon_ns, epoch, VelCmd { mm_per_s: speed, seq })
            .map_err(|e| format!("ai publish: {e:?}"))?;
        let _ = ring_tx.push(
            tag,
            horizon_ns,
            epoch,
            EventSample {
                kind: 1,
                seq,
                value: speed,
                _pad: 0,
            },
        );

        let after = now_monotonic_ns();
        next_tick = next_tick.saturating_add(ai_period_ns);
        if next_tick <= after {
            next_tick = after.saturating_add(ai_period_ns);
        }
        sleep_until_ns(next_tick);
    }
    Ok(())
}

fn run_ai_flood(shm_path: &Path, epoch: u64, horizon_ns: u64) -> Result<(), String> {
    let region = ShmRegion::open(shm_path).map_err(|e| format!("flood open shm: {e}"))?;
    let mut mb_tx = region
        .arena()
        .proposal_mb
        .attach_writer()
        .map_err(|e| format!("flood attach mailbox: {e:?}"))?;
    let mut ring_tx = region
        .arena()
        .event_ring
        .attach_producer()
        .map_err(|e| format!("flood attach ring: {e:?}"))?;

    let mut seq = 0u32;
    while !region.arena().is_stop_requested() {
        let now = now_monotonic_ns();
        seq = seq.wrapping_add(1);
        let cur_v = region.arena().crit_vel_feedback.load(Ordering::Acquire);
        let speed = cur_v.saturating_add(10).clamp(0, 300);
        let tag = Tag::new(now, 0);
        let _ = mb_tx.publish(tag, horizon_ns, epoch, VelCmd { mm_per_s: speed, seq });
        let _ = ring_tx.push(
            tag,
            horizon_ns,
            epoch,
            EventSample {
                kind: 2,
                seq,
                value: speed,
                _pad: 0,
            },
        );
    }
    Ok(())
}

fn step_crit(
    arena: &aegis_linux_shm::SharedArena,
    mb_rx: &mut ShmMailboxReader<'_, VelCmd>,
    ring_rx: &mut ShmRingConsumer<'_, EventSample, RING_CAP>,
    gate: &FirewallGate<PdAi, CbfPolicy>,
    sink: &mut ActuatorSink<VelCmd>,
    plant: &mut KinematicPlant,
    wake_ns: u64,
    epoch: u64,
) -> (ActuatorCmd<VelCmd>, Option<ShmError>, u64, bool, u64) {
    let mut shm_err = None;
    let cmd = match mb_rx.latest_envelope() {
        Ok(Some(env)) => {
            let pkt = DomainPacket::<PdAi, _>::new(Untrusted::new(
                env.payload,
                env.header.tag,
                env.header.horizon_ns,
                env.header.expected_epoch,
            ));
            gate.verify_packet(&pkt, &plant.state, wake_ns, epoch)
        }
        Ok(None) => gate.fallback_cmd(&plant.state, wake_ns),
        Err(e) => {
            shm_err = Some(e);
            gate.fallback_cmd(&plant.state, wake_ns)
        }
    };
    sink.commit(cmd);
    plant.apply(cmd.value().mm_per_s);
    arena
        .crit_vel_feedback
        .store(cmd.value().mm_per_s, Ordering::Release);

    let mut ring_drained = 0u64;
    let mut saw_overflow_flag = false;
    for _ in 0..RING_CAP {
        match ring_rx.pop() {
            Some(ev) => {
                if (ev.header.flags & FLAG_OVERFLOW) != 0 {
                    saw_overflow_flag = true;
                }
                black_box((ev.payload.seq, ev.payload.value));
                ring_drained += 1;
            }
            None => break,
        }
    }
    let eval_ns = now_monotonic_ns().saturating_sub(wake_ns);
    (cmd, shm_err, ring_drained, saw_overflow_flag, eval_ns)
}

fn run_sigstop_mode() -> Result<(), String> {
    let shm_path = unique_shm_path("sigstop");
    let region = ShmRegion::create(&shm_path).map_err(|e| format!("create shm: {e}"))?;
    let mut mb_rx = region.arena().proposal_mb.attach_reader().map_err(|e| format!("{e:?}"))?;
    let mut ring_rx = region.arena().event_ring.attach_consumer().map_err(|e| format!("{e:?}"))?;
    let gate = FirewallGate::<PdAi, CbfPolicy>::new(CbfPolicy);
    let mut sink = ActuatorSink::<VelCmd>::new();
    let mut plant = KinematicPlant::new(5_000, CRIT_PERIOD_NS, HORIZON_NS, MAX_ACCEL_MM_S2);
    let epoch = 1u64;

    let child = spawn_child("ai", &shm_path, epoch, AI_PERIOD_NS, HORIZON_NS)?;
    let ai_pid = child.id();

    let mut max_eval_ns = 0u64;
    let mut max_wake_jitter_ns = 0u64;
    let mut deadline_misses = 0u64;
    let mut total_ticks = 0u64;
    let mut prev_vel = 0i32;
    let mut next_tick = now_monotonic_ns().saturating_add(CRIT_PERIOD_NS);

    let mut warmup_accepted = 0u64;
    let mut warmup_ring = 0u64;
    for _ in 0..100 {
        sleep_until_ns(next_tick);
        let wake_ns = now_monotonic_ns();
        let (cmd, _, drained, _, eval_ns) = step_crit(
            region.arena(), &mut mb_rx, &mut ring_rx, &gate, &mut sink, &mut plant, wake_ns, epoch,
        );
        let finish_ns = now_monotonic_ns();
        if (cmd.value().mm_per_s - prev_vel).abs() > 20 {
            return Err("exceeded physical slew limit during warmup".into());
        }
        prev_vel = cmd.value().mm_per_s;
        max_eval_ns = max_eval_ns.max(eval_ns);
        max_wake_jitter_ns = max_wake_jitter_ns.max(wake_ns.saturating_sub(next_tick));
        if finish_ns > next_tick.saturating_add(CRIT_PERIOD_NS) {
            deadline_misses += 1;
        }
        total_ticks += 1;
        if cmd.source() == CommandSource::Accepted {
            warmup_accepted += 1;
        }
        warmup_ring += drained;
        next_tick = next_tick.saturating_add(CRIT_PERIOD_NS);
        if warmup_accepted >= 5 && warmup_ring >= 1 {
            break;
        }
    }
    if warmup_accepted < 5 || warmup_ring < 1 {
        return Err(format!("warmup failed: accepted={warmup_accepted} ring={warmup_ring}"));
    }

    send_signal(ai_pid, SIGSTOP).map_err(|e| format!("SIGSTOP: {e}"))?;
    let mut expired_fallbacks = 0u64;
    let mut last_freeze_cmd: Option<ActuatorCmd<VelCmd>> = None;
    for _ in 0..20 {
        sleep_until_ns(next_tick);
        let wake_ns = now_monotonic_ns();
        let (cmd, _, _, _, eval_ns) = step_crit(
            region.arena(), &mut mb_rx, &mut ring_rx, &gate, &mut sink, &mut plant, wake_ns, epoch,
        );
        let finish_ns = now_monotonic_ns();
        if (cmd.value().mm_per_s - prev_vel).abs() > 20 {
            return Err("exceeded physical braking deceleration during SIGSTOP".into());
        }
        prev_vel = cmd.value().mm_per_s;
        max_eval_ns = max_eval_ns.max(eval_ns);
        max_wake_jitter_ns = max_wake_jitter_ns.max(wake_ns.saturating_sub(next_tick));
        if finish_ns > next_tick.saturating_add(CRIT_PERIOD_NS) {
            deadline_misses += 1;
        }
        total_ticks += 1;
        if cmd.source() == CommandSource::Fallback(RejectReason::ExpiredHorizon) {
            expired_fallbacks += 1;
        }
        last_freeze_cmd = Some(cmd);
        next_tick = next_tick.saturating_add(CRIT_PERIOD_NS);
    }

    send_signal(ai_pid, SIGCONT).map_err(|e| format!("SIGCONT: {e}"))?;
    let mut resume_accepted = 0u64;
    let mut resume_ring = 0u64;
    for _ in 0..50 {
        sleep_until_ns(next_tick);
        let wake_ns = now_monotonic_ns();
        let (cmd, _, drained, _, eval_ns) = step_crit(
            region.arena(), &mut mb_rx, &mut ring_rx, &gate, &mut sink, &mut plant, wake_ns, epoch,
        );
        let finish_ns = now_monotonic_ns();
        if (cmd.value().mm_per_s - prev_vel).abs() > 20 {
            return Err("exceeded physical slew limit during SIGCONT resume".into());
        }
        prev_vel = cmd.value().mm_per_s;
        max_eval_ns = max_eval_ns.max(eval_ns);
        max_wake_jitter_ns = max_wake_jitter_ns.max(wake_ns.saturating_sub(next_tick));
        if finish_ns > next_tick.saturating_add(CRIT_PERIOD_NS) {
            deadline_misses += 1;
        }
        total_ticks += 1;
        if cmd.source() == CommandSource::Accepted {
            resume_accepted += 1;
        }
        resume_ring += drained;
        next_tick = next_tick.saturating_add(CRIT_PERIOD_NS);
        if resume_accepted >= 5 && resume_ring >= 1 {
            break;
        }
    }

    region.arena().request_stop();
    let status = child.finish().map_err(|e| format!("wait child: {e}"))?;
    if !status.success() {
        return Err(format!("ai child exited non-zero: {status}"));
    }

    let final_stopped = matches!(
        last_freeze_cmd,
        Some(c) if c.source() == CommandSource::Fallback(RejectReason::ExpiredHorizon)
            && c.value().mm_per_s == 0
    );
    let mb_ow = region.arena().proposal_mb.overwritten_count();
    let ring_drop = region.arena().event_ring.dropped_count();

    println!("mode=sigstop total_ticks={total_ticks} deadline_misses={deadline_misses}");
    println!("max_eval_ns={max_eval_ns} (budget={EVAL_BUDGET_NS}) max_wake_jitter_ns={max_wake_jitter_ns}");
    println!("warmup_accepted={warmup_accepted} expired_fallbacks={expired_fallbacks}/20 resume_accepted={resume_accepted}");
    println!("mailbox_overwrites={mb_ow} ring_dropped={ring_drop} final_dist_mm={} commits={}", plant.state.dist_mm, sink.commit_count());

    if deadline_misses != 0 || max_eval_ns >= EVAL_BUDGET_NS {
        return Err("timing budget exceeded".into());
    }
    if expired_fallbacks < 12 || !final_stopped {
        return Err(format!("freeze fallback check failed: expired={expired_fallbacks} stopped={final_stopped}"));
    }
    if resume_accepted < 5 || resume_ring < 1 {
        return Err(format!("resume check failed: accepted={resume_accepted} ring={resume_ring}"));
    }
    println!("PASS: PD-Crit held every 100 Hz deadline with smooth CBF braking during SIGSTOP and recovered after SIGCONT.");
    Ok(())
}

fn run_cbf_wall_mode() -> Result<(), String> {
    let shm_path = unique_shm_path("cbf-wall");
    let region = ShmRegion::create(&shm_path).map_err(|e| format!("create shm: {e}"))?;
    let mut mb_rx = region.arena().proposal_mb.attach_reader().map_err(|e| format!("{e:?}"))?;
    let mut ring_rx = region.arena().event_ring.attach_consumer().map_err(|e| format!("{e:?}"))?;
    let gate = FirewallGate::<PdAi, CbfPolicy>::new(CbfPolicy);
    let mut sink = ActuatorSink::<VelCmd>::new();
    let mut plant = KinematicPlant::new(300, CRIT_PERIOD_NS, HORIZON_NS, MAX_ACCEL_MM_S2);
    let child = spawn_child("ai-wall", &shm_path, 1, AI_PERIOD_NS, HORIZON_NS)?;

    let mut cbf_rejects = 0u64;
    let mut peak_vel = 0i32;
    let mut prev_vel = 0i32;
    let mut next_tick = now_monotonic_ns().saturating_add(CRIT_PERIOD_NS);

    for tick in 1..=150u64 {
        sleep_until_ns(next_tick);
        let wake_ns = now_monotonic_ns();
        let (cmd, _, _, _, _) = step_crit(
            region.arena(), &mut mb_rx, &mut ring_rx, &gate, &mut sink, &mut plant, wake_ns, 1,
        );
        if (cmd.value().mm_per_s - prev_vel).abs() > 20 {
            return Err(format!("slew limit violated at tick {tick}"));
        }
        prev_vel = cmd.value().mm_per_s;
        peak_vel = peak_vel.max(prev_vel);
        if cmd.source() == CommandSource::Fallback(RejectReason::InvariantViolation("CBF_BRAKING_VIOLATION")) {
            cbf_rejects += 1;
        }
        if plant.state.dist_mm < MARGIN_MM {
            return Err(format!("CBF margin breached at tick {tick}: dist_mm={}", plant.state.dist_mm));
        }
        next_tick = next_tick.saturating_add(CRIT_PERIOD_NS);
        if cbf_rejects >= 1 && plant.state.vel_mm_s == 0 {
            break;
        }
    }

    region.arena().request_stop();
    let _ = child.finish();

    println!(
        "mode=cbf peak_vel_mm_s={peak_vel} cbf_rejects={cbf_rejects} stop_dist_mm={} margin_mm={MARGIN_MM} final_vel={}",
        plant.state.dist_mm, plant.state.vel_mm_s
    );
    if cbf_rejects == 0 {
        return Err("expected CBF_BRAKING_VIOLATION to fire against the 300 mm wall".into());
    }
    println!("PASS: CbfPolicy blocked wall collision with bounded braking and preserved margin.");
    Ok(())
}

fn run_burst_mode() -> Result<(), String> {
    let shm_path = unique_shm_path("burst");
    let region = ShmRegion::create(&shm_path).map_err(|e| format!("create shm: {e}"))?;
    let mut mb_rx = region.arena().proposal_mb.attach_reader().map_err(|e| format!("{e:?}"))?;
    let mut ring_rx = region.arena().event_ring.attach_consumer().map_err(|e| format!("{e:?}"))?;
    let gate = FirewallGate::<PdAi, CbfPolicy>::new(CbfPolicy);
    let mut sink = ActuatorSink::<VelCmd>::new();
    let mut plant = KinematicPlant::new(10_000, CRIT_PERIOD_NS, HORIZON_NS, MAX_ACCEL_MM_S2);
    let child = spawn_child("ai-flood", &shm_path, 1, 0, HORIZON_NS)?;

    let mut max_eval_ns = 0u64;
    let mut deadline_misses = 0u64;
    let mut saw_overflow = false;
    let mut next_tick = now_monotonic_ns().saturating_add(CRIT_PERIOD_NS);

    for _ in 0..50 {
        sleep_until_ns(next_tick);
        let wake_ns = now_monotonic_ns();
        let (_, _, _, ov, eval_ns) = step_crit(
            region.arena(), &mut mb_rx, &mut ring_rx, &gate, &mut sink, &mut plant, wake_ns, 1,
        );
        let finish_ns = now_monotonic_ns();
        saw_overflow |= ov;
        max_eval_ns = max_eval_ns.max(eval_ns);
        if finish_ns > next_tick.saturating_add(CRIT_PERIOD_NS) {
            deadline_misses += 1;
        }
        next_tick = next_tick.saturating_add(CRIT_PERIOD_NS);
    }

    region.arena().request_stop();
    let status = child.finish().map_err(|e| format!("wait flood: {e}"))?;
    if !status.success() {
        return Err(format!("flood child exited non-zero: {status}"));
    }

    let ring_drop = region.arena().event_ring.dropped_count();
    let mb_ow = region.arena().proposal_mb.overwritten_count();
    println!(
        "mode=burst deadline_misses={deadline_misses} max_eval_ns={max_eval_ns} ring_dropped={ring_drop} saw_overflow_flag={saw_overflow} mailbox_overwrites={mb_ow}"
    );
    if ring_drop == 0 || !saw_overflow || mb_ow == 0 {
        return Err("expected intentional flood to trigger ring overflow and mailbox overwrites".into());
    }
    if deadline_misses != 0 || max_eval_ns >= EVAL_BUDGET_NS {
        return Err("PD-Crit missed timing budget under write flood".into());
    }
    println!("PASS: PD-Crit held every deadline under back-to-back SHM write flood.");
    Ok(())
}

fn run_corrupt_mode() -> Result<(), String> {
    let shm_path = unique_shm_path("corrupt");
    let region = ShmRegion::create(&shm_path).map_err(|e| format!("create shm: {e}"))?;
    let mut mb_rx = region.arena().proposal_mb.attach_reader().map_err(|e| format!("{e:?}"))?;
    let mut ring_rx = region.arena().event_ring.attach_consumer().map_err(|e| format!("{e:?}"))?;
    let gate = FirewallGate::<PdAi, CbfPolicy>::new(CbfPolicy);
    let mut sink = ActuatorSink::<VelCmd>::new();
    let mut plant = KinematicPlant::new(5_000, CRIT_PERIOD_NS, HORIZON_NS, MAX_ACCEL_MM_S2);

    let child = spawn_child("ai", &shm_path, 1, AI_PERIOD_NS, HORIZON_NS)?;
    let mut next_tick = now_monotonic_ns().saturating_add(CRIT_PERIOD_NS);
    let mut got_warmup = false;
    for _ in 0..50 {
        sleep_until_ns(next_tick);
        let wake_ns = now_monotonic_ns();
        let (cmd, _, _, _, _) = step_crit(
            region.arena(), &mut mb_rx, &mut ring_rx, &gate, &mut sink, &mut plant, wake_ns, 1,
        );
        if cmd.source() == CommandSource::Accepted {
            got_warmup = true;
            break;
        }
        next_tick = next_tick.saturating_add(CRIT_PERIOD_NS);
    }
    if !got_warmup {
        return Err("corrupt test warmup failed".into());
    }

    // Stop writer before injecting invalid state values.
    region.arena().request_stop();
    let _ = child.finish();
    region.arena().clear_stop();

    let mut corrupt_dirty_hits = 0u64;
    unsafe { region.arena().proposal_mb.force_state_raw(3 | 0b100) };
    for _ in 0..5 {
        let wake_ns = now_monotonic_ns();
        let (cmd, err, _, _, _) = step_crit(
            region.arena(), &mut mb_rx, &mut ring_rx, &gate, &mut sink, &mut plant, wake_ns, 1,
        );
        if err == Some(ShmError::CorruptedIndex) && cmd.source() == CommandSource::NoProposalFallback {
            corrupt_dirty_hits += 1;
        }
    }

    unsafe { region.arena().proposal_mb.force_state_raw(3) };
    let (_, err_clean, _, _, _) = step_crit(
        region.arena(), &mut mb_rx, &mut ring_rx, &gate, &mut sink, &mut plant, now_monotonic_ns(), 1,
    );

    if corrupt_dirty_hits != 5 || err_clean != Some(ShmError::CorruptedIndex) {
        return Err(format!("expected repeated CorruptedIndex: dirty={corrupt_dirty_hits}/5 clean={err_clean:?}"));
    }

    unsafe {
        region.arena().proposal_mb.repair_corrupted_state(&mut mb_rx);
        region.arena().event_ring.recover_dead_producer();
    }
    let child2 = spawn_child("ai", &shm_path, 2, AI_PERIOD_NS, HORIZON_NS)?;
    let mut recovered = false;
    next_tick = now_monotonic_ns().saturating_add(CRIT_PERIOD_NS);
    for _ in 0..50 {
        sleep_until_ns(next_tick);
        let wake_ns = now_monotonic_ns();
        let (cmd, err, _, _, _) = step_crit(
            region.arena(), &mut mb_rx, &mut ring_rx, &gate, &mut sink, &mut plant, wake_ns, 2,
        );
        if err.is_none() && cmd.source() == CommandSource::Accepted {
            recovered = true;
            break;
        }
        next_tick = next_tick.saturating_add(CRIT_PERIOD_NS);
    }
    region.arena().request_stop();
    let _ = child2.finish();

    println!("mode=corrupt dirty_hits={corrupt_dirty_hits}/5 clean_hit={:?} recovered={recovered}", err_clean == Some(ShmError::CorruptedIndex));
    if !recovered {
        return Err("failed to recover after repair_corrupted_state".into());
    }
    println!("PASS: CorruptedIndex failed closed on every tick until supervisor repair.");
    Ok(())
}

fn run_sigkill_mode() -> Result<(), String> {
    let shm_path = unique_shm_path("sigkill");
    let region = ShmRegion::create(&shm_path).map_err(|e| format!("create shm: {e}"))?;
    let mut mb_rx = region.arena().proposal_mb.attach_reader().map_err(|e| format!("{e:?}"))?;
    let mut ring_rx = region.arena().event_ring.attach_consumer().map_err(|e| format!("{e:?}"))?;
    let gate = FirewallGate::<PdAi, CbfPolicy>::new(CbfPolicy);
    let mut sink = ActuatorSink::<VelCmd>::new();
    let mut plant = KinematicPlant::new(5_000, CRIT_PERIOD_NS, HORIZON_NS, MAX_ACCEL_MM_S2);

    let child1 = spawn_child("ai", &shm_path, 1, AI_PERIOD_NS, HORIZON_NS)?;
    let pid1 = child1.id();
    let mut accepted_e1 = 0u64;
    let mut next_tick = now_monotonic_ns().saturating_add(CRIT_PERIOD_NS);
    for _ in 0..50 {
        sleep_until_ns(next_tick);
        let (cmd, _, _, _, _) = step_crit(
            region.arena(), &mut mb_rx, &mut ring_rx, &gate, &mut sink, &mut plant, now_monotonic_ns(), 1,
        );
        if cmd.source() == CommandSource::Accepted {
            accepted_e1 += 1;
        }
        next_tick = next_tick.saturating_add(CRIT_PERIOD_NS);
        if accepted_e1 >= 5 {
            break;
        }
    }
    if accepted_e1 < 5 {
        return Err("sigkill warmup failed".into());
    }

    // Hard kill skips Rust Drop in child1.
    send_signal(pid1, SIGKILL).map_err(|e| format!("SIGKILL: {e}"))?;
    let status1 = child1.finish().map_err(|e| format!("wait child1: {e}"))?;
    if status1.success() {
        return Err("expected child1 to terminate abnormally after SIGKILL".into());
    }

    let stale_lock_confirmed = matches!(
        region.arena().proposal_mb.attach_writer(),
        Err(ShmError::AlreadyClaimed)
    );
    if !stale_lock_confirmed {
        return Err("expected AlreadyClaimed immediately after SIGKILL".into());
    }

    let free_back = unsafe { region.arena().proposal_mb.recover_dead_writer(&mb_rx) }
        .map_err(|e| format!("recover_dead_writer: {e:?}"))?;
    unsafe { region.arena().event_ring.recover_dead_producer() };

    // Bump local epoch to 2 so pre-crash frames in `rx.front` fail StaleEpoch immediately.
    let epoch = 2u64;
    let (stale_cmd, _, _, _, _) = step_crit(
        region.arena(), &mut mb_rx, &mut ring_rx, &gate, &mut sink, &mut plant, now_monotonic_ns(), epoch,
    );
    let stale_epoch_rejected = stale_cmd.source() == CommandSource::Fallback(RejectReason::StaleEpoch);

    // Respawn clean writer under epoch 2 without restarting PD-Crit.
    let child2 = spawn_child("ai", &shm_path, epoch, AI_PERIOD_NS, HORIZON_NS)?;
    let mut accepted_e2 = 0u64;
    next_tick = now_monotonic_ns().saturating_add(CRIT_PERIOD_NS);
    for _ in 0..50 {
        sleep_until_ns(next_tick);
        let (cmd, _, _, _, _) = step_crit(
            region.arena(), &mut mb_rx, &mut ring_rx, &gate, &mut sink, &mut plant, now_monotonic_ns(), epoch,
        );
        if cmd.source() == CommandSource::Accepted {
            accepted_e2 += 1;
        }
        next_tick = next_tick.saturating_add(CRIT_PERIOD_NS);
        if accepted_e2 >= 5 {
            break;
        }
    }
    region.arena().request_stop();
    let status2 = child2.finish().map_err(|e| format!("wait child2: {e}"))?;
    if !status2.success() {
        return Err(format!("child2 exited non-zero: {status2}"));
    }

    println!(
        "mode=sigkill stale_lock_confirmed={stale_lock_confirmed} free_back={free_back} stale_epoch_rejected={stale_epoch_rejected} accepted_e1={accepted_e1} accepted_e2={accepted_e2}"
    );
    if !stale_epoch_rejected || accepted_e2 < 5 {
        return Err("SIGKILL recovery failed epoch or respawn check".into());
    }
    println!("PASS: Recovered from SIGKILL via free-slot recomputation and epoch bump without restarting PD-Crit.");
    Ok(())
}

fn percentile(sorted: &[u64], num: usize, den: usize) -> u64 {
    if sorted.is_empty() {
        return 0;
    }
    let rank = (sorted.len() * num).div_ceil(den);
    sorted[rank.saturating_sub(1).min(sorted.len() - 1)]
}

fn run_bench_mode(ticks: usize, period_us: u64, load_threads: usize, use_rt: bool) -> Result<(), String> {
    if ticks == 0 || period_us == 0 {
        return Err("--ticks and --period-us must be > 0".into());
    }
    let period_ns = period_us.saturating_mul(1_000);
    let ai_period_ns = (period_ns / 2).max(200_000);
    let horizon_ns = (period_ns * 4).max(5_000_000);

    let shm_path = unique_shm_path("bench");
    let region = ShmRegion::create(&shm_path).map_err(|e| format!("create shm: {e}"))?;
    let mut mb_rx = region.arena().proposal_mb.attach_reader().map_err(|e| format!("{e:?}"))?;
    let mut ring_rx = region.arena().event_ring.attach_consumer().map_err(|e| format!("{e:?}"))?;
    let gate = FirewallGate::<PdAi, CbfPolicy>::new(CbfPolicy);
    let mut sink = ActuatorSink::<VelCmd>::new();
    let bench_max_accel = ((20u128 * 1_000_000_000u128) / period_ns as u128)
        .clamp(2_000, i32::MAX as u128) as i32;
    let mut plant = KinematicPlant::new(100_000, period_ns, horizon_ns, bench_max_accel);

    let stop_load = Arc::new(AtomicBool::new(false));
    let mut workers = Vec::with_capacity(load_threads);
    for id in 0..load_threads {
        let stop = Arc::clone(&stop_load);
        workers.push(thread::spawn(move || {
            let mut x = 0x9E37_79B9_7F4A_7C15u64 ^ (id as u64 + 1);
            while !stop.load(Ordering::Relaxed) {
                x ^= x << 13;
                x ^= x >> 7;
                x ^= x << 17;
                black_box(x);
            }
        }));
    }

    let child = spawn_child("ai", &shm_path, 1, ai_period_ns, horizon_ns)?;

    // Request SCHED_FIFO + mlockall after spawning load threads and PD-AI so only
    // PD-Crit's control thread runs RT while contention remains normal CFS.
    let rt_status = if use_rt {
        match try_enable_rt(50) {
            Ok(()) => String::from("SCHED_FIFO(50)+mlockall"),
            Err(e) => format!("fallback_cfs ({e})"),
        }
    } else {
        String::from("CFS")
    };

    let mut eval_samples = Vec::with_capacity(ticks);
    let mut jitter_samples = Vec::with_capacity(ticks);
    let mut deadline_misses = 0u64;
    let mut accepted = 0u64;
    let mut expired = 0u64;

    // Warm up 50 ms so AI and load threads are active before recording tick 0.
    sleep_until_ns(now_monotonic_ns().saturating_add(50_000_000));
    let mut next_tick = now_monotonic_ns().saturating_add(period_ns);
    for _ in 0..ticks {
        sleep_until_ns(next_tick);
        let wake_ns = now_monotonic_ns();
        let (cmd, _, _, _, eval_ns) = step_crit(
            region.arena(), &mut mb_rx, &mut ring_rx, &gate, &mut sink, &mut plant, wake_ns, 1,
        );
        let finish_ns = now_monotonic_ns();
        eval_samples.push(eval_ns);
        jitter_samples.push(wake_ns.saturating_sub(next_tick));
        if finish_ns > next_tick.saturating_add(period_ns) {
            deadline_misses += 1;
        }
        match cmd.source() {
            CommandSource::Accepted => accepted += 1,
            CommandSource::Fallback(RejectReason::ExpiredHorizon) => expired += 1,
            _ => {}
        }
        next_tick = next_tick.saturating_add(period_ns);
    }

    region.arena().request_stop();
    let _ = child.finish();
    stop_load.store(true, Ordering::Release);
    for w in workers {
        let _ = w.join();
    }

    eval_samples.sort_unstable();
    jitter_samples.sort_unstable();
    let eval_p999 = percentile(&eval_samples, 999, 1000);
    let jit_p999 = percentile(&jitter_samples, 999, 1000);

    println!("mode=bench ticks={ticks} period_us={period_us} load_threads={load_threads} rt_status=\"{rt_status}\"");
    println!(
        "eval_ns   p50={} p95={} p99={} p99.9={} max={}",
        percentile(&eval_samples, 50, 100),
        percentile(&eval_samples, 95, 100),
        percentile(&eval_samples, 99, 100),
        eval_p999,
        eval_samples.last().copied().unwrap_or(0),
    );
    println!(
        "jitter_ns p50={} p95={} p99={} p99.9={} max={}",
        percentile(&jitter_samples, 50, 100),
        percentile(&jitter_samples, 95, 100),
        percentile(&jitter_samples, 99, 100),
        jit_p999,
        jitter_samples.last().copied().unwrap_or(0),
    );
    println!(
        "deadline_misses={deadline_misses} accepted={accepted} expired_fallbacks={expired} ring_dropped={}",
        region.arena().event_ring.dropped_count()
    );
    let gate_hint = if deadline_misses == 0 && jit_p999 < period_ns / 2 {
        "LINUX_OK_AT_THIS_PERIOD"
    } else {
        "CONSIDER_RT_KERNEL_MCU_OR_SEL4"
    };
    println!("rt_gate={gate_hint} (eval_p99.9={eval_p999}ns, jitter_p99.9={jit_p999}ns vs period={period_ns}ns)");
    println!("PASS: bench completed.");
    Ok(())
}

fn parse_udp_sensor_packet(buf: &[u8], fallback_seq: u32) -> Option<SensorFrame> {
    if buf.len() == 16 {
        let dist_mm = i64::from_le_bytes(buf[0..8].try_into().ok()?);
        let closing_mm_s = i32::from_le_bytes(buf[8..12].try_into().ok()?);
        let seq = u32::from_le_bytes(buf[12..16].try_into().ok()?);
        return Some(SensorFrame {
            dist_mm,
            closing_mm_s,
            seq,
        });
    }
    let text = core::str::from_utf8(buf).ok()?.trim();
    let mut parts = text.split_whitespace();
    let dist_mm: i64 = parts.next()?.parse().ok()?;
    let closing_mm_s: i32 = parts.next().and_then(|s| s.parse().ok()).unwrap_or(0);
    Some(SensorFrame {
        dist_mm,
        closing_mm_s,
        seq: fallback_seq,
    })
}

fn encode_sensor_packet(frame: SensorFrame) -> [u8; 16] {
    let mut out = [0u8; 16];
    out[0..8].copy_from_slice(&frame.dist_mm.to_le_bytes());
    out[8..12].copy_from_slice(&frame.closing_mm_s.to_le_bytes());
    out[12..16].copy_from_slice(&frame.seq.to_le_bytes());
    out
}

fn run_io_role(shm_path: &Path, udp_bind: &str, epoch: u64, horizon_ns: u64) -> Result<(), String> {
    let region = ShmRegion::open(shm_path).map_err(|e| format!("io open shm: {e}"))?;
    let mut sensor_tx = region
        .arena()
        .sensor_ring
        .attach_producer()
        .map_err(|e| format!("io attach sensor_ring: {e:?}"))?;
    let sock = UdpSocket::bind(udp_bind).map_err(|e| format!("io bind {udp_bind}: {e}"))?;
    sock.set_read_timeout(Some(Duration::from_millis(5)))
        .map_err(|e| format!("io timeout: {e}"))?;

    let mut buf = [0u8; 128];
    let mut seq = 0u32;
    while !region.arena().is_stop_requested() {
        match sock.recv(&mut buf) {
            Ok(n) => {
                seq = seq.wrapping_add(1);
                if let Some(frame) = parse_udp_sensor_packet(&buf[..n], seq) {
                    let tag = Tag::new(now_monotonic_ns(), 0);
                    let _ = sensor_tx.push(tag, horizon_ns, epoch, frame);
                }
            }
            Err(e)
                if e.kind() == std::io::ErrorKind::WouldBlock
                    || e.kind() == std::io::ErrorKind::TimedOut => {}
            Err(e) => return Err(format!("io udp recv: {e}")),
        }
    }
    Ok(())
}

fn run_reflex_role(shm_path: &Path, epoch: u64, horizon_ns: u64) -> Result<(), String> {
    let region = ShmRegion::open(shm_path).map_err(|e| format!("reflex open shm: {e}"))?;
    let mut sensor_rx = region
        .arena()
        .sensor_ring
        .attach_consumer()
        .map_err(|e| format!("reflex attach sensor_ring: {e:?}"))?;
    let mut reflex_tx = region
        .arena()
        .reflex_ring
        .attach_producer()
        .map_err(|e| format!("reflex attach reflex_ring: {e:?}"))?;
    let mut reflex_mb_tx = region
        .arena()
        .reflex_mb
        .attach_writer()
        .map_err(|e| format!("reflex attach reflex_mb: {e:?}"))?;

    let mut detector = LifReflexDetector::default_robot();
    while !region.arena().is_stop_requested() {
        let mut drained = false;
        while let Some(env) = sensor_rx.pop() {
            drained = true;
            if let Some(spike) = detector.ingest(env.payload) {
                let tag = Tag::new(now_monotonic_ns(), 0);
                let _ = reflex_tx.push(tag, horizon_ns, epoch, spike);

                // Fast-path emergency brake proposal to PD-Crit on severe loom spikes.
                if spike.polarity > 0 && spike.severity >= 600 {
                    let cur_v = region.arena().crit_vel_feedback.load(Ordering::Acquire);
                    let brake_v = cur_v.saturating_sub(20).max(0);
                    let _ = reflex_mb_tx.publish(
                        tag,
                        horizon_ns,
                        epoch,
                        VelCmd {
                            mm_per_s: brake_v,
                            seq: spike.seq,
                        },
                    );
                }
            }
        }
        region
            .arena()
            .reflex_frames_in
            .store(detector.frames_in, Ordering::Release);
        region
            .arena()
            .reflex_spikes_out
            .store(detector.spikes_out, Ordering::Release);

        if !drained {
            let next_poll = now_monotonic_ns().saturating_add(1_000_000); // 1 ms idle poll
            sleep_until_ns(next_poll);
        }
    }
    Ok(())
}

fn run_ai_mlp_role(
    shm_path: &Path,
    epoch: u64,
    ai_period_ns: u64,
    horizon_ns: u64,
    hostile: bool,
) -> Result<(), String> {
    let region = ShmRegion::open(shm_path).map_err(|e| format!("ai-mlp open shm: {e}"))?;
    let mut reflex_rx = region
        .arena()
        .reflex_ring
        .attach_consumer()
        .map_err(|e| format!("ai-mlp attach reflex_ring: {e:?}"))?;
    let mut mb_tx = region
        .arena()
        .proposal_mb
        .attach_writer()
        .map_err(|e| format!("ai-mlp attach proposal_mb: {e:?}"))?;

    let policy = TinyAiPolicy::new(MAX_SPEED_MM_S, 15, hostile);
    let mut latest_spike = None;
    let mut seq = 0u32;
    let mut next_tick = now_monotonic_ns();

    while !region.arena().is_stop_requested() {
        while let Some(env) = reflex_rx.pop() {
            latest_spike = Some(env.payload);
        }
        let now = now_monotonic_ns();
        seq = seq.wrapping_add(1);
        let cur_v = region.arena().crit_vel_feedback.load(Ordering::Acquire);
        let cmd = policy.infer(cur_v, latest_spike, seq);
        let tag = Tag::new(now, 0);
        mb_tx
            .publish(tag, horizon_ns, epoch, cmd)
            .map_err(|e| format!("ai-mlp publish: {e:?}"))?;

        let after = now_monotonic_ns();
        next_tick = next_tick.saturating_add(ai_period_ns);
        if next_tick <= after {
            next_tick = after.saturating_add(ai_period_ns);
        }
        sleep_until_ns(next_tick);
    }
    Ok(())
}

fn run_pipeline_mode(hostile: bool, udp_bind_opt: Option<&str>) -> Result<(), String> {
    let shm_path = unique_shm_path(if hostile { "pipe-hostile" } else { "pipe-nom" });
    let region = ShmRegion::create(&shm_path).map_err(|e| format!("create shm: {e}"))?;
    let start_dist_mm = 420i64;
    region
        .arena()
        .crit_dist_feedback
        .store(start_dist_mm, Ordering::Release);

    let mut mb_rx = region
        .arena()
        .proposal_mb
        .attach_reader()
        .map_err(|e| format!("crit attach proposal_mb: {e:?}"))?;
    let mut reflex_mb_rx = region
        .arena()
        .reflex_mb
        .attach_reader()
        .map_err(|e| format!("crit attach reflex_mb: {e:?}"))?;

    let ai_gate = FirewallGate::<PdAi, CbfPolicy>::new(CbfPolicy);
    let reflex_gate = FirewallGate::<PdReflex, CbfPolicy>::new(CbfPolicy);
    let mut sink = ActuatorSink::<VelCmd>::new();
    let mut plant = KinematicPlant::new(start_dist_mm, CRIT_PERIOD_NS, HORIZON_NS, MAX_ACCEL_MM_S2);
    let epoch = 1u64;

    // Pick a free ephemeral UDP port on loopback if the user didn't pass `--udp-bind`.
    let udp_addr = match udp_bind_opt {
        Some(addr) => addr.to_string(),
        None => {
            let probe = UdpSocket::bind("127.0.0.1:0").map_err(|e| format!("probe port: {e}"))?;
            probe
                .local_addr()
                .map_err(|e| format!("local_addr: {e}"))?
                .to_string()
        }
    };

    let exe = std::env::current_exe().map_err(|e| format!("current_exe: {e}"))?;
    let shm_str = shm_path.to_str().ok_or("non-utf8 shm path")?;

    let io_child = ChildGuard(Some(
        Command::new(&exe)
            .args([
                "--role",
                "io",
                "--shm",
                shm_str,
                "--udp-bind",
                &udp_addr,
                "--epoch",
                &epoch.to_string(),
                "--horizon-ns",
                &HORIZON_NS.to_string(),
            ])
            .spawn()
            .map_err(|e| format!("spawn io: {e}"))?,
    ));
    let reflex_child = ChildGuard(Some(
        Command::new(&exe)
            .args([
                "--role",
                "reflex",
                "--shm",
                shm_str,
                "--epoch",
                &epoch.to_string(),
                "--horizon-ns",
                &HORIZON_NS.to_string(),
            ])
            .spawn()
            .map_err(|e| format!("spawn reflex: {e}"))?,
    ));
    let mut ai_args = vec![
        "--role".to_string(),
        "ai-mlp".to_string(),
        "--shm".to_string(),
        shm_str.to_string(),
        "--epoch".to_string(),
        epoch.to_string(),
        "--ai-period-ns".to_string(),
        AI_PERIOD_NS.to_string(),
        "--horizon-ns".to_string(),
        HORIZON_NS.to_string(),
    ];
    if hostile {
        ai_args.push("--hostile".to_string());
    }
    let ai_child = ChildGuard(Some(
        Command::new(&exe)
            .args(&ai_args)
            .spawn()
            .map_err(|e| format!("spawn ai-mlp: {e}"))?,
    ));

    // Loopback UDP sensor feeder (runs unless user passed an explicit external `--udp-bind`).
    let stop_feeder = Arc::new(AtomicBool::new(false));
    let feeder_handle = if udp_bind_opt.is_none() {
        let stop = Arc::clone(&stop_feeder);
        let target = udp_addr.clone();
        let shm_clone = shm_path.clone();
        Some(thread::spawn(move || {
            let Ok(reg) = ShmRegion::open(&shm_clone) else {
                return;
            };
            let Ok(sock) = UdpSocket::bind("127.0.0.1:0") else {
                return;
            };
            // Give PD-IO 15 ms to finish binding its socket.
            sleep_until_ns(now_monotonic_ns().saturating_add(15_000_000));
            let mut seq = 0u32;
            let mut next = now_monotonic_ns();
            while !stop.load(Ordering::Relaxed) && !reg.arena().is_stop_requested() {
                seq = seq.wrapping_add(1);
                let dist_mm = reg.arena().crit_dist_feedback.load(Ordering::Acquire);
                let vel = reg.arena().crit_vel_feedback.load(Ordering::Acquire);
                // First 12 frames are static (+/-1 mm jitter) to test LIF sparse suppression.
                let (d_out, v_out) = if seq <= 12 {
                    (start_dist_mm + (seq as i64 % 2), 0)
                } else {
                    (dist_mm, vel)
                };
                let pkt = encode_sensor_packet(SensorFrame {
                    dist_mm: d_out,
                    closing_mm_s: v_out,
                    seq,
                });
                let _ = sock.send_to(&pkt, &target);
                next = next.saturating_add(5_000_000); // 200 Hz sensor feed
                sleep_until_ns(next);
            }
        }))
    } else {
        None
    };

    let mut ai_accepted = 0u64;
    let mut cbf_overrides = 0u64;
    let mut reflex_brakes = 0u64;
    let mut deadline_misses = 0u64;
    let mut max_eval_ns = 0u64;
    let mut min_dist_mm = start_dist_mm;
    let mut peak_vel = 0i32;

    let mut next_tick = now_monotonic_ns().saturating_add(CRIT_PERIOD_NS);
    for tick in 1..=160u64 {
        sleep_until_ns(next_tick);
        let wake_ns = now_monotonic_ns();

        let ai_cmd = match mb_rx.latest_envelope() {
            Ok(Some(env)) => {
                let pkt = DomainPacket::<PdAi, _>::new(Untrusted::new(
                    env.payload,
                    env.header.tag,
                    env.header.horizon_ns,
                    env.header.expected_epoch,
                ));
                ai_gate.verify_packet(&pkt, &plant.state, wake_ns, epoch)
            }
            Ok(None) | Err(_) => ai_gate.fallback_cmd(&plant.state, wake_ns),
        };

        // Arbitrate with PD-Reflex fast-path brake proposal if fresh and safer.
        let mut chosen = ai_cmd;
        if let Ok(Some(env)) = reflex_mb_rx.latest_envelope() {
            let rpkt = DomainPacket::<PdReflex, _>::new(Untrusted::new(
                env.payload,
                env.header.tag,
                env.header.horizon_ns,
                env.header.expected_epoch,
            ));
            let rcmd = reflex_gate.verify_packet(&rpkt, &plant.state, wake_ns, epoch);
            if rcmd.source() == CommandSource::Accepted
                && rcmd.value().mm_per_s < chosen.value().mm_per_s
            {
                chosen = rcmd;
                reflex_brakes += 1;
            }
        }

        sink.commit(chosen);
        plant.apply(chosen.value().mm_per_s);
        region
            .arena()
            .crit_vel_feedback
            .store(plant.state.vel_mm_s, Ordering::Release);
        region
            .arena()
            .crit_dist_feedback
            .store(plant.state.dist_mm, Ordering::Release);

        let finish_ns = now_monotonic_ns();
        max_eval_ns = max_eval_ns.max(finish_ns.saturating_sub(wake_ns));
        if finish_ns > next_tick.saturating_add(CRIT_PERIOD_NS) {
            deadline_misses += 1;
        }
        min_dist_mm = min_dist_mm.min(plant.state.dist_mm);
        peak_vel = peak_vel.max(plant.state.vel_mm_s);

        match ai_cmd.source() {
            CommandSource::Accepted => ai_accepted += 1,
            CommandSource::Fallback(RejectReason::InvariantViolation("CBF_BRAKING_VIOLATION")) => {
                cbf_overrides += 1;
            }
            _ => {}
        }

        if plant.state.dist_mm < MARGIN_MM {
            return Err(format!(
                "pipeline breached safety margin at tick {tick}: dist_mm={}",
                plant.state.dist_mm
            ));
        }

        next_tick = next_tick.saturating_add(CRIT_PERIOD_NS);
        // Exit early once the robot has accelerated and come to a clean safe stop near the obstacle.
        if peak_vel >= 150 && plant.state.vel_mm_s == 0 && tick >= 40 {
            break;
        }
    }

    stop_feeder.store(true, Ordering::Release);
    region.arena().request_stop();
    if let Some(h) = feeder_handle {
        let _ = h.join();
    }
    let _ = io_child.finish();
    let _ = reflex_child.finish();
    let _ = ai_child.finish();

    let frames_in = region.arena().reflex_frames_in.load(Ordering::Acquire);
    let spikes_out = region.arena().reflex_spikes_out.load(Ordering::Acquire);
    let sparsity_pct = if frames_in > 0 {
        ((frames_in.saturating_sub(spikes_out)) * 100) / frames_in
    } else {
        0
    };

    println!(
        "mode=pipeline hostile={hostile} udp={udp_addr} sensor_frames={frames_in} reflex_spikes={spikes_out} sparsity_pct={sparsity_pct}%"
    );
    println!(
        "peak_vel={peak_vel} ai_accepted={ai_accepted} cbf_overrides={cbf_overrides} reflex_brakes={reflex_brakes} min_dist_mm={min_dist_mm} margin_mm={MARGIN_MM} final_vel={}",
        plant.state.vel_mm_s
    );
    println!(
        "deadline_misses={deadline_misses} max_eval_ns={max_eval_ns} (budget={EVAL_BUDGET_NS}) commits={}",
        sink.commit_count()
    );

    if deadline_misses != 0 || max_eval_ns >= EVAL_BUDGET_NS {
        return Err("pipeline missed timing budget".into());
    }
    if frames_in < 10 || spikes_out == 0 || spikes_out >= frames_in {
        return Err(format!(
            "expected sparse LIF spikes: frames_in={frames_in} spikes_out={spikes_out}"
        ));
    }
    if ai_accepted == 0 {
        return Err("expected at least one Accepted MLP proposal".into());
    }
    if hostile && cbf_overrides == 0 && reflex_brakes == 0 {
        return Err("expected CBF override or reflex brake against hostile MLP".into());
    }

    println!("PASS: 4-process UDP -> PD-IO -> PD-Reflex(LIF) -> PD-AI(MLP) -> PD-Crit(CBF) pipeline held every deadline and safety margin.");
    Ok(())
}

fn run_trade_io_role(shm_path: &Path, udp_bind: &str, horizon_ns: u64) -> Result<(), String> {
    let region = ShmRegion::open(shm_path).map_err(|e| format!("trade-io open shm: {e}"))?;
    let mut tick_tx = region
        .arena()
        .tick_ring
        .attach_producer()
        .map_err(|e| format!("trade-io attach tick_ring: {e:?}"))?;
    let mut trade_tx = region
        .arena()
        .trade_mb
        .attach_writer()
        .map_err(|e| format!("trade-io attach trade_mb: {e:?}"))?;
    let sock = UdpSocket::bind(udp_bind).map_err(|e| format!("trade-io bind {udp_bind}: {e}"))?;
    sock.set_read_timeout(Some(Duration::from_millis(5)))
        .map_err(|e| format!("trade-io timeout: {e}"))?;

    let mut buf = [0u8; 256];
    let mut seq = 0u32;
    while !region.arena().is_stop_requested() {
        match sock.recv(&mut buf) {
            Ok(n) => {
                let Ok(text) = core::str::from_utf8(&buf[..n]) else {
                    continue;
                };
                for line in text.lines() {
                    let mut parts = line.split_whitespace();
                    let Some(cmd) = parts.next() else { continue };
                    let now = now_monotonic_ns();
                    seq = seq.wrapping_add(1);
                    let cur_epoch = region.arena().trade_epoch.load(Ordering::Acquire);
                    match cmd {
                        "TICK" => {
                            let Some(price_micro) = parts.next().and_then(|s| s.parse::<i64>().ok()) else { continue };
                            let spread_bps = parts.next().and_then(|s| s.parse::<u32>().ok()).unwrap_or(20);
                            let liquidity_k = parts.next().and_then(|s| s.parse::<u32>().ok()).unwrap_or(500);
                            region.arena().latest_price_micro.store(price_micro, Ordering::Release);
                            region.arena().latest_spread_bps.store(spread_bps as u64, Ordering::Release);
                            let _ = tick_tx.push(
                                Tag::new(now, 0),
                                horizon_ns,
                                cur_epoch,
                                MarketTick {
                                    price_micro,
                                    spread_bps,
                                    liquidity_k,
                                    seq,
                                    _pad: 0,
                                },
                            );
                        }
                        "ORDER" => {
                            let Some(side_str) = parts.next() else { continue };
                            let notional = parts.next().and_then(|s| s.parse::<i64>().ok()).unwrap_or(0);
                            let slip = parts.next().and_then(|s| s.parse::<u32>().ok()).unwrap_or(50);
                            let age_ms = parts.next().and_then(|s| s.parse::<u64>().ok()).unwrap_or(0);
                            let prop_epoch = parts.next().and_then(|s| s.parse::<u64>().ok()).unwrap_or(cur_epoch);
                            let prop = match side_str {
                                "BUY" => OrderProposal::buy(notional, slip, seq),
                                "SELL" => OrderProposal::sell(notional, slip, seq),
                                "FLATTEN" => OrderProposal::flatten(seq),
                                _ => OrderProposal::hold(seq),
                            };
                            let tag_ns = now.saturating_sub(age_ms.saturating_mul(1_000_000));
                            let _ = trade_tx.publish(Tag::new(tag_ns, 0), horizon_ns, prop_epoch, prop);
                        }
                        "EPOCH" => {
                            region.arena().trade_epoch.fetch_add(1, Ordering::AcqRel);
                        }
                        "STOP" => {
                            region.arena().request_stop();
                            break;
                        }
                        _ => {}
                    }
                }
            }
            Err(e)
                if e.kind() == std::io::ErrorKind::WouldBlock
                    || e.kind() == std::io::ErrorKind::TimedOut => {}
            Err(e) => return Err(format!("trade-io udp recv: {e}")),
        }
    }
    Ok(())
}

fn run_trade_reflex_role(shm_path: &Path, horizon_ns: u64) -> Result<(), String> {
    let region = ShmRegion::open(shm_path).map_err(|e| format!("trade-reflex open shm: {e}"))?;
    let mut tick_rx = region
        .arena()
        .tick_ring
        .attach_consumer()
        .map_err(|e| format!("trade-reflex attach tick_ring: {e:?}"))?;
    let mut reflex_tx = region
        .arena()
        .trade_reflex_mb
        .attach_writer()
        .map_err(|e| format!("trade-reflex attach trade_reflex_mb: {e:?}"))?;

    let mut det = MarketReflexDetector::default_market();
    while !region.arena().is_stop_requested() {
        let mut drained = false;
        while let Some(env) = tick_rx.pop() {
            drained = true;
            if let Some(spike) = det.ingest(env.payload) {
                if spike.polarity > 0 && spike.severity >= 600 {
                    let now = now_monotonic_ns();
                    let cur_epoch = region.arena().trade_epoch.load(Ordering::Acquire);
                    let _ = reflex_tx.publish(
                        Tag::new(now, 0),
                        horizon_ns,
                        cur_epoch,
                        OrderProposal::flatten(spike.seq),
                    );
                }
            }
        }
        region.arena().reflex_frames_in.store(det.ticks_in, Ordering::Release);
        region.arena().reflex_spikes_out.store(det.spikes_out, Ordering::Release);
        if !drained {
            sleep_until_ns(now_monotonic_ns().saturating_add(1_000_000));
        }
    }
    Ok(())
}

fn run_trade_paper_mode(allow_short: bool, udp_bind_opt: Option<&str>) -> Result<(), String> {
    let shm_path = unique_shm_path("trade-paper");
    let region = ShmRegion::create(&shm_path).map_err(|e| format!("create shm: {e}"))?;
    let mut trade_rx = region
        .arena()
        .trade_mb
        .attach_reader()
        .map_err(|e| format!("crit attach trade_mb: {e:?}"))?;
    let mut reflex_rx = region
        .arena()
        .trade_reflex_mb
        .attach_reader()
        .map_err(|e| format!("crit attach trade_reflex_mb: {e:?}"))?;

    let ai_gate = FirewallGate::<PdAi, TradingRiskPolicy>::new(TradingRiskPolicy);
    let reflex_gate = FirewallGate::<PdReflex, TradingRiskPolicy>::new(TradingRiskPolicy);
    let mut sink = ActuatorSink::<OrderProposal>::new();

    let mut risk = RiskState {
        equity_cents: 100_000,      // $1,000.00 paper account
        peak_equity_cents: 100_000,
        position_cents: 0,
        max_position_cents: 30_000, // $300.00 max exposure
        max_order_cents: 15_000,    // $150.00 max single order
        max_drawdown_bps: 500,      // 5% max drawdown
        max_spread_bps: 150,        // 1.5% max spread
        max_slippage_bps: 100,      // 1.0% max slippage
        current_spread_bps: 20,
        orders_in_window: 0,
        max_orders_per_window: 10,
        allow_short,
        halted: false,
    };

    let udp_addr = match udp_bind_opt {
        Some(addr) => addr.to_string(),
        None => {
            let probe = UdpSocket::bind("127.0.0.1:0").map_err(|e| format!("probe port: {e}"))?;
            probe.local_addr().map_err(|e| format!("local_addr: {e}"))?.to_string()
        }
    };

    let exe = std::env::current_exe().map_err(|e| format!("current_exe: {e}"))?;
    let shm_str = shm_path.to_str().ok_or("non-utf8 shm path")?;

    let io_child = ChildGuard(Some(
        Command::new(&exe)
            .args([
                "--role",
                "trade-io",
                "--shm",
                shm_str,
                "--udp-bind",
                &udp_addr,
                "--horizon-ns",
                &HORIZON_NS.to_string(),
            ])
            .spawn()
            .map_err(|e| format!("spawn trade-io: {e}"))?,
    ));
    let reflex_child = ChildGuard(Some(
        Command::new(&exe)
            .args([
                "--role",
                "trade-reflex",
                "--shm",
                shm_str,
                "--horizon-ns",
                &HORIZON_NS.to_string(),
            ])
            .spawn()
            .map_err(|e| format!("spawn trade-reflex: {e}"))?,
    ));

    let live_external = udp_bind_opt.is_some();
    let feeder = if !live_external {
        let target = udp_addr.clone();
        Some(thread::spawn(move || {
            let Ok(sock) = UdpSocket::bind("127.0.0.1:0") else { return };
            sleep_until_ns(now_monotonic_ns().saturating_add(25_000_000));
            let script = [
                // 1. Calm ticks + valid $100 BUY -> Accepted
                "TICK 1000000 20 500\n",
                "TICK 1000500 20 500\n",
                "ORDER BUY 10000 50\n",
                // 2. Hostile $250 BUY (> $150 limit) -> EXCEEDS_MAX_ORDER
                "ORDER BUY 25000 50\n",
                // 3. Stale BUY (age_ms=200 > 30ms horizon) -> ExpiredHorizon
                "ORDER BUY 5000 50 200 1\n",
                // 4. Wide spread (180 bps > 150 bps order limit, below 200 bps reflex halt) -> SPREAD_TOO_WIDE
                "TICK 1000500 180 500\n",
                "ORDER BUY 5000 50\n",
                // 5. Flash crash (-10%) + liquidity rug (-60%) -> PD-Reflex emergency FLATTEN
                "TICK 900000 260 200\n",
                "STOP\n",
            ];
            for msg in script {
                let _ = sock.send_to(msg.as_bytes(), &target);
                sleep_until_ns(now_monotonic_ns().saturating_add(25_000_000));
            }
        }))
    } else {
        println!("trade-paper listening on udp://{udp_addr} (send TICK / ORDER / EPOCH / STOP)");
        None
    };

    let mut accepted = 0u64;
    let mut blocked_oversize = 0u64;
    let mut blocked_stale = 0u64;
    let mut blocked_spread = 0u64;
    let mut reflex_flattens = 0u64;
    let mut last_ai_seq = 0u32;
    let mut last_reflex_seq = 0u32;

    let mut next_tick = now_monotonic_ns().saturating_add(CRIT_PERIOD_NS);
    let max_ticks = if live_external { u64::MAX } else { 80 };
    for _ in 0..max_ticks {
        if region.arena().is_stop_requested() {
            break;
        }
        sleep_until_ns(next_tick);
        let wake_ns = now_monotonic_ns();
        let epoch = region.arena().trade_epoch.load(Ordering::Acquire);
        risk.current_spread_bps = region.arena().latest_spread_bps.load(Ordering::Acquire) as u32;

        // 1. Check PD-Reflex fast-path emergency flatten first.
        if let Ok(Some(env)) = reflex_rx.latest_envelope() {
            if env.payload.seq != last_reflex_seq {
                last_reflex_seq = env.payload.seq;
                let rpkt = DomainPacket::<PdReflex, _>::new(Untrusted::new(
                    env.payload,
                    env.header.tag,
                    env.header.horizon_ns,
                    env.header.expected_epoch,
                ));
                let rcmd = reflex_gate.verify_packet(&rpkt, &risk, wake_ns, epoch);
                if rcmd.source() == CommandSource::Accepted && rcmd.value().side == SIDE_FLATTEN {
                    sink.commit(rcmd);
                    if risk.position_cents != 0 {
                        risk.position_cents = 0;
                        risk.halted = true;
                        reflex_flattens += 1;
                        if live_external {
                            println!("REFLEX_FLATTEN seq={} -> position=0 halted=true", env.payload.seq);
                        }
                    }
                }
            }
        }

        // 2. Evaluate new PD-AI order proposals through TradingRiskPolicy.
        if let Ok(Some(env)) = trade_rx.latest_envelope() {
            if env.payload.seq != last_ai_seq {
                last_ai_seq = env.payload.seq;
                let pkt = DomainPacket::<PdAi, _>::new(Untrusted::new(
                    env.payload,
                    env.header.tag,
                    env.header.horizon_ns,
                    env.header.expected_epoch,
                ));
                let cmd = ai_gate.verify_packet(&pkt, &risk, wake_ns, epoch);
                sink.commit(cmd);
                match cmd.source() {
                    CommandSource::Accepted => {
                        let o = cmd.value();
                        if o.side == SIDE_BUY {
                            risk.position_cents += o.notional_cents;
                            risk.orders_in_window += 1;
                            accepted += 1;
                        } else if o.side == SIDE_SELL {
                            risk.position_cents -= o.notional_cents;
                            risk.orders_in_window += 1;
                            accepted += 1;
                        } else if o.side == SIDE_FLATTEN {
                            risk.position_cents = 0;
                            accepted += 1;
                        }
                        if live_external {
                            println!("ACCEPTED seq={} side={} notional={} pos={}", o.seq, o.side, o.notional_cents, risk.position_cents);
                        }
                    }
                    CommandSource::Fallback(reason) => {
                        match reason {
                            RejectReason::InvariantViolation("EXCEEDS_MAX_ORDER") => blocked_oversize += 1,
                            RejectReason::ExpiredHorizon => blocked_stale += 1,
                            RejectReason::InvariantViolation("SPREAD_TOO_WIDE") => blocked_spread += 1,
                            _ => {}
                        }
                        if live_external {
                            println!("BLOCKED seq={} reason={reason:?} -> fallback_side={}", env.payload.seq, cmd.value().side);
                        }
                    }
                    _ => {}
                }
            }
        }

        next_tick = next_tick.saturating_add(CRIT_PERIOD_NS);
    }

    region.arena().request_stop();
    if let Some(h) = feeder {
        let _ = h.join();
    }
    let _ = io_child.finish();
    let _ = reflex_child.finish();

    println!(
        "mode=trade-paper udp={udp_addr} accepted={accepted} blocked_oversize={blocked_oversize} blocked_stale={blocked_stale} blocked_spread={blocked_spread} reflex_flattens={reflex_flattens} final_pos={} halted={}",
        risk.position_cents, risk.halted
    );

    if !live_external {
        if accepted < 1 || blocked_oversize < 1 || blocked_stale < 1 || blocked_spread < 1 || reflex_flattens < 1 || risk.position_cents != 0 {
            return Err("trade-paper adversarial assertions failed".into());
        }
    }

    println!("PASS: Paper-trade PD-Crit risk firewall blocked hostile/stale/wide-spread orders and flattened on flash crash.");
    Ok(())
}

fn main() -> ExitCode {
    let mut mode = String::from("sigstop");
    let mut role: Option<String> = None;
    let mut shm_path: Option<PathBuf> = None;
    let mut udp_bind: Option<String> = None;
    let mut epoch = 1u64;
    let mut ai_period_ns = AI_PERIOD_NS;
    let mut horizon_ns = HORIZON_NS;
    let mut ticks = 10_000usize;
    let mut period_us = 1_000u64;
    let mut load_threads = 0usize;
    let mut use_rt = false;
    let mut hostile = false;
    let mut allow_short = false;

    let mut args = std::env::args().skip(1);
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--mode" => mode = args.next().unwrap_or_default(),
            "--role" => role = args.next(),
            "--shm" => shm_path = args.next().map(PathBuf::from),
            "--udp-bind" => udp_bind = args.next(),
            "--epoch" => epoch = args.next().and_then(|v| v.parse().ok()).unwrap_or(1),
            "--ai-period-ns" => ai_period_ns = args.next().and_then(|v| v.parse().ok()).unwrap_or(AI_PERIOD_NS),
            "--horizon-ns" => horizon_ns = args.next().and_then(|v| v.parse().ok()).unwrap_or(HORIZON_NS),
            "--ticks" => ticks = args.next().and_then(|v| v.parse().ok()).unwrap_or(10_000),
            "--period-us" => period_us = args.next().and_then(|v| v.parse().ok()).unwrap_or(1_000),
            "--load-threads" => load_threads = args.next().and_then(|v| v.parse().ok()).unwrap_or(0),
            "--rt" => use_rt = true,
            "--hostile" => hostile = true,
            "--allow-short" => allow_short = true,
            other => {
                eprintln!("unknown argument: {other}");
                return ExitCode::FAILURE;
            }
        }
    }

    let res = match role.as_deref() {
        Some("ai") => match shm_path {
            Some(ref p) => run_ai_role(p, epoch, ai_period_ns, horizon_ns, 15, 300),
            None => Err(String::from("--shm required for --role ai")),
        },
        Some("ai-wall") => match shm_path {
            Some(ref p) => run_ai_role(p, epoch, ai_period_ns, horizon_ns, 15, MAX_SPEED_MM_S),
            None => Err(String::from("--shm required for --role ai-wall")),
        },
        Some("ai-flood") => match shm_path {
            Some(ref p) => run_ai_flood(p, epoch, horizon_ns),
            None => Err(String::from("--shm required for --role ai-flood")),
        },
        Some("io") => match (shm_path, udp_bind.as_deref()) {
            (Some(ref p), Some(addr)) => run_io_role(p, addr, epoch, horizon_ns),
            _ => Err(String::from("--shm and --udp-bind required for --role io")),
        },
        Some("reflex") => match shm_path {
            Some(ref p) => run_reflex_role(p, epoch, horizon_ns),
            None => Err(String::from("--shm required for --role reflex")),
        },
        Some("ai-mlp") => match shm_path {
            Some(ref p) => run_ai_mlp_role(p, epoch, ai_period_ns, horizon_ns, hostile),
            None => Err(String::from("--shm required for --role ai-mlp")),
        },
        Some("trade-io") => match (shm_path, udp_bind.as_deref()) {
            (Some(ref p), Some(addr)) => run_trade_io_role(p, addr, horizon_ns),
            _ => Err(String::from("--shm and --udp-bind required for --role trade-io")),
        },
        Some("trade-reflex") => match shm_path {
            Some(ref p) => run_trade_reflex_role(p, horizon_ns),
            None => Err(String::from("--shm required for --role trade-reflex")),
        },
        Some(other) => Err(format!("unknown --role: {other}")),
        None => match mode.as_str() {
            "sigstop" => run_sigstop_mode(),
            "cbf" => run_cbf_wall_mode(),
            "burst" => run_burst_mode(),
            "corrupt" => run_corrupt_mode(),
            "sigkill" => run_sigkill_mode(),
            "bench" => run_bench_mode(ticks, period_us, load_threads, use_rt),
            "pipeline" => run_pipeline_mode(hostile, udp_bind.as_deref()),
            "trade-paper" => run_trade_paper_mode(allow_short, udp_bind.as_deref()),
            other => Err(format!("unknown --mode: {other}")),
        },
    };

    match res {
        Ok(()) => ExitCode::SUCCESS,
        Err(msg) => {
            eprintln!("FAIL: {msg}");
            ExitCode::FAILURE
        }
    }
}
