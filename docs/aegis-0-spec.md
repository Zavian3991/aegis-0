# Aegis-0 Architecture Spec (Working Draft)

**Core Thesis:** Separate safety authority from learned intelligence, bind superdense logical time to zero-copy buffers, route only physical changes across trust boundaries, and force every AI proposal through a non-blocking temporal firewall before touching an actuator.

## Trust Domains (Static Partitioning)
- `PD-Crit`: Verified actuator loop + Simplex/CBF fallback. Zero heap, zero AI, zero Linux.
- `PD-Reflex`: Sparse event/IMU fast-path (`micro-LF` + SNN reflex alerts).
- `PD-AI`: Untrusted vision/RL/LLM compute. Read-only sensor access; write-only Proposal Mailbox.
- `PD-IO`: Isolated driver/network island (Linux VM, GPU drivers, off-board Zenoh).

## 5 Planes & Target Stack
1. **Silicon (`[PARTIAL]`):** Open RISC-V control core + GPU/NPU + event camera + SNN chip.
2. **Isolation (`[PARTIAL]`):** `seL4 MCS` + Microkit + `sDDF` lock-free rings (RISC-V MCS C proof done; AArch64 / multikernel still pending).
3. **Data Plane (`[UNINVENTED]`):** Static `no_std` Apache Arrow-compatible 64-byte aligned slabs (`EventSlabHeader`) over `sDDF` with single-writer caps.
4. **Time & Control (`[PARTIAL]`):** Lingua Franca superdense tag `(time_ns, microstep)` + non-blocking Anytime-Reactor mailbox rejecting stale tags past `horizon_ns`.
5. **Sparse Front-End (`[PARTIAL]`):** AER event streams + `NIR`-compiled SNN reflex graph.

## 5 Open Seams (To Build / Prove)
1. Static `capDL` memory vs. dynamic Arrow / `dora` orchestration (`no_std` static slab ABI + topology compiler).
2. Deterministic LF waiting vs. hard real-time preemption (verified Anytime-Reactor / stale-tag mailbox semantics).
3. Microsecond asynchronous spikes vs. bulk Arrow batching (deadline-adaptive coalescer + unified `NIR`/`LF` IR).
4. Zero-copy speed vs. microarchitectural cache/DRAM timing channels (hardware temporal fences).
5. Proven *isolation* vs. unverified *model behavior* (perception-aware Simplex envelopes).

## Active Barebones Milestone (`crates/aegis-core/`)
- [x] `Tag(time_ns, microstep)` + clock-inversion & expiry checks
- [x] 64-byte `EventSlabHeader` compile-time size assert
- [x] `Untrusted<P>` -> `Validated<C>` private-token boundary + `evaluate_tick()`
- [x] `slab.rs`: const-generic single-writer `RingSlab` + latest-wins `AnytimeMailbox`
- [x] `sim.rs`: virtual-time fault-injection scheduler + deterministic replay verifier
- [x] `wiring.rs` + `aegis_topology!`: compile-time rejection of direct `PD-AI -> PD-Crit` wiring (sealed type-level wiring + declarative macro; separate `aegis-macros` proc-macro crate deferred)
- [x] `shm.rs` + `crates/aegis-linux-shm/`: cross-process lock-free `ShmRingLayout` (`DropNewest`-only SPSC ring) + wait-free triple-buffer `ShmMailboxLayout` (avoids seqlock deadlock under `SIGSTOP`, `ShmPod` all-bit-patterns constraint) over `/dev/shm/` (`mmap(MAP_SHARED)`).
  - *Baseline (2026-12-29, Linux CFS, unoptimized `dev` build):* `aegis-core` passed 18 unit + 7 doc tests (0 warnings, `#![no_std]`, 0 external crates). Two-process `SIGSTOP`/`SIGCONT` freeze harness passed (`total_ticks=30`, `deadline_misses=0`, `max_eval_ns=7474` vs 1 ms budget, `max_wake_jitter_ns=153603` / ~153.6 µs, `expired_fallbacks=18/20`, `ring_dropped=0`, `mailbox_overwrites=16`; validates fallback semantics and non-blocking reads, not worst-case hard-RT tail latency).
  - *Lesson (timer catch-up storm):* Before re-anchoring `next_tick <= after` in `run_ai_role`, `clock_nanosleep(TIMER_ABSTIME)` fired ~50 immediate catch-up writes on `SIGCONT` thaw (`mailbox_overwrites=65`). Re-anchoring dropped overwrites to `16` (healthy 250 Hz producer vs 100 Hz consumer ratio). Keep a separate intentional burst/flood test later, since fixing `PD-AI` does not prevent an untrusted or buggy producer from spamming writes without sleeping.
- [x] `cbf.rs` + adversarial Linux SHM hardening (`crates/aegis-linux-shm/tests/adversarial.rs`): integer-only 1D braking-distance `CbfPolicy` (zero floats, zero `unsafe`), `ShmMailboxLayout::recover_dead_writer()` / `repair_corrupted_state()`, fail-closed `refresh()` validation, and `--mode cbf|burst|corrupt|sigkill|bench` (with `try_enable_rt` scoped strictly to `PD-Crit`).
  - *Verified (2026-12-29, Linux 7.4.0-3-cachyos PREEMPT_DYNAMIC, `dev` build):* `cbf` stopped at `53 mm` vs `50 mm` margin (`31` CBF rejects); `burst` held `0` deadline misses under `>2.0M` back-to-back writes (`max_eval_ns=10710`); `corrupt` failed closed `5/5` dirty + clean ticks before repair; `sigkill` recovered free slot + rejected `StaleEpoch` without restarting `PD-Crit`; `bench` (500 ticks @ 1 kHz, CFS) hit `500/500` `Accepted` (`eval_p99.9=19146 ns`, `jitter_p99.9=152252 ns`, `0` deadline misses).
- [x] `reflex.rs` + 4-process real UDP → `PD-IO` → `PD-Reflex(LIF)` → `PD-AI(MLP)` → `PD-Crit(CBF)` bring-up (`--mode pipeline`, compile-time checked via `aegis_topology!`):
  - `PD-IO` ingests real UDP packets (`SensorFrame`, 16-byte binary or ASCII `<dist_mm> <closing_mm_s>` via `--udp-bind`) into `sensor_ring`; `PD-Reflex` runs integer-only `LifReflexDetector` (suppressing static scenes) into `reflex_ring` + fast-path `reflex_mb`; `PD-AI` runs a 4→8→1 ReLU integer `TinyAiPolicy` MLP into `proposal_mb`; `PD-Crit` arbitrates both `FirewallGate<PdAi, CbfPolicy>` and `FirewallGate<PdReflex, CbfPolicy>`.
  - *Verified (2026-12-29):* `aegis-core` passed **28 unit + 7 doc tests** (`#![no_std]`, 0 external crates, 0 warnings); `aegis-linux-shm` passed **8 integration tests** (0 warnings). Nominal pipeline: `171` UDP sensor frames → `48` sparse LIF spikes (`71%` sparsity), `min_dist_mm=390`, `deadline_misses=0`, `max_eval_ns=10480`. Hostile MLP (`--hostile`): `79` reflex brake overrides, safe stop at `min_dist_mm=243` (`margin_mm=50`), `deadline_misses=0`, `max_eval_ns=8526`.
  - *Release RT Bench (`SCHED_FIFO(50)+mlockall`, 10,000 ticks @ 1 kHz, 8 CFS load threads, `PREEMPT_DYNAMIC` 7.4.0-3-cachyos):* `eval_ns p50=331 p99=1182 p99.9=2275 max=6983` (`10000/10000` `Accepted`), `jitter_ns p50=4344 p99.9=31078 max=1821047`, `deadline_misses=1` (confirms microsecond-deterministic `PD-Crit` eval while proving the final 0.01% OS wake tail requires `PREEMPT_RT`/MCU/`seL4`).
- [x] `trading.rs` + UDP paper-trade risk gateway (`--mode trade-paper [--udp-bind 127.0.0.1:9100] [--allow-short]`): integer-only `TradingRiskPolicy` (`OrderProposal`, `MarketTick`, `RiskState`, `EXCEEDS_MAX_ORDER`, `EXCEEDS_MAX_POSITION`, `MAX_DRAWDOWN_BREACHED`, `SPREAD_TOO_WIDE`, `SLIPPAGE_TOO_HIGH`, `ORDER_RATE_LIMIT`, `SHORT_NOT_ALLOWED`, risk-reducing bypass, safe `HOLD`/`FLATTEN` fallback) + sparse `MarketReflexDetector` (suppresses normal chop, triggers fast-path `FLATTEN` on flash crash/rug/spread blowout).
  - *Verified (2026-12-29):* `aegis-core` passed **32 unit + 7 doc tests** (`#![no_std]`, 0 external crates, 0 warnings); `aegis-linux-shm` passed **9 integration tests** (0 warnings). `trade-paper` passed (`accepted=1`, `blocked_oversize=1`, `blocked_stale=1`, `blocked_spread=1`, `reflex_flattens=1`, `final_pos=0`, `halted=true`).
