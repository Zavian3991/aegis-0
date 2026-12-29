# Aegis-0

**A `#![no_std]` deterministic safety kernel for AI-controlled systems: isolated trust domains, wait-free shared memory, and Control Barrier Function (CBF) gating.**

Aegis-0 separates untrusted intelligence (`PD-AI`), raw I/O (`PD-IO`), sparse event-driven reflexes (`PD-Reflex`), and safety-critical actuation (`PD-Crit`) across isolated domains connected by lock-free shared memory. Every AI proposal is forced through a compile-time-enforced temporal firewall (`Tag`, `horizon_ns`, `expected_epoch`) and integer-only safety policy before reaching an actuator — ensuring stale, frozen (`SIGSTOP`), crashed (`SIGKILL`), flooded, or hallucinating models can never breach hard physical or risk limits.

## Architecture

```text
  [External Sensors / UDP]
             │
             ▼
         ┌───────┐   ShmRingLayout    ┌───────────┐   ShmRingLayout    ┌───────┐
         │ PD-IO │ ─────────────────▶ │ PD-Reflex │ ─────────────────▶ │ PD-AI │
         └───────┘                    │ (LIF SNN) │                    │ (MLP) │
                                      └─────┬─────┘                    └───┬───┘
                                            │ ShmMailboxLayout             │ ShmMailboxLayout
                                            │ (Untrusted<P>)               │ (Untrusted<P>)
                                            ▼                              ▼
                                      ┌──────────────────────────────────────────┐
                                      │    FirewallGate (Tag + Horizon + Epoch)  │
                                      │    + Integer SafetyPolicy (CBF / Risk)   │
                                      └────────────────────┬─────────────────────┘
                                                           │ Validated<C> / ActuatorCmd<C>
                                                           ▼
                                                     ┌───────────┐
                                                     │  PD-Crit  │ ──▶ ActuatorSink
                                                     └───────────┘
```

## Workspace Layout

- **[`crates/aegis-core/`](crates/aegis-core/)** — Standalone `#![no_std]` Rust kernel with **zero external crate dependencies** and integer-only deterministic safety math:
  - `lib.rs` (`firewall`): superdense `Tag(time_ns, microstep)`, 64-byte cache-aligned `EventSlabHeader`, private-token `Untrusted<P> -> Validated<C>` boundary, and `evaluate_tick()`.
  - `slab.rs`: const-generic single-writer `RingSlab` + latest-wins `AnytimeMailbox`.
  - `sim.rs`: virtual-time fault-injection scheduler (`StallProducer`, `ClockSkewAhead`, `StaleLag`, `StaleEpoch`, `Corrupt`, `DuplicateBurst`) + bit-identical replay verifier.
  - `wiring.rs`: sealed trust-domain types (`PdCrit`, `PdReflex`, `PdAi`, `PdIo`), `FirewallGate`, `ActuatorSink`, and `aegis_topology!` compile-time rejection of direct `PD-AI -> PD-Crit` wiring.
  - `shm.rs`: cross-process lock-free `ShmRingLayout` (`DropNewest`), wait-free triple-buffer `ShmMailboxLayout` (immune to seqlock deadlock under `SIGSTOP`), `SIGKILL` free-slot recovery, and fail-closed `CorruptedIndex` handling.
  - `cbf.rs`: integer-only 1D braking-distance Control Barrier Function (`CbfPolicy`) with smooth physical deceleration fallback.
  - `reflex.rs`: integer Leaky Integrate-and-Fire (`LifReflexDetector`) sparse change detector + fixed-point 4→8→1 ReLU `TinyAiPolicy`.
  - `trading.rs`: integer `TradingRiskPolicy` + `MarketReflexDetector` (drop-in financial risk firewall for spot/perps).
- **[`crates/aegis-ontology/`](crates/aegis-ontology/)** — Zero-dependency semantic world graph & reusable Domain Cartridge runtime built on `aegis-core`:
  - `lib.rs`: typed `Object`, `Link`, `PropValue`, versioned `WorldGraph` (auto-bumping `epoch` + multi-hop `bfs_reachable`), `EnvelopeCompiler` trait, `ActionProposal`, `AuditEntry`, and `OntologyRuntime`.
  - `cartridges.rs`: three reference cartridges — `RoboticsZoneCartridge` (tightens `CbfState` speed/margin envelopes when a `Human` enters an occupied or adjacent `Zone`), `AgentBlastCartridge` (spend caps, blast-radius limits, and transitive `Service -> DEPENDS_ON -> ProdDB` incident locks), and `PortfolioRiskCartridge` (asset-agnostic `Account`/`Venue`/`Instrument`/`Counterparty` concentration risk and epoch fencing).
- **[`crates/aegis-bridge/`](crates/aegis-bridge/)** — Zero-dependency drop-in **`aegis-mcp`** JSON-RPC 2.0 stdio security proxy backed by `aegis-ontology` (`AgentBlastCartridge`) and `aegis-core` (also published standalone as [`Zavian3991/aegis-mcp`](https://github.com/Zavian3991/aegis-mcp)):
  - `src/json.rs`: minimal dependency-free JSON parser/serializer.
  - `src/lib.rs`: `McpFirewall`, declarative JSON policy loader (`McpProxyConfig::from_json_str` with `ToolRule`), argument-level guards (`deny_arg_patterns`, `allow_arg_prefixes` with `..` blocking, conditional `taint_arg_patterns`), fail-closed unknown-tool and missing-cost checks (`UNKNOWN_TOOL_DENIED`, `MISSING_SPEND_COST`), named budget attribution on `EXCEEDS_SPEND_CAP`, ontology-backed cross-call taint/exfiltration blocking (`TAINTED_BY` -> `TAINTED_EGRESS_BLOCKED`), and return-path filtering (blocks `sampling/createMessage`, attributes `elicitation/create` / `notifications/message`, and scrubs injected secrets with `[REDACTED_BY_AEGIS]`).
  - `src/main.rs`: `aegis-mcp` binary wrapping any upstream stdio MCP server (`-- <cmd> [args...]`), with `--policy <path>`, `--secret-env-file <path>` (injects secrets only into upstream child + auto-redacts them on return), `--audit-log <path>` (JSONL), `--server-name`, `--budget-name`, `--fail-closed`, `--demo-upstream`, and live `--control-udp <addr>` (`INCIDENT ON/OFF`, `TAINT CLEAR/SET`, `EPOCH`, `BUDGET <cents>`).
  - `src/bin/aegis_studio.rs`: `aegis-studio` local zero-dependency web Control Plane & Attack Playground (`http://127.0.0.1:8787`) visualizing the live `WorldGraph`, `epoch`, taint/incident locks, and decision audit log.
- **[`policies/`](policies/)** — Ready-to-use fail-closed policy packs for real MCP servers (`postgres.json`, `stripe.json`, `filesystem-github.json`).
- **[`crates/aegis-linux-shm/`](crates/aegis-linux-shm/)** — Zero-dependency 64-bit Linux multi-process runtime over `/dev/shm/` (`mmap(MAP_SHARED)` + `SCHED_FIFO` + `mlockall`) with adversarial integration tests (`sigstop`, `cbf`, `burst`, `corrupt`, `sigkill`, `bench`, `pipeline`, `trade-paper`).
- **[`docs/aegis-0-spec.md`](docs/aegis-0-spec.md)** — Active architecture specification and verified milestone log.

## Quickstart

Run the `#![no_std]` core unit tests and compile-fail topology doc-tests (32 unit + 7 doc tests):

```bash
cargo test --manifest-path crates/aegis-core/Cargo.toml
```

Run the `aegis-ontology` world-graph & cartridge tests (4 unit tests):

```bash
cargo test --manifest-path crates/aegis-ontology/Cargo.toml
```

Run the `aegis-bridge` (`aegis-mcp` + `aegis-studio`) tests (9 unit + 5 end-to-end integration tests):

```bash
cargo test --manifest-path crates/aegis-bridge/Cargo.toml
```

Drop **`aegis-mcp`** in front of a real MCP server in Claude Desktop / Cursor (zero secrets in the agent env, JSONL audit log, fail-closed policy pack):

```json
{
  "mcpServers": {
    "postgres-guarded": {
      "command": "/path/to/aegis-mcp",
      "args": [
        "--policy", "/path/to/aegis-0/policies/postgres.json",
        "--secret-env-file", "/path/to/postgres.env",
        "--audit-log", "/path/to/postgres-audit.jsonl",
        "--", "npx", "-y", "@modelcontextprotocol/server-postgres"
      ]
    },
    "stripe-guarded": {
      "command": "/path/to/aegis-mcp",
      "args": [
        "--policy", "/path/to/aegis-0/policies/stripe.json",
        "--secret-env-file", "/path/to/stripe.env",
        "--audit-log", "/path/to/stripe-audit.jsonl",
        "--", "npx", "-y", "@stripe/mcp"
      ]
    }
  }
}
```

Launch **`aegis-studio`** (live local Control Plane & Attack Playground at `http://127.0.0.1:8787`):

```bash
cargo run --manifest-path crates/aegis-bridge/Cargo.toml --bin aegis-studio
```

Try the interactive `aegis-mcp` demo proxy wrapping its built-in mock upstream server:

```bash
cargo run --manifest-path crates/aegis-bridge/Cargo.toml -- --control-udp 127.0.0.1:9200 -- crates/aegis-bridge/target/debug/aegis-mcp --demo-upstream
```

Run the 64-bit Linux multi-process adversarial & pipeline test suite (9 integration tests):

```bash
cargo test --manifest-path crates/aegis-linux-shm/Cargo.toml -- --nocapture
```

Run the 4-process real UDP → `PD-IO` → `PD-Reflex` → `PD-AI` → `PD-Crit` pipeline:

```bash
cargo run --release --manifest-path crates/aegis-linux-shm/Cargo.toml -- --mode pipeline
```

Run the 1 kHz real-time benchmark (10,000 ticks, 8 CFS contention threads):

```bash
cargo build --release --manifest-path crates/aegis-linux-shm/Cargo.toml
sudo ./crates/aegis-linux-shm/target/release/aegis-linux-shm --mode bench --ticks 10000 --period-us 1000 --load-threads 8 --rt
```

## Measured Baseline (Linux 7.4 `PREEMPT_DYNAMIC`, `SCHED_FIFO(50)+mlockall`, 1 kHz, 8 load threads)

- **`PD-Crit` evaluation latency (`10,000/10,000` Accepted):** `p50 = 331 ns`, `p99 = 1.18 µs`, `p99.9 = 2.28 µs`, `max = 6.98 µs`
- **Timer wake jitter:** `p50 = 4.3 µs`, `p99.9 = 31.1 µs` (with 1 OS tail spike at `1.82 ms`, empirically motivating `PREEMPT_RT` / bare-metal MCU / `seL4` for hard-RT deployment)
- **Adversarial resilience:** 0 missed deadlines under `>2M` back-to-back SHM writes, safe smooth braking under `SIGSTOP`, zero-restart slot recovery + epoch fencing under `SIGKILL`, and fail-closed `CorruptedIndex` handling.
