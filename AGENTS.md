# Aegis-0 Repository Guide (`AGENTS.md`)

## Workspace Layout
- `crates/aegis-core/`: Standalone `#![no_std]` deterministic safety kernel. Must remain zero-dependency (no external crates) and integer-only inside safety policies (`cbf.rs`, `reflex.rs`, `trading.rs`).
- `crates/aegis-ontology/`: Semantic world-graph runtime (`WorldGraph`, `EnvelopeCompiler`, `OntologyRuntime`) and reference Domain Cartridges (`RoboticsZoneCartridge`, `AgentBlastCartridge`, `PortfolioRiskCartridge`). Depends only on `aegis-core`.
- `crates/aegis-bridge/`: Zero-external-dependency **`aegis-mcp`** JSON-RPC 2.0 stdio blast-radius proxy wrapping upstream MCP servers via `AgentBlastCartridge`. Depends only on `aegis-core` and `aegis-ontology`.
- `crates/aegis-linux-shm/`: Dependency-free 64-bit Linux multi-process runtime over `/dev/shm/` (`mmap(MAP_SHARED)`, `SCHED_FIFO`, `mlockall`) and adversarial integration tests (`sigstop`, `cbf`, `burst`, `corrupt`, `sigkill`, `bench`, `pipeline`, `trade-paper`).
- `docs/aegis-0-spec.md`: Active architecture specification and verified milestone log.

## Architectural Invariants (Do Not Break)
- **Trust-domain separation:** Never allow `PD-AI` or `PD-IO` to bypass `FirewallGate` or mint `Validated<C>` / `ActuatorCmd<C>` directly. Keep compile-fail doc-tests in `crates/aegis-core/src/wiring.rs` passing.
- **No blocking in `PD-Crit`:** `PD-Crit` must never block waiting on `PD-AI` or `PD-IO`. Always fail closed to `SafetyPolicy::fallback()` on `ClockInversion`, `ExpiredHorizon`, `StaleEpoch`, `InvariantViolation`, or `ShmError::CorruptedIndex`.
- **ABI & POD discipline:** Any type crossing shared memory must be `#[repr(C)]`, zero-padding, all-bit-patterns-valid (`ShmPod`), and verified with a compile-time `size_of` assertion.
- **Keep `aegis-core` `#![no_std]` & zero-dep:** Do not add `std` or external crate dependencies to `crates/aegis-core/`.

## Verification Commands
Run after every code change and confirm **0 compiler warnings**:
```bash
cargo test --manifest-path crates/aegis-core/Cargo.toml
cargo test --manifest-path crates/aegis-ontology/Cargo.toml
cargo test --manifest-path crates/aegis-bridge/Cargo.toml
cargo test --manifest-path crates/aegis-linux-shm/Cargo.toml
```
