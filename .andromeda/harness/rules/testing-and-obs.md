---
description: Comprehensive test pyramid, agent harness contract, local-only observability, and blocking SLO gate rules.
paths:
  - crates/**/*.rs
  - scripts/**
  - tests/**
---
# Testing, Harness & Observability Rules

## 1. Agent-Driven Test Harness
- Keep `scripts/agent-run.{sh,ps1}` identical over `${TURTLES_HARNESS_STATE_DIR:-target/agent-harness}` (`0700`/user ACLs), exposing `boot`, `run`, `status`, `cleanup`, `logs` with zero daemons or HTTP endpoints.
- Tests MUST be self-bootstrapping (seeded temp workspaces, vendored offline Draft 2020-12 schemas, injected clocks) with zero host-seeded state and zero HTTP mocking crates.
- Enforce `retries = 0` in `.config/nextest.toml` — zero retry-once on turtles' own tests or panics.

## 2. Local-Only Observability Pyramid
- Single non-lossy `NonBlocking` writer emits OTLP/JSON traces, `SharedManualReader` metric snapshots, structured logs, and 15 s worker heartbeats to `<output_dir>/diagnostics.jsonl`; keep `<output_dir>/outcomes.jsonl` untouched by obs fields and `stdout` free of telemetry.
- Propagate `Span::current()` across `crossbeam-channel` workers; correlate child IPC runner-side (`run_id`, `mutant_id`, `fingerprint`, `test_key`) with zero `traceparent` injection and zero telemetry inside `turtles-runtime`.
- Enforce deterministic shutdown order (trace flush -> `SharedManualReader` emit -> provider shutdown -> `WorkerGuard` drop) and pin `tracing-panic` at `ERROR` (immune to `-q`), scrubbing all fields upstream before emission.
- Ignore ambient `RUST_LOG` and `OTEL_*`; bind service identity at compile time.

## 3. Blocking Quality, Parity & Performance Gates
- Coverage floors: `>= 85%` line, `>= 80%` branch, `>= 95%` function (`cargo-llvm-cov`).
- Parity soundness: zero false `caught` verdicts vs `cargo-mutants`, `unviable <= caught`, and zero `report.schema_validation.error_total` or `turtles.panics_total`.
- Perf/disk budgets (from `hdrhistogram` / `criterion` `raw.csv`, never `estimates.json`): rewrite `<= 15/25/35 ms/kloc`, cache compact `<= 10/20/30 ms`, merge `<= 25/40/60 ms`, warm cache `<= 1.5/2.5/3.5 s` (100% hit), scratch disk `<= 1.0x`, break-even `<= 0.75x/0.85x/1.0x`.

## Session Additions
- Telemetry pins require default-features = false on opentelemetry-proto (no tokio/tonic), tracing-panic (no default backtraces), and clap-verbosity-flag (tracing); scrub via turtles-model and keep turtles-cli free of direct anstyle-parse.
- Five-verb harness scripts/agent-run.{sh,ps1} use TURTLES_HARNESS_STATE_DIR with zero daemons/PIDs; CI=true or TURTLES_STRICT_TOOLS=1 fails closed on missing tools, while local runs warn on absent gitleaks/cargo-shear/cargo-vet.
- Define mockall::mock! strictly inside #[cfg(test)] #[cfg_attr(coverage_nightly, coverage(off))] mod tests (never mockall::automock on public traits) so production APIs stay unpolluted and llvm-cov production function floors stay accurate.
- Match exact OTel instrument name, description, and unit across turtles-exec structs sharing turtles.verdicts_total on the turtles-exec meter; silence new turtles_exec::* modules in stderr_targets and keep ALLOWED_TELEMETRY_KEYS ASCII-sorted.
- Put #[serial_test::file_serial] only on parent multi-process lock-contention orchestrators, never on child worker entry points spawned via run_isolated_command, so child processes contend on the target .lock without deadlocking on serial_test's outer lock.
