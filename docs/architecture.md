# Architecture

This document describes the design, crate boundaries, execution pipeline, storage integrity model, and security invariants of `turtles` (`0.3.0`).

## 1. Six-Crate Acyclic DAG

`turtles` is organized as a Cargo Edition 2024 workspace (MSRV `1.89.0`, `#![forbid(unsafe_code)]` workspace-wide) with zero C/C++ `-sys` crates, zero external runtime binaries, and zero runtime network I/O:

```text
                ┌──────────────────────┐
                │     turtles-cli      │  L3: turtles & cargo-turtles binaries,
                │  (commands/, lib.rs, │      Clap CLI, local JSONL telemetry
                │    telemetry.rs)     │
                └─────┬─────┬─────┬────┘
                      │     │     │
        ┌─────────────┘     │     └─────────────┐
        ▼                   ▼                   ▼
┌───────────────┐   ┌───────────────┐   ┌───────────────┐
│turtles-rewrite│   │ turtles-exec  │   │turtles-report │  L2: sibling domain engines
│ (AST schemata,│   │ (scratch,     │   │ (report.json, │      (no horizontal edges)
│  diff, skips) │   │  cache/,      │   │  outcomes,    │
│               │   │  warm_cache,  │   │  merge/,      │
│               │   │  execute/)    │   │  exporters)   │
└───────┬───────┘   └───────┬───────┘   └───────┬───────┘
        └─────────────┐     │     ┌─────────────┘
                      ▼     ▼     ▼
                ┌──────────────────────┐
                │    turtles-model     │  L1: shared types, .turtles.toml,
                │ (contracts, BLAKE3   │      fail-closed validators,
                │  framing, scrubbing) │      diagnostic sanitization
                └──────────────────────┘
                ┌──────────────────────┐
                │   turtles-runtime    │  L0: std-only injected runtime
                │ (publish = false,    │      (source-bundled into
                │  zero runtime deps)  │       turtles-exec/runtime_template)
                └──────────────────────┘
```

Key structural invariants:
- **No horizontal L2 dependencies:** `turtles-rewrite`, `turtles-exec`, and `turtles-report` each depend only on `turtles-model` (never on one another).
- **Source-bundled L0 runtime:** `crates/turtles-runtime` has zero normal or build dependencies (only `loom` under `cfg(loom)` dev-dependencies). Its `src/` tree is mirrored byte-for-byte into `crates/turtles-exec/runtime_template/src/` alongside `Cargo.toml.tmpl` (never a literal `Cargo.toml`, keeping `cargo package` deterministic and offline-clean).
- **Pinned stable core dependencies:** `syn` `3.0.10`, `proc-macro2` `1.0.107` (`span-locations`), `blake3` `1.8.8`, `cargo_metadata` `0.23.1`, `process-wrap` `10.0.1` (`process-group`, `job-object`), `clap` `4.6.10`, `crossbeam-channel` `0.5.17`, `tempfile` `3.27.0`, `serde` `1.0.229`, `serde_json` `1.0.157`, `toml` `1.2.3`, `tracing` `0.1.44`, and local-only `opentelemetry` / `opentelemetry_sdk` `0.33.1` (zero OTLP/network crates).

## 2. End-to-End Mutation Pipeline

1. **Configuration & Discovery (`turtles-model`, `turtles-exec`):**
   - Loads `.turtles.toml` with a `256 KiB` pre-parse byte cap (`Read::take(LIMIT + 1)`) and `#[serde(deny_unknown_fields)]` (no `#[serde(flatten)]`).
   - Resolves the target Cargo workspace via `cargo metadata` and applies package, file, glob, regex, and `--in-diff` (pure-Rust unified diff parser, `16 MiB` cap) filters.
   - `--list` / `--dry-run` stops immediately after site discovery and exclusion accounting without building or touching disk.

2. **Line-Preserving AST Schemata Rewriting (`turtles-rewrite`):**
   - Parses each in-scope `.rs` file (`4 MiB` byte cap, `128`-level nesting cap) using `syn` + `proc-macro2` span locations.
   - Categorizes safety exclusions (`unsafe` unless `--allow-unsafe`, `const` contexts, patterns/match guards, macro invocations, `build.rs`, proc-macro crates, test modules) into explicit `SkipRecord` counts instead of silently dropping sites.
   - Emits switch-selectable schemata arms gated by `__turtles_runtime::active_mutant_id()` using span-based source splicing so compiler diagnostics and line numbers remain aligned with the original source.

3. **Symlink-Safe Scratch Isolation & Reuse (`turtles-exec`):**
   - Never modifies the target repository. Mirrors workspace files into a confined scratch workspace (`0700` on Unix, user-only ACL on Windows) while injecting `__turtles_runtime` as a local path dependency and overriding ambient `CARGO_TARGET_DIR`.
   - `scratch_reuse` maintains a lock-coordinated reusable scratch pool so incremental warm runs sync only changed files and reuse the Cargo `target/` directory safely, falling back cleanly to a fresh scratch mirror on any confinement, lock, or state-file anomaly.

4. **Single-Build Unviable Pruning & Baseline Reach Capture (`turtles-exec`, `turtles-runtime`):**
   - Compiles the mutated workspace once with `cargo test --no-run --message-format=json`. Any compiler diagnostics attributable to specific mutant arms prune those sites as `unviable` and recompile up to `--max-prune-iterations` (`1..=128`).
   - Runs baseline tests (`TURTLES_MUTANT_ID=0`). With default `exclude_flaky = false`, any baseline test failure aborts with exit code `4`.
   - During baseline execution, each test records touched mutant site IDs into a lock-free `AtomicU64` reach bitset inside `turtles-runtime` (`TURTLES_REACH_OUT`), verified under `loom` and guarded against post-`fork` PID reuse so child processes never corrupt parent reach files.
   - Sites reached by zero baseline tests are immediately recorded as `no_coverage` (contributing to exit code `2`) without spawning redundant mutant runs.

5. **Parallel Mutant Execution & Process-Tree Reaping (`turtles-exec`):**
   - Schedules only reaching tests per viable mutant across worker threads using `crossbeam-channel`, with per-mutant timeouts computed from `max(baseline_ms * timeout_multiplier, min_timeout_ms)`.
   - Every child process launches via `process-wrap` into an OS process group (Unix) or Windows Job Object (`KILL_ON_JOB_CLOSE`) and is reaped before waiting; raw `std::process::Command::spawn` is forbidden workspace-wide via `clippy.toml`.
   - `SIGINT` / `SIGTERM` transitions cleanly through `ctrlc` without stranding grandchildren.

6. **Persistent Verdict Cache & Warm-Run Short-Circuiting (`turtles-exec/src/cache/`, `warm_cache.rs`):**
   - Cache keys are length-framed BLAKE3 digests over compiler version (`rustc -vV`), target triple, Cargo profile, features, `RUSTFLAGS`, `Cargo.lock`, workspace sources, mutant fingerprint, and reaching-test inputs.
   - Shards are stored as confined NDJSON logs under `.lock` sidecars and persisted atomically via `NamedTempFile::persist()` (raw `std::fs::rename` is forbidden).
   - Transient verdicts (`timeout`, `declined`) are **never** cached.
   - When every in-scope mutant hits the verdict cache and metadata matches a verified warm snapshot, `warm_cache` short-circuits the scratch build and emits a complete report directly.

7. **Reporting, Sharding & Local Telemetry (`turtles-report`, `turtles-cli`):**
   - `turtles-report` writes atomic `report.json` and streaming `outcomes.jsonl`, merges sharded runs fail-closed (`merge/{mod,validate,persist}.rs`), manages `.turtles/equivalents.toml`, and exports offline Draft 2020-12 JSON Schemas, `mutation-testing-report-schema` v2.0, and `cargo-mutants` v27.1.0 diff-adapter JSON.
   - `turtles-cli` separates argument parsing and subcommand dispatch into `commands/{mod,args,run,equivalent,merge}.rs`, scrubs ANSI/OSC control codes, host paths, and ambient secrets before emitting diagnostics, keeps `stdout` strictly clean for machine output, and flushes local-only OTel traces/metrics (`diagnostics.jsonl`) in deterministic shutdown order (`SdkTracerProvider::force_flush` -> `SharedManualReader::collect` -> provider shutdown -> `WorkerGuard` drop).

## 3. Path Confinement & Security Boundaries

Every filesystem boundary obeys fail-closed confinement:
- **No `Path::canonicalize()`:** banned workspace-wide via `clippy.toml`. Relative paths are validated component-by-component with `symlink_metadata()` and opened with `O_NOFOLLOW` on Unix or reparse-point checks on Windows, rejecting `..`, root prefixes, and symlinks escaping the confined root.
- **Bounded deserialization:** explicit byte caps (`256 KiB` config, `4 MiB` source/ledger, `16 MiB` diff/reach, `64 KiB` NDJSON lines, `64 MiB` cache/report, `128 MiB` outcomes) and `128`-level JSON/AST nesting depth limits prevent resource exhaustion.
- **No `unsafe` code:** `#![forbid(unsafe_code)]` is enforced across all 6 crates.
- **Execution trust boundary:** because `cargo test` compiles and executes the target workspace's `build.rs`, proc-macros, and test binaries under the invoking user's OS privileges, untrusted repositories must always be executed inside an external sandbox (container, VM, or ephemeral runner). See [SECURITY.md](../SECURITY.md) for the full threat model and release integrity controls.
