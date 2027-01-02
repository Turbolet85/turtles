# Architecture

This document describes the design, crate boundaries, execution pipeline, storage integrity model, and security invariants of `turtles` (`0.5.5`).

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
│  purity, diff,│   │  prune/,      │   │  outcomes,    │
│  skips)       │   │  cache/,      │   │  merge/,      │
│               │   │  warm_cache,  │   │  exporters)   │
│               │   │  execute/)    │   │               │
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
   - Resolves the target Cargo workspace via `cargo metadata` (starting in the target workspace root and supporting nested workspace roots via `--manifest-path` with pre-metadata validation of nested directory names and enclosing `rust-toolchain*` pins, plus library and integration binary selection via `--lib` and `--test-target`) and applies package, file, glob, `--include-re` / `--exclude-re` regex, and `--in-diff` (pure-Rust unified diff parser with `16 MiB` cap, accepting workspace-relative paths, workspace-internal absolute paths normalized lexically without `Path::canonicalize()`, git mnemonic prefixes `i/`/`w/`/`c/`/`o/`/`a/`/`b/`, surgical diff-derived package scoping when `-p` is omitted, adjacent-line selection for pure deletions, zero-match `stderr` warning, or stdin `-`) filters.
   - Explicit CLI `--output-dir` resolves relative to the invocation root (confining `report.json`, `outcomes.jsonl`, and `0o600` `diagnostics.jsonl` strictly without `ParentDir` escapes), while `.turtles.toml` `output_dir`, default `target/turtles`, and `.turtles/cache` remain relative to the target workspace root.
   - `--list` / `--dry-run` stops immediately after site discovery and exclusion accounting without building or touching disk.

2. **Line-Preserving AST Schemata & Weak-Mutation Rewriting (`turtles-rewrite`):**
   - Parses each in-scope `.rs` file (`4 MiB` byte cap, `128`-level nesting cap) using `syn` + `proc-macro2` span locations.
   - Applies a 13-family / 49-operator switch-native catalog (`arithmetic`, `comparison`, `logical`, `bitwise`, `compound_assign`, `unary`, `bool_literal`, `fn_value`, `match_arm`, `match_arm_guard`, `condition_negation`, `method_swap`, `select_arm`), filterable via `--operators` / `--exclude-operators` and `.turtles.toml` (see [docs/operators.md](operators.md)).
   - Strips `const` from eligible `const fn` declarations during Stage 1 rewriting so runtime callers execute through single-build schemata (with const-safe `fn_value` literals) while non-function compile-time contexts (`const`/`static` items, enum discriminants, const generic defaults, `const { ... }` blocks) remain skipped under `const_context`.
   - Categorizes safety and anti-noise exclusions across 11 closed `SkipCategory` buckets (`const_context`, `array_length`, `pattern`, `match_guard`, `unsafe_block`, `macro_invocation`, `non_switchable_operator`, `disjoint_bitflag`, `inactive_cfg`, `fn_value_excluded`, `non_default_return`) and 16 `SkipMetricCategory` labels (`SKIP_RULE_VERSION = 10`, including `fn_tuple_cartesian_cap`, feature-aware `inactive_cfg` evaluation across resolved per-package Cargo features including RFC 3143 `dep:` suppression, and post-prune `non_default_return` classification for expected `Default` trait-bound `E0277` compile prunes on `Result`/`Option` `fn_value` mutants) instead of silently dropping sites or inflating `unviable` counts.
   - Emits switch-selectable schemata arms (including `for`-loop range-header schemata) gated by `__turtles_runtime::record_and_is_active()` / `active_mutant_id()` using parenthesized span-based source splicing so compiler diagnostics and line numbers remain aligned with the original source. On pure, side-effect-free sites (`BorrowCompare`, `&&`/`||`, `MatchArmGuard` outside `unsafe`), `schemata::purity` also injects baseline weak-mutation local-divergence probes (`TURTLES_DIVERGENCE_OUT`).

3. **Symlink-Safe Scratch & Sibling Isolation (`turtles-exec`):**
   - Never modifies the target repository. `WorkspaceMirrorFilter` excludes `.venv`, `node_modules`, `__pycache__`, `.mypy_cache`, and nested `**/target/` pre-symlink while preserving root `.gitignore` fidelity inside the scratch copy. For nested `--manifest-path <subdir>/Cargo.toml` invocations, preserves the validated nested workspace directory name under `<scratch>/enclosing/<subdir>/` (even without `--extra-sibling-asset`), copies ceiling-bounded read-only `rust-toolchain.toml` / `rust-toolchain` pin files (`0o400` on Unix, readonly on Windows, capped at `256 KiB` and hashed into verdict, warm-cache, and reusable-scratch slot keys) into `<scratch>/enclosing/`, and stages disjoint in-invocation-root declared Cargo sibling path dependencies at `<scratch>/enclosing/<sib_rel>/` so parent-relative `include_str!` / `include_bytes!` geometry stays intact alongside read-only `--extra-sibling-asset` paths. Out-of-ceiling or ancestor/overlapping siblings stay safely under `<scratch>/siblings/<slug>/`, and overlapping sibling/extra-asset or toolchain paths fail closed. All checks use `symlink_metadata()` + `O_NOFOLLOW`/reparse checks without `Path::canonicalize()` inside a confined scratch workspace (`0700` on Unix, user-only ACL on Windows) while injecting `__turtles_runtime` as a local path dependency and overriding ambient `CARGO_TARGET_DIR`.
   - `scratch_reuse` maintains a default-on, lock-coordinated reusable scratch pool at `<cache_dir>/scratch-pool` (`0700` on Unix / user-only ACL on Windows, gitignored via `<cache_dir>/.gitignore`, zero home-directory state leakage) with clean-room opt-out via `--no-scratch-reuse` or `.turtles.toml` `scratch_reuse = false`. It enforces a bounded `8 GiB` default lock-safe no-follow LRU eviction cap (preserving live locked slots without unlinking held `.lock` files) and uses no-follow `symlink_metadata()` stat-indexed file synchronization (with a 2-second racy-mtime safety window, POSIX sanitized mode checks, Unix `ino`/`ctime` checks, and fail-safe full byte-verified fallback on corrupt/oversized/key-mismatched indexes) so incremental warm runs skip rereading unchanged files and keep `<scratch>/target/` warm. Pre-flight `--dry-run`, `--list`, declined (`--max-mutants`), empty-diff, non-intersecting-diff, and warm-cache hit runs perform zero pool writes, and custom `--cache-dir` values are excluded from `WorkspaceMirrorFilter` to prevent self-mirroring.

4. **Two-Stage `const fn` + Single-Build Unviable Pruning & Baseline Capture (`turtles-exec/src/prune/`, `turtles-runtime`):**
   - Single-build compiler-error pruning is decomposed into cohesive `prune/{mod,attribution,cargo_build,diagnostics,loop_driver}.rs` submodules. It uses a Stage-1 `cargo check` fast-path before linking the full test harness with `cargo test --no-run --message-format=json`, normalizes diagnostic file paths lexically without `Path::canonicalize()` (emitting crate name + POSIX repo-relative `file:line` prefixes ahead of the `256`-byte diagnostic cap), attributes diagnostics (including tuple/return `E0277` trait-bound errors, Tier 2b `&mut T` `E0382` move-origin diagnostics, and bounded unattributable error isolation) to specific mutant arms, prunes unviable sites up to `--max-prune-iterations` (`1..=128`), and selectively restores `const` on any `const fn` whose compile-time callers (including qualified inherent method calls and cross-crate callers) fail with `E0015`.
   - Restored compile-time `const fn` candidates execute in Stage 2 via a parallel isolated single-mutant pool (guarded so uninstrumented Stage-2 workspaces incur zero overhead when no `const fn` requires Stage-2 fallback), classifying `rustc` `E0080` CTFE evaluation traps directly as `caught` (`const_eval_trap`) and recording Stage-1/Stage-2 counts in `report.json` (`const_fallback`).
   - Runs baseline tests (`TURTLES_MUTANT_ID=0`). With default `exclude_flaky = false`, any baseline test failure aborts with exit code `4`.
   - During baseline execution, each test records touched mutant site IDs into a lock-free `AtomicU64` reach bitset (`TURTLES_REACH_OUT`) and local-divergence outcomes into a lock-free divergence bitset (`TURTLES_DIVERGENCE_OUT`) inside `turtles-runtime`, verified under `loom` and guarded by confined child IPC path protection and post-`fork` PID/executable reuse checks so child processes never corrupt parent IPC files.
   - Sites reached by zero baseline tests are immediately recorded as `no_coverage` (contributing to exit code `2`). Unless `--no-weak-mutation` (or `.turtles.toml` `weak_mutation = false`) is set, probed pure sites proven locally non-diverging across every reaching test short-circuit immediately to `missed` (`not_infected`) with zero mutant test executions.

5. **Fastest-First Tail-Straggler Execution, Worker Temp Isolation & Process-Tree Reaping (`turtles-exec`):**
   - Schedules only reaching tests per viable mutant fastest-first by baseline duration across worker threads using `crossbeam-channel`, uses binary-grouped fast batching with adaptive bisect timeouts, pooled pipe-reader threads, adaptive child wait wakeup (`process/wait.rs`), and streaming libtest batch early-stop on the first failing test to recover low cold-run overhead, and dispatches idle worker slots across remaining tests of straggler mutants (`TailScheduler`, deterministic `Caught > Timeout > Missed` reduction with `SiblingCancelled` cancellation), with per-mutant timeouts computed from `max(baseline_ms * timeout_multiplier, min_timeout_ms)`.
   - For parallel runs (`jobs > 1`), `WorkerTempPool` assigns each worker a confined `0700` + `O_NOFOLLOW` short-root Unix temp directory (preferring `<= 32` B slots via the verified non-symlink writable platform short root `/tmp` or `/private/tmp` within the `48` B hard ceiling to preserve `AF_UNIX` `SUN_LEN` headroom, falling back to ambient temp `<= 48` B and then in-scratch slots) or user-only ACL + reparse-checked Windows temp directory (`TMPDIR`/`TEMP`/`TMP`) purged immediately post-reap between executions, and non-mutating `flake_diag` checks emit structured warnings on suspect parallel `Caught` verdicts without altering verdicts, caches, or `stdout`.
   - Every child process launches via `process-wrap` into an OS process group (Unix) or Windows Job Object (`KILL_ON_JOB_CLOSE`) and is reaped before waiting; Linux builds enable `PR_SET_CHILD_SUBREAPER` (`subreaper.rs`) so orphaned grandchildren are reaped deterministically. Raw `std::process::Command::spawn` is forbidden workspace-wide via `clippy.toml`.
   - With opt-in `--timeout-as-caught` (default `false`), timeouts classify as `caught` while remaining excluded from the verdict cache.
   - `SIGINT` / `SIGTERM` transitions cleanly through `ctrlc` without stranding grandchildren.

6. **Persistent Verdict Cache & Warm-Run Short-Circuiting (`turtles-exec/src/cache/`, `warm_cache.rs`):**
   - Cache keys (`CACHE_FORMAT_VERSION = 2`) are length-framed BLAKE3 digests computed in a parallel single pass over compiler version (`rustc -vV`), target triple, Cargo profile, features, `RUSTFLAGS`, `Cargo.lock`, workspace and sibling-asset sources, operator/scope/test-target filters, weak-mutation mode, mutant fingerprint, and reaching-test inputs.
   - Shards are stored as confined NDJSON logs under `.lock` sidecars and persisted atomically via `NamedTempFile::persist()` (raw `std::fs::rename` is forbidden).
   - Transient verdicts (`timeout`, `declined`) are **never** cached.
   - When every in-scope mutant hits the verdict cache and metadata matches a verified warm snapshot (`WARM_INDEX_SCHEMA_VERSION = 8`, interned top-level `test_table` with `reaching_test_indices`, failing closed on `< v8` snapshots), `warm_cache` short-circuits the scratch build and emits a complete report directly (including Stage-2 `const fn` / `E0080` verdicts).
   - When an unsharded passing-baseline run encounters uncached `timeout` verdicts (and zero `declined` verdicts), `warm_cache` persists a partial v8 snapshot marking timeout mutants `uncached_transient: true` and recording confined `compiled_scratch` binary metadata when reusable scratch is active (and Stage 2 did not overwrite `<scratch_root>/target`), without caching `timeout` or `declined` verdicts in `.ndjson` shards. Unchanged reruns verify required binaries under a held exclusive `0700`/user-ACL slot lock (`warm_compiled_scratch.rs`) using no-follow `O_NOFOLLOW`/reparse opens, exact byte lengths, and streaming length-framed BLAKE3 (`turtles:compiled-test-binary:v1`), and `pipeline_partial_warm.rs` re-executes strictly the uncached Stage-1 timeout mutants with zero rebuilds and zero baseline re-runs (invalidating the slot to `preparing` on tamper mismatch before clean rebuild fallback).

7. **Reporting, Score Gate, Sharding & Local Telemetry (`turtles-report`, `turtles-cli`):**
   - `turtles-report` writes atomic `report.json` (`schema_version: 4`, recording paired `operator_set_digest` and `skip_rule_version`, `const_fallback`, `weak_mutation`, and optional `--min-score` `verification_gate`) and `outcomes.jsonl` (`schema_version: 4`, using `<= 64 KiB` chunked interned `record_type: "test_table"` lines with contiguous `offset` and compact `u32` `killing_test_idx` / `reaching_test_indices` in `record_type: "outcome"` lines), merges sharded runs fail-closed (`merge/{mod,test_table,validate,persist}.rs`, deterministically unifying shard test tables and renumbering indices while enforcing cross-shard catalog, scope, and `--min-score` gate equality), leaves `reaching_test_indices` empty with a warning when even the interned `outcomes.jsonl` would exceed per-line `64 KiB` or total `128 MiB` limits (the verdict `no_coverage`, not an empty list, says that no test reaches a mutant), manages `.turtles/equivalents.toml`, and exports offline Draft 2020-12 JSON Schemas, `mutation-testing-report-schema` v2.0, and `cargo-mutants` v27.1.0 diff-adapter JSON. In `--format human` mode, when `cache_misses > 0` and uncached `timeout` verdicts are present, `render_human_report_with_summary` emits a deterministic `cache_misses_timeout:` breakdown line immediately after `cache: hits=<H> misses=<M>` with up to `MAX_HUMAN_TIMEOUT_MISS_LOCATIONS` (`5`) scrubbed POSIX `file:line` locations (omitted on `turtles merge --format human`).
   - `turtles-cli` separates argument parsing and subcommand dispatch into `commands/{mod,args,run,equivalent,merge}.rs`, scrubs ANSI/OSC control codes, host paths, and ambient secrets before emitting diagnostics, keeps `stdout` strictly clean for machine output, and flushes local-only OTel traces/metrics (`diagnostics.jsonl`) in deterministic shutdown order (`SdkTracerProvider::force_flush` -> `SharedManualReader::collect` -> provider shutdown -> `WorkerGuard` drop).

## 3. Path Confinement & Security Boundaries

Every filesystem boundary obeys fail-closed confinement:
- **No `Path::canonicalize()`:** banned workspace-wide via `clippy.toml`. Relative paths are validated component-by-component with `symlink_metadata()` and opened with `O_NOFOLLOW` on Unix or reparse-point checks on Windows, rejecting `..`, root prefixes, and symlinks escaping the confined root.
- **Bounded deserialization:** explicit byte caps (`256 KiB` config, `4 MiB` source/ledger, `16 MiB` diff/reach, `64 KiB` cache NDJSON lines, `64 MiB` cache/report, `128 MiB` outcomes) and `128`-level JSON/AST nesting depth limits prevent resource exhaustion.
- **No `unsafe` code:** `#![forbid(unsafe_code)]` is enforced across all 6 crates.
- **Supply-chain integrity (`supply-chain/`):** Third-party crates are verified continuously via an active `cargo vet` audit ledger (`cargo vet --locked` / `cargo vet --locked --frozen`), `cargo deny --locked check`, and `cargo audit --no-fetch --deny warnings`.
- **Execution trust boundary:** because `cargo test` compiles and executes the target workspace's `build.rs`, proc-macros, and test binaries under the invoking user's OS privileges, untrusted repositories must always be executed inside an external sandbox (container, VM, or ephemeral runner). See [SECURITY.md](../SECURITY.md) for the full threat model and release integrity controls.
