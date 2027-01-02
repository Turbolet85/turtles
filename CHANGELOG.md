# Changelog

All notable changes to `turtles` are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.5.5] - 2027-01-02

### Added
- **Default-on reusable confined scratch pools (`--no-scratch-reuse`):** Persists reusable scratch pools strictly inside `<cache_dir>/scratch-pool` (`0700` on Unix / user-only ACL on Windows, gitignored via `<cache_dir>/.gitignore`, zero home-directory state leakage) with a bounded `8 GiB` lock-safe no-follow LRU eviction cap and no-follow `symlink_metadata()` stat-indexed file sync (`slot-<hash16>.sync-index.json`, 2-second racy-mtime window, fail-safe byte-verified fallback). Pass `--no-scratch-reuse` or set `scratch_reuse = false` in `.turtles.toml` for isolated ephemeral clean-room scratch runs.
- **Surgical `--in-diff` package scoping & parallel cache-input hashing:** Derives surgical package scoping from `--in-diff` paths when `-p` is omitted (avoiding unnecessary whole-workspace builds in multi-crate workspaces) and computes cache-key inputs in a parallel single pass.
- **Stage-1 `cargo check` fast-path & parallel Stage-2 `const fn` pool:** Uses a Stage-1 `cargo check` fast-path ahead of full test harness linking and executes restored compile-time `const fn` Stage-2 candidates in a parallel isolated pool.
- **Binary-grouped fast batching, adaptive bisect timeouts & pooled pipe readers:** Batches reaching tests by compiled binary with adaptive bisect timeouts and pooled pipe-reader threads to cut per-mutant process overhead without altering verdict soundness.
- **Human timeout-miss diagnostics (`cache_misses_timeout:`):** `--format human` reports emit a deterministic, ANSI/OSC-free `cache_misses_timeout:` breakdown line immediately after `cache: hits=<H> misses=<M>` whenever uncached `timeout` verdicts contribute to cache misses, aggregating duplicates as `file:line (<count>x)` with scrubbed POSIX `/` paths capped at `MAX_HUMAN_TIMEOUT_MISS_LOCATIONS` (`5`) plus `+<R> more` overflow while keeping `report.json` v4, `outcomes.jsonl` v4, `warm-*.json` v8, `-q` stdout semantics, `--timeout-as-caught` attribution, and `turtles merge --format human` output unchanged.
- **Partial warm-cache v8 snapshots with verified compiled-scratch reuse:** Unsharded passing-baseline runs containing uncached `timeout` mutants (and zero `declined` mutants) persist partial warm-cache v8 snapshots (`WARM_INDEX_SCHEMA_VERSION = 8`, additive `uncached_transient` and `compiled_scratch` fields) while keeping `.ndjson` verdict shards strictly free of `timeout` and `declined` verdicts. Unchanged warm reruns verify required compiled test binaries under a held exclusive `0700`/user-ACL slot lock (no-follow `O_NOFOLLOW`/reparse regular-file opens, exact byte length, and streaming length-framed BLAKE3 `turtles:compiled-test-binary:v1`) and re-execute only the uncached Stage-1 timeout mutants with zero rebuilds and zero baseline re-runs. Binary tamper mismatches invalidate the compromised slot to `preparing` before falling back cleanly to a full rebuild; transient timeout recovery upgrades the snapshot to a 100% zero-exec warm hit.
- **`non_default_return` skip classification (`SKIP_RULE_VERSION = 10`):** Reclassifies expected `Default` trait-bound `E0277` compile prunes on `Result::Ok(Default::default())` and `Option::Some(Default::default())` `fn_value` mutants into the dedicated `non_default_return` skip bucket instead of polluting `unviable` counts, while keeping genuine compile failures strictly fail-closed.

### Changed
- **Interned test-name tables for `outcomes.jsonl` v4 and warm snapshots v8:** Bumped `OUTCOME_SCHEMA_VERSION` from `3` to `4` and `WARM_INDEX_SCHEMA_VERSION` from `7` to `8` (keeping `REPORT_SCHEMA_VERSION = 4`). `outcomes.jsonl` stores unique canonical test keys once in `<= 64 KiB` chunked `record_type: "test_table"` NDJSON lines and references compact `u32` indices (`killing_test_idx`, `reaching_test_indices`) on `record_type: "outcome"` lines. `WarmRunSnapshot` v8 interns test names via top-level `test_table` and `reaching_test_indices`, falling back cleanly to cold builds on legacy `< v8` snapshots. `turtles merge` deterministically unifies overlapping shard test tables and renumbers indices while rejecting legacy v3 outcomes, invalid/out-of-range/duplicate indices, and `> 64 KiB` lines fail-closed.
- Updated `CARGO_MUTANTS_SCORE_SERIES_NOTE`, `README.md`, `SECURITY.md`, `docs/architecture.md`, `docs/operators.md`, and `.github/ISSUE_TEMPLATE/bug_report.yml` for `0.5.5`.
- Bumped workspace crates (`turtles-cli`, `turtles-model`, `turtles-rewrite`, `turtles-exec`, `turtles-report`, `turtles-runtime`) from `0.5.3` to `0.5.5` via offline workspace-only `Cargo.lock` refresh with zero external dependency pin changes while keeping `crates/turtles-exec/runtime_template/Cargo.toml.tmpl` pinned at `0.1.0` (`publish = false`).

### Fixed
- **Deletions in `--in-diff` (#9):** A deletion that no code replaces, only blank lines or `//` comments if anything, now selects the lines directly before and after it. Previously a diff that only deleted lines selected no mutation sites.
- **Mutants reached by thousands of tests (#10):** Reached-test lists no longer end a run with `schema input exceeded … byte limit`; interned `outcomes.jsonl` v4 keeps lines strictly `<= 64 KiB` and shrinks large runs substantially. If even an interned `outcomes.jsonl` would exceed `64 KiB` per line or `128 MiB` total, `turtles run` warns and preserves every verdict and `killing_test_idx` with empty `reaching_test_indices` (`--export-v2` retains `coveredBy`). A warm-cache snapshot over `16 MiB` is not written, also with a warning.
- **CI reliability, parallel Linux subreaper stability, and perf SLO:** Stabilized parallel Linux subreaper test execution and added CI performance SLO checks.

### Clean-Room Benchmarks (`0.5.5` vs `0.5.3`)
Measured offline on Linux (`rustc 1.100.0`, `-j 8`, `hyperfine --runs 1 --export-json`) with isolated per-version `--cache-dir`/`--output-dir` against read-only `git archive` exports of pinned OSS commits (zero target source mutations, zero `missed -> caught` regressions across all 7 workloads; all 86 removed `unviable` sites accounted 1-to-1 under `non_default_return`):

| Target (pinned SHA) | Cold `0.5.3` → `0.5.5` | Warm `0.5.3` → `0.5.5` | `unviable` → `non_default_return` | `outcomes.jsonl` v3 → v4 |
|---|---:|---:|---:|---:|
| `semver` (`280ebcb`) | `14.01s` → `18.88s` (`0.74x`) | `12.59s` → `7.58s` (**`1.66x`**) | `14` → `7` (`+7` skip) | `413 KB` → `249 KB` (`-40%`) |
| `csv-core` (`05612e8`) | `16.11s` → `13.05s` (**`1.23x`**) | `12.02s` → `7.51s` (**`1.60x`**) | `30` → `30` (`+0` skip) | `1,504 KB` → `351 KB` (`-77%`) |
| `uuid` (`a6f3723`) | `471.63s` → `110.55s` (**`4.27x`**) | `107.05s` → `28.98s` (**`3.69x`**) | `12` → `6` (`+6` skip) | `1,182 KB` → `533 KB` (`-55%`) |
| `toml_parser` (`bb7cf00`) | `32.59s` → `34.10s` (`0.96x`) | `29.65s` → `25.94s` (**`1.14x`**) | `50` → `40` (`+10` skip) | `1,509 KB` → `505 KB` (`-67%`) |
| `url` (`e1b0e9c`) | `30.02s` → `32.44s` (`0.93x`) | `19.35s` → `7.89s` (**`2.45x`**) | `67` → `45` (`+22` skip) | `1,261 KB` → `867 KB` (`-31%`) |
| `serde_json` (`bbb495a`) | `54.35s` → `43.95s` (**`1.24x`**) | `27.37s` → `16.30s` (**`1.68x`**) | `101` → `60` (`+41` skip) | `1,562 KB` → `880 KB` (`-44%`) |
| `toml` `--in-diff` (`59f68fa~1..59f68fa`, no `-p`) | `11.46s` → `10.55s` (**`1.09x`**) | `0.15s` → `0.11s` (**`1.33x`**) | `1` → `1` (`+0` skip) | `264 KB` → `57 KB` (`-78%`) |

All 6 targets with uncached timeouts emitted `cache_misses_timeout:` in `--format human` output (`toml` `--in-diff` had `0` timeouts and omitted it). Observed verdict deltas on `csv-core` (`caught -> timeout: 2`), `url` (`caught -> timeout: 1`, `timeout -> caught: 1`), and `serde_json` (`caught -> timeout: 1`) were transient timeout fluctuations only.

## [0.5.3] - 2026-12-24

### Added
- **Standalone & combined `--lib` test selection:** Added `--lib` to `turtles run` so library unit tests can run standalone or combined with repeatable `--test-target <TARGET>` integration test binaries, with full verdict-cache and warm-cache v7 isolation.
- **Regex site allowlist (`--include-re`):** Added repeatable `--include-re <REGEX>` (and `.turtles.toml` `include_re`) linear-time regex filtering to restrict mutation sites to matching item/function paths alongside existing `--exclude-re`.
- **Opt-in timeout classification (`--timeout-as-caught`):** Added opt-in `--timeout-as-caught` (default `false`; timeouts remain exit `3` by default) to classify mutant timeouts as `caught` while keeping verdict caching strictly disabled for transient `timeout` verdicts.

### Fixed
- **Git mnemonic diff prefixes & zero-match warning:** Extended pure-Rust `--in-diff` parsing to accept git mnemonic diff prefixes (`i/`, `w/`, `c/`, `o/` in addition to `a/`, `b/`) and emit a clear warning on `stderr` when a supplied diff matches zero in-scope mutation sites.
- **Feature-aware `inactive_cfg` filtering (`SKIP_RULE_VERSION = 9`):** Evaluated `#[cfg(...)]` predicates against resolved per-package Cargo feature sets (default features, `--features`, `--all-features`, `--no-default-features`, including RFC 3143 `dep:` suppression) in addition to host target predicates so inactive feature branches are recorded under `inactive_cfg` instead of polluting denominators.
- **Cross-crate `E0015` const restoration, `for`-loop range-header schemata, and repo-relative compile-error attribution:** Restored `const` on `const fn` declarations across cross-crate `E0015` compile-time callers, supported line-preserving `for`-loop range-header schemata with bounded unattributable error isolation, and normalized compiler diagnostic prefixes to crate name plus POSIX repo-relative `file:line` ahead of the `256`-byte diagnostic cap.
- **Pre-symlink `WorkspaceMirrorFilter` & root `.gitignore` fidelity:** Excluded `.venv`, `node_modules`, `__pycache__`, `.mypy_cache`, and nested `**/target/` directories pre-symlink via `WorkspaceMirrorFilter` while mirroring root `.gitignore` cleanly into scratch so workspace tests inspecting `.gitignore` stay accurate.
- **Nested workspace layout, toolchain pins, sibling deps, and invocation-root `--output-dir`:** Preserved validated `<subdir>/` layout under `<scratch>/enclosing/<subdir>/` for `--manifest-path`, staged ceiling-bounded read-only `rust-toolchain*` pins and enclosing Cargo sibling path dependencies, and resolved relative CLI `--output-dir` paths against the invocation root while keeping `.turtles.toml` and default `target/turtles` relative to the target workspace root.
- **Confined child IPC isolation & Linux `PR_SET_CHILD_SUBREAPER` teardown:** Hardened child IPC path confinement inside `turtles-runtime` and added Linux `PR_SET_CHILD_SUBREAPER` subreaper teardown so orphaned grandchild processes are reaped deterministically before runner exit.
- **CI reliability, release-workflow parity, and Epoch 3->4 audit fixes:** Improved CI and release-plz workflow parity, replaced the remaining two static synthetic 36-char `ghp_` test token literals (`cargo_and_loop.rs`, `int_v5_loop_const_and_error_attribution_e2e.rs`) with dynamic `format!` construction for clean-room `gitleaks` parity without weakening `.gitleaks.toml`, and added `#[cfg_attr(loom, allow(dead_code))]` on `IpcSinkKind::Divergence` synced byte-for-byte into the bundled runtime template.

### Changed
- Updated `CARGO_MUTANTS_SCORE_SERIES_NOTE`, `README.md`, `docs/architecture.md`, `docs/operators.md`, and `.github/ISSUE_TEMPLATE/bug_report.yml` for `0.5.3`.
- Bumped workspace crates (`turtles-cli`, `turtles-model`, `turtles-rewrite`, `turtles-exec`, `turtles-report`, `turtles-runtime`) from `0.5.2` to `0.5.3` via offline workspace-only `Cargo.lock` refresh with zero external dependency pin changes while keeping `crates/turtles-exec/runtime_template/Cargo.toml.tmpl` pinned at `0.1.0` (`publish = false`).

## [0.5.2] - 2026-12-15

### Fixed
- **Rust `1.89.0` MSRV test compilation parity:** Toolchain-gated live `rustc` compilation of `if let` match-guard integration fixtures (`int_ast_schemata`, `int_safety_exclusions`) on `rustc < 1.95.0` while preserving unconditional AST skip-accounting assertions on `1.89.0` and full live `if let` match-guard execution on `>= 1.95.0`.
- **Windows dual-CLI help and timeout test headroom:** Normalized `.exe` suffixes consistently across dual-CLI `run --help` usage parity assertions and increased Windows `--min-timeout-ms` headroom (`2000` ms on Windows, `500` ms on Unix) in index-helper timeout E2E verification while keeping deterministic timeout classification and metadata intact.
- **Stand-parity self-mutation workflow reliability:** Updated `.github/workflows/stand-parity.yml` to accept valid mutant timeouts (exit code `3`) fail-closed alongside `0` and `2` under `$caught > 0 && $unviable <= $caught`, expanded `turtles-rewrite` self-mutation partitioning from 6 to 16 contiguous shards (`0/16`..`15/16`) with unique artifact names and zero `zizmor --pedantic` findings, and added static workflow tests guarding both invariants.
- **Tighter Unix worker-temp short-root preference:** Added `PREFERRED_UNIX_WORKER_SLOT_PATH_BYTES` (`32` B) within the unchanged `MAX_UNIX_WORKER_SLOT_PATH_BYTES` (`48` B) ceiling so parallel Unix worker slots prefer the verified non-symlink writable platform short temp root (`/tmp` on Linux, `/private/tmp` on macOS) whenever ambient `TMPDIR` would exceed `32` B, falling back cleanly to ambient temp (`<= 48` B) and then in-scratch slots while preserving `0700`, `O_NOFOLLOW`, 3-level confinement verification, and zero-residual RAII teardown.

### Changed
- Updated `CARGO_MUTANTS_SCORE_SERIES_NOTE`, `README.md`, `docs/architecture.md`, `docs/operators.md`, and `.github/ISSUE_TEMPLATE/bug_report.yml` for `0.5.2`.
- Bumped workspace crates (`turtles-cli`, `turtles-model`, `turtles-rewrite`, `turtles-exec`, `turtles-report`, `turtles-runtime`) from `0.5.1` to `0.5.2` via offline workspace-only `Cargo.lock` refresh with zero external dependency pin changes while keeping `crates/turtles-exec/runtime_template/Cargo.toml.tmpl` pinned at `0.1.0` (`publish = false`).

## [0.5.1] - 2026-12-14

### Fixed
- **Qualified inherent `const fn` `E0015` attribution:** Extended `rustc` `E0015` diagnostic attribution to resolve qualified inherent method paths (`Type::method`, `<Type as Trait>::method`) and cross-file compile-time callers so `const` is selectively restored during single-build pruning without false opaque-build aborts (verified on `uuid`).
- **Tuple and return `E0277` lexical path normalization:** Normalized compiler diagnostic paths lexically without `Path::canonicalize()` and widened `E0277` span/enclosing-item attribution across tuple and function-return trait-bound errors so uncompilable sites prune cleanly instead of aborting (verified on `serde_json`).
- **Cold-only execution latency recovery:** Recovered `0.4.0`-class cold wall-clock throughput across short-suite workspaces (`semver`, `csv-core`, `toml_parser`, `url`) via an uninstrumented Stage-2 workspace guard, adaptive child wait polling (`process/wait.rs`), and streaming libtest batch early-stop on the first failing test without changing verdicts, timeouts, or warm-cache behavior.
- **Confined short-root Unix worker temp isolation (`AF_UNIX` `SUN_LEN` headroom):** Allocated per-worker Unix temporary slots under a short confined root (`<= 48` bytes per slot) while preserving `0700` permissions, component-by-component `O_NOFOLLOW` / Windows user-only ACL and reparse-point checks, and immediate post-reap cleanup so parallel tests binding Unix domain sockets inside deep workspaces never overflow `sun_path`.
- **`&mut T` receiver `method_swap` borrow safety & Tier 2b `E0382` move-origin attribution:** Added `MethodSwapBorrow` reborrow handling for `&mut T` receivers (e.g., `wrapping_add` / `wrapping_sub` on `&mut u64`) alongside Tier 2b `E0382` move-origin diagnostic attribution so subsequent dereferences compile cleanly or prune accurately without opaque build aborts.
- **Secret-scanner, MSRV `1.89.0`, Windows GNU, and CI parity hardening:**
  - Replaced static synthetic token literals in sanitization tests with dynamic runtime assembly for zero secret-scanner findings.
  - Gated Rust `1.89.0` MSRV-incompatible `if let` match-guard test syntax cleanly while keeping MSRV `1.89.0` checks green across `--no-default-features` and `--features schema`.
  - Resolved `x86_64-pc-windows-gnu` Clippy warnings and Windows test parity issues, added nightly coverage timeout headroom, and decoupled clean-room static gates and sharded stand-parity CI jobs.

### Changed
- Updated `CARGO_MUTANTS_SCORE_SERIES_NOTE`, `README.md`, `SECURITY.md`, `docs/architecture.md`, `docs/operators.md`, and `.github/ISSUE_TEMPLATE/bug_report.yml` for `0.5.1`.
- Bumped workspace crates (`turtles-cli`, `turtles-model`, `turtles-rewrite`, `turtles-exec`, `turtles-report`, `turtles-runtime`) from `0.5.0` to `0.5.1` via offline workspace-only `Cargo.lock` refresh with zero external dependency changes while keeping `crates/turtles-exec/runtime_template/Cargo.toml.tmpl` pinned at `0.1.0` (`publish = false`).

## [0.5.0] - 2026-12-14

### Added
- **Two-stage `const fn` mutation pipeline (`E0015` / `E0080`):**
  - Stage 1 strips `const` from eligible `const fn` declarations in scratch so runtime callers execute through single-build switch-native schemata, and automatically restores `const` on functions whose compile-time callers fail with `E0015` during single-build compilation.
  - Stage 2 executes restored compile-time `const fn` candidates in isolated single-mutant builds, classifying `rustc` CTFE evaluation traps (`E0080`) cleanly as `caught` (`const_eval_trap`) with full attribution in `report.json` (`const_fallback`) and warm/verdict cache persistence.
  - Added const-safe `fn_value` replacement literals inside `const fn` bodies while narrowing `const_context` skips strictly to non-function compile-time expressions (`const`/`static` items, enum discriminants, const generic defaults, and `const { ... }` blocks).
- **Weak-mutation local-divergence pre-filtering (`--no-weak-mutation`):**
  - During baseline execution, `turtles-runtime` records local divergence bitsets (`TURTLES_DIVERGENCE_OUT`) on pure, side-effect-free expressions (`BorrowCompare`, `&&`/`||`, `MatchArmGuard` outside `unsafe`) with post-`fork` PID/executable guards.
  - Mutants proven locally non-diverging across every reaching test short-circuit immediately to `missed` (`not_infected`) with zero mutant test executions; `--no-weak-mutation` (or `.turtles.toml` `weak_mutation = false`) disables pre-filtering when needed.
- **Fastest-first & tail-straggler intra-mutant parallelism:**
  - Schedules reaching tests fastest-first using baseline durations and dispatches idle worker slots across remaining tests of straggler mutants (`TailScheduler`), reducing wall-clock tail latency with deterministic `Caught > Timeout > Missed` reduction and sibling cancellation.
- **Integration test binary targeting (`--test-target`):**
  - Repeatable `--test-target <TARGET>` CLI flag and `.turtles.toml` `test_targets` key target specific Cargo integration test binaries by name with full verdict-cache and warm-cache v7 isolation.
- **Minimum score threshold gate & schema updates (`--min-score`, `report.json` v4, `outcomes.jsonl` v3):**
  - Added `--min-score <PERCENT>` (and `.turtles.toml` `min_score`, `0.0..=100.0`) with deterministic exit semantics (`0` when threshold met with no timeouts, `3` when met with timeouts, `2` when below threshold) and cross-shard parity in `turtles merge`.
  - Upgraded `report.json` to `schema_version: 4` (adding `weak_mutation`, `const_fallback`, and `verification_gate` summaries) and `outcomes.jsonl` to `schema_version: 3`, alongside updated offline Draft 2020-12 JSON Schemas.
- **Per-worker `0700` temp isolation & live flake diagnostics:**
  - Parallel workers (`jobs > 1`) receive per-worker confined `0700` (user-only ACL on Windows) temp directories (`TMPDIR`/`TEMP`/`TMP`) purged between executions via `WorkerTempPool`.
  - Added non-mutating flake diagnostics on parallel `Caught` verdicts that emit structured warnings without altering verdicts, caches, or `stdout`.
- **Nested monorepo & sibling workspace ergonomics (`--manifest-path`, `--extra-sibling-asset`, absolute `--in-diff`):**
  - Added `--manifest-path <PATH>` for nested workspace root `Cargo.toml` discovery, repeatable `--extra-sibling-asset <PATH>` (and `.turtles.toml` `extra_sibling_assets`) for read-only no-follow sibling asset mirroring confined to the invocation root, and workspace-internal absolute path support in `--in-diff` (normalized lexically without `Path::canonicalize()`).
- **Active `cargo-vet` supply-chain enforcement:**
  - Activated the full `supply-chain/` `cargo-vet` audit and exemption ledger (`cargo vet --locked` and `cargo vet --locked --frozen`) across local verification and CI gates.

### Fixed
- **Cartesian tuple cap accounting (`SKIP_RULE_VERSION = 8`):** Accounted for tuple `fn_value` Cartesian product candidates exceeding `MAX_FN_VALUE_CANDIDATES_PER_FN` (`12`) under `fn_value_excluded` (`fn_tuple_cartesian_cap`) instead of silently truncating.
- **Multi-operand disjoint bitflag chains:** Extended static `disjoint_bitflag` suppression for `| -> ^` across multi-operand bitwise OR chains.
- **Schemata precedence parenthesization:** Parenthesized spliced mutant expressions cleanly across binary and unary precedence boundaries to eliminate spurious compile errors and precedence drift.
- **Index-helper timeout ergonomics:** Improved timeout handling and cleanup for slow index/loop helper mutations so hanging mutants terminate deterministically within per-mutant budgets.

### Changed
- Decomposed single-build compiler-error pruning into cohesive `crates/turtles-exec/src/prune/` submodules (`mod.rs`, `attribution.rs`, `cargo_build.rs`, `diagnostics.rs`, `loop_driver.rs`).
- Bumped `SKIP_RULE_VERSION` (`7 -> 8`), `WARM_INDEX_SCHEMA_VERSION` (`6 -> 7`), `CACHE_FORMAT_VERSION` (`1 -> 2`), `REPORT_SCHEMA_VERSION` (`3 -> 4`), and `OUTCOME_SCHEMA_VERSION` (`2 -> 3`); upgrading from `0.4.1` cleanly invalidates prior verdict and warm caches (`VersionChanged`) and records `ScoreSeriesBreak`.
- Updated `CARGO_MUTANTS_SCORE_SERIES_NOTE`, `README.md`, `docs/architecture.md`, `docs/operators.md`, and `.github/ISSUE_TEMPLATE/bug_report.yml` for `0.5.0`.
- Bumped workspace crates (`turtles-cli`, `turtles-model`, `turtles-rewrite`, `turtles-exec`, `turtles-report`, `turtles-runtime`) to `0.5.0` with zero external dependency changes while keeping `crates/turtles-exec/runtime_template/Cargo.toml.tmpl` pinned at `0.1.0` (`publish = false`).

## [0.4.1] - 2026-12-13

### Added
- **Preview JSON `operator_family` field:** Every candidate entry in `--list --format json` and `--dry-run --format json` (`DryRunPreview.candidate_mutants[]`) now emits its closed-enum `operator_family` slug across all 13 operator families for both `turtles` and `cargo turtles`.
- **Self-describing report catalog identity (`report.json`, `schema_version: 3`):** Added paired optional fields `operator_set_digest` (64-character lowercase hex BLAKE3 digest) and `skip_rule_version` (`>= 1`) to `RunReport`, preserving legacy `0.4.0` v3 `(null, null)` deserialization, enforcing fail-closed pairing and cross-shard equality in `turtles merge` (exit `1`, zero output on mismatch), and keeping `outcomes.jsonl` (`schema_version: 2`) untouched.
- **CLI exit-code help table:** `turtles run --help` and `cargo turtles run --help` now print a plain-text, ANSI/OSC-free exit-code table documenting exit codes `0` through `5` and strict precedence (`1 > 4 > 5 > 2 > 3 > 0`).

### Fixed
- **Release workflow GitHub Release repository binding:** `.github/workflows/release.yml` now binds `GITHUB_REPOSITORY: ${{ github.repository }}` via step `env:` and passes `--repo "${GITHUB_REPOSITORY}"` to `gh release create` in `publish-release` without requiring `actions/checkout`, preserving least-privilege permissions and zero `zizmor --pedantic` findings.
- **Unbounded generic `fn_value` skip accounting (`SKIP_RULE_VERSION = 7`):** Generic functions returning unbounded type parameters (and nested generic wrappers without proven `Default` bounds) are skipped pre-splice under `fn_value_excluded` (`fn_signature`) instead of emitting uncompilable `Default::default()` mutations.
- **Compiler-error attribution & single-build pruning resilience:** Expanded per-site `rustc` JSON diagnostic attribution across `E0277` (missing trait bounds including nested generic and trait-default impl contexts) and `E0369` (unsupported binary operators), eliminating false opaque-build aborts on real-world generic crates.

### Changed
- Bumped `SKIP_RULE_VERSION` from `6` to `7`; upgrading from `0.4.0` to `0.4.1` cleanly invalidates prior verdict and warm caches (`VersionChanged`) and records `ScoreSeriesBreak { reasons: [SkipRuleChanged] }`, while fresh caches emit `score_series_break: null`.
- Updated `CARGO_MUTANTS_SCORE_SERIES_NOTE`, `README.md`, `docs/architecture.md`, `docs/operators.md`, and `.github/ISSUE_TEMPLATE/bug_report.yml` for `0.4.1`.
- Bumped workspace crates (`turtles-cli`, `turtles-model`, `turtles-rewrite`, `turtles-exec`, `turtles-report`, `turtles-runtime`) to `0.4.1` with zero external dependency changes while keeping `crates/turtles-exec/runtime_template/Cargo.toml.tmpl` pinned at `0.1.0` (`publish = false`).

## [0.4.0] - 2026-12-09

### Added
- **Expanded 13-family / 49-operator switch-native catalog** (up from 7 families / 32 operators in `0.3.0`):
  - `fn_value` (`fn`): single-line early-return function-body replacements covering core primitives/strings and bounded recursive templates (`Option`, `Result`, `Vec`, `HashMap`, `BTreeMap`, `HashSet`, `BTreeSet`, `PathBuf`, `OsString`, `Cow`, tuples, and `Default::default()`), capped at `MAX_FN_VALUE_TYPE_DEPTH = 128` and `MAX_FN_VALUE_CANDIDATES_PER_FN = 12`, with closed-enum anti-noise exclusions (`fn_value_excluded`: `fn_signature`, `fn_stub_body`, `fn_trivial_body`).
  - `match_arm` (`=>` -> `delete_arm`): guard-based match arm bypass on catch-all `match` expressions.
  - `match_arm_guard` (`if` -> `true` / `false`): boolean match arm guard replacements preserving inner expressions.
  - `condition_negation` (`cond` -> `!cond`): bare `if` / `else if` / `while` condition negation (skipping `if let` / `while let` and let-chains).
  - `method_swap` (12 operators): symmetric same-signature stdlib method swaps (`saturating_{add,sub}`, `checked_{add,sub}`, `wrapping_{add,sub}`, `is_{some,none}`, `is_{ok,err}`, `min`/`max`).
  - `select_arm` (`select!`): bounded selective descent into `tokio::select!` and `futures::select!` arm bodies after `=>`.
- **Operator family filtering (`--operators` / `--exclude-operators` & `.turtles.toml`):**
  - Repeatable, comma-separated CLI flags and `.turtles.toml` `operators` / `exclude_operators` keys with strict fail-closed validation (mutual exclusion, cannot exclude all 13 families, max 64 entries / 64 B per token, `CLI > .turtles.toml` precedence) and full isolation across verdict cache keys, warm-cache v6 scope descriptors, and shard merges.
- **Anti-noise & skip accounting (`SKIP_RULE_VERSION = 6`):**
  - Added `SkipCategory::FnValueExcluded`, `SkipCategory::DisjointBitflag` (including typed and module-local `const` disjoint bitflag suppression for `| -> ^`), and `SkipCategory::InactiveCfg` (`HostCfg` evaluation), bringing total skip accounting to 10 `SkipCategory` / 14 `SkipMetricCategory` labels.
  - Single-evaluation `EqualityFlip` rewriting for `==`/`!=` preserving temporary-borrowing `PartialEq` coercions without unnecessary pruning.
- **Resilient single-build pruning & execution throughput:**
  - Per-mutant-site compiler diagnostic attribution with bounded multi-error batch pruning and zero-syscall hot-path reach recording in `turtles-runtime` (`record_and_is_active` / `record_and_is_not_active`).
  - Two-tier test batching, parallel small-set timeout enforcement, and fail-fast cancellation across reaching tests.
- **Public operator documentation (`docs/operators.md`):**
  - Complete 13-family / 49-operator catalog, 10 skip categories and explicit non-goals, CLI/TOML filter controls, default-off `unsafe` policy, untrusted-target trust-boundary warning, and honest side-by-side parity matrix against `cargo-mutants` v27.1.0.

### Changed
- Bumped warm-cache index format to v6 (`WARM_INDEX_SCHEMA_VERSION = 6`), isolating operator-family filters and failing closed on legacy v5 and `0.3.0` upgrades (`VersionChanged` + `ScoreSeriesBreak { reasons: [OperatorAdded, SkipRuleChanged] }`).
- Updated `CARGO_MUTANTS_SCORE_SERIES_NOTE` in `turtles-report` to accurately reflect `0.4.0`'s 13 switch-native operator families and remaining parity differences vs `cargo-mutants` v27.1.0.
- Reconciled the non-silent deferred `cargo-vet` bootstrap waiver notice in `scripts/ci-gates.{sh,ps1}` from `turtles-0.4.0` to `turtles-0.5.0`.
- Updated `README.md`, `docs/architecture.md`, and `.github/ISSUE_TEMPLATE/bug_report.yml` for `0.4.0` (`0.4.x` internal library crate stability notes).
- Bumped workspace crates (`turtles-cli`, `turtles-model`, `turtles-rewrite`, `turtles-exec`, `turtles-report`, `turtles-runtime`) to `0.4.0` while keeping `crates/turtles-exec/runtime_template/Cargo.toml.tmpl` pinned at `0.1.0` (`publish = false`).

## [0.3.0] - 2026-12-07

### Added
- Portable public verification scripts (`scripts/ci-gates.sh` and `scripts/ci-gates.ps1`) with full 5-verb parity (`boot`, `run`, `status`, `cleanup`, `logs`), strict-mode tool enforcement, commit-level `gitleaks detect` scanning, and explicit deferred `cargo-vet` reporting.
- Public launch documentation and community templates: `docs/architecture.md`, `CHANGELOG.md`, `CONTRIBUTING.md`, `CODE_OF_CONDUCT.md`, GitHub issue forms (`.github/ISSUE_TEMPLATE/{bug_report,feature_request}.yml`), and `.github/PULL_REQUEST_TEMPLATE.md`.
- Expanded unit and integration recovery/observability coverage across `scratch_reuse.rs` and `warm_cache.rs`, raising branch coverage to `>= 85%` on both modules and asserting host-scrubbed warnings and OpenTelemetry recovery counters.
- Submodule telemetry routing tests verifying `tracing` target filtering and `SharedManualReader` + `WorkerGuard` shutdown ordering after module decomposition.
- Real-world OSS workspace compatibility enhancements:
  - Confined intra-workspace relative regular-file symlink mirroring (materialized as regular files in scratch with zero scratch symlinks, zero `Path::canonicalize()`, `O_NOFOLLOW`/reparse opens, and sound verdict-cache invalidation) while rejecting escaping, absolute, dangling, cyclic, directory, intermediate-symlink, sibling-internal, and scratch-side symlinks fail-closed.
  - Unambiguous `<name>@<version>` Cargo package specifications for targeted mutated and `--test-package` builds when a workspace crate appears in its own transitive dev-dependency graph.
  - Parent-workspace `*.workspace = true` inheritance discovery and materialization (`[workspace.package]`, `[workspace.dependencies]` including transitive inherited path dependencies, and `[workspace.lints]`) for external `../sibling` path dependencies of nested standalone workspaces.
  - `--locked` CLI flag on `turtles run` / `cargo turtles run` and `locked` option in `.turtles.toml` (`CLI > config > false`) enforcing target `Cargo.lock` integrity via full offline `cargo metadata --locked` plus scratch-only `__turtles_runtime` lockfile patching for `cargo test --no-run --locked --offline`.

### Changed
- Decomposed oversized hotspot modules into cohesive internal submodules with zero public API breakage:
  - `crates/turtles-exec/src/cache.rs` -> `crates/turtles-exec/src/cache/{mod,metrics,keys,store,session}.rs`
  - `crates/turtles-report/src/merge.rs` -> `crates/turtles-report/src/merge/{mod,validate,persist}.rs`
  - `crates/turtles-cli/src/lib.rs` -> `crates/turtles-cli/src/commands/{mod,args,run,equivalent,merge}.rs`
- Decoupled all four GitHub Actions workflows (`.github/workflows/{ci,release,release-plz,stand-parity}.yml`) onto `scripts/ci-gates.{sh,ps1}` with `fetch-depth: 0` on security-gate checkouts, refreshed `taiki-e/install-action` `v2.90.16` SHA pins, and expanded nightly branch-coverage gates across the full `crates/turtles-exec/src/cache/` tree, `workspace.rs`, `scratch_reuse.rs`, `warm_cache.rs`, and `crates/turtles-cli/src/commands/`.
- Overhauled `README.md` for `0.3.0` with complete CLI flag reference, quickstart workflows, `cargo-mutants` comparison, and updated crate stability notes (`0.3.x`).
- Bumped workspace crates (`turtles-cli`, `turtles-model`, `turtles-rewrite`, `turtles-exec`, `turtles-report`, `turtles-runtime`) to `0.3.0`.

## [0.2.0] - 2026-12-06

### Added
- Full targeting and scope-selection CLI & `.turtles.toml` parity: `-p`/`--package`, `--test-package`, `--test-workspace`, `-F`/`--features`, `--all-features`, `--no-default-features`, `-f`/`--file`, `--exclude-file`, `--exclude-re`, `--test`, `--exclude-test`, `--list`, and `--dry-run`.
- Reusable confined scratch build pools (`scratch_reuse`) for incremental warm runs without rebuilding unchanged dependencies from scratch.
- Pre-build warm-run short-circuiting (`warm_cache`) that resolves fully cached runs directly from verified verdict cache shards and warm snapshots.
- Local offline release build and install scripts (`scripts/install-local.sh` and `scripts/install-local.ps1`) with post-install dual-binary version parity verification.

### Changed
- Expanded `cargo-mutants` parity stand and performance SLO verification covering cold, incremental, and warm-cache execution paths.

## [0.1.5] - 2026-12-04

### Added
- Standalone `.github/workflows/release.yml` supporting SemVer tag pushes and `workflow_dispatch` (`dry_run`, `draft`, and published releases) without requiring crates.io OIDC bootstrap first.
- Read-only `verify-checksums` release stage validating cross-OS archive contents, dual-binary layouts, `SHA256SUMS.txt`, and `release-checksums.json` prior to entering the reviewer-protected `release` environment.
- Unconditional 30-day sanitized failure diagnostic uploads and bounded step summaries across release jobs.

## [0.1.0] - 2026-12-01

### Added
- Initial stable-Rust mutant-schemata mutation-testing pipeline across the 6-crate acyclic workspace (`turtles-runtime`, `turtles-model`, `turtles-rewrite`, `turtles-exec`, `turtles-report`, `turtles-cli`).
- Line-preserving `syn`/`proc-macro2` schemata rewriting with explicit safety exclusions and skip accounting.
- Zero-dependency `std`-only injected runtime (`turtles-runtime`) with lock-free `AtomicU64` cross-crate reach bitsets verified under `loom`.
- Single-build iterative compiler-error pruning, fail-closed baseline verification (`exclude_flaky = false`), process-group / Windows Job Object child reaping, native `no_coverage` verdicts, and length-framed BLAKE3 verdict caching.
- Deterministic shard execution and merging (`turtles merge`), fingerprinted equivalent-mutant ledger (`turtles equivalent`), pure-Rust `--in-diff` scoping, offline Draft 2020-12 JSON Schema export, `mutation-testing-report-schema` v2.0 export, `cargo-mutants` diff-adapter export, and local-only OTel JSONL diagnostics.
- Least-privilege SHA-pinned CI, release-plz OIDC Trusted Publishing, and cross-OS release archive workflows with GitHub Artifact Attestations.
