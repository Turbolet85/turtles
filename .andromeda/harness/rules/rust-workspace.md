---
description: Rust workspace architecture, 6-crate DAG boundaries, rewriting soundness, and lint rules for turtles.
paths:
  - Cargo.toml
  - crates/**/*.rs
---
# Rust Workspace & Rewriting Rules

## 1. Crate DAG & Dependencies
- Keep the 6-crate DAG acyclic (`runtime`->`model`->`rewrite`/`exec`/`report`->`cli`); 5 crates `publish = true` (offline `cargo package`), `turtles-runtime` `publish/release = false`, `[profile.dist]` `lto = "thin"`, canonical `binstall`, `global-min-publish-age = "7 days"`.
- `turtles-runtime` keeps 0 normal/build deps & 0-dep `runtime_template/Cargo.toml.tmpl` (`std`-only; `cfg(loom)` `loom` 0.7.3, `const fn ReachBitset::new()`); `record_reach` uses `OnceLock` path + `Mutex<()>` confined `0o600` open-append-flush-drop (0 FD).
- Enforce `unsafe_code = "forbid"`; 0 C/C++ `-sys` crates (`deny.toml` `cc` wrappers `["blake3","generator"]` for dev-only `cfg(loom)`, 0 normal/release `cc`/`loom`/`generator`/`faultkit` edges), 0 async runtimes, `ctrlc` (`build=false`) in `turtles-cli`.
- Separate errors/L1 scrubbing: typed `thiserror` enums in domain crates; `anyhow` + `format_clap_error`/`format_sanitized_error` (`<=256B`, zero writes/backtraces) in `turtles-cli`; `anstyle-parse` strictly in `turtles-model` (zero `std::env::vars()`).
- Gate optional `faultkit` (`dep:faultkit`) strictly on `turtles-exec` behind opt-in `chaos-failpoints` (`default = []`); never enable it in `turtles-cli`, default features, or release profiles.

## 2. Line-Preserving Mutant Rewriting
- Splice switchable mutations directly by `proc_macro2` byte/line spans so every original line stays on its exact line number (`line!()`, `file!()`, snapshots).
- Evaluate operands once, preserve short-circuiting (`&&`, `||`), borrow-check both arms, and preserve control flow (`return`, `break`, `?`).
- Skip `unsafe` (`allow_unsafe=false`; CLI overrides `.turtles.toml`), `const`/`static`/`const fn`, array lengths, patterns, guards, macros, `#[cfg(test)]`/`#[test]`, proc-macros, and `build.rs` — report `skips_by_category` and `excluded_targets`.
- Use pure-Rust `DiffScope` for `--in-diff` (never `git`) with `MAX_DIFF_BYTES` `Read::take(LIMIT+1)`, strict hunks, and `WorkspaceRelPath`; apply `WorkspaceFilter.files` pre-splice (before `--in-diff`/equivalents/`max_mutants`) leaving equivalent sites unspliced.

## 3. Execution, Caching & Equivalent Ledger
- Baseline fails closed (`exclude_flaky=false`, exit 4); use `run_baseline_checked` (`<=256B` excerpts, strip `RUST_BACKTRACE`/`RUST_LIB_BACKTRACE`, no re-discovery); abort via `CancellationToken::child()`, keep non-`Cancelled` errors, skip if `N>|viable|`.
- Record zero-reach sites as `no_coverage` (0 runs, exit `2`; `MissedMutant` only in `cargo-mutants`); shard via `partition_viable_mutants` (`<= MAX_SHARDS`) and run via `SingleBuildExecutionBackend` (`ExecutionBackend`) fastest-first with fail-fast by `MutantId`.
- Cache via `VerdictCacheSession` (`lookup_with_reason`, `.lock`, no `timeout`/`declined`), `key-basis.json` (v1), & pre-build `warm-*.{json,lock}` (quiet peek, 100%-hit 0-build); confine cache/scope (`-p`/`-f`, CLI>`.turtles.toml`); check `turtles-runtime:` 101 first.
- Frame BLAKE3 (`build_packages`, pure-Rust stray-file-immune `SourceCategoryDigests`/`extra_target_paths`, `is_symlink_or_reparse` depth<=128, never read stray files); validate merges in memory; confine `turtles-report` I/O, `FnValue` parity, `RunSummaryMetrics`.

## Session Additions
- Pin toml = "1.2.3" without +spec-1.1.0 build metadata in Cargo.toml (Cargo ignores build metadata and warns; Cargo.lock resolves 1.2.3+spec-1.1.0).
- Workspace discovery (workspace.rs) and scratch mirroring (scratch.rs) live in turtles-exec (not turtles-rewrite); turtles-rewrite owns source.rs line-preserving span splicing (defer syn until Chunk 4 for cargo-shear).
- Materialize __turtles_runtime as sibling <scratch>/__turtles_runtime/ (adding "../__turtles_runtime" to [workspace].exclude) via explicit ScratchWorkspace::inject_runtime and bundled Cargo.toml.tmpl (never literal Cargo.toml) so prepare_scratch stays --offline --locked safe.
- Keep cfg(coverage_nightly) strictly on inline #[cfg(test)] mod tests in the 5 non-runtime crates and out of turtles-runtime/runtime_template (target repos lack root check-cfg); inherit repository/readme workspace fields in all 6 crate manifests.
- Skip harness = false targets before --list by parsing member Cargo.toml in discover_workspace (Cargo marks them test=true, so --list runs fn main()); map compiled test binaries to members lexically via manifest_path, never package_id strings.
