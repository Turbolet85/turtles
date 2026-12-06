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
- Separate errors/L1 scrubbing: domain `thiserror` enums; `anyhow` + `format_clap_error`/`format_sanitized_error` (`<=2048B` baseline/flaky, `<=256B` else, 0 writes/backtraces) in `turtles-cli`; `anstyle-parse` in `turtles-model` (0 `std::env::vars()`).
- Gate optional `faultkit` (`dep:faultkit`) strictly on `turtles-exec` behind opt-in `chaos-failpoints` (`default = []`); never enable it in `turtles-cli`, default features, or release profiles.

## 2. Line-Preserving Mutant Rewriting
- Splice switchable mutations directly by `proc_macro2` byte/line spans so every original line stays on its exact line number (`line!()`, `file!()`, snapshots).
- Evaluate operands once, preserve short-circuiting (`&&`, `||`), borrow-check both arms, and preserve control flow (`return`, `break`, `?`).
- Skip `unsafe` (`allow_unsafe=false`; CLI>`.turtles.toml`), `const`/`static`/`const fn`, arrays, patterns, guards, macros, `#[cfg(test)]`/`#[test]`, proc-macros, `build.rs`, & disjoint bitflags `| -> ^` (`bitflag.rs`) — report `skips_by_category` & `excluded_targets`.
- Pure-Rust `DiffScope` (`MAX_DIFF_BYTES`, strict hunks, `WorkspaceRelPath`, no `git`); apply `WorkspaceFilter` (`files`/`exclude_files`/`exclude_re`) pre-splice before diff/equivalents/`max_mutants`, sharing `preview_workspace_mutations` for `--list`/`--dry-run`.

## 3. Execution, Caching & Equivalent Ledger
- Baseline fails closed (`exclude_flaky=false`, exit 4); `run_baseline_checked` (`<=256B` report/`<=2048B` stderr, strip `RUST_BACKTRACE`/`RUST_LIB_BACKTRACE`, no rediscovery); abort via `CancellationToken::child()`, keep non-`Cancelled` errs, skip if `N>|viable|`.
- Record zero-reach as `no_coverage` (0 runs, exit 2); shard (`partition_viable_mutants`, `<=MAX_SHARDS`) & run via `SingleBuildExecutionBackend` fastest-first with same-binary batching (`execute/batch.rs`, `<=16`/`<=250ms`) & fail-fast by `MutantId`.
- Cache via `VerdictCacheSession` (`lookup_with_reason`, `.lock`, no `timeout`/`declined`, confined `.gitignore`), `key-basis.json` (v1), & `warm-*.{json,lock}` (v2 `source_snippet`, quiet peek, 0-build); confine cache/scope (`-p`/`-f`); check `turtles-runtime:` 101.
- Frame BLAKE3 (`build_packages`, canonical `with_scope_filters` exclusions/tests, stray-file-immune `SourceCategoryDigests`/`extra_target_paths`, `is_symlink_or_reparse`<=128); in-memory merges; confine `turtles-report` I/O, `FnValue`, `RunSummaryMetrics`.

## Session Additions
- Pin toml = "1.2.3" without +spec-1.1.0 build metadata in Cargo.toml (Cargo ignores build metadata and warns; Cargo.lock resolves 1.2.3+spec-1.1.0).
- Workspace discovery (workspace.rs) and scratch mirroring (scratch.rs) live in turtles-exec (not turtles-rewrite); turtles-rewrite owns source.rs line-preserving span splicing (defer syn until Chunk 4 for cargo-shear).
- Materialize __turtles_runtime as sibling <scratch>/__turtles_runtime/ (adding "../__turtles_runtime" to [workspace].exclude) via explicit ScratchWorkspace::inject_runtime and bundled Cargo.toml.tmpl (never literal Cargo.toml) so prepare_scratch stays --offline --locked safe.
- Keep cfg(coverage_nightly) strictly on inline #[cfg(test)] mod tests in the 5 non-runtime crates and out of turtles-runtime/runtime_template (target repos lack root check-cfg); inherit repository/readme workspace fields in all 6 crate manifests.
- Skip harness = false targets before --list by parsing member Cargo.toml in discover_workspace (Cargo marks them test=true, so --list runs fn main()); map compiled test binaries to members lexically via manifest_path, never package_id strings.
