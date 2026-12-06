---
description: Rust workspace architecture, 6-crate DAG boundaries, rewriting soundness, and lint rules for turtles.
paths:
  - Cargo.toml
  - crates/**/*.rs
---
# Rust Workspace & Rewriting Rules

## 1. Crate DAG & Dependencies
- 6-crate acyclic DAG (`runtime`->`model`->`rewrite`/`exec`/`report`->`cli`): 5 `publish=true` (`cfg(coverage_nightly)` inline tests, offline pkg), `runtime` `publish/release=false`; all 6 inherit `repository`/`readme`; `dist` `lto=thin`, `binstall`, `global-min-publish-age=7d`.
- `turtles-runtime`: 0 deps (`std`-only; `cfg(loom)` 0.7.3, `const fn ReachBitset::new`); `record_reach` `OnceLock`+`Mutex` `0o600` append-drop (0FD); `inject_runtime` writes `../__turtles_runtime` (`workspace.exclude`) via `Cargo.toml.tmpl` (not `.toml`, `--offline --locked`).
- Enforce `unsafe_code = "forbid"`; 0 C/C++ `-sys` crates (`deny.toml` `cc` wrappers `["blake3","generator"]` for dev-only `cfg(loom)`, 0 normal/release `cc`/`loom`/`generator`/`faultkit` edges), 0 async runtimes, `ctrlc` (`build=false`) in `turtles-cli`.
- Separate errors/L1 scrubbing: domain `thiserror` enums; `anyhow` + `format_clap_error`/`format_sanitized_error` (`<=2048B` baseline/flaky, `<=256B` else, 0 writes/backtraces) in `turtles-cli`; `anstyle-parse` in `turtles-model` (0 `std::env::vars()`).
- Gate optional `faultkit` (`dep:faultkit`) strictly on `turtles-exec` behind opt-in `chaos-failpoints` (`default = []`); never enable it in `turtles-cli`, default features, or release profiles.

## 2. Line-Preserving Mutant Rewriting
- In `turtles-rewrite` (`source.rs`), splice switchable mutations by `proc_macro2` byte/line spans so every original line stays on its exact line number (`line!()`, `file!()`, snapshots); `turtles-exec` owns `workspace.rs` & `scratch.rs`.
- Evaluate operands once, preserve short-circuiting (`&&`, `||`), borrow-check both arms, and preserve control flow (`return`, `break`, `?`).
- Skip `unsafe` (`allow_unsafe=false`; CLI>`.turtles.toml`), `const`/`static`/`const fn`, arrays, patterns, guards, macros, `#[cfg(test)]`/`#[test]`, proc-macros, `build.rs`, & disjoint bitflags `| -> ^` (`bitflag.rs`) — report `skips_by_category` & `excluded_targets`.
- Pure-Rust `DiffScope` (`MAX_DIFF_BYTES`, strict hunks, `WorkspaceRelPath`, no `git`); apply `WorkspaceFilter` (`files`/`exclude_files`/`exclude_re`) pre-splice before diff/equivalents/`max_mutants`, sharing `preview_workspace_mutations` for `--list`/`--dry-run`.

## 3. Execution, Caching & Equivalent Ledger
- Baseline fails closed (`exclude_flaky=false`, exit 4); `run_baseline_checked` (`<=256B` report/`<=2048B` stderr, strip `RUST_BACKTRACE`/`RUST_LIB_BACKTRACE`, no rediscovery); abort via `CancellationToken::child()`, keep non-`Cancelled` errs, skip if `N>|viable|`.
- Zero-reach -> `no_coverage` (exit 2); shard (`<=MAX_SHARDS`) & run via `SingleBuildExecutionBackend` (`with_effective_workers`) with 2-tier batching (`execute/batch.rs`: fast `<=250ms` `--test-threads=1`, slow `2..=8`) fastest-first & fail-fast by `MutantId`.
- Cache via `VerdictCacheSession` (`0600` `.lock`, no `timeout`/`declined`, `.gitignore`), `key-basis.json` (v1), & `warm-*.{json,lock}` (v3 `source_snippet`/`enclosing_item_path`, quiet peek, 0-build); confine `-p`/`-f`; check `turtles-runtime:` 101.
- Frame BLAKE3 (`build_packages`, canonical `with_scope_filters` exclusions/tests, stray-file-immune `SourceCategoryDigests`/`extra_target_paths`, `is_symlink_or_reparse`<=128); in-memory merges; confine `turtles-report` I/O, `FnValue`, `RunSummaryMetrics`.

## Session Additions
- Pin toml = "1.2.3" without +spec-1.1.0 build metadata in Cargo.toml (Cargo ignores build metadata and warns; Cargo.lock resolves 1.2.3+spec-1.1.0).
- Skip harness = false targets before --list by parsing member Cargo.toml in discover_workspace (Cargo marks them test=true, so --list runs fn main()); map compiled test binaries to members lexically via manifest_path, never package_id strings.
