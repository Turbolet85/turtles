---
description: Rust workspace architecture, 6-crate DAG boundaries, rewriting soundness, and lint rules for turtles.
paths:
  - Cargo.toml
  - crates/**/*.rs
---
# Rust Workspace & Rewriting Rules

## 1. Crate DAG & Dependencies
- Keep the 6-crate workspace strictly acyclic: `turtles-runtime` -> `turtles-model` -> (`turtles-rewrite`, `turtles-exec`, `turtles-report`) -> `turtles-cli`.
- `turtles-runtime` MUST have zero third-party runtime dependencies (strictly `std`-only; `loom` allowed only under `#[cfg(loom)]` dev-deps).
- Enforce `#![forbid(unsafe_code)]` (`unsafe_code = "forbid"` in workspace lints); zero C/C++ `-sys` crates, zero async runtimes (`tokio`, `async-std`), and confine `ctrlc` (`build = false`) strictly to `turtles-cli`.
- Separate errors cleanly: typed `thiserror` enums in domain crates, `anyhow` boundary wrapping only in `turtles-cli`, zero default backtraces.
- Gate optional `faultkit` (`dep:faultkit`) strictly on `turtles-exec` behind opt-in `chaos-failpoints` (`default = []`); never enable it in `turtles-cli`, default features, or release profiles.

## 2. Line-Preserving Mutant Rewriting
- Splice switchable mutations directly by `proc_macro2` byte/line spans so every original line stays on its exact line number (`line!()`, `file!()`, snapshots).
- Evaluate operands once, preserve short-circuiting (`&&`, `||`), borrow-check both arms, and preserve control flow (`return`, `break`, `?`).
- Skip `unsafe` blocks by default along with `const`, `static`, `const fn`, array lengths, patterns, match guards, macro invocations, `#[cfg(test)]`/`#[test]`, proc-macro crates, and `build.rs` — always count and report every skipped site in `skips_by_category`.
- Use pure-Rust unified-diff parsing for `--in-diff`; never shell out to an external `git` binary.

## 3. Execution, Caching & Equivalent Ledger
- Baseline defaults fail-closed (`exclude_flaky = false`, exit `4` on any failure); opt-in `--exclude-flaky` retries once; scope sibling aborts via `CancellationToken::child()` and preserve non-`Cancelled` fatal errors.
- Record zero-reach sites as native `no_coverage` (0 test runs, exit `2`), mapped to `MissedMutant` only in the `cargo-mutants` adapter; run viable mutants via `SingleBuildExecutionBackend` (`ExecutionBackend`) fastest-first with fail-fast, sorted by `MutantId`.
- Cache deterministic verdicts (`caught`/`missed`/`no_coverage`) via `VerdictCacheSession`, confined `.lock`/append openers, and `CacheEntry::from_json_line` (never `timeout`/`declined`); check `turtles-runtime:` exit 101 before `classify_child_fault` + `checked_add`.
- Use length-framed BLAKE3 hashes over conservative inputs (crate sources, lockfile excluding runtime, sibling deps, reaching tests, compiler flags).

## Session Additions
- Pin toml = "1.2.3" without +spec-1.1.0 build metadata in Cargo.toml (Cargo ignores build metadata and warns; Cargo.lock resolves 1.2.3+spec-1.1.0).
- Workspace discovery (workspace.rs) and scratch mirroring (scratch.rs) live in turtles-exec (not turtles-rewrite); turtles-rewrite owns source.rs line-preserving span splicing (defer syn until Chunk 4 for cargo-shear).
- Materialize __turtles_runtime as sibling <scratch>/__turtles_runtime/ (adding "../__turtles_runtime" to [workspace].exclude) via explicit ScratchWorkspace::inject_runtime and bundled Cargo.toml.tmpl (never literal Cargo.toml) so prepare_scratch stays --offline --locked safe.
- Keep cfg(coverage_nightly) strictly on inline #[cfg(test)] mod tests in the 5 non-runtime crates and out of turtles-runtime/runtime_template (target repos lack root check-cfg); inherit repository/readme workspace fields in all 6 crate manifests.
- Skip harness = false targets before --list by parsing member Cargo.toml in discover_workspace (Cargo marks them test=true, so --list runs fn main()); map compiled test binaries to members lexically via manifest_path, never package_id strings.
