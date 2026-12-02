# turtles

[![License: MIT OR Apache-2.0](https://img.shields.io/badge/license-MIT%20OR%20Apache--2.0-blue.svg)](#license)
[![Rust MSRV: 1.89.0](https://img.shields.io/badge/MSRV-1.89.0-orange.svg)](#design-principles)
[![Status: Early Development](https://img.shields.io/badge/status-early%20development%20(v0.1.0)-yellow.svg)](#project-status)

`turtles` is a fast, single-build **mutant-schemata** mutation-testing CLI runner (`turtles` and `cargo turtles`) for stable Rust workspaces across Linux, macOS, and Windows.

Instead of recompiling a workspace once per mutant, `turtles` rewrites a symlink-safe scratch copy of the target workspace once into switch-selectable mutant schemata, records per-test cross-crate reach via a zero-dependency `std`-only injected runtime, and evaluates mutants in parallel with sound verdict caching and explicit skip accounting.

## Project Status

`turtles` is currently in **early active development (`v0.1.0`)** and is not yet ready for production mutation runs or published on crates.io.

### Implemented Foundations
- **Workspace contracts & sanitized errors** — 6-crate acyclic workspace, fail-closed config/input boundary validation, BLAKE3 key framing, and upstream ANSI/secret/path diagnostic scrubbing.
- **Security bootstrap, observability & cross-OS CI** — strict dependency auditing (`cargo-deny`), secret scanning ruleset (`.gitleaks.toml`), local-only telemetry sinks, and Linux/macOS/Windows CI workflows.
- **Target workspace discovery & scratch isolation** — Cargo workspace graph analysis, symlink-safe scratch mirroring (without mutating the target repository), and line-preserving source handling.
- **Switch-native AST mutant generation** — pure-Rust `syn`-based expression rewriting into switchable mutant schemata with deterministic structural fingerprints.
- **Safety exclusions & skip accounting** — explicit exclusions for `unsafe`, constants, patterns, guards, macros, proc-macros, build scripts, and tests, with categorized skip counts and score series-break detection.
- **Minimal runtime switch & reach recorder** — zero-dependency `std`-only injected runtime (`turtles-runtime`) for fail-closed mutant activation and concurrent lock-free reach bitset capture over local IPC.

### Upcoming Milestones
- **Iterative single-build pruning** — single workspace build with compiler error attribution and bounded unviable-mutant pruning.
- **Baseline verification, reach mapping & isolated parallel execution** — fail-closed baseline checks, cross-crate reach graphs, process-per-mutant scheduling with OS process-group/Job Object reaping, baseline-relative timeouts, and native `no_coverage` verdicts.
- **Sound persistent verdict cache, sharding & equivalent ledger** — lock-coordinated atomic verdict cache, deterministic shard splitting/merging, fingerprinted equivalent marking, and pure-Rust unified-diff scoping.
- **Audit reports, offline schemas & dual CLI** — `report.json`, streaming `outcomes.jsonl`, Draft 2020-12 schema export, and full `turtles` / `cargo turtles` parity.

## Design Principles

- **Stable Rust only** — Rust Edition 2024, MSRV `1.89.0`, no nightly compiler plugins required to run.
- **Memory-safe by construction** — `#![forbid(unsafe_code)]` enforced workspace-wide.
- **Zero native/runtime bloat** — zero C/C++ `-sys` crates, zero external runtime binaries, zero runtime network I/O.
- **Non-destructive & confined** — never mutates target repositories; all scratch, cache, output, and IPC operations stay confined with symlink-safe checks (`O_NOFOLLOW` / reparse-point checks, never `Path::canonicalize()`).
- **Honest denominators** — skipped sites and zero-reach sites (`no_coverage`) are explicitly categorized and reported rather than silently dropped; transient failures (`timeout`, `declined`) are never cached.

## Workspace Layout

`turtles` enforces a strict 6-crate acyclic DAG (`turtles-runtime` <- `turtles-model` <- `turtles-rewrite` / `turtles-exec` / `turtles-report` <- `turtles-cli`):

| Crate | Layer | Role |
|---|---|---|
| `crates/turtles-runtime` | L0 (injected) | Zero-dependency `std`-only runtime switch (`TURTLES_MUTANT_ID`) and lock-free `AtomicU64` reach bitset writer (`TURTLES_REACH_OUT`). |
| `crates/turtles-model` | L1 (domain) | Shared domain contracts, `.turtles.toml` config, verdict/skip/exit enums, BLAKE3 key framing, fail-closed validators, and diagnostic sanitization. |
| `crates/turtles-rewrite` | L2 (rewrite) | Line-preserving source loading, span-spliced AST mutant schemata generation, safety exclusions, and skip accounting. |
| `crates/turtles-exec` | L2 (exec) | Target workspace discovery, symlink-safe scratch mirroring, runtime injection & IPC, and upcoming build/execution/caching orchestration. |
| `crates/turtles-report` | L2 (report) | Audit report models, streaming outcomes, schema export, and shard merging. |
| `crates/turtles-cli` | L3 (binaries) | Dual `turtles` and `cargo-turtles` CLI binaries, local telemetry, and static workspace invariant tests. |

## Development & Verification

Requires stable Rust (`>= 1.89.0`; CI pins `1.100.1`):

```bash
# Build all workspace crates
cargo build --workspace

# Typecheck all targets
cargo check --workspace --all-targets

# Run the full test suite
cargo test --workspace

# Lint with Clippy (warnings denied)
cargo clippy --workspace --all-targets -- -D warnings

# Verify formatting
cargo fmt --all -- --check
```

## License

Licensed under either of:

- Apache License, Version 2.0 ([LICENSE-APACHE](LICENSE-APACHE))
- MIT License ([LICENSE-MIT](LICENSE-MIT))

at your option.

Unless you explicitly state otherwise, any contribution intentionally submitted for inclusion in the work by you, as defined in the Apache-2.0 license, shall be dual licensed as above, without any additional terms or conditions.
