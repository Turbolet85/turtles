# turtles

[![License: MIT OR Apache-2.0](https://img.shields.io/badge/license-MIT%20OR%20Apache--2.0-blue.svg)](#license)
[![Rust MSRV: 1.89.0](https://img.shields.io/badge/MSRV-1.89.0-orange.svg)](#design-principles)
[![Release: v0.1.0](https://img.shields.io/badge/release-v0.1.0-brightgreen.svg)](#project-status)

`turtles` is a fast, single-build **mutant-schemata** mutation-testing CLI runner (`turtles` and `cargo turtles`) for stable Rust workspaces across Linux, macOS, and Windows.

Instead of recompiling a workspace once per mutant, `turtles` rewrites a symlink-safe scratch copy of the target workspace once into switch-selectable mutant schemata, records per-test cross-crate reach via a zero-dependency `std`-only injected runtime, and evaluates mutants in parallel with sound verdict caching and explicit skip accounting.

## Project Status

`turtles` **`v0.1.0`** implements the full stable-Rust mutant-schemata pipeline end to end:

- **Workspace contracts & fail-closed boundaries** — acyclic 6-crate workspace, pre-parse byte and depth caps, `#[serde(deny_unknown_fields)]` validation, length-framed BLAKE3 keys, and upstream ANSI/secret/path diagnostic scrubbing.
- **Symlink-safe scratch mirroring & line-preserving AST rewriting** — Cargo workspace graph discovery, non-destructive scratch isolation (`O_NOFOLLOW` / reparse checks, never `Path::canonicalize()`), switch-native `syn` schemata generation, and categorized safety exclusions (`unsafe`, constants, patterns, guards, macros, proc-macros, `build.rs`, tests).
- **Minimal runtime switch & single-build pruning** — zero-dependency `std`-only injected runtime (`turtles-runtime`), iterative single-build compiler error attribution and unviable-mutant pruning, fail-closed baseline verification (`exclude_flaky = false`), and lock-free cross-crate reach capture.
- **Isolated parallel execution, verdict cache & sharding** — process-per-mutant scheduling with OS process-group / Windows Job Object reaping, baseline-relative timeouts, native `no_coverage` verdicts, atomic lock-coordinated verdict caching (never caching `timeout`/`declined`), deterministic shard splitting/merging, fingerprinted equivalent marking, and pure-Rust unified-diff scoping (`--in-diff`).
- **Audit reports, offline schemas & dual CLI** — atomic `report.json`, streaming `outcomes.jsonl`, Draft 2020-12 offline JSON Schema export, local-only JSONL telemetry, and full `turtles` / `cargo turtles` CLI parity.
- **Release integrity & attested distribution** — least-privilege SHA-pinned CI and release workflows, crates.io OIDC Trusted Publishing, cross-OS archives (`x86_64`/`aarch64` Linux glibc 2.17, `aarch64` macOS, `x86_64` Windows), `SHA256SUMS.txt`, and GitHub Artifact Attestations.

## Installation & Release Verification

### From crates.io

```bash
cargo install turtles-cli
```

### Prebuilt Binaries via `cargo-binstall`

`turtles-cli` ships canonical GitHub Releases `binstall` metadata pointing exclusively to `https://github.com/Turbolet85/turtles/releases` (zero third-party mirrors):

```bash
cargo binstall turtles-cli
```

### Direct GitHub Releases Archives & Verification

`.github/workflows/release.yml` runs standalone via SemVer tag push (`vX.Y.Z`) or manual `workflow_dispatch` — supporting `dry_run` archive/checksum verification (or empty `tag`), `draft` releases (`draft: true`), and published releases — **without requiring crates.io OIDC bootstrap first**.

Each cross-OS release archive (`x86_64-unknown-linux-gnu`, `aarch64-unknown-linux-gnu`, `aarch64-apple-darwin` as `.tar.xz`, and `x86_64-pc-windows-msvc` as `.zip`) ships both `turtles` and `cargo-turtles` alongside `SHA256SUMS.txt`, `release-checksums.json`, and GitHub Artifact Attestations:

```bash
# Verify SHA-256 checksum
sha256sum --ignore-missing -c SHA256SUMS.txt

# Verify GitHub Artifact Attestation
gh attestation verify turtles-cli-x86_64-unknown-linux-gnu.tar.xz --repo Turbolet85/turtles
gh attestation verify SHA256SUMS.txt --repo Turbolet85/turtles
```

### Local Release Build & Install (From Source)

Build and install both `turtles` and `cargo-turtles` in a single command from a local checkout using the locked, offline-by-default release installer (default features only, verifying dual-binary version parity post-install):

```bash
# Linux / macOS (defaults to ${CARGO_HOME:-$HOME/.cargo})
./scripts/install-local.sh

# Custom isolated prefix
./scripts/install-local.sh --root /path/to/prefix
```

```powershell
# Windows / PowerShell 7 (defaults to $env:CARGO_HOME or ~/.cargo)
pwsh -NoProfile -File scripts/install-local.ps1

# Custom isolated prefix
pwsh -NoProfile -File scripts/install-local.ps1 --root C:\path\to\prefix
```

Both scripts build `--locked --offline` with default features only; pass `--allow-network` on a cold workstation if locked crates are not yet cached locally.

## Trust Boundaries & Security Model

> **Security Warning:** `turtles` compiles and executes the target workspace's `build.rs` build scripts, procedural macros (`proc-macros`), and compiled test binaries **with the invoking user's OS privileges**. Although `turtles` never mutates `build.rs` or proc-macros and confines its own scratch, cache, output, and IPC I/O, **untrusted repositories MUST be run inside an external sandbox** (container, VM, or ephemeral unprivileged runner).

`turtles` performs zero runtime network I/O, emits zero telemetry egress, and uses zero runtime credentials. See [SECURITY.md](SECURITY.md) for all five local trust boundaries, crates.io OIDC Trusted Publishing and v0.1.0 bootstrap details, artifact verification instructions, CVE response SLAs, and incident response procedures.

## Design Principles

- **Stable Rust only** — Rust Edition 2024, MSRV `1.89.0`, no nightly compiler plugins required to run.
- **Memory-safe by construction** — `#![forbid(unsafe_code)]` enforced workspace-wide.
- **Zero native/runtime bloat** — zero C/C++ `-sys` crates, zero external runtime binaries (no `git`, `llvm-cov`, or external test runner required), zero runtime network I/O.
- **Non-destructive & confined** — never mutates target repositories; all scratch, cache, output, and IPC operations stay confined with symlink-safe checks (`O_NOFOLLOW` / reparse-point checks, never `Path::canonicalize()`).
- **Honest denominators** — skipped sites and zero-reach sites (`no_coverage`) are explicitly categorized and reported rather than silently dropped; transient failures (`timeout`, `declined`) are never cached.

## Workspace Layout & Crate Publishability

`turtles` enforces a strict 6-crate acyclic DAG (`turtles-runtime` <- `turtles-model` <- `turtles-rewrite` / `turtles-exec` / `turtles-report` <- `turtles-cli`). The five publishable crates are dual-licensed under `MIT OR Apache-2.0`; internal library crate APIs (`turtles-model`, `turtles-rewrite`, `turtles-exec`, `turtles-report`) are **unstable in `0.1.x`**. `turtles-runtime` is source-bundled (`publish = false`) and never published to crates.io.

| Crate | Layer | Publishable | Role |
|---|---|---|---|
| `crates/turtles-runtime` | L0 (injected) | No (source-bundled) | Zero-dependency `std`-only runtime switch (`TURTLES_MUTANT_ID`) and lock-free `AtomicU64` reach bitset writer (`TURTLES_REACH_OUT`). |
| `crates/turtles-model` | L1 (domain) | Yes (unstable 0.1.x API) | Shared domain contracts, `.turtles.toml` config, verdict/skip/exit enums, BLAKE3 key framing, fail-closed validators, and diagnostic sanitization. |
| `crates/turtles-rewrite` | L2 (rewrite) | Yes (unstable 0.1.x API) | Line-preserving source loading, span-spliced AST mutant schemata generation, safety exclusions, diff scoping, and skip accounting. |
| `crates/turtles-exec` | L2 (exec) | Yes (unstable 0.1.x API) | Target workspace discovery, symlink-safe scratch mirroring, runtime injection, single-build pruning, parallel execution, and verdict caching. |
| `crates/turtles-report` | L2 (report) | Yes (unstable 0.1.x API) | Audit reports, streaming outcomes, shard merging, equivalent ledger, and offline Draft 2020-12 schema export. |
| `crates/turtles-cli` | L3 (binaries) | Yes (CLI binaries) | Dual `turtles` and `cargo-turtles` CLI binaries, local telemetry, and static workspace invariant tests. |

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
