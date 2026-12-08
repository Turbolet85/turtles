<div align="center">

# turtles

**Fast, single-build mutant-schemata mutation testing for stable Rust workspaces.**

[![Crates.io](https://img.shields.io/crates/v/turtles-cli.svg)](https://crates.io/crates/turtles-cli)
[![CI](https://github.com/Turbolet85/turtles/actions/workflows/ci.yml/badge.svg)](https://github.com/Turbolet85/turtles/actions/workflows/ci.yml)
[![License: MIT OR Apache-2.0](https://img.shields.io/badge/license-MIT%20OR%20Apache--2.0-blue.svg)](#license)
[![MSRV: 1.89.0](https://img.shields.io/badge/MSRV-1.89.0-orange.svg)](#design-principles)
[![unsafe forbidden](https://img.shields.io/badge/unsafe-forbidden-brightgreen.svg)](#trust-boundaries--security-model)

</div>

---

Traditional Rust mutation testing recompiles and relinks your workspace **once per mutant**. **`turtles`** (`turtles` and `cargo turtles`) compiles your workspace **once** into switch-selectable AST mutant schemata on **stable Rust**, records exact cross-crate per-test reach via a lock-free `AtomicU64` bitset runtime, and runs only the specific reaching tests directly via `--exact` with a sound BLAKE3 verdict cache.

> **100% Stable Rust** (Edition 2024, MSRV `1.89.0`) · **`#![forbid(unsafe_code)]`** · **Zero nightly compiler plugins** · **Zero `llvm-cov`/`git`/C `-sys` dependencies** · **Zero runtime network I/O**

<p align="center">
  <img src="assets/demo.gif" alt="turtles single-build mutation testing terminal demo" width="820" />
</p>

---

## Quick Start (10 Seconds)

### Install

```bash
# Prebuilt attested binary via cargo-binstall (fastest, ~3 seconds)
cargo binstall turtles-cli

# Or build from crates.io
cargo install turtles-cli --locked
```

Prebuilt cross-OS archives (`x86_64`/`aarch64` Linux glibc 2.17, `aarch64` macOS, `x86_64` Windows) with `SHA256SUMS.txt` and SLSA GitHub Artifact Attestations are also published on [GitHub Releases](https://github.com/Turbolet85/turtles/releases).

### Run

```bash
# 1. Inspect scope, exclusions, and candidate mutant sites without building
cargo turtles run --list

# 2. Run single-build mutation testing across your workspace
cargo turtles run --format human

# 3. Pull-request diff mode (pure-Rust unified-diff parser, no external git binary required)
git diff origin/main | cargo turtles run --in-diff - --format human

# 4. Target specific packages with Cargo features and a persistent verdict cache
cargo turtles run -p my-crate --all-features -j 8 --cache-dir target/turtles-cache --format human
```

---

## Benchmarks (Public OSS Rust Crates)

Benchmarked reproducibly on pinned public open-source Rust crates (`AMD Ryzen 9 5950X`, `-j 8`, Linux x86_64) against **`cargo-mutants 27.1.0`** running both default `cargo test` and `--test-tool=nextest`. Because `turtles` and `cargo-mutants` have different mutation operator catalogs, every result reports **exact viable mutant counts**, **total wall time**, and **normalized seconds per viable mutant (`s/mutant`)**.

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="assets/charts/hero-cold-warm-dark.svg" />
    <source media="(prefers-color-scheme: light)" srcset="assets/charts/hero-cold-warm-light.svg" />
    <img src="assets/charts/hero-cold-warm-dark.svg" alt="turtles vs cargo-mutants wall-clock benchmark chart" width="900" />
  </picture>
</p>

<!-- BENCH_TABLE_README:BEGIN -->
| Crate (Tier) | `turtles` Cold (Wall · Viable · s/m) | `turtles` Warm Cache | `cargo-mutants` Fastest (Wall · Viable · s/m) | Cold Speedup (Wall · Per-Mutant) |
|---|---|---|---|---|
| **semver** (Small Library) | **18.0s** · 251m · `0.072s/m` | 17.2s (246 hit, 5 uncached timeout) | 99.7s (cargo test) · 333m · `0.299s/m` | **5.54×** wall · **4.18×** /mutant |
| **csv-core** (Medium Parser) | **15.3s** · 316m · `0.048s/m` | 12.0s (313 hit, 3 uncached timeout) | 57.5s (cargo test) · 305m · `0.189s/m` | **3.76×** wall · **3.90×** /mutant |
| **uuid** (Core Ecosystem Library) | **12.2s** · 185m · `0.066s/m` | **0.093s** (100% cache hit) | 1021.0s (cargo test) · 870m · `1.173s/m` | **83.97×** wall · **17.86×** /mutant |
| **toml_parser** (Multi-Crate Workspace) | **15.1s** · 291m · `0.052s/m` | 14.4s (285 hit, 6 uncached timeout) | 128.9s (cargo test, -j 4) · 555m · `0.232s/m` | **8.55×** wall · **4.48×** /mutant |
| **url** (Large Ecosystem Crate) | **17.9s** · 723m · `0.025s/m` | 16.1s (719 hit, 4 uncached timeout) | 526.8s (cargo test, -j 4) · 1013m · `0.520s/m` | **29.42×** wall · **20.97×** /mutant |
<!-- BENCH_TABLE_README:END -->

### Where the Time Goes: Compile vs. Execution

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="assets/charts/compile-vs-exec-dark.svg" />
    <source media="(prefers-color-scheme: light)" srcset="assets/charts/compile-vs-exec-light.svg" />
    <img src="assets/charts/compile-vs-exec-dark.svg" alt="Compile vs test execution stacked breakdown chart" width="900" />
  </picture>
</p>

### Pull-Request Diff Mode (`--in-diff`)

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="assets/charts/in-diff-pr-dark.svg" />
    <source media="(prefers-color-scheme: light)" srcset="assets/charts/in-diff-pr-light.svg" />
    <img src="assets/charts/in-diff-pr-dark.svg" alt="PR diff mode benchmark chart" width="900" />
  </picture>
</p>

Reproduce every number locally with [`benchmarks/run_bench.py`](benchmarks/run_bench.py) — see [`benchmarks/README.md`](benchmarks/README.md) for exact commit SHAs, raw JSON datasets, mutation score parity under both formulas, and methodology notes.

---

## How It Works

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="assets/architecture-dark.svg" />
    <source media="(prefers-color-scheme: light)" srcset="assets/architecture-light.svg" />
    <img src="assets/architecture-dark.svg" alt="turtles 4-stage single-build mutant schemata architecture" width="900" />
  </picture>
</p>

1. **Symlink-Safe Scratch Isolation:** Mirrors your workspace into a private `0700` scratch directory using component-by-component `O_NOFOLLOW` / Windows reparse-point checks. Your working tree is never touched.
2. **Line-Preserving `syn` AST Schemata & Single-Build Pruning:** Rewrites candidate expressions via byte-span splicing into switch-selectable schemata gated by `TURTLES_MUTANT_ID`, iteratively batch-pruning type-unviable sites from `rustc --message-format=json` diagnostics in a single build phase.
3. **Lock-Free Cross-Crate Reach Capture:** Injects a source-bundled, zero-dependency, `std`-only runtime (`turtles-runtime`) that records per-test reach bitsets (`AtomicU64`) on baseline (`TURTLES_MUTANT_ID=0`). Uncovered sites immediately receive an honest `no_coverage` verdict in **0 ms**.
4. **Direct Parallel Execution & Sound BLAKE3 Cache:** Covered mutants invoke the compiled test binaries directly with `--exact` on only their reaching tests, terminating fail-fast on the first failure. Child process trees run inside OS process groups / Windows Job Objects (`KILL_ON_JOB_CLOSE`), and deterministic verdicts persist in a length-framed BLAKE3 cache (never caching `timeout` or `declined`).

Read the full engineering deep dive in [docs/architecture.md](docs/architecture.md).

---

## Honest Comparison: `turtles` vs. `cargo-mutants`

[`cargo-mutants`](https://mutants.rs) (by Martin Pool) is the battle-tested standard for mutation testing in Rust and heavily inspired `turtles`'s ergonomics. Both tools are complementary and optimize for different trade-offs:

| Dimension | `turtles` | `cargo-mutants` |
|---|---|---|
| **Compilation model** | **Single-build mutant schemata** (1 build + batch diagnostic prune) | Per-mutant incremental rebuild via `cargo` |
| **Toolchain requirement** | Stable Rust (no nightly plugins) | Stable Rust (no nightly plugins) |
| **Coverage / reach filtering** | **Built-in lock-free `AtomicU64` bitsets** (`no_coverage` in 0 ms, runs only reaching tests) | Runs full test suite per mutant (fast with `nextest` fail-fast) |
| **Verdict cache** | **Sound length-framed BLAKE3 cache** (never caches `timeout`/`declined`) | None (relies on Cargo build cache / `--in-diff`) |
| **Mutation operator catalog** | Expression, operator, boolean, & branch AST schemata (`disjoint_bitflag` noise skip) | **Broader & more mature** — includes whole-function-body default/error replacement & `NonZero<T>` |
| **Test runner & CI integrations** | Direct test binary `--exact` execution, `--in-diff`, `--shard k/n`, `merge`, Stryker v2.0 export | **First-class `cargo-nextest` support** + **GitHub Actions inline PR annotations**, `--in-diff`, `--shard` |
| **Ecosystem maturity** | Younger (`v0.3.0`); schemata may hit occasional borrow-checker unviable sites (pruned automatically) | **Years of battle-testing** across crates.io and macro-heavy workspaces |

**Use `cargo-mutants`** if you want whole-function return-value mutations, `cargo-nextest` integration, GitHub Actions inline PR annotations, or maximum maturity across exotic macro-heavy crates.  
**Use `turtles`** when per-mutant recompilation dominates your wall time, when you want exact `no_coverage` visibility without `llvm-cov`, or when you want sound cached local/PR iteration with strict fail-closed security boundaries.

---

## Features at a Glance

- **Scope & Filtering:** `-p`/`--package`, `--test-package`, `--test-workspace`, `-f`/`--file`, `--exclude-file`, `--exclude-re`, `--test`, `--exclude-test`, `--features` / `--all-features` / `--no-default-features`, `--locked`, opt-in `--allow-unsafe`, pure-Rust `--in-diff`, and `--list` / `--dry-run` pre-flight inspection.
- **Scale & CI:** Parallel workers (`-j`), deterministic sharding (`--shard k/n`) and merging (`turtles merge`), baseline-relative timeouts (`--timeout-multiplier`, `--min-timeout-ms`), `--max-mutants` guardrail, opt-in `--exclude-flaky`, and standalone repository static/CI gates via `scripts/ci-gates.sh`.
- **Auditability:** Atomic `report.json` (with self-documenting `score_formula` and `skips_by_category`), streaming `outcomes.jsonl`, Draft 2020-12 JSON Schema, Stryker v2.0 export (`--export-v2`), and fingerprinted equivalent ledger (`turtles equivalent`).

---

## Release Verification & Supply-Chain Integrity

Every release archive (`x86_64`/`aarch64` Linux glibc 2.17, `aarch64` macOS, `x86_64` Windows) ships both `turtles` and `cargo-turtles` alongside `SHA256SUMS.txt`, `release-checksums.json`, and GitHub Artifact Attestations. Tag-triggered and `workflow_dispatch` releases run through `.github/workflows/release.yml` (supporting `dry_run` and `draft` modes so binary releases can be validated and published without requiring crates.io OIDC bootstrap first):

```bash
# 1. Verify SHA-256 digest
sha256sum --ignore-missing -c SHA256SUMS.txt

# 2. Verify SLSA / GitHub Artifact Attestation provenance
gh attestation verify turtles-cli-x86_64-unknown-linux-gnu.tar.xz --repo Turbolet85/turtles
gh attestation verify SHA256SUMS.txt --repo Turbolet85/turtles
```

### Local Release Build & Install (From Source)

To build and install both `turtles` and `cargo-turtles` from a local checkout offline (`--locked --offline`, verifying dual-binary version parity, with optional `--root <PREFIX>` and `--allow-network` flags):

```bash
./scripts/install-local.sh                       # Linux / macOS (default ~/.cargo)
./scripts/install-local.sh --root /tmp/turtles   # Isolated prefix install
pwsh -NoProfile -File scripts/install-local.ps1  # Windows
```

---

## Trust Boundaries & Security Model

> **Security Warning:** `turtles` compiles and executes the target workspace's `build.rs` build scripts, procedural macros (`proc-macros`), and compiled test binaries **with the invoking user's OS privileges**. Although `turtles` never mutates `build.rs` or proc-macros and confines its own scratch, cache, output, and IPC I/O, **untrusted repositories MUST be run inside an external sandbox** (container, microVM, or ephemeral unprivileged CI runner).

`turtles` enforces `#![forbid(unsafe_code)]` workspace-wide, performs **zero runtime network I/O**, emits **zero telemetry egress**, and enforces five fail-closed local trust boundaries. See [SECURITY.md](SECURITY.md) for full trust-boundary specifications, RFC 3691 OIDC Trusted Publishing details, and CVE response SLAs.

---

## Workspace Layout

`turtles` enforces a strict 6-crate acyclic DAG (`turtles-runtime` <- `turtles-model` <- `turtles-rewrite` / `turtles-exec` / `turtles-report` <- `turtles-cli`):

| Crate | Layer | Publishable | Role |
|---|---|---|---|
| `crates/turtles-runtime` | L0 (injected) | No (source-bundled) | Zero-dependency `std`-only runtime switch (`TURTLES_MUTANT_ID`) and lock-free `AtomicU64` reach bitset writer. |
| `crates/turtles-model` | L1 (domain) | Yes | Shared contracts, `.turtles.toml` config, verdict/skip enums, BLAKE3 key framing, fail-closed validators. |
| `crates/turtles-rewrite` | L2 (rewrite) | Yes | Line-preserving `syn` span-spliced AST mutant schemata, safety exclusions, diff scoping, skip accounting. |
| `crates/turtles-exec` | L2 (exec) | Yes | Workspace discovery, `O_NOFOLLOW` scratch mirroring, runtime injection, single-build pruning, parallel execution, verdict cache. |
| `crates/turtles-report` | L2 (report) | Yes | Atomic `report.json`, streaming `outcomes.jsonl`, shard merging, equivalent ledger, Stryker v2.0 & Draft 2020-12 schemas. |
| `crates/turtles-cli` | L3 (binaries) | Yes | Dual `turtles` and `cargo-turtles` CLI binaries and static workspace invariant tests. |

> **Crate Stability Policy:** The `turtles` and `cargo-turtles` CLI contract and schema v3 reports are versioned cleanly; internal Rust library APIs (`turtles-model`, `turtles-rewrite`, `turtles-exec`, `turtles-report`) are published to support `turtles-cli` installation and remain **unstable in `0.3.x`**. `turtles-runtime` is never published standalone (`publish = false`).

---

## Contributing, Changelog & License

- Release history: [CHANGELOG.md](CHANGELOG.md)
- Contributions, bug reports, and edge-case reproductions are warmly welcomed: [CONTRIBUTING.md](CONTRIBUTING.md)
- Community standards: [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md)

Licensed under either of [Apache License, Version 2.0](LICENSE-APACHE) or [MIT License](LICENSE-MIT) at your option.
