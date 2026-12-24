<div align="center">

# turtles

**Fast, single-build mutant-schemata mutation testing for stable Rust workspaces.**

[![Crates.io](https://img.shields.io/crates/v/turtles-cli.svg?style=flat-square&color=0f62fe)](https://crates.io/crates/turtles-cli)
[![CI](https://github.com/Turbolet85/turtles/actions/workflows/ci.yml/badge.svg)](https://github.com/Turbolet85/turtles/actions/workflows/ci.yml)
[![License: MIT OR Apache-2.0](https://img.shields.io/badge/license-MIT%20OR%20Apache--2.0-525252.svg?style=flat-square)](#license)
[![MSRV: 1.89.0](https://img.shields.io/badge/MSRV-1.89.0-525252.svg?style=flat-square)](#design-principles)
[![unsafe forbidden](https://img.shields.io/badge/unsafe-forbidden-007d79.svg?style=flat-square)](#trust-boundaries--security-model)

</div>

---

Traditional Rust mutation testing recompiles and relinks your workspace **once per mutant**. **`turtles`** (`turtles` and `cargo turtles`, now at **`v0.5.3`**) compiles your workspace **once** into switch-selectable AST mutant schemata on **stable Rust**, records exact cross-crate per-test reach via a lock-free `AtomicU64` bitset runtime, and runs only the specific reaching tests directly via `--exact` with a sound BLAKE3 verdict cache.

> **100% Stable Rust** (Edition 2024, MSRV `1.89.0`) · **`#![forbid(unsafe_code)]`** · **13 operator families / 49 operators + two-stage `const fn`** · **Zero nightly compiler plugins** · **Zero `llvm-cov`/`git`/C `-sys` dependencies** · **Zero runtime network I/O**

<p align="center">
  <img src="assets/demo.gif" alt="turtles single-build mutation testing terminal demo" width="840" />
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

# 3. Pull-request diff mode (pure-Rust unified-diff parser, supports git mnemonic prefixes)
git diff origin/main | cargo turtles run --in-diff - --format human

# 4. Target lib + integration tests, filter by regex/operators, or gate CI on a score floor
cargo turtles run -p my-crate --lib --test-target integration_suite --include-re 'parser::' --min-score 80 -j 8 --format human
```

---

## Benchmarks (Public OSS Rust Crates)

Benchmarked reproducibly on six pinned public open-source Rust crates (`AMD Ryzen 9 5950X`, `-j 8`, Linux x86_64) against **`cargo-mutants 27.1.0`** running both default `cargo test` and `--test-tool=nextest`. Across all six crates (`semver`, `csv-core`, `uuid`, `toml_parser`, `url`, and `serde_json`), `turtles v0.5.3` (benchmarked on the same `0.5.1` single-build engine) evaluates **5,925 viable mutants** vs **5,498** for `cargo-mutants` (with **4.9%** vs **16.8%** unviable overhead), reporting **exact viable mutant counts**, **total wall time**, and **normalized seconds per viable mutant (`s/mutant`)**.

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="assets/charts/hero-cold-warm-dark.svg" />
    <source media="(prefers-color-scheme: light)" srcset="assets/charts/hero-cold-warm-light.svg" />
    <img src="assets/charts/hero-cold-warm-dark.svg" alt="turtles vs cargo-mutants wall-clock benchmark chart" width="960" />
  </picture>
</p>

<!-- BENCH_TABLE_README:BEGIN -->
| Crate (Tier) | `turtles` Cold (Wall · Viable · s/m) | `turtles` Warm Cache | `cargo-mutants` Fastest (Wall · Viable · s/m) | Cold Speedup (Wall · Per-Mutant) |
|---|---|---|---|---|
| **semver** (Small Library) | **18.2s** · 389m · `0.047s/m` | 17.2s (384 hit, 5 uncached timeout) | 99.7s (cargo test) · 333m · `0.299s/m` | **5.49×** wall · **6.41×** /mutant |
| **csv-core** (Medium Parser) | **18.6s** · 434m · `0.043s/m` | 12.4s (430 hit, 4 uncached timeout) | 57.5s (cargo test) · 305m · `0.189s/m` | **3.10×** wall · **4.41×** /mutant |
| **uuid** (Core Ecosystem Library) | **335.4s** · 848m · `0.396s/m` | 103.2s (834 hit, 14 uncached timeout) | 1021.0s (cargo test) · 870m · `1.173s/m` | **3.04×** wall · **2.97×** /mutant |
| **toml_parser** (Multi-Crate Workspace) | **31.3s** · 680m · `0.046s/m` | 29.0s (655 hit, 25 uncached timeout) | 128.9s (cargo test, -j 4) · 555m · `0.232s/m` | **4.11×** wall · **5.04×** /mutant |
| **url** (Large Ecosystem Crate) | **22.1s** · 1274m · `0.017s/m` | 16.0s (1267 hit, 7 uncached timeout) | 526.8s (cargo test, -j 4) · 1013m · `0.520s/m` | **23.83×** wall · **29.89×** /mutant |
| **serde_json** (Complex Generic Parser) | **77.1s** · 2300m · `0.034s/m` | 25.0s (2293 hit, 7 uncached timeout) | 1713.2s (cargo test) · 2422m · `0.707s/m` | **22.22×** wall · **21.11×** /mutant |
<!-- BENCH_TABLE_README:END -->

### Where the Time Goes: Compile vs. Execution

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="assets/charts/compile-vs-exec-dark.svg" />
    <source media="(prefers-color-scheme: light)" srcset="assets/charts/compile-vs-exec-light.svg" />
    <img src="assets/charts/compile-vs-exec-dark.svg" alt="Compile vs test execution stacked breakdown chart" width="960" />
  </picture>
</p>

### Pull-Request Diff Mode (`--in-diff`)

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="assets/charts/in-diff-pr-dark.svg" />
    <source media="(prefers-color-scheme: light)" srcset="assets/charts/in-diff-pr-light.svg" />
    <img src="assets/charts/in-diff-pr-dark.svg" alt="PR diff mode benchmark chart" width="960" />
  </picture>
</p>

Reproduce every number locally with [`benchmarks/run_bench.py`](benchmarks/run_bench.py); see [`benchmarks/README.md`](benchmarks/README.md) for exact commit SHAs, raw JSON datasets, mutation score parity under both formulas, and methodology notes.

---

## How It Works

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="assets/architecture-dark.svg" />
    <source media="(prefers-color-scheme: light)" srcset="assets/architecture-light.svg" />
    <img src="assets/architecture-dark.svg" alt="turtles 4-stage single-build mutant schemata architecture" width="960" />
  </picture>
</p>

1. **Symlink-Safe Scratch Isolation:** Mirrors your workspace into a private `0700` scratch directory using component-by-component `O_NOFOLLOW` / Windows reparse-point checks. Pre-symlink filtering (`WorkspaceMirrorFilter`) excludes `.venv`, `node_modules`, `__pycache__`, `.mypy_cache`, and nested `**/target/` while preserving root `.gitignore` fidelity and enclosing `rust-toolchain*` / sibling path dependencies for `--manifest-path`. Your working tree is never touched.
2. **Line-Preserving `syn` AST Schemata, Batch Pruning & Two-Stage `const fn`:** Rewrites candidate sites across 13 operator families (49 operators, including `fn_value` return replacements, `for`-loop range headers, match arms/guards, condition negation, method swaps, and `select!` arms) via byte-span splicing gated by `TURTLES_MUTANT_ID`. Feature-aware `inactive_cfg` evaluates per-package Cargo feature sets; unviable mutations are batch-pruned from `rustc --message-format=json` diagnostics with POSIX repo-relative attribution; compile-time `const fn` callers hitting `E0015` (including cross-crate callers) restore `const` selectively and run Stage-2 isolated CTFE evaluation (`E0080` classified as `caught`).
3. **Lock-Free Cross-Crate Reach & Weak-Mutation Pre-Filter:** Injects a source-bundled, zero-dependency, `std`-only runtime (`turtles-runtime`) that records per-test reach bitsets (`AtomicU64`) and pure-expression local divergence on baseline (`TURTLES_MUTANT_ID=0`). Uncovered sites immediately receive `no_coverage` in **0 ms**, and non-diverging sites short-circuit as `missed` (`not_infected`) with zero mutant test executions (disable via `--no-weak-mutation`).
4. **Direct Parallel Execution, Tail Parallelism & Sound BLAKE3 Cache:** Covered mutants invoke compiled test binaries directly with `--exact` in fastest-first order, stopping fail-fast on the first failure while idle workers split straggler mutants across remaining tests. Child process trees run inside OS process groups / Windows Job Objects (`KILL_ON_JOB_CLOSE`), Linux runs reap orphaned grandchildren via `PR_SET_CHILD_SUBREAPER` with direct-child polling, and workers use confined `0700` short-root temp dirs. Deterministic verdicts persist in a length-framed BLAKE3 cache (never caching `timeout` or `declined`).

Read the full engineering deep dive in [docs/architecture.md](docs/architecture.md) and the full operator catalog in [docs/operators.md](docs/operators.md).

---

## Honest Comparison: `turtles` vs. `cargo-mutants`

[`cargo-mutants`](https://mutants.rs) (by Martin Pool) is the battle-tested standard for mutation testing in Rust and heavily inspired `turtles`'s ergonomics. Both tools are complementary and optimize for different trade-offs:

| Dimension | `turtles` | `cargo-mutants` |
|---|---|---|
| **Compilation model** | **Single-build mutant schemata** (1 build + batch diagnostic prune; isolated Stage-2 fallback only for compile-time `const fn` callers) | Per-mutant incremental rebuild via `cargo` |
| **Toolchain requirement** | Stable Rust (no nightly plugins) | Stable Rust (no nightly plugins) |
| **Coverage / reach filtering** | **Built-in lock-free `AtomicU64` bitsets** (`no_coverage` in 0 ms, runs only reaching tests, optional weak-mutation pre-filter) | Runs full test suite per mutant (fast with `nextest` fail-fast) |
| **Verdict cache** | **Sound length-framed BLAKE3 cache** (never caches `timeout`/`declined`) | None (relies on Cargo build cache / `--in-diff`) |
| **Mutation operator catalog** | **13 switch-native families / 49 operators** (`fn_value` return replacements, expressions, `for`-loop headers, match arms/guards, `method_swap`, `select!`, two-stage `const fn`, feature-aware `inactive_cfg`, `disjoint_bitflag` skip) | **Mature broad catalog** including `NonZero<T>`, custom error/body templates, and regex/config overrides |
| **Test runner & CI integrations** | Direct test binary `--exact` execution, tail-straggler parallelism, `--lib` + `--test-target`, `--include-re`/`--exclude-re`, `--min-score`, `--timeout-as-caught`, `--in-diff`, `--shard k/n`, `merge`, Stryker v2.0 export | **First-class `cargo-nextest` support** + **GitHub Actions inline PR annotations**, `--in-diff`, `--shard` |
| **Ecosystem maturity** | Younger (`v0.5.3`); verified on `semver`, `csv-core`, `uuid`, `toml_parser`, `url`, and `serde_json` | **Years of battle-testing** across crates.io and exotic macro-heavy workspaces |

**Use `cargo-mutants`** if you want first-class `cargo-nextest` integration, GitHub Actions inline PR annotations, `NonZero<T>` / custom body templates, or years of battle-testing on exotic macro-heavy crates.  
**Use `turtles`** when per-mutant recompilation dominates your wall time, when you want exact `no_coverage` visibility without `llvm-cov`, or when you want fast local/PR mutation checks (`--min-score`, BLAKE3 caching, fail-closed security boundaries).

---

## Features at a Glance

- **Scope & Filtering:** `-p`/`--package`, `--test-package`, `--test-workspace`, `--lib`, `--test-target`, `-f`/`--file`, `--exclude-file`, `--include-re`, `--exclude-re`, `--test`, `--exclude-test`, `--operators` / `--exclude-operators`, `--manifest-path`, `--extra-sibling-asset`, `--features` / `--all-features` / `--no-default-features`, `--locked`, opt-in `--allow-unsafe`, pure-Rust `--in-diff` (relative, workspace-internal absolute, and git mnemonic `i/`/`w/`/`c/`/`o/` prefixes with zero-match stderr warnings), and `--list` / `--dry-run` pre-flight inspection.
- **Scale & CI:** Parallel workers (`-j`), intra-mutant tail-straggler parallelism, weak-mutation pre-filtering (`--no-weak-mutation`), `--min-score` CI gate, opt-in `--timeout-as-caught`, deterministic sharding (`--shard k/n`) and merging (`turtles merge`), baseline-relative timeouts (`--timeout-multiplier`, `--min-timeout-ms`), `--max-mutants` guardrail, opt-in `--exclude-flaky`, live flake diagnostics, Linux `PR_SET_CHILD_SUBREAPER` orphan-grandchild teardown, active `cargo vet` supply-chain enforcement, and standalone CI gates via `scripts/ci-gates.sh`.
- **Auditability:** Atomic `report.json` (`schema_version: 4`, with self-documenting `score_formula`, `operator_set_digest`, `weak_mutation`, `const_fallback`, and `skips_by_category`), streaming `outcomes.jsonl` v3, Draft 2020-12 JSON Schema, Stryker v2.0 export (`--export-v2`), and fingerprinted equivalent ledger (`turtles equivalent`).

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

## Design Principles & Workspace Layout

`turtles` runs on stable Rust (Edition 2024, MSRV `1.89.0`) and enforces a strict 6-crate acyclic DAG (`turtles-runtime` <- `turtles-model` <- `turtles-rewrite` / `turtles-exec` / `turtles-report` <- `turtles-cli`):

| Crate | Layer | Publishable | Role |
|---|---|---|---|
| `crates/turtles-runtime` | L0 (injected) | No (source-bundled) | Zero-dependency `std`-only runtime switch (`TURTLES_MUTANT_ID`) and lock-free `AtomicU64` reach bitset writer. |
| `crates/turtles-model` | L1 (domain) | Yes | Shared contracts, `.turtles.toml` config, verdict/skip enums, BLAKE3 key framing, fail-closed validators. |
| `crates/turtles-rewrite` | L2 (rewrite) | Yes | Line-preserving `syn` span-spliced AST mutant schemata, safety exclusions, diff scoping, skip accounting. |
| `crates/turtles-exec` | L2 (exec) | Yes | Workspace discovery, `O_NOFOLLOW` scratch mirroring, runtime injection, single-build pruning, parallel execution, verdict cache. |
| `crates/turtles-report` | L2 (report) | Yes | Atomic `report.json`, streaming `outcomes.jsonl`, shard merging, equivalent ledger, Stryker v2.0 & Draft 2020-12 schemas. |
| `crates/turtles-cli` | L3 (binaries) | Yes | Dual `turtles` and `cargo-turtles` CLI binaries and static workspace invariant tests. |

> **Crate Stability Policy:** The `turtles` and `cargo-turtles` CLI contract and schema v4 reports are versioned cleanly; internal Rust library APIs (`turtles-model`, `turtles-rewrite`, `turtles-exec`, `turtles-report`) are published to support `turtles-cli` installation and remain **unstable in `0.5.x`**. `turtles-runtime` is never published standalone (`publish = false`).

---

## Contributing, Changelog & License

- Release history: [CHANGELOG.md](CHANGELOG.md)
- Contributions, bug reports, and edge-case reproductions are warmly welcomed: [CONTRIBUTING.md](CONTRIBUTING.md)
- Community standards: [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md)

Licensed under either of [Apache License, Version 2.0](LICENSE-APACHE) or [MIT License](LICENSE-MIT) at your option.
