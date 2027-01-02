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

Traditional Rust mutation testing recompiles and relinks your workspace **once per mutant**. **`turtles`** (`turtles` and `cargo turtles`, now at **`v0.5.5`**) compiles your workspace **once** into switch-selectable AST mutant schemata on **stable Rust**, records exact cross-crate per-test reach via a lock-free `AtomicU64` bitset runtime, and runs only the specific reaching tests directly via `--exact` with reusable `0700` scratch pools and a sound BLAKE3 verdict cache.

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

# 3. Pull-request diff mode (pure-Rust unified-diff parser, surgical package scoping, deletion neighbors)
git diff origin/main | cargo turtles run --in-diff - --format human

# 4. Target lib + integration tests, filter by regex/operators, or gate CI on a score floor
cargo turtles run -p my-crate --lib --test-target integration_suite --include-re 'parser::' --min-score 80 -j 8 --format human
```

---

## What Is New in `v0.5.5`

- **Reusable `0700` confined scratch pools by default (`--no-scratch-reuse` to opt out):** Persists scratch pools strictly inside `<cache_dir>/scratch-pool` with an `8 GiB` lock-safe LRU cap and no-follow `symlink_metadata()` stat-indexed sync (`2s` racy-mtime guard, byte-verified fallback).
- **Partial warm-cache v8 binary reuse (`1.60x` to `3.69x` faster warm sweeps):** Unchanged reruns containing uncached `timeout` mutants verify compiled test binaries under a held `0700` slot lock (streaming BLAKE3) and re-execute only the uncached Stage-1 timeout mutants with zero rebuilds and zero baseline re-runs.
- **Faster execution pipeline (`4.27x` cold / `3.69x` warm on `uuid`):** Adds a Stage-1 `cargo check` fast-path, a parallel Stage-2 `const fn` pool, binary-grouped fast batching with adaptive bisect timeouts and pooled pipe readers, parallel `cache_inputs` hashing, and surgical `--in-diff` package scoping when `-p` is omitted.
- **Interned `outcomes.jsonl` v4 & warm snapshots v8 (`-31%` to `-78%` smaller):** Deduplicates canonical test names into `<= 64 KiB` `test_table` chunks with compact `u32` indices, resolving high-reach test-list overflows while preserving every verdict and `killing_test_idx`.
- **Human timeout-miss diagnostics & `non_default_return` skip bucket (`SKIP_RULE_VERSION = 10`):** `--format human` emits a scrubbed `cache_misses_timeout:` breakdown with top `file:line` locations (resolving [#5](https://github.com/Turbolet85/turtles/issues/5)), and expected `Default` trait-bound `E0277` prunes on `Result`/`Option` `fn_value` sites classify under `non_default_return` instead of inflating `unviable` counts (cutting unviable rate from `5.5%` to `3.8%` across the 6 OSS crates).
- **Community contributions:** Thanks to [@SaschaOnTour](https://github.com/SaschaOnTour) for [PR #9](https://github.com/Turbolet85/turtles/pull/9) (selecting adjacent lines around pure deletions in `--in-diff`) and [PR #10](https://github.com/Turbolet85/turtles/pull/10) (preserving verdicts cleanly on mutants reached by thousands of tests)!

---

## Benchmarks (Public OSS Rust Crates)

Benchmarked reproducibly on six pinned public open-source Rust crates (`AMD Ryzen 9 5950X`, `-j 8`, Linux x86_64) comparing **`turtles 0.5.5`** (`rustc 1.100.0`) against **`cargo-mutants 27.1.0`** (fastest of default `cargo test` and `--test-tool=nextest`) and clean-room **`turtles 0.5.3`**. Across all six crates combined, `turtles 0.5.5` finishes cold sweeps in **`4m13s`** (`253.0s`) vs **`59m07s`** (`3,547.1s`) for `cargo-mutants` (**`14.0x`** faster overall, **`2.45x`** faster than `0.5.3`) with **`3.8%`** vs **`16.8%`** unviable overhead. Every table lists exact viable counts, total wall time, and normalized seconds per viable mutant (`s/m`).

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="assets/charts/hero-cold-warm-dark.svg" />
    <source media="(prefers-color-scheme: light)" srcset="assets/charts/hero-cold-warm-light.svg" />
    <img src="assets/charts/hero-cold-warm-dark.svg" alt="turtles 0.5.5 vs cargo-mutants wall-clock benchmark chart" width="960" />
  </picture>
</p>

<!-- BENCH_TABLE_README:BEGIN -->
| Crate (Tier) | `turtles 0.5.5` Cold (Wall · Viable · s/m) | `turtles 0.5.5` Warm v8 Cache | `cargo-mutants` Fastest (Wall · Viable · s/m) | Cold Speedup (Wall · Per-Mutant) |
|---|---|---|---|---|
| **semver** (Small Library) | **18.9s** · 380m · `0.050s/m` | **7.58s** (376 hit, 4 uncached timeout) | 99.7s (cargo test) · 333m · `0.299s/m` | **5.28x** wall · **6.03x** /mutant |
| **csv-core** (Medium Parser) | **13.0s** · 434m · `0.030s/m` | **7.51s** (431 hit, 3 uncached timeout) | 57.5s (cargo test) · 305m · `0.189s/m` | **4.41x** wall · **6.27x** /mutant |
| **uuid** (Core Ecosystem Library) | **110.6s** · 773m · `0.143s/m` | **29.0s** (759 hit, 14 uncached timeout) | 1021.0s (cargo test) · 870m · `1.173s/m` | **9.24x** wall · **8.21x** /mutant |
| **toml_parser** (Multi-Crate Workspace) | **34.1s** · 629m · `0.054s/m` | **25.9s** (605 hit, 24 uncached timeout) | 128.9s (cargo test, -j 4) · 555m · `0.232s/m` | **3.78x** wall · **4.28x** /mutant |
| **url** (Large Ecosystem Crate) | **32.4s** · 1273m · `0.025s/m` | **7.89s** (1266 hit, 7 uncached timeout) | 526.8s (cargo test, -j 4) · 1013m · `0.520s/m` | **16.24x** wall · **20.39x** /mutant |
| **serde_json** (Complex Generic Parser) | **43.9s** · 1209m · `0.036s/m` | **16.3s** (1203 hit, 6 uncached timeout) | 1713.2s (cargo test) · 2422m · `0.707s/m` | **38.98x** wall · **19.43x** /mutant |
<!-- BENCH_TABLE_README:END -->

### Release Delta: `turtles 0.5.5` vs. `turtles 0.5.3`

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="assets/charts/v055-vs-v053-dark.svg" />
    <source media="(prefers-color-scheme: light)" srcset="assets/charts/v055-vs-v053-light.svg" />
    <img src="assets/charts/v055-vs-v053-dark.svg" alt="turtles 0.5.5 vs 0.5.3 performance and outcomes.jsonl compression chart" width="960" />
  </picture>
</p>

<!-- BENCH_DELTA_README:BEGIN -->
| Workload | Cold `0.5.3` -> `0.5.5` | Warm `0.5.3` -> `0.5.5` | `unviable` -> `non_default_return` | `outcomes.jsonl` v3 -> v4 |
|---|---:|---:|---:|---:|
| **semver** (`@280ebcb`) | `14.0s` -> `18.9s` (`0.74x`) | `12.6s` -> `7.58s` (**`1.66x`**) | `14` -> `7` (`+7` skip) | `414 KB` -> `249 KB` (`-40%`) |
| **csv-core** (`@05612e8`) | `16.1s` -> `13.0s` (**`1.23x`**) | `12.0s` -> `7.51s` (**`1.60x`**) | `30` -> `30` (`+0` skip) | `1,504 KB` -> `351 KB` (`-77%`) |
| **uuid** (`@a6f3723`) | `471.6s` -> `110.6s` (**`4.27x`**) | `107.0s` -> `29.0s` (**`3.69x`**) | `12` -> `6` (`+6` skip) | `1,183 KB` -> `534 KB` (`-55%`) |
| **toml_parser** (`@bb7cf00`) | `32.6s` -> `34.1s` (`0.96x`) | `29.6s` -> `25.9s` (**`1.14x`**) | `50` -> `40` (`+10` skip) | `1,509 KB` -> `506 KB` (`-67%`) |
| **url** (`@e1b0e9c`) | `30.0s` -> `32.4s` (`0.93x`) | `19.4s` -> `7.89s` (**`2.45x`**) | `67` -> `45` (`+22` skip) | `1,262 KB` -> `868 KB` (`-31%`) |
| **serde_json** (`@bbb495a`) | `54.4s` -> `43.9s` (**`1.24x`**) | `27.4s` -> `16.3s` (**`1.68x`**) | `101` -> `60` (`+41` skip) | `1,563 KB` -> `881 KB` (`-44%`) |
| **toml --in-diff** (`no -p, 59f68fa`) | `11.5s` -> `10.6s` (**`1.09x`**) | `0.150s` -> `0.112s` (**`1.33x`**) | `1` -> `1` (`+0` skip) | `264 KB` -> `57 KB` (`-78%`) |
<!-- BENCH_DELTA_README:END -->

### Pull-Request Diff Mode (`--in-diff`)

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="assets/charts/in-diff-pr-dark.svg" />
    <source media="(prefers-color-scheme: light)" srcset="assets/charts/in-diff-pr-light.svg" />
    <img src="assets/charts/in-diff-pr-dark.svg" alt="PR diff mode benchmark chart" width="960" />
  </picture>
</p>

Reproduce every number locally with [`benchmarks/run_bench.py`](benchmarks/run_bench.py); see [`benchmarks/README.md`](benchmarks/README.md) for exact commit SHAs, raw JSON datasets (`summary.json` and `benchmark-055-vs-053.json`), mutation score parity under both formulas, and methodology notes.

---

## How It Works

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="assets/architecture-dark.svg" />
    <source media="(prefers-color-scheme: light)" srcset="assets/architecture-light.svg" />
    <img src="assets/architecture-dark.svg" alt="turtles 4-stage single-build mutant schemata architecture" width="960" />
  </picture>
</p>

1. **Reusable Symlink-Safe Scratch Pool:** Mirrors your workspace into a confined `0700` scratch pool (`<cache_dir>/scratch-pool`, opt out with `--no-scratch-reuse`) using component-by-component `O_NOFOLLOW` / Windows reparse-point checks and stat-indexed incremental file sync. Pre-symlink filtering (`WorkspaceMirrorFilter`) excludes `.venv`, `node_modules`, `__pycache__`, `.mypy_cache`, and nested `**/target/` while preserving root `.gitignore` fidelity and enclosing `rust-toolchain*` / sibling path dependencies for `--manifest-path`. Your working tree is never touched.
2. **Line-Preserving `syn` AST Schemata, Batch Pruning & Two-Stage `const fn`:** Rewrites candidate sites across 13 operator families (49 operators, including `fn_value` return replacements, `for`-loop range headers, match arms/guards, condition negation, method swaps, and `select!` arms) via byte-span splicing gated by `TURTLES_MUTANT_ID`. Feature-aware `inactive_cfg` evaluates per-package Cargo feature sets; Stage-1 uses a `cargo check` fast-path and batch-prunes unviable sites from `rustc --message-format=json` diagnostics (reclassifying expected `Default` `E0277` prunes on `Result`/`Option` under `non_default_return`); compile-time `const fn` callers hitting `E0015` restore `const` selectively and run in a parallel Stage-2 CTFE pool (`E0080` classified as `caught`).
3. **Lock-Free Cross-Crate Reach & Weak-Mutation Pre-Filter:** Injects a source-bundled, zero-dependency, `std`-only runtime (`turtles-runtime`) that records per-test reach bitsets (`AtomicU64`) and pure-expression local divergence on baseline (`TURTLES_MUTANT_ID=0`). Uncovered sites immediately receive `no_coverage` in **0 ms**, and non-diverging sites short-circuit as `missed` (`not_infected`) with zero mutant test executions (disable via `--no-weak-mutation`).
4. **Binary-Grouped Parallel Execution, Partial Warm Reuse & Sound BLAKE3 Cache:** Covered mutants invoke compiled test binaries directly with `--exact` using binary-grouped fast batching, adaptive bisect timeouts, pooled pipe readers, and tail-straggler parallelism. Child process trees run inside OS process groups / Windows Job Objects (`KILL_ON_JOB_CLOSE`), Linux runs reap orphaned grandchildren via `PR_SET_CHILD_SUBREAPER`, and workers use confined `0700` short-root temp dirs. Deterministic verdicts persist in a length-framed BLAKE3 cache (never caching `timeout` or `declined`), while partial warm-cache v8 snapshots verify compiled test binaries before re-running only uncached timeout mutants.

Read the full engineering deep dive in [docs/architecture.md](docs/architecture.md) and the full operator catalog in [docs/operators.md](docs/operators.md).

---

## Honest Comparison: `turtles` vs. `cargo-mutants`

[`cargo-mutants`](https://mutants.rs) (by Martin Pool) is the battle-tested standard for mutation testing in Rust and heavily inspired `turtles`'s ergonomics. Both tools are complementary and optimize for different trade-offs:

| Dimension | `turtles` | `cargo-mutants` |
|---|---|---|
| **Compilation model** | **Single-build mutant schemata** (Stage-1 `cargo check` fast-path + batch diagnostic prune; parallel Stage-2 CTFE pool only for compile-time `const fn` callers) | Per-mutant incremental rebuild via `cargo` |
| **Toolchain requirement** | Stable Rust (no nightly plugins) | Stable Rust (no nightly plugins) |
| **Coverage / reach filtering** | **Built-in lock-free `AtomicU64` bitsets** (`no_coverage` in 0 ms, runs only reaching tests, optional weak-mutation pre-filter) | Runs full test suite per mutant (fast with `nextest` fail-fast) |
| **Verdict & warm cache** | **Sound length-framed BLAKE3 cache + partial warm v8 binary reuse** (never caches `timeout`/`declined`; `--format human` prints `cache_misses_timeout:`) | Incremental target directories per worker slot (relies on Cargo cache / `--in-diff`) |
| **Mutation operator catalog** | **13 switch-native families / 49 operators** (`fn_value` return replacements, expressions, `for`-loop headers, match arms/guards, `method_swap`, `select!`, two-stage `const fn`, feature-aware `inactive_cfg`, `non_default_return` & `disjoint_bitflag` skips) | **Mature broad catalog** including `NonZero<T>`, `-> impl Trait` body templates, and regex/config overrides |
| **Test runner & CI integrations** | Direct test binary `--exact` batching, tail-straggler parallelism, `--lib` + `--test-target`, `--include-re`/`--exclude-re`, `--min-score`, `--timeout-as-caught`, surgical `--in-diff`, `--shard k/n`, `merge`, interned `outcomes.jsonl` v4, Stryker v2.0 export | **First-class `cargo-nextest` support** + **GitHub Actions inline PR annotations**, `--in-diff`, `--shard` |
| **Ecosystem maturity** | Younger (`v0.5.5`); verified on `semver`, `csv-core`, `uuid`, `toml_parser`, `url`, and `serde_json` | **Years of battle-testing** across crates.io and exotic macro-heavy workspaces |

**Use `cargo-mutants`** if you want first-class `cargo-nextest` integration, GitHub Actions inline PR annotations, `NonZero<T>` / `-> impl Trait` body templates, or years of battle-testing on exotic macro-heavy crates.  
**Use `turtles`** when per-mutant recompilation dominates your wall time, when you want exact `no_coverage` visibility without `llvm-cov`, or when you want fast local and PR mutation checks (`--min-score`, reusable scratch pools, BLAKE3 caching, fail-closed security boundaries).

---

## Features at a Glance

- **Scope & Filtering:** `-p`/`--package`, `--test-package`, `--test-workspace`, `--lib`, `--test-target`, `-f`/`--file`, `--exclude-file`, `--include-re`, `--exclude-re`, `--test`, `--exclude-test`, `--operators` / `--exclude-operators`, `--manifest-path`, `--extra-sibling-asset`, `--features` / `--all-features` / `--no-default-features`, `--locked`, opt-in `--allow-unsafe`, pure-Rust `--in-diff` (relative, workspace-internal absolute, and git mnemonic `i/`/`w/`/`c/`/`o/` prefixes, surgical package scoping when `-p` is omitted, adjacent-line selection for pure deletions, zero-match stderr warnings), and `--list` / `--dry-run` pre-flight inspection.
- **Scale & CI:** Parallel workers (`-j`), default-on reusable `0700` scratch pools (`--no-scratch-reuse`), binary-grouped fast batching with adaptive bisect timeouts, intra-mutant tail-straggler parallelism, weak-mutation pre-filtering (`--no-weak-mutation`), `--min-score` CI gate, opt-in `--timeout-as-caught`, deterministic sharding (`--shard k/n`) and merging (`turtles merge`), baseline-relative timeouts (`--timeout-multiplier`, `--min-timeout-ms`), `--max-mutants` guardrail, opt-in `--exclude-flaky`, live flake diagnostics, Linux `PR_SET_CHILD_SUBREAPER` orphan-grandchild teardown, active `cargo vet` supply-chain enforcement, and standalone CI gates via `scripts/ci-gates.sh`.
- **Auditability:** Atomic `report.json` (`schema_version: 4`, with self-documenting `score_formula`, `operator_set_digest`, `weak_mutation`, `const_fallback`, and 11 `skips_by_category` buckets including `non_default_return` at `SKIP_RULE_VERSION = 10`), interned streaming `outcomes.jsonl` v4 (`<= 64 KiB` lines), warm snapshots v8, human `cache_misses_timeout:` breakdowns, Draft 2020-12 JSON Schema, Stryker v2.0 export (`--export-v2`), and fingerprinted equivalent ledger (`turtles equivalent`).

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
| `crates/turtles-runtime` | L0 (injected) | No (source-bundled) | Zero-dependency `std`-only runtime switch (`TURTLES_MUTANT_ID`) and lock-free `AtomicU64` reach & divergence bitset writer. |
| `crates/turtles-model` | L1 (domain) | Yes | Shared contracts, `.turtles.toml` config, verdict/skip enums, BLAKE3 key framing, fail-closed validators. |
| `crates/turtles-rewrite` | L2 (rewrite) | Yes | Line-preserving `syn` span-spliced AST mutant schemata, safety exclusions, diff scoping, skip accounting. |
| `crates/turtles-exec` | L2 (exec) | Yes | Workspace discovery, `O_NOFOLLOW` reusable scratch pools, runtime injection, Stage-1/Stage-2 pruning, parallel batching, warm v8 binary reuse. |
| `crates/turtles-report` | L2 (report) | Yes | Atomic `report.json` v4, interned streaming `outcomes.jsonl` v4, shard merging, equivalent ledger, Stryker v2.0 & Draft 2020-12 schemas. |
| `crates/turtles-cli` | L3 (binaries) | Yes | Dual `turtles` and `cargo-turtles` CLI binaries and static workspace invariant tests. |

> **Crate Stability Policy:** The `turtles` and `cargo-turtles` CLI contract and schema v4 reports are versioned cleanly; internal Rust library APIs (`turtles-model`, `turtles-rewrite`, `turtles-exec`, `turtles-report`) are published to support `turtles-cli` installation and remain **unstable in `0.5.x`**. `turtles-runtime` is never published standalone (`publish = false`).

---

## Contributing, Changelog & License

- Release history: [CHANGELOG.md](CHANGELOG.md)
- Contributions, bug reports, and edge-case reproductions are welcomed: [CONTRIBUTING.md](CONTRIBUTING.md)
- Community standards: [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md)

Licensed under either of [Apache License, Version 2.0](LICENSE-APACHE) or [MIT License](LICENSE-MIT) at your option.
