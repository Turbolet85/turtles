# turtles

[![License: MIT OR Apache-2.0](https://img.shields.io/badge/license-MIT%20OR%20Apache--2.0-blue.svg)](#license)
[![Rust MSRV: 1.89.0](https://img.shields.io/badge/MSRV-1.89.0-orange.svg)](#design-principles)
[![Release: v0.5.2](https://img.shields.io/badge/release-v0.5.2-brightgreen.svg)](CHANGELOG.md)

`turtles` is a fast, single-build **mutant-schemata** mutation-testing CLI runner (`turtles` and `cargo turtles`) for stable Rust workspaces across Linux, macOS, and Windows.

Instead of recompiling a workspace once per mutant, `turtles` rewrites a symlink-safe scratch copy of the target workspace once into switch-selectable mutant schemata, records per-test cross-crate reach and weak-mutation local divergence via a zero-dependency `std`-only injected runtime, mutates `const fn` declarations via a two-stage `E0015`/`E0080` pipeline, and evaluates mutants in parallel with fastest-first tail-straggler scheduling, confined short-root per-worker `0700` temp isolation (preserving `AF_UNIX` `SUN_LEN` headroom), reusable scratch builds, sound verdict caching, and explicit skip accounting.

## Quickstart

```bash
# Preview candidate mutant sites, scope, and exclusions without building or writing files
turtles run --list --format human

# Run mutation testing against a package and print a human summary
turtles run -p my-crate --format human

# Equivalent invocation via the cargo subcommand
cargo turtles run -p my-crate --format human

# Restrict mutations to changed lines in a unified diff (file or stdin '-')
git diff origin/main...HEAD | turtles run --in-diff - --format human

# Split across CI workers and merge shard reports deterministically
turtles run --shard 1/2 --output-dir target/turtles-shard-1
turtles run --shard 2/2 --output-dir target/turtles-shard-2
turtles merge --input target/turtles-shard-1 --input target/turtles-shard-2 --output-dir target/turtles --format human
```

By default `turtles run` writes `report.json` (`schema_version: 4`) and streaming `outcomes.jsonl` (`schema_version: 3`, backed by offline Draft 2020-12 JSON Schemas) under `target/turtles/` and leaves `stdout` empty unless `--format human|json` is requested. Exit codes follow strict fail-closed precedence (`1` tool/IPC/IO error > `4` baseline/config failure > `5` declined > `2` survived/no-coverage or score below `--min-score` > `3` timeout > `0` all killed/equivalent or `--min-score` met with no timeouts).

## Installation & Release Verification

### Prebuilt Binaries via `cargo-binstall`

`turtles-cli` ships canonical GitHub Releases `binstall` metadata pointing exclusively to `https://github.com/Turbolet85/turtles/releases` (zero third-party mirrors):

```bash
cargo binstall turtles-cli
```

### From crates.io

```bash
cargo install turtles-cli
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

## CLI Reference

Both `turtles` and `cargo turtles` accept identical global flags (`-v`/`--verbose`, `-q`/`--quiet`, `--deployment-env <local|ci|release>`) and subcommands (`run`, `equivalent`, `merge`).

### `turtles run` Flags

| Flag | Description |
|---|---|
| `-p, --package <PACKAGE>` | Target one or more Cargo workspace packages (repeatable; overrides `.turtles.toml`). |
| `--test-package <PACKAGE>` | Target one or more packages for test execution (conflicts with `--test-workspace`). |
| `--test-workspace` | Execute tests across all workspace members (conflicts with `--test-package`). |
| `--test-target <TARGET>` | Target one or more Cargo integration test binaries by target name (repeatable; overrides `.turtles.toml`). |
| `-F, --features <FEATURES>` | Activate comma-separated Cargo features (repeatable; overrides `.turtles.toml`). |
| `--all-features` | Activate all available Cargo features. |
| `--no-default-features` | Do not activate the `default` Cargo feature. |
| `--locked` | Assert `Cargo.lock` is present and up to date (overrides `.turtles.toml`). |
| `--manifest-path <PATH>` | Workspace-relative path (from invocation root) to a nested workspace root `Cargo.toml`. |
| `--extra-sibling-asset <PATH>` | Extra sibling asset file or directory relative to workspace root, confined to invocation root (repeatable; overrides `.turtles.toml`). |
| `-f, --file <PATH>` | Target one or more workspace-relative Rust source files (repeatable). |
| `--exclude-file <GLOB>` | Exclude workspace-relative Rust source paths or globs (repeatable). |
| `--exclude-re <REGEX>` | Exclude mutant sites whose item/function path matches this linear-time regex (repeatable). |
| `--operators <FAMILY[,...]>` | Enable only the listed operator families (repeatable, comma-separated; conflicts with `--exclude-operators`; overrides `.turtles.toml`). See [docs/operators.md](docs/operators.md). |
| `--exclude-operators <FAMILY[,...]>` | Exclude the listed operator families from the 13-family default catalog (repeatable, comma-separated; conflicts with `--operators`; overrides `.turtles.toml`). |
| `--test <PATTERN>` | Run only discovered tests matching this linear-time pattern (repeatable). |
| `--exclude-test <PATTERN>` | Exclude discovered tests matching this linear-time pattern (repeatable). |
| `--list` / `--dry-run` | Preview in-scope files, exclusions, and candidate mutant sites without building or writing to disk. |
| `--shard <INDEX/TOTAL>` | Deterministic 1-indexed shard specification (e.g. `1/4`). |
| `--timeout-multiplier <FLOAT>` | Positive finite multiplier applied to baseline test duration. |
| `--min-timeout-ms <MS>` | Minimum per-mutant timeout in milliseconds. |
| `--max-prune-iterations <N>` | Maximum single-build compiler-error pruning iterations (`1..=128`). |
| `--max-mutants <N>` | Maximum in-scope candidate mutants before declining pre-splice (exit `5`). |
| `--min-score <PERCENT>` | Minimum required mutation score percentage (`0.0..=100.0`; overrides `.turtles.toml`). When met with no timeouts exits `0` (with timeouts exits `3`); below threshold exits `2`. |
| `--in-diff <PATH\|->` | Unified diff file (workspace-relative or workspace-internal absolute path), or `-` to read from `stdin`. |
| `--exclude-flaky` | Opt in to retrying failing baseline tests once to exclude flaky tests (default: `false`, baseline failure aborts exit `4`). |
| `--allow-unsafe` | Opt in to mutating inside `unsafe` blocks and non-const `unsafe` functions. |
| `--no-weak-mutation` | Disable baseline weak-mutation local-divergence pre-filtering and execute all reaching tests for every mutant (overrides `.turtles.toml`). |
| `-j, --jobs <N>` | Maximum parallel worker count. |
| `--cache-dir <PATH>` | Workspace-relative directory for verdict cache shards and warm-run snapshots. |
| `--output-dir <PATH>` | Workspace-relative directory for `report.json` and `outcomes.jsonl`. |
| `--config <PATH>` | Workspace-relative path to a `.turtles.toml` configuration file. |
| `--format <human\|json>` | Optional stdout summary format (omitting keeps `stdout` strictly empty). |
| `--export-v2 <PATH>` | Export `mutation-testing-report-schema` v2.0 JSON to a workspace-relative path. |
| `--export-cargo-mutants-diff <PATH>` | Export `cargo-mutants` v27.1.0 diff-adapter JSON to a workspace-relative path. |

### `turtles equivalent` and `turtles merge`

- `turtles equivalent mark --fingerprint <BLAKE3_HEX> --reason <TEXT> [--file <PATH>] [--package <PKG>] [--operator <OP>]` — record a fingerprinted equivalent mutant in `.turtles/equivalents.toml`.
- `turtles equivalent prune [--max-iterations <N>]` — remove stale entries from `.turtles/equivalents.toml` that no longer match active sites.
- `turtles merge --input <PATH>... [--output <PATH> | --output-dir <PATH>] [--format <human|json>] [--export-v2 <PATH>] [--export-cargo-mutants-diff <PATH>] [--workspace-root <PATH>]` — validate and merge sharded reports deterministically.

## How `turtles` Compares to `cargo-mutants`

Both tools target stable Rust mutation testing, with different architectural trade-offs:

| Dimension | `turtles` | `cargo-mutants` |
|---|---|---|
| **Build strategy** | **Single-build mutant schemata + two-stage `const fn`**: rewrites all candidate sites once into runtime-switched arms and compiles once (with iterative unviable-site pruning); strips `const` from `const fn` declarations in Stage 1, restores `E0015`-required compile-time `const fn`s, and evaluates restored candidates in isolated Stage-2 builds classifying `E0080` CTFE traps as `caught`. | **Per-mutant rebuild**: applies one textual mutation per build tree and relies on incremental `cargo` rebuilds per mutant. |
| **Test selection & scheduling** | Records per-test cross-crate reach and baseline weak-mutation local divergence (`--no-weak-mutation` to disable) via an injected `std`-only `AtomicU64` bitset runtime; short-circuits locally non-diverging pure sites to `missed` (`not_infected`), reports zero-reach sites natively as `no_coverage`, runs reaching tests fastest-first with tail-straggler intra-mutant parallelism, and isolates parallel workers in `0700` per-worker temp directories with non-mutating flake diagnostics. | Runs test binaries directly against each mutated build (with configurable filters and timeouts). |
| **Warm re-runs** | Reusable confined scratch pools plus length-framed BLAKE3 verdict shards (format v2) and pre-build warm-run short-circuiting (index v7) skip recompiling unchanged code. | Incremental target directories per worker slot accelerate rebuilds, while unchanged mutants still execute unless filtered externally. |
| **Operators & trade-offs** | **13 switch-native operator families (49 operators)** covering core expressions/literals, recursive `fn_value` body replacements (including const-safe literals inside `const fn`), `match_arm`, `match_arm_guard`, bare `if`/`while` `condition_negation`, 12 symmetric `method_swap` pairs, bounded `tokio::select!`/`futures::select!` `select_arm` descent, two-stage `const fn` mutation, and multi-operand `disjoint_bitflag` suppression (see [docs/operators.md](docs/operators.md)). Single-build schemata skips `-> impl Trait` in `fn_value`, non-function `const`/`static` contexts, arbitrary macros, `build.rs`, proc-macros, and by default `unsafe` with explicit skip categories. | Per-mutant builds handle arbitrary textual body replacements (including `-> impl Trait` functions) cleanly without schemata-level coupling, at the cost of per-mutant compilation overhead and without built-in weak-mutation pre-filtering, `select!` descent, method swaps, or static `disjoint_bitflag` suppression. |

Use `turtles` when compile-time amortization, reach-pruned execution, deterministic CI sharding, warm-cache re-runs, and explicit `no_coverage`/skip denominators matter most; use `cargo-mutants` when you need per-mutant textual body replacement on `-> impl Trait` signatures without schemata constraints. See [docs/operators.md](docs/operators.md) for the full side-by-side parity matrix against `cargo-mutants` v27.1.0.

## Trust Boundaries & Security Model

> **Security Warning:** `turtles` compiles and executes the target workspace's `build.rs` build scripts, procedural macros (`proc-macros`), and compiled test binaries **with the invoking user's OS privileges**. Although `turtles` never mutates `build.rs` or proc-macros and confines its own scratch, cache, output, and IPC I/O, **untrusted repositories MUST be run inside an external sandbox** (container, VM, or ephemeral unprivileged runner).

`turtles` performs zero runtime network I/O, emits zero telemetry egress, and uses zero runtime credentials. See [SECURITY.md](SECURITY.md) for all five local trust boundaries, crates.io OIDC Trusted Publishing details, artifact verification instructions, CVE response SLAs, and incident response procedures.

## Design Principles

- **Stable Rust only** — Rust Edition 2024, MSRV `1.89.0`, no nightly compiler plugins required to run.
- **Memory-safe by construction** — `#![forbid(unsafe_code)]` enforced workspace-wide.
- **Zero native/runtime bloat** — zero C/C++ `-sys` crates, zero external runtime binaries (no `git`, `llvm-cov`, or external test runner required), zero runtime network I/O.
- **Non-destructive & confined** — never mutates target repositories; all scratch, cache, output, and IPC operations stay confined with symlink-safe checks (`O_NOFOLLOW` / reparse-point checks, never `Path::canonicalize()`).
- **Honest denominators** — skipped sites and zero-reach sites (`no_coverage`) are explicitly categorized and reported rather than silently dropped; transient failures (`timeout`, `declined`) are never cached.

## Workspace Layout & Crate Publishability

`turtles` enforces a strict 6-crate acyclic DAG (`turtles-runtime` <- `turtles-model` <- `turtles-rewrite` / `turtles-exec` / `turtles-report` <- `turtles-cli`). The five publishable crates are dual-licensed under `MIT OR Apache-2.0`; internal library crate APIs (`turtles-model`, `turtles-rewrite`, `turtles-exec`, `turtles-report`) are **unstable in `0.5.x`**. `turtles-runtime` is source-bundled (`publish = false`) and never published to crates.io.

| Crate | Layer | Publishable | Role |
|---|---|---|---|
| `crates/turtles-runtime` | L0 (injected) | No (source-bundled) | Zero-dependency `std`-only runtime switch (`TURTLES_MUTANT_ID`) and lock-free `AtomicU64` reach & weak-mutation divergence bitset writer (`TURTLES_REACH_OUT`, `TURTLES_DIVERGENCE_OUT`). |
| `crates/turtles-model` | L1 (domain) | Yes (unstable 0.5.x API) | Shared domain contracts, `.turtles.toml` config, verdict/skip/exit/gate enums, BLAKE3 key framing, fail-closed validators, and diagnostic sanitization. |
| `crates/turtles-rewrite` | L2 (rewrite) | Yes (unstable 0.5.x API) | Line-preserving source loading, span-spliced AST mutant schemata & weak-mutation purity probes, `const fn` stripping, safety exclusions, diff scoping, and skip accounting. |
| `crates/turtles-exec` | L2 (exec) | Yes (unstable 0.5.x API) | Target workspace discovery, symlink-safe scratch/sibling mirroring & reuse, runtime injection, two-stage `const fn` + single-build pruning, fastest-first tail-straggler execution, `0700` worker temp isolation, verdict cache, and warm-run short-circuiting. |
| `crates/turtles-report` | L2 (report) | Yes (unstable 0.5.x API) | Audit reports (`report.json` v4), streaming outcomes (`outcomes.jsonl` v3), shard merging, equivalent ledger, and offline Draft 2020-12 schema export. |
| `crates/turtles-cli` | L3 (binaries) | Yes (CLI binaries) | Dual `turtles` and `cargo-turtles` CLI binaries, local JSONL telemetry, and workspace invariant tests. |

## Documentation & Community

- [Operator Catalog](docs/operators.md) — complete 13-family / 49-operator catalog, 10 skip categories, two-stage `const fn` & weak-mutation purity rules, CLI/TOML filter controls, default-off `unsafe` policy, and `cargo-mutants` v27.1.0 parity matrix.
- [Architecture Guide](docs/architecture.md) — 6-crate DAG, schemata rewriting, reach & divergence bitsets, two-stage `const fn`, path confinement, cache key framing, active `cargo vet` ledger, and trust boundaries.
- [Changelog](CHANGELOG.md) — release history from `0.1.0` through `0.5.2`.
- [Contributing Guide](CONTRIBUTING.md) — local setup, verification via `scripts/ci-gates.{sh,ps1}`, core invariants, and PR checklist.
- [Security Policy](SECURITY.md) — trust boundaries, artifact attestation verification, and vulnerability disclosure SLAs.
- [Code of Conduct](CODE_OF_CONDUCT.md) — Contributor Covenant v2.1.

## Development & Verification

Requires stable Rust (`>= 1.89.0`; CI pins `1.100.1`):

```bash
# Build, test, and lint with Cargo
cargo check --workspace --all-targets
cargo test --workspace
cargo clippy --workspace --all-targets -- -D warnings
cargo fmt --all -- --check

# Verify supply-chain audit ledger and license/advisory policies
cargo vet --locked
cargo deny --locked check

# Or run the portable CI gate runner directly (Linux / macOS)
./scripts/ci-gates.sh boot
./scripts/ci-gates.sh run --unit --integration --e2e --security --schema --chaos
./scripts/ci-gates.sh run --static-gates
```

```powershell
# Windows (PowerShell 7)
pwsh -NoProfile -File scripts/ci-gates.ps1 boot
pwsh -NoProfile -File scripts/ci-gates.ps1 run --unit --integration --e2e --security --schema --chaos
```

## License

Licensed under either of:

- Apache License, Version 2.0 ([LICENSE-APACHE](LICENSE-APACHE))
- MIT License ([LICENSE-MIT](LICENSE-MIT))

at your option.

Unless you explicitly state otherwise, any contribution intentionally submitted for inclusion in the work by you, as defined in the Apache-2.0 license, shall be dual licensed as above, without any additional terms or conditions.
