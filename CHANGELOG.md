# Changelog

All notable changes to `turtles` are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.3.0] - 2026-12-07

### Added
- Portable public verification scripts (`scripts/ci-gates.sh` and `scripts/ci-gates.ps1`) with full 5-verb parity (`boot`, `run`, `status`, `cleanup`, `logs`), strict-mode tool enforcement, commit-level `gitleaks detect` scanning, and explicit deferred `cargo-vet` reporting.
- Public launch documentation and community templates: `docs/architecture.md`, `CHANGELOG.md`, `CONTRIBUTING.md`, `CODE_OF_CONDUCT.md`, GitHub issue forms (`.github/ISSUE_TEMPLATE/{bug_report,feature_request}.yml`), and `.github/PULL_REQUEST_TEMPLATE.md`.
- Expanded unit and integration recovery/observability coverage across `scratch_reuse.rs` and `warm_cache.rs`, raising branch coverage to `>= 85%` on both modules and asserting host-scrubbed warnings and OpenTelemetry recovery counters.
- Submodule telemetry routing tests verifying `tracing` target filtering and `SharedManualReader` + `WorkerGuard` shutdown ordering after module decomposition.
- Real-world OSS workspace compatibility enhancements:
  - Confined intra-workspace relative regular-file symlink mirroring (materialized as regular files in scratch with zero scratch symlinks, zero `Path::canonicalize()`, `O_NOFOLLOW`/reparse opens, and sound verdict-cache invalidation) while rejecting escaping, absolute, dangling, cyclic, directory, intermediate-symlink, sibling-internal, and scratch-side symlinks fail-closed.
  - Unambiguous `<name>@<version>` Cargo package specifications for targeted mutated and `--test-package` builds when a workspace crate appears in its own transitive dev-dependency graph.
  - Parent-workspace `*.workspace = true` inheritance discovery and materialization (`[workspace.package]`, `[workspace.dependencies]` including transitive inherited path dependencies, and `[workspace.lints]`) for external `../sibling` path dependencies of nested standalone workspaces.
  - `--locked` CLI flag on `turtles run` / `cargo turtles run` and `locked` option in `.turtles.toml` (`CLI > config > false`) enforcing target `Cargo.lock` integrity via full offline `cargo metadata --locked` plus scratch-only `__turtles_runtime` lockfile patching for `cargo test --no-run --locked --offline`.

### Changed
- Decomposed oversized hotspot modules into cohesive internal submodules with zero public API breakage:
  - `crates/turtles-exec/src/cache.rs` -> `crates/turtles-exec/src/cache/{mod,metrics,keys,store,session}.rs`
  - `crates/turtles-report/src/merge.rs` -> `crates/turtles-report/src/merge/{mod,validate,persist}.rs`
  - `crates/turtles-cli/src/lib.rs` -> `crates/turtles-cli/src/commands/{mod,args,run,equivalent,merge}.rs`
- Decoupled all four GitHub Actions workflows (`.github/workflows/{ci,release,release-plz,stand-parity}.yml`) onto `scripts/ci-gates.{sh,ps1}` with `fetch-depth: 0` on security-gate checkouts, refreshed `taiki-e/install-action` `v2.90.16` SHA pins, and expanded nightly branch-coverage gates across the full `crates/turtles-exec/src/cache/` tree, `workspace.rs`, `scratch_reuse.rs`, `warm_cache.rs`, and `crates/turtles-cli/src/commands/`.
- Overhauled `README.md` for `0.3.0` with complete CLI flag reference, quickstart workflows, `cargo-mutants` comparison, and updated crate stability notes (`0.3.x`).
- Bumped workspace crates (`turtles-cli`, `turtles-model`, `turtles-rewrite`, `turtles-exec`, `turtles-report`, `turtles-runtime`) to `0.3.0`.

## [0.2.0] - 2026-12-06

### Added
- Full targeting and scope-selection CLI & `.turtles.toml` parity: `-p`/`--package`, `--test-package`, `--test-workspace`, `-F`/`--features`, `--all-features`, `--no-default-features`, `-f`/`--file`, `--exclude-file`, `--exclude-re`, `--test`, `--exclude-test`, `--list`, and `--dry-run`.
- Reusable confined scratch build pools (`scratch_reuse`) for incremental warm runs without rebuilding unchanged dependencies from scratch.
- Pre-build warm-run short-circuiting (`warm_cache`) that resolves fully cached runs directly from verified verdict cache shards and warm snapshots.
- Local offline release build and install scripts (`scripts/install-local.sh` and `scripts/install-local.ps1`) with post-install dual-binary version parity verification.

### Changed
- Expanded `cargo-mutants` parity stand and performance SLO verification covering cold, incremental, and warm-cache execution paths.

## [0.1.5] - 2026-12-04

### Added
- Standalone `.github/workflows/release.yml` supporting SemVer tag pushes and `workflow_dispatch` (`dry_run`, `draft`, and published releases) without requiring crates.io OIDC bootstrap first.
- Read-only `verify-checksums` release stage validating cross-OS archive contents, dual-binary layouts, `SHA256SUMS.txt`, and `release-checksums.json` prior to entering the reviewer-protected `release` environment.
- Unconditional 30-day sanitized failure diagnostic uploads and bounded step summaries across release jobs.

## [0.1.0] - 2026-12-01

### Added
- Initial stable-Rust mutant-schemata mutation-testing pipeline across the 6-crate acyclic workspace (`turtles-runtime`, `turtles-model`, `turtles-rewrite`, `turtles-exec`, `turtles-report`, `turtles-cli`).
- Line-preserving `syn`/`proc-macro2` schemata rewriting with explicit safety exclusions and skip accounting.
- Zero-dependency `std`-only injected runtime (`turtles-runtime`) with lock-free `AtomicU64` cross-crate reach bitsets verified under `loom`.
- Single-build iterative compiler-error pruning, fail-closed baseline verification (`exclude_flaky = false`), process-group / Windows Job Object child reaping, native `no_coverage` verdicts, and length-framed BLAKE3 verdict caching.
- Deterministic shard execution and merging (`turtles merge`), fingerprinted equivalent-mutant ledger (`turtles equivalent`), pure-Rust `--in-diff` scoping, offline Draft 2020-12 JSON Schema export, `mutation-testing-report-schema` v2.0 export, `cargo-mutants` diff-adapter export, and local-only OTel JSONL diagnostics.
- Least-privilege SHA-pinned CI, release-plz OIDC Trusted Publishing, and cross-OS release archive workflows with GitHub Artifact Attestations.
