# Working Route — turtles-0.1.0

### Epoch 1 — Foundation

[2026-11-29-workspace-contracts-and-sanitized-errors] Workspace contracts and sanitized errors — six-crate stable Rust workspace, fail-closed boundary validation, upstream diagnostic sanitization, and lint gates
[2026-11-29-security-bootstrap-observability-and-cross-o] Security bootstrap, observability, and cross-OS CI — dependency auditing, secret scanning, two-stage local telemetry sink, agent harness, and multi-OS PR matrix
[2026-11-29-target-workspace-discovery-and-scratch-isola] Target workspace discovery and scratch isolation — Cargo workspace graph analysis, symlink-safe scratch mirroring, and line-preserving source handling

### Epoch 2 — Mutant Schemata & Single Build

[2026-12-02-switch-native-ast-mutant-generation] Switch-native AST mutant generation — pure-Rust expression rewriting across switchable operators with deterministic structural fingerprints and property checks
[2026-12-02-safety-exclusions-and-skip-accounting] Safety exclusions and skip accounting — unsafe, constant, pattern, guard, macro, proc-macro, build-script, and test exclusions with categorized skip and series-break reporting
[2026-12-02-minimal-runtime-switch-and-reach-recorder] Minimal runtime switch and reach recorder — zero-dependency injected runtime for fail-closed mutant activation and concurrent execution reach capture
[2026-12-02-github-actions-ci-artifact-static-gate-and-c] GitHub Actions CI artifact, static-gate, and coverage remediation — remediate live GitHub Actions CI failures from initial push (run 46897291001): fix multi-file `actions/upload-artifact` `archive: false` failures across Test Matrix, Static & Security, and Coverage jobs in `.github/workflows/ci.yml` (preserving `zizmor` and `int_static_gates`), resolve `unused_workspace_package_fields` warnings (`repository`/`readme`) and the post-`gitleaks` exit-1 in `scripts/agent-run.sh run --static-gates`, and remediate the Coverage (Lines >= 85%, Branches >= 80%, Functions >= 95%) gate failure so all CI jobs turn green
[2026-12-02-iterative-single-build-pruning] Iterative single-build pruning — one workspace compilation with error attribution, unviable-mutant dropping, and fail-closed pruning iteration bounds

### Epoch 3 — Test Execution, Reach & Isolation

Baseline verification and reach mapping — fail-closed baseline checks, opt-in single-retry flake exclusion, per-test timing baselines, and cross-crate reach graph  CARRY: Detect the fixed `turtles-runtime:` stderr prefix on child exit `101` during baseline execution as an IPC contract error (exit `1`), never a baseline test failure (exit `4`) or cacheable verdict (per Ruling R-20261202-0001; deferred from 2026-12-02-minimal-runtime-switch-and-reach-recorder).  CARRY: Expand representative `site_id = active_arms[0].id` reach entries to sibling mutants across the workspace reach graph and complete multi-test baseline reach graph orchestration for `matrix#v1-08` notes (deferred from 2026-12-02-minimal-runtime-switch-and-reach-recorder).
Isolated mutant execution engine — process-per-mutant scheduling, reach-filtered fastest-first runs, native no-coverage verdicts, and correlated worker heartbeats  CARRY: Detect the fixed `turtles-runtime:` stderr prefix on child exit `101` during mutant execution as an IPC contract error (exit `1`), never a mutant kill (`caught`) or cacheable verdict (per Ruling R-20261202-0001; deferred from 2026-12-02-minimal-runtime-switch-and-reach-recorder).
Baseline-relative timeouts and fault containment — per-test timeout scaling, interrupt cancellation teardown, and abort, memory-exhaustion, or hang reaping

### Epoch 4 — Cache, Sharding & Audit Reporting

Sound verdict cache and recovery — conservative hash-keyed persistent cache with file locking, atomic compaction, corrupt-entry fallback, and chaos resilience
Parallel sharding and fail-closed merge — deterministic mutant-range shards for multi-host or CI runs and lossless conflict-checked shard merging
Equivalent ledger and unified-diff scoping — persistent fingerprinted equivalent marking and pruning, pure-Rust unified-diff filtering, and cap or declined handling
Audit reports, schemas, and dual CLI — native reports, streaming outcomes, offline schema validation, synthetic parity checks, and dual invocation parity  CARRY: Wire end-to-end CLI RunReport assembly merging TargetWorkspace::excluded_targets_summary() with RewritePlan::excluded_test_items() into RunReport.excluded_targets and loading prior report.json/cache metadata as previous: Option<&ScoreSeriesDescriptor> for detect_and_record_score_series_breaks() (deferred from 2026-12-02-safety-exclusions-and-skip-accounting; v1-07 verified at library/API level).  CARRY: Expose user-facing allow_unsafe opt-in in .turtles.toml and CLI flags forwarding to RewriteConfig::with_allow_unsafe() (default false; deferred from 2026-12-02-safety-exclusions-and-skip-accounting).

### Epoch 5 — Polish & ship

Performance, chaos, and SLO hardening — blocking latency and scratch-disk budgets, full trace and metric verification, and zero-failpoint release checks  CARRY: Add `loom 0.7.3` under `#[cfg(loom)]` for model-checked `ReachBitset` concurrency verification while preserving zero non-loom dependencies on `turtles-runtime` (deferred from 2026-12-02-minimal-runtime-switch-and-reach-recorder).
Real-workspace stand and parity proof — opt-in benchmarks on escher-driver, Viola, and blitz-dom with zero-false-caught cargo-mutants parity verification
Release integrity and distribution — least-privilege attested release workflows, pre-publish security gates, cross-OS archives, and trust-boundary documentation
