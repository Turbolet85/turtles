# Contributing to `turtles`

Thank you for your interest in contributing to `turtles`! All contributors are expected to uphold our [Code of Conduct](CODE_OF_CONDUCT.md).

## Prerequisites

- **Rust toolchain:** stable Rust `>= 1.89.0` (CI pins `1.100.1` with `rustfmt` and `clippy`).
- **Recommended tools for full local verification:** `cargo-nextest`, `cargo-deny`, `cargo-audit`, `cargo-shear`, `zizmor`, `gitleaks`, and `jq`.

## Local Setup & Verification

Clone the repository and run the standard Cargo checks or the portable CI gate scripts:

```bash
# Quick compile, lint, and test checks
cargo check --workspace --all-targets
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
```

To mirror CI checks locally, use the five-verb verification scripts (`boot`, `run`, `status`, `cleanup`, `logs`):

```bash
# Linux / macOS
./scripts/ci-gates.sh boot
./scripts/ci-gates.sh run --unit --integration --e2e --security --schema --chaos
./scripts/ci-gates.sh run --static-gates
./scripts/ci-gates.sh cleanup
```

```powershell
# Windows (PowerShell 7)
pwsh -NoProfile -File scripts/ci-gates.ps1 boot
pwsh -NoProfile -File scripts/ci-gates.ps1 run --unit --integration --e2e --security --schema --chaos
pwsh -NoProfile -File scripts/ci-gates.ps1 cleanup
```

Run `TURTLES_STRICT_TOOLS=1 ./scripts/ci-gates.sh run --static-gates` to fail closed if any optional static-analysis binary (`gitleaks`, `cargo-shear`) is missing from `PATH`.

## Core Engineering Invariants

Pull requests must preserve every workspace invariant enforced by static gates and Clippy:

1. **Acyclic 6-crate DAG:** `turtles-runtime` <- `turtles-model` <- (`turtles-rewrite` | `turtles-exec` | `turtles-report`) <- `turtles-cli`. Never introduce horizontal dependencies between L2 crates.
2. **Zero runtime dependencies in `turtles-runtime`:** keep `crates/turtles-runtime` strictly `std`-only and keep `crates/turtles-exec/runtime_template/src/` byte-for-byte identical to `crates/turtles-runtime/src/` (never commit a literal `runtime_template/Cargo.toml`).
3. **Memory safety & banned APIs:** preserve `#![forbid(unsafe_code)]` workspace-wide, zero C/C++ `-sys` crates, and zero runtime network I/O. Never use raw `std::process::Command::spawn` (use `process-wrap`), raw `std::fs::rename` (use `NamedTempFile::persist()`), `Path::canonicalize()` (use component-by-component `symlink_metadata()` + `O_NOFOLLOW` / reparse checks), or `TempPath::from_path`.
4. **Fail-closed inputs & honest denominators:** cap reads with `Read::take(LIMIT + 1)`, enforce `128`-level nesting limits, use `#[serde(deny_unknown_fields)]` without `#[serde(flatten)]`, keep `exclude_flaky = false` by default, record zero-reach sites as `no_coverage`, and never cache transient `timeout` or `declined` verdicts.
5. **Clean stdout & scrubbed diagnostics:** `turtles-runtime` and `turtles-exec` must emit zero bytes to `stdout`; strip ANSI/OSC codes, host paths, and ambient secrets before emitting diagnostics or stderr messages.
6. **Optional chaos failpoints:** keep `turtles-exec/chaos-failpoints` strictly opt-in and excluded from default and release builds.

## Pull Request Checklist

- [ ] Code is formatted with `cargo fmt --all` and passes `cargo clippy --workspace --all-targets -- -D warnings`.
- [ ] New or modified behavior includes unit and/or integration tests (and maintains `>= 85%` branch coverage on critical execution/cache modules).
- [ ] Any CLI, config, or workflow change updates `README.md`, `docs/architecture.md`, and `CHANGELOG.md` as appropriate.
- [ ] Workflow edits pass `zizmor --pedantic .github/workflows` with full 40-character commit SHA pins and least-privilege permissions.
- [ ] Commit messages follow [Conventional Commits](https://www.conventionalcommits.org/) (`feat:`, `fix:`, `refactor:`, `docs:`, `chore:`).

## Reporting Security Issues

Do **not** open public issues for security vulnerabilities. Follow the private disclosure instructions in [SECURITY.md](SECURITY.md).

## Licensing

By contributing to `turtles`, you agree that your contributions will be dual-licensed under the Apache License, Version 2.0 and the MIT License, as stated in `README.md`.
