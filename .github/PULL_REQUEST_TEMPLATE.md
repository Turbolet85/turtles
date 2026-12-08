## Summary

- What changed and why?
- Related issue(s): `#`

## Verification

- [ ] `cargo fmt --all -- --check`
- [ ] `cargo clippy --workspace --all-targets -- -D warnings`
- [ ] `cargo test --workspace` (or `./scripts/ci-gates.sh run --unit --integration --e2e --security --schema --chaos`)
- [ ] `./scripts/ci-gates.sh run --static-gates` (when touching dependencies, scripts, or workflows)

## Invariants & Security Checklist

- [ ] Preserves `#![forbid(unsafe_code)]`, acyclic 6-crate DAG, and zero runtime dependencies in `turtles-runtime`.
- [ ] Preserves path confinement (no `Path::canonicalize()`), atomic persistence (no raw `fs::rename`), and process-tree reaping (no raw `Command::spawn`).
- [ ] Keeps `stdout` clean for machine output and scrubs ANSI/OSC, host paths, and ambient secrets from diagnostics.
- [ ] Updates `README.md`, `docs/architecture.md`, and `CHANGELOG.md` if user-facing behavior or CLI flags changed.
