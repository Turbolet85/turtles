# turtles

<!-- GENERATED:setup:project start -->
## Project
`turtles` is a fast, single-build mutant-schemata mutation-testing CLI runner (`turtles` and `cargo turtles`) for stable Rust workspaces across Linux, macOS, and Windows.
It rewrites a symlink-safe scratch copy of the target workspace once, records per-test cross-crate reach via a `std`-only injected runtime, and scores mutants in parallel with a sound persistent verdict cache.
Stack: stable Rust (`1.100.1`, MSRV `1.89.0`), zero C/C++ `-sys` crates, zero external runtime binaries, zero network ports.
Layout: `crates/`, `tests/`, `scripts/`, `refs/`, `.andromeda/`.
Modules: `turtles-runtime`, `turtles-model`, `turtles-rewrite`, `turtles-exec`, `turtles-report`, `turtles-cli` (details in `.andromeda/harness/docs/modules.md`).
<!-- GENERATED:setup:project end -->

<!-- GENERATED:setup:commands start -->
## Commands
- Build: `cargo build --workspace`
- Test: `cargo test --workspace`
- Format: `cargo fmt --all`
- Lint: `cargo clippy --workspace --all-targets -- -D warnings`
- Typecheck: `cargo check --workspace --all-targets`
- Harness: `scripts/agent-run.sh boot|run|status|cleanup|logs` (`scripts/agent-run.ps1` on Windows)
<!-- GENERATED:setup:commands end -->

<!-- GENERATED:setup:invariants start -->
## Critical Invariants
- Preserve acyclic 6-crate DAG (`runtime` <- `model` <- `rewrite`/`exec`/`report` <- `cli`); `turtles-runtime` stays strictly `std`-only with zero runtime dependencies.
- Never mutate target repositories; confine all scratch, cache, output, and IPC writes with no-follow symlink checks (`O_NOFOLLOW`/reparse) — never `Path::canonicalize()`.
- Enforce fail-closed input validation (`#[serde(deny_unknown_fields)]`, no `#[serde(flatten)]`, `Read::take(LIMIT+1)` byte caps, 128-level AST/JSON depth caps) and exit precedence `1 > 4 > 5 > 2 > 3 > 0`.
- Keep `unsafe_code = "forbid"` workspace-wide; ban raw `Command::spawn`, raw `fs::rename`, `TempPath::from_path`, and runtime network I/O or remote schema fetches.
- Default `exclude_flaky = false` (baseline failure aborts exit `4`); record zero-reach sites natively as `no_coverage` (exit `2`), never silently drop skipped sites.
- Never cache transient `timeout` or `declined` verdicts; frame all BLAKE3 cache and equivalent keys with lengths and persist atomically via `NamedTempFile::persist()` under `.lock`.
- Keep `stdout` strictly reserved for CLI/machine output; emit zero stdout from `turtles-runtime`/`turtles-exec` and scrub ANSI/OSC, ambient secrets, and host paths upstream before stderr/diagnostics.
- Reap child process trees via OS process groups / Job Objects before waiting; propagate `SIGINT`/`SIGTERM` cleanly and exclude `chaos-failpoints` from default/release builds.
<!-- GENERATED:setup:invariants end -->

<!-- GENERATED:setup:pointer-table start -->
## Where to Look
| Topic | Location |
|---|---|
| Session handoff | `.andromeda/handoff.md` |
| Master route | `.andromeda/master-route.md` |
| Project config | `.andromeda/harness/project.toml` |
| Domain rules (Tier 2) | `.andromeda/harness/rules/` |
| Reference docs (Tier 3) | `.andromeda/harness/docs/` |
| Specialist summaries | `.andromeda/harness/docs/{security,tests,obs,design,a11y}-summary.md` |
| Code reviewer prompt | `.andromeda/harness/prompts/code-reviewer.md` |
| Code graph | `scripts/code-graph.py` |
<!-- GENERATED:setup:pointer-table end -->

<!-- USER:product-learnings start -->
## Product Learnings
- Product-specific invariants discovered during delivery belong here (keep <= 10 bullets, <= 160 chars each).
<!-- USER:product-learnings end -->
