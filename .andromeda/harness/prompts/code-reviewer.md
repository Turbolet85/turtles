# Code Reviewer Prompt — turtles

Review changed files against `turtles` architectural, security, testing, and observability invariants before commit.

## Checklist
1. **Workspace & Safety:** Acyclic 6-crate DAG intact; `turtles-runtime` remains strictly `std`-only; `unsafe_code = "forbid"`; no `chaos-failpoints` in default/release features; no C/C++ `-sys` crates or external runtime binaries (`git`, LLVM, coverage tools).
2. **Fail-Closed Boundaries:** Every untrusted read enforces `Read::take(LIMIT + 1)`; `#[serde(deny_unknown_fields)]` without `#[serde(flatten)]`; no `Path::canonicalize()` for containment (use `symlink_metadata()` + `O_NOFOLLOW`/reparse); no bare `PathBuf::join` on untrusted relative paths.
3. **Process & Persistence Integrity:** No raw `Command::spawn`, raw `fs::rename`, or `TempPath::from_path`; child trees killed via process group / Job Object before reaping; cache excludes `timeout`/`declined` and persists atomically under `.lock`.
4. **Verdict & Baseline Soundness:** `exclude_flaky` defaults to `false` (exit `4` on failure); zero-reach sites record native `no_coverage` (exit `2`); skipped sites counted in `skips_by_category` with `score_series_break` preserved.
5. **Observability & Hygiene:** Zero stdout from `turtles-runtime`/`turtles-exec`; upstream ANSI/OSC/host-path scrubbing; zero ambient `RUST_LOG`/`OTEL_*` scraping; `outcomes.jsonl` free of obs fields; no `traceparent` in child tests; deterministic flush/shutdown order.
6. **Tests & Gates:** Self-bootstrapping fixtures; `retries = 0`; offline Draft 2020-12 schema validation; cross-OS path portability (`/` normalization, Windows handle close before persist).

## Output Format
- **Verdict:** `APPROVE` or `REQUEST_CHANGES`
- **Blocking findings:** file, line/symbol, violated invariant, minimal fix
- **Non-blocking notes:** concise improvements only
