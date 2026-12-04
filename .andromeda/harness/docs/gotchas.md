# Gotchas — turtles

- **All-or-nothing single build:** One type-incompatible mutant breaks compilation for the built scratch package set (whole workspace, or only the scoped `-p`/`-f` packages while skipping unrelated siblings); compiler errors must map accurately back to mutant IDs and prune within bounded rounds (failing closed on unattributable errors or cap overflow).
- **Line preservation:** Any newline shift during span-splicing breaks `line!()`, `file!()`, and snapshot tests on the unmutated baseline — splice strictly by `proc_macro2` spans without shifting lines.
- **Baseline flake policy:** `exclude_flaky` defaults to `false` (exit `4` on any baseline failure). Never auto-exclude failing baseline tests unless explicitly requested, and never exclude tests that fail twice.
- **Native `no_coverage` vs `missed`:** Zero-reach sites MUST be recorded as `no_coverage` (not `missed`) in native `report.json` / `outcomes.jsonl` and v2.0 exports; only the `cargo-mutants` adapter maps them to `MissedMutant`.
- **Windows file handles:** Close all open file handles before `NamedTempFile::persist()` on Windows or atomic swaps fail with sharing violations.
- **No `Path::canonicalize()` for security:** Canonicalize-then-open is a TOCTOU race; always walk components with `symlink_metadata()` and open with `O_NOFOLLOW` / Windows reparse checks.
- **No external `git` binary:** `--in-diff` unified-diff parsing and stray-file-immune cache input fingerprinting MUST stay pure Rust so runs work with `git` absent from `PATH`.
- **No ambient telemetry leaks:** Ignore `RUST_LOG` and `OTEL_*`, strip `RUST_BACKTRACE`/`RUST_LIB_BACKTRACE` and never inject `traceparent` in child test processes, and keep `outcomes.jsonl` untouched by obs fields.
