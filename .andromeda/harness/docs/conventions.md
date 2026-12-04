# Conventions — turtles

- **Dual CLI Entrypoint:** Ship both `turtles` and `cargo-turtles` binaries (`argv[1] == "turtles"` stripped cleanly for `cargo turtles`) across `run`, `equivalent mark/prune`, and `merge` (`--output`/`--output-dir`), capping `--shard k/N` at `MAX_SHARDS`.
- **Stream Ownership:** `stdout` stays empty by default on `run`/`merge` unless `--format human|json` is passed (rendered reports strip ANSI/OSC); human/sanitized diagnostics go to `stderr`; `turtles-runtime` and `turtles-exec` emit zero stdout.
- **Exit-Code Precedence:** Strictly `1` (internal/config/prune/merge error) > `4` (baseline failed) > `5` (declined/cap) > `2` (missed or `no_coverage` mutants) > `3` (timeout with zero missed/`no_coverage`) > `0` (clean pass).
- **Path Normalization:** Normalize all serialized artifact paths to workspace-relative POSIX `/` separators across Linux, macOS, and Windows.
- **Identifiers & Hashing:** Canonical test keys and 64-hex length-framed BLAKE3 AST fingerprints; `marked_at` timestamps use quoted RFC 3339 UTC.
- **Error Separation:** Domain crates expose typed `thiserror` enums; `turtles-cli` wraps with `anyhow` without default backtraces; `turtles-runtime` uses `std` only.
- **Git & Store Hygiene:** Commit DuckDB journals under `.andromeda/db/log/`; never ignore `.andromeda/db/` or `AGENTS.md`; keep `.andromeda/db/records.duckdb` ignored.
