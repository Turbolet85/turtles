# Modules — turtles (6-Crate Acyclic DAG)

| Crate | Layer | Dependencies | Responsibility |
|---|---|---|---|
| `turtles-runtime` | L0 (injected) | `std` only (0 runtime deps; `loom` dev-only) | Runtime mutant switch (`TURTLES_MUTANT_ID`) and lock-free `AtomicU64` reach bitset writer (`TURTLES_REACH_OUT`, baseline-only, 0 stdout) |
| `turtles-model` | L1 (domain) | `serde`, `toml`, `serde_json`, `blake3`, `thiserror`, optional `schemars` | Core types, `.turtles.toml` config, `.turtles/equivalents.toml` ledger, verdict/skip/exit enums, framed BLAKE3 keys, strict boundary validators |
| `turtles-rewrite` | L2 (rewrite) | `turtles-model`, `syn`, `proc-macro2`, `cargo_metadata` | Workspace graph analysis, symlink-safe scratch mirroring, line-preserving span-spliced mutant schemata rewriting, skip accounting, pure-Rust unified diff parser |
| `turtles-exec` | L2 (exec) | `turtles-model`, `crossbeam-channel`, `process-wrap`, `wait-timeout`, `tempfile` | Iterative single-build unviable pruning, baseline & reach capture, fastest-first process-per-mutant scheduling, OS process-group/JobObject reaping, locked sharded NDJSON verdict cache |
| `turtles-report` | L2 (report) | `turtles-model`, `serde_json`, `tempfile` | Native `report.json` / streaming `outcomes.jsonl`, offline Draft 2020-12 v2.0 exporter, `cargo-mutants` diff exporter, fail-closed shard merger |
| `turtles-cli` | L3 (binaries) | All domain crates, `clap`, `anyhow`, `tracing*`, `opentelemetry*`, `anstyle-parse` | Dual `turtles` / `cargo-turtles` binaries, CLI parsing, local-only single-writer `diagnostics.jsonl` observability, upstream scrubbing, signal cancellation |

DAG rule: strictly `turtles-runtime` <- `turtles-model` <- (`turtles-rewrite`, `turtles-exec`, `turtles-report`) <- `turtles-cli` (no sideways edges among L2 crates).
