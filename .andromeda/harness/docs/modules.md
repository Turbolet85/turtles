# Modules — turtles (6-Crate Acyclic DAG)

| Crate | Layer | Dependencies | Responsibility |
|---|---|---|---|
| `turtles-runtime` | L0 (injected) | `std` only (0 runtime deps; `loom` dev-only) | Runtime mutant switch (`TURTLES_MUTANT_ID`) and lock-free `AtomicU64` reach bitset writer (`TURTLES_REACH_OUT`, baseline-only, 0 stdout) |
| `turtles-model` | L1 (domain) | `serde`, `toml`, `serde_json`, `blake3`, `thiserror`, optional `schemars` | Core types, `.turtles.toml` config, `.turtles/equivalents.toml` ledger, verdict/skip/exit enums, framed BLAKE3 keys, strict boundary validators & confined path helpers |
| `turtles-rewrite` | L2 (rewrite) | `turtles-model`, `syn` (Chunk 4+), `proc-macro2` | Line-preserving confined source loading & span-spliced mutant schemata rewriting, skip accounting, pure-Rust unified diff parser |
| `turtles-exec` | L2 (exec) | `turtles-model`, `cargo_metadata`, `crossbeam-channel`, `process-wrap`, `wait-timeout`, `tempfile`, `toml`, `blake3` | Target Cargo workspace graph discovery, symlink-safe scratch mirroring (`workspace/`, `siblings/<slug>/`), iterative single-build pruning, baseline & reach capture, scheduling, OS process-group/JobObject reaping, locked sharded NDJSON verdict cache |
| `turtles-report` | L2 (report) | `turtles-model`, `serde_json`, `tempfile`, `thiserror`, `opentelemetry`, `tracing` | Confined atomic `report.json` / streaming `outcomes.jsonl` writers, offline Draft 2020-12 v2.0 exporter, `cargo-mutants` diff exporter, fail-closed shard merger |
| `turtles-cli` | L3 (binaries) | All domain crates, `clap`, `anyhow`, `tracing*`, `opentelemetry*` | Dual `turtles` / `cargo-turtles` binaries, CLI parsing, local-only single-writer `diagnostics.jsonl` observability, upstream scrubbing (via `turtles-model`), signal cancellation |

DAG rule: strictly `turtles-runtime` <- `turtles-model` <- (`turtles-rewrite`, `turtles-exec`, `turtles-report`) <- `turtles-cli` (no sideways edges among L2 crates).
