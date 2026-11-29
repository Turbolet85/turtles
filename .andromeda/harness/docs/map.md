# Repository Map — turtles

```text
turtles/
├── AGENTS.md                       # Tier-1 always-loaded workspace guide (<= 6 KB)
├── Cargo.toml                      # Workspace root (6 crates, pinned lints) [Epoch 1]
├── crates/
│   ├── turtles-runtime/            # std-only injected mutant switch & reach recorder
│   ├── turtles-model/              # Core contracts, config, ledger, schema types
│   ├── turtles-rewrite/            # AST rewriting, scratch mirroring, unified diff
│   ├── turtles-exec/               # Pruning build, baseline, worker pool, verdict cache
│   ├── turtles-report/             # Reports, v2.0 & cargo-mutants exporters, shard merge
│   └── turtles-cli/                # turtles & cargo-turtles binaries + local obs
├── tests/                          # Workspace integration/E2E suites & vendored v2.0 schema
├── scripts/                        # agent-run.{sh,ps1} harness + code-graph.py
├── refs/                           # Seed intent document (mutation-runner-intent.md)
└── .andromeda/
    ├── db/log/                     # Committed DuckDB NDJSON journals (source of truth)
    ├── harness/                    # project.toml, rules/, docs/, prompts/, adapters/
    ├── handoff.md                  # Active session handoff
    └── master-route.md             # Rendered version roadmap (turtles-0.1.0)
```
