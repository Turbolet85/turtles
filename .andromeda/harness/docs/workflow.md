# Workflow — turtles (Andromeda v4)

- **Source of truth:** Specification masters (`architecture`, `security-plan`, `design-system`, `layout-templates`, `test-plan`, `obs-plan`, `a11y-plan`), version roadmaps (`ver:turtles-0.1.0`, `ver:turtles-0.1.5`, `ver:turtles-0.2.0`), and capability ledger live in DuckDB (`.andromeda/db/log/*.ndjson`).
- **Chunk lifecycle:** `/andromeda-new-session` (orient) -> `/andromeda-phase` (research, claim capabilities, concretize acceptance, plan) -> `/andromeda-implement` (TDD implementation + local gates) -> `/andromeda-wrap-session` (light gate, flip verified capabilities, commit, handoff).
- **Read-only specs during delivery:** Implementation chunks never edit the 7 specification masters directly; record discovered gaps as residuals or escalate via `/andromeda-adapt`.
- **Verification discipline:** Every claimed capability requires a real, passing test `ref` (zero `retries`, zero skipped tests, zero mocked local stores/IPC) before `matrix.py flip` marks it `verified`.
- **Harness maintenance:** Routine harness updates run 0-token via `setup.py apply --mode upgrade`; preserve `USER:product-learnings` in `AGENTS.md` and `## Session Additions` in Tier-2 rules.
