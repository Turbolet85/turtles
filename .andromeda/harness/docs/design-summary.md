# Design Summary — turtles (No UI Surface)

- **Surface:** `none observed` — `turtles` is a standalone CLI-only tool (`turtles` and `cargo turtles`) with zero web, desktop, TUI, or graphical UI surfaces.
- **Scope:** Visual design system and layout template rules are `N/A — no UI surface in this project`.
- **CLI Surface Rules:** Plain-text, pipe-safe, ANSI/OSC-sanitized stderr diagnostics and deterministic machine-readable JSON/JSONL outputs governed by `architecture` and `security-plan`.
