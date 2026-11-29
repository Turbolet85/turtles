---
description: Host platform conventions for deterministic tool execution
---

# Host Platform Rules

- Use LF line endings (`\n`) and UTF-8 without BOM across all tracked source and markdown files.
- Invoke Andromeda Python tools with `python3` and pass multiline payloads via `--*-file` or stdin (`-`).
- Prefer POSIX shell invocations (`bash`) and verify executable scripts carry mode `0755`.

## Session Additions
