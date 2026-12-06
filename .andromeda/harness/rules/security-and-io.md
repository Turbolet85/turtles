---
description: Security boundaries, fail-closed parsing, no-follow path containment, process isolation, and CI supply-chain rules.
paths:
  - crates/**/*.rs
  - .github/workflows/**
---
# Security, I/O & Supply-Chain Rules

## 1. Local Trust Boundaries & Pre-Parse Caps
- Apply `Read::take(LIMIT + 1)` fail-closed caps before parsing: `256 KiB` `.turtles.toml`, `4 MiB` `equivalents.toml` / `.rs` / exporter source, `16 MiB` unified diff / reach files, `64 KiB` NDJSON line, `64 MiB` cache shard / `report.json`, `128 MiB` `outcomes.jsonl`.
- Enforce `#[serde(deny_unknown_fields)]` everywhere without `#[serde(flatten)]`; preserve 128-level JSON nesting limit and AST pre-scan bounds (`128` delimiter depth / consecutive unary ops).
- Reject `ParentDir`, `RootDir`, and `Prefix` components in untrusted diff paths and exporter file paths; never use bare `PathBuf::join` on untrusted relative paths.

## 2. TOCTOU-Safe Containment & Persistence
- Never use `Path::canonicalize()`; walk via `symlink_metadata()` + `O_NOFOLLOW` (`raw_os_error()==Some(ELOOP)` 40/62 in `turtles-model/src/path.rs`, zero unsafe) / Windows reparse checks; use `create_confined_dir_all` & `open_confined_truncate_writable`.
- Create `0700` scratch dirs (user-only Windows ACLs), override `CARGO_TARGET_DIR`, inspect raw `Cargo.toml` before `cargo_metadata`, mirror symlink-free `../sibling` deps into `<scratch>/siblings/<slug>/` via no-follow copy, & exclude `.turtles/cache` only.
- Persist cache compactions, ledgers, and reports atomically via `NamedTempFile::persist()` (close handles first on Windows) under persistent `.lock` sidecars; ban raw `fs::rename` and deprecated `TempPath::from_path`.

## 3. Process Isolation, IPC & Diagnostics
- Ban raw `Command::spawn`; launch child processes via `process-wrap` with process-group (Unix) / Job Object `KILL_ON_JOB_CLOSE` (Windows) isolation and always kill groups before reaping.
- Fail closed on bad `TURTLES_MUTANT_ID` (non-echoing `turtles-runtime:` stderr + uncatchable `exit(101)`, zero SIGABRT — runner classifies as IPC exit 1, never kill); ignore `TURTLES_REACH_OUT` when ID != 0; 0 stdout from `turtles-runtime`/`turtles-exec`.
- Scrub ANSI/OSC/C0/C1 control sequences, cap diagnostic echoes at 256 bytes, normalize paths to workspace-relative POSIX `/`, and never dump ambient environment variables or secrets.

## 4. CI & Release Supply Chain
- Every workflow sets top-level `permissions: {}` and pins Actions by full 40-char commit SHA.
- Zero runtime network I/O, zero remote JSON Schema fetches, zero static `CARGO_REGISTRY_TOKEN`; OIDC `id-token: write` scoped strictly to protected `release` Environment and `vX.Y.Z` tag attestation.

## Session Additions
- Root `deny.toml` uses cargo-deny v2 schema (no `vulnerability` key, `wrappers = ["blake3", "generator"]` on `cc`) and runs as `cargo deny --locked check`.
- Pass --offline (never --locked) to scratch cargo test --no-run after inject_runtime so Cargo updates the scratch lockfile offline without mutating target repos; fail closed exit 1 on zero-diagnostic non-zero builds or unattributable errors.
- When executing compiled test binaries directly in scratch, inject CARGO_MANIFEST_DIR, CARGO_PKG_NAME, and CARGO alongside ChildIpcEnv with current_dir on the confined member scratch dir and explicit MAX_BUILD_STDOUT_BYTES/MAX_BUILD_STDERR_BYTES caps.
