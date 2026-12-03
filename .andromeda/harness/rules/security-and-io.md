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
- Never use `Path::canonicalize()` for security checks; walk components with `symlink_metadata()` and open with std-only `O_NOFOLLOW` / Windows reparse-point checks.
- Create scratch directories with `0700` (user-only ACLs on Windows) and override ambient `CARGO_TARGET_DIR` into scratch; verify `../sibling` path deps are symlink-free.
- Persist cache compactions, ledgers, and reports atomically via `NamedTempFile::persist()` (close handles first on Windows) under persistent `.lock` sidecars; ban raw `fs::rename` and deprecated `TempPath::from_path`.

## 3. Process Isolation, IPC & Diagnostics
- Ban raw `Command::spawn`; launch child processes via `process-wrap` with process-group (Unix) / Job Object `KILL_ON_JOB_CLOSE` (Windows) isolation and always kill groups before reaping.
- Fail closed on malformed/negative/out-of-range `TURTLES_MUTANT_ID`; ignore `TURTLES_REACH_OUT` whenever mutant ID != 0; never emit stdout from `turtles-runtime` or `turtles-exec`.
- Scrub ANSI/OSC/C0/C1 control sequences, cap diagnostic echoes at 256 bytes, normalize paths to workspace-relative POSIX `/`, and never dump ambient environment variables or secrets.

## 4. CI & Release Supply Chain
- Every workflow sets top-level `permissions: {}` and pins Actions by full 40-char commit SHA.
- Zero runtime network I/O, zero remote JSON Schema fetches, zero static `CARGO_REGISTRY_TOKEN`; OIDC `id-token: write` scoped strictly to protected `release` Environment and `vX.Y.Z` tag attestation.

## Session Additions
- On stable Rust (<io_error_more), detect O_NOFOLLOW symlink opens in turtles-model/src/path.rs via raw_os_error() == Some(ELOOP) (40 Linux, 62 macOS) with zero unsafe.
- Root deny.toml uses cargo-deny v2 schema (no vulnerability key, wrappers = ["blake3"] on cc) and runs as cargo deny --locked check; turtles-model provides TOCTOU-safe create_confined_dir_all and open_confined_truncate_writable.
- Inspect raw root/member Cargo.toml before cargo_metadata, mirror ../sibling path deps into <scratch>/siblings/<slug>/ via confined no-follow copy (zero canonicalize()), and exclude .turtles/cache specifically (not all .turtles/).
- turtles-runtime fail_closed flushes a fixed non-echoing turtles-runtime: stderr line and calls std::process::exit(101) (uncatchable, zero SIGABRT); runner MUST classify turtles-runtime: + exit 101 as IPC error (exit 1), never a mutant kill.
- Pass --offline (never --locked) to scratch cargo test --no-run after inject_runtime so Cargo updates the scratch lockfile offline without mutating target repos; fail closed exit 1 on zero-diagnostic non-zero builds or unattributable errors.
- When executing compiled test binaries directly in scratch, inject CARGO_MANIFEST_DIR, CARGO_PKG_NAME, and CARGO alongside ChildIpcEnv with current_dir on the confined member scratch dir and explicit MAX_BUILD_STDOUT_BYTES/MAX_BUILD_STDERR_BYTES caps.
