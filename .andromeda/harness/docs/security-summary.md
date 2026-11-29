# Security Summary — turtles (Minimal Tier)

- **Tier & Surface:** Minimal (0) tier; local-only single-binary Rust CLI, zero network ports, zero runtime network I/O, zero runtime auth/secrets/PII.
- **Five Local Trust Boundaries:**
  1. Config & env (`.turtles.toml` <= 256 KiB, `equivalents.toml` <= 4 MiB, override ambient `CARGO_TARGET_DIR` into scratch).
  2. CLI & stdin (`--in-diff` pure-Rust parser <= 16 MiB, reject `ParentDir`/`RootDir`/`Prefix`, zero external `git` binary).
  3. IPC (`TURTLES_MUTANT_ID` fail-closed; `TURTLES_REACH_OUT` baseline-only, `0600` in `0700` dir, no-follow; 0 stdout).
  4. Deserialization & cache (64 KiB NDJSON line, 64 MiB cache shard/`report.json`, 128 MiB `outcomes.jsonl`, 128-level JSON depth, `#[serde(deny_unknown_fields)]`, no `#[serde(flatten)]`, framed BLAKE3, atomic `NamedTempFile::persist()` under `.lock`, no transient caching).
  5. Target workspace & child processes (`symlink_metadata()` + `O_NOFOLLOW`/reparse, never `Path::canonicalize()`, AST pre-scan 128 depth/unary caps, `process-wrap` group/JobObject kill-before-reap, `SIGINT`/`SIGTERM` cancellation).
- **6 Bootstrap Phases (ordered):** `input-validation-library-install` -> `dep-audit-tooling-install` -> `secret-management-init` -> `secret-scanning-ci-gate` -> `error-sanitization-wire` -> `dep-security-ci-gate`.
- **Supply Chain & CI:** `permissions: {}` top-level, 40-char SHA-pinned Actions, `cargo-deny`/`cargo-audit`/`cargo-shear`/`cargo-vet`/`zizmor --pedantic`/`gitleaks`, zero `CARGO_REGISTRY_TOKEN`, protected `release` Environment OIDC + `cargo-dist` attestations.
- **Operator Warning:** Target `build.rs`, proc-macros, and test binaries execute with user OS privileges; untrusted repos require external sandboxing.
