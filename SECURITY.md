# Security Policy & Trust Boundaries

## Trust Boundaries & Operator Security Warning

> **IMPORTANT:** Running `turtles` against a target Rust workspace compiles and executes that target workspace's `build.rs` build scripts, procedural macros (`proc-macros`), and compiled test binaries **with the invoking user's OS privileges**. Although `turtles` never mutates `build.rs` or proc-macros and isolates mutations inside a symlink-safe scratch copy, compiling and testing untrusted Rust code can execute arbitrary code. **Untrusted repositories MUST be executed inside an external sandbox** (such as an unprivileged container, microVM, or ephemeral CI runner).

`turtles` performs **zero runtime network I/O**, emits **zero telemetry egress**, and reads or stores **zero runtime credentials**. All execution, caching, reporting, and diagnostic logging stay strictly local.

## Local Trust Boundaries

`turtles` enforces five local trust boundaries fail-closed with deterministic exit codes (`1 > 4 > 5 > 2 > 3 > 0`) and `#![forbid(unsafe_code)]` workspace-wide:

1. **Configuration & Environment Boundary:**
   - `.turtles.toml` is capped at `256 KiB` via `Read::take(LIMIT + 1)` before parsing and deserialized with `#[serde(deny_unknown_fields)]` (no `#[serde(flatten)]`); `scratch_reuse` defaults to `true` and may be set to `false` in config or overridden via `--no-scratch-reuse`.
   - Ambient `RUST_LOG` and `OTEL_*` variables are ignored; service identity is bound at compile time.
   - `TURTLES_MUTANT_ID` fails closed on malformed, negative, or out-of-range values.
2. **CLI & Stdin Diff Boundary:**
   - `--in-diff` reads at most `16 MiB` using a pure-Rust unified-diff parser (never invoking `git`).
   - Untrusted relative paths reject `ParentDir` (`..`), `RootDir`, and Windows `Prefix` components before path resolution.
   - Diagnostic output strips ANSI/OSC/C0/C1 control sequences, caps echoed fragments at `256` bytes, scrubs external host paths, suppresses default backtraces, and never dumps ambient environment variables or secrets.
3. **Local IPC Boundary:**
   - `turtles-runtime` is `std`-only with zero runtime dependencies and emits zero bytes to `stdout`.
   - `TURTLES_REACH_OUT` is ignored whenever `TURTLES_MUTANT_ID != 0`.
   - Runtime IPC errors flush a fixed non-echoing `turtles-runtime:` line to `stderr` and terminate via `std::process::exit(101)`, classified by the runner as an IPC failure (exit `1`), never a mutant kill.
4. **Deserialization & Persistent Cache Boundary:**
   - Pre-parse byte caps enforce `4 MiB` on `equivalents.toml`/`.rs`/exporter source files, `16 MiB` on reach files and warm-cache v8 snapshots (`WARM_INDEX_SCHEMA_VERSION = 8`), `64 KiB` on cache NDJSON lines and chunked `outcomes.jsonl` v4 lines (`OUTCOME_SCHEMA_VERSION = 4`), `64 MiB` on cache shards and `report.json`, and `128 MiB` on `outcomes.jsonl`, with a `128`-level JSON/AST nesting cap and explicit interned test-table/index/anti-amplification bounds (`65_536` table entries, `16 MiB` table bytes, `65_536` reaching indices per mutant, `4_000_000` expanded reaching references / `512 MiB` expanded bytes).
   - BLAKE3 cache and equivalent keys are length-framed across all inputs; transient `timeout` and `declined` verdicts are never cached. Unsharded passing-baseline runs with uncached `timeout` mutants may persist partial warm-cache v8 snapshots (`WARM_INDEX_SCHEMA_VERSION = 8`) marking timeout mutants `uncached_transient: true` and enforcing fail-closed `#[serde(deny_unknown_fields)]` bounds on additive `compiled_scratch` metadata (`4_096` max binaries, single-segment `turtles-scratch-*` subdir, `target/`-prefixed binary paths, workspace-confined `member_dir_rel`, and complete reaching-test coverage), while keeping `.ndjson` verdict shards strictly free of `timeout` and `declined` entries.
   - Cache compactions, ledgers, and reports persist atomically via `NamedTempFile::persist()` under confined `.lock` sidecars (raw `std::fs::rename` is forbidden).
5. **Target Workspace & Child Process Isolation Boundary:**
   - Target repositories are never mutated; all scratch, cache, output, and IPC paths are confined with component-by-component `symlink_metadata()` checks and `O_NOFOLLOW` / Windows reparse-point checks (`Path::canonicalize()` is forbidden).
   - Scratch directories use `0700` permissions on Unix (user-only ACLs on Windows) and override ambient `CARGO_TARGET_DIR`. Default-on reusable scratch pools live strictly inside the workspace-confined `<cache_dir>/scratch-pool` directory (zero home-directory state leakage, gitignored via `<cache_dir>/.gitignore`, custom `--cache-dir` excluded from mirroring), enforce a bounded `8 GiB` lock-safe no-follow LRU eviction cap without unlinking held `.lock` files, and validate `slot-<hash16>.sync-index.json` with a `16 MiB` / `250_000`-entry / `128`-level depth cap, `#[serde(deny_unknown_fields)]`, no-follow `symlink_metadata()` checks, and a 2-second racy-mtime safety window; pass `--no-scratch-reuse` or set `scratch_reuse = false` for isolated ephemeral clean-room scratch runs.
   - Partial warm-cache compiled-scratch binary reuse requires holding the exclusive `0700`/user-ACL `slot-<hash16>.lock` across verification and execution, matching `compiled_scope_key` in `Ready` `slot-<hash16>.state.json`, component-by-component no-follow directory checks, `open_confined_readonly` (`O_NOFOLLOW`/reparse regular-file) opens, exact `byte_len`, and streaming length-framed BLAKE3 (`turtles:compiled-test-binary:v1`) verification for every required test binary. Any size or digest mismatch records `confinement_rejected`, emits a host-scrubbed `WARN`, atomically invalidates the compromised slot to `preparing` while holding the lock, and falls back to a clean rebuild without executing the tampered binary; symlink/reparse or permission violations fail closed (exit `1`).
   - Parallel workers (`jobs > 1`) receive confined per-worker temporary directories (`TMPDIR`/`TEMP`/`TMP`) protected by `0700` permissions and `O_NOFOLLOW` verification under a short Unix root (`<= 48` bytes per worker slot to preserve `AF_UNIX` `SUN_LEN` headroom) or user-only Windows ACLs and reparse checks, with immediate post-reap cleanup between executions and on drop.
   - Child processes launch through `process-wrap` into OS process groups (Unix) or Job Objects with `KILL_ON_JOB_CLOSE` (Windows) and are reaped before waiting (raw `Command::spawn` is forbidden).

## Release Integrity & Verification

### Separated Least-Privilege Workflows

All GitHub Actions workflows (`.github/workflows/ci.yml`, `stand-parity.yml`, `release-plz.yml`, and `release.yml`) enforce:

- Top-level `permissions: {}` with minimal job-scoped permissions and explanatory comments on every write scope.
- Full 40-character commit SHA pins on every `uses:` Action reference and `persist-credentials: false` on every `actions/checkout`.
- Zero static `CARGO_REGISTRY_TOKEN` secrets and zero `pull_request` triggers on release workflows.
- Hermetic release builds (no build cache restoration in `release-plz.yml` or `release.yml`) and pre-publish security gates (`cargo fmt`, `cargo clippy`, `cargo deny`, `cargo audit`, `cargo vet --locked`, `cargo shear`, `gitleaks`, `zizmor --pedantic`, offline `cargo package`, `cargo dist plan`, and canonical `cargo-binstall` URL checks).
- Strict `environment: release` reviewer protection on all jobs requesting `id-token: write` or `attestations: write`, preceded in `release.yml` by a dedicated read-only `verify-checksums` (`permissions: { contents: read }`) stage that validates all four cross-OS archives, dual-binary layouts, and `SHA256SUMS.txt` before entering `environment: release`.
- Unconditional (`if: always()`) 30-day sanitized failure diagnostic uploads and `if: failure()` step summaries across all four jobs of `release.yml` (with zero ambient env dumps and explicit `actions/download-artifact` payload filters so diagnostic artifacts never enter release asset staging).
- Workspace Cargo publication cooldown (`global-min-publish-age = "7 days"` in `.cargo/config.toml`).

### OIDC Trusted Publishing & One-Time v0.1.0 Bootstrap (RFC 3691)

Crates.io publishing uses GitHub Actions OIDC Trusted Publishing (`release-plz` v0.4.3 in `.github/workflows/release-plz.yml`), locked exclusively to the reviewer-protected `release` Environment with zero long-lived `CARGO_REGISTRY_TOKEN` secrets.

Because crates.io Trusted Publishing (RFC 3691) requires each crate to exist on crates.io before binding an OIDC publisher policy, the initial `v0.1.0` publication follows a one-time human-executed bootstrap outside git and outside CI:

1. A maintainer creates a narrow-scope (`publish-new` / `publish-update`), short-lived crates.io token locally (never committed to git or stored in GitHub Actions secrets).
2. The maintainer publishes the 5 publishable crates in topological DAG order (`turtles-model`, `turtles-rewrite`, `turtles-exec`, `turtles-report`, `turtles-cli`); `turtles-runtime` stays `publish = false` and is source-bundled.
3. Immediately after initial upload, the maintainer configures crates.io Trusted Publishing on each of the 5 crates bound strictly to repository `Turbolet85/turtles`, workflow `release-plz.yml`, and environment `release`.
4. The maintainer immediately revokes the one-time bootstrap token. All subsequent releases execute strictly via OIDC Trusted Publishing.

### Zero-PAT Tag Release Dispatch

Because GitHub Actions suppresses `push: tags:` workflow triggers for tags pushed with `GITHUB_TOKEN`, maintainers trigger `.github/workflows/release.yml` via `workflow_dispatch` with the SemVer `tag` input (for example `v0.1.5`) — or push an annotated SemVer tag directly — without creating or storing any Personal Access Token (PAT) and **without requiring crates.io OIDC bootstrap first**.

`.github/workflows/release.yml` supports three explicit `workflow_dispatch` modes validated fail-closed via `env:`:

- **Dry-run verification** (`dry_run: true` or empty `tag`): runs `pre-publish-gate`, cross-OS `build-archives` (with native dual-binary `--version` smoke parity), and read-only `verify-checksums` (`SHA256SUMS.txt` + `release-checksums.json`) without entering `environment: release` or requesting write/OIDC/attestation permissions.
- **Draft release** (`tag: vX.Y.Z`, `draft: true`, `dry_run: false`): attests release artifacts under `environment: release` and creates a GitHub Release with `--draft`.
- **Published release** (SemVer tag push or `tag: vX.Y.Z`, `dry_run: false`, `draft: false`): attests release artifacts under `environment: release` and publishes the GitHub Release directly.

### Verifying Prebuilt Release Artifacts

Prebuilt binaries are published exclusively on GitHub Releases (`https://github.com/Turbolet85/turtles/releases`) with canonical `cargo-binstall` URLs and zero third-party mirrors.

Verify archive integrity with `SHA256SUMS.txt` and GitHub Artifact Attestations before running any downloaded binary:

```bash
# 1. Verify SHA-256 digest (Linux)
sha256sum --ignore-missing -c SHA256SUMS.txt

# 1b. Verify SHA-256 digest (macOS)
shasum -a 256 --ignore-missing -c SHA256SUMS.txt

# 2. Verify SLSA / GitHub Artifact Attestation provenance
gh attestation verify turtles-cli-x86_64-unknown-linux-gnu.tar.xz --repo Turbolet85/turtles
gh attestation verify SHA256SUMS.txt --repo Turbolet85/turtles
```

On Windows (PowerShell):

```powershell
Get-FileHash -Algorithm SHA256 .\turtles-cli-x86_64-pc-windows-msvc.zip
gh attestation verify turtles-cli-x86_64-pc-windows-msvc.zip --repo Turbolet85/turtles
```

## Reporting a Vulnerability & CVE Response SLAs

Please report suspected security vulnerabilities privately via GitHub Security Advisories:

- `https://github.com/Turbolet85/turtles/security/advisories/new`

Do not open public GitHub issues for unpatched security vulnerabilities.

### Response & Remediation SLAs

| Severity | Initial Acknowledgment & Triage | Target Remediation Window |
|---|---|---|
| **Critical** | Within **24 hours** | Immediate containment & patch release |
| **High** | Within **72 hours** | Prioritized patch release |
| **Medium** | Within **7 days** | Scheduled security patch release |

### Credential & Release Incident Response

If a release credential, workflow pin, or published artifact is suspected compromised:

1. **Contain immediately:** Revoke any active tokens, freeze the GitHub `release` Environment, and disable affected release workflows.
2. **Yank affected packages:** Run `cargo yank --version <X.Y.Z>` for any affected crate versions on crates.io and mark compromised GitHub Releases accordingly.
3. **Audit & publish advisory:** Inspect workflow logs, OIDC claims, `SHA256SUMS.txt`, and attestations; publish a GitHub Security Advisory detailing impacted versions and verification steps.
4. **Rebuild & re-attest:** After remediation and full `zizmor --pedantic` / static gate verification, cut a clean patch release with fresh checksums and GitHub Artifact Attestations.
