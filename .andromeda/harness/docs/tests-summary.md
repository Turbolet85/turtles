# Test Summary — turtles (Comprehensive Tier)

- **Tier & Surfaces:** Comprehensive (2) 6-layer pyramid (Unit, Integration, E2E, Property-based, Perf/Load, Chaos/Fault) across 3 surfaces (`cli`, `ipc-internal`, `library-only`; 0 UI).
- **Agent Harness:** Identical `scripts/agent-run.sh` and `scripts/agent-run.ps1` over `${TURTLES_HARNESS_STATE_DIR:-target/agent-harness}` (`0700` / user-only ACLs) exposing `boot`, `run`, `status`, `cleanup`, `logs` with atomic `status.json` and NDJSON logs (0 daemons, 0 HTTP).
- **Standing Gates:**
  - Coverage (`cargo-llvm-cov`): `>= 85%` line, `>= 80%` branch, `>= 95%` function.
  - Flakiness: `retries = 0` in `.config/nextest.toml`; zero retry-once on turtles' own tests.
  - Schemas & Parity: offline Draft 2020-12 v2.0 validation (`jsonschema`), `--features schema`, synthetic & live `cargo-mutants` 27.1.0 parity with **0 false `caught`** and self-mutation `unviable <= caught`.
  - Concurrency & Chaos: `loom` (`turtles-runtime`), `shuttle` (`turtles-exec`), `proptest` (committed regressions), `faultkit` interrupted persist rollback (opt-in `--features turtles-exec/chaos-failpoints`, excluded from default/release/CLI builds).
  - Perf & Disk (`nextest --release` + `hdrhistogram` via `--perf`; `criterion` `sample.json` / `hyperfine`): rewrite `<= 15/25/35 ms/kloc`, cache compact `<= 10/20/30 ms`, merge `<= 25/40/60 ms`, warm cache `<= 1.5/2.5/3.5 s`, cold overhead `<= 1.5x/1.75x/2.0x`, break-even `<= 0.75x/0.85x/1.0x` (live `cargo-mutants` 27.1.0 `<= 0.75x/1.0x`; bounded 128-depth `hyperfine` JSON v2 `{0,2}` exits), build `<= 2.0x` (0 relink), scratch/target disk `<= 1.0x` (mirror & `--jobs 4` vs `1`).
- **Cross-OS & Stand:** 3-OS (`ubuntu`, `macos`, `windows`) + MSRV `1.89.0` PR CI matrix + dedicated `ubuntu-24.04` `perf-and-loom` job + scheduled/manual `.github/workflows/stand-parity.yml` (`agent-run --stand` + self-mutation); opt-in `TURTLES_REAL_WORKSPACES_DIR` or `TURTLES_STAND_{ESCHER_DRIVER,VIOLA,BLITZ_DOM}` real-workspace stand (`escher-driver` `<= 600s`, Viola, `blitz-dom`; fail-closed `symlink_metadata`, read-only BLAKE3 copy, clean skip unset).
