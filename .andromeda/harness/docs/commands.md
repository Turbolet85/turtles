# Commands — turtles

## Workspace Commands
- **Build:** `cargo build --workspace` (dist profile: `cargo build --profile dist --locked -p turtles-cli --bin turtles --bin cargo-turtles`; Linux glibc 2.17 cross-target: `cargo zigbuild --workspace --target x86_64-unknown-linux-gnu.2.17 --target aarch64-unknown-linux-gnu.2.17 --locked`; local release install: `scripts/install-local.sh` / `scripts/install-local.ps1` with optional `--root`/`--prefix` and `--allow-network` for locked offline-by-default release installs of `turtles` and `cargo-turtles`)
- **Test (all):** `cargo test --workspace` / `cargo nextest run --workspace`
- **Runtime standalone:** `cargo test -p turtles-runtime` (and `RUSTFLAGS="--cfg loom" cargo test -p turtles-runtime --lib loom_reach_bitset`)
- **Opt-in features:** `cargo test -p turtles-model --features schema`; `cargo test -p turtles-exec --features chaos-failpoints` (opt-in only, excluded from default/CLI/release builds)
- **Format:** `cargo fmt --all` (`--check` in CI)
- **Lint:** `cargo clippy --workspace --all-targets -- -D warnings`
- **Typecheck:** `cargo check --workspace --all-targets`

## Agent Harness (`scripts/agent-run.sh` / `scripts/agent-run.ps1`)
- `scripts/agent-run.sh boot` — initialize `${TURTLES_HARNESS_STATE_DIR:-target/agent-harness}` (`0700`) and verify toolchain/runtime freshness
- `scripts/agent-run.sh run --static-gates|--unit|--integration|--schema|--security|--chaos|--e2e|--perf|--stand` — run scoped gate tiers (`--schema` runs `schema_model` + `schema_report`; `--chaos` passes `--features turtles-exec/chaos-failpoints`; `--perf` runs `perf_*` under `--release`; `--stand` runs `e2e_real_workspace_stand_parity` under `--release`) with atomic `status.json` and NDJSON logs
- `scripts/agent-run.sh status` — print machine-readable harness status
- `scripts/agent-run.sh logs` — inspect run NDJSON logs
- `scripts/agent-run.sh cleanup` — clean harness state and temp directories

## Static Security & Supply-Chain Gates
- `cargo deny --locked check`
- `cargo audit --deny warnings --file Cargo.lock`
- `cargo shear`
- `cargo vet`
- `zizmor --pedantic .github/workflows`
- `gitleaks detect --no-banner` (CI static/release packaging gates also run `cargo package --workspace --exclude turtles-runtime --locked --offline` and `cargo dist plan --output-format=json`)
