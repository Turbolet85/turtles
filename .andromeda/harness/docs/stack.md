# Technology Stack — turtles

- **Language & Toolchain:** Stable Rust `1.100.1` (MSRV `1.89.0`), zero nightly features, zero `rustc-dev`, zero C/C++ `-sys` crates, zero external runtime binaries.
- **Process Orchestration:** Synchronous `std::thread`, `crossbeam-channel`, `process-wrap` (process-group / Windows Job Object isolation, `try_wait()` polling), and `ctrlc` (`turtles-cli` only, signal cancellation).
- **AST & Workspace Rewriting:** `syn`, `proc-macro2` (`span-locations`), `cargo_metadata` (`--offline`/`--locked`).
- **CLI & Serialization:** `clap` (`derive`, minimal features), `serde` (`deny_unknown_fields`), `toml`, `serde_json`, optional `schemars` (`--features schema`), `blake3`, `tempfile`.
- **Errors & Observability:** `thiserror` (domain crates), `anyhow` (`turtles-cli` only), local-only `tracing`/`opentelemetry` (shared across owning domain crates) + `tracing-subscriber` OTLP/JSON + `SharedManualReader` + `tracing-panic` + `anstyle-parse` L1 scrubbing (`turtles-model` only).
- **Testing & Quality Gates:** `cargo-nextest`, `cargo-llvm-cov`, `rstest`, `proptest`, `mockall`, `loom` (`turtles-runtime` `cfg(loom)` dev-only), `serial_test` (`file_locks`), `assert_cmd`, `predicates`, `jsonschema`, optional `faultkit` (`turtles-exec --features chaos-failpoints`), `hdrhistogram`, `hyperfine`.
- **Supply-Chain & Release:** `cargo-deny`, `cargo-audit`, `cargo-shear`, `cargo-vet`, `zizmor`, `gitleaks`, `.cargo/config.toml` (`global-min-publish-age = "7 days"`), `cargo-zigbuild@0.24.1` + Zig `0.17.1` (glibc 2.17), separated hermetic `environment: release` workflows (`release-plz.yml` OIDC; `release.yml` `[profile.dist]` `lto="thin"`, `cargo-dist` `0.34.0`, `SHA256SUMS.txt`, v4 attestations), `cargo-binstall`.
