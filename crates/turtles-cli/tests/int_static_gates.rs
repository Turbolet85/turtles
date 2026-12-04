use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

fn workspace_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .expect("crates dir")
        .parent()
        .expect("workspace root")
        .to_path_buf()
}

#[test]
fn cargo_metadata_enforces_exact_6_crate_acyclic_dag_and_publish_settings() {
    let root = workspace_root();
    let output = Command::new("cargo")
        .current_dir(&root)
        .args(["metadata", "--no-deps", "--format-version", "1"])
        .output()
        .expect("run cargo metadata");
    assert!(
        output.status.success(),
        "cargo metadata failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );

    let meta: serde_json::Value =
        serde_json::from_slice(&output.stdout).expect("parse cargo metadata JSON");
    let packages = meta["packages"].as_array().expect("packages array");

    let expected_crates: BTreeSet<&str> = [
        "turtles-runtime",
        "turtles-model",
        "turtles-rewrite",
        "turtles-exec",
        "turtles-report",
        "turtles-cli",
    ]
    .into_iter()
    .collect();

    assert_eq!(packages.len(), expected_crates.len());

    let mut actual_crates = BTreeSet::new();
    let mut workspace_deps_by_crate: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    let mut runtime_deps: Vec<(String, Option<String>, Option<String>)> = Vec::new();
    let mut publish_by_crate: BTreeMap<String, Option<Vec<String>>> = BTreeMap::new();

    for pkg in packages {
        let name = pkg["name"].as_str().expect("package name").to_owned();
        actual_crates.insert(name.clone());

        let deps = pkg["dependencies"].as_array().expect("dependencies array");
        if name == "turtles-runtime" {
            for dep in deps {
                runtime_deps.push((
                    dep["name"].as_str().expect("dep name").to_owned(),
                    dep["kind"].as_str().map(str::to_owned),
                    dep["target"].as_str().map(str::to_owned),
                ));
            }
        }

        let mut ws_deps = BTreeSet::new();
        for dep in deps {
            let dep_name = dep["name"].as_str().expect("dep name");
            if expected_crates.contains(dep_name) {
                ws_deps.insert(dep_name.to_owned());
            }
        }
        workspace_deps_by_crate.insert(name.clone(), ws_deps);

        let publish = pkg["publish"].as_array().map(|arr| {
            arr.iter()
                .map(|v| v.as_str().unwrap_or_default().to_owned())
                .collect::<Vec<_>>()
        });
        publish_by_crate.insert(name, publish);
    }

    let actual_refs: BTreeSet<&str> = actual_crates.iter().map(String::as_str).collect();
    assert_eq!(actual_refs, expected_crates);

    // turtles-runtime: strictly 0 normal/build deps, only loom under cfg(loom) dev-dependencies,
    // and never depended on by any workspace crate.
    assert_eq!(
        runtime_deps,
        vec![(
            "loom".to_owned(),
            Some("dev".to_owned()),
            Some("cfg(loom)".to_owned())
        )],
        "turtles-runtime may only declare loom under [target.'cfg(loom)'.dev-dependencies]"
    );
    for (crate_name, deps) in &workspace_deps_by_crate {
        assert!(
            !deps.contains("turtles-runtime"),
            "{crate_name} must not depend on turtles-runtime"
        );
    }

    // Exact workspace DAG boundaries.
    assert!(workspace_deps_by_crate["turtles-model"].is_empty());

    let model_only: BTreeSet<String> = ["turtles-model".to_owned()].into_iter().collect();
    assert_eq!(workspace_deps_by_crate["turtles-rewrite"], model_only);
    assert_eq!(workspace_deps_by_crate["turtles-exec"], model_only);
    assert_eq!(workspace_deps_by_crate["turtles-report"], model_only);

    let cli_expected: BTreeSet<String> = [
        "turtles-model",
        "turtles-rewrite",
        "turtles-exec",
        "turtles-report",
    ]
    .into_iter()
    .map(str::to_owned)
    .collect();
    assert_eq!(workspace_deps_by_crate["turtles-cli"], cli_expected);

    // Publishability: publish = false (empty array) on turtles-runtime, unrestricted (None) on the other 5.
    assert_eq!(publish_by_crate["turtles-runtime"], Some(Vec::new()));
    for name in [
        "turtles-model",
        "turtles-rewrite",
        "turtles-exec",
        "turtles-report",
        "turtles-cli",
    ] {
        assert_eq!(
            publish_by_crate[name], None,
            "{name} must be publishable to crates.io"
        );
    }
}

#[test]
fn workspace_manifests_and_clippy_toml_enforce_lints_and_disallowed_methods() {
    let root = workspace_root();

    let root_toml_str = fs::read_to_string(root.join("Cargo.toml")).expect("read root Cargo.toml");
    let root_toml: toml::Value = toml::from_str(&root_toml_str).expect("parse root Cargo.toml");

    assert_eq!(
        root_toml["workspace"]["lints"]["rust"]["unsafe_code"].as_str(),
        Some("forbid")
    );
    let unexpected_cfgs = root_toml["workspace"]["lints"]["rust"]["unexpected_cfgs"]
        .as_table()
        .expect("workspace.lints.rust.unexpected_cfgs table");
    let check_cfgs: Vec<&str> = unexpected_cfgs["check-cfg"]
        .as_array()
        .expect("unexpected_cfgs check-cfg array")
        .iter()
        .map(|v| v.as_str().expect("check-cfg string"))
        .collect();
    assert!(
        check_cfgs
            .iter()
            .any(|cfg| cfg.contains("coverage") && cfg.contains("coverage_nightly")),
        "workspace.lints.rust.unexpected_cfgs must declare cfg(coverage, coverage_nightly)"
    );
    assert!(
        check_cfgs.iter().any(|cfg| cfg.contains("loom")),
        "workspace.lints.rust.unexpected_cfgs must declare cfg(loom)"
    );
    assert_eq!(
        root_toml["workspace"]["lints"]["clippy"]["disallowed_methods"].as_str(),
        Some("deny")
    );

    let members = [
        ("turtles-runtime", false),
        ("turtles-model", true),
        ("turtles-rewrite", true),
        ("turtles-exec", true),
        ("turtles-report", true),
        ("turtles-cli", true),
    ];

    for (member, expected_publish) in members {
        let path = root.join("crates").join(member).join("Cargo.toml");
        let text = fs::read_to_string(&path).expect("read member Cargo.toml");
        let doc: toml::Value = toml::from_str(&text).expect("parse member Cargo.toml");

        assert_eq!(
            doc["lints"]["workspace"].as_bool(),
            Some(true),
            "{member} must inherit [lints] workspace = true"
        );
        assert_eq!(
            doc["package"]["publish"].as_bool(),
            Some(expected_publish),
            "{member} publish flag mismatch"
        );
        assert_eq!(
            doc["package"]["repository"]["workspace"].as_bool(),
            Some(true),
            "{member} must inherit repository.workspace = true"
        );
        assert_eq!(
            doc["package"]["readme"]["workspace"].as_bool(),
            Some(true),
            "{member} must inherit readme.workspace = true"
        );
    }

    let clippy_str = fs::read_to_string(root.join("clippy.toml")).expect("read clippy.toml");
    let clippy_doc: toml::Value = toml::from_str(&clippy_str).expect("parse clippy.toml");
    let disallowed = clippy_doc["disallowed-methods"]
        .as_array()
        .expect("disallowed-methods array");

    let actual_paths: BTreeSet<&str> = disallowed
        .iter()
        .map(|entry| entry["path"].as_str().expect("disallowed method path"))
        .collect();

    let expected_paths: BTreeSet<&str> = [
        "std::process::Command::spawn",
        "std::fs::rename",
        "std::path::Path::canonicalize",
        "std::fs::canonicalize",
        "tempfile::TempPath::from_path",
    ]
    .into_iter()
    .collect();

    assert_eq!(actual_paths, expected_paths);
}

#[test]
fn gitignore_actively_ignores_required_credential_patterns() {
    let root = workspace_root();
    let sample_paths = ["a.p12", "a.pem", "a.cer", ".env", ".env.local"];

    let output = Command::new("git")
        .current_dir(&root)
        .arg("check-ignore")
        .args(sample_paths)
        .output()
        .expect("run git check-ignore");

    assert!(
        output.status.success(),
        "git check-ignore failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );

    let ignored: BTreeSet<&str> = std::str::from_utf8(&output.stdout)
        .expect("UTF-8 git check-ignore output")
        .lines()
        .collect();

    for sample in sample_paths {
        assert!(
            ignored.contains(sample),
            ".gitignore failed to ignore required secret pattern sample {sample:?}"
        );
    }
}

#[test]
fn deny_toml_enforces_supply_chain_licenses_bans_and_sources() {
    let root = workspace_root();
    let raw = fs::read_to_string(root.join("deny.toml")).expect("read deny.toml");
    let doc: toml::Value = toml::from_str(&raw).expect("parse deny.toml");

    let advisories = doc["advisories"].as_table().expect("[advisories] table");
    assert_eq!(
        advisories.get("version").and_then(toml::Value::as_integer),
        Some(2)
    );
    assert_eq!(
        advisories.get("yanked").and_then(toml::Value::as_str),
        Some("deny")
    );
    assert_eq!(
        advisories.get("unmaintained").and_then(toml::Value::as_str),
        Some("workspace")
    );
    assert!(
        !advisories.contains_key("vulnerability"),
        "cargo-deny v2 must omit deprecated vulnerability key"
    );
    assert!(
        advisories
            .get("ignore")
            .and_then(toml::Value::as_array)
            .is_some_and(Vec::is_empty),
        "[advisories].ignore must be empty"
    );

    let licenses = doc["licenses"].as_table().expect("[licenses] table");
    assert_eq!(
        licenses.get("version").and_then(toml::Value::as_integer),
        Some(2)
    );
    let allowed: BTreeSet<&str> = licenses["allow"]
        .as_array()
        .expect("[licenses].allow array")
        .iter()
        .map(|v| v.as_str().expect("SPDX license string"))
        .collect();
    for required in [
        "MIT",
        "Apache-2.0",
        "Apache-2.0 WITH LLVM-exception",
        "BSD-2-Clause",
        "BSD-3-Clause",
        "ISC",
        "CC0-1.0",
        "Zlib",
        "Unicode-3.0",
    ] {
        assert!(
            allowed.contains(required),
            "deny.toml missing allowed license {required}"
        );
    }
    for lic in &allowed {
        assert!(
            !lic.contains("GPL") && !lic.contains("AGPL") && !lic.contains("MPL"),
            "deny.toml must not allow copyleft license {lic}"
        );
    }

    let bans = doc["bans"].as_table().expect("[bans] table");
    assert_eq!(
        bans.get("wildcards").and_then(toml::Value::as_str),
        Some("deny")
    );
    let denied_crates: BTreeSet<&str> = bans["deny"]
        .as_array()
        .expect("[bans].deny array")
        .iter()
        .map(|entry| {
            entry
                .get("crate")
                .or_else(|| entry.get("name"))
                .and_then(toml::Value::as_str)
                .expect("banned crate name")
        })
        .collect();
    for required_ban in [
        "cc",
        "bindgen",
        "openssl-sys",
        "libsqlite3-sys",
        "libgit2-sys",
        "tokio",
        "tonic",
        "sentry",
        "sentry-tracing",
        "opentelemetry-otlp",
        "opentelemetry-appender-tracing",
        "reqwest",
        "hyper",
        "ureq",
    ] {
        assert!(
            denied_crates.contains(required_ban),
            "deny.toml [bans].deny missing {required_ban}"
        );
    }

    let sources = doc["sources"].as_table().expect("[sources] table");
    assert_eq!(
        sources
            .get("unknown-registry")
            .and_then(toml::Value::as_str),
        Some("deny")
    );
    assert_eq!(
        sources.get("unknown-git").and_then(toml::Value::as_str),
        Some("deny")
    );
    let allow_reg: Vec<&str> = sources["allow-registry"]
        .as_array()
        .expect("allow-registry array")
        .iter()
        .map(|v| v.as_str().expect("registry url"))
        .collect();
    assert_eq!(
        allow_reg,
        vec!["https://github.com/rust-lang/crates.io-index"]
    );
    assert!(sources["allow-git"].as_array().is_some_and(Vec::is_empty));
}

#[test]
fn gitleaks_toml_extends_default_ruleset_with_valid_toml() {
    let root = workspace_root();
    let raw = fs::read_to_string(root.join(".gitleaks.toml")).expect("read .gitleaks.toml");
    let doc: toml::Value = toml::from_str(&raw).expect("parse .gitleaks.toml");

    assert_eq!(
        doc.get("extend")
            .and_then(|v| v.get("useDefault"))
            .and_then(toml::Value::as_bool),
        Some(true),
        ".gitleaks.toml must extend the default gitleaks ruleset"
    );

    let paths = doc
        .get("allowlist")
        .and_then(|v| v.get("paths"))
        .and_then(toml::Value::as_array)
        .expect(".gitleaks.toml [allowlist].paths");
    for entry in paths {
        let p = entry.as_str().expect("allowlist path string");
        assert!(
            !p.contains("crates/") && !p.contains("src/"),
            ".gitleaks.toml must not broadly allowlist source paths: {p}"
        );
    }
}

#[test]
fn ci_workflow_enforces_least_privilege_sha_pins_fail_fast_and_sha256_digests() {
    let root = workspace_root();
    let raw = fs::read_to_string(root.join(".github/workflows/ci.yml")).expect("read ci.yml");

    assert!(
        raw.lines().any(|line| line.trim() == "permissions: {}"),
        "ci.yml must declare top-level permissions: {{}}"
    );
    assert!(
        !raw.contains("id-token: write"),
        "PR CI workflow must never request id-token: write"
    );
    assert!(
        !raw.contains("CARGO_REGISTRY_TOKEN"),
        "PR CI workflow must never reference CARGO_REGISTRY_TOKEN"
    );
    assert!(
        raw.contains("fail-fast: false"),
        "test-matrix must set fail-fast: false"
    );
    assert!(
        !raw.contains("archive: false"),
        "ci.yml must not set archive: false on multi-file actions/upload-artifact@v7.0.2 steps"
    );

    for required in [
        "ubuntu-24.04",
        "macos-15",
        "windows-2025",
        "1.100.1",
        "1.89.0",
        "551f6fc83ea457d62a0d98237cbad105af8d557003051f41f3e7ca7b3f2470eb",
        "b1c22172dd303f3be49e935aa56aa48a8b7a46e0bc838b4997d3bb451495870f",
        "--ignore-filename-regex",
        "--summary-only",
        "--fail-under-lines 85",
        "--fail-under-functions 95",
        "branches | (.count > 0 and .percent >= 80)",
        "--e2e",
        "--perf",
        "--cfg loom",
        "cargo-zigbuild@0.24.1",
        "3581863e3cbcfd0fce0efc682ce7e9e93da96668a977791d356a26d2a7e9b17a",
        "7fee44ff3ff71ed0064b32d4ec62fee6b58bd37c5887b12a86aedddc5af0c7b5",
        "cargo dist plan --output-format=json",
        "cargo package --workspace --exclude turtles-runtime --locked --offline",
    ] {
        assert!(
            raw.contains(required),
            "ci.yml missing required pin or digest: {required}"
        );
    }

    let lines: Vec<&str> = raw.lines().collect();
    let mut uses_count = 0usize;
    let mut checkout_count = 0usize;
    for (idx, line) in lines.iter().enumerate() {
        let trimmed = line.trim();
        if let Some(rest) = trimmed.strip_prefix("uses:") {
            uses_count += 1;
            let action_ref = rest.split('#').next().unwrap_or("").trim();
            let Some((_, sha)) = action_ref.rsplit_once('@') else {
                panic!("action missing @<sha> pin: {action_ref}");
            };
            assert!(
                sha.len() == 40 && sha.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')),
                "action must be pinned to a 40-char hex SHA, found: {action_ref}"
            );

            if action_ref.starts_with("actions/checkout@") {
                checkout_count += 1;
                let window = &lines[idx..lines.len().min(idx + 5)];
                assert!(
                    window
                        .iter()
                        .any(|l| l.trim() == "persist-credentials: false"),
                    "every actions/checkout step must set persist-credentials: false"
                );
            }
        }
    }

    assert!(
        uses_count >= 28,
        "expected pinned actions across all 6 CI jobs, got {uses_count}"
    );
    assert_eq!(
        checkout_count, 6,
        "expected 6 actions/checkout steps across the 6 jobs"
    );
}

#[test]
fn stand_parity_workflow_enforces_least_privilege_sha_pins_and_cargo_mutants_pin() {
    let root = workspace_root();
    let raw = fs::read_to_string(root.join(".github/workflows/stand-parity.yml"))
        .expect("read stand-parity.yml");

    assert!(
        raw.lines().any(|line| line.trim() == "permissions: {}"),
        "stand-parity.yml must declare top-level permissions: {{}}"
    );
    assert!(
        !raw.contains("id-token: write"),
        "stand-parity.yml must never request id-token: write"
    );
    assert!(
        !raw.contains("CARGO_REGISTRY_TOKEN"),
        "stand-parity.yml must never reference CARGO_REGISTRY_TOKEN"
    );
    assert!(
        !raw.contains("archive: false"),
        "stand-parity.yml must not set archive: false on actions/upload-artifact"
    );

    for required in [
        "schedule:",
        "workflow_dispatch:",
        "ubuntu-24.04",
        "1.100.1",
        "cargo-nextest@0.9.152",
        "cargo-mutants@27.1.0",
        "b1c22172dd303f3be49e935aa56aa48a8b7a46e0bc838b4997d3bb451495870f",
        "TURTLES_REQUIRE_LIVE_CARGO_MUTANTS",
        "scripts/agent-run.sh run --stand",
        "TURTLES_REAL_WORKSPACES_DIR",
        "turtles-model",
        "turtles-rewrite",
        "turtles-report",
    ] {
        assert!(
            raw.contains(required),
            "stand-parity.yml missing required pin or check: {required}"
        );
    }

    let lines: Vec<&str> = raw.lines().collect();
    let mut uses_count = 0usize;
    let mut checkout_count = 0usize;
    for (idx, line) in lines.iter().enumerate() {
        let trimmed = line.trim();
        if let Some(rest) = trimmed.strip_prefix("uses:") {
            uses_count += 1;
            let action_ref = rest.split('#').next().unwrap_or("").trim();
            let Some((_, sha)) = action_ref.rsplit_once('@') else {
                panic!("action missing @<sha> pin: {action_ref}");
            };
            assert!(
                sha.len() == 40 && sha.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')),
                "action must be pinned to a 40-char hex SHA, found: {action_ref}"
            );

            if action_ref.starts_with("actions/checkout@") {
                checkout_count += 1;
                let window = &lines[idx..lines.len().min(idx + 5)];
                assert!(
                    window
                        .iter()
                        .any(|l| l.trim() == "persist-credentials: false"),
                    "every actions/checkout step must set persist-credentials: false"
                );
            }
        }
    }

    assert!(
        uses_count >= 5,
        "expected >= 5 pinned actions in stand-parity.yml, got {uses_count}"
    );
    assert_eq!(
        checkout_count, 1,
        "expected 1 actions/checkout step in stand-parity.yml"
    );
}

#[test]
fn agent_harness_scripts_have_five_verb_parity_and_zero_daemon_markers() {
    let root = workspace_root();
    let sh_path = root.join("scripts/agent-run.sh");
    let ps1_path = root.join("scripts/agent-run.ps1");

    let sh = fs::read_to_string(&sh_path).expect("read scripts/agent-run.sh");
    let ps1 = fs::read_to_string(&ps1_path).expect("read scripts/agent-run.ps1");

    for (name, content) in [("agent-run.sh", &sh), ("agent-run.ps1", &ps1)] {
        for required in [
            "boot",
            "run",
            "status",
            "cleanup",
            "logs",
            "TURTLES_HARNESS_STATE_DIR",
            "TURTLES_STRICT_TOOLS",
            "runtime_template",
            "--static-gates",
            "--stand",
            "e2e_real_workspace_stand_parity",
            ".github/workflows",
            "--purge-logs",
            "--filter",
            "--tail",
            "--report",
            "--outcomes",
            "--release",
            "latest.jsonl",
        ] {
            assert!(
                content.contains(required),
                "{name} missing required parity token: {required}"
            );
        }

        for forbidden in [
            "{boot_command}",
            "{run_command}",
            "{status_command}",
            "PIDFILE",
            "daemon.pid",
            "IPC_PATH",
            "http://localhost",
        ] {
            assert!(
                !content.contains(forbidden),
                "{name} must not contain daemon/template marker: {forbidden}"
            );
        }
    }

    #[cfg(unix)]
    {
        use std::os::unix::fs::{PermissionsExt, symlink};

        let mode = fs::metadata(&sh_path).unwrap().permissions().mode();
        assert_ne!(mode & 0o111, 0, "scripts/agent-run.sh must be executable");

        // Live strict-mode fail-closed check using stubbed cargo/zizmor so the test is fast
        // and deterministic regardless of whether gitleaks/cargo-shear are installed on the host.
        let fake_bin = tempfile::tempdir().unwrap();
        let state_dir = tempfile::tempdir().unwrap();

        let stub_cargo = fake_bin.path().join("cargo");
        fs::write(
            &stub_cargo,
            "#!/usr/bin/env bash\nif [ \"${1:-}\" = \"metadata\" ]; then\n  printf '%s\\n' '{\"packages\":[{\"name\":\"turtles-runtime\",\"dependencies\":[]}]}'\nfi\nexit 0\n",
        )
        .unwrap();
        fs::set_permissions(&stub_cargo, fs::Permissions::from_mode(0o755)).unwrap();

        let stub_zizmor = fake_bin.path().join("zizmor");
        fs::write(&stub_zizmor, "#!/usr/bin/env bash\nexit 0\n").unwrap();
        fs::set_permissions(&stub_zizmor, fs::Permissions::from_mode(0o755)).unwrap();

        let stub_rustc = fake_bin.path().join("rustc");
        fs::write(
            &stub_rustc,
            "#!/usr/bin/env bash\necho 'rustc 1.100.1 (stub)'\n",
        )
        .unwrap();
        fs::set_permissions(&stub_rustc, fs::Permissions::from_mode(0o755)).unwrap();

        for tool in [
            "bash", "chmod", "cp", "date", "dirname", "env", "id", "jq", "mkdir", "mktemp", "mv",
            "python3", "rm", "tail",
        ] {
            let which_out = Command::new("which")
                .arg(tool)
                .output()
                .expect("locate tool");
            assert!(which_out.status.success(), "missing host tool {tool}");
            let real_path = PathBuf::from(String::from_utf8(which_out.stdout).unwrap().trim());
            symlink(real_path, fake_bin.path().join(tool)).unwrap();
        }

        let strict_out = Command::new("bash")
            .current_dir(&root)
            .args(["scripts/agent-run.sh", "run", "--static-gates"])
            .env("PATH", fake_bin.path())
            .env("TURTLES_HARNESS_STATE_DIR", state_dir.path())
            .env("TURTLES_STRICT_TOOLS", "1")
            .env_remove("CI")
            .output()
            .expect("run strict-mode harness check");
        assert!(
            !strict_out.status.success(),
            "TURTLES_STRICT_TOOLS=1 must fail closed when gitleaks/cargo-shear are absent"
        );
        let latest_strict = fs::read_to_string(state_dir.path().join("logs/latest.jsonl"))
            .expect("read strict latest.jsonl");
        assert!(
            latest_strict.contains("\"level\":\"error\"") && latest_strict.contains("gitleaks"),
            "strict-mode log must record error gate_check for missing gitleaks: {latest_strict}"
        );

        // Outside strict mode, missing host tools emit warn events and succeed.
        let local_out = Command::new("bash")
            .current_dir(&root)
            .args(["scripts/agent-run.sh", "run", "--static-gates"])
            .env("PATH", fake_bin.path())
            .env("TURTLES_HARNESS_STATE_DIR", state_dir.path())
            .env("TURTLES_STRICT_TOOLS", "0")
            .env_remove("CI")
            .output()
            .expect("run local-mode harness check");
        assert!(
            local_out.status.success(),
            "non-strict mode should warn and succeed when optional host tools are absent: {}",
            String::from_utf8_lossy(&local_out.stderr)
        );
        let latest_local = fs::read_to_string(state_dir.path().join("logs/latest.jsonl"))
            .expect("read local latest.jsonl");
        assert!(
            latest_local.contains("\"level\":\"warn\"") && latest_local.contains("gitleaks"),
            "non-strict log must record warn gate_check for missing gitleaks: {latest_local}"
        );
    }
}

#[test]
fn cargo_lock_forbids_tokio_tonic_sentry_and_network_telemetry_crates() {
    let root = workspace_root();
    let raw = fs::read_to_string(root.join("Cargo.lock")).expect("read Cargo.lock");
    let doc: toml::Value = toml::from_str(&raw).expect("parse Cargo.lock");
    let packages = doc["package"]
        .as_array()
        .expect("Cargo.lock [[package]] array");

    let resolved: BTreeSet<&str> = packages
        .iter()
        .map(|p| p["name"].as_str().expect("package name"))
        .collect();

    for banned in [
        "tokio",
        "tonic",
        "sentry",
        "sentry-tracing",
        "opentelemetry-otlp",
        "opentelemetry-appender-tracing",
        "reqwest",
        "hyper",
        "ureq",
        "openssl-sys",
        "libsqlite3-sys",
        "libgit2-sys",
        "bindgen",
    ] {
        assert!(
            !resolved.contains(banned),
            "Cargo.lock must never contain banned crate: {banned}"
        );
    }
}

fn collect_tree_bytes(root: &Path) -> BTreeMap<String, Vec<u8>> {
    let mut map = BTreeMap::new();
    let mut stack = vec![(root.to_path_buf(), String::new())];
    while let Some((dir, rel)) = stack.pop() {
        let mut entries: Vec<_> = fs::read_dir(&dir)
            .expect("read_dir")
            .map(|e| e.expect("dir entry"))
            .collect();
        entries.sort_by_key(|e| e.file_name());
        for entry in entries {
            let name = entry.file_name().to_string_lossy().into_owned();
            let full = dir.join(&name);
            let child_rel = if rel.is_empty() {
                name
            } else {
                format!("{rel}/{name}")
            };
            let meta = fs::symlink_metadata(&full).expect("symlink_metadata");
            if meta.file_type().is_dir() {
                stack.push((full, child_rel));
            } else if meta.file_type().is_file() {
                map.insert(child_rel, fs::read(&full).expect("read file bytes"));
            }
        }
    }
    map
}

#[test]
fn bundled_runtime_template_matches_runtime_src_and_forbids_literal_cargo_toml() {
    let root = workspace_root();
    let template_dir = root.join("crates/turtles-exec/runtime_template");

    assert!(
        !template_dir.join("Cargo.toml").exists(),
        "literal crates/turtles-exec/runtime_template/Cargo.toml is forbidden (breaks cargo package)"
    );

    let tmpl_path = template_dir.join("Cargo.toml.tmpl");
    let tmpl_raw = fs::read_to_string(&tmpl_path).expect("read runtime_template/Cargo.toml.tmpl");
    let tmpl_doc: toml::Value =
        toml::from_str(&tmpl_raw).expect("parse runtime_template/Cargo.toml.tmpl");
    assert_eq!(
        tmpl_doc["package"]["name"].as_str(),
        Some("__turtles_runtime")
    );
    assert_eq!(tmpl_doc["package"]["publish"].as_bool(), Some(false));
    assert!(
        tmpl_doc
            .get("workspace")
            .and_then(toml::Value::as_table)
            .is_some(),
        "Cargo.toml.tmpl must declare an empty [workspace] table"
    );
    assert!(
        tmpl_doc
            .get("dependencies")
            .and_then(toml::Value::as_table)
            .is_some_and(toml::map::Map::is_empty),
        "Cargo.toml.tmpl must declare zero dependencies"
    );
    assert!(
        tmpl_doc.get("dev-dependencies").is_none()
            && tmpl_doc.get("build-dependencies").is_none()
            && tmpl_doc.get("target").is_none(),
        "Cargo.toml.tmpl must declare zero dev-dependencies, build-dependencies, or target tables"
    );
    let tmpl_check_cfgs: Vec<&str> = tmpl_doc["lints"]["rust"]["unexpected_cfgs"]["check-cfg"]
        .as_array()
        .expect("Cargo.toml.tmpl [lints.rust].unexpected_cfgs.check-cfg")
        .iter()
        .map(|v| v.as_str().expect("check-cfg string"))
        .collect();
    assert!(
        tmpl_check_cfgs.iter().any(|cfg| cfg.contains("loom")),
        "Cargo.toml.tmpl must declare cfg(loom) in unexpected_cfgs.check-cfg"
    );

    let runtime_src = collect_tree_bytes(&root.join("crates/turtles-runtime/src"));
    let template_src = collect_tree_bytes(&template_dir.join("src"));
    assert!(
        runtime_src.contains_key("lib.rs") && runtime_src.contains_key("config.rs"),
        "expected lib.rs and config.rs in crates/turtles-runtime/src"
    );
    assert_eq!(
        runtime_src, template_src,
        "crates/turtles-exec/runtime_template/src must match crates/turtles-runtime/src byte-for-byte"
    );
}

#[test]
fn chaos_failpoints_feature_is_opt_in_and_excluded_from_default_and_cli_builds() {
    let root = workspace_root();

    let exec_raw = fs::read_to_string(root.join("crates/turtles-exec/Cargo.toml"))
        .expect("read exec Cargo.toml");
    let exec_doc: toml::Value = toml::from_str(&exec_raw).expect("parse exec Cargo.toml");

    let features = exec_doc["features"]
        .as_table()
        .expect("turtles-exec [features] table");
    let default_features = features["default"]
        .as_array()
        .expect("turtles-exec [features].default array");
    assert!(
        default_features.is_empty(),
        "turtles-exec [features].default must be empty (excluding chaos-failpoints), found: {default_features:?}"
    );
    let chaos_features: Vec<&str> = features["chaos-failpoints"]
        .as_array()
        .expect("turtles-exec [features].chaos-failpoints array")
        .iter()
        .map(|v| v.as_str().expect("feature string"))
        .collect();
    assert_eq!(
        chaos_features,
        vec!["dep:faultkit"],
        "chaos-failpoints must gate dep:faultkit exclusively"
    );

    let exec_deps = exec_doc["dependencies"]
        .as_table()
        .expect("turtles-exec [dependencies]");
    let faultkit_dep = exec_deps["faultkit"]
        .as_table()
        .expect("turtles-exec [dependencies].faultkit table");
    assert_eq!(
        faultkit_dep.get("optional").and_then(toml::Value::as_bool),
        Some(true),
        "faultkit must be strictly optional = true in turtles-exec [dependencies]"
    );
    assert!(
        !exec_deps.contains_key("serial_test"),
        "serial_test must never appear in turtles-exec [dependencies]"
    );

    let exec_dev_deps = exec_doc["dev-dependencies"]
        .as_table()
        .expect("turtles-exec [dev-dependencies]");
    assert!(
        exec_dev_deps.contains_key("serial_test"),
        "serial_test must be declared strictly in turtles-exec [dev-dependencies]"
    );

    let cli_raw = fs::read_to_string(root.join("crates/turtles-cli/Cargo.toml"))
        .expect("read cli Cargo.toml");
    assert!(
        !cli_raw.contains("chaos-failpoints") && !cli_raw.contains("faultkit"),
        "crates/turtles-cli/Cargo.toml must never enable chaos-failpoints or depend on faultkit"
    );

    for rel in ["scripts/agent-run.sh", "scripts/agent-run.ps1"] {
        let text = fs::read_to_string(root.join(rel)).expect("read harness script");
        assert!(
            text.contains("turtles-exec/chaos-failpoints"),
            "{rel} must pass --features turtles-exec/chaos-failpoints on the --chaos pass"
        );
    }
}

fn non_test_source_prefix(src: &str) -> &str {
    let mut split_at = src.len();
    for marker in ["#[cfg(test)]", "#[cfg(all(test,"] {
        if let Some(pos) = src.find(marker) {
            split_at = split_at.min(pos);
        }
    }
    &src[..split_at]
}

#[test]
fn zero_stdout_and_zero_failpoint_graph_enforced_across_default_builds() {
    let root = workspace_root();

    let forbidden_normal_deps = [
        "faultkit",
        "loom",
        "generator",
        "hdrhistogram",
        "serial_test",
        "proptest",
        "mockall",
    ];

    for pkg in ["turtles-cli", "turtles-exec", "turtles-runtime"] {
        let output = Command::new("cargo")
            .current_dir(&root)
            .args(["tree", "-p", pkg, "-e", "normal", "--locked"])
            .output()
            .expect("run cargo tree");
        assert!(
            output.status.success(),
            "cargo tree -p {pkg} failed: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        let stdout = String::from_utf8(output.stdout).expect("UTF-8 cargo tree output");
        for banned in forbidden_normal_deps {
            assert!(
                !stdout.contains(banned),
                "normal dependency graph for {pkg} must never contain {banned}:\n{stdout}"
            );
        }
    }

    for src_dir in ["crates/turtles-runtime/src", "crates/turtles-exec/src"] {
        let files = collect_tree_bytes(&root.join(src_dir));
        assert!(
            !files.is_empty(),
            "expected Rust source files under {src_dir}"
        );
        for (rel, bytes) in files {
            if !rel.ends_with(".rs") {
                continue;
            }
            let text = String::from_utf8(bytes).expect("UTF-8 Rust source");
            let prod = non_test_source_prefix(&text);
            for forbidden in ["println!(", "print!(", "io::stdout(", "std::io::stdout("] {
                assert!(
                    !prod.contains(forbidden),
                    "production source {src_dir}/{rel} must never emit to stdout (found {forbidden})"
                );
            }
        }
    }
}
