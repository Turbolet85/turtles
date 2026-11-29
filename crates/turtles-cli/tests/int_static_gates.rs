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
    let mut all_deps_by_crate: BTreeMap<String, usize> = BTreeMap::new();
    let mut publish_by_crate: BTreeMap<String, Option<Vec<String>>> = BTreeMap::new();

    for pkg in packages {
        let name = pkg["name"].as_str().expect("package name").to_owned();
        actual_crates.insert(name.clone());

        let deps = pkg["dependencies"].as_array().expect("dependencies array");
        all_deps_by_crate.insert(name.clone(), deps.len());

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

    // turtles-runtime: strictly zero dependencies and never depended on by any workspace crate.
    assert_eq!(all_deps_by_crate["turtles-runtime"], 0);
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
