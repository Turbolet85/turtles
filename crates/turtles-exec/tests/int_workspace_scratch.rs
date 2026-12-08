mod common;

use std::collections::BTreeMap;
use std::fs;
use std::path::Path;
use std::process::Command;

use common::{TestManualReader, cargo_bin, write_file};
use opentelemetry::metrics::MeterProvider;
use opentelemetry_sdk::metrics::SdkMeterProvider;
use opentelemetry_sdk::metrics::data::{AggregatedMetrics, MetricData, ResourceMetrics};
use opentelemetry_sdk::metrics::reader::MetricReader;
use turtles_exec::{
    DiscoverOptions, ExcludedTargets, ExcludedTargetsSummary, ExecError, RUNTIME_CRATE_NAME,
    ScratchMetrics, ScratchOptions, ScratchReuseOptions, TargetKind, discover_workspace,
    prepare_reusable_scratch, prepare_scratch,
};
use turtles_model::MAX_WORKSPACE_MUTANT_SITES;

fn hash_tree_blake3(root: &Path) -> BTreeMap<String, blake3::Hash> {
    let mut map = BTreeMap::new();
    let mut stack = vec![(root.to_path_buf(), String::new())];
    while let Some((dir, rel)) = stack.pop() {
        let mut entries: Vec<_> = fs::read_dir(&dir)
            .expect("read_dir for hash")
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
                let bytes = fs::read(&full).expect("read file for hash");
                map.insert(child_rel, blake3::hash(&bytes));
            }
        }
    }
    map
}

fn generate_lockfile_offline(workspace_root: &Path) {
    let out = Command::new(cargo_bin())
        .current_dir(workspace_root)
        .args(["generate-lockfile", "--offline"])
        .output()
        .expect("run cargo generate-lockfile --offline");
    assert!(
        out.status.success(),
        "cargo generate-lockfile failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
}

#[test]
fn single_crate_discovery_and_absent_lockfile_preserves_target_repo() {
    let base = tempfile::tempdir().unwrap();
    let ws = base.path().join("single_pkg");
    let scratch_parent = base.path().join("scratch_parent");
    fs::create_dir_all(&scratch_parent).unwrap();

    write_file(
        &ws.join("Cargo.toml"),
        r#"[package]
name = "single-pkg"
version = "0.1.0"
edition = "2021"
publish = false
"#,
    );
    write_file(
        &ws.join("src/lib.rs"),
        "pub fn add(a: i32, b: i32) -> i32 { a + b }\n",
    );
    write_file(
        &ws.join("src/main.rs"),
        "fn main() { let _ = single_pkg::add(1, 2); }\n",
    );
    write_file(&ws.join("target/stale/artifact.bin"), "stale build output");
    write_file(&ws.join(".git/HEAD"), "ref: refs/heads/main\n");
    write_file(&ws.join(".turtles/cache/v1/shard.ndjson"), "{}\n");
    write_file(
        &ws.join(".turtles/equivalents.toml"),
        "schema_version = 1\n",
    );

    let before_hashes = hash_tree_blake3(&ws);
    assert!(!ws.join("Cargo.lock").exists());

    let discovered = discover_workspace(&ws, &DiscoverOptions::default()).unwrap();
    assert!(!discovered.has_lockfile);
    assert!(
        !ws.join("Cargo.lock").exists(),
        "discovery must not generate Cargo.lock"
    );
    assert_eq!(discovered.members.len(), 1);
    let member = &discovered.members[0];
    assert_eq!(member.name, "single-pkg");
    assert_eq!(member.manifest_rel.as_str(), "Cargo.toml");
    assert_eq!(member.targets.len(), 2);
    assert!(
        member
            .targets
            .iter()
            .any(|t| t.kind == TargetKind::Lib && t.rel_path.as_str() == "src/lib.rs")
    );
    assert!(
        member
            .targets
            .iter()
            .any(|t| t.kind == TargetKind::Bin && t.rel_path.as_str() == "src/main.rs")
    );
    assert_eq!(member.excluded, ExcludedTargets::default());
    let single_excluded = discovered.excluded_targets_summary();
    assert_eq!(single_excluded, ExcludedTargetsSummary::default());
    assert!(single_excluded.is_empty());
    assert_eq!(single_excluded.total_targets(), 0);
    assert!(discovered.siblings.is_empty());

    let reader = TestManualReader::new();
    let provider = SdkMeterProvider::builder()
        .with_reader(reader.clone())
        .build();
    let meter = provider.meter("turtles-exec-test");
    let metrics = ScratchMetrics::new(&meter);

    let scratch = prepare_scratch(
        &discovered,
        &ScratchOptions {
            parent_dir: Some(scratch_parent.clone()),
            ..ScratchOptions::default()
        },
        Some(&metrics),
    )
    .unwrap();

    let scratch_root = scratch.scratch_root().to_path_buf();
    assert!(
        scratch_root
            .file_name()
            .and_then(|n| n.to_str())
            .is_some_and(|n| n.starts_with("turtles-scratch-")),
        "scratch dir must carry turtles-scratch- prefix"
    );
    assert!(scratch.workspace_root().join("src/lib.rs").is_file());
    assert!(
        scratch
            .workspace_root()
            .join(".turtles/equivalents.toml")
            .is_file()
    );
    assert!(!scratch.workspace_root().join("Cargo.lock").exists());
    assert!(!scratch.workspace_root().join("target").exists());
    assert!(!scratch.workspace_root().join(".git").exists());
    assert!(!scratch.workspace_root().join(".turtles/cache").exists());
    assert!(scratch.cargo_target_dir().is_dir());
    assert_eq!(scratch.stats().excluded_dirs, 3);
    assert!(scratch.stats().disk_ratio() <= 1.0);

    // Verify ManualReader captured `turtles.scratch.disk_ratio` with `os.type` attribute.
    let mut rm = ResourceMetrics::default();
    reader.collect(&mut rm).expect("collect metrics");
    let mut found_ratio = None;
    for sm in rm.scope_metrics() {
        for metric in sm.metrics() {
            if metric.name() == "turtles.scratch.disk_ratio"
                && let AggregatedMetrics::F64(MetricData::Gauge(gauge)) = metric.data()
            {
                for dp in gauge.data_points() {
                    assert!(
                        dp.attributes().any(|kv| kv.key.as_str() == "os.type"),
                        "disk_ratio must carry os.type attribute"
                    );
                    found_ratio = Some(dp.value());
                }
            }
        }
    }
    let ratio = found_ratio.expect("expected turtles.scratch.disk_ratio metric point");
    assert!(
        (0.0..=1.0).contains(&ratio),
        "unexpected disk_ratio: {ratio}"
    );

    // RAII teardown removes the entire scratch tree.
    drop(scratch);
    assert!(
        !scratch_root.exists(),
        "Drop must remove turtles-scratch-* dir"
    );
    assert_eq!(fs::read_dir(&scratch_parent).unwrap().count(), 0);

    let after_hashes = hash_tree_blake3(&ws);
    assert_eq!(
        before_hashes, after_hashes,
        "target repo must stay byte-for-byte immutable"
    );
}

#[test]
fn multi_member_workspace_counts_excluded_targets_and_checks_siblings_offline_locked() {
    let base = tempfile::tempdir().unwrap();
    let ws = base.path().join("workspace");
    let sib_a = base.path().join("sib_a");
    let sib_b = base.path().join("sib_b");
    let sib_dev = base.path().join("sib_dev");
    let sib_build = base.path().join("sib_build");
    let sib_target = base.path().join("sib_target");
    let scratch_parent = base.path().join("scratch_parent");
    fs::create_dir_all(&scratch_parent).unwrap();

    // Transitive leaf sibling B
    write_file(
        &sib_b.join("Cargo.toml"),
        r#"[package]
name = "sib-b"
version = "0.1.0"
edition = "2021"
publish = false
"#,
    );
    write_file(
        &sib_b.join("src/lib.rs"),
        "pub fn base_val() -> i32 { 40 }\n",
    );

    // Direct sibling A depending transitively on ../sib_b
    write_file(
        &sib_a.join("Cargo.toml"),
        r#"[package]
name = "sib-a"
version = "0.1.0"
edition = "2021"
publish = false

[dependencies]
sib-b = { path = "../sib_b" }
"#,
    );
    write_file(
        &sib_a.join("src/lib.rs"),
        "pub fn computed() -> i32 { sib_b::base_val() + 2 }\n",
    );

    // Additional siblings exercising dev-dependencies, build-dependencies, and target.* tables
    write_file(
        &sib_dev.join("Cargo.toml"),
        r#"[package]
name = "sib-dev"
version = "0.1.0"
edition = "2021"
publish = false
"#,
    );
    write_file(
        &sib_dev.join("src/lib.rs"),
        "pub fn dev_val() -> i32 { 7 }\n",
    );

    write_file(
        &sib_build.join("Cargo.toml"),
        r#"[package]
name = "sib-build"
version = "0.1.0"
edition = "2021"
publish = false
"#,
    );
    write_file(
        &sib_build.join("src/lib.rs"),
        "pub fn build_tag() -> &'static str { \"ok\" }\n",
    );

    write_file(
        &sib_target.join("Cargo.toml"),
        r#"[package]
name = "sib-target"
version = "0.1.0"
edition = "2021"
publish = false
"#,
    );
    write_file(
        &sib_target.join("src/lib.rs"),
        "pub fn plat_val() -> i32 { 9 }\n",
    );

    // Workspace root manifest with [workspace.dependencies]
    write_file(
        &ws.join("Cargo.toml"),
        r#"[workspace]
members = ["crates/core", "crates/macros"]
resolver = "2"

[workspace.dependencies]
sib-a = { path = "../sib_a" }
"#,
    );

    // Member 1: production lib + bin + build.rs + tests + examples + benches + all dep tables
    write_file(
        &ws.join("crates/core/Cargo.toml"),
        r#"[package]
name = "ws-core"
version = "0.1.0"
edition = "2021"
publish = false

[dependencies]
sib-a = { workspace = true }

[dev-dependencies]
sib-dev = { path = "../../../sib_dev" }

[build-dependencies]
sib-build = { path = "../../../sib_build" }

[target.'cfg(unix)'.dependencies]
sib-target = { path = "../../../sib_target" }

[target.'cfg(windows)'.dependencies]
sib-target = { path = "../../../sib_target" }
"#,
    );
    write_file(
        &ws.join("crates/core/build.rs"),
        "fn main() { let _ = sib_build::build_tag(); }\n",
    );
    write_file(
        &ws.join("crates/core/src/lib.rs"),
        "pub fn answer() -> i32 { sib_a::computed() + sib_target::plat_val() }\n",
    );
    write_file(
        &ws.join("crates/core/src/main.rs"),
        "fn main() { let _ = ws_core::answer(); }\n",
    );
    write_file(
        &ws.join("crates/core/tests/it.rs"),
        "#[test] fn it() { assert_eq!(ws_core::answer() + sib_dev::dev_val(), 58); }\n",
    );
    write_file(
        &ws.join("crates/core/examples/demo.rs"),
        "fn main() { let _ = ws_core::answer(); }\n",
    );
    write_file(
        &ws.join("crates/core/benches/perf.rs"),
        "fn main() { let _ = ws_core::answer(); }\n",
    );

    // Member 2: proc-macro crate (excluded)
    write_file(
        &ws.join("crates/macros/Cargo.toml"),
        r#"[package]
name = "ws-macros"
version = "0.1.0"
edition = "2021"
publish = false

[lib]
proc-macro = true
"#,
    );
    write_file(&ws.join("crates/macros/src/lib.rs"), "");

    // Generate real Cargo.lock offline before recording baseline BLAKE3 snapshot.
    generate_lockfile_offline(&ws);
    let orig_lock = fs::read(ws.join("Cargo.lock")).expect("read generated Cargo.lock");

    let before_ws = hash_tree_blake3(&ws);
    let before_sib_a = hash_tree_blake3(&sib_a);
    let before_sib_b = hash_tree_blake3(&sib_b);

    let discovered = discover_workspace(
        &ws,
        &DiscoverOptions {
            cargo_path: Some(cargo_bin()),
            ..DiscoverOptions::default()
        },
    )
    .unwrap();

    assert!(discovered.has_lockfile);
    assert_eq!(discovered.members.len(), 2);

    let core = &discovered.members[0];
    assert_eq!(core.name, "ws-core");
    assert_eq!(core.manifest_rel.as_str(), "crates/core/Cargo.toml");
    assert_eq!(core.targets.len(), 2);
    assert!(
        core.targets
            .iter()
            .any(|t| t.kind == TargetKind::Lib && t.rel_path.as_str() == "crates/core/src/lib.rs")
    );
    assert!(
        core.targets
            .iter()
            .any(|t| t.kind == TargetKind::Bin && t.rel_path.as_str() == "crates/core/src/main.rs")
    );
    assert_eq!(
        core.excluded,
        ExcludedTargets {
            proc_macro: 0,
            custom_build: 1,
            test: 1,
            example: 1,
            bench: 1,
        }
    );

    let macros = &discovered.members[1];
    assert_eq!(macros.name, "ws-macros");
    assert_eq!(macros.manifest_rel.as_str(), "crates/macros/Cargo.toml");
    assert!(macros.targets.is_empty());
    assert_eq!(macros.excluded.proc_macro, 1);

    let ws_excluded = discovered.excluded_targets_summary();
    assert_eq!(
        ws_excluded,
        ExcludedTargetsSummary {
            proc_macro: 1,
            custom_build: 1,
            test: 1,
            example: 1,
            bench: 1,
            inline_test_items: 0,
        }
    );
    assert_eq!(ws_excluded.total_targets(), 5);
    assert_eq!(ws_excluded.total(), 5);
    assert!(!ws_excluded.is_empty());

    let sib_names: Vec<&str> = discovered
        .siblings
        .iter()
        .map(|s| s.name.as_str())
        .collect();
    assert_eq!(
        sib_names,
        vec!["sib-a", "sib-b", "sib-build", "sib-dev", "sib-target"]
    );
    assert_eq!(discovered.siblings[0].slug, "00-sib-a");
    assert_eq!(discovered.siblings[1].slug, "01-sib-b");

    let scratch = prepare_scratch(
        &discovered,
        &ScratchOptions {
            parent_dir: Some(scratch_parent.clone()),
            ..ScratchOptions::default()
        },
        None,
    )
    .unwrap();

    // Cargo.lock is preserved verbatim in scratch.
    let scratch_lock = fs::read(scratch.workspace_root().join("Cargo.lock")).unwrap();
    assert_eq!(scratch_lock, orig_lock);

    // Every sibling directory was mirrored into <scratch>/siblings/<slug>.
    for sib in &discovered.siblings {
        assert!(scratch.sibling_root(&sib.slug).join("Cargo.toml").is_file());
    }

    // Rewritten manifests point inside <scratch>/siblings/<slug>, never back to host siblings.
    let rewritten_root = fs::read_to_string(scratch.workspace_root().join("Cargo.toml")).unwrap();
    assert!(
        rewritten_root.contains("../siblings/00-sib-a"),
        "{rewritten_root}"
    );
    let rewritten_core =
        fs::read_to_string(scratch.workspace_root().join("crates/core/Cargo.toml")).unwrap();
    assert!(
        rewritten_core.contains("../../../siblings/03-sib-dev"),
        "{rewritten_core}"
    );
    assert!(
        rewritten_core.contains("../../../siblings/02-sib-build"),
        "{rewritten_core}"
    );
    assert!(
        rewritten_core.contains("../../../siblings/04-sib-target"),
        "{rewritten_core}"
    );
    let rewritten_sib_a =
        fs::read_to_string(scratch.sibling_root("00-sib-a").join("Cargo.toml")).unwrap();
    assert!(rewritten_sib_a.contains("../01-sib-b"), "{rewritten_sib_a}");

    // Live offline locked cargo check inside scratch using dedicated CARGO_TARGET_DIR.
    let check_out = Command::new(cargo_bin())
        .current_dir(scratch.workspace_root())
        .args([
            "check",
            "--workspace",
            "--all-targets",
            "--offline",
            "--locked",
        ])
        .env("CARGO_TARGET_DIR", scratch.cargo_target_dir())
        .output()
        .expect("run cargo check inside scratch");
    assert!(
        check_out.status.success(),
        "cargo check --offline --locked inside scratch failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&check_out.stdout),
        String::from_utf8_lossy(&check_out.stderr),
    );
    assert!(
        scratch.cargo_target_dir().join("debug").is_dir(),
        "build artifacts must land inside dedicated scratch CARGO_TARGET_DIR"
    );

    let scratch_root = scratch.scratch_root().to_path_buf();
    drop(scratch);
    assert!(!scratch_root.exists());
    assert_eq!(fs::read_dir(&scratch_parent).unwrap().count(), 0);

    // Target repo and siblings remain byte-for-byte identical.
    assert_eq!(before_ws, hash_tree_blake3(&ws));
    assert_eq!(before_sib_a, hash_tree_blake3(&sib_a));
    assert_eq!(before_sib_b, hash_tree_blake3(&sib_b));
}

#[test]
fn inject_runtime_materializes_confined_crate_wires_manifests_and_preserves_target_repo() {
    let base = tempfile::tempdir().unwrap();
    let scratch_parent = base.path().join("scratch_parent");
    fs::create_dir_all(&scratch_parent).unwrap();

    // 1. Multi-crate workspace-shaped target (root [workspace] + production lib + excluded proc-macro).
    let ws = base.path().join("multi_ws");
    write_file(
        &ws.join("Cargo.toml"),
        r#"[workspace]
members = ["crates/app", "crates/macros"]
resolver = "2"
"#,
    );
    write_file(
        &ws.join("crates/app/Cargo.toml"),
        r#"[package]
name = "ws-app"
version = "0.1.0"
edition = "2024"
publish = false
"#,
    );
    write_file(
        &ws.join("crates/app/src/lib.rs"),
        r#"pub fn doubled(x: i32) -> i32 { x + x }

#[cfg(test)]
mod tests {
    #[test]
    fn doubles_value() {
        assert_eq!(super::doubled(21), 42);
    }
}
"#,
    );
    write_file(
        &ws.join("crates/macros/Cargo.toml"),
        r#"[package]
name = "ws-macros"
version = "0.1.0"
edition = "2024"
publish = false

[lib]
proc-macro = true
"#,
    );
    write_file(&ws.join("crates/macros/src/lib.rs"), "");

    let before_ws = hash_tree_blake3(&ws);
    let discovered_ws = discover_workspace(
        &ws,
        &DiscoverOptions {
            cargo_path: Some(cargo_bin()),
            ..DiscoverOptions::default()
        },
    )
    .unwrap();
    let scratch_ws = prepare_scratch(
        &discovered_ws,
        &ScratchOptions {
            parent_dir: Some(scratch_parent.clone()),
            ..ScratchOptions::default()
        },
        None,
    )
    .unwrap();

    // Over-limit max_mutant_id fails closed.
    let over_err = scratch_ws
        .inject_runtime(&discovered_ws, MAX_WORKSPACE_MUTANT_SITES + 1)
        .unwrap_err();
    assert!(matches!(over_err, ExecError::IpcContract { .. }));

    let injected_ws = scratch_ws.inject_runtime(&discovered_ws, 128).unwrap();
    assert_eq!(injected_ws.crate_dir, scratch_ws.runtime_crate_root());
    assert_eq!(injected_ws.max_mutant_id, 128);
    assert_eq!(injected_ws.bitset_words, 3);
    assert!(injected_ws.workspace_exclude_updated);
    assert_eq!(injected_ws.updated_manifests.len(), 1);
    assert_eq!(
        injected_ws.updated_manifests[0].as_str(),
        "crates/app/Cargo.toml"
    );

    // Generated config.rs reflects max_mutant_id = 128 and WORDS formula.
    let gen_cfg = fs::read_to_string(injected_ws.crate_dir.join("src/config.rs")).unwrap();
    assert!(gen_cfg.contains("MAX_MUTANT_ID: u32 = 128;"), "{gen_cfg}");
    assert!(
        gen_cfg.contains("WORDS: usize = (MAX_MUTANT_ID as usize / 64) + 1;"),
        "{gen_cfg}"
    );

    // Root [workspace].exclude contains "../__turtles_runtime" (and re-running inject_runtime is idempotent).
    let root_manifest_str =
        fs::read_to_string(scratch_ws.workspace_root().join("Cargo.toml")).unwrap();
    let root_manifest: toml::Value = toml::from_str(&root_manifest_str).unwrap();
    let exclude_entries: Vec<&str> = root_manifest["workspace"]["exclude"]
        .as_array()
        .expect("[workspace].exclude array")
        .iter()
        .map(|v| v.as_str().expect("exclude string"))
        .collect();
    assert_eq!(exclude_entries, vec!["../__turtles_runtime"]);

    let injected_again = scratch_ws.inject_runtime(&discovered_ws, 128).unwrap();
    assert_eq!(injected_again, injected_ws);

    // Production member manifest is wired to relative "../../../__turtles_runtime"; proc-macro member is untouched.
    let app_manifest_str =
        fs::read_to_string(scratch_ws.workspace_root().join("crates/app/Cargo.toml")).unwrap();
    let app_manifest: toml::Value = toml::from_str(&app_manifest_str).unwrap();
    assert_eq!(
        app_manifest["dependencies"][RUNTIME_CRATE_NAME]["path"].as_str(),
        Some("../../../__turtles_runtime")
    );
    let macros_manifest_str =
        fs::read_to_string(scratch_ws.workspace_root().join("crates/macros/Cargo.toml")).unwrap();
    assert!(!macros_manifest_str.contains(RUNTIME_CRATE_NAME));

    // Offline cargo check and cargo test succeed cleanly and do not run __turtles_runtime's own unit tests.
    let check_ws = Command::new(cargo_bin())
        .current_dir(scratch_ws.workspace_root())
        .args(["check", "--workspace", "--all-targets", "--offline"])
        .env("CARGO_TARGET_DIR", scratch_ws.cargo_target_dir())
        .output()
        .expect("run cargo check on injected workspace");
    assert!(
        check_ws.status.success(),
        "cargo check failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&check_ws.stdout),
        String::from_utf8_lossy(&check_ws.stderr),
    );

    let test_ws = Command::new(cargo_bin())
        .current_dir(scratch_ws.workspace_root())
        .args(["test", "--workspace", "--offline"])
        .env("CARGO_TARGET_DIR", scratch_ws.cargo_target_dir())
        .output()
        .expect("run cargo test on injected workspace");
    assert!(
        test_ws.status.success(),
        "cargo test failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&test_ws.stdout),
        String::from_utf8_lossy(&test_ws.stderr),
    );
    let test_ws_stdout = String::from_utf8_lossy(&test_ws.stdout);
    assert!(test_ws_stdout.contains("doubles_value"));
    assert!(!test_ws_stdout.contains("valid_wire_values_parse_correctly"));
    assert!(!test_ws_stdout.contains("reach_bitset_bounds_and_idempotency"));

    drop(scratch_ws);
    assert_eq!(
        before_ws,
        hash_tree_blake3(&ws),
        "target multi-crate repo must stay byte-for-byte immutable"
    );

    // 2. Single-package target (no [workspace] table, wired to "../__turtles_runtime").
    let single = base.path().join("single_pkg");
    write_file(
        &single.join("Cargo.toml"),
        r#"[package]
name = "single-injected"
version = "0.1.0"
edition = "2024"
publish = false
"#,
    );
    write_file(
        &single.join("src/lib.rs"),
        r#"pub fn ping() -> u32 { __turtles_runtime::active_mutant() }

#[cfg(test)]
mod tests {
    #[test]
    fn baseline_is_zero() {
        assert_eq!(super::ping(), 0);
    }
}
"#,
    );

    let before_single = hash_tree_blake3(&single);
    let discovered_single = discover_workspace(
        &single,
        &DiscoverOptions {
            cargo_path: Some(cargo_bin()),
            ..DiscoverOptions::default()
        },
    )
    .unwrap();
    let scratch_single = prepare_scratch(
        &discovered_single,
        &ScratchOptions {
            parent_dir: Some(scratch_parent.clone()),
            ..ScratchOptions::default()
        },
        None,
    )
    .unwrap();

    let injected_single = scratch_single
        .inject_runtime(&discovered_single, MAX_WORKSPACE_MUTANT_SITES)
        .unwrap();
    assert!(!injected_single.workspace_exclude_updated);
    assert_eq!(injected_single.bitset_words, 15_626);
    assert_eq!(injected_single.updated_manifests.len(), 1);
    assert_eq!(injected_single.updated_manifests[0].as_str(), "Cargo.toml");

    let single_manifest_str =
        fs::read_to_string(scratch_single.workspace_root().join("Cargo.toml")).unwrap();
    let single_manifest: toml::Value = toml::from_str(&single_manifest_str).unwrap();
    assert!(single_manifest.get("workspace").is_none());
    assert_eq!(
        single_manifest["dependencies"][RUNTIME_CRATE_NAME]["path"].as_str(),
        Some("../__turtles_runtime")
    );

    let check_single = Command::new(cargo_bin())
        .current_dir(scratch_single.workspace_root())
        .args(["check", "--all-targets", "--offline"])
        .env("CARGO_TARGET_DIR", scratch_single.cargo_target_dir())
        .output()
        .expect("run cargo check on single-package injected scratch");
    assert!(
        check_single.status.success(),
        "single-package cargo check failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&check_single.stdout),
        String::from_utf8_lossy(&check_single.stderr),
    );

    let test_single = Command::new(cargo_bin())
        .current_dir(scratch_single.workspace_root())
        .args(["test", "--offline"])
        .env("CARGO_TARGET_DIR", scratch_single.cargo_target_dir())
        .output()
        .expect("run cargo test on single-package injected scratch");
    assert!(
        test_single.status.success(),
        "single-package cargo test failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&test_single.stdout),
        String::from_utf8_lossy(&test_single.stderr),
    );
    let test_single_stdout = String::from_utf8_lossy(&test_single.stdout);
    assert!(test_single_stdout.contains("baseline_is_zero"));
    assert!(!test_single_stdout.contains("valid_wire_values_parse_correctly"));

    drop(scratch_single);
    assert_eq!(
        before_single,
        hash_tree_blake3(&single),
        "target single-package repo must stay byte-for-byte immutable"
    );
}

#[test]
fn discovery_branch_margin_transitive_depth_cap_same_name_tiebreak_and_multi_bin() {
    // 1. Transitive sibling chain exceeding MAX_SIBLING_MANIFEST_DEPTH (16) fails closed.
    let depth_base = tempfile::tempdir().unwrap();
    for idx in 0..=17usize {
        let sib = depth_base.path().join(format!("chain_{idx:02}"));
        let next_dep = if idx < 17 {
            format!(
                "\n[dependencies]\nchain_{:02} = {{ path = \"../chain_{:02}\" }}\n",
                idx + 1,
                idx + 1
            )
        } else {
            String::new()
        };
        write_file(
            &sib.join("Cargo.toml"),
            &format!(
                "[package]\nname = \"chain_{idx:02}\"\nversion = \"0.1.0\"\nedition = \"2021\"\n{next_dep}"
            ),
        );
        write_file(&sib.join("src/lib.rs"), "pub fn v() -> i32 { 1 }\n");
    }
    let ws_depth = depth_base.path().join("ws_depth");
    write_file(
        &ws_depth.join("Cargo.toml"),
        "[package]\nname = \"ws_depth\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\n[dependencies]\nchain_00 = { path = \"../chain_00\" }\n",
    );
    write_file(&ws_depth.join("src/lib.rs"), "pub fn v() -> i32 { 1 }\n");
    let err = discover_workspace(
        &ws_depth,
        &DiscoverOptions {
            cargo_path: Some(cargo_bin()),
            ..DiscoverOptions::default()
        },
    )
    .unwrap_err();
    assert!(matches!(err, ExecError::SiblingPathRejected { .. }));

    // 2. Multi-[[bin]] sharing identical src/main.rs path + same-name renamed sibling tie-break.
    let tie_base = tempfile::tempdir().unwrap();
    for (dir_name, val) in [("sib_z", 1), ("sib_a", 2)] {
        let sib = tie_base.path().join(dir_name);
        write_file(
            &sib.join("Cargo.toml"),
            "[package]\nname = \"dup-sib\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
        );
        write_file(
            &sib.join("src/lib.rs"),
            &format!("pub fn v() -> i32 {{ {val} }}\n"),
        );
    }
    let ws_tie = tie_base.path().join("ws_tie");
    write_file(
        &ws_tie.join("Cargo.toml"),
        r#"[package]
name = "ws_tie"
version = "0.1.0"
edition = "2021"

[[bin]]
name = "zeta"
path = "src/main.rs"

[[bin]]
name = "alpha"
path = "src/main.rs"

[dependencies]
dz = { package = "dup-sib", path = "../sib_z" }
da = { package = "dup-sib", path = "../sib_a" }
"#,
    );
    write_file(&ws_tie.join("src/main.rs"), "fn main() {}\n");
    let discovered = discover_workspace(
        &ws_tie,
        &DiscoverOptions {
            cargo_path: Some(cargo_bin()),
            ..DiscoverOptions::default()
        },
    )
    .unwrap();
    let bin_names: Vec<&str> = discovered.members[0]
        .targets
        .iter()
        .map(|t| t.name.as_str())
        .collect();
    assert_eq!(bin_names, vec!["alpha", "zeta"]);
    assert_eq!(discovered.siblings.len(), 2);
    assert!(discovered.siblings[0].source_root.ends_with("sib_a"));
    assert!(discovered.siblings[1].source_root.ends_with("sib_z"));

    // 3. Excluded target summary filtering by package name.
    let filtered = discovered.excluded_targets_summary_for_packages(&["ws_tie".to_owned()]);
    assert!(filtered.is_empty());

    // 4. Symlinked ancestor directory on sibling path fails closed on Unix.
    #[cfg(unix)]
    {
        use std::os::unix::fs::symlink;
        let sym_base = tempfile::tempdir().unwrap();
        let real_parent = sym_base.path().join("real_parent");
        let real_ws = real_parent.join("ws");
        let real_sib = real_parent.join("sib");
        write_file(
            &real_sib.join("Cargo.toml"),
            "[package]\nname = \"sib\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
        );
        write_file(&real_sib.join("src/lib.rs"), "pub fn v() -> i32 { 1 }\n");
        write_file(
            &real_ws.join("Cargo.toml"),
            "[package]\nname = \"ws\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\n[dependencies]\nsib = { path = \"../sib\" }\n",
        );
        write_file(&real_ws.join("src/lib.rs"), "pub fn v() -> i32 { 1 }\n");
        let link_parent = sym_base.path().join("link_parent");
        symlink(&real_parent, &link_parent).unwrap();
        let err = discover_workspace(
            &link_parent.join("ws"),
            &DiscoverOptions {
                cargo_path: Some(cargo_bin()),
                ..DiscoverOptions::default()
            },
        )
        .unwrap_err();
        assert!(matches!(err, ExecError::SiblingPathRejected { .. }));
    }
}

#[test]
fn scratch_mirror_preserves_owner_exec_strips_special_bits_and_runs_helper_script() {
    let base = tempfile::tempdir().unwrap();
    let ws = base.path().join("ws_exec");
    let sib = base.path().join("sib_exec");
    let native_target = base.path().join("native_target");
    let scratch_parent = base.path().join("scratch_parent");
    fs::create_dir_all(&native_target).unwrap();
    fs::create_dir_all(&scratch_parent).unwrap();

    write_file(
        &sib.join("Cargo.toml"),
        "[package]\nname = \"sib-exec\"\nversion = \"0.1.0\"\nedition = \"2024\"\npublish = false\n",
    );
    write_file(&sib.join("src/lib.rs"), "pub fn tag() -> u32 { 7 }\n");
    write_file(
        &sib.join("scripts/sib_helper.sh"),
        "#!/bin/sh\necho sib-ok\n",
    );
    write_file(&sib.join("data/sib_plain.txt"), "sib-plain\n");

    write_file(
        &ws.join("Cargo.toml"),
        r#"[package]
name = "ws-exec"
version = "0.1.0"
edition = "2024"
publish = false

[dependencies]
sib-exec = { path = "../sib_exec" }
"#,
    );
    write_file(
        &ws.join("src/lib.rs"),
        r#"pub fn compute(x: u32) -> u32 {
    x + sib_exec::tag()
}

#[cfg(test)]
mod tests {
    use std::path::Path;
    use std::process::Command;

    #[test]
    fn invokes_checked_in_helper_script() {
        let manifest_dir = Path::new(env!("CARGO_MANIFEST_DIR"));
        #[cfg(unix)]
        let out = Command::new(manifest_dir.join("scripts/helper.sh"))
            .output()
            .expect("execute checked-in helper.sh");
        #[cfg(windows)]
        let out = Command::new("cmd")
            .args(["/C", &manifest_dir.join("scripts/helper.cmd").to_string_lossy()])
            .output()
            .expect("execute checked-in helper.cmd");

        assert!(
            out.status.success(),
            "helper script failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        assert!(
            String::from_utf8_lossy(&out.stdout).contains("helper-ok"),
            "unexpected helper output: {:?}",
            String::from_utf8_lossy(&out.stdout)
        );
        assert_eq!(super::compute(5), 12);
    }
}
"#,
    );

    write_file(&ws.join("scripts/helper.sh"), "#!/bin/sh\necho helper-ok\n");
    write_file(&ws.join("scripts/helper.cmd"), "@echo helper-ok\r\n");
    write_file(&ws.join("scripts/exec_700.sh"), "#!/bin/sh\necho 700\n");
    write_file(&ws.join("scripts/exec_555.sh"), "#!/bin/sh\necho 555\n");
    write_file(&ws.join("scripts/exec_777.sh"), "#!/bin/sh\necho 777\n");
    write_file(
        &ws.join("scripts/exec_sticky_1755.sh"),
        "#!/bin/sh\necho sticky\n",
    );
    write_file(&ws.join("data/plain_644.txt"), "plain-644\n");
    write_file(&ws.join("data/plain_600.txt"), "plain-600\n");
    write_file(&ws.join("data/group_exec_655.txt"), "group-exec-655\n");

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;

        for (path, mode) in [
            (ws.join("scripts/helper.sh"), 0o755),
            (ws.join("scripts/exec_700.sh"), 0o700),
            (ws.join("scripts/exec_555.sh"), 0o555),
            (ws.join("scripts/exec_777.sh"), 0o777),
            (ws.join("data/plain_644.txt"), 0o644),
            (ws.join("data/plain_600.txt"), 0o600),
            (ws.join("data/group_exec_655.txt"), 0o655),
            (sib.join("scripts/sib_helper.sh"), 0o755),
            (sib.join("data/sib_plain.txt"), 0o655),
        ] {
            fs::set_permissions(&path, fs::Permissions::from_mode(mode)).unwrap();
        }

        // Setting the sticky bit on a regular file succeeds for unprivileged owners on Linux;
        // on BSD/macOS kernels that return EFTYPE for regular-file sticky bits, fall back to 0o755.
        let sticky_path = ws.join("scripts/exec_sticky_1755.sh");
        let sticky_res = fs::set_permissions(&sticky_path, fs::Permissions::from_mode(0o1755));
        #[cfg(target_os = "linux")]
        {
            sticky_res.expect("linux owner should be able to set sticky bit 0o1755");
            assert_ne!(
                fs::symlink_metadata(&sticky_path)
                    .unwrap()
                    .permissions()
                    .mode()
                    & 0o1000,
                0
            );
        }
        #[cfg(not(target_os = "linux"))]
        if sticky_res.is_err() {
            fs::set_permissions(&sticky_path, fs::Permissions::from_mode(0o755)).unwrap();
        }
    }

    generate_lockfile_offline(&ws);
    let before_ws = hash_tree_blake3(&ws);
    let before_sib = hash_tree_blake3(&sib);

    // Native `cargo test` passes with the checked-in helper script.
    let native_out = Command::new(cargo_bin())
        .current_dir(&ws)
        .args(["test", "--offline", "--locked"])
        .env("CARGO_TARGET_DIR", &native_target)
        .output()
        .expect("run native cargo test");
    assert!(
        native_out.status.success(),
        "native cargo test failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&native_out.stdout),
        String::from_utf8_lossy(&native_out.stderr)
    );

    let discovered = discover_workspace(
        &ws,
        &DiscoverOptions {
            cargo_path: Some(cargo_bin()),
            ..DiscoverOptions::default()
        },
    )
    .unwrap();
    let scratch = prepare_scratch(
        &discovered,
        &ScratchOptions {
            parent_dir: Some(scratch_parent),
            ..ScratchOptions::default()
        },
        None,
    )
    .unwrap();

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;

        let check_mode = |path: &Path, expected: u32| {
            let actual = fs::symlink_metadata(path).unwrap().permissions().mode() & 0o7777;
            assert_eq!(
                actual,
                expected,
                "expected mode {expected:#o} at {}, got {actual:#o}",
                path.display()
            );
        };

        let ws_scratch = scratch.workspace_root();
        check_mode(scratch.scratch_root(), 0o700);
        check_mode(&ws_scratch.join("scripts/helper.sh"), 0o755);
        check_mode(&ws_scratch.join("scripts/exec_700.sh"), 0o700);
        check_mode(&ws_scratch.join("scripts/exec_555.sh"), 0o755);
        check_mode(&ws_scratch.join("scripts/exec_777.sh"), 0o755);
        check_mode(&ws_scratch.join("scripts/exec_sticky_1755.sh"), 0o755);
        check_mode(&ws_scratch.join("data/plain_644.txt"), 0o644);
        check_mode(&ws_scratch.join("data/plain_600.txt"), 0o600);
        check_mode(&ws_scratch.join("data/group_exec_655.txt"), 0o655);

        let sib_slug = &discovered.siblings[0].slug;
        let sib_scratch = scratch.sibling_root(sib_slug);
        check_mode(&sib_scratch.join("scripts/sib_helper.sh"), 0o755);
        check_mode(&sib_scratch.join("data/sib_plain.txt"), 0o655);
    }

    // Scratch `cargo test` executes the mirrored helper script identically to native `cargo test`.
    let scratch_out = Command::new(cargo_bin())
        .current_dir(scratch.workspace_root())
        .args(["test", "--offline", "--locked"])
        .env("CARGO_TARGET_DIR", scratch.cargo_target_dir())
        .output()
        .expect("run scratch cargo test");
    assert!(
        scratch_out.status.success(),
        "scratch cargo test failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&scratch_out.stdout),
        String::from_utf8_lossy(&scratch_out.stderr)
    );
    assert!(
        String::from_utf8_lossy(&scratch_out.stdout).contains("invokes_checked_in_helper_script")
    );

    drop(scratch);
    assert_eq!(before_ws, hash_tree_blake3(&ws));
    assert_eq!(before_sib, hash_tree_blake3(&sib));

    // Symlinked script trap fails closed with ExecError::ScratchMirror.
    #[cfg(unix)]
    {
        use std::os::unix::fs::symlink;
        let outside = base.path().join("outside_secret.sh");
        write_file(&outside, "#!/bin/sh\necho escaped\n");
        symlink(&outside, ws.join("scripts/escape.sh")).unwrap();
        let err = prepare_scratch(&discovered, &ScratchOptions::default(), None).unwrap_err();
        assert!(matches!(err, ExecError::ScratchMirror { .. }));
    }
}

#[test]
fn reusable_scratch_preserves_and_updates_owner_exec_mode_without_mutating_target() {
    let base = tempfile::tempdir().unwrap();
    let ws = base.path().join("ws_reuse_exec");
    let pool = base.path().join("pool");
    fs::create_dir_all(&pool).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&pool, fs::Permissions::from_mode(0o700)).unwrap();
    }

    write_file(
        &ws.join("Cargo.toml"),
        "[package]\nname = \"ws-reuse-exec\"\nversion = \"0.1.0\"\nedition = \"2024\"\npublish = false\n",
    );
    write_file(&ws.join("src/lib.rs"), "pub fn val() -> u32 { 1 }\n");
    write_file(&ws.join("scripts/run.sh"), "#!/bin/sh\necho run\n");
    write_file(&ws.join("scripts/toggle.sh"), "#!/bin/sh\necho toggle\n");

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(ws.join("scripts/run.sh"), fs::Permissions::from_mode(0o755)).unwrap();
        fs::set_permissions(
            ws.join("scripts/toggle.sh"),
            fs::Permissions::from_mode(0o644),
        )
        .unwrap();
    }

    let discovered = discover_workspace(
        &ws,
        &DiscoverOptions {
            cargo_path: Some(cargo_bin()),
            ..DiscoverOptions::default()
        },
    )
    .unwrap();
    let opts = ScratchReuseOptions::new(&pool);

    // 1. Fresh slot mirrors sanitized safe POSIX modes (0o755 / 0o644) cleanly while keeping scratch root 0o700.
    let before_first = hash_tree_blake3(&ws);
    let mut first = prepare_reusable_scratch(&discovered, &opts, None).unwrap();
    assert!(!first.reused);
    let scratch_run = first.scratch.workspace_root().join("scripts/run.sh");
    #[cfg(unix)]
    let scratch_toggle = first.scratch.workspace_root().join("scripts/toggle.sh");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(
            fs::symlink_metadata(first.scratch.scratch_root())
                .unwrap()
                .permissions()
                .mode()
                & 0o7777,
            0o700
        );
        assert_eq!(
            fs::symlink_metadata(&scratch_run)
                .unwrap()
                .permissions()
                .mode()
                & 0o7777,
            0o755
        );
        assert_eq!(
            fs::symlink_metadata(&scratch_toggle)
                .unwrap()
                .permissions()
                .mode()
                & 0o7777,
            0o644
        );
    }
    let run_mtime = fs::symlink_metadata(&scratch_run)
        .unwrap()
        .modified()
        .unwrap();
    first.scratch.mark_ready().unwrap();
    drop(first);
    assert_eq!(before_first, hash_tree_blake3(&ws));

    // 2. Unchanged reuse preserves both 0o755 mode and mtime for Cargo incremental warmth.
    let mut second = prepare_reusable_scratch(&discovered, &opts, None).unwrap();
    assert!(second.reused);
    assert_eq!(
        fs::symlink_metadata(&scratch_run)
            .unwrap()
            .modified()
            .unwrap(),
        run_mtime
    );
    second.scratch.mark_ready().unwrap();
    drop(second);
    assert_eq!(before_first, hash_tree_blake3(&ws));

    // 3. Toggling target mode with identical bytes updates scratch 0o644 <-> 0o755 <-> 0o700 cleanly.
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;

        fs::set_permissions(
            ws.join("scripts/toggle.sh"),
            fs::Permissions::from_mode(0o755),
        )
        .unwrap();
        let before_third = hash_tree_blake3(&ws);
        let mut third = prepare_reusable_scratch(&discovered, &opts, None).unwrap();
        assert!(third.reused);
        assert_eq!(
            fs::symlink_metadata(&scratch_toggle)
                .unwrap()
                .permissions()
                .mode()
                & 0o7777,
            0o755
        );
        assert_eq!(
            fs::symlink_metadata(&scratch_run)
                .unwrap()
                .modified()
                .unwrap(),
            run_mtime
        );
        third.scratch.mark_ready().unwrap();
        drop(third);
        assert_eq!(before_third, hash_tree_blake3(&ws));

        fs::set_permissions(
            ws.join("scripts/toggle.sh"),
            fs::Permissions::from_mode(0o644),
        )
        .unwrap();
        let before_fourth = hash_tree_blake3(&ws);
        let mut fourth = prepare_reusable_scratch(&discovered, &opts, None).unwrap();
        assert!(fourth.reused);
        assert_eq!(
            fs::symlink_metadata(&scratch_toggle)
                .unwrap()
                .permissions()
                .mode()
                & 0o7777,
            0o644
        );
        fourth.scratch.mark_ready().unwrap();
        drop(fourth);
        assert_eq!(before_fourth, hash_tree_blake3(&ws));
    }
}

#[test]
fn scratch_mirrors_source_faithful_safe_posix_permissions_and_full_exec_bits() {
    let base = tempfile::tempdir().unwrap();
    let ws = base.path().join("ws_exec_bits");
    let native_target = base.path().join("native_target");
    let pool_dir = base.path().join("reuse_pool");
    fs::create_dir_all(&pool_dir).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&pool_dir, fs::Permissions::from_mode(0o700)).unwrap();
    }

    write_file(
        &ws.join("Cargo.toml"),
        r#"[package]
name = "ws-exec-bits"
version = "0.1.0"
edition = "2024"
publish = false
"#,
    );
    write_file(
        &ws.join("src/lib.rs"),
        r#"pub fn ping() -> u32 { 1 }

#[cfg(test)]
mod tests {
    use std::path::Path;
    use std::process::Command;

    #[test]
    fn checked_in_script_retains_full_exec_bits_and_runs() {
        let manifest_dir = Path::new(env!("CARGO_MANIFEST_DIR"));
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let script = manifest_dir.join("scripts/check.sh");
            let mode = std::fs::metadata(&script).unwrap().permissions().mode();
            assert_eq!(
                mode & 0o111,
                0o111,
                "expected full POSIX exec bits (0o111) on {}, got {:#o}",
                script.display(),
                mode & 0o7777
            );
            let out = Command::new(&script).output().expect("execute check.sh");
            assert!(out.status.success());
            assert!(String::from_utf8_lossy(&out.stdout).contains("exec-bits-ok"));
        }
        #[cfg(windows)]
        {
            let out = Command::new("cmd")
                .args(["/C", &manifest_dir.join("scripts/check.cmd").to_string_lossy()])
                .output()
                .expect("execute check.cmd");
            assert!(out.status.success());
            assert!(String::from_utf8_lossy(&out.stdout).contains("exec-bits-ok"));
        }
        assert_eq!(super::ping(), 1);
    }
}
"#,
    );
    write_file(
        &ws.join("scripts/check.sh"),
        "#!/bin/sh\necho exec-bits-ok\n",
    );
    write_file(&ws.join("scripts/check.cmd"), "@echo exec-bits-ok\r\n");
    write_file(
        &ws.join("scripts/world_writable.sh"),
        "#!/bin/sh\necho ww\n",
    );
    write_file(&ws.join("data/readonly_444.txt"), "readonly\n");

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(
            ws.join("scripts/check.sh"),
            fs::Permissions::from_mode(0o755),
        )
        .unwrap();
        fs::set_permissions(
            ws.join("scripts/world_writable.sh"),
            fs::Permissions::from_mode(0o777),
        )
        .unwrap();
        fs::set_permissions(
            ws.join("data/readonly_444.txt"),
            fs::Permissions::from_mode(0o444),
        )
        .unwrap();
    }

    generate_lockfile_offline(&ws);
    let before = hash_tree_blake3(&ws);

    // Native `cargo test` passes with `mode & 0o111 == 0o111`.
    let native_out = Command::new(cargo_bin())
        .current_dir(&ws)
        .args(["test", "--offline", "--locked"])
        .env("CARGO_TARGET_DIR", &native_target)
        .output()
        .expect("run native cargo test");
    assert!(
        native_out.status.success(),
        "native cargo test failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&native_out.stdout),
        String::from_utf8_lossy(&native_out.stderr)
    );

    let discovered = discover_workspace(
        &ws,
        &DiscoverOptions {
            cargo_path: Some(cargo_bin()),
            ..DiscoverOptions::default()
        },
    )
    .unwrap();

    // Ephemeral scratch preserves 0o755 / strips 0o022 / keeps owner-writable 0o644 / keeps root 0o700.
    let eph = prepare_scratch(&discovered, &ScratchOptions::default(), None).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(
            fs::symlink_metadata(eph.scratch_root())
                .unwrap()
                .permissions()
                .mode()
                & 0o7777,
            0o700
        );
        assert_eq!(
            fs::symlink_metadata(eph.workspace_root().join("scripts/check.sh"))
                .unwrap()
                .permissions()
                .mode()
                & 0o7777,
            0o755
        );
        assert_eq!(
            fs::symlink_metadata(eph.workspace_root().join("scripts/world_writable.sh"))
                .unwrap()
                .permissions()
                .mode()
                & 0o7777,
            0o755
        );
        assert_eq!(
            fs::symlink_metadata(eph.workspace_root().join("data/readonly_444.txt"))
                .unwrap()
                .permissions()
                .mode()
                & 0o7777,
            0o644
        );
    }
    let eph_out = Command::new(cargo_bin())
        .current_dir(eph.workspace_root())
        .args(["test", "--offline", "--locked"])
        .env("CARGO_TARGET_DIR", eph.cargo_target_dir())
        .output()
        .expect("run ephemeral scratch cargo test");
    assert!(
        eph_out.status.success(),
        "ephemeral scratch cargo test failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&eph_out.stdout),
        String::from_utf8_lossy(&eph_out.stderr)
    );
    drop(eph);

    // Reusable scratch mirrors identical safe POSIX permissions and passes the same baseline test.
    let mut reuse =
        prepare_reusable_scratch(&discovered, &ScratchReuseOptions::new(&pool_dir), None).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(
            fs::symlink_metadata(reuse.scratch.scratch_root())
                .unwrap()
                .permissions()
                .mode()
                & 0o7777,
            0o700
        );
        assert_eq!(
            fs::symlink_metadata(reuse.scratch.workspace_root().join("scripts/check.sh"))
                .unwrap()
                .permissions()
                .mode()
                & 0o7777,
            0o755
        );
    }
    let reuse_out = Command::new(cargo_bin())
        .current_dir(reuse.scratch.workspace_root())
        .args(["test", "--offline", "--locked"])
        .env("CARGO_TARGET_DIR", reuse.scratch.cargo_target_dir())
        .output()
        .expect("run reusable scratch cargo test");
    assert!(
        reuse_out.status.success(),
        "reusable scratch cargo test failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&reuse_out.stdout),
        String::from_utf8_lossy(&reuse_out.stderr)
    );
    reuse.scratch.mark_ready().unwrap();
    drop(reuse);

    assert_eq!(before, hash_tree_blake3(&ws));
}

#[test]
fn discover_workspace_gates_required_features_and_preserves_offline_locked() {
    let base = tempfile::tempdir().unwrap();
    let ws = base.path().join("feature_ws");

    write_file(
        &ws.join("Cargo.toml"),
        r#"[workspace]
members = ["crates/core", "crates/opt_helper"]
resolver = "2"
"#,
    );
    write_file(
        &ws.join("crates/opt_helper/Cargo.toml"),
        r#"[package]
name = "opt_helper"
version = "0.1.0"
edition = "2024"
publish = false

[features]
default = []
boost = []

[[bin]]
name = "boost_tool"
path = "src/bin/boost_tool.rs"
required-features = ["boost"]
"#,
    );
    write_file(
        &ws.join("crates/opt_helper/src/lib.rs"),
        "pub fn helper_val() -> i32 { 7 }\n",
    );
    write_file(
        &ws.join("crates/opt_helper/src/bin/boost_tool.rs"),
        "fn main() { let _ = opt_helper::helper_val(); }\n",
    );

    write_file(
        &ws.join("crates/core/Cargo.toml"),
        r#"[package]
name = "core_pkg"
version = "0.1.0"
edition = "2024"
publish = false

[dependencies]
opt_helper = { path = "../opt_helper", optional = true }

[features]
default = ["std_mode"]
std_mode = []
extra = ["dep:opt_helper", "opt_helper?/boost"]
chained = ["extra"]

[[bin]]
name = "default_cli"
path = "src/bin/default_cli.rs"
required-features = ["std_mode"]

[[bin]]
name = "extra_cli"
path = "src/bin/extra_cli.rs"
required-features = ["extra"]
"#,
    );
    write_file(&ws.join("crates/core/build.rs"), "fn main() {}\n");
    write_file(
        &ws.join("crates/core/src/lib.rs"),
        "pub fn add(a: i32, b: i32) -> i32 { a + b }\n",
    );
    write_file(
        &ws.join("crates/core/src/bin/default_cli.rs"),
        "fn main() { let _ = core_pkg::add(1, 2); }\n",
    );
    write_file(
        &ws.join("crates/core/src/bin/extra_cli.rs"),
        "fn main() { let _ = core_pkg::add(3, 4); }\n",
    );
    write_file(
        &ws.join("crates/core/tests/it.rs"),
        "#[test] fn ok() { assert_eq!(core_pkg::add(1, 2), 3); }\n",
    );
    write_file(
        &ws.join("crates/core/examples/ex.rs"),
        "fn main() { let _ = core_pkg::add(1, 2); }\n",
    );
    write_file(
        &ws.join("crates/core/benches/bn.rs"),
        "fn main() { let _ = core_pkg::add(1, 2); }\n",
    );

    generate_lockfile_offline(&ws);
    let before = hash_tree_blake3(&ws);

    // 1. Default features: std_mode active, extra + boost inactive; excluded targets stay excluded.
    let default_ws = discover_workspace(
        &ws,
        &DiscoverOptions {
            cargo_path: Some(cargo_bin()),
            ..DiscoverOptions::default()
        },
    )
    .unwrap();
    assert!(default_ws.has_lockfile);
    let core_default = default_ws
        .members
        .iter()
        .find(|m| m.name == "core_pkg")
        .unwrap();
    let core_default_bins: Vec<&str> = core_default
        .targets
        .iter()
        .map(|t| t.name.as_str())
        .collect();
    assert_eq!(core_default_bins, vec!["default_cli", "core_pkg"]);
    assert!(
        core_default
            .extra_target_paths
            .iter()
            .any(|p| p.as_str() == "crates/core/src/bin/extra_cli.rs")
    );
    assert_eq!(core_default.excluded.custom_build, 1);
    assert_eq!(core_default.excluded.test, 1);
    assert_eq!(core_default.excluded.example, 1);
    assert_eq!(core_default.excluded.bench, 1);

    let helper_default = default_ws
        .members
        .iter()
        .find(|m| m.name == "opt_helper")
        .unwrap();
    assert_eq!(
        helper_default
            .targets
            .iter()
            .map(|t| t.name.as_str())
            .collect::<Vec<_>>(),
        vec!["opt_helper"]
    );
    assert!(
        helper_default
            .extra_target_paths
            .iter()
            .any(|p| p.as_str() == "crates/opt_helper/src/bin/boost_tool.rs")
    );

    // 2. --no-default-features drops default_cli as well.
    let no_default_ws = discover_workspace(
        &ws,
        &DiscoverOptions {
            cargo_path: Some(cargo_bin()),
            no_default_features: true,
            ..DiscoverOptions::default()
        },
    )
    .unwrap();
    let core_no_def = no_default_ws
        .members
        .iter()
        .find(|m| m.name == "core_pkg")
        .unwrap();
    assert_eq!(
        core_no_def
            .targets
            .iter()
            .map(|t| t.name.as_str())
            .collect::<Vec<_>>(),
        vec!["core_pkg"]
    );
    assert!(
        core_no_def
            .extra_target_paths
            .iter()
            .any(|p| p.as_str() == "crates/core/src/bin/default_cli.rs")
    );

    // 3. --no-default-features --features chained activates extra -> dep:opt_helper -> opt_helper?/boost transitively.
    let chained_ws = discover_workspace(
        &ws,
        &DiscoverOptions {
            cargo_path: Some(cargo_bin()),
            features: vec!["chained".to_owned(), "chained".to_owned()],
            no_default_features: true,
            ..DiscoverOptions::default()
        },
    )
    .unwrap();
    let core_chained = chained_ws
        .members
        .iter()
        .find(|m| m.name == "core_pkg")
        .unwrap();
    assert_eq!(
        core_chained
            .targets
            .iter()
            .map(|t| t.name.as_str())
            .collect::<Vec<_>>(),
        vec!["extra_cli", "core_pkg"]
    );
    let helper_chained = chained_ws
        .members
        .iter()
        .find(|m| m.name == "opt_helper")
        .unwrap();
    assert_eq!(
        helper_chained
            .targets
            .iter()
            .map(|t| t.name.as_str())
            .collect::<Vec<_>>(),
        vec!["boost_tool", "opt_helper"]
    );

    // 4. Qualified pkg/feature and --all-features enable gated bins without mutating target repo.
    let qualified_ws = discover_workspace(
        &ws,
        &DiscoverOptions {
            cargo_path: Some(cargo_bin()),
            features: vec!["opt_helper/boost".to_owned()],
            no_default_features: true,
            ..DiscoverOptions::default()
        },
    )
    .unwrap();
    let helper_qual = qualified_ws
        .members
        .iter()
        .find(|m| m.name == "opt_helper")
        .unwrap();
    assert_eq!(
        helper_qual
            .targets
            .iter()
            .map(|t| t.name.as_str())
            .collect::<Vec<_>>(),
        vec!["boost_tool", "opt_helper"]
    );

    let all_ws = discover_workspace(
        &ws,
        &DiscoverOptions {
            cargo_path: Some(cargo_bin()),
            all_features: true,
            ..DiscoverOptions::default()
        },
    )
    .unwrap();
    let core_all = all_ws
        .members
        .iter()
        .find(|m| m.name == "core_pkg")
        .unwrap();
    assert_eq!(
        core_all
            .targets
            .iter()
            .map(|t| t.name.as_str())
            .collect::<Vec<_>>(),
        vec!["default_cli", "extra_cli", "core_pkg"]
    );
    assert_eq!(core_all.excluded.custom_build, 1);
    assert_eq!(core_all.excluded.test, 1);
    assert_eq!(core_all.excluded.example, 1);
    assert_eq!(core_all.excluded.bench, 1);

    assert_eq!(before, hash_tree_blake3(&ws));
}
