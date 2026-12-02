use std::collections::BTreeMap;
use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::{Arc, Weak};
use std::time::Duration;

use opentelemetry::metrics::MeterProvider;
use opentelemetry_sdk::error::OTelSdkResult;
use opentelemetry_sdk::metrics::data::{AggregatedMetrics, MetricData, ResourceMetrics};
use opentelemetry_sdk::metrics::reader::MetricReader;
use opentelemetry_sdk::metrics::{
    InstrumentKind, ManualReader, Pipeline, SdkMeterProvider, Temporality,
};
use turtles_exec::{
    DiscoverOptions, ExcludedTargets, ExcludedTargetsSummary, ExecError, RUNTIME_CRATE_NAME,
    ScratchMetrics, ScratchOptions, TargetKind, discover_workspace, prepare_scratch,
};
use turtles_model::MAX_WORKSPACE_MUTANT_SITES;

#[derive(Debug, Clone)]
struct SharedManualReader(Arc<ManualReader>);

impl SharedManualReader {
    fn new() -> Self {
        Self(Arc::new(ManualReader::builder().build()))
    }
}

impl MetricReader for SharedManualReader {
    fn register_pipeline(&self, pipeline: Weak<Pipeline>) {
        self.0.register_pipeline(pipeline);
    }

    fn collect(&self, rm: &mut ResourceMetrics) -> OTelSdkResult {
        self.0.collect(rm)
    }

    fn force_flush(&self) -> OTelSdkResult {
        self.0.force_flush()
    }

    fn shutdown_with_timeout(&self, timeout: Duration) -> OTelSdkResult {
        self.0.shutdown_with_timeout(timeout)
    }

    fn temporality(&self, kind: InstrumentKind) -> Temporality {
        self.0.temporality(kind)
    }
}

fn cargo_bin() -> PathBuf {
    env::var_os("CARGO")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("cargo"))
}

fn write_file(path: &Path, content: &str) {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).expect("create parent dirs");
    }
    fs::write(path, content).expect("write fixture file");
}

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

    let reader = SharedManualReader::new();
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
