mod common;

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::time::Duration;

use common::{mid, rel};
use turtles_exec::{
    CancellationToken, DiscoverOptions, ExecError, ProcessCargoBuildRunner, PruneConfig,
    ScratchOptions, discover_workspace, prepare_scratch, prune_and_build_workspace,
};
use turtles_model::{
    AttributionSpan, ExitCode, FnValuePrologueContext, MutantId, MutantSpanKind, PruneResplicer,
    RespliceResult, TurtlesError, WorkspaceAttributionMap, WorkspaceRelPath,
    open_confined_truncate_writable,
};

fn snapshot_tree_blake3(root: &Path) -> BTreeMap<String, [u8; 32]> {
    let mut map = BTreeMap::new();
    let mut stack = vec![(root.to_path_buf(), String::new())];
    while let Some((dir, prefix)) = stack.pop() {
        let mut entries: Vec<_> = fs::read_dir(&dir).unwrap().map(|e| e.unwrap()).collect();
        entries.sort_by_key(|e| e.file_name());
        for entry in entries {
            let name = entry.file_name().to_string_lossy().into_owned();
            if name == "target" {
                continue;
            }
            let full = dir.join(&name);
            let child_rel = if prefix.is_empty() {
                name
            } else {
                format!("{prefix}/{name}")
            };
            let meta = fs::symlink_metadata(&full).unwrap();
            if meta.file_type().is_dir() {
                stack.push((full, child_rel));
            } else if meta.file_type().is_file() {
                let bytes = fs::read(&full).unwrap();
                map.insert(child_rel, *blake3::hash(&bytes).as_bytes());
            }
        }
    }
    map
}

/// Renders a single binary switch expression with exact `AttributionSpan`s without depending on
/// `turtles-rewrite` (preserving the strict 6-crate acyclic DAG).
fn render_binary_switch(
    prefix: &str,
    lhs: &str,
    rhs: &str,
    orig_op: &str,
    arms: &[(MutantId, &str)],
    disabled: &BTreeSet<MutantId>,
    suffix: &str,
) -> (String, Vec<AttributionSpan>, Vec<MutantId>) {
    let active: Vec<(MutantId, &str)> = arms
        .iter()
        .copied()
        .filter(|(id, _)| !disabled.contains(id))
        .collect();
    if active.is_empty() {
        return (
            format!("{prefix}{lhs} {orig_op} {rhs}{suffix}"),
            Vec::new(),
            Vec::new(),
        );
    }

    let mut out = String::from(prefix);
    let wrapper_start = out.len();
    let site_id = active[0].0.get();
    out.push_str(&format!(
        "{{ ::__turtles_runtime::record_reach({site_id}); let __turtles_l = {lhs}; let __turtles_r = {rhs}; match ::__turtles_runtime::active_mutant() {{ "
    ));

    let mut spans = Vec::new();
    for &(id, op) in &active {
        let arm_start = out.len();
        out.push_str(&format!("{} => __turtles_l {op} __turtles_r", id.get()));
        let arm_end = out.len();
        spans.push(AttributionSpan {
            start_byte: arm_start,
            end_byte: arm_end,
            kind: MutantSpanKind::Arm(id),
        });
        out.push_str(", ");
    }
    out.push_str(&format!("_ => __turtles_l {orig_op} __turtles_r }} }}"));
    let wrapper_end = out.len();
    let active_ids: Vec<MutantId> = active.iter().map(|(id, _)| *id).collect();
    spans.push(AttributionSpan {
        start_byte: wrapper_start,
        end_byte: wrapper_end,
        kind: MutantSpanKind::NodeWrapper(active_ids.clone()),
    });
    out.push_str(suffix);
    (out, spans, active_ids)
}

struct FileSpec {
    rel_path: WorkspaceRelPath,
    prefix: String,
    lhs: String,
    rhs: String,
    orig_op: String,
    arms: Vec<(MutantId, &'static str)>,
    suffix: String,
}

struct FixtureResplicer {
    scratch_ws_root: PathBuf,
    files: Vec<FileSpec>,
}

impl FixtureResplicer {
    fn write_all(
        &self,
        disabled: &BTreeSet<MutantId>,
    ) -> Result<
        (
            Vec<WorkspaceRelPath>,
            Vec<MutantId>,
            WorkspaceAttributionMap,
        ),
        TurtlesError,
    > {
        let mut updated = Vec::new();
        let mut active_ids = Vec::new();
        let mut map = WorkspaceAttributionMap::new();

        for spec in &self.files {
            let (content, spans, file_active) = render_binary_switch(
                &spec.prefix,
                &spec.lhs,
                &spec.rhs,
                &spec.orig_op,
                &spec.arms,
                disabled,
                &spec.suffix,
            );
            let mut file = open_confined_truncate_writable(&self.scratch_ws_root, &spec.rel_path)?;
            file.write_all(content.as_bytes()).unwrap();
            map.insert(spec.rel_path.clone(), spans);
            active_ids.extend(file_active);
            updated.push(spec.rel_path.clone());
        }

        Ok((updated, active_ids, map))
    }
}

impl PruneResplicer for FixtureResplicer {
    fn resplice_disabled(
        &mut self,
        disabled_ids: &BTreeSet<MutantId>,
    ) -> Result<RespliceResult, TurtlesError> {
        let (updated_files, active_mutant_ids, attribution_map) = self.write_all(disabled_ids)?;
        Ok(RespliceResult {
            updated_files,
            active_mutant_ids,
            attribution_map,
        })
    }
}

#[test]
fn single_round_prune_drops_unviable_arm_preserves_viable_sibling_and_target_repo() {
    let target = tempfile::tempdir().unwrap();
    fs::create_dir_all(target.path().join("src")).unwrap();
    fs::write(
        target.path().join("Cargo.toml"),
        "[package]\nname = \"vec2_demo\"\nversion = \"0.1.0\"\nedition = \"2024\"\n",
    )
    .unwrap();
    let lib_orig = r#"use std::ops::{Add, Mul};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Vec2(pub i32);

impl Add for Vec2 {
    type Output = Self;
    fn add(self, rhs: Self) -> Self { Self(self.0 + rhs.0) }
}

impl Mul for Vec2 {
    type Output = Self;
    fn mul(self, rhs: Self) -> Self { Self(self.0 * rhs.0) }
}

pub fn combine(a: Vec2, b: Vec2) -> Vec2 {
    a + b
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn adds_vec2() {
        assert_eq!(combine(Vec2(2), Vec2(3)), Vec2(5));
    }
}
"#;
    fs::write(target.path().join("src/lib.rs"), lib_orig).unwrap();
    let before_hash = snapshot_tree_blake3(target.path());

    let ws = discover_workspace(target.path(), &DiscoverOptions::default()).unwrap();
    let scratch = prepare_scratch(&ws, &ScratchOptions::default(), None).unwrap();
    scratch.inject_runtime(&ws, 2).unwrap();

    let (prefix, suffix) = lib_orig.split_once("a + b").unwrap();
    let mut resplicer = FixtureResplicer {
        scratch_ws_root: scratch.workspace_root(),
        files: vec![FileSpec {
            rel_path: rel("src/lib.rs"),
            prefix: prefix.to_owned(),
            lhs: "a".to_owned(),
            rhs: "b".to_owned(),
            orig_op: "+".to_owned(),
            arms: vec![(mid(1), "-"), (mid(2), "*")],
            suffix: suffix.to_owned(),
        }],
    };
    let (_, active_ids, map) = resplicer.write_all(&BTreeSet::new()).unwrap();

    let cfg = PruneConfig {
        max_prune_iterations: 4,
        build_timeout: Duration::from_secs(120),
        cargo_path: None,
        offline: true,
        ..PruneConfig::default()
    };
    let cancel = CancellationToken::new();
    let outcome = prune_and_build_workspace(
        &scratch,
        &mut resplicer,
        map,
        active_ids,
        &ProcessCargoBuildRunner,
        &cfg,
        &cancel,
        None,
    )
    .expect("single-round prune should converge cleanly");

    assert_eq!(outcome.iterations, 1);
    assert_eq!(outcome.pruned_mutant_ids, [mid(1)].into_iter().collect());
    assert_eq!(outcome.active_mutant_ids, vec![mid(2)]);
    assert!(
        !outcome.compiled_test_binaries.is_empty(),
        "expected compiled test binary from single build"
    );
    assert!(outcome.compiled_test_binaries[0].executable.is_file());
    assert_eq!(
        snapshot_tree_blake3(target.path()),
        before_hash,
        "target repository must remain byte-for-byte unmodified"
    );
}

#[test]
fn multi_round_cascading_prune_converges_and_cap_overflow_aborts_fail_closed() {
    let target = tempfile::tempdir().unwrap();
    fs::create_dir_all(target.path().join("crates/crate_a/src")).unwrap();
    fs::create_dir_all(target.path().join("crates/crate_b/src")).unwrap();

    fs::write(
        target.path().join("Cargo.toml"),
        "[workspace]\nresolver = \"3\"\nmembers = [\"crates/crate_a\", \"crates/crate_b\"]\n",
    )
    .unwrap();
    fs::write(
        target.path().join("crates/crate_a/Cargo.toml"),
        "[package]\nname = \"crate_a\"\nversion = \"0.1.0\"\nedition = \"2024\"\n",
    )
    .unwrap();
    fs::write(
        target.path().join("crates/crate_b/Cargo.toml"),
        "[package]\nname = \"crate_b\"\nversion = \"0.1.0\"\nedition = \"2024\"\n\n[dependencies]\ncrate_a = { path = \"../crate_a\" }\n",
    )
    .unwrap();

    let a_orig = r#"use std::ops::{Add, Mul};
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Meters(pub i32);
impl Add for Meters {
    type Output = Self;
    fn add(self, rhs: Self) -> Self { Self(self.0 + rhs.0) }
}
impl Mul for Meters {
    type Output = Self;
    fn mul(self, rhs: Self) -> Self { Self(self.0 * rhs.0) }
}
pub fn add_a(a: Meters, b: Meters) -> Meters {
    a + b
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn test_a() { assert_eq!(add_a(Meters(1), Meters(2)), Meters(3)); }
}
"#;
    let b_orig = r#"use std::ops::{Add, Mul};
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Seconds(pub i32);
impl Add for Seconds {
    type Output = Self;
    fn add(self, rhs: Self) -> Self { Self(self.0 + rhs.0) }
}
impl Mul for Seconds {
    type Output = Self;
    fn mul(self, rhs: Self) -> Self { Self(self.0 * rhs.0) }
}
pub fn add_b(a: Seconds, b: Seconds) -> Seconds {
    let _ = crate_a::add_a(crate_a::Meters(1), crate_a::Meters(1));
    a + b
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn test_b() { assert_eq!(add_b(Seconds(2), Seconds(3)), Seconds(5)); }
}
"#;
    fs::write(target.path().join("crates/crate_a/src/lib.rs"), a_orig).unwrap();
    fs::write(target.path().join("crates/crate_b/src/lib.rs"), b_orig).unwrap();
    let before_hash = snapshot_tree_blake3(target.path());

    let ws = discover_workspace(target.path(), &DiscoverOptions::default()).unwrap();
    let (a_pre, a_suf) = a_orig.split_once("a + b").unwrap();
    let (b_pre, b_suf) = b_orig.split_once("a + b").unwrap();

    // 1. Cap = 1 aborts fail-closed because crate_b cannot surface until round 1 after crate_a compiles.
    {
        let scratch = prepare_scratch(&ws, &ScratchOptions::default(), None).unwrap();
        scratch.inject_runtime(&ws, 4).unwrap();
        let mut resplicer = FixtureResplicer {
            scratch_ws_root: scratch.workspace_root(),
            files: vec![
                FileSpec {
                    rel_path: rel("crates/crate_a/src/lib.rs"),
                    prefix: a_pre.to_owned(),
                    lhs: "a".to_owned(),
                    rhs: "b".to_owned(),
                    orig_op: "+".to_owned(),
                    arms: vec![(mid(1), "-"), (mid(2), "*")],
                    suffix: a_suf.to_owned(),
                },
                FileSpec {
                    rel_path: rel("crates/crate_b/src/lib.rs"),
                    prefix: b_pre.to_owned(),
                    lhs: "a".to_owned(),
                    rhs: "b".to_owned(),
                    orig_op: "+".to_owned(),
                    arms: vec![(mid(3), "-"), (mid(4), "*")],
                    suffix: b_suf.to_owned(),
                },
            ],
        };
        let (_, active_ids, map) = resplicer.write_all(&BTreeSet::new()).unwrap();
        let cfg = PruneConfig {
            max_prune_iterations: 1,
            build_timeout: Duration::from_secs(120),
            cargo_path: None,
            offline: true,
            ..PruneConfig::default()
        };
        let err = prune_and_build_workspace(
            &scratch,
            &mut resplicer,
            map,
            active_ids,
            &ProcessCargoBuildRunner,
            &cfg,
            &CancellationToken::new(),
            None,
        )
        .unwrap_err();
        assert!(matches!(err, ExecError::UnviableBuild(_)));
        assert_eq!(err.exit_code(), ExitCode::InternalOrUsageError);
    }

    // 2. Cap = 4 converges in exactly 2 rounds across both workspace crates.
    {
        let scratch = prepare_scratch(&ws, &ScratchOptions::default(), None).unwrap();
        scratch.inject_runtime(&ws, 4).unwrap();
        let mut resplicer = FixtureResplicer {
            scratch_ws_root: scratch.workspace_root(),
            files: vec![
                FileSpec {
                    rel_path: rel("crates/crate_a/src/lib.rs"),
                    prefix: a_pre.to_owned(),
                    lhs: "a".to_owned(),
                    rhs: "b".to_owned(),
                    orig_op: "+".to_owned(),
                    arms: vec![(mid(1), "-"), (mid(2), "*")],
                    suffix: a_suf.to_owned(),
                },
                FileSpec {
                    rel_path: rel("crates/crate_b/src/lib.rs"),
                    prefix: b_pre.to_owned(),
                    lhs: "a".to_owned(),
                    rhs: "b".to_owned(),
                    orig_op: "+".to_owned(),
                    arms: vec![(mid(3), "-"), (mid(4), "*")],
                    suffix: b_suf.to_owned(),
                },
            ],
        };
        let (_, active_ids, map) = resplicer.write_all(&BTreeSet::new()).unwrap();
        let cfg = PruneConfig {
            max_prune_iterations: 4,
            build_timeout: Duration::from_secs(120),
            cargo_path: None,
            offline: true,
            ..PruneConfig::default()
        };
        let outcome = prune_and_build_workspace(
            &scratch,
            &mut resplicer,
            map,
            active_ids,
            &ProcessCargoBuildRunner,
            &cfg,
            &CancellationToken::new(),
            None,
        )
        .expect("2-round cascade should converge cleanly");
        assert_eq!(outcome.iterations, 2);
        assert_eq!(
            outcome.pruned_mutant_ids,
            [mid(1), mid(3)].into_iter().collect()
        );
        assert_eq!(outcome.active_mutant_ids, vec![mid(2), mid(4)]);
        assert!(outcome.compiled_test_binaries.len() >= 2);
    }

    assert_eq!(snapshot_tree_blake3(target.path()), before_hash);
}

#[test]
fn unattributable_compile_error_aborts_fail_closed_with_exit_1() {
    let target = tempfile::tempdir().unwrap();
    fs::create_dir_all(target.path().join("src")).unwrap();
    fs::write(
        target.path().join("Cargo.toml"),
        "[package]\nname = \"broken_demo\"\nversion = \"0.1.0\"\nedition = \"2024\"\n",
    )
    .unwrap();
    let lib_orig = "pub fn broken() -> i32 {\n    let x: i32 = \"not_an_int\";\n    x + 1\n}\n";
    fs::write(target.path().join("src/lib.rs"), lib_orig).unwrap();

    let ws = discover_workspace(target.path(), &DiscoverOptions::default()).unwrap();
    let scratch = prepare_scratch(&ws, &ScratchOptions::default(), None).unwrap();
    scratch.inject_runtime(&ws, 1).unwrap();

    let (prefix, suffix) = lib_orig.split_once("x + 1").unwrap();
    let mut resplicer = FixtureResplicer {
        scratch_ws_root: scratch.workspace_root(),
        files: vec![FileSpec {
            rel_path: rel("src/lib.rs"),
            prefix: prefix.to_owned(),
            lhs: "x".to_owned(),
            rhs: "1".to_owned(),
            orig_op: "+".to_owned(),
            arms: vec![(mid(1), "-")],
            suffix: suffix.to_owned(),
        }],
    };
    let (_, active_ids, map) = resplicer.write_all(&BTreeSet::new()).unwrap();

    let cfg = PruneConfig {
        max_prune_iterations: 4,
        build_timeout: Duration::from_secs(120),
        cargo_path: None,
        offline: true,
        ..PruneConfig::default()
    };
    let err = prune_and_build_workspace(
        &scratch,
        &mut resplicer,
        map,
        active_ids,
        &ProcessCargoBuildRunner,
        &cfg,
        &CancellationToken::new(),
        None,
    )
    .unwrap_err();
    assert!(matches!(err, ExecError::UnviableBuild(_)));
    assert_eq!(err.exit_code(), ExitCode::InternalOrUsageError);
}

#[test]
fn scoped_package_prune_compiles_only_targeted_crate_and_skips_broken_sibling_test_target() {
    let target = tempfile::tempdir().unwrap();
    fs::create_dir_all(target.path().join("crates/alpha/src")).unwrap();
    fs::create_dir_all(target.path().join("crates/beta/src")).unwrap();

    fs::write(
        target.path().join("Cargo.toml"),
        "[workspace]\nresolver = \"3\"\nmembers = [\"crates/alpha\", \"crates/beta\"]\n",
    )
    .unwrap();
    fs::write(
        target.path().join("crates/alpha/Cargo.toml"),
        "[package]\nname = \"alpha\"\nversion = \"0.1.0\"\nedition = \"2024\"\n",
    )
    .unwrap();
    fs::write(
        target.path().join("crates/beta/Cargo.toml"),
        "[package]\nname = \"beta\"\nversion = \"0.1.0\"\nedition = \"2024\"\n",
    )
    .unwrap();

    let alpha_orig = r#"pub fn add_alpha(a: i32, b: i32) -> i32 {
    a + b
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn checks_add() {
        assert_eq!(add_alpha(2, 3), 5);
    }
}
"#;
    // Deliberately broken test target in untargeted sibling `beta` that fails to compile if `--workspace` is used.
    let beta_orig = r#"pub fn beta_ok() -> i32 { 1 }

#[cfg(test)]
mod broken_tests {
    #[test]
    fn fails_to_compile() {
        let _: i32 = "deliberately_broken_untargeted_sibling";
    }
}
"#;
    fs::write(target.path().join("crates/alpha/src/lib.rs"), alpha_orig).unwrap();
    fs::write(target.path().join("crates/beta/src/lib.rs"), beta_orig).unwrap();

    let ws = discover_workspace(target.path(), &DiscoverOptions::default()).unwrap();
    let scratch = prepare_scratch(&ws, &ScratchOptions::default(), None).unwrap();
    let alpha_only = BTreeSet::from(["alpha".to_owned()]);
    let injected = scratch
        .inject_runtime_for_packages(&ws, Some(&alpha_only), 1)
        .unwrap();
    assert_eq!(
        injected.updated_manifests,
        vec![rel("crates/alpha/Cargo.toml")]
    );
    let beta_scratch_toml =
        fs::read_to_string(scratch.workspace_root().join("crates/beta/Cargo.toml")).unwrap();
    assert!(
        !beta_scratch_toml.contains("__turtles_runtime"),
        "untargeted member manifest must remain untouched in scratch"
    );

    let (prefix, suffix) = alpha_orig.split_once("a + b").unwrap();
    let mut resplicer = FixtureResplicer {
        scratch_ws_root: scratch.workspace_root(),
        files: vec![FileSpec {
            rel_path: rel("crates/alpha/src/lib.rs"),
            prefix: prefix.to_owned(),
            lhs: "a".to_owned(),
            rhs: "b".to_owned(),
            orig_op: "+".to_owned(),
            arms: vec![(mid(1), "-")],
            suffix: suffix.to_owned(),
        }],
    };
    let (_, active_ids, map) = resplicer.write_all(&BTreeSet::new()).unwrap();

    let cfg = PruneConfig {
        max_prune_iterations: 2,
        build_timeout: Duration::from_secs(120),
        cargo_path: None,
        offline: true,
        packages: vec!["alpha".to_owned()],
        ..PruneConfig::default()
    };
    let outcome = prune_and_build_workspace(
        &scratch,
        &mut resplicer,
        map,
        active_ids,
        &ProcessCargoBuildRunner,
        &cfg,
        &CancellationToken::new(),
        None,
    )
    .expect("scoped -p alpha build must succeed without compiling broken sibling beta");

    assert_eq!(outcome.iterations, 0);
    assert_eq!(outcome.active_mutant_ids, vec![mid(1)]);
    assert_eq!(outcome.compiled_test_binaries.len(), 1);
    assert_eq!(outcome.compiled_test_binaries[0].target_name, "alpha");
}

#[test]
fn single_build_forwards_cargo_feature_flags_and_compiles_gated_targets() {
    let target = tempfile::tempdir().unwrap();
    fs::create_dir_all(target.path().join("src/bin")).unwrap();
    fs::create_dir_all(target.path().join("tests")).unwrap();
    fs::write(
        target.path().join("Cargo.toml"),
        r#"[package]
name = "feat_demo"
version = "0.1.0"
edition = "2024"
publish = false

[features]
default = ["base_feat"]
base_feat = []
extra = []

[[bin]]
name = "extra_bin"
path = "src/bin/extra_bin.rs"
required-features = ["extra"]
"#,
    )
    .unwrap();
    let lib_orig = r#"#[cfg(feature = "base_feat")]
pub fn base_only(a: i32, b: i32) -> i32 {
    a + b
}

#[cfg(feature = "extra")]
pub fn extra_only(a: i32, b: i32) -> i32 {
    a + b
}

#[cfg(test)]
mod tests {
    #[cfg(feature = "extra")]
    #[test]
    fn extra_works() {
        assert_eq!(super::extra_only(2, 3), 5);
    }

    #[cfg(feature = "base_feat")]
    #[test]
    fn base_works() {
        assert_eq!(super::base_only(2, 3), 5);
    }
}
"#;
    fs::write(target.path().join("src/lib.rs"), lib_orig).unwrap();
    fs::write(
        target.path().join("src/bin/extra_bin.rs"),
        r#"fn main() {
    let _ = feat_demo::extra_only(1, 2);
}

#[cfg(test)]
mod bin_tests {
    #[test]
    fn bin_compiles_under_extra() {
        assert_eq!(feat_demo::extra_only(4, 5), 9);
    }
}
"#,
    )
    .unwrap();
    fs::write(
        target.path().join("tests/extra_it.rs"),
        r#"#![cfg(feature = "extra")]

#[test]
fn integration_extra() {
    assert_eq!(feat_demo::extra_only(3, 4), 7);
}
"#,
    )
    .unwrap();
    let before_hash = snapshot_tree_blake3(target.path());

    // 1. --no-default-features --features extra compiles extra_bin + extra_it.
    {
        let ws = discover_workspace(
            target.path(),
            &DiscoverOptions {
                features: vec!["extra".to_owned()],
                no_default_features: true,
                ..DiscoverOptions::default()
            },
        )
        .unwrap();
        let scratch = prepare_scratch(&ws, &ScratchOptions::default(), None).unwrap();
        scratch.inject_runtime(&ws, 1).unwrap();

        let (prefix, suffix) = lib_orig.rsplit_once("a + b").unwrap();
        let mut resplicer = FixtureResplicer {
            scratch_ws_root: scratch.workspace_root(),
            files: vec![FileSpec {
                rel_path: rel("src/lib.rs"),
                prefix: prefix.to_owned(),
                lhs: "a".to_owned(),
                rhs: "b".to_owned(),
                orig_op: "+".to_owned(),
                arms: vec![(mid(1), "-")],
                suffix: suffix.to_owned(),
            }],
        };
        let (_, active_ids, map) = resplicer.write_all(&BTreeSet::new()).unwrap();

        let cfg = PruneConfig {
            max_prune_iterations: 2,
            build_timeout: Duration::from_secs(120),
            offline: true,
            features: vec!["extra".to_owned()],
            no_default_features: true,
            ..PruneConfig::default()
        };
        let outcome = prune_and_build_workspace(
            &scratch,
            &mut resplicer,
            map,
            active_ids,
            &ProcessCargoBuildRunner,
            &cfg,
            &CancellationToken::new(),
            None,
        )
        .expect("feature-forwarded single build should compile extra_bin and extra_it");
        let names: BTreeSet<&str> = outcome
            .compiled_test_binaries
            .iter()
            .map(|b| b.target_name.as_str())
            .collect();
        assert!(names.contains("feat_demo"), "compiled={names:?}");
        assert!(names.contains("extra_bin"), "compiled={names:?}");
        assert!(names.contains("extra_it"), "compiled={names:?}");
    }

    // 2. --all-features compiles all gated targets cleanly.
    {
        let ws = discover_workspace(
            target.path(),
            &DiscoverOptions {
                all_features: true,
                ..DiscoverOptions::default()
            },
        )
        .unwrap();
        let scratch = prepare_scratch(&ws, &ScratchOptions::default(), None).unwrap();
        scratch.inject_runtime(&ws, 1).unwrap();

        let mut resplicer = FixtureResplicer {
            scratch_ws_root: scratch.workspace_root(),
            files: vec![],
        };
        let cfg = PruneConfig {
            max_prune_iterations: 2,
            build_timeout: Duration::from_secs(120),
            offline: true,
            all_features: true,
            ..PruneConfig::default()
        };
        let outcome = prune_and_build_workspace(
            &scratch,
            &mut resplicer,
            WorkspaceAttributionMap::new(),
            vec![],
            &ProcessCargoBuildRunner,
            &cfg,
            &CancellationToken::new(),
            None,
        )
        .expect("--all-features single build should compile all targets");
        let names: BTreeSet<&str> = outcome
            .compiled_test_binaries
            .iter()
            .map(|b| b.target_name.as_str())
            .collect();
        assert!(names.contains("extra_bin"), "compiled={names:?}");
    }

    assert_eq!(snapshot_tree_blake3(target.path()), before_hash);
}

type RenderedFile = (String, Vec<AttributionSpan>, Vec<MutantId>);
type RenderFn = Box<dyn Fn(&BTreeSet<MutantId>) -> RenderedFile>;

struct DynamicResplicer {
    scratch_ws_root: PathBuf,
    rel_path: WorkspaceRelPath,
    render: RenderFn,
}

impl DynamicResplicer {
    fn write_with(
        &self,
        disabled: &BTreeSet<MutantId>,
    ) -> Result<
        (
            Vec<WorkspaceRelPath>,
            Vec<MutantId>,
            WorkspaceAttributionMap,
        ),
        TurtlesError,
    > {
        let (content, spans, active_ids) = (self.render)(disabled);
        let mut file = open_confined_truncate_writable(&self.scratch_ws_root, &self.rel_path)?;
        file.write_all(content.as_bytes()).unwrap();
        let mut map = WorkspaceAttributionMap::new();
        map.insert(self.rel_path.clone(), spans);
        Ok((vec![self.rel_path.clone()], active_ids, map))
    }
}

impl PruneResplicer for DynamicResplicer {
    fn resplice_disabled(
        &mut self,
        disabled_ids: &BTreeSet<MutantId>,
    ) -> Result<RespliceResult, TurtlesError> {
        let (updated_files, active_mutant_ids, attribution_map) = self.write_with(disabled_ids)?;
        Ok(RespliceResult {
            updated_files,
            active_mutant_ids,
            attribution_map,
        })
    }
}

struct RenderBuf {
    out: String,
    spans: Vec<AttributionSpan>,
    active: Vec<MutantId>,
}

fn append_binary_switch_into(
    buf: &mut RenderBuf,
    lhs_render: impl FnOnce(&mut RenderBuf),
    rhs: &str,
    orig_op: &str,
    arms: &[(MutantId, &str)],
    disabled: &BTreeSet<MutantId>,
) {
    let active: Vec<(MutantId, &str)> = arms
        .iter()
        .copied()
        .filter(|(id, _)| !disabled.contains(id))
        .collect();
    if active.is_empty() {
        buf.out.push('(');
        lhs_render(buf);
        buf.out.push_str(&format!(") {orig_op} {rhs}"));
        return;
    }

    let wrapper_start = buf.out.len();
    let site_id = active[0].0.get();
    buf.out.push_str(&format!(
        "{{ ::__turtles_runtime::record_reach({site_id}); let __turtles_l = "
    ));
    lhs_render(buf);
    buf.out.push_str(&format!(
        "; let __turtles_r = {rhs}; match ::__turtles_runtime::active_mutant() {{ "
    ));
    for &(id, op) in &active {
        let arm_start = buf.out.len();
        buf.out
            .push_str(&format!("{} => __turtles_l {op} __turtles_r", id.get()));
        let arm_end = buf.out.len();
        buf.spans.push(AttributionSpan {
            start_byte: arm_start,
            end_byte: arm_end,
            kind: MutantSpanKind::Arm(id),
        });
        buf.out.push_str(", ");
    }
    buf.out
        .push_str(&format!("_ => __turtles_l {orig_op} __turtles_r }} }}"));
    let wrapper_end = buf.out.len();
    let active_ids: Vec<MutantId> = active.iter().map(|(id, _)| *id).collect();
    buf.spans.push(AttributionSpan {
        start_byte: wrapper_start,
        end_byte: wrapper_end,
        kind: MutantSpanKind::NodeWrapper(active_ids.clone()),
    });
    buf.active.extend(active_ids);
}

#[test]
fn resilient_prune_nested_generic_trait_methods_prologue_isolation_and_runtime_capacity_bounds() {
    use turtles_model::MAX_WORKSPACE_MUTANT_SITES;

    // 1. Real rustc build on nested binary ops inside generic trait default methods
    // (`trait Acc` + `trait MyEq`): unviable inner/outer arms prune while viable siblings survive.
    {
        let target = tempfile::tempdir().unwrap();
        fs::create_dir_all(target.path().join("src")).unwrap();
        fs::write(
            target.path().join("Cargo.toml"),
            "[package]\nname = \"trait_prune_demo\"\nversion = \"0.1.0\"\nedition = \"2024\"\n",
        )
        .unwrap();
        let lib_orig = r#"use std::ops::{Add, Mul};

pub trait Acc: Sized + Copy + Add<Output = Self> + Mul<Output = Self> {
    fn double_add(self, rhs: Self) -> Self {
        (self + rhs) + self
    }
}

pub trait MyEq: PartialEq + Sized {
    fn same(&self, rhs: &Self) -> bool {
        self == rhs
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Val(pub i32);

impl Add for Val {
    type Output = Self;
    fn add(self, rhs: Self) -> Self { Self(self.0 + rhs.0) }
}

impl Mul for Val {
    type Output = Self;
    fn mul(self, rhs: Self) -> Self { Self(self.0 * rhs.0) }
}

impl Acc for Val {}
impl MyEq for Val {}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn trait_defaults_work() {
        assert_eq!(Val(2).double_add(Val(3)), Val(7));
        assert!(Val(4).same(&Val(4)));
    }
}
"#;
        fs::write(target.path().join("src/lib.rs"), lib_orig).unwrap();
        let before_hash = snapshot_tree_blake3(target.path());

        let ws = discover_workspace(target.path(), &DiscoverOptions::default()).unwrap();
        let scratch = prepare_scratch(&ws, &ScratchOptions::default(), None).unwrap();
        scratch.inject_runtime(&ws, 6).unwrap();

        let (p0, rest) = lib_orig.split_once("(self + rhs) + self").unwrap();
        let (p1, p2) = rest.split_once("self == rhs").unwrap();
        let p0 = p0.to_owned();
        let p1 = p1.to_owned();
        let p2 = p2.to_owned();

        let mut resplicer = DynamicResplicer {
            scratch_ws_root: scratch.workspace_root(),
            rel_path: rel("src/lib.rs"),
            render: Box::new(move |disabled| {
                let mut buf = RenderBuf {
                    out: String::from(&p0),
                    spans: Vec::new(),
                    active: Vec::new(),
                };

                // Outer `+`: arms 3 (`-`, unviable E0369) and 4 (`*`, viable).
                // Inner `+`: arms 1 (`-`, unviable E0369) and 2 (`*`, viable).
                append_binary_switch_into(
                    &mut buf,
                    |b| {
                        append_binary_switch_into(
                            b,
                            |b2| b2.out.push_str("self"),
                            "rhs",
                            "+",
                            &[(mid(1), "-"), (mid(2), "*")],
                            disabled,
                        );
                    },
                    "self",
                    "+",
                    &[(mid(3), "-"), (mid(4), "*")],
                    disabled,
                );
                buf.out.push_str(&p1);
                // `MyEq::same`: arm 5 (`<`, unviable E0369) and arm 6 (`!=`, viable).
                append_binary_switch_into(
                    &mut buf,
                    |b| b.out.push_str("self"),
                    "rhs",
                    "==",
                    &[(mid(5), "<"), (mid(6), "!=")],
                    disabled,
                );
                buf.out.push_str(&p2);
                (buf.out, buf.spans, buf.active)
            }),
        };
        let (_, active_ids, map) = resplicer.write_with(&BTreeSet::new()).unwrap();
        let cfg = PruneConfig {
            max_prune_iterations: 6,
            build_timeout: Duration::from_secs(120),
            offline: true,
            ..PruneConfig::default()
        };
        let outcome = prune_and_build_workspace(
            &scratch,
            &mut resplicer,
            map,
            active_ids,
            &ProcessCargoBuildRunner,
            &cfg,
            &CancellationToken::new(),
            None,
        )
        .expect("nested generic trait default methods should prune cleanly");

        assert_eq!(
            outcome.pruned_mutant_ids,
            BTreeSet::from([mid(1), mid(3), mid(5)])
        );
        let surviving: BTreeSet<MutantId> = outcome.active_mutant_ids.into_iter().collect();
        assert_eq!(surviving, BTreeSet::from([mid(2), mid(4), mid(6)]));
        assert!(!outcome.compiled_test_binaries.is_empty());
        assert_eq!(snapshot_tree_blake3(target.path()), before_hash);
    }

    // 2. Real rustc build on simulated FnValue early-return prologue (`E0277` on non-Default struct)
    // outside a function-body NodeWrapper: prunes ONLY the unviable prologue arm while all body
    // mutants (and viable prologue sibling) survive.
    {
        let target = tempfile::tempdir().unwrap();
        fs::create_dir_all(target.path().join("src")).unwrap();
        fs::write(
            target.path().join("Cargo.toml"),
            "[package]\nname = \"fnvalue_prologue_demo\"\nversion = \"0.1.0\"\nedition = \"2024\"\n",
        )
        .unwrap();
        let lib_orig = r#"#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NonDefault(pub i32);

pub fn build_val(a: i32, b: i32) -> NonDefault {
    /*PROLOGUE*/NonDefault(a + b)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn builds_val() {
        assert_eq!(build_val(2, 3), NonDefault(5));
    }
}
"#;
        fs::write(target.path().join("src/lib.rs"), lib_orig).unwrap();
        let before_hash = snapshot_tree_blake3(target.path());

        let ws = discover_workspace(target.path(), &DiscoverOptions::default()).unwrap();
        let scratch = prepare_scratch(&ws, &ScratchOptions::default(), None).unwrap();
        scratch.inject_runtime(&ws, 16).unwrap();

        let (head, rest) = lib_orig.split_once("/*PROLOGUE*/").unwrap();
        let (mid_prefix, tail) = rest.split_once("a + b").unwrap();
        let head = head.to_owned();
        let mid_prefix = mid_prefix.to_owned();
        let tail = tail.to_owned();

        let mut resplicer = DynamicResplicer {
            scratch_ws_root: scratch.workspace_root(),
            rel_path: rel("src/lib.rs"),
            render: Box::new(move |disabled| {
                let mut buf = RenderBuf {
                    out: String::from(&head),
                    spans: Vec::new(),
                    active: Vec::new(),
                };

                // Simulated FnValue early-return prologue with standalone Arm spans outside body wrapper.
                let mut prologue_arms: Vec<(MutantId, &str)> = Vec::new();
                if !disabled.contains(&mid(10)) {
                    prologue_arms.push((mid(10), "return Default::default()"));
                }
                if !disabled.contains(&mid(11)) {
                    prologue_arms.push((mid(11), "return NonDefault(0)"));
                }
                if !prologue_arms.is_empty() {
                    let rep = prologue_arms[0].0.get();
                    buf.out.push_str(&format!(
                        "{{ ::__turtles_runtime::record_reach({rep}); match ::__turtles_runtime::active_mutant() {{ "
                    ));
                    for &(id, expr) in &prologue_arms {
                        let arm_start = buf.out.len();
                        buf.out.push_str(&format!("{} => {expr}", id.get()));
                        let arm_end = buf.out.len();
                        buf.spans.push(AttributionSpan {
                            start_byte: arm_start,
                            end_byte: arm_end,
                            kind: MutantSpanKind::Arm(id),
                        });
                        buf.out.push_str(", ");
                        buf.active.push(id);
                    }
                    buf.out.push_str("_ => {} } } ");
                }

                buf.out.push_str(&mid_prefix);
                // Separate function-body NodeWrapper binary mutants (12, 13).
                append_binary_switch_into(
                    &mut buf,
                    |b| b.out.push('a'),
                    "b",
                    "+",
                    &[(mid(12), "-"), (mid(13), "*")],
                    disabled,
                );
                buf.out.push_str(&tail);
                (buf.out, buf.spans, buf.active)
            }),
        };
        let (_, active_ids, map) = resplicer.write_with(&BTreeSet::new()).unwrap();
        let cfg = PruneConfig {
            max_prune_iterations: 4,
            build_timeout: Duration::from_secs(120),
            offline: true,
            ..PruneConfig::default()
        };
        let outcome = prune_and_build_workspace(
            &scratch,
            &mut resplicer,
            map,
            active_ids,
            &ProcessCargoBuildRunner,
            &cfg,
            &CancellationToken::new(),
            None,
        )
        .expect("FnValue early-return prologue E0277 should prune in isolation");

        assert_eq!(outcome.iterations, 1);
        assert_eq!(outcome.pruned_mutant_ids, BTreeSet::from([mid(10)]));
        let surviving: BTreeSet<MutantId> = outcome.active_mutant_ids.into_iter().collect();
        assert_eq!(surviving, BTreeSet::from([mid(11), mid(12), mid(13)]));
        assert_eq!(snapshot_tree_blake3(target.path()), before_hash);
    }

    // 3. ScratchWorkspace::inject_runtime scaled bitset capacity bounds.
    {
        let target = tempfile::tempdir().unwrap();
        fs::create_dir_all(target.path().join("src")).unwrap();
        fs::write(
            target.path().join("Cargo.toml"),
            "[package]\nname = \"cap_bounds_demo\"\nversion = \"0.1.0\"\nedition = \"2024\"\n",
        )
        .unwrap();
        fs::write(
            target.path().join("src/lib.rs"),
            "pub fn f(a: i32) -> i32 { a + 1 }\n",
        )
        .unwrap();
        let ws = discover_workspace(target.path(), &DiscoverOptions::default()).unwrap();

        for cap in [0u32, 65_536, MAX_WORKSPACE_MUTANT_SITES] {
            let scratch = prepare_scratch(&ws, &ScratchOptions::default(), None).unwrap();
            let injected = scratch
                .inject_runtime(&ws, cap)
                .unwrap_or_else(|err| panic!("inject_runtime({cap}) must succeed: {err}"));
            assert_eq!(injected.max_mutant_id, cap);
            assert_eq!(injected.bitset_words, (cap as usize / 64) + 1);
            let cfg_src = fs::read_to_string(injected.crate_dir.join("src/config.rs")).unwrap();
            let normalized_cfg = cfg_src.replace('_', "");
            assert!(
                normalized_cfg.contains(&format!("MAXMUTANTID: u32 = {cap};")),
                "unexpected generated config.rs for cap {cap}: {cfg_src:?}"
            );
        }

        let over_scratch = prepare_scratch(&ws, &ScratchOptions::default(), None).unwrap();
        let err = over_scratch
            .inject_runtime(&ws, MAX_WORKSPACE_MUTANT_SITES + 1)
            .unwrap_err();
        assert!(matches!(err, ExecError::IpcContract { .. }));
        assert_eq!(err.exit_code(), ExitCode::InternalOrUsageError);
    }
}

type RenderedFnContextFile = (
    String,
    Vec<AttributionSpan>,
    Vec<FnValuePrologueContext>,
    Vec<MutantId>,
);
type FnContextRenderFn = Box<dyn Fn(&BTreeSet<MutantId>) -> RenderedFnContextFile>;

struct FnContextResplicer {
    scratch_ws_root: PathBuf,
    files: Vec<(WorkspaceRelPath, FnContextRenderFn)>,
}

impl FnContextResplicer {
    fn write_all(
        &self,
        disabled: &BTreeSet<MutantId>,
    ) -> Result<
        (
            Vec<WorkspaceRelPath>,
            Vec<MutantId>,
            WorkspaceAttributionMap,
        ),
        TurtlesError,
    > {
        let mut updated = Vec::new();
        let mut active_ids = Vec::new();
        let mut map = WorkspaceAttributionMap::new();
        for (rel_path, render) in &self.files {
            let (content, spans, contexts, file_active) = render(disabled);
            let mut file = open_confined_truncate_writable(&self.scratch_ws_root, rel_path)?;
            file.write_all(content.as_bytes()).unwrap();
            map.insert_with_fn_contexts(rel_path.clone(), spans, contexts);
            active_ids.extend(file_active);
            updated.push(rel_path.clone());
        }
        Ok((updated, active_ids, map))
    }
}

impl PruneResplicer for FnContextResplicer {
    fn resplice_disabled(
        &mut self,
        disabled_ids: &BTreeSet<MutantId>,
    ) -> Result<RespliceResult, TurtlesError> {
        let (updated_files, active_mutant_ids, attribution_map) = self.write_all(disabled_ids)?;
        Ok(RespliceResult {
            updated_files,
            active_mutant_ids,
            attribution_map,
        })
    }
}

#[allow(clippy::too_many_arguments)]
fn render_fn_value_prologue_with_context(
    prefix: &str,
    sig: &str,
    prologue_arms: &[(MutantId, &str, bool)],
    body_before_bin: &str,
    body_after_bin: &str,
    bin_arms: &[(MutantId, &str)],
    disabled: &BTreeSet<MutantId>,
    suffix: &str,
) -> (
    String,
    Vec<AttributionSpan>,
    Vec<FnValuePrologueContext>,
    Vec<MutantId>,
) {
    let mut buf = RenderBuf {
        out: String::from(prefix),
        spans: Vec::new(),
        active: Vec::new(),
    };
    let sig_start_byte = buf.out.len();
    buf.out.push_str(sig);
    let sig_end_byte = buf.out.len();
    buf.out.push(' ');
    let body_start_byte = buf.out.len();
    buf.out.push('{');

    let active_prol: Vec<(MutantId, &str, bool)> = prologue_arms
        .iter()
        .copied()
        .filter(|(id, _, _)| !disabled.contains(id))
        .collect();

    let mut prologue_bounds = None;
    let mut all_prologue_ids = Vec::new();
    let mut default_fallback_ids = Vec::new();
    let mut result_or_option_default_fallback_ids = Vec::new();
    if !active_prol.is_empty() {
        let prol_start = buf.out.len();
        let rep = active_prol[0].0.get();
        buf.out.push_str(&format!(
            "{{ ::__turtles_runtime::record_reach({rep}); match ::__turtles_runtime::active_mutant() {{ "
        ));
        for &(id, expr, is_default) in &active_prol {
            let arm_start = buf.out.len();
            buf.out.push_str(&format!("{} => return {expr}", id.get()));
            let arm_end = buf.out.len();
            buf.spans.push(AttributionSpan {
                start_byte: arm_start,
                end_byte: arm_end,
                kind: MutantSpanKind::Arm(id),
            });
            buf.out.push_str(", ");
            buf.active.push(id);
            all_prologue_ids.push(id);
            if is_default {
                default_fallback_ids.push(id);
                if expr.starts_with("::core::option::Option::Some(")
                    || expr.starts_with("::core::result::Result::Ok(")
                {
                    result_or_option_default_fallback_ids.push(id);
                }
            }
        }
        buf.out.push_str("_ => {} } }");
        let prol_end = buf.out.len();
        buf.spans.push(AttributionSpan {
            start_byte: prol_start,
            end_byte: prol_end,
            kind: MutantSpanKind::NodeWrapper(all_prologue_ids.clone()),
        });
        buf.out.push(' ');
        prologue_bounds = Some((prol_start, prol_end));
    }

    buf.out.push_str(body_before_bin);
    if !bin_arms.is_empty() {
        append_binary_switch_into(&mut buf, |b| b.out.push('a'), "b", "+", bin_arms, disabled);
    }
    buf.out.push_str(body_after_bin);
    buf.out.push('}');
    let body_end_byte = buf.out.len();
    buf.out.push_str(suffix);

    let contexts = match prologue_bounds {
        Some((prologue_start_byte, prologue_end_byte)) => vec![FnValuePrologueContext {
            sig_start_byte,
            sig_end_byte,
            body_start_byte,
            body_end_byte,
            prologue_start_byte,
            prologue_end_byte,
            default_fallback_ids,
            result_or_option_default_fallback_ids,
            all_prologue_ids,
        }],
        None => Vec::new(),
    };
    (buf.out, buf.spans, contexts, buf.active)
}

#[test]
fn off_prologue_e0277_isolates_with_fn_context_rejects_colocated_user_error_and_caps_iterations() {
    // 1. Real rustc with FnValuePrologueContext: E0277 on `Option::Some(Default::default())`
    // surgically prunes ONLY the Default fallback arm while preserving `Option::None` and body mutants.
    {
        let target = tempfile::tempdir().unwrap();
        fs::create_dir_all(target.path().join("src")).unwrap();
        fs::write(
            target.path().join("Cargo.toml"),
            "[package]\nname = \"e0277_ctx_iso\"\nversion = \"0.1.0\"\nedition = \"2024\"\n",
        )
        .unwrap();
        fs::write(
            target.path().join("src/lib.rs"),
            "#[derive(Debug, PartialEq, Eq)]\npub struct NoDefault(pub i32);\npub fn make_opt(a: i32, b: i32) -> Option<NoDefault> { Some(NoDefault(a + b)) }\n",
        )
        .unwrap();
        let before_hash = snapshot_tree_blake3(target.path());

        let ws = discover_workspace(target.path(), &DiscoverOptions::default()).unwrap();
        let scratch = prepare_scratch(&ws, &ScratchOptions::default(), None).unwrap();
        scratch.inject_runtime(&ws, 8).unwrap();

        let mut resplicer = FnContextResplicer {
            scratch_ws_root: scratch.workspace_root(),
            files: vec![(
                rel("src/lib.rs"),
                Box::new(|disabled| {
                    render_fn_value_prologue_with_context(
                        "#[derive(Debug, PartialEq, Eq)]\npub struct NoDefault(pub i32);\n\n",
                        "pub fn make_opt(a: i32, b: i32) -> Option<NoDefault>",
                        &[
                            (mid(1), "::core::option::Option::None", false),
                            (
                                mid(2),
                                "::core::option::Option::Some(::core::default::Default::default())",
                                true,
                            ),
                        ],
                        "\n    Some(NoDefault(",
                        "))\n",
                        &[(mid(3), "-"), (mid(4), "*")],
                        disabled,
                        "\n#[cfg(test)]\nmod tests {\n    use super::*;\n    #[test]\n    fn ok() { assert_eq!(make_opt(2, 3), Some(NoDefault(5))); }\n}\n",
                    )
                }),
            )],
        };
        let (_, active_ids, map) = resplicer.write_all(&BTreeSet::new()).unwrap();
        assert_eq!(map.fn_contexts_for(&rel("src/lib.rs")).len(), 1);
        assert_eq!(
            map.fn_contexts_for(&rel("src/lib.rs"))[0].default_fallback_ids,
            vec![mid(2)]
        );

        let cfg = PruneConfig {
            max_prune_iterations: 4,
            build_timeout: Duration::from_secs(120),
            offline: true,
            ..PruneConfig::default()
        };
        let outcome = prune_and_build_workspace(
            &scratch,
            &mut resplicer,
            map,
            active_ids,
            &ProcessCargoBuildRunner,
            &cfg,
            &CancellationToken::new(),
            None,
        )
        .expect("E0277 on Default fallback should prune surgically");
        assert_eq!(outcome.iterations, 1);
        assert!(outcome.pruned_mutant_ids.is_empty());
        assert_eq!(
            outcome.non_default_return_mutant_ids,
            BTreeSet::from([mid(2)])
        );
        assert_eq!(
            outcome
                .active_mutant_ids
                .into_iter()
                .collect::<BTreeSet<_>>(),
            BTreeSet::from([mid(1), mid(3), mid(4)])
        );
        // After pruning mid(2), the FnValuePrologueContext retains mid(1) and has empty default_fallback_ids.
        let post_ctxs = outcome.attribution_map.fn_contexts_for(&rel("src/lib.rs"));
        assert_eq!(post_ctxs.len(), 1);
        assert_eq!(post_ctxs[0].all_prologue_ids, vec![mid(1)]);
        assert!(post_ctxs[0].default_fallback_ids.is_empty());
        assert_eq!(snapshot_tree_blake3(target.path()), before_hash);
    }

    // 2. Real rustc with co-located genuine user Default E0277 inside the function body alongside
    // a viable FnValue Default::default() prologue -> strictly fail-closed (exit 1).
    {
        let target = tempfile::tempdir().unwrap();
        fs::create_dir_all(target.path().join("src")).unwrap();
        fs::write(
            target.path().join("Cargo.toml"),
            "[package]\nname = \"e0277_user_body\"\nversion = \"0.1.0\"\nedition = \"2024\"\n",
        )
        .unwrap();
        fs::write(
            target.path().join("src/lib.rs"),
            "#[derive(Default)]\npub struct Good(pub i32);\npub struct NoDefault;\npub fn broken(a: i32, b: i32) -> Good { let _bad: NoDefault = Default::default(); Good(a + b) }\n",
        )
        .unwrap();

        let ws = discover_workspace(target.path(), &DiscoverOptions::default()).unwrap();
        let scratch = prepare_scratch(&ws, &ScratchOptions::default(), None).unwrap();
        scratch.inject_runtime(&ws, 4).unwrap();

        let mut resplicer = FnContextResplicer {
            scratch_ws_root: scratch.workspace_root(),
            files: vec![(
                rel("src/lib.rs"),
                Box::new(|disabled| {
                    render_fn_value_prologue_with_context(
                        "#[derive(Default)]\npub struct Good(pub i32);\npub struct NoDefault;\n\n",
                        "pub fn broken(a: i32, b: i32) -> Good",
                        &[(mid(1), "::core::default::Default::default()", true)],
                        "\n    let _bad: NoDefault = Default::default();\n    Good(",
                        ")\n",
                        &[(mid(2), "-")],
                        disabled,
                        "\n",
                    )
                }),
            )],
        };
        let (_, active_ids, map) = resplicer.write_all(&BTreeSet::new()).unwrap();
        let cfg = PruneConfig {
            max_prune_iterations: 4,
            build_timeout: Duration::from_secs(120),
            offline: true,
            ..PruneConfig::default()
        };
        let err = prune_and_build_workspace(
            &scratch,
            &mut resplicer,
            map,
            active_ids,
            &ProcessCargoBuildRunner,
            &cfg,
            &CancellationToken::new(),
            None,
        )
        .unwrap_err();
        assert!(matches!(err, ExecError::UnviableBuild(_)));
        assert_eq!(err.exit_code(), ExitCode::InternalOrUsageError);
    }

    // 3. Real rustc 2-crate E0277 cascade: max_prune_iterations = 1 aborts fail-closed,
    // while max_prune_iterations = 4 converges in 2 rounds.
    {
        let target = tempfile::tempdir().unwrap();
        fs::create_dir_all(target.path().join("crates/leaf/src")).unwrap();
        fs::create_dir_all(target.path().join("crates/top/src")).unwrap();
        fs::write(
            target.path().join("Cargo.toml"),
            "[workspace]\nresolver = \"3\"\nmembers = [\"crates/leaf\", \"crates/top\"]\n",
        )
        .unwrap();
        fs::write(
            target.path().join("crates/leaf/Cargo.toml"),
            "[package]\nname = \"leaf\"\nversion = \"0.1.0\"\nedition = \"2024\"\n",
        )
        .unwrap();
        fs::write(
            target.path().join("crates/top/Cargo.toml"),
            "[package]\nname = \"top\"\nversion = \"0.1.0\"\nedition = \"2024\"\n\n[dependencies]\nleaf = { path = \"../leaf\" }\n",
        )
        .unwrap();
        fs::write(
            target.path().join("crates/leaf/src/lib.rs"),
            "pub struct NoDefA(pub i32);\npub fn make_a(a: i32, b: i32) -> NoDefA { NoDefA(a + b) }\n",
        )
        .unwrap();
        fs::write(
            target.path().join("crates/top/src/lib.rs"),
            "pub struct NoDefB(pub i32);\npub fn make_b(a: i32, b: i32) -> NoDefB { let _ = leaf::make_a(1, 2); NoDefB(a + b) }\n",
        )
        .unwrap();

        let ws = discover_workspace(target.path(), &DiscoverOptions::default()).unwrap();
        let make_resplicer = |scratch_root: PathBuf| FnContextResplicer {
            scratch_ws_root: scratch_root,
            files: vec![
                (
                    rel("crates/leaf/src/lib.rs"),
                    Box::new(|disabled| {
                        render_fn_value_prologue_with_context(
                            "#[derive(Debug, PartialEq, Eq)]\npub struct NoDefA(pub i32);\n\n",
                            "pub fn make_a(a: i32, b: i32) -> NoDefA",
                            &[(mid(1), "::core::default::Default::default()", true)],
                            "\n    NoDefA(",
                            ")\n",
                            &[(mid(2), "-")],
                            disabled,
                            "\n",
                        )
                    }),
                ),
                (
                    rel("crates/top/src/lib.rs"),
                    Box::new(|disabled| {
                        render_fn_value_prologue_with_context(
                            "#[derive(Debug, PartialEq, Eq)]\npub struct NoDefB(pub i32);\n\n",
                            "pub fn make_b(a: i32, b: i32) -> NoDefB",
                            &[(mid(3), "::core::default::Default::default()", true)],
                            "\n    let _ = leaf::make_a(1, 2);\n    NoDefB(",
                            ")\n",
                            &[(mid(4), "-")],
                            disabled,
                            "\n",
                        )
                    }),
                ),
            ],
        };

        // Cap = 1 aborts fail-closed.
        let scratch1 = prepare_scratch(&ws, &ScratchOptions::default(), None).unwrap();
        scratch1.inject_runtime(&ws, 8).unwrap();
        let mut r1 = make_resplicer(scratch1.workspace_root());
        let (_, active1, map1) = r1.write_all(&BTreeSet::new()).unwrap();
        let cfg1 = PruneConfig {
            max_prune_iterations: 1,
            build_timeout: Duration::from_secs(120),
            offline: true,
            ..PruneConfig::default()
        };
        let err = prune_and_build_workspace(
            &scratch1,
            &mut r1,
            map1,
            active1,
            &ProcessCargoBuildRunner,
            &cfg1,
            &CancellationToken::new(),
            None,
        )
        .unwrap_err();
        assert!(matches!(err, ExecError::UnviableBuild(_)));
        assert_eq!(err.exit_code(), ExitCode::InternalOrUsageError);

        // Cap = 4 converges in 2 rounds, pruning only [mid(1), mid(3)].
        let scratch2 = prepare_scratch(&ws, &ScratchOptions::default(), None).unwrap();
        scratch2.inject_runtime(&ws, 8).unwrap();
        let mut r2 = make_resplicer(scratch2.workspace_root());
        let (_, active2, map2) = r2.write_all(&BTreeSet::new()).unwrap();
        let cfg2 = PruneConfig {
            max_prune_iterations: 4,
            build_timeout: Duration::from_secs(120),
            offline: true,
            ..PruneConfig::default()
        };
        let ok = prune_and_build_workspace(
            &scratch2,
            &mut r2,
            map2,
            active2,
            &ProcessCargoBuildRunner,
            &cfg2,
            &CancellationToken::new(),
            None,
        )
        .expect("2-round E0277 cascade should converge");
        assert_eq!(ok.iterations, 2);
        assert_eq!(ok.pruned_mutant_ids, BTreeSet::from([mid(1), mid(3)]));
        assert_eq!(
            ok.active_mutant_ids.into_iter().collect::<BTreeSet<_>>(),
            BTreeSet::from([mid(2), mid(4)])
        );
    }
}

fn append_equality_flip_into(
    buf: &mut RenderBuf,
    lhs_render: impl FnOnce(&mut RenderBuf),
    rhs_render: impl FnOnce(&mut RenderBuf),
    orig_op: &str,
    mutant_id: MutantId,
    disabled: &BTreeSet<MutantId>,
) {
    if disabled.contains(&mutant_id) {
        buf.out.push('(');
        lhs_render(buf);
        buf.out.push_str(&format!(") {orig_op} ("));
        rhs_render(buf);
        buf.out.push(')');
        return;
    }

    let wrapper_start = buf.out.len();
    buf.out.push_str(&format!(
        "{{ ::__turtles_runtime::record_reach({}); let __turtles_eq = (",
        mutant_id.get()
    ));
    lhs_render(buf);
    buf.out.push_str(&format!(") {orig_op} ("));
    rhs_render(buf);
    buf.out
        .push_str("); match ::__turtles_runtime::active_mutant() { ");
    let arm_start = buf.out.len();
    buf.out
        .push_str(&format!("{} => !__turtles_eq", mutant_id.get()));
    let arm_end = buf.out.len();
    buf.spans.push(AttributionSpan {
        start_byte: arm_start,
        end_byte: arm_end,
        kind: MutantSpanKind::Arm(mutant_id),
    });
    buf.out.push_str(", _ => __turtles_eq } }");
    let wrapper_end = buf.out.len();
    buf.spans.push(AttributionSpan {
        start_byte: wrapper_start,
        end_byte: wrapper_end,
        kind: MutantSpanKind::NodeWrapper(vec![mutant_id]),
    });
    buf.active.push(mutant_id);
}

#[test]
fn real_rustc_nested_generic_trait_default_e0369_isolation_and_fail_closed() {
    // Case 1: Real rustc on generic trait default methods (`pub trait Float` with associated type
    // `Self::Unsigned: Integer` implementing BitAnd/BitOr/Add/Sub/Shl/Shr without BitXor/Mul/Div)
    // exercising 2-level `(a & b) == EXPONENT_MASK` and `(a & b) >> shift`, 3-level
    // `((a & b) + c) == EXPONENT_MASK`, and sibling RHS `(a & b) == (c + d)`.
    {
        let target = tempfile::tempdir().unwrap();
        fs::create_dir_all(target.path().join("src")).unwrap();
        fs::write(
            target.path().join("Cargo.toml"),
            "[package]\nname = \"assoc_e0369_iso\"\nversion = \"0.1.0\"\nedition = \"2024\"\n",
        )
        .unwrap();

        let lib_orig = r#"use std::ops::{Add, BitAnd, BitOr, Mul, Shl, Shr, Sub};

pub trait Integer:
    Copy
    + PartialEq
    + PartialOrd
    + BitAnd<Output = Self>
    + BitOr<Output = Self>
    + Add<Output = Self>
    + Sub<Output = Self>
    + Shl<u32, Output = Self>
    + Shr<u32, Output = Self>
{
    const ZERO: Self;
    const ONE: Self;
}

impl Integer for u32 {
    const ZERO: Self = 0;
    const ONE: Self = 1;
}

pub trait Float: Copy + PartialEq + PartialOrd {
    type Unsigned: Integer;
    const EXPONENT_MASK: Self::Unsigned;
    fn to_bits(self) -> Self::Unsigned;

    fn is_inf_or_nan(self, other: Self) -> bool {
        /*CASE_2L_EQ*/(self.to_bits() & other.to_bits()) == Self::EXPONENT_MASK
    }

    fn shifted_mask(self, other: Self, shift: u32) -> Self::Unsigned {
        /*CASE_2L_SHR*/(self.to_bits() & other.to_bits()) >> shift
    }

    fn three_level(self, other: Self, offset: Self::Unsigned) -> bool {
        /*CASE_3L*/((self.to_bits() & other.to_bits()) + offset) == Self::EXPONENT_MASK
    }

    fn sibling_rhs(self, other: Self, c: Self::Unsigned, d: Self::Unsigned) -> bool
    where
        Self::Unsigned: Mul<Output = Self::Unsigned>,
    {
        /*CASE_SIBLING*/(self.to_bits() & other.to_bits()) == (c + d)
    }
}

impl Float for f32 {
    type Unsigned = u32;
    const EXPONENT_MASK: u32 = 0x7f80_0000;
    fn to_bits(self) -> u32 {
        f32::to_bits(self)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn trait_methods_work() {
        assert!(f32::INFINITY.is_inf_or_nan(f32::INFINITY));
        assert_eq!(1.0_f32.shifted_mask(1.0_f32, 23), 0x7f);
        assert!(f32::INFINITY.three_level(f32::INFINITY, 0));
        assert!(f32::INFINITY.sibling_rhs(f32::INFINITY, 0x7f00_0000, 0x0080_0000));
    }
}
"#;
        fs::write(target.path().join("src/lib.rs"), lib_orig).unwrap();
        let before_hash = snapshot_tree_blake3(target.path());

        let ws = discover_workspace(target.path(), &DiscoverOptions::default()).unwrap();
        let scratch = prepare_scratch(&ws, &ScratchOptions::default(), None).unwrap();
        scratch.inject_runtime(&ws, 32).unwrap();

        let (p0, rest) = lib_orig
            .split_once("/*CASE_2L_EQ*/(self.to_bits() & other.to_bits()) == Self::EXPONENT_MASK")
            .unwrap();
        let (p1, rest) = rest
            .split_once("/*CASE_2L_SHR*/(self.to_bits() & other.to_bits()) >> shift")
            .unwrap();
        let (p2, rest) = rest
            .split_once(
                "/*CASE_3L*/((self.to_bits() & other.to_bits()) + offset) == Self::EXPONENT_MASK",
            )
            .unwrap();
        let (p3, p4) = rest
            .split_once("/*CASE_SIBLING*/(self.to_bits() & other.to_bits()) == (c + d)")
            .unwrap();
        let (p0, p1, p2, p3, p4) = (
            p0.to_owned(),
            p1.to_owned(),
            p2.to_owned(),
            p3.to_owned(),
            p4.to_owned(),
        );

        let mut resplicer = DynamicResplicer {
            scratch_ws_root: scratch.workspace_root(),
            rel_path: rel("src/lib.rs"),
            render: Box::new(move |disabled| {
                let mut buf = RenderBuf {
                    out: String::from(&p0),
                    spans: Vec::new(),
                    active: Vec::new(),
                };

                // 2-level `(self.to_bits() & other.to_bits()) == Self::EXPONENT_MASK`:
                // inner `&`: mid(1)=`|` (viable), mid(2)=`^` (E0369)
                // outer `==`: mid(3)=`!=` (viable EqualityFlip)
                append_equality_flip_into(
                    &mut buf,
                    |b| {
                        append_binary_switch_into(
                            b,
                            |b2| b2.out.push_str("self.to_bits()"),
                            "other.to_bits()",
                            "&",
                            &[(mid(1), "|"), (mid(2), "^")],
                            disabled,
                        );
                    },
                    |b| b.out.push_str("Self::EXPONENT_MASK"),
                    "==",
                    mid(3),
                    disabled,
                );
                buf.out.push_str(&p1);

                // 2-level `(self.to_bits() & other.to_bits()) >> shift`:
                // inner `&`: mid(4)=`|` (viable), mid(5)=`^` (E0369)
                // outer `>>`: mid(6)=`<<` (viable)
                append_binary_switch_into(
                    &mut buf,
                    |b| {
                        append_binary_switch_into(
                            b,
                            |b2| b2.out.push_str("self.to_bits()"),
                            "other.to_bits()",
                            "&",
                            &[(mid(4), "|"), (mid(5), "^")],
                            disabled,
                        );
                    },
                    "shift",
                    ">>",
                    &[(mid(6), "<<")],
                    disabled,
                );
                buf.out.push_str(&p2);

                // 3-level `((self.to_bits() & other.to_bits()) + offset) == Self::EXPONENT_MASK`:
                // inner `&`: mid(7)=`|` (viable), mid(8)=`^` (E0369)
                // middle `+`: mid(9)=`-` (viable), mid(10)=`*` (E0369), mid(11)=`/` (E0369)
                // outer `==`: mid(12)=`!=` (viable EqualityFlip)
                append_equality_flip_into(
                    &mut buf,
                    |b| {
                        append_binary_switch_into(
                            b,
                            |b2| {
                                append_binary_switch_into(
                                    b2,
                                    |b3| b3.out.push_str("self.to_bits()"),
                                    "other.to_bits()",
                                    "&",
                                    &[(mid(7), "|"), (mid(8), "^")],
                                    disabled,
                                );
                            },
                            "offset",
                            "+",
                            &[(mid(9), "-"), (mid(10), "*"), (mid(11), "/")],
                            disabled,
                        );
                    },
                    |b| b.out.push_str("Self::EXPONENT_MASK"),
                    "==",
                    mid(12),
                    disabled,
                );
                buf.out.push_str(&p3);

                // Sibling RHS `(self.to_bits() & other.to_bits()) == (c + d)`:
                // LHS `&`: mid(13)=`|` (viable), mid(14)=`^` (E0369)
                // RHS `+`: mid(15)=`-` (viable), mid(16)=`*` (viable via where Mul), mid(17)=`/` (E0369)
                // outer `==`: mid(18)=`!=` (viable EqualityFlip)
                append_equality_flip_into(
                    &mut buf,
                    |b| {
                        append_binary_switch_into(
                            b,
                            |b2| b2.out.push_str("self.to_bits()"),
                            "other.to_bits()",
                            "&",
                            &[(mid(13), "|"), (mid(14), "^")],
                            disabled,
                        );
                    },
                    |b| {
                        append_binary_switch_into(
                            b,
                            |b2| b2.out.push('c'),
                            "d",
                            "+",
                            &[(mid(15), "-"), (mid(16), "*"), (mid(17), "/")],
                            disabled,
                        );
                    },
                    "==",
                    mid(18),
                    disabled,
                );
                buf.out.push_str(&p4);
                (buf.out, buf.spans, buf.active)
            }),
        };

        let (_, active_ids, map) = resplicer.write_with(&BTreeSet::new()).unwrap();
        let cfg = PruneConfig {
            max_prune_iterations: 4,
            build_timeout: Duration::from_secs(120),
            offline: true,
            ..PruneConfig::default()
        };
        let outcome = prune_and_build_workspace(
            &scratch,
            &mut resplicer,
            map,
            active_ids,
            &ProcessCargoBuildRunner,
            &cfg,
            &CancellationToken::new(),
            None,
        )
        .expect("nested associated-type E0369 must converge cleanly");

        assert!(
            (1..=4).contains(&outcome.iterations),
            "expected bounded convergence in 1..=4 rounds, got {}",
            outcome.iterations
        );
        assert_eq!(
            outcome.pruned_mutant_ids,
            BTreeSet::from([mid(2), mid(5), mid(8), mid(10), mid(11), mid(14), mid(17)])
        );
        let surviving: BTreeSet<MutantId> = outcome.active_mutant_ids.into_iter().collect();
        assert_eq!(
            surviving,
            BTreeSet::from([
                mid(1),
                mid(3),
                mid(4),
                mid(6),
                mid(7),
                mid(9),
                mid(12),
                mid(13),
                mid(15),
                mid(16),
                mid(18),
            ])
        );
        assert!(!outcome.compiled_test_binaries.is_empty());
        assert_eq!(snapshot_tree_blake3(target.path()), before_hash);
    }

    // Case 2: Unwrapped outer `==` (bitwise-only operators on `(a & b) == Self::EXPONENT_MASK`):
    // proves `& -> ^` is pruned while `& -> |` remains active.
    {
        let target = tempfile::tempdir().unwrap();
        fs::create_dir_all(target.path().join("src")).unwrap();
        fs::write(
            target.path().join("Cargo.toml"),
            "[package]\nname = \"assoc_e0369_unwrapped\"\nversion = \"0.1.0\"\nedition = \"2024\"\n",
        )
        .unwrap();
        let lib_orig = r#"use std::ops::{BitAnd, BitOr};

pub trait Bits: Copy + PartialEq + BitAnd<Output = Self> + BitOr<Output = Self> {}
impl Bits for u32 {}

pub trait FloatBits: Copy + PartialEq {
    type Unsigned: Bits;
    const EXPONENT_MASK: Self::Unsigned;
    fn to_bits(self) -> Self::Unsigned;

    fn has_exponent(self, other: Self) -> bool {
        /*INNER*/(self.to_bits() & other.to_bits()) == Self::EXPONENT_MASK
    }
}

impl FloatBits for f32 {
    type Unsigned = u32;
    const EXPONENT_MASK: u32 = 0x7f80_0000;
    fn to_bits(self) -> u32 {
        f32::to_bits(self)
    }
}
"#;
        fs::write(target.path().join("src/lib.rs"), lib_orig).unwrap();
        let before_hash = snapshot_tree_blake3(target.path());

        let ws = discover_workspace(target.path(), &DiscoverOptions::default()).unwrap();
        let scratch = prepare_scratch(&ws, &ScratchOptions::default(), None).unwrap();
        scratch.inject_runtime(&ws, 8).unwrap();

        let (prefix, suffix) = lib_orig
            .split_once("/*INNER*/(self.to_bits() & other.to_bits())")
            .unwrap();
        let (prefix, suffix) = (prefix.to_owned(), suffix.to_owned());

        let mut resplicer = DynamicResplicer {
            scratch_ws_root: scratch.workspace_root(),
            rel_path: rel("src/lib.rs"),
            render: Box::new(move |disabled| {
                let mut buf = RenderBuf {
                    out: String::from(&prefix),
                    spans: Vec::new(),
                    active: Vec::new(),
                };
                buf.out.push('(');
                append_binary_switch_into(
                    &mut buf,
                    |b| b.out.push_str("self.to_bits()"),
                    "other.to_bits()",
                    "&",
                    &[(mid(1), "|"), (mid(2), "^")],
                    disabled,
                );
                buf.out.push(')');
                buf.out.push_str(&suffix);
                (buf.out, buf.spans, buf.active)
            }),
        };
        let (_, active_ids, map) = resplicer.write_with(&BTreeSet::new()).unwrap();
        let cfg = PruneConfig {
            max_prune_iterations: 4,
            build_timeout: Duration::from_secs(120),
            offline: true,
            ..PruneConfig::default()
        };
        let outcome = prune_and_build_workspace(
            &scratch,
            &mut resplicer,
            map,
            active_ids,
            &ProcessCargoBuildRunner,
            &cfg,
            &CancellationToken::new(),
            None,
        )
        .expect("unwrapped outer == with inner E0369 must prune only ^");

        assert_eq!(outcome.iterations, 1);
        assert_eq!(outcome.pruned_mutant_ids, BTreeSet::from([mid(2)]));
        assert_eq!(outcome.active_mutant_ids, vec![mid(1)]);
        assert_eq!(snapshot_tree_blake3(target.path()), before_hash);
    }

    // Case 3: Genuine user-authored E0369 in generic trait default methods (standalone `a ^ b`,
    // nested `(a ^ b) == Self::EXPONENT_MASK`, and colocated user `a ^ b` beside valid
    // `(a & b) == Self::EXPONENT_MASK`): all abort fail-closed with ExitCode::InternalOrUsageError.
    let user_cases: [(&str, &str, bool); 3] = [
        (
            "standalone_user_e0369",
            r#"use std::ops::{BitAnd, BitOr};
pub trait Bits: Copy + PartialEq + BitAnd<Output = Self> + BitOr<Output = Self> {}
impl Bits for u32 {}
pub trait FloatBroken: Copy {
    type Unsigned: Bits;
    const EXPONENT_MASK: Self::Unsigned;
    fn to_bits(self) -> Self::Unsigned;
    fn broken(self, other: Self) -> Self::Unsigned {
        self.to_bits() ^ other.to_bits()
    }
}
"#,
            false,
        ),
        (
            "nested_user_e0369",
            r#"use std::ops::{BitAnd, BitOr};
pub trait Bits: Copy + PartialEq + BitAnd<Output = Self> + BitOr<Output = Self> {}
impl Bits for u32 {}
pub trait FloatBroken: Copy {
    type Unsigned: Bits;
    const EXPONENT_MASK: Self::Unsigned;
    fn to_bits(self) -> Self::Unsigned;
    fn broken(self, other: Self) -> bool {
        (self.to_bits() ^ other.to_bits()) == Self::EXPONENT_MASK
    }
}
"#,
            false,
        ),
        (
            "colocated_user_e0369",
            r#"use std::ops::{BitAnd, BitOr};
pub trait Bits: Copy + PartialEq + BitAnd<Output = Self> + BitOr<Output = Self> {}
impl Bits for u32 {}
pub trait FloatBroken: Copy {
    type Unsigned: Bits;
    const EXPONENT_MASK: Self::Unsigned;
    fn to_bits(self) -> Self::Unsigned;
    fn broken(self, other: Self) -> bool {
        let _user_err = self.to_bits() ^ other.to_bits();
        /*VALID*/(self.to_bits() & other.to_bits()) == Self::EXPONENT_MASK
    }
}
"#,
            true,
        ),
    ];

    for (pkg_name, src, has_valid_site) in user_cases {
        let target = tempfile::tempdir().unwrap();
        fs::create_dir_all(target.path().join("src")).unwrap();
        fs::write(
            target.path().join("Cargo.toml"),
            format!("[package]\nname = \"{pkg_name}\"\nversion = \"0.1.0\"\nedition = \"2024\"\n"),
        )
        .unwrap();
        fs::write(target.path().join("src/lib.rs"), src).unwrap();
        let before_hash = snapshot_tree_blake3(target.path());

        let ws = discover_workspace(target.path(), &DiscoverOptions::default()).unwrap();
        let scratch = prepare_scratch(&ws, &ScratchOptions::default(), None).unwrap();
        scratch.inject_runtime(&ws, 8).unwrap();

        let src_owned = src.to_owned();
        let mut resplicer = DynamicResplicer {
            scratch_ws_root: scratch.workspace_root(),
            rel_path: rel("src/lib.rs"),
            render: Box::new(move |disabled| {
                if !has_valid_site {
                    return (src_owned.clone(), Vec::new(), Vec::new());
                }
                let (pre, suf) = src_owned
                    .split_once(
                        "/*VALID*/(self.to_bits() & other.to_bits()) == Self::EXPONENT_MASK",
                    )
                    .unwrap();
                let mut buf = RenderBuf {
                    out: String::from(pre),
                    spans: Vec::new(),
                    active: Vec::new(),
                };
                append_equality_flip_into(
                    &mut buf,
                    |b| {
                        append_binary_switch_into(
                            b,
                            |b2| b2.out.push_str("self.to_bits()"),
                            "other.to_bits()",
                            "&",
                            &[(mid(1), "|"), (mid(2), "^")],
                            disabled,
                        );
                    },
                    |b| b.out.push_str("Self::EXPONENT_MASK"),
                    "==",
                    mid(3),
                    disabled,
                );
                buf.out.push_str(suf);
                (buf.out, buf.spans, buf.active)
            }),
        };
        let (_, active_ids, map) = resplicer.write_with(&BTreeSet::new()).unwrap();
        let cfg = PruneConfig {
            max_prune_iterations: 4,
            build_timeout: Duration::from_secs(120),
            offline: true,
            ..PruneConfig::default()
        };
        let err = prune_and_build_workspace(
            &scratch,
            &mut resplicer,
            map,
            active_ids,
            &ProcessCargoBuildRunner,
            &cfg,
            &CancellationToken::new(),
            None,
        )
        .unwrap_err();
        assert!(
            matches!(err, ExecError::UnviableBuild(_)),
            "{pkg_name} must fail closed with UnviableBuild, got {err:?}"
        );
        assert_eq!(err.exit_code(), ExitCode::InternalOrUsageError);
        assert_eq!(snapshot_tree_blake3(target.path()), before_hash);
    }
}

#[test]
fn prune_with_test_target_compiles_only_selected_integration_binary_and_skips_broken_sibling() {
    let target = tempfile::tempdir().unwrap();
    fs::create_dir_all(target.path().join("src")).unwrap();
    fs::create_dir_all(target.path().join("tests")).unwrap();

    fs::write(
        target.path().join("Cargo.toml"),
        r#"[package]
name = "it_filter_demo"
version = "0.1.0"
edition = "2024"
publish = false
"#,
    )
    .unwrap();

    let lib_orig = r#"pub fn add_pair(a: i32, b: i32) -> i32 {
    a + b
}

#[cfg(test)]
mod broken_unit_tests {
    #[test]
    fn unit_compile_error_if_compiled() {
        let _: i32 = "must_not_compile_unit_tests_when_test_target_selected";
    }
}
"#;
    fs::write(target.path().join("src/lib.rs"), lib_orig).unwrap();
    fs::write(
        target.path().join("tests/good_it.rs"),
        r#"#[test]
fn verifies_add_pair() {
    assert_eq!(it_filter_demo::add_pair(2, 3), 5);
}
"#,
    )
    .unwrap();
    fs::write(
        target.path().join("tests/broken_sibling.rs"),
        r#"#[test]
fn sibling_compile_error_if_compiled() {
    let _: i32 = "must_not_compile_unselected_sibling_integration_test";
}
"#,
    )
    .unwrap();

    let before_hash = snapshot_tree_blake3(target.path());

    let ws = discover_workspace(target.path(), &DiscoverOptions::default()).unwrap();
    assert_eq!(
        ws.members[0].integration_test_targets,
        BTreeSet::from(["broken_sibling".to_owned(), "good_it".to_owned()])
    );

    let scratch = prepare_scratch(&ws, &ScratchOptions::default(), None).unwrap();
    scratch.inject_runtime(&ws, 1).unwrap();

    let (prefix, suffix) = lib_orig.split_once("a + b").unwrap();
    let mut resplicer = FixtureResplicer {
        scratch_ws_root: scratch.workspace_root(),
        files: vec![FileSpec {
            rel_path: rel("src/lib.rs"),
            prefix: prefix.to_owned(),
            lhs: "a".to_owned(),
            rhs: "b".to_owned(),
            orig_op: "+".to_owned(),
            arms: vec![(mid(1), "-")],
            suffix: suffix.to_owned(),
        }],
    };
    let (_, active_ids, map) = resplicer.write_all(&BTreeSet::new()).unwrap();

    let cfg = PruneConfig {
        max_prune_iterations: 2,
        build_timeout: Duration::from_secs(120),
        offline: true,
        test_targets: vec!["good_it".to_owned()],
        ..PruneConfig::default()
    };
    let outcome = prune_and_build_workspace(
        &scratch,
        &mut resplicer,
        map,
        active_ids,
        &ProcessCargoBuildRunner,
        &cfg,
        &CancellationToken::new(),
        None,
    )
    .expect(
        "test_targets=['good_it'] must compile only good_it and skip broken_sibling + unit tests",
    );

    assert_eq!(outcome.iterations, 0);
    assert_eq!(outcome.active_mutant_ids, vec![mid(1)]);
    assert_eq!(outcome.compiled_test_binaries.len(), 1);
    assert_eq!(outcome.compiled_test_binaries[0].target_name, "good_it");
    assert_eq!(
        outcome.compiled_test_binaries[0].target_kinds,
        vec!["test".to_owned()]
    );
    assert_eq!(snapshot_tree_blake3(target.path()), before_hash);
}
