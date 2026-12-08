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
    AttributionSpan, ExitCode, MutantId, MutantSpanKind, PruneResplicer, RespliceResult,
    TurtlesError, WorkspaceAttributionMap, WorkspaceRelPath, open_confined_truncate_writable,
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
