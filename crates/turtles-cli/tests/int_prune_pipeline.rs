use std::collections::BTreeMap;
use std::fs;
use std::path::Path;
use std::time::Duration;

use assert_cmd::Command as AssertCommand;
use serde_json::Value as JsonValue;
use turtles_cli::pipeline::{PipelineOptions, prepare_and_prune_workspace};
use turtles_exec::CancellationToken;
use turtles_model::{
    CliConfigOverrides, DEFAULT_MAX_DIAGNOSTIC_BYTES, FramedHasher, ResolvedRunConfig,
};

fn turtles_bin() -> AssertCommand {
    AssertCommand::new(env!("CARGO_BIN_EXE_turtles"))
}

fn snapshot_tree_blake3(root: &Path) -> BTreeMap<String, String> {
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
            if child_rel == ".turtles/cache" {
                continue;
            }
            let meta = fs::symlink_metadata(&full).unwrap();
            if meta.file_type().is_dir() {
                stack.push((full, child_rel));
            } else if meta.file_type().is_file() {
                let bytes = fs::read(&full).unwrap();
                let mut hasher = FramedHasher::new("turtles:test-tree-snapshot:v1");
                hasher.update_bytes(&bytes);
                map.insert(child_rel, hasher.finalize_hex());
            }
        }
    }
    map
}

fn assert_clean_single_line_stderr(stderr_bytes: &[u8]) {
    let stderr = std::str::from_utf8(stderr_bytes).expect("stderr must be UTF-8");
    let trimmed = stderr.trim_end_matches('\n');
    assert!(!trimmed.is_empty(), "expected non-empty stderr");
    assert_eq!(
        trimmed.lines().count(),
        1,
        "stderr must be a single line under -q, got: {trimmed:?}"
    );
    assert!(
        stderr.len() <= DEFAULT_MAX_DIAGNOSTIC_BYTES,
        "stderr length {} exceeded {} bytes: {stderr:?}",
        stderr.len(),
        DEFAULT_MAX_DIAGNOSTIC_BYTES
    );
    assert!(
        !trimmed
            .bytes()
            .any(|b| b == 0x1b || b == 0x07 || b < 0x20 || b == 0x7f),
        "stderr contained control/escape bytes: {trimmed:?}"
    );
}

fn parse_diagnostics_jsonl(path: &Path) -> Vec<JsonValue> {
    let raw = fs::read_to_string(path).expect("read diagnostics.jsonl");
    assert!(!raw.contains('\x1b'), "diagnostics.jsonl contained ESC");
    assert!(!raw.contains('\x07'), "diagnostics.jsonl contained BEL");
    serde_json::Deserializer::from_str(&raw)
        .into_iter::<JsonValue>()
        .map(|item| item.expect("valid JSON line in diagnostics.jsonl"))
        .collect()
}

#[test]
fn surgical_per_arm_pruning_and_wrapper_level_collapse_end_to_end() {
    let target = tempfile::tempdir().unwrap();
    fs::create_dir_all(target.path().join("src")).unwrap();
    fs::write(
        target.path().join("Cargo.toml"),
        "[package]\nname = \"prune_surgical\"\nversion = \"0.1.0\"\nedition = \"2024\"\n",
    )
    .unwrap();
    fs::write(
        target.path().join("src/lib.rs"),
        r#"use std::ops::{Add, Mul};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Score(pub i32);

impl Add for Score {
    type Output = Self;
    fn add(self, rhs: Self) -> Self { Self(self.0 + rhs.0) }
}

impl Mul for Score {
    type Output = Self;
    fn mul(self, rhs: Self) -> Self { Self(self.0 * rhs.0) }
}

// Surgical per-arm pruning: `-` arm fails E0369 while `*` arm remains viable.
pub fn combine_score(a: Score, b: Score) -> Score {
    a + b
}

// Wrapper-level collapse (Tier 3): `let __turtles_l = &(String::from("hi").as_str());`
// triggers E0716 (temporary dropped while borrowed) outside any arm, collapsing back to original.
pub fn matches_greeting() -> bool {
    String::from("hi").as_str() == "hi"
}

pub fn plain_add(a: i32, b: i32) -> i32 {
    a + b
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn works() {
        assert_eq!(combine_score(Score(2), Score(3)), Score(5));
        assert!(matches_greeting());
        assert_eq!(plain_add(1, 2), 3);
    }
}
"#,
    )
    .unwrap();
    let before_hash = snapshot_tree_blake3(target.path());

    let resolved = ResolvedRunConfig::resolve(None, &CliConfigOverrides::default()).unwrap();
    let options = PipelineOptions {
        offline: true,
        build_timeout: Duration::from_secs(120),
        ..PipelineOptions::default()
    };
    let built = prepare_and_prune_workspace(
        target.path(),
        &resolved,
        &options,
        &CancellationToken::new(),
        None,
        None,
        None,
    )
    .expect("surgical arm prune + Tier-3 wrapper collapse must converge cleanly");

    assert_eq!(built.prune.iterations, 1);

    let score_minus_id = built
        .rewrite
        .sites
        .iter()
        .find(|s| s.enclosing_item_path == "combine_score" && s.replacement.label == "-")
        .expect("combine_score `-` mutant")
        .id;
    let score_mul_id = built
        .rewrite
        .sites
        .iter()
        .find(|s| s.enclosing_item_path == "combine_score" && s.replacement.label == "*")
        .expect("combine_score `*` mutant")
        .id;
    let greeting_ids: Vec<_> = built
        .rewrite
        .sites
        .iter()
        .filter(|s| s.enclosing_item_path == "matches_greeting")
        .map(|s| s.id)
        .collect();
    assert_eq!(greeting_ids.len(), 1);

    assert!(built.prune.pruned_mutant_ids.contains(&score_minus_id));
    assert!(built.prune.pruned_mutant_ids.contains(&greeting_ids[0]));
    assert!(
        built.prune.active_mutant_ids.contains(&score_mul_id),
        "viable sibling `*` arm in combine_score must remain active after surgical prune"
    );

    let rewritten_lib =
        fs::read_to_string(built.scratch.workspace_root().join("src/lib.rs")).unwrap();
    assert!(
        rewritten_lib.contains("String::from(\"hi\").as_str() == \"hi\""),
        "wrapper-level collapse must restore original matches_greeting expression"
    );
    assert!(!built.prune.compiled_test_binaries.is_empty());
    assert_eq!(snapshot_tree_blake3(target.path()), before_hash);
}

#[test]
fn multi_target_single_build_compiles_lib_bin_unit_and_integration_tests() {
    let target = tempfile::tempdir().unwrap();
    fs::create_dir_all(target.path().join("src")).unwrap();
    fs::create_dir_all(target.path().join("tests")).unwrap();
    fs::write(
        target.path().join("Cargo.toml"),
        "[package]\nname = \"multi_target\"\nversion = \"0.1.0\"\nedition = \"2024\"\n",
    )
    .unwrap();
    fs::write(
        target.path().join("src/lib.rs"),
        r#"pub fn add(a: i32, b: i32) -> i32 {
    a + b
}

#[cfg(test)]
mod tests {
    #[test]
    fn unit_lib() {
        assert_eq!(super::add(1, 2), 3);
    }
}
"#,
    )
    .unwrap();
    fs::write(
        target.path().join("src/main.rs"),
        r#"fn main() {
    let _ = multi_target::add(2, 3);
}

fn double(x: i32) -> i32 {
    x * 2
}

#[cfg(test)]
mod bin_tests {
    #[test]
    fn unit_bin() {
        assert_eq!(super::double(4), 8);
    }
}
"#,
    )
    .unwrap();
    fs::write(
        target.path().join("tests/integ.rs"),
        r#"#[test]
fn integration_check() {
    assert_eq!(multi_target::add(10, 5), 15);
}
"#,
    )
    .unwrap();
    let before_hash = snapshot_tree_blake3(target.path());

    let resolved = ResolvedRunConfig::resolve(None, &CliConfigOverrides::default()).unwrap();
    let options = PipelineOptions {
        offline: true,
        build_timeout: Duration::from_secs(120),
        ..PipelineOptions::default()
    };
    let built = prepare_and_prune_workspace(
        target.path(),
        &resolved,
        &options,
        &CancellationToken::new(),
        None,
        None,
        None,
    )
    .expect("multi-target single build should succeed cleanly");

    assert_eq!(built.prune.iterations, 0);
    assert!(built.prune.pruned_mutant_ids.is_empty());
    assert!(
        built.prune.compiled_test_binaries.len() >= 3,
        "expected lib unit + bin unit + integration test binaries, got {:?}",
        built.prune.compiled_test_binaries
    );
    let has_lib = built
        .prune
        .compiled_test_binaries
        .iter()
        .any(|b| b.target_kinds.iter().any(|k| k == "lib"));
    let has_bin = built
        .prune
        .compiled_test_binaries
        .iter()
        .any(|b| b.target_kinds.iter().any(|k| k == "bin"));
    let has_test = built
        .prune
        .compiled_test_binaries
        .iter()
        .any(|b| b.target_kinds.iter().any(|k| k == "test") && b.target_name == "integ");
    assert!(has_lib && has_bin && has_test);
    for bin in &built.prune.compiled_test_binaries {
        assert!(bin.executable.is_file());
    }
    assert_eq!(snapshot_tree_blake3(target.path()), before_hash);
}

#[test]
fn unattributable_user_compile_error_and_non_mutant_linker_failure_abort_fail_closed() {
    // 1. Raw user compile error outside any mutant span.
    {
        let target = tempfile::tempdir().unwrap();
        fs::create_dir_all(target.path().join("src")).unwrap();
        fs::write(
            target.path().join("Cargo.toml"),
            "[package]\nname = \"user_err\"\nversion = \"0.1.0\"\nedition = \"2024\"\n",
        )
        .unwrap();
        fs::write(
            target.path().join("src/lib.rs"),
            "pub fn f(a: i32, b: i32) -> i32 {\n    let broken: i32 = \"nope\";\n    a + b + broken\n}\n",
        )
        .unwrap();
        let before_hash = snapshot_tree_blake3(target.path());

        let out = turtles_bin()
            .current_dir(target.path())
            .args(["-q", "run"])
            .output()
            .unwrap();
        assert_eq!(out.status.code(), Some(1));
        assert!(out.stdout.is_empty());
        assert_clean_single_line_stderr(&out.stderr);

        let diag_path = target.path().join("target/turtles/diagnostics.jsonl");
        let records = parse_diagnostics_jsonl(&diag_path);
        let unattr_log = records
            .iter()
            .find(|r| {
                r.get("fields").and_then(|f| f.get("unattributable_error"))
                    == Some(&JsonValue::Bool(true))
            })
            .expect("diagnostics.jsonl must record unattributable_error = true");
        assert_eq!(unattr_log["fields"]["status"], "unviable");
        assert_eq!(unattr_log["fields"]["exit_code"], 1);
        assert_eq!(snapshot_tree_blake3(target.path()), before_hash);
    }

    // 2. Non-mutant linker failure (missing external symbol referenced only inside #[cfg(test)]).
    {
        let target = tempfile::tempdir().unwrap();
        fs::create_dir_all(target.path().join("src")).unwrap();
        fs::write(
            target.path().join("Cargo.toml"),
            "[package]\nname = \"link_fail\"\nversion = \"0.1.0\"\nedition = \"2024\"\n",
        )
        .unwrap();
        fs::write(
            target.path().join("src/lib.rs"),
            r#"pub fn ok(a: i32, b: i32) -> i32 {
    a + b
}

#[cfg(test)]
mod tests {
    unsafe extern "C" {
        fn turtles_nonexistent_linker_symbol_987654();
    }

    #[test]
    fn triggers_linker_failure() {
        unsafe {
            turtles_nonexistent_linker_symbol_987654();
        }
    }
}
"#,
        )
        .unwrap();
        let before_hash = snapshot_tree_blake3(target.path());

        let out = turtles_bin()
            .current_dir(target.path())
            .args(["-q", "run"])
            .output()
            .unwrap();
        assert_eq!(out.status.code(), Some(1));
        assert!(out.stdout.is_empty());
        assert_clean_single_line_stderr(&out.stderr);

        let diag_path = target.path().join("target/turtles/diagnostics.jsonl");
        let records = parse_diagnostics_jsonl(&diag_path);
        assert!(
            records.iter().any(|r| {
                r.get("fields").and_then(|f| f.get("unattributable_error"))
                    == Some(&JsonValue::Bool(true))
            }),
            "non-mutant linker failure must record unattributable_error = true"
        );
        assert_eq!(snapshot_tree_blake3(target.path()), before_hash);
    }
}

#[test]
fn cli_max_prune_iterations_overrides_config_on_two_round_cascade_and_flushes_observability() {
    let target = tempfile::tempdir().unwrap();
    fs::create_dir_all(target.path().join("crates/core_a/src")).unwrap();
    fs::create_dir_all(target.path().join("crates/app_b/src")).unwrap();

    fs::write(
        target.path().join("Cargo.toml"),
        "[workspace]\nresolver = \"3\"\nmembers = [\"crates/core_a\", \"crates/app_b\"]\n",
    )
    .unwrap();
    fs::write(
        target.path().join(".turtles.toml"),
        "schema_version = 1\nmax_prune_iterations = 8\n",
    )
    .unwrap();
    fs::write(
        target.path().join("crates/core_a/Cargo.toml"),
        "[package]\nname = \"core_a\"\nversion = \"0.1.0\"\nedition = \"2024\"\n",
    )
    .unwrap();
    fs::write(
        target.path().join("crates/core_a/src/lib.rs"),
        r#"use std::ops::{Add, Mul};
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
pub fn combine_a(a: Meters, b: Meters) -> Meters {
    a + b
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn t_a() { assert_eq!(combine_a(Meters(1), Meters(2)), Meters(3)); }
}
"#,
    )
    .unwrap();
    fs::write(
        target.path().join("crates/app_b/Cargo.toml"),
        "[package]\nname = \"app_b\"\nversion = \"0.1.0\"\nedition = \"2024\"\n\n[dependencies]\ncore_a = { path = \"../core_a\" }\n",
    )
    .unwrap();
    fs::write(
        target.path().join("crates/app_b/src/lib.rs"),
        r#"use std::ops::{Add, Mul};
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
pub fn combine_b(a: Seconds, b: Seconds) -> Seconds {
    let _ = core_a::combine_a(core_a::Meters(1), core_a::Meters(2));
    a + b
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn t_b() { assert_eq!(combine_b(Seconds(2), Seconds(3)), Seconds(5)); }
}
"#,
    )
    .unwrap();
    let before_hash = snapshot_tree_blake3(target.path());

    // 1. CLI `--max-prune-iterations 1` overrides `.turtles.toml` (`8`) and aborts on round-2 cascade.
    let out_cap = turtles_bin()
        .current_dir(target.path())
        .args([
            "run",
            "--max-prune-iterations",
            "1",
            "--output-dir",
            "target/turtles/cap1",
        ])
        .output()
        .unwrap();
    assert_eq!(out_cap.status.code(), Some(1));
    assert!(out_cap.stdout.is_empty());
    let cap_stderr = std::str::from_utf8(&out_cap.stderr).unwrap();
    assert!(
        cap_stderr.contains("exceeded max_prune_iterations (1)"),
        "expected cap overflow diagnostic in stderr, got: {cap_stderr:?}"
    );

    let diag_path = target.path().join("target/turtles/cap1/diagnostics.jsonl");
    let raw_diag = fs::read_to_string(&diag_path).expect("read cap1 diagnostics.jsonl");
    assert!(
        !raw_diag.contains(target.path().to_string_lossy().as_ref()),
        "diagnostics.jsonl must not leak absolute host paths"
    );

    let records = parse_diagnostics_jsonl(&diag_path);
    let trace_blob: String = records
        .iter()
        .filter(|r| r.get("resourceSpans").is_some())
        .map(ToString::to_string)
        .collect::<Vec<_>>()
        .join("\n");
    for required_span in [
        "\"cli.run\"",
        "\"exec.prune_loop\"",
        "\"exec.cargo_build_no_run\"",
        "\"exec.attribute_compile_errors\"",
        "\"rewrite.resplice_prune\"",
    ] {
        assert!(
            trace_blob.contains(required_span),
            "expected correlated OTLP trace span {required_span} in diagnostics.jsonl"
        );
    }

    let overflow_log = records
        .iter()
        .find(|r| {
            r.get("fields").and_then(|f| f.get("max_prune_iterations")) == Some(&JsonValue::from(1))
                && r.get("fields").and_then(|f| f.get("unattributable_error"))
                    == Some(&JsonValue::Bool(false))
                && r.get("fields").and_then(|f| f.get("exit_code")) == Some(&JsonValue::from(1))
        })
        .expect("expected cap-overflow NDJSON log record");
    assert_eq!(overflow_log["fields"]["prune_iteration"], 1);
    assert_eq!(overflow_log["fields"]["status"], "unviable");
    assert!(
        overflow_log["fields"]["pruned_mutant_ids"]
            .as_str()
            .is_some_and(|s| !s.is_empty())
    );

    let metrics_blob: String = records
        .iter()
        .filter(|r| r.get("resourceMetrics").is_some())
        .map(ToString::to_string)
        .collect::<Vec<_>>()
        .join("\n");
    assert!(
        metrics_blob.contains("turtles.verdicts_total") && metrics_blob.contains("unviable"),
        "expected turtles.verdicts_total (status=unviable) metric in diagnostics.jsonl"
    );

    // 2. Without CLI override, `.turtles.toml`'s `max_prune_iterations = 8` allows 2-round convergence
    // and completes real mutant execution cleanly (exit 2 because `impl Mul` bodies are never called
    // during baseline, yielding native `no_coverage` verdicts with zero exit-1 errors).
    let out_converge = turtles_bin()
        .current_dir(target.path())
        .args(["-q", "run", "--output-dir", "target/turtles/converged"])
        .output()
        .unwrap();
    assert_eq!(
        out_converge.status.code(),
        Some(2),
        "expected exit 2 (native no_coverage on uncalled Mul impls) after converged pruning, stderr={:?}",
        String::from_utf8_lossy(&out_converge.stderr)
    );
    assert!(out_converge.stdout.is_empty());
    assert!(out_converge.stderr.is_empty());

    let conv_records = parse_diagnostics_jsonl(
        &target
            .path()
            .join("target/turtles/converged/diagnostics.jsonl"),
    );
    // Under -q (WARN+), error/warn logs are emitted; verify traces still show convergence without overflow.
    assert!(
        !conv_records
            .iter()
            .any(|r| r.get("fields").and_then(|f| f.get("exit_code")) == Some(&JsonValue::from(1)))
    );

    assert_eq!(snapshot_tree_blake3(target.path()), before_hash);
}
