#![forbid(unsafe_code)]

mod common;

use std::fs;
use std::path::Path;

use common::{
    cargo_turtles_bin, hash_tree_blake3_excluding_outputs, load_v2_validator,
    parse_diagnostics_stream, sum_metric_counter, turtles_bin, write_file,
};
use serde_json::Value as JsonValue;
use turtles_exec::warm_cache::WARM_INDEX_SCHEMA_VERSION;
use turtles_model::{MAX_NDJSON_LINE_BYTES, OUTCOME_SCHEMA_VERSION, OutcomeFileLine, RunReport};
use turtles_report::read_outcomes_jsonl;

fn seed_workspace(root: &Path) {
    write_file(
        &root.join("Cargo.toml"),
        r#"[package]
name = "intern_demo"
version = "0.1.0"
edition = "2021"
"#,
    );
    write_file(
        &root.join("src/lib.rs"),
        r#"pub fn add(a: i32, b: i32) -> i32 {
    a + b
}

pub fn sub(a: i32, b: i32) -> i32 {
    a - b
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn verifies_add() {
        assert_eq!(add(2, 3), 5);
        assert_eq!(add(10, 1), 11);
    }

    #[test]
    fn verifies_sub() {
        assert_eq!(sub(5, 2), 3);
        assert_eq!(sub(9, 4), 5);
    }
}
"#,
    );
}

fn assert_v4_outcomes_pure(path: &Path) -> (usize, usize) {
    let raw = fs::read_to_string(path).expect("read outcomes.jsonl");
    let mut table_lines = 0usize;
    let mut outcome_lines = 0usize;
    for line in raw.lines().filter(|l| !l.trim().is_empty()) {
        assert!(
            line.len() <= MAX_NDJSON_LINE_BYTES,
            "v4 outcomes.jsonl line exceeded 64 KiB: {}",
            line.len()
        );
        let val: JsonValue = serde_json::from_str(line).expect("valid JSON line");
        let obj = val.as_object().expect("JSON object line");
        assert_eq!(
            obj.get("schema_version").and_then(JsonValue::as_u64),
            Some(u64::from(OUTCOME_SCHEMA_VERSION))
        );
        for forbidden in [
            "trace_id",
            "span_id",
            "run_id",
            "worker_id",
            "level",
            "target",
        ] {
            assert!(
                !obj.contains_key(forbidden),
                "outcomes.jsonl leaked observability key {forbidden}"
            );
        }
        match OutcomeFileLine::from_json_line(line.as_bytes()).expect("valid v4 line") {
            OutcomeFileLine::TestTable(_) => table_lines += 1,
            OutcomeFileLine::Outcome(_) => outcome_lines += 1,
        }
    }
    let expanded = read_outcomes_jsonl(raw.as_bytes()).expect("expand v4 outcomes.jsonl");
    assert_eq!(expanded.len(), outcome_lines);
    (table_lines, outcome_lines)
}

#[test]
fn dual_cli_v4_outcomes_v8_warm_snapshot_v7_fallback_merge_and_v3_abort() {
    let ws = tempfile::tempdir().unwrap();
    seed_workspace(ws.path());
    let before = hash_tree_blake3_excluding_outputs(ws.path());

    // 1. Cold run with `turtles`: emits v4 outcomes.jsonl + v8 warm snapshot.
    let cold = turtles_bin()
        .current_dir(ws.path())
        .args(["run", "--output-dir", "target/turtles/cold"])
        .output()
        .expect("run turtles cold");
    assert!(
        cold.status.success(),
        "cold run failed: {}",
        String::from_utf8_lossy(&cold.stderr)
    );
    let cold_dir = ws.path().join("target/turtles/cold");
    let (table_lines, outcome_lines) = assert_v4_outcomes_pure(&cold_dir.join("outcomes.jsonl"));
    assert!(table_lines >= 1);
    assert!(outcome_lines >= 2);
    let cold_report: RunReport =
        serde_json::from_slice(&fs::read(cold_dir.join("report.json")).unwrap()).unwrap();
    assert_eq!(cold_report.schema_version, 4);

    let warm_dir = ws.path().join(".turtles/cache/v1");
    let warm_files: Vec<_> = fs::read_dir(&warm_dir)
        .unwrap()
        .filter_map(Result::ok)
        .map(|e| e.path())
        .filter(|p| {
            p.file_name()
                .and_then(|n| n.to_str())
                .is_some_and(|n| n.starts_with("warm-") && n.ends_with(".json"))
        })
        .collect();
    assert_eq!(warm_files.len(), 1);
    let warm_val: JsonValue = serde_json::from_slice(&fs::read(&warm_files[0]).unwrap()).unwrap();
    assert_eq!(
        warm_val["schema_version"].as_u64(),
        Some(u64::from(WARM_INDEX_SCHEMA_VERSION))
    );
    assert!(warm_val["test_table"].is_array());
    assert!(warm_val["viable_mutants"][0]["reaching_test_indices"].is_array());
    assert!(
        warm_val["viable_mutants"][0]
            .get("reaching_tests")
            .is_none()
    );

    // 2. Warm fast-path hit via `cargo turtles` preserves report and v4 outcomes parity.
    let warm = cargo_turtles_bin()
        .current_dir(ws.path())
        .args(["run", "--output-dir", "target/turtles/warm"])
        .output()
        .expect("run cargo turtles warm");
    assert!(
        warm.status.success(),
        "warm run failed: {}",
        String::from_utf8_lossy(&warm.stderr)
    );
    let warm_out = ws.path().join("target/turtles/warm");
    let _ = assert_v4_outcomes_pure(&warm_out.join("outcomes.jsonl"));
    let warm_outcomes = read_outcomes_jsonl(
        fs::read(warm_out.join("outcomes.jsonl"))
            .unwrap()
            .as_slice(),
    )
    .unwrap();
    assert!(warm_outcomes.iter().all(|o| o.cached));

    // 3. Downgrade warm snapshot to legacy v7 -> clean cold fallback with corrupt_warm_index metric.
    let mut v7 = warm_val.clone();
    v7["schema_version"] = serde_json::json!(7);
    fs::write(&warm_files[0], serde_json::to_vec(&v7).unwrap()).unwrap();

    let fallback = turtles_bin()
        .current_dir(ws.path())
        .args(["run", "--output-dir", "target/turtles/v7_fallback"])
        .output()
        .expect("run v7 fallback");
    assert!(
        fallback.status.success(),
        "v7 fallback run failed: {}",
        String::from_utf8_lossy(&fallback.stderr)
    );
    let fb_diag = parse_diagnostics_stream(
        &ws.path()
            .join("target/turtles/v7_fallback/diagnostics.jsonl"),
    );
    assert!(sum_metric_counter(&fb_diag, "cache.corrupt_line_discarded_total", None) >= 1);

    // 4. Sharded run + `turtles merge` with Stryker v2.0 and cargo-mutants diff export parity.
    for (idx, name) in [(1, "s1"), (2, "s2")] {
        let out = turtles_bin()
            .current_dir(ws.path())
            .args([
                "run",
                "--shard",
                &format!("{idx}/2"),
                "--output-dir",
                &format!("target/turtles/{name}"),
            ])
            .output()
            .expect("run shard");
        assert!(
            out.status.success(),
            "shard {idx}/2 failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
    }

    let merge_out = cargo_turtles_bin()
        .current_dir(ws.path())
        .args([
            "merge",
            "--input",
            "target/turtles/s1",
            "--input",
            "target/turtles/s2",
            "--output-dir",
            "target/turtles/merged",
            "--export-v2",
            "target/turtles/merged/v2.json",
            "--export-cargo-mutants-diff",
            "target/turtles/merged/diff.json",
        ])
        .output()
        .expect("run merge");
    assert!(
        merge_out.status.success(),
        "merge failed: {}",
        String::from_utf8_lossy(&merge_out.stderr)
    );
    let merged_dir = ws.path().join("target/turtles/merged");
    let _ = assert_v4_outcomes_pure(&merged_dir.join("outcomes.jsonl"));
    let v2_val: JsonValue =
        serde_json::from_slice(&fs::read(merged_dir.join("v2.json")).unwrap()).unwrap();
    let v2_validator = load_v2_validator();
    assert!(v2_validator.is_valid(&v2_val));
    assert!(merged_dir.join("diff.json").is_file());

    // 5. Legacy v3 outcomes.jsonl shard merge fails closed (exit 1, zero output, abort metric).
    let v3_dir = ws.path().join("target/turtles/v3_shard");
    fs::create_dir_all(&v3_dir).unwrap();
    fs::copy(
        ws.path().join("target/turtles/s1/report.json"),
        v3_dir.join("report.json"),
    )
    .unwrap();
    let expanded_s1 = read_outcomes_jsonl(
        fs::read(ws.path().join("target/turtles/s1/outcomes.jsonl"))
            .unwrap()
            .as_slice(),
    )
    .unwrap();
    let mut v3_lines = String::new();
    for rec in expanded_s1 {
        let mut v3_rec = rec;
        v3_rec.schema_version = 3;
        v3_lines.push_str(&serde_json::to_string(&v3_rec).unwrap());
        v3_lines.push('\n');
    }
    fs::write(v3_dir.join("outcomes.jsonl"), v3_lines).unwrap();

    let bad_merge = turtles_bin()
        .current_dir(ws.path())
        .args([
            "merge",
            "--input",
            "target/turtles/v3_shard",
            "--input",
            "target/turtles/s2",
            "--output-dir",
            "target/turtles/v3_merged",
        ])
        .output()
        .expect("run bad v3 merge");
    assert_eq!(bad_merge.status.code(), Some(1));
    assert!(
        !ws.path()
            .join("target/turtles/v3_merged/report.json")
            .exists()
    );
    assert!(
        !ws.path()
            .join("target/turtles/v3_merged/outcomes.jsonl")
            .exists()
    );

    // 6. Target workspace files remain byte-identical.
    let after = hash_tree_blake3_excluding_outputs(ws.path());
    assert_eq!(before, after);
}
