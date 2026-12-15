//! End-to-end integration tests for Cargo feature selection across `turtles` and
//! `cargo-turtles`, `.turtles.toml` precedence, feature-gated target discovery and
//! single-build compilation, cache isolation, telemetry hygiene, and shard merge parity.

#![forbid(unsafe_code)]

mod common;

use std::collections::BTreeSet;
use std::fs;
use std::path::Path;
use std::process::Command;

use common::{
    assert_clean_clap_stderr, assert_clean_single_line_stderr, cargo_turtles_bin,
    hash_tree_blake3_excluding_outputs, parse_diagnostics_jsonl, sum_metric_counter, turtles_bin,
    write_file,
};
use serde_json::Value as JsonValue;
use turtles_model::{DryRunPreview, RunReport};
use turtles_report::{read_outcomes_jsonl, read_report_json};

fn cargo_bin() -> std::path::PathBuf {
    std::env::var_os("CARGO")
        .map(std::path::PathBuf::from)
        .unwrap_or_else(|| std::path::PathBuf::from("cargo"))
}

fn generate_lockfile_offline(root: &Path) {
    let out = Command::new(cargo_bin())
        .current_dir(root)
        .args(["generate-lockfile", "--offline"])
        .output()
        .expect("run cargo generate-lockfile --offline");
    assert!(
        out.status.success(),
        "cargo generate-lockfile failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
}

fn seed_feature_fixture(root: &Path) {
    write_file(
        &root.join("Cargo.toml"),
        r#"[package]
name = "feat_e2e"
version = "0.1.0"
edition = "2024"
publish = false

[features]
default = ["std_mode"]
std_mode = []
alpha = []
beta = []

[[bin]]
name = "default_tool"
path = "src/bin/default_tool.rs"
required-features = ["std_mode"]

[[bin]]
name = "alpha_tool"
path = "src/bin/alpha_tool.rs"
required-features = ["alpha"]

[[bin]]
name = "beta_tool"
path = "src/bin/beta_tool.rs"
required-features = ["beta"]
"#,
    );
    write_file(&root.join("build.rs"), "fn main() {}\n");
    write_file(
        &root.join("src/lib.rs"),
        r#"pub fn core_add(a: i32, b: i32) -> i32 {
    a + b
}

#[cfg(feature = "alpha")]
pub fn alpha_mul(a: i32, b: i32) -> i32 {
    a * b
}

#[cfg(test)]
mod tests {
    #[test]
    fn tests_core_add() {
        assert_eq!(super::core_add(2, 3), 5);
        assert_eq!(super::core_add(10, 4), 14);
    }
}
"#,
    );
    write_file(
        &root.join("src/bin/default_tool.rs"),
        r#"fn default_step(x: i32) -> i32 {
    x + 1
}

fn main() {
    let _ = default_step(1);
}

#[cfg(test)]
mod tests {
    #[test]
    fn tests_default_step() {
        assert_eq!(super::default_step(5), 6);
    }
}
"#,
    );
    write_file(
        &root.join("src/bin/alpha_tool.rs"),
        r#"fn alpha_sub(a: i32, b: i32) -> i32 {
    a - b
}

fn main() {
    let _ = alpha_sub(5, 2);
}

#[cfg(test)]
mod tests {
    #[test]
    fn tests_alpha_sub() {
        assert_eq!(super::alpha_sub(9, 4), 5);
    }
}
"#,
    );
    write_file(
        &root.join("src/bin/beta_tool.rs"),
        r#"fn beta_uncovered(a: i32, b: i32) -> i32 {
    a + b
}

fn main() {
    let _ = beta_uncovered(1, 2);
}
"#,
    );
    write_file(
        &root.join("tests/alpha_it.rs"),
        r#"#![cfg(feature = "alpha")]

#[test]
fn integration_tests_alpha_mul() {
    assert_eq!(feat_e2e::alpha_mul(3, 7), 21);
    assert_eq!(feat_e2e::alpha_mul(4, 5), 20);
}
"#,
    );
    write_file(
        &root.join("examples/demo.rs"),
        "fn main() { let _ = feat_e2e::core_add(1, 2); }\n",
    );
    write_file(
        &root.join("benches/perf.rs"),
        "fn main() { let _ = feat_e2e::core_add(1, 2); }\n",
    );
    generate_lockfile_offline(root);
}

fn collect_cache_verdicts_metric_keys(records: &[JsonValue]) -> BTreeSet<String> {
    let mut keys = BTreeSet::new();
    for rec in records {
        let Some(rms) = rec.get("resourceMetrics").and_then(JsonValue::as_array) else {
            continue;
        };
        for rm in rms {
            let Some(sms) = rm.get("scopeMetrics").and_then(JsonValue::as_array) else {
                continue;
            };
            for sm in sms {
                let Some(metrics) = sm.get("metrics").and_then(JsonValue::as_array) else {
                    continue;
                };
                for metric in metrics {
                    if metric.get("name").and_then(JsonValue::as_str)
                        != Some("turtles.cache.verdicts_total")
                    {
                        continue;
                    }
                    let Some(dps) = metric
                        .get("sum")
                        .and_then(|s| s.get("dataPoints"))
                        .and_then(JsonValue::as_array)
                    else {
                        continue;
                    };
                    for dp in dps {
                        if let Some(attrs) = dp.get("attributes").and_then(JsonValue::as_array) {
                            for attr in attrs {
                                if let Some(k) = attr.get("key").and_then(JsonValue::as_str) {
                                    keys.insert(k.to_owned());
                                }
                            }
                        }
                    }
                }
            }
        }
    }
    keys
}

fn has_span_or_log_attr(records: &[JsonValue], key: &str, expected: &str) -> bool {
    for rec in records {
        if let Some(fields) = rec.get("fields").and_then(JsonValue::as_object)
            && fields.get(key).and_then(JsonValue::as_str) == Some(expected)
        {
            return true;
        }
        if let Some(rss) = rec.get("resourceSpans").and_then(JsonValue::as_array) {
            for rs in rss {
                let Some(sss) = rs.get("scopeSpans").and_then(JsonValue::as_array) else {
                    continue;
                };
                for ss in sss {
                    let Some(spans) = ss.get("spans").and_then(JsonValue::as_array) else {
                        continue;
                    };
                    for span in spans {
                        if let Some(attrs) = span.get("attributes").and_then(JsonValue::as_array)
                            && attrs.iter().any(|a| {
                                a.get("key").and_then(JsonValue::as_str) == Some(key)
                                    && a.get("value")
                                        .and_then(|v| v.get("stringValue"))
                                        .and_then(JsonValue::as_str)
                                        == Some(expected)
                            })
                        {
                            return true;
                        }
                    }
                }
            }
        }
    }
    false
}

#[test]
fn dual_cli_feature_flags_config_precedence_and_zero_write_dry_run_preview() {
    let tmp = tempfile::tempdir().unwrap();
    let ws = tmp.path().join("ws");
    seed_feature_fixture(&ws);
    write_file(
        &ws.join(".turtles.toml"),
        "schema_version = 1\nfeatures = [\"alpha\"]\nno_default_features = true\n",
    );

    let before = hash_tree_blake3_excluding_outputs(&ws);

    // 1. .turtles.toml defaults drive --dry-run --format json with zero filesystem writes.
    let out_cfg = turtles_bin()
        .current_dir(&ws)
        .args(["run", "--dry-run", "--format", "json"])
        .output()
        .unwrap();
    assert_eq!(
        out_cfg.status.code(),
        Some(0),
        "stderr: {}",
        String::from_utf8_lossy(&out_cfg.stderr)
    );
    let preview_cfg = DryRunPreview::from_json_reader(out_cfg.stdout.as_slice()).unwrap();
    assert_eq!(preview_cfg.scope.features, vec!["alpha"]);
    assert!(!preview_cfg.scope.all_features);
    assert!(preview_cfg.scope.no_default_features);
    assert!(
        preview_cfg
            .in_scope_files
            .iter()
            .any(|p| p.as_str() == "src/bin/alpha_tool.rs")
    );
    assert!(
        !preview_cfg
            .in_scope_files
            .iter()
            .any(|p| p.as_str() == "src/bin/default_tool.rs")
    );
    assert!(
        !preview_cfg
            .in_scope_files
            .iter()
            .any(|p| p.as_str() == "src/bin/beta_tool.rs")
    );
    assert_eq!(preview_cfg.excluded_targets.custom_build, 1);
    assert_eq!(preview_cfg.excluded_targets.test, 1);
    assert_eq!(preview_cfg.excluded_targets.example, 1);
    assert_eq!(preview_cfg.excluded_targets.bench, 1);
    assert!(!ws.join("target").exists());
    assert!(!ws.join(".turtles").exists());

    // 2. cargo-turtles --list --all-features overrides .turtles.toml features and no_default_features.
    let out_all = cargo_turtles_bin()
        .current_dir(&ws)
        .args(["turtles", "run", "--list", "--all-features"])
        .output()
        .unwrap();
    assert_eq!(
        out_all.status.code(),
        Some(0),
        "stderr: {}",
        String::from_utf8_lossy(&out_all.stderr)
    );
    let list_text = String::from_utf8_lossy(&out_all.stdout);
    assert!(list_text.contains("all_features=true"), "{list_text}");
    assert!(
        !list_text.contains("no_default_features=true"),
        "{list_text}"
    );
    assert!(list_text.contains("src/bin/default_tool.rs"), "{list_text}");
    assert!(list_text.contains("src/bin/alpha_tool.rs"), "{list_text}");
    assert!(list_text.contains("src/bin/beta_tool.rs"), "{list_text}");
    assert!(!ws.join("target").exists());
    assert!(!ws.join(".turtles").exists());

    // 3. cargo-turtles -F beta,alpha,alpha replaces config features and preserves config no_default_features.
    let out_cli_feats = cargo_turtles_bin()
        .current_dir(&ws)
        .args([
            "turtles",
            "run",
            "--dry-run",
            "--format",
            "json",
            "-F",
            "beta,alpha,alpha",
        ])
        .output()
        .unwrap();
    assert_eq!(
        out_cli_feats.status.code(),
        Some(0),
        "stderr: {}",
        String::from_utf8_lossy(&out_cli_feats.stderr)
    );
    let preview_cli = DryRunPreview::from_json_reader(out_cli_feats.stdout.as_slice()).unwrap();
    assert_eq!(preview_cli.scope.features, vec!["alpha", "beta"]);
    assert!(!preview_cli.scope.all_features);
    assert!(preview_cli.scope.no_default_features);
    assert!(
        preview_cli
            .in_scope_files
            .iter()
            .any(|p| p.as_str() == "src/bin/beta_tool.rs")
    );
    assert!(!ws.join("target").exists());
    assert!(!ws.join(".turtles").exists());

    // 4. Stage-0 invalid feature inputs fail closed across both binaries with scrubbed stderr and zero writes.
    for (bin_kind, bad_args) in [
        ("turtles", vec!["run", "-F", "dep:serde"]),
        ("cargo", vec!["turtles", "run", "--features=-bad"]),
    ] {
        let mut cmd = if bin_kind == "turtles" {
            turtles_bin()
        } else {
            cargo_turtles_bin()
        };
        let out = cmd.current_dir(&ws).args(bad_args).output().unwrap();
        assert_eq!(out.status.code(), Some(1));
        assert!(out.stdout.is_empty());
        assert_clean_clap_stderr(&out.stderr);
    }

    assert!(!ws.join("target").exists());
    assert!(!ws.join(".turtles").exists());
    assert_eq!(before, hash_tree_blake3_excluding_outputs(&ws));
}

#[test]
fn feature_gated_targets_compile_reach_score_and_isolate_caches_with_telemetry() {
    let tmp = tempfile::tempdir().unwrap();
    let ws = tmp.path().join("ws");
    seed_feature_fixture(&ws);
    let before = hash_tree_blake3_excluding_outputs(&ws);

    // 1. Cold run with `-F beta,alpha,alpha --no-default-features`:
    //    alpha_tool + alpha_mul caught, beta_tool uncovered (no_coverage -> exit 2).
    let run1 = turtles_bin()
        .current_dir(&ws)
        .args([
            "run",
            "-F",
            "beta,alpha,alpha",
            "--no-default-features",
            "--cache-dir",
            ".turtles/cache",
            "--output-dir",
            "out/run1",
            "--format",
            "json",
        ])
        .output()
        .unwrap();
    assert_eq!(
        run1.status.code(),
        Some(2),
        "expected exit 2 (no_coverage in beta_tool), stderr: {}",
        String::from_utf8_lossy(&run1.stderr)
    );
    let report1 = RunReport::from_json_reader(run1.stdout.as_slice()).unwrap();
    assert_eq!(report1.scope.features, vec!["alpha", "beta"]);
    assert!(!report1.scope.all_features);
    assert!(report1.scope.no_default_features);
    assert!(report1.verdicts.caught > 0);
    assert!(report1.verdicts.no_coverage > 0);
    assert_eq!(report1.excluded_targets.custom_build, 1);
    assert_eq!(report1.excluded_targets.test, 1);
    assert_eq!(report1.excluded_targets.example, 1);
    assert_eq!(report1.excluded_targets.bench, 1);

    let outcomes1 =
        read_outcomes_jsonl(fs::File::open(ws.join("out/run1/outcomes.jsonl")).unwrap()).unwrap();
    assert!(
        outcomes1
            .iter()
            .any(|o| o.file.as_str() == "src/bin/alpha_tool.rs")
    );
    assert!(
        outcomes1
            .iter()
            .any(|o| o.file.as_str() == "src/bin/beta_tool.rs")
    );
    assert!(
        !outcomes1
            .iter()
            .any(|o| o.file.as_str() == "src/bin/default_tool.rs")
    );

    let diags1 = parse_diagnostics_jsonl(&ws.join("out/run1/diagnostics.jsonl"));
    assert!(has_span_or_log_attr(
        &diags1,
        "scope.features",
        "alpha,beta"
    ));
    let metric_keys1 = collect_cache_verdicts_metric_keys(&diags1);
    assert!(
        metric_keys1.iter().all(|k| k == "result"),
        "turtles.cache.verdicts_total must have zero dynamic feature labels; saw {metric_keys1:?}"
    );

    // 2. Warm run via `cargo-turtles` with equivalent feature order (`-F alpha -F beta`):
    //    must achieve 100% cache hit rate (`result="miss"` == 0).
    let run2 = cargo_turtles_bin()
        .current_dir(&ws)
        .args([
            "turtles",
            "run",
            "-F",
            "alpha",
            "-F",
            "beta",
            "--no-default-features",
            "--cache-dir",
            ".turtles/cache",
            "--output-dir",
            "out/run2",
        ])
        .output()
        .unwrap();
    assert_eq!(
        run2.status.code(),
        Some(2),
        "stderr: {}",
        String::from_utf8_lossy(&run2.stderr)
    );
    assert!(run2.stdout.is_empty());
    let diags2 = parse_diagnostics_jsonl(&ws.join("out/run2/diagnostics.jsonl"));
    assert_eq!(
        sum_metric_counter(
            &diags2,
            "turtles.cache.verdicts_total",
            Some(("result", "miss"))
        ),
        0,
        "equivalent feature list must achieve 0 cache misses"
    );
    assert!(
        sum_metric_counter(
            &diags2,
            "turtles.cache.verdicts_total",
            Some(("result", "hit"))
        ) > 0,
        "equivalent feature list must hit warm cache"
    );
    let outcomes2 =
        read_outcomes_jsonl(fs::File::open(ws.join("out/run2/outcomes.jsonl")).unwrap()).unwrap();
    assert!(outcomes2.iter().all(|o| o.cached));

    // 3. Distinct feature mode (`--all-features`) on same cache dir:
    //    never collides with prior mode and records `invalidation_reason == "build_config_changed"`.
    let run3 = turtles_bin()
        .current_dir(&ws)
        .args([
            "-v",
            "run",
            "--all-features",
            "--cache-dir",
            ".turtles/cache",
            "--output-dir",
            "out/run3",
        ])
        .output()
        .unwrap();
    assert_eq!(
        run3.status.code(),
        Some(2),
        "stderr: {}",
        String::from_utf8_lossy(&run3.stderr)
    );
    let report3 =
        read_report_json(fs::File::open(ws.join("out/run3/report.json")).unwrap()).unwrap();
    assert!(report3.scope.features.is_empty());
    assert!(report3.scope.all_features);
    assert!(!report3.scope.no_default_features);
    let diags3 = parse_diagnostics_jsonl(&ws.join("out/run3/diagnostics.jsonl"));
    assert!(
        sum_metric_counter(
            &diags3,
            "turtles.cache.verdicts_total",
            Some(("result", "miss"))
        ) > 0,
        "switching to --all-features must not hit --features cache entries"
    );
    let reasons3: Vec<String> = diags3
        .iter()
        .flat_map(|rec| {
            rec.get("resourceSpans")
                .and_then(JsonValue::as_array)
                .into_iter()
                .flatten()
                .flat_map(|rs| {
                    rs.get("scopeSpans")
                        .and_then(JsonValue::as_array)
                        .into_iter()
                        .flatten()
                })
                .flat_map(|ss| {
                    ss.get("spans")
                        .and_then(JsonValue::as_array)
                        .into_iter()
                        .flatten()
                })
                .filter(|span| span.get("name").and_then(JsonValue::as_str) == Some("cache.lookup"))
                .flat_map(|span| {
                    span.get("attributes")
                        .and_then(JsonValue::as_array)
                        .into_iter()
                        .flatten()
                })
                .filter(|a| a.get("key").and_then(JsonValue::as_str) == Some("invalidation_reason"))
                .filter_map(|a| {
                    a.get("value")
                        .and_then(|v| v.get("stringValue"))
                        .and_then(JsonValue::as_str)
                        .map(str::to_owned)
                })
        })
        .collect();
    assert!(
        reasons3.iter().any(|r| r == "build_config_changed"),
        "switching feature mode must record invalidation_reason=build_config_changed; saw {reasons3:?}"
    );
    let metric_keys3 = collect_cache_verdicts_metric_keys(&diags3);
    assert!(
        metric_keys3.iter().all(|k| k == "result"),
        "turtles.cache.verdicts_total must have zero dynamic feature labels; saw {metric_keys3:?}"
    );

    // 4. Default features mode on same cache dir: isolated from --all-features and --no-default-features.
    let run4 = turtles_bin()
        .current_dir(&ws)
        .args([
            "-v",
            "run",
            "--cache-dir",
            ".turtles/cache",
            "--output-dir",
            "out/run4",
        ])
        .output()
        .unwrap();
    assert_eq!(
        run4.status.code(),
        Some(2),
        "stderr: {}",
        String::from_utf8_lossy(&run4.stderr)
    );
    let report4 =
        read_report_json(fs::File::open(ws.join("out/run4/report.json")).unwrap()).unwrap();
    assert!(report4.scope.features.is_empty());
    assert!(!report4.scope.all_features);
    assert!(!report4.scope.no_default_features);
    let diags4 = parse_diagnostics_jsonl(&ws.join("out/run4/diagnostics.jsonl"));
    assert!(
        sum_metric_counter(
            &diags4,
            "turtles.cache.verdicts_total",
            Some(("result", "miss"))
        ) > 0
    );
    assert!(has_span_or_log_attr(
        &diags4,
        "invalidation_reason",
        "build_config_changed"
    ));

    // Target workspace files remain byte-for-byte untouched.
    assert_eq!(before, hash_tree_blake3_excluding_outputs(&ws));
}

#[test]
fn merge_cli_preserves_matching_features_and_fails_closed_on_feature_mismatch() {
    let tmp = tempfile::tempdir().unwrap();
    let ws = tmp.path().join("ws");
    seed_feature_fixture(&ws);

    // Produce matching shards 1/2 and 2/2 under `-F alpha --no-default-features`.
    for (shard, dir_name) in [("1/2", "out/s1"), ("2/2", "out/s2")] {
        let out = turtles_bin()
            .current_dir(&ws)
            .args([
                "-q",
                "run",
                "-F",
                "alpha",
                "--no-default-features",
                "--exclude-operators",
                "fn_value",
                "--shard",
                shard,
                "--output-dir",
                dir_name,
            ])
            .output()
            .unwrap();
        assert_eq!(
            out.status.code(),
            Some(0),
            "shard {shard} failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
    }

    // Matching shards merge cleanly and preserve feature scope in merged report.json.
    let merge_ok = turtles_bin()
        .current_dir(&ws)
        .args([
            "-q",
            "merge",
            "--input",
            "out/s1",
            "--input",
            "out/s2",
            "--output-dir",
            "out/merged_ok",
            "--format",
            "human",
        ])
        .output()
        .unwrap();
    assert_eq!(
        merge_ok.status.code(),
        Some(0),
        "stderr: {}",
        String::from_utf8_lossy(&merge_ok.stderr)
    );
    let human = String::from_utf8_lossy(&merge_ok.stdout);
    assert!(human.contains("features=[alpha]"), "{human}");
    assert!(human.contains("no_default_features=true"), "{human}");
    let merged_report =
        read_report_json(fs::File::open(ws.join("out/merged_ok/report.json")).unwrap()).unwrap();
    assert_eq!(merged_report.scope.features, vec!["alpha"]);
    assert!(!merged_report.scope.all_features);
    assert!(merged_report.scope.no_default_features);

    // Produce a mismatched shard 2/2 under `--all-features` and verify fail-closed merge abort.
    let s2_all = turtles_bin()
        .current_dir(&ws)
        .args([
            "-q",
            "run",
            "--all-features",
            "--exclude-operators",
            "fn_value",
            "--shard",
            "2/2",
            "--output-dir",
            "out/s2_all",
        ])
        .output()
        .unwrap();
    assert!(
        matches!(s2_all.status.code(), Some(0 | 2)),
        "unexpected exit: {:?}, stderr: {}",
        s2_all.status.code(),
        String::from_utf8_lossy(&s2_all.stderr)
    );

    let merge_bad = turtles_bin()
        .current_dir(&ws)
        .args([
            "-q",
            "merge",
            "--input",
            "out/s1",
            "--input",
            "out/s2_all",
            "--output-dir",
            "out/merged_bad",
        ])
        .output()
        .unwrap();
    assert_eq!(merge_bad.status.code(), Some(1));
    assert!(merge_bad.stdout.is_empty());
    assert_clean_single_line_stderr(&merge_bad.stderr);
    assert!(
        !ws.join("out/merged_bad").exists(),
        "aborted merge must create zero output directory"
    );
}
