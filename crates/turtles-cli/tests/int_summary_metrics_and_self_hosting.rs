//! Integration tests proving `matrix#v1-04` (run summary metrics across human, verbose,
//! and structured `diagnostics.jsonl` outputs on both `turtles` and `cargo-turtles`) and
//! `matrix#v1-05` (self-hosting reach isolation against a copy of `turtles`'s own workspace).

#![forbid(unsafe_code)]

use std::collections::BTreeMap;
use std::fs::{self, OpenOptions};
use std::path::{Path, PathBuf};
use std::process::Command;

use assert_cmd::Command as AssertCommand;
use serde_json::Value as JsonValue;
use turtles_exec::RUNTIME_STDERR_PREFIX;
use turtles_model::FramedHasher;
use turtles_report::{MUTATION_TESTING_SCHEMA_V2_VERSION, read_outcomes_jsonl, read_report_json};

fn turtles_bin() -> AssertCommand {
    AssertCommand::new(env!("CARGO_BIN_EXE_turtles"))
}

fn cargo_turtles_bin() -> AssertCommand {
    AssertCommand::new(env!("CARGO_BIN_EXE_cargo-turtles"))
}

fn cargo_bin() -> PathBuf {
    std::env::var_os("CARGO")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("cargo"))
}

fn repo_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .expect("crates dir")
        .parent()
        .expect("workspace root")
        .to_path_buf()
}

fn parse_diagnostics_stream(path: &Path) -> Vec<JsonValue> {
    let raw = fs::read_to_string(path).expect("read diagnostics.jsonl");
    assert!(
        !raw.trim().is_empty(),
        "diagnostics.jsonl must not be empty"
    );
    serde_json::Deserializer::from_str(&raw)
        .into_iter::<JsonValue>()
        .map(|item| item.expect("every line in diagnostics.jsonl must be valid JSON"))
        .collect()
}

fn find_log_by_stage<'a>(records: &'a [JsonValue], stage: &str) -> &'a JsonValue {
    records
        .iter()
        .find(|r| {
            r.get("fields")
                .and_then(|f| f.get("stage"))
                .and_then(JsonValue::as_str)
                == Some(stage)
        })
        .unwrap_or_else(|| panic!("expected diagnostics log with stage={stage:?}"))
}

fn span_bool_attr(span: &JsonValue, key: &str) -> Option<bool> {
    span.get("attributes")
        .and_then(JsonValue::as_array)?
        .iter()
        .find(|attr| attr.get("key").and_then(JsonValue::as_str) == Some(key))
        .and_then(|attr| attr.get("value"))
        .and_then(|val| val.get("boolValue"))
        .and_then(JsonValue::as_bool)
}

fn find_spans_by_name<'a>(records: &'a [JsonValue], span_name: &str) -> Vec<&'a JsonValue> {
    let mut found = Vec::new();
    for rec in records {
        let Some(rs_arr) = rec.get("resourceSpans").and_then(JsonValue::as_array) else {
            continue;
        };
        for rs in rs_arr {
            let Some(ss_arr) = rs.get("scopeSpans").and_then(JsonValue::as_array) else {
                continue;
            };
            for ss in ss_arr {
                let Some(spans) = ss.get("spans").and_then(JsonValue::as_array) else {
                    continue;
                };
                for span in spans {
                    if span.get("name").and_then(JsonValue::as_str) == Some(span_name) {
                        found.push(span);
                    }
                }
            }
        }
    }
    found
}

fn copy_tree(src: &Path, dst: &Path) {
    fs::create_dir_all(dst).expect("create destination dir");
    let mut entries: Vec<_> = fs::read_dir(src)
        .expect("read source dir")
        .map(|e| e.expect("dir entry"))
        .collect();
    entries.sort_by_key(|e| e.file_name());

    for entry in entries {
        let name = entry.file_name();
        let src_path = entry.path();
        let dst_path = dst.join(&name);
        let meta = fs::symlink_metadata(&src_path).expect("symlink_metadata");
        if meta.file_type().is_dir() {
            copy_tree(&src_path, &dst_path);
        } else if meta.file_type().is_file() {
            fs::copy(&src_path, &dst_path).expect("copy file");
        }
    }
}

fn hash_tree_blake3(root: &Path, subpaths: &[&str]) -> BTreeMap<String, String> {
    let mut hashes = BTreeMap::new();
    for &sub in subpaths {
        let full = root.join(sub);
        if !full.exists() {
            continue;
        }
        let meta = fs::symlink_metadata(&full).expect("symlink_metadata");
        if meta.file_type().is_file() {
            let bytes = fs::read(&full).expect("read file for hashing");
            let mut hasher = FramedHasher::new("turtles:selfhost-file:v1");
            hasher.update_str(sub).update_bytes(&bytes);
            hashes.insert(sub.to_owned(), hasher.finalize_hex());
        } else if meta.file_type().is_dir() {
            let mut stack = vec![(full, sub.to_owned())];
            while let Some((dir, rel)) = stack.pop() {
                let mut entries: Vec<_> = fs::read_dir(&dir)
                    .expect("read dir for hashing")
                    .map(|e| e.expect("dir entry"))
                    .collect();
                entries.sort_by_key(|e| e.file_name());
                for entry in entries {
                    let name = entry.file_name().to_string_lossy().into_owned();
                    let child_path = dir.join(&name);
                    let child_rel = format!("{rel}/{name}");
                    let child_meta = fs::symlink_metadata(&child_path).expect("symlink_metadata");
                    if child_meta.file_type().is_dir() {
                        stack.push((child_path, child_rel));
                    } else if child_meta.file_type().is_file() {
                        let bytes = fs::read(&child_path).expect("read file for hashing");
                        let mut hasher = FramedHasher::new("turtles:selfhost-file:v1");
                        hasher.update_str(&child_rel).update_bytes(&bytes);
                        hashes.insert(child_rel, hasher.finalize_hex());
                    }
                }
            }
        }
    }
    hashes
}

fn seed_prune_and_cache_fixture(root: &Path) {
    fs::create_dir_all(root.join("src")).expect("create fixture src dir");
    fs::write(
        root.join("Cargo.toml"),
        r#"[package]
name = "summary-fixture"
version = "0.1.0"
edition = "2024"
publish = false
"#,
    )
    .expect("write fixture Cargo.toml");

    fs::write(
        root.join("src/lib.rs"),
        r#"use std::ops::{Add, Mul};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Score(pub i32);

impl Add for Score {
    type Output = Self;
    fn add(self, rhs: Self) -> Self {
        Self(self.0 + rhs.0)
    }
}

impl Mul for Score {
    type Output = Self;
    fn mul(self, rhs: Self) -> Self {
        Self(self.0 * rhs.0)
    }
}

pub fn combine_scores(a: Score, b: Score) -> Score {
    a + b
}

pub fn add_pair(a: i32, b: i32) -> i32 {
    a + b
}

pub fn is_positive(x: i32) -> bool {
    x > 0
}

#[cfg(test)]
mod tests {
    use super::{Score, add_pair, combine_scores, is_positive};

    #[test]
    fn score_add_and_mul_catch_all_viable_mutants() {
        assert_eq!(combine_scores(Score(2), Score(3)), Score(5));
        assert_eq!(Score(3) * Score(4), Score(12));
    }

    #[test]
    fn arithmetic_and_sign_catch_all_viable_mutants() {
        assert_eq!(add_pair(3, 4), 7);
        assert!(is_positive(1));
        assert!(!is_positive(0));
        assert!(!is_positive(-1));
    }
}
"#,
    )
    .expect("write fixture src/lib.rs");
}

fn parse_u64_token(text: &str, prefix: &str) -> u64 {
    let start = text
        .find(prefix)
        .unwrap_or_else(|| panic!("missing token {prefix:?} in:\n{text}"))
        + prefix.len();
    let digits: String = text[start..]
        .chars()
        .take_while(|c| c.is_ascii_digit())
        .collect();
    digits
        .parse::<u64>()
        .unwrap_or_else(|err| panic!("failed to parse u64 after {prefix:?} ({digits:?}): {err}"))
}

fn assert_clean_outcomes_jsonl(path: &Path) {
    let raw = fs::read_to_string(path).expect("read outcomes.jsonl");
    assert!(
        !raw.contains("prune_rounds")
            && !raw.contains("build_duration_ms")
            && !raw.contains("cache_misses"),
        "outcomes.jsonl must stay untouched by run summary fields: {raw}"
    );
    let outcomes =
        read_outcomes_jsonl(fs::File::open(path).expect("open outcomes.jsonl")).expect("valid");
    assert!(!outcomes.is_empty(), "expected non-empty outcomes.jsonl");
}

#[test]
fn v1_04_human_and_verbose_dual_cli_report_prune_rounds_build_duration_and_mixed_cache_counts() {
    let ws = tempfile::tempdir().expect("create fixture tempdir");
    seed_prune_and_cache_fixture(ws.path());

    // Seed partial verdict cache via shard 1/2 so subsequent unsharded runs observe mixed hits + misses.
    let seed_out = turtles_bin()
        .current_dir(ws.path())
        .args([
            "run",
            "--shard",
            "1/2",
            "--jobs",
            "2",
            "--output-dir",
            "target/out-seed",
        ])
        .output()
        .expect("seed shard 1/2");
    assert_eq!(
        seed_out.status.code(),
        Some(0),
        "seed shard 1/2 failed:\nstderr: {}",
        String::from_utf8_lossy(&seed_out.stderr)
    );
    assert!(seed_out.stdout.is_empty());

    // Keep the partial seed snapshot outside the workspace root so extra files never alter
    // workspace_source_hash across runs.
    let seed_backup = tempfile::tempdir().expect("create seed cache backup dir");
    let seed_snapshot = seed_backup.path().join("cache");
    copy_tree(&ws.path().join(".turtles/cache"), &seed_snapshot);

    let restore_seed_cache = || {
        let live_cache = ws.path().join(".turtles/cache");
        if live_cache.exists() {
            fs::remove_dir_all(&live_cache).expect("remove previous live cache");
        }
        copy_tree(&seed_snapshot, &live_cache);
    };

    // 1. Default verbosity + ambient RUST_LOG=trace on `turtles`: empty stdout, no debug summary
    //    on stderr, accurate structured summary fields in diagnostics.jsonl, untouched outcomes.jsonl.
    restore_seed_cache();
    let default_out = turtles_bin()
        .current_dir(ws.path())
        .args(["run", "--jobs", "2", "--output-dir", "target/out-default"])
        .env("RUST_LOG", "trace")
        .output()
        .expect("run default verbosity");
    assert_eq!(
        default_out.status.code(),
        Some(0),
        "default run failed:\nstderr: {}",
        String::from_utf8_lossy(&default_out.stderr)
    );
    assert!(
        default_out.stdout.is_empty(),
        "default run without --format must keep stdout strictly empty"
    );
    let default_stderr = String::from_utf8_lossy(&default_out.stderr);
    assert!(!default_stderr.contains('\x1b'));
    assert!(!default_stderr.contains('\x07'));
    assert!(
        !default_stderr.contains("run summary:") && !default_stderr.contains("build summary:"),
        "default verbosity must ignore RUST_LOG=trace and suppress debug summary lines: {default_stderr}"
    );

    let default_diag_path = ws.path().join("target/out-default/diagnostics.jsonl");
    let default_records = parse_diagnostics_stream(&default_diag_path);
    let prune_rec = find_log_by_stage(&default_records, "prune_converged");
    assert_eq!(prune_rec["fields"]["prune_rounds"].as_u64(), Some(1));
    assert!(
        prune_rec["fields"]["build_duration_ms"]
            .as_u64()
            .is_some_and(|ms| ms > 0),
        "expected build_duration_ms > 0 on live build: {prune_rec}"
    );
    let done_rec = find_log_by_stage(&default_records, "mutant_execution_completed");
    assert_eq!(done_rec["fields"]["prune_rounds"].as_u64(), Some(1));
    assert!(
        done_rec["fields"]["build_duration_ms"]
            .as_u64()
            .is_some_and(|ms| ms > 0),
        "expected build_duration_ms > 0 on completion: {done_rec}"
    );
    let expected_hits = done_rec["fields"]["cache_hits"]
        .as_u64()
        .expect("cache_hits in completion log");
    let expected_misses = done_rec["fields"]["cache_misses"]
        .as_u64()
        .expect("cache_misses in completion log");
    assert!(
        expected_hits > 0 && expected_misses > 0,
        "expected mixed cache hits ({expected_hits}) and misses ({expected_misses})"
    );
    assert_clean_outcomes_jsonl(&ws.path().join("target/out-default/outcomes.jsonl"));

    // Verify zero dynamic summary fields leaked into OTel resourceMetrics labels.
    let metrics_blob: String = default_records
        .iter()
        .filter(|r| r.get("resourceMetrics").is_some())
        .map(ToString::to_string)
        .collect::<Vec<_>>()
        .join("\n");
    for forbidden_metric_label in ["prune_rounds", "build_duration_ms", "cache_misses"] {
        assert!(
            !metrics_blob.contains(forbidden_metric_label),
            "OTel metrics must not carry dynamic summary label {forbidden_metric_label}"
        );
    }

    // 2. `-v` without `--format` on `turtles` and `-vv` without `--format` on `cargo-turtles`:
    //    strictly empty stdout and accurate plain-text summary metrics on stderr.
    for (use_cargo, flag, out_rel) in [
        (false, "-v", "target/out-v"),
        (true, "-vv", "target/out-vv"),
    ] {
        restore_seed_cache();
        let mut cmd = if use_cargo {
            let mut c = cargo_turtles_bin();
            c.arg("turtles");
            c
        } else {
            turtles_bin()
        };
        let out = cmd
            .current_dir(ws.path())
            .args([flag, "run", "--jobs", "2", "--output-dir", out_rel])
            .output()
            .expect("run verbose without --format");
        assert_eq!(
            out.status.code(),
            Some(0),
            "verbose run ({flag}) failed:\nstderr: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        assert!(
            out.stdout.is_empty(),
            "verbose run ({flag}) without --format must keep stdout strictly empty"
        );
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(!stderr.contains('\x1b'));
        assert!(!stderr.contains('\x07'));
        assert!(
            stderr.contains("build summary: prune_rounds=1 build_duration_ms="),
            "expected build summary on stderr ({flag}): {stderr}"
        );
        assert!(
            stderr.contains("run summary: prune_rounds=1 build_duration_ms="),
            "expected run summary on stderr ({flag}): {stderr}"
        );
        assert!(
            parse_u64_token(&stderr, "build_duration_ms=") > 0,
            "expected positive build_duration_ms on stderr ({flag}): {stderr}"
        );
        assert_eq!(parse_u64_token(&stderr, "cache_hits="), expected_hits);
        assert_eq!(parse_u64_token(&stderr, "cache_misses="), expected_misses);

        let diag_records =
            parse_diagnostics_stream(&ws.path().join(out_rel).join("diagnostics.jsonl"));
        let summary_rec = find_log_by_stage(&diag_records, "run_summary");
        assert_eq!(summary_rec["fields"]["prune_rounds"].as_u64(), Some(1));
        assert_eq!(
            summary_rec["fields"]["cache_hits"].as_u64(),
            Some(expected_hits)
        );
        assert_eq!(
            summary_rec["fields"]["cache_misses"].as_u64(),
            Some(expected_misses)
        );
        assert_clean_outcomes_jsonl(&ws.path().join(out_rel).join("outcomes.jsonl"));
    }

    // 3. `--format human` with `-v` and `--export-v2` on `turtles`, plus `--format json` with
    //    `--export-v2` on `cargo-turtles`.
    restore_seed_cache();
    let human_out = turtles_bin()
        .current_dir(ws.path())
        .args([
            "-v",
            "run",
            "--jobs",
            "2",
            "--output-dir",
            "target/out-human",
            "--format",
            "human",
            "--export-v2",
            "target/exports/human.v2.json",
        ])
        .output()
        .expect("run --format human");
    assert_eq!(
        human_out.status.code(),
        Some(0),
        "human run failed:\nstderr: {}",
        String::from_utf8_lossy(&human_out.stderr)
    );
    let human_stdout = String::from_utf8_lossy(&human_out.stdout);
    assert!(!human_stdout.contains('\x1b'));
    assert!(!human_stdout.contains('\x07'));
    assert!(
        human_stdout.contains("build: prune_rounds=1 duration_ms="),
        "expected build summary line in human stdout:\n{human_stdout}"
    );
    let human_build_ms = parse_u64_token(&human_stdout, "build: prune_rounds=1 duration_ms=");
    assert!(human_build_ms > 0);
    assert!(
        human_stdout.contains(&format!(
            "cache: hits={expected_hits} misses={expected_misses}\n"
        )),
        "expected exact cache hit/miss line in human stdout:\n{human_stdout}"
    );

    let v2_human: JsonValue = serde_json::from_str(
        &fs::read_to_string(ws.path().join("target/exports/human.v2.json"))
            .expect("read human v2 export"),
    )
    .expect("valid v2 JSON");
    assert_eq!(
        v2_human["schemaVersion"],
        MUTATION_TESTING_SCHEMA_V2_VERSION
    );
    assert!(
        v2_human["files"]
            .as_object()
            .is_some_and(|files| !files.is_empty())
    );
    assert_clean_outcomes_jsonl(&ws.path().join("target/out-human/outcomes.jsonl"));

    restore_seed_cache();
    let json_out = cargo_turtles_bin()
        .current_dir(ws.path())
        .args([
            "turtles",
            "run",
            "--jobs",
            "2",
            "--output-dir",
            "target/out-json",
            "--format",
            "json",
            "--export-v2",
            "target/exports/cargo.v2.json",
        ])
        .output()
        .expect("run cargo-turtles --format json");
    assert_eq!(
        json_out.status.code(),
        Some(0),
        "cargo-turtles json run failed:\nstderr: {}",
        String::from_utf8_lossy(&json_out.stderr)
    );
    let parsed_report = read_report_json(json_out.stdout.as_slice())
        .expect("stdout must be strict 12-field Draft 2020-12 RunReport");
    assert_eq!(parsed_report.verdicts.unviable, 1);
    assert!(parsed_report.verdicts.caught >= expected_hits + expected_misses);
    let v2_cargo: JsonValue = serde_json::from_str(
        &fs::read_to_string(ws.path().join("target/exports/cargo.v2.json"))
            .expect("read cargo v2 export"),
    )
    .expect("valid cargo v2 JSON");
    assert_eq!(
        v2_cargo["schemaVersion"],
        MUTATION_TESTING_SCHEMA_V2_VERSION
    );
    assert_clean_outcomes_jsonl(&ws.path().join("target/out-json/outcomes.jsonl"));

    // 4. Declined run (`--max-mutants 1`) also renders zeroed summary metrics cleanly on human/verbose.
    let declined_out = turtles_bin()
        .current_dir(ws.path())
        .args([
            "-v",
            "run",
            "--max-mutants",
            "1",
            "--output-dir",
            "target/out-declined",
            "--format",
            "human",
        ])
        .output()
        .expect("run declined summary check");
    assert_eq!(declined_out.status.code(), Some(5));
    let declined_stdout = String::from_utf8_lossy(&declined_out.stdout);
    assert!(declined_stdout.contains("build: prune_rounds=0 duration_ms=0\n"));
    assert!(declined_stdout.contains("cache: hits=0 misses=0\n"));
    let declined_stderr = String::from_utf8_lossy(&declined_out.stderr);
    assert!(
        declined_stderr.contains(
            "run summary: prune_rounds=0 build_duration_ms=0 cache_hits=0 cache_misses=0"
        )
    );
}

#[test]
fn v1_05_self_hosting_turtles_runtime_isolates_reach_without_collisions_or_source_mutation() {
    let source_repo = repo_root();
    let copy_dir = tempfile::tempdir().expect("create self-hosting copy dir");
    let ws_copy = copy_dir.path().join("turtles-copy");
    fs::create_dir_all(&ws_copy).expect("create ws_copy");

    for file in [
        "Cargo.toml",
        "Cargo.lock",
        "README.md",
        "LICENSE-APACHE",
        "LICENSE-MIT",
        "clippy.toml",
    ] {
        let src = source_repo.join(file);
        if src.is_file() {
            fs::copy(&src, ws_copy.join(file)).expect("copy root manifest/file");
        }
    }
    for dir in ["crates", "tests", "scripts"] {
        let src = source_repo.join(dir);
        if src.is_dir() {
            copy_tree(&src, &ws_copy.join(dir));
        }
    }

    let tracked_paths = ["Cargo.toml", "Cargo.lock", "crates", "tests", "scripts"];
    let hashes_before = hash_tree_blake3(&ws_copy, &tracked_paths);
    assert!(
        hashes_before.contains_key("crates/turtles-runtime/src/lib.rs"),
        "copied workspace must include crates/turtles-runtime/src/lib.rs"
    );

    let spoofed_traceparent = "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01";
    let spoofed_service = "SPOOFED_SELFHOST_OTEL_SERVICE";
    let spoofed_attrs = "selfhost.secret=SPOOFED_SELFHOST_ATTR";

    // 1. Cold self-hosting run against `-p turtles-runtime` with default verbosity (empty stdout).
    let run_out = turtles_bin()
        .current_dir(&ws_copy)
        .args([
            "run",
            "-p",
            "turtles-runtime",
            "--jobs",
            "2",
            "--output-dir",
            "target/selfhost-out",
        ])
        .env("traceparent", spoofed_traceparent)
        .env("OTEL_SERVICE_NAME", spoofed_service)
        .env("OTEL_RESOURCE_ATTRIBUTES", spoofed_attrs)
        .env("RUST_LOG", "trace")
        .output()
        .expect("run self-hosting turtles against turtles-runtime");

    let exit_code = run_out.status.code();
    let stderr = String::from_utf8_lossy(&run_out.stderr);
    assert!(
        matches!(exit_code, Some(0 | 2)),
        "self-hosting turtles-runtime must exit 0 or 2 (never 1 IPC or 4 baseline); got {exit_code:?}\nstderr:\n{stderr}"
    );
    assert!(
        run_out.stdout.is_empty(),
        "default self-hosting run must emit strictly empty stdout, got: {}",
        String::from_utf8_lossy(&run_out.stdout)
    );
    assert!(
        !stderr.contains(RUNTIME_STDERR_PREFIX),
        "self-hosting stderr must contain zero turtles-runtime IPC errors: {stderr}"
    );
    assert!(!stderr.contains(spoofed_traceparent));
    assert!(!stderr.contains(spoofed_service));
    assert!(!stderr.contains(spoofed_attrs));

    let report = read_report_json(
        fs::File::open(ws_copy.join("target/selfhost-out/report.json"))
            .expect("open selfhost report.json"),
    )
    .expect("valid selfhost RunReport");
    assert!(report.baseline.ready, "baseline must be ready");
    assert!(report.baseline.passed, "baseline must pass cleanly");
    assert!(
        report.baseline.tests_total >= 15,
        "expected all >=15 turtles-runtime unit+integration tests in baseline, got {}",
        report.baseline.tests_total
    );
    assert!(report.baseline.failed_tests.is_empty());

    let diag_path = ws_copy.join("target/selfhost-out/diagnostics.jsonl");
    let diag_raw = fs::read_to_string(&diag_path).expect("read selfhost diagnostics.jsonl");
    for forbidden in [
        RUNTIME_STDERR_PREFIX,
        spoofed_traceparent,
        spoofed_service,
        spoofed_attrs,
        "\x1b",
        "\x07",
    ] {
        assert!(
            !diag_raw.contains(forbidden),
            "self-hosting diagnostics.jsonl leaked forbidden token {forbidden:?}"
        );
    }

    let diag_records = parse_diagnostics_stream(&diag_path);
    let baseline_spans = find_spans_by_name(&diag_records, "exec.baseline_run");
    assert!(
        !baseline_spans.is_empty(),
        "expected exec.baseline_run spans in self-hosting diagnostics.jsonl"
    );
    for span in &baseline_spans {
        assert_eq!(span_bool_attr(span, "reach_out_confined"), Some(true));
        assert_eq!(span_bool_attr(span, "reach_out_mode_ok"), Some(true));
    }

    let hashes_after_cold = hash_tree_blake3(&ws_copy, &tracked_paths);
    assert_eq!(
        hashes_before, hashes_after_cold,
        "self-hosting cold run must leave target workspace source tree bit-identical"
    );

    // 2. Warm self-hosting run with `-v --format human` verifies summary reporting on self-hosting too.
    let warm_out = turtles_bin()
        .current_dir(&ws_copy)
        .args([
            "-v",
            "run",
            "-p",
            "turtles-runtime",
            "--jobs",
            "2",
            "--output-dir",
            "target/selfhost-out-human",
            "--format",
            "human",
        ])
        .output()
        .expect("run warm self-hosting turtles with -v --format human");
    assert!(
        matches!(warm_out.status.code(), Some(0 | 2)),
        "warm self-hosting run failed with {:?}:\nstderr: {}",
        warm_out.status.code(),
        String::from_utf8_lossy(&warm_out.stderr)
    );
    let warm_stdout = String::from_utf8_lossy(&warm_out.stdout);
    assert!(warm_stdout.contains("build: prune_rounds="));
    assert!(warm_stdout.contains("cache: hits="));
    assert!(parse_u64_token(&warm_stdout, "cache: hits=") > 0);

    let hashes_after_warm = hash_tree_blake3(&ws_copy, &tracked_paths);
    assert_eq!(
        hashes_before, hashes_after_warm,
        "self-hosting warm run must leave target workspace source tree bit-identical"
    );

    // 3. Direct `cargo test -p turtles-runtime --offline` with an outer pre-created confined
    //    `TURTLES_REACH_OUT` file must leave that outer reach file strictly 0 bytes (zero collision
    //    from `record_reach_is_silent_noop`, `int_ipc_runtime`, and `sec_vector4_ipc_runtime`).
    let outer_tmp = tempfile::tempdir().expect("create outer reach dir");
    let outer_reach_dir = outer_tmp.path().join("reach");
    fs::create_dir_all(&outer_reach_dir).expect("create outer reach subdir");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&outer_reach_dir, fs::Permissions::from_mode(0o700))
            .expect("chmod 0700 outer reach dir");
    }
    let outer_reach_file = outer_reach_dir.join("outer.reach");
    {
        let mut opts = OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        let _f = opts
            .open(&outer_reach_file)
            .expect("create confined outer reach file");
    }

    let outer_target_dir = outer_tmp.path().join("cargo-target");
    let direct_test = Command::new(cargo_bin())
        .current_dir(&ws_copy)
        .args(["test", "-p", "turtles-runtime", "--offline"])
        .env("CARGO_TARGET_DIR", &outer_target_dir)
        .env("TURTLES_MUTANT_ID", "0")
        .env("TURTLES_REACH_OUT", &outer_reach_file)
        .output()
        .expect("run direct cargo test -p turtles-runtime with outer TURTLES_REACH_OUT");
    assert!(
        direct_test.status.success(),
        "direct cargo test -p turtles-runtime failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&direct_test.stdout),
        String::from_utf8_lossy(&direct_test.stderr),
    );
    let outer_reach_bytes = fs::read(&outer_reach_file).expect("read outer reach file");
    assert!(
        outer_reach_bytes.is_empty(),
        "inner turtles-runtime tests must never write to an outer TURTLES_REACH_OUT file; got {} bytes: {:?}",
        outer_reach_bytes.len(),
        String::from_utf8_lossy(&outer_reach_bytes)
    );
}
