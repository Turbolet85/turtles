mod common;

use std::collections::BTreeSet;
use std::fs;
use std::path::Path;
use std::process::Command;

use clap_verbosity_flag::{InfoLevel, Verbosity};
use common::{
    cargo_turtles_bin, histogram_sample_count, metric_gauge_values, parse_diagnostics_stream,
    sum_metric_counter, turtles_bin,
};
use predicates::prelude::*;
use serde_json::Value as JsonValue;
use turtles_cli::telemetry::os_type_label;
use turtles_cli::{DeploymentEnvironment, TelemetryConfig, init_stage1_global, init_stage1_scoped};
use turtles_model::{DEFAULT_MAX_DIAGNOSTIC_BYTES, REPORT_SCHEMA_VERSION, WorkspaceRelPath};
use turtles_rewrite::{
    OperatorKind, OperatorRegistry, RewriteConfig, RewriteMetrics, SKIP_RULE_VERSION,
    ScoreSeriesDescriptor, SourceFile, detect_and_record_score_series_breaks, rewrite_file,
};

#[test]
fn telemetry_stage0_errors_and_version_produce_zero_external_writes_and_pure_stdout() {
    let workspace = tempfile::tempdir().unwrap();

    turtles_bin()
        .current_dir(workspace.path())
        .arg("--version")
        .assert()
        .success()
        .stdout(predicate::eq("turtles 0.5.3\n"))
        .stderr(predicate::str::is_empty());
    assert!(
        !workspace.path().join("target").exists(),
        "--version must not create target/turtles"
    );

    let bad_flag = turtles_bin()
        .current_dir(workspace.path())
        .args(["run", "--shard", "0/4"])
        .output()
        .unwrap();
    assert_eq!(bad_flag.status.code(), Some(1));
    assert!(bad_flag.stdout.is_empty());
    assert!(
        !workspace.path().join("target").exists(),
        "Stage-0 CLI parse error must not create target/turtles"
    );

    fs::write(
        workspace.path().join(".turtles.toml"),
        "schema_version = 1\nunknown_field = true\n",
    )
    .unwrap();
    let bad_cfg = turtles_bin()
        .current_dir(workspace.path())
        .arg("run")
        .output()
        .unwrap();
    assert_eq!(bad_cfg.status.code(), Some(1));
    assert!(bad_cfg.stdout.is_empty());
    assert!(
        !workspace.path().join("target").exists(),
        "Stage-0 config error must not create target/turtles"
    );
}

#[test]
fn telemetry_stage1_cli_run_writes_valid_otlp_traces_metrics_and_ndjson_logs_with_empty_stdout() {
    let workspace = tempfile::tempdir().unwrap();
    let sentinel = "TURTLES_TELEMETRY_SECRET_SENTINEL_12345";

    let out = turtles_bin()
        .current_dir(workspace.path())
        .args(["--deployment-env", "ci", "run"])
        .env("OTEL_SERVICE_NAME", "SPOOFED_OTEL_SERVICE")
        .env("OTEL_RESOURCE_ATTRIBUTES", "secret.key=SHOULD_NOT_APPEAR")
        .env("RUST_LOG", "trace")
        .env("TURTLES_TEST_SECRET", sentinel)
        .output()
        .unwrap();

    assert_eq!(out.status.code(), Some(1));
    assert!(
        out.stdout.is_empty(),
        "Stage-1 execution must keep stdout strictly empty"
    );

    let diag_path = workspace.path().join("target/turtles/diagnostics.jsonl");
    assert!(
        diag_path.is_file(),
        "expected default target/turtles/diagnostics.jsonl"
    );

    let raw = fs::read_to_string(&diag_path).unwrap();
    assert!(!raw.contains("SPOOFED_OTEL_SERVICE"));
    assert!(!raw.contains("SHOULD_NOT_APPEAR"));
    assert!(!raw.contains(sentinel));
    assert!(!raw.contains('\x1b'));
    assert!(!raw.contains('\x07'));

    let records = parse_diagnostics_stream(&diag_path);
    assert!(records.len() >= 3, "expected log + trace + metric records");

    let log_record = records
        .iter()
        .find(|r| r.get("span_name").and_then(JsonValue::as_str) == Some("cli.run"))
        .expect("NDJSON log record inside cli.run span");
    assert_eq!(log_record["service.name"], "turtles-cli");
    assert_eq!(log_record["deployment.environment.name"], "ci");
    assert!(
        log_record["trace_id"]
            .as_str()
            .is_some_and(|s| s.len() == 32)
    );
    assert!(
        log_record["span_id"]
            .as_str()
            .is_some_and(|s| s.len() == 16)
    );

    let trace_record = records
        .iter()
        .find(|r| r.get("resourceSpans").is_some())
        .expect("OTLP/JSON resourceSpans record");
    let trace_text = trace_record.to_string();
    assert!(trace_text.contains("\"cli.run\""));
    assert!(trace_text.contains("\"turtles-cli\""));

    let metrics_record = records
        .iter()
        .find(|r| r.get("resourceMetrics").is_some())
        .expect("OTLP/JSON resourceMetrics record");
    let metrics_text = metrics_record.to_string();
    assert!(metrics_text.contains("cli.invocations_total"));
}

#[cfg(unix)]
#[test]
fn telemetry_stage1_rejects_symlink_output_dir_without_writing_outside() {
    use std::os::unix::fs::symlink;

    let workspace = tempfile::tempdir().unwrap();
    let outside = tempfile::tempdir().unwrap();
    symlink(outside.path(), workspace.path().join("escaped_out")).unwrap();

    let out = turtles_bin()
        .current_dir(workspace.path())
        .args(["run", "--output-dir", "escaped_out"])
        .output()
        .unwrap();

    assert_eq!(out.status.code(), Some(1));
    assert!(out.stdout.is_empty());
    assert!(
        !outside.path().join("diagnostics.jsonl").exists(),
        "symlink output_dir must fail closed without writing outside workspace"
    );
}

#[test]
fn telemetry_stage1_scrubs_ansi_osc_host_paths_and_enforces_allowlist() {
    let workspace = tempfile::tempdir().unwrap();
    let cfg = TelemetryConfig {
        workspace_root: workspace.path().to_path_buf(),
        output_dir: WorkspaceRelPath::try_from("target/turtles/custom").unwrap(),
        deployment_env: DeploymentEnvironment::Release,
        verbosity: Verbosity::<InfoLevel>::new(0, 0),
        enable_stderr: false,
    };

    let scoped = init_stage1_scoped(&cfg).unwrap();
    let diag_path = scoped.diagnostics_path().to_path_buf();

    {
        let span = tracing::info_span!(
            target: "turtles_cli",
            "cli.merge",
            "otel.kind" = "server",
            command = "merge",
            reason = "\x1b[31mdirty\x1b[0m /srv/outside/key.pem",
            "code.filepath" = "/srv/outside/lib.rs",
            secret_env = "TURTLES_TELEMETRY_SECRET_SENTINEL_77777"
        );
        let _entered = span.enter();
        tracing::info!(
            target: "turtles_cli",
            command = "merge",
            reason = "\x1b]8;;https://evil.invalid\x07badge\x1b]8;;\x07 /srv/outside/token.p12",
            "panic.backtrace" = "FORBIDDEN_BACKTRACE_LINE",
            unrecognized_extra = "DROP_ME",
            "merged \x1b[33mreport\x1b[0m"
        );
    }

    scoped.shutdown();

    let raw = fs::read_to_string(&diag_path).unwrap();
    assert!(!raw.contains('\x1b'));
    assert!(!raw.contains('\x07'));
    assert!(!raw.contains("/srv/outside/"));
    assert!(!raw.contains("FORBIDDEN_BACKTRACE_LINE"));
    assert!(!raw.contains("DROP_ME"));
    assert!(!raw.contains("TURTLES_TELEMETRY_SECRET_SENTINEL_77777"));
    assert!(!raw.contains("code.filepath"));

    let records = parse_diagnostics_stream(&diag_path);
    assert!(records.iter().any(|r| r.get("resourceSpans").is_some()));
    assert!(records.iter().any(|r| r.get("resourceMetrics").is_some()));
    let log_rec = records
        .iter()
        .find(|r| r.get("message").and_then(JsonValue::as_str) == Some("merged report"))
        .expect("scrubbed merged report log");
    assert_eq!(log_rec["deployment.environment.name"], "release");
    assert_eq!(log_rec["fields"]["reason"], "badge <external-path>");
    assert!(log_rec["fields"].get("unrecognized_extra").is_none());
    assert!(log_rec["fields"].get("panic.backtrace").is_none());
}

#[test]
fn telemetry_stage1_quiet_mode_preserves_tracing_panic_and_flushes_subprocess_panic() {
    if let Some(ws) = std::env::var_os("TURTLES_TEST_STAGE1_PANIC_DIR") {
        let cfg = TelemetryConfig {
            workspace_root: ws.into(),
            output_dir: WorkspaceRelPath::try_from("target/turtles").unwrap(),
            deployment_env: DeploymentEnvironment::Ci,
            verbosity: Verbosity::<InfoLevel>::new(0, 3),
            enable_stderr: true,
        };
        let _guard = init_stage1_global(&cfg).expect("init stage1 global in panic child");
        let root = tracing::info_span!("cli.run", "otel.kind" = "server", command = "run");
        let _entered = root.enter();
        panic!(
            "\x1b[31mstage1-boom\x1b[0m \x1b]8;;https://evil.invalid\x07click\x1b]8;;\x07 /srv/outside/secret.pem {}",
            "Q".repeat(300)
        );
    }

    let workspace = tempfile::tempdir().unwrap();
    let sentinel = "TURTLES_TELEMETRY_SECRET_SENTINEL_99999";
    let exe = std::env::current_exe().expect("current test binary");

    let output = Command::new(exe)
        .current_dir(workspace.path())
        .args([
            "--exact",
            "telemetry_stage1_quiet_mode_preserves_tracing_panic_and_flushes_subprocess_panic",
            "--nocapture",
        ])
        .env("TURTLES_TEST_STAGE1_PANIC_DIR", workspace.path())
        .env("RUST_BACKTRACE", "1")
        .env("RUST_LIB_BACKTRACE", "1")
        .env("TURTLES_TEST_SECRET", sentinel)
        .output()
        .expect("run panic child test");

    assert!(!output.status.success(), "panic child must exit non-zero");

    let stderr = std::str::from_utf8(&output.stderr).expect("UTF-8 stderr");
    let trimmed_err = stderr.trim_end_matches('\n');
    assert_eq!(trimmed_err.lines().count(), 1, "stderr: {stderr:?}");
    assert!(
        stderr.len() <= DEFAULT_MAX_DIAGNOSTIC_BYTES,
        "stderr len: {}",
        stderr.len()
    );
    assert!(trimmed_err.starts_with("turtles: internal panic"));
    assert!(!trimmed_err.contains('\x1b'));
    assert!(!trimmed_err.contains('\x07'));
    assert!(!trimmed_err.contains("/srv/outside/"));
    assert!(!trimmed_err.contains(sentinel));
    assert!(!trimmed_err.contains("stack backtrace:"));

    let stdout = std::str::from_utf8(&output.stdout).expect("UTF-8 stdout");
    assert!(!stdout.contains("turtles: internal panic"));
    assert!(!stdout.contains("stage1-boom"));
    assert!(!stdout.contains(sentinel));
    assert!(!stdout.contains("stack backtrace:"));

    let diag_path = workspace.path().join("target/turtles/diagnostics.jsonl");
    assert!(
        diag_path.is_file(),
        "Stage-1 panic hook must flush diagnostics.jsonl before exit"
    );

    let raw = fs::read_to_string(&diag_path).unwrap();
    assert!(!raw.contains('\x1b'));
    assert!(!raw.contains('\x07'));
    assert!(!raw.contains("/srv/outside/"));
    assert!(!raw.contains(sentinel));
    assert!(!raw.contains("panic.backtrace"));
    assert!(!raw.contains("stack backtrace:"));

    let records = parse_diagnostics_stream(&diag_path);
    let panic_log = records
        .iter()
        .find(|r| r.get("module").and_then(JsonValue::as_str) == Some("tracing_panic"))
        .expect("tracing_panic ERROR record must flush even under -qqq");
    assert_eq!(panic_log["level"], "ERROR");
    assert!(
        panic_log["fields"]["panic.payload"]
            .as_str()
            .is_some_and(|s| s.contains("stage1-boom") && s.contains("<external-path>"))
    );

    let metrics_rec = records
        .iter()
        .find(|r| r.get("resourceMetrics").is_some())
        .expect("Stage-1 panic hook must flush SharedManualReader metrics");
    assert!(
        metrics_rec.to_string().contains("turtles.panics_total"),
        "expected turtles.panics_total in flushed metrics: {metrics_rec}"
    );
    assert_eq!(
        sum_metric_counter(
            &records,
            "turtles.panics_total",
            Some(("os.type", os_type_label())),
        ),
        1,
        "turtles.panics_total must carry os.type={} attribute: {metrics_rec}",
        os_type_label()
    );
}

#[test]
fn telemetry_stage1_flushes_rewrite_skip_and_score_series_break_metrics_and_attrs() {
    let workspace = tempfile::tempdir().unwrap();
    let cfg = TelemetryConfig {
        workspace_root: workspace.path().to_path_buf(),
        output_dir: WorkspaceRelPath::try_from("target/turtles/rewrite-obs").unwrap(),
        deployment_env: DeploymentEnvironment::Ci,
        verbosity: Verbosity::<InfoLevel>::new(1, 0),
        enable_stderr: false,
    };

    let scoped = init_stage1_scoped(&cfg).expect("init stage1 scoped");
    let diag_path = scoped.diagnostics_path().to_path_buf();

    let rewrite_meter = scoped.meter("turtles-rewrite");
    let rewrite_metrics = RewriteMetrics::new(&rewrite_meter);

    let sample_code = r#"
const K: i32 = 1 + 2;
unsafe fn danger(x: i32) -> i32 { x + 1 }
pub fn safe_add(a: i32, b: i32) -> i32 { a + b }
"#;
    let source = SourceFile::from_text(
        WorkspaceRelPath::try_from("src/lib.rs").unwrap(),
        sample_code.to_owned(),
    )
    .expect("valid sample source");
    let rewrite_cfg = RewriteConfig::new("obs_pkg");
    let mut next_id = 1;
    let out = rewrite_file(&source, &rewrite_cfg, &mut next_id, Some(&rewrite_metrics))
        .expect("rewrite sample file");
    assert_eq!(out.skips().const_context, 1);
    assert_eq!(out.skips().unsafe_block, 1);

    let previous = rewrite_cfg.score_series_descriptor(REPORT_SCHEMA_VERSION);
    let next_registry =
        OperatorRegistry::default_v1().with_replacements(OperatorKind::BoolTrue, vec![]);
    let current = ScoreSeriesDescriptor::new(
        REPORT_SCHEMA_VERSION + 1,
        SKIP_RULE_VERSION + 1,
        true,
        &next_registry,
    );
    let series_break =
        detect_and_record_score_series_breaks(&previous, &current, Some(&rewrite_metrics))
            .expect("expected score series break");

    tracing::info!(
        target: "turtles_rewrite",
        category = "unsafe",
        skips_by_category = "const_context=1,unsafe_block=1",
        score_series_break = series_break.current_series_id.as_str(),
        score_series_break_reason = "skip_rule_changed \x1b[31m/srv/outside/secret.pem\x1b[0m",
        unrecognized_rewrite_key = "MUST_BE_DROPPED_REWRITE_ATTR",
        "rewrite skip summary flushed"
    );

    scoped.shutdown();

    let raw = fs::read_to_string(&diag_path).expect("read diagnostics.jsonl");
    assert!(!raw.contains('\x1b'));
    assert!(!raw.contains("/srv/outside/"));
    assert!(!raw.contains("MUST_BE_DROPPED_REWRITE_ATTR"));

    let records = parse_diagnostics_stream(&diag_path);
    let rewrite_log = records
        .iter()
        .find(|r| {
            r.get("message").and_then(JsonValue::as_str) == Some("rewrite skip summary flushed")
        })
        .expect("expected scrubbed turtles_rewrite log entry");
    assert_eq!(rewrite_log["fields"]["category"], "unsafe");
    assert_eq!(
        rewrite_log["fields"]["skips_by_category"],
        "const_context=1,unsafe_block=1"
    );
    assert_eq!(
        rewrite_log["fields"]["score_series_break"],
        series_break.current_series_id.as_str()
    );
    assert_eq!(
        rewrite_log["fields"]["score_series_break_reason"],
        "skip_rule_changed <external-path>"
    );
    assert!(
        rewrite_log["fields"]
            .get("unrecognized_rewrite_key")
            .is_none()
    );

    let trace_rec = records
        .iter()
        .find(|r| r.get("resourceSpans").is_some())
        .expect("expected OTLP resourceSpans record");
    let trace_text = trace_rec.to_string();
    assert!(trace_text.contains("\"rewrite.file\""));
    assert!(trace_text.contains("\"skips_by_category\""));

    let metrics_rec = records
        .iter()
        .find(|r| r.get("resourceMetrics").is_some())
        .expect("expected OTLP resourceMetrics record");
    let metrics_text = metrics_rec.to_string();
    assert!(
        metrics_text.contains("turtles.rewrite.skips_total"),
        "expected turtles.rewrite.skips_total in diagnostics.jsonl metrics: {metrics_text}"
    );
    assert!(
        metrics_text.contains("turtles.rewrite.score_series_break_total"),
        "expected turtles.rewrite.score_series_break_total in diagnostics.jsonl metrics: {metrics_text}"
    );
    assert!(metrics_text.contains("\"category\""));
    assert!(metrics_text.contains("\"const\""));
    assert!(metrics_text.contains("\"unsafe\""));
    assert!(metrics_text.contains("\"reason\""));
    assert!(metrics_text.contains("\"operator_removed\""));
    assert!(metrics_text.contains("\"skip_rule_changed\""));
    assert!(metrics_text.contains("\"schema_version_changed\""));
}

fn collect_spans_and_trace_ids(records: &[JsonValue]) -> (BTreeSet<String>, BTreeSet<String>) {
    let mut names = BTreeSet::new();
    let mut trace_ids = BTreeSet::new();
    for rec in records {
        let Some(rss) = rec.get("resourceSpans").and_then(JsonValue::as_array) else {
            continue;
        };
        for rs in rss {
            let Some(sss) = rs.get("scopeSpans").and_then(JsonValue::as_array) else {
                continue;
            };
            for ss in sss {
                let Some(spans) = ss.get("spans").and_then(JsonValue::as_array) else {
                    continue;
                };
                for span in spans {
                    if let Some(name) = span.get("name").and_then(JsonValue::as_str) {
                        names.insert(name.to_owned());
                    }
                    if let Some(tid) = span.get("traceId").and_then(JsonValue::as_str) {
                        trace_ids.insert(tid.to_owned());
                    }
                }
            }
        }
    }
    (names, trace_ids)
}

fn seed_obs_multi_crate_workspace(root: &Path) {
    fs::create_dir_all(root.join("crates/core_math/src")).unwrap();
    fs::create_dir_all(root.join("crates/app_calc/src")).unwrap();

    fs::write(
        root.join("Cargo.toml"),
        "[workspace]\nresolver = \"2\"\nmembers = [\"crates/core_math\", \"crates/app_calc\"]\n",
    )
    .unwrap();
    fs::write(
        root.join("crates/core_math/Cargo.toml"),
        "[package]\nname = \"core_math\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    )
    .unwrap();
    fs::write(
        root.join("crates/core_math/src/lib.rs"),
        r#"pub fn add_pair(a: i32, b: i32) -> i32 {
    a + b
}

pub fn is_positive(x: i32) -> bool {
    x > 0
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn add_pair_checks_sum() {
        assert_eq!(add_pair(3, 4), 7);
        assert_eq!(add_pair(10, 5), 15);
    }

    #[test]
    fn is_positive_checks_boundary() {
        assert!(is_positive(1));
        assert!(!is_positive(0));
        assert!(!is_positive(-1));
    }
}
"#,
    )
    .unwrap();

    fs::write(
        root.join("crates/app_calc/Cargo.toml"),
        "[package]\nname = \"app_calc\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\n[dependencies]\ncore_math = { path = \"../core_math\" }\n",
    )
    .unwrap();
    fs::write(
        root.join("crates/app_calc/src/lib.rs"),
        r#"pub fn combined(a: i32, b: i32) -> i32 {
    if core_math::is_positive(a) {
        core_math::add_pair(a, b)
    } else {
        b - a
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn combined_covers_both_branches() {
        assert_eq!(combined(2, 5), 7);
        assert_eq!(combined(-3, 5), 8);
        assert_eq!(combined(0, 4), 4);
    }
}
"#,
    )
    .unwrap();
}

#[test]
fn obs_pyramid_end_to_end_cold_and_warm_runs_verify_traces_metrics_heartbeats_scrubbing_and_stdout()
{
    let workspace = tempfile::tempdir().unwrap();
    seed_obs_multi_crate_workspace(workspace.path());

    let sentinel = "TURTLES_OBS_PYRAMID_SECRET_SENTINEL_424242";
    let expected_spans = [
        "cli.run",
        "exec.discover_workspace",
        "exec.prepare_scratch",
        "rewrite.file",
        "exec.inject_runtime",
        "exec.prune_loop",
        "exec.cargo_build_no_run",
        "exec.baseline_run",
        "exec.mutant_dispatch",
        "report.write_outcomes",
        "report.write_summary",
    ];
    let host_root_str = workspace.path().to_string_lossy().into_owned();

    // 1. Cold run on isolated multi-crate workspace with `-v` (full granular OTLP spans) and spoofed env vars.
    let cold_out = turtles_bin()
        .current_dir(workspace.path())
        .args(["--deployment-env", "ci", "-v", "run", "--jobs", "2"])
        .env("RUST_LOG", "trace")
        .env("OTEL_SERVICE_NAME", "SPOOFED_OBS_SERVICE")
        .env("OTEL_RESOURCE_ATTRIBUTES", "secret.key=SPOOFED_OBS_ATTR")
        .env("TURTLES_TEST_SECRET", sentinel)
        .output()
        .expect("run cold turtles");
    assert_eq!(
        cold_out.status.code(),
        Some(0),
        "cold run stderr: {}",
        String::from_utf8_lossy(&cold_out.stderr)
    );
    assert!(
        cold_out.stdout.is_empty(),
        "default turtles run must keep stdout strictly empty"
    );

    let diag_path = workspace.path().join("target/turtles/diagnostics.jsonl");
    let cold_raw = fs::read_to_string(&diag_path).expect("read cold diagnostics.jsonl");
    for forbidden in [
        "\x1b",
        "\x07",
        sentinel,
        "SPOOFED_OBS_SERVICE",
        "SPOOFED_OBS_ATTR",
        "panic.backtrace",
        "code.filepath",
        host_root_str.as_str(),
    ] {
        assert!(
            !cold_raw.contains(forbidden),
            "cold diagnostics.jsonl leaked forbidden token {forbidden:?}"
        );
    }

    let cold_records = parse_diagnostics_stream(&diag_path);
    let (cold_spans, cold_trace_ids) = collect_spans_and_trace_ids(&cold_records);
    assert_eq!(
        cold_trace_ids.len(),
        1,
        "expected exactly one trace_id across cold spans, got {cold_trace_ids:?}"
    );
    let cold_trace_id = cold_trace_ids.iter().next().unwrap();
    assert_eq!(cold_trace_id.len(), 32);
    for required in expected_spans {
        assert!(
            cold_spans.contains(required),
            "cold diagnostics missing required span {required}; saw {cold_spans:?}"
        );
    }

    let cold_hb = cold_records
        .iter()
        .rev()
        .find(|r| r.get("message").and_then(JsonValue::as_str) == Some("turtles.exec.heartbeat"))
        .expect("cold run must emit turtles.exec.heartbeat");
    assert_eq!(cold_hb["trace_id"].as_str(), Some(cold_trace_id.as_str()));
    let total_mutants = cold_hb["fields"]["total_mutants"]
        .as_u64()
        .expect("heartbeat total_mutants");
    assert!(total_mutants > 0);
    assert_eq!(cold_hb["fields"]["completed_mutants"], total_mutants);
    assert_eq!(cold_hb["fields"]["active_workers"], 0);

    assert_eq!(
        sum_metric_counter(
            &cold_records,
            "cli.invocations_total",
            Some(("command", "run")),
        ),
        1
    );
    assert!(
        histogram_sample_count(&cold_records, "turtles.rewrite.per_kloc_ms", None) >= 1,
        "cold run must record turtles.rewrite.per_kloc_ms"
    );
    let cold_disk_ratios = metric_gauge_values(&cold_records, "turtles.scratch.disk_ratio");
    assert!(
        !cold_disk_ratios.is_empty() && cold_disk_ratios.iter().all(|&r| r <= 1.0),
        "cold run scratch disk_ratio must be recorded and <= 1.0: {cold_disk_ratios:?}"
    );
    assert!(
        sum_metric_counter(&cold_records, "turtles.verdicts_total", None) >= total_mutants,
        "cold run must record turtles.verdicts_total"
    );
    let cold_active_workers = metric_gauge_values(&cold_records, "turtles.exec.active_workers");
    assert_eq!(
        cold_active_workers.last().copied(),
        Some(0.0),
        "cold run must finish with turtles.exec.active_workers == 0"
    );
    assert_eq!(
        sum_metric_counter(
            &cold_records,
            "turtles.cache.verdicts_total",
            Some(("result", "miss")),
        ),
        total_mutants
    );
    assert_eq!(
        histogram_sample_count(&cold_records, "turtles.run.warm.duration_ms", None),
        0,
        "cold run must not emit turtles.run.warm.duration_ms"
    );

    // 2. Immediate unchanged-workspace warm-cache run with `-v` (full granular cache spans).
    let warm_out = turtles_bin()
        .current_dir(workspace.path())
        .args(["--deployment-env", "ci", "-v", "run", "--jobs", "2"])
        .env("RUST_LOG", "trace")
        .env("OTEL_SERVICE_NAME", "SPOOFED_OBS_SERVICE")
        .env("OTEL_RESOURCE_ATTRIBUTES", "secret.key=SPOOFED_OBS_ATTR")
        .env("TURTLES_TEST_SECRET", sentinel)
        .output()
        .expect("run warm turtles");
    assert_eq!(
        warm_out.status.code(),
        Some(0),
        "warm run stderr: {}",
        String::from_utf8_lossy(&warm_out.stderr)
    );
    assert!(
        warm_out.stdout.is_empty(),
        "default warm turtles run must keep stdout strictly empty"
    );

    let warm_raw = fs::read_to_string(&diag_path).expect("read warm diagnostics.jsonl");
    for forbidden in [
        "\x1b",
        "\x07",
        sentinel,
        "SPOOFED_OBS_SERVICE",
        "SPOOFED_OBS_ATTR",
        "panic.backtrace",
        "code.filepath",
        host_root_str.as_str(),
    ] {
        assert!(
            !warm_raw.contains(forbidden),
            "warm diagnostics.jsonl leaked forbidden token {forbidden:?}"
        );
    }

    let warm_records = parse_diagnostics_stream(&diag_path);
    let (warm_spans, warm_trace_ids) = collect_spans_and_trace_ids(&warm_records);
    assert_eq!(
        warm_trace_ids.len(),
        1,
        "expected exactly one trace_id across warm spans, got {warm_trace_ids:?}"
    );
    let warm_trace_id = warm_trace_ids.iter().next().unwrap();
    assert_eq!(warm_trace_id.len(), 32);
    let expected_warm_spans = [
        "cli.run",
        "exec.discover_workspace",
        "cache.warm_resolve",
        "cache.lock_acquire",
        "cache.key_compute",
        "cache.lookup",
        "exec.mutant_dispatch",
        "report.write_outcomes",
        "report.write_summary",
    ];
    for required in expected_warm_spans {
        assert!(
            warm_spans.contains(required),
            "warm diagnostics missing required fast-path span {required}; saw {warm_spans:?}"
        );
    }
    for forbidden_warm_span in [
        "exec.cargo_build_no_run",
        "exec.baseline_run",
        "ipc.mutant_exec",
    ] {
        assert!(
            !warm_spans.contains(forbidden_warm_span),
            "warm fast-path diagnostics must not contain {forbidden_warm_span}; saw {warm_spans:?}"
        );
    }

    let warm_hb = warm_records
        .iter()
        .rev()
        .find(|r| r.get("message").and_then(JsonValue::as_str) == Some("turtles.exec.heartbeat"))
        .expect("warm run must emit turtles.exec.heartbeat");
    assert_eq!(warm_hb["trace_id"].as_str(), Some(warm_trace_id.as_str()));
    assert_eq!(warm_hb["fields"]["active_workers"], 0);
    assert_eq!(warm_hb["fields"]["completed_mutants"], total_mutants);
    assert_eq!(warm_hb["fields"]["cache_hits"], total_mutants);

    assert_eq!(
        sum_metric_counter(
            &warm_records,
            "turtles.cache.verdicts_total",
            Some(("result", "miss")),
        ),
        0,
        "warm run must have zero cache misses"
    );
    assert_eq!(
        sum_metric_counter(
            &warm_records,
            "turtles.cache.verdicts_total",
            Some(("result", "hit")),
        ),
        total_mutants,
        "warm run must hit verdict cache for every mutant"
    );
    assert_eq!(
        histogram_sample_count(
            &warm_records,
            "turtles.run.warm.duration_ms",
            Some(("os.type", os_type_label())),
        ),
        1,
        "warm run must record turtles.run.warm.duration_ms with os.type label"
    );
    let warm_disk_ratios = metric_gauge_values(&warm_records, "turtles.scratch.disk_ratio");
    assert!(
        !warm_disk_ratios.is_empty() && warm_disk_ratios.iter().all(|&r| r <= 1.0),
        "warm run scratch disk_ratio must be <= 1.0"
    );
    let warm_active_workers = metric_gauge_values(&warm_records, "turtles.exec.active_workers");
    assert_eq!(
        warm_active_workers.last().copied(),
        Some(0.0),
        "warm run must finish with turtles.exec.active_workers == 0"
    );

    // 3. Post-init invalid schema rejection emits config.schema.rejected_total.
    let series_path = workspace.path().join(".turtles/cache/score-series.json");
    fs::write(
        &series_path,
        r#"{"schema_version": 1, "unknown_field": true}"#,
    )
    .expect("corrupt score-series.json");
    let bad_schema_out = turtles_bin()
        .current_dir(workspace.path())
        .args(["run", "--jobs", "1"])
        .output()
        .expect("run turtles with invalid score-series schema");
    assert_eq!(bad_schema_out.status.code(), Some(1));
    assert!(bad_schema_out.stdout.is_empty());
    let bad_records = parse_diagnostics_stream(&diag_path);
    assert_eq!(
        sum_metric_counter(&bad_records, "config.schema.rejected_total", None),
        1,
        "post-init schema rejection must increment config.schema.rejected_total"
    );
}

#[test]
fn v1_02_post_init_unknown_package_emits_structured_error_log() {
    // 1. Stage-0 pre-init CLI rejections leave zero disk/diagnostics writes on both binaries.
    let empty_ws = tempfile::tempdir().unwrap();
    for use_cargo in [false, true] {
        let mut cmd = if use_cargo {
            let mut c = cargo_turtles_bin();
            c.arg("turtles");
            c
        } else {
            turtles_bin()
        };
        let out = cmd
            .current_dir(empty_ws.path())
            .args(["run", "--definitely-unknown-flag"])
            .output()
            .unwrap();
        assert_eq!(out.status.code(), Some(1));
        assert!(out.stdout.is_empty());
        assert!(!empty_ws.path().join("target").exists());
    }

    // 2. Post-init `-p nonexistent-pkg` on a real workspace emits structured single-line UTF-8
    //    ERROR record into diagnostics.jsonl + increments cli.input.rejected_total even under -q/-qq.
    let ws = tempfile::tempdir().unwrap();
    seed_obs_multi_crate_workspace(ws.path());

    for (quiet_flag, out_dir) in [
        ("-q", "target/turtles/pkg-q"),
        ("-qq", "target/turtles/pkg-qq"),
    ] {
        let out = turtles_bin()
            .current_dir(ws.path())
            .args([
                quiet_flag,
                "run",
                "-p",
                "nonexistent-pkg",
                "--output-dir",
                out_dir,
            ])
            .output()
            .unwrap();
        assert_eq!(out.status.code(), Some(1));
        assert!(out.stdout.is_empty());

        let stderr = std::str::from_utf8(&out.stderr).expect("UTF-8 stderr");
        let trimmed = stderr.trim_end_matches(['\n', '\r']);
        assert_eq!(
            trimmed.lines().count(),
            1,
            "post-init scope rejection must emit a single stderr line without duplicate tracing stderr: {trimmed:?}"
        );
        assert!(stderr.len() <= DEFAULT_MAX_DIAGNOSTIC_BYTES);
        assert!(trimmed.contains("unknown workspace package 'nonexistent-pkg'"));
        assert!(!trimmed.contains('\x1b'));

        let diag_path = ws.path().join(out_dir).join("diagnostics.jsonl");
        let raw = fs::read_to_string(&diag_path).expect("read diagnostics.jsonl");
        for line in raw.lines() {
            let _: JsonValue = serde_json::from_str(line)
                .expect("every diagnostics.jsonl line must be single-line UTF-8 JSON");
        }
        let records = parse_diagnostics_stream(&diag_path);

        let scope_err = records
            .iter()
            .find(|r| {
                r.get("module").and_then(JsonValue::as_str) == Some("turtles_exec::scope")
                    && r.get("level").and_then(JsonValue::as_str) == Some("ERROR")
            })
            .expect("expected structured ERROR log from turtles_exec::scope");
        assert_eq!(scope_err["fields"]["input_rejected_reason"], "invalid_flag");
        assert_eq!(scope_err["fields"]["package"], "nonexistent-pkg");
        assert_eq!(scope_err["fields"]["exit_code"], 1);
        assert!(
            scope_err["fields"]["error"]
                .as_str()
                .is_some_and(|s| s.contains("unknown workspace package 'nonexistent-pkg'"))
        );

        assert_eq!(
            sum_metric_counter(
                &records,
                "cli.input.rejected_total",
                Some(("reason", "invalid_flag")),
            ),
            1,
            "post-init unknown package must increment cli.input.rejected_total"
        );
    }

    // 3. Exit-4 baseline failure records scrubbed <=256-byte baseline.failure_summary in logs
    //    and keeps dynamic failure text strictly out of OTel resourceMetrics labels.
    let outside = tempfile::tempdir().unwrap();
    let ext_secret_path = outside.path().join("private.key");
    let ext_path_literal = ext_secret_path.to_string_lossy().into_owned();
    let red_ws = tempfile::tempdir().unwrap();
    fs::create_dir_all(red_ws.path().join("src")).unwrap();
    fs::write(
        red_ws.path().join("Cargo.toml"),
        "[package]\nname = \"red_obs\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    )
    .unwrap();
    fs::write(
        red_ws.path().join("src/lib.rs"),
        format!(
            r#"pub fn add(a: i32, b: i32) -> i32 {{ a + b }}
#[cfg(test)]
mod tests {{
    #[test]
    fn noisy_red_test() {{
        panic!("\x1b[31mUNIQUE_NOISY_FAIL_MARKER\x1b[0m {{}} ghp_1234567890abcdef {{}}", {ext_path_literal:?}, "🦀".repeat(70));
    }}
}}
"#
        ),
    )
    .unwrap();

    let red_out = turtles_bin()
        .current_dir(red_ws.path())
        .args(["-q", "run", "--output-dir", "target/turtles/red-obs"])
        .env("RUST_BACKTRACE", "1")
        .env("RUST_LIB_BACKTRACE", "1")
        .output()
        .unwrap();
    assert_eq!(red_out.status.code(), Some(4));
    assert!(red_out.stdout.is_empty());

    let red_diag_path = red_ws
        .path()
        .join("target/turtles/red-obs/diagnostics.jsonl");
    let red_raw = fs::read_to_string(&red_diag_path).unwrap();
    assert!(!red_raw.contains('\x1b'));
    assert!(!red_raw.contains(&ext_path_literal));
    assert!(!red_raw.contains("ghp_1234567890abcdef"));
    assert!(!red_raw.contains("stack backtrace:"));

    let red_records = parse_diagnostics_stream(&red_diag_path);
    let per_test_err = red_records
        .iter()
        .find(|r| {
            r.get("level").and_then(JsonValue::as_str) == Some("ERROR")
                && r.get("message").and_then(JsonValue::as_str) == Some("baseline test failed")
        })
        .expect("expected per-test baseline failure ERROR log");
    let summary = per_test_err["fields"]["baseline.failure_summary"]
        .as_str()
        .expect("allowlisted baseline.failure_summary field");
    assert!(summary.len() <= DEFAULT_MAX_DIAGNOSTIC_BYTES);
    assert!(summary.contains("UNIQUE_NOISY_FAIL_MARKER"));
    assert!(summary.contains("<external-path>"));
    assert!(summary.contains("<redacted>"));

    let metrics_blob: String = red_records
        .iter()
        .filter(|r| r.get("resourceMetrics").is_some())
        .map(ToString::to_string)
        .collect::<Vec<_>>()
        .join("\n");
    assert!(
        !metrics_blob.contains("baseline.failure_summary")
            && !metrics_blob.contains("UNIQUE_NOISY_FAIL_MARKER"),
        "dynamic baseline failure summary must never leak into OTel metric labels"
    );
}

#[test]
fn telemetry_version_reports_0_5_3_across_cli_and_diagnostics() {
    let workspace = tempfile::tempdir().unwrap();

    turtles_bin()
        .current_dir(workspace.path())
        .arg("--version")
        .assert()
        .success()
        .stdout(predicate::eq("turtles 0.5.3\n"))
        .stderr(predicate::str::is_empty());

    cargo_turtles_bin()
        .current_dir(workspace.path())
        .args(["turtles", "--version"])
        .assert()
        .success()
        .stdout(predicate::eq("turtles 0.5.3\n"))
        .stderr(predicate::str::is_empty());

    let out = turtles_bin()
        .current_dir(workspace.path())
        .args(["--deployment-env", "ci", "run"])
        .output()
        .expect("run turtles for diagnostics service.version check");
    assert_eq!(out.status.code(), Some(1));
    assert!(out.stdout.is_empty());

    let diag_path = workspace.path().join("target/turtles/diagnostics.jsonl");
    let records = parse_diagnostics_stream(&diag_path);
    let log_record = records
        .iter()
        .find(|r| r.get("span_name").and_then(JsonValue::as_str) == Some("cli.run"))
        .expect("NDJSON log record inside cli.run span");
    assert_eq!(log_record["service.version"], "0.5.3");

    let trace_record = records
        .iter()
        .find(|r| r.get("resourceSpans").is_some())
        .expect("OTLP/JSON resourceSpans record");
    assert!(
        trace_record.to_string().contains("\"service.version\"")
            && trace_record.to_string().contains("\"0.5.3\""),
        "resourceSpans must carry service.version 0.5.3: {trace_record}"
    );

    let metrics_record = records
        .iter()
        .find(|r| r.get("resourceMetrics").is_some())
        .expect("OTLP/JSON resourceMetrics record");
    assert!(
        metrics_record.to_string().contains("\"service.version\"")
            && metrics_record.to_string().contains("\"0.5.3\""),
        "resourceMetrics must carry service.version 0.5.3: {metrics_record}"
    );
}

#[test]
fn telemetry_operator_family_allowlist_zero_dynamic_labels_and_stage0_rejection_counter() {
    use std::sync::{Arc, Weak};
    use std::time::Duration;

    use opentelemetry_sdk::error::OTelSdkResult;
    use opentelemetry_sdk::metrics::data::{AggregatedMetrics, MetricData, ResourceMetrics};
    use opentelemetry_sdk::metrics::reader::MetricReader;
    use opentelemetry_sdk::metrics::{
        InstrumentKind, ManualReader, Pipeline, SdkMeterProvider, Temporality,
    };
    use turtles_cli::run_from_args;
    use turtles_model::{ExitCode, MAX_OPERATOR_FAMILIES, OperatorFamily};

    #[derive(Debug, Clone)]
    struct LocalManualReader(Arc<ManualReader>);
    impl LocalManualReader {
        fn new() -> Self {
            Self(Arc::new(ManualReader::builder().build()))
        }
    }
    impl MetricReader for LocalManualReader {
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

    let collect_rejected = |reader: &LocalManualReader, reason: &str| -> u64 {
        let mut rm = ResourceMetrics::default();
        reader.collect(&mut rm).unwrap();
        let mut total = 0u64;
        for scope in rm.scope_metrics() {
            for metric in scope.metrics() {
                if metric.name() == "cli.input.rejected_total"
                    && let AggregatedMetrics::U64(MetricData::Sum(sum)) = metric.data()
                {
                    for dp in sum.data_points() {
                        let matched = dp
                            .attributes()
                            .any(|kv| kv.key.as_str() == "reason" && kv.value.as_str() == reason);
                        if matched {
                            total += dp.value();
                        }
                    }
                }
            }
        }
        total
    };

    // 1. Ruling R-20261208-0001: Stage-0 pre-init operator-filter rejections record
    //    `cli.input.rejected_total` in memory via `opentelemetry::global::meter` with
    //    closed-enum reason labels and strictly zero filesystem or JSONL writes.
    let reader = LocalManualReader::new();
    let provider = SdkMeterProvider::builder()
        .with_reader(reader.clone())
        .build();
    opentelemetry::global::set_meter_provider(provider.clone());

    let ws_pre = tempfile::tempdir().unwrap();
    let mut stdout = Vec::new();
    let mut stderr = Vec::new();

    // Unknown family (clap rejection) -> reason="invalid_flag", zero writes.
    assert_eq!(
        run_from_args(
            ["turtles", "run", "--operators", "bogus_family"],
            ws_pre.path(),
            &mut stdout,
            &mut stderr,
        ),
        ExitCode::InternalOrUsageError
    );
    assert!(stdout.is_empty());
    assert_eq!(collect_rejected(&reader, "invalid_flag"), 1);

    // Conflicting --operators + --exclude-operators -> reason="invalid_flag".
    stderr.clear();
    assert_eq!(
        run_from_args(
            [
                "turtles",
                "run",
                "--operators",
                "arithmetic",
                "--exclude-operators",
                "logical",
            ],
            ws_pre.path(),
            &mut stdout,
            &mut stderr,
        ),
        ExitCode::InternalOrUsageError
    );
    assert_eq!(collect_rejected(&reader, "invalid_flag"), 2);

    // Excluding all 13 families via CLI (post-clap pre-init resolve) -> reason="invalid_flag".
    let all_13 = OperatorFamily::ALL
        .iter()
        .map(|f| f.as_str())
        .collect::<Vec<_>>()
        .join(",");
    stderr.clear();
    assert_eq!(
        run_from_args(
            ["turtles", "run", "--exclude-operators", &all_13],
            ws_pre.path(),
            &mut stdout,
            &mut stderr,
        ),
        ExitCode::InternalOrUsageError
    );
    assert_eq!(collect_rejected(&reader, "invalid_flag"), 3);

    // Over-cap repeated --operators via CLI -> reason="invalid_flag".
    let mut over_cap_args = vec!["turtles".to_owned(), "run".to_owned()];
    for _ in 0..=MAX_OPERATOR_FAMILIES {
        over_cap_args.push("--operators".to_owned());
        over_cap_args.push("arithmetic".to_owned());
    }
    stderr.clear();
    assert_eq!(
        run_from_args(over_cap_args, ws_pre.path(), &mut stdout, &mut stderr),
        ExitCode::InternalOrUsageError
    );
    assert_eq!(collect_rejected(&reader, "invalid_flag"), 4);

    // Invalid .turtles.toml operator config -> reason="invalid_config", zero writes.
    fs::write(
        ws_pre.path().join(".turtles.toml"),
        "schema_version = 1\noperators = [\"arithmetic\"]\nexclude_operators = [\"logical\"]\n",
    )
    .unwrap();
    stderr.clear();
    assert_eq!(
        run_from_args(["turtles", "run"], ws_pre.path(), &mut stdout, &mut stderr),
        ExitCode::InternalOrUsageError
    );
    assert_eq!(collect_rejected(&reader, "invalid_config"), 1);

    assert!(
        !ws_pre.path().join("target").exists(),
        "Stage-0 rejections must never create target/turtles or diagnostics.jsonl"
    );
    assert!(
        !ws_pre.path().join(".turtles").exists(),
        "Stage-0 rejections must never create .turtles"
    );
    let _ = provider.shutdown();
    opentelemetry::global::set_meter_provider(SdkMeterProvider::builder().build());

    // 2. Stage-1 real run logs allowlisted `scope.operators`, `scope.exclude_operators`,
    //    and `scope.active_operators` in structured NDJSON logs while keeping operator-family
    //    lists strictly out of OTel metric labels.
    let ws = tempfile::tempdir().unwrap();
    fs::create_dir_all(ws.path().join("src")).unwrap();
    fs::write(
        ws.path().join("Cargo.toml"),
        "[package]\nname = \"op_tel_demo\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    )
    .unwrap();
    fs::write(
        ws.path().join("src/lib.rs"),
        r#"pub fn calc(a: i32, b: i32, flag: bool) -> i32 {
    if flag { a + b } else { a - b }
}
#[cfg(test)]
mod tests {
    use super::calc;
    #[test]
    fn calc_works() {
        assert_eq!(calc(5, 2, true), 7);
        assert_eq!(calc(5, 2, false), 3);
    }
}
"#,
    )
    .unwrap();

    let out = turtles_bin()
        .current_dir(ws.path())
        .args([
            "run",
            "--operators",
            "arithmetic",
            "--output-dir",
            "target/turtles/op-tel",
        ])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(0));
    assert!(out.stdout.is_empty());

    let diag_path = ws.path().join("target/turtles/op-tel/diagnostics.jsonl");
    let records = parse_diagnostics_stream(&diag_path);
    let init_log = records
        .iter()
        .find(|r| r["fields"]["stage"] == "stage1_initialized")
        .expect("stage1_initialized log");
    assert_eq!(init_log["fields"]["scope.operators"], "arithmetic");
    assert_eq!(init_log["fields"]["scope.active_operators"], "arithmetic");

    let done_log = records
        .iter()
        .find(|r| r["fields"]["stage"] == "mutant_execution_completed")
        .expect("mutant_execution_completed log");
    assert_eq!(done_log["fields"]["scope.operators"], "arithmetic");
    assert_eq!(done_log["fields"]["scope.active_operators"], "arithmetic");

    let metrics_blob: String = records
        .iter()
        .filter(|r| r.get("resourceMetrics").is_some())
        .map(ToString::to_string)
        .collect::<Vec<_>>()
        .join("\n");
    assert!(
        !metrics_blob.contains("scope.operators")
            && !metrics_blob.contains("scope.exclude_operators")
            && !metrics_blob.contains("scope.active_operators")
            && !metrics_blob.contains("arithmetic"),
        "operator-family lists must never appear as dynamic OTel metric labels"
    );
}

#[test]
fn telemetry_v050_allowlist_scrubs_new_fields_and_records_fn_tuple_cartesian_cap_metric() {
    let workspace = tempfile::tempdir().unwrap();
    let cfg = TelemetryConfig {
        workspace_root: workspace.path().to_path_buf(),
        output_dir: WorkspaceRelPath::try_from("target/turtles/v050-obs").unwrap(),
        deployment_env: DeploymentEnvironment::Ci,
        verbosity: Verbosity::<InfoLevel>::new(1, 0),
        enable_stderr: false,
    };

    let scoped = init_stage1_scoped(&cfg).expect("init stage1 scoped");
    let diag_path = scoped.diagnostics_path().to_path_buf();
    let rewrite_metrics = RewriteMetrics::new(&scoped.meter("turtles-rewrite"));

    let mut breakdown = turtles_rewrite::SkipBreakdown::default();
    breakdown.record(turtles_model::SkipMetricCategory::FnTupleCartesianCap);
    rewrite_metrics.record_skips(&breakdown);

    tracing::info!(
        target: "turtles_cli",
        stage = "v050_contract_probe",
        const_fn_fallback_count = 1_u64,
        const_fn_restored_count = 1_u64,
        const_fn_stripped_count = 2_u64,
        const_fn_trap_caught_count = 1_u64,
        fallback_stage = "stage2_const_fn \x1b[31m/srv/outside/secret.txt\x1b[0m",
        flake_suspect_kill_ratio = 0.75_f64,
        flake_suspect_test_key = "demo::tests::suspect",
        "gate.actual_score" = 85.0_f64,
        "gate.min_score" = 80.0_f64,
        "gate.status" = "passed",
        mirrored_sibling_assets_count = 2_u64,
        not_infected = true,
        "scope.extra_sibling_assets" = "fixtures/a.bin",
        "scope.manifest_path" = "Cargo.toml",
        "scope.min_score" = 80.0_f64,
        "scope.test_targets" = "lib",
        "scope.weak_mutation_enabled" = true,
        tail_parallel_slots = 4_u64,
        "weak_mutation.enabled" = true,
        "weak_mutation.infected_count" = 3_u64,
        "weak_mutation.ipc_fallback_count" = 0_u64,
        "weak_mutation.probed_count" = 4_u64,
        "weak_mutation.short_circuited_count" = 1_u64,
        worker_tmp_confined = true,
        unlisted_v050_probe_key = "MUST_NOT_APPEAR",
        "v0.5.0 telemetry allowlist and skip metric flushed"
    );

    scoped.shutdown();

    let raw = fs::read_to_string(&diag_path).expect("read diagnostics.jsonl");
    assert!(!raw.contains('\x1b'));
    assert!(!raw.contains("/srv/outside/"));
    assert!(!raw.contains("MUST_NOT_APPEAR"));

    let records = parse_diagnostics_stream(&diag_path);
    let log = records
        .iter()
        .find(|r| r["fields"]["stage"] == "v050_contract_probe")
        .expect("v050_contract_probe log record");
    assert_eq!(
        log["fields"]["fallback_stage"],
        "stage2_const_fn <external-path>"
    );
    assert!(log["fields"].get("unlisted_v050_probe_key").is_none());
    assert_eq!(
        sum_metric_counter(
            &records,
            "turtles.rewrite.skips_total",
            Some(("category", "fn_tuple_cartesian_cap")),
        ),
        1
    );
}
