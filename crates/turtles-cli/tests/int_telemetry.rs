use std::fs;
use std::path::Path;
use std::process::Command;

use assert_cmd::Command as AssertCommand;
use clap_verbosity_flag::{InfoLevel, Verbosity};
use predicates::prelude::*;
use serde_json::Value as JsonValue;
use turtles_cli::{DeploymentEnvironment, TelemetryConfig, init_stage1_global, init_stage1_scoped};
use turtles_model::{DEFAULT_MAX_DIAGNOSTIC_BYTES, REPORT_SCHEMA_VERSION, WorkspaceRelPath};
use turtles_rewrite::{
    OperatorKind, OperatorRegistry, RewriteConfig, RewriteMetrics, SKIP_RULE_VERSION,
    ScoreSeriesDescriptor, SourceFile, detect_and_record_score_series_breaks, rewrite_file,
};

fn turtles_bin() -> AssertCommand {
    AssertCommand::new(env!("CARGO_BIN_EXE_turtles"))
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

#[test]
fn telemetry_stage0_errors_and_version_produce_zero_external_writes_and_pure_stdout() {
    let workspace = tempfile::tempdir().unwrap();

    turtles_bin()
        .current_dir(workspace.path())
        .arg("--version")
        .assert()
        .success()
        .stdout(predicate::eq("turtles 0.1.0\n"))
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
}

#[test]
fn telemetry_stage1_flushes_rewrite_skip_and_score_series_break_metrics_and_attrs() {
    let workspace = tempfile::tempdir().unwrap();
    let cfg = TelemetryConfig {
        workspace_root: workspace.path().to_path_buf(),
        output_dir: WorkspaceRelPath::try_from("target/turtles/rewrite-obs").unwrap(),
        deployment_env: DeploymentEnvironment::Ci,
        verbosity: Verbosity::<InfoLevel>::new(0, 0),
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
