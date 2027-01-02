// Vendored official Stryker `mutation-testing-report-schema` v2.0 provenance:
// - License: Apache-2.0 (Stryker Mutator / mutation-testing-elements)
// - Upstream URL: https://raw.githubusercontent.com/stryker-mutator/mutation-testing-elements/master/packages/report-schema/src/mutation-testing-report-schema.json
// - Vendored path: tests/schemas/mutation-testing-report-schema-v2.0.json
// - SHA-256: 404575e9264686dbf85c399f6531fdb489bebc3146e7e1d793b8083bc6a041ae

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Weak};
use std::time::Duration;

use opentelemetry::metrics::MeterProvider as _;
use opentelemetry_sdk::error::OTelSdkResult;
use opentelemetry_sdk::metrics::data::{AggregatedMetrics, MetricData, ResourceMetrics};
use opentelemetry_sdk::metrics::reader::MetricReader;
use opentelemetry_sdk::metrics::{
    InstrumentKind, ManualReader, Pipeline, SdkMeterProvider, Temporality,
};
use serde_json::Value as JsonValue;
#[cfg(unix)]
use turtles_model::PathContainmentError;
use turtles_model::{
    BaselineSummary, CanonicalTestKey, DEFAULT_SCORE_FORMULA, DryRunPreview, ExcludeFilePattern,
    ExcludeRegexPattern, ExcludedTargetsSummary, ExecutionMode, ExitCode, Fingerprint,
    MAX_SOURCE_FILE_BYTES, MutantId, OUTCOME_SCHEMA_VERSION, OperatorFamily, OutcomeRecord,
    OutcomeSink, PreviewCandidateMutant, PreviewExcludedSite, PreviewExclusionReason,
    REPORT_SCHEMA_VERSION, Rfc3339Utc, RunReport, RunScope, SCORE_SERIES_SCHEMA_VERSION,
    ScoreSeriesBreak, ScoreSeriesBreakReason, ScoreSeriesSnapshot, ShardSpec, SkipCategory,
    SkipsByCategory, TestFilterPattern, UserExclusionSummary, Verdict, VerdictSummary,
    WorkspaceRelPath,
};
use turtles_report::{
    CARGO_MUTANTS_COMPAT_VERSION, CargoMutantsOutcomeSummary, ExternalCargoMutantsOutcome,
    MUTATION_TESTING_SCHEMA_V2_VERSION, ReportError, ReportMetrics, StreamingOutcomesWriter,
    V2MutantStatus, build_cargo_mutants_diff, build_v2_report, compare_cargo_mutants_parity,
    parse_cargo_mutants_outcomes_json, read_optional_prior_report_metadata,
    read_optional_score_series_snapshot, read_outcomes_jsonl, render_human_preview,
    render_human_report, render_json_preview, render_json_report, write_cargo_mutants_diff_atomic,
    write_score_series_snapshot_atomic, write_v2_export_atomic,
};

#[derive(Debug, Clone)]
struct TestManualReader(Arc<ManualReader>);

impl TestManualReader {
    fn new() -> Self {
        Self(Arc::new(ManualReader::builder().build()))
    }
}

impl MetricReader for TestManualReader {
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

fn new_metrics() -> (SdkMeterProvider, TestManualReader, ReportMetrics) {
    let reader = TestManualReader::new();
    let provider = SdkMeterProvider::builder()
        .with_reader(reader.clone())
        .build();
    let meter = provider.meter("turtles-report");
    let metrics = ReportMetrics::new(&meter);
    (provider, reader, metrics)
}

fn counter_value_for_attr(
    reader: &TestManualReader,
    metric_name: &str,
    attr_key: &str,
    attr_val: &str,
) -> u64 {
    let mut rm = ResourceMetrics::default();
    reader.collect(&mut rm).unwrap();
    let mut total = 0u64;
    for scope in rm.scope_metrics() {
        for metric in scope.metrics() {
            if metric.name() == metric_name
                && let AggregatedMetrics::U64(MetricData::Sum(sum)) = metric.data()
            {
                for dp in sum.data_points() {
                    if dp
                        .attributes()
                        .any(|kv| kv.key.as_str() == attr_key && kv.value.as_str() == attr_val)
                    {
                        total += dp.value();
                    }
                }
            }
        }
    }
    total
}

fn vendored_v2_schema_path() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../tests/schemas/mutation-testing-report-schema-v2.0.json")
}

fn load_vendored_v2_validator() -> jsonschema::Validator {
    let raw = fs::read_to_string(vendored_v2_schema_path()).expect("read vendored v2.0 schema");
    let schema_json: JsonValue = serde_json::from_str(&raw).expect("parse vendored v2.0 schema");
    jsonschema::validator_for(&schema_json).expect("compile vendored v2.0 schema offline")
}

fn collect_refs<'a>(val: &'a JsonValue, out: &mut Vec<&'a str>) {
    match val {
        JsonValue::Object(map) => {
            if let Some(r) = map.get("$ref").and_then(JsonValue::as_str) {
                out.push(r);
            }
            for child in map.values() {
                collect_refs(child, out);
            }
        }
        JsonValue::Array(items) => {
            for item in items {
                collect_refs(item, out);
            }
        }
        _ => {}
    }
}

fn rel(raw: &str) -> WorkspaceRelPath {
    WorkspaceRelPath::try_from(raw).unwrap()
}

fn fp(seed: u8) -> Fingerprint {
    let ch = char::from(b'a' + (seed % 6));
    Fingerprint::try_from(ch.to_string().repeat(64)).unwrap()
}

fn sample_report() -> RunReport {
    RunReport {
        schema_version: REPORT_SCHEMA_VERSION,
        generated_at: Rfc3339Utc::try_from("2026-12-04T08:00:00Z").unwrap(),
        execution_mode: ExecutionMode::SingleBuildSchemata,
        exit_code: ExitCode::MissedMutant,
        baseline: BaselineSummary {
            ready: true,
            passed: true,
            tests_total: 3,
            failed_tests: vec![],
            excluded_flaky_tests: vec![],
            duration_ms: 20,
        },
        scope: RunScope {
            mode: ExecutionMode::SingleBuildSchemata,
            shard: None,
            shard_viable_total: None,
            shard_set_digest: None,
            packages: vec!["demo".to_owned()],
            test_packages: vec![],
            test_workspace: false,
            features: vec![],
            all_features: false,
            no_default_features: false,
            files: vec![],
            exclude_files: vec![],
            include_re: vec![],
            exclude_re: vec![],
            test_filters: vec![],
            exclude_tests: vec![],
            operators: vec![],
            exclude_operators: vec![],
            diff_scoped: false,
            test_targets: vec![],
            test_lib: false,
            manifest_path: None,
            weak_mutation_enabled: true,
            min_score: None,
            timeout_as_caught: false,
            extra_sibling_assets: vec![],
        },
        verdicts: VerdictSummary {
            caught: 2,
            missed: 1,
            no_coverage: 1,
            timeout: 1,
            unviable: 1,
            equivalent: 1,
            declined: 1,
        },
        total: 8,
        score_formula: DEFAULT_SCORE_FORMULA.to_owned(),
        mutation_score: Some(40.0),
        killed_including_timeout: Some(60.0),
        caught_over_tested: Some(200.0 / 3.0),
        skips_by_category: SkipsByCategory::default(),
        excluded_targets: ExcludedTargetsSummary::default(),
        user_exclusions: UserExclusionSummary::default(),
        score_series_break: Some(ScoreSeriesBreak {
            previous_series_id: fp(0),
            current_series_id: fp(1),
            reasons: vec![ScoreSeriesBreakReason::SkipRuleChanged],
        }),
        declined_reason: Some("budget limit".to_owned()),
        equivalent_ids: vec![fp(5)],
        operator_set_digest: Some(fp(2)),
        skip_rule_version: Some(7),
        const_fallback: turtles_model::ConstFallbackSummary::default(),
        weak_mutation: turtles_model::WeakMutationSummary::default(),
        verification_gate: None,
    }
}

#[allow(clippy::too_many_arguments)]
fn outcome(
    id: Option<u32>,
    seed: u8,
    file: &str,
    line: u32,
    op: &str,
    rep: &str,
    verdict: Verdict,
    reason: Option<&str>,
) -> OutcomeRecord {
    OutcomeRecord {
        schema_version: OUTCOME_SCHEMA_VERSION,
        mutant_id: id.map(|n| MutantId::try_from(n).unwrap()),
        fingerprint: fp(seed),
        cache_key: None,
        file: rel(file),
        line,
        column: Some(5),
        end_line: Some(line),
        end_column: Some(12),
        operator: op.to_owned(),
        replacement: rep.to_owned(),
        verdict,
        duration_ms: if verdict == Verdict::NoCoverage { 0 } else { 7 },
        killing_test: (verdict == Verdict::Caught)
            .then(|| CanonicalTestKey::try_from("demo::tests::adds").unwrap()),
        reaching_tests: if verdict == Verdict::NoCoverage {
            vec![]
        } else {
            vec![CanonicalTestKey::try_from("demo::tests::adds").unwrap()]
        },
        cached: false,
        status_reason: reason.map(str::to_owned),
        source_snippet: Some(format!("a {op} b")),
        enclosing_item_path: Some(format!("item_{seed}")),
        execution_mode: ExecutionMode::SingleBuildSchemata,
        not_infected: false,
    }
}

#[test]
fn vendored_official_v2_schema_is_self_contained_and_matches_pinned_provenance() {
    let raw = fs::read_to_string(vendored_v2_schema_path()).expect("read vendored schema");
    let schema_json: JsonValue = serde_json::from_str(&raw).expect("parse vendored schema");

    // Verify zero remote http:// or https:// $ref URLs exist anywhere in the schema.
    let mut refs = Vec::new();
    collect_refs(&schema_json, &mut refs);
    assert!(
        !refs.is_empty(),
        "official Stryker v2.0 schema must contain internal #/definitions/$ref pointers"
    );
    for r in &refs {
        assert!(
            r.starts_with('#') && !r.contains("http://") && !r.contains("https://"),
            "vendored schema must not contain remote $ref URL: {r}"
        );
    }

    // Confirm compilation works 100% offline.
    let validator = load_vendored_v2_validator();
    assert!(!validator.is_valid(&serde_json::json!({})));
}

#[test]
fn v2_exporter_validates_all_seven_verdicts_against_official_schema_live_and_offline() {
    let ws = tempfile::tempdir().unwrap();
    fs::create_dir_all(ws.path().join("src")).unwrap();
    let src_text = "pub fn add(a: i32, b: i32) -> i32 {\n    a + b\n}\n";
    fs::write(ws.path().join("src/lib.rs"), src_text).unwrap();

    let (_provider, reader, metrics) = new_metrics();
    let report = sample_report();
    let outcomes = vec![
        outcome(Some(1), 0, "src/lib.rs", 2, "+", "-", Verdict::Caught, None),
        outcome(Some(2), 1, "src/lib.rs", 2, "+", "*", Verdict::Missed, None),
        outcome(
            Some(3),
            2,
            "src/lib.rs",
            3,
            "==",
            "!=",
            Verdict::NoCoverage,
            None,
        ),
        outcome(
            Some(4),
            3,
            "src/lib.rs",
            4,
            "<",
            "<=",
            Verdict::Timeout,
            None,
        ),
        outcome(
            Some(5),
            4,
            "src/lib.rs",
            5,
            "-",
            "+",
            Verdict::Unviable,
            None,
        ),
        outcome(
            None,
            5,
            "src/lib.rs",
            6,
            "&&",
            "||",
            Verdict::Equivalent,
            Some("idempotent guard"),
        ),
        outcome(
            None,
            6,
            "src/lib.rs",
            7,
            "true",
            "false",
            Verdict::Declined,
            Some("budget limit"),
        ),
    ];

    let validator = load_vendored_v2_validator();

    // 1. Live mode (workspace_root = Some): embeds confined source + validates strictly.
    let live = build_v2_report(&report, &outcomes, Some(ws.path()), Some(&metrics)).unwrap();
    assert_eq!(live.schema_version, MUTATION_TESTING_SCHEMA_V2_VERSION);
    assert_eq!(live.config.turtles_report_schema_version, 4);
    assert_eq!(live.files["src/lib.rs"].source, src_text);
    assert_eq!(live.files["src/lib.rs"].mutants.len(), 7);
    let statuses: Vec<V2MutantStatus> = live.files["src/lib.rs"]
        .mutants
        .iter()
        .map(|m| m.status)
        .collect();
    assert_eq!(
        statuses,
        vec![
            V2MutantStatus::Killed,
            V2MutantStatus::Survived,
            V2MutantStatus::NoCoverage,
            V2MutantStatus::Timeout,
            V2MutantStatus::CompileError,
            V2MutantStatus::Ignored,
            V2MutantStatus::Pending,
        ]
    );

    let live_value = serde_json::to_value(&live).unwrap();
    if let Err(err) = validator.validate(&live_value) {
        panic!("live v2.0 export failed official Stryker schema validation: {err}");
    }

    let out_rel = rel("out/report-v2.json");
    write_v2_export_atomic(ws.path(), &out_rel, &live).unwrap();
    let persisted_val: JsonValue =
        serde_json::from_str(&fs::read_to_string(ws.path().join("out/report-v2.json")).unwrap())
            .unwrap();
    assert!(validator.is_valid(&persisted_val));

    // 2. Offline merge mode (workspace_root = None): emits "" source and still validates cleanly.
    let offline = build_v2_report(&report, &outcomes, None, Some(&metrics)).unwrap();
    assert_eq!(offline.files["src/lib.rs"].source, "");
    let offline_value = serde_json::to_value(&offline).unwrap();
    assert!(validator.is_valid(&offline_value));
    assert_eq!(
        counter_value_for_attr(
            &reader,
            "report.schema_validation.error_total",
            "artifact",
            "report.json"
        ),
        0
    );
    assert_eq!(
        counter_value_for_attr(
            &reader,
            "report.schema_validation.error_total",
            "artifact",
            "outcomes.jsonl"
        ),
        0
    );
}

#[test]
fn v2_exporter_enforces_source_containment_symlink_and_4mib_cap_traps() {
    let ws = tempfile::tempdir().unwrap();
    fs::create_dir_all(ws.path().join("src")).unwrap();

    let (_provider, _reader, metrics) = new_metrics();
    let report = sample_report();

    // 1. Oversized source (> 4 MiB) fails closed via InputTooLarge.
    fs::write(
        ws.path().join("src/huge.rs"),
        vec![b'x'; MAX_SOURCE_FILE_BYTES + 1],
    )
    .unwrap();
    let huge_outcome = outcome(
        Some(1),
        0,
        "src/huge.rs",
        1,
        "+",
        "-",
        Verdict::Caught,
        None,
    );
    assert!(matches!(
        build_v2_report(&report, &[huge_outcome], Some(ws.path()), Some(&metrics)),
        Err(ReportError::InputTooLarge { limit_bytes }) if limit_bytes == MAX_SOURCE_FILE_BYTES
    ));

    // 2. Unix symlink source file and symlink parent directory traps fail closed and record metrics.
    #[cfg(unix)]
    {
        use std::os::unix::fs::symlink;

        let outside = tempfile::tempdir().unwrap();
        let secret = outside.path().join("secret.rs");
        fs::write(&secret, "pub const SECRET: &str = \"do-not-read\";\n").unwrap();

        symlink(&secret, ws.path().join("src/linked.rs")).unwrap();
        let sym_file_outcome = outcome(
            Some(2),
            1,
            "src/linked.rs",
            1,
            "+",
            "-",
            Verdict::Caught,
            None,
        );
        assert!(matches!(
            build_v2_report(
                &report,
                &[sym_file_outcome],
                Some(ws.path()),
                Some(&metrics)
            ),
            Err(ReportError::PathContainment(
                PathContainmentError::SymlinkDetected { .. }
            ))
        ));

        symlink(outside.path(), ws.path().join("linked_dir")).unwrap();
        let sym_dir_outcome = outcome(
            Some(3),
            2,
            "linked_dir/secret.rs",
            1,
            "+",
            "-",
            Verdict::Caught,
            None,
        );
        assert!(matches!(
            build_v2_report(&report, &[sym_dir_outcome], Some(ws.path()), Some(&metrics)),
            Err(ReportError::PathContainment(
                PathContainmentError::SymlinkDetected { .. }
            ))
        ));

        assert_eq!(
            counter_value_for_attr(
                &_reader,
                "storage.confinement.rejected_total",
                "artifact",
                "export_v2_source"
            ),
            2
        );
    }
}

#[test]
fn cargo_mutants_diff_adapter_synthetic_parity_and_false_caught_metric_recording() {
    let ws = tempfile::tempdir().unwrap();
    let (_provider, reader, metrics) = new_metrics();
    let report = sample_report();
    let outcomes = vec![
        outcome(Some(1), 0, "src/lib.rs", 2, "+", "-", Verdict::Caught, None),
        outcome(Some(2), 1, "src/lib.rs", 3, "+", "*", Verdict::Caught, None),
        outcome(
            Some(3),
            2,
            "src/lib.rs",
            4,
            "==",
            "!=",
            Verdict::Missed,
            None,
        ),
        outcome(
            Some(4),
            3,
            "src/lib.rs",
            5,
            "<",
            "<=",
            Verdict::NoCoverage,
            None,
        ),
        outcome(
            Some(5),
            4,
            "src/lib.rs",
            6,
            "-",
            "+",
            Verdict::Unviable,
            None,
        ),
    ];

    let diff = build_cargo_mutants_diff(&report, &outcomes).unwrap();
    assert_eq!(
        diff.cargo_mutants_compat_version,
        CARGO_MUTANTS_COMPAT_VERSION
    );
    assert_eq!(diff.caught_count, 2);
    assert_eq!(diff.missed_count, 2); // Missed + NoCoverage both map to MissedMutant
    assert_eq!(diff.unviable_count, 1);
    assert_eq!(diff.native_metadata.no_coverage_count, 1);

    let out_rel = rel("out/cm-diff.json");
    write_cargo_mutants_diff_atomic(ws.path(), &out_rel, &diff).unwrap();
    assert!(ws.path().join("out/cm-diff.json").is_file());

    // Healthy synthetic cargo-mutants 27.1.0 reference outcomes.
    let healthy_cm_json = serde_json::json!({
        "outcomes": [
            { "scenario": "Baseline", "summary": "Success" },
            {
                "scenario": { "Mutant": {
                    "package": "demo", "file": "src/lib.rs",
                    "span": { "start": { "line": 2, "column": 5 }, "end": { "line": 2, "column": 6 } },
                    "replacement": "-", "genre": "BinaryOperator"
                }},
                "summary": "CaughtMutant"
            },
            {
                "scenario": { "Mutant": {
                    "package": "demo", "file": "src/lib.rs",
                    "span": { "start": { "line": 4, "column": 5 }, "end": { "line": 4, "column": 7 } },
                    "replacement": "!=", "genre": "BinaryOperator"
                }},
                "summary": "MissedMutant"
            }
        ]
    });
    let parsed =
        parse_cargo_mutants_outcomes_json(serde_json::to_vec(&healthy_cm_json).unwrap().as_slice())
            .unwrap();
    let healthy = compare_cargo_mutants_parity(&diff, &parsed, "synthetic-healthy", Some(&metrics));
    assert!(healthy.is_healthy());
    assert_eq!(healthy.false_caught_count, 0);
    assert!(!healthy.unviable_exceeds_caught);
    assert_eq!(healthy.matched_sites, 2);
    assert_eq!(
        counter_value_for_attr(
            &reader,
            "turtles.parity.false_caught_total",
            "exporter",
            "cargo_mutants_diff"
        ),
        0
    );

    // Non-zero false_caught triggers turtles.parity.false_caught_total{exporter="cargo_mutants_diff"}.
    let false_ref = vec![ExternalCargoMutantsOutcome {
        package: "demo".to_owned(),
        file: "src/lib.rs".to_owned(),
        line: 2,
        column: 5,
        end_line: None,
        function_start_line: None,
        replacement: "-".to_owned(),
        genre: Some("BinaryOperator".to_owned()),
        summary: CargoMutantsOutcomeSummary::MissedMutant,
    }];
    let unhealthy =
        compare_cargo_mutants_parity(&diff, &false_ref, "synthetic-false-caught", Some(&metrics));
    assert!(!unhealthy.is_healthy());
    assert_eq!(unhealthy.false_caught_count, 1);
    assert_eq!(
        counter_value_for_attr(
            &reader,
            "turtles.parity.false_caught_total",
            "exporter",
            "cargo_mutants_diff"
        ),
        1
    );
}

#[test]
fn streaming_sink_renderers_and_score_series_metadata_round_trip() {
    let ws = tempfile::tempdir().unwrap();
    let report = sample_report();
    let rec = outcome(Some(1), 0, "src/lib.rs", 2, "+", "-", Verdict::Missed, None);

    // Human renderer: pipe-safe, zero ANSI/OSC.
    let human = render_human_report(&report, std::slice::from_ref(&rec));
    assert!(!human.contains('\x1b'));
    assert!(!human.contains('\x07'));
    assert!(human.contains("[missed] src/lib.rs:2 + -> -"));
    let json = render_json_report(&report).unwrap();
    assert!(json.contains("\"schema_version\": 4"));
    assert!(json.contains("\"total\": 8"));
    assert!(json.contains("\"score_formula\": \"caught / viable\""));
    assert!(json.contains("\"mutation_score\": 40.0"));
    assert!(json.contains("\"killed_including_timeout\": 60.0"));

    // StreamingOutcomesWriter flushes immediately and persists atomically.
    let out_rel = rel("target/turtles/outcomes.jsonl");
    let mut writer = StreamingOutcomesWriter::open(ws.path(), &out_rel).unwrap();
    writer.record_outcome(&rec).unwrap();
    writer.flush().unwrap();
    let persisted = writer.finish().unwrap();
    assert_eq!(
        read_outcomes_jsonl(fs::File::open(persisted).unwrap()).unwrap(),
        vec![OutcomeRecord {
            reaching_tests: Vec::new(),
            ..rec
        }]
    );

    // Cache score-series snapshot + prior report.json metadata round-trip.
    let cache_dir = rel(".turtles/cache");
    let snap = ScoreSeriesSnapshot {
        schema_version: SCORE_SERIES_SCHEMA_VERSION,
        report_schema_version: REPORT_SCHEMA_VERSION,
        skip_rule_version: 1,
        allow_unsafe: true,
        operator_pairs: BTreeSet::from([("+".to_owned(), "-".to_owned())]),
        series_id: fp(3),
    };
    write_score_series_snapshot_atomic(ws.path(), &cache_dir, &snap).unwrap();
    assert_eq!(
        read_optional_score_series_snapshot(ws.path(), &cache_dir).unwrap(),
        Some(snap)
    );

    fs::create_dir_all(ws.path().join("target/turtles")).unwrap();
    fs::write(
        ws.path().join("target/turtles/report.json"),
        report.to_json_pretty().unwrap(),
    )
    .unwrap();
    let prior = read_optional_prior_report_metadata(ws.path(), &rel("target/turtles"))
        .unwrap()
        .expect("prior report metadata");
    assert_eq!(prior.report_schema_version, REPORT_SCHEMA_VERSION);
    assert_eq!(prior.score_series_break, report.score_series_break);
}

#[test]
fn scoped_report_renders_files_and_exports_valid_stryker_v2_schema() {
    let ws = tempfile::tempdir().unwrap();
    fs::create_dir_all(ws.path().join("crates/alpha/src")).unwrap();
    let src = "pub fn add(a: i32, b: i32) -> i32 {\n    a + b\n}\n";
    fs::write(ws.path().join("crates/alpha/src/math.rs"), src).unwrap();

    let (_provider, _reader, metrics) = new_metrics();
    let mut scoped_report = sample_report();
    scoped_report.scope.packages = vec!["alpha".to_owned()];
    scoped_report.scope.files = vec![rel("crates/alpha/src/math.rs")];

    let rec = outcome(
        Some(1),
        0,
        "crates/alpha/src/math.rs",
        2,
        "+",
        "-",
        Verdict::Caught,
        None,
    );

    let human = render_human_report(&scoped_report, std::slice::from_ref(&rec));
    assert!(human.contains("packages=[alpha]"));
    assert!(human.contains("files=[crates/alpha/src/math.rs]"));

    let v2 = build_v2_report(
        &scoped_report,
        std::slice::from_ref(&rec),
        Some(ws.path()),
        Some(&metrics),
    )
    .unwrap();
    let validator = load_vendored_v2_validator();
    let v2_val = serde_json::to_value(&v2).unwrap();
    if let Err(err) = validator.validate(&v2_val) {
        panic!("scoped v2.0 export failed official Stryker schema validation: {err}");
    }
    assert!(v2.files.contains_key("crates/alpha/src/math.rs"));
}

#[test]
fn preview_renderers_and_report_schema_validate_offline() {
    let mut report = sample_report();
    report.scope.features = vec!["alpha".to_owned(), "beta".to_owned()];
    report.scope.all_features = true;
    report.scope.no_default_features = true;
    report.scope.exclude_files = vec![ExcludeFilePattern::try_from("src/gen/**").unwrap()];
    report.scope.exclude_re = vec![ExcludeRegexPattern::try_from("^demo::legacy_").unwrap()];
    report.scope.test_filters = vec![TestFilterPattern::try_from("math::").unwrap()];
    report.scope.exclude_tests = vec![TestFilterPattern::try_from("slow").unwrap()];
    report.user_exclusions = UserExclusionSummary {
        files_excluded: 1,
        file_sites_excluded: 3,
        include_re_sites_excluded: 0,
        regex_sites_excluded: 2,
    };

    let human_report = render_human_report(&report, &[]);
    assert!(!human_report.contains('\x1b'));
    assert!(!human_report.contains('\x07'));
    assert!(human_report.contains("features=[alpha, beta]"));
    assert!(human_report.contains("all_features=true"));
    assert!(human_report.contains("no_default_features=true"));
    assert!(human_report.contains("exclude_files=[src/gen/**]"));
    assert!(human_report.contains("exclude_re=[^demo::legacy_]"));
    assert!(human_report.contains("test_filters=[math::]"));
    assert!(human_report.contains("exclude_tests=[slow]"));
    assert!(human_report.contains("user_exclusions: files=1 file_sites=3 regex_sites=2"));

    let json_report = render_json_report(&report).unwrap();
    let parsed_report = RunReport::from_json_reader(json_report.as_bytes()).unwrap();
    assert_eq!(parsed_report, report);

    let preview = DryRunPreview {
        schema_version: REPORT_SCHEMA_VERSION,
        scope: RunScope {
            mode: ExecutionMode::SingleBuildSchemata,
            shard: Some(ShardSpec::new(1, 2).unwrap()),
            shard_viable_total: None,
            shard_set_digest: None,
            packages: vec!["demo\x1b[31m".to_owned()],
            test_packages: vec![],
            test_workspace: false,
            features: report.scope.features.clone(),
            all_features: report.scope.all_features,
            no_default_features: report.scope.no_default_features,
            files: vec![rel("src/lib.rs")],
            exclude_files: report.scope.exclude_files.clone(),
            include_re: report.scope.include_re.clone(),
            exclude_re: report.scope.exclude_re.clone(),
            test_filters: report.scope.test_filters.clone(),
            exclude_tests: report.scope.exclude_tests.clone(),
            operators: report.scope.operators.clone(),
            exclude_operators: report.scope.exclude_operators.clone(),
            diff_scoped: false,
            test_targets: vec![],
            test_lib: false,
            manifest_path: None,
            weak_mutation_enabled: true,
            min_score: None,
            timeout_as_caught: false,
            extra_sibling_assets: vec![],
        },
        in_scope_files: vec![rel("src/lib.rs")],
        excluded_files: vec![rel("src/gen/auto.rs")],
        excluded_sites: vec![PreviewExcludedSite {
            package: "demo".to_owned(),
            file: rel("src/lib.rs"),
            line: 9,
            column: 5,
            enclosing_item_path: "legacy_fn".to_owned(),
            operator: "+".to_owned(),
            replacement: "-".to_owned(),
            fingerprint: fp(1),
            reason: PreviewExclusionReason::ExcludeRe,
        }],
        candidate_mutants: vec![PreviewCandidateMutant {
            package: "demo".to_owned(),
            file: rel("src/lib.rs"),
            line: 3,
            column: 5,
            end_line: 3,
            end_column: 10,
            enclosing_item_path: "add".to_owned(),
            operator_family: OperatorFamily::Arithmetic,
            operator: "+".to_owned(),
            replacement: "-".to_owned(),
            source_snippet: "a + b".to_owned(),
            fingerprint: fp(2),
        }],
        skips_by_category: SkipsByCategory::default(),
        skips_by_file: BTreeMap::new(),
        excluded_targets: ExcludedTargetsSummary::default(),
        user_exclusions: report.user_exclusions,
        would_decline: true,
        declined_reason: Some("candidate mutant count 1 exceeds max_mutants 0".to_owned()),
    };

    let human_preview = render_human_preview(&preview);
    assert!(!human_preview.contains('\x1b'));
    assert!(!human_preview.contains('\x07'));
    assert!(
        human_preview.contains("turtles mutation preview (schema v4, mode: single_build_schemata)")
    );
    assert!(human_preview.contains("features=[alpha, beta]"));
    assert!(human_preview.contains("all_features=true"));
    assert!(human_preview.contains("no_default_features=true"));
    assert!(human_preview.contains("files: in_scope=1 excluded=1"));
    assert!(human_preview.contains("mutants: candidates=1 excluded_sites=1"));
    assert!(human_preview.contains("would_decline: true"));
    assert!(human_preview.contains("in_scope_files:\n  src/lib.rs\n"));
    assert!(human_preview.contains("excluded_files:\n  src/gen/auto.rs\n"));
    assert!(human_preview.contains("[exclude_re] src/lib.rs:9:5 legacy_fn + -> -"));
    assert!(human_preview.contains("  src/lib.rs:3:5 add + -> -"));

    let json_preview = render_json_preview(&preview).unwrap();
    assert!(json_preview.ends_with('\n'));
    assert!(json_preview.contains("\"source_snippet\": \"a + b\""));
    let reparsed_preview = DryRunPreview::from_json_reader(json_preview.as_bytes()).unwrap();
    assert_eq!(reparsed_preview, preview);

    let mut invalid_preview = preview;
    invalid_preview.schema_version = 99;
    assert!(matches!(
        render_json_preview(&invalid_preview),
        Err(ReportError::Schema(_))
    ));
}

#[test]
fn renders_and_validates_test_scope_and_per_file_skips_in_human_and_json() {
    let mut report = sample_report();
    report.scope.packages = vec!["core".to_owned()];
    report.scope.test_packages = vec!["consumer".to_owned(), "integration".to_owned()];
    report.scope.test_workspace = false;

    let human_report = render_human_report(&report, &[]);
    assert!(human_report.contains(
        "scope: packages=[core] diff_scoped=false test_packages=[consumer, integration]"
    ));
    assert!(!human_report.contains("test_workspace=true"));

    let mut ws_report = report.clone();
    ws_report.scope.test_packages.clear();
    ws_report.scope.test_workspace = true;
    let human_ws_report = render_human_report(&ws_report, &[]);
    assert!(
        human_ws_report.contains("scope: packages=[core] diff_scoped=false test_workspace=true")
    );
    assert!(!human_ws_report.contains("test_packages=["));

    let json_report = render_json_report(&report).unwrap();
    let parsed_report = RunReport::from_json_reader(json_report.as_bytes()).unwrap();
    assert_eq!(parsed_report, report);
    let parsed_ws_report =
        RunReport::from_json_reader(render_json_report(&ws_report).unwrap().as_bytes()).unwrap();
    assert_eq!(parsed_ws_report, ws_report);

    let file_a = rel("crates/core/src/lib.rs");
    let file_b = rel("crates/core/src/math.rs");
    let mut skips_a = SkipsByCategory::default();
    skips_a.add_count(SkipCategory::UnsafeBlock, 2);
    let mut skips_b = SkipsByCategory::default();
    skips_b.add_count(SkipCategory::ConstContext, 1);
    let mut total_skips = SkipsByCategory::default();
    total_skips.merge(&skips_a);
    total_skips.merge(&skips_b);

    let mut skips_by_file = BTreeMap::new();
    skips_by_file.insert(file_a.clone(), skips_a);
    skips_by_file.insert(file_b.clone(), skips_b);

    let preview = DryRunPreview {
        schema_version: REPORT_SCHEMA_VERSION,
        scope: RunScope {
            mode: ExecutionMode::SingleBuildSchemata,
            shard: None,
            shard_viable_total: None,
            shard_set_digest: None,
            packages: vec!["core".to_owned()],
            test_packages: vec!["consumer".to_owned()],
            test_workspace: false,
            features: vec![],
            all_features: false,
            no_default_features: false,
            files: vec![],
            exclude_files: vec![],
            include_re: vec![],
            exclude_re: vec![],
            test_filters: vec![],
            exclude_tests: vec![],
            operators: vec![],
            exclude_operators: vec![],
            diff_scoped: true,
            test_targets: vec![],
            test_lib: false,
            manifest_path: None,
            weak_mutation_enabled: true,
            min_score: None,
            timeout_as_caught: false,
            extra_sibling_assets: vec![],
        },
        in_scope_files: vec![file_a.clone(), file_b.clone()],
        excluded_files: vec![],
        excluded_sites: vec![],
        candidate_mutants: vec![],
        skips_by_category: total_skips,
        skips_by_file,
        excluded_targets: ExcludedTargetsSummary::default(),
        user_exclusions: UserExclusionSummary::default(),
        would_decline: false,
        declined_reason: None,
    };

    let human_preview = render_human_preview(&preview);
    assert!(
        human_preview.contains("scope: packages=[core] diff_scoped=true test_packages=[consumer]")
    );
    assert!(
        human_preview
            .contains("in_scope_files:\n  crates/core/src/lib.rs\n  crates/core/src/math.rs\n")
    );
    assert!(human_preview.contains("skips_by_file:\n"));
    assert!(human_preview.contains("  crates/core/src/lib.rs: total=2 (const_context=0, array_length=0, pattern=0, match_guard=0, unsafe_block=2, macro_invocation=0, non_switchable_operator=0, disjoint_bitflag=0, inactive_cfg=0, fn_value_excluded=0, non_default_return=0)\n"));
    assert!(human_preview.contains("  crates/core/src/math.rs: total=1 (const_context=1, array_length=0, pattern=0, match_guard=0, unsafe_block=0, macro_invocation=0, non_switchable_operator=0, disjoint_bitflag=0, inactive_cfg=0, fn_value_excluded=0, non_default_return=0)\n"));

    let mut ws_preview = preview.clone();
    ws_preview.scope.test_packages.clear();
    ws_preview.scope.test_workspace = true;
    assert!(render_human_preview(&ws_preview).contains("test_workspace=true"));

    let json_preview = render_json_preview(&preview).unwrap();
    assert!(json_preview.contains("\"test_packages\""));
    assert!(json_preview.contains("\"skips_by_file\""));
    let reparsed = DryRunPreview::from_json_reader(json_preview.as_bytes()).unwrap();
    assert_eq!(reparsed, preview);
}

#[test]
fn operator_family_render_json_and_stryker_export_compatibility() {
    let ws = tempfile::tempdir().unwrap();
    fs::create_dir_all(ws.path().join("src")).unwrap();
    fs::write(
        ws.path().join("src/lib.rs"),
        "pub fn add(a: i32, b: i32) -> i32 {\n    a + b\n}\n",
    )
    .unwrap();

    // Unfiltered baseline keeps exact scope line without operators/exclude_operators tokens.
    let unfiltered = sample_report();
    let human_unfiltered = render_human_report(&unfiltered, &[]);
    assert!(!human_unfiltered.contains("operators=["));
    assert!(!human_unfiltered.contains("exclude_operators=["));

    // Filtered with `operators`.
    let mut ops_report = sample_report();
    ops_report.scope.operators = vec![OperatorFamily::Arithmetic, OperatorFamily::FnValue];
    let human_ops = render_human_report(&ops_report, &[]);
    assert!(human_ops.contains("operators=[arithmetic, fn_value]"));
    assert!(!human_ops.contains("exclude_operators=["));
    let json_ops = render_json_report(&ops_report).unwrap();
    assert_eq!(
        RunReport::from_json_reader(json_ops.as_bytes()).unwrap(),
        ops_report
    );

    // Filtered with `exclude_operators`.
    let mut excl_report = sample_report();
    excl_report.scope.exclude_operators = vec![OperatorFamily::Logical, OperatorFamily::SelectArm];
    let human_excl = render_human_report(&excl_report, &[]);
    assert!(human_excl.contains("exclude_operators=[logical, select_arm]"));
    assert!(!human_excl.contains(" operators=["));

    // Preview rendering preserves operator filters.
    let preview = DryRunPreview {
        schema_version: REPORT_SCHEMA_VERSION,
        scope: ops_report.scope.clone(),
        in_scope_files: vec![rel("src/lib.rs")],
        excluded_files: vec![],
        excluded_sites: vec![],
        candidate_mutants: vec![],
        skips_by_category: SkipsByCategory::default(),
        skips_by_file: BTreeMap::new(),
        excluded_targets: ExcludedTargetsSummary::default(),
        user_exclusions: UserExclusionSummary::default(),
        would_decline: false,
        declined_reason: None,
    };
    let human_preview = render_human_preview(&preview);
    assert!(human_preview.contains("operators=[arithmetic, fn_value]"));
    let mut preview_excl = preview.clone();
    preview_excl.scope = excl_report.scope.clone();
    assert!(
        render_human_preview(&preview_excl).contains("exclude_operators=[logical, select_arm]")
    );

    // Offline Stryker v2.0 export validates cleanly when operator filters are active.
    let outcomes = vec![OutcomeRecord {
        schema_version: OUTCOME_SCHEMA_VERSION,
        mutant_id: Some(MutantId::try_from(1).unwrap()),
        fingerprint: fp(1),
        cache_key: None,
        file: rel("src/lib.rs"),
        line: 2,
        column: Some(5),
        end_line: Some(2),
        end_column: Some(10),
        operator: "+".to_owned(),
        replacement: "-".to_owned(),
        verdict: Verdict::Caught,
        duration_ms: 10,
        killing_test: Some(CanonicalTestKey::try_from("demo::tests::adds").unwrap()),
        reaching_tests: vec![CanonicalTestKey::try_from("demo::tests::adds").unwrap()],
        cached: false,
        status_reason: None,
        source_snippet: Some("a + b".to_owned()),
        enclosing_item_path: Some("add".to_owned()),
        execution_mode: ExecutionMode::SingleBuildSchemata,
        not_infected: false,
    }];
    let v2 = build_v2_report(&ops_report, &outcomes, Some(ws.path()), None).unwrap();
    let v2_json = serde_json::to_value(&v2).unwrap();
    let validator = load_vendored_v2_validator();
    assert!(
        validator.is_valid(&v2_json),
        "Stryker v2.0 report must remain schema-valid with active operator filters"
    );
}

#[test]
fn stryker_v2_and_diff_adapter_cover_all_13_families_10_skips_and_040_metadata() {
    assert_eq!(OperatorFamily::ALL.len(), 13);
    assert_eq!(SkipCategory::ALL.len(), 11);

    let ws = tempfile::tempdir().unwrap();
    fs::create_dir_all(ws.path().join("src")).unwrap();
    let src_lines = [
        "pub fn demo(a: i32, b: i32, c: bool) -> Option<Vec<i32>> {",
        "    let s = a + b;",
        "    let cmp = s < 10;",
        "    let lg = cmp && c;",
        "    let bw = (a | 1) & 3;",
        "    let mut acc = bw;",
        "    acc += 1;",
        "    let un = !c;",
        "    let bl = true;",
        "    let m = match a { n if n > 0 => n, 1 => 2, _ => 0 };",
        "    let cond = if lg && un && bl { m } else { 0 };",
        "    let sat = (acc as u32).saturating_add(1);",
        "    let sel = cond + (sat as i32);",
        "    Some(vec![sel])",
        "}",
    ]
    .join("\n");
    fs::write(ws.path().join("src/lib.rs"), &src_lines).unwrap();

    let mut skips = SkipsByCategory::default();
    for (idx, cat) in SkipCategory::ALL.into_iter().enumerate() {
        skips.add_count(cat, (idx as u64) + 1);
    }

    let mut report = sample_report();
    report.scope.operators = OperatorFamily::ALL.to_vec();
    report.skips_by_category = skips;
    report.score_series_break = Some(ScoreSeriesBreak {
        previous_series_id: fp(0),
        current_series_id: fp(1),
        reasons: vec![
            ScoreSeriesBreakReason::OperatorAdded,
            ScoreSeriesBreakReason::SkipRuleChanged,
        ],
    });
    report.verdicts = VerdictSummary {
        caught: 14,
        missed: 0,
        no_coverage: 0,
        timeout: 0,
        unviable: 0,
        equivalent: 0,
        declined: 0,
    };
    report.total = 14;
    report.mutation_score = Some(100.0);
    report.killed_including_timeout = Some(100.0);
    report.caught_over_tested = Some(100.0);
    report.declined_reason = None;
    report.equivalent_ids.clear();

    // 14 outcomes covering all 13 OperatorFamily variants (including recursive FnValue).
    let family_cases: [(&str, &str, u32); 14] = [
        ("+", "-", 2),
        ("<", "<=", 3),
        ("&&", "||", 4),
        ("|", "&", 5),
        ("+=", "-=", 7),
        ("!", "delete_not", 8),
        ("true", "false", 9),
        ("fn", "::core::option::Option::None", 1),
        ("fn", "::core::option::Option::Some(::std::vec![0])", 1),
        ("=>", "delete_arm", 10),
        ("if", "false", 10),
        ("cond", "!cond", 11),
        ("saturating_add", "saturating_sub", 12),
        ("select!", "select_arm", 13),
    ];
    let outcomes: Vec<OutcomeRecord> = family_cases
        .iter()
        .enumerate()
        .map(|(idx, (op, rep, line))| {
            let mut rec = outcome(
                Some((idx as u32) + 1),
                (idx as u8) % 6,
                "src/lib.rs",
                *line,
                op,
                rep,
                Verdict::Caught,
                None,
            );
            let fp_hex = format!("{:064x}", idx + 1);
            rec.fingerprint = Fingerprint::try_from(fp_hex).unwrap();
            rec
        })
        .collect();

    let (_provider, reader, metrics) = new_metrics();
    let v2 = build_v2_report(&report, &outcomes, Some(ws.path()), Some(&metrics)).unwrap();
    assert_eq!(v2.framework.name, "turtles");
    assert_eq!(v2.framework.version, "0.5.5");
    assert_eq!(v2.files["src/lib.rs"].mutants.len(), 14);
    assert_eq!(v2.config.skips_by_category, skips);
    assert_eq!(v2.config.score_series_break, report.score_series_break);

    // Offline validation against vendored official Stryker v2.0 schema (zero remote $ref).
    let schema_raw = fs::read_to_string(vendored_v2_schema_path()).expect("read vendored schema");
    let schema_json: JsonValue = serde_json::from_str(&schema_raw).expect("parse vendored schema");
    let mut refs = Vec::new();
    collect_refs(&schema_json, &mut refs);
    assert!(
        refs.iter()
            .all(|r| r.starts_with('#') && !r.contains("http://") && !r.contains("https://"))
    );
    let validator = load_vendored_v2_validator();
    let v2_val = serde_json::to_value(&v2).unwrap();
    if let Err(err) = validator.validate(&v2_val) {
        panic!("0.5.5 13-family Stryker v2.0 export failed schema validation: {err}");
    }
    assert_eq!(
        counter_value_for_attr(
            &reader,
            "report.schema_validation.error_total",
            "artifact",
            "report.json"
        ),
        0
    );

    // `cargo-mutants` diff adapter preserves all 10 skip categories, ScoreSeriesBreak, and updated 0.4.0 note.
    let diff = build_cargo_mutants_diff(&report, &outcomes).unwrap();
    assert_eq!(diff.caught_count, 14);
    assert_eq!(diff.outcomes.len(), 14);
    assert_eq!(diff.native_metadata.skips_by_category, skips);
    assert_eq!(
        diff.native_metadata.score_series_break,
        report.score_series_break
    );
    assert_eq!(
        diff.native_metadata.operator_score_series_note,
        turtles_report::CARGO_MUTANTS_SCORE_SERIES_NOTE
    );
    assert!(
        diff.native_metadata
            .operator_score_series_note
            .contains("0.5.5")
            && diff
                .native_metadata
                .operator_score_series_note
                .contains("fn_value")
            && diff
                .native_metadata
                .operator_score_series_note
                .contains("-> impl Trait")
            && diff
                .native_metadata
                .operator_score_series_note
                .contains("disjoint_bitflag")
            && diff
                .native_metadata
                .operator_score_series_note
                .contains("zero false-caught"),
        "CARGO_MUTANTS_SCORE_SERIES_NOTE must honestly describe 0.5.5 parity: {}",
        diff.native_metadata.operator_score_series_note
    );
}

#[test]
fn cargo_mutants_parity_matches_fn_value_match_arm_and_guard_and_flags_false_caught() {
    let (_provider, reader, metrics) = new_metrics();
    let report = sample_report();

    let mut outcomes = vec![
        outcome(
            Some(1),
            0,
            "src/lib.rs",
            10,
            "fn",
            "::std::string::String::from(\"xyzzy\")",
            Verdict::Caught,
            None,
        ),
        outcome(
            Some(2),
            1,
            "src/lib.rs",
            10,
            "fn",
            "::std::string::String::new()",
            Verdict::Missed,
            None,
        ),
        outcome(
            Some(3),
            2,
            "src/lib.rs",
            16,
            "fn",
            "::core::option::Option::Some(::std::vec::Vec::new())",
            Verdict::Caught,
            None,
        ),
        outcome(
            Some(4),
            3,
            "src/lib.rs",
            22,
            "=>",
            "delete_arm",
            Verdict::Caught,
            None,
        ),
        outcome(
            Some(5),
            4,
            "src/lib.rs",
            28,
            "if",
            "true",
            Verdict::Caught,
            None,
        ),
        outcome(
            Some(6),
            5,
            "src/lib.rs",
            28,
            "if",
            "false",
            Verdict::Missed,
            None,
        ),
        outcome(
            Some(7),
            0,
            "src/lib.rs",
            34,
            "!",
            "delete_not",
            Verdict::Caught,
            None,
        ),
    ];
    for (idx, rec) in outcomes.iter_mut().enumerate() {
        rec.fingerprint = Fingerprint::try_from(format!("{:064x}", idx + 100)).unwrap();
    }
    let diff = build_cargo_mutants_diff(&report, &outcomes).unwrap();

    let healthy_json = serde_json::json!({
        "outcomes": [
            { "scenario": "Baseline", "summary": "Success" },
            {
                "scenario": { "Mutant": {
                    "package": "demo", "file": "src/lib.rs",
                    "span": { "start": { "line": 11, "column": 5 }, "end": { "line": 11, "column": 20 } },
                    "function": { "span": { "start": { "line": 10, "column": 1 }, "end": { "line": 12, "column": 2 } } },
                    "replacement": "\"xyzzy\".into()", "genre": "FnValue"
                }},
                "summary": "CaughtMutant"
            },
            {
                "scenario": { "Mutant": {
                    "package": "demo", "file": "src/lib.rs",
                    "span": { "start": { "line": 11, "column": 5 }, "end": { "line": 11, "column": 20 } },
                    "function": { "span": { "start": { "line": 10, "column": 1 }, "end": { "line": 12, "column": 2 } } },
                    "replacement": "String::new()", "genre": "FnValue"
                }},
                "summary": "MissedMutant"
            },
            {
                "scenario": { "Mutant": {
                    "package": "demo", "file": "src/lib.rs",
                    "span": { "start": { "line": 17, "column": 5 }, "end": { "line": 17, "column": 18 } },
                    "function": { "span": { "start": { "line": 16, "column": 1 }, "end": { "line": 18, "column": 2 } } },
                    "replacement": "Some(vec![])", "genre": "FnValue"
                }},
                "summary": "CaughtMutant"
            },
            {
                "scenario": { "Mutant": {
                    "package": "demo", "file": "src/lib.rs",
                    "span": { "start": { "line": 21, "column": 9 }, "end": { "line": 23, "column": 14 } },
                    "replacement": "", "genre": "MatchArm"
                }},
                "summary": "CaughtMutant"
            },
            {
                "scenario": { "Mutant": {
                    "package": "demo", "file": "src/lib.rs",
                    "span": { "start": { "line": 28, "column": 14 }, "end": { "line": 28, "column": 20 } },
                    "replacement": "true", "genre": "MatchArmGuard"
                }},
                "summary": "CaughtMutant"
            },
            {
                "scenario": { "Mutant": {
                    "package": "demo", "file": "src/lib.rs",
                    "span": { "start": { "line": 28, "column": 14 }, "end": { "line": 28, "column": 20 } },
                    "replacement": "false", "genre": "MatchArmGuard"
                }},
                "summary": "MissedMutant"
            },
            {
                "scenario": { "Mutant": {
                    "package": "demo", "file": "src/lib.rs",
                    "span": { "start": { "line": 34, "column": 5 }, "end": { "line": 34, "column": 6 } },
                    "replacement": "", "genre": "UnaryOperator"
                }},
                "summary": "CaughtMutant"
            }
        ]
    });

    let parsed =
        parse_cargo_mutants_outcomes_json(serde_json::to_vec(&healthy_json).unwrap().as_slice())
            .unwrap();
    assert_eq!(parsed.len(), 7);
    assert_eq!(parsed[0].end_line, Some(11));
    assert_eq!(parsed[0].function_start_line, Some(10));
    assert_eq!(parsed[3].end_line, Some(23));
    assert_eq!(parsed[3].function_start_line, None);

    let healthy =
        compare_cargo_mutants_parity(&diff, &parsed, "int-multi-genre-healthy", Some(&metrics));
    assert!(healthy.is_healthy(), "healthy={healthy:?}");
    assert_eq!(healthy.reference_compared_sites, 7);
    assert_eq!(healthy.matched_sites, 7);
    assert_eq!(healthy.matched_fn_value_sites, 3);
    assert_eq!(healthy.matched_match_arm_sites, 1);
    assert_eq!(healthy.matched_match_arm_guard_sites, 2);
    assert_eq!(healthy.matched_caught_agreement, 5);
    assert_eq!(healthy.matched_missed_agreement, 2);
    assert_eq!(healthy.false_caught_count, 0);
    assert_eq!(
        counter_value_for_attr(
            &reader,
            "turtles.parity.false_caught_total",
            "exporter",
            "cargo_mutants_diff"
        ),
        0
    );

    // False-caught across FnValue, MatchArm, and MatchArmGuard must all flag & record metrics.
    let false_refs = vec![
        ExternalCargoMutantsOutcome {
            package: "demo".to_owned(),
            file: "src/lib.rs".to_owned(),
            line: 11,
            column: 5,
            end_line: Some(11),
            function_start_line: Some(10),
            replacement: "\"xyzzy\".into()".to_owned(),
            genre: Some("FnValue".to_owned()),
            summary: CargoMutantsOutcomeSummary::MissedMutant,
        },
        ExternalCargoMutantsOutcome {
            package: "demo".to_owned(),
            file: "src/lib.rs".to_owned(),
            line: 21,
            column: 9,
            end_line: Some(23),
            function_start_line: None,
            replacement: String::new(),
            genre: Some("MatchArm".to_owned()),
            summary: CargoMutantsOutcomeSummary::MissedMutant,
        },
        ExternalCargoMutantsOutcome {
            package: "demo".to_owned(),
            file: "src/lib.rs".to_owned(),
            line: 28,
            column: 14,
            end_line: Some(28),
            function_start_line: None,
            replacement: "true".to_owned(),
            genre: Some("MatchArmGuard".to_owned()),
            summary: CargoMutantsOutcomeSummary::MissedMutant,
        },
    ];
    let bad =
        compare_cargo_mutants_parity(&diff, &false_refs, "int-multi-genre-bad", Some(&metrics));
    assert!(!bad.is_healthy());
    assert_eq!(bad.matched_fn_value_sites, 1);
    assert_eq!(bad.matched_match_arm_sites, 1);
    assert_eq!(bad.matched_match_arm_guard_sites, 1);
    assert_eq!(bad.false_caught_count, 3);
    assert_eq!(bad.false_caught_details.len(), 3);
    assert_eq!(
        counter_value_for_attr(
            &reader,
            "turtles.parity.false_caught_total",
            "exporter",
            "cargo_mutants_diff"
        ),
        3
    );
}

#[test]
fn v041_preview_and_stryker_export_parity() {
    let ws = tempfile::tempdir().unwrap();
    fs::create_dir_all(ws.path().join("src")).unwrap();
    fs::write(
        ws.path().join("src/lib.rs"),
        "pub fn add(a: i32, b: i32) -> i32 { a + b }\n",
    )
    .unwrap();

    let (_provider, reader, metrics) = new_metrics();
    let digest = fp(4);
    let mut report = sample_report();
    report.operator_set_digest = Some(digest.clone());
    report.skip_rule_version = Some(7);
    report.score_series_break = None;

    // 1. Report JSON preserves catalog identity and round-trips cleanly.
    let rendered_report = render_json_report(&report).unwrap();
    let report_json: JsonValue = serde_json::from_str(&rendered_report).unwrap();
    assert_eq!(report_json["schema_version"], 4);
    assert_eq!(report_json["operator_set_digest"], digest.as_str());
    assert_eq!(report_json["skip_rule_version"], 7);
    assert!(report_json["score_series_break"].is_null());
    assert_eq!(
        RunReport::from_json_reader(rendered_report.as_bytes()).unwrap(),
        report
    );

    // 2. Preview JSON emits closed-enum `operator_family` across all 13 families.
    let candidates: Vec<PreviewCandidateMutant> = OperatorFamily::ALL
        .iter()
        .enumerate()
        .map(|(idx, &family)| PreviewCandidateMutant {
            package: "demo".to_owned(),
            file: rel("src/lib.rs"),
            line: (idx as u32) + 1,
            column: 1,
            end_line: (idx as u32) + 1,
            end_column: 8,
            enclosing_item_path: format!("item_{idx}"),
            operator_family: family,
            operator: "+".to_owned(),
            replacement: "-".to_owned(),
            source_snippet: "a + b".to_owned(),
            fingerprint: Fingerprint::try_from(format!("{:064x}", idx + 1)).unwrap(),
        })
        .collect();
    let preview = DryRunPreview {
        schema_version: REPORT_SCHEMA_VERSION,
        scope: report.scope.clone(),
        in_scope_files: vec![rel("src/lib.rs")],
        excluded_files: vec![],
        excluded_sites: vec![],
        candidate_mutants: candidates,
        skips_by_category: SkipsByCategory::default(),
        skips_by_file: BTreeMap::new(),
        excluded_targets: ExcludedTargetsSummary::default(),
        user_exclusions: UserExclusionSummary::default(),
        would_decline: false,
        declined_reason: None,
    };
    let rendered_preview = render_json_preview(&preview).unwrap();
    assert!(!rendered_preview.contains('\x1b'));
    assert!(!rendered_preview.contains('\x07'));
    let preview_val: JsonValue = serde_json::from_str(&rendered_preview).unwrap();
    let emitted_families: BTreeSet<&str> = preview_val["candidate_mutants"]
        .as_array()
        .unwrap()
        .iter()
        .map(|c| c["operator_family"].as_str().unwrap())
        .collect();
    let expected_families: BTreeSet<&str> =
        OperatorFamily::ALL.iter().map(|f| f.as_str()).collect();
    assert_eq!(emitted_families, expected_families);
    assert_eq!(
        DryRunPreview::from_json_reader(rendered_preview.as_bytes()).unwrap(),
        preview
    );

    // 3. Offline Stryker v2.0 validation with `framework.version == "0.5.5"` and updated diff note.
    let outcomes = vec![outcome(
        Some(1),
        0,
        "src/lib.rs",
        1,
        "+",
        "-",
        Verdict::Caught,
        None,
    )];
    let v2 = build_v2_report(&report, &outcomes, Some(ws.path()), Some(&metrics)).unwrap();
    assert_eq!(v2.framework.name, "turtles");
    assert_eq!(v2.framework.version, "0.5.5");
    let validator = load_vendored_v2_validator();
    let v2_val = serde_json::to_value(&v2).unwrap();
    if let Err(err) = validator.validate(&v2_val) {
        panic!("0.5.5 Stryker v2.0 export failed offline schema validation: {err}");
    }
    assert_eq!(
        counter_value_for_attr(
            &reader,
            "report.schema_validation.error_total",
            "artifact",
            "report.json"
        ),
        0
    );

    let diff = build_cargo_mutants_diff(&report, &outcomes).unwrap();
    assert!(
        diff.native_metadata
            .operator_score_series_note
            .contains("turtles 0.5.5")
    );
}

#[test]
fn v5_15_stryker_v2_and_diff_exports_validate_offline_across_all_gate_states_and_merged_reports() {
    use turtles_model::{
        ConstFallbackSummary, GateStatus, ScoreThreshold, WeakMutationSummary,
        evaluate_run_exit_code,
    };

    let ws = tempfile::tempdir().unwrap();
    fs::create_dir_all(ws.path().join("src")).unwrap();
    fs::write(
        ws.path().join("src/lib.rs"),
        "pub fn add(a: i32, b: i32) -> i32 {\n    a + b\n}\n",
    )
    .unwrap();

    let (_provider, reader, metrics) = new_metrics();
    let validator = load_vendored_v2_validator();
    let threshold = ScoreThreshold::try_from(75.0).unwrap();

    let sample_outcomes = vec![
        outcome(Some(1), 0, "src/lib.rs", 2, "+", "-", Verdict::Caught, None),
        outcome(Some(2), 1, "src/lib.rs", 2, "+", "*", Verdict::Caught, None),
        outcome(Some(3), 2, "src/lib.rs", 2, "+", "/", Verdict::Caught, None),
        outcome(
            Some(4),
            3,
            "src/lib.rs",
            2,
            "==",
            "!=",
            Verdict::Missed,
            None,
        ),
    ];

    struct GateExportCase<'a> {
        label: &'a str,
        verdicts: VerdictSummary,
        baseline_failed: bool,
        declined: bool,
        min_score: Option<ScoreThreshold>,
        expected_status: Option<GateStatus>,
        outcomes: Vec<OutcomeRecord>,
    }

    let cases = vec![
        GateExportCase {
            label: "gate_passed",
            verdicts: VerdictSummary {
                caught: 3,
                missed: 1,
                ..VerdictSummary::default()
            },
            baseline_failed: false,
            declined: false,
            min_score: Some(threshold),
            expected_status: Some(GateStatus::Passed),
            outcomes: sample_outcomes.clone(),
        },
        GateExportCase {
            label: "gate_failed",
            verdicts: VerdictSummary {
                caught: 2,
                missed: 2,
                ..VerdictSummary::default()
            },
            baseline_failed: false,
            declined: false,
            min_score: Some(threshold),
            expected_status: Some(GateStatus::Failed),
            outcomes: vec![
                outcome(Some(1), 0, "src/lib.rs", 2, "+", "-", Verdict::Caught, None),
                outcome(Some(2), 1, "src/lib.rs", 2, "+", "*", Verdict::Caught, None),
                outcome(Some(3), 2, "src/lib.rs", 2, "+", "/", Verdict::Missed, None),
                outcome(
                    Some(4),
                    3,
                    "src/lib.rs",
                    2,
                    "==",
                    "!=",
                    Verdict::Missed,
                    None,
                ),
            ],
        },
        GateExportCase {
            label: "gate_vacuous",
            verdicts: VerdictSummary {
                unviable: 1,
                ..VerdictSummary::default()
            },
            baseline_failed: false,
            declined: false,
            min_score: Some(threshold),
            expected_status: Some(GateStatus::Vacuous),
            outcomes: vec![outcome(
                Some(1),
                0,
                "src/lib.rs",
                2,
                "+",
                "-",
                Verdict::Unviable,
                None,
            )],
        },
        GateExportCase {
            label: "gate_not_evaluated",
            verdicts: VerdictSummary {
                declined: 1,
                ..VerdictSummary::default()
            },
            baseline_failed: false,
            declined: true,
            min_score: Some(threshold),
            expected_status: Some(GateStatus::NotEvaluated),
            outcomes: vec![outcome(
                None,
                0,
                "src/lib.rs",
                2,
                "+",
                "-",
                Verdict::Declined,
                Some("max_mutants exceeded"),
            )],
        },
        GateExportCase {
            label: "gate_none",
            verdicts: VerdictSummary {
                caught: 3,
                missed: 1,
                ..VerdictSummary::default()
            },
            baseline_failed: false,
            declined: false,
            min_score: None,
            expected_status: None,
            outcomes: sample_outcomes.clone(),
        },
    ];

    for GateExportCase {
        label,
        verdicts,
        baseline_failed,
        declined,
        min_score,
        expected_status,
        outcomes,
    } in cases
    {
        let (exit_code, verification_gate) =
            evaluate_run_exit_code(baseline_failed, declined, &verdicts, min_score);
        assert_eq!(
            verification_gate.map(|g| g.status),
            expected_status,
            "unexpected gate status for {label}"
        );

        let mut report = sample_report();
        report.execution_mode = ExecutionMode::TwoStageHybrid;
        report.exit_code = exit_code;
        report.scope.mode = ExecutionMode::TwoStageHybrid;
        report.scope.min_score = min_score;
        report.verdicts = verdicts;
        report.total = verdicts.total();
        report.mutation_score = verdicts.mutation_score();
        report.killed_including_timeout = verdicts.killed_including_timeout_score();
        report.caught_over_tested = verdicts.caught_over_tested_score();
        report.declined_reason = declined.then(|| "max_mutants exceeded".to_owned());
        report.equivalent_ids.clear();
        report.score_series_break = None;
        report.skip_rule_version = Some(8);
        report.const_fallback = ConstFallbackSummary {
            const_fns_stripped: 1,
            const_fns_restored_e0015: 1,
            fallback_mutants_executed: 1,
            fallback_e0080_caught: 1,
            fallback_unviable: 0,
            fallback_timeouts: 0,
        };
        report.weak_mutation = WeakMutationSummary {
            enabled: true,
            probed_sites: 2,
            infected_sites: 1,
            uninfected_short_circuited: 1,
            ipc_fallback_full_exec: 0,
        };
        report.verification_gate = verification_gate;

        // Validate both with workspace_root (live / merged-with-root) and without (offline merge).
        for root in [Some(ws.path()), None] {
            let v2 = build_v2_report(&report, &outcomes, root, Some(&metrics)).unwrap();
            assert_eq!(v2.config.turtles_report_schema_version, 4);
            assert_eq!(v2.config.const_fallback, Some(report.const_fallback));
            assert_eq!(v2.config.weak_mutation, Some(report.weak_mutation));
            assert_eq!(v2.config.verification_gate, report.verification_gate);
            assert!(v2.thresholds.high <= 100 && v2.thresholds.low <= v2.thresholds.high);

            let v2_val = serde_json::to_value(&v2).unwrap();
            if let Some(status) = expected_status {
                assert_eq!(
                    v2_val["config"]["verification_gate"]["status"],
                    status.as_str()
                );
            } else {
                assert!(
                    v2_val["config"].get("verification_gate").is_none(),
                    "config.verification_gate must be omitted when None ({label})"
                );
            }
            if let Err(err) = validator.validate(&v2_val) {
                panic!(
                    "Stryker v2.0 offline validation failed for {label} (root={:?}): {err}",
                    root.is_some()
                );
            }
        }

        let diff = build_cargo_mutants_diff(&report, &outcomes).unwrap();
        assert_eq!(
            diff.cargo_mutants_compat_version,
            CARGO_MUTANTS_COMPAT_VERSION
        );
        assert_eq!(diff.caught_count, verdicts.caught);
        assert_eq!(diff.missed_count, verdicts.missed + verdicts.no_coverage);
    }

    assert_eq!(
        counter_value_for_attr(
            &reader,
            "report.schema_validation.error_total",
            "artifact",
            "report.json"
        ),
        0
    );
    assert_eq!(
        counter_value_for_attr(
            &reader,
            "report.schema_validation.error_total",
            "artifact",
            "outcomes.jsonl"
        ),
        0
    );
}

#[test]
fn v5_timeout_policy_export_preserves_stryker_timeout_and_validates_schema() {
    let (_provider, _reader, metrics) = new_metrics();
    let validator = load_vendored_v2_validator();

    let mut report = sample_report();
    report.scope.test_lib = true;
    report.scope.timeout_as_caught = true;
    report.verdicts = VerdictSummary {
        caught: 1,
        timeout: 1,
        ..VerdictSummary::default()
    };
    report.total = report.verdicts.total();
    report.score_formula = turtles_model::TIMEOUT_AS_CAUGHT_SCORE_FORMULA.to_owned();
    report.mutation_score = report.verdicts.effective_mutation_score(true);
    report.killed_including_timeout = report.verdicts.killed_including_timeout_score();
    report.caught_over_tested = report.verdicts.caught_over_tested_score();
    report.exit_code = ExitCode::Success;
    report.verification_gate = None;

    let outcomes = vec![
        outcome(Some(1), 0, "src/lib.rs", 5, "+", "-", Verdict::Caught, None),
        outcome(
            Some(2),
            1,
            "src/lib.rs",
            9,
            "*",
            "/",
            Verdict::Timeout,
            Some("timed_out"),
        ),
    ];

    let v2 = build_v2_report(&report, &outcomes, None, Some(&metrics)).unwrap();
    assert!(v2.config.timeout_as_caught);
    let statuses: Vec<V2MutantStatus> = v2
        .files
        .values()
        .flat_map(|f| f.mutants.iter().map(|m| m.status))
        .collect();
    assert_eq!(
        statuses,
        vec![V2MutantStatus::Killed, V2MutantStatus::Timeout]
    );
    let v2_val = serde_json::to_value(&v2).unwrap();
    assert!(validator.is_valid(&v2_val));

    // Backward-compatible deserialization when config.timeout_as_caught is omitted.
    let mut legacy_val = v2_val;
    legacy_val["config"]
        .as_object_mut()
        .unwrap()
        .remove("timeout_as_caught");
    let parsed: turtles_report::MutationTestingV2Report =
        serde_json::from_value(legacy_val).unwrap();
    assert!(!parsed.config.timeout_as_caught);
}
