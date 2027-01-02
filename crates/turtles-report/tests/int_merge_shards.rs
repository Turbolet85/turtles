use std::fs;
use std::sync::{Arc, Weak};
use std::time::{Duration, Instant};

use opentelemetry::metrics::MeterProvider as _;
use opentelemetry_sdk::error::OTelSdkResult;
use opentelemetry_sdk::metrics::data::{AggregatedMetrics, MetricData, ResourceMetrics};
use opentelemetry_sdk::metrics::reader::MetricReader;
use opentelemetry_sdk::metrics::{
    InstrumentKind, ManualReader, Pipeline, SdkMeterProvider, Temporality,
};
use proptest::prelude::*;
#[cfg(unix)]
use turtles_model::PathContainmentError;
use turtles_model::{
    BaselineSummary, CanonicalTestKey, DEFAULT_SCORE_FORMULA, ExcludeFilePattern,
    ExcludeRegexPattern, ExcludedTargetsSummary, ExecutionMode, ExitCode, Fingerprint,
    FramedHasher, MAX_OUTCOMES_JSONL_BYTES, MutantId, OUTCOME_SCHEMA_VERSION, OperatorFamily,
    OutcomeRecord, REPORT_SCHEMA_VERSION, Rfc3339Utc, RunReport, RunScope, SchemaError,
    ScoreSeriesBreak, ScoreSeriesBreakReason, ShardSpec, SkipCategory, SkipsByCategory,
    TestFilterPattern, UserExclusionSummary, Verdict, VerdictSummary, WorkspaceRelPath,
    compute_viable_set_digest,
};
use turtles_report::{
    MergeOutputPaths, ReportError, ReportMetrics, ShardInputData, merge_shard_inputs,
    merge_shards_in_memory, persist_merged_shards, prepare_merged_shards, read_outcomes_jsonl,
    read_report_json, write_run_artifacts_atomic,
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

fn counter_sum(reader: &TestManualReader, metric_name: &str) -> u64 {
    let mut rm = ResourceMetrics::default();
    reader.collect(&mut rm).unwrap();
    let mut total = 0u64;
    for scope in rm.scope_metrics() {
        for metric in scope.metrics() {
            if metric.name() == metric_name
                && let AggregatedMetrics::U64(MetricData::Sum(sum)) = metric.data()
            {
                for dp in sum.data_points() {
                    total += dp.value();
                }
            }
        }
    }
    total
}

fn histogram_count(reader: &TestManualReader, metric_name: &str) -> u64 {
    let mut rm = ResourceMetrics::default();
    reader.collect(&mut rm).unwrap();
    let mut total = 0u64;
    for scope in rm.scope_metrics() {
        for metric in scope.metrics() {
            if metric.name() == metric_name
                && let AggregatedMetrics::F64(MetricData::Histogram(hist)) = metric.data()
            {
                for dp in hist.data_points() {
                    total += dp.count();
                }
            }
        }
    }
    total
}

fn fp_for(seed: u64) -> Fingerprint {
    let mut hasher = FramedHasher::new("turtles.merge.test.fp.v1");
    hasher.update_u64(seed);
    hasher.finalize_fingerprint()
}

fn make_outcome(id: u32, seed: u64, verdict: Verdict, duration_ms: u64) -> OutcomeRecord {
    OutcomeRecord {
        schema_version: OUTCOME_SCHEMA_VERSION,
        mutant_id: Some(MutantId::try_from(id).unwrap()),
        fingerprint: fp_for(seed),
        cache_key: None,
        file: WorkspaceRelPath::try_from("src/lib.rs").unwrap(),
        line: id,
        column: Some(1),
        end_line: Some(id),
        end_column: Some(5),
        operator: "+".to_owned(),
        replacement: "-".to_owned(),
        verdict,
        duration_ms,
        killing_test: (verdict == Verdict::Caught)
            .then(|| CanonicalTestKey::from_parts("demo", "lib", "demo", "tests::kill").unwrap()),
        reaching_tests: Vec::new(),
        cached: false,
        status_reason: None,
        source_snippet: Some(format!("let v_{id} = a + b;")),
        enclosing_item_path: Some(format!("demo::fn_{id}")),
        execution_mode: ExecutionMode::SingleBuildSchemata,
        not_infected: false,
    }
}

fn make_unspliced_outcome(line: u32, seed: u64, verdict: Verdict, reason: &str) -> OutcomeRecord {
    OutcomeRecord {
        schema_version: OUTCOME_SCHEMA_VERSION,
        mutant_id: None,
        fingerprint: fp_for(seed),
        cache_key: None,
        file: WorkspaceRelPath::try_from("src/lib.rs").unwrap(),
        line,
        column: Some(1),
        end_line: Some(line),
        end_column: Some(5),
        operator: "+".to_owned(),
        replacement: "-".to_owned(),
        verdict,
        duration_ms: 0,
        killing_test: None,
        reaching_tests: Vec::new(),
        cached: false,
        status_reason: Some(reason.to_owned()),
        source_snippet: Some(format!("let eq_{line} = a + b;")),
        enclosing_item_path: Some(format!("demo::eq_{line}")),
        execution_mode: ExecutionMode::SingleBuildSchemata,
        not_infected: false,
    }
}

fn summarize(outcomes: &[OutcomeRecord]) -> VerdictSummary {
    let mut summary = VerdictSummary::default();
    for o in outcomes {
        summary.record(o.verdict);
    }
    summary
}

fn exit_for_verdicts(verdicts: &VerdictSummary, baseline_failed: bool) -> ExitCode {
    let mut code = ExitCode::Success;
    if baseline_failed {
        code = code.combine(ExitCode::BaselineFailure);
    }
    if verdicts.declined > 0 {
        code = code.combine(ExitCode::Declined);
    }
    if verdicts.missed > 0 || verdicts.no_coverage > 0 {
        code = code.combine(ExitCode::MissedMutant);
    }
    if verdicts.timeout > 0 {
        code = code.combine(ExitCode::Timeout);
    }
    code
}

fn make_shard_data(
    shard: ShardSpec,
    viable_total: u64,
    set_digest: Fingerprint,
    outcomes: Vec<OutcomeRecord>,
    baseline: BaselineSummary,
    baseline_failed: bool,
) -> ShardInputData {
    let verdicts = summarize(&outcomes);
    let exit_code = exit_for_verdicts(&verdicts, baseline_failed);
    let mut equivalent_ids: Vec<Fingerprint> = outcomes
        .iter()
        .filter(|o| o.verdict == Verdict::Equivalent)
        .map(|o| o.fingerprint.clone())
        .collect();
    equivalent_ids.sort();
    equivalent_ids.dedup();
    let report = RunReport {
        schema_version: REPORT_SCHEMA_VERSION,
        generated_at: Rfc3339Utc::try_from("2026-12-04T00:00:00Z").unwrap(),
        execution_mode: ExecutionMode::SingleBuildSchemata,
        exit_code,
        baseline,
        scope: RunScope {
            mode: ExecutionMode::SingleBuildSchemata,
            shard: Some(shard),
            shard_viable_total: Some(viable_total),
            shard_set_digest: Some(set_digest),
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
        verdicts,
        total: verdicts.total(),
        score_formula: DEFAULT_SCORE_FORMULA.to_owned(),
        mutation_score: verdicts.mutation_score(),
        killed_including_timeout: verdicts.killed_including_timeout_score(),
        caught_over_tested: verdicts.caught_over_tested_score(),
        skips_by_category: SkipsByCategory::default(),
        excluded_targets: ExcludedTargetsSummary::default(),
        user_exclusions: UserExclusionSummary::default(),
        score_series_break: None,
        declined_reason: None,
        equivalent_ids,
        operator_set_digest: None,
        skip_rule_version: None,
        const_fallback: turtles_model::ConstFallbackSummary::default(),
        weak_mutation: turtles_model::WeakMutationSummary::default(),
        verification_gate: None,
    };
    ShardInputData { report, outcomes }
}

fn passing_baseline(tests_total: u64, duration_ms: u64) -> BaselineSummary {
    BaselineSummary {
        ready: true,
        passed: true,
        tests_total,
        failed_tests: vec![],
        excluded_flaky_tests: vec![],
        duration_ms,
    }
}

fn skipped_baseline() -> BaselineSummary {
    BaselineSummary {
        ready: false,
        passed: false,
        tests_total: 0,
        failed_tests: vec![],
        excluded_flaky_tests: vec![],
        duration_ms: 0,
    }
}

#[test]
fn lossless_shard_merge_dir_and_file_inputs_deduplicates_deterministically_and_records_metrics() {
    let ws = tempfile::tempdir().unwrap();
    let (_provider, reader, metrics) = new_metrics();

    let unviable_s1 = make_outcome(100, 100, Verdict::Unviable, 11);
    let unviable_s2 = make_outcome(100, 100, Verdict::Unviable, 99);
    let equiv_s1 = make_outcome(101, 101, Verdict::Equivalent, 7);
    let equiv_s2 = make_outcome(101, 101, Verdict::Equivalent, 88);

    let v1 = make_outcome(1, 1, Verdict::Caught, 10);
    let v2 = make_outcome(2, 2, Verdict::Missed, 12);
    let v3 = make_outcome(3, 3, Verdict::NoCoverage, 0);
    let v4 = make_outcome(4, 4, Verdict::Timeout, 500);

    let digest = compute_viable_set_digest([
        (v1.mutant_id.unwrap(), &v1.fingerprint),
        (v2.mutant_id.unwrap(), &v2.fingerprint),
        (v3.mutant_id.unwrap(), &v3.fingerprint),
        (v4.mutant_id.unwrap(), &v4.fingerprint),
    ]);

    let s1 = make_shard_data(
        ShardSpec::new(1, 2).unwrap(),
        4,
        digest.clone(),
        vec![
            unviable_s1.clone(),
            equiv_s1.clone(),
            v1.clone(),
            v3.clone(),
        ],
        passing_baseline(5, 40),
        false,
    );
    let s2 = make_shard_data(
        ShardSpec::new(2, 2).unwrap(),
        4,
        digest,
        vec![unviable_s2, equiv_s2, v2.clone(), v4.clone()],
        passing_baseline(5, 75),
        false,
    );

    let s1_dir = WorkspaceRelPath::try_from("shards/s1").unwrap();
    let s2_dir = WorkspaceRelPath::try_from("shards/s2").unwrap();
    write_run_artifacts_atomic(ws.path(), &s1_dir, &s1.report, &s1.outcomes).unwrap();
    write_run_artifacts_atomic(ws.path(), &s2_dir, &s2.report, &s2.outcomes).unwrap();

    // Pass shards in reverse order (s2 before s1) via directory inputs.
    let out_dir =
        MergeOutputPaths::from_output_dir(WorkspaceRelPath::try_from("merged_dir").unwrap())
            .unwrap();
    let merged_dir = merge_shard_inputs(
        ws.path(),
        &[s2_dir.clone(), s1_dir.clone()],
        &out_dir,
        &metrics,
    )
    .unwrap();

    assert_eq!(merged_dir.shard_total, 2);
    assert_eq!(merged_dir.dedup_count, 2);
    assert_eq!(merged_dir.report.scope.shard, None);
    assert_eq!(merged_dir.report.scope.shard_viable_total, None);
    assert_eq!(merged_dir.report.scope.shard_set_digest, None);
    assert_eq!(merged_dir.report.exit_code, ExitCode::MissedMutant);
    assert_eq!(merged_dir.report.baseline.duration_ms, 75);
    assert_eq!(merged_dir.report.baseline.tests_total, 5);
    assert_eq!(merged_dir.report.verdicts.caught, 1);
    assert_eq!(merged_dir.report.verdicts.missed, 1);
    assert_eq!(merged_dir.report.verdicts.no_coverage, 1);
    assert_eq!(merged_dir.report.verdicts.timeout, 1);
    assert_eq!(merged_dir.report.verdicts.unviable, 1);
    assert_eq!(merged_dir.report.verdicts.equivalent, 1);
    assert_eq!(merged_dir.outcomes.len(), 6);
    assert!(
        merged_dir
            .outcomes
            .windows(2)
            .all(|pair| pair[0].fingerprint < pair[1].fingerprint)
    );

    // Lowest shard index (s1) deterministically supplies duration_ms for deduplicated records.
    let merged_unviable = merged_dir
        .outcomes
        .iter()
        .find(|o| o.mutant_id == unviable_s1.mutant_id)
        .unwrap();
    assert_eq!(merged_unviable.duration_ms, 11);
    let merged_equiv = merged_dir
        .outcomes
        .iter()
        .find(|o| o.mutant_id == equiv_s1.mutant_id)
        .unwrap();
    assert_eq!(merged_equiv.duration_ms, 7);

    // Direct report.json file inputs + --output <custom.json> (with sibling outcomes.jsonl).
    let out_file = MergeOutputPaths::from_report_file(
        WorkspaceRelPath::try_from("merged_file/custom.json").unwrap(),
    )
    .unwrap();
    let merged_file = merge_shard_inputs(
        ws.path(),
        &[
            WorkspaceRelPath::try_from("shards/s1/report.json").unwrap(),
            WorkspaceRelPath::try_from("shards/s2/report.json").unwrap(),
        ],
        &out_file,
        &metrics,
    )
    .unwrap();

    // Exact byte-for-byte parity of outcomes.jsonl regardless of input order or input form.
    let bytes_a = fs::read(ws.path().join("merged_dir/outcomes.jsonl")).unwrap();
    let bytes_b = fs::read(ws.path().join("merged_file/outcomes.jsonl")).unwrap();
    assert_eq!(bytes_a, bytes_b);

    let persisted_report =
        read_report_json(fs::File::open(ws.path().join("merged_file/custom.json")).unwrap())
            .unwrap();
    let persisted_outcomes =
        read_outcomes_jsonl(fs::File::open(ws.path().join("merged_file/outcomes.jsonl")).unwrap())
            .unwrap();
    assert_eq!(persisted_report.verdicts, merged_file.report.verdicts);
    assert_eq!(persisted_report.scope.shard, None);
    assert_eq!(persisted_outcomes, merged_dir.outcomes);

    assert_eq!(histogram_count(&reader, "turtles.merge.duration_ms"), 2);
    assert_eq!(counter_sum(&reader, "merge.abort_total"), 0);
}

#[test]
fn non_baseline_empty_shards_and_exit_code_precedence_aggregate_cleanly() {
    let (_provider, _reader, metrics) = new_metrics();

    // Case 1: 0-viable shard alongside passing baseline shard -> baseline.passed == true, exit 0.
    let v1 = make_outcome(1, 1, Verdict::Caught, 10);
    let digest = compute_viable_set_digest([(v1.mutant_id.unwrap(), &v1.fingerprint)]);
    let s1 = make_shard_data(
        ShardSpec::new(1, 2).unwrap(),
        1,
        digest.clone(),
        vec![v1],
        passing_baseline(3, 20),
        false,
    );
    let s2 = make_shard_data(
        ShardSpec::new(2, 2).unwrap(),
        1,
        digest,
        vec![],
        skipped_baseline(),
        false,
    );
    let merged = merge_shards_in_memory(vec![s2, s1], &metrics).unwrap();
    assert!(merged.report.baseline.ready);
    assert!(merged.report.baseline.passed);
    assert_eq!(merged.report.baseline.tests_total, 3);
    assert_eq!(merged.report.exit_code, ExitCode::Success);

    // Case 2: All shards 0-viable -> ready=false, passed=false, tests_total=0, exit 0.
    let empty_digest = compute_viable_set_digest(std::iter::empty());
    let e1 = make_shard_data(
        ShardSpec::new(1, 2).unwrap(),
        0,
        empty_digest.clone(),
        vec![],
        skipped_baseline(),
        false,
    );
    let e2 = make_shard_data(
        ShardSpec::new(2, 2).unwrap(),
        0,
        empty_digest,
        vec![],
        skipped_baseline(),
        false,
    );
    let merged_empty = merge_shards_in_memory(vec![e1, e2], &metrics).unwrap();
    assert!(!merged_empty.report.baseline.ready);
    assert!(!merged_empty.report.baseline.passed);
    assert_eq!(merged_empty.report.baseline.tests_total, 0);
    assert_eq!(merged_empty.report.exit_code, ExitCode::Success);

    // Case 3: One exit-4 shard + one passing shard -> exit 4, union sorted unique failed/flaky tests.
    let f_b = CanonicalTestKey::from_parts("demo", "lib", "demo", "tests::b_fail").unwrap();
    let f_a = CanonicalTestKey::from_parts("demo", "lib", "demo", "tests::a_fail").unwrap();
    let fl_b = CanonicalTestKey::from_parts("demo", "lib", "demo", "tests::z_flaky").unwrap();
    let fl_a = CanonicalTestKey::from_parts("demo", "lib", "demo", "tests::a_flaky").unwrap();

    let v_missed = make_outcome(1, 1, Verdict::Missed, 5);
    let d_exit4 = compute_viable_set_digest([(v_missed.mutant_id.unwrap(), &v_missed.fingerprint)]);
    let mut b_pass = passing_baseline(4, 30);
    b_pass.excluded_flaky_tests = vec![fl_b.clone()];
    let b_fail = BaselineSummary {
        ready: true,
        passed: false,
        tests_total: 4,
        failed_tests: vec![f_b.clone(), f_a.clone(), f_b.clone()],
        excluded_flaky_tests: vec![fl_a.clone(), fl_b.clone()],
        duration_ms: 50,
    };
    let sh_pass = make_shard_data(
        ShardSpec::new(1, 2).unwrap(),
        1,
        d_exit4.clone(),
        vec![v_missed],
        b_pass,
        false,
    );
    let sh_fail = make_shard_data(
        ShardSpec::new(2, 2).unwrap(),
        1,
        d_exit4,
        vec![],
        b_fail,
        true,
    );
    let merged_fail = merge_shards_in_memory(vec![sh_pass, sh_fail], &metrics).unwrap();
    assert_eq!(merged_fail.report.exit_code, ExitCode::BaselineFailure);
    assert!(!merged_fail.report.baseline.passed);
    assert_eq!(merged_fail.report.baseline.failed_tests, vec![f_a, f_b]);
    assert_eq!(
        merged_fail.report.baseline.excluded_flaky_tests,
        vec![fl_a, fl_b]
    );
    assert_eq!(merged_fail.report.baseline.duration_ms, 50);

    // Case 4: Verdict::Declined -> exit 5 takes precedence over Missed (2) and Timeout (3).
    let d_dec = make_outcome(1, 10, Verdict::Declined, 1);
    let d_miss = make_outcome(2, 11, Verdict::Missed, 2);
    let d_to = make_outcome(3, 12, Verdict::Timeout, 3);
    let dig5 = compute_viable_set_digest([
        (d_dec.mutant_id.unwrap(), &d_dec.fingerprint),
        (d_miss.mutant_id.unwrap(), &d_miss.fingerprint),
        (d_to.mutant_id.unwrap(), &d_to.fingerprint),
    ]);
    let s5_1 = make_shard_data(
        ShardSpec::new(1, 2).unwrap(),
        3,
        dig5.clone(),
        vec![d_dec],
        passing_baseline(2, 10),
        false,
    );
    let s5_2 = make_shard_data(
        ShardSpec::new(2, 2).unwrap(),
        3,
        dig5,
        vec![d_miss, d_to],
        passing_baseline(2, 12),
        false,
    );
    let merged_dec = merge_shards_in_memory(vec![s5_1, s5_2], &metrics).unwrap();
    assert_eq!(merged_dec.report.exit_code, ExitCode::Declined);

    // Case 5: Timeout alone -> exit 3.
    let t_only = make_outcome(1, 20, Verdict::Timeout, 50);
    let dig3 = compute_viable_set_digest([(t_only.mutant_id.unwrap(), &t_only.fingerprint)]);
    let st = make_shard_data(
        ShardSpec::new(1, 1).unwrap(),
        1,
        dig3,
        vec![t_only],
        passing_baseline(1, 10),
        false,
    );
    let merged_to = merge_shards_in_memory(vec![st], &metrics).unwrap();
    assert_eq!(merged_to.report.exit_code, ExitCode::Timeout);
}

#[test]
fn vector2_fail_closed_aborts_create_zero_output_and_record_metrics() {
    let ws = tempfile::tempdir().unwrap();
    let (_provider, reader, metrics) = new_metrics();

    let v1 = make_outcome(1, 1, Verdict::Caught, 10);
    let v2 = make_outcome(2, 2, Verdict::Missed, 12);
    let unv = make_outcome(50, 50, Verdict::Unviable, 0);
    let digest = compute_viable_set_digest([
        (v1.mutant_id.unwrap(), &v1.fingerprint),
        (v2.mutant_id.unwrap(), &v2.fingerprint),
    ]);

    let valid_s1 = make_shard_data(
        ShardSpec::new(1, 2).unwrap(),
        2,
        digest.clone(),
        vec![unv.clone(), v1.clone()],
        passing_baseline(3, 10),
        false,
    );
    let valid_s2 = make_shard_data(
        ShardSpec::new(2, 2).unwrap(),
        2,
        digest.clone(),
        vec![unv.clone(), v2.clone()],
        passing_baseline(3, 15),
        false,
    );

    // 1. Empty inputs
    let out_empty =
        MergeOutputPaths::from_output_dir(WorkspaceRelPath::try_from("out_empty").unwrap())
            .unwrap();
    assert!(matches!(
        prepare_merged_shards(ws.path(), &[], &out_empty, &metrics),
        Err(ReportError::MergeAborted { .. })
    ));
    assert!(!ws.path().join("out_empty").exists());

    // 2. --output outcomes.jsonl self-collision
    assert!(matches!(
        MergeOutputPaths::from_report_file(
            WorkspaceRelPath::try_from("bad/outcomes.jsonl").unwrap()
        ),
        Err(ReportError::MergeAborted { .. })
    ));

    // 3. In-memory validation & deduplication fail-closed matrix
    let mut bad_cases: Vec<(&str, Vec<ShardInputData>)> = Vec::new();

    // Missing scope.shard
    let mut no_shard = valid_s1.clone();
    no_shard.report.scope.shard = None;
    no_shard.report.scope.shard_viable_total = None;
    no_shard.report.scope.shard_set_digest = None;
    bad_cases.push(("missing_shard", vec![no_shard]));

    // Missing shard_viable_total / shard_set_digest
    let mut no_meta = valid_s1.clone();
    no_meta.report.scope.shard_viable_total = None;
    no_meta.report.scope.shard_set_digest = None;
    bad_cases.push(("missing_shard_meta", vec![no_meta, valid_s2.clone()]));

    // Missing shard gap (1/3, 3/3)
    let mut gap1 = valid_s1.clone();
    gap1.report.scope.shard = Some(ShardSpec::new(1, 3).unwrap());
    let mut gap3 = valid_s2.clone();
    gap3.report.scope.shard = Some(ShardSpec::new(3, 3).unwrap());
    bad_cases.push(("missing_gap", vec![gap1, gap3]));

    // Duplicate shard index (1/2, 1/2)
    bad_cases.push(("dup_index", vec![valid_s1.clone(), valid_s1.clone()]));

    // Mismatched shard_total (1/2, 2/3)
    let mut mismatch_total = valid_s2.clone();
    mismatch_total.report.scope.shard = Some(ShardSpec::new(2, 3).unwrap());
    bad_cases.push(("mismatch_total", vec![valid_s1.clone(), mismatch_total]));

    // Mismatched shard_viable_total
    let mut mismatch_viable = valid_s2.clone();
    mismatch_viable.report.scope.shard_viable_total = Some(99);
    bad_cases.push(("mismatch_viable", vec![valid_s1.clone(), mismatch_viable]));

    // Mismatched shard_set_digest
    let mut mismatch_digest = valid_s2.clone();
    mismatch_digest.report.scope.shard_set_digest = Some(fp_for(9999));
    bad_cases.push(("mismatch_digest", vec![valid_s1.clone(), mismatch_digest]));

    // Silent-drop viable count mismatch (merged viable = 1, expected = 2)
    let drop_s2 = make_shard_data(
        ShardSpec::new(2, 2).unwrap(),
        2,
        digest.clone(),
        vec![unv.clone()],
        passing_baseline(3, 15),
        false,
    );
    bad_cases.push(("silent_drop", vec![valid_s1.clone(), drop_s2]));

    // Same-count substituted viable mutant (digest mismatch!)
    let v_sub = make_outcome(9, 999, Verdict::Caught, 12);
    let sub_s2 = make_shard_data(
        ShardSpec::new(2, 2).unwrap(),
        2,
        digest.clone(),
        vec![unv.clone(), v_sub],
        passing_baseline(3, 15),
        false,
    );
    bad_cases.push(("substituted_mutant", vec![valid_s1.clone(), sub_s2]));

    // Mismatched schema_version
    let mut bad_ver = valid_s2.clone();
    bad_ver.report.schema_version = 99;
    bad_cases.push(("bad_schema_ver", vec![valid_s1.clone(), bad_ver]));

    // Mismatched scope.packages
    let mut bad_pkgs = valid_s2.clone();
    bad_pkgs.report.scope.packages = vec!["other".to_owned()];
    bad_cases.push(("bad_packages", vec![valid_s1.clone(), bad_pkgs]));

    // Mismatched scope.files
    let mut bad_files = valid_s2.clone();
    bad_files.report.scope.files = vec![WorkspaceRelPath::try_from("src/lib.rs").unwrap()];
    bad_cases.push(("bad_files", vec![valid_s1.clone(), bad_files]));

    // Mismatched scope.diff_scoped
    let mut bad_diff = valid_s2.clone();
    bad_diff.report.scope.diff_scoped = true;
    bad_cases.push(("bad_diff_scoped", vec![valid_s1.clone(), bad_diff]));

    // Mismatched skips_by_category
    let mut bad_skips = valid_s2.clone();
    bad_skips
        .report
        .skips_by_category
        .increment(SkipCategory::UnsafeBlock);
    bad_cases.push(("bad_skips", vec![valid_s1.clone(), bad_skips]));

    // Mismatched excluded_targets
    let mut bad_excl = valid_s2.clone();
    bad_excl.report.excluded_targets.proc_macro = 1;
    bad_cases.push(("bad_excluded", vec![valid_s1.clone(), bad_excl]));

    // Mismatched score_series_break
    let mut bad_break = valid_s2.clone();
    bad_break.report.score_series_break = Some(ScoreSeriesBreak {
        previous_series_id: fp_for(1000),
        current_series_id: fp_for(2000),
        reasons: vec![ScoreSeriesBreakReason::OperatorAdded],
    });
    bad_cases.push(("bad_series_break", vec![valid_s1.clone(), bad_break]));

    // Mismatched baseline.tests_total
    let mut bad_tests = valid_s2.clone();
    bad_tests.report.baseline.tests_total = 99;
    bad_cases.push(("bad_tests_total", vec![valid_s1.clone(), bad_tests]));

    // Truncated outcomes.jsonl count vs verdicts.total()
    let mut trunc = valid_s2.clone();
    trunc.outcomes.pop();
    bad_cases.push(("truncated_outcomes", vec![valid_s1.clone(), trunc]));

    // Duplicate fingerprint within same shard
    let dup_fp = make_shard_data(
        ShardSpec::new(2, 2).unwrap(),
        2,
        digest.clone(),
        vec![v2.clone(), v2.clone()],
        passing_baseline(3, 15),
        false,
    );
    bad_cases.push(("dup_fp_same_shard", vec![valid_s1.clone(), dup_fp]));

    // Duplicate mutant_id with different fingerprint within same shard
    let mut v2_alt_fp = v2.clone();
    v2_alt_fp.fingerprint = fp_for(777);
    let dup_id_same = make_shard_data(
        ShardSpec::new(2, 2).unwrap(),
        2,
        digest.clone(),
        vec![v2.clone(), v2_alt_fp.clone()],
        passing_baseline(3, 15),
        false,
    );
    bad_cases.push(("dup_id_same_shard", vec![valid_s1.clone(), dup_id_same]));

    // Same mutant_id mapped to different fingerprint across shards
    let mut v1_other_fp = v1.clone();
    v1_other_fp.fingerprint = fp_for(888);
    let cross_id = make_shard_data(
        ShardSpec::new(2, 2).unwrap(),
        2,
        digest.clone(),
        vec![v1_other_fp],
        passing_baseline(3, 15),
        false,
    );
    bad_cases.push(("cross_id_fp_conflict", vec![valid_s1.clone(), cross_id]));

    // Overlapping viable mutant across shards
    let overlap_viable = make_shard_data(
        ShardSpec::new(2, 2).unwrap(),
        2,
        digest.clone(),
        vec![unv.clone(), v1.clone(), v2.clone()],
        passing_baseline(3, 15),
        false,
    );
    bad_cases.push(("overlap_viable", vec![valid_s1.clone(), overlap_viable]));

    // Conflicting verdict on shared unviable fingerprint
    let mut unv_conflict = unv.clone();
    unv_conflict.verdict = Verdict::Equivalent;
    let conflict_s2 = make_shard_data(
        ShardSpec::new(2, 2).unwrap(),
        2,
        digest.clone(),
        vec![unv_conflict, v2.clone()],
        passing_baseline(3, 15),
        false,
    );
    bad_cases.push((
        "conflict_workspace_wide",
        vec![valid_s1.clone(), conflict_s2],
    ));

    // Conflicting metadata (line) on shared unviable fingerprint
    let mut unv_meta_conflict = unv;
    unv_meta_conflict.line = 999;
    let meta_conflict_s2 = make_shard_data(
        ShardSpec::new(2, 2).unwrap(),
        2,
        digest,
        vec![unv_meta_conflict, v2],
        passing_baseline(3, 15),
        false,
    );
    bad_cases.push((
        "conflict_workspace_wide_meta",
        vec![valid_s1.clone(), meta_conflict_s2],
    ));

    let aborts_before = counter_sum(&reader, "merge.abort_total");
    let case_count = bad_cases.len() as u64;
    for (name, shards) in bad_cases {
        let res = merge_shards_in_memory(shards, &metrics);
        assert!(res.is_err(), "expected abort for case '{name}'");
    }
    assert_eq!(
        counter_sum(&reader, "merge.abort_total") - aborts_before,
        case_count
    );

    // 4. Filesystem-level fail-closed cases (aliasing, missing sibling, depth limit, oversize, symlinks)
    let s1_dir = WorkspaceRelPath::try_from("fs_s1").unwrap();
    let s2_dir = WorkspaceRelPath::try_from("fs_s2").unwrap();
    write_run_artifacts_atomic(ws.path(), &s1_dir, &valid_s1.report, &valid_s1.outcomes).unwrap();
    write_run_artifacts_atomic(ws.path(), &s2_dir, &valid_s2.report, &valid_s2.outcomes).unwrap();

    // Aliasing: --output fs_s1/report.json
    let alias_file = MergeOutputPaths::from_report_file(
        WorkspaceRelPath::try_from("fs_s1/report.json").unwrap(),
    )
    .unwrap();
    assert!(matches!(
        prepare_merged_shards(
            ws.path(),
            &[s1_dir.clone(), s2_dir.clone()],
            &alias_file,
            &metrics
        ),
        Err(ReportError::MergeAborted { .. })
    ));

    // Aliasing: default target/turtles input dir
    let default_dir = WorkspaceRelPath::try_from("target/turtles").unwrap();
    write_run_artifacts_atomic(
        ws.path(),
        &default_dir,
        &valid_s1.report,
        &valid_s1.outcomes,
    )
    .unwrap();
    let alias_default = MergeOutputPaths::from_output_dir(default_dir.clone()).unwrap();
    assert!(matches!(
        prepare_merged_shards(
            ws.path(),
            &[default_dir, s2_dir.clone()],
            &alias_default,
            &metrics
        ),
        Err(ReportError::MergeAborted { .. })
    ));

    // Missing sibling outcomes.jsonl when verdicts.total() > 0
    let missing_sib_dir = WorkspaceRelPath::try_from("missing_sib").unwrap();
    fs::create_dir_all(ws.path().join("missing_sib")).unwrap();
    fs::write(
        ws.path().join("missing_sib/report.json"),
        valid_s1.report.to_json_pretty().unwrap(),
    )
    .unwrap();
    let out_miss =
        MergeOutputPaths::from_output_dir(WorkspaceRelPath::try_from("out_miss").unwrap()).unwrap();
    assert!(matches!(
        prepare_merged_shards(
            ws.path(),
            &[missing_sib_dir, s2_dir.clone()],
            &out_miss,
            &metrics
        ),
        Err(ReportError::MergeAborted { .. })
    ));
    assert!(!ws.path().join("out_miss").exists());

    // > 128 JSON depth in report.json and outcomes.jsonl
    let deep = format!("{}{}", "[".repeat(140), "]".repeat(140));
    fs::create_dir_all(ws.path().join("deep_rep")).unwrap();
    fs::write(ws.path().join("deep_rep/report.json"), &deep).unwrap();
    let depth_before = counter_sum(&reader, "json.depth_limit.rejected_total");
    let out_deep =
        MergeOutputPaths::from_output_dir(WorkspaceRelPath::try_from("out_deep").unwrap()).unwrap();
    assert!(matches!(
        prepare_merged_shards(
            ws.path(),
            &[WorkspaceRelPath::try_from("deep_rep").unwrap()],
            &out_deep,
            &metrics
        ),
        Err(ReportError::DepthLimitExceeded {
            artifact: "report.json",
            max_depth: 128,
        })
    ));
    assert!(!ws.path().join("out_deep").exists());

    fs::create_dir_all(ws.path().join("deep_out")).unwrap();
    fs::write(
        ws.path().join("deep_out/report.json"),
        valid_s1.report.to_json_pretty().unwrap(),
    )
    .unwrap();
    fs::write(ws.path().join("deep_out/outcomes.jsonl"), &deep).unwrap();
    assert!(matches!(
        prepare_merged_shards(
            ws.path(),
            &[WorkspaceRelPath::try_from("deep_out").unwrap()],
            &out_deep,
            &metrics
        ),
        Err(ReportError::DepthLimitExceeded {
            artifact: "outcomes.jsonl",
            max_depth: 128,
        })
    ));
    assert_eq!(
        counter_sum(&reader, "json.depth_limit.rejected_total") - depth_before,
        2
    );

    // Oversized outcomes.jsonl (> 128 MiB)
    fs::create_dir_all(ws.path().join("big_file")).unwrap();
    fs::write(
        ws.path().join("big_file/report.json"),
        valid_s1.report.to_json_pretty().unwrap(),
    )
    .unwrap();
    fs::File::create(ws.path().join("big_file/outcomes.jsonl"))
        .unwrap()
        .set_len(MAX_OUTCOMES_JSONL_BYTES as u64 + 1)
        .unwrap();
    assert!(matches!(
        prepare_merged_shards(
            ws.path(),
            &[WorkspaceRelPath::try_from("big_file").unwrap()],
            &out_deep,
            &metrics
        ),
        Err(ReportError::InputTooLarge {
            limit_bytes
        }) if limit_bytes == MAX_OUTCOMES_JSONL_BYTES
    ));

    // Unix symlink traps on input shard, sibling outcomes.jsonl, and output parent dir
    #[cfg(unix)]
    {
        use std::os::unix::fs::symlink;

        let outside = tempfile::tempdir().unwrap();
        let conf_before = counter_sum(&reader, "storage.confinement.rejected_total");

        // Input dir symlink
        symlink(outside.path(), ws.path().join("sym_in")).unwrap();
        assert!(matches!(
            prepare_merged_shards(
                ws.path(),
                &[WorkspaceRelPath::try_from("sym_in").unwrap()],
                &out_deep,
                &metrics
            ),
            Err(ReportError::PathContainment(
                PathContainmentError::SymlinkDetected { .. }
            ))
        ));

        // Sibling outcomes.jsonl symlink (even when verdicts.total() == 0)
        fs::create_dir_all(ws.path().join("sym_sib")).unwrap();
        fs::write(
            ws.path().join("sym_sib/report.json"),
            valid_s1.report.to_json_pretty().unwrap(),
        )
        .unwrap();
        let outside_outcomes = outside.path().join("out.jsonl");
        fs::write(&outside_outcomes, "").unwrap();
        symlink(&outside_outcomes, ws.path().join("sym_sib/outcomes.jsonl")).unwrap();
        assert!(matches!(
            prepare_merged_shards(
                ws.path(),
                &[WorkspaceRelPath::try_from("sym_sib").unwrap()],
                &out_deep,
                &metrics
            ),
            Err(ReportError::PathContainment(
                PathContainmentError::SymlinkDetected { .. }
            ))
        ));

        // Output parent dir symlink
        symlink(outside.path(), ws.path().join("sym_out")).unwrap();
        let sym_out_paths = MergeOutputPaths::from_output_dir(
            WorkspaceRelPath::try_from("sym_out/nested").unwrap(),
        )
        .unwrap();
        assert!(matches!(
            prepare_merged_shards(ws.path(), &[s1_dir, s2_dir], &sym_out_paths, &metrics),
            Err(ReportError::PathContainment(
                PathContainmentError::SymlinkDetected { .. }
            ))
        ));
        assert!(!outside.path().join("nested").exists());

        assert!(counter_sum(&reader, "storage.confinement.rejected_total") >= conf_before + 3);
    }
}

#[test]
fn merge_latency_budget() {
    let (_provider, _reader, metrics) = new_metrics();

    // 8 shards / 1,000 viable mutants + 20 workspace-wide unviable mutants duplicated across all 8 shards.
    let mut viable = Vec::with_capacity(1_000);
    for idx in 1..=1_000u32 {
        let verdict = match idx % 4 {
            0 => Verdict::Caught,
            1 => Verdict::Missed,
            2 => Verdict::NoCoverage,
            _ => Verdict::Timeout,
        };
        viable.push(make_outcome(idx, u64::from(idx), verdict, 5));
    }
    let digest = compute_viable_set_digest(
        viable
            .iter()
            .map(|o| (o.mutant_id.unwrap(), &o.fingerprint)),
    );

    let unviable: Vec<OutcomeRecord> = (1_001..=1_020u32)
        .map(|idx| make_outcome(idx, u64::from(idx), Verdict::Unviable, 0))
        .collect();

    let mut template_shards = Vec::with_capacity(8);
    for shard_idx in 1..=8u32 {
        let mut outcomes = unviable.clone();
        for (i, item) in viable.iter().enumerate() {
            if i % 8 == (shard_idx as usize - 1) {
                outcomes.push(item.clone());
            }
        }
        template_shards.push(make_shard_data(
            ShardSpec::new(shard_idx, 8).unwrap(),
            1_000,
            digest.clone(),
            outcomes,
            passing_baseline(64, 100),
            false,
        ));
    }

    // Warmup sample
    let warm = merge_shards_in_memory(template_shards.clone(), &metrics).unwrap();
    assert_eq!(warm.outcomes.len(), 1_020);
    assert_eq!(warm.dedup_count, 20 * 7);

    // 21 measured samples
    let mut samples_ms = Vec::with_capacity(21);
    for _ in 0..21 {
        let input = template_shards.clone();
        let started = Instant::now();
        let merged = merge_shards_in_memory(input, &metrics).unwrap();
        let elapsed_ms = started.elapsed().as_secs_f64() * 1000.0;
        assert_eq!(merged.outcomes.len(), 1_020);
        samples_ms.push(elapsed_ms);
    }

    samples_ms.sort_by(|a, b| a.total_cmp(b));
    let p50 = samples_ms[10];
    let p95 = samples_ms[19];
    let p99 = samples_ms[20];

    eprintln!(
        "merge_latency_budget (8 shards / 1000 viable + 20 unviable): p50={p50:.3}ms p95={p95:.3}ms p99={p99:.3}ms"
    );

    #[cfg(not(debug_assertions))]
    {
        assert!(p50 <= 25.0, "release merge p50 {p50:.3}ms exceeded 25ms");
        assert!(p95 <= 40.0, "release merge p95 {p95:.3}ms exceeded 40ms");
        assert!(p99 <= 60.0, "release merge p99 {p99:.3}ms exceeded 60ms");
    }
    #[cfg(debug_assertions)]
    {
        assert!(
            p99 <= 500.0,
            "debug/instrumented merge p99 {p99:.3}ms exceeded 500ms ceiling"
        );
    }
}

proptest! {
    #[test]
    fn arbitrary_shard_counts_and_permutations_yield_byte_identical_outcomes(
        viable_count in 0usize..=32,
        shard_total in 1u32..=8,
        rotate in 0usize..=16,
    ) {
        let ws = tempfile::tempdir().unwrap();
        let (_provider, _reader, metrics) = new_metrics();

        let viable: Vec<OutcomeRecord> = (1..=viable_count as u32)
            .map(|i| {
                let v = match i % 3 {
                    0 => Verdict::Caught,
                    1 => Verdict::Missed,
                    _ => Verdict::NoCoverage,
                };
                make_outcome(i, u64::from(i), v, u64::from(i))
            })
            .collect();
        let digest = compute_viable_set_digest(viable.iter().map(|o| (o.mutant_id.unwrap(), &o.fingerprint)));

        let mut shards = Vec::with_capacity(shard_total as usize);
        for k in 1..=shard_total {
            let mut outcomes = vec![make_outcome(1000, 1000, Verdict::Unviable, u64::from(k * 10))];
            let mut slice_count = 0usize;
            for (idx, item) in viable.iter().enumerate() {
                if idx % (shard_total as usize) == (k as usize - 1) {
                    outcomes.push(item.clone());
                    slice_count += 1;
                }
            }
            let baseline = if slice_count == 0 {
                skipped_baseline()
            } else {
                passing_baseline(4, 10)
            };
            shards.push(make_shard_data(
                ShardSpec::new(k, shard_total).unwrap(),
                viable_count as u64,
                digest.clone(),
                outcomes,
                baseline,
                false,
            ));
        }

        let merged_a = merge_shards_in_memory(shards.clone(), &metrics).unwrap();
        let mut permuted = shards;
        let shift = rotate % permuted.len();
        permuted.rotate_left(shift);
        permuted.reverse();
        let merged_b = merge_shards_in_memory(permuted, &metrics).unwrap();

        prop_assert_eq!(&merged_a.report.verdicts, &merged_b.report.verdicts);
        prop_assert_eq!(merged_a.report.exit_code, merged_b.report.exit_code);
        prop_assert_eq!(&merged_a.outcomes, &merged_b.outcomes);

        let out_a = MergeOutputPaths::from_output_dir(WorkspaceRelPath::try_from("a").unwrap()).unwrap();
        let out_b = MergeOutputPaths::from_output_dir(WorkspaceRelPath::try_from("b").unwrap()).unwrap();
        persist_merged_shards(ws.path(), &out_a, merged_a, 0.1, &metrics).unwrap();
        persist_merged_shards(ws.path(), &out_b, merged_b, 0.1, &metrics).unwrap();
        prop_assert_eq!(
            fs::read(ws.path().join("a/outcomes.jsonl")).unwrap(),
            fs::read(ws.path().join("b/outcomes.jsonl")).unwrap()
        );
    }
}

#[test]
fn unspliced_equivalent_and_declined_outcomes_collapse_and_preserve_report_fields() {
    let (_provider, _reader, metrics) = new_metrics();

    // 1. Unspliced Equivalent (mutant_id: None) replicated across both shards collapses cleanly
    //    without perturbing shard_viable_total or shard_set_digest, and populates sorted equivalent_ids.
    let eq_a = make_unspliced_outcome(10, 500, Verdict::Equivalent, "symmetric branch");
    let eq_b = make_unspliced_outcome(14, 501, Verdict::Equivalent, "dead fallback");
    let v1 = make_outcome(1, 1, Verdict::Caught, 10);
    let v2 = make_outcome(2, 2, Verdict::Caught, 12);
    let digest = compute_viable_set_digest([
        (v1.mutant_id.unwrap(), &v1.fingerprint),
        (v2.mutant_id.unwrap(), &v2.fingerprint),
    ]);

    let s1 = make_shard_data(
        ShardSpec::new(1, 2).unwrap(),
        2,
        digest.clone(),
        vec![eq_a.clone(), eq_b.clone(), v1],
        passing_baseline(2, 10),
        false,
    );
    let s2 = make_shard_data(
        ShardSpec::new(2, 2).unwrap(),
        2,
        digest,
        vec![eq_a.clone(), eq_b.clone(), v2],
        passing_baseline(2, 15),
        false,
    );

    let merged = merge_shards_in_memory(vec![s2, s1], &metrics).unwrap();
    assert_eq!(merged.dedup_count, 2);
    assert_eq!(merged.report.exit_code, ExitCode::Success);
    assert_eq!(merged.report.verdicts.caught, 2);
    assert_eq!(merged.report.verdicts.equivalent, 2);
    assert_eq!(merged.report.declined_reason, None);
    let mut expected_eq_ids = vec![eq_a.fingerprint.clone(), eq_b.fingerprint.clone()];
    expected_eq_ids.sort();
    assert_eq!(merged.report.equivalent_ids, expected_eq_ids);
    assert!(
        merged
            .outcomes
            .iter()
            .filter(|o| o.verdict == Verdict::Equivalent)
            .all(|o| o.mutant_id.is_none() && o.status_reason.is_some())
    );

    // 2. Unspliced pre-splice Declined outcomes collapse across shards and preserve/join declined_reason.
    let dec = make_unspliced_outcome(
        20,
        600,
        Verdict::Declined,
        "candidate mutant count 5 exceeds max_mutants 2",
    );
    let empty_digest = compute_viable_set_digest(std::iter::empty());
    let mut d1 = make_shard_data(
        ShardSpec::new(1, 2).unwrap(),
        0,
        empty_digest.clone(),
        vec![dec.clone(), eq_a.clone()],
        skipped_baseline(),
        false,
    );
    d1.report.declined_reason = Some("shard 1 cap exceeded".to_owned());
    let mut d2 = make_shard_data(
        ShardSpec::new(2, 2).unwrap(),
        0,
        empty_digest,
        vec![dec, eq_a],
        skipped_baseline(),
        false,
    );
    d2.report.declined_reason = Some("shard 2 cap exceeded".to_owned());

    let merged_declined = merge_shards_in_memory(vec![d2, d1], &metrics).unwrap();
    assert_eq!(merged_declined.dedup_count, 2);
    assert_eq!(merged_declined.report.exit_code, ExitCode::Declined);
    assert_eq!(merged_declined.report.verdicts.declined, 1);
    assert_eq!(merged_declined.report.verdicts.equivalent, 1);
    assert_eq!(
        merged_declined.report.declined_reason.as_deref(),
        Some("shard 1 cap exceeded; shard 2 cap exceeded")
    );
}

#[test]
fn scoped_shards_merge_preserving_scope_and_abort_fail_closed_on_package_or_file_mismatch() {
    let ws = tempfile::tempdir().unwrap();
    let (_provider, reader, metrics) = new_metrics();

    let v1 = make_outcome(1, 1, Verdict::Caught, 10);
    let v2 = make_outcome(2, 2, Verdict::Caught, 12);
    let digest = compute_viable_set_digest([
        (v1.mutant_id.unwrap(), &v1.fingerprint),
        (v2.mutant_id.unwrap(), &v2.fingerprint),
    ]);

    let scoped_files = vec![
        WorkspaceRelPath::try_from("crates/alpha/src/lib.rs").unwrap(),
        WorkspaceRelPath::try_from("crates/alpha/src/math.rs").unwrap(),
    ];
    let mut s1 = make_shard_data(
        ShardSpec::new(1, 2).unwrap(),
        2,
        digest.clone(),
        vec![v1],
        passing_baseline(2, 10),
        false,
    );
    s1.report.scope.packages = vec!["alpha".to_owned()];
    s1.report.scope.files = scoped_files.clone();

    let mut s2 = make_shard_data(
        ShardSpec::new(2, 2).unwrap(),
        2,
        digest,
        vec![v2],
        passing_baseline(2, 12),
        false,
    );
    s2.report.scope.packages = vec!["alpha".to_owned()];
    s2.report.scope.files = scoped_files.clone();

    let s1_dir = WorkspaceRelPath::try_from("scoped_s1").unwrap();
    let s2_dir = WorkspaceRelPath::try_from("scoped_s2").unwrap();
    write_run_artifacts_atomic(ws.path(), &s1_dir, &s1.report, &s1.outcomes).unwrap();
    write_run_artifacts_atomic(ws.path(), &s2_dir, &s2.report, &s2.outcomes).unwrap();

    // Matching scoped shards merge cleanly and preserve scope.packages + scope.files.
    let ok_out =
        MergeOutputPaths::from_output_dir(WorkspaceRelPath::try_from("scoped_ok").unwrap())
            .unwrap();
    let merged =
        merge_shard_inputs(ws.path(), &[s1_dir.clone(), s2_dir], &ok_out, &metrics).unwrap();
    assert_eq!(merged.report.scope.packages, vec!["alpha".to_owned()]);
    assert_eq!(merged.report.scope.files, scoped_files);

    // Mismatched scope.files fails closed with zero disk output and increments merge.abort_total.
    let mut s2_other_files = s2.clone();
    s2_other_files.report.scope.files =
        vec![WorkspaceRelPath::try_from("crates/alpha/src/lib.rs").unwrap()];
    let s2_bad_files_dir = WorkspaceRelPath::try_from("scoped_s2_bad_files").unwrap();
    write_run_artifacts_atomic(
        ws.path(),
        &s2_bad_files_dir,
        &s2_other_files.report,
        &s2_other_files.outcomes,
    )
    .unwrap();

    let aborts_before = counter_sum(&reader, "merge.abort_total");
    let bad_files_out =
        MergeOutputPaths::from_output_dir(WorkspaceRelPath::try_from("out_bad_files").unwrap())
            .unwrap();
    assert!(matches!(
        merge_shard_inputs(
            ws.path(),
            &[s1_dir.clone(), s2_bad_files_dir],
            &bad_files_out,
            &metrics
        ),
        Err(ReportError::MergeAborted { .. })
    ));
    assert!(!ws.path().join("out_bad_files").exists());

    // Mismatched scope.packages fails closed with zero disk output and increments merge.abort_total.
    let mut s2_other_pkgs = s2;
    s2_other_pkgs.report.scope.packages = vec!["alpha".to_owned(), "beta".to_owned()];
    let s2_bad_pkgs_dir = WorkspaceRelPath::try_from("scoped_s2_bad_pkgs").unwrap();
    write_run_artifacts_atomic(
        ws.path(),
        &s2_bad_pkgs_dir,
        &s2_other_pkgs.report,
        &s2_other_pkgs.outcomes,
    )
    .unwrap();

    let bad_pkgs_out =
        MergeOutputPaths::from_output_dir(WorkspaceRelPath::try_from("out_bad_pkgs").unwrap())
            .unwrap();
    assert!(matches!(
        merge_shard_inputs(
            ws.path(),
            &[s1_dir, s2_bad_pkgs_dir],
            &bad_pkgs_out,
            &metrics
        ),
        Err(ReportError::MergeAborted { .. })
    ));
    assert!(!ws.path().join("out_bad_pkgs").exists());
    assert_eq!(counter_sum(&reader, "merge.abort_total") - aborts_before, 2);
}

#[test]
fn merge_rejects_mismatched_exclusions_and_test_filters() {
    let ws = tempfile::tempdir().unwrap();
    let (_provider, reader, metrics) = new_metrics();

    let m1 = make_outcome(1, 1, Verdict::Caught, 10);
    let m2 = make_outcome(2, 2, Verdict::Missed, 12);
    let digest = compute_viable_set_digest([
        (m1.mutant_id.unwrap(), &m1.fingerprint),
        (m2.mutant_id.unwrap(), &m2.fingerprint),
    ]);

    let mut s1 = make_shard_data(
        ShardSpec::new(1, 2).unwrap(),
        2,
        digest.clone(),
        vec![m1],
        passing_baseline(2, 20),
        false,
    );
    let mut s2 = make_shard_data(
        ShardSpec::new(2, 2).unwrap(),
        2,
        digest,
        vec![m2],
        passing_baseline(2, 22),
        false,
    );

    let ef = vec![ExcludeFilePattern::try_from("src/gen/**").unwrap()];
    let er = vec![ExcludeRegexPattern::try_from("^demo::legacy_").unwrap()];
    let tf = vec![TestFilterPattern::try_from("math::").unwrap()];
    let et = vec![TestFilterPattern::try_from("slow").unwrap()];
    let ux = UserExclusionSummary {
        files_excluded: 1,
        file_sites_excluded: 4,
        include_re_sites_excluded: 0,
        regex_sites_excluded: 2,
    };

    for shard in [&mut s1, &mut s2] {
        shard.report.scope.exclude_files = ef.clone();
        shard.report.scope.exclude_re = er.clone();
        shard.report.scope.test_filters = tf.clone();
        shard.report.scope.exclude_tests = et.clone();
        shard.report.user_exclusions = ux;
    }

    let s1_dir = WorkspaceRelPath::try_from("filt_s1").unwrap();
    let s2_dir = WorkspaceRelPath::try_from("filt_s2").unwrap();
    write_run_artifacts_atomic(ws.path(), &s1_dir, &s1.report, &s1.outcomes).unwrap();
    write_run_artifacts_atomic(ws.path(), &s2_dir, &s2.report, &s2.outcomes).unwrap();

    // Matching exclusions and test filters merge cleanly and preserve all metadata.
    let ok_out =
        MergeOutputPaths::from_output_dir(WorkspaceRelPath::try_from("out_filt_ok").unwrap())
            .unwrap();
    let merged =
        merge_shard_inputs(ws.path(), &[s1_dir.clone(), s2_dir], &ok_out, &metrics).unwrap();
    assert_eq!(merged.report.scope.exclude_files, ef);
    assert_eq!(merged.report.scope.exclude_re, er);
    assert_eq!(merged.report.scope.test_filters, tf);
    assert_eq!(merged.report.scope.exclude_tests, et);
    assert_eq!(merged.report.user_exclusions, ux);

    // Every individual mismatch must abort fail-closed with zero disk output.
    type ShardMutator = fn(&mut ShardInputData);
    let mismatches: [(&str, ShardMutator); 5] = [
        ("exclude_files", |s| {
            s.report.scope.exclude_files =
                vec![ExcludeFilePattern::try_from("src/other.rs").unwrap()];
        }),
        ("exclude_re", |s| {
            s.report.scope.exclude_re = vec![ExcludeRegexPattern::try_from("other_fn").unwrap()];
        }),
        ("test_filters", |s| {
            s.report.scope.test_filters = vec![TestFilterPattern::try_from("other_test").unwrap()];
        }),
        ("exclude_tests", |s| {
            s.report.scope.exclude_tests = vec![TestFilterPattern::try_from("fast").unwrap()];
        }),
        ("user_exclusions", |s| {
            s.report.user_exclusions.regex_sites_excluded += 1;
        }),
    ];

    let aborts_before = counter_sum(&reader, "merge.abort_total");
    let expected_aborts = mismatches.len() as u64;
    for (label, mutate) in mismatches {
        let mut bad_s2 = s2.clone();
        mutate(&mut bad_s2);
        let bad_dir = WorkspaceRelPath::try_from(format!("bad_{label}")).unwrap();
        write_run_artifacts_atomic(ws.path(), &bad_dir, &bad_s2.report, &bad_s2.outcomes).unwrap();
        let out_rel = WorkspaceRelPath::try_from(format!("out_bad_{label}")).unwrap();
        let out_paths = MergeOutputPaths::from_output_dir(out_rel).unwrap();
        let err = merge_shard_inputs(ws.path(), &[s1_dir.clone(), bad_dir], &out_paths, &metrics)
            .unwrap_err();
        assert!(
            matches!(err, ReportError::MergeAborted { .. }),
            "expected MergeAborted for {label}, got {err:?}"
        );
        assert!(!ws.path().join(format!("out_bad_{label}")).exists());
    }
    assert_eq!(
        counter_sum(&reader, "merge.abort_total") - aborts_before,
        expected_aborts
    );
}

#[test]
fn merged_report_recomputes_total_mutation_score_and_preserves_snippets() {
    let ws = tempfile::tempdir().unwrap();
    let (_provider, _reader, metrics) = new_metrics();

    let o1 = make_outcome(1, 101, Verdict::Caught, 12);
    let o2 = make_outcome(2, 102, Verdict::Caught, 14);
    let o3 = make_outcome(3, 103, Verdict::Missed, 16);
    let o4 = make_outcome(4, 104, Verdict::NoCoverage, 0);
    let eq = make_unspliced_outcome(20, 200, Verdict::Equivalent, "idempotent");

    let digest = compute_viable_set_digest([
        (o1.mutant_id.unwrap(), &o1.fingerprint),
        (o2.mutant_id.unwrap(), &o2.fingerprint),
        (o3.mutant_id.unwrap(), &o3.fingerprint),
        (o4.mutant_id.unwrap(), &o4.fingerprint),
    ]);

    let mut s1 = make_shard_data(
        ShardSpec::new(1, 2).unwrap(),
        4,
        digest.clone(),
        vec![o1.clone(), o3.clone(), eq.clone()],
        passing_baseline(2, 10),
        false,
    );
    s1.report.skips_by_category.disjoint_bitflag = 3;

    let mut s2 = make_shard_data(
        ShardSpec::new(2, 2).unwrap(),
        4,
        digest,
        vec![o2.clone(), o4.clone(), eq.clone()],
        passing_baseline(2, 12),
        false,
    );
    s2.report.skips_by_category.disjoint_bitflag = 3;

    let s1_dir = WorkspaceRelPath::try_from("shard1").unwrap();
    let s2_dir = WorkspaceRelPath::try_from("shard2").unwrap();
    write_run_artifacts_atomic(ws.path(), &s1_dir, &s1.report, &s1.outcomes).unwrap();
    write_run_artifacts_atomic(ws.path(), &s2_dir, &s2.report, &s2.outcomes).unwrap();

    let out_paths =
        MergeOutputPaths::from_output_dir(WorkspaceRelPath::try_from("merged").unwrap()).unwrap();
    let merged = merge_shard_inputs(ws.path(), &[s1_dir.clone(), s2_dir], &out_paths, &metrics)
        .expect("merge must succeed");

    assert_eq!(merged.report.schema_version, REPORT_SCHEMA_VERSION);
    assert_eq!(merged.report.total, 5);
    assert_eq!(merged.report.verdicts.total(), 5);
    assert_eq!(merged.report.verdicts.scorable_total(), 4);
    assert!((merged.report.mutation_score.unwrap() - 50.0).abs() < 1e-12);
    assert_eq!(merged.report.skips_by_category.disjoint_bitflag, 3);
    assert!(merged.outcomes.iter().all(|o| o.source_snippet.is_some()));

    // Conflicting `source_snippet` on duplicated workspace-wide Equivalent outcome must abort fail-closed.
    let mut bad_eq = eq;
    bad_eq.source_snippet = Some("different snippet".to_owned());
    let mut s2_bad = s2;
    s2_bad.outcomes[2] = bad_eq;
    let s2_bad_dir = WorkspaceRelPath::try_from("shard2_bad_snippet").unwrap();
    write_run_artifacts_atomic(ws.path(), &s2_bad_dir, &s2_bad.report, &s2_bad.outcomes).unwrap();
    let bad_out =
        MergeOutputPaths::from_output_dir(WorkspaceRelPath::try_from("merged_bad").unwrap())
            .unwrap();
    assert!(matches!(
        merge_shard_inputs(ws.path(), &[s1_dir, s2_bad_dir], &bad_out, &metrics),
        Err(ReportError::MergeAborted { .. })
    ));
}

#[test]
fn merged_outcomes_enforce_enclosing_item_path_parity_and_conflict_rejection() {
    let ws = tempfile::tempdir().unwrap();
    let (_provider, reader, metrics) = new_metrics();

    let o1 = make_outcome(1, 301, Verdict::Caught, 10);
    let o2 = make_outcome(2, 302, Verdict::Missed, 12);
    let unviable = make_outcome(3, 303, Verdict::Unviable, 0);
    let eq = make_unspliced_outcome(25, 304, Verdict::Equivalent, "idempotent");

    let digest = compute_viable_set_digest([
        (o1.mutant_id.unwrap(), &o1.fingerprint),
        (o2.mutant_id.unwrap(), &o2.fingerprint),
    ]);

    let s1 = make_shard_data(
        ShardSpec::new(1, 2).unwrap(),
        2,
        digest.clone(),
        vec![o1.clone(), unviable.clone(), eq.clone()],
        passing_baseline(2, 10),
        false,
    );
    let s2 = make_shard_data(
        ShardSpec::new(2, 2).unwrap(),
        2,
        digest,
        vec![o2.clone(), unviable.clone(), eq.clone()],
        passing_baseline(2, 11),
        false,
    );

    let s1_dir = WorkspaceRelPath::try_from("sym_s1").unwrap();
    let s2_dir = WorkspaceRelPath::try_from("sym_s2").unwrap();
    write_run_artifacts_atomic(ws.path(), &s1_dir, &s1.report, &s1.outcomes).unwrap();
    write_run_artifacts_atomic(ws.path(), &s2_dir, &s2.report, &s2.outcomes).unwrap();

    let ok_out =
        MergeOutputPaths::from_output_dir(WorkspaceRelPath::try_from("sym_merged").unwrap())
            .unwrap();
    let merged =
        merge_shard_inputs(ws.path(), &[s1_dir.clone(), s2_dir], &ok_out, &metrics).unwrap();
    assert_eq!(merged.dedup_count, 2);
    assert_eq!(merged.outcomes.len(), 4);
    assert!(
        merged
            .outcomes
            .iter()
            .all(|o| o.enclosing_item_path.is_some()),
        "merged outcomes must preserve enclosing_item_path across all records"
    );

    let persisted =
        read_outcomes_jsonl(fs::File::open(ws.path().join("sym_merged/outcomes.jsonl")).unwrap())
            .unwrap();
    assert_eq!(persisted, merged.outcomes);

    // Mismatched enclosing_item_path on duplicated workspace-wide Equivalent outcome must abort fail-closed.
    let aborts_before = counter_sum(&reader, "merge.abort_total");
    let mut s2_bad_eq = s2.clone();
    s2_bad_eq.outcomes[2].enclosing_item_path = Some("demo::different_fn".to_owned());
    let s2_bad_eq_dir = WorkspaceRelPath::try_from("sym_s2_bad_eq").unwrap();
    write_run_artifacts_atomic(
        ws.path(),
        &s2_bad_eq_dir,
        &s2_bad_eq.report,
        &s2_bad_eq.outcomes,
    )
    .unwrap();
    let bad_eq_out =
        MergeOutputPaths::from_output_dir(WorkspaceRelPath::try_from("sym_bad_eq").unwrap())
            .unwrap();
    assert!(matches!(
        merge_shard_inputs(
            ws.path(),
            &[s1_dir.clone(), s2_bad_eq_dir],
            &bad_eq_out,
            &metrics
        ),
        Err(ReportError::MergeAborted { .. })
    ));
    assert!(!ws.path().join("sym_bad_eq").exists());

    // Mismatched enclosing_item_path on duplicated workspace-wide Unviable outcome must also abort fail-closed.
    let mut s2_bad_unv = s2;
    s2_bad_unv.outcomes[1].enclosing_item_path = None;
    let s2_bad_unv_dir = WorkspaceRelPath::try_from("sym_s2_bad_unv").unwrap();
    write_run_artifacts_atomic(
        ws.path(),
        &s2_bad_unv_dir,
        &s2_bad_unv.report,
        &s2_bad_unv.outcomes,
    )
    .unwrap();
    let bad_unv_out =
        MergeOutputPaths::from_output_dir(WorkspaceRelPath::try_from("sym_bad_unv").unwrap())
            .unwrap();
    assert!(matches!(
        merge_shard_inputs(ws.path(), &[s1_dir, s2_bad_unv_dir], &bad_unv_out, &metrics),
        Err(ReportError::MergeAborted { .. })
    ));
    assert!(!ws.path().join("sym_bad_unv").exists());
    assert_eq!(counter_sum(&reader, "merge.abort_total") - aborts_before, 2);
}

#[test]
fn merge_rejects_feature_mismatched_shards_and_preserves_matching_features() {
    let ws = tempfile::tempdir().unwrap();
    let (_provider, reader, metrics) = new_metrics();

    let v1 = make_outcome(1, 1, Verdict::Caught, 10);
    let v2 = make_outcome(2, 2, Verdict::Missed, 12);
    let digest = compute_viable_set_digest([
        (v1.mutant_id.unwrap(), &v1.fingerprint),
        (v2.mutant_id.unwrap(), &v2.fingerprint),
    ]);

    let mut s1 = make_shard_data(
        ShardSpec::new(1, 2).unwrap(),
        2,
        digest.clone(),
        vec![v1],
        passing_baseline(3, 10),
        false,
    );
    let mut s2 = make_shard_data(
        ShardSpec::new(2, 2).unwrap(),
        2,
        digest,
        vec![v2],
        passing_baseline(3, 15),
        false,
    );
    s1.report.scope.features = vec!["alpha".to_owned(), "beta".to_owned()];
    s1.report.scope.no_default_features = true;
    s2.report.scope.features = vec!["alpha".to_owned(), "beta".to_owned()];
    s2.report.scope.no_default_features = true;

    let s1_dir = WorkspaceRelPath::try_from("feat_s1").unwrap();
    let s2_dir = WorkspaceRelPath::try_from("feat_s2").unwrap();
    write_run_artifacts_atomic(ws.path(), &s1_dir, &s1.report, &s1.outcomes).unwrap();
    write_run_artifacts_atomic(ws.path(), &s2_dir, &s2.report, &s2.outcomes).unwrap();

    // Matching features merge cleanly and propagate all three feature fields.
    let ok_out =
        MergeOutputPaths::from_output_dir(WorkspaceRelPath::try_from("feat_merged_ok").unwrap())
            .unwrap();
    let merged =
        merge_shard_inputs(ws.path(), &[s1_dir.clone(), s2_dir], &ok_out, &metrics).unwrap();
    assert_eq!(merged.report.scope.features, vec!["alpha", "beta"]);
    assert!(!merged.report.scope.all_features);
    assert!(merged.report.scope.no_default_features);

    // Mismatched features, all_features, and no_default_features fail closed with zero output.
    let aborts_before = counter_sum(&reader, "merge.abort_total");

    let mut diff_feats = s2.clone();
    diff_feats.report.scope.features = vec!["alpha".to_owned()];
    let diff_feats_dir = WorkspaceRelPath::try_from("feat_s2_diff_feats").unwrap();
    write_run_artifacts_atomic(
        ws.path(),
        &diff_feats_dir,
        &diff_feats.report,
        &diff_feats.outcomes,
    )
    .unwrap();
    let bad_out_1 =
        MergeOutputPaths::from_output_dir(WorkspaceRelPath::try_from("feat_bad_1").unwrap())
            .unwrap();
    assert!(matches!(
        merge_shard_inputs(
            ws.path(),
            &[s1_dir.clone(), diff_feats_dir],
            &bad_out_1,
            &metrics
        ),
        Err(ReportError::MergeAborted { .. })
    ));
    assert!(!ws.path().join("feat_bad_1").exists());

    let mut diff_all = s2.clone();
    diff_all.report.scope.all_features = true;
    let diff_all_dir = WorkspaceRelPath::try_from("feat_s2_diff_all").unwrap();
    write_run_artifacts_atomic(
        ws.path(),
        &diff_all_dir,
        &diff_all.report,
        &diff_all.outcomes,
    )
    .unwrap();
    let bad_out_2 =
        MergeOutputPaths::from_output_dir(WorkspaceRelPath::try_from("feat_bad_2").unwrap())
            .unwrap();
    assert!(matches!(
        merge_shard_inputs(
            ws.path(),
            &[s1_dir.clone(), diff_all_dir],
            &bad_out_2,
            &metrics
        ),
        Err(ReportError::MergeAborted { .. })
    ));
    assert!(!ws.path().join("feat_bad_2").exists());

    let mut diff_no_def = s2;
    diff_no_def.report.scope.no_default_features = false;
    let diff_no_def_dir = WorkspaceRelPath::try_from("feat_s2_diff_nodef").unwrap();
    write_run_artifacts_atomic(
        ws.path(),
        &diff_no_def_dir,
        &diff_no_def.report,
        &diff_no_def.outcomes,
    )
    .unwrap();
    let bad_out_3 =
        MergeOutputPaths::from_output_dir(WorkspaceRelPath::try_from("feat_bad_3").unwrap())
            .unwrap();
    assert!(matches!(
        merge_shard_inputs(ws.path(), &[s1_dir, diff_no_def_dir], &bad_out_3, &metrics),
        Err(ReportError::MergeAborted { .. })
    ));
    assert!(!ws.path().join("feat_bad_3").exists());

    assert_eq!(counter_sum(&reader, "merge.abort_total") - aborts_before, 3);
}

#[test]
fn merge_aborts_fail_closed_on_mismatched_test_scope() {
    let ws = tempfile::tempdir().unwrap();
    let (_provider, reader, metrics) = new_metrics();

    let v1 = make_outcome(1, 401, Verdict::Caught, 5);
    let v2 = make_outcome(2, 402, Verdict::Caught, 6);
    let digest = compute_viable_set_digest([
        (v1.mutant_id.unwrap(), &v1.fingerprint),
        (v2.mutant_id.unwrap(), &v2.fingerprint),
    ]);

    let mut s1 = make_shard_data(
        ShardSpec::new(1, 2).unwrap(),
        2,
        digest.clone(),
        vec![v1],
        passing_baseline(3, 10),
        false,
    );
    let mut s2 = make_shard_data(
        ShardSpec::new(2, 2).unwrap(),
        2,
        digest,
        vec![v2],
        passing_baseline(3, 15),
        false,
    );
    s1.report.scope.test_packages = vec!["consumer".to_owned()];
    s2.report.scope.test_packages = vec!["consumer".to_owned()];

    let s1_dir = WorkspaceRelPath::try_from("ts_s1").unwrap();
    let s2_dir = WorkspaceRelPath::try_from("ts_s2").unwrap();
    write_run_artifacts_atomic(ws.path(), &s1_dir, &s1.report, &s1.outcomes).unwrap();
    write_run_artifacts_atomic(ws.path(), &s2_dir, &s2.report, &s2.outcomes).unwrap();

    // Matching test_packages merges cleanly and propagates both fields.
    let ok_out =
        MergeOutputPaths::from_output_dir(WorkspaceRelPath::try_from("ts_merged_ok").unwrap())
            .unwrap();
    let merged =
        merge_shard_inputs(ws.path(), &[s1_dir.clone(), s2_dir], &ok_out, &metrics).unwrap();
    assert_eq!(merged.report.scope.test_packages, vec!["consumer"]);
    assert!(!merged.report.scope.test_workspace);

    // Mismatched test_packages and mismatched test_workspace abort fail-closed with zero output.
    let aborts_before = counter_sum(&reader, "merge.abort_total");

    let mut diff_pkgs = s2.clone();
    diff_pkgs.report.scope.test_packages = vec!["other_consumer".to_owned()];
    let diff_pkgs_dir = WorkspaceRelPath::try_from("ts_s2_diff_pkgs").unwrap();
    write_run_artifacts_atomic(
        ws.path(),
        &diff_pkgs_dir,
        &diff_pkgs.report,
        &diff_pkgs.outcomes,
    )
    .unwrap();
    let bad_out_1 =
        MergeOutputPaths::from_output_dir(WorkspaceRelPath::try_from("ts_bad_1").unwrap()).unwrap();
    assert!(matches!(
        merge_shard_inputs(
            ws.path(),
            &[s1_dir.clone(), diff_pkgs_dir],
            &bad_out_1,
            &metrics
        ),
        Err(ReportError::MergeAborted { .. })
    ));
    assert!(!ws.path().join("ts_bad_1").exists());

    let mut diff_ws = s2;
    diff_ws.report.scope.test_packages.clear();
    diff_ws.report.scope.test_workspace = true;
    let diff_ws_dir = WorkspaceRelPath::try_from("ts_s2_diff_ws").unwrap();
    write_run_artifacts_atomic(ws.path(), &diff_ws_dir, &diff_ws.report, &diff_ws.outcomes)
        .unwrap();
    let bad_out_2 =
        MergeOutputPaths::from_output_dir(WorkspaceRelPath::try_from("ts_bad_2").unwrap()).unwrap();
    assert!(matches!(
        merge_shard_inputs(ws.path(), &[s1_dir, diff_ws_dir], &bad_out_2, &metrics),
        Err(ReportError::MergeAborted { .. })
    ));
    assert!(!ws.path().join("ts_bad_2").exists());

    assert_eq!(counter_sum(&reader, "merge.abort_total") - aborts_before, 2);
}

#[test]
fn merged_report_recomputes_score_formula_parity_metrics_and_rejects_v2_shards() {
    let ws = tempfile::tempdir().unwrap();
    let (_provider, reader, metrics) = new_metrics();

    // 1. Mixed verdicts across 2 shards: 2 caught, 1 missed, 1 no_coverage, 1 timeout.
    let c1 = make_outcome(1, 501, Verdict::Caught, 10);
    let c2 = make_outcome(2, 502, Verdict::Caught, 12);
    let m1 = make_outcome(3, 503, Verdict::Missed, 15);
    let nc = make_outcome(4, 504, Verdict::NoCoverage, 0);
    let to = make_outcome(5, 505, Verdict::Timeout, 250);
    let digest = compute_viable_set_digest([
        (c1.mutant_id.unwrap(), &c1.fingerprint),
        (c2.mutant_id.unwrap(), &c2.fingerprint),
        (m1.mutant_id.unwrap(), &m1.fingerprint),
        (nc.mutant_id.unwrap(), &nc.fingerprint),
        (to.mutant_id.unwrap(), &to.fingerprint),
    ]);

    let s1 = make_shard_data(
        ShardSpec::new(1, 2).unwrap(),
        5,
        digest.clone(),
        vec![c1, m1, to],
        passing_baseline(4, 20),
        false,
    );
    let s2 = make_shard_data(
        ShardSpec::new(2, 2).unwrap(),
        5,
        digest,
        vec![c2, nc],
        passing_baseline(4, 25),
        false,
    );

    let s1_dir = WorkspaceRelPath::try_from("parity_s1").unwrap();
    let s2_dir = WorkspaceRelPath::try_from("parity_s2").unwrap();
    write_run_artifacts_atomic(ws.path(), &s1_dir, &s1.report, &s1.outcomes).unwrap();
    write_run_artifacts_atomic(ws.path(), &s2_dir, &s2.report, &s2.outcomes).unwrap();

    let out_dir =
        MergeOutputPaths::from_output_dir(WorkspaceRelPath::try_from("parity_merged").unwrap())
            .unwrap();
    let merged =
        merge_shard_inputs(ws.path(), &[s1_dir.clone(), s2_dir], &out_dir, &metrics).unwrap();
    assert_eq!(merged.report.schema_version, REPORT_SCHEMA_VERSION);
    assert_eq!(merged.report.score_formula, DEFAULT_SCORE_FORMULA);
    assert!((merged.report.mutation_score.unwrap() - 40.0).abs() < 1e-12);
    assert!((merged.report.killed_including_timeout.unwrap() - 60.0).abs() < 1e-12);
    assert!((merged.report.caught_over_tested.unwrap() - (200.0 / 3.0)).abs() < 1e-12);

    let merged_json = fs::read_to_string(ws.path().join("parity_merged/report.json")).unwrap();
    assert!(merged_json.contains("\"schema_version\": 4"));
    assert!(merged_json.contains("\"score_formula\": \"caught / viable\""));
    assert!(merged_json.contains("\"mutation_score\": 40.0"));
    assert!(merged_json.contains("\"killed_including_timeout\": 60.0"));

    // 2. Zero denominators serialize explicit JSON `null` in merged report.json.
    let empty_digest = compute_viable_set_digest(std::iter::empty());
    let z1 = make_shard_data(
        ShardSpec::new(1, 2).unwrap(),
        0,
        empty_digest.clone(),
        vec![],
        skipped_baseline(),
        false,
    );
    let z2 = make_shard_data(
        ShardSpec::new(2, 2).unwrap(),
        0,
        empty_digest,
        vec![],
        skipped_baseline(),
        false,
    );
    let z1_dir = WorkspaceRelPath::try_from("zero_parity_s1").unwrap();
    let z2_dir = WorkspaceRelPath::try_from("zero_parity_s2").unwrap();
    write_run_artifacts_atomic(ws.path(), &z1_dir, &z1.report, &z1.outcomes).unwrap();
    write_run_artifacts_atomic(ws.path(), &z2_dir, &z2.report, &z2.outcomes).unwrap();
    let zero_out =
        MergeOutputPaths::from_output_dir(WorkspaceRelPath::try_from("zero_parity_out").unwrap())
            .unwrap();
    let zero_merged =
        merge_shard_inputs(ws.path(), &[z1_dir, z2_dir], &zero_out, &metrics).unwrap();
    assert_eq!(zero_merged.report.mutation_score, None);
    assert_eq!(zero_merged.report.killed_including_timeout, None);
    assert_eq!(zero_merged.report.caught_over_tested, None);
    let zero_json = fs::read_to_string(ws.path().join("zero_parity_out/report.json")).unwrap();
    assert!(zero_json.contains("\"mutation_score\": null"));
    assert!(zero_json.contains("\"killed_including_timeout\": null"));
    assert!(zero_json.contains("\"caught_over_tested\": null"));

    // 3. Incompatible legacy v2 shard fails closed with zero output created on disk.
    let aborts_before = counter_sum(&reader, "merge.abort_total");
    let v2_shard_dir = ws.path().join("legacy_v2_shard");
    fs::create_dir_all(&v2_shard_dir).unwrap();
    let legacy_v2_json = r#"{
        "schema_version": 2,
        "generated_at": "2026-12-04T00:00:00Z",
        "execution_mode": "single_build_schemata",
        "exit_code": 0,
        "baseline": {
            "ready": true,
            "passed": true,
            "tests_total": 4,
            "failed_tests": [],
            "excluded_flaky_tests": [],
            "duration_ms": 20
        },
        "scope": {
            "mode": "single_build_schemata",
            "shard": "2/2",
            "shard_viable_total": 5,
            "shard_set_digest": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
            "packages": ["demo"],
            "diff_scoped": false
        },
        "verdicts": {
            "caught": 0, "missed": 0, "no_coverage": 0,
            "timeout": 0, "unviable": 0, "equivalent": 0, "declined": 0
        },
        "total": 0,
        "mutation_score": null,
        "skips_by_category": {
            "const_context": 0, "array_length": 0, "pattern": 0, "match_guard": 0,
            "unsafe_block": 0, "macro_invocation": 0, "non_switchable_operator": 0,
            "disjoint_bitflag": 0
        },
        "excluded_targets": {
            "proc_macro": 0, "custom_build": 0, "test": 0,
            "example": 0, "bench": 0, "inline_test_items": 0
        },
        "score_series_break": null,
        "declined_reason": null,
        "equivalent_ids": []
    }"#;
    fs::write(v2_shard_dir.join("report.json"), legacy_v2_json).unwrap();
    let v2_out =
        MergeOutputPaths::from_output_dir(WorkspaceRelPath::try_from("v2_rejected_out").unwrap())
            .unwrap();
    let err = merge_shard_inputs(
        ws.path(),
        &[
            s1_dir,
            WorkspaceRelPath::try_from("legacy_v2_shard").unwrap(),
        ],
        &v2_out,
        &metrics,
    )
    .unwrap_err();
    assert!(
        matches!(
            err,
            ReportError::Schema(
                SchemaError::ParseFailed { .. } | SchemaError::UnsupportedSchemaVersion { .. }
            )
        ),
        "expected fail-closed schema error on v2 shard, got {err:?}"
    );
    assert!(!ws.path().join("v2_rejected_out").exists());
    assert!(counter_sum(&reader, "merge.abort_total") > aborts_before);
}

#[test]
fn operator_family_merge_accepts_matching_and_aborts_fail_closed_on_mismatch() {
    let ws = tempfile::tempdir().unwrap();
    let reader = TestManualReader::new();
    let provider = SdkMeterProvider::builder()
        .with_reader(reader.clone())
        .build();
    let metrics = ReportMetrics::new(&provider.meter("turtles-report"));

    let o1 = make_outcome(1, 10, Verdict::Caught, 5);
    let o2 = make_outcome(2, 20, Verdict::Caught, 5);
    let digest = compute_viable_set_digest([
        (MutantId::try_from(1).unwrap(), &o1.fingerprint),
        (MutantId::try_from(2).unwrap(), &o2.fingerprint),
    ]);

    // 1. Matching `operators` merges cleanly and propagates `scope.operators`.
    let mut s1 = make_shard_data(
        ShardSpec::new(1, 2).unwrap(),
        2,
        digest.clone(),
        vec![o1.clone()],
        passing_baseline(2, 10),
        false,
    );
    s1.report.scope.operators = vec![OperatorFamily::Arithmetic, OperatorFamily::Comparison];
    let mut s2 = make_shard_data(
        ShardSpec::new(2, 2).unwrap(),
        2,
        digest.clone(),
        vec![o2.clone()],
        passing_baseline(2, 10),
        false,
    );
    s2.report.scope.operators = vec![OperatorFamily::Arithmetic, OperatorFamily::Comparison];

    let s1_dir = WorkspaceRelPath::try_from("op_match_1").unwrap();
    let s2_dir = WorkspaceRelPath::try_from("op_match_2").unwrap();
    write_run_artifacts_atomic(ws.path(), &s1_dir, &s1.report, &s1.outcomes).unwrap();
    write_run_artifacts_atomic(ws.path(), &s2_dir, &s2.report, &s2.outcomes).unwrap();
    let ok_out =
        MergeOutputPaths::from_output_dir(WorkspaceRelPath::try_from("op_match_merged").unwrap())
            .unwrap();
    let merged =
        merge_shard_inputs(ws.path(), &[s1_dir.clone(), s2_dir], &ok_out, &metrics).unwrap();
    assert_eq!(
        merged.report.scope.operators,
        vec![OperatorFamily::Arithmetic, OperatorFamily::Comparison]
    );
    assert!(merged.report.scope.exclude_operators.is_empty());

    // 2. Mismatched `operators` aborts fail-closed with zero output written and increments abort metric.
    let mut s2_diff_ops = s2.clone();
    s2_diff_ops.report.scope.operators = vec![OperatorFamily::Arithmetic];
    let s2_diff_ops_dir = WorkspaceRelPath::try_from("op_mismatch_2").unwrap();
    write_run_artifacts_atomic(
        ws.path(),
        &s2_diff_ops_dir,
        &s2_diff_ops.report,
        &s2_diff_ops.outcomes,
    )
    .unwrap();
    let fail_ops_out =
        MergeOutputPaths::from_output_dir(WorkspaceRelPath::try_from("op_mismatch_out").unwrap())
            .unwrap();
    let aborts_before = counter_sum(&reader, "merge.abort_total");
    let err = merge_shard_inputs(
        ws.path(),
        &[s1_dir, s2_diff_ops_dir],
        &fail_ops_out,
        &metrics,
    )
    .unwrap_err();
    assert!(matches!(err, ReportError::MergeAborted { .. }));
    assert!(!ws.path().join("op_mismatch_out").exists());
    assert_eq!(counter_sum(&reader, "merge.abort_total"), aborts_before + 1);

    // 3. Mismatched `exclude_operators` aborts fail-closed with zero output written.
    let mut e1 = make_shard_data(
        ShardSpec::new(1, 2).unwrap(),
        2,
        digest.clone(),
        vec![o1],
        passing_baseline(2, 10),
        false,
    );
    e1.report.scope.exclude_operators = vec![OperatorFamily::Logical];
    let mut e2 = make_shard_data(
        ShardSpec::new(2, 2).unwrap(),
        2,
        digest,
        vec![o2],
        passing_baseline(2, 10),
        false,
    );
    e2.report.scope.exclude_operators = vec![OperatorFamily::Bitwise];
    let e1_dir = WorkspaceRelPath::try_from("excl_mismatch_1").unwrap();
    let e2_dir = WorkspaceRelPath::try_from("excl_mismatch_2").unwrap();
    write_run_artifacts_atomic(ws.path(), &e1_dir, &e1.report, &e1.outcomes).unwrap();
    write_run_artifacts_atomic(ws.path(), &e2_dir, &e2.report, &e2.outcomes).unwrap();
    let fail_excl_out =
        MergeOutputPaths::from_output_dir(WorkspaceRelPath::try_from("excl_mismatch_out").unwrap())
            .unwrap();
    let aborts_before_excl = counter_sum(&reader, "merge.abort_total");
    let err_excl =
        merge_shard_inputs(ws.path(), &[e1_dir, e2_dir], &fail_excl_out, &metrics).unwrap_err();
    assert!(matches!(err_excl, ReportError::MergeAborted { .. }));
    assert!(!ws.path().join("excl_mismatch_out").exists());
    assert_eq!(
        counter_sum(&reader, "merge.abort_total"),
        aborts_before_excl + 1
    );
}

#[test]
fn v041_merge_catalog_identity_parity_and_fail_closed_mismatches() {
    let ws = tempfile::tempdir().unwrap();
    let (_provider, reader, metrics) = new_metrics();

    let o1 = make_outcome(1, 10, Verdict::Caught, 5);
    let o2 = make_outcome(2, 20, Verdict::Caught, 5);
    let viable_digest = compute_viable_set_digest([
        (MutantId::try_from(1).unwrap(), &o1.fingerprint),
        (MutantId::try_from(2).unwrap(), &o2.fingerprint),
    ]);
    let cat_digest_a = fp_for(501);
    let cat_digest_b = fp_for(502);

    // 1. Matching 0.4.1 (Some(digest), Some(7)) merges cleanly and propagates both fields.
    let mut s1 = make_shard_data(
        ShardSpec::new(1, 2).unwrap(),
        2,
        viable_digest.clone(),
        vec![o1.clone()],
        passing_baseline(2, 10),
        false,
    );
    s1.report.operator_set_digest = Some(cat_digest_a.clone());
    s1.report.skip_rule_version = Some(7);

    let mut s2 = make_shard_data(
        ShardSpec::new(2, 2).unwrap(),
        2,
        viable_digest.clone(),
        vec![o2.clone()],
        passing_baseline(2, 10),
        false,
    );
    s2.report.operator_set_digest = Some(cat_digest_a.clone());
    s2.report.skip_rule_version = Some(7);

    let s1_dir = WorkspaceRelPath::try_from("cat_ok_1").unwrap();
    let s2_dir = WorkspaceRelPath::try_from("cat_ok_2").unwrap();
    write_run_artifacts_atomic(ws.path(), &s1_dir, &s1.report, &s1.outcomes).unwrap();
    write_run_artifacts_atomic(ws.path(), &s2_dir, &s2.report, &s2.outcomes).unwrap();

    let ok_out =
        MergeOutputPaths::from_output_dir(WorkspaceRelPath::try_from("cat_ok_merged").unwrap())
            .unwrap();
    let merged = merge_shard_inputs(
        ws.path(),
        &[s1_dir.clone(), s2_dir.clone()],
        &ok_out,
        &metrics,
    )
    .unwrap();
    assert_eq!(
        merged.report.operator_set_digest,
        Some(cat_digest_a.clone())
    );
    assert_eq!(merged.report.skip_rule_version, Some(7));

    // 2. Legacy 0.4.0 (None, None) shards merge cleanly and preserve (None, None).
    let legacy_s1 = make_shard_data(
        ShardSpec::new(1, 2).unwrap(),
        2,
        viable_digest.clone(),
        vec![o1],
        passing_baseline(2, 10),
        false,
    );
    let legacy_s2 = make_shard_data(
        ShardSpec::new(2, 2).unwrap(),
        2,
        viable_digest,
        vec![o2],
        passing_baseline(2, 10),
        false,
    );
    let legacy_merged =
        merge_shards_in_memory(vec![legacy_s1.clone(), legacy_s2.clone()], &metrics).unwrap();
    assert_eq!(legacy_merged.report.operator_set_digest, None);
    assert_eq!(legacy_merged.report.skip_rule_version, None);

    // 3. Mismatched operator_set_digest aborts fail-closed with zero output written.
    let mut s2_diff_digest = s2.clone();
    s2_diff_digest.report.operator_set_digest = Some(cat_digest_b);
    let s2_diff_digest_dir = WorkspaceRelPath::try_from("cat_diff_digest_2").unwrap();
    write_run_artifacts_atomic(
        ws.path(),
        &s2_diff_digest_dir,
        &s2_diff_digest.report,
        &s2_diff_digest.outcomes,
    )
    .unwrap();
    let diff_digest_out = MergeOutputPaths::from_output_dir(
        WorkspaceRelPath::try_from("cat_diff_digest_out").unwrap(),
    )
    .unwrap();
    let aborts_before = counter_sum(&reader, "merge.abort_total");
    let err = merge_shard_inputs(
        ws.path(),
        &[s1_dir.clone(), s2_diff_digest_dir],
        &diff_digest_out,
        &metrics,
    )
    .unwrap_err();
    assert!(matches!(err, ReportError::MergeAborted { .. }));
    assert!(!ws.path().join("cat_diff_digest_out").exists());
    assert_eq!(counter_sum(&reader, "merge.abort_total"), aborts_before + 1);

    // 4. Mismatched skip_rule_version aborts fail-closed with zero output written.
    let mut s2_diff_skip = s2;
    s2_diff_skip.report.skip_rule_version = Some(6);
    let s2_diff_skip_dir = WorkspaceRelPath::try_from("cat_diff_skip_2").unwrap();
    write_run_artifacts_atomic(
        ws.path(),
        &s2_diff_skip_dir,
        &s2_diff_skip.report,
        &s2_diff_skip.outcomes,
    )
    .unwrap();
    let diff_skip_out =
        MergeOutputPaths::from_output_dir(WorkspaceRelPath::try_from("cat_diff_skip_out").unwrap())
            .unwrap();
    let aborts_before_skip = counter_sum(&reader, "merge.abort_total");
    let err_skip = merge_shard_inputs(
        ws.path(),
        &[s1_dir.clone(), s2_diff_skip_dir],
        &diff_skip_out,
        &metrics,
    )
    .unwrap_err();
    assert!(matches!(err_skip, ReportError::MergeAborted { .. }));
    assert!(!ws.path().join("cat_diff_skip_out").exists());
    assert_eq!(
        counter_sum(&reader, "merge.abort_total"),
        aborts_before_skip + 1
    );

    // 5. Mixed 0.4.1 (Some, Some) + legacy 0.4.0 (None, None) aborts fail-closed with zero output.
    let legacy_s2_dir = WorkspaceRelPath::try_from("cat_legacy_2").unwrap();
    write_run_artifacts_atomic(
        ws.path(),
        &legacy_s2_dir,
        &legacy_s2.report,
        &legacy_s2.outcomes,
    )
    .unwrap();
    let mixed_out =
        MergeOutputPaths::from_output_dir(WorkspaceRelPath::try_from("cat_mixed_out").unwrap())
            .unwrap();
    let aborts_before_mixed = counter_sum(&reader, "merge.abort_total");
    let err_mixed =
        merge_shard_inputs(ws.path(), &[s1_dir, legacy_s2_dir], &mixed_out, &metrics).unwrap_err();
    assert!(matches!(err_mixed, ReportError::MergeAborted { .. }));
    assert!(!ws.path().join("cat_mixed_out").exists());
    assert_eq!(
        counter_sum(&reader, "merge.abort_total"),
        aborts_before_mixed + 1
    );
}

#[test]
fn v5_14_shard_merge_recomputes_gate_rejects_min_score_mismatch_and_validates_v2_export() {
    use std::path::Path;

    use serde_json::Value as JsonValue;
    use turtles_model::{GateStatus, ScoreThreshold, evaluate_run_exit_code};
    use turtles_report::build_v2_report;

    let ws = tempfile::tempdir().unwrap();
    fs::create_dir_all(ws.path().join("src")).unwrap();
    fs::write(
        ws.path().join("src/lib.rs"),
        "pub fn add(a: i32, b: i32) -> i32 {\n    a + b\n}\n",
    )
    .unwrap();
    let (_provider, reader, metrics) = new_metrics();

    let schema_path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../tests/schemas/mutation-testing-report-schema-v2.0.json");
    let schema_json: JsonValue =
        serde_json::from_str(&fs::read_to_string(&schema_path).unwrap()).unwrap();
    let validator = jsonschema::validator_for(&schema_json).unwrap();

    let threshold_75 = ScoreThreshold::try_from(75.0).unwrap();
    let threshold_80 = ScoreThreshold::try_from(80.0).unwrap();

    let make_gated_shard = |shard: ShardSpec,
                            viable_total: u64,
                            digest: Fingerprint,
                            outcomes: Vec<OutcomeRecord>,
                            min_score: Option<ScoreThreshold>| {
        let mut data = make_shard_data(
            shard,
            viable_total,
            digest,
            outcomes,
            passing_baseline(4, 15),
            false,
        );
        data.report.scope.min_score = min_score;
        let (exit_code, gate) =
            evaluate_run_exit_code(false, false, &data.report.verdicts, min_score);
        data.report.exit_code = exit_code;
        data.report.verification_gate = gate;
        data
    };

    // 1. Fail-to-pass recomputation: shard 1 = 100% (2/2, exit 0), shard 2 = 50% (1/2, exit 2).
    //    Aggregate = 75% (3/4) >= 75.0% -> GateStatus::Passed, ExitCode::Success!
    let o1 = make_outcome(1, 101, Verdict::Caught, 5);
    let o2 = make_outcome(2, 102, Verdict::Caught, 5);
    let o3 = make_outcome(3, 103, Verdict::Caught, 5);
    let o4 = make_outcome(4, 104, Verdict::Missed, 5);
    let digest_a = compute_viable_set_digest([
        (o1.mutant_id.unwrap(), &o1.fingerprint),
        (o2.mutant_id.unwrap(), &o2.fingerprint),
        (o3.mutant_id.unwrap(), &o3.fingerprint),
        (o4.mutant_id.unwrap(), &o4.fingerprint),
    ]);

    let s1_a = make_gated_shard(
        ShardSpec::new(1, 2).unwrap(),
        4,
        digest_a.clone(),
        vec![o1.clone(), o2.clone()],
        Some(threshold_75),
    );
    let s2_a = make_gated_shard(
        ShardSpec::new(2, 2).unwrap(),
        4,
        digest_a.clone(),
        vec![o3.clone(), o4.clone()],
        Some(threshold_75),
    );
    assert_eq!(s1_a.report.exit_code, ExitCode::Success);
    assert_eq!(s2_a.report.exit_code, ExitCode::MissedMutant);
    assert_eq!(
        s2_a.report.verification_gate.unwrap().status,
        GateStatus::Failed
    );

    let s1_a_dir = WorkspaceRelPath::try_from("gate_a_s1").unwrap();
    let s2_a_dir = WorkspaceRelPath::try_from("gate_a_s2").unwrap();
    write_run_artifacts_atomic(ws.path(), &s1_a_dir, &s1_a.report, &s1_a.outcomes).unwrap();
    write_run_artifacts_atomic(ws.path(), &s2_a_dir, &s2_a.report, &s2_a.outcomes).unwrap();

    let merged_a_out =
        MergeOutputPaths::from_output_dir(WorkspaceRelPath::try_from("gate_a_merged").unwrap())
            .unwrap();
    let merged_a = merge_shard_inputs(
        ws.path(),
        &[s1_a_dir.clone(), s2_a_dir],
        &merged_a_out,
        &metrics,
    )
    .unwrap();
    assert_eq!(merged_a.report.exit_code, ExitCode::Success);
    let gate_a = merged_a.report.verification_gate.expect("merged gate");
    assert_eq!(gate_a.min_score, threshold_75);
    assert_eq!(gate_a.actual_score, Some(75.0));
    assert_eq!(gate_a.status, GateStatus::Passed);

    // Merged Stryker v2.0 export validates offline both with and without workspace_root.
    for root in [Some(ws.path()), None] {
        let v2 =
            build_v2_report(&merged_a.report, &merged_a.outcomes, root, Some(&metrics)).unwrap();
        assert_eq!(v2.config.verification_gate, Some(gate_a));
        let v2_val = serde_json::to_value(&v2).unwrap();
        if let Err(err) = validator.validate(&v2_val) {
            panic!("merged v2.0 export failed offline Stryker schema validation: {err}");
        }
    }

    // 2. Pass-to-fail recomputation: shard 1 = 100% (2/2, exit 0), shard 2 = 0% (0/2, exit 2).
    //    Aggregate = 50% (2/4) < 75.0% -> GateStatus::Failed, ExitCode::MissedMutant!
    let o3_miss = make_outcome(3, 203, Verdict::Missed, 5);
    let o4_miss = make_outcome(4, 204, Verdict::Missed, 5);
    let digest_b = compute_viable_set_digest([
        (o1.mutant_id.unwrap(), &o1.fingerprint),
        (o2.mutant_id.unwrap(), &o2.fingerprint),
        (o3_miss.mutant_id.unwrap(), &o3_miss.fingerprint),
        (o4_miss.mutant_id.unwrap(), &o4_miss.fingerprint),
    ]);
    let s1_b = make_gated_shard(
        ShardSpec::new(1, 2).unwrap(),
        4,
        digest_b.clone(),
        vec![o1.clone(), o2.clone()],
        Some(threshold_75),
    );
    let s2_b = make_gated_shard(
        ShardSpec::new(2, 2).unwrap(),
        4,
        digest_b,
        vec![o3_miss, o4_miss],
        Some(threshold_75),
    );
    let merged_b = merge_shards_in_memory(vec![s1_b, s2_b], &metrics).unwrap();
    assert_eq!(merged_b.report.exit_code, ExitCode::MissedMutant);
    let gate_b = merged_b.report.verification_gate.expect("merged_b gate");
    assert_eq!(gate_b.actual_score, Some(50.0));
    assert_eq!(gate_b.status, GateStatus::Failed);

    // 3. Threshold mismatch (75.0 vs 80.0 and Some(75.0) vs None) aborts fail-closed with zero output.
    for (suffix, alt_threshold) in [("diff_val", Some(threshold_80)), ("some_vs_none", None)] {
        let s2_bad = make_gated_shard(
            ShardSpec::new(2, 2).unwrap(),
            4,
            digest_a.clone(),
            vec![o3.clone(), o4.clone()],
            alt_threshold,
        );
        let bad_dir = WorkspaceRelPath::try_from(format!("gate_mismatch_{suffix}")).unwrap();
        write_run_artifacts_atomic(ws.path(), &bad_dir, &s2_bad.report, &s2_bad.outcomes).unwrap();

        let out_rel = WorkspaceRelPath::try_from(format!("gate_mismatch_out_{suffix}")).unwrap();
        let out_paths = MergeOutputPaths::from_output_dir(out_rel).unwrap();
        let aborts_before = counter_sum(&reader, "merge.abort_total");
        let err = merge_shard_inputs(
            ws.path(),
            &[s1_a_dir.clone(), bad_dir],
            &out_paths,
            &metrics,
        )
        .unwrap_err();
        assert!(matches!(err, ReportError::MergeAborted { .. }));
        assert!(err.to_string().contains("min_score"));
        assert!(
            !ws.path()
                .join(format!("gate_mismatch_out_{suffix}"))
                .exists()
        );
        assert_eq!(counter_sum(&reader, "merge.abort_total"), aborts_before + 1);
    }
}

#[test]
fn merge_preserves_matching_include_re_and_aborts_on_mismatch() {
    let ws = tempfile::tempdir().unwrap();
    let (_provider, reader, metrics) = new_metrics();

    let v1 = make_outcome(1, 501, Verdict::Caught, 5);
    let v2 = make_outcome(2, 502, Verdict::Caught, 6);
    let digest = compute_viable_set_digest([
        (v1.mutant_id.unwrap(), &v1.fingerprint),
        (v2.mutant_id.unwrap(), &v2.fingerprint),
    ]);

    let inc_a = vec![turtles_model::IncludeRegexPattern::try_from("^demo::core_").unwrap()];
    let inc_b = vec![turtles_model::IncludeRegexPattern::try_from("^demo::other_").unwrap()];
    let ux = UserExclusionSummary {
        files_excluded: 0,
        file_sites_excluded: 0,
        include_re_sites_excluded: 5,
        regex_sites_excluded: 0,
    };

    let mut s1 = make_shard_data(
        ShardSpec::new(1, 2).unwrap(),
        2,
        digest.clone(),
        vec![v1],
        passing_baseline(2, 10),
        false,
    );
    let mut s2 = make_shard_data(
        ShardSpec::new(2, 2).unwrap(),
        2,
        digest,
        vec![v2],
        passing_baseline(2, 11),
        false,
    );
    for s in [&mut s1, &mut s2] {
        s.report.scope.include_re = inc_a.clone();
        s.report.user_exclusions = ux;
    }

    let s1_dir = WorkspaceRelPath::try_from("inc_s1").unwrap();
    let s2_dir = WorkspaceRelPath::try_from("inc_s2").unwrap();
    write_run_artifacts_atomic(ws.path(), &s1_dir, &s1.report, &s1.outcomes).unwrap();
    write_run_artifacts_atomic(ws.path(), &s2_dir, &s2.report, &s2.outcomes).unwrap();

    let ok_out =
        MergeOutputPaths::from_output_dir(WorkspaceRelPath::try_from("inc_merged_ok").unwrap())
            .unwrap();
    let merged =
        merge_shard_inputs(ws.path(), &[s1_dir.clone(), s2_dir], &ok_out, &metrics).unwrap();
    assert_eq!(merged.report.scope.include_re, inc_a);
    assert_eq!(merged.report.user_exclusions.include_re_sites_excluded, 5);
    let human = turtles_report::render_human_report(&merged.report, &merged.outcomes);
    assert!(human.contains("include_re=[^demo::core_]"));
    assert!(human.contains("include_re_sites=5"));

    let mut s2_bad = s2;
    s2_bad.report.scope.include_re = inc_b;
    let s2_bad_dir = WorkspaceRelPath::try_from("inc_s2_bad").unwrap();
    write_run_artifacts_atomic(ws.path(), &s2_bad_dir, &s2_bad.report, &s2_bad.outcomes).unwrap();
    let bad_out =
        MergeOutputPaths::from_output_dir(WorkspaceRelPath::try_from("inc_bad").unwrap()).unwrap();
    let aborts_before = counter_sum(&reader, "merge.abort_total");
    let err = merge_shard_inputs(ws.path(), &[s1_dir, s2_bad_dir], &bad_out, &metrics).unwrap_err();
    assert!(matches!(err, ReportError::MergeAborted { .. }));
    assert!(err.to_string().contains("scope.include_re"));
    assert!(!ws.path().join("inc_bad").exists());
    assert_eq!(counter_sum(&reader, "merge.abort_total"), aborts_before + 1);
}

#[test]
fn v5_lib_and_timeout_policy_merge_parity_recomputes_score_and_rejects_mismatches() {
    let ws = tempfile::tempdir().unwrap();
    let (_provider, reader, metrics) = new_metrics();

    let o1 = make_outcome(1, 501, Verdict::Caught, 10);
    let o2 = make_outcome(2, 502, Verdict::Timeout, 200);
    let digest = compute_viable_set_digest([
        (o1.mutant_id.unwrap(), &o1.fingerprint),
        (o2.mutant_id.unwrap(), &o2.fingerprint),
    ]);

    let min_score = turtles_model::ScoreThreshold::try_from(80.0).unwrap();
    let mut s1 = make_shard_data(
        ShardSpec::new(1, 2).unwrap(),
        2,
        digest.clone(),
        vec![o1],
        passing_baseline(2, 10),
        false,
    );
    let mut s2 = make_shard_data(
        ShardSpec::new(2, 2).unwrap(),
        2,
        digest,
        vec![o2],
        passing_baseline(2, 10),
        false,
    );
    for s in [&mut s1, &mut s2] {
        s.report.scope.test_lib = true;
        s.report.scope.timeout_as_caught = true;
        s.report.scope.min_score = Some(min_score);
        s.report.score_formula = turtles_model::TIMEOUT_AS_CAUGHT_SCORE_FORMULA.to_owned();
        s.report.mutation_score = s.report.verdicts.effective_mutation_score(true);
        let (ec, gate) = turtles_model::evaluate_run_exit_code_with_policy(
            false,
            false,
            &s.report.verdicts,
            Some(min_score),
            true,
        );
        s.report.exit_code = ec;
        s.report.verification_gate = gate;
    }

    let s1_dir = WorkspaceRelPath::try_from("v5_policy_s1").unwrap();
    let s2_dir = WorkspaceRelPath::try_from("v5_policy_s2").unwrap();
    write_run_artifacts_atomic(ws.path(), &s1_dir, &s1.report, &s1.outcomes).unwrap();
    write_run_artifacts_atomic(ws.path(), &s2_dir, &s2.report, &s2.outcomes).unwrap();

    let ok_out =
        MergeOutputPaths::from_output_dir(WorkspaceRelPath::try_from("v5_policy_ok").unwrap())
            .unwrap();
    let merged =
        merge_shard_inputs(ws.path(), &[s1_dir.clone(), s2_dir], &ok_out, &metrics).unwrap();
    assert!(merged.report.scope.test_lib);
    assert!(merged.report.scope.timeout_as_caught);
    assert_eq!(
        merged.report.score_formula,
        turtles_model::TIMEOUT_AS_CAUGHT_SCORE_FORMULA
    );
    assert_eq!(merged.report.mutation_score, Some(100.0));
    assert_eq!(merged.report.exit_code, ExitCode::Success);
    assert_eq!(
        merged.report.verification_gate.unwrap().status,
        turtles_model::GateStatus::Passed
    );
    assert_eq!(merged.report.verdicts.timeout, 1);

    let human = turtles_report::render_human_report(&merged.report, &merged.outcomes);
    assert!(human.contains("test_lib=true"));
    assert!(human.contains("timeout_as_caught=true"));
    assert!(human.contains("score: 100.0% (2/2) [(caught + timeout) / viable]"));
    assert!(human.contains("timeout=1"));
    assert!(human.contains("[timeout]"));

    // Mismatched scope.test_lib fails closed.
    let mut bad_lib = s2.clone();
    bad_lib.report.scope.test_lib = false;
    let bad_lib_dir = WorkspaceRelPath::try_from("v5_bad_lib").unwrap();
    write_run_artifacts_atomic(ws.path(), &bad_lib_dir, &bad_lib.report, &bad_lib.outcomes)
        .unwrap();
    let bad_lib_out =
        MergeOutputPaths::from_output_dir(WorkspaceRelPath::try_from("v5_bad_lib_out").unwrap())
            .unwrap();
    let aborts_before = counter_sum(&reader, "merge.abort_total");
    let err_lib = merge_shard_inputs(
        ws.path(),
        &[s1_dir.clone(), bad_lib_dir],
        &bad_lib_out,
        &metrics,
    )
    .unwrap_err();
    assert!(matches!(err_lib, ReportError::MergeAborted { .. }));
    assert!(err_lib.to_string().contains("scope.test_lib"));
    assert_eq!(counter_sum(&reader, "merge.abort_total"), aborts_before + 1);

    // Mismatched scope.timeout_as_caught fails closed.
    let mut bad_to = s2;
    bad_to.report.scope.timeout_as_caught = false;
    bad_to.report.score_formula = turtles_model::DEFAULT_SCORE_FORMULA.to_owned();
    bad_to.report.mutation_score = bad_to.report.verdicts.effective_mutation_score(false);
    let (ec, gate) = turtles_model::evaluate_run_exit_code_with_policy(
        false,
        false,
        &bad_to.report.verdicts,
        Some(min_score),
        false,
    );
    bad_to.report.exit_code = ec;
    bad_to.report.verification_gate = gate;
    let bad_to_dir = WorkspaceRelPath::try_from("v5_bad_to").unwrap();
    write_run_artifacts_atomic(ws.path(), &bad_to_dir, &bad_to.report, &bad_to.outcomes).unwrap();
    let bad_to_out =
        MergeOutputPaths::from_output_dir(WorkspaceRelPath::try_from("v5_bad_to_out").unwrap())
            .unwrap();
    let err_to =
        merge_shard_inputs(ws.path(), &[s1_dir, bad_to_dir], &bad_to_out, &metrics).unwrap_err();
    assert!(matches!(err_to, ReportError::MergeAborted { .. }));
    assert!(err_to.to_string().contains("scope.timeout_as_caught"));
    assert_eq!(counter_sum(&reader, "merge.abort_total"), aborts_before + 2);
}

#[test]
fn interned_v4_outcomes_shrink_2000_tests_by_1000_mutants_below_16mib() {
    use turtles_model::{CanonicalTestKey, MAX_NDJSON_LINE_BYTES};

    let test_keys: Vec<CanonicalTestKey> = (0..2_000)
        .map(|i| {
            CanonicalTestKey::from_parts(
                "workspace_core_pkg",
                "integration",
                "contract_suite",
                &format!("scenarios::regression_case_identifier_{i:04}"),
            )
            .unwrap()
        })
        .collect();
    let inline_est: usize = 1_000usize
        * test_keys
            .iter()
            .map(|k| k.as_str().len() + 3)
            .sum::<usize>();
    assert!(
        inline_est > 100 * 1024 * 1024,
        "expected inline payload estimate > 100 MiB, got {inline_est}"
    );

    let mut outcomes = Vec::with_capacity(1_000);
    for m in 1..=1_000_u32 {
        let mut rec = make_outcome(m, m as u64, Verdict::Caught, 5);
        rec.killing_test = Some(test_keys[(m as usize) % test_keys.len()].clone());
        rec.reaching_tests = test_keys.clone();
        outcomes.push(rec);
    }

    let encoded = turtles_report::encode_outcomes_jsonl(&outcomes).unwrap();
    assert!(
        encoded.len() < 16 * 1024 * 1024,
        "expected interned v4 outcomes.jsonl < 16 MiB, got {} bytes",
        encoded.len()
    );
    assert!(
        encoded.len() * 8 < inline_est,
        "expected >= 8x shrinkage: encoded={} inline_est={inline_est}",
        encoded.len()
    );
    for line in encoded.split(|&b| b == b'\n').filter(|l| !l.is_empty()) {
        assert!(
            line.len() <= MAX_NDJSON_LINE_BYTES,
            "v4 outcomes.jsonl line exceeded 64 KiB: {}",
            line.len()
        );
    }
    let decoded = read_outcomes_jsonl(encoded.as_slice()).unwrap();
    assert_eq!(decoded.len(), 1_000);
    assert_eq!(decoded[0].reaching_tests.len(), 2_000);
    assert!(decoded.iter().all(|r| r.killing_test.is_some()));
}

#[test]
fn merge_rejects_legacy_v3_and_invalid_test_table_shards_fail_closed() {
    use turtles_model::{
        CanonicalTestKey, IndexedOutcomeRecord, OutcomeFileLine, TestNameTable, TestTableChunk,
    };

    let ws = tempfile::tempdir().unwrap();
    let (_provider, reader, metrics) = new_metrics();
    let mut o1 = make_outcome(1, 10, Verdict::Caught, 4);
    let tk = CanonicalTestKey::from_parts("demo", "lib", "demo", "tests::k1").unwrap();
    o1.killing_test = Some(tk.clone());
    o1.reaching_tests = vec![tk.clone()];
    let digest = compute_viable_set_digest([(o1.mutant_id.unwrap(), &o1.fingerprint)]);
    let baseline = BaselineSummary {
        ready: true,
        passed: true,
        tests_total: 2,
        failed_tests: vec![],
        excluded_flaky_tests: vec![],
        duration_ms: 10,
    };
    let s1 = make_shard_data(
        ShardSpec::new(1, 1).unwrap(),
        1,
        digest,
        vec![o1.clone()],
        baseline,
        false,
    );

    let cases: Vec<(&str, Vec<u8>)> = vec![
        (
            "legacy_v3",
            format!(
                "{}\n",
                serde_json::to_string(&turtles_model::OutcomeRecord {
                    schema_version: 3,
                    ..o1.clone()
                })
                .unwrap()
            )
            .into_bytes(),
        ),
        (
            "bad_offset",
            format!(
                "{}\n",
                serde_json::to_string(&OutcomeFileLine::TestTable(TestTableChunk {
                    schema_version: OUTCOME_SCHEMA_VERSION,
                    offset: 1,
                    tests: vec![tk.clone()],
                }))
                .unwrap()
            )
            .into_bytes(),
        ),
        ("dup_table_key", {
            let c0 = serde_json::to_string(&OutcomeFileLine::TestTable(TestTableChunk {
                schema_version: OUTCOME_SCHEMA_VERSION,
                offset: 0,
                tests: vec![tk.clone()],
            }))
            .unwrap();
            let c1 = serde_json::to_string(&OutcomeFileLine::TestTable(TestTableChunk {
                schema_version: OUTCOME_SCHEMA_VERSION,
                offset: 1,
                tests: vec![tk.clone()],
            }))
            .unwrap();
            format!("{c0}\n{c1}\n").into_bytes()
        }),
        ("oob_index", {
            let tbl = TestNameTable::from_keys_strict(vec![tk]).unwrap();
            let mut idx = IndexedOutcomeRecord::from_outcome(&o1, tbl.index_map()).unwrap();
            idx.reaching_test_indices = vec![7];
            let c0 = serde_json::to_string(&OutcomeFileLine::TestTable(
                tbl.build_chunks_within_line_limit(65_536).unwrap()[0].clone(),
            ))
            .unwrap();
            let oline = serde_json::to_string(&OutcomeFileLine::Outcome(Box::new(idx))).unwrap();
            format!("{c0}\n{oline}\n").into_bytes()
        }),
        (
            "oversized_line",
            format!(
                "{}\n",
                " ".repeat(turtles_model::MAX_NDJSON_LINE_BYTES + 16)
            )
            .into_bytes(),
        ),
    ];

    let mut expected_aborts = 0u64;
    for (name, bad_bytes) in cases {
        let dir = ws.path().join(name);
        fs::create_dir_all(&dir).unwrap();
        fs::write(dir.join("report.json"), s1.report.to_json_pretty().unwrap()).unwrap();
        fs::write(dir.join("outcomes.jsonl"), bad_bytes).unwrap();
        let out_rel = WorkspaceRelPath::try_from(format!("out_{name}")).unwrap();
        let out_paths = MergeOutputPaths::from_output_dir(out_rel.clone()).unwrap();
        assert!(
            merge_shard_inputs(
                ws.path(),
                &[WorkspaceRelPath::try_from(name).unwrap()],
                &out_paths,
                &metrics,
            )
            .is_err(),
            "expected fail-closed merge abort for case {name}"
        );
        expected_aborts += 1;
        assert_eq!(counter_sum(&reader, "merge.abort_total"), expected_aborts);
        assert!(!ws.path().join(out_rel.as_str()).exists());
    }
}

proptest::proptest! {
    #![proptest_config(proptest::prelude::ProptestConfig::with_cases(24))]

    #[test]
    fn prop_merge_test_tables_deterministic_across_shard_permutations(
        shard_count in 1_usize..=4,
        test_subsets in proptest::collection::vec(
            proptest::collection::btree_set(0_u8..12, 1..=6),
            1..=4
        )
    ) {
        use turtles_model::{CanonicalTestKey, IndexedOutcomeRecord, TestNameTable};
        use turtles_report::merge::{IndexedShardInputData, merge_indexed_shards_in_memory};

        let (_provider, _reader, metrics) = new_metrics();
        let pool: Vec<CanonicalTestKey> = (0..12_u8)
            .map(|i| CanonicalTestKey::from_parts("demo", "lib", "demo", &format!("tests::t{i:02}")).unwrap())
            .collect();

        let mut viable_pairs = Vec::new();
        let mut raw_shards = Vec::new();
        for s_idx in 0..shard_count {
            let subset = &test_subsets[s_idx % test_subsets.len()];
            let mut m = make_outcome((s_idx + 1) as u32, (s_idx + 100) as u64, Verdict::Caught, 5);
            let reaching: Vec<CanonicalTestKey> = subset.iter().map(|&i| pool[i as usize].clone()).collect();
            m.killing_test = reaching.first().cloned();
            m.reaching_tests = reaching;
            viable_pairs.push((m.mutant_id.unwrap(), m.fingerprint.clone()));
            raw_shards.push(m);
        }
        let digest = compute_viable_set_digest(viable_pairs.iter().map(|(id, fp)| (*id, fp)));

        let shards: Vec<IndexedShardInputData> = raw_shards
            .iter()
            .enumerate()
            .map(|(i, rec)| {
                let baseline = BaselineSummary {
                    ready: true,
                    passed: true,
                    tests_total: 12,
                    failed_tests: vec![],
                    excluded_flaky_tests: vec![],
                    duration_ms: 10,
                };
                let s = make_shard_data(
                    ShardSpec::new((i + 1) as u32, shard_count as u32).unwrap(),
                    shard_count as u64,
                    digest.clone(),
                    vec![rec.clone()],
                    baseline,
                    false,
                );
                let tbl = TestNameTable::from_outcomes_sorted(&s.outcomes).unwrap();
                let idx = IndexedOutcomeRecord::from_outcome(&s.outcomes[0], tbl.index_map()).unwrap();
                IndexedShardInputData { report: s.report, test_table: tbl, outcomes: vec![idx] }
            })
            .collect();

        let mut reversed = shards.clone();
        reversed.reverse();

        let m_fwd = merge_indexed_shards_in_memory(shards, &metrics).unwrap();
        let m_rev = merge_indexed_shards_in_memory(reversed, &metrics).unwrap();

        let b_fwd = turtles_report::encode_indexed_outcomes_jsonl_within(
            &m_fwd.merged_test_table,
            &m_fwd.indexed_outcomes,
            MAX_OUTCOMES_JSONL_BYTES,
        ).unwrap();
        let b_rev = turtles_report::encode_indexed_outcomes_jsonl_within(
            &m_rev.merged_test_table,
            &m_rev.indexed_outcomes,
            MAX_OUTCOMES_JSONL_BYTES,
        ).unwrap();
        proptest::prop_assert_eq!(b_fwd, b_rev);
        proptest::prop_assert_eq!(m_fwd.outcomes, m_rev.outcomes);
    }
}
