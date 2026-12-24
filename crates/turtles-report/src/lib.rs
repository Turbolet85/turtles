#![forbid(unsafe_code)]
#![cfg_attr(coverage_nightly, feature(coverage_attribute))]

use std::io::{Read, Write};
use std::path::{Path, PathBuf};

use tempfile::NamedTempFile;
use tracing::{info, info_span};
use turtles_model::{
    CacheEntry, ConfigError, DEFAULT_MAX_DIAGNOSTIC_BYTES, ExitCode, MAX_CACHE_SHARD_BYTES,
    MAX_JSON_NESTING_DEPTH, MAX_NDJSON_LINE_BYTES, MAX_OUTCOMES_JSONL_BYTES, MAX_REPORT_JSON_BYTES,
    OutcomeRecord, PathContainmentError, ReadBoundedError, RunReport, SchemaError,
    WorkspaceRelPath, create_confined_dir_all, exceeds_json_depth_limit, read_bounded,
    sanitize_diagnostic_fragment, validate_confined_dir_root,
    validate_parent_no_symlink_components,
};

pub mod export;
pub mod ledger;
pub mod merge;
pub mod render;
pub mod series;
pub mod stream;

pub use export::{
    CARGO_MUTANTS_COMPAT_VERSION, CARGO_MUTANTS_DIFF_SCHEMA_VERSION,
    CARGO_MUTANTS_SCORE_SERIES_NOTE, CargoMutantsDiffExport, CargoMutantsDiffOutcome,
    CargoMutantsNativeMetadata, CargoMutantsOutcomeSummary, ExternalCargoMutantsOutcome,
    MUTATION_TESTING_SCHEMA_V2_VERSION, MutationTestingV2Report, NonExecutedDiffOutcome,
    ParityComparison, V2FileResult, V2FrameworkInfo, V2Location, V2MutantResult, V2MutantStatus,
    V2PerformanceStats, V2Position, V2ReportConfig, V2Thresholds, build_cargo_mutants_diff,
    build_v2_report, compare_cargo_mutants_parity, parse_cargo_mutants_outcomes_json,
    write_cargo_mutants_diff_atomic, write_v2_export_atomic,
};

pub use ledger::{
    read_optional_equivalents_ledger, write_declined_run_artifacts_atomic,
    write_equivalents_ledger_atomic,
};

pub use merge::{
    MERGE_DURATION_MS_BUCKETS, MergeOutcome, MergeOutputPaths, MergedInMemory, ReportMetrics,
    ShardInputData, merge_shard_inputs, merge_shards_in_memory, persist_merged_shards,
    prepare_merged_shards,
};

pub use render::{
    RunSummaryMetrics, render_human_preview, render_human_report, render_human_report_with_summary,
    render_json_preview, render_json_report,
};

pub use series::{
    PriorReportMetadata, SCORE_SERIES_FILENAME, read_optional_prior_report_metadata,
    read_optional_score_series_snapshot, score_series_rel_path, write_score_series_snapshot_atomic,
};

pub use stream::StreamingOutcomesWriter;

fn clean(raw: &str) -> String {
    sanitize_diagnostic_fragment(raw, DEFAULT_MAX_DIAGNOSTIC_BYTES)
}

#[derive(Debug, thiserror::Error)]
pub enum ReportError {
    #[error(transparent)]
    Config(#[from] ConfigError),
    #[error(transparent)]
    Schema(#[from] SchemaError),
    #[error(transparent)]
    PathContainment(#[from] PathContainmentError),
    #[error("report input exceeded maximum size of {limit_bytes} bytes")]
    InputTooLarge { limit_bytes: usize },
    #[error("JSON nesting depth in '{artifact}' exceeded maximum of {max_depth}")]
    DepthLimitExceeded {
        artifact: &'static str,
        max_depth: usize,
    },
    #[error("schema validation failed for '{artifact}': {}", clean(.detail))]
    SchemaValidation {
        artifact: &'static str,
        detail: String,
    },
    #[error("merge aborted: {}", clean(.detail))]
    MergeAborted { detail: String },
    #[error("report I/O error: {}", clean(.detail))]
    Io { detail: String },
    #[error("report operation '{operation}' is not implemented in this build")]
    NotYetImplemented { operation: &'static str },
}

impl ReportError {
    pub const fn exit_code(&self) -> ExitCode {
        ExitCode::InternalOrUsageError
    }
}

impl From<ReadBoundedError> for ReportError {
    fn from(err: ReadBoundedError) -> Self {
        match err {
            ReadBoundedError::LimitExceeded { limit_bytes } => Self::InputTooLarge { limit_bytes },
            ReadBoundedError::InvalidUtf8 => Self::Schema(SchemaError::InvalidUtf8),
            ReadBoundedError::Io { kind } => Self::Io {
                detail: kind.to_string(),
            },
        }
    }
}

fn map_json_parse_err(err: serde_json::Error) -> ReportError {
    ReportError::Schema(SchemaError::ParseFailed {
        detail: err.to_string(),
    })
}

fn map_io_err(err: std::io::Error) -> ReportError {
    ReportError::Io {
        detail: err.kind().to_string(),
    }
}

fn map_persist_err(err: tempfile::PathPersistError) -> ReportError {
    ReportError::Io {
        detail: err.error.kind().to_string(),
    }
}

pub fn read_report_json<R: Read>(reader: R) -> Result<RunReport, ReportError> {
    let bytes = read_bounded(reader, MAX_REPORT_JSON_BYTES)?;
    if exceeds_json_depth_limit(&bytes, MAX_JSON_NESTING_DEPTH) {
        return Err(ReportError::DepthLimitExceeded {
            artifact: "report.json",
            max_depth: MAX_JSON_NESTING_DEPTH,
        });
    }
    let report: RunReport = serde_json::from_slice(&bytes).map_err(map_json_parse_err)?;
    report.validate()?;
    Ok(report)
}

pub fn read_cache_entry_json<R: Read>(reader: R) -> Result<CacheEntry, ReportError> {
    let bytes = read_bounded(reader, MAX_CACHE_SHARD_BYTES)?;
    if exceeds_json_depth_limit(&bytes, MAX_JSON_NESTING_DEPTH) {
        return Err(ReportError::DepthLimitExceeded {
            artifact: "cache_entry",
            max_depth: MAX_JSON_NESTING_DEPTH,
        });
    }
    let entry: CacheEntry = serde_json::from_slice(&bytes).map_err(map_json_parse_err)?;
    entry.validate()?;
    Ok(entry)
}

pub fn read_outcomes_jsonl<R: Read>(reader: R) -> Result<Vec<OutcomeRecord>, ReportError> {
    let bytes = read_bounded(reader, MAX_OUTCOMES_JSONL_BYTES)?;
    let mut records = Vec::new();

    for raw_line in bytes.split(|&b| b == b'\n') {
        let line = raw_line.strip_suffix(b"\r").unwrap_or(raw_line);
        if line.is_empty() {
            continue;
        }
        if line.len() > MAX_NDJSON_LINE_BYTES {
            return Err(ReportError::InputTooLarge {
                limit_bytes: MAX_NDJSON_LINE_BYTES,
            });
        }
        if exceeds_json_depth_limit(line, MAX_JSON_NESTING_DEPTH) {
            return Err(ReportError::DepthLimitExceeded {
                artifact: "outcomes.jsonl",
                max_depth: MAX_JSON_NESTING_DEPTH,
            });
        }
        let record: OutcomeRecord = serde_json::from_slice(line).map_err(map_json_parse_err)?;
        record.validate()?;
        records.push(record);
    }

    Ok(records)
}

pub fn write_atomic_in_confined_dir(
    workspace_root: &Path,
    rel_path: &WorkspaceRelPath,
    bytes: &[u8],
) -> Result<PathBuf, ReportError> {
    let (parent_dir, file_name) = validate_parent_no_symlink_components(workspace_root, rel_path)?;

    let mut temp = NamedTempFile::new_in(&parent_dir).map_err(map_io_err)?;
    temp.as_file_mut().write_all(bytes).map_err(map_io_err)?;
    temp.as_file_mut().sync_all().map_err(map_io_err)?;

    // Explicitly close the file handle before persisting for cross-platform atomic replacement.
    let temp_path = temp.into_temp_path();
    let final_path = parent_dir.join(&file_name);
    temp_path.persist(&final_path).map_err(map_persist_err)?;

    Ok(final_path)
}

pub fn write_bytes_atomic_confined(
    workspace_root: &Path,
    rel_path: &WorkspaceRelPath,
    bytes: &[u8],
) -> Result<(), ReportError> {
    validate_confined_dir_root(workspace_root)?;
    if let Some(parent_rel) = rel_path.parent() {
        create_confined_dir_all(workspace_root, &parent_rel)?;
    }
    let _ = write_atomic_in_confined_dir(workspace_root, rel_path, bytes)?;
    Ok(())
}

pub(crate) fn encode_outcomes_jsonl(outcomes: &[OutcomeRecord]) -> Result<Vec<u8>, ReportError> {
    let mut ordered: Vec<&OutcomeRecord> = outcomes.iter().collect();
    ordered.sort_by(|a, b| {
        a.fingerprint
            .cmp(&b.fingerprint)
            .then_with(|| a.mutant_id.cmp(&b.mutant_id))
    });

    let mut buf = Vec::new();
    for record in ordered {
        let line = record.to_json_line()?;
        buf.extend_from_slice(line.as_bytes());
        buf.push(b'\n');
    }
    Ok(buf)
}

pub fn write_report_json_atomic(
    workspace_root: &Path,
    rel_path: &WorkspaceRelPath,
    report: &RunReport,
) -> Result<(), ReportError> {
    let mut json = report.to_json_pretty()?;
    json.push('\n');
    write_bytes_atomic_confined(workspace_root, rel_path, json.as_bytes())
}

pub fn write_outcomes_jsonl_atomic(
    workspace_root: &Path,
    rel_path: &WorkspaceRelPath,
    outcomes: &[OutcomeRecord],
) -> Result<(), ReportError> {
    let bytes = encode_outcomes_jsonl(outcomes)?;
    write_bytes_atomic_confined(workspace_root, rel_path, &bytes)
}

pub fn write_run_artifacts_atomic(
    workspace_root: &Path,
    output_dir: &WorkspaceRelPath,
    report: &RunReport,
    outcomes: &[OutcomeRecord],
) -> Result<(), ReportError> {
    let span = info_span!(
        "report.write_summary",
        "otel.kind" = "internal",
        output_dir = output_dir.as_str(),
        count = outcomes.len() as u64,
        exit_code = i64::from(report.exit_code.as_i32()),
    );
    let _enter = span.enter();

    let outcomes_rel =
        WorkspaceRelPath::try_from(format!("{}/outcomes.jsonl", output_dir.as_str()))?;
    let report_rel = WorkspaceRelPath::try_from(format!("{}/report.json", output_dir.as_str()))?;

    write_outcomes_jsonl_atomic(workspace_root, &outcomes_rel, outcomes)?;
    write_report_json_atomic(workspace_root, &report_rel, report)?;

    info!(
        output_dir = output_dir.as_str(),
        count = outcomes.len() as u64,
        exit_code = i64::from(report.exit_code.as_i32()),
        "persisted run report and outcomes artifacts"
    );
    Ok(())
}

/// Atomically finalizes an already-streamed [`StreamingOutcomesWriter`] into canonical
/// deterministic `outcomes.jsonl` order alongside `report.json` under the canonical
/// `report.write_summary` span and structured event.
pub fn finalize_streamed_run_artifacts_atomic(
    workspace_root: &Path,
    output_dir: &WorkspaceRelPath,
    report: &RunReport,
    outcomes: &[OutcomeRecord],
    stream_writer: StreamingOutcomesWriter,
) -> Result<(), ReportError> {
    let count = outcomes.len() as u64;
    let span = info_span!(
        "report.write_summary",
        "otel.kind" = "internal",
        output_dir = output_dir.as_str(),
        count,
        exit_code = i64::from(report.exit_code.as_i32()),
    );
    let _enter = span.enter();

    let outcomes_rel =
        WorkspaceRelPath::try_from(format!("{}/outcomes.jsonl", output_dir.as_str()))?;
    let report_rel = WorkspaceRelPath::try_from(format!("{}/report.json", output_dir.as_str()))?;
    stream_writer.finish()?;
    write_outcomes_jsonl_atomic(workspace_root, &outcomes_rel, outcomes)?;
    write_report_json_atomic(workspace_root, &report_rel, report)?;

    info!(
        output_dir = output_dir.as_str(),
        count,
        exit_code = i64::from(report.exit_code.as_i32()),
        "persisted run report and outcomes artifacts"
    );
    Ok(())
}

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
mod tests {
    use std::fs;
    use std::io;

    use tempfile::NamedTempFile;

    use super::{
        ReportError, map_io_err, map_persist_err, read_cache_entry_json, read_outcomes_jsonl,
        read_report_json, write_atomic_in_confined_dir, write_run_artifacts_atomic,
    };
    use turtles_model::{
        BaselineSummary, CacheEntry, CacheKey, ConstFallbackSummary, DEFAULT_SCORE_FORMULA,
        ExcludedTargetsSummary, ExecutionMode, ExitCode, Fingerprint, MAX_NDJSON_LINE_BYTES,
        MutantId, OutcomeRecord, PathContainmentError, ReadBoundedError, Rfc3339Utc, RunReport,
        RunScope, SchemaError, ScoreSeriesBreak, ScoreSeriesBreakReason, SkipCategory,
        SkipsByCategory, UserExclusionSummary, Verdict, VerdictSummary, WeakMutationSummary,
        WorkspaceRelPath,
    };

    #[test]
    fn bounded_readers_parse_valid_json_and_reject_oversized_or_deep_inputs() {
        let ts = Rfc3339Utc::try_from("2026-11-29T13:20:57Z").unwrap();
        let report = RunReport {
            schema_version: turtles_model::REPORT_SCHEMA_VERSION,
            generated_at: ts,
            execution_mode: ExecutionMode::SingleBuildSchemata,
            exit_code: ExitCode::Success,
            baseline: BaselineSummary {
                ready: true,
                passed: true,
                tests_total: 2,
                failed_tests: vec![],
                excluded_flaky_tests: vec![],
                duration_ms: 10,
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
                weak_mutation_enabled: true,
                min_score: None,
                timeout_as_caught: false,
                manifest_path: None,
                extra_sibling_assets: vec![],
            },
            verdicts: VerdictSummary::default(),
            total: 0,
            score_formula: DEFAULT_SCORE_FORMULA.to_owned(),
            mutation_score: None,
            killed_including_timeout: None,
            caught_over_tested: None,
            skips_by_category: SkipsByCategory::default(),
            excluded_targets: ExcludedTargetsSummary::default(),
            user_exclusions: UserExclusionSummary::default(),
            score_series_break: None,
            declined_reason: None,
            equivalent_ids: vec![],
            operator_set_digest: None,
            skip_rule_version: None,
            const_fallback: ConstFallbackSummary::default(),
            weak_mutation: WeakMutationSummary::default(),
            verification_gate: None,
        };
        let encoded = report.to_json_pretty().unwrap();
        assert_eq!(read_report_json(encoded.as_bytes()).unwrap(), report);

        let record = OutcomeRecord {
            schema_version: turtles_model::OUTCOME_SCHEMA_VERSION,
            mutant_id: Some(MutantId::try_from(1).unwrap()),
            fingerprint: Fingerprint::try_from("a".repeat(64)).unwrap(),
            cache_key: None,
            file: WorkspaceRelPath::try_from("src/lib.rs").unwrap(),
            line: 7,
            column: Some(5),
            end_line: Some(7),
            end_column: Some(10),
            operator: "+".to_owned(),
            replacement: "-".to_owned(),
            verdict: Verdict::Caught,
            duration_ms: 12,
            killing_test: None,
            reaching_tests: Vec::new(),
            cached: false,
            status_reason: None,
            source_snippet: Some("a + b".to_owned()),
            enclosing_item_path: Some("add".to_owned()),
            execution_mode: ExecutionMode::SingleBuildSchemata,
            not_infected: false,
        };
        let line = format!("{}\n", record.to_json_line().unwrap());
        let parsed = read_outcomes_jsonl(line.as_bytes()).unwrap();
        assert_eq!(parsed, vec![record]);

        let huge_line = vec![b'a'; MAX_NDJSON_LINE_BYTES + 1];
        assert!(matches!(
            read_outcomes_jsonl(huge_line.as_slice()),
            Err(ReportError::InputTooLarge {
                limit_bytes
            }) if limit_bytes == MAX_NDJSON_LINE_BYTES
        ));

        let deep = format!("{}{}", "[".repeat(140), "]".repeat(140));
        assert!(matches!(
            read_report_json(deep.as_bytes()),
            Err(ReportError::DepthLimitExceeded {
                artifact: "report.json",
                max_depth: 128,
            })
        ));
        assert!(matches!(
            read_cache_entry_json(deep.as_bytes()),
            Err(ReportError::DepthLimitExceeded {
                artifact: "cache_entry",
                max_depth: 128,
            })
        ));
        assert!(matches!(
            read_outcomes_jsonl(deep.as_bytes()),
            Err(ReportError::DepthLimitExceeded {
                artifact: "outcomes.jsonl",
                max_depth: 128,
            })
        ));

        let ws = tempfile::tempdir().unwrap();
        let out_dir = WorkspaceRelPath::try_from("nested/out").unwrap();
        write_run_artifacts_atomic(ws.path(), &out_dir, &report, &parsed).unwrap();
        assert_eq!(
            read_report_json(fs::File::open(ws.path().join("nested/out/report.json")).unwrap())
                .unwrap(),
            report
        );
        assert_eq!(
            read_outcomes_jsonl(
                fs::File::open(ws.path().join("nested/out/outcomes.jsonl")).unwrap()
            )
            .unwrap(),
            parsed
        );
    }

    #[test]
    fn write_atomic_in_confined_dir_writes_and_replaces_safely() {
        let dir = tempfile::tempdir().unwrap();
        fs::create_dir(dir.path().join("out")).unwrap();

        let rel = WorkspaceRelPath::try_from("out/report.json").unwrap();
        let p1 = write_atomic_in_confined_dir(dir.path(), &rel, b"first").unwrap();
        assert_eq!(fs::read(&p1).unwrap(), b"first");

        let p2 = write_atomic_in_confined_dir(dir.path(), &rel, b"second").unwrap();
        assert_eq!(p1, p2);
        assert_eq!(fs::read(&p2).unwrap(), b"second");
    }

    #[cfg(unix)]
    #[test]
    fn write_atomic_in_confined_dir_rejects_symlink_parent_or_target() {
        use std::os::unix::fs::symlink;

        let workspace = tempfile::tempdir().unwrap();
        let outside = tempfile::tempdir().unwrap();

        symlink(outside.path(), workspace.path().join("out_link")).unwrap();
        let rel = WorkspaceRelPath::try_from("out_link/report.json").unwrap();
        assert!(matches!(
            write_atomic_in_confined_dir(workspace.path(), &rel, b"nope"),
            Err(ReportError::PathContainment(
                PathContainmentError::SymlinkDetected { .. }
            ))
        ));
    }

    #[test]
    fn report_json_round_trips_skips_excluded_targets_and_score_series_break() {
        let workspace = tempfile::tempdir().unwrap();
        fs::create_dir_all(workspace.path().join("out")).unwrap();
        let rel = WorkspaceRelPath::try_from("out/report.json").unwrap();

        let mut skips = SkipsByCategory::default();
        skips.add_count(SkipCategory::ConstContext, 4);
        skips.add_count(SkipCategory::ArrayLength, 1);
        skips.add_count(SkipCategory::Pattern, 3);
        skips.add_count(SkipCategory::MatchGuard, 2);
        skips.add_count(SkipCategory::UnsafeBlock, 5);
        skips.add_count(SkipCategory::MacroInvocation, 6);
        skips.add_count(SkipCategory::NonSwitchableOperator, 2);

        let excluded = ExcludedTargetsSummary {
            proc_macro: 1,
            custom_build: 1,
            test: 2,
            example: 1,
            bench: 1,
            inline_test_items: 3,
        };

        let base_report = RunReport {
            schema_version: turtles_model::REPORT_SCHEMA_VERSION,
            generated_at: Rfc3339Utc::try_from("2026-12-02T10:00:00Z").unwrap(),
            execution_mode: ExecutionMode::SingleBuildSchemata,
            exit_code: ExitCode::Success,
            baseline: BaselineSummary {
                ready: true,
                passed: true,
                tests_total: 4,
                failed_tests: vec![],
                excluded_flaky_tests: vec![],
                duration_ms: 25,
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
                weak_mutation_enabled: true,
                min_score: None,
                timeout_as_caught: false,
                manifest_path: None,
                extra_sibling_assets: vec![],
            },
            verdicts: VerdictSummary::default(),
            total: 0,
            score_formula: DEFAULT_SCORE_FORMULA.to_owned(),
            mutation_score: None,
            killed_including_timeout: None,
            caught_over_tested: None,
            skips_by_category: skips,
            excluded_targets: excluded,
            user_exclusions: UserExclusionSummary::default(),
            score_series_break: None,
            declined_reason: None,
            equivalent_ids: vec![],
            operator_set_digest: None,
            skip_rule_version: None,
            const_fallback: ConstFallbackSummary::default(),
            weak_mutation: WeakMutationSummary::default(),
            verification_gate: None,
        };

        // 1. Atomic persist + bounded read with explicit `"score_series_break": null`.
        let null_json = base_report.to_json_pretty().unwrap();
        assert!(null_json.contains("\"score_series_break\": null"));
        let path = write_atomic_in_confined_dir(workspace.path(), &rel, null_json.as_bytes())
            .expect("atomic write null-break report");
        let parsed_null = read_report_json(fs::File::open(&path).unwrap()).unwrap();
        assert_eq!(parsed_null, base_report);

        // 2. Atomic replace + bounded read with populated `Some(ScoreSeriesBreak { ... })`.
        let prev_id = Fingerprint::try_from("a".repeat(64)).unwrap();
        let curr_id = Fingerprint::try_from("b".repeat(64)).unwrap();
        let populated_report = RunReport {
            score_series_break: Some(ScoreSeriesBreak {
                previous_series_id: prev_id.clone(),
                current_series_id: curr_id.clone(),
                reasons: vec![
                    ScoreSeriesBreakReason::OperatorAdded,
                    ScoreSeriesBreakReason::OperatorRemoved,
                    ScoreSeriesBreakReason::SkipRuleChanged,
                    ScoreSeriesBreakReason::SchemaVersionChanged,
                ],
            }),
            ..base_report.clone()
        };
        let populated_json = populated_report.to_json_pretty().unwrap();
        let path2 = write_atomic_in_confined_dir(workspace.path(), &rel, populated_json.as_bytes())
            .expect("atomic write populated-break report");
        assert_eq!(path, path2);
        let parsed_populated = read_report_json(fs::File::open(&path2).unwrap()).unwrap();
        assert_eq!(parsed_populated, populated_report);

        // 3. Fail-closed rejection of invalid `ScoreSeriesBreak` payloads on bounded read.
        let invalid_empty = RunReport {
            score_series_break: Some(ScoreSeriesBreak {
                previous_series_id: prev_id.clone(),
                current_series_id: curr_id,
                reasons: vec![],
            }),
            ..base_report.clone()
        };
        let invalid_empty_json = serde_json::to_string(&invalid_empty).unwrap();
        assert!(matches!(
            read_report_json(invalid_empty_json.as_bytes()),
            Err(ReportError::Schema(SchemaError::InvariantViolation { .. }))
        ));

        let invalid_same_ids = RunReport {
            score_series_break: Some(ScoreSeriesBreak {
                previous_series_id: prev_id.clone(),
                current_series_id: prev_id,
                reasons: vec![ScoreSeriesBreakReason::SkipRuleChanged],
            }),
            ..base_report
        };
        let invalid_same_ids_json = serde_json::to_string(&invalid_same_ids).unwrap();
        assert!(matches!(
            read_report_json(invalid_same_ids_json.as_bytes()),
            Err(ReportError::Schema(SchemaError::InvariantViolation { .. }))
        ));
    }

    #[test]
    fn cache_entry_reader_read_bounded_conversions_and_io_error_paths() {
        let valid_entry = CacheEntry {
            schema_version: 1,
            cache_key: CacheKey::try_from("a".repeat(64)).unwrap(),
            fingerprint: Fingerprint::try_from("b".repeat(64)).unwrap(),
            verdict: Verdict::Caught,
            duration_ms: 15,
            recorded_at: Rfc3339Utc::try_from("2026-12-02T12:00:00Z").unwrap(),
            killing_test: None,
        };
        let encoded = serde_json::to_string(&valid_entry).unwrap();
        assert_eq!(
            read_cache_entry_json(encoded.as_bytes()).unwrap(),
            valid_entry
        );

        assert!(matches!(
            read_cache_entry_json(b"{bad".as_slice()),
            Err(ReportError::Schema(SchemaError::ParseFailed { .. }))
        ));

        let bad_ver = serde_json::to_string(&CacheEntry {
            schema_version: 9,
            ..valid_entry.clone()
        })
        .unwrap();
        assert!(matches!(
            read_cache_entry_json(bad_ver.as_bytes()),
            Err(ReportError::Schema(
                SchemaError::UnsupportedSchemaVersion { .. }
            ))
        ));

        let uncacheable = serde_json::to_string(&CacheEntry {
            verdict: Verdict::Timeout,
            ..valid_entry
        })
        .unwrap();
        assert!(matches!(
            read_cache_entry_json(uncacheable.as_bytes()),
            Err(ReportError::Schema(SchemaError::InvariantViolation { .. }))
        ));

        // Malformed NDJSON line + CRLF empty lines
        assert!(matches!(
            read_outcomes_jsonl(b"\r\n{malformed}\r\n".as_slice()),
            Err(ReportError::Schema(SchemaError::ParseFailed { .. }))
        ));

        // ReportError::from(ReadBoundedError) across all 3 variants + clean() Display + exit_code()
        let too_large = ReportError::from(ReadBoundedError::LimitExceeded { limit_bytes: 32 });
        assert!(matches!(
            too_large,
            ReportError::InputTooLarge { limit_bytes: 32 }
        ));
        assert_eq!(too_large.exit_code(), ExitCode::InternalOrUsageError);

        let bad_utf8 = ReportError::from(ReadBoundedError::InvalidUtf8);
        assert!(matches!(
            bad_utf8,
            ReportError::Schema(SchemaError::InvalidUtf8)
        ));

        let io_converted = ReportError::from(ReadBoundedError::Io {
            kind: io::ErrorKind::BrokenPipe,
        });
        assert!(matches!(io_converted, ReportError::Io { .. }));

        let dirty_io = ReportError::Io {
            detail: "\x1b[31mdisk full\x1b[0m".to_owned(),
        };
        assert_eq!(dirty_io.to_string(), "report I/O error: disk full");
        assert!(!dirty_io.to_string().contains('\x1b'));

        let mapped_io = map_io_err(io::Error::new(io::ErrorKind::PermissionDenied, "denied"));
        assert!(matches!(mapped_io, ReportError::Io { .. }));

        // Persist onto an existing directory triggers PathPersistError cleanly.
        let dir = tempfile::tempdir().unwrap();
        let subdir = dir.path().join("target_dir");
        fs::create_dir(&subdir).unwrap();
        let temp = NamedTempFile::new_in(dir.path()).unwrap();
        let persist_err = temp.into_temp_path().persist(&subdir).unwrap_err();
        assert!(matches!(
            map_persist_err(persist_err),
            ReportError::Io { .. }
        ));

        // Missing parent directory fails closed via PathContainment
        let missing_rel = WorkspaceRelPath::try_from("no-such-dir/report.json").unwrap();
        assert!(matches!(
            write_atomic_in_confined_dir(dir.path(), &missing_rel, b"{}"),
            Err(ReportError::PathContainment(
                PathContainmentError::NotFound { .. }
            ))
        ));
    }
}
