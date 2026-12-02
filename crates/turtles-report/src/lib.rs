#![forbid(unsafe_code)]

use std::io::{Read, Write};
use std::path::{Path, PathBuf};

use tempfile::NamedTempFile;
use turtles_model::{
    CacheEntry, DEFAULT_MAX_DIAGNOSTIC_BYTES, ExitCode, MAX_CACHE_SHARD_BYTES,
    MAX_NDJSON_LINE_BYTES, MAX_OUTCOMES_JSONL_BYTES, MAX_REPORT_JSON_BYTES, OutcomeRecord,
    PathContainmentError, ReadBoundedError, RunReport, SchemaError, WorkspaceRelPath, read_bounded,
    sanitize_diagnostic_fragment, validate_parent_no_symlink_components,
};

fn clean(raw: &str) -> String {
    sanitize_diagnostic_fragment(raw, DEFAULT_MAX_DIAGNOSTIC_BYTES)
}

#[derive(Debug, thiserror::Error)]
pub enum ReportError {
    #[error(transparent)]
    Schema(#[from] SchemaError),
    #[error(transparent)]
    PathContainment(#[from] PathContainmentError),
    #[error("report input exceeded maximum size of {limit_bytes} bytes")]
    InputTooLarge { limit_bytes: usize },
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

pub fn read_report_json<R: Read>(reader: R) -> Result<RunReport, ReportError> {
    let bytes = read_bounded(reader, MAX_REPORT_JSON_BYTES)?;
    let report: RunReport =
        serde_json::from_slice(&bytes).map_err(|err| SchemaError::ParseFailed {
            detail: err.to_string(),
        })?;
    report.validate()?;
    Ok(report)
}

pub fn read_cache_entry_json<R: Read>(reader: R) -> Result<CacheEntry, ReportError> {
    let bytes = read_bounded(reader, MAX_CACHE_SHARD_BYTES)?;
    let entry: CacheEntry =
        serde_json::from_slice(&bytes).map_err(|err| SchemaError::ParseFailed {
            detail: err.to_string(),
        })?;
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
        let record: OutcomeRecord =
            serde_json::from_slice(line).map_err(|err| SchemaError::ParseFailed {
                detail: err.to_string(),
            })?;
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

    let mut temp = NamedTempFile::new_in(&parent_dir).map_err(|err| ReportError::Io {
        detail: err.kind().to_string(),
    })?;
    temp.as_file_mut()
        .write_all(bytes)
        .map_err(|err| ReportError::Io {
            detail: err.kind().to_string(),
        })?;
    temp.as_file_mut()
        .sync_all()
        .map_err(|err| ReportError::Io {
            detail: err.kind().to_string(),
        })?;

    // Explicitly close the file handle before persisting for cross-platform atomic replacement.
    let temp_path = temp.into_temp_path();
    let final_path = parent_dir.join(&file_name);
    temp_path
        .persist(&final_path)
        .map_err(|err| ReportError::Io {
            detail: err.error.kind().to_string(),
        })?;

    Ok(final_path)
}

#[cfg(test)]
mod tests {
    use std::fs;

    use super::{ReportError, read_outcomes_jsonl, read_report_json, write_atomic_in_confined_dir};
    use turtles_model::{
        BaselineSummary, ExcludedTargetsSummary, ExecutionMode, ExitCode, Fingerprint,
        MAX_NDJSON_LINE_BYTES, MutantId, OutcomeRecord, PathContainmentError, Rfc3339Utc,
        RunReport, RunScope, SchemaError, ScoreSeriesBreak, ScoreSeriesBreakReason, SkipCategory,
        SkipsByCategory, Verdict, VerdictSummary, WorkspaceRelPath,
    };

    #[test]
    fn bounded_readers_parse_valid_json_and_reject_oversized_or_deep_inputs() {
        let ts = Rfc3339Utc::try_from("2026-11-29T13:20:57Z").unwrap();
        let report = RunReport {
            schema_version: 1,
            generated_at: ts,
            execution_mode: ExecutionMode::SingleBuildSchemata,
            exit_code: ExitCode::Success,
            baseline: BaselineSummary {
                passed: true,
                duration_ms: 10,
                tests_run: 2,
                flaky_excluded: vec![],
            },
            scope: RunScope {
                mode: ExecutionMode::SingleBuildSchemata,
                shard: None,
                packages: vec!["demo".to_owned()],
                diff_scoped: false,
            },
            verdicts: VerdictSummary::default(),
            skips_by_category: SkipsByCategory::default(),
            excluded_targets: ExcludedTargetsSummary::default(),
            score_series_break: None,
        };
        let encoded = report.to_json_pretty().unwrap();
        assert_eq!(read_report_json(encoded.as_bytes()).unwrap(), report);

        let record = OutcomeRecord {
            schema_version: 1,
            mutant_id: MutantId::try_from(1).unwrap(),
            fingerprint: Fingerprint::try_from("a".repeat(64)).unwrap(),
            cache_key: None,
            file: WorkspaceRelPath::try_from("src/lib.rs").unwrap(),
            line: 7,
            operator: "+".to_owned(),
            replacement: "-".to_owned(),
            verdict: Verdict::Caught,
            duration_ms: 12,
            killing_test: None,
            cached: false,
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
            Err(ReportError::Schema(SchemaError::ParseFailed { .. }))
        ));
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
            schema_version: 1,
            generated_at: Rfc3339Utc::try_from("2026-12-02T10:00:00Z").unwrap(),
            execution_mode: ExecutionMode::SingleBuildSchemata,
            exit_code: ExitCode::Success,
            baseline: BaselineSummary {
                passed: true,
                duration_ms: 25,
                tests_run: 4,
                flaky_excluded: vec![],
            },
            scope: RunScope {
                mode: ExecutionMode::SingleBuildSchemata,
                shard: None,
                packages: vec!["demo".to_owned()],
                diff_scoped: false,
            },
            verdicts: VerdictSummary::default(),
            skips_by_category: skips,
            excluded_targets: excluded,
            score_series_break: None,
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
}
