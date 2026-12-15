//! Confined persistence and bounded readback of score-series cache metadata
//! (`<cache_dir>/score-series.json`) and fallback prior report metadata
//! (`<output_dir>/report.json`) for cross-run score-series break detection.

use std::path::Path;

use serde_json::Value as JsonValue;
use turtles_model::{
    MAX_JSON_NESTING_DEPTH, MAX_REPORT_JSON_BYTES, PathContainmentError, SchemaError,
    ScoreSeriesBreak, ScoreSeriesSnapshot, WorkspaceRelPath, ensure_confined_cache_gitignore,
    exceeds_json_depth_limit, open_confined_lock_file, open_confined_readonly, read_bounded,
    validate_confined_dir_root,
};

use crate::{ReportError, map_json_parse_err, write_bytes_atomic_confined};

/// Filename persisted inside `<cache_dir>` holding the prior comparable score-series descriptor.
pub const SCORE_SERIES_FILENAME: &str = "score-series.json";
const SCORE_SERIES_LOCK_FILENAME: &str = "score-series.lock";

/// Metadata extracted from a prior `<output_dir>/report.json` when cache metadata is absent.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PriorReportMetadata {
    pub report_schema_version: u32,
    pub score_series_break: Option<ScoreSeriesBreak>,
}

/// Builds the confined relative path `<cache_dir>/score-series.json`.
pub fn score_series_rel_path(
    cache_dir: &WorkspaceRelPath,
) -> Result<WorkspaceRelPath, ReportError> {
    WorkspaceRelPath::try_from(format!("{}/{SCORE_SERIES_FILENAME}", cache_dir.as_str()))
        .map_err(ReportError::from)
}

fn score_series_lock_rel_path(
    cache_dir: &WorkspaceRelPath,
) -> Result<WorkspaceRelPath, ReportError> {
    WorkspaceRelPath::try_from(format!(
        "{}/{SCORE_SERIES_LOCK_FILENAME}",
        cache_dir.as_str()
    ))
    .map_err(ReportError::from)
}

/// Reads an optional prior [`ScoreSeriesSnapshot`] from `<cache_dir>/score-series.json`.
///
/// Returns `Ok(None)` strictly when the file (or cache directory) does not exist; symlinks,
/// traversal, size-cap violations, depth > 128, unknown fields, and invalid schemas fail closed.
pub fn read_optional_score_series_snapshot(
    workspace_root: &Path,
    cache_dir: &WorkspaceRelPath,
) -> Result<Option<ScoreSeriesSnapshot>, ReportError> {
    validate_confined_dir_root(workspace_root)?;
    let rel_path = score_series_rel_path(cache_dir)?;
    let lock_rel = score_series_lock_rel_path(cache_dir)?;
    let _shared_lock = match open_confined_readonly(workspace_root, &lock_rel) {
        Ok(lock_file) => {
            lock_file.lock_shared().map_err(|err| ReportError::Io {
                detail: err.kind().to_string(),
            })?;
            Some(lock_file)
        }
        Err(PathContainmentError::NotFound { .. }) => None,
        Err(err) => return Err(ReportError::PathContainment(err)),
    };
    match open_confined_readonly(workspace_root, &rel_path) {
        Ok(file) => {
            let bytes = read_bounded(file, MAX_REPORT_JSON_BYTES)?;
            if exceeds_json_depth_limit(&bytes, MAX_JSON_NESTING_DEPTH) {
                return Err(ReportError::DepthLimitExceeded {
                    artifact: SCORE_SERIES_FILENAME,
                    max_depth: MAX_JSON_NESTING_DEPTH,
                });
            }
            let snapshot: ScoreSeriesSnapshot =
                serde_json::from_slice(&bytes).map_err(map_json_parse_err)?;
            snapshot.validate()?;
            Ok(Some(snapshot))
        }
        Err(PathContainmentError::NotFound { .. }) => Ok(None),
        Err(err) => Err(ReportError::PathContainment(err)),
    }
}

/// Atomically persists a validated [`ScoreSeriesSnapshot`] to `<cache_dir>/score-series.json`
/// under a persistent `<cache_dir>/score-series.lock` sidecar via [`write_bytes_atomic_confined`].
pub fn write_score_series_snapshot_atomic(
    workspace_root: &Path,
    cache_dir: &WorkspaceRelPath,
    snapshot: &ScoreSeriesSnapshot,
) -> Result<(), ReportError> {
    let rel_path = score_series_rel_path(cache_dir)?;
    let lock_rel = score_series_lock_rel_path(cache_dir)?;
    let mut json = snapshot.to_json_pretty()?;
    json.push('\n');
    let _ = ensure_confined_cache_gitignore(workspace_root, cache_dir)?;
    let lock_file = open_confined_lock_file(workspace_root, &lock_rel)?;
    lock_file.lock().map_err(|err| ReportError::Io {
        detail: err.kind().to_string(),
    })?;
    let result = write_bytes_atomic_confined(workspace_root, &rel_path, json.as_bytes());
    let _ = lock_file.unlock();
    result
}

/// Reads bounded metadata (`schema_version` and optional `score_series_break`) from a prior
/// `<output_dir>/report.json` when `<cache_dir>/score-series.json` is absent.
///
/// Returns `Ok(None)` strictly when `report.json` does not exist. Tolerates older/newer
/// `schema_version` values (>= 1) so `SchemaVersionChanged` breaks can be surfaced across
/// format upgrades, while failing closed on symlinks, size > limit, depth > 128, or invalid JSON.
pub fn read_optional_prior_report_metadata(
    workspace_root: &Path,
    output_dir: &WorkspaceRelPath,
) -> Result<Option<PriorReportMetadata>, ReportError> {
    validate_confined_dir_root(workspace_root)?;
    let rel_path = WorkspaceRelPath::try_from(format!("{}/report.json", output_dir.as_str()))?;
    match open_confined_readonly(workspace_root, &rel_path) {
        Ok(file) => {
            let bytes = read_bounded(file, MAX_REPORT_JSON_BYTES)?;
            if exceeds_json_depth_limit(&bytes, MAX_JSON_NESTING_DEPTH) {
                return Err(ReportError::DepthLimitExceeded {
                    artifact: "report.json",
                    max_depth: MAX_JSON_NESTING_DEPTH,
                });
            }
            let value: JsonValue = serde_json::from_slice(&bytes).map_err(map_json_parse_err)?;
            let Some(obj) = value.as_object() else {
                return Err(ReportError::Schema(SchemaError::ParseFailed {
                    detail: "prior report.json must be a JSON object".to_owned(),
                }));
            };
            let Some(raw_ver) = obj.get("schema_version").and_then(JsonValue::as_u64) else {
                return Err(ReportError::Schema(SchemaError::ParseFailed {
                    detail: "prior report.json missing integer schema_version".to_owned(),
                }));
            };
            let report_schema_version = u32::try_from(raw_ver).map_err(|_| {
                ReportError::Schema(SchemaError::InvariantViolation {
                    detail: "prior report.json schema_version out of u32 range".to_owned(),
                })
            })?;
            if report_schema_version == 0 {
                return Err(ReportError::Schema(SchemaError::InvariantViolation {
                    detail: "prior report.json schema_version must be >= 1".to_owned(),
                }));
            }
            let score_series_break = match obj.get("score_series_break") {
                None | Some(JsonValue::Null) => None,
                Some(raw_break) => {
                    let parsed: ScoreSeriesBreak =
                        serde_json::from_value(raw_break.clone()).map_err(map_json_parse_err)?;
                    parsed.validate()?;
                    Some(parsed)
                }
            };
            Ok(Some(PriorReportMetadata {
                report_schema_version,
                score_series_break,
            }))
        }
        Err(PathContainmentError::NotFound { .. }) => Ok(None),
        Err(err) => Err(ReportError::PathContainment(err)),
    }
}

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
mod tests {
    use std::collections::BTreeSet;
    use std::fs;

    #[cfg(unix)]
    use turtles_model::PathContainmentError;
    use turtles_model::{
        Fingerprint, REPORT_SCHEMA_VERSION, SCORE_SERIES_SCHEMA_VERSION, SchemaError,
        ScoreSeriesBreak, ScoreSeriesBreakReason, ScoreSeriesSnapshot, WorkspaceRelPath,
    };

    use super::{
        PriorReportMetadata, SCORE_SERIES_FILENAME, read_optional_prior_report_metadata,
        read_optional_score_series_snapshot, write_score_series_snapshot_atomic,
    };
    use crate::ReportError;

    fn rel(raw: &str) -> WorkspaceRelPath {
        WorkspaceRelPath::try_from(raw).unwrap()
    }

    fn sample_snapshot() -> ScoreSeriesSnapshot {
        ScoreSeriesSnapshot {
            schema_version: SCORE_SERIES_SCHEMA_VERSION,
            report_schema_version: REPORT_SCHEMA_VERSION,
            skip_rule_version: 1,
            allow_unsafe: false,
            operator_pairs: BTreeSet::from([("+".to_owned(), "-".to_owned())]),
            series_id: Fingerprint::try_from("a".repeat(64)).unwrap(),
        }
    }

    #[test]
    fn score_series_snapshot_round_trips_and_fails_closed_on_corrupt_or_deep_inputs() {
        let ws = tempfile::tempdir().unwrap();
        let cache_dir = rel(".turtles/cache");

        assert_eq!(
            read_optional_score_series_snapshot(ws.path(), &cache_dir).unwrap(),
            None
        );

        let snap = sample_snapshot();
        write_score_series_snapshot_atomic(ws.path(), &cache_dir, &snap).unwrap();
        assert_eq!(
            fs::read_to_string(ws.path().join(".turtles/cache/.gitignore")).unwrap(),
            "*\n"
        );
        let loaded = read_optional_score_series_snapshot(ws.path(), &cache_dir)
            .unwrap()
            .expect("snapshot must exist");
        assert_eq!(loaded, snap);

        // Deeply nested JSON fails closed with DepthLimitExceeded.
        let deep = format!("{}{}", "[".repeat(140), "]".repeat(140));
        fs::write(
            ws.path()
                .join(format!(".turtles/cache/{SCORE_SERIES_FILENAME}")),
            &deep,
        )
        .unwrap();
        assert!(matches!(
            read_optional_score_series_snapshot(ws.path(), &cache_dir),
            Err(ReportError::DepthLimitExceeded {
                artifact: SCORE_SERIES_FILENAME,
                max_depth: 128,
            })
        ));

        // Corrupt JSON fails closed with Schema error.
        fs::write(
            ws.path()
                .join(format!(".turtles/cache/{SCORE_SERIES_FILENAME}")),
            "{bad",
        )
        .unwrap();
        assert!(matches!(
            read_optional_score_series_snapshot(ws.path(), &cache_dir),
            Err(ReportError::Schema(SchemaError::ParseFailed { .. }))
        ));

        // Invalid snapshot fails closed on write.
        let mut bad = snap;
        bad.schema_version = 99;
        assert!(matches!(
            write_score_series_snapshot_atomic(ws.path(), &cache_dir, &bad),
            Err(ReportError::Schema(
                SchemaError::UnsupportedSchemaVersion { .. }
            ))
        ));

        #[cfg(unix)]
        {
            use std::os::unix::fs::symlink;

            let outside = tempfile::tempdir().unwrap();
            let outside_file = outside.path().join("series.json");
            fs::write(&outside_file, "{}").unwrap();
            fs::create_dir_all(ws.path().join("sym_cache")).unwrap();
            symlink(
                &outside_file,
                ws.path().join(format!("sym_cache/{SCORE_SERIES_FILENAME}")),
            )
            .unwrap();
            assert!(matches!(
                read_optional_score_series_snapshot(ws.path(), &rel("sym_cache")),
                Err(ReportError::PathContainment(
                    PathContainmentError::SymlinkDetected { .. }
                ))
            ));
        }
    }

    #[test]
    fn prior_report_metadata_reads_absent_valid_and_rejects_corrupt_depth_or_symlinks() {
        let ws = tempfile::tempdir().unwrap();
        let out_dir = rel("target/turtles");

        assert_eq!(
            read_optional_prior_report_metadata(ws.path(), &out_dir).unwrap(),
            None
        );

        fs::create_dir_all(ws.path().join("target/turtles")).unwrap();
        let report_path = ws.path().join("target/turtles/report.json");

        // Prior report with older schema_version and null score_series_break.
        fs::write(
            &report_path,
            r#"{"schema_version": 2, "score_series_break": null}"#,
        )
        .unwrap();
        assert_eq!(
            read_optional_prior_report_metadata(ws.path(), &out_dir).unwrap(),
            Some(PriorReportMetadata {
                report_schema_version: 2,
                score_series_break: None,
            })
        );

        // Prior report with valid populated score_series_break.
        let prev = Fingerprint::try_from("1".repeat(64)).unwrap();
        let curr = Fingerprint::try_from("2".repeat(64)).unwrap();
        let brk = ScoreSeriesBreak {
            previous_series_id: prev,
            current_series_id: curr,
            reasons: vec![ScoreSeriesBreakReason::SkipRuleChanged],
        };
        let payload = serde_json::json!({
            "schema_version": 1,
            "score_series_break": brk,
        });
        fs::write(&report_path, serde_json::to_string(&payload).unwrap()).unwrap();
        assert_eq!(
            read_optional_prior_report_metadata(ws.path(), &out_dir).unwrap(),
            Some(PriorReportMetadata {
                report_schema_version: 1,
                score_series_break: Some(brk),
            })
        );

        // Prior report without score_series_break field.
        fs::write(&report_path, r#"{"schema_version": 1}"#).unwrap();
        assert_eq!(
            read_optional_prior_report_metadata(ws.path(), &out_dir).unwrap(),
            Some(PriorReportMetadata {
                report_schema_version: 1,
                score_series_break: None,
            })
        );

        // Error branches: depth > 128, non-object, missing schema_version, zero, u64 overflow.
        let deep = format!("{}{}", "[".repeat(140), "]".repeat(140));
        fs::write(&report_path, &deep).unwrap();
        assert!(matches!(
            read_optional_prior_report_metadata(ws.path(), &out_dir),
            Err(ReportError::DepthLimitExceeded {
                artifact: "report.json",
                max_depth: 128,
            })
        ));

        for bad_json in [
            "[]",
            "{}",
            r#"{"schema_version": 0}"#,
            r#"{"schema_version": 99999999999}"#,
            r#"{"schema_version": 1, "score_series_break": {"bad": true}}"#,
        ] {
            fs::write(&report_path, bad_json).unwrap();
            assert!(matches!(
                read_optional_prior_report_metadata(ws.path(), &out_dir),
                Err(ReportError::Schema(_))
            ));
        }

        #[cfg(unix)]
        {
            use std::os::unix::fs::symlink;

            let outside = tempfile::tempdir().unwrap();
            let outside_file = outside.path().join("report.json");
            fs::write(&outside_file, r#"{"schema_version": 1}"#).unwrap();
            fs::create_dir_all(ws.path().join("sym_out")).unwrap();
            symlink(&outside_file, ws.path().join("sym_out/report.json")).unwrap();
            assert!(matches!(
                read_optional_prior_report_metadata(ws.path(), &rel("sym_out")),
                Err(ReportError::PathContainment(
                    PathContainmentError::SymlinkDetected { .. }
                ))
            ));
        }
    }
}
