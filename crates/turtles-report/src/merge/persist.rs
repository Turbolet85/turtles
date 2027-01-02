use std::fs;
use std::io::Write;
use std::path::Path;
use std::time::Instant;

use tempfile::NamedTempFile;
use tracing::{info, info_span};
use turtles_model::{
    MAX_OUTCOMES_JSONL_BYTES, PathContainmentError, WorkspaceRelPath, create_confined_dir_all,
    validate_confined_dir_root, validate_no_symlink_components,
    validate_parent_no_symlink_components,
};

use super::{MergeOutcome, MergeOutputPaths, MergedInMemory, ReportMetrics};
use crate::{ReportError, encode_indexed_outcomes_jsonl_within, map_io_err, map_persist_err};

pub(super) fn join_rel(
    dir: &WorkspaceRelPath,
    child: &str,
) -> Result<WorkspaceRelPath, ReportError> {
    WorkspaceRelPath::try_from(format!("{}/{child}", dir.as_str())).map_err(ReportError::from)
}

pub(super) const fn is_confinement_rejection(err: &PathContainmentError) -> bool {
    matches!(
        err,
        PathContainmentError::SymlinkDetected { .. }
            | PathContainmentError::InvalidRelativePath { .. }
            | PathContainmentError::NotADirectory { .. }
            | PathContainmentError::NotAFile { .. }
    )
}

pub(super) fn validate_output_target_confined(
    workspace_root: &Path,
    rel: &WorkspaceRelPath,
    artifact: &'static str,
    metrics: &ReportMetrics,
) -> Result<(), ReportError> {
    match validate_no_symlink_components(workspace_root, rel) {
        Ok(resolved) => match fs::symlink_metadata(&resolved) {
            Ok(meta) if meta.file_type().is_dir() => {
                metrics.record_confinement_rejected(artifact);
                metrics.record_abort(artifact);
                Err(ReportError::PathContainment(
                    PathContainmentError::NotAFile {
                        path: rel.as_str().to_owned(),
                    },
                ))
            }
            Ok(_) => Ok(()),
            Err(err) => {
                metrics.record_abort(artifact);
                Err(map_io_err(err))
            }
        },
        Err(PathContainmentError::NotFound { .. }) => Ok(()),
        Err(err) => {
            if is_confinement_rejection(&err) {
                metrics.record_confinement_rejected(artifact);
            }
            metrics.record_abort(artifact);
            Err(ReportError::PathContainment(err))
        }
    }
}

/// Stage 2 of offline shard merge: creates confined parent directories, stages BOTH `outcomes.jsonl`
/// and `report.json` temp files (closing handles before persist for Windows safety), and persists
/// both destinations atomically while recording `turtles.merge.duration_ms`.
pub fn persist_merged_shards(
    workspace_root: &Path,
    output_paths: &MergeOutputPaths,
    merged: MergedInMemory,
    prior_elapsed_ms: f64,
    metrics: &ReportMetrics,
) -> Result<MergeOutcome, ReportError> {
    let persist_started = Instant::now();
    let span = info_span!(
        "report.persist_merged",
        "otel.kind" = "internal",
        shard_total = merged.shard_total,
        dedup_count = merged.dedup_count,
        conflict_detected = false,
        count = merged.outcomes.len() as u64,
        exit_code = i64::from(merged.report.exit_code.as_i32()),
    );
    let _enter = span.enter();

    let outcomes_bytes = encode_indexed_outcomes_jsonl_within(
        &merged.merged_test_table,
        &merged.indexed_outcomes,
        MAX_OUTCOMES_JSONL_BYTES,
    )?;
    let mut report_json = merged.report.to_json_pretty()?;
    report_json.push('\n');

    if let Err(err) = validate_confined_dir_root(workspace_root) {
        if is_confinement_rejection(&err) {
            metrics.record_confinement_rejected("workspace");
        }
        metrics.record_abort("workspace");
        return Err(ReportError::PathContainment(err));
    }

    if let Some(parent_rel) = output_paths.outcomes_path.parent()
        && let Err(err) = create_confined_dir_all(workspace_root, &parent_rel)
    {
        if is_confinement_rejection(&err) {
            metrics.record_confinement_rejected("outcomes.jsonl");
        }
        metrics.record_abort("outcomes.jsonl");
        return Err(ReportError::PathContainment(err));
    }
    if let Some(parent_rel) = output_paths.report_path.parent()
        && let Err(err) = create_confined_dir_all(workspace_root, &parent_rel)
    {
        if is_confinement_rejection(&err) {
            metrics.record_confinement_rejected("report.json");
        }
        metrics.record_abort("report.json");
        return Err(ReportError::PathContainment(err));
    }

    let (outcomes_parent, outcomes_name) =
        match validate_parent_no_symlink_components(workspace_root, &output_paths.outcomes_path) {
            Ok(pair) => pair,
            Err(err) => {
                if is_confinement_rejection(&err) {
                    metrics.record_confinement_rejected("outcomes.jsonl");
                }
                metrics.record_abort("outcomes.jsonl");
                return Err(ReportError::PathContainment(err));
            }
        };
    let (report_parent, report_name) =
        match validate_parent_no_symlink_components(workspace_root, &output_paths.report_path) {
            Ok(pair) => pair,
            Err(err) => {
                if is_confinement_rejection(&err) {
                    metrics.record_confinement_rejected("report.json");
                }
                metrics.record_abort("report.json");
                return Err(ReportError::PathContainment(err));
            }
        };

    // Stage BOTH temporary files and close both handles before persisting either destination to
    // minimize the dual-rename window and ensure cross-platform (Windows) replace safety.
    let mut outcomes_tmp = NamedTempFile::new_in(&outcomes_parent).map_err(map_io_err)?;
    outcomes_tmp
        .as_file_mut()
        .write_all(&outcomes_bytes)
        .map_err(map_io_err)?;
    outcomes_tmp.as_file_mut().sync_all().map_err(map_io_err)?;
    let outcomes_temp_path = outcomes_tmp.into_temp_path();

    let mut report_tmp = NamedTempFile::new_in(&report_parent).map_err(map_io_err)?;
    report_tmp
        .as_file_mut()
        .write_all(report_json.as_bytes())
        .map_err(map_io_err)?;
    report_tmp.as_file_mut().sync_all().map_err(map_io_err)?;
    let report_temp_path = report_tmp.into_temp_path();

    outcomes_temp_path
        .persist(outcomes_parent.join(&outcomes_name))
        .map_err(map_persist_err)?;
    report_temp_path
        .persist(report_parent.join(&report_name))
        .map_err(map_persist_err)?;

    let total_elapsed_ms = prior_elapsed_ms + persist_started.elapsed().as_secs_f64() * 1000.0;
    metrics.record_merge_duration_ms(total_elapsed_ms);

    info!(
        shard_total = merged.shard_total,
        dedup_count = merged.dedup_count,
        conflict_detected = false,
        count = merged.outcomes.len() as u64,
        exit_code = i64::from(merged.report.exit_code.as_i32()),
        duration_ms = total_elapsed_ms as u64,
        "persisted merged shard report and outcomes"
    );

    Ok(MergeOutcome {
        report: merged.report,
        outcomes: merged.outcomes,
        shard_total: merged.shard_total,
        dedup_count: merged.dedup_count,
        report_path: output_paths.report_path.clone(),
        outcomes_path: output_paths.outcomes_path.clone(),
    })
}

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
mod tests {
    use std::fs;
    use std::io;

    use turtles_model::{
        DEFAULT_OUTPUT_DIR, ExitCode, PathContainmentError, Verdict, compute_viable_set_digest,
    };

    use super::{is_confinement_rejection, persist_merged_shards};
    use crate::merge::tests::{make_shard, outcome, rel, test_metrics};
    use crate::merge::{
        MergeOutputPaths, merge_shard_inputs, merge_shards_in_memory, prepare_merged_shards,
    };
    use crate::{ReportError, write_run_artifacts_atomic};

    #[test]
    fn output_paths_root_level_telemetry_dir_and_confinement_classifier() {
        let root_paths = MergeOutputPaths::from_report_file(rel("report.json")).unwrap();
        assert_eq!(root_paths.output_dir, None);
        assert_eq!(root_paths.outcomes_path, rel("outcomes.jsonl"));
        assert_eq!(root_paths.telemetry_output_dir(), rel(DEFAULT_OUTPUT_DIR));

        let nested_paths = MergeOutputPaths::from_output_dir(rel("out/merged")).unwrap();
        assert_eq!(nested_paths.telemetry_output_dir(), rel("out/merged"));

        assert!(is_confinement_rejection(
            &PathContainmentError::SymlinkDetected {
                path: "x".to_owned(),
            }
        ));
        assert!(is_confinement_rejection(
            &PathContainmentError::InvalidRelativePath {
                reason: "bad".to_owned(),
            }
        ));
        assert!(is_confinement_rejection(
            &PathContainmentError::NotADirectory {
                path: "x".to_owned(),
            }
        ));
        assert!(is_confinement_rejection(&PathContainmentError::NotAFile {
            path: "x".to_owned(),
        }));
        assert!(!is_confinement_rejection(&PathContainmentError::NotFound {
            path: "x".to_owned(),
        }));
        assert!(!is_confinement_rejection(&PathContainmentError::Io {
            path: "x".to_owned(),
            kind: io::ErrorKind::Other,
        }));
    }

    #[test]
    fn prepare_and_persist_cover_root_inputs_overwrites_aliasing_and_confinement_failures() {
        let ws = tempfile::tempdir().unwrap();
        let (_provider, metrics) = test_metrics();

        let v1 = outcome(Some(1), 1, Verdict::Caught);
        let digest = compute_viable_set_digest([(v1.mutant_id.unwrap(), &v1.fingerprint)]);
        let s1 = make_shard(1, 1, 1, digest, vec![v1], ExitCode::Success);

        // Top-level shard file input (parent == None) with sibling outcomes.jsonl at workspace root.
        fs::write(
            ws.path().join("shard_root.json"),
            s1.report.to_json_pretty().unwrap(),
        )
        .unwrap();
        fs::write(
            ws.path().join("outcomes.jsonl"),
            crate::encode_outcomes_jsonl(&s1.outcomes).unwrap(),
        )
        .unwrap();

        // Pre-existing regular output files exercise the Ok(_) branch of validate_output_target_confined.
        let out_paths = MergeOutputPaths::from_output_dir(rel("existing_out")).unwrap();
        fs::create_dir_all(ws.path().join("existing_out")).unwrap();
        fs::write(ws.path().join("existing_out/report.json"), "old").unwrap();
        fs::write(ws.path().join("existing_out/outcomes.jsonl"), "old").unwrap();
        let outcome_ok =
            merge_shard_inputs(ws.path(), &[rel("shard_root.json")], &out_paths, &metrics).unwrap();
        assert_eq!(outcome_ok.outcomes.len(), 1);

        // Persist directly to workspace root (output_dir == None, parent() == None for both files).
        let root_out = MergeOutputPaths::from_report_file(rel("merged_root.json")).unwrap();
        let merged_mem = merge_shards_in_memory(vec![s1.clone()], &metrics).unwrap();
        persist_merged_shards(ws.path(), &root_out, merged_mem.clone(), 0.0, &metrics).unwrap();
        assert!(ws.path().join("merged_root.json").is_file());

        // Zero-verdict shard with missing sibling outcomes.jsonl succeeds with empty outcomes.
        let empty_digest = compute_viable_set_digest(std::iter::empty());
        let empty_shard = make_shard(1, 1, 0, empty_digest, vec![], ExitCode::Success);
        fs::create_dir_all(ws.path().join("zero_shard")).unwrap();
        fs::write(
            ws.path().join("zero_shard/report.json"),
            empty_shard.report.to_json_pretty().unwrap(),
        )
        .unwrap();
        let zero_out = MergeOutputPaths::from_output_dir(rel("zero_out")).unwrap();
        let zero_merged =
            prepare_merged_shards(ws.path(), &[rel("zero_shard")], &zero_out, &metrics).unwrap();
        assert!(zero_merged.outcomes.is_empty());

        // Output target already exists as a directory (report_path and outcomes_path).
        fs::create_dir_all(ws.path().join("dir_target/report.json")).unwrap();
        let dir_report_out = MergeOutputPaths::from_output_dir(rel("dir_target")).unwrap();
        assert!(matches!(
            prepare_merged_shards(ws.path(), &[rel("zero_shard")], &dir_report_out, &metrics),
            Err(ReportError::PathContainment(
                PathContainmentError::NotAFile { .. }
            ))
        ));
        fs::create_dir_all(ws.path().join("dir_outcomes/outcomes.jsonl")).unwrap();
        let dir_outcomes_out = MergeOutputPaths::from_output_dir(rel("dir_outcomes")).unwrap();
        assert!(matches!(
            prepare_merged_shards(ws.path(), &[rel("zero_shard")], &dir_outcomes_out, &metrics),
            Err(ReportError::PathContainment(
                PathContainmentError::NotAFile { .. }
            ))
        ));

        // Invalid workspace_root: regular file (confinement rejection) & missing dir (NotFound).
        let file_root = ws.path().join("not_a_dir");
        fs::write(&file_root, "x").unwrap();
        let missing_root = ws.path().join("does_not_exist");
        for bad_root in [&file_root, &missing_root] {
            assert!(matches!(
                prepare_merged_shards(bad_root, &[rel("zero_shard")], &zero_out, &metrics),
                Err(ReportError::PathContainment(_))
            ));
            assert!(matches!(
                persist_merged_shards(bad_root, &zero_out, merged_mem.clone(), 0.0, &metrics),
                Err(ReportError::PathContainment(_))
            ));
        }

        // Non-existent shard input, directory missing report.json, and corrupt JSON report.json.
        assert!(matches!(
            prepare_merged_shards(ws.path(), &[rel("missing_input")], &zero_out, &metrics),
            Err(ReportError::PathContainment(
                PathContainmentError::NotFound { .. }
            ))
        ));
        fs::create_dir_all(ws.path().join("empty_dir")).unwrap();
        assert!(matches!(
            prepare_merged_shards(ws.path(), &[rel("empty_dir")], &zero_out, &metrics),
            Err(ReportError::PathContainment(
                PathContainmentError::NotFound { .. }
            ))
        ));
        fs::create_dir_all(ws.path().join("bad_json")).unwrap();
        fs::write(ws.path().join("bad_json/report.json"), "{not valid json").unwrap();
        assert!(matches!(
            prepare_merged_shards(ws.path(), &[rel("bad_json")], &zero_out, &metrics),
            Err(ReportError::Schema(_))
        ));

        // Output aliasing across all remaining branch combinations:
        // outcomes_path == outcomes_rel, report_path == outcomes_rel, outcomes_path == report_rel.
        write_run_artifacts_atomic(ws.path(), &rel("s_alias"), &s1.report, &s1.outcomes).unwrap();
        let alias_sibling = MergeOutputPaths::from_report_file(rel("s_alias/custom.json")).unwrap();
        assert!(matches!(
            prepare_merged_shards(ws.path(), &[rel("s_alias")], &alias_sibling, &metrics),
            Err(ReportError::MergeAborted { .. })
        ));
        let alias_rep_eq_out = MergeOutputPaths {
            report_path: rel("s_alias/outcomes.jsonl"),
            outcomes_path: rel("other/outcomes.jsonl"),
            output_dir: None,
        };
        assert!(matches!(
            prepare_merged_shards(ws.path(), &[rel("s_alias")], &alias_rep_eq_out, &metrics),
            Err(ReportError::MergeAborted { .. })
        ));
        let alias_out_eq_rep = MergeOutputPaths {
            report_path: rel("other/report.json"),
            outcomes_path: rel("s_alias/report.json"),
            output_dir: None,
        };
        assert!(matches!(
            prepare_merged_shards(ws.path(), &[rel("s_alias")], &alias_out_eq_rep, &metrics),
            Err(ReportError::MergeAborted { .. })
        ));

        // persist_merged_shards parent creation failure for outcomes_path and report_path separately.
        fs::write(ws.path().join("blocker_file"), "not a dir").unwrap();
        let bad_outcomes_parent = MergeOutputPaths {
            report_path: rel("ok_parent/report.json"),
            outcomes_path: rel("blocker_file/outcomes.jsonl"),
            output_dir: None,
        };
        assert!(matches!(
            persist_merged_shards(
                ws.path(),
                &bad_outcomes_parent,
                merged_mem.clone(),
                0.0,
                &metrics
            ),
            Err(ReportError::PathContainment(
                PathContainmentError::NotADirectory { .. }
            ))
        ));
        let bad_report_parent = MergeOutputPaths {
            report_path: rel("blocker_file/report.json"),
            outcomes_path: rel("ok_parent/outcomes.jsonl"),
            output_dir: None,
        };
        assert!(matches!(
            persist_merged_shards(ws.path(), &bad_report_parent, merged_mem, 0.0, &metrics),
            Err(ReportError::PathContainment(
                PathContainmentError::NotADirectory { .. }
            ))
        ));

        #[cfg(unix)]
        {
            use std::os::unix::fs::symlink;

            let outside = tempfile::tempdir().unwrap();
            let outside_rep = outside.path().join("rep.json");
            fs::write(&outside_rep, s1.report.to_json_pretty().unwrap()).unwrap();
            fs::create_dir_all(ws.path().join("sym_rep_dir")).unwrap();
            symlink(&outside_rep, ws.path().join("sym_rep_dir/report.json")).unwrap();
            assert!(matches!(
                prepare_merged_shards(ws.path(), &[rel("sym_rep_dir")], &zero_out, &metrics),
                Err(ReportError::PathContainment(
                    PathContainmentError::SymlinkDetected { .. }
                ))
            ));
        }
    }
}
