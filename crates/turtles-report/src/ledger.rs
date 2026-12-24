//! Confined optional reader and atomic `NamedTempFile::persist()` writer for
//! `.turtles/equivalents.toml`, plus declined-run artifact persistence.

use std::path::Path;

use tracing::{info, info_span};
use turtles_model::{
    EquivalentsLedger, OutcomeRecord, PathContainmentError, RunReport, WorkspaceRelPath,
    open_confined_readonly, validate_confined_dir_root,
};

use crate::{ReportError, write_bytes_atomic_confined, write_run_artifacts_atomic};

/// Reads an optional workspace-confined `.turtles/equivalents.toml` ledger.
///
/// Returns `Ok(None)` strictly when the ledger file (or its parent directory) does not exist;
/// symlinks, reparse points, size-cap violations, invalid UTF-8, unknown fields, bad
/// `schema_version`, and duplicate fingerprints all fail closed.
pub fn read_optional_equivalents_ledger(
    workspace_root: &Path,
    rel_path: &WorkspaceRelPath,
) -> Result<Option<EquivalentsLedger>, ReportError> {
    validate_confined_dir_root(workspace_root)?;
    match open_confined_readonly(workspace_root, rel_path) {
        Ok(file) => {
            let ledger = EquivalentsLedger::from_toml_reader(file)?;
            Ok(Some(ledger))
        }
        Err(PathContainmentError::NotFound { .. }) => Ok(None),
        Err(err) => Err(ReportError::PathContainment(err)),
    }
}

/// Validates, deterministically serializes, and atomically persists an [`EquivalentsLedger`]
/// inside `workspace_root` via `NamedTempFile::persist()` (closing open file handles before
/// persist for cross-platform Windows safety).
pub fn write_equivalents_ledger_atomic(
    workspace_root: &Path,
    rel_path: &WorkspaceRelPath,
    ledger: &EquivalentsLedger,
) -> Result<(), ReportError> {
    let rendered = {
        let _validate_span = info_span!(
            "ledger.validate_schema",
            "otel.kind" = "internal",
            count = ledger.entries.len() as u64,
        )
        .entered();
        ledger.to_toml_string()?
    };

    let _persist_span = info_span!(
        "ledger.persist_atomic",
        "otel.kind" = "internal",
        count = ledger.entries.len() as u64,
    )
    .entered();

    write_bytes_atomic_confined(workspace_root, rel_path, rendered.as_bytes())?;
    info!(
        count = ledger.entries.len() as u64,
        "persisted equivalents ledger atomically"
    );
    Ok(())
}

/// Persists declined-run `outcomes.jsonl` and `report.json` atomically under the
/// `report.write_declined` -> `report.write_summary` span hierarchy.
pub fn write_declined_run_artifacts_atomic(
    workspace_root: &Path,
    output_dir: &WorkspaceRelPath,
    report: &RunReport,
    outcomes: &[OutcomeRecord],
) -> Result<(), ReportError> {
    let _span = info_span!(
        "report.write_declined",
        "otel.kind" = "internal",
        output_dir = output_dir.as_str(),
        count = outcomes.len() as u64,
        exit_code = i64::from(report.exit_code.as_i32()),
        declined_reason = report.declined_reason.as_deref().unwrap_or(""),
    )
    .entered();

    write_run_artifacts_atomic(workspace_root, output_dir, report, outcomes)
}

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
mod tests {
    use std::fs;

    #[cfg(unix)]
    use turtles_model::PathContainmentError;
    use turtles_model::{
        BaselineSummary, ConfigError, ConstFallbackSummary, DEFAULT_EQUIVALENTS_REL_PATH,
        DEFAULT_SCORE_FORMULA, EquivalentEntry, EquivalentsLedger, ExcludedTargetsSummary,
        ExecutionMode, ExitCode, Fingerprint, OUTCOME_SCHEMA_VERSION, OutcomeRecord,
        REPORT_SCHEMA_VERSION, Rfc3339Utc, RunReport, RunScope, SkipsByCategory, Verdict,
        VerdictSummary, WeakMutationSummary, WorkspaceRelPath,
    };

    use super::{
        read_optional_equivalents_ledger, write_declined_run_artifacts_atomic,
        write_equivalents_ledger_atomic,
    };
    use crate::{ReportError, read_outcomes_jsonl, read_report_json};

    fn rel(raw: &str) -> WorkspaceRelPath {
        WorkspaceRelPath::try_from(raw).unwrap()
    }

    fn fp(ch: char) -> Fingerprint {
        Fingerprint::try_from(ch.to_string().repeat(64)).unwrap()
    }

    #[test]
    fn optional_reader_returns_none_when_absent_and_atomic_writer_round_trips_deterministically() {
        let ws = tempfile::tempdir().unwrap();
        let ledger_rel = rel(DEFAULT_EQUIVALENTS_REL_PATH);

        // Missing .turtles/equivalents.toml -> Ok(None).
        assert_eq!(
            read_optional_equivalents_ledger(ws.path(), &ledger_rel).unwrap(),
            None
        );

        let mut ledger = EquivalentsLedger::empty();
        let ts = Rfc3339Utc::try_from("2026-12-04T05:00:00Z").unwrap();
        ledger
            .upsert(EquivalentEntry {
                fingerprint: fp('b'),
                reason: "second entry".to_owned(),
                marked_at: ts.clone(),
                file: Some(rel("src/b.rs")),
                package: Some("demo".to_owned()),
                operator: Some("==".to_owned()),
            })
            .unwrap();
        ledger
            .upsert(EquivalentEntry {
                fingerprint: fp('a'),
                reason: "first entry".to_owned(),
                marked_at: ts.clone(),
                file: None,
                package: None,
                operator: None,
            })
            .unwrap();

        write_equivalents_ledger_atomic(ws.path(), &ledger_rel, &ledger).unwrap();
        let loaded = read_optional_equivalents_ledger(ws.path(), &ledger_rel)
            .unwrap()
            .expect("ledger must exist");
        assert_eq!(loaded, ledger);
        assert_eq!(loaded.entries[0].fingerprint, fp('a'));
        assert_eq!(loaded.entries[1].fingerprint, fp('b'));

        // Atomic overwrite updates existing file cleanly.
        ledger
            .upsert(EquivalentEntry {
                fingerprint: fp('a'),
                reason: "updated first".to_owned(),
                marked_at: ts,
                file: Some(rel("src/a.rs")),
                package: None,
                operator: None,
            })
            .unwrap();
        write_equivalents_ledger_atomic(ws.path(), &ledger_rel, &ledger).unwrap();
        let reloaded = read_optional_equivalents_ledger(ws.path(), &ledger_rel)
            .unwrap()
            .unwrap();
        assert_eq!(reloaded.get(&fp('a')).unwrap().reason, "updated first");
    }

    #[test]
    fn ledger_reader_and_writer_fail_closed_on_corrupt_schema_and_symlinks() {
        let ws = tempfile::tempdir().unwrap();
        let ledger_rel = rel(DEFAULT_EQUIVALENTS_REL_PATH);
        fs::create_dir_all(ws.path().join(".turtles")).unwrap();

        // Unknown TOML field fails closed.
        fs::write(
            ws.path().join(".turtles/equivalents.toml"),
            "schema_version = 1\nextra = true\n",
        )
        .unwrap();
        assert!(matches!(
            read_optional_equivalents_ledger(ws.path(), &ledger_rel),
            Err(ReportError::Config(ConfigError::ParseFailed { .. }))
        ));

        // Duplicate fingerprints fail closed.
        let dup = format!(
            "schema_version = 1\n\n[[entries]]\nfingerprint = \"{0}\"\nreason = \"a\"\nmarked_at = \"2026-12-04T00:00:00Z\"\n\n[[entries]]\nfingerprint = \"{0}\"\nreason = \"b\"\nmarked_at = \"2026-12-04T00:00:01Z\"\n",
            fp('c').as_str()
        );
        fs::write(ws.path().join(".turtles/equivalents.toml"), dup).unwrap();
        assert!(matches!(
            read_optional_equivalents_ledger(ws.path(), &ledger_rel),
            Err(ReportError::Config(ConfigError::InvalidField {
                field: "entries.fingerprint",
                ..
            }))
        ));

        // Invalid schema_version on write fails closed.
        let bad_ledger = EquivalentsLedger {
            schema_version: 9,
            entries: vec![],
        };
        assert!(matches!(
            write_equivalents_ledger_atomic(ws.path(), &ledger_rel, &bad_ledger),
            Err(ReportError::Config(
                ConfigError::UnsupportedSchemaVersion { .. }
            ))
        ));

        #[cfg(unix)]
        {
            use std::os::unix::fs::symlink;

            let outside = tempfile::tempdir().unwrap();
            let outside_file = outside.path().join("outside.toml");
            fs::write(&outside_file, "schema_version = 1\n").unwrap();
            symlink(&outside_file, ws.path().join(".turtles/linked.toml")).unwrap();
            let link_rel = rel(".turtles/linked.toml");
            assert!(matches!(
                read_optional_equivalents_ledger(ws.path(), &link_rel),
                Err(ReportError::PathContainment(
                    PathContainmentError::SymlinkDetected { .. }
                ))
            ));
            assert!(matches!(
                write_equivalents_ledger_atomic(ws.path(), &link_rel, &EquivalentsLedger::empty()),
                Err(ReportError::PathContainment(
                    PathContainmentError::SymlinkDetected { .. }
                ))
            ));
        }
    }

    #[test]
    fn declined_run_artifacts_persist_atomically_and_round_trip() {
        let ws = tempfile::tempdir().unwrap();
        let out_dir = rel("target/turtles-declined");
        let reason = "candidate mutant count 5 exceeds max_mutants 2".to_owned();
        let eq_fp = fp('a');
        let dec_fp = fp('b');

        let outcomes = vec![
            OutcomeRecord {
                schema_version: OUTCOME_SCHEMA_VERSION,
                mutant_id: None,
                fingerprint: eq_fp.clone(),
                cache_key: None,
                file: rel("src/lib.rs"),
                line: 4,
                column: Some(5),
                end_line: Some(4),
                end_column: Some(10),
                operator: "+".to_owned(),
                replacement: "-".to_owned(),
                verdict: Verdict::Equivalent,
                duration_ms: 0,
                killing_test: None,
                reaching_tests: Vec::new(),
                cached: false,
                status_reason: Some("equivalent by symmetry".to_owned()),
                source_snippet: Some("a + b".to_owned()),
                enclosing_item_path: Some("add".to_owned()),
                execution_mode: ExecutionMode::SingleBuildSchemata,
                not_infected: false,
            },
            OutcomeRecord {
                schema_version: OUTCOME_SCHEMA_VERSION,
                mutant_id: None,
                fingerprint: dec_fp,
                cache_key: None,
                file: rel("src/lib.rs"),
                line: 9,
                column: Some(5),
                end_line: Some(9),
                end_column: Some(10),
                operator: "*".to_owned(),
                replacement: "/".to_owned(),
                verdict: Verdict::Declined,
                duration_ms: 0,
                killing_test: None,
                reaching_tests: Vec::new(),
                cached: false,
                status_reason: Some(reason.clone()),
                source_snippet: Some("a * b".to_owned()),
                enclosing_item_path: Some("mul".to_owned()),
                execution_mode: ExecutionMode::SingleBuildSchemata,
                not_infected: false,
            },
        ];

        let mut verdicts = VerdictSummary::default();
        verdicts.record(Verdict::Equivalent);
        verdicts.record(Verdict::Declined);

        let report = RunReport {
            schema_version: REPORT_SCHEMA_VERSION,
            generated_at: Rfc3339Utc::try_from("2026-12-04T05:00:00Z").unwrap(),
            execution_mode: ExecutionMode::SingleBuildSchemata,
            exit_code: ExitCode::Declined,
            baseline: BaselineSummary {
                ready: false,
                passed: false,
                tests_total: 0,
                failed_tests: vec![],
                excluded_flaky_tests: vec![],
                duration_ms: 0,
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
                diff_scoped: true,
                test_targets: vec![],
                test_lib: false,
                weak_mutation_enabled: true,
                min_score: None,
                timeout_as_caught: false,
                manifest_path: None,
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
            user_exclusions: turtles_model::UserExclusionSummary::default(),
            score_series_break: None,
            declined_reason: Some(reason),
            equivalent_ids: vec![eq_fp],
            operator_set_digest: None,
            skip_rule_version: None,
            const_fallback: ConstFallbackSummary::default(),
            weak_mutation: WeakMutationSummary::default(),
            verification_gate: None,
        };

        write_declined_run_artifacts_atomic(ws.path(), &out_dir, &report, &outcomes).unwrap();

        let loaded_report = read_report_json(
            fs::File::open(ws.path().join("target/turtles-declined/report.json")).unwrap(),
        )
        .unwrap();
        let loaded_outcomes = read_outcomes_jsonl(
            fs::File::open(ws.path().join("target/turtles-declined/outcomes.jsonl")).unwrap(),
        )
        .unwrap();
        assert_eq!(loaded_report, report);
        assert_eq!(loaded_outcomes, outcomes);
    }
}
