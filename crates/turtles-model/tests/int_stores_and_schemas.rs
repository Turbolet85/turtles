use std::collections::BTreeSet;
use std::fs;
#[cfg(unix)]
use std::io::Read;
use std::io::Write;

use turtles_model::{
    BaselineSummary, CacheEntry, CacheKey, CanonicalTestKey, CliConfigOverrides, ConfigError,
    DEFAULT_EQUIVALENTS_REL_PATH, EquivalentEntry, EquivalentsLedger, ExcludedTargetsSummary,
    ExecutionMode, ExitCode, Fingerprint, FramedHasher, MAX_CONFIG_BYTES,
    MAX_EQUIVALENT_META_BYTES, MAX_EQUIVALENT_REASON_BYTES, MAX_EQUIVALENTS_BYTES,
    MAX_JSON_NESTING_DEPTH, MAX_NDJSON_LINE_BYTES, MAX_WORKSPACE_MUTANT_SITES, MutantId,
    OutcomeRecord, PathContainmentError, ProjectConfig, ResolvedRunConfig, Rfc3339Utc, RunReport,
    RunScope, SchemaError, ScoreSeriesBreak, ScoreSeriesBreakReason, ShardSpec,
    SiteFingerprintInput, SkipCategory, SkipsByCategory, TimeoutMultiplier, TurtlesError, Verdict,
    VerdictSummary, WorkspaceRelPath, compute_site_fingerprint, compute_viable_set_digest,
    create_confined_dir_all, exceeds_json_depth_limit, open_confined_append,
    open_confined_lock_file, open_confined_truncate_writable,
};
#[cfg(unix)]
use turtles_model::{open_confined_dir, open_confined_readonly, validate_no_symlink_components};

#[test]
fn project_config_parses_resolves_precedence_and_enforces_bounds() {
    let raw = r#"
schema_version = 1
exclude_flaky = true
timeout_multiplier = 7.5
min_timeout_ms = 9000
max_prune_iterations = 4
max_mutants = 250
jobs = 4
cache_dir = ".turtles/custom-cache"
output_dir = ".turtles/custom-out"
shard = "1/4"
"#;

    let file_cfg = ProjectConfig::from_toml_reader(raw.as_bytes()).unwrap();
    assert_eq!(file_cfg.max_mutants, Some(250));
    let cli = CliConfigOverrides {
        exclude_flaky: Some(false),
        timeout_multiplier: Some(TimeoutMultiplier::try_from(3.0).unwrap()),
        max_mutants: Some(50),
        jobs: Some(8),
        shard: Some(ShardSpec::new(2, 4).unwrap()),
        ..CliConfigOverrides::default()
    };

    let resolved = ResolvedRunConfig::resolve(Some(&file_cfg), &cli).unwrap();
    assert!(!resolved.exclude_flaky);
    assert_eq!(resolved.timeout_multiplier.get(), 3.0);
    assert_eq!(resolved.min_timeout_ms, 9000);
    assert_eq!(resolved.max_prune_iterations, 4);
    assert_eq!(resolved.max_mutants, Some(50));
    assert_eq!(resolved.jobs, Some(8));
    assert_eq!(resolved.cache_dir.as_str(), ".turtles/custom-cache");
    assert_eq!(resolved.output_dir.as_str(), ".turtles/custom-out");
    assert_eq!(resolved.shard, Some(ShardSpec::new(2, 4).unwrap()));

    let from_file_only =
        ResolvedRunConfig::resolve(Some(&file_cfg), &CliConfigOverrides::default()).unwrap();
    assert_eq!(from_file_only.max_mutants, Some(250));

    let defaults = ResolvedRunConfig::resolve(None, &CliConfigOverrides::default()).unwrap();
    assert!(!defaults.exclude_flaky);
    assert_eq!(defaults.timeout_multiplier.get(), 5.0);
    assert_eq!(defaults.min_timeout_ms, 5_000);
    assert_eq!(defaults.max_prune_iterations, 8);
    assert_eq!(defaults.max_mutants, None);
    assert_eq!(defaults.cache_dir.as_str(), ".turtles/cache");
    assert_eq!(defaults.output_dir.as_str(), "target/turtles");
    assert_eq!(DEFAULT_EQUIVALENTS_REL_PATH, ".turtles/equivalents.toml");
}

#[test]
fn config_and_equivalents_reject_unknown_fields_bad_versions_and_oversized_inputs() {
    let unknown_cfg = "schema_version = 1\nsurprise_key = true\n";
    let err = ProjectConfig::from_toml_reader(unknown_cfg.as_bytes()).unwrap_err();
    assert!(matches!(err, ConfigError::ParseFailed { .. }));

    let bad_ver = "schema_version = 2\n";
    let err = ProjectConfig::from_toml_reader(bad_ver.as_bytes()).unwrap_err();
    assert!(matches!(
        err,
        ConfigError::UnsupportedSchemaVersion {
            found: 2,
            expected: 1
        }
    ));

    let traversal_cfg = "schema_version = 1\ncache_dir = \"../escape\"\n";
    let err = ProjectConfig::from_toml_reader(traversal_cfg.as_bytes()).unwrap_err();
    assert!(matches!(err, ConfigError::ParseFailed { .. }));

    let oversized_cfg = vec![b' '; MAX_CONFIG_BYTES + 1];
    let err = ProjectConfig::from_toml_reader(oversized_cfg.as_slice()).unwrap_err();
    assert!(matches!(
        err,
        ConfigError::InputTooLarge {
            limit_bytes
        } if limit_bytes == MAX_CONFIG_BYTES
    ));

    let valid_fp = "a".repeat(64);
    let valid_ledger = format!(
        "schema_version = 1\n\n[[entries]]\nfingerprint = \"{valid_fp}\"\nreason = \"dead branch\"\nmarked_at = \"2026-11-29T13:20:57Z\"\nfile = \"src/lib.rs\"\n"
    );
    let parsed_ledger = EquivalentsLedger::from_toml_reader(valid_ledger.as_bytes()).unwrap();
    assert_eq!(parsed_ledger.entries.len(), 1);

    let unknown_ledger = "schema_version = 1\nextra = 1\n";
    assert!(matches!(
        EquivalentsLedger::from_toml_reader(unknown_ledger.as_bytes()),
        Err(ConfigError::ParseFailed { .. })
    ));

    let oversized_ledger = vec![b' '; MAX_EQUIVALENTS_BYTES + 1];
    assert!(matches!(
        EquivalentsLedger::from_toml_reader(oversized_ledger.as_slice()),
        Err(ConfigError::InputTooLarge {
            limit_bytes
        }) if limit_bytes == MAX_EQUIVALENTS_BYTES
    ));
}

#[test]
fn report_outcome_and_cache_schemas_enforce_strictness_explicit_nulls_and_depth_limit() {
    let fp = Fingerprint::try_from("b".repeat(64)).unwrap();
    let ck = CacheKey::try_from("c".repeat(64)).unwrap();
    let ts = Rfc3339Utc::try_from("2026-11-29T13:20:57Z").unwrap();

    let mut skips = SkipsByCategory::default();
    assert!(skips.is_empty());
    skips.increment(SkipCategory::ConstContext);
    skips.add_count(SkipCategory::UnsafeBlock, 2);
    assert_eq!(skips.get(SkipCategory::ConstContext), 1);
    assert_eq!(skips.get(SkipCategory::UnsafeBlock), 2);
    assert_eq!(skips.total(), 3);
    assert!(!skips.is_empty());

    let excluded = ExcludedTargetsSummary {
        proc_macro: 1,
        custom_build: 1,
        test: 2,
        example: 0,
        bench: 1,
        inline_test_items: 4,
    };
    assert_eq!(excluded.total_targets(), 5);
    assert_eq!(excluded.total(), 9);
    assert!(!excluded.is_empty());

    let report = RunReport {
        schema_version: 1,
        generated_at: ts.clone(),
        execution_mode: ExecutionMode::SingleBuildSchemata,
        exit_code: ExitCode::Success,
        baseline: BaselineSummary {
            ready: true,
            passed: true,
            tests_total: 5,
            failed_tests: vec![],
            excluded_flaky_tests: vec![],
            duration_ms: 120,
        },
        scope: RunScope {
            mode: ExecutionMode::SingleBuildSchemata,
            shard: None,
            shard_viable_total: None,
            shard_set_digest: None,
            packages: vec!["demo".to_owned()],
            diff_scoped: true,
        },
        verdicts: VerdictSummary::default(),
        skips_by_category: skips,
        excluded_targets: excluded,
        score_series_break: None,
        declined_reason: None,
        equivalent_ids: vec![],
    };

    let json = report.to_json_pretty().unwrap();
    assert!(json.contains("\"shard\": null"));
    assert!(json.contains("\"shard_viable_total\": null"));
    assert!(json.contains("\"shard_set_digest\": null"));
    assert!(json.contains("\"score_series_break\": null"));
    assert!(json.contains("\"declined_reason\": null"));
    assert!(json.contains("\"equivalent_ids\": []"));
    assert!(json.contains("\"const_context\": 1"));
    assert!(json.contains("\"non_switchable_operator\": 0"));
    assert!(json.contains("\"inline_test_items\": 4"));
    let roundtripped = RunReport::from_json_reader(json.as_bytes()).unwrap();
    assert_eq!(roundtripped, report);

    let prev_series = Fingerprint::try_from("1".repeat(64)).unwrap();
    let curr_series = Fingerprint::try_from("2".repeat(64)).unwrap();
    let with_break = RunReport {
        score_series_break: Some(ScoreSeriesBreak {
            previous_series_id: prev_series.clone(),
            current_series_id: curr_series.clone(),
            reasons: vec![
                ScoreSeriesBreakReason::OperatorAdded,
                ScoreSeriesBreakReason::SkipRuleChanged,
            ],
        }),
        ..report.clone()
    };
    let break_json = with_break.to_json_pretty().unwrap();
    assert!(break_json.contains("\"operator_added\""));
    assert!(break_json.contains("\"skip_rule_changed\""));
    assert_eq!(
        RunReport::from_json_reader(break_json.as_bytes()).unwrap(),
        with_break
    );

    let unknown_report = json.replacen(
        "\"diff_scoped\": true",
        "\"diff_scoped\": true, \"x\": 1",
        1,
    );
    assert!(matches!(
        RunReport::from_json_reader(unknown_report.as_bytes()),
        Err(SchemaError::ParseFailed { .. })
    ));

    let unknown_skips = json.replacen(
        "\"const_context\": 1",
        "\"const_context\": 1, \"legacy_field\": 0",
        1,
    );
    assert!(matches!(
        RunReport::from_json_reader(unknown_skips.as_bytes()),
        Err(SchemaError::ParseFailed { .. })
    ));

    let unknown_excluded = json.replacen(
        "\"proc_macro\": 1",
        "\"proc_macro\": 1, \"extra_target\": 0",
        1,
    );
    assert!(matches!(
        RunReport::from_json_reader(unknown_excluded.as_bytes()),
        Err(SchemaError::ParseFailed { .. })
    ));

    let unknown_break =
        break_json.replacen("\"reasons\": [", "\"extra_break\": true, \"reasons\": [", 1);
    assert!(matches!(
        RunReport::from_json_reader(unknown_break.as_bytes()),
        Err(SchemaError::ParseFailed { .. })
    ));

    // Invalid ScoreSeriesBreak invariants must fail closed on both validate and deserialize.
    let empty_reasons = RunReport {
        score_series_break: Some(ScoreSeriesBreak {
            previous_series_id: prev_series.clone(),
            current_series_id: curr_series.clone(),
            reasons: vec![],
        }),
        ..report.clone()
    };
    assert!(matches!(
        empty_reasons.validate(),
        Err(SchemaError::InvariantViolation { .. })
    ));
    let empty_reasons_json = serde_json::to_string(&empty_reasons).unwrap();
    assert!(matches!(
        RunReport::from_json_reader(empty_reasons_json.as_bytes()),
        Err(SchemaError::InvariantViolation { .. })
    ));

    let unsorted_reasons = ScoreSeriesBreak {
        previous_series_id: prev_series.clone(),
        current_series_id: curr_series.clone(),
        reasons: vec![
            ScoreSeriesBreakReason::SkipRuleChanged,
            ScoreSeriesBreakReason::OperatorAdded,
        ],
    };
    assert!(matches!(
        unsorted_reasons.validate(),
        Err(SchemaError::InvariantViolation { .. })
    ));

    let duplicate_reasons = ScoreSeriesBreak {
        previous_series_id: prev_series.clone(),
        current_series_id: curr_series.clone(),
        reasons: vec![
            ScoreSeriesBreakReason::OperatorAdded,
            ScoreSeriesBreakReason::OperatorAdded,
        ],
    };
    assert!(matches!(
        duplicate_reasons.validate(),
        Err(SchemaError::InvariantViolation { .. })
    ));

    let identical_ids = ScoreSeriesBreak {
        previous_series_id: prev_series.clone(),
        current_series_id: prev_series,
        reasons: vec![ScoreSeriesBreakReason::SchemaVersionChanged],
    };
    assert!(matches!(
        identical_ids.validate(),
        Err(SchemaError::InvariantViolation { .. })
    ));

    let outcome = OutcomeRecord {
        schema_version: 1,
        mutant_id: Some(MutantId::try_from(1).unwrap()),
        fingerprint: fp.clone(),
        cache_key: None,
        file: WorkspaceRelPath::try_from("src/lib.rs").unwrap(),
        line: 10,
        operator: "+".to_owned(),
        replacement: "-".to_owned(),
        verdict: Verdict::Caught,
        duration_ms: 42,
        killing_test: Some(CanonicalTestKey::try_from("demo::tests::adds").unwrap()),
        cached: false,
        status_reason: None,
    };
    let line = outcome.to_json_line().unwrap();
    assert!(line.contains("\"cache_key\":null"));
    assert!(line.contains("\"status_reason\":null"));
    assert_eq!(
        OutcomeRecord::from_json_line(line.as_bytes()).unwrap(),
        outcome
    );

    // Unspliced outcomes (mutant_id: null) allowed strictly for Equivalent and Declined.
    let eq_outcome = OutcomeRecord {
        mutant_id: None,
        verdict: Verdict::Equivalent,
        duration_ms: 0,
        killing_test: None,
        status_reason: Some("idempotent loop".to_owned()),
        ..outcome.clone()
    };
    let eq_line = eq_outcome.to_json_line().unwrap();
    assert!(eq_line.contains("\"mutant_id\":null"));
    assert_eq!(
        OutcomeRecord::from_json_line(eq_line.as_bytes()).unwrap(),
        eq_outcome
    );

    let declined_outcome = OutcomeRecord {
        mutant_id: None,
        verdict: Verdict::Declined,
        duration_ms: 0,
        killing_test: None,
        status_reason: Some("candidate count 5 exceeds max_mutants 2".to_owned()),
        ..outcome.clone()
    };
    assert!(declined_outcome.to_json_line().is_ok());

    for disallowed in [
        Verdict::Caught,
        Verdict::Missed,
        Verdict::NoCoverage,
        Verdict::Timeout,
        Verdict::Unviable,
    ] {
        let bad_null = OutcomeRecord {
            mutant_id: None,
            verdict: disallowed,
            ..outcome.clone()
        };
        assert!(matches!(
            bad_null.validate(),
            Err(SchemaError::InvariantViolation { .. })
        ));
    }

    for bad_status_reason in [
        "".to_owned(),
        "   ".to_owned(),
        "bad\x1b[31m".to_owned(),
        "x".repeat(MAX_EQUIVALENT_REASON_BYTES + 1),
    ] {
        let bad_outcome = OutcomeRecord {
            status_reason: Some(bad_status_reason),
            ..eq_outcome.clone()
        };
        assert!(matches!(
            bad_outcome.validate(),
            Err(SchemaError::InvariantViolation { .. })
        ));
    }

    // RunReport declined_reason & equivalent_ids validation.
    let fp_a = Fingerprint::try_from("1".repeat(64)).unwrap();
    let fp_b = Fingerprint::try_from("2".repeat(64)).unwrap();
    let report_with_eq_and_declined = RunReport {
        exit_code: ExitCode::Declined,
        declined_reason: Some("candidate count 4 exceeds max_mutants 2".to_owned()),
        equivalent_ids: vec![fp_a.clone(), fp_b.clone()],
        ..report.clone()
    };
    let report_eq_json = report_with_eq_and_declined.to_json_pretty().unwrap();
    assert_eq!(
        RunReport::from_json_reader(report_eq_json.as_bytes()).unwrap(),
        report_with_eq_and_declined
    );

    let unsorted_eq_report = RunReport {
        equivalent_ids: vec![fp_b.clone(), fp_a.clone()],
        ..report.clone()
    };
    assert!(matches!(
        unsorted_eq_report.validate(),
        Err(SchemaError::InvariantViolation { .. })
    ));

    let dup_eq_report = RunReport {
        equivalent_ids: vec![fp_a.clone(), fp_a],
        ..report.clone()
    };
    assert!(matches!(
        dup_eq_report.validate(),
        Err(SchemaError::InvariantViolation { .. })
    ));

    let bad_declined_report = RunReport {
        declined_reason: Some("line\nbreak".to_owned()),
        ..report.clone()
    };
    assert!(matches!(
        bad_declined_report.validate(),
        Err(SchemaError::InvariantViolation { .. })
    ));

    let uncacheable = CacheEntry {
        schema_version: 1,
        cache_key: ck,
        fingerprint: fp,
        verdict: Verdict::Timeout,
        duration_ms: 500,
        recorded_at: ts,
        killing_test: None,
    };
    assert!(matches!(
        uncacheable.validate(),
        Err(SchemaError::InvariantViolation { .. })
    ));

    // >128 nested JSON arrays must be rejected pre-parse for RunReport and OutcomeRecord.
    let mut deeply_nested = String::new();
    for _ in 0..140 {
        deeply_nested.push('[');
    }
    for _ in 0..140 {
        deeply_nested.push(']');
    }
    assert!(exceeds_json_depth_limit(
        deeply_nested.as_bytes(),
        MAX_JSON_NESTING_DEPTH
    ));
    assert!(!exceeds_json_depth_limit(
        br#"{"quoted":"[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[["}"#,
        MAX_JSON_NESTING_DEPTH
    ));
    let depth_err = serde_json::from_str::<serde_json::Value>(&deeply_nested).unwrap_err();
    assert!(depth_err.to_string().contains("recursion limit"));
    assert!(matches!(
        RunReport::from_json_reader(deeply_nested.as_bytes()),
        Err(SchemaError::ParseFailed { .. })
    ));
    assert!(matches!(
        OutcomeRecord::from_json_line(deeply_nested.as_bytes()),
        Err(SchemaError::ParseFailed { .. })
    ));

    // Sharded scope metadata round-trip and invariant rejection.
    let digest = compute_viable_set_digest([
        (
            MutantId::try_from(2).unwrap(),
            &Fingerprint::try_from("2".repeat(64)).unwrap(),
        ),
        (
            MutantId::try_from(1).unwrap(),
            &Fingerprint::try_from("1".repeat(64)).unwrap(),
        ),
    ]);
    let digest_reordered = compute_viable_set_digest([
        (
            MutantId::try_from(1).unwrap(),
            &Fingerprint::try_from("1".repeat(64)).unwrap(),
        ),
        (
            MutantId::try_from(2).unwrap(),
            &Fingerprint::try_from("2".repeat(64)).unwrap(),
        ),
    ]);
    assert_eq!(digest, digest_reordered);
    let digest_modified = compute_viable_set_digest([
        (
            MutantId::try_from(1).unwrap(),
            &Fingerprint::try_from("1".repeat(64)).unwrap(),
        ),
        (
            MutantId::try_from(3).unwrap(),
            &Fingerprint::try_from("2".repeat(64)).unwrap(),
        ),
    ]);
    assert_ne!(digest, digest_modified);

    let sharded_report = RunReport {
        scope: RunScope {
            shard: Some(ShardSpec::new(1, 3).unwrap()),
            shard_viable_total: Some(2),
            shard_set_digest: Some(digest.clone()),
            ..report.scope.clone()
        },
        ..report.clone()
    };
    let sharded_json = sharded_report.to_json_pretty().unwrap();
    assert_eq!(
        RunReport::from_json_reader(sharded_json.as_bytes()).unwrap(),
        sharded_report
    );

    let orphan_total = RunReport {
        scope: RunScope {
            shard: None,
            shard_viable_total: Some(2),
            shard_set_digest: None,
            ..report.scope.clone()
        },
        ..report.clone()
    };
    assert!(matches!(
        orphan_total.validate(),
        Err(SchemaError::InvariantViolation { .. })
    ));

    let orphan_digest = RunReport {
        scope: RunScope {
            shard: None,
            shard_viable_total: None,
            shard_set_digest: Some(digest.clone()),
            ..report.scope.clone()
        },
        ..report.clone()
    };
    assert!(matches!(
        orphan_digest.validate(),
        Err(SchemaError::InvariantViolation { .. })
    ));

    let partial_total_only = RunReport {
        scope: RunScope {
            shard: Some(ShardSpec::new(1, 2).unwrap()),
            shard_viable_total: Some(2),
            shard_set_digest: None,
            ..report.scope.clone()
        },
        ..report.clone()
    };
    assert!(matches!(
        partial_total_only.validate(),
        Err(SchemaError::InvariantViolation { .. })
    ));

    let partial_digest_only = RunReport {
        scope: RunScope {
            shard: Some(ShardSpec::new(1, 2).unwrap()),
            shard_viable_total: None,
            shard_set_digest: Some(digest),
            ..report.scope.clone()
        },
        ..report.clone()
    };
    assert!(matches!(
        partial_digest_only.validate(),
        Err(SchemaError::InvariantViolation { .. })
    ));
}

#[cfg(unix)]
#[test]
fn symlink_traversal_traps_are_rejected_without_canonicalize() {
    use std::os::unix::fs::symlink;

    let workspace = tempfile::tempdir().unwrap();
    let outside = tempfile::tempdir().unwrap();

    let outside_secret = outside.path().join("secret.txt");
    fs::write(&outside_secret, "top-secret").unwrap();

    let legit_dir = workspace.path().join("src");
    fs::create_dir(&legit_dir).unwrap();
    fs::write(legit_dir.join("lib.rs"), "pub fn ok() {}").unwrap();

    // Legitimate confined read succeeds.
    let legit_rel = WorkspaceRelPath::try_from("src/lib.rs").unwrap();
    let mut file = open_confined_readonly(workspace.path(), &legit_rel).unwrap();
    let mut buf = String::new();
    file.read_to_string(&mut buf).unwrap();
    assert_eq!(buf, "pub fn ok() {}");

    let legit_dir_rel = WorkspaceRelPath::try_from("src").unwrap();
    assert!(open_confined_dir(workspace.path(), &legit_dir_rel).is_ok());

    // Trap 1: direct symlink file pointing outside workspace.
    symlink(&outside_secret, legit_dir.join("escape.rs")).unwrap();
    let file_trap = WorkspaceRelPath::try_from("src/escape.rs").unwrap();
    assert!(matches!(
        validate_no_symlink_components(workspace.path(), &file_trap),
        Err(PathContainmentError::SymlinkDetected { .. })
    ));
    assert!(matches!(
        open_confined_readonly(workspace.path(), &file_trap),
        Err(PathContainmentError::SymlinkDetected { .. })
    ));

    // Trap 2: intermediate symlink directory pointing outside workspace.
    symlink(outside.path(), workspace.path().join("linked_dir")).unwrap();
    let dir_trap = WorkspaceRelPath::try_from("linked_dir/secret.txt").unwrap();
    assert!(matches!(
        open_confined_readonly(workspace.path(), &dir_trap),
        Err(PathContainmentError::SymlinkDetected { .. })
    ));
    let linked_dir_rel = WorkspaceRelPath::try_from("linked_dir").unwrap();
    assert!(matches!(
        open_confined_dir(workspace.path(), &linked_dir_rel),
        Err(PathContainmentError::SymlinkDetected { .. })
    ));
}

#[test]
fn confined_dir_and_truncate_writable_creates_nested_dirs_and_rejects_symlinks() {
    let workspace = tempfile::tempdir().unwrap();

    let nested_dir_rel = WorkspaceRelPath::try_from("target/turtles/nested").unwrap();
    let created = create_confined_dir_all(workspace.path(), &nested_dir_rel).unwrap();
    assert!(created.is_dir());

    let diag_rel = WorkspaceRelPath::try_from("target/turtles/deep/diagnostics.jsonl").unwrap();
    let mut first = open_confined_truncate_writable(workspace.path(), &diag_rel).unwrap();
    first.write_all(b"old-long-content-1234567890\n").unwrap();
    drop(first);

    // Reopening must truncate prior contents cleanly.
    let mut second = open_confined_truncate_writable(workspace.path(), &diag_rel).unwrap();
    second.write_all(b"fresh\n").unwrap();
    drop(second);

    let actual = fs::read_to_string(diag_rel.to_confined_path(workspace.path())).unwrap();
    assert_eq!(actual, "fresh\n");

    // Non-directory intermediate component must fail closed.
    let file_as_dir_rel =
        WorkspaceRelPath::try_from("target/turtles/deep/diagnostics.jsonl/child").unwrap();
    assert!(matches!(
        create_confined_dir_all(workspace.path(), &file_as_dir_rel),
        Err(PathContainmentError::NotADirectory { .. })
    ));

    // Directory leaf target for writable file open must fail closed.
    assert!(matches!(
        open_confined_truncate_writable(workspace.path(), &nested_dir_rel),
        Err(PathContainmentError::NotAFile { .. })
    ));

    #[cfg(unix)]
    {
        use std::os::unix::fs::symlink;

        let outside = tempfile::tempdir().unwrap();
        let outside_file = outside.path().join("outside.jsonl");
        fs::write(&outside_file, "preserve-outside").unwrap();

        // Symlink parent directory trap.
        symlink(outside.path(), workspace.path().join("escaped_dir")).unwrap();
        let escaped_dir_rel = WorkspaceRelPath::try_from("escaped_dir/sub").unwrap();
        assert!(matches!(
            create_confined_dir_all(workspace.path(), &escaped_dir_rel),
            Err(PathContainmentError::SymlinkDetected { .. })
        ));
        let escaped_file_rel = WorkspaceRelPath::try_from("escaped_dir/diagnostics.jsonl").unwrap();
        assert!(matches!(
            open_confined_truncate_writable(workspace.path(), &escaped_file_rel),
            Err(PathContainmentError::SymlinkDetected { .. })
        ));

        // Symlink leaf file trap must not truncate outside target.
        let safe_dir = workspace.path().join("safe_out");
        fs::create_dir(&safe_dir).unwrap();
        symlink(&outside_file, safe_dir.join("diagnostics.jsonl")).unwrap();
        let leaf_trap_rel = WorkspaceRelPath::try_from("safe_out/diagnostics.jsonl").unwrap();
        assert!(matches!(
            open_confined_truncate_writable(workspace.path(), &leaf_trap_rel),
            Err(PathContainmentError::SymlinkDetected { .. })
        ));
        assert_eq!(
            fs::read_to_string(&outside_file).unwrap(),
            "preserve-outside"
        );
    }
}

#[test]
fn framed_blake3_hashing_resists_concatenation_collisions() {
    let mut left = FramedHasher::new("turtles.test.v1");
    left.update_str("foo").update_str("bar");

    let mut right = FramedHasher::new("turtles.test.v1");
    right.update_str("fo").update_str("obar");

    assert_ne!(left.finalize_fingerprint(), right.finalize_fingerprint());

    let site_a = SiteFingerprintInput {
        fingerprint_version: 1,
        package: "pkg",
        normalized_posix_file: "src/a.rs",
        enclosing_item_path: "f",
        operator: "==",
        replacement: "!=",
        normalized_ast_context: "x == y",
        site_occurrence_index: 0,
    };
    let site_b = SiteFingerprintInput {
        site_occurrence_index: 1,
        ..site_a
    };
    assert_ne!(
        compute_site_fingerprint(&site_a),
        compute_site_fingerprint(&site_b)
    );
}

#[test]
fn verdict_summary_cache_entry_outcome_and_equivalents_file_edge_paths() {
    let mut verdicts = VerdictSummary::default();
    assert_eq!(verdicts.total(), 0);
    for v in [
        Verdict::Caught,
        Verdict::Missed,
        Verdict::NoCoverage,
        Verdict::Timeout,
        Verdict::Unviable,
        Verdict::Equivalent,
        Verdict::Declined,
    ] {
        verdicts.record(v);
    }
    assert_eq!(verdicts.caught, 1);
    assert_eq!(verdicts.missed, 1);
    assert_eq!(verdicts.no_coverage, 1);
    assert_eq!(verdicts.timeout, 1);
    assert_eq!(verdicts.unviable, 1);
    assert_eq!(verdicts.equivalent, 1);
    assert_eq!(verdicts.declined, 1);
    assert_eq!(verdicts.total(), 7);

    let mut skips_a = SkipsByCategory::default();
    let mut skips_b = SkipsByCategory::default();
    for cat in SkipCategory::ALL {
        skips_b.increment(cat);
    }
    skips_a.merge(&skips_b);
    assert_eq!(skips_a.total(), 7);
    for cat in SkipCategory::ALL {
        assert_eq!(skips_a.get(cat), 1);
    }

    let mut excl_a = ExcludedTargetsSummary::default();
    assert!(excl_a.is_empty());
    let excl_b = ExcludedTargetsSummary {
        proc_macro: 1,
        custom_build: 2,
        test: 3,
        example: 4,
        bench: 5,
        inline_test_items: 6,
    };
    excl_a.merge(&excl_b);
    assert_eq!(excl_a, excl_b);
    assert!(!excl_a.is_empty());

    let fp = Fingerprint::try_from("d".repeat(64)).unwrap();
    let ck = CacheKey::try_from("e".repeat(64)).unwrap();
    let ts = Rfc3339Utc::try_from("2026-12-02T12:00:00Z").unwrap();

    let valid_cache = CacheEntry {
        schema_version: 1,
        cache_key: ck.clone(),
        fingerprint: fp.clone(),
        verdict: Verdict::Caught,
        duration_ms: 17,
        recorded_at: ts.clone(),
        killing_test: Some(CanonicalTestKey::try_from("pkg::tests::hit").unwrap()),
    };
    let cache_json = valid_cache.to_json_line().unwrap();
    assert_eq!(
        CacheEntry::from_json_line(cache_json.as_bytes()).unwrap(),
        valid_cache
    );
    assert_eq!(
        CacheEntry::from_json_reader(cache_json.as_bytes()).unwrap(),
        valid_cache
    );
    assert!(matches!(
        CacheEntry::from_json_line(&vec![b' '; MAX_NDJSON_LINE_BYTES + 1]),
        Err(SchemaError::InputTooLarge {
            limit_bytes
        }) if limit_bytes == MAX_NDJSON_LINE_BYTES
    ));
    let deep_cache = format!("{}{}", "[".repeat(140), "]".repeat(140));
    assert!(matches!(
        CacheEntry::from_json_line(deep_cache.as_bytes()),
        Err(SchemaError::ParseFailed { .. })
    ));
    let unknown_field_cache =
        cache_json.replacen("\"duration_ms\":17", "\"duration_ms\":17,\"x\":1", 1);
    assert!(matches!(
        CacheEntry::from_json_line(unknown_field_cache.as_bytes()),
        Err(SchemaError::ParseFailed { .. })
    ));
    assert!(matches!(
        CacheEntry::from_json_reader(b"{not-json".as_slice()),
        Err(SchemaError::ParseFailed { .. })
    ));

    let bad_ver_cache = serde_json::to_string(&CacheEntry {
        schema_version: 9,
        ..valid_cache.clone()
    })
    .unwrap();
    assert!(matches!(
        CacheEntry::from_json_reader(bad_ver_cache.as_bytes()),
        Err(SchemaError::UnsupportedSchemaVersion {
            artifact: "cache_entry",
            found: 9,
            expected: 1,
        })
    ));
    assert!(matches!(
        CacheEntry::from_json_line(bad_ver_cache.as_bytes()),
        Err(SchemaError::UnsupportedSchemaVersion {
            artifact: "cache_entry",
            found: 9,
            expected: 1,
        })
    ));

    let uncacheable_entry = CacheEntry {
        verdict: Verdict::Declined,
        ..valid_cache
    };
    assert!(matches!(
        uncacheable_entry.to_json_line(),
        Err(SchemaError::InvariantViolation { .. })
    ));
    let uncacheable_json = serde_json::to_string(&uncacheable_entry).unwrap();
    assert!(matches!(
        CacheEntry::from_json_reader(uncacheable_json.as_bytes()),
        Err(SchemaError::InvariantViolation { .. })
    ));
    assert!(matches!(
        CacheEntry::from_json_line(uncacheable_json.as_bytes()),
        Err(SchemaError::InvariantViolation { .. })
    ));

    // Confined lock + append helpers preserve existing bytes and reject symlinks.
    let lock_ws = tempfile::tempdir().unwrap();
    let lock_rel = WorkspaceRelPath::try_from(".turtles/cache/v1/demo.lock").unwrap();
    let mut lock_handle = open_confined_lock_file(lock_ws.path(), &lock_rel).unwrap();
    lock_handle.write_all(b"lock-sentinel").unwrap();
    drop(lock_handle);
    let reopened_lock = open_confined_lock_file(lock_ws.path(), &lock_rel).unwrap();
    drop(reopened_lock);
    assert_eq!(
        fs::read_to_string(lock_rel.to_confined_path(lock_ws.path())).unwrap(),
        "lock-sentinel"
    );
    let shard_rel = WorkspaceRelPath::try_from(".turtles/cache/v1/demo.ndjson").unwrap();
    let mut a = open_confined_append(lock_ws.path(), &shard_rel).unwrap();
    a.write_all(b"first\n").unwrap();
    drop(a);
    let mut b = open_confined_append(lock_ws.path(), &shard_rel).unwrap();
    b.write_all(b"second\n").unwrap();
    drop(b);
    assert_eq!(
        fs::read_to_string(shard_rel.to_confined_path(lock_ws.path())).unwrap(),
        "first\nsecond\n"
    );
    #[cfg(unix)]
    {
        use std::os::unix::fs::symlink;
        let outside = tempfile::tempdir().unwrap();
        let outside_shard = outside.path().join("outside.ndjson");
        fs::write(&outside_shard, "safe").unwrap();
        symlink(
            &outside_shard,
            lock_ws.path().join(".turtles/cache/v1/link.ndjson"),
        )
        .unwrap();
        let link_rel = WorkspaceRelPath::try_from(".turtles/cache/v1/link.ndjson").unwrap();
        assert!(matches!(
            open_confined_append(lock_ws.path(), &link_rel),
            Err(PathContainmentError::SymlinkDetected { .. })
        ));
        assert!(matches!(
            open_confined_lock_file(lock_ws.path(), &link_rel),
            Err(PathContainmentError::SymlinkDetected { .. })
        ));
    }

    // OutcomeRecord error branches
    assert!(matches!(
        OutcomeRecord::from_json_line(&vec![b' '; MAX_NDJSON_LINE_BYTES + 1]),
        Err(SchemaError::InputTooLarge { .. })
    ));
    assert!(matches!(
        OutcomeRecord::from_json_line(b"{broken"),
        Err(SchemaError::ParseFailed { .. })
    ));
    let bad_line_outcome = OutcomeRecord {
        schema_version: 1,
        mutant_id: Some(MutantId::try_from(1).unwrap()),
        fingerprint: fp.clone(),
        cache_key: Some(ck),
        file: WorkspaceRelPath::try_from("src/lib.rs").unwrap(),
        line: 0,
        operator: "+".to_owned(),
        replacement: "-".to_owned(),
        verdict: Verdict::Caught,
        duration_ms: 1,
        killing_test: None,
        cached: false,
        status_reason: None,
    };
    assert!(matches!(
        bad_line_outcome.to_json_line(),
        Err(SchemaError::InvariantViolation { .. })
    ));
    let bad_line_json = serde_json::to_string(&bad_line_outcome).unwrap();
    assert!(matches!(
        OutcomeRecord::from_json_line(bad_line_json.as_bytes()),
        Err(SchemaError::InvariantViolation { .. })
    ));
    let bad_ver_outcome = OutcomeRecord {
        schema_version: 2,
        line: 1,
        ..bad_line_outcome
    };
    assert!(matches!(
        bad_ver_outcome.validate(),
        Err(SchemaError::UnsupportedSchemaVersion {
            artifact: "outcomes.jsonl",
            found: 2,
            expected: 1,
        })
    ));

    // RunReport bad schema version
    let bad_report = RunReport {
        schema_version: 99,
        generated_at: ts,
        execution_mode: ExecutionMode::SingleBuildSchemata,
        exit_code: ExitCode::Success,
        baseline: BaselineSummary {
            ready: true,
            passed: true,
            tests_total: 1,
            failed_tests: vec![],
            excluded_flaky_tests: vec![],
            duration_ms: 1,
        },
        scope: RunScope {
            mode: ExecutionMode::SingleBuildSchemata,
            shard: None,
            shard_viable_total: None,
            shard_set_digest: None,
            packages: vec![],
            diff_scoped: false,
        },
        verdicts,
        skips_by_category: skips_a,
        excluded_targets: excl_a,
        score_series_break: None,
        declined_reason: None,
        equivalent_ids: vec![],
    };
    assert!(matches!(
        bad_report.to_json_pretty(),
        Err(SchemaError::UnsupportedSchemaVersion {
            artifact: "report.json",
            found: 99,
            expected: 1,
        })
    ));

    // ProjectConfig & EquivalentsLedger confined file + field validation paths
    let ws = tempfile::tempdir().unwrap();
    let cfg_path = WorkspaceRelPath::try_from(".turtles.toml").unwrap();
    fs::write(
        ws.path().join(".turtles.toml"),
        "schema_version = 1\nmin_timeout_ms = 6000\nmax_prune_iterations = 4\njobs = 2\n",
    )
    .unwrap();
    let loaded_cfg = ProjectConfig::from_confined_file(ws.path(), &cfg_path).unwrap();
    assert_eq!(loaded_cfg.jobs, Some(2));

    let cli_override = CliConfigOverrides {
        cache_dir: Some(WorkspaceRelPath::try_from("custom/cache").unwrap()),
        output_dir: Some(WorkspaceRelPath::try_from("custom/out").unwrap()),
        ..CliConfigOverrides::default()
    };
    let resolved = ResolvedRunConfig::resolve(Some(&loaded_cfg), &cli_override).unwrap();
    assert_eq!(resolved.cache_dir.as_str(), "custom/cache");
    assert_eq!(resolved.output_dir.as_str(), "custom/out");

    for bad_cfg in [
        "schema_version = 1\nmin_timeout_ms = 0\n".to_owned(),
        "schema_version = 1\nmax_prune_iterations = 0\n".to_owned(),
        "schema_version = 1\nmax_mutants = 0\n".to_owned(),
        format!(
            "schema_version = 1\nmax_mutants = {}\n",
            MAX_WORKSPACE_MUTANT_SITES + 1
        ),
        "schema_version = 1\njobs = 0\n".to_owned(),
        "schema_version = 1\njobs = 9999\n".to_owned(),
    ] {
        assert!(matches!(
            ProjectConfig::from_toml_reader(bad_cfg.as_bytes()),
            Err(ConfigError::InvalidField { .. })
        ));
    }
    assert!(matches!(
        ResolvedRunConfig::resolve(
            None,
            &CliConfigOverrides {
                max_mutants: Some(0),
                ..CliConfigOverrides::default()
            }
        ),
        Err(ConfigError::InvalidField {
            field: "max_mutants",
            ..
        })
    ));
    assert!(matches!(
        ResolvedRunConfig::resolve(
            None,
            &CliConfigOverrides {
                jobs: Some(0),
                ..CliConfigOverrides::default()
            }
        ),
        Err(ConfigError::InvalidField { field: "jobs", .. })
    ));

    let eq_dir = ws.path().join(".turtles");
    fs::create_dir(&eq_dir).unwrap();
    let eq_rel = WorkspaceRelPath::try_from(".turtles/equivalents.toml").unwrap();
    let eq_toml = format!(
        "schema_version = 1\n\n[[entries]]\nfingerprint = \"{}\"\nreason = \"proved\"\nmarked_at = \"2026-12-02T12:00:00Z\"\n",
        fp.as_str()
    );
    fs::write(eq_dir.join("equivalents.toml"), &eq_toml).unwrap();
    let ledger = EquivalentsLedger::from_confined_file(ws.path(), &eq_rel).unwrap();
    assert_eq!(ledger.entries.len(), 1);

    let missing_eq = WorkspaceRelPath::try_from(".turtles/missing.toml").unwrap();
    assert!(matches!(
        EquivalentsLedger::from_confined_file(ws.path(), &missing_eq),
        Err(TurtlesError::PathContainment(
            PathContainmentError::NotFound { .. }
        ))
    ));

    let bad_ver_eq = "schema_version = 3\n";
    assert!(matches!(
        EquivalentsLedger::from_toml_reader(bad_ver_eq.as_bytes()),
        Err(ConfigError::UnsupportedSchemaVersion {
            found: 3,
            expected: 1,
        })
    ));
    let empty_reason_eq = format!(
        "schema_version = 1\n\n[[entries]]\nfingerprint = \"{}\"\nreason = \"   \"\nmarked_at = \"2026-12-02T12:00:00Z\"\n",
        fp.as_str()
    );
    assert!(matches!(
        EquivalentsLedger::from_toml_reader(empty_reason_eq.as_bytes()),
        Err(ConfigError::InvalidField {
            field: "entries.reason",
            ..
        })
    ));

    // Duplicate fingerprints, optional package/operator validation, upsert, prune_against, to_toml_string.
    let dup_eq = format!(
        "schema_version = 1\n\n[[entries]]\nfingerprint = \"{0}\"\nreason = \"first\"\nmarked_at = \"2026-12-02T12:00:00Z\"\n\n[[entries]]\nfingerprint = \"{0}\"\nreason = \"second\"\nmarked_at = \"2026-12-02T12:00:01Z\"\n",
        fp.as_str()
    );
    assert!(matches!(
        EquivalentsLedger::from_toml_reader(dup_eq.as_bytes()),
        Err(ConfigError::InvalidField {
            field: "entries.fingerprint",
            ..
        })
    ));

    let bad_pkg_eq = format!(
        "schema_version = 1\n\n[[entries]]\nfingerprint = \"{}\"\nreason = \"proved\"\nmarked_at = \"2026-12-02T12:00:00Z\"\npackage = \"\"\n",
        fp.as_str()
    );
    assert!(matches!(
        EquivalentsLedger::from_toml_reader(bad_pkg_eq.as_bytes()),
        Err(ConfigError::InvalidField {
            field: "entries.package",
            ..
        })
    ));

    let bad_op_eq = format!(
        "schema_version = 1\n\n[[entries]]\nfingerprint = \"{}\"\nreason = \"proved\"\nmarked_at = \"2026-12-02T12:00:00Z\"\noperator = \"{}\"\n",
        fp.as_str(),
        "o".repeat(MAX_EQUIVALENT_META_BYTES + 1)
    );
    assert!(matches!(
        EquivalentsLedger::from_toml_reader(bad_op_eq.as_bytes()),
        Err(ConfigError::InvalidField {
            field: "entries.operator",
            ..
        })
    ));

    let mut mut_ledger = EquivalentsLedger::empty();
    let fp1 = Fingerprint::try_from("1".repeat(64)).unwrap();
    let fp2 = Fingerprint::try_from("2".repeat(64)).unwrap();
    let ts_mark = Rfc3339Utc::try_from("2026-12-04T00:00:00Z").unwrap();
    assert!(!mut_ledger.contains(&fp1));
    assert!(
        !mut_ledger
            .upsert(EquivalentEntry {
                fingerprint: fp2.clone(),
                reason: "second".to_owned(),
                marked_at: ts_mark.clone(),
                file: Some(WorkspaceRelPath::try_from("src/b.rs").unwrap()),
                package: Some("demo".to_owned()),
                operator: Some("==".to_owned()),
            })
            .unwrap()
    );
    assert!(
        !mut_ledger
            .upsert(EquivalentEntry {
                fingerprint: fp1.clone(),
                reason: "first".to_owned(),
                marked_at: ts_mark.clone(),
                file: None,
                package: None,
                operator: None,
            })
            .unwrap()
    );
    assert_eq!(mut_ledger.entries[0].fingerprint, fp1);
    assert_eq!(mut_ledger.entries[1].fingerprint, fp2);
    assert!(mut_ledger.contains(&fp2));
    assert_eq!(
        mut_ledger.get(&fp2).unwrap().package.as_deref(),
        Some("demo")
    );

    // Upsert existing updates in place.
    assert!(
        mut_ledger
            .upsert(EquivalentEntry {
                fingerprint: fp1.clone(),
                reason: "updated first".to_owned(),
                marked_at: ts_mark,
                file: None,
                package: None,
                operator: Some("+".to_owned()),
            })
            .unwrap()
    );
    assert_eq!(mut_ledger.get(&fp1).unwrap().reason, "updated first");

    let rendered_toml = mut_ledger.to_toml_string().unwrap();
    assert!(rendered_toml.contains("marked_at = \"2026-12-04T00:00:00Z\""));
    let reparsed_ledger = EquivalentsLedger::from_toml_reader(rendered_toml.as_bytes()).unwrap();
    assert_eq!(reparsed_ledger, mut_ledger);

    let active: BTreeSet<Fingerprint> = [fp1.clone()].into_iter().collect();
    let pruned = mut_ledger.prune_against(&active);
    assert_eq!(pruned, 1);
    assert_eq!(mut_ledger.entries.len(), 1);
    assert!(mut_ledger.contains(&fp1));
    assert!(!mut_ledger.contains(&fp2));

    #[cfg(unix)]
    {
        use std::os::unix::fs::symlink;
        let outside = tempfile::tempdir().unwrap();
        let outside_eq = outside.path().join("eq.toml");
        fs::write(&outside_eq, &eq_toml).unwrap();
        symlink(&outside_eq, eq_dir.join("linked.toml")).unwrap();
        let link_rel = WorkspaceRelPath::try_from(".turtles/linked.toml").unwrap();
        assert!(matches!(
            EquivalentsLedger::from_confined_file(ws.path(), &link_rel),
            Err(TurtlesError::PathContainment(
                PathContainmentError::SymlinkDetected { .. }
            ))
        ));
    }
}

#[cfg(feature = "schema")]
#[test]
fn draft_2020_12_json_schemas_generate_cleanly() {
    let report_schema = serde_json::to_value(schemars::schema_for!(RunReport)).unwrap();
    let report_props = report_schema
        .get("properties")
        .and_then(|v| v.as_object())
        .expect("RunReport schema must declare properties");
    for required_prop in [
        "skips_by_category",
        "excluded_targets",
        "score_series_break",
        "declined_reason",
        "equivalent_ids",
    ] {
        assert!(
            report_props.contains_key(required_prop),
            "RunReport schema missing property {required_prop}"
        );
    }

    let report_schema_text = serde_json::to_string(&report_schema).unwrap();
    for expected_key in [
        "ready",
        "passed",
        "tests_total",
        "failed_tests",
        "excluded_flaky_tests",
        "duration_ms",
        "const_context",
        "array_length",
        "pattern",
        "match_guard",
        "unsafe_block",
        "macro_invocation",
        "non_switchable_operator",
        "proc_macro",
        "custom_build",
        "inline_test_items",
        "previous_series_id",
        "current_series_id",
        "operator_added",
        "operator_removed",
        "skip_rule_changed",
        "schema_version_changed",
    ] {
        assert!(
            report_schema_text.contains(expected_key),
            "RunReport schema missing expected definition key {expected_key}"
        );
    }

    let cache_schema = serde_json::to_value(schemars::schema_for!(CacheEntry)).unwrap();
    let cache_props = cache_schema
        .get("properties")
        .and_then(|v| v.as_object())
        .expect("CacheEntry schema must declare properties");
    assert!(
        cache_props.contains_key("duration_ms"),
        "CacheEntry schema missing duration_ms"
    );

    let outcome_schema = serde_json::to_value(schemars::schema_for!(OutcomeRecord)).unwrap();
    let outcome_props = outcome_schema
        .get("properties")
        .and_then(|v| v.as_object())
        .expect("OutcomeRecord schema must declare properties");
    assert!(outcome_props.contains_key("status_reason"));

    let config_schema = serde_json::to_value(schemars::schema_for!(ProjectConfig)).unwrap();
    let config_props = config_schema
        .get("properties")
        .and_then(|v| v.as_object())
        .expect("ProjectConfig schema must declare properties");
    assert!(config_props.contains_key("max_mutants"));

    let ledger_schema = serde_json::to_value(schemars::schema_for!(EquivalentsLedger)).unwrap();
    let ledger_schema_text = serde_json::to_string(&ledger_schema).unwrap();
    assert!(ledger_schema_text.contains("package"));
    assert!(ledger_schema_text.contains("operator"));

    let schemas = [
        config_schema,
        ledger_schema,
        report_schema,
        outcome_schema,
        cache_schema,
    ];

    for schema in schemas {
        let meta_schema = schema
            .get("$schema")
            .and_then(|v| v.as_str())
            .expect("generated schema must declare $schema");
        assert!(
            meta_schema.contains("2020-12"),
            "expected Draft 2020-12 schema URI, got {meta_schema}"
        );
        assert!(schema.get("properties").is_some());
    }
}
