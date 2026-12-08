use std::collections::{BTreeMap, BTreeSet};
use std::fs;
#[cfg(unix)]
use std::io::Read;
use std::io::Write;

use turtles_model::{
    BaselineSummary, CacheEntry, CacheKey, CanonicalTestKey, CliConfigOverrides, ConfigError,
    DEFAULT_EQUIVALENTS_REL_PATH, DEFAULT_SCORE_FORMULA, DryRunPreview, EquivalentEntry,
    EquivalentsLedger, ExcludeFilePattern, ExcludeRegexPattern, ExcludedTargetsSummary,
    ExecutionMode, ExitCode, Fingerprint, FramedHasher, MAX_CARGO_FEATURES, MAX_CONFIG_BYTES,
    MAX_ENCLOSING_ITEM_PATH_BYTES, MAX_EQUIVALENT_META_BYTES, MAX_EQUIVALENT_REASON_BYTES,
    MAX_EQUIVALENTS_BYTES, MAX_EXCLUDE_PATTERNS, MAX_FEATURE_NAME_BYTES, MAX_JSON_NESTING_DEPTH,
    MAX_NDJSON_LINE_BYTES, MAX_PACKAGE_NAME_BYTES, MAX_PREVIEW_JSON_BYTES,
    MAX_SOURCE_SNIPPET_BYTES, MAX_TEST_PACKAGES, MAX_WORKSPACE_MUTANT_SITES, MutantId,
    OUTCOME_SCHEMA_VERSION, OutcomeRecord, PathContainmentError, PreviewCandidateMutant,
    PreviewExcludedSite, PreviewExclusionReason, ProjectConfig, REPORT_SCHEMA_VERSION,
    ResolvedRunConfig, Rfc3339Utc, RunReport, RunScope, SCORE_SERIES_SCHEMA_VERSION, SchemaError,
    ScoreSeriesBreak, ScoreSeriesBreakReason, ScoreSeriesSnapshot, ShardSpec, SiteFingerprintInput,
    SkipCategory, SkipsByCategory, TestFilterPattern, TimeoutMultiplier, TurtlesError,
    UserExclusionSummary, Verdict, VerdictSummary, WorkspaceRelPath, compute_site_fingerprint,
    compute_viable_set_digest, create_confined_dir_all, exceeds_json_depth_limit,
    open_confined_append, open_confined_lock_file, open_confined_truncate_writable,
    parse_feature_list_arg, validate_feature_list, validate_feature_name, validate_package_name,
    validate_test_package_list, validate_test_package_name,
};
#[cfg(unix)]
use turtles_model::{open_confined_dir, open_confined_readonly, validate_no_symlink_components};

#[test]
fn project_config_parses_resolves_precedence_and_enforces_bounds() {
    let raw = r#"
schema_version = 1
exclude_flaky = true
allow_unsafe = true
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
    assert_eq!(file_cfg.allow_unsafe, Some(true));
    let cli = CliConfigOverrides {
        exclude_flaky: Some(false),
        allow_unsafe: Some(false),
        timeout_multiplier: Some(TimeoutMultiplier::try_from(3.0).unwrap()),
        max_mutants: Some(50),
        jobs: Some(8),
        shard: Some(ShardSpec::new(2, 4).unwrap()),
        ..CliConfigOverrides::default()
    };

    let resolved = ResolvedRunConfig::resolve(Some(&file_cfg), &cli).unwrap();
    assert!(!resolved.exclude_flaky);
    assert!(!resolved.allow_unsafe);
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
    assert!(from_file_only.allow_unsafe);

    let cli_enables_unsafe = ResolvedRunConfig::resolve(
        None,
        &CliConfigOverrides {
            allow_unsafe: Some(true),
            ..CliConfigOverrides::default()
        },
    )
    .unwrap();
    assert!(cli_enables_unsafe.allow_unsafe);

    let defaults = ResolvedRunConfig::resolve(None, &CliConfigOverrides::default()).unwrap();
    assert!(!defaults.exclude_flaky);
    assert!(!defaults.allow_unsafe);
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
        schema_version: REPORT_SCHEMA_VERSION,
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
            test_packages: vec![],
            test_workspace: false,
            features: vec![],
            all_features: false,
            no_default_features: false,
            files: vec![],
            exclude_files: vec![],
            exclude_re: vec![],
            test_filters: vec![],
            exclude_tests: vec![],
            diff_scoped: true,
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
    };

    let json = report.to_json_pretty().unwrap();
    assert!(json.contains("\"shard\": null"));
    assert!(json.contains("\"shard_viable_total\": null"));
    assert!(json.contains("\"shard_set_digest\": null"));
    assert!(json.contains("\"total\": 0"));
    assert!(json.contains("\"score_formula\": \"caught / viable\""));
    assert!(json.contains("\"mutation_score\": null"));
    assert!(json.contains("\"killed_including_timeout\": null"));
    assert!(json.contains("\"caught_over_tested\": null"));
    assert!(json.contains("\"score_series_break\": null"));
    assert!(json.contains("\"declined_reason\": null"));
    assert!(json.contains("\"equivalent_ids\": []"));
    assert!(json.contains("\"const_context\": 1"));
    assert!(json.contains("\"non_switchable_operator\": 0"));
    assert!(json.contains("\"disjoint_bitflag\": 0"));
    assert!(json.contains("\"inactive_cfg\": 0"));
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
        schema_version: OUTCOME_SCHEMA_VERSION,
        mutant_id: Some(MutantId::try_from(1).unwrap()),
        fingerprint: fp.clone(),
        cache_key: None,
        file: WorkspaceRelPath::try_from("src/lib.rs").unwrap(),
        line: 10,
        column: Some(5),
        end_line: Some(10),
        end_column: Some(12),
        operator: "+".to_owned(),
        replacement: "-".to_owned(),
        verdict: Verdict::Caught,
        duration_ms: 42,
        killing_test: Some(CanonicalTestKey::try_from("demo::tests::adds").unwrap()),
        reaching_tests: vec![CanonicalTestKey::try_from("demo::tests::adds").unwrap()],
        cached: false,
        status_reason: None,
        source_snippet: Some("a + b".to_owned()),
        enclosing_item_path: Some("add".to_owned()),
    };
    let line = outcome.to_json_line().unwrap();
    assert!(line.contains("\"cache_key\":null"));
    assert!(line.contains("\"status_reason\":null"));
    assert!(line.contains("\"source_snippet\":\"a + b\""));
    assert!(line.contains("\"enclosing_item_path\":\"add\""));
    assert!(line.contains("\"column\":5"));
    assert!(line.contains("\"end_line\":10"));
    assert!(line.contains("\"end_column\":12"));
    assert!(line.contains("\"reaching_tests\":[\"demo::tests::adds\"]"));
    assert_eq!(
        OutcomeRecord::from_json_line(line.as_bytes()).unwrap(),
        outcome
    );

    // Optional fields (`column`, `end_line`, `end_column`, `reaching_tests`, `source_snippet`) default cleanly.
    let minimal_outcome_json = format!(
        r#"{{"schema_version":2,"mutant_id":1,"fingerprint":"{}","cache_key":null,"file":"src/lib.rs","line":10,"operator":"+","replacement":"-","verdict":"caught","duration_ms":42,"killing_test":"demo::tests::adds","cached":false}}"#,
        fp.as_str()
    );
    let minimal_parsed = OutcomeRecord::from_json_line(minimal_outcome_json.as_bytes()).unwrap();
    assert_eq!(minimal_parsed.column, None);
    assert_eq!(minimal_parsed.end_line, None);
    assert_eq!(minimal_parsed.end_column, None);
    assert!(minimal_parsed.reaching_tests.is_empty());
    assert_eq!(minimal_parsed.source_snippet, None);
    assert_eq!(minimal_parsed.enclosing_item_path, None);

    // Invalid 1-based coordinate invariants must fail closed.
    for bad_coord in [
        OutcomeRecord {
            column: Some(0),
            ..outcome.clone()
        },
        OutcomeRecord {
            end_line: Some(9),
            ..outcome.clone()
        },
        OutcomeRecord {
            end_column: Some(0),
            ..outcome.clone()
        },
        OutcomeRecord {
            column: Some(8),
            end_line: Some(10),
            end_column: Some(7),
            ..outcome.clone()
        },
    ] {
        assert!(matches!(
            bad_coord.validate(),
            Err(SchemaError::InvariantViolation { .. })
        ));
    }
    // Multi-line span with end_column < column is valid when end_line > line.
    let multiline = OutcomeRecord {
        line: 10,
        column: Some(12),
        end_line: Some(11),
        end_column: Some(3),
        ..outcome.clone()
    };
    assert!(multiline.validate().is_ok());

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
    assert_eq!(skips_a.total(), SkipCategory::ALL.len() as u64);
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
        schema_version: OUTCOME_SCHEMA_VERSION,
        mutant_id: Some(MutantId::try_from(1).unwrap()),
        fingerprint: fp.clone(),
        cache_key: Some(ck),
        file: WorkspaceRelPath::try_from("src/lib.rs").unwrap(),
        line: 0,
        column: None,
        end_line: None,
        end_column: None,
        operator: "+".to_owned(),
        replacement: "-".to_owned(),
        verdict: Verdict::Caught,
        duration_ms: 1,
        killing_test: None,
        reaching_tests: Vec::new(),
        cached: false,
        status_reason: None,
        source_snippet: None,
        enclosing_item_path: None,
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
        schema_version: 1,
        line: 1,
        ..bad_line_outcome
    };
    assert!(matches!(
        bad_ver_outcome.validate(),
        Err(SchemaError::UnsupportedSchemaVersion {
            artifact: "outcomes.jsonl",
            found: 1,
            expected: OUTCOME_SCHEMA_VERSION,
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
            test_packages: vec![],
            test_workspace: false,
            features: vec![],
            all_features: false,
            no_default_features: false,
            files: vec![],
            exclude_files: vec![],
            exclude_re: vec![],
            test_filters: vec![],
            exclude_tests: vec![],
            diff_scoped: false,
        },
        verdicts,
        total: verdicts.total(),
        score_formula: DEFAULT_SCORE_FORMULA.to_owned(),
        mutation_score: verdicts.mutation_score(),
        killed_including_timeout: verdicts.killed_including_timeout_score(),
        caught_over_tested: verdicts.caught_over_tested_score(),
        skips_by_category: skips_a,
        excluded_targets: excl_a,
        user_exclusions: UserExclusionSummary::default(),
        score_series_break: None,
        declined_reason: None,
        equivalent_ids: vec![],
    };
    assert!(matches!(
        bad_report.to_json_pretty(),
        Err(SchemaError::UnsupportedSchemaVersion {
            artifact: "report.json",
            found: 99,
            expected: REPORT_SCHEMA_VERSION,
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

#[test]
fn score_series_snapshot_round_trips_and_validates_offline_vendored_v2_schema() {
    let series_id = Fingerprint::try_from("7".repeat(64)).unwrap();
    let mut pairs = BTreeSet::new();
    pairs.insert(("+".to_owned(), "-".to_owned()));
    pairs.insert(("==".to_owned(), "!=".to_owned()));

    let snap = ScoreSeriesSnapshot {
        schema_version: SCORE_SERIES_SCHEMA_VERSION,
        report_schema_version: REPORT_SCHEMA_VERSION,
        skip_rule_version: 1,
        allow_unsafe: false,
        operator_pairs: pairs,
        series_id: series_id.clone(),
    };
    let encoded = snap.to_json_pretty().unwrap();
    assert_eq!(
        ScoreSeriesSnapshot::from_json_reader(encoded.as_bytes()).unwrap(),
        snap
    );

    // Unknown field, excessive JSON depth, bad schema version, and invariant violations fail closed.
    let unknown_snap = encoded.replacen(
        "\"allow_unsafe\": false",
        "\"allow_unsafe\": false, \"extra\": 1",
        1,
    );
    assert!(matches!(
        ScoreSeriesSnapshot::from_json_reader(unknown_snap.as_bytes()),
        Err(SchemaError::ParseFailed { .. })
    ));

    let deep = format!("{}{}", "[".repeat(140), "]".repeat(140));
    assert!(matches!(
        ScoreSeriesSnapshot::from_json_reader(deep.as_bytes()),
        Err(SchemaError::ParseFailed { .. })
    ));

    let bad_ver = ScoreSeriesSnapshot {
        schema_version: 9,
        ..snap.clone()
    };
    assert!(matches!(
        bad_ver.validate(),
        Err(SchemaError::UnsupportedSchemaVersion {
            artifact: "score-series.json",
            found: 9,
            expected: 1,
        })
    ));

    let bad_report_ver = ScoreSeriesSnapshot {
        report_schema_version: 0,
        ..snap.clone()
    };
    assert!(matches!(
        bad_report_ver.validate(),
        Err(SchemaError::InvariantViolation { .. })
    ));

    let bad_skip_ver = ScoreSeriesSnapshot {
        skip_rule_version: 0,
        ..snap.clone()
    };
    assert!(matches!(
        bad_skip_ver.validate(),
        Err(SchemaError::InvariantViolation { .. })
    ));

    let bad_pairs = ScoreSeriesSnapshot {
        operator_pairs: BTreeSet::from([(String::new(), "-".to_owned())]),
        ..snap.clone()
    };
    assert!(matches!(
        bad_pairs.validate(),
        Err(SchemaError::InvariantViolation { .. })
    ));
    let bad_rep_pairs = ScoreSeriesSnapshot {
        operator_pairs: BTreeSet::from([("+".to_owned(), String::new())]),
        ..snap
    };
    assert!(matches!(
        bad_rep_pairs.validate(),
        Err(SchemaError::InvariantViolation { .. })
    ));

    // Unconditional offline jsonschema validation against the vendored Stryker v2.0 schema
    // (keeps jsonschema unconditionally exercised across default builds for cargo-shear parity).
    let schema_path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../tests/schemas/mutation-testing-report-schema-v2.0.json");
    let schema_text = fs::read_to_string(&schema_path).expect("read vendored v2.0 schema");
    let schema_json: serde_json::Value =
        serde_json::from_str(&schema_text).expect("parse vendored v2.0 schema");
    let validator =
        jsonschema::validator_for(&schema_json).expect("compile vendored v2.0 schema offline");

    let valid_doc = serde_json::json!({
        "schemaVersion": "2.0",
        "thresholds": { "high": 80, "low": 60 },
        "files": {
            "src/lib.rs": {
                "language": "rust",
                "source": "pub fn add(a: i32, b: i32) -> i32 { a + b }\n",
                "mutants": [{
                    "id": "1",
                    "mutatorName": "+",
                    "replacement": "-",
                    "location": {
                        "start": { "line": 1, "column": 37 },
                        "end": { "line": 1, "column": 42 }
                    },
                    "status": "Killed"
                }]
            }
        }
    });
    assert!(
        validator.is_valid(&valid_doc),
        "expected minimal v2.0 report to validate offline"
    );

    let invalid_doc = serde_json::json!({
        "schemaVersion": "2.0",
        "thresholds": { "high": 80, "low": 60 },
        "files": {
            "src/lib.rs": {
                "language": "rust",
                "source": "",
                "mutants": [{
                    "id": "1",
                    "mutatorName": "+",
                    "location": {
                        "start": { "line": 0, "column": 1 },
                        "end": { "line": 1, "column": 2 }
                    },
                    "status": "NotAValidStatus"
                }]
            }
        }
    });
    assert!(!validator.is_valid(&invalid_doc));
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
        "total",
        "score_formula",
        "mutation_score",
        "killed_including_timeout",
        "caught_over_tested",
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
        "disjoint_bitflag",
        "inactive_cfg",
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
    for prop in [
        "status_reason",
        "source_snippet",
        "enclosing_item_path",
        "column",
        "end_line",
        "end_column",
        "reaching_tests",
    ] {
        assert!(
            outcome_props.contains_key(prop),
            "OutcomeRecord schema missing property {prop}"
        );
    }

    let config_schema = serde_json::to_value(schemars::schema_for!(ProjectConfig)).unwrap();
    let config_props = config_schema
        .get("properties")
        .and_then(|v| v.as_object())
        .expect("ProjectConfig schema must declare properties");
    assert!(config_props.contains_key("max_mutants"));
    assert!(config_props.contains_key("allow_unsafe"));
    assert!(config_props.contains_key("packages"));
    assert!(config_props.contains_key("files"));
    assert!(report_schema_text.contains("\"files\""));

    let ledger_schema = serde_json::to_value(schemars::schema_for!(EquivalentsLedger)).unwrap();
    let ledger_schema_text = serde_json::to_string(&ledger_schema).unwrap();
    assert!(ledger_schema_text.contains("package"));
    assert!(ledger_schema_text.contains("operator"));

    let series_schema = serde_json::to_value(schemars::schema_for!(ScoreSeriesSnapshot)).unwrap();
    let series_props = series_schema
        .get("properties")
        .and_then(|v| v.as_object())
        .expect("ScoreSeriesSnapshot schema must declare properties");
    assert!(series_props.contains_key("series_id"));
    assert!(series_props.contains_key("operator_pairs"));

    let schemas = [
        ("ProjectConfig", &config_schema),
        ("EquivalentsLedger", &ledger_schema),
        ("RunReport", &report_schema),
        ("OutcomeRecord", &outcome_schema),
        ("CacheEntry", &cache_schema),
        ("ScoreSeriesSnapshot", &series_schema),
    ];

    for (name, schema) in schemas {
        let meta_schema = schema
            .get("$schema")
            .and_then(|v| v.as_str())
            .expect("generated schema must declare $schema");
        assert!(
            meta_schema.contains("2020-12"),
            "expected Draft 2020-12 schema URI for {name}, got {meta_schema}"
        );
        assert!(schema.get("properties").is_some());
        let compiled = jsonschema::draft202012::new(schema)
            .unwrap_or_else(|e| panic!("offline Draft 2020-12 compile failed for {name}: {e}"));
        assert!(
            !compiled.is_valid(&serde_json::json!({"unexpected": true})),
            "{name} schema must reject unknown properties"
        );
    }

    // Validate real serialized instances against their compiled Draft 2020-12 schemas offline.
    let fp = Fingerprint::try_from("a".repeat(64)).unwrap();
    let ts = Rfc3339Utc::try_from("2026-12-04T08:00:00Z").unwrap();
    let sample_report = RunReport {
        schema_version: REPORT_SCHEMA_VERSION,
        generated_at: ts.clone(),
        execution_mode: ExecutionMode::SingleBuildSchemata,
        exit_code: ExitCode::Success,
        baseline: BaselineSummary {
            ready: true,
            passed: true,
            tests_total: 1,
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
            files: vec![WorkspaceRelPath::try_from("src/lib.rs").unwrap()],
            exclude_files: vec![],
            exclude_re: vec![],
            test_filters: vec![],
            exclude_tests: vec![],
            diff_scoped: false,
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
    };
    let report_validator = jsonschema::draft202012::new(&report_schema).unwrap();
    assert!(report_validator.is_valid(&serde_json::to_value(&sample_report).unwrap()));

    let sample_outcome = OutcomeRecord {
        schema_version: OUTCOME_SCHEMA_VERSION,
        mutant_id: Some(MutantId::try_from(1).unwrap()),
        fingerprint: fp.clone(),
        cache_key: None,
        file: WorkspaceRelPath::try_from("src/lib.rs").unwrap(),
        line: 3,
        column: Some(5),
        end_line: Some(3),
        end_column: Some(10),
        operator: "+".to_owned(),
        replacement: "-".to_owned(),
        verdict: Verdict::Caught,
        duration_ms: 4,
        killing_test: Some(CanonicalTestKey::try_from("demo::tests::adds").unwrap()),
        reaching_tests: vec![CanonicalTestKey::try_from("demo::tests::adds").unwrap()],
        cached: false,
        status_reason: None,
        source_snippet: Some("a + b".to_owned()),
        enclosing_item_path: Some("add".to_owned()),
    };
    let outcome_validator = jsonschema::draft202012::new(&outcome_schema).unwrap();
    assert!(outcome_validator.is_valid(&serde_json::to_value(&sample_outcome).unwrap()));

    let sample_series = ScoreSeriesSnapshot {
        schema_version: SCORE_SERIES_SCHEMA_VERSION,
        report_schema_version: REPORT_SCHEMA_VERSION,
        skip_rule_version: 1,
        allow_unsafe: true,
        operator_pairs: BTreeSet::from([("+".to_owned(), "-".to_owned())]),
        series_id: fp,
    };
    let series_validator = jsonschema::draft202012::new(&series_schema).unwrap();
    assert!(series_validator.is_valid(&serde_json::to_value(&sample_series).unwrap()));

    let sample_config = ProjectConfig::from_toml_reader(
        br#"
schema_version = 1
packages = ["alpha", "beta"]
files = ["crates/alpha/src/lib.rs"]
"#
        .as_slice(),
    )
    .unwrap();
    let config_validator = jsonschema::draft202012::new(&config_schema).unwrap();
    assert!(config_validator.is_valid(&serde_json::to_value(&sample_config).unwrap()));
}

#[test]
fn project_config_package_and_file_scope_defaults_precedence_and_validation() {
    let raw = r#"
schema_version = 1
packages = ["beta", "alpha", "alpha"]
files = ["crates\\beta\\src\\lib.rs", "crates/alpha/src/math.rs", "crates/alpha/src/math.rs"]
"#;
    let file_cfg = ProjectConfig::from_toml_reader(raw.as_bytes()).unwrap();
    assert_eq!(
        file_cfg.packages.as_deref(),
        Some(&["beta".to_owned(), "alpha".to_owned(), "alpha".to_owned()][..])
    );

    let from_file =
        ResolvedRunConfig::resolve(Some(&file_cfg), &CliConfigOverrides::default()).unwrap();
    assert_eq!(
        from_file.packages,
        vec!["alpha".to_owned(), "beta".to_owned()]
    );
    assert_eq!(
        from_file
            .files
            .iter()
            .map(WorkspaceRelPath::as_str)
            .collect::<Vec<_>>(),
        vec!["crates/alpha/src/math.rs", "crates/beta/src/lib.rs"]
    );

    // CLI overrides file defaults and deduplicates/sorts deterministically.
    let cli = CliConfigOverrides {
        packages: Some(vec![
            "gamma".to_owned(),
            "alpha".to_owned(),
            "gamma".to_owned(),
        ]),
        files: Some(vec![
            WorkspaceRelPath::try_from(r"crates\gamma\src\lib.rs").unwrap(),
            WorkspaceRelPath::try_from("crates/alpha/src/lib.rs").unwrap(),
            WorkspaceRelPath::try_from("crates/alpha/src/lib.rs").unwrap(),
        ]),
        ..CliConfigOverrides::default()
    };
    let resolved = ResolvedRunConfig::resolve(Some(&file_cfg), &cli).unwrap();
    assert_eq!(
        resolved.packages,
        vec!["alpha".to_owned(), "gamma".to_owned()]
    );
    assert_eq!(
        resolved
            .files
            .iter()
            .map(WorkspaceRelPath::as_str)
            .collect::<Vec<_>>(),
        vec!["crates/alpha/src/lib.rs", "crates/gamma/src/lib.rs"]
    );

    // Unscoped defaults produce empty canonical vectors.
    let unscoped = ResolvedRunConfig::resolve(None, &CliConfigOverrides::default()).unwrap();
    assert!(unscoped.packages.is_empty());
    assert!(unscoped.files.is_empty());

    // Fail closed on empty arrays and invalid package names in .turtles.toml.
    for bad_toml in [
        "schema_version = 1\npackages = []\n".to_owned(),
        "schema_version = 1\nfiles = []\n".to_owned(),
        "schema_version = 1\npackages = [\"\"]\n".to_owned(),
        "schema_version = 1\npackages = [\"   \"]\n".to_owned(),
        "schema_version = 1\npackages = [\" alpha\"]\n".to_owned(),
        "schema_version = 1\npackages = [\"alpha \"]\n".to_owned(),
        "schema_version = 1\npackages = [\"alpha\\u0000\"]\n".to_owned(),
        format!(
            "schema_version = 1\npackages = [\"{}\"]\n",
            "a".repeat(MAX_PACKAGE_NAME_BYTES + 1)
        ),
    ] {
        assert!(
            matches!(
                ProjectConfig::from_toml_reader(bad_toml.as_bytes()),
                Err(ConfigError::InvalidField { .. })
            ),
            "expected InvalidField for {bad_toml:?}"
        );
    }

    // Fail closed on traversal, absolute, and Windows drive paths in .turtles.toml files.
    for bad_path_toml in [
        "schema_version = 1\nfiles = [\"../escape.rs\"]\n",
        "schema_version = 1\nfiles = [\"/etc/passwd\"]\n",
        "schema_version = 1\nfiles = [\"C:\\\\secret\\\\lib.rs\"]\n",
        "schema_version = 1\nfiles = [\"./src/lib.rs\"]\n",
    ] {
        assert!(
            matches!(
                ProjectConfig::from_toml_reader(bad_path_toml.as_bytes()),
                Err(ConfigError::ParseFailed { .. })
            ),
            "expected ParseFailed for {bad_path_toml:?}"
        );
    }

    // Fail closed on empty or invalid CLI overrides directly via ResolvedRunConfig::resolve.
    assert!(matches!(
        ResolvedRunConfig::resolve(
            None,
            &CliConfigOverrides {
                packages: Some(vec![]),
                ..CliConfigOverrides::default()
            }
        ),
        Err(ConfigError::InvalidField {
            field: "packages",
            ..
        })
    ));
    assert!(matches!(
        ResolvedRunConfig::resolve(
            None,
            &CliConfigOverrides {
                files: Some(vec![]),
                ..CliConfigOverrides::default()
            }
        ),
        Err(ConfigError::InvalidField { field: "files", .. })
    ));
    assert!(validate_package_name("valid-crate_1").is_ok());
    assert!(validate_package_name("").is_err());
    assert!(validate_package_name("  ").is_err());
    assert!(validate_package_name(" lead").is_err());
    assert!(validate_package_name("trail ").is_err());
    assert!(validate_package_name("bad\x1b").is_err());
    assert!(validate_package_name(&"x".repeat(MAX_PACKAGE_NAME_BYTES + 1)).is_err());

    // Minimal v3 RunReport deserializes cleanly when defaulted optional fields are omitted.
    let minimal_v3_report_json = r#"{
        "schema_version": 3,
        "generated_at": "2026-12-04T08:00:00Z",
        "execution_mode": "single_build_schemata",
        "exit_code": 0,
        "baseline": {
            "ready": true,
            "passed": true,
            "tests_total": 1,
            "failed_tests": [],
            "excluded_flaky_tests": [],
            "duration_ms": 10
        },
        "scope": {
            "mode": "single_build_schemata",
            "shard": null,
            "shard_viable_total": null,
            "shard_set_digest": null,
            "packages": ["demo"],
            "diff_scoped": false
        },
        "verdicts": {
            "caught": 0, "missed": 0, "no_coverage": 0,
            "timeout": 0, "unviable": 0, "equivalent": 0, "declined": 0
        },
        "total": 0,
        "score_formula": "caught / viable",
        "mutation_score": null,
        "killed_including_timeout": null,
        "caught_over_tested": null,
        "skips_by_category": {
            "const_context": 0, "array_length": 0, "pattern": 0, "match_guard": 0,
            "unsafe_block": 0, "macro_invocation": 0, "non_switchable_operator": 0
        },
        "excluded_targets": {
            "proc_macro": 0, "custom_build": 0, "test": 0,
            "example": 0, "bench": 0, "inline_test_items": 0
        },
        "score_series_break": null,
        "declined_reason": null,
        "equivalent_ids": []
    }"#;
    let parsed_minimal = RunReport::from_json_reader(minimal_v3_report_json.as_bytes()).unwrap();
    assert!(parsed_minimal.scope.files.is_empty());
    assert!(parsed_minimal.scope.exclude_files.is_empty());
    assert!(parsed_minimal.scope.exclude_re.is_empty());
    assert!(parsed_minimal.scope.test_filters.is_empty());
    assert!(parsed_minimal.scope.exclude_tests.is_empty());
    assert!(parsed_minimal.user_exclusions.is_empty());
    assert_eq!(parsed_minimal.skips_by_category.disjoint_bitflag, 0);
    assert_eq!(parsed_minimal.skips_by_category.inactive_cfg, 0);
    assert_eq!(parsed_minimal.total, 0);
    assert_eq!(parsed_minimal.score_formula, DEFAULT_SCORE_FORMULA);
    assert_eq!(parsed_minimal.mutation_score, None);
    assert_eq!(parsed_minimal.killed_including_timeout, None);
    assert_eq!(parsed_minimal.caught_over_tested, None);
}

#[test]
fn config_and_report_schema_cover_exclusions_preview_and_test_filters() {
    let raw = r#"
schema_version = 1
exclude_files = ["crates\\gen\\**", "src/generated.rs", "src/generated.rs"]
exclude_re = ["^demo::legacy_", "helper$"]
tests = ["math::", "add"]
exclude_tests = ["slow_"]
"#;
    let file_cfg = ProjectConfig::from_toml_reader(raw.as_bytes()).unwrap();
    let from_file =
        ResolvedRunConfig::resolve(Some(&file_cfg), &CliConfigOverrides::default()).unwrap();
    assert_eq!(
        from_file
            .exclude_files
            .iter()
            .map(ExcludeFilePattern::as_str)
            .collect::<Vec<_>>(),
        vec!["crates/gen/**", "src/generated.rs"]
    );
    assert_eq!(
        from_file
            .exclude_re
            .iter()
            .map(ExcludeRegexPattern::as_str)
            .collect::<Vec<_>>(),
        vec!["^demo::legacy_", "helper$"]
    );
    assert_eq!(
        from_file
            .test_filters
            .iter()
            .map(TestFilterPattern::as_str)
            .collect::<Vec<_>>(),
        vec!["add", "math::"]
    );
    assert_eq!(
        from_file
            .exclude_tests
            .iter()
            .map(TestFilterPattern::as_str)
            .collect::<Vec<_>>(),
        vec!["slow_"]
    );

    // CLI overrides .turtles.toml precedence cleanly.
    let cli = CliConfigOverrides {
        exclude_files: Some(vec![ExcludeFilePattern::try_from("src/only.rs").unwrap()]),
        exclude_re: Some(vec![ExcludeRegexPattern::try_from("only_fn").unwrap()]),
        tests: Some(vec![TestFilterPattern::try_from("smoke").unwrap()]),
        exclude_tests: Some(vec![TestFilterPattern::try_from("flaky").unwrap()]),
        ..CliConfigOverrides::default()
    };
    let resolved = ResolvedRunConfig::resolve(Some(&file_cfg), &cli).unwrap();
    assert_eq!(resolved.exclude_files.len(), 1);
    assert_eq!(resolved.exclude_files[0].as_str(), "src/only.rs");
    assert_eq!(resolved.exclude_re[0].as_str(), "only_fn");
    assert_eq!(resolved.test_filters[0].as_str(), "smoke");
    assert_eq!(resolved.exclude_tests[0].as_str(), "flaky");

    // Empty lists and >MAX_EXCLUDE_PATTERNS fail closed.
    for empty_toml in [
        "schema_version = 1\nexclude_files = []\n",
        "schema_version = 1\nexclude_re = []\n",
        "schema_version = 1\ntests = []\n",
        "schema_version = 1\nexclude_tests = []\n",
    ] {
        assert!(matches!(
            ProjectConfig::from_toml_reader(empty_toml.as_bytes()),
            Err(ConfigError::InvalidField { .. })
        ));
    }

    let over_cap: Vec<TestFilterPattern> = (0..=MAX_EXCLUDE_PATTERNS)
        .map(|i| TestFilterPattern::try_from(format!("t_{i}")).unwrap())
        .collect();
    assert!(matches!(
        ResolvedRunConfig::resolve(
            None,
            &CliConfigOverrides {
                tests: Some(over_cap),
                ..CliConfigOverrides::default()
            }
        ),
        Err(ConfigError::InvalidField { field: "tests", .. })
    ));

    // UserExclusionSummary accounting and merge.
    let mut ux = UserExclusionSummary::default();
    assert!(ux.is_empty());
    assert_eq!(ux.total_sites(), 0);
    ux.merge(&UserExclusionSummary {
        files_excluded: 1,
        file_sites_excluded: 3,
        regex_sites_excluded: 2,
    });
    assert!(!ux.is_empty());
    assert_eq!(ux.total_sites(), 5);

    // DryRunPreview round-trip, deny_unknown_fields, depth limit, and invariant validation.
    let fp1 = Fingerprint::try_from("1".repeat(64)).unwrap();
    let fp2 = Fingerprint::try_from("2".repeat(64)).unwrap();
    let preview = DryRunPreview {
        schema_version: REPORT_SCHEMA_VERSION,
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
            exclude_files: resolved.exclude_files.clone(),
            exclude_re: resolved.exclude_re.clone(),
            test_filters: resolved.test_filters.clone(),
            exclude_tests: resolved.exclude_tests.clone(),
            diff_scoped: false,
        },
        in_scope_files: vec![WorkspaceRelPath::try_from("src/lib.rs").unwrap()],
        excluded_files: vec![WorkspaceRelPath::try_from("src/only.rs").unwrap()],
        excluded_sites: vec![PreviewExcludedSite {
            package: "demo".to_owned(),
            file: WorkspaceRelPath::try_from("src/lib.rs").unwrap(),
            line: 10,
            column: 5,
            enclosing_item_path: "only_fn".to_owned(),
            operator: "+".to_owned(),
            replacement: "-".to_owned(),
            fingerprint: fp1.clone(),
            reason: PreviewExclusionReason::ExcludeRe,
        }],
        candidate_mutants: vec![PreviewCandidateMutant {
            package: "demo".to_owned(),
            file: WorkspaceRelPath::try_from("src/lib.rs").unwrap(),
            line: 4,
            column: 9,
            end_line: 4,
            end_column: 14,
            enclosing_item_path: "add".to_owned(),
            operator: "+".to_owned(),
            replacement: "-".to_owned(),
            source_snippet: "a + b".to_owned(),
            fingerprint: fp2,
        }],
        skips_by_category: SkipsByCategory::default(),
        skips_by_file: BTreeMap::new(),
        excluded_targets: ExcludedTargetsSummary::default(),
        user_exclusions: ux,
        would_decline: false,
        declined_reason: None,
    };

    let preview_json = preview.to_json_pretty().unwrap();
    assert_eq!(
        DryRunPreview::from_json_reader(preview_json.as_bytes()).unwrap(),
        preview
    );

    let unknown_preview = preview_json.replacen(
        "\"would_decline\": false",
        "\"would_decline\": false, \"extra\": 1",
        1,
    );
    assert!(matches!(
        DryRunPreview::from_json_reader(unknown_preview.as_bytes()),
        Err(SchemaError::ParseFailed { .. })
    ));

    let deep = format!("{}{}", "[".repeat(140), "]".repeat(140));
    assert!(matches!(
        DryRunPreview::from_json_reader(deep.as_bytes()),
        Err(SchemaError::ParseFailed { .. })
    ));

    let bad_ver_preview = DryRunPreview {
        schema_version: 9,
        ..preview.clone()
    };
    assert!(matches!(
        bad_ver_preview.validate(),
        Err(SchemaError::UnsupportedSchemaVersion {
            artifact: "preview.json",
            found: 9,
            expected: REPORT_SCHEMA_VERSION,
        })
    ));

    let unsorted_in_scope = DryRunPreview {
        in_scope_files: vec![
            WorkspaceRelPath::try_from("src/b.rs").unwrap(),
            WorkspaceRelPath::try_from("src/a.rs").unwrap(),
        ],
        ..preview.clone()
    };
    assert!(matches!(
        unsorted_in_scope.validate(),
        Err(SchemaError::InvariantViolation { .. })
    ));

    let unsorted_excluded_files = DryRunPreview {
        excluded_files: vec![
            WorkspaceRelPath::try_from("src/b.rs").unwrap(),
            WorkspaceRelPath::try_from("src/a.rs").unwrap(),
        ],
        ..preview.clone()
    };
    assert!(matches!(
        unsorted_excluded_files.validate(),
        Err(SchemaError::InvariantViolation { .. })
    ));

    let mut bad_candidate = preview.clone();
    bad_candidate.candidate_mutants[0].line = 0;
    assert!(matches!(
        bad_candidate.validate(),
        Err(SchemaError::InvariantViolation { .. })
    ));

    let mut bad_candidate_end = preview.clone();
    bad_candidate_end.candidate_mutants[0].end_column = 1;
    assert!(matches!(
        bad_candidate_end.validate(),
        Err(SchemaError::InvariantViolation { .. })
    ));

    let mut bad_excluded_site = preview.clone();
    bad_excluded_site.excluded_sites[0].column = 0;
    assert!(matches!(
        bad_excluded_site.validate(),
        Err(SchemaError::InvariantViolation { .. })
    ));

    let bad_declined = DryRunPreview {
        would_decline: true,
        declined_reason: Some("bad\nline".to_owned()),
        ..preview.clone()
    };
    assert!(matches!(
        bad_declined.validate(),
        Err(SchemaError::InvariantViolation { .. })
    ));

    #[cfg(feature = "schema")]
    {
        let cfg_schema = serde_json::to_value(schemars::schema_for!(ProjectConfig)).unwrap();
        let report_schema = serde_json::to_value(schemars::schema_for!(RunReport)).unwrap();
        let preview_schema = serde_json::to_value(schemars::schema_for!(DryRunPreview)).unwrap();

        let cfg_props = cfg_schema["properties"].as_object().unwrap();
        for key in ["exclude_files", "exclude_re", "tests", "exclude_tests"] {
            assert!(
                cfg_props.contains_key(key),
                "ProjectConfig schema missing {key}"
            );
        }
        let report_props = report_schema["properties"].as_object().unwrap();
        assert!(report_props.contains_key("user_exclusions"));
        let report_text = serde_json::to_string(&report_schema).unwrap();
        for key in [
            "exclude_files",
            "exclude_re",
            "test_filters",
            "exclude_tests",
            "files_excluded",
            "file_sites_excluded",
            "regex_sites_excluded",
        ] {
            assert!(report_text.contains(key), "RunReport schema missing {key}");
        }

        let cfg_validator = jsonschema::draft202012::new(&cfg_schema).unwrap();
        assert!(cfg_validator.is_valid(&serde_json::to_value(&file_cfg).unwrap()));
        assert!(!cfg_validator.is_valid(&serde_json::json!({"schema_version": 1, "unknown": 1})));

        let preview_validator = jsonschema::draft202012::new(&preview_schema).unwrap();
        assert!(preview_validator.is_valid(&serde_json::to_value(&preview).unwrap()));
        assert!(!preview_validator.is_valid(&serde_json::json!({"unexpected": true})));

        let sample_report = RunReport {
            schema_version: REPORT_SCHEMA_VERSION,
            generated_at: Rfc3339Utc::try_from("2026-12-06T00:00:00Z").unwrap(),
            execution_mode: ExecutionMode::SingleBuildSchemata,
            exit_code: ExitCode::Success,
            baseline: BaselineSummary {
                ready: true,
                passed: true,
                tests_total: 1,
                failed_tests: vec![],
                excluded_flaky_tests: vec![],
                duration_ms: 5,
            },
            scope: preview.scope.clone(),
            verdicts: VerdictSummary::default(),
            total: 0,
            mutation_score: None,
            score_formula: DEFAULT_SCORE_FORMULA.to_owned(),
            killed_including_timeout: None,
            caught_over_tested: None,
            skips_by_category: SkipsByCategory::default(),
            excluded_targets: ExcludedTargetsSummary::default(),
            user_exclusions: ux,
            score_series_break: None,
            declined_reason: None,
            equivalent_ids: vec![],
        };
        let report_validator = jsonschema::draft202012::new(&report_schema).unwrap();
        assert!(report_validator.is_valid(&serde_json::to_value(&sample_report).unwrap()));
    }
}

#[test]
fn report_v2_computed_totals_mutation_score_and_source_snippet_schema() {
    let ts = Rfc3339Utc::try_from("2026-12-06T01:00:00Z").unwrap();
    let fp = Fingerprint::try_from("f".repeat(64)).unwrap();

    // Zero scorable verdicts (only unviable/equivalent/declined) yields mutation_score = None (JSON null).
    let non_scorable = VerdictSummary {
        caught: 0,
        missed: 0,
        no_coverage: 0,
        timeout: 0,
        unviable: 2,
        equivalent: 1,
        declined: 3,
    };
    assert_eq!(non_scorable.total(), 6);
    assert_eq!(non_scorable.scorable_total(), 0);
    assert_eq!(non_scorable.tested_total(), 0);
    assert_eq!(non_scorable.mutation_score(), None);
    assert_eq!(non_scorable.killed_including_timeout_score(), None);
    assert_eq!(non_scorable.caught_over_tested_score(), None);

    let zero_score_report = RunReport {
        schema_version: REPORT_SCHEMA_VERSION,
        generated_at: ts.clone(),
        execution_mode: ExecutionMode::SingleBuildSchemata,
        exit_code: ExitCode::Declined,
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
            exclude_re: vec![],
            test_filters: vec![],
            exclude_tests: vec![],
            diff_scoped: false,
        },
        verdicts: non_scorable,
        total: non_scorable.total(),
        score_formula: DEFAULT_SCORE_FORMULA.to_owned(),
        mutation_score: non_scorable.mutation_score(),
        killed_including_timeout: non_scorable.killed_including_timeout_score(),
        caught_over_tested: non_scorable.caught_over_tested_score(),
        skips_by_category: SkipsByCategory {
            disjoint_bitflag: 4,
            inactive_cfg: 2,
            ..SkipsByCategory::default()
        },
        excluded_targets: ExcludedTargetsSummary::default(),
        user_exclusions: UserExclusionSummary::default(),
        score_series_break: None,
        declined_reason: Some("limit exceeded".to_owned()),
        equivalent_ids: vec![],
    };
    let zero_json = zero_score_report.to_json_pretty().unwrap();
    assert!(zero_json.contains("\"schema_version\": 3"));
    assert!(zero_json.contains("\"total\": 6"));
    assert!(zero_json.contains("\"score_formula\": \"caught / viable\""));
    assert!(zero_json.contains("\"mutation_score\": null"));
    assert!(zero_json.contains("\"killed_including_timeout\": null"));
    assert!(zero_json.contains("\"caught_over_tested\": null"));
    assert!(zero_json.contains("\"disjoint_bitflag\": 4"));
    assert!(zero_json.contains("\"inactive_cfg\": 2"));
    assert_eq!(
        RunReport::from_json_reader(zero_json.as_bytes()).unwrap(),
        zero_score_report
    );

    // Pure timeout/no_coverage verdicts have scorable > 0 but tested_total == 0 -> caught_over_tested is JSON null.
    let untested_verdicts = VerdictSummary {
        caught: 0,
        missed: 0,
        no_coverage: 1,
        timeout: 1,
        unviable: 0,
        equivalent: 0,
        declined: 0,
    };
    assert_eq!(untested_verdicts.scorable_total(), 2);
    assert_eq!(untested_verdicts.tested_total(), 0);
    assert_eq!(untested_verdicts.mutation_score(), Some(0.0));
    assert_eq!(
        untested_verdicts.killed_including_timeout_score(),
        Some(50.0)
    );
    assert_eq!(untested_verdicts.caught_over_tested_score(), None);
    let untested_report = RunReport {
        exit_code: ExitCode::MissedMutant,
        verdicts: untested_verdicts,
        total: untested_verdicts.total(),
        score_formula: DEFAULT_SCORE_FORMULA.to_owned(),
        mutation_score: untested_verdicts.mutation_score(),
        killed_including_timeout: untested_verdicts.killed_including_timeout_score(),
        caught_over_tested: untested_verdicts.caught_over_tested_score(),
        declined_reason: None,
        ..zero_score_report.clone()
    };
    let untested_json = untested_report.to_json_pretty().unwrap();
    assert!(untested_json.contains("\"mutation_score\": 0.0"));
    assert!(untested_json.contains("\"killed_including_timeout\": 50.0"));
    assert!(untested_json.contains("\"caught_over_tested\": null"));
    assert_eq!(
        RunReport::from_json_reader(untested_json.as_bytes()).unwrap(),
        untested_report
    );

    // Scorable verdicts compute exact finite percentages in 0.0..=100.0.
    let scored_verdicts = VerdictSummary {
        caught: 3,
        missed: 1,
        no_coverage: 1,
        timeout: 1,
        unviable: 2,
        equivalent: 1,
        declined: 0,
    };
    assert_eq!(scored_verdicts.total(), 9);
    assert_eq!(scored_verdicts.scorable_total(), 6);
    assert_eq!(scored_verdicts.tested_total(), 4);
    assert!((scored_verdicts.mutation_score().unwrap() - 50.0).abs() < 1e-12);
    assert!(
        (scored_verdicts.killed_including_timeout_score().unwrap() - (400.0 / 6.0)).abs() < 1e-12
    );
    assert!((scored_verdicts.caught_over_tested_score().unwrap() - 75.0).abs() < 1e-12);

    let scored_report = RunReport {
        exit_code: ExitCode::MissedMutant,
        verdicts: scored_verdicts,
        total: scored_verdicts.total(),
        score_formula: DEFAULT_SCORE_FORMULA.to_owned(),
        mutation_score: scored_verdicts.mutation_score(),
        killed_including_timeout: scored_verdicts.killed_including_timeout_score(),
        caught_over_tested: scored_verdicts.caught_over_tested_score(),
        declined_reason: None,
        ..zero_score_report.clone()
    };
    let scored_json = scored_report.to_json_pretty().unwrap();
    assert!(scored_json.contains("\"total\": 9"));
    assert!(scored_json.contains("\"mutation_score\": 50.0"));
    assert!(scored_json.contains("\"caught_over_tested\": 75.0"));
    assert_eq!(
        RunReport::from_json_reader(scored_json.as_bytes()).unwrap(),
        scored_report
    );

    // Fail closed on v2 schema_version, bad score_formula, mismatched total, and bad companion scores.
    let v2_report = RunReport {
        schema_version: 2,
        ..scored_report.clone()
    };
    assert!(matches!(
        v2_report.validate(),
        Err(SchemaError::UnsupportedSchemaVersion {
            artifact: "report.json",
            found: 2,
            expected: 3,
        })
    ));

    let bad_formula = RunReport {
        score_formula: "caught / total".to_owned(),
        ..scored_report.clone()
    };
    assert!(matches!(
        bad_formula.validate(),
        Err(SchemaError::InvariantViolation { .. })
    ));

    let bad_total = RunReport {
        total: 99,
        ..scored_report.clone()
    };
    assert!(matches!(
        bad_total.validate(),
        Err(SchemaError::InvariantViolation { .. })
    ));

    for bad_score in [
        Some(f64::NAN),
        Some(f64::INFINITY),
        Some(-1.0),
        Some(101.0),
        Some(75.0),
        None,
    ] {
        let bad = RunReport {
            mutation_score: bad_score,
            ..scored_report.clone()
        };
        assert!(
            matches!(bad.validate(), Err(SchemaError::InvariantViolation { .. })),
            "expected failure for mutation_score={bad_score:?}"
        );
    }

    for bad_companion in [
        Some(f64::NAN),
        Some(f64::INFINITY),
        Some(-1.0),
        Some(101.0),
        Some(10.0),
        None,
    ] {
        let bad_kit = RunReport {
            killed_including_timeout: bad_companion,
            ..scored_report.clone()
        };
        assert!(matches!(
            bad_kit.validate(),
            Err(SchemaError::InvariantViolation { .. })
        ));
        let bad_cot = RunReport {
            caught_over_tested: bad_companion,
            ..scored_report.clone()
        };
        assert!(matches!(
            bad_cot.validate(),
            Err(SchemaError::InvariantViolation { .. })
        ));
    }

    let unexpected_score = RunReport {
        mutation_score: Some(0.0),
        ..zero_score_report.clone()
    };
    assert!(matches!(
        unexpected_score.validate(),
        Err(SchemaError::InvariantViolation { .. })
    ));
    let unexpected_kit = RunReport {
        killed_including_timeout: Some(0.0),
        ..zero_score_report.clone()
    };
    assert!(matches!(
        unexpected_kit.validate(),
        Err(SchemaError::InvariantViolation { .. })
    ));
    let unexpected_cot = RunReport {
        caught_over_tested: Some(0.0),
        ..untested_report
    };
    assert!(matches!(
        unexpected_cot.validate(),
        Err(SchemaError::InvariantViolation { .. })
    ));

    // OutcomeRecord source_snippet validation: valid single-line UTF-8 passes; empty, multiline,
    // control chars, and >MAX_SOURCE_SNIPPET_BYTES fail closed.
    let valid_outcome = OutcomeRecord {
        schema_version: OUTCOME_SCHEMA_VERSION,
        mutant_id: Some(MutantId::try_from(1).unwrap()),
        fingerprint: fp,
        cache_key: None,
        file: WorkspaceRelPath::try_from("src/lib.rs").unwrap(),
        line: 4,
        column: Some(12),
        end_line: Some(4),
        end_column: Some(13),
        operator: "|".to_owned(),
        replacement: "&".to_owned(),
        verdict: Verdict::Caught,
        duration_ms: 5,
        killing_test: Some(CanonicalTestKey::try_from("demo::tests::bitmask").unwrap()),
        reaching_tests: vec![CanonicalTestKey::try_from("demo::tests::bitmask").unwrap()],
        cached: false,
        status_reason: None,
        source_snippet: Some("let mask = FLAG_A | FLAG_B;".to_owned()),
        enclosing_item_path: Some("compute_mask".to_owned()),
    };
    let outcome_line = valid_outcome.to_json_line().unwrap();
    assert_eq!(
        OutcomeRecord::from_json_line(outcome_line.as_bytes()).unwrap(),
        valid_outcome
    );

    for bad_snippet in [
        "".to_owned(),
        "   ".to_owned(),
        "line1\nline2".to_owned(),
        "line1\rline2".to_owned(),
        "ansi\x1b[31mred".to_owned(),
        "del\x7fchar".to_owned(),
        "c1\u{0085}char".to_owned(),
        "x".repeat(MAX_SOURCE_SNIPPET_BYTES + 1),
    ] {
        let bad = OutcomeRecord {
            source_snippet: Some(bad_snippet.clone()),
            ..valid_outcome.clone()
        };
        assert!(
            matches!(bad.validate(), Err(SchemaError::InvariantViolation { .. })),
            "expected failure for source_snippet={bad_snippet:?}"
        );
    }

    #[cfg(feature = "schema")]
    {
        let report_schema = serde_json::to_value(schemars::schema_for!(RunReport)).unwrap();
        let outcome_schema = serde_json::to_value(schemars::schema_for!(OutcomeRecord)).unwrap();

        let report_validator = jsonschema::draft202012::new(&report_schema).unwrap();
        assert!(report_validator.is_valid(&serde_json::to_value(&zero_score_report).unwrap()));
        assert!(report_validator.is_valid(&serde_json::to_value(&scored_report).unwrap()));
        assert!(!report_validator.is_valid(&serde_json::json!({
            "schema_version": 2,
            "total": "wrong-type"
        })));

        let outcome_validator = jsonschema::draft202012::new(&outcome_schema).unwrap();
        assert!(outcome_validator.is_valid(&serde_json::to_value(&valid_outcome).unwrap()));
        let null_snippet_outcome = OutcomeRecord {
            source_snippet: None,
            ..valid_outcome
        };
        assert!(outcome_validator.is_valid(&serde_json::to_value(&null_snippet_outcome).unwrap()));
        assert!(!outcome_validator.is_valid(&serde_json::json!({
            "schema_version": 2,
            "source_snippet": 123
        })));
    }
}

#[test]
fn preview_source_snippet_and_outcome_enclosing_item_path_schema_symmetry() {
    let fp = Fingerprint::try_from("d".repeat(64)).unwrap();

    let preview = DryRunPreview {
        schema_version: REPORT_SCHEMA_VERSION,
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
            exclude_re: vec![],
            test_filters: vec![],
            exclude_tests: vec![],
            diff_scoped: false,
        },
        in_scope_files: vec![WorkspaceRelPath::try_from("src/lib.rs").unwrap()],
        excluded_files: vec![],
        excluded_sites: vec![],
        candidate_mutants: vec![PreviewCandidateMutant {
            package: "demo".to_owned(),
            file: WorkspaceRelPath::try_from("src/lib.rs").unwrap(),
            line: 4,
            column: 9,
            end_line: 4,
            end_column: 14,
            enclosing_item_path: "math::Calculator::add".to_owned(),
            operator: "+".to_owned(),
            replacement: "-".to_owned(),
            source_snippet: "a + b".to_owned(),
            fingerprint: fp.clone(),
        }],
        skips_by_category: SkipsByCategory::default(),
        skips_by_file: BTreeMap::new(),
        excluded_targets: ExcludedTargetsSummary::default(),
        user_exclusions: UserExclusionSummary::default(),
        would_decline: false,
        declined_reason: None,
    };
    let preview_json = preview.to_json_pretty().unwrap();
    assert!(preview_json.contains("\"source_snippet\": \"a + b\""));
    assert_eq!(
        DryRunPreview::from_json_reader(preview_json.as_bytes()).unwrap(),
        preview
    );

    // Invalid source_snippet or enclosing_item_path on PreviewCandidateMutant fails closed.
    for bad_snippet in [
        "".to_owned(),
        "   ".to_owned(),
        "a\nb".to_owned(),
        "bad\x1b[31m".to_owned(),
        "x".repeat(MAX_SOURCE_SNIPPET_BYTES + 1),
    ] {
        let mut bad = preview.clone();
        bad.candidate_mutants[0].source_snippet = bad_snippet;
        assert!(matches!(
            bad.validate(),
            Err(SchemaError::InvariantViolation { .. })
        ));
    }
    for bad_item_path in [
        "".to_owned(),
        "   ".to_owned(),
        "a::b\nc".to_owned(),
        "bad\x1b[31m".to_owned(),
        "p".repeat(MAX_ENCLOSING_ITEM_PATH_BYTES + 1),
    ] {
        let mut bad = preview.clone();
        bad.candidate_mutants[0].enclosing_item_path = bad_item_path;
        assert!(matches!(
            bad.validate(),
            Err(SchemaError::InvariantViolation { .. })
        ));
    }

    let outcome = OutcomeRecord {
        schema_version: OUTCOME_SCHEMA_VERSION,
        mutant_id: Some(MutantId::try_from(1).unwrap()),
        fingerprint: fp,
        cache_key: None,
        file: WorkspaceRelPath::try_from("src/lib.rs").unwrap(),
        line: 4,
        column: Some(9),
        end_line: Some(4),
        end_column: Some(14),
        operator: "+".to_owned(),
        replacement: "-".to_owned(),
        verdict: Verdict::Caught,
        duration_ms: 8,
        killing_test: Some(CanonicalTestKey::try_from("demo::tests::adds").unwrap()),
        reaching_tests: vec![CanonicalTestKey::try_from("demo::tests::adds").unwrap()],
        cached: false,
        status_reason: None,
        source_snippet: Some("a + b".to_owned()),
        enclosing_item_path: Some("math::Calculator::add".to_owned()),
    };
    let line = outcome.to_json_line().unwrap();
    assert!(line.contains("\"enclosing_item_path\":\"math::Calculator::add\""));
    assert_eq!(
        OutcomeRecord::from_json_line(line.as_bytes()).unwrap(),
        outcome
    );

    for bad_item_path in [
        "".to_owned(),
        "   ".to_owned(),
        "mod::fn\nnext".to_owned(),
        "mod::fn\rnext".to_owned(),
        "mod::\x1b[31mfn".to_owned(),
        "mod::\x7ffn".to_owned(),
        "mod::\u{0085}fn".to_owned(),
        "q".repeat(MAX_ENCLOSING_ITEM_PATH_BYTES + 1),
    ] {
        let bad = OutcomeRecord {
            enclosing_item_path: Some(bad_item_path),
            ..outcome.clone()
        };
        assert!(matches!(
            bad.validate(),
            Err(SchemaError::InvariantViolation { .. })
        ));
    }

    // Lock file confinement also enforces 0600 on Unix.
    let lock_ws = tempfile::tempdir().unwrap();
    let lock_rel = WorkspaceRelPath::try_from(".turtles/cache/key-basis.lock").unwrap();
    let lock_handle = open_confined_lock_file(lock_ws.path(), &lock_rel).unwrap();
    drop(lock_handle);
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = fs::symlink_metadata(lock_ws.path().join(".turtles/cache/key-basis.lock"))
            .unwrap()
            .permissions()
            .mode()
            & 0o7777;
        assert_eq!(mode, 0o600);
    }

    #[cfg(feature = "schema")]
    {
        let preview_schema = serde_json::to_value(schemars::schema_for!(DryRunPreview)).unwrap();
        let preview_validator = jsonschema::draft202012::new(&preview_schema).unwrap();
        assert!(preview_validator.is_valid(&serde_json::to_value(&preview).unwrap()));
        let mut missing_snippet = serde_json::to_value(&preview).unwrap();
        missing_snippet["candidate_mutants"][0]
            .as_object_mut()
            .unwrap()
            .remove("source_snippet");
        assert!(
            !preview_validator.is_valid(&missing_snippet),
            "PreviewCandidateMutant schema must require source_snippet"
        );

        let outcome_schema = serde_json::to_value(schemars::schema_for!(OutcomeRecord)).unwrap();
        let outcome_validator = jsonschema::draft202012::new(&outcome_schema).unwrap();
        assert!(outcome_validator.is_valid(&serde_json::to_value(&outcome).unwrap()));
        let null_item_path = OutcomeRecord {
            enclosing_item_path: None,
            ..outcome
        };
        assert!(outcome_validator.is_valid(&serde_json::to_value(&null_item_path).unwrap()));
        assert!(!outcome_validator.is_valid(&serde_json::json!({
            "schema_version": 2,
            "enclosing_item_path": 42
        })));
    }
}

#[test]
fn feature_config_validation_precedence_and_run_scope_schema() {
    for valid in [
        "alpha",
        "feat_1",
        "v2.0+extra-1",
        "pkg/feat",
        "pkg-a_1?/feat.v2+1",
        "0_num",
    ] {
        assert!(
            validate_feature_name(valid).is_ok(),
            "expected valid feature name: {valid}"
        );
    }

    let max_len = "a".repeat(MAX_FEATURE_NAME_BYTES);
    assert!(validate_feature_name(&max_len).is_ok());

    let over_len = "a".repeat(MAX_FEATURE_NAME_BYTES + 1);
    for invalid in [
        "",
        " ",
        " alpha",
        "alpha ",
        "-flag",
        "--all-features",
        "+plus",
        ".dot",
        "/leading",
        "?q",
        "dep:serde",
        "pkg/",
        "/feat",
        "pkg/a/b",
        "pkg??/feat",
        "pkg.bad/feat",
        "bad\x1b[31m",
        "bad\nline",
        "non_ascii_é",
        &over_len,
    ] {
        assert!(
            matches!(
                validate_feature_name(invalid),
                Err(ConfigError::InvalidField {
                    field: "features",
                    ..
                })
            ),
            "expected invalid feature name: {invalid:?}"
        );
    }

    assert_eq!(
        parse_feature_list_arg("b,a,pkg?/feat").unwrap(),
        vec!["b".to_owned(), "a".to_owned(), "pkg?/feat".to_owned()]
    );
    for bad_arg in ["", ",a", "a,", "a,,b", "a, b", "a,-bad", "dep:foo"] {
        assert!(
            matches!(
                parse_feature_list_arg(bad_arg),
                Err(ConfigError::InvalidField {
                    field: "features",
                    ..
                })
            ),
            "expected parse_feature_list_arg failure for {bad_arg:?}"
        );
    }

    assert!(matches!(
        validate_feature_list(&[]),
        Err(ConfigError::InvalidField {
            field: "features",
            ..
        })
    ));
    let over_cap: Vec<String> = (0..=MAX_CARGO_FEATURES).map(|i| format!("f{i}")).collect();
    assert!(matches!(
        validate_feature_list(&over_cap),
        Err(ConfigError::InvalidField {
            field: "features",
            ..
        })
    ));
    let over_cap_csv = over_cap.join(",");
    assert!(matches!(
        parse_feature_list_arg(&over_cap_csv),
        Err(ConfigError::InvalidField {
            field: "features",
            ..
        })
    ));

    // .turtles.toml validation: unknown field and empty features = [] fail closed.
    assert!(matches!(
        ProjectConfig::from_toml_reader(
            b"schema_version = 1\nfeatures = [\"a\"]\nextra_feat_key = true\n" as &[u8]
        ),
        Err(ConfigError::ParseFailed { .. })
    ));
    assert!(matches!(
        ProjectConfig::from_toml_reader(b"schema_version = 1\nfeatures = []\n" as &[u8]),
        Err(ConfigError::InvalidField {
            field: "features",
            ..
        })
    ));

    let cfg_with_feats = ProjectConfig::from_toml_reader(
        b"schema_version = 1\nfeatures = [\"beta\", \"alpha\", \"alpha\"]\nno_default_features = true\n"
            as &[u8],
    )
    .unwrap();
    let from_file =
        ResolvedRunConfig::resolve(Some(&cfg_with_feats), &CliConfigOverrides::default()).unwrap();
    assert_eq!(from_file.features, vec!["alpha", "beta"]);
    assert!(!from_file.all_features);
    assert!(from_file.no_default_features);

    // CLI --all-features supersedes config features and config no_default_features.
    let cli_all = ResolvedRunConfig::resolve(
        Some(&cfg_with_feats),
        &CliConfigOverrides {
            all_features: Some(true),
            ..CliConfigOverrides::default()
        },
    )
    .unwrap();
    assert!(cli_all.all_features);
    assert!(cli_all.features.is_empty());
    assert!(!cli_all.no_default_features);

    // CLI --all-features combined with explicit CLI --features / --no-default-features keeps CLI values.
    let cli_all_plus = ResolvedRunConfig::resolve(
        Some(&cfg_with_feats),
        &CliConfigOverrides {
            features: Some(vec!["gamma".to_owned(), "delta".to_owned()]),
            all_features: Some(true),
            no_default_features: Some(true),
            ..CliConfigOverrides::default()
        },
    )
    .unwrap();
    assert!(cli_all_plus.all_features);
    assert_eq!(cli_all_plus.features, vec!["delta", "gamma"]);
    assert!(cli_all_plus.no_default_features);

    // CLI --features supersedes config all_features and config features, preserving config no_default_features.
    let cfg_all = ProjectConfig::from_toml_reader(
        b"schema_version = 1\nall_features = true\nno_default_features = true\nfeatures = [\"old\"]\n"
            as &[u8],
    )
    .unwrap();
    let cli_feats_over_all = ResolvedRunConfig::resolve(
        Some(&cfg_all),
        &CliConfigOverrides {
            features: Some(vec!["z".to_owned(), "a".to_owned(), "a".to_owned()]),
            ..CliConfigOverrides::default()
        },
    )
    .unwrap();
    assert!(!cli_feats_over_all.all_features);
    assert_eq!(cli_feats_over_all.features, vec!["a", "z"]);
    assert!(cli_feats_over_all.no_default_features);

    // CLI --no-default-features supersedes config all_features=true (and drops config features under all_features=true).
    let cli_no_def_over_all = ResolvedRunConfig::resolve(
        Some(&cfg_all),
        &CliConfigOverrides {
            no_default_features: Some(true),
            ..CliConfigOverrides::default()
        },
    )
    .unwrap();
    assert!(!cli_no_def_over_all.all_features);
    assert!(cli_no_def_over_all.no_default_features);
    assert!(cli_no_def_over_all.features.is_empty());

    // CLI --no-default-features preserves config features when config all_features was not true.
    let cfg_feats_default = ProjectConfig::from_toml_reader(
        b"schema_version = 1\nfeatures = [\"b\", \"a\"]\n" as &[u8],
    )
    .unwrap();
    let cli_no_def_keeps_feats = ResolvedRunConfig::resolve(
        Some(&cfg_feats_default),
        &CliConfigOverrides {
            no_default_features: Some(true),
            ..CliConfigOverrides::default()
        },
    )
    .unwrap();
    assert!(!cli_no_def_keeps_feats.all_features);
    assert!(cli_no_def_keeps_feats.no_default_features);
    assert_eq!(cli_no_def_keeps_feats.features, vec!["a", "b"]);

    // RunScope validation inside RunReport and DryRunPreview.
    let ts = Rfc3339Utc::try_from("2026-12-07T00:00:00Z").unwrap();
    let scope = RunScope {
        mode: ExecutionMode::SingleBuildSchemata,
        shard: None,
        shard_viable_total: None,
        shard_set_digest: None,
        packages: vec!["demo".to_owned()],
        test_packages: vec![],
        test_workspace: false,
        features: vec!["alpha".to_owned(), "beta".to_owned()],
        all_features: false,
        no_default_features: true,
        files: vec![],
        exclude_files: vec![],
        exclude_re: vec![],
        test_filters: vec![],
        exclude_tests: vec![],
        diff_scoped: false,
    };
    let report = RunReport {
        schema_version: REPORT_SCHEMA_VERSION,
        generated_at: ts,
        execution_mode: ExecutionMode::SingleBuildSchemata,
        exit_code: ExitCode::Success,
        baseline: BaselineSummary {
            ready: true,
            passed: true,
            tests_total: 1,
            failed_tests: vec![],
            excluded_flaky_tests: vec![],
            duration_ms: 5,
        },
        scope: scope.clone(),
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
    };
    let report_json = report.to_json_pretty().unwrap();
    assert_eq!(
        RunReport::from_json_reader(report_json.as_bytes()).unwrap(),
        report
    );

    let preview = DryRunPreview {
        schema_version: REPORT_SCHEMA_VERSION,
        scope: scope.clone(),
        in_scope_files: vec![],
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
    let preview_json = preview.to_json_pretty().unwrap();
    assert_eq!(
        DryRunPreview::from_json_reader(preview_json.as_bytes()).unwrap(),
        preview
    );

    for bad_features in [
        vec!["b".to_owned(), "a".to_owned()],
        vec!["a".to_owned(), "a".to_owned()],
        vec!["-bad".to_owned()],
        over_cap,
    ] {
        let mut bad_report = report.clone();
        bad_report.scope.features = bad_features.clone();
        assert!(matches!(
            bad_report.validate(),
            Err(SchemaError::InvariantViolation { .. })
        ));
        let mut bad_preview = preview.clone();
        bad_preview.scope.features = bad_features;
        assert!(matches!(
            bad_preview.validate(),
            Err(SchemaError::InvariantViolation { .. })
        ));
    }

    #[cfg(feature = "schema")]
    {
        let cfg_schema = serde_json::to_value(schemars::schema_for!(ProjectConfig)).unwrap();
        let report_schema = serde_json::to_value(schemars::schema_for!(RunReport)).unwrap();
        let preview_schema = serde_json::to_value(schemars::schema_for!(DryRunPreview)).unwrap();

        let cfg_props = cfg_schema["properties"].as_object().unwrap();
        for key in ["features", "all_features", "no_default_features"] {
            assert!(
                cfg_props.contains_key(key),
                "ProjectConfig schema missing {key}"
            );
        }
        let cfg_validator = jsonschema::draft202012::new(&cfg_schema).unwrap();
        assert!(cfg_validator.is_valid(&serde_json::to_value(&cfg_with_feats).unwrap()));
        assert!(!cfg_validator.is_valid(&serde_json::json!({
            "schema_version": 1,
            "features": "not-an-array"
        })));

        let report_validator = jsonschema::draft202012::new(&report_schema).unwrap();
        assert!(report_validator.is_valid(&serde_json::to_value(&report).unwrap()));

        let preview_validator = jsonschema::draft202012::new(&preview_schema).unwrap();
        assert!(preview_validator.is_valid(&serde_json::to_value(&preview).unwrap()));
    }
}

#[test]
fn test_scope_config_report_and_bounded_preview_schema() {
    // Valid test package names and list validation.
    for valid in ["consumer", "core-lib", "_internal_1", "pkg0-a_b"] {
        assert!(
            validate_test_package_name(valid).is_ok(),
            "expected valid test package name: {valid}"
        );
    }

    let oversized = "a".repeat(MAX_PACKAGE_NAME_BYTES + 1);
    for invalid in [
        "",
        "   ",
        " lead",
        "trail ",
        "-p",
        "--all-features",
        "pkg/sub",
        "pkg:1.0",
        "pkg\x1b[31m",
        "pkg\nnewline",
        "café",
        oversized.as_str(),
    ] {
        assert!(
            matches!(
                validate_test_package_name(invalid),
                Err(ConfigError::InvalidField {
                    field: "test_packages",
                    ..
                })
            ),
            "expected InvalidField for {invalid:?}"
        );
    }

    assert!(matches!(
        validate_test_package_list(&[]),
        Err(ConfigError::InvalidField {
            field: "test_packages",
            ..
        })
    ));
    let over_cap: Vec<String> = (0..=MAX_TEST_PACKAGES)
        .map(|i| format!("pkg_{i:04}"))
        .collect();
    assert!(matches!(
        validate_test_package_list(&over_cap),
        Err(ConfigError::InvalidField {
            field: "test_packages",
            ..
        })
    ));

    // .turtles.toml validation: conflict, empty, invalid names, and unknown fields fail closed.
    assert!(matches!(
        ProjectConfig::from_toml_reader(
            b"schema_version = 1\ntest_workspace = true\ntest_packages = [\"consumer\"]\n"
                as &[u8]
        ),
        Err(ConfigError::InvalidField {
            field: "test_workspace",
            ..
        })
    ));
    assert!(matches!(
        ProjectConfig::from_toml_reader(b"schema_version = 1\ntest_packages = []\n" as &[u8]),
        Err(ConfigError::InvalidField {
            field: "test_packages",
            ..
        })
    ));
    assert!(matches!(
        ProjectConfig::from_toml_reader(
            b"schema_version = 1\ntest_packages = [\"--all-features\"]\n" as &[u8]
        ),
        Err(ConfigError::InvalidField {
            field: "test_packages",
            ..
        })
    ));
    assert!(matches!(
        ProjectConfig::from_toml_reader(
            b"schema_version = 1\ntest_workspace = true\nunknown_scope_key = 1\n" as &[u8]
        ),
        Err(ConfigError::ParseFailed { .. })
    ));

    // CLI-over-config precedence and CLI conflict rejection.
    let cfg_test_pkgs = ProjectConfig::from_toml_reader(
        b"schema_version = 1\ntest_packages = [\"zeta\", \"alpha\", \"alpha\"]\n" as &[u8],
    )
    .unwrap();
    let from_cfg_pkgs =
        ResolvedRunConfig::resolve(Some(&cfg_test_pkgs), &CliConfigOverrides::default()).unwrap();
    assert_eq!(from_cfg_pkgs.test_packages, vec!["alpha", "zeta"]);
    assert!(!from_cfg_pkgs.test_workspace);

    // CLI --test-workspace overrides config test_packages.
    let cli_ws_over_pkgs = ResolvedRunConfig::resolve(
        Some(&cfg_test_pkgs),
        &CliConfigOverrides {
            test_workspace: Some(true),
            ..CliConfigOverrides::default()
        },
    )
    .unwrap();
    assert!(cli_ws_over_pkgs.test_workspace);
    assert!(cli_ws_over_pkgs.test_packages.is_empty());

    // CLI --test-package overrides config test_workspace = true.
    let cfg_test_ws =
        ProjectConfig::from_toml_reader(b"schema_version = 1\ntest_workspace = true\n" as &[u8])
            .unwrap();
    let from_cfg_ws =
        ResolvedRunConfig::resolve(Some(&cfg_test_ws), &CliConfigOverrides::default()).unwrap();
    assert!(from_cfg_ws.test_workspace);
    assert!(from_cfg_ws.test_packages.is_empty());

    let cli_pkgs_over_ws = ResolvedRunConfig::resolve(
        Some(&cfg_test_ws),
        &CliConfigOverrides {
            test_packages: Some(vec![
                "consumer".to_owned(),
                "bridge".to_owned(),
                "consumer".to_owned(),
            ]),
            ..CliConfigOverrides::default()
        },
    )
    .unwrap();
    assert!(!cli_pkgs_over_ws.test_workspace);
    assert_eq!(cli_pkgs_over_ws.test_packages, vec!["bridge", "consumer"]);

    // Explicit CLI test_workspace = Some(false) disables config test_workspace.
    let cli_ws_false = ResolvedRunConfig::resolve(
        Some(&cfg_test_ws),
        &CliConfigOverrides {
            test_workspace: Some(false),
            ..CliConfigOverrides::default()
        },
    )
    .unwrap();
    assert!(!cli_ws_false.test_workspace);
    assert!(cli_ws_false.test_packages.is_empty());

    // CLI conflict between test_workspace = true and test_packages fails closed.
    assert!(matches!(
        ResolvedRunConfig::resolve(
            None,
            &CliConfigOverrides {
                test_workspace: Some(true),
                test_packages: Some(vec!["consumer".to_owned()]),
                ..CliConfigOverrides::default()
            }
        ),
        Err(ConfigError::InvalidField {
            field: "test_workspace",
            ..
        })
    ));

    // RunReport and DryRunPreview validation for scope.test_packages, scope.test_workspace, and skips_by_file.
    let ts = Rfc3339Utc::try_from("2026-12-07T08:00:00Z").unwrap();
    let file_a = WorkspaceRelPath::try_from("crates/core/src/lib.rs").unwrap();
    let file_b = WorkspaceRelPath::try_from("crates/core/src/util.rs").unwrap();
    let scope = RunScope {
        mode: ExecutionMode::SingleBuildSchemata,
        shard: None,
        shard_viable_total: None,
        shard_set_digest: None,
        packages: vec!["core".to_owned()],
        test_packages: vec!["consumer".to_owned(), "integration".to_owned()],
        test_workspace: false,
        features: vec![],
        all_features: false,
        no_default_features: false,
        files: vec![],
        exclude_files: vec![],
        exclude_re: vec![],
        test_filters: vec![],
        exclude_tests: vec![],
        diff_scoped: true,
    };
    let report = RunReport {
        schema_version: REPORT_SCHEMA_VERSION,
        generated_at: ts,
        execution_mode: ExecutionMode::SingleBuildSchemata,
        exit_code: ExitCode::Success,
        baseline: BaselineSummary {
            ready: true,
            passed: true,
            tests_total: 2,
            failed_tests: vec![],
            excluded_flaky_tests: vec![],
            duration_ms: 12,
        },
        scope: scope.clone(),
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
    };
    let report_json = report.to_json_pretty().unwrap();
    assert_eq!(
        RunReport::from_json_reader(report_json.as_bytes()).unwrap(),
        report
    );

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
        scope: scope.clone(),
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
    let preview_json = preview.to_json_pretty().unwrap();
    assert_eq!(
        DryRunPreview::from_json_reader(preview_json.as_bytes()).unwrap(),
        preview
    );

    // Invalid RunScope test_packages / test_workspace combinations fail closed in both RunReport and DryRunPreview.
    let mut conflict_report = report.clone();
    conflict_report.scope.test_workspace = true;
    assert!(matches!(
        conflict_report.validate(),
        Err(SchemaError::InvariantViolation { .. })
    ));
    let mut conflict_preview = preview.clone();
    conflict_preview.scope.test_workspace = true;
    assert!(matches!(
        conflict_preview.validate(),
        Err(SchemaError::InvariantViolation { .. })
    ));

    for bad_test_pkgs in [
        vec!["z".to_owned(), "a".to_owned()],
        vec!["a".to_owned(), "a".to_owned()],
        vec!["-flag".to_owned()],
        over_cap,
    ] {
        let mut bad_report = report.clone();
        bad_report.scope.test_packages = bad_test_pkgs.clone();
        assert!(matches!(
            bad_report.validate(),
            Err(SchemaError::InvariantViolation { .. })
        ));
        let mut bad_preview = preview.clone();
        bad_preview.scope.test_packages = bad_test_pkgs;
        assert!(matches!(
            bad_preview.validate(),
            Err(SchemaError::InvariantViolation { .. })
        ));
    }

    // DryRunPreview skips_by_file invariants: key must be in in_scope_files, non-empty, and sum == skips_by_category.
    let mut outside_key_preview = preview.clone();
    outside_key_preview.skips_by_file.insert(
        WorkspaceRelPath::try_from("crates/other/src/lib.rs").unwrap(),
        skips_a,
    );
    assert!(matches!(
        outside_key_preview.validate(),
        Err(SchemaError::InvariantViolation { .. })
    ));

    let mut empty_entry_preview = preview.clone();
    empty_entry_preview
        .skips_by_file
        .insert(file_a.clone(), SkipsByCategory::default());
    assert!(matches!(
        empty_entry_preview.validate(),
        Err(SchemaError::InvariantViolation { .. })
    ));

    let mut sum_mismatch_preview = preview.clone();
    sum_mismatch_preview.skips_by_category.unsafe_block += 1;
    assert!(matches!(
        sum_mismatch_preview.validate(),
        Err(SchemaError::InvariantViolation { .. })
    ));

    // Bounded DryRunPreview JSON enforcement: 4 MiB byte cap (reader + writer) and 128-level nesting depth.
    assert_eq!(MAX_PREVIEW_JSON_BYTES, 4 * 1024 * 1024);
    let oversized_preview_bytes = vec![b' '; MAX_PREVIEW_JSON_BYTES + 1];
    assert!(matches!(
        DryRunPreview::from_json_reader(oversized_preview_bytes.as_slice()),
        Err(SchemaError::InputTooLarge {
            limit_bytes
        }) if limit_bytes == MAX_PREVIEW_JSON_BYTES
    ));

    let deep_preview = format!(
        "{}{}",
        "[".repeat(MAX_JSON_NESTING_DEPTH + 1),
        "]".repeat(MAX_JSON_NESTING_DEPTH + 1)
    );
    assert!(matches!(
        DryRunPreview::from_json_reader(deep_preview.as_bytes()),
        Err(SchemaError::ParseFailed { .. })
    ));

    let fp = Fingerprint::try_from("a".repeat(64)).unwrap();
    let mut huge_preview = preview.clone();
    huge_preview.candidate_mutants = (0..12_000)
        .map(|idx| PreviewCandidateMutant {
            package: "core".to_owned(),
            file: file_a.clone(),
            line: idx + 1,
            column: 1,
            end_line: idx + 1,
            end_column: 8,
            enclosing_item_path: format!("module_alpha::sub_module::fn_{idx:05}"),
            operator: "+".to_owned(),
            replacement: "-".to_owned(),
            source_snippet: "a + b + c + d + e + f + g + h + i + j".to_owned(),
            fingerprint: fp.clone(),
        })
        .collect();
    assert!(matches!(
        huge_preview.to_json_pretty(),
        Err(SchemaError::InputTooLarge {
            limit_bytes
        }) if limit_bytes == MAX_PREVIEW_JSON_BYTES
    ));

    #[cfg(feature = "schema")]
    {
        let cfg_schema = serde_json::to_value(schemars::schema_for!(ProjectConfig)).unwrap();
        let report_schema = serde_json::to_value(schemars::schema_for!(RunReport)).unwrap();
        let preview_schema = serde_json::to_value(schemars::schema_for!(DryRunPreview)).unwrap();

        let cfg_props = cfg_schema["properties"].as_object().unwrap();
        assert!(cfg_props.contains_key("test_packages"));
        assert!(cfg_props.contains_key("test_workspace"));

        let preview_props = preview_schema["properties"].as_object().unwrap();
        assert!(preview_props.contains_key("skips_by_file"));

        let cfg_validator = jsonschema::draft202012::new(&cfg_schema).unwrap();
        assert!(cfg_validator.is_valid(&serde_json::to_value(&cfg_test_pkgs).unwrap()));
        assert!(cfg_validator.is_valid(&serde_json::to_value(&cfg_test_ws).unwrap()));

        let report_validator = jsonschema::draft202012::new(&report_schema).unwrap();
        assert!(report_validator.is_valid(&serde_json::to_value(&report).unwrap()));

        let preview_validator = jsonschema::draft202012::new(&preview_schema).unwrap();
        assert!(preview_validator.is_valid(&serde_json::to_value(&preview).unwrap()));
    }
}

#[test]
fn project_config_locked_parses_resolves_precedence_and_rejects_unknown_fields() {
    // Default resolves to false when omitted from both file config and CLI.
    let minimal = ProjectConfig::from_toml_reader("schema_version = 1\n".as_bytes()).unwrap();
    assert_eq!(minimal.locked, None);
    let resolved_default =
        ResolvedRunConfig::resolve(Some(&minimal), &CliConfigOverrides::default()).unwrap();
    assert!(!resolved_default.locked);

    // File config `locked = true` enables locked mode.
    let cfg_locked =
        ProjectConfig::from_toml_reader("schema_version = 1\nlocked = true\n".as_bytes()).unwrap();
    assert_eq!(cfg_locked.locked, Some(true));
    let resolved_file =
        ResolvedRunConfig::resolve(Some(&cfg_locked), &CliConfigOverrides::default()).unwrap();
    assert!(resolved_file.locked);

    // CLI override takes precedence over file config (`CLI > config > false`).
    let cfg_unlocked =
        ProjectConfig::from_toml_reader("schema_version = 1\nlocked = false\n".as_bytes()).unwrap();
    let resolved_cli_true = ResolvedRunConfig::resolve(
        Some(&cfg_unlocked),
        &CliConfigOverrides {
            locked: Some(true),
            ..CliConfigOverrides::default()
        },
    )
    .unwrap();
    assert!(resolved_cli_true.locked);

    let resolved_cli_false = ResolvedRunConfig::resolve(
        Some(&cfg_locked),
        &CliConfigOverrides {
            locked: Some(false),
            ..CliConfigOverrides::default()
        },
    )
    .unwrap();
    assert!(!resolved_cli_false.locked);

    // Unknown fields remain strictly rejected (`#[serde(deny_unknown_fields)]`).
    let err = ProjectConfig::from_toml_reader(
        "schema_version = 1\nlocked = true\nunknown_lock_flag = true\n".as_bytes(),
    )
    .unwrap_err();
    assert!(matches!(err, ConfigError::ParseFailed { .. }));

    #[cfg(feature = "schema")]
    {
        let cfg_schema = serde_json::to_value(schemars::schema_for!(ProjectConfig)).unwrap();
        let cfg_props = cfg_schema["properties"].as_object().unwrap();
        assert!(cfg_props.contains_key("locked"));
        let validator = jsonschema::draft202012::new(&cfg_schema).unwrap();
        assert!(validator.is_valid(&serde_json::to_value(&cfg_locked).unwrap()));
    }
}
