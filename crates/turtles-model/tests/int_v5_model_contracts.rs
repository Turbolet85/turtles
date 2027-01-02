//! Integration tests for `turtles` 0.5.0 model contracts, schema versions,
//! threshold exit-code evaluation, additive configuration fields, and offline
//! Draft 2020-12 JSON Schema validation.

use std::collections::BTreeMap;

use turtles_model::{
    BaselineSummary, CONFIG_SCHEMA_VERSION, CacheKey, CanonicalTestKey, CliConfigOverrides,
    ConfigError, ConstFallbackSummary, DEFAULT_SCORE_FORMULA, DryRunPreview,
    EQUIVALENTS_SCHEMA_VERSION, ExcludedTargetsSummary, ExecutionMode, ExitCode, Fingerprint,
    GateStatus, IdValidationError, IncludeRegexPattern, MAX_EXTRA_SIBLING_ASSETS,
    MAX_SIBLING_ASSET_PATH_BYTES, MAX_TEST_TARGET_NAME_BYTES, MAX_TEST_TARGETS, MutantId,
    OUTCOME_SCHEMA_VERSION, OutcomeRecord, ProjectConfig, REPORT_SCHEMA_VERSION, ResolvedRunConfig,
    Rfc3339Utc, RunReport, RunScope, SCORE_SERIES_SCHEMA_VERSION, SchemaError, ScoreThreshold,
    SkipCategory, SkipMetricCategory, SkipsByCategory, TIMEOUT_AS_CAUGHT_SCORE_FORMULA,
    UserExclusionSummary, Verdict, VerdictSummary, VerificationGate, WeakMutationSummary,
    WorkspaceRelPath, evaluate_run_exit_code, evaluate_run_exit_code_with_policy,
    score_formula_for_policy, validate_extra_sibling_asset_list, validate_extra_sibling_asset_path,
    validate_test_target_list, validate_test_target_name,
};

fn fp(ch: char) -> Fingerprint {
    Fingerprint::try_from(ch.to_string().repeat(64)).expect("valid fingerprint")
}

fn sample_baseline(passed: bool) -> BaselineSummary {
    BaselineSummary {
        ready: true,
        passed,
        tests_total: 4,
        failed_tests: if passed {
            Vec::new()
        } else {
            vec![CanonicalTestKey::try_from("demo::tests::broken").unwrap()]
        },
        excluded_flaky_tests: Vec::new(),
        duration_ms: 15,
    }
}

fn sample_scope() -> RunScope {
    RunScope {
        mode: ExecutionMode::TwoStageHybrid,
        shard: None,
        shard_viable_total: None,
        shard_set_digest: None,
        packages: vec!["demo".to_owned()],
        test_packages: Vec::new(),
        test_workspace: false,
        features: Vec::new(),
        all_features: false,
        no_default_features: false,
        files: Vec::new(),
        exclude_files: Vec::new(),
        include_re: Vec::new(),
        exclude_re: Vec::new(),
        test_filters: Vec::new(),
        exclude_tests: Vec::new(),
        operators: Vec::new(),
        exclude_operators: Vec::new(),
        diff_scoped: false,
        test_targets: vec!["int_suite".to_owned(), "lib".to_owned()],
        test_lib: false,
        manifest_path: Some(WorkspaceRelPath::try_from("crates/demo/Cargo.toml").unwrap()),
        weak_mutation_enabled: true,
        min_score: Some(ScoreThreshold::try_from(80.0).unwrap()),
        timeout_as_caught: false,
        extra_sibling_assets: vec!["fixtures/data.json".to_owned()],
    }
}

fn sample_report() -> RunReport {
    let verdicts = VerdictSummary {
        caught: 4,
        missed: 1,
        no_coverage: 0,
        timeout: 0,
        unviable: 0,
        equivalent: 0,
        declined: 0,
    };
    let min_score = Some(ScoreThreshold::try_from(80.0).unwrap());
    let (exit_code, verification_gate) = evaluate_run_exit_code(false, false, &verdicts, min_score);
    RunReport {
        schema_version: REPORT_SCHEMA_VERSION,
        generated_at: Rfc3339Utc::try_from("2026-12-13T12:00:00Z").unwrap(),
        execution_mode: ExecutionMode::TwoStageHybrid,
        exit_code,
        baseline: sample_baseline(true),
        scope: sample_scope(),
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
        equivalent_ids: Vec::new(),
        operator_set_digest: Some(fp('a')),
        skip_rule_version: Some(8),
        const_fallback: ConstFallbackSummary {
            const_fns_stripped: 2,
            const_fns_restored_e0015: 1,
            fallback_mutants_executed: 1,
            fallback_e0080_caught: 1,
            fallback_unviable: 0,
            fallback_timeouts: 0,
        },
        weak_mutation: WeakMutationSummary {
            enabled: true,
            probed_sites: 4,
            infected_sites: 3,
            uninfected_short_circuited: 1,
            ipc_fallback_full_exec: 0,
        },
        verification_gate,
    }
}

fn sample_outcome(mode: ExecutionMode, verdict: Verdict, not_infected: bool) -> OutcomeRecord {
    OutcomeRecord {
        schema_version: OUTCOME_SCHEMA_VERSION,
        mutant_id: Some(MutantId::try_from(1).unwrap()),
        fingerprint: fp('b'),
        cache_key: Some(CacheKey::try_from("c".repeat(64)).unwrap()),
        file: WorkspaceRelPath::try_from("src/lib.rs").unwrap(),
        line: 12,
        column: Some(5),
        end_line: Some(12),
        end_column: Some(10),
        operator: "+".to_owned(),
        replacement: "-".to_owned(),
        verdict,
        duration_ms: 9,
        killing_test: None,
        reaching_tests: Vec::new(),
        cached: false,
        status_reason: None,
        source_snippet: Some("a + b".to_owned()),
        enclosing_item_path: Some("demo::add".to_owned()),
        execution_mode: mode,
        not_infected,
    }
}

#[test]
fn schema_version_constants_and_enums_match_v050_contracts() {
    assert_eq!(REPORT_SCHEMA_VERSION, 4);
    assert_eq!(OUTCOME_SCHEMA_VERSION, 4);
    assert_eq!(CONFIG_SCHEMA_VERSION, 1);
    assert_eq!(EQUIVALENTS_SCHEMA_VERSION, 1);
    assert_eq!(SCORE_SERIES_SCHEMA_VERSION, 1);

    assert_eq!(
        ExecutionMode::ALL,
        [
            ExecutionMode::SingleBuildSchemata,
            ExecutionMode::ConstFnFallback,
            ExecutionMode::TwoStageHybrid,
        ]
    );
    for mode in ExecutionMode::ALL {
        assert_eq!(mode.as_str().parse::<ExecutionMode>().unwrap(), mode);
        assert_eq!(mode.to_string(), mode.as_str());
        let json = serde_json::to_string(&mode).unwrap();
        assert_eq!(serde_json::from_str::<ExecutionMode>(&json).unwrap(), mode);
    }
    for bad_mode in [
        "",
        "SINGLE_BUILD_SCHEMATA",
        "single_build_schemata ",
        "unknown",
    ] {
        assert!(bad_mode.parse::<ExecutionMode>().is_err());
    }

    assert_eq!(
        GateStatus::ALL,
        [
            GateStatus::Passed,
            GateStatus::Failed,
            GateStatus::Vacuous,
            GateStatus::NotEvaluated,
        ]
    );
    for status in GateStatus::ALL {
        assert_eq!(status.to_string(), status.as_str());
        let json = serde_json::to_string(&status).unwrap();
        assert_eq!(serde_json::from_str::<GateStatus>(&json).unwrap(), status);
    }

    assert_eq!(SkipMetricCategory::ALL.len(), 16);
    assert_eq!(
        SkipMetricCategory::FnTupleCartesianCap.as_str(),
        "fn_tuple_cartesian_cap"
    );
    assert_eq!(
        SkipMetricCategory::FnTupleCartesianCap.to_skip_category(),
        SkipCategory::FnValueExcluded
    );
    assert_eq!(
        SkipMetricCategory::NonDefaultReturn.as_str(),
        "non_default_return"
    );
    assert_eq!(
        SkipMetricCategory::NonDefaultReturn.to_skip_category(),
        SkipCategory::NonDefaultReturn
    );
}

#[test]
fn score_threshold_validates_boundaries_normalizes_neg_zero_and_rejects_invalid() {
    let zero = ScoreThreshold::try_from(0.0).unwrap();
    let neg_zero = ScoreThreshold::try_from(-0.0).unwrap();
    let hundred = ScoreThreshold::try_from(100.0).unwrap();
    let mid = "82.5".parse::<ScoreThreshold>().unwrap();

    assert_eq!(zero, neg_zero);
    assert_eq!(neg_zero.to_bits(), 0.0_f64.to_bits());
    assert_eq!(f64::from(zero), 0.0);
    assert_eq!(hundred.get(), 100.0);
    assert_eq!(mid.get(), 82.5);
    assert!(zero < mid && mid < hundred);

    for bad in [
        f64::NAN,
        f64::INFINITY,
        f64::NEG_INFINITY,
        -0.0001,
        100.0001,
        -1.0,
        101.0,
    ] {
        assert_eq!(
            ScoreThreshold::try_from(bad),
            Err(IdValidationError::InvalidScoreThreshold)
        );
    }

    for bad_str in ["", " ", " 80", "80 ", "NaN", "inf", "-1", "100.1", "abc"] {
        assert_eq!(
            bad_str.parse::<ScoreThreshold>(),
            Err(IdValidationError::InvalidScoreThreshold),
            "expected InvalidScoreThreshold for {bad_str:?}"
        );
    }
}

#[test]
fn evaluate_run_exit_code_truth_table_covers_all_threshold_and_precedence_cases() {
    let threshold_80 = Some(ScoreThreshold::try_from(80.0).unwrap());

    // 1. No threshold configured -> legacy exit semantics, verification_gate == None.
    let v_missed = VerdictSummary {
        caught: 4,
        missed: 1,
        ..VerdictSummary::default()
    };
    let (code, gate) = evaluate_run_exit_code(false, false, &v_missed, None);
    assert_eq!(code, ExitCode::MissedMutant);
    assert_eq!(gate, None);

    let v_no_cov = VerdictSummary {
        caught: 3,
        no_coverage: 1,
        ..VerdictSummary::default()
    };
    let (code, gate) = evaluate_run_exit_code(false, false, &v_no_cov, None);
    assert_eq!(code, ExitCode::MissedMutant);
    assert_eq!(gate, None);

    let v_timeout_only = VerdictSummary {
        caught: 3,
        timeout: 1,
        ..VerdictSummary::default()
    };
    let (code, gate) = evaluate_run_exit_code(false, false, &v_timeout_only, None);
    assert_eq!(code, ExitCode::Timeout);
    assert_eq!(gate, None);

    // 2. Threshold met (80.0% >= 80.0%) despite missed mutant -> exit 0, GateStatus::Passed.
    let (code, gate) = evaluate_run_exit_code(false, false, &v_missed, threshold_80);
    assert_eq!(code, ExitCode::Success);
    assert_eq!(
        gate,
        Some(VerificationGate {
            min_score: ScoreThreshold::try_from(80.0).unwrap(),
            actual_score: Some(80.0),
            status: GateStatus::Passed,
        })
    );

    // 3. Threshold met (80.0% >= 80.0%) with timeout present -> exit 3 (Timeout preserved), GateStatus::Passed.
    let v_pass_with_timeout = VerdictSummary {
        caught: 4,
        timeout: 1,
        ..VerdictSummary::default()
    };
    let (code, gate) = evaluate_run_exit_code(false, false, &v_pass_with_timeout, threshold_80);
    assert_eq!(code, ExitCode::Timeout);
    assert_eq!(gate.unwrap().status, GateStatus::Passed);

    // 4. Threshold failed (75.0% < 80.0%) -> exit 2 (MissedMutant), GateStatus::Failed.
    let v_fail = VerdictSummary {
        caught: 3,
        missed: 1,
        ..VerdictSummary::default()
    };
    let (code, gate) = evaluate_run_exit_code(false, false, &v_fail, threshold_80);
    assert_eq!(code, ExitCode::MissedMutant);
    assert_eq!(
        gate,
        Some(VerificationGate {
            min_score: ScoreThreshold::try_from(80.0).unwrap(),
            actual_score: Some(75.0),
            status: GateStatus::Failed,
        })
    );

    // 5. Threshold failed AND timeout present -> exit 2 beats exit 3 (precedence 2 > 3).
    let v_fail_timeout = VerdictSummary {
        caught: 2,
        missed: 1,
        timeout: 1,
        ..VerdictSummary::default()
    };
    let (code, gate) = evaluate_run_exit_code(false, false, &v_fail_timeout, threshold_80);
    assert_eq!(code, ExitCode::MissedMutant);
    assert_eq!(gate.unwrap().status, GateStatus::Failed);

    // 6. Vacuous run (0 scorable mutants) with threshold -> exit 0, GateStatus::Vacuous.
    let v_vacuous = VerdictSummary {
        unviable: 2,
        equivalent: 1,
        ..VerdictSummary::default()
    };
    let (code, gate) = evaluate_run_exit_code(false, false, &v_vacuous, threshold_80);
    assert_eq!(code, ExitCode::Success);
    assert_eq!(
        gate,
        Some(VerificationGate {
            min_score: ScoreThreshold::try_from(80.0).unwrap(),
            actual_score: None,
            status: GateStatus::Vacuous,
        })
    );

    // 7. Declined takes precedence over threshold (exit 5 > 2) and marks NotEvaluated.
    let v_declined = VerdictSummary {
        caught: 1,
        missed: 4,
        declined: 1,
        ..VerdictSummary::default()
    };
    let (code, gate) = evaluate_run_exit_code(false, true, &v_declined, threshold_80);
    assert_eq!(code, ExitCode::Declined);
    assert_eq!(gate.unwrap().status, GateStatus::NotEvaluated);

    // 8. Baseline failure takes precedence over declined & threshold (exit 4 > 5 > 2) and marks NotEvaluated.
    let (code, gate) = evaluate_run_exit_code(true, true, &v_declined, threshold_80);
    assert_eq!(code, ExitCode::BaselineFailure);
    assert_eq!(gate.unwrap().status, GateStatus::NotEvaluated);
}

#[test]
fn additive_project_config_fields_validate_resolve_and_fail_closed() {
    // Defaults: weak_mutation_enabled = true, min_score = None, empty target/asset lists.
    let defaults = ResolvedRunConfig::resolve(None, &CliConfigOverrides::default()).unwrap();
    assert!(defaults.weak_mutation_enabled);
    assert_eq!(defaults.min_score, None);
    assert!(defaults.test_targets.is_empty());
    assert!(defaults.extra_sibling_assets.is_empty());

    let toml = r#"
schema_version = 1
weak_mutation = false
min_score = 85.5
test_targets = ["int_b", "lib", "int_b", "app", "int_a"]
extra_sibling_assets = ["fixtures/b.json", "fixtures/a.json", "fixtures/a.json"]
"#;
    let cfg = ProjectConfig::from_toml_reader(toml.as_bytes()).unwrap();
    let resolved = ResolvedRunConfig::resolve(Some(&cfg), &CliConfigOverrides::default()).unwrap();
    assert!(!resolved.weak_mutation_enabled);
    assert_eq!(
        resolved.min_score,
        Some(ScoreThreshold::try_from(85.5).unwrap())
    );
    assert_eq!(
        resolved.test_targets,
        vec![
            "app".to_owned(),
            "int_a".to_owned(),
            "int_b".to_owned(),
            "lib".to_owned(),
        ]
    );
    assert_eq!(
        resolved.extra_sibling_assets,
        vec!["fixtures/a.json".to_owned(), "fixtures/b.json".to_owned(),]
    );

    // CLI overrides replace file values cleanly.
    let cli = CliConfigOverrides {
        weak_mutation: Some(true),
        min_score: Some(ScoreThreshold::try_from(92.0).unwrap()),
        test_targets: Some(vec!["only".to_owned()]),
        extra_sibling_assets: Some(vec!["assets/one.bin".to_owned()]),
        ..CliConfigOverrides::default()
    };
    let overridden = ResolvedRunConfig::resolve(Some(&cfg), &cli).unwrap();
    assert!(overridden.weak_mutation_enabled);
    assert_eq!(
        overridden.min_score,
        Some(ScoreThreshold::try_from(92.0).unwrap())
    );
    assert_eq!(overridden.test_targets, vec!["only".to_owned()]);
    assert_eq!(
        overridden.extra_sibling_assets,
        vec!["assets/one.bin".to_owned()]
    );

    // Unknown fields and invalid values fail closed.
    assert!(matches!(
        ProjectConfig::from_toml_reader(b"schema_version = 1\nunknown_v5_field = true\n" as &[u8]),
        Err(ConfigError::ParseFailed { .. })
    ));
    assert!(matches!(
        ProjectConfig::from_toml_reader(b"schema_version = 1\nmin_score = 101.0\n" as &[u8]),
        Err(ConfigError::ParseFailed { .. })
    ));
    assert!(matches!(
        ProjectConfig::from_toml_reader(b"schema_version = 1\ntest_targets = []\n" as &[u8]),
        Err(ConfigError::InvalidField {
            field: "test_targets",
            ..
        })
    ));
    assert!(matches!(
        ProjectConfig::from_toml_reader(
            b"schema_version = 1\nextra_sibling_assets = []\n" as &[u8]
        ),
        Err(ConfigError::InvalidField {
            field: "extra_sibling_assets",
            ..
        })
    ));

    // Direct target & sibling-asset validators enforce caps and reject unsafe characters/paths.
    let oversized_target = "a".repeat(MAX_TEST_TARGET_NAME_BYTES + 1);
    for bad_target in [
        "",
        "   ",
        " lead",
        "trail ",
        "-flag",
        "bad\x1b[31m",
        "bad\nline",
        "foo:bar:baz",
        ":empty_kind",
        "test:",
        "bad/slash",
        oversized_target.as_str(),
    ] {
        assert!(
            validate_test_target_name(bad_target).is_err(),
            "expected error for test_target={bad_target:?}"
        );
    }
    let too_many_targets: Vec<String> = (0..=MAX_TEST_TARGETS)
        .map(|i| format!("t_{i:04}"))
        .collect();
    assert!(validate_test_target_list(&too_many_targets).is_err());

    let oversized_asset = "a".repeat(MAX_SIBLING_ASSET_PATH_BYTES + 1);
    assert!(validate_extra_sibling_asset_path("../sibling/fixtures/data.json").is_ok());
    for bad_asset in [
        "",
        "..",
        "../..",
        "/abs/path.txt",
        "C:drive.txt",
        "back\\slash.txt",
        "./dot.txt",
        "double//slash.txt",
        "-flag.txt",
        oversized_asset.as_str(),
    ] {
        assert!(
            validate_extra_sibling_asset_path(bad_asset).is_err(),
            "expected error for extra_sibling_asset={bad_asset:?}"
        );
    }
    let too_many_assets: Vec<String> = (0..=MAX_EXTRA_SIBLING_ASSETS)
        .map(|i| format!("fixtures/f_{i:04}.txt"))
        .collect();
    assert!(validate_extra_sibling_asset_list(&too_many_assets).is_err());
}

#[test]
fn report_preview_and_outcome_enforce_v050_invariants_fail_closed() {
    let report = sample_report();
    let json = report.to_json_pretty().unwrap();
    assert!(json.contains("\"schema_version\": 4"));
    assert_eq!(
        RunReport::from_json_reader(json.as_bytes()).unwrap(),
        report
    );

    // WeakMutationSummary invariant: enabled == false requires all counts == 0.
    let mut bad_wm = report.clone();
    bad_wm.scope.weak_mutation_enabled = false;
    bad_wm.weak_mutation = WeakMutationSummary {
        enabled: false,
        probed_sites: 1,
        infected_sites: 0,
        uninfected_short_circuited: 0,
        ipc_fallback_full_exec: 0,
    };
    assert!(matches!(
        bad_wm.validate(),
        Err(SchemaError::InvariantViolation { .. })
    ));

    // WeakMutationSummary invariant: outcome sum must not exceed probed_sites.
    let mut bad_wm_sum = report.clone();
    bad_wm_sum.weak_mutation = WeakMutationSummary {
        enabled: true,
        probed_sites: 2,
        infected_sites: 2,
        uninfected_short_circuited: 1,
        ipc_fallback_full_exec: 0,
    };
    assert!(matches!(
        bad_wm_sum.validate(),
        Err(SchemaError::InvariantViolation { .. })
    ));

    // Scope vs report weak_mutation.enabled mismatch fails closed.
    let mut mismatch_wm = report.clone();
    mismatch_wm.scope.weak_mutation_enabled = false;
    mismatch_wm.weak_mutation = WeakMutationSummary::default(); // enabled: true
    assert!(matches!(
        mismatch_wm.validate(),
        Err(SchemaError::InvariantViolation { .. })
    ));

    // Scope.min_score vs verification_gate mismatch fails closed.
    let mut missing_gate = report.clone();
    missing_gate.verification_gate = None;
    assert!(matches!(
        missing_gate.validate(),
        Err(SchemaError::InvariantViolation { .. })
    ));

    let mut wrong_threshold = report.clone();
    wrong_threshold.verification_gate = Some(VerificationGate {
        min_score: ScoreThreshold::try_from(90.0).unwrap(),
        actual_score: Some(80.0),
        status: GateStatus::Failed,
    });
    assert!(matches!(
        wrong_threshold.validate(),
        Err(SchemaError::InvariantViolation { .. })
    ));

    // Unsorted scope.test_targets fails closed in both RunReport and DryRunPreview.
    let mut unsorted_targets = report.clone();
    unsorted_targets.scope.test_targets = vec!["z".to_owned(), "a".to_owned()];
    assert!(matches!(
        unsorted_targets.validate(),
        Err(SchemaError::InvariantViolation { .. })
    ));

    let preview = DryRunPreview {
        schema_version: REPORT_SCHEMA_VERSION,
        scope: unsorted_targets.scope.clone(),
        in_scope_files: Vec::new(),
        excluded_files: Vec::new(),
        excluded_sites: Vec::new(),
        candidate_mutants: Vec::new(),
        skips_by_category: SkipsByCategory::default(),
        skips_by_file: BTreeMap::new(),
        excluded_targets: ExcludedTargetsSummary::default(),
        user_exclusions: UserExclusionSummary::default(),
        would_decline: false,
        declined_reason: None,
    };
    assert!(matches!(
        preview.validate(),
        Err(SchemaError::InvariantViolation { .. })
    ));

    // OutcomeRecord v3: not_infected == true only allowed for (Missed, SingleBuildSchemata).
    let valid_not_infected =
        sample_outcome(ExecutionMode::SingleBuildSchemata, Verdict::Missed, true);
    let line = valid_not_infected.to_json_line().unwrap();
    assert_eq!(
        OutcomeRecord::from_json_line(line.as_bytes()).unwrap(),
        valid_not_infected
    );

    let bad_caught_not_infected =
        sample_outcome(ExecutionMode::SingleBuildSchemata, Verdict::Caught, true);
    assert!(matches!(
        bad_caught_not_infected.validate(),
        Err(SchemaError::InvariantViolation { .. })
    ));

    let bad_const_not_infected =
        sample_outcome(ExecutionMode::ConstFnFallback, Verdict::Missed, true);
    assert!(matches!(
        bad_const_not_infected.validate(),
        Err(SchemaError::InvariantViolation { .. })
    ));

    // Reject unknown fields on v4 report and v3 outcome.
    let unknown_report_json = json.replacen(
        "\"schema_version\": 4",
        "\"schema_version\": 4, \"extra_v5_key\": true",
        1,
    );
    assert!(matches!(
        RunReport::from_json_reader(unknown_report_json.as_bytes()),
        Err(SchemaError::ParseFailed { .. })
    ));
    let unknown_outcome_json = line.replacen(
        "\"not_infected\":true",
        "\"not_infected\":true,\"extra_v5_key\":1",
        1,
    );
    assert!(matches!(
        OutcomeRecord::from_json_line(unknown_outcome_json.as_bytes()),
        Err(SchemaError::ParseFailed { .. })
    ));

    // Reject prior schema versions fail-closed.
    let mut old_report = report;
    old_report.schema_version = 3;
    assert!(matches!(
        old_report.validate(),
        Err(SchemaError::UnsupportedSchemaVersion {
            artifact: "report.json",
            found: 3,
            expected: 4,
        })
    ));
    let mut old_outcome = valid_not_infected;
    old_outcome.schema_version = 2;
    assert!(matches!(
        old_outcome.validate(),
        Err(SchemaError::UnsupportedSchemaVersion {
            artifact: "outcomes.jsonl",
            found: 2,
            expected: OUTCOME_SCHEMA_VERSION,
        })
    ));
}

#[cfg(feature = "schema")]
#[test]
fn offline_draft_2020_12_schemas_validate_all_v050_contracts() {
    let report = sample_report();
    let outcome = sample_outcome(ExecutionMode::SingleBuildSchemata, Verdict::Missed, true);
    let preview = DryRunPreview {
        schema_version: REPORT_SCHEMA_VERSION,
        scope: sample_scope(),
        in_scope_files: vec![WorkspaceRelPath::try_from("src/lib.rs").unwrap()],
        excluded_files: Vec::new(),
        excluded_sites: Vec::new(),
        candidate_mutants: Vec::new(),
        skips_by_category: SkipsByCategory::default(),
        skips_by_file: BTreeMap::new(),
        excluded_targets: ExcludedTargetsSummary::default(),
        user_exclusions: UserExclusionSummary::default(),
        would_decline: false,
        declined_reason: None,
    };
    let cfg = ProjectConfig::from_toml_reader(
        b"schema_version = 1\nweak_mutation = true\nmin_score = 80.0\ntest_targets = [\"lib\"]\nextra_sibling_assets = [\"fixtures/a.txt\"]\n"
            as &[u8],
    )
    .unwrap();

    let cfg_schema = serde_json::to_value(schemars::schema_for!(ProjectConfig)).unwrap();
    let report_schema = serde_json::to_value(schemars::schema_for!(RunReport)).unwrap();
    let outcome_schema = serde_json::to_value(schemars::schema_for!(OutcomeRecord)).unwrap();
    let preview_schema = serde_json::to_value(schemars::schema_for!(DryRunPreview)).unwrap();

    let report_schema_text = serde_json::to_string(&report_schema).unwrap();
    let preview_schema_text = serde_json::to_string(&preview_schema).unwrap();
    assert!(report_schema_text.contains("\"non_default_return\""));
    assert!(preview_schema_text.contains("\"non_default_return\""));

    let cfg_props = cfg_schema["properties"].as_object().unwrap();
    for key in [
        "test_targets",
        "weak_mutation",
        "min_score",
        "extra_sibling_assets",
    ] {
        assert!(
            cfg_props.contains_key(key),
            "ProjectConfig schema missing {key}"
        );
    }

    let report_props = report_schema["properties"].as_object().unwrap();
    for key in ["const_fallback", "weak_mutation", "verification_gate"] {
        assert!(
            report_props.contains_key(key),
            "RunReport schema missing {key}"
        );
    }

    let outcome_props = outcome_schema["properties"].as_object().unwrap();
    for key in ["execution_mode", "not_infected"] {
        assert!(
            outcome_props.contains_key(key),
            "OutcomeRecord schema missing {key}"
        );
    }

    let cfg_validator = jsonschema::draft202012::new(&cfg_schema).unwrap();
    assert!(cfg_validator.is_valid(&serde_json::to_value(&cfg).unwrap()));
    assert!(!cfg_validator.is_valid(&serde_json::json!({
        "schema_version": 1,
        "min_score": "eighty"
    })));

    let report_validator = jsonschema::draft202012::new(&report_schema).unwrap();
    assert!(report_validator.is_valid(&serde_json::to_value(&report).unwrap()));
    assert!(!report_validator.is_valid(&serde_json::json!({
        "schema_version": 4,
        "unknown_field": true
    })));

    let outcome_validator = jsonschema::draft202012::new(&outcome_schema).unwrap();
    assert!(outcome_validator.is_valid(&serde_json::to_value(&outcome).unwrap()));
    assert!(!outcome_validator.is_valid(&serde_json::json!({
        "schema_version": 4,
        "not_infected": "yes"
    })));

    let preview_validator = jsonschema::draft202012::new(&preview_schema).unwrap();
    assert!(preview_validator.is_valid(&serde_json::to_value(&preview).unwrap()));
}

#[cfg(feature = "schema")]
#[test]
fn v5_15_offline_draft_2020_12_schemas_cover_all_gate_states_catalog_and_outcome_purity() {
    fn collect_refs<'a>(val: &'a serde_json::Value, out: &mut Vec<&'a str>) {
        match val {
            serde_json::Value::Object(map) => {
                if let Some(r) = map.get("$ref").and_then(serde_json::Value::as_str) {
                    out.push(r);
                }
                for child in map.values() {
                    collect_refs(child, out);
                }
            }
            serde_json::Value::Array(items) => {
                for item in items {
                    collect_refs(item, out);
                }
            }
            _ => {}
        }
    }

    let report_schema = serde_json::to_value(schemars::schema_for!(RunReport)).unwrap();
    let outcome_schema = serde_json::to_value(schemars::schema_for!(OutcomeRecord)).unwrap();
    let preview_schema = serde_json::to_value(schemars::schema_for!(DryRunPreview)).unwrap();

    let report_schema_text = serde_json::to_string(&report_schema).unwrap();
    let preview_schema_text = serde_json::to_string(&preview_schema).unwrap();
    assert!(report_schema_text.contains("\"non_default_return\""));
    assert!(preview_schema_text.contains("\"non_default_return\""));
    let cfg_schema = serde_json::to_value(schemars::schema_for!(ProjectConfig)).unwrap();

    for (name, schema_val) in [
        ("RunReport", &report_schema),
        ("OutcomeRecord", &outcome_schema),
        ("DryRunPreview", &preview_schema),
        ("ProjectConfig", &cfg_schema),
    ] {
        let mut refs = Vec::new();
        collect_refs(schema_val, &mut refs);
        for r in refs {
            assert!(
                !r.contains("http://") && !r.contains("https://"),
                "{name} schema must not contain remote $ref URL: {r}"
            );
        }
    }

    let report_validator = jsonschema::draft202012::new(&report_schema).unwrap();
    let outcome_validator = jsonschema::draft202012::new(&outcome_schema).unwrap();
    let threshold_80 = ScoreThreshold::try_from(80.0).unwrap();

    let build_report = |verdicts: VerdictSummary,
                        baseline_failed: bool,
                        declined: bool,
                        min_score: Option<ScoreThreshold>,
                        shard: Option<turtles_model::ShardSpec>| {
        let (exit_code, verification_gate) =
            evaluate_run_exit_code(baseline_failed, declined, &verdicts, min_score);
        let mut scope = sample_scope();
        scope.min_score = min_score;
        scope.shard = shard;
        scope.shard_viable_total = shard.map(|_| verdicts.scorable_total());
        scope.shard_set_digest = shard.map(|_| fp('d'));
        RunReport {
            schema_version: REPORT_SCHEMA_VERSION,
            generated_at: Rfc3339Utc::try_from("2026-12-14T00:00:00Z").unwrap(),
            execution_mode: ExecutionMode::TwoStageHybrid,
            exit_code,
            baseline: sample_baseline(!baseline_failed),
            scope,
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
            declined_reason: declined.then(|| "candidate count exceeded max_mutants".to_owned()),
            equivalent_ids: Vec::new(),
            operator_set_digest: Some(fp('e')),
            skip_rule_version: Some(8),
            const_fallback: ConstFallbackSummary {
                const_fns_stripped: 1,
                const_fns_restored_e0015: 1,
                fallback_mutants_executed: 1,
                fallback_e0080_caught: 1,
                fallback_unviable: 0,
                fallback_timeouts: 0,
            },
            weak_mutation: WeakMutationSummary {
                enabled: true,
                probed_sites: 3,
                infected_sites: 2,
                uninfected_short_circuited: 1,
                ipc_fallback_full_exec: 0,
            },
            verification_gate,
        }
    };

    let cases = vec![
        (
            "single_passed",
            build_report(
                VerdictSummary {
                    caught: 4,
                    missed: 1,
                    ..VerdictSummary::default()
                },
                false,
                false,
                Some(threshold_80),
                Some(turtles_model::ShardSpec::new(1, 2).unwrap()),
            ),
            Some(GateStatus::Passed),
        ),
        (
            "single_failed",
            build_report(
                VerdictSummary {
                    caught: 3,
                    missed: 1,
                    ..VerdictSummary::default()
                },
                false,
                false,
                Some(threshold_80),
                None,
            ),
            Some(GateStatus::Failed),
        ),
        (
            "single_vacuous",
            build_report(
                VerdictSummary {
                    unviable: 1,
                    equivalent: 1,
                    ..VerdictSummary::default()
                },
                false,
                false,
                Some(threshold_80),
                None,
            ),
            Some(GateStatus::Vacuous),
        ),
        (
            "single_not_evaluated_baseline",
            build_report(
                VerdictSummary::default(),
                true,
                false,
                Some(threshold_80),
                None,
            ),
            Some(GateStatus::NotEvaluated),
        ),
        (
            "single_not_evaluated_declined",
            build_report(
                VerdictSummary {
                    declined: 3,
                    ..VerdictSummary::default()
                },
                false,
                true,
                Some(threshold_80),
                None,
            ),
            Some(GateStatus::NotEvaluated),
        ),
        (
            "merged_passed",
            build_report(
                VerdictSummary {
                    caught: 8,
                    missed: 2,
                    ..VerdictSummary::default()
                },
                false,
                false,
                Some(threshold_80),
                None,
            ),
            Some(GateStatus::Passed),
        ),
        (
            "no_threshold",
            build_report(
                VerdictSummary {
                    caught: 4,
                    missed: 1,
                    timeout: 1,
                    ..VerdictSummary::default()
                },
                false,
                false,
                None,
                None,
            ),
            None,
        ),
    ];

    for (label, report, expected_status) in cases {
        assert_eq!(report.schema_version, REPORT_SCHEMA_VERSION);
        assert_eq!(report.score_formula, DEFAULT_SCORE_FORMULA);
        assert!(report.operator_set_digest.is_some());
        assert_eq!(report.skip_rule_version, Some(8));
        assert_eq!(
            report.verification_gate.map(|g| g.status),
            expected_status,
            "unexpected gate status for {label}"
        );
        let json_str = report.to_json_pretty().unwrap();
        assert_eq!(
            RunReport::from_json_reader(json_str.as_bytes()).unwrap(),
            report,
            "round-trip failed for {label}"
        );
        let val: serde_json::Value = serde_json::from_str(&json_str).unwrap();
        assert_eq!(val["score_formula"], "caught / viable");
        assert!(val.get("operator_set_digest").is_some());
        assert!(val.get("skip_rule_version").is_some());
        assert!(val.get("mutation_score").is_some());
        assert!(val.get("killed_including_timeout").is_some());
        assert!(val.get("caught_over_tested").is_some());
        assert!(val.get("const_fallback").is_some());
        assert!(val.get("weak_mutation").is_some());
        if let Err(err) = report_validator.validate(&val) {
            panic!("RunReport v4 Draft 2020-12 schema failed for {label}: {err}");
        }
    }

    // OutcomeRecord v3 stays strictly free of observability-only fields under both Draft 2020-12 and serde.
    let valid_outcome = sample_outcome(ExecutionMode::SingleBuildSchemata, Verdict::Missed, true);
    let valid_outcome_val = serde_json::to_value(&valid_outcome).unwrap();
    assert!(outcome_validator.is_valid(&valid_outcome_val));

    for obs_field in [
        "trace_id",
        "span_id",
        "run_id",
        "worker_id",
        "level",
        "target",
    ] {
        let mut polluted = valid_outcome_val.clone();
        polluted
            .as_object_mut()
            .unwrap()
            .insert(obs_field.to_owned(), serde_json::json!("leaked"));
        assert!(
            !outcome_validator.is_valid(&polluted),
            "OutcomeRecord Draft 2020-12 schema must reject observability field {obs_field}"
        );
        let bytes = serde_json::to_vec(&polluted).unwrap();
        assert!(
            matches!(
                OutcomeRecord::from_json_line(bytes.as_slice()),
                Err(SchemaError::ParseFailed { .. })
            ),
            "OutcomeRecord::from_json_line must reject observability field {obs_field}"
        );
    }

    // Offline Draft 2020-12 schemas for interned v4 outcomes and v8 warm snapshots.
    let line_schema =
        serde_json::to_value(schemars::schema_for!(turtles_model::OutcomeFileLine)).unwrap();
    let chunk_schema =
        serde_json::to_value(schemars::schema_for!(turtles_model::TestTableChunk)).unwrap();
    let indexed_schema =
        serde_json::to_value(schemars::schema_for!(turtles_model::IndexedOutcomeRecord)).unwrap();
    let warm_schema =
        serde_json::to_value(schemars::schema_for!(turtles_model::WarmRunSnapshotWire)).unwrap();

    for (name, schema) in [
        ("OutcomeFileLine", &line_schema),
        ("TestTableChunk", &chunk_schema),
        ("IndexedOutcomeRecord", &indexed_schema),
        ("WarmRunSnapshotWire", &warm_schema),
    ] {
        let mut refs = Vec::new();
        collect_refs(schema, &mut refs);
        for r in refs {
            assert!(
                r.starts_with('#'),
                "{name} schema must use only local offline $refs, found {r}"
            );
        }
    }

    let line_validator = jsonschema::draft202012::new(&line_schema).unwrap();
    let key =
        turtles_model::CanonicalTestKey::from_parts("demo", "lib", "demo", "tests::ok").unwrap();
    let chunk = turtles_model::TestTableChunk {
        schema_version: OUTCOME_SCHEMA_VERSION,
        offset: 0,
        tests: vec![key.clone()],
    };
    let table = turtles_model::TestNameTable::from_keys_strict(vec![key]).unwrap();
    let indexed =
        turtles_model::IndexedOutcomeRecord::from_outcome(&valid_outcome, table.index_map())
            .unwrap();
    let chunk_val = serde_json::to_value(turtles_model::OutcomeFileLine::TestTable(chunk)).unwrap();
    let out_val =
        serde_json::to_value(turtles_model::OutcomeFileLine::Outcome(Box::new(indexed))).unwrap();
    assert!(line_validator.is_valid(&chunk_val));
    assert!(line_validator.is_valid(&out_val));
    for obs_field in [
        "trace_id",
        "span_id",
        "run_id",
        "worker_id",
        "level",
        "target",
    ] {
        let mut bad = out_val.clone();
        bad.as_object_mut()
            .unwrap()
            .insert(obs_field.to_owned(), serde_json::json!("leaked"));
        assert!(!line_validator.is_valid(&bad));
    }
    let warm_validator = jsonschema::draft202012::new(&warm_schema).unwrap();
    let warm_key =
        turtles_model::CanonicalTestKey::from_parts("demo", "lib", "demo", "tests::ok").unwrap();
    let warm_cache_key =
        |ch: char| turtles_model::CacheKey::try_from(ch.to_string().repeat(64)).unwrap();
    let warm_wire = turtles_model::WarmRunSnapshotWire {
        schema_version: turtles_model::WARM_INDEX_SCHEMA_VERSION,
        cache_format_version: 2,
        turtles_version: "0.5.5".to_owned(),
        skip_rule_version: 10,
        report_schema_version: turtles_model::REPORT_SCHEMA_VERSION,
        scope_key: warm_cache_key('a'),
        rustc_version_verbose: "rustc 1.100.0".to_owned(),
        target_triple: "x86_64-unknown-linux-gnu".to_owned(),
        cargo_profile: "test".to_owned(),
        sorted_cargo_features: vec![],
        all_features: false,
        no_default_features: false,
        test_packages: vec![],
        test_workspace: false,
        operators: vec![],
        exclude_operators: vec![],
        execution_mode: ExecutionMode::SingleBuildSchemata,
        weak_mutation_enabled: true,
        test_targets: vec![],
        test_lib: false,
        manifest_path: None,
        extra_sibling_assets: vec![],
        mirrored_sibling_assets_blake3: warm_cache_key('b'),
        encoded_rustflags_blake3: warm_cache_key('c'),
        has_lockfile: true,
        cargo_lock_blake3: warm_cache_key('d'),
        combined_sources_blake3: warm_cache_key('e'),
        diff_scoped: false,
        baseline_summary: BaselineSummary {
            ready: true,
            passed: true,
            tests_total: 1,
            failed_tests: vec![],
            excluded_flaky_tests: vec![],
            duration_ms: 5,
        },
        skips_by_category: SkipsByCategory::default(),
        excluded_inline_test_items: 0,
        user_exclusions: turtles_model::UserExclusionSummary::default(),
        const_fallback: turtles_model::ConstFallbackSummary::default(),
        weak_mutation: turtles_model::WeakMutationSummary::default(),
        test_table: vec![warm_key],
        unviable_outcomes: vec![],
        equivalent_outcomes: vec![],
        viable_mutants: vec![turtles_model::WarmViableMutantWire {
            mutant_id: MutantId::try_from(1).unwrap(),
            fingerprint: Fingerprint::try_from("f".repeat(64)).unwrap(),
            package: "demo".to_owned(),
            file: WorkspaceRelPath::try_from("src/lib.rs").unwrap(),
            byte_start: 1,
            byte_end: 2,
            line: 1,
            column: Some(1),
            end_line: Some(1),
            end_column: Some(2),
            operator: "+".to_owned(),
            replacement: "-".to_owned(),
            source_snippet: "a + b".to_owned(),
            enclosing_item_path: "add".to_owned(),
            reaching_test_indices: vec![0],
            reaching_test_packages: vec!["demo".to_owned()],
            execution_mode: ExecutionMode::SingleBuildSchemata,
            not_infected: false,
            uncached_transient: true,
        }],
        compiled_scratch: Some(turtles_model::WarmCompiledScratchWire {
            slot_key: warm_cache_key('1'),
            scratch_subdir: WorkspaceRelPath::try_from("turtles-scratch-slot1").unwrap(),
            workspace_rel_in_scratch: WorkspaceRelPath::try_from("workspace").unwrap(),
            binaries: vec![turtles_model::WarmCompiledBinaryWire {
                rel_path: WorkspaceRelPath::try_from("target/debug/deps/demo-1111").unwrap(),
                blake3: warm_cache_key('2'),
                byte_len: 512,
            }],
            discovered_tests: vec![turtles_model::WarmDiscoveredTestWire {
                test_idx: 0,
                package_name: "demo".to_owned(),
                executable_idx: 0,
                member_dir_rel: WorkspaceRelPath::try_from("workspace").unwrap(),
                test_name: "tests::ok".to_owned(),
                baseline_duration_ms: 4,
            }],
        }),
    };
    let warm_val = serde_json::to_value(&warm_wire).unwrap();
    assert!(warm_validator.is_valid(&warm_val));
    assert!(
        turtles_model::WarmRunSnapshotWire::from_json_bytes(&warm_wire.to_json_bytes().unwrap())
            .is_ok()
    );
    // Reject unknown observability fields and invalid compiled_scratch fields.
    let mut warm_obs = warm_val.clone();
    warm_obs
        .as_object_mut()
        .unwrap()
        .insert("trace_id".to_owned(), serde_json::json!("leaked"));
    assert!(!warm_validator.is_valid(&warm_obs));
    let mut warm_unknown_cs = warm_val;
    warm_unknown_cs["compiled_scratch"]
        .as_object_mut()
        .unwrap()
        .insert("extra".to_owned(), serde_json::json!(true));
    assert!(!warm_validator.is_valid(&warm_unknown_cs));
    assert_eq!(turtles_model::MAX_COMPILED_SCRATCH_BINARIES, 4_096);
}

#[test]
fn include_re_config_precedence_backward_compat_and_summary_merge() {
    let toml = r#"
schema_version = 1
include_re = ["z_core", "a_core", "a_core"]
"#;
    let file_cfg = ProjectConfig::from_toml_reader(toml.as_bytes()).unwrap();
    let resolved_file =
        ResolvedRunConfig::resolve(Some(&file_cfg), &CliConfigOverrides::default()).unwrap();
    let file_strs: Vec<&str> = resolved_file
        .include_re
        .iter()
        .map(IncludeRegexPattern::as_str)
        .collect();
    assert_eq!(file_strs, vec!["a_core", "z_core"]);

    let cli = CliConfigOverrides {
        include_re: Some(vec![
            IncludeRegexPattern::try_from("cli_only").unwrap(),
            IncludeRegexPattern::try_from("alpha").unwrap(),
        ]),
        ..CliConfigOverrides::default()
    };
    let resolved_cli = ResolvedRunConfig::resolve(Some(&file_cfg), &cli).unwrap();
    let cli_strs: Vec<&str> = resolved_cli
        .include_re
        .iter()
        .map(IncludeRegexPattern::as_str)
        .collect();
    assert_eq!(cli_strs, vec!["alpha", "cli_only"]);

    assert!(matches!(
        ProjectConfig::from_toml_reader(b"schema_version = 1\ninclude_re = []\n" as &[u8]),
        Err(ConfigError::InvalidField {
            field: "include_re",
            ..
        })
    ));

    // Zero include_re_sites_excluded is omitted on serialization and defaults to 0 on deserialization.
    let zero_ux = UserExclusionSummary {
        files_excluded: 1,
        file_sites_excluded: 2,
        include_re_sites_excluded: 0,
        regex_sites_excluded: 3,
    };
    let zero_json = serde_json::to_string(&zero_ux).unwrap();
    assert!(!zero_json.contains("include_re_sites_excluded"));
    let parsed_legacy_ux: UserExclusionSummary = serde_json::from_str(&zero_json).unwrap();
    assert_eq!(parsed_legacy_ux.include_re_sites_excluded, 0);
    assert_eq!(parsed_legacy_ux.total_sites(), 5);

    let mut merged = zero_ux;
    merged.merge(&UserExclusionSummary {
        files_excluded: 0,
        file_sites_excluded: 1,
        include_re_sites_excluded: 4,
        regex_sites_excluded: 0,
    });
    assert_eq!(merged.include_re_sites_excluded, 4);
    assert_eq!(merged.total_sites(), 10);
    assert!(
        serde_json::to_string(&merged)
            .unwrap()
            .contains("\"include_re_sites_excluded\":4")
    );

    // Legacy v4 report JSON without scope.include_re or user_exclusions.include_re_sites_excluded deserializes cleanly.
    let report = sample_report();
    let mut legacy_val = serde_json::to_value(&report).unwrap();
    legacy_val["scope"]
        .as_object_mut()
        .unwrap()
        .remove("include_re");
    legacy_val["user_exclusions"]
        .as_object_mut()
        .unwrap()
        .remove("include_re_sites_excluded");
    let legacy_json = serde_json::to_vec(&legacy_val).unwrap();
    let parsed_legacy = RunReport::from_json_reader(legacy_json.as_slice()).unwrap();
    assert!(parsed_legacy.scope.include_re.is_empty());
    assert_eq!(parsed_legacy.user_exclusions.include_re_sites_excluded, 0);

    // Unsorted scope.include_re fails closed on both RunReport and DryRunPreview.
    let mut unsorted = report;
    unsorted.scope.include_re = vec![
        IncludeRegexPattern::try_from("z_fn").unwrap(),
        IncludeRegexPattern::try_from("a_fn").unwrap(),
    ];
    assert!(matches!(
        unsorted.validate(),
        Err(SchemaError::InvariantViolation { .. })
    ));
    let preview = DryRunPreview {
        schema_version: REPORT_SCHEMA_VERSION,
        scope: unsorted.scope,
        in_scope_files: Vec::new(),
        excluded_files: Vec::new(),
        excluded_sites: Vec::new(),
        candidate_mutants: Vec::new(),
        skips_by_category: SkipsByCategory::default(),
        skips_by_file: BTreeMap::new(),
        excluded_targets: ExcludedTargetsSummary::default(),
        user_exclusions: UserExclusionSummary::default(),
        would_decline: false,
        declined_reason: None,
    };
    assert!(matches!(
        preview.validate(),
        Err(SchemaError::InvariantViolation { .. })
    ));
}

#[test]
fn v5_lib_and_timeout_policy_config_exit_table_and_report_validation() {
    let defaults = ResolvedRunConfig::resolve(None, &CliConfigOverrides::default()).unwrap();
    assert!(!defaults.test_lib);
    assert!(!defaults.timeout_as_caught);

    let toml_cfg = ProjectConfig::from_toml_reader(
        b"schema_version = 1\ntest_lib = true\ntimeout_as_caught = true\n" as &[u8],
    )
    .unwrap();
    let from_file =
        ResolvedRunConfig::resolve(Some(&toml_cfg), &CliConfigOverrides::default()).unwrap();
    assert!(from_file.test_lib);
    assert!(from_file.timeout_as_caught);

    let cli_override = CliConfigOverrides {
        test_lib: Some(false),
        timeout_as_caught: Some(false),
        ..CliConfigOverrides::default()
    };
    let overridden = ResolvedRunConfig::resolve(Some(&toml_cfg), &cli_override).unwrap();
    assert!(!overridden.test_lib);
    assert!(!overridden.timeout_as_caught);

    assert_eq!(score_formula_for_policy(false), DEFAULT_SCORE_FORMULA);
    assert_eq!(
        score_formula_for_policy(true),
        TIMEOUT_AS_CAUGHT_SCORE_FORMULA
    );
    assert_eq!(
        TIMEOUT_AS_CAUGHT_SCORE_FORMULA,
        "(caught + timeout) / viable"
    );

    let v_timeout_only = VerdictSummary {
        caught: 3,
        timeout: 1,
        ..VerdictSummary::default()
    };
    assert_eq!(v_timeout_only.effective_mutation_score(false), Some(75.0));
    assert_eq!(v_timeout_only.effective_mutation_score(true), Some(100.0));

    let (code_default, gate_default) =
        evaluate_run_exit_code_with_policy(false, false, &v_timeout_only, None, false);
    assert_eq!(code_default, ExitCode::Timeout);
    assert_eq!(gate_default, None);

    let (code_opt_in, gate_opt_in) =
        evaluate_run_exit_code_with_policy(false, false, &v_timeout_only, None, true);
    assert_eq!(code_opt_in, ExitCode::Success);
    assert_eq!(gate_opt_in, None);

    let t80 = Some(ScoreThreshold::try_from(80.0).unwrap());
    let (code_g_def, gate_g_def) =
        evaluate_run_exit_code_with_policy(false, false, &v_timeout_only, t80, false);
    assert_eq!(code_g_def, ExitCode::MissedMutant);
    assert_eq!(gate_g_def.unwrap().status, GateStatus::Failed);
    assert_eq!(gate_g_def.unwrap().actual_score, Some(75.0));

    let (code_g_opt, gate_g_opt) =
        evaluate_run_exit_code_with_policy(false, false, &v_timeout_only, t80, true);
    assert_eq!(code_g_opt, ExitCode::Success);
    assert_eq!(gate_g_opt.unwrap().status, GateStatus::Passed);
    assert_eq!(gate_g_opt.unwrap().actual_score, Some(100.0));

    let v_missed_and_timeout = VerdictSummary {
        caught: 4,
        missed: 1,
        timeout: 1,
        ..VerdictSummary::default()
    };
    let (code_missed, _) =
        evaluate_run_exit_code_with_policy(false, false, &v_missed_and_timeout, None, true);
    assert_eq!(code_missed, ExitCode::MissedMutant);

    let v_nocov_and_timeout = VerdictSummary {
        caught: 4,
        no_coverage: 1,
        timeout: 1,
        ..VerdictSummary::default()
    };
    let (code_nocov, _) =
        evaluate_run_exit_code_with_policy(false, false, &v_nocov_and_timeout, None, true);
    assert_eq!(code_nocov, ExitCode::MissedMutant);

    let (code_declined, gate_declined) =
        evaluate_run_exit_code_with_policy(false, true, &v_timeout_only, t80, true);
    assert_eq!(code_declined, ExitCode::Declined);
    assert_eq!(gate_declined.unwrap().status, GateStatus::NotEvaluated);

    let (code_base, gate_base) =
        evaluate_run_exit_code_with_policy(true, true, &v_timeout_only, t80, true);
    assert_eq!(code_base, ExitCode::BaselineFailure);
    assert_eq!(gate_base.unwrap().status, GateStatus::NotEvaluated);

    let mut report = sample_report();
    report.scope.test_lib = true;
    report.scope.timeout_as_caught = true;
    report.verdicts = v_timeout_only;
    report.total = v_timeout_only.total();
    report.score_formula = TIMEOUT_AS_CAUGHT_SCORE_FORMULA.to_owned();
    report.mutation_score = v_timeout_only.effective_mutation_score(true);
    report.killed_including_timeout = v_timeout_only.killed_including_timeout_score();
    report.caught_over_tested = v_timeout_only.caught_over_tested_score();
    let (expected_exit, expected_gate) =
        evaluate_run_exit_code_with_policy(false, false, &v_timeout_only, t80, true);
    report.exit_code = expected_exit;
    report.verification_gate = expected_gate;
    report.validate().unwrap();

    let mut legacy_val = serde_json::to_value(sample_report()).unwrap();
    legacy_val["scope"]
        .as_object_mut()
        .unwrap()
        .remove("test_lib");
    legacy_val["scope"]
        .as_object_mut()
        .unwrap()
        .remove("timeout_as_caught");
    let legacy_parsed =
        RunReport::from_json_reader(serde_json::to_vec(&legacy_val).unwrap().as_slice()).unwrap();
    assert!(!legacy_parsed.scope.test_lib);
    assert!(!legacy_parsed.scope.timeout_as_caught);

    let mut bad_formula = report.clone();
    bad_formula.score_formula = DEFAULT_SCORE_FORMULA.to_owned();
    assert!(matches!(
        bad_formula.validate(),
        Err(SchemaError::InvariantViolation { .. })
    ));

    let mut bad_score = report.clone();
    bad_score.mutation_score = v_timeout_only.effective_mutation_score(false);
    assert!(matches!(
        bad_score.validate(),
        Err(SchemaError::InvariantViolation { .. })
    ));
}

#[cfg(feature = "schema")]
#[test]
fn v5_lib_and_timeout_policy_offline_draft_2020_12_schema() {
    let cfg_schema = serde_json::to_value(schemars::schema_for!(ProjectConfig)).unwrap();
    let report_schema = serde_json::to_value(schemars::schema_for!(RunReport)).unwrap();
    let preview_schema = serde_json::to_value(schemars::schema_for!(DryRunPreview)).unwrap();

    let cfg_props = cfg_schema["properties"].as_object().unwrap();
    assert!(cfg_props.contains_key("test_lib"));
    assert!(cfg_props.contains_key("timeout_as_caught"));

    let cfg = ProjectConfig::from_toml_reader(
        b"schema_version = 1\ntest_lib = true\ntimeout_as_caught = true\n" as &[u8],
    )
    .unwrap();
    let cfg_validator = jsonschema::draft202012::new(&cfg_schema).unwrap();
    assert!(cfg_validator.is_valid(&serde_json::to_value(&cfg).unwrap()));
    assert!(!cfg_validator.is_valid(&serde_json::json!({
        "schema_version": 1,
        "test_lib": "yes"
    })));
    assert!(!cfg_validator.is_valid(&serde_json::json!({
        "schema_version": 1,
        "timeout_as_caught": 1
    })));

    let v_timeout = VerdictSummary {
        caught: 2,
        timeout: 2,
        ..VerdictSummary::default()
    };
    let mut report = sample_report();
    report.scope.test_lib = true;
    report.scope.timeout_as_caught = true;
    report.verdicts = v_timeout;
    report.total = v_timeout.total();
    report.score_formula = TIMEOUT_AS_CAUGHT_SCORE_FORMULA.to_owned();
    report.mutation_score = v_timeout.effective_mutation_score(true);
    report.killed_including_timeout = v_timeout.killed_including_timeout_score();
    report.caught_over_tested = v_timeout.caught_over_tested_score();
    let (ec, gate) =
        evaluate_run_exit_code_with_policy(false, false, &v_timeout, report.scope.min_score, true);
    report.exit_code = ec;
    report.verification_gate = gate;

    let report_validator = jsonschema::draft202012::new(&report_schema).unwrap();
    assert!(report_validator.is_valid(&serde_json::to_value(&report).unwrap()));

    let preview = DryRunPreview {
        schema_version: REPORT_SCHEMA_VERSION,
        scope: report.scope,
        in_scope_files: Vec::new(),
        excluded_files: Vec::new(),
        excluded_sites: Vec::new(),
        candidate_mutants: Vec::new(),
        skips_by_category: SkipsByCategory::default(),
        skips_by_file: BTreeMap::new(),
        excluded_targets: ExcludedTargetsSummary::default(),
        user_exclusions: UserExclusionSummary::default(),
        would_decline: false,
        declined_reason: None,
    };
    let preview_validator = jsonschema::draft202012::new(&preview_schema).unwrap();
    assert!(preview_validator.is_valid(&serde_json::to_value(&preview).unwrap()));
}

#[test]
fn scratch_reuse_config_defaults_true_and_cli_overrides_toml() {
    let defaults = ResolvedRunConfig::resolve(None, &CliConfigOverrides::default()).unwrap();
    assert!(defaults.scratch_reuse);

    let cfg_false =
        ProjectConfig::from_toml_reader(b"schema_version = 1\nscratch_reuse = false\n" as &[u8])
            .unwrap();
    assert_eq!(cfg_false.scratch_reuse, Some(false));
    let resolved_false =
        ResolvedRunConfig::resolve(Some(&cfg_false), &CliConfigOverrides::default()).unwrap();
    assert!(!resolved_false.scratch_reuse);

    let cli_true = CliConfigOverrides {
        scratch_reuse: Some(true),
        ..CliConfigOverrides::default()
    };
    let resolved_override_true = ResolvedRunConfig::resolve(Some(&cfg_false), &cli_true).unwrap();
    assert!(resolved_override_true.scratch_reuse);

    let cfg_true =
        ProjectConfig::from_toml_reader(b"schema_version = 1\nscratch_reuse = true\n" as &[u8])
            .unwrap();
    let cli_false = CliConfigOverrides {
        scratch_reuse: Some(false),
        ..CliConfigOverrides::default()
    };
    let resolved_override_false = ResolvedRunConfig::resolve(Some(&cfg_true), &cli_false).unwrap();
    assert!(!resolved_override_false.scratch_reuse);

    assert!(matches!(
        ProjectConfig::from_toml_reader(b"schema_version = 1\nscratch_reuse = \"no\"\n" as &[u8]),
        Err(ConfigError::ParseFailed { .. })
    ));
}

#[cfg(feature = "schema")]
#[test]
fn scratch_reuse_project_config_draft_2020_12_schema() {
    let cfg_schema = serde_json::to_value(schemars::schema_for!(ProjectConfig)).unwrap();
    let cfg_props = cfg_schema["properties"].as_object().unwrap();
    assert!(cfg_props.contains_key("scratch_reuse"));

    let validator = jsonschema::draft202012::new(&cfg_schema).unwrap();
    let valid =
        ProjectConfig::from_toml_reader(b"schema_version = 1\nscratch_reuse = false\n" as &[u8])
            .unwrap();
    assert!(validator.is_valid(&serde_json::to_value(&valid).unwrap()));
    assert!(!validator.is_valid(&serde_json::json!({
        "schema_version": 1,
        "scratch_reuse": "false"
    })));
}

#[test]
fn test_table_and_expansion_budget_helper_accessors_and_error_guards() {
    use turtles_model::{ExpansionBudget, IndexedOutcomeRecord, TestNameTable};

    let mut budget = ExpansionBudget::default();
    assert_eq!(budget.entries_used(), 0);
    assert_eq!(budget.bytes_used(), 0);
    let k1 = CanonicalTestKey::from_parts("demo", "lib", "demo", "t_alpha").unwrap();
    let k2 = CanonicalTestKey::from_parts("demo", "lib", "demo", "t_beta").unwrap();
    budget.charge_test(&k1).unwrap();
    assert_eq!(budget.entries_used(), 1);
    assert_eq!(budget.bytes_used(), k1.as_str().len());

    let empty = TestNameTable::new();
    assert!(empty.is_empty());
    assert_eq!(empty.total_bytes(), 0);
    assert_eq!(empty, TestNameTable::new());

    let strict = TestNameTable::from_keys_strict(vec![k1.clone(), k2.clone()]).unwrap();
    assert!(!strict.is_empty());
    assert_eq!(strict.total_bytes(), k1.as_str().len() + k2.as_str().len());
    assert!(TestNameTable::from_keys_strict(vec![k1.clone(), k1.clone()]).is_err());
    assert!(
        strict
            .build_chunks_from_offset_within_line_limit(strict.len() + 1, 1024)
            .is_err()
    );

    let rec = IndexedOutcomeRecord {
        schema_version: OUTCOME_SCHEMA_VERSION,
        mutant_id: Some(MutantId::try_from(1).unwrap()),
        fingerprint: Fingerprint::try_from("a".repeat(64)).unwrap(),
        cache_key: None,
        file: WorkspaceRelPath::try_from("src/lib.rs").unwrap(),
        line: 1,
        column: Some(1),
        end_line: Some(1),
        end_column: Some(5),
        operator: "+".to_owned(),
        replacement: "-".to_owned(),
        verdict: Verdict::Caught,
        duration_ms: 5,
        killing_test_idx: Some(0),
        reaching_test_indices: vec![0, 1],
        cached: false,
        status_reason: None,
        source_snippet: Some("a + b".to_owned()),
        enclosing_item_path: Some("add".to_owned()),
        execution_mode: ExecutionMode::SingleBuildSchemata,
        not_infected: false,
    };
    let stripped = rec.without_reaching_indices();
    assert!(stripped.reaching_test_indices.is_empty());
    assert_eq!(stripped.killing_test_idx, Some(0));
}
