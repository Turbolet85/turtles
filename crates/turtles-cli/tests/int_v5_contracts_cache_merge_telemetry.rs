//! Cross-crate integration tests for `turtles` 0.5.0 contracts:
//! - Framed BLAKE3 verdict cache keys & `VerdictCacheSession` domain separation + `min_score` exclusion
//! - `WARM_INDEX_SCHEMA_VERSION = 7` manual codec round-trip, fail-closed checks, and v6 fallback
//! - Lossless shard-merge parity & cross-shard conflict rejection for 0.5.0 summaries and gates
//! - `0.4.1 -> 0.5.0` `ScoreSeriesBreak` (`[SkipRuleChanged, SchemaVersionChanged]`) metric emission
//! - End-to-end preservation of all 24 new `0.5.0` scrubbed telemetry keys
//! - Enforcement of zero direct `serde` dependency or `serde` derives in `turtles-exec`.

mod common;

use std::collections::BTreeMap;
use std::fs;
use std::path::PathBuf;

use clap_verbosity_flag::{InfoLevel, Verbosity};
use common::{parse_diagnostics_stream, sum_metric_counter};
use opentelemetry::metrics::MeterProvider as _;
use opentelemetry_sdk::metrics::{ManualReader, SdkMeterProvider};
use serde_json::Value as JsonValue;
use turtles_cli::{DeploymentEnvironment, TelemetryConfig, init_stage1_scoped};
use turtles_exec::{
    CACHE_FORMAT_VERSION, CacheKeyEnvironment, CacheMetrics, DiscoverOptions,
    SourceCategoryDigests, VerdictCacheSession, WARM_INDEX_SCHEMA_VERSION, WarmProbeOutcome,
    WarmProbeRequest, WarmRunSnapshot, WarmScopeDescriptor, WarmViableMutant,
    WorkspaceSourceSnapshot, compute_verdict_cache_key, discover_workspace,
    empty_mirrored_sibling_assets_blake3, hash_mirrored_sibling_assets, hash_reaching_test_inputs,
    hash_workspace_and_sibling_sources, persist_warm_snapshot, resolve_warm_cache_prebuild,
    shard_for_workspace_file,
};
use turtles_model::{
    BaselineSummary, CACHE_ENTRY_SCHEMA_VERSION, CacheEntry, CacheKey, CanonicalTestKey,
    ConstFallbackSummary, DEFAULT_SCORE_FORMULA, ExcludedTargetsSummary, ExecutionMode, ExitCode,
    Fingerprint, GateStatus, MAX_JSON_NESTING_DEPTH, MutantId, OUTCOME_SCHEMA_VERSION,
    OutcomeRecord, REPORT_SCHEMA_VERSION, ReachGraph, Rfc3339Utc, RunReport, RunScope,
    SCORE_SERIES_SCHEMA_VERSION, ScoreSeriesBreakReason, ScoreThreshold, ShardSpec,
    SkipsByCategory, UserExclusionSummary, Verdict, VerdictSummary, VerificationGate,
    WeakMutationSummary, WorkspaceRelPath, compute_viable_set_digest, evaluate_run_exit_code,
};
use turtles_report::{
    MergeOutputPaths, ReportError, ReportMetrics, merge_shard_inputs, write_run_artifacts_atomic,
};
use turtles_rewrite::{
    OperatorRegistry, RewriteMetrics, SKIP_RULE_VERSION, ScoreSeriesDescriptor,
    detect_and_record_score_series_breaks,
};

fn fp(ch: char) -> Fingerprint {
    Fingerprint::try_from(ch.to_string().repeat(64)).expect("valid fingerprint")
}

fn ck(ch: char) -> CacheKey {
    CacheKey::try_from(ch.to_string().repeat(64)).expect("valid cache key")
}

fn rel(s: &str) -> WorkspaceRelPath {
    WorkspaceRelPath::try_from(s).expect("valid rel path")
}

fn base_cache_env() -> CacheKeyEnvironment {
    CacheKeyEnvironment {
        cache_format_version: CACHE_FORMAT_VERSION,
        turtles_version: env!("CARGO_PKG_VERSION").to_owned(),
        rustc_version_verbose: "rustc 1.100.0".to_owned(),
        target_triple: "x86_64-unknown-linux-gnu".to_owned(),
        cargo_profile: "test".to_owned(),
        sorted_cargo_features: Vec::new(),
        all_features: false,
        no_default_features: false,
        encoded_rustflags_blake3: ck('1'),
        cargo_lock_blake3: ck('2'),
        source_snapshot: WorkspaceSourceSnapshot {
            workspace_file_hashes: BTreeMap::new(),
            sibling_file_hashes: BTreeMap::new(),
            combined_sources_blake3: ck('3'),
            category_digests: SourceCategoryDigests {
                manifests_blake3: ck('4'),
                build_scripts_blake3: ck('5'),
                rust_sources_blake3: ck('6'),
                test_sources_blake3: ck('7'),
                assets_blake3: ck('8'),
                cargo_config_blake3: ck('a'),
                path_deps_blake3: ck('b'),
                toolchain_files_blake3: ck('c'),
            },
        },
        member_dir_prefixes: BTreeMap::new(),
        build_packages: vec!["demo".to_owned()],
        test_packages: Vec::new(),
        test_workspace: false,
        exclude_files: Vec::new(),
        include_re: Vec::new(),
        exclude_re: Vec::new(),
        test_filters: Vec::new(),
        exclude_tests: Vec::new(),
        operators: Vec::new(),
        exclude_operators: Vec::new(),
        execution_mode: ExecutionMode::SingleBuildSchemata,
        weak_mutation_enabled: true,
        test_targets: Vec::new(),
        test_lib: false,
        manifest_path: None,
        mirrored_sibling_assets_blake3: empty_mirrored_sibling_assets_blake3(),
    }
}

fn make_outcome(
    id: u32,
    seed: char,
    verdict: Verdict,
    mode: ExecutionMode,
    not_infected: bool,
) -> OutcomeRecord {
    OutcomeRecord {
        schema_version: OUTCOME_SCHEMA_VERSION,
        mutant_id: Some(MutantId::try_from(id).unwrap()),
        fingerprint: fp(seed),
        cache_key: None,
        file: rel("src/lib.rs"),
        line: id,
        column: Some(1),
        end_line: Some(id),
        end_column: Some(5),
        operator: "+".to_owned(),
        replacement: "-".to_owned(),
        verdict,
        duration_ms: 5,
        killing_test: (verdict == Verdict::Caught)
            .then(|| CanonicalTestKey::from_parts("demo", "lib", "demo", "tests::kill").unwrap()),
        reaching_tests: Vec::new(),
        cached: false,
        status_reason: None,
        source_snippet: Some("a + b".to_owned()),
        enclosing_item_path: Some(format!("demo::fn_{id}")),
        execution_mode: mode,
        not_infected,
    }
}

#[test]
fn cache_key_domain_separation_and_warm_cache_v7_reuse_across_min_score() {
    assert_eq!(CACHE_FORMAT_VERSION, 2);
    assert_eq!(CACHE_ENTRY_SCHEMA_VERSION, 1);
    assert_eq!(WARM_INDEX_SCHEMA_VERSION, 8);

    let mutant_fp = fp('a');
    let unit_hash = ck('9');
    let reach_hash = ck('b');
    let base = base_cache_env();
    let k_base = compute_verdict_cache_key(&base, &mutant_fp, "+", "-", &unit_hash, &reach_hash);

    // Every new 0.5.0 cache-key dimension alters the verdict cache key cleanly.
    let mut env_mode = base.clone();
    env_mode.execution_mode = ExecutionMode::TwoStageHybrid;
    assert_ne!(
        compute_verdict_cache_key(&env_mode, &mutant_fp, "+", "-", &unit_hash, &reach_hash),
        k_base
    );

    let mut env_wm = base.clone();
    env_wm.weak_mutation_enabled = false;
    assert_ne!(
        compute_verdict_cache_key(&env_wm, &mutant_fp, "+", "-", &unit_hash, &reach_hash),
        k_base
    );

    let mut env_targets = base.clone();
    env_targets.test_targets = vec!["int_suite".to_owned()];
    assert_ne!(
        compute_verdict_cache_key(&env_targets, &mutant_fp, "+", "-", &unit_hash, &reach_hash),
        k_base
    );

    let mut env_manifest = base.clone();
    env_manifest.manifest_path = Some(rel("crates/demo/Cargo.toml"));
    assert_ne!(
        compute_verdict_cache_key(&env_manifest, &mutant_fp, "+", "-", &unit_hash, &reach_hash),
        k_base
    );

    let mut env_assets = base.clone();
    let asset_digest =
        hash_mirrored_sibling_assets(&[("fixtures/a.bin".to_owned(), b"payload".to_vec())]);
    env_assets.mirrored_sibling_assets_blake3 = asset_digest.clone();
    assert_ne!(
        compute_verdict_cache_key(&env_assets, &mutant_fp, "+", "-", &unit_hash, &reach_hash),
        k_base
    );

    // Build a real minimal Cargo workspace in a temp dir for prebuild warm-cache v7 testing.
    let ws = tempfile::tempdir().unwrap();
    fs::create_dir_all(ws.path().join("src")).unwrap();
    fs::write(
        ws.path().join("Cargo.toml"),
        "[package]\nname = \"demo\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    )
    .unwrap();
    fs::write(
        ws.path().join("src/lib.rs"),
        "pub fn add(a: i32, b: i32) -> i32 { a + b }\n",
    )
    .unwrap();

    let target_ws = discover_workspace(ws.path(), &DiscoverOptions::default()).unwrap();
    let cache_rel = rel(".turtles/cache");
    let output_rel = rel("target/turtles");
    let reader = ManualReader::builder().build();
    let provider = SdkMeterProvider::builder().with_reader(reader).build();
    let metrics = CacheMetrics::new(&provider.meter("turtles.v5.cache"));

    let scope = WarmScopeDescriptor {
        selected_packages: vec!["demo".to_owned()],
        build_packages: vec!["demo".to_owned()],
        test_packages: Vec::new(),
        test_workspace: false,
        features: Vec::new(),
        all_features: false,
        no_default_features: false,
        selected_files: Vec::new(),
        exclude_files: Vec::new(),
        include_re: Vec::new(),
        exclude_re: Vec::new(),
        test_filters: Vec::new(),
        exclude_tests: Vec::new(),
        operators: Vec::new(),
        exclude_operators: Vec::new(),
        is_scoped: true,
        allow_unsafe: false,
        exclude_flaky: false,
        max_prune_iterations: 8,
        max_mutants: None,
        timeout_multiplier_bits: 5.0_f64.to_bits(),
        min_timeout_ms: 5_000,
        diff_scoped: false,
        diff_scope_blake3: None,
        equivalents_blake3: None,
        execution_mode: ExecutionMode::SingleBuildSchemata,
        weak_mutation_enabled: true,
        test_targets: vec!["lib".to_owned()],
        test_lib: false,
        manifest_path: Some(rel("Cargo.toml")),
        extra_sibling_assets: vec!["fixtures/a.bin".to_owned()],
    };

    let mutant_id = MutantId::try_from(1).unwrap();
    let shard_desc = shard_for_workspace_file(&target_ws, "demo", &rel("src/lib.rs"));
    let mut mutant_shards = BTreeMap::new();
    mutant_shards.insert(mutant_id, shard_desc.clone());

    let rustflags_hash = ck('c');
    let session = VerdictCacheSession::open_for_workspace(
        &target_ws,
        None,
        &cache_rel,
        &output_rel,
        "rustc 1.100.0".to_owned(),
        "x86_64-unknown-linux-gnu".to_owned(),
        "test",
        Vec::new(),
        rustflags_hash.clone(),
        mutant_shards,
        Some(metrics.clone()),
    )
    .unwrap()
    .with_build_packages(vec!["demo".to_owned()])
    .with_execution_mode(ExecutionMode::SingleBuildSchemata)
    .with_weak_mutation_enabled(true)
    .with_test_targets(vec!["lib".to_owned()])
    .with_manifest_path(Some(rel("Cargo.toml")))
    .with_mirrored_sibling_assets_blake3(asset_digest.clone());

    let live_sources =
        hash_workspace_and_sibling_sources(&target_ws, &cache_rel, &output_rel, None).unwrap();
    let unit_source_hash = live_sources
        .workspace_file_hash("src/lib.rs")
        .expect("src/lib.rs hash")
        .clone();
    let empty_reach = ReachGraph::default();
    let empty_reach_hash = hash_reaching_test_inputs(
        mutant_id,
        &empty_reach,
        &BTreeMap::new(),
        &session.environment().member_dir_prefixes,
        &live_sources,
    );
    let cache_key = compute_verdict_cache_key(
        session.environment(),
        &mutant_fp,
        "+",
        "-",
        &unit_source_hash,
        &empty_reach_hash,
    );
    let entry = CacheEntry {
        schema_version: CACHE_ENTRY_SCHEMA_VERSION,
        cache_key,
        fingerprint: mutant_fp.clone(),
        verdict: Verdict::Missed,
        killing_test: None,
        duration_ms: 7,
        recorded_at: Rfc3339Utc::try_from("2026-12-13T12:00:00Z").unwrap(),
    };
    session
        .store()
        .append_and_maybe_compact(&shard_desc, &entry)
        .unwrap();

    let snapshot = WarmRunSnapshot {
        schema_version: WARM_INDEX_SCHEMA_VERSION,
        cache_format_version: CACHE_FORMAT_VERSION,
        turtles_version: env!("CARGO_PKG_VERSION").to_owned(),
        skip_rule_version: SKIP_RULE_VERSION,
        report_schema_version: REPORT_SCHEMA_VERSION,
        scope_key: scope.scope_key(),
        rustc_version_verbose: "rustc 1.100.0".to_owned(),
        target_triple: "x86_64-unknown-linux-gnu".to_owned(),
        cargo_profile: "test".to_owned(),
        sorted_cargo_features: Vec::new(),
        all_features: false,
        no_default_features: false,
        test_packages: Vec::new(),
        test_workspace: false,
        operators: Vec::new(),
        exclude_operators: Vec::new(),
        execution_mode: ExecutionMode::SingleBuildSchemata,
        weak_mutation_enabled: true,
        test_targets: vec!["lib".to_owned()],
        test_lib: false,
        manifest_path: Some(rel("Cargo.toml")),
        extra_sibling_assets: vec!["fixtures/a.bin".to_owned()],
        mirrored_sibling_assets_blake3: asset_digest.clone(),
        encoded_rustflags_blake3: rustflags_hash.clone(),
        has_lockfile: target_ws.has_lockfile,
        cargo_lock_blake3: session.environment().cargo_lock_blake3.clone(),
        combined_sources_blake3: live_sources.combined_sources_blake3.clone(),
        diff_scoped: false,
        baseline_summary: BaselineSummary {
            ready: true,
            passed: true,
            tests_total: 2,
            failed_tests: Vec::new(),
            excluded_flaky_tests: Vec::new(),
            duration_ms: 10,
        },
        skips_by_category: SkipsByCategory::default(),
        excluded_inline_test_items: 0,
        user_exclusions: UserExclusionSummary::default(),
        const_fallback: ConstFallbackSummary::default(),
        weak_mutation: WeakMutationSummary {
            enabled: true,
            probed_sites: 1,
            infected_sites: 0,
            uninfected_short_circuited: 1,
            ipc_fallback_full_exec: 0,
        },
        unviable_outcomes: Vec::new(),
        equivalent_outcomes: Vec::new(),
        viable_mutants: vec![WarmViableMutant {
            mutant_id,
            fingerprint: mutant_fp,
            package: "demo".to_owned(),
            file: rel("src/lib.rs"),
            byte_start: 35,
            byte_end: 40,
            line: 1,
            column: Some(36),
            end_line: Some(1),
            end_column: Some(41),
            operator: "+".to_owned(),
            replacement: "-".to_owned(),
            source_snippet: "a + b".to_owned(),
            enclosing_item_path: "add".to_owned(),
            reaching_tests: Vec::new(),
            reaching_test_packages: Vec::new(),
            execution_mode: ExecutionMode::SingleBuildSchemata,
            not_infected: true,
            uncached_transient: false,
        }],
        compiled_scratch: None,
    };
    let encoded = snapshot.to_json_bytes().unwrap();
    assert_eq!(
        WarmRunSnapshot::from_json_bytes(&encoded).unwrap(),
        snapshot
    );

    // Reject unknown field & >128 nesting depth in manual codec.
    let mut bad_unknown: JsonValue = serde_json::from_slice(&encoded).unwrap();
    bad_unknown
        .as_object_mut()
        .unwrap()
        .insert("unexpected_v7_key".to_owned(), JsonValue::Bool(true));
    assert!(WarmRunSnapshot::from_json_bytes(&serde_json::to_vec(&bad_unknown).unwrap()).is_err());

    let deep = format!(
        "{}{}",
        "[".repeat(MAX_JSON_NESTING_DEPTH + 1),
        "]".repeat(MAX_JSON_NESTING_DEPTH + 1)
    );
    assert!(WarmRunSnapshot::from_json_bytes(deep.as_bytes()).is_err());

    // Persist warm snapshot, resolve prebuild, and verify changing min_score reuses the same verdicts
    // while freshly evaluating VerificationGate & ExitCode.
    persist_warm_snapshot(ws.path(), &cache_rel, &scope, &snapshot, Some(&metrics)).unwrap();
    let probe_req = WarmProbeRequest {
        workspace: &target_ws,
        cache_dir: &cache_rel,
        output_dir: &output_rel,
        scope: &scope,
        shard: None,
        rustc_version_verbose: "rustc 1.100.0",
        target_triple: "x86_64-unknown-linux-gnu",
        cargo_profile: "test",
        sorted_cargo_features: &[],
        all_features: false,
        no_default_features: false,
        encoded_rustflags_blake3: &rustflags_hash,
        mirrored_sibling_assets_blake3: &asset_digest,
        skip_rule_version: SKIP_RULE_VERSION,
        report_schema_version: REPORT_SCHEMA_VERSION,
        metrics: Some(&metrics),
    };
    let hit = match resolve_warm_cache_prebuild(&probe_req).unwrap() {
        WarmProbeOutcome::Hit(res) => res,
        WarmProbeOutcome::PartialHit(_) | WarmProbeOutcome::Fallback => {
            panic!("expected warm cache hit")
        }
    };
    assert_eq!(hit.viable_outcomes.len(), 1);
    assert!(hit.viable_outcomes[0].not_infected);
    assert_eq!(hit.weak_mutation.uninfected_short_circuited, 1);

    let mut verdicts = VerdictSummary::default();
    for o in &hit.viable_outcomes {
        verdicts.record(o.verdict);
    }
    let (code_pass, gate_pass) = evaluate_run_exit_code(
        false,
        false,
        &verdicts,
        Some(ScoreThreshold::try_from(0.0).unwrap()),
    );
    assert_eq!(code_pass, ExitCode::Success);
    assert_eq!(gate_pass.unwrap().status, GateStatus::Passed);

    let (code_fail, gate_fail) = evaluate_run_exit_code(
        false,
        false,
        &verdicts,
        Some(ScoreThreshold::try_from(50.0).unwrap()),
    );
    assert_eq!(code_fail, ExitCode::MissedMutant);
    assert_eq!(gate_fail.unwrap().status, GateStatus::Failed);

    // Prior-version v6 warm snapshot on disk triggers clean Fallback (no error).
    let mut v6_val: JsonValue = serde_json::from_slice(&encoded).unwrap();
    v6_val["schema_version"] = JsonValue::from(6_u32);
    let warm_path = ws
        .path()
        .join(".turtles/cache")
        .join(scope.snapshot_rel_path().as_str());
    fs::write(&warm_path, serde_json::to_vec(&v6_val).unwrap()).unwrap();
    assert!(matches!(
        resolve_warm_cache_prebuild(&probe_req).unwrap(),
        WarmProbeOutcome::Fallback
    ));
}

#[test]
fn shard_merge_recomputes_v050_summaries_gate_and_rejects_conflicts() {
    let ws = tempfile::tempdir().unwrap();
    let reader = ManualReader::builder().build();
    let provider = SdkMeterProvider::builder().with_reader(reader).build();
    let metrics = ReportMetrics::new(&provider.meter("turtles.v5.merge"));

    let o1 = make_outcome(
        1,
        '1',
        Verdict::Caught,
        ExecutionMode::SingleBuildSchemata,
        false,
    );
    let o2 = make_outcome(
        2,
        '2',
        Verdict::Caught,
        ExecutionMode::ConstFnFallback,
        false,
    );
    let o3 = make_outcome(
        3,
        '3',
        Verdict::Caught,
        ExecutionMode::SingleBuildSchemata,
        false,
    );
    let o4 = make_outcome(
        4,
        '4',
        Verdict::Missed,
        ExecutionMode::SingleBuildSchemata,
        true,
    );
    let set_digest = compute_viable_set_digest(
        [&o1, &o2, &o3, &o4]
            .into_iter()
            .map(|o| (o.mutant_id.unwrap(), &o.fingerprint)),
    );

    let min_score = Some(ScoreThreshold::try_from(75.0).unwrap());
    let build_shard = |idx: u32, outcomes: &[OutcomeRecord]| -> RunReport {
        let mut verdicts = VerdictSummary::default();
        for o in outcomes {
            verdicts.record(o.verdict);
        }
        let (exit_code, verification_gate) =
            evaluate_run_exit_code(false, false, &verdicts, min_score);
        let const_fb = outcomes
            .iter()
            .filter(|o| o.execution_mode == ExecutionMode::ConstFnFallback)
            .count() as u64;
        let not_inf = outcomes.iter().filter(|o| o.not_infected).count() as u64;
        let inf = outcomes
            .iter()
            .filter(|o| {
                o.execution_mode == ExecutionMode::SingleBuildSchemata
                    && matches!(
                        o.verdict,
                        Verdict::Caught | Verdict::Missed | Verdict::Timeout
                    )
                    && !o.not_infected
            })
            .count() as u64;
        RunReport {
            schema_version: REPORT_SCHEMA_VERSION,
            generated_at: Rfc3339Utc::try_from("2026-12-13T12:00:00Z").unwrap(),
            execution_mode: ExecutionMode::TwoStageHybrid,
            exit_code,
            baseline: BaselineSummary {
                ready: true,
                passed: true,
                tests_total: 4,
                failed_tests: Vec::new(),
                excluded_flaky_tests: Vec::new(),
                duration_ms: 10,
            },
            scope: RunScope {
                mode: ExecutionMode::TwoStageHybrid,
                shard: Some(ShardSpec::new(idx, 2).unwrap()),
                shard_viable_total: Some(4),
                shard_set_digest: Some(set_digest.clone()),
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
                test_targets: vec!["lib".to_owned()],
                test_lib: false,
                manifest_path: Some(rel("Cargo.toml")),
                weak_mutation_enabled: true,
                min_score,
                timeout_as_caught: false,
                extra_sibling_assets: vec!["fixtures/a.bin".to_owned()],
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
            equivalent_ids: Vec::new(),
            operator_set_digest: Some(fp('d')),
            skip_rule_version: Some(SKIP_RULE_VERSION),
            const_fallback: ConstFallbackSummary {
                const_fns_stripped: 3,
                const_fns_restored_e0015: 1,
                fallback_mutants_executed: const_fb,
                fallback_e0080_caught: const_fb,
                fallback_unviable: 0,
                fallback_timeouts: 0,
            },
            weak_mutation: WeakMutationSummary {
                enabled: true,
                probed_sites: 3,
                infected_sites: inf,
                uninfected_short_circuited: not_inf,
                ipc_fallback_full_exec: 0,
            },
            verification_gate,
        }
    };

    let s1_outcomes = vec![o1, o2];
    let s2_outcomes = vec![o3, o4];
    let r1 = build_shard(1, &s1_outcomes);
    let r2 = build_shard(2, &s2_outcomes);
    // Shard 2 alone has 1/2 = 50% < 75% (Failed), while combined 3/4 = 75% >= 75% (Passed!).
    assert_eq!(r2.exit_code, ExitCode::MissedMutant);
    assert_eq!(
        r2.verification_gate.as_ref().unwrap().status,
        GateStatus::Failed
    );

    let s1_dir = rel("s1");
    let s2_dir = rel("s2");
    write_run_artifacts_atomic(ws.path(), &s1_dir, &r1, &s1_outcomes).unwrap();
    write_run_artifacts_atomic(ws.path(), &s2_dir, &r2, &s2_outcomes).unwrap();

    let merged_out = MergeOutputPaths::from_output_dir(rel("merged")).unwrap();
    let merged = merge_shard_inputs(ws.path(), &[s1_dir.clone(), s2_dir], &merged_out, &metrics)
        .expect("merge succeeds");
    assert_eq!(merged.report.exit_code, ExitCode::Success);
    assert_eq!(
        merged.report.verification_gate,
        Some(VerificationGate {
            min_score: ScoreThreshold::try_from(75.0).unwrap(),
            actual_score: Some(75.0),
            status: GateStatus::Passed,
        })
    );
    assert_eq!(merged.report.const_fallback.const_fns_stripped, 3);
    assert_eq!(merged.report.const_fallback.const_fns_restored_e0015, 1);
    assert_eq!(merged.report.const_fallback.fallback_mutants_executed, 1);
    assert_eq!(merged.report.weak_mutation.uninfected_short_circuited, 1);
    assert_eq!(merged.report.weak_mutation.infected_sites, 2);

    // Cross-shard mismatch on min_score fails closed with zero output created.
    let mut bad_r2 = r2;
    bad_r2.scope.min_score = Some(ScoreThreshold::try_from(90.0).unwrap());
    let (bad_code, bad_gate) =
        evaluate_run_exit_code(false, false, &bad_r2.verdicts, bad_r2.scope.min_score);
    bad_r2.exit_code = bad_code;
    bad_r2.verification_gate = bad_gate;
    let bad_s2_dir = rel("bad_s2");
    write_run_artifacts_atomic(ws.path(), &bad_s2_dir, &bad_r2, &s2_outcomes).unwrap();
    let conflict_out = MergeOutputPaths::from_output_dir(rel("conflict_merged")).unwrap();
    assert!(matches!(
        merge_shard_inputs(ws.path(), &[s1_dir, bad_s2_dir], &conflict_out, &metrics),
        Err(ReportError::MergeAborted { .. })
    ));
    assert!(!ws.path().join("conflict_merged").exists());
}

#[test]
fn upgrade_041_to_050_emits_score_series_break_and_closed_enum_metric() {
    let ws = tempfile::tempdir().unwrap();
    let cfg = TelemetryConfig {
        workspace_root: ws.path().to_path_buf(),
        output_dir: rel("target/turtles/v5-break"),
        deployment_env: DeploymentEnvironment::Ci,
        verbosity: Verbosity::<InfoLevel>::new(1, 0),
        enable_stderr: false,
    };
    let scoped = init_stage1_scoped(&cfg).unwrap();
    let diag_path = scoped.diagnostics_path().to_path_buf();
    let metrics = RewriteMetrics::new(&scoped.meter("turtles-rewrite"));

    let registry = OperatorRegistry::default_v1();
    let prior_041 = ScoreSeriesDescriptor::new(3, 7, false, &registry);
    let current_050 =
        ScoreSeriesDescriptor::new(REPORT_SCHEMA_VERSION, SKIP_RULE_VERSION, false, &registry);
    assert_eq!(SCORE_SERIES_SCHEMA_VERSION, 1);
    assert_eq!(current_050.schema_version(), REPORT_SCHEMA_VERSION);
    assert_eq!(current_050.skip_rule_version(), SKIP_RULE_VERSION);

    let brk = detect_and_record_score_series_breaks(&prior_041, &current_050, Some(&metrics))
        .expect("0.4.1 -> 0.5.0 must emit ScoreSeriesBreak");
    assert_eq!(
        brk.reasons,
        vec![
            ScoreSeriesBreakReason::SkipRuleChanged,
            ScoreSeriesBreakReason::SchemaVersionChanged,
        ]
    );

    scoped.shutdown();

    let records = parse_diagnostics_stream(&diag_path);
    assert_eq!(
        sum_metric_counter(
            &records,
            "turtles.rewrite.score_series_break_total",
            Some(("reason", "skip_rule_changed")),
        ),
        1
    );
    assert_eq!(
        sum_metric_counter(
            &records,
            "turtles.rewrite.score_series_break_total",
            Some(("reason", "schema_version_changed")),
        ),
        1
    );
}

#[test]
fn all_24_v050_telemetry_keys_are_preserved_end_to_end_and_unlisted_dropped() {
    let ws = tempfile::tempdir().unwrap();
    let cfg = TelemetryConfig {
        workspace_root: ws.path().to_path_buf(),
        output_dir: rel("target/turtles"),
        verbosity: Verbosity::<InfoLevel>::new(1, 0),
        deployment_env: DeploymentEnvironment::Local,
        enable_stderr: false,
    };
    let scoped = init_stage1_scoped(&cfg).unwrap();
    let diag_path = scoped.diagnostics_path().to_path_buf();
    tracing::info!(
        target: "turtles_cli",
        stage = "v5_telemetry_probe",
        const_fn_fallback_count = 1_u64,
        const_fn_restored_count = 1_u64,
        const_fn_stripped_count = 2_u64,
        const_fn_trap_caught_count = 1_u64,
        fallback_stage = "stage2_const_fn",
        flake_suspect_kill_ratio = 0.5_f64,
        flake_suspect_test_key = "demo::tests::flaky",
        "gate.actual_score" = 80.0_f64,
        "gate.min_score" = 75.0_f64,
        "gate.status" = "passed",
        mirrored_sibling_assets_count = 1_u64,
        not_infected = true,
        "scope.extra_sibling_assets" = "fixtures/a.bin",
        "scope.manifest_path" = "Cargo.toml",
        "scope.min_score" = 75.0_f64,
        "scope.test_targets" = "lib",
        "scope.weak_mutation_enabled" = true,
        tail_parallel_slots = 4_u64,
        "weak_mutation.enabled" = true,
        "weak_mutation.infected_count" = 3_u64,
        "weak_mutation.ipc_fallback_count" = 0_u64,
        "weak_mutation.probed_count" = 4_u64,
        "weak_mutation.short_circuited_count" = 1_u64,
        worker_tmp_confined = true,
        unlisted_v5_secret_field = "must_not_appear",
        "v5 telemetry allowlist verification"
    );
    scoped.shutdown();

    let records = parse_diagnostics_stream(&diag_path);
    let rec = records
        .iter()
        .find(|r| r["fields"]["stage"] == "v5_telemetry_probe")
        .expect("v5_telemetry_probe record");
    let fields = rec["fields"].as_object().unwrap();

    let expected_keys = [
        "const_fn_fallback_count",
        "const_fn_restored_count",
        "const_fn_stripped_count",
        "const_fn_trap_caught_count",
        "fallback_stage",
        "flake_suspect_kill_ratio",
        "flake_suspect_test_key",
        "gate.actual_score",
        "gate.min_score",
        "gate.status",
        "mirrored_sibling_assets_count",
        "not_infected",
        "scope.extra_sibling_assets",
        "scope.manifest_path",
        "scope.min_score",
        "scope.test_targets",
        "scope.weak_mutation_enabled",
        "tail_parallel_slots",
        "weak_mutation.enabled",
        "weak_mutation.infected_count",
        "weak_mutation.ipc_fallback_count",
        "weak_mutation.probed_count",
        "weak_mutation.short_circuited_count",
        "worker_tmp_confined",
    ];
    assert_eq!(expected_keys.len(), 24);
    for key in expected_keys {
        assert!(
            fields.contains_key(key),
            "expected v0.5.0 telemetry key {key:?} in diagnostics.jsonl"
        );
    }
    assert!(
        !fields.contains_key("unlisted_v5_secret_field"),
        "unlisted telemetry field must be stripped by allowlist"
    );
}

#[test]
fn v5_lib_and_timeout_policy_cache_warm_merge_and_telemetry_contracts() {
    use turtles_exec::{VerdictCacheStore, compute_verdict_cache_key};
    use turtles_model::{
        GateStatus, ScoreThreshold, TIMEOUT_AS_CAUGHT_SCORE_FORMULA,
        evaluate_run_exit_code_with_policy,
    };

    // 1. Verdict cache v2 isolates test_lib; timeout_as_caught does not pollute cache keys.
    let mut base_env = base_cache_env();
    base_env.test_targets = vec!["it_a".to_owned()];
    let mut lib_env = base_env.clone();
    lib_env.test_lib = true;
    let fp = Fingerprint::try_from("a".repeat(64)).unwrap();
    let dummy = CacheKey::try_from("b".repeat(64)).unwrap();
    assert_ne!(
        compute_verdict_cache_key(&base_env, &fp, "+", "-", &dummy, &dummy),
        compute_verdict_cache_key(&lib_env, &fp, "+", "-", &dummy, &dummy)
    );

    // Verify VerdictCacheSession::with_test_lib helper compiles & updates key basis cleanly.
    let ws = tempfile::tempdir().unwrap();
    let store = VerdictCacheStore::open(ws.path(), &rel(".turtles/cache"), None).unwrap();
    let session =
        VerdictCacheSession::from_parts(store, base_env, BTreeMap::new()).with_test_lib(true);
    assert!(session.environment().test_lib);
    assert_eq!(
        session.environment().execution_mode,
        ExecutionMode::SingleBuildSchemata
    );

    // 2. WarmScopeDescriptor isolates test_lib.
    let warm_base = WarmScopeDescriptor {
        selected_packages: vec!["demo".to_owned()],
        build_packages: vec!["demo".to_owned()],
        test_packages: Vec::new(),
        test_workspace: false,
        features: Vec::new(),
        all_features: false,
        no_default_features: false,
        selected_files: Vec::new(),
        exclude_files: Vec::new(),
        include_re: Vec::new(),
        exclude_re: Vec::new(),
        test_filters: Vec::new(),
        exclude_tests: Vec::new(),
        operators: Vec::new(),
        exclude_operators: Vec::new(),
        is_scoped: true,
        allow_unsafe: false,
        exclude_flaky: false,
        max_prune_iterations: 8,
        max_mutants: None,
        timeout_multiplier_bits: 5.0_f64.to_bits(),
        min_timeout_ms: 5_000,
        diff_scoped: false,
        diff_scope_blake3: None,
        equivalents_blake3: None,
        execution_mode: ExecutionMode::SingleBuildSchemata,
        weak_mutation_enabled: true,
        test_targets: vec!["it_a".to_owned()],
        test_lib: false,
        manifest_path: Some(rel("Cargo.toml")),
        extra_sibling_assets: Vec::new(),
    };
    let mut warm_lib = warm_base.clone();
    warm_lib.test_lib = true;
    assert_ne!(warm_base.scope_key(), warm_lib.scope_key());

    // 3. Timeout verdict stays strictly uncacheable regardless of scoring policy.
    assert!(!Verdict::Timeout.is_cacheable());
    let verdicts = VerdictSummary {
        caught: 2,
        timeout: 1,
        ..VerdictSummary::default()
    };
    let min_score = Some(ScoreThreshold::try_from(80.0).unwrap());
    let (ec_def, gate_def) =
        evaluate_run_exit_code_with_policy(false, false, &verdicts, min_score, false);
    assert_eq!(ec_def, ExitCode::MissedMutant);
    assert_eq!(gate_def.unwrap().status, GateStatus::Failed);
    let (ec_opt, gate_opt) =
        evaluate_run_exit_code_with_policy(false, false, &verdicts, min_score, true);
    assert_eq!(ec_opt, ExitCode::Success);
    assert_eq!(gate_opt.unwrap().status, GateStatus::Passed);
    assert_eq!(
        TIMEOUT_AS_CAUGHT_SCORE_FORMULA,
        "(caught + timeout) / viable"
    );

    // 4. Allowlisted telemetry keys scope.test_lib & scope.timeout_as_caught survive scrubbing.
    assert!(turtles_cli::telemetry::is_allowed_telemetry_key(
        "scope.test_lib"
    ));
    assert!(turtles_cli::telemetry::is_allowed_telemetry_key(
        "scope.timeout_as_caught"
    ));
    let diag_cfg = TelemetryConfig {
        workspace_root: ws.path().to_path_buf(),
        output_dir: rel("target/turtles/v5-policy"),
        verbosity: Verbosity::<InfoLevel>::new(1, 0),
        deployment_env: DeploymentEnvironment::Local,
        enable_stderr: false,
    };
    let scoped = init_stage1_scoped(&diag_cfg).unwrap();
    let diag_path = scoped.diagnostics_path().to_path_buf();
    tracing::info!(
        target: "turtles_cli",
        stage = "v5_policy_probe",
        "scope.test_lib" = true,
        "scope.timeout_as_caught" = true,
        "v5 policy telemetry probe"
    );
    scoped.shutdown();
    let records = parse_diagnostics_stream(&diag_path);
    let rec = records
        .iter()
        .find(|r| r["fields"]["stage"] == "v5_policy_probe")
        .expect("v5_policy_probe record");
    assert_eq!(rec["fields"]["scope.test_lib"], true);
    assert_eq!(rec["fields"]["scope.timeout_as_caught"], true);
}

#[test]
fn turtles_exec_has_zero_direct_serde_dependency_and_zero_serde_derives() {
    let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let workspace_root = manifest_dir
        .parent()
        .and_then(|p| p.parent())
        .expect("workspace root");

    let exec_cargo_toml =
        fs::read_to_string(workspace_root.join("crates/turtles-exec/Cargo.toml")).unwrap();
    let parsed: toml::Value = toml::from_str(&exec_cargo_toml).unwrap();
    for section in ["dependencies", "build-dependencies"] {
        if let Some(table) = parsed.get(section).and_then(|v| v.as_table()) {
            assert!(
                !table.contains_key("serde"),
                "crates/turtles-exec/Cargo.toml must not declare a direct `serde` dependency in [{section}]"
            );
        }
    }

    let mut stack = vec![workspace_root.join("crates/turtles-exec/src")];
    while let Some(dir) = stack.pop() {
        for entry in fs::read_dir(&dir).unwrap() {
            let path = entry.unwrap().path();
            if path.is_dir() {
                stack.push(path);
            } else if path.extension().and_then(|e| e.to_str()) == Some("rs") {
                let src = fs::read_to_string(&path).unwrap();
                for forbidden in [
                    "serde::Serialize",
                    "serde::Deserialize",
                    "derive(Serialize",
                    "derive(Deserialize",
                    "Serialize, Deserialize",
                    "#[serde(",
                ] {
                    assert!(
                        !src.contains(forbidden),
                        "{} must not contain serde derive/attribute `{forbidden}`",
                        path.display()
                    );
                }
            }
        }
    }
}
