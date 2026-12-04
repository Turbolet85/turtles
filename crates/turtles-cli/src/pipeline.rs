//! L3 Epoch-2 pipeline orchestration wiring workspace discovery, scratch mirroring,
//! workspace schemata rewriting, runtime injection, and iterative single-build pruning.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::time::Duration;

use turtles_exec::{
    BaselineRunConfig, CacheMetrics, CacheShardDescriptor, CancellationToken, DiscoverOptions,
    DiscoveredBaselineTest, ExecError, ExecMetrics, InjectedRuntime, MutantDescriptor,
    MutantExecutionOutcome, MutantRunConfig, ProcessBaselineCommandRunner, ProcessCargoBuildRunner,
    PruneBuildOutcome, PruneConfig, PruneMetrics, ScratchMetrics, ScratchOptions, ScratchWorkspace,
    ShardMutantEntry, ShardPartition, SystemClock, TargetWorkspace, VerdictCacheSession,
    discover_baseline_tests, discover_workspace, execute_mutants_with_cache,
    execute_mutants_with_cache_and_sink, hash_effective_rustflags, partition_viable_mutants,
    prepare_scratch, prune_and_build_workspace, query_rustc_version_verbose,
    run_baseline_with_targets, shard_for_workspace_file,
};
use turtles_model::{
    BaselineSummary, BaselineVerificationOutcome, CanonicalTestKey, EquivalentsLedger,
    ExecutionMode, ExitCode, Fingerprint, MutantId, OUTCOME_SCHEMA_VERSION, OutcomeRecord,
    REPORT_SCHEMA_VERSION, ResolvedRunConfig, Rfc3339Utc, RunReport, RunScope,
    SCORE_SERIES_SCHEMA_VERSION, ScoreSeriesBreak, ScoreSeriesSnapshot, ShardSpec, SkipsByCategory,
    Verdict, VerdictSummary, WorkspaceRelPath, compute_viable_set_digest,
};
use turtles_report::{
    StreamingOutcomesWriter, finalize_streamed_run_artifacts_atomic,
    read_optional_prior_report_metadata, read_optional_score_series_snapshot,
    write_declined_run_artifacts_atomic, write_run_artifacts_atomic,
    write_score_series_snapshot_atomic,
};
use turtles_rewrite::{
    DiffScope, EquivalentSiteMatch, MutantSite, OperatorRegistry, RewriteMetrics,
    RewriteTargetRoot, SKIP_RULE_VERSION, ScoreSeriesDescriptor, WorkspaceFilter,
    WorkspaceResplicer, WorkspaceRewriteConfig, WorkspaceRewriteOutcome, WorkspaceRewriteSummary,
    detect_and_record_score_series_breaks,
};

const DEFAULT_PIPELINE_BUILD_TIMEOUT_SECS: u64 = 600;

fn check_cancelled(cancel: &CancellationToken) -> anyhow::Result<()> {
    if cancel.is_cancelled() {
        return Err(ExecError::Cancelled.into());
    }
    Ok(())
}

/// Options controlling the Epoch-2 single-build preparation and pruning pipeline.
#[derive(Debug, Clone)]
pub struct PipelineOptions {
    pub cargo_path: Option<PathBuf>,
    pub offline: bool,
    pub build_timeout: Duration,
    pub scratch_parent_dir: Option<PathBuf>,
}

impl Default for PipelineOptions {
    fn default() -> Self {
        Self {
            cargo_path: None,
            offline: true,
            build_timeout: Duration::from_secs(DEFAULT_PIPELINE_BUILD_TIMEOUT_SECS),
            scratch_parent_dir: None,
        }
    }
}

/// Optional `--in-diff` and `.turtles/equivalents.toml` run-time filtering inputs.
#[derive(Debug, Clone, Default)]
pub struct WorkspaceRunFilter {
    pub diff_scope: Option<DiffScope>,
    pub diff_source: Option<String>,
    pub equivalents: Option<EquivalentsLedger>,
}

/// Complete Epoch-2 output ready for Epoch-3 baseline and parallel mutant execution.
#[derive(Debug)]
pub struct PrunedWorkspaceBuild {
    pub workspace: TargetWorkspace,
    pub scratch: ScratchWorkspace,
    pub rewrite: WorkspaceRewriteSummary,
    pub injected_runtime: InjectedRuntime,
    pub prune: PruneBuildOutcome,
    pub diff_scoped: bool,
}

/// Pre-splice declined workspace summary emitted when candidate mutants exceed `max_mutants`.
#[derive(Debug)]
pub struct DeclinedWorkspaceRun {
    pub workspace: TargetWorkspace,
    pub reason: String,
    pub max_mutants: u32,
    pub candidate_sites: Vec<MutantSite>,
    pub equivalent_matches: Vec<EquivalentSiteMatch>,
    pub diff_scoped: bool,
    pub skips_by_category: SkipsByCategory,
    pub excluded_inline_test_items: u64,
}

/// Result of filtered workspace preparation, distinguishing ready builds from pre-splice declines.
#[derive(Debug)]
pub enum PreparedWorkspaceOutcome {
    Ready(Box<PrunedWorkspaceBuild>),
    Declined(Box<DeclinedWorkspaceRun>),
}

/// Discovers the target workspace, mirrors it into a confined scratch tree, rewrites
/// all non-test production source files with mutant schemata, injects `__turtles_runtime`,
/// and runs bounded iterative single-build pruning until a clean workspace test build converges.
#[allow(clippy::too_many_arguments)]
pub fn prepare_and_prune_workspace(
    workspace_root: &Path,
    resolved: &ResolvedRunConfig,
    options: &PipelineOptions,
    cancel: &CancellationToken,
    rewrite_metrics: Option<&RewriteMetrics>,
    scratch_metrics: Option<&ScratchMetrics>,
    prune_metrics: Option<&PruneMetrics>,
) -> anyhow::Result<PrunedWorkspaceBuild> {
    match prepare_and_prune_workspace_filtered(
        workspace_root,
        resolved,
        options,
        &WorkspaceRunFilter::default(),
        cancel,
        rewrite_metrics,
        scratch_metrics,
        prune_metrics,
    )? {
        PreparedWorkspaceOutcome::Ready(build) => Ok(*build),
        PreparedWorkspaceOutcome::Declined(declined) => Err(turtles_model::TurtlesError::from(
            turtles_model::DeclinedError {
                detail: declined.reason,
            },
        )
        .into()),
    }
}

/// Filtered variant of [`prepare_and_prune_workspace`] supporting `--in-diff`,
/// `.turtles/equivalents.toml` suppression, and pre-splice `max_mutants` declining.
#[allow(clippy::too_many_arguments)]
pub fn prepare_and_prune_workspace_filtered(
    workspace_root: &Path,
    resolved: &ResolvedRunConfig,
    options: &PipelineOptions,
    filter: &WorkspaceRunFilter,
    cancel: &CancellationToken,
    rewrite_metrics: Option<&RewriteMetrics>,
    scratch_metrics: Option<&ScratchMetrics>,
    prune_metrics: Option<&PruneMetrics>,
) -> anyhow::Result<PreparedWorkspaceOutcome> {
    check_cancelled(cancel)?;
    let workspace = discover_workspace(
        workspace_root,
        &DiscoverOptions {
            cargo_path: options.cargo_path.clone(),
        },
    )?;

    check_cancelled(cancel)?;
    let scratch = prepare_scratch(
        &workspace,
        &ScratchOptions {
            parent_dir: options.scratch_parent_dir.clone(),
            ..ScratchOptions::default()
        },
        scratch_metrics,
    )?;

    check_cancelled(cancel)?;
    let mut targets: Vec<RewriteTargetRoot> = Vec::new();
    for member in &workspace.members {
        for target in &member.targets {
            targets.push(RewriteTargetRoot {
                package_name: member.name.clone(),
                root_file: target.rel_path.clone(),
            });
        }
    }

    let diff_scoped = filter.diff_scope.is_some();
    let diff_was_empty = filter.diff_scope.as_ref().is_some_and(DiffScope::is_empty);

    let ws_filter = WorkspaceFilter {
        diff_scope: filter.diff_scope.clone(),
        equivalents: filter.equivalents.clone(),
        max_mutants: resolved.max_mutants,
    };

    let rewrite_cfg = WorkspaceRewriteConfig {
        allow_unsafe: resolved.allow_unsafe,
        ..WorkspaceRewriteConfig::default()
    };

    let outcome = WorkspaceResplicer::rewrite_workspace_filtered(
        &scratch.workspace_root(),
        &targets,
        &rewrite_cfg,
        &ws_filter,
        rewrite_metrics,
    )?;

    let (mut resplicer, rewrite) = match outcome {
        WorkspaceRewriteOutcome::Declined {
            reason,
            max_mutants,
            candidate_sites,
            equivalent_matches,
            skips_by_category,
            excluded_inline_test_items,
            ..
        } => {
            let _precond = tracing::info_span!(
                "exec.check_preconditions",
                "otel.kind" = "internal",
                max_mutants = u64::from(max_mutants),
                count = candidate_sites.len() as u64,
                declined_reason = %reason,
            )
            .entered();
            return Ok(PreparedWorkspaceOutcome::Declined(Box::new(
                DeclinedWorkspaceRun {
                    workspace,
                    reason,
                    max_mutants,
                    candidate_sites,
                    equivalent_matches,
                    diff_scoped,
                    skips_by_category,
                    excluded_inline_test_items,
                },
            )));
        }
        WorkspaceRewriteOutcome::Ready { resplicer, summary } => {
            let _precond = tracing::info_span!(
                "exec.check_preconditions",
                "otel.kind" = "internal",
                max_mutants = resolved.max_mutants.map(u64::from),
                count = summary.sites.len() as u64,
            )
            .entered();
            (resplicer, summary)
        }
    };

    check_cancelled(cancel)?;
    let injected_runtime = scratch.inject_runtime(&workspace, rewrite.max_mutant_id)?;

    if diff_scoped && rewrite.sites.is_empty() && rewrite.equivalent_matches.is_empty() {
        if diff_was_empty {
            tracing::info!(
                command = "run",
                stage = "diff_scope_empty",
                diff_source = filter.diff_source.as_deref().unwrap_or(""),
                count = 0_u64,
                "unified diff is empty; completing with zero mutants"
            );
        } else {
            tracing::warn!(
                command = "run",
                stage = "diff_scope_zero_intersection",
                diff_source = filter.diff_source.as_deref().unwrap_or(""),
                count = 0_u64,
                "unified diff intersected zero production mutation sites; completing with exit 0"
            );
        }
    }

    if rewrite.sites.is_empty() {
        let prune = PruneBuildOutcome {
            iterations: 0,
            pruned_mutant_ids: BTreeSet::new(),
            active_mutant_ids: Vec::new(),
            compiled_test_binaries: Vec::new(),
            attribution_map: rewrite.attribution_map.clone(),
        };
        return Ok(PreparedWorkspaceOutcome::Ready(Box::new(
            PrunedWorkspaceBuild {
                workspace,
                scratch,
                rewrite,
                injected_runtime,
                prune,
                diff_scoped,
            },
        )));
    }

    check_cancelled(cancel)?;
    let active_ids: Vec<MutantId> = rewrite.sites.iter().map(|s| s.id).collect();
    let prune_cfg = PruneConfig {
        max_prune_iterations: resolved.max_prune_iterations,
        build_timeout: options.build_timeout,
        cargo_path: options.cargo_path.clone(),
        offline: options.offline,
    };

    let prune = prune_and_build_workspace(
        &scratch,
        &mut resplicer,
        rewrite.attribution_map.clone(),
        active_ids,
        &ProcessCargoBuildRunner,
        &prune_cfg,
        cancel,
        prune_metrics,
    )?;

    Ok(PreparedWorkspaceOutcome::Ready(Box::new(
        PrunedWorkspaceBuild {
            workspace,
            scratch,
            rewrite,
            injected_runtime,
            prune,
            diff_scoped,
        },
    )))
}

/// Complete Epoch-3 baseline-verified workspace ready for parallel mutant execution.
#[derive(Debug)]
pub struct VerifiedWorkspaceBaseline {
    pub build: PrunedWorkspaceBuild,
    pub baseline: BaselineVerificationOutcome,
    pub discovered_tests: BTreeMap<CanonicalTestKey, DiscoveredBaselineTest>,
}

/// Runs fail-closed baseline verification and cross-crate reach graph construction
/// over a converged single-build scratch workspace.
pub fn verify_baseline_and_build_reach_graph(
    build: PrunedWorkspaceBuild,
    resolved: &ResolvedRunConfig,
    cancel: &CancellationToken,
) -> anyhow::Result<VerifiedWorkspaceBaseline> {
    check_cancelled(cancel)?;
    let config = BaselineRunConfig::from_run_config(resolved);
    let clock = SystemClock::new();
    let result = run_baseline_with_targets(
        &build.workspace,
        &build.scratch,
        &build.prune,
        build.rewrite.max_mutant_id,
        &ProcessBaselineCommandRunner,
        &clock,
        &config,
        cancel,
    )?;
    Ok(VerifiedWorkspaceBaseline {
        build,
        baseline: result.outcome,
        discovered_tests: result.discovered_tests,
    })
}

/// Complete Epoch-3 mutant execution output over a baseline-verified scratch workspace.
#[derive(Debug)]
pub struct ExecutedWorkspaceMutants {
    pub verified: VerifiedWorkspaceBaseline,
    pub execution: MutantExecutionOutcome,
}

/// Executes all surviving viable mutants in isolated OS process groups / Job Objects
/// using reach-filtered fastest-first test scheduling, persistent verdict caching,
/// and native `no_coverage` recording.
pub fn execute_workspace_mutants(
    verified: VerifiedWorkspaceBaseline,
    resolved: &ResolvedRunConfig,
    run_id: impl Into<String>,
    cancel: &CancellationToken,
    exec_metrics: Option<&ExecMetrics>,
    cache_metrics: Option<&CacheMetrics>,
) -> anyhow::Result<ExecutedWorkspaceMutants> {
    check_cancelled(cancel)?;
    let sites_by_id: BTreeMap<MutantId, &MutantSite> = verified
        .build
        .rewrite
        .sites
        .iter()
        .map(|site| (site.id, site))
        .collect();

    let mut descriptors = Vec::with_capacity(verified.build.prune.active_mutant_ids.len());
    let mut mutant_shards: BTreeMap<MutantId, CacheShardDescriptor> = BTreeMap::new();
    for &mutant_id in &verified.build.prune.active_mutant_ids {
        let Some(site) = sites_by_id.get(&mutant_id) else {
            return Err(ExecError::IpcContract {
                detail: format!(
                    "active mutant {} missing from rewrite site metadata",
                    mutant_id.get()
                ),
            }
            .into());
        };
        let shard = shard_for_workspace_file(&verified.build.workspace, &site.package, &site.file);
        mutant_shards.insert(site.id, shard);
        descriptors.push(MutantDescriptor {
            mutant_id: site.id,
            fingerprint: site.fingerprint.clone(),
            file: site.file.clone(),
            line: site.location.line,
            column: Some(site.location.column),
            end_line: Some(site.end_location.line),
            end_column: Some(site.end_location.column),
            operator: site.operator.source_token().to_owned(),
            replacement: site.replacement.label.to_owned(),
        });
    }

    check_cancelled(cancel)?;
    let (rustc_version_verbose, target_triple) =
        query_rustc_version_verbose(&verified.build.workspace.root, cancel)?;
    let encoded_rustflags_blake3 = hash_effective_rustflags(&target_triple)?;
    check_cancelled(cancel)?;

    let mut cache_session = VerdictCacheSession::open_for_workspace(
        &verified.build.workspace,
        Some(&verified.build.scratch.workspace_root()),
        &resolved.cache_dir,
        &resolved.output_dir,
        rustc_version_verbose,
        target_triple,
        "test",
        Vec::new(),
        encoded_rustflags_blake3,
        mutant_shards,
        cache_metrics.cloned(),
    )?;

    check_cancelled(cancel)?;
    let config = MutantRunConfig::from_run_config(resolved, run_id);
    let clock = SystemClock::new();
    let execution = execute_mutants_with_cache(
        &descriptors,
        &verified.baseline.reach_graph,
        &verified.baseline.timings,
        &verified.discovered_tests,
        &verified.build.scratch.workspace_root(),
        &ProcessBaselineCommandRunner,
        &clock,
        &config,
        cancel,
        exec_metrics,
        Some(&mut cache_session),
    )?;

    Ok(ExecutedWorkspaceMutants {
        verified,
        execution,
    })
}

/// Complete report and outcome payload produced by a sharded or unsharded `turtles run`.
#[derive(Debug, Clone)]
pub struct ShardedRunArtifacts {
    pub report: RunReport,
    pub outcomes: Vec<OutcomeRecord>,
    pub cache_hits: u64,
    pub duration_ms: u64,
    pub total_viable: usize,
    pub selected_viable: usize,
}

/// Resolves workspace-wide `Verdict::Unviable` outcome records from single-build pruning so every
/// shard emits identical workspace-wide unviable metadata before shard slicing.
pub fn resolve_workspace_unviable_outcomes(
    build: &PrunedWorkspaceBuild,
) -> anyhow::Result<Vec<OutcomeRecord>> {
    let sites_by_id: BTreeMap<MutantId, &MutantSite> = build
        .rewrite
        .sites
        .iter()
        .map(|site| (site.id, site))
        .collect();

    let mut unviable = Vec::with_capacity(build.prune.pruned_mutant_ids.len());
    for &mutant_id in &build.prune.pruned_mutant_ids {
        let Some(site) = sites_by_id.get(&mutant_id) else {
            return Err(ExecError::IpcContract {
                detail: format!(
                    "pruned mutant {} missing from rewrite site metadata",
                    mutant_id.get()
                ),
            }
            .into());
        };
        unviable.push(OutcomeRecord {
            schema_version: OUTCOME_SCHEMA_VERSION,
            mutant_id: Some(site.id),
            fingerprint: site.fingerprint.clone(),
            cache_key: None,
            file: site.file.clone(),
            line: site.location.line,
            column: Some(site.location.column),
            end_line: Some(site.end_location.line),
            end_column: Some(site.end_location.column),
            operator: site.operator.source_token().to_owned(),
            replacement: site.replacement.label.to_owned(),
            verdict: Verdict::Unviable,
            duration_ms: 0,
            killing_test: None,
            reaching_tests: Vec::new(),
            cached: false,
            status_reason: None,
        });
    }
    Ok(unviable)
}

/// Resolves workspace-wide unspliced `Verdict::Equivalent` outcome records suppressed pre-splice
/// by `.turtles/equivalents.toml`.
pub fn resolve_workspace_equivalent_outcomes(build: &PrunedWorkspaceBuild) -> Vec<OutcomeRecord> {
    build
        .rewrite
        .equivalent_matches
        .iter()
        .map(|matched| OutcomeRecord {
            schema_version: OUTCOME_SCHEMA_VERSION,
            mutant_id: None,
            fingerprint: matched.site.fingerprint.clone(),
            cache_key: None,
            file: matched.site.file.clone(),
            line: matched.site.location.line,
            column: Some(matched.site.location.column),
            end_line: Some(matched.site.end_location.line),
            end_column: Some(matched.site.end_location.column),
            operator: matched.site.operator.source_token().to_owned(),
            replacement: matched.site.replacement.label.to_owned(),
            verdict: Verdict::Equivalent,
            duration_ms: 0,
            killing_test: None,
            reaching_tests: Vec::new(),
            cached: false,
            status_reason: Some(matched.reason.clone()),
        })
        .collect()
}

/// Computes the current [`ScoreSeriesSnapshot`] and compares it against prior confined cache
/// metadata (`<cache_dir>/score-series.json`) or fallback prior `<output_dir>/report.json`
/// metadata, emitting `turtles.rewrite.score_series_break_total` when a break is detected.
pub fn resolve_score_series_break(
    workspace_root: &Path,
    resolved: &ResolvedRunConfig,
    rewrite_metrics: Option<&RewriteMetrics>,
) -> anyhow::Result<(Option<ScoreSeriesBreak>, ScoreSeriesSnapshot)> {
    let registry = OperatorRegistry::default_v1();
    let current_desc = ScoreSeriesDescriptor::new(
        REPORT_SCHEMA_VERSION,
        SKIP_RULE_VERSION,
        resolved.allow_unsafe,
        &registry,
    );
    let current_snapshot = ScoreSeriesSnapshot {
        schema_version: SCORE_SERIES_SCHEMA_VERSION,
        report_schema_version: current_desc.schema_version(),
        skip_rule_version: current_desc.skip_rule_version(),
        allow_unsafe: current_desc.allow_unsafe(),
        operator_pairs: current_desc.operator_pairs().clone(),
        series_id: current_desc.series_id().clone(),
    };

    let previous_desc = if let Some(prev_snap) =
        read_optional_score_series_snapshot(workspace_root, &resolved.cache_dir)?
    {
        Some(ScoreSeriesDescriptor::from_parts(
            prev_snap.report_schema_version,
            prev_snap.skip_rule_version,
            prev_snap.allow_unsafe,
            prev_snap.operator_pairs,
        ))
    } else if let Some(prior_report) =
        read_optional_prior_report_metadata(workspace_root, &resolved.output_dir)?
    {
        if prior_report.report_schema_version != current_desc.schema_version() {
            Some(ScoreSeriesDescriptor::from_parts(
                prior_report.report_schema_version,
                current_desc.skip_rule_version(),
                current_desc.allow_unsafe(),
                current_desc.operator_pairs().clone(),
            ))
        } else {
            None
        }
    } else {
        None
    };

    let series_break = previous_desc.as_ref().and_then(|previous| {
        detect_and_record_score_series_breaks(previous, &current_desc, rewrite_metrics)
    });

    Ok((series_break, current_snapshot))
}

/// Persists declined-run artifacts (`exit_code: 5`, `declined_reason`, unspliced `declined` and
/// `equivalent` outcomes) without touching `.turtles/cache/v1/`.
pub fn emit_declined_workspace_run(
    declined: DeclinedWorkspaceRun,
    workspace_root: &Path,
    resolved: &ResolvedRunConfig,
    exec_metrics: Option<&ExecMetrics>,
) -> anyhow::Result<ShardedRunArtifacts> {
    emit_declined_workspace_run_with_series_break(
        declined,
        workspace_root,
        resolved,
        exec_metrics,
        None,
    )
}

/// Same as [`emit_declined_workspace_run`], recording an optional pre-detected
/// [`ScoreSeriesBreak`] on the persisted declined `report.json` while leaving `.turtles/cache/`
/// strictly untouched.
pub fn emit_declined_workspace_run_with_series_break(
    declined: DeclinedWorkspaceRun,
    workspace_root: &Path,
    resolved: &ResolvedRunConfig,
    exec_metrics: Option<&ExecMetrics>,
    score_series_break: Option<ScoreSeriesBreak>,
) -> anyhow::Result<ShardedRunArtifacts> {
    let mut outcomes =
        Vec::with_capacity(declined.equivalent_matches.len() + declined.candidate_sites.len());
    for matched in &declined.equivalent_matches {
        if let Some(m) = exec_metrics {
            m.record_verdict(Verdict::Equivalent);
        }
        outcomes.push(OutcomeRecord {
            schema_version: OUTCOME_SCHEMA_VERSION,
            mutant_id: None,
            fingerprint: matched.site.fingerprint.clone(),
            cache_key: None,
            file: matched.site.file.clone(),
            line: matched.site.location.line,
            column: Some(matched.site.location.column),
            end_line: Some(matched.site.end_location.line),
            end_column: Some(matched.site.end_location.column),
            operator: matched.site.operator.source_token().to_owned(),
            replacement: matched.site.replacement.label.to_owned(),
            verdict: Verdict::Equivalent,
            duration_ms: 0,
            killing_test: None,
            reaching_tests: Vec::new(),
            cached: false,
            status_reason: Some(matched.reason.clone()),
        });
    }
    for site in &declined.candidate_sites {
        if let Some(m) = exec_metrics {
            m.record_verdict(Verdict::Declined);
        }
        outcomes.push(OutcomeRecord {
            schema_version: OUTCOME_SCHEMA_VERSION,
            mutant_id: None,
            fingerprint: site.fingerprint.clone(),
            cache_key: None,
            file: site.file.clone(),
            line: site.location.line,
            column: Some(site.location.column),
            end_line: Some(site.end_location.line),
            end_column: Some(site.end_location.column),
            operator: site.operator.source_token().to_owned(),
            replacement: site.replacement.label.to_owned(),
            verdict: Verdict::Declined,
            duration_ms: 0,
            killing_test: None,
            reaching_tests: Vec::new(),
            cached: false,
            status_reason: Some(declined.reason.clone()),
        });
    }

    let packages: Vec<String> = declined
        .workspace
        .members
        .iter()
        .map(|m| m.name.clone())
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();

    let mut excluded_targets = declined.workspace.excluded_targets_summary();
    excluded_targets.inline_test_items = excluded_targets
        .inline_test_items
        .saturating_add(declined.excluded_inline_test_items);

    let mut verdicts = VerdictSummary::default();
    let mut equivalent_set = BTreeSet::<Fingerprint>::new();
    for outcome in &outcomes {
        verdicts.record(outcome.verdict);
        if outcome.verdict == Verdict::Equivalent {
            equivalent_set.insert(outcome.fingerprint.clone());
        }
    }
    let equivalent_ids: Vec<Fingerprint> = equivalent_set.into_iter().collect();

    let empty_digest = compute_viable_set_digest(std::iter::empty());
    let exit_code = ExitCode::Success.combine(ExitCode::Declined);

    let report = RunReport {
        schema_version: REPORT_SCHEMA_VERSION,
        generated_at: Rfc3339Utc::now_utc(),
        execution_mode: ExecutionMode::SingleBuildSchemata,
        exit_code,
        baseline: BaselineSummary {
            ready: false,
            passed: false,
            tests_total: 0,
            failed_tests: Vec::new(),
            excluded_flaky_tests: Vec::new(),
            duration_ms: 0,
        },
        scope: RunScope {
            mode: ExecutionMode::SingleBuildSchemata,
            shard: resolved.shard,
            shard_viable_total: resolved.shard.map(|_| 0),
            shard_set_digest: resolved.shard.map(|_| empty_digest),
            packages,
            diff_scoped: declined.diff_scoped,
        },
        verdicts,
        skips_by_category: declined.skips_by_category,
        excluded_targets,
        score_series_break,
        declined_reason: Some(declined.reason),
        equivalent_ids,
    };

    write_declined_run_artifacts_atomic(workspace_root, &resolved.output_dir, &report, &outcomes)?;

    Ok(ShardedRunArtifacts {
        report,
        outcomes,
        cache_hits: 0,
        duration_ms: 0,
        total_viable: 0,
        selected_viable: 0,
    })
}

/// Partitions all surviving viable workspace mutants deterministically for `shard`.
pub fn partition_build_viable_mutants(
    build: &PrunedWorkspaceBuild,
    shard: Option<ShardSpec>,
) -> anyhow::Result<ShardPartition> {
    let sites_by_id: BTreeMap<MutantId, &MutantSite> = build
        .rewrite
        .sites
        .iter()
        .map(|site| (site.id, site))
        .collect();

    let mut candidates = Vec::with_capacity(build.prune.active_mutant_ids.len());
    for &mutant_id in &build.prune.active_mutant_ids {
        let Some(site) = sites_by_id.get(&mutant_id) else {
            return Err(ExecError::IpcContract {
                detail: format!(
                    "active mutant {} missing from rewrite site metadata",
                    mutant_id.get()
                ),
            }
            .into());
        };
        candidates.push(ShardMutantEntry {
            mutant_id: site.id,
            fingerprint: site.fingerprint.clone(),
            package: site.package.clone(),
            file: site.file.clone(),
            byte_start: site.span.start,
            byte_end: site.span.end,
            line: site.location.line,
            column: Some(site.location.column),
            end_line: Some(site.end_location.line),
            end_column: Some(site.end_location.column),
            operator: site.operator.source_token().to_owned(),
            replacement: site.replacement.label.to_owned(),
        });
    }
    Ok(partition_viable_mutants(candidates, shard))
}

/// Builds a schema-valid [`RunReport`] from workspace metadata, shard partition metadata,
/// baseline summary, and combined outcome records.
pub fn build_run_report(
    build: &PrunedWorkspaceBuild,
    resolved: &ResolvedRunConfig,
    partition: &ShardPartition,
    baseline: BaselineSummary,
    outcomes: &[OutcomeRecord],
    baseline_failed: bool,
) -> RunReport {
    build_run_report_with_series_break(
        build,
        resolved,
        partition,
        baseline,
        outcomes,
        baseline_failed,
        None,
    )
}

/// Same as [`build_run_report`], attaching an optional detected [`ScoreSeriesBreak`].
pub fn build_run_report_with_series_break(
    build: &PrunedWorkspaceBuild,
    resolved: &ResolvedRunConfig,
    partition: &ShardPartition,
    baseline: BaselineSummary,
    outcomes: &[OutcomeRecord],
    baseline_failed: bool,
    score_series_break: Option<ScoreSeriesBreak>,
) -> RunReport {
    let packages: Vec<String> = build
        .workspace
        .members
        .iter()
        .map(|m| m.name.clone())
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();

    let mut excluded_targets = build.workspace.excluded_targets_summary();
    excluded_targets.inline_test_items = excluded_targets
        .inline_test_items
        .saturating_add(build.rewrite.excluded_inline_test_items);

    let mut verdicts = VerdictSummary::default();
    let mut equivalent_set = BTreeSet::<Fingerprint>::new();
    for outcome in outcomes {
        verdicts.record(outcome.verdict);
        if outcome.verdict == Verdict::Equivalent {
            equivalent_set.insert(outcome.fingerprint.clone());
        }
    }
    let equivalent_ids: Vec<Fingerprint> = equivalent_set.into_iter().collect();

    let mut exit_code = ExitCode::Success;
    if baseline_failed {
        exit_code = exit_code.combine(ExitCode::BaselineFailure);
    }
    if verdicts.declined > 0 {
        exit_code = exit_code.combine(ExitCode::Declined);
    }
    if verdicts.missed > 0 || verdicts.no_coverage > 0 {
        exit_code = exit_code.combine(ExitCode::MissedMutant);
    }
    if verdicts.timeout > 0 {
        exit_code = exit_code.combine(ExitCode::Timeout);
    }

    RunReport {
        schema_version: REPORT_SCHEMA_VERSION,
        generated_at: Rfc3339Utc::now_utc(),
        execution_mode: ExecutionMode::SingleBuildSchemata,
        exit_code,
        baseline,
        scope: RunScope {
            mode: ExecutionMode::SingleBuildSchemata,
            shard: resolved.shard,
            shard_viable_total: resolved.shard.map(|_| partition.total_viable as u64),
            shard_set_digest: resolved.shard.map(|_| partition.viable_set_digest.clone()),
            packages,
            diff_scoped: build.diff_scoped,
        },
        verdicts,
        skips_by_category: build.rewrite.skips_by_category,
        excluded_targets,
        score_series_break,
        declined_reason: None,
        equivalent_ids,
    }
}

/// Atomically persists `<output_dir>/outcomes.jsonl` and `<output_dir>/report.json` under
/// no-follow workspace confinement.
pub fn persist_run_artifacts(
    workspace_root: &Path,
    output_dir: &WorkspaceRelPath,
    report: &RunReport,
    outcomes: &[OutcomeRecord],
) -> anyhow::Result<()> {
    write_run_artifacts_atomic(workspace_root, output_dir, report, outcomes)?;
    Ok(())
}

/// Executes a sharded or unsharded workspace run over a converged pruned build:
/// resolves workspace-wide unviable mutants, partitions viable mutants deterministically,
/// skips baseline on 0-viable shards, persists exit-4 baseline-failure reports with exact
/// discovered `tests_total`, executes exclusively the shard's disjoint viable slice, and
/// atomically persists `<output_dir>/report.json` and `<output_dir>/outcomes.jsonl`.
#[allow(clippy::too_many_arguments)]
pub fn execute_sharded_workspace_run(
    pruned: PrunedWorkspaceBuild,
    workspace_root: &Path,
    resolved: &ResolvedRunConfig,
    run_id: impl Into<String>,
    cancel: &CancellationToken,
    exec_metrics: Option<&ExecMetrics>,
    cache_metrics: Option<&CacheMetrics>,
) -> anyhow::Result<ShardedRunArtifacts> {
    execute_sharded_workspace_run_with_metrics(
        pruned,
        workspace_root,
        resolved,
        run_id,
        cancel,
        exec_metrics,
        cache_metrics,
        None,
    )
}

/// Same as [`execute_sharded_workspace_run`], wiring prior score-series metadata detection
/// (`turtles.rewrite.score_series_break_total`), per-mutant streaming `outcomes.jsonl` via
/// [`StreamingOutcomesWriter`], and atomic persistence of `report.json` + `<cache_dir>/score-series.json`.
#[allow(clippy::too_many_arguments)]
pub fn execute_sharded_workspace_run_with_metrics(
    pruned: PrunedWorkspaceBuild,
    workspace_root: &Path,
    resolved: &ResolvedRunConfig,
    run_id: impl Into<String>,
    cancel: &CancellationToken,
    exec_metrics: Option<&ExecMetrics>,
    cache_metrics: Option<&CacheMetrics>,
    rewrite_metrics: Option<&RewriteMetrics>,
) -> anyhow::Result<ShardedRunArtifacts> {
    check_cancelled(cancel)?;
    let (score_series_break, current_series_snapshot) =
        resolve_score_series_break(workspace_root, resolved, rewrite_metrics)?;

    let mut outcomes = resolve_workspace_unviable_outcomes(&pruned)?;
    let equivalent_outcomes = resolve_workspace_equivalent_outcomes(&pruned);
    if let Some(m) = exec_metrics {
        for _ in &equivalent_outcomes {
            m.record_verdict(Verdict::Equivalent);
        }
    }
    outcomes.extend(equivalent_outcomes);
    let partition = partition_build_viable_mutants(&pruned, resolved.shard)?;

    if partition.selected.is_empty() {
        let baseline = BaselineSummary {
            ready: false,
            passed: false,
            tests_total: 0,
            failed_tests: Vec::new(),
            excluded_flaky_tests: Vec::new(),
            duration_ms: 0,
        };
        let report = build_run_report_with_series_break(
            &pruned,
            resolved,
            &partition,
            baseline,
            &outcomes,
            false,
            score_series_break,
        );
        persist_run_artifacts(workspace_root, &resolved.output_dir, &report, &outcomes)?;
        write_score_series_snapshot_atomic(
            workspace_root,
            &resolved.cache_dir,
            &current_series_snapshot,
        )?;
        return Ok(ShardedRunArtifacts {
            report,
            outcomes,
            cache_hits: 0,
            duration_ms: 0,
            total_viable: partition.total_viable,
            selected_viable: 0,
        });
    }

    let baseline_cfg = BaselineRunConfig::from_run_config(resolved);
    let clock = SystemClock::new();
    let baseline_result = match run_baseline_with_targets(
        &pruned.workspace,
        &pruned.scratch,
        &pruned.prune,
        pruned.rewrite.max_mutant_id,
        &ProcessBaselineCommandRunner,
        &clock,
        &baseline_cfg,
        cancel,
    ) {
        Ok(res) => res,
        Err(err) => {
            if err.exit_code() == ExitCode::BaselineFailure {
                // Re-query test discovery cleanly so exit-4 shards record the exact same
                // `baseline.tests_total` as passing shards without modifying `baseline.rs`.
                let tests_total = discover_baseline_tests(
                    &pruned.workspace,
                    &pruned.scratch,
                    &pruned.prune.compiled_test_binaries,
                    &ProcessBaselineCommandRunner,
                    &baseline_cfg,
                    cancel,
                )
                .map(|discovery| discovery.tests.len() as u64)
                .unwrap_or(0);
                let baseline = BaselineSummary {
                    ready: true,
                    passed: false,
                    tests_total,
                    failed_tests: Vec::new(),
                    excluded_flaky_tests: Vec::new(),
                    duration_ms: 0,
                };
                let report = build_run_report_with_series_break(
                    &pruned,
                    resolved,
                    &partition,
                    baseline,
                    &outcomes,
                    true,
                    score_series_break,
                );
                let _ =
                    persist_run_artifacts(workspace_root, &resolved.output_dir, &report, &outcomes);
            }
            return Err(err.into());
        }
    };

    tracing::info!(
        command = "run",
        stage = "baseline_verified",
        "baseline.ready" = baseline_result.outcome.summary.ready,
        "baseline.passed" = baseline_result.outcome.summary.passed,
        count = baseline_result.outcome.active_tests.len() as u64,
        duration_ms = baseline_result.outcome.summary.duration_ms,
        "baseline verification and reach mapping completed"
    );

    check_cancelled(cancel)?;
    let selected_viable = partition.selected.len();
    let mut descriptors = Vec::with_capacity(selected_viable);
    let mut mutant_shards: BTreeMap<MutantId, CacheShardDescriptor> = BTreeMap::new();
    for entry in &partition.selected {
        let shard = shard_for_workspace_file(&pruned.workspace, &entry.package, &entry.file);
        mutant_shards.insert(entry.mutant_id, shard);
        descriptors.push(entry.clone().into_descriptor());
    }

    check_cancelled(cancel)?;
    let (rustc_version_verbose, target_triple) =
        query_rustc_version_verbose(&pruned.workspace.root, cancel)?;
    let encoded_rustflags_blake3 = hash_effective_rustflags(&target_triple)?;
    check_cancelled(cancel)?;

    let mut cache_session = VerdictCacheSession::open_for_workspace(
        &pruned.workspace,
        Some(&pruned.scratch.workspace_root()),
        &resolved.cache_dir,
        &resolved.output_dir,
        rustc_version_verbose,
        target_triple,
        "test",
        Vec::new(),
        encoded_rustflags_blake3,
        mutant_shards,
        cache_metrics.cloned(),
    )?;

    check_cancelled(cancel)?;
    let outcomes_rel =
        WorkspaceRelPath::try_from(format!("{}/outcomes.jsonl", resolved.output_dir.as_str()))
            .map_err(turtles_model::TurtlesError::from)?;
    let mut stream_writer = StreamingOutcomesWriter::open(workspace_root, &outcomes_rel)?;
    for record in &outcomes {
        stream_writer.write_record(record)?;
    }

    let run_config = MutantRunConfig::from_run_config(resolved, run_id);
    let execution = execute_mutants_with_cache_and_sink(
        &descriptors,
        &baseline_result.outcome.reach_graph,
        &baseline_result.outcome.timings,
        &baseline_result.discovered_tests,
        &pruned.scratch.workspace_root(),
        &ProcessBaselineCommandRunner,
        &clock,
        &run_config,
        cancel,
        exec_metrics,
        Some(&mut cache_session),
        Some(&mut stream_writer),
    )?;

    outcomes.extend(execution.outcomes);
    let report = build_run_report_with_series_break(
        &pruned,
        resolved,
        &partition,
        baseline_result.outcome.summary,
        &outcomes,
        false,
        score_series_break,
    );
    finalize_streamed_run_artifacts_atomic(
        workspace_root,
        &resolved.output_dir,
        &report,
        &outcomes,
        stream_writer,
    )?;
    write_score_series_snapshot_atomic(
        workspace_root,
        &resolved.cache_dir,
        &current_series_snapshot,
    )?;

    Ok(ShardedRunArtifacts {
        report,
        outcomes,
        cache_hits: execution.cache_hits,
        duration_ms: execution.duration_ms,
        total_viable: partition.total_viable,
        selected_viable,
    })
}
