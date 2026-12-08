//! L3 Epoch-2 pipeline orchestration wiring workspace discovery, scratch mirroring,
//! workspace schemata rewriting, runtime injection, and iterative single-build pruning.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};

use turtles_exec::{
    BaselineCheckOutcome, BaselineRunConfig, CACHE_FORMAT_VERSION, CacheMetrics,
    CacheShardDescriptor, CancellationToken, DiscoverOptions, DiscoveredBaselineTest, ExecError,
    ExecMetrics, InjectedRuntime, MutantRunConfig, ProcessBaselineCommandRunner,
    ProcessCargoBuildRunner, ProgressSink, ProgressSnapshot, PruneBuildOutcome, PruneConfig,
    PruneMetrics, ResolvedWorkspaceScope, ScratchMetrics, ScratchOptions, ScratchReuseOptions,
    ScratchWorkspace, ShardMutantEntry, ShardPartition, SystemClock, TargetWorkspace,
    VerdictCacheSession, VerdictCacheStore, WARM_INDEX_SCHEMA_VERSION, WarmProbeOutcome,
    WarmProbeRequest, WarmRunSnapshot, WarmScopeDescriptor, WarmViableMutant, discover_workspace,
    execute_mutants_with_cache_and_sink, hash_effective_rustflags, hash_equivalents_ledger,
    partition_viable_mutants, persist_warm_snapshot, prepare_reusable_scratch, prepare_scratch,
    prune_and_build_workspace, query_rustc_host_cfg, query_rustc_version_verbose,
    resolve_warm_cache_prebuild, resolve_workspace_scope, run_baseline_checked,
    run_baseline_with_targets, shard_for_workspace_file,
};
use turtles_model::{
    BaselineSummary, BaselineVerificationOutcome, CacheKey, CanonicalTestKey,
    DEFAULT_SCORE_FORMULA, DryRunPreview, EquivalentsLedger, ExecutionMode, ExitCode, Fingerprint,
    FramedHasher, HostCfg, MAX_ENCLOSING_ITEM_PATH_BYTES, MutantId, OUTCOME_SCHEMA_VERSION,
    OutcomeRecord, PreviewCandidateMutant, PreviewExcludedSite, REPORT_SCHEMA_VERSION,
    ResolvedRunConfig, Rfc3339Utc, RunReport, RunScope, SCORE_SERIES_SCHEMA_VERSION,
    ScoreSeriesBreak, ScoreSeriesSnapshot, ShardSpec, SkipsByCategory, UserExclusionSummary,
    Verdict, VerdictSummary, WorkspaceRelPath, compute_viable_set_digest,
    sanitize_diagnostic_fragment,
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
    detect_and_record_score_series_breaks, preview_workspace_mutations,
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
    /// Optional confined owner-only (`0700`) pool directory for locked scratch reuse.
    /// Defaults to `None` (pure ephemeral per-run scratch).
    pub scratch_reuse_dir: Option<PathBuf>,
}

impl Default for PipelineOptions {
    fn default() -> Self {
        Self {
            cargo_path: None,
            offline: true,
            build_timeout: Duration::from_secs(DEFAULT_PIPELINE_BUILD_TIMEOUT_SECS),
            scratch_parent_dir: None,
            scratch_reuse_dir: None,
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
    pub scope: ResolvedWorkspaceScope,
    pub scratch: ScratchWorkspace,
    pub rewrite: WorkspaceRewriteSummary,
    pub injected_runtime: InjectedRuntime,
    pub prune: PruneBuildOutcome,
    pub diff_scoped: bool,
    pub diff_scope_blake3: Option<CacheKey>,
    pub equivalents_blake3: Option<CacheKey>,
}

/// Pre-splice declined workspace summary emitted when candidate mutants exceed `max_mutants`.
#[derive(Debug)]
pub struct DeclinedWorkspaceRun {
    pub workspace: TargetWorkspace,
    pub scope: ResolvedWorkspaceScope,
    pub reason: String,
    pub max_mutants: u32,
    pub candidate_sites: Vec<MutantSite>,
    pub equivalent_matches: Vec<EquivalentSiteMatch>,
    pub diff_scoped: bool,
    pub skips_by_category: SkipsByCategory,
    pub excluded_inline_test_items: u64,
    pub user_exclusions: UserExclusionSummary,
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
            features: resolved.features.clone(),
            all_features: resolved.all_features,
            no_default_features: resolved.no_default_features,
            locked: resolved.locked,
        },
    )?;

    let scope = resolve_workspace_scope(
        &workspace,
        &resolved.packages,
        &resolved.files,
        &resolved.test_packages,
        resolved.test_workspace,
    )?;

    check_cancelled(cancel)?;
    let mut scratch = if let Some(ref pool_dir) = options.scratch_reuse_dir {
        let reuse = prepare_reusable_scratch(
            &workspace,
            &ScratchReuseOptions {
                pool_dir: pool_dir.clone(),
                wait_for_lock: false,
                max_dir_depth: turtles_exec::scratch::DEFAULT_MAX_DIR_DEPTH,
                ephemeral_fallback_parent: options.scratch_parent_dir.clone(),
            },
            scratch_metrics,
        )?;
        reuse.scratch
    } else {
        prepare_scratch(
            &workspace,
            &ScratchOptions {
                parent_dir: options.scratch_parent_dir.clone(),
                ..ScratchOptions::default()
            },
            scratch_metrics,
        )?
    };

    check_cancelled(cancel)?;
    let build_pkg_set: BTreeSet<String> = scope.build_packages.iter().cloned().collect();
    let mut targets: Vec<RewriteTargetRoot> = Vec::new();
    for member in &workspace.members {
        if !build_pkg_set.contains(member.name.as_str()) {
            continue;
        }
        for target in &member.targets {
            targets.push(RewriteTargetRoot {
                package_name: member.name.clone(),
                root_file: target.rel_path.clone(),
            });
        }
    }

    let diff_scoped = filter.diff_scope.is_some();
    let diff_was_empty = filter.diff_scope.as_ref().is_some_and(DiffScope::is_empty);
    let diff_scope_blake3 = filter.diff_scope.as_ref().map(hash_diff_scope);
    let equivalents_blake3 = hash_equivalents_ledger(filter.equivalents.as_ref());

    let ws_filter = WorkspaceFilter {
        files: (!scope.selected_files.is_empty())
            .then(|| scope.selected_files.iter().cloned().collect()),
        exclude_files: resolved.exclude_files.clone(),
        exclude_re: resolved.exclude_re.clone(),
        diff_scope: filter.diff_scope.clone(),
        equivalents: filter.equivalents.clone(),
        max_mutants: resolved.max_mutants,
    };

    let host_cfg = query_rustc_host_cfg(&workspace.root, cancel)?;

    let rewrite_cfg = WorkspaceRewriteConfig {
        allow_unsafe: resolved.allow_unsafe,
        host_cfg: Some(host_cfg),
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
            user_exclusions,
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
                    scope,
                    reason,
                    max_mutants,
                    candidate_sites,
                    equivalent_matches,
                    diff_scoped,
                    skips_by_category,
                    excluded_inline_test_items,
                    user_exclusions,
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
    let injected_runtime = scratch.inject_runtime_for_packages(
        &workspace,
        scope.is_scoped.then_some(&build_pkg_set),
        rewrite.max_mutant_id,
    )?;
    if resolved.locked {
        scratch.patch_lockfile_for_runtime(&workspace, &injected_runtime)?;
    }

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
        scratch.mark_ready()?;
        let prune = PruneBuildOutcome {
            iterations: 0,
            build_duration_ms: 0,
            pruned_mutant_ids: BTreeSet::new(),
            active_mutant_ids: Vec::new(),
            compiled_test_binaries: Vec::new(),
            attribution_map: rewrite.attribution_map.clone(),
        };
        return Ok(PreparedWorkspaceOutcome::Ready(Box::new(
            PrunedWorkspaceBuild {
                workspace,
                scope,
                scratch,
                rewrite,
                injected_runtime,
                prune,
                diff_scoped,
                diff_scope_blake3,
                equivalents_blake3,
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
        locked: resolved.locked,
        packages: scope.cargo_test_package_specs(&workspace),
        features: resolved.features.clone(),
        all_features: resolved.all_features,
        no_default_features: resolved.no_default_features,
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
    scratch.mark_ready()?;

    Ok(PreparedWorkspaceOutcome::Ready(Box::new(
        PrunedWorkspaceBuild {
            workspace,
            scope,
            scratch,
            rewrite,
            injected_runtime,
            prune,
            diff_scoped,
            diff_scope_blake3,
            equivalents_blake3,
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

/// Complete report and outcome payload produced by a sharded or unsharded `turtles run`.
#[derive(Debug, Clone)]
pub struct ShardedRunArtifacts {
    pub report: RunReport,
    pub outcomes: Vec<OutcomeRecord>,
    pub cache_hits: u64,
    pub cache_misses: u64,
    pub prune_rounds: u32,
    pub build_duration_ms: u64,
    pub duration_ms: u64,
    pub total_viable: usize,
    pub selected_viable: usize,
}

/// Result of executing a sharded or unsharded workspace run, preserving the persisted
/// baseline-failure [`RunReport`] so callers can render `--format json` on exit `4`.
#[derive(Debug)]
pub enum ShardedRunOutcome {
    Completed(ShardedRunArtifacts),
    BaselineFailed { report: RunReport, error: ExecError },
}

fn optional_source_snippet(snippet: &str) -> Option<String> {
    (!snippet.is_empty()).then(|| snippet.to_owned())
}

fn scrubbed_enclosing_item_path(raw: &str) -> String {
    sanitize_diagnostic_fragment(raw, MAX_ENCLOSING_ITEM_PATH_BYTES)
}

fn optional_enclosing_item_path(raw: &str) -> Option<String> {
    let clean = scrubbed_enclosing_item_path(raw);
    (!clean.trim().is_empty()).then_some(clean)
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
            source_snippet: optional_source_snippet(&site.source_snippet),
            enclosing_item_path: optional_enclosing_item_path(&site.enclosing_item_path),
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
            source_snippet: optional_source_snippet(&matched.site.source_snippet),
            enclosing_item_path: optional_enclosing_item_path(&matched.site.enclosing_item_path),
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
/// `equivalent` outcomes), recording an optional pre-detected [`ScoreSeriesBreak`] on the
/// persisted declined `report.json` while leaving `.turtles/cache/` strictly untouched.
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
            source_snippet: optional_source_snippet(&matched.site.source_snippet),
            enclosing_item_path: optional_enclosing_item_path(&matched.site.enclosing_item_path),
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
            source_snippet: optional_source_snippet(&site.source_snippet),
            enclosing_item_path: optional_enclosing_item_path(&site.enclosing_item_path),
            verdict: Verdict::Declined,
            duration_ms: 0,
            killing_test: None,
            reaching_tests: Vec::new(),
            cached: false,
            status_reason: Some(declined.reason.clone()),
        });
    }

    let packages = declined.scope.selected_packages.clone();

    let mut excluded_targets = declined
        .workspace
        .excluded_targets_summary_for_packages(&declined.scope.selected_packages);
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
    let total = verdicts.total();
    let mutation_score = verdicts.mutation_score();
    let killed_including_timeout = verdicts.killed_including_timeout_score();
    let caught_over_tested = verdicts.caught_over_tested_score();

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
            test_packages: declined.scope.test_packages.clone(),
            test_workspace: declined.scope.test_workspace,
            features: resolved.features.clone(),
            all_features: resolved.all_features,
            no_default_features: resolved.no_default_features,
            files: declined.scope.selected_files.clone(),
            exclude_files: resolved.exclude_files.clone(),
            exclude_re: resolved.exclude_re.clone(),
            test_filters: resolved.test_filters.clone(),
            exclude_tests: resolved.exclude_tests.clone(),
            diff_scoped: declined.diff_scoped,
        },
        verdicts,
        total,
        mutation_score,
        score_formula: DEFAULT_SCORE_FORMULA.to_owned(),
        killed_including_timeout,
        caught_over_tested,
        skips_by_category: declined.skips_by_category,
        excluded_targets,
        user_exclusions: declined.user_exclusions,
        score_series_break,
        declined_reason: Some(declined.reason),
        equivalent_ids,
    };

    write_declined_run_artifacts_atomic(workspace_root, &resolved.output_dir, &report, &outcomes)?;

    Ok(ShardedRunArtifacts {
        report,
        outcomes,
        cache_hits: 0,
        cache_misses: 0,
        prune_rounds: 0,
        build_duration_ms: 0,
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
            source_snippet: site.source_snippet.clone(),
            enclosing_item_path: scrubbed_enclosing_item_path(&site.enclosing_item_path),
        });
    }
    Ok(partition_viable_mutants(candidates, shard))
}

/// Builds a schema-valid [`RunReport`] from workspace metadata, shard partition metadata,
/// baseline summary, combined outcome records, and an optional detected [`ScoreSeriesBreak`].
pub fn build_run_report_with_series_break(
    build: &PrunedWorkspaceBuild,
    resolved: &ResolvedRunConfig,
    partition: &ShardPartition,
    baseline: BaselineSummary,
    outcomes: &[OutcomeRecord],
    baseline_failed: bool,
    score_series_break: Option<ScoreSeriesBreak>,
) -> RunReport {
    build_run_report_from_parts(
        &build.workspace,
        &build.scope,
        resolved,
        partition,
        baseline,
        outcomes,
        baseline_failed,
        build.diff_scoped,
        build.rewrite.skips_by_category,
        build.rewrite.excluded_inline_test_items,
        build.rewrite.user_exclusions,
        score_series_break,
    )
}

#[allow(clippy::too_many_arguments)]
fn build_run_report_from_parts(
    workspace: &TargetWorkspace,
    scope: &ResolvedWorkspaceScope,
    resolved: &ResolvedRunConfig,
    partition: &ShardPartition,
    baseline: BaselineSummary,
    outcomes: &[OutcomeRecord],
    baseline_failed: bool,
    diff_scoped: bool,
    skips_by_category: SkipsByCategory,
    excluded_inline_test_items: u64,
    user_exclusions: UserExclusionSummary,
    score_series_break: Option<ScoreSeriesBreak>,
) -> RunReport {
    let packages = scope.selected_packages.clone();

    let mut excluded_targets =
        workspace.excluded_targets_summary_for_packages(&scope.selected_packages);
    excluded_targets.inline_test_items = excluded_targets
        .inline_test_items
        .saturating_add(excluded_inline_test_items);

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

    let total = verdicts.total();
    let mutation_score = verdicts.mutation_score();
    let killed_including_timeout = verdicts.killed_including_timeout_score();
    let caught_over_tested = verdicts.caught_over_tested_score();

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
            test_packages: scope.test_packages.clone(),
            test_workspace: scope.test_workspace,
            features: resolved.features.clone(),
            all_features: resolved.all_features,
            no_default_features: resolved.no_default_features,
            files: scope.selected_files.clone(),
            exclude_files: resolved.exclude_files.clone(),
            exclude_re: resolved.exclude_re.clone(),
            test_filters: resolved.test_filters.clone(),
            exclude_tests: resolved.exclude_tests.clone(),
            diff_scoped,
        },
        verdicts,
        total,
        mutation_score,
        score_formula: DEFAULT_SCORE_FORMULA.to_owned(),
        killed_including_timeout,
        caught_over_tested,
        skips_by_category,
        excluded_targets,
        user_exclusions,
        score_series_break,
        declined_reason: None,
        equivalent_ids,
    }
}

fn hash_diff_scope(diff_scope: &DiffScope) -> CacheKey {
    let mut files: Vec<&WorkspaceRelPath> = diff_scope.changed_files().collect();
    files.sort();
    let mut hasher = FramedHasher::new("turtles:diff-scope:v1");
    hasher.update_u64(files.len() as u64);
    for file in files {
        hasher.update_str(file.as_str());
        if let Some(lines) = diff_scope.changed_lines_for(file) {
            hasher.update_u64(lines.len() as u64);
            for &line in lines {
                hasher.update_u32(line);
            }
        } else {
            hasher.update_u64(0);
        }
    }
    hasher.finalize_cache_key()
}

fn build_warm_scope_descriptor(
    scope: &ResolvedWorkspaceScope,
    resolved: &ResolvedRunConfig,
    diff_scoped: bool,
    diff_scope_blake3: Option<CacheKey>,
    equivalents_blake3: Option<CacheKey>,
) -> WarmScopeDescriptor {
    WarmScopeDescriptor {
        selected_packages: scope.selected_packages.clone(),
        build_packages: scope.build_packages.clone(),
        test_packages: scope.test_packages.clone(),
        test_workspace: scope.test_workspace,
        features: resolved.features.clone(),
        all_features: resolved.all_features,
        no_default_features: resolved.no_default_features,
        selected_files: scope.selected_files.clone(),
        exclude_files: resolved
            .exclude_files
            .iter()
            .map(|p| p.as_str().to_owned())
            .collect(),
        exclude_re: resolved
            .exclude_re
            .iter()
            .map(|p| p.as_str().to_owned())
            .collect(),
        test_filters: resolved
            .test_filters
            .iter()
            .map(|p| p.as_str().to_owned())
            .collect(),
        exclude_tests: resolved
            .exclude_tests
            .iter()
            .map(|p| p.as_str().to_owned())
            .collect(),
        is_scoped: scope.is_scoped,
        allow_unsafe: resolved.allow_unsafe,
        exclude_flaky: resolved.exclude_flaky,
        max_prune_iterations: resolved.max_prune_iterations,
        max_mutants: resolved.max_mutants,
        timeout_multiplier_bits: resolved.timeout_multiplier.get().to_bits(),
        min_timeout_ms: resolved.min_timeout_ms,
        diff_scoped,
        diff_scope_blake3,
        equivalents_blake3,
    }
}

/// Attempts auditable pre-build warm-cache resolution over an unchanged scope without
/// mirroring scratch, running `cargo test --no-run`, executing baseline tests, or
/// spawning any mutant test subprocess. Returns `Ok(None)` cleanly on any cache miss,
/// input change, or corrupt snapshot/shard so the caller falls back to a live build.
#[allow(clippy::too_many_arguments)]
pub fn try_resolve_warm_run_prebuild(
    workspace_root: &Path,
    resolved: &ResolvedRunConfig,
    options: &PipelineOptions,
    filter: &WorkspaceRunFilter,
    run_id: &str,
    cancel: &CancellationToken,
    exec_metrics: Option<&ExecMetrics>,
    cache_metrics: Option<&CacheMetrics>,
    rewrite_metrics: Option<&RewriteMetrics>,
    scratch_metrics: Option<&ScratchMetrics>,
) -> anyhow::Result<Option<ShardedRunArtifacts>> {
    check_cancelled(cancel)?;
    // Non-creating read-only check avoids extra subprocesses on cold or zero-write runs.
    if VerdictCacheStore::open_existing_readonly(
        workspace_root,
        &resolved.cache_dir,
        cache_metrics.cloned(),
    )?
    .is_none()
    {
        return Ok(None);
    }

    let workspace = discover_workspace(
        workspace_root,
        &DiscoverOptions {
            cargo_path: options.cargo_path.clone(),
            features: resolved.features.clone(),
            all_features: resolved.all_features,
            no_default_features: resolved.no_default_features,
            locked: resolved.locked,
        },
    )?;
    let scope = resolve_workspace_scope(
        &workspace,
        &resolved.packages,
        &resolved.files,
        &resolved.test_packages,
        resolved.test_workspace,
    )?;
    check_cancelled(cancel)?;

    let diff_scoped = filter.diff_scope.is_some();
    let diff_scope_blake3 = filter.diff_scope.as_ref().map(hash_diff_scope);
    let equivalents_blake3 = hash_equivalents_ledger(filter.equivalents.as_ref());
    let warm_scope = build_warm_scope_descriptor(
        &scope,
        resolved,
        diff_scoped,
        diff_scope_blake3,
        equivalents_blake3,
    );

    let (rustc_version_verbose, target_triple) =
        query_rustc_version_verbose(&workspace.root, cancel)?;
    let encoded_rustflags_blake3 = hash_effective_rustflags(&target_triple)?;
    check_cancelled(cancel)?;

    let resolution = {
        let warm_span = tracing::info_span!(
            "cache.warm_resolve",
            "otel.kind" = "internal",
            "os.type" = crate::telemetry::os_type_label(),
            run_id = %run_id,
            warm_fast_path = tracing::field::Empty,
        );
        let _warm_entered = warm_span.enter();

        let probe = WarmProbeRequest {
            workspace: &workspace,
            cache_dir: &resolved.cache_dir,
            output_dir: &resolved.output_dir,
            scope: &warm_scope,
            shard: resolved.shard,
            rustc_version_verbose: &rustc_version_verbose,
            target_triple: &target_triple,
            cargo_profile: "test",
            sorted_cargo_features: &resolved.features,
            all_features: resolved.all_features,
            no_default_features: resolved.no_default_features,
            encoded_rustflags_blake3: &encoded_rustflags_blake3,
            skip_rule_version: SKIP_RULE_VERSION,
            report_schema_version: REPORT_SCHEMA_VERSION,
            metrics: cache_metrics,
        };
        match resolve_warm_cache_prebuild(&probe)? {
            WarmProbeOutcome::Hit(res) => {
                warm_span.record("warm_fast_path", true);
                res
            }
            WarmProbeOutcome::Fallback => {
                warm_span.record("warm_fast_path", false);
                return Ok(None);
            }
        }
    };

    check_cancelled(cancel)?;
    let started = Instant::now();
    if let Some(m) = scratch_metrics {
        m.record_disk_ratio(0.0);
    }

    let (score_series_break, current_series_snapshot) =
        resolve_score_series_break(workspace_root, resolved, rewrite_metrics)?;

    let selected_viable = resolution.viable_outcomes.len();
    let total_viable = resolution.partition.total_viable;
    let cache_hits = resolution.cache_hits;
    let jobs = MutantRunConfig::from_run_config(resolved, run_id).jobs;

    let outcomes_rel =
        WorkspaceRelPath::try_from(format!("{}/outcomes.jsonl", resolved.output_dir.as_str()))
            .map_err(turtles_model::TurtlesError::from)?;
    let mut stream_writer = StreamingOutcomesWriter::open(workspace_root, &outcomes_rel)?;

    let mut outcomes = Vec::with_capacity(
        resolution.unviable_outcomes.len()
            + resolution.equivalent_outcomes.len()
            + resolution.viable_outcomes.len(),
    );
    for record in resolution.unviable_outcomes {
        stream_writer.write_record(&record)?;
        outcomes.push(record);
    }
    for record in resolution.equivalent_outcomes {
        if let Some(m) = exec_metrics {
            m.record_verdict(Verdict::Equivalent);
        }
        stream_writer.write_record(&record)?;
        outcomes.push(record);
    }

    let duration_ms = {
        let _dispatch_span = tracing::info_span!(
            "exec.mutant_dispatch",
            "otel.kind" = "internal",
            "os.type" = crate::telemetry::os_type_label(),
            run_id = %run_id,
            execution_mode = "single_build_schemata",
            total_mutants = selected_viable as u64,
            jobs = jobs as u64,
            warm_fast_path = true,
        )
        .entered();

        for record in resolution.viable_outcomes {
            if let Some(m) = exec_metrics {
                m.record_verdict(record.verdict);
            }
            stream_writer.write_record(&record)?;
            outcomes.push(record);
        }

        if let Some(m) = exec_metrics {
            m.set_active_workers(0);
        }

        let elapsed_ms = started.elapsed().as_millis() as u64;
        tracing::info!(
            target: "turtles_exec::heartbeat",
            phase = "mutant_execution",
            run_id = %run_id,
            completed_mutants = selected_viable as u64,
            total_mutants = selected_viable as u64,
            active_workers = 0_u64,
            cache_hits,
            timeouts = 0_u64,
            elapsed_ms,
            "turtles.exec.heartbeat"
        );
        elapsed_ms
    };

    let report = build_run_report_from_parts(
        &workspace,
        &scope,
        resolved,
        &resolution.partition,
        resolution.baseline_summary,
        &outcomes,
        false,
        resolution.diff_scoped,
        resolution.skips_by_category,
        resolution.excluded_inline_test_items,
        resolution.user_exclusions,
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

    Ok(Some(ShardedRunArtifacts {
        report,
        outcomes,
        cache_hits,
        cache_misses: 0,
        prune_rounds: 0,
        build_duration_ms: 0,
        duration_ms,
        total_viable,
        selected_viable,
    }))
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
/// discovered `tests_total`, executes exclusively the shard's disjoint viable slice, wires
/// prior score-series metadata detection (`turtles.rewrite.score_series_break_total`),
/// streams per-mutant `outcomes.jsonl` via [`StreamingOutcomesWriter`], and atomically
/// persists `<output_dir>/report.json` and `<cache_dir>/score-series.json`.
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
    match execute_sharded_workspace_run_with_progress(
        pruned,
        workspace_root,
        resolved,
        run_id,
        cancel,
        exec_metrics,
        cache_metrics,
        rewrite_metrics,
        None,
    )? {
        ShardedRunOutcome::Completed(artifacts) => Ok(artifacts),
        ShardedRunOutcome::BaselineFailed { error, .. } => Err(error.into()),
    }
}

/// Executes a sharded or unsharded workspace run with an optional [`ProgressSink`] and returns
/// [`ShardedRunOutcome`] so CLI callers can emit `--format json` on baseline failure (exit `4`).
#[allow(clippy::too_many_arguments)]
pub fn execute_sharded_workspace_run_with_progress(
    pruned: PrunedWorkspaceBuild,
    workspace_root: &Path,
    resolved: &ResolvedRunConfig,
    run_id: impl Into<String>,
    cancel: &CancellationToken,
    exec_metrics: Option<&ExecMetrics>,
    cache_metrics: Option<&CacheMetrics>,
    rewrite_metrics: Option<&RewriteMetrics>,
    progress_sink: Option<Arc<dyn ProgressSink>>,
) -> anyhow::Result<ShardedRunOutcome> {
    check_cancelled(cancel)?;
    let (score_series_break, current_series_snapshot) =
        resolve_score_series_break(workspace_root, resolved, rewrite_metrics)?;

    let unviable_outcomes = resolve_workspace_unviable_outcomes(&pruned)?;
    let equivalent_outcomes = resolve_workspace_equivalent_outcomes(&pruned);
    if let Some(m) = exec_metrics {
        for _ in &equivalent_outcomes {
            m.record_verdict(Verdict::Equivalent);
        }
    }
    let mut outcomes = Vec::with_capacity(unviable_outcomes.len() + equivalent_outcomes.len());
    outcomes.extend(unviable_outcomes.iter().cloned());
    outcomes.extend(equivalent_outcomes.iter().cloned());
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
        // Never materialize `<cache_dir>` or `<cache_dir>/.gitignore` on zero-mutant / empty-diff runs.
        if VerdictCacheStore::open_existing_readonly(workspace_root, &resolved.cache_dir, None)?
            .is_some()
        {
            write_score_series_snapshot_atomic(
                workspace_root,
                &resolved.cache_dir,
                &current_series_snapshot,
            )?;
        }
        if let Some(ref sink) = progress_sink
            && (!unviable_outcomes.is_empty() || !equivalent_outcomes.is_empty())
        {
            let unviable = unviable_outcomes.len() as u64;
            let equivalent = equivalent_outcomes.len() as u64;
            sink.on_progress(&ProgressSnapshot {
                completed: 0,
                viable_total: 0,
                total: unviable.saturating_add(equivalent),
                unviable,
                equivalent,
                caught: 0,
                missed: 0,
                no_coverage: 0,
                timeout: 0,
                cached: 0,
                elapsed_ms: 0,
                is_final: true,
            });
        }
        return Ok(ShardedRunOutcome::Completed(ShardedRunArtifacts {
            report,
            outcomes,
            cache_hits: 0,
            cache_misses: 0,
            prune_rounds: pruned.prune.iterations,
            build_duration_ms: pruned.prune.build_duration_ms,
            duration_ms: 0,
            total_viable: partition.total_viable,
            selected_viable: 0,
        }));
    }

    let baseline_cfg = BaselineRunConfig::from_run_config(resolved);
    let clock = SystemClock::new();
    let baseline_result = match run_baseline_checked(
        &pruned.workspace,
        &pruned.scratch,
        &pruned.prune,
        pruned.rewrite.max_mutant_id,
        &ProcessBaselineCommandRunner,
        &clock,
        &baseline_cfg,
        cancel,
    )? {
        BaselineCheckOutcome::Passed(res) => res,
        BaselineCheckOutcome::Failed { summary, error, .. } => {
            let report = build_run_report_with_series_break(
                &pruned,
                resolved,
                &partition,
                summary,
                &[],
                true,
                score_series_break,
            );
            let _ = persist_run_artifacts(workspace_root, &resolved.output_dir, &report, &[]);
            return Ok(ShardedRunOutcome::BaselineFailed { report, error });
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
        resolved.features.clone(),
        encoded_rustflags_blake3,
        mutant_shards,
        cache_metrics.cloned(),
    )?
    .with_cargo_feature_modes(resolved.all_features, resolved.no_default_features)
    .with_build_packages(if pruned.scope.is_scoped {
        pruned.scope.build_packages.clone()
    } else {
        Vec::new()
    })
    .with_test_scope(
        pruned.scope.test_packages.clone(),
        pruned.scope.test_workspace,
    )
    .with_scope_filters(
        resolved
            .exclude_files
            .iter()
            .map(|p| p.as_str().to_owned())
            .collect(),
        resolved
            .exclude_re
            .iter()
            .map(|p| p.as_str().to_owned())
            .collect(),
        resolved
            .test_filters
            .iter()
            .map(|p| p.as_str().to_owned())
            .collect(),
        resolved
            .exclude_tests
            .iter()
            .map(|p| p.as_str().to_owned())
            .collect(),
    );

    check_cancelled(cancel)?;
    let outcomes_rel =
        WorkspaceRelPath::try_from(format!("{}/outcomes.jsonl", resolved.output_dir.as_str()))
            .map_err(turtles_model::TurtlesError::from)?;
    let mut stream_writer = StreamingOutcomesWriter::open(workspace_root, &outcomes_rel)?;
    for record in &outcomes {
        stream_writer.write_record(record)?;
    }

    let mut run_config = MutantRunConfig::from_run_config(resolved, run_id);
    run_config.progress_sink = progress_sink;
    run_config.unviable_mutants = unviable_outcomes.len() as u64;
    run_config.equivalent_mutants = equivalent_outcomes.len() as u64;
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

    outcomes.extend(execution.outcomes.iter().cloned());

    let baseline_summary = baseline_result.outcome.summary;
    let can_persist_warm = !partition.selected.is_empty()
        && baseline_summary.ready
        && baseline_summary.passed
        && baseline_summary.failed_tests.is_empty()
        && !cancel.is_cancelled()
        && execution.outcomes.iter().all(|o| o.verdict.is_cacheable());

    if can_persist_warm {
        let all_viable = partition_build_viable_mutants(&pruned, None)?;
        let viable_mutants: Vec<WarmViableMutant> = all_viable
            .selected
            .iter()
            .map(|entry| {
                let reaching = baseline_result
                    .outcome
                    .reach_graph
                    .tests_for_mutant(entry.mutant_id)
                    .to_vec();
                let mut packages = Vec::new();
                for test_key in &reaching {
                    if let Some(meta) = baseline_result.discovered_tests.get(test_key) {
                        packages.push(meta.package_name.clone());
                    } else if let Some((pkg, _)) = test_key.as_str().split_once("::") {
                        packages.push(pkg.to_owned());
                    }
                }
                WarmViableMutant::from_shard_entry(entry, reaching, packages)
            })
            .collect();

        let warm_scope = build_warm_scope_descriptor(
            &pruned.scope,
            resolved,
            pruned.diff_scoped,
            pruned.diff_scope_blake3.clone(),
            pruned.equivalents_blake3.clone(),
        );
        let cache_env = cache_session.environment();
        let warm_snapshot = WarmRunSnapshot {
            schema_version: WARM_INDEX_SCHEMA_VERSION,
            cache_format_version: CACHE_FORMAT_VERSION,
            turtles_version: cache_env.turtles_version.clone(),
            skip_rule_version: SKIP_RULE_VERSION,
            report_schema_version: REPORT_SCHEMA_VERSION,
            scope_key: warm_scope.scope_key(),
            rustc_version_verbose: cache_env.rustc_version_verbose.clone(),
            target_triple: cache_env.target_triple.clone(),
            cargo_profile: cache_env.cargo_profile.clone(),
            sorted_cargo_features: cache_env.sorted_cargo_features.clone(),
            all_features: cache_env.all_features,
            no_default_features: cache_env.no_default_features,
            test_packages: cache_env.test_packages.clone(),
            test_workspace: cache_env.test_workspace,
            encoded_rustflags_blake3: cache_env.encoded_rustflags_blake3.clone(),
            has_lockfile: pruned.workspace.has_lockfile,
            cargo_lock_blake3: cache_env.cargo_lock_blake3.clone(),
            combined_sources_blake3: cache_env.source_snapshot.combined_sources_blake3.clone(),
            diff_scoped: pruned.diff_scoped,
            baseline_summary: baseline_summary.clone(),
            skips_by_category: pruned.rewrite.skips_by_category,
            excluded_inline_test_items: pruned.rewrite.excluded_inline_test_items,
            user_exclusions: pruned.rewrite.user_exclusions,
            unviable_outcomes,
            equivalent_outcomes,
            viable_mutants,
        };
        persist_warm_snapshot(
            workspace_root,
            &resolved.cache_dir,
            &warm_scope,
            &warm_snapshot,
            cache_metrics,
        )?;
    }

    let report = build_run_report_with_series_break(
        &pruned,
        resolved,
        &partition,
        baseline_summary,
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

    Ok(ShardedRunOutcome::Completed(ShardedRunArtifacts {
        report,
        outcomes,
        cache_hits: execution.cache_hits,
        cache_misses: execution.cache_misses,
        prune_rounds: pruned.prune.iterations,
        build_duration_ms: pruned.prune.build_duration_ms,
        duration_ms: execution.duration_ms,
        total_viable: partition.total_viable,
        selected_viable,
    }))
}

/// Runs a strictly read-only, zero-write workspace scope and exclusion preview without
/// creating scratch directories, invoking `cargo build`/`test`/`rustc`, or touching
/// `cache_dir` or `output_dir`.
pub fn run_dry_run_preview(
    workspace_root: &Path,
    resolved: &ResolvedRunConfig,
    options: &PipelineOptions,
    filter: &WorkspaceRunFilter,
    cancel: &CancellationToken,
) -> anyhow::Result<DryRunPreview> {
    check_cancelled(cancel)?;
    let workspace = discover_workspace(
        workspace_root,
        &DiscoverOptions {
            cargo_path: options.cargo_path.clone(),
            features: resolved.features.clone(),
            all_features: resolved.all_features,
            no_default_features: resolved.no_default_features,
            locked: resolved.locked,
        },
    )?;
    let scope = resolve_workspace_scope(
        &workspace,
        &resolved.packages,
        &resolved.files,
        &resolved.test_packages,
        resolved.test_workspace,
    )?;
    check_cancelled(cancel)?;

    let build_pkg_set: BTreeSet<String> = scope.build_packages.iter().cloned().collect();
    let mut targets: Vec<RewriteTargetRoot> = Vec::new();
    for member in &workspace.members {
        if !build_pkg_set.contains(member.name.as_str()) {
            continue;
        }
        for target in &member.targets {
            targets.push(RewriteTargetRoot {
                package_name: member.name.clone(),
                root_file: target.rel_path.clone(),
            });
        }
    }

    let ws_filter = WorkspaceFilter {
        files: (!scope.selected_files.is_empty())
            .then(|| scope.selected_files.iter().cloned().collect()),
        exclude_files: resolved.exclude_files.clone(),
        exclude_re: resolved.exclude_re.clone(),
        diff_scope: filter.diff_scope.clone(),
        equivalents: filter.equivalents.clone(),
        max_mutants: resolved.max_mutants,
    };

    let rewrite_cfg = WorkspaceRewriteConfig {
        allow_unsafe: resolved.allow_unsafe,
        host_cfg: Some(HostCfg::current_process()),
        ..WorkspaceRewriteConfig::default()
    };

    let summary = preview_workspace_mutations(workspace_root, &targets, &rewrite_cfg, &ws_filter)?;
    check_cancelled(cancel)?;

    let mut excluded_targets =
        workspace.excluded_targets_summary_for_packages(&scope.selected_packages);
    excluded_targets.inline_test_items = excluded_targets
        .inline_test_items
        .saturating_add(summary.excluded_inline_test_items);

    let mut excluded_sites: Vec<PreviewExcludedSite> = summary
        .excluded_sites
        .into_iter()
        .map(|ex| PreviewExcludedSite {
            package: ex.site.package,
            file: ex.site.file,
            line: ex.site.location.line,
            column: ex.site.location.column,
            enclosing_item_path: ex.site.enclosing_item_path,
            operator: ex.site.operator.source_token().to_owned(),
            replacement: ex.site.replacement.label.to_owned(),
            fingerprint: ex.site.fingerprint,
            reason: ex.reason,
        })
        .collect();
    excluded_sites.sort_by(|a, b| {
        a.file
            .cmp(&b.file)
            .then_with(|| a.line.cmp(&b.line))
            .then_with(|| a.column.cmp(&b.column))
            .then_with(|| a.fingerprint.cmp(&b.fingerprint))
    });

    let mut candidate_mutants: Vec<PreviewCandidateMutant> = summary
        .candidate_sites
        .into_iter()
        .map(|site| {
            let source_snippet = if site.source_snippet.trim().is_empty() {
                format!(
                    "{} -> {}",
                    site.operator.source_token(),
                    site.replacement.label
                )
            } else {
                site.source_snippet
            };
            PreviewCandidateMutant {
                package: site.package,
                file: site.file,
                line: site.location.line,
                column: site.location.column,
                end_line: site.end_location.line,
                end_column: site.end_location.column,
                enclosing_item_path: scrubbed_enclosing_item_path(&site.enclosing_item_path),
                operator: site.operator.source_token().to_owned(),
                replacement: site.replacement.label.to_owned(),
                source_snippet,
                fingerprint: site.fingerprint,
            }
        })
        .collect();
    candidate_mutants.sort_by(|a, b| {
        a.file
            .cmp(&b.file)
            .then_with(|| a.line.cmp(&b.line))
            .then_with(|| a.column.cmp(&b.column))
            .then_with(|| a.fingerprint.cmp(&b.fingerprint))
    });

    let preview = DryRunPreview {
        schema_version: REPORT_SCHEMA_VERSION,
        scope: RunScope {
            mode: ExecutionMode::SingleBuildSchemata,
            shard: resolved.shard,
            shard_viable_total: None,
            shard_set_digest: None,
            packages: scope.selected_packages,
            test_packages: scope.test_packages,
            test_workspace: scope.test_workspace,
            features: resolved.features.clone(),
            all_features: resolved.all_features,
            no_default_features: resolved.no_default_features,
            files: scope.selected_files,
            exclude_files: resolved.exclude_files.clone(),
            exclude_re: resolved.exclude_re.clone(),
            test_filters: resolved.test_filters.clone(),
            exclude_tests: resolved.exclude_tests.clone(),
            diff_scoped: filter.diff_scope.is_some(),
        },
        in_scope_files: summary.in_scope_files,
        excluded_files: summary.excluded_files,
        excluded_sites,
        candidate_mutants,
        skips_by_category: summary.skips_by_category,
        skips_by_file: summary.skips_by_file,
        excluded_targets,
        user_exclusions: summary.user_exclusions,
        would_decline: summary.would_decline,
        declined_reason: summary.declined_reason,
    };
    preview
        .validate()
        .map_err(turtles_model::TurtlesError::from)?;
    Ok(preview)
}
