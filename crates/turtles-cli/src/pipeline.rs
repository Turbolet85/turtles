//! L3 Epoch-2 pipeline orchestration wiring workspace discovery, scratch mirroring,
//! workspace schemata rewriting, runtime injection, and iterative single-build pruning.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::time::Duration;

use turtles_exec::{
    BaselineRunConfig, CacheMetrics, CacheShardDescriptor, CancellationToken, DiscoverOptions,
    DiscoveredBaselineTest, ExecError, ExecMetrics, InjectedRuntime, MutantDescriptor,
    MutantExecutionOutcome, MutantRunConfig, ProcessBaselineCommandRunner, ProcessCargoBuildRunner,
    PruneBuildOutcome, PruneConfig, PruneMetrics, ScratchMetrics, ScratchOptions, ScratchWorkspace,
    SystemClock, TargetWorkspace, VerdictCacheSession, discover_workspace,
    execute_mutants_with_cache, hash_effective_rustflags, prepare_scratch,
    prune_and_build_workspace, query_rustc_version_verbose, run_baseline_with_targets,
    shard_for_workspace_file,
};
use turtles_model::{BaselineVerificationOutcome, CanonicalTestKey, MutantId, ResolvedRunConfig};
use turtles_rewrite::{
    MutantSite, RewriteMetrics, RewriteTargetRoot, WorkspaceResplicer, WorkspaceRewriteConfig,
    WorkspaceRewriteSummary,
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

/// Complete Epoch-2 output ready for Epoch-3 baseline and parallel mutant execution.
#[derive(Debug)]
pub struct PrunedWorkspaceBuild {
    pub workspace: TargetWorkspace,
    pub scratch: ScratchWorkspace,
    pub rewrite: WorkspaceRewriteSummary,
    pub injected_runtime: InjectedRuntime,
    pub prune: PruneBuildOutcome,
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

    let (mut resplicer, rewrite) = WorkspaceResplicer::rewrite_workspace(
        &scratch.workspace_root(),
        &targets,
        &WorkspaceRewriteConfig::default(),
        rewrite_metrics,
    )?;

    check_cancelled(cancel)?;
    let injected_runtime = scratch.inject_runtime(&workspace, rewrite.max_mutant_id)?;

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

    Ok(PrunedWorkspaceBuild {
        workspace,
        scratch,
        rewrite,
        injected_runtime,
        prune,
    })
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
