//! L3 Epoch-2 pipeline orchestration wiring workspace discovery, scratch mirroring,
//! workspace schemata rewriting, runtime injection, and iterative single-build pruning.

use std::path::{Path, PathBuf};
use std::time::Duration;

use turtles_exec::{
    BaselineRunConfig, CancellationToken, DiscoverOptions, InjectedRuntime,
    ProcessBaselineCommandRunner, ProcessCargoBuildRunner, PruneBuildOutcome, PruneConfig,
    PruneMetrics, ScratchMetrics, ScratchOptions, ScratchWorkspace, SystemClock, TargetWorkspace,
    discover_workspace, prepare_scratch, prune_and_build_workspace,
    run_baseline_and_build_reach_graph,
};
use turtles_model::{BaselineVerificationOutcome, MutantId, ResolvedRunConfig};
use turtles_rewrite::{
    RewriteMetrics, RewriteTargetRoot, WorkspaceResplicer, WorkspaceRewriteConfig,
    WorkspaceRewriteSummary,
};

const DEFAULT_PIPELINE_BUILD_TIMEOUT_SECS: u64 = 600;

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
    let workspace = discover_workspace(
        workspace_root,
        &DiscoverOptions {
            cargo_path: options.cargo_path.clone(),
        },
    )?;

    let scratch = prepare_scratch(
        &workspace,
        &ScratchOptions {
            parent_dir: options.scratch_parent_dir.clone(),
            ..ScratchOptions::default()
        },
        scratch_metrics,
    )?;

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

    let injected_runtime = scratch.inject_runtime(&workspace, rewrite.max_mutant_id)?;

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
}

/// Runs fail-closed baseline verification and cross-crate reach graph construction
/// over a converged single-build scratch workspace.
pub fn verify_baseline_and_build_reach_graph(
    build: PrunedWorkspaceBuild,
    resolved: &ResolvedRunConfig,
    cancel: &CancellationToken,
) -> anyhow::Result<VerifiedWorkspaceBaseline> {
    let config = BaselineRunConfig::from_run_config(resolved);
    let clock = SystemClock::new();
    let baseline = run_baseline_and_build_reach_graph(
        &build.workspace,
        &build.scratch,
        &build.prune,
        build.rewrite.max_mutant_id,
        &ProcessBaselineCommandRunner,
        &clock,
        &config,
        cancel,
    )?;
    Ok(VerifiedWorkspaceBaseline { build, baseline })
}
