//! Bounded iterative single-build pruning loop driver, OTel spans, and resplice orchestration.

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};
use std::time::Instant;

use tracing::{error, info, info_span};
use turtles_model::{
    ConfigError, DEFAULT_MAX_DIAGNOSTIC_BYTES, MAX_PRUNE_ITERATIONS, MutantId, PruneResplicer,
    RespliceResult, StrippedConstFnKey, TurtlesError, UnviableBuildError, WorkspaceAttributionMap,
    sanitize_diagnostic_with_paths, strip_backtrace_lines,
};

use super::attribution::{
    attribute_compile_errors_with_targets, collect_unattributable_fn_isolation_ids,
};
use super::cargo_build::{CargoBuildRunner, parse_cargo_build_messages};
use super::{
    AttributionOutcome, CargoBuildOutput, CargoBuildRequest, PruneBuildOutcome, PruneConfig,
    PruneMetrics, format_mutant_ids,
};
use crate::scratch::ScratchWorkspace;
use crate::{CancellationToken, ExecError};

struct PruneLoopState {
    workspace_root: PathBuf,
    const_fns_stripped: u64,
    pruned_mutant_ids: BTreeSet<MutantId>,
    non_default_return_mutant_ids: BTreeSet<MutantId>,
    restored_const_fns: BTreeSet<StrippedConstFnKey>,
    stage2_routed_mutant_ids: BTreeSet<MutantId>,
    build_duration_ms: u64,
}

struct RoundDeltas {
    newly_restored: BTreeSet<StrippedConstFnKey>,
    newly_stage2_routed: BTreeSet<MutantId>,
    newly_non_default_return: BTreeSet<MutantId>,
    newly_pruned: BTreeSet<MutantId>,
}

impl PruneLoopState {
    fn new(workspace_root: PathBuf, const_fns_stripped: u64) -> Self {
        Self {
            workspace_root,
            const_fns_stripped,
            pruned_mutant_ids: BTreeSet::new(),
            non_default_return_mutant_ids: BTreeSet::new(),
            restored_const_fns: BTreeSet::new(),
            stage2_routed_mutant_ids: BTreeSet::new(),
            build_duration_ms: 0,
        }
    }

    fn record_span(&self, span: &tracing::Span, prune_rounds: u32, unattributable_error: bool) {
        record_prune_loop_span(
            span,
            prune_rounds,
            self.pruned_mutant_ids.len(),
            self.restored_const_fns.len(),
            self.stage2_routed_mutant_ids.len(),
            self.build_duration_ms,
            unattributable_error,
        );
    }

    fn compute_round_deltas(&self, attr: &AttributionOutcome) -> RoundDeltas {
        let newly_restored: BTreeSet<StrippedConstFnKey> = attr
            .restored_const_fns
            .difference(&self.restored_const_fns)
            .cloned()
            .collect();
        let newly_stage2_routed: BTreeSet<MutantId> = attr
            .stage2_routed_mutant_ids
            .difference(&self.stage2_routed_mutant_ids)
            .copied()
            .collect();
        let newly_non_default_return: BTreeSet<MutantId> = attr
            .non_default_return_ids
            .iter()
            .copied()
            .filter(|id| {
                !self.non_default_return_mutant_ids.contains(id)
                    && !self.pruned_mutant_ids.contains(id)
                    && !self.stage2_routed_mutant_ids.contains(id)
                    && !newly_stage2_routed.contains(id)
            })
            .collect();
        let newly_pruned: BTreeSet<MutantId> = attr
            .attributed_ids
            .iter()
            .copied()
            .filter(|id| {
                !self.pruned_mutant_ids.contains(id)
                    && !self.non_default_return_mutant_ids.contains(id)
                    && !newly_non_default_return.contains(id)
                    && !self.stage2_routed_mutant_ids.contains(id)
                    && !newly_stage2_routed.contains(id)
            })
            .collect();
        RoundDeltas {
            newly_restored,
            newly_stage2_routed,
            newly_non_default_return,
            newly_pruned,
        }
    }

    fn apply_round_deltas(&mut self, deltas: &RoundDeltas) {
        self.restored_const_fns
            .extend(deltas.newly_restored.iter().cloned());
        self.stage2_routed_mutant_ids
            .extend(deltas.newly_stage2_routed.iter().copied());
        self.pruned_mutant_ids
            .retain(|id| !self.stage2_routed_mutant_ids.contains(id));
        self.non_default_return_mutant_ids
            .retain(|id| !self.stage2_routed_mutant_ids.contains(id));
        self.non_default_return_mutant_ids
            .extend(deltas.newly_non_default_return.iter().copied());
        self.pruned_mutant_ids
            .extend(deltas.newly_pruned.iter().copied());
    }

    fn stage1_disabled_ids(&self) -> BTreeSet<MutantId> {
        self.pruned_mutant_ids
            .union(&self.non_default_return_mutant_ids)
            .copied()
            .chain(self.stage2_routed_mutant_ids.iter().copied())
            .collect()
    }
}

#[allow(clippy::too_many_arguments)]
fn record_prune_loop_span(
    span: &tracing::Span,
    prune_rounds: u32,
    pruned_count: usize,
    const_fn_restored_count: usize,
    const_fn_fallback_count: usize,
    build_duration_ms: u64,
    unattributable_error: bool,
) {
    let count = pruned_count as u64;
    span.record("prune_rounds", u64::from(prune_rounds));
    span.record("pruned_count", count);
    span.record("unviable_count", count);
    span.record("const_fn_restored_count", const_fn_restored_count as u64);
    span.record("const_fn_fallback_count", const_fn_fallback_count as u64);
    span.record("build_duration_ms", build_duration_ms);
    span.record("unattributable_error", unattributable_error);
}

fn build_cargo_request(scratch: &ScratchWorkspace, config: &PruneConfig) -> CargoBuildRequest {
    CargoBuildRequest {
        scratch_workspace_root: scratch.workspace_root(),
        cargo_target_dir: scratch.cargo_target_dir(),
        cargo_path: config.cargo_path.clone(),
        offline: config.offline,
        locked: config.locked,
        timeout: config.build_timeout,
        packages: config.packages.clone(),
        test_targets: config.test_targets.clone(),
        test_lib: config.test_lib,
        features: config.features.clone(),
        all_features: config.all_features,
        no_default_features: config.no_default_features,
    }
}

#[allow(clippy::too_many_arguments)]
fn run_timed_build(
    runner: &dyn CargoBuildRunner,
    request: &CargoBuildRequest,
    cancel: &CancellationToken,
    iteration: u32,
    stage: &'static str,
    state: &mut PruneLoopState,
    loop_span: &tracing::Span,
) -> Result<CargoBuildOutput, ExecError> {
    let build_span = info_span!(
        "exec.cargo_build_no_run",
        "otel.kind" = "client",
        prune_iteration = iteration,
        stage = stage,
        duration_ms = tracing::field::Empty,
    );
    let _entered = build_span.enter();
    let build_started = Instant::now();
    let result = if stage == "check" {
        runner.run_check_tests(request, cancel)
    } else {
        runner.run_build_no_run(request, cancel)
    };
    let round_ms = u64::try_from(build_started.elapsed().as_millis()).unwrap_or(u64::MAX);
    state.build_duration_ms = state.build_duration_ms.saturating_add(round_ms);
    build_span.record("duration_ms", round_ms);
    match result {
        Ok(out) => Ok(out),
        Err(err) => {
            state.record_span(loop_span, iteration, true);
            Err(err)
        }
    }
}

fn check_build_transport_status(
    build_out: &CargoBuildOutput,
    iteration: u32,
    config: &PruneConfig,
    state: &PruneLoopState,
    loop_span: &tracing::Span,
) -> Result<(), ExecError> {
    if build_out.cancelled {
        state.record_span(loop_span, iteration, false);
        return Err(ExecError::Cancelled);
    }
    if build_out.timed_out {
        let detail = "cargo test --no-run timed out during pruning".to_owned();
        state.record_span(loop_span, iteration, true);
        error!(
            prune_iteration = iteration,
            max_prune_iterations = config.max_prune_iterations,
            unattributable_error = true,
            status = "unviable",
            exit_code = 1_i64,
            error = %detail,
            "single-build compilation timed out"
        );
        return Err(ExecError::UnviableBuild(UnviableBuildError { detail }));
    }
    if let Some(stream) = build_out.output_limit_exceeded {
        let detail = format!("cargo test --no-run {stream} exceeded bounded capture limit");
        state.record_span(loop_span, iteration, true);
        error!(
            prune_iteration = iteration,
            max_prune_iterations = config.max_prune_iterations,
            unattributable_error = true,
            status = "unviable",
            exit_code = 1_i64,
            error = %detail,
            "single-build output cap exceeded"
        );
        return Err(ExecError::UnviableBuild(UnviableBuildError { detail }));
    }
    Ok(())
}

fn log_converged(state: &PruneLoopState, iteration: u32, max_prune_iterations: u32) {
    let total_pruned = state.pruned_mutant_ids.len() as u64;
    let total_restored = state.restored_const_fns.len() as u64;
    let total_fallback = state.stage2_routed_mutant_ids.len() as u64;
    if state.const_fns_stripped > 0 || total_restored > 0 {
        info!(
            prune_iteration = iteration,
            prune_rounds = iteration,
            max_prune_iterations,
            pruned_count = total_pruned,
            unviable_count = total_pruned,
            const_fn_stripped_count = state.const_fns_stripped,
            const_fn_restored_count = total_restored,
            const_fn_fallback_count = total_fallback,
            build_duration_ms = state.build_duration_ms,
            status = "converged",
            "single-build pruning converged"
        );
    } else {
        info!(
            prune_iteration = iteration,
            prune_rounds = iteration,
            max_prune_iterations,
            pruned_count = total_pruned,
            unviable_count = total_pruned,
            build_duration_ms = state.build_duration_ms,
            status = "converged",
            "single-build pruning converged"
        );
    }
}

fn format_unattributable_detail(
    attr: &AttributionOutcome,
    stderr: &[u8],
    workspace_root: &Path,
) -> String {
    if let Some(detail) = &attr.unattributable_detail {
        return detail.clone();
    }
    let raw_stderr = String::from_utf8_lossy(stderr);
    let no_bt = strip_backtrace_lines(raw_stderr.trim());
    let cleaned =
        sanitize_diagnostic_with_paths(&no_bt, Some(workspace_root), DEFAULT_MAX_DIAGNOSTIC_BYTES);
    if cleaned.is_empty() {
        "cargo build exited non-zero without attributable diagnostics".to_owned()
    } else {
        cleaned
    }
}

fn emit_round_progress_logs(
    state: &PruneLoopState,
    iteration: u32,
    max_prune_iterations: u32,
    deltas: &RoundDeltas,
    metrics: Option<&PruneMetrics>,
) {
    if !deltas.newly_restored.is_empty() {
        let restore_span = info_span!(
            "exec.const_fn_e0015_restore",
            "otel.kind" = "internal",
            prune_iteration = iteration + 1,
            fallback_stage = "stage1_e0015_restore",
            const_fn_stripped_count = state.const_fns_stripped,
            const_fn_restored_count = state.restored_const_fns.len() as u64,
            const_fn_fallback_count = state.stage2_routed_mutant_ids.len() as u64,
        );
        let _restore_entered = restore_span.enter();
        info!(
            prune_iteration = iteration + 1,
            fallback_stage = "stage1_e0015_restore",
            const_fn_stripped_count = state.const_fns_stripped,
            const_fn_restored_count = state.restored_const_fns.len() as u64,
            const_fn_fallback_count = state.stage2_routed_mutant_ids.len() as u64,
            "restored E0015-attributed const fn declarations and routed mutants to stage 2"
        );
    }

    if !deltas.newly_non_default_return.is_empty() {
        let non_default_csv = format_mutant_ids(&deltas.newly_non_default_return);
        info!(
            prune_iteration = iteration + 1,
            max_prune_iterations,
            non_default_return_count = state.non_default_return_mutant_ids.len() as u64,
            pruned_mutant_ids = %non_default_csv,
            unattributable_error = false,
            status = "non_default_return",
            "skipped non-default Result/Option fallback mutants and resplicing scratch workspace"
        );
    }

    if !deltas.newly_pruned.is_empty() {
        if let Some(metrics) = metrics {
            metrics.record_unviable(deltas.newly_pruned.len() as u64);
        }
        let pruned_csv = format_mutant_ids(&deltas.newly_pruned);
        info!(
            prune_iteration = iteration + 1,
            max_prune_iterations,
            pruned_count = deltas.newly_pruned.len() as u64,
            unviable_count = state.pruned_mutant_ids.len() as u64,
            pruned_mutant_ids = %pruned_csv,
            unattributable_error = false,
            status = "unviable",
            "pruned unviable mutants and resplicing scratch workspace"
        );
    }
}

fn resplice_stage1(
    resplicer: &mut dyn PruneResplicer,
    stage1_disabled_ids: &BTreeSet<MutantId>,
    restored_const_fns: &BTreeSet<StrippedConstFnKey>,
) -> Result<RespliceResult, TurtlesError> {
    if restored_const_fns.is_empty() {
        resplicer.resplice_disabled(stage1_disabled_ids)
    } else {
        resplicer.resplice_with_restored_const_fns(stage1_disabled_ids, restored_const_fns)
    }
}

fn should_abort_unattributable(attr: &AttributionOutcome) -> bool {
    attr.non_summary_error_count == 0
        || (attr.attributed_ids.is_empty()
            && attr.non_default_return_ids.is_empty()
            && attr.restored_const_fns.is_empty())
        || (attr.unattributable_error && !attr.unattributable_cascade_only)
}

fn abort_unattributable(
    detail: String,
    iteration: u32,
    max_prune_iterations: u32,
    state: &PruneLoopState,
    loop_span: &tracing::Span,
    log_msg: &'static str,
) -> ExecError {
    state.record_span(loop_span, iteration, true);
    error!(
        prune_iteration = iteration,
        max_prune_iterations,
        unattributable_error = true,
        status = "unviable",
        exit_code = 1_i64,
        error = %detail,
        "{log_msg}"
    );
    ExecError::UnviableBuild(UnviableBuildError { detail })
}

fn abort_iteration_cap(
    newly_pruned: &BTreeSet<MutantId>,
    iteration: u32,
    max_prune_iterations: u32,
    state: &PruneLoopState,
    loop_span: &tracing::Span,
) -> ExecError {
    let pruned_csv = format_mutant_ids(newly_pruned);
    let detail =
        format!("exceeded max_prune_iterations ({max_prune_iterations}) without clean build");
    state.record_span(loop_span, iteration, false);
    error!(
        prune_iteration = iteration,
        max_prune_iterations,
        pruned_mutant_ids = %pruned_csv,
        unattributable_error = false,
        status = "unviable",
        exit_code = 1_i64,
        error = %detail,
        "single-build pruning exceeded iteration cap"
    );
    ExecError::UnviableBuild(UnviableBuildError { detail })
}

/// Iteratively builds the mutated scratch workspace, attributes compile errors to unviable
/// mutants, resplices disabled mutants via [`PruneResplicer`], and converges within
/// `config.max_prune_iterations` or aborts fail-closed with [`ExecError::UnviableBuild`].
#[allow(clippy::too_many_arguments)]
pub fn prune_and_build_workspace(
    scratch: &ScratchWorkspace,
    resplicer: &mut dyn PruneResplicer,
    mut attribution_map: WorkspaceAttributionMap,
    mut active_mutant_ids: Vec<MutantId>,
    runner: &dyn CargoBuildRunner,
    config: &PruneConfig,
    cancel: &CancellationToken,
    metrics: Option<&PruneMetrics>,
) -> Result<PruneBuildOutcome, ExecError> {
    if config.max_prune_iterations == 0 || config.max_prune_iterations > MAX_PRUNE_ITERATIONS {
        return Err(ExecError::Model(TurtlesError::Config(
            ConfigError::InvalidField {
                field: "max_prune_iterations",
                detail: format!("must be in 1..={MAX_PRUNE_ITERATIONS}"),
            },
        )));
    }

    let const_fns_stripped = attribution_map.stripped_const_fn_count() as u64;
    let loop_span = info_span!(
        "exec.prune_loop",
        "otel.kind" = "internal",
        max_prune_iterations = config.max_prune_iterations,
        const_fn_stripped_count = const_fns_stripped,
        const_fn_restored_count = tracing::field::Empty,
        const_fn_fallback_count = tracing::field::Empty,
        prune_rounds = tracing::field::Empty,
        pruned_count = tracing::field::Empty,
        unviable_count = tracing::field::Empty,
        build_duration_ms = tracing::field::Empty,
        unattributable_error = tracing::field::Empty,
    );
    let _loop_entered = loop_span.enter();

    let request = build_cargo_request(scratch, config);
    let mut state = PruneLoopState::new(scratch.workspace_root(), const_fns_stripped);

    for iteration in 0..=config.max_prune_iterations {
        if cancel.is_cancelled() {
            state.record_span(&loop_span, iteration, false);
            return Err(ExecError::Cancelled);
        }

        let (build_out, parsed) = if config.check_before_link {
            let check_out = run_timed_build(
                runner, &request, cancel, iteration, "check", &mut state, &loop_span,
            )?;
            check_build_transport_status(&check_out, iteration, config, &state, &loop_span)?;

            let check_parsed = parse_cargo_build_messages(&check_out.stdout).inspect_err(|_| {
                state.record_span(&loop_span, iteration, true);
            })?;

            if check_out.exit_code == Some(0) {
                if cancel.is_cancelled() {
                    state.record_span(&loop_span, iteration, false);
                    return Err(ExecError::Cancelled);
                }
                let link_out = run_timed_build(
                    runner, &request, cancel, iteration, "link", &mut state, &loop_span,
                )?;
                check_build_transport_status(&link_out, iteration, config, &state, &loop_span)?;
                let link_parsed =
                    parse_cargo_build_messages(&link_out.stdout).inspect_err(|_| {
                        state.record_span(&loop_span, iteration, true);
                    })?;
                if link_out.exit_code == Some(0) {
                    state.record_span(&loop_span, iteration, false);
                    log_converged(&state, iteration, config.max_prune_iterations);
                    return Ok(PruneBuildOutcome {
                        iterations: iteration,
                        build_duration_ms: state.build_duration_ms,
                        pruned_mutant_ids: state.pruned_mutant_ids,
                        non_default_return_mutant_ids: state.non_default_return_mutant_ids,
                        active_mutant_ids,
                        compiled_test_binaries: link_parsed.compiled_test_binaries,
                        attribution_map,
                        const_fns_stripped: state.const_fns_stripped,
                        const_fns_restored_e0015: state.restored_const_fns,
                        stage2_routed_mutant_ids: state.stage2_routed_mutant_ids,
                    });
                }
                (link_out, link_parsed)
            } else {
                (check_out, check_parsed)
            }
        } else {
            let link_out = run_timed_build(
                runner, &request, cancel, iteration, "link", &mut state, &loop_span,
            )?;
            check_build_transport_status(&link_out, iteration, config, &state, &loop_span)?;
            let link_parsed = parse_cargo_build_messages(&link_out.stdout).inspect_err(|_| {
                state.record_span(&loop_span, iteration, true);
            })?;
            if link_out.exit_code == Some(0) {
                state.record_span(&loop_span, iteration, false);
                log_converged(&state, iteration, config.max_prune_iterations);
                return Ok(PruneBuildOutcome {
                    iterations: iteration,
                    build_duration_ms: state.build_duration_ms,
                    pruned_mutant_ids: state.pruned_mutant_ids,
                    non_default_return_mutant_ids: state.non_default_return_mutant_ids,
                    active_mutant_ids,
                    compiled_test_binaries: link_parsed.compiled_test_binaries,
                    attribution_map,
                    const_fns_stripped: state.const_fns_stripped,
                    const_fns_restored_e0015: state.restored_const_fns,
                    stage2_routed_mutant_ids: state.stage2_routed_mutant_ids,
                });
            }
            (link_out, link_parsed)
        };

        let mut attr = attribute_compile_errors_with_targets(
            &state.workspace_root,
            &parsed.error_diagnostics,
            &parsed.error_diagnostic_targets,
            &attribution_map,
        );
        if should_abort_unattributable(&attr) {
            let isolated_ids = if attr.non_summary_error_count > 0 {
                collect_unattributable_fn_isolation_ids(
                    &state.workspace_root,
                    &parsed.error_diagnostics,
                    &attribution_map,
                    &state.stage1_disabled_ids(),
                )
            } else {
                BTreeSet::new()
            };
            if isolated_ids.is_empty() {
                let detail =
                    format_unattributable_detail(&attr, &build_out.stderr, &state.workspace_root);
                return Err(abort_unattributable(
                    detail,
                    iteration,
                    config.max_prune_iterations,
                    &state,
                    &loop_span,
                    "unattributable compile error aborted single-build pruning",
                ));
            }
            attr.attributed_ids.extend(isolated_ids);
        }

        let deltas = state.compute_round_deltas(&attr);
        if deltas.newly_pruned.is_empty()
            && deltas.newly_non_default_return.is_empty()
            && deltas.newly_restored.is_empty()
        {
            let detail = attr
                .unattributable_detail
                .unwrap_or_else(|| "pruning made zero progress on compiler diagnostics".to_owned());
            return Err(abort_unattributable(
                detail,
                iteration,
                config.max_prune_iterations,
                &state,
                &loop_span,
                "zero-progress pruning loop aborted",
            ));
        }

        if iteration >= config.max_prune_iterations {
            return Err(abort_iteration_cap(
                &deltas.newly_pruned,
                iteration,
                config.max_prune_iterations,
                &state,
                &loop_span,
            ));
        }

        state.apply_round_deltas(&deltas);
        emit_round_progress_logs(
            &state,
            iteration,
            config.max_prune_iterations,
            &deltas,
            metrics,
        );

        let stage1_disabled_ids = state.stage1_disabled_ids();
        let resplice = resplice_stage1(resplicer, &stage1_disabled_ids, &state.restored_const_fns)
            .inspect_err(|_| {
                state.record_span(&loop_span, iteration + 1, true);
            })?;
        attribution_map = resplice.attribution_map;
        active_mutant_ids = resplice
            .active_mutant_ids
            .into_iter()
            .filter(|id| !stage1_disabled_ids.contains(id))
            .collect();
    }

    unreachable!("prune loop exits via convergence or cap overflow")
}
