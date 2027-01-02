//! Partial warm-cache execution orchestrator.
//!
//! Streams verified cached outcomes from a [`WarmPartialResolution`] and executes
//! strictly the uncached Stage-1 timeout mutants under the held exclusive `0700`
//! compiled-scratch slot lock without rebuilding or re-running the baseline.

use std::path::Path;
use std::time::Instant;

use turtles_exec::{
    CacheMetrics, CancellationToken, ExecMetrics, MutantRunConfig, ProcessBaselineCommandRunner,
    ScratchMetrics, SystemClock, VerdictCacheSession, WarmPartialResolution, WarmScopeDescriptor,
    WeakMutationPlan, execute_mutants_with_cache_and_sink, persist_warm_snapshot,
};
use turtles_model::{ResolvedRunConfig, Verdict, WorkspaceRelPath};
use turtles_report::{
    StreamingOutcomesWriter, finalize_streamed_run_artifacts_atomic,
    write_score_series_snapshot_atomic,
};
use turtles_rewrite::RewriteMetrics;

use crate::pipeline::{
    PipelineOptions, ShardedRunArtifacts, build_run_report_from_parts, check_cancelled,
    resolve_score_series_break_with_output_root,
};

#[allow(clippy::too_many_arguments)]
pub(crate) fn execute_partial_warm_resolution(
    workspace: &turtles_exec::TargetWorkspace,
    output_root: &Path,
    scope: &turtles_exec::ResolvedWorkspaceScope,
    resolved: &ResolvedRunConfig,
    options: &PipelineOptions,
    warm_scope: &WarmScopeDescriptor,
    run_id: &str,
    partial: WarmPartialResolution,
    mirrored_sibling_assets_count: u64,
    cancel: &CancellationToken,
    exec_metrics: Option<&ExecMetrics>,
    cache_metrics: Option<&CacheMetrics>,
    rewrite_metrics: Option<&RewriteMetrics>,
    scratch_metrics: Option<&ScratchMetrics>,
) -> anyhow::Result<ShardedRunArtifacts> {
    check_cancelled(cancel)?;
    let started = Instant::now();
    if let Some(m) = scratch_metrics {
        m.record_disk_ratio(0.0);
    }

    let WarmPartialResolution {
        partition,
        execution_mode,
        baseline_summary,
        skips_by_category,
        excluded_inline_test_items,
        user_exclusions,
        const_fallback,
        weak_mutation,
        diff_scoped,
        unviable_outcomes,
        equivalent_outcomes,
        cached_viable_outcomes,
        uncached_mutants,
        uncached_reach_graph,
        uncached_timings,
        uncached_discovered_tests,
        mut cache_session,
        compiled_scratch_lease,
        snapshot_for_upgrade,
    } = partial;

    let (score_series_break, current_series_snapshot) =
        resolve_score_series_break_with_output_root(
            &workspace.root,
            output_root,
            resolved,
            rewrite_metrics,
        )?;

    let cache_hits = cached_viable_outcomes.len() as u64;
    let selected_viable = cached_viable_outcomes.len() + uncached_mutants.len();
    let total_viable = partition.total_viable;

    let outcomes_rel =
        WorkspaceRelPath::try_from(format!("{}/outcomes.jsonl", resolved.output_dir.as_str()))
            .map_err(turtles_model::TurtlesError::from)?;
    let mut stream_writer = StreamingOutcomesWriter::open(output_root, &outcomes_rel)?;

    let mut outcomes =
        Vec::with_capacity(unviable_outcomes.len() + equivalent_outcomes.len() + selected_viable);
    for record in unviable_outcomes {
        stream_writer.write_record(&record)?;
        outcomes.push(record);
    }
    let eq_count = equivalent_outcomes.len() as u64;
    for record in equivalent_outcomes {
        if let Some(m) = exec_metrics {
            m.record_verdict(Verdict::Equivalent);
        }
        stream_writer.write_record(&record)?;
        outcomes.push(record);
    }
    let unviable_count = outcomes
        .iter()
        .filter(|o| o.verdict == Verdict::Unviable)
        .count() as u64;
    for record in cached_viable_outcomes {
        if let Some(m) = exec_metrics {
            m.record_verdict(record.verdict);
        }
        stream_writer.write_record(&record)?;
        outcomes.push(record);
    }

    let mut run_config = MutantRunConfig::from_run_config(resolved, run_id.to_owned());
    run_config.unviable_mutants = unviable_count;
    run_config.equivalent_mutants = eq_count;
    run_config.worker_tmp_root = Some(compiled_scratch_lease.worker_tmp_root.clone());
    run_config.weak_mutation = WeakMutationPlan::default();

    let clock = SystemClock::new();
    let session_ref: &mut VerdictCacheSession = &mut cache_session;
    // Hold `compiled_scratch_lease` for the entire duration of uncached mutant execution.
    let execution = execute_mutants_with_cache_and_sink(
        &uncached_mutants,
        &uncached_reach_graph,
        &uncached_timings,
        &uncached_discovered_tests,
        &compiled_scratch_lease.workspace_root,
        &ProcessBaselineCommandRunner,
        &clock,
        &run_config,
        cancel,
        exec_metrics,
        Some(session_ref),
        Some(&mut stream_writer),
    )?;
    drop(compiled_scratch_lease);

    if let Some(m) = exec_metrics {
        m.set_active_workers(0);
    }

    let timeout_count = execution
        .outcomes
        .iter()
        .filter(|o| o.verdict == Verdict::Timeout)
        .count() as u64;
    let all_resolved_cacheable = resolved.shard.is_none()
        && !execution.outcomes.is_empty()
        && execution.outcomes.iter().all(|o| o.verdict.is_cacheable());
    outcomes.extend(execution.outcomes);

    if all_resolved_cacheable {
        let mut upgraded = snapshot_for_upgrade;
        for vm in &mut upgraded.viable_mutants {
            vm.uncached_transient = false;
        }
        upgraded.compiled_scratch = None;
        persist_warm_snapshot(
            &workspace.root,
            &resolved.cache_dir,
            warm_scope,
            &upgraded,
            cache_metrics,
        )?;
    }

    let duration_ms = started.elapsed().as_millis() as u64;
    tracing::info!(
        target: "turtles_exec::heartbeat",
        phase = "mutant_execution",
        run_id = %run_id,
        completed_mutants = selected_viable as u64,
        total_mutants = selected_viable as u64,
        active_workers = 0_u64,
        cache_hits,
        timeouts = timeout_count,
        elapsed_ms = duration_ms,
        "turtles.exec.heartbeat"
    );

    let report = build_run_report_from_parts(
        workspace,
        scope,
        resolved,
        &partition,
        execution_mode,
        baseline_summary,
        &outcomes,
        false,
        diff_scoped,
        options.manifest_path.clone(),
        skips_by_category,
        excluded_inline_test_items,
        user_exclusions,
        const_fallback,
        weak_mutation,
        None,
        score_series_break,
    );

    finalize_streamed_run_artifacts_atomic(
        output_root,
        &resolved.output_dir,
        &report,
        &outcomes,
        stream_writer,
    )?;
    write_score_series_snapshot_atomic(
        &workspace.root,
        &resolved.cache_dir,
        &current_series_snapshot,
    )?;

    Ok(ShardedRunArtifacts {
        report,
        outcomes,
        cache_hits,
        cache_misses: execution.cache_misses,
        prune_rounds: 0,
        build_duration_ms: 0,
        duration_ms,
        tail_parallel_slots_peak: execution.tail_parallel_slots_peak,
        worker_tmp_confined: execution.worker_tmp_confined,
        mirrored_sibling_assets_count,
        total_viable,
        selected_viable,
    })
}
