//! Pre-execution validation, verdict-cache lookup/partitioning, zero-reach settlement,
//! cache writeback, and [`OutcomeSink`] streaming.

use std::collections::{BTreeMap, BTreeSet};

use tracing::{info, warn};
use turtles_model::{
    CacheKey, CanonicalTestKey, ExecutionMode, MutantId, OUTCOME_SCHEMA_VERSION, OutcomeRecord,
    OutcomeSink, ReachGraph, TestBaselineTiming, Verdict, VerdictSummary, WeakMutationSummary,
};

use super::{
    ExecMetrics, MutantDescriptor, WeakMutationPlan, order_reaching_tests, verdict_status_label,
};
use crate::baseline::DiscoveredBaselineTest;
use crate::cache::{CacheShardDescriptor, VerdictCacheSession};
use crate::{CancellationToken, ExecError};

pub(super) struct PreparedMutants<'a> {
    pub(super) outcomes: Vec<OutcomeRecord>,
    pub(super) summary: VerdictSummary,
    pub(super) weak_mutation: WeakMutationSummary,
    pub(super) completed_mutants: u64,
    pub(super) cache_hits: u64,
    pub(super) cache_misses: u64,
    pub(super) runnable: Vec<&'a MutantDescriptor>,
    pub(super) runnable_keys: BTreeMap<MutantId, (CacheShardDescriptor, CacheKey)>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum WeakMutationDecision {
    NotProbed,
    IpcFallback,
    Infected,
    Uninfected,
}

fn classify_weak_mutation_mutant(
    mutant_id: MutantId,
    reach_graph: &ReachGraph,
    plan: &WeakMutationPlan,
) -> WeakMutationDecision {
    if !plan.enabled || !plan.probed_mutants.contains(&mutant_id) {
        return WeakMutationDecision::NotProbed;
    }
    let reaching = reach_graph.tests_for_mutant(mutant_id);
    if reaching
        .iter()
        .any(|t| plan.ipc_fallback_tests.contains(t) || !plan.sink_initialized_tests.contains(t))
    {
        return WeakMutationDecision::IpcFallback;
    }
    if plan.diverged_mutants.contains(&mutant_id) {
        return WeakMutationDecision::Infected;
    }
    WeakMutationDecision::Uninfected
}

pub(super) fn validate_mutant_descriptors<'a>(
    mutants: &'a [MutantDescriptor],
    reach_graph: &ReachGraph,
    timings: &BTreeMap<CanonicalTestKey, TestBaselineTiming>,
    discovered_tests: &BTreeMap<CanonicalTestKey, DiscoveredBaselineTest>,
) -> Result<Vec<(&'a MutantDescriptor, bool)>, ExecError> {
    let mut seen_ids = BTreeSet::new();
    let mut validated: Vec<(&'a MutantDescriptor, bool)> = Vec::with_capacity(mutants.len());

    for descriptor in mutants {
        if !seen_ids.insert(descriptor.mutant_id) {
            return Err(ExecError::IpcContract {
                detail: format!(
                    "duplicate mutant descriptor for mutant {}",
                    descriptor.mutant_id.get()
                ),
            });
        }
        if descriptor.line == 0 {
            return Err(ExecError::IpcContract {
                detail: format!(
                    "invalid 0 line number for mutant {}",
                    descriptor.mutant_id.get()
                ),
            });
        }

        let ordered = order_reaching_tests(descriptor.mutant_id, reach_graph, timings)?;
        let is_zero_reach = ordered.is_empty();
        validate_discovered_targets(descriptor.mutant_id, &ordered, discovered_tests)?;
        validated.push((descriptor, is_zero_reach));
    }

    Ok(validated)
}

fn validate_discovered_targets(
    mutant_id: MutantId,
    ordered: &[CanonicalTestKey],
    discovered_tests: &BTreeMap<CanonicalTestKey, DiscoveredBaselineTest>,
) -> Result<(), ExecError> {
    for test_key in ordered {
        if !discovered_tests.contains_key(test_key) {
            return Err(ExecError::IpcContract {
                detail: format!(
                    "missing discovered test metadata for reaching test '{test_key}' on mutant {}",
                    mutant_id.get()
                ),
            });
        }
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
pub(super) fn build_outcome_record(
    descriptor: &MutantDescriptor,
    cache_key: Option<CacheKey>,
    verdict: Verdict,
    duration_ms: u64,
    killing_test: Option<CanonicalTestKey>,
    reaching_tests: Vec<CanonicalTestKey>,
    cached: bool,
    status_reason: Option<String>,
) -> OutcomeRecord {
    OutcomeRecord {
        schema_version: OUTCOME_SCHEMA_VERSION,
        mutant_id: Some(descriptor.mutant_id),
        fingerprint: descriptor.fingerprint.clone(),
        cache_key,
        file: descriptor.file.clone(),
        line: descriptor.line,
        column: descriptor.column,
        end_line: descriptor.end_line,
        end_column: descriptor.end_column,
        operator: descriptor.operator.clone(),
        replacement: descriptor.replacement.clone(),
        verdict,
        duration_ms,
        killing_test,
        reaching_tests,
        cached,
        status_reason,
        source_snippet: (!descriptor.source_snippet.is_empty())
            .then(|| descriptor.source_snippet.clone()),
        enclosing_item_path: (!descriptor.enclosing_item_path.is_empty())
            .then(|| descriptor.enclosing_item_path.clone()),
        execution_mode: ExecutionMode::SingleBuildSchemata,
        not_infected: false,
    }
}

pub(super) fn emit_to_sink(
    sink: &mut Option<&mut dyn OutcomeSink>,
    record: &OutcomeRecord,
) -> Result<(), ExecError> {
    if let Some(sink) = sink.as_deref_mut() {
        sink.record_outcome(record)?;
        sink.flush()?;
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
pub(super) fn partition_mutants_with_cache<'a>(
    validated: Vec<(&'a MutantDescriptor, bool)>,
    reach_graph: &ReachGraph,
    discovered_tests: &BTreeMap<CanonicalTestKey, DiscoveredBaselineTest>,
    weak_mutation: &WeakMutationPlan,
    cancel: &CancellationToken,
    metrics: Option<&ExecMetrics>,
    cache: &mut Option<&mut VerdictCacheSession>,
    sink: &mut Option<&mut dyn OutcomeSink>,
) -> Result<PreparedMutants<'a>, ExecError> {
    let mut prepared = PreparedMutants {
        outcomes: Vec::with_capacity(validated.len()),
        summary: VerdictSummary::default(),
        weak_mutation: WeakMutationSummary {
            enabled: weak_mutation.enabled,
            probed_sites: if weak_mutation.enabled {
                weak_mutation.workspace_probed_sites
            } else {
                0
            },
            infected_sites: 0,
            uninfected_short_circuited: 0,
            ipc_fallback_full_exec: 0,
        },
        completed_mutants: 0,
        cache_hits: 0,
        cache_misses: 0,
        runnable: Vec::new(),
        runnable_keys: BTreeMap::new(),
    };
    let mut zero_reach: Vec<(
        &'a MutantDescriptor,
        Option<(CacheShardDescriptor, CacheKey)>,
    )> = Vec::new();
    let mut uninfected: Vec<(
        &'a MutantDescriptor,
        Option<(CacheShardDescriptor, CacheKey)>,
    )> = Vec::new();

    for (descriptor, is_zero_reach) in validated {
        if cancel.is_cancelled() {
            return Err(ExecError::Cancelled);
        }

        if is_zero_reach {
            match lookup_cached_mutant(
                descriptor,
                reach_graph,
                discovered_tests,
                false,
                cache,
                metrics,
                sink,
                &mut prepared,
            )? {
                CacheLookupState::Hit => continue,
                CacheLookupState::Miss(key_info)
                | CacheLookupState::ContradictionBypass(key_info) => {
                    zero_reach.push((descriptor, key_info));
                }
            }
            continue;
        }

        let decision =
            classify_weak_mutation_mutant(descriptor.mutant_id, reach_graph, weak_mutation);
        match decision {
            WeakMutationDecision::NotProbed => {}
            WeakMutationDecision::IpcFallback => {
                prepared.weak_mutation.ipc_fallback_full_exec = prepared
                    .weak_mutation
                    .ipc_fallback_full_exec
                    .saturating_add(1);
            }
            WeakMutationDecision::Infected => {
                prepared.weak_mutation.infected_sites =
                    prepared.weak_mutation.infected_sites.saturating_add(1);
            }
            WeakMutationDecision::Uninfected => {}
        }

        let is_uninfected = decision == WeakMutationDecision::Uninfected;
        match lookup_cached_mutant(
            descriptor,
            reach_graph,
            discovered_tests,
            is_uninfected,
            cache,
            metrics,
            sink,
            &mut prepared,
        )? {
            CacheLookupState::Hit => continue,
            CacheLookupState::ContradictionBypass(key_info) => {
                prepared.weak_mutation.ipc_fallback_full_exec = prepared
                    .weak_mutation
                    .ipc_fallback_full_exec
                    .saturating_add(1);
                if let Some(info) = key_info {
                    prepared.runnable_keys.insert(descriptor.mutant_id, info);
                }
                prepared.runnable.push(descriptor);
            }
            CacheLookupState::Miss(key_info) => {
                if is_uninfected {
                    uninfected.push((descriptor, key_info));
                } else {
                    if let Some(info) = key_info {
                        prepared.runnable_keys.insert(descriptor.mutant_id, info);
                    }
                    prepared.runnable.push(descriptor);
                }
            }
        }
    }

    settle_zero_reach_mutants(zero_reach, cancel, metrics, cache, sink, &mut prepared)?;
    settle_uninfected_mutants(
        uninfected,
        reach_graph,
        cancel,
        metrics,
        cache,
        sink,
        &mut prepared,
    )?;
    Ok(prepared)
}

enum CacheLookupState {
    Hit,
    Miss(Option<(CacheShardDescriptor, CacheKey)>),
    ContradictionBypass(Option<(CacheShardDescriptor, CacheKey)>),
}

#[allow(clippy::too_many_arguments)]
fn lookup_cached_mutant(
    descriptor: &MutantDescriptor,
    reach_graph: &ReachGraph,
    discovered_tests: &BTreeMap<CanonicalTestKey, DiscoveredBaselineTest>,
    expect_uninfected_missed: bool,
    cache: &mut Option<&mut VerdictCacheSession>,
    metrics: Option<&ExecMetrics>,
    sink: &mut Option<&mut dyn OutcomeSink>,
    prepared: &mut PreparedMutants<'_>,
) -> Result<CacheLookupState, ExecError> {
    let Some(session) = cache.as_deref_mut() else {
        return Ok(CacheLookupState::Miss(None));
    };

    let (shard, key) = session.compute_key(descriptor, reach_graph, discovered_tests)?;
    let Some(cached_entry) = session
        .lookup_with_reason(&shard, &key, Some(&descriptor.fingerprint))?
        .entry
    else {
        prepared.cache_misses += 1;
        return Ok(CacheLookupState::Miss(Some((shard, key))));
    };

    if expect_uninfected_missed && cached_entry.verdict != Verdict::Missed {
        warn!(
            mutant_id = u64::from(descriptor.mutant_id.get()),
            status = verdict_status_label(cached_entry.verdict),
            reason = "weak_mutation_cache_verdict_contradiction",
            "weak-mutation uninfected mutant contradicted cached non-missed verdict; bypassing cache for live execution"
        );
        prepared.cache_misses += 1;
        return Ok(CacheLookupState::ContradictionBypass(Some((shard, key))));
    }

    prepared.summary.record(cached_entry.verdict);
    if let Some(m) = metrics {
        m.record_verdict(cached_entry.verdict);
    }
    let mut record = build_outcome_record(
        descriptor,
        Some(key),
        cached_entry.verdict,
        cached_entry.duration_ms,
        cached_entry.killing_test,
        reach_graph.tests_for_mutant(descriptor.mutant_id).to_vec(),
        true,
        None,
    );
    if expect_uninfected_missed {
        record.not_infected = true;
        prepared.weak_mutation.uninfected_short_circuited = prepared
            .weak_mutation
            .uninfected_short_circuited
            .saturating_add(1);
        info!(
            mutant_id = u64::from(descriptor.mutant_id.get()),
            status = "missed",
            not_infected = true,
            cache_hit = true,
            "weak-mutation short-circuited uninfected mutant from cache"
        );
    }
    emit_to_sink(sink, &record)?;
    prepared.outcomes.push(record);
    prepared.cache_hits += 1;
    prepared.completed_mutants += 1;
    Ok(CacheLookupState::Hit)
}

fn settle_uninfected_mutants(
    uninfected: Vec<(&MutantDescriptor, Option<(CacheShardDescriptor, CacheKey)>)>,
    reach_graph: &ReachGraph,
    cancel: &CancellationToken,
    metrics: Option<&ExecMetrics>,
    cache: &mut Option<&mut VerdictCacheSession>,
    sink: &mut Option<&mut dyn OutcomeSink>,
    prepared: &mut PreparedMutants<'_>,
) -> Result<(), ExecError> {
    for (descriptor, key_info) in uninfected {
        prepared.summary.record(Verdict::Missed);
        if let Some(m) = metrics {
            m.record_verdict(Verdict::Missed);
        }
        let cache_key =
            if let (Some(session), Some((shard, key))) = (cache.as_deref_mut(), &key_info) {
                if !cancel.is_cancelled() {
                    session.record_verdict(
                        shard,
                        key,
                        &descriptor.fingerprint,
                        Verdict::Missed,
                        0,
                        None,
                    )?;
                }
                Some(key.clone())
            } else {
                key_info.map(|(_, key)| key)
            };
        let mut record = build_outcome_record(
            descriptor,
            cache_key,
            Verdict::Missed,
            0,
            None,
            reach_graph.tests_for_mutant(descriptor.mutant_id).to_vec(),
            false,
            None,
        );
        record.not_infected = true;
        info!(
            mutant_id = u64::from(descriptor.mutant_id.get()),
            status = "missed",
            not_infected = true,
            cache_hit = false,
            "weak-mutation short-circuited uninfected mutant"
        );
        emit_to_sink(sink, &record)?;
        prepared.outcomes.push(record);
        prepared.completed_mutants += 1;
        prepared.weak_mutation.uninfected_short_circuited = prepared
            .weak_mutation
            .uninfected_short_circuited
            .saturating_add(1);
    }
    Ok(())
}

fn settle_zero_reach_mutants(
    zero_reach: Vec<(&MutantDescriptor, Option<(CacheShardDescriptor, CacheKey)>)>,
    cancel: &CancellationToken,
    metrics: Option<&ExecMetrics>,
    cache: &mut Option<&mut VerdictCacheSession>,
    sink: &mut Option<&mut dyn OutcomeSink>,
    prepared: &mut PreparedMutants<'_>,
) -> Result<(), ExecError> {
    for (descriptor, key_info) in zero_reach {
        prepared.summary.record(Verdict::NoCoverage);
        if let Some(m) = metrics {
            m.record_verdict(Verdict::NoCoverage);
        }
        let cache_key =
            if let (Some(session), Some((shard, key))) = (cache.as_deref_mut(), &key_info) {
                if !cancel.is_cancelled() {
                    session.record_verdict(
                        shard,
                        key,
                        &descriptor.fingerprint,
                        Verdict::NoCoverage,
                        0,
                        None,
                    )?;
                }
                Some(key.clone())
            } else {
                key_info.map(|(_, key)| key)
            };
        let record = build_outcome_record(
            descriptor,
            cache_key,
            Verdict::NoCoverage,
            0,
            None,
            Vec::new(),
            false,
            None,
        );
        emit_to_sink(sink, &record)?;
        prepared.outcomes.push(record);
        prepared.completed_mutants += 1;
    }
    Ok(())
}

pub(super) fn record_worker_verdict_in_cache(
    outcome: &mut OutcomeRecord,
    runnable_keys: &BTreeMap<MutantId, (CacheShardDescriptor, CacheKey)>,
    cache: &mut Option<&mut VerdictCacheSession>,
    cancel: &CancellationToken,
    has_fatal_err: bool,
) -> Result<(), ExecError> {
    let Some(id) = outcome.mutant_id else {
        return Ok(());
    };
    let Some((shard, key)) = runnable_keys.get(&id) else {
        return Ok(());
    };

    outcome.cache_key = Some(key.clone());
    outcome.cached = false;
    if outcome.verdict.is_cacheable()
        && !cancel.is_cancelled()
        && !has_fatal_err
        && let Some(session) = cache.as_deref_mut()
    {
        session.record_verdict(
            shard,
            key,
            &outcome.fingerprint,
            outcome.verdict,
            outcome.duration_ms,
            outcome.killing_test.clone(),
        )?;
    }
    Ok(())
}

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
mod tests {
    use std::collections::{BTreeMap, BTreeSet};
    use std::path::Path;
    use std::time::Duration;

    use opentelemetry::metrics::MeterProvider as _;
    use opentelemetry_sdk::metrics::SdkMeterProvider;
    use turtles_model::{
        OutcomeRecord, OutcomeSink, ReachGraph, SchemaError, TurtlesError, Verdict,
    };

    use super::super::test_support::{
        FakeClock, MockMutantCommandRunner, TestManualReader, cmd_out, descriptor, discovered, key,
        make_test_cache_session, mid, mutant_id_from_spec, timing,
    };
    use super::super::{
        ExecMetrics, MutantRunConfig, execute_mutants_with_cache,
        execute_mutants_with_cache_and_sink,
    };
    use crate::cache::{CacheMetrics, CacheShardDescriptor};
    use crate::process::IsolatedCommandOutput;
    use crate::{CancellationToken, ExecError};

    struct RecordingSink {
        seen: Vec<OutcomeRecord>,
        flushes: usize,
        fail_on: Option<usize>,
    }

    impl OutcomeSink for RecordingSink {
        fn record_outcome(&mut self, record: &OutcomeRecord) -> Result<(), TurtlesError> {
            if self.fail_on == Some(self.seen.len()) {
                return Err(TurtlesError::Schema(SchemaError::InvariantViolation {
                    detail: "synthetic sink write failure".to_owned(),
                }));
            }
            self.seen.push(record.clone());
            Ok(())
        }

        fn flush(&mut self) -> Result<(), TurtlesError> {
            self.flushes += 1;
            Ok(())
        }
    }

    #[test]
    fn execute_mutants_with_cache_serves_warm_hits_and_skips_non_cacheable_outcomes() {
        let ws = tempfile::tempdir().unwrap();
        let t1 = key("demo::lib::demo::tests::t1");
        let graph = ReachGraph::from_active_and_hits(
            &[mid(1), mid(2), mid(3), mid(4)],
            BTreeMap::from([(t1.clone(), BTreeSet::from([mid(1), mid(2), mid(4)]))]),
        );
        let timings = BTreeMap::from([(t1.clone(), timing(&t1, 5, 500))]);
        let targets = BTreeMap::from([(t1.clone(), discovered(&t1, "tests::t1"))]);
        let cfg = MutantRunConfig {
            jobs: 1,
            run_id: "run-cache-unit".to_owned(),
            ..MutantRunConfig::default()
        };

        let reader = TestManualReader::new();
        let provider = SdkMeterProvider::builder()
            .with_reader(reader.clone())
            .build();
        let meter = provider.meter("turtles-exec");
        let exec_metrics = ExecMetrics::new(&meter);
        let cache_metrics = CacheMetrics::new(&meter);

        let mut cold_runner = MockMutantCommandRunner::new();
        cold_runner
            .expect_run_command()
            .times(3)
            .returning(|spec, _| match mutant_id_from_spec(spec).as_str() {
                "1" => Ok(cmd_out(Some(101), b"assertion failed")),
                "2" => Ok(cmd_out(Some(0), b"")),
                "4" => Ok(IsolatedCommandOutput {
                    timed_out: true,
                    ..cmd_out(None, b"")
                }),
                other => panic!("unexpected mutant id {other}"),
            });

        let mut cold_session =
            make_test_cache_session(ws.path(), &[1, 2, 3, 4], Some(cache_metrics.clone()));
        let cold = execute_mutants_with_cache(
            &[
                descriptor(1, 10),
                descriptor(2, 20),
                descriptor(3, 30),
                descriptor(4, 40),
            ],
            &graph,
            &timings,
            &targets,
            Path::new("/scratch/workspace"),
            &cold_runner,
            &FakeClock::new([0, 10, 20, 30, 40, 50, 60, 70]),
            &cfg,
            &CancellationToken::new(),
            Some(&exec_metrics),
            Some(&mut cold_session),
        )
        .unwrap();
        assert_eq!(cold.cache_hits, 0);
        assert_eq!(cold.cache_misses, 4);
        assert_eq!(cold.total_test_invocations, 3);
        assert_eq!(cold.summary.caught, 1);
        assert_eq!(cold.summary.missed, 1);
        assert_eq!(cold.summary.no_coverage, 1);
        assert_eq!(cold.summary.timeout, 1);
        assert!(
            cold.outcomes
                .iter()
                .all(|o| !o.cached && o.cache_key.is_some())
        );

        let mut all_hit_runner = MockMutantCommandRunner::new();
        all_hit_runner.expect_run_command().times(0);
        let mut warm_session =
            make_test_cache_session(ws.path(), &[1, 2, 3, 4], Some(cache_metrics.clone()));
        let warm = execute_mutants_with_cache(
            &[descriptor(1, 10), descriptor(2, 20), descriptor(3, 30)],
            &graph,
            &timings,
            &targets,
            Path::new("/scratch/workspace"),
            &all_hit_runner,
            &FakeClock::new([0, 5]),
            &cfg,
            &CancellationToken::new(),
            Some(&exec_metrics),
            Some(&mut warm_session),
        )
        .unwrap();
        assert_eq!(warm.cache_hits, 3);
        assert_eq!(warm.cache_misses, 0);
        assert_eq!(warm.total_test_invocations, 0);
        assert_eq!(warm.heartbeats_emitted, 1);
        assert!(
            warm.outcomes
                .iter()
                .all(|o| o.cached && o.cache_key.is_some())
        );
        assert_eq!(warm.outcomes[0].verdict, Verdict::Caught);
        assert_eq!(warm.outcomes[1].verdict, Verdict::Missed);
        assert_eq!(warm.outcomes[2].verdict, Verdict::NoCoverage);

        let mut retry_runner = MockMutantCommandRunner::new();
        retry_runner
            .expect_run_command()
            .times(1)
            .returning(|_, _| Ok(cmd_out(Some(101), b"now caught")));
        let mut retry_session =
            make_test_cache_session(ws.path(), &[1, 2, 3, 4], Some(cache_metrics.clone()));
        let retried = execute_mutants_with_cache(
            &[descriptor(4, 40)],
            &graph,
            &timings,
            &targets,
            Path::new("/scratch/workspace"),
            &retry_runner,
            &FakeClock::new([0, 5, 10]),
            &cfg,
            &CancellationToken::new(),
            Some(&exec_metrics),
            Some(&mut retry_session),
        )
        .unwrap();
        assert_eq!(retried.cache_hits, 0);
        assert_eq!(retried.cache_misses, 1);
        assert_eq!(retried.outcomes[0].verdict, Verdict::Caught);

        let ipc_ws = tempfile::tempdir().unwrap();
        let mut ipc_runner = MockMutantCommandRunner::new();
        ipc_runner.expect_run_command().times(1).returning(|_, _| {
            Ok(cmd_out(
                Some(101),
                b"turtles-runtime: invalid TURTLES_MUTANT_ID\n",
            ))
        });
        let mut ipc_session = make_test_cache_session(ipc_ws.path(), &[1], None);
        let ipc_err = execute_mutants_with_cache(
            &[descriptor(1, 10)],
            &graph,
            &timings,
            &targets,
            Path::new("/scratch/workspace"),
            &ipc_runner,
            &FakeClock::new([0, 5, 10]),
            &cfg,
            &CancellationToken::new(),
            None,
            Some(&mut ipc_session),
        )
        .unwrap_err();
        assert!(matches!(ipc_err, ExecError::IpcContract { .. }));
        let shard = CacheShardDescriptor::new("demo", "lib", "demo");
        assert!(
            ipc_session
                .store()
                .load_shard(&shard)
                .unwrap()
                .entries
                .is_empty()
        );

        let cancel_token = CancellationToken::new();
        let cancel_clone = cancel_token.clone();
        let mut cancel_runner = MockMutantCommandRunner::new();
        cancel_runner
            .expect_run_command()
            .times(1)
            .returning(move |_, _| {
                cancel_clone.cancel();
                Ok(cmd_out(Some(0), b""))
            });
        let cancel_err = execute_mutants_with_cache(
            &[descriptor(1, 10)],
            &graph,
            &timings,
            &targets,
            Path::new("/scratch/workspace"),
            &cancel_runner,
            &FakeClock::new([0, 5, 10]),
            &cfg,
            &cancel_token,
            None,
            Some(&mut ipc_session),
        )
        .unwrap_err();
        assert!(matches!(cancel_err, ExecError::Cancelled));
        assert!(
            ipc_session
                .store()
                .load_shard(&shard)
                .unwrap()
                .entries
                .is_empty()
        );
    }

    #[test]
    fn execute_mutants_with_cache_and_sink_streams_all_paths_and_propagates_sink_errors() {
        let t1 = key("demo::tests::t1");
        let graph = ReachGraph::from_active_and_hits(
            &[mid(1), mid(2), mid(3)],
            BTreeMap::from([(t1.clone(), BTreeSet::from([mid(1), mid(2)]))]),
        );
        let timings = BTreeMap::from([(t1.clone(), timing(&t1, 10, 5_000))]);
        let targets = BTreeMap::from([(t1.clone(), discovered(&t1, "tests::t1"))]);
        let cfg = MutantRunConfig {
            jobs: 1,
            heartbeat_interval: Duration::from_secs(60),
            run_id: "sink-test".to_owned(),
            ..MutantRunConfig::default()
        };

        let ws = tempfile::tempdir().unwrap();
        let mut runner = MockMutantCommandRunner::new();
        runner
            .expect_run_command()
            .times(2)
            .returning(|_, _| Ok(cmd_out(Some(101), b"killed")));
        let mut session = make_test_cache_session(ws.path(), &[1, 2, 3], None);
        let mut sink = RecordingSink {
            seen: Vec::new(),
            flushes: 0,
            fail_on: None,
        };
        let cold = execute_mutants_with_cache_and_sink(
            &[descriptor(1, 10), descriptor(2, 20), descriptor(3, 30)],
            &graph,
            &timings,
            &targets,
            Path::new("/scratch/workspace"),
            &runner,
            &FakeClock::new([0, 5, 10, 15, 20]),
            &cfg,
            &CancellationToken::new(),
            None,
            Some(&mut session),
            Some(&mut sink),
        )
        .unwrap();
        assert_eq!(cold.outcomes.len(), 3);
        assert_eq!(sink.seen.len(), 3);
        assert_eq!(sink.flushes, 3);

        let mut hit_runner = MockMutantCommandRunner::new();
        hit_runner.expect_run_command().times(0);
        let mut warm_session = make_test_cache_session(ws.path(), &[1, 2, 3], None);
        let mut warm_sink = RecordingSink {
            seen: Vec::new(),
            flushes: 0,
            fail_on: None,
        };
        let warm = execute_mutants_with_cache_and_sink(
            &[descriptor(1, 10), descriptor(3, 30)],
            &graph,
            &timings,
            &targets,
            Path::new("/scratch/workspace"),
            &hit_runner,
            &FakeClock::new([0, 5]),
            &cfg,
            &CancellationToken::new(),
            None,
            Some(&mut warm_session),
            Some(&mut warm_sink),
        )
        .unwrap();
        assert_eq!(warm.cache_hits, 2);
        assert_eq!(warm_sink.seen.len(), 2);
        assert_eq!(warm_sink.flushes, 2);

        let mut err_runner = MockMutantCommandRunner::new();
        err_runner
            .expect_run_command()
            .times(1)
            .returning(|_, _| Ok(cmd_out(Some(101), b"killed")));
        let mut err_sink = RecordingSink {
            seen: Vec::new(),
            flushes: 0,
            fail_on: Some(0),
        };
        let err = execute_mutants_with_cache_and_sink(
            &[descriptor(1, 10)],
            &graph,
            &timings,
            &targets,
            Path::new("/scratch/workspace"),
            &err_runner,
            &FakeClock::new([0, 5, 10]),
            &cfg,
            &CancellationToken::new(),
            None,
            None,
            Some(&mut err_sink),
        )
        .unwrap_err();
        assert!(matches!(err, ExecError::Model(_)));
    }

    #[test]
    fn weak_mutation_short_circuits_uninfected_handles_fallbacks_and_warns_on_cache_contradiction()
    {
        use std::sync::{Arc, Mutex};
        use tracing::field::{Field, Visit};
        use tracing::{Event, Level, Metadata, Subscriber, span};

        #[derive(Default)]
        struct FieldCapture {
            fields: BTreeMap<String, String>,
        }

        impl Visit for FieldCapture {
            fn record_debug(&mut self, field: &Field, value: &dyn std::fmt::Debug) {
                self.fields
                    .insert(field.name().to_owned(), format!("{value:?}"));
            }

            fn record_str(&mut self, field: &Field, value: &str) {
                self.fields
                    .insert(field.name().to_owned(), value.to_owned());
            }

            fn record_u64(&mut self, field: &Field, value: u64) {
                self.fields
                    .insert(field.name().to_owned(), value.to_string());
            }
        }

        type CapturedEvent = (Level, BTreeMap<String, String>);

        struct WarnCollector {
            events: Arc<Mutex<Vec<CapturedEvent>>>,
        }

        impl Subscriber for WarnCollector {
            fn enabled(&self, _metadata: &Metadata<'_>) -> bool {
                true
            }
            fn new_span(&self, _span: &span::Attributes<'_>) -> span::Id {
                span::Id::from_u64(1)
            }
            fn record(&self, _span: &span::Id, _values: &span::Record<'_>) {}
            fn record_follows_from(&self, _span: &span::Id, _follows: &span::Id) {}
            fn event(&self, event: &Event<'_>) {
                let mut capture = FieldCapture::default();
                event.record(&mut capture);
                self.events
                    .lock()
                    .unwrap()
                    .push((*event.metadata().level(), capture.fields));
            }
            fn enter(&self, _span: &span::Id) {}
            fn exit(&self, _span: &span::Id) {}
        }

        let t_ok = key("demo::lib::demo::tests::t_ok");
        let t_missing_sentinel = key("demo::lib::demo::tests::t_missing");
        let t_ipc_fallback = key("demo::lib::demo::tests::t_fallback");

        // Mutants:
        // 1: probed, reached by t_ok, NOT diverged => Uninfected (short-circuited!)
        // 2: probed, reached by t_ok, diverged => Infected (runs live)
        // 3: probed, reached by t_missing_sentinel => Missing sentinel => IPC fallback (runs live)
        // 4: probed, reached by t_ipc_fallback => IPC fallback test => IPC fallback (runs live)
        // 5: NOT probed, reached by t_ok => NotProbed (runs live)
        // 6: probed, zero reach => NoCoverage (never counted as weak-mutation outcome)
        let graph = ReachGraph::from_active_and_hits(
            &[mid(1), mid(2), mid(3), mid(4), mid(5), mid(6)],
            BTreeMap::from([
                (t_ok.clone(), BTreeSet::from([mid(1), mid(2), mid(5)])),
                (t_missing_sentinel.clone(), BTreeSet::from([mid(3)])),
                (t_ipc_fallback.clone(), BTreeSet::from([mid(4)])),
            ]),
        );
        let timings = BTreeMap::from([
            (t_ok.clone(), timing(&t_ok, 5, 500)),
            (
                t_missing_sentinel.clone(),
                timing(&t_missing_sentinel, 5, 500),
            ),
            (t_ipc_fallback.clone(), timing(&t_ipc_fallback, 5, 500)),
        ]);
        let targets = BTreeMap::from([
            (t_ok.clone(), discovered(&t_ok, "tests::t_ok")),
            (
                t_missing_sentinel.clone(),
                discovered(&t_missing_sentinel, "tests::t_missing"),
            ),
            (
                t_ipc_fallback.clone(),
                discovered(&t_ipc_fallback, "tests::t_fallback"),
            ),
        ]);

        let ws = tempfile::tempdir().unwrap();
        let cfg = MutantRunConfig {
            jobs: 1,
            run_id: "wm-unit".to_owned(),
            weak_mutation: super::super::WeakMutationPlan {
                enabled: true,
                workspace_probed_sites: 5,
                probed_mutants: BTreeSet::from([mid(1), mid(2), mid(3), mid(4), mid(6)]),
                diverged_mutants: BTreeSet::from([mid(2)]),
                sink_initialized_tests: BTreeSet::from([t_ok.clone()]),
                ipc_fallback_tests: BTreeSet::from([t_ipc_fallback.clone()]),
            },
            ..MutantRunConfig::default()
        };

        let mut cold_runner = MockMutantCommandRunner::new();
        cold_runner
            .expect_run_command()
            .times(4)
            .returning(|spec, _| match mutant_id_from_spec(spec).as_str() {
                "2" | "3" | "4" | "5" => Ok(cmd_out(Some(101), b"caught")),
                other => panic!("unexpected live execution for mutant {other}"),
            });

        let mut cold_session = make_test_cache_session(ws.path(), &[1, 2, 3, 4, 5, 6], None);
        let cold = execute_mutants_with_cache(
            &[
                descriptor(1, 10),
                descriptor(2, 20),
                descriptor(3, 30),
                descriptor(4, 40),
                descriptor(5, 50),
                descriptor(6, 60),
            ],
            &graph,
            &timings,
            &targets,
            Path::new("/scratch/workspace"),
            &cold_runner,
            &FakeClock::new([0, 10, 20, 30, 40, 50, 60]),
            &cfg,
            &CancellationToken::new(),
            None,
            Some(&mut cold_session),
        )
        .unwrap();

        assert_eq!(cold.total_test_invocations, 4);
        assert!(cold.weak_mutation.enabled);
        assert_eq!(cold.weak_mutation.probed_sites, 5);
        assert_eq!(cold.weak_mutation.infected_sites, 1);
        assert_eq!(cold.weak_mutation.uninfected_short_circuited, 1);
        assert_eq!(cold.weak_mutation.ipc_fallback_full_exec, 2);

        let m1 = cold
            .outcomes
            .iter()
            .find(|o| o.mutant_id == Some(mid(1)))
            .unwrap();
        assert_eq!(m1.verdict, Verdict::Missed);
        assert!(m1.not_infected);
        assert_eq!(m1.duration_ms, 0);
        assert_eq!(m1.reaching_tests, vec![t_ok.clone()]);

        let m6 = cold
            .outcomes
            .iter()
            .find(|o| o.mutant_id == Some(mid(6)))
            .unwrap();
        assert_eq!(m6.verdict, Verdict::NoCoverage);
        assert!(!m6.not_infected);

        // Warm cache hit on uninfected mutant 1 preserves not_infected = true and 0 invocations.
        let mut warm_runner = MockMutantCommandRunner::new();
        warm_runner.expect_run_command().times(0);
        let mut warm_session = make_test_cache_session(ws.path(), &[1, 2, 3, 4, 5, 6], None);
        let warm = execute_mutants_with_cache(
            &[descriptor(1, 10)],
            &graph,
            &timings,
            &targets,
            Path::new("/scratch/workspace"),
            &warm_runner,
            &FakeClock::new([0, 5]),
            &cfg,
            &CancellationToken::new(),
            None,
            Some(&mut warm_session),
        )
        .unwrap();
        assert_eq!(warm.cache_hits, 1);
        assert_eq!(warm.total_test_invocations, 0);
        assert!(warm.outcomes[0].cached);
        assert!(warm.outcomes[0].not_infected);
        assert_eq!(warm.weak_mutation.uninfected_short_circuited, 1);

        // Contradictory cached verdict (Caught in cache for mutant 2, now claimed Uninfected):
        // must emit tracing::warn! with reason = "weak_mutation_cache_verdict_contradiction",
        // bypass cache to execute live, keep not_infected = false, and increment ipc_fallback_full_exec.
        let events = Arc::new(Mutex::new(Vec::new()));
        let subscriber = WarnCollector {
            events: Arc::clone(&events),
        };
        let mut contradiction_cfg = cfg.clone();
        contradiction_cfg.weak_mutation.diverged_mutants.clear();
        let mut contradiction_runner = MockMutantCommandRunner::new();
        contradiction_runner
            .expect_run_command()
            .times(1)
            .returning(|spec, _| {
                assert_eq!(mutant_id_from_spec(spec), "2");
                Ok(cmd_out(Some(101), b"caught live"))
            });
        let mut contradiction_session =
            make_test_cache_session(ws.path(), &[1, 2, 3, 4, 5, 6], None);
        let contradiction = tracing::subscriber::with_default(subscriber, || {
            execute_mutants_with_cache(
                &[descriptor(2, 20)],
                &graph,
                &timings,
                &targets,
                Path::new("/scratch/workspace"),
                &contradiction_runner,
                &FakeClock::new([0, 5, 10]),
                &contradiction_cfg,
                &CancellationToken::new(),
                None,
                Some(&mut contradiction_session),
            )
            .unwrap()
        });
        assert_eq!(contradiction.total_test_invocations, 1);
        assert_eq!(contradiction.outcomes[0].verdict, Verdict::Caught);
        assert!(!contradiction.outcomes[0].not_infected);
        assert!(!contradiction.outcomes[0].cached);
        assert_eq!(contradiction.weak_mutation.ipc_fallback_full_exec, 1);
        assert_eq!(contradiction.weak_mutation.uninfected_short_circuited, 0);

        let captured = events.lock().unwrap();
        assert!(
            captured.iter().any(|(level, fields)| {
                *level == Level::WARN
                    && fields.get("reason").map(String::as_str)
                        == Some("weak_mutation_cache_verdict_contradiction")
                    && fields.get("mutant_id").map(String::as_str) == Some("2")
                    && fields.get("status").map(String::as_str) == Some("caught")
            }),
            "expected WARN event with reason=weak_mutation_cache_verdict_contradiction, got {captured:?}"
        );
    }
}
