//! Pre-execution validation, verdict-cache lookup/partitioning, zero-reach settlement,
//! cache writeback, and [`OutcomeSink`] streaming.

use std::collections::{BTreeMap, BTreeSet};

use turtles_model::{
    CacheKey, CanonicalTestKey, MutantId, OUTCOME_SCHEMA_VERSION, OutcomeRecord, OutcomeSink,
    ReachGraph, TestBaselineTiming, Verdict, VerdictSummary,
};

use super::{ExecMetrics, MutantDescriptor, order_reaching_tests};
use crate::baseline::DiscoveredBaselineTest;
use crate::cache::{CacheShardDescriptor, VerdictCacheSession};
use crate::{CancellationToken, ExecError};

pub(super) struct PreparedMutants<'a> {
    pub(super) outcomes: Vec<OutcomeRecord>,
    pub(super) summary: VerdictSummary,
    pub(super) completed_mutants: u64,
    pub(super) cache_hits: u64,
    pub(super) cache_misses: u64,
    pub(super) runnable: Vec<&'a MutantDescriptor>,
    pub(super) runnable_keys: BTreeMap<MutantId, (CacheShardDescriptor, CacheKey)>,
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

pub(super) fn build_outcome_record(
    descriptor: &MutantDescriptor,
    cache_key: Option<CacheKey>,
    verdict: Verdict,
    duration_ms: u64,
    killing_test: Option<CanonicalTestKey>,
    reaching_tests: Vec<CanonicalTestKey>,
    cached: bool,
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
        status_reason: None,
        source_snippet: (!descriptor.source_snippet.is_empty())
            .then(|| descriptor.source_snippet.clone()),
        enclosing_item_path: (!descriptor.enclosing_item_path.is_empty())
            .then(|| descriptor.enclosing_item_path.clone()),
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
    cancel: &CancellationToken,
    metrics: Option<&ExecMetrics>,
    cache: &mut Option<&mut VerdictCacheSession>,
    sink: &mut Option<&mut dyn OutcomeSink>,
) -> Result<PreparedMutants<'a>, ExecError> {
    let mut prepared = PreparedMutants {
        outcomes: Vec::with_capacity(validated.len()),
        summary: VerdictSummary::default(),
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

    for (descriptor, is_zero_reach) in validated {
        if cancel.is_cancelled() {
            return Err(ExecError::Cancelled);
        }

        let key_info = match lookup_cached_mutant(
            descriptor,
            reach_graph,
            discovered_tests,
            cache,
            metrics,
            sink,
            &mut prepared,
        )? {
            CacheLookupState::Hit => continue,
            CacheLookupState::Miss(info) => info,
        };

        if is_zero_reach {
            zero_reach.push((descriptor, key_info));
        } else {
            if let Some(info) = key_info {
                prepared.runnable_keys.insert(descriptor.mutant_id, info);
            }
            prepared.runnable.push(descriptor);
        }
    }

    settle_zero_reach_mutants(zero_reach, cancel, metrics, cache, sink, &mut prepared)?;
    Ok(prepared)
}

enum CacheLookupState {
    Hit,
    Miss(Option<(CacheShardDescriptor, CacheKey)>),
}

#[allow(clippy::too_many_arguments)]
fn lookup_cached_mutant(
    descriptor: &MutantDescriptor,
    reach_graph: &ReachGraph,
    discovered_tests: &BTreeMap<CanonicalTestKey, DiscoveredBaselineTest>,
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

    prepared.summary.record(cached_entry.verdict);
    if let Some(m) = metrics {
        m.record_verdict(cached_entry.verdict);
    }
    let record = build_outcome_record(
        descriptor,
        Some(key),
        cached_entry.verdict,
        cached_entry.duration_ms,
        cached_entry.killing_test,
        reach_graph.tests_for_mutant(descriptor.mutant_id).to_vec(),
        true,
    );
    emit_to_sink(sink, &record)?;
    prepared.outcomes.push(record);
    prepared.cache_hits += 1;
    prepared.completed_mutants += 1;
    Ok(CacheLookupState::Hit)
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
}
