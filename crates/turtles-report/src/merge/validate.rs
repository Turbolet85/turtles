use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};

use tracing::info_span;
use turtles_model::{
    BaselineSummary, CanonicalTestKey, ConstFallbackSummary, ExecutionMode, ExitCode, Fingerprint,
    GateStatus, MAX_EQUIVALENT_REASON_BYTES, MAX_SHARDS, MutantId, OutcomeRecord,
    REPORT_SCHEMA_VERSION, Rfc3339Utc, RunReport, RunScope, Verdict, VerdictSummary,
    VerificationGate, WeakMutationSummary, compute_viable_set_digest,
    evaluate_run_exit_code_with_policy, score_formula_for_policy,
};

use super::{ReportMetrics, ShardInputData};
use crate::ReportError;

const fn is_workspace_wide_outcome(record: &OutcomeRecord) -> bool {
    matches!(record.verdict, Verdict::Unviable | Verdict::Equivalent)
        || (matches!(record.verdict, Verdict::Declined) && record.mutant_id.is_none())
}

const fn is_stage2_unviable(record: &OutcomeRecord) -> bool {
    matches!(record.verdict, Verdict::Unviable)
        && matches!(record.execution_mode, ExecutionMode::ConstFnFallback)
}

fn is_spliced_viable_outcome(
    record: &OutcomeRecord,
    deduped_stage2_unviable: &HashSet<Fingerprint>,
) -> bool {
    if is_stage2_unviable(record) {
        return !deduped_stage2_unviable.contains(&record.fingerprint);
    }
    !is_workspace_wide_outcome(record)
}

const fn is_baseline_running_shard(report: &RunReport) -> bool {
    report.baseline.passed || matches!(report.exit_code, ExitCode::BaselineFailure)
}

pub(super) fn validate_and_order_shards(
    shards: &mut [ShardInputData],
    metrics: &ReportMetrics,
) -> Result<(u32, u64, Fingerprint), ReportError> {
    let span = info_span!(
        "report.validate_shards",
        "otel.kind" = "internal",
        count = shards.len() as u64,
        shard_total = tracing::field::Empty,
    );
    let _enter = span.enter();

    if shards.is_empty() {
        metrics.record_abort("shard_inputs");
        return Err(ReportError::MergeAborted {
            detail: "at least one shard input is required".to_owned(),
        });
    }

    for shard in shards.iter() {
        if let Err(err) = shard.report.validate() {
            metrics.record_abort("report.json");
            return Err(ReportError::Schema(err));
        }
        for outcome in &shard.outcomes {
            if let Err(err) = outcome.validate() {
                metrics.record_abort("outcomes.jsonl");
                return Err(ReportError::Schema(err));
            }
        }
    }

    let first_report = &shards[0].report;
    if first_report.schema_version != REPORT_SCHEMA_VERSION {
        metrics.record_abort("shard_validation");
        return Err(ReportError::MergeAborted {
            detail: format!(
                "unsupported report schema_version {}",
                first_report.schema_version
            ),
        });
    }
    let Some(first_spec) = first_report.scope.shard else {
        metrics.record_abort("shard_validation");
        return Err(ReportError::MergeAborted {
            detail: "input report is missing scope.shard metadata".to_owned(),
        });
    };
    let expected_total = first_spec.total();
    if expected_total == 0 || expected_total > MAX_SHARDS {
        metrics.record_abort("shard_validation");
        return Err(ReportError::MergeAborted {
            detail: format!("shard_total {expected_total} exceeds valid range 1..={MAX_SHARDS}"),
        });
    }
    span.record("shard_total", expected_total);

    let (Some(expected_viable_total), Some(expected_set_digest)) = (
        first_report.scope.shard_viable_total,
        first_report.scope.shard_set_digest.clone(),
    ) else {
        metrics.record_abort("shard_validation");
        return Err(ReportError::MergeAborted {
            detail: "input shard report is missing shard_viable_total or shard_set_digest"
                .to_owned(),
        });
    };

    let mut seen_indices = BTreeSet::new();
    let mut expected_baseline_tests_total: Option<u64> = None;

    for shard in shards.iter() {
        let rep = &shard.report;
        let Some(spec) = rep.scope.shard else {
            metrics.record_abort("shard_validation");
            return Err(ReportError::MergeAborted {
                detail: "input report is missing scope.shard metadata".to_owned(),
            });
        };
        if spec.total() != expected_total {
            metrics.record_abort("shard_validation");
            return Err(ReportError::MergeAborted {
                detail: format!(
                    "mismatched shard_total: expected {expected_total}, found {}",
                    spec.total()
                ),
            });
        }
        if !seen_indices.insert(spec.index()) {
            metrics.record_abort("shard_validation");
            return Err(ReportError::MergeAborted {
                detail: format!("duplicate shard index {}/{}", spec.index(), expected_total),
            });
        }

        let (Some(viable_total), Some(set_digest)) = (
            rep.scope.shard_viable_total,
            rep.scope.shard_set_digest.as_ref(),
        ) else {
            metrics.record_abort("shard_validation");
            return Err(ReportError::MergeAborted {
                detail: format!(
                    "shard {} is missing shard_viable_total or shard_set_digest",
                    spec
                ),
            });
        };

        if rep.schema_version != first_report.schema_version {
            metrics.record_abort("shard_validation");
            return Err(ReportError::MergeAborted {
                detail: format!("mismatched schema_version in shard {spec}"),
            });
        }
        if rep.execution_mode != first_report.execution_mode {
            metrics.record_abort("shard_validation");
            return Err(ReportError::MergeAborted {
                detail: format!("mismatched execution_mode in shard {spec}"),
            });
        }
        if rep.scope.mode != first_report.scope.mode {
            metrics.record_abort("shard_validation");
            return Err(ReportError::MergeAborted {
                detail: format!("mismatched scope.mode in shard {spec}"),
            });
        }
        if rep.scope.packages != first_report.scope.packages {
            metrics.record_abort("shard_validation");
            return Err(ReportError::MergeAborted {
                detail: format!("mismatched scope.packages in shard {spec}"),
            });
        }
        if rep.scope.test_packages != first_report.scope.test_packages {
            metrics.record_abort("shard_validation");
            return Err(ReportError::MergeAborted {
                detail: format!("mismatched scope.test_packages in shard {spec}"),
            });
        }
        if rep.scope.test_workspace != first_report.scope.test_workspace {
            metrics.record_abort("shard_validation");
            return Err(ReportError::MergeAborted {
                detail: format!("mismatched scope.test_workspace in shard {spec}"),
            });
        }
        if rep.scope.features != first_report.scope.features {
            metrics.record_abort("shard_validation");
            return Err(ReportError::MergeAborted {
                detail: format!("mismatched scope.features in shard {spec}"),
            });
        }
        if rep.scope.all_features != first_report.scope.all_features {
            metrics.record_abort("shard_validation");
            return Err(ReportError::MergeAborted {
                detail: format!("mismatched scope.all_features in shard {spec}"),
            });
        }
        if rep.scope.no_default_features != first_report.scope.no_default_features {
            metrics.record_abort("shard_validation");
            return Err(ReportError::MergeAborted {
                detail: format!("mismatched scope.no_default_features in shard {spec}"),
            });
        }
        if rep.scope.files != first_report.scope.files {
            metrics.record_abort("shard_validation");
            return Err(ReportError::MergeAborted {
                detail: format!("mismatched scope.files in shard {spec}"),
            });
        }
        if rep.scope.exclude_files != first_report.scope.exclude_files {
            metrics.record_abort("shard_validation");
            return Err(ReportError::MergeAborted {
                detail: format!("mismatched scope.exclude_files in shard {spec}"),
            });
        }
        if rep.scope.include_re != first_report.scope.include_re {
            metrics.record_abort("shard_validation");
            return Err(ReportError::MergeAborted {
                detail: format!("mismatched scope.include_re in shard {spec}"),
            });
        }
        if rep.scope.exclude_re != first_report.scope.exclude_re {
            metrics.record_abort("shard_validation");
            return Err(ReportError::MergeAborted {
                detail: format!("mismatched scope.exclude_re in shard {spec}"),
            });
        }
        if rep.scope.test_filters != first_report.scope.test_filters {
            metrics.record_abort("shard_validation");
            return Err(ReportError::MergeAborted {
                detail: format!("mismatched scope.test_filters in shard {spec}"),
            });
        }
        if rep.scope.exclude_tests != first_report.scope.exclude_tests {
            metrics.record_abort("shard_validation");
            return Err(ReportError::MergeAborted {
                detail: format!("mismatched scope.exclude_tests in shard {spec}"),
            });
        }
        if rep.scope.operators != first_report.scope.operators {
            metrics.record_abort("shard_validation");
            return Err(ReportError::MergeAborted {
                detail: format!("mismatched scope.operators in shard {spec}"),
            });
        }
        if rep.scope.exclude_operators != first_report.scope.exclude_operators {
            metrics.record_abort("shard_validation");
            return Err(ReportError::MergeAborted {
                detail: format!("mismatched scope.exclude_operators in shard {spec}"),
            });
        }
        if rep.scope.diff_scoped != first_report.scope.diff_scoped {
            metrics.record_abort("shard_validation");
            return Err(ReportError::MergeAborted {
                detail: format!("mismatched scope.diff_scoped in shard {spec}"),
            });
        }
        if rep.scope.test_targets != first_report.scope.test_targets {
            metrics.record_abort("shard_validation");
            return Err(ReportError::MergeAborted {
                detail: format!("mismatched scope.test_targets in shard {spec}"),
            });
        }
        if rep.scope.test_lib != first_report.scope.test_lib {
            metrics.record_abort("shard_validation");
            return Err(ReportError::MergeAborted {
                detail: format!("mismatched scope.test_lib in shard {spec}"),
            });
        }
        if rep.scope.weak_mutation_enabled != first_report.scope.weak_mutation_enabled {
            metrics.record_abort("shard_validation");
            return Err(ReportError::MergeAborted {
                detail: format!("mismatched scope.weak_mutation_enabled in shard {spec}"),
            });
        }
        if rep.scope.min_score != first_report.scope.min_score {
            metrics.record_abort("shard_validation");
            return Err(ReportError::MergeAborted {
                detail: format!("mismatched scope.min_score in shard {spec}"),
            });
        }
        if rep.scope.timeout_as_caught != first_report.scope.timeout_as_caught {
            metrics.record_abort("shard_validation");
            return Err(ReportError::MergeAborted {
                detail: format!("mismatched scope.timeout_as_caught in shard {spec}"),
            });
        }
        if rep.scope.manifest_path != first_report.scope.manifest_path {
            metrics.record_abort("shard_validation");
            return Err(ReportError::MergeAborted {
                detail: format!("mismatched scope.manifest_path in shard {spec}"),
            });
        }
        if rep.scope.extra_sibling_assets != first_report.scope.extra_sibling_assets {
            metrics.record_abort("shard_validation");
            return Err(ReportError::MergeAborted {
                detail: format!("mismatched scope.extra_sibling_assets in shard {spec}"),
            });
        }
        if rep.const_fallback.const_fns_stripped != first_report.const_fallback.const_fns_stripped
            || rep.const_fallback.const_fns_restored_e0015
                != first_report.const_fallback.const_fns_restored_e0015
        {
            metrics.record_abort("shard_validation");
            return Err(ReportError::MergeAborted {
                detail: format!("mismatched const_fallback workspace counters in shard {spec}"),
            });
        }
        if rep.weak_mutation.enabled != first_report.weak_mutation.enabled
            || rep.weak_mutation.probed_sites != first_report.weak_mutation.probed_sites
        {
            metrics.record_abort("shard_validation");
            return Err(ReportError::MergeAborted {
                detail: format!("mismatched weak_mutation workspace counters in shard {spec}"),
            });
        }
        if viable_total != expected_viable_total {
            metrics.record_abort("shard_validation");
            return Err(ReportError::MergeAborted {
                detail: format!(
                    "mismatched shard_viable_total in shard {spec}: expected {expected_viable_total}, found {viable_total}"
                ),
            });
        }
        if *set_digest != expected_set_digest {
            metrics.record_abort("shard_validation");
            return Err(ReportError::MergeAborted {
                detail: format!("mismatched shard_set_digest in shard {spec}"),
            });
        }
        if rep.skips_by_category != first_report.skips_by_category {
            metrics.record_abort("shard_validation");
            return Err(ReportError::MergeAborted {
                detail: format!("mismatched skips_by_category in shard {spec}"),
            });
        }
        if rep.excluded_targets != first_report.excluded_targets {
            metrics.record_abort("shard_validation");
            return Err(ReportError::MergeAborted {
                detail: format!("mismatched excluded_targets in shard {spec}"),
            });
        }
        if rep.user_exclusions != first_report.user_exclusions {
            metrics.record_abort("shard_validation");
            return Err(ReportError::MergeAborted {
                detail: format!("mismatched user_exclusions in shard {spec}"),
            });
        }
        if rep.score_series_break != first_report.score_series_break {
            metrics.record_abort("shard_validation");
            return Err(ReportError::MergeAborted {
                detail: format!("mismatched score_series_break in shard {spec}"),
            });
        }
        if rep.operator_set_digest != first_report.operator_set_digest {
            metrics.record_abort("shard_validation");
            return Err(ReportError::MergeAborted {
                detail: format!("mismatched operator_set_digest in shard {spec}"),
            });
        }
        if rep.skip_rule_version != first_report.skip_rule_version {
            metrics.record_abort("shard_validation");
            return Err(ReportError::MergeAborted {
                detail: format!("mismatched skip_rule_version in shard {spec}"),
            });
        }
        if shard.outcomes.len() as u64 != rep.verdicts.total() {
            metrics.record_abort("shard_validation");
            return Err(ReportError::MergeAborted {
                detail: format!(
                    "outcomes count {} does not match verdicts.total() {} in shard {spec}",
                    shard.outcomes.len(),
                    rep.verdicts.total()
                ),
            });
        }

        if is_baseline_running_shard(rep) {
            match expected_baseline_tests_total {
                Some(prev) if prev != rep.baseline.tests_total => {
                    metrics.record_abort("shard_validation");
                    return Err(ReportError::MergeAborted {
                        detail: format!(
                            "mismatched baseline.tests_total in shard {spec}: expected {prev}, found {}",
                            rep.baseline.tests_total
                        ),
                    });
                }
                None => expected_baseline_tests_total = Some(rep.baseline.tests_total),
                Some(_) => {}
            }
        }
    }

    if seen_indices.len() as u32 != expected_total {
        let missing = (1..=expected_total)
            .find(|idx| !seen_indices.contains(idx))
            .unwrap_or(1);
        metrics.record_abort("shard_validation");
        return Err(ReportError::MergeAborted {
            detail: format!("missing shard {missing}/{expected_total}"),
        });
    }

    // Sort shards by ascending 1-based shard index so deduplication tie-breaking is completely
    // independent of CLI --input argument order.
    shards.sort_by_key(|s| s.report.scope.shard.map_or(0, |spec| spec.index()));

    Ok((expected_total, expected_viable_total, expected_set_digest))
}

pub(super) fn deduplicate_and_verify_outcomes(
    shards: &[ShardInputData],
    expected_total: u32,
    expected_viable_total: u64,
    expected_set_digest: &Fingerprint,
    metrics: &ReportMetrics,
) -> Result<(BTreeMap<Fingerprint, OutcomeRecord>, VerdictSummary, u64), ReportError> {
    let span = info_span!(
        "report.deduplicate_fingerprints",
        "otel.kind" = "internal",
        shard_total = expected_total,
        dedup_count = tracing::field::Empty,
        conflict_detected = tracing::field::Empty,
    );
    let _enter = span.enter();

    let mut merged_by_fp: BTreeMap<Fingerprint, OutcomeRecord> = BTreeMap::new();
    let mut mutant_id_to_fp: HashMap<MutantId, Fingerprint> = HashMap::new();
    let mut deduped_stage2_unviable: HashSet<Fingerprint> = HashSet::new();
    let mut dedup_count: u64 = 0;

    for shard in shards {
        let spec = shard
            .report
            .scope
            .shard
            .expect("validated shard has scope.shard");
        let mut shard_fps: HashSet<&Fingerprint> = HashSet::with_capacity(shard.outcomes.len());
        let mut shard_ids: HashSet<MutantId> = HashSet::with_capacity(shard.outcomes.len());

        for outcome in &shard.outcomes {
            if !shard_fps.insert(&outcome.fingerprint) {
                span.record("conflict_detected", true);
                metrics.record_abort("outcome_conflict");
                return Err(ReportError::MergeAborted {
                    detail: format!("duplicate fingerprint within shard {spec}"),
                });
            }
            if let Some(mutant_id) = outcome.mutant_id {
                if !shard_ids.insert(mutant_id) {
                    span.record("conflict_detected", true);
                    metrics.record_abort("outcome_conflict");
                    return Err(ReportError::MergeAborted {
                        detail: format!("duplicate mutant_id {mutant_id} within shard {spec}"),
                    });
                }

                if let Some(existing_fp) = mutant_id_to_fp.get(&mutant_id) {
                    if existing_fp != &outcome.fingerprint {
                        span.record("conflict_detected", true);
                        metrics.record_abort("outcome_conflict");
                        return Err(ReportError::MergeAborted {
                            detail: format!(
                                "mutant_id {mutant_id} maps to conflicting fingerprints across shards"
                            ),
                        });
                    }
                } else {
                    mutant_id_to_fp.insert(mutant_id, outcome.fingerprint.clone());
                }
            }

            if let Some(existing) = merged_by_fp.get(&outcome.fingerprint) {
                let compatible_workspace_wide = is_workspace_wide_outcome(existing)
                    && is_workspace_wide_outcome(outcome)
                    && existing.verdict == outcome.verdict
                    && existing.mutant_id == outcome.mutant_id
                    && existing.file == outcome.file
                    && existing.line == outcome.line
                    && existing.column == outcome.column
                    && existing.end_line == outcome.end_line
                    && existing.end_column == outcome.end_column
                    && existing.operator == outcome.operator
                    && existing.replacement == outcome.replacement
                    && existing.killing_test == outcome.killing_test
                    && existing.reaching_tests == outcome.reaching_tests
                    && existing.status_reason == outcome.status_reason
                    && existing.source_snippet == outcome.source_snippet
                    && existing.enclosing_item_path == outcome.enclosing_item_path
                    && existing.execution_mode == outcome.execution_mode
                    && existing.not_infected == outcome.not_infected;

                if compatible_workspace_wide {
                    // Retain the earlier (lower shard index) record deterministically.
                    dedup_count = dedup_count.saturating_add(1);
                    if is_stage2_unviable(outcome) {
                        deduped_stage2_unviable.insert(outcome.fingerprint.clone());
                    }
                } else {
                    span.record("conflict_detected", true);
                    metrics.record_abort("outcome_conflict");
                    let id_label = outcome
                        .mutant_id
                        .map_or_else(|| "null".to_owned(), |id| id.to_string());
                    return Err(ReportError::MergeAborted {
                        detail: format!(
                            "conflicting or overlapping outcome for mutant {id_label} in shard {spec}"
                        ),
                    });
                }
            } else {
                merged_by_fp.insert(outcome.fingerprint.clone(), outcome.clone());
            }
        }
    }

    let mut verdicts = VerdictSummary::default();
    for record in merged_by_fp.values() {
        verdicts.record(record.verdict);
    }

    let any_baseline_failure = shards
        .iter()
        .any(|s| matches!(s.report.exit_code, ExitCode::BaselineFailure));

    if !any_baseline_failure {
        let spliced_viable: Vec<(MutantId, &Fingerprint)> = merged_by_fp
            .values()
            .filter(|r| is_spliced_viable_outcome(r, &deduped_stage2_unviable))
            .filter_map(|r| r.mutant_id.map(|id| (id, &r.fingerprint)))
            .collect();
        let merged_viable_count = spliced_viable.len() as u64;
        if merged_viable_count != expected_viable_total {
            span.record("conflict_detected", true);
            metrics.record_abort("viable_set");
            return Err(ReportError::MergeAborted {
                detail: format!(
                    "merged viable count {merged_viable_count} does not match expected shard_viable_total {expected_viable_total}"
                ),
            });
        }

        let recomputed_digest = compute_viable_set_digest(spliced_viable);
        if &recomputed_digest != expected_set_digest {
            span.record("conflict_detected", true);
            metrics.record_abort("viable_set");
            return Err(ReportError::MergeAborted {
                detail: "recomputed viable set digest does not match shard_set_digest".to_owned(),
            });
        }
    }

    span.record("dedup_count", dedup_count);
    span.record("conflict_detected", false);

    Ok((merged_by_fp, verdicts, dedup_count))
}

fn join_declined_reasons(shards: &[ShardInputData]) -> Option<String> {
    let mut unique: Vec<&str> = Vec::new();
    for shard in shards {
        if let Some(reason) = shard.report.declined_reason.as_deref()
            && !unique.contains(&reason)
        {
            unique.push(reason);
        }
    }
    if unique.is_empty() {
        return None;
    }
    let joined = unique.join("; ");
    if joined.len() <= MAX_EQUIVALENT_REASON_BYTES {
        Some(joined)
    } else {
        let mut end = MAX_EQUIVALENT_REASON_BYTES;
        while end > 0 && !joined.is_char_boundary(end) {
            end -= 1;
        }
        Some(joined[..end].to_owned())
    }
}

pub(super) fn recompute_merged_report(
    shards: &[ShardInputData],
    merged_by_fp: &BTreeMap<Fingerprint, OutcomeRecord>,
    verdicts: VerdictSummary,
    expected_total: u32,
    dedup_count: u64,
) -> Result<RunReport, ReportError> {
    let span = info_span!(
        "report.recompute_exit_code",
        "otel.kind" = "internal",
        shard_total = expected_total,
        dedup_count = dedup_count,
        exit_code = tracing::field::Empty,
    );
    let _enter = span.enter();

    let first = &shards[0].report;

    let baseline_shards: Vec<&BaselineSummary> = shards
        .iter()
        .filter(|s| is_baseline_running_shard(&s.report))
        .map(|s| &s.report.baseline)
        .collect();

    let baseline = if baseline_shards.is_empty() {
        BaselineSummary {
            ready: false,
            passed: false,
            tests_total: 0,
            failed_tests: Vec::new(),
            excluded_flaky_tests: Vec::new(),
            duration_ms: 0,
        }
    } else {
        let ready = baseline_shards.iter().all(|b| b.ready);
        let passed = baseline_shards.iter().all(|b| b.passed);
        let tests_total = baseline_shards[0].tests_total;
        let duration_ms = baseline_shards
            .iter()
            .map(|b| b.duration_ms)
            .max()
            .unwrap_or(0);
        let mut failed_set = BTreeSet::<CanonicalTestKey>::new();
        let mut flaky_set = BTreeSet::<CanonicalTestKey>::new();
        for b in baseline_shards {
            failed_set.extend(b.failed_tests.iter().cloned());
            flaky_set.extend(b.excluded_flaky_tests.iter().cloned());
        }
        BaselineSummary {
            ready,
            passed,
            tests_total,
            failed_tests: failed_set.into_iter().collect(),
            excluded_flaky_tests: flaky_set.into_iter().collect(),
            duration_ms,
        }
    };

    let declined_reason = join_declined_reasons(shards);

    let mut equivalent_id_set = BTreeSet::<Fingerprint>::new();
    for shard in shards {
        equivalent_id_set.extend(shard.report.equivalent_ids.iter().cloned());
    }
    for record in merged_by_fp.values() {
        if record.verdict == Verdict::Equivalent {
            equivalent_id_set.insert(record.fingerprint.clone());
        }
    }
    let equivalent_ids: Vec<Fingerprint> = equivalent_id_set.into_iter().collect();

    let any_internal = shards
        .iter()
        .any(|s| matches!(s.report.exit_code, ExitCode::InternalOrUsageError));
    let any_baseline_failure = shards
        .iter()
        .any(|s| matches!(s.report.exit_code, ExitCode::BaselineFailure));
    let any_declined = verdicts.declined > 0
        || declined_reason.is_some()
        || shards
            .iter()
            .any(|s| matches!(s.report.exit_code, ExitCode::Declined));

    let (exit_code, verification_gate) = if any_internal {
        (
            ExitCode::InternalOrUsageError,
            first.scope.min_score.map(|min_score| VerificationGate {
                min_score,
                actual_score: verdicts.effective_mutation_score(first.scope.timeout_as_caught),
                status: GateStatus::NotEvaluated,
            }),
        )
    } else {
        evaluate_run_exit_code_with_policy(
            any_baseline_failure,
            any_declined,
            &verdicts,
            first.scope.min_score,
            first.scope.timeout_as_caught,
        )
    };

    let mut fallback_mutants_executed = 0u64;
    let mut fallback_unviable = 0u64;
    let mut fallback_timeouts = 0u64;
    let mut uninfected_short_circuited = 0u64;
    for record in merged_by_fp.values() {
        if record.execution_mode == ExecutionMode::ConstFnFallback {
            fallback_mutants_executed = fallback_mutants_executed.saturating_add(1);
            if record.verdict == Verdict::Unviable {
                fallback_unviable = fallback_unviable.saturating_add(1);
            } else if record.verdict == Verdict::Timeout {
                fallback_timeouts = fallback_timeouts.saturating_add(1);
            }
        }
        if record.not_infected {
            uninfected_short_circuited = uninfected_short_circuited.saturating_add(1);
        }
    }
    let fallback_e0080_caught = shards.iter().fold(0u64, |acc, s| {
        acc.saturating_add(s.report.const_fallback.fallback_e0080_caught)
    });
    let const_fallback = ConstFallbackSummary {
        const_fns_stripped: first.const_fallback.const_fns_stripped,
        const_fns_restored_e0015: first.const_fallback.const_fns_restored_e0015,
        fallback_mutants_executed,
        fallback_e0080_caught,
        fallback_unviable,
        fallback_timeouts,
    };

    let infected_sites = shards.iter().fold(0u64, |acc, s| {
        acc.saturating_add(s.report.weak_mutation.infected_sites)
    });
    let ipc_fallback_full_exec = shards.iter().fold(0u64, |acc, s| {
        acc.saturating_add(s.report.weak_mutation.ipc_fallback_full_exec)
    });
    let weak_mutation = WeakMutationSummary {
        enabled: first.weak_mutation.enabled,
        probed_sites: first.weak_mutation.probed_sites,
        infected_sites,
        uninfected_short_circuited,
        ipc_fallback_full_exec,
    };

    span.record("exit_code", i64::from(exit_code.as_i32()));

    let merged_report = RunReport {
        schema_version: REPORT_SCHEMA_VERSION,
        generated_at: Rfc3339Utc::now_utc(),
        execution_mode: first.execution_mode,
        exit_code,
        baseline,
        scope: RunScope {
            mode: first.scope.mode,
            shard: None,
            shard_viable_total: None,
            shard_set_digest: None,
            packages: first.scope.packages.clone(),
            test_packages: first.scope.test_packages.clone(),
            test_workspace: first.scope.test_workspace,
            features: first.scope.features.clone(),
            all_features: first.scope.all_features,
            no_default_features: first.scope.no_default_features,
            files: first.scope.files.clone(),
            exclude_files: first.scope.exclude_files.clone(),
            include_re: first.scope.include_re.clone(),
            exclude_re: first.scope.exclude_re.clone(),
            test_filters: first.scope.test_filters.clone(),
            exclude_tests: first.scope.exclude_tests.clone(),
            operators: first.scope.operators.clone(),
            exclude_operators: first.scope.exclude_operators.clone(),
            diff_scoped: first.scope.diff_scoped,
            test_targets: first.scope.test_targets.clone(),
            test_lib: first.scope.test_lib,
            weak_mutation_enabled: first.scope.weak_mutation_enabled,
            min_score: first.scope.min_score,
            timeout_as_caught: first.scope.timeout_as_caught,
            manifest_path: first.scope.manifest_path.clone(),
            extra_sibling_assets: first.scope.extra_sibling_assets.clone(),
        },
        verdicts,
        total: verdicts.total(),
        score_formula: score_formula_for_policy(first.scope.timeout_as_caught).to_owned(),
        mutation_score: verdicts.effective_mutation_score(first.scope.timeout_as_caught),
        killed_including_timeout: verdicts.killed_including_timeout_score(),
        caught_over_tested: verdicts.caught_over_tested_score(),
        skips_by_category: first.skips_by_category,
        excluded_targets: first.excluded_targets,
        user_exclusions: first.user_exclusions,
        score_series_break: first.score_series_break.clone(),
        declined_reason,
        equivalent_ids,
        operator_set_digest: first.operator_set_digest.clone(),
        skip_rule_version: first.skip_rule_version,
        const_fallback,
        weak_mutation,
        verification_gate,
    };
    merged_report.validate()?;
    Ok(merged_report)
}

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
mod tests {
    use turtles_model::{
        CanonicalTestKey, ConstFallbackSummary, ExecutionMode, ExitCode,
        MAX_EQUIVALENT_REASON_BYTES, MutantId, Verdict, compute_viable_set_digest,
    };

    use super::join_declined_reasons;
    use crate::ReportError;
    use crate::merge::merge_shards_in_memory;
    use crate::merge::tests::{make_shard, outcome, rel, test_metrics};

    #[test]
    fn in_memory_validation_compatible_dedup_matrix_exit_code_and_declined_reason_truncation() {
        let (_provider, metrics) = test_metrics();

        // Empty shards slice directly into merge_shards_in_memory.
        assert!(matches!(
            merge_shards_in_memory(vec![], &metrics),
            Err(ReportError::MergeAborted { .. })
        ));

        let v1 = outcome(Some(1), 1, Verdict::Caught);
        let v2 = outcome(Some(2), 2, Verdict::Caught);
        let eq = outcome(None, 50, Verdict::Equivalent);
        let digest = compute_viable_set_digest([
            (v1.mutant_id.unwrap(), &v1.fingerprint),
            (v2.mutant_id.unwrap(), &v2.fingerprint),
        ]);

        let base_s1 = make_shard(
            1,
            2,
            2,
            digest.clone(),
            vec![eq.clone(), v1.clone()],
            ExitCode::Success,
        );
        let base_s2 = make_shard(
            2,
            2,
            2,
            digest.clone(),
            vec![eq.clone(), v2.clone()],
            ExitCode::Success,
        );

        // Invalid outcome record fails outcome.validate().
        let mut bad_outcome_s2 = base_s2.clone();
        bad_outcome_s2.outcomes[0].schema_version = 99;
        assert!(matches!(
            merge_shards_in_memory(vec![base_s1.clone(), bad_outcome_s2], &metrics),
            Err(ReportError::Schema(_))
        ));

        // Second shard missing scope.shard while first shard has it.
        let mut missing_s2_shard = base_s2.clone();
        missing_s2_shard.report.scope.shard = None;
        missing_s2_shard.report.scope.shard_viable_total = None;
        missing_s2_shard.report.scope.shard_set_digest = None;
        assert!(matches!(
            merge_shards_in_memory(vec![base_s1.clone(), missing_s2_shard], &metrics),
            Err(ReportError::MergeAborted { .. })
        ));

        // Second shard missing shard_viable_total / shard_set_digest while first shard has them.
        let mut missing_s2_meta = base_s2.clone();
        missing_s2_meta.report.scope.shard_viable_total = None;
        missing_s2_meta.report.scope.shard_set_digest = None;
        assert!(matches!(
            merge_shards_in_memory(vec![base_s1.clone(), missing_s2_meta], &metrics),
            Err(ReportError::MergeAborted { .. })
        ));

        // Exhaustive mismatch matrix for `compatible_workspace_wide` fields on shared fingerprint.
        let mut mut_non_ws = eq.clone();
        mut_non_ws.verdict = Verdict::Caught;
        mut_non_ws.mutant_id = Some(MutantId::try_from(77).unwrap());
        mut_non_ws.killing_test =
            Some(CanonicalTestKey::from_parts("demo", "lib", "demo", "tests::k").unwrap());
        mut_non_ws.status_reason = None;

        let mut mut_id_diff = eq.clone();
        mut_id_diff.mutant_id = Some(MutantId::try_from(88).unwrap());

        let mut mut_file_diff = eq.clone();
        mut_file_diff.file = rel("src/other.rs");

        let mut mut_op_diff = eq.clone();
        mut_op_diff.operator = "-".to_owned();

        let mut mut_rep_diff = eq.clone();
        mut_rep_diff.replacement = "*".to_owned();

        let mut mut_reason_diff = eq;
        mut_reason_diff.status_reason = Some("different reason".to_owned());

        for conflicting in [
            mut_non_ws,
            mut_id_diff,
            mut_file_diff,
            mut_op_diff,
            mut_rep_diff,
            mut_reason_diff,
        ] {
            let s2_bad = make_shard(
                2,
                2,
                2,
                digest.clone(),
                vec![conflicting, v2.clone()],
                ExitCode::Success,
            );
            assert!(matches!(
                merge_shards_in_memory(vec![base_s1.clone(), s2_bad], &metrics),
                Err(ReportError::MergeAborted { .. })
            ));
        }

        // Duplicate declined_reason deduplicates cleanly, and InternalOrUsageError takes precedence.
        let mut s1_err = base_s1.clone();
        s1_err.report.exit_code = ExitCode::InternalOrUsageError;
        s1_err.report.declined_reason = Some("shared cap".to_owned());
        let mut s2_err = base_s2.clone();
        s2_err.report.declined_reason = Some("shared cap".to_owned());
        let merged_err = merge_shards_in_memory(vec![s1_err, s2_err], &metrics).unwrap();
        assert_eq!(merged_err.report.exit_code, ExitCode::InternalOrUsageError);
        assert_eq!(
            merged_err.report.declined_reason.as_deref(),
            Some("shared cap")
        );

        // Long multi-byte UTF-8 declined reasons exceeding MAX_EQUIVALENT_REASON_BYTES truncate on
        // a valid UTF-8 char boundary (`- 3` plus `"; "` places the first byte of `'é'` at
        // `MAX_EQUIVALENT_REASON_BYTES - 1`, forcing the char-boundary walk back).
        let mut long_s1 = base_s1;
        let mut long_s2 = base_s2;
        long_s1.report.declined_reason = Some("a".repeat(MAX_EQUIVALENT_REASON_BYTES - 3));
        long_s2.report.declined_reason = Some("é".repeat(16));
        let truncated = join_declined_reasons(&[long_s1, long_s2]).unwrap();
        assert_eq!(truncated.len(), MAX_EQUIVALENT_REASON_BYTES - 1);
        assert!(truncated.is_char_boundary(truncated.len()));
    }

    #[test]
    fn stage2_unviable_outcome_is_shard_owned_and_preserves_viable_set_digest() {
        let (_provider, metrics) = test_metrics();

        // Shard 1 owns Stage-1 Caught (id 1) and Stage-2 E0080 Caught (id 2).
        let o1 = outcome(Some(1), 1, Verdict::Caught);
        let mut o2 = outcome(Some(2), 2, Verdict::Caught);
        o2.execution_mode = ExecutionMode::ConstFnFallback;
        o2.killing_test = None;
        o2.status_reason = Some("const_eval_e0080".to_owned());

        // Shard 2 owns Stage-2 Unviable (id 3) and Stage-1 Missed (id 4).
        let mut o3 = outcome(Some(3), 3, Verdict::Unviable);
        o3.execution_mode = ExecutionMode::ConstFnFallback;
        o3.status_reason = Some("stage2_unviable_compile_error".to_owned());
        let o4 = outcome(Some(4), 4, Verdict::Missed);

        let digest = compute_viable_set_digest([
            (o1.mutant_id.unwrap(), &o1.fingerprint),
            (o2.mutant_id.unwrap(), &o2.fingerprint),
            (o3.mutant_id.unwrap(), &o3.fingerprint),
            (o4.mutant_id.unwrap(), &o4.fingerprint),
        ]);

        let mut s1 = make_shard(1, 2, 4, digest.clone(), vec![o1, o2], ExitCode::Success);
        s1.report.execution_mode = ExecutionMode::TwoStageHybrid;
        s1.report.const_fallback = ConstFallbackSummary {
            const_fns_stripped: 1,
            const_fns_restored_e0015: 1,
            fallback_mutants_executed: 1,
            fallback_e0080_caught: 1,
            fallback_unviable: 0,
            fallback_timeouts: 0,
        };

        let mut s2 = make_shard(2, 2, 4, digest, vec![o3, o4], ExitCode::MissedMutant);
        s2.report.execution_mode = ExecutionMode::TwoStageHybrid;
        s2.report.const_fallback = ConstFallbackSummary {
            const_fns_stripped: 1,
            const_fns_restored_e0015: 1,
            fallback_mutants_executed: 1,
            fallback_e0080_caught: 0,
            fallback_unviable: 1,
            fallback_timeouts: 0,
        };

        let merged = merge_shards_in_memory(vec![s1, s2], &metrics).unwrap();
        assert_eq!(merged.report.execution_mode, ExecutionMode::TwoStageHybrid);
        assert_eq!(merged.outcomes.len(), 4);
        assert_eq!(merged.report.verdicts.caught, 2);
        assert_eq!(merged.report.verdicts.missed, 1);
        assert_eq!(merged.report.verdicts.unviable, 1);
        assert_eq!(merged.report.const_fallback.fallback_mutants_executed, 2);
        assert_eq!(merged.report.const_fallback.fallback_e0080_caught, 1);
        assert_eq!(merged.report.const_fallback.fallback_unviable, 1);
        assert_eq!(merged.report.exit_code, ExitCode::MissedMutant);
    }
}
