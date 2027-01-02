use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};

use tracing::info_span;
use turtles_model::{
    ExecutionMode, ExitCode, ExpansionBudget, Fingerprint, IndexedOutcomeRecord, MutantId,
    OutcomeRecord, RunReport, TestNameTable, Verdict, VerdictSummary, compute_viable_set_digest,
};

use super::validate::{recompute_merged_report_from_indexed, validate_and_order_reports};
use super::{MergedInMemory, ReportMetrics};
use crate::ReportError;

/// Loaded shard report paired with its compact interned test-name table and indexed outcomes.
#[derive(Debug, Clone, PartialEq)]
pub struct IndexedShardInputData {
    pub report: RunReport,
    pub test_table: TestNameTable,
    pub outcomes: Vec<IndexedOutcomeRecord>,
}

const fn is_workspace_wide_indexed(record: &IndexedOutcomeRecord) -> bool {
    matches!(record.verdict, Verdict::Unviable | Verdict::Equivalent)
        || (matches!(record.verdict, Verdict::Declined) && record.mutant_id.is_none())
}

const fn is_stage2_unviable_indexed(record: &IndexedOutcomeRecord) -> bool {
    matches!(record.verdict, Verdict::Unviable)
        && matches!(record.execution_mode, ExecutionMode::ConstFnFallback)
}

fn is_spliced_viable_indexed(
    record: &IndexedOutcomeRecord,
    deduped_stage2_unviable: &HashSet<Fingerprint>,
) -> bool {
    if is_stage2_unviable_indexed(record) {
        return !deduped_stage2_unviable.contains(&record.fingerprint);
    }
    !is_workspace_wide_indexed(record)
}

/// Computes the deterministic sorted canonical union of shard test tables and renumbers every
/// `killing_test_idx` and `reaching_test_indices` into the unified table index space.
pub fn merge_test_tables_and_renumber(
    shards: &[IndexedShardInputData],
) -> Result<(TestNameTable, Vec<Vec<IndexedOutcomeRecord>>), ReportError> {
    let mut all_keys = BTreeSet::new();
    for shard in shards {
        for key in shard.test_table.entries() {
            all_keys.insert(key.clone());
        }
    }
    let merged_table = TestNameTable::from_keys_sorted(all_keys)?;

    let mut renumbered_shards = Vec::with_capacity(shards.len());
    for shard in shards {
        let mut remap = Vec::with_capacity(shard.test_table.len());
        for key in shard.test_table.entries() {
            let Some(new_idx) = merged_table.get_index(key) else {
                return Err(ReportError::MergeAborted {
                    detail: "merged test_table missing shard key during remap".to_owned(),
                });
            };
            remap.push(new_idx);
        }

        let mut renumbered = Vec::with_capacity(shard.outcomes.len());
        for record in &shard.outcomes {
            let killing_test_idx = match record.killing_test_idx {
                Some(old_idx) => {
                    let Some(&new_idx) = remap.get(old_idx as usize) else {
                        return Err(ReportError::MergeAborted {
                            detail: format!(
                                "killing_test_idx {old_idx} out of range for shard test_table (len {})",
                                remap.len()
                            ),
                        });
                    };
                    Some(new_idx)
                }
                None => None,
            };

            let mut reaching_test_indices = Vec::with_capacity(record.reaching_test_indices.len());
            for &old_idx in &record.reaching_test_indices {
                let Some(&new_idx) = remap.get(old_idx as usize) else {
                    return Err(ReportError::MergeAborted {
                        detail: format!(
                            "reaching_test_indices entry {old_idx} out of range for shard test_table (len {})",
                            remap.len()
                        ),
                    });
                };
                reaching_test_indices.push(new_idx);
            }
            reaching_test_indices.sort_unstable();
            if reaching_test_indices
                .windows(2)
                .any(|pair| pair[0] >= pair[1])
            {
                return Err(ReportError::MergeAborted {
                    detail: "remapped reaching_test_indices contains duplicate index".to_owned(),
                });
            }

            renumbered.push(IndexedOutcomeRecord {
                killing_test_idx,
                reaching_test_indices,
                ..record.clone()
            });
        }
        renumbered_shards.push(renumbered);
    }

    Ok((merged_table, renumbered_shards))
}

fn compact_merged_table_and_outcomes(
    table: &TestNameTable,
    merged_by_fp: BTreeMap<Fingerprint, IndexedOutcomeRecord>,
) -> Result<(TestNameTable, Vec<IndexedOutcomeRecord>), ReportError> {
    let mut used = BTreeSet::new();
    for record in merged_by_fp.values() {
        if let Some(idx) = record.killing_test_idx {
            used.insert(idx);
        }
        for &idx in &record.reaching_test_indices {
            used.insert(idx);
        }
    }

    let mut compact_keys = Vec::with_capacity(used.len());
    let mut remap: HashMap<u32, u32> = HashMap::with_capacity(used.len());
    for (new_pos, old_idx) in used.into_iter().enumerate() {
        let key = table.resolve(old_idx)?;
        compact_keys.push(key.clone());
        let Ok(new_idx) = u32::try_from(new_pos) else {
            return Err(ReportError::MergeAborted {
                detail: "compacted test_table index overflowed u32".to_owned(),
            });
        };
        remap.insert(old_idx, new_idx);
    }
    let compact_table = TestNameTable::from_keys_strict(compact_keys)?;

    let mut compact_outcomes = Vec::with_capacity(merged_by_fp.len());
    for record in merged_by_fp.into_values() {
        let killing_test_idx = match record.killing_test_idx {
            Some(old_idx) => {
                let Some(&new_idx) = remap.get(&old_idx) else {
                    return Err(ReportError::MergeAborted {
                        detail: "compacted killing_test_idx missing".to_owned(),
                    });
                };
                Some(new_idx)
            }
            None => None,
        };
        let mut reaching_test_indices = Vec::with_capacity(record.reaching_test_indices.len());
        for old_idx in record.reaching_test_indices {
            let Some(&new_idx) = remap.get(&old_idx) else {
                return Err(ReportError::MergeAborted {
                    detail: "compacted reaching_test_indices entry missing".to_owned(),
                });
            };
            reaching_test_indices.push(new_idx);
        }
        compact_outcomes.push(IndexedOutcomeRecord {
            killing_test_idx,
            reaching_test_indices,
            ..record
        });
    }

    Ok((compact_table, compact_outcomes))
}

/// Validates, merges test tables, deduplicates outcomes in integer index space, verifies viable
/// set digests, and recomputes the merged report without unnecessary string expansion during dedup.
pub fn merge_indexed_shards_in_memory(
    mut shards: Vec<IndexedShardInputData>,
    metrics: &ReportMetrics,
) -> Result<MergedInMemory, ReportError> {
    let mut budget = ExpansionBudget::new();
    for shard in &shards {
        for outcome in &shard.outcomes {
            if let Err(err) = outcome.validate_against_table(&shard.test_table, &mut budget) {
                metrics.record_abort("outcomes.jsonl");
                return Err(ReportError::Schema(err));
            }
        }
    }

    let (expected_total, expected_viable_total, expected_set_digest) =
        validate_and_order_reports(&mut shards, metrics)?;

    let (merged_table, renumbered_shards) = match merge_test_tables_and_renumber(&shards) {
        Ok(pair) => pair,
        Err(err) => {
            metrics.record_abort("outcomes.jsonl");
            return Err(err);
        }
    };

    let span = info_span!(
        "report.deduplicate_fingerprints",
        "otel.kind" = "internal",
        shard_total = expected_total,
        dedup_count = tracing::field::Empty,
        conflict_detected = tracing::field::Empty,
    );
    let _enter = span.enter();

    let mut merged_by_fp: BTreeMap<Fingerprint, IndexedOutcomeRecord> = BTreeMap::new();
    let mut mutant_id_to_fp: HashMap<MutantId, Fingerprint> = HashMap::new();
    let mut deduped_stage2_unviable: HashSet<Fingerprint> = HashSet::new();
    let mut dedup_count: u64 = 0;

    for (shard, shard_outcomes) in shards.iter().zip(renumbered_shards) {
        let spec = shard
            .report
            .scope
            .shard
            .expect("validated shard has scope.shard");
        let mut shard_fps: HashSet<Fingerprint> = HashSet::with_capacity(shard_outcomes.len());
        let mut shard_ids: HashSet<MutantId> = HashSet::with_capacity(shard_outcomes.len());

        for outcome in shard_outcomes {
            if !shard_fps.insert(outcome.fingerprint.clone()) {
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
                let compatible_workspace_wide = is_workspace_wide_indexed(existing)
                    && is_workspace_wide_indexed(&outcome)
                    && existing.verdict == outcome.verdict
                    && existing.mutant_id == outcome.mutant_id
                    && existing.file == outcome.file
                    && existing.line == outcome.line
                    && existing.column == outcome.column
                    && existing.end_line == outcome.end_line
                    && existing.end_column == outcome.end_column
                    && existing.operator == outcome.operator
                    && existing.replacement == outcome.replacement
                    && existing.killing_test_idx == outcome.killing_test_idx
                    && existing.reaching_test_indices == outcome.reaching_test_indices
                    && existing.status_reason == outcome.status_reason
                    && existing.source_snippet == outcome.source_snippet
                    && existing.enclosing_item_path == outcome.enclosing_item_path
                    && existing.execution_mode == outcome.execution_mode
                    && existing.not_infected == outcome.not_infected;

                if compatible_workspace_wide {
                    dedup_count = dedup_count.saturating_add(1);
                    if is_stage2_unviable_indexed(&outcome) {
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
                merged_by_fp.insert(outcome.fingerprint.clone(), outcome);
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
            .filter(|r| is_spliced_viable_indexed(r, &deduped_stage2_unviable))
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
        if recomputed_digest != expected_set_digest {
            span.record("conflict_detected", true);
            metrics.record_abort("viable_set");
            return Err(ReportError::MergeAborted {
                detail: "recomputed viable set digest does not match shard_set_digest".to_owned(),
            });
        }
    }

    span.record("dedup_count", dedup_count);
    span.record("conflict_detected", false);
    drop(_enter);

    let merged_report = recompute_merged_report_from_indexed(
        &shards,
        &merged_by_fp,
        verdicts,
        expected_total,
        dedup_count,
    )?;

    let (merged_test_table, indexed_outcomes) =
        compact_merged_table_and_outcomes(&merged_table, merged_by_fp)?;

    let mut expand_budget = ExpansionBudget::new();
    let mut outcomes: Vec<OutcomeRecord> = Vec::with_capacity(indexed_outcomes.len());
    for rec in &indexed_outcomes {
        outcomes.push(rec.expand(&merged_test_table, &mut expand_budget)?);
    }

    Ok(MergedInMemory {
        report: merged_report,
        outcomes,
        merged_test_table,
        indexed_outcomes,
        shard_total: expected_total,
        dedup_count,
    })
}
