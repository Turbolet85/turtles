//! Coordination-free deterministic mutant-range sharding over canonical workspace-wide
//! viable mutants.

use tracing::{info, info_span};
use turtles_model::{
    Fingerprint, MutantId, ShardSpec, WorkspaceRelPath, compute_viable_set_digest,
};

use crate::execute::MutantDescriptor;

/// Canonical candidate record for a viable mutant before shard partitioning.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ShardMutantEntry {
    pub mutant_id: MutantId,
    pub fingerprint: Fingerprint,
    pub package: String,
    pub file: WorkspaceRelPath,
    pub byte_start: usize,
    pub byte_end: usize,
    pub line: u32,
    pub column: Option<u32>,
    pub end_line: Option<u32>,
    pub end_column: Option<u32>,
    pub operator: String,
    pub replacement: String,
    pub source_snippet: String,
    pub enclosing_item_path: String,
}

impl ShardMutantEntry {
    pub fn into_descriptor(self) -> MutantDescriptor {
        MutantDescriptor {
            mutant_id: self.mutant_id,
            fingerprint: self.fingerprint,
            file: self.file,
            line: self.line,
            column: self.column,
            end_line: self.end_line,
            end_column: self.end_column,
            operator: self.operator,
            replacement: self.replacement,
            source_snippet: self.source_snippet,
            enclosing_item_path: self.enclosing_item_path,
        }
    }
}

/// Deterministic shard partition result over a workspace's full viable mutant set.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ShardPartition {
    pub shard: Option<ShardSpec>,
    pub total_viable: usize,
    pub viable_set_digest: Fingerprint,
    pub selected: Vec<ShardMutantEntry>,
}

/// Canonically sorts all viable workspace mutants and selects the disjoint slice assigned to
/// `shard` (`index % total == shard.index() - 1`), or returns all sorted candidates when
/// `shard` is `None`.
pub fn partition_viable_mutants(
    mut candidates: Vec<ShardMutantEntry>,
    shard: Option<ShardSpec>,
) -> ShardPartition {
    let total_viable = candidates.len();
    let scope_shard = shard.map(|s| s.to_string());
    let span = info_span!(
        "exec.shard_partition",
        "otel.kind" = "internal",
        shard_index = shard.map(ShardSpec::index),
        shard_total = shard.map(ShardSpec::total),
        "scope.shard" = scope_shard.as_deref(),
        total_mutants = total_viable as u64,
        count = tracing::field::Empty,
    );
    let _enter = span.enter();

    candidates.sort_by(|a, b| {
        a.package
            .cmp(&b.package)
            .then_with(|| a.file.as_str().cmp(b.file.as_str()))
            .then_with(|| a.byte_start.cmp(&b.byte_start))
            .then_with(|| a.byte_end.cmp(&b.byte_end))
            .then_with(|| a.operator.cmp(&b.operator))
            .then_with(|| a.replacement.cmp(&b.replacement))
            .then_with(|| a.fingerprint.cmp(&b.fingerprint))
            .then_with(|| a.mutant_id.cmp(&b.mutant_id))
    });

    let viable_set_digest =
        compute_viable_set_digest(candidates.iter().map(|e| (e.mutant_id, &e.fingerprint)));

    let selected = match shard {
        Some(spec) => {
            let total = usize::try_from(spec.total()).unwrap_or(usize::MAX);
            let target_rem = usize::try_from(spec.index() - 1).unwrap_or(usize::MAX);
            candidates
                .into_iter()
                .enumerate()
                .filter_map(|(idx, entry)| (idx % total == target_rem).then_some(entry))
                .collect()
        }
        None => candidates,
    };

    span.record("count", selected.len() as u64);
    info!(
        shard_index = shard.map(ShardSpec::index),
        shard_total = shard.map(ShardSpec::total),
        "scope.shard" = scope_shard.as_deref(),
        total_mutants = total_viable as u64,
        count = selected.len() as u64,
        "partitioned viable mutants for execution"
    );

    ShardPartition {
        shard,
        total_viable,
        viable_set_digest,
        selected,
    }
}

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
mod tests {
    use std::collections::BTreeSet;

    use proptest::prelude::*;
    use turtles_model::{FramedHasher, MutantId, ShardSpec, WorkspaceRelPath};

    use super::{ShardMutantEntry, partition_viable_mutants};

    fn make_entry(
        id: u32,
        pkg: &str,
        file: &str,
        span: (usize, usize),
        line: u32,
        operator: &str,
        replacement: &str,
    ) -> ShardMutantEntry {
        let (byte_start, byte_end) = span;
        let mut hasher = FramedHasher::new("turtles.shard.test.v1");
        hasher
            .update_u32(id)
            .update_str(pkg)
            .update_str(file)
            .update_u64(byte_start as u64)
            .update_u64(byte_end as u64)
            .update_str(operator)
            .update_str(replacement);
        ShardMutantEntry {
            mutant_id: MutantId::try_from(id).unwrap(),
            fingerprint: hasher.finalize_fingerprint(),
            package: pkg.to_owned(),
            file: WorkspaceRelPath::try_from(file).unwrap(),
            byte_start,
            byte_end,
            line,
            column: Some(1),
            end_line: Some(line),
            end_column: Some(4),
            operator: operator.to_owned(),
            replacement: replacement.to_owned(),
            source_snippet: format!("x {operator} y"),
            enclosing_item_path: format!("fn_{id}"),
        }
    }

    #[test]
    fn empty_candidates_yield_empty_partitions_and_stable_digest() {
        let unsharded = partition_viable_mutants(vec![], None);
        assert_eq!(unsharded.total_viable, 0);
        assert!(unsharded.selected.is_empty());
        assert_eq!(unsharded.shard, None);

        let sharded = partition_viable_mutants(vec![], Some(ShardSpec::new(1, 3).unwrap()));
        assert_eq!(sharded.total_viable, 0);
        assert!(sharded.selected.is_empty());
        assert_eq!(sharded.viable_set_digest, unsharded.viable_set_digest);
    }

    #[test]
    fn canonical_sort_tiebreakers_and_into_descriptor_fidelity() {
        let entries = vec![
            make_entry(4, "pkg_b", "src/a.rs", (10, 12), 2, "+", "-"),
            make_entry(3, "pkg_a", "src/b.rs", (10, 12), 2, "+", "-"),
            make_entry(2, "pkg_a", "src/a.rs", (20, 22), 3, "+", "-"),
            make_entry(5, "pkg_a", "src/a.rs", (10, 15), 2, "+", "-"),
            make_entry(6, "pkg_a", "src/a.rs", (10, 12), 2, "-", "+"),
            make_entry(7, "pkg_a", "src/a.rs", (10, 12), 2, "+", "*"),
            make_entry(1, "pkg_a", "src/a.rs", (10, 12), 2, "+", "-"),
        ];

        let unsharded = partition_viable_mutants(entries.clone(), None);
        let ordered_ids: Vec<u32> = unsharded
            .selected
            .iter()
            .map(|e| e.mutant_id.get())
            .collect();
        assert_eq!(ordered_ids, vec![7, 1, 6, 5, 2, 3, 4]);

        let first = unsharded.selected[0].clone();
        let desc = first.clone().into_descriptor();
        assert_eq!(desc.mutant_id, first.mutant_id);
        assert_eq!(desc.fingerprint, first.fingerprint);
        assert_eq!(desc.file, first.file);
        assert_eq!(desc.line, first.line);
        assert_eq!(desc.operator, first.operator);
        assert_eq!(desc.replacement, first.replacement);
        assert_eq!(desc.enclosing_item_path, first.enclosing_item_path);

        // N == 1 matches unsharded identically.
        let one_of_one = partition_viable_mutants(entries, Some(ShardSpec::new(1, 1).unwrap()));
        assert_eq!(one_of_one.selected, unsharded.selected);
        assert_eq!(one_of_one.viable_set_digest, unsharded.viable_set_digest);
    }

    #[test]
    fn shards_greater_than_viable_yield_empty_trailing_shards_and_same_digest() {
        let entries = vec![
            make_entry(1, "pkg", "src/lib.rs", (0, 1), 1, "+", "-"),
            make_entry(2, "pkg", "src/lib.rs", (10, 11), 2, "+", "-"),
            make_entry(3, "pkg", "src/lib.rs", (20, 21), 3, "+", "-"),
        ];
        let unsharded = partition_viable_mutants(entries.clone(), None);

        let mut seen = BTreeSet::new();
        for k in 1..=8 {
            let part =
                partition_viable_mutants(entries.clone(), Some(ShardSpec::new(k, 8).unwrap()));
            assert_eq!(part.total_viable, 3);
            assert_eq!(part.viable_set_digest, unsharded.viable_set_digest);
            if k <= 3 {
                assert_eq!(part.selected.len(), 1);
                assert!(seen.insert(part.selected[0].mutant_id));
            } else {
                assert!(part.selected.is_empty());
            }
        }
        assert_eq!(seen.len(), 3);
    }

    #[test]
    fn viable_set_digest_detects_added_removed_or_changed_mutant() {
        let base = vec![
            make_entry(1, "pkg", "src/lib.rs", (0, 1), 1, "+", "-"),
            make_entry(2, "pkg", "src/lib.rs", (10, 11), 2, "+", "-"),
        ];
        let base_digest = partition_viable_mutants(base.clone(), None).viable_set_digest;

        let mut added = base.clone();
        added.push(make_entry(3, "pkg", "src/lib.rs", (20, 21), 3, "+", "-"));
        assert_ne!(
            partition_viable_mutants(added, None).viable_set_digest,
            base_digest
        );

        let removed = vec![base[0].clone()];
        assert_ne!(
            partition_viable_mutants(removed, None).viable_set_digest,
            base_digest
        );

        let mut changed = base;
        changed[1].replacement = "*".to_owned();
        let mut hasher = FramedHasher::new("turtles.shard.test.v1");
        hasher.update_str("changed");
        changed[1].fingerprint = hasher.finalize_fingerprint();
        assert_ne!(
            partition_viable_mutants(changed, None).viable_set_digest,
            base_digest
        );
    }

    proptest! {
        #[test]
        fn sharding_is_permutation_invariant_disjoint_and_lossless(
            count in 0usize..=40,
            total_shards in 1u32..=12,
            rotate in 0usize..=40,
        ) {
            let mut entries: Vec<ShardMutantEntry> = (1..=count as u32)
                .map(|i| {
                    let pkg = if i % 2 == 0 { "crate_a" } else { "crate_b" };
                    let file = if i % 3 == 0 { "src/a.rs" } else { "src/b.rs" };
                    make_entry(i, pkg, file, ((i as usize) * 5, (i as usize) * 5 + 1), i, "+", "-")
                })
                .collect();

            let unsharded = partition_viable_mutants(entries.clone(), None);
            if !entries.is_empty() {
                let shift = rotate % entries.len();
                entries.rotate_left(shift);
                entries.reverse();
            }

            let mut union_ids = BTreeSet::new();
            let mut collected = Vec::new();
            for k in 1..=total_shards {
                let spec = ShardSpec::new(k, total_shards).unwrap();
                let part = partition_viable_mutants(entries.clone(), Some(spec));
                prop_assert_eq!(part.total_viable, count);
                prop_assert_eq!(&part.viable_set_digest, &unsharded.viable_set_digest);
                for item in part.selected {
                    prop_assert!(union_ids.insert(item.mutant_id));
                    collected.push(item);
                }
            }

            let recomputed = partition_viable_mutants(collected, None);
            prop_assert_eq!(recomputed.selected, unsharded.selected);
            prop_assert_eq!(recomputed.viable_set_digest, unsharded.viable_set_digest);
        }
    }
}
