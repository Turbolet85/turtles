//! Shared L1 attribution-span DTOs and the narrow cross-crate `PruneResplicer`
//! seam decoupling `turtles-exec` from `turtles-rewrite`.

use std::collections::{BTreeMap, BTreeSet};

use crate::error::TurtlesError;
use crate::ids::MutantId;
use crate::path::WorkspaceRelPath;

/// Classifies a rewritten-source byte span emitted by switch-native mutant schemata.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MutantSpanKind {
    /// A single mutant arm inside a switch block.
    Arm(MutantId),
    /// The full `{ ::__turtles_runtime::record_reach(...); ... }` wrapper covering all active arms.
    NodeWrapper(Vec<MutantId>),
}

fn ranges_overlap(a_start: usize, a_end: usize, b_start: usize, b_end: usize) -> bool {
    if a_end < a_start || b_end < b_start {
        return false;
    }
    let a_empty = a_start == a_end;
    let b_empty = b_start == b_end;
    match (a_empty, b_empty) {
        (false, false) => a_start < b_end && b_start < a_end,
        (false, true) => b_start >= a_start && b_start < a_end,
        (true, false) => a_start >= b_start && a_start < b_end,
        (true, true) => a_start == b_start,
    }
}

/// Half-open byte span `[start_byte, end_byte)` in rewritten source mapped to mutant attribution info.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AttributionSpan {
    pub start_byte: usize,
    pub end_byte: usize,
    pub kind: MutantSpanKind,
}

impl AttributionSpan {
    /// Returns `true` when this span overlaps `[start_byte, end_byte)`.
    ///
    /// Supports both non-empty half-open spans `[a, b)` and zero-length point spans `[p, p)`.
    pub fn overlaps(&self, start_byte: usize, end_byte: usize) -> bool {
        ranges_overlap(self.start_byte, self.end_byte, start_byte, end_byte)
    }

    pub fn byte_len(&self) -> usize {
        self.end_byte.saturating_sub(self.start_byte)
    }

    pub fn contains_range(&self, start_byte: usize, end_byte: usize) -> bool {
        if self.end_byte < self.start_byte || end_byte < start_byte {
            return false;
        }
        self.start_byte <= start_byte && end_byte <= self.end_byte
    }

    pub fn strictly_encloses(&self, other: &Self) -> bool {
        self.contains_range(other.start_byte, other.end_byte)
            && (self.start_byte < other.start_byte || other.end_byte < self.end_byte)
    }
}

/// Rewritten-source byte spans and active mutant IDs for a function carrying an
/// emitted `FnValue` early-return prologue.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FnValuePrologueContext {
    pub sig_start_byte: usize,
    pub sig_end_byte: usize,
    pub body_start_byte: usize,
    pub body_end_byte: usize,
    pub prologue_start_byte: usize,
    pub prologue_end_byte: usize,
    pub default_fallback_ids: Vec<MutantId>,
    pub result_or_option_default_fallback_ids: Vec<MutantId>,
    pub all_prologue_ids: Vec<MutantId>,
}

impl FnValuePrologueContext {
    pub fn overlaps_sig(&self, start_byte: usize, end_byte: usize) -> bool {
        ranges_overlap(self.sig_start_byte, self.sig_end_byte, start_byte, end_byte)
    }

    pub fn overlaps_prologue(&self, start_byte: usize, end_byte: usize) -> bool {
        ranges_overlap(
            self.prologue_start_byte,
            self.prologue_end_byte,
            start_byte,
            end_byte,
        )
    }

    /// Returns `true` when `[start_byte, end_byte)` is non-inverted, overlaps
    /// `[body_start_byte, body_end_byte)`, and is not contained within
    /// `[prologue_start_byte, prologue_end_byte)`.
    pub fn overlaps_body_outside_prologue(&self, start_byte: usize, end_byte: usize) -> bool {
        if !ranges_overlap(
            self.body_start_byte,
            self.body_end_byte,
            start_byte,
            end_byte,
        ) {
            return false;
        }
        let contained_in_prologue = if start_byte == end_byte {
            self.overlaps_prologue(start_byte, end_byte)
        } else {
            self.prologue_start_byte <= self.prologue_end_byte
                && self.prologue_start_byte <= start_byte
                && end_byte <= self.prologue_end_byte
        };
        !contained_in_prologue
    }
}

/// Stable original-source identity of a `const fn` whose `const` token was
/// tentatively stripped during Stage-1 schemata generation.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct StrippedConstFnKey {
    pub file: WorkspaceRelPath,
    pub orig_const_start: usize,
    pub orig_const_end: usize,
}

/// Rewritten-source attribution metadata for an actively stripped `const fn`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StrippedConstFnContext {
    pub key: StrippedConstFnKey,
    pub package_name: String,
    pub canonical_path: String,
    pub fn_name: String,
    pub is_associated: bool,
    pub sig_start_byte: usize,
    pub sig_end_byte: usize,
    pub mutant_ids: Vec<MutantId>,
}

impl StrippedConstFnContext {
    pub fn overlaps_sig(&self, start_byte: usize, end_byte: usize) -> bool {
        ranges_overlap(self.sig_start_byte, self.sig_end_byte, start_byte, end_byte)
    }
}

/// Rewritten-source byte span and active mutant IDs for a function containing at
/// least one active mutant, used for bounded innermost-scope unattributable isolation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MutatedFnScope {
    pub sig_start_byte: usize,
    pub body_start_byte: usize,
    pub body_end_byte: usize,
    pub active_mutant_ids: Vec<MutantId>,
}

impl MutatedFnScope {
    /// Returns `true` when `[start_byte, end_byte)` overlaps `[sig_start_byte, body_end_byte)`.
    pub fn overlaps(&self, start_byte: usize, end_byte: usize) -> bool {
        ranges_overlap(
            self.sig_start_byte,
            self.body_end_byte,
            start_byte,
            end_byte,
        )
    }

    pub fn byte_len(&self) -> usize {
        self.body_end_byte.saturating_sub(self.sig_start_byte)
    }
}

/// Attribution spans recorded for a single rewritten workspace file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FileAttributionMap {
    pub file: WorkspaceRelPath,
    pub spans: Vec<AttributionSpan>,
}

/// Attribution spans across all rewritten workspace files, keyed by normalized workspace-relative path.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct WorkspaceAttributionMap {
    files: BTreeMap<WorkspaceRelPath, Vec<AttributionSpan>>,
    fn_contexts: BTreeMap<WorkspaceRelPath, Vec<FnValuePrologueContext>>,
    stripped_const_fns: BTreeMap<WorkspaceRelPath, Vec<StrippedConstFnContext>>,
    mutated_fn_scopes: BTreeMap<WorkspaceRelPath, Vec<MutatedFnScope>>,
    package_crate_names: BTreeMap<String, BTreeSet<String>>,
}

impl WorkspaceAttributionMap {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn insert(&mut self, file: WorkspaceRelPath, spans: Vec<AttributionSpan>) {
        self.fn_contexts.remove(&file);
        self.stripped_const_fns.remove(&file);
        self.mutated_fn_scopes.remove(&file);
        self.files.insert(file, spans);
    }

    pub fn insert_with_fn_contexts(
        &mut self,
        file: WorkspaceRelPath,
        spans: Vec<AttributionSpan>,
        contexts: Vec<FnValuePrologueContext>,
    ) {
        if contexts.is_empty() {
            self.fn_contexts.remove(&file);
        } else {
            self.fn_contexts.insert(file.clone(), contexts);
        }
        self.stripped_const_fns.remove(&file);
        self.mutated_fn_scopes.remove(&file);
        self.files.insert(file, spans);
    }

    pub fn insert_fn_contexts(
        &mut self,
        file: WorkspaceRelPath,
        contexts: Vec<FnValuePrologueContext>,
    ) {
        if contexts.is_empty() {
            self.fn_contexts.remove(&file);
        } else {
            self.fn_contexts.insert(file, contexts);
        }
    }

    pub fn insert_stripped_const_fns(
        &mut self,
        file: WorkspaceRelPath,
        stripped: Vec<StrippedConstFnContext>,
    ) {
        if stripped.is_empty() {
            self.stripped_const_fns.remove(&file);
        } else {
            self.stripped_const_fns.insert(file, stripped);
        }
    }

    pub fn insert_mutated_fn_scopes(
        &mut self,
        file: WorkspaceRelPath,
        scopes: Vec<MutatedFnScope>,
    ) {
        if scopes.is_empty() {
            self.mutated_fn_scopes.remove(&file);
        } else {
            self.mutated_fn_scopes.insert(file, scopes);
        }
    }

    pub fn mutated_fn_scopes_for(&self, file: &WorkspaceRelPath) -> &[MutatedFnScope] {
        self.mutated_fn_scopes.get(file).map_or(&[], Vec::as_slice)
    }

    /// Returns enclosing mutated function scopes overlapping `[start_byte, end_byte)`,
    /// ordered innermost-first by `(byte_len, sig_start_byte, body_end_byte)`.
    pub fn enclosing_mutated_fn_scopes(
        &self,
        file: &WorkspaceRelPath,
        start_byte: usize,
        end_byte: usize,
    ) -> Vec<&MutatedFnScope> {
        let mut scopes: Vec<&MutatedFnScope> = self
            .mutated_fn_scopes_for(file)
            .iter()
            .filter(|scope| scope.overlaps(start_byte, end_byte))
            .collect();
        scopes.sort_by_key(|scope| (scope.byte_len(), scope.sig_start_byte, scope.body_end_byte));
        scopes
    }

    pub fn insert_package_crate_names(
        &mut self,
        package_crate_names: BTreeMap<String, BTreeSet<String>>,
    ) {
        self.package_crate_names = package_crate_names;
    }

    /// Returns all known Rust crate identifiers for `package_name`, always including
    /// `package_name.replace('-', "_")` plus any registered custom target crate identifiers.
    pub fn crate_idents_for(&self, package_name: &str) -> BTreeSet<String> {
        let mut idents = BTreeSet::new();
        idents.insert(package_name.replace('-', "_"));
        if let Some(custom) = self.package_crate_names.get(package_name) {
            for ident in custom {
                if !ident.is_empty() {
                    idents.insert(ident.replace('-', "_"));
                }
            }
        }
        idents
    }

    pub fn fn_contexts_for(&self, file: &WorkspaceRelPath) -> &[FnValuePrologueContext] {
        self.fn_contexts.get(file).map_or(&[], Vec::as_slice)
    }

    pub fn is_result_or_option_default_fallback(
        &self,
        file: &WorkspaceRelPath,
        id: MutantId,
    ) -> bool {
        self.fn_contexts_for(file)
            .iter()
            .any(|ctx| ctx.result_or_option_default_fallback_ids.contains(&id))
    }

    pub fn stripped_const_fns_for(&self, file: &WorkspaceRelPath) -> &[StrippedConstFnContext] {
        self.stripped_const_fns.get(file).map_or(&[], Vec::as_slice)
    }

    pub fn all_stripped_const_fns(&self) -> impl Iterator<Item = &StrippedConstFnContext> {
        self.stripped_const_fns
            .values()
            .flat_map(|entries| entries.iter())
    }

    pub fn stripped_const_fn_count(&self) -> usize {
        self.stripped_const_fns.values().map(Vec::len).sum()
    }

    pub fn spans_for(&self, file: &WorkspaceRelPath) -> Option<&[AttributionSpan]> {
        self.files.get(file).map(Vec::as_slice)
    }

    pub fn enclosing_wrappers(
        &self,
        file: &WorkspaceRelPath,
        start_byte: usize,
        end_byte: usize,
    ) -> Vec<&AttributionSpan> {
        let Some(spans) = self.spans_for(file) else {
            return Vec::new();
        };
        let mut wrappers: Vec<&AttributionSpan> = spans
            .iter()
            .filter(|span| {
                matches!(span.kind, MutantSpanKind::NodeWrapper(_))
                    && span.overlaps(start_byte, end_byte)
            })
            .collect();
        wrappers.sort_by_key(|span| (span.byte_len(), span.start_byte, span.end_byte));
        wrappers
    }

    pub fn overlapping_arms(
        &self,
        file: &WorkspaceRelPath,
        start_byte: usize,
        end_byte: usize,
    ) -> Vec<&AttributionSpan> {
        let Some(spans) = self.spans_for(file) else {
            return Vec::new();
        };
        spans
            .iter()
            .filter(|span| {
                matches!(span.kind, MutantSpanKind::Arm(_)) && span.overlaps(start_byte, end_byte)
            })
            .collect()
    }

    pub fn iter(&self) -> impl Iterator<Item = (&WorkspaceRelPath, &[AttributionSpan])> {
        self.files
            .iter()
            .map(|(file, spans)| (file, spans.as_slice()))
    }

    pub fn representative_sibling_groups(&self) -> BTreeMap<MutantId, Vec<MutantId>> {
        let mut grouped: BTreeMap<MutantId, BTreeSet<MutantId>> = BTreeMap::new();
        for spans in self.files.values() {
            for span in spans {
                if let MutantSpanKind::NodeWrapper(ids) = &span.kind
                    && let Some(&representative) = ids.first()
                {
                    let entry = grouped.entry(representative).or_default();
                    for &id in ids {
                        entry.insert(id);
                    }
                }
            }
        }
        grouped
            .into_iter()
            .map(|(rep, siblings)| (rep, siblings.into_iter().collect()))
            .collect()
    }

    pub fn expand_representative_reach(
        &self,
        reached_representatives: &BTreeSet<MutantId>,
        active_mutant_ids: &BTreeSet<MutantId>,
    ) -> BTreeSet<MutantId> {
        let groups = self.representative_sibling_groups();
        let mut expanded = BTreeSet::new();
        for &reached in reached_representatives {
            if let Some(siblings) = groups.get(&reached) {
                for &sibling in siblings {
                    if active_mutant_ids.contains(&sibling) {
                        expanded.insert(sibling);
                    }
                }
            }
            if active_mutant_ids.contains(&reached) {
                expanded.insert(reached);
            }
        }
        expanded
    }

    pub fn file_count(&self) -> usize {
        self.files.len()
    }

    pub fn is_empty(&self) -> bool {
        self.files.is_empty()
    }
}

/// Result returned by [`PruneResplicer::resplice_disabled`] after removing unviable mutants.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RespliceResult {
    pub updated_files: Vec<WorkspaceRelPath>,
    pub active_mutant_ids: Vec<MutantId>,
    pub attribution_map: WorkspaceAttributionMap,
}

/// Single-mutant Stage-2 compile-time fallback source patch decoupling
/// `turtles-exec` from `turtles-rewrite`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Stage2MutantPatch {
    pub mutant_id: MutantId,
    pub file: WorkspaceRelPath,
    pub mutated_source: String,
}

/// Narrow L1 seam enabling `turtles-exec` to prune and resplice unviable mutants
/// without depending directly on `turtles-rewrite`.
pub trait PruneResplicer {
    fn resplice_disabled(
        &mut self,
        disabled_ids: &BTreeSet<MutantId>,
    ) -> Result<RespliceResult, TurtlesError>;

    fn resplice_with_restored_const_fns(
        &mut self,
        disabled_ids: &BTreeSet<MutantId>,
        _restored_const_fns: &BTreeSet<StrippedConstFnKey>,
    ) -> Result<RespliceResult, TurtlesError> {
        self.resplice_disabled(disabled_ids)
    }
}

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
mod tests {
    use std::collections::BTreeSet;

    use super::{
        AttributionSpan, FileAttributionMap, FnValuePrologueContext, MutantSpanKind,
        PruneResplicer, RespliceResult, StrippedConstFnContext, StrippedConstFnKey,
        WorkspaceAttributionMap,
    };
    use crate::error::TurtlesError;
    use crate::ids::MutantId;
    use crate::path::WorkspaceRelPath;

    fn mid(raw: u32) -> MutantId {
        MutantId::try_from(raw).unwrap()
    }

    fn rel(raw: &str) -> WorkspaceRelPath {
        WorkspaceRelPath::try_from(raw).unwrap()
    }

    #[test]
    fn attribution_span_overlap_handles_disjoint_adjacent_contained_and_point_spans() {
        let arm = AttributionSpan {
            start_byte: 10,
            end_byte: 20,
            kind: MutantSpanKind::Arm(mid(1)),
        };
        assert_eq!(arm.byte_len(), 10);

        // Disjoint and adjacent spans
        assert!(!arm.overlaps(0, 5));
        assert!(!arm.overlaps(0, 10));
        assert!(!arm.overlaps(20, 30));
        assert!(!arm.overlaps(25, 35));

        // Partial overlap, exact match, and containment
        assert!(arm.overlaps(5, 11));
        assert!(arm.overlaps(19, 25));
        assert!(arm.overlaps(10, 20));
        assert!(arm.overlaps(12, 18));
        assert!(arm.overlaps(5, 25));

        // Zero-length query point spans against non-empty span
        assert!(!arm.overlaps(9, 9));
        assert!(arm.overlaps(10, 10));
        assert!(arm.overlaps(15, 15));
        assert!(!arm.overlaps(20, 20));

        // Zero-length self span against non-empty and point spans
        let point = AttributionSpan {
            start_byte: 15,
            end_byte: 15,
            kind: MutantSpanKind::NodeWrapper(vec![mid(1), mid(2)]),
        };
        assert_eq!(point.byte_len(), 0);
        assert!(point.overlaps(10, 20));
        assert!(point.overlaps(15, 20));
        assert!(!point.overlaps(10, 15));
        assert!(point.overlaps(15, 15));
        assert!(!point.overlaps(14, 14));
        assert!(!point.overlaps(16, 16));

        // Inverted spans fail closed
        assert!(!arm.overlaps(20, 10));
        let inverted = AttributionSpan {
            start_byte: 20,
            end_byte: 10,
            kind: MutantSpanKind::Arm(mid(1)),
        };
        assert_eq!(inverted.byte_len(), 0);
        assert!(!inverted.overlaps(12, 18));
    }

    #[test]
    fn workspace_attribution_map_and_resplice_result_invariants() {
        let mut map = WorkspaceAttributionMap::new();
        assert!(map.is_empty());
        assert_eq!(map.file_count(), 0);
        assert!(map.spans_for(&rel("src/lib.rs")).is_none());

        let file_map = FileAttributionMap {
            file: rel("src/lib.rs"),
            spans: vec![
                AttributionSpan {
                    start_byte: 0,
                    end_byte: 50,
                    kind: MutantSpanKind::NodeWrapper(vec![mid(1), mid(2)]),
                },
                AttributionSpan {
                    start_byte: 10,
                    end_byte: 25,
                    kind: MutantSpanKind::Arm(mid(1)),
                },
            ],
        };
        map.insert(file_map.file.clone(), file_map.spans.clone());
        assert!(!map.is_empty());
        assert_eq!(map.file_count(), 1);
        assert_eq!(
            map.spans_for(&rel("src/lib.rs")),
            Some(file_map.spans.as_slice())
        );

        struct DummyResplicer(WorkspaceAttributionMap);
        impl PruneResplicer for DummyResplicer {
            fn resplice_disabled(
                &mut self,
                disabled_ids: &BTreeSet<MutantId>,
            ) -> Result<RespliceResult, TurtlesError> {
                let active: Vec<MutantId> = [mid(1), mid(2)]
                    .into_iter()
                    .filter(|id| !disabled_ids.contains(id))
                    .collect();
                Ok(RespliceResult {
                    updated_files: vec![rel("src/lib.rs")],
                    active_mutant_ids: active,
                    attribution_map: self.0.clone(),
                })
            }
        }

        let mut resplicer = DummyResplicer(map);
        let disabled: BTreeSet<MutantId> = [mid(1)].into_iter().collect();
        let res = resplicer.resplice_disabled(&disabled).unwrap();
        assert_eq!(res.updated_files, vec![rel("src/lib.rs")]);
        assert_eq!(res.active_mutant_ids, vec![mid(2)]);
        assert_eq!(res.attribution_map.file_count(), 1);
    }

    #[test]
    fn expand_representative_reach_expands_surviving_siblings_and_passes_through_direct_ids() {
        let mut map = WorkspaceAttributionMap::new();
        map.insert(
            rel("crates/a/src/lib.rs"),
            vec![
                AttributionSpan {
                    start_byte: 0,
                    end_byte: 60,
                    kind: MutantSpanKind::NodeWrapper(vec![mid(1), mid(2), mid(3)]),
                },
                AttributionSpan {
                    start_byte: 10,
                    end_byte: 20,
                    kind: MutantSpanKind::Arm(mid(1)),
                },
                AttributionSpan {
                    start_byte: 70,
                    end_byte: 90,
                    kind: MutantSpanKind::NodeWrapper(vec![]),
                },
            ],
        );
        map.insert(
            rel("crates/b/src/lib.rs"),
            vec![AttributionSpan {
                start_byte: 0,
                end_byte: 40,
                kind: MutantSpanKind::NodeWrapper(vec![mid(4), mid(5)]),
            }],
        );

        let files: Vec<&WorkspaceRelPath> = map.iter().map(|(f, _)| f).collect();
        assert_eq!(files.len(), 2);

        let groups = map.representative_sibling_groups();
        assert_eq!(groups.get(&mid(1)), Some(&vec![mid(1), mid(2), mid(3)]));
        assert_eq!(groups.get(&mid(4)), Some(&vec![mid(4), mid(5)]));
        assert_eq!(groups.len(), 2);

        // mid(2) pruned out of active_mutant_ids; mid(9) is a direct active ID without a wrapper.
        let active: BTreeSet<MutantId> = [mid(1), mid(3), mid(4), mid(5), mid(9)]
            .into_iter()
            .collect();
        let reached: BTreeSet<MutantId> = [mid(1), mid(9), mid(99)].into_iter().collect();
        let expanded = map.expand_representative_reach(&reached, &active);
        assert_eq!(
            expanded,
            [mid(1), mid(3), mid(9)]
                .into_iter()
                .collect::<BTreeSet<_>>()
        );
    }

    #[test]
    fn enclosing_wrappers_and_prologue_disjoint() {
        let outer = AttributionSpan {
            start_byte: 100,
            end_byte: 300,
            kind: MutantSpanKind::NodeWrapper(vec![mid(1), mid(2)]),
        };
        let inner = AttributionSpan {
            start_byte: 140,
            end_byte: 220,
            kind: MutantSpanKind::NodeWrapper(vec![mid(3), mid(4)]),
        };
        let inner_arm_3 = AttributionSpan {
            start_byte: 160,
            end_byte: 180,
            kind: MutantSpanKind::Arm(mid(3)),
        };
        let inner_arm_4 = AttributionSpan {
            start_byte: 185,
            end_byte: 205,
            kind: MutantSpanKind::Arm(mid(4)),
        };
        let outer_arm_1 = AttributionSpan {
            start_byte: 240,
            end_byte: 260,
            kind: MutantSpanKind::Arm(mid(1)),
        };
        // Disjoint FnValue early-return prologue spans before the function body wrapper.
        let prologue_wrapper = AttributionSpan {
            start_byte: 10,
            end_byte: 60,
            kind: MutantSpanKind::NodeWrapper(vec![mid(10), mid(11)]),
        };
        let prologue_arm_10 = AttributionSpan {
            start_byte: 20,
            end_byte: 38,
            kind: MutantSpanKind::Arm(mid(10)),
        };
        let standalone_prologue_arm = AttributionSpan {
            start_byte: 65,
            end_byte: 85,
            kind: MutantSpanKind::Arm(mid(12)),
        };

        // contains_range and strictly_encloses boundary & fail-closed inverted checks.
        assert!(outer.contains_range(100, 300));
        assert!(outer.contains_range(140, 220));
        assert!(!outer.contains_range(99, 300));
        assert!(!outer.contains_range(100, 301));
        assert!(!outer.contains_range(200, 150));

        assert!(!outer.strictly_encloses(&outer));
        assert!(outer.strictly_encloses(&inner));
        assert!(!inner.strictly_encloses(&outer));
        assert!(inner.strictly_encloses(&inner_arm_3));
        assert!(!outer.strictly_encloses(&prologue_wrapper));

        let same_start_wider = AttributionSpan {
            start_byte: 100,
            end_byte: 301,
            kind: MutantSpanKind::NodeWrapper(vec![mid(1)]),
        };
        assert!(same_start_wider.strictly_encloses(&outer));
        let same_end_wider = AttributionSpan {
            start_byte: 99,
            end_byte: 300,
            kind: MutantSpanKind::NodeWrapper(vec![mid(1)]),
        };
        assert!(same_end_wider.strictly_encloses(&outer));

        let inverted = AttributionSpan {
            start_byte: 250,
            end_byte: 120,
            kind: MutantSpanKind::NodeWrapper(vec![mid(99)]),
        };
        assert!(!inverted.contains_range(130, 140));
        assert!(!inverted.strictly_encloses(&inner));
        assert!(!outer.strictly_encloses(&inverted));

        let mut map = WorkspaceAttributionMap::new();
        map.insert(
            rel("src/lib.rs"),
            vec![
                prologue_wrapper.clone(),
                prologue_arm_10.clone(),
                standalone_prologue_arm.clone(),
                outer.clone(),
                inner.clone(),
                inner_arm_3.clone(),
                inner_arm_4.clone(),
                outer_arm_1.clone(),
            ],
        );

        // Nested wrapper ordering: innermost first.
        let nested = map.enclosing_wrappers(&rel("src/lib.rs"), 165, 175);
        assert_eq!(nested, vec![&inner, &outer]);

        let outer_only = map.enclosing_wrappers(&rel("src/lib.rs"), 245, 255);
        assert_eq!(outer_only, vec![&outer]);

        // Prologue queries never touch function-body wrappers, and standalone prologue arms have no wrapper.
        let prologue_wrappers = map.enclosing_wrappers(&rel("src/lib.rs"), 22, 30);
        assert_eq!(prologue_wrappers, vec![&prologue_wrapper]);
        assert!(
            map.enclosing_wrappers(&rel("src/lib.rs"), 70, 80)
                .is_empty()
        );
        assert!(
            map.enclosing_wrappers(&rel("src/missing.rs"), 10, 20)
                .is_empty()
        );

        // overlapping_arms queries (single arm, multi-arm wide span, standalone prologue arm, missing file).
        assert_eq!(
            map.overlapping_arms(&rel("src/lib.rs"), 165, 175),
            vec![&inner_arm_3]
        );
        assert_eq!(
            map.overlapping_arms(&rel("src/lib.rs"), 150, 210),
            vec![&inner_arm_3, &inner_arm_4]
        );
        assert_eq!(
            map.overlapping_arms(&rel("src/lib.rs"), 70, 80),
            vec![&standalone_prologue_arm]
        );
        assert!(
            map.overlapping_arms(&rel("src/missing.rs"), 10, 20)
                .is_empty()
        );

        // expand_representative_reach expands prologue wrapper siblings and passes through standalone prologue arm.
        let active: BTreeSet<MutantId> = [mid(10), mid(11), mid(12), mid(1), mid(2)]
            .into_iter()
            .collect();
        let reached_prologue_wrapper: BTreeSet<MutantId> = [mid(10)].into_iter().collect();
        assert_eq!(
            map.expand_representative_reach(&reached_prologue_wrapper, &active),
            [mid(10), mid(11)].into_iter().collect()
        );
        let reached_standalone: BTreeSet<MutantId> = [mid(12)].into_iter().collect();
        assert_eq!(
            map.expand_representative_reach(&reached_standalone, &active),
            [mid(12)].into_iter().collect()
        );
    }

    #[test]
    fn fn_value_prologue_context_range_overlap_point_inverted_and_body_outside_prologue() {
        let ctx = FnValuePrologueContext {
            sig_start_byte: 10,
            sig_end_byte: 40,
            body_start_byte: 41,
            body_end_byte: 200,
            prologue_start_byte: 42,
            prologue_end_byte: 120,
            default_fallback_ids: vec![mid(2)],
            result_or_option_default_fallback_ids: vec![mid(2)],
            all_prologue_ids: vec![mid(1), mid(2)],
        };

        assert!(ctx.result_or_option_default_fallback_ids.contains(&mid(2)));
        assert!(!ctx.result_or_option_default_fallback_ids.contains(&mid(1)));

        // Signature overlap: disjoint, adjacent, overlapping, point, inverted.
        assert!(!ctx.overlaps_sig(0, 10));
        assert!(!ctx.overlaps_sig(40, 50));
        assert!(ctx.overlaps_sig(10, 40));
        assert!(ctx.overlaps_sig(35, 45));
        assert!(ctx.overlaps_sig(10, 10));
        assert!(ctx.overlaps_sig(39, 39));
        assert!(!ctx.overlaps_sig(40, 40));
        assert!(!ctx.overlaps_sig(30, 20));

        // Prologue overlap: disjoint, adjacent, overlapping, point, inverted.
        assert!(!ctx.overlaps_prologue(10, 42));
        assert!(!ctx.overlaps_prologue(120, 150));
        assert!(ctx.overlaps_prologue(42, 120));
        assert!(ctx.overlaps_prologue(110, 130));
        assert!(ctx.overlaps_prologue(42, 42));
        assert!(ctx.overlaps_prologue(119, 119));
        assert!(!ctx.overlaps_prologue(120, 120));
        assert!(!ctx.overlaps_prologue(100, 50));

        // Body outside prologue:
        // - outside body -> false
        assert!(!ctx.overlaps_body_outside_prologue(10, 40));
        assert!(!ctx.overlaps_body_outside_prologue(200, 220));
        // - inverted query -> false
        assert!(!ctx.overlaps_body_outside_prologue(150, 130));
        // - contained inside prologue -> false
        assert!(!ctx.overlaps_body_outside_prologue(42, 120));
        assert!(!ctx.overlaps_body_outside_prologue(50, 90));
        assert!(!ctx.overlaps_body_outside_prologue(42, 42));
        assert!(!ctx.overlaps_body_outside_prologue(119, 119));
        // - inside body and outside prologue -> true
        assert!(ctx.overlaps_body_outside_prologue(41, 42));
        assert!(ctx.overlaps_body_outside_prologue(120, 150));
        assert!(ctx.overlaps_body_outside_prologue(120, 120));
        assert!(ctx.overlaps_body_outside_prologue(150, 150));
        // - spans across prologue boundary into user body -> true
        assert!(ctx.overlaps_body_outside_prologue(100, 130));
        assert!(ctx.overlaps_body_outside_prologue(41, 120));

        // Inverted prologue or body fail closed.
        let inverted_prologue = FnValuePrologueContext {
            prologue_start_byte: 120,
            prologue_end_byte: 42,
            ..ctx.clone()
        };
        assert!(!inverted_prologue.overlaps_prologue(50, 60));
        assert!(inverted_prologue.overlaps_body_outside_prologue(50, 60));

        let inverted_body = FnValuePrologueContext {
            body_start_byte: 200,
            body_end_byte: 41,
            ..ctx
        };
        assert!(!inverted_body.overlaps_body_outside_prologue(130, 140));
    }

    #[test]
    fn fn_value_prologue_context_workspace_map_storage_and_overwrite() {
        let mut map = WorkspaceAttributionMap::new();
        let file = rel("src/lib.rs");
        assert!(map.fn_contexts_for(&file).is_empty());

        let ctx = FnValuePrologueContext {
            sig_start_byte: 0,
            sig_end_byte: 20,
            body_start_byte: 21,
            body_end_byte: 80,
            prologue_start_byte: 22,
            prologue_end_byte: 60,
            default_fallback_ids: vec![mid(2)],
            result_or_option_default_fallback_ids: vec![mid(2)],
            all_prologue_ids: vec![mid(1), mid(2)],
        };
        let spans = vec![AttributionSpan {
            start_byte: 22,
            end_byte: 60,
            kind: MutantSpanKind::NodeWrapper(vec![mid(1), mid(2)]),
        }];

        map.insert_with_fn_contexts(file.clone(), spans.clone(), vec![ctx.clone()]);
        assert_eq!(map.spans_for(&file), Some(spans.as_slice()));
        assert_eq!(map.fn_contexts_for(&file), std::slice::from_ref(&ctx));
        assert!(map.is_result_or_option_default_fallback(&file, mid(2)));
        assert!(!map.is_result_or_option_default_fallback(&file, mid(1)));
        assert!(!map.is_result_or_option_default_fallback(&rel("src/other.rs"), mid(2)));

        // Backward-compatible insert clears stale fn_contexts on overwrite.
        map.insert(file.clone(), spans.clone());
        assert_eq!(map.spans_for(&file), Some(spans.as_slice()));
        assert!(map.fn_contexts_for(&file).is_empty());

        // insert_fn_contexts attaches contexts and clears when empty.
        map.insert_fn_contexts(file.clone(), vec![ctx.clone()]);
        assert_eq!(map.fn_contexts_for(&file), std::slice::from_ref(&ctx));
        map.insert_fn_contexts(file.clone(), Vec::new());
        assert!(map.fn_contexts_for(&file).is_empty());

        // insert_with_fn_contexts with empty vec keeps equality with plain insert.
        let mut plain = WorkspaceAttributionMap::new();
        plain.insert(file.clone(), spans.clone());
        map.insert_with_fn_contexts(file.clone(), spans, Vec::new());
        assert_eq!(map, plain);
    }

    #[test]
    fn stripped_const_fn_context_overlap_overwrite_and_default_resplicer() {
        let file = rel("src/lib.rs");
        let key_a = StrippedConstFnKey {
            file: file.clone(),
            orig_const_start: 4,
            orig_const_end: 9,
        };
        let key_b = StrippedConstFnKey {
            file: file.clone(),
            orig_const_start: 50,
            orig_const_end: 55,
        };
        assert!(key_a < key_b);

        let ctx = StrippedConstFnContext {
            key: key_a.clone(),
            package_name: "demo".to_owned(),
            canonical_path: "add".to_owned(),
            fn_name: "add".to_owned(),
            is_associated: false,
            sig_start_byte: 0,
            sig_end_byte: 30,
            mutant_ids: vec![mid(1), mid(2)],
        };

        assert!(ctx.overlaps_sig(0, 30));
        assert!(ctx.overlaps_sig(10, 10));
        assert!(ctx.overlaps_sig(25, 35));
        assert!(!ctx.overlaps_sig(30, 40));
        assert!(!ctx.overlaps_sig(30, 30));
        assert!(!ctx.overlaps_sig(20, 10));

        let mut map = WorkspaceAttributionMap::new();
        assert_eq!(map.stripped_const_fn_count(), 0);
        assert!(map.stripped_const_fns_for(&file).is_empty());
        assert_eq!(map.all_stripped_const_fns().count(), 0);

        let spans = vec![AttributionSpan {
            start_byte: 10,
            end_byte: 25,
            kind: MutantSpanKind::Arm(mid(1)),
        }];
        map.insert(file.clone(), spans.clone());
        map.insert_stripped_const_fns(file.clone(), vec![ctx.clone()]);
        assert_eq!(map.stripped_const_fn_count(), 1);
        assert_eq!(
            map.stripped_const_fns_for(&file),
            std::slice::from_ref(&ctx)
        );
        assert_eq!(map.all_stripped_const_fns().collect::<Vec<_>>(), vec![&ctx]);

        // Overwriting via insert or insert_with_fn_contexts clears stale stripped_const_fns.
        map.insert_with_fn_contexts(file.clone(), spans.clone(), Vec::new());
        assert_eq!(map.stripped_const_fn_count(), 0);
        assert!(map.stripped_const_fns_for(&file).is_empty());

        map.insert_stripped_const_fns(file.clone(), vec![ctx.clone()]);
        assert_eq!(map.stripped_const_fn_count(), 1);
        map.insert(file.clone(), spans.clone());
        assert_eq!(map.stripped_const_fn_count(), 0);

        // insert_stripped_const_fns with empty vec clears entry.
        map.insert_stripped_const_fns(file.clone(), vec![ctx]);
        map.insert_stripped_const_fns(file.clone(), Vec::new());
        assert_eq!(map.stripped_const_fn_count(), 0);

        // Defaulted PruneResplicer::resplice_with_restored_const_fns delegates to resplice_disabled.
        struct DelegatingResplicer(WorkspaceAttributionMap);
        impl PruneResplicer for DelegatingResplicer {
            fn resplice_disabled(
                &mut self,
                disabled_ids: &BTreeSet<MutantId>,
            ) -> Result<RespliceResult, TurtlesError> {
                let active = [mid(1), mid(2)]
                    .into_iter()
                    .filter(|id| !disabled_ids.contains(id))
                    .collect();
                Ok(RespliceResult {
                    updated_files: vec![rel("src/lib.rs")],
                    active_mutant_ids: active,
                    attribution_map: self.0.clone(),
                })
            }
        }

        let mut resplicer = DelegatingResplicer(map);
        let disabled: BTreeSet<MutantId> = [mid(1)].into_iter().collect();
        let restored: BTreeSet<StrippedConstFnKey> = [key_a].into_iter().collect();
        let res = resplicer
            .resplice_with_restored_const_fns(&disabled, &restored)
            .unwrap();
        assert_eq!(res.active_mutant_ids, vec![mid(2)]);
    }

    #[test]
    fn mutated_fn_scopes_and_package_crate_names_resolve_innermost_and_custom_idents() {
        use std::collections::BTreeMap;

        use super::MutatedFnScope;

        let file = rel("src/lib.rs");
        let outer = MutatedFnScope {
            sig_start_byte: 0,
            body_start_byte: 25,
            body_end_byte: 200,
            active_mutant_ids: vec![mid(1), mid(2)],
        };
        let inner = MutatedFnScope {
            sig_start_byte: 40,
            body_start_byte: 60,
            body_end_byte: 120,
            active_mutant_ids: vec![mid(3)],
        };
        let inverted = MutatedFnScope {
            sig_start_byte: 150,
            body_start_byte: 100,
            body_end_byte: 80,
            active_mutant_ids: vec![mid(9)],
        };

        assert_eq!(outer.byte_len(), 200);
        assert_eq!(inner.byte_len(), 80);
        assert_eq!(inverted.byte_len(), 0);
        assert!(outer.overlaps(0, 10));
        assert!(outer.overlaps(199, 200));
        assert!(!outer.overlaps(200, 210));
        assert!(inner.overlaps(80, 90));
        assert!(inner.overlaps(80, 80));
        assert!(!inverted.overlaps(80, 150));

        let mut map = WorkspaceAttributionMap::new();
        assert!(map.mutated_fn_scopes_for(&file).is_empty());
        assert_eq!(
            map.crate_idents_for("demo-proto"),
            BTreeSet::from(["demo_proto".to_owned()])
        );

        map.insert(file.clone(), Vec::new());
        map.insert_mutated_fn_scopes(file.clone(), vec![outer.clone(), inner.clone()]);
        assert_eq!(map.mutated_fn_scopes_for(&file).len(), 2);

        let enclosing = map.enclosing_mutated_fn_scopes(&file, 80, 90);
        assert_eq!(enclosing, vec![&inner, &outer]);
        let outer_only = map.enclosing_mutated_fn_scopes(&file, 150, 160);
        assert_eq!(outer_only, vec![&outer]);
        assert!(map.enclosing_mutated_fn_scopes(&file, 250, 260).is_empty());

        let mut crate_names = BTreeMap::new();
        crate_names.insert(
            "demo-proto".to_owned(),
            BTreeSet::from(["proto_custom".to_owned(), "proto-alias".to_owned()]),
        );
        map.insert_package_crate_names(crate_names);
        assert_eq!(
            map.crate_idents_for("demo-proto"),
            BTreeSet::from([
                "demo_proto".to_owned(),
                "proto_custom".to_owned(),
                "proto_alias".to_owned(),
            ])
        );
        assert_eq!(
            map.crate_idents_for("other-pkg"),
            BTreeSet::from(["other_pkg".to_owned()])
        );

        // insert and insert_with_fn_contexts clear stale mutated_fn_scopes.
        map.insert(file.clone(), Vec::new());
        assert!(map.mutated_fn_scopes_for(&file).is_empty());
        map.insert_mutated_fn_scopes(file.clone(), vec![inner.clone()]);
        assert_eq!(map.mutated_fn_scopes_for(&file).len(), 1);
        map.insert_with_fn_contexts(file.clone(), Vec::new(), Vec::new());
        assert!(map.mutated_fn_scopes_for(&file).is_empty());
        map.insert_mutated_fn_scopes(file.clone(), vec![inner]);
        map.insert_mutated_fn_scopes(file.clone(), Vec::new());
        assert!(map.mutated_fn_scopes_for(&file).is_empty());
        // package_crate_names persists across file updates.
        assert_eq!(
            map.crate_idents_for("demo-proto"),
            BTreeSet::from([
                "demo_proto".to_owned(),
                "proto_custom".to_owned(),
                "proto_alias".to_owned(),
            ])
        );
    }
}
