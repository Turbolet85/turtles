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
        if self.end_byte < self.start_byte || end_byte < start_byte {
            return false;
        }
        let self_empty = self.start_byte == self.end_byte;
        let query_empty = start_byte == end_byte;
        match (self_empty, query_empty) {
            (false, false) => self.start_byte < end_byte && start_byte < self.end_byte,
            (false, true) => start_byte >= self.start_byte && start_byte < self.end_byte,
            (true, false) => self.start_byte >= start_byte && self.start_byte < end_byte,
            (true, true) => self.start_byte == start_byte,
        }
    }

    pub fn byte_len(&self) -> usize {
        self.end_byte.saturating_sub(self.start_byte)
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
}

impl WorkspaceAttributionMap {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn insert(&mut self, file: WorkspaceRelPath, spans: Vec<AttributionSpan>) {
        self.files.insert(file, spans);
    }

    pub fn spans_for(&self, file: &WorkspaceRelPath) -> Option<&[AttributionSpan]> {
        self.files.get(file).map(Vec::as_slice)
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

/// Narrow L1 seam enabling `turtles-exec` to prune and resplice unviable mutants
/// without depending directly on `turtles-rewrite`.
pub trait PruneResplicer {
    fn resplice_disabled(
        &mut self,
        disabled_ids: &BTreeSet<MutantId>,
    ) -> Result<RespliceResult, TurtlesError>;
}

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
mod tests {
    use std::collections::BTreeSet;

    use super::{
        AttributionSpan, FileAttributionMap, MutantSpanKind, PruneResplicer, RespliceResult,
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
}
