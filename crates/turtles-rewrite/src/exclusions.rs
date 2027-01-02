//! Fine-grained skip accounting and deterministic score-series break detection.

use std::collections::BTreeSet;

use turtles_model::{
    Fingerprint, FramedHasher, ScoreSeriesBreak, ScoreSeriesBreakReason, SkipMetricCategory,
    SkipsByCategory,
};

use crate::operators::{OperatorRegistry, operator_pairs_digest};

/// Version of the AST exclusion ruleset contributing to the score-series identity.
pub const SKIP_RULE_VERSION: u32 = 10;

/// Fine-grained per-file or aggregated skip counts keyed by the 16 closed OTel metric labels.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct SkipBreakdown {
    pub const_items: u64,
    pub static_items: u64,
    pub const_fns: u64,
    pub array_len: u64,
    pub pattern: u64,
    pub match_guard: u64,
    pub unsafe_sites: u64,
    pub macro_sites: u64,
    pub non_switchable: u64,
    pub disjoint_bitflag: u64,
    pub inactive_cfg: u64,
    pub fn_signature: u64,
    pub fn_stub_body: u64,
    pub fn_trivial_body: u64,
    pub fn_tuple_cartesian_cap: u64,
    pub non_default_return: u64,
}

impl SkipBreakdown {
    pub fn record(&mut self, category: SkipMetricCategory) {
        self.add_count(category, 1);
    }

    pub fn add_count(&mut self, category: SkipMetricCategory, delta: u64) {
        let slot = match category {
            SkipMetricCategory::Const => &mut self.const_items,
            SkipMetricCategory::Static => &mut self.static_items,
            SkipMetricCategory::ConstFn => &mut self.const_fns,
            SkipMetricCategory::ArrayLen => &mut self.array_len,
            SkipMetricCategory::Pattern => &mut self.pattern,
            SkipMetricCategory::MatchGuard => &mut self.match_guard,
            SkipMetricCategory::Unsafe => &mut self.unsafe_sites,
            SkipMetricCategory::Macro => &mut self.macro_sites,
            SkipMetricCategory::NonSwitchable => &mut self.non_switchable,
            SkipMetricCategory::DisjointBitflag => &mut self.disjoint_bitflag,
            SkipMetricCategory::InactiveCfg => &mut self.inactive_cfg,
            SkipMetricCategory::FnSignature => &mut self.fn_signature,
            SkipMetricCategory::FnStubBody => &mut self.fn_stub_body,
            SkipMetricCategory::FnTrivialBody => &mut self.fn_trivial_body,
            SkipMetricCategory::FnTupleCartesianCap => &mut self.fn_tuple_cartesian_cap,
            SkipMetricCategory::NonDefaultReturn => &mut self.non_default_return,
        };
        *slot = slot.saturating_add(delta);
    }

    pub fn merge(&mut self, other: &Self) {
        self.const_items = self.const_items.saturating_add(other.const_items);
        self.static_items = self.static_items.saturating_add(other.static_items);
        self.const_fns = self.const_fns.saturating_add(other.const_fns);
        self.array_len = self.array_len.saturating_add(other.array_len);
        self.pattern = self.pattern.saturating_add(other.pattern);
        self.match_guard = self.match_guard.saturating_add(other.match_guard);
        self.unsafe_sites = self.unsafe_sites.saturating_add(other.unsafe_sites);
        self.macro_sites = self.macro_sites.saturating_add(other.macro_sites);
        self.non_switchable = self.non_switchable.saturating_add(other.non_switchable);
        self.disjoint_bitflag = self.disjoint_bitflag.saturating_add(other.disjoint_bitflag);
        self.inactive_cfg = self.inactive_cfg.saturating_add(other.inactive_cfg);
        self.fn_signature = self.fn_signature.saturating_add(other.fn_signature);
        self.fn_stub_body = self.fn_stub_body.saturating_add(other.fn_stub_body);
        self.fn_trivial_body = self.fn_trivial_body.saturating_add(other.fn_trivial_body);
        self.fn_tuple_cartesian_cap = self
            .fn_tuple_cartesian_cap
            .saturating_add(other.fn_tuple_cartesian_cap);
        self.non_default_return = self
            .non_default_return
            .saturating_add(other.non_default_return);
    }

    pub const fn get(&self, category: SkipMetricCategory) -> u64 {
        match category {
            SkipMetricCategory::Const => self.const_items,
            SkipMetricCategory::Static => self.static_items,
            SkipMetricCategory::ConstFn => self.const_fns,
            SkipMetricCategory::ArrayLen => self.array_len,
            SkipMetricCategory::Pattern => self.pattern,
            SkipMetricCategory::MatchGuard => self.match_guard,
            SkipMetricCategory::Unsafe => self.unsafe_sites,
            SkipMetricCategory::Macro => self.macro_sites,
            SkipMetricCategory::NonSwitchable => self.non_switchable,
            SkipMetricCategory::DisjointBitflag => self.disjoint_bitflag,
            SkipMetricCategory::InactiveCfg => self.inactive_cfg,
            SkipMetricCategory::FnSignature => self.fn_signature,
            SkipMetricCategory::FnStubBody => self.fn_stub_body,
            SkipMetricCategory::FnTrivialBody => self.fn_trivial_body,
            SkipMetricCategory::FnTupleCartesianCap => self.fn_tuple_cartesian_cap,
            SkipMetricCategory::NonDefaultReturn => self.non_default_return,
        }
    }

    pub const fn total(&self) -> u64 {
        self.const_items
            .saturating_add(self.static_items)
            .saturating_add(self.const_fns)
            .saturating_add(self.array_len)
            .saturating_add(self.pattern)
            .saturating_add(self.match_guard)
            .saturating_add(self.unsafe_sites)
            .saturating_add(self.macro_sites)
            .saturating_add(self.non_switchable)
            .saturating_add(self.disjoint_bitflag)
            .saturating_add(self.inactive_cfg)
            .saturating_add(self.fn_signature)
            .saturating_add(self.fn_stub_body)
            .saturating_add(self.fn_trivial_body)
            .saturating_add(self.fn_tuple_cartesian_cap)
            .saturating_add(self.non_default_return)
    }

    pub const fn is_empty(&self) -> bool {
        self.total() == 0
    }

    pub const fn entries(&self) -> [(SkipMetricCategory, u64); 16] {
        [
            (SkipMetricCategory::Const, self.const_items),
            (SkipMetricCategory::Static, self.static_items),
            (SkipMetricCategory::ConstFn, self.const_fns),
            (SkipMetricCategory::ArrayLen, self.array_len),
            (SkipMetricCategory::Pattern, self.pattern),
            (SkipMetricCategory::MatchGuard, self.match_guard),
            (SkipMetricCategory::Unsafe, self.unsafe_sites),
            (SkipMetricCategory::Macro, self.macro_sites),
            (SkipMetricCategory::NonSwitchable, self.non_switchable),
            (SkipMetricCategory::DisjointBitflag, self.disjoint_bitflag),
            (SkipMetricCategory::InactiveCfg, self.inactive_cfg),
            (SkipMetricCategory::FnSignature, self.fn_signature),
            (SkipMetricCategory::FnStubBody, self.fn_stub_body),
            (SkipMetricCategory::FnTrivialBody, self.fn_trivial_body),
            (
                SkipMetricCategory::FnTupleCartesianCap,
                self.fn_tuple_cartesian_cap,
            ),
            (
                SkipMetricCategory::NonDefaultReturn,
                self.non_default_return,
            ),
        ]
    }

    pub const fn to_skips_by_category(&self) -> SkipsByCategory {
        SkipsByCategory {
            const_context: self
                .const_items
                .saturating_add(self.static_items)
                .saturating_add(self.const_fns),
            array_length: self.array_len,
            pattern: self.pattern,
            match_guard: self.match_guard,
            unsafe_block: self.unsafe_sites,
            macro_invocation: self.macro_sites,
            non_switchable_operator: self.non_switchable,
            disjoint_bitflag: self.disjoint_bitflag,
            inactive_cfg: self.inactive_cfg,
            fn_value_excluded: self
                .fn_signature
                .saturating_add(self.fn_stub_body)
                .saturating_add(self.fn_trivial_body)
                .saturating_add(self.fn_tuple_cartesian_cap),
            non_default_return: self.non_default_return,
        }
    }
}

/// Deterministic descriptor of the rewrite configuration that defines a comparable mutation score series.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScoreSeriesDescriptor {
    schema_version: u32,
    skip_rule_version: u32,
    allow_unsafe: bool,
    operator_pairs: BTreeSet<(String, String)>,
    operator_set_digest: Fingerprint,
    series_id: Fingerprint,
}

impl ScoreSeriesDescriptor {
    pub fn new(
        schema_version: u32,
        skip_rule_version: u32,
        allow_unsafe: bool,
        registry: &OperatorRegistry,
    ) -> Self {
        let operator_set_digest = registry.operator_set_digest();
        let operator_pairs: BTreeSet<(String, String)> = registry
            .ordered_operator_pairs()
            .into_iter()
            .map(|(op, rep)| (op.to_owned(), rep.to_owned()))
            .collect();
        let series_id = compute_series_id(
            schema_version,
            skip_rule_version,
            allow_unsafe,
            &operator_set_digest,
        );
        Self {
            schema_version,
            skip_rule_version,
            allow_unsafe,
            operator_pairs,
            operator_set_digest,
            series_id,
        }
    }

    pub fn from_parts(
        schema_version: u32,
        skip_rule_version: u32,
        allow_unsafe: bool,
        operator_pairs: BTreeSet<(String, String)>,
    ) -> Self {
        let operator_set_digest = operator_pairs_digest(
            operator_pairs
                .iter()
                .map(|(op, rep)| (op.as_str(), rep.as_str())),
        );
        let series_id = compute_series_id(
            schema_version,
            skip_rule_version,
            allow_unsafe,
            &operator_set_digest,
        );
        Self {
            schema_version,
            skip_rule_version,
            allow_unsafe,
            operator_pairs,
            operator_set_digest,
            series_id,
        }
    }

    pub fn series_id(&self) -> &Fingerprint {
        &self.series_id
    }

    pub fn operator_set_digest(&self) -> &Fingerprint {
        &self.operator_set_digest
    }

    pub const fn schema_version(&self) -> u32 {
        self.schema_version
    }

    pub const fn skip_rule_version(&self) -> u32 {
        self.skip_rule_version
    }

    pub const fn allow_unsafe(&self) -> bool {
        self.allow_unsafe
    }

    pub fn operator_pairs(&self) -> &BTreeSet<(String, String)> {
        &self.operator_pairs
    }
}

fn compute_series_id(
    schema_version: u32,
    skip_rule_version: u32,
    allow_unsafe: bool,
    operator_set_digest: &Fingerprint,
) -> Fingerprint {
    let mut hasher = FramedHasher::new("turtles.score_series.v1");
    hasher
        .update_u32(schema_version)
        .update_u32(skip_rule_version)
        .update_u32(u32::from(allow_unsafe))
        .update_str(operator_set_digest.as_str());
    hasher.finalize_fingerprint()
}

/// Compares a prior and current `ScoreSeriesDescriptor` and returns a validated
/// `ScoreSeriesBreak` when any comparability-breaking dimension changed.
pub fn detect_score_series_breaks(
    previous: &ScoreSeriesDescriptor,
    current: &ScoreSeriesDescriptor,
) -> Option<ScoreSeriesBreak> {
    let mut reasons = Vec::new();

    if current
        .operator_pairs
        .difference(&previous.operator_pairs)
        .next()
        .is_some()
    {
        reasons.push(ScoreSeriesBreakReason::OperatorAdded);
    }
    if previous
        .operator_pairs
        .difference(&current.operator_pairs)
        .next()
        .is_some()
    {
        reasons.push(ScoreSeriesBreakReason::OperatorRemoved);
    }
    if previous.skip_rule_version != current.skip_rule_version
        || previous.allow_unsafe != current.allow_unsafe
    {
        reasons.push(ScoreSeriesBreakReason::SkipRuleChanged);
    }
    if previous.schema_version != current.schema_version {
        reasons.push(ScoreSeriesBreakReason::SchemaVersionChanged);
    }

    if reasons.is_empty() {
        return None;
    }

    Some(ScoreSeriesBreak {
        previous_series_id: previous.series_id.clone(),
        current_series_id: current.series_id.clone(),
        reasons,
    })
}

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
mod tests {
    use std::collections::BTreeSet;

    use rstest::rstest;
    use turtles_model::{
        REPORT_SCHEMA_VERSION, ScoreSeriesBreakReason, SkipCategory, SkipMetricCategory,
    };

    use super::{
        SKIP_RULE_VERSION, ScoreSeriesDescriptor, SkipBreakdown, detect_score_series_breaks,
    };
    use crate::operators::{OperatorKind, OperatorRegistry, OperatorReplacement};

    #[rstest]
    #[case::const_item(SkipMetricCategory::Const, SkipCategory::ConstContext)]
    #[case::static_item(SkipMetricCategory::Static, SkipCategory::ConstContext)]
    #[case::const_fn(SkipMetricCategory::ConstFn, SkipCategory::ConstContext)]
    #[case::array_len(SkipMetricCategory::ArrayLen, SkipCategory::ArrayLength)]
    #[case::pattern(SkipMetricCategory::Pattern, SkipCategory::Pattern)]
    #[case::match_guard(SkipMetricCategory::MatchGuard, SkipCategory::MatchGuard)]
    #[case::unsafe_site(SkipMetricCategory::Unsafe, SkipCategory::UnsafeBlock)]
    #[case::macro_site(SkipMetricCategory::Macro, SkipCategory::MacroInvocation)]
    #[case::non_switchable(SkipMetricCategory::NonSwitchable, SkipCategory::NonSwitchableOperator)]
    #[case::disjoint_bitflag(SkipMetricCategory::DisjointBitflag, SkipCategory::DisjointBitflag)]
    #[case::inactive_cfg(SkipMetricCategory::InactiveCfg, SkipCategory::InactiveCfg)]
    #[case::fn_signature(SkipMetricCategory::FnSignature, SkipCategory::FnValueExcluded)]
    #[case::fn_stub_body(SkipMetricCategory::FnStubBody, SkipCategory::FnValueExcluded)]
    #[case::fn_trivial_body(SkipMetricCategory::FnTrivialBody, SkipCategory::FnValueExcluded)]
    #[case::fn_tuple_cartesian_cap(
        SkipMetricCategory::FnTupleCartesianCap,
        SkipCategory::FnValueExcluded
    )]
    #[case::non_default_return(
        SkipMetricCategory::NonDefaultReturn,
        SkipCategory::NonDefaultReturn
    )]
    fn skip_breakdown_maps_every_metric_label_losslessly_to_skip_category(
        #[case] metric_cat: SkipMetricCategory,
        #[case] report_cat: SkipCategory,
    ) {
        let mut breakdown = SkipBreakdown::default();
        assert!(breakdown.is_empty());

        breakdown.record(metric_cat);
        breakdown.add_count(metric_cat, 2);

        assert!(!breakdown.is_empty());
        assert_eq!(breakdown.get(metric_cat), 3);
        assert_eq!(breakdown.total(), 3);

        let skips = breakdown.to_skips_by_category();
        assert_eq!(skips.get(report_cat), 3);
        assert_eq!(skips.total(), breakdown.total());
        assert_eq!(metric_cat.to_skip_category(), report_cat);
    }

    #[test]
    fn skip_breakdown_merge_is_a_homomorphism_into_skips_by_category() {
        let mut left = SkipBreakdown::default();
        left.add_count(SkipMetricCategory::Const, 2);
        left.add_count(SkipMetricCategory::Static, 1);
        left.add_count(SkipMetricCategory::Pattern, 3);
        left.add_count(SkipMetricCategory::Unsafe, 4);

        let mut right = SkipBreakdown::default();
        right.add_count(SkipMetricCategory::ConstFn, 5);
        right.add_count(SkipMetricCategory::ArrayLen, 2);
        right.add_count(SkipMetricCategory::MatchGuard, 1);
        right.add_count(SkipMetricCategory::Macro, 6);
        right.add_count(SkipMetricCategory::NonSwitchable, 7);
        right.add_count(SkipMetricCategory::DisjointBitflag, 3);
        right.add_count(SkipMetricCategory::InactiveCfg, 2);
        right.add_count(SkipMetricCategory::FnSignature, 1);
        right.add_count(SkipMetricCategory::FnStubBody, 2);
        right.add_count(SkipMetricCategory::FnTrivialBody, 3);

        let mut expected_skips = left.to_skips_by_category();
        expected_skips.merge(&right.to_skips_by_category());

        let mut merged = left;
        merged.merge(&right);
        assert_eq!(merged.to_skips_by_category(), expected_skips);
        assert_eq!(merged.total(), expected_skips.total());
        assert_eq!(merged.total(), 42);
        assert_eq!(expected_skips.fn_value_excluded, 6);
        assert_eq!(
            merged
                .entries()
                .iter()
                .map(|(_, count)| *count)
                .sum::<u64>(),
            merged.total()
        );
    }

    #[test]
    fn score_series_descriptor_new_and_from_parts_produce_byte_identical_series_id() {
        let registry = OperatorRegistry::default_v1();
        let from_registry =
            ScoreSeriesDescriptor::new(REPORT_SCHEMA_VERSION, SKIP_RULE_VERSION, false, &registry);
        let pairs: BTreeSet<(String, String)> = registry
            .ordered_operator_pairs()
            .into_iter()
            .map(|(op, rep)| (op.to_owned(), rep.to_owned()))
            .collect();
        let from_parts = ScoreSeriesDescriptor::from_parts(
            REPORT_SCHEMA_VERSION,
            SKIP_RULE_VERSION,
            false,
            pairs,
        );

        assert_eq!(
            from_registry.operator_set_digest(),
            from_parts.operator_set_digest()
        );
        assert_eq!(from_registry.series_id(), from_parts.series_id());
        assert_eq!(from_registry.schema_version(), REPORT_SCHEMA_VERSION);
        assert_eq!(from_registry.skip_rule_version(), SKIP_RULE_VERSION);
        assert!(!from_registry.allow_unsafe());
        assert_eq!(from_registry.operator_pairs(), from_parts.operator_pairs());
        assert!(!from_registry.operator_pairs().is_empty());
        assert_eq!(from_registry, from_parts);
        assert_eq!(
            detect_score_series_breaks(&from_registry, &from_parts),
            None
        );
    }

    #[rstest]
    #[case::operator_added(
        REPORT_SCHEMA_VERSION,
        SKIP_RULE_VERSION,
        false,
        OperatorRegistry::default_v1().with_replacements(
            OperatorKind::Eq,
            vec![OperatorReplacement::op("!="), OperatorReplacement::op("<")],
        ),
        vec![ScoreSeriesBreakReason::OperatorAdded],
    )]
    #[case::operator_removed(
        REPORT_SCHEMA_VERSION,
        SKIP_RULE_VERSION,
        false,
        OperatorRegistry::default_v1().with_replacements(OperatorKind::BoolTrue, vec![]),
        vec![ScoreSeriesBreakReason::OperatorRemoved],
    )]
    #[case::skip_rule_version_changed(
        REPORT_SCHEMA_VERSION,
        SKIP_RULE_VERSION + 1,
        false,
        OperatorRegistry::default_v1(),
        vec![ScoreSeriesBreakReason::SkipRuleChanged],
    )]
    #[case::allow_unsafe_changed(
        REPORT_SCHEMA_VERSION,
        SKIP_RULE_VERSION,
        true,
        OperatorRegistry::default_v1(),
        vec![ScoreSeriesBreakReason::SkipRuleChanged],
    )]
    #[case::schema_version_changed(
        REPORT_SCHEMA_VERSION + 1,
        SKIP_RULE_VERSION,
        false,
        OperatorRegistry::default_v1(),
        vec![ScoreSeriesBreakReason::SchemaVersionChanged],
    )]
    #[case::all_four_reasons_combined(
        REPORT_SCHEMA_VERSION + 1,
        SKIP_RULE_VERSION + 1,
        true,
        OperatorRegistry::default_v1()
            .with_replacements(OperatorKind::BoolTrue, vec![])
            .with_replacements(
                OperatorKind::Eq,
                vec![OperatorReplacement::op("!="), OperatorReplacement::op("<")],
            ),
        vec![
            ScoreSeriesBreakReason::OperatorAdded,
            ScoreSeriesBreakReason::OperatorRemoved,
            ScoreSeriesBreakReason::SkipRuleChanged,
            ScoreSeriesBreakReason::SchemaVersionChanged,
        ],
    )]
    fn detect_score_series_breaks_classifies_single_and_combined_transitions(
        #[case] next_schema: u32,
        #[case] next_skip_rule: u32,
        #[case] next_allow_unsafe: bool,
        #[case] next_registry: OperatorRegistry,
        #[case] expected_reasons: Vec<ScoreSeriesBreakReason>,
    ) {
        let base_registry = OperatorRegistry::default_v1();
        let previous = ScoreSeriesDescriptor::new(
            REPORT_SCHEMA_VERSION,
            SKIP_RULE_VERSION,
            false,
            &base_registry,
        );
        let current = ScoreSeriesDescriptor::new(
            next_schema,
            next_skip_rule,
            next_allow_unsafe,
            &next_registry,
        );

        let detected =
            detect_score_series_breaks(&previous, &current).expect("expected score-series break");
        assert_eq!(detected.previous_series_id, *previous.series_id());
        assert_eq!(detected.current_series_id, *current.series_id());
        assert_eq!(detected.reasons, expected_reasons);
        detected
            .validate()
            .expect("detected break must satisfy model validation invariants");
    }

    #[test]
    fn operator_family_filtered_registry_updates_score_series_descriptor_including_empty_pairs() {
        use turtles_model::{OperatorFamily, SCORE_SERIES_SCHEMA_VERSION, ScoreSeriesSnapshot};

        let full = ScoreSeriesDescriptor::new(
            REPORT_SCHEMA_VERSION,
            SKIP_RULE_VERSION,
            false,
            &OperatorRegistry::default_v1(),
        );
        let arith_only = ScoreSeriesDescriptor::new(
            REPORT_SCHEMA_VERSION,
            SKIP_RULE_VERSION,
            false,
            &OperatorRegistry::default_v1()
                .with_enabled_families([OperatorFamily::Arithmetic].into_iter().collect()),
        );
        let fn_value_only = ScoreSeriesDescriptor::new(
            REPORT_SCHEMA_VERSION,
            SKIP_RULE_VERSION,
            false,
            &OperatorRegistry::default_v1()
                .with_enabled_families([OperatorFamily::FnValue].into_iter().collect()),
        );
        assert!(!fn_value_only.operator_pairs().is_empty());

        let match_arm_only = ScoreSeriesDescriptor::new(
            REPORT_SCHEMA_VERSION,
            SKIP_RULE_VERSION,
            false,
            &OperatorRegistry::default_v1()
                .with_enabled_families([OperatorFamily::MatchArm].into_iter().collect()),
        );
        assert!(!match_arm_only.operator_pairs().is_empty());

        let match_guard_only = ScoreSeriesDescriptor::new(
            REPORT_SCHEMA_VERSION,
            SKIP_RULE_VERSION,
            false,
            &OperatorRegistry::default_v1()
                .with_enabled_families([OperatorFamily::MatchArmGuard].into_iter().collect()),
        );
        assert!(!match_guard_only.operator_pairs().is_empty());
        assert_ne!(
            match_arm_only.operator_set_digest(),
            match_guard_only.operator_set_digest()
        );

        for family in OperatorFamily::ALL {
            let single = ScoreSeriesDescriptor::new(
                REPORT_SCHEMA_VERSION,
                SKIP_RULE_VERSION,
                false,
                &OperatorRegistry::default_v1()
                    .with_enabled_families([family].into_iter().collect()),
            );
            assert!(
                !single.operator_pairs().is_empty(),
                "family {family:?} must produce non-empty canonical operator pairs"
            );
            let brk_single =
                detect_score_series_breaks(&full, &single).expect("break on single-family subset");
            assert_eq!(
                brk_single.reasons,
                vec![ScoreSeriesBreakReason::OperatorRemoved]
            );
        }

        let empty_desc = ScoreSeriesDescriptor::new(
            REPORT_SCHEMA_VERSION,
            SKIP_RULE_VERSION,
            false,
            &OperatorRegistry::empty(),
        );

        assert!(empty_desc.operator_pairs().is_empty());
        let snapshot = ScoreSeriesSnapshot {
            schema_version: SCORE_SERIES_SCHEMA_VERSION,
            report_schema_version: empty_desc.schema_version(),
            skip_rule_version: empty_desc.skip_rule_version(),
            allow_unsafe: empty_desc.allow_unsafe(),
            operator_pairs: empty_desc.operator_pairs().clone(),
            series_id: empty_desc.series_id().clone(),
        };
        snapshot.validate().unwrap();

        let brk = detect_score_series_breaks(&full, &arith_only).expect("break on subset");
        assert_eq!(brk.reasons, vec![ScoreSeriesBreakReason::OperatorRemoved]);
        let brk_fn_value =
            detect_score_series_breaks(&full, &fn_value_only).expect("break on fn_value subset");
        assert_eq!(
            brk_fn_value.reasons,
            vec![ScoreSeriesBreakReason::OperatorRemoved]
        );
        let brk_match_arm =
            detect_score_series_breaks(&full, &match_arm_only).expect("break on match_arm subset");
        assert_eq!(
            brk_match_arm.reasons,
            vec![ScoreSeriesBreakReason::OperatorRemoved]
        );
        let brk_match_guard = detect_score_series_breaks(&full, &match_guard_only)
            .expect("break on match_guard subset");
        assert_eq!(
            brk_match_guard.reasons,
            vec![ScoreSeriesBreakReason::OperatorRemoved]
        );
        let brk_empty =
            detect_score_series_breaks(&full, &empty_desc).expect("break on empty pairs");
        assert_eq!(
            brk_empty.reasons,
            vec![ScoreSeriesBreakReason::OperatorRemoved]
        );
    }

    #[test]
    fn v5_skip_rule_version_tuple_cap_folding_and_upgrade_score_series_break() {
        assert_eq!(SKIP_RULE_VERSION, 10);

        let mut left = SkipBreakdown::default();
        left.record(SkipMetricCategory::FnTupleCartesianCap);
        let mut right = SkipBreakdown::default();
        right.add_count(SkipMetricCategory::FnTupleCartesianCap, 4);
        right.add_count(SkipMetricCategory::FnSignature, 2);
        right.add_count(SkipMetricCategory::NonDefaultReturn, 3);

        left.merge(&right);
        assert_eq!(left.get(SkipMetricCategory::FnTupleCartesianCap), 5);
        assert_eq!(left.get(SkipMetricCategory::NonDefaultReturn), 3);
        assert_eq!(left.fn_tuple_cartesian_cap, 5);
        assert_eq!(left.non_default_return, 3);
        assert_eq!(left.total(), 10);
        assert_eq!(left.entries().len(), 16);
        assert_eq!(
            left.entries()
                .iter()
                .find(|(cat, _)| *cat == SkipMetricCategory::FnTupleCartesianCap)
                .map(|(_, count)| *count),
            Some(5)
        );
        let folded = left.to_skips_by_category();
        assert_eq!(folded.fn_value_excluded, 7);
        assert_eq!(folded.non_default_return, 3);
        assert_eq!(folded.total(), 10);

        let registry = OperatorRegistry::default_v1();
        let prev_041 = ScoreSeriesDescriptor::new(3, 7, false, &registry);
        let curr_055 =
            ScoreSeriesDescriptor::new(REPORT_SCHEMA_VERSION, SKIP_RULE_VERSION, false, &registry);
        let detected =
            detect_score_series_breaks(&prev_041, &curr_055).expect("0.4.1 -> 0.5.5 break");
        assert_eq!(
            detected.reasons,
            vec![
                ScoreSeriesBreakReason::SkipRuleChanged,
                ScoreSeriesBreakReason::SchemaVersionChanged,
            ]
        );
        detected.validate().unwrap();

        let prev_053 = ScoreSeriesDescriptor::new(REPORT_SCHEMA_VERSION, 9, false, &registry);
        let break_055 =
            detect_score_series_breaks(&prev_053, &curr_055).expect("0.5.3 -> 0.5.5 break");
        assert_eq!(
            break_055.reasons,
            vec![ScoreSeriesBreakReason::SkipRuleChanged]
        );
        assert_eq!(curr_055.schema_version(), 4);
        break_055.validate().unwrap();
    }
}
