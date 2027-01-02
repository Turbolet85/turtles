use std::collections::{BTreeMap, BTreeSet};
use std::io::Read;

use serde::{Deserialize, Serialize};

use crate::config::{
    MAX_CARGO_FEATURES, MAX_EQUIVALENT_REASON_BYTES, MAX_OPERATOR_FAMILIES, MAX_TEST_PACKAGES,
    resolve_active_operator_families, validate_extra_sibling_asset_path, validate_feature_name,
    validate_test_package_name, validate_test_target_name,
};
use crate::enums::{
    ExecutionMode, ExitCode, GateStatus, OperatorFamily, PreviewExclusionReason,
    ScoreSeriesBreakReason, SkipCategory, Verdict,
};
use crate::error::{SchemaError, TurtlesError};
use crate::hash::FramedHasher;
use crate::ids::{
    CacheKey, CanonicalTestKey, Fingerprint, MutantId, Rfc3339Utc, ScoreThreshold, ShardSpec,
};
use crate::limits::{
    MAX_CACHE_SHARD_BYTES, MAX_ENCLOSING_ITEM_PATH_BYTES, MAX_EXTRA_SIBLING_ASSETS,
    MAX_NDJSON_LINE_BYTES, MAX_OUTCOMES_JSONL_BYTES, MAX_PREVIEW_JSON_BYTES, MAX_REPORT_JSON_BYTES,
    MAX_SOURCE_SNIPPET_BYTES, MAX_TEST_TARGETS, read_bounded,
};
use crate::path::WorkspaceRelPath;
use crate::patterns::{
    ExcludeFilePattern, ExcludeRegexPattern, IncludeRegexPattern, MAX_EXCLUDE_PATTERNS,
    TestFilterPattern,
};

pub const REPORT_SCHEMA_VERSION: u32 = 4;
pub const OUTCOME_SCHEMA_VERSION: u32 = 4;
pub const CACHE_ENTRY_SCHEMA_VERSION: u32 = 1;
pub const SCORE_SERIES_SCHEMA_VERSION: u32 = 1;
pub const DEFAULT_SCORE_FORMULA: &str = "caught / viable";
pub const TIMEOUT_AS_CAUGHT_SCORE_FORMULA: &str = "(caught + timeout) / viable";

pub const fn score_formula_for_policy(timeout_as_caught: bool) -> &'static str {
    if timeout_as_caught {
        TIMEOUT_AS_CAUGHT_SCORE_FORMULA
    } else {
        DEFAULT_SCORE_FORMULA
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct BaselineSummary {
    pub ready: bool,
    pub passed: bool,
    pub tests_total: u64,
    pub failed_tests: Vec<CanonicalTestKey>,
    pub excluded_flaky_tests: Vec<CanonicalTestKey>,
    pub duration_ms: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TestBaselineTiming {
    pub test_key: CanonicalTestKey,
    pub baseline_duration_ms: u64,
    pub timeout_limit_ms: u64,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ReachGraph {
    test_to_mutants: BTreeMap<CanonicalTestKey, BTreeSet<MutantId>>,
    mutant_to_tests: BTreeMap<MutantId, Vec<CanonicalTestKey>>,
}

impl ReachGraph {
    pub fn from_active_and_hits(
        active_mutant_ids: &[MutantId],
        test_to_mutants: BTreeMap<CanonicalTestKey, BTreeSet<MutantId>>,
    ) -> Self {
        let active_set: BTreeSet<MutantId> = active_mutant_ids.iter().copied().collect();
        let mut mutant_to_tests: BTreeMap<MutantId, Vec<CanonicalTestKey>> = active_set
            .iter()
            .copied()
            .map(|id| (id, Vec::new()))
            .collect();
        let mut filtered_test_to_mutants = BTreeMap::new();

        for (test_key, mutants) in test_to_mutants {
            let filtered: BTreeSet<MutantId> = mutants
                .into_iter()
                .filter(|id| active_set.contains(id))
                .collect();
            for &mutant_id in &filtered {
                if let Some(tests) = mutant_to_tests.get_mut(&mutant_id) {
                    tests.push(test_key.clone());
                }
            }
            filtered_test_to_mutants.insert(test_key, filtered);
        }

        Self {
            test_to_mutants: filtered_test_to_mutants,
            mutant_to_tests,
        }
    }

    pub fn active_tests(&self) -> Vec<CanonicalTestKey> {
        self.test_to_mutants.keys().cloned().collect()
    }

    pub fn tests_for_mutant(&self, mutant_id: MutantId) -> &[CanonicalTestKey] {
        self.mutant_to_tests
            .get(&mutant_id)
            .map(Vec::as_slice)
            .unwrap_or(&[])
    }

    pub fn mutants_for_test(&self, test_key: &CanonicalTestKey) -> Option<&BTreeSet<MutantId>> {
        self.test_to_mutants.get(test_key)
    }

    pub fn zero_reach_mutants(&self) -> Vec<MutantId> {
        self.mutant_to_tests
            .iter()
            .filter_map(|(&id, tests)| tests.is_empty().then_some(id))
            .collect()
    }

    pub fn mutant_count(&self) -> usize {
        self.mutant_to_tests.len()
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BaselineVerificationOutcome {
    pub summary: BaselineSummary,
    pub active_tests: Vec<CanonicalTestKey>,
    pub timings: BTreeMap<CanonicalTestKey, TestBaselineTiming>,
    pub reach_graph: ReachGraph,
}

fn default_weak_mutation_enabled() -> bool {
    true
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct RunScope {
    pub mode: ExecutionMode,
    pub shard: Option<ShardSpec>,
    #[serde(default)]
    pub shard_viable_total: Option<u64>,
    #[serde(default)]
    pub shard_set_digest: Option<Fingerprint>,
    pub packages: Vec<String>,
    #[serde(default)]
    pub test_packages: Vec<String>,
    #[serde(default)]
    pub test_workspace: bool,
    #[serde(default)]
    pub features: Vec<String>,
    #[serde(default)]
    pub all_features: bool,
    #[serde(default)]
    pub no_default_features: bool,
    #[serde(default)]
    pub files: Vec<WorkspaceRelPath>,
    #[serde(default)]
    pub exclude_files: Vec<ExcludeFilePattern>,
    #[serde(default)]
    pub include_re: Vec<IncludeRegexPattern>,
    #[serde(default)]
    pub exclude_re: Vec<ExcludeRegexPattern>,
    #[serde(default)]
    pub test_filters: Vec<TestFilterPattern>,
    #[serde(default)]
    pub exclude_tests: Vec<TestFilterPattern>,
    #[serde(default)]
    pub operators: Vec<OperatorFamily>,
    #[serde(default)]
    pub exclude_operators: Vec<OperatorFamily>,
    pub diff_scoped: bool,
    #[serde(default)]
    pub test_targets: Vec<String>,
    #[serde(default)]
    pub test_lib: bool,
    #[serde(default = "default_weak_mutation_enabled")]
    pub weak_mutation_enabled: bool,
    #[serde(default)]
    pub min_score: Option<ScoreThreshold>,
    #[serde(default)]
    pub timeout_as_caught: bool,
    #[serde(default)]
    pub manifest_path: Option<WorkspaceRelPath>,
    #[serde(default)]
    pub extra_sibling_assets: Vec<String>,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct VerdictSummary {
    pub caught: u64,
    pub missed: u64,
    pub no_coverage: u64,
    pub timeout: u64,
    pub unviable: u64,
    pub equivalent: u64,
    pub declined: u64,
}

impl VerdictSummary {
    pub fn record(&mut self, verdict: Verdict) {
        match verdict {
            Verdict::Caught => self.caught += 1,
            Verdict::Missed => self.missed += 1,
            Verdict::NoCoverage => self.no_coverage += 1,
            Verdict::Timeout => self.timeout += 1,
            Verdict::Unviable => self.unviable += 1,
            Verdict::Equivalent => self.equivalent += 1,
            Verdict::Declined => self.declined += 1,
        }
    }

    pub const fn total(&self) -> u64 {
        self.caught
            + self.missed
            + self.no_coverage
            + self.timeout
            + self.unviable
            + self.equivalent
            + self.declined
    }

    pub const fn scorable_total(&self) -> u64 {
        self.caught + self.missed + self.no_coverage + self.timeout
    }

    pub const fn tested_total(&self) -> u64 {
        self.caught + self.missed
    }

    pub fn mutation_score(&self) -> Option<f64> {
        let scorable = self.scorable_total();
        if scorable == 0 {
            None
        } else {
            Some((self.caught as f64 * 100.0) / scorable as f64)
        }
    }

    pub fn killed_including_timeout_score(&self) -> Option<f64> {
        let scorable = self.scorable_total();
        if scorable == 0 {
            None
        } else {
            Some((self.caught.saturating_add(self.timeout) as f64 * 100.0) / scorable as f64)
        }
    }

    pub fn effective_mutation_score(&self, timeout_as_caught: bool) -> Option<f64> {
        if timeout_as_caught {
            self.killed_including_timeout_score()
        } else {
            self.mutation_score()
        }
    }

    pub fn caught_over_tested_score(&self) -> Option<f64> {
        let tested = self.tested_total();
        if tested == 0 {
            None
        } else {
            Some((self.caught as f64 * 100.0) / tested as f64)
        }
    }
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct SkipsByCategory {
    pub const_context: u64,
    pub array_length: u64,
    pub pattern: u64,
    pub match_guard: u64,
    pub unsafe_block: u64,
    pub macro_invocation: u64,
    pub non_switchable_operator: u64,
    #[serde(default)]
    pub disjoint_bitflag: u64,
    #[serde(default)]
    pub inactive_cfg: u64,
    #[serde(default)]
    pub fn_value_excluded: u64,
    #[serde(default)]
    pub non_default_return: u64,
}

impl SkipsByCategory {
    pub fn increment(&mut self, category: SkipCategory) {
        self.add_count(category, 1);
    }

    pub fn add_count(&mut self, category: SkipCategory, delta: u64) {
        let slot = match category {
            SkipCategory::ConstContext => &mut self.const_context,
            SkipCategory::ArrayLength => &mut self.array_length,
            SkipCategory::Pattern => &mut self.pattern,
            SkipCategory::MatchGuard => &mut self.match_guard,
            SkipCategory::UnsafeBlock => &mut self.unsafe_block,
            SkipCategory::MacroInvocation => &mut self.macro_invocation,
            SkipCategory::NonSwitchableOperator => &mut self.non_switchable_operator,
            SkipCategory::DisjointBitflag => &mut self.disjoint_bitflag,
            SkipCategory::InactiveCfg => &mut self.inactive_cfg,
            SkipCategory::FnValueExcluded => &mut self.fn_value_excluded,
            SkipCategory::NonDefaultReturn => &mut self.non_default_return,
        };
        *slot = slot.saturating_add(delta);
    }

    pub fn merge(&mut self, other: &Self) {
        self.const_context = self.const_context.saturating_add(other.const_context);
        self.array_length = self.array_length.saturating_add(other.array_length);
        self.pattern = self.pattern.saturating_add(other.pattern);
        self.match_guard = self.match_guard.saturating_add(other.match_guard);
        self.unsafe_block = self.unsafe_block.saturating_add(other.unsafe_block);
        self.macro_invocation = self.macro_invocation.saturating_add(other.macro_invocation);
        self.non_switchable_operator = self
            .non_switchable_operator
            .saturating_add(other.non_switchable_operator);
        self.disjoint_bitflag = self.disjoint_bitflag.saturating_add(other.disjoint_bitflag);
        self.inactive_cfg = self.inactive_cfg.saturating_add(other.inactive_cfg);
        self.fn_value_excluded = self
            .fn_value_excluded
            .saturating_add(other.fn_value_excluded);
        self.non_default_return = self
            .non_default_return
            .saturating_add(other.non_default_return);
    }

    pub const fn get(&self, category: SkipCategory) -> u64 {
        match category {
            SkipCategory::ConstContext => self.const_context,
            SkipCategory::ArrayLength => self.array_length,
            SkipCategory::Pattern => self.pattern,
            SkipCategory::MatchGuard => self.match_guard,
            SkipCategory::UnsafeBlock => self.unsafe_block,
            SkipCategory::MacroInvocation => self.macro_invocation,
            SkipCategory::NonSwitchableOperator => self.non_switchable_operator,
            SkipCategory::DisjointBitflag => self.disjoint_bitflag,
            SkipCategory::InactiveCfg => self.inactive_cfg,
            SkipCategory::FnValueExcluded => self.fn_value_excluded,
            SkipCategory::NonDefaultReturn => self.non_default_return,
        }
    }

    pub const fn total(&self) -> u64 {
        self.const_context
            .saturating_add(self.array_length)
            .saturating_add(self.pattern)
            .saturating_add(self.match_guard)
            .saturating_add(self.unsafe_block)
            .saturating_add(self.macro_invocation)
            .saturating_add(self.non_switchable_operator)
            .saturating_add(self.disjoint_bitflag)
            .saturating_add(self.inactive_cfg)
            .saturating_add(self.fn_value_excluded)
            .saturating_add(self.non_default_return)
    }

    pub const fn is_empty(&self) -> bool {
        self.total() == 0
    }
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct ExcludedTargetsSummary {
    pub proc_macro: u64,
    pub custom_build: u64,
    pub test: u64,
    pub example: u64,
    pub bench: u64,
    pub inline_test_items: u64,
}

impl ExcludedTargetsSummary {
    pub fn merge(&mut self, other: &Self) {
        self.proc_macro = self.proc_macro.saturating_add(other.proc_macro);
        self.custom_build = self.custom_build.saturating_add(other.custom_build);
        self.test = self.test.saturating_add(other.test);
        self.example = self.example.saturating_add(other.example);
        self.bench = self.bench.saturating_add(other.bench);
        self.inline_test_items = self
            .inline_test_items
            .saturating_add(other.inline_test_items);
    }

    pub const fn total_targets(&self) -> u64 {
        self.proc_macro
            .saturating_add(self.custom_build)
            .saturating_add(self.test)
            .saturating_add(self.example)
            .saturating_add(self.bench)
    }

    pub const fn total(&self) -> u64 {
        self.total_targets().saturating_add(self.inline_test_items)
    }

    pub const fn is_empty(&self) -> bool {
        self.total() == 0
    }
}

const fn is_zero_u64(v: &u64) -> bool {
    *v == 0
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct UserExclusionSummary {
    pub files_excluded: u64,
    pub file_sites_excluded: u64,
    #[serde(default, skip_serializing_if = "is_zero_u64")]
    pub include_re_sites_excluded: u64,
    pub regex_sites_excluded: u64,
}

impl UserExclusionSummary {
    pub const fn total_sites(&self) -> u64 {
        self.file_sites_excluded
            .saturating_add(self.include_re_sites_excluded)
            .saturating_add(self.regex_sites_excluded)
    }

    pub const fn is_empty(&self) -> bool {
        self.files_excluded == 0 && self.total_sites() == 0
    }

    pub fn merge(&mut self, other: &Self) {
        self.files_excluded = self.files_excluded.saturating_add(other.files_excluded);
        self.file_sites_excluded = self
            .file_sites_excluded
            .saturating_add(other.file_sites_excluded);
        self.include_re_sites_excluded = self
            .include_re_sites_excluded
            .saturating_add(other.include_re_sites_excluded);
        self.regex_sites_excluded = self
            .regex_sites_excluded
            .saturating_add(other.regex_sites_excluded);
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct ScoreSeriesBreak {
    pub previous_series_id: Fingerprint,
    pub current_series_id: Fingerprint,
    pub reasons: Vec<ScoreSeriesBreakReason>,
}

impl ScoreSeriesBreak {
    pub fn validate(&self) -> Result<(), SchemaError> {
        if self.reasons.is_empty() {
            return Err(SchemaError::InvariantViolation {
                detail: "score_series_break.reasons must not be empty".to_owned(),
            });
        }
        if self.reasons.windows(2).any(|pair| pair[0] >= pair[1]) {
            return Err(SchemaError::InvariantViolation {
                detail: "score_series_break.reasons must be strictly sorted and unique".to_owned(),
            });
        }
        if self.previous_series_id == self.current_series_id {
            return Err(SchemaError::InvariantViolation {
                detail: "score_series_break previous_series_id and current_series_id must differ"
                    .to_owned(),
            });
        }
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct ScoreSeriesSnapshot {
    pub schema_version: u32,
    pub report_schema_version: u32,
    pub skip_rule_version: u32,
    pub allow_unsafe: bool,
    pub operator_pairs: BTreeSet<(String, String)>,
    pub series_id: Fingerprint,
}

impl ScoreSeriesSnapshot {
    pub fn validate(&self) -> Result<(), SchemaError> {
        if self.schema_version != SCORE_SERIES_SCHEMA_VERSION {
            return Err(SchemaError::UnsupportedSchemaVersion {
                artifact: "score-series.json",
                found: self.schema_version,
                expected: SCORE_SERIES_SCHEMA_VERSION,
            });
        }
        if self.report_schema_version == 0 {
            return Err(SchemaError::InvariantViolation {
                detail: "score_series_snapshot.report_schema_version must be >= 1".to_owned(),
            });
        }
        if self.skip_rule_version == 0 {
            return Err(SchemaError::InvariantViolation {
                detail: "score_series_snapshot.skip_rule_version must be >= 1".to_owned(),
            });
        }
        if self
            .operator_pairs
            .iter()
            .any(|(op, rep)| op.is_empty() || rep.is_empty())
        {
            return Err(SchemaError::InvariantViolation {
                detail: "score_series_snapshot.operator_pairs entries must be non-empty".to_owned(),
            });
        }
        Ok(())
    }

    pub fn from_json_reader<R: Read>(reader: R) -> Result<Self, SchemaError> {
        let bytes = read_bounded(reader, MAX_REPORT_JSON_BYTES)?;
        if exceeds_json_depth_limit(&bytes, MAX_JSON_NESTING_DEPTH) {
            return Err(SchemaError::ParseFailed {
                detail: format!("recursion limit exceeded (depth > {MAX_JSON_NESTING_DEPTH})"),
            });
        }
        let snapshot: Self = serde_json::from_slice(&bytes).map_err(map_parse_err)?;
        snapshot.validate()?;
        Ok(snapshot)
    }

    pub fn to_json_pretty(&self) -> Result<String, SchemaError> {
        self.validate()?;
        serde_json::to_string_pretty(self).map_err(map_parse_err)
    }
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct ConstFallbackSummary {
    pub const_fns_stripped: u64,
    pub const_fns_restored_e0015: u64,
    pub fallback_mutants_executed: u64,
    pub fallback_e0080_caught: u64,
    pub fallback_unviable: u64,
    pub fallback_timeouts: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct WeakMutationSummary {
    pub enabled: bool,
    pub probed_sites: u64,
    pub infected_sites: u64,
    pub uninfected_short_circuited: u64,
    pub ipc_fallback_full_exec: u64,
}

impl Default for WeakMutationSummary {
    fn default() -> Self {
        Self {
            enabled: true,
            probed_sites: 0,
            infected_sites: 0,
            uninfected_short_circuited: 0,
            ipc_fallback_full_exec: 0,
        }
    }
}

impl WeakMutationSummary {
    pub fn validate(&self) -> Result<(), SchemaError> {
        if !self.enabled
            && (self.probed_sites > 0
                || self.infected_sites > 0
                || self.uninfected_short_circuited > 0
                || self.ipc_fallback_full_exec > 0)
        {
            return Err(SchemaError::InvariantViolation {
                detail: "weak_mutation counters must be zero when weak_mutation.enabled is false"
                    .to_owned(),
            });
        }
        let Some(outcome_sum) = self
            .infected_sites
            .checked_add(self.uninfected_short_circuited)
            .and_then(|sum| sum.checked_add(self.ipc_fallback_full_exec))
        else {
            return Err(SchemaError::InvariantViolation {
                detail: "weak_mutation outcome counters overflow u64".to_owned(),
            });
        };
        if outcome_sum > self.probed_sites {
            return Err(SchemaError::InvariantViolation {
                detail: format!(
                    "weak_mutation outcome sum ({outcome_sum}) exceeds probed_sites ({})",
                    self.probed_sites
                ),
            });
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct VerificationGate {
    pub min_score: ScoreThreshold,
    pub actual_score: Option<f64>,
    pub status: GateStatus,
}

pub fn evaluate_run_exit_code(
    baseline_failed: bool,
    declined: bool,
    verdicts: &VerdictSummary,
    min_score: Option<ScoreThreshold>,
) -> (ExitCode, Option<VerificationGate>) {
    evaluate_run_exit_code_with_policy(baseline_failed, declined, verdicts, min_score, false)
}

pub fn evaluate_run_exit_code_with_policy(
    baseline_failed: bool,
    declined: bool,
    verdicts: &VerdictSummary,
    min_score: Option<ScoreThreshold>,
    timeout_as_caught: bool,
) -> (ExitCode, Option<VerificationGate>) {
    let actual_score = verdicts.effective_mutation_score(timeout_as_caught);
    if baseline_failed {
        let gate = min_score.map(|min_score| VerificationGate {
            min_score,
            actual_score,
            status: GateStatus::NotEvaluated,
        });
        return (ExitCode::BaselineFailure, gate);
    }
    if declined {
        let gate = min_score.map(|min_score| VerificationGate {
            min_score,
            actual_score,
            status: GateStatus::NotEvaluated,
        });
        return (ExitCode::Declined, gate);
    }
    match min_score {
        None => {
            let exit_code = if verdicts.missed > 0 || verdicts.no_coverage > 0 {
                ExitCode::MissedMutant
            } else if verdicts.timeout > 0 && !timeout_as_caught {
                ExitCode::Timeout
            } else {
                ExitCode::Success
            };
            (exit_code, None)
        }
        Some(threshold) => {
            if verdicts.scorable_total() == 0 {
                return (
                    ExitCode::Success,
                    Some(VerificationGate {
                        min_score: threshold,
                        actual_score: None,
                        status: GateStatus::Vacuous,
                    }),
                );
            }
            let score = actual_score.unwrap_or(0.0);
            if score < threshold.get() {
                (
                    ExitCode::MissedMutant,
                    Some(VerificationGate {
                        min_score: threshold,
                        actual_score: Some(score),
                        status: GateStatus::Failed,
                    }),
                )
            } else if verdicts.timeout > 0 && !timeout_as_caught {
                (
                    ExitCode::Timeout,
                    Some(VerificationGate {
                        min_score: threshold,
                        actual_score: Some(score),
                        status: GateStatus::Passed,
                    }),
                )
            } else {
                (
                    ExitCode::Success,
                    Some(VerificationGate {
                        min_score: threshold,
                        actual_score: Some(score),
                        status: GateStatus::Passed,
                    }),
                )
            }
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct RunReport {
    pub schema_version: u32,
    pub generated_at: Rfc3339Utc,
    pub execution_mode: ExecutionMode,
    pub exit_code: ExitCode,
    pub baseline: BaselineSummary,
    pub scope: RunScope,
    pub verdicts: VerdictSummary,
    pub total: u64,
    pub score_formula: String,
    pub mutation_score: Option<f64>,
    pub killed_including_timeout: Option<f64>,
    pub caught_over_tested: Option<f64>,
    pub skips_by_category: SkipsByCategory,
    pub excluded_targets: ExcludedTargetsSummary,
    #[serde(default)]
    pub user_exclusions: UserExclusionSummary,
    pub score_series_break: Option<ScoreSeriesBreak>,
    #[serde(default)]
    pub declined_reason: Option<String>,
    #[serde(default)]
    pub equivalent_ids: Vec<Fingerprint>,
    #[serde(default)]
    pub operator_set_digest: Option<Fingerprint>,
    #[serde(default)]
    pub skip_rule_version: Option<u32>,
    #[serde(default)]
    pub const_fallback: ConstFallbackSummary,
    #[serde(default)]
    pub weak_mutation: WeakMutationSummary,
    #[serde(default)]
    pub verification_gate: Option<VerificationGate>,
}

pub(crate) fn map_parse_err(err: serde_json::Error) -> SchemaError {
    SchemaError::ParseFailed {
        detail: err.to_string(),
    }
}

pub(crate) fn validate_bounded_reason(field: &str, value: &str) -> Result<(), SchemaError> {
    if value.trim().is_empty()
        || value.len() > MAX_EQUIVALENT_REASON_BYTES
        || value.chars().any(|c| {
            let code = u32::from(c);
            code < 0x20 || code == 0x7f || (0x80..=0x9f).contains(&code)
        })
    {
        return Err(SchemaError::InvariantViolation {
            detail: format!(
                "{field} must be non-empty, <= {MAX_EQUIVALENT_REASON_BYTES} bytes, and free of control characters"
            ),
        });
    }
    Ok(())
}

pub(crate) fn validate_source_snippet(snippet: &str) -> Result<(), SchemaError> {
    if snippet.trim().is_empty()
        || snippet.len() > MAX_SOURCE_SNIPPET_BYTES
        || snippet.chars().any(|c| {
            let code = u32::from(c);
            code < 0x20 || code == 0x7f || (0x80..=0x9f).contains(&code)
        })
    {
        return Err(SchemaError::InvariantViolation {
            detail: format!(
                "source_snippet must be non-empty, single-line, <= {MAX_SOURCE_SNIPPET_BYTES} bytes, and free of control characters"
            ),
        });
    }
    Ok(())
}

pub(crate) fn validate_enclosing_item_path(path: &str) -> Result<(), SchemaError> {
    if path.trim().is_empty()
        || path.len() > MAX_ENCLOSING_ITEM_PATH_BYTES
        || path.chars().any(|c| {
            let code = u32::from(c);
            code < 0x20 || code == 0x7f || (0x80..=0x9f).contains(&code)
        })
    {
        return Err(SchemaError::InvariantViolation {
            detail: format!(
                "enclosing_item_path must be non-empty, single-line, <= {MAX_ENCLOSING_ITEM_PATH_BYTES} bytes, and free of control characters"
            ),
        });
    }
    Ok(())
}

fn validate_scope_include_re(include_re: &[IncludeRegexPattern]) -> Result<(), SchemaError> {
    if include_re.len() > MAX_EXCLUDE_PATTERNS {
        return Err(SchemaError::InvariantViolation {
            detail: format!("scope.include_re exceeds maximum of {MAX_EXCLUDE_PATTERNS} entries"),
        });
    }
    if include_re.windows(2).any(|pair| pair[0] >= pair[1]) {
        return Err(SchemaError::InvariantViolation {
            detail: "scope.include_re must be strictly sorted and unique".to_owned(),
        });
    }
    Ok(())
}

fn validate_scope_features(features: &[String]) -> Result<(), SchemaError> {
    if features.len() > MAX_CARGO_FEATURES {
        return Err(SchemaError::InvariantViolation {
            detail: format!("scope.features exceeds maximum of {MAX_CARGO_FEATURES} entries"),
        });
    }
    if features.windows(2).any(|pair| pair[0] >= pair[1]) {
        return Err(SchemaError::InvariantViolation {
            detail: "scope.features must be strictly sorted and unique".to_owned(),
        });
    }
    for feature in features {
        validate_feature_name(feature).map_err(|err| SchemaError::InvariantViolation {
            detail: format!("invalid scope.features entry: {err}"),
        })?;
    }
    Ok(())
}

fn validate_scope_test_packages(
    test_packages: &[String],
    test_workspace: bool,
) -> Result<(), SchemaError> {
    if test_workspace && !test_packages.is_empty() {
        return Err(SchemaError::InvariantViolation {
            detail: "scope.test_workspace cannot be true when scope.test_packages is non-empty"
                .to_owned(),
        });
    }
    if test_packages.len() > MAX_TEST_PACKAGES {
        return Err(SchemaError::InvariantViolation {
            detail: format!("scope.test_packages exceeds maximum of {MAX_TEST_PACKAGES} entries"),
        });
    }
    if test_packages.windows(2).any(|pair| pair[0] >= pair[1]) {
        return Err(SchemaError::InvariantViolation {
            detail: "scope.test_packages must be strictly sorted and unique".to_owned(),
        });
    }
    for package in test_packages {
        validate_test_package_name(package).map_err(|err| SchemaError::InvariantViolation {
            detail: format!("invalid scope.test_packages entry: {err}"),
        })?;
    }
    Ok(())
}

fn validate_scope_operators(
    operators: &[OperatorFamily],
    exclude_operators: &[OperatorFamily],
) -> Result<(), SchemaError> {
    if operators.len() > MAX_OPERATOR_FAMILIES {
        return Err(SchemaError::InvariantViolation {
            detail: format!("scope.operators exceeds maximum of {MAX_OPERATOR_FAMILIES} entries"),
        });
    }
    if exclude_operators.len() > MAX_OPERATOR_FAMILIES {
        return Err(SchemaError::InvariantViolation {
            detail: format!(
                "scope.exclude_operators exceeds maximum of {MAX_OPERATOR_FAMILIES} entries"
            ),
        });
    }
    if operators.windows(2).any(|pair| pair[0] >= pair[1]) {
        return Err(SchemaError::InvariantViolation {
            detail: "scope.operators must be strictly sorted and unique".to_owned(),
        });
    }
    if exclude_operators.windows(2).any(|pair| pair[0] >= pair[1]) {
        return Err(SchemaError::InvariantViolation {
            detail: "scope.exclude_operators must be strictly sorted and unique".to_owned(),
        });
    }
    resolve_active_operator_families(operators, exclude_operators).map_err(|err| {
        SchemaError::InvariantViolation {
            detail: format!("invalid scope operator filters: {err}"),
        }
    })?;
    Ok(())
}

fn validate_scope_test_targets(test_targets: &[String]) -> Result<(), SchemaError> {
    if test_targets.len() > MAX_TEST_TARGETS {
        return Err(SchemaError::InvariantViolation {
            detail: format!("scope.test_targets exceeds maximum of {MAX_TEST_TARGETS} entries"),
        });
    }
    if test_targets.windows(2).any(|pair| pair[0] >= pair[1]) {
        return Err(SchemaError::InvariantViolation {
            detail: "scope.test_targets must be strictly sorted and unique".to_owned(),
        });
    }
    for target in test_targets {
        validate_test_target_name(target).map_err(|err| SchemaError::InvariantViolation {
            detail: format!("invalid scope.test_targets entry: {err}"),
        })?;
    }
    Ok(())
}

fn validate_scope_extra_sibling_assets(extra_sibling_assets: &[String]) -> Result<(), SchemaError> {
    if extra_sibling_assets.len() > MAX_EXTRA_SIBLING_ASSETS {
        return Err(SchemaError::InvariantViolation {
            detail: format!(
                "scope.extra_sibling_assets exceeds maximum of {MAX_EXTRA_SIBLING_ASSETS} entries"
            ),
        });
    }
    if extra_sibling_assets
        .windows(2)
        .any(|pair| pair[0] >= pair[1])
    {
        return Err(SchemaError::InvariantViolation {
            detail: "scope.extra_sibling_assets must be strictly sorted and unique".to_owned(),
        });
    }
    for asset in extra_sibling_assets {
        validate_extra_sibling_asset_path(asset).map_err(|err| {
            SchemaError::InvariantViolation {
                detail: format!("invalid scope.extra_sibling_assets entry: {err}"),
            }
        })?;
    }
    Ok(())
}

fn validate_optional_percentage(
    field: &str,
    actual: Option<f64>,
    expected: Option<f64>,
) -> Result<(), SchemaError> {
    match (actual, expected) {
        (None, None) => Ok(()),
        (Some(actual_val), Some(expected_val)) => {
            if !actual_val.is_finite()
                || !(0.0..=100.0).contains(&actual_val)
                || (actual_val - expected_val).abs() > 1e-9
            {
                return Err(SchemaError::InvariantViolation {
                    detail: format!(
                        "report {field} {actual_val} does not match expected {expected_val}"
                    ),
                });
            }
            Ok(())
        }
        (Some(_), None) => Err(SchemaError::InvariantViolation {
            detail: format!("report {field} must be null when denominator is 0"),
        }),
        (None, Some(_)) => Err(SchemaError::InvariantViolation {
            detail: format!("report {field} must be present when denominator > 0"),
        }),
    }
}

impl RunReport {
    pub fn validate(&self) -> Result<(), SchemaError> {
        if self.schema_version != REPORT_SCHEMA_VERSION {
            return Err(SchemaError::UnsupportedSchemaVersion {
                artifact: "report.json",
                found: self.schema_version,
                expected: REPORT_SCHEMA_VERSION,
            });
        }
        let expected_total = self.verdicts.total();
        if self.total != expected_total {
            return Err(SchemaError::InvariantViolation {
                detail: format!(
                    "report total {} does not match verdicts.total() {}",
                    self.total, expected_total
                ),
            });
        }
        let expected_formula = score_formula_for_policy(self.scope.timeout_as_caught);
        if self.score_formula != expected_formula {
            return Err(SchemaError::InvariantViolation {
                detail: format!(
                    "report score_formula {:?} does not match expected {:?}",
                    self.score_formula, expected_formula
                ),
            });
        }
        validate_optional_percentage(
            "mutation_score",
            self.mutation_score,
            self.verdicts
                .effective_mutation_score(self.scope.timeout_as_caught),
        )?;
        validate_optional_percentage(
            "killed_including_timeout",
            self.killed_including_timeout,
            self.verdicts.killed_including_timeout_score(),
        )?;
        validate_optional_percentage(
            "caught_over_tested",
            self.caught_over_tested,
            self.verdicts.caught_over_tested_score(),
        )?;
        validate_scope_features(&self.scope.features)?;
        validate_scope_include_re(&self.scope.include_re)?;
        validate_scope_test_packages(&self.scope.test_packages, self.scope.test_workspace)?;
        validate_scope_operators(&self.scope.operators, &self.scope.exclude_operators)?;
        validate_scope_test_targets(&self.scope.test_targets)?;
        validate_scope_extra_sibling_assets(&self.scope.extra_sibling_assets)?;
        match (
            self.scope.shard,
            self.scope.shard_viable_total,
            self.scope.shard_set_digest.as_ref(),
        ) {
            (None, None, None) | (Some(_), None, None) | (Some(_), Some(_), Some(_)) => {}
            (None, _, _) => {
                return Err(SchemaError::InvariantViolation {
                    detail: "unsharded or merged report must not set shard_viable_total or shard_set_digest"
                        .to_owned(),
                });
            }
            (Some(_), _, _) => {
                return Err(SchemaError::InvariantViolation {
                    detail:
                        "shard_viable_total and shard_set_digest must both be set or both be null"
                            .to_owned(),
                });
            }
        }
        if let Some(series_break) = &self.score_series_break {
            series_break.validate()?;
        }
        if let Some(reason) = &self.declined_reason {
            validate_bounded_reason("declined_reason", reason)?;
        }
        if self
            .equivalent_ids
            .windows(2)
            .any(|pair| pair[0] >= pair[1])
        {
            return Err(SchemaError::InvariantViolation {
                detail: "equivalent_ids must be strictly sorted and unique".to_owned(),
            });
        }
        match (self.operator_set_digest.as_ref(), self.skip_rule_version) {
            (None, None) => {}
            (Some(_), Some(v)) if v >= 1 => {}
            (Some(_), Some(_)) => {
                return Err(SchemaError::InvariantViolation {
                    detail: "report skip_rule_version must be >= 1".to_owned(),
                });
            }
            (Some(_), None) | (None, Some(_)) => {
                return Err(SchemaError::InvariantViolation {
                    detail: "report operator_set_digest and skip_rule_version must both be set or both be null".to_owned(),
                });
            }
        }
        if self.weak_mutation.enabled != self.scope.weak_mutation_enabled {
            return Err(SchemaError::InvariantViolation {
                detail: "report weak_mutation.enabled must match scope.weak_mutation_enabled"
                    .to_owned(),
            });
        }
        self.weak_mutation.validate()?;
        match (self.scope.min_score, self.verification_gate) {
            (None, None) => {}
            (Some(min_score), Some(gate)) => {
                if gate.min_score != min_score {
                    return Err(SchemaError::InvariantViolation {
                        detail: "report verification_gate.min_score must match scope.min_score"
                            .to_owned(),
                    });
                }
                validate_optional_percentage(
                    "verification_gate.actual_score",
                    gate.actual_score,
                    self.verdicts
                        .effective_mutation_score(self.scope.timeout_as_caught),
                )?;
                if matches!(
                    self.exit_code,
                    ExitCode::BaselineFailure | ExitCode::Declined | ExitCode::InternalOrUsageError
                ) {
                    if gate.status != GateStatus::NotEvaluated {
                        return Err(SchemaError::InvariantViolation {
                            detail: "report verification_gate.status must be not_evaluated when baseline failed, declined, or errored".to_owned(),
                        });
                    }
                } else {
                    let (expected_exit, expected_gate) = evaluate_run_exit_code_with_policy(
                        false,
                        false,
                        &self.verdicts,
                        Some(min_score),
                        self.scope.timeout_as_caught,
                    );
                    let expected_status = expected_gate
                        .expect("min_score Some always yields VerificationGate")
                        .status;
                    if gate.status != expected_status {
                        return Err(SchemaError::InvariantViolation {
                            detail: format!(
                                "report verification_gate.status {:?} does not match expected {:?}",
                                gate.status, expected_status
                            ),
                        });
                    }
                    if self.exit_code != expected_exit {
                        return Err(SchemaError::InvariantViolation {
                            detail: format!(
                                "report exit_code {:?} does not match verification_gate expected {:?}",
                                self.exit_code, expected_exit
                            ),
                        });
                    }
                }
            }
            (Some(_), None) | (None, Some(_)) => {
                return Err(SchemaError::InvariantViolation {
                    detail: "report scope.min_score and verification_gate must both be set or both be null".to_owned(),
                });
            }
        }
        Ok(())
    }

    pub fn from_json_reader<R: Read>(reader: R) -> Result<Self, SchemaError> {
        let bytes = read_bounded(reader, MAX_REPORT_JSON_BYTES)?;
        if exceeds_json_depth_limit(&bytes, MAX_JSON_NESTING_DEPTH) {
            return Err(SchemaError::ParseFailed {
                detail: format!("recursion limit exceeded (depth > {MAX_JSON_NESTING_DEPTH})"),
            });
        }
        let report: Self = serde_json::from_slice(&bytes).map_err(map_parse_err)?;
        report.validate()?;
        Ok(report)
    }

    pub fn to_json_pretty(&self) -> Result<String, SchemaError> {
        self.validate()?;
        serde_json::to_string_pretty(self).map_err(map_parse_err)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct PreviewCandidateMutant {
    pub package: String,
    pub file: WorkspaceRelPath,
    pub line: u32,
    pub column: u32,
    pub end_line: u32,
    pub end_column: u32,
    pub enclosing_item_path: String,
    pub operator_family: OperatorFamily,
    pub operator: String,
    pub replacement: String,
    pub source_snippet: String,
    pub fingerprint: Fingerprint,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct PreviewExcludedSite {
    pub package: String,
    pub file: WorkspaceRelPath,
    pub line: u32,
    pub column: u32,
    pub enclosing_item_path: String,
    pub operator: String,
    pub replacement: String,
    pub fingerprint: Fingerprint,
    pub reason: PreviewExclusionReason,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct DryRunPreview {
    pub schema_version: u32,
    pub scope: RunScope,
    pub in_scope_files: Vec<WorkspaceRelPath>,
    pub excluded_files: Vec<WorkspaceRelPath>,
    pub excluded_sites: Vec<PreviewExcludedSite>,
    pub candidate_mutants: Vec<PreviewCandidateMutant>,
    pub skips_by_category: SkipsByCategory,
    #[serde(default)]
    pub skips_by_file: BTreeMap<WorkspaceRelPath, SkipsByCategory>,
    pub excluded_targets: ExcludedTargetsSummary,
    pub user_exclusions: UserExclusionSummary,
    pub would_decline: bool,
    #[serde(default)]
    pub declined_reason: Option<String>,
}

impl DryRunPreview {
    pub fn validate(&self) -> Result<(), SchemaError> {
        if self.schema_version != REPORT_SCHEMA_VERSION {
            return Err(SchemaError::UnsupportedSchemaVersion {
                artifact: "preview.json",
                found: self.schema_version,
                expected: REPORT_SCHEMA_VERSION,
            });
        }
        validate_scope_features(&self.scope.features)?;
        validate_scope_include_re(&self.scope.include_re)?;
        validate_scope_test_packages(&self.scope.test_packages, self.scope.test_workspace)?;
        validate_scope_operators(&self.scope.operators, &self.scope.exclude_operators)?;
        validate_scope_test_targets(&self.scope.test_targets)?;
        validate_scope_extra_sibling_assets(&self.scope.extra_sibling_assets)?;
        if self
            .in_scope_files
            .windows(2)
            .any(|pair| pair[0] >= pair[1])
        {
            return Err(SchemaError::InvariantViolation {
                detail: "in_scope_files must be strictly sorted and unique".to_owned(),
            });
        }
        if !self.skips_by_file.is_empty() {
            let mut summed = SkipsByCategory::default();
            for (file, file_skips) in &self.skips_by_file {
                if self.in_scope_files.binary_search(file).is_err() {
                    return Err(SchemaError::InvariantViolation {
                        detail: format!(
                            "skips_by_file contains file not listed in in_scope_files: {file}"
                        ),
                    });
                }
                if file_skips.is_empty() {
                    return Err(SchemaError::InvariantViolation {
                        detail: format!("skips_by_file entry must be non-empty for file: {file}"),
                    });
                }
                summed.merge(file_skips);
            }
            if summed != self.skips_by_category {
                return Err(SchemaError::InvariantViolation {
                    detail: "skips_by_file totals must equal skips_by_category".to_owned(),
                });
            }
        }
        if self
            .excluded_files
            .windows(2)
            .any(|pair| pair[0] >= pair[1])
        {
            return Err(SchemaError::InvariantViolation {
                detail: "excluded_files must be strictly sorted and unique".to_owned(),
            });
        }
        for site in &self.candidate_mutants {
            if site.line == 0 || site.column == 0 || site.end_column == 0 {
                return Err(SchemaError::InvariantViolation {
                    detail: "preview candidate coordinates must be >= 1".to_owned(),
                });
            }
            if site.end_line < site.line
                || (site.end_line == site.line && site.end_column < site.column)
            {
                return Err(SchemaError::InvariantViolation {
                    detail: "preview candidate end coordinates must not precede start".to_owned(),
                });
            }
            validate_enclosing_item_path(&site.enclosing_item_path)?;
            validate_source_snippet(&site.source_snippet)?;
        }
        for site in &self.excluded_sites {
            if site.line == 0 || site.column == 0 {
                return Err(SchemaError::InvariantViolation {
                    detail: "preview excluded site coordinates must be >= 1".to_owned(),
                });
            }
        }
        if let Some(reason) = &self.declined_reason {
            validate_bounded_reason("declined_reason", reason)?;
        }
        Ok(())
    }

    pub fn from_json_reader<R: Read>(reader: R) -> Result<Self, SchemaError> {
        let bytes = read_bounded(reader, MAX_PREVIEW_JSON_BYTES)?;
        if exceeds_json_depth_limit(&bytes, MAX_JSON_NESTING_DEPTH) {
            return Err(SchemaError::ParseFailed {
                detail: format!("recursion limit exceeded (depth > {MAX_JSON_NESTING_DEPTH})"),
            });
        }
        let preview: Self = serde_json::from_slice(&bytes).map_err(map_parse_err)?;
        preview.validate()?;
        Ok(preview)
    }

    pub fn to_json_pretty(&self) -> Result<String, SchemaError> {
        self.validate()?;
        let rendered = serde_json::to_string_pretty(self).map_err(map_parse_err)?;
        if rendered.len() > MAX_PREVIEW_JSON_BYTES {
            return Err(SchemaError::InputTooLarge {
                limit_bytes: MAX_PREVIEW_JSON_BYTES,
            });
        }
        Ok(rendered)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct OutcomeRecord {
    pub schema_version: u32,
    pub mutant_id: Option<MutantId>,
    pub fingerprint: Fingerprint,
    pub cache_key: Option<CacheKey>,
    pub file: WorkspaceRelPath,
    pub line: u32,
    #[serde(default)]
    pub column: Option<u32>,
    #[serde(default)]
    pub end_line: Option<u32>,
    #[serde(default)]
    pub end_column: Option<u32>,
    pub operator: String,
    pub replacement: String,
    pub verdict: Verdict,
    pub duration_ms: u64,
    pub killing_test: Option<CanonicalTestKey>,
    #[serde(default)]
    pub reaching_tests: Vec<CanonicalTestKey>,
    pub cached: bool,
    #[serde(default)]
    pub status_reason: Option<String>,
    #[serde(default)]
    pub source_snippet: Option<String>,
    #[serde(default)]
    pub enclosing_item_path: Option<String>,
    #[serde(default)]
    pub execution_mode: ExecutionMode,
    #[serde(default)]
    pub not_infected: bool,
}

pub(crate) struct OutcomeFieldRefs<'a> {
    pub schema_version: u32,
    pub mutant_id: Option<MutantId>,
    pub line: u32,
    pub column: Option<u32>,
    pub end_line: Option<u32>,
    pub end_column: Option<u32>,
    pub verdict: Verdict,
    pub status_reason: Option<&'a str>,
    pub source_snippet: Option<&'a str>,
    pub enclosing_item_path: Option<&'a str>,
    pub execution_mode: ExecutionMode,
    pub not_infected: bool,
}

pub(crate) fn validate_outcome_fields(fields: OutcomeFieldRefs<'_>) -> Result<(), SchemaError> {
    if fields.schema_version != OUTCOME_SCHEMA_VERSION {
        return Err(SchemaError::UnsupportedSchemaVersion {
            artifact: "outcomes.jsonl",
            found: fields.schema_version,
            expected: OUTCOME_SCHEMA_VERSION,
        });
    }
    if fields.line == 0 {
        return Err(SchemaError::InvariantViolation {
            detail: "outcome record line must be >= 1".to_owned(),
        });
    }
    if let Some(col) = fields.column
        && col == 0
    {
        return Err(SchemaError::InvariantViolation {
            detail: "outcome record column must be >= 1".to_owned(),
        });
    }
    if let Some(end_line) = fields.end_line
        && end_line < fields.line
    {
        return Err(SchemaError::InvariantViolation {
            detail: "outcome record end_line must be >= line".to_owned(),
        });
    }
    if let Some(end_col) = fields.end_column
        && end_col == 0
    {
        return Err(SchemaError::InvariantViolation {
            detail: "outcome record end_column must be >= 1".to_owned(),
        });
    }
    if fields.end_line == Some(fields.line)
        && let (Some(start_col), Some(end_col)) = (fields.column, fields.end_column)
        && end_col < start_col
    {
        return Err(SchemaError::InvariantViolation {
            detail: "outcome record end_column must be >= column on the same line".to_owned(),
        });
    }
    if fields.mutant_id.is_none()
        && !matches!(fields.verdict, Verdict::Equivalent | Verdict::Declined)
    {
        return Err(SchemaError::InvariantViolation {
            detail: "outcome record mutant_id may be null only for equivalent or declined verdicts"
                .to_owned(),
        });
    }
    if let Some(reason) = fields.status_reason {
        validate_bounded_reason("status_reason", reason)?;
    }
    if let Some(snippet) = fields.source_snippet {
        validate_source_snippet(snippet)?;
    }
    if let Some(path) = fields.enclosing_item_path {
        validate_enclosing_item_path(path)?;
    }
    if fields.not_infected
        && (fields.verdict != Verdict::Missed
            || fields.execution_mode != ExecutionMode::SingleBuildSchemata)
    {
        return Err(SchemaError::InvariantViolation {
            detail: "outcome record not_infected may be true only when verdict is missed and execution_mode is single_build_schemata".to_owned(),
        });
    }
    Ok(())
}

impl OutcomeRecord {
    pub fn validate(&self) -> Result<(), SchemaError> {
        validate_outcome_fields(OutcomeFieldRefs {
            schema_version: self.schema_version,
            mutant_id: self.mutant_id,
            line: self.line,
            column: self.column,
            end_line: self.end_line,
            end_column: self.end_column,
            verdict: self.verdict,
            status_reason: self.status_reason.as_deref(),
            source_snippet: self.source_snippet.as_deref(),
            enclosing_item_path: self.enclosing_item_path.as_deref(),
            execution_mode: self.execution_mode,
            not_infected: self.not_infected,
        })
    }

    pub fn from_json_line(line: &[u8]) -> Result<Self, SchemaError> {
        if line.len() > MAX_OUTCOMES_JSONL_BYTES {
            return Err(SchemaError::InputTooLarge {
                limit_bytes: MAX_OUTCOMES_JSONL_BYTES,
            });
        }
        if exceeds_json_depth_limit(line, MAX_JSON_NESTING_DEPTH) {
            return Err(SchemaError::ParseFailed {
                detail: format!("recursion limit exceeded (depth > {MAX_JSON_NESTING_DEPTH})"),
            });
        }
        let record: Self = serde_json::from_slice(line).map_err(map_parse_err)?;
        record.validate()?;
        Ok(record)
    }

    pub fn to_json_line(&self) -> Result<String, SchemaError> {
        self.validate()?;
        serde_json::to_string(self).map_err(map_parse_err)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct CacheEntry {
    pub schema_version: u32,
    pub cache_key: CacheKey,
    pub fingerprint: Fingerprint,
    pub verdict: Verdict,
    pub duration_ms: u64,
    pub recorded_at: Rfc3339Utc,
    pub killing_test: Option<CanonicalTestKey>,
}

pub const MAX_JSON_NESTING_DEPTH: usize = 128;

pub fn exceeds_json_depth_limit(bytes: &[u8], max_depth: usize) -> bool {
    let mut depth = 0usize;
    let mut in_string = false;
    let mut escaped = false;
    for &b in bytes {
        if in_string {
            if escaped {
                escaped = false;
            } else if b == b'\\' {
                escaped = true;
            } else if b == b'"' {
                in_string = false;
            }
            continue;
        }
        match b {
            b'"' => in_string = true,
            b'{' | b'[' => {
                depth += 1;
                if depth > max_depth {
                    return true;
                }
            }
            b'}' | b']' => {
                depth = depth.saturating_sub(1);
            }
            _ => {}
        }
    }
    false
}

pub fn compute_viable_set_digest<'a>(
    entries: impl IntoIterator<Item = (MutantId, &'a Fingerprint)>,
) -> Fingerprint {
    let mut sorted: Vec<(MutantId, &'a Fingerprint)> = entries.into_iter().collect();
    sorted.sort_unstable_by(|a, b| a.1.cmp(b.1).then_with(|| a.0.cmp(&b.0)));

    let mut hasher = FramedHasher::new("turtles.shard.viable_set.v1");
    hasher.update_u64(sorted.len() as u64);
    for (mutant_id, fingerprint) in sorted {
        hasher
            .update_u32(mutant_id.get())
            .update_str(fingerprint.as_str());
    }
    hasher.finalize_fingerprint()
}

impl CacheEntry {
    pub fn validate(&self) -> Result<(), SchemaError> {
        if self.schema_version != CACHE_ENTRY_SCHEMA_VERSION {
            return Err(SchemaError::UnsupportedSchemaVersion {
                artifact: "cache_entry",
                found: self.schema_version,
                expected: CACHE_ENTRY_SCHEMA_VERSION,
            });
        }
        if !self.verdict.is_cacheable() {
            return Err(SchemaError::InvariantViolation {
                detail: "only caught, missed, and no_coverage verdicts may be cached".to_owned(),
            });
        }
        Ok(())
    }

    pub fn from_json_line(line: &[u8]) -> Result<Self, SchemaError> {
        if line.len() > MAX_NDJSON_LINE_BYTES {
            return Err(SchemaError::InputTooLarge {
                limit_bytes: MAX_NDJSON_LINE_BYTES,
            });
        }
        if exceeds_json_depth_limit(line, MAX_JSON_NESTING_DEPTH) {
            return Err(SchemaError::ParseFailed {
                detail: format!("recursion limit exceeded (depth > {MAX_JSON_NESTING_DEPTH})"),
            });
        }
        let entry: Self = serde_json::from_slice(line).map_err(map_parse_err)?;
        entry.validate()?;
        Ok(entry)
    }

    pub fn to_json_line(&self) -> Result<String, SchemaError> {
        self.validate()?;
        serde_json::to_string(self).map_err(map_parse_err)
    }

    pub fn from_json_reader<R: Read>(reader: R) -> Result<Self, SchemaError> {
        let bytes = read_bounded(reader, MAX_CACHE_SHARD_BYTES)?;
        let entry: Self = serde_json::from_slice(&bytes).map_err(map_parse_err)?;
        entry.validate()?;
        Ok(entry)
    }
}

pub trait OutcomeSink {
    fn record_outcome(&mut self, record: &OutcomeRecord) -> Result<(), TurtlesError>;
    fn flush(&mut self) -> Result<(), TurtlesError>;
}

pub trait RespliceHook {
    fn before_resplice(&mut self, file: &WorkspaceRelPath) -> Result<(), TurtlesError>;
    fn after_resplice(
        &mut self,
        file: &WorkspaceRelPath,
        sites_spliced: u32,
    ) -> Result<(), TurtlesError>;
}

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
mod tests {
    use std::collections::{BTreeMap, BTreeSet};

    use super::{BaselineSummary, BaselineVerificationOutcome, ReachGraph, TestBaselineTiming};
    use crate::ids::{CanonicalTestKey, MutantId};

    fn mid(raw: u32) -> MutantId {
        MutantId::try_from(raw).unwrap()
    }

    fn tkey(name: &str) -> CanonicalTestKey {
        CanonicalTestKey::from_parts("pkg", "lib", "pkg", name).unwrap()
    }

    #[test]
    fn reach_graph_preserves_zero_reach_mutants_and_deterministic_ordering() {
        let t_a = tkey("a_test");
        let t_b = tkey("b_test");
        let t_missing = tkey("missing");

        let mut hits = BTreeMap::new();
        hits.insert(
            t_b.clone(),
            [mid(1), mid(2), mid(99)]
                .into_iter()
                .collect::<BTreeSet<_>>(),
        );
        hits.insert(t_a.clone(), [mid(1)].into_iter().collect::<BTreeSet<_>>());

        let graph = ReachGraph::from_active_and_hits(&[mid(1), mid(2), mid(3)], hits);
        assert_eq!(graph.mutant_count(), 3);
        assert_eq!(graph.active_tests(), vec![t_a.clone(), t_b.clone()]);
        assert_eq!(graph.tests_for_mutant(mid(1)), &[t_a.clone(), t_b.clone()]);
        assert_eq!(graph.tests_for_mutant(mid(2)), std::slice::from_ref(&t_b));
        assert!(graph.tests_for_mutant(mid(3)).is_empty());
        assert!(graph.tests_for_mutant(mid(99)).is_empty());
        assert_eq!(
            graph.mutants_for_test(&t_b),
            Some(&[mid(1), mid(2)].into_iter().collect())
        );
        assert_eq!(graph.mutants_for_test(&t_missing), None);
        assert_eq!(graph.zero_reach_mutants(), vec![mid(3)]);

        let timing = TestBaselineTiming {
            test_key: t_a.clone(),
            baseline_duration_ms: 15,
            timeout_limit_ms: 5_000,
        };
        let mut timings = BTreeMap::new();
        timings.insert(t_a.clone(), timing);
        let outcome = BaselineVerificationOutcome {
            summary: BaselineSummary {
                ready: true,
                passed: true,
                tests_total: 2,
                failed_tests: vec![],
                excluded_flaky_tests: vec![],
                duration_ms: 25,
            },
            active_tests: vec![t_a, t_b],
            timings,
            reach_graph: graph,
        };
        assert!(outcome.summary.ready);
        assert!(outcome.summary.passed);
    }
}
