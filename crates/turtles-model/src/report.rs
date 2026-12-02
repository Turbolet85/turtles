use std::io::Read;

use serde::{Deserialize, Serialize};

use crate::enums::{ExecutionMode, ExitCode, ScoreSeriesBreakReason, SkipCategory, Verdict};
use crate::error::{SchemaError, TurtlesError};
use crate::ids::{CacheKey, CanonicalTestKey, Fingerprint, MutantId, Rfc3339Utc, ShardSpec};
use crate::limits::{
    MAX_CACHE_SHARD_BYTES, MAX_NDJSON_LINE_BYTES, MAX_REPORT_JSON_BYTES, read_bounded,
};
use crate::path::WorkspaceRelPath;

pub const REPORT_SCHEMA_VERSION: u32 = 1;
pub const OUTCOME_SCHEMA_VERSION: u32 = 1;
pub const CACHE_ENTRY_SCHEMA_VERSION: u32 = 1;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct BaselineSummary {
    pub passed: bool,
    pub duration_ms: u64,
    pub tests_run: u64,
    pub flaky_excluded: Vec<CanonicalTestKey>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct RunScope {
    pub mode: ExecutionMode,
    pub shard: Option<ShardSpec>,
    pub packages: Vec<String>,
    pub diff_scoped: bool,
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
pub struct RunReport {
    pub schema_version: u32,
    pub generated_at: Rfc3339Utc,
    pub execution_mode: ExecutionMode,
    pub exit_code: ExitCode,
    pub baseline: BaselineSummary,
    pub scope: RunScope,
    pub verdicts: VerdictSummary,
    pub skips_by_category: SkipsByCategory,
    pub excluded_targets: ExcludedTargetsSummary,
    pub score_series_break: Option<ScoreSeriesBreak>,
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
        if let Some(series_break) = &self.score_series_break {
            series_break.validate()?;
        }
        Ok(())
    }

    pub fn from_json_reader<R: Read>(reader: R) -> Result<Self, SchemaError> {
        let bytes = read_bounded(reader, MAX_REPORT_JSON_BYTES)?;
        let report: Self =
            serde_json::from_slice(&bytes).map_err(|err| SchemaError::ParseFailed {
                detail: err.to_string(),
            })?;
        report.validate()?;
        Ok(report)
    }

    pub fn to_json_pretty(&self) -> Result<String, SchemaError> {
        self.validate()?;
        serde_json::to_string_pretty(self).map_err(|err| SchemaError::ParseFailed {
            detail: err.to_string(),
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct OutcomeRecord {
    pub schema_version: u32,
    pub mutant_id: MutantId,
    pub fingerprint: Fingerprint,
    pub cache_key: Option<CacheKey>,
    pub file: WorkspaceRelPath,
    pub line: u32,
    pub operator: String,
    pub replacement: String,
    pub verdict: Verdict,
    pub duration_ms: u64,
    pub killing_test: Option<CanonicalTestKey>,
    pub cached: bool,
}

impl OutcomeRecord {
    pub fn validate(&self) -> Result<(), SchemaError> {
        if self.schema_version != OUTCOME_SCHEMA_VERSION {
            return Err(SchemaError::UnsupportedSchemaVersion {
                artifact: "outcomes.jsonl",
                found: self.schema_version,
                expected: OUTCOME_SCHEMA_VERSION,
            });
        }
        if self.line == 0 {
            return Err(SchemaError::InvariantViolation {
                detail: "outcome record line must be >= 1".to_owned(),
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
        let record: Self =
            serde_json::from_slice(line).map_err(|err| SchemaError::ParseFailed {
                detail: err.to_string(),
            })?;
        record.validate()?;
        Ok(record)
    }

    pub fn to_json_line(&self) -> Result<String, SchemaError> {
        self.validate()?;
        serde_json::to_string(self).map_err(|err| SchemaError::ParseFailed {
            detail: err.to_string(),
        })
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
    pub recorded_at: Rfc3339Utc,
    pub killing_test: Option<CanonicalTestKey>,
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

    pub fn from_json_reader<R: Read>(reader: R) -> Result<Self, SchemaError> {
        let bytes = read_bounded(reader, MAX_CACHE_SHARD_BYTES)?;
        let entry: Self =
            serde_json::from_slice(&bytes).map_err(|err| SchemaError::ParseFailed {
                detail: err.to_string(),
            })?;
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
