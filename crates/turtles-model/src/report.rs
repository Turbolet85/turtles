use std::io::Read;

use serde::{Deserialize, Serialize};

use crate::enums::{ExecutionMode, ExitCode, SkipCategory, Verdict};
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
    pub unsafe_block: u64,
    pub const_or_static: u64,
    pub pattern_or_guard: u64,
    pub macro_invocation: u64,
    pub test_code: u64,
    pub proc_macro_or_build_script: u64,
    pub ast_bound_exceeded: u64,
}

impl SkipsByCategory {
    pub fn increment(&mut self, category: SkipCategory) {
        match category {
            SkipCategory::UnsafeBlock => self.unsafe_block += 1,
            SkipCategory::ConstOrStatic => self.const_or_static += 1,
            SkipCategory::PatternOrGuard => self.pattern_or_guard += 1,
            SkipCategory::MacroInvocation => self.macro_invocation += 1,
            SkipCategory::TestCode => self.test_code += 1,
            SkipCategory::ProcMacroOrBuildScript => self.proc_macro_or_build_script += 1,
            SkipCategory::AstBoundExceeded => self.ast_bound_exceeded += 1,
        }
    }

    pub const fn total(&self) -> u64 {
        self.unsafe_block
            + self.const_or_static
            + self.pattern_or_guard
            + self.macro_invocation
            + self.test_code
            + self.proc_macro_or_build_script
            + self.ast_bound_exceeded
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
