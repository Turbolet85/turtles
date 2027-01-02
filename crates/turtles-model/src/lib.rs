#![forbid(unsafe_code)]
#![cfg_attr(coverage_nightly, feature(coverage_attribute))]

pub mod config;
pub mod enums;
pub mod error;
pub mod hash;
pub mod host_cfg;
pub mod ids;
pub mod limits;
pub mod path;
pub mod patterns;
pub mod prune;
pub mod report;
pub mod sanitize;
pub mod scratch_index;
pub mod test_table;
pub mod warm_snapshot;

pub use config::{
    CONFIG_SCHEMA_VERSION, CliConfigOverrides, DEFAULT_CACHE_DIR, DEFAULT_EQUIVALENTS_REL_PATH,
    DEFAULT_OUTPUT_DIR, EQUIVALENTS_SCHEMA_VERSION, EquivalentEntry, EquivalentsLedger,
    MAX_CARGO_FEATURES, MAX_EQUIVALENT_META_BYTES, MAX_EQUIVALENT_REASON_BYTES,
    MAX_FEATURE_NAME_BYTES, MAX_OPERATOR_FAMILIES, MAX_OPERATOR_FAMILY_NAME_BYTES,
    MAX_PACKAGE_NAME_BYTES, MAX_TEST_PACKAGES, ProjectConfig, ResolvedRunConfig,
    parse_feature_list_arg, parse_operator_family_list_arg, resolve_active_operator_families,
    validate_extra_sibling_asset_list, validate_extra_sibling_asset_path, validate_feature_list,
    validate_feature_name, validate_operator_family_list, validate_operator_family_name,
    validate_package_name, validate_test_package_list, validate_test_package_name,
    validate_test_target_list, validate_test_target_name,
};
pub use enums::{
    ExecutionMode, ExitCode, GateStatus, OperatorFamily, PreviewExclusionReason,
    ScoreSeriesBreakReason, SkipCategory, SkipMetricCategory, UserExclusionKind, Verdict,
};
pub use error::{
    BaselineFailureError, CacheCorruptError, ConfigError, DeclinedError, FlakyBaselineError,
    PathContainmentError, SchemaError, TimeoutError, TurtlesError, UnviableBuildError,
};
pub use hash::{
    FramedHasher, SiteFingerprintInput, compute_site_fingerprint, encoded_rustflags_blake3,
};
pub use host_cfg::{CfgEval, HostCfg};
pub use ids::{
    CacheKey, CanonicalTestKey, Fingerprint, IdValidationError, MAX_SHARDS, MutantId, Rfc3339Utc,
    ScoreThreshold, ShardSpec, TimeoutMultiplier,
};
pub use limits::{
    DEFAULT_MAX_DIAGNOSTIC_BYTES, DEFAULT_MAX_PRUNE_ITERATIONS, DEFAULT_MIN_TIMEOUT_MS,
    DEFAULT_SCRATCH_POOL_MAX_BYTES, DEFAULT_SCRATCH_POOL_SUBDIR, DEFAULT_TIMEOUT_MULTIPLIER,
    MAX_BASELINE_STDERR_BYTES, MAX_BUILD_STDERR_BYTES, MAX_BUILD_STDOUT_BYTES,
    MAX_CACHE_SHARD_BYTES, MAX_CARGO_MESSAGE_LINE_BYTES, MAX_COMPILED_SCRATCH_BINARIES,
    MAX_CONFIG_BYTES, MAX_CONSECUTIVE_UNARY_OPS, MAX_DELIMITER_NESTING_DEPTH, MAX_DIFF_BYTES,
    MAX_ENCLOSING_ITEM_PATH_BYTES, MAX_EQUIVALENTS_BYTES, MAX_EXPANDED_REACHING_BYTES,
    MAX_EXPANDED_REACHING_ENTRIES, MAX_EXTRA_SIBLING_ASSETS, MAX_MUTANT_REACHING_INDICES,
    MAX_NDJSON_LINE_BYTES, MAX_OUTCOMES_JSONL_BYTES, MAX_PREVIEW_JSON_BYTES, MAX_PRUNE_ITERATIONS,
    MAX_REACH_FILE_BYTES, MAX_REPORT_JSON_BYTES, MAX_SCRATCH_SYNC_INDEX_BYTES,
    MAX_SCRATCH_SYNC_INDEX_ENTRIES, MAX_SIBLING_ASSET_DEPTH, MAX_SIBLING_ASSET_FILES,
    MAX_SIBLING_ASSET_PATH_BYTES, MAX_SIBLING_ASSET_TOTAL_BYTES, MAX_SOURCE_FILE_BYTES,
    MAX_SOURCE_SNIPPET_BYTES, MAX_TEST_TABLE_BYTES, MAX_TEST_TABLE_ENTRIES,
    MAX_TEST_TARGET_NAME_BYTES, MAX_TEST_TARGETS, MAX_TIMEOUT_MULTIPLIER,
    MAX_WORKSPACE_MUTANT_SITES, ReadBoundedError, read_bounded, read_bounded_utf8,
};
pub use path::{
    SAFE_SCRATCH_FILE_MODE_MASK, WorkspaceRelPath, create_confined_dir_all,
    ensure_confined_cache_gitignore, is_symlink_or_reparse,
    normalize_workspace_internal_absolute_path, open_confined_append, open_confined_dir,
    open_confined_lock_file, open_confined_readonly, open_confined_truncate_writable,
    open_confined_truncate_writable_owner_only, open_confined_truncate_writable_with_mode,
    open_confined_truncate_writable_with_owner_exec, sanitize_scratch_file_mode,
    validate_confined_dir_root, validate_no_symlink_components,
    validate_parent_no_symlink_components,
};
pub use patterns::{
    ExcludeFilePattern, ExcludeRegexPattern, IncludeRegexPattern, MAX_EXCLUDE_PATTERNS,
    MAX_GLOB_WILDCARD_TOKENS, MAX_PATTERN_BYTES, MAX_PATTERN_NEST_LIMIT, MAX_PATTERN_REGEX_BYTES,
    TestFilterPattern, validate_exclude_file_confinement,
};
pub use prune::{
    AttributionSpan, FileAttributionMap, FnValuePrologueContext, MutantSpanKind, MutatedFnScope,
    PruneResplicer, RespliceResult, Stage2MutantPatch, StrippedConstFnContext, StrippedConstFnKey,
    WorkspaceAttributionMap,
};
pub use report::{
    BaselineSummary, BaselineVerificationOutcome, CACHE_ENTRY_SCHEMA_VERSION, CacheEntry,
    ConstFallbackSummary, DEFAULT_SCORE_FORMULA, DryRunPreview, ExcludedTargetsSummary,
    MAX_JSON_NESTING_DEPTH, OUTCOME_SCHEMA_VERSION, OutcomeRecord, OutcomeSink,
    PreviewCandidateMutant, PreviewExcludedSite, REPORT_SCHEMA_VERSION, ReachGraph, RespliceHook,
    RunReport, RunScope, SCORE_SERIES_SCHEMA_VERSION, ScoreSeriesBreak, ScoreSeriesSnapshot,
    SkipsByCategory, TIMEOUT_AS_CAUGHT_SCORE_FORMULA, TestBaselineTiming, UserExclusionSummary,
    VerdictSummary, VerificationGate, WeakMutationSummary, compute_viable_set_digest,
    evaluate_run_exit_code, evaluate_run_exit_code_with_policy, exceeds_json_depth_limit,
    score_formula_for_policy,
};
pub use sanitize::{
    REDACTED_EXTERNAL_PATH, REDACTED_SECRET, normalize_relative_posix_paths_in_text,
    sanitize_diagnostic_default, sanitize_diagnostic_fragment, sanitize_diagnostic_with_paths,
    sanitize_diagnostic_with_roots, sanitize_multiline_diagnostic_with_paths, scrub_host_path,
    scrub_host_paths_in_text, scrub_host_paths_in_text_with_roots, scrub_secret_patterns,
    strip_backtrace_lines,
};
pub use scratch_index::{
    SCRATCH_SYNC_INDEX_SCHEMA_VERSION, ScratchSyncEntry, ScratchSyncFileStat, ScratchSyncIndex,
};
pub use test_table::{
    ExpansionBudget, IndexedOutcomeRecord, OutcomeFileLine, TestNameTable, TestTableChunk,
};
pub use warm_snapshot::{
    WARM_INDEX_SCHEMA_VERSION, WarmCompiledBinaryWire, WarmCompiledScratchWire,
    WarmDiscoveredTestWire, WarmRunSnapshotWire, WarmViableMutantWire,
};
