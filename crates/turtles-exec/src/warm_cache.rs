//! Auditable pre-build warm-cache scope snapshot store and resolution.
//!
//! Persists compact scope-keyed warm-run metadata under
//! `<cache_dir>/v1/warm-<scope_hash16>.json` synchronized by persistent
//! never-unlinked `<cache_dir>/v1/warm-<scope_hash16>.lock` sidecars.
//! Pre-build resolution validates live workspace and sibling sources, toolchain
//! metadata, lockfile state, and every touched `.ndjson` verdict shard quietly
//! before committing hits onto a [`VerdictCacheSession`].

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::Path;

use serde_json::{Map as JsonMap, Value as JsonValue};
use tracing::{info_span, warn};
use turtles_model::{
    BaselineSummary, CacheKey, CanonicalTestKey, DEFAULT_MAX_DIAGNOSTIC_BYTES, EquivalentsLedger,
    Fingerprint, FramedHasher, MAX_JSON_NESTING_DEPTH, MAX_REACH_FILE_BYTES, MutantId,
    OUTCOME_SCHEMA_VERSION, OutcomeRecord, PathContainmentError, ReadBoundedError, SchemaError,
    ShardSpec, SkipsByCategory, TurtlesError, UserExclusionSummary, Verdict, WorkspaceRelPath,
    exceeds_json_depth_limit, is_symlink_or_reparse, open_confined_lock_file,
    open_confined_readonly, read_bounded, sanitize_diagnostic_fragment,
};

use crate::cache::{
    CACHE_FORMAT_VERSION, CACHE_V1_SUBDIR, CacheKeyEnvironment, CacheMetrics, CacheShardDescriptor,
    ShardSnapshot, VerdictCacheSession, VerdictCacheStore, compute_verdict_cache_key,
    hash_normalized_cargo_lock, hash_reaching_test_inputs_from_packages,
    hash_workspace_and_sibling_sources, shard_for_workspace_file, write_and_persist_bytes,
};
use crate::shard::{ShardMutantEntry, ShardPartition, partition_viable_mutants};
use crate::workspace::TargetWorkspace;
use crate::{ExecError, os_type_label};

/// On-disk schema version for `<cache_dir>/v1/warm-<scope_hash16>.json`.
pub const WARM_INDEX_SCHEMA_VERSION: u32 = 5;

fn clean_diag(raw: &str) -> String {
    sanitize_diagnostic_fragment(raw, DEFAULT_MAX_DIAGNOSTIC_BYTES)
}

/// Computes a deterministic length-framed BLAKE3 digest over an optional
/// [`EquivalentsLedger`], returning `None` when no ledger is active.
pub fn hash_equivalents_ledger(ledger: Option<&EquivalentsLedger>) -> Option<CacheKey> {
    let ledger = ledger?;
    let mut entries = ledger.entries.clone();
    entries.sort_by(|a, b| a.fingerprint.cmp(&b.fingerprint));

    let mut hasher = FramedHasher::new("turtles:equivalents-scope:v1");
    hasher
        .update_u32(ledger.schema_version)
        .update_u64(entries.len() as u64);
    for entry in &entries {
        hasher
            .update_str(entry.fingerprint.as_str())
            .update_str(&entry.reason)
            .update_opt_str(entry.file.as_ref().map(WorkspaceRelPath::as_str))
            .update_opt_str(entry.package.as_deref())
            .update_opt_str(entry.operator.as_deref());
    }
    Some(hasher.finalize_cache_key())
}

/// Scope descriptor hashing all run-shaping inputs except `shard` and `jobs`,
/// so one clean run warms every shard slice and worker count for that scope.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WarmScopeDescriptor {
    pub selected_packages: Vec<String>,
    pub build_packages: Vec<String>,
    pub test_packages: Vec<String>,
    pub test_workspace: bool,
    pub features: Vec<String>,
    pub all_features: bool,
    pub no_default_features: bool,
    pub selected_files: Vec<WorkspaceRelPath>,
    pub exclude_files: Vec<String>,
    pub exclude_re: Vec<String>,
    pub test_filters: Vec<String>,
    pub exclude_tests: Vec<String>,
    pub is_scoped: bool,
    pub allow_unsafe: bool,
    pub exclude_flaky: bool,
    pub max_prune_iterations: u32,
    pub max_mutants: Option<u32>,
    pub timeout_multiplier_bits: u64,
    pub min_timeout_ms: u64,
    pub diff_scoped: bool,
    pub diff_scope_blake3: Option<CacheKey>,
    pub equivalents_blake3: Option<CacheKey>,
}

impl WarmScopeDescriptor {
    /// Computes the deterministic length-framed BLAKE3 key for this scope.
    pub fn scope_key(&self) -> CacheKey {
        let selected_packages: BTreeSet<&str> =
            self.selected_packages.iter().map(String::as_str).collect();
        let build_packages: BTreeSet<&str> =
            self.build_packages.iter().map(String::as_str).collect();
        let test_packages: BTreeSet<&str> = self.test_packages.iter().map(String::as_str).collect();
        let features: BTreeSet<&str> = self.features.iter().map(String::as_str).collect();
        let selected_files: BTreeSet<&str> = self
            .selected_files
            .iter()
            .map(WorkspaceRelPath::as_str)
            .collect();
        let exclude_files: BTreeSet<&str> = self.exclude_files.iter().map(String::as_str).collect();
        let exclude_re: BTreeSet<&str> = self.exclude_re.iter().map(String::as_str).collect();
        let test_filters: BTreeSet<&str> = self.test_filters.iter().map(String::as_str).collect();
        let exclude_tests: BTreeSet<&str> = self.exclude_tests.iter().map(String::as_str).collect();

        let mut hasher = FramedHasher::new("turtles:warm-scope:v1");
        hasher.update_u64(selected_packages.len() as u64);
        for pkg in selected_packages {
            hasher.update_str(pkg);
        }
        hasher.update_u64(build_packages.len() as u64);
        for pkg in build_packages {
            hasher.update_str(pkg);
        }
        hasher
            .update_u32(u32::from(self.test_workspace))
            .update_u64(test_packages.len() as u64);
        for pkg in test_packages {
            hasher.update_str(pkg);
        }
        hasher
            .update_u32(u32::from(self.all_features))
            .update_u32(u32::from(self.no_default_features))
            .update_u64(features.len() as u64);
        for feat in features {
            hasher.update_str(feat);
        }
        hasher.update_u64(selected_files.len() as u64);
        for file in selected_files {
            hasher.update_str(file);
        }
        hasher.update_u64(exclude_files.len() as u64);
        for pat in exclude_files {
            hasher.update_str(pat);
        }
        hasher.update_u64(exclude_re.len() as u64);
        for pat in exclude_re {
            hasher.update_str(pat);
        }
        hasher.update_u64(test_filters.len() as u64);
        for pat in test_filters {
            hasher.update_str(pat);
        }
        hasher.update_u64(exclude_tests.len() as u64);
        for pat in exclude_tests {
            hasher.update_str(pat);
        }
        hasher
            .update_u32(u32::from(self.is_scoped))
            .update_u32(u32::from(self.allow_unsafe))
            .update_u32(u32::from(self.exclude_flaky))
            .update_u32(self.max_prune_iterations);
        match self.max_mutants {
            Some(cap) => {
                hasher.update_u32(1).update_u32(cap);
            }
            None => {
                hasher.update_u32(0);
            }
        }
        hasher
            .update_u64(self.timeout_multiplier_bits)
            .update_u64(self.min_timeout_ms)
            .update_u32(u32::from(self.diff_scoped))
            .update_opt_str(self.diff_scope_blake3.as_ref().map(CacheKey::as_str))
            .update_opt_str(self.equivalents_blake3.as_ref().map(CacheKey::as_str));
        hasher.finalize_cache_key()
    }

    pub fn scope_hash16(&self) -> String {
        self.scope_key().as_str()[..16].to_owned()
    }

    pub fn snapshot_rel_path(&self) -> WorkspaceRelPath {
        WorkspaceRelPath::try_from(format!(
            "{CACHE_V1_SUBDIR}/warm-{}.json",
            self.scope_hash16()
        ))
        .expect("warm snapshot filename is always a valid WorkspaceRelPath")
    }

    pub fn lock_rel_path(&self) -> WorkspaceRelPath {
        WorkspaceRelPath::try_from(format!(
            "{CACHE_V1_SUBDIR}/warm-{}.lock",
            self.scope_hash16()
        ))
        .expect("warm lock filename is always a valid WorkspaceRelPath")
    }
}

/// Persisted metadata for a single surviving viable mutant and its sorted
/// baseline-reaching test keys and owning packages.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WarmViableMutant {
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
    pub reaching_tests: Vec<CanonicalTestKey>,
    pub reaching_test_packages: Vec<String>,
}

impl WarmViableMutant {
    pub fn from_shard_entry(
        entry: &ShardMutantEntry,
        mut reaching_tests: Vec<CanonicalTestKey>,
        reaching_test_packages: Vec<String>,
    ) -> Self {
        reaching_tests.sort();
        reaching_tests.dedup();
        let pkg_set: BTreeSet<String> = reaching_test_packages.into_iter().collect();
        Self {
            mutant_id: entry.mutant_id,
            fingerprint: entry.fingerprint.clone(),
            package: entry.package.clone(),
            file: entry.file.clone(),
            byte_start: entry.byte_start,
            byte_end: entry.byte_end,
            line: entry.line,
            column: entry.column,
            end_line: entry.end_line,
            end_column: entry.end_column,
            operator: entry.operator.clone(),
            replacement: entry.replacement.clone(),
            source_snippet: entry.source_snippet.clone(),
            enclosing_item_path: entry.enclosing_item_path.clone(),
            reaching_tests,
            reaching_test_packages: pkg_set.into_iter().collect(),
        }
    }

    pub fn to_shard_entry(&self) -> ShardMutantEntry {
        ShardMutantEntry {
            mutant_id: self.mutant_id,
            fingerprint: self.fingerprint.clone(),
            package: self.package.clone(),
            file: self.file.clone(),
            byte_start: self.byte_start,
            byte_end: self.byte_end,
            line: self.line,
            column: self.column,
            end_line: self.end_line,
            end_column: self.end_column,
            operator: self.operator.clone(),
            replacement: self.replacement.clone(),
            source_snippet: self.source_snippet.clone(),
            enclosing_item_path: self.enclosing_item_path.clone(),
        }
    }

    fn to_json_value(&self) -> JsonValue {
        let mut map = JsonMap::new();
        map.insert(
            "mutant_id".to_owned(),
            JsonValue::from(self.mutant_id.get()),
        );
        map.insert(
            "fingerprint".to_owned(),
            JsonValue::String(self.fingerprint.as_str().to_owned()),
        );
        map.insert(
            "package".to_owned(),
            JsonValue::String(self.package.clone()),
        );
        map.insert(
            "file".to_owned(),
            JsonValue::String(self.file.as_str().to_owned()),
        );
        map.insert(
            "byte_start".to_owned(),
            JsonValue::from(self.byte_start as u64),
        );
        map.insert("byte_end".to_owned(), JsonValue::from(self.byte_end as u64));
        map.insert("line".to_owned(), JsonValue::from(self.line));
        map.insert(
            "column".to_owned(),
            self.column.map_or(JsonValue::Null, JsonValue::from),
        );
        map.insert(
            "end_line".to_owned(),
            self.end_line.map_or(JsonValue::Null, JsonValue::from),
        );
        map.insert(
            "end_column".to_owned(),
            self.end_column.map_or(JsonValue::Null, JsonValue::from),
        );
        map.insert(
            "operator".to_owned(),
            JsonValue::String(self.operator.clone()),
        );
        map.insert(
            "replacement".to_owned(),
            JsonValue::String(self.replacement.clone()),
        );
        map.insert(
            "source_snippet".to_owned(),
            JsonValue::String(self.source_snippet.clone()),
        );
        map.insert(
            "enclosing_item_path".to_owned(),
            JsonValue::String(self.enclosing_item_path.clone()),
        );
        map.insert(
            "reaching_tests".to_owned(),
            JsonValue::Array(
                self.reaching_tests
                    .iter()
                    .map(|k| JsonValue::String(k.as_str().to_owned()))
                    .collect(),
            ),
        );
        map.insert(
            "reaching_test_packages".to_owned(),
            JsonValue::Array(
                self.reaching_test_packages
                    .iter()
                    .map(|p| JsonValue::String(p.clone()))
                    .collect(),
            ),
        );
        JsonValue::Object(map)
    }

    fn from_json_value(value: JsonValue) -> Result<Self, &'static str> {
        let JsonValue::Object(mut map) = value else {
            return Err("invalid_field");
        };
        let raw_id = take_u32(&mut map, "mutant_id")?;
        let mutant_id = MutantId::try_from(raw_id).map_err(|_| "invalid_field")?;
        let fingerprint = take_fingerprint(&mut map, "fingerprint")?;
        let package = take_non_empty_string(&mut map, "package")?;
        let file = WorkspaceRelPath::try_from(take_non_empty_string(&mut map, "file")?)
            .map_err(|_| "invalid_field")?;
        let byte_start = take_usize(&mut map, "byte_start")?;
        let byte_end = take_usize(&mut map, "byte_end")?;
        if byte_end < byte_start {
            return Err("invalid_field");
        }
        let line = take_u32(&mut map, "line")?;
        if line == 0 {
            return Err("invalid_field");
        }
        let column = take_opt_u32(&mut map, "column")?;
        let end_line = take_opt_u32(&mut map, "end_line")?;
        let end_column = take_opt_u32(&mut map, "end_column")?;
        let operator = take_non_empty_string(&mut map, "operator")?;
        let replacement = take_string(&mut map, "replacement")?;
        let source_snippet = take_string(&mut map, "source_snippet")?;
        if source_snippet.len() > turtles_model::MAX_SOURCE_SNIPPET_BYTES
            || source_snippet.chars().any(|c| {
                let code = u32::from(c);
                code < 0x20 || code == 0x7f || (0x80..=0x9f).contains(&code)
            })
        {
            return Err("invalid_field");
        }
        let enclosing_item_path = take_string(&mut map, "enclosing_item_path")?;
        if enclosing_item_path.len() > turtles_model::MAX_ENCLOSING_ITEM_PATH_BYTES
            || enclosing_item_path.chars().any(|c| {
                let code = u32::from(c);
                code < 0x20 || code == 0x7f || (0x80..=0x9f).contains(&code)
            })
        {
            return Err("invalid_field");
        }
        let reaching_tests = take_test_key_vec(&mut map, "reaching_tests")?;
        let reaching_test_packages = take_string_vec(&mut map, "reaching_test_packages")?;

        if !map.is_empty() {
            return Err("unknown_field");
        }

        Ok(Self {
            mutant_id,
            fingerprint,
            package,
            file,
            byte_start,
            byte_end,
            line,
            column,
            end_line,
            end_column,
            operator,
            replacement,
            source_snippet,
            enclosing_item_path,
            reaching_tests,
            reaching_test_packages,
        })
    }
}

/// Complete auditable warm-run metadata snapshot stored at
/// `<cache_dir>/v1/warm-<scope_hash16>.json`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WarmRunSnapshot {
    pub schema_version: u32,
    pub cache_format_version: u32,
    pub turtles_version: String,
    pub skip_rule_version: u32,
    pub report_schema_version: u32,
    pub scope_key: CacheKey,
    pub rustc_version_verbose: String,
    pub target_triple: String,
    pub cargo_profile: String,
    pub sorted_cargo_features: Vec<String>,
    pub all_features: bool,
    pub no_default_features: bool,
    pub test_packages: Vec<String>,
    pub test_workspace: bool,
    pub encoded_rustflags_blake3: CacheKey,
    pub has_lockfile: bool,
    pub cargo_lock_blake3: CacheKey,
    pub combined_sources_blake3: CacheKey,
    pub diff_scoped: bool,
    pub baseline_summary: BaselineSummary,
    pub skips_by_category: SkipsByCategory,
    pub excluded_inline_test_items: u64,
    pub user_exclusions: UserExclusionSummary,
    pub unviable_outcomes: Vec<OutcomeRecord>,
    pub equivalent_outcomes: Vec<OutcomeRecord>,
    pub viable_mutants: Vec<WarmViableMutant>,
}

impl WarmRunSnapshot {
    /// Serializes this snapshot into compact UTF-8 JSON bytes terminated with `\n`.
    pub fn to_json_bytes(&self) -> Result<Vec<u8>, ExecError> {
        let mut map = JsonMap::new();
        map.insert(
            "schema_version".to_owned(),
            JsonValue::from(self.schema_version),
        );
        map.insert(
            "cache_format_version".to_owned(),
            JsonValue::from(self.cache_format_version),
        );
        map.insert(
            "turtles_version".to_owned(),
            JsonValue::String(self.turtles_version.clone()),
        );
        map.insert(
            "skip_rule_version".to_owned(),
            JsonValue::from(self.skip_rule_version),
        );
        map.insert(
            "report_schema_version".to_owned(),
            JsonValue::from(self.report_schema_version),
        );
        map.insert(
            "scope_key".to_owned(),
            JsonValue::String(self.scope_key.as_str().to_owned()),
        );
        map.insert(
            "rustc_version_verbose".to_owned(),
            JsonValue::String(self.rustc_version_verbose.clone()),
        );
        map.insert(
            "target_triple".to_owned(),
            JsonValue::String(self.target_triple.clone()),
        );
        map.insert(
            "cargo_profile".to_owned(),
            JsonValue::String(self.cargo_profile.clone()),
        );
        let mut features_json = Vec::with_capacity(self.sorted_cargo_features.len());
        for feat in &self.sorted_cargo_features {
            features_json.push(JsonValue::String(feat.clone()));
        }
        map.insert(
            "sorted_cargo_features".to_owned(),
            JsonValue::Array(features_json),
        );
        map.insert(
            "all_features".to_owned(),
            JsonValue::Bool(self.all_features),
        );
        map.insert(
            "no_default_features".to_owned(),
            JsonValue::Bool(self.no_default_features),
        );
        let mut test_packages_json = Vec::with_capacity(self.test_packages.len());
        for pkg in &self.test_packages {
            test_packages_json.push(JsonValue::String(pkg.clone()));
        }
        map.insert(
            "test_packages".to_owned(),
            JsonValue::Array(test_packages_json),
        );
        map.insert(
            "test_workspace".to_owned(),
            JsonValue::Bool(self.test_workspace),
        );
        map.insert(
            "encoded_rustflags_blake3".to_owned(),
            JsonValue::String(self.encoded_rustflags_blake3.as_str().to_owned()),
        );
        map.insert(
            "has_lockfile".to_owned(),
            JsonValue::Bool(self.has_lockfile),
        );
        map.insert(
            "cargo_lock_blake3".to_owned(),
            JsonValue::String(self.cargo_lock_blake3.as_str().to_owned()),
        );
        map.insert(
            "combined_sources_blake3".to_owned(),
            JsonValue::String(self.combined_sources_blake3.as_str().to_owned()),
        );
        map.insert("diff_scoped".to_owned(), JsonValue::Bool(self.diff_scoped));
        map.insert(
            "baseline_summary".to_owned(),
            serde_json::to_value(&self.baseline_summary).map_err(map_serde_err)?,
        );
        map.insert(
            "skips_by_category".to_owned(),
            serde_json::to_value(self.skips_by_category).map_err(map_serde_err)?,
        );
        map.insert(
            "excluded_inline_test_items".to_owned(),
            JsonValue::from(self.excluded_inline_test_items),
        );
        let mut ux_map = JsonMap::new();
        ux_map.insert(
            "files_excluded".to_owned(),
            JsonValue::from(self.user_exclusions.files_excluded),
        );
        ux_map.insert(
            "file_sites_excluded".to_owned(),
            JsonValue::from(self.user_exclusions.file_sites_excluded),
        );
        ux_map.insert(
            "regex_sites_excluded".to_owned(),
            JsonValue::from(self.user_exclusions.regex_sites_excluded),
        );
        map.insert("user_exclusions".to_owned(), JsonValue::Object(ux_map));
        map.insert(
            "unviable_outcomes".to_owned(),
            serde_json::to_value(&self.unviable_outcomes).map_err(map_serde_err)?,
        );
        map.insert(
            "equivalent_outcomes".to_owned(),
            serde_json::to_value(&self.equivalent_outcomes).map_err(map_serde_err)?,
        );
        map.insert(
            "viable_mutants".to_owned(),
            JsonValue::Array(
                self.viable_mutants
                    .iter()
                    .map(WarmViableMutant::to_json_value)
                    .collect(),
            ),
        );

        let mut bytes = serde_json::to_vec(&JsonValue::Object(map)).map_err(map_serde_err)?;
        bytes.push(b'\n');
        if bytes.len() > MAX_REACH_FILE_BYTES {
            return Err(ExecError::Model(TurtlesError::Schema(
                SchemaError::InputTooLarge {
                    limit_bytes: MAX_REACH_FILE_BYTES,
                },
            )));
        }
        Ok(bytes)
    }

    /// Parses and validates a warm snapshot fail-closed, rejecting oversized inputs,
    /// excessive JSON nesting depth, invalid records, and unknown fields.
    pub fn from_json_bytes(bytes: &[u8]) -> Result<Self, &'static str> {
        if bytes.len() > MAX_REACH_FILE_BYTES {
            return Err("oversized");
        }
        if exceeds_json_depth_limit(bytes, MAX_JSON_NESTING_DEPTH) {
            return Err("depth_limit");
        }
        let value: JsonValue = serde_json::from_slice(bytes).map_err(|_| "invalid_json")?;
        let JsonValue::Object(mut map) = value else {
            return Err("not_object");
        };

        let schema_version = take_u32(&mut map, "schema_version")?;
        if schema_version != WARM_INDEX_SCHEMA_VERSION {
            return Err("unsupported_schema_version");
        }
        let cache_format_version = take_u32(&mut map, "cache_format_version")?;
        let turtles_version = take_non_empty_string(&mut map, "turtles_version")?;
        let skip_rule_version = take_u32(&mut map, "skip_rule_version")?;
        let report_schema_version = take_u32(&mut map, "report_schema_version")?;
        let scope_key = take_cache_key(&mut map, "scope_key")?;
        let rustc_version_verbose = take_non_empty_string(&mut map, "rustc_version_verbose")?;
        let target_triple = take_non_empty_string(&mut map, "target_triple")?;
        let cargo_profile = take_non_empty_string(&mut map, "cargo_profile")?;
        let sorted_cargo_features = take_string_vec(&mut map, "sorted_cargo_features")?;
        let all_features = take_bool(&mut map, "all_features")?;
        let no_default_features = take_bool(&mut map, "no_default_features")?;
        let test_packages = take_string_vec(&mut map, "test_packages")?;
        let test_workspace = take_bool(&mut map, "test_workspace")?;
        let encoded_rustflags_blake3 = take_cache_key(&mut map, "encoded_rustflags_blake3")?;
        let has_lockfile = take_bool(&mut map, "has_lockfile")?;
        let cargo_lock_blake3 = take_cache_key(&mut map, "cargo_lock_blake3")?;
        let combined_sources_blake3 = take_cache_key(&mut map, "combined_sources_blake3")?;
        let diff_scoped = take_bool(&mut map, "diff_scoped")?;

        let baseline_val = map.remove("baseline_summary").ok_or("invalid_field")?;
        let baseline_summary: BaselineSummary =
            serde_json::from_value(baseline_val).map_err(|_| "invalid_field")?;
        let skips_val = map.remove("skips_by_category").ok_or("invalid_field")?;
        let skips_by_category: SkipsByCategory =
            serde_json::from_value(skips_val).map_err(|_| "invalid_field")?;
        let excluded_inline_test_items = take_u64(&mut map, "excluded_inline_test_items")?;
        let user_exclusions = match map.remove("user_exclusions") {
            Some(JsonValue::Object(mut ux_map)) => {
                let files_excluded = take_u64(&mut ux_map, "files_excluded")?;
                let file_sites_excluded = take_u64(&mut ux_map, "file_sites_excluded")?;
                let regex_sites_excluded = take_u64(&mut ux_map, "regex_sites_excluded")?;
                if !ux_map.is_empty() {
                    return Err("unknown_field");
                }
                UserExclusionSummary {
                    files_excluded,
                    file_sites_excluded,
                    regex_sites_excluded,
                }
            }
            Some(_) => return Err("invalid_field"),
            None => UserExclusionSummary::default(),
        };

        let unviable_val = map.remove("unviable_outcomes").ok_or("invalid_field")?;
        let unviable_outcomes: Vec<OutcomeRecord> =
            serde_json::from_value(unviable_val).map_err(|_| "invalid_field")?;
        for rec in &unviable_outcomes {
            if rec.validate().is_err() || rec.verdict != Verdict::Unviable {
                return Err("invalid_field");
            }
        }

        let equiv_val = map.remove("equivalent_outcomes").ok_or("invalid_field")?;
        let equivalent_outcomes: Vec<OutcomeRecord> =
            serde_json::from_value(equiv_val).map_err(|_| "invalid_field")?;
        for rec in &equivalent_outcomes {
            if rec.validate().is_err() || rec.verdict != Verdict::Equivalent {
                return Err("invalid_field");
            }
        }

        let viable_val = map.remove("viable_mutants").ok_or("invalid_field")?;
        let JsonValue::Array(viable_arr) = viable_val else {
            return Err("invalid_field");
        };
        let mut viable_mutants = Vec::with_capacity(viable_arr.len());
        let mut seen_ids = BTreeSet::new();
        for item in viable_arr {
            let mutant = WarmViableMutant::from_json_value(item)?;
            if !seen_ids.insert(mutant.mutant_id) {
                return Err("duplicate_mutant_id");
            }
            viable_mutants.push(mutant);
        }

        if !map.is_empty() {
            return Err("unknown_field");
        }

        Ok(Self {
            schema_version,
            cache_format_version,
            turtles_version,
            skip_rule_version,
            report_schema_version,
            scope_key,
            rustc_version_verbose,
            target_triple,
            cargo_profile,
            sorted_cargo_features,
            all_features,
            no_default_features,
            test_packages,
            test_workspace,
            encoded_rustflags_blake3,
            has_lockfile,
            cargo_lock_blake3,
            combined_sources_blake3,
            diff_scoped,
            baseline_summary,
            skips_by_category,
            excluded_inline_test_items,
            user_exclusions,
            unviable_outcomes,
            equivalent_outcomes,
            viable_mutants,
        })
    }
}

/// Inputs required to attempt pre-build warm-cache resolution.
pub struct WarmProbeRequest<'a> {
    pub workspace: &'a TargetWorkspace,
    pub cache_dir: &'a WorkspaceRelPath,
    pub output_dir: &'a WorkspaceRelPath,
    pub scope: &'a WarmScopeDescriptor,
    pub shard: Option<ShardSpec>,
    pub rustc_version_verbose: &'a str,
    pub target_triple: &'a str,
    pub cargo_profile: &'a str,
    pub sorted_cargo_features: &'a [String],
    pub all_features: bool,
    pub no_default_features: bool,
    pub encoded_rustflags_blake3: &'a CacheKey,
    pub skip_rule_version: u32,
    pub report_schema_version: u32,
    pub metrics: Option<&'a CacheMetrics>,
}

/// Verified 100%-cache-hit resolution ready for report finalization without
/// preparing scratch, rebuilding, or executing any test binary.
#[derive(Debug, Clone)]
pub struct WarmCacheResolution {
    pub partition: ShardPartition,
    pub baseline_summary: BaselineSummary,
    pub skips_by_category: SkipsByCategory,
    pub excluded_inline_test_items: u64,
    pub user_exclusions: UserExclusionSummary,
    pub diff_scoped: bool,
    pub unviable_outcomes: Vec<OutcomeRecord>,
    pub equivalent_outcomes: Vec<OutcomeRecord>,
    pub viable_outcomes: Vec<OutcomeRecord>,
    pub cache_hits: u64,
}

/// Outcome of [`resolve_warm_cache_prebuild`].
#[derive(Debug, Clone)]
pub enum WarmProbeOutcome {
    Hit(Box<WarmCacheResolution>),
    Fallback,
}

/// Atomically persists a [`WarmRunSnapshot`] under `<cache_dir>/v1/warm-<scope_hash16>.json`
/// guarded by persistent `<cache_dir>/v1/warm-<scope_hash16>.lock`.
pub fn persist_warm_snapshot(
    workspace_root: &Path,
    cache_dir: &WorkspaceRelPath,
    scope: &WarmScopeDescriptor,
    snapshot: &WarmRunSnapshot,
    metrics: Option<&CacheMetrics>,
) -> Result<(), ExecError> {
    let store = VerdictCacheStore::open(workspace_root, cache_dir, metrics.cloned())?;
    let payload = snapshot.to_json_bytes()?;
    let lock_rel = scope.lock_rel_path();
    let snap_rel = scope.snapshot_rel_path();
    let snap_abs = snap_rel.to_confined_path(store.cache_root());

    let lock_file = open_warm_lock(&store, &lock_rel, metrics)?;
    if let Err(err) = lock_file.lock() {
        return Err(ExecError::ScratchIo {
            path: lock_rel.as_str().to_owned(),
            kind: err.kind(),
        });
    }

    if let Ok(meta) = fs::symlink_metadata(&snap_abs)
        && is_symlink_or_reparse(&meta)
    {
        let _ = lock_file.unlock();
        drop(lock_file);
        if let Some(m) = metrics {
            m.record_confinement_rejected("warm_index");
        }
        return Err(ExecError::Model(TurtlesError::PathContainment(
            PathContainmentError::SymlinkDetected {
                path: snap_rel.as_str().to_owned(),
            },
        )));
    }

    let write_res = write_and_persist_bytes(store.v1_dir(), &snap_abs, &payload);
    let _ = lock_file.unlock();
    drop(lock_file);

    if let Err(err) = write_res {
        if let Some(m) = metrics {
            m.record_atomic_persist_error("warm_index", "warm_index_persist_failed");
        }
        warn!(
            path = %snap_rel,
            artifact = "warm_index",
            reason = %clean_diag(&err.to_string()),
            "failed to persist warm-cache scope snapshot"
        );
    }

    Ok(())
}

/// Attempts auditable pre-build warm-cache resolution against `<cache_dir>/v1/`.
///
/// Never creates directories when absent, validates all workspace/sibling sources
/// and every touched `.ndjson` shard quietly before committing, and emits zero
/// `turtles.cache.verdicts_total` lookups on fallback.
pub fn resolve_warm_cache_prebuild(
    req: &WarmProbeRequest<'_>,
) -> Result<WarmProbeOutcome, ExecError> {
    let Some(store) = VerdictCacheStore::open_existing_readonly(
        &req.workspace.root,
        req.cache_dir,
        req.metrics.cloned(),
    )?
    else {
        return Ok(WarmProbeOutcome::Fallback);
    };

    let Some(snapshot) = load_warm_snapshot(&store, req.scope, req.metrics)? else {
        return Ok(WarmProbeOutcome::Fallback);
    };

    if !snapshot_matches_metadata(&snapshot, req) {
        return Ok(WarmProbeOutcome::Fallback);
    }

    let source_snapshot = hash_workspace_and_sibling_sources(
        req.workspace,
        req.cache_dir,
        req.output_dir,
        req.metrics,
    )?;
    if snapshot.combined_sources_blake3 != source_snapshot.combined_sources_blake3 {
        return Ok(WarmProbeOutcome::Fallback);
    }

    let cargo_lock_blake3 = if req.workspace.has_lockfile {
        let live_lock = hash_normalized_cargo_lock(req.workspace, None)?;
        if live_lock != snapshot.cargo_lock_blake3 {
            return Ok(WarmProbeOutcome::Fallback);
        }
        live_lock
    } else {
        snapshot.cargo_lock_blake3.clone()
    };

    let candidates: Vec<ShardMutantEntry> = snapshot
        .viable_mutants
        .iter()
        .map(WarmViableMutant::to_shard_entry)
        .collect();
    let partition = partition_viable_mutants(candidates, req.shard);
    if partition.selected.is_empty() {
        return Ok(WarmProbeOutcome::Fallback);
    }

    let mutants_by_id: BTreeMap<MutantId, &WarmViableMutant> = snapshot
        .viable_mutants
        .iter()
        .map(|m| (m.mutant_id, m))
        .collect();

    let mut member_dir_prefixes = BTreeMap::new();
    for member in &req.workspace.members {
        let prefix = match member.manifest_rel.parent() {
            Some(p) => p.as_str().to_owned(),
            None => String::new(),
        };
        member_dir_prefixes.insert(member.name.clone(), prefix);
    }

    let sorted_features: Vec<String> = req
        .sorted_cargo_features
        .iter()
        .cloned()
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    let build_packages = if req.scope.is_scoped {
        let canonical: BTreeSet<String> = req.scope.build_packages.iter().cloned().collect();
        canonical.into_iter().collect()
    } else {
        Vec::new()
    };

    let test_packages: Vec<String> = req
        .scope
        .test_packages
        .iter()
        .cloned()
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();

    let env = CacheKeyEnvironment {
        cache_format_version: CACHE_FORMAT_VERSION,
        turtles_version: env!("CARGO_PKG_VERSION").to_owned(),
        rustc_version_verbose: req.rustc_version_verbose.to_owned(),
        target_triple: req.target_triple.to_owned(),
        cargo_profile: req.cargo_profile.to_owned(),
        sorted_cargo_features: sorted_features,
        all_features: req.all_features,
        no_default_features: req.no_default_features,
        encoded_rustflags_blake3: req.encoded_rustflags_blake3.clone(),
        cargo_lock_blake3,
        source_snapshot,
        member_dir_prefixes,
        build_packages,
        test_packages,
        test_workspace: req.scope.test_workspace,
        exclude_files: req
            .scope
            .exclude_files
            .iter()
            .cloned()
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect(),
        exclude_re: req
            .scope
            .exclude_re
            .iter()
            .cloned()
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect(),
        test_filters: req
            .scope
            .test_filters
            .iter()
            .cloned()
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect(),
        exclude_tests: req
            .scope
            .exclude_tests
            .iter()
            .cloned()
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect(),
    };

    let mut peeked_shards: BTreeMap<String, ShardSnapshot> = BTreeMap::new();
    let mut mutant_shards: BTreeMap<MutantId, CacheShardDescriptor> = BTreeMap::new();
    let mut planned_hits: Vec<(&WarmViableMutant, CacheShardDescriptor, CacheKey)> =
        Vec::with_capacity(partition.selected.len());

    for entry in &partition.selected {
        let Some(&mutant) = mutants_by_id.get(&entry.mutant_id) else {
            return Ok(WarmProbeOutcome::Fallback);
        };
        let shard = shard_for_workspace_file(req.workspace, &mutant.package, &mutant.file);
        let stem = shard.shard_stem();
        if !peeked_shards.contains_key(&stem) {
            let loaded = store.load_shard_quiet(&shard)?;
            if loaded.corrupt_lines > 0 {
                return Ok(WarmProbeOutcome::Fallback);
            }
            peeked_shards.insert(stem.clone(), loaded);
        }

        let cache_key = compute_warm_mutant_key(&env, mutant);
        let Some(cached_entry) = peeked_shards
            .get(&stem)
            .and_then(|snap| snap.entries.get(&cache_key))
        else {
            return Ok(WarmProbeOutcome::Fallback);
        };
        if !cached_entry.verdict.is_cacheable()
            || cached_entry.validate().is_err()
            || cached_entry.fingerprint != mutant.fingerprint
        {
            return Ok(WarmProbeOutcome::Fallback);
        }

        mutant_shards.insert(mutant.mutant_id, shard.clone());
        planned_hits.push((mutant, shard, cache_key));
    }

    let mut session =
        VerdictCacheSession::from_snapshot_parts(store, env, mutant_shards, peeked_shards);
    let mut viable_outcomes = Vec::with_capacity(planned_hits.len());

    for (mutant, shard, cache_key) in planned_hits {
        {
            let _key_span = info_span!(
                "cache.key_compute",
                "otel.kind" = "internal",
                "os.type" = os_type_label(),
                mutant_id = u64::from(mutant.mutant_id.get()),
                fingerprint = %mutant.fingerprint,
                encoded_rustflags_blake3 = %session.environment().encoded_rustflags_blake3,
                cache_key = %cache_key,
            )
            .entered();
        }
        let lookup = session.lookup_with_reason(&shard, &cache_key, Some(&mutant.fingerprint))?;
        let Some(entry) = lookup.entry else {
            return Ok(WarmProbeOutcome::Fallback);
        };
        viable_outcomes.push(OutcomeRecord {
            schema_version: OUTCOME_SCHEMA_VERSION,
            mutant_id: Some(mutant.mutant_id),
            fingerprint: mutant.fingerprint.clone(),
            cache_key: Some(cache_key),
            file: mutant.file.clone(),
            line: mutant.line,
            column: mutant.column,
            end_line: mutant.end_line,
            end_column: mutant.end_column,
            operator: mutant.operator.clone(),
            replacement: mutant.replacement.clone(),
            verdict: entry.verdict,
            duration_ms: entry.duration_ms,
            killing_test: entry.killing_test,
            reaching_tests: mutant.reaching_tests.clone(),
            cached: true,
            status_reason: None,
            source_snippet: (!mutant.source_snippet.is_empty())
                .then(|| mutant.source_snippet.clone()),
            enclosing_item_path: (!mutant.enclosing_item_path.is_empty())
                .then(|| mutant.enclosing_item_path.clone()),
        });
    }

    viable_outcomes.sort_by_key(|record| record.mutant_id);
    let cache_hits = viable_outcomes.len() as u64;

    Ok(WarmProbeOutcome::Hit(Box::new(WarmCacheResolution {
        partition,
        baseline_summary: snapshot.baseline_summary,
        skips_by_category: snapshot.skips_by_category,
        excluded_inline_test_items: snapshot.excluded_inline_test_items,
        user_exclusions: snapshot.user_exclusions,
        diff_scoped: snapshot.diff_scoped,
        unviable_outcomes: snapshot.unviable_outcomes,
        equivalent_outcomes: snapshot.equivalent_outcomes,
        viable_outcomes,
        cache_hits,
    })))
}

fn compute_warm_mutant_key(env: &CacheKeyEnvironment, mutant: &WarmViableMutant) -> CacheKey {
    let mutated_unit_source_blake3 = match env
        .source_snapshot
        .workspace_file_hash(mutant.file.as_str())
    {
        Some(digest) => digest.clone(),
        None => {
            let mut h = FramedHasher::new("turtles:missing-unit-source:v1");
            h.update_str(mutant.file.as_str());
            h.finalize_cache_key()
        }
    };
    let owning_packages: BTreeSet<&str> = mutant
        .reaching_test_packages
        .iter()
        .map(String::as_str)
        .collect();
    let reaching_hash = hash_reaching_test_inputs_from_packages(
        &mutant.reaching_tests,
        &owning_packages,
        &env.member_dir_prefixes,
        &env.source_snapshot,
    );
    compute_verdict_cache_key(
        env,
        &mutant.fingerprint,
        &mutant.operator,
        &mutant.replacement,
        &mutated_unit_source_blake3,
        &reaching_hash,
    )
}

fn snapshot_matches_metadata(snapshot: &WarmRunSnapshot, req: &WarmProbeRequest<'_>) -> bool {
    let expected_features: BTreeSet<&str> = req
        .sorted_cargo_features
        .iter()
        .map(String::as_str)
        .collect();
    let snapshot_features: BTreeSet<&str> = snapshot
        .sorted_cargo_features
        .iter()
        .map(String::as_str)
        .collect();
    let expected_test_packages: BTreeSet<&str> =
        req.scope.test_packages.iter().map(String::as_str).collect();
    let snapshot_test_packages: BTreeSet<&str> =
        snapshot.test_packages.iter().map(String::as_str).collect();

    snapshot.schema_version == WARM_INDEX_SCHEMA_VERSION
        && snapshot.cache_format_version == CACHE_FORMAT_VERSION
        && snapshot.turtles_version == env!("CARGO_PKG_VERSION")
        && snapshot.skip_rule_version == req.skip_rule_version
        && snapshot.report_schema_version == req.report_schema_version
        && snapshot.scope_key == req.scope.scope_key()
        && snapshot.rustc_version_verbose == req.rustc_version_verbose
        && snapshot.target_triple == req.target_triple
        && snapshot.cargo_profile == req.cargo_profile
        && snapshot_features == expected_features
        && snapshot.all_features == req.all_features
        && snapshot.no_default_features == req.no_default_features
        && snapshot_test_packages == expected_test_packages
        && snapshot.test_workspace == req.scope.test_workspace
        && snapshot.encoded_rustflags_blake3 == *req.encoded_rustflags_blake3
        && snapshot.has_lockfile == req.workspace.has_lockfile
        && snapshot.diff_scoped == req.scope.diff_scoped
        && snapshot.baseline_summary.ready
        && snapshot.baseline_summary.passed
        && snapshot.baseline_summary.failed_tests.is_empty()
}

fn open_warm_lock(
    store: &VerdictCacheStore,
    lock_rel: &WorkspaceRelPath,
    metrics: Option<&CacheMetrics>,
) -> Result<fs::File, ExecError> {
    match open_confined_lock_file(store.cache_root(), lock_rel) {
        Ok(file) => Ok(file),
        Err(err) => {
            if let Some(m) = metrics {
                m.record_confinement_rejected("cache_lock");
            }
            warn!(
                path = %lock_rel,
                artifact = "cache_lock",
                reason = %clean_diag(&err.to_string()),
                "warm-cache lock sidecar failed confinement validation"
            );
            Err(ExecError::Model(TurtlesError::PathContainment(err)))
        }
    }
}

fn load_warm_snapshot(
    store: &VerdictCacheStore,
    scope: &WarmScopeDescriptor,
    metrics: Option<&CacheMetrics>,
) -> Result<Option<WarmRunSnapshot>, ExecError> {
    let snap_rel = scope.snapshot_rel_path();
    let snap_abs = snap_rel.to_confined_path(store.cache_root());
    match fs::symlink_metadata(&snap_abs) {
        Ok(meta) => {
            if is_symlink_or_reparse(&meta) {
                if let Some(m) = metrics {
                    m.record_confinement_rejected("warm_index");
                }
                let err = PathContainmentError::SymlinkDetected {
                    path: snap_rel.as_str().to_owned(),
                };
                warn!(
                    path = %snap_rel,
                    artifact = "warm_index",
                    reason = %clean_diag(&err.to_string()),
                    "warm-cache snapshot failed confinement validation"
                );
                return Err(ExecError::Model(TurtlesError::PathContainment(err)));
            }
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(err) => {
            return Err(ExecError::ScratchIo {
                path: snap_rel.as_str().to_owned(),
                kind: err.kind(),
            });
        }
    }

    let lock_rel = scope.lock_rel_path();
    let lock_file = open_warm_lock(store, &lock_rel, metrics)?;
    if let Err(err) = lock_file.lock_shared() {
        return Err(ExecError::ScratchIo {
            path: lock_rel.as_str().to_owned(),
            kind: err.kind(),
        });
    }

    let open_res = open_confined_readonly(store.cache_root(), &snap_rel);
    let mut file = match open_res {
        Ok(file) => file,
        Err(PathContainmentError::NotFound { .. }) => {
            let _ = lock_file.unlock();
            drop(lock_file);
            return Ok(None);
        }
        Err(err) => {
            let _ = lock_file.unlock();
            drop(lock_file);
            if let Some(m) = metrics {
                m.record_confinement_rejected("warm_index");
            }
            warn!(
                path = %snap_rel,
                artifact = "warm_index",
                reason = %clean_diag(&err.to_string()),
                "warm-cache snapshot failed confinement validation"
            );
            return Err(ExecError::Model(TurtlesError::PathContainment(err)));
        }
    };

    let read_res = read_bounded(&mut file, MAX_REACH_FILE_BYTES);
    drop(file);
    let _ = lock_file.unlock();
    drop(lock_file);

    let bytes = match read_res {
        Ok(bytes) => bytes,
        Err(ReadBoundedError::LimitExceeded { limit_bytes }) => {
            if let Some(m) = metrics {
                m.record_corrupt_line("corrupt_warm_index");
            }
            warn!(
                path = %snap_rel,
                artifact = "warm_index",
                "chaos.type" = "corrupt_warm_index",
                reason = %clean_diag(&format!("warm snapshot exceeded {limit_bytes} byte limit")),
                "discarding oversized warm-cache scope snapshot; falling back to live build"
            );
            return Ok(None);
        }
        Err(ReadBoundedError::Io { kind }) => {
            if let Some(m) = metrics {
                m.record_corrupt_line("corrupt_warm_index");
            }
            warn!(
                path = %snap_rel,
                artifact = "warm_index",
                "chaos.type" = "corrupt_warm_index",
                reason = %clean_diag(&format!("warm snapshot read error ({kind})")),
                "discarding unreadable warm-cache scope snapshot; falling back to live build"
            );
            return Ok(None);
        }
        Err(ReadBoundedError::InvalidUtf8) => unreachable!("read_bounded does not check UTF-8"),
    };

    match WarmRunSnapshot::from_json_bytes(&bytes) {
        Ok(snapshot) => Ok(Some(snapshot)),
        Err(reason) => {
            let chaos_type = if reason == "depth_limit" {
                if let Some(m) = metrics {
                    m.record_json_depth_limit_rejected("warm_index");
                }
                "json_depth_limit"
            } else {
                "corrupt_warm_index"
            };
            if let Some(m) = metrics {
                m.record_corrupt_line(chaos_type);
            }
            warn!(
                path = %snap_rel,
                artifact = "warm_index",
                "chaos.type" = chaos_type,
                reason,
                "discarding corrupt warm-cache scope snapshot; falling back to live build"
            );
            Ok(None)
        }
    }
}

fn map_serde_err(err: serde_json::Error) -> ExecError {
    ExecError::Model(TurtlesError::Schema(SchemaError::ParseFailed {
        detail: err.to_string(),
    }))
}

fn take_u32(map: &mut JsonMap<String, JsonValue>, key: &str) -> Result<u32, &'static str> {
    let raw = map
        .remove(key)
        .and_then(|v| v.as_u64())
        .ok_or("invalid_field")?;
    u32::try_from(raw).map_err(|_| "invalid_field")
}

fn take_opt_u32(
    map: &mut JsonMap<String, JsonValue>,
    key: &str,
) -> Result<Option<u32>, &'static str> {
    match map.remove(key).ok_or("invalid_field")? {
        JsonValue::Null => Ok(None),
        JsonValue::Number(n) => {
            let raw = n.as_u64().ok_or("invalid_field")?;
            u32::try_from(raw).map(Some).map_err(|_| "invalid_field")
        }
        _ => Err("invalid_field"),
    }
}

fn take_u64(map: &mut JsonMap<String, JsonValue>, key: &str) -> Result<u64, &'static str> {
    map.remove(key)
        .and_then(|v| v.as_u64())
        .ok_or("invalid_field")
}

fn take_usize(map: &mut JsonMap<String, JsonValue>, key: &str) -> Result<usize, &'static str> {
    let raw = take_u64(map, key)?;
    usize::try_from(raw).map_err(|_| "invalid_field")
}

fn take_bool(map: &mut JsonMap<String, JsonValue>, key: &str) -> Result<bool, &'static str> {
    map.remove(key)
        .and_then(|v| v.as_bool())
        .ok_or("invalid_field")
}

fn take_string(map: &mut JsonMap<String, JsonValue>, key: &str) -> Result<String, &'static str> {
    match map.remove(key) {
        Some(JsonValue::String(s)) => Ok(s),
        _ => Err("invalid_field"),
    }
}

fn take_non_empty_string(
    map: &mut JsonMap<String, JsonValue>,
    key: &str,
) -> Result<String, &'static str> {
    let s = take_string(map, key)?;
    if s.is_empty() {
        return Err("invalid_field");
    }
    Ok(s)
}

fn take_cache_key(
    map: &mut JsonMap<String, JsonValue>,
    key: &str,
) -> Result<CacheKey, &'static str> {
    CacheKey::try_from(take_non_empty_string(map, key)?).map_err(|_| "invalid_field")
}

fn take_fingerprint(
    map: &mut JsonMap<String, JsonValue>,
    key: &str,
) -> Result<Fingerprint, &'static str> {
    Fingerprint::try_from(take_non_empty_string(map, key)?).map_err(|_| "invalid_field")
}

fn take_string_vec(
    map: &mut JsonMap<String, JsonValue>,
    key: &str,
) -> Result<Vec<String>, &'static str> {
    let Some(JsonValue::Array(items)) = map.remove(key) else {
        return Err("invalid_field");
    };
    let mut out = Vec::with_capacity(items.len());
    for item in items {
        let JsonValue::String(s) = item else {
            return Err("invalid_field");
        };
        out.push(s);
    }
    Ok(out)
}

fn take_test_key_vec(
    map: &mut JsonMap<String, JsonValue>,
    key: &str,
) -> Result<Vec<CanonicalTestKey>, &'static str> {
    let strings = take_string_vec(map, key)?;
    let mut out = Vec::with_capacity(strings.len());
    for raw in strings {
        let parsed = CanonicalTestKey::try_from(raw).map_err(|_| "invalid_field")?;
        out.push(parsed);
    }
    Ok(out)
}

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
mod tests {
    use std::collections::{BTreeMap, BTreeSet};
    use std::fs;
    use std::path::Path;
    use std::sync::{Arc, Weak};
    use std::time::Duration;

    use opentelemetry::metrics::MeterProvider as _;
    use opentelemetry_sdk::error::OTelSdkResult;
    use opentelemetry_sdk::metrics::data::{AggregatedMetrics, MetricData, ResourceMetrics};
    use opentelemetry_sdk::metrics::reader::MetricReader;
    use opentelemetry_sdk::metrics::{
        InstrumentKind, ManualReader, Pipeline, SdkMeterProvider, Temporality,
    };
    use turtles_model::{
        BaselineSummary, CACHE_ENTRY_SCHEMA_VERSION, CacheEntry, CacheKey, CanonicalTestKey,
        EquivalentEntry, EquivalentsLedger, Fingerprint, FramedHasher, MAX_REACH_FILE_BYTES,
        MutantId, OUTCOME_SCHEMA_VERSION, OutcomeRecord, REPORT_SCHEMA_VERSION, Rfc3339Utc,
        ShardSpec, SkipsByCategory, UserExclusionSummary, Verdict, WorkspaceRelPath,
    };

    use super::{
        WARM_INDEX_SCHEMA_VERSION, WarmProbeOutcome, WarmProbeRequest, WarmRunSnapshot,
        WarmScopeDescriptor, WarmViableMutant, compute_warm_mutant_key, hash_equivalents_ledger,
        persist_warm_snapshot, resolve_warm_cache_prebuild,
    };
    use crate::ExecError;
    use crate::cache::{
        CACHE_FORMAT_VERSION, CacheKeyEnvironment, CacheMetrics, VerdictCacheStore,
        hash_effective_rustflags_values, hash_normalized_cargo_lock,
        hash_workspace_and_sibling_sources, shard_for_workspace_file,
    };
    use crate::shard::ShardMutantEntry;
    use crate::workspace::{
        ExcludedTargets, MutationTarget, TargetKind, TargetWorkspace, WorkspaceMember,
    };

    #[derive(Debug, Clone)]
    struct TestManualReader(Arc<ManualReader>);

    impl TestManualReader {
        fn new() -> Self {
            Self(Arc::new(ManualReader::builder().build()))
        }
    }

    impl MetricReader for TestManualReader {
        fn register_pipeline(&self, pipeline: Weak<Pipeline>) {
            self.0.register_pipeline(pipeline);
        }

        fn collect(&self, rm: &mut ResourceMetrics) -> OTelSdkResult {
            self.0.collect(rm)
        }

        fn force_flush(&self) -> OTelSdkResult {
            self.0.force_flush()
        }

        fn shutdown_with_timeout(&self, timeout: Duration) -> OTelSdkResult {
            self.0.shutdown_with_timeout(timeout)
        }

        fn temporality(&self, kind: InstrumentKind) -> Temporality {
            self.0.temporality(kind)
        }
    }

    fn collect_counter_sum(reader: &TestManualReader, metric_name: &str) -> u64 {
        let mut rm = ResourceMetrics::default();
        reader.collect(&mut rm).unwrap();
        let mut total = 0u64;
        for scope in rm.scope_metrics() {
            for metric in scope.metrics() {
                if metric.name() == metric_name
                    && let AggregatedMetrics::U64(MetricData::Sum(sum)) = metric.data()
                {
                    for dp in sum.data_points() {
                        total += dp.value();
                    }
                }
            }
        }
        total
    }

    fn seed_workspace(root: &Path, has_lockfile: bool) -> TargetWorkspace {
        fs::create_dir_all(root.join("src")).unwrap();
        fs::write(
            root.join("Cargo.toml"),
            "[package]\nname = \"warm_demo\"\nversion = \"0.1.0\"\nedition = \"2024\"\n",
        )
        .unwrap();
        fs::write(
            root.join("src/lib.rs"),
            "pub fn add(a: i32, b: i32) -> i32 { a + b }\n",
        )
        .unwrap();
        if has_lockfile {
            fs::write(
                root.join("Cargo.lock"),
                "version = 4\n\n[[package]]\nname = \"warm_demo\"\nversion = \"0.1.0\"\n",
            )
            .unwrap();
        }
        TargetWorkspace {
            root: root.to_path_buf(),
            has_lockfile,
            members: vec![WorkspaceMember {
                name: "warm_demo".to_owned(),
                version: "0.1.0".to_owned(),
                manifest_rel: WorkspaceRelPath::try_from("Cargo.toml").unwrap(),
                targets: vec![MutationTarget {
                    name: "warm_demo".to_owned(),
                    kind: TargetKind::Lib,
                    rel_path: WorkspaceRelPath::try_from("src/lib.rs").unwrap(),
                }],
                extra_target_paths: Vec::new(),
                excluded: ExcludedTargets::default(),
                harness_false_targets: BTreeSet::new(),
            }],
            siblings: Vec::new(),
        }
    }

    fn sample_scope() -> WarmScopeDescriptor {
        WarmScopeDescriptor {
            selected_packages: vec!["warm_demo".to_owned()],
            build_packages: vec!["warm_demo".to_owned()],
            test_packages: Vec::new(),
            test_workspace: false,
            features: Vec::new(),
            all_features: false,
            no_default_features: false,
            selected_files: Vec::new(),
            exclude_files: Vec::new(),
            exclude_re: Vec::new(),
            test_filters: Vec::new(),
            exclude_tests: Vec::new(),
            is_scoped: false,
            allow_unsafe: false,
            exclude_flaky: false,
            max_prune_iterations: 8,
            max_mutants: None,
            timeout_multiplier_bits: 5.0_f64.to_bits(),
            min_timeout_ms: 5_000,
            diff_scoped: false,
            diff_scope_blake3: None,
            equivalents_blake3: None,
        }
    }

    fn sample_mutant(id: u32, reaching: Vec<&str>) -> WarmViableMutant {
        let mut h = FramedHasher::new("turtles:warm-test-fp:v1");
        h.update_u32(id);
        let entry = ShardMutantEntry {
            mutant_id: MutantId::try_from(id).unwrap(),
            fingerprint: h.finalize_fingerprint(),
            package: "warm_demo".to_owned(),
            file: WorkspaceRelPath::try_from("src/lib.rs").unwrap(),
            byte_start: (id as usize) * 4,
            byte_end: (id as usize) * 4 + 1,
            line: 1,
            column: Some(1),
            end_line: Some(1),
            end_column: Some(2),
            operator: "+".to_owned(),
            replacement: "-".to_owned(),
            source_snippet: "a + b".to_owned(),
            enclosing_item_path: format!("warm_fn_{id}"),
        };
        let tests = reaching
            .into_iter()
            .map(|k| CanonicalTestKey::try_from(k).unwrap())
            .collect();
        WarmViableMutant::from_shard_entry(&entry, tests, vec!["warm_demo".to_owned()])
    }

    fn build_snapshot_and_seed_shards(
        ws: &TargetWorkspace,
        cache_dir: &WorkspaceRelPath,
        output_dir: &WorkspaceRelPath,
        scope: &WarmScopeDescriptor,
        mutants: Vec<WarmViableMutant>,
        seed_verdicts: &[Verdict],
    ) -> (WarmRunSnapshot, CacheKey) {
        let rustflags =
            hash_effective_rustflags_values("x86_64-unknown-linux-gnu", None, None, None, None);
        let source_snap =
            hash_workspace_and_sibling_sources(ws, cache_dir, output_dir, None).unwrap();
        let cargo_lock_blake3 = if ws.has_lockfile {
            hash_normalized_cargo_lock(ws, None).unwrap()
        } else {
            FramedHasher::new("turtles:scratch-lock-synth:v1")
                .update_str("synthetic")
                .finalize_cache_key()
        };

        let mut prefixes = BTreeMap::new();
        prefixes.insert("warm_demo".to_owned(), String::new());
        let sorted_features: Vec<String> = scope
            .features
            .iter()
            .cloned()
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect();
        let sorted_test_packages: Vec<String> = scope
            .test_packages
            .iter()
            .cloned()
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect();
        let env = CacheKeyEnvironment {
            cache_format_version: CACHE_FORMAT_VERSION,
            turtles_version: env!("CARGO_PKG_VERSION").to_owned(),
            rustc_version_verbose: "rustc 1.100.0\nhost: x86_64-unknown-linux-gnu".to_owned(),
            target_triple: "x86_64-unknown-linux-gnu".to_owned(),
            cargo_profile: "test".to_owned(),
            sorted_cargo_features: sorted_features.clone(),
            all_features: scope.all_features,
            no_default_features: scope.no_default_features,
            encoded_rustflags_blake3: rustflags.clone(),
            cargo_lock_blake3: cargo_lock_blake3.clone(),
            source_snapshot: source_snap.clone(),
            member_dir_prefixes: prefixes,
            build_packages: Vec::new(),
            test_packages: sorted_test_packages.clone(),
            test_workspace: scope.test_workspace,
            exclude_files: scope.exclude_files.clone(),
            exclude_re: scope.exclude_re.clone(),
            test_filters: scope.test_filters.clone(),
            exclude_tests: scope.exclude_tests.clone(),
        };

        let store = VerdictCacheStore::open(&ws.root, cache_dir, None).unwrap();
        for (mutant, &verdict) in mutants.iter().zip(seed_verdicts.iter()) {
            let shard = shard_for_workspace_file(ws, &mutant.package, &mutant.file);
            let key = compute_warm_mutant_key(&env, mutant);
            let entry = CacheEntry {
                schema_version: CACHE_ENTRY_SCHEMA_VERSION,
                cache_key: key,
                fingerprint: mutant.fingerprint.clone(),
                verdict,
                duration_ms: 9,
                recorded_at: Rfc3339Utc::now_utc(),
                killing_test: (verdict == Verdict::Caught).then(|| {
                    CanonicalTestKey::try_from("warm_demo::lib::warm_demo::tests::t1").unwrap()
                }),
            };
            store.append_and_maybe_compact(&shard, &entry).unwrap();
        }

        let snapshot = WarmRunSnapshot {
            schema_version: WARM_INDEX_SCHEMA_VERSION,
            cache_format_version: CACHE_FORMAT_VERSION,
            turtles_version: env!("CARGO_PKG_VERSION").to_owned(),
            skip_rule_version: 1,
            report_schema_version: REPORT_SCHEMA_VERSION,
            scope_key: scope.scope_key(),
            rustc_version_verbose: "rustc 1.100.0\nhost: x86_64-unknown-linux-gnu".to_owned(),
            target_triple: "x86_64-unknown-linux-gnu".to_owned(),
            cargo_profile: "test".to_owned(),
            sorted_cargo_features: sorted_features,
            all_features: scope.all_features,
            no_default_features: scope.no_default_features,
            test_packages: sorted_test_packages,
            test_workspace: scope.test_workspace,
            encoded_rustflags_blake3: rustflags.clone(),
            has_lockfile: ws.has_lockfile,
            cargo_lock_blake3,
            combined_sources_blake3: source_snap.combined_sources_blake3,
            diff_scoped: scope.diff_scoped,
            baseline_summary: BaselineSummary {
                ready: true,
                passed: true,
                tests_total: 1,
                failed_tests: Vec::new(),
                excluded_flaky_tests: Vec::new(),
                duration_ms: 12,
            },
            skips_by_category: SkipsByCategory::default(),
            excluded_inline_test_items: 1,
            user_exclusions: UserExclusionSummary::default(),
            unviable_outcomes: Vec::new(),
            equivalent_outcomes: Vec::new(),
            viable_mutants: mutants,
        };
        (snapshot, rustflags)
    }

    #[test]
    fn scope_descriptor_frames_all_fields_and_equivalents_ledger() {
        let base = sample_scope();
        let mut with_cap = base.clone();
        with_cap.max_mutants = Some(10);
        assert_ne!(base.scope_key(), with_cap.scope_key());

        let mut with_unsafe = base.clone();
        with_unsafe.allow_unsafe = true;
        assert_ne!(base.scope_key(), with_unsafe.scope_key());

        let mut with_file = base.clone();
        with_file.selected_files = vec![WorkspaceRelPath::try_from("src/lib.rs").unwrap()];
        assert_ne!(base.scope_key(), with_file.scope_key());

        assert!(hash_equivalents_ledger(None).is_none());
        let mut ledger = EquivalentsLedger::empty();
        ledger
            .upsert(EquivalentEntry {
                fingerprint: Fingerprint::try_from("b".repeat(64)).unwrap(),
                reason: "second identity".to_owned(),
                marked_at: Rfc3339Utc::now_utc(),
                file: Some(WorkspaceRelPath::try_from("src/lib.rs").unwrap()),
                package: Some("warm_demo".to_owned()),
                operator: Some("-".to_owned()),
            })
            .unwrap();
        ledger
            .upsert(EquivalentEntry {
                fingerprint: Fingerprint::try_from("a".repeat(64)).unwrap(),
                reason: "algebraic identity".to_owned(),
                marked_at: Rfc3339Utc::now_utc(),
                file: Some(WorkspaceRelPath::try_from("src/lib.rs").unwrap()),
                package: Some("warm_demo".to_owned()),
                operator: Some("+".to_owned()),
            })
            .unwrap();
        let eq_hash = hash_equivalents_ledger(Some(&ledger)).unwrap();
        let mut with_eq = base.clone();
        with_eq.equivalents_blake3 = Some(eq_hash);
        assert_ne!(base.scope_key(), with_eq.scope_key());
    }

    #[test]
    fn resolve_warm_cache_handles_lockfile_present_absent_sharding_and_invalidation() {
        for has_lockfile in [true, false] {
            let dir = tempfile::tempdir().unwrap();
            let ws = seed_workspace(dir.path(), has_lockfile);
            let cache_dir = WorkspaceRelPath::try_from(".turtles/cache").unwrap();
            let output_dir = WorkspaceRelPath::try_from("target/turtles").unwrap();
            let scope = sample_scope();

            let reader = TestManualReader::new();
            let provider = SdkMeterProvider::builder()
                .with_reader(reader.clone())
                .build();
            let metrics = CacheMetrics::new(&provider.meter("turtles-exec"));

            // Absent cache returns Fallback with zero directory writes.
            let rustflags_init =
                hash_effective_rustflags_values("x86_64-unknown-linux-gnu", None, None, None, None);
            let probe_absent = WarmProbeRequest {
                workspace: &ws,
                cache_dir: &cache_dir,
                output_dir: &output_dir,
                scope: &scope,
                shard: None,
                rustc_version_verbose: "rustc 1.100.0\nhost: x86_64-unknown-linux-gnu",
                target_triple: "x86_64-unknown-linux-gnu",
                cargo_profile: "test",
                sorted_cargo_features: &[],
                all_features: false,
                no_default_features: false,
                encoded_rustflags_blake3: &rustflags_init,
                skip_rule_version: 1,
                report_schema_version: REPORT_SCHEMA_VERSION,
                metrics: Some(&metrics),
            };
            assert!(matches!(
                resolve_warm_cache_prebuild(&probe_absent).unwrap(),
                WarmProbeOutcome::Fallback
            ));
            assert!(!dir.path().join(".turtles").exists());

            // Seed two mutants (1 Caught, 2 NoCoverage) + persist warm snapshot.
            let m1 = sample_mutant(1, vec!["warm_demo::lib::warm_demo::tests::t1"]);
            let m2 = sample_mutant(2, Vec::new());
            let (snapshot, rustflags) = build_snapshot_and_seed_shards(
                &ws,
                &cache_dir,
                &output_dir,
                &scope,
                vec![m1, m2],
                &[Verdict::Caught, Verdict::NoCoverage],
            );
            persist_warm_snapshot(&ws.root, &cache_dir, &scope, &snapshot, Some(&metrics)).unwrap();

            // Unsharded hit resolves both mutants with zero misses.
            let probe_all = WarmProbeRequest {
                workspace: &ws,
                cache_dir: &cache_dir,
                output_dir: &output_dir,
                scope: &scope,
                shard: None,
                rustc_version_verbose: "rustc 1.100.0\nhost: x86_64-unknown-linux-gnu",
                target_triple: "x86_64-unknown-linux-gnu",
                cargo_profile: "test",
                sorted_cargo_features: &[],
                all_features: false,
                no_default_features: false,
                encoded_rustflags_blake3: &rustflags,
                skip_rule_version: 1,
                report_schema_version: REPORT_SCHEMA_VERSION,
                metrics: Some(&metrics),
            };
            let WarmProbeOutcome::Hit(res) = resolve_warm_cache_prebuild(&probe_all).unwrap()
            else {
                panic!("expected warm hit for has_lockfile={has_lockfile}");
            };
            assert_eq!(res.cache_hits, 2);
            assert_eq!(res.viable_outcomes.len(), 2);
            assert!(res.viable_outcomes.iter().all(|o| o.cached));

            // Shard 1/2 resolves 1 mutant from the same warm snapshot; shard 3/3 (empty slice) falls back.
            let probe_s1 = WarmProbeRequest {
                shard: Some(ShardSpec::new(1, 2).unwrap()),
                ..probe_all
            };
            let WarmProbeOutcome::Hit(s1) = resolve_warm_cache_prebuild(&probe_s1).unwrap() else {
                panic!("expected shard 1/2 warm hit");
            };
            assert_eq!(s1.viable_outcomes.len(), 1);

            let probe_empty_shard = WarmProbeRequest {
                shard: Some(ShardSpec::new(3, 3).unwrap()),
                ..probe_all
            };
            assert!(matches!(
                resolve_warm_cache_prebuild(&probe_empty_shard).unwrap(),
                WarmProbeOutcome::Fallback
            ));

            // Editing source invalidates warm cache cleanly.
            fs::write(
                dir.path().join("src/lib.rs"),
                "pub fn add(a: i32, b: i32) -> i32 { a + b + 1 }\n",
            )
            .unwrap();
            assert!(matches!(
                resolve_warm_cache_prebuild(&probe_all).unwrap(),
                WarmProbeOutcome::Fallback
            ));
        }
    }

    #[test]
    fn warm_snapshot_codec_rejects_corrupt_unknown_oversized_and_deep_json_and_falls_back() {
        let dir = tempfile::tempdir().unwrap();
        let ws = seed_workspace(dir.path(), true);
        let cache_dir = WorkspaceRelPath::try_from(".turtles/cache").unwrap();
        let output_dir = WorkspaceRelPath::try_from("target/turtles").unwrap();
        let scope = sample_scope();
        let m1 = sample_mutant(1, vec!["warm_demo::lib::warm_demo::tests::t1"]);
        let (snapshot, rustflags) = build_snapshot_and_seed_shards(
            &ws,
            &cache_dir,
            &output_dir,
            &scope,
            vec![m1],
            &[Verdict::Caught],
        );

        let bytes = snapshot.to_json_bytes().unwrap();
        assert_eq!(WarmRunSnapshot::from_json_bytes(&bytes).unwrap(), snapshot);

        // Unknown top-level field rejected.
        let mut obj: serde_json::Map<String, serde_json::Value> =
            serde_json::from_slice(&bytes).unwrap();
        obj.insert("extra_field".to_owned(), serde_json::Value::Bool(true));
        assert_eq!(
            WarmRunSnapshot::from_json_bytes(&serde_json::to_vec(&obj).unwrap()),
            Err("unknown_field")
        );

        // Unsupported schema version rejected.
        let mut bad_ver: serde_json::Map<String, serde_json::Value> =
            serde_json::from_slice(&bytes).unwrap();
        bad_ver.insert("schema_version".to_owned(), serde_json::Value::from(99_u32));
        assert_eq!(
            WarmRunSnapshot::from_json_bytes(&serde_json::to_vec(&bad_ver).unwrap()),
            Err("unsupported_schema_version")
        );

        // Oversized slice rejected.
        let oversized = vec![b' '; MAX_REACH_FILE_BYTES + 1];
        assert_eq!(
            WarmRunSnapshot::from_json_bytes(&oversized),
            Err("oversized")
        );

        // Non-object JSON rejected.
        assert_eq!(WarmRunSnapshot::from_json_bytes(b"[]"), Err("not_object"));

        // Invalid unviable verdict in unviable_outcomes rejected.
        let mut bad_unviable = snapshot.clone();
        bad_unviable.unviable_outcomes.push(OutcomeRecord {
            schema_version: OUTCOME_SCHEMA_VERSION,
            mutant_id: Some(MutantId::try_from(1).unwrap()),
            fingerprint: Fingerprint::try_from("b".repeat(64)).unwrap(),
            cache_key: None,
            file: WorkspaceRelPath::try_from("src/lib.rs").unwrap(),
            line: 1,
            column: Some(1),
            end_line: Some(1),
            end_column: Some(2),
            operator: "+".to_owned(),
            replacement: "-".to_owned(),
            verdict: Verdict::Caught,
            duration_ms: 0,
            killing_test: None,
            reaching_tests: Vec::new(),
            cached: false,
            status_reason: None,
            source_snippet: Some("a + b".to_owned()),
            enclosing_item_path: Some("bad_fn".to_owned()),
        });
        assert_eq!(
            WarmRunSnapshot::from_json_bytes(&bad_unviable.to_json_bytes().unwrap()),
            Err("invalid_field")
        );

        // Deep JSON + corrupt JSON on disk fall back cleanly with telemetry.
        let reader = TestManualReader::new();
        let provider = SdkMeterProvider::builder()
            .with_reader(reader.clone())
            .build();
        let metrics = CacheMetrics::new(&provider.meter("turtles-exec"));
        let snap_path = ws
            .root
            .join(".turtles/cache")
            .join(scope.snapshot_rel_path().as_str());

        let probe = WarmProbeRequest {
            workspace: &ws,
            cache_dir: &cache_dir,
            output_dir: &output_dir,
            scope: &scope,
            shard: None,
            rustc_version_verbose: "rustc 1.100.0\nhost: x86_64-unknown-linux-gnu",
            target_triple: "x86_64-unknown-linux-gnu",
            cargo_profile: "test",
            sorted_cargo_features: &[],
            all_features: false,
            no_default_features: false,
            encoded_rustflags_blake3: &rustflags,
            skip_rule_version: 1,
            report_schema_version: REPORT_SCHEMA_VERSION,
            metrics: Some(&metrics),
        };

        fs::write(
            &snap_path,
            format!("{}{}", "[".repeat(135), "]".repeat(135)),
        )
        .unwrap();
        assert!(matches!(
            resolve_warm_cache_prebuild(&probe).unwrap(),
            WarmProbeOutcome::Fallback
        ));
        assert_eq!(
            collect_counter_sum(&reader, "json.depth_limit.rejected_total"),
            1
        );
        assert_eq!(
            collect_counter_sum(&reader, "cache.corrupt_line_discarded_total"),
            1
        );

        fs::write(&snap_path, b"{\"truncated\":").unwrap();
        assert!(matches!(
            resolve_warm_cache_prebuild(&probe).unwrap(),
            WarmProbeOutcome::Fallback
        ));
        assert_eq!(
            collect_counter_sum(&reader, "cache.corrupt_line_discarded_total"),
            2
        );
        assert_eq!(
            collect_counter_sum(&reader, "turtles.cache.verdicts_total"),
            0,
            "fallback must never emit verdict lookup metrics"
        );

        // Uncached mutant (e.g. timeout omitted from shard) falls back with zero lookup metrics.
        let m_timeout = sample_mutant(2, vec!["warm_demo::lib::warm_demo::tests::t1"]);
        let mut with_uncached = snapshot.clone();
        with_uncached.viable_mutants.push(m_timeout);
        persist_warm_snapshot(&ws.root, &cache_dir, &scope, &with_uncached, Some(&metrics))
            .unwrap();
        assert!(matches!(
            resolve_warm_cache_prebuild(&probe).unwrap(),
            WarmProbeOutcome::Fallback
        ));
        assert_eq!(
            collect_counter_sum(&reader, "turtles.cache.verdicts_total"),
            0
        );

        #[cfg(unix)]
        {
            use std::os::unix::fs::symlink;
            let outside = tempfile::tempdir().unwrap();
            let target_file = outside.path().join("outside.json");
            fs::write(&target_file, b"{}").unwrap();
            fs::remove_file(&snap_path).unwrap();
            symlink(&target_file, &snap_path).unwrap();
            let err = resolve_warm_cache_prebuild(&probe).unwrap_err();
            assert!(matches!(err, ExecError::Model(_)));
            let err_persist =
                persist_warm_snapshot(&ws.root, &cache_dir, &scope, &snapshot, Some(&metrics))
                    .unwrap_err();
            assert!(matches!(err_persist, ExecError::Model(_)));
        }
    }

    #[test]
    fn warm_cache_rejects_corrupt_shard_lockfile_edit_and_invalid_mutant_dto() {
        let dir = tempfile::tempdir().unwrap();
        let ws = seed_workspace(dir.path(), true);
        let cache_dir = WorkspaceRelPath::try_from(".turtles/cache").unwrap();
        let output_dir = WorkspaceRelPath::try_from("target/turtles").unwrap();
        let scope = sample_scope();
        let m1 = sample_mutant(1, vec!["warm_demo::lib::warm_demo::tests::t1"]);
        let (snapshot, rustflags) = build_snapshot_and_seed_shards(
            &ws,
            &cache_dir,
            &output_dir,
            &scope,
            vec![m1.clone()],
            &[Verdict::Caught],
        );
        persist_warm_snapshot(&ws.root, &cache_dir, &scope, &snapshot, None).unwrap();

        let probe = WarmProbeRequest {
            workspace: &ws,
            cache_dir: &cache_dir,
            output_dir: &output_dir,
            scope: &scope,
            shard: None,
            rustc_version_verbose: "rustc 1.100.0\nhost: x86_64-unknown-linux-gnu",
            target_triple: "x86_64-unknown-linux-gnu",
            cargo_profile: "test",
            sorted_cargo_features: &[],
            all_features: false,
            no_default_features: false,
            encoded_rustflags_blake3: &rustflags,
            skip_rule_version: 1,
            report_schema_version: REPORT_SCHEMA_VERSION,
            metrics: None,
        };

        // Metadata mismatch (e.g. different rustc or failing baseline) falls back cleanly.
        let probe_rustc = WarmProbeRequest {
            rustc_version_verbose: "rustc 1.99.0\nhost: x86_64-unknown-linux-gnu",
            ..probe
        };
        assert!(matches!(
            resolve_warm_cache_prebuild(&probe_rustc).unwrap(),
            WarmProbeOutcome::Fallback
        ));

        // Corrupt shard causes quiet fallback without emitting lookup metrics.
        let shard = shard_for_workspace_file(&ws, &m1.package, &m1.file);
        let shard_abs = ws
            .root
            .join(".turtles/cache")
            .join(shard.shard_rel_path().as_str());
        let valid_shard = fs::read(&shard_abs).unwrap();
        fs::write(&shard_abs, b"{broken\n").unwrap();
        assert!(matches!(
            resolve_warm_cache_prebuild(&probe).unwrap(),
            WarmProbeOutcome::Fallback
        ));
        fs::write(&shard_abs, valid_shard).unwrap();

        // Changing Cargo.lock invalidates warm cache.
        fs::write(
            dir.path().join("Cargo.lock"),
            "version = 4\n\n[[package]]\nname = \"warm_demo\"\nversion = \"0.2.0\"\n",
        )
        .unwrap();
        assert!(matches!(
            resolve_warm_cache_prebuild(&probe).unwrap(),
            WarmProbeOutcome::Fallback
        ));

        // Mutant DTO validation rejects unknown fields, line == 0, byte_end < byte_start, and duplicate IDs.
        let mut dup_snap = snapshot.clone();
        dup_snap.viable_mutants.push(m1);
        assert_eq!(
            WarmRunSnapshot::from_json_bytes(&dup_snap.to_json_bytes().unwrap()),
            Err("duplicate_mutant_id")
        );

        let mut bad_mut = snapshot.clone();
        bad_mut.viable_mutants[0].line = 0;
        assert_eq!(
            WarmRunSnapshot::from_json_bytes(&bad_mut.to_json_bytes().unwrap()),
            Err("invalid_field")
        );

        let mut bad_span = snapshot.clone();
        bad_span.viable_mutants[0].byte_start = 10;
        bad_span.viable_mutants[0].byte_end = 5;
        assert_eq!(
            WarmRunSnapshot::from_json_bytes(&bad_span.to_json_bytes().unwrap()),
            Err("invalid_field")
        );

        let mut root_val: serde_json::Value =
            serde_json::from_slice(&snapshot.to_json_bytes().unwrap()).unwrap();
        root_val["viable_mutants"][0]
            .as_object_mut()
            .unwrap()
            .insert(
                "unknown_mutant_key".to_owned(),
                serde_json::Value::Bool(true),
            );
        assert_eq!(
            WarmRunSnapshot::from_json_bytes(&serde_json::to_vec(&root_val).unwrap()),
            Err("unknown_field")
        );
    }

    #[test]
    fn warm_scope_key_and_snapshot_isolate_exclusions_and_test_filters() {
        let base = sample_scope();

        let mut with_ef = base.clone();
        with_ef.exclude_files = vec!["src/gen/**".to_owned()];
        assert_ne!(base.scope_key(), with_ef.scope_key());

        let mut with_er = base.clone();
        with_er.exclude_re = vec!["^demo::legacy_".to_owned()];
        assert_ne!(base.scope_key(), with_er.scope_key());

        let mut with_tf = base.clone();
        with_tf.test_filters = vec!["math::add".to_owned()];
        assert_ne!(base.scope_key(), with_tf.scope_key());

        let mut with_et = base.clone();
        with_et.exclude_tests = vec!["slow".to_owned()];
        assert_ne!(base.scope_key(), with_et.scope_key());

        // Canonicalization: duplicate/reordered entries produce identical scope keys.
        let mut unordered = base.clone();
        unordered.exclude_files = vec!["b.rs".to_owned(), "a.rs".to_owned(), "a.rs".to_owned()];
        let mut ordered = base.clone();
        ordered.exclude_files = vec!["a.rs".to_owned(), "b.rs".to_owned()];
        assert_eq!(unordered.scope_key(), ordered.scope_key());

        // WarmRunSnapshot closed-field codec round-trips user_exclusions and rejects unknown/invalid fields.
        let dir = tempfile::tempdir().unwrap();
        let ws = seed_workspace(dir.path(), true);
        let cache_dir = WorkspaceRelPath::try_from(".turtles/cache").unwrap();
        let output_dir = WorkspaceRelPath::try_from("target/turtles").unwrap();
        let m1 = sample_mutant(1, vec!["warm_demo::lib::warm_demo::tests::t1"]);
        let (mut snapshot, rustflags) = build_snapshot_and_seed_shards(
            &ws,
            &cache_dir,
            &output_dir,
            &with_tf,
            vec![m1],
            &[Verdict::Caught],
        );
        snapshot.user_exclusions = UserExclusionSummary {
            files_excluded: 2,
            file_sites_excluded: 5,
            regex_sites_excluded: 3,
        };
        let bytes = snapshot.to_json_bytes().unwrap();
        let decoded = WarmRunSnapshot::from_json_bytes(&bytes).unwrap();
        assert_eq!(decoded.user_exclusions, snapshot.user_exclusions);

        // Unknown field inside user_exclusions fails closed.
        let mut bad_ux: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        bad_ux["user_exclusions"]
            .as_object_mut()
            .unwrap()
            .insert("extra".to_owned(), serde_json::Value::from(1_u64));
        assert_eq!(
            WarmRunSnapshot::from_json_bytes(&serde_json::to_vec(&bad_ux).unwrap()),
            Err("unknown_field")
        );

        // Non-object user_exclusions fails closed.
        let mut bad_ux_type: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        bad_ux_type["user_exclusions"] = serde_json::Value::from(1_u64);
        assert_eq!(
            WarmRunSnapshot::from_json_bytes(&serde_json::to_vec(&bad_ux_type).unwrap()),
            Err("invalid_field")
        );

        // Pre-build resolution hits strictly for matching filter scope and falls back for unfiltered scope.
        persist_warm_snapshot(&ws.root, &cache_dir, &with_tf, &snapshot, None).unwrap();
        let hit_probe = WarmProbeRequest {
            workspace: &ws,
            cache_dir: &cache_dir,
            output_dir: &output_dir,
            scope: &with_tf,
            shard: None,
            rustc_version_verbose: "rustc 1.100.0\nhost: x86_64-unknown-linux-gnu",
            target_triple: "x86_64-unknown-linux-gnu",
            cargo_profile: "test",
            sorted_cargo_features: &[],
            all_features: false,
            no_default_features: false,
            encoded_rustflags_blake3: &rustflags,
            skip_rule_version: 1,
            report_schema_version: REPORT_SCHEMA_VERSION,
            metrics: None,
        };
        let WarmProbeOutcome::Hit(res) = resolve_warm_cache_prebuild(&hit_probe).unwrap() else {
            panic!("expected warm cache hit for matching test_filters scope");
        };
        assert_eq!(res.user_exclusions, snapshot.user_exclusions);

        let unfiltered_probe = WarmProbeRequest {
            scope: &base,
            ..hit_probe
        };
        assert!(matches!(
            resolve_warm_cache_prebuild(&unfiltered_probe).unwrap(),
            WarmProbeOutcome::Fallback
        ));
    }

    #[test]
    fn warm_scope_and_snapshot_isolate_feature_modes_under_v4_schema() {
        assert_eq!(WARM_INDEX_SCHEMA_VERSION, 5);

        let default_scope = sample_scope();
        let mut no_default_scope = default_scope.clone();
        no_default_scope.no_default_features = true;
        let mut all_scope = default_scope.clone();
        all_scope.all_features = true;
        let mut ab_scope = default_scope.clone();
        ab_scope.features = vec!["a".to_owned(), "b".to_owned()];
        let mut baa_scope = default_scope.clone();
        baa_scope.features = vec!["b".to_owned(), "a".to_owned(), "a".to_owned()];

        assert_eq!(ab_scope.scope_key(), baa_scope.scope_key());
        assert_eq!(ab_scope.snapshot_rel_path(), baa_scope.snapshot_rel_path());

        let unique_keys: BTreeSet<CacheKey> = [
            default_scope.scope_key(),
            no_default_scope.scope_key(),
            all_scope.scope_key(),
            ab_scope.scope_key(),
        ]
        .into_iter()
        .collect();
        assert_eq!(unique_keys.len(), 4);

        let dir = tempfile::tempdir().unwrap();
        let ws = seed_workspace(dir.path(), true);
        let cache_dir = WorkspaceRelPath::try_from(".turtles/cache").unwrap();
        let output_dir = WorkspaceRelPath::try_from("target/turtles").unwrap();
        let m1 = sample_mutant(1, vec!["warm_demo::lib::warm_demo::tests::t1"]);

        let (snapshot, rustflags) = build_snapshot_and_seed_shards(
            &ws,
            &cache_dir,
            &output_dir,
            &ab_scope,
            vec![m1],
            &[Verdict::Caught],
        );
        let encoded = snapshot.to_json_bytes().unwrap();
        let decoded = WarmRunSnapshot::from_json_bytes(&encoded).unwrap();
        assert_eq!(decoded, snapshot);
        assert_eq!(decoded.schema_version, 5);
        assert_eq!(decoded.sorted_cargo_features, vec!["a", "b"]);
        assert!(!decoded.all_features);
        assert!(!decoded.no_default_features);

        // Legacy v3/v4 snapshots must be rejected fail-closed under v5 schema.
        for legacy_ver in [3_u32, 4_u32] {
            let mut legacy_obj: serde_json::Map<String, serde_json::Value> =
                serde_json::from_slice(&encoded).unwrap();
            legacy_obj.insert(
                "schema_version".to_owned(),
                serde_json::Value::from(legacy_ver),
            );
            assert_eq!(
                WarmRunSnapshot::from_json_bytes(&serde_json::to_vec(&legacy_obj).unwrap()),
                Err("unsupported_schema_version")
            );
        }

        persist_warm_snapshot(&ws.root, &cache_dir, &ab_scope, &snapshot, None).unwrap();

        // Equivalent reordered/duplicate feature list resolves 100% warm hit.
        let baa_list = vec!["b".to_owned(), "a".to_owned(), "a".to_owned()];
        let hit_probe = WarmProbeRequest {
            workspace: &ws,
            cache_dir: &cache_dir,
            output_dir: &output_dir,
            scope: &baa_scope,
            shard: None,
            rustc_version_verbose: "rustc 1.100.0\nhost: x86_64-unknown-linux-gnu",
            target_triple: "x86_64-unknown-linux-gnu",
            cargo_profile: "test",
            sorted_cargo_features: &baa_list,
            all_features: false,
            no_default_features: false,
            encoded_rustflags_blake3: &rustflags,
            skip_rule_version: 1,
            report_schema_version: REPORT_SCHEMA_VERSION,
            metrics: None,
        };
        let WarmProbeOutcome::Hit(res) = resolve_warm_cache_prebuild(&hit_probe).unwrap() else {
            panic!("expected warm hit for normalized equivalent feature list");
        };
        assert_eq!(res.cache_hits, 1);

        // Mismatched feature modes fall back cleanly with zero cross-contamination.
        for mismatched in [
            WarmProbeRequest {
                scope: &default_scope,
                sorted_cargo_features: &[],
                ..hit_probe
            },
            WarmProbeRequest {
                scope: &no_default_scope,
                sorted_cargo_features: &[],
                no_default_features: true,
                ..hit_probe
            },
            WarmProbeRequest {
                scope: &all_scope,
                sorted_cargo_features: &[],
                all_features: true,
                ..hit_probe
            },
            WarmProbeRequest {
                all_features: true,
                ..hit_probe
            },
            WarmProbeRequest {
                no_default_features: true,
                ..hit_probe
            },
        ] {
            assert!(matches!(
                resolve_warm_cache_prebuild(&mismatched).unwrap(),
                WarmProbeOutcome::Fallback
            ));
        }
    }

    #[test]
    fn warm_cache_v5_isolates_test_scope_and_round_trips() {
        assert_eq!(WARM_INDEX_SCHEMA_VERSION, 5);

        let default_scope = sample_scope();
        let mut ws_test_scope = default_scope.clone();
        ws_test_scope.test_workspace = true;
        let mut pkg_ab_scope = default_scope.clone();
        pkg_ab_scope.test_packages = vec!["consumer".to_owned(), "integration".to_owned()];
        let mut pkg_baa_scope = default_scope.clone();
        pkg_baa_scope.test_packages = vec![
            "integration".to_owned(),
            "consumer".to_owned(),
            "consumer".to_owned(),
        ];

        assert_eq!(pkg_ab_scope.scope_key(), pkg_baa_scope.scope_key());
        assert_eq!(
            pkg_ab_scope.snapshot_rel_path(),
            pkg_baa_scope.snapshot_rel_path()
        );

        let unique_keys: BTreeSet<CacheKey> = [
            default_scope.scope_key(),
            ws_test_scope.scope_key(),
            pkg_ab_scope.scope_key(),
        ]
        .into_iter()
        .collect();
        assert_eq!(unique_keys.len(), 3);

        let dir = tempfile::tempdir().unwrap();
        let ws = seed_workspace(dir.path(), true);
        let cache_dir = WorkspaceRelPath::try_from(".turtles/cache").unwrap();
        let output_dir = WorkspaceRelPath::try_from("target/turtles").unwrap();
        let m1 = sample_mutant(1, vec!["warm_demo::lib::warm_demo::tests::t1"]);

        let (snapshot, rustflags) = build_snapshot_and_seed_shards(
            &ws,
            &cache_dir,
            &output_dir,
            &pkg_ab_scope,
            vec![m1],
            &[Verdict::Caught],
        );
        let encoded = snapshot.to_json_bytes().unwrap();
        let decoded = WarmRunSnapshot::from_json_bytes(&encoded).unwrap();
        assert_eq!(decoded, snapshot);
        assert_eq!(decoded.schema_version, 5);
        assert_eq!(decoded.test_packages, vec!["consumer", "integration"]);
        assert!(!decoded.test_workspace);

        // Legacy v4 snapshot must be rejected fail-closed under v5 schema.
        let mut v4_obj: serde_json::Map<String, serde_json::Value> =
            serde_json::from_slice(&encoded).unwrap();
        v4_obj.insert("schema_version".to_owned(), serde_json::Value::from(4_u32));
        assert_eq!(
            WarmRunSnapshot::from_json_bytes(&serde_json::to_vec(&v4_obj).unwrap()),
            Err("unsupported_schema_version")
        );

        persist_warm_snapshot(&ws.root, &cache_dir, &pkg_ab_scope, &snapshot, None).unwrap();

        // Equivalent reordered/duplicate test_packages list hits warm cache with 0-build parity.
        let hit_probe = WarmProbeRequest {
            workspace: &ws,
            cache_dir: &cache_dir,
            output_dir: &output_dir,
            scope: &pkg_baa_scope,
            shard: None,
            rustc_version_verbose: "rustc 1.100.0\nhost: x86_64-unknown-linux-gnu",
            target_triple: "x86_64-unknown-linux-gnu",
            cargo_profile: "test",
            sorted_cargo_features: &[],
            all_features: false,
            no_default_features: false,
            encoded_rustflags_blake3: &rustflags,
            skip_rule_version: 1,
            report_schema_version: REPORT_SCHEMA_VERSION,
            metrics: None,
        };
        let WarmProbeOutcome::Hit(res) = resolve_warm_cache_prebuild(&hit_probe).unwrap() else {
            panic!("expected warm hit for equivalent normalized test_packages scope");
        };
        assert_eq!(res.cache_hits, 1);

        // Switching to default scope or test_workspace=true falls back cleanly.
        for mismatched in [
            WarmProbeRequest {
                scope: &default_scope,
                ..hit_probe
            },
            WarmProbeRequest {
                scope: &ws_test_scope,
                ..hit_probe
            },
        ] {
            assert!(matches!(
                resolve_warm_cache_prebuild(&mismatched).unwrap(),
                WarmProbeOutcome::Fallback
            ));
        }
    }

    #[derive(Default)]
    struct WarmCaptureState {
        warnings: std::sync::Mutex<Vec<String>>,
    }

    struct WarmCaptureVisitor(String);

    impl tracing::field::Visit for WarmCaptureVisitor {
        fn record_debug(&mut self, field: &tracing::field::Field, value: &dyn std::fmt::Debug) {
            if !self.0.is_empty() {
                self.0.push(' ');
            }
            self.0.push_str(&format!("{}={:?}", field.name(), value));
        }

        fn record_str(&mut self, field: &tracing::field::Field, value: &str) {
            if !self.0.is_empty() {
                self.0.push(' ');
            }
            self.0.push_str(&format!("{}={}", field.name(), value));
        }
    }

    #[derive(Clone, Default)]
    struct WarmCaptureSubscriber(Arc<WarmCaptureState>);

    impl tracing::Subscriber for WarmCaptureSubscriber {
        fn enabled(&self, _metadata: &tracing::Metadata<'_>) -> bool {
            true
        }

        fn new_span(&self, _span: &tracing::span::Attributes<'_>) -> tracing::span::Id {
            tracing::span::Id::from_u64(1)
        }

        fn record(&self, _span: &tracing::span::Id, _values: &tracing::span::Record<'_>) {}
        fn record_follows_from(&self, _span: &tracing::span::Id, _follows: &tracing::span::Id) {}

        fn event(&self, event: &tracing::Event<'_>) {
            if *event.metadata().level() == tracing::Level::WARN {
                let mut v = WarmCaptureVisitor(String::new());
                event.record(&mut v);
                self.0.warnings.lock().unwrap().push(v.0);
            }
        }

        fn enter(&self, _span: &tracing::span::Id) {}
        fn exit(&self, _span: &tracing::span::Id) {}
    }

    #[test]
    fn snapshot_matches_metadata_covers_every_mismatch_branch() {
        let dir = tempfile::tempdir().unwrap();
        let ws = seed_workspace(dir.path(), true);
        let cache_dir = WorkspaceRelPath::try_from(".turtles/cache").unwrap();
        let output_dir = WorkspaceRelPath::try_from("target/turtles").unwrap();
        let scope = sample_scope();
        let m1 = sample_mutant(1, vec!["warm_demo::lib::warm_demo::tests::t1"]);
        let (base_snap, rustflags) = build_snapshot_and_seed_shards(
            &ws,
            &cache_dir,
            &output_dir,
            &scope,
            vec![m1],
            &[Verdict::Caught],
        );

        let req = WarmProbeRequest {
            workspace: &ws,
            cache_dir: &cache_dir,
            output_dir: &output_dir,
            scope: &scope,
            shard: None,
            rustc_version_verbose: "rustc 1.100.0\nhost: x86_64-unknown-linux-gnu",
            target_triple: "x86_64-unknown-linux-gnu",
            cargo_profile: "test",
            sorted_cargo_features: &[],
            all_features: false,
            no_default_features: false,
            encoded_rustflags_blake3: &rustflags,
            skip_rule_version: 1,
            report_schema_version: REPORT_SCHEMA_VERSION,
            metrics: None,
        };
        assert!(super::snapshot_matches_metadata(&base_snap, &req));

        let other_key = CacheKey::try_from("9".repeat(64)).unwrap();
        type Mutator = Box<dyn FnOnce(&mut WarmRunSnapshot)>;
        let mutations: Vec<(&str, Mutator)> = vec![
            ("schema_version", Box::new(|s| s.schema_version = 4)),
            (
                "cache_format_version",
                Box::new(|s| s.cache_format_version = 99),
            ),
            (
                "turtles_version",
                Box::new(|s| s.turtles_version = "0.0.1".to_owned()),
            ),
            ("skip_rule_version", Box::new(|s| s.skip_rule_version = 99)),
            (
                "report_schema_version",
                Box::new(|s| s.report_schema_version = 99),
            ),
            (
                "scope_key",
                Box::new({
                    let k = other_key.clone();
                    move |s| s.scope_key = k
                }),
            ),
            (
                "rustc_version_verbose",
                Box::new(|s| s.rustc_version_verbose = "other".to_owned()),
            ),
            (
                "target_triple",
                Box::new(|s| s.target_triple = "aarch64-unknown-linux-gnu".to_owned()),
            ),
            (
                "cargo_profile",
                Box::new(|s| s.cargo_profile = "release".to_owned()),
            ),
            (
                "sorted_cargo_features",
                Box::new(|s| s.sorted_cargo_features = vec!["feat".to_owned()]),
            ),
            ("all_features", Box::new(|s| s.all_features = true)),
            (
                "no_default_features",
                Box::new(|s| s.no_default_features = true),
            ),
            (
                "test_packages",
                Box::new(|s| s.test_packages = vec!["other".to_owned()]),
            ),
            ("test_workspace", Box::new(|s| s.test_workspace = true)),
            (
                "encoded_rustflags_blake3",
                Box::new(move |s| s.encoded_rustflags_blake3 = other_key),
            ),
            ("has_lockfile", Box::new(|s| s.has_lockfile = false)),
            ("diff_scoped", Box::new(|s| s.diff_scoped = true)),
            (
                "baseline_ready",
                Box::new(|s| s.baseline_summary.ready = false),
            ),
            (
                "baseline_passed",
                Box::new(|s| s.baseline_summary.passed = false),
            ),
            (
                "baseline_failed_tests",
                Box::new(|s| {
                    s.baseline_summary.failed_tests.push(
                        CanonicalTestKey::try_from("warm_demo::lib::warm_demo::tests::fail")
                            .unwrap(),
                    );
                }),
            ),
        ];
        for (label, mutate) in mutations {
            let mut copy = base_snap.clone();
            mutate(&mut copy);
            assert!(
                !super::snapshot_matches_metadata(&copy, &req),
                "expected snapshot_matches_metadata to reject {label}"
            );
        }
    }

    #[test]
    fn warm_cache_codec_helpers_confinement_persist_errors_and_observability() {
        let dir = tempfile::tempdir().unwrap();
        // Nested member manifest exercises `member.manifest_rel.parent() == Some(...)`.
        fs::create_dir_all(dir.path().join("crates/sub/src")).unwrap();
        fs::write(
            dir.path().join("Cargo.toml"),
            "[workspace]\nresolver = \"2\"\nmembers = [\"crates/sub\"]\n",
        )
        .unwrap();
        fs::write(
            dir.path().join("crates/sub/Cargo.toml"),
            "[package]\nname = \"sub\"\nversion = \"0.1.0\"\nedition = \"2024\"\n",
        )
        .unwrap();
        fs::write(
            dir.path().join("crates/sub/src/lib.rs"),
            "pub fn f(x: i32) -> i32 { x + 1 }\n",
        )
        .unwrap();
        fs::write(
            dir.path().join("Cargo.lock"),
            "version = 4\n\n[[package]]\nname = \"sub\"\nversion = \"0.1.0\"\n",
        )
        .unwrap();
        let nested_ws = TargetWorkspace {
            root: dir.path().to_path_buf(),
            has_lockfile: true,
            members: vec![WorkspaceMember {
                name: "sub".to_owned(),
                version: "0.1.0".to_owned(),
                manifest_rel: WorkspaceRelPath::try_from("crates/sub/Cargo.toml").unwrap(),
                targets: vec![MutationTarget {
                    name: "sub".to_owned(),
                    kind: TargetKind::Lib,
                    rel_path: WorkspaceRelPath::try_from("crates/sub/src/lib.rs").unwrap(),
                }],
                extra_target_paths: Vec::new(),
                excluded: ExcludedTargets::default(),
                harness_false_targets: BTreeSet::new(),
            }],
            siblings: Vec::new(),
        };

        let cache_dir = WorkspaceRelPath::try_from(".turtles/cache").unwrap();
        let output_dir = WorkspaceRelPath::try_from("target/turtles").unwrap();
        let mut scoped = sample_scope();
        scoped.selected_packages = vec!["sub".to_owned()];
        scoped.build_packages = vec!["sub".to_owned()];
        scoped.is_scoped = true;

        let mut m1 = sample_mutant(1, vec!["sub::lib::sub::tests::t1"]);
        m1.package = "sub".to_owned();
        m1.file = WorkspaceRelPath::try_from("crates/sub/src/lib.rs").unwrap();
        m1.reaching_test_packages = vec!["sub".to_owned()];
        m1.column = None;
        m1.end_line = None;
        m1.end_column = None;

        // Build snapshot & seed shard with `is_scoped = true` and `member_dir_prefixes = {"sub": "crates/sub"}`.
        let rustflags =
            hash_effective_rustflags_values("x86_64-unknown-linux-gnu", None, None, None, None);
        let source_snap =
            hash_workspace_and_sibling_sources(&nested_ws, &cache_dir, &output_dir, None).unwrap();
        let lock_hash = hash_normalized_cargo_lock(&nested_ws, None).unwrap();
        let env = CacheKeyEnvironment {
            cache_format_version: CACHE_FORMAT_VERSION,
            turtles_version: env!("CARGO_PKG_VERSION").to_owned(),
            rustc_version_verbose: "rustc 1.100.0\nhost: x86_64-unknown-linux-gnu".to_owned(),
            target_triple: "x86_64-unknown-linux-gnu".to_owned(),
            cargo_profile: "test".to_owned(),
            sorted_cargo_features: Vec::new(),
            all_features: false,
            no_default_features: false,
            encoded_rustflags_blake3: rustflags.clone(),
            cargo_lock_blake3: lock_hash.clone(),
            source_snapshot: source_snap.clone(),
            member_dir_prefixes: BTreeMap::from([("sub".to_owned(), "crates/sub".to_owned())]),
            build_packages: vec!["sub".to_owned()],
            test_packages: Vec::new(),
            test_workspace: false,
            exclude_files: Vec::new(),
            exclude_re: Vec::new(),
            test_filters: Vec::new(),
            exclude_tests: Vec::new(),
        };

        // Missing file in source_snapshot hits the `None` arm in `compute_warm_mutant_key`.
        let mut missing_file_mutant = m1.clone();
        missing_file_mutant.file = WorkspaceRelPath::try_from("crates/sub/src/absent.rs").unwrap();
        let missing_key = compute_warm_mutant_key(&env, &missing_file_mutant);
        assert_ne!(missing_key, compute_warm_mutant_key(&env, &m1));

        let store = VerdictCacheStore::open(&nested_ws.root, &cache_dir, None).unwrap();
        let shard = shard_for_workspace_file(&nested_ws, &m1.package, &m1.file);
        let m1_key = compute_warm_mutant_key(&env, &m1);
        let wrong_fp_entry = CacheEntry {
            schema_version: CACHE_ENTRY_SCHEMA_VERSION,
            cache_key: m1_key.clone(),
            fingerprint: Fingerprint::try_from("e".repeat(64)).unwrap(),
            verdict: Verdict::Caught,
            duration_ms: 4,
            recorded_at: Rfc3339Utc::now_utc(),
            killing_test: Some(CanonicalTestKey::try_from("sub::lib::sub::tests::t1").unwrap()),
        };
        store
            .append_and_maybe_compact(&shard, &wrong_fp_entry)
            .unwrap();

        let snapshot = WarmRunSnapshot {
            schema_version: WARM_INDEX_SCHEMA_VERSION,
            cache_format_version: CACHE_FORMAT_VERSION,
            turtles_version: env!("CARGO_PKG_VERSION").to_owned(),
            skip_rule_version: 1,
            report_schema_version: REPORT_SCHEMA_VERSION,
            scope_key: scoped.scope_key(),
            rustc_version_verbose: "rustc 1.100.0\nhost: x86_64-unknown-linux-gnu".to_owned(),
            target_triple: "x86_64-unknown-linux-gnu".to_owned(),
            cargo_profile: "test".to_owned(),
            sorted_cargo_features: Vec::new(),
            all_features: false,
            no_default_features: false,
            test_packages: Vec::new(),
            test_workspace: false,
            encoded_rustflags_blake3: rustflags.clone(),
            has_lockfile: true,
            cargo_lock_blake3: lock_hash,
            combined_sources_blake3: source_snap.combined_sources_blake3,
            diff_scoped: false,
            baseline_summary: BaselineSummary {
                ready: true,
                passed: true,
                tests_total: 1,
                failed_tests: Vec::new(),
                excluded_flaky_tests: Vec::new(),
                duration_ms: 10,
            },
            skips_by_category: SkipsByCategory::default(),
            excluded_inline_test_items: 0,
            user_exclusions: UserExclusionSummary::default(),
            unviable_outcomes: vec![OutcomeRecord {
                schema_version: OUTCOME_SCHEMA_VERSION,
                mutant_id: Some(MutantId::try_from(9).unwrap()),
                fingerprint: Fingerprint::try_from("c".repeat(64)).unwrap(),
                cache_key: None,
                file: WorkspaceRelPath::try_from("crates/sub/src/lib.rs").unwrap(),
                line: 1,
                column: None,
                end_line: None,
                end_column: None,
                operator: "+".to_owned(),
                replacement: "-".to_owned(),
                verdict: Verdict::Unviable,
                duration_ms: 0,
                killing_test: None,
                reaching_tests: Vec::new(),
                cached: false,
                status_reason: None,
                source_snippet: Some("x + 1".to_owned()),
                enclosing_item_path: Some("f".to_owned()),
            }],
            equivalent_outcomes: vec![OutcomeRecord {
                schema_version: OUTCOME_SCHEMA_VERSION,
                mutant_id: None,
                fingerprint: Fingerprint::try_from("d".repeat(64)).unwrap(),
                cache_key: None,
                file: WorkspaceRelPath::try_from("crates/sub/src/lib.rs").unwrap(),
                line: 1,
                column: None,
                end_line: None,
                end_column: None,
                operator: "+".to_owned(),
                replacement: "-".to_owned(),
                verdict: Verdict::Equivalent,
                duration_ms: 0,
                killing_test: None,
                reaching_tests: Vec::new(),
                cached: false,
                status_reason: Some("algebraic".to_owned()),
                source_snippet: Some("x + 1".to_owned()),
                enclosing_item_path: Some("f".to_owned()),
            }],
            viable_mutants: vec![m1.clone()],
        };
        persist_warm_snapshot(&nested_ws.root, &cache_dir, &scoped, &snapshot, None).unwrap();

        let reader = TestManualReader::new();
        let provider = SdkMeterProvider::builder()
            .with_reader(reader.clone())
            .build();
        let metrics = CacheMetrics::new(&provider.meter("turtles-exec"));
        let capture = WarmCaptureSubscriber::default();
        let dir_str = dir.path().to_string_lossy().into_owned();

        let probe = WarmProbeRequest {
            workspace: &nested_ws,
            cache_dir: &cache_dir,
            output_dir: &output_dir,
            scope: &scoped,
            shard: None,
            rustc_version_verbose: "rustc 1.100.0\nhost: x86_64-unknown-linux-gnu",
            target_triple: "x86_64-unknown-linux-gnu",
            cargo_profile: "test",
            sorted_cargo_features: &[],
            all_features: false,
            no_default_features: false,
            encoded_rustflags_blake3: &rustflags,
            skip_rule_version: 1,
            report_schema_version: REPORT_SCHEMA_VERSION,
            metrics: Some(&metrics),
        };

        tracing::subscriber::with_default(capture.clone(), || {
            // 1. Fingerprint mismatch in cached shard entry causes clean Fallback.
            assert!(matches!(
                resolve_warm_cache_prebuild(&probe).unwrap(),
                WarmProbeOutcome::Fallback
            ));

            // Now append matching fingerprint entry -> resolves warm hit cleanly.
            let good_entry = CacheEntry {
                fingerprint: m1.fingerprint.clone(),
                ..wrong_fp_entry
            };
            store.append_and_maybe_compact(&shard, &good_entry).unwrap();
            assert!(matches!(
                resolve_warm_cache_prebuild(&probe).unwrap(),
                WarmProbeOutcome::Hit(_)
            ));

            // 2. Oversized sparse warm snapshot (> MAX_REACH_FILE_BYTES) degrades fail-closed with telemetry.
            let snap_abs = nested_ws
                .root
                .join(".turtles/cache")
                .join(scoped.snapshot_rel_path().as_str());
            let sparse = fs::File::create(&snap_abs).unwrap();
            sparse.set_len(MAX_REACH_FILE_BYTES as u64 + 1).unwrap();
            drop(sparse);
            assert!(matches!(
                resolve_warm_cache_prebuild(&probe).unwrap(),
                WarmProbeOutcome::Fallback
            ));
            let probe_no_metrics = WarmProbeRequest {
                metrics: None,
                ..probe
            };
            assert!(matches!(
                resolve_warm_cache_prebuild(&probe_no_metrics).unwrap(),
                WarmProbeOutcome::Fallback
            ));
            fs::remove_file(&snap_abs).unwrap();

            // 3. Directory at snap_abs triggers confinement rejection on load and atomic persist error on persist.
            fs::create_dir_all(&snap_abs).unwrap();
            assert!(matches!(
                resolve_warm_cache_prebuild(&probe),
                Err(ExecError::Model(_))
            ));
            assert!(matches!(
                resolve_warm_cache_prebuild(&probe_no_metrics),
                Err(ExecError::Model(_))
            ));
            // persist_warm_snapshot treats atomic persist failure as non-fatal Ok(()) and records metric.
            persist_warm_snapshot(
                &nested_ws.root,
                &cache_dir,
                &scoped,
                &snapshot,
                Some(&metrics),
            )
            .unwrap();
            persist_warm_snapshot(&nested_ws.root, &cache_dir, &scoped, &snapshot, None).unwrap();
            fs::remove_dir(&snap_abs).unwrap();

            // 4. Directory at lock_rel triggers open_warm_lock confinement rejection (both load & persist).
            let lock_abs = nested_ws
                .root
                .join(".turtles/cache")
                .join(scoped.lock_rel_path().as_str());
            if lock_abs.exists() {
                fs::remove_file(&lock_abs).unwrap();
            }
            fs::create_dir_all(&lock_abs).unwrap();
            assert!(matches!(
                persist_warm_snapshot(
                    &nested_ws.root,
                    &cache_dir,
                    &scoped,
                    &snapshot,
                    Some(&metrics)
                ),
                Err(ExecError::Model(_))
            ));
            assert!(matches!(
                persist_warm_snapshot(&nested_ws.root, &cache_dir, &scoped, &snapshot, None),
                Err(ExecError::Model(_))
            ));
            fs::remove_dir(&lock_abs).unwrap();
        });

        assert!(collect_counter_sum(&reader, "storage.confinement.rejected_total") >= 2);
        assert!(collect_counter_sum(&reader, "cache.corrupt_line_discarded_total") >= 1);
        assert!(collect_counter_sum(&reader, "storage.atomic_persist.error_total") >= 1);
        let warnings = capture.0.warnings.lock().unwrap();
        assert!(!warnings.is_empty());
        for w in warnings.iter() {
            assert!(
                !w.contains(&dir_str),
                "warm_cache warning leaked raw temp dir path: {w}"
            );
        }

        // 5. Codec edge cases: absent user_exclusions defaults cleanly, invalid equivalent_outcomes,
        //    non-array viable_mutants, and every WarmViableMutant / take_* error branch.
        let base_bytes = snapshot.to_json_bytes().unwrap();
        let base_json: serde_json::Value = serde_json::from_slice(&base_bytes).unwrap();

        // Missing user_exclusions defaults cleanly.
        let mut no_ux = base_json.as_object().unwrap().clone();
        no_ux.remove("user_exclusions");
        let parsed_no_ux = WarmRunSnapshot::from_json_bytes(
            &serde_json::to_vec(&serde_json::Value::Object(no_ux)).unwrap(),
        )
        .unwrap();
        assert_eq!(
            parsed_no_ux.user_exclusions,
            UserExclusionSummary::default()
        );

        // Wrong verdict in equivalent_outcomes rejected.
        let mut bad_eq = snapshot.clone();
        bad_eq.equivalent_outcomes[0].verdict = Verdict::Caught;
        assert_eq!(
            WarmRunSnapshot::from_json_bytes(&bad_eq.to_json_bytes().unwrap()),
            Err("invalid_field")
        );

        // Non-array viable_mutants & invalid scalar types rejected.
        for (field, bad_val) in [
            ("schema_version", serde_json::json!(u64::from(u32::MAX) + 1)),
            ("schema_version", serde_json::json!("bad")),
            ("sorted_cargo_features", serde_json::json!("not-array")),
            ("sorted_cargo_features", serde_json::json!([123])),
            ("all_features", serde_json::json!("not-bool")),
            ("excluded_inline_test_items", serde_json::json!("not-u64")),
            ("turtles_version", serde_json::json!("")),
            ("scope_key", serde_json::json!("not-hex")),
            ("viable_mutants", serde_json::json!({})),
            ("viable_mutants", serde_json::json!(["not-an-object"])),
        ] {
            let mut obj = base_json.as_object().unwrap().clone();
            obj.insert(field.to_owned(), bad_val);
            let encoded = serde_json::to_vec(&serde_json::Value::Object(obj)).unwrap();
            assert_eq!(
                WarmRunSnapshot::from_json_bytes(&encoded),
                Err("invalid_field"),
                "expected invalid_field for top-level {field}"
            );
        }

        // WarmViableMutant field validation edge cases.
        for (field, bad_val) in [
            ("mutant_id", serde_json::json!(0)),
            ("fingerprint", serde_json::json!("bad")),
            ("file", serde_json::json!("../escape.rs")),
            ("column", serde_json::json!("not-u32")),
            ("column", serde_json::json!(u64::from(u32::MAX) + 1)),
            ("column", serde_json::json!(-1)),
            ("source_snippet", serde_json::json!("bad\x00snippet")),
            (
                "source_snippet",
                serde_json::json!("x".repeat(turtles_model::MAX_SOURCE_SNIPPET_BYTES + 1)),
            ),
            ("enclosing_item_path", serde_json::json!("bad\x07path")),
            (
                "enclosing_item_path",
                serde_json::json!("x".repeat(turtles_model::MAX_ENCLOSING_ITEM_PATH_BYTES + 1)),
            ),
            ("reaching_tests", serde_json::json!(["invalid\x00test"])),
            ("reaching_test_packages", serde_json::json!([42])),
        ] {
            let mut root = base_json.clone();
            root["viable_mutants"][0]
                .as_object_mut()
                .unwrap()
                .insert(field.to_owned(), bad_val);
            let encoded = serde_json::to_vec(&root).unwrap();
            assert_eq!(
                WarmRunSnapshot::from_json_bytes(&encoded),
                Err("invalid_field"),
                "expected invalid_field for WarmViableMutant.{field}"
            );
        }
    }
}
