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

use tracing::{info_span, warn};
use turtles_model::{
    BaselineSummary, CacheKey, CanonicalTestKey, ConstFallbackSummary,
    DEFAULT_MAX_DIAGNOSTIC_BYTES, EquivalentsLedger, ExecutionMode, Fingerprint, FramedHasher,
    IndexedOutcomeRecord, MAX_REACH_FILE_BYTES, MutantId, OUTCOME_SCHEMA_VERSION, OperatorFamily,
    OutcomeRecord, PathContainmentError, ReachGraph, ReadBoundedError, SchemaError, ShardSpec,
    SkipsByCategory, TestBaselineTiming, TestNameTable, TimeoutMultiplier, TurtlesError,
    UserExclusionSummary, Verdict, WarmRunSnapshotWire, WarmViableMutantWire, WeakMutationSummary,
    WorkspaceRelPath, is_symlink_or_reparse, open_confined_lock_file, open_confined_readonly,
    read_bounded, sanitize_diagnostic_fragment,
};

use crate::baseline::{DiscoveredBaselineTest, compute_test_timeout_ms};
use crate::cache::{
    CACHE_FORMAT_VERSION, CACHE_V1_SUBDIR, CacheKeyEnvironment, CacheMetrics, CacheShardDescriptor,
    ShardSnapshot, VerdictCacheSession, VerdictCacheStore, WorkspaceSourceSnapshot,
    compute_verdict_cache_key, hash_normalized_cargo_lock, hash_reaching_test_inputs_from_packages,
    hash_workspace_and_sibling_sources_parallel, shard_for_workspace_file, write_and_persist_bytes,
};
use crate::cache_inputs::DEFAULT_HASH_WORKERS;
use crate::const_fn_fallback::CONST_EVAL_E0080_STATUS_REASON;
use crate::execute::MutantDescriptor;
use crate::scratch::ScratchMetrics;
use crate::shard::{ShardMutantEntry, ShardPartition, partition_viable_mutants};
use crate::warm_compiled_scratch::{
    VerifiedCompiledScratchLease, WarmCompiledScratch, compiled_scratch_to_wire,
    verify_and_acquire_compiled_scratch, wire_to_compiled_scratch,
};
use crate::workspace::TargetWorkspace;
use crate::{ExecError, os_type_label};

/// On-disk schema version for `<cache_dir>/v1/warm-<scope_hash16>.json`.
pub use turtles_model::WARM_INDEX_SCHEMA_VERSION;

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
    pub include_re: Vec<String>,
    pub exclude_re: Vec<String>,
    pub test_filters: Vec<String>,
    pub exclude_tests: Vec<String>,
    pub operators: Vec<OperatorFamily>,
    pub exclude_operators: Vec<OperatorFamily>,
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
    pub execution_mode: ExecutionMode,
    pub weak_mutation_enabled: bool,
    pub test_targets: Vec<String>,
    pub test_lib: bool,
    pub manifest_path: Option<WorkspaceRelPath>,
    pub extra_sibling_assets: Vec<String>,
}

impl WarmScopeDescriptor {
    /// Computes the deterministic length-framed BLAKE3 key for this scope.
    pub fn scope_key(&self) -> CacheKey {
        let selected_packages: BTreeSet<&str> =
            self.selected_packages.iter().map(String::as_str).collect();
        let build_packages: BTreeSet<&str> =
            self.build_packages.iter().map(String::as_str).collect();
        let test_packages: BTreeSet<&str> = self.test_packages.iter().map(String::as_str).collect();
        let test_targets: BTreeSet<&str> = self.test_targets.iter().map(String::as_str).collect();
        let extra_sibling_assets: BTreeSet<&str> = self
            .extra_sibling_assets
            .iter()
            .map(String::as_str)
            .collect();
        let features: BTreeSet<&str> = self.features.iter().map(String::as_str).collect();
        let selected_files: BTreeSet<&str> = self
            .selected_files
            .iter()
            .map(WorkspaceRelPath::as_str)
            .collect();
        let exclude_files: BTreeSet<&str> = self.exclude_files.iter().map(String::as_str).collect();
        let include_re: BTreeSet<&str> = self.include_re.iter().map(String::as_str).collect();
        let exclude_re: BTreeSet<&str> = self.exclude_re.iter().map(String::as_str).collect();
        let test_filters: BTreeSet<&str> = self.test_filters.iter().map(String::as_str).collect();
        let exclude_tests: BTreeSet<&str> = self.exclude_tests.iter().map(String::as_str).collect();
        let operators: BTreeSet<OperatorFamily> = self.operators.iter().copied().collect();
        let exclude_operators: BTreeSet<OperatorFamily> =
            self.exclude_operators.iter().copied().collect();

        let mut hasher = FramedHasher::new("turtles:warm-scope:v2");
        hasher
            .update_str(self.execution_mode.as_str())
            .update_u32(u32::from(self.weak_mutation_enabled))
            .update_u64(selected_packages.len() as u64);
        for pkg in selected_packages {
            hasher.update_str(pkg);
        }
        hasher.update_u64(build_packages.len() as u64);
        for pkg in build_packages {
            hasher.update_str(pkg);
        }
        hasher
            .update_u32(u32::from(self.test_workspace))
            .update_u32(u32::from(self.test_lib))
            .update_u64(test_packages.len() as u64);
        for pkg in test_packages {
            hasher.update_str(pkg);
        }
        hasher.update_u64(test_targets.len() as u64);
        for target in test_targets {
            hasher.update_str(target);
        }
        hasher
            .update_opt_str(self.manifest_path.as_ref().map(WorkspaceRelPath::as_str))
            .update_u64(extra_sibling_assets.len() as u64);
        for asset in extra_sibling_assets {
            hasher.update_str(asset);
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
        hasher.update_u64(include_re.len() as u64);
        for pat in include_re {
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
        hasher.update_u64(operators.len() as u64);
        for op in operators {
            hasher.update_str(op.as_str());
        }
        hasher.update_u64(exclude_operators.len() as u64);
        for op in exclude_operators {
            hasher.update_str(op.as_str());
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
    pub execution_mode: ExecutionMode,
    pub not_infected: bool,
    pub uncached_transient: bool,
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
            execution_mode: ExecutionMode::SingleBuildSchemata,
            not_infected: false,
            uncached_transient: false,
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
    pub operators: Vec<OperatorFamily>,
    pub exclude_operators: Vec<OperatorFamily>,
    pub execution_mode: ExecutionMode,
    pub weak_mutation_enabled: bool,
    pub test_targets: Vec<String>,
    pub test_lib: bool,
    pub manifest_path: Option<WorkspaceRelPath>,
    pub extra_sibling_assets: Vec<String>,
    pub mirrored_sibling_assets_blake3: CacheKey,
    pub encoded_rustflags_blake3: CacheKey,
    pub has_lockfile: bool,
    pub cargo_lock_blake3: CacheKey,
    pub combined_sources_blake3: CacheKey,
    pub diff_scoped: bool,
    pub baseline_summary: BaselineSummary,
    pub skips_by_category: SkipsByCategory,
    pub excluded_inline_test_items: u64,
    pub user_exclusions: UserExclusionSummary,
    pub const_fallback: ConstFallbackSummary,
    pub weak_mutation: WeakMutationSummary,
    pub unviable_outcomes: Vec<OutcomeRecord>,
    pub equivalent_outcomes: Vec<OutcomeRecord>,
    pub viable_mutants: Vec<WarmViableMutant>,
    pub compiled_scratch: Option<WarmCompiledScratch>,
}

impl WarmRunSnapshot {
    /// Serializes this snapshot into compact UTF-8 JSON bytes terminated with `\n`.
    pub fn to_json_bytes(&self) -> Result<Vec<u8>, ExecError> {
        let wire = snapshot_to_wire(self)?;
        match wire.to_json_bytes() {
            Ok(bytes) => Ok(bytes),
            Err(err) => Err(ExecError::Model(TurtlesError::Schema(err))),
        }
    }

    /// Parses and validates a warm snapshot fail-closed, rejecting oversized inputs,
    /// excessive JSON nesting depth, invalid records, and unknown fields.
    pub fn from_json_bytes(bytes: &[u8]) -> Result<Self, &'static str> {
        let wire = WarmRunSnapshotWire::from_json_bytes(bytes)?;
        wire_to_snapshot(wire)
    }
}

fn snapshot_to_wire(snapshot: &WarmRunSnapshot) -> Result<WarmRunSnapshotWire, ExecError> {
    let mut keys = BTreeSet::new();
    for mutant in &snapshot.viable_mutants {
        for key in &mutant.reaching_tests {
            keys.insert(key.clone());
        }
    }
    for outcome in snapshot
        .unviable_outcomes
        .iter()
        .chain(snapshot.equivalent_outcomes.iter())
    {
        if let Some(key) = &outcome.killing_test {
            keys.insert(key.clone());
        }
        for key in &outcome.reaching_tests {
            keys.insert(key.clone());
        }
    }

    let mut total_key_bytes: usize = 0;
    for key in &keys {
        total_key_bytes = total_key_bytes.saturating_add(key.as_str().len().saturating_add(3));
    }
    if total_key_bytes > MAX_REACH_FILE_BYTES {
        return Err(ExecError::Model(TurtlesError::Schema(
            SchemaError::InputTooLarge {
                limit_bytes: MAX_REACH_FILE_BYTES,
            },
        )));
    }

    let table = match TestNameTable::from_keys_sorted(keys) {
        Ok(table) => table,
        Err(err) => return Err(ExecError::Model(TurtlesError::Schema(err))),
    };
    let index = table.index_map();

    let mut unviable_outcomes = Vec::with_capacity(snapshot.unviable_outcomes.len());
    for outcome in &snapshot.unviable_outcomes {
        let indexed = match IndexedOutcomeRecord::from_outcome(outcome, index) {
            Ok(item) => item,
            Err(err) => return Err(ExecError::Model(TurtlesError::Schema(err))),
        };
        unviable_outcomes.push(indexed);
    }

    let mut equivalent_outcomes = Vec::with_capacity(snapshot.equivalent_outcomes.len());
    for outcome in &snapshot.equivalent_outcomes {
        let indexed = match IndexedOutcomeRecord::from_outcome(outcome, index) {
            Ok(item) => item,
            Err(err) => return Err(ExecError::Model(TurtlesError::Schema(err))),
        };
        equivalent_outcomes.push(indexed);
    }

    let mut viable_mutants = Vec::with_capacity(snapshot.viable_mutants.len());
    for mutant in &snapshot.viable_mutants {
        let mut indices = Vec::with_capacity(mutant.reaching_tests.len());
        for key in &mutant.reaching_tests {
            if let Some(idx) = index.get(key) {
                indices.push(*idx);
            }
        }
        indices.sort_unstable();
        indices.dedup();
        viable_mutants.push(WarmViableMutantWire {
            mutant_id: mutant.mutant_id,
            fingerprint: mutant.fingerprint.clone(),
            package: mutant.package.clone(),
            file: mutant.file.clone(),
            byte_start: mutant.byte_start,
            byte_end: mutant.byte_end,
            line: mutant.line,
            column: mutant.column,
            end_line: mutant.end_line,
            end_column: mutant.end_column,
            operator: mutant.operator.clone(),
            replacement: mutant.replacement.clone(),
            source_snippet: mutant.source_snippet.clone(),
            enclosing_item_path: mutant.enclosing_item_path.clone(),
            reaching_test_indices: indices,
            reaching_test_packages: mutant.reaching_test_packages.clone(),
            execution_mode: mutant.execution_mode,
            not_infected: mutant.not_infected,
            uncached_transient: mutant.uncached_transient,
        });
    }

    let compiled_scratch = match &snapshot.compiled_scratch {
        Some(meta) => Some(compiled_scratch_to_wire(meta, index)?),
        None => None,
    };

    Ok(WarmRunSnapshotWire {
        schema_version: snapshot.schema_version,
        cache_format_version: snapshot.cache_format_version,
        turtles_version: snapshot.turtles_version.clone(),
        skip_rule_version: snapshot.skip_rule_version,
        report_schema_version: snapshot.report_schema_version,
        scope_key: snapshot.scope_key.clone(),
        rustc_version_verbose: snapshot.rustc_version_verbose.clone(),
        target_triple: snapshot.target_triple.clone(),
        cargo_profile: snapshot.cargo_profile.clone(),
        sorted_cargo_features: snapshot.sorted_cargo_features.clone(),
        all_features: snapshot.all_features,
        no_default_features: snapshot.no_default_features,
        test_packages: snapshot.test_packages.clone(),
        test_workspace: snapshot.test_workspace,
        operators: snapshot.operators.clone(),
        exclude_operators: snapshot.exclude_operators.clone(),
        execution_mode: snapshot.execution_mode,
        weak_mutation_enabled: snapshot.weak_mutation_enabled,
        test_targets: snapshot.test_targets.clone(),
        test_lib: snapshot.test_lib,
        manifest_path: snapshot.manifest_path.clone(),
        extra_sibling_assets: snapshot.extra_sibling_assets.clone(),
        mirrored_sibling_assets_blake3: snapshot.mirrored_sibling_assets_blake3.clone(),
        encoded_rustflags_blake3: snapshot.encoded_rustflags_blake3.clone(),
        has_lockfile: snapshot.has_lockfile,
        cargo_lock_blake3: snapshot.cargo_lock_blake3.clone(),
        combined_sources_blake3: snapshot.combined_sources_blake3.clone(),
        diff_scoped: snapshot.diff_scoped,
        baseline_summary: snapshot.baseline_summary.clone(),
        skips_by_category: snapshot.skips_by_category,
        excluded_inline_test_items: snapshot.excluded_inline_test_items,
        user_exclusions: snapshot.user_exclusions,
        const_fallback: snapshot.const_fallback,
        weak_mutation: snapshot.weak_mutation,
        test_table: table.entries().to_vec(),
        unviable_outcomes,
        equivalent_outcomes,
        viable_mutants,
        compiled_scratch,
    })
}

fn wire_to_snapshot(wire: WarmRunSnapshotWire) -> Result<WarmRunSnapshot, &'static str> {
    let table = match TestNameTable::from_keys_strict(wire.test_table) {
        Ok(t) => t,
        Err(_) => return Err("invalid_field"),
    };
    let mut budget = turtles_model::ExpansionBudget::new();

    let mut unviable_outcomes = Vec::with_capacity(wire.unviable_outcomes.len());
    for rec in wire.unviable_outcomes {
        match rec.expand(&table, &mut budget) {
            Ok(expanded) => unviable_outcomes.push(expanded),
            Err(_) => return Err("invalid_field"),
        }
    }

    let mut equivalent_outcomes = Vec::with_capacity(wire.equivalent_outcomes.len());
    for rec in wire.equivalent_outcomes {
        match rec.expand(&table, &mut budget) {
            Ok(expanded) => equivalent_outcomes.push(expanded),
            Err(_) => return Err("invalid_field"),
        }
    }

    let mut viable_mutants = Vec::with_capacity(wire.viable_mutants.len());
    for mutant in wire.viable_mutants {
        let mut reaching_tests = Vec::with_capacity(mutant.reaching_test_indices.len());
        for idx in mutant.reaching_test_indices {
            let key = match table.resolve(idx) {
                Ok(k) => k,
                Err(_) => return Err("invalid_field"),
            };
            if budget.charge_test(key).is_err() {
                return Err("invalid_field");
            }
            reaching_tests.push(key.clone());
        }
        viable_mutants.push(WarmViableMutant {
            mutant_id: mutant.mutant_id,
            fingerprint: mutant.fingerprint,
            package: mutant.package,
            file: mutant.file,
            byte_start: mutant.byte_start,
            byte_end: mutant.byte_end,
            line: mutant.line,
            column: mutant.column,
            end_line: mutant.end_line,
            end_column: mutant.end_column,
            operator: mutant.operator,
            replacement: mutant.replacement,
            source_snippet: mutant.source_snippet,
            enclosing_item_path: mutant.enclosing_item_path,
            reaching_tests,
            reaching_test_packages: mutant.reaching_test_packages,
            execution_mode: mutant.execution_mode,
            not_infected: mutant.not_infected,
            uncached_transient: mutant.uncached_transient,
        });
    }

    let compiled_scratch = match wire.compiled_scratch {
        Some(cs) => Some(wire_to_compiled_scratch(cs, &table)?),
        None => None,
    };

    Ok(WarmRunSnapshot {
        schema_version: wire.schema_version,
        cache_format_version: wire.cache_format_version,
        turtles_version: wire.turtles_version,
        skip_rule_version: wire.skip_rule_version,
        report_schema_version: wire.report_schema_version,
        scope_key: wire.scope_key,
        rustc_version_verbose: wire.rustc_version_verbose,
        target_triple: wire.target_triple,
        cargo_profile: wire.cargo_profile,
        sorted_cargo_features: wire.sorted_cargo_features,
        all_features: wire.all_features,
        no_default_features: wire.no_default_features,
        test_packages: wire.test_packages,
        test_workspace: wire.test_workspace,
        operators: wire.operators,
        exclude_operators: wire.exclude_operators,
        execution_mode: wire.execution_mode,
        weak_mutation_enabled: wire.weak_mutation_enabled,
        test_targets: wire.test_targets,
        test_lib: wire.test_lib,
        manifest_path: wire.manifest_path,
        extra_sibling_assets: wire.extra_sibling_assets,
        mirrored_sibling_assets_blake3: wire.mirrored_sibling_assets_blake3,
        encoded_rustflags_blake3: wire.encoded_rustflags_blake3,
        has_lockfile: wire.has_lockfile,
        cargo_lock_blake3: wire.cargo_lock_blake3,
        combined_sources_blake3: wire.combined_sources_blake3,
        diff_scoped: wire.diff_scoped,
        baseline_summary: wire.baseline_summary,
        skips_by_category: wire.skips_by_category,
        excluded_inline_test_items: wire.excluded_inline_test_items,
        user_exclusions: wire.user_exclusions,
        const_fallback: wire.const_fallback,
        weak_mutation: wire.weak_mutation,
        unviable_outcomes,
        equivalent_outcomes,
        viable_mutants,
        compiled_scratch,
    })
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
    pub mirrored_sibling_assets_blake3: &'a CacheKey,
    pub skip_rule_version: u32,
    pub report_schema_version: u32,
    pub metrics: Option<&'a CacheMetrics>,
}

/// Verified 100%-cache-hit resolution ready for report finalization without
/// preparing scratch, rebuilding, or executing any test binary.
#[derive(Debug, Clone)]
pub struct WarmCacheResolution {
    pub partition: ShardPartition,
    pub execution_mode: ExecutionMode,
    pub baseline_summary: BaselineSummary,
    pub skips_by_category: SkipsByCategory,
    pub excluded_inline_test_items: u64,
    pub user_exclusions: UserExclusionSummary,
    pub const_fallback: ConstFallbackSummary,
    pub weak_mutation: WeakMutationSummary,
    pub diff_scoped: bool,
    pub unviable_outcomes: Vec<OutcomeRecord>,
    pub equivalent_outcomes: Vec<OutcomeRecord>,
    pub viable_outcomes: Vec<OutcomeRecord>,
    pub cache_hits: u64,
}

/// Context enabling partial warm-cache reruns against verified compiled scratch binaries.
pub struct WarmPartialProbeContext<'a> {
    pub compiled_scratch_pool_dir: &'a Path,
    pub timeout_multiplier: TimeoutMultiplier,
    pub min_timeout_ms: u64,
    pub scratch_metrics: Option<&'a ScratchMetrics>,
}

/// Verified partial warm-cache resolution carrying cached outcomes, uncached transient
/// Stage-1 mutants, their compiled-scratch reach metadata, and the held exclusive slot lock.
#[derive(Debug)]
pub struct WarmPartialResolution {
    pub partition: ShardPartition,
    pub execution_mode: ExecutionMode,
    pub baseline_summary: BaselineSummary,
    pub skips_by_category: SkipsByCategory,
    pub excluded_inline_test_items: u64,
    pub user_exclusions: UserExclusionSummary,
    pub const_fallback: ConstFallbackSummary,
    pub weak_mutation: WeakMutationSummary,
    pub diff_scoped: bool,
    pub unviable_outcomes: Vec<OutcomeRecord>,
    pub equivalent_outcomes: Vec<OutcomeRecord>,
    pub cached_viable_outcomes: Vec<OutcomeRecord>,
    pub uncached_mutants: Vec<MutantDescriptor>,
    pub uncached_reach_graph: ReachGraph,
    pub uncached_timings: BTreeMap<CanonicalTestKey, TestBaselineTiming>,
    pub uncached_discovered_tests: BTreeMap<CanonicalTestKey, DiscoveredBaselineTest>,
    pub cache_session: VerdictCacheSession,
    pub compiled_scratch_lease: VerifiedCompiledScratchLease,
    pub snapshot_for_upgrade: WarmRunSnapshot,
}

/// Outcome of [`resolve_warm_cache_prebuild`] or
/// [`resolve_warm_cache_prebuild_with_compiled_scratch`].
#[derive(Debug)]
pub enum WarmProbeOutcome {
    Hit(Box<WarmCacheResolution>),
    PartialHit(Box<WarmPartialResolution>),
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
    let lock_rel = scope.lock_rel_path();
    let snap_rel = scope.snapshot_rel_path();
    let payload = match snapshot.to_json_bytes() {
        Err(ExecError::Model(TurtlesError::Schema(SchemaError::InputTooLarge { limit_bytes }))) => {
            if let Some(m) = metrics {
                m.record_atomic_persist_error("warm_index", "oversized_warm_index");
            }
            warn!(
                path = %snap_rel,
                artifact = "warm_index",
                "warm-cache scope snapshot would exceed {limit_bytes} bytes and is not written; an unchanged next run builds again but reuses cached verdicts"
            );
            return Ok(());
        }
        encoded => encoded?,
    };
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
    let mut slot = None;
    resolve_warm_cache_prebuild_with_snapshot(req, &mut slot, DEFAULT_HASH_WORKERS)
}

/// Variant of [`resolve_warm_cache_prebuild`] that caches and reuses a verified
/// [`WorkspaceSourceSnapshot`] across multiple mode probes and warm-probe-miss
/// live execution.
///
/// Leaves `*source_snapshot_slot` untouched on early store, snapshot-load, or
/// metadata-mismatch fallbacks; computes and stores it at most once after
/// metadata matches (preserving it on source-hash, lockfile, corrupt-shard, or
/// mutant cache-miss fallbacks).
pub fn resolve_warm_cache_prebuild_with_snapshot(
    req: &WarmProbeRequest<'_>,
    source_snapshot_slot: &mut Option<WorkspaceSourceSnapshot>,
    jobs: usize,
) -> Result<WarmProbeOutcome, ExecError> {
    resolve_warm_cache_prebuild_with_compiled_scratch(req, source_snapshot_slot, jobs, None)
}

/// Variant of [`resolve_warm_cache_prebuild_with_snapshot`] that can return
/// [`WarmProbeOutcome::PartialHit`] when all uncached mutants are transient Stage-1
/// timeouts backed by verified confined compiled-scratch test binaries.
pub fn resolve_warm_cache_prebuild_with_compiled_scratch(
    req: &WarmProbeRequest<'_>,
    source_snapshot_slot: &mut Option<WorkspaceSourceSnapshot>,
    jobs: usize,
    partial_ctx: Option<&WarmPartialProbeContext<'_>>,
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

    if source_snapshot_slot.is_none() {
        let computed = hash_workspace_and_sibling_sources_parallel(
            req.workspace,
            req.cache_dir,
            req.output_dir,
            jobs,
            req.metrics,
        )?;
        *source_snapshot_slot = Some(computed);
    }
    let source_snapshot = source_snapshot_slot
        .as_ref()
        .expect("source_snapshot_slot populated immediately above")
        .clone();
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
        include_re: req
            .scope
            .include_re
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
        operators: req
            .scope
            .operators
            .iter()
            .copied()
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect(),
        exclude_operators: req
            .scope
            .exclude_operators
            .iter()
            .copied()
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect(),
        execution_mode: req.scope.execution_mode,
        weak_mutation_enabled: req.scope.weak_mutation_enabled,
        test_targets: req
            .scope
            .test_targets
            .iter()
            .cloned()
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect(),
        test_lib: req.scope.test_lib,
        manifest_path: req.scope.manifest_path.clone(),
        mirrored_sibling_assets_blake3: req.mirrored_sibling_assets_blake3.clone(),
    };

    let mut peeked_shards: BTreeMap<String, ShardSnapshot> = BTreeMap::new();
    let mut mutant_shards: BTreeMap<MutantId, CacheShardDescriptor> = BTreeMap::new();
    let mut planned_hits: Vec<(&WarmViableMutant, CacheShardDescriptor, CacheKey)> =
        Vec::with_capacity(partition.selected.len());
    let mut uncached_mutants: Vec<&WarmViableMutant> = Vec::new();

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
        mutant_shards.insert(mutant.mutant_id, shard.clone());
        let Some(cached_entry) = peeked_shards
            .get(&stem)
            .and_then(|snap| snap.entries.get(&cache_key))
        else {
            uncached_mutants.push(mutant);
            continue;
        };
        if !cached_entry.verdict.is_cacheable()
            || cached_entry.validate().is_err()
            || cached_entry.fingerprint != mutant.fingerprint
            || (mutant.not_infected && cached_entry.verdict != Verdict::Missed)
        {
            return Ok(WarmProbeOutcome::Fallback);
        }

        planned_hits.push((mutant, shard, cache_key));
    }

    if uncached_mutants.is_empty() {
        let mut session =
            VerdictCacheSession::from_snapshot_parts(store, env, mutant_shards, peeked_shards);
        let Some(viable_outcomes) = commit_planned_hits(&mut session, &planned_hits)? else {
            return Ok(WarmProbeOutcome::Fallback);
        };
        let cache_hits = viable_outcomes.len() as u64;

        return Ok(WarmProbeOutcome::Hit(Box::new(WarmCacheResolution {
            partition,
            execution_mode: snapshot.execution_mode,
            baseline_summary: snapshot.baseline_summary,
            skips_by_category: snapshot.skips_by_category,
            excluded_inline_test_items: snapshot.excluded_inline_test_items,
            user_exclusions: snapshot.user_exclusions,
            const_fallback: snapshot.const_fallback,
            weak_mutation: snapshot.weak_mutation,
            diff_scoped: snapshot.diff_scoped,
            unviable_outcomes: snapshot.unviable_outcomes,
            equivalent_outcomes: snapshot.equivalent_outcomes,
            viable_outcomes,
            cache_hits,
        })));
    }

    let Some(ctx) = partial_ctx else {
        return Ok(WarmProbeOutcome::Fallback);
    };
    let Some(compiled_meta) = snapshot.compiled_scratch.as_ref() else {
        return Ok(WarmProbeOutcome::Fallback);
    };

    let mut required_tests: BTreeSet<CanonicalTestKey> = BTreeSet::new();
    for mutant in &uncached_mutants {
        if !mutant.uncached_transient || mutant.execution_mode != ExecutionMode::SingleBuildSchemata
        {
            return Ok(WarmProbeOutcome::Fallback);
        }
        for test_key in &mutant.reaching_tests {
            required_tests.insert(test_key.clone());
        }
    }

    let compiled_tests_by_key: BTreeMap<
        &CanonicalTestKey,
        &crate::warm_compiled_scratch::WarmDiscoveredTest,
    > = compiled_meta
        .discovered_tests
        .iter()
        .map(|t| (&t.test_key, t))
        .collect();
    for test_key in &required_tests {
        if !compiled_tests_by_key.contains_key(test_key) {
            return Ok(WarmProbeOutcome::Fallback);
        }
    }

    let Some(lease) = verify_and_acquire_compiled_scratch(
        ctx.compiled_scratch_pool_dir,
        &snapshot.scope_key,
        compiled_meta,
        &required_tests,
        ctx.scratch_metrics,
        req.metrics,
    )?
    else {
        return Ok(WarmProbeOutcome::Fallback);
    };

    let mut session =
        VerdictCacheSession::from_snapshot_parts(store, env, mutant_shards, peeked_shards);
    let Some(cached_viable_outcomes) = commit_planned_hits(&mut session, &planned_hits)? else {
        return Ok(WarmProbeOutcome::Fallback);
    };

    let mut uncached_descriptors = Vec::with_capacity(uncached_mutants.len());
    let mut uncached_ids = Vec::with_capacity(uncached_mutants.len());
    let mut uncached_hits: BTreeMap<CanonicalTestKey, BTreeSet<MutantId>> = BTreeMap::new();
    for mutant in &uncached_mutants {
        uncached_ids.push(mutant.mutant_id);
        uncached_descriptors.push(mutant.to_shard_entry().into_descriptor());
        for test_key in &mutant.reaching_tests {
            uncached_hits
                .entry(test_key.clone())
                .or_default()
                .insert(mutant.mutant_id);
        }
    }
    let uncached_reach_graph = ReachGraph::from_active_and_hits(&uncached_ids, uncached_hits);

    let mut uncached_timings = BTreeMap::new();
    let mut uncached_discovered_tests = BTreeMap::new();
    for test_key in &required_tests {
        let Some(test_meta) = compiled_tests_by_key.get(test_key) else {
            return Ok(WarmProbeOutcome::Fallback);
        };
        let Some(bin_meta) = compiled_meta
            .binaries
            .get(test_meta.executable_idx as usize)
        else {
            return Ok(WarmProbeOutcome::Fallback);
        };
        let timeout_limit_ms = compute_test_timeout_ms(
            test_meta.baseline_duration_ms,
            ctx.timeout_multiplier,
            ctx.min_timeout_ms,
        );
        uncached_timings.insert(
            test_key.clone(),
            TestBaselineTiming {
                test_key: test_key.clone(),
                baseline_duration_ms: test_meta.baseline_duration_ms,
                timeout_limit_ms,
            },
        );
        uncached_discovered_tests.insert(
            test_key.clone(),
            DiscoveredBaselineTest {
                key: test_key.clone(),
                package_name: test_meta.package_name.clone(),
                executable: bin_meta.rel_path.to_confined_path(&lease.scratch_root),
                member_dir: test_meta
                    .member_dir_rel
                    .to_confined_path(&lease.scratch_root),
                test_name: test_meta.test_name.clone(),
            },
        );
    }

    Ok(WarmProbeOutcome::PartialHit(Box::new(
        WarmPartialResolution {
            partition,
            execution_mode: snapshot.execution_mode,
            baseline_summary: snapshot.baseline_summary.clone(),
            skips_by_category: snapshot.skips_by_category,
            excluded_inline_test_items: snapshot.excluded_inline_test_items,
            user_exclusions: snapshot.user_exclusions,
            const_fallback: snapshot.const_fallback,
            weak_mutation: snapshot.weak_mutation,
            diff_scoped: snapshot.diff_scoped,
            unviable_outcomes: snapshot.unviable_outcomes.clone(),
            equivalent_outcomes: snapshot.equivalent_outcomes.clone(),
            cached_viable_outcomes,
            uncached_mutants: uncached_descriptors,
            uncached_reach_graph,
            uncached_timings,
            uncached_discovered_tests,
            cache_session: session,
            compiled_scratch_lease: lease,
            snapshot_for_upgrade: snapshot,
        },
    )))
}

fn commit_planned_hits(
    session: &mut VerdictCacheSession,
    planned_hits: &[(&WarmViableMutant, CacheShardDescriptor, CacheKey)],
) -> Result<Option<Vec<OutcomeRecord>>, ExecError> {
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
        let lookup = session.lookup_with_reason(shard, cache_key, Some(&mutant.fingerprint))?;
        let Some(entry) = lookup.entry else {
            return Ok(None);
        };
        let status_reason = (mutant.execution_mode == ExecutionMode::ConstFnFallback
            && entry.verdict == Verdict::Caught
            && entry.killing_test.is_none())
        .then(|| CONST_EVAL_E0080_STATUS_REASON.to_owned());
        viable_outcomes.push(OutcomeRecord {
            schema_version: OUTCOME_SCHEMA_VERSION,
            mutant_id: Some(mutant.mutant_id),
            fingerprint: mutant.fingerprint.clone(),
            cache_key: Some(cache_key.clone()),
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
            status_reason,
            source_snippet: (!mutant.source_snippet.is_empty())
                .then(|| mutant.source_snippet.clone()),
            enclosing_item_path: (!mutant.enclosing_item_path.is_empty())
                .then(|| mutant.enclosing_item_path.clone()),
            execution_mode: mutant.execution_mode,
            not_infected: mutant.not_infected,
        });
    }
    viable_outcomes.sort_by_key(|record| record.mutant_id);
    Ok(Some(viable_outcomes))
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
    let mut mutant_env = env.clone();
    mutant_env.execution_mode = mutant.execution_mode;
    compute_verdict_cache_key(
        &mutant_env,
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
    let expected_operators: BTreeSet<OperatorFamily> =
        req.scope.operators.iter().copied().collect();
    let snapshot_operators: BTreeSet<OperatorFamily> = snapshot.operators.iter().copied().collect();
    let expected_exclude_operators: BTreeSet<OperatorFamily> =
        req.scope.exclude_operators.iter().copied().collect();
    let snapshot_exclude_operators: BTreeSet<OperatorFamily> =
        snapshot.exclude_operators.iter().copied().collect();
    let expected_test_targets: BTreeSet<&str> =
        req.scope.test_targets.iter().map(String::as_str).collect();
    let snapshot_test_targets: BTreeSet<&str> =
        snapshot.test_targets.iter().map(String::as_str).collect();
    let expected_extra_sibling_assets: BTreeSet<&str> = req
        .scope
        .extra_sibling_assets
        .iter()
        .map(String::as_str)
        .collect();
    let snapshot_extra_sibling_assets: BTreeSet<&str> = snapshot
        .extra_sibling_assets
        .iter()
        .map(String::as_str)
        .collect();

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
        && snapshot_operators == expected_operators
        && snapshot_exclude_operators == expected_exclude_operators
        && snapshot.execution_mode == req.scope.execution_mode
        && snapshot.weak_mutation_enabled == req.scope.weak_mutation_enabled
        && snapshot_test_targets == expected_test_targets
        && snapshot.test_lib == req.scope.test_lib
        && snapshot.manifest_path == req.scope.manifest_path
        && snapshot_extra_sibling_assets == expected_extra_sibling_assets
        && snapshot.mirrored_sibling_assets_blake3 == *req.mirrored_sibling_assets_blake3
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
        ConstFallbackSummary, EquivalentEntry, EquivalentsLedger, ExecutionMode, Fingerprint,
        FramedHasher, MAX_REACH_FILE_BYTES, MutantId, OUTCOME_SCHEMA_VERSION, OperatorFamily,
        OutcomeRecord, REPORT_SCHEMA_VERSION, Rfc3339Utc, ShardSpec, SkipsByCategory,
        UserExclusionSummary, Verdict, WeakMutationSummary, WorkspaceRelPath,
    };

    use super::{
        WARM_INDEX_SCHEMA_VERSION, WarmProbeOutcome, WarmProbeRequest, WarmRunSnapshot,
        WarmScopeDescriptor, WarmViableMutant, compute_warm_mutant_key, hash_equivalents_ledger,
        persist_warm_snapshot, resolve_warm_cache_prebuild,
    };
    use crate::ExecError;
    use crate::cache::{
        CACHE_FORMAT_VERSION, CacheKeyEnvironment, CacheMetrics, VerdictCacheStore,
        empty_mirrored_sibling_assets_blake3, hash_effective_rustflags_values,
        hash_mirrored_sibling_assets, hash_normalized_cargo_lock,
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
            enclosing_ceiling: None,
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
                integration_test_targets: BTreeSet::new(),
                active_features: BTreeSet::new(),
                workspace_dependencies: BTreeSet::new(),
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
            include_re: Vec::new(),
            exclude_re: Vec::new(),
            test_filters: Vec::new(),
            exclude_tests: Vec::new(),
            operators: Vec::new(),
            exclude_operators: Vec::new(),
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
            execution_mode: ExecutionMode::SingleBuildSchemata,
            weak_mutation_enabled: true,
            test_targets: Vec::new(),
            test_lib: false,
            manifest_path: None,
            extra_sibling_assets: Vec::new(),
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
        let sorted_operators: Vec<OperatorFamily> = scope
            .operators
            .iter()
            .copied()
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect();
        let sorted_exclude_operators: Vec<OperatorFamily> = scope
            .exclude_operators
            .iter()
            .copied()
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
            include_re: scope.include_re.clone(),
            exclude_re: scope.exclude_re.clone(),
            test_filters: scope.test_filters.clone(),
            exclude_tests: scope.exclude_tests.clone(),
            operators: sorted_operators.clone(),
            exclude_operators: sorted_exclude_operators.clone(),
            execution_mode: scope.execution_mode,
            weak_mutation_enabled: scope.weak_mutation_enabled,
            test_targets: scope
                .test_targets
                .iter()
                .cloned()
                .collect::<BTreeSet<_>>()
                .into_iter()
                .collect(),
            test_lib: scope.test_lib,
            manifest_path: scope.manifest_path.clone(),
            mirrored_sibling_assets_blake3: empty_mirrored_sibling_assets_blake3(),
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
            operators: sorted_operators,
            exclude_operators: sorted_exclude_operators,
            execution_mode: scope.execution_mode,
            weak_mutation_enabled: scope.weak_mutation_enabled,
            test_targets: scope
                .test_targets
                .iter()
                .cloned()
                .collect::<BTreeSet<_>>()
                .into_iter()
                .collect(),
            test_lib: scope.test_lib,
            manifest_path: scope.manifest_path.clone(),
            extra_sibling_assets: scope
                .extra_sibling_assets
                .iter()
                .cloned()
                .collect::<BTreeSet<_>>()
                .into_iter()
                .collect(),
            mirrored_sibling_assets_blake3: empty_mirrored_sibling_assets_blake3(),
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
            const_fallback: ConstFallbackSummary::default(),
            weak_mutation: WeakMutationSummary {
                enabled: scope.weak_mutation_enabled,
                ..WeakMutationSummary::default()
            },
            unviable_outcomes: Vec::new(),
            equivalent_outcomes: Vec::new(),
            viable_mutants: mutants,
            compiled_scratch: None,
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
            let empty_assets = empty_mirrored_sibling_assets_blake3();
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
                mirrored_sibling_assets_blake3: &empty_assets,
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
                mirrored_sibling_assets_blake3: &empty_assets,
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
        let mut bad_unviable_json: serde_json::Value =
            serde_json::from_slice(&snapshot.to_json_bytes().unwrap()).unwrap();
        let mut bad_rec: serde_json::Value = serde_json::to_value(OutcomeRecord {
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
            execution_mode: ExecutionMode::SingleBuildSchemata,
            not_infected: false,
        })
        .unwrap();
        let bad_obj = bad_rec.as_object_mut().unwrap();
        bad_obj.remove("killing_test");
        bad_obj.remove("reaching_tests");
        bad_obj.insert("killing_test_idx".to_owned(), serde_json::Value::Null);
        bad_obj.insert("reaching_test_indices".to_owned(), serde_json::json!([]));
        bad_unviable_json["unviable_outcomes"]
            .as_array_mut()
            .unwrap()
            .push(bad_rec);
        assert_eq!(
            WarmRunSnapshot::from_json_bytes(&serde_json::to_vec(&bad_unviable_json).unwrap()),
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

        let empty_assets = empty_mirrored_sibling_assets_blake3();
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
            mirrored_sibling_assets_blake3: &empty_assets,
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

        // An oversized snapshot is left out with a metric and never ends the run.
        fs::remove_file(&snap_path).unwrap();
        let mut too_large = snapshot.clone();
        too_large.viable_mutants[0].reaching_tests = (0..MAX_REACH_FILE_BYTES / 1_000)
            .map(|n| CanonicalTestKey::try_from(format!("{n:01000}")).unwrap())
            .collect();
        let capture = WarmCaptureSubscriber::default();
        tracing::subscriber::with_default(capture.clone(), || {
            persist_warm_snapshot(&ws.root, &cache_dir, &scope, &too_large, Some(&metrics))
        })
        .unwrap();
        assert!(!snap_path.exists());
        let warnings = capture.0.warnings.lock().unwrap();
        assert!(matches!(warnings.as_slice(), [one] if one.contains("is not written")));
        drop(warnings);
        assert_eq!(
            collect_counter_sum(&reader, "storage.atomic_persist.error_total"),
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

        let empty_assets = empty_mirrored_sibling_assets_blake3();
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
            mirrored_sibling_assets_blake3: &empty_assets,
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
        let mut root_val: serde_json::Value =
            serde_json::from_slice(&snapshot.to_json_bytes().unwrap()).unwrap();
        let mut dup_val = root_val.clone();
        let first_m = dup_val["viable_mutants"][0].clone();
        dup_val["viable_mutants"]
            .as_array_mut()
            .unwrap()
            .push(first_m);
        assert_eq!(
            WarmRunSnapshot::from_json_bytes(&serde_json::to_vec(&dup_val).unwrap()),
            Err("duplicate_mutant_id")
        );

        let mut bad_mut_val = root_val.clone();
        bad_mut_val["viable_mutants"][0]["line"] = serde_json::json!(0);
        assert_eq!(
            WarmRunSnapshot::from_json_bytes(&serde_json::to_vec(&bad_mut_val).unwrap()),
            Err("invalid_field")
        );

        let mut bad_span_val = root_val.clone();
        bad_span_val["viable_mutants"][0]["byte_start"] = serde_json::json!(10);
        bad_span_val["viable_mutants"][0]["byte_end"] = serde_json::json!(5);
        assert_eq!(
            WarmRunSnapshot::from_json_bytes(&serde_json::to_vec(&bad_span_val).unwrap()),
            Err("invalid_field")
        );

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
            include_re_sites_excluded: 0,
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
        let empty_assets = empty_mirrored_sibling_assets_blake3();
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
            mirrored_sibling_assets_blake3: &empty_assets,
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
        assert_eq!(WARM_INDEX_SCHEMA_VERSION, 8);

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
        assert_eq!(decoded.schema_version, 8);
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
        let empty_assets = empty_mirrored_sibling_assets_blake3();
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
            mirrored_sibling_assets_blake3: &empty_assets,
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
        assert_eq!(WARM_INDEX_SCHEMA_VERSION, 8);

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
        assert_eq!(decoded.schema_version, 8);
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
        let empty_assets = empty_mirrored_sibling_assets_blake3();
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
            mirrored_sibling_assets_blake3: &empty_assets,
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

        let empty_assets = empty_mirrored_sibling_assets_blake3();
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
            mirrored_sibling_assets_blake3: &empty_assets,
            skip_rule_version: 1,
            report_schema_version: REPORT_SCHEMA_VERSION,
            metrics: None,
        };
        assert!(super::snapshot_matches_metadata(&base_snap, &req));

        let other_key = CacheKey::try_from("9".repeat(64)).unwrap();
        let other_key_assets = other_key.clone();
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
                "operators",
                Box::new(|s| s.operators = vec![OperatorFamily::Arithmetic]),
            ),
            (
                "exclude_operators",
                Box::new(|s| s.exclude_operators = vec![OperatorFamily::Logical]),
            ),
            (
                "execution_mode",
                Box::new(|s| s.execution_mode = ExecutionMode::TwoStageHybrid),
            ),
            (
                "weak_mutation_enabled",
                Box::new(|s| s.weak_mutation_enabled = false),
            ),
            (
                "test_targets",
                Box::new(|s| s.test_targets = vec!["int_foo".to_owned()]),
            ),
            (
                "manifest_path",
                Box::new(|s| {
                    s.manifest_path = Some(WorkspaceRelPath::try_from("sub/Cargo.toml").unwrap());
                }),
            ),
            (
                "extra_sibling_assets",
                Box::new(|s| s.extra_sibling_assets = vec!["../shared".to_owned()]),
            ),
            (
                "mirrored_sibling_assets_blake3",
                Box::new(move |s| s.mirrored_sibling_assets_blake3 = other_key_assets),
            ),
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
            enclosing_ceiling: None,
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
                integration_test_targets: BTreeSet::new(),
                active_features: BTreeSet::new(),
                workspace_dependencies: BTreeSet::new(),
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
            include_re: Vec::new(),
            exclude_re: Vec::new(),
            test_filters: Vec::new(),
            exclude_tests: Vec::new(),
            operators: Vec::new(),
            exclude_operators: Vec::new(),
            execution_mode: ExecutionMode::SingleBuildSchemata,
            weak_mutation_enabled: true,
            test_targets: Vec::new(),
            test_lib: false,
            manifest_path: None,
            mirrored_sibling_assets_blake3: empty_mirrored_sibling_assets_blake3(),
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
            operators: Vec::new(),
            exclude_operators: Vec::new(),
            execution_mode: ExecutionMode::SingleBuildSchemata,
            weak_mutation_enabled: true,
            test_targets: Vec::new(),
            test_lib: false,
            manifest_path: None,
            extra_sibling_assets: Vec::new(),
            mirrored_sibling_assets_blake3: empty_mirrored_sibling_assets_blake3(),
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
            const_fallback: ConstFallbackSummary::default(),
            weak_mutation: WeakMutationSummary::default(),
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
                execution_mode: ExecutionMode::SingleBuildSchemata,
                not_infected: false,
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
                execution_mode: ExecutionMode::SingleBuildSchemata,
                not_infected: false,
            }],
            viable_mutants: vec![m1.clone()],
            compiled_scratch: None,
        };
        persist_warm_snapshot(&nested_ws.root, &cache_dir, &scoped, &snapshot, None).unwrap();

        let reader = TestManualReader::new();
        let provider = SdkMeterProvider::builder()
            .with_reader(reader.clone())
            .build();
        let metrics = CacheMetrics::new(&provider.meter("turtles-exec"));
        let capture = WarmCaptureSubscriber::default();
        let dir_str = dir.path().to_string_lossy().into_owned();

        let empty_assets = empty_mirrored_sibling_assets_blake3();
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
            mirrored_sibling_assets_blake3: &empty_assets,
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
        let mut bad_eq_json = base_json.clone();
        bad_eq_json["equivalent_outcomes"][0]["verdict"] = serde_json::json!("caught");
        assert_eq!(
            WarmRunSnapshot::from_json_bytes(&serde_json::to_vec(&bad_eq_json).unwrap()),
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
            ("reaching_test_indices", serde_json::json!([9999])),
            ("reaching_test_indices", serde_json::json!([0, 0])),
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

    #[test]
    fn operator_family_warm_cache_v6_isolation_v5_fallback_and_codec_validation() {
        assert_eq!(WARM_INDEX_SCHEMA_VERSION, 8);

        let default_scope = sample_scope();
        let mut ops_scope = default_scope.clone();
        ops_scope.operators = vec![OperatorFamily::Arithmetic, OperatorFamily::Comparison];
        let mut ops_reordered = default_scope.clone();
        ops_reordered.operators = vec![
            OperatorFamily::Comparison,
            OperatorFamily::Arithmetic,
            OperatorFamily::Arithmetic,
        ];
        let mut excl_scope = default_scope.clone();
        excl_scope.exclude_operators = vec![OperatorFamily::Logical];
        let mut excl_reordered = default_scope.clone();
        excl_reordered.exclude_operators = vec![OperatorFamily::Logical, OperatorFamily::Logical];

        assert_eq!(ops_scope.scope_key(), ops_reordered.scope_key());
        assert_eq!(excl_scope.scope_key(), excl_reordered.scope_key());
        let unique: BTreeSet<CacheKey> = [
            default_scope.scope_key(),
            ops_scope.scope_key(),
            excl_scope.scope_key(),
        ]
        .into_iter()
        .collect();
        assert_eq!(unique.len(), 3);

        let dir = tempfile::tempdir().unwrap();
        let ws = seed_workspace(dir.path(), true);
        let cache_dir = WorkspaceRelPath::try_from(".turtles/cache").unwrap();
        let output_dir = WorkspaceRelPath::try_from("target/turtles").unwrap();
        let m1 = sample_mutant(1, vec!["warm_demo::lib::warm_demo::tests::t1"]);

        let (snapshot, rustflags) = build_snapshot_and_seed_shards(
            &ws,
            &cache_dir,
            &output_dir,
            &ops_scope,
            vec![m1],
            &[Verdict::Caught],
        );
        let encoded = snapshot.to_json_bytes().unwrap();
        let decoded = WarmRunSnapshot::from_json_bytes(&encoded).unwrap();
        assert_eq!(decoded, snapshot);
        assert_eq!(decoded.schema_version, 8);
        assert_eq!(
            decoded.operators,
            vec![OperatorFamily::Arithmetic, OperatorFamily::Comparison]
        );
        assert!(decoded.exclude_operators.is_empty());

        // Legacy v5 snapshot rejected fail-closed by codec and triggers cold fallback on disk.
        let mut v5_obj: serde_json::Map<String, serde_json::Value> =
            serde_json::from_slice(&encoded).unwrap();
        v5_obj.insert("schema_version".to_owned(), serde_json::Value::from(5_u32));
        let v5_bytes = serde_json::to_vec(&v5_obj).unwrap();
        assert_eq!(
            WarmRunSnapshot::from_json_bytes(&v5_bytes),
            Err("unsupported_schema_version")
        );

        let snap_abs = ws
            .root
            .join(".turtles/cache")
            .join(ops_scope.snapshot_rel_path().as_str());
        fs::create_dir_all(snap_abs.parent().unwrap()).unwrap();
        fs::write(&snap_abs, &v5_bytes).unwrap();
        let empty_assets = empty_mirrored_sibling_assets_blake3();
        let probe_ops = WarmProbeRequest {
            workspace: &ws,
            cache_dir: &cache_dir,
            output_dir: &output_dir,
            scope: &ops_reordered,
            shard: None,
            rustc_version_verbose: "rustc 1.100.0\nhost: x86_64-unknown-linux-gnu",
            target_triple: "x86_64-unknown-linux-gnu",
            cargo_profile: "test",
            sorted_cargo_features: &[],
            all_features: false,
            no_default_features: false,
            encoded_rustflags_blake3: &rustflags,
            mirrored_sibling_assets_blake3: &empty_assets,
            skip_rule_version: 1,
            report_schema_version: REPORT_SCHEMA_VERSION,
            metrics: None,
        };
        assert!(matches!(
            resolve_warm_cache_prebuild(&probe_ops).unwrap(),
            WarmProbeOutcome::Fallback
        ));

        // Persisting v6 snapshot resolves warm hit for reordered/duplicate equivalent operator list,
        // while differing operator filters fall back cleanly.
        persist_warm_snapshot(&ws.root, &cache_dir, &ops_scope, &snapshot, None).unwrap();
        let WarmProbeOutcome::Hit(res) = resolve_warm_cache_prebuild(&probe_ops).unwrap() else {
            panic!("expected v6 warm hit for equivalent operator filter");
        };
        assert_eq!(res.cache_hits, 1);

        let probe_default = WarmProbeRequest {
            scope: &default_scope,
            ..probe_ops
        };
        assert!(matches!(
            resolve_warm_cache_prebuild(&probe_default).unwrap(),
            WarmProbeOutcome::Fallback
        ));
        let probe_excl = WarmProbeRequest {
            scope: &excl_scope,
            ..probe_ops
        };
        assert!(matches!(
            resolve_warm_cache_prebuild(&probe_excl).unwrap(),
            WarmProbeOutcome::Fallback
        ));

        // Exercise exclude_operators serialization + round-trip.
        let m2 = sample_mutant(2, vec!["warm_demo::lib::warm_demo::tests::t1"]);
        let (excl_snap, _) = build_snapshot_and_seed_shards(
            &ws,
            &cache_dir,
            &output_dir,
            &excl_scope,
            vec![m2],
            &[Verdict::Caught],
        );
        let excl_bytes = excl_snap.to_json_bytes().unwrap();
        assert_eq!(
            WarmRunSnapshot::from_json_bytes(&excl_bytes).unwrap(),
            excl_snap
        );

        // Exercise every manual JSON codec rejection branch for operators / exclude_operators.
        let base_obj: serde_json::Map<String, serde_json::Value> =
            serde_json::from_slice(&encoded).unwrap();
        for (label, mutate) in [
            (
                "missing operators",
                Box::new(|o: &mut serde_json::Map<String, serde_json::Value>| {
                    o.remove("operators");
                })
                    as Box<dyn FnOnce(&mut serde_json::Map<String, serde_json::Value>)>,
            ),
            (
                "missing exclude_operators",
                Box::new(|o| {
                    o.remove("exclude_operators");
                }),
            ),
            (
                "non-array operators",
                Box::new(|o| {
                    o.insert("operators".to_owned(), serde_json::json!("arithmetic"));
                }),
            ),
            (
                "non-string operator item",
                Box::new(|o| {
                    o.insert("operators".to_owned(), serde_json::json!([42]));
                }),
            ),
            (
                "unknown operator name",
                Box::new(|o| {
                    o.insert("operators".to_owned(), serde_json::json!(["bogus_family"]));
                }),
            ),
            (
                "unknown exclude_operators name",
                Box::new(|o| {
                    o.insert("operators".to_owned(), serde_json::json!([]));
                    o.insert(
                        "exclude_operators".to_owned(),
                        serde_json::json!(["bogus_family"]),
                    );
                }),
            ),
            (
                "conflicting operators and exclude_operators",
                Box::new(|o| {
                    o.insert("operators".to_owned(), serde_json::json!(["arithmetic"]));
                    o.insert(
                        "exclude_operators".to_owned(),
                        serde_json::json!(["logical"]),
                    );
                }),
            ),
            (
                "all 13 excluded",
                Box::new(|o| {
                    o.insert("operators".to_owned(), serde_json::json!([]));
                    o.insert(
                        "exclude_operators".to_owned(),
                        serde_json::json!(
                            OperatorFamily::ALL
                                .iter()
                                .map(|f| f.as_str())
                                .collect::<Vec<_>>()
                        ),
                    );
                }),
            ),
        ] {
            let mut obj = base_obj.clone();
            mutate(&mut obj);
            assert_eq!(
                WarmRunSnapshot::from_json_bytes(&serde_json::to_vec(&obj).unwrap()),
                Err("invalid_field"),
                "expected invalid_field for {label}"
            );
        }
    }

    #[test]
    fn warm_cache_v6_isolates_all_13_operator_families_and_rejects_030_upgrade() {
        assert_eq!(WARM_INDEX_SCHEMA_VERSION, 8);
        assert_eq!(env!("CARGO_PKG_VERSION"), "0.5.5");
        assert_eq!(OperatorFamily::ALL.len(), 13);

        // Every single-family include and exclude scope must produce a pairwise distinct v6 scope_key.
        let default_scope = sample_scope();
        let mut scope_keys = BTreeSet::from([default_scope.scope_key()]);
        for family in OperatorFamily::ALL {
            let mut inc_scope = default_scope.clone();
            inc_scope.operators = vec![family];
            assert!(
                scope_keys.insert(inc_scope.scope_key()),
                "warm scope_key collision for operators=[{family:?}]"
            );

            let mut excl_scope = default_scope.clone();
            excl_scope.exclude_operators = vec![family];
            assert!(
                scope_keys.insert(excl_scope.scope_key()),
                "warm scope_key collision for exclude_operators=[{family:?}]"
            );
        }
        assert_eq!(scope_keys.len(), 1 + OperatorFamily::ALL.len() * 2);

        // Seed a valid 0.4.0 v6 warm snapshot (skip_rule_version = 6) for a 0.4.0 family.
        let dir = tempfile::tempdir().unwrap();
        let ws = seed_workspace(dir.path(), true);
        let cache_dir = WorkspaceRelPath::try_from(".turtles/cache").unwrap();
        let output_dir = WorkspaceRelPath::try_from("target/turtles").unwrap();
        let mut fn_scope = default_scope;
        fn_scope.operators = vec![OperatorFamily::FnValue];
        let m1 = sample_mutant(1, vec!["warm_demo::lib::warm_demo::tests::t1"]);

        let (mut snapshot, rustflags) = build_snapshot_and_seed_shards(
            &ws,
            &cache_dir,
            &output_dir,
            &fn_scope,
            vec![m1],
            &[Verdict::Caught],
        );
        snapshot.skip_rule_version = 6;
        persist_warm_snapshot(&ws.root, &cache_dir, &fn_scope, &snapshot, None).unwrap();

        let empty_assets = empty_mirrored_sibling_assets_blake3();
        let probe_v6 = WarmProbeRequest {
            workspace: &ws,
            cache_dir: &cache_dir,
            output_dir: &output_dir,
            scope: &fn_scope,
            shard: None,
            rustc_version_verbose: "rustc 1.100.0\nhost: x86_64-unknown-linux-gnu",
            target_triple: "x86_64-unknown-linux-gnu",
            cargo_profile: "test",
            sorted_cargo_features: &[],
            all_features: false,
            no_default_features: false,
            encoded_rustflags_blake3: &rustflags,
            mirrored_sibling_assets_blake3: &empty_assets,
            skip_rule_version: 6,
            report_schema_version: REPORT_SCHEMA_VERSION,
            metrics: None,
        };
        assert!(matches!(
            resolve_warm_cache_prebuild(&probe_v6).unwrap(),
            WarmProbeOutcome::Hit(_)
        ));

        // 1. Simulated 0.3.0 turtles_version snapshot falls back fail-closed on 0.4.0 binary.
        let mut stale_version_snap = snapshot.clone();
        stale_version_snap.turtles_version = "0.3.0".to_owned();
        persist_warm_snapshot(&ws.root, &cache_dir, &fn_scope, &stale_version_snap, None).unwrap();
        assert!(matches!(
            resolve_warm_cache_prebuild(&probe_v6).unwrap(),
            WarmProbeOutcome::Fallback
        ));

        // 2. Simulated 0.3.0 skip_rule_version = 5 snapshot falls back fail-closed on skip_rule_version = 6.
        let mut stale_skip_snap = snapshot;
        stale_skip_snap.skip_rule_version = 5;
        persist_warm_snapshot(&ws.root, &cache_dir, &fn_scope, &stale_skip_snap, None).unwrap();
        assert!(matches!(
            resolve_warm_cache_prebuild(&probe_v6).unwrap(),
            WarmProbeOutcome::Fallback
        ));
    }

    #[test]
    fn v050_upgrade_cache_invalidation_warm_fallback() {
        assert_eq!(WARM_INDEX_SCHEMA_VERSION, 8);
        assert_eq!(env!("CARGO_PKG_VERSION"), "0.5.5");

        let dir = tempfile::tempdir().unwrap();
        let ws = seed_workspace(dir.path(), true);
        let cache_dir = WorkspaceRelPath::try_from(".turtles/cache").unwrap();
        let output_dir = WorkspaceRelPath::try_from("target/turtles").unwrap();
        let scope = sample_scope();
        let m1 = sample_mutant(1, vec!["warm_demo::lib::warm_demo::tests::t1"]);

        let (mut snapshot, rustflags) = build_snapshot_and_seed_shards(
            &ws,
            &cache_dir,
            &output_dir,
            &scope,
            vec![m1],
            &[Verdict::Caught],
        );
        snapshot.skip_rule_version = 8;
        persist_warm_snapshot(&ws.root, &cache_dir, &scope, &snapshot, None).unwrap();

        let empty_assets = empty_mirrored_sibling_assets_blake3();
        let probe_050 = WarmProbeRequest {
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
            mirrored_sibling_assets_blake3: &empty_assets,
            skip_rule_version: 8,
            report_schema_version: REPORT_SCHEMA_VERSION,
            metrics: None,
        };
        assert!(matches!(
            resolve_warm_cache_prebuild(&probe_050).unwrap(),
            WarmProbeOutcome::Hit(_)
        ));

        // 1. Simulated 0.4.1 turtles_version snapshot falls back fail-closed on 0.5.5 binary.
        let mut stale_041_version = snapshot.clone();
        stale_041_version.turtles_version = "0.4.1".to_owned();
        persist_warm_snapshot(&ws.root, &cache_dir, &scope, &stale_041_version, None).unwrap();
        assert!(matches!(
            resolve_warm_cache_prebuild(&probe_050).unwrap(),
            WarmProbeOutcome::Fallback
        ));

        // 2. Simulated 0.5.0 turtles_version snapshot falls back fail-closed on 0.5.5 binary.
        let mut stale_050_version = snapshot.clone();
        stale_050_version.turtles_version = "0.5.0".to_owned();
        persist_warm_snapshot(&ws.root, &cache_dir, &scope, &stale_050_version, None).unwrap();
        assert!(matches!(
            resolve_warm_cache_prebuild(&probe_050).unwrap(),
            WarmProbeOutcome::Fallback
        ));

        // 3. Simulated 0.5.1 turtles_version snapshot falls back fail-closed on 0.5.5 binary.
        let mut stale_051_version = snapshot.clone();
        stale_051_version.turtles_version = "0.5.1".to_owned();
        persist_warm_snapshot(&ws.root, &cache_dir, &scope, &stale_051_version, None).unwrap();
        assert!(matches!(
            resolve_warm_cache_prebuild(&probe_050).unwrap(),
            WarmProbeOutcome::Fallback
        ));

        // 4. Simulated 0.5.2 turtles_version snapshot falls back fail-closed on 0.5.5 binary.
        let mut stale_052_version = snapshot.clone();
        stale_052_version.turtles_version = "0.5.2".to_owned();
        persist_warm_snapshot(&ws.root, &cache_dir, &scope, &stale_052_version, None).unwrap();
        assert!(matches!(
            resolve_warm_cache_prebuild(&probe_050).unwrap(),
            WarmProbeOutcome::Fallback
        ));

        // 5. Simulated 0.5.3 turtles_version snapshot falls back fail-closed on 0.5.5 binary.
        let mut stale_053_version = snapshot.clone();
        stale_053_version.turtles_version = "0.5.3".to_owned();
        persist_warm_snapshot(&ws.root, &cache_dir, &scope, &stale_053_version, None).unwrap();
        assert!(matches!(
            resolve_warm_cache_prebuild(&probe_050).unwrap(),
            WarmProbeOutcome::Fallback
        ));

        // 5. Simulated 0.4.1 skip_rule_version = 7 snapshot falls back fail-closed on skip_rule_version = 8.
        let mut stale_skip_v7 = snapshot.clone();
        stale_skip_v7.skip_rule_version = 7;
        persist_warm_snapshot(&ws.root, &cache_dir, &scope, &stale_skip_v7, None).unwrap();
        assert!(matches!(
            resolve_warm_cache_prebuild(&probe_050).unwrap(),
            WarmProbeOutcome::Fallback
        ));

        // 6. Simulated 0.5.2 skip_rule_version = 8 snapshot falls back fail-closed on skip_rule_version = 9.
        let mut probe_053 = probe_050;
        probe_053.skip_rule_version = 9;
        persist_warm_snapshot(&ws.root, &cache_dir, &scope, &snapshot, None).unwrap();
        assert!(matches!(
            resolve_warm_cache_prebuild(&probe_053).unwrap(),
            WarmProbeOutcome::Fallback
        ));

        // 7. Simulated 0.5.3 skip_rule_version = 9 snapshot falls back fail-closed on skip_rule_version = 10
        // and skips_by_category.non_default_return roundtrips cleanly.
        let mut snap_053 = snapshot.clone();
        snap_053.skip_rule_version = 9;
        snap_053.skips_by_category.non_default_return = 4;
        persist_warm_snapshot(&ws.root, &cache_dir, &scope, &snap_053, None).unwrap();
        let mut probe_055 = probe_053;
        probe_055.skip_rule_version = 10;
        assert!(matches!(
            resolve_warm_cache_prebuild(&probe_055).unwrap(),
            WarmProbeOutcome::Fallback
        ));
        let mut probe_053_exact = probe_055;
        probe_053_exact.skip_rule_version = 9;
        match resolve_warm_cache_prebuild(&probe_053_exact).unwrap() {
            WarmProbeOutcome::Hit(hit) => {
                assert_eq!(hit.skips_by_category.non_default_return, 4);
            }
            WarmProbeOutcome::PartialHit(_) | WarmProbeOutcome::Fallback => {
                panic!("expected warm-cache hit for exact v9 snapshot")
            }
        }
    }

    #[test]
    fn v5_warm_cache_v7_roundtrip_strict_codec_v6_fallback_and_scope_isolation() {
        assert_eq!(WARM_INDEX_SCHEMA_VERSION, 8);

        let base = sample_scope();
        let mut with_mode = base.clone();
        with_mode.execution_mode = ExecutionMode::TwoStageHybrid;
        let mut with_wm_off = base.clone();
        with_wm_off.weak_mutation_enabled = false;
        let mut with_targets = base.clone();
        with_targets.test_targets = vec!["int_a".to_owned(), "int_b".to_owned()];
        let mut with_targets_reordered = base.clone();
        with_targets_reordered.test_targets =
            vec!["int_b".to_owned(), "int_a".to_owned(), "int_a".to_owned()];
        let mut with_manifest = base.clone();
        with_manifest.manifest_path = Some(WorkspaceRelPath::try_from("sub/Cargo.toml").unwrap());
        let mut with_assets = base.clone();
        with_assets.extra_sibling_assets = vec!["../shared/a".to_owned(), "../shared/b".to_owned()];
        let mut with_assets_reordered = base.clone();
        with_assets_reordered.extra_sibling_assets = vec![
            "../shared/b".to_owned(),
            "../shared/a".to_owned(),
            "../shared/a".to_owned(),
        ];

        assert_eq!(with_targets.scope_key(), with_targets_reordered.scope_key());
        assert_eq!(with_assets.scope_key(), with_assets_reordered.scope_key());
        let distinct: BTreeSet<CacheKey> = [
            base.scope_key(),
            with_mode.scope_key(),
            with_wm_off.scope_key(),
            with_targets.scope_key(),
            with_manifest.scope_key(),
            with_assets.scope_key(),
        ]
        .into_iter()
        .collect();
        assert_eq!(distinct.len(), 6);

        let dir = tempfile::tempdir().unwrap();
        let ws = seed_workspace(dir.path(), true);
        let cache_dir = WorkspaceRelPath::try_from(".turtles/cache").unwrap();
        let output_dir = WorkspaceRelPath::try_from("target/turtles").unwrap();

        let mut custom_scope = base.clone();
        custom_scope.test_targets = vec!["int_alpha".to_owned()];
        custom_scope.manifest_path = Some(WorkspaceRelPath::try_from("Cargo.toml").unwrap());
        custom_scope.extra_sibling_assets = vec!["../fixtures".to_owned()];

        let mut m1 = sample_mutant(1, vec!["warm_demo::lib::warm_demo::tests::t1"]);
        m1.not_infected = true;
        let (mut snapshot, rustflags) = build_snapshot_and_seed_shards(
            &ws,
            &cache_dir,
            &output_dir,
            &custom_scope,
            vec![m1.clone()],
            &[Verdict::Missed],
        );
        snapshot.const_fallback = ConstFallbackSummary {
            const_fns_stripped: 3,
            const_fns_restored_e0015: 1,
            fallback_mutants_executed: 2,
            fallback_e0080_caught: 1,
            fallback_unviable: 0,
            fallback_timeouts: 0,
        };
        snapshot.weak_mutation = WeakMutationSummary {
            enabled: true,
            probed_sites: 5,
            infected_sites: 3,
            uninfected_short_circuited: 1,
            ipc_fallback_full_exec: 1,
        };

        let encoded = snapshot.to_json_bytes().unwrap();
        let decoded = WarmRunSnapshot::from_json_bytes(&encoded).unwrap();
        assert_eq!(decoded, snapshot);
        assert_eq!(decoded.schema_version, 8);
        assert!(decoded.viable_mutants[0].not_infected);
        assert_eq!(decoded.const_fallback, snapshot.const_fallback);
        assert_eq!(decoded.weak_mutation, snapshot.weak_mutation);

        // v6 snapshot rejected fail-closed with unsupported_schema_version and falls back on disk.
        let mut v6_obj: serde_json::Map<String, serde_json::Value> =
            serde_json::from_slice(&encoded).unwrap();
        v6_obj.insert("schema_version".to_owned(), serde_json::Value::from(6_u32));
        let v6_bytes = serde_json::to_vec(&v6_obj).unwrap();
        assert_eq!(
            WarmRunSnapshot::from_json_bytes(&v6_bytes),
            Err("unsupported_schema_version")
        );

        let snap_abs = ws
            .root
            .join(".turtles/cache")
            .join(custom_scope.snapshot_rel_path().as_str());
        fs::create_dir_all(snap_abs.parent().unwrap()).unwrap();
        fs::write(&snap_abs, &v6_bytes).unwrap();
        let empty_assets = empty_mirrored_sibling_assets_blake3();
        let probe = WarmProbeRequest {
            workspace: &ws,
            cache_dir: &cache_dir,
            output_dir: &output_dir,
            scope: &custom_scope,
            shard: None,
            rustc_version_verbose: "rustc 1.100.0\nhost: x86_64-unknown-linux-gnu",
            target_triple: "x86_64-unknown-linux-gnu",
            cargo_profile: "test",
            sorted_cargo_features: &[],
            all_features: false,
            no_default_features: false,
            encoded_rustflags_blake3: &rustflags,
            mirrored_sibling_assets_blake3: &empty_assets,
            skip_rule_version: 1,
            report_schema_version: REPORT_SCHEMA_VERSION,
            metrics: None,
        };
        assert!(matches!(
            resolve_warm_cache_prebuild(&probe).unwrap(),
            WarmProbeOutcome::Fallback
        ));

        // Persisting valid v7 resolves warm hit preserving execution_mode, not_infected, const_fallback, weak_mutation.
        persist_warm_snapshot(&ws.root, &cache_dir, &custom_scope, &snapshot, None).unwrap();
        let WarmProbeOutcome::Hit(res) = resolve_warm_cache_prebuild(&probe).unwrap() else {
            panic!("expected v7 warm hit");
        };
        assert_eq!(res.execution_mode, ExecutionMode::SingleBuildSchemata);
        assert_eq!(res.const_fallback, snapshot.const_fallback);
        assert_eq!(res.weak_mutation, snapshot.weak_mutation);
        assert!(res.viable_outcomes[0].not_infected);

        // Mirrored sibling asset digest mismatch falls back cleanly.
        let other_assets =
            hash_mirrored_sibling_assets(&[("../fixtures/a".to_owned(), b"x".to_vec())]);
        let probe_other_assets = WarmProbeRequest {
            mirrored_sibling_assets_blake3: &other_assets,
            ..probe
        };
        assert!(matches!(
            resolve_warm_cache_prebuild(&probe_other_assets).unwrap(),
            WarmProbeOutcome::Fallback
        ));

        // not_infected = true on a Caught cached verdict falls back fail-closed.
        let (mut bad_hit_snap, _) = build_snapshot_and_seed_shards(
            &ws,
            &cache_dir,
            &output_dir,
            &custom_scope,
            vec![m1],
            &[Verdict::Caught],
        );
        bad_hit_snap.viable_mutants[0].not_infected = true;
        persist_warm_snapshot(&ws.root, &cache_dir, &custom_scope, &bad_hit_snap, None).unwrap();
        assert!(matches!(
            resolve_warm_cache_prebuild(&probe).unwrap(),
            WarmProbeOutcome::Fallback
        ));

        // Strict unknown-field and invalid-field rejection on nested summary objects & new fields.
        let base_json: serde_json::Value = serde_json::from_slice(&encoded).unwrap();
        let mut extra_cf = base_json.clone();
        extra_cf["const_fallback"]
            .as_object_mut()
            .unwrap()
            .insert("rogue".to_owned(), serde_json::json!(1));
        assert_eq!(
            WarmRunSnapshot::from_json_bytes(&serde_json::to_vec(&extra_cf).unwrap()),
            Err("unknown_field")
        );

        let mut extra_wm = base_json.clone();
        extra_wm["weak_mutation"]
            .as_object_mut()
            .unwrap()
            .insert("rogue".to_owned(), serde_json::json!(1));
        assert_eq!(
            WarmRunSnapshot::from_json_bytes(&serde_json::to_vec(&extra_wm).unwrap()),
            Err("unknown_field")
        );

        for (label, mutate) in [
            (
                "bad execution_mode",
                Box::new(|o: &mut serde_json::Value| {
                    o["execution_mode"] = serde_json::json!("unknown_mode");
                }) as Box<dyn FnOnce(&mut serde_json::Value)>,
            ),
            (
                "bad manifest_path type",
                Box::new(|o| {
                    o["manifest_path"] = serde_json::json!(42);
                }),
            ),
            (
                "invalid manifest_path escape",
                Box::new(|o| {
                    o["manifest_path"] = serde_json::json!("../escape/Cargo.toml");
                }),
            ),
            (
                "non-object const_fallback",
                Box::new(|o| {
                    o["const_fallback"] = serde_json::json!(1);
                }),
            ),
            (
                "non-object weak_mutation",
                Box::new(|o| {
                    o["weak_mutation"] = serde_json::json!(1);
                }),
            ),
            (
                "weak_mutation enabled mismatch",
                Box::new(|o| {
                    o["weak_mutation_enabled"] = serde_json::json!(false);
                }),
            ),
            (
                "weak_mutation invalid counts",
                Box::new(|o| {
                    o["weak_mutation"]["probed_sites"] = serde_json::json!(1);
                }),
            ),
            (
                "mutant not_infected on const_fn_fallback",
                Box::new(|o| {
                    o["viable_mutants"][0]["execution_mode"] =
                        serde_json::json!("const_fn_fallback");
                    o["viable_mutants"][0]["not_infected"] = serde_json::json!(true);
                }),
            ),
        ] {
            let mut copy = base_json.clone();
            mutate(&mut copy);
            assert_eq!(
                WarmRunSnapshot::from_json_bytes(&serde_json::to_vec(&copy).unwrap()),
                Err("invalid_field"),
                "expected invalid_field for {label}"
            );
        }
    }

    #[test]
    fn stage2_const_fn_per_mutant_mode_isolation_and_e0080_warm_reason_reconstruction() {
        let dir = tempfile::tempdir().unwrap();
        let ws = seed_workspace(dir.path(), true);
        let cache_dir = WorkspaceRelPath::try_from(".turtles/cache").unwrap();
        let output_dir = WorkspaceRelPath::try_from("target/turtles-out").unwrap();
        let mut scope = sample_scope();
        scope.execution_mode = ExecutionMode::TwoStageHybrid;

        let reach = vec!["warm_demo::lib::warm_demo::tests::t1"];
        let m1_stage1_caught = sample_mutant(1, reach.clone());
        let mut m2_stage2_e0080 = sample_mutant(2, reach.clone());
        m2_stage2_e0080.execution_mode = ExecutionMode::ConstFnFallback;
        let mut m3_stage2_test_caught = sample_mutant(3, reach.clone());
        m3_stage2_test_caught.execution_mode = ExecutionMode::ConstFnFallback;
        let mut m4_stage2_missed = sample_mutant(4, reach);
        m4_stage2_missed.execution_mode = ExecutionMode::ConstFnFallback;

        let mutants = vec![
            m1_stage1_caught.clone(),
            m2_stage2_e0080.clone(),
            m3_stage2_test_caught.clone(),
            m4_stage2_missed.clone(),
        ];

        // Build snapshot via helper, then replace mutant 2's cache entry with an E0080
        // (killing_test = None) entry and verify per-mutant execution_mode domain separation.
        let (snapshot, rustflags) = build_snapshot_and_seed_shards(
            &ws,
            &cache_dir,
            &output_dir,
            &scope,
            mutants,
            &[
                Verdict::Caught,
                Verdict::Caught,
                Verdict::Caught,
                Verdict::Missed,
            ],
        );

        let store = VerdictCacheStore::open(&ws.root, &cache_dir, None).unwrap();
        let source_snap =
            hash_workspace_and_sibling_sources(&ws, &cache_dir, &output_dir, None).unwrap();
        let cargo_lock_blake3 = hash_normalized_cargo_lock(&ws, None).unwrap();
        let mut prefixes = BTreeMap::new();
        for member in &ws.members {
            let prefix = member
                .manifest_rel
                .parent()
                .map(|p| p.as_str().to_owned())
                .unwrap_or_default();
            prefixes.insert(member.name.clone(), prefix);
        }
        let hybrid_env = CacheKeyEnvironment {
            cache_format_version: CACHE_FORMAT_VERSION,
            turtles_version: env!("CARGO_PKG_VERSION").to_owned(),
            rustc_version_verbose: "rustc 1.100.0\nhost: x86_64-unknown-linux-gnu".to_owned(),
            target_triple: "x86_64-unknown-linux-gnu".to_owned(),
            cargo_profile: "test".to_owned(),
            sorted_cargo_features: Vec::new(),
            all_features: false,
            no_default_features: false,
            encoded_rustflags_blake3: rustflags.clone(),
            cargo_lock_blake3,
            source_snapshot: source_snap,
            member_dir_prefixes: prefixes,
            build_packages: Vec::new(),
            test_packages: Vec::new(),
            test_workspace: false,
            exclude_files: Vec::new(),
            include_re: Vec::new(),
            exclude_re: Vec::new(),
            test_filters: Vec::new(),
            exclude_tests: Vec::new(),
            operators: Vec::new(),
            exclude_operators: Vec::new(),
            execution_mode: ExecutionMode::TwoStageHybrid,
            weak_mutation_enabled: true,
            test_targets: Vec::new(),
            test_lib: false,
            manifest_path: None,
            mirrored_sibling_assets_blake3: empty_mirrored_sibling_assets_blake3(),
        };

        // Per-mutant execution_mode must isolate Stage-1 and Stage-2 keys inside TwoStageHybrid.
        let mut m2_as_stage1 = m2_stage2_e0080.clone();
        m2_as_stage1.execution_mode = ExecutionMode::SingleBuildSchemata;
        let k_stage2 = compute_warm_mutant_key(&hybrid_env, &m2_stage2_e0080);
        let k_stage1 = compute_warm_mutant_key(&hybrid_env, &m2_as_stage1);
        assert_ne!(k_stage2, k_stage1);

        // Overwrite m2's cache entry with killing_test = None (representing E0080 trap).
        let shard = shard_for_workspace_file(&ws, &m2_stage2_e0080.package, &m2_stage2_e0080.file);
        let e0080_entry = CacheEntry {
            schema_version: CACHE_ENTRY_SCHEMA_VERSION,
            cache_key: k_stage2,
            fingerprint: m2_stage2_e0080.fingerprint.clone(),
            verdict: Verdict::Caught,
            duration_ms: 12,
            recorded_at: Rfc3339Utc::now_utc(),
            killing_test: None,
        };
        store
            .append_and_maybe_compact(&shard, &e0080_entry)
            .unwrap();
        persist_warm_snapshot(&ws.root, &cache_dir, &scope, &snapshot, None).unwrap();

        let empty_assets = empty_mirrored_sibling_assets_blake3();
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
            mirrored_sibling_assets_blake3: &empty_assets,
            skip_rule_version: 1,
            report_schema_version: REPORT_SCHEMA_VERSION,
            metrics: None,
        };
        let WarmProbeOutcome::Hit(hit) = resolve_warm_cache_prebuild(&probe).unwrap() else {
            panic!("expected warm hit for TwoStageHybrid snapshot");
        };
        assert_eq!(hit.execution_mode, ExecutionMode::TwoStageHybrid);
        assert_eq!(hit.viable_outcomes.len(), 4);

        let by_id: BTreeMap<u32, &OutcomeRecord> = hit
            .viable_outcomes
            .iter()
            .map(|r| (r.mutant_id.unwrap().get(), r))
            .collect();
        // Stage-1 Caught -> no E0080 status_reason.
        assert_eq!(by_id[&1].execution_mode, ExecutionMode::SingleBuildSchemata);
        assert_eq!(by_id[&1].status_reason, None);
        // Stage-2 Caught with killing_test = None -> reconstructed const_eval_e0080.
        assert_eq!(by_id[&2].execution_mode, ExecutionMode::ConstFnFallback);
        assert_eq!(by_id[&2].killing_test, None);
        assert_eq!(
            by_id[&2].status_reason.as_deref(),
            Some(crate::const_fn_fallback::CONST_EVAL_E0080_STATUS_REASON)
        );
        // Stage-2 Caught with killing_test = Some(...) -> no E0080 status_reason.
        assert_eq!(by_id[&3].execution_mode, ExecutionMode::ConstFnFallback);
        assert!(by_id[&3].killing_test.is_some());
        assert_eq!(by_id[&3].status_reason, None);
        // Stage-2 Missed -> no E0080 status_reason.
        assert_eq!(by_id[&4].execution_mode, ExecutionMode::ConstFnFallback);
        assert_eq!(by_id[&4].verdict, Verdict::Missed);
        assert_eq!(by_id[&4].status_reason, None);
    }

    #[test]
    fn include_re_isolates_warm_scope_and_roundtrips_manual_v7_codec() {
        let base = sample_scope();
        let mut with_inc = base.clone();
        with_inc.include_re = vec![
            "z_core".to_owned(),
            "a_core".to_owned(),
            "a_core".to_owned(),
        ];
        let mut with_inc_sorted = base.clone();
        with_inc_sorted.include_re = vec!["a_core".to_owned(), "z_core".to_owned()];

        assert_ne!(base.scope_key(), with_inc.scope_key());
        assert_eq!(with_inc.scope_key(), with_inc_sorted.scope_key());

        let root = tempfile::tempdir().unwrap();
        let ws = seed_workspace(root.path(), true);
        let cache_dir = WorkspaceRelPath::try_from(".turtles/cache").unwrap();
        let output_dir = WorkspaceRelPath::try_from("target/turtles").unwrap();
        let m1 = sample_mutant(1, vec!["warm_demo::tests::ok"]);
        let (mut snap, _) = build_snapshot_and_seed_shards(
            &ws,
            &cache_dir,
            &output_dir,
            &with_inc_sorted,
            vec![m1],
            &[Verdict::Caught],
        );

        // Zero include_re_sites_excluded is omitted and decodes back to 0.
        snap.user_exclusions = UserExclusionSummary {
            files_excluded: 0,
            file_sites_excluded: 0,
            include_re_sites_excluded: 0,
            regex_sites_excluded: 1,
        };
        let zero_bytes = snap.to_json_bytes().unwrap();
        let zero_text = std::str::from_utf8(&zero_bytes).unwrap();
        assert!(!zero_text.contains("include_re_sites_excluded"));
        let decoded_zero = WarmRunSnapshot::from_json_bytes(&zero_bytes).unwrap();
        assert_eq!(decoded_zero.user_exclusions.include_re_sites_excluded, 0);

        // Non-zero include_re_sites_excluded round-trips cleanly.
        snap.user_exclusions.include_re_sites_excluded = 7;
        let nonzero_bytes = snap.to_json_bytes().unwrap();
        assert!(
            std::str::from_utf8(&nonzero_bytes)
                .unwrap()
                .contains("\"include_re_sites_excluded\":7")
        );
        let decoded_nonzero = WarmRunSnapshot::from_json_bytes(&nonzero_bytes).unwrap();
        assert_eq!(decoded_nonzero.user_exclusions.include_re_sites_excluded, 7);

        // Unknown field inside user_exclusions still fails closed.
        let mut bad: serde_json::Value = serde_json::from_slice(&nonzero_bytes).unwrap();
        bad["user_exclusions"]
            .as_object_mut()
            .unwrap()
            .insert("unknown_ux".to_owned(), serde_json::Value::from(1_u64));
        assert_eq!(
            WarmRunSnapshot::from_json_bytes(&serde_json::to_vec(&bad).unwrap()),
            Err("unknown_field")
        );
    }

    #[test]
    fn v5_lib_target_selection_isolates_warm_scope_and_roundtrips_manual_v7_codec() {
        let base = sample_scope();
        let mut with_lib = base.clone();
        with_lib.test_lib = true;
        assert_ne!(base.scope_key(), with_lib.scope_key());

        let root = tempfile::tempdir().unwrap();
        let ws = seed_workspace(root.path(), true);
        let cache_dir = WorkspaceRelPath::try_from(".turtles/cache").unwrap();
        let output_dir = WorkspaceRelPath::try_from("target/turtles").unwrap();
        let m1 = sample_mutant(1, vec!["warm_demo::tests::ok"]);
        let (snap, _) = build_snapshot_and_seed_shards(
            &ws,
            &cache_dir,
            &output_dir,
            &with_lib,
            vec![m1],
            &[Verdict::Caught],
        );

        let encoded = snap.to_json_bytes().unwrap();
        let decoded = WarmRunSnapshot::from_json_bytes(&encoded).unwrap();
        assert!(decoded.test_lib);

        // Omitted test_lib defaults to false for v7 backward compatibility.
        let mut legacy: serde_json::Value = serde_json::from_slice(&encoded).unwrap();
        legacy.as_object_mut().unwrap().remove("test_lib");
        let decoded_legacy =
            WarmRunSnapshot::from_json_bytes(&serde_json::to_vec(&legacy).unwrap()).unwrap();
        assert!(!decoded_legacy.test_lib);

        // Non-bool test_lib fails closed.
        let mut bad_type: serde_json::Value = serde_json::from_slice(&encoded).unwrap();
        bad_type["test_lib"] = serde_json::Value::from("true");
        assert_eq!(
            WarmRunSnapshot::from_json_bytes(&serde_json::to_vec(&bad_type).unwrap()),
            Err("invalid_field")
        );

        // snapshot_matches_metadata rejects mismatched test_lib.
        let dummy_key = CacheKey::try_from("a".repeat(64)).unwrap();
        let req_mismatch = WarmProbeRequest {
            workspace: &ws,
            cache_dir: &cache_dir,
            output_dir: &output_dir,
            scope: &base,
            shard: None,
            rustc_version_verbose: &snap.rustc_version_verbose,
            target_triple: &snap.target_triple,
            cargo_profile: &snap.cargo_profile,
            sorted_cargo_features: &[],
            all_features: false,
            no_default_features: false,
            encoded_rustflags_blake3: &dummy_key,
            mirrored_sibling_assets_blake3: &snap.mirrored_sibling_assets_blake3,
            skip_rule_version: snap.skip_rule_version,
            report_schema_version: snap.report_schema_version,
            metrics: None,
        };
        assert!(!super::snapshot_matches_metadata(&decoded, &req_mismatch));
    }

    #[test]
    fn v5_11_12_warm_cache_filtering_and_root_ignore_invalidation() {
        let root = tempfile::tempdir().unwrap();
        let ws = seed_workspace(root.path(), true);
        let cache_dir = WorkspaceRelPath::try_from(".turtles/cache").unwrap();
        let output_dir = WorkspaceRelPath::try_from("target/turtles").unwrap();
        let scope = sample_scope();

        // Seed skipped dirs and root .gitignore before recording warm snapshot.
        fs::create_dir_all(ws.root.join("tools/.venv")).unwrap();
        fs::create_dir_all(ws.root.join("web/node_modules")).unwrap();
        fs::create_dir_all(ws.root.join("scripts/__pycache__")).unwrap();
        fs::create_dir_all(ws.root.join("checks/.mypy_cache")).unwrap();
        fs::create_dir_all(ws.root.join("ignored_gen")).unwrap();
        fs::create_dir_all(ws.root.join("sub_ws/target/debug")).unwrap();
        fs::write(
            ws.root.join("sub_ws/Cargo.toml"),
            "[package]\nname = \"sub_ws\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
        )
        .unwrap();
        fs::write(ws.root.join("tools/.venv/a"), "v1").unwrap();
        fs::write(ws.root.join("web/node_modules/b"), "v1").unwrap();
        fs::write(ws.root.join("scripts/__pycache__/c"), "v1").unwrap();
        fs::write(ws.root.join("checks/.mypy_cache/d"), "v1").unwrap();
        fs::write(ws.root.join("ignored_gen/e"), "v1").unwrap();
        fs::write(ws.root.join("sub_ws/target/debug/f"), "v1").unwrap();
        fs::write(ws.root.join(".gitignore"), "target/\nignored_gen/\n").unwrap();

        #[cfg(unix)]
        {
            use std::os::unix::fs::symlink;
            symlink("/nonexistent/outside", ws.root.join("tools/.venv/link")).unwrap();
            symlink(
                "/nonexistent/outside",
                ws.root.join("web/node_modules/link"),
            )
            .unwrap();
            symlink("/nonexistent/outside", ws.root.join("ignored_gen/link")).unwrap();
            symlink(
                "/nonexistent/outside",
                ws.root.join("sub_ws/target/debug/link"),
            )
            .unwrap();
        }

        let m1 = sample_mutant(1, vec!["warm_demo::tests::ok"]);
        let (snap, rf) = build_snapshot_and_seed_shards(
            &ws,
            &cache_dir,
            &output_dir,
            &scope,
            vec![m1],
            &[Verdict::Caught],
        );
        super::persist_warm_snapshot(&ws.root, &cache_dir, &scope, &snap, None).unwrap();

        // Mutating contents inside skipped dirs preserves WarmProbeOutcome::Hit.
        fs::write(ws.root.join("tools/.venv/a"), "v2").unwrap();
        fs::write(ws.root.join("web/node_modules/b"), "v2").unwrap();
        fs::write(ws.root.join("scripts/__pycache__/c"), "v2").unwrap();
        fs::write(ws.root.join("checks/.mypy_cache/d"), "v2").unwrap();
        fs::write(ws.root.join("ignored_gen/e"), "v2").unwrap();
        fs::write(ws.root.join("sub_ws/target/debug/f"), "v2").unwrap();

        let make_req = || WarmProbeRequest {
            workspace: &ws,
            cache_dir: &cache_dir,
            output_dir: &output_dir,
            scope: &scope,
            shard: None,
            rustc_version_verbose: &snap.rustc_version_verbose,
            target_triple: &snap.target_triple,
            cargo_profile: &snap.cargo_profile,
            sorted_cargo_features: &[],
            all_features: false,
            no_default_features: false,
            encoded_rustflags_blake3: &rf,
            mirrored_sibling_assets_blake3: &snap.mirrored_sibling_assets_blake3,
            skip_rule_version: snap.skip_rule_version,
            report_schema_version: snap.report_schema_version,
            metrics: None,
        };

        assert!(matches!(
            resolve_warm_cache_prebuild(&make_req()).unwrap(),
            WarmProbeOutcome::Hit(_)
        ));

        // Editing root .gitignore invalidates warm cache snapshot -> Fallback.
        fs::write(ws.root.join(".gitignore"), "target/\nignored_gen/\n*.tmp\n").unwrap();
        assert!(matches!(
            resolve_warm_cache_prebuild(&make_req()).unwrap(),
            WarmProbeOutcome::Fallback
        ));

        // Deleting root .gitignore exposes ignored_gen/link (fail-closed) and falls back
        // once removed.
        fs::remove_file(ws.root.join(".gitignore")).unwrap();
        #[cfg(unix)]
        {
            assert!(resolve_warm_cache_prebuild(&make_req()).is_err());
            fs::remove_file(ws.root.join("ignored_gen/link")).unwrap();
        }
        assert!(matches!(
            resolve_warm_cache_prebuild(&make_req()).unwrap(),
            WarmProbeOutcome::Fallback
        ));

        #[cfg(unix)]
        {
            use std::os::unix::fs::symlink;
            // Symlinked root .gitignore fails closed.
            fs::write(ws.root.join("real_gi"), "target/\n").unwrap();
            symlink("real_gi", ws.root.join(".gitignore")).unwrap();
            assert!(resolve_warm_cache_prebuild(&make_req()).is_err());
            fs::remove_file(ws.root.join(".gitignore")).unwrap();

            // Escaping symlink in src/target/ fails closed even when target/ is ignored.
            fs::write(ws.root.join(".gitignore"), "target/\n").unwrap();
            fs::create_dir_all(ws.root.join("src/target")).unwrap();
            symlink("/nonexistent/escape", ws.root.join("src/target/esc.rs")).unwrap();
            assert!(resolve_warm_cache_prebuild(&make_req()).is_err());
        }
    }

    #[test]
    fn enclosing_toolchain_edit_invalidates_warm_prebuild_cache() {
        use crate::workspace::{DiscoverOptions, discover_workspace};

        let base = tempfile::tempdir().unwrap();
        let ceiling = base.path().join("repo");
        let nested = ceiling.join("apps/svc");
        fs::create_dir_all(nested.join("src")).unwrap();
        fs::write(
            nested.join("Cargo.toml"),
            "[package]\nname = \"warm_demo\"\nversion = \"0.1.0\"\nedition = \"2024\"\n",
        )
        .unwrap();
        fs::write(
            nested.join("Cargo.lock"),
            "version = 4\n\n[[package]]\nname = \"warm_demo\"\nversion = \"0.1.0\"\n",
        )
        .unwrap();
        fs::write(
            nested.join("src/lib.rs"),
            "pub fn add(a: i32, b: i32) -> i32 { a + b }\n",
        )
        .unwrap();
        fs::write(
            ceiling.join("rust-toolchain.toml"),
            "[toolchain]\nchannel = \"1.89.0\"\n",
        )
        .unwrap();

        let manifest_rel = WorkspaceRelPath::try_from("apps/svc/Cargo.toml").unwrap();
        let ws = discover_workspace(
            &ceiling,
            &DiscoverOptions {
                manifest_path: Some(manifest_rel.clone()),
                ..DiscoverOptions::default()
            },
        )
        .unwrap();
        let cache_dir = WorkspaceRelPath::try_from(".turtles/cache").unwrap();
        let output_dir = WorkspaceRelPath::try_from("target/turtles").unwrap();
        let mut scope = sample_scope();
        scope.manifest_path = Some(manifest_rel);
        let m1 = sample_mutant(1, vec!["warm_demo::tests::ok"]);
        let (snap, rf) = build_snapshot_and_seed_shards(
            &ws,
            &cache_dir,
            &output_dir,
            &scope,
            vec![m1],
            &[Verdict::Caught],
        );
        persist_warm_snapshot(&ws.root, &cache_dir, &scope, &snap, None).unwrap();

        let make_req = || WarmProbeRequest {
            workspace: &ws,
            cache_dir: &cache_dir,
            output_dir: &output_dir,
            scope: &scope,
            shard: None,
            rustc_version_verbose: &snap.rustc_version_verbose,
            target_triple: &snap.target_triple,
            cargo_profile: &snap.cargo_profile,
            sorted_cargo_features: &[],
            all_features: false,
            no_default_features: false,
            encoded_rustflags_blake3: &rf,
            mirrored_sibling_assets_blake3: &snap.mirrored_sibling_assets_blake3,
            skip_rule_version: snap.skip_rule_version,
            report_schema_version: snap.report_schema_version,
            metrics: None,
        };

        assert!(matches!(
            resolve_warm_cache_prebuild(&make_req()).unwrap(),
            WarmProbeOutcome::Hit(_)
        ));

        fs::write(
            ceiling.join("rust-toolchain.toml"),
            "[toolchain]\nchannel = \"1.100.0\"\n",
        )
        .unwrap();
        assert!(matches!(
            resolve_warm_cache_prebuild(&make_req()).unwrap(),
            WarmProbeOutcome::Fallback
        ));
    }

    #[test]
    fn v5_parallel_snapshot_warm_probe_slot_semantics() {
        let dir = tempfile::tempdir().unwrap();
        let ws = seed_workspace(dir.path(), true);
        let cache_dir = WorkspaceRelPath::try_from(".turtles/cache").unwrap();
        let output_dir = WorkspaceRelPath::try_from("target/turtles").unwrap();
        let scope = sample_scope();
        let dummy_rf = crate::cache::hash_effective_rustflags_values(
            "x86_64-unknown-linux-gnu",
            None,
            None,
            None,
            None,
        );
        let empty_assets = crate::cache::empty_mirrored_sibling_assets_blake3();

        // 1. Missing cache dir leaves slot None.
        let mut slot = None;
        let cold_req = WarmProbeRequest {
            workspace: &ws,
            cache_dir: &cache_dir,
            output_dir: &output_dir,
            scope: &scope,
            shard: None,
            rustc_version_verbose: "rustc 1.89.0",
            target_triple: "x86_64-unknown-linux-gnu",
            cargo_profile: "test",
            sorted_cargo_features: &[],
            all_features: false,
            no_default_features: false,
            encoded_rustflags_blake3: &dummy_rf,
            mirrored_sibling_assets_blake3: &empty_assets,
            skip_rule_version: 1,
            report_schema_version: 1,
            metrics: None,
        };
        assert!(matches!(
            super::resolve_warm_cache_prebuild_with_snapshot(&cold_req, &mut slot, 2).unwrap(),
            WarmProbeOutcome::Fallback
        ));
        assert!(slot.is_none());

        // 2. Missing warm snapshot leaves slot None even when cache dir exists.
        let _store = VerdictCacheStore::open(&ws.root, &cache_dir, None).unwrap();
        assert!(matches!(
            super::resolve_warm_cache_prebuild_with_snapshot(&cold_req, &mut slot, 2).unwrap(),
            WarmProbeOutcome::Fallback
        ));
        assert!(slot.is_none());

        // 3. Persist valid snapshot & shards; metadata mismatch leaves slot None.
        let m1 = sample_mutant(1, vec!["warm_demo::tests::ok"]);
        let (snap, rf) = build_snapshot_and_seed_shards(
            &ws,
            &cache_dir,
            &output_dir,
            &scope,
            vec![m1],
            &[Verdict::Caught],
        );
        persist_warm_snapshot(&ws.root, &cache_dir, &scope, &snap, None).unwrap();

        let mismatch_req = WarmProbeRequest {
            workspace: &ws,
            cache_dir: &cache_dir,
            output_dir: &output_dir,
            scope: &scope,
            shard: None,
            rustc_version_verbose: "rustc 1.99.0",
            target_triple: &snap.target_triple,
            cargo_profile: &snap.cargo_profile,
            sorted_cargo_features: &[],
            all_features: false,
            no_default_features: false,
            encoded_rustflags_blake3: &rf,
            mirrored_sibling_assets_blake3: &snap.mirrored_sibling_assets_blake3,
            skip_rule_version: snap.skip_rule_version,
            report_schema_version: snap.report_schema_version,
            metrics: None,
        };
        assert!(matches!(
            super::resolve_warm_cache_prebuild_with_snapshot(&mismatch_req, &mut slot, 2).unwrap(),
            WarmProbeOutcome::Fallback
        ));
        assert!(slot.is_none());

        // 4. Matching metadata populates slot and returns Hit; second probe reuses slot.
        let match_req = WarmProbeRequest {
            rustc_version_verbose: &snap.rustc_version_verbose,
            ..mismatch_req
        };
        assert!(matches!(
            super::resolve_warm_cache_prebuild_with_snapshot(&match_req, &mut slot, 4).unwrap(),
            WarmProbeOutcome::Hit(_)
        ));
        let populated = slot
            .clone()
            .expect("hit must populate source_snapshot_slot");
        assert_eq!(
            populated.combined_sources_blake3,
            snap.combined_sources_blake3
        );
        assert!(matches!(
            super::resolve_warm_cache_prebuild_with_snapshot(&match_req, &mut slot, 1).unwrap(),
            WarmProbeOutcome::Hit(_)
        ));
        assert_eq!(slot.as_ref(), Some(&populated));

        // 5. Source edit populates fresh slot and preserves it on source-hash mismatch fallback.
        fs::write(
            dir.path().join("src/lib.rs"),
            "pub fn add(a: i32, b: i32) -> i32 { a - b }\n",
        )
        .unwrap();
        let mut edit_slot = None;
        assert!(matches!(
            super::resolve_warm_cache_prebuild_with_snapshot(&match_req, &mut edit_slot, 2)
                .unwrap(),
            WarmProbeOutcome::Fallback
        ));
        let edited_snap = edit_slot
            .as_ref()
            .expect("source mismatch must retain computed snapshot");
        assert_ne!(
            edited_snap.combined_sources_blake3,
            snap.combined_sources_blake3
        );
    }

    #[test]
    fn v8_warm_snapshot_interns_tests_shrinks_size_and_falls_back_on_v7() {
        let root = tempfile::tempdir().unwrap();
        let ws = seed_workspace(root.path(), true);
        let cache_dir = WorkspaceRelPath::try_from(".turtles/cache").unwrap();
        let output_dir = WorkspaceRelPath::try_from("target/turtles").unwrap();
        let scope = sample_scope();

        let shared_tests: Vec<String> = (0..100)
            .map(|i| format!("warm_demo::lib::warm_demo::tests::shared_long_test_name_{i:04}"))
            .collect();
        let shared_refs: Vec<&str> = shared_tests.iter().map(String::as_str).collect();
        let mutants: Vec<WarmViableMutant> = (1..=40_u32)
            .map(|id| sample_mutant(id, shared_refs.clone()))
            .collect();
        let verdicts = vec![Verdict::Caught; 40];
        let (snap, _rustflags) = build_snapshot_and_seed_shards(
            &ws,
            &cache_dir,
            &output_dir,
            &scope,
            mutants,
            &verdicts,
        );

        let v8_bytes = snap.to_json_bytes().unwrap();
        let inline_bytes: usize = snap
            .viable_mutants
            .iter()
            .flat_map(|m| &m.reaching_tests)
            .map(|k| k.as_str().len() + 3)
            .sum();
        assert!(
            v8_bytes.len() * 4 < inline_bytes,
            "expected interned v8 snapshot ({}) to be <25% of inline reaching list bytes ({inline_bytes})",
            v8_bytes.len()
        );
        let decoded = WarmRunSnapshot::from_json_bytes(&v8_bytes).unwrap();
        assert_eq!(decoded, snap);

        // Legacy v7 snapshot on disk cleanly falls back to cold build with corrupt_warm_index metric.
        let mut v7_json: serde_json::Value = serde_json::from_slice(&v8_bytes).unwrap();
        v7_json["schema_version"] = serde_json::json!(7);
        let v7_bytes = serde_json::to_vec(&v7_json).unwrap();
        assert_eq!(
            WarmRunSnapshot::from_json_bytes(&v7_bytes),
            Err("unsupported_schema_version")
        );

        let snap_abs = scope
            .snapshot_rel_path()
            .to_confined_path(&ws.root.join(cache_dir.as_str()));
        fs::create_dir_all(snap_abs.parent().unwrap()).unwrap();
        fs::write(&snap_abs, &v7_bytes).unwrap();

        let reader = TestManualReader::new();
        let provider = SdkMeterProvider::builder()
            .with_reader(reader.clone())
            .build();
        let metrics = CacheMetrics::new(&provider.meter("turtles-exec"));
        let req = WarmProbeRequest {
            workspace: &ws,
            cache_dir: &cache_dir,
            output_dir: &output_dir,
            scope: &scope,
            shard: None,
            rustc_version_verbose: &snap.rustc_version_verbose,
            target_triple: &snap.target_triple,
            cargo_profile: &snap.cargo_profile,
            sorted_cargo_features: &snap.sorted_cargo_features,
            all_features: snap.all_features,
            no_default_features: snap.no_default_features,
            encoded_rustflags_blake3: &snap.encoded_rustflags_blake3,
            mirrored_sibling_assets_blake3: &snap.mirrored_sibling_assets_blake3,
            skip_rule_version: snap.skip_rule_version,
            report_schema_version: snap.report_schema_version,
            metrics: Some(&metrics),
        };
        assert!(matches!(
            resolve_warm_cache_prebuild(&req).unwrap(),
            WarmProbeOutcome::Fallback
        ));
        assert_eq!(
            collect_counter_sum(&reader, "cache.corrupt_line_discarded_total"),
            1
        );

        // Out-of-range test index, duplicate test_table entry, and invalid unviable index rejected.
        let mut bad_table: serde_json::Value = serde_json::from_slice(&v8_bytes).unwrap();
        let first_key = bad_table["test_table"][0].clone();
        bad_table["test_table"]
            .as_array_mut()
            .unwrap()
            .push(first_key);
        assert_eq!(
            WarmRunSnapshot::from_json_bytes(&serde_json::to_vec(&bad_table).unwrap()),
            Err("invalid_field")
        );

        let mut bad_idx: serde_json::Value = serde_json::from_slice(&v8_bytes).unwrap();
        bad_idx["viable_mutants"][0]["reaching_test_indices"] = serde_json::json!([99999]);
        assert_eq!(
            WarmRunSnapshot::from_json_bytes(&serde_json::to_vec(&bad_idx).unwrap()),
            Err("invalid_field")
        );
    }

    #[test]
    fn partial_hit_resolves_transient_timeout_verifies_scratch_and_falls_back_on_tamper_or_nontransient()
     {
        use super::{WarmPartialProbeContext, resolve_warm_cache_prebuild_with_compiled_scratch};
        use crate::baseline::DiscoveredBaselineTest;
        use crate::scratch_reuse::{ScratchReuseOptions, prepare_reusable_scratch};
        use crate::warm_compiled_scratch::capture_compiled_scratch_metadata;
        use crate::workspace::{DiscoverOptions, discover_workspace};
        use turtles_model::{TestBaselineTiming, TimeoutMultiplier};

        let dir = tempfile::tempdir().unwrap();
        fs::create_dir_all(dir.path().join("src")).unwrap();
        fs::write(
            dir.path().join("Cargo.toml"),
            "[package]\nname = \"warm_demo\"\nversion = \"0.1.0\"\nedition = \"2024\"\n",
        )
        .unwrap();
        fs::write(
            dir.path().join("src/lib.rs"),
            "pub fn add(a: i32, b: i32) -> i32 { a + b }\n",
        )
        .unwrap();
        let ws = discover_workspace(dir.path(), &DiscoverOptions::default()).unwrap();
        let pool_tmp = tempfile::tempdir().unwrap();
        let pool_dir = pool_tmp.path().join("scratch-pool");
        fs::create_dir_all(&pool_dir).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&pool_dir, fs::Permissions::from_mode(0o700)).unwrap();
        }
        let cache_dir = WorkspaceRelPath::try_from(".turtles/cache").unwrap();
        let output_dir = WorkspaceRelPath::try_from("target/out").unwrap();
        let scope = sample_scope();

        let test_key_str = "warm_demo::lib::warm_demo::tests::adds";
        let test_key = CanonicalTestKey::try_from(test_key_str).unwrap();
        let m1 = sample_mutant(1, vec![test_key_str]);
        let mut m2 = sample_mutant(2, vec![test_key_str]);
        m2.uncached_transient = true;

        // Seed only m1 in shard; m2 is uncached transient.
        let (mut snapshot, rustflags) = build_snapshot_and_seed_shards(
            &ws,
            &cache_dir,
            &output_dir,
            &scope,
            vec![m1.clone(), m2.clone()],
            &[Verdict::Caught],
        );

        let reuse =
            prepare_reusable_scratch(&ws, &ScratchReuseOptions::new(&pool_dir), None).unwrap();
        let mut scratch = reuse.scratch;
        let bin_dir = scratch.cargo_target_dir().join("debug/deps");
        fs::create_dir_all(&bin_dir).unwrap();
        let bin_path = bin_dir.join("warm_demo-abc");
        fs::write(&bin_path, vec![0x7f_u8; 2048]).unwrap();

        let mut required = BTreeSet::new();
        required.insert(test_key.clone());
        let mut discovered = BTreeMap::new();
        discovered.insert(
            test_key.clone(),
            DiscoveredBaselineTest {
                key: test_key.clone(),
                package_name: "warm_demo".to_owned(),
                executable: bin_path.clone(),
                member_dir: scratch.workspace_root(),
                test_name: "tests::adds".to_owned(),
            },
        );
        let mut timings = BTreeMap::new();
        timings.insert(
            test_key.clone(),
            TestBaselineTiming {
                test_key: test_key.clone(),
                baseline_duration_ms: 10,
                timeout_limit_ms: 5_000,
            },
        );
        snapshot.compiled_scratch =
            capture_compiled_scratch_metadata(&scratch, &required, &discovered, &timings).unwrap();
        scratch
            .mark_ready_with_scope_key(Some(scope.scope_key()))
            .unwrap();
        drop(scratch);

        persist_warm_snapshot(&ws.root, &cache_dir, &scope, &snapshot, None).unwrap();

        let empty_assets = empty_mirrored_sibling_assets_blake3();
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
            mirrored_sibling_assets_blake3: &empty_assets,
            skip_rule_version: 1,
            report_schema_version: REPORT_SCHEMA_VERSION,
            metrics: None,
        };
        let partial_ctx = WarmPartialProbeContext {
            compiled_scratch_pool_dir: &pool_dir,
            timeout_multiplier: TimeoutMultiplier::try_from(5.0).unwrap(),
            min_timeout_ms: 5_000,
            scratch_metrics: None,
        };

        // Without partial_ctx, resolves to Fallback.
        assert!(matches!(
            resolve_warm_cache_prebuild(&probe).unwrap(),
            WarmProbeOutcome::Fallback
        ));

        // With partial_ctx, resolves to PartialHit with zero double-counting.
        let mut slot = None;
        let WarmProbeOutcome::PartialHit(mut partial) =
            resolve_warm_cache_prebuild_with_compiled_scratch(
                &probe,
                &mut slot,
                1,
                Some(&partial_ctx),
            )
            .unwrap()
        else {
            panic!("expected PartialHit");
        };
        assert_eq!(partial.cached_viable_outcomes.len(), 1);
        assert_eq!(
            partial.cached_viable_outcomes[0].mutant_id,
            Some(m1.mutant_id)
        );
        assert!(partial.cached_viable_outcomes[0].cached);
        assert_eq!(partial.uncached_mutants.len(), 1);
        assert_eq!(partial.uncached_mutants[0].mutant_id, m2.mutant_id);
        let shard2 = shard_for_workspace_file(&ws, &m2.package, &m2.file);
        let key2 = partial
            .cache_session
            .compute_key(
                &partial.uncached_mutants[0],
                &partial.uncached_reach_graph,
                &partial.uncached_discovered_tests,
            )
            .unwrap()
            .1;
        assert!(
            partial
                .cache_session
                .lookup_with_reason(&shard2, &key2, Some(&m2.fingerprint))
                .unwrap()
                .entry
                .is_none()
        );
        drop(partial);

        // Non-transient uncached mutant falls back cleanly.
        let mut non_transient = snapshot.clone();
        non_transient.viable_mutants[1].uncached_transient = false;
        persist_warm_snapshot(&ws.root, &cache_dir, &scope, &non_transient, None).unwrap();
        assert!(matches!(
            resolve_warm_cache_prebuild_with_compiled_scratch(
                &probe,
                &mut slot,
                1,
                Some(&partial_ctx),
            )
            .unwrap(),
            WarmProbeOutcome::Fallback
        ));

        // Restore transient flag, tamper binary bytes -> Fallback.
        persist_warm_snapshot(&ws.root, &cache_dir, &scope, &snapshot, None).unwrap();
        fs::write(&bin_path, vec![0x11_u8; 2048]).unwrap();
        assert!(matches!(
            resolve_warm_cache_prebuild_with_compiled_scratch(
                &probe,
                &mut slot,
                1,
                Some(&partial_ctx),
            )
            .unwrap(),
            WarmProbeOutcome::Fallback
        ));

        // ConstFnFallback uncached transient mutant falls back cleanly.
        let mut s2_transient = snapshot.clone();
        s2_transient.viable_mutants[1].execution_mode = ExecutionMode::ConstFnFallback;
        persist_warm_snapshot(&ws.root, &cache_dir, &scope, &s2_transient, None).unwrap();
        assert!(matches!(
            resolve_warm_cache_prebuild_with_compiled_scratch(
                &probe,
                &mut slot,
                1,
                Some(&partial_ctx),
            )
            .unwrap(),
            WarmProbeOutcome::Fallback
        ));
    }

    #[test]
    fn warm_cache_metadata_mismatches_empty_shard_cached_mismatch_and_persist_guards() {
        use super::snapshot_matches_metadata;
        use turtles_model::{ShardSpec, Verdict};

        let dir = tempfile::tempdir().unwrap();
        let ws = seed_workspace(dir.path(), true);
        let cache_dir = WorkspaceRelPath::try_from(".turtles/cache").unwrap();
        let output_dir = WorkspaceRelPath::try_from("target/out").unwrap();
        let scope = sample_scope();
        let m1 = sample_mutant(1, vec!["warm_demo::lib::warm_demo::tests::adds"]);
        let (snapshot, rustflags) = build_snapshot_and_seed_shards(
            &ws,
            &cache_dir,
            &output_dir,
            &scope,
            vec![m1.clone()],
            &[Verdict::Caught],
        );
        let empty_assets = empty_mirrored_sibling_assets_blake3();
        let base_req = WarmProbeRequest {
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
            mirrored_sibling_assets_blake3: &empty_assets,
            skip_rule_version: 1,
            report_schema_version: REPORT_SCHEMA_VERSION,
            metrics: None,
        };

        assert!(snapshot_matches_metadata(&snapshot, &base_req));

        let other_key = CacheKey::try_from("f".repeat(64)).unwrap();
        let mut cases: Vec<WarmRunSnapshot> = Vec::new();
        macro_rules! push_case {
            ($mutator:expr) => {{
                let mut s = snapshot.clone();
                $mutator(&mut s);
                cases.push(s);
            }};
        }
        push_case!(|s: &mut WarmRunSnapshot| s.cache_format_version = 99);
        push_case!(|s: &mut WarmRunSnapshot| s.report_schema_version = 99);
        push_case!(|s: &mut WarmRunSnapshot| s.rustc_version_verbose = "rustc 1.0.0".to_owned());
        push_case!(
            |s: &mut WarmRunSnapshot| s.target_triple = "aarch64-unknown-linux-gnu".to_owned()
        );
        push_case!(|s: &mut WarmRunSnapshot| s.cargo_profile = "release".to_owned());
        push_case!(|s: &mut WarmRunSnapshot| s.mirrored_sibling_assets_blake3 = other_key.clone());
        push_case!(|s: &mut WarmRunSnapshot| s.encoded_rustflags_blake3 = other_key.clone());
        push_case!(|s: &mut WarmRunSnapshot| s.has_lockfile = false);
        push_case!(|s: &mut WarmRunSnapshot| s.diff_scoped = true);
        push_case!(|s: &mut WarmRunSnapshot| s.baseline_summary.ready = false);
        push_case!(|s: &mut WarmRunSnapshot| s.baseline_summary.passed = false);
        push_case!(|s: &mut WarmRunSnapshot| {
            s.baseline_summary.failed_tests.push(
                CanonicalTestKey::try_from("warm_demo::lib::warm_demo::tests::adds").unwrap(),
            );
        });
        for mismatch in &cases {
            assert!(!snapshot_matches_metadata(mismatch, &base_req));
        }

        // Empty shard partition falls back cleanly (shard 2/2 with 1 mutant).
        persist_warm_snapshot(&ws.root, &cache_dir, &scope, &snapshot, None).unwrap();
        let shard2_req = WarmProbeRequest {
            shard: Some(ShardSpec::new(2, 2).unwrap()),
            ..base_req
        };
        assert!(matches!(
            resolve_warm_cache_prebuild(&shard2_req).unwrap(),
            WarmProbeOutcome::Fallback
        ));

        // Cached entry with not_infected=true vs Caught verdict falls back cleanly.
        let mut not_inf_snap = snapshot.clone();
        not_inf_snap.viable_mutants[0].not_infected = true;
        persist_warm_snapshot(&ws.root, &cache_dir, &scope, &not_inf_snap, None).unwrap();
        assert!(matches!(
            resolve_warm_cache_prebuild(&base_req).unwrap(),
            WarmProbeOutcome::Fallback
        ));

        // persist_warm_snapshot symlink rejection and write-error paths with metrics.
        let reader = TestManualReader::new();
        let provider = SdkMeterProvider::builder()
            .with_reader(reader.clone())
            .build();
        let metrics = CacheMetrics::new(&provider.meter("turtles-exec"));
        let snap_abs = scope
            .snapshot_rel_path()
            .to_confined_path(&ws.root.join(cache_dir.as_str()));

        #[cfg(unix)]
        {
            use std::os::unix::fs::symlink;
            use turtles_model::{PathContainmentError, TurtlesError};
            let outside = dir.path().join("outside_warm.json");
            fs::write(&outside, "{}").unwrap();
            let _ = fs::remove_file(&snap_abs);
            symlink(&outside, &snap_abs).unwrap();
            let err =
                persist_warm_snapshot(&ws.root, &cache_dir, &scope, &snapshot, Some(&metrics))
                    .unwrap_err();
            assert!(matches!(
                err,
                ExecError::Model(TurtlesError::PathContainment(
                    PathContainmentError::SymlinkDetected { .. }
                ))
            ));
            assert!(collect_counter_sum(&reader, "storage.confinement.rejected_total") >= 1);
            fs::remove_file(&snap_abs).unwrap();
        }

        // Replacing snapshot path with a non-empty directory triggers persist write error + metric.
        let _ = fs::remove_file(&snap_abs);
        fs::create_dir_all(snap_abs.join("blocker")).unwrap();
        persist_warm_snapshot(&ws.root, &cache_dir, &scope, &snapshot, Some(&metrics)).unwrap();
        assert!(collect_counter_sum(&reader, "storage.atomic_persist.error_total") >= 1);
    }
}
