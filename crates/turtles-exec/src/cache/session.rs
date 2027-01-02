use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

use tracing::{debug, info_span};
use turtles_model::{
    CACHE_ENTRY_SCHEMA_VERSION, CacheEntry, CacheKey, CanonicalTestKey, ExecutionMode, Fingerprint,
    FramedHasher, MutantId, OperatorFamily, ReachGraph, Verdict, WorkspaceRelPath,
};

use super::keys::{
    CacheKeyBasis, CacheKeyEnvironment, compute_verdict_cache_key,
    empty_mirrored_sibling_assets_blake3, hash_normalized_cargo_lock, hash_reaching_test_inputs,
    hash_workspace_and_sibling_sources_parallel,
};
use super::store::{AppendResult, ShardSnapshot, VerdictCacheStore, current_utc_rfc3339};
use super::{
    CACHE_FORMAT_VERSION, CacheInvalidationReason, CacheLookupOutcome, CacheMetrics,
    CacheShardDescriptor, WorkspaceSourceSnapshot, verdict_label,
};
use crate::baseline::DiscoveredBaselineTest;
use crate::cache_inputs::DEFAULT_HASH_WORKERS;
use crate::execute::MutantDescriptor;
use crate::workspace::TargetWorkspace;
use crate::{ExecError, os_type_label};

/// Active per-run verdict cache session holding the validated store, pre-hashed
/// workspace/sibling source snapshot, per-mutant shard assignments, and loaded shard cache.
#[derive(Debug)]
pub struct VerdictCacheSession {
    store: VerdictCacheStore,
    env: CacheKeyEnvironment,
    current_basis: CacheKeyBasis,
    prior_basis: Option<CacheKeyBasis>,
    basis_persisted: bool,
    mutant_shards: BTreeMap<MutantId, CacheShardDescriptor>,
    loaded_shards: BTreeMap<String, ShardSnapshot>,
}

impl VerdictCacheSession {
    /// Initializes a verdict cache session for a workspace run: validates `<cache_dir>/v1`
    /// confinement first, then hashes workspace + `../sibling` sources and normalized
    /// `Cargo.lock` once for reuse across all mutants in the run.
    #[allow(clippy::too_many_arguments)]
    pub fn open_for_workspace(
        workspace: &TargetWorkspace,
        scratch_workspace_root: Option<&Path>,
        cache_dir: &WorkspaceRelPath,
        output_dir: &WorkspaceRelPath,
        rustc_version_verbose: String,
        target_triple: String,
        cargo_profile: &str,
        sorted_cargo_features: Vec<String>,
        encoded_rustflags_blake3: CacheKey,
        mutant_shards: BTreeMap<MutantId, CacheShardDescriptor>,
        metrics: Option<CacheMetrics>,
    ) -> Result<Self, ExecError> {
        Self::open_for_workspace_with_snapshot(
            workspace,
            scratch_workspace_root,
            cache_dir,
            output_dir,
            rustc_version_verbose,
            target_triple,
            cargo_profile,
            sorted_cargo_features,
            encoded_rustflags_blake3,
            mutant_shards,
            metrics,
            None,
            DEFAULT_HASH_WORKERS,
        )
    }

    /// Variant of [`Self::open_for_workspace`] that reuses a precomputed
    /// [`WorkspaceSourceSnapshot`] when provided (e.g., from a warm-cache probe miss)
    /// while always enforcing store confinement validation, key-basis loading, and
    /// live normalized `Cargo.lock` hashing.
    #[allow(clippy::too_many_arguments)]
    pub fn open_for_workspace_with_snapshot(
        workspace: &TargetWorkspace,
        scratch_workspace_root: Option<&Path>,
        cache_dir: &WorkspaceRelPath,
        output_dir: &WorkspaceRelPath,
        rustc_version_verbose: String,
        target_triple: String,
        cargo_profile: &str,
        sorted_cargo_features: Vec<String>,
        encoded_rustflags_blake3: CacheKey,
        mutant_shards: BTreeMap<MutantId, CacheShardDescriptor>,
        metrics: Option<CacheMetrics>,
        precomputed_source_snapshot: Option<WorkspaceSourceSnapshot>,
        jobs: usize,
    ) -> Result<Self, ExecError> {
        let store = VerdictCacheStore::open(&workspace.root, cache_dir, metrics.clone())?;
        let prior_basis = store.load_key_basis()?;
        let cargo_lock_blake3 = hash_normalized_cargo_lock(workspace, scratch_workspace_root)?;
        let source_snapshot = match precomputed_source_snapshot {
            Some(snapshot) => snapshot,
            None => hash_workspace_and_sibling_sources_parallel(
                workspace,
                cache_dir,
                output_dir,
                jobs,
                metrics.as_ref(),
            )?,
        };

        let mut member_dir_prefixes = BTreeMap::new();
        for member in &workspace.members {
            let prefix = match member.manifest_rel.parent() {
                Some(p) => p.as_str().to_owned(),
                None => String::new(),
            };
            member_dir_prefixes.insert(member.name.clone(), prefix);
        }

        let sorted_cargo_features: Vec<String> = sorted_cargo_features
            .into_iter()
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect();
        let env = CacheKeyEnvironment {
            cache_format_version: CACHE_FORMAT_VERSION,
            turtles_version: env!("CARGO_PKG_VERSION").to_owned(),
            rustc_version_verbose,
            target_triple,
            cargo_profile: cargo_profile.to_owned(),
            sorted_cargo_features,
            all_features: false,
            no_default_features: false,
            encoded_rustflags_blake3,
            cargo_lock_blake3,
            source_snapshot,
            member_dir_prefixes,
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
            execution_mode: ExecutionMode::SingleBuildSchemata,
            weak_mutation_enabled: true,
            test_targets: Vec::new(),
            test_lib: false,
            manifest_path: None,
            mirrored_sibling_assets_blake3: empty_mirrored_sibling_assets_blake3(),
        };
        let current_basis = CacheKeyBasis::from_env(&env);

        Ok(Self {
            store,
            env,
            current_basis,
            prior_basis,
            basis_persisted: false,
            mutant_shards,
            loaded_shards: BTreeMap::new(),
        })
    }

    /// Attaches Cargo feature mode flags (`--all-features`, `--no-default-features`)
    /// to this session's cache key environment and recomputes the key basis.
    pub fn with_cargo_feature_modes(
        mut self,
        all_features: bool,
        no_default_features: bool,
    ) -> Self {
        self.env.all_features = all_features;
        self.env.no_default_features = no_default_features;
        self.current_basis = CacheKeyBasis::from_env(&self.env);
        self
    }

    /// Attaches canonical sorted unique build packages to this session's cache key
    /// environment so scoped runs isolate cache entries cleanly from unscoped runs.
    pub fn with_build_packages(mut self, packages: Vec<String>) -> Self {
        let canonical: BTreeSet<String> = packages.into_iter().collect();
        self.env.build_packages = canonical.into_iter().collect();
        self.current_basis = CacheKeyBasis::from_env(&self.env);
        self
    }

    /// Attaches decoupled test-execution scope (`--test-package` / `--test-workspace`)
    /// to this session's cache key environment and recomputes the key basis.
    pub fn with_test_scope(mut self, test_packages: Vec<String>, test_workspace: bool) -> Self {
        self.env.test_packages = test_packages
            .into_iter()
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect();
        self.env.test_workspace = test_workspace;
        self.current_basis = CacheKeyBasis::from_env(&self.env);
        self
    }

    /// Attaches canonical sorted unique exclusion and test-filter lists to this session's
    /// cache key environment so filtered runs never share cache entries with unfiltered or
    /// differently-filtered runs.
    pub fn with_scope_filters(
        mut self,
        exclude_files: Vec<String>,
        exclude_re: Vec<String>,
        test_filters: Vec<String>,
        exclude_tests: Vec<String>,
    ) -> Self {
        self.env.exclude_files = exclude_files
            .into_iter()
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect();
        self.env.exclude_re = exclude_re
            .into_iter()
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect();
        self.env.test_filters = test_filters
            .into_iter()
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect();
        self.env.exclude_tests = exclude_tests
            .into_iter()
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect();
        self.current_basis = CacheKeyBasis::from_env(&self.env);
        self
    }

    /// Attaches canonical sorted unique `--include-re` patterns to this session's
    /// cache key environment and recomputes the key basis.
    pub fn with_include_re(mut self, include_re: Vec<String>) -> Self {
        self.env.include_re = include_re
            .into_iter()
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect();
        self.current_basis = CacheKeyBasis::from_env(&self.env);
        self
    }

    /// Attaches canonical sorted unique operator-family filter lists to this session's
    /// cache key environment and recomputes the key basis.
    pub fn with_operator_filters(
        mut self,
        operators: Vec<OperatorFamily>,
        exclude_operators: Vec<OperatorFamily>,
    ) -> Self {
        self.env.operators = operators
            .into_iter()
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect();
        self.env.exclude_operators = exclude_operators
            .into_iter()
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect();
        self.current_basis = CacheKeyBasis::from_env(&self.env);
        self
    }

    /// Attaches the active [`ExecutionMode`] to this session's cache key environment
    /// and recomputes the key basis.
    pub fn with_execution_mode(mut self, execution_mode: ExecutionMode) -> Self {
        self.env.execution_mode = execution_mode;
        self.current_basis = CacheKeyBasis::from_env(&self.env);
        self
    }

    /// Attaches whether weak-mutation short-circuiting is enabled for this session
    /// and recomputes the key basis.
    pub fn with_weak_mutation_enabled(mut self, weak_mutation_enabled: bool) -> Self {
        self.env.weak_mutation_enabled = weak_mutation_enabled;
        self.current_basis = CacheKeyBasis::from_env(&self.env);
        self
    }

    /// Attaches canonical sorted unique `--test-target` names to this session's cache
    /// key environment and recomputes the key basis.
    pub fn with_test_targets(mut self, test_targets: Vec<String>) -> Self {
        self.env.test_targets = test_targets
            .into_iter()
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect();
        self.current_basis = CacheKeyBasis::from_env(&self.env);
        self
    }

    /// Attaches explicit `--lib` library test selection to this session's cache
    /// key environment and recomputes the key basis (`ScopeChanged` on toggle).
    pub fn with_test_lib(mut self, test_lib: bool) -> Self {
        self.env.test_lib = test_lib;
        self.current_basis = CacheKeyBasis::from_env(&self.env);
        self
    }

    /// Attaches an optional workspace-relative manifest path to this session's cache
    /// key environment and recomputes the key basis.
    pub fn with_manifest_path(mut self, manifest_path: Option<WorkspaceRelPath>) -> Self {
        self.env.manifest_path = manifest_path;
        self.current_basis = CacheKeyBasis::from_env(&self.env);
        self
    }

    /// Attaches the mirrored sibling assets BLAKE3 digest to this session's cache
    /// key environment and recomputes the key basis.
    pub fn with_mirrored_sibling_assets_blake3(mut self, digest: CacheKey) -> Self {
        self.env.mirrored_sibling_assets_blake3 = digest;
        self.current_basis = CacheKeyBasis::from_env(&self.env);
        self
    }

    pub fn from_parts(
        store: VerdictCacheStore,
        env: CacheKeyEnvironment,
        mutant_shards: BTreeMap<MutantId, CacheShardDescriptor>,
    ) -> Self {
        let prior_basis = store.load_key_basis().unwrap_or(None);
        let current_basis = CacheKeyBasis::from_env(&env);
        Self {
            store,
            env,
            current_basis,
            prior_basis,
            basis_persisted: false,
            mutant_shards,
            loaded_shards: BTreeMap::new(),
        }
    }

    /// Constructs a read-only verdict cache session from a precomputed environment
    /// (carrying its `WorkspaceSourceSnapshot`) and pre-peeked shard snapshots so the
    /// pre-build warm fast path avoids re-hashing workspace sources or touching
    /// `key-basis.lock`.
    pub fn from_snapshot_parts(
        store: VerdictCacheStore,
        env: CacheKeyEnvironment,
        mutant_shards: BTreeMap<MutantId, CacheShardDescriptor>,
        loaded_shards: BTreeMap<String, ShardSnapshot>,
    ) -> Self {
        let current_basis = CacheKeyBasis::from_env(&env);
        Self {
            store,
            env,
            current_basis,
            prior_basis: None,
            basis_persisted: true,
            mutant_shards,
            loaded_shards,
        }
    }

    pub fn store(&self) -> &VerdictCacheStore {
        &self.store
    }

    pub fn environment(&self) -> &CacheKeyEnvironment {
        &self.env
    }

    pub fn shard_for_mutant(&self, descriptor: &MutantDescriptor) -> CacheShardDescriptor {
        if let Some(shard) = self.mutant_shards.get(&descriptor.mutant_id) {
            return shard.clone();
        }
        CacheShardDescriptor::new("workspace", "lib", "workspace")
    }

    /// Computes the deterministic shard descriptor and length-framed BLAKE3 cache key
    /// for `descriptor` against `reach_graph`.
    pub fn compute_key(
        &self,
        descriptor: &MutantDescriptor,
        reach_graph: &ReachGraph,
        discovered_tests: &BTreeMap<CanonicalTestKey, DiscoveredBaselineTest>,
    ) -> Result<(CacheShardDescriptor, CacheKey), ExecError> {
        let shard = self.shard_for_mutant(descriptor);
        let mutated_unit_source_blake3 = match self
            .env
            .source_snapshot
            .workspace_file_hash(descriptor.file.as_str())
        {
            Some(digest) => digest.clone(),
            None => {
                let mut h = FramedHasher::new("turtles:missing-unit-source:v1");
                h.update_str(descriptor.file.as_str());
                h.finalize_cache_key()
            }
        };

        let reaching_hash = hash_reaching_test_inputs(
            descriptor.mutant_id,
            reach_graph,
            discovered_tests,
            &self.env.member_dir_prefixes,
            &self.env.source_snapshot,
        );

        let key = compute_verdict_cache_key(
            &self.env,
            &descriptor.fingerprint,
            &descriptor.operator,
            &descriptor.replacement,
            &mutated_unit_source_blake3,
            &reaching_hash,
        );

        let _span = info_span!(
            "cache.key_compute",
            "otel.kind" = "internal",
            "os.type" = os_type_label(),
            mutant_id = u64::from(descriptor.mutant_id.get()),
            fingerprint = %descriptor.fingerprint,
            encoded_rustflags_blake3 = %self.env.encoded_rustflags_blake3,
            cache_key = %key,
        )
        .entered();

        Ok((shard, key))
    }

    fn classify_miss_reason(
        &self,
        stem: &str,
        fingerprint: Option<&Fingerprint>,
    ) -> CacheInvalidationReason {
        let shard_snap = self.loaded_shards.get(stem);
        if shard_snap.is_some_and(|snap| snap.corrupt_lines > 0) {
            return CacheInvalidationReason::CorruptShardFallback;
        }
        if let Some(prior) = &self.prior_basis
            && let Some(reason) = self.current_basis.classify_diff(prior)
        {
            return reason;
        }
        if let Some(snap) = shard_snap {
            if fingerprint
                .is_some_and(|fp| snap.entries.values().any(|entry| &entry.fingerprint == fp))
            {
                return CacheInvalidationReason::ReachingTestsChanged;
            }
            if !snap.entries.is_empty() {
                return CacheInvalidationReason::KeyChanged;
            }
        }
        CacheInvalidationReason::ColdMiss
    }

    /// Queries the shard for `cache_key`, loading the shard once per session under
    /// shared `.lock`, classifying the closed low-cardinality [`CacheInvalidationReason`],
    /// emitting it on both the `cache.lookup` span and a `tracing::debug!` event, and
    /// recording `turtles.cache.verdicts_total{result="hit"|"miss"}`.
    pub fn lookup_with_reason(
        &mut self,
        shard: &CacheShardDescriptor,
        cache_key: &CacheKey,
        fingerprint: Option<&Fingerprint>,
    ) -> Result<CacheLookupOutcome, ExecError> {
        let stem = shard.shard_stem();
        if !self.loaded_shards.contains_key(&stem) {
            let loaded = self.store.load_shard(shard)?;
            self.loaded_shards.insert(stem.clone(), loaded);
        }

        let found = self
            .loaded_shards
            .get(&stem)
            .and_then(|snap| snap.entries.get(cache_key))
            .cloned();

        let hit = found.is_some();
        let invalidation_reason = if hit {
            CacheInvalidationReason::None
        } else {
            self.classify_miss_reason(&stem, fingerprint)
        };
        let shard_rel = shard.shard_rel_path();
        let _span = info_span!(
            "cache.lookup",
            "otel.kind" = "internal",
            "os.type" = os_type_label(),
            path = %shard_rel,
            cache_key = %cache_key,
            cache_hit = hit,
            invalidation_reason = invalidation_reason.as_str(),
            schema_version = u64::from(CACHE_ENTRY_SCHEMA_VERSION),
        )
        .entered();
        debug!(
            path = %shard_rel,
            cache_key = %cache_key,
            cache_hit = hit,
            invalidation_reason = invalidation_reason.as_str(),
            "verdict cache lookup completed"
        );

        if let Some(m) = self.store.metrics() {
            m.record_lookup(hit);
        }

        Ok(CacheLookupOutcome {
            entry: found,
            invalidation_reason,
        })
    }

    /// Queries the shard for `cache_key`, loading the shard once per session under
    /// shared `.lock` and recording `turtles.cache.verdicts_total{result="hit"|"miss"}`.
    pub fn lookup(
        &mut self,
        shard: &CacheShardDescriptor,
        cache_key: &CacheKey,
    ) -> Result<Option<CacheEntry>, ExecError> {
        self.lookup_with_reason(shard, cache_key, None)
            .map(|outcome| outcome.entry)
    }

    /// Persists a deterministic verdict (`caught`, `missed`, `no_coverage`) into the
    /// shard under exclusive `.lock` and triggers atomic compaction when bloated.
    /// Non-cacheable verdicts (`timeout`, `declined`, `unviable`, `equivalent`) are
    /// silently ignored and never written.
    pub fn record_verdict(
        &mut self,
        shard: &CacheShardDescriptor,
        cache_key: &CacheKey,
        fingerprint: &Fingerprint,
        verdict: Verdict,
        duration_ms: u64,
        killing_test: Option<CanonicalTestKey>,
    ) -> Result<AppendResult, ExecError> {
        if !verdict.is_cacheable() {
            return Ok(AppendResult::skipped());
        }

        let entry = CacheEntry {
            schema_version: CACHE_ENTRY_SCHEMA_VERSION,
            cache_key: cache_key.clone(),
            fingerprint: fingerprint.clone(),
            verdict,
            duration_ms,
            recorded_at: current_utc_rfc3339(),
            killing_test,
        };

        let shard_rel = shard.shard_rel_path();
        let span = info_span!(
            "cache.append_verdict",
            "otel.kind" = "internal",
            "os.type" = os_type_label(),
            path = %shard_rel,
            cache_key = %cache_key,
            status = verdict_label(verdict),
            schema_version = u64::from(CACHE_ENTRY_SCHEMA_VERSION),
            cache_written = tracing::field::Empty,
            compacted = tracing::field::Empty,
        );
        let _entered = span.enter();

        let res = self.store.append_and_maybe_compact(shard, &entry)?;
        span.record("cache_written", res.written);
        span.record("compacted", res.compacted);

        if res.written {
            if !self.basis_persisted {
                self.store.persist_key_basis(&self.current_basis)?;
                self.basis_persisted = true;
            }
            let stem = shard.shard_stem();
            self.loaded_shards
                .entry(stem)
                .or_default()
                .entries
                .insert(cache_key.clone(), entry);
        }

        Ok(res)
    }
}

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
mod tests {
    use std::collections::{BTreeMap, BTreeSet};
    use std::fs;
    use std::path::PathBuf;

    use opentelemetry::metrics::MeterProvider as _;
    use opentelemetry_sdk::metrics::SdkMeterProvider;
    use turtles_model::{
        CacheKey, CanonicalTestKey, ExecutionMode, Fingerprint, MutantId, ReachGraph, Verdict,
        WorkspaceRelPath,
    };

    use super::VerdictCacheSession;
    use crate::baseline::DiscoveredBaselineTest;
    use crate::cache::keys::CacheKeyBasis;
    use crate::cache::store::write_and_persist_compacted;
    use crate::cache::tests::{TestManualReader, collect_counter_sum, sample_workspace};
    use crate::cache::{
        CACHE_FORMAT_VERSION, CacheInvalidationReason, CacheKeyEnvironment, CacheMetrics,
        CacheShardDescriptor, VerdictCacheStore, WorkspaceSourceSnapshot,
        compute_verdict_cache_key, empty_mirrored_sibling_assets_blake3, hash_effective_rustflags,
        hash_effective_rustflags_values, hash_mirrored_sibling_assets, hash_normalized_cargo_lock,
        hash_reaching_test_inputs, hash_workspace_and_sibling_sources,
    };
    use crate::cache_inputs::SourceCategoryDigests;
    use crate::execute::MutantDescriptor;

    #[test]
    fn session_lookup_record_and_reaching_test_invalidation_work_end_to_end() {
        let root = tempfile::tempdir().unwrap();
        let ws = sample_workspace(root.path());
        let reader = TestManualReader::new();
        let provider = SdkMeterProvider::builder()
            .with_reader(reader.clone())
            .build();
        let metrics = CacheMetrics::new(&provider.meter("turtles-exec"));
        let cache_rel = WorkspaceRelPath::try_from(".turtles/cache").unwrap();
        let out_rel = WorkspaceRelPath::try_from("target/turtles").unwrap();

        let mid1 = MutantId::try_from(1).unwrap();
        let mut shards = BTreeMap::new();
        shards.insert(mid1, CacheShardDescriptor::new("demo", "lib", "demo"));

        let mut session = VerdictCacheSession::open_for_workspace(
            &ws,
            None,
            &cache_rel,
            &out_rel,
            "rustc 1.89.0\nhost: x86_64-unknown-linux-gnu".to_owned(),
            "x86_64-unknown-linux-gnu".to_owned(),
            "test",
            vec!["default".to_owned()],
            hash_effective_rustflags_values("x86_64-unknown-linux-gnu", None, None, None, None),
            shards,
            Some(metrics),
        )
        .unwrap();

        let desc = MutantDescriptor {
            mutant_id: mid1,
            fingerprint: Fingerprint::try_from("a".repeat(64)).unwrap(),
            file: WorkspaceRelPath::try_from("src/lib.rs").unwrap(),
            line: 1,
            column: Some(1),
            end_line: Some(1),
            end_column: Some(5),
            operator: "+".to_owned(),
            replacement: "-".to_owned(),
            source_snippet: "a + b".to_owned(),
            enclosing_item_path: "add".to_owned(),
        };

        // Zero-reach vs reaching-test key must differ (adding a test invalidates no_coverage).
        let zero_graph = ReachGraph::from_active_and_hits(&[mid1], BTreeMap::new());
        let t1 = CanonicalTestKey::try_from("demo::tests::adds").unwrap();
        let mut hits = BTreeMap::new();
        hits.insert(t1.clone(), BTreeSet::from([mid1]));
        let reached_graph = ReachGraph::from_active_and_hits(&[mid1], hits);

        let mut discovered = BTreeMap::new();
        discovered.insert(
            t1.clone(),
            DiscoveredBaselineTest {
                key: t1.clone(),
                package_name: "demo".to_owned(),
                executable: PathBuf::from("demo-test"),
                member_dir: root.path().to_path_buf(),
                test_name: "tests::adds".to_owned(),
            },
        );

        let (shard, key_zero) = session
            .compute_key(&desc, &zero_graph, &discovered)
            .unwrap();
        let (_, key_reached) = session
            .compute_key(&desc, &reached_graph, &discovered)
            .unwrap();
        assert_ne!(key_zero, key_reached);

        assert!(session.lookup(&shard, &key_zero).unwrap().is_none());
        let rec = session
            .record_verdict(
                &shard,
                &key_zero,
                &desc.fingerprint,
                Verdict::NoCoverage,
                0,
                None,
            )
            .unwrap();
        assert!(rec.written);

        // Timeout must not be written.
        let skip = session
            .record_verdict(
                &shard,
                &key_reached,
                &desc.fingerprint,
                Verdict::Timeout,
                50,
                None,
            )
            .unwrap();
        assert!(!skip.written);

        let hit = session.lookup(&shard, &key_zero).unwrap().unwrap();
        assert_eq!(hit.verdict, Verdict::NoCoverage);
        assert_eq!(
            collect_counter_sum(&reader, "turtles.cache.verdicts_total"),
            2
        );

        // Direct hash_reaching_test_inputs stability check.
        let h1 = hash_reaching_test_inputs(
            mid1,
            &reached_graph,
            &discovered,
            &session.environment().member_dir_prefixes,
            &session.environment().source_snapshot,
        );
        let h2 = hash_reaching_test_inputs(
            mid1,
            &zero_graph,
            &discovered,
            &session.environment().member_dir_prefixes,
            &session.environment().source_snapshot,
        );
        assert_ne!(h1, h2);

        // Exercise store accessors, ambient rustflags helper, forced compaction, and persist error telemetry.
        assert_eq!(session.store().cache_dir_rel().as_str(), ".turtles/cache");
        assert!(session.store().v1_dir().is_dir());
        assert!(hash_effective_rustflags("x86_64-unknown-linux-gnu").is_ok());

        let no_compact = session.store().compact_shard(&shard, false).unwrap();
        assert!(!no_compact.compacted);
        let forced = session.store().compact_shard(&shard, true).unwrap();
        assert!(forced.compacted);
        assert!(!forced.persist_error);

        // Persisting onto a directory triggers compaction_persist_failed cleanly without crashing.
        let bad_dir = root.path().join("persist_target_dir");
        fs::create_dir(&bad_dir).unwrap();
        let persist_err =
            write_and_persist_compacted(session.store().v1_dir(), &bad_dir, &BTreeMap::new());
        assert!(matches!(persist_err, Err(("compaction_persist_failed", _))));
        if let Some(m) = session.store().metrics() {
            m.record_atomic_persist_error("cache_ndjson", "compaction_persist_failed");
        }
        assert_eq!(
            collect_counter_sum(&reader, "storage.atomic_persist.error_total"),
            1
        );

        // Scoped build_packages isolation and package-order invariance.
        let scoped_a = VerdictCacheSession::open_for_workspace(
            &ws,
            None,
            &cache_rel,
            &out_rel,
            "rustc 1.89.0\nhost: x86_64-unknown-linux-gnu".to_owned(),
            "x86_64-unknown-linux-gnu".to_owned(),
            "test",
            vec!["default".to_owned()],
            hash_effective_rustflags_values("x86_64-unknown-linux-gnu", None, None, None, None),
            BTreeMap::from([(mid1, CacheShardDescriptor::new("demo", "lib", "demo"))]),
            None,
        )
        .unwrap()
        .with_build_packages(vec![
            "beta".to_owned(),
            "alpha".to_owned(),
            "alpha".to_owned(),
        ]);
        assert_eq!(
            scoped_a.environment().build_packages,
            vec!["alpha".to_owned(), "beta".to_owned()]
        );
        let scoped_b = VerdictCacheSession::open_for_workspace(
            &ws,
            None,
            &cache_rel,
            &out_rel,
            "rustc 1.89.0\nhost: x86_64-unknown-linux-gnu".to_owned(),
            "x86_64-unknown-linux-gnu".to_owned(),
            "test",
            vec!["default".to_owned()],
            hash_effective_rustflags_values("x86_64-unknown-linux-gnu", None, None, None, None),
            BTreeMap::from([(mid1, CacheShardDescriptor::new("demo", "lib", "demo"))]),
            None,
        )
        .unwrap()
        .with_build_packages(vec!["alpha".to_owned(), "beta".to_owned()]);
        let scoped_only_alpha = VerdictCacheSession::open_for_workspace(
            &ws,
            None,
            &cache_rel,
            &out_rel,
            "rustc 1.89.0\nhost: x86_64-unknown-linux-gnu".to_owned(),
            "x86_64-unknown-linux-gnu".to_owned(),
            "test",
            vec!["default".to_owned()],
            hash_effective_rustflags_values("x86_64-unknown-linux-gnu", None, None, None, None),
            BTreeMap::from([(mid1, CacheShardDescriptor::new("demo", "lib", "demo"))]),
            None,
        )
        .unwrap()
        .with_build_packages(vec!["alpha".to_owned()]);

        let (_, k_scoped_a) = scoped_a
            .compute_key(&desc, &reached_graph, &discovered)
            .unwrap();
        let (_, k_scoped_b) = scoped_b
            .compute_key(&desc, &reached_graph, &discovered)
            .unwrap();
        let (_, k_alpha) = scoped_only_alpha
            .compute_key(&desc, &reached_graph, &discovered)
            .unwrap();
        assert_eq!(
            k_scoped_a, k_scoped_b,
            "package order and duplicates must not perturb cache keys"
        );
        assert_ne!(
            k_scoped_a, key_reached,
            "scoped cache key must differ from unscoped cache key"
        );
        assert_ne!(
            k_scoped_a, k_alpha,
            "distinct build_packages scopes must produce distinct cache keys"
        );
    }

    #[test]
    fn session_helpers_from_parts_and_miss_classification() {
        let dir = tempfile::tempdir().unwrap();
        let ws = sample_workspace(dir.path());
        let cache_rel = WorkspaceRelPath::try_from(".turtles/cache").unwrap();
        let out_rel = WorkspaceRelPath::try_from("target/turtles").unwrap();
        let store = VerdictCacheStore::open(dir.path(), &cache_rel, None).unwrap();
        let snap = hash_workspace_and_sibling_sources(&ws, &cache_rel, &out_rel, None).unwrap();
        let env = CacheKeyEnvironment {
            cache_format_version: CACHE_FORMAT_VERSION,
            turtles_version: "0.1.5".to_owned(),
            rustc_version_verbose: "rustc 1.89.0\nhost: x86_64-unknown-linux-gnu".to_owned(),
            target_triple: "x86_64-unknown-linux-gnu".to_owned(),
            cargo_profile: "test".to_owned(),
            sorted_cargo_features: vec!["b".to_owned(), "a".to_owned()],
            all_features: false,
            no_default_features: false,
            encoded_rustflags_blake3: hash_effective_rustflags_values(
                "x86_64-unknown-linux-gnu",
                None,
                None,
                None,
                None,
            ),
            cargo_lock_blake3: hash_normalized_cargo_lock(&ws, None).unwrap(),
            source_snapshot: snap,
            member_dir_prefixes: BTreeMap::from([("demo".to_owned(), String::new())]),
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
            execution_mode: ExecutionMode::SingleBuildSchemata,
            weak_mutation_enabled: true,
            test_targets: Vec::new(),
            test_lib: false,
            manifest_path: None,
            mirrored_sibling_assets_blake3: empty_mirrored_sibling_assets_blake3(),
        };
        let mut session = VerdictCacheSession::from_parts(store, env, BTreeMap::new());
        assert_eq!(session.store().cache_dir_rel(), &cache_rel);

        let missing_desc = MutantDescriptor {
            mutant_id: MutantId::try_from(77).unwrap(),
            fingerprint: Fingerprint::try_from("b".repeat(64)).unwrap(),
            file: WorkspaceRelPath::try_from("src/untracked.rs").unwrap(),
            line: 1,
            column: Some(1),
            end_line: Some(1),
            end_column: Some(2),
            operator: "+".to_owned(),
            replacement: "-".to_owned(),
            source_snippet: "a + b".to_owned(),
            enclosing_item_path: "untracked".to_owned(),
        };
        let graph = ReachGraph::from_active_and_hits(&[missing_desc.mutant_id], BTreeMap::new());
        let (shard, key) = session
            .compute_key(&missing_desc, &graph, &BTreeMap::new())
            .unwrap();
        assert_eq!(
            shard,
            CacheShardDescriptor::new("workspace", "lib", "workspace")
        );
        assert!(session.lookup(&shard, &key).unwrap().is_none());

        // Non-cacheable verdict skipped; two cacheable verdicts hit both !basis_persisted arms.
        assert!(
            !session
                .record_verdict(
                    &shard,
                    &key,
                    &missing_desc.fingerprint,
                    Verdict::Timeout,
                    5,
                    None
                )
                .unwrap()
                .written
        );
        assert!(
            session
                .record_verdict(
                    &shard,
                    &key,
                    &missing_desc.fingerprint,
                    Verdict::NoCoverage,
                    0,
                    None
                )
                .unwrap()
                .written
        );
        let key2 = CacheKey::try_from("c".repeat(64)).unwrap();
        assert!(
            session
                .record_verdict(
                    &shard,
                    &key2,
                    &missing_desc.fingerprint,
                    Verdict::Missed,
                    3,
                    None
                )
                .unwrap()
                .written
        );
        assert!(session.lookup(&shard, &key).unwrap().is_some());

        // Miss classification when shard has entries: matching fp -> ReachingTestsChanged, else -> KeyChanged.
        let miss_key = CacheKey::try_from("d".repeat(64)).unwrap();
        let r_reach = session
            .lookup_with_reason(&shard, &miss_key, Some(&missing_desc.fingerprint))
            .unwrap();
        assert_eq!(
            r_reach.invalidation_reason,
            CacheInvalidationReason::ReachingTestsChanged
        );
        let other_fp = Fingerprint::try_from("e".repeat(64)).unwrap();
        let r_key = session
            .lookup_with_reason(&shard, &miss_key, Some(&other_fp))
            .unwrap();
        assert_eq!(
            r_key.invalidation_reason,
            CacheInvalidationReason::KeyChanged
        );

        // Unloaded shard stem -> ColdMiss.
        assert_eq!(
            session.classify_miss_reason("unloaded-stem", None),
            CacheInvalidationReason::ColdMiss
        );
    }

    #[test]
    fn verdict_cache_key_and_basis_isolate_exclusions_and_test_filters() {
        let dir = tempfile::tempdir().unwrap();
        let ws = sample_workspace(dir.path());
        let cache_rel = WorkspaceRelPath::try_from(".turtles/cache").unwrap();
        let out_rel = WorkspaceRelPath::try_from("target/turtles").unwrap();
        let dummy = CacheKey::try_from("1".repeat(64)).unwrap();
        let fp = Fingerprint::try_from("2".repeat(64)).unwrap();

        let base_session = VerdictCacheSession::open_for_workspace(
            &ws,
            None,
            &cache_rel,
            &out_rel,
            "rustc 1.100.0\nhost: x86_64-unknown-linux-gnu".to_owned(),
            "x86_64-unknown-linux-gnu".to_owned(),
            "test",
            Vec::new(),
            dummy.clone(),
            BTreeMap::new(),
            None,
        )
        .unwrap();

        let base_env = base_session.environment().clone();
        let base_key = compute_verdict_cache_key(&base_env, &fp, "+", "-", &dummy, &dummy);
        let base_basis = CacheKeyBasis::from_env(&base_env);

        // Canonicalization: duplicates and different input order produce identical keys & basis.
        let filtered_a = VerdictCacheSession::open_for_workspace(
            &ws,
            None,
            &cache_rel,
            &out_rel,
            "rustc 1.100.0\nhost: x86_64-unknown-linux-gnu".to_owned(),
            "x86_64-unknown-linux-gnu".to_owned(),
            "test",
            Vec::new(),
            dummy.clone(),
            BTreeMap::new(),
            None,
        )
        .unwrap()
        .with_scope_filters(
            vec![
                "src/b.rs".to_owned(),
                "src/a.rs".to_owned(),
                "src/a.rs".to_owned(),
            ],
            vec!["re_b".to_owned(), "re_a".to_owned()],
            vec!["t_b".to_owned(), "t_a".to_owned()],
            vec!["x_b".to_owned(), "x_a".to_owned()],
        );
        assert_eq!(
            filtered_a.environment().exclude_files,
            vec!["src/a.rs".to_owned(), "src/b.rs".to_owned()]
        );
        assert_eq!(
            filtered_a.environment().exclude_re,
            vec!["re_a".to_owned(), "re_b".to_owned()]
        );
        assert_eq!(
            filtered_a.environment().test_filters,
            vec!["t_a".to_owned(), "t_b".to_owned()]
        );
        assert_eq!(
            filtered_a.environment().exclude_tests,
            vec!["x_a".to_owned(), "x_b".to_owned()]
        );

        let mut env_reordered = base_env.clone();
        env_reordered.exclude_files = vec!["src/a.rs".to_owned(), "src/b.rs".to_owned()];
        env_reordered.exclude_re = vec!["re_a".to_owned(), "re_b".to_owned()];
        env_reordered.test_filters = vec!["t_a".to_owned(), "t_b".to_owned()];
        env_reordered.exclude_tests = vec!["x_a".to_owned(), "x_b".to_owned()];
        assert_eq!(
            compute_verdict_cache_key(filtered_a.environment(), &fp, "+", "-", &dummy, &dummy),
            compute_verdict_cache_key(&env_reordered, &fp, "+", "-", &dummy, &dummy)
        );
        assert_eq!(
            CacheKeyBasis::from_env(filtered_a.environment()),
            CacheKeyBasis::from_env(&env_reordered)
        );

        // Each filter dimension individually alters both cache key and CacheKeyBasis::ScopeChanged.
        let mut with_ef = base_env.clone();
        with_ef.exclude_files = vec!["src/gen.rs".to_owned()];
        let mut with_er = base_env.clone();
        with_er.exclude_re = vec!["^demo::legacy_".to_owned()];
        let mut with_tf = base_env.clone();
        with_tf.test_filters = vec!["math::add".to_owned()];
        let mut with_et = base_env.clone();
        with_et.exclude_tests = vec!["slow_test".to_owned()];

        for (label, env) in [
            ("exclude_files", &with_ef),
            ("exclude_re", &with_er),
            ("test_filters", &with_tf),
            ("exclude_tests", &with_et),
        ] {
            let key = compute_verdict_cache_key(env, &fp, "+", "-", &dummy, &dummy);
            assert_ne!(key, base_key, "{label} must isolate verdict cache key");
            let basis = CacheKeyBasis::from_env(env);
            assert_eq!(
                basis.classify_diff(&base_basis),
                Some(CacheInvalidationReason::ScopeChanged),
                "{label} must classify as ScopeChanged"
            );
            // Round-trip key-basis.json v1 codec unchanged.
            let encoded = basis.to_json_bytes().unwrap();
            assert_eq!(CacheKeyBasis::from_json_bytes(&encoded).unwrap(), basis);
        }

        // Cross-field framing resists moving a value from test_filters to exclude_tests.
        let mut tf_same = base_env.clone();
        tf_same.test_filters = vec!["same".to_owned()];
        let mut et_same = base_env.clone();
        et_same.exclude_tests = vec!["same".to_owned()];
        assert_ne!(
            compute_verdict_cache_key(&tf_same, &fp, "+", "-", &dummy, &dummy),
            compute_verdict_cache_key(&et_same, &fp, "+", "-", &dummy, &dummy)
        );
    }

    #[test]
    fn verdict_cache_keys_normalize_features_and_isolate_all_and_no_default_modes() {
        let dummy = CacheKey::try_from("1".repeat(64)).unwrap();
        let fp = Fingerprint::try_from("2".repeat(64)).unwrap();
        let make_env = |features: Vec<&str>, all_features: bool, no_default_features: bool| {
            CacheKeyEnvironment {
                cache_format_version: CACHE_FORMAT_VERSION,
                turtles_version: "0.3.0".to_owned(),
                rustc_version_verbose: "rustc 1.100.1\nhost: x86_64-unknown-linux-gnu".to_owned(),
                target_triple: "x86_64-unknown-linux-gnu".to_owned(),
                cargo_profile: "test".to_owned(),
                sorted_cargo_features: features.into_iter().map(str::to_owned).collect(),
                all_features,
                no_default_features,
                encoded_rustflags_blake3: dummy.clone(),
                cargo_lock_blake3: dummy.clone(),
                source_snapshot: WorkspaceSourceSnapshot {
                    combined_sources_blake3: dummy.clone(),
                    workspace_file_hashes: BTreeMap::new(),
                    sibling_file_hashes: BTreeMap::new(),
                    category_digests: SourceCategoryDigests::default(),
                },
                member_dir_prefixes: BTreeMap::new(),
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
                execution_mode: ExecutionMode::SingleBuildSchemata,
                weak_mutation_enabled: true,
                test_targets: Vec::new(),
                test_lib: false,
                manifest_path: None,
                mirrored_sibling_assets_blake3: empty_mirrored_sibling_assets_blake3(),
            }
        };

        let env_ab = make_env(vec!["a", "b"], false, false);
        let env_baa = make_env(vec!["b", "a", "a"], false, false);
        assert_eq!(
            compute_verdict_cache_key(&env_ab, &fp, "+", "-", &dummy, &dummy),
            compute_verdict_cache_key(&env_baa, &fp, "+", "-", &dummy, &dummy)
        );
        assert_eq!(
            CacheKeyBasis::from_env(&env_ab),
            CacheKeyBasis::from_env(&env_baa)
        );

        let modes = [
            make_env(vec![], false, false),
            make_env(vec![], false, true),
            make_env(vec![], true, false),
            make_env(vec![], true, true),
            make_env(vec!["a"], false, false),
            make_env(vec!["a"], false, true),
            make_env(vec!["a", "b"], false, false),
        ];
        let keys: BTreeSet<CacheKey> = modes
            .iter()
            .map(|e| compute_verdict_cache_key(e, &fp, "+", "-", &dummy, &dummy))
            .collect();
        assert_eq!(keys.len(), modes.len());

        // Switching feature mode classifies miss as BuildConfigChanged.
        let dir = tempfile::tempdir().unwrap();
        let ws = sample_workspace(dir.path());
        let cache_rel = WorkspaceRelPath::try_from(".turtles/cache").unwrap();
        let out_rel = WorkspaceRelPath::try_from("target/turtles").unwrap();
        let mut shards = BTreeMap::new();
        shards.insert(
            MutantId::try_from(1).unwrap(),
            CacheShardDescriptor::new("demo", "lib", "demo"),
        );

        let mut s1 = VerdictCacheSession::open_for_workspace(
            &ws,
            None,
            &cache_rel,
            &out_rel,
            "rustc 1.100.1\nhost: x86_64-unknown-linux-gnu".to_owned(),
            "x86_64-unknown-linux-gnu".to_owned(),
            "test",
            vec!["b".to_owned(), "a".to_owned(), "a".to_owned()],
            dummy.clone(),
            shards.clone(),
            None,
        )
        .unwrap()
        .with_cargo_feature_modes(false, false);
        assert_eq!(s1.environment().sorted_cargo_features, vec!["a", "b"]);

        let desc = MutantDescriptor {
            mutant_id: MutantId::try_from(1).unwrap(),
            fingerprint: fp.clone(),
            file: WorkspaceRelPath::try_from("src/lib.rs").unwrap(),
            line: 1,
            column: Some(1),
            end_line: Some(1),
            end_column: Some(2),
            operator: "+".to_owned(),
            replacement: "-".to_owned(),
            source_snippet: "a + b".to_owned(),
            enclosing_item_path: "add".to_owned(),
        };
        let graph = ReachGraph::from_active_and_hits(&[desc.mutant_id], BTreeMap::new());
        let (shard1, key1) = s1.compute_key(&desc, &graph, &BTreeMap::new()).unwrap();
        let _ = s1
            .record_verdict(&shard1, &key1, &fp, Verdict::NoCoverage, 1, None)
            .unwrap();

        let mut s2 = VerdictCacheSession::open_for_workspace(
            &ws,
            None,
            &cache_rel,
            &out_rel,
            "rustc 1.100.1\nhost: x86_64-unknown-linux-gnu".to_owned(),
            "x86_64-unknown-linux-gnu".to_owned(),
            "test",
            vec!["a".to_owned(), "b".to_owned()],
            dummy,
            shards,
            None,
        )
        .unwrap()
        .with_cargo_feature_modes(false, true);
        let (shard2, key2) = s2.compute_key(&desc, &graph, &BTreeMap::new()).unwrap();
        let lookup = s2.lookup_with_reason(&shard2, &key2, Some(&fp)).unwrap();
        assert!(lookup.entry.is_none());
        assert_eq!(
            lookup.invalidation_reason,
            CacheInvalidationReason::BuildConfigChanged
        );
        assert_eq!(lookup.invalidation_reason.as_str(), "build_config_changed");
    }

    #[test]
    fn verdict_cache_key_and_basis_encode_test_scope_branch_free() {
        let dummy = CacheKey::try_from("1".repeat(64)).unwrap();
        let fp = Fingerprint::try_from("2".repeat(64)).unwrap();
        let dir = tempfile::tempdir().unwrap();
        let ws = sample_workspace(dir.path());
        let cache_rel = WorkspaceRelPath::try_from(".turtles/cache").unwrap();
        let out_rel = WorkspaceRelPath::try_from("target/turtles").unwrap();
        let shards = BTreeMap::from([(
            MutantId::try_from(1).unwrap(),
            CacheShardDescriptor::new("demo", "lib", "demo"),
        )]);

        let open_session = || {
            VerdictCacheSession::open_for_workspace(
                &ws,
                None,
                &cache_rel,
                &out_rel,
                "rustc 1.100.1\nhost: x86_64-unknown-linux-gnu".to_owned(),
                "x86_64-unknown-linux-gnu".to_owned(),
                "test",
                Vec::new(),
                dummy.clone(),
                shards.clone(),
                None,
            )
            .unwrap()
        };

        // Reordered / duplicate test_packages produce identical cache key and basis.
        let s_ab = open_session().with_test_scope(vec!["a".to_owned(), "b".to_owned()], false);
        let s_baa = open_session()
            .with_test_scope(vec!["b".to_owned(), "a".to_owned(), "a".to_owned()], false);
        assert_eq!(s_ab.environment().test_packages, vec!["a", "b"]);
        assert_eq!(s_baa.environment().test_packages, vec!["a", "b"]);
        assert_eq!(
            compute_verdict_cache_key(s_ab.environment(), &fp, "+", "-", &dummy, &dummy),
            compute_verdict_cache_key(s_baa.environment(), &fp, "+", "-", &dummy, &dummy),
        );
        assert_eq!(
            CacheKeyBasis::from_env(s_ab.environment()),
            CacheKeyBasis::from_env(s_baa.environment()),
        );

        // Distinct test scopes isolate verdict keys cleanly.
        let s_default = open_session();
        let s_ws = open_session().with_test_scope(vec![], true);
        let s_only_a = open_session().with_test_scope(vec!["a".to_owned()], false);
        let unique_keys: BTreeSet<CacheKey> = [&s_default, &s_ws, &s_only_a, &s_ab]
            .into_iter()
            .map(|s| compute_verdict_cache_key(s.environment(), &fp, "+", "-", &dummy, &dummy))
            .collect();
        assert_eq!(unique_keys.len(), 4);

        // Changing test scope across sessions classifies miss deterministically as ScopeChanged.
        let desc = MutantDescriptor {
            mutant_id: MutantId::try_from(1).unwrap(),
            fingerprint: fp.clone(),
            file: WorkspaceRelPath::try_from("src/lib.rs").unwrap(),
            line: 1,
            column: Some(1),
            end_line: Some(1),
            end_column: Some(2),
            operator: "+".to_owned(),
            replacement: "-".to_owned(),
            source_snippet: "a + b".to_owned(),
            enclosing_item_path: "add".to_owned(),
        };
        let graph = ReachGraph::from_active_and_hits(&[desc.mutant_id], BTreeMap::new());
        let mut s1 = open_session().with_test_scope(vec!["consumer".to_owned()], false);
        let (shard1, key1) = s1.compute_key(&desc, &graph, &BTreeMap::new()).unwrap();
        let _ = s1
            .record_verdict(&shard1, &key1, &fp, Verdict::NoCoverage, 1, None)
            .unwrap();

        let mut s2 = open_session().with_test_scope(vec![], true);
        let (shard2, key2) = s2.compute_key(&desc, &graph, &BTreeMap::new()).unwrap();
        let lookup = s2.lookup_with_reason(&shard2, &key2, Some(&fp)).unwrap();
        assert!(lookup.entry.is_none());
        assert_eq!(
            lookup.invalidation_reason,
            CacheInvalidationReason::ScopeChanged
        );
        assert_eq!(lookup.invalidation_reason.as_str(), "scope_changed");
    }

    #[test]
    fn operator_family_session_filters_isolate_keys_and_emit_scope_changed() {
        use turtles_model::OperatorFamily;

        let dummy = CacheKey::try_from("1".repeat(64)).unwrap();
        let fp = Fingerprint::try_from("2".repeat(64)).unwrap();
        let dir = tempfile::tempdir().unwrap();
        let ws = sample_workspace(dir.path());
        let cache_rel = WorkspaceRelPath::try_from(".turtles/cache").unwrap();
        let out_rel = WorkspaceRelPath::try_from("target/turtles").unwrap();
        let shards = BTreeMap::from([(
            MutantId::try_from(1).unwrap(),
            CacheShardDescriptor::new("demo", "lib", "demo"),
        )]);

        let open_session = || {
            VerdictCacheSession::open_for_workspace(
                &ws,
                None,
                &cache_rel,
                &out_rel,
                "rustc 1.100.1\nhost: x86_64-unknown-linux-gnu".to_owned(),
                "x86_64-unknown-linux-gnu".to_owned(),
                "test",
                Vec::new(),
                dummy.clone(),
                shards.clone(),
                None,
            )
            .unwrap()
        };

        let s_ab = open_session().with_operator_filters(
            vec![
                OperatorFamily::Logical,
                OperatorFamily::Arithmetic,
                OperatorFamily::Arithmetic,
            ],
            vec![],
        );
        assert_eq!(
            s_ab.environment().operators,
            vec![OperatorFamily::Arithmetic, OperatorFamily::Logical]
        );
        assert!(s_ab.environment().exclude_operators.is_empty());

        let desc = MutantDescriptor {
            mutant_id: MutantId::try_from(1).unwrap(),
            fingerprint: fp.clone(),
            file: WorkspaceRelPath::try_from("src/lib.rs").unwrap(),
            line: 1,
            column: Some(1),
            end_line: Some(1),
            end_column: Some(2),
            operator: "+".to_owned(),
            replacement: "-".to_owned(),
            source_snippet: "a + b".to_owned(),
            enclosing_item_path: "add".to_owned(),
        };
        let graph = ReachGraph::from_active_and_hits(&[desc.mutant_id], BTreeMap::new());
        let mut s1 = open_session().with_operator_filters(vec![OperatorFamily::Arithmetic], vec![]);
        let (shard1, key1) = s1.compute_key(&desc, &graph, &BTreeMap::new()).unwrap();
        let _ = s1
            .record_verdict(&shard1, &key1, &fp, Verdict::NoCoverage, 1, None)
            .unwrap();

        let mut s2 = open_session().with_operator_filters(vec![], vec![OperatorFamily::Logical]);
        let (shard2, key2) = s2.compute_key(&desc, &graph, &BTreeMap::new()).unwrap();
        assert_ne!(key1, key2);
        let lookup = s2.lookup_with_reason(&shard2, &key2, Some(&fp)).unwrap();
        assert!(lookup.entry.is_none());
        assert_eq!(
            lookup.invalidation_reason,
            CacheInvalidationReason::ScopeChanged
        );
    }

    #[test]
    fn v5_cache_key_session_builders_set_defaults_and_isolate_keys() {
        let dummy = CacheKey::try_from("1".repeat(64)).unwrap();
        let fp = Fingerprint::try_from("2".repeat(64)).unwrap();
        let dir = tempfile::tempdir().unwrap();
        let ws = sample_workspace(dir.path());
        let cache_rel = WorkspaceRelPath::try_from(".turtles/cache").unwrap();
        let out_rel = WorkspaceRelPath::try_from("target/turtles").unwrap();
        let shards = BTreeMap::from([(
            MutantId::try_from(1).unwrap(),
            CacheShardDescriptor::new("demo", "lib", "demo"),
        )]);

        let open = || {
            VerdictCacheSession::open_for_workspace(
                &ws,
                None,
                &cache_rel,
                &out_rel,
                "rustc 1.100.1\nhost: x86_64-unknown-linux-gnu".to_owned(),
                "x86_64-unknown-linux-gnu".to_owned(),
                "test",
                Vec::new(),
                dummy.clone(),
                shards.clone(),
                None,
            )
            .unwrap()
        };

        let base = open();
        assert_eq!(
            base.environment().execution_mode,
            ExecutionMode::SingleBuildSchemata
        );
        assert!(base.environment().weak_mutation_enabled);
        assert!(base.environment().test_targets.is_empty());
        assert!(base.environment().manifest_path.is_none());
        assert_eq!(
            base.environment().mirrored_sibling_assets_blake3,
            empty_mirrored_sibling_assets_blake3()
        );

        let asset_digest =
            hash_mirrored_sibling_assets(&[("../shared/data.txt".to_owned(), b"1".to_vec())]);
        let custom = open()
            .with_execution_mode(ExecutionMode::TwoStageHybrid)
            .with_weak_mutation_enabled(false)
            .with_test_targets(vec![
                "z_test".to_owned(),
                "a_test".to_owned(),
                "a_test".to_owned(),
            ])
            .with_manifest_path(Some(WorkspaceRelPath::try_from("sub/Cargo.toml").unwrap()))
            .with_mirrored_sibling_assets_blake3(asset_digest.clone());
        assert_eq!(
            custom.environment().execution_mode,
            ExecutionMode::TwoStageHybrid
        );
        assert!(!custom.environment().weak_mutation_enabled);
        assert_eq!(custom.environment().test_targets, vec!["a_test", "z_test"]);
        assert_eq!(
            custom
                .environment()
                .manifest_path
                .as_ref()
                .map(WorkspaceRelPath::as_str),
            Some("sub/Cargo.toml")
        );
        assert_eq!(
            custom.environment().mirrored_sibling_assets_blake3,
            asset_digest
        );
        assert_ne!(
            compute_verdict_cache_key(base.environment(), &fp, "+", "-", &dummy, &dummy),
            compute_verdict_cache_key(custom.environment(), &fp, "+", "-", &dummy, &dummy),
        );
    }

    #[test]
    fn include_re_isolates_verdict_cache_keys_and_reports_scope_changed() {
        let dir = tempfile::tempdir().unwrap();
        let ws = sample_workspace(dir.path());
        let cache_rel = WorkspaceRelPath::try_from(".turtles/cache").unwrap();
        let out_rel = WorkspaceRelPath::try_from("target/turtles").unwrap();
        let open = || {
            VerdictCacheSession::open_for_workspace(
                &ws,
                None,
                &cache_rel,
                &out_rel,
                "rustc 1.89.0\nhost: x86_64-unknown-linux-gnu".to_owned(),
                "x86_64-unknown-linux-gnu".to_owned(),
                "test",
                vec![],
                hash_effective_rustflags_values("x86_64-unknown-linux-gnu", None, None, None, None),
                BTreeMap::new(),
                None,
            )
            .unwrap()
        };
        let fp = Fingerprint::try_from("f".repeat(64)).unwrap();
        let dummy = CacheKey::try_from("0".repeat(64)).unwrap();

        let base = open();
        let inc_a = open().with_include_re(vec![
            "z_fn".to_owned(),
            "a_fn".to_owned(),
            "a_fn".to_owned(),
        ]);
        let inc_b = open().with_include_re(vec!["a_fn".to_owned(), "z_fn".to_owned()]);
        let inc_c = open().with_include_re(vec!["other_fn".to_owned()]);

        assert_eq!(inc_a.environment().include_re, vec!["a_fn", "z_fn"]);
        let k_base = compute_verdict_cache_key(base.environment(), &fp, "+", "-", &dummy, &dummy);
        let k_a = compute_verdict_cache_key(inc_a.environment(), &fp, "+", "-", &dummy, &dummy);
        let k_b = compute_verdict_cache_key(inc_b.environment(), &fp, "+", "-", &dummy, &dummy);
        let k_c = compute_verdict_cache_key(inc_c.environment(), &fp, "+", "-", &dummy, &dummy);
        assert_eq!(k_a, k_b);
        assert_ne!(k_base, k_a);
        assert_ne!(k_a, k_c);

        let basis_base = CacheKeyBasis::from_env(base.environment());
        let basis_a = CacheKeyBasis::from_env(inc_a.environment());
        assert_eq!(
            basis_a.classify_diff(&basis_base),
            Some(CacheInvalidationReason::ScopeChanged)
        );
    }

    #[test]
    fn v5_parallel_snapshot_session_reuses_snapshot_or_hashes_once() {
        let dir = tempfile::tempdir().unwrap();
        let ws = sample_workspace(dir.path());
        let cache_rel = WorkspaceRelPath::try_from(".turtles/cache").unwrap();
        let out_rel = WorkspaceRelPath::try_from("target/turtles").unwrap();
        let rf =
            hash_effective_rustflags_values("x86_64-unknown-linux-gnu", None, None, None, None);

        let fresh = VerdictCacheSession::open_for_workspace_with_snapshot(
            &ws,
            None,
            &cache_rel,
            &out_rel,
            "rustc 1.89.0\nhost: x86_64-unknown-linux-gnu".to_owned(),
            "x86_64-unknown-linux-gnu".to_owned(),
            "test",
            vec![],
            rf.clone(),
            BTreeMap::new(),
            None,
            None,
            4,
        )
        .unwrap();

        let precomputed = super::super::keys::hash_workspace_and_sibling_sources_parallel(
            &ws, &cache_rel, &out_rel, 2, None,
        )
        .unwrap();
        let reused = VerdictCacheSession::open_for_workspace_with_snapshot(
            &ws,
            None,
            &cache_rel,
            &out_rel,
            "rustc 1.89.0\nhost: x86_64-unknown-linux-gnu".to_owned(),
            "x86_64-unknown-linux-gnu".to_owned(),
            "test",
            vec![],
            rf.clone(),
            BTreeMap::new(),
            None,
            Some(precomputed.clone()),
            1,
        )
        .unwrap();

        assert_eq!(
            fresh.environment().source_snapshot,
            reused.environment().source_snapshot
        );
        let fp = Fingerprint::try_from("a".repeat(64)).unwrap();
        let dummy = CacheKey::try_from("0".repeat(64)).unwrap();
        assert_eq!(
            compute_verdict_cache_key(fresh.environment(), &fp, "+", "-", &dummy, &dummy),
            compute_verdict_cache_key(reused.environment(), &fp, "+", "-", &dummy, &dummy),
        );

        // Even with a precomputed snapshot, store confinement still rejects symlinked cache_dir.
        #[cfg(unix)]
        {
            use std::os::unix::fs::symlink;
            let outside = tempfile::tempdir().unwrap();
            let sym_cache = WorkspaceRelPath::try_from(".turtles/sym_cache").unwrap();
            std::fs::create_dir_all(dir.path().join(".turtles")).unwrap();
            symlink(outside.path(), dir.path().join(".turtles/sym_cache")).unwrap();
            assert!(
                VerdictCacheSession::open_for_workspace_with_snapshot(
                    &ws,
                    None,
                    &sym_cache,
                    &out_rel,
                    "rustc 1.89.0\nhost: x86_64-unknown-linux-gnu".to_owned(),
                    "x86_64-unknown-linux-gnu".to_owned(),
                    "test",
                    vec![],
                    rf,
                    BTreeMap::new(),
                    None,
                    Some(precomputed),
                    1,
                )
                .is_err()
            );
        }
    }
}
