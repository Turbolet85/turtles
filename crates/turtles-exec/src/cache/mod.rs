//! Sharded, length-framed BLAKE3 persistent verdict cache with persistent `.lock`
//! synchronization (`std::fs::File::lock` / `lock_shared`), fail-closed
//! `CacheCorruptError` recovery, Windows-safe atomic `NamedTempFile::persist()`
//! compaction, and opt-in `chaos-failpoints` write fault injection.

mod keys;
mod metrics;
mod session;
mod store;

use std::collections::BTreeMap;

use turtles_model::{
    CacheEntry, CacheKey, DEFAULT_MAX_DIAGNOSTIC_BYTES, FramedHasher, Verdict, WorkspaceRelPath,
    sanitize_diagnostic_fragment,
};

use crate::cache_inputs::SourceCategoryDigests;
use crate::workspace::{TargetKind, TargetWorkspace};

pub(crate) use keys::hash_reaching_test_inputs_from_packages;
pub use keys::{
    CacheKeyEnvironment, cargo_target_rustflags_env_name, compute_verdict_cache_key,
    empty_mirrored_sibling_assets_blake3, hash_effective_rustflags,
    hash_effective_rustflags_values, hash_mirrored_sibling_assets, hash_normalized_cargo_lock,
    hash_normalized_cargo_lock_str, hash_reaching_test_inputs, hash_workspace_and_sibling_sources,
    hash_workspace_and_sibling_sources_parallel, parse_rustc_host_triple,
    query_rustc_version_verbose,
};
pub use metrics::CacheMetrics;
pub use session::VerdictCacheSession;
pub(crate) use store::write_and_persist_bytes;
pub use store::{AppendResult, CompactionResult, ShardSnapshot, VerdictCacheStore};

/// On-disk verdict cache format version.
pub const CACHE_FORMAT_VERSION: u32 = 2;
/// Subdirectory beneath `<cache_dir>` hosting v1 shard files and `.lock` sidecars.
pub const CACHE_V1_SUBDIR: &str = "v1";
/// Minimum total NDJSON lines in a shard before automatic compaction may trigger.
pub const COMPACTION_MIN_LINES: usize = 1024;
/// Compaction triggers when `total_lines > COMPACTION_BLOAT_FACTOR * live_keys`
/// and `total_lines >= COMPACTION_MIN_LINES`.
pub const COMPACTION_BLOAT_FACTOR: usize = 2;
/// Cargo build-level rustflags environment variable included in conservative cache keys.
pub const CARGO_BUILD_RUSTFLAGS_ENV: &str = "CARGO_BUILD_RUSTFLAGS";

pub(super) fn clean_diag(raw: &str) -> String {
    sanitize_diagnostic_fragment(raw, DEFAULT_MAX_DIAGNOSTIC_BYTES)
}

pub(super) const fn verdict_label(verdict: Verdict) -> &'static str {
    match verdict {
        Verdict::Caught => "caught",
        Verdict::Missed => "missed",
        Verdict::NoCoverage => "no_coverage",
        Verdict::Timeout => "timeout",
        Verdict::Unviable => "unviable",
        Verdict::Equivalent => "equivalent",
        Verdict::Declined => "declined",
    }
}

/// Identifies a deterministic verdict cache shard and its persistent `.lock` sidecar
/// beneath `<cache_dir>/v1/`.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct CacheShardDescriptor {
    pub package: String,
    pub target_kind: String,
    pub target_name: String,
}

impl CacheShardDescriptor {
    pub fn new(
        package: impl Into<String>,
        target_kind: impl Into<String>,
        target_name: impl Into<String>,
    ) -> Self {
        Self {
            package: package.into(),
            target_kind: target_kind.into(),
            target_name: target_name.into(),
        }
    }

    pub fn shard_stem(&self) -> String {
        let mut sanitized = String::with_capacity(self.package.len());
        for ch in self.package.chars() {
            if ch.is_ascii_alphanumeric() || ch == '-' || ch == '_' {
                sanitized.push(ch);
            } else {
                sanitized.push('_');
            }
        }
        if sanitized.is_empty() || sanitized.bytes().all(|b| b == b'_') {
            sanitized = "pkg".to_owned();
        }
        let mut hasher = FramedHasher::new("turtles:cache-shard-target:v1");
        hasher
            .update_str(&self.target_kind)
            .update_str(&self.target_name);
        let hex = hasher.finalize_hex();
        format!("{sanitized}-{}", &hex[..16])
    }

    pub fn shard_rel_path(&self) -> WorkspaceRelPath {
        WorkspaceRelPath::try_from(format!("{CACHE_V1_SUBDIR}/{}.ndjson", self.shard_stem()))
            .expect("sanitized cache shard filename is always a valid WorkspaceRelPath")
    }

    pub fn lock_rel_path(&self) -> WorkspaceRelPath {
        WorkspaceRelPath::try_from(format!("{CACHE_V1_SUBDIR}/{}.lock", self.shard_stem()))
            .expect("sanitized cache lock filename is always a valid WorkspaceRelPath")
    }
}

/// Maps a rewritten workspace source file and owning package to its deterministic
/// [`CacheShardDescriptor`].
pub fn shard_for_workspace_file(
    workspace: &TargetWorkspace,
    package: &str,
    file: &WorkspaceRelPath,
) -> CacheShardDescriptor {
    if let Some(member) = workspace.members.iter().find(|m| m.name == package) {
        if let Some(target) = member.targets.iter().find(|t| t.rel_path == *file) {
            return CacheShardDescriptor::new(
                &member.name,
                target_kind_label(target.kind),
                &target.name,
            );
        }
        let mut best: Option<(usize, u8, &crate::MutationTarget)> = None;
        for target in &member.targets {
            let prefix_len = match target.rel_path.parent() {
                Some(parent) => {
                    let prefix = format!("{}/", parent.as_str());
                    if file.as_str().starts_with(&prefix) {
                        prefix.len()
                    } else {
                        continue;
                    }
                }
                None => 0,
            };
            let kind_rank = match target.kind {
                TargetKind::Lib => 1,
                TargetKind::Bin => 0,
            };
            let better = match best {
                None => true,
                Some((best_len, best_rank, _)) => {
                    prefix_len > best_len || (prefix_len == best_len && kind_rank > best_rank)
                }
            };
            if better {
                best = Some((prefix_len, kind_rank, target));
            }
        }
        if let Some((_, _, target)) = best {
            return CacheShardDescriptor::new(
                &member.name,
                target_kind_label(target.kind),
                &target.name,
            );
        }
    }

    CacheShardDescriptor::new(package, "lib", package)
}

const fn target_kind_label(kind: TargetKind) -> &'static str {
    match kind {
        TargetKind::Lib => "lib",
        TargetKind::Bin => "bin",
    }
}

/// Precomputed source hashes across the target workspace and every transitive
/// `../sibling` local path dependency, captured once per [`VerdictCacheSession`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WorkspaceSourceSnapshot {
    pub combined_sources_blake3: CacheKey,
    pub workspace_file_hashes: BTreeMap<String, CacheKey>,
    pub sibling_file_hashes: BTreeMap<String, CacheKey>,
    pub category_digests: SourceCategoryDigests,
}

impl WorkspaceSourceSnapshot {
    pub fn workspace_file_hash(&self, rel_posix: &str) -> Option<&CacheKey> {
        self.workspace_file_hashes.get(rel_posix)
    }
}

/// Closed, low-cardinality auditable verdict cache invalidation reason emitted on
/// `cache.lookup` spans and debug events.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum CacheInvalidationReason {
    None,
    ColdMiss,
    VersionChanged,
    ToolchainChanged,
    CargoConfigChanged,
    RustflagsChanged,
    BuildConfigChanged,
    ScopeChanged,
    LockfileChanged,
    ManifestChanged,
    BuildScriptChanged,
    PathDependencyChanged,
    AssetChanged,
    SourceChanged,
    ReachingTestsChanged,
    CorruptShardFallback,
    KeyChanged,
}

impl CacheInvalidationReason {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::None => "none",
            Self::ColdMiss => "cold_miss",
            Self::VersionChanged => "version_changed",
            Self::ToolchainChanged => "toolchain_changed",
            Self::CargoConfigChanged => "cargo_config_changed",
            Self::RustflagsChanged => "rustflags_changed",
            Self::BuildConfigChanged => "build_config_changed",
            Self::ScopeChanged => "scope_changed",
            Self::LockfileChanged => "lockfile_changed",
            Self::ManifestChanged => "manifest_changed",
            Self::BuildScriptChanged => "build_script_changed",
            Self::PathDependencyChanged => "path_dependency_changed",
            Self::AssetChanged => "asset_changed",
            Self::SourceChanged => "source_changed",
            Self::ReachingTestsChanged => "reaching_tests_changed",
            Self::CorruptShardFallback => "corrupt_shard_fallback",
            Self::KeyChanged => "key_changed",
        }
    }
}

/// Outcome of a single verdict cache lookup carrying the optional cached entry
/// and the closed low-cardinality [`CacheInvalidationReason`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CacheLookupOutcome {
    pub entry: Option<CacheEntry>,
    pub invalidation_reason: CacheInvalidationReason,
}

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
pub(super) mod tests {
    use std::collections::BTreeSet;
    use std::fs;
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
        CACHE_ENTRY_SCHEMA_VERSION, CacheEntry, CacheKey, CanonicalTestKey, Fingerprint,
        Rfc3339Utc, Verdict, WorkspaceRelPath,
    };

    use super::{CacheMetrics, CacheShardDescriptor, shard_for_workspace_file, verdict_label};
    use crate::workspace::{
        ExcludedTargets, MutationTarget, TargetKind, TargetWorkspace, WorkspaceMember,
    };

    #[derive(Debug, Clone)]
    pub(super) struct TestManualReader(Arc<ManualReader>);

    impl TestManualReader {
        pub(super) fn new() -> Self {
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

    pub(super) fn collect_counter_sum(reader: &TestManualReader, metric_name: &str) -> u64 {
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

    pub(super) fn make_metrics_pair() -> (TestManualReader, SdkMeterProvider, CacheMetrics) {
        let reader = TestManualReader::new();
        let provider = SdkMeterProvider::builder()
            .with_reader(reader.clone())
            .build();
        let metrics = CacheMetrics::new(&provider.meter("turtles-exec"));
        (reader, provider, metrics)
    }

    pub(super) fn sample_workspace(root: &std::path::Path) -> TargetWorkspace {
        fs::create_dir_all(root.join("src/bin")).unwrap();
        fs::write(
            root.join("Cargo.toml"),
            "[package]\nname = \"demo\"\nversion = \"0.1.0\"\nedition = \"2024\"\n",
        )
        .unwrap();
        fs::write(
            root.join("src/lib.rs"),
            "pub fn add(a: i32, b: i32) -> i32 { a + b }\n",
        )
        .unwrap();
        fs::write(root.join("src/bin/tool.rs"), "fn main() {}\n").unwrap();
        fs::write(
            root.join("Cargo.lock"),
            "version = 4\n\n[[package]]\nname = \"demo\"\nversion = \"0.1.0\"\n",
        )
        .unwrap();

        TargetWorkspace {
            root: root.to_path_buf(),
            enclosing_ceiling: None,
            has_lockfile: true,
            members: vec![WorkspaceMember {
                name: "demo".to_owned(),
                version: "0.1.0".to_owned(),
                manifest_rel: WorkspaceRelPath::try_from("Cargo.toml").unwrap(),
                targets: vec![
                    MutationTarget {
                        name: "demo".to_owned(),
                        kind: TargetKind::Lib,
                        rel_path: WorkspaceRelPath::try_from("src/lib.rs").unwrap(),
                    },
                    MutationTarget {
                        name: "tool".to_owned(),
                        kind: TargetKind::Bin,
                        rel_path: WorkspaceRelPath::try_from("src/bin/tool.rs").unwrap(),
                    },
                ],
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

    pub(super) fn sample_entry(key_char: char, verdict: Verdict) -> CacheEntry {
        CacheEntry {
            schema_version: CACHE_ENTRY_SCHEMA_VERSION,
            cache_key: CacheKey::try_from(key_char.to_string().repeat(64)).unwrap(),
            fingerprint: Fingerprint::try_from("f".repeat(64)).unwrap(),
            verdict,
            duration_ms: 12,
            recorded_at: Rfc3339Utc::try_from("2026-12-04T00:00:00Z").unwrap(),
            killing_test: (verdict == Verdict::Caught)
                .then(|| CanonicalTestKey::try_from("demo::tests::catches").unwrap()),
        }
    }

    #[test]
    fn shard_descriptor_sanitizes_package_and_maps_workspace_targets() {
        let dir = tempfile::tempdir().unwrap();
        let ws = sample_workspace(dir.path());

        let lib_file = WorkspaceRelPath::try_from("src/lib.rs").unwrap();
        let lib_shard = shard_for_workspace_file(&ws, "demo", &lib_file);
        assert_eq!(lib_shard.package, "demo");
        assert_eq!(lib_shard.target_kind, "lib");
        assert!(lib_shard.shard_rel_path().as_str().starts_with("v1/demo-"));
        assert!(lib_shard.shard_rel_path().as_str().ends_with(".ndjson"));
        assert!(lib_shard.lock_rel_path().as_str().ends_with(".lock"));

        let sub_file = WorkspaceRelPath::try_from("src/helper.rs").unwrap();
        let sub_shard = shard_for_workspace_file(&ws, "demo", &sub_file);
        assert_eq!(sub_shard.target_kind, "lib");

        let bin_file = WorkspaceRelPath::try_from("src/bin/tool.rs").unwrap();
        let bin_shard = shard_for_workspace_file(&ws, "demo", &bin_file);
        assert_eq!(bin_shard.target_kind, "bin");
        assert_ne!(lib_shard.shard_stem(), bin_shard.shard_stem());

        let fallback = shard_for_workspace_file(&ws, "other", &lib_file);
        assert_eq!(fallback.package, "other");

        let weird = CacheShardDescriptor::new("///", "lib", "weird");
        assert!(weird.shard_stem().starts_with("pkg-"));

        for v in [
            Verdict::Caught,
            Verdict::Missed,
            Verdict::NoCoverage,
            Verdict::Timeout,
            Verdict::Unviable,
            Verdict::Equivalent,
            Verdict::Declined,
        ] {
            assert!(!verdict_label(v).is_empty());
        }
    }

    #[test]
    fn shard_for_workspace_file_covers_root_bin_lib_tiebreak_prefix_and_fallbacks() {
        let dir = tempfile::tempdir().unwrap();
        let mut ws = sample_workspace(dir.path());
        ws.members = vec![
            WorkspaceMember {
                name: "multi".to_owned(),
                version: "0.1.0".to_owned(),
                manifest_rel: WorkspaceRelPath::try_from("Cargo.toml").unwrap(),
                targets: vec![
                    MutationTarget {
                        name: "root_bin".to_owned(),
                        kind: TargetKind::Bin,
                        rel_path: WorkspaceRelPath::try_from("root.rs").unwrap(),
                    },
                    MutationTarget {
                        name: "sub_bin".to_owned(),
                        kind: TargetKind::Bin,
                        rel_path: WorkspaceRelPath::try_from("src/sub/bin.rs").unwrap(),
                    },
                    MutationTarget {
                        name: "sub_lib".to_owned(),
                        kind: TargetKind::Lib,
                        rel_path: WorkspaceRelPath::try_from("src/sub/lib.rs").unwrap(),
                    },
                    MutationTarget {
                        name: "sub_bin_after".to_owned(),
                        kind: TargetKind::Bin,
                        rel_path: WorkspaceRelPath::try_from("src/sub/other.rs").unwrap(),
                    },
                    MutationTarget {
                        name: "deep_bin".to_owned(),
                        kind: TargetKind::Bin,
                        rel_path: WorkspaceRelPath::try_from("src/sub/deep/main.rs").unwrap(),
                    },
                    MutationTarget {
                        name: "unrelated_bin".to_owned(),
                        kind: TargetKind::Bin,
                        rel_path: WorkspaceRelPath::try_from("other/cli.rs").unwrap(),
                    },
                ],
                extra_target_paths: Vec::new(),
                excluded: ExcludedTargets::default(),
                harness_false_targets: BTreeSet::new(),
                integration_test_targets: BTreeSet::new(),
                active_features: BTreeSet::new(),
                workspace_dependencies: BTreeSet::new(),
            },
            WorkspaceMember {
                name: "disjoint".to_owned(),
                version: "0.1.0".to_owned(),
                manifest_rel: WorkspaceRelPath::try_from("disjoint/Cargo.toml").unwrap(),
                targets: vec![MutationTarget {
                    name: "only_sub".to_owned(),
                    kind: TargetKind::Bin,
                    rel_path: WorkspaceRelPath::try_from("disjoint/src/main.rs").unwrap(),
                }],
                extra_target_paths: Vec::new(),
                excluded: ExcludedTargets::default(),
                harness_false_targets: BTreeSet::new(),
                integration_test_targets: BTreeSet::new(),
                active_features: BTreeSet::new(),
                workspace_dependencies: BTreeSet::new(),
            },
        ];

        // Exact bin target match.
        let exact_bin = shard_for_workspace_file(
            &ws,
            "multi",
            &WorkspaceRelPath::try_from("other/cli.rs").unwrap(),
        );
        assert_eq!(
            exact_bin,
            CacheShardDescriptor::new("multi", "bin", "unrelated_bin")
        );

        // Same-directory Bin vs Lib tie-break prefers Lib over Bin regardless of order.
        let sub_helper = shard_for_workspace_file(
            &ws,
            "multi",
            &WorkspaceRelPath::try_from("src/sub/helper.rs").unwrap(),
        );
        assert_eq!(
            sub_helper,
            CacheShardDescriptor::new("multi", "lib", "sub_lib")
        );

        // Longer nested prefix wins over shallower Lib target.
        let deep_helper = shard_for_workspace_file(
            &ws,
            "multi",
            &WorkspaceRelPath::try_from("src/sub/deep/helper.rs").unwrap(),
        );
        assert_eq!(
            deep_helper,
            CacheShardDescriptor::new("multi", "bin", "deep_bin")
        );

        // Root-level target (parent() == None) catches unmatched top-level file.
        let root_fallback = shard_for_workspace_file(
            &ws,
            "multi",
            &WorkspaceRelPath::try_from("top_helper.rs").unwrap(),
        );
        assert_eq!(
            root_fallback,
            CacheShardDescriptor::new("multi", "bin", "root_bin")
        );

        // Member with no matching target prefix falls back to (package, "lib", package).
        let no_match = shard_for_workspace_file(
            &ws,
            "disjoint",
            &WorkspaceRelPath::try_from("outside/file.rs").unwrap(),
        );
        assert_eq!(
            no_match,
            CacheShardDescriptor::new("disjoint", "lib", "disjoint")
        );

        // Unknown package falls back to (package, "lib", package).
        let unknown = shard_for_workspace_file(
            &ws,
            "ghost",
            &WorkspaceRelPath::try_from("src/lib.rs").unwrap(),
        );
        assert_eq!(unknown, CacheShardDescriptor::new("ghost", "lib", "ghost"));
    }
}
