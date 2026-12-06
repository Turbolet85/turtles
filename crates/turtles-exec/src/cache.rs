//! Sharded, length-framed BLAKE3 persistent verdict cache with persistent `.lock`
//! synchronization (`std::fs::File::lock` / `lock_shared`), fail-closed
//! `CacheCorruptError` recovery, Windows-safe atomic `NamedTempFile::persist()`
//! compaction, and opt-in `chaos-failpoints` write fault injection.

use std::collections::{BTreeMap, BTreeSet};
use std::env::{self, VarError};
use std::ffi::OsString;
use std::fs;
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use opentelemetry::KeyValue;
use opentelemetry::metrics::{Counter, Histogram, Meter};
use serde_json::{Map as JsonMap, Value as JsonValue};
use tempfile::NamedTempFile;
use tracing::{debug, info, info_span, warn};
use turtles_model::{
    CACHE_ENTRY_SCHEMA_VERSION, CacheCorruptError, CacheEntry, CacheKey, CanonicalTestKey,
    DEFAULT_MAX_DIAGNOSTIC_BYTES, Fingerprint, FramedHasher, MAX_CACHE_SHARD_BYTES,
    MAX_CONFIG_BYTES, MAX_JSON_NESTING_DEPTH, MAX_REACH_FILE_BYTES, MutantId, PathContainmentError,
    ReachGraph, ReadBoundedError, Rfc3339Utc, SchemaError, TurtlesError, Verdict, WorkspaceRelPath,
    create_confined_dir_all, ensure_confined_cache_gitignore, exceeds_json_depth_limit,
    is_symlink_or_reparse, open_confined_append, open_confined_lock_file, open_confined_readonly,
    read_bounded, read_bounded_utf8, sanitize_diagnostic_fragment, validate_no_symlink_components,
};

use crate::baseline::DiscoveredBaselineTest;
use crate::cache_inputs::{SourceCategoryDigests, collect_workspace_source_snapshot};
use crate::execute::MutantDescriptor;
use crate::ipc::{CARGO_ENCODED_RUSTFLAGS_ENV, RUSTFLAGS_ENV, hash_rustflags_pair};
use crate::process::{IsolatedCommandSpec, run_isolated_command};
use crate::scratch::RUNTIME_CRATE_NAME;
use crate::workspace::{TargetKind, TargetWorkspace};
use crate::{CancellationToken, ExecError, os_type_label};

/// On-disk verdict cache format version.
pub const CACHE_FORMAT_VERSION: u32 = 1;
/// Subdirectory beneath `<cache_dir>` hosting v1 shard files and `.lock` sidecars.
pub const CACHE_V1_SUBDIR: &str = "v1";
/// Minimum total NDJSON lines in a shard before automatic compaction may trigger.
pub const COMPACTION_MIN_LINES: usize = 1024;
/// Compaction triggers when `total_lines > COMPACTION_BLOAT_FACTOR * live_keys`
/// and `total_lines >= COMPACTION_MIN_LINES`.
pub const COMPACTION_BLOAT_FACTOR: usize = 2;
/// Cargo build-level rustflags environment variable included in conservative cache keys.
pub const CARGO_BUILD_RUSTFLAGS_ENV: &str = "CARGO_BUILD_RUSTFLAGS";

const KEY_BASIS_SCHEMA_VERSION: u32 = 1;
const KEY_BASIS_REL: &str = "key-basis.json";
const KEY_BASIS_LOCK_REL: &str = "key-basis.lock";
const RUSTC_VERSION_TIMEOUT_SECS: u64 = 30;
const RUSTC_VERSION_MAX_BYTES: usize = 64 * 1024;

const CACHE_DURATION_MS_BUCKETS: &[f64] = &[
    0.1, 0.5, 1.0, 2.5, 5.0, 10.0, 20.0, 30.0, 50.0, 100.0, 250.0, 500.0, 1000.0,
];

fn clean_diag(raw: &str) -> String {
    sanitize_diagnostic_fragment(raw, DEFAULT_MAX_DIAGNOSTIC_BYTES)
}

const fn verdict_label(verdict: Verdict) -> &'static str {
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

/// Caller-injected OpenTelemetry metrics handle for verdict cache operations.
#[derive(Debug, Clone)]
pub struct CacheMetrics {
    verdicts_total: Counter<u64>,
    corrupt_line_discarded_total: Counter<u64>,
    compact_total: Counter<u64>,
    atomic_persist_error_total: Counter<u64>,
    confinement_rejected_total: Counter<u64>,
    json_depth_limit_rejected_total: Counter<u64>,
    lock_wait_ms: Histogram<f64>,
    compact_duration_ms: Histogram<f64>,
}

impl CacheMetrics {
    pub fn new(meter: &Meter) -> Self {
        let verdicts_total = meter
            .u64_counter("turtles.cache.verdicts_total")
            .with_description("Total verdict cache lookups by result")
            .build();
        let corrupt_line_discarded_total = meter
            .u64_counter("cache.corrupt_line_discarded_total")
            .with_description("Total corrupt or truncated cache shard lines discarded fail-closed")
            .build();
        let compact_total = meter
            .u64_counter("cache.compact_total")
            .with_description("Total cache shard atomic compactions completed")
            .build();
        let atomic_persist_error_total = meter
            .u64_counter("storage.atomic_persist.error_total")
            .with_description("Total atomic persist failures by storage artifact and chaos type")
            .build();
        let confinement_rejected_total = meter
            .u64_counter("storage.confinement.rejected_total")
            .with_description("Total storage confinement rejections by artifact")
            .build();
        let json_depth_limit_rejected_total = meter
            .u64_counter("json.depth_limit.rejected_total")
            .with_description("Total JSON payloads rejected for exceeding nesting depth limit")
            .build();
        let lock_wait_ms = meter
            .f64_histogram("cache.lock.wait_ms")
            .with_description("Wait duration to acquire persistent verdict cache shard file lock")
            .with_unit("ms")
            .with_boundaries(CACHE_DURATION_MS_BUCKETS.to_vec())
            .build();
        let compact_duration_ms = meter
            .f64_histogram("turtles.cache.compact.duration_ms")
            .with_description("Duration of atomic verdict cache shard compaction")
            .with_unit("ms")
            .with_boundaries(CACHE_DURATION_MS_BUCKETS.to_vec())
            .build();
        Self {
            verdicts_total,
            corrupt_line_discarded_total,
            compact_total,
            atomic_persist_error_total,
            confinement_rejected_total,
            json_depth_limit_rejected_total,
            lock_wait_ms,
            compact_duration_ms,
        }
    }

    pub fn record_lookup(&self, hit: bool) {
        let result = if hit { "hit" } else { "miss" };
        self.verdicts_total
            .add(1, &[KeyValue::new("result", result)]);
    }

    pub fn record_corrupt_line(&self, chaos_type: &'static str) {
        self.corrupt_line_discarded_total.add(
            1,
            &[
                KeyValue::new("os.type", os_type_label()),
                KeyValue::new("chaos.type", chaos_type),
            ],
        );
    }

    pub fn record_compaction(&self, chaos_type: &'static str, duration_ms: f64) {
        self.compact_total.add(
            1,
            &[
                KeyValue::new("os.type", os_type_label()),
                KeyValue::new("chaos.type", chaos_type),
            ],
        );
        self.compact_duration_ms
            .record(duration_ms, &[KeyValue::new("os.type", os_type_label())]);
    }

    pub fn record_atomic_persist_error(&self, artifact: &'static str, chaos_type: &'static str) {
        self.atomic_persist_error_total.add(
            1,
            &[
                KeyValue::new("os.type", os_type_label()),
                KeyValue::new("artifact", artifact),
                KeyValue::new("chaos.type", chaos_type),
            ],
        );
    }

    pub fn record_confinement_rejected(&self, artifact: &'static str) {
        self.confinement_rejected_total
            .add(1, &[KeyValue::new("artifact", artifact)]);
    }

    pub fn record_json_depth_limit_rejected(&self, artifact: &'static str) {
        self.json_depth_limit_rejected_total
            .add(1, &[KeyValue::new("artifact", artifact)]);
    }

    pub fn record_lock_wait_ms(&self, wait_ms: f64) {
        self.lock_wait_ms
            .record(wait_ms, &[KeyValue::new("os.type", os_type_label())]);
    }
}

/// Computes the framed BLAKE3 digest of all effective compiler rustflags environment
/// variables (`CARGO_ENCODED_RUSTFLAGS`, `RUSTFLAGS`, `CARGO_BUILD_RUSTFLAGS`, and
/// `CARGO_TARGET_<UPPER_TRIPLE>_RUSTFLAGS`).
///
/// In-workspace `.cargo/config.toml` is hashed by [`hash_workspace_and_sibling_sources`];
/// external user-home Cargo configuration outside the workspace root is intentionally
/// not read to preserve strict workspace confinement.
pub fn hash_effective_rustflags_values(
    target_triple: &str,
    cargo_encoded_rustflags: Option<&str>,
    rustflags: Option<&str>,
    cargo_build_rustflags: Option<&str>,
    cargo_target_rustflags: Option<&str>,
) -> CacheKey {
    let base = hash_rustflags_pair(cargo_encoded_rustflags, rustflags);
    let target_env_name = cargo_target_rustflags_env_name(target_triple);
    let mut hasher = FramedHasher::new("turtles:effective-rustflags:v1");
    hasher
        .update_str(base.as_str())
        .update_opt_str(cargo_encoded_rustflags)
        .update_opt_str(rustflags)
        .update_opt_str(cargo_build_rustflags)
        .update_str(&target_env_name)
        .update_opt_str(cargo_target_rustflags);
    hasher.finalize_cache_key()
}

pub fn cargo_target_rustflags_env_name(target_triple: &str) -> String {
    let upper: String = target_triple
        .chars()
        .map(|ch| {
            if ch == '-' || ch == '.' {
                '_'
            } else {
                ch.to_ascii_uppercase()
            }
        })
        .collect();
    format!("CARGO_TARGET_{upper}_RUSTFLAGS")
}

fn read_optional_utf8_env(var_name: &str) -> Result<Option<String>, ExecError> {
    match env::var(var_name) {
        Ok(val) => Ok(Some(val)),
        Err(VarError::NotPresent) => Ok(None),
        Err(VarError::NotUnicode(_)) => Err(ExecError::IpcContract {
            detail: format!("{var_name} is not valid UTF-8"),
        }),
    }
}

/// Reads ambient rustflags environment variables strictly read-only and returns their
/// length-framed BLAKE3 digest without logging raw values.
pub fn hash_effective_rustflags(target_triple: &str) -> Result<CacheKey, ExecError> {
    let target_env_name = cargo_target_rustflags_env_name(target_triple);
    let encoded = read_optional_utf8_env(CARGO_ENCODED_RUSTFLAGS_ENV)?;
    let rustflags = read_optional_utf8_env(RUSTFLAGS_ENV)?;
    let build_rustflags = read_optional_utf8_env(CARGO_BUILD_RUSTFLAGS_ENV)?;
    let target_rustflags = read_optional_utf8_env(&target_env_name)?;

    Ok(hash_effective_rustflags_values(
        target_triple,
        encoded.as_deref(),
        rustflags.as_deref(),
        build_rustflags.as_deref(),
        target_rustflags.as_deref(),
    ))
}

/// Captures `rustc -vV` via process-isolated command execution (`run_isolated_command`)
/// and extracts the `host:` target triple.
pub fn query_rustc_version_verbose(
    workspace_root: &Path,
    cancel: &CancellationToken,
) -> Result<(String, String), ExecError> {
    let program = env::var_os("RUSTC").unwrap_or_else(|| OsString::from("rustc"));
    let spec = IsolatedCommandSpec {
        program,
        args: vec![OsString::from("-vV")],
        current_dir: workspace_root.to_path_buf(),
        env_set: Vec::new(),
        env_remove: Vec::new(),
        timeout: Duration::from_secs(RUSTC_VERSION_TIMEOUT_SECS),
        max_stdout_bytes: RUSTC_VERSION_MAX_BYTES,
        max_stderr_bytes: RUSTC_VERSION_MAX_BYTES,
    };
    let out = run_isolated_command(&spec, cancel)?;
    if out.cancelled {
        return Err(ExecError::Cancelled);
    }
    if out.timed_out || out.exit_code != Some(0) {
        return Err(ExecError::IpcContract {
            detail: "failed to capture rustc -vV for verdict cache key".to_owned(),
        });
    }
    let stdout = match String::from_utf8(out.stdout) {
        Ok(s) => s,
        Err(_) => {
            return Err(ExecError::IpcContract {
                detail: "rustc -vV output was not valid UTF-8".to_owned(),
            });
        }
    };
    let trimmed = stdout.trim().to_owned();
    let triple = parse_rustc_host_triple(&trimmed)?;
    Ok((trimmed, triple))
}

/// Extracts the `host: <triple>` value from `rustc -vV` output.
pub fn parse_rustc_host_triple(rustc_version_verbose: &str) -> Result<String, ExecError> {
    for line in rustc_version_verbose.lines() {
        if let Some(rest) = line.trim().strip_prefix("host:") {
            let triple = rest.trim();
            if !triple.is_empty() {
                return Ok(triple.to_owned());
            }
        }
    }
    Err(ExecError::IpcContract {
        detail: "rustc -vV output missing host target triple".to_owned(),
    })
}

fn frame_toml_value(hasher: &mut FramedHasher, value: &toml::Value) {
    match value {
        toml::Value::String(s) => {
            hasher.update_str("S").update_str(s);
        }
        toml::Value::Integer(i) => {
            hasher.update_str("I").update_bytes(&i.to_le_bytes());
        }
        toml::Value::Float(f) => {
            hasher
                .update_str("F")
                .update_bytes(&f.to_bits().to_le_bytes());
        }
        toml::Value::Boolean(b) => {
            hasher.update_str("B").update_u32(u32::from(*b));
        }
        toml::Value::Datetime(dt) => {
            hasher.update_str("D").update_str(&dt.to_string());
        }
        toml::Value::Array(items) => {
            hasher.update_str("A").update_u64(items.len() as u64);
            for item in items {
                frame_toml_value(hasher, item);
            }
        }
        toml::Value::Table(table) => {
            let mut keys: Vec<&String> = table.keys().collect();
            keys.sort();
            hasher.update_str("T").update_u64(keys.len() as u64);
            for key in keys {
                hasher.update_str(key);
                if let Some(val) = table.get(key) {
                    frame_toml_value(hasher, val);
                }
            }
        }
    }
}

fn is_runtime_dep_spec(spec: &str) -> bool {
    spec == RUNTIME_CRATE_NAME
        || spec
            .strip_prefix(RUNTIME_CRATE_NAME)
            .is_some_and(|rest| rest.starts_with(' '))
}

/// Parses and normalizes a `Cargo.lock` document, stripping any injected
/// `__turtles_runtime` package entry and dependency references before framing
/// deterministically into BLAKE3.
pub fn hash_normalized_cargo_lock_str(raw: &str) -> Result<CacheKey, ExecError> {
    let parsed: toml::Value = match toml::from_str(raw) {
        Ok(val) => val,
        Err(err) => {
            return Err(ExecError::WorkspaceDiscovery {
                detail: format!("failed to parse Cargo.lock for verdict cache key: {err}"),
            });
        }
    };

    let mut hasher = FramedHasher::new("turtles:cargo-lock-normalized:v1");
    let Some(root_table) = parsed.as_table() else {
        return Err(ExecError::WorkspaceDiscovery {
            detail: "Cargo.lock root must be a TOML table".to_owned(),
        });
    };

    let version = root_table
        .get("version")
        .and_then(toml::Value::as_integer)
        .unwrap_or(0);
    hasher.update_bytes(&version.to_le_bytes());

    let mut packages: Vec<(String, String, String, toml::Value)> = Vec::new();
    if let Some(pkg_arr) = root_table.get("package").and_then(toml::Value::as_array) {
        for pkg in pkg_arr {
            let Some(mut table) = pkg.as_table().cloned() else {
                continue;
            };
            let name = table
                .get("name")
                .and_then(toml::Value::as_str)
                .unwrap_or_default()
                .to_owned();
            if name == RUNTIME_CRATE_NAME {
                continue;
            }
            if let Some(deps_val) = table.get_mut("dependencies")
                && let Some(deps_arr) = deps_val.as_array_mut()
            {
                let mut filtered: Vec<String> = deps_arr
                    .iter()
                    .filter_map(toml::Value::as_str)
                    .filter(|s| !is_runtime_dep_spec(s))
                    .map(str::to_owned)
                    .collect();
                filtered.sort();
                *deps_arr = filtered.into_iter().map(toml::Value::String).collect();
            }
            let pkg_version = table
                .get("version")
                .and_then(toml::Value::as_str)
                .unwrap_or_default()
                .to_owned();
            let source = table
                .get("source")
                .and_then(toml::Value::as_str)
                .unwrap_or_default()
                .to_owned();
            packages.push((name, pkg_version, source, toml::Value::Table(table)));
        }
    }

    packages.sort_by(|a, b| a.0.cmp(&b.0).then(a.1.cmp(&b.1)).then(a.2.cmp(&b.2)));
    hasher.update_u64(packages.len() as u64);
    for (_, _, _, pkg_val) in &packages {
        frame_toml_value(&mut hasher, pkg_val);
    }

    // Frame any non-`package`, non-`version` top-level lockfile keys (e.g. `[metadata]`, `[[patch.unused]]`).
    let mut extra_keys: Vec<&String> = root_table
        .keys()
        .filter(|k| k.as_str() != "package" && k.as_str() != "version")
        .collect();
    extra_keys.sort();
    hasher.update_u64(extra_keys.len() as u64);
    for key in extra_keys {
        hasher.update_str(key);
        if let Some(val) = root_table.get(key) {
            frame_toml_value(&mut hasher, val);
        }
    }

    Ok(hasher.finalize_cache_key())
}

/// Reads and hashes the target workspace's `Cargo.lock` (when `workspace.has_lockfile`
/// is true) or falls back to the scratch-resolved `Cargo.lock`, stripping injected
/// `__turtles_runtime` entries.
pub fn hash_normalized_cargo_lock(
    workspace: &TargetWorkspace,
    scratch_workspace_root: Option<&Path>,
) -> Result<CacheKey, ExecError> {
    let lock_rel =
        WorkspaceRelPath::try_from("Cargo.lock").expect("Cargo.lock is a valid WorkspaceRelPath");

    let source_root = if workspace.has_lockfile {
        Some(workspace.root.as_path())
    } else {
        scratch_workspace_root.filter(|root| root.join("Cargo.lock").exists())
    };

    let Some(root) = source_root else {
        let mut hasher = FramedHasher::new("turtles:cargo-lock-normalized:v1");
        hasher.update_u32(0);
        return Ok(hasher.finalize_cache_key());
    };

    let mut file = match open_confined_readonly(root, &lock_rel) {
        Ok(file) => file,
        Err(err) => return Err(ExecError::Model(TurtlesError::PathContainment(err))),
    };
    let raw = match read_bounded_utf8(&mut file, MAX_REACH_FILE_BYTES) {
        Ok(raw) => raw,
        Err(ReadBoundedError::LimitExceeded { limit_bytes }) => {
            return Err(ExecError::WorkspaceDiscovery {
                detail: format!("Cargo.lock exceeded {limit_bytes} byte limit"),
            });
        }
        Err(ReadBoundedError::InvalidUtf8) => {
            return Err(ExecError::WorkspaceDiscovery {
                detail: "Cargo.lock is not valid UTF-8".to_owned(),
            });
        }
        Err(ReadBoundedError::Io { kind }) => {
            return Err(ExecError::ScratchIo {
                path: "Cargo.lock".to_owned(),
                kind,
            });
        }
    };
    drop(file);

    hash_normalized_cargo_lock_str(&raw)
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

/// Walks `workspace.root` and every transitive `../sibling` path dependency root once
/// with dependency-aware, stray-file-immune input discovery and bounded no-follow
/// symlink confinement (zero `Path::canonicalize()`, zero `git` binary).
pub fn hash_workspace_and_sibling_sources(
    workspace: &TargetWorkspace,
    cache_dir: &WorkspaceRelPath,
    output_dir: &WorkspaceRelPath,
    metrics: Option<&CacheMetrics>,
) -> Result<WorkspaceSourceSnapshot, ExecError> {
    collect_workspace_source_snapshot(workspace, cache_dir, output_dir, metrics)
}

/// Computes the length-framed BLAKE3 digest of sorted reaching test keys and their
/// owning workspace package source hashes. Shared between live execution and
/// pre-build warm-cache resolution for bit-for-bit identical cache keys.
pub(crate) fn hash_reaching_test_inputs_from_packages(
    reaching: &[CanonicalTestKey],
    owning_packages: &BTreeSet<&str>,
    member_dir_prefixes: &BTreeMap<String, String>,
    source_snapshot: &WorkspaceSourceSnapshot,
) -> CacheKey {
    let mut sorted: Vec<&CanonicalTestKey> = reaching.iter().collect();
    sorted.sort();

    let mut hasher = FramedHasher::new("turtles:reaching-test-inputs:v1");
    hasher.update_u64(sorted.len() as u64);
    for test_key in &sorted {
        hasher.update_str(test_key.as_str());
    }

    hasher.update_u64(owning_packages.len() as u64);
    for &pkg in owning_packages {
        hasher.update_str(pkg);
        if let Some(prefix) = member_dir_prefixes.get(pkg) {
            let matching: Vec<(&String, &CacheKey)> = source_snapshot
                .workspace_file_hashes
                .iter()
                .filter(|(rel, _)| {
                    if prefix.is_empty() {
                        true
                    } else {
                        rel.starts_with(&format!("{prefix}/"))
                    }
                })
                .collect();
            hasher.update_u64(matching.len() as u64);
            for (rel, digest) in matching {
                hasher.update_str(rel).update_str(digest.as_str());
            }
        } else {
            hasher.update_u64(0);
        }
    }

    hasher.finalize_cache_key()
}

/// Computes the length-framed BLAKE3 digest of all reaching tests for `mutant_id`
/// (explicitly framing count `0` for zero-reach mutants so adding a reaching test
/// invalidates cached `no_coverage`) together with source hashes of each reaching
/// test's owning package.
pub fn hash_reaching_test_inputs(
    mutant_id: MutantId,
    reach_graph: &ReachGraph,
    discovered_tests: &BTreeMap<CanonicalTestKey, DiscoveredBaselineTest>,
    member_dir_prefixes: &BTreeMap<String, String>,
    source_snapshot: &WorkspaceSourceSnapshot,
) -> CacheKey {
    let reaching = reach_graph.tests_for_mutant(mutant_id);
    let mut owning_packages: BTreeSet<&str> = BTreeSet::new();
    for test_key in reaching {
        if let Some(meta) = discovered_tests.get(test_key) {
            owning_packages.insert(meta.package_name.as_str());
        } else if let Some((pkg, _)) = test_key.as_str().split_once("::") {
            owning_packages.insert(pkg);
        }
    }
    hash_reaching_test_inputs_from_packages(
        reaching,
        &owning_packages,
        member_dir_prefixes,
        source_snapshot,
    )
}

/// Environment inputs captured once per [`VerdictCacheSession`] and shared across
/// all conservative key computations in that session.
#[derive(Debug, Clone)]
pub struct CacheKeyEnvironment {
    pub cache_format_version: u32,
    pub turtles_version: String,
    pub rustc_version_verbose: String,
    pub target_triple: String,
    pub cargo_profile: String,
    pub sorted_cargo_features: Vec<String>,
    pub encoded_rustflags_blake3: CacheKey,
    pub cargo_lock_blake3: CacheKey,
    pub source_snapshot: WorkspaceSourceSnapshot,
    pub member_dir_prefixes: BTreeMap<String, String>,
    pub build_packages: Vec<String>,
    pub exclude_files: Vec<String>,
    pub exclude_re: Vec<String>,
    pub test_filters: Vec<String>,
    pub exclude_tests: Vec<String>,
}

fn frame_sorted_strings(hasher: &mut FramedHasher, items: &[String]) {
    let canonical: BTreeSet<&str> = items.iter().map(String::as_str).collect();
    hasher.update_u64(canonical.len() as u64);
    for item in canonical {
        hasher.update_str(item);
    }
}

/// Computes the length-framed conservative BLAKE3 verdict cache key over all
/// soundness-critical build, scope, source, mutation-site, and reaching-test inputs.
pub fn compute_verdict_cache_key(
    env: &CacheKeyEnvironment,
    mutation_site_fingerprint: &Fingerprint,
    operator: &str,
    replacement: &str,
    mutated_unit_source_blake3: &CacheKey,
    sorted_reaching_test_inputs_blake3: &CacheKey,
) -> CacheKey {
    let mut features = env.sorted_cargo_features.clone();
    features.sort();
    let build_packages: BTreeSet<&str> = env.build_packages.iter().map(String::as_str).collect();

    let mut hasher = FramedHasher::new("turtles:verdict-cache-key:v1");
    hasher
        .update_u32(env.cache_format_version)
        .update_str(&env.turtles_version)
        .update_str(&env.rustc_version_verbose)
        .update_str(&env.target_triple)
        .update_str(&env.cargo_profile)
        .update_u64(features.len() as u64);
    for feature in &features {
        hasher.update_str(feature);
    }
    hasher.update_u64(build_packages.len() as u64);
    for pkg in &build_packages {
        hasher.update_str(pkg);
    }
    frame_sorted_strings(&mut hasher, &env.exclude_files);
    frame_sorted_strings(&mut hasher, &env.exclude_re);
    frame_sorted_strings(&mut hasher, &env.test_filters);
    frame_sorted_strings(&mut hasher, &env.exclude_tests);
    hasher
        .update_str(env.encoded_rustflags_blake3.as_str())
        .update_str(env.cargo_lock_blake3.as_str())
        .update_str(env.source_snapshot.combined_sources_blake3.as_str())
        .update_str(mutation_site_fingerprint.as_str())
        .update_str(operator)
        .update_str(replacement)
        .update_str(mutated_unit_source_blake3.as_str())
        .update_str(sorted_reaching_test_inputs_blake3.as_str());
    hasher.finalize_cache_key()
}

/// Parsed snapshot of a single NDJSON verdict cache shard.
#[derive(Debug, Clone, Default)]
pub struct ShardSnapshot {
    pub entries: BTreeMap<CacheKey, CacheEntry>,
    pub total_lines: usize,
    pub corrupt_lines: usize,
}

/// Result of appending a cache entry and optionally compacting its shard.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AppendResult {
    pub written: bool,
    pub compacted: bool,
    pub persist_error: bool,
    pub lines_before: usize,
    pub lines_after: usize,
    pub live_keys: usize,
}

impl AppendResult {
    const fn skipped() -> Self {
        Self {
            written: false,
            compacted: false,
            persist_error: false,
            lines_before: 0,
            lines_after: 0,
            live_keys: 0,
        }
    }
}

/// Result of an explicit or triggered shard compaction.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CompactionResult {
    pub compacted: bool,
    pub persist_error: bool,
    pub lines_before: usize,
    pub lines_after: usize,
    pub live_keys: usize,
}

/// On-disk confined persistent verdict cache store under `<cache_dir>/v1/`.
#[derive(Debug, Clone)]
pub struct VerdictCacheStore {
    cache_dir_rel: WorkspaceRelPath,
    cache_root: PathBuf,
    v1_dir: PathBuf,
    metrics: Option<CacheMetrics>,
}

impl VerdictCacheStore {
    /// Validates and initializes `<workspace_root>/<cache_dir_rel>/v1` via no-follow
    /// confinement checks. Rejects symlinks or traversal fail-closed with exit `1`
    /// and increments `storage.confinement.rejected_total{artifact="cache_dir"}`.
    pub fn open(
        workspace_root: &Path,
        cache_dir_rel: &WorkspaceRelPath,
        metrics: Option<CacheMetrics>,
    ) -> Result<Self, ExecError> {
        let v1_rel = match WorkspaceRelPath::try_from(format!(
            "{}/{CACHE_V1_SUBDIR}",
            cache_dir_rel.as_str()
        )) {
            Ok(rel) => rel,
            Err(err) => {
                if let Some(m) = &metrics {
                    m.record_confinement_rejected("cache_dir");
                }
                return Err(ExecError::Model(TurtlesError::PathContainment(err)));
            }
        };

        let v1_dir = match create_confined_dir_all(workspace_root, &v1_rel) {
            Ok(dir) => dir,
            Err(err) => {
                if let Some(m) = &metrics {
                    m.record_confinement_rejected("cache_dir");
                }
                warn!(
                    path = %clean_diag(cache_dir_rel.as_str()),
                    artifact = "cache_dir",
                    reason = %clean_diag(&err.to_string()),
                    "verdict cache directory failed confinement validation"
                );
                return Err(ExecError::Model(TurtlesError::PathContainment(err)));
            }
        };

        if let Err(err) = ensure_confined_cache_gitignore(workspace_root, cache_dir_rel) {
            if let Some(m) = &metrics {
                m.record_confinement_rejected("cache_dir");
            }
            warn!(
                path = %clean_diag(cache_dir_rel.as_str()),
                artifact = "cache_dir",
                reason = %clean_diag(&err.to_string()),
                "verdict cache .gitignore failed confinement validation"
            );
            return Err(ExecError::Model(TurtlesError::PathContainment(err)));
        }

        let cache_root = cache_dir_rel.to_confined_path(workspace_root);
        Ok(Self {
            cache_dir_rel: cache_dir_rel.clone(),
            cache_root,
            v1_dir,
            metrics,
        })
    }

    /// Validates an existing `<workspace_root>/<cache_dir_rel>/v1` directory strictly
    /// read-only without creating any directory. Returns `Ok(None)` when absent and
    /// fails closed with `storage.confinement.rejected_total{artifact="cache_dir"}` on
    /// symlinks, reparse points, or non-directory entries.
    pub fn open_existing_readonly(
        workspace_root: &Path,
        cache_dir_rel: &WorkspaceRelPath,
        metrics: Option<CacheMetrics>,
    ) -> Result<Option<Self>, ExecError> {
        let cache_root = match validate_existing_confined_dir(
            workspace_root,
            cache_dir_rel,
            metrics.as_ref(),
        )? {
            Some(dir) => dir,
            None => return Ok(None),
        };

        let v1_rel = match WorkspaceRelPath::try_from(format!(
            "{}/{CACHE_V1_SUBDIR}",
            cache_dir_rel.as_str()
        )) {
            Ok(rel) => rel,
            Err(err) => {
                if let Some(m) = &metrics {
                    m.record_confinement_rejected("cache_dir");
                }
                return Err(ExecError::Model(TurtlesError::PathContainment(err)));
            }
        };

        let v1_dir =
            match validate_existing_confined_dir(workspace_root, &v1_rel, metrics.as_ref())? {
                Some(dir) => dir,
                None => return Ok(None),
            };

        Ok(Some(Self {
            cache_dir_rel: cache_dir_rel.clone(),
            cache_root,
            v1_dir,
            metrics,
        }))
    }

    pub fn cache_dir_rel(&self) -> &WorkspaceRelPath {
        &self.cache_dir_rel
    }

    pub fn cache_root(&self) -> &Path {
        &self.cache_root
    }

    pub fn v1_dir(&self) -> &Path {
        &self.v1_dir
    }

    pub fn metrics(&self) -> Option<&CacheMetrics> {
        self.metrics.as_ref()
    }

    fn open_lock_file(&self, shard: &CacheShardDescriptor) -> Result<fs::File, ExecError> {
        let lock_rel = shard.lock_rel_path();
        match open_confined_lock_file(&self.cache_root, &lock_rel) {
            Ok(file) => Ok(file),
            Err(err) => {
                if let Some(m) = &self.metrics {
                    m.record_confinement_rejected("cache_lock");
                }
                warn!(
                    path = %lock_rel,
                    artifact = "cache_lock",
                    reason = %clean_diag(&err.to_string()),
                    "verdict cache lock sidecar failed confinement validation"
                );
                Err(ExecError::Model(TurtlesError::PathContainment(err)))
            }
        }
    }

    fn lock_shared_timed(&self, shard: &CacheShardDescriptor) -> Result<fs::File, ExecError> {
        let lock_rel = shard.lock_rel_path();
        let lock_file = self.open_lock_file(shard)?;
        let span = info_span!(
            "cache.lock_acquire",
            "otel.kind" = "internal",
            "os.type" = os_type_label(),
            path = %lock_rel,
            lock_wait_ms = tracing::field::Empty,
        );
        let _entered = span.enter();
        let start = Instant::now();
        if let Err(err) = lock_file.lock_shared() {
            return Err(ExecError::ScratchIo {
                path: lock_rel.as_str().to_owned(),
                kind: err.kind(),
            });
        }
        let wait_ms = start.elapsed().as_secs_f64() * 1000.0;
        span.record("lock_wait_ms", wait_ms);
        if let Some(m) = &self.metrics {
            m.record_lock_wait_ms(wait_ms);
        }
        Ok(lock_file)
    }

    fn lock_exclusive_timed(&self, shard: &CacheShardDescriptor) -> Result<fs::File, ExecError> {
        let lock_rel = shard.lock_rel_path();
        let lock_file = self.open_lock_file(shard)?;
        let span = info_span!(
            "cache.lock_acquire",
            "otel.kind" = "internal",
            "os.type" = os_type_label(),
            path = %lock_rel,
            lock_wait_ms = tracing::field::Empty,
        );
        let _entered = span.enter();
        let start = Instant::now();
        if let Err(err) = lock_file.lock() {
            return Err(ExecError::ScratchIo {
                path: lock_rel.as_str().to_owned(),
                kind: err.kind(),
            });
        }
        let wait_ms = start.elapsed().as_secs_f64() * 1000.0;
        span.record("lock_wait_ms", wait_ms);
        if let Some(m) = &self.metrics {
            m.record_lock_wait_ms(wait_ms);
        }
        Ok(lock_file)
    }

    /// Loads a shard under shared `.lock`, discarding truncated trailing lines and
    /// any corrupt/oversized/deeply-nested/invalid-version/uncacheable lines fail-closed
    /// via `CacheCorruptError` recovery without crashing.
    pub fn load_shard(&self, shard: &CacheShardDescriptor) -> Result<ShardSnapshot, ExecError> {
        let lock_file = self.lock_shared_timed(shard)?;
        let snapshot = self.read_shard_under_lock_inner(&shard.shard_rel_path(), false);
        let _ = lock_file.unlock();
        drop(lock_file);
        snapshot
    }

    /// Peeks a shard under shared `.lock` without emitting `WARN` logs or incrementing
    /// `cache.corrupt_line_discarded_total` / `json.depth_limit.rejected_total`, so a
    /// pre-build warm-cache probe falling back to live execution never double-counts
    /// shard corruption telemetry.
    pub fn load_shard_quiet(
        &self,
        shard: &CacheShardDescriptor,
    ) -> Result<ShardSnapshot, ExecError> {
        let lock_file = self.lock_shared_timed(shard)?;
        let snapshot = self.read_shard_under_lock_inner(&shard.shard_rel_path(), true);
        let _ = lock_file.unlock();
        drop(lock_file);
        snapshot
    }

    fn read_shard_under_lock(
        &self,
        shard_rel: &WorkspaceRelPath,
    ) -> Result<ShardSnapshot, ExecError> {
        self.read_shard_under_lock_inner(shard_rel, false)
    }

    fn read_shard_under_lock_inner(
        &self,
        shard_rel: &WorkspaceRelPath,
        quiet: bool,
    ) -> Result<ShardSnapshot, ExecError> {
        let mut file = match open_confined_readonly(&self.cache_root, shard_rel) {
            Ok(file) => file,
            Err(PathContainmentError::NotFound { .. }) => return Ok(ShardSnapshot::default()),
            Err(err) => {
                if let Some(m) = &self.metrics {
                    m.record_confinement_rejected("cache_ndjson");
                }
                warn!(
                    path = %shard_rel,
                    artifact = "cache_ndjson",
                    reason = %clean_diag(&err.to_string()),
                    "verdict cache shard failed confinement validation"
                );
                return Err(ExecError::Model(TurtlesError::PathContainment(err)));
            }
        };

        let read_res = read_bounded(&mut file, MAX_CACHE_SHARD_BYTES);
        // Drop shard read handle immediately (required before any Windows atomic persist).
        drop(file);

        let bytes = match read_res {
            Ok(bytes) => bytes,
            Err(ReadBoundedError::LimitExceeded { limit_bytes }) => {
                if !quiet {
                    let corrupt = CacheCorruptError {
                        detail: format!(
                            "cache shard exceeded maximum size of {limit_bytes} bytes; falling back to cache misses"
                        ),
                    };
                    if let Some(m) = &self.metrics {
                        m.record_corrupt_line("oversized_shard");
                    }
                    warn!(
                        path = %shard_rel,
                        "chaos.type" = "oversized_shard",
                        reason = %clean_diag(&corrupt.to_string()),
                        "verdict cache shard exceeded size cap; falling back fail-closed"
                    );
                }
                return Ok(ShardSnapshot {
                    entries: BTreeMap::new(),
                    total_lines: 0,
                    corrupt_lines: 1,
                });
            }
            Err(ReadBoundedError::Io { kind }) => {
                if !quiet {
                    let corrupt = CacheCorruptError {
                        detail: format!(
                            "cache shard read failed ({kind}); falling back to cache misses"
                        ),
                    };
                    if let Some(m) = &self.metrics {
                        m.record_corrupt_line("shard_read_error");
                    }
                    warn!(
                        path = %shard_rel,
                        "chaos.type" = "shard_read_error",
                        reason = %clean_diag(&corrupt.to_string()),
                        "verdict cache shard read failed; falling back fail-closed"
                    );
                }
                return Ok(ShardSnapshot {
                    entries: BTreeMap::new(),
                    total_lines: 0,
                    corrupt_lines: 1,
                });
            }
            Err(ReadBoundedError::InvalidUtf8) => unreachable!("read_bounded does not check UTF-8"),
        };

        let metrics = (!quiet).then_some(self.metrics.as_ref()).flatten();
        Ok(parse_shard_bytes_inner(&bytes, shard_rel, metrics, quiet))
    }

    /// Appends a single deterministic [`CacheEntry`] under exclusive `.lock`, explicitly
    /// drops the append handle before any compaction, and atomically compacts via
    /// `NamedTempFile::persist()` when `total_lines > 2 * live_keys && total_lines >= 1024`.
    pub fn append_and_maybe_compact(
        &self,
        shard: &CacheShardDescriptor,
        entry: &CacheEntry,
    ) -> Result<AppendResult, ExecError> {
        if !entry.verdict.is_cacheable() || entry.validate().is_err() {
            return Ok(AppendResult::skipped());
        }

        let json_line = match entry.to_json_line() {
            Ok(line) => line,
            Err(err) => return Err(ExecError::Model(TurtlesError::Schema(err))),
        };
        let shard_rel = shard.shard_rel_path();

        let lock_file = self.lock_exclusive_timed(shard)?;
        let outcome = self.append_and_maybe_compact_locked(shard, &shard_rel, &json_line);
        let _ = lock_file.unlock();
        drop(lock_file);
        outcome
    }

    fn append_and_maybe_compact_locked(
        &self,
        shard: &CacheShardDescriptor,
        shard_rel: &WorkspaceRelPath,
        json_line: &str,
    ) -> Result<AppendResult, ExecError> {
        let mut append_file = match open_confined_append(&self.cache_root, shard_rel) {
            Ok(file) => file,
            Err(err) => {
                if let Some(m) = &self.metrics {
                    m.record_confinement_rejected("cache_ndjson");
                }
                return Err(ExecError::Model(TurtlesError::PathContainment(err)));
            }
        };

        let write_result = write_line_and_len(&mut append_file, json_line);

        // Explicitly drop the append handle BEFORE reading or persisting (Windows handle rule).
        drop(append_file);

        let file_len = match write_result {
            Ok(len) => len,
            Err(err) => {
                return Err(ExecError::ScratchIo {
                    path: shard_rel.as_str().to_owned(),
                    kind: err.kind(),
                });
            }
        };

        // Every non-empty NDJSON line takes >= 2 bytes, so a file shorter than
        // 2 * COMPACTION_MIN_LINES cannot meet COMPACTION_MIN_LINES.
        let min_compact_bytes = (COMPACTION_MIN_LINES as u64).saturating_mul(2);
        if file_len < min_compact_bytes {
            return Ok(AppendResult {
                written: true,
                compacted: false,
                persist_error: false,
                lines_before: 0,
                lines_after: 0,
                live_keys: 0,
            });
        }

        let compact = self.compact_under_exclusive_lock(shard, shard_rel, false)?;
        Ok(AppendResult {
            written: true,
            compacted: compact.compacted,
            persist_error: compact.persist_error,
            lines_before: compact.lines_before,
            lines_after: compact.lines_after,
            live_keys: compact.live_keys,
        })
    }

    /// Acquires the exclusive `.lock` on `shard` and compacts when the bloat threshold
    /// (`total_lines > 2 * live_keys && total_lines >= 1024`) is met (or unconditionally
    /// when `force` is `true`).
    pub fn compact_shard(
        &self,
        shard: &CacheShardDescriptor,
        force: bool,
    ) -> Result<CompactionResult, ExecError> {
        let shard_rel = shard.shard_rel_path();
        let lock_file = self.lock_exclusive_timed(shard)?;
        let res = self.compact_under_exclusive_lock(shard, &shard_rel, force);
        let _ = lock_file.unlock();
        drop(lock_file);
        res
    }

    fn compact_under_exclusive_lock(
        &self,
        _shard: &CacheShardDescriptor,
        shard_rel: &WorkspaceRelPath,
        force: bool,
    ) -> Result<CompactionResult, ExecError> {
        let snapshot = self.read_shard_under_lock(shard_rel)?;
        let live_keys = snapshot.entries.len();
        let lines_before = snapshot.total_lines;
        let should_compact = force
            || (lines_before >= COMPACTION_MIN_LINES
                && lines_before > COMPACTION_BLOAT_FACTOR.saturating_mul(live_keys));

        if !should_compact {
            return Ok(CompactionResult {
                compacted: false,
                persist_error: false,
                lines_before,
                lines_after: lines_before,
                live_keys,
            });
        }

        let span = info_span!(
            "cache.compact",
            "otel.kind" = "internal",
            "os.type" = os_type_label(),
            path = %shard_rel,
            compacted = tracing::field::Empty,
            lines_before = lines_before as u64,
            lines_after = tracing::field::Empty,
            live_keys = live_keys as u64,
            duration_ms = tracing::field::Empty,
            "chaos.type" = tracing::field::Empty,
        );
        let _entered = span.enter();
        let started = Instant::now();

        let shard_abs = shard_rel.to_confined_path(&self.cache_root);
        let persist_res = write_and_persist_compacted(&self.v1_dir, &shard_abs, &snapshot.entries);
        let duration_ms = started.elapsed().as_secs_f64() * 1000.0;
        span.record("duration_ms", duration_ms);

        match persist_res {
            Ok(()) => {
                let lines_after = snapshot.entries.len();
                span.record("compacted", true);
                span.record("lines_after", lines_after as u64);
                span.record("chaos.type", "none");
                if let Some(m) = &self.metrics {
                    m.record_compaction("none", duration_ms);
                }
                info!(
                    path = %shard_rel,
                    compacted = true,
                    lines_before = lines_before as u64,
                    lines_after = lines_after as u64,
                    live_keys = live_keys as u64,
                    duration_ms = duration_ms.round() as u64,
                    "verdict cache shard compacted atomically"
                );
                Ok(CompactionResult {
                    compacted: true,
                    persist_error: false,
                    lines_before,
                    lines_after,
                    live_keys,
                })
            }
            Err((chaos_type, err)) => {
                span.record("compacted", false);
                span.record("lines_after", lines_before as u64);
                span.record("chaos.type", chaos_type);
                if let Some(m) = &self.metrics {
                    m.record_atomic_persist_error("cache_ndjson", chaos_type);
                }
                warn!(
                    path = %shard_rel,
                    artifact = "cache_ndjson",
                    "chaos.type" = chaos_type,
                    reason = %clean_diag(&err.to_string()),
                    "verdict cache shard atomic compaction failed; previous shard preserved"
                );
                Ok(CompactionResult {
                    compacted: false,
                    persist_error: true,
                    lines_before,
                    lines_after: lines_before,
                    live_keys,
                })
            }
        }
    }

    fn load_key_basis(&self) -> Result<Option<CacheKeyBasis>, ExecError> {
        let lock_rel = WorkspaceRelPath::try_from(KEY_BASIS_LOCK_REL)
            .expect("key-basis.lock is a valid WorkspaceRelPath");
        let basis_rel = WorkspaceRelPath::try_from(KEY_BASIS_REL)
            .expect("key-basis.json is a valid WorkspaceRelPath");

        let lock_file = match open_confined_lock_file(&self.cache_root, &lock_rel) {
            Ok(file) => file,
            Err(err) => {
                if let Some(m) = &self.metrics {
                    m.record_confinement_rejected("cache_lock");
                }
                return Err(ExecError::Model(TurtlesError::PathContainment(err)));
            }
        };
        if let Err(err) = lock_file.lock_shared() {
            return Err(ExecError::ScratchIo {
                path: lock_rel.as_str().to_owned(),
                kind: err.kind(),
            });
        }

        let mut file = match open_confined_readonly(&self.cache_root, &basis_rel) {
            Ok(file) => file,
            Err(PathContainmentError::NotFound { .. }) => {
                let _ = lock_file.unlock();
                return Ok(None);
            }
            Err(err) => {
                let _ = lock_file.unlock();
                if let Some(m) = &self.metrics {
                    m.record_confinement_rejected("cache_key_basis");
                }
                warn!(
                    path = %basis_rel,
                    artifact = "cache_key_basis",
                    reason = %clean_diag(&err.to_string()),
                    "verdict cache key-basis failed confinement validation"
                );
                return Err(ExecError::Model(TurtlesError::PathContainment(err)));
            }
        };

        let read_res = read_bounded(&mut file, MAX_CONFIG_BYTES);
        // Drop read handle immediately before releasing lock (Windows handle rule).
        drop(file);
        let _ = lock_file.unlock();
        drop(lock_file);

        let bytes = match read_res {
            Ok(bytes) => bytes,
            Err(err) => {
                warn!(
                    path = %basis_rel,
                    artifact = "cache_key_basis",
                    reason = %clean_diag(&err.to_string()),
                    "discarding unreadable verdict cache key-basis metadata"
                );
                return Ok(None);
            }
        };

        match CacheKeyBasis::from_json_bytes(&bytes) {
            Ok(basis) => Ok(Some(basis)),
            Err(reason) => {
                if reason == "depth_limit"
                    && let Some(m) = &self.metrics
                {
                    m.record_json_depth_limit_rejected("cache_key_basis");
                }
                warn!(
                    path = %basis_rel,
                    artifact = "cache_key_basis",
                    reason,
                    "discarding corrupt verdict cache key-basis metadata"
                );
                Ok(None)
            }
        }
    }

    fn persist_key_basis(&self, basis: &CacheKeyBasis) -> Result<(), ExecError> {
        let payload = basis.to_json_bytes()?;
        let lock_rel = WorkspaceRelPath::try_from(KEY_BASIS_LOCK_REL)
            .expect("key-basis.lock is a valid WorkspaceRelPath");
        let basis_rel = WorkspaceRelPath::try_from(KEY_BASIS_REL)
            .expect("key-basis.json is a valid WorkspaceRelPath");
        let basis_abs = basis_rel.to_confined_path(&self.cache_root);

        let lock_file = match open_confined_lock_file(&self.cache_root, &lock_rel) {
            Ok(file) => file,
            Err(err) => {
                if let Some(m) = &self.metrics {
                    m.record_confinement_rejected("cache_lock");
                }
                return Err(ExecError::Model(TurtlesError::PathContainment(err)));
            }
        };
        if let Err(err) = lock_file.lock() {
            return Err(ExecError::ScratchIo {
                path: lock_rel.as_str().to_owned(),
                kind: err.kind(),
            });
        }

        if let Ok(meta) = fs::symlink_metadata(&basis_abs)
            && is_symlink_or_reparse(&meta)
        {
            let _ = lock_file.unlock();
            if let Some(m) = &self.metrics {
                m.record_confinement_rejected("cache_key_basis");
            }
            return Err(ExecError::Model(TurtlesError::PathContainment(
                PathContainmentError::SymlinkDetected {
                    path: KEY_BASIS_REL.to_owned(),
                },
            )));
        }

        let write_res = write_and_persist_bytes(&self.cache_root, &basis_abs, &payload);
        let _ = lock_file.unlock();
        drop(lock_file);

        if let Err(err) = write_res {
            if let Some(m) = &self.metrics {
                m.record_atomic_persist_error("cache_key_basis", "key_basis_persist_failed");
            }
            warn!(
                path = %basis_rel,
                artifact = "cache_key_basis",
                reason = %clean_diag(&err.to_string()),
                "failed to persist advisory cache key-basis metadata"
            );
        }
        Ok(())
    }
}

fn validate_existing_confined_dir(
    workspace_root: &Path,
    rel: &WorkspaceRelPath,
    metrics: Option<&CacheMetrics>,
) -> Result<Option<PathBuf>, ExecError> {
    let resolved = match validate_no_symlink_components(workspace_root, rel) {
        Ok(dir) => dir,
        Err(PathContainmentError::NotFound { .. }) => return Ok(None),
        Err(err) => {
            if let Some(m) = metrics {
                m.record_confinement_rejected("cache_dir");
            }
            warn!(
                path = %clean_diag(rel.as_str()),
                artifact = "cache_dir",
                reason = %clean_diag(&err.to_string()),
                "verdict cache directory failed confinement validation"
            );
            return Err(ExecError::Model(TurtlesError::PathContainment(err)));
        }
    };

    let meta = match fs::symlink_metadata(&resolved) {
        Ok(meta) => meta,
        Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(err) => {
            return Err(ExecError::Model(TurtlesError::PathContainment(
                PathContainmentError::Io {
                    path: rel.as_str().to_owned(),
                    kind: err.kind(),
                },
            )));
        }
    };

    if is_symlink_or_reparse(&meta) {
        if let Some(m) = metrics {
            m.record_confinement_rejected("cache_dir");
        }
        let err = PathContainmentError::SymlinkDetected {
            path: rel.as_str().to_owned(),
        };
        warn!(
            path = %clean_diag(rel.as_str()),
            artifact = "cache_dir",
            reason = %clean_diag(&err.to_string()),
            "verdict cache directory failed confinement validation"
        );
        return Err(ExecError::Model(TurtlesError::PathContainment(err)));
    }

    if !meta.file_type().is_dir() {
        if let Some(m) = metrics {
            m.record_confinement_rejected("cache_dir");
        }
        let err = PathContainmentError::NotADirectory {
            path: rel.as_str().to_owned(),
        };
        warn!(
            path = %clean_diag(rel.as_str()),
            artifact = "cache_dir",
            reason = %clean_diag(&err.to_string()),
            "verdict cache directory failed confinement validation"
        );
        return Err(ExecError::Model(TurtlesError::PathContainment(err)));
    }

    Ok(Some(resolved))
}

pub(crate) fn write_and_persist_bytes(dir: &Path, dest: &Path, payload: &[u8]) -> io::Result<()> {
    let mut temp = NamedTempFile::new_in(dir)?;
    temp.as_file_mut().write_all(payload)?;
    temp.as_file_mut().flush()?;
    temp.as_file_mut().sync_all()?;
    // Explicitly close the temp file handle before atomic replacement (Windows requirement).
    let temp_path = temp.into_temp_path();
    temp_path.persist(dest).map_err(|err| err.error)?;
    Ok(())
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct CacheKeyBasis {
    schema_version: u32,
    cache_format_version: u32,
    turtles_version: String,
    rustc_version_blake3: CacheKey,
    toolchain_files_blake3: CacheKey,
    cargo_config_blake3: CacheKey,
    encoded_rustflags_blake3: CacheKey,
    build_config_blake3: CacheKey,
    build_packages_blake3: CacheKey,
    cargo_lock_blake3: CacheKey,
    manifests_blake3: CacheKey,
    build_scripts_blake3: CacheKey,
    path_deps_blake3: CacheKey,
    assets_blake3: CacheKey,
    test_sources_blake3: CacheKey,
    rust_sources_blake3: CacheKey,
    combined_sources_blake3: CacheKey,
}

impl CacheKeyBasis {
    fn from_env(env: &CacheKeyEnvironment) -> Self {
        let mut rustc_hasher = FramedHasher::new("turtles:basis-rustc:v1");
        rustc_hasher
            .update_str(&env.rustc_version_verbose)
            .update_str(&env.target_triple);

        let mut features = env.sorted_cargo_features.clone();
        features.sort();
        let mut build_cfg_hasher = FramedHasher::new("turtles:basis-build-config:v1");
        build_cfg_hasher
            .update_str(&env.cargo_profile)
            .update_u64(features.len() as u64);
        for feature in &features {
            build_cfg_hasher.update_str(feature);
        }

        let build_pkgs: BTreeSet<&str> = env.build_packages.iter().map(String::as_str).collect();
        let mut scope_hasher = FramedHasher::new("turtles:basis-scope:v1");
        scope_hasher.update_u64(build_pkgs.len() as u64);
        for pkg in build_pkgs {
            scope_hasher.update_str(pkg);
        }
        frame_sorted_strings(&mut scope_hasher, &env.exclude_files);
        frame_sorted_strings(&mut scope_hasher, &env.exclude_re);
        frame_sorted_strings(&mut scope_hasher, &env.test_filters);
        frame_sorted_strings(&mut scope_hasher, &env.exclude_tests);

        let cats = &env.source_snapshot.category_digests;
        Self {
            schema_version: KEY_BASIS_SCHEMA_VERSION,
            cache_format_version: env.cache_format_version,
            turtles_version: env.turtles_version.clone(),
            rustc_version_blake3: rustc_hasher.finalize_cache_key(),
            toolchain_files_blake3: cats.toolchain_files_blake3.clone(),
            cargo_config_blake3: cats.cargo_config_blake3.clone(),
            encoded_rustflags_blake3: env.encoded_rustflags_blake3.clone(),
            build_config_blake3: build_cfg_hasher.finalize_cache_key(),
            build_packages_blake3: scope_hasher.finalize_cache_key(),
            cargo_lock_blake3: env.cargo_lock_blake3.clone(),
            manifests_blake3: cats.manifests_blake3.clone(),
            build_scripts_blake3: cats.build_scripts_blake3.clone(),
            path_deps_blake3: cats.path_deps_blake3.clone(),
            assets_blake3: cats.assets_blake3.clone(),
            test_sources_blake3: cats.test_sources_blake3.clone(),
            rust_sources_blake3: cats.rust_sources_blake3.clone(),
            combined_sources_blake3: env.source_snapshot.combined_sources_blake3.clone(),
        }
    }

    fn classify_diff(&self, prior: &Self) -> Option<CacheInvalidationReason> {
        if self.cache_format_version != prior.cache_format_version
            || self.turtles_version != prior.turtles_version
        {
            return Some(CacheInvalidationReason::VersionChanged);
        }
        if self.rustc_version_blake3 != prior.rustc_version_blake3
            || self.toolchain_files_blake3 != prior.toolchain_files_blake3
        {
            return Some(CacheInvalidationReason::ToolchainChanged);
        }
        if self.cargo_config_blake3 != prior.cargo_config_blake3 {
            return Some(CacheInvalidationReason::CargoConfigChanged);
        }
        if self.encoded_rustflags_blake3 != prior.encoded_rustflags_blake3 {
            return Some(CacheInvalidationReason::RustflagsChanged);
        }
        if self.build_config_blake3 != prior.build_config_blake3 {
            return Some(CacheInvalidationReason::BuildConfigChanged);
        }
        if self.build_packages_blake3 != prior.build_packages_blake3 {
            return Some(CacheInvalidationReason::ScopeChanged);
        }
        if self.cargo_lock_blake3 != prior.cargo_lock_blake3 {
            return Some(CacheInvalidationReason::LockfileChanged);
        }
        if self.manifests_blake3 != prior.manifests_blake3 {
            return Some(CacheInvalidationReason::ManifestChanged);
        }
        if self.build_scripts_blake3 != prior.build_scripts_blake3 {
            return Some(CacheInvalidationReason::BuildScriptChanged);
        }
        if self.path_deps_blake3 != prior.path_deps_blake3 {
            return Some(CacheInvalidationReason::PathDependencyChanged);
        }
        if self.assets_blake3 != prior.assets_blake3 {
            return Some(CacheInvalidationReason::AssetChanged);
        }
        if self.rust_sources_blake3 != prior.rust_sources_blake3 {
            return Some(CacheInvalidationReason::SourceChanged);
        }
        if self.test_sources_blake3 != prior.test_sources_blake3 {
            return Some(CacheInvalidationReason::ReachingTestsChanged);
        }
        if self.combined_sources_blake3 != prior.combined_sources_blake3 {
            return Some(CacheInvalidationReason::SourceChanged);
        }
        None
    }

    fn to_json_bytes(&self) -> Result<Vec<u8>, ExecError> {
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
        for (name, key) in [
            ("rustc_version_blake3", &self.rustc_version_blake3),
            ("toolchain_files_blake3", &self.toolchain_files_blake3),
            ("cargo_config_blake3", &self.cargo_config_blake3),
            ("encoded_rustflags_blake3", &self.encoded_rustflags_blake3),
            ("build_config_blake3", &self.build_config_blake3),
            ("build_packages_blake3", &self.build_packages_blake3),
            ("cargo_lock_blake3", &self.cargo_lock_blake3),
            ("manifests_blake3", &self.manifests_blake3),
            ("build_scripts_blake3", &self.build_scripts_blake3),
            ("path_deps_blake3", &self.path_deps_blake3),
            ("assets_blake3", &self.assets_blake3),
            ("test_sources_blake3", &self.test_sources_blake3),
            ("rust_sources_blake3", &self.rust_sources_blake3),
            ("combined_sources_blake3", &self.combined_sources_blake3),
        ] {
            map.insert(name.to_owned(), JsonValue::String(key.as_str().to_owned()));
        }
        let mut bytes = serde_json::to_vec(&JsonValue::Object(map)).map_err(|err| {
            ExecError::Model(TurtlesError::Schema(SchemaError::ParseFailed {
                detail: err.to_string(),
            }))
        })?;
        bytes.push(b'\n');
        Ok(bytes)
    }

    fn from_json_bytes(bytes: &[u8]) -> Result<Self, &'static str> {
        if bytes.len() > MAX_CONFIG_BYTES {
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
        if schema_version != KEY_BASIS_SCHEMA_VERSION {
            return Err("unsupported_schema_version");
        }
        let cache_format_version = take_u32(&mut map, "cache_format_version")?;
        let turtles_version = take_non_empty_string(&mut map, "turtles_version")?;

        let basis = Self {
            schema_version,
            cache_format_version,
            turtles_version,
            rustc_version_blake3: take_cache_key(&mut map, "rustc_version_blake3")?,
            toolchain_files_blake3: take_cache_key(&mut map, "toolchain_files_blake3")?,
            cargo_config_blake3: take_cache_key(&mut map, "cargo_config_blake3")?,
            encoded_rustflags_blake3: take_cache_key(&mut map, "encoded_rustflags_blake3")?,
            build_config_blake3: take_cache_key(&mut map, "build_config_blake3")?,
            build_packages_blake3: take_cache_key(&mut map, "build_packages_blake3")?,
            cargo_lock_blake3: take_cache_key(&mut map, "cargo_lock_blake3")?,
            manifests_blake3: take_cache_key(&mut map, "manifests_blake3")?,
            build_scripts_blake3: take_cache_key(&mut map, "build_scripts_blake3")?,
            path_deps_blake3: take_cache_key(&mut map, "path_deps_blake3")?,
            assets_blake3: take_cache_key(&mut map, "assets_blake3")?,
            test_sources_blake3: take_cache_key(&mut map, "test_sources_blake3")?,
            rust_sources_blake3: take_cache_key(&mut map, "rust_sources_blake3")?,
            combined_sources_blake3: take_cache_key(&mut map, "combined_sources_blake3")?,
        };
        if !map.is_empty() {
            return Err("unknown_field");
        }
        Ok(basis)
    }
}

fn take_u32(map: &mut JsonMap<String, JsonValue>, key: &str) -> Result<u32, &'static str> {
    let raw = map
        .remove(key)
        .and_then(|v| v.as_u64())
        .ok_or("invalid_field")?;
    u32::try_from(raw).map_err(|_| "invalid_field")
}

fn take_non_empty_string(
    map: &mut JsonMap<String, JsonValue>,
    key: &str,
) -> Result<String, &'static str> {
    let s = map
        .remove(key)
        .and_then(|v| match v {
            JsonValue::String(s) => Some(s),
            _ => None,
        })
        .ok_or("invalid_field")?;
    if s.is_empty() {
        return Err("invalid_field");
    }
    Ok(s)
}

fn take_cache_key(
    map: &mut JsonMap<String, JsonValue>,
    key: &str,
) -> Result<CacheKey, &'static str> {
    let s = take_non_empty_string(map, key)?;
    CacheKey::try_from(s).map_err(|_| "invalid_field")
}

fn write_line_and_len(file: &mut fs::File, json_line: &str) -> io::Result<u64> {
    file.write_all(json_line.as_bytes())?;
    file.write_all(b"\n")?;
    file.flush()?;
    Ok(file.metadata()?.len())
}

fn write_and_persist_compacted(
    v1_dir: &Path,
    shard_abs: &Path,
    entries: &BTreeMap<CacheKey, CacheEntry>,
) -> Result<(), (&'static str, io::Error)> {
    let mut temp = match NamedTempFile::new_in(v1_dir) {
        Ok(temp) => temp,
        Err(err) => return Err(("compaction_temp_create_failed", err)),
    };

    for entry in entries.values() {
        #[cfg(feature = "chaos-failpoints")]
        if faultkit::should_fail_write() {
            return Err((
                "injected_write_fault",
                io::Error::other("injected chaos compaction write failure"),
            ));
        }

        let line = match entry.to_json_line() {
            Ok(line) => line,
            Err(err) => {
                return Err((
                    "compaction_serialize_failed",
                    io::Error::other(err.to_string()),
                ));
            }
        };
        if let Err(err) = temp.as_file_mut().write_all(line.as_bytes()) {
            return Err(("compaction_write_failed", err));
        }
        if let Err(err) = temp.as_file_mut().write_all(b"\n") {
            return Err(("compaction_write_failed", err));
        }
    }

    #[cfg(feature = "chaos-failpoints")]
    if faultkit::should_fail_write() {
        return Err((
            "injected_write_fault",
            io::Error::other("injected chaos compaction write failure"),
        ));
    }

    if let Err(err) = temp.as_file_mut().flush() {
        return Err(("compaction_sync_failed", err));
    }
    if let Err(err) = temp.as_file_mut().sync_all() {
        return Err(("compaction_sync_failed", err));
    }

    // Explicitly close the temp file handle before atomic replacement (Windows requirement).
    let temp_path = temp.into_temp_path();
    if let Err(err) = temp_path.persist(shard_abs) {
        return Err(("compaction_persist_failed", err.error));
    }
    Ok(())
}

fn parse_shard_bytes_inner(
    bytes: &[u8],
    shard_rel: &WorkspaceRelPath,
    metrics: Option<&CacheMetrics>,
    quiet: bool,
) -> ShardSnapshot {
    if bytes.is_empty() {
        return ShardSnapshot::default();
    }

    let mut snapshot = ShardSnapshot::default();
    let complete_slice = if let Some(last_nl) = bytes.iter().rposition(|&b| b == b'\n') {
        if last_nl + 1 < bytes.len() {
            snapshot.corrupt_lines += 1;
            if !quiet {
                let corrupt = CacheCorruptError {
                    detail: "truncated trailing NDJSON line discarded".to_owned(),
                };
                if let Some(m) = metrics {
                    m.record_corrupt_line("truncated_tail");
                }
                warn!(
                    path = %shard_rel,
                    "chaos.type" = "truncated_tail",
                    reason = %clean_diag(&corrupt.to_string()),
                    "discarded truncated trailing verdict cache NDJSON line"
                );
            }
        }
        &bytes[..last_nl]
    } else {
        // Entire file lacks a terminating newline (truncated single line from SIGKILL).
        snapshot.corrupt_lines += 1;
        if !quiet {
            let corrupt = CacheCorruptError {
                detail: "truncated trailing NDJSON line discarded".to_owned(),
            };
            if let Some(m) = metrics {
                m.record_corrupt_line("truncated_tail");
            }
            warn!(
                path = %shard_rel,
                "chaos.type" = "truncated_tail",
                reason = %clean_diag(&corrupt.to_string()),
                "discarded truncated verdict cache NDJSON shard without newline"
            );
        }
        return snapshot;
    };

    for raw_line in complete_slice.split(|&b| b == b'\n') {
        let line = raw_line.strip_suffix(b"\r").unwrap_or(raw_line);
        if line.is_empty() {
            continue;
        }
        snapshot.total_lines += 1;
        match CacheEntry::from_json_line(line) {
            Ok(entry) => {
                snapshot.entries.insert(entry.cache_key.clone(), entry);
            }
            Err(err) => {
                snapshot.corrupt_lines += 1;
                if !quiet {
                    let corrupt = CacheCorruptError {
                        detail: err.to_string(),
                    };
                    let chaos_type = match &err {
                        SchemaError::ParseFailed { detail }
                            if detail.contains("recursion limit") =>
                        {
                            if let Some(m) = metrics {
                                m.record_json_depth_limit_rejected("cache_ndjson");
                            }
                            "json_depth_limit"
                        }
                        SchemaError::InputTooLarge { .. } => "oversized_line",
                        SchemaError::UnsupportedSchemaVersion { .. } => {
                            "unsupported_schema_version"
                        }
                        SchemaError::InvariantViolation { .. } => "uncacheable_verdict",
                        _ => "corrupt_line",
                    };
                    if let Some(m) = metrics {
                        m.record_corrupt_line(chaos_type);
                    }
                    warn!(
                        path = %shard_rel,
                        "chaos.type" = chaos_type,
                        schema_version = u64::from(CACHE_ENTRY_SCHEMA_VERSION),
                        reason = %clean_diag(&corrupt.to_string()),
                        "discarded corrupt verdict cache NDJSON line; falling back to cache miss"
                    );
                }
            }
        }
    }

    snapshot
}

fn current_utc_rfc3339() -> Rfc3339Utc {
    let duration = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or(Duration::ZERO);
    let secs = duration.as_secs();
    let days = (secs / 86_400) as i64;
    let rem = secs % 86_400;
    let hour = rem / 3_600;
    let minute = (rem % 3_600) / 60;
    let second = rem % 60;

    // Civil date from Unix epoch days (Howard Hinnant algorithm).
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = y + i64::from(month <= 2);

    let formatted = format!("{year:04}-{month:02}-{day:02}T{hour:02}:{minute:02}:{second:02}Z");
    Rfc3339Utc::try_from(formatted)
        .expect("Howard Hinnant UTC formatter always produces a valid RFC 3339 timestamp")
}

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
        let store = VerdictCacheStore::open(&workspace.root, cache_dir, metrics.clone())?;
        let prior_basis = store.load_key_basis()?;
        let cargo_lock_blake3 = hash_normalized_cargo_lock(workspace, scratch_workspace_root)?;
        let source_snapshot =
            hash_workspace_and_sibling_sources(workspace, cache_dir, output_dir, metrics.as_ref())?;

        let mut member_dir_prefixes = BTreeMap::new();
        for member in &workspace.members {
            let prefix = match member.manifest_rel.parent() {
                Some(p) => p.as_str().to_owned(),
                None => String::new(),
            };
            member_dir_prefixes.insert(member.name.clone(), prefix);
        }

        let env = CacheKeyEnvironment {
            cache_format_version: CACHE_FORMAT_VERSION,
            turtles_version: env!("CARGO_PKG_VERSION").to_owned(),
            rustc_version_verbose,
            target_triple,
            cargo_profile: cargo_profile.to_owned(),
            sorted_cargo_features,
            encoded_rustflags_blake3,
            cargo_lock_blake3,
            source_snapshot,
            member_dir_prefixes,
            build_packages: Vec::new(),
            exclude_files: Vec::new(),
            exclude_re: Vec::new(),
            test_filters: Vec::new(),
            exclude_tests: Vec::new(),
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

    /// Attaches canonical sorted unique build packages to this session's cache key
    /// environment so scoped runs isolate cache entries cleanly from unscoped runs.
    pub fn with_build_packages(mut self, packages: Vec<String>) -> Self {
        let canonical: BTreeSet<String> = packages.into_iter().collect();
        self.env.build_packages = canonical.into_iter().collect();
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
    use std::sync::{Arc, Weak};
    use std::time::Duration;

    use opentelemetry::metrics::MeterProvider as _;
    use opentelemetry_sdk::error::OTelSdkResult;
    use opentelemetry_sdk::metrics::data::{AggregatedMetrics, MetricData, ResourceMetrics};
    use opentelemetry_sdk::metrics::reader::MetricReader;
    use opentelemetry_sdk::metrics::{
        InstrumentKind, ManualReader, Pipeline, SdkMeterProvider, Temporality,
    };
    use proptest::prelude::*;
    use turtles_model::{
        CACHE_ENTRY_SCHEMA_VERSION, CacheEntry, CacheKey, CanonicalTestKey, Fingerprint,
        MAX_NDJSON_LINE_BYTES, MutantId, PathContainmentError, ReachGraph, Rfc3339Utc,
        TurtlesError, Verdict, WorkspaceRelPath,
    };

    use super::{
        CACHE_FORMAT_VERSION, COMPACTION_BLOAT_FACTOR, COMPACTION_MIN_LINES,
        CacheInvalidationReason, CacheKeyBasis, CacheKeyEnvironment, CacheMetrics,
        CacheShardDescriptor, SourceCategoryDigests, VerdictCacheSession, VerdictCacheStore,
        cargo_target_rustflags_env_name, compute_verdict_cache_key,
        hash_effective_rustflags_values, hash_normalized_cargo_lock,
        hash_normalized_cargo_lock_str, hash_reaching_test_inputs,
        hash_workspace_and_sibling_sources, parse_rustc_host_triple, query_rustc_version_verbose,
        shard_for_workspace_file, verdict_label,
    };
    use crate::baseline::DiscoveredBaselineTest;
    use crate::execute::MutantDescriptor;
    use crate::workspace::{
        ExcludedTargets, MutationTarget, SiblingDependency, TargetKind, TargetWorkspace,
        WorkspaceMember,
    };
    use crate::{CancellationToken, ExecError};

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

    fn sample_workspace(root: &std::path::Path) -> TargetWorkspace {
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
            has_lockfile: true,
            members: vec![WorkspaceMember {
                name: "demo".to_owned(),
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
            }],
            siblings: Vec::new(),
        }
    }

    fn sample_entry(key_char: char, verdict: Verdict) -> CacheEntry {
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
    fn rustflags_cargo_lock_and_rustc_parsing_are_conservative_and_deterministic() {
        assert_eq!(
            cargo_target_rustflags_env_name("x86_64-unknown-linux-gnu"),
            "CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_RUSTFLAGS"
        );
        let k0 =
            hash_effective_rustflags_values("x86_64-unknown-linux-gnu", None, None, None, None);
        let k1 = hash_effective_rustflags_values(
            "x86_64-unknown-linux-gnu",
            Some("-C\x1fopt-level=2"),
            None,
            None,
            None,
        );
        let k2 = hash_effective_rustflags_values(
            "x86_64-unknown-linux-gnu",
            None,
            Some("-C opt-level=2"),
            None,
            None,
        );
        let k3 = hash_effective_rustflags_values(
            "x86_64-unknown-linux-gnu",
            None,
            None,
            Some("-C debuginfo=1"),
            None,
        );
        let k4 = hash_effective_rustflags_values(
            "x86_64-unknown-linux-gnu",
            None,
            None,
            None,
            Some("-C target-cpu=native"),
        );
        assert_eq!(
            BTreeSet::from([k0, k1, k2, k3, k4]).len(),
            5,
            "every distinct rustflags env source must produce a distinct digest"
        );

        let lock_plain = r#"
version = 4

[[package]]
name = "demo"
version = "0.1.0"
dependencies = [
 "alpha",
]

[[package]]
name = "alpha"
version = "1.0.0"
"#;
        let lock_with_runtime = r#"
version = 4

[[package]]
name = "__turtles_runtime"
version = "0.1.0"

[[package]]
name = "alpha"
version = "1.0.0"

[[package]]
name = "demo"
version = "0.1.0"
dependencies = [
 "__turtles_runtime 0.1.0",
 "alpha",
 "__turtles_runtime",
]
"#;
        let lock_changed_dep = lock_plain.replace("1.0.0", "1.0.1");
        assert_eq!(
            hash_normalized_cargo_lock_str(lock_plain).unwrap(),
            hash_normalized_cargo_lock_str(lock_with_runtime).unwrap()
        );
        assert_ne!(
            hash_normalized_cargo_lock_str(lock_plain).unwrap(),
            hash_normalized_cargo_lock_str(&lock_changed_dep).unwrap()
        );
        assert!(hash_normalized_cargo_lock_str("not valid toml = [").is_err());

        assert_eq!(
            parse_rustc_host_triple(
                "rustc 1.89.0\nhost: x86_64-unknown-linux-gnu\nrelease: 1.89.0"
            )
            .unwrap(),
            "x86_64-unknown-linux-gnu"
        );
        assert!(parse_rustc_host_triple("rustc 1.89.0\nrelease: 1.89.0").is_err());

        let dir = tempfile::tempdir().unwrap();
        let cancel = CancellationToken::new();
        let (verbose, triple) = query_rustc_version_verbose(dir.path(), &cancel).unwrap();
        assert!(verbose.contains("rustc"));
        assert!(!triple.is_empty());

        cancel.cancel();
        assert!(matches!(
            query_rustc_version_verbose(dir.path(), &cancel),
            Err(ExecError::Cancelled)
        ));
    }

    #[test]
    fn source_hashing_skips_target_git_cache_and_output_and_rejects_symlinks() {
        let root = tempfile::tempdir().unwrap();
        let sibling_dir = tempfile::tempdir().unwrap();
        let mut ws = sample_workspace(root.path());
        fs::create_dir_all(sibling_dir.path().join("src")).unwrap();
        fs::write(
            sibling_dir.path().join("src/lib.rs"),
            "pub fn sib() -> i32 { 1 }\n",
        )
        .unwrap();
        ws.siblings.push(SiblingDependency {
            slug: "00-sib".to_owned(),
            name: "sib".to_owned(),
            source_root: sibling_dir.path().to_path_buf(),
        });

        let cache_dir = WorkspaceRelPath::try_from(".turtles/cache").unwrap();
        let output_dir = WorkspaceRelPath::try_from("custom/out").unwrap();

        let snap_before =
            hash_workspace_and_sibling_sources(&ws, &cache_dir, &output_dir, None).unwrap();

        // Writing into target/, .git/, cache_dir, and output_dir must NOT change source hash.
        fs::create_dir_all(root.path().join("target/debug")).unwrap();
        fs::write(root.path().join("target/debug/junk"), b"x").unwrap();
        fs::create_dir_all(root.path().join(".git/objects")).unwrap();
        fs::write(root.path().join(".git/HEAD"), b"ref").unwrap();
        fs::create_dir_all(root.path().join(".turtles/cache/v1")).unwrap();
        fs::write(root.path().join(".turtles/cache/v1/a.ndjson"), b"{}\n").unwrap();
        fs::create_dir_all(root.path().join("custom/out")).unwrap();
        fs::write(root.path().join("custom/out/diagnostics.jsonl"), b"{}\n").unwrap();
        fs::create_dir_all(root.path().join(".turtles/output")).unwrap();
        fs::write(root.path().join(".turtles/output/report.json"), b"{}\n").unwrap();

        let snap_after_excluded =
            hash_workspace_and_sibling_sources(&ws, &cache_dir, &output_dir, None).unwrap();
        assert_eq!(
            snap_before.combined_sources_blake3,
            snap_after_excluded.combined_sources_blake3
        );

        // Editing sibling source MUST change combined hash.
        fs::write(
            sibling_dir.path().join("src/lib.rs"),
            "pub fn sib() -> i32 { 2 }\n",
        )
        .unwrap();
        let snap_after_sib =
            hash_workspace_and_sibling_sources(&ws, &cache_dir, &output_dir, None).unwrap();
        assert_ne!(
            snap_before.combined_sources_blake3,
            snap_after_sib.combined_sources_blake3
        );

        // Without workspace Cargo.lock, fallback to scratch Cargo.lock or sentinel works.
        ws.has_lockfile = false;
        let sentinel_lock = hash_normalized_cargo_lock(&ws, None).unwrap();
        let from_scratch = hash_normalized_cargo_lock(&ws, Some(root.path())).unwrap();
        assert_ne!(sentinel_lock, from_scratch);

        #[cfg(unix)]
        {
            use std::os::unix::fs::symlink;
            let reader = TestManualReader::new();
            let provider = SdkMeterProvider::builder()
                .with_reader(reader.clone())
                .build();
            let metrics = CacheMetrics::new(&provider.meter("turtles-exec"));
            symlink(
                root.path().join("Cargo.toml"),
                root.path().join("src/link.rs"),
            )
            .unwrap();
            let err =
                hash_workspace_and_sibling_sources(&ws, &cache_dir, &output_dir, Some(&metrics))
                    .unwrap_err();
            assert!(matches!(
                err,
                ExecError::Model(TurtlesError::PathContainment(
                    PathContainmentError::SymlinkDetected { .. }
                ))
            ));
            assert_eq!(
                collect_counter_sum(&reader, "storage.confinement.rejected_total"),
                1
            );
        }
    }

    #[test]
    fn shard_load_recovers_from_corruption_and_compacts_atomically() {
        let root = tempfile::tempdir().unwrap();
        let reader = TestManualReader::new();
        let provider = SdkMeterProvider::builder()
            .with_reader(reader.clone())
            .build();
        let metrics = CacheMetrics::new(&provider.meter("turtles-exec"));
        let cache_rel = WorkspaceRelPath::try_from(".turtles/cache").unwrap();
        let store = VerdictCacheStore::open(root.path(), &cache_rel, Some(metrics)).unwrap();
        let shard = CacheShardDescriptor::new("demo", "lib", "demo");

        // Empty shard loads cleanly.
        assert!(store.load_shard(&shard).unwrap().entries.is_empty());

        // Non-cacheable verdicts are never written.
        let timeout_entry = sample_entry('1', Verdict::Timeout);
        let skipped = store
            .append_and_maybe_compact(&shard, &timeout_entry)
            .unwrap();
        assert!(!skipped.written);

        // Write valid entry, then append corrupt, unknown-field, bad-version, deep, oversized, and truncated tail lines.
        let valid_a = sample_entry('a', Verdict::Caught);
        let res_a = store.append_and_maybe_compact(&shard, &valid_a).unwrap();
        assert!(res_a.written);
        assert!(!res_a.compacted);

        let shard_abs = shard.shard_rel_path().to_confined_path(store.cache_root());
        let mut raw = fs::read(&shard_abs).unwrap();
        raw.extend_from_slice(b"{not-valid-json\n");
        let unknown_line = valid_a.to_json_line().unwrap().replacen(
            "\"duration_ms\":12",
            "\"duration_ms\":12,\"rogue\":1",
            1,
        );
        raw.extend_from_slice(unknown_line.as_bytes());
        raw.push(b'\n');
        let bad_ver = serde_json::to_string(&CacheEntry {
            schema_version: 99,
            ..valid_a.clone()
        })
        .unwrap();
        raw.extend_from_slice(bad_ver.as_bytes());
        raw.push(b'\n');
        let deep = format!("{}{}\n", "[".repeat(140), "]".repeat(140));
        raw.extend_from_slice(deep.as_bytes());
        let oversized = format!("{}\n", " ".repeat(MAX_NDJSON_LINE_BYTES + 8));
        raw.extend_from_slice(oversized.as_bytes());
        let uncacheable = serde_json::to_string(&timeout_entry).unwrap();
        raw.extend_from_slice(uncacheable.as_bytes());
        raw.push(b'\n');
        raw.extend_from_slice(b"{\"schema_version\":1,\"truncated_tail\":");
        fs::write(&shard_abs, &raw).unwrap();

        let loaded = store.load_shard(&shard).unwrap();
        assert_eq!(loaded.entries.len(), 1);
        assert_eq!(loaded.entries.get(&valid_a.cache_key), Some(&valid_a));
        assert_eq!(loaded.corrupt_lines, 7);
        assert_eq!(
            collect_counter_sum(&reader, "cache.corrupt_line_discarded_total"),
            7
        );
        assert_eq!(
            collect_counter_sum(&reader, "json.depth_limit.rejected_total"),
            1
        );

        // Build >= 1024 lines with > 2x bloat to trigger automatic compaction on append.
        let mut bloated = String::new();
        let line_a = valid_a.to_json_line().unwrap();
        for _ in 0..COMPACTION_MIN_LINES {
            bloated.push_str(&line_a);
            bloated.push('\n');
        }
        fs::write(&shard_abs, bloated).unwrap();

        let valid_b = sample_entry('b', Verdict::Missed);
        let appended = store.append_and_maybe_compact(&shard, &valid_b).unwrap();
        assert!(appended.written);
        assert!(appended.compacted);
        assert!(!appended.persist_error);
        assert_eq!(appended.lines_before, COMPACTION_MIN_LINES + 1);
        assert_eq!(appended.lines_after, 2);
        assert_eq!(appended.live_keys, 2);
        assert!(COMPACTION_BLOAT_FACTOR * appended.live_keys < appended.lines_before);
        assert_eq!(collect_counter_sum(&reader, "cache.compact_total"), 1);

        let after_compact = store.load_shard(&shard).unwrap();
        assert_eq!(after_compact.total_lines, 2);
        assert_eq!(after_compact.entries.len(), 2);
    }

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
        assert!(super::hash_effective_rustflags("x86_64-unknown-linux-gnu").is_ok());

        let no_compact = session.store().compact_shard(&shard, false).unwrap();
        assert!(!no_compact.compacted);
        let forced = session.store().compact_shard(&shard, true).unwrap();
        assert!(forced.compacted);
        assert!(!forced.persist_error);

        // Persisting onto a directory triggers compaction_persist_failed cleanly without crashing.
        let bad_dir = root.path().join("persist_target_dir");
        fs::create_dir(&bad_dir).unwrap();
        let persist_err = super::write_and_persist_compacted(
            session.store().v1_dir(),
            &bad_dir,
            &BTreeMap::new(),
        );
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

    proptest! {
        #[test]
        fn proptest_verdict_cache_key_is_deterministic_and_collision_resistant(
            op_a in "[+\\-*/=!<>]{1,4}",
            rep_a in "[+\\-*/=!<>]{1,4}",
            op_b in "[+\\-*/=!<>]{1,4}",
            rep_b in "[+\\-*/=!<>]{1,4}",
        ) {
            let dummy = CacheKey::try_from("1".repeat(64)).unwrap();
            let fp = Fingerprint::try_from("2".repeat(64)).unwrap();
            let env = CacheKeyEnvironment {
                cache_format_version: CACHE_FORMAT_VERSION,
                turtles_version: "0.1.0".to_owned(),
                rustc_version_verbose: "rustc 1.89.0".to_owned(),
                target_triple: "x86_64-unknown-linux-gnu".to_owned(),
                cargo_profile: "test".to_owned(),
                sorted_cargo_features: vec!["a".to_owned(), "b".to_owned()],
                encoded_rustflags_blake3: dummy.clone(),
                cargo_lock_blake3: dummy.clone(),
                source_snapshot: super::WorkspaceSourceSnapshot {
                    combined_sources_blake3: dummy.clone(),
                    workspace_file_hashes: BTreeMap::new(),
                    sibling_file_hashes: BTreeMap::new(),
                    category_digests: SourceCategoryDigests::default(),
                },
                member_dir_prefixes: BTreeMap::new(),
                build_packages: Vec::new(),
                exclude_files: Vec::new(),
                exclude_re: Vec::new(),
                test_filters: Vec::new(),
                exclude_tests: Vec::new(),
            };
            let k1 = compute_verdict_cache_key(&env, &fp, &op_a, &rep_a, &dummy, &dummy);
            let k1_again = compute_verdict_cache_key(&env, &fp, &op_a, &rep_a, &dummy, &dummy);
            prop_assert_eq!(&k1, &k1_again);
            if op_a != op_b || rep_a != rep_b {
                let k2 = compute_verdict_cache_key(&env, &fp, &op_b, &rep_b, &dummy, &dummy);
                prop_assert_ne!(k1, k2);
            }
        }
    }

    #[test]
    fn cache_key_basis_codec_and_invalidation_reasons_cover_all_variants_and_rejections() {
        let all_reasons = [
            (CacheInvalidationReason::None, "none"),
            (CacheInvalidationReason::ColdMiss, "cold_miss"),
            (CacheInvalidationReason::VersionChanged, "version_changed"),
            (
                CacheInvalidationReason::ToolchainChanged,
                "toolchain_changed",
            ),
            (
                CacheInvalidationReason::CargoConfigChanged,
                "cargo_config_changed",
            ),
            (
                CacheInvalidationReason::RustflagsChanged,
                "rustflags_changed",
            ),
            (
                CacheInvalidationReason::BuildConfigChanged,
                "build_config_changed",
            ),
            (CacheInvalidationReason::ScopeChanged, "scope_changed"),
            (CacheInvalidationReason::LockfileChanged, "lockfile_changed"),
            (CacheInvalidationReason::ManifestChanged, "manifest_changed"),
            (
                CacheInvalidationReason::BuildScriptChanged,
                "build_script_changed",
            ),
            (
                CacheInvalidationReason::PathDependencyChanged,
                "path_dependency_changed",
            ),
            (CacheInvalidationReason::AssetChanged, "asset_changed"),
            (CacheInvalidationReason::SourceChanged, "source_changed"),
            (
                CacheInvalidationReason::ReachingTestsChanged,
                "reaching_tests_changed",
            ),
            (
                CacheInvalidationReason::CorruptShardFallback,
                "corrupt_shard_fallback",
            ),
            (CacheInvalidationReason::KeyChanged, "key_changed"),
        ];
        for (reason, label) in all_reasons {
            assert_eq!(reason.as_str(), label);
        }

        let k_a = CacheKey::try_from("a".repeat(64)).unwrap();
        let k_b = CacheKey::try_from("b".repeat(64)).unwrap();
        let base = CacheKeyBasis {
            schema_version: 1,
            cache_format_version: 1,
            turtles_version: "0.1.5".to_owned(),
            rustc_version_blake3: k_a.clone(),
            toolchain_files_blake3: k_a.clone(),
            cargo_config_blake3: k_a.clone(),
            encoded_rustflags_blake3: k_a.clone(),
            build_config_blake3: k_a.clone(),
            build_packages_blake3: k_a.clone(),
            cargo_lock_blake3: k_a.clone(),
            manifests_blake3: k_a.clone(),
            build_scripts_blake3: k_a.clone(),
            path_deps_blake3: k_a.clone(),
            assets_blake3: k_a.clone(),
            test_sources_blake3: k_a.clone(),
            rust_sources_blake3: k_a.clone(),
            combined_sources_blake3: k_a.clone(),
        };

        let raw = base.to_json_bytes().unwrap();
        assert_eq!(CacheKeyBasis::from_json_bytes(&raw).unwrap(), base);

        // Fail-closed rejection cases for strict closed-field JSON codec.
        assert_eq!(
            CacheKeyBasis::from_json_bytes(&vec![b' '; turtles_model::MAX_CONFIG_BYTES + 1]),
            Err("oversized")
        );
        let deep = format!("{}{}", "[".repeat(135), "]".repeat(135));
        assert_eq!(
            CacheKeyBasis::from_json_bytes(deep.as_bytes()),
            Err("depth_limit")
        );
        assert_eq!(
            CacheKeyBasis::from_json_bytes(b"{bad json"),
            Err("invalid_json")
        );
        assert_eq!(CacheKeyBasis::from_json_bytes(b"[]"), Err("not_object"));
        let bad_ver = String::from_utf8(raw.clone())
            .unwrap()
            .replace("\"schema_version\":1", "\"schema_version\":2");
        assert_eq!(
            CacheKeyBasis::from_json_bytes(bad_ver.as_bytes()),
            Err("unsupported_schema_version")
        );
        let unknown = String::from_utf8(raw.clone()).unwrap().replacen(
            "\"schema_version\":1",
            "\"schema_version\":1,\"rogue\":true",
            1,
        );
        assert_eq!(
            CacheKeyBasis::from_json_bytes(unknown.as_bytes()),
            Err("unknown_field")
        );
        let empty_ver = String::from_utf8(raw.clone())
            .unwrap()
            .replace("\"turtles_version\":\"0.1.5\"", "\"turtles_version\":\"\"");
        assert_eq!(
            CacheKeyBasis::from_json_bytes(empty_ver.as_bytes()),
            Err("invalid_field")
        );
        let bad_key = String::from_utf8(raw).unwrap().replace(
            &format!("\"manifests_blake3\":\"{}\"", k_a.as_str()),
            "\"manifests_blake3\":\"not-hex\"",
        );
        assert_eq!(
            CacheKeyBasis::from_json_bytes(bad_key.as_bytes()),
            Err("invalid_field")
        );

        // Classify every single diff dimension cleanly.
        assert_eq!(base.classify_diff(&base), None);
        let mut diff = base.clone();
        diff.turtles_version = "0.2.0".to_owned();
        assert_eq!(
            diff.classify_diff(&base),
            Some(CacheInvalidationReason::VersionChanged)
        );
        type BasisMutator = fn(&mut CacheKeyBasis, CacheKey);
        let cases: Vec<(BasisMutator, CacheInvalidationReason)> = vec![
            (
                |b, k| b.rustc_version_blake3 = k,
                CacheInvalidationReason::ToolchainChanged,
            ),
            (
                |b, k| b.toolchain_files_blake3 = k,
                CacheInvalidationReason::ToolchainChanged,
            ),
            (
                |b, k| b.cargo_config_blake3 = k,
                CacheInvalidationReason::CargoConfigChanged,
            ),
            (
                |b, k| b.encoded_rustflags_blake3 = k,
                CacheInvalidationReason::RustflagsChanged,
            ),
            (
                |b, k| b.build_config_blake3 = k,
                CacheInvalidationReason::BuildConfigChanged,
            ),
            (
                |b, k| b.build_packages_blake3 = k,
                CacheInvalidationReason::ScopeChanged,
            ),
            (
                |b, k| b.cargo_lock_blake3 = k,
                CacheInvalidationReason::LockfileChanged,
            ),
            (
                |b, k| b.manifests_blake3 = k,
                CacheInvalidationReason::ManifestChanged,
            ),
            (
                |b, k| b.build_scripts_blake3 = k,
                CacheInvalidationReason::BuildScriptChanged,
            ),
            (
                |b, k| b.path_deps_blake3 = k,
                CacheInvalidationReason::PathDependencyChanged,
            ),
            (
                |b, k| b.assets_blake3 = k,
                CacheInvalidationReason::AssetChanged,
            ),
            (
                |b, k| b.rust_sources_blake3 = k,
                CacheInvalidationReason::SourceChanged,
            ),
            (
                |b, k| b.test_sources_blake3 = k,
                CacheInvalidationReason::ReachingTestsChanged,
            ),
            (
                |b, k| b.combined_sources_blake3 = k,
                CacheInvalidationReason::SourceChanged,
            ),
        ];
        for (mutate, expected) in cases {
            let mut next = base.clone();
            mutate(&mut next, k_b.clone());
            assert_eq!(next.classify_diff(&base), Some(expected));
        }

        // Corrupt key-basis.json degrades fail-safe to None without blocking runs.
        let dir = tempfile::tempdir().unwrap();
        let reader = TestManualReader::new();
        let provider = SdkMeterProvider::builder()
            .with_reader(reader.clone())
            .build();
        let metrics = CacheMetrics::new(&provider.meter("turtles-exec"));
        let store = VerdictCacheStore::open(
            dir.path(),
            &WorkspaceRelPath::try_from(".turtles/cache").unwrap(),
            Some(metrics),
        )
        .unwrap();
        let basis_path = store.cache_root().join("key-basis.json");
        fs::write(
            &basis_path,
            format!("{}{}", "[".repeat(135), "]".repeat(135)),
        )
        .unwrap();
        assert!(store.load_key_basis().unwrap().is_none());
        assert_eq!(
            collect_counter_sum(&reader, "json.depth_limit.rejected_total"),
            1
        );
        store.persist_key_basis(&base).unwrap();
        assert_eq!(store.load_key_basis().unwrap(), Some(base));
    }

    #[test]
    fn open_existing_readonly_and_load_shard_quiet_preserve_zero_write_and_zero_double_count() {
        let dir = tempfile::tempdir().unwrap();
        let reader = TestManualReader::new();
        let provider = SdkMeterProvider::builder()
            .with_reader(reader.clone())
            .build();
        let metrics = CacheMetrics::new(&provider.meter("turtles-exec"));
        let cache_rel = WorkspaceRelPath::try_from(".turtles/cache").unwrap();

        assert!(
            VerdictCacheStore::open_existing_readonly(
                dir.path(),
                &cache_rel,
                Some(metrics.clone())
            )
            .unwrap()
            .is_none()
        );
        assert!(
            !dir.path().join(".turtles").exists(),
            "open_existing_readonly must never create missing cache directories"
        );

        // Cache dir exists without v1 -> still Ok(None) and zero writes.
        fs::create_dir_all(dir.path().join(".turtles/cache")).unwrap();
        assert!(
            VerdictCacheStore::open_existing_readonly(
                dir.path(),
                &cache_rel,
                Some(metrics.clone())
            )
            .unwrap()
            .is_none()
        );
        assert!(!dir.path().join(".turtles/cache/v1").exists());

        // Non-directory v1 fails closed and increments confinement_rejected_total.
        fs::write(dir.path().join(".turtles/cache/v1"), b"not-a-dir").unwrap();
        let err = VerdictCacheStore::open_existing_readonly(
            dir.path(),
            &cache_rel,
            Some(metrics.clone()),
        )
        .unwrap_err();
        assert!(matches!(
            err,
            ExecError::Model(TurtlesError::PathContainment(
                PathContainmentError::NotADirectory { .. }
            ))
        ));
        assert_eq!(
            collect_counter_sum(&reader, "storage.confinement.rejected_total"),
            1
        );

        // Clean v1 + corrupt shard: load_shard_quiet reports corrupt_lines > 0 with 0 metrics.
        fs::remove_file(dir.path().join(".turtles/cache/v1")).unwrap();
        let store = VerdictCacheStore::open(dir.path(), &cache_rel, Some(metrics.clone())).unwrap();
        let ro_store = VerdictCacheStore::open_existing_readonly(
            dir.path(),
            &cache_rel,
            Some(metrics.clone()),
        )
        .unwrap()
        .expect("existing readonly store");
        let shard = CacheShardDescriptor::new("demo", "lib", "demo");
        let shard_abs = store.cache_root().join(shard.shard_rel_path().as_str());
        fs::write(&shard_abs, "{corrupt}\n{\"truncated\":").unwrap();

        let quiet_snap = ro_store.load_shard_quiet(&shard).unwrap();
        assert_eq!(quiet_snap.corrupt_lines, 2);
        assert_eq!(
            collect_counter_sum(&reader, "cache.corrupt_line_discarded_total"),
            0,
            "load_shard_quiet must not emit corrupt_line_discarded_total"
        );

        let loud_snap = store.load_shard(&shard).unwrap();
        assert_eq!(loud_snap.corrupt_lines, 2);
        assert_eq!(
            collect_counter_sum(&reader, "cache.corrupt_line_discarded_total"),
            2
        );

        // Non-directory cache_dir itself fails closed.
        let file_cache_rel = WorkspaceRelPath::try_from("cache-file").unwrap();
        fs::write(dir.path().join("cache-file"), b"nope").unwrap();
        assert!(matches!(
            VerdictCacheStore::open_existing_readonly(
                dir.path(),
                &file_cache_rel,
                Some(metrics.clone())
            ),
            Err(ExecError::Model(TurtlesError::PathContainment(
                PathContainmentError::NotADirectory { .. }
            )))
        ));

        #[cfg(unix)]
        {
            use std::os::unix::fs::symlink;
            let outside = tempfile::tempdir().unwrap();
            let link_rel = WorkspaceRelPath::try_from("linked-cache").unwrap();
            symlink(outside.path(), dir.path().join("linked-cache")).unwrap();
            assert!(matches!(
                VerdictCacheStore::open_existing_readonly(dir.path(), &link_rel, Some(metrics)),
                Err(ExecError::Model(TurtlesError::PathContainment(
                    PathContainmentError::SymlinkDetected { .. }
                )))
            ));
        }
    }

    fn make_metrics_pair() -> (TestManualReader, SdkMeterProvider, CacheMetrics) {
        let reader = TestManualReader::new();
        let provider = SdkMeterProvider::builder()
            .with_reader(reader.clone())
            .build();
        let metrics = CacheMetrics::new(&provider.meter("turtles-exec"));
        (reader, provider, metrics)
    }

    #[cfg(unix)]
    struct RestoreModeGuard {
        path: PathBuf,
        mode: u32,
    }

    #[cfg(unix)]
    impl Drop for RestoreModeGuard {
        fn drop(&mut self) {
            use std::os::unix::fs::PermissionsExt;
            let _ = fs::set_permissions(&self.path, fs::Permissions::from_mode(self.mode));
        }
    }

    #[test]
    fn shard_for_workspace_file_covers_root_bin_lib_tiebreak_prefix_and_fallbacks() {
        let dir = tempfile::tempdir().unwrap();
        let mut ws = sample_workspace(dir.path());
        ws.members = vec![
            WorkspaceMember {
                name: "multi".to_owned(),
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
            },
            WorkspaceMember {
                name: "disjoint".to_owned(),
                manifest_rel: WorkspaceRelPath::try_from("disjoint/Cargo.toml").unwrap(),
                targets: vec![MutationTarget {
                    name: "only_sub".to_owned(),
                    kind: TargetKind::Bin,
                    rel_path: WorkspaceRelPath::try_from("disjoint/src/main.rs").unwrap(),
                }],
                extra_target_paths: Vec::new(),
                excluded: ExcludedTargets::default(),
                harness_false_targets: BTreeSet::new(),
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

    #[test]
    fn cargo_lock_toml_variants_runtime_dep_forms_and_error_paths() {
        // Exercises Integer, Float, Boolean, Datetime, Array, Table, non-table package skip,
        // versioned runtime dep stripping, and non-runtime prefix preservation.
        let lock_with_runtime = r#"
version = 4
package = [
  "not-a-table",
  { name = "__turtles_runtime", version = "0.1.0" },
  { name = "app", version = "0.1.0", dependencies = ["__turtles_runtime 0.1.0", "__turtles_runtime_peer", "serde"] }
]

[metadata]
count = 42
ratio = 3.5
enabled = true
built = 2026-12-05T00:00:00Z
tags = ["x", 1, false]
"#;
        let lock_clean = r#"
version = 4
package = [
  { name = "app", version = "0.1.0", dependencies = ["serde", "__turtles_runtime_peer"] }
]

[metadata]
count = 42
ratio = 3.5
enabled = true
built = 2026-12-05T00:00:00Z
tags = ["x", 1, false]
"#;
        assert_eq!(
            hash_normalized_cargo_lock_str(lock_with_runtime).unwrap(),
            hash_normalized_cargo_lock_str(lock_clean).unwrap()
        );
        // Lockfile without any `package` array hashes cleanly.
        assert!(hash_normalized_cargo_lock_str("version = 4\n").is_ok());
        // Invalid TOML returns WorkspaceDiscovery error.
        assert!(matches!(
            hash_normalized_cargo_lock_str("not = [valid"),
            Err(ExecError::WorkspaceDiscovery { .. })
        ));

        // File-level error branches in hash_normalized_cargo_lock.
        let dir = tempfile::tempdir().unwrap();
        let mut ws = sample_workspace(dir.path());

        // 1. Missing lockfile when has_lockfile = true -> PathContainment.
        fs::remove_file(dir.path().join("Cargo.lock")).unwrap();
        assert!(matches!(
            hash_normalized_cargo_lock(&ws, None),
            Err(ExecError::Model(TurtlesError::PathContainment(_)))
        ));

        // 2. Oversized sparse Cargo.lock -> WorkspaceDiscovery limit error.
        let big = fs::File::create(dir.path().join("Cargo.lock")).unwrap();
        big.set_len(super::MAX_REACH_FILE_BYTES as u64 + 1).unwrap();
        drop(big);
        assert!(matches!(
            hash_normalized_cargo_lock(&ws, None),
            Err(ExecError::WorkspaceDiscovery { .. })
        ));

        // 3. Invalid UTF-8 Cargo.lock -> WorkspaceDiscovery UTF-8 error.
        fs::write(dir.path().join("Cargo.lock"), [0xff, 0xfe, 0x00]).unwrap();
        assert!(matches!(
            hash_normalized_cargo_lock(&ws, None),
            Err(ExecError::WorkspaceDiscovery { .. })
        ));

        // 4. has_lockfile = false with scratch fallback absent vs present.
        ws.has_lockfile = false;
        let scratch = tempfile::tempdir().unwrap();
        let no_lock_key = hash_normalized_cargo_lock(&ws, Some(scratch.path())).unwrap();
        assert_eq!(no_lock_key, hash_normalized_cargo_lock(&ws, None).unwrap());
        fs::write(
            scratch.path().join("Cargo.lock"),
            "version = 4\n\n[[package]]\nname = \"demo\"\nversion = \"0.1.0\"\n",
        )
        .unwrap();
        let scratch_lock_key = hash_normalized_cargo_lock(&ws, Some(scratch.path())).unwrap();
        assert_ne!(no_lock_key, scratch_lock_key);
    }

    #[test]
    fn reaching_test_inputs_fallback_and_query_rustc_cancellation() {
        let dir = tempfile::tempdir().unwrap();
        let ws = sample_workspace(dir.path());
        let cache_rel = WorkspaceRelPath::try_from(".turtles/cache").unwrap();
        let out_rel = WorkspaceRelPath::try_from("target/turtles").unwrap();
        let snap = hash_workspace_and_sibling_sources(&ws, &cache_rel, &out_rel, None).unwrap();

        let mid1 = MutantId::try_from(1).unwrap();
        let t_known = CanonicalTestKey::try_from("demo::lib::demo::tests::a").unwrap();
        let t_unknown_pkg = CanonicalTestKey::try_from("unlisted::lib::u::tests::b").unwrap();
        let graph = ReachGraph::from_active_and_hits(
            &[mid1],
            BTreeMap::from([
                (t_known.clone(), BTreeSet::from([mid1])),
                (t_unknown_pkg.clone(), BTreeSet::from([mid1])),
            ]),
        );
        // Empty discovered_tests forces split_once("::") fallback; "unlisted" hits absent prefix else arm.
        let prefixes_empty = BTreeMap::from([("demo".to_owned(), String::new())]);
        let prefixes_nested = BTreeMap::from([("demo".to_owned(), "src".to_owned())]);
        let k1 = hash_reaching_test_inputs(mid1, &graph, &BTreeMap::new(), &prefixes_empty, &snap);
        let k2 = hash_reaching_test_inputs(mid1, &graph, &BTreeMap::new(), &prefixes_nested, &snap);
        assert_ne!(k1, k2);

        // Pre-cancelled token aborts query_rustc_version_verbose cleanly.
        let cancel = CancellationToken::new();
        cancel.cancel();
        assert!(matches!(
            query_rustc_version_verbose(dir.path(), &cancel),
            Err(ExecError::Cancelled)
        ));

        // parse_rustc_host_triple skips blank host lines and rejects missing host lines.
        assert_eq!(
            parse_rustc_host_triple("rustc 1.89.0\nhost:   \nhost: x86_64-unknown-linux-gnu\n")
                .unwrap(),
            "x86_64-unknown-linux-gnu"
        );
        assert!(matches!(
            parse_rustc_host_triple("rustc 1.89.0\nhost:   \n"),
            Err(ExecError::IpcContract { .. })
        ));
    }

    #[test]
    fn store_confinement_oversized_shard_key_basis_and_persist_errors_with_and_without_metrics() {
        let (reader, _provider, metrics) = make_metrics_pair();
        reader.force_flush().unwrap();
        let cache_rel = WorkspaceRelPath::try_from(".turtles/cache").unwrap();
        let shard = CacheShardDescriptor::new("demo", "lib", "demo");

        // Exercise both Some(metrics) and None so every `if let Some(m)` hits both branches.
        for with_metrics in [true, false] {
            let m = with_metrics.then(|| metrics.clone());

            // 1. VerdictCacheStore::open fails closed when cache_dir is a regular file.
            let bad_dir = tempfile::tempdir().unwrap();
            fs::create_dir_all(bad_dir.path().join(".turtles")).unwrap();
            fs::write(bad_dir.path().join(".turtles/cache"), b"file").unwrap();
            assert!(matches!(
                VerdictCacheStore::open(bad_dir.path(), &cache_rel, m.clone()),
                Err(ExecError::Model(TurtlesError::PathContainment(_)))
            ));
            assert!(matches!(
                VerdictCacheStore::open_existing_readonly(bad_dir.path(), &cache_rel, m.clone()),
                Err(ExecError::Model(TurtlesError::PathContainment(
                    PathContainmentError::NotADirectory { .. }
                )))
            ));

            // 2. Clean store: cache_dir_rel, lock-is-dir, shard-is-dir, oversized shard, key-basis faults.
            let dir = tempfile::tempdir().unwrap();
            let store = VerdictCacheStore::open(dir.path(), &cache_rel, m.clone()).unwrap();
            assert_eq!(store.cache_dir_rel(), &cache_rel);

            // Empty shard + CRLF/blank + truncated single line + all SchemaError variants.
            let shard_abs = shard.shard_rel_path().to_confined_path(store.cache_root());
            fs::write(&shard_abs, b"").unwrap();
            assert_eq!(store.load_shard(&shard).unwrap().total_lines, 0);

            fs::write(&shard_abs, b"{\"truncated_no_newline\":1").unwrap();
            assert_eq!(store.load_shard(&shard).unwrap().corrupt_lines, 1);
            assert_eq!(store.load_shard_quiet(&shard).unwrap().corrupt_lines, 1);

            let valid_line = sample_entry('a', Verdict::Caught).to_json_line().unwrap();
            let bad_ver = valid_line.replace("\"schema_version\":1", "\"schema_version\":99");
            let uncacheable =
                valid_line.replace("\"verdict\":\"caught\"", "\"verdict\":\"timeout\"");
            let deep = format!("{}{}", "[".repeat(135), "]".repeat(135));
            let oversized = format!("{{\"pad\":\"{}\"}}", "x".repeat(MAX_NDJSON_LINE_BYTES + 32));
            let mixed = format!(
                "\r\n{valid_line}\r\n\n{bad_ver}\n{uncacheable}\n{deep}\n{oversized}\nnot-json\n{{\"tail"
            );
            fs::write(&shard_abs, mixed.as_bytes()).unwrap();
            let snap = store.load_shard(&shard).unwrap();
            assert_eq!(snap.entries.len(), 1);
            assert_eq!(snap.corrupt_lines, 6);
            let qsnap = store.load_shard_quiet(&shard).unwrap();
            assert_eq!(qsnap.corrupt_lines, 6);

            // Oversized sparse shard (> MAX_CACHE_SHARD_BYTES) degrades fail-closed.
            let sparse = fs::File::create(&shard_abs).unwrap();
            sparse
                .set_len(super::MAX_CACHE_SHARD_BYTES as u64 + 1)
                .unwrap();
            drop(sparse);
            assert_eq!(store.load_shard(&shard).unwrap().corrupt_lines, 1);
            assert_eq!(store.load_shard_quiet(&shard).unwrap().corrupt_lines, 1);
            fs::remove_file(&shard_abs).unwrap();

            // Non-cacheable + invalid schema_version entry skipped cleanly.
            let mut invalid_entry = sample_entry('b', Verdict::Caught);
            invalid_entry.schema_version = 99;
            assert!(
                !store
                    .append_and_maybe_compact(&shard, &invalid_entry)
                    .unwrap()
                    .written
            );
            assert!(
                !store
                    .append_and_maybe_compact(&shard, &sample_entry('c', Verdict::Timeout))
                    .unwrap()
                    .written
            );

            // Directory at shard path triggers confinement error on load & append.
            fs::create_dir_all(&shard_abs).unwrap();
            assert!(matches!(
                store.load_shard(&shard),
                Err(ExecError::Model(TurtlesError::PathContainment(_)))
            ));
            assert!(matches!(
                store.append_and_maybe_compact(&shard, &sample_entry('d', Verdict::Caught)),
                Err(ExecError::Model(TurtlesError::PathContainment(_)))
            ));
            fs::remove_dir(&shard_abs).unwrap();

            // Directory at .lock triggers open_lock_file confinement error.
            let lock_abs = shard.lock_rel_path().to_confined_path(store.cache_root());
            if lock_abs.exists() {
                fs::remove_file(&lock_abs).unwrap();
            }
            fs::create_dir_all(&lock_abs).unwrap();
            assert!(matches!(
                store.load_shard(&shard),
                Err(ExecError::Model(TurtlesError::PathContainment(_)))
            ));
            fs::remove_dir(&lock_abs).unwrap();

            // Key-basis fault paths: oversized, invalid JSON, depth limit, dir-as-basis persist error, dir-as-lock.
            let basis_abs = store.cache_root().join("key-basis.json");
            let basis_lock_abs = store.cache_root().join("key-basis.lock");
            let big_basis = fs::File::create(&basis_abs).unwrap();
            big_basis
                .set_len(super::MAX_CONFIG_BYTES as u64 + 1)
                .unwrap();
            drop(big_basis);
            assert!(store.load_key_basis().unwrap().is_none());

            fs::write(&basis_abs, b"not-json").unwrap();
            assert!(store.load_key_basis().unwrap().is_none());

            fs::write(
                &basis_abs,
                format!("{}{}", "[".repeat(135), "]".repeat(135)),
            )
            .unwrap();
            assert!(store.load_key_basis().unwrap().is_none());
            fs::remove_file(&basis_abs).unwrap();

            // Directory at key-basis.json triggers persist_key_basis atomic persist error & load confinement error.
            fs::create_dir_all(&basis_abs).unwrap();
            let k = CacheKey::try_from("a".repeat(64)).unwrap();
            let basis = CacheKeyBasis {
                schema_version: 1,
                cache_format_version: CACHE_FORMAT_VERSION,
                turtles_version: "0.1.5".to_owned(),
                rustc_version_blake3: k.clone(),
                toolchain_files_blake3: k.clone(),
                cargo_config_blake3: k.clone(),
                encoded_rustflags_blake3: k.clone(),
                build_config_blake3: k.clone(),
                build_packages_blake3: k.clone(),
                cargo_lock_blake3: k.clone(),
                manifests_blake3: k.clone(),
                build_scripts_blake3: k.clone(),
                path_deps_blake3: k.clone(),
                assets_blake3: k.clone(),
                test_sources_blake3: k.clone(),
                rust_sources_blake3: k.clone(),
                combined_sources_blake3: k,
            };
            assert!(matches!(
                store.load_key_basis(),
                Err(ExecError::Model(TurtlesError::PathContainment(_)))
            ));
            // persist_key_basis treats advisory persist failure as non-fatal Ok(()) while recording metric.
            store.persist_key_basis(&basis).unwrap();
            fs::remove_dir(&basis_abs).unwrap();

            // Directory at key-basis.lock rejects both load_key_basis and persist_key_basis.
            if basis_lock_abs.exists() {
                fs::remove_file(&basis_lock_abs).unwrap();
            }
            fs::create_dir_all(&basis_lock_abs).unwrap();
            assert!(matches!(
                store.load_key_basis(),
                Err(ExecError::Model(TurtlesError::PathContainment(_)))
            ));
            assert!(matches!(
                store.persist_key_basis(&basis),
                Err(ExecError::Model(TurtlesError::PathContainment(_)))
            ));
            fs::remove_dir(&basis_lock_abs).unwrap();

            // Direct non-chaos write_and_persist_compacted failure arms (temp create, serialize, persist).
            let mut entries = BTreeMap::new();
            entries.insert(invalid_entry.cache_key.clone(), invalid_entry.clone());
            assert_eq!(
                super::write_and_persist_compacted(
                    &dir.path().join("missing"),
                    &shard_abs,
                    &entries
                )
                .unwrap_err()
                .0,
                "compaction_temp_create_failed"
            );
            assert_eq!(
                super::write_and_persist_compacted(store.v1_dir(), &shard_abs, &entries)
                    .unwrap_err()
                    .0,
                "compaction_serialize_failed"
            );
            entries.clear();
            let valid = sample_entry('e', Verdict::Missed);
            entries.insert(valid.cache_key.clone(), valid.clone());
            fs::create_dir_all(&shard_abs).unwrap();
            assert_eq!(
                super::write_and_persist_compacted(store.v1_dir(), &shard_abs, &entries)
                    .unwrap_err()
                    .0,
                "compaction_persist_failed"
            );
            fs::remove_dir(&shard_abs).unwrap();

            // Unix-only real filesystem symlink + read-only v1 compaction persist-error paths.
            #[cfg(unix)]
            {
                use std::os::unix::fs::{PermissionsExt, symlink};

                // Intermediate symlink in cache_dir rejected by open_existing_readonly.
                let outside = tempfile::tempdir().unwrap();
                symlink(outside.path(), dir.path().join("link_parent")).unwrap();
                let nested_link = WorkspaceRelPath::try_from("link_parent/cache").unwrap();
                assert!(matches!(
                    VerdictCacheStore::open_existing_readonly(dir.path(), &nested_link, m.clone()),
                    Err(ExecError::Model(TurtlesError::PathContainment(
                        PathContainmentError::SymlinkDetected { .. }
                    )))
                ));
                let _ = fs::remove_file(dir.path().join("link_parent"));

                // Symlinked key-basis.json rejected by persist_key_basis.
                let secret = outside.path().join("secret.json");
                fs::write(&secret, b"{}").unwrap();
                symlink(&secret, &basis_abs).unwrap();
                assert!(matches!(
                    store.persist_key_basis(&basis),
                    Err(ExecError::Model(TurtlesError::PathContainment(
                        PathContainmentError::SymlinkDetected { .. }
                    )))
                ));
                fs::remove_file(&basis_abs).unwrap();

                // Read-only v1 dir after creating .lock & .ndjson exercises non-chaos compact_shard persist_error.
                store.append_and_maybe_compact(&shard, &valid).unwrap();
                let _guard = RestoreModeGuard {
                    path: store.v1_dir().to_path_buf(),
                    mode: 0o700,
                };
                fs::set_permissions(store.v1_dir(), fs::Permissions::from_mode(0o500)).unwrap();
                let res = store.compact_shard(&shard, true).unwrap();
                assert!(!res.compacted);
                assert!(res.persist_error);
                drop(_guard);
            }
        }

        assert!(collect_counter_sum(&reader, "storage.atomic_persist.error_total") >= 1);
        assert!(collect_counter_sum(&reader, "storage.confinement.rejected_total") >= 5);
        assert!(collect_counter_sum(&reader, "cache.corrupt_line_discarded_total") >= 7);
    }

    #[test]
    fn key_basis_from_json_bytes_rejects_every_malformed_field_and_session_helpers() {
        let k_a = CacheKey::try_from("a".repeat(64)).unwrap();
        let base = CacheKeyBasis {
            schema_version: 1,
            cache_format_version: CACHE_FORMAT_VERSION,
            turtles_version: "0.1.5".to_owned(),
            rustc_version_blake3: k_a.clone(),
            toolchain_files_blake3: k_a.clone(),
            cargo_config_blake3: k_a.clone(),
            encoded_rustflags_blake3: k_a.clone(),
            build_config_blake3: k_a.clone(),
            build_packages_blake3: k_a.clone(),
            cargo_lock_blake3: k_a.clone(),
            manifests_blake3: k_a.clone(),
            build_scripts_blake3: k_a.clone(),
            path_deps_blake3: k_a.clone(),
            assets_blake3: k_a.clone(),
            test_sources_blake3: k_a.clone(),
            rust_sources_blake3: k_a.clone(),
            combined_sources_blake3: k_a,
        };
        let raw_json: serde_json::Value =
            serde_json::from_slice(&base.to_json_bytes().unwrap()).unwrap();

        // Missing or invalid scalar fields + u32 overflow + non-string.
        for (field, bad_val) in [
            ("schema_version", serde_json::json!(u64::from(u32::MAX) + 1)),
            ("schema_version", serde_json::json!("str")),
            ("cache_format_version", serde_json::json!("str")),
            ("turtles_version", serde_json::json!(123)),
        ] {
            let mut obj = raw_json.as_object().unwrap().clone();
            obj.insert(field.to_owned(), bad_val);
            let bytes = serde_json::to_vec(&serde_json::Value::Object(obj)).unwrap();
            assert_eq!(CacheKeyBasis::from_json_bytes(&bytes), Err("invalid_field"));
        }

        // Remove each of the 14 CacheKey fields in turn to exercise every `?` error branch.
        for field in [
            "rustc_version_blake3",
            "toolchain_files_blake3",
            "cargo_config_blake3",
            "encoded_rustflags_blake3",
            "build_config_blake3",
            "build_packages_blake3",
            "cargo_lock_blake3",
            "manifests_blake3",
            "build_scripts_blake3",
            "path_deps_blake3",
            "assets_blake3",
            "test_sources_blake3",
            "rust_sources_blake3",
            "combined_sources_blake3",
        ] {
            let mut obj = raw_json.as_object().unwrap().clone();
            obj.remove(field);
            let bytes = serde_json::to_vec(&serde_json::Value::Object(obj)).unwrap();
            assert_eq!(CacheKeyBasis::from_json_bytes(&bytes), Err("invalid_field"));
        }

        // VerdictCacheSession: from_parts, store(), lookup(), unknown mutant fallback, missing unit source,
        // classify_miss_reason arms, and non-cacheable / repeated record_verdict.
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
            exclude_files: Vec::new(),
            exclude_re: Vec::new(),
            test_filters: Vec::new(),
            exclude_tests: Vec::new(),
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
    fn cache_store_open_materializes_gitignore_preserves_custom_and_rejects_traps() {
        let dir = tempfile::tempdir().unwrap();
        let cache_rel = WorkspaceRelPath::try_from(".turtles/cache").unwrap();

        // Opening creates `<cache_dir>/.gitignore` with `*\n` and never touches root `.gitignore`.
        let store = VerdictCacheStore::open(dir.path(), &cache_rel, None).unwrap();
        let gi_path = store.cache_root().join(".gitignore");
        assert_eq!(fs::read_to_string(&gi_path).unwrap(), "*\n");
        assert!(!dir.path().join(".gitignore").exists());

        // Custom user `.gitignore` is preserved verbatim across subsequent opens.
        fs::write(&gi_path, "# keep me\n*.log\n").unwrap();
        let _reopened = VerdictCacheStore::open(dir.path(), &cache_rel, None).unwrap();
        assert_eq!(fs::read_to_string(&gi_path).unwrap(), "# keep me\n*.log\n");

        // Directory trap at `.gitignore` fails closed both without and with CacheMetrics.
        let dir_trap_rel = WorkspaceRelPath::try_from(".turtles/dir-trap").unwrap();
        fs::create_dir_all(dir.path().join(".turtles/dir-trap/.gitignore")).unwrap();
        assert!(matches!(
            VerdictCacheStore::open(dir.path(), &dir_trap_rel, None),
            Err(ExecError::Model(TurtlesError::PathContainment(
                PathContainmentError::NotAFile { .. }
            )))
        ));

        let reader = TestManualReader::new();
        let provider = opentelemetry_sdk::metrics::SdkMeterProvider::builder()
            .with_reader(reader.clone())
            .build();
        let metrics = CacheMetrics::new(&provider.meter("turtles-exec"));
        assert!(matches!(
            VerdictCacheStore::open(dir.path(), &dir_trap_rel, Some(metrics.clone())),
            Err(ExecError::Model(TurtlesError::PathContainment(
                PathContainmentError::NotAFile { .. }
            )))
        ));

        #[cfg(unix)]
        {
            use std::os::unix::fs::symlink;
            let outside = tempfile::tempdir().unwrap();
            let outside_file = outside.path().join("outside.gi");
            fs::write(&outside_file, "untouched\n").unwrap();

            let sym_rel = WorkspaceRelPath::try_from(".turtles/sym-trap").unwrap();
            fs::create_dir_all(dir.path().join(".turtles/sym-trap")).unwrap();
            symlink(
                &outside_file,
                dir.path().join(".turtles/sym-trap/.gitignore"),
            )
            .unwrap();
            assert!(matches!(
                VerdictCacheStore::open(dir.path(), &sym_rel, Some(metrics)),
                Err(ExecError::Model(TurtlesError::PathContainment(
                    PathContainmentError::SymlinkDetected { .. }
                )))
            ));
            assert_eq!(fs::read_to_string(&outside_file).unwrap(), "untouched\n");
        }
    }
}
