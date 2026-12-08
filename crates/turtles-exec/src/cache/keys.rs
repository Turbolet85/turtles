use std::collections::{BTreeMap, BTreeSet};
use std::env::{self, VarError};
use std::ffi::OsString;
use std::path::Path;
use std::time::Duration;

use serde_json::{Map as JsonMap, Value as JsonValue};
use turtles_model::{
    CacheKey, CanonicalTestKey, Fingerprint, FramedHasher, MAX_CONFIG_BYTES,
    MAX_JSON_NESTING_DEPTH, MAX_REACH_FILE_BYTES, MutantId, ReachGraph, ReadBoundedError,
    SchemaError, TurtlesError, WorkspaceRelPath, exceeds_json_depth_limit, open_confined_readonly,
    read_bounded_utf8,
};

use super::{
    CARGO_BUILD_RUSTFLAGS_ENV, CacheInvalidationReason, CacheMetrics, WorkspaceSourceSnapshot,
};
use crate::baseline::DiscoveredBaselineTest;
use crate::cache_inputs::collect_workspace_source_snapshot;
use crate::ipc::{CARGO_ENCODED_RUSTFLAGS_ENV, RUSTFLAGS_ENV, hash_rustflags_pair};
use crate::process::{IsolatedCommandSpec, run_isolated_command};
use crate::scratch::RUNTIME_CRATE_NAME;
use crate::workspace::TargetWorkspace;
use crate::{CancellationToken, ExecError};

pub(super) const KEY_BASIS_SCHEMA_VERSION: u32 = 1;
pub(super) const KEY_BASIS_REL: &str = "key-basis.json";
pub(super) const KEY_BASIS_LOCK_REL: &str = "key-basis.lock";
const RUSTC_VERSION_TIMEOUT_SECS: u64 = 30;
const RUSTC_VERSION_MAX_BYTES: usize = 64 * 1024;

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

/// Environment inputs captured once per [`super::VerdictCacheSession`] and shared across
/// all conservative key computations in that session.
#[derive(Debug, Clone)]
pub struct CacheKeyEnvironment {
    pub cache_format_version: u32,
    pub turtles_version: String,
    pub rustc_version_verbose: String,
    pub target_triple: String,
    pub cargo_profile: String,
    pub sorted_cargo_features: Vec<String>,
    pub all_features: bool,
    pub no_default_features: bool,
    pub encoded_rustflags_blake3: CacheKey,
    pub cargo_lock_blake3: CacheKey,
    pub source_snapshot: WorkspaceSourceSnapshot,
    pub member_dir_prefixes: BTreeMap<String, String>,
    pub build_packages: Vec<String>,
    pub test_packages: Vec<String>,
    pub test_workspace: bool,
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
    let build_packages: BTreeSet<&str> = env.build_packages.iter().map(String::as_str).collect();

    let mut hasher = FramedHasher::new("turtles:verdict-cache-key:v1");
    hasher
        .update_u32(env.cache_format_version)
        .update_str(&env.turtles_version)
        .update_str(&env.rustc_version_verbose)
        .update_str(&env.target_triple)
        .update_str(&env.cargo_profile)
        .update_u32(u32::from(env.all_features))
        .update_u32(u32::from(env.no_default_features));
    frame_sorted_strings(&mut hasher, &env.sorted_cargo_features);
    hasher.update_u64(build_packages.len() as u64);
    for pkg in &build_packages {
        hasher.update_str(pkg);
    }
    hasher.update_u32(u32::from(env.test_workspace));
    frame_sorted_strings(&mut hasher, &env.test_packages);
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

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct CacheKeyBasis {
    pub(super) schema_version: u32,
    pub(super) cache_format_version: u32,
    pub(super) turtles_version: String,
    pub(super) rustc_version_blake3: CacheKey,
    pub(super) toolchain_files_blake3: CacheKey,
    pub(super) cargo_config_blake3: CacheKey,
    pub(super) encoded_rustflags_blake3: CacheKey,
    pub(super) build_config_blake3: CacheKey,
    pub(super) build_packages_blake3: CacheKey,
    pub(super) cargo_lock_blake3: CacheKey,
    pub(super) manifests_blake3: CacheKey,
    pub(super) build_scripts_blake3: CacheKey,
    pub(super) path_deps_blake3: CacheKey,
    pub(super) assets_blake3: CacheKey,
    pub(super) test_sources_blake3: CacheKey,
    pub(super) rust_sources_blake3: CacheKey,
    pub(super) combined_sources_blake3: CacheKey,
}

impl CacheKeyBasis {
    pub(super) fn from_env(env: &CacheKeyEnvironment) -> Self {
        let mut rustc_hasher = FramedHasher::new("turtles:basis-rustc:v1");
        rustc_hasher
            .update_str(&env.rustc_version_verbose)
            .update_str(&env.target_triple);

        let mut build_cfg_hasher = FramedHasher::new("turtles:basis-build-config:v1");
        build_cfg_hasher
            .update_str(&env.cargo_profile)
            .update_u32(u32::from(env.all_features))
            .update_u32(u32::from(env.no_default_features));
        frame_sorted_strings(&mut build_cfg_hasher, &env.sorted_cargo_features);

        let build_pkgs: BTreeSet<&str> = env.build_packages.iter().map(String::as_str).collect();
        let mut scope_hasher = FramedHasher::new("turtles:basis-scope:v1");
        scope_hasher.update_u64(build_pkgs.len() as u64);
        for pkg in build_pkgs {
            scope_hasher.update_str(pkg);
        }
        scope_hasher.update_u32(u32::from(env.test_workspace));
        frame_sorted_strings(&mut scope_hasher, &env.test_packages);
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

    pub(super) fn classify_diff(&self, prior: &Self) -> Option<CacheInvalidationReason> {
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

    pub(super) fn to_json_bytes(&self) -> Result<Vec<u8>, ExecError> {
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

    pub(super) fn from_json_bytes(bytes: &[u8]) -> Result<Self, &'static str> {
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

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
mod tests {
    use std::collections::{BTreeMap, BTreeSet};
    use std::fs;

    use opentelemetry::metrics::MeterProvider as _;
    use opentelemetry_sdk::metrics::SdkMeterProvider;
    use proptest::prelude::*;
    use turtles_model::{
        CacheKey, CanonicalTestKey, Fingerprint, MAX_REACH_FILE_BYTES, MutantId,
        PathContainmentError, ReachGraph, TurtlesError, WorkspaceRelPath,
    };

    use super::{
        CacheKeyBasis, CacheKeyEnvironment, cargo_target_rustflags_env_name,
        compute_verdict_cache_key, hash_effective_rustflags_values, hash_normalized_cargo_lock,
        hash_normalized_cargo_lock_str, hash_reaching_test_inputs,
        hash_workspace_and_sibling_sources, parse_rustc_host_triple, query_rustc_version_verbose,
    };
    use crate::cache::tests::{TestManualReader, collect_counter_sum, sample_workspace};
    use crate::cache::{
        CACHE_FORMAT_VERSION, CacheInvalidationReason, CacheMetrics, VerdictCacheStore,
        WorkspaceSourceSnapshot,
    };
    use crate::cache_inputs::SourceCategoryDigests;
    use crate::workspace::SiblingDependency;
    use crate::{CancellationToken, ExecError};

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
            parent_workspace_root: None,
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
                all_features: false,
                no_default_features: false,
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
        big.set_len(MAX_REACH_FILE_BYTES as u64 + 1).unwrap();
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
    fn key_basis_from_json_bytes_rejects_every_malformed_field() {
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
    }
}
