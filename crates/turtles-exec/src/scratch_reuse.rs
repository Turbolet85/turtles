//! Locked, confined scratch workspace reuse pool for incremental live builds.
//!
//! Stores reusable scratch slots inside an explicit caller-supplied owner-only
//! (`0700` on Unix) pool directory, synchronized by persistent cross-OS
//! `slot-<hash16>.lock` files and atomic `slot-<hash16>.state.json` phase
//! markers (`"preparing"` -> `"ready"`). Unchanged files keep their existing
//! modification times so Cargo incremental artifacts in `<scratch>/target/`
//! remain warm across live rebuilds, while interrupted or corrupt slots fall
//! back to a clean confined full mirror.

use std::collections::BTreeSet;
use std::fs;
use std::io::{self, Read};
use std::path::{Path, PathBuf};

use serde_json::{Map as JsonMap, Value as JsonValue};
use tempfile::Builder;
use tracing::{info_span, warn};
use turtles_model::{
    CacheKey, DEFAULT_MAX_DIAGNOSTIC_BYTES, FramedHasher, MAX_CONFIG_BYTES, MAX_JSON_NESTING_DEPTH,
    PathContainmentError, ReadBoundedError, SchemaError, TurtlesError, WorkspaceRelPath,
    create_confined_dir_all, exceeds_json_depth_limit, is_symlink_or_reparse,
    open_confined_lock_file, open_confined_readonly,
    open_confined_truncate_writable_with_owner_exec, read_bounded, sanitize_diagnostic_fragment,
    scrub_host_path, validate_confined_dir_root,
};

use crate::cache::write_and_persist_bytes;
use crate::scratch::{
    CopyCtx, DEFAULT_MAX_DIR_DEPTH, ScratchMetrics, ScratchOptions, ScratchStats, ScratchWorkspace,
    containment, copy_tree, prepare_scratch, reject_confinement, rewrite_scratch_manifests,
    scratch_io, scratch_mirror, source_containment, source_file_owner_executable,
    validate_source_root, verify_scratch_root_permissions,
};
use crate::workspace::TargetWorkspace;
use crate::{ExecError, os_type_label};

/// On-disk schema version for `<pool_dir>/slot-<hash16>.state.json`.
pub const SCRATCH_SLOT_SCHEMA_VERSION: u32 = 1;

const SCRATCH_PREFIX: &str = "turtles-scratch-";
const COMPARE_BUF_BYTES: usize = 16 * 1024;

fn clean_diag(raw: &str) -> String {
    sanitize_diagnostic_fragment(raw, DEFAULT_MAX_DIAGNOSTIC_BYTES)
}

/// Configuration for acquiring a locked confined scratch slot from a pool directory.
#[derive(Debug, Clone)]
pub struct ScratchReuseOptions {
    pub pool_dir: PathBuf,
    pub wait_for_lock: bool,
    pub max_dir_depth: usize,
    pub ephemeral_fallback_parent: Option<PathBuf>,
}

impl ScratchReuseOptions {
    pub fn new(pool_dir: impl Into<PathBuf>) -> Self {
        Self {
            pool_dir: pool_dir.into(),
            wait_for_lock: false,
            max_dir_depth: DEFAULT_MAX_DIR_DEPTH,
            ephemeral_fallback_parent: None,
        }
    }
}

/// Reason a reusable scratch acquisition fell back to a fresh mirror or ephemeral scratch.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ScratchReuseFallbackReason {
    LockContended,
    InterruptedOrCorruptState,
}

/// Outcome of [`prepare_reusable_scratch`].
#[derive(Debug)]
pub struct ScratchReuseResult {
    pub scratch: ScratchWorkspace,
    pub reused: bool,
    pub fallback_reason: Option<ScratchReuseFallbackReason>,
}

/// Deterministic summary returned by [`cleanup_reusable_scratch_pool`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ScratchPoolCleanupStats {
    pub removed_scratch_dirs: u64,
    pub removed_state_files: u64,
    pub removed_lock_files: u64,
    pub remaining_scratch_dirs: u64,
    pub remaining_temp_artifacts: u64,
}

/// RAII lease guarding an exclusively locked reusable scratch directory inside `pool_dir`.
#[derive(Debug)]
pub(crate) struct ReusableScratchGuard {
    pool_dir: PathBuf,
    scratch_root: PathBuf,
    scratch_subdir: WorkspaceRelPath,
    workspace_key: CacheKey,
    state_rel: WorkspaceRelPath,
    lock_file: Option<fs::File>,
    reused: bool,
}

impl ReusableScratchGuard {
    pub(crate) fn scratch_root(&self) -> &Path {
        &self.scratch_root
    }

    pub(crate) fn is_reused(&self) -> bool {
        self.reused
    }

    pub(crate) fn mark_ready(&mut self) -> Result<(), ExecError> {
        let ready = SlotState {
            schema_version: SCRATCH_SLOT_SCHEMA_VERSION,
            state: SlotPhase::Ready,
            scratch_subdir: self.scratch_subdir.clone(),
            workspace_key: self.workspace_key.clone(),
        };
        persist_slot_state(&self.pool_dir, &self.state_rel, &ready)
    }
}

impl Drop for ReusableScratchGuard {
    fn drop(&mut self) {
        if let Some(lock_file) = self.lock_file.take() {
            let _ = lock_file.unlock();
            drop(lock_file);
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SlotPhase {
    Preparing,
    Ready,
}

impl SlotPhase {
    const fn as_str(self) -> &'static str {
        match self {
            Self::Preparing => "preparing",
            Self::Ready => "ready",
        }
    }

    fn parse(raw: &str) -> Result<Self, &'static str> {
        match raw {
            "preparing" => Ok(Self::Preparing),
            "ready" => Ok(Self::Ready),
            _ => Err("invalid_state"),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct SlotState {
    schema_version: u32,
    state: SlotPhase,
    scratch_subdir: WorkspaceRelPath,
    workspace_key: CacheKey,
}

impl SlotState {
    fn to_json_bytes(&self) -> Result<Vec<u8>, ExecError> {
        let mut map = JsonMap::new();
        map.insert(
            "schema_version".to_owned(),
            JsonValue::from(self.schema_version),
        );
        map.insert(
            "state".to_owned(),
            JsonValue::String(self.state.as_str().to_owned()),
        );
        map.insert(
            "scratch_subdir".to_owned(),
            JsonValue::String(self.scratch_subdir.as_str().to_owned()),
        );
        map.insert(
            "workspace_key".to_owned(),
            JsonValue::String(self.workspace_key.as_str().to_owned()),
        );
        let mut bytes = match serde_json::to_vec(&JsonValue::Object(map)) {
            Ok(bytes) => bytes,
            Err(err) => {
                return Err(ExecError::Model(TurtlesError::Schema(
                    SchemaError::ParseFailed {
                        detail: err.to_string(),
                    },
                )));
            }
        };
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
        let Ok(value) = serde_json::from_slice::<JsonValue>(bytes) else {
            return Err("invalid_json");
        };
        let JsonValue::Object(mut map) = value else {
            return Err("not_object");
        };

        let Some(raw_ver) = map.remove("schema_version").and_then(|v| v.as_u64()) else {
            return Err("invalid_field");
        };
        let Ok(schema_version) = u32::try_from(raw_ver) else {
            return Err("invalid_field");
        };
        if schema_version != SCRATCH_SLOT_SCHEMA_VERSION {
            return Err("unsupported_schema_version");
        }

        let state_raw = take_str(&mut map, "state")?;
        let state = SlotPhase::parse(&state_raw)?;

        let subdir_raw = take_str(&mut map, "scratch_subdir")?;
        let scratch_subdir = validate_single_segment_scratch_subdir(&subdir_raw)?;

        let key_raw = take_str(&mut map, "workspace_key")?;
        let Ok(workspace_key) = CacheKey::try_from(key_raw) else {
            return Err("invalid_field");
        };

        if !map.is_empty() {
            return Err("unknown_field");
        }

        Ok(Self {
            schema_version,
            state,
            scratch_subdir,
            workspace_key,
        })
    }
}

fn take_str(map: &mut JsonMap<String, JsonValue>, key: &str) -> Result<String, &'static str> {
    match map.remove(key) {
        Some(JsonValue::String(s)) if !s.is_empty() => Ok(s),
        _ => Err("invalid_field"),
    }
}

fn validate_single_segment_scratch_subdir(raw: &str) -> Result<WorkspaceRelPath, &'static str> {
    let Ok(rel) = WorkspaceRelPath::try_from(raw) else {
        return Err("invalid_subdir");
    };
    if rel.as_str().contains('/') || !rel.as_str().starts_with(SCRATCH_PREFIX) {
        return Err("invalid_subdir");
    }
    Ok(rel)
}

fn compute_workspace_slot_key(workspace: &TargetWorkspace) -> CacheKey {
    let mut member_manifests: Vec<(&str, &str)> = Vec::with_capacity(workspace.members.len());
    for member in &workspace.members {
        member_manifests.push((member.name.as_str(), member.manifest_rel.as_str()));
    }
    member_manifests.sort();

    let mut siblings: Vec<(&str, &str, String)> = Vec::with_capacity(workspace.siblings.len());
    for sibling in &workspace.siblings {
        siblings.push((
            sibling.slug.as_str(),
            sibling.name.as_str(),
            sibling.source_root.to_string_lossy().into_owned(),
        ));
    }
    siblings.sort();

    let mut hasher = FramedHasher::new("turtles:scratch-slot:v1");
    hasher
        .update_str(&workspace.root.to_string_lossy())
        .update_u64(member_manifests.len() as u64);
    for (name, manifest) in member_manifests {
        hasher.update_str(name).update_str(manifest);
    }
    hasher.update_u64(siblings.len() as u64);
    for (slug, name, root) in siblings {
        hasher.update_str(slug).update_str(name).update_str(&root);
    }
    hasher.finalize_cache_key()
}

fn validate_pool_dir(pool_dir: &Path, metrics: Option<&ScratchMetrics>) -> Result<(), ExecError> {
    if let Err(err) = validate_confined_dir_root(pool_dir) {
        if matches!(
            err,
            PathContainmentError::SymlinkDetected { .. }
                | PathContainmentError::NotADirectory { .. }
        ) {
            if let Some(m) = metrics {
                m.note_confinement_rejected();
            }
            warn!(
                target: "turtles_exec",
                reason = %clean_diag(&err.to_string()),
                "reusable scratch pool failed confinement validation"
            );
            return Err(scratch_mirror(err.to_string()));
        }
        return Err(containment(err));
    }

    if let Err(err) = verify_scratch_root_permissions(pool_dir) {
        if let Some(m) = metrics {
            m.note_confinement_rejected();
        }
        warn!(
            target: "turtles_exec",
            reason = %clean_diag(&err.to_string()),
            "reusable scratch pool failed permission validation"
        );
        return Err(err);
    }

    Ok(())
}

enum SlotLoad {
    Missing,
    Ready(SlotState),
    CorruptOrInterrupted {
        stale_subdir: Option<WorkspaceRelPath>,
        reason: &'static str,
    },
}

fn load_slot_state(
    pool_dir: &Path,
    state_rel: &WorkspaceRelPath,
    expected_workspace_key: &CacheKey,
    metrics: Option<&ScratchMetrics>,
) -> Result<SlotLoad, ExecError> {
    let mut file = match open_confined_readonly(pool_dir, state_rel) {
        Ok(file) => file,
        Err(PathContainmentError::NotFound { .. }) => return Ok(SlotLoad::Missing),
        Err(err) => {
            if let Some(m) = metrics {
                m.note_confinement_rejected();
            }
            return Err(containment(err));
        }
    };

    let read_res = read_bounded(&mut file, MAX_CONFIG_BYTES);
    drop(file);

    let bytes = match read_res {
        Ok(bytes) => bytes,
        Err(ReadBoundedError::LimitExceeded { .. }) => {
            return Ok(SlotLoad::CorruptOrInterrupted {
                stale_subdir: None,
                reason: "oversized_state",
            });
        }
        Err(ReadBoundedError::Io { .. }) => {
            return Ok(SlotLoad::CorruptOrInterrupted {
                stale_subdir: None,
                reason: "unreadable_state",
            });
        }
        Err(ReadBoundedError::InvalidUtf8) => unreachable!("read_bounded does not check UTF-8"),
    };

    let parsed = match SlotState::from_json_bytes(&bytes) {
        Ok(parsed) => parsed,
        Err(reason) => {
            return Ok(SlotLoad::CorruptOrInterrupted {
                stale_subdir: None,
                reason,
            });
        }
    };

    if parsed.workspace_key != *expected_workspace_key {
        return Ok(SlotLoad::CorruptOrInterrupted {
            stale_subdir: Some(parsed.scratch_subdir),
            reason: "workspace_key_mismatch",
        });
    }

    if parsed.state == SlotPhase::Preparing {
        return Ok(SlotLoad::CorruptOrInterrupted {
            stale_subdir: Some(parsed.scratch_subdir),
            reason: "interrupted_preparing_state",
        });
    }

    Ok(SlotLoad::Ready(parsed))
}

fn persist_slot_state(
    pool_dir: &Path,
    state_rel: &WorkspaceRelPath,
    state: &SlotState,
) -> Result<(), ExecError> {
    let payload = state.to_json_bytes()?;
    let state_abs = state_rel.to_confined_path(pool_dir);
    if let Ok(meta) = fs::symlink_metadata(&state_abs)
        && is_symlink_or_reparse(&meta)
    {
        return Err(scratch_mirror(format!(
            "symlink or reparse point rejected at '{}'",
            state_rel.as_str()
        )));
    }
    match write_and_persist_bytes(pool_dir, &state_abs, &payload) {
        Ok(()) => Ok(()),
        Err(err) => Err(scratch_io(state_rel.as_str(), &err)),
    }
}

/// Prepares a locked reusable scratch workspace inside `options.pool_dir`.
///
/// Reuses an existing `"ready"` slot via content-preserving incremental no-follow
/// sync (keeping `<scratch>/target/` incremental artifacts warm), falls back to an
/// isolated ephemeral scratch on non-blocking lock contention, and recovers cleanly
/// into a fresh confined `0700` slot after an interrupted `"preparing"` or corrupt state.
pub fn prepare_reusable_scratch(
    workspace: &TargetWorkspace,
    options: &ScratchReuseOptions,
    metrics: Option<&ScratchMetrics>,
) -> Result<ScratchReuseResult, ExecError> {
    let span = info_span!(
        "exec.prepare_scratch",
        "os.type" = os_type_label(),
        scratch_reused = tracing::field::Empty,
    );
    let _entered = span.enter();

    validate_pool_dir(&options.pool_dir, metrics)?;

    let workspace_key = compute_workspace_slot_key(workspace);
    let slot_stem = format!("slot-{}", &workspace_key.as_str()[..16]);
    let lock_rel = WorkspaceRelPath::try_from(format!("{slot_stem}.lock")).map_err(containment)?;
    let state_rel =
        WorkspaceRelPath::try_from(format!("{slot_stem}.state.json")).map_err(containment)?;

    let lock_file = match open_confined_lock_file(&options.pool_dir, &lock_rel) {
        Ok(file) => file,
        Err(err) => {
            if let Some(m) = metrics {
                m.note_confinement_rejected();
            }
            return Err(containment(err));
        }
    };

    if options.wait_for_lock {
        if let Err(err) = lock_file.lock() {
            return Err(scratch_io(lock_rel.as_str(), &err));
        }
    } else {
        match lock_file.try_lock() {
            Ok(()) => {}
            Err(fs::TryLockError::WouldBlock) => {
                drop(lock_file);
                span.record("scratch_reused", false);
                warn!(
                    path = %lock_rel,
                    scratch_reused = false,
                    reason = "slot_lock_contended",
                    "reusable scratch slot lock contended; falling back to ephemeral scratch"
                );
                let scratch = prepare_scratch(
                    workspace,
                    &ScratchOptions {
                        parent_dir: options.ephemeral_fallback_parent.clone(),
                        max_dir_depth: options.max_dir_depth,
                    },
                    metrics,
                )?;
                return Ok(ScratchReuseResult {
                    scratch,
                    reused: false,
                    fallback_reason: Some(ScratchReuseFallbackReason::LockContended),
                });
            }
            Err(fs::TryLockError::Error(err)) => {
                return Err(scratch_io(lock_rel.as_str(), &err));
            }
        }
    }

    let load = load_slot_state(&options.pool_dir, &state_rel, &workspace_key, metrics)?;
    let (stale_subdir, fallback_reason) = match load {
        SlotLoad::Ready(state) => {
            if let Some(reused) = try_reuse_ready_slot(
                workspace,
                options,
                metrics,
                &state_rel,
                &state,
                &workspace_key,
            )? {
                let guard = ReusableScratchGuard {
                    pool_dir: options.pool_dir.clone(),
                    scratch_root: reused.0,
                    scratch_subdir: state.scratch_subdir,
                    workspace_key,
                    state_rel,
                    lock_file: Some(lock_file),
                    reused: true,
                };
                span.record("scratch_reused", true);
                return Ok(ScratchReuseResult {
                    scratch: ScratchWorkspace::from_reusable(guard, reused.1),
                    reused: true,
                    fallback_reason: None,
                });
            }
            warn!(
                path = %state_rel,
                scratch_reused = false,
                reason = "missing_or_incomplete_slot_dir",
                "reusable scratch slot directory missing; rebuilding fresh confined scratch"
            );
            (
                Some(state.scratch_subdir),
                Some(ScratchReuseFallbackReason::InterruptedOrCorruptState),
            )
        }
        SlotLoad::CorruptOrInterrupted {
            stale_subdir,
            reason,
        } => {
            warn!(
                path = %state_rel,
                scratch_reused = false,
                reason,
                "reusable scratch slot state interrupted or corrupt; rebuilding fresh confined scratch"
            );
            (
                stale_subdir,
                Some(ScratchReuseFallbackReason::InterruptedOrCorruptState),
            )
        }
        SlotLoad::Missing => (None, None),
    };

    if let Some(stale) = stale_subdir {
        remove_confined_subdir_if_exists(&options.pool_dir, &stale, metrics)?;
    }

    let (scratch_root, scratch_subdir, stats) =
        create_fresh_reusable_slot(workspace, options, metrics, &state_rel, &workspace_key)?;

    let guard = ReusableScratchGuard {
        pool_dir: options.pool_dir.clone(),
        scratch_root,
        scratch_subdir,
        workspace_key,
        state_rel,
        lock_file: Some(lock_file),
        reused: false,
    };
    span.record("scratch_reused", false);

    Ok(ScratchReuseResult {
        scratch: ScratchWorkspace::from_reusable(guard, stats),
        reused: false,
        fallback_reason,
    })
}

fn try_reuse_ready_slot(
    workspace: &TargetWorkspace,
    options: &ScratchReuseOptions,
    metrics: Option<&ScratchMetrics>,
    state_rel: &WorkspaceRelPath,
    state: &SlotState,
    workspace_key: &CacheKey,
) -> Result<Option<(PathBuf, ScratchStats)>, ExecError> {
    let scratch_root = state.scratch_subdir.to_confined_path(&options.pool_dir);
    let root_meta = match fs::symlink_metadata(&scratch_root) {
        Ok(meta) => meta,
        Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(err) => return Err(scratch_io(state.scratch_subdir.as_str(), &err)),
    };
    if is_symlink_or_reparse(&root_meta) {
        if let Some(m) = metrics {
            m.note_confinement_rejected();
        }
        return Err(scratch_mirror(format!(
            "symlink or reparse point rejected at '{}'",
            state.scratch_subdir.as_str()
        )));
    }
    if !root_meta.file_type().is_dir() {
        return Ok(None);
    }

    if let Err(err) = verify_scratch_root_permissions(&scratch_root) {
        if let Some(m) = metrics {
            m.note_confinement_rejected();
        }
        return Err(err);
    }

    let workspace_dir = scratch_root.join("workspace");
    let siblings_dir = scratch_root.join("siblings");
    let target_dir = scratch_root.join("target");
    for (label, dir) in [
        ("workspace", &workspace_dir),
        ("siblings", &siblings_dir),
        ("target", &target_dir),
    ] {
        match fs::symlink_metadata(dir) {
            Ok(meta) => {
                if is_symlink_or_reparse(&meta) {
                    if let Some(m) = metrics {
                        m.note_confinement_rejected();
                    }
                    return Err(scratch_mirror(format!(
                        "symlink or reparse point rejected at '{label}'"
                    )));
                }
                if !meta.file_type().is_dir() {
                    return Ok(None);
                }
            }
            Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(None),
            Err(err) => return Err(scratch_io(label, &err)),
        }
    }

    let preparing = SlotState {
        schema_version: SCRATCH_SLOT_SCHEMA_VERSION,
        state: SlotPhase::Preparing,
        scratch_subdir: state.scratch_subdir.clone(),
        workspace_key: workspace_key.clone(),
    };
    persist_slot_state(&options.pool_dir, state_rel, &preparing)?;

    let scratch_opts = ScratchOptions {
        parent_dir: Some(options.pool_dir.clone()),
        max_dir_depth: options.max_dir_depth,
    };
    let mut stats = ScratchStats::default();
    {
        let mut ctx = CopyCtx {
            options: &scratch_opts,
            stats: &mut stats,
            metrics,
        };
        validate_source_root(&workspace.root, &ctx)?;
        sync_tree_incremental(&workspace.root, &workspace_dir, &mut ctx)?;

        let mut expected_slugs: BTreeSet<&str> = BTreeSet::new();
        for sibling in &workspace.siblings {
            expected_slugs.insert(sibling.slug.as_str());
        }
        prune_stale_sibling_dirs(&siblings_dir, &expected_slugs, metrics)?;

        for sibling in &workspace.siblings {
            validate_source_root(&sibling.source_root, &ctx)?;
            let slug_rel = WorkspaceRelPath::try_from(format!("siblings/{}", sibling.slug))
                .map_err(containment)?;
            create_confined_dir_all(&scratch_root, &slug_rel).map_err(containment)?;
            let dest = slug_rel.to_confined_path(&scratch_root);
            sync_tree_incremental(&sibling.source_root, &dest, &mut ctx)?;
        }
    }

    rewrite_scratch_manifests(workspace, &scratch_root, &workspace_dir, &siblings_dir)?;
    if let Some(m) = metrics {
        m.record_disk_ratio(stats.disk_ratio());
    }

    Ok(Some((scratch_root, stats)))
}

fn create_fresh_reusable_slot(
    workspace: &TargetWorkspace,
    options: &ScratchReuseOptions,
    metrics: Option<&ScratchMetrics>,
    state_rel: &WorkspaceRelPath,
    workspace_key: &CacheKey,
) -> Result<(PathBuf, WorkspaceRelPath, ScratchStats), ExecError> {
    let mut builder = Builder::new();
    builder.prefix(SCRATCH_PREFIX);
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        builder.permissions(fs::Permissions::from_mode(0o700));
    }
    let temp = match builder.tempdir_in(&options.pool_dir) {
        Ok(temp) => temp,
        Err(err) => {
            return Err(scratch_io(
                scrub_host_path(&options.pool_dir, &options.pool_dir),
                &err,
            ));
        }
    };
    let scratch_root = temp.path().to_path_buf();
    verify_scratch_root_permissions(&scratch_root)?;

    let Some(subdir_name) = scratch_root.file_name().and_then(|n| n.to_str()) else {
        return Err(scratch_mirror(
            "reusable scratch directory name is not valid UTF-8",
        ));
    };
    let Ok(scratch_subdir) = validate_single_segment_scratch_subdir(subdir_name) else {
        return Err(scratch_mirror(
            "reusable scratch directory name failed validation",
        ));
    };

    let preparing = SlotState {
        schema_version: SCRATCH_SLOT_SCHEMA_VERSION,
        state: SlotPhase::Preparing,
        scratch_subdir: scratch_subdir.clone(),
        workspace_key: workspace_key.clone(),
    };
    persist_slot_state(&options.pool_dir, state_rel, &preparing)?;

    let workspace_dir_rel = WorkspaceRelPath::try_from("workspace").map_err(containment)?;
    let siblings_dir_rel = WorkspaceRelPath::try_from("siblings").map_err(containment)?;
    let target_dir_rel = WorkspaceRelPath::try_from("target").map_err(containment)?;
    create_confined_dir_all(&scratch_root, &workspace_dir_rel).map_err(containment)?;
    create_confined_dir_all(&scratch_root, &siblings_dir_rel).map_err(containment)?;
    create_confined_dir_all(&scratch_root, &target_dir_rel).map_err(containment)?;

    let workspace_dir = workspace_dir_rel.to_confined_path(&scratch_root);
    let siblings_dir = siblings_dir_rel.to_confined_path(&scratch_root);

    let scratch_opts = ScratchOptions {
        parent_dir: Some(options.pool_dir.clone()),
        max_dir_depth: options.max_dir_depth,
    };
    let mut stats = ScratchStats {
        dirs_created: 3,
        ..ScratchStats::default()
    };

    {
        let mut ctx = CopyCtx {
            options: &scratch_opts,
            stats: &mut stats,
            metrics,
        };
        validate_source_root(&workspace.root, &ctx)?;
        copy_tree(&workspace.root, &workspace_dir, &mut ctx)?;
        for sibling in &workspace.siblings {
            validate_source_root(&sibling.source_root, &ctx)?;
            let slug_rel = WorkspaceRelPath::try_from(format!("siblings/{}", sibling.slug))
                .map_err(containment)?;
            create_confined_dir_all(&scratch_root, &slug_rel).map_err(containment)?;
            ctx.stats.dirs_created += 1;
            let dest = slug_rel.to_confined_path(&scratch_root);
            copy_tree(&sibling.source_root, &dest, &mut ctx)?;
        }
    }

    rewrite_scratch_manifests(workspace, &scratch_root, &workspace_dir, &siblings_dir)?;
    if let Some(m) = metrics {
        m.record_disk_ratio(stats.disk_ratio());
    }

    let kept_root = temp.keep();
    Ok((kept_root, scratch_subdir, stats))
}

/// Incrementally synchronizes `source_root` into `dest_root` without following symlinks,
/// preserving modification times of unchanged files so Cargo incremental builds stay warm,
/// and pruning any files or directories removed from `source_root`.
fn sync_tree_incremental(
    source_root: &Path,
    dest_root: &Path,
    ctx: &mut CopyCtx<'_>,
) -> Result<(), ExecError> {
    let mut live_files: BTreeSet<String> = BTreeSet::new();
    let mut live_dirs: BTreeSet<String> = BTreeSet::new();
    let mut queue: Vec<(PathBuf, String)> = vec![(source_root.to_path_buf(), String::new())];

    while let Some((dir, rel)) = queue.pop() {
        let entries = match fs::read_dir(&dir) {
            Ok(entries) => entries,
            Err(err) => return Err(scratch_io(scrub_host_path(&dir, source_root), &err)),
        };

        for entry in entries {
            let entry = match entry {
                Ok(entry) => entry,
                Err(err) => return Err(scratch_io(scrub_host_path(&dir, source_root), &err)),
            };
            let Some(name) = entry.file_name().to_str().map(str::to_owned) else {
                reject_confinement(ctx, "<non-UTF-8 path entry>")?;
                continue;
            };

            let full = dir.join(&name);
            let meta = match fs::symlink_metadata(&full) {
                Ok(meta) => meta,
                Err(err) => return Err(scratch_io(scrub_host_path(&full, source_root), &err)),
            };
            if is_symlink_or_reparse(&meta) {
                let scrubbed = scrub_host_path(&full, source_root);
                if let Some(m) = ctx.metrics {
                    m.note_confinement_rejected();
                }
                warn!(
                    target: "turtles_exec",
                    "scratch incremental sync rejected symlink or reparse point at {}", scrubbed
                );
                return Err(scratch_mirror(format!(
                    "symlink or reparse point rejected at '{scrubbed}'"
                )));
            }

            let child_rel = if rel.is_empty() {
                name.clone()
            } else {
                format!("{rel}/{name}")
            };

            if meta.file_type().is_dir() {
                if (rel.is_empty() && name == "target")
                    || name == ".git"
                    || (rel == ".turtles" && name == "cache")
                {
                    ctx.stats.excluded_dirs += 1;
                    continue;
                }
                let depth = child_rel.split('/').count();
                if depth > ctx.options.max_dir_depth {
                    return Err(scratch_mirror(format!(
                        "mirrored directory depth exceeded {}",
                        ctx.options.max_dir_depth
                    )));
                }
                let rel_path =
                    WorkspaceRelPath::try_from(child_rel.as_str()).map_err(containment)?;
                create_confined_dir_all(dest_root, &rel_path).map_err(containment)?;
                live_dirs.insert(rel_path.as_str().to_owned());
                queue.push((full, rel_path.as_str().to_owned()));
            } else if meta.file_type().is_file() {
                let file_rel =
                    WorkspaceRelPath::try_from(child_rel.as_str()).map_err(containment)?;
                live_files.insert(file_rel.as_str().to_owned());
                sync_single_file(source_root, dest_root, &file_rel, meta.len(), ctx)?;
            } else {
                reject_confinement(ctx, &name)?;
            }
        }
    }

    prune_stale_entries(dest_root, &live_files, &live_dirs, ctx.metrics)?;
    Ok(())
}

fn owner_mode_matches(dst: &fs::File, owner_exec: bool) -> io::Result<bool> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let expected = if owner_exec { 0o700 } else { 0o600 };
        let actual = dst.metadata()?.permissions().mode() & 0o7777;
        Ok(actual == expected)
    }
    #[cfg(not(unix))]
    {
        let _ = (dst, owner_exec);
        Ok(true)
    }
}

fn sync_single_file(
    source_root: &Path,
    dest_root: &Path,
    file_rel: &WorkspaceRelPath,
    src_len: u64,
    ctx: &mut CopyCtx<'_>,
) -> Result<(), ExecError> {
    let dest_abs = file_rel.to_confined_path(dest_root);
    let mut needs_write = true;

    match fs::symlink_metadata(&dest_abs) {
        Ok(dst_meta) => {
            if is_symlink_or_reparse(&dst_meta) {
                if let Some(m) = ctx.metrics {
                    m.note_confinement_rejected();
                }
                return Err(scratch_mirror(format!(
                    "symlink or reparse point rejected at '{}'",
                    file_rel.as_str()
                )));
            }
            if dst_meta.file_type().is_dir() {
                remove_confined_tree(&dest_abs, dest_root, ctx.metrics)?;
            } else if dst_meta.file_type().is_file() && dst_meta.len() == src_len {
                let mut src = match open_confined_readonly(source_root, file_rel) {
                    Ok(f) => f,
                    Err(err) => return Err(source_containment(source_root, file_rel, ctx, err)),
                };
                let mut dst = open_confined_readonly(dest_root, file_rel).map_err(containment)?;
                let owner_exec = match source_file_owner_executable(&src) {
                    Ok(exec) => exec,
                    Err(err) => return Err(scratch_io(file_rel.as_str(), &err)),
                };
                let mode_matches = match owner_mode_matches(&dst, owner_exec) {
                    Ok(matches) => matches,
                    Err(err) => return Err(scratch_io(file_rel.as_str(), &err)),
                };
                if mode_matches {
                    let same = match files_identical(&mut src, &mut dst) {
                        Ok(same) => same,
                        Err(err) => return Err(scratch_io(file_rel.as_str(), &err)),
                    };
                    if same {
                        needs_write = false;
                    }
                }
            }
        }
        Err(err) if err.kind() == io::ErrorKind::NotFound => {}
        Err(err) => return Err(scratch_io(file_rel.as_str(), &err)),
    }

    if needs_write {
        let mut src = match open_confined_readonly(source_root, file_rel) {
            Ok(f) => f,
            Err(err) => return Err(source_containment(source_root, file_rel, ctx, err)),
        };
        let owner_exec = match source_file_owner_executable(&src) {
            Ok(exec) => exec,
            Err(err) => return Err(scratch_io(file_rel.as_str(), &err)),
        };
        let mut dst =
            open_confined_truncate_writable_with_owner_exec(dest_root, file_rel, owner_exec)
                .map_err(containment)?;
        let copied = match io::copy(&mut src, &mut dst) {
            Ok(copied) => copied,
            Err(err) => return Err(scratch_io(file_rel.as_str(), &err)),
        };
        ctx.stats.files_copied += 1;
        ctx.stats.source_bytes += src_len;
        ctx.stats.scratch_bytes += copied;
    } else {
        ctx.stats.source_bytes += src_len;
        ctx.stats.scratch_bytes += src_len;
    }
    Ok(())
}

fn files_identical(src: &mut fs::File, dst: &mut fs::File) -> io::Result<bool> {
    let mut buf_a = [0u8; COMPARE_BUF_BYTES];
    let mut buf_b = [0u8; COMPARE_BUF_BYTES];
    loop {
        let n_a = read_chunk(src, &mut buf_a)?;
        let n_b = read_chunk(dst, &mut buf_b)?;
        if n_a != n_b || buf_a[..n_a] != buf_b[..n_b] {
            return Ok(false);
        }
        if n_a == 0 {
            return Ok(true);
        }
    }
}

fn read_chunk(file: &mut fs::File, buf: &mut [u8]) -> io::Result<usize> {
    let mut total = 0;
    while total < buf.len() {
        match file.read(&mut buf[total..]) {
            Ok(0) => break,
            Ok(n) => total += n,
            Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
            Err(err) => return Err(err),
        }
    }
    Ok(total)
}

fn prune_stale_entries(
    dest_root: &Path,
    live_files: &BTreeSet<String>,
    live_dirs: &BTreeSet<String>,
    metrics: Option<&ScratchMetrics>,
) -> Result<(), ExecError> {
    let mut dirs_to_visit: Vec<(PathBuf, String)> = vec![(dest_root.to_path_buf(), String::new())];
    let mut stale_dirs: Vec<PathBuf> = Vec::new();

    while let Some((dir, rel)) = dirs_to_visit.pop() {
        let entries = match fs::read_dir(&dir) {
            Ok(entries) => entries,
            Err(err) => return Err(scratch_io(scrub_host_path(&dir, dest_root), &err)),
        };
        for entry in entries {
            let entry = match entry {
                Ok(entry) => entry,
                Err(err) => return Err(scratch_io(scrub_host_path(&dir, dest_root), &err)),
            };
            let full = entry.path();
            let meta = match fs::symlink_metadata(&full) {
                Ok(meta) => meta,
                Err(err) => return Err(scratch_io(scrub_host_path(&full, dest_root), &err)),
            };
            if is_symlink_or_reparse(&meta) {
                if let Some(m) = metrics {
                    m.note_confinement_rejected();
                }
                return Err(scratch_mirror(format!(
                    "symlink or reparse point rejected at '{}'",
                    scrub_host_path(&full, dest_root)
                )));
            }
            let Some(name) = entry.file_name().to_str().map(str::to_owned) else {
                return Err(scratch_mirror("non-UTF-8 entry inside reusable scratch"));
            };
            let child_rel = if rel.is_empty() {
                name
            } else {
                format!("{rel}/{name}")
            };

            if meta.file_type().is_dir() {
                if live_dirs.contains(&child_rel) {
                    dirs_to_visit.push((full, child_rel));
                } else {
                    stale_dirs.push(full);
                }
            } else if !live_files.contains(&child_rel)
                && let Err(err) = fs::remove_file(&full)
            {
                return Err(scratch_io(&child_rel, &err));
            }
        }
    }

    for dir in stale_dirs {
        remove_confined_tree(&dir, dest_root, metrics)?;
    }
    Ok(())
}

fn prune_stale_sibling_dirs(
    siblings_dir: &Path,
    expected_slugs: &BTreeSet<&str>,
    metrics: Option<&ScratchMetrics>,
) -> Result<(), ExecError> {
    let entries = match fs::read_dir(siblings_dir) {
        Ok(entries) => entries,
        Err(err) => return Err(scratch_io("siblings", &err)),
    };
    for entry in entries {
        let entry = match entry {
            Ok(entry) => entry,
            Err(err) => return Err(scratch_io("siblings", &err)),
        };
        let full = entry.path();
        let meta = match fs::symlink_metadata(&full) {
            Ok(meta) => meta,
            Err(err) => return Err(scratch_io(scrub_host_path(&full, siblings_dir), &err)),
        };
        if is_symlink_or_reparse(&meta) {
            if let Some(m) = metrics {
                m.note_confinement_rejected();
            }
            return Err(scratch_mirror(format!(
                "symlink or reparse point rejected at 'siblings/{}'",
                scrub_host_path(&full, siblings_dir)
            )));
        }
        let name = entry.file_name().to_string_lossy().into_owned();
        if meta.file_type().is_dir() {
            if !expected_slugs.contains(name.as_str()) {
                remove_confined_tree(&full, siblings_dir, metrics)?;
            }
        } else if let Err(err) = fs::remove_file(&full) {
            return Err(scratch_io(scrub_host_path(&full, siblings_dir), &err));
        }
    }
    Ok(())
}

fn remove_confined_subdir_if_exists(
    pool_dir: &Path,
    subdir: &WorkspaceRelPath,
    metrics: Option<&ScratchMetrics>,
) -> Result<(), ExecError> {
    let target = subdir.to_confined_path(pool_dir);
    match fs::symlink_metadata(&target) {
        Ok(meta) => {
            if is_symlink_or_reparse(&meta) {
                if let Some(m) = metrics {
                    m.note_confinement_rejected();
                }
                return Err(scratch_mirror(format!(
                    "symlink or reparse point rejected at '{}'",
                    subdir.as_str()
                )));
            }
            if meta.file_type().is_dir() {
                remove_confined_tree(&target, pool_dir, metrics)?;
            } else if let Err(err) = fs::remove_file(&target) {
                return Err(scratch_io(subdir.as_str(), &err));
            }
            Ok(())
        }
        Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(err) => Err(scratch_io(subdir.as_str(), &err)),
    }
}

/// Recursively removes `root` without ever following symlinks or reparse points.
fn remove_confined_tree(
    root: &Path,
    scrub_base: &Path,
    metrics: Option<&ScratchMetrics>,
) -> Result<(), ExecError> {
    let meta = match fs::symlink_metadata(root) {
        Ok(meta) => meta,
        Err(err) => return Err(scratch_io(scrub_host_path(root, scrub_base), &err)),
    };
    if is_symlink_or_reparse(&meta) {
        if let Some(m) = metrics {
            m.note_confinement_rejected();
        }
        return Err(scratch_mirror(format!(
            "symlink or reparse point rejected at '{}'",
            scrub_host_path(root, scrub_base)
        )));
    }
    if !meta.file_type().is_dir() {
        return match fs::remove_file(root) {
            Ok(()) => Ok(()),
            Err(err) => Err(scratch_io(scrub_host_path(root, scrub_base), &err)),
        };
    }

    let mut stack = vec![root.to_path_buf()];
    let mut dirs_postorder = Vec::new();
    while let Some(dir) = stack.pop() {
        dirs_postorder.push(dir.clone());
        let entries = match fs::read_dir(&dir) {
            Ok(entries) => entries,
            Err(err) => return Err(scratch_io(scrub_host_path(&dir, scrub_base), &err)),
        };
        for entry in entries {
            let entry = match entry {
                Ok(entry) => entry,
                Err(err) => return Err(scratch_io(scrub_host_path(&dir, scrub_base), &err)),
            };
            let full = entry.path();
            let child_meta = match fs::symlink_metadata(&full) {
                Ok(meta) => meta,
                Err(err) => return Err(scratch_io(scrub_host_path(&full, scrub_base), &err)),
            };
            if is_symlink_or_reparse(&child_meta) {
                if let Some(m) = metrics {
                    m.note_confinement_rejected();
                }
                return Err(scratch_mirror(format!(
                    "symlink or reparse point rejected at '{}'",
                    scrub_host_path(&full, scrub_base)
                )));
            }
            if child_meta.file_type().is_dir() {
                stack.push(full);
            } else if let Err(err) = fs::remove_file(&full) {
                return Err(scratch_io(scrub_host_path(&full, scrub_base), &err));
            }
        }
    }

    for dir in dirs_postorder.into_iter().rev() {
        if let Err(err) = fs::remove_dir(&dir) {
            return Err(scratch_io(scrub_host_path(&dir, scrub_base), &err));
        }
    }
    Ok(())
}

/// Deterministically removes all confined `turtles-scratch-*` directories, state
/// markers, lock files, and orphaned temp files inside `pool_dir`, returning zero
/// residual counts when clean. Rejects symlinks or reparse points fail-closed.
pub fn cleanup_reusable_scratch_pool(
    pool_dir: &Path,
    metrics: Option<&ScratchMetrics>,
) -> Result<ScratchPoolCleanupStats, ExecError> {
    match validate_confined_dir_root(pool_dir) {
        Ok(()) => {}
        Err(PathContainmentError::NotFound { .. }) => {
            return Ok(ScratchPoolCleanupStats::default());
        }
        Err(err) => {
            if matches!(
                err,
                PathContainmentError::SymlinkDetected { .. }
                    | PathContainmentError::NotADirectory { .. }
            ) && let Some(m) = metrics
            {
                m.note_confinement_rejected();
            }
            return Err(scratch_mirror(err.to_string()));
        }
    }

    let mut stats = ScratchPoolCleanupStats::default();
    let entries = match fs::read_dir(pool_dir) {
        Ok(entries) => entries,
        Err(err) => return Err(scratch_io(scrub_host_path(pool_dir, pool_dir), &err)),
    };
    for entry in entries {
        let entry = match entry {
            Ok(entry) => entry,
            Err(err) => return Err(scratch_io(scrub_host_path(pool_dir, pool_dir), &err)),
        };
        let full = entry.path();
        let meta = match fs::symlink_metadata(&full) {
            Ok(meta) => meta,
            Err(err) => return Err(scratch_io(scrub_host_path(&full, pool_dir), &err)),
        };
        if is_symlink_or_reparse(&meta) {
            if let Some(m) = metrics {
                m.note_confinement_rejected();
            }
            return Err(scratch_mirror(format!(
                "symlink or reparse point rejected at '{}'",
                scrub_host_path(&full, pool_dir)
            )));
        }
        let name = entry.file_name().to_string_lossy().into_owned();
        if meta.file_type().is_dir() && name.starts_with(SCRATCH_PREFIX) {
            remove_confined_tree(&full, pool_dir, metrics)?;
            stats.removed_scratch_dirs += 1;
        } else if meta.file_type().is_file() {
            if name.starts_with("slot-") && name.ends_with(".state.json") {
                if let Err(err) = fs::remove_file(&full) {
                    return Err(scratch_io(&name, &err));
                }
                stats.removed_state_files += 1;
            } else if name.starts_with("slot-") && name.ends_with(".lock") {
                if let Err(err) = fs::remove_file(&full) {
                    return Err(scratch_io(&name, &err));
                }
                stats.removed_lock_files += 1;
            } else if name.starts_with(".tmp")
                && let Err(err) = fs::remove_file(&full)
            {
                return Err(scratch_io(&name, &err));
            }
        }
    }

    // Re-scan to measure exact residual scratch directories and temp artifacts.
    let rescan = match fs::read_dir(pool_dir) {
        Ok(entries) => entries,
        Err(err) => return Err(scratch_io(scrub_host_path(pool_dir, pool_dir), &err)),
    };
    for entry in rescan {
        let entry = match entry {
            Ok(entry) => entry,
            Err(err) => return Err(scratch_io(scrub_host_path(pool_dir, pool_dir), &err)),
        };
        let name = entry.file_name().to_string_lossy().into_owned();
        let meta = match fs::symlink_metadata(entry.path()) {
            Ok(meta) => meta,
            Err(err) => return Err(scratch_io(&name, &err)),
        };
        if meta.file_type().is_dir() && name.starts_with(SCRATCH_PREFIX) {
            stats.remaining_scratch_dirs += 1;
        } else if (name.starts_with("slot-")
            && (name.ends_with(".state.json") || name.ends_with(".lock")))
            || name.starts_with(".tmp")
        {
            stats.remaining_temp_artifacts += 1;
        }
    }

    Ok(stats)
}

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
mod tests {
    use std::fs;
    use std::path::Path;

    use opentelemetry::metrics::MeterProvider as _;
    use opentelemetry_sdk::metrics::SdkMeterProvider;
    use turtles_model::WorkspaceRelPath;

    use super::{
        SCRATCH_SLOT_SCHEMA_VERSION, ScratchReuseFallbackReason, ScratchReuseOptions, SlotPhase,
        SlotState, cleanup_reusable_scratch_pool, compute_workspace_slot_key, owner_mode_matches,
        prepare_reusable_scratch,
    };
    use crate::{DiscoverOptions, ExecError, ScratchMetrics, discover_workspace};

    fn create_0700_pool(parent: &Path, name: &str) -> std::path::PathBuf {
        let pool = parent.join(name);
        fs::create_dir_all(&pool).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&pool, fs::Permissions::from_mode(0o700)).unwrap();
        }
        pool
    }

    fn seed_ws(root: &Path) {
        fs::create_dir_all(root.join("src")).unwrap();
        fs::write(
            root.join("Cargo.toml"),
            "[package]\nname = \"reuse_demo\"\nversion = \"0.1.0\"\nedition = \"2024\"\n",
        )
        .unwrap();
        fs::write(
            root.join("src/lib.rs"),
            "pub fn add(a: i32, b: i32) -> i32 { a + b }\n",
        )
        .unwrap();
        fs::write(root.join("src/extra.rs"), "pub fn extra() -> i32 { 7 }\n").unwrap();
    }

    #[test]
    fn reusable_scratch_reuses_target_preserves_unchanged_mtimes_prunes_deleted_and_cleans_up() {
        let base = tempfile::tempdir().unwrap();
        let ws_dir = base.path().join("ws");
        seed_ws(&ws_dir);
        let pool_dir = create_0700_pool(base.path(), "pool");

        let provider = SdkMeterProvider::builder().build();
        let metrics = ScratchMetrics::new(&provider.meter("turtles-exec"));
        let ws = discover_workspace(&ws_dir, &DiscoverOptions::default()).unwrap();
        let opts = ScratchReuseOptions::new(&pool_dir);

        // First run: fresh confined slot, not reused yet.
        let mut first = prepare_reusable_scratch(&ws, &opts, Some(&metrics)).unwrap();
        assert!(!first.reused);
        assert_eq!(first.fallback_reason, None);
        assert!(!first.scratch.is_reused());

        let first_root = first.scratch.scratch_root().to_path_buf();
        let target_artifact = first.scratch.cargo_target_dir().join("incremental.marker");
        fs::write(&target_artifact, b"warm-cargo-artifact").unwrap();
        let extra_mtime_before =
            fs::symlink_metadata(first.scratch.workspace_root().join("src/extra.rs"))
                .unwrap()
                .modified()
                .unwrap();
        first.scratch.mark_ready().unwrap();
        drop(first);

        // Second run: same-length edit on lib.rs exercises content comparison + preserves unchanged extra.rs mtime.
        fs::write(
            ws_dir.join("src/lib.rs"),
            "pub fn add(a: i32, b: i32) -> i32 { a - b }\n",
        )
        .unwrap();
        let mut second = prepare_reusable_scratch(&ws, &opts, Some(&metrics)).unwrap();
        assert!(second.reused);
        assert!(second.scratch.is_reused());
        assert_eq!(second.fallback_reason, None);
        assert_eq!(second.scratch.scratch_root(), first_root.as_path());
        assert_eq!(
            fs::read(&target_artifact).unwrap(),
            b"warm-cargo-artifact",
            "<scratch>/target/ must be preserved across incremental reuse"
        );
        assert_eq!(
            fs::symlink_metadata(second.scratch.workspace_root().join("src/extra.rs"))
                .unwrap()
                .modified()
                .unwrap(),
            extra_mtime_before,
            "unchanged file mtime must be preserved"
        );
        assert!(
            fs::read_to_string(second.scratch.workspace_root().join("src/lib.rs"))
                .unwrap()
                .contains("a - b")
        );
        second.scratch.mark_ready().unwrap();
        drop(second);

        // Third run after deleting src/extra.rs and adding wait_for_lock prunes deleted file.
        fs::remove_file(ws_dir.join("src/extra.rs")).unwrap();
        let mut wait_opts = opts.clone();
        wait_opts.wait_for_lock = true;
        let mut third = prepare_reusable_scratch(&ws, &wait_opts, Some(&metrics)).unwrap();
        assert!(third.reused);
        assert!(!third.scratch.workspace_root().join("src/extra.rs").exists());
        third.scratch.mark_ready().unwrap();
        drop(third);

        // Cleanup removes everything (including orphaned .tmp file) with zero residuals.
        fs::write(pool_dir.join(".tmp-orphan"), b"stale").unwrap();
        let cleaned = cleanup_reusable_scratch_pool(&pool_dir, Some(&metrics)).unwrap();
        assert_eq!(cleaned.removed_scratch_dirs, 1);
        assert_eq!(cleaned.removed_state_files, 1);
        assert_eq!(cleaned.removed_lock_files, 1);
        assert_eq!(cleaned.remaining_scratch_dirs, 0);
        assert_eq!(cleaned.remaining_temp_artifacts, 0);
        assert_eq!(fs::read_dir(&pool_dir).unwrap().count(), 0);

        // Cleanup on nonexistent pool is idempotent and returns zeros.
        let missing = cleanup_reusable_scratch_pool(&base.path().join("absent"), None).unwrap();
        assert_eq!(missing.remaining_scratch_dirs, 0);
        assert_eq!(missing.remaining_temp_artifacts, 0);
    }

    #[test]
    fn reusable_scratch_recovers_from_interrupted_preparing_corrupt_state_and_lock_contention() {
        let base = tempfile::tempdir().unwrap();
        let ws_dir = base.path().join("ws");
        seed_ws(&ws_dir);
        let pool_dir = create_0700_pool(base.path(), "pool");
        let ephemeral_parent = base.path().join("ephemeral");
        fs::create_dir_all(&ephemeral_parent).unwrap();

        let ws = discover_workspace(&ws_dir, &DiscoverOptions::default()).unwrap();
        let opts = ScratchReuseOptions {
            pool_dir: pool_dir.clone(),
            wait_for_lock: false,
            max_dir_depth: 128,
            ephemeral_fallback_parent: Some(ephemeral_parent.clone()),
        };

        // 1. Interrupted run (dropped without mark_ready -> stays in "preparing").
        let interrupted = prepare_reusable_scratch(&ws, &opts, None).unwrap();
        let stale_root = interrupted.scratch.scratch_root().to_path_buf();
        drop(interrupted);

        let mut recovered = prepare_reusable_scratch(&ws, &opts, None).unwrap();
        assert!(!recovered.reused);
        assert_eq!(
            recovered.fallback_reason,
            Some(ScratchReuseFallbackReason::InterruptedOrCorruptState)
        );
        assert!(
            !stale_root.exists(),
            "stale interrupted scratch must be removed"
        );
        recovered.scratch.mark_ready().unwrap();

        // 2. While `recovered` holds the exclusive slot lock, a concurrent non-blocking call
        //    falls back cleanly to an isolated ephemeral scratch.
        let contended = prepare_reusable_scratch(&ws, &opts, None).unwrap();
        assert!(!contended.reused);
        assert_eq!(
            contended.fallback_reason,
            Some(ScratchReuseFallbackReason::LockContended)
        );
        assert!(
            contended
                .scratch
                .scratch_root()
                .starts_with(&ephemeral_parent)
        );
        drop(contended);
        assert_eq!(
            fs::read_dir(&ephemeral_parent).unwrap().count(),
            0,
            "ephemeral fallback scratch must clean up on drop"
        );
        drop(recovered);

        // 3. Corrupt state marker falls back cleanly.
        let slot_key = compute_workspace_slot_key(&ws);
        let state_path = pool_dir.join(format!("slot-{}.state.json", &slot_key.as_str()[..16]));
        fs::write(&state_path, b"{not valid json").unwrap();
        let mut after_corrupt = prepare_reusable_scratch(&ws, &opts, None).unwrap();
        assert!(!after_corrupt.reused);
        assert_eq!(
            after_corrupt.fallback_reason,
            Some(ScratchReuseFallbackReason::InterruptedOrCorruptState)
        );
        after_corrupt.scratch.mark_ready().unwrap();
        drop(after_corrupt);

        // 4. SlotState codec rejects unknown fields, invalid phase, bad subdir, and deep JSON.
        let valid = SlotState {
            schema_version: SCRATCH_SLOT_SCHEMA_VERSION,
            state: SlotPhase::Ready,
            scratch_subdir: WorkspaceRelPath::try_from("turtles-scratch-abc").unwrap(),
            workspace_key: slot_key,
        };
        let bytes = valid.to_json_bytes().unwrap();
        assert_eq!(SlotState::from_json_bytes(&bytes).unwrap(), valid);

        let mut map: serde_json::Map<String, serde_json::Value> =
            serde_json::from_slice(&bytes).unwrap();
        map.insert("extra".to_owned(), serde_json::Value::Bool(true));
        assert_eq!(
            SlotState::from_json_bytes(&serde_json::to_vec(&map).unwrap()),
            Err("unknown_field")
        );
        assert_eq!(
            SlotState::from_json_bytes(
                format!("{}{}", "[".repeat(135), "]".repeat(135)).as_bytes()
            ),
            Err("depth_limit")
        );
        assert_eq!(SlotState::from_json_bytes(b"[]"), Err("not_object"));

        cleanup_reusable_scratch_pool(&pool_dir, None).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn reusable_scratch_enforces_0700_permissions_and_rejects_symlinks_fail_closed() {
        use std::os::unix::fs::{PermissionsExt, symlink};

        let base = tempfile::tempdir().unwrap();
        let ws_dir = base.path().join("ws");
        seed_ws(&ws_dir);
        let ws = discover_workspace(&ws_dir, &DiscoverOptions::default()).unwrap();

        let provider = SdkMeterProvider::builder().build();
        let metrics = ScratchMetrics::new(&provider.meter("turtles-exec"));

        // 1. Loose 0755 pool directory rejected fail-closed.
        let loose_pool = base.path().join("loose-pool");
        fs::create_dir_all(&loose_pool).unwrap();
        fs::set_permissions(&loose_pool, fs::Permissions::from_mode(0o755)).unwrap();
        let err =
            prepare_reusable_scratch(&ws, &ScratchReuseOptions::new(&loose_pool), Some(&metrics))
                .unwrap_err();
        assert!(matches!(err, ExecError::ScratchMirror { .. }));

        // 2. Symlinked pool directory rejected fail-closed.
        let real_pool = create_0700_pool(base.path(), "real-pool");
        let linked_pool = base.path().join("linked-pool");
        symlink(&real_pool, &linked_pool).unwrap();
        let err =
            prepare_reusable_scratch(&ws, &ScratchReuseOptions::new(&linked_pool), Some(&metrics))
                .unwrap_err();
        assert!(matches!(err, ExecError::ScratchMirror { .. }));
        let err_cleanup = cleanup_reusable_scratch_pool(&linked_pool, Some(&metrics)).unwrap_err();
        assert!(matches!(err_cleanup, ExecError::ScratchMirror { .. }));

        // 3. Symlinked state subdir inside ready pool rejected fail-closed.
        let opts = ScratchReuseOptions::new(&real_pool);
        let mut ready = prepare_reusable_scratch(&ws, &opts, Some(&metrics)).unwrap();
        let subdir = ready.scratch.scratch_root().to_path_buf();
        ready.scratch.mark_ready().unwrap();
        drop(ready);

        let outside = tempfile::tempdir().unwrap();
        fs::remove_dir_all(&subdir).unwrap();
        symlink(outside.path(), &subdir).unwrap();
        let err = prepare_reusable_scratch(&ws, &opts, Some(&metrics)).unwrap_err();
        assert!(matches!(err, ExecError::ScratchMirror { .. }));
    }

    #[test]
    fn incremental_sync_detects_owner_exec_mode_changes_on_identical_bytes() {
        let base = tempfile::tempdir().unwrap();
        let ws_dir = base.path().join("ws");
        seed_ws(&ws_dir);
        let script_path = ws_dir.join("scripts/run.sh");
        fs::create_dir_all(script_path.parent().unwrap()).unwrap();
        fs::write(&script_path, "#!/bin/sh\necho ok\n").unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&script_path, fs::Permissions::from_mode(0o644)).unwrap();
        }

        let pool_dir = create_0700_pool(base.path(), "pool");
        let ws = discover_workspace(&ws_dir, &DiscoverOptions::default()).unwrap();
        let opts = ScratchReuseOptions::new(&pool_dir);

        let mut first = prepare_reusable_scratch(&ws, &opts, None).unwrap();
        let scratch_script = first.scratch.workspace_root().join("scripts/run.sh");
        let dst_handle = fs::File::open(&scratch_script).unwrap();
        assert!(owner_mode_matches(&dst_handle, false).unwrap());
        drop(dst_handle);
        first.scratch.mark_ready().unwrap();
        drop(first);

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;

            // Toggle +x with unchanged bytes -> incremental sync rewrites to 0o700.
            fs::set_permissions(&script_path, fs::Permissions::from_mode(0o755)).unwrap();
            let mut second = prepare_reusable_scratch(&ws, &opts, None).unwrap();
            assert!(second.reused);
            assert_eq!(second.scratch.stats().files_copied, 1);
            let mode_exec = fs::symlink_metadata(&scratch_script)
                .unwrap()
                .permissions()
                .mode()
                & 0o7777;
            assert_eq!(mode_exec, 0o700);
            let dst_exec = fs::File::open(&scratch_script).unwrap();
            assert!(owner_mode_matches(&dst_exec, true).unwrap());
            assert!(!owner_mode_matches(&dst_exec, false).unwrap());
            drop(dst_exec);
            second.scratch.mark_ready().unwrap();
            drop(second);

            // Toggle -x with unchanged bytes -> incremental sync rewrites to 0o600.
            fs::set_permissions(&script_path, fs::Permissions::from_mode(0o644)).unwrap();
            let mut third = prepare_reusable_scratch(&ws, &opts, None).unwrap();
            assert!(third.reused);
            assert_eq!(third.scratch.stats().files_copied, 1);
            let mode_plain = fs::symlink_metadata(&scratch_script)
                .unwrap()
                .permissions()
                .mode()
                & 0o7777;
            assert_eq!(mode_plain, 0o600);
            third.scratch.mark_ready().unwrap();
            drop(third);
        }
    }
}
