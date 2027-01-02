//! Locked, confined scratch workspace reuse pool for incremental live builds.
//!
//! Stores reusable scratch slots inside an explicit caller-supplied owner-only
//! (`0700` on Unix) pool directory, synchronized by persistent cross-OS
//! `slot-<hash16>.lock` files and atomic `slot-<hash16>.state.json` phase
//! markers (`"preparing"` -> `"ready"`). Unchanged files keep their existing
//! modification times so Cargo incremental artifacts in `<scratch>/target/`
//! remain warm across live rebuilds, while interrupted or corrupt slots fall
//! back to a clean confined full mirror.

mod lru;
mod stat_index;

use std::collections::BTreeSet;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};

use serde_json::{Map as JsonMap, Value as JsonValue};
use tempfile::Builder;
use tracing::{info_span, warn};
use turtles_model::{
    CacheKey, DEFAULT_MAX_DIAGNOSTIC_BYTES, FramedHasher, MAX_CONFIG_BYTES, MAX_JSON_NESTING_DEPTH,
    PathContainmentError, ReadBoundedError, SchemaError, TurtlesError, WorkspaceRelPath,
    create_confined_dir_all, exceeds_json_depth_limit, is_symlink_or_reparse,
    open_confined_lock_file, open_confined_readonly, read_bounded, sanitize_diagnostic_fragment,
    scrub_host_path, validate_confined_dir_root,
};

use crate::cache::write_and_persist_bytes;
use crate::enclosing::{
    EnclosingLayoutPlan, copy_enclosing_toolchain_files, resolve_enclosing_layout,
    sync_enclosing_toolchain_files_incremental,
};
use crate::mirror_filter::{EntryAction, WorkspaceMirrorFilter};
use crate::scratch::{
    CopyCtx, DEFAULT_MAX_DIR_DEPTH, ScratchMetrics, ScratchOptions, ScratchStats, ScratchWorkspace,
    build_mirror_excluded_dirs, containment, map_mirror_filter_err, prepare_scratch,
    reject_confinement, resolve_source_symlink_for_copy, rewrite_scratch_manifests, scratch_io,
    scratch_mirror, validate_source_root, verify_scratch_root_permissions,
};

use crate::sibling_assets::{
    MirroredSiblingAssetPlan, SiblingAssetCaps, clear_readonly_for_teardown,
    copy_mirrored_sibling_assets, prune_enclosing_stale_entries,
    sync_mirrored_sibling_assets_incremental,
};
use crate::workspace::TargetWorkspace;
use crate::{ExecError, os_type_label};
pub(crate) use lru::now_epoch_secs;
pub use lru::{
    DEFAULT_SCRATCH_POOL_MAX_BYTES, DEFAULT_SCRATCH_POOL_SUBDIR, ScratchPoolEvictionStats,
    ensure_confined_scratch_pool_dir,
};

/// On-disk schema version for `<pool_dir>/slot-<hash16>.state.json`.
pub const SCRATCH_SLOT_SCHEMA_VERSION: u32 = 1;

const SCRATCH_PREFIX: &str = "turtles-scratch-";
#[cfg(test)]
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
    pub sibling_assets: Option<MirroredSiblingAssetPlan>,
    pub sibling_asset_caps: SiblingAssetCaps,
    pub max_pool_bytes: Option<u64>,
    pub excluded_workspace_dirs: Vec<String>,
}

impl ScratchReuseOptions {
    pub fn new(pool_dir: impl Into<PathBuf>) -> Self {
        Self {
            pool_dir: pool_dir.into(),
            wait_for_lock: false,
            max_dir_depth: DEFAULT_MAX_DIR_DEPTH,
            ephemeral_fallback_parent: None,
            sibling_assets: None,
            sibling_asset_caps: SiblingAssetCaps::default(),
            max_pool_bytes: Some(DEFAULT_SCRATCH_POOL_MAX_BYTES),
            excluded_workspace_dirs: Vec::new(),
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
    slot_stem: String,
    workspace_key: CacheKey,
    state_rel: WorkspaceRelPath,
    max_pool_bytes: Option<u64>,
    max_dir_depth: usize,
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

    pub(crate) fn slot_identity(&self) -> (&Path, &CacheKey, &WorkspaceRelPath) {
        (&self.pool_dir, &self.workspace_key, &self.scratch_subdir)
    }

    pub(crate) fn mark_ready(&mut self) -> Result<(), ExecError> {
        self.mark_ready_with_scope_key(None)
    }

    pub(crate) fn mark_ready_with_scope_key(
        &mut self,
        compiled_scope_key: Option<CacheKey>,
    ) -> Result<(), ExecError> {
        let ready = SlotState {
            schema_version: SCRATCH_SLOT_SCHEMA_VERSION,
            state: SlotPhase::Ready,
            scratch_subdir: self.scratch_subdir.clone(),
            workspace_key: self.workspace_key.clone(),
            last_used_epoch_secs: lru::now_epoch_secs(),
            compiled_scope_key,
        };
        persist_slot_state(&self.pool_dir, &self.state_rel, &ready)?;
        if let Some(cap) = self.max_pool_bytes {
            let _ = lru::evict_lru_slots_if_needed(
                &self.pool_dir,
                cap,
                Some(self.slot_stem.as_str()),
                self.max_dir_depth,
                None,
            );
        }
        Ok(())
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
pub(crate) enum SlotPhase {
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
pub(crate) struct SlotState {
    pub(crate) schema_version: u32,
    pub(crate) state: SlotPhase,
    pub(crate) scratch_subdir: WorkspaceRelPath,
    pub(crate) workspace_key: CacheKey,
    pub(crate) last_used_epoch_secs: u64,
    pub(crate) compiled_scope_key: Option<CacheKey>,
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
        if self.last_used_epoch_secs > 0 {
            map.insert(
                "last_used_epoch_secs".to_owned(),
                JsonValue::from(self.last_used_epoch_secs),
            );
        }
        if let Some(scope_key) = &self.compiled_scope_key {
            map.insert(
                "compiled_scope_key".to_owned(),
                JsonValue::String(scope_key.as_str().to_owned()),
            );
        }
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

        let last_used_epoch_secs = match map.remove("last_used_epoch_secs") {
            None => 0,
            Some(v) => v.as_u64().ok_or("invalid_field")?,
        };

        let compiled_scope_key = match map.remove("compiled_scope_key") {
            None => None,
            Some(JsonValue::String(raw)) => match CacheKey::try_from(raw) {
                Ok(key) => Some(key),
                Err(_) => return Err("invalid_field"),
            },
            Some(_) => return Err("invalid_field"),
        };

        if !map.is_empty() {
            return Err("unknown_field");
        }

        Ok(Self {
            schema_version,
            state,
            scratch_subdir,
            workspace_key,
            last_used_epoch_secs,
            compiled_scope_key,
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

fn compute_workspace_slot_key(
    workspace: &TargetWorkspace,
    layout: &EnclosingLayoutPlan,
) -> CacheKey {
    let mut member_manifests: Vec<(&str, &str)> = Vec::with_capacity(workspace.members.len());
    for member in &workspace.members {
        member_manifests.push((member.name.as_str(), member.manifest_rel.as_str()));
    }
    member_manifests.sort();

    let mut siblings: Vec<(&str, &str, String, String)> =
        Vec::with_capacity(workspace.siblings.len());
    for sibling in &workspace.siblings {
        let dest = layout.sibling_dest_rel(&sibling.slug);
        siblings.push((
            sibling.slug.as_str(),
            sibling.name.as_str(),
            sibling.source_root.to_string_lossy().into_owned(),
            dest.as_str().to_owned(),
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
    for (slug, name, root, dest) in siblings {
        hasher
            .update_str(slug)
            .update_str(name)
            .update_str(&root)
            .update_str(&dest);
    }
    if let Some((ceiling, ws_rel)) = layout
        .enclosing_ceiling
        .as_deref()
        .zip(layout.workspace_rel_in_ceiling.as_ref())
    {
        hasher
            .update_str("enclosing")
            .update_str(&ceiling.to_string_lossy())
            .update_str(ws_rel.as_str());
        hasher.update_u64(layout.toolchain_files.len() as u64);
        for tc in &layout.toolchain_files {
            hasher
                .update_str(tc.rel_in_ceiling.as_str())
                .update_str(tc.content_blake3.as_str());
        }
    }
    hasher.finalize_cache_key()
}

pub(crate) fn validate_pool_dir(
    pool_dir: &Path,
    metrics: Option<&ScratchMetrics>,
) -> Result<(), ExecError> {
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

pub(crate) enum SlotLoad {
    Missing,
    Ready(SlotState),
    CorruptOrInterrupted {
        stale_subdir: Option<WorkspaceRelPath>,
        reason: &'static str,
    },
}

pub(crate) fn load_slot_state(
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

pub(crate) fn persist_slot_state(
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

    let layout = resolve_enclosing_layout(workspace, options.sibling_assets.as_ref(), metrics)?;
    let ws_rel_in_scratch = layout.workspace_rel_in_scratch.clone();
    let workspace_key = compute_workspace_slot_key(workspace, &layout);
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
                        sibling_assets: options.sibling_assets.clone(),
                        sibling_asset_caps: options.sibling_asset_caps,
                        excluded_workspace_dirs: options.excluded_workspace_dirs.clone(),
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
                &layout,
                metrics,
                &slot_stem,
                &state_rel,
                &state,
                &workspace_key,
            )? {
                let guard = ReusableScratchGuard {
                    pool_dir: options.pool_dir.clone(),
                    scratch_root: reused.0,
                    scratch_subdir: state.scratch_subdir,
                    slot_stem,
                    workspace_key,
                    state_rel,
                    max_pool_bytes: options.max_pool_bytes,
                    max_dir_depth: options.max_dir_depth,
                    lock_file: Some(lock_file),
                    reused: true,
                };
                span.record("scratch_reused", true);
                return Ok(ScratchReuseResult {
                    scratch: ScratchWorkspace::from_reusable(
                        guard,
                        ws_rel_in_scratch,
                        layout.sibling_rel_paths,
                        reused.1,
                    ),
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

    if let Some(cap) = options.max_pool_bytes {
        let _ = lru::evict_lru_slots_if_needed(
            &options.pool_dir,
            cap,
            Some(slot_stem.as_str()),
            options.max_dir_depth,
            metrics,
        )?;
    }

    let (scratch_root, scratch_subdir, stats) = create_fresh_reusable_slot(
        workspace,
        options,
        &layout,
        metrics,
        &slot_stem,
        &state_rel,
        &workspace_key,
    )?;

    let guard = ReusableScratchGuard {
        pool_dir: options.pool_dir.clone(),
        scratch_root,
        scratch_subdir,
        slot_stem,
        workspace_key,
        state_rel,
        max_pool_bytes: options.max_pool_bytes,
        max_dir_depth: options.max_dir_depth,
        lock_file: Some(lock_file),
        reused: false,
    };
    span.record("scratch_reused", false);

    Ok(ScratchReuseResult {
        scratch: ScratchWorkspace::from_reusable(
            guard,
            ws_rel_in_scratch,
            layout.sibling_rel_paths,
            stats,
        ),
        reused: false,
        fallback_reason,
    })
}

#[allow(clippy::too_many_arguments)]
fn try_reuse_ready_slot(
    workspace: &TargetWorkspace,
    options: &ScratchReuseOptions,
    layout: &EnclosingLayoutPlan,
    metrics: Option<&ScratchMetrics>,
    slot_stem: &str,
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

    let ws_rel_in_scratch = layout.workspace_rel_in_scratch.clone();
    let mut dirs_to_check: Vec<(String, PathBuf)> = Vec::new();
    let mut cur_rel = String::new();
    let mut cur_abs = scratch_root.clone();
    for seg in ws_rel_in_scratch.segments() {
        if !cur_rel.is_empty() {
            cur_rel.push('/');
        }
        cur_rel.push_str(seg);
        cur_abs.push(seg);
        dirs_to_check.push((cur_rel.clone(), cur_abs.clone()));
    }
    let workspace_dir = cur_abs;
    let siblings_dir = scratch_root.join("siblings");
    let target_dir = scratch_root.join("target");
    dirs_to_check.push(("siblings".to_owned(), siblings_dir.clone()));
    dirs_to_check.push(("target".to_owned(), target_dir));
    for (label, dir) in &dirs_to_check {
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
        last_used_epoch_secs: lru::now_epoch_secs(),
        compiled_scope_key: None,
    };
    persist_slot_state(&options.pool_dir, state_rel, &preparing)?;

    if let Err(err) = crate::worker_tmp::purge_stale_worker_tmp(
        &scratch_root.join(crate::worker_tmp::WORKER_TMP_DIR_REL),
    ) {
        if matches!(err, ExecError::ScratchMirror { .. })
            && let Some(m) = metrics
        {
            m.note_confinement_rejected();
        }
        return Err(err);
    }

    if let Err(err) = crate::const_fn_fallback::purge_stale_stage2_slots(
        &scratch_root.join(crate::const_fn_fallback::STAGE2_SLOTS_DIR_REL),
    ) {
        if matches!(err, ExecError::ScratchMirror { .. })
            && let Some(m) = metrics
        {
            m.note_confinement_rejected();
        }
        return Err(err);
    }

    let reach_rel = WorkspaceRelPath::try_from(crate::ipc::REACH_DIR_REL).map_err(containment)?;
    remove_confined_subdir_if_exists(&scratch_root, &reach_rel, metrics)?;

    let index_rel = stat_index::stat_index_rel(slot_stem)?;
    let mut stat_sync =
        stat_index::StatSyncState::load(&options.pool_dir, &index_rel, workspace_key, metrics);

    let scratch_opts = ScratchOptions {
        parent_dir: Some(options.pool_dir.clone()),
        max_dir_depth: options.max_dir_depth,
        sibling_assets: options.sibling_assets.clone(),
        sibling_asset_caps: options.sibling_asset_caps,
        excluded_workspace_dirs: options.excluded_workspace_dirs.clone(),
    };
    let mut stats = ScratchStats::default();
    {
        let mut ctx = CopyCtx {
            options: &scratch_opts,
            stats: &mut stats,
            metrics,
        };
        validate_source_root(&workspace.root, &ctx)?;
        let excluded_dirs = build_mirror_excluded_dirs(&options.excluded_workspace_dirs);
        let mut ws_filter = WorkspaceMirrorFilter::new(workspace, &excluded_dirs)
            .map_err(|err| map_mirror_filter_err(err, &ctx))?;
        sync_tree_incremental(
            &workspace.root,
            &workspace_dir,
            true,
            Some(&mut ws_filter),
            "ws/",
            Some(&mut stat_sync),
            &mut ctx,
        )?;

        let mut expected_slugs: BTreeSet<&str> = BTreeSet::new();
        for sibling in &workspace.siblings {
            let dest_rel = layout.sibling_dest_rel(&sibling.slug);
            if dest_rel.as_str().starts_with("siblings/") {
                expected_slugs.insert(sibling.slug.as_str());
            }
        }
        prune_stale_sibling_dirs(&siblings_dir, &expected_slugs, metrics)?;

        for sibling in &workspace.siblings {
            validate_source_root(&sibling.source_root, &ctx)?;
            let dest_rel = layout.sibling_dest_rel(&sibling.slug);
            create_confined_dir_all(&scratch_root, &dest_rel).map_err(containment)?;
            let dest = dest_rel.to_confined_path(&scratch_root);
            let sib_prefix = format!("sib/{}/", sibling.slug);
            sync_tree_incremental(
                &sibling.source_root,
                &dest,
                false,
                None,
                &sib_prefix,
                Some(&mut stat_sync),
                &mut ctx,
            )?;
        }
    }

    stat_sync.persist(&options.pool_dir, &index_rel)?;

    sync_enclosing_toolchain_files_incremental(&scratch_root, layout, &mut stats, metrics)?;

    if let Some(plan) = &options.sibling_assets {
        sync_mirrored_sibling_assets_incremental(
            &scratch_root,
            plan,
            options.sibling_asset_caps,
            &layout.enclosing_sibling_subtrees,
            &layout.enclosing_toolchain_files,
            &mut stats,
            metrics,
        )?;
    } else if let Some(ws_rel) = layout.workspace_rel_in_ceiling.as_ref() {
        prune_enclosing_stale_entries(
            &scratch_root,
            ws_rel.as_str(),
            &BTreeSet::new(),
            &layout.enclosing_sibling_subtrees,
            &layout.enclosing_toolchain_files,
            metrics,
        )?;
    }

    rewrite_scratch_manifests(
        workspace,
        &scratch_root,
        &ws_rel_in_scratch,
        &workspace_dir,
        &layout.sibling_rel_paths,
    )?;
    if let Some(m) = metrics {
        m.record_disk_ratio(stats.disk_ratio());
    }

    Ok(Some((scratch_root, stats)))
}

fn create_fresh_reusable_slot(
    workspace: &TargetWorkspace,
    options: &ScratchReuseOptions,
    layout: &EnclosingLayoutPlan,
    metrics: Option<&ScratchMetrics>,
    slot_stem: &str,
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
        last_used_epoch_secs: lru::now_epoch_secs(),
        compiled_scope_key: None,
    };
    persist_slot_state(&options.pool_dir, state_rel, &preparing)?;

    let workspace_dir_rel = layout.workspace_rel_in_scratch.clone();
    let siblings_dir_rel = WorkspaceRelPath::try_from("siblings").map_err(containment)?;
    let target_dir_rel = WorkspaceRelPath::try_from("target").map_err(containment)?;
    create_confined_dir_all(&scratch_root, &workspace_dir_rel).map_err(containment)?;
    create_confined_dir_all(&scratch_root, &siblings_dir_rel).map_err(containment)?;
    create_confined_dir_all(&scratch_root, &target_dir_rel).map_err(containment)?;

    let workspace_dir = workspace_dir_rel.to_confined_path(&scratch_root);

    let index_rel = stat_index::stat_index_rel(slot_stem)?;
    let mut stat_sync = stat_index::StatSyncState::new_empty(workspace_key.clone());

    let scratch_opts = ScratchOptions {
        parent_dir: Some(options.pool_dir.clone()),
        max_dir_depth: options.max_dir_depth,
        sibling_assets: options.sibling_assets.clone(),
        sibling_asset_caps: options.sibling_asset_caps,
        excluded_workspace_dirs: options.excluded_workspace_dirs.clone(),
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
        let excluded_dirs = build_mirror_excluded_dirs(&options.excluded_workspace_dirs);
        let mut ws_filter = WorkspaceMirrorFilter::new(workspace, &excluded_dirs)
            .map_err(|err| map_mirror_filter_err(err, &ctx))?;
        sync_tree_incremental(
            &workspace.root,
            &workspace_dir,
            true,
            Some(&mut ws_filter),
            "ws/",
            Some(&mut stat_sync),
            &mut ctx,
        )?;
        for sibling in &workspace.siblings {
            validate_source_root(&sibling.source_root, &ctx)?;
            let dest_rel = layout.sibling_dest_rel(&sibling.slug);
            create_confined_dir_all(&scratch_root, &dest_rel).map_err(containment)?;
            ctx.stats.dirs_created += 1;
            let dest = dest_rel.to_confined_path(&scratch_root);
            let sib_prefix = format!("sib/{}/", sibling.slug);
            sync_tree_incremental(
                &sibling.source_root,
                &dest,
                false,
                None,
                &sib_prefix,
                Some(&mut stat_sync),
                &mut ctx,
            )?;
        }
    }

    stat_sync.persist(&options.pool_dir, &index_rel)?;

    copy_enclosing_toolchain_files(&scratch_root, layout, &mut stats, metrics)?;

    if let Some(plan) = &options.sibling_assets {
        copy_mirrored_sibling_assets(
            &scratch_root,
            plan,
            options.sibling_asset_caps,
            &mut stats,
            metrics,
        )?;
    }

    rewrite_scratch_manifests(
        workspace,
        &scratch_root,
        &workspace_dir_rel,
        &workspace_dir,
        &layout.sibling_rel_paths,
    )?;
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
    allow_confined_file_symlinks: bool,
    mut filter: Option<&mut WorkspaceMirrorFilter>,
    subtree_prefix: &str,
    mut stat_sync: Option<&mut stat_index::StatSyncState>,
    ctx: &mut CopyCtx<'_>,
) -> Result<(), ExecError> {
    let mut live_files: BTreeSet<String> = BTreeSet::new();
    let mut live_dirs: BTreeSet<String> = BTreeSet::new();
    let mut queue: Vec<(PathBuf, String, usize)> =
        vec![(source_root.to_path_buf(), String::new(), 0)];

    while let Some((dir, rel, scope_id)) = queue.pop() {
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
            let child_rel = if rel.is_empty() {
                name.clone()
            } else {
                format!("{rel}/{name}")
            };
            if let Some(ws_filter) = filter.as_deref() {
                match ws_filter.check_entry(&dir, &rel, &name, &child_rel, &meta, scope_id) {
                    Ok(EntryAction::Keep) => {}
                    Ok(EntryAction::SkipDir) => {
                        ctx.stats.excluded_dirs += 1;
                        continue;
                    }
                    Ok(EntryAction::SkipEntry) => continue,
                    Err(err) => return Err(map_mirror_filter_err(err, ctx)),
                }
            }
            if is_symlink_or_reparse(&meta) {
                let (dest_rel, src_rel, file, _src_len) = resolve_source_symlink_for_copy(
                    source_root,
                    &child_rel,
                    allow_confined_file_symlinks,
                    ctx,
                )?;
                let target_meta = match file.metadata() {
                    Ok(m) => m,
                    Err(err) => return Err(scratch_io(src_rel.as_str(), &err)),
                };
                drop(file);
                live_files.insert(dest_rel.as_str().to_owned());
                stat_index::sync_single_file_indexed(
                    source_root,
                    dest_root,
                    &src_rel,
                    &dest_rel,
                    &target_meta,
                    true,
                    subtree_prefix,
                    stat_sync.as_deref_mut(),
                    ctx,
                )?;
                continue;
            }

            if meta.file_type().is_dir() {
                if filter.is_none() && ((rel.is_empty() && name == "target") || name == ".git") {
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
                let child_scope = if let Some(ws_filter) = filter.as_deref_mut() {
                    ws_filter
                        .enter_dir(&full, &child_rel, scope_id)
                        .map_err(|err| map_mirror_filter_err(err, ctx))?
                } else {
                    0
                };
                let rel_path =
                    WorkspaceRelPath::try_from(child_rel.as_str()).map_err(containment)?;
                let existed = rel_path.to_confined_path(dest_root).exists();
                create_confined_dir_all(dest_root, &rel_path).map_err(containment)?;
                if !existed {
                    ctx.stats.dirs_created += 1;
                }
                live_dirs.insert(rel_path.as_str().to_owned());
                queue.push((full, rel_path.as_str().to_owned(), child_scope));
            } else if meta.file_type().is_file() {
                let file_rel =
                    WorkspaceRelPath::try_from(child_rel.as_str()).map_err(containment)?;
                live_files.insert(file_rel.as_str().to_owned());
                stat_index::sync_single_file_indexed(
                    source_root,
                    dest_root,
                    &file_rel,
                    &file_rel,
                    &meta,
                    false,
                    subtree_prefix,
                    stat_sync.as_deref_mut(),
                    ctx,
                )?;
            } else {
                reject_confinement(ctx, &name)?;
            }
        }
    }

    prune_stale_entries(dest_root, &live_files, &live_dirs, ctx.metrics)?;
    Ok(())
}

fn scratch_mode_matches(dst: &fs::File, expected_mode: u32) -> io::Result<bool> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let expected = turtles_model::sanitize_scratch_file_mode(expected_mode);
        let actual = dst.metadata()?.permissions().mode() & 0o7777;
        Ok(actual == expected)
    }
    #[cfg(not(unix))]
    {
        let _ = (dst, expected_mode);
        Ok(true)
    }
}

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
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

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
fn read_chunk(file: &mut fs::File, buf: &mut [u8]) -> io::Result<usize> {
    use std::io::Read;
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

pub(crate) fn remove_confined_subdir_if_exists(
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

/// Recursively clears read-only bits on directories beneath `root` without
/// following symlinks or reparse points so `0400`/`0500` assets tear down cleanly.
#[cfg(unix)]
fn relax_readonly_dirs_no_follow(
    root: &Path,
    scrub_base: &Path,
    metrics: Option<&ScratchMetrics>,
) -> Result<(), ExecError> {
    use std::os::unix::fs::PermissionsExt;

    let root_meta = match fs::symlink_metadata(root) {
        Ok(meta) => meta,
        Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(err) => return Err(scratch_io(scrub_host_path(root, scrub_base), &err)),
    };
    if is_symlink_or_reparse(&root_meta) {
        if let Some(m) = metrics {
            m.note_confinement_rejected();
        }
        return Err(scratch_mirror(format!(
            "symlink or reparse point rejected at '{}'",
            scrub_host_path(root, scrub_base)
        )));
    }
    if !root_meta.file_type().is_dir() {
        return Ok(());
    }

    let mut stack = vec![root.to_path_buf()];
    while let Some(dir) = stack.pop() {
        let meta = match fs::symlink_metadata(&dir) {
            Ok(meta) => meta,
            Err(err) => return Err(scratch_io(scrub_host_path(&dir, scrub_base), &err)),
        };
        if is_symlink_or_reparse(&meta) {
            if let Some(m) = metrics {
                m.note_confinement_rejected();
            }
            return Err(scratch_mirror(format!(
                "symlink or reparse point rejected at '{}'",
                scrub_host_path(&dir, scrub_base)
            )));
        }
        if meta.file_type().is_dir() {
            let mode = meta.permissions().mode() & 0o777;
            if mode & 0o700 != 0o700 {
                let rel_label = scrub_host_path(&dir, scrub_base);
                let rel = WorkspaceRelPath::try_from(rel_label.as_str()).map_err(containment)?;
                let verified_dir =
                    turtles_model::open_confined_dir(scrub_base, &rel).map_err(containment)?;
                if let Err(err) =
                    fs::set_permissions(&verified_dir, fs::Permissions::from_mode(mode | 0o700))
                {
                    return Err(scratch_io(rel_label, &err));
                }
            }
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
                }
            }
        }
    }
    Ok(())
}

/// Recursively removes `root` without ever following symlinks or reparse points.
fn remove_confined_tree(
    root: &Path,
    scrub_base: &Path,
    metrics: Option<&ScratchMetrics>,
) -> Result<(), ExecError> {
    #[cfg(unix)]
    relax_readonly_dirs_no_follow(root, scrub_base, metrics)?;
    clear_readonly_for_teardown(root, scrub_base, metrics)?;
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
            } else if name.starts_with("slot-") && name.ends_with(".sync-index.json") {
                if let Err(err) = fs::remove_file(&full) {
                    return Err(scratch_io(&name, &err));
                }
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
            && (name.ends_with(".state.json")
                || name.ends_with(".sync-index.json")
                || name.ends_with(".lock")))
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

    use super::resolve_enclosing_layout;
    use super::{
        DEFAULT_SCRATCH_POOL_MAX_BYTES, SCRATCH_SLOT_SCHEMA_VERSION, ScratchReuseFallbackReason,
        ScratchReuseOptions, SlotPhase, SlotState, cleanup_reusable_scratch_pool,
        compute_workspace_slot_key, prepare_reusable_scratch, scratch_mode_matches,
    };
    use crate::{DiscoverOptions, ExecError, ScratchMetrics, SiblingAssetCaps, discover_workspace};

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
            sibling_assets: None,
            sibling_asset_caps: SiblingAssetCaps::default(),
            max_pool_bytes: Some(DEFAULT_SCRATCH_POOL_MAX_BYTES),
            excluded_workspace_dirs: Vec::new(),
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
        let slot_key =
            compute_workspace_slot_key(&ws, &resolve_enclosing_layout(&ws, None, None).unwrap());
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
            last_used_epoch_secs: 0,
            compiled_scope_key: None,
        };
        let bytes = valid.to_json_bytes().unwrap();
        assert_eq!(SlotState::from_json_bytes(&bytes).unwrap(), valid);
        assert!(
            !String::from_utf8_lossy(&bytes).contains("compiled_scope_key"),
            "compiled_scope_key must be omitted when None"
        );

        let scope_key = turtles_model::CacheKey::try_from("c".repeat(64)).unwrap();
        let with_scope = SlotState {
            compiled_scope_key: Some(scope_key),
            ..valid.clone()
        };
        let scoped_bytes = with_scope.to_json_bytes().unwrap();
        assert_eq!(
            SlotState::from_json_bytes(&scoped_bytes).unwrap(),
            with_scope
        );
        let mut bad_scope_map: serde_json::Map<String, serde_json::Value> =
            serde_json::from_slice(&scoped_bytes).unwrap();
        bad_scope_map.insert(
            "compiled_scope_key".to_owned(),
            serde_json::Value::String("not-hex".to_owned()),
        );
        assert_eq!(
            SlotState::from_json_bytes(&serde_json::to_vec(&bad_scope_map).unwrap()),
            Err("invalid_field")
        );
        bad_scope_map.insert(
            "compiled_scope_key".to_owned(),
            serde_json::Value::Number(1.into()),
        );
        assert_eq!(
            SlotState::from_json_bytes(&serde_json::to_vec(&bad_scope_map).unwrap()),
            Err("invalid_field")
        );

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
        assert!(scratch_mode_matches(&dst_handle, 0o644).unwrap());
        drop(dst_handle);
        first.scratch.mark_ready().unwrap();
        drop(first);

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;

            // Toggle 0o644 -> 0o755 with unchanged bytes -> incremental sync rewrites to 0o755.
            fs::set_permissions(&script_path, fs::Permissions::from_mode(0o755)).unwrap();
            let mut second = prepare_reusable_scratch(&ws, &opts, None).unwrap();
            assert!(second.reused);
            assert_eq!(second.scratch.stats().files_copied, 1);
            let mode_exec = fs::symlink_metadata(&scratch_script)
                .unwrap()
                .permissions()
                .mode()
                & 0o7777;
            assert_eq!(mode_exec, 0o755);
            let dst_exec = fs::File::open(&scratch_script).unwrap();
            assert!(scratch_mode_matches(&dst_exec, 0o755).unwrap());
            assert!(!scratch_mode_matches(&dst_exec, 0o700).unwrap());
            assert!(!scratch_mode_matches(&dst_exec, 0o644).unwrap());
            drop(dst_exec);
            second.scratch.mark_ready().unwrap();
            drop(second);

            // Toggle 0o755 -> 0o700 with unchanged bytes -> incremental sync rewrites to 0o700.
            fs::set_permissions(&script_path, fs::Permissions::from_mode(0o700)).unwrap();
            let mut third = prepare_reusable_scratch(&ws, &opts, None).unwrap();
            assert!(third.reused);
            assert_eq!(third.scratch.stats().files_copied, 1);
            let mode_owner_only = fs::symlink_metadata(&scratch_script)
                .unwrap()
                .permissions()
                .mode()
                & 0o7777;
            assert_eq!(mode_owner_only, 0o700);
            third.scratch.mark_ready().unwrap();
            drop(third);

            // Toggle 0o700 -> 0o777 -> sanitized to 0o755 (stripping 0o022 write bits).
            fs::set_permissions(&script_path, fs::Permissions::from_mode(0o777)).unwrap();
            let mut fourth = prepare_reusable_scratch(&ws, &opts, None).unwrap();
            assert!(fourth.reused);
            assert_eq!(fourth.scratch.stats().files_copied, 1);
            let mode_sanitized = fs::symlink_metadata(&scratch_script)
                .unwrap()
                .permissions()
                .mode()
                & 0o7777;
            assert_eq!(mode_sanitized, 0o755);
            fourth.scratch.mark_ready().unwrap();
            drop(fourth);

            // Toggle back 0o777 -> 0o644 with unchanged bytes -> incremental sync rewrites to 0o644.
            fs::set_permissions(&script_path, fs::Permissions::from_mode(0o644)).unwrap();
            let mut fifth = prepare_reusable_scratch(&ws, &opts, None).unwrap();
            assert!(fifth.reused);
            assert_eq!(fifth.scratch.stats().files_copied, 1);
            let mode_plain = fs::symlink_metadata(&scratch_script)
                .unwrap()
                .permissions()
                .mode()
                & 0o7777;
            assert_eq!(mode_plain, 0o644);
            fifth.scratch.mark_ready().unwrap();
            drop(fifth);
        }
    }

    #[derive(Debug, Clone)]
    struct TestManualReader(std::sync::Arc<opentelemetry_sdk::metrics::ManualReader>);

    impl TestManualReader {
        fn new() -> Self {
            Self(std::sync::Arc::new(
                opentelemetry_sdk::metrics::ManualReader::builder().build(),
            ))
        }

        fn counter_sum(&self, metric_name: &str) -> u64 {
            use opentelemetry_sdk::metrics::data::{
                AggregatedMetrics, MetricData, ResourceMetrics,
            };
            use opentelemetry_sdk::metrics::reader::MetricReader as _;
            let mut rm = ResourceMetrics::default();
            self.0.collect(&mut rm).unwrap();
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
    }

    impl opentelemetry_sdk::metrics::reader::MetricReader for TestManualReader {
        fn register_pipeline(
            &self,
            pipeline: std::sync::Weak<opentelemetry_sdk::metrics::Pipeline>,
        ) {
            self.0.register_pipeline(pipeline);
        }

        fn collect(
            &self,
            rm: &mut opentelemetry_sdk::metrics::data::ResourceMetrics,
        ) -> opentelemetry_sdk::error::OTelSdkResult {
            self.0.collect(rm)
        }

        fn force_flush(&self) -> opentelemetry_sdk::error::OTelSdkResult {
            self.0.force_flush()
        }

        fn shutdown_with_timeout(
            &self,
            timeout: std::time::Duration,
        ) -> opentelemetry_sdk::error::OTelSdkResult {
            self.0.shutdown_with_timeout(timeout)
        }

        fn temporality(
            &self,
            kind: opentelemetry_sdk::metrics::InstrumentKind,
        ) -> opentelemetry_sdk::metrics::Temporality {
            self.0.temporality(kind)
        }
    }

    #[derive(Default)]
    struct CapturedTracing {
        spans: std::sync::Mutex<Vec<String>>,
        warnings: std::sync::Mutex<Vec<String>>,
    }

    struct CaptureVisitor(String);

    impl tracing::field::Visit for CaptureVisitor {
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
    struct CaptureSubscriber(std::sync::Arc<CapturedTracing>);

    impl tracing::Subscriber for CaptureSubscriber {
        fn enabled(&self, _metadata: &tracing::Metadata<'_>) -> bool {
            true
        }

        fn new_span(&self, span: &tracing::span::Attributes<'_>) -> tracing::span::Id {
            self.0
                .spans
                .lock()
                .unwrap()
                .push(span.metadata().name().to_owned());
            tracing::span::Id::from_u64(1)
        }

        fn record(&self, _span: &tracing::span::Id, _values: &tracing::span::Record<'_>) {}
        fn record_follows_from(&self, _span: &tracing::span::Id, _follows: &tracing::span::Id) {}

        fn event(&self, event: &tracing::Event<'_>) {
            if *event.metadata().level() == tracing::Level::WARN {
                let mut v = CaptureVisitor(String::new());
                event.record(&mut v);
                self.0.warnings.lock().unwrap().push(v.0);
            }
        }

        fn enter(&self, _span: &tracing::span::Id) {}
        fn exit(&self, _span: &tracing::span::Id) {}
    }

    #[test]
    fn slot_state_codec_rejects_every_malformed_field_and_boundary() {
        let valid_key = turtles_model::CacheKey::try_from("a".repeat(64)).unwrap();
        let valid = SlotState {
            schema_version: SCRATCH_SLOT_SCHEMA_VERSION,
            state: SlotPhase::Preparing,
            scratch_subdir: WorkspaceRelPath::try_from("turtles-scratch-xyz").unwrap(),
            workspace_key: valid_key,
            last_used_epoch_secs: 0,
            compiled_scope_key: None,
        };
        let bytes = valid.to_json_bytes().unwrap();
        assert_eq!(SlotState::from_json_bytes(&bytes).unwrap(), valid);

        assert_eq!(
            SlotState::from_json_bytes(&vec![b' '; turtles_model::MAX_CONFIG_BYTES + 1]),
            Err("oversized")
        );
        assert_eq!(SlotState::from_json_bytes(b"{broken"), Err("invalid_json"));

        let base_obj: serde_json::Map<String, serde_json::Value> =
            serde_json::from_slice(&bytes).unwrap();

        let bad_cases: Vec<(&str, serde_json::Value, &str)> = vec![
            ("schema_version", serde_json::json!("bad"), "invalid_field"),
            (
                "schema_version",
                serde_json::json!(u64::from(u32::MAX) + 1),
                "invalid_field",
            ),
            (
                "schema_version",
                serde_json::json!(99),
                "unsupported_schema_version",
            ),
            ("state", serde_json::json!(""), "invalid_field"),
            ("state", serde_json::json!(123), "invalid_field"),
            ("state", serde_json::json!("corrupt_phase"), "invalid_state"),
            ("scratch_subdir", serde_json::json!(""), "invalid_field"),
            (
                "scratch_subdir",
                serde_json::json!("../escape"),
                "invalid_subdir",
            ),
            (
                "scratch_subdir",
                serde_json::json!("turtles-scratch-a/nested"),
                "invalid_subdir",
            ),
            (
                "scratch_subdir",
                serde_json::json!("wrong-prefix-abc"),
                "invalid_subdir",
            ),
            ("workspace_key", serde_json::json!(""), "invalid_field"),
            (
                "workspace_key",
                serde_json::json!("not-hex"),
                "invalid_field",
            ),
        ];
        for (field, val, expected_err) in bad_cases {
            let mut obj = base_obj.clone();
            obj.insert(field.to_owned(), val);
            let encoded = serde_json::to_vec(&serde_json::Value::Object(obj)).unwrap();
            assert_eq!(
                SlotState::from_json_bytes(&encoded),
                Err(expected_err),
                "field {field} should fail with {expected_err}"
            );
        }
    }

    #[test]
    fn scratch_reuse_recovery_confinement_siblings_sync_and_observability_cover_all_branches() {
        let base = tempfile::tempdir().unwrap();
        let ws_dir = base.path().join("ws");
        let sib_dir = base.path().join("sib_dep");
        seed_ws(&ws_dir);
        fs::create_dir_all(sib_dir.join("src")).unwrap();
        fs::write(
            sib_dir.join("Cargo.toml"),
            "[package]\nname = \"sib_dep\"\nversion = \"0.1.0\"\nedition = \"2024\"\n",
        )
        .unwrap();
        fs::write(sib_dir.join("src/lib.rs"), "pub fn sib() -> i32 { 1 }\n").unwrap();
        fs::write(
            ws_dir.join("Cargo.toml"),
            "[package]\nname = \"reuse_demo\"\nversion = \"0.1.0\"\nedition = \"2024\"\n\n[dependencies]\nsib_dep = { path = \"../sib_dep\" }\n",
        )
        .unwrap();
        // Multi-chunk (> 16 KiB) file + excluded directories (`target`, `.git`, `.turtles/cache`).
        let big_payload = "x".repeat(40 * 1024);
        fs::write(ws_dir.join("src/big.txt"), &big_payload).unwrap();
        fs::create_dir_all(ws_dir.join("target/debug")).unwrap();
        fs::write(ws_dir.join("target/debug/skip"), b"skip").unwrap();
        fs::create_dir_all(ws_dir.join(".git/objects")).unwrap();
        fs::write(ws_dir.join(".git/HEAD"), b"ref").unwrap();
        fs::create_dir_all(ws_dir.join(".turtles/cache/v1")).unwrap();
        fs::write(ws_dir.join(".turtles/cache/v1/x.ndjson"), b"{}\n").unwrap();

        let ws = discover_workspace(&ws_dir, &DiscoverOptions::default()).unwrap();
        let reader = TestManualReader::new();
        let provider = SdkMeterProvider::builder()
            .with_reader(reader.clone())
            .build();
        let metrics = ScratchMetrics::new(&provider.meter("turtles-exec"));
        let capture = CaptureSubscriber::default();

        let base_path_str = base.path().to_string_lossy().into_owned();

        tracing::subscriber::with_default(capture.clone(), || {
            // 1. validate_pool_dir: missing pool dir, regular-file pool dir (with & without metrics).
            let missing_pool = base.path().join("missing-pool");
            assert!(matches!(
                prepare_reusable_scratch(
                    &ws,
                    &ScratchReuseOptions::new(&missing_pool),
                    Some(&metrics)
                ),
                Err(ExecError::ScratchIo {
                    kind: std::io::ErrorKind::NotFound,
                    ..
                })
            ));

            let file_pool = base.path().join("file-pool");
            fs::write(&file_pool, b"not a dir").unwrap();
            assert!(matches!(
                prepare_reusable_scratch(
                    &ws,
                    &ScratchReuseOptions::new(&file_pool),
                    Some(&metrics)
                ),
                Err(ExecError::ScratchMirror { .. })
            ));
            assert!(matches!(
                prepare_reusable_scratch(&ws, &ScratchReuseOptions::new(&file_pool), None),
                Err(ExecError::ScratchMirror { .. })
            ));
            assert!(matches!(
                cleanup_reusable_scratch_pool(&file_pool, Some(&metrics)),
                Err(ExecError::ScratchMirror { .. })
            ));
            assert!(matches!(
                cleanup_reusable_scratch_pool(&file_pool, None),
                Err(ExecError::ScratchMirror { .. })
            ));

            // 2. Fresh slot with siblings + excluded dirs + multi-chunk file, then incremental reuse
            //    exercising multi-chunk identical, multi-chunk differing in 2nd chunk, dest-dir replaced
            //    by regular file, stale subdir pruning, and stale sibling dir + stray sibling file pruning.
            let pool_dir = create_0700_pool(base.path(), "pool");
            let opts = ScratchReuseOptions::new(&pool_dir);
            let mut first = prepare_reusable_scratch(&ws, &opts, Some(&metrics)).unwrap();
            assert!(!first.reused);
            let scratch_root = first.scratch.scratch_root().to_path_buf();
            first.scratch.mark_ready().unwrap();
            drop(first);

            // Inject stale workspace dir, stale sibling dir, stray sibling file, and turn a file into a dir in dest.
            fs::create_dir_all(scratch_root.join("workspace/stale_dir/nested")).unwrap();
            fs::write(
                scratch_root.join("workspace/stale_dir/nested/old.rs"),
                b"old",
            )
            .unwrap();
            fs::create_dir_all(scratch_root.join("siblings/99-stale-sib/src")).unwrap();
            fs::write(
                scratch_root.join("siblings/99-stale-sib/src/lib.rs"),
                b"stale",
            )
            .unwrap();
            fs::write(scratch_root.join("siblings/stray.txt"), b"stray").unwrap();
            fs::remove_file(scratch_root.join("workspace/src/extra.rs")).unwrap();
            fs::create_dir_all(scratch_root.join("workspace/src/extra.rs/sub")).unwrap();
            fs::write(scratch_root.join("workspace/src/extra.rs/sub/a"), b"a").unwrap();

            // First incremental reuse: big.txt is identical (> 16 KiB multi-chunk match).
            let mut second = prepare_reusable_scratch(&ws, &opts, Some(&metrics)).unwrap();
            assert!(second.reused);
            assert!(!scratch_root.join("workspace/stale_dir").exists());
            assert!(!scratch_root.join("siblings/99-stale-sib").exists());
            assert!(!scratch_root.join("siblings/stray.txt").exists());
            assert!(scratch_root.join("workspace/src/extra.rs").is_file());
            second.scratch.mark_ready().unwrap();
            drop(second);

            // Modify byte near the end of the 40 KiB file (same length, 2nd+ chunk mismatch).
            let mut big_changed = big_payload.clone().into_bytes();
            *big_changed.last_mut().unwrap() = b'Z';
            fs::write(ws_dir.join("src/big.txt"), &big_changed).unwrap();
            let mut third = prepare_reusable_scratch(&ws, &opts, Some(&metrics)).unwrap();
            assert!(third.reused);
            assert_eq!(
                fs::read(scratch_root.join("workspace/src/big.txt")).unwrap(),
                big_changed
            );
            third.scratch.mark_ready().unwrap();
            drop(third);

            // 3. max_dir_depth exceeded during incremental sync.
            let mut shallow_opts = opts.clone();
            shallow_opts.max_dir_depth = 1;
            fs::create_dir_all(ws_dir.join("src/deep")).unwrap();
            fs::write(ws_dir.join("src/deep/leaf.rs"), b"// leaf\n").unwrap();
            assert!(matches!(
                prepare_reusable_scratch(&ws, &shallow_opts, Some(&metrics)),
                Err(ExecError::ScratchMirror { .. })
            ));
            fs::remove_dir_all(ws_dir.join("src/deep")).unwrap();

            // Recover slot back to ready state for try_reuse_ready_slot branch tests.
            let mut ready_again = prepare_reusable_scratch(&ws, &opts, Some(&metrics)).unwrap();
            let cur_root = ready_again.scratch.scratch_root().to_path_buf();
            ready_again.scratch.mark_ready().unwrap();
            drop(ready_again);

            // 4. try_reuse_ready_slot: missing workspace/siblings/target or non-dir subdirs rebuild cleanly.
            fs::remove_dir_all(cur_root.join("target")).unwrap();
            fs::write(cur_root.join("target"), b"not-a-dir").unwrap();
            let mut after_nondir_sub =
                prepare_reusable_scratch(&ws, &opts, Some(&metrics)).unwrap();
            assert!(!after_nondir_sub.reused);
            assert_eq!(
                after_nondir_sub.fallback_reason,
                Some(ScratchReuseFallbackReason::InterruptedOrCorruptState)
            );
            let cur_root2 = after_nondir_sub.scratch.scratch_root().to_path_buf();
            after_nondir_sub.scratch.mark_ready().unwrap();
            drop(after_nondir_sub);

            // Missing scratch_root entirely rebuilds cleanly.
            fs::remove_dir_all(&cur_root2).unwrap();
            let mut after_missing_root =
                prepare_reusable_scratch(&ws, &opts, Some(&metrics)).unwrap();
            assert!(!after_missing_root.reused);
            let cur_root3 = after_missing_root.scratch.scratch_root().to_path_buf();
            after_missing_root.scratch.mark_ready().unwrap();
            drop(after_missing_root);

            // Regular file at scratch_root triggers non-dir return Ok(None) + remove_confined_subdir_if_exists file arm.
            fs::remove_dir_all(&cur_root3).unwrap();
            fs::write(&cur_root3, b"stray-file-at-slot").unwrap();
            let mut after_file_root = prepare_reusable_scratch(&ws, &opts, Some(&metrics)).unwrap();
            assert!(!after_file_root.reused);
            let cur_root4 = after_file_root.scratch.scratch_root().to_path_buf();
            after_file_root.scratch.mark_ready().unwrap();
            drop(after_file_root);

            // Missing target subdir triggers NotFound return Ok(None).
            fs::remove_dir_all(cur_root4.join("target")).unwrap();
            let mut after_missing_sub =
                prepare_reusable_scratch(&ws, &opts, Some(&metrics)).unwrap();
            assert!(!after_missing_sub.reused);
            let cur_root5 = after_missing_sub.scratch.scratch_root().to_path_buf();
            after_missing_sub.scratch.mark_ready().unwrap();
            drop(after_missing_sub);

            // 5. load_slot_state: oversized state file, workspace_key_mismatch, directory at state file & lock file.
            let slot_key = compute_workspace_slot_key(
                &ws,
                &resolve_enclosing_layout(&ws, None, None).unwrap(),
            );
            let slot_stem = format!("slot-{}", &slot_key.as_str()[..16]);
            let state_path = pool_dir.join(format!("{slot_stem}.state.json"));
            let lock_path = pool_dir.join(format!("{slot_stem}.lock"));

            let oversized = fs::File::create(&state_path).unwrap();
            oversized
                .set_len(turtles_model::MAX_CONFIG_BYTES as u64 + 1)
                .unwrap();
            drop(oversized);
            let mut after_oversized = prepare_reusable_scratch(&ws, &opts, Some(&metrics)).unwrap();
            assert!(!after_oversized.reused);
            after_oversized.scratch.mark_ready().unwrap();
            drop(after_oversized);

            // workspace_key_mismatch removes stale_subdir and rebuilds.
            let wrong_key = turtles_model::CacheKey::try_from("f".repeat(64)).unwrap();
            let stale_name = cur_root5.file_name().unwrap().to_str().unwrap().to_owned();
            let mismatch_state = SlotState {
                schema_version: SCRATCH_SLOT_SCHEMA_VERSION,
                state: SlotPhase::Ready,
                scratch_subdir: WorkspaceRelPath::try_from(stale_name.as_str()).unwrap(),
                workspace_key: wrong_key,
                last_used_epoch_secs: 0,
                compiled_scope_key: None,
            };
            fs::write(&state_path, mismatch_state.to_json_bytes().unwrap()).unwrap();
            let mut after_mismatch = prepare_reusable_scratch(&ws, &opts, Some(&metrics)).unwrap();
            assert!(!after_mismatch.reused);
            assert_eq!(
                after_mismatch.fallback_reason,
                Some(ScratchReuseFallbackReason::InterruptedOrCorruptState)
            );
            after_mismatch.scratch.mark_ready().unwrap();
            drop(after_mismatch);

            // Directory at state_path triggers confinement rejection (with & without metrics) and persist_slot_state IO err.
            fs::remove_file(&state_path).unwrap();
            fs::create_dir_all(&state_path).unwrap();
            assert!(matches!(
                prepare_reusable_scratch(&ws, &opts, Some(&metrics)),
                Err(ExecError::ScratchMirror { .. })
            ));
            assert!(matches!(
                prepare_reusable_scratch(&ws, &opts, None),
                Err(ExecError::ScratchMirror { .. })
            ));
            let state_rel = WorkspaceRelPath::try_from(format!("{slot_stem}.state.json")).unwrap();
            assert!(matches!(
                super::persist_slot_state(&pool_dir, &state_rel, &mismatch_state),
                Err(ExecError::ScratchIo { .. })
            ));
            fs::remove_dir(&state_path).unwrap();

            // Directory at lock_path triggers confinement rejection (with & without metrics).
            if lock_path.exists() {
                fs::remove_file(&lock_path).unwrap();
            }
            fs::create_dir_all(&lock_path).unwrap();
            assert!(matches!(
                prepare_reusable_scratch(&ws, &opts, Some(&metrics)),
                Err(ExecError::ScratchMirror { .. })
            ));
            assert!(matches!(
                prepare_reusable_scratch(&ws, &opts, None),
                Err(ExecError::ScratchMirror { .. })
            ));
            fs::remove_dir(&lock_path).unwrap();

            // Unrelated file & dir inside pool_dir are ignored cleanly by cleanup.
            fs::write(pool_dir.join("unrelated.txt"), b"keep").unwrap();
            fs::create_dir_all(pool_dir.join("unrelated_dir")).unwrap();
            let cleaned = cleanup_reusable_scratch_pool(&pool_dir, Some(&metrics)).unwrap();
            assert_eq!(cleaned.remaining_scratch_dirs, 0);
            assert_eq!(cleaned.remaining_temp_artifacts, 0);
            assert!(pool_dir.join("unrelated.txt").is_file());
            assert!(pool_dir.join("unrelated_dir").is_dir());

            // 6. Unix symlink & permission confinement traps across try_reuse_ready_slot, sync, prune, remove, cleanup.
            #[cfg(unix)]
            {
                use std::os::unix::fs::{PermissionsExt, symlink};
                let outside = tempfile::tempdir().unwrap();
                let outside_file = outside.path().join("secret.txt");
                fs::write(&outside_file, b"secret").unwrap();

                let sym_pool = create_0700_pool(base.path(), "sym-checks");
                let sym_opts = ScratchReuseOptions::new(&sym_pool);

                // Seed ready slot in sym_pool.
                let mut seeded = prepare_reusable_scratch(&ws, &sym_opts, Some(&metrics)).unwrap();
                let sroot = seeded.scratch.scratch_root().to_path_buf();
                seeded.scratch.mark_ready().unwrap();
                drop(seeded);

                // Loose 0755 scratch_root rejected.
                fs::set_permissions(&sroot, fs::Permissions::from_mode(0o755)).unwrap();
                assert!(matches!(
                    prepare_reusable_scratch(&ws, &sym_opts, Some(&metrics)),
                    Err(ExecError::ScratchMirror { .. })
                ));
                assert!(matches!(
                    prepare_reusable_scratch(&ws, &sym_opts, None),
                    Err(ExecError::ScratchMirror { .. })
                ));
                fs::set_permissions(&sroot, fs::Permissions::from_mode(0o700)).unwrap();

                // Symlinked `target` subdir inside ready slot rejected.
                fs::remove_dir_all(sroot.join("target")).unwrap();
                symlink(outside.path(), sroot.join("target")).unwrap();
                assert!(matches!(
                    prepare_reusable_scratch(&ws, &sym_opts, Some(&metrics)),
                    Err(ExecError::ScratchMirror { .. })
                ));
                assert!(matches!(
                    prepare_reusable_scratch(&ws, &sym_opts, None),
                    Err(ExecError::ScratchMirror { .. })
                ));
                fs::remove_file(sroot.join("target")).unwrap();
                fs::create_dir_all(sroot.join("target")).unwrap();

                // Symlink at dest file during sync_single_file rejected.
                fs::remove_file(sroot.join("workspace/src/extra.rs")).unwrap();
                symlink(&outside_file, sroot.join("workspace/src/extra.rs")).unwrap();
                assert!(matches!(
                    prepare_reusable_scratch(&ws, &sym_opts, Some(&metrics)),
                    Err(ExecError::ScratchMirror { .. })
                ));
                fs::remove_file(sroot.join("workspace/src/extra.rs")).unwrap();

                // Rebuild ready slot, then plant symlink inside dest workspace (prune_stale_entries trap).
                let mut seeded2 = prepare_reusable_scratch(&ws, &sym_opts, Some(&metrics)).unwrap();
                let sroot2 = seeded2.scratch.scratch_root().to_path_buf();
                seeded2.scratch.mark_ready().unwrap();
                drop(seeded2);

                symlink(&outside_file, sroot2.join("workspace/stray_link")).unwrap();
                assert!(matches!(
                    prepare_reusable_scratch(&ws, &sym_opts, Some(&metrics)),
                    Err(ExecError::ScratchMirror { .. })
                ));
                fs::remove_file(sroot2.join("workspace/stray_link")).unwrap();

                // Rebuild ready slot, then plant symlink inside siblings/ (prune_stale_sibling_dirs trap).
                let mut seeded3 = prepare_reusable_scratch(&ws, &sym_opts, Some(&metrics)).unwrap();
                let sroot3 = seeded3.scratch.scratch_root().to_path_buf();
                seeded3.scratch.mark_ready().unwrap();
                drop(seeded3);

                symlink(outside.path(), sroot3.join("siblings/sym_sib")).unwrap();
                assert!(matches!(
                    prepare_reusable_scratch(&ws, &sym_opts, Some(&metrics)),
                    Err(ExecError::ScratchMirror { .. })
                ));
                fs::remove_file(sroot3.join("siblings/sym_sib")).unwrap();

                // Rebuild ready slot, then plant symlink in source workspace (sync_tree_incremental trap).
                let mut seeded4 = prepare_reusable_scratch(&ws, &sym_opts, Some(&metrics)).unwrap();
                seeded4.scratch.mark_ready().unwrap();
                drop(seeded4);

                symlink(&outside_file, ws_dir.join("src/src_link.rs")).unwrap();
                assert!(matches!(
                    prepare_reusable_scratch(&ws, &sym_opts, Some(&metrics)),
                    Err(ExecError::ScratchMirror { .. })
                ));
                fs::remove_file(ws_dir.join("src/src_link.rs")).unwrap();

                // persist_slot_state symlink target rejected.
                let sym_state_rel = WorkspaceRelPath::try_from("sym.state.json").unwrap();
                symlink(&outside_file, sym_pool.join("sym.state.json")).unwrap();
                assert!(matches!(
                    super::persist_slot_state(&sym_pool, &sym_state_rel, &mismatch_state),
                    Err(ExecError::ScratchMirror { .. })
                ));
                // remove_confined_subdir_if_exists symlink target rejected.
                assert!(matches!(
                    super::remove_confined_subdir_if_exists(
                        &sym_pool,
                        &sym_state_rel,
                        Some(&metrics)
                    ),
                    Err(ExecError::ScratchMirror { .. })
                ));
                // remove_confined_tree on symlink root and nested symlink child rejected.
                assert!(matches!(
                    super::remove_confined_tree(
                        &sym_pool.join("sym.state.json"),
                        &sym_pool,
                        Some(&metrics)
                    ),
                    Err(ExecError::ScratchMirror { .. })
                ));
                let nested_dir = sym_pool.join("nested_for_remove");
                fs::create_dir_all(&nested_dir).unwrap();
                symlink(&outside_file, nested_dir.join("inner_link")).unwrap();
                assert!(matches!(
                    super::remove_confined_tree(&nested_dir, &sym_pool, Some(&metrics)),
                    Err(ExecError::ScratchMirror { .. })
                ));
                fs::remove_file(nested_dir.join("inner_link")).unwrap();
                super::remove_confined_tree(&nested_dir, &sym_pool, Some(&metrics)).unwrap();
                assert!(!nested_dir.exists());

                // remove_confined_tree on regular file removes it cleanly.
                let plain_file = sym_pool.join("plain_remove.txt");
                fs::write(&plain_file, b"bye").unwrap();
                super::remove_confined_tree(&plain_file, &sym_pool, Some(&metrics)).unwrap();
                assert!(!plain_file.exists());

                // cleanup_reusable_scratch_pool rejects symlink entry inside pool_dir.
                assert!(matches!(
                    cleanup_reusable_scratch_pool(&sym_pool, Some(&metrics)),
                    Err(ExecError::ScratchMirror { .. })
                ));
                fs::remove_file(sym_pool.join("sym.state.json")).unwrap();
                cleanup_reusable_scratch_pool(&sym_pool, Some(&metrics)).unwrap();
            }
        });

        let spans = capture.0.spans.lock().unwrap();
        assert!(
            spans.iter().any(|s| s == "exec.prepare_scratch"),
            "expected exec.prepare_scratch span; got {spans:?}"
        );
        let warnings = capture.0.warnings.lock().unwrap();
        assert!(
            !warnings.is_empty(),
            "expected recovery/confinement WARN events to be emitted"
        );
        for w in warnings.iter() {
            assert!(
                !w.contains(&base_path_str),
                "warning leaked raw host temp path: {w}"
            );
        }
        assert!(
            reader.counter_sum("exec.scratch.confinement_rejected_total") >= 3,
            "expected exec.scratch.confinement_rejected_total increments"
        );
    }

    #[test]
    fn scratch_reuse_none_metrics_and_edge_branches() {
        let base = tempfile::tempdir().unwrap();
        let ws_dir = base.path().join("ws");
        seed_ws(&ws_dir);
        // Exercise .turtles/other (rel == ".turtles" && name != "cache") alongside .turtles/cache.
        fs::create_dir_all(ws_dir.join(".turtles/other")).unwrap();
        fs::write(ws_dir.join(".turtles/other/note.txt"), b"keep").unwrap();
        fs::create_dir_all(ws_dir.join(".turtles/cache")).unwrap();
        fs::write(ws_dir.join(".turtles/cache/skip.txt"), b"skip").unwrap();
        let ws = discover_workspace(&ws_dir, &DiscoverOptions::default()).unwrap();

        let pool = create_0700_pool(base.path(), "pool");
        let opts = ScratchReuseOptions::new(&pool);

        // Seed ready slot and exercise drop of ReusableScratchGuard with lock_file = None (L126).
        let mut prepared = prepare_reusable_scratch(&ws, &opts, None).unwrap();
        prepared.scratch.mark_ready().unwrap();
        drop(prepared);
        let empty_guard = super::ReusableScratchGuard {
            pool_dir: pool.clone(),
            state_rel: WorkspaceRelPath::try_from("unused.state.json").unwrap(),
            scratch_subdir: WorkspaceRelPath::try_from("turtles-scratch-unused").unwrap(),
            slot_stem: "unused".to_owned(),
            scratch_root: pool.join("turtles-scratch-unused"),
            workspace_key: compute_workspace_slot_key(
                &ws,
                &resolve_enclosing_layout(&ws, None, None).unwrap(),
            ),
            max_pool_bytes: None,
            max_dir_depth: 128,
            lock_file: None,
            reused: false,
        };
        drop(empty_guard);

        // Add a brand-new source file so sync_single_file hits NotFound on dst_meta (L925).
        fs::write(ws_dir.join("src/new_file.rs"), b"pub fn newly_added() {}\n").unwrap();
        let mut reused = prepare_reusable_scratch(&ws, &opts, None).unwrap();
        assert!(reused.scratch.is_reused());
        assert!(
            reused
                .scratch
                .workspace_root()
                .join("src/new_file.rs")
                .is_file()
        );
        assert!(
            reused
                .scratch
                .workspace_root()
                .join(".turtles/other/note.txt")
                .is_file()
        );
        reused.scratch.mark_ready().unwrap();
        #[cfg(unix)]
        let sroot = reused.scratch.scratch_root().to_path_buf();
        drop(reused);

        // Exercise files_identical mismatched-length branch (L960: n_a != n_b).
        let short_f = base.path().join("short.bin");
        let long_f = base.path().join("long.bin");
        fs::write(&short_f, b"abc").unwrap();
        fs::write(&long_f, b"abcdef").unwrap();
        let mut f_short = fs::File::open(&short_f).unwrap();
        let mut f_long = fs::File::open(&long_f).unwrap();
        assert!(!super::files_identical(&mut f_short, &mut f_long).unwrap());

        // Exercise cleanup_reusable_scratch_pool with non-matching slot-*.txt and unrelated subdir.
        fs::write(pool.join("slot-other.txt"), b"leave").unwrap();
        fs::create_dir_all(pool.join("unrelated-dir")).unwrap();
        let cleanup_stats = cleanup_reusable_scratch_pool(&pool, None).unwrap();
        assert_eq!(cleanup_stats.remaining_scratch_dirs, 0);
        assert_eq!(cleanup_stats.remaining_temp_artifacts, 0);
        assert!(pool.join("slot-other.txt").is_file());
        assert!(pool.join("unrelated-dir").is_dir());

        // cleanup_reusable_scratch_pool on a regular file (NotADirectory) with metrics=Some and None.
        let reader = TestManualReader::new();
        let provider = SdkMeterProvider::builder()
            .with_reader(reader.clone())
            .build();
        let meter = provider.meter("turtles-exec-edge-test");
        let metrics = ScratchMetrics::new(&meter);
        let file_not_dir = base.path().join("not_a_pool_dir");
        fs::write(&file_not_dir, b"x").unwrap();
        assert!(matches!(
            cleanup_reusable_scratch_pool(&file_not_dir, Some(&metrics)),
            Err(ExecError::ScratchMirror { .. })
        ));
        assert!(matches!(
            cleanup_reusable_scratch_pool(&file_not_dir, None),
            Err(ExecError::ScratchMirror { .. })
        ));
        assert_eq!(
            reader.counter_sum("exec.scratch.confinement_rejected_total"),
            1
        );

        // Exercise Unix symlink / permission rejection paths with metrics = None to cover False branches.
        #[cfg(unix)]
        {
            use std::os::unix::fs::{PermissionsExt, symlink};

            let outside = base.path().join("outside_none.txt");
            fs::write(&outside, b"ext").unwrap();
            let outside_dir = base.path().join("outside_none_dir");
            fs::create_dir_all(&outside_dir).unwrap();

            // 0o755 pool_dir with metrics = None (L314).
            let perm_pool = base.path().join("perm_none_pool");
            fs::create_dir_all(&perm_pool).unwrap();
            fs::set_permissions(&perm_pool, fs::Permissions::from_mode(0o755)).unwrap();
            assert!(matches!(
                prepare_reusable_scratch(&ws, &ScratchReuseOptions::new(&perm_pool), None),
                Err(ExecError::ScratchMirror { .. })
            ));

            // Rebuild clean slot under a dedicated pool for metrics = None symlink traps.
            let n_pool = base.path().join("none_sym_pool");
            fs::create_dir_all(&n_pool).unwrap();
            fs::set_permissions(&n_pool, fs::Permissions::from_mode(0o700)).unwrap();
            let n_opts = ScratchReuseOptions::new(&n_pool);

            let mut s1 = prepare_reusable_scratch(&ws, &n_opts, None).unwrap();
            s1.scratch.mark_ready().unwrap();
            let s1_root = s1.scratch.scratch_root().to_path_buf();
            drop(s1);

            // Symlink scratch_root with metrics = None (L590).
            fs::remove_dir_all(&s1_root).unwrap();
            symlink(&outside_dir, &s1_root).unwrap();
            assert!(matches!(
                prepare_reusable_scratch(&ws, &n_opts, None),
                Err(ExecError::ScratchMirror { .. })
            ));
            fs::remove_file(&s1_root).unwrap();

            // Rebuild ready slot and exercise sync_single_file dest symlink (L890),
            // prune_stale_entries dest symlink (L1007), prune_stale_sibling_dirs symlink (L1064),
            // and sync_tree_incremental source symlink (L809) with metrics = None.
            let mut s2 = prepare_reusable_scratch(&ws, &n_opts, None).unwrap();
            s2.scratch.mark_ready().unwrap();
            let s2_root = s2.scratch.scratch_root().to_path_buf();
            drop(s2);

            let dst_lib = s2_root.join("workspace/src/lib.rs");
            fs::remove_file(&dst_lib).unwrap();
            symlink(&outside, &dst_lib).unwrap();
            assert!(matches!(
                prepare_reusable_scratch(&ws, &n_opts, None),
                Err(ExecError::ScratchMirror { .. })
            ));
            fs::remove_file(&dst_lib).unwrap();
            fs::write(&dst_lib, b"pub fn edge() -> i32 { 7 }\n").unwrap();

            symlink(&outside, s2_root.join("workspace/src/extra_link.rs")).unwrap();
            assert!(matches!(
                prepare_reusable_scratch(&ws, &n_opts, None),
                Err(ExecError::ScratchMirror { .. })
            ));
            fs::remove_file(s2_root.join("workspace/src/extra_link.rs")).unwrap();

            symlink(&outside_dir, s2_root.join("siblings/sib_link")).unwrap();
            assert!(matches!(
                prepare_reusable_scratch(&ws, &n_opts, None),
                Err(ExecError::ScratchMirror { .. })
            ));
            fs::remove_file(s2_root.join("siblings/sib_link")).unwrap();

            symlink(&outside, ws_dir.join("src/src_none_link.rs")).unwrap();
            assert!(matches!(
                prepare_reusable_scratch(&ws, &n_opts, None),
                Err(ExecError::ScratchMirror { .. })
            ));
            fs::remove_file(ws_dir.join("src/src_none_link.rs")).unwrap();

            // remove_confined_subdir_if_exists (L1093), remove_confined_tree root (L1124) and
            // child (L1158), and cleanup_reusable_scratch_pool entry symlink (L1223) with metrics = None.
            let link_rel = WorkspaceRelPath::try_from("none_link").unwrap();
            symlink(&outside, n_pool.join("none_link")).unwrap();
            assert!(matches!(
                super::remove_confined_subdir_if_exists(&n_pool, &link_rel, None),
                Err(ExecError::ScratchMirror { .. })
            ));
            assert!(matches!(
                super::remove_confined_tree(&n_pool.join("none_link"), &n_pool, None),
                Err(ExecError::ScratchMirror { .. })
            ));
            let nested = n_pool.join("nested_none");
            fs::create_dir_all(&nested).unwrap();
            symlink(&outside, nested.join("child_link")).unwrap();
            assert!(matches!(
                super::remove_confined_tree(&nested, &n_pool, None),
                Err(ExecError::ScratchMirror { .. })
            ));
            fs::remove_file(nested.join("child_link")).unwrap();
            fs::remove_dir_all(&nested).unwrap();

            assert!(matches!(
                cleanup_reusable_scratch_pool(&n_pool, None),
                Err(ExecError::ScratchMirror { .. })
            ));
            fs::remove_file(n_pool.join("none_link")).unwrap();
            cleanup_reusable_scratch_pool(&n_pool, None).unwrap();
            let _ = sroot;
        }
    }

    #[cfg(unix)]
    #[test]
    fn reusable_scratch_mirrors_and_incrementally_syncs_confined_relative_file_symlinks() {
        use std::os::unix::fs::{PermissionsExt, symlink};

        let base = tempfile::tempdir().unwrap();
        let ws_dir = base.path().join("ws");
        let pool_dir = base.path().join("pool");
        fs::create_dir_all(ws_dir.join("crates/app/src")).unwrap();
        fs::create_dir_all(&pool_dir).unwrap();
        fs::set_permissions(&pool_dir, fs::Permissions::from_mode(0o700)).unwrap();

        fs::write(
            ws_dir.join("Cargo.toml"),
            "[workspace]\nmembers = [\"crates/app\"]\nresolver = \"2\"\n",
        )
        .unwrap();
        fs::write(ws_dir.join("README.md"), "# v1\n").unwrap();
        fs::write(
            ws_dir.join("crates/app/Cargo.toml"),
            "[package]\nname = \"app\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
        )
        .unwrap();
        fs::write(
            ws_dir.join("crates/app/src/lib.rs"),
            "pub const DOC: &str = include_str!(\"../README.md\");\n",
        )
        .unwrap();
        symlink("../../README.md", ws_dir.join("crates/app/README.md")).unwrap();

        let discovered = discover_workspace(&ws_dir, &DiscoverOptions::default()).unwrap();
        let opts = ScratchReuseOptions::new(&pool_dir);

        let mut first = prepare_reusable_scratch(&discovered, &opts, None).unwrap();
        assert!(!first.reused);
        let scratch_readme = first.scratch.workspace_root().join("crates/app/README.md");
        assert!(
            !fs::symlink_metadata(&scratch_readme)
                .unwrap()
                .file_type()
                .is_symlink()
        );
        assert_eq!(fs::read_to_string(&scratch_readme).unwrap(), "# v1\n");
        first.scratch.mark_ready().unwrap();
        drop(first);

        let mut second = prepare_reusable_scratch(&discovered, &opts, None).unwrap();
        assert!(second.reused);
        assert_eq!(second.scratch.stats().files_copied, 0);
        assert_eq!(fs::read_to_string(&scratch_readme).unwrap(), "# v1\n");
        second.scratch.mark_ready().unwrap();
        drop(second);

        fs::write(ws_dir.join("README.md"), "# v2 updated\n").unwrap();
        let mut third = prepare_reusable_scratch(&discovered, &opts, None).unwrap();
        assert!(third.reused);
        // Both README.md and the confined symlink crates/app/README.md update incrementally.
        assert_eq!(third.scratch.stats().files_copied, 2);
        assert!(
            !fs::symlink_metadata(&scratch_readme)
                .unwrap()
                .file_type()
                .is_symlink()
        );
        assert_eq!(
            fs::read_to_string(&scratch_readme).unwrap(),
            "# v2 updated\n"
        );
        third.scratch.mark_ready().unwrap();
        drop(third);
    }

    #[test]
    fn v5_16_reusable_scratch_purges_stale_worker_tmp_and_rejects_symlink_trap() {
        let base = tempfile::tempdir().unwrap();
        let ws_dir = base.path().join("ws");
        let pool_dir = base.path().join("pool");
        fs::create_dir_all(ws_dir.join("src")).unwrap();
        fs::create_dir_all(&pool_dir).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&pool_dir, fs::Permissions::from_mode(0o700)).unwrap();
        }
        fs::write(
            ws_dir.join("Cargo.toml"),
            "[package]\nname = \"reuse_wt\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
        )
        .unwrap();
        fs::write(ws_dir.join("src/lib.rs"), "pub fn v() -> i32 { 1 }\n").unwrap();

        let ws = discover_workspace(&ws_dir, &DiscoverOptions::default()).unwrap();
        let opts = ScratchReuseOptions::new(&pool_dir);

        let reader = TestManualReader::new();
        let provider = SdkMeterProvider::builder()
            .with_reader(reader.clone())
            .build();
        let meter = provider.meter("turtles-exec-v5-16-reuse-test");
        let metrics = ScratchMetrics::new(&meter);

        let mut first = prepare_reusable_scratch(&ws, &opts, Some(&metrics)).unwrap();
        assert!(!first.reused);
        let scratch_root = first.scratch.scratch_root().to_path_buf();
        first.scratch.mark_ready().unwrap();
        drop(first);

        // 1. Seed a stale `<scratch_root>/worker-tmp/worker-1/leftover.tmp` and verify reuse purges it.
        let stale_dir = scratch_root.join(crate::worker_tmp::WORKER_TMP_DIR_REL);
        let stale_slot = stale_dir.join("worker-1");
        fs::create_dir_all(&stale_slot).unwrap();
        fs::write(stale_slot.join("leftover.tmp"), "stale").unwrap();

        let mut second = prepare_reusable_scratch(&ws, &opts, Some(&metrics)).unwrap();
        assert!(second.reused);
        assert!(
            !stale_dir.exists(),
            "reusable scratch slot must purge stale worker-tmp before sync"
        );
        second.scratch.mark_ready().unwrap();
        drop(second);

        // 2. Seed a regular-file trap at worker-tmp (rejects with ScratchMirror + increments metric).
        fs::write(&stale_dir, "not-a-dir").unwrap();
        assert!(matches!(
            prepare_reusable_scratch(&ws, &opts, Some(&metrics)),
            Err(ExecError::ScratchMirror { .. })
        ));
        assert_eq!(
            reader.counter_sum("exec.scratch.confinement_rejected_total"),
            1
        );
        fs::remove_file(&stale_dir).unwrap();

        // Restore ready state after InterruptedOrCorruptState -> rebuild.
        let mut rebuilt = prepare_reusable_scratch(&ws, &opts, None).unwrap();
        #[cfg(unix)]
        let rebuilt_root = rebuilt.scratch.scratch_root().to_path_buf();
        rebuilt.scratch.mark_ready().unwrap();
        drop(rebuilt);

        // 3. Symlink trap at worker-tmp fails closed with metrics=Some and metrics=None without touching target.
        #[cfg(unix)]
        {
            use std::os::unix::fs::symlink;
            let outside = tempfile::tempdir().unwrap();
            let sentinel = outside.path().join("sentinel.txt");
            fs::write(&sentinel, "safe").unwrap();
            let trap_dir = rebuilt_root.join(crate::worker_tmp::WORKER_TMP_DIR_REL);
            symlink(outside.path(), &trap_dir).unwrap();

            assert!(matches!(
                prepare_reusable_scratch(&ws, &opts, Some(&metrics)),
                Err(ExecError::ScratchMirror { .. })
            ));
            assert_eq!(
                reader.counter_sum("exec.scratch.confinement_rejected_total"),
                2
            );
            assert_eq!(fs::read_to_string(&sentinel).unwrap(), "safe");

            // Re-mark ready and test metrics = None branch as well.
            fs::remove_file(&trap_dir).unwrap();
            let mut ready2 = prepare_reusable_scratch(&ws, &opts, None).unwrap();
            let ready2_root = ready2.scratch.scratch_root().to_path_buf();
            ready2.scratch.mark_ready().unwrap();
            drop(ready2);
            let trap_dir2 = ready2_root.join(crate::worker_tmp::WORKER_TMP_DIR_REL);
            symlink(outside.path(), &trap_dir2).unwrap();
            assert!(matches!(
                prepare_reusable_scratch(&ws, &opts, None),
                Err(ExecError::ScratchMirror { .. })
            ));
            assert_eq!(fs::read_to_string(&sentinel).unwrap(), "safe");
            fs::remove_file(&trap_dir2).unwrap();
        }
    }

    #[test]
    fn reusable_scratch_enclosing_layout_syncs_prunes_and_cleans_readonly_sibling_assets() {
        let base = tempfile::tempdir().unwrap();
        let ceiling = base.path().join("enclosing");
        let nested = ceiling.join("nested");
        let schemas = ceiling.join("schemas");
        let extra = ceiling.join("extra");
        seed_ws(&nested);
        fs::create_dir_all(&schemas).unwrap();
        fs::create_dir_all(&extra).unwrap();
        fs::write(schemas.join("v1.json"), b"{\"rev\":1}\n").unwrap();
        fs::write(extra.join("note.txt"), b"extra-v1\n").unwrap();

        let pool_dir = create_0700_pool(base.path(), "pool");
        let manifest_rel = WorkspaceRelPath::try_from("nested/Cargo.toml").unwrap();
        let ws = discover_workspace(
            &ceiling,
            &DiscoverOptions {
                manifest_path: Some(manifest_rel),
                ..DiscoverOptions::default()
            },
        )
        .unwrap();

        let plan_v1 = crate::sibling_assets::validate_and_collect_sibling_assets(
            &ceiling,
            &ws.root,
            &["../schemas".to_owned(), "../extra".to_owned()],
            SiblingAssetCaps::default(),
            None,
        )
        .unwrap()
        .unwrap();

        // Both plans share the same enclosing workspace layout even before extra sibling assets
        // are added; a non-enclosing workspace gets a distinct slot key.
        let mut non_enclosing_ws = ws.clone();
        non_enclosing_ws.enclosing_ceiling = None;
        assert_eq!(
            compute_workspace_slot_key(&ws, &resolve_enclosing_layout(&ws, None, None).unwrap()),
            compute_workspace_slot_key(
                &ws,
                &resolve_enclosing_layout(&ws, Some(&plan_v1), None).unwrap(),
            )
        );
        assert_ne!(
            compute_workspace_slot_key(
                &non_enclosing_ws,
                &resolve_enclosing_layout(&non_enclosing_ws, None, None).unwrap(),
            ),
            compute_workspace_slot_key(
                &ws,
                &resolve_enclosing_layout(&ws, Some(&plan_v1), None).unwrap(),
            )
        );

        let mut opts = ScratchReuseOptions::new(&pool_dir);
        opts.sibling_assets = Some(plan_v1);

        let mut first = prepare_reusable_scratch(&ws, &opts, None).unwrap();
        assert!(!first.reused);
        assert_eq!(
            first.scratch.workspace_root(),
            first.scratch.scratch_root().join("enclosing/nested")
        );
        assert_eq!(first.scratch.stats().mirrored_sibling_assets_files, 2);
        let first_root = first.scratch.scratch_root().to_path_buf();
        first.scratch.mark_ready().unwrap();
        drop(first);

        // Update schema file and remove `../extra` -> reuse slot, sync edit, prune stale dir.
        fs::write(schemas.join("v1.json"), b"{\"rev\":2}\n").unwrap();
        let plan_v2 = crate::sibling_assets::validate_and_collect_sibling_assets(
            &ceiling,
            &ws.root,
            &["../schemas".to_owned()],
            SiblingAssetCaps::default(),
            None,
        )
        .unwrap()
        .unwrap();
        opts.sibling_assets = Some(plan_v2);

        let mut second = prepare_reusable_scratch(&ws, &opts, None).unwrap();
        assert!(second.reused);
        assert_eq!(second.scratch.scratch_root(), first_root.as_path());
        assert_eq!(
            fs::read_to_string(second.scratch.workspace_root().join("../schemas/v1.json")).unwrap(),
            "{\"rev\":2}\n"
        );
        assert!(
            !second
                .scratch
                .scratch_root()
                .join("enclosing/extra")
                .exists()
        );
        second.scratch.mark_ready().unwrap();
        drop(second);

        // Cleanup pool removes read-only mirrored assets cleanly without error.
        let cleaned = cleanup_reusable_scratch_pool(&pool_dir, None).unwrap();
        assert_eq!(cleaned.removed_scratch_dirs, 1);
        assert_eq!(cleaned.remaining_scratch_dirs, 0);
    }

    #[test]
    fn v5_11_12_reusable_scratch_filtering_and_root_ignore_sync() {
        let base = tempfile::tempdir().unwrap();
        let ws_root = base.path().join("ws");
        let pool_dir = base.path().join("pool");
        fs::create_dir_all(&pool_dir).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&pool_dir, fs::Permissions::from_mode(0o700)).unwrap();
        }
        fs::create_dir_all(ws_root.join("src/target")).unwrap();
        fs::create_dir_all(ws_root.join("sub_ws/target/debug")).unwrap();
        fs::create_dir_all(ws_root.join("tools/.venv")).unwrap();
        fs::create_dir_all(ws_root.join("web/node_modules")).unwrap();
        fs::create_dir_all(ws_root.join("scripts/__pycache__")).unwrap();
        fs::create_dir_all(ws_root.join("checks/.mypy_cache")).unwrap();
        fs::create_dir_all(ws_root.join("later_ignored")).unwrap();
        fs::write(
            ws_root.join("Cargo.toml"),
            "[workspace]\nexclude = [\"sub_ws\"]\n[package]\nname = \"reuse_filt\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
        )
        .unwrap();
        fs::write(
            ws_root.join("src/lib.rs"),
            "pub mod target;\npub fn f() -> i32 { 1 }\n",
        )
        .unwrap();
        fs::write(
            ws_root.join("src/target/mod.rs"),
            "pub fn ok() -> i32 { 2 }\n",
        )
        .unwrap();
        fs::write(
            ws_root.join("sub_ws/Cargo.toml"),
            "[package]\nname = \"sub_ws\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
        )
        .unwrap();
        fs::write(ws_root.join("sub_ws/target/debug/blob"), b"big").unwrap();
        fs::write(ws_root.join("tools/.venv/a"), b"1").unwrap();
        fs::write(ws_root.join("web/node_modules/b"), b"2").unwrap();
        fs::write(ws_root.join("scripts/__pycache__/c"), b"3").unwrap();
        fs::write(ws_root.join("checks/.mypy_cache/d"), b"4").unwrap();
        fs::write(ws_root.join("later_ignored/keep_first.txt"), b"v1").unwrap();
        fs::write(ws_root.join("drop.tmp"), b"tmp").unwrap();
        fs::write(ws_root.join(".gitignore"), "target/\n*.tmp\n").unwrap();

        #[cfg(unix)]
        {
            use std::os::unix::fs::symlink;
            symlink("/nonexistent/outside", ws_root.join("tools/.venv/link")).unwrap();
            symlink(
                "/nonexistent/outside",
                ws_root.join("sub_ws/target/debug/link"),
            )
            .unwrap();
        }

        let ws = discover_workspace(&ws_root, &DiscoverOptions::default()).unwrap();
        let opts = ScratchReuseOptions::new(&pool_dir);
        let meter = opentelemetry::global::meter("scratch-reuse-filt-test");
        let metrics = ScratchMetrics::new(&meter);

        // Fresh reusable slot copies root .gitignore and skips toolchain/nested target/ignored.
        let mut first = prepare_reusable_scratch(&ws, &opts, Some(&metrics)).unwrap();
        assert!(!first.reused);
        let first_root = first.scratch.scratch_root().to_path_buf();
        assert_eq!(
            fs::read_to_string(first.scratch.workspace_root().join(".gitignore")).unwrap(),
            "target/\n*.tmp\n"
        );
        assert!(
            first
                .scratch
                .workspace_root()
                .join("src/target/mod.rs")
                .is_file()
        );
        assert!(
            first
                .scratch
                .workspace_root()
                .join("later_ignored/keep_first.txt")
                .is_file()
        );
        assert!(!first.scratch.workspace_root().join("tools/.venv").exists());
        assert!(
            !first
                .scratch
                .workspace_root()
                .join("sub_ws/target")
                .exists()
        );
        assert!(!first.scratch.workspace_root().join("drop.tmp").exists());
        first.scratch.mark_ready().unwrap();
        drop(first);

        // Edit root .gitignore to ignore `later_ignored/` -> reuse syncs edit and prunes newly ignored dir.
        fs::write(
            ws_root.join(".gitignore"),
            "target/\n*.tmp\nlater_ignored/\n",
        )
        .unwrap();
        let mut second = prepare_reusable_scratch(&ws, &opts, Some(&metrics)).unwrap();
        assert!(second.reused);
        assert_eq!(second.scratch.scratch_root(), first_root.as_path());
        assert_eq!(
            fs::read_to_string(second.scratch.workspace_root().join(".gitignore")).unwrap(),
            "target/\n*.tmp\nlater_ignored/\n"
        );
        assert!(
            !second
                .scratch
                .workspace_root()
                .join("later_ignored")
                .exists()
        );
        second.scratch.mark_ready().unwrap();
        drop(second);

        // Same-length edit to root .gitignore still syncs content.
        fs::write(
            ws_root.join(".gitignore"),
            "target/\n*.log\nlater_ignored/\n",
        )
        .unwrap();
        let mut third = prepare_reusable_scratch(&ws, &opts, None).unwrap();
        assert!(third.reused);
        assert_eq!(
            fs::read_to_string(third.scratch.workspace_root().join(".gitignore")).unwrap(),
            "target/\n*.log\nlater_ignored/\n"
        );
        third.scratch.mark_ready().unwrap();
        drop(third);

        // Delete root .gitignore -> pruned cleanly from reused scratch.
        fs::remove_file(ws_root.join(".gitignore")).unwrap();
        let mut fourth = prepare_reusable_scratch(&ws, &opts, None).unwrap();
        assert!(fourth.reused);
        assert!(!fourth.scratch.workspace_root().join(".gitignore").exists());
        fourth.scratch.mark_ready().unwrap();
        drop(fourth);

        // Symlinked root and nested .gitignore fail closed on reused and fresh slots.
        #[cfg(unix)]
        {
            use std::os::unix::fs::symlink;
            fs::write(ws_root.join("real_gi"), "target/\n").unwrap();

            // Reused slot rejects symlinked nested .gitignore during incremental reuse sync.
            fs::create_dir_all(ws_root.join("nested")).unwrap();
            symlink("../real_gi", ws_root.join("nested/.gitignore")).unwrap();
            assert!(matches!(
                prepare_reusable_scratch(&ws, &opts, Some(&metrics)),
                Err(ExecError::ScratchMirror { .. })
            ));
            fs::remove_file(ws_root.join("nested/.gitignore")).unwrap();

            // Reused/recovering slot rejects symlinked root .gitignore.
            symlink("real_gi", ws_root.join(".gitignore")).unwrap();
            assert!(matches!(
                prepare_reusable_scratch(&ws, &opts, Some(&metrics)),
                Err(ExecError::ScratchMirror { .. })
            ));
            fs::remove_file(ws_root.join(".gitignore")).unwrap();

            // Fresh slot also rejects symlinked root .gitignore without metrics.
            let fresh_pool = base.path().join("fresh_pool");
            fs::create_dir_all(&fresh_pool).unwrap();
            {
                use std::os::unix::fs::PermissionsExt;
                fs::set_permissions(&fresh_pool, fs::Permissions::from_mode(0o700)).unwrap();
            }
            symlink("real_gi", ws_root.join(".gitignore")).unwrap();
            assert!(matches!(
                prepare_reusable_scratch(&ws, &ScratchReuseOptions::new(&fresh_pool), None),
                Err(ExecError::ScratchMirror { .. })
            ));
            fs::remove_file(ws_root.join(".gitignore")).unwrap();
        }

        // Pool cleanup leaves zero residual scratch dirs.
        let cleaned = cleanup_reusable_scratch_pool(&pool_dir, None).unwrap();
        assert_eq!(cleaned.remaining_scratch_dirs, 0);
    }

    #[test]
    fn reusable_nested_workspace_syncs_dir_toolchain_and_enclosing_siblings() {
        use crate::sibling_assets::validate_and_collect_sibling_assets;
        use crate::workspace::{DiscoverOptions, discover_workspace};

        let base = tempfile::tempdir().unwrap();
        let ceiling = base.path().join("repo");
        let nested = ceiling.join("apps/demo");
        let sib_in = ceiling.join("libs/helper");
        let sib_out = base.path().join("ext_dep");
        let schemas = ceiling.join("schemas");
        let pool_dir = base.path().join("pool");
        for d in [
            nested.join("src"),
            sib_in.join("src"),
            sib_out.join("src"),
            schemas.clone(),
            pool_dir.clone(),
        ] {
            fs::create_dir_all(d).unwrap();
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&pool_dir, fs::Permissions::from_mode(0o700)).unwrap();
        }

        fs::write(
            ceiling.join("rust-toolchain.toml"),
            "[toolchain]\nchannel = \"1.89.0\"\n",
        )
        .unwrap();
        fs::write(schemas.join("a.json"), "{\"v\":1}\n").unwrap();
        fs::write(
            sib_in.join("Cargo.toml"),
            "[package]\nname = \"helper\"\nversion = \"0.1.0\"\nedition = \"2024\"\n",
        )
        .unwrap();
        fs::write(sib_in.join("src/lib.rs"), "pub fn h() -> i32 { 1 }\n").unwrap();
        fs::write(
            sib_out.join("Cargo.toml"),
            "[package]\nname = \"ext\"\nversion = \"0.1.0\"\nedition = \"2024\"\n",
        )
        .unwrap();
        fs::write(sib_out.join("src/lib.rs"), "pub fn e() -> i32 { 2 }\n").unwrap();
        fs::write(
            nested.join("Cargo.toml"),
            "[package]\nname = \"demo\"\nversion = \"0.1.0\"\nedition = \"2024\"\n\n[dependencies]\nhelper = { path = \"../../libs/helper\" }\next = { path = \"../../../ext_dep\" }\n",
        )
        .unwrap();
        fs::write(
            nested.join("src/lib.rs"),
            "pub fn f() -> i32 { helper::h() + ext::e() }\n",
        )
        .unwrap();

        let ws = discover_workspace(
            &ceiling,
            &DiscoverOptions {
                manifest_path: Some(WorkspaceRelPath::try_from("apps/demo/Cargo.toml").unwrap()),
                ..DiscoverOptions::default()
            },
        )
        .unwrap();
        let in_sib = ws.siblings.iter().find(|s| s.name == "helper").unwrap();
        let out_sib = ws.siblings.iter().find(|s| s.name == "ext").unwrap();

        // 1. Fresh nested reusable slot WITHOUT extra_sibling_assets.
        let opts_no_assets = ScratchReuseOptions::new(&pool_dir);
        let mut r1 = prepare_reusable_scratch(&ws, &opts_no_assets, None).unwrap();
        assert!(!r1.reused);
        let slot1_root = r1.scratch.scratch_root().to_path_buf();
        assert_eq!(
            r1.scratch.workspace_root(),
            slot1_root.join("enclosing/apps/demo")
        );
        assert_eq!(
            r1.scratch.sibling_root(&in_sib.slug),
            slot1_root.join("enclosing/libs/helper")
        );
        assert_eq!(
            r1.scratch.sibling_root(&out_sib.slug),
            slot1_root.join("siblings").join(&out_sib.slug)
        );
        assert!(slot1_root.join("enclosing/rust-toolchain.toml").is_file());
        r1.scratch.mark_ready().unwrap();
        drop(r1);

        // 2. Reuse slot without extra_sibling_assets after editing sibling & adding stale file.
        fs::write(sib_in.join("src/lib.rs"), "pub fn h() -> i32 { 10 }\n").unwrap();
        fs::write(slot1_root.join("enclosing/stale.tmp"), "drop-me").unwrap();
        let mut r2 = prepare_reusable_scratch(&ws, &opts_no_assets, None).unwrap();
        assert!(r2.reused);
        assert_eq!(r2.scratch.scratch_root(), slot1_root.as_path());
        assert!(!slot1_root.join("enclosing/stale.tmp").exists());
        assert!(
            fs::read_to_string(slot1_root.join("enclosing/libs/helper/src/lib.rs"))
                .unwrap()
                .contains("10")
        );
        r2.scratch.mark_ready().unwrap();
        drop(r2);

        // 3. Reuse WITH extra_sibling_assets preserves enclosing sibling and toolchain pin.
        let asset_plan = validate_and_collect_sibling_assets(
            &ceiling,
            &nested,
            &["../../schemas/a.json".to_owned()],
            SiblingAssetCaps::default(),
            None,
        )
        .unwrap();
        let mut opts_with_assets = ScratchReuseOptions::new(&pool_dir);
        opts_with_assets.sibling_assets = asset_plan;
        let mut r3 = prepare_reusable_scratch(&ws, &opts_with_assets, None).unwrap();
        assert!(r3.reused);
        assert!(slot1_root.join("enclosing/schemas/a.json").is_file());
        assert!(
            slot1_root
                .join("enclosing/libs/helper/src/lib.rs")
                .is_file()
        );
        assert!(slot1_root.join("enclosing/rust-toolchain.toml").is_file());
        r3.scratch.mark_ready().unwrap();
        drop(r3);

        // 4. Editing enclosing rust-toolchain.toml invalidates slot key -> fresh slot!
        fs::write(
            ceiling.join("rust-toolchain.toml"),
            "[toolchain]\nchannel = \"1.100.0\"\n",
        )
        .unwrap();
        let mut r4 = prepare_reusable_scratch(&ws, &opts_no_assets, None).unwrap();
        assert!(!r4.reused);
        assert_ne!(r4.scratch.scratch_root(), slot1_root.as_path());
        assert!(
            fs::read_to_string(
                r4.scratch
                    .scratch_root()
                    .join("enclosing/rust-toolchain.toml")
            )
            .unwrap()
            .contains("1.100.0")
        );
        r4.scratch.mark_ready().unwrap();
        drop(r4);

        let cleaned = cleanup_reusable_scratch_pool(&pool_dir, None).unwrap();
        assert_eq!(cleaned.remaining_scratch_dirs, 0);
    }

    #[test]
    fn slot_state_json_validation_cleanup_edges_and_stage2_slots_rejection_cover_all_branches() {
        use super::{
            MAX_CONFIG_BYTES, MAX_JSON_NESTING_DEPTH, ScratchPoolCleanupStats,
            remove_confined_subdir_if_exists,
        };
        let valid_key = "a".repeat(64);

        // 1. SlotState::from_json_bytes fail-closed rejection branches + zero-timestamp roundtrip.
        let oversized = vec![b' '; MAX_CONFIG_BYTES + 1];
        assert_eq!(SlotState::from_json_bytes(&oversized), Err("oversized"));

        let deep = format!(
            "{}{}",
            "[".repeat(MAX_JSON_NESTING_DEPTH + 4),
            "]".repeat(MAX_JSON_NESTING_DEPTH + 4)
        );
        assert_eq!(
            SlotState::from_json_bytes(deep.as_bytes()),
            Err("depth_limit")
        );
        assert_eq!(SlotState::from_json_bytes(b"{bad"), Err("invalid_json"));
        assert_eq!(SlotState::from_json_bytes(b"[]"), Err("not_object"));
        assert_eq!(SlotState::from_json_bytes(b"{}"), Err("invalid_field"));
        assert_eq!(
            SlotState::from_json_bytes(br#"{"schema_version":999999999999}"#),
            Err("invalid_field")
        );
        assert_eq!(
            SlotState::from_json_bytes(br#"{"schema_version":99}"#),
            Err("unsupported_schema_version")
        );
        assert_eq!(
            SlotState::from_json_bytes(
                br#"{"schema_version":1,"state":"bogus","scratch_subdir":"turtles-scratch-a","workspace_key":"x"}"#
            ),
            Err("invalid_state")
        );
        assert_eq!(
            SlotState::from_json_bytes(
                br#"{"schema_version":1,"state":"ready","scratch_subdir":"nested/turtles-scratch-a","workspace_key":"x"}"#
            ),
            Err("invalid_subdir")
        );
        assert_eq!(
            SlotState::from_json_bytes(
                br#"{"schema_version":1,"state":"ready","scratch_subdir":"bad-prefix","workspace_key":"x"}"#
            ),
            Err("invalid_subdir")
        );
        assert_eq!(
            SlotState::from_json_bytes(
                br#"{"schema_version":1,"state":"ready","scratch_subdir":"turtles-scratch-a","workspace_key":"not-hex"}"#
            ),
            Err("invalid_field")
        );
        assert_eq!(
            SlotState::from_json_bytes(
                format!(
                    r#"{{"schema_version":1,"state":"ready","scratch_subdir":"turtles-scratch-a","workspace_key":"{valid_key}","last_used_epoch_secs":"bad"}}"#
                )
                .as_bytes()
            ),
            Err("invalid_field")
        );
        assert_eq!(
            SlotState::from_json_bytes(
                format!(
                    r#"{{"schema_version":1,"state":"ready","scratch_subdir":"turtles-scratch-a","workspace_key":"{valid_key}","extra":1}}"#
                )
                .as_bytes()
            ),
            Err("unknown_field")
        );
        let parsed_zero = SlotState::from_json_bytes(
            format!(
                r#"{{"schema_version":1,"state":"preparing","scratch_subdir":"turtles-scratch-a","workspace_key":"{valid_key}"}}"#
            )
            .as_bytes(),
        )
        .unwrap();
        assert_eq!(parsed_zero.last_used_epoch_secs, 0);
        let encoded_zero = parsed_zero.to_json_bytes().unwrap();
        assert!(!String::from_utf8_lossy(&encoded_zero).contains("last_used_epoch_secs"));

        // 2. cleanup_reusable_scratch_pool: missing dir, sync-index + .tmp cleanup, and symlink rejection.
        let tmp = tempfile::tempdir().unwrap();
        let missing = tmp.path().join("does-not-exist");
        let missing_stats = cleanup_reusable_scratch_pool(&missing, None).unwrap();
        assert_eq!(missing_stats, ScratchPoolCleanupStats::default());

        let pool = tmp.path().join("pool");
        fs::create_dir_all(&pool).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&pool, fs::Permissions::from_mode(0o700)).unwrap();
        }
        fs::create_dir_all(pool.join("turtles-scratch-abc")).unwrap();
        fs::write(pool.join("slot-1234567890abcdef.state.json"), "{}\n").unwrap();
        fs::write(pool.join("slot-1234567890abcdef.sync-index.json"), "{}\n").unwrap();
        fs::write(pool.join("slot-1234567890abcdef.lock"), "").unwrap();
        fs::write(pool.join(".tmp-orphan"), "x").unwrap();
        let cleaned = cleanup_reusable_scratch_pool(&pool, None).unwrap();
        assert_eq!(cleaned.removed_scratch_dirs, 1);
        assert_eq!(cleaned.removed_state_files, 1);
        assert_eq!(cleaned.removed_lock_files, 1);
        assert_eq!(cleaned.remaining_scratch_dirs, 0);
        assert_eq!(cleaned.remaining_temp_artifacts, 0);
        assert!(!pool.join("slot-1234567890abcdef.sync-index.json").exists());
        assert!(!pool.join(".tmp-orphan").exists());

        // 3. remove_confined_subdir_if_exists on regular file and missing entry.
        let file_rel = WorkspaceRelPath::try_from("turtles-scratch-file").unwrap();
        fs::write(pool.join("turtles-scratch-file"), "not-a-dir").unwrap();
        remove_confined_subdir_if_exists(&pool, &file_rel, None).unwrap();
        assert!(!pool.join("turtles-scratch-file").exists());
        remove_confined_subdir_if_exists(&pool, &file_rel, None).unwrap();

        // 4. Stale non-directory `stage2-slots` fails closed during slot reuse.
        let ws_dir = tmp.path().join("ws_stage2_check");
        fs::create_dir_all(ws_dir.join("src")).unwrap();
        fs::write(
            ws_dir.join("Cargo.toml"),
            "[package]\nname = \"s2_chk\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
        )
        .unwrap();
        fs::write(ws_dir.join("src/lib.rs"), "pub fn ok() -> i32 { 1 }\n").unwrap();
        let ws = crate::workspace::discover_workspace(&ws_dir, &Default::default()).unwrap();
        let opts = ScratchReuseOptions::new(&pool);
        let mut r1 = prepare_reusable_scratch(&ws, &opts, None).unwrap();
        let scratch_root = r1.scratch.scratch_root().to_path_buf();
        r1.scratch.mark_ready().unwrap();
        drop(r1);

        let provider = SdkMeterProvider::builder().build();
        let meter = provider.meter("scratch-reuse-test");
        let metrics = ScratchMetrics::new(&meter);

        fs::write(scratch_root.join("stage2-slots"), "not-a-dir").unwrap();
        let err = prepare_reusable_scratch(&ws, &opts, Some(&metrics)).unwrap_err();
        assert!(matches!(err, ExecError::ScratchMirror { .. }));
        fs::remove_file(scratch_root.join("stage2-slots")).unwrap();

        #[cfg(unix)]
        {
            use std::os::unix::fs::symlink;
            let outside = tmp.path().join("outside");
            fs::create_dir_all(&outside).unwrap();
            symlink(&outside, pool.join("evil-link")).unwrap();
            let err = cleanup_reusable_scratch_pool(&pool, Some(&metrics)).unwrap_err();
            assert!(matches!(err, ExecError::ScratchMirror { .. }));
            fs::remove_file(pool.join("evil-link")).unwrap();

            let link_rel = WorkspaceRelPath::try_from("turtles-scratch-link").unwrap();
            symlink(&outside, pool.join("turtles-scratch-link")).unwrap();
            let err =
                remove_confined_subdir_if_exists(&pool, &link_rel, Some(&metrics)).unwrap_err();
            assert!(matches!(err, ExecError::ScratchMirror { .. }));
            fs::remove_file(pool.join("turtles-scratch-link")).unwrap();
        }
    }

    #[test]
    fn scratch_reuse_lru_and_stat_index_edge_branches_fail_closed_cleanly() {
        use super::{
            lru::{
                ensure_confined_scratch_pool_dir, evict_lru_slots_if_needed, measure_if_present,
                remove_if_regular_file,
            },
            stat_index::{
                StatSyncState, can_use_stat_hit, compare_and_hash_source, sync_single_file_indexed,
            },
        };
        use crate::scratch::{CopyCtx, ScratchOptions, ScratchStats};
        use turtles_model::{CacheKey, ScratchSyncEntry, ScratchSyncFileStat};

        let tmp = tempfile::tempdir().unwrap();
        let provider = SdkMeterProvider::builder().build();
        let meter = provider.meter("scratch-reuse-edges");
        let metrics = ScratchMetrics::new(&meter);

        // 1. max_pool_bytes = None + stage2-slots failure with metrics = None + sibling target/.git exclusion.
        let pool = tmp.path().join("pool_nocap");
        fs::create_dir_all(&pool).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&pool, fs::Permissions::from_mode(0o700)).unwrap();
        }
        let sib_dir = tmp.path().join("sib_pkg");
        fs::create_dir_all(sib_dir.join("src")).unwrap();
        fs::create_dir_all(sib_dir.join("target/debug")).unwrap();
        fs::create_dir_all(sib_dir.join(".git/objects")).unwrap();
        fs::write(
            sib_dir.join("Cargo.toml"),
            "[package]\nname = \"sib_pkg\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
        )
        .unwrap();
        fs::write(sib_dir.join("src/lib.rs"), "pub fn s() -> i32 { 7 }\n").unwrap();
        fs::write(sib_dir.join("target/debug/skip.bin"), "ignored").unwrap();
        fs::write(sib_dir.join(".git/HEAD"), "ref: refs/heads/main\n").unwrap();

        let ws_dir = tmp.path().join("main_ws");
        fs::create_dir_all(ws_dir.join("src")).unwrap();
        fs::write(
            ws_dir.join("Cargo.toml"),
            "[package]\nname = \"main_ws\"\nversion = \"0.1.0\"\nedition = \"2021\"\n[dependencies]\nsib_pkg = { path = \"../sib_pkg\" }\n",
        )
        .unwrap();
        fs::write(
            ws_dir.join("src/lib.rs"),
            "pub fn m() -> i32 { sib_pkg::s() }\n",
        )
        .unwrap();
        let ws = crate::workspace::discover_workspace(&ws_dir, &Default::default()).unwrap();

        let mut opts = ScratchReuseOptions::new(&pool);
        opts.max_pool_bytes = None;
        let mut r1 = prepare_reusable_scratch(&ws, &opts, None).unwrap();
        let sroot = r1.scratch.scratch_root().to_path_buf();
        r1.scratch.mark_ready().unwrap();
        drop(r1);

        // Reuse with new file added + same-size different-content edit + sibling target/.git skipped.
        fs::write(ws_dir.join("src/extra.rs"), "pub fn e() {}\n").unwrap();
        fs::write(
            ws_dir.join("src/lib.rs"),
            "pub fn m() -> i32 { sib_pkg::s() }\n".replace('m', "n"),
        )
        .unwrap();
        let mut r2 = prepare_reusable_scratch(&ws, &opts, None).unwrap();
        assert!(r2.reused);
        r2.scratch.mark_ready().unwrap();
        drop(r2);

        // stage2-slots non-dir with metrics = None
        fs::write(sroot.join("stage2-slots"), "file").unwrap();
        assert!(prepare_reusable_scratch(&ws, &opts, None).is_err());
        fs::remove_file(sroot.join("stage2-slots")).unwrap();

        // 2. lru::ensure_confined_scratch_pool_dir error branches (file at scratch-pool, bad .gitignore).
        let ws_lru = tmp.path().join("ws_lru");
        fs::create_dir_all(ws_lru.join(".turtles/cache")).unwrap();
        fs::write(ws_lru.join(".turtles/cache/scratch-pool"), "not-dir").unwrap();
        let cache_rel = WorkspaceRelPath::try_from(".turtles/cache").unwrap();
        assert!(ensure_confined_scratch_pool_dir(&ws_lru, &cache_rel, None).is_err());
        fs::remove_file(ws_lru.join(".turtles/cache/scratch-pool")).unwrap();
        let _ = fs::remove_file(ws_lru.join(".turtles/cache/.gitignore"));

        fs::create_dir_all(ws_lru.join(".turtles/cache/.gitignore")).unwrap();
        assert!(ensure_confined_scratch_pool_dir(&ws_lru, &cache_rel, Some(&metrics)).is_err());
        assert!(ensure_confined_scratch_pool_dir(&ws_lru, &cache_rel, None).is_err());
        fs::remove_dir(ws_lru.join(".turtles/cache/.gitignore")).unwrap();

        // 3. lru::measure_if_present, remove_if_regular_file, and evict_lru_slots_if_needed edge branches.
        let ev_pool = tmp.path().join("ev_pool");
        fs::create_dir_all(&ev_pool).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&ev_pool, fs::Permissions::from_mode(0o700)).unwrap();
        }
        fs::write(ev_pool.join("turtles-scratch-regfile"), "abc").unwrap();
        let reg_rel = WorkspaceRelPath::try_from("turtles-scratch-regfile").unwrap();
        assert_eq!(measure_if_present(&ev_pool, &reg_rel, 8, None).unwrap(), 3);
        fs::remove_file(ev_pool.join("turtles-scratch-regfile")).unwrap();

        fs::create_dir_all(ev_pool.join("unrelated-dir")).unwrap();
        fs::write(ev_pool.join("notes.txt"), "keep").unwrap();
        fs::write(ev_pool.join("slot-aaaaaaaaaaaaaaaa.state.json"), "{corrupt").unwrap();
        let zero_key = "0".repeat(64);
        fs::write(
            ev_pool.join("slot-bbbbbbbbbbbbbbbb.state.json"),
            format!(
                r#"{{"schema_version":1,"state":"ready","scratch_subdir":"turtles-scratch-gone","workspace_key":"{zero_key}","last_used_epoch_secs":12345}}"#
            ),
        )
        .unwrap();
        let ev_stats = evict_lru_slots_if_needed(&ev_pool, 0, None, 8, Some(&metrics)).unwrap();
        assert!(ev_stats.evicted_slots == 0 || ev_stats.remaining_bytes == 0);
        fs::create_dir_all(ev_pool.join("turtles-scratch-orphan")).unwrap();
        fs::write(
            ev_pool.join("turtles-scratch-orphan/big.bin"),
            vec![b'x'; 256],
        )
        .unwrap();
        let ev_stats2 = evict_lru_slots_if_needed(&ev_pool, 10, None, 8, Some(&metrics)).unwrap();
        assert!(ev_stats2.evicted_slots >= 1);

        remove_if_regular_file(&ev_pool, "nonexistent.tmp", None).unwrap();
        remove_if_regular_file(&ev_pool, "unrelated-dir", None).unwrap();
        assert!(ev_pool.join("unrelated-dir").is_dir());

        // 4. stat_index: compare_and_hash_source differing bytes, can_use_stat_hit mode mismatch,
        //    wrong schema_version, sync_single_file_indexed with stat_sync=None.
        let si_dir = tmp.path().join("si_test");
        fs::create_dir_all(&si_dir).unwrap();
        fs::write(si_dir.join("a.txt"), "hello").unwrap();
        fs::write(si_dir.join("b.txt"), "world").unwrap();
        let mut fa = fs::File::open(si_dir.join("a.txt")).unwrap();
        let mut fb = fs::File::open(si_dir.join("b.txt")).unwrap();
        let (same, _hash) = compare_and_hash_source(&mut fa, &mut fb).unwrap();
        assert!(!same);

        let st_src = ScratchSyncFileStat {
            len: 5,
            mtime_secs: 100,
            mtime_nanos: 0,
            mode: 0o644,
            ino: Some(1),
            ctime_secs: Some(100),
            ctime_nanos: Some(0),
        };
        let mut st_dst = st_src.clone();
        st_dst.mode = 0o777;
        let entry = ScratchSyncEntry {
            src: st_src.clone(),
            dst: st_dst.clone(),
            content_blake3: CacheKey::try_from("b".repeat(64)).unwrap(),
        };
        assert!(!can_use_stat_hit(
            &entry,
            &st_src,
            &st_dst,
            (200, 0),
            (200, 0)
        ));

        let bad_ver_rel = WorkspaceRelPath::try_from("bad-ver.sync-index.json").unwrap();
        let ws_key = CacheKey::try_from("c".repeat(64)).unwrap();
        fs::write(
            si_dir.join("bad-ver.sync-index.json"),
            format!(
                r#"{{"schema_version":999,"workspace_key":"{}","sync_started_secs":1,"sync_started_nanos":0,"entries":{{}}}}"#,
                ws_key.as_str()
            ),
        )
        .unwrap();
        let loaded_bad = StatSyncState::load(&si_dir, &bad_ver_rel, &ws_key, None);
        assert!(!loaded_bad.prev_was_valid);

        let src_dir = si_dir.join("src_root");
        let dst_dir = si_dir.join("dst_root");
        fs::create_dir_all(&src_dir).unwrap();
        fs::create_dir_all(&dst_dir).unwrap();
        fs::write(src_dir.join("f.txt"), "data").unwrap();
        let f_rel = WorkspaceRelPath::try_from("f.txt").unwrap();
        let f_meta = fs::symlink_metadata(src_dir.join("f.txt")).unwrap();
        let opts_scratch = ScratchOptions::default();
        let mut stats_scratch = ScratchStats::default();
        let mut ctx = CopyCtx {
            options: &opts_scratch,
            stats: &mut stats_scratch,
            metrics: None,
        };
        sync_single_file_indexed(
            &src_dir, &dst_dir, &f_rel, &f_rel, &f_meta, false, "ws/", None, &mut ctx,
        )
        .unwrap();
        assert_eq!(fs::read_to_string(dst_dir.join("f.txt")).unwrap(), "data");

        #[cfg(unix)]
        {
            use super::{prune_stale_entries, prune_stale_sibling_dirs, remove_confined_tree};
            use std::collections::BTreeSet;
            use std::os::unix::fs::symlink;
            let outside = tmp.path().join("outside_edges");
            fs::create_dir_all(&outside).unwrap();

            super::relax_readonly_dirs_no_follow(&si_dir.join("missing_dir"), &si_dir, None)
                .unwrap();

            let sym_tree = si_dir.join("sym_tree");
            symlink(&outside, &sym_tree).unwrap();
            assert!(remove_confined_tree(&sym_tree, &si_dir, Some(&metrics)).is_err());
            assert!(remove_confined_tree(&sym_tree, &si_dir, None).is_err());
            fs::remove_file(&sym_tree).unwrap();

            let prune_dir = si_dir.join("prune_dir");
            fs::create_dir_all(&prune_dir).unwrap();
            symlink(&outside, prune_dir.join("bad_sym")).unwrap();
            assert!(
                prune_stale_entries(&prune_dir, &BTreeSet::new(), &BTreeSet::new(), None).is_err()
            );
            assert!(prune_stale_sibling_dirs(&prune_dir, &BTreeSet::new(), None).is_err());
            fs::remove_file(prune_dir.join("bad_sym")).unwrap();

            let ws_sym = tmp.path().join("ws_sym");
            fs::create_dir_all(ws_sym.join(".turtles")).unwrap();
            symlink(&outside, ws_sym.join(".turtles/cache")).unwrap();
            assert!(ensure_confined_scratch_pool_dir(&ws_sym, &cache_rel, Some(&metrics)).is_err());
            assert!(ensure_confined_scratch_pool_dir(&ws_sym, &cache_rel, None).is_err());

            let sym_sub = WorkspaceRelPath::try_from("turtles-scratch-sym").unwrap();
            symlink(&outside, ev_pool.join("turtles-scratch-sym")).unwrap();
            assert!(measure_if_present(&ev_pool, &sym_sub, 8, Some(&metrics)).is_err());
            assert!(measure_if_present(&ev_pool, &sym_sub, 8, None).is_err());
            assert!(
                remove_if_regular_file(&ev_pool, "turtles-scratch-sym", Some(&metrics)).is_err()
            );
            assert!(remove_if_regular_file(&ev_pool, "turtles-scratch-sym", None).is_err());
            assert!(evict_lru_slots_if_needed(&ev_pool, 0, None, 8, None).is_err());
            fs::remove_file(ev_pool.join("turtles-scratch-sym")).unwrap();

            let sym_idx = WorkspaceRelPath::try_from("sym.sync-index.json").unwrap();
            symlink(&outside, si_dir.join("sym.sync-index.json")).unwrap();
            let loaded_sym = StatSyncState::load(&si_dir, &sym_idx, &ws_key, None);
            assert!(!loaded_sym.prev_was_valid);
            fs::remove_file(si_dir.join("sym.sync-index.json")).unwrap();
        }
    }
}
