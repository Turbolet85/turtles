//! Confined `0700`/user-ACL scratch pool materializer and lock-safe no-follow LRU eviction.
//!
//! Creates `<cache_dir>/scratch-pool` strictly inside a workspace-relative confined cache
//! directory (never in home directories), writes `<cache_dir>/.gitignore` with `*`, and
//! bounds total pool disk usage by evicting the oldest unlocked slots without unlinking
//! held `.lock` files during live eviction.

use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, DirBuilder, OpenOptions};
use std::io;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use tracing::{info, warn};
use turtles_model::{
    DEFAULT_SCRATCH_POOL_MAX_BYTES as MODEL_DEFAULT_POOL_MAX_BYTES,
    DEFAULT_SCRATCH_POOL_SUBDIR as MODEL_DEFAULT_POOL_SUBDIR, PathContainmentError,
    WorkspaceRelPath, create_confined_dir_all, ensure_confined_cache_gitignore,
    is_symlink_or_reparse, open_confined_lock_file, scrub_host_path,
};

use super::{
    SCRATCH_PREFIX, SlotLoad, clean_diag, load_slot_state, remove_confined_tree, validate_pool_dir,
};
use crate::ExecError;
use crate::scratch::{
    ScratchMetrics, containment, measure_confined_tree_bytes, scratch_io, scratch_mirror,
};

pub const DEFAULT_SCRATCH_POOL_SUBDIR: &str = MODEL_DEFAULT_POOL_SUBDIR;
pub const DEFAULT_SCRATCH_POOL_MAX_BYTES: u64 = MODEL_DEFAULT_POOL_MAX_BYTES;

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
const O_NOFOLLOW: i32 = 0x20000;
#[cfg(all(target_os = "linux", target_arch = "aarch64"))]
const O_NOFOLLOW: i32 = 0x8000;
#[cfg(all(target_os = "macos", target_arch = "aarch64"))]
const O_NOFOLLOW: i32 = 0x0100;
#[cfg(all(target_os = "macos", target_arch = "x86_64"))]
const O_NOFOLLOW: i32 = 0x0100;
#[cfg(all(
    unix,
    not(any(
        all(target_os = "linux", target_arch = "x86_64"),
        all(target_os = "linux", target_arch = "aarch64"),
        all(target_os = "macos", target_arch = "aarch64"),
        all(target_os = "macos", target_arch = "x86_64"),
    ))
))]
compile_error!("Unsupported Unix target architecture for std-only O_NOFOLLOW");

#[cfg(windows)]
const FILE_FLAG_BACKUP_SEMANTICS: u32 = 0x0200_0000;
#[cfg(windows)]
const FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;
#[cfg(windows)]
const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;

/// Summary of a bounded LRU eviction pass across a reusable scratch pool.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ScratchPoolEvictionStats {
    pub evicted_slots: u64,
    pub evicted_bytes: u64,
    pub skipped_locked_slots: u64,
    pub remaining_bytes: u64,
}

fn verify_pool_dir_handle(dir: &Path, rel_label: &str) -> Result<(), ExecError> {
    let meta = match fs::symlink_metadata(dir) {
        Ok(m) => m,
        Err(err) => return Err(scratch_io(rel_label, &err)),
    };
    if is_symlink_or_reparse(&meta) {
        return Err(scratch_mirror(format!(
            "symlink or reparse point rejected at '{rel_label}'"
        )));
    }
    if !meta.file_type().is_dir() {
        return Err(scratch_mirror(format!(
            "scratch pool path '{rel_label}' is not a directory"
        )));
    }

    #[cfg(unix)]
    {
        use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
        let handle = match OpenOptions::new()
            .read(true)
            .custom_flags(O_NOFOLLOW)
            .open(dir)
        {
            Ok(h) => h,
            Err(err) => {
                return Err(scratch_mirror(format!(
                    "failed to open scratch pool '{rel_label}' with O_NOFOLLOW: {}",
                    err.kind()
                )));
            }
        };
        let handle_meta = match handle.metadata() {
            Ok(m) => m,
            Err(err) => {
                return Err(scratch_mirror(format!(
                    "failed to inspect scratch pool handle '{rel_label}': {}",
                    err.kind()
                )));
            }
        };
        if is_symlink_or_reparse(&handle_meta) || !handle_meta.file_type().is_dir() {
            return Err(scratch_mirror(format!(
                "scratch pool handle '{rel_label}' failed directory check"
            )));
        }
        let mode = handle_meta.permissions().mode() & 0o777;
        if mode != 0o700 {
            return Err(scratch_mirror(format!(
                "scratch pool '{rel_label}' permissions were {mode:#o}, expected 0700"
            )));
        }
    }

    #[cfg(windows)]
    {
        use std::os::windows::fs::{MetadataExt, OpenOptionsExt};
        let handle = OpenOptions::new()
            .read(true)
            .custom_flags(FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT)
            .open(dir)
            .map_err(|err| {
                scratch_mirror(format!(
                    "failed to open scratch pool '{rel_label}' for reparse check: {}",
                    err.kind()
                ))
            })?;
        let handle_meta = handle.metadata().map_err(|err| {
            scratch_mirror(format!(
                "failed to inspect scratch pool handle '{rel_label}': {}",
                err.kind()
            ))
        })?;
        if is_symlink_or_reparse(&handle_meta)
            || (handle_meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) != 0
            || !handle_meta.file_type().is_dir()
        {
            return Err(scratch_mirror(format!(
                "scratch pool handle '{rel_label}' failed reparse check"
            )));
        }
    }

    Ok(())
}

/// Lazily creates and confines `<workspace_root>/<cache_dir>/scratch-pool` with `0700`
/// permissions (Unix) or user-only ACL/reparse verification (Windows) and ensures
/// `<cache_dir>/.gitignore` contains `*`.
pub fn ensure_confined_scratch_pool_dir(
    workspace_root: &Path,
    cache_dir: &WorkspaceRelPath,
    metrics: Option<&ScratchMetrics>,
) -> Result<PathBuf, ExecError> {
    let cache_root = match create_confined_dir_all(workspace_root, cache_dir) {
        Ok(dir) => dir,
        Err(err) => {
            if matches!(
                err,
                PathContainmentError::SymlinkDetected { .. }
                    | PathContainmentError::NotADirectory { .. }
            ) && let Some(m) = metrics
            {
                m.note_confinement_rejected();
            }
            warn!(
                target: "turtles_exec::scratch_reuse::lru",
                reason = %clean_diag(&err.to_string()),
                "cache_dir failed confinement check before scratch pool materialization"
            );
            return Err(containment(err));
        }
    };

    if let Err(err) = ensure_confined_cache_gitignore(workspace_root, cache_dir) {
        if let Some(m) = metrics {
            m.note_confinement_rejected();
        }
        return Err(containment(err));
    }

    let pool_rel_label = format!("{}/{DEFAULT_SCRATCH_POOL_SUBDIR}", cache_dir.as_str());
    let pool_dir = cache_root.join(DEFAULT_SCRATCH_POOL_SUBDIR);

    #[cfg_attr(not(unix), allow(unused_mut))]
    let mut builder = DirBuilder::new();
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        builder.mode(0o700);
    }
    match builder.create(&pool_dir) {
        Ok(()) => {}
        Err(err) if err.kind() == io::ErrorKind::AlreadyExists => {}
        Err(err) => return Err(scratch_io(&pool_rel_label, &err)),
    }

    if let Err(err) = verify_pool_dir_handle(&pool_dir, &pool_rel_label) {
        if let Some(m) = metrics {
            m.note_confinement_rejected();
        }
        warn!(
            target: "turtles_exec::scratch_reuse::lru",
            reason = %clean_diag(&err.to_string()),
            "reusable scratch pool failed handle confinement verification"
        );
        return Err(err);
    }

    Ok(pool_dir)
}

fn meta_mtime_epoch_secs(meta: &fs::Metadata) -> u64 {
    meta.modified()
        .ok()
        .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
        .map_or(0, |d| d.as_secs())
}

pub(crate) fn now_epoch_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

struct CandidateSlot {
    slot_stem: Option<String>,
    sort_key: String,
    scratch_subdir: Option<WorkspaceRelPath>,
    last_used_epoch_secs: u64,
    bytes: u64,
    lock_guard: Option<fs::File>,
}

pub(super) fn measure_if_present(
    pool_dir: &Path,
    subdir: &WorkspaceRelPath,
    max_dir_depth: usize,
    metrics: Option<&ScratchMetrics>,
) -> Result<u64, ExecError> {
    let abs = subdir.to_confined_path(pool_dir);
    match fs::symlink_metadata(&abs) {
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
                measure_confined_tree_bytes(&abs, max_dir_depth)
            } else {
                Ok(meta.len())
            }
        }
        Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(0),
        Err(err) => Err(scratch_io(subdir.as_str(), &err)),
    }
}

/// Scans `pool_dir` without following symlinks and evicts oldest unlocked slots until
/// total pool bytes fit within `max_pool_bytes`. Live locked slots and held `.lock` files
/// are never evicted or unlinked.
pub(crate) fn evict_lru_slots_if_needed(
    pool_dir: &Path,
    max_pool_bytes: u64,
    exclude_slot_stem: Option<&str>,
    max_dir_depth: usize,
    metrics: Option<&ScratchMetrics>,
) -> Result<ScratchPoolEvictionStats, ExecError> {
    validate_pool_dir(pool_dir, metrics)?;

    let mut state_files: BTreeMap<String, fs::Metadata> = BTreeMap::new();
    let mut scratch_dirs: BTreeMap<String, fs::Metadata> = BTreeMap::new();

    let entries = match fs::read_dir(pool_dir) {
        Ok(e) => e,
        Err(err) => return Err(scratch_io(scrub_host_path(pool_dir, pool_dir), &err)),
    };
    for entry in entries {
        let entry = match entry {
            Ok(e) => e,
            Err(err) => return Err(scratch_io(scrub_host_path(pool_dir, pool_dir), &err)),
        };
        let full = entry.path();
        let meta = match fs::symlink_metadata(&full) {
            Ok(m) => m,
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
            scratch_dirs.insert(name, meta);
        } else if meta.file_type().is_file()
            && name.starts_with("slot-")
            && let Some(stem) = name.strip_suffix(".state.json")
        {
            state_files.insert(stem.to_owned(), meta);
        }
    }

    let mut stats = ScratchPoolEvictionStats::default();
    let mut total_bytes: u64 = 0;
    let mut referenced_subdirs: BTreeSet<String> = BTreeSet::new();
    let mut evictable: Vec<CandidateSlot> = Vec::new();

    for (stem, state_meta) in state_files {
        let state_rel =
            WorkspaceRelPath::try_from(format!("{stem}.state.json")).map_err(containment)?;
        let (scratch_subdir, last_used_epoch_secs) =
            match load_slot_state_raw(pool_dir, &state_rel, metrics)? {
                Some((sub, last_used)) => (
                    Some(sub),
                    if last_used > 0 {
                        last_used
                    } else {
                        meta_mtime_epoch_secs(&state_meta)
                    },
                ),
                None => (None, meta_mtime_epoch_secs(&state_meta)),
            };

        if let Some(ref sub) = scratch_subdir {
            referenced_subdirs.insert(sub.as_str().to_owned());
        }

        let bytes = match scratch_subdir {
            Some(ref sub) => measure_if_present(pool_dir, sub, max_dir_depth, metrics)?,
            None => 0,
        };
        total_bytes = total_bytes.saturating_add(bytes);

        if exclude_slot_stem == Some(stem.as_str()) {
            continue;
        }

        let lock_rel = WorkspaceRelPath::try_from(format!("{stem}.lock")).map_err(containment)?;
        let lock_file = match open_confined_lock_file(pool_dir, &lock_rel) {
            Ok(f) => f,
            Err(err) => {
                if let Some(m) = metrics {
                    m.note_confinement_rejected();
                }
                return Err(containment(err));
            }
        };
        match lock_file.try_lock() {
            Ok(()) => {
                evictable.push(CandidateSlot {
                    sort_key: stem.clone(),
                    slot_stem: Some(stem),
                    scratch_subdir,
                    last_used_epoch_secs,
                    bytes,
                    lock_guard: Some(lock_file),
                });
            }
            Err(fs::TryLockError::WouldBlock) => {
                stats.skipped_locked_slots += 1;
            }
            Err(fs::TryLockError::Error(err)) => {
                return Err(scratch_io(lock_rel.as_str(), &err));
            }
        }
    }

    // Also include orphaned `turtles-scratch-*` dirs not referenced by any state file.
    for (dir_name, dir_meta) in scratch_dirs {
        if referenced_subdirs.contains(&dir_name) {
            continue;
        }
        let sub = match WorkspaceRelPath::try_from(dir_name.as_str()) {
            Ok(rel) => rel,
            Err(err) => return Err(containment(err)),
        };
        let bytes = measure_if_present(pool_dir, &sub, max_dir_depth, metrics)?;
        total_bytes = total_bytes.saturating_add(bytes);
        evictable.push(CandidateSlot {
            slot_stem: None,
            sort_key: format!("orphan-{dir_name}"),
            scratch_subdir: Some(sub),
            last_used_epoch_secs: meta_mtime_epoch_secs(&dir_meta),
            bytes,
            lock_guard: None,
        });
    }

    evictable.sort_by(|a, b| {
        (a.last_used_epoch_secs, &a.sort_key).cmp(&(b.last_used_epoch_secs, &b.sort_key))
    });

    for candidate in evictable {
        if total_bytes <= max_pool_bytes {
            if let Some(lock) = candidate.lock_guard {
                let _ = lock.unlock();
            }
            continue;
        }

        if let Some(ref sub) = candidate.scratch_subdir {
            let abs = sub.to_confined_path(pool_dir);
            if let Ok(meta) = fs::symlink_metadata(&abs) {
                if is_symlink_or_reparse(&meta) {
                    if let Some(m) = metrics {
                        m.note_confinement_rejected();
                    }
                    return Err(scratch_mirror(format!(
                        "symlink or reparse point rejected at '{}'",
                        sub.as_str()
                    )));
                }
                remove_confined_tree(&abs, pool_dir, metrics)?;
            }
        }

        if let Some(ref stem) = candidate.slot_stem {
            remove_if_regular_file(pool_dir, &format!("{stem}.state.json"), metrics)?;
            remove_if_regular_file(pool_dir, &format!("{stem}.sync-index.json"), metrics)?;
            // Intentionally NEVER unlink `{stem}.lock` during live eviction to avoid flock-inode split races.
        }

        total_bytes = total_bytes.saturating_sub(candidate.bytes);
        stats.evicted_slots += 1;
        stats.evicted_bytes = stats.evicted_bytes.saturating_add(candidate.bytes);

        if let Some(lock) = candidate.lock_guard {
            let _ = lock.unlock();
        }
    }

    stats.remaining_bytes = total_bytes;

    if stats.evicted_slots > 0 {
        info!(
            target: "turtles_exec::scratch_reuse::lru",
            scratch_evicted_slots = stats.evicted_slots,
            scratch_evicted_bytes = stats.evicted_bytes,
            "evicted oldest unlocked reusable scratch slots to enforce pool cap"
        );
    }
    if stats.remaining_bytes > max_pool_bytes {
        warn!(
            target: "turtles_exec::scratch_reuse::lru",
            scratch_evicted_slots = stats.evicted_slots,
            scratch_evicted_bytes = stats.evicted_bytes,
            reason = "pool_cap_exceeded_by_locked_slots",
            "reusable scratch pool exceeds byte cap because remaining slots are locked"
        );
    }

    Ok(stats)
}

fn load_slot_state_raw(
    pool_dir: &Path,
    state_rel: &WorkspaceRelPath,
    metrics: Option<&ScratchMetrics>,
) -> Result<Option<(WorkspaceRelPath, u64)>, ExecError> {
    let dummy_key = turtles_model::CacheKey::try_from("0".repeat(64)).expect("valid dummy key");
    match load_slot_state(pool_dir, state_rel, &dummy_key, metrics)? {
        SlotLoad::Missing => Ok(None),
        SlotLoad::Ready(st) => Ok(Some((st.scratch_subdir, st.last_used_epoch_secs))),
        SlotLoad::CorruptOrInterrupted {
            stale_subdir: Some(sub),
            ..
        } => Ok(Some((sub, 0))),
        SlotLoad::CorruptOrInterrupted {
            stale_subdir: None, ..
        } => Ok(None),
    }
}

pub(super) fn remove_if_regular_file(
    pool_dir: &Path,
    filename: &str,
    metrics: Option<&ScratchMetrics>,
) -> Result<(), ExecError> {
    let path = pool_dir.join(filename);
    match fs::symlink_metadata(&path) {
        Ok(meta) => {
            if is_symlink_or_reparse(&meta) {
                if let Some(m) = metrics {
                    m.note_confinement_rejected();
                }
                return Err(scratch_mirror(format!(
                    "symlink or reparse point rejected at '{filename}'"
                )));
            }
            if meta.file_type().is_file()
                && let Err(err) = fs::remove_file(&path)
            {
                return Err(scratch_io(filename, &err));
            }
            Ok(())
        }
        Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(err) => Err(scratch_io(filename, &err)),
    }
}

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
mod tests {
    use std::fs;
    use std::path::Path;

    use opentelemetry::metrics::MeterProvider as _;
    use opentelemetry_sdk::metrics::SdkMeterProvider;
    use turtles_model::{CacheKey, WorkspaceRelPath, open_confined_lock_file};

    use super::{
        DEFAULT_SCRATCH_POOL_MAX_BYTES, DEFAULT_SCRATCH_POOL_SUBDIR,
        ensure_confined_scratch_pool_dir, evict_lru_slots_if_needed,
    };
    #[cfg(unix)]
    use crate::ExecError;
    use crate::scratch::ScratchMetrics;
    use crate::scratch_reuse::{
        SCRATCH_SLOT_SCHEMA_VERSION, SlotPhase, SlotState, persist_slot_state,
    };

    fn seed_slot(
        pool: &Path,
        stem: &str,
        subdir_name: &str,
        last_used: u64,
        payload_bytes: usize,
        key_char: char,
    ) -> std::path::PathBuf {
        let dir = pool.join(subdir_name);
        fs::create_dir_all(dir.join("target")).unwrap();
        fs::write(dir.join("target/blob.bin"), vec![b'x'; payload_bytes]).unwrap();
        let state = SlotState {
            schema_version: SCRATCH_SLOT_SCHEMA_VERSION,
            state: SlotPhase::Ready,
            scratch_subdir: WorkspaceRelPath::try_from(subdir_name).unwrap(),
            workspace_key: CacheKey::try_from(key_char.to_string().repeat(64)).unwrap(),
            last_used_epoch_secs: last_used,
            compiled_scope_key: None,
        };
        let state_rel = WorkspaceRelPath::try_from(format!("{stem}.state.json")).unwrap();
        persist_slot_state(pool, &state_rel, &state).unwrap();
        fs::write(
            pool.join(format!("{stem}.sync-index.json")),
            b"{\"schema_version\":1}\n",
        )
        .unwrap();
        let lock_rel = WorkspaceRelPath::try_from(format!("{stem}.lock")).unwrap();
        let _lock = open_confined_lock_file(pool, &lock_rel).unwrap();
        dir
    }

    #[test]
    fn ensure_pool_dir_creates_0700_and_gitignore_and_evicts_oldest_unlocked() {
        assert_eq!(DEFAULT_SCRATCH_POOL_SUBDIR, "scratch-pool");
        assert_eq!(DEFAULT_SCRATCH_POOL_MAX_BYTES, 8 * 1024 * 1024 * 1024);

        let ws = tempfile::tempdir().unwrap();
        let cache_rel = WorkspaceRelPath::try_from(".turtles/cache").unwrap();
        let provider = SdkMeterProvider::builder().build();
        let metrics = ScratchMetrics::new(&provider.meter("turtles-exec"));

        let pool = ensure_confined_scratch_pool_dir(ws.path(), &cache_rel, Some(&metrics)).unwrap();
        assert!(pool.is_dir());
        assert_eq!(
            fs::read_to_string(ws.path().join(".turtles/cache/.gitignore")).unwrap(),
            "*\n"
        );
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(
                fs::symlink_metadata(&pool).unwrap().permissions().mode() & 0o777,
                0o700
            );
        }

        // Calling again is idempotent.
        let pool2 =
            ensure_confined_scratch_pool_dir(ws.path(), &cache_rel, Some(&metrics)).unwrap();
        assert_eq!(pool, pool2);

        // Seed 3 slots (each 1000 bytes): oldest (10), middle (20), newest (30).
        let d_old = seed_slot(
            &pool,
            "slot-1111111111111111",
            "turtles-scratch-old",
            10,
            1000,
            '1',
        );
        let d_mid = seed_slot(
            &pool,
            "slot-2222222222222222",
            "turtles-scratch-mid",
            20,
            1000,
            '2',
        );
        let d_new = seed_slot(
            &pool,
            "slot-3333333333333333",
            "turtles-scratch-new",
            30,
            1000,
            '3',
        );
        // Also seed an orphan dir (500 bytes).
        let d_orphan = pool.join("turtles-scratch-orphan");
        fs::create_dir_all(&d_orphan).unwrap();
        fs::write(d_orphan.join("junk.bin"), vec![b'y'; 500]).unwrap();

        // Cap at 1500 bytes while keeping newest excluded -> old & mid evicted, lock files preserved!
        let stats = evict_lru_slots_if_needed(
            &pool,
            1500,
            Some("slot-3333333333333333"),
            128,
            Some(&metrics),
        )
        .unwrap();
        assert!(stats.evicted_slots >= 2);
        assert!(stats.remaining_bytes <= 1500);
        assert!(!d_old.exists());
        assert!(!d_mid.exists());
        assert!(d_new.exists());
        assert!(
            pool.join("slot-1111111111111111.lock").exists(),
            "live LRU eviction must never unlink .lock files"
        );
        assert!(!pool.join("slot-1111111111111111.state.json").exists());
        assert!(!pool.join("slot-1111111111111111.sync-index.json").exists());
    }

    #[test]
    fn eviction_preserves_locked_slots_handles_readonly_assets_and_stops_when_all_locked() {
        let ws = tempfile::tempdir().unwrap();
        let cache_rel = WorkspaceRelPath::try_from(".turtles/cache").unwrap();
        let pool = ensure_confined_scratch_pool_dir(ws.path(), &cache_rel, None).unwrap();

        let d_locked = seed_slot(
            &pool,
            "slot-aaaaaaaaaaaaaaaa",
            "turtles-scratch-locked",
            1,
            2000,
            'a',
        );
        let d_ro = seed_slot(
            &pool,
            "slot-bbbbbbbbbbbbbbbb",
            "turtles-scratch-ro",
            2,
            2000,
            'b',
        );
        let ro_dir = d_ro.join("enclosing");
        fs::create_dir_all(&ro_dir).unwrap();
        let ro_file = ro_dir.join("pin.toml");
        fs::write(&ro_file, b"pin").unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&ro_file, fs::Permissions::from_mode(0o400)).unwrap();
            fs::set_permissions(&ro_dir, fs::Permissions::from_mode(0o500)).unwrap();
        }

        // Hold lock on `d_locked`.
        let lock_rel = WorkspaceRelPath::try_from("slot-aaaaaaaaaaaaaaaa.lock").unwrap();
        let held_lock = open_confined_lock_file(&pool, &lock_rel).unwrap();
        held_lock.try_lock().unwrap();

        // Cap at 100 bytes: ro slot is evicted safely (clearing 0400/0500), locked slot preserved.
        let stats = evict_lru_slots_if_needed(&pool, 100, None, 128, None).unwrap();
        assert_eq!(stats.skipped_locked_slots, 1);
        assert_eq!(stats.evicted_slots, 1);
        assert!(d_locked.exists());
        assert!(!d_ro.exists());
        assert!(stats.remaining_bytes > 100);
        assert!(pool.join("slot-aaaaaaaaaaaaaaaa.lock").exists());
        assert!(pool.join("slot-bbbbbbbbbbbbbbbb.lock").exists());

        held_lock.unlock().unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn pool_materializer_and_eviction_reject_loose_modes_and_symlinks() {
        use std::os::unix::fs::{PermissionsExt, symlink};

        let ws = tempfile::tempdir().unwrap();
        let outside = tempfile::tempdir().unwrap();
        let provider = SdkMeterProvider::builder().build();
        let metrics = ScratchMetrics::new(&provider.meter("turtles-exec"));

        // 1. Pre-existing loose 0755 scratch-pool rejected fail-closed.
        let loose_cache = WorkspaceRelPath::try_from(".turtles/loose-cache").unwrap();
        let loose_pool = ws.path().join(".turtles/loose-cache/scratch-pool");
        fs::create_dir_all(&loose_pool).unwrap();
        fs::set_permissions(&loose_pool, fs::Permissions::from_mode(0o755)).unwrap();
        assert!(matches!(
            ensure_confined_scratch_pool_dir(ws.path(), &loose_cache, Some(&metrics)),
            Err(ExecError::ScratchMirror { .. })
        ));

        // 2. Pre-existing symlink scratch-pool rejected fail-closed.
        let sym_cache = WorkspaceRelPath::try_from(".turtles/sym-cache").unwrap();
        fs::create_dir_all(ws.path().join(".turtles/sym-cache")).unwrap();
        symlink(
            outside.path(),
            ws.path().join(".turtles/sym-cache/scratch-pool"),
        )
        .unwrap();
        assert!(matches!(
            ensure_confined_scratch_pool_dir(ws.path(), &sym_cache, Some(&metrics)),
            Err(ExecError::ScratchMirror { .. })
        ));

        // 3. Symlink inside pool rejected fail-closed during eviction.
        let ok_cache = WorkspaceRelPath::try_from(".turtles/ok-cache").unwrap();
        let ok_pool =
            ensure_confined_scratch_pool_dir(ws.path(), &ok_cache, Some(&metrics)).unwrap();
        symlink(outside.path(), ok_pool.join("evil-link")).unwrap();
        assert!(matches!(
            evict_lru_slots_if_needed(&ok_pool, 100, None, 128, Some(&metrics)),
            Err(ExecError::ScratchMirror { .. })
        ));
    }
}
