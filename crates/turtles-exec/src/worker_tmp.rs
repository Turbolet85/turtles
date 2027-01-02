//! Confined owner-only per-worker temporary directories for concurrent test execution.
//!
//! On Unix, provisions a confined `0700` `O_NOFOLLOW`-verified short pool root
//! `tw-XXXXXX/w<1..=N>` preferring slots within [`PREFERRED_UNIX_WORKER_SLOT_PATH_BYTES`]
//! (`32` B) and capped at [`MAX_UNIX_WORKER_SLOT_PATH_BYTES`] (`48` B) for `AF_UNIX`
//! `SUN_LEN` headroom, falling back to `<scratch_root>/worker-tmp/worker-<1..=N>` when no
//! short base is usable. On Windows, creates `<scratch_root>/worker-tmp/worker-<1..=N>`
//! under inherited user-private ACLs and `FILE_FLAG_OPEN_REPARSE_POINT` verification.
//! Purges slot contents immediately after each reaped child process and tears down the
//! active pool root deterministically on [`WorkerTempPool::drop`].

#[cfg(unix)]
mod unix_short;

use std::ffi::OsStr;
use std::fs::{self, DirBuilder, OpenOptions};
use std::io;
use std::path::{Path, PathBuf};

use tracing::warn;
use turtles_model::{is_symlink_or_reparse, validate_confined_dir_root};

use crate::scratch::{
    DEFAULT_MAX_DIR_DEPTH, scratch_io, scratch_mirror, verify_scratch_root_permissions,
};
use crate::{ExecError, os_type_label};

/// Scratch-relative directory hosting confined per-worker temporary slots.
pub const WORKER_TMP_DIR_REL: &str = "worker-tmp";

/// Preferred byte length ceiling for a short confined Unix worker temp slot path
/// (`<base>/tw-XXXXXX/w<N>`). When ambient temp exceeds this threshold, a verified
/// non-symlink writable platform short root (`/tmp` or `/private/tmp`) is preferred if
/// strictly shorter, while [`MAX_UNIX_WORKER_SLOT_PATH_BYTES`] remains the hard cap.
pub const PREFERRED_UNIX_WORKER_SLOT_PATH_BYTES: usize = 32;

/// Maximum permitted byte length of a short confined Unix worker temp slot path
/// (`<base>/tw-XXXXXX/w<N>`), reserving ample `AF_UNIX` `SUN_LEN` socket headroom.
pub const MAX_UNIX_WORKER_SLOT_PATH_BYTES: usize = 48;

/// Prefix for short confined Unix worker temp pool roots (`tw-XXXXXX`).
pub const WORKER_TMP_SHORT_PREFIX: &str = "tw-";

/// POSIX temporary directory environment variable.
pub const TMPDIR_ENV: &str = "TMPDIR";

/// Windows/cross-OS temporary directory environment variable (`TEMP`).
pub const TEMP_ENV: &str = "TEMP";

/// Windows/cross-OS temporary directory environment variable (`TMP`).
pub const TMP_ENV: &str = "TMP";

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
#[cfg(windows)]
const FILE_WRITE_ATTRIBUTES: u32 = 0x0100;

fn warn_confinement_rejected(rel_label: &str, reason: &'static str) {
    warn!(
        target: "turtles_exec::worker_tmp",
        worker_tmp_confined = false,
        "os.type" = os_type_label(),
        reason,
        path = rel_label,
        "worker temporary directory failed confinement check"
    );
}

pub(crate) fn verify_confined_dir(dir: &Path, rel_label: &str) -> Result<(), ExecError> {
    let meta = match fs::symlink_metadata(dir) {
        Ok(meta) => meta,
        Err(err) => {
            warn_confinement_rejected(rel_label, "missing_or_inaccessible");
            return Err(scratch_mirror(format!(
                "confined temp directory '{rel_label}' is missing or inaccessible: {}",
                err.kind()
            )));
        }
    };
    if is_symlink_or_reparse(&meta) {
        warn_confinement_rejected(rel_label, "symlink_or_reparse");
        return Err(scratch_mirror(format!(
            "symlink or reparse point rejected at '{rel_label}'"
        )));
    }
    if !meta.file_type().is_dir() {
        warn_confinement_rejected(rel_label, "not_a_directory");
        return Err(scratch_mirror(format!(
            "confined temp path '{rel_label}' is not a directory"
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
            Ok(handle) => handle,
            Err(err) => {
                warn_confinement_rejected(rel_label, "open_nofollow_failed");
                return Err(scratch_mirror(format!(
                    "failed to open confined temp directory '{rel_label}' with O_NOFOLLOW: {}",
                    err.kind()
                )));
            }
        };
        let handle_meta = match handle.metadata() {
            Ok(meta) => meta,
            Err(err) => {
                warn_confinement_rejected(rel_label, "handle_metadata_failed");
                return Err(scratch_mirror(format!(
                    "failed to inspect confined temp directory '{rel_label}': {}",
                    err.kind()
                )));
            }
        };
        if is_symlink_or_reparse(&handle_meta) || !handle_meta.file_type().is_dir() {
            warn_confinement_rejected(rel_label, "handle_not_confined_dir");
            return Err(scratch_mirror(format!(
                "confined temp directory handle '{rel_label}' failed directory check"
            )));
        }
        let mode = handle_meta.permissions().mode() & 0o777;
        if mode != 0o700 {
            warn_confinement_rejected(rel_label, "invalid_permissions");
            return Err(scratch_mirror(format!(
                "confined temp directory '{rel_label}' permissions were {mode:#o}, expected 0700"
            )));
        }
    }

    #[cfg(windows)]
    {
        use std::os::windows::fs::{MetadataExt, OpenOptionsExt};
        let handle = match OpenOptions::new()
            .read(true)
            .custom_flags(FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT)
            .open(dir)
        {
            Ok(handle) => handle,
            Err(err) => {
                warn_confinement_rejected(rel_label, "open_reparse_check_failed");
                return Err(scratch_mirror(format!(
                    "failed to open confined temp directory '{rel_label}' for reparse check: {}",
                    err.kind()
                )));
            }
        };
        let handle_meta = match handle.metadata() {
            Ok(meta) => meta,
            Err(err) => {
                warn_confinement_rejected(rel_label, "handle_metadata_failed");
                return Err(scratch_mirror(format!(
                    "failed to inspect confined temp directory '{rel_label}': {}",
                    err.kind()
                )));
            }
        };
        if is_symlink_or_reparse(&handle_meta)
            || (handle_meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) != 0
            || !handle_meta.file_type().is_dir()
        {
            warn_confinement_rejected(rel_label, "handle_reparse_or_not_dir");
            return Err(scratch_mirror(format!(
                "confined temp directory handle '{rel_label}' failed reparse check"
            )));
        }
    }

    Ok(())
}

pub(crate) fn create_confined_dir_0700(dir: &Path, rel_label: &str) -> Result<(), ExecError> {
    #[cfg_attr(not(unix), allow(unused_mut))]
    let mut builder = DirBuilder::new();
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        builder.mode(0o700);
    }
    match builder.create(dir) {
        Ok(()) => {}
        Err(err) if err.kind() == io::ErrorKind::AlreadyExists => {}
        Err(err) => return Err(scratch_io(rel_label, &err)),
    }
    verify_confined_dir(dir, rel_label)
}

#[cfg(unix)]
fn relax_single_dir_handle_unix(dir: &Path) -> bool {
    use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
    let Ok(meta) = fs::symlink_metadata(dir) else {
        return false;
    };
    if is_symlink_or_reparse(&meta) || !meta.file_type().is_dir() {
        return false;
    }
    let Ok(handle) = OpenOptions::new()
        .read(true)
        .custom_flags(O_NOFOLLOW)
        .open(dir)
    else {
        return false;
    };
    let Ok(handle_meta) = handle.metadata() else {
        return false;
    };
    if is_symlink_or_reparse(&handle_meta) || !handle_meta.file_type().is_dir() {
        return false;
    }
    let mode = handle_meta.permissions().mode() & 0o777;
    if mode & 0o700 == 0o700 {
        return true;
    }
    handle
        .set_permissions(fs::Permissions::from_mode(mode | 0o700))
        .is_ok()
}

#[cfg(windows)]
fn clear_readonly_handle_windows(path: &Path, is_dir: bool) -> bool {
    use std::os::windows::fs::{MetadataExt, OpenOptionsExt};
    let Ok(meta) = fs::symlink_metadata(path) else {
        return false;
    };
    if is_symlink_or_reparse(&meta) {
        return false;
    }
    if is_dir && !meta.file_type().is_dir() {
        return false;
    }
    if !is_dir && !meta.file_type().is_file() {
        return false;
    }
    let flags = if is_dir {
        FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT
    } else {
        FILE_FLAG_OPEN_REPARSE_POINT
    };
    let Ok(handle) = OpenOptions::new()
        .access_mode(FILE_WRITE_ATTRIBUTES)
        .custom_flags(flags)
        .open(path)
    else {
        return false;
    };
    let Ok(handle_meta) = handle.metadata() else {
        return false;
    };
    if is_symlink_or_reparse(&handle_meta)
        || (handle_meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) != 0
    {
        return false;
    }
    let mut perms = handle_meta.permissions();
    if !perms.readonly() {
        return true;
    }
    // Windows-only: clear DOS FILE_ATTRIBUTE_READONLY on a confined reparse-verified handle
    // so scratch worker-tmp teardown can delete read-only entries without altering Unix modes.
    #[allow(clippy::permissions_set_readonly_false)]
    perms.set_readonly(false);
    handle.set_permissions(perms).is_ok()
}

/// Bounded iterative no-follow relaxation used strictly as a `PermissionDenied`
/// fallback before retrying `std::fs::remove_dir_all`.
///
/// On Unix, relaxes directories only (`mode | 0o700`) and NEVER calls
/// `set_permissions` on regular files so a test-created hard link to an
/// external file can never have its inode permissions altered.
fn relax_readonly_tree_nofollow(root: &Path, max_depth: usize) {
    let mut stack: Vec<(PathBuf, usize)> = vec![(root.to_path_buf(), 0)];
    while let Some((dir, depth)) = stack.pop() {
        let Ok(meta) = fs::symlink_metadata(&dir) else {
            continue;
        };
        if is_symlink_or_reparse(&meta) || !meta.file_type().is_dir() {
            continue;
        }
        #[cfg(unix)]
        let _ = relax_single_dir_handle_unix(&dir);
        #[cfg(windows)]
        let _ = clear_readonly_handle_windows(&dir, true);

        if depth >= max_depth {
            continue;
        }
        let Ok(entries) = fs::read_dir(&dir) else {
            continue;
        };
        for entry in entries.flatten() {
            let child = entry.path();
            let Ok(child_meta) = fs::symlink_metadata(&child) else {
                continue;
            };
            if is_symlink_or_reparse(&child_meta) {
                continue;
            }
            if child_meta.file_type().is_dir() {
                stack.push((child, depth + 1));
            } else {
                #[cfg(windows)]
                if child_meta.file_type().is_file() {
                    let _ = clear_readonly_handle_windows(&child, false);
                }
            }
        }
    }
}

fn remove_non_dir_or_link(path: &Path) -> io::Result<()> {
    match fs::remove_file(path) {
        Ok(()) => Ok(()),
        #[cfg(windows)]
        Err(err) if err.kind() == io::ErrorKind::PermissionDenied => {
            if fs::remove_dir(path).is_ok() {
                return Ok(());
            }
            let _ = clear_readonly_handle_windows(path, false);
            fs::remove_file(path)
        }
        Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(err) => Err(err),
    }
}

pub(crate) fn remove_confined_dir_tree(dir: &Path, rel_label: &str) -> Result<(), ExecError> {
    let meta = match fs::symlink_metadata(dir) {
        Ok(meta) => meta,
        Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(err) => return Err(scratch_io(rel_label, &err)),
    };
    if is_symlink_or_reparse(&meta) {
        warn_confinement_rejected(rel_label, "cleanup_target_symlink");
        return Err(scratch_mirror(format!(
            "symlink or reparse point rejected during cleanup at '{rel_label}'"
        )));
    }
    if !meta.file_type().is_dir() {
        warn_confinement_rejected(rel_label, "cleanup_target_not_dir");
        return Err(scratch_mirror(format!(
            "cleanup target '{rel_label}' is not a directory"
        )));
    }

    match fs::remove_dir_all(dir) {
        Ok(()) => Ok(()),
        Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(err) if err.kind() == io::ErrorKind::PermissionDenied => {
            relax_readonly_tree_nofollow(dir, DEFAULT_MAX_DIR_DEPTH);
            match fs::remove_dir_all(dir) {
                Ok(()) => Ok(()),
                Err(retry_err) if retry_err.kind() == io::ErrorKind::NotFound => Ok(()),
                Err(retry_err) => Err(scratch_io(rel_label, &retry_err)),
            }
        }
        Err(err) => Err(scratch_io(rel_label, &err)),
    }
}

/// Exclusive confined temporary directory slot assigned to one concurrent worker (`1..=N`).
#[derive(Debug)]
pub struct WorkerTempSlot {
    scratch_root: PathBuf,
    worker_tmp_root: PathBuf,
    worker_id: u64,
    rel_label: String,
    path: PathBuf,
}

impl WorkerTempSlot {
    /// Returns the host path of this worker's confined temporary directory.
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Returns the 1-based worker identifier owning this slot.
    pub const fn worker_id(&self) -> u64 {
        self.worker_id
    }

    /// Re-verifies no-follow confinement and permissions on `<scratch_root>`,
    /// `<scratch_root>/worker-tmp`, and this slot immediately prior to child spawn.
    pub fn verify_confined(&self) -> Result<(), ExecError> {
        verify_confined_dir(&self.scratch_root, ".")?;
        verify_confined_dir(&self.worker_tmp_root, WORKER_TMP_DIR_REL)?;
        verify_confined_dir(&self.path, &self.rel_label)
    }

    /// Purges all files, subdirectories, and test-created symlinks inside this slot
    /// immediately after a reaped child process finishes, preserving the slot directory
    /// itself and never traversing external symlink/reparse targets.
    pub fn clean_contents(&self) {
        let Ok(meta) = fs::symlink_metadata(&self.path) else {
            return;
        };
        if is_symlink_or_reparse(&meta) || !meta.file_type().is_dir() {
            warn_confinement_rejected(&self.rel_label, "clean_contents_not_confined_dir");
            return;
        }

        let entries = match fs::read_dir(&self.path) {
            Ok(entries) => entries,
            Err(err) if err.kind() == io::ErrorKind::PermissionDenied => {
                #[cfg(unix)]
                let _ = relax_single_dir_handle_unix(&self.path);
                #[cfg(windows)]
                let _ = clear_readonly_handle_windows(&self.path, true);
                match fs::read_dir(&self.path) {
                    Ok(entries) => entries,
                    Err(_) => return,
                }
            }
            Err(_) => return,
        };

        for entry in entries.flatten() {
            let entry_path = entry.path();
            let Ok(entry_meta) = fs::symlink_metadata(&entry_path) else {
                continue;
            };
            if is_symlink_or_reparse(&entry_meta) || !entry_meta.file_type().is_dir() {
                if let Err(err) = remove_non_dir_or_link(&entry_path)
                    && err.kind() == io::ErrorKind::PermissionDenied
                {
                    #[cfg(unix)]
                    let _ = relax_single_dir_handle_unix(&self.path);
                    let _ = remove_non_dir_or_link(&entry_path);
                }
            } else {
                let _ = remove_confined_dir_tree(&entry_path, &self.rel_label);
            }
        }
    }
}

/// RAII pool of confined per-worker temporary directories.
///
/// On Unix, owns a short `0700` `tw-XXXXXX` pool root (preferring `<= 32` B slots within
/// the `48` B [`MAX_UNIX_WORKER_SLOT_PATH_BYTES`] ceiling) or falls back to
/// `<scratch_root>/worker-tmp`; on Windows, owns `<scratch_root>/worker-tmp`.
/// Dropping the pool removes the active pool root and all worker slots without following
/// symlinks or reparse points, leaving zero residual directories.
#[derive(Debug)]
pub struct WorkerTempPool {
    worker_tmp_root: PathBuf,
    #[cfg(unix)]
    owned_short_root: Option<tempfile::TempDir>,
    slots: Vec<WorkerTempSlot>,
}

impl WorkerTempPool {
    /// Validates `<scratch_root>` and `<scratch_root>/worker-tmp` confinement, provisions
    /// confined owner-only per-worker slots (`tw-XXXXXX/w1..=wN` on Unix, preferring
    /// [`PREFERRED_UNIX_WORKER_SLOT_PATH_BYTES`] within [`MAX_UNIX_WORKER_SLOT_PATH_BYTES`],
    /// otherwise `worker-tmp/worker-1..=N`), and verifies every directory via no-follow open
    /// handles.
    pub fn create(worker_tmp_root: &Path, worker_count: usize) -> Result<Self, ExecError> {
        if worker_tmp_root.file_name() != Some(OsStr::new(WORKER_TMP_DIR_REL)) {
            warn_confinement_rejected(WORKER_TMP_DIR_REL, "invalid_worker_tmp_root_name");
            return Err(scratch_mirror(
                "worker temp root must be named 'worker-tmp'",
            ));
        }
        let Some(scratch_root) = worker_tmp_root
            .parent()
            .filter(|parent| !parent.as_os_str().is_empty())
        else {
            warn_confinement_rejected(WORKER_TMP_DIR_REL, "missing_scratch_root_parent");
            return Err(scratch_mirror(
                "worker temp root must reside inside a confined scratch root",
            ));
        };

        if let Err(err) = validate_confined_dir_root(scratch_root) {
            warn_confinement_rejected(".", "scratch_root_confinement_failed");
            return Err(scratch_mirror(err.to_string()));
        }
        if let Err(err) = verify_scratch_root_permissions(scratch_root) {
            warn_confinement_rejected(".", "scratch_root_permissions_invalid");
            return Err(err);
        }
        verify_confined_dir(scratch_root, ".")?;

        // Fail closed if `<scratch_root>/worker-tmp` already exists as a symlink/reparse point
        // or non-directory (or tampered mode on Unix) even when Unix short-root is selected.
        match fs::symlink_metadata(worker_tmp_root) {
            Ok(_) => verify_confined_dir(worker_tmp_root, WORKER_TMP_DIR_REL)?,
            Err(err) if err.kind() == io::ErrorKind::NotFound => {}
            Err(err) => return Err(scratch_io(WORKER_TMP_DIR_REL, &err)),
        }

        #[cfg(unix)]
        if let Some(short) = unix_short::try_create_short_pool(scratch_root, worker_count)? {
            return Ok(Self {
                worker_tmp_root: short.pool_root,
                owned_short_root: Some(short.owned_dir),
                slots: short.slots,
            });
        }

        Self::create_in_scratch(scratch_root, worker_tmp_root, worker_count)
    }

    fn create_in_scratch(
        scratch_root: &Path,
        worker_tmp_root: &Path,
        worker_count: usize,
    ) -> Result<Self, ExecError> {
        create_confined_dir_0700(worker_tmp_root, WORKER_TMP_DIR_REL)?;

        let mut slots = Vec::with_capacity(worker_count);
        for idx in 0..worker_count {
            let worker_id = (idx as u64) + 1;
            let slot_name = format!("worker-{worker_id}");
            let rel_label = format!("{WORKER_TMP_DIR_REL}/{slot_name}");
            let slot_path = worker_tmp_root.join(&slot_name);
            if let Err(err) = create_confined_dir_0700(&slot_path, &rel_label) {
                let _ = remove_confined_dir_tree(worker_tmp_root, WORKER_TMP_DIR_REL);
                return Err(err);
            }
            slots.push(WorkerTempSlot {
                scratch_root: scratch_root.to_path_buf(),
                worker_tmp_root: worker_tmp_root.to_path_buf(),
                worker_id,
                rel_label,
                path: slot_path,
            });
        }

        Ok(Self {
            worker_tmp_root: worker_tmp_root.to_path_buf(),
            #[cfg(unix)]
            owned_short_root: None,
            slots,
        })
    }

    /// Returns the exclusive slot for 1-based `worker_id` (`1..=worker_count`).
    pub fn slot(&self, worker_id: u64) -> Option<&WorkerTempSlot> {
        let idx = usize::try_from(worker_id.checked_sub(1)?).ok()?;
        self.slots.get(idx)
    }

    /// Returns the active confined worker-temp pool root path.
    pub fn worker_tmp_root(&self) -> &Path {
        &self.worker_tmp_root
    }
}

impl Drop for WorkerTempPool {
    fn drop(&mut self) {
        let removed = remove_confined_dir_tree(&self.worker_tmp_root, WORKER_TMP_DIR_REL);
        #[cfg(unix)]
        if removed.is_err()
            && let Some(short_root) = self.owned_short_root.take()
        {
            let _ = short_root.keep();
        }
        #[cfg(not(unix))]
        let _ = removed;
    }
}

/// Removes any stale `<scratch_root>/worker-tmp` directory left behind by a prior
/// hard-killed run before reusing a scratch slot, failing closed with
/// [`ExecError::ScratchMirror`] if `worker-tmp` is a symlink/reparse point or non-directory.
pub(crate) fn purge_stale_worker_tmp(worker_tmp_root: &Path) -> Result<(), ExecError> {
    let meta = match fs::symlink_metadata(worker_tmp_root) {
        Ok(meta) => meta,
        Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(err) => return Err(scratch_io(WORKER_TMP_DIR_REL, &err)),
    };
    if is_symlink_or_reparse(&meta) {
        warn_confinement_rejected(WORKER_TMP_DIR_REL, "stale_worker_tmp_symlink");
        return Err(scratch_mirror(
            "symlink or reparse point rejected at 'worker-tmp'",
        ));
    }
    if !meta.file_type().is_dir() {
        warn_confinement_rejected(WORKER_TMP_DIR_REL, "stale_worker_tmp_not_dir");
        return Err(scratch_mirror(
            "stale 'worker-tmp' entry is not a directory",
        ));
    }
    remove_confined_dir_tree(worker_tmp_root, WORKER_TMP_DIR_REL)
}

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
mod tests {
    use std::fs;
    use std::path::Path;

    #[cfg(unix)]
    use super::{MAX_UNIX_WORKER_SLOT_PATH_BYTES, WORKER_TMP_SHORT_PREFIX};
    use super::{WORKER_TMP_DIR_REL, WorkerTempPool, purge_stale_worker_tmp};
    use crate::ExecError;

    fn make_confined_scratch_root() -> tempfile::TempDir {
        let mut builder = tempfile::Builder::new();
        builder.prefix("turtles-scratch-test-");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            builder.permissions(fs::Permissions::from_mode(0o700));
        }
        builder.tempdir().unwrap()
    }

    #[test]
    fn create_0700_slots_index_1_to_n_and_drop_leaves_zero_residuals() {
        let scratch = make_confined_scratch_root();
        let worker_tmp_root = scratch.path().join(WORKER_TMP_DIR_REL);
        let active_pool_root;

        {
            let pool = WorkerTempPool::create(&worker_tmp_root, 3).unwrap();
            active_pool_root = pool.worker_tmp_root().to_path_buf();
            assert!(pool.slot(0).is_none());
            assert!(pool.slot(4).is_none());

            #[cfg(not(unix))]
            assert_eq!(active_pool_root, worker_tmp_root);
            #[cfg(unix)]
            {
                let is_short = active_pool_root
                    .file_name()
                    .and_then(|n| n.to_str())
                    .is_some_and(|n| n.starts_with(WORKER_TMP_SHORT_PREFIX));
                assert!(
                    is_short || active_pool_root == worker_tmp_root,
                    "unexpected Unix active pool root: {}",
                    active_pool_root.display()
                );
            }

            for worker_id in 1..=3u64 {
                let slot = pool.slot(worker_id).expect("expected worker slot");
                assert_eq!(slot.worker_id(), worker_id);
                #[cfg(not(unix))]
                assert_eq!(
                    slot.path(),
                    worker_tmp_root.join(format!("worker-{worker_id}"))
                );
                #[cfg(unix)]
                {
                    use std::os::unix::ffi::OsStrExt;
                    use std::os::unix::fs::PermissionsExt;
                    if active_pool_root != worker_tmp_root {
                        assert_eq!(slot.path(), active_pool_root.join(format!("w{worker_id}")));
                        assert!(
                            slot.path().as_os_str().as_bytes().len()
                                <= MAX_UNIX_WORKER_SLOT_PATH_BYTES
                        );
                    } else {
                        assert_eq!(
                            slot.path(),
                            worker_tmp_root.join(format!("worker-{worker_id}"))
                        );
                    }
                    let mode = fs::symlink_metadata(slot.path())
                        .unwrap()
                        .permissions()
                        .mode()
                        & 0o777;
                    assert_eq!(mode, 0o700);
                }
                assert!(slot.path().is_dir());
                slot.verify_confined().unwrap();
            }

            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let root_mode = fs::symlink_metadata(&active_pool_root)
                    .unwrap()
                    .permissions()
                    .mode()
                    & 0o777;
                assert_eq!(root_mode, 0o700);
            }
        }

        assert!(
            !active_pool_root.exists(),
            "WorkerTempPool::drop must remove active pool root with zero residuals"
        );
        assert!(
            !worker_tmp_root.exists(),
            "WorkerTempPool::drop must leave zero scratch worker-tmp residuals"
        );
    }

    #[test]
    fn clean_contents_removes_nested_readonly_and_symlinks_without_touching_external_targets() {
        let scratch = make_confined_scratch_root();
        let external = tempfile::tempdir().unwrap();
        let sentinel_file = external.path().join("sentinel.txt");
        let sentinel_dir = external.path().join("sentinel_dir");
        let sentinel_inner = sentinel_dir.join("keep.txt");
        fs::write(&sentinel_file, "intact-file").unwrap();
        fs::create_dir_all(&sentinel_dir).unwrap();
        fs::write(&sentinel_inner, "intact-dir-file").unwrap();

        let worker_tmp_root = scratch.path().join(WORKER_TMP_DIR_REL);
        let pool = WorkerTempPool::create(&worker_tmp_root, 1).unwrap();
        let slot = pool.slot(1).unwrap();

        // Populate regular file, nested read-only directory + read-only file, and symlinks.
        fs::write(slot.path().join("collision.tmp"), "payload").unwrap();
        let nested_ro_dir = slot.path().join("ro_dir");
        let nested_ro_file = nested_ro_dir.join("ro_file.txt");
        fs::create_dir_all(&nested_ro_dir).unwrap();
        fs::write(&nested_ro_file, "readonly").unwrap();

        #[cfg(unix)]
        {
            use std::os::unix::fs::{PermissionsExt, symlink};
            symlink(&sentinel_file, slot.path().join("ext_file_link")).unwrap();
            symlink(&sentinel_dir, slot.path().join("ext_dir_link")).unwrap();
            // Create a hard link to an external 0o444 file inside the slot to confirm Unix
            // cleanup never mutates regular-file inode permissions. Host it under the active
            // pool root's parent so `hard_link` stays same-filesystem even when ambient TMPDIR
            // and `/tmp` live on separate mounts.
            let hardlink_parent = pool
                .worker_tmp_root()
                .parent()
                .expect("worker_tmp_root parent");
            let hardlink_dir = tempfile::tempdir_in(hardlink_parent).unwrap();
            let hardlink_ext = hardlink_dir.path().join("ext_hardlink_source.txt");
            fs::write(&hardlink_ext, "hardlinked").unwrap();
            fs::set_permissions(&hardlink_ext, fs::Permissions::from_mode(0o444)).unwrap();
            fs::hard_link(&hardlink_ext, nested_ro_dir.join("hardlinked.txt")).unwrap();

            fs::set_permissions(&nested_ro_file, fs::Permissions::from_mode(0o444)).unwrap();
            fs::set_permissions(&nested_ro_dir, fs::Permissions::from_mode(0o500)).unwrap();

            slot.clean_contents();

            let ext_mode = fs::symlink_metadata(&hardlink_ext)
                .unwrap()
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(
                ext_mode, 0o444,
                "Unix cleanup must relax directories only and never alter regular-file inode permissions"
            );
        }

        #[cfg(not(unix))]
        {
            let mut perms = fs::metadata(&nested_ro_file).unwrap().permissions();
            perms.set_readonly(true);
            fs::set_permissions(&nested_ro_file, perms).unwrap();
            slot.clean_contents();
        }

        assert!(slot.path().is_dir());
        assert_eq!(
            fs::read_dir(slot.path()).unwrap().count(),
            0,
            "slot directory must be completely empty after clean_contents"
        );
        assert_eq!(fs::read_to_string(&sentinel_file).unwrap(), "intact-file");
        assert_eq!(
            fs::read_to_string(&sentinel_inner).unwrap(),
            "intact-dir-file"
        );
    }

    #[test]
    fn create_and_verify_reject_invalid_names_tampered_modes_and_symlinks() {
        let scratch = make_confined_scratch_root();

        // Wrong leaf name or missing parent fails closed.
        assert!(matches!(
            WorkerTempPool::create(&scratch.path().join("wrong-name"), 1),
            Err(ExecError::ScratchMirror { .. })
        ));
        assert!(matches!(
            WorkerTempPool::create(Path::new(WORKER_TMP_DIR_REL), 1),
            Err(ExecError::ScratchMirror { .. })
        ));

        #[cfg(unix)]
        {
            use std::os::unix::fs::{PermissionsExt, symlink};

            let external = tempfile::tempdir().unwrap();

            // Symlink at worker-tmp fails closed on create.
            let worker_tmp_root = scratch.path().join(WORKER_TMP_DIR_REL);
            symlink(external.path(), &worker_tmp_root).unwrap();
            assert!(matches!(
                WorkerTempPool::create(&worker_tmp_root, 2),
                Err(ExecError::ScratchMirror { .. })
            ));
            fs::remove_file(&worker_tmp_root).unwrap();

            // Non-0700 scratch root fails closed on create.
            let bad_scratch = tempfile::tempdir().unwrap();
            fs::set_permissions(bad_scratch.path(), fs::Permissions::from_mode(0o755)).unwrap();
            assert!(matches!(
                WorkerTempPool::create(&bad_scratch.path().join(WORKER_TMP_DIR_REL), 1),
                Err(ExecError::ScratchMirror { .. })
            ));

            // Pre-spawn mode tamper and slot symlink replacement fail closed on verify_confined.
            let pool = WorkerTempPool::create(&worker_tmp_root, 2).unwrap();
            let slot1 = pool.slot(1).unwrap();
            fs::set_permissions(slot1.path(), fs::Permissions::from_mode(0o755)).unwrap();
            assert!(matches!(
                slot1.verify_confined(),
                Err(ExecError::ScratchMirror { .. })
            ));
            fs::set_permissions(slot1.path(), fs::Permissions::from_mode(0o700)).unwrap();
            slot1.verify_confined().unwrap();

            let slot2 = pool.slot(2).unwrap();
            fs::remove_dir(slot2.path()).unwrap();
            // Missing slot directory fails closed on verify_confined and is a no-op on clean_contents.
            assert!(matches!(
                slot2.verify_confined(),
                Err(ExecError::ScratchMirror { .. })
            ));
            slot2.clean_contents();

            // Regular file replacing a slot directory fails closed on verify_confined and clean_contents.
            fs::write(slot2.path(), "not-a-dir").unwrap();
            assert!(matches!(
                slot2.verify_confined(),
                Err(ExecError::ScratchMirror { .. })
            ));
            slot2.clean_contents();
            fs::remove_file(slot2.path()).unwrap();

            symlink(external.path(), slot2.path()).unwrap();
            assert!(matches!(
                slot2.verify_confined(),
                Err(ExecError::ScratchMirror { .. })
            ));
            // clean_contents refuses to traverse symlinked slot.
            slot2.clean_contents();
            assert!(external.path().is_dir());
            fs::remove_file(slot2.path()).unwrap();

            // Symlinked scratch_root fails closed on create.
            let sym_scratch = scratch.path().join("sym_scratch");
            symlink(external.path(), &sym_scratch).unwrap();
            assert!(matches!(
                WorkerTempPool::create(&sym_scratch.join(WORKER_TMP_DIR_REL), 1),
                Err(ExecError::ScratchMirror { .. })
            ));
            fs::remove_file(&sym_scratch).unwrap();

            // Pre-existing regular file at worker-2 triggers partial rollback of in-scratch worker-tmp.
            drop(pool);
            fs::create_dir(&worker_tmp_root).unwrap();
            fs::set_permissions(&worker_tmp_root, fs::Permissions::from_mode(0o700)).unwrap();
            fs::write(worker_tmp_root.join("worker-2"), "blocking-file").unwrap();
            assert!(matches!(
                WorkerTempPool::create_in_scratch(scratch.path(), &worker_tmp_root, 2),
                Err(ExecError::ScratchMirror { .. })
            ));
            assert!(
                !worker_tmp_root.exists(),
                "partial slot creation failure must roll back worker-tmp"
            );

            // Pre-existing regular file at `<scratch>/worker-tmp` fails closed on create.
            fs::write(&worker_tmp_root, "not-a-dir").unwrap();
            assert!(matches!(
                WorkerTempPool::create(&worker_tmp_root, 2),
                Err(ExecError::ScratchMirror { .. })
            ));
            fs::remove_file(&worker_tmp_root).unwrap();

            // clean_contents recovers a slot temporarily chmod'd 0o500 (PermissionDenied on unlink).
            let ro_pool = WorkerTempPool::create(&worker_tmp_root, 1).unwrap();
            let ro_slot = ro_pool.slot(1).unwrap();
            fs::write(ro_slot.path().join("stuck.tmp"), "x").unwrap();
            fs::set_permissions(ro_slot.path(), fs::Permissions::from_mode(0o500)).unwrap();
            ro_slot.clean_contents();
            assert_eq!(fs::read_dir(ro_slot.path()).unwrap().count(), 0);
            fs::set_permissions(ro_slot.path(), fs::Permissions::from_mode(0o700)).unwrap();
        }
    }

    #[test]
    fn purge_stale_worker_tmp_cleans_stale_dirs_and_rejects_symlink_or_file_traps() {
        let scratch = make_confined_scratch_root();
        let worker_tmp_root = scratch.path().join(WORKER_TMP_DIR_REL);

        // Missing directory is a clean no-op.
        purge_stale_worker_tmp(&worker_tmp_root).unwrap();

        // Stale directory with read-only nested content is completely removed.
        let stale_nested = worker_tmp_root.join("worker-1/sub");
        fs::create_dir_all(&stale_nested).unwrap();
        fs::write(stale_nested.join("leftover.tmp"), "stale").unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&stale_nested, fs::Permissions::from_mode(0o500)).unwrap();
        }
        purge_stale_worker_tmp(&worker_tmp_root).unwrap();
        assert!(!worker_tmp_root.exists());

        // Regular file at worker-tmp fails closed.
        fs::write(&worker_tmp_root, "not-a-dir").unwrap();
        assert!(matches!(
            purge_stale_worker_tmp(&worker_tmp_root),
            Err(ExecError::ScratchMirror { .. })
        ));
        fs::remove_file(&worker_tmp_root).unwrap();

        // Symlink trap at worker-tmp fails closed and leaves target intact.
        #[cfg(unix)]
        {
            use std::os::unix::fs::symlink;
            let outside = tempfile::tempdir().unwrap();
            let sentinel = outside.path().join("safe.txt");
            fs::write(&sentinel, "safe").unwrap();
            symlink(outside.path(), &worker_tmp_root).unwrap();
            assert!(matches!(
                purge_stale_worker_tmp(&worker_tmp_root),
                Err(ExecError::ScratchMirror { .. })
            ));
            assert_eq!(fs::read_to_string(&sentinel).unwrap(), "safe");
            fs::remove_file(&worker_tmp_root).unwrap();
        }
    }
}
