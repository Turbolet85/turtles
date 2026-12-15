//! Confined short-path Unix worker-temp pool-root provisioning (`tw-XXXXXX/w<1..=N>`).
//!
//! Keeps concurrent Unix worker temporary directories strictly within
//! [`MAX_UNIX_WORKER_SLOT_PATH_BYTES`] (`48` B) and prefers the verified platform short
//! system temp root when ambient temp would exceed
//! [`PREFERRED_UNIX_WORKER_SLOT_PATH_BYTES`] (`32` B), so test suites binding `AF_UNIX`
//! `UnixListener` sockets under `std::env::temp_dir()` retain ample `SUN_LEN` headroom
//! even when the target workspace or ambient `TMPDIR` is deep.

use std::fs::{self, OpenOptions};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};

use tempfile::TempDir;
use turtles_model::{is_symlink_or_reparse, validate_confined_dir_root};

use super::{
    MAX_UNIX_WORKER_SLOT_PATH_BYTES, O_NOFOLLOW, PREFERRED_UNIX_WORKER_SLOT_PATH_BYTES,
    WORKER_TMP_DIR_REL, WORKER_TMP_SHORT_PREFIX, WorkerTempSlot, create_confined_dir_0700,
    remove_confined_dir_tree, verify_confined_dir, warn_confinement_rejected,
};
use crate::ExecError;
use crate::scratch::scratch_mirror;

const SHORT_POOL_RAND_BYTES: usize = 6;

pub(super) struct ShortUnixPool {
    pub(super) pool_root: PathBuf,
    pub(super) owned_dir: TempDir,
    pub(super) slots: Vec<WorkerTempSlot>,
}

fn trim_trailing_slashes(path: &Path) -> PathBuf {
    let bytes = path.as_os_str().as_bytes();
    let mut end = bytes.len();
    while end > 1 && bytes[end - 1] == b'/' {
        end -= 1;
    }
    PathBuf::from(std::ffi::OsStr::from_bytes(&bytes[..end]))
}

fn normalize_unix_temp_base(base: &Path) -> PathBuf {
    let trimmed = trim_trailing_slashes(base);
    #[cfg(target_os = "macos")]
    if trimmed == Path::new("/tmp") {
        return PathBuf::from("/private/tmp");
    }
    trimmed
}

fn platform_short_system_temp_root() -> PathBuf {
    #[cfg(target_os = "macos")]
    {
        PathBuf::from("/private/tmp")
    }
    #[cfg(not(target_os = "macos"))]
    {
        PathBuf::from("/tmp")
    }
}

fn decimal_digits(mut n: usize) -> usize {
    let mut digits = 1usize;
    while n >= 10 {
        n /= 10;
        digits += 1;
    }
    digits
}

pub(super) fn estimated_slot_path_bytes(base: &Path, worker_count: usize) -> usize {
    let trimmed = trim_trailing_slashes(base);
    let base_bytes = trimmed.as_os_str().as_bytes();
    let base_len = if base_bytes == b"/" {
        0
    } else {
        base_bytes.len()
    };
    let worker_digits = decimal_digits(worker_count.max(1));
    // "<base>/<prefix><6 rand>/w<digits>"
    base_len + 1 + WORKER_TMP_SHORT_PREFIX.len() + SHORT_POOL_RAND_BYTES + 2 + worker_digits
}

fn push_unique_non_empty(candidates: &mut Vec<PathBuf>, path: PathBuf) {
    if !path.as_os_str().is_empty() && !candidates.iter().any(|existing| existing == &path) {
        candidates.push(path);
    }
}

fn resolve_short_base_candidates_with_platform(
    ambient_temp: &Path,
    platform_short: &Path,
    worker_count: usize,
) -> Vec<PathBuf> {
    let mut candidates = Vec::with_capacity(2);
    let ambient = normalize_unix_temp_base(ambient_temp);
    let platform = normalize_unix_temp_base(platform_short);

    if ambient.as_os_str().is_empty() {
        push_unique_non_empty(&mut candidates, platform);
        return candidates;
    }

    let ambient_len = estimated_slot_path_bytes(&ambient, worker_count);
    let platform_len = estimated_slot_path_bytes(&platform, worker_count);
    if ambient_len <= PREFERRED_UNIX_WORKER_SLOT_PATH_BYTES {
        push_unique_non_empty(&mut candidates, ambient);
        push_unique_non_empty(&mut candidates, platform);
    } else if !platform.as_os_str().is_empty() && platform_len < ambient_len {
        push_unique_non_empty(&mut candidates, platform);
        push_unique_non_empty(&mut candidates, ambient);
    } else {
        push_unique_non_empty(&mut candidates, ambient);
        push_unique_non_empty(&mut candidates, platform);
    }
    candidates
}

fn resolve_short_base_candidates(ambient_temp: &Path, worker_count: usize) -> Vec<PathBuf> {
    let platform_short = platform_short_system_temp_root();
    resolve_short_base_candidates_with_platform(ambient_temp, &platform_short, worker_count)
}

fn is_real_nofollow_dir(dir: &Path) -> bool {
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
    !is_symlink_or_reparse(&handle_meta) && handle_meta.file_type().is_dir()
}

fn rollback_short_pool_root(owned_dir: TempDir) {
    let pool_root = owned_dir.path().to_path_buf();
    if remove_confined_dir_tree(&pool_root, WORKER_TMP_DIR_REL).is_err() {
        let _ = owned_dir.keep();
    }
}

fn create_short_pool_in_base(
    base: &Path,
    scratch_root: &Path,
    worker_count: usize,
) -> Result<Option<ShortUnixPool>, ExecError> {
    if estimated_slot_path_bytes(base, worker_count) > MAX_UNIX_WORKER_SLOT_PATH_BYTES {
        return Ok(None);
    }
    if !is_real_nofollow_dir(base) {
        return Ok(None);
    }

    let owned_dir = match tempfile::Builder::new()
        .prefix(WORKER_TMP_SHORT_PREFIX)
        .rand_bytes(SHORT_POOL_RAND_BYTES)
        .permissions(fs::Permissions::from_mode(0o700))
        .tempdir_in(base)
    {
        Ok(dir) => dir,
        Err(_) => return Ok(None),
    };

    let pool_root = owned_dir.path().to_path_buf();
    if let Err(err) = validate_confined_dir_root(&pool_root) {
        warn_confinement_rejected(WORKER_TMP_DIR_REL, "short_pool_root_confinement_failed");
        rollback_short_pool_root(owned_dir);
        return Err(scratch_mirror(err.to_string()));
    }
    if let Err(err) = verify_confined_dir(&pool_root, WORKER_TMP_DIR_REL) {
        rollback_short_pool_root(owned_dir);
        return Err(err);
    }

    let mut slots = Vec::with_capacity(worker_count);
    for idx in 0..worker_count {
        let worker_id = (idx as u64) + 1;
        let slot_name = format!("w{worker_id}");
        let rel_label = format!("{WORKER_TMP_DIR_REL}/{slot_name}");
        let slot_path = pool_root.join(&slot_name);
        if slot_path.as_os_str().as_bytes().len() > MAX_UNIX_WORKER_SLOT_PATH_BYTES {
            rollback_short_pool_root(owned_dir);
            return Ok(None);
        }
        if let Err(err) = create_confined_dir_0700(&slot_path, &rel_label) {
            rollback_short_pool_root(owned_dir);
            return Err(err);
        }
        slots.push(WorkerTempSlot {
            scratch_root: scratch_root.to_path_buf(),
            worker_tmp_root: pool_root.clone(),
            worker_id,
            rel_label,
            path: slot_path,
        });
    }

    Ok(Some(ShortUnixPool {
        pool_root,
        owned_dir,
        slots,
    }))
}

pub(super) fn try_create_short_pool_with_candidates(
    candidates: &[PathBuf],
    scratch_root: &Path,
    worker_count: usize,
) -> Result<Option<ShortUnixPool>, ExecError> {
    for base in candidates {
        if let Some(pool) = create_short_pool_in_base(base, scratch_root, worker_count)? {
            return Ok(Some(pool));
        }
    }
    Ok(None)
}

pub(super) fn try_create_short_pool(
    scratch_root: &Path,
    worker_count: usize,
) -> Result<Option<ShortUnixPool>, ExecError> {
    let candidates = resolve_short_base_candidates(&std::env::temp_dir(), worker_count);
    try_create_short_pool_with_candidates(&candidates, scratch_root, worker_count)
}

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
mod tests {
    use std::fs;
    use std::os::unix::ffi::OsStrExt;
    use std::os::unix::fs::{PermissionsExt, symlink};
    use std::os::unix::net::UnixListener;
    use std::path::{Path, PathBuf};

    use super::{
        estimated_slot_path_bytes, platform_short_system_temp_root, resolve_short_base_candidates,
        resolve_short_base_candidates_with_platform, try_create_short_pool_with_candidates,
    };
    use crate::ExecError;
    use crate::worker_tmp::{
        MAX_UNIX_WORKER_SLOT_PATH_BYTES, PREFERRED_UNIX_WORKER_SLOT_PATH_BYTES, WORKER_TMP_DIR_REL,
        WORKER_TMP_SHORT_PREFIX, WorkerTempPool,
    };

    fn make_deep_confined_scratch_root() -> (tempfile::TempDir, PathBuf) {
        let outer = tempfile::tempdir().unwrap();
        let deep = outer
            .path()
            .join("deep_workspace_scratch_segment_alpha_0123456789/nested_scratch_beta_0123456789");
        fs::create_dir_all(&deep).unwrap();
        fs::set_permissions(&deep, fs::Permissions::from_mode(0o700)).unwrap();
        assert!(
            deep.as_os_str().as_bytes().len() > 85,
            "expected deep scratch_root > 85 B, got {} B",
            deep.as_os_str().as_bytes().len()
        );
        (outer, deep)
    }

    #[test]
    fn short_pool_enforces_48_byte_cap_0700_mode_af_unix_bind_and_zero_residual_drop() {
        let (_outer, deep_scratch) = make_deep_confined_scratch_root();
        let worker_tmp_root = deep_scratch.join(WORKER_TMP_DIR_REL);

        let captured_pool_root;
        {
            let pool = WorkerTempPool::create(&worker_tmp_root, 2).unwrap();
            captured_pool_root = pool.worker_tmp_root().to_path_buf();
            assert_ne!(captured_pool_root, worker_tmp_root);
            assert!(
                captured_pool_root
                    .file_name()
                    .and_then(|n| n.to_str())
                    .is_some_and(|n| n.starts_with(WORKER_TMP_SHORT_PREFIX))
            );
            let root_mode = fs::symlink_metadata(&captured_pool_root)
                .unwrap()
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(root_mode, 0o700);

            for worker_id in 1..=2u64 {
                let slot = pool.slot(worker_id).expect("short worker slot");
                let slot_len = slot.path().as_os_str().as_bytes().len();
                assert!(
                    slot_len <= MAX_UNIX_WORKER_SLOT_PATH_BYTES,
                    "expected Unix slot path <= {MAX_UNIX_WORKER_SLOT_PATH_BYTES} B, got {slot_len} B: {}",
                    slot.path().display()
                );
                let slot_mode = fs::symlink_metadata(slot.path())
                    .unwrap()
                    .permissions()
                    .mode()
                    & 0o777;
                assert_eq!(slot_mode, 0o700);
                slot.verify_confined().unwrap();

                let sock_dir = slot.path().join(".tmpA1b2C3");
                fs::create_dir(&sock_dir).unwrap();
                let sock_path = sock_dir.join("ipc.sock");
                let _listener = UnixListener::bind(&sock_path).unwrap_or_else(|err| {
                    panic!(
                        "AF_UNIX bind must succeed inside short worker slot ({} B): {err}",
                        sock_path.as_os_str().as_bytes().len()
                    )
                });
                slot.clean_contents();
                assert_eq!(fs::read_dir(slot.path()).unwrap().count(), 0);
            }
        }

        assert!(
            !captured_pool_root.exists(),
            "WorkerTempPool::drop must remove exact captured short pool root with zero residuals"
        );
        assert!(!worker_tmp_root.exists());
    }

    #[test]
    fn short_pool_rejects_symlink_base_overlong_candidates_and_disarms_tampered_drop() {
        let (_outer, deep_scratch) = make_deep_confined_scratch_root();
        let external = tempfile::tempdir().unwrap();
        let sentinel = external.path().join("untouched.txt");
        fs::write(&sentinel, "sentinel-safe").unwrap();

        // Candidate length estimator & macOS/Linux normalization checks.
        let expected_linux_len = 4 + 1 + WORKER_TMP_SHORT_PREFIX.len() + 6 + 2 + 1;
        assert_eq!(
            estimated_slot_path_bytes(Path::new("/tmp"), 2),
            expected_linux_len
        );
        assert_eq!(
            estimated_slot_path_bytes(Path::new("/tmp/"), 2),
            expected_linux_len
        );
        assert_eq!(
            estimated_slot_path_bytes(Path::new("/tmp"), 10),
            expected_linux_len + 1
        );
        assert_eq!(
            estimated_slot_path_bytes(Path::new("/"), 1),
            1 + WORKER_TMP_SHORT_PREFIX.len() + 6 + 2 + 1
        );

        let cands = resolve_short_base_candidates(
            Path::new("/very/long/ambient/tmpdir/exceeding/forty/eight/bytes/easily"),
            2,
        );
        assert_eq!(cands.len(), 2);
        assert_eq!(cands[0], platform_short_system_temp_root());

        // Overlong, symlink, missing, and non-writable candidates return Ok(None) cleanly.
        let link_dir = tempfile::tempdir().unwrap();
        let sym_base = link_dir.path().join("sym");
        symlink(external.path(), &sym_base).unwrap();
        let ro_base = link_dir.path().join("ro");
        fs::create_dir(&ro_base).unwrap();
        fs::set_permissions(&ro_base, fs::Permissions::from_mode(0o500)).unwrap();

        let unusable = vec![
            deep_scratch.clone(),
            sym_base,
            PathBuf::from("/nonexistent_short_base_dir_for_turtles_test"),
            ro_base.clone(),
        ];
        let none_res = try_create_short_pool_with_candidates(&unusable, &deep_scratch, 2).unwrap();
        assert!(none_res.is_none());
        fs::set_permissions(&ro_base, fs::Permissions::from_mode(0o700)).unwrap();

        // Pre-spawn symlink/mode tamper on pool root & slot fails closed, and drop disarms
        // TempDir without following a tampered symlink at the pool root.
        let worker_tmp_root = deep_scratch.join(WORKER_TMP_DIR_REL);
        let pool = WorkerTempPool::create(&worker_tmp_root, 1).unwrap();
        let pool_root = pool.worker_tmp_root().to_path_buf();
        let slot1 = pool.slot(1).unwrap();

        // Tamper slot symlink -> verify_confined rejects with ExecError::ScratchMirror.
        fs::remove_dir(slot1.path()).unwrap();
        symlink(external.path(), slot1.path()).unwrap();
        assert!(matches!(
            slot1.verify_confined(),
            Err(ExecError::ScratchMirror { .. })
        ));
        fs::remove_file(slot1.path()).unwrap();

        // Replace the pool root itself with a symlink to `external` before drop.
        fs::remove_dir(&pool_root).unwrap();
        symlink(external.path(), &pool_root).unwrap();
        assert!(matches!(
            slot1.verify_confined(),
            Err(ExecError::ScratchMirror { .. })
        ));

        // Dropping `pool` MUST disarm TempDir::drop and leave `external` completely untouched.
        drop(pool);
        assert_eq!(
            fs::read_to_string(&sentinel).unwrap(),
            "sentinel-safe",
            "tampered pool root drop must disarm TempDir and never traverse symlink targets"
        );
        assert!(
            fs::symlink_metadata(&pool_root)
                .unwrap()
                .file_type()
                .is_symlink()
        );
        fs::remove_file(&pool_root).unwrap();
    }

    #[test]
    fn short_pool_prefers_platform_short_root_for_30_byte_ambient_tmpdir() {
        let (_outer_scratch, deep_scratch) = make_deep_confined_scratch_root();
        let platform_short = platform_short_system_temp_root();

        // 1. Candidate ordering checks across all threshold branches.
        let ambient_short = Path::new("/var/tmp");
        assert!(
            estimated_slot_path_bytes(ambient_short, 2) <= PREFERRED_UNIX_WORKER_SLOT_PATH_BYTES
        );
        assert_eq!(
            resolve_short_base_candidates_with_platform(ambient_short, Path::new("/tmp"), 2),
            vec![PathBuf::from("/var/tmp"), platform_short.clone()]
        );
        assert_eq!(
            resolve_short_base_candidates_with_platform(Path::new(""), Path::new("/tmp"), 2),
            vec![platform_short.clone()]
        );
        assert_eq!(
            resolve_short_base_candidates_with_platform(
                Path::new("/tmp/ambient_equal_30_bytes_01"),
                Path::new("/tmp/ambient_equal_30_bytes_01"),
                2,
            ),
            vec![PathBuf::from("/tmp/ambient_equal_30_bytes_01")]
        );
        assert_eq!(
            resolve_short_base_candidates_with_platform(
                Path::new("/tmp/ambient_thirty_byte_dir01"),
                Path::new("/tmp/platform_root_that_is_not_shorter_01"),
                2,
            ),
            vec![
                PathBuf::from("/tmp/ambient_thirty_byte_dir01"),
                PathBuf::from("/tmp/platform_root_that_is_not_shorter_01"),
            ]
        );

        // Build an exact 30-byte ambient directory under the platform short root (slot = 43 B > 32 B <= 48 B).
        let outer = tempfile::Builder::new()
            .prefix("t-")
            .rand_bytes(4)
            .tempdir_in(&platform_short)
            .unwrap();
        let pad_len = 30usize
            .checked_sub(outer.path().as_os_str().as_bytes().len() + 1)
            .expect("platform short tempdir leaves room for 30-byte ambient path");
        let ambient_30 = outer.path().join("a".repeat(pad_len));
        fs::create_dir(&ambient_30).unwrap();
        fs::set_permissions(&ambient_30, fs::Permissions::from_mode(0o700)).unwrap();
        assert_eq!(ambient_30.as_os_str().as_bytes().len(), 30);
        let ambient_30_slot_len = estimated_slot_path_bytes(&ambient_30, 2);
        assert!(ambient_30_slot_len > PREFERRED_UNIX_WORKER_SLOT_PATH_BYTES);
        assert!(ambient_30_slot_len <= MAX_UNIX_WORKER_SLOT_PATH_BYTES);

        // 2. 30-byte ambient TMPDIR prefers verified platform short root (`/tmp` <= 20 B on Linux, <= 32 B on Unix).
        let preferred_cands = resolve_short_base_candidates(&ambient_30, 2);
        assert_eq!(
            preferred_cands,
            vec![platform_short.clone(), ambient_30.clone()]
        );
        let preferred_pool =
            try_create_short_pool_with_candidates(&preferred_cands, &deep_scratch, 2)
                .unwrap()
                .expect("platform short root pool");
        assert_eq!(
            preferred_pool.pool_root.parent(),
            Some(platform_short.as_path())
        );
        for slot in &preferred_pool.slots {
            let slot_len = slot.path().as_os_str().as_bytes().len();
            assert!(slot_len <= PREFERRED_UNIX_WORKER_SLOT_PATH_BYTES);
            #[cfg(target_os = "linux")]
            assert!(
                slot_len <= 20,
                "expected Linux slot <= 20 B, got {slot_len} B: {}",
                slot.path().display()
            );
            slot.verify_confined().unwrap();
        }
        let preferred_root = preferred_pool.pool_root.clone();
        drop(preferred_pool);
        assert!(!preferred_root.exists());

        // 3. Symlinked and unwritable injected platform roots fall back to the 30-byte ambient directory (<= 48 B).
        let external = tempfile::tempdir().unwrap();
        let sym_platform = outer.path().join("s");
        symlink(external.path(), &sym_platform).unwrap();
        let sym_cands = resolve_short_base_candidates_with_platform(&ambient_30, &sym_platform, 2);
        assert_eq!(sym_cands, vec![sym_platform.clone(), ambient_30.clone()]);
        let sym_fallback_pool = try_create_short_pool_with_candidates(&sym_cands, &deep_scratch, 2)
            .unwrap()
            .expect("fallback to 30-byte ambient when platform root is symlinked");
        assert_eq!(
            sym_fallback_pool.pool_root.parent(),
            Some(ambient_30.as_path())
        );
        assert!(
            sym_fallback_pool.slots[0]
                .path()
                .as_os_str()
                .as_bytes()
                .len()
                <= MAX_UNIX_WORKER_SLOT_PATH_BYTES
        );
        let sym_fallback_root = sym_fallback_pool.pool_root.clone();
        drop(sym_fallback_pool);
        assert!(!sym_fallback_root.exists());

        let ro_platform = outer.path().join("r");
        fs::create_dir(&ro_platform).unwrap();
        fs::set_permissions(&ro_platform, fs::Permissions::from_mode(0o500)).unwrap();
        let ro_cands = resolve_short_base_candidates_with_platform(&ambient_30, &ro_platform, 2);
        assert_eq!(ro_cands, vec![ro_platform.clone(), ambient_30.clone()]);
        let ro_fallback_pool = try_create_short_pool_with_candidates(&ro_cands, &deep_scratch, 2)
            .unwrap()
            .expect("fallback to 30-byte ambient when platform root is unwritable");
        assert_eq!(
            ro_fallback_pool.pool_root.parent(),
            Some(ambient_30.as_path())
        );
        let ro_fallback_root = ro_fallback_pool.pool_root.clone();
        drop(ro_fallback_pool);
        assert!(!ro_fallback_root.exists());

        // 4. When both platform root and ambient are unusable, returns Ok(None) so WorkerTempPool falls back to in-scratch.
        fs::set_permissions(&ambient_30, fs::Permissions::from_mode(0o500)).unwrap();
        let both_unusable =
            try_create_short_pool_with_candidates(&ro_cands, &deep_scratch, 2).unwrap();
        assert!(both_unusable.is_none());
        fs::set_permissions(&ambient_30, fs::Permissions::from_mode(0o700)).unwrap();
        fs::set_permissions(&ro_platform, fs::Permissions::from_mode(0o700)).unwrap();
    }
}
