//! Confined compiled-scratch metadata capture, streaming length-framed BLAKE3
//! binary verification, and exclusive held-lock lease management for partial
//! warm-cache reruns.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::fs;
use std::io;
use std::path::{Path, PathBuf};

use tracing::warn;
use turtles_model::{
    CacheKey, CanonicalTestKey, DEFAULT_MAX_DIAGNOSTIC_BYTES, FramedHasher,
    MAX_COMPILED_SCRATCH_BINARIES, PathContainmentError, TestBaselineTiming, TestNameTable,
    WarmCompiledBinaryWire, WarmCompiledScratchWire, WarmDiscoveredTestWire, WorkspaceRelPath,
    is_symlink_or_reparse, open_confined_lock_file, open_confined_readonly,
    sanitize_diagnostic_fragment,
};

use crate::ExecError;
use crate::baseline::DiscoveredBaselineTest;
use crate::cache::CacheMetrics;
use crate::scratch::{
    ScratchMetrics, ScratchWorkspace, containment, scratch_io, scratch_mirror,
    verify_scratch_root_permissions,
};
use crate::scratch_reuse::{
    SCRATCH_SLOT_SCHEMA_VERSION, SlotLoad, SlotPhase, SlotState, load_slot_state, now_epoch_secs,
    persist_slot_state, remove_confined_subdir_if_exists, validate_pool_dir,
};
use crate::workspace::lexical_relative;

const COMPILED_BINARY_HASH_DOMAIN: &str = "turtles:compiled-test-binary:v1";

fn note_rejected(scratch: Option<&ScratchMetrics>, cache: Option<&CacheMetrics>) {
    if let Some(m) = scratch {
        m.note_confinement_rejected();
    }
    if let Some(m) = cache {
        m.record_confinement_rejected("warm_index");
    }
}

fn note_mirror_rejected(err: &ExecError, scratch: Option<&ScratchMetrics>) {
    if matches!(err, ExecError::ScratchMirror { .. })
        && let Some(m) = scratch
    {
        m.note_confinement_rejected();
    }
}

/// Content-addressed compiled test binary inside a reusable scratch slot's `target/`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WarmCompiledBinary {
    pub rel_path: WorkspaceRelPath,
    pub blake3: CacheKey,
    pub byte_len: u64,
}

/// Baseline-discovered test mapping onto a compiled test binary inside scratch.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WarmDiscoveredTest {
    pub test_key: CanonicalTestKey,
    pub package_name: String,
    pub executable_idx: u32,
    pub member_dir_rel: WorkspaceRelPath,
    pub test_name: String,
    pub baseline_duration_ms: u64,
}

/// Complete compiled-scratch manifest attached to partial warm-cache v8 snapshots.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WarmCompiledScratch {
    pub slot_key: CacheKey,
    pub scratch_subdir: WorkspaceRelPath,
    pub workspace_rel_in_scratch: WorkspaceRelPath,
    pub binaries: Vec<WarmCompiledBinary>,
    pub discovered_tests: Vec<WarmDiscoveredTest>,
}

/// RAII lease holding an exclusive lock over a verified reusable scratch slot
/// across partial warm mutant execution.
#[derive(Debug)]
pub struct VerifiedCompiledScratchLease {
    lock_file: Option<fs::File>,
    pub scratch_root: PathBuf,
    pub workspace_root: PathBuf,
    pub worker_tmp_root: PathBuf,
}

impl Drop for VerifiedCompiledScratchLease {
    fn drop(&mut self) {
        if let Some(lock_file) = self.lock_file.take() {
            let _ = lock_file.unlock();
            drop(lock_file);
        }
    }
}

struct SlotLockGuard(Option<fs::File>);

impl SlotLockGuard {
    fn into_inner(mut self) -> Option<fs::File> {
        self.0.take()
    }
}

impl Drop for SlotLockGuard {
    fn drop(&mut self) {
        if let Some(lock_file) = self.0.take() {
            let _ = lock_file.unlock();
            drop(lock_file);
        }
    }
}

pub(crate) fn compiled_scratch_to_wire(
    meta: &WarmCompiledScratch,
    index: &HashMap<CanonicalTestKey, u32>,
) -> Result<WarmCompiledScratchWire, ExecError> {
    let binaries = meta
        .binaries
        .iter()
        .map(|bin| WarmCompiledBinaryWire {
            rel_path: bin.rel_path.clone(),
            blake3: bin.blake3.clone(),
            byte_len: bin.byte_len,
        })
        .collect();

    let mut discovered_tests = Vec::with_capacity(meta.discovered_tests.len());
    for test in &meta.discovered_tests {
        let Some(&test_idx) = index.get(&test.test_key) else {
            return Err(ExecError::IpcContract {
                detail: "compiled scratch test key missing from warm snapshot test table"
                    .to_owned(),
            });
        };
        discovered_tests.push(WarmDiscoveredTestWire {
            test_idx,
            package_name: test.package_name.clone(),
            executable_idx: test.executable_idx,
            member_dir_rel: test.member_dir_rel.clone(),
            test_name: test.test_name.clone(),
            baseline_duration_ms: test.baseline_duration_ms,
        });
    }
    discovered_tests.sort_by_key(|t| t.test_idx);

    Ok(WarmCompiledScratchWire {
        slot_key: meta.slot_key.clone(),
        scratch_subdir: meta.scratch_subdir.clone(),
        workspace_rel_in_scratch: meta.workspace_rel_in_scratch.clone(),
        binaries,
        discovered_tests,
    })
}

pub(crate) fn wire_to_compiled_scratch(
    wire: WarmCompiledScratchWire,
    table: &TestNameTable,
) -> Result<WarmCompiledScratch, &'static str> {
    let binaries = wire
        .binaries
        .into_iter()
        .map(|bin| WarmCompiledBinary {
            rel_path: bin.rel_path,
            blake3: bin.blake3,
            byte_len: bin.byte_len,
        })
        .collect();

    let mut discovered_tests = Vec::with_capacity(wire.discovered_tests.len());
    for test in wire.discovered_tests {
        let Ok(test_key) = table.resolve(test.test_idx) else {
            return Err("invalid_field");
        };
        discovered_tests.push(WarmDiscoveredTest {
            test_key: test_key.clone(),
            package_name: test.package_name,
            executable_idx: test.executable_idx,
            member_dir_rel: test.member_dir_rel,
            test_name: test.test_name,
            baseline_duration_ms: test.baseline_duration_ms,
        });
    }

    Ok(WarmCompiledScratch {
        slot_key: wire.slot_key,
        scratch_subdir: wire.scratch_subdir,
        workspace_rel_in_scratch: wire.workspace_rel_in_scratch,
        binaries,
        discovered_tests,
    })
}

/// Computes a streaming length-framed BLAKE3 digest over an already-opened test
/// binary file without loading the full executable into RAM.
pub(crate) fn hash_compiled_test_binary_file(
    file: &mut fs::File,
    byte_len: u64,
) -> Result<(CacheKey, u64), io::Error> {
    let mut hasher = FramedHasher::new(COMPILED_BINARY_HASH_DOMAIN);
    let read_len = hasher.update_reader_framed(file, byte_len)?;
    Ok((hasher.finalize_cache_key(), read_len))
}

/// Captures content-addressed compiled-scratch metadata for `required_tests`.
///
/// Returns `Ok(None)` when `scratch` is ephemeral or `required_tests` is empty.
pub fn capture_compiled_scratch_metadata(
    scratch: &ScratchWorkspace,
    required_tests: &BTreeSet<CanonicalTestKey>,
    discovered_tests: &BTreeMap<CanonicalTestKey, DiscoveredBaselineTest>,
    timings: &BTreeMap<CanonicalTestKey, TestBaselineTiming>,
) -> Result<Option<WarmCompiledScratch>, ExecError> {
    if required_tests.is_empty() {
        return Ok(None);
    }
    let Some((_pool_dir, slot_key, scratch_subdir, workspace_rel_in_scratch)) =
        scratch.reusable_slot_identity()
    else {
        return Ok(None);
    };

    let scratch_root = scratch.scratch_root();
    let ws_prefix = format!("{}/", workspace_rel_in_scratch.as_str());
    let mut binary_indices: BTreeMap<WorkspaceRelPath, u32> = BTreeMap::new();
    let mut binaries: Vec<WarmCompiledBinary> = Vec::new();
    let mut captured_tests: Vec<WarmDiscoveredTest> = Vec::with_capacity(required_tests.len());

    for test_key in required_tests {
        let Some(test) = discovered_tests.get(test_key) else {
            return Ok(None);
        };
        let Some(timing) = timings.get(test_key) else {
            return Ok(None);
        };
        let Some(exec_rel_raw) = lexical_relative(scratch_root, &test.executable) else {
            return Ok(None);
        };
        if !exec_rel_raw.starts_with("target/") {
            return Ok(None);
        }
        let Ok(exec_rel) = WorkspaceRelPath::try_from(exec_rel_raw.as_str()) else {
            return Ok(None);
        };
        let Some(member_rel_raw) = lexical_relative(scratch_root, &test.member_dir) else {
            return Ok(None);
        };
        if member_rel_raw != workspace_rel_in_scratch.as_str()
            && !member_rel_raw.starts_with(&ws_prefix)
        {
            return Ok(None);
        }
        let Ok(member_dir_rel) = WorkspaceRelPath::try_from(member_rel_raw.as_str()) else {
            return Ok(None);
        };

        let executable_idx = match binary_indices.get(&exec_rel) {
            Some(&idx) => idx,
            None => {
                if binaries.len() >= MAX_COMPILED_SCRATCH_BINARIES {
                    return Ok(None);
                }
                let mut file =
                    open_confined_readonly(scratch_root, &exec_rel).map_err(containment)?;
                let meta = match file.metadata() {
                    Ok(m) => m,
                    Err(err) => return Err(scratch_io(exec_rel.as_str(), &err)),
                };
                let byte_len = meta.len();
                if !meta.file_type().is_file() || byte_len == 0 {
                    return Ok(None);
                }
                let (blake3, read_len) = match hash_compiled_test_binary_file(&mut file, byte_len) {
                    Ok(pair) => pair,
                    Err(err) => return Err(scratch_io(exec_rel.as_str(), &err)),
                };
                if read_len != byte_len {
                    return Ok(None);
                }
                let idx = binaries.len() as u32;
                binary_indices.insert(exec_rel.clone(), idx);
                binaries.push(WarmCompiledBinary {
                    rel_path: exec_rel,
                    blake3,
                    byte_len,
                });
                idx
            }
        };

        captured_tests.push(WarmDiscoveredTest {
            test_key: test_key.clone(),
            package_name: test.package_name.clone(),
            executable_idx,
            member_dir_rel,
            test_name: test.test_name.clone(),
            baseline_duration_ms: timing.baseline_duration_ms,
        });
    }

    Ok(Some(WarmCompiledScratch {
        slot_key: slot_key.clone(),
        scratch_subdir: scratch_subdir.clone(),
        workspace_rel_in_scratch: workspace_rel_in_scratch.clone(),
        binaries,
        discovered_tests: captured_tests,
    }))
}

fn validate_confined_dir_components(
    root: &Path,
    rel: &WorkspaceRelPath,
    scratch_metrics: Option<&ScratchMetrics>,
) -> Result<bool, ExecError> {
    let mut cur_abs = root.to_path_buf();
    let mut cur_rel = String::new();
    for seg in rel.segments() {
        if !cur_rel.is_empty() {
            cur_rel.push('/');
        }
        cur_rel.push_str(seg);
        cur_abs.push(seg);
        match fs::symlink_metadata(&cur_abs) {
            Ok(meta) => {
                if is_symlink_or_reparse(&meta) {
                    note_rejected(scratch_metrics, None);
                    return Err(scratch_mirror(format!(
                        "symlink or reparse point rejected at '{cur_rel}'"
                    )));
                }
                if !meta.file_type().is_dir() {
                    return Ok(false);
                }
            }
            Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(false),
            Err(err) => return Err(scratch_io(cur_rel, &err)),
        }
    }
    Ok(true)
}

#[allow(clippy::too_many_arguments)]
fn invalidate_slot_for_tamper(
    pool_dir: &Path,
    state_rel: &WorkspaceRelPath,
    compiled_meta: &WarmCompiledScratch,
    binary_rel: &WorkspaceRelPath,
    scratch_metrics: Option<&ScratchMetrics>,
    cache_metrics: Option<&CacheMetrics>,
) {
    note_rejected(scratch_metrics, cache_metrics);
    warn!(
        path = %binary_rel,
        artifact = "warm_index",
        reason = "compiled_binary_digest_mismatch",
        "compiled scratch binary failed integrity verification; invalidating slot for clean rebuild"
    );
    let invalidated = SlotState {
        schema_version: SCRATCH_SLOT_SCHEMA_VERSION,
        state: SlotPhase::Preparing,
        scratch_subdir: compiled_meta.scratch_subdir.clone(),
        workspace_key: compiled_meta.slot_key.clone(),
        last_used_epoch_secs: now_epoch_secs(),
        compiled_scope_key: None,
    };
    if let Err(err) = persist_slot_state(pool_dir, state_rel, &invalidated) {
        let clean = sanitize_diagnostic_fragment(&err.to_string(), DEFAULT_MAX_DIAGNOSTIC_BYTES);
        warn!(
            path = %state_rel,
            artifact = "warm_index",
            reason = %clean,
            "failed to persist slot invalidation marker after compiled binary mismatch"
        );
    }
}

/// Verifies every TB#5 confinement and BLAKE3 integrity guard on a reusable
/// compiled scratch slot and returns an RAII lease holding the exclusive slot lock.
pub fn verify_and_acquire_compiled_scratch(
    pool_dir: &Path,
    expected_scope_key: &CacheKey,
    compiled_meta: &WarmCompiledScratch,
    required_tests: &BTreeSet<CanonicalTestKey>,
    scratch_metrics: Option<&ScratchMetrics>,
    cache_metrics: Option<&CacheMetrics>,
) -> Result<Option<VerifiedCompiledScratchLease>, ExecError> {
    // 1. Non-creating existence check on pool_dir.
    match fs::symlink_metadata(pool_dir) {
        Ok(_) => {}
        Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(err) => return Err(scratch_io("scratch-pool", &err)),
    }

    // 2. Pool directory confinement and 0700/user-ACL verification.
    validate_pool_dir(pool_dir, scratch_metrics)?;

    let slot_stem = format!("slot-{}", &compiled_meta.slot_key.as_str()[..16]);
    let lock_rel = WorkspaceRelPath::try_from(format!("{slot_stem}.lock")).map_err(containment)?;
    let state_rel =
        WorkspaceRelPath::try_from(format!("{slot_stem}.state.json")).map_err(containment)?;

    // 3. Exclusive non-blocking lock on slot-<hash16>.lock.
    let lock_file = match open_confined_lock_file(pool_dir, &lock_rel) {
        Ok(file) => file,
        Err(err) => {
            note_rejected(scratch_metrics, None);
            return Err(containment(err));
        }
    };
    match lock_file.try_lock() {
        Ok(()) => {}
        Err(fs::TryLockError::WouldBlock) => {
            warn!(
                path = %lock_rel,
                artifact = "warm_index",
                reason = "slot_lock_contended",
                "compiled scratch slot lock contended; falling back to live build"
            );
            return Ok(None);
        }
        Err(fs::TryLockError::Error(err)) => return Err(scratch_io(lock_rel.as_str(), &err)),
    }
    let lock_guard = SlotLockGuard(Some(lock_file));

    // 4. Verify Ready slot state, matching workspace key, subdir, and scope key.
    let SlotLoad::Ready(state) = load_slot_state(
        pool_dir,
        &state_rel,
        &compiled_meta.slot_key,
        scratch_metrics,
    )?
    else {
        return Ok(None);
    };
    if state.scratch_subdir != compiled_meta.scratch_subdir
        || state.compiled_scope_key.as_ref() != Some(expected_scope_key)
    {
        return Ok(None);
    }

    // 5. Verify scratch_root metadata and 0700/user-ACL permissions.
    let scratch_root = compiled_meta.scratch_subdir.to_confined_path(pool_dir);
    let root_meta = match fs::symlink_metadata(&scratch_root) {
        Ok(meta) => meta,
        Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(err) => return Err(scratch_io(compiled_meta.scratch_subdir.as_str(), &err)),
    };
    if is_symlink_or_reparse(&root_meta) {
        note_rejected(scratch_metrics, None);
        return Err(scratch_mirror(format!(
            "symlink or reparse point rejected at '{}'",
            compiled_meta.scratch_subdir.as_str()
        )));
    }
    if !root_meta.file_type().is_dir() {
        return Ok(None);
    }
    if let Err(err) = verify_scratch_root_permissions(&scratch_root) {
        note_rejected(scratch_metrics, None);
        return Err(err);
    }

    // 6. Component-by-component no-follow directory verification of workspace and member dirs.
    if !validate_confined_dir_components(
        &scratch_root,
        &compiled_meta.workspace_rel_in_scratch,
        scratch_metrics,
    )? {
        return Ok(None);
    }
    let mut required_binary_indices: BTreeSet<u32> = BTreeSet::new();
    let mut verified_member_dirs: BTreeSet<WorkspaceRelPath> = BTreeSet::new();
    for test in &compiled_meta.discovered_tests {
        if !required_tests.contains(&test.test_key) {
            continue;
        }
        if verified_member_dirs.insert(test.member_dir_rel.clone())
            && !validate_confined_dir_components(
                &scratch_root,
                &test.member_dir_rel,
                scratch_metrics,
            )?
        {
            return Ok(None);
        }
        required_binary_indices.insert(test.executable_idx);
    }

    // 7. Verify every required compiled binary via O_NOFOLLOW + size + streaming BLAKE3.
    for bin_idx in required_binary_indices {
        let Some(bin) = compiled_meta.binaries.get(bin_idx as usize) else {
            return Ok(None);
        };
        let mut file = match open_confined_readonly(&scratch_root, &bin.rel_path) {
            Ok(file) => file,
            Err(PathContainmentError::NotFound { .. }) => {
                warn!(
                    path = %bin.rel_path,
                    artifact = "warm_index",
                    reason = "compiled_binary_missing",
                    "compiled scratch binary missing; falling back to live build"
                );
                return Ok(None);
            }
            Err(err) => {
                note_rejected(scratch_metrics, cache_metrics);
                return Err(containment(err));
            }
        };
        let meta = match file.metadata() {
            Ok(m) => m,
            Err(err) => return Err(scratch_io(bin.rel_path.as_str(), &err)),
        };
        if !meta.file_type().is_file() {
            note_rejected(scratch_metrics, None);
            return Err(scratch_mirror(format!(
                "compiled scratch binary '{}' is not a regular file",
                bin.rel_path.as_str()
            )));
        }
        if meta.len() != bin.byte_len {
            invalidate_slot_for_tamper(
                pool_dir,
                &state_rel,
                compiled_meta,
                &bin.rel_path,
                scratch_metrics,
                cache_metrics,
            );
            return Ok(None);
        }
        let (digest, read_len) = match hash_compiled_test_binary_file(&mut file, bin.byte_len) {
            Ok(pair) => pair,
            Err(err) => return Err(scratch_io(bin.rel_path.as_str(), &err)),
        };
        drop(file);
        if read_len != bin.byte_len || digest != bin.blake3 {
            invalidate_slot_for_tamper(
                pool_dir,
                &state_rel,
                compiled_meta,
                &bin.rel_path,
                scratch_metrics,
                cache_metrics,
            );
            return Ok(None);
        }
    }

    // 8. Purge stale temporary directories and refresh last_used_epoch_secs under held lock.
    let worker_tmp_root = scratch_root.join(crate::worker_tmp::WORKER_TMP_DIR_REL);
    if let Err(err) = crate::worker_tmp::purge_stale_worker_tmp(&worker_tmp_root) {
        note_mirror_rejected(&err, scratch_metrics);
        return Err(err);
    }
    let stage2_root = scratch_root.join(crate::const_fn_fallback::STAGE2_SLOTS_DIR_REL);
    if let Err(err) = crate::const_fn_fallback::purge_stale_stage2_slots(&stage2_root) {
        note_mirror_rejected(&err, scratch_metrics);
        return Err(err);
    }
    let reach_rel = WorkspaceRelPath::try_from(crate::ipc::REACH_DIR_REL).map_err(containment)?;
    remove_confined_subdir_if_exists(&scratch_root, &reach_rel, scratch_metrics)?;

    let refreshed = SlotState {
        schema_version: SCRATCH_SLOT_SCHEMA_VERSION,
        state: SlotPhase::Ready,
        scratch_subdir: compiled_meta.scratch_subdir.clone(),
        workspace_key: compiled_meta.slot_key.clone(),
        last_used_epoch_secs: now_epoch_secs(),
        compiled_scope_key: Some(expected_scope_key.clone()),
    };
    persist_slot_state(pool_dir, &state_rel, &refreshed)?;

    let workspace_root = compiled_meta
        .workspace_rel_in_scratch
        .to_confined_path(&scratch_root);

    Ok(Some(VerifiedCompiledScratchLease {
        lock_file: lock_guard.into_inner(),
        scratch_root,
        workspace_root,
        worker_tmp_root,
    }))
}

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
mod tests {
    use super::*;
    use crate::scratch_reuse::{ScratchReuseOptions, ScratchReuseResult, prepare_reusable_scratch};
    use crate::workspace::{DiscoverOptions, discover_workspace};

    fn make_key(ch: char) -> CacheKey {
        CacheKey::try_from(ch.to_string().repeat(64)).unwrap()
    }

    fn seed_slot(
        pool: &Path,
    ) -> (
        tempfile::TempDir,
        ScratchReuseResult,
        CanonicalTestKey,
        PathBuf,
    ) {
        let ws_dir = tempfile::tempdir().unwrap();
        fs::create_dir_all(ws_dir.path().join("src")).unwrap();
        fs::write(
            ws_dir.path().join("Cargo.toml"),
            "[package]\nname = \"cs_demo\"\nversion = \"0.1.0\"\nedition = \"2024\"\n",
        )
        .unwrap();
        fs::write(
            ws_dir.path().join("src/lib.rs"),
            "pub fn add(a: i32, b: i32) -> i32 { a + b }\n",
        )
        .unwrap();
        fs::create_dir_all(pool).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(pool, fs::Permissions::from_mode(0o700)).unwrap();
        }
        let ws = discover_workspace(ws_dir.path(), &DiscoverOptions::default()).unwrap();
        let res = prepare_reusable_scratch(&ws, &ScratchReuseOptions::new(pool), None).unwrap();
        let bin_dir = res.scratch.cargo_target_dir().join("debug/deps");
        fs::create_dir_all(&bin_dir).unwrap();
        let bin_path = bin_dir.join("cs_demo-1234");
        fs::write(&bin_path, vec![0x42_u8; 4096]).unwrap();
        let tk = CanonicalTestKey::from_parts("cs_demo", "lib", "cs_demo", "tests::adds").unwrap();
        (ws_dir, res, tk, bin_path)
    }

    fn capture_fixture(
        res: &mut ScratchReuseResult,
        tk: &CanonicalTestKey,
        bin: &Path,
        scope: &CacheKey,
    ) -> WarmCompiledScratch {
        let req = BTreeSet::from([tk.clone()]);
        let disc = BTreeMap::from([(
            tk.clone(),
            DiscoveredBaselineTest {
                key: tk.clone(),
                package_name: "cs_demo".to_owned(),
                executable: bin.to_path_buf(),
                member_dir: res.scratch.workspace_root(),
                test_name: "tests::adds".to_owned(),
            },
        )]);
        let tim = BTreeMap::from([(
            tk.clone(),
            TestBaselineTiming {
                test_key: tk.clone(),
                baseline_duration_ms: 12,
                timeout_limit_ms: 5_000,
            },
        )]);
        let cap = capture_compiled_scratch_metadata(&res.scratch, &req, &disc, &tim)
            .unwrap()
            .unwrap();
        res.scratch
            .mark_ready_with_scope_key(Some(scope.clone()))
            .unwrap();
        cap
    }

    #[test]
    fn capture_verify_roundtrip_contention_cross_scope_and_tamper_invalidation() {
        let tmp = tempfile::tempdir().unwrap();
        let pool = tmp.path().join("pool");
        let scope = make_key('a');
        let (_ws, mut res, tk, bin) = seed_slot(&pool);
        let meta = capture_fixture(&mut res, &tk, &bin, &scope);
        drop(res);
        let req = BTreeSet::from([tk.clone()]);
        let state_rel = WorkspaceRelPath::try_from(format!(
            "slot-{}.state.json",
            &meta.slot_key.as_str()[..16]
        ))
        .unwrap();

        let table = TestNameTable::from_keys_strict(vec![tk.clone()]).unwrap();
        let wire = compiled_scratch_to_wire(&meta, &HashMap::from([(tk, 0)])).unwrap();
        assert_eq!(wire_to_compiled_scratch(wire, &table).unwrap(), meta);

        let missing = tmp.path().join("no-pool");
        assert!(
            verify_and_acquire_compiled_scratch(&missing, &scope, &meta, &req, None, None)
                .unwrap()
                .is_none()
        );
        assert!(!missing.exists());

        let lease = verify_and_acquire_compiled_scratch(&pool, &scope, &meta, &req, None, None)
            .unwrap()
            .unwrap();
        assert!(lease.workspace_root.is_dir());
        assert!(
            verify_and_acquire_compiled_scratch(&pool, &scope, &meta, &req, None, None)
                .unwrap()
                .is_none()
        );
        drop(lease);

        assert!(
            verify_and_acquire_compiled_scratch(&pool, &make_key('b'), &meta, &req, None, None)
                .unwrap()
                .is_none()
        );
        assert!(matches!(
            load_slot_state(&pool, &state_rel, &meta.slot_key, None).unwrap(),
            SlotLoad::Ready(_)
        ));

        let mut bad = fs::read(&bin).unwrap();
        bad[100] ^= 0xff;
        fs::write(&bin, bad).unwrap();
        assert!(
            verify_and_acquire_compiled_scratch(&pool, &scope, &meta, &req, None, None)
                .unwrap()
                .is_none()
        );
        assert!(matches!(
            load_slot_state(&pool, &state_rel, &meta.slot_key, None).unwrap(),
            SlotLoad::CorruptOrInterrupted {
                reason: "interrupted_preparing_state",
                ..
            }
        ));
    }

    #[test]
    fn verify_rejects_size_mismatch_missing_binary_and_empty_capture() {
        let tmp = tempfile::tempdir().unwrap();
        let pool = tmp.path().join("pool");
        let scope = make_key('c');
        let (_ws, mut res, tk, bin) = seed_slot(&pool);
        let meta = capture_fixture(&mut res, &tk, &bin, &scope);
        drop(res);
        let req = BTreeSet::from([tk]);
        let stem = &meta.slot_key.as_str()[..16];
        let state_rel = WorkspaceRelPath::try_from(format!("slot-{stem}.state.json")).unwrap();
        fs::write(&bin, vec![0x42_u8; 100]).unwrap();
        let run = || verify_and_acquire_compiled_scratch(&pool, &scope, &meta, &req, None, None);
        assert!(run().unwrap().is_none());
        let ready = SlotState {
            schema_version: SCRATCH_SLOT_SCHEMA_VERSION,
            state: SlotPhase::Ready,
            scratch_subdir: meta.scratch_subdir.clone(),
            workspace_key: meta.slot_key.clone(),
            last_used_epoch_secs: now_epoch_secs(),
            compiled_scope_key: Some(scope.clone()),
        };
        persist_slot_state(&pool, &state_rel, &ready).unwrap();
        fs::remove_file(&bin).unwrap();
        assert!(run().unwrap().is_none());
        let (_ws2, res2, _tk2, _bp2) = seed_slot(&tmp.path().join("pool2"));
        let empty = capture_compiled_scratch_metadata(
            &res2.scratch,
            &BTreeSet::new(),
            &BTreeMap::new(),
            &BTreeMap::new(),
        );
        assert!(empty.unwrap().is_none());
    }

    #[cfg(unix)]
    #[test]
    fn verify_fails_closed_on_symlink_binary_and_bad_permissions() {
        use std::os::unix::fs::{PermissionsExt, symlink};
        let tmp = tempfile::tempdir().unwrap();
        let pool = tmp.path().join("pool");
        let scope = make_key('d');
        let (_ws, mut res, tk, bin) = seed_slot(&pool);
        let meta = capture_fixture(&mut res, &tk, &bin, &scope);
        let scratch_root = res.scratch.scratch_root().to_path_buf();
        drop(res);
        let req = BTreeSet::from([tk]);
        let run = || verify_and_acquire_compiled_scratch(&pool, &scope, &meta, &req, None, None);
        let outside = tmp.path().join("outside-bin");
        fs::write(&outside, vec![0x42_u8; 4096]).unwrap();
        fs::remove_file(&bin).unwrap();
        symlink(&outside, &bin).unwrap();
        assert!(run().is_err());
        fs::remove_file(&bin).unwrap();
        fs::write(&bin, vec![0x42_u8; 4096]).unwrap();
        fs::set_permissions(&scratch_root, fs::Permissions::from_mode(0o755)).unwrap();
        assert!(run().is_err());
    }
}
