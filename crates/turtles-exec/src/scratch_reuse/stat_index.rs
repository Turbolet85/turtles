//! No-follow `symlink_metadata()` stat-indexed synchronization for reusable scratch slots.
//!
//! Skips reading unchanged regular files ONLY when source and destination stats match the
//! persisted `ScratchSyncIndex` (size, mtime secs/nanos, sanitized POSIX mode, Unix ino/ctime)
//! AND the source mtime is strictly older than both the previous and current sync-start times
//! minus [`RACY_MTIME_WINDOW_SECS`]. Any miss, racy-window edit, mode change, corrupt/oversized
//! index, or confined intra-workspace file symlink falls back to byte-verified comparison.

use std::fs;
use std::io::{self, Read};
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

use tracing::warn;
#[cfg(unix)]
use turtles_model::sanitize_scratch_file_mode;
use turtles_model::{
    CacheKey, FramedHasher, PathContainmentError, SCRATCH_SYNC_INDEX_SCHEMA_VERSION,
    ScratchSyncEntry, ScratchSyncFileStat, ScratchSyncIndex, TurtlesError, WorkspaceRelPath,
    is_symlink_or_reparse, open_confined_readonly, open_confined_truncate_writable_with_mode,
};

use super::{clean_diag, remove_confined_tree};
use crate::ExecError;
use crate::cache::write_and_persist_bytes;
use crate::scratch::{
    CopyCtx, ScratchMetrics, containment, scratch_io, scratch_mirror, source_containment,
    source_file_scratch_mode,
};

pub(crate) const RACY_MTIME_WINDOW_SECS: i64 = 2;
const IO_BUF_BYTES: usize = 16 * 1024;

pub(crate) fn current_sync_started() -> (i64, u32) {
    system_time_to_epoch(SystemTime::now()).unwrap_or((0, 0))
}

pub(crate) fn system_time_to_epoch(time: SystemTime) -> Option<(i64, u32)> {
    match time.duration_since(UNIX_EPOCH) {
        Ok(d) => {
            let secs = i64::try_from(d.as_secs()).ok()?;
            Some((secs, d.subsec_nanos()))
        }
        Err(err) => {
            let d = err.duration();
            let raw_secs = i64::try_from(d.as_secs()).ok()?;
            if d.subsec_nanos() == 0 {
                Some((-raw_secs, 0))
            } else {
                Some((
                    (-raw_secs).checked_sub(1)?,
                    1_000_000_000 - d.subsec_nanos(),
                ))
            }
        }
    }
}

pub(crate) fn extract_file_stat(meta: &fs::Metadata, mode: u32) -> Option<ScratchSyncFileStat> {
    let (mtime_secs, mtime_nanos) = system_time_to_epoch(meta.modified().ok()?)?;
    #[cfg(unix)]
    let (ino, ctime_secs, ctime_nanos) = {
        use std::os::unix::fs::MetadataExt;
        let cn = meta.ctime_nsec().clamp(0, 999_999_999) as u32;
        (Some(meta.ino()), Some(meta.ctime()), Some(cn))
    };
    #[cfg(not(unix))]
    let (ino, ctime_secs, ctime_nanos) = (None, None, None);

    Some(ScratchSyncFileStat {
        len: meta.len(),
        mtime_secs,
        mtime_nanos,
        mode,
        ino,
        ctime_secs,
        ctime_nanos,
    })
}

pub(crate) fn meta_mode(meta: &fs::Metadata) -> u32 {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        meta.permissions().mode() & 0o7777
    }
    #[cfg(not(unix))]
    {
        let _ = meta;
        0o600
    }
}

pub(crate) fn is_stat_racy(
    src: &ScratchSyncFileStat,
    prev_started: (i64, u32),
    cur_started: (i64, u32),
) -> bool {
    let strictly_older_than = |ref_secs: i64, ref_nanos: u32| {
        let cutoff_secs = ref_secs.saturating_sub(RACY_MTIME_WINDOW_SECS);
        (src.mtime_secs, src.mtime_nanos) < (cutoff_secs, ref_nanos)
    };
    !(strictly_older_than(prev_started.0, prev_started.1)
        && strictly_older_than(cur_started.0, cur_started.1))
}

pub(crate) fn stat_index_rel(slot_stem: &str) -> Result<WorkspaceRelPath, ExecError> {
    WorkspaceRelPath::try_from(format!("{slot_stem}.sync-index.json")).map_err(containment)
}

pub(crate) fn stat_index_key(subtree_prefix: &str, dest_rel: &WorkspaceRelPath) -> String {
    format!("{subtree_prefix}{}", dest_rel.as_str())
}

pub(crate) struct StatSyncState {
    pub(crate) prev: ScratchSyncIndex,
    pub(crate) next: ScratchSyncIndex,
    pub(crate) prev_was_valid: bool,
}

impl StatSyncState {
    pub(crate) fn new_empty(workspace_key: CacheKey) -> Self {
        let (cur_secs, cur_nanos) = current_sync_started();
        Self {
            prev: ScratchSyncIndex::empty(workspace_key.clone(), cur_secs, cur_nanos),
            next: ScratchSyncIndex::empty(workspace_key, cur_secs, cur_nanos),
            prev_was_valid: false,
        }
    }

    pub(crate) fn load(
        pool_dir: &Path,
        index_rel: &WorkspaceRelPath,
        expected_workspace_key: &CacheKey,
        metrics: Option<&ScratchMetrics>,
    ) -> Self {
        let (cur_secs, cur_nanos) = current_sync_started();
        let next = ScratchSyncIndex::empty(expected_workspace_key.clone(), cur_secs, cur_nanos);

        let mut file = match open_confined_readonly(pool_dir, index_rel) {
            Ok(f) => f,
            Err(PathContainmentError::NotFound { .. }) => {
                return Self {
                    prev: ScratchSyncIndex::empty(
                        expected_workspace_key.clone(),
                        cur_secs,
                        cur_nanos,
                    ),
                    next,
                    prev_was_valid: false,
                };
            }
            Err(err) => {
                if let Some(m) = metrics {
                    m.note_confinement_rejected();
                }
                warn!(
                    target: "turtles_exec::scratch_reuse::stat_index",
                    path = %clean_diag(index_rel.as_str()),
                    reason = %clean_diag(&err.to_string()),
                    "stat sync index rejected; falling back to byte-verified sync"
                );
                return Self {
                    prev: ScratchSyncIndex::empty(
                        expected_workspace_key.clone(),
                        cur_secs,
                        cur_nanos,
                    ),
                    next,
                    prev_was_valid: false,
                };
            }
        };

        let parsed = ScratchSyncIndex::from_json_reader(&mut file);
        drop(file);

        match parsed {
            Ok(prev)
                if prev.schema_version == SCRATCH_SYNC_INDEX_SCHEMA_VERSION
                    && prev.workspace_key == *expected_workspace_key =>
            {
                Self {
                    prev,
                    next,
                    prev_was_valid: true,
                }
            }
            Ok(_) => {
                warn!(
                    target: "turtles_exec::scratch_reuse::stat_index",
                    path = %clean_diag(index_rel.as_str()),
                    reason = "workspace_key_mismatch",
                    "stat sync index workspace key mismatch; falling back to byte-verified sync"
                );
                Self {
                    prev: ScratchSyncIndex::empty(
                        expected_workspace_key.clone(),
                        cur_secs,
                        cur_nanos,
                    ),
                    next,
                    prev_was_valid: false,
                }
            }
            Err(err) => {
                warn!(
                    target: "turtles_exec::scratch_reuse::stat_index",
                    path = %clean_diag(index_rel.as_str()),
                    reason = %clean_diag(&err.to_string()),
                    "stat sync index invalid or oversized; falling back to byte-verified sync"
                );
                Self {
                    prev: ScratchSyncIndex::empty(
                        expected_workspace_key.clone(),
                        cur_secs,
                        cur_nanos,
                    ),
                    next,
                    prev_was_valid: false,
                }
            }
        }
    }

    pub(crate) fn persist(
        &self,
        pool_dir: &Path,
        index_rel: &WorkspaceRelPath,
    ) -> Result<(), ExecError> {
        persist_sync_index(pool_dir, index_rel, &self.next)
    }
}

pub(crate) fn persist_sync_index(
    pool_dir: &Path,
    index_rel: &WorkspaceRelPath,
    index: &ScratchSyncIndex,
) -> Result<(), ExecError> {
    let payload = match index.to_json_bytes() {
        Ok(b) => b,
        Err(err) => return Err(ExecError::Model(TurtlesError::Schema(err))),
    };
    let abs = index_rel.to_confined_path(pool_dir);
    if let Ok(meta) = fs::symlink_metadata(&abs)
        && is_symlink_or_reparse(&meta)
    {
        return Err(scratch_mirror(format!(
            "symlink or reparse point rejected at '{}'",
            index_rel.as_str()
        )));
    }
    if let Err(err) = write_and_persist_bytes(pool_dir, &abs, &payload) {
        return Err(scratch_io(index_rel.as_str(), &err));
    }
    Ok(())
}

pub(super) fn compare_and_hash_source(
    src: &mut fs::File,
    dst: &mut fs::File,
) -> io::Result<(bool, CacheKey)> {
    let mut hasher = FramedHasher::new("turtles:scratch-file-content:v1");
    let mut buf_a = [0u8; IO_BUF_BYTES];
    let mut buf_b = [0u8; IO_BUF_BYTES];
    let mut same = true;
    loop {
        let n_a = read_chunk(src, &mut buf_a)?;
        if n_a > 0 {
            hasher.update_bytes(&buf_a[..n_a]);
        }
        if same {
            let n_b = read_chunk(dst, &mut buf_b)?;
            if n_a != n_b || buf_a[..n_a] != buf_b[..n_b] {
                same = false;
            }
        }
        if n_a == 0 {
            break;
        }
    }
    Ok((same, hasher.finalize_cache_key()))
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

pub(super) fn can_use_stat_hit(
    entry: &ScratchSyncEntry,
    src_stat: &ScratchSyncFileStat,
    dst_stat: &ScratchSyncFileStat,
    prev_started: (i64, u32),
    cur_started: (i64, u32),
) -> bool {
    let expected_dst_mode = {
        #[cfg(unix)]
        {
            sanitize_scratch_file_mode(src_stat.mode)
        }
        #[cfg(not(unix))]
        {
            dst_stat.mode
        }
    };
    entry.src == *src_stat
        && entry.dst == *dst_stat
        && dst_stat.mode == expected_dst_mode
        && !is_stat_racy(src_stat, prev_started, cur_started)
}

pub(crate) fn copy_and_hash(src: &mut fs::File, dst: &mut fs::File) -> io::Result<(u64, CacheKey)> {
    let mut hasher = FramedHasher::new("turtles:scratch-file-content:v1");
    let mut buf = [0u8; IO_BUF_BYTES];
    let mut copied = 0u64;
    loop {
        let n = read_chunk(src, &mut buf)?;
        if n == 0 {
            break;
        }
        hasher.update_bytes(&buf[..n]);
        io::Write::write_all(dst, &buf[..n])?;
        copied = copied.saturating_add(n as u64);
    }
    Ok((copied, hasher.finalize_cache_key()))
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn sync_single_file_indexed(
    source_root: &Path,
    dest_root: &Path,
    src_rel: &WorkspaceRelPath,
    dest_rel: &WorkspaceRelPath,
    src_meta: &fs::Metadata,
    is_source_symlink: bool,
    subtree_prefix: &str,
    mut stat_sync: Option<&mut StatSyncState>,
    ctx: &mut CopyCtx<'_>,
) -> Result<(), ExecError> {
    let dest_abs = dest_rel.to_confined_path(dest_root);
    let src_len = src_meta.len();
    let key = stat_index_key(subtree_prefix, dest_rel);

    let mut dst_regular_meta: Option<fs::Metadata> = None;
    match fs::symlink_metadata(&dest_abs) {
        Ok(dst_meta) => {
            if is_symlink_or_reparse(&dst_meta) {
                if let Some(m) = ctx.metrics {
                    m.note_confinement_rejected();
                }
                return Err(scratch_mirror(format!(
                    "symlink or reparse point rejected at '{}'",
                    dest_rel.as_str()
                )));
            }
            if dst_meta.file_type().is_dir() {
                remove_confined_tree(&dest_abs, dest_root, ctx.metrics)?;
            } else if dst_meta.file_type().is_file() {
                dst_regular_meta = Some(dst_meta);
            }
        }
        Err(err) if err.kind() == io::ErrorKind::NotFound => {}
        Err(err) => return Err(scratch_io(dest_rel.as_str(), &err)),
    }

    // Never blind-skip confined intra-workspace file symlinks; only regular files qualify.
    if !is_source_symlink
        && let Some(ref dst_meta) = dst_regular_meta
        && let Some(state_mut) = stat_sync.as_deref_mut()
        && state_mut.prev_was_valid
        && let Some(cached) = state_mut.prev.entries.get(&key).cloned()
        && let Some(src_stat) = extract_file_stat(src_meta, meta_mode(src_meta))
        && let Some(dst_stat) = extract_file_stat(dst_meta, meta_mode(dst_meta))
        && can_use_stat_hit(
            &cached,
            &src_stat,
            &dst_stat,
            (
                state_mut.prev.sync_started_secs,
                state_mut.prev.sync_started_nanos,
            ),
            (
                state_mut.next.sync_started_secs,
                state_mut.next.sync_started_nanos,
            ),
        )
    {
        ctx.stats.stat_index_hits += 1;
        ctx.stats.source_bytes += src_len;
        ctx.stats.scratch_bytes += src_len;
        state_mut.next.entries.insert(key, cached);
        return Ok(());
    }

    ctx.stats.stat_index_misses += 1;
    let mut needs_write = true;
    let mut cached_hash: Option<CacheKey> = None;

    if let Some(ref dst_meta) = dst_regular_meta
        && dst_meta.len() == src_len
    {
        let mut src = match open_confined_readonly(source_root, src_rel) {
            Ok(f) => f,
            Err(err) => return Err(source_containment(source_root, src_rel, ctx, err)),
        };
        let mut dst = open_confined_readonly(dest_root, dest_rel).map_err(containment)?;
        let expected_mode = match source_file_scratch_mode(&src) {
            Ok(m) => m,
            Err(err) => return Err(scratch_io(dest_rel.as_str(), &err)),
        };
        let mode_matches = match super::scratch_mode_matches(&dst, expected_mode) {
            Ok(m) => m,
            Err(err) => return Err(scratch_io(dest_rel.as_str(), &err)),
        };
        if mode_matches {
            let (same, digest) = match compare_and_hash_source(&mut src, &mut dst) {
                Ok(v) => v,
                Err(err) => return Err(scratch_io(dest_rel.as_str(), &err)),
            };
            cached_hash = Some(digest);
            if same {
                needs_write = false;
            }
        }
    }

    let content_blake3 = if needs_write {
        let mut src = match open_confined_readonly(source_root, src_rel) {
            Ok(f) => f,
            Err(err) => return Err(source_containment(source_root, src_rel, ctx, err)),
        };
        let file_mode = match source_file_scratch_mode(&src) {
            Ok(m) => m,
            Err(err) => return Err(scratch_io(dest_rel.as_str(), &err)),
        };
        let mut dst = open_confined_truncate_writable_with_mode(dest_root, dest_rel, file_mode)
            .map_err(containment)?;
        let copied_digest = if let Some(digest) = cached_hash {
            let copied = match io::copy(&mut src, &mut dst) {
                Ok(n) => n,
                Err(err) => return Err(scratch_io(dest_rel.as_str(), &err)),
            };
            (copied, digest)
        } else {
            match copy_and_hash(&mut src, &mut dst) {
                Ok(v) => v,
                Err(err) => return Err(scratch_io(dest_rel.as_str(), &err)),
            }
        };
        ctx.stats.files_copied += 1;
        ctx.stats.source_bytes += src_len;
        ctx.stats.scratch_bytes += copied_digest.0;
        copied_digest.1
    } else {
        ctx.stats.source_bytes += src_len;
        ctx.stats.scratch_bytes += src_len;
        cached_hash.expect("unchanged file always computed digest during compare_and_hash_source")
    };

    if let Some(state_mut) = stat_sync {
        if !is_source_symlink
            && let Ok(dst_after) = fs::symlink_metadata(&dest_abs)
            && !is_symlink_or_reparse(&dst_after)
            && dst_after.file_type().is_file()
            && let Some(src_stat) = extract_file_stat(src_meta, meta_mode(src_meta))
            && let Some(dst_stat) = extract_file_stat(&dst_after, meta_mode(&dst_after))
        {
            state_mut.next.entries.insert(
                key,
                ScratchSyncEntry {
                    src: src_stat,
                    dst: dst_stat,
                    content_blake3,
                },
            );
        } else {
            state_mut.next.entries.remove(&key);
        }
    }

    Ok(())
}

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
mod tests {
    use std::fs;
    use std::path::Path;
    use std::time::{Duration, SystemTime, UNIX_EPOCH};

    use opentelemetry::metrics::MeterProvider as _;
    use opentelemetry_sdk::metrics::SdkMeterProvider;
    use turtles_model::{CacheKey, ScratchSyncIndex, WorkspaceRelPath};

    use super::{
        RACY_MTIME_WINDOW_SECS, StatSyncState, extract_file_stat, is_stat_racy, meta_mode,
        persist_sync_index, stat_index_key, stat_index_rel, sync_single_file_indexed,
        system_time_to_epoch,
    };
    use crate::ExecError;
    use crate::scratch::{CopyCtx, ScratchMetrics, ScratchOptions, ScratchStats};

    fn age_file(path: &Path, secs_ago: u64) {
        let old = SystemTime::now() - Duration::from_secs(secs_ago);
        let f = fs::OpenOptions::new().write(true).open(path).unwrap();
        f.set_modified(old).unwrap();
    }

    fn key(ch: char) -> CacheKey {
        CacheKey::try_from(ch.to_string().repeat(64)).unwrap()
    }

    fn mk_opts() -> ScratchOptions {
        ScratchOptions::default()
    }

    fn run_sync(
        src: &Path,
        dst: &Path,
        rel: &WorkspaceRelPath,
        is_symlink: bool,
        state: &mut StatSyncState,
        metrics: Option<&ScratchMetrics>,
    ) -> Result<ScratchStats, ExecError> {
        let opts = mk_opts();
        let mut stats = ScratchStats::default();
        let mut ctx = CopyCtx {
            options: &opts,
            stats: &mut stats,
            metrics,
        };
        let meta = fs::symlink_metadata(rel.to_confined_path(src)).unwrap();
        sync_single_file_indexed(
            src,
            dst,
            rel,
            rel,
            &meta,
            is_symlink,
            "ws/",
            Some(state),
            &mut ctx,
        )?;
        Ok(stats)
    }

    #[test]
    fn stat_index_hit_miss_racy_window_and_epoch_helpers() {
        let base = tempfile::tempdir().unwrap();
        let (src, dst, pool) = (
            base.path().join("src"),
            base.path().join("dst"),
            base.path().join("pool"),
        );
        fs::create_dir_all(&src).unwrap();
        fs::create_dir_all(&dst).unwrap();
        fs::create_dir_all(&pool).unwrap();

        let rel = WorkspaceRelPath::try_from("lib.rs").unwrap();
        let src_file = src.join("lib.rs");
        fs::write(&src_file, b"pub fn a() -> i32 { 1 }\n").unwrap();
        age_file(&src_file, 10);

        let wk = key('a');
        let idx_rel = stat_index_rel("slot-0123456789abcdef").unwrap();
        assert_eq!(stat_index_key("ws/", &rel), "ws/lib.rs");
        assert_eq!(stat_index_key("sib/dep/", &rel), "sib/dep/lib.rs");
        assert_eq!(
            system_time_to_epoch(UNIX_EPOCH - Duration::new(2, 250_000_000)),
            Some((-3, 750_000_000))
        );
        assert_eq!(
            system_time_to_epoch(UNIX_EPOCH - Duration::new(2, 0)),
            Some((-2, 0))
        );

        // 1. Cold sync -> miss + copy + persist.
        let mut state = StatSyncState::load(&pool, &idx_rel, &wk, None);
        assert!(!state.prev_was_valid);
        let stats = run_sync(&src, &dst, &rel, false, &mut state, None).unwrap();
        assert_eq!(
            (
                stats.stat_index_misses,
                stats.stat_index_hits,
                stats.files_copied
            ),
            (1, 0, 1)
        );
        state.persist(&pool, &idx_rel).unwrap();

        let dst_file = dst.join("lib.rs");
        age_file(&dst_file, 10);
        let dst_mtime_before = fs::symlink_metadata(&dst_file).unwrap().modified().unwrap();
        let mut reloaded = StatSyncState::load(&pool, &idx_rel, &wk, None);
        assert!(reloaded.prev_was_valid);
        let src_meta = fs::symlink_metadata(&src_file).unwrap();
        let dst_meta = fs::symlink_metadata(&dst_file).unwrap();
        let entry = reloaded.prev.entries.get_mut("ws/lib.rs").unwrap();
        entry.src = extract_file_stat(&src_meta, meta_mode(&src_meta)).unwrap();
        entry.dst = extract_file_stat(&dst_meta, meta_mode(&dst_meta)).unwrap();
        persist_sync_index(&pool, &idx_rel, &reloaded.prev).unwrap();

        // 2. Warm sync on aged unchanged file -> stat-index HIT, zero copies, mtime preserved.
        let mut state2 = StatSyncState::load(&pool, &idx_rel, &wk, None);
        let stats2 = run_sync(&src, &dst, &rel, false, &mut state2, None).unwrap();
        assert_eq!(
            (
                stats2.stat_index_hits,
                stats2.stat_index_misses,
                stats2.files_copied
            ),
            (1, 0, 0)
        );
        assert_eq!(
            fs::symlink_metadata(&dst_file).unwrap().modified().unwrap(),
            dst_mtime_before
        );

        // 3. Same-tick/same-size edit inside racy window -> MISS and rewrite!
        let saved_mtime = src_meta.modified().unwrap();
        fs::write(&src_file, b"pub fn a() -> i32 { 2 }\n").unwrap();
        let now = SystemTime::now();
        fs::OpenOptions::new()
            .write(true)
            .open(&src_file)
            .unwrap()
            .set_modified(now)
            .unwrap();
        let racy_meta = fs::symlink_metadata(&src_file).unwrap();
        let racy_stat = extract_file_stat(&racy_meta, meta_mode(&racy_meta)).unwrap();
        let cur_epoch = system_time_to_epoch(now).unwrap();
        assert!(is_stat_racy(&racy_stat, cur_epoch, cur_epoch));
        assert!(!is_stat_racy(
            &racy_stat,
            (cur_epoch.0 + RACY_MTIME_WINDOW_SECS + 1, cur_epoch.1),
            (cur_epoch.0 + RACY_MTIME_WINDOW_SECS + 1, cur_epoch.1),
        ));
        let mut state3 = StatSyncState::load(&pool, &idx_rel, &wk, None);
        let stats3 = run_sync(&src, &dst, &rel, false, &mut state3, None).unwrap();
        assert_eq!((stats3.stat_index_misses, stats3.files_copied), (1, 1));
        assert!(fs::read_to_string(&dst_file).unwrap().contains("{ 2 }"));

        // 4. Same content & mode on miss -> does NOT rewrite dst (preserves mtime).
        fs::OpenOptions::new()
            .write(true)
            .open(&src_file)
            .unwrap()
            .set_modified(saved_mtime)
            .unwrap();
        let dst_mtime_after_edit = fs::symlink_metadata(&dst_file).unwrap().modified().unwrap();
        let mut state4 = StatSyncState::new_empty(wk);
        let stats4 = run_sync(&src, &dst, &rel, false, &mut state4, None).unwrap();
        assert_eq!((stats4.stat_index_misses, stats4.files_copied), (1, 0));
        assert_eq!(
            fs::symlink_metadata(&dst_file).unwrap().modified().unwrap(),
            dst_mtime_after_edit
        );
    }

    #[test]
    fn stat_index_corrupt_wrong_key_oversized_and_confinement_fallbacks() {
        let base = tempfile::tempdir().unwrap();
        let (pool, src, dst) = (
            base.path().join("pool"),
            base.path().join("src"),
            base.path().join("dst"),
        );
        fs::create_dir_all(&pool).unwrap();
        fs::create_dir_all(&src).unwrap();
        fs::create_dir_all(&dst).unwrap();

        let provider = SdkMeterProvider::builder().build();
        let metrics = ScratchMetrics::new(&provider.meter("turtles-exec"));
        let wk = key('1');
        let idx_rel = stat_index_rel("slot-deadbeef00001111").unwrap();
        let idx_abs = idx_rel.to_confined_path(&pool);

        fs::write(&idx_abs, b"{broken").unwrap();
        assert!(!StatSyncState::load(&pool, &idx_rel, &wk, Some(&metrics)).prev_was_valid);

        let wrong = ScratchSyncIndex::empty(key('2'), 1, 0);
        persist_sync_index(&pool, &idx_rel, &wrong).unwrap();
        assert!(!StatSyncState::load(&pool, &idx_rel, &wk, Some(&metrics)).prev_was_valid);

        fs::write(
            &idx_abs,
            format!(
                "{{\"schema_version\":1,\"workspace_key\":\"{}\",\"sync_started_secs\":1,\"sync_started_nanos\":0,\"extra\":true}}\n",
                wk.as_str()
            ),
        )
        .unwrap();
        assert!(!StatSyncState::load(&pool, &idx_rel, &wk, Some(&metrics)).prev_was_valid);

        fs::remove_file(&idx_abs).unwrap();
        fs::create_dir_all(&idx_abs).unwrap();
        assert!(!StatSyncState::load(&pool, &idx_rel, &wk, Some(&metrics)).prev_was_valid);
        fs::remove_dir(&idx_abs).unwrap();

        // Destination replaced by directory -> removed cleanly and replaced with regular file.
        let rel = WorkspaceRelPath::try_from("item.rs").unwrap();
        let src_file = src.join("item.rs");
        fs::write(&src_file, b"pub fn x() {}\n").unwrap();
        fs::create_dir_all(dst.join("item.rs/nested")).unwrap();
        let mut state = StatSyncState::new_empty(wk.clone());
        run_sync(&src, &dst, &rel, false, &mut state, Some(&metrics)).unwrap();
        assert!(dst.join("item.rs").is_file());

        // Source flagged as confined symlink -> never blind-skips, removes from next index.
        let stats_sym = run_sync(&src, &dst, &rel, true, &mut state, Some(&metrics)).unwrap();
        assert_eq!(
            (stats_sym.stat_index_hits, stats_sym.stat_index_misses),
            (0, 1)
        );
        assert!(!state.next.entries.contains_key("ws/item.rs"));

        #[cfg(unix)]
        {
            use std::os::unix::fs::{PermissionsExt, symlink};
            let outside = base.path().join("outside.txt");
            fs::write(&outside, b"secret").unwrap();

            symlink(&outside, &idx_abs).unwrap();
            assert!(!StatSyncState::load(&pool, &idx_rel, &wk, Some(&metrics)).prev_was_valid);
            assert!(matches!(
                persist_sync_index(&pool, &idx_rel, &wrong),
                Err(ExecError::ScratchMirror { .. })
            ));
            fs::remove_file(&idx_abs).unwrap();

            fs::remove_file(dst.join("item.rs")).unwrap();
            symlink(&outside, dst.join("item.rs")).unwrap();
            assert!(matches!(
                run_sync(&src, &dst, &rel, false, &mut state, Some(&metrics)),
                Err(ExecError::ScratchMirror { .. })
            ));
            fs::remove_file(dst.join("item.rs")).unwrap();

            // Mode change 0644 -> 0755 on identical bytes triggers miss and rewrite.
            let mode_file = src.join("script.sh");
            let mode_rel = WorkspaceRelPath::try_from("script.sh").unwrap();
            fs::write(&mode_file, b"#!/bin/sh\n").unwrap();
            fs::set_permissions(&mode_file, fs::Permissions::from_mode(0o644)).unwrap();
            age_file(&mode_file, 10);
            let mut mstate = StatSyncState::new_empty(wk);
            assert_eq!(
                run_sync(&src, &dst, &mode_rel, false, &mut mstate, None)
                    .unwrap()
                    .files_copied,
                1
            );
            fs::set_permissions(&mode_file, fs::Permissions::from_mode(0o755)).unwrap();
            age_file(&mode_file, 10);
            assert_eq!(
                run_sync(&src, &dst, &mode_rel, false, &mut mstate, None)
                    .unwrap()
                    .files_copied,
                1
            );
            assert_eq!(
                fs::symlink_metadata(dst.join("script.sh"))
                    .unwrap()
                    .permissions()
                    .mode()
                    & 0o777,
                0o755
            );
        }
    }
}
