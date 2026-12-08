use std::collections::BTreeMap;
use std::fs;
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use tempfile::NamedTempFile;
use tracing::{info, info_span, warn};
use turtles_model::{
    CACHE_ENTRY_SCHEMA_VERSION, CacheCorruptError, CacheEntry, CacheKey, MAX_CACHE_SHARD_BYTES,
    MAX_CONFIG_BYTES, PathContainmentError, ReadBoundedError, Rfc3339Utc, SchemaError,
    TurtlesError, WorkspaceRelPath, create_confined_dir_all, ensure_confined_cache_gitignore,
    is_symlink_or_reparse, open_confined_append, open_confined_lock_file, open_confined_readonly,
    read_bounded, validate_no_symlink_components,
};

use super::keys::{CacheKeyBasis, KEY_BASIS_LOCK_REL, KEY_BASIS_REL};
use super::{
    CACHE_V1_SUBDIR, COMPACTION_BLOAT_FACTOR, COMPACTION_MIN_LINES, CacheMetrics,
    CacheShardDescriptor, clean_diag,
};
use crate::{ExecError, os_type_label};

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
    pub(super) const fn skipped() -> Self {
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

    pub(super) fn load_key_basis(&self) -> Result<Option<CacheKeyBasis>, ExecError> {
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

    pub(super) fn persist_key_basis(&self, basis: &CacheKeyBasis) -> Result<(), ExecError> {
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

fn write_line_and_len(file: &mut fs::File, json_line: &str) -> io::Result<u64> {
    file.write_all(json_line.as_bytes())?;
    file.write_all(b"\n")?;
    file.flush()?;
    Ok(file.metadata()?.len())
}

pub(super) fn write_and_persist_compacted(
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

pub(super) fn current_utc_rfc3339() -> Rfc3339Utc {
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

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
mod tests {
    use std::collections::BTreeMap;
    use std::fs;
    #[cfg(unix)]
    use std::path::PathBuf;

    use opentelemetry::metrics::MeterProvider as _;
    use opentelemetry_sdk::metrics::SdkMeterProvider;
    use opentelemetry_sdk::metrics::reader::MetricReader as _;
    use turtles_model::{
        CacheEntry, CacheKey, MAX_CACHE_SHARD_BYTES, MAX_CONFIG_BYTES, MAX_NDJSON_LINE_BYTES,
        PathContainmentError, TurtlesError, Verdict, WorkspaceRelPath,
    };

    use super::{VerdictCacheStore, write_and_persist_compacted};
    use crate::ExecError;
    use crate::cache::keys::CacheKeyBasis;
    use crate::cache::tests::{
        TestManualReader, collect_counter_sum, make_metrics_pair, sample_entry,
    };
    use crate::cache::{
        CACHE_FORMAT_VERSION, COMPACTION_BLOAT_FACTOR, COMPACTION_MIN_LINES, CacheMetrics,
        CacheShardDescriptor,
    };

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
            sparse.set_len(MAX_CACHE_SHARD_BYTES as u64 + 1).unwrap();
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
            big_basis.set_len(MAX_CONFIG_BYTES as u64 + 1).unwrap();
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
                write_and_persist_compacted(&dir.path().join("missing"), &shard_abs, &entries)
                    .unwrap_err()
                    .0,
                "compaction_temp_create_failed"
            );
            assert_eq!(
                write_and_persist_compacted(store.v1_dir(), &shard_abs, &entries)
                    .unwrap_err()
                    .0,
                "compaction_serialize_failed"
            );
            entries.clear();
            let valid = sample_entry('e', Verdict::Missed);
            entries.insert(valid.cache_key.clone(), valid.clone());
            fs::create_dir_all(&shard_abs).unwrap();
            assert_eq!(
                write_and_persist_compacted(store.v1_dir(), &shard_abs, &entries)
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
        let provider = SdkMeterProvider::builder()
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
