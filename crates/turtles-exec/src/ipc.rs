//! Runner-side IPC boundary for confined baseline reach files, scoped child
//! process environments, and read-only `RUSTFLAGS` BLAKE3 hashing.

use std::collections::BTreeSet;
use std::env::{self, VarError};
use std::ffi::OsString;
use std::fs::{self, OpenOptions};
use std::path::{Path, PathBuf};
use std::process::Command;

use tracing::info_span;
use turtles_model::{
    CacheKey, DEFAULT_MAX_DIAGNOSTIC_BYTES, MAX_REACH_FILE_BYTES, MAX_WORKSPACE_MUTANT_SITES,
    MutantId, PathContainmentError, ReadBoundedError, WorkspaceRelPath, create_confined_dir_all,
    encoded_rustflags_blake3, is_symlink_or_reparse, open_confined_readonly, read_bounded_utf8,
    sanitize_diagnostic_with_paths,
};

use crate::worker_tmp::{TEMP_ENV, TMP_ENV, TMPDIR_ENV};
use crate::{ExecError, ScratchWorkspace, os_type_label};

pub const MUTANT_ID_ENV: &str = "TURTLES_MUTANT_ID";
pub const REACH_OUT_ENV: &str = "TURTLES_REACH_OUT";
pub const DIVERGENCE_OUT_ENV: &str = "TURTLES_DIVERGENCE_OUT";
pub const REACH_RUNNER_PID_ENV: &str = "TURTLES_REACH_RUNNER_PID";
pub const REACH_TEST_EXE_ENV: &str = "TURTLES_REACH_TEST_EXE";
pub const REACH_DIR_REL: &str = "reach";
pub const CARGO_ENCODED_RUSTFLAGS_ENV: &str = "CARGO_ENCODED_RUSTFLAGS";
pub const RUSTFLAGS_ENV: &str = "RUSTFLAGS";
pub const RUNTIME_STDERR_PREFIX: &str = "turtles-runtime: ";
pub const RUNTIME_IPC_EXIT_CODE: i32 = 101;

/// Ambient OpenTelemetry / W3C Trace Context variables explicitly stripped from
/// child test processes so target binaries never inherit runner trace context.
pub const STRIPPED_OTEL_ENV_VARS: [&str; 5] = [
    "traceparent",
    "tracestate",
    "OTEL_EXPORTER_OTLP_ENDPOINT",
    "OTEL_RESOURCE_ATTRIBUTES",
    "OTEL_SERVICE_NAME",
];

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
const FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;

/// Confined `0700` `<scratch_root>/reach` directory hosting pre-created `0600`
/// baseline reach files.
#[derive(Debug, Clone)]
pub struct ReachDir {
    scratch_root: PathBuf,
    path: PathBuf,
}

impl ReachDir {
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Atomically pre-creates a `0600` reach file inside `<scratch_root>/reach`
    /// and closes the file handle before returning so child processes on all
    /// platforms (including Windows) can open it for append without sharing errors.
    pub fn create_reach_file(&self, file_name: &str) -> Result<ReachFileHandle, ExecError> {
        let _span = info_span!("exec.ipc.create_reach_file", "os.type" = os_type_label()).entered();
        let (rel_path, path) = self.create_confined_file(file_name, "reach")?;
        Ok(ReachFileHandle {
            scratch_root: self.scratch_root.clone(),
            rel_path,
            path,
        })
    }

    /// Atomically pre-creates a `0600` baseline divergence file inside `<scratch_root>/reach`
    /// and closes the file handle before returning so child processes can append cleanly.
    pub fn create_divergence_file(
        &self,
        file_name: &str,
    ) -> Result<DivergenceFileHandle, ExecError> {
        let _span = info_span!(
            "exec.ipc.create_divergence_file",
            "os.type" = os_type_label()
        )
        .entered();
        let (rel_path, path) = self.create_confined_file(file_name, "divergence")?;
        Ok(DivergenceFileHandle {
            scratch_root: self.scratch_root.clone(),
            rel_path,
            path,
        })
    }

    fn create_confined_file(
        &self,
        file_name: &str,
        kind_label: &'static str,
    ) -> Result<(WorkspaceRelPath, PathBuf), ExecError> {
        let single_seg = match WorkspaceRelPath::try_from(file_name) {
            Ok(seg) => seg,
            Err(err) => return Err(ipc_err(format!("invalid {kind_label} file name: {err}"))),
        };
        if single_seg.parent().is_some() {
            return Err(ipc_err(format!(
                "{kind_label} file name must be a single path segment"
            )));
        }

        verify_reach_dir_confined(&self.path)?;

        let rel_path = match WorkspaceRelPath::try_from(format!("{REACH_DIR_REL}/{single_seg}")) {
            Ok(rel) => rel,
            Err(err) => {
                return Err(ipc_err(format!(
                    "invalid confined {kind_label} file path: {err}"
                )));
            }
        };
        let target = rel_path.to_confined_path(&self.scratch_root);

        let mut opts = OpenOptions::new();
        opts.write(true).create_new(true);

        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600).custom_flags(O_NOFOLLOW);
        }

        #[cfg(windows)]
        {
            use std::os::windows::fs::OpenOptionsExt;
            opts.custom_flags(FILE_FLAG_OPEN_REPARSE_POINT);
        }

        let file = match opts.open(&target) {
            Ok(file) => file,
            Err(err) => return Err(scratch_io_err(rel_path.as_str(), &err)),
        };

        let meta = match file.metadata() {
            Ok(meta) => meta,
            Err(err) => return Err(scratch_io_err(rel_path.as_str(), &err)),
        };
        if is_symlink_or_reparse(&meta) || !meta.file_type().is_file() {
            return Err(ipc_err(format!(
                "created {kind_label} file failed regular-file confinement check"
            )));
        }

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = meta.permissions().mode() & 0o777;
            if mode != 0o600 {
                return Err(ipc_err(format!(
                    "created {kind_label} file permissions were {mode:#o}, expected 0600"
                )));
            }
        }

        drop(file);
        Ok((rel_path, target))
    }
}

/// Handle to a pre-created `0600` baseline reach file inside `<scratch_root>/reach`.
#[derive(Debug, Clone)]
pub struct ReachFileHandle {
    scratch_root: PathBuf,
    rel_path: WorkspaceRelPath,
    path: PathBuf,
}

impl ReachFileHandle {
    pub fn path(&self) -> &Path {
        &self.path
    }

    pub fn rel_path(&self) -> &WorkspaceRelPath {
        &self.rel_path
    }

    pub fn read_reached(&self, max_mutant_id: u32) -> Result<BTreeSet<MutantId>, ExecError> {
        read_reach_file(&self.scratch_root, &self.rel_path, max_mutant_id)
    }
}

/// Handle to a pre-created `0600` baseline divergence file inside `<scratch_root>/reach`.
#[derive(Debug, Clone)]
pub struct DivergenceFileHandle {
    scratch_root: PathBuf,
    rel_path: WorkspaceRelPath,
    path: PathBuf,
}

impl DivergenceFileHandle {
    pub fn path(&self) -> &Path {
        &self.path
    }

    pub fn rel_path(&self) -> &WorkspaceRelPath {
        &self.rel_path
    }

    pub fn read_diverged(&self, max_mutant_id: u32) -> Result<DivergenceReadOutcome, ExecError> {
        read_divergence_file(&self.scratch_root, &self.rel_path, max_mutant_id)
    }
}

/// Result of reading a confined baseline divergence IPC file.
///
/// Confinement/symlink/mode violations fail closed as fatal `Err(ExecError::IpcContract)` (exit 1),
/// while malformed, truncated, out-of-range, non-UTF-8, or oversized payloads return
/// [`DivergenceReadOutcome::FallbackFullExec`] so the runner never fails open to `not_infected`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DivergenceReadOutcome {
    Parsed {
        sink_initialized: bool,
        diverged: BTreeSet<MutantId>,
    },
    FallbackFullExec {
        reason: &'static str,
    },
}

/// Creates (or validates) the confined `0700` `<scratch_root>/reach` directory.
pub fn ensure_reach_dir(scratch: &ScratchWorkspace) -> Result<ReachDir, ExecError> {
    let _span = info_span!("exec.ipc.ensure_reach_dir", "os.type" = os_type_label()).entered();

    let rel = WorkspaceRelPath::try_from(REACH_DIR_REL).map_err(ipc_containment)?;
    let dir_path =
        create_confined_dir_all(scratch.scratch_root(), &rel).map_err(ipc_containment)?;

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if let Err(err) = fs::set_permissions(&dir_path, fs::Permissions::from_mode(0o700)) {
            return Err(scratch_io_err(rel.as_str(), &err));
        }
    }

    verify_reach_dir_confined(&dir_path)?;

    Ok(ReachDir {
        scratch_root: scratch.scratch_root().to_path_buf(),
        path: dir_path,
    })
}

/// Reads and strictly validates a confined baseline reach file under `scratch_root`
/// with a fail-closed `16 MiB` (`MAX_REACH_FILE_BYTES`) cap.
pub fn read_reach_file(
    scratch_root: &Path,
    rel_path: &WorkspaceRelPath,
    max_mutant_id: u32,
) -> Result<BTreeSet<MutantId>, ExecError> {
    let _span = info_span!("exec.ipc.read_reach_file", "os.type" = os_type_label()).entered();

    if max_mutant_id > MAX_WORKSPACE_MUTANT_SITES {
        return Err(ExecError::IpcContract {
            detail: format!(
                "max_mutant_id {max_mutant_id} exceeds MAX_WORKSPACE_MUTANT_SITES ({MAX_WORKSPACE_MUTANT_SITES})"
            ),
        });
    }

    let Some(parent_rel) = rel_path.parent() else {
        return Err(ipc_err("reach file must reside in a confined subdirectory"));
    };
    let parent_path = parent_rel.to_confined_path(scratch_root);
    verify_reach_dir_confined(&parent_path)?;

    let mut file = open_confined_readonly(scratch_root, rel_path).map_err(ipc_containment)?;

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let meta = match file.metadata() {
            Ok(meta) => meta,
            Err(err) => return Err(scratch_io_err(rel_path.as_str(), &err)),
        };
        let mode = meta.permissions().mode() & 0o777;
        if mode != 0o600 {
            return Err(ipc_err(format!(
                "reach file permissions were {mode:#o}, expected 0600"
            )));
        }
    }

    let text = match read_bounded_utf8(&mut file, MAX_REACH_FILE_BYTES) {
        Ok(text) => text,
        Err(err) => return Err(map_reach_bounded_err(rel_path, err)),
    };

    parse_reach_contents(&text, max_mutant_id)
}

/// Reads and validates a confined baseline divergence file under `scratch_root`
/// with a `16 MiB` (`MAX_REACH_FILE_BYTES`) cap. Confinement/symlink/mode errors
/// fail closed with `Err(ExecError::IpcContract)` (exit 1), whereas malformed,
/// truncated, out-of-range, non-UTF-8, or oversized payloads fail closed to
/// [`DivergenceReadOutcome::FallbackFullExec`].
pub fn read_divergence_file(
    scratch_root: &Path,
    rel_path: &WorkspaceRelPath,
    max_mutant_id: u32,
) -> Result<DivergenceReadOutcome, ExecError> {
    let _span = info_span!("exec.ipc.read_divergence_file", "os.type" = os_type_label()).entered();

    if max_mutant_id > MAX_WORKSPACE_MUTANT_SITES {
        return Err(ExecError::IpcContract {
            detail: format!(
                "max_mutant_id {max_mutant_id} exceeds MAX_WORKSPACE_MUTANT_SITES ({MAX_WORKSPACE_MUTANT_SITES})"
            ),
        });
    }

    let Some(parent_rel) = rel_path.parent() else {
        return Err(ipc_err(
            "divergence file must reside in a confined subdirectory",
        ));
    };
    let parent_path = parent_rel.to_confined_path(scratch_root);
    verify_reach_dir_confined(&parent_path)?;

    let mut file = open_confined_readonly(scratch_root, rel_path).map_err(ipc_containment)?;

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let meta = match file.metadata() {
            Ok(meta) => meta,
            Err(err) => return Err(scratch_io_err(rel_path.as_str(), &err)),
        };
        let mode = meta.permissions().mode() & 0o777;
        if mode != 0o600 {
            return Err(ipc_err(format!(
                "divergence file permissions were {mode:#o}, expected 0600"
            )));
        }
    }

    let text = match read_bounded_utf8(&mut file, MAX_REACH_FILE_BYTES) {
        Ok(text) => text,
        Err(ReadBoundedError::LimitExceeded { .. }) => {
            return Ok(DivergenceReadOutcome::FallbackFullExec {
                reason: "divergence_file_size_cap_exceeded",
            });
        }
        Err(ReadBoundedError::InvalidUtf8) => {
            return Ok(DivergenceReadOutcome::FallbackFullExec {
                reason: "divergence_file_invalid_utf8",
            });
        }
        Err(ReadBoundedError::Io { kind }) => {
            return Err(ExecError::ScratchIo {
                path: rel_path.as_str().to_owned(),
                kind,
            });
        }
    };

    Ok(parse_divergence_contents(&text, max_mutant_id))
}

fn parse_divergence_contents(text: &str, max_mutant_id: u32) -> DivergenceReadOutcome {
    if text.is_empty() {
        return DivergenceReadOutcome::Parsed {
            sink_initialized: false,
            diverged: BTreeSet::new(),
        };
    }

    let Some(body) = text.strip_suffix('\n') else {
        return DivergenceReadOutcome::FallbackFullExec {
            reason: "divergence_file_truncated_line",
        };
    };

    let mut sink_initialized = false;
    let mut diverged = BTreeSet::new();
    for line in body.split('\n') {
        if line.is_empty() {
            return DivergenceReadOutcome::FallbackFullExec {
                reason: "divergence_file_empty_line",
            };
        }
        if line == "0" {
            sink_initialized = true;
            continue;
        }
        if line.starts_with('0') || !line.bytes().all(|b| b.is_ascii_digit()) {
            return DivergenceReadOutcome::FallbackFullExec {
                reason: "divergence_file_non_canonical_id",
            };
        }
        let Ok(parsed) = line.parse::<u32>() else {
            return DivergenceReadOutcome::FallbackFullExec {
                reason: "divergence_file_u32_overflow",
            };
        };
        if parsed == 0 || parsed > max_mutant_id {
            return DivergenceReadOutcome::FallbackFullExec {
                reason: "divergence_file_id_out_of_range",
            };
        }
        let Ok(mutant_id) = MutantId::try_from(parsed) else {
            return DivergenceReadOutcome::FallbackFullExec {
                reason: "divergence_file_id_out_of_range",
            };
        };
        diverged.insert(mutant_id);
    }

    DivergenceReadOutcome::Parsed {
        sink_initialized,
        diverged,
    }
}

fn parse_reach_contents(text: &str, max_mutant_id: u32) -> Result<BTreeSet<MutantId>, ExecError> {
    if text.is_empty() {
        return Ok(BTreeSet::new());
    }

    let Some(body) = text.strip_suffix('\n') else {
        return Err(ipc_err("reach file missing trailing newline"));
    };

    let mut reached = BTreeSet::new();
    for line in body.split('\n') {
        if line.is_empty() {
            return Err(ipc_err("reach file contains an empty line"));
        }
        if line.starts_with('0') || !line.bytes().all(|b| b.is_ascii_digit()) {
            return Err(ipc_err("reach file contains non-canonical mutant id line"));
        }
        let Ok(parsed) = line.parse::<u32>() else {
            return Err(ipc_err("reach file mutant id overflowed u32"));
        };
        if parsed == 0 || parsed > max_mutant_id {
            return Err(ipc_err(format!(
                "reach file mutant id {parsed} out of range 1..={max_mutant_id}"
            )));
        }
        let mutant_id = match MutantId::try_from(parsed) {
            Ok(id) => id,
            Err(err) => return Err(ipc_err(err.to_string())),
        };
        reached.insert(mutant_id);
    }

    Ok(reached)
}

fn verify_reach_dir_confined(dir_path: &Path) -> Result<(), ExecError> {
    let meta = match fs::symlink_metadata(dir_path) {
        Ok(meta) => meta,
        Err(err) => return Err(scratch_io_err(REACH_DIR_REL, &err)),
    };
    if is_symlink_or_reparse(&meta) {
        return Err(ipc_err("reach directory is a symlink or reparse point"));
    }
    if !meta.file_type().is_dir() {
        return Err(ipc_err("reach path is not a directory"));
    }

    #[cfg(unix)]
    {
        use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
        let handle = match OpenOptions::new()
            .read(true)
            .custom_flags(O_NOFOLLOW)
            .open(dir_path)
        {
            Ok(handle) => handle,
            Err(err) => {
                return Err(ipc_err(format!(
                    "failed to open reach directory with O_NOFOLLOW: {}",
                    err.kind()
                )));
            }
        };
        let handle_meta = match handle.metadata() {
            Ok(meta) => meta,
            Err(err) => return Err(scratch_io_err(REACH_DIR_REL, &err)),
        };
        if is_symlink_or_reparse(&handle_meta) || !handle_meta.file_type().is_dir() {
            return Err(ipc_err("reach directory handle failed confinement check"));
        }
        let mode = handle_meta.permissions().mode() & 0o777;
        if mode != 0o700 {
            return Err(ipc_err(format!(
                "reach directory permissions were {mode:#o}, expected 0700"
            )));
        }
    }

    Ok(())
}

fn ipc_err(detail: impl Into<String>) -> ExecError {
    ExecError::IpcContract {
        detail: detail.into(),
    }
}

fn scratch_io_err(path: impl Into<String>, err: &std::io::Error) -> ExecError {
    ExecError::ScratchIo {
        path: path.into(),
        kind: err.kind(),
    }
}

fn map_reach_bounded_err(rel_path: &WorkspaceRelPath, err: ReadBoundedError) -> ExecError {
    match err {
        ReadBoundedError::LimitExceeded { limit_bytes } => ipc_err(format!(
            "reach file exceeded maximum allowed size of {limit_bytes} bytes"
        )),
        ReadBoundedError::InvalidUtf8 => ipc_err("reach file is not valid UTF-8"),
        ReadBoundedError::Io { kind } => ExecError::ScratchIo {
            path: rel_path.as_str().to_owned(),
            kind,
        },
    }
}

fn ipc_containment(err: PathContainmentError) -> ExecError {
    match err {
        PathContainmentError::Io { path, kind } => ExecError::ScratchIo { path, kind },
        other => ExecError::IpcContract {
            detail: other.to_string(),
        },
    }
}

/// Scoped child-process IPC environment enforcing baseline-only reach recording
/// and stripping W3C Trace Context / OpenTelemetry ambient variables.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChildIpcEnv {
    mutant_id: u32,
    reach_out: Option<PathBuf>,
    divergence_out: Option<PathBuf>,
    test_executable: Option<PathBuf>,
    worker_temp_dir: Option<PathBuf>,
}

impl ChildIpcEnv {
    pub fn baseline(reach_out: Option<&ReachFileHandle>) -> Self {
        Self {
            mutant_id: 0,
            reach_out: reach_out.map(|handle| handle.path().to_path_buf()),
            divergence_out: None,
            test_executable: None,
            worker_temp_dir: None,
        }
    }

    pub fn mutant(mutant_id: MutantId) -> Self {
        Self {
            mutant_id: mutant_id.get(),
            reach_out: None,
            divergence_out: None,
            test_executable: None,
            worker_temp_dir: None,
        }
    }

    pub fn with_divergence_out(mut self, handle: &DivergenceFileHandle) -> Self {
        if self.mutant_id == 0 {
            self.divergence_out = Some(handle.path().to_path_buf());
        }
        self
    }

    pub fn with_test_executable(mut self, executable: &Path) -> Self {
        self.test_executable = Some(executable.to_path_buf());
        self
    }

    pub fn with_worker_temp_dir(mut self, dir: &Path) -> Self {
        self.worker_temp_dir = Some(dir.to_path_buf());
        self
    }

    pub const fn mutant_id(&self) -> u32 {
        self.mutant_id
    }

    pub fn reach_out(&self) -> Option<&Path> {
        self.reach_out.as_deref()
    }

    pub fn divergence_out(&self) -> Option<&Path> {
        if self.mutant_id == 0 {
            self.divergence_out.as_deref()
        } else {
            None
        }
    }

    pub fn worker_temp_dir(&self) -> Option<&Path> {
        self.worker_temp_dir.as_deref()
    }

    pub fn env_pairs(&self) -> Vec<(&'static str, OsString)> {
        let mut pairs = vec![(MUTANT_ID_ENV, OsString::from(self.mutant_id.to_string()))];
        if self.mutant_id == 0 {
            if let Some(path) = &self.reach_out {
                pairs.push((REACH_OUT_ENV, path.as_os_str().to_os_string()));
            }
            if let Some(path) = &self.divergence_out {
                pairs.push((DIVERGENCE_OUT_ENV, path.as_os_str().to_os_string()));
            }
            if self.reach_out.is_some() || self.divergence_out.is_some() {
                pairs.push((
                    REACH_RUNNER_PID_ENV,
                    OsString::from(std::process::id().to_string()),
                ));
                if let Some(executable) = &self.test_executable {
                    pairs.push((REACH_TEST_EXE_ENV, executable.as_os_str().to_os_string()));
                }
            }
        }
        if let Some(dir) = &self.worker_temp_dir {
            let val = dir.as_os_str().to_os_string();
            pairs.push((TMPDIR_ENV, val.clone()));
            pairs.push((TEMP_ENV, val.clone()));
            pairs.push((TMP_ENV, val));
        }
        pairs
    }

    pub fn removed_vars(&self) -> Vec<&'static str> {
        let mut removed = Vec::with_capacity(STRIPPED_OTEL_ENV_VARS.len() + 4);
        removed.extend(STRIPPED_OTEL_ENV_VARS);
        if self.mutant_id != 0 || self.reach_out.is_none() {
            removed.push(REACH_OUT_ENV);
        }
        if self.mutant_id != 0 || self.divergence_out.is_none() {
            removed.push(DIVERGENCE_OUT_ENV);
        }
        if self.mutant_id != 0 || (self.reach_out.is_none() && self.divergence_out.is_none()) {
            removed.push(REACH_RUNNER_PID_ENV);
            removed.push(REACH_TEST_EXE_ENV);
        } else if self.test_executable.is_none() {
            removed.push(REACH_TEST_EXE_ENV);
        }
        removed
    }

    pub fn to_isolated_env(&self) -> (Vec<(OsString, OsString)>, Vec<OsString>) {
        let env_set = self
            .env_pairs()
            .into_iter()
            .map(|(k, v)| (OsString::from(k), v))
            .collect();
        let env_remove = self
            .removed_vars()
            .into_iter()
            .map(OsString::from)
            .collect();
        (env_set, env_remove)
    }

    pub fn apply(&self, cmd: &mut Command) {
        let _span = info_span!(
            "exec.ipc.apply_child_env",
            "os.type" = os_type_label(),
            mutant_id = self.mutant_id,
            worker_tmp_confined = self.worker_temp_dir.is_some(),
        )
        .entered();

        for var in self.removed_vars() {
            cmd.env_remove(var);
        }
        for (key, value) in self.env_pairs() {
            cmd.env(key, value);
        }
    }
}

/// Computes the framed BLAKE3 digest of compiler rustflags following Cargo's
/// precedence rule: `CARGO_ENCODED_RUSTFLAGS` (0x1f-delimited) takes precedence
/// over whitespace-delimited `RUSTFLAGS` whenever present.
pub fn hash_rustflags_pair(
    cargo_encoded_rustflags: Option<&str>,
    rustflags: Option<&str>,
) -> CacheKey {
    let _span = info_span!("exec.ipc.hash_rustflags", "os.type" = os_type_label()).entered();

    if let Some(encoded) = cargo_encoded_rustflags {
        if encoded.is_empty() {
            return encoded_rustflags_blake3::<&str>(&[]);
        }
        let flags: Vec<&str> = encoded.split('\x1f').collect();
        return encoded_rustflags_blake3(&flags);
    }

    if let Some(raw) = rustflags {
        let flags: Vec<&str> = raw.split_ascii_whitespace().collect();
        return encoded_rustflags_blake3(&flags);
    }

    encoded_rustflags_blake3::<&str>(&[])
}

/// Reads ambient `CARGO_ENCODED_RUSTFLAGS` / `RUSTFLAGS` strictly read-only and
/// hashes them via framed BLAKE3 without echoing or logging raw flag values.
pub fn hash_ambient_rustflags() -> Result<CacheKey, ExecError> {
    let encoded = match env::var(CARGO_ENCODED_RUSTFLAGS_ENV) {
        Ok(val) => Some(val),
        Err(VarError::NotPresent) => None,
        Err(VarError::NotUnicode(_)) => {
            return Err(ExecError::IpcContract {
                detail: "CARGO_ENCODED_RUSTFLAGS is not valid UTF-8".to_owned(),
            });
        }
    };

    if encoded.is_some() {
        return Ok(hash_rustflags_pair(encoded.as_deref(), None));
    }

    let raw = match env::var(RUSTFLAGS_ENV) {
        Ok(val) => Some(val),
        Err(VarError::NotPresent) => None,
        Err(VarError::NotUnicode(_)) => {
            return Err(ExecError::IpcContract {
                detail: "RUSTFLAGS is not valid UTF-8".to_owned(),
            });
        }
    };

    Ok(hash_rustflags_pair(None, raw.as_deref()))
}

/// Returns `true` when `stderr` contains a line starting with
/// [`RUNTIME_STDERR_PREFIX`] (`"turtles-runtime: "`), signaling an injected-runtime
/// fail-closed IPC contract violation regardless of child exit status.
pub fn has_runtime_ipc_stderr(stderr: &[u8]) -> bool {
    let text = String::from_utf8_lossy(stderr);
    text.lines().any(|line| {
        line.trim_end_matches('\r')
            .starts_with(RUNTIME_STDERR_PREFIX)
    })
}

/// Classifies child exit `101` paired with a stderr line starting with
/// [`RUNTIME_STDERR_PREFIX`] (`"turtles-runtime: "`) as an injected-runtime
/// IPC contract error (exit `1`), never a baseline test failure or mutant kill.
pub fn is_runtime_ipc_failure(exit_code: Option<i32>, stderr: &[u8]) -> bool {
    exit_code == Some(RUNTIME_IPC_EXIT_CODE) && has_runtime_ipc_stderr(stderr)
}

/// Extracts and scrubs the runtime IPC diagnostic line emitted by
/// `__turtles_runtime::fail_closed`, stripping ANSI/OSC and host paths upstream.
pub fn extract_runtime_ipc_diagnostic(stderr: &[u8], workspace_root: Option<&Path>) -> String {
    let text = String::from_utf8_lossy(stderr);
    let raw = text
        .lines()
        .map(|line| line.trim_end_matches('\r'))
        .find(|line| line.starts_with(RUNTIME_STDERR_PREFIX))
        .unwrap_or_else(|| text.trim());
    let cleaned = sanitize_diagnostic_with_paths(raw, workspace_root, DEFAULT_MAX_DIAGNOSTIC_BYTES);
    if cleaned.is_empty() {
        "injected runtime failed closed (exit 101)".to_owned()
    } else {
        cleaned
    }
}

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
mod tests {
    use std::collections::BTreeSet;
    use std::ffi::OsString;
    use std::fs;
    use std::io;

    use turtles_model::{
        MAX_WORKSPACE_MUTANT_SITES, MutantId, PathContainmentError, ReadBoundedError,
        WorkspaceRelPath,
    };

    use super::{
        ChildIpcEnv, DIVERGENCE_OUT_ENV, DivergenceReadOutcome, MUTANT_ID_ENV, REACH_OUT_ENV,
        REACH_RUNNER_PID_ENV, REACH_TEST_EXE_ENV, ReachDir, STRIPPED_OTEL_ENV_VARS,
        hash_rustflags_pair, ipc_containment, map_reach_bounded_err, parse_divergence_contents,
        parse_reach_contents, read_divergence_file, read_reach_file, verify_reach_dir_confined,
    };
    use crate::ExecError;

    #[test]
    fn child_ipc_env_strips_otel_and_withholds_reach_out_for_mutants() {
        let baseline_no_reach = ChildIpcEnv::baseline(None);
        assert_eq!(baseline_no_reach.mutant_id(), 0);
        assert!(baseline_no_reach.reach_out().is_none());
        assert_eq!(
            baseline_no_reach.env_pairs(),
            vec![(MUTANT_ID_ENV, OsString::from("0"))]
        );
        let removed_baseline = baseline_no_reach.removed_vars();
        for var in STRIPPED_OTEL_ENV_VARS {
            assert!(removed_baseline.contains(&var));
        }
        assert!(removed_baseline.contains(&REACH_OUT_ENV));
        assert!(removed_baseline.contains(&REACH_RUNNER_PID_ENV));
        assert!(removed_baseline.contains(&REACH_TEST_EXE_ENV));

        let scratch = tempfile::tempdir().unwrap();
        let reach_path = scratch.path().join("reach");
        fs::create_dir(&reach_path).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&reach_path, fs::Permissions::from_mode(0o700)).unwrap();
        }
        let reach_dir = ReachDir {
            scratch_root: scratch.path().to_path_buf(),
            path: reach_path,
        };
        let reach_handle = reach_dir.create_reach_file("baseline-env.reach").unwrap();
        let expected_pid = OsString::from(std::process::id().to_string());

        let baseline_reach_only = ChildIpcEnv::baseline(Some(&reach_handle));
        assert_eq!(baseline_reach_only.reach_out(), Some(reach_handle.path()));
        assert_eq!(
            baseline_reach_only.env_pairs(),
            vec![
                (MUTANT_ID_ENV, OsString::from("0")),
                (
                    REACH_OUT_ENV,
                    reach_handle.path().as_os_str().to_os_string()
                ),
                (REACH_RUNNER_PID_ENV, expected_pid.clone()),
            ]
        );
        let removed_reach_only = baseline_reach_only.removed_vars();
        assert!(!removed_reach_only.contains(&REACH_OUT_ENV));
        assert!(!removed_reach_only.contains(&REACH_RUNNER_PID_ENV));
        assert!(removed_reach_only.contains(&REACH_TEST_EXE_ENV));

        let fake_exe = scratch.path().join("test-bin");
        let baseline_with_exe =
            ChildIpcEnv::baseline(Some(&reach_handle)).with_test_executable(&fake_exe);
        assert_eq!(
            baseline_with_exe.env_pairs(),
            vec![
                (MUTANT_ID_ENV, OsString::from("0")),
                (
                    REACH_OUT_ENV,
                    reach_handle.path().as_os_str().to_os_string()
                ),
                (REACH_RUNNER_PID_ENV, expected_pid),
                (REACH_TEST_EXE_ENV, fake_exe.as_os_str().to_os_string()),
            ]
        );
        let removed_with_exe = baseline_with_exe.removed_vars();
        assert!(!removed_with_exe.contains(&REACH_OUT_ENV));
        assert!(!removed_with_exe.contains(&REACH_RUNNER_PID_ENV));
        assert!(!removed_with_exe.contains(&REACH_TEST_EXE_ENV));

        let mutant_env =
            ChildIpcEnv::mutant(MutantId::try_from(42).unwrap()).with_test_executable(&fake_exe);
        assert_eq!(mutant_env.mutant_id(), 42);
        assert!(mutant_env.reach_out().is_none());
        assert_eq!(
            mutant_env.env_pairs(),
            vec![(MUTANT_ID_ENV, OsString::from("42"))]
        );
        let removed_mutant = mutant_env.removed_vars();
        for var in STRIPPED_OTEL_ENV_VARS {
            assert!(removed_mutant.contains(&var));
        }
        assert!(removed_mutant.contains(&REACH_OUT_ENV));
        assert!(removed_mutant.contains(&REACH_RUNNER_PID_ENV));
        assert!(removed_mutant.contains(&REACH_TEST_EXE_ENV));

        let (iso_set, iso_remove) = baseline_no_reach.to_isolated_env();
        assert_eq!(
            iso_set,
            vec![(OsString::from(MUTANT_ID_ENV), OsString::from("0"))]
        );
        assert!(iso_remove.contains(&OsString::from(REACH_OUT_ENV)));
        assert!(iso_remove.contains(&OsString::from(REACH_RUNNER_PID_ENV)));
        assert!(iso_remove.contains(&OsString::from(REACH_TEST_EXE_ENV)));
        assert!(iso_remove.contains(&OsString::from("traceparent")));
    }

    #[test]
    fn runtime_ipc_failure_classifier_distinguishes_runtime_prefix_from_normal_panics() {
        assert!(super::is_runtime_ipc_failure(
            Some(101),
            b"turtles-runtime: invalid TURTLES_MUTANT_ID\n"
        ));
        assert!(super::is_runtime_ipc_failure(
            Some(101),
            b"some noise\r\nturtles-runtime: unconfined TURTLES_REACH_OUT\r\n"
        ));
        assert!(!super::is_runtime_ipc_failure(
            Some(101),
            b"thread 'tests::boom' panicked at 'assertion failed'\n"
        ));
        assert!(!super::is_runtime_ipc_failure(
            Some(1),
            b"turtles-runtime: wrong exit code\n"
        ));
        assert!(!super::is_runtime_ipc_failure(
            None,
            b"turtles-runtime: killed by signal\n"
        ));

        let scrubbed = super::extract_runtime_ipc_diagnostic(
            b"noise\n\x1b[31mturtles-runtime: bad /home/secret/file\x1b[0m\n",
            None,
        );
        assert!(!scrubbed.contains('\x1b'));
        assert!(!scrubbed.contains("/home/secret"));

        let prefixed = super::extract_runtime_ipc_diagnostic(
            b"noise\nturtles-runtime: invalid TURTLES_MUTANT_ID at /home/secret/x\r\n",
            None,
        );
        assert!(prefixed.starts_with("turtles-runtime: "));
        assert!(!prefixed.contains("/home/secret"));

        let fallback = super::extract_runtime_ipc_diagnostic(b"   \n", None);
        assert_eq!(fallback, "injected runtime failed closed (exit 101)");
    }

    #[test]
    fn hash_rustflags_pair_respects_precedence_splitting_and_framing() {
        let empty = hash_rustflags_pair(None, None);
        assert_eq!(empty, hash_rustflags_pair(Some(""), Some("-C opt-level=3")));
        assert_eq!(empty, hash_rustflags_pair(None, Some("   \t\n  ")));

        let encoded_a = hash_rustflags_pair(Some("-C\x1fopt-level=2"), Some("-C opt-level=0"));
        let raw_a = hash_rustflags_pair(None, Some("-C   opt-level=2"));
        assert_eq!(encoded_a, raw_a);

        // Encoded flags preserve internal spaces within a single argument, unlike RUSTFLAGS.
        let encoded_spaced = hash_rustflags_pair(Some("--cfg\x1ffoo bar"), None);
        let raw_split = hash_rustflags_pair(None, Some("--cfg foo bar"));
        assert_ne!(encoded_spaced, raw_split);

        // Length framing prevents boundary concatenation collisions.
        let split_pair = hash_rustflags_pair(Some("-C\x1fopt-level=2"), None);
        let joined_single = hash_rustflags_pair(Some("-Copt-level=2"), None);
        assert_ne!(split_pair, joined_single);
    }

    #[test]
    fn parse_reach_contents_deduplicates_valid_lines_and_fails_closed() {
        assert_eq!(parse_reach_contents("", 100).unwrap(), BTreeSet::new());

        let parsed = parse_reach_contents("3\n1\n3\n100\n", 100).unwrap();
        let expected: BTreeSet<MutantId> = [1, 3, 100]
            .into_iter()
            .map(|id| MutantId::try_from(id).unwrap())
            .collect();
        assert_eq!(parsed, expected);

        for bad in [
            "1",  // missing trailing newline
            "\n", // empty line
            "1\n\n2\n",
            "0\n",   // baseline id not allowed in reach output
            "01\n",  // leading zero
            "+1\n",  // sign
            "-1\n",  // negative
            "1 \n",  // trailing whitespace
            " 1\n",  // leading whitespace
            "1\r\n", // CR not allowed
            "abc\n", // non-digit
            "101\n", // exceeds max_mutant_id
            "4294967296\n",
        ] {
            assert!(
                parse_reach_contents(bad, 100).is_err(),
                "expected fail-closed error for reach payload {bad:?}"
            );
        }
    }

    #[test]
    fn reach_dir_confinement_rel_path_and_read_error_branches() {
        let scratch = tempfile::tempdir().unwrap();
        let reach_path = scratch.path().join("reach");
        assert!(matches!(
            verify_reach_dir_confined(&reach_path),
            Err(ExecError::ScratchIo {
                kind: io::ErrorKind::NotFound,
                ..
            })
        ));

        // Non-directory path rejected
        let not_dir = scratch.path().join("plain");
        fs::write(&not_dir, b"x").unwrap();
        assert!(matches!(
            verify_reach_dir_confined(&not_dir),
            Err(ExecError::IpcContract { .. })
        ));

        fs::create_dir(&reach_path).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&reach_path, fs::Permissions::from_mode(0o755)).unwrap();
            assert!(matches!(
                verify_reach_dir_confined(&reach_path),
                Err(ExecError::IpcContract { .. })
            ));
            fs::set_permissions(&reach_path, fs::Permissions::from_mode(0o700)).unwrap();

            let link = scratch.path().join("reach-link");
            std::os::unix::fs::symlink(&reach_path, &link).unwrap();
            assert!(matches!(
                verify_reach_dir_confined(&link),
                Err(ExecError::IpcContract { .. })
            ));
        }

        let reach_dir = ReachDir {
            scratch_root: scratch.path().to_path_buf(),
            path: reach_path.clone(),
        };
        assert_eq!(reach_dir.path(), reach_path.as_path());
        assert!(matches!(
            reach_dir.create_reach_file("../escape.txt"),
            Err(ExecError::IpcContract { .. })
        ));
        assert!(matches!(
            reach_dir.create_reach_file("nested/worker.txt"),
            Err(ExecError::IpcContract { .. })
        ));

        let handle = reach_dir.create_reach_file("worker-0.txt").unwrap();
        assert_eq!(handle.rel_path().as_str(), "reach/worker-0.txt");
        // Duplicate create_new fails with ScratchIo(AlreadyExists)
        assert!(matches!(
            reach_dir.create_reach_file("worker-0.txt"),
            Err(ExecError::ScratchIo {
                kind: io::ErrorKind::AlreadyExists,
                ..
            })
        ));

        // Exceeding MAX_WORKSPACE_MUTANT_SITES and top-level file fail closed
        assert!(matches!(
            read_reach_file(
                scratch.path(),
                handle.rel_path(),
                MAX_WORKSPACE_MUTANT_SITES + 1
            ),
            Err(ExecError::IpcContract { .. })
        ));
        let top_rel = WorkspaceRelPath::try_from("top.txt").unwrap();
        assert!(matches!(
            read_reach_file(scratch.path(), &top_rel, 10),
            Err(ExecError::IpcContract { .. })
        ));

        // Invalid UTF-8 reach file fails closed
        fs::write(handle.path(), [0xff_u8, 0xfe]).unwrap();
        assert!(matches!(
            handle.read_reached(10),
            Err(ExecError::IpcContract { .. })
        ));

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(handle.path(), fs::Permissions::from_mode(0o644)).unwrap();
            assert!(matches!(
                handle.read_reached(10),
                Err(ExecError::IpcContract { .. })
            ));
        }

        assert!(matches!(
            map_reach_bounded_err(
                handle.rel_path(),
                ReadBoundedError::LimitExceeded { limit_bytes: 16 }
            ),
            ExecError::IpcContract { .. }
        ));
        assert!(matches!(
            map_reach_bounded_err(
                handle.rel_path(),
                ReadBoundedError::Io {
                    kind: io::ErrorKind::BrokenPipe,
                }
            ),
            ExecError::ScratchIo {
                kind: io::ErrorKind::BrokenPipe,
                ..
            }
        ));
        assert!(matches!(
            ipc_containment(PathContainmentError::Io {
                path: "reach/x".to_owned(),
                kind: io::ErrorKind::PermissionDenied,
            }),
            ExecError::ScratchIo {
                kind: io::ErrorKind::PermissionDenied,
                ..
            }
        ));
        assert!(matches!(
            ipc_containment(PathContainmentError::NotFound {
                path: "reach/x".to_owned(),
            }),
            ExecError::IpcContract { .. }
        ));
    }

    #[test]
    fn divergence_file_parsing_confinement_and_child_ipc_env_scoping() {
        // Empty file => sink_initialized = false, diverged = empty (not fallback; caller handles missing sentinel).
        assert_eq!(
            parse_divergence_contents("", 100),
            DivergenceReadOutcome::Parsed {
                sink_initialized: false,
                diverged: BTreeSet::new(),
            }
        );

        // Sentinel-only "0\n" => sink_initialized = true, diverged = empty.
        assert_eq!(
            parse_divergence_contents("0\n", 100),
            DivergenceReadOutcome::Parsed {
                sink_initialized: true,
                diverged: BTreeSet::new(),
            }
        );

        // Sentinel + deduplicated canonical IDs.
        assert_eq!(
            parse_divergence_contents("0\n7\n2\n7\n100\n", 100),
            DivergenceReadOutcome::Parsed {
                sink_initialized: true,
                diverged: [2, 7, 100]
                    .into_iter()
                    .map(|id| MutantId::try_from(id).unwrap())
                    .collect(),
            }
        );

        // Malformed / truncated / empty-line / out-of-range / overflow payloads fail closed to FallbackFullExec.
        for (payload, expected_reason) in [
            ("0", "divergence_file_truncated_line"),
            ("0\n1", "divergence_file_truncated_line"),
            ("\n", "divergence_file_empty_line"),
            ("0\n\n1\n", "divergence_file_empty_line"),
            ("00\n", "divergence_file_non_canonical_id"),
            ("01\n", "divergence_file_non_canonical_id"),
            ("+1\n", "divergence_file_non_canonical_id"),
            ("-1\n", "divergence_file_non_canonical_id"),
            ("1 \n", "divergence_file_non_canonical_id"),
            ("1\r\n", "divergence_file_non_canonical_id"),
            ("abc\n", "divergence_file_non_canonical_id"),
            ("4294967296\n", "divergence_file_u32_overflow"),
            ("101\n", "divergence_file_id_out_of_range"),
        ] {
            assert_eq!(
                parse_divergence_contents(payload, 100),
                DivergenceReadOutcome::FallbackFullExec {
                    reason: expected_reason,
                },
                "unexpected outcome for divergence payload {payload:?}"
            );
        }

        // Confinement & ChildIpcEnv scoping.
        let scratch = tempfile::tempdir().unwrap();
        let reach_path = scratch.path().join("reach");
        fs::create_dir(&reach_path).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&reach_path, fs::Permissions::from_mode(0o700)).unwrap();
        }
        let reach_dir = ReachDir {
            scratch_root: scratch.path().to_path_buf(),
            path: reach_path,
        };
        let reach_handle = reach_dir.create_reach_file("base.reach").unwrap();
        let div_handle = reach_dir.create_divergence_file("base.divergence").unwrap();
        assert_eq!(div_handle.rel_path().as_str(), "reach/base.divergence");

        let baseline_env =
            ChildIpcEnv::baseline(Some(&reach_handle)).with_divergence_out(&div_handle);
        assert_eq!(baseline_env.divergence_out(), Some(div_handle.path()));
        assert!(baseline_env.env_pairs().contains(&(
            DIVERGENCE_OUT_ENV,
            div_handle.path().as_os_str().to_os_string()
        )));
        assert!(!baseline_env.removed_vars().contains(&DIVERGENCE_OUT_ENV));

        let baseline_disabled = ChildIpcEnv::baseline(Some(&reach_handle));
        assert!(baseline_disabled.divergence_out().is_none());
        assert!(
            baseline_disabled
                .removed_vars()
                .contains(&DIVERGENCE_OUT_ENV)
        );

        let mutant_env =
            ChildIpcEnv::mutant(MutantId::try_from(7).unwrap()).with_divergence_out(&div_handle);
        assert!(mutant_env.divergence_out().is_none());
        assert!(mutant_env.removed_vars().contains(&DIVERGENCE_OUT_ENV));
        assert!(
            !mutant_env
                .env_pairs()
                .iter()
                .any(|(k, _)| *k == DIVERGENCE_OUT_ENV)
        );

        // Invalid UTF-8 yields FallbackFullExec (not fatal exit 1).
        fs::write(div_handle.path(), [0xff_u8, 0xfe, b'\n']).unwrap();
        assert_eq!(
            div_handle.read_diverged(10).unwrap(),
            DivergenceReadOutcome::FallbackFullExec {
                reason: "divergence_file_invalid_utf8",
            }
        );

        // Confinement violations (over MAX_WORKSPACE_MUTANT_SITES, missing parent, bad mode) return fatal Err(IpcContract).
        assert!(matches!(
            read_divergence_file(
                scratch.path(),
                div_handle.rel_path(),
                MAX_WORKSPACE_MUTANT_SITES + 1
            ),
            Err(ExecError::IpcContract { .. })
        ));
        let top_rel = WorkspaceRelPath::try_from("top.divergence").unwrap();
        assert!(matches!(
            read_divergence_file(scratch.path(), &top_rel, 10),
            Err(ExecError::IpcContract { .. })
        ));
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(div_handle.path(), fs::Permissions::from_mode(0o644)).unwrap();
            assert!(matches!(
                div_handle.read_diverged(10),
                Err(ExecError::IpcContract { .. })
            ));
        }
    }

    #[test]
    fn v5_16_child_ipc_env_injects_cross_os_worker_temp_vars_only_when_configured() {
        use std::path::Path;
        use std::process::Command;

        use crate::worker_tmp::{TEMP_ENV, TMP_ENV, TMPDIR_ENV};

        let slot = Path::new("/scratch/worker-tmp/worker-2");

        // Unconfigured baseline and mutant environments leave ambient TMPDIR/TEMP/TMP untouched.
        let baseline_default = ChildIpcEnv::baseline(None);
        assert!(baseline_default.worker_temp_dir().is_none());
        for var in [TMPDIR_ENV, TEMP_ENV, TMP_ENV] {
            assert!(!baseline_default.env_pairs().iter().any(|(k, _)| *k == var));
            assert!(!baseline_default.removed_vars().contains(&var));
        }

        let mutant_default = ChildIpcEnv::mutant(MutantId::try_from(3).unwrap());
        assert!(mutant_default.worker_temp_dir().is_none());
        for var in [TMPDIR_ENV, TEMP_ENV, TMP_ENV] {
            assert!(!mutant_default.env_pairs().iter().any(|(k, _)| *k == var));
            assert!(!mutant_default.removed_vars().contains(&var));
        }

        // Configured baseline and mutant environments inject TMPDIR, TEMP, and TMP identically.
        let baseline_confined = baseline_default.with_worker_temp_dir(slot);
        assert_eq!(baseline_confined.worker_temp_dir(), Some(slot));
        let expected_val = slot.as_os_str().to_os_string();
        for var in [TMPDIR_ENV, TEMP_ENV, TMP_ENV] {
            assert!(
                baseline_confined
                    .env_pairs()
                    .contains(&(var, expected_val.clone()))
            );
            assert!(!baseline_confined.removed_vars().contains(&var));
        }

        let mutant_confined = mutant_default.with_worker_temp_dir(slot);
        assert_eq!(mutant_confined.worker_temp_dir(), Some(slot));
        for var in [TMPDIR_ENV, TEMP_ENV, TMP_ENV] {
            assert!(
                mutant_confined
                    .env_pairs()
                    .contains(&(var, expected_val.clone()))
            );
            assert!(!mutant_confined.removed_vars().contains(&var));
        }

        let mut cmd = Command::new("echo");
        mutant_confined.apply(&mut cmd);
        let applied: Vec<_> = cmd.get_envs().collect();
        for var in [TMPDIR_ENV, TEMP_ENV, TMP_ENV] {
            assert!(
                applied.contains(&(std::ffi::OsStr::new(var), Some(slot.as_os_str()))),
                "apply() must configure {var} on child Command"
            );
        }
    }
}
