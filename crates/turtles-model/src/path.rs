use std::fmt;
use std::fs::{self, File, OpenOptions};
use std::io::{ErrorKind, Write};
use std::path::{Component, Path, PathBuf};
use std::str::FromStr;

use serde::{Deserialize, Serialize};
use tempfile::NamedTempFile;

use crate::error::PathContainmentError;
use crate::sanitize::{REDACTED_EXTERNAL_PATH, scrub_host_path};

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
#[cfg(windows)]
const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct WorkspaceRelPath(String);

impl WorkspaceRelPath {
    pub fn as_str(&self) -> &str {
        &self.0
    }

    pub fn segments(&self) -> impl Iterator<Item = &str> {
        self.0.split('/')
    }

    pub fn file_name(&self) -> &str {
        self.0.rsplit('/').next().unwrap_or(&self.0)
    }

    pub fn parent(&self) -> Option<Self> {
        let (parent, _) = self.0.rsplit_once('/')?;
        Some(Self(parent.to_owned()))
    }

    pub fn to_confined_path(&self, workspace_root: &Path) -> PathBuf {
        let mut out = workspace_root.to_path_buf();
        for seg in self.segments() {
            out.push(seg);
        }
        out
    }
}

impl TryFrom<&str> for WorkspaceRelPath {
    type Error = PathContainmentError;

    fn try_from(raw: &str) -> Result<Self, Self::Error> {
        validate_and_normalize_rel_path(raw).map(Self)
    }
}

impl TryFrom<String> for WorkspaceRelPath {
    type Error = PathContainmentError;

    fn try_from(raw: String) -> Result<Self, Self::Error> {
        Self::try_from(raw.as_str())
    }
}

impl TryFrom<&Path> for WorkspaceRelPath {
    type Error = PathContainmentError;

    fn try_from(path: &Path) -> Result<Self, Self::Error> {
        let Some(raw) = path.to_str() else {
            return Err(PathContainmentError::InvalidRelativePath {
                reason: "path is not valid UTF-8".to_owned(),
            });
        };
        Self::try_from(raw)
    }
}

impl FromStr for WorkspaceRelPath {
    type Err = PathContainmentError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::try_from(s)
    }
}

impl From<WorkspaceRelPath> for String {
    fn from(value: WorkspaceRelPath) -> Self {
        value.0
    }
}

impl AsRef<str> for WorkspaceRelPath {
    fn as_ref(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for WorkspaceRelPath {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

fn validate_and_normalize_rel_path(raw: &str) -> Result<String, PathContainmentError> {
    if raw.is_empty() {
        return Err(PathContainmentError::InvalidRelativePath {
            reason: "path must not be empty".to_owned(),
        });
    }

    if raw.bytes().any(|b| b == 0 || b < 0x20 || b == 0x7f)
        || raw.chars().any(|c| (0x80..=0x9f).contains(&u32::from(c)))
    {
        return Err(PathContainmentError::InvalidRelativePath {
            reason: "path contains NUL or control characters".to_owned(),
        });
    }

    if raw.starts_with('/') || raw.starts_with('\\') {
        return Err(PathContainmentError::InvalidRelativePath {
            reason: "absolute paths are forbidden".to_owned(),
        });
    }

    let raw_bytes = raw.as_bytes();
    if raw_bytes.len() >= 2 && raw_bytes[0].is_ascii_alphabetic() && raw_bytes[1] == b':' {
        return Err(PathContainmentError::InvalidRelativePath {
            reason: "drive-prefixed paths are forbidden".to_owned(),
        });
    }

    // Validate with std::path::Path components as an additional structural check.
    for component in Path::new(raw).components() {
        match component {
            Component::Normal(_) => {}
            Component::ParentDir => {
                return Err(PathContainmentError::InvalidRelativePath {
                    reason: "parent directory traversal ('..') is forbidden".to_owned(),
                });
            }
            Component::RootDir => {
                return Err(PathContainmentError::InvalidRelativePath {
                    reason: "root directory component is forbidden".to_owned(),
                });
            }
            Component::Prefix(_) => {
                return Err(PathContainmentError::InvalidRelativePath {
                    reason: "path prefix component is forbidden".to_owned(),
                });
            }
            Component::CurDir => {
                return Err(PathContainmentError::InvalidRelativePath {
                    reason: "current directory segment ('.') is forbidden".to_owned(),
                });
            }
        }
    }

    let mut normalized = Vec::new();
    for segment in raw.split(['/', '\\']) {
        if segment.is_empty() {
            return Err(PathContainmentError::InvalidRelativePath {
                reason: "empty path segment is forbidden".to_owned(),
            });
        }
        if segment == ".." {
            return Err(PathContainmentError::InvalidRelativePath {
                reason: "parent directory traversal ('..') is forbidden".to_owned(),
            });
        }
        if segment == "." {
            return Err(PathContainmentError::InvalidRelativePath {
                reason: "current directory segment ('.') is forbidden".to_owned(),
            });
        }
        normalized.push(segment);
    }

    if normalized.is_empty() {
        return Err(PathContainmentError::InvalidRelativePath {
            reason: "path must contain at least one segment".to_owned(),
        });
    }

    Ok(normalized.join("/"))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum AbsoluteRootPrefix {
    UnixRoot,
    WindowsDrive(u8),
}

fn decompose_lexical_absolute_path(
    raw: &str,
) -> Result<(AbsoluteRootPrefix, Vec<&str>), PathContainmentError> {
    if raw.is_empty() {
        return Err(PathContainmentError::InvalidRelativePath {
            reason: "path must not be empty".to_owned(),
        });
    }

    if raw.bytes().any(|b| b == 0 || b < 0x20 || b == 0x7f)
        || raw.chars().any(|c| (0x80..=0x9f).contains(&u32::from(c)))
    {
        return Err(PathContainmentError::InvalidRelativePath {
            reason: "path contains NUL or control characters".to_owned(),
        });
    }

    let (prefix, remainder) = if let Some(after_ext) = raw.strip_prefix(r"\\?\") {
        let ext_bytes = after_ext.as_bytes();
        if ext_bytes.len() >= 3
            && ext_bytes[0].is_ascii_alphabetic()
            && ext_bytes[1] == b':'
            && matches!(ext_bytes[2], b'\\' | b'/')
        {
            (
                AbsoluteRootPrefix::WindowsDrive(ext_bytes[0].to_ascii_lowercase()),
                &after_ext[3..],
            )
        } else {
            return Err(PathContainmentError::InvalidRelativePath {
                reason: "UNC or device-prefixed paths are forbidden".to_owned(),
            });
        }
    } else if raw.starts_with(r"\\") || raw.starts_with("//") {
        return Err(PathContainmentError::InvalidRelativePath {
            reason: "UNC or double-slash paths are forbidden".to_owned(),
        });
    } else if raw.starts_with('\\') {
        return Err(PathContainmentError::InvalidRelativePath {
            reason: "drive-relative backslash paths are forbidden".to_owned(),
        });
    } else {
        let bytes = raw.as_bytes();
        if bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' {
            if bytes.len() >= 3 && matches!(bytes[2], b'/' | b'\\') {
                (
                    AbsoluteRootPrefix::WindowsDrive(bytes[0].to_ascii_lowercase()),
                    &raw[3..],
                )
            } else {
                return Err(PathContainmentError::InvalidRelativePath {
                    reason: "drive-relative paths are forbidden".to_owned(),
                });
            }
        } else if let Some(rest) = raw.strip_prefix('/') {
            (AbsoluteRootPrefix::UnixRoot, rest)
        } else {
            return Err(PathContainmentError::InvalidRelativePath {
                reason: "path must be absolute".to_owned(),
            });
        }
    };

    let mut segments = Vec::new();
    for segment in remainder.split(['/', '\\']) {
        if segment == ".." {
            return Err(PathContainmentError::InvalidRelativePath {
                reason: "parent directory traversal ('..') is forbidden".to_owned(),
            });
        }
        if segment.is_empty() || segment == "." {
            continue;
        }
        segments.push(segment);
    }

    Ok((prefix, segments))
}

fn strip_macos_private_firmlink_prefix<'a>(
    prefix: AbsoluteRootPrefix,
    segments: &'a [&'a str],
) -> &'a [&'a str] {
    if prefix == AbsoluteRootPrefix::UnixRoot
        && segments.len() >= 2
        && segments[0] == "private"
        && matches!(segments[1], "var" | "tmp" | "etc")
    {
        &segments[1..]
    } else {
        segments
    }
}

/// Lexically normalizes a workspace-internal absolute path into a [`WorkspaceRelPath`]
/// without invoking `Path::canonicalize()` or performing filesystem I/O.
///
/// On Unix, macOS `/private/{var,tmp,etc}` firmlinks are treated as lexically equivalent
/// to `/{var,tmp,etc}` while any other `/private/...` path remains distinct.
pub fn normalize_workspace_internal_absolute_path(
    workspace_root: &Path,
    raw_abs: &str,
) -> Result<WorkspaceRelPath, PathContainmentError> {
    let (raw_prefix, raw_segments) = decompose_lexical_absolute_path(raw_abs)?;

    let Some(root_str) = workspace_root.to_str() else {
        return Err(PathContainmentError::InvalidRelativePath {
            reason: format!("workspace root is not valid UTF-8 ({REDACTED_EXTERNAL_PATH})"),
        });
    };
    let (root_prefix, root_segments) = decompose_lexical_absolute_path(root_str).map_err(|_| {
        PathContainmentError::InvalidRelativePath {
            reason: format!("path is outside workspace root ({REDACTED_EXTERNAL_PATH})"),
        }
    })?;

    if raw_prefix != root_prefix {
        return Err(PathContainmentError::InvalidRelativePath {
            reason: format!("path is outside workspace root ({REDACTED_EXTERNAL_PATH})"),
        });
    }

    let norm_root = strip_macos_private_firmlink_prefix(root_prefix, &root_segments);
    let norm_raw = strip_macos_private_firmlink_prefix(raw_prefix, &raw_segments);

    if norm_raw.len() <= norm_root.len() {
        return Err(PathContainmentError::InvalidRelativePath {
            reason: format!("path is outside workspace root ({REDACTED_EXTERNAL_PATH})"),
        });
    }

    let prefix_matches = match raw_prefix {
        AbsoluteRootPrefix::UnixRoot => norm_root.iter().zip(norm_raw.iter()).all(|(a, b)| a == b),
        AbsoluteRootPrefix::WindowsDrive(_) => norm_root
            .iter()
            .zip(norm_raw.iter())
            .all(|(a, b)| a.eq_ignore_ascii_case(b)),
    };

    if !prefix_matches {
        return Err(PathContainmentError::InvalidRelativePath {
            reason: format!("path is outside workspace root ({REDACTED_EXTERNAL_PATH})"),
        });
    }

    if raw_abs.ends_with('/') || raw_abs.ends_with('\\') {
        return Err(PathContainmentError::InvalidRelativePath {
            reason: "path must name a file, not a trailing directory separator".to_owned(),
        });
    }

    let rel = norm_raw[norm_root.len()..].join("/");
    WorkspaceRelPath::try_from(rel)
}

pub fn validate_no_symlink_components(
    workspace_root: &Path,
    rel: &WorkspaceRelPath,
) -> Result<PathBuf, PathContainmentError> {
    validate_workspace_root(workspace_root)?;

    let mut current = workspace_root.to_path_buf();
    let segments: Vec<&str> = rel.segments().collect();

    for (idx, seg) in segments.iter().enumerate() {
        current.push(seg);
        let meta = match fs::symlink_metadata(&current) {
            Ok(meta) => meta,
            Err(err) if err.kind() == ErrorKind::NotFound => {
                return Err(PathContainmentError::NotFound {
                    path: scrub_host_path(&current, workspace_root),
                });
            }
            Err(err) => {
                return Err(PathContainmentError::Io {
                    path: scrub_host_path(&current, workspace_root),
                    kind: err.kind(),
                });
            }
        };

        if is_symlink_or_reparse(&meta) {
            return Err(PathContainmentError::SymlinkDetected {
                path: scrub_host_path(&current, workspace_root),
            });
        }

        let is_last = idx + 1 == segments.len();
        if !is_last && !meta.file_type().is_dir() {
            return Err(PathContainmentError::NotADirectory {
                path: scrub_host_path(&current, workspace_root),
            });
        }
    }

    Ok(current)
}

pub fn validate_parent_no_symlink_components(
    workspace_root: &Path,
    rel: &WorkspaceRelPath,
) -> Result<(PathBuf, String), PathContainmentError> {
    validate_workspace_root(workspace_root)?;

    let parent_dir = match rel.parent() {
        Some(parent_rel) => open_confined_dir(workspace_root, &parent_rel)?,
        None => workspace_root.to_path_buf(),
    };

    let file_name = rel.file_name().to_owned();
    let target = parent_dir.join(&file_name);
    match fs::symlink_metadata(&target) {
        Ok(meta) => {
            if is_symlink_or_reparse(&meta) {
                return Err(PathContainmentError::SymlinkDetected {
                    path: rel.as_str().to_owned(),
                });
            }
            if meta.file_type().is_dir() {
                return Err(PathContainmentError::NotAFile {
                    path: rel.as_str().to_owned(),
                });
            }
        }
        Err(err) if err.kind() == ErrorKind::NotFound => {}
        Err(err) => {
            return Err(PathContainmentError::Io {
                path: rel.as_str().to_owned(),
                kind: err.kind(),
            });
        }
    }

    Ok((parent_dir, file_name))
}

fn check_regular_file_meta(
    rel: &WorkspaceRelPath,
    meta: &fs::Metadata,
) -> Result<(), PathContainmentError> {
    if is_symlink_or_reparse(meta) {
        return Err(PathContainmentError::SymlinkDetected {
            path: rel.as_str().to_owned(),
        });
    }
    if !meta.file_type().is_file() {
        return Err(PathContainmentError::NotAFile {
            path: rel.as_str().to_owned(),
        });
    }
    Ok(())
}

pub fn open_confined_readonly(
    workspace_root: &Path,
    rel: &WorkspaceRelPath,
) -> Result<File, PathContainmentError> {
    let target = validate_no_symlink_components(workspace_root, rel)?;
    let pre_meta = match fs::symlink_metadata(&target) {
        Ok(meta) => meta,
        Err(err) => return Err(map_io_err(rel.as_str(), &err)),
    };
    check_regular_file_meta(rel, &pre_meta)?;

    let file = open_nofollow_readonly(&target, workspace_root)?;
    let meta = match file.metadata() {
        Ok(meta) => meta,
        Err(err) => return Err(map_io_err(rel.as_str(), &err)),
    };
    check_regular_file_meta(rel, &meta)?;

    Ok(file)
}

pub fn open_confined_dir(
    workspace_root: &Path,
    rel: &WorkspaceRelPath,
) -> Result<PathBuf, PathContainmentError> {
    let target = validate_no_symlink_components(workspace_root, rel)?;
    let meta = match fs::symlink_metadata(&target) {
        Ok(meta) => meta,
        Err(err) => return Err(map_io_err(rel.as_str(), &err)),
    };

    if is_symlink_or_reparse(&meta) {
        return Err(PathContainmentError::SymlinkDetected {
            path: rel.as_str().to_owned(),
        });
    }
    if !meta.file_type().is_dir() {
        return Err(PathContainmentError::NotADirectory {
            path: rel.as_str().to_owned(),
        });
    }

    #[cfg(unix)]
    {
        let dir_handle = open_nofollow_readonly(&target, workspace_root)?;
        let handle_meta = match dir_handle.metadata() {
            Ok(meta) => meta,
            Err(err) => return Err(map_io_err(rel.as_str(), &err)),
        };
        if is_symlink_or_reparse(&handle_meta) {
            return Err(PathContainmentError::SymlinkDetected {
                path: rel.as_str().to_owned(),
            });
        }
        if !handle_meta.file_type().is_dir() {
            return Err(PathContainmentError::NotADirectory {
                path: rel.as_str().to_owned(),
            });
        }
    }

    Ok(target)
}

pub fn create_confined_dir_all(
    workspace_root: &Path,
    rel: &WorkspaceRelPath,
) -> Result<PathBuf, PathContainmentError> {
    validate_workspace_root(workspace_root)?;

    let mut current = workspace_root.to_path_buf();
    for seg in rel.segments() {
        current.push(seg);
        match fs::symlink_metadata(&current) {
            Ok(meta) => {
                if is_symlink_or_reparse(&meta) {
                    return Err(PathContainmentError::SymlinkDetected {
                        path: scrub_host_path(&current, workspace_root),
                    });
                }
                if !meta.file_type().is_dir() {
                    return Err(PathContainmentError::NotADirectory {
                        path: scrub_host_path(&current, workspace_root),
                    });
                }
            }
            Err(err) if err.kind() == ErrorKind::NotFound => {
                if let Err(create_err) = fs::create_dir(&current)
                    && create_err.kind() != ErrorKind::AlreadyExists
                {
                    return Err(map_io_err(
                        scrub_host_path(&current, workspace_root),
                        &create_err,
                    ));
                }
                let meta = match fs::symlink_metadata(&current) {
                    Ok(meta) => meta,
                    Err(meta_err) => {
                        return Err(map_io_err(
                            scrub_host_path(&current, workspace_root),
                            &meta_err,
                        ));
                    }
                };
                if is_symlink_or_reparse(&meta) {
                    return Err(PathContainmentError::SymlinkDetected {
                        path: scrub_host_path(&current, workspace_root),
                    });
                }
                if !meta.file_type().is_dir() {
                    return Err(PathContainmentError::NotADirectory {
                        path: scrub_host_path(&current, workspace_root),
                    });
                }
            }
            Err(err) => {
                return Err(map_io_err(scrub_host_path(&current, workspace_root), &err));
            }
        }
    }

    open_confined_dir(workspace_root, rel)
}

pub fn open_confined_truncate_writable(
    workspace_root: &Path,
    rel: &WorkspaceRelPath,
) -> Result<File, PathContainmentError> {
    open_confined_truncate_writable_inner(workspace_root, rel, None)
}

pub fn open_confined_truncate_writable_owner_only(
    workspace_root: &Path,
    rel: &WorkspaceRelPath,
) -> Result<File, PathContainmentError> {
    open_confined_truncate_writable_with_owner_exec(workspace_root, rel, false)
}

pub const SAFE_SCRATCH_FILE_MODE_MASK: u32 = 0o755;

pub const fn sanitize_scratch_file_mode(raw_mode: u32) -> u32 {
    (raw_mode & SAFE_SCRATCH_FILE_MODE_MASK) | 0o600
}

pub fn open_confined_truncate_writable_with_mode(
    workspace_root: &Path,
    rel: &WorkspaceRelPath,
    unix_mode: u32,
) -> Result<File, PathContainmentError> {
    open_confined_truncate_writable_inner(
        workspace_root,
        rel,
        Some(sanitize_scratch_file_mode(unix_mode)),
    )
}

pub fn open_confined_truncate_writable_with_owner_exec(
    workspace_root: &Path,
    rel: &WorkspaceRelPath,
    owner_executable: bool,
) -> Result<File, PathContainmentError> {
    let mode = if owner_executable { 0o700 } else { 0o600 };
    open_confined_truncate_writable_with_mode(workspace_root, rel, mode)
}

pub fn ensure_confined_cache_gitignore(
    workspace_root: &Path,
    cache_dir: &WorkspaceRelPath,
) -> Result<bool, PathContainmentError> {
    let cache_root = create_confined_dir_all(workspace_root, cache_dir)?;
    let gitignore_rel = WorkspaceRelPath::try_from(format!("{}/.gitignore", cache_dir.as_str()))?;
    let target = cache_root.join(".gitignore");

    match fs::symlink_metadata(&target) {
        Ok(meta) => {
            check_regular_file_meta(&gitignore_rel, &meta)?;
            return Ok(false);
        }
        Err(err) if err.kind() == ErrorKind::NotFound => {}
        Err(err) => return Err(map_io_err(gitignore_rel.as_str(), &err)),
    }

    let mut tmp = NamedTempFile::new_in(&cache_root)
        .map_err(|err| map_io_err(gitignore_rel.as_str(), &err))?;
    tmp.write_all(b"*\n")
        .map_err(|err| map_io_err(gitignore_rel.as_str(), &err))?;
    tmp.as_file()
        .sync_all()
        .map_err(|err| map_io_err(gitignore_rel.as_str(), &err))?;
    let temp_path = tmp.into_temp_path();

    match temp_path.persist_noclobber(&target) {
        Ok(()) => Ok(true),
        Err(err) if err.error.kind() == ErrorKind::AlreadyExists => {
            let meta = fs::symlink_metadata(&target)
                .map_err(|meta_err| map_io_err(gitignore_rel.as_str(), &meta_err))?;
            check_regular_file_meta(&gitignore_rel, &meta)?;
            Ok(false)
        }
        Err(err) => Err(map_io_err(gitignore_rel.as_str(), &err.error)),
    }
}

fn open_confined_truncate_writable_inner(
    workspace_root: &Path,
    rel: &WorkspaceRelPath,
    unix_mode: Option<u32>,
) -> Result<File, PathContainmentError> {
    validate_workspace_root(workspace_root)?;

    let parent_dir = match rel.parent() {
        Some(parent_rel) => create_confined_dir_all(workspace_root, &parent_rel)?,
        None => workspace_root.to_path_buf(),
    };

    let target = parent_dir.join(rel.file_name());
    match fs::symlink_metadata(&target) {
        Ok(meta) => check_regular_file_meta(rel, &meta)?,
        Err(err) if err.kind() == ErrorKind::NotFound => {}
        Err(err) => {
            return Err(map_io_err(rel.as_str(), &err));
        }
    }

    let file = open_nofollow_truncate_writable(&target, workspace_root, unix_mode)?;
    let meta = match file.metadata() {
        Ok(meta) => meta,
        Err(err) => return Err(map_io_err(rel.as_str(), &err)),
    };
    check_regular_file_meta(rel, &meta)?;

    #[cfg(unix)]
    if let Some(mode) = unix_mode {
        use std::os::unix::fs::PermissionsExt;
        if let Err(err) = file.set_permissions(fs::Permissions::from_mode(mode)) {
            return Err(map_io_err(rel.as_str(), &err));
        }
    }

    #[cfg(not(unix))]
    {
        let _ = unix_mode;
    }

    #[cfg(windows)]
    if let Err(err) = file.set_len(0) {
        return Err(map_io_err(rel.as_str(), &err));
    }

    Ok(file)
}

pub fn open_confined_lock_file(
    workspace_root: &Path,
    rel: &WorkspaceRelPath,
) -> Result<File, PathContainmentError> {
    open_confined_non_truncating(workspace_root, rel, OpenMode::LockReadWrite)
}

pub fn open_confined_append(
    workspace_root: &Path,
    rel: &WorkspaceRelPath,
) -> Result<File, PathContainmentError> {
    open_confined_non_truncating(workspace_root, rel, OpenMode::AppendOnly)
}

#[derive(Debug, Clone, Copy)]
enum OpenMode {
    LockReadWrite,
    AppendOnly,
}

fn open_confined_non_truncating(
    workspace_root: &Path,
    rel: &WorkspaceRelPath,
    mode: OpenMode,
) -> Result<File, PathContainmentError> {
    validate_workspace_root(workspace_root)?;

    let parent_dir = match rel.parent() {
        Some(parent_rel) => create_confined_dir_all(workspace_root, &parent_rel)?,
        None => workspace_root.to_path_buf(),
    };

    let target = parent_dir.join(rel.file_name());
    match fs::symlink_metadata(&target) {
        Ok(meta) => check_regular_file_meta(rel, &meta)?,
        Err(err) if err.kind() == ErrorKind::NotFound => {}
        Err(err) => {
            return Err(map_io_err(rel.as_str(), &err));
        }
    }

    let file = open_nofollow_non_truncating(&target, workspace_root, mode)?;
    let meta = match file.metadata() {
        Ok(meta) => meta,
        Err(err) => return Err(map_io_err(rel.as_str(), &err)),
    };
    check_regular_file_meta(rel, &meta)?;

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if (meta.permissions().mode() & 0o7777) != 0o600 {
            file.set_permissions(fs::Permissions::from_mode(0o600))
                .map_err(|err| map_io_err(rel.as_str(), &err))?;
        }
    }

    Ok(file)
}

pub fn validate_confined_dir_root(dir: &Path) -> Result<(), PathContainmentError> {
    validate_workspace_root(dir)?;

    #[cfg(unix)]
    {
        let handle = open_nofollow_readonly(dir, dir)?;
        let meta = match handle.metadata() {
            Ok(meta) => meta,
            Err(err) => return Err(map_io_err(".", &err)),
        };
        if is_symlink_or_reparse(&meta) {
            return Err(PathContainmentError::SymlinkDetected {
                path: ".".to_owned(),
            });
        }
        if !meta.file_type().is_dir() {
            return Err(PathContainmentError::NotADirectory {
                path: ".".to_owned(),
            });
        }
    }

    Ok(())
}

fn validate_workspace_root(workspace_root: &Path) -> Result<(), PathContainmentError> {
    let meta = match fs::symlink_metadata(workspace_root) {
        Ok(meta) => meta,
        Err(err) if err.kind() == ErrorKind::NotFound => {
            return Err(PathContainmentError::NotFound {
                path: ".".to_owned(),
            });
        }
        Err(err) => return Err(map_io_err(".", &err)),
    };

    if is_symlink_or_reparse(&meta) {
        return Err(PathContainmentError::SymlinkDetected {
            path: ".".to_owned(),
        });
    }
    if !meta.file_type().is_dir() {
        return Err(PathContainmentError::NotADirectory {
            path: ".".to_owned(),
        });
    }
    Ok(())
}

fn map_io_err(path: impl Into<String>, err: &std::io::Error) -> PathContainmentError {
    PathContainmentError::Io {
        path: path.into(),
        kind: err.kind(),
    }
}

fn map_open_err(
    target: &Path,
    workspace_root: &Path,
    err: &std::io::Error,
) -> PathContainmentError {
    let path = scrub_host_path(target, workspace_root);
    if is_symlink_open_error(err) {
        PathContainmentError::SymlinkDetected { path }
    } else if err.kind() == ErrorKind::NotFound {
        PathContainmentError::NotFound { path }
    } else {
        PathContainmentError::Io {
            path,
            kind: err.kind(),
        }
    }
}

fn open_nofollow_readonly(
    target: &Path,
    workspace_root: &Path,
) -> Result<File, PathContainmentError> {
    let mut opts = OpenOptions::new();
    opts.read(true);

    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(O_NOFOLLOW).mode(0o600);
    }

    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        opts.custom_flags(FILE_FLAG_OPEN_REPARSE_POINT);
    }

    match opts.open(target) {
        Ok(file) => Ok(file),
        Err(err) => Err(map_open_err(target, workspace_root, &err)),
    }
}

fn open_nofollow_truncate_writable(
    target: &Path,
    workspace_root: &Path,
    unix_mode: Option<u32>,
) -> Result<File, PathContainmentError> {
    let mut opts = OpenOptions::new();
    opts.write(true).create(true);

    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.truncate(true).custom_flags(O_NOFOLLOW);
        if let Some(mode) = unix_mode {
            opts.mode(mode);
        }
    }

    #[cfg(not(unix))]
    {
        let _ = unix_mode;
    }

    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        // Avoid truncate(true) before verifying the opened handle is not a reparse point.
        opts.custom_flags(FILE_FLAG_OPEN_REPARSE_POINT);
    }

    match opts.open(target) {
        Ok(file) => Ok(file),
        Err(err) => Err(map_open_err(target, workspace_root, &err)),
    }
}

fn open_nofollow_non_truncating(
    target: &Path,
    workspace_root: &Path,
    mode: OpenMode,
) -> Result<File, PathContainmentError> {
    let mut opts = OpenOptions::new();
    match mode {
        OpenMode::LockReadWrite => {
            opts.read(true).write(true).create(true);
        }
        OpenMode::AppendOnly => {
            opts.write(true).create(true).append(true);
        }
    }

    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(O_NOFOLLOW).mode(0o600);
    }

    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        opts.custom_flags(FILE_FLAG_OPEN_REPARSE_POINT);
    }

    match opts.open(target) {
        Ok(file) => Ok(file),
        Err(err) => Err(map_open_err(target, workspace_root, &err)),
    }
}

#[cfg(windows)]
pub fn is_symlink_or_reparse(meta: &fs::Metadata) -> bool {
    use std::os::windows::fs::MetadataExt;
    meta.file_type().is_symlink() || (meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0)
}

#[cfg(not(windows))]
pub fn is_symlink_or_reparse(meta: &fs::Metadata) -> bool {
    meta.file_type().is_symlink()
}

fn is_symlink_open_error(err: &std::io::Error) -> bool {
    #[cfg(target_os = "linux")]
    const ELOOP: i32 = 40;
    #[cfg(target_os = "macos")]
    const ELOOP: i32 = 62;

    #[cfg(any(target_os = "linux", target_os = "macos"))]
    {
        err.raw_os_error() == Some(ELOOP)
    }

    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    {
        let _ = err;
        false
    }
}

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
mod tests {
    use std::fs;
    use std::io::{self, Write};
    use std::path::Path;
    use std::str::FromStr;

    use super::{
        SAFE_SCRATCH_FILE_MODE_MASK, WorkspaceRelPath, ensure_confined_cache_gitignore,
        is_symlink_open_error, is_symlink_or_reparse, map_io_err, map_open_err,
        normalize_workspace_internal_absolute_path, open_confined_append, open_confined_dir,
        open_confined_lock_file, open_confined_readonly, open_confined_truncate_writable,
        open_confined_truncate_writable_owner_only, open_confined_truncate_writable_with_mode,
        open_confined_truncate_writable_with_owner_exec, open_nofollow_readonly,
        sanitize_scratch_file_mode, validate_confined_dir_root, validate_no_symlink_components,
        validate_parent_no_symlink_components,
    };
    use crate::error::PathContainmentError;
    use crate::sanitize::REDACTED_EXTERNAL_PATH;

    #[test]
    fn normalizes_valid_relative_paths_and_rejects_traversal() {
        assert_eq!(
            WorkspaceRelPath::try_from("src/lib.rs").unwrap().as_str(),
            "src/lib.rs"
        );
        assert_eq!(
            WorkspaceRelPath::try_from("src\\nested\\mod.rs")
                .unwrap()
                .as_str(),
            "src/nested/mod.rs"
        );

        let rejected = [
            "",
            "/etc/passwd",
            "\\etc\\passwd",
            "../secret",
            "src/../secret",
            "src\\..\\secret",
            "src//lib.rs",
            "src/",
            "./src/lib.rs",
            "src/./lib.rs",
            "C:\\Windows\\System32",
            "C:foo",
            "src/bad\0name",
            "src/\x1b[31mred",
        ];
        for raw in rejected {
            assert!(
                WorkspaceRelPath::try_from(raw).is_err(),
                "expected rejection for {raw:?}"
            );
        }
    }

    #[test]
    fn validate_confined_dir_root_accepts_real_dirs_only() {
        let root = tempfile::tempdir().unwrap();
        assert!(validate_confined_dir_root(root.path()).is_ok());

        let file = root.path().join("plain.txt");
        fs::write(&file, b"x").unwrap();
        assert!(matches!(
            validate_confined_dir_root(&file),
            Err(PathContainmentError::NotADirectory { .. })
        ));

        assert!(matches!(
            validate_confined_dir_root(&root.path().join("missing")),
            Err(PathContainmentError::NotFound { .. })
        ));

        #[cfg(unix)]
        {
            use std::os::unix::fs::symlink;
            let link = root.path().join("linked");
            symlink(root.path(), &link).unwrap();
            assert!(matches!(
                validate_confined_dir_root(&link),
                Err(PathContainmentError::SymlinkDetected { .. })
            ));
        }
    }

    #[cfg(unix)]
    #[test]
    fn is_symlink_or_reparse_flags_symlinks_only() {
        use std::os::unix::fs::symlink;
        let root = tempfile::tempdir().unwrap();

        let file = root.path().join("plain.txt");
        fs::write(&file, b"x").unwrap();
        assert!(!is_symlink_or_reparse(
            &fs::symlink_metadata(&file).unwrap()
        ));
        assert!(!is_symlink_or_reparse(
            &fs::symlink_metadata(root.path()).unwrap()
        ));

        let link = root.path().join("linked");
        symlink(&file, &link).unwrap();
        assert!(is_symlink_or_reparse(&fs::symlink_metadata(&link).unwrap()));

        let dangling = root.path().join("dangling");
        symlink(root.path().join("gone"), &dangling).unwrap();
        assert!(is_symlink_or_reparse(
            &fs::symlink_metadata(&dangling).unwrap()
        ));
    }

    #[test]
    fn workspace_rel_path_traits_and_containment_error_branches() {
        let from_path = WorkspaceRelPath::try_from(Path::new("src/lib.rs")).unwrap();
        assert_eq!(from_path.as_ref(), "src/lib.rs");
        assert_eq!(from_path.to_string(), "src/lib.rs");
        assert_eq!(from_path.file_name(), "lib.rs");
        assert_eq!(from_path.parent().unwrap().as_str(), "src");
        assert_eq!(WorkspaceRelPath::from_str("src/lib.rs").unwrap(), from_path);
        assert_eq!(String::from(from_path.clone()), "src/lib.rs");
        assert!(
            WorkspaceRelPath::try_from("lib.rs")
                .unwrap()
                .parent()
                .is_none()
        );

        let root = tempfile::tempdir().unwrap();
        let file_path = root.path().join("plain.txt");
        fs::write(&file_path, b"hello").unwrap();
        assert!(!is_symlink_or_reparse(
            &fs::symlink_metadata(&file_path).unwrap()
        ));
        assert!(!is_symlink_or_reparse(
            &fs::symlink_metadata(root.path()).unwrap()
        ));

        let plain_rel = WorkspaceRelPath::try_from("plain.txt").unwrap();
        assert!(matches!(
            open_confined_dir(root.path(), &plain_rel),
            Err(PathContainmentError::NotADirectory { .. })
        ));

        let nested_under_file = WorkspaceRelPath::try_from("plain.txt/child.txt").unwrap();
        assert!(matches!(
            validate_no_symlink_components(root.path(), &nested_under_file),
            Err(PathContainmentError::NotADirectory { .. })
        ));

        let missing_rel = WorkspaceRelPath::try_from("missing.txt").unwrap();
        assert!(matches!(
            validate_no_symlink_components(root.path(), &missing_rel),
            Err(PathContainmentError::NotFound { .. })
        ));

        let sub_dir = root.path().join("sub");
        fs::create_dir(&sub_dir).unwrap();
        let sub_rel = WorkspaceRelPath::try_from("sub").unwrap();
        assert!(matches!(
            open_confined_readonly(root.path(), &sub_rel),
            Err(PathContainmentError::NotAFile { .. })
        ));
        assert!(matches!(
            validate_parent_no_symlink_components(root.path(), &sub_rel),
            Err(PathContainmentError::NotAFile { .. })
        ));

        let (top_parent, top_name) =
            validate_parent_no_symlink_components(root.path(), &missing_rel).unwrap();
        assert_eq!(top_parent, root.path());
        assert_eq!(top_name, "missing.txt");

        let mut top_file = open_confined_truncate_writable(root.path(), &missing_rel).unwrap();
        top_file.write_all(b"top").unwrap();
        drop(top_file);
        assert_eq!(
            fs::read_to_string(root.path().join("missing.txt")).unwrap(),
            "top"
        );

        let nested_new = WorkspaceRelPath::try_from("sub/new.txt").unwrap();
        let (sub_parent, sub_name) =
            validate_parent_no_symlink_components(root.path(), &nested_new).unwrap();
        assert_eq!(sub_parent, sub_dir);
        assert_eq!(sub_name, "new.txt");

        let io_err = io::Error::new(io::ErrorKind::PermissionDenied, "denied");
        assert!(!is_symlink_open_error(&io_err));
        assert!(matches!(
            map_io_err("sub/file", &io_err),
            PathContainmentError::Io {
                kind: io::ErrorKind::PermissionDenied,
                ..
            }
        ));
        assert!(matches!(
            map_open_err(
                &root.path().join("missing"),
                root.path(),
                &io::Error::from(io::ErrorKind::NotFound)
            ),
            PathContainmentError::NotFound { .. }
        ));
        assert!(matches!(
            map_open_err(&root.path().join("denied"), root.path(), &io_err),
            PathContainmentError::Io {
                kind: io::ErrorKind::PermissionDenied,
                ..
            }
        ));
        assert!(matches!(
            open_nofollow_readonly(&root.path().join("does-not-exist"), root.path()),
            Err(PathContainmentError::NotFound { .. })
        ));

        #[cfg(unix)]
        {
            use std::ffi::OsStr;
            use std::os::unix::ffi::OsStrExt;
            use std::os::unix::fs::symlink;

            let bad_utf8 = Path::new(OsStr::from_bytes(b"src/\xff.rs"));
            assert!(matches!(
                WorkspaceRelPath::try_from(bad_utf8),
                Err(PathContainmentError::InvalidRelativePath { .. })
            ));

            let link = root.path().join("link.txt");
            symlink(&file_path, &link).unwrap();
            let link_rel = WorkspaceRelPath::try_from("link.txt").unwrap();
            assert!(matches!(
                validate_parent_no_symlink_components(root.path(), &link_rel),
                Err(PathContainmentError::SymlinkDetected { .. })
            ));
            assert!(matches!(
                open_nofollow_readonly(&link, root.path()),
                Err(PathContainmentError::SymlinkDetected { .. })
            ));

            #[cfg(target_os = "linux")]
            assert!(is_symlink_open_error(&io::Error::from_raw_os_error(40)));
            #[cfg(target_os = "macos")]
            assert!(is_symlink_open_error(&io::Error::from_raw_os_error(62)));
        }
    }

    #[test]
    fn open_confined_lock_and_append_preserve_content_and_reject_non_files() {
        let root = tempfile::tempdir().unwrap();

        let lock_rel = WorkspaceRelPath::try_from("v1/pkg.lock").unwrap();
        let mut lock_file = open_confined_lock_file(root.path(), &lock_rel).unwrap();
        lock_file.write_all(b"keep").unwrap();
        drop(lock_file);

        // Re-opening lock file must not truncate existing bytes.
        let lock_file_again = open_confined_lock_file(root.path(), &lock_rel).unwrap();
        drop(lock_file_again);
        assert_eq!(
            fs::read_to_string(root.path().join("v1/pkg.lock")).unwrap(),
            "keep"
        );

        let shard_rel = WorkspaceRelPath::try_from("v1/pkg.ndjson").unwrap();
        let mut shard_a = open_confined_append(root.path(), &shard_rel).unwrap();
        shard_a.write_all(b"line1\n").unwrap();
        drop(shard_a);

        let mut shard_b = open_confined_append(root.path(), &shard_rel).unwrap();
        shard_b.write_all(b"line2\n").unwrap();
        drop(shard_b);

        assert_eq!(
            fs::read_to_string(root.path().join("v1/pkg.ndjson")).unwrap(),
            "line1\nline2\n"
        );

        let top_lock = WorkspaceRelPath::try_from("top.lock").unwrap();
        let top_handle = open_confined_lock_file(root.path(), &top_lock).unwrap();
        drop(top_handle);

        let dir_rel = WorkspaceRelPath::try_from("v1").unwrap();
        assert!(matches!(
            open_confined_lock_file(root.path(), &dir_rel),
            Err(PathContainmentError::NotAFile { .. })
        ));
        assert!(matches!(
            open_confined_append(root.path(), &dir_rel),
            Err(PathContainmentError::NotAFile { .. })
        ));

        #[cfg(unix)]
        {
            use std::os::unix::fs::symlink;
            let outside = tempfile::tempdir().unwrap();
            let outside_file = outside.path().join("target.ndjson");
            fs::write(&outside_file, "untouched").unwrap();

            symlink(&outside_file, root.path().join("v1/linked.lock")).unwrap();
            let link_lock = WorkspaceRelPath::try_from("v1/linked.lock").unwrap();
            assert!(matches!(
                open_confined_lock_file(root.path(), &link_lock),
                Err(PathContainmentError::SymlinkDetected { .. })
            ));
            assert!(matches!(
                open_confined_append(root.path(), &link_lock),
                Err(PathContainmentError::SymlinkDetected { .. })
            ));
            assert_eq!(fs::read_to_string(&outside_file).unwrap(), "untouched");
        }
    }

    #[test]
    fn open_confined_lock_and_append_enforce_0600_and_tighten_loose_files() {
        let root = tempfile::tempdir().unwrap();

        let lock_rel = WorkspaceRelPath::try_from("v1/key-basis.lock").unwrap();
        let lock_file = open_confined_lock_file(root.path(), &lock_rel).unwrap();
        drop(lock_file);

        let append_rel = WorkspaceRelPath::try_from("v1/shard.ndjson").unwrap();
        let mut append_file = open_confined_append(root.path(), &append_rel).unwrap();
        append_file.write_all(b"seed\n").unwrap();
        drop(append_file);

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;

            let lock_path = root.path().join("v1/key-basis.lock");
            let append_path = root.path().join("v1/shard.ndjson");
            assert_eq!(
                fs::symlink_metadata(&lock_path)
                    .unwrap()
                    .permissions()
                    .mode()
                    & 0o7777,
                0o600
            );
            assert_eq!(
                fs::symlink_metadata(&append_path)
                    .unwrap()
                    .permissions()
                    .mode()
                    & 0o7777,
                0o600
            );

            // Pre-existing loose 0644 regular files must be tightened via handle-based fchmod without truncating.
            let loose_lock_rel = WorkspaceRelPath::try_from("v1/loose.lock").unwrap();
            let loose_lock_path = root.path().join("v1/loose.lock");
            fs::write(&loose_lock_path, "keep-lock").unwrap();
            let h = fs::OpenOptions::new()
                .write(true)
                .open(&loose_lock_path)
                .unwrap();
            h.set_permissions(fs::Permissions::from_mode(0o644))
                .unwrap();
            drop(h);

            let reopened_lock = open_confined_lock_file(root.path(), &loose_lock_rel).unwrap();
            drop(reopened_lock);
            assert_eq!(
                fs::symlink_metadata(&loose_lock_path)
                    .unwrap()
                    .permissions()
                    .mode()
                    & 0o7777,
                0o600
            );
            assert_eq!(fs::read_to_string(&loose_lock_path).unwrap(), "keep-lock");

            let h2 = fs::OpenOptions::new()
                .write(true)
                .open(&append_path)
                .unwrap();
            h2.set_permissions(fs::Permissions::from_mode(0o644))
                .unwrap();
            drop(h2);

            let mut reopened_append = open_confined_append(root.path(), &append_rel).unwrap();
            reopened_append.write_all(b"more\n").unwrap();
            drop(reopened_append);
            assert_eq!(
                fs::symlink_metadata(&append_path)
                    .unwrap()
                    .permissions()
                    .mode()
                    & 0o7777,
                0o600
            );
            assert_eq!(fs::read_to_string(&append_path).unwrap(), "seed\nmore\n");
        }
    }

    #[test]
    fn open_confined_truncate_writable_with_owner_exec_enforces_owner_only_modes() {
        let root = tempfile::tempdir().unwrap();

        let exec_rel = WorkspaceRelPath::try_from("scripts/helper.sh").unwrap();
        let mut exec_file =
            open_confined_truncate_writable_with_owner_exec(root.path(), &exec_rel, true).unwrap();
        exec_file.write_all(b"#!/bin/sh\necho ok\n").unwrap();
        drop(exec_file);
        assert_eq!(
            fs::read_to_string(root.path().join("scripts/helper.sh")).unwrap(),
            "#!/bin/sh\necho ok\n"
        );

        let plain_rel = WorkspaceRelPath::try_from("scripts/data.txt").unwrap();
        let mut plain_file =
            open_confined_truncate_writable_with_owner_exec(root.path(), &plain_rel, false)
                .unwrap();
        plain_file.write_all(b"plain").unwrap();
        drop(plain_file);
        assert_eq!(
            fs::read_to_string(root.path().join("scripts/data.txt")).unwrap(),
            "plain"
        );

        #[cfg(unix)]
        {
            use std::os::unix::fs::{PermissionsExt, symlink};

            let exec_mode = fs::symlink_metadata(root.path().join("scripts/helper.sh"))
                .unwrap()
                .permissions()
                .mode()
                & 0o7777;
            assert_eq!(exec_mode, 0o700);

            let plain_mode = fs::symlink_metadata(root.path().join("scripts/data.txt"))
                .unwrap()
                .permissions()
                .mode()
                & 0o7777;
            assert_eq!(plain_mode, 0o600);

            // Flip existing file 0600 -> 0700 -> 0600 and tighten loose 0755 handle-only.
            let mut flipped_exec =
                open_confined_truncate_writable_with_owner_exec(root.path(), &plain_rel, true)
                    .unwrap();
            flipped_exec.write_all(b"now-exec").unwrap();
            drop(flipped_exec);
            assert_eq!(
                fs::symlink_metadata(root.path().join("scripts/data.txt"))
                    .unwrap()
                    .permissions()
                    .mode()
                    & 0o7777,
                0o700
            );
            assert_eq!(
                fs::read_to_string(root.path().join("scripts/data.txt")).unwrap(),
                "now-exec"
            );

            let loose_handle = fs::OpenOptions::new()
                .write(true)
                .open(root.path().join("scripts/data.txt"))
                .unwrap();
            loose_handle
                .set_permissions(fs::Permissions::from_mode(0o755))
                .unwrap();
            drop(loose_handle);

            let mut flipped_plain =
                open_confined_truncate_writable_with_owner_exec(root.path(), &plain_rel, false)
                    .unwrap();
            flipped_plain.write_all(b"back-plain").unwrap();
            drop(flipped_plain);
            assert_eq!(
                fs::symlink_metadata(root.path().join("scripts/data.txt"))
                    .unwrap()
                    .permissions()
                    .mode()
                    & 0o7777,
                0o600
            );
            assert_eq!(
                fs::read_to_string(root.path().join("scripts/data.txt")).unwrap(),
                "back-plain"
            );

            // Symlink leaf is rejected fail-closed without modifying target.
            let outside = tempfile::tempdir().unwrap();
            let outside_file = outside.path().join("target.sh");
            fs::write(&outside_file, "keep").unwrap();
            symlink(&outside_file, root.path().join("scripts/escape.sh")).unwrap();
            let link_rel = WorkspaceRelPath::try_from("scripts/escape.sh").unwrap();
            assert!(matches!(
                open_confined_truncate_writable_with_owner_exec(root.path(), &link_rel, true),
                Err(PathContainmentError::SymlinkDetected { .. })
            ));
            assert_eq!(fs::read_to_string(&outside_file).unwrap(), "keep");
        }

        let dir_rel = WorkspaceRelPath::try_from("scripts").unwrap();
        assert!(matches!(
            open_confined_truncate_writable_with_owner_exec(root.path(), &dir_rel, true),
            Err(PathContainmentError::NotAFile { .. })
        ));
    }

    #[test]
    fn open_confined_truncate_writable_with_mode_preserves_safe_bits_and_strips_unsafe() {
        assert_eq!(SAFE_SCRATCH_FILE_MODE_MASK, 0o755);

        let cases = [
            (0o755, 0o755),
            (0o700, 0o700),
            (0o750, 0o750),
            (0o555, 0o755),
            (0o777, 0o755),
            (0o1755, 0o755),
            (0o4755, 0o755),
            (0o2755, 0o755),
            (0o644, 0o644),
            (0o600, 0o600),
            (0o666, 0o644),
            (0o444, 0o644),
        ];

        let root = tempfile::tempdir().unwrap();
        for (idx, (raw_mode, expected_mode)) in cases.into_iter().enumerate() {
            assert_eq!(
                sanitize_scratch_file_mode(raw_mode),
                expected_mode,
                "sanitize_scratch_file_mode({raw_mode:#o}) mismatch"
            );

            let rel = WorkspaceRelPath::try_from(format!("modes/file-{idx}.sh")).unwrap();
            let mut file =
                open_confined_truncate_writable_with_mode(root.path(), &rel, raw_mode).unwrap();
            file.write_all(b"payload").unwrap();
            drop(file);

            let full = root.path().join(rel.as_str());
            assert_eq!(fs::read_to_string(&full).unwrap(), "payload");

            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let actual = fs::symlink_metadata(&full).unwrap().permissions().mode() & 0o7777;
                assert_eq!(
                    actual, expected_mode,
                    "on-disk mode mismatch for raw {raw_mode:#o}"
                );
            }
        }

        #[cfg(unix)]
        {
            use std::os::unix::fs::symlink;
            let outside = tempfile::tempdir().unwrap();
            let outside_file = outside.path().join("outside.sh");
            fs::write(&outside_file, "keep").unwrap();
            symlink(&outside_file, root.path().join("modes/escape.sh")).unwrap();
            let link_rel = WorkspaceRelPath::try_from("modes/escape.sh").unwrap();
            assert!(matches!(
                open_confined_truncate_writable_with_mode(root.path(), &link_rel, 0o755),
                Err(PathContainmentError::SymlinkDetected { .. })
            ));
            assert_eq!(fs::read_to_string(&outside_file).unwrap(), "keep");
        }

        let dir_rel = WorkspaceRelPath::try_from("modes").unwrap();
        assert!(matches!(
            open_confined_truncate_writable_with_mode(root.path(), &dir_rel, 0o755),
            Err(PathContainmentError::NotAFile { .. })
        ));
    }

    #[test]
    fn open_confined_owner_only_and_cache_gitignore_enforce_confinement_and_noclobber() {
        let root = tempfile::tempdir().unwrap();

        let diag_rel = WorkspaceRelPath::try_from("out/diagnostics.jsonl").unwrap();
        let mut diag_file =
            open_confined_truncate_writable_owner_only(root.path(), &diag_rel).unwrap();
        diag_file.write_all(b"{}\n").unwrap();
        drop(diag_file);
        assert_eq!(
            fs::read_to_string(root.path().join("out/diagnostics.jsonl")).unwrap(),
            "{}\n"
        );

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::symlink_metadata(root.path().join("out/diagnostics.jsonl"))
                .unwrap()
                .permissions()
                .mode()
                & 0o7777;
            assert_eq!(mode, 0o600);
        }

        // Reject workspace root `.` as cache_dir at the type boundary.
        assert!(matches!(
            WorkspaceRelPath::try_from("."),
            Err(PathContainmentError::InvalidRelativePath { .. })
        ));

        // Create-if-absent writes `*\n` atomically and preserves subsequent user edits.
        let cache_rel = WorkspaceRelPath::try_from(".turtles/cache").unwrap();
        assert!(ensure_confined_cache_gitignore(root.path(), &cache_rel).unwrap());
        let gi_path = root.path().join(".turtles/cache/.gitignore");
        assert_eq!(fs::read_to_string(&gi_path).unwrap(), "*\n");
        assert!(!root.path().join(".gitignore").exists());

        // Second call returns false and leaves custom user content untouched.
        fs::write(&gi_path, "# custom\n*.tmp\n").unwrap();
        assert!(!ensure_confined_cache_gitignore(root.path(), &cache_rel).unwrap());
        assert_eq!(fs::read_to_string(&gi_path).unwrap(), "# custom\n*.tmp\n");

        // Directory trap at `.gitignore` fails closed with NotAFile.
        let dir_trap_cache = WorkspaceRelPath::try_from(".turtles/dir-trap").unwrap();
        fs::create_dir_all(root.path().join(".turtles/dir-trap/.gitignore")).unwrap();
        assert!(matches!(
            ensure_confined_cache_gitignore(root.path(), &dir_trap_cache),
            Err(PathContainmentError::NotAFile { .. })
        ));

        #[cfg(unix)]
        {
            use std::os::unix::fs::symlink;

            let outside = tempfile::tempdir().unwrap();
            let outside_gi = outside.path().join("outside.gitignore");
            fs::write(&outside_gi, "preserve\n").unwrap();

            // Symlink leaf trap at `<cache_dir>/.gitignore` fails closed without modifying outside file.
            let sym_leaf_cache = WorkspaceRelPath::try_from(".turtles/sym-leaf").unwrap();
            fs::create_dir_all(root.path().join(".turtles/sym-leaf")).unwrap();
            symlink(
                &outside_gi,
                root.path().join(".turtles/sym-leaf/.gitignore"),
            )
            .unwrap();
            assert!(matches!(
                ensure_confined_cache_gitignore(root.path(), &sym_leaf_cache),
                Err(PathContainmentError::SymlinkDetected { .. })
            ));
            assert_eq!(fs::read_to_string(&outside_gi).unwrap(), "preserve\n");

            // Symlink parent cache directory trap fails closed.
            symlink(outside.path(), root.path().join(".turtles/sym-dir")).unwrap();
            let sym_dir_cache = WorkspaceRelPath::try_from(".turtles/sym-dir").unwrap();
            assert!(matches!(
                ensure_confined_cache_gitignore(root.path(), &sym_dir_cache),
                Err(PathContainmentError::SymlinkDetected { .. })
            ));
            assert!(!outside.path().join(".gitignore").exists());
        }
    }

    #[test]
    fn normalize_workspace_internal_absolute_path_accepts_internal_unix_windows_and_macos_firmlinks()
     {
        let unix_root = Path::new("/work/repo/nested");
        assert_eq!(
            normalize_workspace_internal_absolute_path(unix_root, "/work/repo/nested/changes.diff")
                .unwrap()
                .as_str(),
            "changes.diff"
        );
        assert_eq!(
            normalize_workspace_internal_absolute_path(
                unix_root,
                "/work/repo/nested//sub/./changes.diff"
            )
            .unwrap()
            .as_str(),
            "sub/changes.diff"
        );

        let win_root = Path::new(r"C:\Work\Repo");
        assert_eq!(
            normalize_workspace_internal_absolute_path(win_root, r"c:\work\repo\patches\pr.diff")
                .unwrap()
                .as_str(),
            "patches/pr.diff"
        );
        assert_eq!(
            normalize_workspace_internal_absolute_path(
                win_root,
                r"\\?\C:\Work\Repo\patches\pr.diff"
            )
            .unwrap()
            .as_str(),
            "patches/pr.diff"
        );
        assert_eq!(
            normalize_workspace_internal_absolute_path(
                Path::new(r"\\?\C:\Work\Repo"),
                r"C:/Work/Repo/patches/pr.diff"
            )
            .unwrap()
            .as_str(),
            "patches/pr.diff"
        );

        // macOS fixed firmlinks: /private/{var,tmp,etc} <=> /{var,tmp,etc}
        assert_eq!(
            normalize_workspace_internal_absolute_path(
                Path::new("/var/folders/ab/ws"),
                "/private/var/folders/ab/ws/pr.diff"
            )
            .unwrap()
            .as_str(),
            "pr.diff"
        );
        assert_eq!(
            normalize_workspace_internal_absolute_path(
                Path::new("/private/tmp/ws"),
                "/tmp/ws/sub/pr.diff"
            )
            .unwrap()
            .as_str(),
            "sub/pr.diff"
        );
        assert_eq!(
            normalize_workspace_internal_absolute_path(
                Path::new("/etc/ws"),
                "/private/etc/ws/pr.diff"
            )
            .unwrap()
            .as_str(),
            "pr.diff"
        );
    }

    #[test]
    fn normalize_workspace_internal_absolute_path_rejects_external_traversal_unc_and_non_firmlink_private()
     {
        let unix_root = Path::new("/Users/dev/ws");

        // Outside path differing only by non-firmlink `/private` MUST fail closed.
        let non_firmlink_err = normalize_workspace_internal_absolute_path(
            unix_root,
            "/private/Users/dev/ws/changes.diff",
        )
        .unwrap_err();
        let non_firmlink_msg = non_firmlink_err.to_string();
        assert!(
            non_firmlink_msg.contains(REDACTED_EXTERNAL_PATH),
            "expected redacted marker in {non_firmlink_msg}"
        );
        assert!(!non_firmlink_msg.contains("/private"));
        assert!(!non_firmlink_msg.contains("/Users"));

        // Reverse non-firmlink direction also fails closed.
        let rev_non_firmlink_err = normalize_workspace_internal_absolute_path(
            Path::new("/private/Users/dev/ws"),
            "/Users/dev/ws/changes.diff",
        )
        .unwrap_err();
        assert!(
            rev_non_firmlink_err
                .to_string()
                .contains(REDACTED_EXTERNAL_PATH)
        );

        // External paths, root equality, sibling prefix collision, and cross-drive fail closed with REDACTED_EXTERNAL_PATH and zero raw host bytes.
        for (root, raw) in [
            ("/work/ws", "/etc/passwd"),
            ("/work/ws", "/work/ws"),
            ("/work/ws", "/work/ws/"),
            ("/work/ws", "/work/ws-other/a.diff"),
            (r"C:\Work\ws", r"D:\Work\ws\a.diff"),
            ("/work/ws", r"C:\work\ws\a.diff"),
            ("relative/root", "/work/ws/a.diff"),
        ] {
            let err = normalize_workspace_internal_absolute_path(Path::new(root), raw).unwrap_err();
            let msg = err.to_string();
            assert!(
                msg.contains(REDACTED_EXTERNAL_PATH),
                "expected {REDACTED_EXTERNAL_PATH} for root={root:?} raw={raw:?}, got {msg:?}"
            );
            assert!(
                !msg.contains(raw),
                "error leaked raw host path {raw:?}: {msg:?}"
            );
        }

        // Syntax/traversal/UNC/drive-relative/trailing-slash/control rejections fail closed.
        for bad in [
            "",
            "relative/changes.diff",
            "/work/ws/../secret.diff",
            "/work/ws/sub/../changes.diff",
            r"\\server\share\changes.diff",
            "//server/share/changes.diff",
            r"\\?\UNC\server\share\changes.diff",
            r"\\.\PhysicalDrive0",
            r"\root-backslash.diff",
            "C:drive-relative.diff",
            "/work/ws/changes\0.diff",
            "/work/ws/changes\x1b.diff",
            "/work/ws/sub/",
        ] {
            let err =
                normalize_workspace_internal_absolute_path(Path::new("/work/ws"), bad).unwrap_err();
            assert!(
                matches!(err, PathContainmentError::InvalidRelativePath { .. }),
                "expected InvalidRelativePath for {bad:?}, got {err:?}"
            );
        }
    }
}
