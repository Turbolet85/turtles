//! Pure-Rust unified-diff parser (`DiffScope`) for `--in-diff` scoping with zero external `git`
//! dependency, bounded UTF-8 reads (`MAX_DIFF_BYTES`), CRLF normalization, and fail-closed
//! workspace-relative path validation.

use std::collections::{BTreeMap, BTreeSet};
use std::io::Read;

use turtles_model::{MAX_DIFF_BYTES, ReadBoundedError, WorkspaceRelPath, read_bounded_utf8};

use crate::RewriteError;

/// Parsed unified-diff change set keyed strictly by validated `WorkspaceRelPath`
/// and 1-based new-file line numbers of added (`+`) lines.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct DiffScope {
    files: BTreeMap<WorkspaceRelPath, BTreeSet<u32>>,
}

impl DiffScope {
    /// Reads a unified diff bounded by `MAX_DIFF_BYTES` (`16 MiB`) and parses it fail-closed.
    pub fn parse_reader<R: Read>(reader: R) -> Result<Self, RewriteError> {
        let text = read_bounded_utf8(reader, MAX_DIFF_BYTES).map_err(|err| match err {
            ReadBoundedError::LimitExceeded { limit_bytes } => {
                RewriteError::DiffTooLarge { limit_bytes }
            }
            ReadBoundedError::InvalidUtf8 => RewriteError::InvalidUtf8,
            ReadBoundedError::Io { kind } => RewriteError::InvalidDiff {
                detail: format!("failed to read unified diff: {kind}"),
            },
        })?;
        Self::parse_str(&text)
    }

    /// Parses a UTF-8 unified diff string (`git diff` or `diff -u`) fail-closed.
    pub fn parse_str(input: &str) -> Result<Self, RewriteError> {
        if input.len() > MAX_DIFF_BYTES {
            return Err(RewriteError::DiffTooLarge {
                limit_bytes: MAX_DIFF_BYTES,
            });
        }
        if input.trim().is_empty() {
            return Ok(Self::default());
        }

        let lines: Vec<&str> = input
            .split('\n')
            .map(|line| line.strip_suffix('\r').unwrap_or(line))
            .collect();
        // Drop a single trailing empty slice produced by a terminal '\n'.
        let effective_len = if lines.last() == Some(&"") {
            lines.len().saturating_sub(1)
        } else {
            lines.len()
        };
        let lines = &lines[..effective_len];

        let mut files: BTreeMap<WorkspaceRelPath, BTreeSet<u32>> = BTreeMap::new();
        let mut idx = 0usize;
        let mut in_git_header = false;
        let mut has_file_headers = false;
        let mut current_target: Option<WorkspaceRelPath> = None;
        let mut saw_any_diff_entry = false;
        let mut just_finished_hunk = false;

        while idx < lines.len() {
            let line = lines[idx];

            if let Some(rest) = line.strip_prefix("diff --git ") {
                validate_git_diff_header(rest)?;
                in_git_header = true;
                has_file_headers = false;
                current_target = None;
                saw_any_diff_entry = true;
                just_finished_hunk = false;
                idx += 1;
                continue;
            }

            if let Some(old_raw) = line.strip_prefix("--- ") {
                let Some(next_line) = lines.get(idx + 1) else {
                    return Err(RewriteError::InvalidDiff {
                        detail: "missing '+++' header following '---'".to_owned(),
                    });
                };
                let Some(new_raw) = next_line.strip_prefix("+++ ") else {
                    return Err(RewriteError::InvalidDiff {
                        detail: "expected '+++' header immediately after '---'".to_owned(),
                    });
                };

                let _old_path = parse_unified_header_path(old_raw, true)?;
                current_target = parse_unified_header_path(new_raw, true)?;
                in_git_header = false;
                has_file_headers = true;
                saw_any_diff_entry = true;
                just_finished_hunk = false;
                idx += 2;
                continue;
            }

            if line.starts_with("@@ ") {
                if !has_file_headers {
                    return Err(RewriteError::InvalidDiff {
                        detail: "hunk header '@@' encountered before '---'/'+++' file headers"
                            .to_owned(),
                    });
                }
                let hunk = parse_hunk_header(line)?;
                idx += 1;

                let mut old_seen = 0u32;
                let mut new_seen = 0u32;
                let mut new_line = hunk.new_start;

                while old_seen < hunk.old_count || new_seen < hunk.new_count {
                    let Some(&body_line) = lines.get(idx) else {
                        return Err(RewriteError::InvalidDiff {
                            detail: "unexpected end of unified diff inside hunk".to_owned(),
                        });
                    };
                    idx += 1;

                    if body_line == "\\ No newline at end of file" {
                        if old_seen == 0 && new_seen == 0 {
                            return Err(RewriteError::InvalidDiff {
                                detail: "unexpected '\\ No newline at end of file' at hunk start"
                                    .to_owned(),
                            });
                        }
                        continue;
                    }

                    let Some(prefix) = body_line.as_bytes().first().copied() else {
                        return Err(RewriteError::InvalidDiff {
                            detail: "empty line without unified-diff prefix inside hunk".to_owned(),
                        });
                    };

                    match prefix {
                        b' ' => {
                            old_seen = old_seen.checked_add(1).ok_or_else(|| {
                                RewriteError::InvalidDiff {
                                    detail: "hunk old line count overflow".to_owned(),
                                }
                            })?;
                            new_seen = new_seen.checked_add(1).ok_or_else(|| {
                                RewriteError::InvalidDiff {
                                    detail: "hunk new line count overflow".to_owned(),
                                }
                            })?;
                            new_line = new_line.checked_add(1).ok_or_else(|| {
                                RewriteError::InvalidDiff {
                                    detail: "hunk new line number overflow".to_owned(),
                                }
                            })?;
                        }
                        b'-' => {
                            old_seen = old_seen.checked_add(1).ok_or_else(|| {
                                RewriteError::InvalidDiff {
                                    detail: "hunk old line count overflow".to_owned(),
                                }
                            })?;
                        }
                        b'+' => {
                            let Some(target) = current_target.as_ref() else {
                                return Err(RewriteError::InvalidDiff {
                                    detail: "added '+' line in diff targeting /dev/null".to_owned(),
                                });
                            };
                            if new_line == 0 {
                                return Err(RewriteError::InvalidDiff {
                                    detail: "added '+' line has invalid 0 line number".to_owned(),
                                });
                            }
                            files.entry(target.clone()).or_default().insert(new_line);
                            new_seen = new_seen.checked_add(1).ok_or_else(|| {
                                RewriteError::InvalidDiff {
                                    detail: "hunk new line count overflow".to_owned(),
                                }
                            })?;
                            new_line = new_line.checked_add(1).ok_or_else(|| {
                                RewriteError::InvalidDiff {
                                    detail: "hunk new line number overflow".to_owned(),
                                }
                            })?;
                        }
                        _ => {
                            return Err(RewriteError::InvalidDiff {
                                detail: "unexpected line prefix inside unified-diff hunk"
                                    .to_owned(),
                            });
                        }
                    }

                    if old_seen > hunk.old_count || new_seen > hunk.new_count {
                        return Err(RewriteError::InvalidDiff {
                            detail: "hunk body line counts exceed hunk header".to_owned(),
                        });
                    }
                }

                just_finished_hunk = true;
                continue;
            }

            if line == "\\ No newline at end of file" && just_finished_hunk {
                just_finished_hunk = false;
                idx += 1;
                continue;
            }

            if in_git_header && !has_file_headers && parse_git_extended_header(line)? {
                idx += 1;
                continue;
            }

            if line.is_empty() && saw_any_diff_entry {
                just_finished_hunk = false;
                idx += 1;
                continue;
            }

            return Err(RewriteError::InvalidDiff {
                detail: "unexpected non-diff content in unified diff".to_owned(),
            });
        }

        if !saw_any_diff_entry {
            return Err(RewriteError::InvalidDiff {
                detail: "unified diff contained no valid file headers".to_owned(),
            });
        }

        Ok(Self { files })
    }

    pub fn is_empty(&self) -> bool {
        self.files.is_empty()
    }

    pub fn file_count(&self) -> usize {
        self.files.len()
    }

    pub fn changed_line_count(&self) -> usize {
        self.files.values().map(BTreeSet::len).sum()
    }

    pub fn changed_files(&self) -> impl Iterator<Item = &WorkspaceRelPath> {
        self.files.keys()
    }

    pub fn changed_lines_for(&self, file: &WorkspaceRelPath) -> Option<&BTreeSet<u32>> {
        self.files.get(file)
    }

    /// Returns `true` when any added (`+`) line in `file` falls inside the inclusive 1-based
    /// line range `start_line..=end_line`.
    pub fn matches_line_range(
        &self,
        file: &WorkspaceRelPath,
        start_line: u32,
        end_line: u32,
    ) -> bool {
        if start_line == 0 || end_line < start_line {
            return false;
        }
        let Some(lines) = self.files.get(file) else {
            return false;
        };
        lines.range(start_line..=end_line).next().is_some()
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct HunkHeader {
    old_start: u32,
    old_count: u32,
    new_start: u32,
    new_count: u32,
}

fn has_header_control_chars(raw: &str) -> bool {
    raw.chars().any(|c| {
        let code = u32::from(c);
        (code < 0x20 && c != '\t') || code == 0x7f || (0x80..=0x9f).contains(&code)
    })
}

const GIT_MNEMONIC_PREFIXES: [&str; 6] = ["a/", "b/", "c/", "i/", "w/", "o/"];

fn strip_single_git_mnemonic_prefix(raw: &str) -> &str {
    for prefix in GIT_MNEMONIC_PREFIXES {
        if let Some(rest) = raw.strip_prefix(prefix) {
            return rest;
        }
    }
    raw
}

fn validate_git_diff_header(rest: &str) -> Result<(), RewriteError> {
    if has_header_control_chars(rest) {
        return Err(RewriteError::InvalidDiffPath {
            detail: "diff header contains forbidden control characters".to_owned(),
        });
    }
    let (lhs, rhs) = [" b/", " w/", " i/", " c/", " o/", " a/"]
        .into_iter()
        .find_map(|sep| {
            let (left, right) = rest.split_once(sep)?;
            Some((left, format!("{}{right}", &sep[1..])))
        })
        .or_else(|| {
            let (left, right) = rest.split_once(' ')?;
            Some((left, right.to_owned()))
        })
        .ok_or_else(|| RewriteError::InvalidDiff {
            detail: "malformed 'diff --git' header".to_owned(),
        })?;
    let _ = parse_diff_rel_path(lhs, true)?;
    let _ = parse_diff_rel_path(&rhs, true)?;
    Ok(())
}

fn parse_git_extended_header(line: &str) -> Result<bool, RewriteError> {
    if has_header_control_chars(line) {
        return Err(RewriteError::InvalidDiffPath {
            detail: "git diff header contains forbidden control characters".to_owned(),
        });
    }
    if line.starts_with("old mode ")
        || line.starts_with("new mode ")
        || line.starts_with("deleted file mode ")
        || line.starts_with("new file mode ")
        || line.starts_with("index ")
        || line.starts_with("similarity index ")
        || line.starts_with("dissimilarity index ")
    {
        return Ok(true);
    }
    for prefix in ["rename from ", "rename to ", "copy from ", "copy to "] {
        if let Some(raw_path) = line.strip_prefix(prefix) {
            let _ = parse_diff_rel_path(raw_path, false)?;
            return Ok(true);
        }
    }
    if let Some(body) = line
        .strip_prefix("Binary files ")
        .and_then(|s| s.strip_suffix(" differ"))
        && let Some((lhs, rhs)) = body.split_once(" and ")
    {
        let _ = parse_diff_rel_path_or_dev_null(lhs, true)?;
        let _ = parse_diff_rel_path_or_dev_null(rhs, true)?;
        return Ok(true);
    }
    Ok(false)
}

fn parse_unified_header_path(
    raw: &str,
    strip_mnemonic: bool,
) -> Result<Option<WorkspaceRelPath>, RewriteError> {
    if has_header_control_chars(raw) {
        return Err(RewriteError::InvalidDiffPath {
            detail: "diff file header contains forbidden control characters".to_owned(),
        });
    }
    let path_part = raw.split('\t').next().unwrap_or(raw);
    parse_diff_rel_path_or_dev_null(path_part, strip_mnemonic)
}

fn parse_diff_rel_path_or_dev_null(
    raw: &str,
    strip_mnemonic: bool,
) -> Result<Option<WorkspaceRelPath>, RewriteError> {
    if raw == "/dev/null" {
        return Ok(None);
    }
    parse_diff_rel_path(raw, strip_mnemonic).map(Some)
}

fn parse_diff_rel_path(raw: &str, strip_mnemonic: bool) -> Result<WorkspaceRelPath, RewriteError> {
    let trimmed = if strip_mnemonic {
        strip_single_git_mnemonic_prefix(raw)
    } else {
        raw
    };
    WorkspaceRelPath::try_from(trimmed).map_err(|err| RewriteError::InvalidDiffPath {
        detail: err.to_string(),
    })
}

fn parse_hunk_header(line: &str) -> Result<HunkHeader, RewriteError> {
    let Some(after_open) = line.strip_prefix("@@ ") else {
        return Err(RewriteError::InvalidDiff {
            detail: "malformed hunk header prefix".to_owned(),
        });
    };
    let Some((range_part, _heading)) = after_open.split_once(" @@") else {
        return Err(RewriteError::InvalidDiff {
            detail: "unterminated hunk header '@@'".to_owned(),
        });
    };
    let mut parts = range_part.split(' ');
    let Some(old_spec) = parts.next() else {
        return Err(RewriteError::InvalidDiff {
            detail: "missing old range in hunk header".to_owned(),
        });
    };
    let Some(new_spec) = parts.next() else {
        return Err(RewriteError::InvalidDiff {
            detail: "missing new range in hunk header".to_owned(),
        });
    };
    if parts.next().is_some() {
        return Err(RewriteError::InvalidDiff {
            detail: "unexpected extra tokens in hunk header".to_owned(),
        });
    }

    let Some(old_spec) = old_spec.strip_prefix('-') else {
        return Err(RewriteError::InvalidDiff {
            detail: "old hunk range must start with '-'".to_owned(),
        });
    };
    let Some(new_spec) = new_spec.strip_prefix('+') else {
        return Err(RewriteError::InvalidDiff {
            detail: "new hunk range must start with '+'".to_owned(),
        });
    };

    let (old_start, old_count) = parse_hunk_range(old_spec)?;
    let (new_start, new_count) = parse_hunk_range(new_spec)?;

    if (old_count > 0 && old_start == 0) || (new_count > 0 && new_start == 0) {
        return Err(RewriteError::InvalidDiff {
            detail: "hunk start line must be >= 1 when count > 0".to_owned(),
        });
    }

    if old_start.checked_add(old_count).is_none() || new_start.checked_add(new_count).is_none() {
        return Err(RewriteError::InvalidDiff {
            detail: "hunk line range overflow".to_owned(),
        });
    }

    Ok(HunkHeader {
        old_start,
        old_count,
        new_start,
        new_count,
    })
}

fn parse_hunk_range(spec: &str) -> Result<(u32, u32), RewriteError> {
    if let Some((start_str, count_str)) = spec.split_once(',') {
        let start = parse_u32_strict(start_str)?;
        let count = parse_u32_strict(count_str)?;
        Ok((start, count))
    } else {
        let start = parse_u32_strict(spec)?;
        Ok((start, 1))
    }
}

fn parse_u32_strict(raw: &str) -> Result<u32, RewriteError> {
    if raw.is_empty() || !raw.bytes().all(|b| b.is_ascii_digit()) {
        return Err(RewriteError::InvalidDiff {
            detail: "invalid integer in hunk header".to_owned(),
        });
    }
    raw.parse::<u32>().map_err(|_| RewriteError::InvalidDiff {
        detail: "hunk header integer overflow".to_owned(),
    })
}

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
mod tests {
    use std::io;

    use rstest::rstest;
    use turtles_model::{ExitCode, MAX_DIFF_BYTES, WorkspaceRelPath};

    use super::{DiffScope, parse_hunk_header};
    use crate::RewriteError;

    fn rel(raw: &str) -> WorkspaceRelPath {
        WorkspaceRelPath::try_from(raw).unwrap()
    }

    #[test]
    fn parses_git_diff_with_multiple_files_hunks_renames_and_binary() {
        let diff = "\
diff --git a/src/lib.rs b/src/lib.rs
index 1111111..2222222 100644
--- a/src/lib.rs
+++ b/src/lib.rs
@@ -1,3 +1,4 @@ pub fn add
 pub fn add(a: i32, b: i32) -> i32 {
-    a - b
+    let sum = a + b;
+    sum
 }
diff --git a/src/old.rs b/src/renamed.rs
similarity index 100%
rename from src/old.rs
rename to src/renamed.rs
diff --git a/assets/logo.bin b/assets/logo.bin
index 0000000..1111111 100644
Binary files /dev/null and b/assets/logo.bin differ
diff --git a/src/added.rs b/src/added.rs
new file mode 100644
index 0000000..3333333
--- /dev/null
+++ b/src/added.rs
@@ -0,0 +1,2 @@
+pub fn one() -> i32 { 1 }
+pub fn two() -> i32 { 2 }
\\ No newline at end of file
diff --git a/src/deleted.rs b/src/deleted.rs
deleted file mode 100644
index 4444444..0000000
--- a/src/deleted.rs
+++ /dev/null
@@ -1,2 +0,0 @@
-pub fn gone() {}
-pub fn gone2() {}
";

        let scope = DiffScope::parse_str(diff).unwrap();
        assert!(!scope.is_empty());
        assert_eq!(scope.file_count(), 2);
        assert_eq!(scope.changed_line_count(), 4);
        assert_eq!(
            scope.changed_files().cloned().collect::<Vec<_>>(),
            vec![rel("src/added.rs"), rel("src/lib.rs")]
        );
        assert_eq!(
            scope
                .changed_lines_for(&rel("src/lib.rs"))
                .unwrap()
                .iter()
                .copied()
                .collect::<Vec<_>>(),
            vec![2, 3]
        );
        assert_eq!(
            scope
                .changed_lines_for(&rel("src/added.rs"))
                .unwrap()
                .iter()
                .copied()
                .collect::<Vec<_>>(),
            vec![1, 2]
        );
        assert!(scope.matches_line_range(&rel("src/lib.rs"), 1, 2));
        assert!(scope.matches_line_range(&rel("src/lib.rs"), 3, 5));
        assert!(!scope.matches_line_range(&rel("src/lib.rs"), 4, 10));
        assert!(!scope.matches_line_range(&rel("src/lib.rs"), 0, 2));
        assert!(!scope.matches_line_range(&rel("src/lib.rs"), 5, 2));
        assert!(!scope.matches_line_range(&rel("src/missing.rs"), 1, 10));
    }

    #[test]
    fn parses_plain_diff_u_with_timestamps_crlf_and_omitted_counts() {
        let diff = "--- src/math.rs\t2026-12-04 00:00:00 +0000\r\n\
+++ src/math.rs\t2026-12-04 00:01:00 +0000\r\n\
@@ -5 +5 @@\r\n\
-    a - b\r\n\
+    a + b\r\n";

        let scope = DiffScope::parse_reader(diff.as_bytes()).unwrap();
        assert_eq!(scope.file_count(), 1);
        assert_eq!(scope.changed_line_count(), 1);
        assert!(scope.matches_line_range(&rel("src/math.rs"), 5, 5));
        assert!(!scope.matches_line_range(&rel("src/math.rs"), 4, 4));
        assert!(!scope.matches_line_range(&rel("src/math.rs"), 6, 6));
    }

    #[test]
    fn strips_single_a_and_b_prefix_without_mangling_real_nested_a_b_dirs() {
        let diff = "\
--- a/a/mod.rs
+++ b/b/mod.rs
@@ -1 +1 @@
-x
+y
";
        let scope = DiffScope::parse_str(diff).unwrap();
        assert!(scope.matches_line_range(&rel("b/mod.rs"), 1, 1));
    }

    #[test]
    fn accepts_empty_and_whitespace_only_diffs() {
        assert!(DiffScope::parse_str("").unwrap().is_empty());
        assert!(DiffScope::parse_str("   \r\n\t\n").unwrap().is_empty());
        assert!(DiffScope::parse_reader(io::empty()).unwrap().is_empty());
    }

    #[rstest]
    #[case("--- a/src/lib.rs\n+++ b/../escape.rs\n@@ -1 +1 @@\n-a\n+b\n")]
    #[case("--- a/src/lib.rs\n+++ /etc/passwd\n@@ -1 +1 @@\n-a\n+b\n")]
    #[case("--- a/src/lib.rs\n+++ b//etc/passwd\n@@ -1 +1 @@\n-a\n+b\n")]
    #[case("--- a/src/lib.rs\n+++ C:\\evil\\lib.rs\n@@ -1 +1 @@\n-a\n+b\n")]
    #[case("--- a/src/lib.rs\n+++ b/src/lib.rs\x1b[31m\n@@ -1 +1 @@\n-a\n+b\n")]
    #[case("diff --git a/src/lib.rs b/../escape.rs\n")]
    #[case("diff --git a/src/lib.rs b/src/lib.rs\nrename from src/lib.rs\nrename to ../evil.rs\n")]
    #[case(
        "diff --git a/src/lib.rs b/src/lib.rs\nBinary files a/src/lib.rs and b/../evil.bin differ\n"
    )]
    fn rejects_traversal_absolute_prefix_and_control_paths(#[case] raw: &str) {
        let err = DiffScope::parse_str(raw).unwrap_err();
        assert!(matches!(err, RewriteError::InvalidDiffPath { .. }));
        assert_eq!(err.exit_code(), ExitCode::InternalOrUsageError);
        assert!(!err.to_string().contains('\x1b'));
    }

    #[rstest]
    #[case("not a unified diff at all\n")]
    #[case("--- a/src/lib.rs\n")]
    #[case("--- a/src/lib.rs\nnot plus header\n")]
    #[case("@@ -1,1 +1,1 @@\n-a\n+b\n")]
    #[case("--- a/src/lib.rs\n+++ b/src/lib.rs\n@@ bad header @@\n")]
    #[case("--- a/src/lib.rs\n+++ b/src/lib.rs\n@@ -1,1 +1,1\n-a\n+b\n")]
    #[case("--- a/src/lib.rs\n+++ b/src/lib.rs\n@@ -1,1 +1,1 extra @@\n-a\n+b\n")]
    #[case("--- a/src/lib.rs\n+++ b/src/lib.rs\n@@ -0,1 +1,1 @@\n-a\n+b\n")]
    #[case("--- a/src/lib.rs\n+++ b/src/lib.rs\n@@ -1,1 +0,1 @@\n-a\n+b\n")]
    #[case("--- a/src/lib.rs\n+++ b/src/lib.rs\n@@ -4294967295,2 +1,1 @@\n-a\n")]
    #[case("--- a/src/lib.rs\n+++ b/src/lib.rs\n@@ -1,2 +1,1 @@\n-a\n")]
    #[case("--- a/src/lib.rs\n+++ b/src/lib.rs\n@@ -1,1 +1,1 @@\n?unexpected\n")]
    #[case("--- a/src/lib.rs\n+++ b/src/lib.rs\n@@ -1,1 +1,1 @@\n\n")]
    #[case("--- a/src/lib.rs\n+++ /dev/null\n@@ -1,1 +1,1 @@\n-a\n+b\n")]
    #[case("--- a/src/lib.rs\n+++ b/src/lib.rs\n@@ -1,1 +1,2 @@\n-a\n+b\n-c\n")]
    #[case(
        "--- a/src/lib.rs\n+++ b/src/lib.rs\n@@ -1,1 +1,1 @@\n\\ No newline at end of file\n-a\n+b\n"
    )]
    fn rejects_malformed_hunks_and_non_diff_garbage(#[case] raw: &str) {
        let err = DiffScope::parse_str(raw).unwrap_err();
        assert!(matches!(err, RewriteError::InvalidDiff { .. }));
        assert_eq!(err.exit_code(), ExitCode::InternalOrUsageError);
    }

    #[test]
    fn enforces_max_diff_bytes_and_invalid_utf8_and_io_errors() {
        let oversized = vec![b' '; MAX_DIFF_BYTES + 1];
        assert!(matches!(
            DiffScope::parse_reader(oversized.as_slice()),
            Err(RewriteError::DiffTooLarge {
                limit_bytes
            }) if limit_bytes == MAX_DIFF_BYTES
        ));

        let oversized_str = " ".repeat(MAX_DIFF_BYTES + 1);
        assert!(matches!(
            DiffScope::parse_str(&oversized_str),
            Err(RewriteError::DiffTooLarge {
                limit_bytes
            }) if limit_bytes == MAX_DIFF_BYTES
        ));

        assert!(matches!(
            DiffScope::parse_reader([0xffu8, 0xfe].as_slice()),
            Err(RewriteError::InvalidUtf8)
        ));

        struct FailingReader;
        impl io::Read for FailingReader {
            fn read(&mut self, _buf: &mut [u8]) -> io::Result<usize> {
                Err(io::Error::new(io::ErrorKind::BrokenPipe, "broken"))
            }
        }
        assert!(matches!(
            DiffScope::parse_reader(FailingReader),
            Err(RewriteError::InvalidDiff { .. })
        ));
    }

    #[test]
    fn parses_git_extended_headers_no_trailing_newline_blank_lines_and_mid_hunk_eof_markers() {
        // Exercises old/new mode, dissimilarity index, copy from/to, --no-prefix git header,
        // blank separator lines between diff entries, zero-length hunk, mid-hunk
        // "\ No newline at end of file" (both after '-' and after '+'), and missing terminal '\n'.
        let diff = concat!(
            "diff --git a/src/mode.rs b/src/mode.rs\n",
            "old mode 100644\n",
            "new mode 100755\n",
            "dissimilarity index 50%\n",
            "\n",
            "diff --git a/src/copied.rs b/src/copy_dst.rs\n",
            "copy from src/copied.rs\n",
            "copy to src/copy_dst.rs\n",
            "\n",
            "diff --git a/src/no_prefix.rs src/no_prefix.rs\n",
            "--- a/src/no_prefix.rs\n",
            "+++ b/src/no_prefix.rs\n",
            "@@ -0,0 +0,0 @@\n",
            "@@ -1,1 +1,1 @@\n",
            "-old_no_eof\n",
            "\\ No newline at end of file\n",
            "+new_with_eof\n",
            "\n",
            "--- /dev/null\n",
            "+++ b/src/mid_plus.rs\n",
            "@@ -0,0 +1,2 @@\n",
            "+first\n",
            "\\ No newline at end of file\n",
            "+second"
        );

        let scope = DiffScope::parse_str(diff).unwrap();
        assert_eq!(scope.file_count(), 2);
        assert_eq!(scope.changed_line_count(), 3);
        assert!(scope.matches_line_range(&rel("src/no_prefix.rs"), 1, 1));
        assert!(scope.matches_line_range(&rel("src/mid_plus.rs"), 1, 2));
        assert!(scope.changed_lines_for(&rel("src/mode.rs")).is_none());
    }

    #[rstest]
    #[case("diff --git a/src/lib.rs\x7f b/src/lib.rs\n")]
    #[case("diff --git a/src/lib.rs b/src/lib.rs\u{0085}\n")]
    #[case("diff --git a/../escape.rs b/src/lib.rs\n")]
    #[case("diff --git a/src/lib.rs b/src/lib.rs\nindex 111\x1b222\n")]
    #[case(
        "diff --git a/src/lib.rs b/src/lib.rs\nBinary files a/../escape.bin and b/src/lib.rs differ\n"
    )]
    #[case("--- a/../escape.rs\n+++ b/src/lib.rs\n@@ -1 +1 @@\n-a\n+b\n")]
    #[case("--- a/src/lib.rs\x7f\n+++ b/src/lib.rs\n@@ -1 +1 @@\n-a\n+b\n")]
    fn rejects_additional_control_char_and_header_path_variants(#[case] raw: &str) {
        let err = DiffScope::parse_str(raw).unwrap_err();
        assert!(matches!(err, RewriteError::InvalidDiffPath { .. }));
        assert_eq!(err.exit_code(), ExitCode::InternalOrUsageError);
    }

    #[rstest]
    #[case("diff --git malformed_no_space\n")]
    #[case("diff --git a/src/lib.rs b/src/lib.rs\nunknown git header\n")]
    #[case("diff --git a/src/lib.rs b/src/lib.rs\nBinary files without_separator differ\n")]
    #[case("diff --git a/src/lib.rs b/src/lib.rs\nBinary files a/x and b/y missing_suffix\n")]
    #[case("\n--- a/src/lib.rs\n+++ b/src/lib.rs\n@@ -1 +1 @@\n-a\n+b\n")]
    #[case(
        "--- a/src/lib.rs\n+++ b/src/lib.rs\n@@ -1,1 +1,1 @@\n-a\n+b\n\\ No newline at end of file\n\\ No newline at end of file\n"
    )]
    #[case("--- a/src/lib.rs\n+++ b/src/lib.rs\n@@ -1,1 +0,0 @@\n+oops\n")]
    #[case("--- a/src/lib.rs\n+++ b/src/lib.rs\n@@ -1,2 +1,1 @@\n-a\n+b\n+c\n")]
    #[case("--- a/src/lib.rs\n+++ b/src/lib.rs\n@@ -1,1 @@\n-a\n")]
    #[case("--- a/src/lib.rs\n+++ b/src/lib.rs\n@@ -1,1 1,1 @@\n-a\n+b\n")]
    #[case("--- a/src/lib.rs\n+++ b/src/lib.rs\n@@ -1,1 +4294967295,2 @@\n-a\n")]
    #[case("--- a/src/lib.rs\n+++ b/src/lib.rs\n@@ -,1 +1,1 @@\n-a\n+b\n")]
    #[case("--- a/src/lib.rs\n+++ b/src/lib.rs\n@@ -1,abc +1,1 @@\n-a\n+b\n")]
    #[case("--- a/src/lib.rs\n+++ b/src/lib.rs\n@@ -99999999999,1 +1,1 @@\n-a\n+b\n")]
    fn rejects_additional_malformed_diff_and_hunk_edge_cases(#[case] raw: &str) {
        let err = DiffScope::parse_str(raw).unwrap_err();
        assert!(matches!(err, RewriteError::InvalidDiff { .. }));
        assert_eq!(err.exit_code(), ExitCode::InternalOrUsageError);
    }

    #[test]
    fn parse_hunk_header_rejects_missing_prefix_directly() {
        assert!(matches!(
            parse_hunk_header("not a hunk"),
            Err(RewriteError::InvalidDiff { .. })
        ));
    }

    #[rstest]
    #[case("a/", "b/")]
    #[case("c/", "w/")]
    #[case("i/", "w/")]
    #[case("c/", "i/")]
    #[case("o/", "w/")]
    #[case("o/", "c/")]
    #[case("i/", "o/")]
    #[case("a/", "a/")]
    fn mnemonic_prefix_normalizes_all_six_git_prefixes_and_binary_headers(
        #[case] lhs_prefix: &str,
        #[case] rhs_prefix: &str,
    ) {
        let diff = format!(
            "diff --git {lhs_prefix}src/lib.rs {rhs_prefix}src/lib.rs\n\
index 1111111..2222222 100644\n\
--- {lhs_prefix}src/lib.rs\n\
+++ {rhs_prefix}src/lib.rs\n\
@@ -1 +1 @@\n\
-old\n\
+new\n\
diff --git {lhs_prefix}assets/a.bin {rhs_prefix}assets/a.bin\n\
Binary files {lhs_prefix}assets/a.bin and {rhs_prefix}assets/a.bin differ\n"
        );
        let scope = DiffScope::parse_str(&diff).unwrap();
        assert_eq!(scope.file_count(), 1);
        assert!(scope.matches_line_range(&rel("src/lib.rs"), 1, 1));
    }

    #[test]
    fn mnemonic_prefix_strips_at_most_once_preserving_real_nested_dirs() {
        let diff = "\
diff --git i/a/b/foo.rs w/w/mod.rs
--- i/a/b/foo.rs
+++ w/w/mod.rs
@@ -1 +1 @@
-x
+y
diff --git c/o/nested.rs o/c/nested.rs
--- c/o/nested.rs
+++ o/c/nested.rs
@@ -2 +2 @@
-x
+y
";
        let scope = DiffScope::parse_str(diff).unwrap();
        assert_eq!(scope.file_count(), 2);
        assert!(scope.matches_line_range(&rel("w/mod.rs"), 1, 1));
        assert!(scope.matches_line_range(&rel("c/nested.rs"), 2, 2));
    }

    #[rstest]
    #[case("diff --git i/src/lib.rs w/../escape.rs\n")]
    #[case("diff --git c/src/lib.rs o//etc/passwd\n")]
    #[case("diff --git w/src/lib.rs i/\n")]
    #[case("diff --git o/src/lib.rs w/C:\\evil\\lib.rs\n")]
    #[case("diff --git i/src/lib.rs w/src/lib.rs\x1b[31m\n")]
    #[case("--- i/src/lib.rs\n+++ w/\n@@ -1 +1 @@\n-a\n+b\n")]
    #[case("--- c/src/lib.rs\n+++ o/../escape.rs\n@@ -1 +1 @@\n-a\n+b\n")]
    #[case("--- a/src/lib.rs\n+++ w//etc/passwd\n@@ -1 +1 @@\n-a\n+b\n")]
    #[case("--- a/src/lib.rs\n+++ c/C:\\evil.rs\n@@ -1 +1 @@\n-a\n+b\n")]
    #[case(
        "diff --git i/src/lib.rs w/src/lib.rs\nBinary files c/src/lib.rs and w/../evil.bin differ\n"
    )]
    fn mnemonic_prefix_rejects_traversal_absolute_drive_empty_and_control(#[case] raw: &str) {
        let err = DiffScope::parse_str(raw).unwrap_err();
        assert!(matches!(err, RewriteError::InvalidDiffPath { .. }));
        assert_eq!(err.exit_code(), ExitCode::InternalOrUsageError);
    }
}
