use std::cmp::Ordering;
use std::fmt;
use std::hash::{Hash, Hasher};
use std::path::{Component, Path};
use std::str::FromStr;

use regex::{Regex, RegexBuilder};
use serde::{Deserialize, Serialize};

use crate::error::{ConfigError, PathContainmentError};
use crate::path::{WorkspaceRelPath, validate_confined_dir_root, validate_no_symlink_components};

pub const MAX_PATTERN_BYTES: usize = 512;
pub const MAX_EXCLUDE_PATTERNS: usize = 256;
pub const MAX_PATTERN_REGEX_BYTES: usize = 256 * 1024;
pub const MAX_PATTERN_NEST_LIMIT: u32 = 32;
pub const MAX_GLOB_WILDCARD_TOKENS: usize = 32;

fn has_control_chars(raw: &str) -> bool {
    raw.bytes().any(|b| b == 0 || b < 0x20 || b == 0x7f)
        || raw.chars().any(|c| (0x80..=0x9f).contains(&u32::from(c)))
}

fn compile_bounded_regex(field: &'static str, pattern: &str) -> Result<Regex, ConfigError> {
    RegexBuilder::new(pattern)
        .size_limit(MAX_PATTERN_REGEX_BYTES)
        .dfa_size_limit(MAX_PATTERN_REGEX_BYTES)
        .nest_limit(MAX_PATTERN_NEST_LIMIT)
        .build()
        .map_err(|err| ConfigError::InvalidField {
            field,
            detail: format!("invalid or over-budget regex pattern: {err}"),
        })
}

fn validate_raw_regex_pattern(field: &'static str, raw: &str) -> Result<Regex, ConfigError> {
    if raw.trim().is_empty() {
        return Err(ConfigError::InvalidField {
            field,
            detail: "pattern must not be empty".to_owned(),
        });
    }
    if raw.len() > MAX_PATTERN_BYTES {
        return Err(ConfigError::InvalidField {
            field,
            detail: format!("pattern exceeds {MAX_PATTERN_BYTES} byte limit"),
        });
    }
    if has_control_chars(raw) {
        return Err(ConfigError::InvalidField {
            field,
            detail: "pattern contains NUL or control characters".to_owned(),
        });
    }
    compile_bounded_regex(field, raw)
}

fn segment_has_glob_meta(segment: &str) -> bool {
    segment
        .bytes()
        .any(|b| matches!(b, b'*' | b'?' | b'[' | b']'))
}

fn validate_and_compile_exclude_file(raw: &str) -> Result<(String, Regex), ConfigError> {
    const FIELD: &str = "exclude_files";

    if raw.trim().is_empty() || raw.trim() != raw {
        return Err(ConfigError::InvalidField {
            field: FIELD,
            detail: "pattern must be non-empty and trimmed".to_owned(),
        });
    }
    if raw.len() > MAX_PATTERN_BYTES {
        return Err(ConfigError::InvalidField {
            field: FIELD,
            detail: format!("pattern exceeds {MAX_PATTERN_BYTES} byte limit"),
        });
    }
    if has_control_chars(raw) {
        return Err(ConfigError::InvalidField {
            field: FIELD,
            detail: "pattern contains NUL or control characters".to_owned(),
        });
    }
    if raw.starts_with('/') || raw.starts_with('\\') {
        return Err(ConfigError::InvalidField {
            field: FIELD,
            detail: "absolute or UNC file exclusion patterns are forbidden".to_owned(),
        });
    }

    let raw_bytes = raw.as_bytes();
    if raw_bytes.len() >= 2 && raw_bytes[0].is_ascii_alphabetic() && raw_bytes[1] == b':' {
        return Err(ConfigError::InvalidField {
            field: FIELD,
            detail: "drive-prefixed file exclusion patterns are forbidden".to_owned(),
        });
    }

    for component in Path::new(raw).components() {
        match component {
            Component::Normal(_) => {}
            Component::ParentDir => {
                return Err(ConfigError::InvalidField {
                    field: FIELD,
                    detail: "parent directory traversal ('..') is forbidden".to_owned(),
                });
            }
            Component::RootDir => {
                return Err(ConfigError::InvalidField {
                    field: FIELD,
                    detail: "root directory component is forbidden".to_owned(),
                });
            }
            Component::Prefix(_) => {
                return Err(ConfigError::InvalidField {
                    field: FIELD,
                    detail: "path prefix component is forbidden".to_owned(),
                });
            }
            Component::CurDir => {
                return Err(ConfigError::InvalidField {
                    field: FIELD,
                    detail: "current directory segment ('.') is forbidden".to_owned(),
                });
            }
        }
    }

    let mut segments = Vec::new();
    for segment in raw.split(['/', '\\']) {
        if segment.is_empty() {
            return Err(ConfigError::InvalidField {
                field: FIELD,
                detail: "empty path segment is forbidden".to_owned(),
            });
        }
        if segment == ".." {
            return Err(ConfigError::InvalidField {
                field: FIELD,
                detail: "parent directory traversal ('..') is forbidden".to_owned(),
            });
        }
        if segment == "." {
            return Err(ConfigError::InvalidField {
                field: FIELD,
                detail: "current directory segment ('.') is forbidden".to_owned(),
            });
        }
        segments.push(segment);
    }

    let canonical = segments.join("/");
    let regex_src = compile_glob_segments_to_regex(&segments)?;
    let compiled = compile_bounded_regex(FIELD, &regex_src)?;
    Ok((canonical, compiled))
}

fn compile_glob_segments_to_regex(segments: &[&str]) -> Result<String, ConfigError> {
    const FIELD: &str = "exclude_files";

    let mut wildcard_tokens: usize = 0;
    let mut collapsed: Vec<&str> = Vec::with_capacity(segments.len());
    for &seg in segments {
        if seg == "**" {
            wildcard_tokens += 1;
            if wildcard_tokens > MAX_GLOB_WILDCARD_TOKENS {
                return Err(ConfigError::InvalidField {
                    field: FIELD,
                    detail: format!(
                        "file exclusion pattern exceeds {MAX_GLOB_WILDCARD_TOKENS} wildcard tokens"
                    ),
                });
            }
            if collapsed.last().copied() == Some("**") {
                continue;
            }
        }
        collapsed.push(seg);
    }

    let mut out = String::from("^");
    let total = collapsed.len();
    for (idx, &seg) in collapsed.iter().enumerate() {
        let is_last = idx + 1 == total;
        if seg == "**" {
            if idx == 0 && is_last {
                out.push_str(".+");
            } else if idx == 0 {
                out.push_str("(?:.*/)?");
            } else if is_last {
                out.push_str("/.*");
            } else {
                out.push_str("(?:/.*)?");
            }
            continue;
        }

        if idx > 0 && !(idx == 1 && collapsed[0] == "**") {
            out.push('/');
        }

        compile_segment_into_regex(seg, &mut wildcard_tokens, &mut out)?;
    }
    out.push('$');
    Ok(out)
}

fn compile_segment_into_regex(
    segment: &str,
    wildcard_tokens: &mut usize,
    out: &mut String,
) -> Result<(), ConfigError> {
    const FIELD: &str = "exclude_files";
    let chars: Vec<char> = segment.chars().collect();
    let mut i = 0usize;

    while i < chars.len() {
        match chars[i] {
            '*' => {
                let mut stars = 1usize;
                while i + stars < chars.len() && chars[i + stars] == '*' {
                    stars += 1;
                }
                if stars > 2 {
                    return Err(ConfigError::InvalidField {
                        field: FIELD,
                        detail: "excessive consecutive '*' wildcards are forbidden".to_owned(),
                    });
                }
                *wildcard_tokens += 1;
                if *wildcard_tokens > MAX_GLOB_WILDCARD_TOKENS {
                    return Err(ConfigError::InvalidField {
                        field: FIELD,
                        detail: format!(
                            "file exclusion pattern exceeds {MAX_GLOB_WILDCARD_TOKENS} wildcard tokens"
                        ),
                    });
                }
                if stars == 2 {
                    out.push_str(".*");
                } else {
                    out.push_str("[^/]*");
                }
                i += stars;
            }
            '?' => {
                *wildcard_tokens += 1;
                if *wildcard_tokens > MAX_GLOB_WILDCARD_TOKENS {
                    return Err(ConfigError::InvalidField {
                        field: FIELD,
                        detail: format!(
                            "file exclusion pattern exceeds {MAX_GLOB_WILDCARD_TOKENS} wildcard tokens"
                        ),
                    });
                }
                out.push_str("[^/]");
                i += 1;
            }
            '[' => {
                *wildcard_tokens += 1;
                if *wildcard_tokens > MAX_GLOB_WILDCARD_TOKENS {
                    return Err(ConfigError::InvalidField {
                        field: FIELD,
                        detail: format!(
                            "file exclusion pattern exceeds {MAX_GLOB_WILDCARD_TOKENS} wildcard tokens"
                        ),
                    });
                }
                let start = i + 1;
                let mut end = start;
                while end < chars.len() && chars[end] != ']' {
                    end += 1;
                }
                if end >= chars.len() {
                    return Err(ConfigError::InvalidField {
                        field: FIELD,
                        detail: "unclosed character class '[' in file exclusion pattern".to_owned(),
                    });
                }
                let inner = &chars[start..end];
                if inner.is_empty() || (inner.len() == 1 && matches!(inner[0], '!' | '^')) {
                    return Err(ConfigError::InvalidField {
                        field: FIELD,
                        detail: "empty character class '[]' in file exclusion pattern".to_owned(),
                    });
                }
                let negated = matches!(inner[0], '!' | '^');
                let body = if negated { &inner[1..] } else { inner };
                out.push('[');
                if negated {
                    out.push('^');
                    out.push('/');
                }
                for &ch in body {
                    if matches!(ch, '\\' | '[' | ']') {
                        out.push('\\');
                    }
                    out.push(ch);
                }
                out.push(']');
                i = end + 1;
            }
            ']' => {
                return Err(ConfigError::InvalidField {
                    field: FIELD,
                    detail: "unmatched closing ']' in file exclusion pattern".to_owned(),
                });
            }
            ch => {
                let mut buf = [0u8; 4];
                out.push_str(&regex::escape(ch.encode_utf8(&mut buf)));
                i += 1;
            }
        }
    }

    Ok(())
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[cfg_attr(feature = "schema", schemars(with = "String"))]
pub struct ExcludeFilePattern {
    raw: String,
    compiled: Regex,
}

impl ExcludeFilePattern {
    pub fn as_str(&self) -> &str {
        &self.raw
    }

    pub fn is_match(&self, path: &WorkspaceRelPath) -> bool {
        self.compiled.is_match(path.as_str())
    }

    pub fn is_match_str(&self, rel_posix: &str) -> bool {
        self.compiled.is_match(rel_posix)
    }

    pub fn literal_prefix(&self) -> Option<WorkspaceRelPath> {
        let mut literal = Vec::new();
        for segment in self.raw.split('/') {
            if segment_has_glob_meta(segment) {
                break;
            }
            literal.push(segment);
        }
        if literal.is_empty() {
            return None;
        }
        WorkspaceRelPath::try_from(literal.join("/")).ok()
    }
}

impl PartialEq for ExcludeFilePattern {
    fn eq(&self, other: &Self) -> bool {
        self.raw == other.raw
    }
}

impl Eq for ExcludeFilePattern {}

impl PartialOrd for ExcludeFilePattern {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl Ord for ExcludeFilePattern {
    fn cmp(&self, other: &Self) -> Ordering {
        self.raw.cmp(&other.raw)
    }
}

impl Hash for ExcludeFilePattern {
    fn hash<H: Hasher>(&self, state: &mut H) {
        self.raw.hash(state);
    }
}

impl TryFrom<&str> for ExcludeFilePattern {
    type Error = ConfigError;

    fn try_from(raw: &str) -> Result<Self, Self::Error> {
        let (canonical, compiled) = validate_and_compile_exclude_file(raw)?;
        Ok(Self {
            raw: canonical,
            compiled,
        })
    }
}

impl TryFrom<String> for ExcludeFilePattern {
    type Error = ConfigError;

    fn try_from(raw: String) -> Result<Self, Self::Error> {
        Self::try_from(raw.as_str())
    }
}

impl FromStr for ExcludeFilePattern {
    type Err = ConfigError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::try_from(s)
    }
}

impl From<ExcludeFilePattern> for String {
    fn from(value: ExcludeFilePattern) -> Self {
        value.raw
    }
}

impl AsRef<str> for ExcludeFilePattern {
    fn as_ref(&self) -> &str {
        &self.raw
    }
}

impl fmt::Display for ExcludeFilePattern {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.raw)
    }
}

pub fn validate_exclude_file_confinement(
    workspace_root: &Path,
    pattern: &ExcludeFilePattern,
) -> Result<(), PathContainmentError> {
    validate_confined_dir_root(workspace_root)?;
    let Some(prefix) = pattern.literal_prefix() else {
        return Ok(());
    };
    match validate_no_symlink_components(workspace_root, &prefix) {
        Ok(_) | Err(PathContainmentError::NotFound { .. }) => Ok(()),
        Err(err) => Err(err),
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[cfg_attr(feature = "schema", schemars(with = "String"))]
pub struct ExcludeRegexPattern {
    raw: String,
    compiled: Regex,
}

impl ExcludeRegexPattern {
    pub fn as_str(&self) -> &str {
        &self.raw
    }

    pub fn is_match(&self, haystack: &str) -> bool {
        self.compiled.is_match(haystack)
    }
}

impl PartialEq for ExcludeRegexPattern {
    fn eq(&self, other: &Self) -> bool {
        self.raw == other.raw
    }
}

impl Eq for ExcludeRegexPattern {}

impl PartialOrd for ExcludeRegexPattern {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl Ord for ExcludeRegexPattern {
    fn cmp(&self, other: &Self) -> Ordering {
        self.raw.cmp(&other.raw)
    }
}

impl Hash for ExcludeRegexPattern {
    fn hash<H: Hasher>(&self, state: &mut H) {
        self.raw.hash(state);
    }
}

impl TryFrom<&str> for ExcludeRegexPattern {
    type Error = ConfigError;

    fn try_from(raw: &str) -> Result<Self, Self::Error> {
        let compiled = validate_raw_regex_pattern("exclude_re", raw)?;
        Ok(Self {
            raw: raw.to_owned(),
            compiled,
        })
    }
}

impl TryFrom<String> for ExcludeRegexPattern {
    type Error = ConfigError;

    fn try_from(raw: String) -> Result<Self, Self::Error> {
        Self::try_from(raw.as_str())
    }
}

impl FromStr for ExcludeRegexPattern {
    type Err = ConfigError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::try_from(s)
    }
}

impl From<ExcludeRegexPattern> for String {
    fn from(value: ExcludeRegexPattern) -> Self {
        value.raw
    }
}

impl AsRef<str> for ExcludeRegexPattern {
    fn as_ref(&self) -> &str {
        &self.raw
    }
}

impl fmt::Display for ExcludeRegexPattern {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.raw)
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[cfg_attr(feature = "schema", schemars(with = "String"))]
pub struct IncludeRegexPattern {
    raw: String,
    compiled: Regex,
}

impl IncludeRegexPattern {
    pub fn as_str(&self) -> &str {
        &self.raw
    }

    pub fn is_match(&self, haystack: &str) -> bool {
        self.compiled.is_match(haystack)
    }
}

impl PartialEq for IncludeRegexPattern {
    fn eq(&self, other: &Self) -> bool {
        self.raw == other.raw
    }
}

impl Eq for IncludeRegexPattern {}

impl PartialOrd for IncludeRegexPattern {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl Ord for IncludeRegexPattern {
    fn cmp(&self, other: &Self) -> Ordering {
        self.raw.cmp(&other.raw)
    }
}

impl Hash for IncludeRegexPattern {
    fn hash<H: Hasher>(&self, state: &mut H) {
        self.raw.hash(state);
    }
}

impl TryFrom<&str> for IncludeRegexPattern {
    type Error = ConfigError;

    fn try_from(raw: &str) -> Result<Self, Self::Error> {
        let compiled = validate_raw_regex_pattern("include_re", raw)?;
        Ok(Self {
            raw: raw.to_owned(),
            compiled,
        })
    }
}

impl TryFrom<String> for IncludeRegexPattern {
    type Error = ConfigError;

    fn try_from(raw: String) -> Result<Self, Self::Error> {
        Self::try_from(raw.as_str())
    }
}

impl FromStr for IncludeRegexPattern {
    type Err = ConfigError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::try_from(s)
    }
}

impl From<IncludeRegexPattern> for String {
    fn from(value: IncludeRegexPattern) -> Self {
        value.raw
    }
}

impl AsRef<str> for IncludeRegexPattern {
    fn as_ref(&self) -> &str {
        &self.raw
    }
}

impl fmt::Display for IncludeRegexPattern {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.raw)
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[cfg_attr(feature = "schema", schemars(with = "String"))]
pub struct TestFilterPattern {
    raw: String,
    compiled: Regex,
}

impl TestFilterPattern {
    pub fn as_str(&self) -> &str {
        &self.raw
    }

    pub fn is_match(&self, haystack: &str) -> bool {
        self.compiled.is_match(haystack)
    }
}

impl PartialEq for TestFilterPattern {
    fn eq(&self, other: &Self) -> bool {
        self.raw == other.raw
    }
}

impl Eq for TestFilterPattern {}

impl PartialOrd for TestFilterPattern {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl Ord for TestFilterPattern {
    fn cmp(&self, other: &Self) -> Ordering {
        self.raw.cmp(&other.raw)
    }
}

impl Hash for TestFilterPattern {
    fn hash<H: Hasher>(&self, state: &mut H) {
        self.raw.hash(state);
    }
}

impl TryFrom<&str> for TestFilterPattern {
    type Error = ConfigError;

    fn try_from(raw: &str) -> Result<Self, Self::Error> {
        let compiled = validate_raw_regex_pattern("test_filters", raw)?;
        Ok(Self {
            raw: raw.to_owned(),
            compiled,
        })
    }
}

impl TryFrom<String> for TestFilterPattern {
    type Error = ConfigError;

    fn try_from(raw: String) -> Result<Self, Self::Error> {
        Self::try_from(raw.as_str())
    }
}

impl FromStr for TestFilterPattern {
    type Err = ConfigError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::try_from(s)
    }
}

impl From<TestFilterPattern> for String {
    fn from(value: TestFilterPattern) -> Self {
        value.raw
    }
}

impl AsRef<str> for TestFilterPattern {
    fn as_ref(&self) -> &str {
        &self.raw
    }
}

impl fmt::Display for TestFilterPattern {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.raw)
    }
}

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
mod tests {
    use std::fs;
    use std::str::FromStr;

    use super::{
        ExcludeFilePattern, ExcludeRegexPattern, IncludeRegexPattern, MAX_GLOB_WILDCARD_TOKENS,
        MAX_PATTERN_BYTES, MAX_PATTERN_NEST_LIMIT, TestFilterPattern,
        validate_exclude_file_confinement,
    };
    use crate::error::ConfigError;
    #[cfg(unix)]
    use crate::error::PathContainmentError;
    use crate::path::WorkspaceRelPath;

    #[test]
    fn patterns_validate_bounds_glob_matching_and_fail_closed_rejections() {
        let exact = ExcludeFilePattern::try_from("src/generated.rs").unwrap();
        assert_eq!(exact.as_str(), "src/generated.rs");
        assert_eq!(exact.to_string(), "src/generated.rs");
        assert_eq!(exact.as_ref(), "src/generated.rs");
        assert_eq!(String::from(exact.clone()), "src/generated.rs");
        assert!(exact.is_match(&WorkspaceRelPath::try_from("src/generated.rs").unwrap()));
        assert!(!exact.is_match(&WorkspaceRelPath::try_from("src/other.rs").unwrap()));
        assert_eq!(
            exact
                .literal_prefix()
                .as_ref()
                .map(WorkspaceRelPath::as_str),
            Some("src/generated.rs")
        );

        let win_norm = ExcludeFilePattern::from_str(r"crates\alpha\src\*.rs").unwrap();
        assert_eq!(win_norm.as_str(), "crates/alpha/src/*.rs");
        assert!(win_norm.is_match_str("crates/alpha/src/lib.rs"));
        assert!(!win_norm.is_match_str("crates/alpha/src/sub/lib.rs"));
        assert_eq!(
            win_norm
                .literal_prefix()
                .as_ref()
                .map(WorkspaceRelPath::as_str),
            Some("crates/alpha/src")
        );

        let globstar_leading = ExcludeFilePattern::try_from("**/generated/*.rs").unwrap();
        assert!(globstar_leading.is_match_str("generated/a.rs"));
        assert!(globstar_leading.is_match_str("crates/a/generated/b.rs"));
        assert!(!globstar_leading.is_match_str("crates/a/generated/sub/b.rs"));
        assert!(globstar_leading.literal_prefix().is_none());

        let globstar_mid = ExcludeFilePattern::try_from("src/**/gen_?.rs").unwrap();
        assert!(globstar_mid.is_match_str("src/gen_1.rs"));
        assert!(globstar_mid.is_match_str("src/a/b/gen_x.rs"));
        assert!(!globstar_mid.is_match_str("src/a/b/gen_12.rs"));
        assert_eq!(
            globstar_mid
                .literal_prefix()
                .as_ref()
                .map(WorkspaceRelPath::as_str),
            Some("src")
        );

        let globstar_trailing = ExcludeFilePattern::try_from("crates/gen/**").unwrap();
        assert!(globstar_trailing.is_match_str("crates/gen/a.rs"));
        assert!(globstar_trailing.is_match_str("crates/gen/a/b/c.rs"));
        assert!(!globstar_trailing.is_match_str("crates/other/a.rs"));

        let globstar_only = ExcludeFilePattern::try_from("**").unwrap();
        assert!(globstar_only.is_match_str("src/lib.rs"));

        let globstar_collapsed = ExcludeFilePattern::try_from("src/**/**/foo.rs").unwrap();
        assert!(globstar_collapsed.is_match_str("src/foo.rs"));
        assert!(globstar_collapsed.is_match_str("src/x/y/foo.rs"));

        let inline_double = ExcludeFilePattern::try_from("src/mod**.rs").unwrap();
        assert!(inline_double.is_match_str("src/mod.rs"));
        assert!(inline_double.is_match_str("src/mod/sub.rs"));

        let char_class = ExcludeFilePattern::try_from("src/part_[0-9]_[!a-z].rs").unwrap();
        assert!(char_class.is_match_str("src/part_3_9.rs"));
        assert!(!char_class.is_match_str("src/part_3_b.rs"));
        assert!(!char_class.is_match_str("src/part_3_/.rs"));

        let mut list = vec![
            ExcludeFilePattern::try_from("b.rs").unwrap(),
            ExcludeFilePattern::try_from("a.rs").unwrap(),
            ExcludeFilePattern::try_from("a.rs").unwrap(),
        ];
        list.sort();
        list.dedup();
        let ordered: Vec<&str> = list.iter().map(ExcludeFilePattern::as_str).collect();
        assert_eq!(ordered, vec!["a.rs", "b.rs"]);

        let oversized = "a".repeat(MAX_PATTERN_BYTES + 1);
        let too_many_wildcards = format!("src/*{}.rs", "?".repeat(MAX_GLOB_WILDCARD_TOKENS));
        let too_many_globstars = format!("{}a.rs", "**/".repeat(MAX_GLOB_WILDCARD_TOKENS + 1));
        for bad in [
            "",
            "   ",
            " src/lib.rs",
            "src/lib.rs ",
            "/etc/passwd",
            "\\etc\\passwd",
            "\\\\server\\share\\file.rs",
            "C:\\secret\\file.rs",
            "C:/secret/file.rs",
            "../escape.rs",
            "src/../escape.rs",
            "src\\..\\escape.rs",
            "./src/lib.rs",
            "src/./lib.rs",
            "src//lib.rs",
            "src/",
            "src/\0bad.rs",
            "src/\x1b[31mred.rs",
            "src/\u{0085}c1.rs",
            "src/[unclosed.rs",
            "src/[].rs",
            "src/[!].rs",
            "src/unmatched].rs",
            "src/***.rs",
            oversized.as_str(),
            too_many_wildcards.as_str(),
            too_many_globstars.as_str(),
        ] {
            assert!(
                matches!(
                    ExcludeFilePattern::try_from(bad),
                    Err(ConfigError::InvalidField {
                        field: "exclude_files",
                        ..
                    })
                ),
                "expected ExcludeFilePattern rejection for {bad:?}"
            );
        }

        // Literal-prefix symlink confinement allows non-existent paths and rejects symlinks.
        let ws = tempfile::tempdir().unwrap();
        fs::create_dir(ws.path().join("src")).unwrap();
        fs::write(ws.path().join("src/lib.rs"), "pub fn ok() {}").unwrap();
        assert!(
            validate_exclude_file_confinement(
                ws.path(),
                &ExcludeFilePattern::try_from("src/lib.rs").unwrap()
            )
            .is_ok()
        );
        assert!(
            validate_exclude_file_confinement(
                ws.path(),
                &ExcludeFilePattern::try_from("src/does_not_exist/*.rs").unwrap()
            )
            .is_ok()
        );
        assert!(
            validate_exclude_file_confinement(
                ws.path(),
                &ExcludeFilePattern::try_from("**/*.rs").unwrap()
            )
            .is_ok()
        );

        #[cfg(unix)]
        {
            use std::os::unix::fs::symlink;
            let outside = tempfile::tempdir().unwrap();
            let outside_file = outside.path().join("secret.rs");
            fs::write(&outside_file, "pub fn secret() {}").unwrap();
            symlink(outside.path(), ws.path().join("linked")).unwrap();
            symlink(&outside_file, ws.path().join("src/escape.rs")).unwrap();

            assert!(matches!(
                validate_exclude_file_confinement(
                    ws.path(),
                    &ExcludeFilePattern::try_from("linked/*.rs").unwrap()
                ),
                Err(PathContainmentError::SymlinkDetected { .. })
            ));
            assert!(matches!(
                validate_exclude_file_confinement(
                    ws.path(),
                    &ExcludeFilePattern::try_from("src/escape.rs").unwrap()
                ),
                Err(PathContainmentError::SymlinkDetected { .. })
            ));
        }

        // ExcludeRegexPattern: valid, linear-time, and fail-closed rejections.
        let re = ExcludeRegexPattern::from_str("^demo::legacy_.*$").unwrap();
        assert_eq!(re.as_str(), "^demo::legacy_.*$");
        assert_eq!(re.to_string(), "^demo::legacy_.*$");
        assert_eq!(re.as_ref(), "^demo::legacy_.*$");
        assert_eq!(String::from(re.clone()), "^demo::legacy_.*$");
        assert!(re.is_match("demo::legacy_helper"));
        assert!(!re.is_match("demo::active_helper"));

        let deep_nest = format!(
            "{}a{}",
            "(".repeat((MAX_PATTERN_NEST_LIMIT as usize) + 4),
            ")".repeat((MAX_PATTERN_NEST_LIMIT as usize) + 4)
        );
        let huge_repeat = "a{100000}".to_owned();
        for bad_re in [
            "",
            "   ",
            "[unclosed",
            "(a+)+\\1",
            "foo\x1b[31mbar",
            "foo\0bar",
            oversized.as_str(),
            deep_nest.as_str(),
            huge_repeat.as_str(),
        ] {
            assert!(
                matches!(
                    ExcludeRegexPattern::try_from(bad_re),
                    Err(ConfigError::InvalidField {
                        field: "exclude_re",
                        ..
                    })
                ),
                "expected ExcludeRegexPattern rejection for {bad_re:?}"
            );
        }

        // TestFilterPattern: plain substrings, regexes, dash-prefixed strings, and rejections.
        let tf = TestFilterPattern::try_from("math::add").unwrap();
        assert_eq!(tf.as_str(), "math::add");
        assert_eq!(tf.to_string(), "math::add");
        assert_eq!(tf.as_ref(), "math::add");
        assert_eq!(String::from(tf.clone()), "math::add");
        assert!(tf.is_match("demo::lib::demo::math::add_works"));
        assert!(!tf.is_match("demo::lib::demo::math::sub_works"));

        let dash_tf = TestFilterPattern::from_str("--ignored").unwrap();
        assert!(dash_tf.is_match("--ignored"));
        assert!(!dash_tf.is_match("demo::tests::normal"));

        for bad_tf in [
            "",
            "  ",
            "(unclosed",
            "a{100000}",
            oversized.as_str(),
            "a\nb",
        ] {
            assert!(
                matches!(
                    TestFilterPattern::try_from(bad_tf),
                    Err(ConfigError::InvalidField {
                        field: "test_filters",
                        ..
                    })
                ),
                "expected TestFilterPattern rejection for {bad_tf:?}"
            );
        }
    }

    #[test]
    fn include_regex_pattern_validates_bounds_matching_and_ordering() {
        let re = IncludeRegexPattern::from_str("^demo::core_.*$").unwrap();
        assert_eq!(re.as_str(), "^demo::core_.*$");
        assert_eq!(re.to_string(), "^demo::core_.*$");
        assert_eq!(re.as_ref(), "^demo::core_.*$");
        assert_eq!(String::from(re.clone()), "^demo::core_.*$");
        assert!(re.is_match("demo::core_add"));
        assert!(!re.is_match("demo::legacy_add"));

        let mut list = vec![
            IncludeRegexPattern::try_from("z_fn").unwrap(),
            IncludeRegexPattern::try_from("a_fn").unwrap(),
            IncludeRegexPattern::try_from("a_fn").unwrap(),
        ];
        list.sort();
        list.dedup();
        let ordered: Vec<&str> = list.iter().map(IncludeRegexPattern::as_str).collect();
        assert_eq!(ordered, vec!["a_fn", "z_fn"]);

        let oversized = "a".repeat(MAX_PATTERN_BYTES + 1);
        let deep_nest = format!(
            "{}a{}",
            "(".repeat((MAX_PATTERN_NEST_LIMIT as usize) + 4),
            ")".repeat((MAX_PATTERN_NEST_LIMIT as usize) + 4)
        );
        let huge_repeat = "a{100000}".to_owned();
        for bad_re in [
            "",
            "   ",
            "[unclosed",
            "(a+)+\\1",
            "foo\x1b[31mbar",
            "foo\0bar",
            "foo\u{0085}bar",
            oversized.as_str(),
            deep_nest.as_str(),
            huge_repeat.as_str(),
        ] {
            assert!(
                matches!(
                    IncludeRegexPattern::try_from(bad_re),
                    Err(ConfigError::InvalidField {
                        field: "include_re",
                        ..
                    })
                ),
                "expected IncludeRegexPattern rejection for {bad_re:?}"
            );
        }
    }

    #[test]
    fn pattern_types_hash_consistently_with_equality() {
        use std::collections::hash_map::DefaultHasher;
        use std::hash::{Hash, Hasher};

        fn hash_of<T: Hash>(value: &T) -> u64 {
            let mut hasher = DefaultHasher::new();
            value.hash(&mut hasher);
            hasher.finish()
        }

        let ef1 = ExcludeFilePattern::try_from("src/gen/*.rs").unwrap();
        let ef2 = ExcludeFilePattern::try_from("src/gen/*.rs").unwrap();
        let ef3 = ExcludeFilePattern::try_from("src/other.rs").unwrap();
        assert_eq!(hash_of(&ef1), hash_of(&ef2));
        assert_ne!(ef1, ef3);
        let _ = hash_of(&ef3);

        let er1 = ExcludeRegexPattern::try_from("alpha_fn").unwrap();
        let er2 = ExcludeRegexPattern::try_from("alpha_fn").unwrap();
        let er3 = ExcludeRegexPattern::try_from("beta_fn").unwrap();
        assert_eq!(hash_of(&er1), hash_of(&er2));
        assert_ne!(er1, er3);
        let _ = hash_of(&er3);

        let ir1 = IncludeRegexPattern::try_from("core::").unwrap();
        let ir2 = IncludeRegexPattern::try_from("core::").unwrap();
        let ir3 = IncludeRegexPattern::try_from("util::").unwrap();
        assert_eq!(hash_of(&ir1), hash_of(&ir2));
        assert_ne!(ir1, ir3);
        let _ = hash_of(&ir3);

        let tf1 = TestFilterPattern::try_from("tests::fast").unwrap();
        let tf2 = TestFilterPattern::try_from("tests::fast").unwrap();
        let tf3 = TestFilterPattern::try_from("tests::slow").unwrap();
        assert_eq!(hash_of(&tf1), hash_of(&tf2));
        assert_ne!(tf1, tf3);
        let _ = hash_of(&tf3);
    }
}
