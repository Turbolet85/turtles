use std::path::{Component, Path};

use anstyle_parse::{Parser, Perform, Utf8Parser};

use crate::limits::DEFAULT_MAX_DIAGNOSTIC_BYTES;

pub const REDACTED_EXTERNAL_PATH: &str = "<external-path>";

struct ScrubPerformer {
    out: String,
    max_bytes: usize,
    truncated: bool,
    last_was_space: bool,
}

impl ScrubPerformer {
    fn new(max_bytes: usize) -> Self {
        Self {
            out: String::with_capacity(max_bytes.min(256)),
            max_bytes,
            truncated: false,
            last_was_space: false,
        }
    }

    fn push_safe_char(&mut self, c: char) {
        if self.truncated {
            return;
        }
        if is_forbidden_unicode_control(c) {
            return;
        }
        let next = if c == ' ' {
            if self.last_was_space {
                return;
            }
            self.last_was_space = true;
            ' '
        } else {
            self.last_was_space = false;
            c
        };

        if self.out.len() + next.len_utf8() <= self.max_bytes {
            self.out.push(next);
        } else {
            self.truncated = true;
        }
    }
}

impl Perform for ScrubPerformer {
    fn print(&mut self, c: char) {
        self.push_safe_char(c);
    }

    fn execute(&mut self, byte: u8) {
        if matches!(byte, b'\n' | b'\r' | b'\t') {
            self.push_safe_char(' ');
        }
    }
}

pub fn sanitize_diagnostic_fragment(input: &str, max_bytes: usize) -> String {
    if max_bytes == 0 {
        return String::new();
    }
    let mut parser = Parser::<Utf8Parser>::new();
    let mut performer = ScrubPerformer::new(max_bytes);
    for &byte in input.as_bytes() {
        parser.advance(&mut performer, byte);
    }
    let trimmed = performer.out.trim();
    if trimmed.len() == performer.out.len() {
        performer.out
    } else {
        trimmed.to_owned()
    }
}

pub fn sanitize_diagnostic_default(input: &str) -> String {
    sanitize_diagnostic_fragment(input, DEFAULT_MAX_DIAGNOSTIC_BYTES)
}

pub fn sanitize_diagnostic_with_paths(
    input: &str,
    workspace_root: Option<&Path>,
    max_bytes: usize,
) -> String {
    // Scrub host paths both before and after ANSI/OSC removal so paths bounded by control bytes
    // or split by embedded escape sequences are both redacted.
    let pre_scrubbed = scrub_host_paths_in_text(input, workspace_root);
    let stripped = sanitize_diagnostic_fragment(&pre_scrubbed, usize::MAX);
    let post_scrubbed = scrub_host_paths_in_text(&stripped, workspace_root);
    sanitize_diagnostic_fragment(&post_scrubbed, max_bytes)
}

pub fn scrub_host_path(path: &Path, workspace_root: &Path) -> String {
    if let Ok(rel) = path.strip_prefix(workspace_root) {
        return normalize_relative_components(rel)
            .unwrap_or_else(|| REDACTED_EXTERNAL_PATH.to_owned());
    }

    if path.is_absolute() {
        return REDACTED_EXTERNAL_PATH.to_owned();
    }

    if looks_like_windows_absolute(path.to_string_lossy().as_ref()) {
        return REDACTED_EXTERNAL_PATH.to_owned();
    }

    normalize_relative_components(path).unwrap_or_else(|| REDACTED_EXTERNAL_PATH.to_owned())
}

pub fn scrub_host_paths_in_text(text: &str, workspace_root: Option<&Path>) -> String {
    let mut result = String::with_capacity(text.len());
    let mut idx = 0;
    let bytes = text.as_bytes();

    while idx < bytes.len() {
        let prev_is_delim = idx == 0 || is_path_prefix_delimiter(bytes[idx - 1]);

        if prev_is_delim && let Some(end) = match_absolute_path_span(text, idx) {
            let token = &text[idx..end];
            let replacement = scrub_token_path(token, workspace_root);
            result.push_str(&replacement);
            idx = end;
            continue;
        }

        let Some(ch) = text[idx..].chars().next() else {
            break;
        };
        result.push(ch);
        idx += ch.len_utf8();
    }

    result
}

fn scrub_token_path(token: &str, workspace_root: Option<&Path>) -> String {
    let Some(root) = workspace_root else {
        return REDACTED_EXTERNAL_PATH.to_owned();
    };

    // Preserve `:line` or `:line:col` suffixes when the path itself is inside workspace_root.
    let (path_part, suffix) = split_trailing_location_suffix(token);
    let scrubbed = scrub_host_path(Path::new(path_part), root);
    if scrubbed == REDACTED_EXTERNAL_PATH {
        REDACTED_EXTERNAL_PATH.to_owned()
    } else if let Some(loc) = suffix {
        format!("{scrubbed}{loc}")
    } else {
        scrubbed
    }
}

fn split_trailing_location_suffix(token: &str) -> (&str, Option<&str>) {
    let bytes = token.as_bytes();
    let mut colon_positions = Vec::new();
    for (i, &b) in bytes.iter().enumerate() {
        if b == b':' {
            colon_positions.push(i);
        }
    }

    // Check `:line:col` first, then `:line`.
    if colon_positions.len() >= 2 {
        let second_last = colon_positions[colon_positions.len() - 2];
        let last = colon_positions[colon_positions.len() - 1];
        if second_last > 1
            && is_ascii_digits(&token[second_last + 1..last])
            && is_ascii_digits(&token[last + 1..])
        {
            return (&token[..second_last], Some(&token[second_last..]));
        }
    }

    if let Some(&last) = colon_positions.last()
        && last > 1
        && is_ascii_digits(&token[last + 1..])
    {
        return (&token[..last], Some(&token[last..]));
    }

    (token, None)
}

fn is_ascii_digits(s: &str) -> bool {
    !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit())
}

fn is_path_prefix_delimiter(b: u8) -> bool {
    b.is_ascii_whitespace()
        || b < 0x20
        || b == 0x7f
        || matches!(
            b,
            b'\'' | b'"' | b'`' | b'(' | b'[' | b'{' | b'=' | b':' | b',' | b';'
        )
}

fn match_absolute_path_span(text: &str, start: usize) -> Option<usize> {
    let slice = &text[start..];
    let bytes = slice.as_bytes();

    let is_unix_abs = bytes.len() >= 2 && bytes[0] == b'/' && is_valid_path_start_byte(bytes[1]);
    let is_win_drive = bytes.len() >= 3
        && bytes[0].is_ascii_alphabetic()
        && bytes[1] == b':'
        && matches!(bytes[2], b'\\' | b'/');
    let is_win_unc = bytes.len() >= 3
        && bytes[0] == b'\\'
        && bytes[1] == b'\\'
        && is_valid_path_start_byte(bytes[2]);

    if !(is_unix_abs || is_win_drive || is_win_unc) {
        return None;
    }

    let mut len = 0;
    for ch in slice.chars() {
        if is_path_token_terminator(ch) {
            break;
        }
        len += ch.len_utf8();
    }

    if len < 2 {
        return None;
    }

    // Trim trailing punctuation like `.` or `:` that are sentence terminators.
    while len > 1 && matches!(bytes[len - 1], b'.' | b':') {
        len -= 1;
    }

    if len < 2 { None } else { Some(start + len) }
}

fn is_valid_path_start_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-' | b'~')
}

fn is_path_token_terminator(ch: char) -> bool {
    ch.is_whitespace()
        || is_forbidden_unicode_control(ch)
        || matches!(
            ch,
            '\'' | '"' | '`' | ')' | ']' | '}' | ',' | ';' | '<' | '>' | '\x1b'
        )
}

fn looks_like_windows_absolute(s: &str) -> bool {
    let b = s.as_bytes();
    (b.len() >= 3 && b[0].is_ascii_alphabetic() && b[1] == b':' && matches!(b[2], b'\\' | b'/'))
        || s.starts_with("\\\\")
}

fn normalize_relative_components(path: &Path) -> Option<String> {
    let mut parts = Vec::new();
    for component in path.components() {
        match component {
            Component::CurDir => {}
            Component::Normal(seg) => {
                let text = seg.to_string_lossy();
                if text.contains('\\') {
                    for sub in text.split('\\') {
                        if sub == ".." {
                            return None;
                        }
                        if !sub.is_empty() && sub != "." {
                            parts.push(sanitize_diagnostic_default(sub));
                        }
                    }
                } else {
                    parts.push(sanitize_diagnostic_default(&text));
                }
            }
            Component::ParentDir | Component::RootDir | Component::Prefix(_) => return None,
        }
    }

    if parts.is_empty() {
        Some(".".to_owned())
    } else {
        Some(parts.join("/"))
    }
}

fn is_forbidden_unicode_control(c: char) -> bool {
    let code = u32::from(c);
    code < 0x20
        || code == 0x7f
        || (0x80..=0x9f).contains(&code)
        || (0x202a..=0x202e).contains(&code)
        || (0x2066..=0x2069).contains(&code)
}

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
mod tests {
    use std::path::Path;

    use super::{
        REDACTED_EXTERNAL_PATH, sanitize_diagnostic_fragment, sanitize_diagnostic_with_paths,
        scrub_host_path, scrub_host_paths_in_text,
    };

    #[test]
    fn strips_ansi_csi_osc_and_c0_c1_controls() {
        let dirty = "\x1b[31mred\x1b[0m \x1b]8;;https://evil.test\x07click\x1b]8;;\x07\x00\u{0085}ok\nline2";
        let clean = sanitize_diagnostic_fragment(dirty, 256);
        assert_eq!(clean, "red clickok line2");
        assert!(!clean.contains('\x1b'));
        assert!(!clean.contains('\x07'));
        assert!(!clean.contains('\x00'));
        assert!(!clean.contains('\n'));
    }

    #[test]
    fn caps_at_utf8_char_boundary() {
        let multi = "🦀".repeat(100);
        let capped = sanitize_diagnostic_fragment(&multi, 10);
        assert!(capped.len() <= 10);
        assert_eq!(capped, "🦀🦀");
    }

    #[test]
    fn scrubs_host_paths_relative_and_external() {
        let root = Path::new("/work/repo");
        assert_eq!(
            scrub_host_path(Path::new("/work/repo/src/lib.rs"), root),
            "src/lib.rs"
        );
        assert_eq!(
            scrub_host_path(Path::new("/etc/passwd"), root),
            REDACTED_EXTERNAL_PATH
        );
        assert_eq!(
            scrub_host_path(Path::new("/work/repo/../secret/key.pem"), root),
            REDACTED_EXTERNAL_PATH
        );
        assert_eq!(
            scrub_host_path(Path::new("C:\\Users\\secret\\id.pem"), root),
            REDACTED_EXTERNAL_PATH
        );
    }

    #[test]
    fn scrubs_host_paths_embedded_in_text() {
        let root = Path::new("/work/repo");
        let msg = "failed at /work/repo/src/main.rs:12:3 and /home/alice/secret.pem";
        let scrubbed = scrub_host_paths_in_text(msg, Some(root));
        assert_eq!(scrubbed, "failed at src/main.rs:12:3 and <external-path>");
    }

    #[test]
    fn scrubs_host_path_edge_cases_and_zero_byte_cap() {
        assert_eq!(sanitize_diagnostic_fragment("hello", 0), "");

        let root = Path::new("/work/repo");
        assert_eq!(scrub_host_path(root, root), ".");
        assert_eq!(scrub_host_path(Path::new("src/lib.rs"), root), "src/lib.rs");
        assert_eq!(
            scrub_host_path(Path::new("src\\nested\\lib.rs"), root),
            "src/nested/lib.rs"
        );
        assert_eq!(
            scrub_host_path(Path::new("src\\..\\escape.rs"), root),
            REDACTED_EXTERNAL_PATH
        );
        assert_eq!(
            scrub_host_path(Path::new("\\\\server\\share\\file.rs"), root),
            REDACTED_EXTERNAL_PATH
        );
        assert_eq!(
            scrub_host_paths_in_text("at /work/repo/src/lib.rs:9.", Some(root)),
            "at src/lib.rs:9."
        );
        assert_eq!(
            scrub_host_paths_in_text("at /work/repo/src/lib.rs", None),
            "at <external-path>"
        );
        let with_ansi = sanitize_diagnostic_with_paths(
            "  \x1b[31m/work/repo/src/lib.rs\x1b[0m  ",
            Some(root),
            64,
        );
        assert_eq!(with_ansi, "src/lib.rs");
    }
}
