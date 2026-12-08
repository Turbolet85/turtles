use std::path::{Component, Path};

use anstyle_parse::{Parser, Perform, Utf8Parser};

use crate::limits::DEFAULT_MAX_DIAGNOSTIC_BYTES;

pub const REDACTED_EXTERNAL_PATH: &str = "<external-path>";
pub const REDACTED_SECRET: &str = "<redacted>";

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

struct LineScrubPerformer {
    out: String,
}

impl LineScrubPerformer {
    fn new(capacity: usize) -> Self {
        Self {
            out: String::with_capacity(capacity),
        }
    }
}

impl Perform for LineScrubPerformer {
    fn print(&mut self, c: char) {
        if !is_forbidden_unicode_control(c) {
            self.out.push(c);
        }
    }

    fn execute(&mut self, byte: u8) {
        if byte == b'\t' {
            self.out.push(' ');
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
    match workspace_root {
        Some(root) => sanitize_diagnostic_with_roots(input, &[root], max_bytes),
        None => sanitize_diagnostic_with_roots(input, &[], max_bytes),
    }
}

pub fn sanitize_diagnostic_with_roots(
    input: &str,
    workspace_roots: &[&Path],
    max_bytes: usize,
) -> String {
    // Scrub host paths both before and after ANSI/OSC removal so paths bounded by control bytes
    // or split by embedded escape sequences are both redacted.
    let pre_scrubbed = scrub_host_paths_in_text_with_roots(input, workspace_roots);
    let stripped = sanitize_diagnostic_fragment(&pre_scrubbed, usize::MAX);
    let post_scrubbed = scrub_host_paths_in_text_with_roots(&stripped, workspace_roots);
    let secret_free = scrub_secret_patterns(&post_scrubbed);
    sanitize_diagnostic_fragment(&secret_free, max_bytes)
}

pub fn sanitize_multiline_diagnostic_with_paths(
    input: &str,
    workspace_root: Option<&Path>,
) -> String {
    let normalized = normalize_newlines(input);
    let mut cleaned_lines = Vec::new();
    for line in normalized.split('\n') {
        let pre_scrubbed = scrub_host_paths_in_text(line, workspace_root);
        let mut parser = Parser::<Utf8Parser>::new();
        let mut performer = LineScrubPerformer::new(pre_scrubbed.len());
        for &byte in pre_scrubbed.as_bytes() {
            parser.advance(&mut performer, byte);
        }
        let post_scrubbed = scrub_host_paths_in_text(&performer.out, workspace_root);
        let secret_free = scrub_secret_patterns(&post_scrubbed);
        cleaned_lines.push(secret_free.trim_end_matches(' ').to_owned());
    }
    cleaned_lines.join("\n")
}

pub fn strip_backtrace_lines(text: &str) -> String {
    let normalized = normalize_newlines(text);
    let mut kept = Vec::new();
    let mut in_backtrace = false;

    for line in normalized.split('\n') {
        let trimmed = line.trim();
        let lower = trimmed.to_ascii_lowercase();

        if in_backtrace {
            if is_backtrace_terminator_line(trimmed) {
                in_backtrace = false;
            } else {
                continue;
            }
        }

        if lower.starts_with("stack backtrace:") {
            in_backtrace = true;
            continue;
        }
        if lower.starts_with("note:") && lower.contains("rust_backtrace") {
            continue;
        }

        kept.push(line);
    }

    kept.join("\n")
}

fn normalize_newlines(text: &str) -> String {
    if !text.contains('\r') {
        return text.to_owned();
    }
    text.replace("\r\n", "\n").replace('\r', "\n")
}

fn is_backtrace_terminator_line(trimmed: &str) -> bool {
    trimmed == "failures:"
        || (trimmed.starts_with("---- ") && trimmed.ends_with(" ----"))
        || trimmed.starts_with("test result:")
        || (trimmed.starts_with("thread '") && trimmed.contains("panicked at"))
}

pub fn scrub_host_path(path: &Path, workspace_root: &Path) -> String {
    let raw = path.to_string_lossy();
    if let Some(rel) = strip_workspace_root_portable(raw.as_ref(), workspace_root) {
        return rel;
    }

    if path.is_absolute() || looks_like_windows_absolute(raw.as_ref()) || raw.starts_with('/') {
        return REDACTED_EXTERNAL_PATH.to_owned();
    }

    normalize_relative_components(path).unwrap_or_else(|| REDACTED_EXTERNAL_PATH.to_owned())
}

pub fn scrub_host_paths_in_text(text: &str, workspace_root: Option<&Path>) -> String {
    match workspace_root {
        Some(root) => scrub_host_paths_in_text_with_roots(text, &[root]),
        None => scrub_host_paths_in_text_with_roots(text, &[]),
    }
}

pub fn scrub_host_paths_in_text_with_roots(text: &str, workspace_roots: &[&Path]) -> String {
    let mut result = String::with_capacity(text.len());
    let mut idx = 0;
    let bytes = text.as_bytes();

    while idx < bytes.len() {
        let prev_is_delim = idx == 0 || is_path_prefix_delimiter(bytes[idx - 1]);

        if prev_is_delim && let Some(end) = match_absolute_path_span(text, idx) {
            let token = &text[idx..end];
            let replacement = scrub_token_path_with_roots(token, workspace_roots);
            result.push_str(&replacement);
            idx = end;
            continue;
        }

        let ch = text[idx..].chars().next().unwrap_or(' ');
        result.push(ch);
        idx += ch.len_utf8();
    }

    normalize_relative_posix_paths_in_text(&result)
}

pub fn normalize_relative_posix_paths_in_text(text: &str) -> String {
    let mut result = String::with_capacity(text.len());
    let mut idx = 0;
    let bytes = text.as_bytes();

    while idx < bytes.len() {
        let prev_is_delim = idx == 0 || is_path_prefix_delimiter(bytes[idx - 1]);

        if prev_is_delim && let Some((end, replacement)) = match_relative_path_span(text, idx) {
            result.push_str(&replacement);
            idx = end;
            continue;
        }

        let ch = text[idx..].chars().next().unwrap_or(' ');
        result.push(ch);
        idx += ch.len_utf8();
    }

    result
}

pub fn scrub_secret_patterns(text: &str) -> String {
    let mut result = String::with_capacity(text.len());
    let mut idx = 0;
    let bytes = text.as_bytes();

    while idx < bytes.len() {
        let at_boundary = idx == 0 || !is_word_byte(bytes[idx - 1]);

        if at_boundary {
            if let Some((end, replacement)) = match_bearer_token(text, idx) {
                result.push_str(&replacement);
                idx = end;
                continue;
            }
            if let Some(end) = match_prefixed_secret_token(text, idx) {
                result.push_str(REDACTED_SECRET);
                idx = end;
                continue;
            }
            if let Some((end, replacement)) = match_secret_assignment(text, idx) {
                result.push_str(&replacement);
                idx = end;
                continue;
            }
        }

        let ch = text[idx..].chars().next().unwrap_or(' ');
        result.push(ch);
        idx += ch.len_utf8();
    }

    result
}

fn scrub_token_path_with_roots(token: &str, workspace_roots: &[&Path]) -> String {
    if workspace_roots.is_empty() {
        return REDACTED_EXTERNAL_PATH.to_owned();
    }

    // Preserve `:line` or `:line:col` suffixes when the path itself is inside a workspace root.
    let (path_part, suffix) = split_trailing_location_suffix(token);
    for root in workspace_roots {
        if let Some(rel) = strip_workspace_root_portable(path_part, root) {
            return match suffix {
                Some(loc) => format!("{rel}{loc}"),
                None => rel,
            };
        }
    }

    REDACTED_EXTERNAL_PATH.to_owned()
}

fn strip_workspace_root_portable(raw_path: &str, workspace_root: &Path) -> Option<String> {
    let root_raw = workspace_root.to_string_lossy();
    let root_norm = normalize_slash_path(root_raw.as_ref());
    if root_norm.is_empty() {
        return None;
    }

    let path_norm = normalize_slash_path(raw_path);
    let root_cmp = lowercase_windows_drive(&root_norm);
    let path_cmp = lowercase_windows_drive(&path_norm);

    let rest = path_cmp.strip_prefix(&root_cmp)?;
    if rest.is_empty() {
        return Some(".".to_owned());
    }

    let rel_slice = if root_cmp == "/" {
        &path_norm[1..]
    } else if rest.starts_with('/') {
        &path_norm[root_norm.len() + 1..]
    } else {
        return None;
    };

    normalize_relative_segments(rel_slice)
}

fn normalize_slash_path(raw: &str) -> String {
    let stripped = raw.strip_prefix(r"\\?\").unwrap_or(raw);
    let mut s = stripped.replace('\\', "/");
    while s.len() > 1 && s.ends_with('/') {
        s.pop();
    }
    s
}

fn lowercase_windows_drive(slash_path: &str) -> String {
    let bytes = slash_path.as_bytes();
    if bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' {
        let mut out = String::with_capacity(slash_path.len());
        out.push((bytes[0] as char).to_ascii_lowercase());
        out.push_str(&slash_path[1..]);
        out
    } else {
        slash_path.to_owned()
    }
}

fn normalize_relative_segments(rel: &str) -> Option<String> {
    let mut parts = Vec::new();
    for seg in rel.split('/') {
        if seg == ".." {
            return None;
        }
        if !seg.is_empty() && seg != "." {
            parts.push(sanitize_diagnostic_default(seg));
        }
    }
    if parts.is_empty() {
        Some(".".to_owned())
    } else {
        Some(parts.join("/"))
    }
}

fn match_relative_path_span(text: &str, start: usize) -> Option<(usize, String)> {
    let slice = &text[start..];
    let bytes = slice.as_bytes();
    if bytes.len() < 3 {
        return None;
    }

    let starts_curdir =
        bytes[0] == b'.' && matches!(bytes[1], b'/' | b'\\') && is_valid_path_start_byte(bytes[2]);
    let starts_rel_word = !starts_curdir && is_valid_path_start_byte(bytes[0]) && bytes[0] != b'.';

    if !(starts_curdir || starts_rel_word) {
        return None;
    }

    let mut len = 0;
    for ch in slice.chars() {
        if is_path_token_terminator(ch) {
            break;
        }
        len += ch.len_utf8();
    }
    while len > 1 && matches!(bytes[len - 1], b'.' | b':') {
        len -= 1;
    }
    if len < 3 {
        return None;
    }

    let token = &slice[..len];
    let (path_part, suffix) = split_trailing_location_suffix(token);

    if starts_rel_word {
        if !path_part.contains('\\') || looks_like_windows_absolute(path_part) {
            return None;
        }
        if suffix.is_none() && !has_known_relative_file_extension(path_part) {
            return None;
        }
    }

    let slashed = path_part.replace('\\', "/");
    let normalized = normalize_relative_segments(&slashed)?;
    if normalized == "." {
        return None;
    }

    let replacement = match suffix {
        Some(loc) => format!("{normalized}{loc}"),
        None => normalized,
    };
    Some((start + len, replacement))
}

fn has_known_relative_file_extension(path_part: &str) -> bool {
    const EXTS: &[&str] = &[
        ".rs", ".toml", ".md", ".json", ".txt", ".yml", ".yaml", ".diff", ".sh", ".ps1", ".lock",
    ];
    let lower = path_part.to_ascii_lowercase();
    EXTS.iter().any(|ext| lower.ends_with(ext))
}

fn is_word_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_'
}

fn is_secret_token_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.' | b'+' | b'/' | b'=' | b'~')
}

fn match_bearer_token(text: &str, start: usize) -> Option<(usize, String)> {
    let slice = &text[start..];
    if slice.len() < 7
        || slice
            .as_bytes()
            .get(..6)
            .is_none_or(|b| !b.eq_ignore_ascii_case(b"bearer"))
    {
        return None;
    }
    let after_word = &slice[6..];
    let spaces = after_word.bytes().take_while(|&b| b == b' ').count();
    if spaces == 0 {
        return None;
    }
    let token_start = 6 + spaces;
    let token_slice = &slice[token_start..];
    let token_len = token_slice
        .bytes()
        .take_while(|&b| is_secret_token_byte(b))
        .count();
    if token_len < 6 {
        return None;
    }
    Some((
        start + token_start + token_len,
        format!("Bearer {REDACTED_SECRET}"),
    ))
}

fn match_prefixed_secret_token(text: &str, start: usize) -> Option<usize> {
    const PREFIXES: &[(&str, usize)] = &[
        ("github_pat_", 8),
        ("ghp_", 8),
        ("gho_", 8),
        ("ghu_", 8),
        ("ghs_", 8),
        ("ghr_", 8),
        ("glpat-", 8),
        ("AKIA", 12),
        ("ASIA", 12),
        ("xoxb-", 8),
        ("xoxp-", 8),
        ("xoxa-", 8),
        ("xoxr-", 8),
        ("xoxs-", 8),
    ];
    let slice = &text[start..];
    for &(prefix, min_rest) in PREFIXES {
        if let Some(rest) = slice.strip_prefix(prefix) {
            let rest_len = rest
                .bytes()
                .take_while(|&b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-'))
                .count();
            if rest_len >= min_rest {
                return Some(start + prefix.len() + rest_len);
            }
        }
    }
    None
}

fn match_secret_assignment(text: &str, start: usize) -> Option<(usize, String)> {
    let slice = &text[start..];
    let bytes = slice.as_bytes();
    if !(bytes[0].is_ascii_alphabetic() || bytes[0] == b'_') {
        return None;
    }

    let key_len = bytes
        .iter()
        .take_while(|&&b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-'))
        .count();
    if key_len >= bytes.len() || bytes[key_len] != b'=' {
        return None;
    }
    // Never match Rust `==` equality expressions.
    if key_len + 1 < bytes.len() && bytes[key_len + 1] == b'=' {
        return None;
    }

    let key = &slice[..key_len];
    let upper = key.to_ascii_uppercase();
    let is_secret_key = upper.contains("SECRET")
        || upper.contains("TOKEN")
        || upper.contains("PASSWORD")
        || upper.contains("API_KEY");
    if !is_secret_key {
        return None;
    }

    let val_start = key_len + 1;
    let rest = &slice[val_start..];
    if rest.is_empty() || rest.starts_with(REDACTED_SECRET) {
        return None;
    }

    if let Some(quote) = rest
        .as_bytes()
        .first()
        .copied()
        .filter(|&b| b == b'"' || b == b'\'')
    {
        let after_quote = &rest[1..];
        let val_len = after_quote.bytes().take_while(|&b| b != quote).count();
        if val_len == 0 || after_quote.starts_with(REDACTED_SECRET) {
            return None;
        }
        let closing = usize::from(val_len < after_quote.len());
        let quote_ch = quote as char;
        return Some((
            start + val_start + 1 + val_len + closing,
            format!("{key}={quote_ch}{REDACTED_SECRET}{quote_ch}"),
        ));
    }

    let val_len = rest
        .chars()
        .take_while(|&c| {
            !c.is_whitespace() && !matches!(c, ',' | ';' | ')' | ']' | '}' | '"' | '\'' | '`')
        })
        .map(char::len_utf8)
        .sum::<usize>();
    if val_len == 0 {
        return None;
    }

    Some((
        start + val_start + val_len,
        format!("{key}={REDACTED_SECRET}"),
    ))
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
        && (is_valid_path_start_byte(bytes[2]) || bytes[2] == b'?');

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
        REDACTED_EXTERNAL_PATH, REDACTED_SECRET, normalize_relative_posix_paths_in_text,
        sanitize_diagnostic_fragment, sanitize_diagnostic_with_paths,
        sanitize_diagnostic_with_roots, sanitize_multiline_diagnostic_with_paths, scrub_host_path,
        scrub_host_paths_in_text, scrub_host_paths_in_text_with_roots, scrub_secret_patterns,
        strip_backtrace_lines,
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

    #[test]
    fn multi_root_and_windows_paths_normalize_to_posix() {
        let scratch = Path::new("/tmp/turtles-scratch-123/ws");
        let target = Path::new("/work/repo");
        let win_root = Path::new(r"C:\Users\user\repo");
        let roots = [scratch, target, win_root];

        let input = "scratch /tmp/turtles-scratch-123/ws/src/lib.rs:14:9 target /work/repo/crates/a/src/main.rs:5 ext /etc/shadow win C:\\Users\\user\\repo\\src\\win.rs:3:1 unc \\\\?\\C:\\Users\\user\\repo\\src\\u.rs:7 other \\\\server\\share\\secret.txt";
        let out = scrub_host_paths_in_text_with_roots(input, &roots);
        assert_eq!(
            out,
            "scratch src/lib.rs:14:9 target crates/a/src/main.rs:5 ext <external-path> win src/win.rs:3:1 unc src/u.rs:7 other <external-path>"
        );

        // Case-insensitive Windows drive match and trailing slash root handling.
        let lower_drive = scrub_host_paths_in_text_with_roots(
            r"panicked at c:\Users\user\repo\src\lib.rs:9:2",
            &[Path::new(r"C:\Users\user\repo\")],
        );
        assert_eq!(lower_drive, "panicked at src/lib.rs:9:2");

        // Non-matching sibling prefix and empty root must not match.
        assert_eq!(
            scrub_host_paths_in_text_with_roots(
                "at /work/repo2/src/lib.rs",
                &[Path::new(""), target]
            ),
            "at <external-path>"
        );

        // Root `/` strips leading slash cleanly.
        assert_eq!(
            scrub_host_paths_in_text_with_roots("at /src/lib.rs", &[Path::new("/")]),
            "at src/lib.rs"
        );
    }

    #[test]
    fn normalizes_relative_windows_and_curdir_paths_without_corrupting_text() {
        assert_eq!(
            normalize_relative_posix_paths_in_text(
                r"panicked at src\lib.rs:12:5 and crates\foo\Cargo.toml and ./src/main.rs:7 and .\tests\a.rs"
            ),
            "panicked at src/lib.rs:12:5 and crates/foo/Cargo.toml and src/main.rs:7 and tests/a.rs"
        );
        // Non-path backslash strings, traversal, and bare curdir remain untouched.
        let preserved = r#"assertion "a\nb" != "c\td" ./.. ./ . foo\bar"#;
        assert_eq!(normalize_relative_posix_paths_in_text(preserved), preserved);
        // `..` inside `./../secret.rs` is not normalized.
        assert_eq!(
            normalize_relative_posix_paths_in_text("at ./../secret.rs"),
            "at ./../secret.rs"
        );
    }

    #[test]
    fn scrubs_secret_patterns_while_preserving_assertions() {
        let input = "auth Bearer eyJhbGciOiJIUzI1NiJ9 gh ghp_1234567890abcdef pat github_pat_1234567890abcdef gl glpat-abcdefgh1234 aws AKIA1234567890ABCDEF slack xoxb-1234567890-abcdef env MY_API_SECRET=supersecret123 DB_PASSWORD=\"pw 123\" AUTH_TOKEN='tok_999' already API_KEY=<redacted> qalready API_KEY=\"<redacted>\"";
        let clean = scrub_secret_patterns(input);
        assert!(!clean.contains("eyJhbGciOiJIUzI1NiJ9"));
        assert!(!clean.contains("ghp_1234567890abcdef"));
        assert!(!clean.contains("github_pat_1234567890abcdef"));
        assert!(!clean.contains("glpat-abcdefgh1234"));
        assert!(!clean.contains("AKIA1234567890ABCDEF"));
        assert!(!clean.contains("xoxb-1234567890-abcdef"));
        assert!(!clean.contains("supersecret123"));
        assert!(!clean.contains("pw 123"));
        assert!(!clean.contains("tok_999"));
        assert!(clean.contains(&format!("Bearer {REDACTED_SECRET}")));
        assert!(clean.contains(&format!("MY_API_SECRET={REDACTED_SECRET}")));
        assert!(clean.contains(&format!("DB_PASSWORD=\"{REDACTED_SECRET}\"")));
        assert!(clean.contains(&format!("AUTH_TOKEN='{REDACTED_SECRET}'")));

        // Ordinary Rust assertion text, multi-byte UTF-8, and `==` comparisons stay intact.
        let safe = "assertion `left == right` failed: 🦀🦀🦀🦀 token==actual bearer short BEARER abc12 MY_SECRET= EMPTY_TOKEN=\"\" NORMAL_VAR=12345";
        assert_eq!(scrub_secret_patterns(safe), safe);
    }

    #[test]
    fn sanitize_multiline_preserves_usage_structure_and_scrubs_controls_paths_and_secrets() {
        let root = Path::new("/work/repo");
        let dirty = "\x1b[31merror:\x1b[0m bad /etc/passwd\r\n\r\nUsage:\r\n  \tturtles run /work/repo/src/lib.rs\x1b]8;;https://evil.test\x07\u{202e}\x00   \r\n  API_TOKEN=secret_val_999";
        let clean = sanitize_multiline_diagnostic_with_paths(dirty, Some(root));
        assert_eq!(
            clean,
            "error: bad <external-path>\n\nUsage:\n   turtles run src/lib.rs\n  API_TOKEN=<redacted>"
        );
        assert!(!clean.contains('\r'));
        assert!(!clean.contains('\t'));
        assert!(!clean.contains('\x1b'));
        assert!(!clean.contains('\u{202e}'));
    }

    #[test]
    fn strips_rust_stack_backtraces_and_backtrace_notes() {
        let output = "\
thread 'tests::boom' panicked at src/lib.rs:12:5:\r\n\
assertion `left == right` failed\r\n\
  left: 1\r\n\
 right: 2\r\n\
stack backtrace:\r\n\
   0: rust_begin_unwind\r\n\
             at /rustc/abc/library/std/src/panicking.rs:645:5\r\n\
   1: my_crate::tests::boom\r\n\
             at ./src/lib.rs:12:5\r\n\
note: Some details are omitted, run with `RUST_BACKTRACE=full` for a verbose backtrace.\r\n\
\r\n\
failures:\r\n\
    tests::boom\r\n\
\r\n\
test result: FAILED. 0 passed; 1 failed;\r\n\
note: run with `RUST_BACKTRACE=1` environment variable to display a backtrace";

        let stripped = strip_backtrace_lines(output);
        assert!(stripped.contains("thread 'tests::boom' panicked at src/lib.rs:12:5:"));
        assert!(stripped.contains("assertion `left == right` failed"));
        assert!(stripped.contains("failures:"));
        assert!(stripped.contains("test result: FAILED."));
        assert!(!stripped.contains("stack backtrace:"));
        assert!(!stripped.contains("rust_begin_unwind"));
        assert!(!stripped.contains("RUST_BACKTRACE"));

        // Also handles multi-root sanitize_diagnostic_with_roots with UTF-8 cap + secrets.
        let root = Path::new("/tmp/scratch");
        let capped = sanitize_diagnostic_with_roots(
            "panicked at /tmp/scratch/src/lib.rs:4:1 ghp_1234567890abcdef 🦀🦀🦀",
            &[root],
            48,
        );
        assert!(capped.len() <= 48);
        assert!(capped.contains("src/lib.rs:4:1"));
        assert!(capped.contains("<redacted>"));
        assert!(!capped.contains("ghp_1234567890abcdef"));
    }
}
