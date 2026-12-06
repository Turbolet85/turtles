//! Bounded, sanitized failure excerpt extraction for failing baseline tests.

use std::path::Path;

use turtles_model::{
    DEFAULT_MAX_DIAGNOSTIC_BYTES, MAX_BASELINE_STDERR_BYTES, sanitize_diagnostic_with_roots,
    strip_backtrace_lines,
};

use crate::baseline::BaselineTestFailure;
use crate::process::IsolatedCommandOutput;

const MAX_EXCERPT_LINES: usize = 3;
const MAX_STDERR_EXCERPT_LINES: usize = 16;
const FALLBACK_NO_OUTPUT: &str = "test failed without diagnostic output";

/// Extracts a concise, sanitized, single-line UTF-8 failure summary (`<= 256` bytes)
/// from bounded baseline child `stdout`/`stderr`, stripping stack backtraces,
/// normalizing workspace paths to relative POSIX `/` form, and redacting external
/// paths, secrets, and terminal control sequences.
pub fn extract_baseline_failure_summary(
    test_name: &str,
    out: &IsolatedCommandOutput,
    workspace_roots: &[&Path],
) -> String {
    extract_baseline_summary_bounded(
        test_name,
        out,
        workspace_roots,
        MAX_EXCERPT_LINES,
        DEFAULT_MAX_DIAGNOSTIC_BYTES,
    )
}

/// Extracts a richer, sanitized root-cause failure excerpt (`<= MAX_BASELINE_STDERR_BYTES`,
/// 2048 bytes) for operator stderr output, stripping libtest/wrapper boilerplate and stack
/// backtraces while prioritizing panic and assertion detail lines.
pub fn extract_baseline_stderr_summary(
    test_name: &str,
    out: &IsolatedCommandOutput,
    workspace_roots: &[&Path],
) -> String {
    extract_baseline_summary_bounded(
        test_name,
        out,
        workspace_roots,
        MAX_STDERR_EXCERPT_LINES,
        MAX_BASELINE_STDERR_BYTES,
    )
}

fn extract_baseline_summary_bounded(
    test_name: &str,
    out: &IsolatedCommandOutput,
    workspace_roots: &[&Path],
    max_lines: usize,
    max_bytes: usize,
) -> String {
    if out.timed_out {
        return sanitize_diagnostic_with_roots(
            &format!("timed out after {}ms", out.duration_ms),
            workspace_roots,
            max_bytes,
        );
    }

    let stdout_lossy = String::from_utf8_lossy(&out.stdout);
    let stderr_lossy = String::from_utf8_lossy(&out.stderr);
    let stdout_clean = strip_backtrace_lines(stdout_lossy.as_ref());
    let stderr_clean = strip_backtrace_lines(stderr_lossy.as_ref());

    let captured_section = extract_libtest_captured_section(&stdout_clean, test_name);
    let raw_summary = captured_section
        .as_deref()
        .and_then(|s| extract_panic_excerpt(s, max_lines))
        .or_else(|| extract_panic_excerpt(&stderr_clean, max_lines))
        .or_else(|| extract_panic_excerpt(&stdout_clean, max_lines))
        .or_else(|| {
            captured_section
                .as_deref()
                .and_then(|s| extract_meaningful_lines(s, max_lines))
        })
        .or_else(|| extract_meaningful_lines(&stderr_clean, max_lines))
        .or_else(|| extract_meaningful_lines(&stdout_clean, max_lines));

    if let Some(summary) = raw_summary {
        let sanitized = sanitize_diagnostic_with_roots(&summary, workspace_roots, max_bytes);
        if !sanitized.is_empty() {
            return sanitized;
        }
    }

    let fallback = fallback_status_summary(out);
    sanitize_diagnostic_with_roots(&fallback, workspace_roots, max_bytes)
}

/// Formats a concise, non-duplicated failure detail string for `BaselineFailureError`
/// and `FlakyBaselineError` (`Display` / `diagnostics.jsonl` compact channel).
pub fn format_baseline_failure_detail(failures: &[BaselineTestFailure]) -> String {
    match failures {
        [] => String::new(),
        [single] => format!("{}: {}", single.test_key, single.failure_summary),
        [first, rest @ ..] => format!(
            "{} (+{} more): {}",
            first.test_key,
            rest.len(),
            first.failure_summary
        ),
    }
}

/// Formats a bounded root-cause failure detail string (`<= MAX_BASELINE_STDERR_BYTES`)
/// for operator `stderr` output.
pub fn format_baseline_stderr_detail(failures: &[BaselineTestFailure]) -> String {
    match failures {
        [] => String::new(),
        [single] => format!("{}: {}", single.test_key, single.stderr_summary),
        [first, rest @ ..] => format!(
            "{} (+{} more): {}",
            first.test_key,
            rest.len(),
            first.stderr_summary
        ),
    }
}

pub(crate) fn is_generic_fallback_summary(summary: &str) -> bool {
    summary.is_empty()
        || summary == FALLBACK_NO_OUTPUT
        || summary.starts_with("exited with status ")
        || summary.starts_with("terminated by signal ")
}

fn fallback_status_summary(out: &IsolatedCommandOutput) -> String {
    if let Some(sig) = out.exit_signal {
        format!("terminated by signal {sig}")
    } else if let Some(code) = out.exit_code {
        format!("exited with status {code}")
    } else {
        FALLBACK_NO_OUTPUT.to_owned()
    }
}

fn extract_libtest_captured_section(text: &str, test_name: &str) -> Option<String> {
    let stdout_header = format!("---- {test_name} stdout ----");
    let stderr_header = format!("---- {test_name} stderr ----");
    let lines: Vec<&str> = text.lines().collect();

    let start_idx = lines
        .iter()
        .position(|line| {
            let trimmed = line.trim();
            trimmed == stdout_header || trimmed == stderr_header
        })
        .or_else(|| {
            lines.iter().position(|line| {
                let trimmed = line.trim();
                trimmed.starts_with("---- ")
                    && (trimmed.ends_with(" stdout ----") || trimmed.ends_with(" stderr ----"))
            })
        })?;

    let mut body = Vec::new();
    for line in &lines[start_idx + 1..] {
        let trimmed = line.trim();
        if is_libtest_section_boundary(trimmed) {
            break;
        }
        body.push(*line);
    }

    if body.iter().all(|line| line.trim().is_empty()) {
        None
    } else {
        Some(body.join("\n"))
    }
}

fn extract_panic_excerpt(text: &str, max_lines: usize) -> Option<String> {
    let lines: Vec<&str> = text.lines().collect();
    let panic_idx = lines
        .iter()
        .position(|line| line.contains("panicked at "))?;

    let header_line = lines[panic_idx].trim();
    let normalized_header = header_line
        .find("panicked at ")
        .map_or(header_line, |pos| &header_line[pos..]);

    let mut segments: Vec<String> = Vec::with_capacity(max_lines);
    let mut cursor = panic_idx + 1;

    // Combine `panicked at <loc>:` with the immediate panic message line so `left:` / `right:`
    // assertion lines both fit cleanly within `max_lines`.
    if normalized_header.ends_with(':') {
        let mut combined = normalized_header.to_owned();
        while cursor < lines.len() {
            let trimmed = lines[cursor].trim();
            if is_libtest_section_boundary(trimmed) {
                break;
            }
            cursor += 1;
            if !trimmed.is_empty() {
                combined.push(' ');
                combined.push_str(trimmed);
                break;
            }
        }
        segments.push(combined);
    } else {
        segments.push(normalized_header.to_owned());
    }

    while cursor < lines.len() && segments.len() < max_lines {
        let trimmed = lines[cursor].trim();
        cursor += 1;
        if is_libtest_section_boundary(trimmed) {
            break;
        }
        if trimmed.is_empty() || is_libtest_boilerplate(trimmed) {
            continue;
        }
        segments.push(trimmed.to_owned());
    }

    Some(segments.join("; "))
}

fn extract_meaningful_lines(text: &str, max_lines: usize) -> Option<String> {
    let mut kept = Vec::with_capacity(max_lines);
    for line in text.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || is_libtest_boilerplate(trimmed) {
            continue;
        }
        kept.push(trimmed);
        if kept.len() >= max_lines {
            break;
        }
    }
    if kept.is_empty() {
        None
    } else {
        Some(kept.join("; "))
    }
}

fn is_libtest_section_boundary(trimmed: &str) -> bool {
    trimmed == "failures:"
        || trimmed.starts_with("test result:")
        || (trimmed.starts_with("---- ") && trimmed.ends_with(" ----"))
}

fn is_libtest_boilerplate(trimmed: &str) -> bool {
    is_libtest_section_boundary(trimmed)
        || (trimmed.starts_with("running ")
            && (trimmed.ends_with(" test") || trimmed.ends_with(" tests")))
        || (trimmed.starts_with("test ")
            && (trimmed.ends_with(" ... FAILED")
                || trimmed.ends_with(" ... ok")
                || trimmed.ends_with(" ... ignored")))
}

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
mod tests {
    use std::path::Path;

    use turtles_model::{
        CanonicalTestKey, DEFAULT_MAX_DIAGNOSTIC_BYTES, MAX_BASELINE_STDERR_BYTES,
    };

    use super::{
        extract_baseline_failure_summary, extract_baseline_stderr_summary,
        format_baseline_failure_detail, format_baseline_stderr_detail, is_generic_fallback_summary,
    };
    use crate::baseline::BaselineTestFailure;
    use crate::process::IsolatedCommandOutput;

    fn make_out(
        exit_code: Option<i32>,
        exit_signal: Option<i32>,
        stdout: &str,
        stderr: &str,
        timed_out: bool,
        duration_ms: u64,
    ) -> IsolatedCommandOutput {
        IsolatedCommandOutput {
            exit_code,
            exit_signal,
            stdout: stdout.as_bytes().to_vec(),
            stderr: stderr.as_bytes().to_vec(),
            timed_out,
            cancelled: false,
            output_limit_exceeded: None,
            duration_ms,
        }
    }

    #[test]
    fn extracts_sanitized_posix_capped_summary_without_backtraces() {
        let scratch = Path::new("/tmp/turtles-scratch/ws");
        let target = Path::new("/work/repo");
        let roots = [scratch, target];

        // 1. Standard libtest panic with ANSI/OSC, scratch path, external path, secret, and stack backtrace.
        let libtest_stdout = "\
running 1 test\r\n\
test tests::add_fails ... FAILED\r\n\
\r\n\
failures:\r\n\
\r\n\
---- tests::add_fails stdout ----\r\n\
\r\n\
thread 'tests::add_fails' panicked at /tmp/turtles-scratch/ws/src/lib.rs:14:9:\r\n\
\x1b[31massertion `left == right` failed\x1b[0m \x1b]8;;https://evil.test\x07click\x1b]8;;\x07\r\n\
  left: 3 /etc/passwd ghp_1234567890abcdef\r\n\
 right: 4\r\n\
stack backtrace:\r\n\
   0: rust_begin_unwind\r\n\
             at /rustc/hash/library/std/src/panicking.rs:645:5\r\n\
   1: demo::tests::add_fails\r\n\
             at ./src/lib.rs:14:9\r\n\
note: Some details are omitted, run with `RUST_BACKTRACE=full` for a verbose backtrace.\r\n\
\r\n\
failures:\r\n\
    tests::add_fails\r\n\
\r\n\
test result: FAILED. 0 passed; 1 failed; 0 ignored; 0 measured; 0 filtered out\r\n";

        let out = make_out(Some(101), None, libtest_stdout, "", false, 12);
        let summary = extract_baseline_failure_summary("tests::add_fails", &out, &roots);
        assert!(summary.len() <= DEFAULT_MAX_DIAGNOSTIC_BYTES);
        assert!(summary.contains("panicked at src/lib.rs:14:9:"));
        assert!(summary.contains("assertion `left == right` failed"));
        assert!(summary.contains("left: 3 <external-path> <redacted>"));
        assert!(summary.contains("right: 4"));
        assert!(!summary.contains("/tmp/turtles-scratch"));
        assert!(!summary.contains("/etc/passwd"));
        assert!(!summary.contains("ghp_1234567890abcdef"));
        assert!(!summary.contains("stack backtrace:"));
        assert!(!summary.contains("rust_begin_unwind"));
        assert!(!summary.contains("RUST_BACKTRACE"));
        assert!(!summary.contains('\x1b'));
        assert!(!summary.contains('\x07'));
        assert!(!summary.contains('\n'));
        assert!(!is_generic_fallback_summary(&summary));

        // 2. Windows relative backslash path normalization and multi-byte UTF-8 256-byte cap.
        let win_stdout = format!(
            "---- tests::utf8_boom stdout ----\r\nthread 'tests::utf8_boom' panicked at crates\\demo\\src\\lib.rs:9:3:\r\n{}END",
            "🦀".repeat(80)
        );
        let win_out = make_out(Some(101), None, &win_stdout, "", false, 8);
        let win_summary = extract_baseline_failure_summary("tests::utf8_boom", &win_out, &roots);
        assert!(win_summary.len() <= DEFAULT_MAX_DIAGNOSTIC_BYTES);
        assert!(win_summary.contains("panicked at crates/demo/src/lib.rs:9:3:"));
        assert!(!win_summary.contains('\\'));
        assert!(!win_summary.contains("END"));
    }

    #[test]
    fn covers_result_err_stderr_timeout_signal_status_and_detail_formatting() {
        let root = Path::new("/work/repo");
        let roots = [root];

        // Result::Err captured output (no `panicked at` line)
        let result_err_out = make_out(
            Some(101),
            None,
            "running 1 test\ntest err_case ... FAILED\n\nfailures:\n\n---- err_case stdout ----\nError: \"db unreachable\"\n\nfailures:\n    err_case\n",
            "",
            false,
            5,
        );
        let err_summary = extract_baseline_failure_summary("err_case", &result_err_out, &roots);
        assert_eq!(err_summary, "Error: \"db unreachable\"");

        // Fallback to any `---- ... stderr ----` header when test name differs
        let alt_section = make_out(
            Some(101),
            None,
            "---- other_name stderr ----\nline a\nline b\nline c\nline d\nfailures:\n",
            "",
            false,
            5,
        );
        assert_eq!(
            extract_baseline_failure_summary("missing_name", &alt_section, &roots),
            "line a; line b; line c"
        );

        // Single-line old-style panic in stderr
        let stderr_panic = make_out(
            Some(101),
            None,
            "",
            "thread 'old' panicked at 'explicit boom'\nsecond line\n",
            false,
            5,
        );
        assert_eq!(
            extract_baseline_failure_summary("old", &stderr_panic, &roots),
            "panicked at 'explicit boom'; second line"
        );

        // Panic header followed immediately by boundary
        let bare_panic = make_out(
            Some(101),
            None,
            "thread 'bare' panicked at src/lib.rs:1:1:\n\nfailures:\n",
            "",
            false,
            5,
        );
        assert_eq!(
            extract_baseline_failure_summary("bare", &bare_panic, &roots),
            "panicked at src/lib.rs:1:1:"
        );

        // Non-panic stderr fallback & stdout-only meaningful fallback
        let stderr_only = make_out(Some(1), None, "", "fatal error line\n", false, 5);
        assert_eq!(
            extract_baseline_failure_summary("t", &stderr_only, &roots),
            "fatal error line"
        );

        let stdout_only = make_out(
            Some(1),
            None,
            "running 1 test\ntest t ... FAILED\nplain failure reason\n",
            "",
            false,
            5,
        );
        assert_eq!(
            extract_baseline_failure_summary("t", &stdout_only, &roots),
            "plain failure reason"
        );

        // ANSI-only output falls back to exit status
        let ansi_only = make_out(Some(101), None, "\x1b[31m\x1b[0m", "", false, 5);
        let ansi_summary = extract_baseline_failure_summary("t", &ansi_only, &roots);
        assert_eq!(ansi_summary, "exited with status 101");
        assert!(is_generic_fallback_summary(&ansi_summary));

        // Empty captured section falls back cleanly to signal / no-output / timeout
        let timeout_out = make_out(None, Some(9), "", "", true, 420);
        assert_eq!(
            extract_baseline_failure_summary("t", &timeout_out, &roots),
            "timed out after 420ms"
        );

        let signal_out = make_out(
            None,
            Some(11),
            "---- t stdout ----\n\nfailures:\n",
            "",
            false,
            5,
        );
        let sig_summary = extract_baseline_failure_summary("t", &signal_out, &roots);
        assert_eq!(sig_summary, "terminated by signal 11");
        assert!(is_generic_fallback_summary(&sig_summary));

        let empty_out = make_out(None, None, "", "", false, 5);
        let empty_summary = extract_baseline_failure_summary("t", &empty_out, &roots);
        assert_eq!(empty_summary, "test failed without diagnostic output");
        assert!(is_generic_fallback_summary(&empty_summary));

        // format_baseline_failure_detail & format_baseline_stderr_detail for 0, 1, and multiple failures
        assert_eq!(format_baseline_failure_detail(&[]), "");
        assert_eq!(format_baseline_stderr_detail(&[]), "");
        let k1 = CanonicalTestKey::from_parts("pkg", "lib", "pkg", "t1").unwrap();
        let k2 = CanonicalTestKey::from_parts("pkg", "lib", "pkg", "t2").unwrap();
        let f1 = BaselineTestFailure {
            test_key: k1,
            failure_summary: "panicked at src/lib.rs:2:1".to_owned(),
            stderr_summary: "panicked at src/lib.rs:2:1: detailed assertion context".to_owned(),
        };
        let f2 = BaselineTestFailure {
            test_key: k2,
            failure_summary: "second".to_owned(),
            stderr_summary: "second detailed".to_owned(),
        };
        assert_eq!(
            format_baseline_failure_detail(std::slice::from_ref(&f1)),
            "pkg::lib::pkg::t1: panicked at src/lib.rs:2:1"
        );
        assert_eq!(
            format_baseline_failure_detail(&[f1.clone(), f2.clone()]),
            "pkg::lib::pkg::t1 (+1 more): panicked at src/lib.rs:2:1"
        );
        assert_eq!(
            format_baseline_stderr_detail(std::slice::from_ref(&f1)),
            "pkg::lib::pkg::t1: panicked at src/lib.rs:2:1: detailed assertion context"
        );
        assert_eq!(
            format_baseline_stderr_detail(&[f1, f2]),
            "pkg::lib::pkg::t1 (+1 more): panicked at src/lib.rs:2:1: detailed assertion context"
        );

        // extract_baseline_stderr_summary retains >256 B of root-cause context up to MAX_BASELINE_STDERR_BYTES.
        let verbose_panic = format!(
            "running 1 test\ntest tests::long_assert ... FAILED\n\nfailures:\n\n---- tests::long_assert stdout ----\nthread 'tests::long_assert' panicked at /work/repo/src/lib.rs:99:5:\nassertion failed: {}\nleft: {}\nright: {}\nstack backtrace:\n  0: std::panicking\nnote: run with `RUST_BACKTRACE=1`\n\nfailures:\n    tests::long_assert\ntest result: FAILED. 0 passed; 1 failed;\n",
            "a".repeat(220),
            "b".repeat(220),
            "c".repeat(220),
        );
        let verbose_out = make_out(Some(101), None, &verbose_panic, "", false, 15);
        let compact = extract_baseline_failure_summary("tests::long_assert", &verbose_out, &roots);
        let rich = extract_baseline_stderr_summary("tests::long_assert", &verbose_out, &roots);
        assert!(compact.len() <= DEFAULT_MAX_DIAGNOSTIC_BYTES);
        assert!(rich.len() > DEFAULT_MAX_DIAGNOSTIC_BYTES);
        assert!(rich.len() <= MAX_BASELINE_STDERR_BYTES);
        assert!(rich.contains("left: bbb"));
        assert!(rich.contains("right: ccc"));
        assert!(!rich.contains("stack backtrace:"));
        assert!(!rich.contains("RUST_BACKTRACE"));
    }
}
