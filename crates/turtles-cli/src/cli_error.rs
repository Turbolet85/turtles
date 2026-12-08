use std::path::Path;

use clap::builder::StyledStr;
use clap::error::{ContextKind, ContextValue, ErrorKind};
use turtles_exec::ExecError;
use turtles_model::{
    BaselineFailureError, DEFAULT_MAX_DIAGNOSTIC_BYTES, FlakyBaselineError,
    MAX_BASELINE_STDERR_BYTES, TurtlesError, sanitize_diagnostic_with_paths,
    sanitize_multiline_diagnostic_with_paths,
};

pub const MAX_STDERR_LINE_BYTES: usize = DEFAULT_MAX_DIAGNOSTIC_BYTES - 1;

const ERROR_PREFIX: &str = "turtles: error: ";
const MISSING_SUBCOMMAND_HEADER: &str =
    "turtles: error: a subcommand or required argument is missing";

pub fn format_clap_error(mut err: clap::Error, workspace_root: Option<&Path>) -> String {
    if err.kind() == ErrorKind::DisplayHelpOnMissingArgumentOrSubcommand {
        let rendered = err.render().to_string();
        let cleaned = sanitize_multiline_diagnostic_with_paths(rendered.trim(), workspace_root);
        let body = strip_leading_error_prefix(&cleaned);
        if body.is_empty() {
            return MISSING_SUBCOMMAND_HEADER.to_owned();
        }
        return format!("{MISSING_SUBCOMMAND_HEADER}\n\n{body}");
    }

    sanitize_untrusted_clap_context(&mut err, workspace_root);

    let rendered = err.render().to_string();
    let cleaned = sanitize_multiline_diagnostic_with_paths(rendered.trim(), workspace_root);
    let body = strip_leading_error_prefix(&cleaned);
    if body.is_empty() {
        format!("{ERROR_PREFIX}invalid command-line arguments")
    } else {
        format!("{ERROR_PREFIX}{body}")
    }
}

pub fn format_sanitized_error(err: &anyhow::Error, workspace_root: Option<&Path>) -> String {
    if let Some(baseline_msg) = extract_baseline_stderr_message(err, workspace_root) {
        let cleaned = sanitize_multiline_diagnostic_with_paths(&baseline_msg, workspace_root);
        let body = strip_leading_error_prefix(&cleaned);
        let prefixed = if body.is_empty() {
            format!("{ERROR_PREFIX}baseline failed")
        } else {
            format!("{ERROR_PREFIX}{body}")
        };
        return truncate_utf8_bytes(&prefixed, MAX_BASELINE_STDERR_BYTES)
            .trim_end()
            .to_owned();
    }

    // Format strictly via `{err:#}` (never `{err:?}`) so default backtraces are never emitted.
    let detail = format!("{err:#}");
    let cleaned =
        sanitize_diagnostic_with_paths(&detail, workspace_root, DEFAULT_MAX_DIAGNOSTIC_BYTES);
    let body = strip_leading_error_prefix(&cleaned);
    let prefixed = if body.is_empty() {
        format!("{ERROR_PREFIX}command failed")
    } else {
        format!("{ERROR_PREFIX}{body}")
    };
    sanitize_diagnostic_with_paths(&prefixed, workspace_root, MAX_STDERR_LINE_BYTES)
}

fn extract_baseline_stderr_message(
    err: &anyhow::Error,
    workspace_root: Option<&Path>,
) -> Option<String> {
    if let Some(exec_err) = err.downcast_ref::<ExecError>() {
        return match exec_err {
            ExecError::BaselineFailed(inner) => {
                Some(inner.stderr_message_with_root(workspace_root))
            }
            ExecError::FlakyBaseline(inner) => Some(inner.stderr_message_with_root(workspace_root)),
            _ => None,
        };
    }
    if let Some(model_err) = err.downcast_ref::<TurtlesError>() {
        return match model_err {
            TurtlesError::BaselineFailure(inner) => {
                Some(inner.stderr_message_with_root(workspace_root))
            }
            TurtlesError::FlakyBaseline(inner) => {
                Some(inner.stderr_message_with_root(workspace_root))
            }
            _ => None,
        };
    }
    if let Some(inner) = err.downcast_ref::<BaselineFailureError>() {
        return Some(inner.stderr_message_with_root(workspace_root));
    }
    if let Some(inner) = err.downcast_ref::<FlakyBaselineError>() {
        return Some(inner.stderr_message_with_root(workspace_root));
    }
    None
}

fn truncate_utf8_bytes(text: &str, max_bytes: usize) -> &str {
    if text.len() <= max_bytes {
        return text;
    }
    let mut end = max_bytes;
    while end > 0 && !text.is_char_boundary(end) {
        end -= 1;
    }
    &text[..end]
}

fn sanitize_untrusted_clap_context(err: &mut clap::Error, workspace_root: Option<&Path>) {
    let sanitized: Vec<(ContextKind, ContextValue)> = err
        .context()
        .filter_map(|(kind, value)| {
            if !is_untrusted_context_kind(kind) {
                return None;
            }
            sanitize_context_value(value, workspace_root).map(|clean| (kind, clean))
        })
        .collect();

    for (kind, value) in sanitized {
        err.insert(kind, value);
    }
}

fn is_untrusted_context_kind(kind: ContextKind) -> bool {
    matches!(
        kind,
        ContextKind::InvalidArg
            | ContextKind::InvalidSubcommand
            | ContextKind::InvalidValue
            | ContextKind::PriorArg
            | ContextKind::Custom
    )
}

fn sanitize_context_value(
    value: &ContextValue,
    workspace_root: Option<&Path>,
) -> Option<ContextValue> {
    match value {
        ContextValue::String(s) => Some(ContextValue::String(sanitize_diagnostic_with_paths(
            s,
            workspace_root,
            DEFAULT_MAX_DIAGNOSTIC_BYTES,
        ))),
        ContextValue::Strings(items) => Some(ContextValue::Strings(
            items
                .iter()
                .map(|s| {
                    sanitize_diagnostic_with_paths(s, workspace_root, DEFAULT_MAX_DIAGNOSTIC_BYTES)
                })
                .collect(),
        )),
        ContextValue::StyledStr(s) => {
            let clean = sanitize_diagnostic_with_paths(
                &s.to_string(),
                workspace_root,
                DEFAULT_MAX_DIAGNOSTIC_BYTES,
            );
            Some(ContextValue::StyledStr(StyledStr::from(clean)))
        }
        ContextValue::StyledStrs(items) => Some(ContextValue::StyledStrs(
            items
                .iter()
                .map(|s| {
                    StyledStr::from(sanitize_diagnostic_with_paths(
                        &s.to_string(),
                        workspace_root,
                        DEFAULT_MAX_DIAGNOSTIC_BYTES,
                    ))
                })
                .collect(),
        )),
        _ => None,
    }
}

fn strip_leading_error_prefix(text: &str) -> &str {
    let mut cur = text.trim_start();
    loop {
        if let Some(rest) = cur.strip_prefix("turtles: error:") {
            cur = rest.trim_start();
        } else if let Some(rest) = cur.strip_prefix("error:") {
            cur = rest.trim_start();
        } else {
            break;
        }
    }
    cur
}

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
mod tests {
    use std::path::Path;

    use clap::Parser;
    use clap::builder::StyledStr;
    use clap::error::{ContextKind, ContextValue, ErrorKind};
    use turtles_model::DEFAULT_MAX_DIAGNOSTIC_BYTES;

    use super::{
        MAX_STDERR_LINE_BYTES, format_clap_error, format_sanitized_error,
        strip_leading_error_prefix,
    };
    use crate::Cli;

    fn assert_no_control_chars(text: &str) {
        assert!(!text.contains('\x1b'), "raw ESC leaked: {text:?}");
        assert!(!text.contains('\x07'), "raw BEL leaked: {text:?}");
        assert!(!text.contains('\r'), "raw CR leaked: {text:?}");
        assert!(!text.contains('\u{202e}'), "bidi control leaked: {text:?}");
        assert!(
            !text.contains("stack backtrace:"),
            "unexpected backtrace: {text:?}"
        );
    }

    #[test]
    fn renders_single_prefix_multiline_usage_and_scrubs_untrusted_fragments() {
        let root = Path::new("/work/repo");

        // 1. Missing subcommand (`DisplayHelpOnMissingArgumentOrSubcommand`)
        let missing_err = Cli::try_parse_from(["turtles"]).unwrap_err();
        assert_eq!(
            missing_err.kind(),
            ErrorKind::DisplayHelpOnMissingArgumentOrSubcommand
        );
        let missing_out = format_clap_error(missing_err, Some(root));
        assert!(
            missing_out
                .starts_with("turtles: error: a subcommand or required argument is missing\n\n")
        );
        assert!(!missing_out.contains("turtles: error: error:"));
        assert!(missing_out.contains("Usage:"));
        assert!(missing_out.contains("Commands:"));
        assert_no_control_chars(&missing_out);

        // 2. Unknown flag with ANSI/OSC, newline Usage spoofing, and external host path
        let dirty_flag =
            "--\x1b[31mbad\x1b[0m\x1b]8;;https://evil.test\x07\nUsage: spoofed /etc/passwd";
        let unknown_err = Cli::try_parse_from(["turtles", dirty_flag]).unwrap_err();
        assert_eq!(unknown_err.kind(), ErrorKind::UnknownArgument);
        let unknown_out = format_clap_error(unknown_err, Some(root));
        assert!(unknown_out.starts_with("turtles: error: "));
        assert!(!unknown_out.contains("turtles: error: error:"));
        assert!(!unknown_out.contains("/etc/passwd"));
        assert!(unknown_out.contains("<external-path>"));
        assert!(unknown_out.contains("\nUsage: "));
        assert!(unknown_out.contains("For more information, try '--help'."));
        assert!(
            !unknown_out
                .lines()
                .any(|line| line.trim_start().starts_with("Usage: spoofed")),
            "newline injection must not spoof a Usage line: {unknown_out:?}"
        );
        assert_no_control_chars(&unknown_out);

        // 3. Invalid value with >256-byte multi-byte UTF-8 + secret token
        let big_val = format!("{}ghp_1234567890abcdef{}", "🦀".repeat(70), "Z".repeat(40));
        let invalid_val_err =
            Cli::try_parse_from(["turtles", "run", "--format", &big_val]).unwrap_err();
        assert_eq!(invalid_val_err.kind(), ErrorKind::InvalidValue);
        let invalid_val_out = format_clap_error(invalid_val_err, Some(root));
        assert!(invalid_val_out.starts_with("turtles: error: "));
        assert!(!invalid_val_out.contains("turtles: error: error:"));
        assert!(!invalid_val_out.contains("ghp_1234567890abcdef"));
        assert!(invalid_val_out.contains("For more information, try '--help'."));
        // The first line carries the capped untrusted fragment rather than unbounded bloat.
        let first_line = invalid_val_out.lines().next().unwrap_or("");
        assert!(
            first_line.len() <= DEFAULT_MAX_DIAGNOSTIC_BYTES + 128,
            "first line exceeded bounded fragment envelope: {} bytes ({first_line:?})",
            first_line.len()
        );
        assert_no_control_chars(&invalid_val_out);

        // 4. Value validation error, invalid subcommand, argument conflict, missing required arg
        for argv in [
            vec!["turtles", "run", "--shard", "0/2"],
            vec!["turtles", "bogus-subcmd"],
            vec![
                "turtles",
                "merge",
                "--output",
                "a.json",
                "--output-dir",
                "out",
            ],
            vec!["turtles", "equivalent", "mark"],
        ] {
            let err = Cli::try_parse_from(argv).unwrap_err();
            let rendered = format_clap_error(err, Some(root));
            assert!(rendered.starts_with("turtles: error: "), "{rendered:?}");
            assert!(!rendered.contains("turtles: error: error:"), "{rendered:?}");
            assert!(
                rendered.contains("Usage:")
                    || rendered.contains("For more information, try '--help'."),
                "{rendered:?}"
            );
            assert_no_control_chars(&rendered);
        }
    }

    #[test]
    fn sanitizes_all_context_value_shapes_and_edge_cases() {
        let root = Path::new("/work/repo");

        // Exercise Strings, StyledStr, StyledStrs, and non-string ContextValue (Number/Bool)
        let mut custom_err = clap::Error::raw(ErrorKind::InvalidValue, "error: invalid input");
        custom_err.insert(
            ContextKind::InvalidArg,
            ContextValue::String("\x1b[31m--flag\x1b[0m\nspoof".to_owned()),
        );
        custom_err.insert(
            ContextKind::PriorArg,
            ContextValue::Strings(vec!["/etc/passwd".to_owned()]),
        );
        custom_err.insert(
            ContextKind::InvalidSubcommand,
            ContextValue::StyledStr(StyledStr::from("\x1b[33mbad\x1b[0m")),
        );
        custom_err.insert(
            ContextKind::Custom,
            ContextValue::StyledStrs(vec![StyledStr::from("API_TOKEN=secret123")]),
        );
        custom_err.insert(ContextKind::InvalidValue, ContextValue::Number(42));
        custom_err.insert(
            ContextKind::Usage,
            ContextValue::StyledStr(StyledStr::from("Usage: turtles run")),
        );
        let rendered = format_clap_error(custom_err, Some(root));
        assert!(rendered.starts_with("turtles: error: "));
        assert!(!rendered.contains("turtles: error: error:"));
        assert_no_control_chars(&rendered);

        // Empty missing-subcommand render falls back to header cleanly.
        let empty_missing =
            clap::Error::raw(ErrorKind::DisplayHelpOnMissingArgumentOrSubcommand, "");
        assert_eq!(
            format_clap_error(empty_missing, None),
            "turtles: error: a subcommand or required argument is missing"
        );

        // Empty generic clap error falls back to default message cleanly.
        let empty_raw = clap::Error::raw(ErrorKind::Io, "error:   ");
        assert_eq!(
            format_clap_error(empty_raw, None),
            "turtles: error: invalid command-line arguments"
        );

        // format_sanitized_error strips duplicate prefixes, handles empty detail, and caps at 255 bytes.
        assert_eq!(
            strip_leading_error_prefix("turtles: error: error: boom"),
            "boom"
        );
        let dup = anyhow::anyhow!("turtles: error: error: /etc/passwd API_SECRET=topsecret");
        let clean = format_sanitized_error(&dup, Some(root));
        assert_eq!(
            clean,
            "turtles: error: <external-path> API_SECRET=<redacted>"
        );
        assert!(clean.len() <= MAX_STDERR_LINE_BYTES);

        let empty_anyhow = anyhow::anyhow!("error:   ");
        assert_eq!(
            format_sanitized_error(&empty_anyhow, None),
            "turtles: error: command failed"
        );
    }

    #[test]
    fn formats_baseline_and_flaky_errors_with_bounded_scrubbed_multiline_stderr() {
        let root = Path::new("/work/repo");
        let detail_block = format!(
            "\x1b[31mthread 'math::fails' panicked at /work/repo/src/lib.rs:9:5:\x1b[0m\nassertion `left == right` failed\n  left: 4\n right: 5\nsecret ghp_1234567890abcdef at /etc/passwd\n{}",
            "🦀".repeat(700)
        );
        let err = anyhow::Error::new(turtles_exec::ExecError::from(
            turtles_model::BaselineFailureError::with_stderr_detail(
                "baseline test failed: demo::lib::math::fails",
                detail_block,
            ),
        ));
        let rendered = format_sanitized_error(&err, Some(root));
        assert!(
            rendered.starts_with(
                "turtles: error: baseline test suite failed: thread 'math::fails' panicked at src/lib.rs:9:5:"
            ),
            "unexpected baseline stderr: {rendered:?}"
        );
        assert!(
            rendered.contains('\n'),
            "expected multiline excerpt: {rendered:?}"
        );
        assert!(rendered.contains("assertion `left == right` failed"));
        assert!(rendered.contains("src/lib.rs:9:5"));
        assert!(rendered.contains("<external-path>"));
        assert!(rendered.contains("<redacted>"));
        assert!(!rendered.contains("/etc/passwd"));
        assert!(!rendered.contains("ghp_1234567890abcdef"));
        assert!(rendered.len() <= turtles_model::MAX_BASELINE_STDERR_BYTES);
        assert!(rendered.len() > MAX_STDERR_LINE_BYTES);
        assert_no_control_chars(&rendered);

        let flaky = anyhow::Error::new(turtles_model::TurtlesError::from(
            turtles_model::FlakyBaselineError::with_stderr_detail(
                "flaky baseline tests detected: demo::lib::flaky",
                "panicked at src/lib.rs:12:5: flaky assertion",
            ),
        ));
        let flaky_rendered = format_sanitized_error(&flaky, Some(root));
        assert!(flaky_rendered.contains("flaky assertion"));
        assert!(flaky_rendered.len() <= turtles_model::MAX_BASELINE_STDERR_BYTES);
        assert_no_control_chars(&flaky_rendered);
    }
}
