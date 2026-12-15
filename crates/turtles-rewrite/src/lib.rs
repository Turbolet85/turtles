#![forbid(unsafe_code)]
#![cfg_attr(coverage_nightly, feature(coverage_attribute))]

use turtles_model::{
    DEFAULT_MAX_DIAGNOSTIC_BYTES, ExitCode, MAX_CONSECUTIVE_UNARY_OPS, MAX_DELIMITER_NESTING_DEPTH,
    MAX_SOURCE_FILE_BYTES, TurtlesError, sanitize_diagnostic_fragment,
};

pub mod bitflag;
pub mod diff;
pub mod exclusions;
pub mod fingerprint;
pub mod operators;
pub mod prune;
pub mod schemata;
pub mod source;

pub use bitflag::{
    ConstBitflagEnv, MAX_CONST_EVAL_STEPS, eval_const_bitmask, eval_const_bitmask_in_env,
    is_disjoint_constant_bitor, is_disjoint_constant_bitor_in_env,
};
pub use diff::DiffScope;
pub use exclusions::{
    SKIP_RULE_VERSION, ScoreSeriesDescriptor, SkipBreakdown, detect_score_series_breaks,
};
pub use fingerprint::{
    FINGERPRINT_VERSION, ItemPathTracker, SiteOccurrenceCounter, compute_mutant_fingerprint,
    normalize_ast_context,
};
pub use operators::{
    CONDITION_NEGATION_REPLACEMENT_LABELS, MATCH_ARM_GUARD_REPLACEMENT_LABELS,
    MATCH_ARM_REPLACEMENT_LABELS, OperandEvalStrategy, OperatorKind, OperatorRegistry,
    OperatorReplacement, RECURSIVE_FN_VALUE_REPLACEMENT_LABELS, SELECT_ARM_REPLACEMENT_LABELS,
    operator_pairs_digest,
};
pub use prune::{
    EquivalentSiteMatch, PreviewSiteExclusion, RewriteTargetRoot, WorkspaceFilter,
    WorkspacePreviewSummary, WorkspaceResplicer, WorkspaceRewriteConfig, WorkspaceRewriteOutcome,
    WorkspaceRewriteSummary, WorkspaceScanSummary, preview_workspace_mutations,
    scan_workspace_active_sites,
};
pub use schemata::{
    MAX_FN_VALUE_CANDIDATES_PER_FN, MAX_FN_VALUE_TUPLE_DEFAULT_CANDIDATES, MAX_FN_VALUE_TYPE_DEPTH,
    MAX_PURITY_AST_DEPTH, MutantSite, OutOfLineModDecl, PARSE_THREAD_STACK_BYTES, PlannedConstFn,
    REWRITE_PER_KLOC_MS_BUCKETS, RecordedSkip, RewriteConfig, RewriteMetrics, RewriteOutput,
    RewritePlan, detect_and_record_score_series_breaks, is_pure_expr, is_pure_skippable_bool_expr,
    plan_file_mutations, rewrite_file, rewrite_file_with_disabled,
    rewrite_file_with_disabled_and_restored, rewrite_single_mutant_const_safe,
};
pub use source::{
    LineIndex, SourceFile, SourceLocation, SourceSpan, TextEdit, pad_replacement_newlines,
    splice_line_preserving,
};
pub use turtles_model::OperatorFamily;

fn clean(raw: &str) -> String {
    sanitize_diagnostic_fragment(raw, DEFAULT_MAX_DIAGNOSTIC_BYTES)
}

#[derive(Debug, thiserror::Error)]
pub enum RewriteError {
    #[error("Rust source exceeded maximum size of {limit_bytes} bytes")]
    SourceTooLarge { limit_bytes: usize },
    #[error("Rust source is not valid UTF-8")]
    InvalidUtf8,
    #[error("delimiter nesting depth exceeded maximum of {max_depth}")]
    DelimiterNestingExceeded { max_depth: usize },
    #[error("consecutive unary operator count exceeded maximum of {max_ops}")]
    ConsecutiveUnaryOpsExceeded { max_ops: usize },
    #[error("unbalanced closing delimiter '{delimiter}'")]
    UnbalancedDelimiter { delimiter: char },
    #[error("unclosed delimiter '{delimiter}' at end of file")]
    UnclosedDelimiter { delimiter: char },
    #[error("invalid source span: {}", clean(.detail))]
    InvalidSpan { detail: String },
    #[error(
        "overlapping edits: first edit ends at byte {first_end} but next starts at {second_start}"
    )]
    OverlappingEdit {
        first_end: usize,
        second_start: usize,
    },
    #[error(
        "edit replacement carries {replacement_newlines} newlines but covers {original_newlines}"
    )]
    LineCountMismatch {
        original_newlines: usize,
        replacement_newlines: usize,
    },
    #[error("source I/O error on '{}': {kind}", clean(.path))]
    SourceIo {
        path: String,
        kind: std::io::ErrorKind,
    },
    #[error("Rust syntax parse failed: {}", clean(.detail))]
    SyntaxParse { detail: String },
    #[error("unified diff exceeded maximum size of {limit_bytes} bytes")]
    DiffTooLarge { limit_bytes: usize },
    #[error("invalid unified diff: {}", clean(.detail))]
    InvalidDiff { detail: String },
    #[error("invalid path in unified diff: {}", clean(.detail))]
    InvalidDiffPath { detail: String },
    #[error("workspace mutant site limit exceeded (max {max_sites})")]
    SiteLimitExceeded { max_sites: u32 },
    #[error("rewrite operation '{operation}' is not implemented in this build")]
    NotYetImplemented { operation: &'static str },
    #[error(transparent)]
    Model(#[from] TurtlesError),
}

impl RewriteError {
    pub const fn exit_code(&self) -> ExitCode {
        match self {
            Self::Model(err) => err.exit_code(),
            Self::SourceTooLarge { .. }
            | Self::InvalidUtf8
            | Self::DelimiterNestingExceeded { .. }
            | Self::ConsecutiveUnaryOpsExceeded { .. }
            | Self::UnbalancedDelimiter { .. }
            | Self::UnclosedDelimiter { .. }
            | Self::InvalidSpan { .. }
            | Self::OverlappingEdit { .. }
            | Self::LineCountMismatch { .. }
            | Self::SourceIo { .. }
            | Self::SyntaxParse { .. }
            | Self::DiffTooLarge { .. }
            | Self::InvalidDiff { .. }
            | Self::InvalidDiffPath { .. }
            | Self::SiteLimitExceeded { .. }
            | Self::NotYetImplemented { .. } => ExitCode::InternalOrUsageError,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PrescanStats {
    pub byte_len: usize,
    pub max_delimiter_depth: usize,
    pub max_consecutive_unary_ops: usize,
}

pub fn prescan_rust_source(bytes: &[u8]) -> Result<PrescanStats, RewriteError> {
    if bytes.len() > MAX_SOURCE_FILE_BYTES {
        return Err(RewriteError::SourceTooLarge {
            limit_bytes: MAX_SOURCE_FILE_BYTES,
        });
    }

    let source = std::str::from_utf8(bytes).map_err(|_| RewriteError::InvalidUtf8)?;
    let raw = source.as_bytes();
    let len = raw.len();

    let mut idx = 0;
    let mut stack: Vec<u8> = Vec::new();
    let mut max_depth = 0usize;
    let mut consecutive_unary = 0usize;
    let mut max_unary = 0usize;

    while idx < len {
        let b = raw[idx];

        if b.is_ascii_whitespace() {
            idx += 1;
            continue;
        }

        // Line comment: // ...
        if b == b'/' && idx + 1 < len && raw[idx + 1] == b'/' {
            idx += 2;
            while idx < len && raw[idx] != b'\n' {
                idx += 1;
            }
            continue;
        }

        // Nested block comment: /* ... */
        if b == b'/' && idx + 1 < len && raw[idx + 1] == b'*' {
            idx = skip_block_comment(raw, idx + 2);
            continue;
        }

        // Raw string literal: r"...", r#"..."#, br"...", br#"..."#
        if let Some(next_idx) = try_skip_raw_string(raw, idx) {
            consecutive_unary = 0;
            idx = next_idx;
            continue;
        }

        // Byte string literal: b"..."
        if b == b'b' && idx + 1 < len && raw[idx + 1] == b'"' {
            consecutive_unary = 0;
            idx = skip_quoted(raw, idx + 2, b'"');
            continue;
        }

        // Byte char literal: b'...'
        if b == b'b' && idx + 1 < len && raw[idx + 1] == b'\'' {
            consecutive_unary = 0;
            idx = skip_quoted(raw, idx + 2, b'\'');
            continue;
        }

        // String literal: "..."
        if b == b'"' {
            consecutive_unary = 0;
            idx = skip_quoted(raw, idx + 1, b'"');
            continue;
        }

        // Character literal vs lifetime ('a).
        if b == b'\'' {
            consecutive_unary = 0;
            if let Some(next_idx) = try_skip_char_literal(raw, idx) {
                idx = next_idx;
            } else {
                idx += 1;
            }
            continue;
        }

        match b {
            b'(' | b'[' | b'{' => {
                consecutive_unary = 0;
                stack.push(b);
                if stack.len() > MAX_DELIMITER_NESTING_DEPTH {
                    return Err(RewriteError::DelimiterNestingExceeded {
                        max_depth: MAX_DELIMITER_NESTING_DEPTH,
                    });
                }
                if stack.len() > max_depth {
                    max_depth = stack.len();
                }
                idx += 1;
            }
            b')' | b']' | b'}' => {
                consecutive_unary = 0;
                let expected_open = match b {
                    b')' => b'(',
                    b']' => b'[',
                    b'}' => b'{',
                    _ => unreachable!(),
                };
                if stack.pop() != Some(expected_open) {
                    return Err(RewriteError::UnbalancedDelimiter {
                        delimiter: char::from(b),
                    });
                }
                idx += 1;
            }
            b'!' | b'-' | b'*' | b'&' => {
                // Skip compound tokens like !=, ->, -=, *=, &= that are not unary prefix operators.
                if idx + 1 < len && matches!(raw[idx + 1], b'=' | b'>') {
                    consecutive_unary = 0;
                    idx += 2;
                    continue;
                }
                consecutive_unary += 1;
                if consecutive_unary > MAX_CONSECUTIVE_UNARY_OPS {
                    return Err(RewriteError::ConsecutiveUnaryOpsExceeded {
                        max_ops: MAX_CONSECUTIVE_UNARY_OPS,
                    });
                }
                if consecutive_unary > max_unary {
                    max_unary = consecutive_unary;
                }
                idx += 1;
            }
            _ => {
                consecutive_unary = 0;
                idx += 1;
            }
        }
    }

    if let Some(unclosed) = stack.pop() {
        return Err(RewriteError::UnclosedDelimiter {
            delimiter: char::from(unclosed),
        });
    }

    Ok(PrescanStats {
        byte_len: bytes.len(),
        max_delimiter_depth: max_depth,
        max_consecutive_unary_ops: max_unary,
    })
}

fn skip_block_comment(raw: &[u8], mut idx: usize) -> usize {
    let mut depth = 1usize;
    while idx < raw.len() && depth > 0 {
        if raw[idx] == b'/' && idx + 1 < raw.len() && raw[idx + 1] == b'*' {
            depth += 1;
            idx += 2;
        } else if raw[idx] == b'*' && idx + 1 < raw.len() && raw[idx + 1] == b'/' {
            depth -= 1;
            idx += 2;
        } else {
            idx += 1;
        }
    }
    idx
}

fn skip_quoted(raw: &[u8], mut idx: usize, quote: u8) -> usize {
    while idx < raw.len() {
        if raw[idx] == b'\\' {
            idx = (idx + 2).min(raw.len());
            continue;
        }
        if raw[idx] == quote {
            return idx + 1;
        }
        idx += 1;
    }
    raw.len()
}

fn try_skip_raw_string(raw: &[u8], start: usize) -> Option<usize> {
    let mut idx = start;
    if raw[idx] == b'b' {
        idx += 1;
        if idx >= raw.len() {
            return None;
        }
    }
    if raw[idx] != b'r' {
        return None;
    }
    // Avoid matching identifiers ending in `r` before a string (only match token start).
    if start > 0 && (raw[start - 1].is_ascii_alphanumeric() || raw[start - 1] == b'_') {
        return None;
    }
    idx += 1;

    let mut hashes = 0usize;
    while idx < raw.len() && raw[idx] == b'#' {
        hashes += 1;
        idx += 1;
    }
    if idx >= raw.len() || raw[idx] != b'"' {
        return None;
    }
    idx += 1;

    while idx < raw.len() {
        if raw[idx] == b'"' {
            let mut matched = 0usize;
            while matched < hashes
                && idx + 1 + matched < raw.len()
                && raw[idx + 1 + matched] == b'#'
            {
                matched += 1;
            }
            if matched == hashes {
                return Some(idx + 1 + hashes);
            }
        }
        idx += 1;
    }

    Some(raw.len())
}

fn try_skip_char_literal(raw: &[u8], start: usize) -> Option<usize> {
    if start + 2 >= raw.len() {
        return None;
    }
    if raw[start + 1] == b'\\' {
        let mut idx = start + 2;
        while idx < raw.len() && idx <= start + 12 {
            if raw[idx] == b'\'' {
                return Some(idx + 1);
            }
            idx += 1;
        }
        return None;
    }

    let rest = std::str::from_utf8(&raw[start + 1..]).ok()?;
    let ch = rest.chars().next()?;
    let closing_pos = start + 1 + ch.len_utf8();
    if closing_pos < raw.len() && raw[closing_pos] == b'\'' {
        Some(closing_pos + 1)
    } else {
        None
    }
}

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
mod tests {
    use std::io;

    use super::{RewriteError, prescan_rust_source};
    use turtles_model::{
        ExitCode, MAX_CONSECUTIVE_UNARY_OPS, MAX_DELIMITER_NESTING_DEPTH, MAX_SOURCE_FILE_BYTES,
        TimeoutError, TurtlesError,
    };

    #[test]
    fn valid_rust_source_passes_prescan() {
        let src = br##"
            pub fn add<'a>(a: &'a i32, b: i32) -> i32 {
                let s = "((((((!!!!!!!!!!!!!!!!";
                /* nested /* comment ((( */ */
                let r = r#"(((((((((("#;
                let c = '(';
                let _ = (s, r, c);
                *a + b
            }
        "##;
        let stats = prescan_rust_source(src).unwrap();
        assert_eq!(stats.byte_len, src.len());
        assert!(stats.max_delimiter_depth <= 3);
        assert!(stats.max_consecutive_unary_ops <= 2);
    }

    #[test]
    fn rejects_source_exceeding_4_mib() {
        let oversized = vec![b' '; MAX_SOURCE_FILE_BYTES + 1];
        let err = prescan_rust_source(&oversized).unwrap_err();
        assert!(matches!(
            err,
            RewriteError::SourceTooLarge {
                limit_bytes
            } if limit_bytes == MAX_SOURCE_FILE_BYTES
        ));
        assert_eq!(err.exit_code(), ExitCode::InternalOrUsageError);
    }

    #[test]
    fn enforces_128_delimiter_nesting_bound() {
        let ok_src = format!(
            "fn f() {{ let _ = {}1{}; }}",
            "(".repeat(MAX_DELIMITER_NESTING_DEPTH - 1),
            ")".repeat(MAX_DELIMITER_NESTING_DEPTH - 1)
        );
        let stats = prescan_rust_source(ok_src.as_bytes()).unwrap();
        assert_eq!(stats.max_delimiter_depth, MAX_DELIMITER_NESTING_DEPTH);

        let too_deep = format!(
            "fn f() {{ let _ = {}1{}; }}",
            "(".repeat(MAX_DELIMITER_NESTING_DEPTH),
            ")".repeat(MAX_DELIMITER_NESTING_DEPTH)
        );
        let err = prescan_rust_source(too_deep.as_bytes()).unwrap_err();
        assert!(matches!(
            err,
            RewriteError::DelimiterNestingExceeded {
                max_depth
            } if max_depth == MAX_DELIMITER_NESTING_DEPTH
        ));
    }

    #[test]
    fn enforces_128_consecutive_unary_ops_bound() {
        let ok_src = format!(
            "fn f(x: bool) -> bool {{ {}x }}",
            "!".repeat(MAX_CONSECUTIVE_UNARY_OPS)
        );
        let stats = prescan_rust_source(ok_src.as_bytes()).unwrap();
        assert_eq!(stats.max_consecutive_unary_ops, MAX_CONSECUTIVE_UNARY_OPS);

        let too_many = format!(
            "fn f(x: bool) -> bool {{ {}x }}",
            "!".repeat(MAX_CONSECUTIVE_UNARY_OPS + 1)
        );
        let err = prescan_rust_source(too_many.as_bytes()).unwrap_err();
        assert!(matches!(
            err,
            RewriteError::ConsecutiveUnaryOpsExceeded {
                max_ops
            } if max_ops == MAX_CONSECUTIVE_UNARY_OPS
        ));
    }

    #[test]
    fn prescan_error_and_lexer_edge_branches_and_error_display() {
        let span_err = RewriteError::InvalidSpan {
            detail: "\x1b[31mbad span\x1b[0m".to_owned(),
        };
        assert_eq!(span_err.to_string(), "invalid source span: bad span");
        assert_eq!(span_err.exit_code(), ExitCode::InternalOrUsageError);

        let io_err = RewriteError::SourceIo {
            path: "\x1b[31msrc/lib.rs\x1b[0m".to_owned(),
            kind: io::ErrorKind::NotFound,
        };
        assert!(io_err.to_string().contains("src/lib.rs"));

        let syntax_err = RewriteError::SyntaxParse {
            detail: "\x1b[31munexpected token\x1b[0m".to_owned(),
        };
        assert_eq!(
            syntax_err.to_string(),
            "Rust syntax parse failed: unexpected token"
        );

        let model_err = RewriteError::from(TurtlesError::from(TimeoutError {
            detail: "slow".to_owned(),
        }));
        assert_eq!(model_err.exit_code(), ExitCode::Timeout);

        assert!(matches!(
            prescan_rust_source(&[0xff, 0xfe]),
            Err(RewriteError::InvalidUtf8)
        ));
        assert!(matches!(
            prescan_rust_source(b"fn f() { ) }"),
            Err(RewriteError::UnbalancedDelimiter { delimiter: ')' })
        ));
        assert!(matches!(
            prescan_rust_source(b"fn f() { ] }"),
            Err(RewriteError::UnbalancedDelimiter { delimiter: ']' })
        ));
        assert!(matches!(
            prescan_rust_source(b"}"),
            Err(RewriteError::UnbalancedDelimiter { delimiter: '}' })
        ));
        assert!(matches!(
            prescan_rust_source(b"fn f() { ("),
            Err(RewriteError::UnclosedDelimiter { delimiter: '(' })
        ));

        let edge_src = br##"
            // line comment (((
            fn edges(x: i32) -> bool {
                let a = b"escaped \"(((";
                let b_char = b'\'';
                let c_esc = '\n';
                let c_uni = '\u{1F980}';
                let raw_b = br#"[[["#;
                let ident_r = 1;
                let _ = (a, b_char, c_esc, c_uni, raw_b, ident_r);
                let mut v = x;
                v -= 1;
                v *= 2;
                v &= 3;
                v != 0
            }
        "##;
        assert!(prescan_rust_source(edge_src).is_ok());

        // Edge lexer EOF / non-raw-string / failed-escape cases
        assert!(prescan_rust_source(b"b").is_ok());
        assert!(prescan_rust_source(b"r").is_ok());
        assert!(prescan_rust_source(b"r#ident").is_ok());
        assert!(prescan_rust_source(b"foo_r\"ok\"").is_ok());
        assert!(prescan_rust_source(b"let _ = r#\"unterminated").is_ok());
        assert!(prescan_rust_source(b"let _ = \"unterminated").is_ok());
        assert!(prescan_rust_source(b"let _ = '\\abcdefghijklmno").is_ok());
        assert!(prescan_rust_source(b"let _ = 'a").is_ok());
    }
}
