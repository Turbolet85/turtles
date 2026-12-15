//! Predictable timeout controls and non-opaque attribution for cursor/index-advancing
//! helper zero-`FnValue` replacements.
//!
//! This module stays strictly free of `serde` derives and emits bounded, single-line,
//! sanitized attribution strings validated against `MAX_EQUIVALENT_REASON_BYTES`.

use turtles_model::{CanonicalTestKey, MAX_EQUIVALENT_REASON_BYTES, sanitize_diagnostic_fragment};

use super::MutantDescriptor;

const ZERO_PROGRESS_REPLACEMENTS: &[&str] = &[
    "0",
    "::core::option::Option::Some(0)",
    "::core::result::Result::Ok(0)",
    "(0,)",
];

const INDEX_ADVANCING_TOKENS: &[&str] = &[
    "advance", "step", "skip", "consume", "scan", "seek", "bump", "chomp", "cursor", "offset",
    "pos", "position", "index", "idx", "boundary",
];

/// Returns `true` when `descriptor` is a zero-progress `FnValue` replacement (`0`,
/// `Some(0)`, `Ok(0)`, `(0,)`) on a cursor/index-advancing helper function.
///
/// Matching mutants keep full `FnValue` parity but bypass multi-test batching so fast
/// catching unit tests short-circuit immediately and looping callers time out once
/// instead of paying batch-plus-fallback double timeouts.
pub(super) fn is_index_advancing_helper_zero_fn_value(descriptor: &MutantDescriptor) -> bool {
    if descriptor.operator != "fn"
        || !ZERO_PROGRESS_REPLACEMENTS.contains(&descriptor.replacement.as_str())
    {
        return false;
    }

    let Some(fn_ident) = descriptor
        .enclosing_item_path
        .rsplit("::")
        .next()
        .filter(|seg| !seg.is_empty())
    else {
        return false;
    };

    fn_ident.split('_').any(|token| {
        !token.is_empty()
            && INDEX_ADVANCING_TOKENS
                .iter()
                .any(|&kw| token.eq_ignore_ascii_case(kw))
    })
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum TimeoutCause {
    BudgetExceeded,
    OutputLimitExceeded(&'static str),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct TimeoutAttribution {
    pub(super) test_key: CanonicalTestKey,
    pub(super) baseline_duration_ms: u64,
    pub(super) timeout_limit_ms: u64,
    pub(super) termination_mechanism: &'static str,
    pub(super) cause: TimeoutCause,
    pub(super) index_helper_zero_fn_value: bool,
}

/// Formats a deterministic, single-line, control-character-free timeout attribution string
/// bounded to `MAX_EQUIVALENT_REASON_BYTES` (1024 bytes).
pub(super) fn format_timeout_status_reason(attr: &TimeoutAttribution) -> String {
    let kind = match attr.cause {
        TimeoutCause::BudgetExceeded if attr.index_helper_zero_fn_value => {
            "index_helper_fn_value_zero".to_owned()
        }
        TimeoutCause::BudgetExceeded => "timeout_budget_exceeded".to_owned(),
        TimeoutCause::OutputLimitExceeded(stream) => format!("output_limit_{stream}"),
    };

    let raw = format!(
        "{kind}: baseline_ms={} timeout_limit_ms={} mechanism={} cached=false test={}",
        attr.baseline_duration_ms, attr.timeout_limit_ms, attr.termination_mechanism, attr.test_key,
    );
    sanitize_diagnostic_fragment(&raw, MAX_EQUIVALENT_REASON_BYTES)
}

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
mod tests {
    use turtles_model::{
        CanonicalTestKey, ExecutionMode, Fingerprint, MAX_EQUIVALENT_REASON_BYTES, MutantId,
        OUTCOME_SCHEMA_VERSION, OutcomeRecord, Verdict, WorkspaceRelPath,
    };

    use super::{
        TimeoutAttribution, TimeoutCause, format_timeout_status_reason,
        is_index_advancing_helper_zero_fn_value,
    };
    use crate::execute::MutantDescriptor;

    fn make_desc(operator: &str, replacement: &str, enclosing_item_path: &str) -> MutantDescriptor {
        MutantDescriptor {
            mutant_id: MutantId::try_from(1).unwrap(),
            fingerprint: Fingerprint::try_from("a".repeat(64)).unwrap(),
            file: WorkspaceRelPath::try_from("src/lib.rs").unwrap(),
            line: 10,
            column: Some(1),
            end_line: Some(10),
            end_column: Some(20),
            operator: operator.to_owned(),
            replacement: replacement.to_owned(),
            source_snippet: "fn helper() -> usize".to_owned(),
            enclosing_item_path: enclosing_item_path.to_owned(),
        }
    }

    #[test]
    fn classifies_index_advancing_helper_zero_fn_values_accurately() {
        for (replacement, path) in [
            ("0", "advance_cursor"),
            (
                "::core::option::Option::Some(0)",
                "parser::Scanner::skip_ws",
            ),
            (
                "::core::result::Result::Ok(0)",
                "lexer::consume_token_offset",
            ),
            ("(0,)", "reader::next_boundary"),
            ("0", "Step_Index"),
            ("0", "seek_pos"),
            ("0", "bump_idx"),
            ("0", "chomp_line"),
            ("0", "scan_position"),
            ("0", "cursor"),
        ] {
            let desc = make_desc("fn", replacement, path);
            assert!(
                is_index_advancing_helper_zero_fn_value(&desc),
                "expected match for replacement={replacement} path={path}"
            );
        }

        // Negative cases: general functions, non-zero replacements, non-fn operators, empty path.
        for (op, replacement, path) in [
            ("fn", "0", "compute_sum"),
            ("fn", "0", "len"),
            ("fn", "0", "parser::index_module::compute_total"),
            ("fn", "1", "advance_cursor"),
            ("fn", "-1", "advance_cursor"),
            ("fn", "::core::option::Option::None", "advance_cursor"),
            ("fn", "::core::option::Option::Some(1)", "advance_cursor"),
            ("+", "-", "advance_cursor"),
            ("fn", "0", ""),
            ("fn", "0", "mod::"),
        ] {
            let desc = make_desc(op, replacement, path);
            assert!(
                !is_index_advancing_helper_zero_fn_value(&desc),
                "expected non-match for op={op} replacement={replacement} path={path}"
            );
        }
    }

    #[test]
    fn formats_bounded_sanitized_timeout_status_reasons_and_passes_outcome_validation() {
        let test_key = CanonicalTestKey::try_from("demo::lib::demo::tests::loop_caller").unwrap();

        let index_attr = TimeoutAttribution {
            test_key: test_key.clone(),
            baseline_duration_ms: 12,
            timeout_limit_ms: 5_000,
            termination_mechanism: "process_group",
            cause: TimeoutCause::BudgetExceeded,
            index_helper_zero_fn_value: true,
        };
        let index_reason = format_timeout_status_reason(&index_attr);
        assert!(index_reason.starts_with("index_helper_fn_value_zero:"));
        assert!(index_reason.contains("baseline_ms=12"));
        assert!(index_reason.contains("timeout_limit_ms=5000"));
        assert!(index_reason.contains("mechanism=process_group"));
        assert!(index_reason.contains("cached=false"));
        assert!(index_reason.contains("test=demo::lib::demo::tests::loop_caller"));

        let general_attr = TimeoutAttribution {
            index_helper_zero_fn_value: false,
            termination_mechanism: "job_object",
            ..index_attr.clone()
        };
        let general_reason = format_timeout_status_reason(&general_attr);
        assert!(general_reason.starts_with("timeout_budget_exceeded:"));
        assert!(general_reason.contains("mechanism=job_object"));

        let stdout_attr = TimeoutAttribution {
            cause: TimeoutCause::OutputLimitExceeded("stdout"),
            ..general_attr.clone()
        };
        assert!(format_timeout_status_reason(&stdout_attr).starts_with("output_limit_stdout:"));

        let stderr_attr = TimeoutAttribution {
            cause: TimeoutCause::OutputLimitExceeded("stderr"),
            ..general_attr
        };
        assert!(format_timeout_status_reason(&stderr_attr).starts_with("output_limit_stderr:"));

        // Long test key gets truncated within MAX_EQUIVALENT_REASON_BYTES while preserving metadata.
        let huge_key =
            CanonicalTestKey::from_parts("demo", "lib", "demo", &"t".repeat(1_500)).unwrap();
        let long_attr = TimeoutAttribution {
            test_key: huge_key,
            baseline_duration_ms: 42,
            timeout_limit_ms: 2_500,
            termination_mechanism: "process_group",
            cause: TimeoutCause::BudgetExceeded,
            index_helper_zero_fn_value: true,
        };
        let bounded = format_timeout_status_reason(&long_attr);
        assert!(bounded.len() <= MAX_EQUIVALENT_REASON_BYTES);
        assert!(!bounded.chars().any(|c| c.is_control()));
        assert!(bounded.contains("index_helper_fn_value_zero"));
        assert!(bounded.contains("baseline_ms=42"));
        assert!(bounded.contains("timeout_limit_ms=2500"));
        assert!(bounded.contains("mechanism=process_group"));
        assert!(bounded.contains("cached=false"));

        // OutcomeRecord::validate accepts the formatted status_reason.
        let rec = OutcomeRecord {
            schema_version: OUTCOME_SCHEMA_VERSION,
            mutant_id: Some(MutantId::try_from(1).unwrap()),
            fingerprint: Fingerprint::try_from("b".repeat(64)).unwrap(),
            cache_key: None,
            file: WorkspaceRelPath::try_from("src/lib.rs").unwrap(),
            line: 12,
            column: Some(1),
            end_line: Some(12),
            end_column: Some(15),
            operator: "fn".to_owned(),
            replacement: "0".to_owned(),
            verdict: Verdict::Timeout,
            duration_ms: 2_500,
            killing_test: None,
            reaching_tests: vec![test_key],
            cached: false,
            status_reason: Some(bounded),
            source_snippet: Some("fn advance_cursor() -> usize".to_owned()),
            enclosing_item_path: Some("advance_cursor".to_owned()),
            execution_mode: ExecutionMode::SingleBuildSchemata,
            not_infected: false,
        };
        rec.validate()
            .expect("timeout outcome record must validate");
    }
}
