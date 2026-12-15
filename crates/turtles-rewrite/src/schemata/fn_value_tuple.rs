//! Bounded Cartesian candidate synthesis for `FnValue` tuple and container return types.
//!
//! Pure-concrete tuple combinations remain bounded only by `MAX_FN_VALUE_CANDIDATES_PER_FN`,
//! whereas combinations that require `::core::default::Default::default()` are capped to
//! `MAX_FN_VALUE_TUPLE_DEFAULT_CANDIDATES` per tuple to avoid unviable-dominant Cartesian
//! explosion on non-`Default` structs wrapped in tuples.

use super::fn_value::{CowKind, MAX_FN_VALUE_TYPE_DEPTH, ReturnTypeSpec};
use crate::operators::OperatorReplacement;

/// Maximum number of `Default::default()`-bearing replacement combinations emitted per tuple.
pub const MAX_FN_VALUE_TUPLE_DEFAULT_CANDIDATES: usize = 1;

#[derive(Debug, Clone)]
pub(super) struct SynthesizedCandidate {
    pub(super) replacement: OperatorReplacement,
    pub(super) uses_default_fallback: bool,
}

impl SynthesizedCandidate {
    fn concrete_op(label: &'static str) -> Self {
        Self {
            replacement: OperatorReplacement::op(label),
            uses_default_fallback: false,
        }
    }

    fn wrapped(expr: String, uses_default_fallback: bool) -> Self {
        Self {
            replacement: OperatorReplacement::dynamic(expr.clone(), expr),
            uses_default_fallback,
        }
    }
}

#[derive(Debug, Clone)]
pub(super) struct CandidateSynthesisResult {
    pub(super) candidates: Vec<SynthesizedCandidate>,
    pub(super) tuple_cartesian_capped: bool,
}

impl CandidateSynthesisResult {
    fn empty() -> Self {
        Self {
            candidates: Vec::new(),
            tuple_cartesian_capped: false,
        }
    }

    fn concrete_ops(labels: &[&'static str], limit: usize) -> Self {
        let candidates = labels
            .iter()
            .take(limit)
            .map(|&label| SynthesizedCandidate::concrete_op(label))
            .collect();
        Self {
            candidates,
            tuple_cartesian_capped: false,
        }
    }
}

pub(super) fn synthesize_candidates(
    spec: &ReturnTypeSpec,
    limit: usize,
    const_safe: bool,
) -> CandidateSynthesisResult {
    synthesize_candidates_with_depth(spec, limit, 0, const_safe)
}

fn synthesize_candidates_with_depth(
    spec: &ReturnTypeSpec,
    limit: usize,
    depth: usize,
    const_safe: bool,
) -> CandidateSynthesisResult {
    if limit == 0 || depth > MAX_FN_VALUE_TYPE_DEPTH {
        return CandidateSynthesisResult::empty();
    }

    match spec {
        ReturnTypeSpec::Unit => CandidateSynthesisResult::concrete_ops(&["()"], limit),
        ReturnTypeSpec::Bool => CandidateSynthesisResult::concrete_ops(&["true", "false"], limit),
        ReturnTypeSpec::SignedInt => {
            CandidateSynthesisResult::concrete_ops(&["0", "1", "-1"], limit)
        }
        ReturnTypeSpec::UnsignedInt => CandidateSynthesisResult::concrete_ops(&["0", "1"], limit),
        ReturnTypeSpec::Float => {
            CandidateSynthesisResult::concrete_ops(&["0.0", "1.0", "-1.0"], limit)
        }
        ReturnTypeSpec::String => {
            if const_safe {
                CandidateSynthesisResult::concrete_ops(&["::std::string::String::new()"], limit)
            } else {
                CandidateSynthesisResult::concrete_ops(
                    &[
                        "::std::string::String::new()",
                        "::std::string::String::from(\"xyzzy\")",
                    ],
                    limit,
                )
            }
        }
        ReturnTypeSpec::SharedStr => {
            CandidateSynthesisResult::concrete_ops(&["\"\"", "\"xyzzy\""], limit)
        }
        ReturnTypeSpec::HashMap => {
            if const_safe {
                CandidateSynthesisResult::empty()
            } else {
                CandidateSynthesisResult::concrete_ops(
                    &["::std::collections::HashMap::new()"],
                    limit,
                )
            }
        }
        ReturnTypeSpec::BTreeMap => {
            CandidateSynthesisResult::concrete_ops(&["::std::collections::BTreeMap::new()"], limit)
        }
        ReturnTypeSpec::HashSet => {
            if const_safe {
                CandidateSynthesisResult::empty()
            } else {
                CandidateSynthesisResult::concrete_ops(
                    &["::std::collections::HashSet::new()"],
                    limit,
                )
            }
        }
        ReturnTypeSpec::BTreeSet => {
            CandidateSynthesisResult::concrete_ops(&["::std::collections::BTreeSet::new()"], limit)
        }
        ReturnTypeSpec::PathBuf => {
            // PathBuf::new() became const only in Rust 1.91 (above MSRV 1.89).
            if const_safe {
                CandidateSynthesisResult::empty()
            } else {
                CandidateSynthesisResult::concrete_ops(
                    &[
                        "::std::path::PathBuf::new()",
                        "::std::path::PathBuf::from(\"xyzzy\")",
                    ],
                    limit,
                )
            }
        }
        ReturnTypeSpec::OsString => {
            // OsString::new() became const only in Rust 1.91 (above MSRV 1.89).
            if const_safe {
                CandidateSynthesisResult::empty()
            } else {
                CandidateSynthesisResult::concrete_ops(
                    &[
                        "::std::ffi::OsString::new()",
                        "::std::ffi::OsString::from(\"xyzzy\")",
                    ],
                    limit,
                )
            }
        }
        ReturnTypeSpec::DefaultFallback => {
            if const_safe {
                CandidateSynthesisResult::empty()
            } else {
                CandidateSynthesisResult {
                    candidates: vec![SynthesizedCandidate {
                        replacement: OperatorReplacement::op("::core::default::Default::default()"),
                        uses_default_fallback: true,
                    }],
                    tuple_cartesian_capped: false,
                }
            }
        }
        ReturnTypeSpec::Option(inner) => synthesize_prefixed_container(
            "::core::option::Option::None",
            inner.as_deref(),
            limit,
            depth,
            const_safe,
            |label| format!("::core::option::Option::Some({label})"),
        ),
        ReturnTypeSpec::Result(inner) => {
            let Some(inner_spec) = inner.as_deref() else {
                return CandidateSynthesisResult::empty();
            };
            let inner_res =
                synthesize_candidates_with_depth(inner_spec, limit, depth + 1, const_safe);
            let candidates = inner_res
                .candidates
                .into_iter()
                .map(|child| {
                    let expr = format!("::core::result::Result::Ok({})", child.replacement.label);
                    SynthesizedCandidate::wrapped(expr, child.uses_default_fallback)
                })
                .collect();
            CandidateSynthesisResult {
                candidates,
                tuple_cartesian_capped: inner_res.tuple_cartesian_capped,
            }
        }
        ReturnTypeSpec::Vec(inner) => {
            if const_safe {
                CandidateSynthesisResult::concrete_ops(&["::std::vec::Vec::new()"], limit)
            } else {
                synthesize_prefixed_container(
                    "::std::vec::Vec::new()",
                    inner.as_deref(),
                    limit,
                    depth,
                    false,
                    |label| format!("::std::vec![{label}]"),
                )
            }
        }
        ReturnTypeSpec::Cow(kind) => match kind {
            CowKind::Str => CandidateSynthesisResult::concrete_ops(
                &[
                    "::std::borrow::Cow::Borrowed(\"\")",
                    "::std::borrow::Cow::Borrowed(\"xyzzy\")",
                ],
                limit,
            ),
            CowKind::Path => {
                if const_safe {
                    CandidateSynthesisResult::empty()
                } else {
                    CandidateSynthesisResult::concrete_ops(
                        &[
                            "::std::borrow::Cow::Borrowed(::std::path::Path::new(\"\"))",
                            "::std::borrow::Cow::Borrowed(::std::path::Path::new(\"xyzzy\"))",
                        ],
                        limit,
                    )
                }
            }
            CowKind::OsStr => {
                if const_safe {
                    CandidateSynthesisResult::empty()
                } else {
                    CandidateSynthesisResult::concrete_ops(
                        &[
                            "::std::borrow::Cow::Borrowed(::std::ffi::OsStr::new(\"\"))",
                            "::std::borrow::Cow::Borrowed(::std::ffi::OsStr::new(\"xyzzy\"))",
                        ],
                        limit,
                    )
                }
            }
            CowKind::Slice(inner) => {
                if const_safe {
                    CandidateSynthesisResult::concrete_ops(
                        &["::std::borrow::Cow::Borrowed(&[])"],
                        limit,
                    )
                } else {
                    synthesize_prefixed_container(
                        "::std::borrow::Cow::Borrowed(&[])",
                        inner.as_deref(),
                        limit,
                        depth,
                        false,
                        |label| format!("::std::borrow::Cow::Owned(::std::vec![{label}])"),
                    )
                }
            }
        },
        ReturnTypeSpec::Tuple(elems) => {
            synthesize_tuple_candidates(elems, limit, depth, const_safe)
        }
    }
}

fn synthesize_prefixed_container(
    base_label: &'static str,
    inner: Option<&ReturnTypeSpec>,
    limit: usize,
    depth: usize,
    const_safe: bool,
    wrap_label: impl Fn(&str) -> String,
) -> CandidateSynthesisResult {
    let mut candidates = Vec::with_capacity(limit);
    candidates.push(SynthesizedCandidate::concrete_op(base_label));
    let remaining = limit.saturating_sub(1);
    let mut tuple_cartesian_capped = false;
    if remaining > 0
        && let Some(inner_spec) = inner
    {
        let inner_res =
            synthesize_candidates_with_depth(inner_spec, remaining, depth + 1, const_safe);
        tuple_cartesian_capped = inner_res.tuple_cartesian_capped;
        for child in inner_res.candidates {
            let expr = wrap_label(child.replacement.label.as_ref());
            candidates.push(SynthesizedCandidate::wrapped(
                expr,
                child.uses_default_fallback,
            ));
        }
    }
    CandidateSynthesisResult {
        candidates,
        tuple_cartesian_capped,
    }
}

struct ElemCandidateGroup {
    all: Vec<SynthesizedCandidate>,
    concrete: Vec<SynthesizedCandidate>,
    first_fallback: Option<String>,
}

fn synthesize_tuple_candidates(
    elems: &[ReturnTypeSpec],
    limit: usize,
    depth: usize,
    const_safe: bool,
) -> CandidateSynthesisResult {
    if elems.is_empty() {
        return CandidateSynthesisResult::concrete_ops(&["()"], limit);
    }
    if elems.len() == 1 {
        let inner_res = synthesize_candidates_with_depth(&elems[0], limit, depth + 1, const_safe);
        let candidates = inner_res
            .candidates
            .into_iter()
            .map(|child| {
                let expr = format!("({},)", child.replacement.label);
                SynthesizedCandidate::wrapped(expr, child.uses_default_fallback)
            })
            .collect();
        return CandidateSynthesisResult {
            candidates,
            tuple_cartesian_capped: inner_res.tuple_cartesian_capped,
        };
    }

    let mut elem_groups = Vec::with_capacity(elems.len());
    let mut nested_capped = false;
    let mut total_product: Option<usize> = Some(1);
    let mut concrete_product: Option<usize> = Some(1);
    let mut any_fallback = false;

    for elem_spec in elems {
        let res = synthesize_candidates_with_depth(elem_spec, limit, depth + 1, const_safe);
        if res.candidates.is_empty() {
            return CandidateSynthesisResult::empty();
        }
        nested_capped |= res.tuple_cartesian_capped;

        let mut concrete = Vec::with_capacity(res.candidates.len());
        let mut first_fallback: Option<String> = None;
        for cand in &res.candidates {
            if cand.uses_default_fallback {
                if first_fallback.is_none() {
                    first_fallback = Some(cand.replacement.label.as_ref().to_owned());
                }
            } else {
                concrete.push(cand.clone());
            }
        }

        total_product = total_product.and_then(|acc| acc.checked_mul(res.candidates.len()));
        concrete_product = concrete_product.and_then(|acc| acc.checked_mul(concrete.len()));
        any_fallback |= first_fallback.is_some();

        elem_groups.push(ElemCandidateGroup {
            all: res.candidates,
            concrete,
            first_fallback,
        });
    }

    let mut candidates = Vec::with_capacity(limit);

    // Emit pure-concrete tuple combinations first via incremental bounded Cartesian product.
    if concrete_product != Some(0) {
        let mut partials: Vec<Vec<String>> = vec![Vec::with_capacity(elems.len())];
        for group in &elem_groups {
            let next_cap = limit.min(partials.len().saturating_mul(group.concrete.len()));
            let mut next_partials = Vec::with_capacity(next_cap);
            'outer: for prefix in &partials {
                for cand in &group.concrete {
                    let mut extended = Vec::with_capacity(prefix.len() + 1);
                    extended.extend(prefix.iter().cloned());
                    extended.push(cand.replacement.label.as_ref().to_owned());
                    next_partials.push(extended);
                    if next_partials.len() == limit {
                        break 'outer;
                    }
                }
            }
            partials = next_partials;
        }
        for parts in partials {
            let expr = format!("({})", parts.join(", "));
            candidates.push(SynthesizedCandidate::wrapped(expr, false));
        }
    }

    let fallback_combinations = if !any_fallback {
        0
    } else {
        match (total_product, concrete_product) {
            (Some(total), Some(concrete)) => total.saturating_sub(concrete),
            _ => usize::MAX,
        }
    };

    let fallback_budget = limit
        .saturating_sub(candidates.len())
        .min(MAX_FN_VALUE_TUPLE_DEFAULT_CANDIDATES);
    let mut emitted_fallback = 0usize;
    if fallback_combinations > 0 && fallback_budget > 0 {
        let canonical = build_canonical_fallback_tuple(&elem_groups);
        let expr = format!("({})", canonical.join(", "));
        candidates.push(SynthesizedCandidate::wrapped(expr, true));
        emitted_fallback = 1;
    }

    let tuple_cartesian_capped = nested_capped || fallback_combinations > emitted_fallback;
    CandidateSynthesisResult {
        candidates,
        tuple_cartesian_capped,
    }
}

fn build_canonical_fallback_tuple(elem_groups: &[ElemCandidateGroup]) -> Vec<String> {
    let mut parts: Vec<String> = elem_groups
        .iter()
        .map(|g| g.all[0].replacement.label.as_ref().to_owned())
        .collect();
    let already_uses_fallback = elem_groups.iter().any(|g| g.all[0].uses_default_fallback);
    if !already_uses_fallback
        && let Some((idx, fallback_label)) = elem_groups
            .iter()
            .enumerate()
            .rev()
            .find_map(|(idx, g)| g.first_fallback.as_deref().map(|label| (idx, label)))
    {
        parts[idx] = fallback_label.to_owned();
    }
    parts
}

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
mod tests {
    use super::{MAX_FN_VALUE_TUPLE_DEFAULT_CANDIDATES, synthesize_candidates};
    use crate::schemata::fn_value::{
        CowKind, MAX_FN_VALUE_CANDIDATES_PER_FN, MAX_FN_VALUE_TYPE_DEPTH, ReturnTypeSpec,
    };

    fn labels(spec: &ReturnTypeSpec, limit: usize) -> (Vec<String>, bool) {
        let res = synthesize_candidates(spec, limit, false);
        (
            res.candidates
                .into_iter()
                .map(|c| c.replacement.label.into_owned())
                .collect(),
            res.tuple_cartesian_capped,
        )
    }

    fn const_safe_labels(spec: &ReturnTypeSpec, limit: usize) -> (Vec<String>, bool) {
        let res = synthesize_candidates(spec, limit, true);
        (
            res.candidates
                .into_iter()
                .map(|c| c.replacement.label.into_owned())
                .collect(),
            res.tuple_cartesian_capped,
        )
    }

    #[test]
    fn pure_concrete_tuples_are_uncapped_by_default_fallback_rule() {
        assert_eq!(MAX_FN_VALUE_TUPLE_DEFAULT_CANDIDATES, 1);

        let triple_i32 = ReturnTypeSpec::Tuple(vec![
            ReturnTypeSpec::SignedInt,
            ReturnTypeSpec::SignedInt,
            ReturnTypeSpec::SignedInt,
        ]);
        let (cands, capped) = labels(&triple_i32, MAX_FN_VALUE_CANDIDATES_PER_FN);
        assert_eq!(cands.len(), MAX_FN_VALUE_CANDIDATES_PER_FN);
        assert!(!capped);

        let empty_tuple = ReturnTypeSpec::Tuple(vec![]);
        let (empty_cands, empty_capped) = labels(&empty_tuple, MAX_FN_VALUE_CANDIDATES_PER_FN);
        assert_eq!(empty_cands, vec!["()"]);
        assert!(!empty_capped);
    }

    #[test]
    fn mixed_default_fallback_tuples_cap_to_single_canonical_combination() {
        let bool_u8_nd = ReturnTypeSpec::Tuple(vec![
            ReturnTypeSpec::Bool,
            ReturnTypeSpec::UnsignedInt,
            ReturnTypeSpec::DefaultFallback,
        ]);
        let (cands, capped) = labels(&bool_u8_nd, MAX_FN_VALUE_CANDIDATES_PER_FN);
        assert_eq!(
            cands,
            vec!["(true, 0, ::core::default::Default::default())"]
        );
        assert!(capped);

        let i32_i32_nd = ReturnTypeSpec::Tuple(vec![
            ReturnTypeSpec::SignedInt,
            ReturnTypeSpec::SignedInt,
            ReturnTypeSpec::DefaultFallback,
        ]);
        let (cands, capped) = labels(&i32_i32_nd, MAX_FN_VALUE_CANDIDATES_PER_FN);
        assert_eq!(cands, vec!["(0, 0, ::core::default::Default::default())"]);
        assert!(capped);
    }

    #[test]
    fn single_combination_fallback_tuples_and_single_element_tuples_do_not_report_cap() {
        let two_nd = ReturnTypeSpec::Tuple(vec![
            ReturnTypeSpec::DefaultFallback,
            ReturnTypeSpec::DefaultFallback,
        ]);
        let (cands, capped) = labels(&two_nd, MAX_FN_VALUE_CANDIDATES_PER_FN);
        assert_eq!(
            cands,
            vec!["(::core::default::Default::default(), ::core::default::Default::default())"]
        );
        assert!(!capped);

        let one_nd = ReturnTypeSpec::Tuple(vec![ReturnTypeSpec::DefaultFallback]);
        let (cands, capped) = labels(&one_nd, MAX_FN_VALUE_CANDIDATES_PER_FN);
        assert_eq!(cands, vec!["(::core::default::Default::default(),)"]);
        assert!(!capped);
    }

    #[test]
    fn option_fallback_inside_tuple_preserves_concrete_none_variants_and_caps_some_default() {
        let spec = ReturnTypeSpec::Tuple(vec![
            ReturnTypeSpec::Option(Some(Box::new(ReturnTypeSpec::DefaultFallback))),
            ReturnTypeSpec::SignedInt,
        ]);
        let (cands, capped) = labels(&spec, MAX_FN_VALUE_CANDIDATES_PER_FN);
        assert_eq!(
            cands,
            vec![
                "(::core::option::Option::None, 0)",
                "(::core::option::Option::None, 1)",
                "(::core::option::Option::None, -1)",
                "(::core::option::Option::Some(::core::default::Default::default()), 0)",
            ]
        );
        assert!(capped);

        // When concrete candidates fill the entire limit, fallback gets 0 slots and still reports capped.
        let full_concrete_plus_opt = ReturnTypeSpec::Tuple(vec![
            ReturnTypeSpec::SignedInt,
            ReturnTypeSpec::SignedInt,
            ReturnTypeSpec::SignedInt,
            ReturnTypeSpec::Option(Some(Box::new(ReturnTypeSpec::DefaultFallback))),
        ]);
        let (cands_full, capped_full) =
            labels(&full_concrete_plus_opt, MAX_FN_VALUE_CANDIDATES_PER_FN);
        assert_eq!(cands_full.len(), MAX_FN_VALUE_CANDIDATES_PER_FN);
        assert!(
            cands_full
                .iter()
                .all(|c| !c.contains("::core::default::Default::default()"))
        );
        assert!(capped_full);
    }

    #[test]
    fn containers_and_nested_tuples_propagate_tuple_cartesian_cap() {
        let bool_nd =
            || ReturnTypeSpec::Tuple(vec![ReturnTypeSpec::Bool, ReturnTypeSpec::DefaultFallback]);

        let opt_tuple = ReturnTypeSpec::Option(Some(Box::new(bool_nd())));
        let (cands, capped) = labels(&opt_tuple, MAX_FN_VALUE_CANDIDATES_PER_FN);
        assert_eq!(
            cands,
            vec![
                "::core::option::Option::None",
                "::core::option::Option::Some((true, ::core::default::Default::default()))",
            ]
        );
        assert!(capped);

        let res_tuple = ReturnTypeSpec::Result(Some(Box::new(ReturnTypeSpec::Tuple(vec![
            ReturnTypeSpec::SignedInt,
            ReturnTypeSpec::DefaultFallback,
        ]))));
        let (cands, capped) = labels(&res_tuple, MAX_FN_VALUE_CANDIDATES_PER_FN);
        assert_eq!(
            cands,
            vec!["::core::result::Result::Ok((0, ::core::default::Default::default()))"]
        );
        assert!(capped);

        let vec_tuple = ReturnTypeSpec::Vec(Some(Box::new(bool_nd())));
        let (cands, capped) = labels(&vec_tuple, MAX_FN_VALUE_CANDIDATES_PER_FN);
        assert_eq!(
            cands,
            vec![
                "::std::vec::Vec::new()",
                "::std::vec![(true, ::core::default::Default::default())]",
            ]
        );
        assert!(capped);

        let cow_slice_tuple = ReturnTypeSpec::Cow(CowKind::Slice(Some(Box::new(bool_nd()))));
        let (cands, capped) = labels(&cow_slice_tuple, MAX_FN_VALUE_CANDIDATES_PER_FN);
        assert_eq!(
            cands,
            vec![
                "::std::borrow::Cow::Borrowed(&[])",
                "::std::borrow::Cow::Owned(::std::vec![(true, ::core::default::Default::default())])",
            ]
        );
        assert!(capped);

        let nested = ReturnTypeSpec::Tuple(vec![
            ReturnTypeSpec::Tuple(vec![ReturnTypeSpec::Bool, ReturnTypeSpec::UnsignedInt]),
            ReturnTypeSpec::DefaultFallback,
        ]);
        let (cands, capped) = labels(&nested, MAX_FN_VALUE_CANDIDATES_PER_FN);
        assert_eq!(
            cands,
            vec!["((true, 0), ::core::default::Default::default())"]
        );
        assert!(capped);

        let single_wrap_capped = ReturnTypeSpec::Tuple(vec![bool_nd()]);
        let (cands, capped) = labels(&single_wrap_capped, MAX_FN_VALUE_CANDIDATES_PER_FN);
        assert_eq!(
            cands,
            vec!["((true, ::core::default::Default::default()),)"]
        );
        assert!(capped);
    }

    #[test]
    fn enforces_limit_zero_depth_cap_and_wide_product_overflow_safety() {
        let (zero_cands, zero_capped) = labels(&ReturnTypeSpec::Bool, 0);
        assert!(zero_cands.is_empty());
        assert!(!zero_capped);

        // Unconstructible element inside tuple yields 0 candidates and no cap.
        let unconstructible = ReturnTypeSpec::Tuple(vec![
            ReturnTypeSpec::SignedInt,
            ReturnTypeSpec::Result(None),
        ]);
        let (empty_cands, empty_capped) = labels(&unconstructible, MAX_FN_VALUE_CANDIDATES_PER_FN);
        assert!(empty_cands.is_empty());
        assert!(!empty_capped);

        // Depth 129 fails closed even when synthesize_candidates is invoked directly.
        let mut deep = ReturnTypeSpec::Bool;
        for _ in 0..=MAX_FN_VALUE_TYPE_DEPTH {
            deep = ReturnTypeSpec::Result(Some(Box::new(deep)));
        }
        let (deep_cands, deep_capped) = labels(&deep, MAX_FN_VALUE_CANDIDATES_PER_FN);
        assert!(deep_cands.is_empty());
        assert!(!deep_capped);

        // Very wide tuple with 1 Option<DefaultFallback> overflows usize product without undercounting.
        let mut wide = vec![ReturnTypeSpec::SignedInt; 64];
        wide.push(ReturnTypeSpec::Option(Some(Box::new(
            ReturnTypeSpec::DefaultFallback,
        ))));
        let (wide_cands, wide_capped) =
            labels(&ReturnTypeSpec::Tuple(wide), MAX_FN_VALUE_CANDIDATES_PER_FN);
        assert_eq!(wide_cands.len(), MAX_FN_VALUE_CANDIDATES_PER_FN);
        assert!(wide_capped);
    }

    #[test]
    fn const_safe_synthesis_restricts_to_msrv_189_const_evaluable_literals() {
        let limit = MAX_FN_VALUE_CANDIDATES_PER_FN;

        // Const-safe scalar and container constructors.
        assert_eq!(
            const_safe_labels(&ReturnTypeSpec::Unit, limit).0,
            vec!["()"]
        );
        assert_eq!(
            const_safe_labels(&ReturnTypeSpec::Bool, limit).0,
            vec!["true", "false"]
        );
        assert_eq!(
            const_safe_labels(&ReturnTypeSpec::SignedInt, limit).0,
            vec!["0", "1", "-1"]
        );
        assert_eq!(
            const_safe_labels(&ReturnTypeSpec::UnsignedInt, limit).0,
            vec!["0", "1"]
        );
        assert_eq!(
            const_safe_labels(&ReturnTypeSpec::Float, limit).0,
            vec!["0.0", "1.0", "-1.0"]
        );
        assert_eq!(
            const_safe_labels(&ReturnTypeSpec::SharedStr, limit).0,
            vec!["\"\"", "\"xyzzy\""]
        );
        assert_eq!(
            const_safe_labels(&ReturnTypeSpec::String, limit).0,
            vec!["::std::string::String::new()"]
        );
        assert_eq!(
            const_safe_labels(
                &ReturnTypeSpec::Vec(Some(Box::new(ReturnTypeSpec::UnsignedInt))),
                limit
            )
            .0,
            vec!["::std::vec::Vec::new()"]
        );
        assert_eq!(
            const_safe_labels(&ReturnTypeSpec::BTreeMap, limit).0,
            vec!["::std::collections::BTreeMap::new()"]
        );
        assert_eq!(
            const_safe_labels(&ReturnTypeSpec::BTreeSet, limit).0,
            vec!["::std::collections::BTreeSet::new()"]
        );
        assert_eq!(
            const_safe_labels(&ReturnTypeSpec::Cow(CowKind::Str), limit).0,
            vec![
                "::std::borrow::Cow::Borrowed(\"\")",
                "::std::borrow::Cow::Borrowed(\"xyzzy\")",
            ]
        );
        assert_eq!(
            const_safe_labels(
                &ReturnTypeSpec::Cow(CowKind::Slice(Some(Box::new(ReturnTypeSpec::UnsignedInt)))),
                limit
            )
            .0,
            vec!["::std::borrow::Cow::Borrowed(&[])"]
        );

        // Forbidden non-const / post-1.89 types emit zero candidates.
        for forbidden in [
            ReturnTypeSpec::DefaultFallback,
            ReturnTypeSpec::HashMap,
            ReturnTypeSpec::HashSet,
            ReturnTypeSpec::PathBuf,
            ReturnTypeSpec::OsString,
            ReturnTypeSpec::Cow(CowKind::Path),
            ReturnTypeSpec::Cow(CowKind::OsStr),
            ReturnTypeSpec::Result(Some(Box::new(ReturnTypeSpec::PathBuf))),
            ReturnTypeSpec::Tuple(vec![ReturnTypeSpec::SignedInt, ReturnTypeSpec::HashMap]),
            ReturnTypeSpec::Tuple(vec![ReturnTypeSpec::Bool, ReturnTypeSpec::DefaultFallback]),
        ] {
            let (cands, capped) = const_safe_labels(&forbidden, limit);
            assert!(
                cands.is_empty(),
                "expected 0 const_safe candidates for {forbidden:?}, got {cands:?}"
            );
            assert!(!capped);
        }

        // Option wrapping a non-const inner still keeps Option::None.
        assert_eq!(
            const_safe_labels(
                &ReturnTypeSpec::Option(Some(Box::new(ReturnTypeSpec::PathBuf))),
                limit
            )
            .0,
            vec!["::core::option::Option::None"]
        );
        assert_eq!(
            const_safe_labels(
                &ReturnTypeSpec::Option(Some(Box::new(ReturnTypeSpec::Bool))),
                limit
            )
            .0,
            vec![
                "::core::option::Option::None",
                "::core::option::Option::Some(true)",
                "::core::option::Option::Some(false)",
            ]
        );
        assert_eq!(
            const_safe_labels(
                &ReturnTypeSpec::Result(Some(Box::new(ReturnTypeSpec::Tuple(vec![
                    ReturnTypeSpec::Bool,
                    ReturnTypeSpec::UnsignedInt,
                ])))),
                limit
            )
            .0,
            vec![
                "::core::result::Result::Ok((true, 0))",
                "::core::result::Result::Ok((true, 1))",
                "::core::result::Result::Ok((false, 0))",
                "::core::result::Result::Ok((false, 1))",
            ]
        );
    }
}
