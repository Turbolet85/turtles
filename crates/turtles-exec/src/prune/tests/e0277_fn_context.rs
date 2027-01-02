use std::collections::BTreeSet;
use std::path::Path;

use cargo_metadata::diagnostic::{Diagnostic, DiagnosticSpan, DiagnosticSpanMacroExpansion};
use serde_json::json;
use turtles_model::{
    AttributionSpan, FnValuePrologueContext, MutantSpanKind, WorkspaceAttributionMap,
};

use super::{
    child_diag_json, compiler_error_line, compiler_error_line_with_children, fn_context_sample_map,
    mid, rel, span_json, span_json_with_label,
};
use crate::prune::{
    attribute_compile_errors, normalize_diagnostic_file_path, parse_cargo_build_messages,
};

#[test]
fn off_prologue_e0277_tier2b_wrapper_narrowing_and_fallback() {
    let map = fn_context_sample_map();
    let ws_root = Path::new("/tmp/ws");

    // Primary on external impl (0..18), secondary inside prologue wrapper header (63..72) ->
    // narrows surgically to default_fallback_ids [mid(11)], preserving Option::None mid(10).
    let default_diag = compiler_error_line(
        "the trait bound `Custom: Default` is not satisfied",
        Some("E0277"),
        vec![
            span_json("src/lib.rs", 0, 18, true, None),
            span_json("src/lib.rs", 63, 72, false, None),
        ],
    );
    let parsed = parse_cargo_build_messages(default_diag.as_bytes()).unwrap();
    let attr = attribute_compile_errors(ws_root, &parsed.error_diagnostics, &map);
    assert!(!attr.unattributable_error);
    assert_eq!(attr.attributed_ids, BTreeSet::from([mid(11)]));

    // Non-Default E0277 hitting the same wrapper falls back to collapsing the innermost NodeWrapper.
    let non_default_diag = compiler_error_line(
        "the trait bound `Custom: Clone` is not satisfied",
        Some("E0277"),
        vec![
            span_json("src/lib.rs", 0, 18, true, None),
            span_json("src/lib.rs", 63, 72, false, None),
        ],
    );
    let parsed_nd = parse_cargo_build_messages(non_default_diag.as_bytes()).unwrap();
    let attr_nd = attribute_compile_errors(ws_root, &parsed_nd.error_diagnostics, &map);
    assert!(!attr_nd.unattributable_error);
    assert_eq!(attr_nd.attributed_ids, BTreeSet::from([mid(10), mid(11)]));
}

#[test]
fn off_prologue_e0277_tier2c_signature_primary_and_external_primary_with_note() {
    let map = fn_context_sample_map();
    let ws_root = Path::new("/tmp/ws");

    // 1. Primary span on function signature (30..50) with Default trait message -> surgical mid(11).
    let sig_primary = compiler_error_line(
        "the trait `core::default::Default` is not implemented for `Wrap<T>`",
        Some("E0277"),
        vec![span_json("src/lib.rs", 30, 50, true, None)],
    );
    let attr_sig = attribute_compile_errors(
        ws_root,
        &parse_cargo_build_messages(sig_primary.as_bytes())
            .unwrap()
            .error_diagnostics,
        &map,
    );
    assert!(!attr_sig.unattributable_error);
    assert_eq!(attr_sig.attributed_ids, BTreeSet::from([mid(11)]));

    // 2. Primary span on external impl (0..18), secondary/child note on signature (30..50) -> surgical mid(11).
    let ext_primary = compiler_error_line_with_children(
        "the trait bound `Inner: Default` is not satisfied",
        Some("E0277"),
        vec![span_json("src/lib.rs", 0, 18, true, None)],
        vec![child_diag_json(
            "note",
            "required for `Wrap<Inner>` to implement `Default`",
            vec![span_json("src/lib.rs", 32, 48, false, None)],
            vec![],
        )],
    );
    let attr_ext = attribute_compile_errors(
        ws_root,
        &parse_cargo_build_messages(ext_primary.as_bytes())
            .unwrap()
            .error_diagnostics,
        &map,
    );
    assert!(!attr_ext.unattributable_error);
    assert_eq!(attr_ext.attributed_ids, BTreeSet::from([mid(11)]));

    // 3. Default pattern found only in a bounded-depth child message at depth 15 attributes,
    // while depth 16 is strictly cut off (fail-closed).
    let make_depth_diag = |wrappers: usize| {
        let mut node = child_diag_json(
            "note",
            "required for `Wrap<Inner>` to implement `Default`",
            vec![span_json("src/lib.rs", 32, 48, false, None)],
            vec![],
        );
        for _ in 0..wrappers {
            node = child_diag_json("note", "nested", vec![], vec![node]);
        }
        compiler_error_line_with_children(
            "trait bound not satisfied",
            Some("E0277"),
            vec![span_json("src/lib.rs", 0, 18, true, None)],
            vec![node],
        )
    };
    let attr_d15 = attribute_compile_errors(
        ws_root,
        &parse_cargo_build_messages(make_depth_diag(15).as_bytes())
            .unwrap()
            .error_diagnostics,
        &map,
    );
    assert!(!attr_d15.unattributable_error);
    assert_eq!(attr_d15.attributed_ids, BTreeSet::from([mid(11)]));

    let attr_d16 = attribute_compile_errors(
        ws_root,
        &parse_cargo_build_messages(make_depth_diag(16).as_bytes())
            .unwrap()
            .error_diagnostics,
        &map,
    );
    assert!(attr_d16.unattributable_error);
    assert!(attr_d16.attributed_ids.is_empty());
}

#[test]
fn off_prologue_e0277_rejects_colocated_user_body_and_callee_bound_notes() {
    let map = fn_context_sample_map();
    let ws_root = Path::new("/tmp/ws");

    // 1. Co-located genuine user non-Default E0277 inside function body (160..190) -> unattributable.
    let user_clone = compiler_error_line(
        "the trait bound `NoClone: Clone` is not satisfied",
        Some("E0277"),
        vec![span_json("src/lib.rs", 160, 190, true, None)],
    );
    let attr_clone = attribute_compile_errors(
        ws_root,
        &parse_cargo_build_messages(user_clone.as_bytes())
            .unwrap()
            .error_diagnostics,
        &map,
    );
    assert!(attr_clone.unattributable_error);
    assert!(attr_clone.attributed_ids.is_empty());

    // 2. Co-located genuine user Default E0277 inside function body (160..190) even with
    // a secondary span on the signature -> strictly rejected (unattributable).
    let user_default = compiler_error_line(
        "the trait bound `NoDefault: Default` is not satisfied",
        Some("E0277"),
        vec![
            span_json("src/lib.rs", 160, 190, true, None),
            span_json("src/lib.rs", 30, 50, false, None),
        ],
    );
    let attr_ud = attribute_compile_errors(
        ws_root,
        &parse_cargo_build_messages(user_default.as_bytes())
            .unwrap()
            .error_diagnostics,
        &map,
    );
    assert!(attr_ud.unattributable_error);
    assert!(attr_ud.attributed_ids.is_empty());

    // 3. User macro defined outside body (0..18) invoked inside user body (160..190) ->
    // macro expansion prefers outermost workspace call-site (160..190), rejected as user body!
    let user_macro_default = compiler_error_line(
        "the trait bound `NoDefault: Default` is not satisfied",
        Some("E0277"),
        vec![
            span_json(
                "src/lib.rs",
                0,
                18,
                true,
                Some(json!({
                    "span": span_json("src/lib.rs", 160, 190, true, None),
                    "macro_decl_name": "user_make_default!",
                    "def_site_span": null
                })),
            ),
            span_json("src/lib.rs", 30, 50, false, None),
        ],
    );
    let attr_um = attribute_compile_errors(
        ws_root,
        &parse_cargo_build_messages(user_macro_default.as_bytes())
            .unwrap()
            .error_diagnostics,
        &map,
    );
    assert!(attr_um.unattributable_error);
    assert!(attr_um.attributed_ids.is_empty());

    // 4. Callee-bound note (`required by a bound in ...` / `required by this bound in ...`)
    // pointing at a function signature must NOT blame that function's FnValue prologue.
    let callee_bound = compiler_error_line_with_children(
        "the trait bound `NoDefault: Default` is not satisfied",
        Some("E0277"),
        vec![span_json("src/lib.rs", 250, 270, true, None)],
        vec![child_diag_json(
            "note",
            "required by a bound in `helper`",
            vec![span_json_with_label(
                "src/lib.rs",
                30,
                50,
                false,
                Some("required by this bound in `helper`"),
                None,
            )],
            vec![],
        )],
    );
    let attr_cb = attribute_compile_errors(
        ws_root,
        &parse_cargo_build_messages(callee_bound.as_bytes())
            .unwrap()
            .error_diagnostics,
        &map,
    );
    assert!(attr_cb.unattributable_error);
    assert!(attr_cb.attributed_ids.is_empty());

    // 5. Primary on signature with a callee-bound child note also fails closed.
    let sig_with_callee_bound = compiler_error_line_with_children(
        "the trait bound `NoDefault: Default` is not satisfied",
        Some("E0277"),
        vec![span_json("src/lib.rs", 30, 50, true, None)],
        vec![child_diag_json(
            "note",
            "required by a bound in `NeedsDefault`",
            vec![span_json("src/lib.rs", 0, 18, false, None)],
            vec![],
        )],
    );
    let attr_scb = attribute_compile_errors(
        ws_root,
        &parse_cargo_build_messages(sig_with_callee_bound.as_bytes())
            .unwrap()
            .error_diagnostics,
        &map,
    );
    assert!(attr_scb.unattributable_error);
    assert!(attr_scb.attributed_ids.is_empty());
}

#[test]
fn off_prologue_e0277_macro_depth_64_cap_and_scrubbed_unattributable_detail() {
    let map = fn_context_sample_map();
    let ws_root = Path::new("/tmp/ws");

    let make_span = |file_name: &str, byte_start: u32, byte_end: u32| -> DiagnosticSpan {
        serde_json::from_value(span_json(file_name, byte_start, byte_end, true, None)).unwrap()
    };

    let wrap_macro_chain = |depth: usize, inner_span: DiagnosticSpan| -> DiagnosticSpan {
        let mut cur = inner_span;
        for _ in 0..depth {
            let mut outer = make_span("<external_macro>", 0, 4);
            let mut exp: DiagnosticSpanMacroExpansion = serde_json::from_value(json!({
                "span": span_json("<placeholder>", 0, 1, true, None),
                "macro_decl_name": "m!",
                "def_site_span": null
            }))
            .unwrap();
            exp.span = cur;
            outer.expansion = Some(Box::new(exp));
            cur = outer;
        }
        cur
    };

    let make_diag = |message: &str, span: DiagnosticSpan| -> Diagnostic {
        let line = compiler_error_line(message, Some("E0277"), vec![]);
        let mut diag = parse_cargo_build_messages(line.as_bytes())
            .unwrap()
            .error_diagnostics
            .pop()
            .unwrap();
        diag.spans = vec![span];
        diag
    };

    // Depth 64 reaches Arm(11) and attributes cleanly.
    let ok_64 = make_diag(
        "the trait bound `Custom: Default` is not satisfied",
        wrap_macro_chain(64, make_span("src/lib.rs", 100, 115)),
    );
    let attr_64 = attribute_compile_errors(ws_root, &[ok_64], &map);
    assert!(!attr_64.unattributable_error);
    assert_eq!(attr_64.attributed_ids, BTreeSet::from([mid(11)]));

    // Depth 65 exceeds MAX_MACRO_EXPANSION_DEPTH and fails closed with scrubbed ANSI/secret/host-path detail.
    let synthetic_token = format!("{}{}{}", "ghp_", "1234567890abcdef", "1234567890abcdef1234");
    let raw_msg = format!(
        "\x1b[31mthe trait bound `Custom: Default` is not satisfied at /home/alice/secret/lib.rs with {synthetic_token}\x1b[0m"
    );
    let over_65 = make_diag(
        &raw_msg,
        wrap_macro_chain(65, make_span("src/lib.rs", 100, 115)),
    );
    let attr_65 = attribute_compile_errors(ws_root, &[over_65], &map);
    assert!(attr_65.unattributable_error);
    assert!(attr_65.attributed_ids.is_empty());
    let detail = attr_65
        .unattributable_detail
        .as_deref()
        .expect("scrubbed detail present");
    assert!(!detail.contains('\x1b'));
    assert!(!detail.contains("/home/alice"));
    assert!(!detail.contains("ghp_1234567890abcdef"));
    assert!(!detail.contains(&synthetic_token));
}

#[test]
fn tuple_default_and_parent_dir_path_normalization() {
    let ws_root = Path::new("/ws");

    // Lexical normalization of intra-workspace relative paths (including Windows separators)
    // and absolute workspace paths containing `..`, without filesystem canonicalization.
    assert_eq!(
        normalize_diagnostic_file_path(ws_root, "tests/../src/num_mod/algorithm.rs"),
        Some(rel("src/num_mod/algorithm.rs"))
    );
    assert_eq!(
        normalize_diagnostic_file_path(ws_root, "crates/pkg/tests/../src/lib.rs"),
        Some(rel("crates/pkg/src/lib.rs"))
    );
    assert_eq!(
        normalize_diagnostic_file_path(ws_root, r"tests\..\src\num_mod\algorithm.rs"),
        Some(rel("src/num_mod/algorithm.rs"))
    );
    assert_eq!(
        normalize_diagnostic_file_path(ws_root, "./src/lib.rs"),
        Some(rel("src/lib.rs"))
    );
    assert_eq!(
        normalize_diagnostic_file_path(ws_root, "/ws/tests/../src/num_mod/algorithm.rs"),
        Some(rel("src/num_mod/algorithm.rs"))
    );

    // Root-escaping relative/absolute paths and empty lexical results fail closed (`None`).
    for bad in [
        "../outside/lib.rs",
        "tests/../../outside/lib.rs",
        "/ws/tests/../../outside/lib.rs",
        "tests/..",
        ".",
    ] {
        assert_eq!(
            normalize_diagnostic_file_path(ws_root, bad),
            None,
            "expected fail-closed None for {bad:?}"
        );
    }

    // Build attribution map for `src/num_mod/algorithm.rs` with viable sibling arm `mid(10)` and
    // unviable tuple `Default::default()` arm `mid(11)`.
    let mut map = WorkspaceAttributionMap::new();
    map.insert_with_fn_contexts(
        rel("src/num_mod/algorithm.rs"),
        vec![
            AttributionSpan {
                start_byte: 62,
                end_byte: 130,
                kind: MutantSpanKind::NodeWrapper(vec![mid(10), mid(11)]),
            },
            AttributionSpan {
                start_byte: 75,
                end_byte: 95,
                kind: MutantSpanKind::Arm(mid(10)),
            },
            AttributionSpan {
                start_byte: 98,
                end_byte: 122,
                kind: MutantSpanKind::Arm(mid(11)),
            },
        ],
        vec![FnValuePrologueContext {
            sig_start_byte: 25,
            sig_end_byte: 60,
            body_start_byte: 61,
            body_end_byte: 240,
            prologue_start_byte: 62,
            prologue_end_byte: 130,
            default_fallback_ids: vec![mid(11)],
            result_or_option_default_fallback_ids: Vec::new(),
            all_prologue_ids: vec![mid(10), mid(11)],
        }],
    );

    // 1. Direct in-arm E0277 emitted via `tests/../src/num_mod/algorithm.rs` prunes only mid(11).
    let in_arm = compiler_error_line(
        "the trait bound `num_mod::float::ExtFloat: Default` is not satisfied",
        Some("E0277"),
        vec![span_json(
            "tests/../src/num_mod/algorithm.rs",
            102,
            118,
            true,
            None,
        )],
    );
    let attr_in_arm = attribute_compile_errors(
        ws_root,
        &parse_cargo_build_messages(in_arm.as_bytes())
            .unwrap()
            .error_diagnostics,
        &map,
    );
    assert!(!attr_in_arm.unattributable_error);
    assert_eq!(attr_in_arm.attributed_ids, BTreeSet::from([mid(11)]));

    // 2. Off-prologue Tier 2b E0277 (secondary inside prologue header via `tests/../src/...`)
    // surgically narrows to mid(11), preserving viable sibling mid(10).
    let tier2b = compiler_error_line(
        "the trait bound `(ExtFloat, bool): Default` is not satisfied",
        Some("E0277"),
        vec![
            span_json("tests/../src/num_mod/algorithm.rs", 0, 18, true, None),
            span_json("tests/../src/num_mod/algorithm.rs", 63, 72, false, None),
        ],
    );
    let attr_t2b = attribute_compile_errors(
        ws_root,
        &parse_cargo_build_messages(tier2b.as_bytes())
            .unwrap()
            .error_diagnostics,
        &map,
    );
    assert!(!attr_t2b.unattributable_error);
    assert_eq!(attr_t2b.attributed_ids, BTreeSet::from([mid(11)]));

    // 3. Off-prologue Tier 2c E0277 with tuple Default child note on signature via `tests/../src/...`.
    let tier2c = compiler_error_line_with_children(
        "the trait bound `num_mod::float::ExtFloat: Default` is not satisfied",
        Some("E0277"),
        vec![span_json(
            "tests/../src/num_mod/algorithm.rs",
            0,
            18,
            true,
            None,
        )],
        vec![child_diag_json(
            "note",
            "required for `(ExtFloat, bool)` to implement `Default`",
            vec![span_json(
                "tests/../src/num_mod/algorithm.rs",
                30,
                52,
                false,
                None,
            )],
            vec![],
        )],
    );
    let attr_t2c = attribute_compile_errors(
        ws_root,
        &parse_cargo_build_messages(tier2c.as_bytes())
            .unwrap()
            .error_diagnostics,
        &map,
    );
    assert!(!attr_t2c.unattributable_error);
    assert_eq!(attr_t2c.attributed_ids, BTreeSet::from([mid(11)]));

    // 4. Genuine user-authored E0277 inside user body of `tests/../src/num_mod/algorithm.rs`
    // (even with a secondary span on the signature) fails closed.
    let user_body = compiler_error_line(
        "the trait bound `num_mod::float::ExtFloat: Default` is not satisfied",
        Some("E0277"),
        vec![
            span_json("tests/../src/num_mod/algorithm.rs", 160, 190, true, None),
            span_json("tests/../src/num_mod/algorithm.rs", 30, 52, false, None),
        ],
    );
    let attr_user = attribute_compile_errors(
        ws_root,
        &parse_cargo_build_messages(user_body.as_bytes())
            .unwrap()
            .error_diagnostics,
        &map,
    );
    assert!(attr_user.unattributable_error);
    assert!(attr_user.attributed_ids.is_empty());

    // 5. Callee-bound note pointing at signature of `tests/../src/num_mod/algorithm.rs` fails closed.
    let callee_bound = compiler_error_line_with_children(
        "the trait bound `num_mod::float::ExtFloat: Default` is not satisfied",
        Some("E0277"),
        vec![span_json(
            "tests/../src/num_mod/algorithm.rs",
            250,
            270,
            true,
            None,
        )],
        vec![child_diag_json(
            "note",
            "required by a bound in `require_default`",
            vec![span_json_with_label(
                "tests/../src/num_mod/algorithm.rs",
                30,
                52,
                false,
                Some("required by this bound in `require_default`"),
                None,
            )],
            vec![],
        )],
    );
    let attr_cb = attribute_compile_errors(
        ws_root,
        &parse_cargo_build_messages(callee_bound.as_bytes())
            .unwrap()
            .error_diagnostics,
        &map,
    );
    assert!(attr_cb.unattributable_error);
    assert!(attr_cb.attributed_ids.is_empty());
    assert!(attr_cb.non_default_return_ids.is_empty());
}

#[test]
fn non_default_return_ids_classify_only_exclusive_default_e0277_on_result_or_option() {
    let ws_root = Path::new("/ws");
    let file = rel("src/lib.rs");
    let mut map = WorkspaceAttributionMap::new();
    map.insert_with_fn_contexts(
        file.clone(),
        vec![
            AttributionSpan {
                start_byte: 62,
                end_byte: 130,
                kind: MutantSpanKind::NodeWrapper(vec![mid(10), mid(11)]),
            },
            AttributionSpan {
                start_byte: 75,
                end_byte: 95,
                kind: MutantSpanKind::Arm(mid(10)),
            },
            AttributionSpan {
                start_byte: 98,
                end_byte: 122,
                kind: MutantSpanKind::Arm(mid(11)),
            },
        ],
        vec![FnValuePrologueContext {
            sig_start_byte: 25,
            sig_end_byte: 60,
            body_start_byte: 61,
            body_end_byte: 240,
            prologue_start_byte: 62,
            prologue_end_byte: 130,
            default_fallback_ids: vec![mid(11)],
            result_or_option_default_fallback_ids: vec![mid(11)],
            all_prologue_ids: vec![mid(10), mid(11)],
        }],
    );

    // 1. Default trait E0277 on Result/Option fallback -> non_default_return_ids only.
    let default_e0277 = compiler_error_line(
        "the trait bound `NoDef: Default` is not satisfied",
        Some("E0277"),
        vec![span_json("src/lib.rs", 102, 118, true, None)],
    );
    let attr = attribute_compile_errors(
        ws_root,
        &parse_cargo_build_messages(default_e0277.as_bytes())
            .unwrap()
            .error_diagnostics,
        &map,
    );
    assert!(!attr.unattributable_error);
    assert!(attr.attributed_ids.is_empty());
    assert_eq!(attr.non_default_return_ids, BTreeSet::from([mid(11)]));

    // 2. Non-Default E0308 on same arm -> stays unviable (attributed_ids).
    let non_default = compiler_error_line(
        "mismatched types",
        Some("E0308"),
        vec![span_json("src/lib.rs", 102, 118, true, None)],
    );
    let attr_e0308 = attribute_compile_errors(
        ws_root,
        &parse_cargo_build_messages(non_default.as_bytes())
            .unwrap()
            .error_diagnostics,
        &map,
    );
    assert_eq!(attr_e0308.attributed_ids, BTreeSet::from([mid(11)]));
    assert!(attr_e0308.non_default_return_ids.is_empty());

    // 3. Mixed Default E0277 + E0308 on same arm -> stays unviable (attributed_ids).
    let mixed = format!("{default_e0277}\n{non_default}");
    let attr_mixed = attribute_compile_errors(
        ws_root,
        &parse_cargo_build_messages(mixed.as_bytes())
            .unwrap()
            .error_diagnostics,
        &map,
    );
    assert_eq!(attr_mixed.attributed_ids, BTreeSet::from([mid(11)]));
    assert!(attr_mixed.non_default_return_ids.is_empty());

    // 4. Genuine user-body Default E0277 remains unattributable fail-closed.
    let user_body = compiler_error_line(
        "the trait bound `NoDef: Default` is not satisfied",
        Some("E0277"),
        vec![
            span_json("src/lib.rs", 160, 190, true, None),
            span_json("src/lib.rs", 30, 52, false, None),
        ],
    );
    let attr_user = attribute_compile_errors(
        ws_root,
        &parse_cargo_build_messages(user_body.as_bytes())
            .unwrap()
            .error_diagnostics,
        &map,
    );
    assert!(attr_user.unattributable_error);
    assert!(attr_user.attributed_ids.is_empty());
    assert!(attr_user.non_default_return_ids.is_empty());
}
