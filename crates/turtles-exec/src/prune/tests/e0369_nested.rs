use std::collections::BTreeSet;
use std::path::Path;

use turtles_model::{AttributionSpan, MutantSpanKind, WorkspaceAttributionMap};

use super::{
    child_diag_json, compiler_error_line, compiler_error_line_with_children, mid, rel,
    span_json_at_line,
};
use crate::prune::{attribute_compile_errors, parse_cargo_build_messages};

#[test]
fn nested_generic_trait_default_e0369_wide_span_and_sibling_e0308_deferral() {
    let ws_root = Path::new("/tmp/ws");

    // 1. Wrapped outer `==` + inner E0369 on Arm(2) + cascading E0308 whose wide child help
    // span covers INNER (Arm(1) and Arm(2)): attributes strictly [mid(2)], preserving mid(1)
    // and outer mid(3).
    {
        let mut map = WorkspaceAttributionMap::new();
        map.insert(
            rel("src/lib.rs"),
            vec![
                AttributionSpan {
                    start_byte: 100,
                    end_byte: 320,
                    kind: MutantSpanKind::NodeWrapper(vec![mid(3)]),
                },
                AttributionSpan {
                    start_byte: 130,
                    end_byte: 230,
                    kind: MutantSpanKind::NodeWrapper(vec![mid(1), mid(2)]),
                },
                AttributionSpan {
                    start_byte: 150,
                    end_byte: 175,
                    kind: MutantSpanKind::Arm(mid(1)),
                },
                AttributionSpan {
                    start_byte: 180,
                    end_byte: 210,
                    kind: MutantSpanKind::Arm(mid(2)),
                },
                AttributionSpan {
                    start_byte: 260,
                    end_byte: 300,
                    kind: MutantSpanKind::Arm(mid(3)),
                },
            ],
        );

        let stdout = format!(
            "{}\n{}\n",
            compiler_error_line(
                "no implementation for `Self::Unsigned ^ Self::Unsigned`",
                Some("E0369"),
                vec![span_json_at_line(
                    "src/lib.rs",
                    185,
                    205,
                    10,
                    10,
                    true,
                    None
                )],
            ),
            compiler_error_line_with_children(
                "mismatched types",
                Some("E0308"),
                vec![span_json_at_line(
                    "src/lib.rs",
                    235,
                    250,
                    10,
                    10,
                    true,
                    None
                )],
                vec![child_diag_json(
                    "help",
                    "consider swapping the equality",
                    vec![span_json_at_line(
                        "src/lib.rs",
                        130,
                        230,
                        10,
                        10,
                        false,
                        None
                    )],
                    vec![],
                )],
            ),
        );
        let parsed = parse_cargo_build_messages(stdout.as_bytes()).unwrap();
        let attr = attribute_compile_errors(ws_root, &parsed.error_diagnostics, &map);
        assert!(!attr.unattributable_error);
        assert_eq!(attr.attributed_ids, BTreeSet::from([mid(2)]));

        // Tier 2a wide child fallback inside INNER: defers against surgical Arm(2) E0369,
        // and falls back to [mid(1), mid(2)] when standing alone.
        let t2a_wide = compiler_error_line_with_children(
            "mismatched types in inner wrapper",
            Some("E0308"),
            vec![span_json_at_line(
                "src/lib.rs",
                132,
                145,
                10,
                10,
                true,
                None,
            )],
            vec![child_diag_json(
                "help",
                "wide inner span",
                vec![span_json_at_line(
                    "src/lib.rs",
                    148,
                    215,
                    10,
                    10,
                    false,
                    None,
                )],
                vec![],
            )],
        );
        let t2a_alone = attribute_compile_errors(
            ws_root,
            &parse_cargo_build_messages(t2a_wide.as_bytes())
                .unwrap()
                .error_diagnostics,
            &map,
        );
        assert!(!t2a_alone.unattributable_error);
        assert_eq!(t2a_alone.attributed_ids, BTreeSet::from([mid(1), mid(2)]));

        let t2a_with_e0369 = format!(
            "{}\n{}\n",
            compiler_error_line(
                "no implementation for `Self::Unsigned ^ Self::Unsigned`",
                Some("E0369"),
                vec![span_json_at_line(
                    "src/lib.rs",
                    185,
                    205,
                    10,
                    10,
                    true,
                    None
                )],
            ),
            t2a_wide,
        );
        let t2a_deferred = attribute_compile_errors(
            ws_root,
            &parse_cargo_build_messages(t2a_with_e0369.as_bytes())
                .unwrap()
                .error_diagnostics,
            &map,
        );
        assert!(!t2a_deferred.unattributable_error);
        assert_eq!(t2a_deferred.attributed_ids, BTreeSet::from([mid(2)]));
    }

    // 2. Unwrapped outer `==` (!primary_in_wrapper) + inner E0369 on Arm(2) + cascading E0308
    // with wide child help span covering INNER: attributes strictly [mid(2)] via
    // wide_arms_fallback_hit deferral, while wide E0308 alone falls back to [mid(1), mid(2)].
    {
        let mut map = WorkspaceAttributionMap::new();
        map.insert(
            rel("src/lib.rs"),
            vec![
                AttributionSpan {
                    start_byte: 130,
                    end_byte: 230,
                    kind: MutantSpanKind::NodeWrapper(vec![mid(1), mid(2)]),
                },
                AttributionSpan {
                    start_byte: 150,
                    end_byte: 175,
                    kind: MutantSpanKind::Arm(mid(1)),
                },
                AttributionSpan {
                    start_byte: 180,
                    end_byte: 210,
                    kind: MutantSpanKind::Arm(mid(2)),
                },
            ],
        );

        let wide_e0308 = compiler_error_line_with_children(
            "mismatched types",
            Some("E0308"),
            vec![span_json_at_line(
                "src/lib.rs",
                250,
                265,
                10,
                10,
                true,
                None,
            )],
            vec![child_diag_json(
                "help",
                "consider swapping the equality",
                vec![span_json_at_line(
                    "src/lib.rs",
                    130,
                    230,
                    10,
                    10,
                    false,
                    None,
                )],
                vec![],
            )],
        );

        let with_e0369 = format!(
            "{}\n{}\n",
            compiler_error_line(
                "no implementation for `Self::Unsigned ^ Self::Unsigned`",
                Some("E0369"),
                vec![span_json_at_line(
                    "src/lib.rs",
                    185,
                    205,
                    10,
                    10,
                    true,
                    None
                )],
            ),
            wide_e0308,
        );
        let attr_iso = attribute_compile_errors(
            ws_root,
            &parse_cargo_build_messages(with_e0369.as_bytes())
                .unwrap()
                .error_diagnostics,
            &map,
        );
        assert!(!attr_iso.unattributable_error);
        assert_eq!(attr_iso.attributed_ids, BTreeSet::from([mid(2)]));

        let attr_alone = attribute_compile_errors(
            ws_root,
            &parse_cargo_build_messages(wide_e0308.as_bytes())
                .unwrap()
                .error_diagnostics,
            &map,
        );
        assert!(!attr_alone.unattributable_error);
        assert_eq!(attr_alone.attributed_ids, BTreeSet::from([mid(1), mid(2)]));
    }

    // 3. 3-level nested `((a & b) + c) == MASK` (unwrapped outer `==`):
    // Round 0 (E0369 on inner `^` Arm(2)) and Round 1 (E0369 on middle `*` Arm(4)) with wide
    // E0308 child span over MIDDLE both isolate strictly to the surgical E0369 arm.
    {
        let mut map_r0 = WorkspaceAttributionMap::new();
        map_r0.insert(
            rel("src/lib.rs"),
            vec![
                AttributionSpan {
                    start_byte: 120,
                    end_byte: 360,
                    kind: MutantSpanKind::NodeWrapper(vec![mid(3), mid(4)]),
                },
                AttributionSpan {
                    start_byte: 140,
                    end_byte: 240,
                    kind: MutantSpanKind::NodeWrapper(vec![mid(1), mid(2)]),
                },
                AttributionSpan {
                    start_byte: 155,
                    end_byte: 185,
                    kind: MutantSpanKind::Arm(mid(1)),
                },
                AttributionSpan {
                    start_byte: 190,
                    end_byte: 220,
                    kind: MutantSpanKind::Arm(mid(2)),
                },
                AttributionSpan {
                    start_byte: 270,
                    end_byte: 300,
                    kind: MutantSpanKind::Arm(mid(3)),
                },
                AttributionSpan {
                    start_byte: 305,
                    end_byte: 340,
                    kind: MutantSpanKind::Arm(mid(4)),
                },
            ],
        );

        let r0_stdout = format!(
            "{}\n{}\n",
            compiler_error_line(
                "no implementation for `Self::Unsigned ^ Self::Unsigned`",
                Some("E0369"),
                vec![span_json_at_line(
                    "src/lib.rs",
                    195,
                    215,
                    20,
                    20,
                    true,
                    None
                )],
            ),
            compiler_error_line_with_children(
                "mismatched types",
                Some("E0308"),
                vec![span_json_at_line(
                    "src/lib.rs",
                    380,
                    395,
                    20,
                    20,
                    true,
                    None
                )],
                vec![child_diag_json(
                    "help",
                    "consider swapping the equality",
                    vec![span_json_at_line(
                        "src/lib.rs",
                        120,
                        360,
                        20,
                        20,
                        false,
                        None
                    )],
                    vec![],
                )],
            ),
        );
        let attr_r0 = attribute_compile_errors(
            ws_root,
            &parse_cargo_build_messages(r0_stdout.as_bytes())
                .unwrap()
                .error_diagnostics,
            &map_r0,
        );
        assert!(!attr_r0.unattributable_error);
        assert_eq!(attr_r0.attributed_ids, BTreeSet::from([mid(2)]));

        let mut map_r1 = WorkspaceAttributionMap::new();
        map_r1.insert(
            rel("src/lib.rs"),
            vec![
                AttributionSpan {
                    start_byte: 120,
                    end_byte: 360,
                    kind: MutantSpanKind::NodeWrapper(vec![mid(3), mid(4)]),
                },
                AttributionSpan {
                    start_byte: 140,
                    end_byte: 240,
                    kind: MutantSpanKind::NodeWrapper(vec![mid(1)]),
                },
                AttributionSpan {
                    start_byte: 155,
                    end_byte: 185,
                    kind: MutantSpanKind::Arm(mid(1)),
                },
                AttributionSpan {
                    start_byte: 270,
                    end_byte: 300,
                    kind: MutantSpanKind::Arm(mid(3)),
                },
                AttributionSpan {
                    start_byte: 305,
                    end_byte: 340,
                    kind: MutantSpanKind::Arm(mid(4)),
                },
            ],
        );

        let r1_stdout = format!(
            "{}\n{}\n",
            compiler_error_line(
                "no implementation for `Self::Unsigned * Self::Unsigned`",
                Some("E0369"),
                vec![span_json_at_line(
                    "src/lib.rs",
                    310,
                    335,
                    20,
                    20,
                    true,
                    None
                )],
            ),
            compiler_error_line_with_children(
                "mismatched types",
                Some("E0308"),
                vec![span_json_at_line(
                    "src/lib.rs",
                    380,
                    395,
                    20,
                    20,
                    true,
                    None
                )],
                vec![child_diag_json(
                    "help",
                    "consider swapping the equality",
                    vec![span_json_at_line(
                        "src/lib.rs",
                        120,
                        360,
                        20,
                        20,
                        false,
                        None
                    )],
                    vec![],
                )],
            ),
        );
        let attr_r1 = attribute_compile_errors(
            ws_root,
            &parse_cargo_build_messages(r1_stdout.as_bytes())
                .unwrap()
                .error_diagnostics,
            &map_r1,
        );
        assert!(!attr_r1.unattributable_error);
        assert_eq!(attr_r1.attributed_ids, BTreeSet::from([mid(4)]));
    }

    // 4. Sibling RHS E0308 directly on viable RHS Arm(3) co-occurring with LHS surgical E0369
    // on Arm(2): deferred both across lines via shared outermost_wrapper AND on the same line
    // without outer wrapper, while disjoint E0308 on earlier/later lines attributes in parallel.
    {
        let mut map_wrapped = WorkspaceAttributionMap::new();
        map_wrapped.insert(
            rel("src/lib.rs"),
            vec![
                AttributionSpan {
                    start_byte: 10,
                    end_byte: 60,
                    kind: MutantSpanKind::NodeWrapper(vec![mid(8)]),
                },
                AttributionSpan {
                    start_byte: 20,
                    end_byte: 45,
                    kind: MutantSpanKind::Arm(mid(8)),
                },
                AttributionSpan {
                    start_byte: 100,
                    end_byte: 400,
                    kind: MutantSpanKind::NodeWrapper(vec![mid(5)]),
                },
                AttributionSpan {
                    start_byte: 120,
                    end_byte: 220,
                    kind: MutantSpanKind::NodeWrapper(vec![mid(1), mid(2)]),
                },
                AttributionSpan {
                    start_byte: 135,
                    end_byte: 165,
                    kind: MutantSpanKind::Arm(mid(1)),
                },
                AttributionSpan {
                    start_byte: 170,
                    end_byte: 200,
                    kind: MutantSpanKind::Arm(mid(2)),
                },
                AttributionSpan {
                    start_byte: 240,
                    end_byte: 340,
                    kind: MutantSpanKind::NodeWrapper(vec![mid(3), mid(4)]),
                },
                AttributionSpan {
                    start_byte: 255,
                    end_byte: 285,
                    kind: MutantSpanKind::Arm(mid(3)),
                },
                AttributionSpan {
                    start_byte: 290,
                    end_byte: 320,
                    kind: MutantSpanKind::Arm(mid(4)),
                },
                AttributionSpan {
                    start_byte: 500,
                    end_byte: 580,
                    kind: MutantSpanKind::NodeWrapper(vec![mid(9)]),
                },
                AttributionSpan {
                    start_byte: 520,
                    end_byte: 550,
                    kind: MutantSpanKind::Arm(mid(9)),
                },
            ],
        );

        let stdout_wrapped = format!(
            "{}\n{}\n{}\n{}\n",
            compiler_error_line(
                "no implementation for `Self::Unsigned ^ Self::Unsigned`",
                Some("E0369"),
                vec![span_json_at_line(
                    "src/lib.rs",
                    175,
                    195,
                    10,
                    10,
                    true,
                    None
                )],
            ),
            compiler_error_line(
                "mismatched types",
                Some("E0308"),
                vec![span_json_at_line(
                    "src/lib.rs",
                    260,
                    280,
                    12,
                    12,
                    true,
                    None
                )],
            ),
            compiler_error_line(
                "mismatched types earlier",
                Some("E0308"),
                vec![span_json_at_line("src/lib.rs", 25, 40, 5, 5, true, None)],
            ),
            compiler_error_line(
                "mismatched types later",
                Some("E0308"),
                vec![span_json_at_line(
                    "src/lib.rs",
                    525,
                    545,
                    30,
                    30,
                    true,
                    None
                )],
            ),
        );
        let attr_wrapped = attribute_compile_errors(
            ws_root,
            &parse_cargo_build_messages(stdout_wrapped.as_bytes())
                .unwrap()
                .error_diagnostics,
            &map_wrapped,
        );
        assert!(!attr_wrapped.unattributable_error);
        assert_eq!(
            attr_wrapped.attributed_ids,
            BTreeSet::from([mid(2), mid(8), mid(9)])
        );

        let mut map_unwrapped = WorkspaceAttributionMap::new();
        map_unwrapped.insert(
            rel("src/lib.rs"),
            vec![
                AttributionSpan {
                    start_byte: 120,
                    end_byte: 220,
                    kind: MutantSpanKind::NodeWrapper(vec![mid(1), mid(2)]),
                },
                AttributionSpan {
                    start_byte: 135,
                    end_byte: 165,
                    kind: MutantSpanKind::Arm(mid(1)),
                },
                AttributionSpan {
                    start_byte: 170,
                    end_byte: 200,
                    kind: MutantSpanKind::Arm(mid(2)),
                },
                AttributionSpan {
                    start_byte: 240,
                    end_byte: 340,
                    kind: MutantSpanKind::NodeWrapper(vec![mid(3), mid(4)]),
                },
                AttributionSpan {
                    start_byte: 255,
                    end_byte: 285,
                    kind: MutantSpanKind::Arm(mid(3)),
                },
                AttributionSpan {
                    start_byte: 290,
                    end_byte: 320,
                    kind: MutantSpanKind::Arm(mid(4)),
                },
                AttributionSpan {
                    start_byte: 500,
                    end_byte: 520,
                    kind: MutantSpanKind::Arm(mid(9)),
                },
                AttributionSpan {
                    start_byte: 525,
                    end_byte: 545,
                    kind: MutantSpanKind::Arm(mid(10)),
                },
            ],
        );

        let stdout_unwrapped = format!(
            "{}\n{}\n{}\n",
            compiler_error_line(
                "no implementation for `Self::Unsigned ^ Self::Unsigned`",
                Some("E0369"),
                vec![span_json_at_line(
                    "src/lib.rs",
                    175,
                    195,
                    10,
                    10,
                    true,
                    None
                )],
            ),
            compiler_error_line(
                "mismatched types",
                Some("E0308"),
                vec![span_json_at_line(
                    "src/lib.rs",
                    260,
                    280,
                    10,
                    10,
                    true,
                    None
                )],
            ),
            compiler_error_line(
                "mismatched types disjoint standalone wide",
                Some("E0308"),
                vec![span_json_at_line(
                    "src/lib.rs",
                    495,
                    550,
                    30,
                    30,
                    true,
                    None
                )],
            ),
        );
        let attr_unwrapped = attribute_compile_errors(
            ws_root,
            &parse_cargo_build_messages(stdout_unwrapped.as_bytes())
                .unwrap()
                .error_diagnostics,
            &map_unwrapped,
        );
        assert!(!attr_unwrapped.unattributable_error);
        assert_eq!(
            attr_unwrapped.attributed_ids,
            BTreeSet::from([mid(2), mid(9), mid(10)])
        );
    }
}
