use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;
use std::sync::{Arc, Mutex};

use turtles_model::{ExitCode, RespliceResult, WorkspaceAttributionMap};

use super::{
    MockCargoBuildRunner, MockTestResplicer, child_diag_json, compiler_error_line,
    compiler_error_line_with_children, make_scratch, mid, nested_and_prologue_map, rel, sample_map,
    span_json, span_json_with_label, test_artifact_line,
};
use crate::prune::{
    CargoBuildOutput, PruneConfig, attribute_compile_errors, parse_cargo_build_messages,
    prune_and_build_workspace,
};
use crate::{CancellationToken, ExecError};

#[test]
fn resilient_attribution_nested_tier2_wide_narrowing_prologues_cascades_and_spans() {
    let map = nested_and_prologue_map();
    let ws_root = Path::new("/tmp/ws");

    // 1. Nested generic trait default method: inner Arm(3) E0369 + outer Tier-3 E0308 +
    // disjoint sibling Arm(5) E0599 -> outer is deferred, inner Arm(3) and disjoint Arm(5)
    // both attribute in parallel in 1 round, preserving outer siblings mid(1), mid(2).
    {
        let stdout = format!(
            "{}\n{}\n{}\n",
            compiler_error_line(
                "cannot subtract `Self` from `Self`",
                Some("E0369"),
                vec![span_json("src/lib.rs", 155, 170, true, None)]
            ),
            compiler_error_line(
                "mismatched types",
                Some("E0308"),
                vec![span_json("src/lib.rs", 235, 245, true, None)]
            ),
            compiler_error_line(
                "no method named `foo` found",
                Some("E0599"),
                vec![span_json("src/lib.rs", 425, 440, true, None)]
            ),
        );
        let parsed = parse_cargo_build_messages(stdout.as_bytes()).unwrap();
        let attr = attribute_compile_errors(ws_root, &parsed.error_diagnostics, &map);
        assert!(!attr.unattributable_error);
        assert!(!attr.unattributable_cascade_only);
        assert_eq!(attr.attributed_ids, BTreeSet::from([mid(3), mid(5)]));
    }

    // 2. Tier 2a across enclosing wrappers (primary inside Inner, child note hits outer Arm(1)).
    {
        let stdout = compiler_error_line_with_children(
            "mismatched types across nested arms",
            Some("E0308"),
            vec![span_json("src/lib.rs", 135, 145, true, None)],
            vec![child_diag_json(
                "note",
                "required by arm",
                vec![span_json("src/lib.rs", 255, 270, false, None)],
                vec![],
            )],
        );
        let parsed = parse_cargo_build_messages(stdout.as_bytes()).unwrap();
        let attr = attribute_compile_errors(ws_root, &parsed.error_diagnostics, &map);
        assert!(!attr.unattributable_error);
        assert_eq!(attr.attributed_ids, BTreeSet::from([mid(1)]));
    }

    // 3. Tier 2b out-of-wrapper primary (trait bound / method header at 5..9) with secondary
    // or child Arm(id) hit succeeds for E0277/E0308/E0599 and fails closed for E0425/E0433.
    {
        let e0277_sec = compiler_error_line(
            "the trait bound `Self: Default` is not satisfied",
            Some("E0277"),
            vec![
                span_json("src/lib.rs", 1, 8, true, None),
                span_json("src/lib.rs", 62, 75, false, None),
            ],
        );
        let parsed = parse_cargo_build_messages(e0277_sec.as_bytes()).unwrap();
        let attr = attribute_compile_errors(ws_root, &parsed.error_diagnostics, &map);
        assert!(!attr.unattributable_error);
        assert_eq!(attr.attributed_ids, BTreeSet::from([mid(12)]));

        let e0277_child = compiler_error_line_with_children(
            "the trait bound `Self: Default` is not satisfied",
            Some("E0277"),
            vec![span_json("src/lib.rs", 1, 8, true, None)],
            vec![child_diag_json(
                "note",
                "required by a bound in `default`",
                vec![span_json("src/lib.rs", 20, 30, false, None)],
                vec![],
            )],
        );
        let parsed_child = parse_cargo_build_messages(e0277_child.as_bytes()).unwrap();
        let attr_child = attribute_compile_errors(ws_root, &parsed_child.error_diagnostics, &map);
        assert!(!attr_child.unattributable_error);
        assert_eq!(attr_child.attributed_ids, BTreeSet::from([mid(10)]));

        // Deep child beyond MAX_DIAGNOSTIC_CHILD_DEPTH (16) is bounded and does not attribute.
        let mut deep_child = child_diag_json(
            "note",
            "leaf",
            vec![span_json("src/lib.rs", 62, 75, false, None)],
            vec![],
        );
        for _ in 0..16 {
            deep_child = child_diag_json("note", "wrap", vec![], vec![deep_child]);
        }
        let over_depth = compiler_error_line_with_children(
            "deep child bound",
            Some("E0277"),
            vec![span_json("src/lib.rs", 1, 8, true, None)],
            vec![deep_child],
        );
        let parsed_deep = parse_cargo_build_messages(over_depth.as_bytes()).unwrap();
        let attr_deep = attribute_compile_errors(ws_root, &parsed_deep.error_diagnostics, &map);
        assert!(attr_deep.unattributable_error);
        assert!(attr_deep.attributed_ids.is_empty());

        // Syntax / name-resolution error outside mutant spans never uses Tier 2b.
        for non_type_code in ["E0425", "E0433"] {
            let name_err = compiler_error_line(
                "cannot find value `missing`",
                Some(non_type_code),
                vec![
                    span_json("src/lib.rs", 1, 8, true, None),
                    span_json("src/lib.rs", 62, 75, false, None),
                ],
            );
            let parsed_name = parse_cargo_build_messages(name_err.as_bytes()).unwrap();
            let attr_name = attribute_compile_errors(ws_root, &parsed_name.error_diagnostics, &map);
            assert!(attr_name.unattributable_error);
            assert!(!attr_name.unattributable_cascade_only);
            assert!(attr_name.attributed_ids.is_empty());
        }
    }

    // 4. Wide primary narrowing via narrower primary, secondary, child, and un-narrowed fallback.
    {
        // Narrowed by single-arm primary span
        let wide_by_primary = compiler_error_line(
            "incompatible match arms",
            Some("E0308"),
            vec![
                span_json("src/lib.rs", 415, 475, true, None),
                span_json("src/lib.rs", 455, 465, true, None),
            ],
        );
        let attr = attribute_compile_errors(
            ws_root,
            &parse_cargo_build_messages(wide_by_primary.as_bytes())
                .unwrap()
                .error_diagnostics,
            &map,
        );
        assert_eq!(attr.attributed_ids, BTreeSet::from([mid(6)]));

        // Narrowed by secondary span
        let wide_by_sec = compiler_error_line(
            "incompatible match arms",
            Some("E0308"),
            vec![
                span_json("src/lib.rs", 415, 475, true, None),
                span_json("src/lib.rs", 425, 440, false, None),
            ],
        );
        let attr_sec = attribute_compile_errors(
            ws_root,
            &parse_cargo_build_messages(wide_by_sec.as_bytes())
                .unwrap()
                .error_diagnostics,
            &map,
        );
        assert_eq!(attr_sec.attributed_ids, BTreeSet::from([mid(5)]));

        // Narrowed by child span
        let wide_by_child = compiler_error_line_with_children(
            "incompatible match arms",
            Some("E0308"),
            vec![span_json("src/lib.rs", 415, 475, true, None)],
            vec![child_diag_json(
                "help",
                "offending arm",
                vec![span_json("src/lib.rs", 452, 468, false, None)],
                vec![],
            )],
        );
        let attr_child = attribute_compile_errors(
            ws_root,
            &parse_cargo_build_messages(wide_by_child.as_bytes())
                .unwrap()
                .error_diagnostics,
            &map,
        );
        assert_eq!(attr_child.attributed_ids, BTreeSet::from([mid(6)]));

        // Un-narrowed wide primary attributes all overlapped arms.
        let wide_plain = compiler_error_line(
            "incompatible match arms",
            Some("E0308"),
            vec![span_json("src/lib.rs", 415, 475, true, None)],
        );
        let attr_plain = attribute_compile_errors(
            ws_root,
            &parse_cargo_build_messages(wide_plain.as_bytes())
                .unwrap()
                .error_diagnostics,
            &map,
        );
        assert_eq!(attr_plain.attributed_ids, BTreeSet::from([mid(5), mid(6)]));
    }

    // 5. Disjoint FnValue prologue wrapper Tier-3 fallback never collapses body NodeWrappers.
    {
        let prologue_t3 = compiler_error_line(
            "cannot move out of borrowed content",
            Some("E0507"),
            vec![span_json("src/lib.rs", 12, 16, true, None)],
        );
        let attr = attribute_compile_errors(
            ws_root,
            &parse_cargo_build_messages(prologue_t3.as_bytes())
                .unwrap()
                .error_diagnostics,
            &map,
        );
        assert!(!attr.unattributable_error);
        assert_eq!(attr.attributed_ids, BTreeSet::from([mid(10), mid(11)]));
    }

    // 6. Cascading unattributable E0308/E0599 convergence vs genuine user E0308 & E0425 abort,
    // plus exec.prune_loop & exec.attribute_compile_errors span field capture.
    let scratch = make_scratch();
    let cancel = CancellationToken::new();

    // 6a. Cascading unattributable E0599 alongside attributable Arm(1) converges in 1 round
    // and populates all required span fields on exec.prune_loop & exec.attribute_compile_errors.
    {
        #[derive(Default)]
        struct SpanCaptureState {
            next_id: u64,
            names: BTreeMap<u64, String>,
            fields: BTreeMap<u64, BTreeMap<String, String>>,
        }

        #[derive(Clone, Default)]
        struct SpanCaptureSubscriber(Arc<Mutex<SpanCaptureState>>);

        struct FieldRecorder<'a>(&'a mut BTreeMap<String, String>);
        impl tracing::field::Visit for FieldRecorder<'_> {
            fn record_u64(&mut self, field: &tracing::field::Field, value: u64) {
                self.0.insert(field.name().to_owned(), value.to_string());
            }
            fn record_i64(&mut self, field: &tracing::field::Field, value: i64) {
                self.0.insert(field.name().to_owned(), value.to_string());
            }
            fn record_bool(&mut self, field: &tracing::field::Field, value: bool) {
                self.0.insert(field.name().to_owned(), value.to_string());
            }
            fn record_str(&mut self, field: &tracing::field::Field, value: &str) {
                self.0.insert(field.name().to_owned(), value.to_owned());
            }
            fn record_debug(&mut self, field: &tracing::field::Field, value: &dyn std::fmt::Debug) {
                self.0.insert(field.name().to_owned(), format!("{value:?}"));
            }
        }

        impl tracing::Subscriber for SpanCaptureSubscriber {
            fn enabled(&self, _metadata: &tracing::Metadata<'_>) -> bool {
                true
            }
            fn new_span(&self, span: &tracing::span::Attributes<'_>) -> tracing::span::Id {
                let mut st = self.0.lock().unwrap();
                st.next_id += 1;
                let id = st.next_id;
                st.names.insert(id, span.metadata().name().to_owned());
                let mut rec = BTreeMap::new();
                span.record(&mut FieldRecorder(&mut rec));
                st.fields.insert(id, rec);
                tracing::span::Id::from_u64(id)
            }
            fn record(&self, span: &tracing::span::Id, values: &tracing::span::Record<'_>) {
                let mut st = self.0.lock().unwrap();
                if let Some(rec) = st.fields.get_mut(&span.into_u64()) {
                    values.record(&mut FieldRecorder(rec));
                }
            }
            fn record_follows_from(&self, _span: &tracing::span::Id, _follows: &tracing::span::Id) {
            }
            fn event(&self, _event: &tracing::Event<'_>) {}
            fn enter(&self, _span: &tracing::span::Id) {}
            fn exit(&self, _span: &tracing::span::Id) {}
        }

        let subscriber = SpanCaptureSubscriber::default();
        let mut runner = MockCargoBuildRunner::new();
        let mut resplicer = MockTestResplicer::new();
        let mut call = 0usize;
        let round0_stdout = format!(
            "{}\n{}\n",
            compiler_error_line(
                "cannot subtract",
                Some("E0369"),
                vec![span_json("src/lib.rs", 45, 55, true, None)]
            ),
            compiler_error_line(
                "no method named `unwrap` found for type `{unknown}`",
                Some("E0599"),
                vec![span_json("src/lib.rs", 250, 260, true, None)]
            ),
        )
        .into_bytes();
        let ok_stdout = test_artifact_line("/scratch/target/debug/deps/mini-ok").into_bytes();

        runner
            .expect_run_check_tests()
            .times(2)
            .returning(move |_, _| {
                call += 1;
                Ok(CargoBuildOutput {
                    exit_code: Some(if call == 1 { 101 } else { 0 }),
                    stdout: if call == 1 {
                        round0_stdout.clone()
                    } else {
                        Vec::new()
                    },
                    stderr: Vec::new(),
                    timed_out: false,
                    cancelled: false,
                    output_limit_exceeded: None,
                })
            });
        runner
            .expect_run_build_no_run()
            .times(1)
            .returning(move |_, _| {
                Ok(CargoBuildOutput {
                    exit_code: Some(0),
                    stdout: ok_stdout.clone(),
                    stderr: Vec::new(),
                    timed_out: false,
                    cancelled: false,
                    output_limit_exceeded: None,
                })
            });
        resplicer
            .expect_resplice_disabled()
            .times(1)
            .returning(|disabled| {
                assert_eq!(disabled, &BTreeSet::from([mid(1)]));
                Ok(RespliceResult {
                    updated_files: vec![rel("src/lib.rs")],
                    active_mutant_ids: vec![mid(2)],
                    attribution_map: sample_map(),
                })
            });

        let outcome = tracing::subscriber::with_default(subscriber.clone(), || {
            for _ in 0..64 {
                tracing::callsite::rebuild_interest_cache();
                let _ = attribute_compile_errors(ws_root, &[], &WorkspaceAttributionMap::new());
                let ready = subscriber
                    .0
                    .lock()
                    .unwrap()
                    .names
                    .values()
                    .any(|n| n == "exec.attribute_compile_errors");
                if ready {
                    break;
                }
                std::thread::yield_now();
            }
            {
                let mut st = subscriber.0.lock().unwrap();
                st.names.clear();
                st.fields.clear();
            }

            prune_and_build_workspace(
                &scratch,
                &mut resplicer,
                sample_map(),
                vec![mid(1), mid(2)],
                &runner,
                &PruneConfig::default(),
                &cancel,
                None,
            )
        })
        .expect("cascading E0599 should clear after pruning Arm(1)");
        assert_eq!(outcome.iterations, 1);
        assert_eq!(outcome.pruned_mutant_ids, BTreeSet::from([mid(1)]));
        assert_eq!(outcome.active_mutant_ids, vec![mid(2)]);

        let st = subscriber.0.lock().unwrap();
        let loop_fields = st
            .names
            .iter()
            .find(|(_, name)| name.as_str() == "exec.prune_loop")
            .map(|(id, _)| &st.fields[id])
            .expect("exec.prune_loop span captured");
        assert_eq!(
            loop_fields.get("prune_rounds").map(String::as_str),
            Some("1")
        );
        assert_eq!(
            loop_fields.get("pruned_count").map(String::as_str),
            Some("1")
        );
        assert_eq!(
            loop_fields.get("unviable_count").map(String::as_str),
            Some("1")
        );
        assert!(loop_fields.contains_key("build_duration_ms"));
        assert_eq!(
            loop_fields.get("unattributable_error").map(String::as_str),
            Some("false")
        );

        let attr_fields = st
            .names
            .iter()
            .find(|(_, name)| name.as_str() == "exec.attribute_compile_errors")
            .map(|(id, _)| &st.fields[id])
            .expect("exec.attribute_compile_errors span captured");
        assert_eq!(
            attr_fields.get("pruned_count").map(String::as_str),
            Some("1")
        );
        assert_eq!(
            attr_fields.get("unattributable_error").map(String::as_str),
            Some("true")
        );
        assert_eq!(
            attr_fields.get("pruned_mutant_ids").map(String::as_str),
            Some("1")
        );
    }

    // 6b. Genuine user E0308 persists on round 1 with attributed_ids.is_empty() -> fail-closed exit 1.
    {
        let mut runner = MockCargoBuildRunner::new();
        let mut resplicer = MockTestResplicer::new();
        let mut call = 0usize;
        let round0 = format!(
            "{}\n{}\n",
            compiler_error_line(
                "cannot subtract",
                Some("E0369"),
                vec![span_json("src/lib.rs", 45, 55, true, None)]
            ),
            compiler_error_line(
                "mismatched types: expected i32, found &str",
                Some("E0308"),
                vec![span_json("src/lib.rs", 250, 260, true, None)]
            ),
        )
        .into_bytes();
        let round1 = compiler_error_line(
            "mismatched types: expected i32, found &str",
            Some("E0308"),
            vec![span_json("src/lib.rs", 250, 260, true, None)],
        )
        .into_bytes();

        runner
            .expect_run_check_tests()
            .times(2)
            .returning(move |_, _| {
                call += 1;
                Ok(CargoBuildOutput {
                    exit_code: Some(101),
                    stdout: if call == 1 {
                        round0.clone()
                    } else {
                        round1.clone()
                    },
                    stderr: Vec::new(),
                    timed_out: false,
                    cancelled: false,
                    output_limit_exceeded: None,
                })
            });
        runner.expect_run_build_no_run().times(0);
        resplicer
            .expect_resplice_disabled()
            .times(1)
            .returning(|_| {
                Ok(RespliceResult {
                    updated_files: vec![rel("src/lib.rs")],
                    active_mutant_ids: vec![mid(2)],
                    attribution_map: sample_map(),
                })
            });

        let err = prune_and_build_workspace(
            &scratch,
            &mut resplicer,
            sample_map(),
            vec![mid(1), mid(2)],
            &runner,
            &PruneConfig::default(),
            &cancel,
            None,
        )
        .unwrap_err();
        assert!(matches!(err, ExecError::UnviableBuild(_)));
        assert_eq!(err.exit_code(), ExitCode::InternalOrUsageError);
    }

    // 6c. Unattributable E0425 alongside attributable Arm(1) aborts immediately on round 0 (0 resplices).
    {
        let mut runner = MockCargoBuildRunner::new();
        let mut resplicer = MockTestResplicer::new();
        let round0 = format!(
            "{}\n{}\n",
            compiler_error_line(
                "cannot subtract",
                Some("E0369"),
                vec![span_json("src/lib.rs", 45, 55, true, None)]
            ),
            compiler_error_line(
                "cannot find value `nope` in this scope",
                Some("E0425"),
                vec![span_json("src/lib.rs", 250, 260, true, None)]
            ),
        )
        .into_bytes();

        runner
            .expect_run_check_tests()
            .times(1)
            .returning(move |_, _| {
                Ok(CargoBuildOutput {
                    exit_code: Some(101),
                    stdout: round0.clone(),
                    stderr: Vec::new(),
                    timed_out: false,
                    cancelled: false,
                    output_limit_exceeded: None,
                })
            });
        runner.expect_run_build_no_run().times(0);
        resplicer.expect_resplice_disabled().times(0);

        let err = prune_and_build_workspace(
            &scratch,
            &mut resplicer,
            sample_map(),
            vec![mid(1), mid(2)],
            &runner,
            &PruneConfig::default(),
            &cancel,
            None,
        )
        .unwrap_err();
        assert!(matches!(err, ExecError::UnviableBuild(_)));
        assert_eq!(err.exit_code(), ExitCode::InternalOrUsageError);
    }
}

#[test]
fn e0382_move_origin_secondary_and_child_labels_attribute_only_enclosing_wrapper() {
    let map = nested_and_prologue_map();
    let ws_root = Path::new("/tmp/ws");

    // (a) Secondary "value moved here" inside NodeWrapper([mid(5), mid(6)]) (400..480)
    // outside Arms (420..445, 450..470), while primary is outside all wrappers (500..510).
    let sec_e0382 = compiler_error_line(
        "use of moved value: `*state`",
        Some("E0382"),
        vec![
            span_json_with_label(
                "src/lib.rs",
                500,
                510,
                true,
                Some("value used here after move"),
                None,
            ),
            span_json_with_label(
                "src/lib.rs",
                405,
                415,
                false,
                Some("value moved here"),
                None,
            ),
            span_json_with_label(
                "src/lib.rs",
                12,
                16,
                false,
                Some(
                    "move occurs because `state` has type `&mut f64`, which does not implement the `Copy` trait",
                ),
                None,
            ),
        ],
    );
    let parsed_sec = parse_cargo_build_messages(sec_e0382.as_bytes()).unwrap();
    let attr_sec = attribute_compile_errors(ws_root, &parsed_sec.error_diagnostics, &map);
    assert!(!attr_sec.unattributable_error);
    assert_eq!(attr_sec.attributed_ids, BTreeSet::from([mid(5), mid(6)]));

    // (b) Child note "moved due to this method call" inside inner NodeWrapper([mid(3), mid(4)]) (130..230)
    // attributes ONLY inner wrapper, keeping outer wrapper siblings mid(1), mid(2) untouched.
    let child_e0382 = compiler_error_line_with_children(
        "borrow of moved value: `state`",
        Some("E0382"),
        vec![span_json_with_label(
            "src/lib.rs",
            520,
            530,
            true,
            Some("value borrowed here after move"),
            None,
        )],
        vec![child_diag_json(
            "note",
            "method consumes receiver",
            vec![span_json_with_label(
                "src/lib.rs",
                135,
                145,
                true,
                Some("`state` moved due to this method call"),
                None,
            )],
            vec![],
        )],
    );
    let parsed_child = parse_cargo_build_messages(child_e0382.as_bytes()).unwrap();
    let attr_child = attribute_compile_errors(ws_root, &parsed_child.error_diagnostics, &map);
    assert!(!attr_child.unattributable_error);
    assert_eq!(attr_child.attributed_ids, BTreeSet::from([mid(3), mid(4)]));

    // Secondary "value moved into closure here" inside NodeWrapper([mid(5), mid(6)]) also attributes cleanly.
    let moved_into_e0382 = compiler_error_line(
        "use of moved value: `state`",
        Some("E0382"),
        vec![
            span_json_with_label(
                "src/lib.rs",
                520,
                530,
                true,
                Some("value used here after move"),
                None,
            ),
            span_json_with_label(
                "src/lib.rs",
                405,
                415,
                false,
                Some("value moved into closure here"),
                None,
            ),
        ],
    );
    let parsed_into = parse_cargo_build_messages(moved_into_e0382.as_bytes()).unwrap();
    let attr_into = attribute_compile_errors(ws_root, &parsed_into.error_diagnostics, &map);
    assert!(!attr_into.unattributable_error);
    assert_eq!(attr_into.attributed_ids, BTreeSet::from([mid(5), mid(6)]));
}

#[test]
fn e0382_move_origin_rejects_declaration_span_and_genuine_user_e0382_fails_closed() {
    let map = nested_and_prologue_map();
    let ws_root = Path::new("/tmp/ws");

    // (c) Declaration-only "move occurs because ..." inside NodeWrapper([mid(5), mid(6)])
    // while primary and actual "value moved here" are outside all wrappers -> MUST fail closed.
    let decl_only = compiler_error_line(
        "use of moved value: `s`",
        Some("E0382"),
        vec![
            span_json_with_label(
                "src/lib.rs",
                520,
                530,
                true,
                Some("value used here after move"),
                None,
            ),
            span_json_with_label(
                "src/lib.rs",
                500,
                510,
                false,
                Some("value moved here"),
                None,
            ),
            span_json_with_label(
                "src/lib.rs",
                405,
                415,
                false,
                Some(
                    "move occurs because `s` has type `String`, which does not implement the `Copy` trait",
                ),
                None,
            ),
        ],
    );
    let parsed_decl = parse_cargo_build_messages(decl_only.as_bytes()).unwrap();
    let attr_decl = attribute_compile_errors(ws_root, &parsed_decl.error_diagnostics, &map);
    assert!(attr_decl.unattributable_error);
    assert!(attr_decl.attributed_ids.is_empty());

    // (d) Genuine user-authored E0382 with primary and move-origin outside all wrappers fails closed.
    let user_e0382 = compiler_error_line(
        "use of moved value: `s`",
        Some("E0382"),
        vec![
            span_json_with_label(
                "src/lib.rs",
                550,
                560,
                true,
                Some("value used here after move"),
                None,
            ),
            span_json_with_label(
                "src/lib.rs",
                500,
                510,
                false,
                Some("value moved here"),
                None,
            ),
        ],
    );
    let parsed_user = parse_cargo_build_messages(user_e0382.as_bytes()).unwrap();
    let attr_user = attribute_compile_errors(ws_root, &parsed_user.error_diagnostics, &map);
    assert!(attr_user.unattributable_error);
    assert!(!attr_user.unattributable_cascade_only);
    assert!(attr_user.attributed_ids.is_empty());
}

#[test]
fn e0382_move_origin_two_round_genuine_user_move_inside_wrapped_min_fails_closed() {
    use turtles_model::{AttributionSpan, MutantSpanKind};

    let scratch = make_scratch();
    let cancel = CancellationToken::new();

    // Round 0 map: wrapped `s.min(t)` at 10..100 (mid(1)) + unrelated sibling at 200..260 (mid(2)).
    // User genuinely moves non-Copy `s: String` in `s.min(t)` and then reuses `s` at 120..125.
    let mut round0_map = WorkspaceAttributionMap::new();
    round0_map.insert(
        rel("src/lib.rs"),
        vec![
            AttributionSpan {
                start_byte: 10,
                end_byte: 100,
                kind: MutantSpanKind::NodeWrapper(vec![mid(1)]),
            },
            AttributionSpan {
                start_byte: 45,
                end_byte: 70,
                kind: MutantSpanKind::Arm(mid(1)),
            },
            AttributionSpan {
                start_byte: 200,
                end_byte: 260,
                kind: MutantSpanKind::NodeWrapper(vec![mid(2)]),
            },
            AttributionSpan {
                start_byte: 215,
                end_byte: 245,
                kind: MutantSpanKind::Arm(mid(2)),
            },
        ],
    );

    // Round 1 map after pruning mid(1): `s.min(t)` is restored to original user code (no wrapper at 10..100).
    let mut round1_map = WorkspaceAttributionMap::new();
    round1_map.insert(
        rel("src/lib.rs"),
        vec![
            AttributionSpan {
                start_byte: 200,
                end_byte: 260,
                kind: MutantSpanKind::NodeWrapper(vec![mid(2)]),
            },
            AttributionSpan {
                start_byte: 215,
                end_byte: 245,
                kind: MutantSpanKind::Arm(mid(2)),
            },
        ],
    );

    // Round 0: E0382 move-origin inside `s.min(t)` wrapper prunes mid(1).
    let round0_stdout = compiler_error_line(
        "use of moved value: `s`",
        Some("E0382"),
        vec![
            span_json_with_label(
                "src/lib.rs",
                120,
                125,
                true,
                Some("value used here after move"),
                None,
            ),
            span_json_with_label("src/lib.rs", 25, 30, false, Some("value moved here"), None),
        ],
    )
    .into_bytes();
    // Round 1: Same genuine user E0382 persists on restored `s.min(t)` outside all remaining wrappers.
    let round1_stdout = compiler_error_line(
        "use of moved value: `s`",
        Some("E0382"),
        vec![
            span_json_with_label(
                "src/lib.rs",
                120,
                125,
                true,
                Some("value used here after move"),
                None,
            ),
            span_json_with_label("src/lib.rs", 25, 30, false, Some("value moved here"), None),
        ],
    )
    .into_bytes();

    let mut runner = MockCargoBuildRunner::new();
    let mut resplicer = MockTestResplicer::new();
    let mut call = 0usize;
    runner
        .expect_run_check_tests()
        .times(2)
        .returning(move |_, _| {
            call += 1;
            Ok(CargoBuildOutput {
                exit_code: Some(101),
                stdout: if call == 1 {
                    round0_stdout.clone()
                } else {
                    round1_stdout.clone()
                },
                stderr: Vec::new(),
                timed_out: false,
                cancelled: false,
                output_limit_exceeded: None,
            })
        });
    runner.expect_run_build_no_run().times(0);
    resplicer
        .expect_resplice_disabled()
        .times(1)
        .returning(move |disabled| {
            assert_eq!(disabled, &BTreeSet::from([mid(1)]));
            Ok(RespliceResult {
                updated_files: vec![rel("src/lib.rs")],
                active_mutant_ids: vec![mid(2)],
                attribution_map: round1_map.clone(),
            })
        });

    let err = prune_and_build_workspace(
        &scratch,
        &mut resplicer,
        round0_map,
        vec![mid(1), mid(2)],
        &runner,
        &PruneConfig::default(),
        &cancel,
        None,
    )
    .unwrap_err();
    assert!(matches!(err, ExecError::UnviableBuild(_)));
    assert_eq!(err.exit_code(), ExitCode::InternalOrUsageError);
}

#[test]
fn e0382_move_origin_e0507_both_arms_non_copy_wrapping_add_prunes_unviable_keeping_siblings() {
    use turtles_model::{AttributionSpan, MutantSpanKind};

    let scratch = make_scratch();
    let cancel = CancellationToken::new();

    // Custom non-Copy type with by-value `fn wrapping_add(self, rhs)` wrapped under MethodSwapBorrow:
    // Wrapper 1 (10..120, mid(1)): mutant arm at 50..80 + default arm at 85..115.
    // Sibling Wrapper 2 (200..280, mid(2)): viable sibling that must survive.
    let mut round0_map = WorkspaceAttributionMap::new();
    round0_map.insert(
        rel("src/lib.rs"),
        vec![
            AttributionSpan {
                start_byte: 10,
                end_byte: 120,
                kind: MutantSpanKind::NodeWrapper(vec![mid(1)]),
            },
            AttributionSpan {
                start_byte: 50,
                end_byte: 80,
                kind: MutantSpanKind::Arm(mid(1)),
            },
            AttributionSpan {
                start_byte: 200,
                end_byte: 280,
                kind: MutantSpanKind::NodeWrapper(vec![mid(2)]),
            },
            AttributionSpan {
                start_byte: 220,
                end_byte: 250,
                kind: MutantSpanKind::Arm(mid(2)),
            },
        ],
    );
    let mut round1_map = WorkspaceAttributionMap::new();
    round1_map.insert(
        rel("src/lib.rs"),
        vec![
            AttributionSpan {
                start_byte: 200,
                end_byte: 280,
                kind: MutantSpanKind::NodeWrapper(vec![mid(2)]),
            },
            AttributionSpan {
                start_byte: 220,
                end_byte: 250,
                kind: MutantSpanKind::Arm(mid(2)),
            },
        ],
    );

    // E0507 hits both mutant arm (55..75) and default arm (90..110 inside wrapper 10..120).
    let round0_stdout = format!(
        "{}\n{}\n",
        compiler_error_line(
            "cannot move out of `*__turtles_recv` which is behind a shared reference",
            Some("E0507"),
            vec![span_json("src/lib.rs", 55, 75, true, None)]
        ),
        compiler_error_line(
            "cannot move out of `*__turtles_recv` which is behind a shared reference",
            Some("E0507"),
            vec![span_json("src/lib.rs", 90, 110, true, None)]
        ),
    )
    .into_bytes();
    let ok_stdout = test_artifact_line("/scratch/target/debug/deps/mini-ok").into_bytes();

    // Direct attribution check: only mid(1) is attributed, zero unattributable errors.
    let parsed = parse_cargo_build_messages(&round0_stdout).unwrap();
    let attr =
        attribute_compile_errors(Path::new("/tmp/ws"), &parsed.error_diagnostics, &round0_map);
    assert!(!attr.unattributable_error);
    assert_eq!(attr.attributed_ids, BTreeSet::from([mid(1)]));

    // Full prune loop: round 0 prunes mid(1) as Unviable; round 1 compiles cleanly keeping mid(2).
    let mut runner = MockCargoBuildRunner::new();
    let mut resplicer = MockTestResplicer::new();
    let mut call = 0usize;
    runner
        .expect_run_check_tests()
        .times(2)
        .returning(move |_, _| {
            call += 1;
            Ok(CargoBuildOutput {
                exit_code: Some(if call == 1 { 101 } else { 0 }),
                stdout: if call == 1 {
                    round0_stdout.clone()
                } else {
                    Vec::new()
                },
                stderr: Vec::new(),
                timed_out: false,
                cancelled: false,
                output_limit_exceeded: None,
            })
        });
    runner
        .expect_run_build_no_run()
        .times(1)
        .returning(move |_, _| {
            Ok(CargoBuildOutput {
                exit_code: Some(0),
                stdout: ok_stdout.clone(),
                stderr: Vec::new(),
                timed_out: false,
                cancelled: false,
                output_limit_exceeded: None,
            })
        });
    resplicer
        .expect_resplice_disabled()
        .times(1)
        .returning(move |disabled| {
            assert_eq!(disabled, &BTreeSet::from([mid(1)]));
            Ok(RespliceResult {
                updated_files: vec![rel("src/lib.rs")],
                active_mutant_ids: vec![mid(2)],
                attribution_map: round1_map.clone(),
            })
        });

    let outcome = prune_and_build_workspace(
        &scratch,
        &mut resplicer,
        round0_map,
        vec![mid(1), mid(2)],
        &runner,
        &PruneConfig::default(),
        &cancel,
        None,
    )
    .expect("E0507 on custom non-Copy by-value wrapping_add must prune cleanly");
    assert_eq!(outcome.iterations, 1);
    assert_eq!(outcome.pruned_mutant_ids, BTreeSet::from([mid(1)]));
    assert_eq!(outcome.active_mutant_ids, vec![mid(2)]);
}
