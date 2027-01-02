use std::collections::BTreeSet;
use std::path::Path;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use opentelemetry::metrics::MeterProvider as _;
use opentelemetry_sdk::metrics::data::{AggregatedMetrics, MetricData, ResourceMetrics};
use opentelemetry_sdk::metrics::reader::MetricReader;
use opentelemetry_sdk::metrics::{ManualReader, SdkMeterProvider};
use serde_json::json;
use turtles_model::{
    AttributionSpan, MutantId, MutantSpanKind, PruneResplicer, RespliceResult,
    StrippedConstFnContext, StrippedConstFnKey, TurtlesError, WorkspaceAttributionMap,
};

use super::{
    child_diag_json, compiler_error_line, compiler_error_line_with_children, make_scratch, mid,
    rel, span_json_at_line,
};
use crate::prune::{
    CargoBuildOutput, CargoBuildRequest, CargoBuildRunner, PruneConfig, PruneMetrics,
    attribute_compile_errors, parse_cargo_build_messages, prune_and_build_workspace,
};
use crate::{CancellationToken, ExecError};

#[test]
fn nested_generic_trait_default_e0369_child_depth_cap_and_user_error_fail_closed() {
    let ws_root = Path::new("/tmp/ws");
    let mut map = WorkspaceAttributionMap::new();
    map.insert(
        rel("src/lib.rs"),
        vec![
            AttributionSpan {
                start_byte: 100,
                end_byte: 220,
                kind: MutantSpanKind::NodeWrapper(vec![mid(1), mid(2)]),
            },
            AttributionSpan {
                start_byte: 120,
                end_byte: 150,
                kind: MutantSpanKind::Arm(mid(1)),
            },
            AttributionSpan {
                start_byte: 160,
                end_byte: 190,
                kind: MutantSpanKind::Arm(mid(2)),
            },
        ],
    );

    // 1. Bounded child-depth traversal for E0369: depth 15 attributes surgically, while
    // depth 16 (>= MAX_DIAGNOSTIC_CHILD_DEPTH) fails closed.
    let make_e0369_depth = |wrappers: usize| {
        let mut node = child_diag_json(
            "note",
            "offending associated-type operator",
            vec![span_json_at_line(
                "src/lib.rs",
                165,
                185,
                10,
                10,
                false,
                None,
            )],
            vec![],
        );
        for _ in 0..wrappers {
            node = child_diag_json("note", "nested", vec![], vec![node]);
        }
        compiler_error_line_with_children(
            "no implementation for `Self::Unsigned ^ Self::Unsigned`",
            Some("E0369"),
            vec![span_json_at_line("src/lib.rs", 10, 25, 10, 10, true, None)],
            vec![node],
        )
    };

    let attr_d15 = attribute_compile_errors(
        ws_root,
        &parse_cargo_build_messages(make_e0369_depth(15).as_bytes())
            .unwrap()
            .error_diagnostics,
        &map,
    );
    assert!(!attr_d15.unattributable_error);
    assert_eq!(attr_d15.attributed_ids, BTreeSet::from([mid(2)]));

    let attr_d16 = attribute_compile_errors(
        ws_root,
        &parse_cargo_build_messages(make_e0369_depth(16).as_bytes())
            .unwrap()
            .error_diagnostics,
        &map,
    );
    assert!(attr_d16.unattributable_error);
    assert!(attr_d16.attributed_ids.is_empty());

    // 2. Genuine user-authored E0369 outside any mutant arm (standalone) fails closed with
    // scrubbed ANSI/OSC-free and host-path-free unattributable_detail.
    let user_only = compiler_error_line(
        "\x1b[31m\x1b]0;title\x07no implementation for `Self::Unsigned ^ Self::Unsigned` at /home/secret/src/lib.rs\x1b[0m",
        Some("E0369"),
        vec![span_json_at_line(
            "src/lib.rs",
            300,
            315,
            10,
            10,
            true,
            None,
        )],
    );
    let attr_user = attribute_compile_errors(
        ws_root,
        &parse_cargo_build_messages(user_only.as_bytes())
            .unwrap()
            .error_diagnostics,
        &map,
    );
    assert!(attr_user.unattributable_error);
    assert!(attr_user.attributed_ids.is_empty());
    let detail = attr_user
        .unattributable_detail
        .as_deref()
        .expect("scrubbed unattributable detail");
    assert!(!detail.contains('\x1b'));
    assert!(!detail.contains('\x07'));
    assert!(!detail.contains("/home/secret"));

    // 3. Genuine user-authored E0369 colocated on the same line as an attributable E0308 arm
    // never triggers E0308 deferral and still reports unattributable_error = true.
    let colocated = format!(
        "{}\n{}\n",
        compiler_error_line(
            "no implementation for `Self::Unsigned ^ Self::Unsigned` at /home/secret/src/lib.rs",
            Some("E0369"),
            vec![span_json_at_line(
                "src/lib.rs",
                300,
                315,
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
                125,
                145,
                10,
                10,
                true,
                None
            )],
        ),
    );
    let attr_coloc = attribute_compile_errors(
        ws_root,
        &parse_cargo_build_messages(colocated.as_bytes())
            .unwrap()
            .error_diagnostics,
        &map,
    );
    assert!(attr_coloc.unattributable_error);
    assert_eq!(attr_coloc.attributed_ids, BTreeSet::from([mid(1)]));
    let coloc_detail = attr_coloc
        .unattributable_detail
        .as_deref()
        .expect("scrubbed colocated detail");
    assert!(!coloc_detail.contains("/home/secret"));
}

#[test]
fn e0015_restores_selectively_routes_stage2_disjointly_and_fails_closed_on_baseline_e0015() {
    let scratch = make_scratch();
    let ws_root = scratch.workspace_root();
    let file = rel("src/lib.rs");

    let key_const_used = StrippedConstFnKey {
        file: file.clone(),
        orig_const_start: 4,
        orig_const_end: 9,
    };
    let key_runtime_only = StrippedConstFnKey {
        file: file.clone(),
        orig_const_start: 104,
        orig_const_end: 109,
    };
    let ctx_used = StrippedConstFnContext {
        key: key_const_used.clone(),
        package_name: "demo".to_owned(),
        canonical_path: "const_used".to_owned(),
        fn_name: "const_used".to_owned(),
        is_associated: false,
        sig_start_byte: 0,
        sig_end_byte: 35,
        mutant_ids: vec![mid(1), mid(2)],
    };
    let ctx_runtime = StrippedConstFnContext {
        key: key_runtime_only,
        package_name: "demo".to_owned(),
        canonical_path: "runtime_only".to_owned(),
        fn_name: "runtime_only".to_owned(),
        is_associated: false,
        sig_start_byte: 100,
        sig_end_byte: 138,
        mutant_ids: vec![mid(3), mid(4)],
    };

    let mut map = WorkspaceAttributionMap::new();
    map.insert(
        file.clone(),
        vec![
            AttributionSpan {
                start_byte: 40,
                end_byte: 80,
                kind: MutantSpanKind::NodeWrapper(vec![mid(1), mid(2)]),
            },
            AttributionSpan {
                start_byte: 45,
                end_byte: 60,
                kind: MutantSpanKind::Arm(mid(1)),
            },
            AttributionSpan {
                start_byte: 61,
                end_byte: 75,
                kind: MutantSpanKind::Arm(mid(2)),
            },
            AttributionSpan {
                start_byte: 145,
                end_byte: 190,
                kind: MutantSpanKind::NodeWrapper(vec![mid(3), mid(4)]),
            },
            AttributionSpan {
                start_byte: 150,
                end_byte: 165,
                kind: MutantSpanKind::Arm(mid(3)),
            },
            AttributionSpan {
                start_byte: 166,
                end_byte: 185,
                kind: MutantSpanKind::Arm(mid(4)),
            },
        ],
    );
    map.insert_stripped_const_fns(file.clone(), vec![ctx_used, ctx_runtime.clone()]);

    let e0015_msg = json!({
        "reason": "compiler-message",
        "package_id": "demo 0.1.0",
        "manifest_path": "Cargo.toml",
        "target": {
            "kind": ["lib"],
            "crate_types": ["lib"],
            "name": "demo",
            "src_path": "src/lib.rs",
            "edition": "2024",
            "doc": true,
            "doctest": true,
            "test": true
        },
        "message": {
            "message": "cannot call non-const function `const_used` in constants",
            "code": { "code": "E0015", "explanation": null },
            "level": "error",
            "spans": [span_json_at_line("src/lib.rs", 220, 232, 12, 12, true, None)],
            "children": [{
                "message": "function `const_used` is not const",
                "code": null,
                "level": "note",
                "spans": [span_json_at_line("src/lib.rs", 0, 35, 1, 1, true, None)],
                "children": [],
                "rendered": null
            }],
            "rendered": null
        }
    })
    .to_string();

    // 1. Direct attribution splits E0015 into restored_const_fns + stage2_routed_mutant_ids.
    let parsed_e0015 = parse_cargo_build_messages(e0015_msg.as_bytes()).unwrap();
    let attr = attribute_compile_errors(&ws_root, &parsed_e0015.error_diagnostics, &map);
    assert!(!attr.unattributable_error);
    assert!(attr.attributed_ids.is_empty());
    assert_eq!(
        attr.restored_const_fns,
        BTreeSet::from([key_const_used.clone()])
    );
    assert_eq!(
        attr.stage2_routed_mutant_ids,
        BTreeSet::from([mid(1), mid(2)])
    );

    // 2. Unattributable baseline E0015 fails closed and is never treated as cascade-tolerable.
    let baseline_e0015 = json!({
        "reason": "compiler-message",
        "package_id": "demo 0.1.0",
        "manifest_path": "Cargo.toml",
        "target": {
            "kind": ["lib"],
            "crate_types": ["lib"],
            "name": "demo",
            "src_path": "src/lib.rs",
            "edition": "2024",
            "doc": true,
            "doctest": true,
            "test": true
        },
        "message": {
            "message": "cannot call non-const function `user_non_const` in constants",
            "code": { "code": "E0015", "explanation": null },
            "level": "error",
            "spans": [span_json_at_line("src/lib.rs", 240, 255, 14, 14, true, None)],
            "children": [{
                "message": "function `user_non_const` is not const",
                "code": null,
                "level": "note",
                "spans": [span_json_at_line("src/lib.rs", 300, 330, 20, 20, true, None)],
                "children": [],
                "rendered": null
            }],
            "rendered": null
        }
    })
    .to_string();
    let mixed = format!("{e0015_msg}\n{baseline_e0015}\n");
    let parsed_mixed = parse_cargo_build_messages(mixed.as_bytes()).unwrap();
    let attr_mixed = attribute_compile_errors(&ws_root, &parsed_mixed.error_diagnostics, &map);
    assert!(attr_mixed.unattributable_error);
    assert!(!attr_mixed.unattributable_cascade_only);

    // 3. Multi-round prune_and_build_workspace: Round 0 returns E0015 for const_used + E0369 for mid(3),
    //    Round 1 succeeds with disjoint active/pruned/stage2_routed sets and zero unviable double-count.
    struct ScriptedRunner {
        calls: AtomicUsize,
        round0_stdout: String,
    }
    impl CargoBuildRunner for ScriptedRunner {
        fn run_build_no_run(
            &self,
            _request: &CargoBuildRequest,
            _cancel: &CancellationToken,
        ) -> Result<CargoBuildOutput, ExecError> {
            Ok(CargoBuildOutput {
                exit_code: Some(0),
                stdout: Vec::new(),
                stderr: Vec::new(),
                timed_out: false,
                cancelled: false,
                output_limit_exceeded: None,
            })
        }

        fn run_check_tests(
            &self,
            _request: &CargoBuildRequest,
            _cancel: &CancellationToken,
        ) -> Result<CargoBuildOutput, ExecError> {
            let idx = self.calls.fetch_add(1, Ordering::SeqCst);
            if idx == 0 {
                Ok(CargoBuildOutput {
                    exit_code: Some(101),
                    stdout: self.round0_stdout.as_bytes().to_vec(),
                    stderr: Vec::new(),
                    timed_out: false,
                    cancelled: false,
                    output_limit_exceeded: None,
                })
            } else {
                Ok(CargoBuildOutput {
                    exit_code: Some(0),
                    stdout: Vec::new(),
                    stderr: Vec::new(),
                    timed_out: false,
                    cancelled: false,
                    output_limit_exceeded: None,
                })
            }
        }
    }

    struct RecordingResplicer {
        restored_calls: usize,
        last_restored: BTreeSet<StrippedConstFnKey>,
        last_disabled: BTreeSet<MutantId>,
        all_ids: Vec<MutantId>,
        remaining_map: WorkspaceAttributionMap,
    }
    impl PruneResplicer for RecordingResplicer {
        fn resplice_disabled(
            &mut self,
            _disabled_ids: &BTreeSet<MutantId>,
        ) -> Result<RespliceResult, TurtlesError> {
            panic!("expected resplice_with_restored_const_fns when restored set is non-empty");
        }

        fn resplice_with_restored_const_fns(
            &mut self,
            disabled_ids: &BTreeSet<MutantId>,
            restored_const_fns: &BTreeSet<StrippedConstFnKey>,
        ) -> Result<RespliceResult, TurtlesError> {
            self.restored_calls += 1;
            self.last_disabled = disabled_ids.clone();
            self.last_restored = restored_const_fns.clone();
            let active = self
                .all_ids
                .iter()
                .copied()
                .filter(|id| !disabled_ids.contains(id))
                .collect();
            Ok(RespliceResult {
                updated_files: vec![rel("src/lib.rs")],
                active_mutant_ids: active,
                attribution_map: self.remaining_map.clone(),
            })
        }
    }

    let e0369_mid3 = compiler_error_line(
        "cannot add `i32` to `i32`",
        Some("E0369"),
        vec![span_json_at_line("src/lib.rs", 150, 165, 8, 8, true, None)],
    );
    let runner = ScriptedRunner {
        calls: AtomicUsize::new(0),
        round0_stdout: format!("{e0015_msg}\n{e0369_mid3}\n"),
    };
    let mut remaining_map = WorkspaceAttributionMap::new();
    remaining_map.insert(file.clone(), Vec::new());
    remaining_map.insert_stripped_const_fns(file, vec![ctx_runtime]);

    let mut resplicer = RecordingResplicer {
        restored_calls: 0,
        last_restored: BTreeSet::new(),
        last_disabled: BTreeSet::new(),
        all_ids: vec![mid(1), mid(2), mid(3), mid(4)],
        remaining_map,
    };

    #[derive(Debug, Clone)]
    struct LocalSharedReader(std::sync::Arc<ManualReader>);
    impl MetricReader for LocalSharedReader {
        fn register_pipeline(
            &self,
            pipeline: std::sync::Weak<opentelemetry_sdk::metrics::Pipeline>,
        ) {
            self.0.register_pipeline(pipeline);
        }
        fn collect(&self, rm: &mut ResourceMetrics) -> opentelemetry_sdk::error::OTelSdkResult {
            self.0.collect(rm)
        }
        fn force_flush(&self) -> opentelemetry_sdk::error::OTelSdkResult {
            self.0.force_flush()
        }
        fn shutdown_with_timeout(
            &self,
            timeout: Duration,
        ) -> opentelemetry_sdk::error::OTelSdkResult {
            self.0.shutdown_with_timeout(timeout)
        }
        fn temporality(
            &self,
            kind: opentelemetry_sdk::metrics::InstrumentKind,
        ) -> opentelemetry_sdk::metrics::Temporality {
            self.0.temporality(kind)
        }
    }

    let reader = LocalSharedReader(std::sync::Arc::new(ManualReader::builder().build()));
    let provider = SdkMeterProvider::builder()
        .with_reader(reader.clone())
        .build();
    let meter = provider.meter("turtles-exec-test");
    let metrics = PruneMetrics::new(&meter);

    let outcome = prune_and_build_workspace(
        &scratch,
        &mut resplicer,
        map,
        vec![mid(1), mid(2), mid(3), mid(4)],
        &runner,
        &PruneConfig::default(),
        &CancellationToken::new(),
        Some(&metrics),
    )
    .unwrap();

    assert_eq!(resplicer.restored_calls, 1);
    assert_eq!(
        resplicer.last_restored,
        BTreeSet::from([key_const_used.clone()])
    );
    assert_eq!(
        resplicer.last_disabled,
        BTreeSet::from([mid(1), mid(2), mid(3)])
    );
    assert_eq!(outcome.iterations, 1);
    assert_eq!(outcome.const_fns_stripped, 2);
    assert_eq!(
        outcome.const_fns_restored_e0015,
        BTreeSet::from([key_const_used])
    );
    assert_eq!(
        outcome.stage2_routed_mutant_ids,
        BTreeSet::from([mid(1), mid(2)])
    );
    assert_eq!(outcome.pruned_mutant_ids, BTreeSet::from([mid(3)]));
    assert_eq!(outcome.active_mutant_ids, vec![mid(4)]);

    // Unviable metric counts strictly pruned_mutant_ids (mid(3)), never stage2_routed_mutant_ids.
    let mut rm = ResourceMetrics::default();
    reader.collect(&mut rm).unwrap();
    let unviable_total: u64 = rm
        .scope_metrics()
        .flat_map(|sm| sm.metrics())
        .filter(|m| m.name() == "turtles.verdicts_total")
        .filter_map(|m| match m.data() {
            AggregatedMetrics::U64(MetricData::Sum(sum)) => Some(sum),
            _ => None,
        })
        .flat_map(|sum| sum.data_points())
        .map(|dp| dp.value())
        .sum();
    assert_eq!(unviable_total, 1);
}

#[test]
fn v5_08_cross_crate_reexported_e0015_restores_and_unstripped_fails_closed() {
    use std::collections::{BTreeMap, BTreeSet};

    let scratch = make_scratch();
    let ws_root = scratch.workspace_root();
    let proto_file = rel("crates/demo-proto/src/swarm.rs");
    let key_edge = StrippedConstFnKey {
        file: proto_file.clone(),
        orig_const_start: 4,
        orig_const_end: 9,
    };
    let ctx_edge = StrippedConstFnContext {
        key: key_edge.clone(),
        package_name: "demo-proto".to_owned(),
        canonical_path: "swarm::EdgeId::as_u16".to_owned(),
        fn_name: "as_u16".to_owned(),
        is_associated: true,
        sig_start_byte: 0,
        sig_end_byte: 40,
        mutant_ids: vec![mid(1), mid(2)],
    };

    let mut map = WorkspaceAttributionMap::new();
    map.insert(
        proto_file.clone(),
        vec![
            AttributionSpan {
                start_byte: 41,
                end_byte: 80,
                kind: MutantSpanKind::NodeWrapper(vec![mid(1), mid(2)]),
            },
            AttributionSpan {
                start_byte: 45,
                end_byte: 60,
                kind: MutantSpanKind::Arm(mid(1)),
            },
            AttributionSpan {
                start_byte: 61,
                end_byte: 75,
                kind: MutantSpanKind::Arm(mid(2)),
            },
        ],
    );
    map.insert_stripped_const_fns(proto_file.clone(), vec![ctx_edge]);
    let mut crate_names = BTreeMap::new();
    crate_names.insert(
        "demo-proto".to_owned(),
        BTreeSet::from(["proto_rt".to_owned()]),
    );
    map.insert_package_crate_names(crate_names);

    let reexport_e0015 = json!({
        "reason": "compiler-message",
        "package_id": "app 0.1.0",
        "manifest_path": "crates/app/Cargo.toml",
        "target": {
            "kind": ["lib"],
            "crate_types": ["lib"],
            "name": "app",
            "src_path": "crates/app/src/lib.rs",
            "edition": "2024",
            "doc": true,
            "doctest": true,
            "test": true
        },
        "message": {
            "message": "cannot call non-const method `proto_rt::EdgeId::as_u16` in constants",
            "code": { "code": "E0015", "explanation": null },
            "level": "error",
            "spans": [span_json_at_line("crates/app/src/lib.rs", 10, 28, 3, 3, true, None)],
            "children": [],
            "rendered": null
        }
    })
    .to_string();

    // 1. Round 0 hits cross-crate re-exported E0015 under custom lib name -> restores & routes to Stage 2.
    struct TwoRoundRunner {
        calls: AtomicUsize,
        round0: String,
    }
    impl CargoBuildRunner for TwoRoundRunner {
        fn run_build_no_run(
            &self,
            _request: &CargoBuildRequest,
            _cancel: &CancellationToken,
        ) -> Result<CargoBuildOutput, ExecError> {
            Ok(CargoBuildOutput {
                exit_code: Some(0),
                stdout: Vec::new(),
                stderr: Vec::new(),
                timed_out: false,
                cancelled: false,
                output_limit_exceeded: None,
            })
        }

        fn run_check_tests(
            &self,
            _request: &CargoBuildRequest,
            _cancel: &CancellationToken,
        ) -> Result<CargoBuildOutput, ExecError> {
            let idx = self.calls.fetch_add(1, Ordering::SeqCst);
            if idx == 0 {
                Ok(CargoBuildOutput {
                    exit_code: Some(101),
                    stdout: self.round0.as_bytes().to_vec(),
                    stderr: Vec::new(),
                    timed_out: false,
                    cancelled: false,
                    output_limit_exceeded: None,
                })
            } else {
                Ok(CargoBuildOutput {
                    exit_code: Some(0),
                    stdout: Vec::new(),
                    stderr: Vec::new(),
                    timed_out: false,
                    cancelled: false,
                    output_limit_exceeded: None,
                })
            }
        }
    }

    struct SimpleResplicer {
        restored: BTreeSet<StrippedConstFnKey>,
        disabled: BTreeSet<MutantId>,
        next_map: WorkspaceAttributionMap,
    }
    impl PruneResplicer for SimpleResplicer {
        fn resplice_disabled(
            &mut self,
            _disabled_ids: &BTreeSet<MutantId>,
        ) -> Result<RespliceResult, TurtlesError> {
            panic!("expected resplice_with_restored_const_fns");
        }
        fn resplice_with_restored_const_fns(
            &mut self,
            disabled_ids: &BTreeSet<MutantId>,
            restored_const_fns: &BTreeSet<StrippedConstFnKey>,
        ) -> Result<RespliceResult, TurtlesError> {
            self.disabled = disabled_ids.clone();
            self.restored = restored_const_fns.clone();
            Ok(RespliceResult {
                updated_files: vec![rel("crates/demo-proto/src/swarm.rs")],
                active_mutant_ids: Vec::new(),
                attribution_map: self.next_map.clone(),
            })
        }
    }

    let runner = TwoRoundRunner {
        calls: AtomicUsize::new(0),
        round0: reexport_e0015,
    };
    let mut resplicer = SimpleResplicer {
        restored: BTreeSet::new(),
        disabled: BTreeSet::new(),
        next_map: WorkspaceAttributionMap::new(),
    };
    let outcome = prune_and_build_workspace(
        &scratch,
        &mut resplicer,
        map.clone(),
        vec![mid(1), mid(2)],
        &runner,
        &PruneConfig::default(),
        &CancellationToken::new(),
        None,
    )
    .unwrap();

    assert_eq!(outcome.iterations, 1);
    assert_eq!(outcome.const_fns_restored_e0015, BTreeSet::from([key_edge]));
    assert_eq!(
        outcome.stage2_routed_mutant_ids,
        BTreeSet::from([mid(1), mid(2)])
    );
    assert!(outcome.pruned_mutant_ids.is_empty());

    // 2. Unstripped cross-crate E0015 fails closed immediately with exit 1 and repo-relative attribution.
    let unstripped_e0015 = json!({
        "reason": "compiler-message",
        "package_id": "app 0.1.0",
        "manifest_path": "crates/app/Cargo.toml",
        "target": {
            "kind": ["lib"],
            "crate_types": ["lib"],
            "name": "app",
            "src_path": "crates/app/src/lib.rs",
            "edition": "2024",
            "doc": true,
            "doctest": true,
            "test": true
        },
        "message": {
            "message": "cannot call non-const method `proto_rt::Unstripped::boom` in constants",
            "code": { "code": "E0015", "explanation": null },
            "level": "error",
            "spans": [span_json_at_line(
                &format!("{}/crates/app/src/lib.rs", ws_root.display()),
                10,
                32,
                9,
                9,
                true,
                None
            )],
            "children": [],
            "rendered": null
        }
    })
    .to_string();

    let fail_runner = TwoRoundRunner {
        calls: AtomicUsize::new(0),
        round0: unstripped_e0015,
    };
    let mut noop_resplicer = SimpleResplicer {
        restored: BTreeSet::new(),
        disabled: BTreeSet::new(),
        next_map: WorkspaceAttributionMap::new(),
    };
    let err = prune_and_build_workspace(
        &scratch,
        &mut noop_resplicer,
        map,
        vec![mid(1), mid(2)],
        &fail_runner,
        &PruneConfig::default(),
        &CancellationToken::new(),
        None,
    )
    .unwrap_err();
    assert_eq!(
        err.exit_code(),
        turtles_model::ExitCode::InternalOrUsageError
    );
    assert_eq!(fail_runner.calls.load(Ordering::SeqCst), 1);
    let msg = err.to_string();
    assert!(
        msg.contains("app (crates/app/src/lib.rs:9):"),
        "expected crate and POSIX repo-relative attribution, got: {msg}"
    );
}
