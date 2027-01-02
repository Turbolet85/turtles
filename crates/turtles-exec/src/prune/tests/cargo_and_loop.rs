use std::path::Path;
use std::time::{Duration, Instant};

use opentelemetry::metrics::MeterProvider as _;
use opentelemetry_sdk::metrics::data::{AggregatedMetrics, MetricData, ResourceMetrics};
use opentelemetry_sdk::metrics::reader::MetricReader;
use opentelemetry_sdk::metrics::{ManualReader, SdkMeterProvider};
use serde_json::json;
use turtles_model::{ExitCode, MAX_CARGO_MESSAGE_LINE_BYTES, RespliceResult};

use super::{
    MockCargoBuildRunner, MockTestResplicer, compiler_error_line, make_scratch, mid, rel,
    sample_map, span_json, test_artifact_line,
};
use crate::prune::build_cargo_check_args;
use crate::prune::cargo_build::build_cargo_test_args;
use crate::prune::{
    CargoBuildOutput, CargoBuildRequest, PruneConfig, PruneMetrics, attribute_compile_errors,
    parse_cargo_build_messages, prune_and_build_workspace,
};
use crate::{CancellationToken, ExecError};

#[test]
fn parses_artifacts_and_rejects_oversized_or_malformed_json_lines() {
    let stdout = format!(
        "\n{}\n{}\n",
        test_artifact_line("/scratch/target/debug/deps/mini-abc"),
        compiler_error_line("aborting due to 1 previous error", None, vec![])
    );
    let parsed = parse_cargo_build_messages(stdout.as_bytes()).unwrap();
    assert_eq!(parsed.compiled_test_binaries.len(), 1);
    assert_eq!(parsed.compiled_test_binaries[0].target_name, "mini");
    assert_eq!(
        parsed.compiled_test_binaries[0].manifest_path,
        Path::new("/ws/Cargo.toml")
    );
    assert_eq!(parsed.error_diagnostics.len(), 1);

    let oversized = vec![b' '; MAX_CARGO_MESSAGE_LINE_BYTES + 1];
    // Non-whitespace oversized line must fail closed.
    let mut big = oversized;
    big[0] = b'{';
    assert!(matches!(
        parse_cargo_build_messages(&big),
        Err(ExecError::UnviableBuild(_))
    ));

    assert!(matches!(
        parse_cargo_build_messages(b"{not-valid-json}\n"),
        Err(ExecError::UnviableBuild(_))
    ));
}

#[test]
fn three_tier_attribution_handles_arms_secondary_match_wrappers_windows_paths_and_macros() {
    let map = sample_map();
    let ws_root = Path::new("/tmp/ws");

    // Tier 1 (Primary Arm Hit) + trailing summary error filtered out + Windows backslash path
    let t1_stdout = format!(
        "{}\n{}\n",
        compiler_error_line(
            "cannot subtract",
            Some("E0369"),
            vec![span_json("src\\lib.rs", 45, 55, true, None)]
        ),
        compiler_error_line("aborting due to 1 previous error", None, vec![])
    );
    let t1_parsed = parse_cargo_build_messages(t1_stdout.as_bytes()).unwrap();
    let t1 = attribute_compile_errors(ws_root, &t1_parsed.error_diagnostics, &map);
    assert!(!t1.unattributable_error);
    assert_eq!(t1.non_summary_error_count, 1);
    assert_eq!(t1.attributed_ids, [mid(1)].into_iter().collect());

    // Tier 2 (Primary inside NodeWrapper outside Arm, Secondary hits Arm(2))
    let t2_stdout = compiler_error_line(
        "`match` arms have incompatible types",
        Some("E0308"),
        vec![
            span_json("src/lib.rs", 85, 95, true, None),
            span_json("src/lib.rs", 65, 75, false, None),
        ],
    );
    let t2_parsed = parse_cargo_build_messages(t2_stdout.as_bytes()).unwrap();
    let t2 = attribute_compile_errors(ws_root, &t2_parsed.error_diagnostics, &map);
    assert!(!t2.unattributable_error);
    assert_eq!(t2.attributed_ids, [mid(2)].into_iter().collect());

    // Tier 3 (Primary inside NodeWrapper, no arm spans -> collapses all wrapper IDs)
    let t3_stdout = compiler_error_line(
        "cannot move out of borrowed content",
        Some("E0507"),
        vec![span_json("src/lib.rs", 20, 30, true, None)],
    );
    let t3_parsed = parse_cargo_build_messages(t3_stdout.as_bytes()).unwrap();
    let t3 = attribute_compile_errors(ws_root, &t3_parsed.error_diagnostics, &map);
    assert!(!t3.unattributable_error);
    assert_eq!(t3.attributed_ids, [mid(1), mid(2)].into_iter().collect());

    // Macro expansion call-site attribution with absolute workspace path
    let macro_span = span_json(
        "<macro>",
        0,
        5,
        true,
        Some(json!({
            "span": span_json("/tmp/ws/src/lib.rs", 42, 48, true, None),
            "macro_decl_name": "my_macro!",
            "def_site_span": null
        })),
    );
    let macro_stdout = compiler_error_line("type error in macro", Some("E0308"), vec![macro_span]);
    let macro_parsed = parse_cargo_build_messages(macro_stdout.as_bytes()).unwrap();
    let macro_attr = attribute_compile_errors(ws_root, &macro_parsed.error_diagnostics, &map);
    assert!(!macro_attr.unattributable_error);
    assert_eq!(macro_attr.attributed_ids, [mid(1)].into_iter().collect());

    // Unattributable error outside any mutant span
    let unattr_stdout = compiler_error_line(
        "cannot find value `nope` at /home/secret/file.rs",
        Some("E0425"),
        vec![span_json("src/lib.rs", 200, 204, true, None)],
    );
    let unattr_parsed = parse_cargo_build_messages(unattr_stdout.as_bytes()).unwrap();
    let unattr = attribute_compile_errors(ws_root, &unattr_parsed.error_diagnostics, &map);
    assert!(unattr.unattributable_error);
    assert!(
        unattr
            .unattributable_detail
            .as_deref()
            .is_some_and(|d| d.contains("<external-path>") && !d.contains("/home/secret"))
    );
}

#[test]
fn prune_loop_converges_records_metrics_and_handles_all_fail_closed_paths() {
    let scratch = make_scratch();
    let cancel = CancellationToken::new();

    // Invalid cap bounds: 0 and 129
    for bad_cap in [0, 129] {
        let mut runner = MockCargoBuildRunner::new();
        let mut resplicer = MockTestResplicer::new();
        runner.expect_run_build_no_run().times(0);
        resplicer.expect_resplice_disabled().times(0);
        let cfg = PruneConfig {
            max_prune_iterations: bad_cap,
            ..PruneConfig::default()
        };
        let err = prune_and_build_workspace(
            &scratch,
            &mut resplicer,
            sample_map(),
            vec![mid(1), mid(2)],
            &runner,
            &cfg,
            &cancel,
            None,
        )
        .unwrap_err();
        assert_eq!(err.exit_code(), ExitCode::InternalOrUsageError);
    }

    // 0-round clean build: 1 check + 1 link
    {
        let mut runner = MockCargoBuildRunner::new();
        let mut resplicer = MockTestResplicer::new();
        let ok_stdout = test_artifact_line("/scratch/target/debug/deps/mini-1").into_bytes();
        runner.expect_run_check_tests().times(1).returning(|_, _| {
            Ok(CargoBuildOutput {
                exit_code: Some(0),
                stdout: Vec::new(),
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
        resplicer.expect_resplice_disabled().times(0);
        let outcome = prune_and_build_workspace(
            &scratch,
            &mut resplicer,
            sample_map(),
            vec![mid(1), mid(2)],
            &runner,
            &PruneConfig::default(),
            &cancel,
            None,
        )
        .unwrap();
        assert_eq!(outcome.iterations, 0);
        assert!(outcome.build_duration_ms < 60_000);
        assert!(outcome.pruned_mutant_ids.is_empty());
        assert_eq!(outcome.compiled_test_binaries.len(), 1);
    }

    // 1-round Tier-1 prune with OTel PruneMetrics verification (2 checks + 1 link)
    {
        use opentelemetry_sdk::error::OTelSdkResult;
        use opentelemetry_sdk::metrics::{InstrumentKind, Pipeline, Temporality};
        use std::sync::{Arc, Weak};

        #[derive(Debug, Clone)]
        struct SharedReader(Arc<ManualReader>);
        impl MetricReader for SharedReader {
            fn register_pipeline(&self, pipeline: Weak<Pipeline>) {
                self.0.register_pipeline(pipeline);
            }
            fn collect(&self, rm: &mut ResourceMetrics) -> OTelSdkResult {
                self.0.collect(rm)
            }
            fn force_flush(&self) -> OTelSdkResult {
                self.0.force_flush()
            }
            fn shutdown_with_timeout(&self, timeout: Duration) -> OTelSdkResult {
                self.0.shutdown_with_timeout(timeout)
            }
            fn temporality(&self, kind: InstrumentKind) -> Temporality {
                self.0.temporality(kind)
            }
        }

        let reader = SharedReader(Arc::new(ManualReader::builder().build()));
        let provider = SdkMeterProvider::builder()
            .with_reader(reader.clone())
            .build();
        let meter = provider.meter("turtles-exec-test");
        let metrics = PruneMetrics::new(&meter);

        let mut runner = MockCargoBuildRunner::new();
        let mut resplicer = MockTestResplicer::new();
        let mut check_call = 0usize;
        let err_stdout = compiler_error_line(
            "cannot subtract",
            Some("E0369"),
            vec![span_json("src/lib.rs", 45, 55, true, None)],
        )
        .into_bytes();
        let ok_stdout = test_artifact_line("/scratch/target/debug/deps/mini-2").into_bytes();

        runner
            .expect_run_check_tests()
            .times(2)
            .returning(move |_, _| {
                check_call += 1;
                let wait_until = Instant::now() + Duration::from_millis(2);
                while Instant::now() < wait_until {
                    std::hint::spin_loop();
                }
                if check_call == 1 {
                    Ok(CargoBuildOutput {
                        exit_code: Some(101),
                        stdout: err_stdout.clone(),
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
                assert_eq!(disabled, &[mid(1)].into_iter().collect());
                Ok(RespliceResult {
                    updated_files: vec![rel("src/lib.rs")],
                    active_mutant_ids: vec![mid(2)],
                    attribution_map: sample_map(),
                })
            });

        let outcome = prune_and_build_workspace(
            &scratch,
            &mut resplicer,
            sample_map(),
            vec![mid(1), mid(2)],
            &runner,
            &PruneConfig::default(),
            &cancel,
            Some(&metrics),
        )
        .unwrap();
        assert_eq!(outcome.iterations, 1);
        assert!(
            outcome.build_duration_ms >= 2,
            "expected accumulated build_duration_ms across 2 rounds, got {}",
            outcome.build_duration_ms
        );
        assert_eq!(outcome.pruned_mutant_ids, [mid(1)].into_iter().collect());
        assert_eq!(outcome.active_mutant_ids, vec![mid(2)]);

        let mut rm = ResourceMetrics::default();
        reader.collect(&mut rm).unwrap();
        let mut unviable_sum = 0u64;
        for sm in rm.scope_metrics() {
            for m in sm.metrics() {
                if m.name() == "turtles.verdicts_total"
                    && let AggregatedMetrics::U64(MetricData::Sum(sum)) = m.data()
                {
                    for dp in sum.data_points() {
                        if dp.attributes().any(|kv| {
                            kv.key.as_str() == "status" && kv.value.as_str() == "unviable"
                        }) {
                            unviable_sum += dp.value();
                        }
                    }
                }
            }
        }
        assert_eq!(unviable_sum, 1);
    }

    // Exact cap overflow boundary (max_prune_iterations = 1, fails again after round 1)
    {
        let mut runner = MockCargoBuildRunner::new();
        let mut resplicer = MockTestResplicer::new();
        let mut call = 0usize;
        let err1 = compiler_error_line(
            "err1",
            Some("E0369"),
            vec![span_json("src/lib.rs", 45, 55, true, None)],
        )
        .into_bytes();
        let err2 = compiler_error_line(
            "err2",
            Some("E0369"),
            vec![span_json("src/lib.rs", 65, 75, true, None)],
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
                        err1.clone()
                    } else {
                        err2.clone()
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
        let cfg = PruneConfig {
            max_prune_iterations: 1,
            build_timeout: Duration::from_secs(30),
            cargo_path: None,
            offline: true,
            packages: Vec::new(),
            ..PruneConfig::default()
        };
        let err = prune_and_build_workspace(
            &scratch,
            &mut resplicer,
            sample_map(),
            vec![mid(1), mid(2)],
            &runner,
            &cfg,
            &cancel,
            None,
        )
        .unwrap_err();
        assert!(matches!(err, ExecError::UnviableBuild(_)));
        assert_eq!(err.exit_code(), ExitCode::InternalOrUsageError);
    }

    // Non-zero exit with zero non-summary diagnostics (manifest/linker failure) -> unattributable abort
    {
        let mut runner = MockCargoBuildRunner::new();
        let mut resplicer = MockTestResplicer::new();
        runner.expect_run_check_tests().times(1).returning(|_, _| {
            Ok(CargoBuildOutput {
                exit_code: Some(101),
                stdout: Vec::new(),
                stderr: b"error: failed to parse manifest at /home/secret/Cargo.toml".to_vec(),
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
            vec![mid(1)],
            &runner,
            &PruneConfig::default(),
            &cancel,
            None,
        )
        .unwrap_err();
        assert!(matches!(err, ExecError::UnviableBuild(_)));
        assert_eq!(err.exit_code(), ExitCode::InternalOrUsageError);
        assert!(!err.to_string().contains("/home/secret"));
    }

    // Zero-progress failure (same already-pruned mutant reported again)
    {
        let mut runner = MockCargoBuildRunner::new();
        let mut resplicer = MockTestResplicer::new();
        let err1 = compiler_error_line(
            "same error",
            Some("E0369"),
            vec![span_json("src/lib.rs", 45, 55, true, None)],
        )
        .into_bytes();
        runner
            .expect_run_check_tests()
            .times(2)
            .returning(move |_, _| {
                Ok(CargoBuildOutput {
                    exit_code: Some(101),
                    stdout: err1.clone(),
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
    }

    // Timeout, output-cap overflow, and cancellation paths
    for (timed_out, cancelled_flag, cap) in [
        (true, false, None),
        (false, false, Some("stdout")),
        (false, true, None),
    ] {
        let mut runner = MockCargoBuildRunner::new();
        let mut resplicer = MockTestResplicer::new();
        runner
            .expect_run_check_tests()
            .times(1)
            .returning(move |_, _| {
                Ok(CargoBuildOutput {
                    exit_code: None,
                    stdout: Vec::new(),
                    stderr: Vec::new(),
                    timed_out,
                    cancelled: cancelled_flag,
                    output_limit_exceeded: cap,
                })
            });
        runner.expect_run_build_no_run().times(0);
        resplicer.expect_resplice_disabled().times(0);
        let err = prune_and_build_workspace(
            &scratch,
            &mut resplicer,
            sample_map(),
            vec![mid(1)],
            &runner,
            &PruneConfig::default(),
            &cancel,
            None,
        )
        .unwrap_err();
        if cancelled_flag {
            assert!(matches!(err, ExecError::Cancelled));
        } else {
            assert!(matches!(err, ExecError::UnviableBuild(_)));
        }
    }

    // Pre-cancelled token short-circuits before running build
    {
        let pre_cancel = CancellationToken::new();
        pre_cancel.cancel();
        let mut runner = MockCargoBuildRunner::new();
        let mut resplicer = MockTestResplicer::new();
        runner.expect_run_build_no_run().times(0);
        resplicer.expect_resplice_disabled().times(0);
        let err = prune_and_build_workspace(
            &scratch,
            &mut resplicer,
            sample_map(),
            vec![mid(1)],
            &runner,
            &PruneConfig::default(),
            &pre_cancel,
            None,
        )
        .unwrap_err();
        assert!(matches!(err, ExecError::Cancelled));
    }
}

#[test]
fn build_cargo_test_args_uses_workspace_by_default_and_repeatable_p_when_scoped() {
    let base = CargoBuildRequest {
        scratch_workspace_root: Path::new("/scratch/workspace").to_path_buf(),
        cargo_target_dir: Path::new("/scratch/target").to_path_buf(),
        cargo_path: None,
        offline: true,
        locked: false,
        timeout: Duration::from_secs(30),
        packages: Vec::new(),
        test_targets: Vec::new(),
        test_lib: false,
        features: Vec::new(),
        all_features: false,
        no_default_features: false,
    };
    let unscoped: Vec<String> = build_cargo_test_args(&base)
        .into_iter()
        .map(|a| a.to_string_lossy().into_owned())
        .collect();
    assert!(unscoped.contains(&"--workspace".to_owned()));
    assert!(!unscoped.contains(&"-p".to_owned()));
    assert!(!unscoped.contains(&"--features".to_owned()));
    assert!(!unscoped.contains(&"--all-features".to_owned()));
    assert!(!unscoped.contains(&"--no-default-features".to_owned()));
    assert!(!unscoped.contains(&"--locked".to_owned()));
    assert!(unscoped.contains(&"--offline".to_owned()));

    let scoped_req = CargoBuildRequest {
        offline: false,
        locked: true,
        packages: vec!["alpha@0.2.0".to_owned(), "beta@1.3.0".to_owned()],
        features: vec!["zeta".to_owned(), "alpha".to_owned(), "alpha".to_owned()],
        all_features: true,
        no_default_features: true,
        ..base
    };
    let scoped: Vec<String> = build_cargo_test_args(&scoped_req)
        .into_iter()
        .map(|a| a.to_string_lossy().into_owned())
        .collect();
    assert!(!scoped.contains(&"--workspace".to_owned()));
    assert!(!scoped.contains(&"--offline".to_owned()));
    assert!(scoped.contains(&"--locked".to_owned()));
    assert!(scoped.windows(2).any(|w| w == ["-p", "alpha@0.2.0"]));
    assert!(scoped.windows(2).any(|w| w == ["-p", "beta@1.3.0"]));
    assert!(scoped.contains(&"--no-default-features".to_owned()));
    assert!(scoped.contains(&"--all-features".to_owned()));
    assert!(scoped.windows(2).any(|w| w == ["--features", "alpha,zeta"]));
    assert!(!scoped.contains(&"--test".to_owned()));
}

#[test]
fn build_cargo_test_args_forwards_sorted_unique_test_targets() {
    let base = CargoBuildRequest {
        scratch_workspace_root: Path::new("/scratch/workspace").to_path_buf(),
        cargo_target_dir: Path::new("/scratch/target").to_path_buf(),
        cargo_path: None,
        offline: true,
        locked: false,
        timeout: Duration::from_secs(30),
        packages: Vec::new(),
        test_targets: vec![
            "zeta_it".to_owned(),
            "alpha_it".to_owned(),
            "zeta_it".to_owned(),
        ],
        test_lib: false,
        features: Vec::new(),
        all_features: false,
        no_default_features: false,
    };
    let ws_args: Vec<String> = build_cargo_test_args(&base)
        .into_iter()
        .map(|a| a.to_string_lossy().into_owned())
        .collect();
    assert!(ws_args.contains(&"--workspace".to_owned()));
    let pairs: Vec<(&str, &str)> = ws_args
        .windows(2)
        .filter(|w| w[0] == "--test")
        .map(|w| (w[0].as_str(), w[1].as_str()))
        .collect();
    assert_eq!(pairs, vec![("--test", "alpha_it"), ("--test", "zeta_it")]);

    let scoped_req = CargoBuildRequest {
        packages: vec!["consumer@0.1.0".to_owned()],
        features: vec!["extra".to_owned()],
        locked: true,
        ..base
    };
    let scoped_args: Vec<String> = build_cargo_test_args(&scoped_req)
        .into_iter()
        .map(|a| a.to_string_lossy().into_owned())
        .collect();
    assert!(!scoped_args.contains(&"--workspace".to_owned()));
    assert!(
        scoped_args
            .windows(2)
            .any(|w| w == ["-p", "consumer@0.1.0"])
    );
    assert!(scoped_args.windows(2).any(|w| w == ["--test", "alpha_it"]));
    assert!(scoped_args.windows(2).any(|w| w == ["--test", "zeta_it"]));
    assert!(scoped_args.windows(2).any(|w| w == ["--features", "extra"]));
    assert!(scoped_args.contains(&"--locked".to_owned()));
    assert!(scoped_args.contains(&"--offline".to_owned()));
}

#[test]
fn v5_lib_target_selection_builds_lib_and_combined_lib_test_args() {
    let lib_only = CargoBuildRequest {
        scratch_workspace_root: Path::new("/scratch/workspace").to_path_buf(),
        cargo_target_dir: Path::new("/scratch/target").to_path_buf(),
        cargo_path: None,
        offline: true,
        locked: false,
        timeout: Duration::from_secs(30),
        packages: Vec::new(),
        test_targets: Vec::new(),
        test_lib: true,
        features: Vec::new(),
        all_features: false,
        no_default_features: false,
    };
    let lib_args: Vec<String> = build_cargo_test_args(&lib_only)
        .into_iter()
        .map(|a| a.to_string_lossy().into_owned())
        .collect();
    assert!(lib_args.contains(&"--lib".to_owned()));
    assert!(!lib_args.contains(&"--test".to_owned()));

    let combined = CargoBuildRequest {
        test_targets: vec!["beta_it".to_owned(), "alpha_it".to_owned()],
        packages: vec!["pkg@0.1.0".to_owned()],
        ..lib_only
    };
    let combined_args: Vec<String> = build_cargo_test_args(&combined)
        .into_iter()
        .map(|a| a.to_string_lossy().into_owned())
        .collect();
    let lib_pos = combined_args.iter().position(|a| a == "--lib").unwrap();
    let first_test_pos = combined_args.iter().position(|a| a == "--test").unwrap();
    assert!(lib_pos < first_test_pos);
    let pairs: Vec<(&str, &str)> = combined_args
        .windows(2)
        .filter(|w| w[0] == "--test")
        .map(|w| (w[0].as_str(), w[1].as_str()))
        .collect();
    assert_eq!(pairs, vec![("--test", "alpha_it"), ("--test", "beta_it")]);
}

#[test]
fn v5_09_bounded_unattributable_fn_isolation_converges_and_fails_closed_on_cap_or_baseline() {
    use std::collections::BTreeSet;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use turtles_model::{
        AttributionSpan, MutantId, MutantSpanKind, MutatedFnScope, PruneResplicer, TurtlesError,
        WorkspaceAttributionMap,
    };

    let scratch = make_scratch();
    let ws_root = scratch.workspace_root();
    let file = rel("src/lib.rs");

    let make_scope_map = |include_inner: bool, include_promoted: bool, include_sibling: bool| {
        let mut map = WorkspaceAttributionMap::new();
        map.insert(
            file.clone(),
            vec![AttributionSpan {
                start_byte: 400,
                end_byte: 480,
                kind: MutantSpanKind::NodeWrapper(vec![mid(4)]),
            }],
        );
        let mut scopes = Vec::new();
        if include_promoted {
            scopes.push(MutatedFnScope {
                sig_start_byte: 0,
                body_start_byte: 30,
                body_end_byte: 250,
                active_mutant_ids: vec![mid(1), mid(2)],
            });
        }
        if include_inner {
            scopes.push(MutatedFnScope {
                sig_start_byte: 80,
                body_start_byte: 110,
                body_end_byte: 190,
                active_mutant_ids: vec![mid(3)],
            });
        }
        if include_sibling {
            scopes.push(MutatedFnScope {
                sig_start_byte: 380,
                body_start_byte: 395,
                body_end_byte: 490,
                active_mutant_ids: vec![mid(4)],
            });
        }
        map.insert_mutated_fn_scopes(file.clone(), scopes);
        map
    };

    let e0515_inner = json!({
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
            "message": "cannot return reference to temporary value",
            "code": { "code": "E0515", "explanation": null },
            "level": "error",
            "spans": [span_json("src/lib.rs", 120, 140, true, None)],
            "children": [],
            "rendered": null
        }
    })
    .to_string();

    struct SeqRunner {
        idx: AtomicUsize,
        outputs: Vec<(i32, String)>,
    }
    impl crate::prune::CargoBuildRunner for SeqRunner {
        fn run_build_no_run(
            &self,
            _request: &CargoBuildRequest,
            _cancel: &CancellationToken,
        ) -> Result<CargoBuildOutput, ExecError> {
            let i = self.idx.fetch_add(1, Ordering::SeqCst);
            let (code, stdout) = &self.outputs[i];
            Ok(CargoBuildOutput {
                exit_code: Some(*code),
                stdout: stdout.as_bytes().to_vec(),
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
            let i = self.idx.load(Ordering::SeqCst);
            let (code, stdout) = &self.outputs[i];
            if *code != 0 {
                self.idx.fetch_add(1, Ordering::SeqCst);
            }
            Ok(CargoBuildOutput {
                exit_code: Some(*code),
                stdout: if *code == 0 {
                    Vec::new()
                } else {
                    stdout.as_bytes().to_vec()
                },
                stderr: Vec::new(),
                timed_out: false,
                cancelled: false,
                output_limit_exceeded: None,
            })
        }
    }

    struct MapResplicer {
        seen_disabled: Vec<BTreeSet<MutantId>>,
        next_maps: Vec<WorkspaceAttributionMap>,
        all_ids: Vec<MutantId>,
    }
    impl PruneResplicer for MapResplicer {
        fn resplice_disabled(
            &mut self,
            disabled_ids: &BTreeSet<MutantId>,
        ) -> Result<RespliceResult, TurtlesError> {
            let round = self.seen_disabled.len();
            self.seen_disabled.push(disabled_ids.clone());
            let active = self
                .all_ids
                .iter()
                .copied()
                .filter(|id| !disabled_ids.contains(id))
                .collect();
            Ok(RespliceResult {
                updated_files: vec![rel("src/lib.rs")],
                active_mutant_ids: active,
                attribution_map: self.next_maps[round].clone(),
            })
        }
    }

    // 1. Innermost scope isolation: E0515 inside nested helper prunes ONLY mid(3),
    //    preserving outer (mid(1), mid(2)) and healthy sibling (mid(4)).
    let runner = SeqRunner {
        idx: AtomicUsize::new(0),
        outputs: vec![
            (101, e0515_inner.clone()),
            (0, test_artifact_line("/scratch/target/debug/deps/demo-ok")),
        ],
    };
    let mut resplicer = MapResplicer {
        seen_disabled: Vec::new(),
        next_maps: vec![make_scope_map(false, true, true)],
        all_ids: vec![mid(1), mid(2), mid(3), mid(4)],
    };
    let outcome = prune_and_build_workspace(
        &scratch,
        &mut resplicer,
        make_scope_map(true, true, true),
        vec![mid(1), mid(2), mid(3), mid(4)],
        &runner,
        &PruneConfig::default(),
        &CancellationToken::new(),
        None,
    )
    .unwrap();
    assert_eq!(outcome.iterations, 1);
    assert_eq!(outcome.pruned_mutant_ids, BTreeSet::from([mid(3)]));
    assert_eq!(outcome.active_mutant_ids, vec![mid(1), mid(2), mid(4)]);

    // 2. Cap overflow fails closed with exit 1.
    let cap_runner = SeqRunner {
        idx: AtomicUsize::new(0),
        outputs: vec![(101, e0515_inner.clone()), (101, e0515_inner.clone())],
    };
    let mut cap_resplicer = MapResplicer {
        seen_disabled: Vec::new(),
        next_maps: vec![make_scope_map(false, true, true)],
        all_ids: vec![mid(1), mid(2), mid(3), mid(4)],
    };
    let cap_err = prune_and_build_workspace(
        &scratch,
        &mut cap_resplicer,
        make_scope_map(true, true, true),
        vec![mid(1), mid(2), mid(3), mid(4)],
        &cap_runner,
        &PruneConfig {
            max_prune_iterations: 1,
            ..PruneConfig::default()
        },
        &CancellationToken::new(),
        None,
    )
    .unwrap_err();
    assert_eq!(cap_err.exit_code(), ExitCode::InternalOrUsageError);
    assert!(cap_err.to_string().contains("max_prune_iterations"));

    // 3. Genuine baseline error inside a mutated function still fails closed after its scope is emptied.
    let baseline_runner = SeqRunner {
        idx: AtomicUsize::new(0),
        outputs: vec![
            (101, e0515_inner.clone()),
            (101, e0515_inner.clone()),
            (101, e0515_inner),
        ],
    };
    let mut baseline_resplicer = MapResplicer {
        seen_disabled: Vec::new(),
        next_maps: vec![
            make_scope_map(false, true, true),
            make_scope_map(false, false, true),
        ],
        all_ids: vec![mid(1), mid(2), mid(3), mid(4)],
    };
    let baseline_err = prune_and_build_workspace(
        &scratch,
        &mut baseline_resplicer,
        make_scope_map(true, true, true),
        vec![mid(1), mid(2), mid(3), mid(4)],
        &baseline_runner,
        &PruneConfig::default(),
        &CancellationToken::new(),
        None,
    )
    .unwrap_err();
    assert_eq!(baseline_err.exit_code(), ExitCode::InternalOrUsageError);
    assert!(baseline_err.to_string().contains("demo (src/lib.rs:"));

    // 4. Missing include_str! asset aborts immediately on iteration 0 with zero resplices.
    let missing_asset = json!({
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
            "message": format!("couldn't read `{}/assets/missing.txt`: No such file or directory", ws_root.display()),
            "code": null,
            "level": "error",
            "spans": [span_json("src/lib.rs", 120, 140, true, None)],
            "children": [],
            "rendered": null
        }
    })
    .to_string();
    let asset_runner = SeqRunner {
        idx: AtomicUsize::new(0),
        outputs: vec![(101, missing_asset)],
    };
    let mut asset_resplicer = MapResplicer {
        seen_disabled: Vec::new(),
        next_maps: Vec::new(),
        all_ids: vec![mid(1), mid(2), mid(3), mid(4)],
    };
    let asset_err = prune_and_build_workspace(
        &scratch,
        &mut asset_resplicer,
        make_scope_map(true, true, true),
        vec![mid(1), mid(2), mid(3), mid(4)],
        &asset_runner,
        &PruneConfig::default(),
        &CancellationToken::new(),
        None,
    )
    .unwrap_err();
    assert_eq!(asset_err.exit_code(), ExitCode::InternalOrUsageError);
    assert_eq!(asset_runner.idx.load(Ordering::SeqCst), 1);
    assert!(asset_resplicer.seen_disabled.is_empty());
    assert!(asset_err.to_string().contains("demo (src/lib.rs:"));
}

#[test]
fn v5_10_unattributable_detail_places_posix_crate_and_file_ahead_of_cap() {
    use crate::prune::attribute_compile_errors_with_targets;
    use turtles_model::{DEFAULT_MAX_DIAGNOSTIC_BYTES, WorkspaceAttributionMap};

    let ws_root = Path::new("/tmp/ws_root");
    let map = WorkspaceAttributionMap::new();
    let long_tail = "x".repeat(320);
    let msg_json = json!({
        "reason": "compiler-message",
        "package_id": "worker-pkg 0.1.0",
        "manifest_path": "crates/worker-pkg/Cargo.toml",
        "target": {
            "kind": ["lib"],
            "crate_types": ["lib"],
            "name": "worker_pkg",
            "src_path": "crates/worker-pkg/src/mod_a.rs",
            "edition": "2024",
            "doc": true,
            "doctest": true,
            "test": true
        },
        "message": {
            "message": format!(
                "\x1b[31mcouldn't read `/home/secret/key.txt` token={}{}{}{} {long_tail}\nstack backtrace:\n   0: secret_frame\x1b[0m",
                "ghp_", "1234567890abcdef", "1234567890abcdef", "123456"
            ),
            "code": null,
            "level": "error",
            "spans": [span_json(
                "/tmp/ws_root/crates\\worker-pkg\\src\\mod_a.rs",
                10,
                20,
                true,
                None
            )],
            "children": [],
            "rendered": null
        }
    })
    .to_string();

    let parsed = parse_cargo_build_messages(msg_json.as_bytes()).unwrap();
    assert_eq!(
        parsed.error_diagnostic_targets,
        vec![Some("worker_pkg".to_owned())]
    );
    let outcome = attribute_compile_errors_with_targets(
        ws_root,
        &parsed.error_diagnostics,
        &parsed.error_diagnostic_targets,
        &map,
    );
    assert!(outcome.unattributable_error);
    let detail = outcome
        .unattributable_detail
        .expect("unattributable detail");
    assert!(
        detail.len() <= DEFAULT_MAX_DIAGNOSTIC_BYTES,
        "detail exceeded cap: len={}",
        detail.len()
    );
    assert!(
        detail.starts_with("worker_pkg (crates/worker-pkg/src/mod_a.rs:1): "),
        "expected POSIX repo-relative crate+file prefix ahead of cap, got: {detail}"
    );
    assert!(detail.contains("<external-path>"));
    assert!(!detail.contains("/home/secret"));
    assert!(!detail.contains("ghp_123456"));
    assert!(!detail.contains("secret_frame"));
    assert!(!detail.contains('\x1b'));
    assert!(!detail.contains('\n'));
    assert!(!detail.contains('\\'));

    // Escaping `..` span path scrubs strictly to `<external-path>`.
    let escaping_json = json!({
        "reason": "compiler-message",
        "package_id": "worker-pkg 0.1.0",
        "manifest_path": "crates/worker-pkg/Cargo.toml",
        "target": {
            "kind": ["lib"],
            "crate_types": ["lib"],
            "name": "worker_pkg",
            "src_path": "crates/worker-pkg/src/lib.rs",
            "edition": "2024",
            "doc": true,
            "doctest": true,
            "test": true
        },
        "message": {
            "message": "external failure",
            "code": null,
            "level": "error",
            "spans": [span_json("../../outside/secret.rs", 0, 5, true, None)],
            "children": [],
            "rendered": null
        }
    })
    .to_string();
    let esc_parsed = parse_cargo_build_messages(escaping_json.as_bytes()).unwrap();
    let esc_outcome = attribute_compile_errors_with_targets(
        ws_root,
        &esc_parsed.error_diagnostics,
        &esc_parsed.error_diagnostic_targets,
        &map,
    );
    let esc_detail = esc_outcome.unattributable_detail.expect("esc detail");
    assert_eq!(esc_detail, "worker_pkg (<external-path>): external failure");
    assert!(!esc_detail.contains("outside/secret.rs"));
}

#[test]
fn v5_06_build_cargo_check_args_and_link_phase_attribution_and_fail_closed() {
    let base = CargoBuildRequest {
        scratch_workspace_root: Path::new("/scratch/workspace").to_path_buf(),
        cargo_target_dir: Path::new("/scratch/target").to_path_buf(),
        cargo_path: None,
        offline: true,
        locked: false,
        timeout: Duration::from_secs(30),
        packages: Vec::new(),
        test_targets: Vec::new(),
        test_lib: false,
        features: Vec::new(),
        all_features: false,
        no_default_features: false,
    };
    let default_args: Vec<String> = build_cargo_check_args(&base)
        .into_iter()
        .map(|a| a.to_string_lossy().into_owned())
        .collect();
    assert_eq!(default_args[0], "check");
    assert!(default_args.contains(&"--workspace".to_owned()));
    assert!(default_args.contains(&"--tests".to_owned()));
    assert!(!default_args.contains(&"--no-run".to_owned()));
    assert!(default_args.contains(&"--message-format=json".to_owned()));

    let scoped_lib_req = CargoBuildRequest {
        offline: false,
        locked: true,
        packages: vec!["alpha@0.1.0".to_owned()],
        test_lib: true,
        test_targets: vec!["z_it".to_owned(), "a_it".to_owned(), "a_it".to_owned()],
        features: vec!["feat_b".to_owned(), "feat_a".to_owned()],
        all_features: true,
        no_default_features: true,
        ..base
    };
    let scoped_args: Vec<String> = build_cargo_check_args(&scoped_lib_req)
        .into_iter()
        .map(|a| a.to_string_lossy().into_owned())
        .collect();
    assert!(!scoped_args.contains(&"--tests".to_owned()));
    assert!(!scoped_args.contains(&"--workspace".to_owned()));
    assert!(scoped_args.contains(&"--lib".to_owned()));
    assert!(scoped_args.contains(&"--locked".to_owned()));
    assert!(!scoped_args.contains(&"--offline".to_owned()));
    assert!(scoped_args.contains(&"--all-features".to_owned()));
    assert!(scoped_args.contains(&"--no-default-features".to_owned()));
    assert!(scoped_args.windows(2).any(|w| w == ["-p", "alpha@0.1.0"]));
    assert!(
        scoped_args
            .windows(2)
            .any(|w| w == ["--features", "feat_a,feat_b"])
    );
    let pairs: Vec<(&str, &str)> = scoped_args
        .windows(2)
        .filter(|w| w[0] == "--test")
        .map(|w| (w[0].as_str(), w[1].as_str()))
        .collect();
    assert_eq!(pairs, vec![("--test", "a_it"), ("--test", "z_it")]);

    // Post-convergence link error that IS attributable prunes and converges on retry.
    let scratch = make_scratch();
    let cancel = CancellationToken::new();
    let err_stdout = compiler_error_line(
        "monomorphization E0369",
        Some("E0369"),
        vec![span_json("src/lib.rs", 45, 55, true, None)],
    )
    .into_bytes();
    let ok_stdout = test_artifact_line("/scratch/target/debug/deps/mini-link").into_bytes();
    {
        let mut runner = MockCargoBuildRunner::new();
        let mut resplicer = MockTestResplicer::new();
        let mut link_calls = 0usize;
        let err_bytes = err_stdout.clone();
        let ok_bytes = ok_stdout.clone();
        runner.expect_run_check_tests().times(2).returning(|_, _| {
            Ok(CargoBuildOutput {
                exit_code: Some(0),
                stdout: Vec::new(),
                stderr: Vec::new(),
                timed_out: false,
                cancelled: false,
                output_limit_exceeded: None,
            })
        });
        runner
            .expect_run_build_no_run()
            .times(2)
            .returning(move |_, _| {
                link_calls += 1;
                Ok(CargoBuildOutput {
                    exit_code: Some(if link_calls == 1 { 101 } else { 0 }),
                    stdout: if link_calls == 1 {
                        err_bytes.clone()
                    } else {
                        ok_bytes.clone()
                    },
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
                assert_eq!(disabled, &[mid(1)].into_iter().collect());
                Ok(RespliceResult {
                    updated_files: vec![rel("src/lib.rs")],
                    active_mutant_ids: vec![mid(2)],
                    attribution_map: sample_map(),
                })
            });
        let outcome = prune_and_build_workspace(
            &scratch,
            &mut resplicer,
            sample_map(),
            vec![mid(1), mid(2)],
            &runner,
            &PruneConfig::default(),
            &cancel,
            None,
        )
        .unwrap();
        assert_eq!(outcome.iterations, 1);
        assert_eq!(outcome.pruned_mutant_ids, [mid(1)].into_iter().collect());
        assert_eq!(outcome.compiled_test_binaries.len(), 1);
    }

    // Post-convergence unattributable linker failure aborts fail-closed with exit 1.
    {
        let mut runner = MockCargoBuildRunner::new();
        let mut resplicer = MockTestResplicer::new();
        runner.expect_run_check_tests().times(1).returning(|_, _| {
            Ok(CargoBuildOutput {
                exit_code: Some(0),
                stdout: Vec::new(),
                stderr: Vec::new(),
                timed_out: false,
                cancelled: false,
                output_limit_exceeded: None,
            })
        });
        runner.expect_run_build_no_run().times(1).returning(|_, _| {
            Ok(CargoBuildOutput {
                exit_code: Some(101),
                stdout: Vec::new(),
                stderr: b"error: linking with `cc` failed: exit status: 1".to_vec(),
                timed_out: false,
                cancelled: false,
                output_limit_exceeded: None,
            })
        });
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

    // Direct link mode (`check_before_link: false`) skips `cargo check` while still pruning and converging cleanly.
    {
        let mut runner = MockCargoBuildRunner::new();
        let mut resplicer = MockTestResplicer::new();
        let mut calls = 0usize;
        runner.expect_run_check_tests().times(0);
        runner
            .expect_run_build_no_run()
            .times(2)
            .returning(move |_, _| {
                calls += 1;
                Ok(CargoBuildOutput {
                    exit_code: Some(if calls == 1 { 101 } else { 0 }),
                    stdout: if calls == 1 {
                        err_stdout.clone()
                    } else {
                        ok_stdout.clone()
                    },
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
                assert_eq!(disabled, &[mid(1)].into_iter().collect());
                Ok(RespliceResult {
                    updated_files: vec![rel("src/lib.rs")],
                    active_mutant_ids: vec![mid(2)],
                    attribution_map: sample_map(),
                })
            });
        let cfg = PruneConfig {
            check_before_link: false,
            ..PruneConfig::default()
        };
        let outcome = prune_and_build_workspace(
            &scratch,
            &mut resplicer,
            sample_map(),
            vec![mid(1), mid(2)],
            &runner,
            &cfg,
            &cancel,
            None,
        )
        .unwrap();
        assert_eq!(outcome.iterations, 1);
        assert_eq!(outcome.pruned_mutant_ids, [mid(1)].into_iter().collect());
        assert_eq!(outcome.compiled_test_binaries.len(), 1);
    }
}
