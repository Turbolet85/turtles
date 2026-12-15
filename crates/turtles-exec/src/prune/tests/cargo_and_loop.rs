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

    // 0-round clean build
    {
        let mut runner = MockCargoBuildRunner::new();
        let mut resplicer = MockTestResplicer::new();
        let ok_stdout = test_artifact_line("/scratch/target/debug/deps/mini-1").into_bytes();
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

    // 1-round Tier-1 prune with OTel PruneMetrics verification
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
        let mut build_call = 0usize;
        let err_stdout = compiler_error_line(
            "cannot subtract",
            Some("E0369"),
            vec![span_json("src/lib.rs", 45, 55, true, None)],
        )
        .into_bytes();
        let ok_stdout = test_artifact_line("/scratch/target/debug/deps/mini-2").into_bytes();

        runner
            .expect_run_build_no_run()
            .times(2)
            .returning(move |_, _| {
                build_call += 1;
                let wait_until = Instant::now() + Duration::from_millis(2);
                while Instant::now() < wait_until {
                    std::hint::spin_loop();
                }
                if build_call == 1 {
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
                        stdout: ok_stdout.clone(),
                        stderr: Vec::new(),
                        timed_out: false,
                        cancelled: false,
                        output_limit_exceeded: None,
                    })
                }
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
            .expect_run_build_no_run()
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
        runner.expect_run_build_no_run().times(1).returning(|_, _| {
            Ok(CargoBuildOutput {
                exit_code: Some(101),
                stdout: Vec::new(),
                stderr: b"error: failed to parse manifest at /home/secret/Cargo.toml".to_vec(),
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
            .expect_run_build_no_run()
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
            .expect_run_build_no_run()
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
