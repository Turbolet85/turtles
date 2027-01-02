//! Cargo `--no-run --message-format=json` invocation and bounded NDJSON message parsing.

use std::collections::BTreeSet;
use std::ffi::OsString;

use cargo_metadata::Message;
use cargo_metadata::diagnostic::{Diagnostic, DiagnosticLevel};
use turtles_model::{
    MAX_BUILD_STDERR_BYTES, MAX_BUILD_STDOUT_BYTES, MAX_CARGO_MESSAGE_LINE_BYTES,
    UnviableBuildError,
};

use super::{CargoBuildOutput, CargoBuildRequest, CompiledTestBinary, ParsedCargoBuildMessages};
use crate::ipc::{DIVERGENCE_OUT_ENV, MUTANT_ID_ENV, REACH_OUT_ENV, STRIPPED_OTEL_ENV_VARS};
use crate::process::{IsolatedCommandSpec, run_isolated_command};
use crate::{CancellationToken, ExecError};

/// Narrow mockable seam executing Stage-1 `cargo check` pruning and `cargo test --no-run` linking.
pub trait CargoBuildRunner: Send + Sync {
    fn run_build_no_run(
        &self,
        request: &CargoBuildRequest,
        cancel: &CancellationToken,
    ) -> Result<CargoBuildOutput, ExecError>;

    fn run_check_tests(
        &self,
        request: &CargoBuildRequest,
        cancel: &CancellationToken,
    ) -> Result<CargoBuildOutput, ExecError> {
        self.run_build_no_run(request, cancel)
    }
}

/// Production [`CargoBuildRunner`] backed by [`run_isolated_command`].
#[derive(Debug, Clone, Copy, Default)]
pub struct ProcessCargoBuildRunner;

pub(crate) fn build_cargo_check_args(request: &CargoBuildRequest) -> Vec<OsString> {
    let mut args = vec![
        OsString::from("check"),
        OsString::from("--manifest-path"),
        request
            .scratch_workspace_root
            .join("Cargo.toml")
            .into_os_string(),
    ];
    push_package_and_target_args(request, &mut args, true);
    push_feature_args(request, &mut args);
    args.push(OsString::from("--message-format=json"));
    if request.locked {
        args.push(OsString::from("--locked"));
    }
    if request.offline {
        args.push(OsString::from("--offline"));
    }
    args
}

pub(super) fn build_cargo_test_args(request: &CargoBuildRequest) -> Vec<OsString> {
    let mut args = vec![
        OsString::from("test"),
        OsString::from("--manifest-path"),
        request
            .scratch_workspace_root
            .join("Cargo.toml")
            .into_os_string(),
    ];
    push_package_and_target_args(request, &mut args, false);
    push_feature_args(request, &mut args);
    args.push(OsString::from("--no-run"));
    args.push(OsString::from("--message-format=json"));
    if request.locked {
        args.push(OsString::from("--locked"));
    }
    if request.offline {
        args.push(OsString::from("--offline"));
    }
    args
}

fn push_package_and_target_args(
    request: &CargoBuildRequest,
    args: &mut Vec<OsString>,
    default_tests_flag: bool,
) {
    if request.packages.is_empty() {
        args.push(OsString::from("--workspace"));
    } else {
        for package in &request.packages {
            args.push(OsString::from("-p"));
            args.push(OsString::from(package));
        }
    }
    if default_tests_flag && !request.test_lib && request.test_targets.is_empty() {
        args.push(OsString::from("--tests"));
        return;
    }
    if request.test_lib {
        args.push(OsString::from("--lib"));
    }
    if !request.test_targets.is_empty() {
        let canonical: BTreeSet<&str> = request.test_targets.iter().map(String::as_str).collect();
        for target in canonical {
            args.push(OsString::from("--test"));
            args.push(OsString::from(target));
        }
    }
}

fn push_feature_args(request: &CargoBuildRequest, args: &mut Vec<OsString>) {
    if request.no_default_features {
        args.push(OsString::from("--no-default-features"));
    }
    if request.all_features {
        args.push(OsString::from("--all-features"));
    }
    if !request.features.is_empty() {
        let canonical: BTreeSet<&str> = request.features.iter().map(String::as_str).collect();
        let joined = canonical.into_iter().collect::<Vec<_>>().join(",");
        args.push(OsString::from("--features"));
        args.push(OsString::from(joined));
    }
}

fn run_cargo_isolated(
    args: Vec<OsString>,
    request: &CargoBuildRequest,
    cancel: &CancellationToken,
) -> Result<CargoBuildOutput, ExecError> {
    let program = if let Some(path) = &request.cargo_path {
        path.as_os_str().to_os_string()
    } else if let Some(env_cargo) = std::env::var_os("CARGO") {
        env_cargo
    } else {
        OsString::from("cargo")
    };

    let env_set = vec![
        (
            OsString::from("CARGO_TARGET_DIR"),
            request.cargo_target_dir.as_os_str().to_os_string(),
        ),
        (OsString::from("CARGO_TERM_COLOR"), OsString::from("never")),
    ];

    let mut env_remove: Vec<OsString> = Vec::with_capacity(3 + STRIPPED_OTEL_ENV_VARS.len());
    env_remove.push(OsString::from(MUTANT_ID_ENV));
    env_remove.push(OsString::from(REACH_OUT_ENV));
    env_remove.push(OsString::from(DIVERGENCE_OUT_ENV));
    for var in STRIPPED_OTEL_ENV_VARS {
        env_remove.push(OsString::from(var));
    }

    let spec = IsolatedCommandSpec {
        program,
        args,
        current_dir: request.scratch_workspace_root.clone(),
        env_set,
        env_remove,
        timeout: request.timeout,
        max_stdout_bytes: MAX_BUILD_STDOUT_BYTES,
        max_stderr_bytes: MAX_BUILD_STDERR_BYTES,
    };

    let out = run_isolated_command(&spec, cancel)?;
    Ok(CargoBuildOutput {
        exit_code: out.exit_code,
        stdout: out.stdout,
        stderr: out.stderr,
        timed_out: out.timed_out,
        cancelled: out.cancelled,
        output_limit_exceeded: out.output_limit_exceeded,
    })
}

impl CargoBuildRunner for ProcessCargoBuildRunner {
    fn run_build_no_run(
        &self,
        request: &CargoBuildRequest,
        cancel: &CancellationToken,
    ) -> Result<CargoBuildOutput, ExecError> {
        run_cargo_isolated(build_cargo_test_args(request), request, cancel)
    }

    fn run_check_tests(
        &self,
        request: &CargoBuildRequest,
        cancel: &CancellationToken,
    ) -> Result<CargoBuildOutput, ExecError> {
        run_cargo_isolated(build_cargo_check_args(request), request, cancel)
    }
}

/// Parses newline-delimited Cargo JSON messages with fail-closed per-line byte caps
/// (`MAX_CARGO_MESSAGE_LINE_BYTES`) and default 128-level JSON recursion depth protection.
pub fn parse_cargo_build_messages(stdout: &[u8]) -> Result<ParsedCargoBuildMessages, ExecError> {
    let mut error_diagnostics = Vec::new();
    let mut error_diagnostic_targets = Vec::new();
    let mut compiled_test_binaries = Vec::new();

    for raw_line in stdout.split(|&b| b == b'\n') {
        let line = raw_line.strip_suffix(b"\r").unwrap_or(raw_line);
        if line.iter().all(|b| b.is_ascii_whitespace()) {
            continue;
        }
        if line.len() > MAX_CARGO_MESSAGE_LINE_BYTES {
            return Err(ExecError::UnviableBuild(UnviableBuildError {
                detail: format!(
                    "cargo JSON message line exceeded {MAX_CARGO_MESSAGE_LINE_BYTES} byte limit"
                ),
            }));
        }

        let message: Message = serde_json::from_slice(line).map_err(|err| {
            ExecError::UnviableBuild(UnviableBuildError {
                detail: format!("failed to parse cargo JSON message: {err}"),
            })
        })?;

        record_parsed_message(
            message,
            &mut error_diagnostics,
            &mut error_diagnostic_targets,
            &mut compiled_test_binaries,
        );
    }

    Ok(ParsedCargoBuildMessages {
        error_diagnostics,
        error_diagnostic_targets,
        compiled_test_binaries,
    })
}

fn record_parsed_message(
    message: Message,
    error_diagnostics: &mut Vec<Diagnostic>,
    error_diagnostic_targets: &mut Vec<Option<String>>,
    compiled_test_binaries: &mut Vec<CompiledTestBinary>,
) {
    match message {
        Message::CompilerMessage(cm) => {
            if cm.message.level == DiagnosticLevel::Error {
                error_diagnostics.push(cm.message);
                error_diagnostic_targets.push(Some(cm.target.name));
            }
        }
        Message::CompilerArtifact(artifact) => {
            if artifact.profile.test
                && let Some(executable) = artifact.executable
            {
                compiled_test_binaries.push(CompiledTestBinary {
                    package_id: artifact.package_id.repr,
                    manifest_path: artifact.manifest_path.into_std_path_buf(),
                    target_name: artifact.target.name,
                    target_kinds: artifact
                        .target
                        .kind
                        .into_iter()
                        .map(|k| k.to_string())
                        .collect(),
                    executable: executable.into_std_path_buf(),
                });
            }
        }
        _ => {}
    }
}
