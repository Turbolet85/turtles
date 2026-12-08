//! Process-isolated `rustc --print cfg` host configuration capture.

use std::env;
use std::ffi::OsString;
use std::path::Path;
use std::time::Duration;

use turtles_model::HostCfg;

use crate::process::{IsolatedCommandSpec, run_isolated_command};
use crate::{CancellationToken, ExecError};

const RUSTC_CFG_TIMEOUT_SECS: u64 = 30;
const RUSTC_CFG_MAX_BYTES: usize = 64 * 1024;

/// Queries the active host `rustc --print cfg` predicate set in an isolated child process.
pub fn query_rustc_host_cfg(
    workspace_root: &Path,
    cancel: &CancellationToken,
) -> Result<HostCfg, ExecError> {
    let program = env::var_os("RUSTC").unwrap_or_else(|| OsString::from("rustc"));
    query_rustc_host_cfg_with_program(program, workspace_root, cancel)
}

fn query_rustc_host_cfg_with_program(
    program: OsString,
    workspace_root: &Path,
    cancel: &CancellationToken,
) -> Result<HostCfg, ExecError> {
    if cancel.is_cancelled() {
        return Err(ExecError::Cancelled);
    }
    let spec = IsolatedCommandSpec {
        program,
        args: vec![OsString::from("--print"), OsString::from("cfg")],
        current_dir: workspace_root.to_path_buf(),
        env_set: Vec::new(),
        env_remove: Vec::new(),
        timeout: Duration::from_secs(RUSTC_CFG_TIMEOUT_SECS),
        max_stdout_bytes: RUSTC_CFG_MAX_BYTES,
        max_stderr_bytes: RUSTC_CFG_MAX_BYTES,
    };
    let out = run_isolated_command(&spec, cancel)?;
    if out.cancelled {
        return Err(ExecError::Cancelled);
    }
    if out.timed_out || out.exit_code != Some(0) {
        return Err(ExecError::IpcContract {
            detail: "failed to capture rustc --print cfg for host cfg filtering".to_owned(),
        });
    }
    let stdout = match String::from_utf8(out.stdout) {
        Ok(s) => s,
        Err(_) => {
            return Err(ExecError::IpcContract {
                detail: "rustc --print cfg output was not valid UTF-8".to_owned(),
            });
        }
    };
    let host_cfg = HostCfg::parse_rustc_print_cfg(&stdout);
    if host_cfg.is_empty() {
        return Err(ExecError::IpcContract {
            detail: "rustc --print cfg produced empty host configuration".to_owned(),
        });
    }
    Ok(host_cfg)
}

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
mod tests {
    use std::ffi::OsString;

    use turtles_model::CfgEval;

    use super::{query_rustc_host_cfg, query_rustc_host_cfg_with_program};
    use crate::{CancellationToken, ExecError};

    #[test]
    fn query_rustc_host_cfg_captures_active_host_and_handles_cancel_and_failures() {
        let dir = tempfile::tempdir().unwrap();
        let cancel = CancellationToken::new();

        let host = query_rustc_host_cfg(dir.path(), &cancel).unwrap();
        assert!(!host.is_empty());
        assert_eq!(
            host.eval_key_value("target_os", std::env::consts::OS),
            CfgEval::True
        );
        assert_eq!(
            host.eval_key_value("target_arch", std::env::consts::ARCH),
            CfgEval::True
        );
        if !std::env::consts::FAMILY.is_empty() {
            assert_eq!(
                host.eval_key_value("target_family", std::env::consts::FAMILY),
                CfgEval::True
            );
        }
        assert_eq!(
            host.eval_key_value("target_os", "__nonexistent_os__"),
            CfgEval::False
        );
        #[cfg(unix)]
        {
            assert_eq!(host.eval_flag("unix"), CfgEval::True);
            assert_eq!(host.eval_flag("windows"), CfgEval::False);
        }
        #[cfg(windows)]
        {
            assert_eq!(host.eval_flag("windows"), CfgEval::True);
            assert_eq!(host.eval_flag("unix"), CfgEval::False);
        }
        assert_eq!(host.eval_key_value("feature", "serde"), CfgEval::Unknown);
        assert_eq!(host.eval_flag("debug_assertions"), CfgEval::Unknown);

        // Pre-cancelled token fails closed with ExecError::Cancelled.
        let cancelled = CancellationToken::new();
        cancelled.cancel();
        assert!(matches!(
            query_rustc_host_cfg(dir.path(), &cancelled),
            Err(ExecError::Cancelled)
        ));

        // Missing binary fails closed with ExecError::IpcContract.
        let missing = query_rustc_host_cfg_with_program(
            OsString::from("nonexistent-rustc-binary-for-host-cfg-test"),
            dir.path(),
            &cancel,
        );
        assert!(matches!(missing, Err(ExecError::IpcContract { .. })));
    }
}
