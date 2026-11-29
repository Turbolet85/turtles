#![forbid(unsafe_code)]

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use turtles_model::{
    BaselineFailureError, ExitCode, FlakyBaselineError, MutantId, TimeoutError, TurtlesError,
    UnviableBuildError, Verdict,
};

#[derive(Debug, thiserror::Error)]
pub enum ExecError {
    #[error("execution cancelled")]
    Cancelled,
    #[error(transparent)]
    BaselineFailed(#[from] BaselineFailureError),
    #[error(transparent)]
    FlakyBaseline(#[from] FlakyBaselineError),
    #[error(transparent)]
    UnviableBuild(#[from] UnviableBuildError),
    #[error(transparent)]
    Timeout(#[from] TimeoutError),
    #[error("execution operation '{operation}' is not implemented in this build")]
    NotYetImplemented { operation: &'static str },
    #[error(transparent)]
    Model(#[from] TurtlesError),
}

impl ExecError {
    pub const fn exit_code(&self) -> ExitCode {
        match self {
            Self::Cancelled | Self::NotYetImplemented { .. } => ExitCode::InternalOrUsageError,
            Self::BaselineFailed(_) | Self::FlakyBaseline(_) => ExitCode::BaselineFailure,
            Self::UnviableBuild(_) => ExitCode::UnviableBuild,
            Self::Timeout(_) => ExitCode::Timeout,
            Self::Model(err) => err.exit_code(),
        }
    }
}

#[derive(Debug, Clone, Default)]
pub struct CancellationToken {
    cancelled: Arc<AtomicBool>,
}

impl CancellationToken {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn cancel(&self) {
        self.cancelled.store(true, Ordering::Release);
    }

    pub fn is_cancelled(&self) -> bool {
        self.cancelled.load(Ordering::Acquire)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ExecutionRequest {
    pub mutant_id: MutantId,
    pub timeout_ms: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ExecutionOutcome {
    pub mutant_id: MutantId,
    pub verdict: Verdict,
    pub duration_ms: u64,
}

pub trait ExecutionBackend {
    fn name(&self) -> &'static str;

    fn execute_mutant(
        &self,
        request: &ExecutionRequest,
        cancel: &CancellationToken,
    ) -> Result<ExecutionOutcome, ExecError>;
}

#[cfg(test)]
mod tests {
    use super::{
        CancellationToken, ExecError, ExecutionBackend, ExecutionOutcome, ExecutionRequest,
    };
    use turtles_model::{
        BaselineFailureError, ExitCode, FlakyBaselineError, MutantId, TimeoutError,
        UnviableBuildError, Verdict,
    };

    struct StubBackend;

    impl ExecutionBackend for StubBackend {
        fn name(&self) -> &'static str {
            "stub"
        }

        fn execute_mutant(
            &self,
            request: &ExecutionRequest,
            cancel: &CancellationToken,
        ) -> Result<ExecutionOutcome, ExecError> {
            if cancel.is_cancelled() {
                return Err(ExecError::Cancelled);
            }
            Ok(ExecutionOutcome {
                mutant_id: request.mutant_id,
                verdict: Verdict::Caught,
                duration_ms: 1,
            })
        }
    }

    #[test]
    fn cancellation_token_propagates_across_clones() {
        let token = CancellationToken::new();
        let clone = token.clone();
        assert!(!token.is_cancelled());
        assert!(!clone.is_cancelled());

        token.cancel();
        assert!(token.is_cancelled());
        assert!(clone.is_cancelled());

        let backend = StubBackend;
        let req = ExecutionRequest {
            mutant_id: MutantId::try_from(1).unwrap(),
            timeout_ms: 5_000,
        };
        assert_eq!(backend.name(), "stub");
        assert!(matches!(
            backend.execute_mutant(&req, &clone),
            Err(ExecError::Cancelled)
        ));
    }

    #[test]
    fn exec_error_maps_deterministically_to_exit_codes() {
        assert_eq!(
            ExecError::Cancelled.exit_code(),
            ExitCode::InternalOrUsageError
        );
        assert_eq!(
            ExecError::NotYetImplemented { operation: "run" }.exit_code(),
            ExitCode::InternalOrUsageError
        );
        assert_eq!(
            ExecError::from(BaselineFailureError {
                detail: "red".to_owned()
            })
            .exit_code(),
            ExitCode::BaselineFailure
        );
        assert_eq!(
            ExecError::from(FlakyBaselineError {
                detail: "flaky".to_owned()
            })
            .exit_code(),
            ExitCode::BaselineFailure
        );
        assert_eq!(
            ExecError::from(UnviableBuildError {
                detail: "build".to_owned()
            })
            .exit_code(),
            ExitCode::UnviableBuild
        );
        assert_eq!(
            ExecError::from(TimeoutError {
                detail: "slow".to_owned()
            })
            .exit_code(),
            ExitCode::Timeout
        );
    }
}
