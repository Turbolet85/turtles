use std::io;

use crate::enums::ExitCode;
use crate::limits::{DEFAULT_MAX_DIAGNOSTIC_BYTES, ReadBoundedError};
use crate::sanitize::sanitize_diagnostic_fragment;

fn clean(raw: &str) -> String {
    sanitize_diagnostic_fragment(raw, DEFAULT_MAX_DIAGNOSTIC_BYTES)
}

#[derive(Debug, thiserror::Error)]
pub enum ConfigError {
    #[error("configuration input exceeded {limit_bytes} byte limit")]
    InputTooLarge { limit_bytes: usize },
    #[error("configuration input is not valid UTF-8")]
    InvalidUtf8,
    #[error("configuration parse failed: {}", clean(.detail))]
    ParseFailed { detail: String },
    #[error("unsupported configuration schema_version {found}; expected {expected}")]
    UnsupportedSchemaVersion { found: u32, expected: u32 },
    #[error("invalid configuration field '{field}': {}", clean(.detail))]
    InvalidField { field: &'static str, detail: String },
    #[error("configuration I/O error: {kind}")]
    Io { kind: io::ErrorKind },
}

impl From<ReadBoundedError> for ConfigError {
    fn from(err: ReadBoundedError) -> Self {
        match err {
            ReadBoundedError::LimitExceeded { limit_bytes } => Self::InputTooLarge { limit_bytes },
            ReadBoundedError::InvalidUtf8 => Self::InvalidUtf8,
            ReadBoundedError::Io { kind } => Self::Io { kind },
        }
    }
}

#[derive(Debug, thiserror::Error)]
pub enum SchemaError {
    #[error("schema input exceeded {limit_bytes} byte limit")]
    InputTooLarge { limit_bytes: usize },
    #[error("schema input is not valid UTF-8")]
    InvalidUtf8,
    #[error("schema parse failed: {}", clean(.detail))]
    ParseFailed { detail: String },
    #[error("unsupported {artifact} schema_version {found}; expected {expected}")]
    UnsupportedSchemaVersion {
        artifact: &'static str,
        found: u32,
        expected: u32,
    },
    #[error("schema invariant violation: {}", clean(.detail))]
    InvariantViolation { detail: String },
    #[error("schema I/O error: {kind}")]
    Io { kind: io::ErrorKind },
}

impl From<ReadBoundedError> for SchemaError {
    fn from(err: ReadBoundedError) -> Self {
        match err {
            ReadBoundedError::LimitExceeded { limit_bytes } => Self::InputTooLarge { limit_bytes },
            ReadBoundedError::InvalidUtf8 => Self::InvalidUtf8,
            ReadBoundedError::Io { kind } => Self::Io { kind },
        }
    }
}

#[derive(Debug, thiserror::Error)]
pub enum PathContainmentError {
    #[error("invalid workspace-relative path: {}", clean(.reason))]
    InvalidRelativePath { reason: String },
    #[error("symlink or reparse point forbidden in confined path: {}", clean(.path))]
    SymlinkDetected { path: String },
    #[error("confined path not found: {}", clean(.path))]
    NotFound { path: String },
    #[error("expected directory in confined path: {}", clean(.path))]
    NotADirectory { path: String },
    #[error("expected regular file in confined path: {}", clean(.path))]
    NotAFile { path: String },
    #[error("I/O error on confined path '{}': {kind}", clean(.path))]
    Io { path: String, kind: io::ErrorKind },
}

#[derive(Debug, thiserror::Error)]
#[error("unviable mutation build: {}", clean(.detail))]
pub struct UnviableBuildError {
    pub detail: String,
}

#[derive(Debug, thiserror::Error)]
#[error("baseline test suite failed: {}", clean(.detail))]
pub struct BaselineFailureError {
    pub detail: String,
}

#[derive(Debug, thiserror::Error)]
#[error("flaky baseline detected: {}", clean(.detail))]
pub struct FlakyBaselineError {
    pub detail: String,
}

#[derive(Debug, thiserror::Error)]
#[error("mutant execution timed out: {}", clean(.detail))]
pub struct TimeoutError {
    pub detail: String,
}

#[derive(Debug, thiserror::Error)]
#[error("mutation operation declined: {}", clean(.detail))]
pub struct DeclinedError {
    pub detail: String,
}

#[derive(Debug, thiserror::Error)]
#[error("verdict cache corruption detected: {}", clean(.detail))]
pub struct CacheCorruptError {
    pub detail: String,
}

#[derive(Debug, thiserror::Error)]
pub enum TurtlesError {
    #[error(transparent)]
    Config(#[from] ConfigError),
    #[error(transparent)]
    Schema(#[from] SchemaError),
    #[error(transparent)]
    PathContainment(#[from] PathContainmentError),
    #[error(transparent)]
    UnviableBuild(#[from] UnviableBuildError),
    #[error(transparent)]
    BaselineFailure(#[from] BaselineFailureError),
    #[error(transparent)]
    FlakyBaseline(#[from] FlakyBaselineError),
    #[error(transparent)]
    Timeout(#[from] TimeoutError),
    #[error(transparent)]
    Declined(#[from] DeclinedError),
    #[error(transparent)]
    CacheCorrupt(#[from] CacheCorruptError),
    #[error("{missed} missed and {no_coverage} uncovered mutants remain")]
    MissedMutants { missed: u64, no_coverage: u64 },
}

impl TurtlesError {
    pub const fn exit_code(&self) -> ExitCode {
        match self {
            Self::Config(_)
            | Self::Schema(_)
            | Self::PathContainment(_)
            | Self::Declined(_)
            | Self::CacheCorrupt(_) => ExitCode::InternalOrUsageError,
            Self::BaselineFailure(_) | Self::FlakyBaseline(_) => ExitCode::BaselineFailure,
            Self::UnviableBuild(_) => ExitCode::UnviableBuild,
            Self::MissedMutants { .. } => ExitCode::MissedMutant,
            Self::Timeout(_) => ExitCode::Timeout,
        }
    }
}

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
mod tests {
    use std::io;

    use super::{
        BaselineFailureError, CacheCorruptError, ConfigError, DeclinedError, FlakyBaselineError,
        PathContainmentError, SchemaError, TimeoutError, TurtlesError, UnviableBuildError,
    };
    use crate::enums::ExitCode;
    use crate::limits::ReadBoundedError;

    #[test]
    fn error_display_sanitizes_ansi_and_maps_exit_codes() {
        let cfg = TurtlesError::from(ConfigError::ParseFailed {
            detail: "\x1b[31mbad\x1b[0m".to_owned(),
        });
        assert!(!cfg.to_string().contains('\x1b'));
        assert_eq!(cfg.exit_code(), ExitCode::InternalOrUsageError);

        assert_eq!(
            TurtlesError::from(SchemaError::InvalidUtf8).exit_code(),
            ExitCode::InternalOrUsageError
        );
        assert_eq!(
            TurtlesError::from(PathContainmentError::NotFound {
                path: "x".to_owned()
            })
            .exit_code(),
            ExitCode::InternalOrUsageError
        );
        assert_eq!(
            TurtlesError::from(CacheCorruptError {
                detail: "bad".to_owned()
            })
            .exit_code(),
            ExitCode::InternalOrUsageError
        );
        assert_eq!(
            TurtlesError::from(DeclinedError {
                detail: "policy".to_owned()
            })
            .exit_code(),
            ExitCode::InternalOrUsageError
        );
        assert_eq!(
            TurtlesError::from(BaselineFailureError {
                detail: "failed".to_owned()
            })
            .exit_code(),
            ExitCode::BaselineFailure
        );
        assert_eq!(
            TurtlesError::from(FlakyBaselineError {
                detail: "flaky".to_owned()
            })
            .exit_code(),
            ExitCode::BaselineFailure
        );
        assert_eq!(
            TurtlesError::from(UnviableBuildError {
                detail: "compile".to_owned()
            })
            .exit_code(),
            ExitCode::UnviableBuild
        );
        assert_eq!(
            TurtlesError::MissedMutants {
                missed: 1,
                no_coverage: 0
            }
            .exit_code(),
            ExitCode::MissedMutant
        );
        assert_eq!(
            TurtlesError::from(TimeoutError {
                detail: "slow".to_owned()
            })
            .exit_code(),
            ExitCode::Timeout
        );
    }

    #[test]
    fn schema_and_config_errors_convert_all_read_bounded_variants() {
        assert!(matches!(
            SchemaError::from(ReadBoundedError::LimitExceeded { limit_bytes: 128 }),
            SchemaError::InputTooLarge { limit_bytes: 128 }
        ));
        assert!(matches!(
            SchemaError::from(ReadBoundedError::InvalidUtf8),
            SchemaError::InvalidUtf8
        ));
        assert!(matches!(
            SchemaError::from(ReadBoundedError::Io {
                kind: io::ErrorKind::BrokenPipe,
            }),
            SchemaError::Io {
                kind: io::ErrorKind::BrokenPipe,
            }
        ));

        assert!(matches!(
            ConfigError::from(ReadBoundedError::LimitExceeded { limit_bytes: 64 }),
            ConfigError::InputTooLarge { limit_bytes: 64 }
        ));
        assert!(matches!(
            ConfigError::from(ReadBoundedError::InvalidUtf8),
            ConfigError::InvalidUtf8
        ));
        assert!(matches!(
            ConfigError::from(ReadBoundedError::Io {
                kind: io::ErrorKind::UnexpectedEof,
            }),
            ConfigError::Io {
                kind: io::ErrorKind::UnexpectedEof,
            }
        ));
    }
}
