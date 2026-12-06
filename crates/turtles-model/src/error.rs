use std::io;
use std::path::Path;

use crate::enums::ExitCode;
use crate::limits::{DEFAULT_MAX_DIAGNOSTIC_BYTES, MAX_BASELINE_STDERR_BYTES, ReadBoundedError};
use crate::sanitize::{sanitize_diagnostic_fragment, sanitize_multiline_diagnostic_with_paths};

fn clean(raw: &str) -> String {
    sanitize_diagnostic_fragment(raw, DEFAULT_MAX_DIAGNOSTIC_BYTES)
}

fn strip_baseline_error_prefixes(mut detail: &str) -> &str {
    loop {
        let lower = detail.to_ascii_lowercase();
        let stripped = if lower.starts_with("baseline test suite failed:") {
            Some(&detail["baseline test suite failed:".len()..])
        } else if lower.starts_with("baseline tests failed:") {
            Some(&detail["baseline tests failed:".len()..])
        } else if lower.starts_with("flaky baseline detected:") {
            Some(&detail["flaky baseline detected:".len()..])
        } else {
            None
        };
        match stripped {
            Some(rest) => detail = rest.trim_start(),
            None => break,
        }
    }
    detail
}

fn format_baseline_error(prefix: &str, raw_detail: &str) -> String {
    let cleaned = clean(raw_detail);
    let detail = strip_baseline_error_prefixes(&cleaned);
    if detail.is_empty() {
        prefix.to_owned()
    } else {
        sanitize_diagnostic_fragment(&format!("{prefix}: {detail}"), DEFAULT_MAX_DIAGNOSTIC_BYTES)
    }
}

fn format_baseline_stderr_message(
    prefix: &str,
    raw_detail: &str,
    workspace_root: Option<&Path>,
) -> String {
    let cleaned = sanitize_multiline_diagnostic_with_paths(raw_detail, workspace_root);
    let detail = strip_baseline_error_prefixes(cleaned.trim());
    if detail.is_empty() {
        return prefix.to_owned();
    }
    let full = format!("{prefix}: {detail}");
    if full.len() <= MAX_BASELINE_STDERR_BYTES {
        return full;
    }
    let mut end = MAX_BASELINE_STDERR_BYTES;
    while end > 0 && !full.is_char_boundary(end) {
        end -= 1;
    }
    full[..end].trim_end().to_owned()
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
#[error("{}", format_baseline_error("baseline test suite failed", .detail))]
pub struct BaselineFailureError {
    pub detail: String,
    pub stderr_detail: Option<String>,
}

impl BaselineFailureError {
    pub fn new(detail: impl Into<String>) -> Self {
        Self {
            detail: detail.into(),
            stderr_detail: None,
        }
    }

    pub fn with_stderr_detail(detail: impl Into<String>, stderr_detail: impl Into<String>) -> Self {
        Self {
            detail: detail.into(),
            stderr_detail: Some(stderr_detail.into()),
        }
    }

    pub fn stderr_message(&self) -> String {
        self.stderr_message_with_root(None)
    }

    pub fn stderr_message_with_root(&self, workspace_root: Option<&Path>) -> String {
        let raw = self.stderr_detail.as_deref().unwrap_or(&self.detail);
        format_baseline_stderr_message("baseline test suite failed", raw, workspace_root)
    }
}

#[derive(Debug, thiserror::Error)]
#[error("{}", format_baseline_error("flaky baseline detected", .detail))]
pub struct FlakyBaselineError {
    pub detail: String,
    pub stderr_detail: Option<String>,
}

impl FlakyBaselineError {
    pub fn new(detail: impl Into<String>) -> Self {
        Self {
            detail: detail.into(),
            stderr_detail: None,
        }
    }

    pub fn with_stderr_detail(detail: impl Into<String>, stderr_detail: impl Into<String>) -> Self {
        Self {
            detail: detail.into(),
            stderr_detail: Some(stderr_detail.into()),
        }
    }

    pub fn stderr_message(&self) -> String {
        self.stderr_message_with_root(None)
    }

    pub fn stderr_message_with_root(&self, workspace_root: Option<&Path>) -> String {
        let raw = self.stderr_detail.as_deref().unwrap_or(&self.detail);
        format_baseline_stderr_message("flaky baseline detected", raw, workspace_root)
    }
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
            | Self::UnviableBuild(_)
            | Self::CacheCorrupt(_) => ExitCode::InternalOrUsageError,
            Self::BaselineFailure(_) | Self::FlakyBaseline(_) => ExitCode::BaselineFailure,
            Self::Declined(_) => ExitCode::Declined,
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
            ExitCode::Declined
        );
        assert_eq!(
            TurtlesError::from(BaselineFailureError::new("failed")).exit_code(),
            ExitCode::BaselineFailure
        );
        assert_eq!(
            TurtlesError::from(FlakyBaselineError::new("flaky")).exit_code(),
            ExitCode::BaselineFailure
        );
        assert_eq!(
            TurtlesError::from(UnviableBuildError {
                detail: "compile".to_owned()
            })
            .exit_code(),
            ExitCode::InternalOrUsageError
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

    #[test]
    fn baseline_error_display_avoids_duplicated_prefixes_and_empty_colons() {
        let dup_suite =
            BaselineFailureError::new("baseline test suite failed: pkg::lib::boom: assert failed");
        assert_eq!(
            dup_suite.to_string(),
            "baseline test suite failed: pkg::lib::boom: assert failed"
        );
        assert_eq!(
            dup_suite.stderr_message(),
            "baseline test suite failed: pkg::lib::boom: assert failed"
        );

        let dup_tests =
            BaselineFailureError::new("baseline tests failed: \x1b[31mpkg::lib::boom\x1b[0m");
        assert_eq!(
            dup_tests.to_string(),
            "baseline test suite failed: pkg::lib::boom"
        );

        let empty = BaselineFailureError::new("   ");
        assert_eq!(empty.to_string(), "baseline test suite failed");
        assert_eq!(empty.stderr_message(), "baseline test suite failed");

        let long_detail = "x".repeat(400);
        let long_stderr = format!("pkg::t: {}", "y".repeat(2500));
        let bounded = BaselineFailureError::with_stderr_detail(&long_detail, &long_stderr);
        assert!(bounded.to_string().len() <= crate::limits::DEFAULT_MAX_DIAGNOSTIC_BYTES);
        assert!(bounded.stderr_message().len() <= crate::limits::MAX_BASELINE_STDERR_BYTES);
        assert!(bounded.stderr_message().len() > crate::limits::DEFAULT_MAX_DIAGNOSTIC_BYTES);

        let dup_flaky = FlakyBaselineError::new("flaky baseline detected: pkg::lib::flaky");
        assert_eq!(
            dup_flaky.to_string(),
            "flaky baseline detected: pkg::lib::flaky"
        );

        let with_flaky_stderr =
            FlakyBaselineError::with_stderr_detail("compact", "baseline tests failed: root cause");
        assert_eq!(
            with_flaky_stderr.to_string(),
            "flaky baseline detected: compact"
        );
        assert_eq!(
            with_flaky_stderr.stderr_message(),
            "flaky baseline detected: root cause"
        );

        let empty_flaky = FlakyBaselineError::new("baseline tests failed:   ");
        assert_eq!(empty_flaky.to_string(), "flaky baseline detected");
        assert_eq!(empty_flaky.stderr_message(), "flaky baseline detected");
    }
}
