use std::io::{self, Read};

pub const MAX_CONFIG_BYTES: usize = 256 * 1024;
pub const MAX_EQUIVALENTS_BYTES: usize = 4 * 1024 * 1024;
pub const MAX_SOURCE_FILE_BYTES: usize = 4 * 1024 * 1024;
pub const MAX_DIFF_BYTES: usize = 16 * 1024 * 1024;
pub const MAX_REACH_FILE_BYTES: usize = 16 * 1024 * 1024;
pub const MAX_NDJSON_LINE_BYTES: usize = 64 * 1024;
pub const MAX_CARGO_MESSAGE_LINE_BYTES: usize = 4 * 1024 * 1024;
pub const MAX_BUILD_STDOUT_BYTES: usize = 64 * 1024 * 1024;
pub const MAX_BUILD_STDERR_BYTES: usize = 4 * 1024 * 1024;
pub const MAX_CACHE_SHARD_BYTES: usize = 64 * 1024 * 1024;
pub const MAX_PREVIEW_JSON_BYTES: usize = 4 * 1024 * 1024;
pub const MAX_REPORT_JSON_BYTES: usize = 64 * 1024 * 1024;
pub const MAX_OUTCOMES_JSONL_BYTES: usize = 128 * 1024 * 1024;

pub const MAX_TEST_TABLE_ENTRIES: usize = 65_536;
pub const MAX_TEST_TABLE_BYTES: usize = 16 * 1024 * 1024;
pub const MAX_MUTANT_REACHING_INDICES: usize = 65_536;
pub const MAX_EXPANDED_REACHING_ENTRIES: usize = 4_000_000;
pub const MAX_EXPANDED_REACHING_BYTES: usize = 512 * 1024 * 1024;

pub const DEFAULT_SCRATCH_POOL_SUBDIR: &str = "scratch-pool";
pub const DEFAULT_SCRATCH_POOL_MAX_BYTES: u64 = 8 * 1024 * 1024 * 1024;
pub const MAX_SCRATCH_SYNC_INDEX_BYTES: usize = 16 * 1024 * 1024;
pub const MAX_SCRATCH_SYNC_INDEX_ENTRIES: usize = 250_000;
pub const MAX_COMPILED_SCRATCH_BINARIES: usize = 4_096;

pub const MAX_DELIMITER_NESTING_DEPTH: usize = 128;
pub const MAX_CONSECUTIVE_UNARY_OPS: usize = 128;
pub const MAX_WORKSPACE_MUTANT_SITES: u32 = 1_000_000;

pub const DEFAULT_MAX_PRUNE_ITERATIONS: u32 = 8;
pub const MAX_PRUNE_ITERATIONS: u32 = 128;

pub const DEFAULT_MIN_TIMEOUT_MS: u64 = 5_000;
pub const MAX_MIN_TIMEOUT_MS: u64 = 3_600_000;

pub const DEFAULT_TIMEOUT_MULTIPLIER: f64 = 5.0;
pub const MAX_TIMEOUT_MULTIPLIER: f64 = 1_000.0;

pub const DEFAULT_MAX_DIAGNOSTIC_BYTES: usize = 256;
pub const MAX_BASELINE_STDERR_BYTES: usize = 2048;
pub const MAX_SOURCE_SNIPPET_BYTES: usize = 160;
pub const MAX_ENCLOSING_ITEM_PATH_BYTES: usize = 512;

pub const MAX_TEST_TARGETS: usize = 256;
pub const MAX_TEST_TARGET_NAME_BYTES: usize = 256;
pub const MAX_EXTRA_SIBLING_ASSETS: usize = 128;
pub const MAX_SIBLING_ASSET_PATH_BYTES: usize = 256;
pub const MAX_SIBLING_ASSET_DEPTH: usize = 32;
pub const MAX_SIBLING_ASSET_FILES: usize = 4096;
pub const MAX_SIBLING_ASSET_TOTAL_BYTES: u64 = 64 * 1024 * 1024;

#[derive(Debug, thiserror::Error)]
pub enum ReadBoundedError {
    #[error("input exceeded maximum allowed size of {limit_bytes} bytes")]
    LimitExceeded { limit_bytes: usize },
    #[error("input is not valid UTF-8")]
    InvalidUtf8,
    #[error("I/O error while reading bounded input: {kind}")]
    Io { kind: io::ErrorKind },
}

impl From<io::Error> for ReadBoundedError {
    fn from(err: io::Error) -> Self {
        Self::Io { kind: err.kind() }
    }
}

pub fn read_bounded<R: Read>(reader: R, limit: usize) -> Result<Vec<u8>, ReadBoundedError> {
    let cap = limit.min(64 * 1024);
    let mut buf = Vec::with_capacity(cap);
    let take_limit = u64::try_from(limit)
        .unwrap_or(u64::MAX - 1)
        .saturating_add(1);
    reader.take(take_limit).read_to_end(&mut buf)?;
    if buf.len() > limit {
        return Err(ReadBoundedError::LimitExceeded { limit_bytes: limit });
    }
    Ok(buf)
}

pub fn read_bounded_utf8<R: Read>(reader: R, limit: usize) -> Result<String, ReadBoundedError> {
    let bytes = read_bounded(reader, limit)?;
    String::from_utf8(bytes).map_err(|_| ReadBoundedError::InvalidUtf8)
}

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
mod tests {
    use std::io::{self, Read};

    use super::{ReadBoundedError, read_bounded, read_bounded_utf8};

    #[test]
    fn read_bounded_accepts_exact_limit_and_rejects_limit_plus_one() {
        let exact = vec![b'a'; 16];
        assert_eq!(read_bounded(exact.as_slice(), 16).unwrap().len(), 16);

        let overflow = vec![b'a'; 17];
        let err = read_bounded(overflow.as_slice(), 16).unwrap_err();
        assert!(matches!(
            err,
            ReadBoundedError::LimitExceeded { limit_bytes: 16 }
        ));
    }

    #[test]
    fn read_bounded_utf8_rejects_invalid_utf8() {
        let invalid = [0xff_u8, 0xfe, 0xfd];
        let err = read_bounded_utf8(invalid.as_slice(), 16).unwrap_err();
        assert!(matches!(err, ReadBoundedError::InvalidUtf8));
    }

    #[test]
    fn read_bounded_maps_io_errors() {
        struct FailingReader;

        impl Read for FailingReader {
            fn read(&mut self, _buf: &mut [u8]) -> io::Result<usize> {
                Err(io::Error::new(io::ErrorKind::PermissionDenied, "denied"))
            }
        }

        let err = read_bounded(FailingReader, 16).unwrap_err();
        assert!(matches!(
            err,
            ReadBoundedError::Io {
                kind: io::ErrorKind::PermissionDenied
            }
        ));
    }
}
