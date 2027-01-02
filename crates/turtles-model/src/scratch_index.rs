use std::collections::BTreeMap;
use std::io::Read;

use serde::{Deserialize, Serialize};

use crate::error::SchemaError;
use crate::ids::CacheKey;
use crate::limits::{MAX_SCRATCH_SYNC_INDEX_BYTES, MAX_SCRATCH_SYNC_INDEX_ENTRIES, read_bounded};
use crate::report::{MAX_JSON_NESTING_DEPTH, exceeds_json_depth_limit};

pub const SCRATCH_SYNC_INDEX_SCHEMA_VERSION: u32 = 1;

const ARTIFACT_NAME: &str = "scratch-sync-index.json";

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ScratchSyncFileStat {
    pub len: u64,
    pub mtime_secs: i64,
    pub mtime_nanos: u32,
    pub mode: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ino: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ctime_secs: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ctime_nanos: Option<u32>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ScratchSyncEntry {
    pub src: ScratchSyncFileStat,
    pub dst: ScratchSyncFileStat,
    pub content_blake3: CacheKey,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ScratchSyncIndex {
    pub schema_version: u32,
    pub workspace_key: CacheKey,
    pub sync_started_secs: i64,
    pub sync_started_nanos: u32,
    #[serde(default)]
    pub entries: BTreeMap<String, ScratchSyncEntry>,
}

impl ScratchSyncIndex {
    pub fn empty(workspace_key: CacheKey, sync_started_secs: i64, sync_started_nanos: u32) -> Self {
        Self {
            schema_version: SCRATCH_SYNC_INDEX_SCHEMA_VERSION,
            workspace_key,
            sync_started_secs,
            sync_started_nanos,
            entries: BTreeMap::new(),
        }
    }

    pub fn from_json_reader<R: Read>(reader: R) -> Result<Self, SchemaError> {
        let bytes = read_bounded(reader, MAX_SCRATCH_SYNC_INDEX_BYTES)?;
        if exceeds_json_depth_limit(&bytes, MAX_JSON_NESTING_DEPTH) {
            return Err(SchemaError::ParseFailed {
                detail: format!(
                    "{ARTIFACT_NAME} exceeded maximum JSON nesting depth ({MAX_JSON_NESTING_DEPTH})"
                ),
            });
        }
        let index: Self =
            serde_json::from_slice(&bytes).map_err(|err| SchemaError::ParseFailed {
                detail: format!("failed to parse {ARTIFACT_NAME}: {err}"),
            })?;
        index.validate()?;
        Ok(index)
    }

    pub fn validate(&self) -> Result<(), SchemaError> {
        if self.schema_version != SCRATCH_SYNC_INDEX_SCHEMA_VERSION {
            return Err(SchemaError::UnsupportedSchemaVersion {
                artifact: ARTIFACT_NAME,
                found: self.schema_version,
                expected: SCRATCH_SYNC_INDEX_SCHEMA_VERSION,
            });
        }
        if self.sync_started_nanos >= 1_000_000_000 {
            return Err(SchemaError::InvariantViolation {
                detail: "sync_started_nanos must be < 1_000_000_000".to_owned(),
            });
        }
        if self.entries.len() > MAX_SCRATCH_SYNC_INDEX_ENTRIES {
            return Err(SchemaError::InvariantViolation {
                detail: format!(
                    "entry count {} exceeds MAX_SCRATCH_SYNC_INDEX_ENTRIES ({MAX_SCRATCH_SYNC_INDEX_ENTRIES})",
                    self.entries.len()
                ),
            });
        }
        for (key, entry) in &self.entries {
            if key.is_empty() || key.bytes().any(|b| b == 0) {
                return Err(SchemaError::InvariantViolation {
                    detail: "entry key must be non-empty and free of NUL bytes".to_owned(),
                });
            }
            if entry.src.mtime_nanos >= 1_000_000_000 || entry.dst.mtime_nanos >= 1_000_000_000 {
                return Err(SchemaError::InvariantViolation {
                    detail: "file mtime_nanos must be < 1_000_000_000".to_owned(),
                });
            }
            if entry.src.ctime_nanos.is_some_and(|n| n >= 1_000_000_000)
                || entry.dst.ctime_nanos.is_some_and(|n| n >= 1_000_000_000)
            {
                return Err(SchemaError::InvariantViolation {
                    detail: "file ctime_nanos must be < 1_000_000_000".to_owned(),
                });
            }
        }
        Ok(())
    }

    pub fn to_json_bytes(&self) -> Result<Vec<u8>, SchemaError> {
        self.validate()?;
        let mut bytes = serde_json::to_vec(self).map_err(|err| SchemaError::ParseFailed {
            detail: format!("failed to serialize {ARTIFACT_NAME}: {err}"),
        })?;
        bytes.push(b'\n');
        if bytes.len() > MAX_SCRATCH_SYNC_INDEX_BYTES {
            return Err(SchemaError::InputTooLarge {
                limit_bytes: MAX_SCRATCH_SYNC_INDEX_BYTES,
            });
        }
        Ok(bytes)
    }
}

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
mod tests {
    use std::io;

    use super::{
        SCRATCH_SYNC_INDEX_SCHEMA_VERSION, ScratchSyncEntry, ScratchSyncFileStat, ScratchSyncIndex,
    };
    use crate::error::SchemaError;
    use crate::ids::CacheKey;
    use crate::limits::{MAX_SCRATCH_SYNC_INDEX_BYTES, MAX_SCRATCH_SYNC_INDEX_ENTRIES};

    fn sample_key(ch: char) -> CacheKey {
        CacheKey::try_from(ch.to_string().repeat(64)).expect("valid key")
    }

    fn sample_stat(mode: u32, ino: Option<u64>) -> ScratchSyncFileStat {
        ScratchSyncFileStat {
            len: 42,
            mtime_secs: 1_700_000_000,
            mtime_nanos: 123_456_789,
            mode,
            ino,
            ctime_secs: ino.map(|_| 1_700_000_001),
            ctime_nanos: ino.map(|_| 987_654_321),
        }
    }

    fn sample_index() -> ScratchSyncIndex {
        let mut idx = ScratchSyncIndex::empty(sample_key('a'), 1_700_000_010, 500);
        idx.entries.insert(
            "ws/src/lib.rs".to_owned(),
            ScratchSyncEntry {
                src: sample_stat(0o644, Some(101)),
                dst: sample_stat(0o644, Some(202)),
                content_blake3: sample_key('b'),
            },
        );
        idx.entries.insert(
            "sib/dep-0123/src/lib.rs".to_owned(),
            ScratchSyncEntry {
                src: sample_stat(0o644, None),
                dst: sample_stat(0o600, None),
                content_blake3: sample_key('c'),
            },
        );
        idx
    }

    #[test]
    fn scratch_sync_index_round_trips_deterministically() {
        let idx = sample_index();
        let bytes_a = idx.to_json_bytes().unwrap();
        let bytes_b = idx.to_json_bytes().unwrap();
        assert_eq!(bytes_a, bytes_b);
        assert!(bytes_a.ends_with(b"\n"));

        let parsed = ScratchSyncIndex::from_json_reader(bytes_a.as_slice()).unwrap();
        assert_eq!(parsed, idx);
        assert_eq!(parsed.schema_version, SCRATCH_SYNC_INDEX_SCHEMA_VERSION);
        assert!(parsed.entries.contains_key("ws/src/lib.rs"));
        assert!(parsed.entries.contains_key("sib/dep-0123/src/lib.rs"));
        // Optional None fields omitted on serialization.
        let text = std::str::from_utf8(&bytes_a).unwrap();
        let sib_pos = text.find("sib/dep-0123/src/lib.rs").unwrap();
        let ws_pos = text.find("ws/src/lib.rs").unwrap();
        assert!(sib_pos < ws_pos);
        assert!(!text[sib_pos..ws_pos].contains("\"ino\""));
    }

    #[test]
    fn scratch_sync_index_rejects_unknown_fields_and_invalid_json() {
        let idx = sample_index();
        let text = String::from_utf8(idx.to_json_bytes().unwrap()).unwrap();

        let unknown_top = text.replacen(
            "\"schema_version\":1",
            "\"schema_version\":1,\"extra\":true",
            1,
        );
        assert!(matches!(
            ScratchSyncIndex::from_json_reader(unknown_top.as_bytes()),
            Err(SchemaError::ParseFailed { .. })
        ));

        let unknown_entry =
            text.replacen("\"content_blake3\"", "\"bogus\":1,\"content_blake3\"", 1);
        assert!(matches!(
            ScratchSyncIndex::from_json_reader(unknown_entry.as_bytes()),
            Err(SchemaError::ParseFailed { .. })
        ));

        let unknown_stat = text.replacen("\"len\":42", "\"len\":42,\"uid\":0", 1);
        assert!(matches!(
            ScratchSyncIndex::from_json_reader(unknown_stat.as_bytes()),
            Err(SchemaError::ParseFailed { .. })
        ));

        assert!(matches!(
            ScratchSyncIndex::from_json_reader(b"{bad json" as &[u8]),
            Err(SchemaError::ParseFailed { .. })
        ));
    }

    #[test]
    fn scratch_sync_index_enforces_size_depth_schema_and_io_bounds() {
        let oversized = vec![b' '; MAX_SCRATCH_SYNC_INDEX_BYTES + 1];
        assert!(matches!(
            ScratchSyncIndex::from_json_reader(oversized.as_slice()),
            Err(SchemaError::InputTooLarge { .. })
        ));

        let deep = format!("{}{}", "[".repeat(140), "]".repeat(140));
        assert!(matches!(
            ScratchSyncIndex::from_json_reader(deep.as_bytes()),
            Err(SchemaError::ParseFailed { .. })
        ));

        let mut wrong_ver = sample_index();
        wrong_ver.schema_version = 99;
        assert!(matches!(
            wrong_ver.validate(),
            Err(SchemaError::UnsupportedSchemaVersion {
                found: 99,
                expected: SCRATCH_SYNC_INDEX_SCHEMA_VERSION,
                ..
            })
        ));
        let wrong_ver_json = String::from_utf8(sample_index().to_json_bytes().unwrap())
            .unwrap()
            .replacen("\"schema_version\":1", "\"schema_version\":2", 1);
        assert!(matches!(
            ScratchSyncIndex::from_json_reader(wrong_ver_json.as_bytes()),
            Err(SchemaError::UnsupportedSchemaVersion { .. })
        ));

        struct FailReader;
        impl io::Read for FailReader {
            fn read(&mut self, _buf: &mut [u8]) -> io::Result<usize> {
                Err(io::Error::new(io::ErrorKind::PermissionDenied, "denied"))
            }
        }
        assert!(matches!(
            ScratchSyncIndex::from_json_reader(FailReader),
            Err(SchemaError::Io { .. })
        ));
    }

    #[test]
    fn scratch_sync_index_validates_invariants_and_entry_cap() {
        let mut bad_start_nanos = sample_index();
        bad_start_nanos.sync_started_nanos = 1_000_000_000;
        assert!(matches!(
            bad_start_nanos.validate(),
            Err(SchemaError::InvariantViolation { .. })
        ));

        let mut empty_key = sample_index();
        empty_key.entries.insert(
            String::new(),
            ScratchSyncEntry {
                src: sample_stat(0o644, None),
                dst: sample_stat(0o644, None),
                content_blake3: sample_key('d'),
            },
        );
        assert!(matches!(
            empty_key.validate(),
            Err(SchemaError::InvariantViolation { .. })
        ));

        let mut nul_key = sample_index();
        nul_key.entries.insert(
            "ws/a\0b".to_owned(),
            ScratchSyncEntry {
                src: sample_stat(0o644, None),
                dst: sample_stat(0o644, None),
                content_blake3: sample_key('d'),
            },
        );
        assert!(matches!(
            nul_key.validate(),
            Err(SchemaError::InvariantViolation { .. })
        ));

        let mut bad_mtime = sample_index();
        bad_mtime
            .entries
            .get_mut("ws/src/lib.rs")
            .unwrap()
            .src
            .mtime_nanos = 1_000_000_000;
        assert!(matches!(
            bad_mtime.validate(),
            Err(SchemaError::InvariantViolation { .. })
        ));

        let mut bad_ctime = sample_index();
        bad_ctime
            .entries
            .get_mut("ws/src/lib.rs")
            .unwrap()
            .dst
            .ctime_nanos = Some(1_000_000_000);
        assert!(matches!(
            bad_ctime.validate(),
            Err(SchemaError::InvariantViolation { .. })
        ));

        let mut too_many = ScratchSyncIndex::empty(sample_key('a'), 0, 0);
        let template = ScratchSyncEntry {
            src: sample_stat(0o644, None),
            dst: sample_stat(0o644, None),
            content_blake3: sample_key('e'),
        };
        for i in 0..=MAX_SCRATCH_SYNC_INDEX_ENTRIES {
            too_many
                .entries
                .insert(format!("ws/f{i}"), template.clone());
        }
        assert!(matches!(
            too_many.validate(),
            Err(SchemaError::InvariantViolation { .. })
        ));
    }
}
