//! Streaming, confined, atomic UTF-8 NDJSON outcomes writer implementing
//! [`turtles_model::OutcomeSink`].

use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};

use tempfile::NamedTempFile;
use tracing::info_span;
use turtles_model::{
    MAX_NDJSON_LINE_BYTES, MAX_OUTCOMES_JSONL_BYTES, OutcomeRecord, OutcomeSink,
    PathContainmentError, SchemaError, TurtlesError, Verdict, WorkspaceRelPath,
    create_confined_dir_all, validate_confined_dir_root, validate_no_symlink_components,
    validate_parent_no_symlink_components,
};

use crate::{ReportError, map_io_err, map_persist_err};

const fn verdict_label(verdict: Verdict) -> &'static str {
    match verdict {
        Verdict::Caught => "caught",
        Verdict::Missed => "missed",
        Verdict::NoCoverage => "no_coverage",
        Verdict::Timeout => "timeout",
        Verdict::Unviable => "unviable",
        Verdict::Equivalent => "equivalent",
        Verdict::Declined => "declined",
    }
}

/// Streams validated, self-contained UTF-8 NDJSON [`OutcomeRecord`] lines into a staged
/// `NamedTempFile` inside a no-follow validated parent directory, flushing each record as soon
/// as it settles and persisting atomically on [`StreamingOutcomesWriter::finish`].
///
/// Dropping a writer without calling `finish()` automatically removes the staged temporary file
/// without modifying any pre-existing destination file.
pub struct StreamingOutcomesWriter {
    parent_dir: PathBuf,
    file_name: String,
    output_path: WorkspaceRelPath,
    temp: Option<NamedTempFile>,
    bytes_written: usize,
    records_written: u64,
    max_line_bytes: usize,
    max_total_bytes: usize,
}

impl StreamingOutcomesWriter {
    pub fn open(workspace_root: &Path, rel_path: &WorkspaceRelPath) -> Result<Self, ReportError> {
        Self::open_with_limits(
            workspace_root,
            rel_path,
            MAX_NDJSON_LINE_BYTES,
            MAX_OUTCOMES_JSONL_BYTES,
        )
    }

    pub(crate) fn open_with_limits(
        workspace_root: &Path,
        rel_path: &WorkspaceRelPath,
        max_line_bytes: usize,
        max_total_bytes: usize,
    ) -> Result<Self, ReportError> {
        validate_confined_dir_root(workspace_root)?;
        if let Some(parent_rel) = rel_path.parent() {
            create_confined_dir_all(workspace_root, &parent_rel)?;
        }
        match validate_no_symlink_components(workspace_root, rel_path) {
            Ok(resolved) => match fs::symlink_metadata(&resolved) {
                Ok(meta) if meta.file_type().is_dir() => {
                    return Err(ReportError::PathContainment(
                        PathContainmentError::NotAFile {
                            path: rel_path.as_str().to_owned(),
                        },
                    ));
                }
                Ok(_) => {}
                Err(err) => return Err(map_io_err(err)),
            },
            Err(PathContainmentError::NotFound { .. }) => {}
            Err(err) => return Err(ReportError::PathContainment(err)),
        }

        let (parent_dir, file_name) =
            validate_parent_no_symlink_components(workspace_root, rel_path)?;
        let temp = NamedTempFile::new_in(&parent_dir).map_err(map_io_err)?;

        Ok(Self {
            parent_dir,
            file_name,
            output_path: rel_path.clone(),
            temp: Some(temp),
            bytes_written: 0,
            records_written: 0,
            max_line_bytes,
            max_total_bytes,
        })
    }

    pub fn write_record(&mut self, record: &OutcomeRecord) -> Result<(), ReportError> {
        let _span = info_span!(
            "report.write_outcomes",
            "otel.kind" = "internal",
            path = self.output_path.as_str(),
            mutant_id = record.mutant_id.map(|id| u64::from(id.get())),
            status = verdict_label(record.verdict),
        )
        .entered();

        let line = record.to_json_line()?;
        if line.len() > self.max_line_bytes {
            return Err(ReportError::InputTooLarge {
                limit_bytes: self.max_line_bytes,
            });
        }
        let next_total = self.bytes_written.saturating_add(line.len() + 1);
        if next_total > self.max_total_bytes {
            return Err(ReportError::InputTooLarge {
                limit_bytes: self.max_total_bytes,
            });
        }

        let Some(temp) = self.temp.as_mut() else {
            return Err(ReportError::Io {
                detail: "streaming outcomes writer is already closed".to_owned(),
            });
        };
        let file = temp.as_file_mut();
        file.write_all(line.as_bytes()).map_err(map_io_err)?;
        file.write_all(b"\n").map_err(map_io_err)?;
        file.flush().map_err(map_io_err)?;

        self.bytes_written = next_total;
        self.records_written = self.records_written.saturating_add(1);
        Ok(())
    }

    pub fn flush_stream(&mut self) -> Result<(), ReportError> {
        let Some(temp) = self.temp.as_mut() else {
            return Err(ReportError::Io {
                detail: "streaming outcomes writer is already closed".to_owned(),
            });
        };
        temp.as_file_mut().flush().map_err(map_io_err)
    }

    pub const fn records_written(&self) -> u64 {
        self.records_written
    }

    pub const fn bytes_written(&self) -> usize {
        self.bytes_written
    }

    /// Flushes, fsyncs, closes the open handle (`into_temp_path()` for cross-platform Windows
    /// atomic replace safety), and atomically persists the staged file to its final destination.
    pub fn finish(mut self) -> Result<PathBuf, ReportError> {
        let Some(mut temp) = self.temp.take() else {
            return Err(ReportError::Io {
                detail: "streaming outcomes writer is already closed".to_owned(),
            });
        };
        temp.as_file_mut().flush().map_err(map_io_err)?;
        temp.as_file_mut().sync_all().map_err(map_io_err)?;

        // Explicitly close open file handle before persist for Windows/macOS/Linux parity.
        let temp_path = temp.into_temp_path();
        let final_path = self.parent_dir.join(&self.file_name);
        temp_path.persist(&final_path).map_err(map_persist_err)?;
        Ok(final_path)
    }
}

fn map_report_err_to_turtles(err: ReportError) -> TurtlesError {
    match err {
        ReportError::Config(e) => TurtlesError::Config(e),
        ReportError::Schema(e) => TurtlesError::Schema(e),
        ReportError::PathContainment(e) => TurtlesError::PathContainment(e),
        ReportError::InputTooLarge { limit_bytes } => {
            TurtlesError::Schema(SchemaError::InputTooLarge { limit_bytes })
        }
        other => TurtlesError::Schema(SchemaError::InvariantViolation {
            detail: other.to_string(),
        }),
    }
}

impl OutcomeSink for StreamingOutcomesWriter {
    fn record_outcome(&mut self, record: &OutcomeRecord) -> Result<(), TurtlesError> {
        self.write_record(record).map_err(map_report_err_to_turtles)
    }

    fn flush(&mut self) -> Result<(), TurtlesError> {
        self.flush_stream().map_err(map_report_err_to_turtles)
    }
}

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
mod tests {
    use std::fs;

    use turtles_model::{
        CanonicalTestKey, ConfigError, ExecutionMode, Fingerprint, MutantId,
        OUTCOME_SCHEMA_VERSION, OutcomeRecord, OutcomeSink, PathContainmentError, SchemaError,
        TurtlesError, Verdict, WorkspaceRelPath,
    };

    use super::{StreamingOutcomesWriter, map_report_err_to_turtles, verdict_label};
    use crate::{ReportError, read_outcomes_jsonl};

    fn rel(raw: &str) -> WorkspaceRelPath {
        WorkspaceRelPath::try_from(raw).unwrap()
    }

    fn make_record(id: Option<u32>, verdict: Verdict, reason: Option<&str>) -> OutcomeRecord {
        let ch = char::from(b'a' + (id.unwrap_or(9) as u8 % 6));
        OutcomeRecord {
            schema_version: OUTCOME_SCHEMA_VERSION,
            mutant_id: id.map(|n| MutantId::try_from(n).unwrap()),
            fingerprint: Fingerprint::try_from(ch.to_string().repeat(64)).unwrap(),
            cache_key: None,
            file: rel("src/lib.rs"),
            line: id.unwrap_or(1),
            column: Some(1),
            end_line: Some(id.unwrap_or(1)),
            end_column: Some(5),
            operator: "+".to_owned(),
            replacement: "-".to_owned(),
            verdict,
            duration_ms: 4,
            killing_test: (verdict == Verdict::Caught)
                .then(|| CanonicalTestKey::try_from("demo::tests::adds").unwrap()),
            reaching_tests: if verdict == Verdict::NoCoverage {
                Vec::new()
            } else {
                vec![CanonicalTestKey::try_from("demo::tests::adds").unwrap()]
            },
            cached: false,
            status_reason: reason.map(str::to_owned),
            source_snippet: Some("a + b".to_owned()),
            enclosing_item_path: Some(format!("fn_{}", id.unwrap_or(1))),
            execution_mode: ExecutionMode::SingleBuildSchemata,
            not_infected: false,
        }
    }

    #[test]
    fn streaming_writer_flushes_all_seven_verdicts_and_persists_atomically() {
        let ws = tempfile::tempdir().unwrap();
        let out_rel = rel("target/turtles/outcomes.jsonl");
        let mut writer = StreamingOutcomesWriter::open(ws.path(), &out_rel).unwrap();

        let all = vec![
            make_record(Some(1), Verdict::Caught, None),
            make_record(Some(2), Verdict::Missed, None),
            make_record(Some(3), Verdict::NoCoverage, None),
            make_record(Some(4), Verdict::Timeout, None),
            make_record(Some(5), Verdict::Unviable, None),
            make_record(None, Verdict::Equivalent, Some("proved equivalent")),
            make_record(None, Verdict::Declined, Some("over cap")),
        ];

        for rec in &all {
            writer.record_outcome(rec).unwrap();
            writer.flush().unwrap();
        }
        assert_eq!(writer.records_written(), 7);
        assert!(writer.bytes_written() > 0);
        // Destination file is not visible until atomic finish().
        assert!(!ws.path().join("target/turtles/outcomes.jsonl").exists());

        let final_path = writer.finish().unwrap();
        assert_eq!(final_path, ws.path().join("target/turtles/outcomes.jsonl"));
        let loaded = read_outcomes_jsonl(fs::File::open(&final_path).unwrap()).unwrap();
        assert_eq!(loaded, all);

        // Overwriting an existing regular file succeeds atomically.
        let mut overwrite = StreamingOutcomesWriter::open(ws.path(), &out_rel).unwrap();
        overwrite.write_record(&all[0]).unwrap();
        let overwritten = overwrite.finish().unwrap();
        let reloaded = read_outcomes_jsonl(fs::File::open(overwritten).unwrap()).unwrap();
        assert_eq!(reloaded.len(), 1);
    }

    #[test]
    fn streaming_writer_drop_cleans_up_and_enforces_size_and_confinement_caps() {
        let ws = tempfile::tempdir().unwrap();
        let out_rel = rel("out/outcomes.jsonl");
        {
            let mut writer = StreamingOutcomesWriter::open(ws.path(), &out_rel).unwrap();
            writer
                .write_record(&make_record(Some(1), Verdict::Caught, None))
                .unwrap();
        }
        assert!(!ws.path().join("out/outcomes.jsonl").exists());

        // Root-level file (parent == None) succeeds.
        let root_rel = rel("root_outcomes.jsonl");
        let writer = StreamingOutcomesWriter::open(ws.path(), &root_rel).unwrap();
        let path = writer.finish().unwrap();
        assert!(path.is_file());

        // Directory at target path fails closed.
        fs::create_dir_all(ws.path().join("dir_target")).unwrap();
        assert!(matches!(
            StreamingOutcomesWriter::open(ws.path(), &rel("dir_target")),
            Err(ReportError::PathContainment(
                PathContainmentError::NotAFile { .. }
            ))
        ));

        // Line-cap and total-cap enforcement.
        let mut small_line =
            StreamingOutcomesWriter::open_with_limits(ws.path(), &out_rel, 16, 4096).unwrap();
        assert!(matches!(
            small_line.write_record(&make_record(Some(1), Verdict::Caught, None)),
            Err(ReportError::InputTooLarge { limit_bytes: 16 })
        ));
        let mut small_total =
            StreamingOutcomesWriter::open_with_limits(ws.path(), &out_rel, 4096, 32).unwrap();
        assert!(matches!(
            small_total.write_record(&make_record(Some(1), Verdict::Caught, None)),
            Err(ReportError::InputTooLarge { limit_bytes: 32 })
        ));

        // Closed temp state fails closed on write/flush/finish.
        let mut closed = StreamingOutcomesWriter::open(ws.path(), &out_rel).unwrap();
        closed.temp = None;
        assert!(matches!(
            closed.write_record(&make_record(Some(1), Verdict::Caught, None)),
            Err(ReportError::Io { .. })
        ));
        assert!(matches!(closed.flush_stream(), Err(ReportError::Io { .. })));
        assert!(matches!(closed.finish(), Err(ReportError::Io { .. })));

        // Verdict label + error mapping coverage.
        assert_eq!(verdict_label(Verdict::Declined), "declined");
        assert!(matches!(
            map_report_err_to_turtles(ReportError::Config(ConfigError::InvalidUtf8)),
            TurtlesError::Config(_)
        ));
        assert!(matches!(
            map_report_err_to_turtles(ReportError::Schema(SchemaError::InvalidUtf8)),
            TurtlesError::Schema(_)
        ));
        assert!(matches!(
            map_report_err_to_turtles(ReportError::PathContainment(
                PathContainmentError::NotFound {
                    path: "x".to_owned(),
                }
            )),
            TurtlesError::PathContainment(_)
        ));
        assert!(matches!(
            map_report_err_to_turtles(ReportError::InputTooLarge { limit_bytes: 10 }),
            TurtlesError::Schema(SchemaError::InputTooLarge { limit_bytes: 10 })
        ));
        assert!(matches!(
            map_report_err_to_turtles(ReportError::Io {
                detail: "disk".to_owned(),
            }),
            TurtlesError::Schema(SchemaError::InvariantViolation { .. })
        ));

        #[cfg(unix)]
        {
            use std::os::unix::fs::symlink;

            let outside = tempfile::tempdir().unwrap();
            let outside_file = outside.path().join("outside.jsonl");
            fs::write(&outside_file, "preserve").unwrap();
            fs::create_dir_all(ws.path().join("sym")).unwrap();
            symlink(&outside_file, ws.path().join("sym/outcomes.jsonl")).unwrap();
            assert!(matches!(
                StreamingOutcomesWriter::open(ws.path(), &rel("sym/outcomes.jsonl")),
                Err(ReportError::PathContainment(
                    PathContainmentError::SymlinkDetected { .. }
                ))
            ));
        }
    }
}
