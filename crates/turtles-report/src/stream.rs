//! Streaming, confined, atomic UTF-8 NDJSON outcomes writer implementing
//! [`turtles_model::OutcomeSink`].

use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};

use tempfile::NamedTempFile;
use tracing::info_span;
use turtles_model::{
    IndexedOutcomeRecord, MAX_OUTCOMES_JSONL_BYTES, OutcomeFileLine, OutcomeRecord, OutcomeSink,
    PathContainmentError, SchemaError, TestNameTable, TurtlesError, Verdict, WorkspaceRelPath,
    create_confined_dir_all, validate_confined_dir_root, validate_no_symlink_components,
    validate_parent_no_symlink_components,
};

use crate::{ReportError, map_io_err, map_persist_err, without_reaching_tests};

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
/// The lines lack `reaching_tests`: [`crate::finalize_streamed_run_artifacts_atomic`] discards this
/// file and writes the canonical one, which holds the lists if they fit.
///
/// Dropping a writer without calling `finish()` automatically removes the staged temporary file
/// without modifying any pre-existing destination file.
pub struct StreamingOutcomesWriter {
    parent_dir: PathBuf,
    file_name: String,
    output_path: WorkspaceRelPath,
    temp: Option<NamedTempFile>,
    test_table: TestNameTable,
    next_emitted_offset: usize,
    bytes_written: usize,
    records_written: u64,
    max_total_bytes: usize,
}

impl StreamingOutcomesWriter {
    pub fn open(workspace_root: &Path, rel_path: &WorkspaceRelPath) -> Result<Self, ReportError> {
        Self::open_with_limit(workspace_root, rel_path, MAX_OUTCOMES_JSONL_BYTES)
    }

    pub(crate) fn open_with_limit(
        workspace_root: &Path,
        rel_path: &WorkspaceRelPath,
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
            test_table: TestNameTable::new(),
            next_emitted_offset: 0,
            bytes_written: 0,
            records_written: 0,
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

        let stripped = without_reaching_tests(record);
        let mut pending_lines = Vec::new();
        let mut new_key_to_insert = None;
        let killing_idx = match &stripped.killing_test {
            Some(killing) => match self.test_table.get_index(killing) {
                Some(idx) => Some(idx),
                None => {
                    new_key_to_insert = Some(killing.clone());
                    Some(u32::try_from(self.test_table.len()).map_err(|_| {
                        ReportError::Schema(SchemaError::InvariantViolation {
                            detail: "test_table index overflowed u32".to_owned(),
                        })
                    })?)
                }
            },
            None => None,
        };
        if let Some(new_key) = &new_key_to_insert {
            let chunk = turtles_model::TestTableChunk {
                schema_version: turtles_model::OUTCOME_SCHEMA_VERSION,
                offset: u32::try_from(self.next_emitted_offset).map_err(|_| {
                    ReportError::Schema(SchemaError::InvariantViolation {
                        detail: "test_table index overflowed u32".to_owned(),
                    })
                })?,
                tests: vec![new_key.clone()],
            };
            pending_lines.push(OutcomeFileLine::TestTable(chunk).to_json_line()?);
        }
        let indexed = IndexedOutcomeRecord {
            schema_version: stripped.schema_version,
            mutant_id: stripped.mutant_id,
            fingerprint: stripped.fingerprint,
            cache_key: stripped.cache_key,
            file: stripped.file,
            line: stripped.line,
            column: stripped.column,
            end_line: stripped.end_line,
            end_column: stripped.end_column,
            operator: stripped.operator,
            replacement: stripped.replacement,
            verdict: stripped.verdict,
            duration_ms: stripped.duration_ms,
            killing_test_idx: killing_idx,
            reaching_test_indices: Vec::new(),
            cached: stripped.cached,
            status_reason: stripped.status_reason,
            source_snippet: stripped.source_snippet,
            enclosing_item_path: stripped.enclosing_item_path,
            execution_mode: stripped.execution_mode,
            not_infected: stripped.not_infected,
        };
        pending_lines.push(OutcomeFileLine::Outcome(Box::new(indexed)).to_json_line()?);

        let added_bytes: usize = pending_lines.iter().map(|l| l.len() + 1).sum();
        let next_total = self.bytes_written.saturating_add(added_bytes);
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
        for line in &pending_lines {
            file.write_all(line.as_bytes()).map_err(map_io_err)?;
            file.write_all(b"\n").map_err(map_io_err)?;
        }
        file.flush().map_err(map_io_err)?;

        if let Some(new_key) = new_key_to_insert {
            let _ = self.test_table.insert(new_key)?;
            self.next_emitted_offset = self.test_table.len();
        }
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
        CanonicalTestKey, ConfigError, ExecutionMode, Fingerprint, MAX_NDJSON_LINE_BYTES, MutantId,
        OUTCOME_SCHEMA_VERSION, OutcomeRecord, OutcomeSink, PathContainmentError, SchemaError,
        TurtlesError, Verdict, WorkspaceRelPath,
    };

    use super::{StreamingOutcomesWriter, map_report_err_to_turtles, verdict_label};
    use crate::{
        ReportError, encode_outcomes_jsonl, encode_outcomes_jsonl_within, read_outcomes_jsonl,
        write_outcomes_jsonl_atomic,
    };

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

    fn without_lists(mut records: Vec<OutcomeRecord>) -> Vec<OutcomeRecord> {
        for record in &mut records {
            record.reaching_tests.clear();
        }
        records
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
        assert_eq!(loaded, without_lists(all.clone()));

        // Overwriting an existing regular file succeeds atomically.
        let mut overwrite = StreamingOutcomesWriter::open(ws.path(), &out_rel).unwrap();
        overwrite.write_record(&all[0]).unwrap();
        let overwritten = overwrite.finish().unwrap();
        let reloaded = read_outcomes_jsonl(fs::File::open(overwritten).unwrap()).unwrap();
        assert_eq!(reloaded.len(), 1);
    }

    #[test]
    fn outcomes_keep_a_reaching_test_list_longer_than_64_kib() {
        let ws = tempfile::tempdir().unwrap();
        let out_rel = rel("target/turtles/outcomes.jsonl");
        let mut record = make_record(Some(1), Verdict::Caught, None);
        record.reaching_tests = (0..4_000)
            .map(|n| CanonicalTestKey::try_from(format!("demo::tests::reaches_it_{n:04}")).unwrap())
            .collect();

        let mut writer = StreamingOutcomesWriter::open(ws.path(), &out_rel).unwrap();
        writer.write_record(&record).unwrap();
        writer.finish().unwrap();
        write_outcomes_jsonl_atomic(ws.path(), &out_rel, std::slice::from_ref(&record)).unwrap();
        let file = fs::File::open(ws.path().join(out_rel.as_str())).unwrap();
        let raw_text = fs::read_to_string(ws.path().join(out_rel.as_str())).unwrap();
        for line in raw_text.lines() {
            assert!(
                line.len() <= MAX_NDJSON_LINE_BYTES,
                "v4 outcomes line exceeded 64 KiB: {}",
                line.len()
            );
        }
        assert_eq!(read_outcomes_jsonl(file).unwrap(), vec![record]);
    }

    #[test]
    fn outcomes_over_the_size_limit_keep_every_verdict_without_reaching_tests() {
        let records = [
            make_record(Some(1), Verdict::Caught, None),
            make_record(Some(2), Verdict::Missed, None),
        ];
        let without_tests = without_lists(records.to_vec());
        let full = encode_outcomes_jsonl(&records).unwrap();

        // The final file of a run: all lists or none.
        let fits = encode_outcomes_jsonl_within(&records, full.len()).unwrap();
        assert_eq!(read_outcomes_jsonl(fits.as_slice()).unwrap(), records);
        let over = encode_outcomes_jsonl(&without_tests).unwrap();
        for limit in [full.len() - 1, 1] {
            let encoded = encode_outcomes_jsonl_within(&records, limit).unwrap();
            assert_eq!(encoded, over);
        }

        // The staged file of a run in progress needs no room for the lists.
        let ws = tempfile::tempdir().unwrap();
        let mut writer =
            StreamingOutcomesWriter::open_with_limit(ws.path(), &rel("outcomes.jsonl"), over.len())
                .unwrap();
        for record in &records {
            writer.write_record(record).unwrap();
        }
        assert_eq!(writer.bytes_written(), over.len());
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

        // Total-cap enforcement.
        let mut small_total =
            StreamingOutcomesWriter::open_with_limit(ws.path(), &out_rel, 32).unwrap();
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
