use std::collections::BTreeSet;
use std::io::Read;

use tracing::warn;
use turtles_model::{
    ExpansionBudget, IndexedOutcomeRecord, MAX_JSON_NESTING_DEPTH, MAX_NDJSON_LINE_BYTES,
    MAX_OUTCOMES_JSONL_BYTES, OutcomeFileLine, OutcomeRecord, SchemaError, TestNameTable,
    exceeds_json_depth_limit, read_bounded,
};

use crate::ReportError;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IndexedOutcomesFile {
    pub test_table: TestNameTable,
    pub outcomes: Vec<IndexedOutcomeRecord>,
}

impl IndexedOutcomesFile {
    pub fn expand_all(&self) -> Result<Vec<OutcomeRecord>, ReportError> {
        let mut budget = ExpansionBudget::new();
        let mut expanded = Vec::with_capacity(self.outcomes.len());
        for record in &self.outcomes {
            expanded.push(record.expand(&self.test_table, &mut budget)?);
        }
        Ok(expanded)
    }
}

pub fn read_indexed_outcomes_jsonl<R: Read>(reader: R) -> Result<IndexedOutcomesFile, ReportError> {
    let bytes = read_bounded(reader, MAX_OUTCOMES_JSONL_BYTES)?;
    let mut test_table = TestNameTable::new();
    let mut outcomes = Vec::new();
    let mut budget = ExpansionBudget::new();

    for raw_line in bytes.split(|&b| b == b'\n') {
        let line = raw_line.strip_suffix(b"\r").unwrap_or(raw_line);
        if line.is_empty() {
            continue;
        }
        if line.len() > MAX_NDJSON_LINE_BYTES {
            return Err(ReportError::InputTooLarge {
                limit_bytes: MAX_NDJSON_LINE_BYTES,
            });
        }
        if exceeds_json_depth_limit(line, MAX_JSON_NESTING_DEPTH) {
            return Err(ReportError::DepthLimitExceeded {
                artifact: "outcomes.jsonl",
                max_depth: MAX_JSON_NESTING_DEPTH,
            });
        }
        let parsed = OutcomeFileLine::from_json_line(line)?;
        match parsed {
            OutcomeFileLine::TestTable(chunk) => {
                test_table.append_chunk(&chunk)?;
            }
            OutcomeFileLine::Outcome(record) => {
                record.validate_against_table(&test_table, &mut budget)?;
                outcomes.push(*record);
            }
        }
    }

    Ok(IndexedOutcomesFile {
        test_table,
        outcomes,
    })
}

pub fn read_outcomes_jsonl<R: Read>(reader: R) -> Result<Vec<OutcomeRecord>, ReportError> {
    read_indexed_outcomes_jsonl(reader)?.expand_all()
}

pub fn encode_indexed_outcomes_jsonl_within(
    table: &TestNameTable,
    outcomes: &[IndexedOutcomeRecord],
    max_bytes: usize,
) -> Result<Vec<u8>, ReportError> {
    if outcomes.is_empty() {
        return Ok(Vec::new());
    }

    let mut ordered: Vec<&IndexedOutcomeRecord> = outcomes.iter().collect();
    ordered.sort_by(|a, b| {
        a.fingerprint
            .cmp(&b.fingerprint)
            .then(a.mutant_id.cmp(&b.mutant_id))
    });

    let has_reaching = ordered.iter().any(|r| !r.reaching_test_indices.is_empty());

    match try_encode_indexed(table, &ordered) {
        Ok(bytes) if bytes.len() <= max_bytes || !has_reaching => return Ok(bytes),
        Ok(_) => {}
        Err(err) if !has_reaching => return Err(err),
        Err(_) => {}
    }

    warn!(
        artifact = "outcomes.jsonl",
        "outcomes.jsonl would exceed {max_bytes} bytes with its reaching tests and is written without them; run with --export-v2 to get them as coveredBy"
    );

    let (compact_table, compact_outcomes) = compact_killing_tests_only(table, &ordered)?;
    let compact_refs: Vec<&IndexedOutcomeRecord> = compact_outcomes.iter().collect();
    try_encode_indexed(&compact_table, &compact_refs)
}

pub fn encode_outcomes_jsonl(outcomes: &[OutcomeRecord]) -> Result<Vec<u8>, ReportError> {
    if outcomes.is_empty() {
        return Ok(Vec::new());
    }
    let table = TestNameTable::from_outcomes_sorted(outcomes)?;
    let mut indexed = Vec::with_capacity(outcomes.len());
    for record in outcomes {
        indexed.push(IndexedOutcomeRecord::from_outcome(
            record,
            table.index_map(),
        )?);
    }
    indexed.sort_by(|a, b| {
        a.fingerprint
            .cmp(&b.fingerprint)
            .then(a.mutant_id.cmp(&b.mutant_id))
    });
    let refs: Vec<&IndexedOutcomeRecord> = indexed.iter().collect();
    try_encode_indexed(&table, &refs)
}

pub fn encode_outcomes_jsonl_within(
    outcomes: &[OutcomeRecord],
    max_bytes: usize,
) -> Result<Vec<u8>, ReportError> {
    if outcomes.is_empty() {
        return Ok(Vec::new());
    }
    let has_reaching = outcomes.iter().any(|r| !r.reaching_tests.is_empty());
    let attempt = (|| -> Result<Vec<u8>, ReportError> {
        let table = TestNameTable::from_outcomes_sorted(outcomes)?;
        let mut indexed = Vec::with_capacity(outcomes.len());
        for record in outcomes {
            indexed.push(IndexedOutcomeRecord::from_outcome(
                record,
                table.index_map(),
            )?);
        }
        indexed.sort_by(|a, b| {
            a.fingerprint
                .cmp(&b.fingerprint)
                .then(a.mutant_id.cmp(&b.mutant_id))
        });
        let refs: Vec<&IndexedOutcomeRecord> = indexed.iter().collect();
        try_encode_indexed(&table, &refs)
    })();

    match attempt {
        Ok(bytes) if bytes.len() <= max_bytes || !has_reaching => return Ok(bytes),
        Ok(_) => {}
        Err(err) if !has_reaching => return Err(err),
        Err(_) => {}
    }

    warn!(
        artifact = "outcomes.jsonl",
        "outcomes.jsonl would exceed {max_bytes} bytes with its reaching tests and is written without them; run with --export-v2 to get them as coveredBy"
    );

    let without_lists: Vec<OutcomeRecord> =
        outcomes.iter().map(crate::without_reaching_tests).collect();
    encode_outcomes_jsonl(&without_lists)
}

fn try_encode_indexed(
    table: &TestNameTable,
    ordered: &[&IndexedOutcomeRecord],
) -> Result<Vec<u8>, ReportError> {
    let chunks = table
        .build_chunks_within_line_limit(MAX_NDJSON_LINE_BYTES)
        .map_err(map_schema_err)?;
    let mut buf = Vec::new();
    for chunk in chunks {
        let line = OutcomeFileLine::TestTable(chunk)
            .to_json_line()
            .map_err(map_schema_err)?;
        buf.extend_from_slice(line.as_bytes());
        buf.push(b'\n');
    }
    for record in ordered {
        let line = OutcomeFileLine::Outcome(Box::new((*record).clone()))
            .to_json_line()
            .map_err(map_schema_err)?;
        buf.extend_from_slice(line.as_bytes());
        buf.push(b'\n');
    }
    Ok(buf)
}

fn compact_killing_tests_only(
    table: &TestNameTable,
    ordered: &[&IndexedOutcomeRecord],
) -> Result<(TestNameTable, Vec<IndexedOutcomeRecord>), ReportError> {
    let mut keys = BTreeSet::new();
    for record in ordered {
        if let Some(idx) = record.killing_test_idx {
            keys.insert(table.resolve(idx)?.clone());
        }
    }
    let compact_table = TestNameTable::from_keys_sorted(keys)?;
    let mut compact_outcomes = Vec::with_capacity(ordered.len());
    for record in ordered {
        let killing_test_idx = match record.killing_test_idx {
            Some(old_idx) => {
                let key = table.resolve(old_idx)?;
                compact_table.get_index(key)
            }
            None => None,
        };
        compact_outcomes.push(IndexedOutcomeRecord {
            killing_test_idx,
            reaching_test_indices: Vec::new(),
            ..(*record).clone()
        });
    }
    Ok((compact_table, compact_outcomes))
}

fn map_schema_err(err: SchemaError) -> ReportError {
    match err {
        SchemaError::InputTooLarge { limit_bytes } => ReportError::InputTooLarge { limit_bytes },
        other => ReportError::Schema(other),
    }
}

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
mod tests {
    use super::*;
    use turtles_model::{
        CanonicalTestKey, ExecutionMode, Fingerprint, MutantId, OUTCOME_SCHEMA_VERSION, Verdict,
        WorkspaceRelPath,
    };

    #[test]
    fn encode_indexed_outcomes_within_compacts_to_killing_tests_when_over_budget() {
        let k0 = CanonicalTestKey::from_parts("demo", "lib", "demo", "t_kill").unwrap();
        let k1 = CanonicalTestKey::from_parts("demo", "lib", "demo", "t_reach_only").unwrap();
        let table = TestNameTable::from_keys_strict(vec![k0.clone(), k1]).unwrap();
        let rec = IndexedOutcomeRecord {
            schema_version: OUTCOME_SCHEMA_VERSION,
            mutant_id: Some(MutantId::try_from(1).unwrap()),
            fingerprint: Fingerprint::try_from("a".repeat(64)).unwrap(),
            cache_key: None,
            file: WorkspaceRelPath::try_from("src/lib.rs").unwrap(),
            line: 1,
            column: Some(1),
            end_line: Some(1),
            end_column: Some(5),
            operator: "+".to_owned(),
            replacement: "-".to_owned(),
            verdict: Verdict::Caught,
            duration_ms: 5,
            killing_test_idx: Some(0),
            reaching_test_indices: vec![0, 1],
            cached: false,
            status_reason: None,
            source_snippet: Some("a + b".to_owned()),
            enclosing_item_path: Some("add".to_owned()),
            execution_mode: ExecutionMode::SingleBuildSchemata,
            not_infected: false,
        };
        let encoded = encode_indexed_outcomes_jsonl_within(&table, &[rec], 10).unwrap();
        let decoded = read_indexed_outcomes_jsonl(encoded.as_slice()).unwrap();
        assert_eq!(decoded.test_table.entries(), &[k0]);
        assert_eq!(decoded.outcomes.len(), 1);
        assert_eq!(decoded.outcomes[0].killing_test_idx, Some(0));
        assert!(decoded.outcomes[0].reaching_test_indices.is_empty());
    }
}
