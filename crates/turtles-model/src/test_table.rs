use std::collections::{BTreeSet, HashMap, HashSet};

use serde::{Deserialize, Serialize};

use crate::enums::{ExecutionMode, Verdict};
use crate::error::SchemaError;
use crate::ids::{CacheKey, CanonicalTestKey, Fingerprint, MutantId};
use crate::limits::{
    MAX_EXPANDED_REACHING_BYTES, MAX_EXPANDED_REACHING_ENTRIES, MAX_MUTANT_REACHING_INDICES,
    MAX_NDJSON_LINE_BYTES, MAX_TEST_TABLE_BYTES, MAX_TEST_TABLE_ENTRIES,
};
use crate::path::WorkspaceRelPath;
use crate::report::{
    MAX_JSON_NESTING_DEPTH, OUTCOME_SCHEMA_VERSION, OutcomeFieldRefs, OutcomeRecord,
    exceeds_json_depth_limit, map_parse_err, validate_outcome_fields,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ExpansionBudget {
    entries: usize,
    bytes: usize,
    max_entries: usize,
    max_bytes: usize,
}

impl Default for ExpansionBudget {
    fn default() -> Self {
        Self::new()
    }
}

impl ExpansionBudget {
    pub const fn new() -> Self {
        Self {
            entries: 0,
            bytes: 0,
            max_entries: MAX_EXPANDED_REACHING_ENTRIES,
            max_bytes: MAX_EXPANDED_REACHING_BYTES,
        }
    }

    pub const fn new_with_limits(max_entries: usize, max_bytes: usize) -> Self {
        Self {
            entries: 0,
            bytes: 0,
            max_entries,
            max_bytes,
        }
    }

    pub const fn entries_used(&self) -> usize {
        self.entries
    }

    pub const fn bytes_used(&self) -> usize {
        self.bytes
    }

    pub fn charge_test(&mut self, key: &CanonicalTestKey) -> Result<(), SchemaError> {
        let Some(next_entries) = self.entries.checked_add(1) else {
            return Err(inv_err("expanded reaching test entry count overflowed"));
        };
        if next_entries > self.max_entries {
            return Err(inv_err(format!(
                "expanded reaching test entries exceed limit of {}",
                self.max_entries
            )));
        }
        let Some(next_bytes) = self.bytes.checked_add(key.as_str().len()) else {
            return Err(inv_err("expanded reaching test byte count overflowed"));
        };
        if next_bytes > self.max_bytes {
            return Err(inv_err(format!(
                "expanded reaching test bytes exceed limit of {}",
                self.max_bytes
            )));
        }
        self.entries = next_entries;
        self.bytes = next_bytes;
        Ok(())
    }
}

#[derive(Debug, Clone, Default)]
pub struct TestNameTable {
    entries: Vec<CanonicalTestKey>,
    index: HashMap<CanonicalTestKey, u32>,
    total_bytes: usize,
}

impl PartialEq for TestNameTable {
    fn eq(&self, other: &Self) -> bool {
        self.entries == other.entries
    }
}

impl Eq for TestNameTable {}

fn validate_key(key: &CanonicalTestKey) -> Result<CanonicalTestKey, SchemaError> {
    match CanonicalTestKey::try_from(key.as_str()) {
        Ok(k) => Ok(k),
        Err(err) => Err(inv_err(format!("invalid canonical test key: {err}"))),
    }
}

fn inv_err(detail: impl Into<String>) -> SchemaError {
    SchemaError::InvariantViolation {
        detail: detail.into(),
    }
}

impl TestNameTable {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    pub const fn total_bytes(&self) -> usize {
        self.total_bytes
    }

    pub fn entries(&self) -> &[CanonicalTestKey] {
        &self.entries
    }

    pub fn index_map(&self) -> &HashMap<CanonicalTestKey, u32> {
        &self.index
    }

    pub fn get_index(&self, key: &CanonicalTestKey) -> Option<u32> {
        self.index.get(key).copied()
    }

    pub fn insert(&mut self, key: CanonicalTestKey) -> Result<u32, SchemaError> {
        if let Some(&existing) = self.index.get(&key) {
            return Ok(existing);
        }
        let validated = validate_key(&key)?;
        self.push_unique_validated(validated)
    }

    pub fn from_outcomes_sorted(outcomes: &[OutcomeRecord]) -> Result<Self, SchemaError> {
        let mut keys = BTreeSet::new();
        for record in outcomes {
            if let Some(killing) = &record.killing_test {
                keys.insert(killing.clone());
            }
            keys.extend(record.reaching_tests.iter().cloned());
        }
        Self::from_sorted_iter(keys)
    }

    pub fn from_keys_strict(keys: Vec<CanonicalTestKey>) -> Result<Self, SchemaError> {
        let mut table = Self::new();
        for key in keys {
            let validated = validate_key(&key)?;
            if table.index.contains_key(&validated) {
                return Err(inv_err("test_table contains duplicate canonical test key"));
            }
            table.push_unique_validated(validated)?;
        }
        Ok(table)
    }

    pub fn from_keys_sorted(
        keys: impl IntoIterator<Item = CanonicalTestKey>,
    ) -> Result<Self, SchemaError> {
        Self::from_sorted_iter(keys.into_iter().collect())
    }

    fn from_sorted_iter(keys: BTreeSet<CanonicalTestKey>) -> Result<Self, SchemaError> {
        let mut table = Self::new();
        for key in keys {
            table.push_unique_validated(validate_key(&key)?)?;
        }
        Ok(table)
    }

    fn push_unique_validated(&mut self, key: CanonicalTestKey) -> Result<u32, SchemaError> {
        if self.entries.len() >= MAX_TEST_TABLE_ENTRIES {
            return Err(inv_err(format!(
                "test_table exceeds maximum of {MAX_TEST_TABLE_ENTRIES} entries"
            )));
        }
        let Some(next_bytes) = self.total_bytes.checked_add(key.as_str().len()) else {
            return Err(inv_err("test_table byte size overflowed"));
        };
        if next_bytes > MAX_TEST_TABLE_BYTES {
            return Err(inv_err(format!(
                "test_table exceeds maximum of {MAX_TEST_TABLE_BYTES} bytes"
            )));
        }
        let Ok(idx) = u32::try_from(self.entries.len()) else {
            return Err(inv_err("test_table index overflowed u32"));
        };
        self.index.insert(key.clone(), idx);
        self.entries.push(key);
        self.total_bytes = next_bytes;
        Ok(idx)
    }

    pub fn append_chunk(&mut self, chunk: &TestTableChunk) -> Result<(), SchemaError> {
        chunk.validate()?;
        let Ok(expected_offset) = u32::try_from(self.entries.len()) else {
            return Err(inv_err("test_table index overflowed u32"));
        };
        if chunk.offset != expected_offset {
            return Err(inv_err(format!(
                "test_table chunk offset {} does not match expected contiguous offset {expected_offset}",
                chunk.offset
            )));
        }
        for key in &chunk.tests {
            if self.index.contains_key(key) {
                return Err(inv_err(
                    "test_table chunk contains duplicate canonical test key",
                ));
            }
            self.push_unique_validated(validate_key(key)?)?;
        }
        Ok(())
    }

    pub fn resolve(&self, idx: u32) -> Result<&CanonicalTestKey, SchemaError> {
        match self.entries.get(idx as usize) {
            Some(key) => Ok(key),
            None => Err(inv_err(format!(
                "test_table index {idx} out of range (table length {})",
                self.entries.len()
            ))),
        }
    }

    pub fn build_chunks_within_line_limit(
        &self,
        max_line_bytes: usize,
    ) -> Result<Vec<TestTableChunk>, SchemaError> {
        self.build_chunks_from_offset_within_line_limit(0, max_line_bytes)
    }

    pub fn build_chunks_from_offset_within_line_limit(
        &self,
        start_offset: usize,
        max_line_bytes: usize,
    ) -> Result<Vec<TestTableChunk>, SchemaError> {
        if start_offset > self.entries.len() {
            return Err(inv_err(format!(
                "test_table start offset {start_offset} exceeds table length {}",
                self.entries.len()
            )));
        }
        let mut chunks = Vec::new();
        let mut cursor = start_offset;
        while cursor < self.entries.len() {
            let Ok(chunk_offset) = u32::try_from(cursor) else {
                return Err(inv_err("test_table index overflowed u32"));
            };
            let header_overhead = OutcomeFileLine::TestTable(TestTableChunk {
                schema_version: OUTCOME_SCHEMA_VERSION,
                offset: chunk_offset,
                tests: Vec::new(),
            });
            let base_bytes = serde_json::to_vec(&header_overhead)
                .map_err(map_parse_err)?
                .len();

            let mut tests = Vec::new();
            let mut estimated = base_bytes;
            while cursor < self.entries.len() {
                let candidate = &self.entries[cursor];
                let entry_bytes = serde_json::to_vec(candidate).map_err(map_parse_err)?.len();
                let sep = usize::from(!tests.is_empty());
                if !tests.is_empty() && estimated + sep + entry_bytes > max_line_bytes {
                    break;
                }
                tests.push(candidate.clone());
                estimated += sep + entry_bytes;
                cursor += 1;
            }

            let mut chunk = TestTableChunk {
                schema_version: OUTCOME_SCHEMA_VERSION,
                offset: chunk_offset,
                tests,
            };
            while !chunk.tests.is_empty() {
                let encoded = serde_json::to_vec(&OutcomeFileLine::TestTable(chunk.clone()))
                    .map_err(map_parse_err)?;
                if encoded.len() <= max_line_bytes {
                    break;
                }
                if chunk.tests.len() == 1 {
                    return Err(SchemaError::InputTooLarge {
                        limit_bytes: max_line_bytes,
                    });
                }
                chunk.tests.pop();
                cursor -= 1;
            }
            chunks.push(chunk);
        }
        Ok(chunks)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct TestTableChunk {
    pub schema_version: u32,
    pub offset: u32,
    pub tests: Vec<CanonicalTestKey>,
}

impl TestTableChunk {
    pub fn validate(&self) -> Result<(), SchemaError> {
        if self.schema_version != OUTCOME_SCHEMA_VERSION {
            return Err(SchemaError::UnsupportedSchemaVersion {
                artifact: "outcomes.jsonl",
                found: self.schema_version,
                expected: OUTCOME_SCHEMA_VERSION,
            });
        }
        if self.tests.is_empty() {
            return Err(SchemaError::InvariantViolation {
                detail: "test_table chunk must contain at least one test key".to_owned(),
            });
        }
        if self.tests.len() > MAX_TEST_TABLE_ENTRIES {
            return Err(SchemaError::InvariantViolation {
                detail: format!(
                    "test_table chunk exceeds maximum of {MAX_TEST_TABLE_ENTRIES} entries"
                ),
            });
        }
        let mut seen = HashSet::with_capacity(self.tests.len());
        let mut total_bytes = 0usize;
        for key in &self.tests {
            let _ = validate_key(key)?;
            let Some(next) = total_bytes.checked_add(key.as_str().len()) else {
                return Err(inv_err("test_table chunk byte size overflowed"));
            };
            total_bytes = next;
            if total_bytes > MAX_TEST_TABLE_BYTES {
                return Err(inv_err(format!(
                    "test_table chunk exceeds maximum of {MAX_TEST_TABLE_BYTES} bytes"
                )));
            }
            if !seen.insert(key.as_str()) {
                return Err(inv_err(
                    "test_table chunk contains duplicate canonical test key",
                ));
            }
        }
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct IndexedOutcomeRecord {
    pub schema_version: u32,
    pub mutant_id: Option<MutantId>,
    pub fingerprint: Fingerprint,
    pub cache_key: Option<CacheKey>,
    pub file: WorkspaceRelPath,
    pub line: u32,
    #[serde(default)]
    pub column: Option<u32>,
    #[serde(default)]
    pub end_line: Option<u32>,
    #[serde(default)]
    pub end_column: Option<u32>,
    pub operator: String,
    pub replacement: String,
    pub verdict: Verdict,
    pub duration_ms: u64,
    #[serde(default)]
    pub killing_test_idx: Option<u32>,
    #[serde(default)]
    pub reaching_test_indices: Vec<u32>,
    pub cached: bool,
    #[serde(default)]
    pub status_reason: Option<String>,
    #[serde(default)]
    pub source_snippet: Option<String>,
    #[serde(default)]
    pub enclosing_item_path: Option<String>,
    #[serde(default)]
    pub execution_mode: ExecutionMode,
    #[serde(default)]
    pub not_infected: bool,
}

impl IndexedOutcomeRecord {
    pub fn from_outcome(
        record: &OutcomeRecord,
        index: &HashMap<CanonicalTestKey, u32>,
    ) -> Result<Self, SchemaError> {
        let killing_test_idx = match &record.killing_test {
            Some(key) => {
                let Some(&idx) = index.get(key) else {
                    return Err(inv_err("outcome killing_test is missing from test_table"));
                };
                Some(idx)
            }
            None => None,
        };
        let mut reaching_test_indices = Vec::with_capacity(record.reaching_tests.len());
        for key in &record.reaching_tests {
            let Some(&idx) = index.get(key) else {
                return Err(inv_err(
                    "outcome reaching_tests entry is missing from test_table",
                ));
            };
            reaching_test_indices.push(idx);
        }
        reaching_test_indices.sort_unstable();
        reaching_test_indices.dedup();
        if reaching_test_indices.len() > MAX_MUTANT_REACHING_INDICES {
            return Err(SchemaError::InvariantViolation {
                detail: format!(
                    "outcome reaching_test_indices exceeds maximum of {MAX_MUTANT_REACHING_INDICES}"
                ),
            });
        }
        Ok(Self {
            schema_version: record.schema_version,
            mutant_id: record.mutant_id,
            fingerprint: record.fingerprint.clone(),
            cache_key: record.cache_key.clone(),
            file: record.file.clone(),
            line: record.line,
            column: record.column,
            end_line: record.end_line,
            end_column: record.end_column,
            operator: record.operator.clone(),
            replacement: record.replacement.clone(),
            verdict: record.verdict,
            duration_ms: record.duration_ms,
            killing_test_idx,
            reaching_test_indices,
            cached: record.cached,
            status_reason: record.status_reason.clone(),
            source_snippet: record.source_snippet.clone(),
            enclosing_item_path: record.enclosing_item_path.clone(),
            execution_mode: record.execution_mode,
            not_infected: record.not_infected,
        })
    }

    pub fn without_reaching_indices(&self) -> Self {
        Self {
            reaching_test_indices: Vec::new(),
            ..self.clone()
        }
    }

    pub fn validate_core(&self) -> Result<(), SchemaError> {
        validate_outcome_fields(OutcomeFieldRefs {
            schema_version: self.schema_version,
            mutant_id: self.mutant_id,
            line: self.line,
            column: self.column,
            end_line: self.end_line,
            end_column: self.end_column,
            verdict: self.verdict,
            status_reason: self.status_reason.as_deref(),
            source_snippet: self.source_snippet.as_deref(),
            enclosing_item_path: self.enclosing_item_path.as_deref(),
            execution_mode: self.execution_mode,
            not_infected: self.not_infected,
        })?;
        if self.reaching_test_indices.len() > MAX_MUTANT_REACHING_INDICES {
            return Err(SchemaError::InvariantViolation {
                detail: format!(
                    "outcome reaching_test_indices exceeds maximum of {MAX_MUTANT_REACHING_INDICES}"
                ),
            });
        }
        if self
            .reaching_test_indices
            .windows(2)
            .any(|pair| pair[0] >= pair[1])
        {
            return Err(SchemaError::InvariantViolation {
                detail: "outcome reaching_test_indices must be strictly sorted and unique"
                    .to_owned(),
            });
        }
        Ok(())
    }

    pub fn validate_against_table(
        &self,
        table: &TestNameTable,
        budget: &mut ExpansionBudget,
    ) -> Result<(), SchemaError> {
        self.validate_core()?;
        if let Some(idx) = self.killing_test_idx {
            let _ = table.resolve(idx)?;
        }
        for &idx in &self.reaching_test_indices {
            let key = table.resolve(idx)?;
            budget.charge_test(key)?;
        }
        Ok(())
    }

    pub fn expand(
        &self,
        table: &TestNameTable,
        budget: &mut ExpansionBudget,
    ) -> Result<OutcomeRecord, SchemaError> {
        self.validate_core()?;
        let killing_test = match self.killing_test_idx {
            Some(idx) => Some(table.resolve(idx)?.clone()),
            None => None,
        };
        let mut reaching_tests = Vec::with_capacity(self.reaching_test_indices.len());
        for &idx in &self.reaching_test_indices {
            let key = table.resolve(idx)?;
            budget.charge_test(key)?;
            reaching_tests.push(key.clone());
        }
        Ok(OutcomeRecord {
            schema_version: self.schema_version,
            mutant_id: self.mutant_id,
            fingerprint: self.fingerprint.clone(),
            cache_key: self.cache_key.clone(),
            file: self.file.clone(),
            line: self.line,
            column: self.column,
            end_line: self.end_line,
            end_column: self.end_column,
            operator: self.operator.clone(),
            replacement: self.replacement.clone(),
            verdict: self.verdict,
            duration_ms: self.duration_ms,
            killing_test,
            reaching_tests,
            cached: self.cached,
            status_reason: self.status_reason.clone(),
            source_snippet: self.source_snippet.clone(),
            enclosing_item_path: self.enclosing_item_path.clone(),
            execution_mode: self.execution_mode,
            not_infected: self.not_infected,
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "record_type", rename_all = "snake_case")]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub enum OutcomeFileLine {
    TestTable(TestTableChunk),
    Outcome(Box<IndexedOutcomeRecord>),
}

impl OutcomeFileLine {
    pub fn from_json_line(line: &[u8]) -> Result<Self, SchemaError> {
        if line.len() > MAX_NDJSON_LINE_BYTES {
            return Err(SchemaError::InputTooLarge {
                limit_bytes: MAX_NDJSON_LINE_BYTES,
            });
        }
        if exceeds_json_depth_limit(line, MAX_JSON_NESTING_DEPTH) {
            return Err(SchemaError::ParseFailed {
                detail: format!("recursion limit exceeded (depth > {MAX_JSON_NESTING_DEPTH})"),
            });
        }
        let parsed: Self = serde_json::from_slice(line).map_err(map_parse_err)?;
        match &parsed {
            Self::TestTable(chunk) => chunk.validate()?,
            Self::Outcome(outcome) => outcome.validate_core()?,
        }
        Ok(parsed)
    }

    pub fn to_json_line(&self) -> Result<String, SchemaError> {
        match self {
            Self::TestTable(chunk) => chunk.validate()?,
            Self::Outcome(outcome) => outcome.validate_core()?,
        }
        let line = serde_json::to_string(self).map_err(map_parse_err)?;
        if line.len() > MAX_NDJSON_LINE_BYTES {
            return Err(SchemaError::InputTooLarge {
                limit_bytes: MAX_NDJSON_LINE_BYTES,
            });
        }
        Ok(line)
    }
}

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
mod tests {
    use super::*;

    fn tkey(name: &str) -> CanonicalTestKey {
        CanonicalTestKey::from_parts("demo", "lib", "demo", name).unwrap()
    }

    fn sample_outcome(id: u32, killing: Option<&str>, reaching: &[&str]) -> OutcomeRecord {
        OutcomeRecord {
            schema_version: OUTCOME_SCHEMA_VERSION,
            mutant_id: Some(MutantId::try_from(id).unwrap()),
            fingerprint: Fingerprint::try_from("a".repeat(64)).unwrap(),
            cache_key: None,
            file: WorkspaceRelPath::try_from("src/lib.rs").unwrap(),
            line: id,
            column: Some(1),
            end_line: Some(id),
            end_column: Some(5),
            operator: "+".to_owned(),
            replacement: "-".to_owned(),
            verdict: if killing.is_some() {
                Verdict::Caught
            } else {
                Verdict::Missed
            },
            duration_ms: 5,
            killing_test: killing.map(tkey),
            reaching_tests: reaching.iter().map(|n| tkey(n)).collect(),
            cached: false,
            status_reason: None,
            source_snippet: Some("a + b".to_owned()),
            enclosing_item_path: Some("add".to_owned()),
            execution_mode: ExecutionMode::SingleBuildSchemata,
            not_infected: false,
        }
    }

    #[test]
    fn test_name_table_builds_contiguous_64kib_chunks_and_roundtrips() {
        let reaching: Vec<String> = (0..1_500)
            .map(|i| format!("suite::very_long_test_name_for_chunking_check_{i:04}"))
            .collect();
        let reaching_refs: Vec<&str> = reaching.iter().map(String::as_str).collect();
        let rec = sample_outcome(1, Some(reaching_refs[0]), &reaching_refs);

        let table = TestNameTable::from_outcomes_sorted(std::slice::from_ref(&rec)).unwrap();
        assert_eq!(table.len(), 1_500);

        let chunks = table
            .build_chunks_within_line_limit(MAX_NDJSON_LINE_BYTES)
            .unwrap();
        assert!(chunks.len() >= 2);

        let mut rebuilt = TestNameTable::new();
        for chunk in &chunks {
            let line = OutcomeFileLine::TestTable(chunk.clone())
                .to_json_line()
                .unwrap();
            assert!(line.len() <= MAX_NDJSON_LINE_BYTES);
            let OutcomeFileLine::TestTable(decoded) =
                OutcomeFileLine::from_json_line(line.as_bytes()).unwrap()
            else {
                panic!("expected test_table line");
            };
            rebuilt.append_chunk(&decoded).unwrap();
        }
        assert_eq!(rebuilt, table);

        let indexed = IndexedOutcomeRecord::from_outcome(&rec, table.index_map()).unwrap();
        let line = OutcomeFileLine::Outcome(Box::new(indexed))
            .to_json_line()
            .unwrap();
        assert!(line.len() <= MAX_NDJSON_LINE_BYTES);
        let OutcomeFileLine::Outcome(decoded_outcome) =
            OutcomeFileLine::from_json_line(line.as_bytes()).unwrap()
        else {
            panic!("expected outcome line");
        };
        let mut budget = ExpansionBudget::new();
        let expanded = decoded_outcome.expand(&rebuilt, &mut budget).unwrap();
        assert_eq!(budget.entries_used(), 1_500);
        assert_eq!(expanded.killing_test, rec.killing_test);
        assert_eq!(expanded.reaching_tests.len(), 1_500);
    }

    #[test]
    fn test_table_and_outcome_reject_invalid_offsets_duplicates_indices_and_budgets() {
        let mut table = TestNameTable::new();
        let bad_offset = TestTableChunk {
            schema_version: OUTCOME_SCHEMA_VERSION,
            offset: 1,
            tests: vec![tkey("a")],
        };
        assert!(table.append_chunk(&bad_offset).is_err());

        let empty_chunk = TestTableChunk {
            schema_version: OUTCOME_SCHEMA_VERSION,
            offset: 0,
            tests: vec![],
        };
        assert!(table.append_chunk(&empty_chunk).is_err());

        let chunk = TestTableChunk {
            schema_version: OUTCOME_SCHEMA_VERSION,
            offset: 0,
            tests: vec![tkey("a"), tkey("b")],
        };
        table.append_chunk(&chunk).unwrap();

        let dup_chunk = TestTableChunk {
            schema_version: OUTCOME_SCHEMA_VERSION,
            offset: 2,
            tests: vec![tkey("a")],
        };
        assert!(table.append_chunk(&dup_chunk).is_err());

        let rec = sample_outcome(1, Some("a"), &["a", "b"]);
        let mut indexed = IndexedOutcomeRecord::from_outcome(&rec, table.index_map()).unwrap();

        indexed.reaching_test_indices = vec![1, 0];
        let mut budget = ExpansionBudget::new();
        assert!(indexed.validate_against_table(&table, &mut budget).is_err());

        indexed.reaching_test_indices = vec![0, 0];
        assert!(indexed.validate_against_table(&table, &mut budget).is_err());

        indexed.reaching_test_indices = vec![2];
        assert!(indexed.validate_against_table(&table, &mut budget).is_err());

        indexed.reaching_test_indices = vec![0, 1];
        indexed.killing_test_idx = Some(9);
        assert!(indexed.validate_against_table(&table, &mut budget).is_err());

        indexed.killing_test_idx = Some(0);
        let mut tiny_budget = ExpansionBudget::new_with_limits(1, 1024);
        assert!(
            indexed
                .validate_against_table(&table, &mut tiny_budget)
                .is_err()
        );

        let mut tiny_bytes = ExpansionBudget::new_with_limits(10, 4);
        assert!(
            indexed
                .validate_against_table(&table, &mut tiny_bytes)
                .is_err()
        );
    }

    #[test]
    fn outcome_file_line_rejects_unknown_fields_and_depth_limit() {
        let rec = sample_outcome(1, Some("a"), &[]);
        let table = TestNameTable::from_outcomes_sorted(std::slice::from_ref(&rec)).unwrap();
        let indexed = IndexedOutcomeRecord::from_outcome(&rec, table.index_map()).unwrap();
        let mut obj: serde_json::Value =
            serde_json::to_value(OutcomeFileLine::Outcome(Box::new(indexed))).unwrap();
        obj.as_object_mut()
            .unwrap()
            .insert("trace_id".to_owned(), serde_json::json!("abc"));
        let raw = serde_json::to_vec(&obj).unwrap();
        assert!(OutcomeFileLine::from_json_line(&raw).is_err());

        let deep = format!("{}{}", "[".repeat(140), "]".repeat(140));
        assert!(OutcomeFileLine::from_json_line(deep.as_bytes()).is_err());

        let oversized = vec![b' '; MAX_NDJSON_LINE_BYTES + 1];
        assert!(matches!(
            OutcomeFileLine::from_json_line(&oversized),
            Err(SchemaError::InputTooLarge {
                limit_bytes: MAX_NDJSON_LINE_BYTES
            })
        ));
    }
}
