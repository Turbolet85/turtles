use std::collections::BTreeSet;

use serde::{Deserialize, Serialize};
use serde_json::Value as JsonValue;

use crate::config::resolve_active_operator_families;
use crate::enums::{ExecutionMode, OperatorFamily, Verdict};
use crate::error::SchemaError;
use crate::ids::{CacheKey, CanonicalTestKey, Fingerprint, MAX_CANONICAL_TEST_KEY_BYTES, MutantId};
use crate::limits::{
    MAX_COMPILED_SCRATCH_BINARIES, MAX_ENCLOSING_ITEM_PATH_BYTES, MAX_MUTANT_REACHING_INDICES,
    MAX_REACH_FILE_BYTES, MAX_SOURCE_SNIPPET_BYTES, MAX_TEST_TABLE_ENTRIES,
};
use crate::path::WorkspaceRelPath;
use crate::report::{
    BaselineSummary, ConstFallbackSummary, MAX_JSON_NESTING_DEPTH, SkipsByCategory,
    UserExclusionSummary, WeakMutationSummary, exceeds_json_depth_limit, map_parse_err,
};
use crate::test_table::{ExpansionBudget, IndexedOutcomeRecord, TestNameTable};

pub const WARM_INDEX_SCHEMA_VERSION: u32 = 8;

fn is_control_char(c: char) -> bool {
    let code = u32::from(c);
    code < 0x20 || code == 0x7f || (0x80..=0x9f).contains(&code)
}

fn is_false(value: &bool) -> bool {
    !*value
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct WarmCompiledBinaryWire {
    pub rel_path: WorkspaceRelPath,
    pub blake3: CacheKey,
    pub byte_len: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct WarmDiscoveredTestWire {
    pub test_idx: u32,
    pub package_name: String,
    pub executable_idx: u32,
    pub member_dir_rel: WorkspaceRelPath,
    pub test_name: String,
    pub baseline_duration_ms: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct WarmCompiledScratchWire {
    pub slot_key: CacheKey,
    pub scratch_subdir: WorkspaceRelPath,
    pub workspace_rel_in_scratch: WorkspaceRelPath,
    pub binaries: Vec<WarmCompiledBinaryWire>,
    pub discovered_tests: Vec<WarmDiscoveredTestWire>,
}

impl WarmCompiledScratchWire {
    fn validate(&self, table_len: usize) -> Result<BTreeSet<u32>, &'static str> {
        let subdir = self.scratch_subdir.as_str();
        if subdir.contains('/') || !subdir.starts_with("turtles-scratch-") {
            return Err("invalid_field");
        }
        if self.binaries.is_empty() || self.binaries.len() > MAX_COMPILED_SCRATCH_BINARIES {
            return Err("invalid_field");
        }
        let mut seen_binaries = BTreeSet::new();
        for binary in &self.binaries {
            let rel = binary.rel_path.as_str();
            if binary.byte_len == 0 || !rel.starts_with("target/") || !seen_binaries.insert(rel) {
                return Err("invalid_field");
            }
        }
        if self.discovered_tests.is_empty() || self.discovered_tests.len() > MAX_TEST_TABLE_ENTRIES
        {
            return Err("invalid_field");
        }
        let ws_prefix = format!("{}/", self.workspace_rel_in_scratch.as_str());
        let mut covered_indices = BTreeSet::new();
        let mut prev_idx: Option<u32> = None;
        for test in &self.discovered_tests {
            if let Some(prev) = prev_idx
                && test.test_idx <= prev
            {
                return Err("invalid_field");
            }
            prev_idx = Some(test.test_idx);
            if (test.test_idx as usize) >= table_len
                || (test.executable_idx as usize) >= self.binaries.len()
            {
                return Err("invalid_field");
            }
            if test.package_name.is_empty()
                || test.package_name.len() > MAX_CANONICAL_TEST_KEY_BYTES
                || test.package_name.chars().any(is_control_char)
                || test.test_name.is_empty()
                || test.test_name.len() > MAX_CANONICAL_TEST_KEY_BYTES
                || test.test_name.chars().any(is_control_char)
            {
                return Err("invalid_field");
            }
            let member = test.member_dir_rel.as_str();
            if member != self.workspace_rel_in_scratch.as_str() && !member.starts_with(&ws_prefix) {
                return Err("invalid_field");
            }
            covered_indices.insert(test.test_idx);
        }
        Ok(covered_indices)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct WarmViableMutantWire {
    pub mutant_id: MutantId,
    pub fingerprint: Fingerprint,
    pub package: String,
    pub file: WorkspaceRelPath,
    pub byte_start: usize,
    pub byte_end: usize,
    pub line: u32,
    pub column: Option<u32>,
    pub end_line: Option<u32>,
    pub end_column: Option<u32>,
    pub operator: String,
    pub replacement: String,
    pub source_snippet: String,
    pub enclosing_item_path: String,
    pub reaching_test_indices: Vec<u32>,
    pub reaching_test_packages: Vec<String>,
    pub execution_mode: ExecutionMode,
    pub not_infected: bool,
    #[serde(default, skip_serializing_if = "is_false")]
    pub uncached_transient: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct WarmRunSnapshotWire {
    pub schema_version: u32,
    pub cache_format_version: u32,
    pub turtles_version: String,
    pub skip_rule_version: u32,
    pub report_schema_version: u32,
    pub scope_key: CacheKey,
    pub rustc_version_verbose: String,
    pub target_triple: String,
    pub cargo_profile: String,
    pub sorted_cargo_features: Vec<String>,
    pub all_features: bool,
    pub no_default_features: bool,
    pub test_packages: Vec<String>,
    pub test_workspace: bool,
    pub operators: Vec<OperatorFamily>,
    pub exclude_operators: Vec<OperatorFamily>,
    pub execution_mode: ExecutionMode,
    pub weak_mutation_enabled: bool,
    pub test_targets: Vec<String>,
    #[serde(default)]
    pub test_lib: bool,
    pub manifest_path: Option<WorkspaceRelPath>,
    pub extra_sibling_assets: Vec<String>,
    pub mirrored_sibling_assets_blake3: CacheKey,
    pub encoded_rustflags_blake3: CacheKey,
    pub has_lockfile: bool,
    pub cargo_lock_blake3: CacheKey,
    pub combined_sources_blake3: CacheKey,
    pub diff_scoped: bool,
    pub baseline_summary: BaselineSummary,
    pub skips_by_category: SkipsByCategory,
    pub excluded_inline_test_items: u64,
    #[serde(default)]
    pub user_exclusions: UserExclusionSummary,
    pub const_fallback: ConstFallbackSummary,
    pub weak_mutation: WeakMutationSummary,
    pub test_table: Vec<CanonicalTestKey>,
    pub unviable_outcomes: Vec<IndexedOutcomeRecord>,
    pub equivalent_outcomes: Vec<IndexedOutcomeRecord>,
    pub viable_mutants: Vec<WarmViableMutantWire>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub compiled_scratch: Option<WarmCompiledScratchWire>,
}

impl WarmRunSnapshotWire {
    pub fn validate(&self) -> Result<(), &'static str> {
        if self.schema_version != WARM_INDEX_SCHEMA_VERSION {
            return Err("unsupported_schema_version");
        }
        if self.turtles_version.is_empty()
            || self.rustc_version_verbose.is_empty()
            || self.target_triple.is_empty()
            || self.cargo_profile.is_empty()
        {
            return Err("invalid_field");
        }
        resolve_active_operator_families(&self.operators, &self.exclude_operators)
            .map_err(|_| "invalid_field")?;
        if self.weak_mutation.enabled != self.weak_mutation_enabled
            || self.weak_mutation.validate().is_err()
        {
            return Err("invalid_field");
        }

        let table = TestNameTable::from_keys_strict(self.test_table.clone())
            .map_err(|_| "invalid_field")?;
        let mut budget = ExpansionBudget::new();

        for rec in &self.unviable_outcomes {
            if rec.verdict != Verdict::Unviable
                || rec.validate_against_table(&table, &mut budget).is_err()
            {
                return Err("invalid_field");
            }
        }
        for rec in &self.equivalent_outcomes {
            if rec.verdict != Verdict::Equivalent
                || rec.validate_against_table(&table, &mut budget).is_err()
            {
                return Err("invalid_field");
            }
        }

        let covered_test_indices = match &self.compiled_scratch {
            Some(compiled) => Some(compiled.validate(table.len())?),
            None => None,
        };

        let mut seen_ids = BTreeSet::new();
        for mutant in &self.viable_mutants {
            if !seen_ids.insert(mutant.mutant_id) {
                return Err("duplicate_mutant_id");
            }
            if mutant.package.is_empty()
                || mutant.operator.is_empty()
                || mutant.byte_end < mutant.byte_start
                || mutant.line == 0
                || mutant.source_snippet.len() > MAX_SOURCE_SNIPPET_BYTES
                || mutant.source_snippet.chars().any(is_control_char)
                || mutant.enclosing_item_path.len() > MAX_ENCLOSING_ITEM_PATH_BYTES
                || mutant.enclosing_item_path.chars().any(is_control_char)
                || (mutant.not_infected
                    && mutant.execution_mode != ExecutionMode::SingleBuildSchemata)
            {
                return Err("invalid_field");
            }
            if mutant.reaching_test_indices.len() > MAX_MUTANT_REACHING_INDICES
                || mutant
                    .reaching_test_indices
                    .windows(2)
                    .any(|pair| pair[0] >= pair[1])
            {
                return Err("invalid_field");
            }
            for &idx in &mutant.reaching_test_indices {
                let key = table.resolve(idx).map_err(|_| "invalid_field")?;
                budget.charge_test(key).map_err(|_| "invalid_field")?;
                if let Some(covered) = &covered_test_indices
                    && mutant.uncached_transient
                    && mutant.execution_mode == ExecutionMode::SingleBuildSchemata
                    && !covered.contains(&idx)
                {
                    return Err("invalid_field");
                }
            }
        }
        Ok(())
    }

    pub fn to_json_bytes(&self) -> Result<Vec<u8>, SchemaError> {
        let too_large = || SchemaError::InputTooLarge {
            limit_bytes: MAX_REACH_FILE_BYTES,
        };
        let table_bytes: usize = self
            .test_table
            .iter()
            .map(|k| k.as_str().len().saturating_add(3))
            .sum();
        let index_bytes: usize = self
            .viable_mutants
            .iter()
            .map(|m| m.reaching_test_indices.len().saturating_mul(2))
            .chain(
                self.unviable_outcomes
                    .iter()
                    .chain(self.equivalent_outcomes.iter())
                    .map(|o| o.reaching_test_indices.len().saturating_mul(2)),
            )
            .sum();
        if table_bytes.saturating_add(index_bytes) > MAX_REACH_FILE_BYTES {
            return Err(too_large());
        }
        self.validate()
            .map_err(|reason| SchemaError::InvariantViolation {
                detail: format!("invalid warm snapshot: {reason}"),
            })?;
        let mut bytes = serde_json::to_vec(self).map_err(map_parse_err)?;
        bytes.push(b'\n');
        if bytes.len() > MAX_REACH_FILE_BYTES {
            return Err(too_large());
        }
        Ok(bytes)
    }

    pub fn from_json_bytes(bytes: &[u8]) -> Result<Self, &'static str> {
        if bytes.len() > MAX_REACH_FILE_BYTES {
            return Err("oversized");
        }
        if exceeds_json_depth_limit(bytes, MAX_JSON_NESTING_DEPTH) {
            return Err("depth_limit");
        }
        let value: JsonValue = serde_json::from_slice(bytes).map_err(|_| "invalid_json")?;
        let JsonValue::Object(map) = &value else {
            return Err("not_object");
        };
        let raw_version = map
            .get("schema_version")
            .and_then(JsonValue::as_u64)
            .ok_or("invalid_field")?;
        let schema_version = u32::try_from(raw_version).map_err(|_| "invalid_field")?;
        if schema_version != WARM_INDEX_SCHEMA_VERSION {
            return Err("unsupported_schema_version");
        }

        let wire: Self = serde_json::from_value(value).map_err(|err| {
            if err.to_string().contains("unknown field") {
                "unknown_field"
            } else {
                "invalid_field"
            }
        })?;
        wire.validate()?;
        Ok(wire)
    }
}

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
mod tests {
    use super::*;
    use crate::report::REPORT_SCHEMA_VERSION;

    fn cache_key(ch: char) -> CacheKey {
        CacheKey::try_from(ch.to_string().repeat(64)).unwrap()
    }

    fn fp(ch: char) -> Fingerprint {
        Fingerprint::try_from(ch.to_string().repeat(64)).unwrap()
    }

    fn sample_wire() -> WarmRunSnapshotWire {
        let key = CanonicalTestKey::from_parts("demo", "lib", "demo", "tests::adds").unwrap();
        WarmRunSnapshotWire {
            schema_version: WARM_INDEX_SCHEMA_VERSION,
            cache_format_version: 1,
            turtles_version: "0.5.5".to_owned(),
            skip_rule_version: 10,
            report_schema_version: REPORT_SCHEMA_VERSION,
            scope_key: cache_key('a'),
            rustc_version_verbose: "rustc 1.100.0".to_owned(),
            target_triple: "x86_64-unknown-linux-gnu".to_owned(),
            cargo_profile: "test".to_owned(),
            sorted_cargo_features: vec![],
            all_features: false,
            no_default_features: false,
            test_packages: vec![],
            test_workspace: false,
            operators: vec![],
            exclude_operators: vec![],
            execution_mode: ExecutionMode::SingleBuildSchemata,
            weak_mutation_enabled: true,
            test_targets: vec![],
            test_lib: false,
            manifest_path: None,
            extra_sibling_assets: vec![],
            mirrored_sibling_assets_blake3: cache_key('b'),
            encoded_rustflags_blake3: cache_key('c'),
            has_lockfile: true,
            cargo_lock_blake3: cache_key('d'),
            combined_sources_blake3: cache_key('e'),
            diff_scoped: false,
            baseline_summary: BaselineSummary {
                ready: true,
                passed: true,
                tests_total: 1,
                failed_tests: vec![],
                excluded_flaky_tests: vec![],
                duration_ms: 10,
            },
            skips_by_category: SkipsByCategory::default(),
            excluded_inline_test_items: 0,
            user_exclusions: UserExclusionSummary::default(),
            const_fallback: ConstFallbackSummary::default(),
            weak_mutation: WeakMutationSummary::default(),
            test_table: vec![key],
            unviable_outcomes: vec![],
            equivalent_outcomes: vec![],
            viable_mutants: vec![WarmViableMutantWire {
                mutant_id: MutantId::try_from(1).unwrap(),
                fingerprint: fp('f'),
                package: "demo".to_owned(),
                file: WorkspaceRelPath::try_from("src/lib.rs").unwrap(),
                byte_start: 10,
                byte_end: 15,
                line: 2,
                column: Some(5),
                end_line: Some(2),
                end_column: Some(10),
                operator: "+".to_owned(),
                replacement: "-".to_owned(),
                source_snippet: "a + b".to_owned(),
                enclosing_item_path: "add".to_owned(),
                reaching_test_indices: vec![0],
                reaching_test_packages: vec!["demo".to_owned()],
                execution_mode: ExecutionMode::SingleBuildSchemata,
                not_infected: false,
                uncached_transient: false,
            }],
            compiled_scratch: None,
        }
    }

    fn sample_compiled_scratch() -> WarmCompiledScratchWire {
        WarmCompiledScratchWire {
            slot_key: cache_key('1'),
            scratch_subdir: WorkspaceRelPath::try_from("turtles-scratch-abc123").unwrap(),
            workspace_rel_in_scratch: WorkspaceRelPath::try_from("workspace").unwrap(),
            binaries: vec![WarmCompiledBinaryWire {
                rel_path: WorkspaceRelPath::try_from("target/debug/deps/demo-1234").unwrap(),
                blake3: cache_key('2'),
                byte_len: 1024,
            }],
            discovered_tests: vec![WarmDiscoveredTestWire {
                test_idx: 0,
                package_name: "demo".to_owned(),
                executable_idx: 0,
                member_dir_rel: WorkspaceRelPath::try_from("workspace").unwrap(),
                test_name: "tests::adds".to_owned(),
                baseline_duration_ms: 5,
            }],
        }
    }

    #[test]
    fn warm_snapshot_wire_roundtrips_and_rejects_v7_unknown_duplicate_and_bad_indices() {
        let wire = sample_wire();
        let bytes = wire.to_json_bytes().unwrap();
        let decoded = WarmRunSnapshotWire::from_json_bytes(&bytes).unwrap();
        assert_eq!(decoded, wire);

        let mut v7: JsonValue = serde_json::from_slice(&bytes).unwrap();
        v7.as_object_mut()
            .unwrap()
            .insert("schema_version".to_owned(), serde_json::json!(7));
        assert_eq!(
            WarmRunSnapshotWire::from_json_bytes(&serde_json::to_vec(&v7).unwrap()).unwrap_err(),
            "unsupported_schema_version"
        );

        let mut unknown: JsonValue = serde_json::from_slice(&bytes).unwrap();
        unknown
            .as_object_mut()
            .unwrap()
            .insert("extra".to_owned(), serde_json::json!(1));
        assert_eq!(
            WarmRunSnapshotWire::from_json_bytes(&serde_json::to_vec(&unknown).unwrap())
                .unwrap_err(),
            "unknown_field"
        );

        let mut dup_id = wire.clone();
        dup_id.viable_mutants.push(dup_id.viable_mutants[0].clone());
        assert_eq!(dup_id.validate().unwrap_err(), "duplicate_mutant_id");

        let mut bad_idx = wire.clone();
        bad_idx.viable_mutants[0].reaching_test_indices = vec![5];
        assert_eq!(bad_idx.validate().unwrap_err(), "invalid_field");

        let mut dup_table = wire.clone();
        let key = dup_table.test_table[0].clone();
        dup_table.test_table.push(key);
        assert_eq!(dup_table.validate().unwrap_err(), "invalid_field");

        let mut unsorted_idx = wire;
        unsorted_idx
            .test_table
            .push(CanonicalTestKey::from_parts("demo", "lib", "demo", "tests::subs").unwrap());
        unsorted_idx.viable_mutants[0].reaching_test_indices = vec![1, 0];
        assert_eq!(unsorted_idx.validate().unwrap_err(), "invalid_field");
    }

    #[test]
    fn warm_snapshot_wire_rejects_oversized_depth_and_not_object() {
        let oversized = vec![b' '; MAX_REACH_FILE_BYTES + 1];
        assert_eq!(
            WarmRunSnapshotWire::from_json_bytes(&oversized).unwrap_err(),
            "oversized"
        );
        let deep = format!("{}{}", "[".repeat(140), "]".repeat(140));
        assert_eq!(
            WarmRunSnapshotWire::from_json_bytes(deep.as_bytes()).unwrap_err(),
            "depth_limit"
        );
        assert_eq!(
            WarmRunSnapshotWire::from_json_bytes(b"[]").unwrap_err(),
            "not_object"
        );
        assert_eq!(
            WarmRunSnapshotWire::from_json_bytes(b"{bad").unwrap_err(),
            "invalid_json"
        );
    }

    #[test]
    fn warm_snapshot_wire_compiled_scratch_roundtrips_omits_defaults_and_fails_closed() {
        let base = sample_wire();
        let base_bytes = base.to_json_bytes().unwrap();
        let base_json: JsonValue = serde_json::from_slice(&base_bytes).unwrap();
        assert!(base_json.get("compiled_scratch").is_none());
        assert!(
            base_json["viable_mutants"][0]
                .get("uncached_transient")
                .is_none()
        );
        // Legacy v8 payload without additive fields decodes cleanly.
        assert_eq!(
            WarmRunSnapshotWire::from_json_bytes(&base_bytes).unwrap(),
            base
        );

        let mut partial = base.clone();
        partial.viable_mutants[0].uncached_transient = true;
        partial.compiled_scratch = Some(sample_compiled_scratch());
        let partial_bytes = partial.to_json_bytes().unwrap();
        assert_eq!(
            WarmRunSnapshotWire::from_json_bytes(&partial_bytes).unwrap(),
            partial
        );

        // Reject bad scratch_subdir (missing prefix or multi-segment).
        let mut bad_subdir = partial.clone();
        bad_subdir.compiled_scratch.as_mut().unwrap().scratch_subdir =
            WorkspaceRelPath::try_from("other-dir").unwrap();
        assert_eq!(bad_subdir.validate().unwrap_err(), "invalid_field");

        let mut nested_subdir = partial.clone();
        nested_subdir
            .compiled_scratch
            .as_mut()
            .unwrap()
            .scratch_subdir = WorkspaceRelPath::try_from("turtles-scratch-a/b").unwrap();
        assert_eq!(nested_subdir.validate().unwrap_err(), "invalid_field");

        // Reject empty binaries, non-target/ path, duplicate path, zero byte_len.
        let mut empty_bins = partial.clone();
        empty_bins
            .compiled_scratch
            .as_mut()
            .unwrap()
            .binaries
            .clear();
        assert_eq!(empty_bins.validate().unwrap_err(), "invalid_field");

        let mut non_target = partial.clone();
        non_target.compiled_scratch.as_mut().unwrap().binaries[0].rel_path =
            WorkspaceRelPath::try_from("workspace/bin/demo").unwrap();
        assert_eq!(non_target.validate().unwrap_err(), "invalid_field");

        let mut dup_bin = partial.clone();
        let dup = dup_bin.compiled_scratch.as_ref().unwrap().binaries[0].clone();
        dup_bin
            .compiled_scratch
            .as_mut()
            .unwrap()
            .binaries
            .push(dup);
        assert_eq!(dup_bin.validate().unwrap_err(), "invalid_field");

        let mut zero_len = partial.clone();
        zero_len.compiled_scratch.as_mut().unwrap().binaries[0].byte_len = 0;
        assert_eq!(zero_len.validate().unwrap_err(), "invalid_field");

        // Reject empty discovered_tests, out-of-range test_idx/executable_idx, unsorted test_idx.
        let mut empty_tests = partial.clone();
        empty_tests
            .compiled_scratch
            .as_mut()
            .unwrap()
            .discovered_tests
            .clear();
        assert_eq!(empty_tests.validate().unwrap_err(), "invalid_field");

        let mut bad_test_idx = partial.clone();
        bad_test_idx
            .compiled_scratch
            .as_mut()
            .unwrap()
            .discovered_tests[0]
            .test_idx = 9;
        assert_eq!(bad_test_idx.validate().unwrap_err(), "invalid_field");

        let mut bad_exec_idx = partial.clone();
        bad_exec_idx
            .compiled_scratch
            .as_mut()
            .unwrap()
            .discovered_tests[0]
            .executable_idx = 3;
        assert_eq!(bad_exec_idx.validate().unwrap_err(), "invalid_field");

        let mut unsorted_tests = partial.clone();
        unsorted_tests
            .test_table
            .push(CanonicalTestKey::from_parts("demo", "lib", "demo", "tests::subs").unwrap());
        let dup_test = unsorted_tests
            .compiled_scratch
            .as_ref()
            .unwrap()
            .discovered_tests[0]
            .clone();
        unsorted_tests
            .compiled_scratch
            .as_mut()
            .unwrap()
            .discovered_tests
            .push(dup_test);
        assert_eq!(unsorted_tests.validate().unwrap_err(), "invalid_field");

        // Reject escaped member_dir_rel and control characters in test metadata.
        let mut escaped_member = partial.clone();
        escaped_member
            .compiled_scratch
            .as_mut()
            .unwrap()
            .discovered_tests[0]
            .member_dir_rel = WorkspaceRelPath::try_from("workspace-evil").unwrap();
        assert_eq!(escaped_member.validate().unwrap_err(), "invalid_field");

        let mut ctrl_name = partial.clone();
        ctrl_name
            .compiled_scratch
            .as_mut()
            .unwrap()
            .discovered_tests[0]
            .test_name = "bad\nname".to_owned();
        assert_eq!(ctrl_name.validate().unwrap_err(), "invalid_field");

        // Reject incomplete reaching-test coverage for uncached_transient Stage-1 mutant.
        let mut missing_reach = partial.clone();
        missing_reach
            .test_table
            .push(CanonicalTestKey::from_parts("demo", "lib", "demo", "tests::subs").unwrap());
        missing_reach.viable_mutants[0].reaching_test_indices = vec![0, 1];
        assert_eq!(missing_reach.validate().unwrap_err(), "invalid_field");

        // Accept nested workspace member directory (workspace/crates/a).
        let mut nested_member = partial.clone();
        nested_member
            .compiled_scratch
            .as_mut()
            .unwrap()
            .discovered_tests[0]
            .member_dir_rel = WorkspaceRelPath::try_from("workspace/crates/a").unwrap();
        assert!(nested_member.validate().is_ok());

        // Reject unknown field inside compiled_scratch.
        let mut unknown_cs: JsonValue = serde_json::from_slice(&partial_bytes).unwrap();
        unknown_cs["compiled_scratch"]
            .as_object_mut()
            .unwrap()
            .insert("unexpected".to_owned(), serde_json::json!(true));
        assert_eq!(
            WarmRunSnapshotWire::from_json_bytes(&serde_json::to_vec(&unknown_cs).unwrap())
                .unwrap_err(),
            "unknown_field"
        );
    }
}
