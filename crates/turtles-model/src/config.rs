use std::collections::BTreeSet;
use std::io::Read;
use std::path::Path;
use std::str::FromStr;

use serde::{Deserialize, Serialize};

use crate::enums::OperatorFamily;
use crate::error::{ConfigError, TurtlesError};
use crate::ids::{Fingerprint, Rfc3339Utc, ScoreThreshold, ShardSpec, TimeoutMultiplier};
use crate::limits::{
    DEFAULT_MAX_PRUNE_ITERATIONS, DEFAULT_MIN_TIMEOUT_MS, MAX_CONFIG_BYTES, MAX_EQUIVALENTS_BYTES,
    MAX_EXTRA_SIBLING_ASSETS, MAX_MIN_TIMEOUT_MS, MAX_PRUNE_ITERATIONS,
    MAX_SIBLING_ASSET_PATH_BYTES, MAX_TEST_TARGET_NAME_BYTES, MAX_TEST_TARGETS,
    MAX_WORKSPACE_MUTANT_SITES, read_bounded_utf8,
};
use crate::path::{WorkspaceRelPath, open_confined_readonly};
use crate::patterns::{
    ExcludeFilePattern, ExcludeRegexPattern, IncludeRegexPattern, MAX_EXCLUDE_PATTERNS,
    TestFilterPattern,
};

pub const CONFIG_SCHEMA_VERSION: u32 = 1;
pub const EQUIVALENTS_SCHEMA_VERSION: u32 = 1;
pub const MAX_JOBS: u32 = 1024;
pub const MAX_EQUIVALENT_REASON_BYTES: usize = 1024;
pub const MAX_EQUIVALENT_META_BYTES: usize = 256;
pub const MAX_PACKAGE_NAME_BYTES: usize = 256;
pub const MAX_TEST_PACKAGES: usize = 256;
pub const MAX_FEATURE_NAME_BYTES: usize = 256;
pub const MAX_CARGO_FEATURES: usize = 256;
pub const MAX_OPERATOR_FAMILY_NAME_BYTES: usize = 64;
pub const MAX_OPERATOR_FAMILIES: usize = 64;
pub const DEFAULT_CACHE_DIR: &str = ".turtles/cache";
pub const DEFAULT_OUTPUT_DIR: &str = "target/turtles";
pub const DEFAULT_EQUIVALENTS_REL_PATH: &str = ".turtles/equivalents.toml";

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct ProjectConfig {
    pub schema_version: u32,
    #[serde(default)]
    pub exclude_flaky: Option<bool>,
    #[serde(default)]
    pub allow_unsafe: Option<bool>,
    #[serde(default)]
    pub timeout_multiplier: Option<TimeoutMultiplier>,
    #[serde(default)]
    pub min_timeout_ms: Option<u64>,
    #[serde(default)]
    pub max_prune_iterations: Option<u32>,
    #[serde(default)]
    pub max_mutants: Option<u32>,
    #[serde(default)]
    pub jobs: Option<u32>,
    #[serde(default)]
    pub cache_dir: Option<WorkspaceRelPath>,
    #[serde(default)]
    pub scratch_reuse: Option<bool>,
    #[serde(default)]
    pub output_dir: Option<WorkspaceRelPath>,
    #[serde(default)]
    pub shard: Option<ShardSpec>,
    #[serde(default)]
    pub packages: Option<Vec<String>>,
    #[serde(default)]
    pub test_packages: Option<Vec<String>>,
    #[serde(default)]
    pub test_workspace: Option<bool>,
    #[serde(default)]
    pub features: Option<Vec<String>>,
    #[serde(default)]
    pub all_features: Option<bool>,
    #[serde(default)]
    pub no_default_features: Option<bool>,
    #[serde(default)]
    pub locked: Option<bool>,
    #[serde(default)]
    pub files: Option<Vec<WorkspaceRelPath>>,
    #[serde(default)]
    pub exclude_files: Option<Vec<ExcludeFilePattern>>,
    #[serde(default)]
    pub include_re: Option<Vec<IncludeRegexPattern>>,
    #[serde(default)]
    pub exclude_re: Option<Vec<ExcludeRegexPattern>>,
    #[serde(default)]
    pub tests: Option<Vec<TestFilterPattern>>,
    #[serde(default)]
    pub exclude_tests: Option<Vec<TestFilterPattern>>,
    #[serde(default)]
    pub operators: Option<Vec<OperatorFamily>>,
    #[serde(default)]
    pub exclude_operators: Option<Vec<OperatorFamily>>,
    #[serde(default)]
    pub test_targets: Option<Vec<String>>,
    #[serde(default)]
    pub test_lib: Option<bool>,
    #[serde(default)]
    pub weak_mutation: Option<bool>,
    #[serde(default)]
    pub min_score: Option<ScoreThreshold>,
    #[serde(default)]
    pub timeout_as_caught: Option<bool>,
    #[serde(default)]
    pub extra_sibling_assets: Option<Vec<String>>,
}

fn map_toml_parse_err(err: toml::de::Error) -> ConfigError {
    ConfigError::ParseFailed {
        detail: err.to_string(),
    }
}

fn map_toml_ser_err(err: toml::ser::Error) -> ConfigError {
    ConfigError::ParseFailed {
        detail: err.to_string(),
    }
}

impl ProjectConfig {
    pub fn from_toml_reader<R: Read>(reader: R) -> Result<Self, ConfigError> {
        let text = read_bounded_utf8(reader, MAX_CONFIG_BYTES)?;
        let config: Self = toml::from_str(&text).map_err(map_toml_parse_err)?;
        config.validate()?;
        Ok(config)
    }

    pub fn from_confined_file(
        workspace_root: &Path,
        rel_path: &WorkspaceRelPath,
    ) -> Result<Self, TurtlesError> {
        let file = open_confined_readonly(workspace_root, rel_path)?;
        Ok(Self::from_toml_reader(file)?)
    }

    pub fn validate(&self) -> Result<(), ConfigError> {
        if self.schema_version != CONFIG_SCHEMA_VERSION {
            return Err(ConfigError::UnsupportedSchemaVersion {
                found: self.schema_version,
                expected: CONFIG_SCHEMA_VERSION,
            });
        }
        if let Some(min_ms) = self.min_timeout_ms {
            validate_min_timeout_ms(min_ms)?;
        }
        if let Some(iters) = self.max_prune_iterations {
            validate_max_prune_iterations(iters)?;
        }
        if let Some(max_mutants) = self.max_mutants {
            validate_max_mutants(max_mutants)?;
        }
        if let Some(jobs) = self.jobs {
            validate_jobs(jobs)?;
        }
        if let Some(packages) = &self.packages {
            validate_package_list(packages)?;
        }
        if self.test_workspace == Some(true) && self.test_packages.is_some() {
            return Err(ConfigError::InvalidField {
                field: "test_workspace",
                detail: "test_workspace cannot be combined with test_packages".to_owned(),
            });
        }
        if let Some(test_packages) = &self.test_packages {
            validate_test_package_list(test_packages)?;
        }
        if let Some(features) = &self.features {
            validate_feature_list(features)?;
        }
        if let Some(files) = &self.files {
            validate_file_list(files)?;
        }
        if let Some(exclude_files) = &self.exclude_files {
            validate_pattern_list("exclude_files", exclude_files)?;
        }
        if let Some(include_re) = &self.include_re {
            validate_pattern_list("include_re", include_re)?;
        }
        if let Some(exclude_re) = &self.exclude_re {
            validate_pattern_list("exclude_re", exclude_re)?;
        }
        if let Some(tests) = &self.tests {
            validate_pattern_list("tests", tests)?;
        }
        if let Some(exclude_tests) = &self.exclude_tests {
            validate_pattern_list("exclude_tests", exclude_tests)?;
        }
        if self.operators.is_some() && self.exclude_operators.is_some() {
            return Err(ConfigError::InvalidField {
                field: "operators",
                detail: "operators cannot be combined with exclude_operators".to_owned(),
            });
        }
        if let Some(operators) = &self.operators {
            validate_operator_family_list("operators", operators)?;
        }
        if let Some(exclude_operators) = &self.exclude_operators {
            validate_operator_family_list("exclude_operators", exclude_operators)?;
            resolve_active_operator_families(&[], exclude_operators)?;
        }
        if let Some(test_targets) = &self.test_targets {
            validate_test_target_list(test_targets)?;
        }
        if let Some(extra_sibling_assets) = &self.extra_sibling_assets {
            validate_extra_sibling_asset_list(extra_sibling_assets)?;
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Default, PartialEq)]
pub struct CliConfigOverrides {
    pub exclude_flaky: Option<bool>,
    pub allow_unsafe: Option<bool>,
    pub timeout_multiplier: Option<TimeoutMultiplier>,
    pub min_timeout_ms: Option<u64>,
    pub max_prune_iterations: Option<u32>,
    pub max_mutants: Option<u32>,
    pub jobs: Option<u32>,
    pub cache_dir: Option<WorkspaceRelPath>,
    pub scratch_reuse: Option<bool>,
    pub output_dir: Option<WorkspaceRelPath>,
    pub shard: Option<ShardSpec>,
    pub packages: Option<Vec<String>>,
    pub test_packages: Option<Vec<String>>,
    pub test_workspace: Option<bool>,
    pub features: Option<Vec<String>>,
    pub all_features: Option<bool>,
    pub no_default_features: Option<bool>,
    pub locked: Option<bool>,
    pub files: Option<Vec<WorkspaceRelPath>>,
    pub exclude_files: Option<Vec<ExcludeFilePattern>>,
    pub include_re: Option<Vec<IncludeRegexPattern>>,
    pub exclude_re: Option<Vec<ExcludeRegexPattern>>,
    pub tests: Option<Vec<TestFilterPattern>>,
    pub exclude_tests: Option<Vec<TestFilterPattern>>,
    pub operators: Option<Vec<OperatorFamily>>,
    pub exclude_operators: Option<Vec<OperatorFamily>>,
    pub test_targets: Option<Vec<String>>,
    pub test_lib: Option<bool>,
    pub weak_mutation: Option<bool>,
    pub min_score: Option<ScoreThreshold>,
    pub timeout_as_caught: Option<bool>,
    pub extra_sibling_assets: Option<Vec<String>>,
}

#[derive(Debug, Clone, PartialEq)]
pub struct ResolvedRunConfig {
    pub exclude_flaky: bool,
    pub allow_unsafe: bool,
    pub timeout_multiplier: TimeoutMultiplier,
    pub min_timeout_ms: u64,
    pub max_prune_iterations: u32,
    pub max_mutants: Option<u32>,
    pub jobs: Option<u32>,
    pub cache_dir: WorkspaceRelPath,
    pub scratch_reuse: bool,
    pub output_dir: WorkspaceRelPath,
    pub shard: Option<ShardSpec>,
    pub packages: Vec<String>,
    pub test_packages: Vec<String>,
    pub test_workspace: bool,
    pub features: Vec<String>,
    pub all_features: bool,
    pub no_default_features: bool,
    pub locked: bool,
    pub files: Vec<WorkspaceRelPath>,
    pub exclude_files: Vec<ExcludeFilePattern>,
    pub include_re: Vec<IncludeRegexPattern>,
    pub exclude_re: Vec<ExcludeRegexPattern>,
    pub test_filters: Vec<TestFilterPattern>,
    pub exclude_tests: Vec<TestFilterPattern>,
    pub operators: Vec<OperatorFamily>,
    pub exclude_operators: Vec<OperatorFamily>,
    pub test_targets: Vec<String>,
    pub test_lib: bool,
    pub weak_mutation_enabled: bool,
    pub min_score: Option<ScoreThreshold>,
    pub timeout_as_caught: bool,
    pub extra_sibling_assets: Vec<String>,
}

impl ResolvedRunConfig {
    pub fn resolve(
        file_cfg: Option<&ProjectConfig>,
        cli: &CliConfigOverrides,
    ) -> Result<Self, ConfigError> {
        if let Some(cfg) = file_cfg {
            cfg.validate()?;
        }

        let exclude_flaky = cli
            .exclude_flaky
            .or_else(|| file_cfg.and_then(|c| c.exclude_flaky))
            .unwrap_or(false);

        let allow_unsafe = cli
            .allow_unsafe
            .or_else(|| file_cfg.and_then(|c| c.allow_unsafe))
            .unwrap_or(false);

        let locked = cli
            .locked
            .or_else(|| file_cfg.and_then(|c| c.locked))
            .unwrap_or(false);

        let timeout_multiplier = cli
            .timeout_multiplier
            .or_else(|| file_cfg.and_then(|c| c.timeout_multiplier))
            .unwrap_or_default();

        let min_timeout_ms = cli
            .min_timeout_ms
            .or_else(|| file_cfg.and_then(|c| c.min_timeout_ms))
            .unwrap_or(DEFAULT_MIN_TIMEOUT_MS);
        validate_min_timeout_ms(min_timeout_ms)?;

        let max_prune_iterations = cli
            .max_prune_iterations
            .or_else(|| file_cfg.and_then(|c| c.max_prune_iterations))
            .unwrap_or(DEFAULT_MAX_PRUNE_ITERATIONS);
        validate_max_prune_iterations(max_prune_iterations)?;

        let max_mutants = cli
            .max_mutants
            .or_else(|| file_cfg.and_then(|c| c.max_mutants));
        if let Some(cap) = max_mutants {
            validate_max_mutants(cap)?;
        }

        let jobs = cli.jobs.or_else(|| file_cfg.and_then(|c| c.jobs));
        if let Some(j) = jobs {
            validate_jobs(j)?;
        }

        let cache_dir = cli
            .cache_dir
            .clone()
            .or_else(|| file_cfg.and_then(|c| c.cache_dir.clone()))
            .unwrap_or_else(|| {
                WorkspaceRelPath::try_from(DEFAULT_CACHE_DIR)
                    .expect("default cache_dir is a valid workspace-relative path")
            });

        let scratch_reuse = cli
            .scratch_reuse
            .or_else(|| file_cfg.and_then(|c| c.scratch_reuse))
            .unwrap_or(true);

        let output_dir = cli
            .output_dir
            .clone()
            .or_else(|| file_cfg.and_then(|c| c.output_dir.clone()))
            .unwrap_or_else(|| {
                WorkspaceRelPath::try_from(DEFAULT_OUTPUT_DIR)
                    .expect("default output_dir is a valid workspace-relative path")
            });

        let shard = cli.shard.or_else(|| file_cfg.and_then(|c| c.shard));

        let packages = match cli
            .packages
            .as_deref()
            .or_else(|| file_cfg.and_then(|c| c.packages.as_deref()))
        {
            Some(list) => {
                validate_package_list(list)?;
                let canonical: BTreeSet<String> = list.iter().cloned().collect();
                canonical.into_iter().collect()
            }
            None => Vec::new(),
        };

        if cli.test_workspace == Some(true) && cli.test_packages.is_some() {
            return Err(ConfigError::InvalidField {
                field: "test_workspace",
                detail: "test_workspace cannot be combined with test_packages".to_owned(),
            });
        }

        let (test_packages_raw, test_workspace) = if cli.test_workspace == Some(true) {
            (None, true)
        } else if cli.test_packages.is_some() {
            (cli.test_packages.as_deref(), false)
        } else {
            let file_test_workspace = file_cfg.and_then(|c| c.test_workspace).unwrap_or(false);
            let effective_test_workspace = cli.test_workspace.unwrap_or(file_test_workspace);
            let raw = if effective_test_workspace {
                None
            } else {
                file_cfg.and_then(|c| c.test_packages.as_deref())
            };
            (raw, effective_test_workspace)
        };

        let test_packages = match test_packages_raw {
            Some(list) => {
                validate_test_package_list(list)?;
                let canonical: BTreeSet<String> = list.iter().cloned().collect();
                canonical.into_iter().collect()
            }
            None => Vec::new(),
        };

        let file_all_features = file_cfg.and_then(|c| c.all_features).unwrap_or(false);
        let file_no_default_features = file_cfg
            .and_then(|c| c.no_default_features)
            .unwrap_or(false);
        let file_features = file_cfg.and_then(|c| c.features.as_deref());

        let (features_raw, all_features, no_default_features) = if cli.all_features == Some(true) {
            (
                cli.features.as_deref(),
                true,
                cli.no_default_features.unwrap_or(false),
            )
        } else if cli.features.is_some() || cli.no_default_features == Some(true) {
            let raw = if cli.features.is_some() {
                cli.features.as_deref()
            } else if file_all_features {
                None
            } else {
                file_features
            };
            (
                raw,
                false,
                cli.no_default_features.unwrap_or(file_no_default_features),
            )
        } else {
            (
                file_features,
                cli.all_features.unwrap_or(file_all_features),
                cli.no_default_features.unwrap_or(file_no_default_features),
            )
        };

        let features = match features_raw {
            Some(list) => {
                validate_feature_list(list)?;
                let canonical: BTreeSet<String> = list.iter().cloned().collect();
                canonical.into_iter().collect()
            }
            None => Vec::new(),
        };

        let files = match cli
            .files
            .as_deref()
            .or_else(|| file_cfg.and_then(|c| c.files.as_deref()))
        {
            Some(list) => {
                validate_file_list(list)?;
                let canonical: BTreeSet<WorkspaceRelPath> = list.iter().cloned().collect();
                canonical.into_iter().collect()
            }
            None => Vec::new(),
        };

        let exclude_files = resolve_pattern_list(
            "exclude_files",
            cli.exclude_files.as_deref(),
            file_cfg.and_then(|c| c.exclude_files.as_deref()),
        )?;

        let include_re = resolve_pattern_list(
            "include_re",
            cli.include_re.as_deref(),
            file_cfg.and_then(|c| c.include_re.as_deref()),
        )?;

        let exclude_re = resolve_pattern_list(
            "exclude_re",
            cli.exclude_re.as_deref(),
            file_cfg.and_then(|c| c.exclude_re.as_deref()),
        )?;

        let test_filters = resolve_pattern_list(
            "tests",
            cli.tests.as_deref(),
            file_cfg.and_then(|c| c.tests.as_deref()),
        )?;

        let exclude_tests = resolve_pattern_list(
            "exclude_tests",
            cli.exclude_tests.as_deref(),
            file_cfg.and_then(|c| c.exclude_tests.as_deref()),
        )?;

        if cli.operators.is_some() && cli.exclude_operators.is_some() {
            return Err(ConfigError::InvalidField {
                field: "operators",
                detail: "operators cannot be combined with exclude_operators".to_owned(),
            });
        }

        let (operators_raw, exclude_operators_raw) = if let Some(ops) = cli.operators.as_deref() {
            (Some(ops), None)
        } else if let Some(excl) = cli.exclude_operators.as_deref() {
            (None, Some(excl))
        } else {
            (
                file_cfg.and_then(|c| c.operators.as_deref()),
                file_cfg.and_then(|c| c.exclude_operators.as_deref()),
            )
        };

        let operators = match operators_raw {
            Some(list) => {
                validate_operator_family_list("operators", list)?;
                let canonical: BTreeSet<OperatorFamily> = list.iter().copied().collect();
                canonical.into_iter().collect()
            }
            None => Vec::new(),
        };

        let exclude_operators = match exclude_operators_raw {
            Some(list) => {
                validate_operator_family_list("exclude_operators", list)?;
                let canonical: BTreeSet<OperatorFamily> = list.iter().copied().collect();
                canonical.into_iter().collect()
            }
            None => Vec::new(),
        };

        resolve_active_operator_families(&operators, &exclude_operators)?;

        let test_targets = match cli
            .test_targets
            .as_deref()
            .or_else(|| file_cfg.and_then(|c| c.test_targets.as_deref()))
        {
            Some(list) => {
                validate_test_target_list(list)?;
                let canonical: BTreeSet<String> = list.iter().cloned().collect();
                canonical.into_iter().collect()
            }
            None => Vec::new(),
        };

        let test_lib = cli
            .test_lib
            .or_else(|| file_cfg.and_then(|c| c.test_lib))
            .unwrap_or(false);

        let weak_mutation_enabled = cli
            .weak_mutation
            .or_else(|| file_cfg.and_then(|c| c.weak_mutation))
            .unwrap_or(true);

        let min_score = cli.min_score.or_else(|| file_cfg.and_then(|c| c.min_score));

        let timeout_as_caught = cli
            .timeout_as_caught
            .or_else(|| file_cfg.and_then(|c| c.timeout_as_caught))
            .unwrap_or(false);

        let extra_sibling_assets = match cli
            .extra_sibling_assets
            .as_deref()
            .or_else(|| file_cfg.and_then(|c| c.extra_sibling_assets.as_deref()))
        {
            Some(list) => {
                validate_extra_sibling_asset_list(list)?;
                let canonical: BTreeSet<String> = list.iter().cloned().collect();
                canonical.into_iter().collect()
            }
            None => Vec::new(),
        };

        Ok(Self {
            exclude_flaky,
            allow_unsafe,
            timeout_multiplier,
            min_timeout_ms,
            max_prune_iterations,
            max_mutants,
            jobs,
            cache_dir,
            scratch_reuse,
            output_dir,
            shard,
            packages,
            test_packages,
            test_workspace,
            features,
            all_features,
            no_default_features,
            locked,
            files,
            exclude_files,
            include_re,
            exclude_re,
            test_filters,
            exclude_tests,
            operators,
            exclude_operators,
            test_targets,
            test_lib,
            weak_mutation_enabled,
            min_score,
            timeout_as_caught,
            extra_sibling_assets,
        })
    }

    pub fn active_operator_families(&self) -> BTreeSet<OperatorFamily> {
        resolve_active_operator_families(&self.operators, &self.exclude_operators)
            .expect("resolved run config always holds valid operator family filters")
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct EquivalentsLedger {
    pub schema_version: u32,
    #[serde(default)]
    pub entries: Vec<EquivalentEntry>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct EquivalentEntry {
    pub fingerprint: Fingerprint,
    pub reason: String,
    pub marked_at: Rfc3339Utc,
    #[serde(default)]
    pub file: Option<WorkspaceRelPath>,
    #[serde(default)]
    pub package: Option<String>,
    #[serde(default)]
    pub operator: Option<String>,
}

impl EquivalentsLedger {
    pub fn empty() -> Self {
        Self {
            schema_version: EQUIVALENTS_SCHEMA_VERSION,
            entries: Vec::new(),
        }
    }

    pub fn from_toml_reader<R: Read>(reader: R) -> Result<Self, ConfigError> {
        let text = read_bounded_utf8(reader, MAX_EQUIVALENTS_BYTES)?;
        let ledger: Self = toml::from_str(&text).map_err(map_toml_parse_err)?;
        ledger.validate()?;
        Ok(ledger)
    }

    pub fn from_confined_file(
        workspace_root: &Path,
        rel_path: &WorkspaceRelPath,
    ) -> Result<Self, TurtlesError> {
        let file = open_confined_readonly(workspace_root, rel_path)?;
        Ok(Self::from_toml_reader(file)?)
    }

    pub fn contains(&self, fingerprint: &Fingerprint) -> bool {
        self.get(fingerprint).is_some()
    }

    pub fn get(&self, fingerprint: &Fingerprint) -> Option<&EquivalentEntry> {
        self.entries
            .iter()
            .find(|entry| &entry.fingerprint == fingerprint)
    }

    pub fn upsert(&mut self, entry: EquivalentEntry) -> Result<bool, ConfigError> {
        validate_equivalent_entry(&entry)?;
        let replaced = if let Some(existing) = self
            .entries
            .iter_mut()
            .find(|existing| existing.fingerprint == entry.fingerprint)
        {
            *existing = entry;
            true
        } else {
            self.entries.push(entry);
            false
        };
        self.entries
            .sort_by(|a, b| a.fingerprint.cmp(&b.fingerprint));
        self.validate()?;
        Ok(replaced)
    }

    pub fn prune_against(&mut self, active_fingerprints: &BTreeSet<Fingerprint>) -> usize {
        let before = self.entries.len();
        self.entries
            .retain(|entry| active_fingerprints.contains(&entry.fingerprint));
        self.entries
            .sort_by(|a, b| a.fingerprint.cmp(&b.fingerprint));
        before.saturating_sub(self.entries.len())
    }

    pub fn to_toml_string(&self) -> Result<String, ConfigError> {
        self.validate()?;
        let mut canonical = self.clone();
        canonical
            .entries
            .sort_by(|a, b| a.fingerprint.cmp(&b.fingerprint));
        let rendered = toml::to_string_pretty(&canonical).map_err(map_toml_ser_err)?;
        if rendered.len() > MAX_EQUIVALENTS_BYTES {
            return Err(ConfigError::InputTooLarge {
                limit_bytes: MAX_EQUIVALENTS_BYTES,
            });
        }
        Ok(rendered)
    }

    pub fn validate(&self) -> Result<(), ConfigError> {
        if self.schema_version != EQUIVALENTS_SCHEMA_VERSION {
            return Err(ConfigError::UnsupportedSchemaVersion {
                found: self.schema_version,
                expected: EQUIVALENTS_SCHEMA_VERSION,
            });
        }
        let mut seen = BTreeSet::new();
        for entry in &self.entries {
            if !seen.insert(&entry.fingerprint) {
                return Err(ConfigError::InvalidField {
                    field: "entries.fingerprint",
                    detail: "duplicate equivalent fingerprint".to_owned(),
                });
            }
            validate_equivalent_entry(entry)?;
        }
        Ok(())
    }
}

fn has_control_chars(s: &str) -> bool {
    s.chars().any(|c| {
        let code = u32::from(c);
        code < 0x20 || code == 0x7f || (0x80..=0x9f).contains(&code)
    })
}

fn validate_equivalent_entry(entry: &EquivalentEntry) -> Result<(), ConfigError> {
    if entry.reason.trim().is_empty()
        || entry.reason.len() > MAX_EQUIVALENT_REASON_BYTES
        || has_control_chars(&entry.reason)
    {
        return Err(ConfigError::InvalidField {
            field: "entries.reason",
            detail: format!(
                "reason must be non-empty, <= {MAX_EQUIVALENT_REASON_BYTES} bytes, and free of control characters"
            ),
        });
    }
    if let Some(package) = &entry.package {
        validate_equivalent_meta_field("entries.package", package)?;
    }
    if let Some(operator) = &entry.operator {
        validate_equivalent_meta_field("entries.operator", operator)?;
    }
    Ok(())
}

fn validate_equivalent_meta_field(field: &'static str, value: &str) -> Result<(), ConfigError> {
    if value.trim().is_empty()
        || value.len() > MAX_EQUIVALENT_META_BYTES
        || has_control_chars(value)
    {
        return Err(ConfigError::InvalidField {
            field,
            detail: format!(
                "must be non-empty, <= {MAX_EQUIVALENT_META_BYTES} bytes, and free of control characters"
            ),
        });
    }
    Ok(())
}

fn validate_min_timeout_ms(value: u64) -> Result<(), ConfigError> {
    if value == 0 || value > MAX_MIN_TIMEOUT_MS {
        return Err(ConfigError::InvalidField {
            field: "min_timeout_ms",
            detail: format!("must be in 1..={MAX_MIN_TIMEOUT_MS}"),
        });
    }
    Ok(())
}

fn validate_max_prune_iterations(value: u32) -> Result<(), ConfigError> {
    if value == 0 || value > MAX_PRUNE_ITERATIONS {
        return Err(ConfigError::InvalidField {
            field: "max_prune_iterations",
            detail: format!("must be in 1..={MAX_PRUNE_ITERATIONS}"),
        });
    }
    Ok(())
}

fn validate_max_mutants(value: u32) -> Result<(), ConfigError> {
    if value == 0 || value > MAX_WORKSPACE_MUTANT_SITES {
        return Err(ConfigError::InvalidField {
            field: "max_mutants",
            detail: format!("must be in 1..={MAX_WORKSPACE_MUTANT_SITES}"),
        });
    }
    Ok(())
}

fn validate_jobs(value: u32) -> Result<(), ConfigError> {
    if value == 0 || value > MAX_JOBS {
        return Err(ConfigError::InvalidField {
            field: "jobs",
            detail: format!("must be in 1..={MAX_JOBS}"),
        });
    }
    Ok(())
}

pub fn validate_package_name(raw: &str) -> Result<(), ConfigError> {
    if raw.trim().is_empty()
        || raw.trim() != raw
        || raw.len() > MAX_PACKAGE_NAME_BYTES
        || has_control_chars(raw)
    {
        return Err(ConfigError::InvalidField {
            field: "packages",
            detail: format!(
                "package name must be non-empty, trimmed, <= {MAX_PACKAGE_NAME_BYTES} bytes, and free of control characters"
            ),
        });
    }
    Ok(())
}

fn validate_package_list(packages: &[String]) -> Result<(), ConfigError> {
    if packages.is_empty() {
        return Err(ConfigError::InvalidField {
            field: "packages",
            detail: "packages must not be empty".to_owned(),
        });
    }
    for package in packages {
        validate_package_name(package)?;
    }
    Ok(())
}

pub fn validate_test_package_name(raw: &str) -> Result<(), ConfigError> {
    if raw.is_empty()
        || raw.len() > MAX_PACKAGE_NAME_BYTES
        || raw.trim() != raw
        || !raw.is_ascii()
        || has_control_chars(raw)
        || !is_feature_package_ident(raw)
    {
        return Err(ConfigError::InvalidField {
            field: "test_packages",
            detail: format!(
                "test package name must be a non-empty ASCII Cargo package identifier <= {MAX_PACKAGE_NAME_BYTES} bytes"
            ),
        });
    }
    Ok(())
}

pub fn validate_test_package_list(packages: &[String]) -> Result<(), ConfigError> {
    if packages.is_empty() {
        return Err(ConfigError::InvalidField {
            field: "test_packages",
            detail: "test_packages must not be empty".to_owned(),
        });
    }
    if packages.len() > MAX_TEST_PACKAGES {
        return Err(ConfigError::InvalidField {
            field: "test_packages",
            detail: format!("test_packages exceeds maximum of {MAX_TEST_PACKAGES} entries"),
        });
    }
    for package in packages {
        validate_test_package_name(package)?;
    }
    Ok(())
}

pub fn validate_test_target_name(raw: &str) -> Result<(), ConfigError> {
    if raw.is_empty()
        || raw.len() > MAX_TEST_TARGET_NAME_BYTES
        || raw.trim() != raw
        || !raw.is_ascii()
        || has_control_chars(raw)
        || !is_feature_package_ident(raw)
    {
        return Err(ConfigError::InvalidField {
            field: "test_targets",
            detail: format!(
                "test target name must be non-empty ASCII matching [A-Za-z0-9_][A-Za-z0-9_-]* and <= {MAX_TEST_TARGET_NAME_BYTES} bytes"
            ),
        });
    }
    Ok(())
}

pub fn validate_test_target_list(targets: &[String]) -> Result<(), ConfigError> {
    if targets.is_empty() {
        return Err(ConfigError::InvalidField {
            field: "test_targets",
            detail: "test_targets must not be empty".to_owned(),
        });
    }
    if targets.len() > MAX_TEST_TARGETS {
        return Err(ConfigError::InvalidField {
            field: "test_targets",
            detail: format!("test_targets exceeds maximum of {MAX_TEST_TARGETS} entries"),
        });
    }
    for target in targets {
        validate_test_target_name(target)?;
    }
    Ok(())
}

pub fn validate_extra_sibling_asset_path(raw: &str) -> Result<(), ConfigError> {
    if raw.is_empty()
        || raw.len() > MAX_SIBLING_ASSET_PATH_BYTES
        || raw.trim() != raw
        || has_control_chars(raw)
        || raw.starts_with('-')
        || raw.starts_with('/')
        || raw.contains('\\')
    {
        return Err(ConfigError::InvalidField {
            field: "extra_sibling_assets",
            detail: format!(
                "sibling asset path must be a non-empty relative POSIX path <= {MAX_SIBLING_ASSET_PATH_BYTES} bytes without control chars, backslashes, or leading '-'/'/'"
            ),
        });
    }
    let bytes = raw.as_bytes();
    if bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' {
        return Err(ConfigError::InvalidField {
            field: "extra_sibling_assets",
            detail: "sibling asset path must not use a Windows drive prefix".to_owned(),
        });
    }
    let mut has_named_segment = false;
    for segment in raw.split('/') {
        if segment.is_empty() || segment == "." {
            return Err(ConfigError::InvalidField {
                field: "extra_sibling_assets",
                detail: "sibling asset path must not contain empty or '.' segments".to_owned(),
            });
        }
        if segment == ".." {
            if has_named_segment {
                return Err(ConfigError::InvalidField {
                    field: "extra_sibling_assets",
                    detail: "sibling asset path must not contain '..' after a named segment"
                        .to_owned(),
                });
            }
        } else {
            has_named_segment = true;
        }
    }
    if !has_named_segment {
        return Err(ConfigError::InvalidField {
            field: "extra_sibling_assets",
            detail: "sibling asset path must name a target path segment".to_owned(),
        });
    }
    Ok(())
}

pub fn validate_extra_sibling_asset_list(paths: &[String]) -> Result<(), ConfigError> {
    if paths.is_empty() {
        return Err(ConfigError::InvalidField {
            field: "extra_sibling_assets",
            detail: "extra_sibling_assets must not be empty".to_owned(),
        });
    }
    if paths.len() > MAX_EXTRA_SIBLING_ASSETS {
        return Err(ConfigError::InvalidField {
            field: "extra_sibling_assets",
            detail: format!(
                "extra_sibling_assets exceeds maximum of {MAX_EXTRA_SIBLING_ASSETS} entries"
            ),
        });
    }
    for path in paths {
        validate_extra_sibling_asset_path(path)?;
    }
    Ok(())
}

fn is_plain_feature_ident(segment: &str) -> bool {
    let mut bytes = segment.bytes();
    let Some(first) = bytes.next() else {
        return false;
    };
    if !(first.is_ascii_alphanumeric() || first == b'_') {
        return false;
    }
    bytes.all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'+' | b'.' | b'-'))
}

fn is_feature_package_ident(segment: &str) -> bool {
    let mut bytes = segment.bytes();
    let Some(first) = bytes.next() else {
        return false;
    };
    if !(first.is_ascii_alphanumeric() || first == b'_') {
        return false;
    }
    bytes.all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-'))
}

pub fn validate_feature_name(raw: &str) -> Result<(), ConfigError> {
    if raw.is_empty()
        || raw.len() > MAX_FEATURE_NAME_BYTES
        || raw.trim() != raw
        || !raw.is_ascii()
        || has_control_chars(raw)
    {
        return Err(ConfigError::InvalidField {
            field: "features",
            detail: format!(
                "feature name must be non-empty ASCII, trimmed, <= {MAX_FEATURE_NAME_BYTES} bytes, and free of control characters"
            ),
        });
    }
    if raw.starts_with("dep:") {
        return Err(ConfigError::InvalidField {
            field: "features",
            detail: "explicit dep: feature syntax is not supported".to_owned(),
        });
    }
    let valid = if let Some((pkg_part, feat_part)) = raw.split_once('/') {
        let pkg = pkg_part.strip_suffix('?').unwrap_or(pkg_part);
        is_feature_package_ident(pkg) && is_plain_feature_ident(feat_part)
    } else {
        is_plain_feature_ident(raw)
    };
    if !valid {
        return Err(ConfigError::InvalidField {
            field: "features",
            detail: "feature name must match Cargo feature or pkg(?)/feature ASCII syntax"
                .to_owned(),
        });
    }
    Ok(())
}

pub fn validate_feature_list(features: &[String]) -> Result<(), ConfigError> {
    if features.is_empty() {
        return Err(ConfigError::InvalidField {
            field: "features",
            detail: "features must not be empty".to_owned(),
        });
    }
    if features.len() > MAX_CARGO_FEATURES {
        return Err(ConfigError::InvalidField {
            field: "features",
            detail: format!("features exceeds maximum of {MAX_CARGO_FEATURES} entries"),
        });
    }
    for feature in features {
        validate_feature_name(feature)?;
    }
    Ok(())
}

pub fn parse_feature_list_arg(raw: &str) -> Result<Vec<String>, ConfigError> {
    if raw.is_empty() {
        return Err(ConfigError::InvalidField {
            field: "features",
            detail: "features argument must not be empty".to_owned(),
        });
    }
    let mut parsed = Vec::new();
    for segment in raw.split(',') {
        if parsed.len() >= MAX_CARGO_FEATURES {
            return Err(ConfigError::InvalidField {
                field: "features",
                detail: format!("features exceeds maximum of {MAX_CARGO_FEATURES} entries"),
            });
        }
        validate_feature_name(segment)?;
        parsed.push(segment.to_owned());
    }
    validate_feature_list(&parsed)?;
    Ok(parsed)
}

pub fn validate_operator_family_name(
    field: &'static str,
    raw: &str,
) -> Result<OperatorFamily, ConfigError> {
    if raw.is_empty()
        || raw.len() > MAX_OPERATOR_FAMILY_NAME_BYTES
        || raw.trim() != raw
        || !raw.is_ascii()
        || has_control_chars(raw)
    {
        return Err(ConfigError::InvalidField {
            field,
            detail: format!(
                "operator family name must be non-empty ASCII, trimmed, <= {MAX_OPERATOR_FAMILY_NAME_BYTES} bytes, and free of control characters"
            ),
        });
    }
    OperatorFamily::from_str(raw).map_err(|_| ConfigError::InvalidField {
        field,
        detail: format!("unknown operator family '{raw}'"),
    })
}

pub fn validate_operator_family_list(
    field: &'static str,
    list: &[OperatorFamily],
) -> Result<(), ConfigError> {
    if list.is_empty() {
        return Err(ConfigError::InvalidField {
            field,
            detail: format!("{field} must not be empty"),
        });
    }
    if list.len() > MAX_OPERATOR_FAMILIES {
        return Err(ConfigError::InvalidField {
            field,
            detail: format!("{field} exceeds maximum of {MAX_OPERATOR_FAMILIES} entries"),
        });
    }
    Ok(())
}

pub fn parse_operator_family_list_arg(
    field: &'static str,
    raw: &str,
) -> Result<Vec<OperatorFamily>, ConfigError> {
    if raw.is_empty() {
        return Err(ConfigError::InvalidField {
            field,
            detail: format!("{field} argument must not be empty"),
        });
    }
    let mut parsed = Vec::new();
    for segment in raw.split(',') {
        if parsed.len() >= MAX_OPERATOR_FAMILIES {
            return Err(ConfigError::InvalidField {
                field,
                detail: format!("{field} exceeds maximum of {MAX_OPERATOR_FAMILIES} entries"),
            });
        }
        parsed.push(validate_operator_family_name(field, segment)?);
    }
    validate_operator_family_list(field, &parsed)?;
    Ok(parsed)
}

pub fn resolve_active_operator_families(
    operators: &[OperatorFamily],
    exclude_operators: &[OperatorFamily],
) -> Result<BTreeSet<OperatorFamily>, ConfigError> {
    if !operators.is_empty() && !exclude_operators.is_empty() {
        return Err(ConfigError::InvalidField {
            field: "operators",
            detail: "operators cannot be combined with exclude_operators".to_owned(),
        });
    }
    if !operators.is_empty() {
        return Ok(operators.iter().copied().collect());
    }
    let mut active: BTreeSet<OperatorFamily> = OperatorFamily::ALL.into_iter().collect();
    for excluded in exclude_operators {
        active.remove(excluded);
    }
    if active.is_empty() {
        return Err(ConfigError::InvalidField {
            field: "exclude_operators",
            detail: "exclude_operators cannot exclude all operator families".to_owned(),
        });
    }
    Ok(active)
}

fn validate_file_list(files: &[WorkspaceRelPath]) -> Result<(), ConfigError> {
    if files.is_empty() {
        return Err(ConfigError::InvalidField {
            field: "files",
            detail: "files must not be empty".to_owned(),
        });
    }
    Ok(())
}

fn validate_pattern_list<T>(field: &'static str, patterns: &[T]) -> Result<(), ConfigError> {
    if patterns.is_empty() {
        return Err(ConfigError::InvalidField {
            field,
            detail: format!("{field} must not be empty"),
        });
    }
    if patterns.len() > MAX_EXCLUDE_PATTERNS {
        return Err(ConfigError::InvalidField {
            field,
            detail: format!("{field} exceeds maximum of {MAX_EXCLUDE_PATTERNS} patterns"),
        });
    }
    Ok(())
}

fn resolve_pattern_list<T: Ord + Clone>(
    field: &'static str,
    cli: Option<&[T]>,
    file: Option<&[T]>,
) -> Result<Vec<T>, ConfigError> {
    match cli.or(file) {
        Some(list) => {
            validate_pattern_list(field, list)?;
            let mut canonical = list.to_vec();
            canonical.sort();
            canonical.dedup();
            Ok(canonical)
        }
        None => Ok(Vec::new()),
    }
}

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
mod tests {
    use super::validate_extra_sibling_asset_path;

    #[test]
    fn validate_extra_sibling_asset_path_allows_canonical_leading_parents_and_rejects_mid_path_parent()
     {
        assert!(validate_extra_sibling_asset_path("../schemas").is_ok());
        assert!(validate_extra_sibling_asset_path("../../shared/fixtures/a.json").is_ok());
        assert!(validate_extra_sibling_asset_path("fixtures/data.json").is_ok());

        for bad in [
            "../a/../b",
            "a/../b",
            "a/b/..",
            "../..",
            "..",
            "../a/./b",
            "/etc/passwd",
            "../a\\b",
        ] {
            assert!(
                validate_extra_sibling_asset_path(bad).is_err(),
                "expected rejection for {bad:?}"
            );
        }
    }
}
