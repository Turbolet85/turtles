use std::io::Read;
use std::path::Path;

use serde::{Deserialize, Serialize};

use crate::error::{ConfigError, TurtlesError};
use crate::ids::{Fingerprint, Rfc3339Utc, ShardSpec, TimeoutMultiplier};
use crate::limits::{
    DEFAULT_MAX_PRUNE_ITERATIONS, DEFAULT_MIN_TIMEOUT_MS, MAX_CONFIG_BYTES, MAX_EQUIVALENTS_BYTES,
    MAX_MIN_TIMEOUT_MS, MAX_PRUNE_ITERATIONS, read_bounded_utf8,
};
use crate::path::{WorkspaceRelPath, open_confined_readonly};

pub const CONFIG_SCHEMA_VERSION: u32 = 1;
pub const EQUIVALENTS_SCHEMA_VERSION: u32 = 1;
pub const MAX_JOBS: u32 = 1024;
pub const MAX_EQUIVALENT_REASON_BYTES: usize = 1024;
pub const DEFAULT_CACHE_DIR: &str = ".turtles/cache";
pub const DEFAULT_OUTPUT_DIR: &str = "target/turtles";

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct ProjectConfig {
    pub schema_version: u32,
    #[serde(default)]
    pub exclude_flaky: Option<bool>,
    #[serde(default)]
    pub timeout_multiplier: Option<TimeoutMultiplier>,
    #[serde(default)]
    pub min_timeout_ms: Option<u64>,
    #[serde(default)]
    pub max_prune_iterations: Option<u32>,
    #[serde(default)]
    pub jobs: Option<u32>,
    #[serde(default)]
    pub cache_dir: Option<WorkspaceRelPath>,
    #[serde(default)]
    pub output_dir: Option<WorkspaceRelPath>,
    #[serde(default)]
    pub shard: Option<ShardSpec>,
}

fn map_toml_parse_err(err: toml::de::Error) -> ConfigError {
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
        if let Some(jobs) = self.jobs {
            validate_jobs(jobs)?;
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Default, PartialEq)]
pub struct CliConfigOverrides {
    pub exclude_flaky: Option<bool>,
    pub timeout_multiplier: Option<TimeoutMultiplier>,
    pub min_timeout_ms: Option<u64>,
    pub max_prune_iterations: Option<u32>,
    pub jobs: Option<u32>,
    pub cache_dir: Option<WorkspaceRelPath>,
    pub output_dir: Option<WorkspaceRelPath>,
    pub shard: Option<ShardSpec>,
}

#[derive(Debug, Clone, PartialEq)]
pub struct ResolvedRunConfig {
    pub exclude_flaky: bool,
    pub timeout_multiplier: TimeoutMultiplier,
    pub min_timeout_ms: u64,
    pub max_prune_iterations: u32,
    pub jobs: Option<u32>,
    pub cache_dir: WorkspaceRelPath,
    pub output_dir: WorkspaceRelPath,
    pub shard: Option<ShardSpec>,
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

        let output_dir = cli
            .output_dir
            .clone()
            .or_else(|| file_cfg.and_then(|c| c.output_dir.clone()))
            .unwrap_or_else(|| {
                WorkspaceRelPath::try_from(DEFAULT_OUTPUT_DIR)
                    .expect("default output_dir is a valid workspace-relative path")
            });

        let shard = cli.shard.or_else(|| file_cfg.and_then(|c| c.shard));

        Ok(Self {
            exclude_flaky,
            timeout_multiplier,
            min_timeout_ms,
            max_prune_iterations,
            jobs,
            cache_dir,
            output_dir,
            shard,
        })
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
}

impl EquivalentsLedger {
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

    pub fn validate(&self) -> Result<(), ConfigError> {
        if self.schema_version != EQUIVALENTS_SCHEMA_VERSION {
            return Err(ConfigError::UnsupportedSchemaVersion {
                found: self.schema_version,
                expected: EQUIVALENTS_SCHEMA_VERSION,
            });
        }
        for entry in &self.entries {
            if entry.reason.trim().is_empty()
                || entry.reason.len() > MAX_EQUIVALENT_REASON_BYTES
                || entry.reason.chars().any(|c| {
                    u32::from(c) < 0x20
                        || u32::from(c) == 0x7f
                        || (0x80..=0x9f).contains(&u32::from(c))
                })
            {
                return Err(ConfigError::InvalidField {
                    field: "entries.reason",
                    detail: format!(
                        "reason must be non-empty, <= {MAX_EQUIVALENT_REASON_BYTES} bytes, and free of control characters"
                    ),
                });
            }
        }
        Ok(())
    }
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

fn validate_jobs(value: u32) -> Result<(), ConfigError> {
    if value == 0 || value > MAX_JOBS {
        return Err(ConfigError::InvalidField {
            field: "jobs",
            detail: format!("must be in 1..={MAX_JOBS}"),
        });
    }
    Ok(())
}
