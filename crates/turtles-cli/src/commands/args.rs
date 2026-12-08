use std::ffi::OsString;
use std::path::PathBuf;

use clap::{Args, Parser, Subcommand, ValueEnum};
use clap_verbosity_flag::{InfoLevel, Verbosity};
use turtles_model::{
    ExcludeFilePattern, ExcludeRegexPattern, Fingerprint, ShardSpec, TestFilterPattern,
    TimeoutMultiplier, WorkspaceRelPath, parse_feature_list_arg, validate_package_name,
    validate_test_package_name,
};

use crate::telemetry::DeploymentEnvironment;

#[derive(Debug, Parser)]
#[command(name = "turtles", version, about = "Fast Rust mutation testing")]
pub struct Cli {
    #[command(flatten)]
    pub verbosity: Verbosity<InfoLevel>,

    /// Deployment environment tag attached to local telemetry identity
    #[arg(long, value_enum, default_value_t = DeploymentEnvironment::Local, global = true)]
    pub deployment_env: DeploymentEnvironment,

    #[command(subcommand)]
    pub command: Command,
}

#[derive(Debug, Subcommand)]
pub enum Command {
    /// Run mutation testing against the current Rust workspace
    Run(Box<RunArgs>),
    /// Manage the equivalent-mutant ledger
    Equivalent(EquivalentArgs),
    /// Merge sharded mutation reports
    Merge(MergeArgs),
}

/// Explicit stdout summary rendering format for `run` and `merge`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum CliOutputFormat {
    Human,
    Json,
}

/// Parsed `--in-diff` input source: either piped stdin (`-`) or a workspace-relative file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum InDiffArg {
    Stdin,
    File(WorkspaceRelPath),
}

/// Validated comma-separated Cargo feature list argument for `-F` / `--features`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FeatureListArg(pub Vec<String>);

#[derive(Debug, Args)]
pub struct RunArgs {
    /// Target one or more Cargo workspace packages by name (repeatable; overrides .turtles.toml)
    #[arg(short = 'p', long = "package", value_name = "PACKAGE", value_parser = parse_package_name)]
    pub package: Vec<String>,

    /// Target one or more Cargo workspace packages for test execution (repeatable; overrides .turtles.toml)
    #[arg(
        long = "test-package",
        value_name = "PACKAGE",
        value_parser = parse_test_package_name,
        conflicts_with = "test_workspace"
    )]
    pub test_package: Vec<String>,

    /// Execute tests across all Cargo workspace members (overrides .turtles.toml)
    #[arg(long = "test-workspace", conflicts_with = "test_package")]
    pub test_workspace: bool,

    /// Activate Cargo features (comma-separated, repeatable; overrides .turtles.toml)
    #[arg(short = 'F', long = "features", value_name = "FEATURES", value_parser = parse_feature_list)]
    pub features: Vec<FeatureListArg>,

    /// Activate all available Cargo features (overrides .turtles.toml)
    #[arg(long = "all-features")]
    pub all_features: bool,

    /// Do not activate the `default` Cargo feature (overrides .turtles.toml)
    #[arg(long = "no-default-features")]
    pub no_default_features: bool,

    /// Assert Cargo.lock is present and up to date (overrides .turtles.toml)
    #[arg(long = "locked")]
    pub locked: bool,

    /// Target one or more workspace-relative Rust source files (repeatable; overrides .turtles.toml)
    #[arg(short = 'f', long = "file", value_name = "PATH", value_parser = parse_workspace_rel_path)]
    pub file: Vec<WorkspaceRelPath>,

    /// Exclude workspace-relative Rust source paths or globs (repeatable; overrides .turtles.toml)
    #[arg(long = "exclude-file", value_name = "GLOB", value_parser = parse_exclude_file_pattern)]
    pub exclude_file: Vec<ExcludeFilePattern>,

    /// Exclude mutant sites whose item/function path matches this linear-time regex (repeatable; overrides .turtles.toml)
    #[arg(long = "exclude-re", value_name = "REGEX", value_parser = parse_exclude_regex_pattern)]
    pub exclude_re: Vec<ExcludeRegexPattern>,

    /// Run only discovered tests matching this linear-time pattern (repeatable; overrides .turtles.toml)
    #[arg(long = "test", value_name = "PATTERN", value_parser = parse_test_filter_pattern)]
    pub test: Vec<TestFilterPattern>,

    /// Exclude discovered tests matching this linear-time pattern (repeatable; overrides .turtles.toml)
    #[arg(long = "exclude-test", value_name = "PATTERN", value_parser = parse_test_filter_pattern)]
    pub exclude_test: Vec<TestFilterPattern>,

    /// List in-scope files, exclusions, and candidate mutant sites without building or writing to disk
    #[arg(long = "list")]
    pub list: bool,

    /// Preview scope, exclusions, and candidate mutant sites without building or writing to disk
    #[arg(long = "dry-run")]
    pub dry_run: bool,

    /// Shard specification in '<index>/<total>' form (1-indexed)
    #[arg(long, value_parser = parse_shard_spec)]
    pub shard: Option<ShardSpec>,

    /// Positive finite multiplier applied to baseline test duration
    #[arg(long, value_parser = parse_timeout_multiplier)]
    pub timeout_multiplier: Option<TimeoutMultiplier>,

    /// Minimum per-mutant timeout in milliseconds
    #[arg(long)]
    pub min_timeout_ms: Option<u64>,

    /// Maximum single-build pruning iterations (1..=128)
    #[arg(long)]
    pub max_prune_iterations: Option<u32>,

    /// Maximum in-scope candidate mutants before declining pre-splice (exit 5)
    #[arg(long)]
    pub max_mutants: Option<u32>,

    /// Unified diff file path relative to workspace root, or '-' to read from stdin
    #[arg(long, value_parser = parse_in_diff_arg)]
    pub in_diff: Option<InDiffArg>,

    /// Opt in to retrying failing baseline tests once to exclude flaky tests
    #[arg(long)]
    pub exclude_flaky: bool,

    /// Opt in to mutating inside unsafe blocks and non-const unsafe functions
    #[arg(long)]
    pub allow_unsafe: bool,

    /// Maximum parallel worker count
    #[arg(short, long)]
    pub jobs: Option<u32>,

    /// Workspace-relative directory for verdict cache shards
    #[arg(long, value_parser = parse_workspace_rel_path)]
    pub cache_dir: Option<WorkspaceRelPath>,

    /// Workspace-relative directory for reports and outcomes
    #[arg(long, value_parser = parse_workspace_rel_path)]
    pub output_dir: Option<WorkspaceRelPath>,

    /// Workspace-relative path to a turtles configuration file
    #[arg(long, value_parser = parse_workspace_rel_path)]
    pub config: Option<WorkspaceRelPath>,

    /// Optional stdout summary format (omitted keeps stdout strictly empty)
    #[arg(long, value_enum)]
    pub format: Option<CliOutputFormat>,

    /// Workspace-relative destination path for mutation-testing-report-schema v2.0 JSON export
    #[arg(long, value_parser = parse_workspace_rel_path)]
    pub export_v2: Option<WorkspaceRelPath>,

    /// Workspace-relative destination path for cargo-mutants v27.1.0 diff-adapter JSON export
    #[arg(long, value_parser = parse_workspace_rel_path)]
    pub export_cargo_mutants_diff: Option<WorkspaceRelPath>,
}

#[derive(Debug, Args)]
pub struct EquivalentArgs {
    #[command(subcommand)]
    pub command: EquivalentCommand,
}

#[derive(Debug, Subcommand)]
pub enum EquivalentCommand {
    /// Mark a mutant fingerprint as equivalent
    Mark {
        #[arg(long, value_parser = parse_fingerprint)]
        fingerprint: Fingerprint,
        #[arg(long)]
        reason: String,
        #[arg(long, value_parser = parse_workspace_rel_path)]
        file: Option<WorkspaceRelPath>,
        #[arg(long)]
        package: Option<String>,
        #[arg(long)]
        operator: Option<String>,
    },
    /// Prune stale entries from the equivalent-mutant ledger
    Prune {
        #[arg(long)]
        max_iterations: Option<u32>,
    },
}

#[derive(Debug, Args)]
pub struct MergeArgs {
    /// Workspace-relative shard directories or report.json files to merge
    #[arg(long, value_parser = parse_workspace_rel_path)]
    pub input: Vec<WorkspaceRelPath>,

    /// Workspace-relative output path for the merged report (writes sibling outcomes.jsonl)
    #[arg(long, value_parser = parse_workspace_rel_path)]
    pub output: Option<WorkspaceRelPath>,

    /// Workspace-relative output directory for merged report.json and outcomes.jsonl
    #[arg(long, value_parser = parse_workspace_rel_path, conflicts_with = "output")]
    pub output_dir: Option<WorkspaceRelPath>,

    /// Optional stdout summary format (omitted keeps stdout strictly empty)
    #[arg(long, value_enum)]
    pub format: Option<CliOutputFormat>,

    /// Workspace-relative destination path for mutation-testing-report-schema v2.0 JSON export
    #[arg(long, value_parser = parse_workspace_rel_path)]
    pub export_v2: Option<WorkspaceRelPath>,

    /// Workspace-relative destination path for cargo-mutants v27.1.0 diff-adapter JSON export
    #[arg(long, value_parser = parse_workspace_rel_path)]
    pub export_cargo_mutants_diff: Option<WorkspaceRelPath>,

    /// Optional workspace root used to populate files[path].source on --export-v2 during merge
    #[arg(long)]
    pub workspace_root: Option<PathBuf>,
}

fn parse_package_name(raw: &str) -> Result<String, String> {
    validate_package_name(raw)
        .map(|()| raw.to_owned())
        .map_err(|err| err.to_string())
}

fn parse_test_package_name(raw: &str) -> Result<String, String> {
    validate_test_package_name(raw)
        .map(|()| raw.to_owned())
        .map_err(|err| err.to_string())
}

fn parse_feature_list(raw: &str) -> Result<FeatureListArg, String> {
    parse_feature_list_arg(raw)
        .map(FeatureListArg)
        .map_err(|err| err.to_string())
}

pub(crate) fn parse_shard_spec(raw: &str) -> Result<ShardSpec, String> {
    match raw.parse::<ShardSpec>() {
        Ok(val) => Ok(val),
        Err(err) => Err(err.to_string()),
    }
}

pub(crate) fn parse_timeout_multiplier(raw: &str) -> Result<TimeoutMultiplier, String> {
    match raw.parse::<TimeoutMultiplier>() {
        Ok(val) => Ok(val),
        Err(err) => Err(err.to_string()),
    }
}

pub(crate) fn parse_workspace_rel_path(raw: &str) -> Result<WorkspaceRelPath, String> {
    match raw.parse::<WorkspaceRelPath>() {
        Ok(val) => Ok(val),
        Err(err) => Err(err.to_string()),
    }
}

fn parse_exclude_file_pattern(raw: &str) -> Result<ExcludeFilePattern, String> {
    raw.parse::<ExcludeFilePattern>()
        .map_err(|err| err.to_string())
}

fn parse_exclude_regex_pattern(raw: &str) -> Result<ExcludeRegexPattern, String> {
    raw.parse::<ExcludeRegexPattern>()
        .map_err(|err| err.to_string())
}

fn parse_test_filter_pattern(raw: &str) -> Result<TestFilterPattern, String> {
    raw.parse::<TestFilterPattern>()
        .map_err(|err| err.to_string())
}

fn parse_in_diff_arg(raw: &str) -> Result<InDiffArg, String> {
    if raw == "-" {
        return Ok(InDiffArg::Stdin);
    }
    parse_workspace_rel_path(raw).map(InDiffArg::File)
}

pub(crate) fn parse_fingerprint(raw: &str) -> Result<Fingerprint, String> {
    match raw.parse::<Fingerprint>() {
        Ok(val) => Ok(val),
        Err(err) => Err(err.to_string()),
    }
}

pub fn strip_cargo_subcommand_arg(mut args: Vec<OsString>) -> Vec<OsString> {
    if args.len() >= 2 && args[1] == "turtles" {
        args.remove(1);
    }
    args
}

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
mod tests {
    use std::ffi::OsString;

    use super::{
        parse_fingerprint, parse_shard_spec, parse_timeout_multiplier, parse_workspace_rel_path,
        strip_cargo_subcommand_arg,
    };

    #[test]
    fn strips_cargo_subcommand_arg_only_when_argv1_is_turtles() {
        let args = vec![
            OsString::from("cargo-turtles"),
            OsString::from("turtles"),
            OsString::from("--version"),
        ];
        assert_eq!(
            strip_cargo_subcommand_arg(args),
            vec![OsString::from("cargo-turtles"), OsString::from("--version")]
        );

        let direct = vec![OsString::from("cargo-turtles"), OsString::from("--version")];
        assert_eq!(strip_cargo_subcommand_arg(direct.clone()), direct);
    }

    #[test]
    fn value_parsers_validate_cli_arguments() {
        let valid_fp = "a".repeat(64);
        assert_eq!(parse_fingerprint(&valid_fp).unwrap().as_str(), valid_fp);
        assert!(parse_fingerprint("not-hex").is_err());
        assert!(parse_shard_spec("1/2").is_ok());
        assert!(parse_shard_spec("0/2").is_err());
        assert!(parse_timeout_multiplier("2.0").is_ok());
        assert!(parse_timeout_multiplier("-1.0").is_err());
        assert!(parse_workspace_rel_path("src/lib.rs").is_ok());
        assert!(parse_workspace_rel_path("../escape").is_err());
    }
}
