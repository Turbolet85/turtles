use std::ffi::OsString;
use std::path::PathBuf;

use clap::{Args, Parser, Subcommand, ValueEnum};
use clap_verbosity_flag::{InfoLevel, Verbosity};
use turtles_model::{
    ExcludeFilePattern, ExcludeRegexPattern, Fingerprint, IncludeRegexPattern, OperatorFamily,
    ScoreThreshold, ShardSpec, TestFilterPattern, TimeoutMultiplier, WorkspaceRelPath,
    parse_feature_list_arg, parse_operator_family_list_arg, validate_extra_sibling_asset_path,
    validate_package_name, validate_test_package_name, validate_test_target_name,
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

/// Plain-text exit-code summary appended to `turtles run --help` and `cargo turtles run --help`.
pub const RUN_EXIT_CODES_HELP: &str = "\
Exit codes (precedence: 1 > 4 > 5 > 2 > 3 > 0):
  0  All viable mutants caught (or equivalent / zero mutants in scope, or --min-score met with no timeouts, or timeouts counted as caught via --timeout-as-caught with zero missed/uncovered)
  1  Internal error, invalid CLI usage/config, or I/O/IPC/confinement failure
  2  One or more viable mutants missed/uncovered (no_coverage), or score below --min-score
  3  One or more viable mutants timed out (and none missed/uncovered, or --min-score met with timeouts; disabled when --timeout-as-caught is set)
  4  Baseline test suite failed (exclude_flaky = false)
  5  Run declined pre-splice (e.g. candidate mutants exceeded --max-mutants)";

#[derive(Debug, Subcommand)]
pub enum Command {
    /// Run mutation testing against the current Rust workspace
    #[command(after_help = RUN_EXIT_CODES_HELP)]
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

/// Parsed `--in-diff` input source: piped stdin (`-`), a workspace-relative file,
/// or a workspace-internal absolute file path (normalized lexically pre-init).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum InDiffArg {
    Stdin,
    File(WorkspaceRelPath),
    AbsoluteFile(String),
}

/// Validated comma-separated Cargo feature list argument for `-F` / `--features`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FeatureListArg(pub Vec<String>);

/// Validated comma-separated operator-family list argument for `--operators` / `--exclude-operators`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OperatorFamilyListArg(pub Vec<OperatorFamily>);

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

    /// Explicitly include library unit test targets (standalone or alongside --test-target; overrides .turtles.toml)
    #[arg(long = "lib")]
    pub lib: bool,

    /// Target one or more Cargo integration test binaries by target name (repeatable; overrides .turtles.toml)
    #[arg(
        long = "test-target",
        value_name = "TARGET",
        value_parser = parse_test_target_name
    )]
    pub test_target: Vec<String>,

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

    /// Workspace-relative path (from invocation root) to a nested workspace root Cargo.toml (preserves directory layout, enclosing rust-toolchain* pins, and in-ceiling sibling geometry)
    #[arg(long = "manifest-path", value_name = "PATH", value_parser = parse_manifest_path)]
    pub manifest_path: Option<WorkspaceRelPath>,

    /// Extra sibling asset file or directory relative to workspace root, confined to invocation root (repeatable; overrides .turtles.toml)
    #[arg(
        long = "extra-sibling-asset",
        value_name = "PATH",
        value_parser = parse_extra_sibling_asset_path
    )]
    pub extra_sibling_asset: Vec<String>,

    /// Target one or more workspace-relative Rust source files (repeatable; overrides .turtles.toml)
    #[arg(short = 'f', long = "file", value_name = "PATH", value_parser = parse_workspace_rel_path)]
    pub file: Vec<WorkspaceRelPath>,

    /// Exclude workspace-relative Rust source paths or globs (repeatable; overrides .turtles.toml)
    #[arg(long = "exclude-file", value_name = "GLOB", value_parser = parse_exclude_file_pattern)]
    pub exclude_file: Vec<ExcludeFilePattern>,

    /// Include only mutant sites whose item/function path matches this linear-time regex (repeatable; overrides .turtles.toml)
    #[arg(long = "include-re", value_name = "REGEX", value_parser = parse_include_regex_pattern)]
    pub include_re: Vec<IncludeRegexPattern>,

    /// Exclude mutant sites whose item/function path matches this linear-time regex (repeatable; overrides .turtles.toml)
    #[arg(long = "exclude-re", value_name = "REGEX", value_parser = parse_exclude_regex_pattern)]
    pub exclude_re: Vec<ExcludeRegexPattern>,

    /// Run only discovered tests matching this linear-time pattern (repeatable; overrides .turtles.toml)
    #[arg(long = "test", value_name = "PATTERN", value_parser = parse_test_filter_pattern)]
    pub test: Vec<TestFilterPattern>,

    /// Exclude discovered tests matching this linear-time pattern (repeatable; overrides .turtles.toml)
    #[arg(long = "exclude-test", value_name = "PATTERN", value_parser = parse_test_filter_pattern)]
    pub exclude_test: Vec<TestFilterPattern>,

    /// Enable only the listed mutation operator families (comma-separated, repeatable; overrides .turtles.toml)
    #[arg(
        long = "operators",
        value_name = "FAMILIES",
        value_parser = parse_operator_family_list,
        conflicts_with = "exclude_operators"
    )]
    pub operators: Vec<OperatorFamilyListArg>,

    /// Exclude the listed mutation operator families from the full catalog (comma-separated, repeatable; overrides .turtles.toml)
    #[arg(
        long = "exclude-operators",
        value_name = "FAMILIES",
        value_parser = parse_exclude_operator_family_list,
        conflicts_with = "operators"
    )]
    pub exclude_operators: Vec<OperatorFamilyListArg>,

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

    /// Minimum required mutation score percentage (0.0..=100.0; overrides .turtles.toml)
    #[arg(long = "min-score", value_name = "PERCENT", value_parser = parse_score_threshold)]
    pub min_score: Option<ScoreThreshold>,

    /// Count mutant timeouts as caught in mutation_score, --min-score gating, and exit-code evaluation (overrides .turtles.toml)
    #[arg(long = "timeout-as-caught")]
    pub timeout_as_caught: bool,

    /// Unified diff file path (workspace-relative or workspace-internal absolute), or '-' to read from stdin
    #[arg(long, value_parser = parse_in_diff_arg)]
    pub in_diff: Option<InDiffArg>,

    /// Opt in to retrying failing baseline tests once to exclude flaky tests
    #[arg(long)]
    pub exclude_flaky: bool,

    /// Opt in to mutating inside unsafe blocks and non-const unsafe functions
    #[arg(long)]
    pub allow_unsafe: bool,

    /// Disable the default-on confined reusable scratch pool and run in an isolated ephemeral scratch directory (overrides .turtles.toml)
    #[arg(long = "no-scratch-reuse")]
    pub no_scratch_reuse: bool,

    /// Disable baseline weak-mutation local-divergence probing and execute all reaching tests for every mutant (overrides .turtles.toml)
    ///
    /// Use this escape hatch if baseline tests spawn raw `fork()`-without-`exec` or `current_exe()`
    /// re-exec children whose post-fork code diverges on a site already reached in the parent.
    #[arg(long = "no-weak-mutation")]
    pub no_weak_mutation: bool,

    /// Maximum parallel worker count
    #[arg(short, long)]
    pub jobs: Option<u32>,

    /// Workspace-relative directory for verdict cache shards
    #[arg(long, value_parser = parse_workspace_rel_path)]
    pub cache_dir: Option<WorkspaceRelPath>,

    /// Output directory for reports, outcomes, and diagnostics (CLI relative paths resolve from invocation root; .turtles.toml/default resolves from target workspace root)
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

fn parse_test_target_name(raw: &str) -> Result<String, String> {
    validate_test_target_name(raw)
        .map(|()| raw.to_owned())
        .map_err(|err| err.to_string())
}

fn parse_feature_list(raw: &str) -> Result<FeatureListArg, String> {
    parse_feature_list_arg(raw)
        .map(FeatureListArg)
        .map_err(|err| err.to_string())
}

fn parse_operator_family_list(raw: &str) -> Result<OperatorFamilyListArg, String> {
    parse_operator_family_list_arg("operators", raw)
        .map(OperatorFamilyListArg)
        .map_err(|err| err.to_string())
}

fn parse_exclude_operator_family_list(raw: &str) -> Result<OperatorFamilyListArg, String> {
    parse_operator_family_list_arg("exclude_operators", raw)
        .map(OperatorFamilyListArg)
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

pub(crate) fn parse_score_threshold(raw: &str) -> Result<ScoreThreshold, String> {
    raw.parse::<ScoreThreshold>().map_err(|err| err.to_string())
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

fn parse_include_regex_pattern(raw: &str) -> Result<IncludeRegexPattern, String> {
    raw.parse::<IncludeRegexPattern>()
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

fn parse_manifest_path(raw: &str) -> Result<WorkspaceRelPath, String> {
    let rel = parse_workspace_rel_path(raw)?;
    if rel.file_name() != "Cargo.toml" {
        return Err("manifest-path must end with Cargo.toml".to_owned());
    }
    Ok(rel)
}

fn parse_extra_sibling_asset_path(raw: &str) -> Result<String, String> {
    validate_extra_sibling_asset_path(raw)
        .map(|()| raw.to_owned())
        .map_err(|err| err.to_string())
}

fn parse_in_diff_arg(raw: &str) -> Result<InDiffArg, String> {
    if raw == "-" {
        return Ok(InDiffArg::Stdin);
    }
    if raw.is_empty() {
        return Err("invalid relative path: path must not be empty".to_owned());
    }
    if raw.bytes().any(|b| b == 0 || b < 0x20 || b == 0x7f)
        || raw.chars().any(|c| (0x80..=0x9f).contains(&u32::from(c)))
    {
        return Err("invalid relative path: path contains NUL or control characters".to_owned());
    }

    let bytes = raw.as_bytes();
    let is_windows_ext_drive = raw.strip_prefix(r"\\?\").is_some_and(|rest| {
        let rb = rest.as_bytes();
        rb.len() >= 3
            && rb[0].is_ascii_alphabetic()
            && rb[1] == b':'
            && matches!(rb[2], b'\\' | b'/')
    });
    let is_windows_drive_abs = bytes.len() >= 3
        && bytes[0].is_ascii_alphabetic()
        && bytes[1] == b':'
        && matches!(bytes[2], b'/' | b'\\');
    let is_windows_drive_rel = bytes.len() >= 2
        && bytes[0].is_ascii_alphabetic()
        && bytes[1] == b':'
        && !is_windows_drive_abs;

    if raw.starts_with(r"\\") && !is_windows_ext_drive {
        return Err("invalid diff path: UNC or device-prefixed paths are forbidden".to_owned());
    }
    if raw.starts_with("//") {
        return Err("invalid diff path: UNC or double-slash paths are forbidden".to_owned());
    }
    if raw.starts_with('\\') && !is_windows_ext_drive {
        return Err("invalid diff path: drive-relative backslash paths are forbidden".to_owned());
    }
    if is_windows_drive_rel {
        return Err("invalid diff path: drive-relative paths are forbidden".to_owned());
    }

    if raw.starts_with('/') || is_windows_drive_abs || is_windows_ext_drive {
        let remainder = if is_windows_ext_drive {
            &raw[7..]
        } else if is_windows_drive_abs {
            &raw[3..]
        } else {
            &raw[1..]
        };
        if remainder.split(['/', '\\']).any(|seg| seg == "..") {
            return Err(
                "invalid diff path: parent directory traversal ('..') is forbidden".to_owned(),
            );
        }
        return Ok(InDiffArg::AbsoluteFile(raw.to_owned()));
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

    #[test]
    fn operator_family_cli_parsers_and_conflict_rules_validate_strictly() {
        use clap::Parser;
        use turtles_model::OperatorFamily;

        use super::{Cli, Command, parse_exclude_operator_family_list, parse_operator_family_list};

        let parsed = parse_operator_family_list("arithmetic,fn_value").unwrap();
        assert_eq!(
            parsed.0,
            vec![OperatorFamily::Arithmetic, OperatorFamily::FnValue]
        );
        let excluded = parse_exclude_operator_family_list("logical,select_arm").unwrap();
        assert_eq!(
            excluded.0,
            vec![OperatorFamily::Logical, OperatorFamily::SelectArm]
        );
        assert!(parse_operator_family_list("").is_err());
        assert!(parse_operator_family_list("bogus").is_err());
        assert!(parse_exclude_operator_family_list("bogus").is_err());

        let cli = Cli::try_parse_from([
            "turtles",
            "run",
            "--operators",
            "arithmetic",
            "--operators",
            "comparison,logical",
        ])
        .unwrap();
        let Command::Run(run_args) = cli.command else {
            panic!("expected Run command");
        };
        assert_eq!(run_args.operators.len(), 2);
        assert!(run_args.exclude_operators.is_empty());

        assert!(
            Cli::try_parse_from([
                "turtles",
                "run",
                "--operators",
                "arithmetic",
                "--exclude-operators",
                "logical",
            ])
            .is_err()
        );

        let default_cli = Cli::try_parse_from(["turtles", "run"]).unwrap();
        let Command::Run(default_run) = default_cli.command else {
            panic!("expected Run command");
        };
        assert!(!default_run.no_weak_mutation);

        let disabled_cli = Cli::try_parse_from(["turtles", "run", "--no-weak-mutation"]).unwrap();
        let Command::Run(disabled_run) = disabled_cli.command else {
            panic!("expected Run command");
        };
        assert!(disabled_run.no_weak_mutation);
    }

    #[test]
    fn test_target_cli_parser_accepts_repeatable_and_rejects_invalid_values() {
        use clap::Parser;
        use turtles_model::MAX_TEST_TARGET_NAME_BYTES;

        use super::{Cli, Command, parse_test_target_name};

        let cli = Cli::try_parse_from([
            "turtles",
            "run",
            "--test-package",
            "consumer",
            "--test-target",
            "good_it",
            "--test-target",
            "other-it",
            "--test",
            "kills_add",
        ])
        .unwrap();
        let Command::Run(run_args) = cli.command else {
            panic!("expected Run command");
        };
        assert_eq!(run_args.test_package, vec!["consumer"]);
        assert_eq!(run_args.test_target, vec!["good_it", "other-it"]);
        assert_eq!(run_args.test.len(), 1);

        let ws_cli = Cli::try_parse_from([
            "turtles",
            "run",
            "--test-workspace",
            "--test-target",
            "side_it",
        ])
        .unwrap();
        let Command::Run(ws_args) = ws_cli.command else {
            panic!("expected Run command");
        };
        assert!(ws_args.test_workspace);
        assert_eq!(ws_args.test_target, vec!["side_it"]);

        let over_len = "t".repeat(MAX_TEST_TARGET_NAME_BYTES + 1);
        for bad in [
            "",
            "   ",
            " good_it",
            "good_it ",
            "-p",
            "--all-features",
            "sub/it",
            r"..\it",
            "bad\x1b[31mit",
            "bad\nit",
            over_len.as_str(),
        ] {
            assert!(
                parse_test_target_name(bad).is_err(),
                "expected invalid test target to fail: {bad:?}"
            );
        }
    }

    #[test]
    fn v5_gate_min_score_cli_parser_and_help_validate_strictly() {
        use clap::Parser;

        use super::{Cli, Command, RUN_EXIT_CODES_HELP, parse_score_threshold};

        let zero = parse_score_threshold("0.0").unwrap();
        let neg_zero = parse_score_threshold("-0.0").unwrap();
        let mid = parse_score_threshold("82.5").unwrap();
        let hundred = parse_score_threshold("100.0").unwrap();
        assert_eq!(zero, neg_zero);
        assert_eq!(neg_zero.to_bits(), 0.0_f64.to_bits());
        assert_eq!(mid.get(), 82.5);
        assert_eq!(hundred.get(), 100.0);

        for bad in [
            "", " ", " 80", "80 ", "NaN", "inf", "-inf", "-1", "100.1", "abc",
        ] {
            assert!(
                parse_score_threshold(bad).is_err(),
                "expected invalid --min-score to fail: {bad:?}"
            );
        }

        let default_cli = Cli::try_parse_from(["turtles", "run"]).unwrap();
        let Command::Run(default_run) = default_cli.command else {
            panic!("expected Run command");
        };
        assert_eq!(default_run.min_score, None);

        let cli = Cli::try_parse_from(["turtles", "run", "--min-score", "82.5"]).unwrap();
        let Command::Run(run_args) = cli.command else {
            panic!("expected Run command");
        };
        assert_eq!(run_args.min_score, Some(mid));

        let neg_zero_cli = Cli::try_parse_from(["turtles", "run", "--min-score=-0.0"]).unwrap();
        let Command::Run(neg_zero_run) = neg_zero_cli.command else {
            panic!("expected Run command");
        };
        assert_eq!(neg_zero_run.min_score, Some(zero));
        assert_eq!(neg_zero_run.min_score.unwrap().to_bits(), 0.0_f64.to_bits());

        for bad_argv in [
            vec!["turtles", "run", "--min-score", "-1"],
            vec!["turtles", "run", "--min-score=-1"],
            vec!["turtles", "run", "--min-score", "--all-features"],
            vec!["turtles", "run", "--min-score", "NaN"],
            vec!["turtles", "run", "--min-score", "100.1"],
        ] {
            assert!(
                Cli::try_parse_from(&bad_argv).is_err(),
                "expected clap rejection for {bad_argv:?}"
            );
        }

        assert!(RUN_EXIT_CODES_HELP.contains("1 > 4 > 5 > 2 > 3 > 0"));
        for row in ["  0  ", "  1  ", "  2  ", "  3  ", "  4  ", "  5  "] {
            assert!(RUN_EXIT_CODES_HELP.contains(row));
        }
        assert!(RUN_EXIT_CODES_HELP.contains("--min-score"));
    }

    #[test]
    fn manifest_path_extra_sibling_asset_and_in_diff_parsers_validate_strictly() {
        use clap::Parser;

        use super::{Cli, Command, InDiffArg, parse_in_diff_arg, parse_manifest_path};

        assert_eq!(
            parse_manifest_path("nested/Cargo.toml").unwrap().as_str(),
            "nested/Cargo.toml"
        );
        assert!(parse_manifest_path("nested/Other.toml").is_err());
        assert!(parse_manifest_path("../Cargo.toml").is_err());
        assert!(parse_manifest_path("/abs/Cargo.toml").is_err());

        let cli = Cli::try_parse_from([
            "turtles",
            "run",
            "--manifest-path",
            "nested/Cargo.toml",
            "--extra-sibling-asset",
            "../schemas",
            "--extra-sibling-asset",
            "../fixtures/a.json",
            "--in-diff",
            "/work/nested/changes.diff",
        ])
        .unwrap();
        let Command::Run(run_args) = cli.command else {
            panic!("expected Run command");
        };
        assert_eq!(
            run_args.manifest_path.as_ref().map(|p| p.as_str()),
            Some("nested/Cargo.toml")
        );
        assert_eq!(
            run_args.extra_sibling_asset,
            vec!["../schemas", "../fixtures/a.json"]
        );
        assert_eq!(
            run_args.in_diff,
            Some(InDiffArg::AbsoluteFile(
                "/work/nested/changes.diff".to_owned()
            ))
        );

        assert_eq!(parse_in_diff_arg("-").unwrap(), InDiffArg::Stdin);
        assert!(matches!(
            parse_in_diff_arg("patches/pr.diff").unwrap(),
            InDiffArg::File(rel) if rel.as_str() == "patches/pr.diff"
        ));
        assert!(matches!(
            parse_in_diff_arg(r"C:\Work\pr.diff").unwrap(),
            InDiffArg::AbsoluteFile(_)
        ));
        assert!(matches!(
            parse_in_diff_arg(r"\\?\C:\Work\pr.diff").unwrap(),
            InDiffArg::AbsoluteFile(_)
        ));

        for bad in [
            "",
            "../outside.diff",
            "/work/../outside.diff",
            r"\\server\share\pr.diff",
            "//server/share/pr.diff",
            r"\\.\PhysicalDrive0",
            r"\root\pr.diff",
            "C:rel.diff",
            "/work/pr\0.diff",
            "/work/pr\x1b.diff",
        ] {
            assert!(
                parse_in_diff_arg(bad).is_err(),
                "expected parse-time rejection for --in-diff {bad:?}"
            );
        }

        for bad_asset in ["", "/abs/schemas", "../a/../b", "../a\\b", "-flag"] {
            assert!(
                Cli::try_parse_from(["turtles", "run", "--extra-sibling-asset", bad_asset])
                    .is_err(),
                "expected clap rejection for --extra-sibling-asset {bad_asset:?}"
            );
        }
    }

    #[test]
    fn include_re_cli_parser_accepts_repeatable_and_rejects_invalid_patterns() {
        use clap::Parser;
        use turtles_model::MAX_PATTERN_BYTES;

        use super::{Cli, Command};

        let cli = Cli::try_parse_from([
            "turtles",
            "run",
            "--include-re",
            "^demo::core_",
            "--include-re",
            "math_add$",
        ])
        .unwrap();
        let Command::Run(run_args) = cli.command else {
            panic!("expected Run command");
        };
        assert_eq!(run_args.include_re.len(), 2);
        assert_eq!(run_args.include_re[0].as_str(), "^demo::core_");
        assert_eq!(run_args.include_re[1].as_str(), "math_add$");

        let oversized = "a".repeat(MAX_PATTERN_BYTES + 1);
        for bad in [
            "",
            "   ",
            "[unclosed",
            "a\x1b[31mb",
            "a\0b",
            oversized.as_str(),
        ] {
            assert!(
                Cli::try_parse_from(["turtles", "run", "--include-re", bad]).is_err(),
                "expected clap rejection for --include-re {bad:?}"
            );
        }
    }

    #[test]
    fn v5_lib_and_timeout_as_caught_flags_parse_and_document_exit_precedence() {
        use clap::Parser;

        use super::{Cli, Command, RUN_EXIT_CODES_HELP};

        let defaults = Cli::try_parse_from(["turtles", "run"]).unwrap();
        let Command::Run(def_args) = defaults.command else {
            panic!("expected Run command");
        };
        assert!(!def_args.lib);
        assert!(!def_args.timeout_as_caught);

        let enabled = Cli::try_parse_from([
            "turtles",
            "run",
            "--lib",
            "--test-target",
            "int_a",
            "--timeout-as-caught",
        ])
        .unwrap();
        let Command::Run(en_args) = enabled.command else {
            panic!("expected Run command");
        };
        assert!(en_args.lib);
        assert!(en_args.timeout_as_caught);
        assert_eq!(en_args.test_target, vec!["int_a"]);

        assert!(RUN_EXIT_CODES_HELP.contains("1 > 4 > 5 > 2 > 3 > 0"));
        assert!(RUN_EXIT_CODES_HELP.contains("--timeout-as-caught"));
        assert!(RUN_EXIT_CODES_HELP.contains("--min-score"));
        for code in 0..=5 {
            assert!(RUN_EXIT_CODES_HELP.contains(&format!("  {code}  ")));
        }
    }

    #[test]
    fn no_scratch_reuse_flag_parses_for_dual_cli() {
        use clap::Parser;

        use super::{Cli, Command, strip_cargo_subcommand_arg};
        use std::ffi::OsString;

        let default_direct = Cli::try_parse_from(["turtles", "run"]).unwrap();
        let Command::Run(def_args) = default_direct.command else {
            panic!("expected Run command");
        };
        assert!(!def_args.no_scratch_reuse);

        let off_direct = Cli::try_parse_from(["turtles", "run", "--no-scratch-reuse"]).unwrap();
        let Command::Run(off_args) = off_direct.command else {
            panic!("expected Run command");
        };
        assert!(off_args.no_scratch_reuse);

        let cargo_args = strip_cargo_subcommand_arg(vec![
            OsString::from("cargo-turtles"),
            OsString::from("turtles"),
            OsString::from("run"),
            OsString::from("--no-scratch-reuse"),
        ]);
        let off_cargo = Cli::try_parse_from(cargo_args).unwrap();
        let Command::Run(cargo_run) = off_cargo.command else {
            panic!("expected Run command");
        };
        assert!(cargo_run.no_scratch_reuse);
    }
}
