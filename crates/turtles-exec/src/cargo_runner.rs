//! Cargo's runner (`target.<triple>.runner`): a command that `cargo test` and `cargo nextest` put in
//! front of each test program, for example to limit its memory.

use std::borrow::Cow;
use std::collections::{BTreeMap, BTreeSet};
use std::env;
use std::ffi::{OsStr, OsString};
use std::fs;
use std::iter;
use std::path::{Path, PathBuf, is_separator};
use std::time::UNIX_EPOCH;

use toml::{Table, Value};
use tracing::warn;
use turtles_model::{
    CacheKey, DEFAULT_MAX_DIAGNOSTIC_BYTES, FramedHasher, MAX_CONFIG_BYTES, read_bounded,
    read_bounded_utf8, sanitize_diagnostic_fragment,
};

use crate::cache::cargo_target_env_name;
use crate::ipc::is_runtime_ipc_failure;
use crate::process::{
    EarlyStopCommandOutput, IsolatedCommandOutput, IsolatedCommandSpec, LibtestEarlyStopPolicy,
    run_isolated_command, run_isolated_command_with_early_stop,
};
use crate::prune::CompiledTestBinary;
use crate::scratch::ScratchWorkspace;
use crate::workspace::TargetWorkspace;
use crate::{BaselineCommandRunner, CancellationToken, ExecError};
#[cfg(unix)]
use crate::{
    baseline::build_child_test_env,
    ipc::{
        ChildIpcEnv, DIVERGENCE_OUT_ENV, MUTANT_ID_ENV, REACH_OUT_ENV, REACH_RUNNER_PID_ENV,
        REACH_TEST_EXE_ENV,
    },
};

const CFG_RUNNER: &str = "target.'cfg(..)'.runner";

/// Larger runner programs are told apart by size and time instead of content.
const MAX_RUNNER_FILE_BYTES: usize = 64 * 1024 * 1024;

/// [`BaselineCommandRunner`] that starts test programs as Cargo does: through the configured runner,
/// or directly if there is none.
#[derive(Debug, Clone, Default)]
pub struct CargoTestRunner {
    /// The runner and its arguments as configured. Empty if there is none.
    command: Vec<String>,
    /// Folder that a runner with a relative path starts from.
    base: PathBuf,
    workspace_root: PathBuf,
    /// Folders of the packages. A test starts in the one of its package.
    package_dirs: Vec<PathBuf>,
    /// Settings that can make Cargo use another runner than turtles.
    unsupported: BTreeSet<&'static str>,
}

impl CargoTestRunner {
    /// Reads the runner from the environment or from the Cargo configuration that applies to the
    /// workspace, for the configured build target or else for `host_triple`.
    pub fn resolve(workspace: &TargetWorkspace, host_triple: &str) -> Result<Self, ExecError> {
        let cargo_home = env::var_os("CARGO_HOME")
            .filter(|home| !home.is_empty())
            .map(PathBuf::from)
            .or_else(|| env::home_dir().map(|home| home.join(".cargo")));
        let parents: Vec<_> = workspace
            .root
            .ancestors()
            .map(|dir| dir.join(".cargo"))
            .collect();
        let mut runner = Self::lookup(
            &workspace.root,
            &parents,
            cargo_home,
            host_triple,
            |name| match env::var(name) {
                Ok(value) => Ok(Some(value)),
                Err(env::VarError::NotPresent) => Ok(None),
                Err(env::VarError::NotUnicode(_)) => Err(contract(format!("{name} is not UTF-8"))),
            },
        )?;
        runner.package_dirs = workspace
            .members
            .iter()
            .map(|member| match member.manifest_rel.parent() {
                Some(dir) => dir.to_confined_path(&workspace.root),
                None => workspace.root.clone(),
            })
            .collect();
        Ok(runner)
    }

    /// `parents` are the `.cargo` folders from the workspace upwards.
    fn lookup(
        workspace_root: &Path,
        parents: &[PathBuf],
        cargo_home: Option<PathBuf>,
        host_triple: &str,
        env_var: impl Fn(&str) -> Result<Option<String>, ExecError>,
    ) -> Result<Self, ExecError> {
        let current_dir = env::current_dir().unwrap_or_else(|_| workspace_root.to_path_buf());
        let cargo_home = cargo_home.map(|home| current_dir.join(home));
        let mut configs = Vec::new();
        for dir in parents
            .iter()
            .chain(cargo_home.iter().filter(|home| !parents.contains(home)))
        {
            if let Some(config) = read_config(dir)? {
                configs.push((dir, config));
            }
        }
        let mut runner = Self {
            workspace_root: workspace_root.to_path_buf(),
            ..Self::default()
        };

        let build_targets = match env_var("CARGO_BUILD_TARGET")? {
            Some(target) => vec![target],
            None => {
                let mut found = Vec::new();
                for (dir, config) in &configs {
                    let Some(value) = config.get("build").and_then(|build| build.get("target"))
                    else {
                        continue;
                    };
                    let targets = strings(value, "build.target")?;
                    if dir.parent() == Some(workspace_root) || Some(*dir) == cargo_home.as_ref() {
                        found = targets;
                        break;
                    }
                    // The build in the scratch folder does not see the folders above the workspace
                    // and is for the host. A runner for another target does not fit to it.
                    for target in &targets {
                        let variable = cargo_target_env_name(target, "RUNNER");
                        if has_runner(&configs, target) || env_var(&variable)?.is_some() {
                            runner
                                .unsupported
                                .insert("build.target above the workspace");
                        }
                    }
                }
                found
            }
        };
        let triple = match build_targets.as_slice() {
            [] => host_triple,
            [target] if target == "host-tuple" => host_triple,
            // Cargo names a custom target after its specification file.
            [target] if target.ends_with(".json") => Path::new(target)
                .file_stem()
                .and_then(|stem| stem.to_str())
                .unwrap_or(target),
            [target] => target,
            _ => {
                runner.unsupported.insert("several values in build.target");
                return Ok(runner);
            }
        };

        let variable = cargo_target_env_name(triple, "RUNNER");
        if let Some(value) = env_var(&variable)? {
            runner.command = non_empty(split(&value), &variable)?;
            runner.base = current_dir;
            return Ok(runner);
        }
        let key = format!("target.{triple}.runner");
        for (dir, config) in &configs {
            let empty = Table::new();
            let targets = match config.get("target") {
                Some(targets) => targets.as_table().ok_or_else(|| {
                    contract("target in a Cargo configuration is not a table".to_owned())
                })?,
                None => &empty,
            };
            if let Some(value) = targets.get(triple).and_then(|target| target.get("runner")) {
                let command = match value {
                    Value::String(command) => split(command),
                    _ => strings(value, &key)?,
                };
                runner.command = non_empty(command, &key)?;
                // Cargo takes a relative path from the folder that holds `.cargo`.
                runner.base = dir.parent().unwrap_or(dir).to_path_buf();
                // Cargo prefers this runner to each `cfg(..)`, but not to a nearer included file.
                runner.unsupported.remove(CFG_RUNNER);
                return Ok(runner);
            }
            if targets
                .iter()
                .any(|(name, target)| name.starts_with("cfg(") && target.get("runner").is_some())
            {
                runner.unsupported.insert(CFG_RUNNER);
            }
            if config.contains_key("include") {
                runner.unsupported.insert("include");
            }
        }
        Ok(runner)
    }

    /// The program to start. A bare name is looked up in `PATH`, as Cargo does.
    fn program(&self) -> Option<PathBuf> {
        let program = self.command.first()?;
        Some(if program.contains(is_separator) {
            self.base.join(program)
        } else {
            PathBuf::from(program)
        })
    }

    /// Every file that the program, an argument or the value of `--option=value` can mean, whichever
    /// package a test belongs to.
    fn possible_files(&self, program: &Path, search_path: &OsStr) -> Vec<PathBuf> {
        let in_packages = |path: &Path| -> Vec<PathBuf> {
            if path.is_absolute() {
                return vec![path.to_path_buf()];
            }
            self.package_dirs.iter().map(|dir| dir.join(path)).collect()
        };
        let args = self.command.iter().skip(1);
        let values = args.clone().filter_map(|arg| Some(arg.split_once('=')?.1));
        // The runner can set the search path itself, as in `env PATH=/opt/tools limit`.
        let own_paths = args.clone().filter_map(|arg| arg.strip_prefix("PATH="));
        let search_dirs: Vec<PathBuf> = iter::once(search_path)
            .chain(own_paths.map(OsStr::new))
            .flat_map(env::split_paths)
            .collect();
        let words = args.map(String::as_str).chain(values).map(Path::new);

        let mut files = Vec::new();
        for word in iter::once(program).chain(words) {
            files.extend(in_packages(word));
            // A bare name can be a program too, as in `nice limit`. The system skips one that it
            // cannot start, so all of them count.
            if word.components().count() == 1 {
                for dir in &search_dirs {
                    files.extend(in_packages(&dir.join(word)));
                    if !env::consts::EXE_SUFFIX.is_empty() {
                        let mut name = word.as_os_str().to_os_string();
                        name.push(env::consts::EXE_SUFFIX);
                        files.extend(in_packages(&dir.join(name)));
                    }
                }
            }
        }
        files.retain(|file| file.is_file());
        files
    }

    /// Adds the runner to the digest of the rustflags, since it can change a verdict: the command
    /// and the content of the files it can mean. Without a runner the digest stays as it is.
    pub fn fold_into(&self, rustflags: CacheKey) -> CacheKey {
        self.fold_with_path(rustflags, &env::var_os("PATH").unwrap_or_default())
    }

    fn fold_with_path(&self, rustflags: CacheKey, search_path: &OsStr) -> CacheKey {
        let Some(program) = self.program() else {
            return rustflags;
        };
        let mut hasher = FramedHasher::new("turtles:cargo-test-runner:v1");
        hasher.update_str(rustflags.as_str());
        for part in &self.command {
            hasher.update_str(part);
        }
        for file in self.possible_files(&program, search_path) {
            hash_file(&mut hasher, &self.workspace_root, &file);
        }
        hasher.finalize_cache_key()
    }

    /// Warns about settings that can make Cargo use another runner than turtles.
    pub fn warn_unsupported(&self) {
        if !self.unsupported.is_empty() {
            warn!(
                "Cargo may use another runner than turtles because of these settings in its configuration: {}. To be sure, set build.target and target.<triple>.runner in the workspace",
                Vec::from_iter(self.unsupported.iter().copied()).join(", ")
            );
        }
    }

    /// Fails if the runner keeps turtles from observing a test, since wrong verdicts would follow
    /// without a word. In particular, the injected runtime takes a test that is not a direct child
    /// for a fork and records nothing, and every mutant would be reported as `no_coverage`.
    ///
    /// Each package is checked, since a relative path can lead to another script in each of them.
    pub fn verify(
        &self,
        workspace: &TargetWorkspace,
        scratch: &ScratchWorkspace,
        binaries: &[CompiledTestBinary],
        cancel: &CancellationToken,
    ) -> Result<(), ExecError> {
        self.warn_unsupported();
        if self.command.is_empty() {
            return Ok(());
        }
        let root = scratch.workspace_root();
        let packages: BTreeMap<_, _> = binaries
            .iter()
            .filter_map(|bin| {
                let member = workspace.find_member_by_manifest(&root, &bin.manifest_path)?;
                Some((bin.manifest_path.parent()?, member.name.as_str()))
            })
            .collect();
        for (dir, name) in packages {
            self.probe(&scratch.cargo_target_dir(), dir, name, cancel)?;
        }
        Ok(())
    }

    /// Elsewhere the runtime does not look at the parent process.
    #[cfg(not(unix))]
    fn probe(&self, _: &Path, _: &Path, _: &str, _: &CancellationToken) -> Result<(), ExecError> {
        Ok(())
    }

    /// Starts a script from `script_dir` through the runner, in the folder and with the environment
    /// and arguments of a test, that shows how the test would be started.
    #[cfg(unix)]
    fn probe(
        &self,
        script_dir: &Path,
        package_dir: &Path,
        package_name: &str,
        cancel: &CancellationToken,
    ) -> Result<(), ExecError> {
        use std::io::{self, Write};
        use std::os::unix::fs::PermissionsExt;

        const MARKER: &str = "turtles-runner-probe:";
        let (mut env_set, mut env_remove) =
            build_child_test_env(&ChildIpcEnv::baseline(None), package_dir, package_name);
        // A real start has only some of them. The script does not use the values.
        for name in [
            MUTANT_ID_ENV,
            REACH_OUT_ENV,
            DIVERGENCE_OUT_ENV,
            REACH_RUNNER_PID_ENV,
            REACH_TEST_EXE_ENV,
        ] {
            env_remove.retain(|removed| removed != name);
            env_set.retain(|(set, _)| set != name);
            env_set.push((OsString::from(name), OsString::from("probe")));
        }
        let ipc_env: Vec<_> = env_set
            .iter()
            .filter_map(|(name, value)| Some((name.to_str()?, value.to_str()?)))
            .filter(|(name, _)| name.starts_with("TURTLES_"))
            .collect();

        let failed = |err: io::Error| contract(format!("cannot write the runner probe: {err}"));
        let mut script = tempfile::Builder::new()
            .prefix("turtles-runner-probe")
            .permissions(fs::Permissions::from_mode(0o755))
            .tempfile_in(script_dir)
            .map_err(failed)?;
        let names = ipc_env.iter().map(|(name, _)| format!("${name}"));
        write!(
            script,
            "#!/bin/sh\nprintf '%s\\n' \"{MARKER}$PPID:{}|$*\"\n",
            Vec::from_iter(names).join(":")
        )
        .map_err(failed)?;
        // A file that is open for writing cannot be started.
        let script = script.into_temp_path();

        // More than a list has, so that a runner that passes on a fixed number is noticed.
        let args = "--exact probe --list --format pretty --ignored";
        let spec = IsolatedCommandSpec {
            program: script.as_os_str().to_os_string(),
            args: args.split(' ').map(OsString::from).collect(),
            current_dir: package_dir.to_path_buf(),
            env_set: env_set.clone(),
            env_remove,
            timeout: std::time::Duration::from_secs(30),
            max_stdout_bytes: 64 * 1024,
            max_stderr_bytes: 64 * 1024,
        };
        let out = match run_isolated_command(&self.wrap(&spec), cancel) {
            Ok(out) if !out.cancelled => out,
            Ok(_) | Err(ExecError::Cancelled) => return Err(ExecError::Cancelled),
            Err(err) => {
                return Err(contract(format!(
                    "cannot start Cargo's runner '{}': {err}",
                    self.name()
                )));
            }
        };
        let stdout = String::from_utf8_lossy(&out.stdout);
        let parent = format!("{MARKER}{}:", std::process::id());
        let values = ipc_env.iter().map(|(_, value)| *value);
        let expected = format!("{parent}{}|", Vec::from_iter(values).join(":"));
        let problem = match stdout.lines().find(|line| line.contains(MARKER)) {
            // The runner may add arguments of its own.
            Some(line)
                if line
                    .strip_prefix(&expected)
                    .is_some_and(|all| all.contains(args)) =>
            {
                return Ok(());
            }
            Some(line) if line.starts_with(&expected) => "drops or changes arguments of the test",
            Some(line) if !line.starts_with(MARKER) => "changes the output of the test",
            Some(line) if !line.starts_with(&parent) => "starts the test as a child process",
            Some(_) => "changes environment variables of the test or its output",
            None if out.exit_code == Some(0) => "hides the output of the test",
            None => {
                // An emulator, for example, cannot start a script.
                warn!(
                    exit_code = out.exit_code,
                    timed_out = out.timed_out,
                    "cannot check Cargo's runner with a shell script: {}",
                    diagnostic(&out.stderr)
                );
                return Ok(());
            }
        };
        Err(contract(format!(
            "Cargo's runner '{}' {problem} in package '{package_name}', but it has to replace itself by the test and leave environment and output as they are, in a shell script with: exec \"$@\"",
            self.name()
        )))
    }

    /// The name for messages, without the folder and the arguments, which can contain a secret.
    fn name(&self) -> String {
        let program = self.program().unwrap_or_default();
        let name = program.file_name().unwrap_or_default();
        name.to_string_lossy().into_owned()
    }

    fn wrap<'a>(&self, spec: &'a IsolatedCommandSpec) -> Cow<'a, IsolatedCommandSpec> {
        let Some(program) = self.program() else {
            return Cow::Borrowed(spec);
        };
        let mut wrapped = spec.clone();
        wrapped.program = program.into_os_string();
        wrapped.args = self.command.iter().skip(1).map(OsString::from).collect();
        wrapped.args.push(spec.program.clone());
        // The pretty list is the terse one with a total, which shows that the list is complete.
        let pretty = |arg: &OsString| match arg.to_str() {
            Some("terse") if lists_tests(spec) => OsString::from("pretty"),
            _ => arg.clone(),
        };
        wrapped.args.extend(spec.args.iter().map(pretty));
        Cow::Owned(wrapped)
    }

    /// Fails if the tests in `spec` did not run or were not listed, since the exit code of the runner
    /// would count as a verdict. libtest announces how many tests it runs or has listed.
    fn check_output(
        &self,
        spec: &IsolatedCommandSpec,
        out: &IsolatedCommandOutput,
    ) -> Result<(), ExecError> {
        if self.command.is_empty()
            || out.timed_out
            || out.cancelled
            || out.output_limit_exceeded.is_some()
            || is_runtime_ipc_failure(out.exit_code, &out.stderr)
        {
            return Ok(());
        }
        let stdout = String::from_utf8_lossy(&out.stdout);
        let complete = if lists_tests(spec) {
            let count = |suffix| stdout.lines().filter(|line| line.ends_with(suffix)).count();
            let total = (count(": test"), count(": benchmark"));
            out.exit_code == Some(0)
                && stdout.lines().filter_map(|line| line.split_once(", ")).any(
                    |(tests, benchmarks)| {
                        (announced(tests, "test"), announced(benchmarks, "benchmark"))
                            == (Some(total.0), Some(total.1))
                    },
                )
        } else {
            let requested = match spec.args.iter().position(|arg| arg == "--") {
                Some(end) => spec.args.len() - end - 1,
                None => {
                    let is_name = |arg: &&OsString| !arg.to_string_lossy().starts_with('-');
                    spec.args.iter().filter(is_name).count()
                }
            };
            stdout
                .lines()
                .filter_map(|line| line.strip_prefix("running "))
                .any(|tests| announced(tests, "test") == Some(requested))
        };
        if complete {
            return Ok(());
        }
        Err(contract(format!(
            "Cargo's runner '{}' did not run the requested tests (exit code {:?}, signal {:?}): {}",
            self.name(),
            out.exit_code,
            out.exit_signal,
            diagnostic(&out.stderr)
        )))
    }
}

impl BaselineCommandRunner for CargoTestRunner {
    fn run_command(
        &self,
        spec: &IsolatedCommandSpec,
        cancel: &CancellationToken,
    ) -> Result<IsolatedCommandOutput, ExecError> {
        let output = run_isolated_command(&self.wrap(spec), cancel)?;
        self.check_output(spec, &output)?;
        Ok(output)
    }

    fn run_command_with_early_stop(
        &self,
        spec: &IsolatedCommandSpec,
        cancel: &CancellationToken,
        policy: &LibtestEarlyStopPolicy,
    ) -> Result<EarlyStopCommandOutput, ExecError> {
        let stopped = run_isolated_command_with_early_stop(&self.wrap(spec), cancel, policy)?;
        if !stopped.early_stopped {
            self.check_output(spec, &stopped.output)?;
        }
        Ok(stopped)
    }
}

fn lists_tests(spec: &IsolatedCommandSpec) -> bool {
    spec.args.first().is_some_and(|arg| arg == "--list")
}

/// The number in a text such as `1 test` or `2 tests`.
fn announced(text: &str, noun: &str) -> Option<usize> {
    let (count, rest) = text.split_once(' ')?;
    let plural = rest.strip_prefix(noun)?;
    // With `--shuffle`, the seed follows in parentheses.
    let complete = ["", "s"].contains(&plural.split(" (").next()?);
    complete.then(|| count.parse().ok())?
}

fn has_runner(configs: &[(&PathBuf, Table)], triple: &str) -> bool {
    configs.iter().any(|(_, config)| {
        let target = config.get("target").and_then(|targets| targets.get(triple));
        target.is_some_and(|target| target.get("runner").is_some())
    })
}

fn contract(detail: String) -> ExecError {
    ExecError::IpcContract { detail }
}

fn diagnostic(stderr: &[u8]) -> String {
    sanitize_diagnostic_fragment(
        &String::from_utf8_lossy(stderr),
        DEFAULT_MAX_DIAGNOSTIC_BYTES,
    )
}

fn split(command: &str) -> Vec<String> {
    command.split_whitespace().map(str::to_owned).collect()
}

/// A setting that is a string or a list of strings.
fn strings(value: &Value, key: &str) -> Result<Vec<String>, ExecError> {
    let parts = match value {
        Value::Array(parts) => parts.as_slice(),
        other => std::slice::from_ref(other),
    };
    parts
        .iter()
        .map(|part| part.as_str().map(str::to_owned))
        .collect::<Option<_>>()
        .ok_or_else(|| contract(format!("{key} is neither a string nor a list of strings")))
}

fn non_empty(command: Vec<String>, key: &str) -> Result<Vec<String>, ExecError> {
    if command.is_empty() {
        return Err(contract(format!("{key} is empty")));
    }
    Ok(command)
}

fn hash_file(hasher: &mut FramedHasher, workspace_root: &Path, path: &Path) {
    // The place inside of the workspace tells the scripts of two packages apart.
    let place = path.strip_prefix(workspace_root).unwrap_or(Path::new(""));
    hasher.update_str(&place.to_string_lossy());
    hasher.update_str(&access(path));
    let content = fs::File::open(path)
        .ok()
        .and_then(|file| read_bounded(file, MAX_RUNNER_FILE_BYTES).ok());
    if let Some(content) = content {
        hasher.update_bytes(&content);
        return;
    }
    // Some programs, such as `sudo`, can be started but not read.
    let metadata = fs::metadata(path).ok();
    let modified = metadata.as_ref().and_then(|data| data.modified().ok());
    let age = modified.and_then(|time| time.duration_since(UNIX_EPOCH).ok());
    hasher.update_str(&format!("{:?} {age:?}", metadata.map(|data| data.len())));
}

/// What decides whether the system can start a file or skips it in `PATH`.
#[cfg(unix)]
fn access(path: &Path) -> String {
    use std::os::unix::fs::MetadataExt;
    fs::metadata(path).map_or_else(
        |_| String::new(),
        |data| format!("{:o} {} {}", data.mode(), data.uid(), data.gid()),
    )
}

#[cfg(not(unix))]
fn access(_: &Path) -> String {
    String::new()
}

/// Reads `config` or `config.toml` of a `.cargo` folder. Cargo prefers the former if both exist.
fn read_config(dir: &Path) -> Result<Option<Table>, ExecError> {
    for name in ["config", "config.toml"] {
        let path = dir.join(name);
        // Like Cargo, skip what cannot be seen, for example in a folder of another user.
        if !path.exists() {
            continue;
        }
        let file = fs::File::open(&path)
            .map_err(|err| contract(format!("cannot read {}: {err}", path.display())))?;
        let text = read_bounded_utf8(file, MAX_CONFIG_BYTES)
            .map_err(|err| contract(format!("cannot read {}: {err}", path.display())))?;
        return text.parse().map(Some).map_err(|err: toml::de::Error| {
            contract(format!(
                "cannot parse {}: {}",
                path.display(),
                err.message()
            ))
        });
    }
    Ok(None)
}

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
mod tests {
    use std::ffi::{OsStr, OsString};
    use std::fs;
    use std::path::{Path, PathBuf};
    use std::time::Duration;

    use turtles_model::{CacheKey, FramedHasher};

    use super::CargoTestRunner;
    use crate::process::{IsolatedCommandOutput, IsolatedCommandSpec};
    #[cfg(unix)]
    use crate::{BaselineCommandRunner, process::LibtestEarlyStopPolicy};

    const HOST: &str = "x86_64-unknown-linux-gnu";

    fn write(path: PathBuf, content: &str) {
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(path, content).unwrap();
    }

    fn runner(command: &[&str]) -> CargoTestRunner {
        CargoTestRunner {
            command: command.iter().map(|part| (*part).to_owned()).collect(),
            ..CargoTestRunner::default()
        }
    }

    fn rustflags() -> CacheKey {
        FramedHasher::new("test").finalize_cache_key()
    }

    fn spec() -> IsolatedCommandSpec {
        IsolatedCommandSpec {
            program: OsString::from("/deps/test"),
            args: vec![OsString::from("--exact"), OsString::from("name")],
            current_dir: std::env::temp_dir(),
            env_set: vec![(OsString::from("KEY"), OsString::from("value"))],
            env_remove: Vec::new(),
            timeout: Duration::from_secs(30),
            max_stdout_bytes: 1024,
            max_stderr_bytes: 1024,
        }
    }

    /// The runner with its arguments and, after `!`, the unsupported settings, or the error. Looks
    /// only in the workspace and in the folder above it, and not in the folders of this computer.
    fn lookup(ws: &Path, home: Option<&Path>, env: &[(&str, &str)]) -> Result<String, String> {
        let env_var = |name: &str| {
            let found = env.iter().find(|(key, _)| *key == name);
            Ok(found.map(|(_, value)| (*value).to_owned()))
        };
        let parents = [ws, ws.parent().unwrap()].map(|dir| dir.join(".cargo"));
        let home = home.map(Path::to_path_buf);
        let found = CargoTestRunner::lookup(ws, &parents, home, HOST, env_var)
            .map_err(|err| err.to_string())?;
        let program = found.program().unwrap_or_default();
        let mut line = vec![program.to_str().unwrap().to_owned()];
        line.extend(found.command.iter().skip(1).cloned());
        line.extend(found.unsupported.iter().map(|name| format!("!{name}")));
        Ok(line.join("|"))
    }

    #[test]
    fn the_nearest_configuration_wins_and_paths_are_relative_to_its_folder() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        let ws = root.join("outer/ws");
        let home = root.join("home/.cargo");
        fs::create_dir_all(&ws).unwrap();
        let read = || lookup(&ws, Some(&home), &[]).unwrap();
        assert_eq!(read(), "");

        write(
            home.join("config.toml"),
            &format!("[target.{HOST}]\nrunner = 'limit  --memory 1G'\n"),
        );
        assert_eq!(read(), "limit|--memory|1G");

        write(
            root.join("outer/.cargo/config.toml"),
            &format!("[target.{HOST}]\nrunner = ['tools/limit.sh', 'a b']\n"),
        );
        let outer = format!(
            "{}|a b",
            root.join("outer").join("tools/limit.sh").display()
        );
        assert_eq!(read(), outer);

        // It wins over a nearer `cfg(..)`, but a nearer included file could have another runner.
        let near = "[target.other]\nrunner = 'x'\n[target.'cfg(unix)']\nrunner = 'y'\n";
        write(ws.join(".cargo/config.toml"), near);
        assert_eq!(read(), outer);
        write(
            ws.join(".cargo/config.toml"),
            &format!("include = ['x.toml']\n{near}"),
        );
        assert_eq!(read(), format!("{outer}|!include"));
        fs::remove_file(root.join("outer/.cargo/config.toml")).unwrap();
        fs::remove_file(home.join("config.toml")).unwrap();
        assert_eq!(read(), "|!include|!target.'cfg(..)'.runner");

        // Cargo prefers `config` to `config.toml`.
        write(
            ws.join(".cargo/config"),
            &format!("[target.{HOST}]\nrunner = 'near'\n"),
        );
        assert_eq!(read(), "near");
    }

    #[test]
    fn the_environment_and_the_build_target_are_respected() {
        let dir = tempfile::tempdir().unwrap();
        let ws = &dir.path().join("ws");
        let config = |build: &str| {
            write(
                ws.join(".cargo/config.toml"),
                &format!(
                    "{build}\n[target.{HOST}]\nrunner = 'host'\n[target.musl]\nrunner = 'm'\n"
                ),
            );
        };
        config("");
        let env = |vars: &[(&str, &str)]| lookup(ws, None, vars).unwrap();
        assert_eq!(env(&[]), "host");
        let variable = "CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_RUNNER";
        assert_eq!(env(&[(variable, "limit 1G")]), "limit|1G");
        let script = std::env::current_dir().unwrap().join("./limit.sh");
        assert_eq!(env(&[(variable, "./limit.sh")]), script.to_str().unwrap());
        assert_eq!(env(&[("CARGO_BUILD_TARGET", "musl")]), "m");
        assert_eq!(env(&[("CARGO_BUILD_TARGET", "specs/musl.json")]), "m");
        assert_eq!(env(&[("CARGO_BUILD_TARGET", "host-tuple")]), "host");

        config("build.target = 'musl'");
        assert_eq!(env(&[]), "m");
        assert_eq!(env(&[("CARGO_TARGET_MUSL_RUNNER", "limit")]), "limit");
        config("build.target = ['musl']");
        assert_eq!(env(&[]), "m");
        config("build.target = ['musl', 'other']");
        assert_eq!(env(&[]), "|!several values in build.target");

        // The build does not read the file above the workspace, except as the one of CARGO_HOME.
        config("");
        let above = dir.path().join(".cargo");
        write(above.join("config.toml"), "build.target = 'musl'");
        assert_eq!(env(&[]), "host|!build.target above the workspace");
        assert_eq!(lookup(ws, Some(&above), &[]).unwrap(), "m");
        write(above.join("config.toml"), "build.target = 'other'");
        assert_eq!(env(&[]), "host");
        assert_eq!(
            env(&[("CARGO_TARGET_OTHER_RUNNER", "limit")]),
            "host|!build.target above the workspace"
        );
    }

    #[test]
    fn a_setting_that_cargo_rejects_is_an_error() {
        let dir = tempfile::tempdir().unwrap();
        let ws = dir.path().join("ws");
        let file = dir.path().join(".cargo/config.toml");
        for (config, message) in [
            ("not toml".to_owned(), "cannot parse"),
            ("target = 5".to_owned(), "not a table"),
            (format!("target.{HOST}.runner = 5"), "neither a string"),
            (
                format!("target.{HOST}.runner = ['a', 5]"),
                "neither a string",
            ),
            (format!("target.{HOST}.runner = ' '"), "is empty"),
            (format!("target.{HOST}.runner = []"), "is empty"),
        ] {
            write(file.clone(), &config);
            let err = lookup(&ws, None, &[]).unwrap_err();
            assert!(err.contains(message), "{config}: {err}");
        }

        // Cargo ignores a plain file with the name of the folder.
        fs::remove_dir_all(dir.path().join(".cargo")).unwrap();
        write(dir.path().join(".cargo"), "");
        assert_eq!(lookup(&ws, None, &[]).unwrap(), "");
    }

    #[test]
    fn the_runner_comes_before_the_test_program_and_its_arguments() {
        let spec = spec();
        let limit = runner(&["limit", "1G"]);
        let wrapped = limit.wrap(&spec);
        assert_eq!(wrapped.program, "limit");
        assert_eq!(wrapped.args, ["1G", "/deps/test", "--exact", "name"]);
        assert_eq!(wrapped.current_dir, spec.current_dir);
        assert_eq!(wrapped.env_set, spec.env_set);

        let none = runner(&[]);
        let direct = none.wrap(&spec);
        assert_eq!(direct.program, "/deps/test");
        assert_eq!(direct.args, spec.args);
    }

    #[test]
    fn the_digest_follows_the_command_and_the_files_it_names() {
        assert_eq!(runner(&[]).fold_into(rustflags()), rustflags());
        assert_ne!(
            runner(&["limit", "1G"]).fold_into(rustflags()),
            runner(&["limit", "2G"]).fold_into(rustflags())
        );

        // A workspace with two packages and a tool next to them.
        let digests = |root: &Path| {
            let in_workspace = |command: &[&str]| CargoTestRunner {
                base: root.to_path_buf(),
                workspace_root: root.to_path_buf(),
                package_dirs: vec![root.join("one"), root.join("two")],
                ..runner(command)
            };
            [
                in_workspace(&["./tools/limit.sh"]),
                in_workspace(&["sh", "../tools/limit.sh"]),
                in_workspace(&["limit", "--script=../tools/limit.sh"]),
                in_workspace(&["sh", "limit.sh"]),
            ]
            .map(|runner| runner.fold_into(rustflags()))
        };
        let changed = |before: &[CacheKey; 4], after: &[CacheKey; 4]| -> Vec<bool> {
            before.iter().zip(after).map(|(b, a)| b != a).collect()
        };
        let (first, other) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
        for dir in [&first, &other] {
            write(dir.path().join("tools/limit.sh"), "ulimit -v 1000");
            write(dir.path().join("one/limit.sh"), "ulimit -v 1000");
            write(dir.path().join("two/limit.sh"), "ulimit -v 2000");
        }
        let before = digests(first.path());
        // The place of the workspace does not matter.
        assert_eq!(before, digests(other.path()));

        write(first.path().join("tools/limit.sh"), "ulimit -v 3000");
        let tool = digests(first.path());
        assert_eq!(changed(&before, &tool), [true, true, true, false]);
        write(first.path().join("two/limit.sh"), "ulimit -v 3000");
        let second = digests(first.path());
        assert_eq!(changed(&tool, &second), [false, false, false, true]);
        fs::remove_file(first.path().join("one/limit.sh")).unwrap();
        let removed = digests(first.path());
        assert_eq!(changed(&second, &removed), [false, false, false, true]);
    }

    #[test]
    fn a_failure_before_the_test_starts_is_not_a_verdict() {
        let output = |exit_code, stdout: &str| IsolatedCommandOutput {
            exit_code,
            exit_signal: None,
            stdout: stdout.as_bytes().to_vec(),
            stderr: b"limit: no such service".to_vec(),
            timed_out: false,
            cancelled: false,
            output_limit_exceeded: None,
            duration_ms: 1,
        };
        let limit = runner(&["/opt/limit", "--api-key", "secret"]);
        let check = |args: &[&str], out: &IsolatedCommandOutput| {
            let spec = IsolatedCommandSpec {
                args: args.iter().map(OsString::from).collect(),
                ..spec()
            };
            limit
                .check_output(&spec, out)
                .map_err(|err| err.to_string())
        };
        let one = ["--exact", "name"];
        let two = ["--exact", "--test-threads=2", "--", "a", "-b"];
        let list = ["--list", "--format", "terse"];
        for (args, exit_code, stdout) in [
            (&one[..], Some(1), ""),
            (&one, Some(0), ""),
            (&one, None, ""),
            (&one, Some(1), "running under a limit of 1G\n"),
            (&one, Some(0), "running 0 tests\n"),
            (&two, Some(0), "running 1 test\n"),
            (&list, Some(0), ""),
            (&list, Some(1), "0 tests, 0 benchmarks\n"),
            (&list, Some(0), "a: test\n\n2 tests, 0 benchmarks\n"),
        ] {
            let err = check(args, &output(exit_code, stdout)).unwrap_err();
            assert!(err.contains("'limit' did not run"), "{stdout}: {err}");
            assert!(err.contains("no such service"), "{stdout}: {err}");
        }
        for (args, exit_code, stdout) in [
            (&one[..], Some(101), "hello\nrunning 1 test\n"),
            (&["--exact", "--", "-b"], Some(0), "running 1 test\n"),
            (&one, Some(0), "running 1 test (shuffle seed: 7)\n"),
            (&two, Some(0), "running 2 tests\n"),
            (&list, Some(0), "0 tests, 0 benchmarks\n"),
            (
                &list,
                Some(0),
                "a: test\nb: benchmark\n\n1 test, 1 benchmark\n",
            ),
        ] {
            check(args, &output(exit_code, stdout)).unwrap();
        }
        let timed_out = IsolatedCommandOutput {
            timed_out: true,
            ..output(None, "")
        };
        check(&one, &timed_out).unwrap();
        runner(&[])
            .check_output(&spec(), &output(Some(1), ""))
            .unwrap();
    }

    #[test]
    fn the_digest_covers_every_program_of_that_name_in_path() {
        let dir = tempfile::tempdir().unwrap();
        let folders = ["first", "second"].map(|name| dir.path().join(name));
        for folder in &folders {
            write(folder.join("limit"), "exec \"$@\"");
        }
        let path = std::env::join_paths(&folders).unwrap();
        // Also as an argument of another program.
        let digests = || {
            [
                runner(&["limit"]),
                runner(&["nice", "-n", "1", "limit"]),
                runner(&["nice", "--run=limit"]),
            ]
            .map(|runner| runner.fold_with_path(rustflags(), &path))
        };
        // The same folders, but in a search path that the runner sets itself.
        let assignment = format!("PATH={}", path.to_str().unwrap());
        let own_path =
            || runner(&["env", &assignment, "limit"]).fold_with_path(rustflags(), OsStr::new(""));
        let own_before = own_path();
        let all_changed = |before: &[CacheKey; 3], after: &[CacheKey; 3]| {
            before.iter().zip(after).all(|(b, a)| b != a)
        };
        let before = digests();
        // The system starts the second one if the first one is not executable.
        write(folders[1].join("limit"), "ulimit -v 1000; exec \"$@\"");
        let after = digests();
        assert!(all_changed(&before, &after));
        assert_ne!(own_before, own_path());

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let set_mode = |mode| {
                let mode = fs::Permissions::from_mode(mode);
                fs::set_permissions(folders[0].join("limit"), mode).unwrap();
            };
            set_mode(0o755);
            let executable = digests();
            assert!(all_changed(&after, &executable));
            // Not for the owner any more.
            set_mode(0o655);
            assert!(all_changed(&executable, &digests()));
        }
    }

    #[cfg(unix)]
    #[test]
    fn both_ways_to_start_a_test_notice_that_it_never_started() {
        let cancel = crate::CancellationToken::new();
        let policy = LibtestEarlyStopPolicy {
            ordered_test_names: vec!["name".to_owned()],
            grace_after_non_first_failure: Duration::from_millis(50),
        };
        let failing = runner(&["false"]);
        let plain = failing.run_command(&spec(), &cancel).unwrap_err();
        let early_stop = failing
            .run_command_with_early_stop(&spec(), &cancel, &policy)
            .unwrap_err();
        for err in [plain, early_stop] {
            assert!(
                err.to_string().contains("did not run the requested tests"),
                "{err}"
            );
        }
    }

    #[cfg(unix)]
    #[test]
    fn a_runner_that_hides_the_test_is_rejected() {
        let dir = tempfile::tempdir().unwrap();
        let tests = tempfile::tempdir().unwrap();
        let verify = |command: &[&str]| {
            let cancel = crate::CancellationToken::new();
            runner(command).probe(dir.path(), tests.path(), "package", &cancel)
        };
        verify(&["env"]).unwrap();
        // It cannot start a script, so it cannot be judged.
        verify(&["false"]).unwrap();
        let missing = verify(&["/no/such/runner", "secret"]).unwrap_err();
        let missing = missing.to_string();
        assert!(missing.contains("cannot start Cargo's runner 'runner'"));
        assert!(!missing.contains("secret"), "{missing}");
        // A relative script is found from the folder of the package, as for a test.
        fs::write(tests.path().join("limit.sh"), "\"$@\"; exit $?").unwrap();
        let err = verify(&["sh", "limit.sh"]).unwrap_err();
        assert!(err.to_string().contains("child process"), "{err}");

        for (script, problem) in [
            ("exec \"$@\"", None),
            ("echo limit; exec \"$@\" 2>&1", None),
            ("exec \"$@\" --test-threads=1", None),
            (
                "exec \"$1\" \"$2\" \"$3\" \"$4\"",
                Some("drops or changes arguments"),
            ),
            ("\"$@\"; exit $?", Some("child process")),
            ("\"$@\"; echo done", Some("child process")),
            ("printf 'run: '; exec \"$@\"", Some("changes the output")),
            ("\"$@\" | sed 's/^/> /'", Some("changes the output")),
            ("exec \"$@\" >/dev/null", Some("hides the output")),
            (
                "unset TURTLES_REACH_OUT; exec \"$@\"",
                Some("environment variables"),
            ),
            (
                "unset TURTLES_MUTANT_ID; exec \"$@\"",
                Some("environment variables"),
            ),
            (
                "[ \"$2\" != --exact ] || { \"$@\"; exit; }; exec \"$@\"",
                Some("child process"),
            ),
            (": \"${CARGO_MANIFEST_DIR:?}\"; exec \"$@\"", None),
        ] {
            let result = verify(&["/bin/sh", "-c", script, "sh"]).map_err(|err| err.to_string());
            match problem {
                None => assert_eq!(result, Ok(()), "{script}"),
                Some(problem) => assert!(result.unwrap_err().contains(problem), "{script}"),
            }
        }
        assert_eq!(fs::read_dir(dir.path()).unwrap().count(), 0);
    }
}
