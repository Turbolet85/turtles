#![forbid(unsafe_code)]

mod common;

use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::sync::Mutex;
use std::time::SystemTime;

use common::{try_create_escape_symlink, workspace_root};

static PWSH_MUTEX: Mutex<()> = Mutex::new(());

fn prepare_pwsh_runtime_dirs(runtime_dir: &Path) {
    for subdir in ["home", "cache", "data", "config", "dotnet"] {
        fs::create_dir_all(runtime_dir.join(subdir)).expect("create isolated pwsh runtime subdir");
    }
}

fn apply_isolated_pwsh_runtime_env(cmd: &mut Command, runtime_dir: &Path, isolate_home: bool) {
    prepare_pwsh_runtime_dirs(runtime_dir);
    if isolate_home {
        let isolated_home = runtime_dir.join("home");
        cmd.env("HOME", &isolated_home)
            .env("USERPROFILE", &isolated_home);
    }
    cmd.env("XDG_CACHE_HOME", runtime_dir.join("cache"))
        .env("XDG_DATA_HOME", runtime_dir.join("data"))
        .env("XDG_CONFIG_HOME", runtime_dir.join("config"))
        .env("DOTNET_CLI_HOME", runtime_dir.join("dotnet"))
        .env("POWERSHELL_TELEMETRY_OPTOUT", "1")
        .env("POWERSHELL_UPDATECHECK", "Off");
}

fn run_command_output(script: InstallScript, cmd: &mut Command) -> Output {
    match script {
        #[cfg(unix)]
        InstallScript::Posix => cmd.output().expect("run posix install script"),
        InstallScript::PowerShell => {
            let _guard = PWSH_MUTEX.lock().unwrap_or_else(|e| e.into_inner());
            cmd.output().expect("run pwsh install script")
        }
    }
}

#[derive(Clone, Copy, Debug)]
enum InstallScript {
    #[cfg(unix)]
    Posix,
    PowerShell,
}

impl InstallScript {
    fn label(self) -> &'static str {
        match self {
            #[cfg(unix)]
            Self::Posix => "scripts/install-local.sh",
            Self::PowerShell => "scripts/install-local.ps1",
        }
    }

    fn command(self, root: &Path) -> Command {
        match self {
            #[cfg(unix)]
            Self::Posix => {
                let mut cmd = Command::new(root.join("scripts/install-local.sh"));
                cmd.current_dir(root);
                cmd
            }
            Self::PowerShell => {
                let mut cmd = Command::new("pwsh");
                cmd.current_dir(root).args([
                    "-NoProfile",
                    "-NonInteractive",
                    "-File",
                    root.join("scripts/install-local.ps1")
                        .to_str()
                        .expect("UTF-8 script path"),
                ]);
                cmd
            }
        }
    }
}

fn pwsh_available() -> bool {
    let _guard = PWSH_MUTEX.lock().unwrap_or_else(|e| e.into_inner());
    let Ok(temp) = tempfile::tempdir() else {
        return false;
    };
    let mut cmd = Command::new("pwsh");
    apply_isolated_pwsh_runtime_env(&mut cmd, temp.path(), true);
    cmd.args([
        "-NoProfile",
        "-NonInteractive",
        "-Command",
        "$PSVersionTable.PSVersion.Major",
    ])
    .output()
    .is_ok_and(|out| out.status.success())
}

fn active_scripts() -> Vec<InstallScript> {
    let mut scripts = Vec::new();
    #[cfg(unix)]
    {
        scripts.push(InstallScript::Posix);
        if pwsh_available() {
            scripts.push(InstallScript::PowerShell);
        }
    }
    #[cfg(windows)]
    {
        scripts.push(InstallScript::PowerShell);
    }
    scripts
}

fn contains_ascii_word(haystack: &str, word: &str) -> bool {
    let bytes = haystack.as_bytes();
    let needle = word.as_bytes();
    if needle.is_empty() || needle.len() > bytes.len() {
        return false;
    }
    let is_word = |b: u8| b.is_ascii_alphanumeric() || b == b'_';
    for start in 0..=(bytes.len() - needle.len()) {
        if &bytes[start..start + needle.len()] == needle {
            let before_ok = start == 0 || !is_word(bytes[start - 1]);
            let after_idx = start + needle.len();
            let after_ok = after_idx == bytes.len() || !is_word(bytes[after_idx]);
            if before_ok && after_ok {
                return true;
            }
        }
    }
    false
}

fn assert_no_host_paths(label: &str, text: &str) {
    let lower = text.to_ascii_lowercase();
    for forbidden in [
        "/home/",
        "/users/",
        "c:\\users\\",
        "c:/users/",
        "/root/",
        "/var/folders/",
        "/private/var/",
    ] {
        assert!(
            !lower.contains(forbidden),
            "{label} must not contain hardcoded host path fragment {forbidden:?}"
        );
    }
}

fn assert_clean_plain_text(label: &str, bytes: &[u8]) {
    let text = std::str::from_utf8(bytes).expect("output must be valid UTF-8");
    assert!(
        !bytes.iter().any(|&b| b == 0x1b
            || b == 0x07
            || b == 0x7f
            || (b < 0x20 && b != b'\n' && b != b'\r')),
        "{label} contained ANSI/control bytes: {text:?}"
    );
}

fn assert_usage_failure(label: &str, output: &Output) {
    assert_eq!(
        output.status.code(),
        Some(2),
        "{label}: expected exit 2, got {:?}\nstdout: {}\nstderr: {}",
        output.status.code(),
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(
        output.stdout.is_empty(),
        "{label}: expected empty stdout on exit 2, got: {:?}",
        String::from_utf8_lossy(&output.stdout)
    );
    assert_clean_plain_text(label, &output.stderr);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.starts_with("install-local: error: "),
        "{label}: expected stderr starting with 'install-local: error: ', got: {stderr:?}"
    );
}

fn installed_bin_name(base: &str) -> String {
    if cfg!(windows) {
        format!("{base}.exe")
    } else {
        base.to_owned()
    }
}

fn resolve_real_cargo_home() -> Option<PathBuf> {
    if let Some(cargo_home) = env::var_os("CARGO_HOME").filter(|v| !v.is_empty()) {
        return Some(PathBuf::from(cargo_home));
    }
    let home = env::var_os("HOME")
        .filter(|v| !v.is_empty())
        .or_else(|| env::var_os("USERPROFILE").filter(|v| !v.is_empty()))?;
    Some(PathBuf::from(home).join(".cargo"))
}

fn resolve_real_rustup_home() -> Option<PathBuf> {
    if let Some(rustup_home) = env::var_os("RUSTUP_HOME").filter(|v| !v.is_empty()) {
        return Some(PathBuf::from(rustup_home));
    }
    let home = env::var_os("HOME")
        .filter(|v| !v.is_empty())
        .or_else(|| env::var_os("USERPROFILE").filter(|v| !v.is_empty()))?;
    let candidate = PathBuf::from(home).join(".rustup");
    candidate.exists().then_some(candidate)
}

#[derive(Debug, PartialEq, Eq)]
struct FileSnapshot {
    exists: bool,
    is_symlink: bool,
    len: u64,
    modified: Option<SystemTime>,
}

fn snapshot_file(path: &Path) -> FileSnapshot {
    match fs::symlink_metadata(path) {
        Ok(meta) => FileSnapshot {
            exists: true,
            is_symlink: meta.file_type().is_symlink(),
            len: meta.len(),
            modified: meta.modified().ok(),
        },
        Err(_) => FileSnapshot {
            exists: false,
            is_symlink: false,
            len: 0,
            modified: None,
        },
    }
}

fn apply_isolated_install_env(
    cmd: &mut Command,
    root: &Path,
    fake_home: &Path,
    runtime_dir: &Path,
    real_cargo_home: Option<&Path>,
    real_rustup_home: Option<&Path>,
) {
    if let Some(cargo_home) = real_cargo_home {
        cmd.env("CARGO_HOME", cargo_home);
    }
    if let Some(rustup_home) = real_rustup_home {
        cmd.env("RUSTUP_HOME", rustup_home);
    }
    cmd.env("HOME", fake_home)
        .env("USERPROFILE", fake_home)
        .env("CARGO_TARGET_DIR", root.join("target"));
    apply_isolated_pwsh_runtime_env(cmd, runtime_dir, false);
    for key in [
        "RUSTFLAGS",
        "CARGO_ENCODED_RUSTFLAGS",
        "RUSTDOCFLAGS",
        "LLVM_PROFILE_FILE",
        "CARGO_LLVM_COV",
        "CARGO_LLVM_COV_TARGET_DIR",
        "CARGO_INSTALL_ROOT",
        "TURTLES_MUTANT_ID",
        "TURTLES_REACH_OUT",
        "RUST_LOG",
    ] {
        cmd.env_remove(key);
    }
}

fn collect_relative_paths_no_follow(root: &Path) -> Vec<PathBuf> {
    let mut discovered = Vec::new();
    let mut stack = vec![(root.to_path_buf(), PathBuf::new())];
    while let Some((abs_dir, rel_dir)) = stack.pop() {
        let entries = fs::read_dir(&abs_dir)
            .unwrap_or_else(|err| panic!("read dir {}: {err}", abs_dir.display()));
        for entry in entries {
            let entry = entry
                .unwrap_or_else(|err| panic!("read dir entry in {}: {err}", abs_dir.display()));
            let file_type = entry
                .file_type()
                .unwrap_or_else(|err| panic!("file_type for {}: {err}", entry.path().display()));
            let rel_path = rel_dir.join(entry.file_name());
            discovered.push(rel_path.clone());
            if file_type.is_dir() && !file_type.is_symlink() {
                stack.push((entry.path(), rel_path));
            }
        }
    }
    discovered.sort();
    discovered
}

fn assert_no_install_artifacts_in_home(fake_home: &Path) {
    const FORBIDDEN_NAMES: &[&str] = &[
        ".cargo",
        "turtles",
        "turtles.exe",
        "cargo-turtles",
        "cargo-turtles.exe",
        ".crates.toml",
        ".crates2.json",
    ];

    let discovered = collect_relative_paths_no_follow(fake_home);
    let mut violations = Vec::new();

    for rel_path in &discovered {
        if let Some(name) = rel_path.file_name() {
            let lower = name.to_string_lossy().to_ascii_lowercase();
            if FORBIDDEN_NAMES.contains(&lower.as_str()) {
                violations.push(rel_path.display().to_string());
                continue;
            }
        }
        let components: Vec<String> = rel_path
            .components()
            .map(|c| c.as_os_str().to_string_lossy().to_ascii_lowercase())
            .collect();
        if components.as_slice() == ["bin"] || components.as_slice() == [".cargo", "bin"] {
            violations.push(rel_path.display().to_string());
        }
    }

    assert!(
        fs::symlink_metadata(fake_home.join("bin")).is_err(),
        "isolated local install must never create HOME/bin; discovered relative paths: {discovered:?}"
    );
    assert!(
        fs::symlink_metadata(fake_home.join(".cargo").join("bin")).is_err(),
        "isolated local install must never create HOME/.cargo/bin; discovered relative paths: {discovered:?}"
    );
    assert!(
        violations.is_empty(),
        "isolated local install must never write install artifacts into HOME/USERPROFILE (violations: {violations:?}); discovered relative paths: {discovered:?}"
    );
}

fn verify_installed_prefix(prefix: &Path, expected_version_line: &str) {
    let bin_dir = prefix.join("bin");
    let turtles_bin = bin_dir.join(installed_bin_name("turtles"));
    let cargo_turtles_bin = bin_dir.join(installed_bin_name("cargo-turtles"));

    for bin in [&turtles_bin, &cargo_turtles_bin] {
        let meta = fs::symlink_metadata(bin)
            .unwrap_or_else(|err| panic!("expected installed binary {}: {err}", bin.display()));
        assert!(
            meta.file_type().is_file() && !meta.file_type().is_symlink(),
            "installed binary must be a regular non-symlink file: {}",
            bin.display()
        );
    }

    assert!(
        !prefix.join(".crates.toml").exists(),
        "isolated install must not write .crates.toml"
    );
    assert!(
        !prefix.join(".crates2.json").exists(),
        "isolated install must not write .crates2.json"
    );

    let direct_out = Command::new(&turtles_bin)
        .arg("--version")
        .env_remove("RUST_LOG")
        .env_remove("OTEL_EXPORTER_OTLP_ENDPOINT")
        .env_remove("TURTLES_MUTANT_ID")
        .env_remove("TURTLES_REACH_OUT")
        .output()
        .expect("run installed turtles --version");
    assert!(
        direct_out.status.success(),
        "installed turtles --version failed: {}",
        String::from_utf8_lossy(&direct_out.stderr)
    );
    assert!(
        direct_out.stderr.is_empty(),
        "installed turtles --version emitted stderr: {:?}",
        String::from_utf8_lossy(&direct_out.stderr)
    );
    assert_eq!(
        String::from_utf8(direct_out.stdout).expect("UTF-8 stdout"),
        expected_version_line
    );

    let cargo_sub_out = Command::new(&cargo_turtles_bin)
        .args(["turtles", "--version"])
        .env_remove("RUST_LOG")
        .env_remove("OTEL_EXPORTER_OTLP_ENDPOINT")
        .env_remove("TURTLES_MUTANT_ID")
        .env_remove("TURTLES_REACH_OUT")
        .output()
        .expect("run installed cargo-turtles turtles --version");
    assert!(
        cargo_sub_out.status.success(),
        "installed cargo-turtles turtles --version failed: {}",
        String::from_utf8_lossy(&cargo_sub_out.stderr)
    );
    assert!(
        cargo_sub_out.stderr.is_empty(),
        "installed cargo-turtles turtles --version emitted stderr: {:?}",
        String::from_utf8_lossy(&cargo_sub_out.stderr)
    );
    assert_eq!(
        String::from_utf8(cargo_sub_out.stdout).expect("UTF-8 stdout"),
        expected_version_line
    );
}

#[test]
#[serial_test::file_serial]
fn local_install_scripts_enforce_parity_hygiene_and_leave_five_verb_harness_unchanged() {
    let root = workspace_root();
    let sh_path = root.join("scripts/install-local.sh");
    let ps1_path = root.join("scripts/install-local.ps1");

    for (name, path) in [
        ("scripts/install-local.sh", &sh_path),
        ("scripts/install-local.ps1", &ps1_path),
    ] {
        let bytes = fs::read(path).unwrap_or_else(|e| panic!("read {name}: {e}"));
        assert!(
            !bytes.starts_with(&[0xEF, 0xBB, 0xBF]),
            "{name} must be UTF-8 without BOM"
        );
        assert!(
            !bytes.contains(&b'\r'),
            "{name} must use LF-only line endings"
        );
        let text = String::from_utf8(bytes).unwrap_or_else(|e| panic!("{name} valid UTF-8: {e}"));

        for required in [
            "--root",
            "--prefix",
            "--offline",
            "--allow-network",
            "--help",
            "--locked",
            "--bins",
            "--profile",
            "release",
            "--force",
            "--no-track",
            "CARGO_INSTALL_ROOT",
            "CARGO_TERM_COLOR",
            "turtles-cli",
            "cargo-turtles",
            "--version",
            "faultkit",
            "loom",
            "generator",
            "serial_test",
            "proptest",
            "mockall",
            "hdrhistogram",
        ] {
            assert!(
                text.contains(required),
                "{name} missing required parity token: {required}"
            );
        }

        for forbidden in [
            "--features",
            "--all-features",
            "chaos-failpoints",
            "CARGO_REGISTRY_TOKEN",
            "Invoke-WebRequest",
        ] {
            assert!(
                !text.contains(forbidden),
                "{name} must never contain forbidden token: {forbidden}"
            );
        }
        for forbidden_word in ["curl", "wget"] {
            assert!(
                !contains_ascii_word(&text, forbidden_word),
                "{name} must never reference download tool: {forbidden_word}"
            );
        }
        assert_no_host_paths(name, &text);
    }

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;

        let mode = fs::metadata(&sh_path)
            .expect("stat scripts/install-local.sh")
            .permissions()
            .mode();
        assert_ne!(
            mode & 0o111,
            0,
            "scripts/install-local.sh must have executable permission bits"
        );

        let bash_check = Command::new("bash")
            .current_dir(&root)
            .args(["-n", "scripts/install-local.sh"])
            .output()
            .expect("run bash -n scripts/install-local.sh");
        assert!(
            bash_check.status.success(),
            "bash -n scripts/install-local.sh failed: {}",
            String::from_utf8_lossy(&bash_check.stderr)
        );
    }

    if cfg!(windows) || pwsh_available() {
        let pwsh_temp = tempfile::tempdir().expect("tempdir for isolated pwsh parser check");
        let ps_cmd = "$errs = $null; [void][System.Management.Automation.Language.Parser]::ParseFile(\"scripts/install-local.ps1\", [ref]$null, [ref]$errs); Write-Output \"pwsh_parse_errors=$($errs.Count)\"; if ($errs.Count -ne 0) { exit 1 }";
        let mut pwsh_cmd = Command::new("pwsh");
        pwsh_cmd
            .current_dir(&root)
            .args(["-NoProfile", "-NonInteractive", "-Command", ps_cmd]);
        apply_isolated_pwsh_runtime_env(&mut pwsh_cmd, pwsh_temp.path(), true);
        let pwsh_check = run_command_output(InstallScript::PowerShell, &mut pwsh_cmd);
        assert!(
            pwsh_check.status.success(),
            "PowerShell AST parse failed (exit {:?}):\nstdout: {}\nstderr: {}",
            pwsh_check.status.code(),
            String::from_utf8_lossy(&pwsh_check.stdout),
            String::from_utf8_lossy(&pwsh_check.stderr)
        );
        let stdout = String::from_utf8_lossy(&pwsh_check.stdout);
        let stderr = String::from_utf8_lossy(&pwsh_check.stderr);
        assert_eq!(
            stdout.lines().last().map(str::trim),
            Some("pwsh_parse_errors=0"),
            "unexpected PowerShell parse output: stdout={stdout:?}, stderr={stderr:?}"
        );
    }

    let readme = fs::read_to_string(root.join("README.md")).expect("read README.md");
    for required in [
        "Local Release Build & Install (From Source)",
        "./scripts/install-local.sh",
        "scripts/install-local.ps1",
        "--root",
        "--allow-network",
    ] {
        assert!(
            readme.contains(required),
            "README.md missing local install documentation: {required}"
        );
    }
    assert_no_host_paths("README.md", &readme);

    let ci_gates_sh =
        fs::read_to_string(root.join("scripts/ci-gates.sh")).expect("read ci-gates.sh");
    assert!(
        ci_gates_sh.contains("Usage: $0 {boot|run|status|cleanup|logs}"),
        "scripts/ci-gates.sh must preserve the five-verb usage line"
    );
    let sh_dispatch = ci_gates_sh
        .rsplit_once("case \"${1:-}\" in")
        .expect("ci-gates.sh main dispatch")
        .1;
    for verb in ["boot)", "run)", "status)", "cleanup)", "logs)"] {
        assert!(
            sh_dispatch.contains(verb),
            "ci-gates.sh missing verb {verb}"
        );
    }
    assert!(
        !sh_dispatch.contains("install)"),
        "ci-gates.sh must not add an install verb"
    );

    let ci_gates_ps1 =
        fs::read_to_string(root.join("scripts/ci-gates.ps1")).expect("read ci-gates.ps1");
    assert!(
        ci_gates_ps1.contains("Usage: ci-gates.ps1 {boot|run|status|cleanup|logs}"),
        "scripts/ci-gates.ps1 must preserve the five-verb usage line"
    );
    let ps1_dispatch = ci_gates_ps1
        .rsplit_once("switch ($verb)")
        .expect("ci-gates.ps1 main dispatch")
        .1;
    for verb in ["'boot'", "'run'", "'status'", "'cleanup'", "'logs'"] {
        assert!(
            ps1_dispatch.contains(verb),
            "ci-gates.ps1 missing verb {verb}"
        );
    }
    assert!(
        !ps1_dispatch.contains("'install'"),
        "ci-gates.ps1 must not add an install verb"
    );
}

#[test]
#[serial_test::file_serial]
fn local_install_script_fails_closed_on_invalid_flags_missing_args_and_symlink_prefixes() {
    let root = workspace_root();
    let scripts = active_scripts();
    assert!(
        !scripts.is_empty(),
        "at least one host install script must be testable"
    );

    for script in scripts {
        let temp = tempfile::tempdir().expect("tempdir for fail-closed checks");
        let pwsh_runtime = temp.path().join("pwsh-runtime");
        let label = script.label();
        let make_cmd = || {
            let mut cmd = script.command(&root);
            if matches!(script, InstallScript::PowerShell) {
                apply_isolated_pwsh_runtime_env(&mut cmd, &pwsh_runtime, true);
            }
            cmd
        };

        // --help exits 0 with clean stdout and empty stderr.
        let mut help_cmd = make_cmd();
        help_cmd.arg("--help");
        let help_out = run_command_output(script, &mut help_cmd);
        assert!(
            help_out.status.success(),
            "{label} --help failed: {}",
            String::from_utf8_lossy(&help_out.stderr)
        );
        assert!(
            help_out.stderr.is_empty(),
            "{label} --help emitted stderr: {:?}",
            String::from_utf8_lossy(&help_out.stderr)
        );
        assert_clean_plain_text(label, &help_out.stdout);
        let help_text = String::from_utf8_lossy(&help_out.stdout);
        assert!(
            help_text.contains("--root") && help_text.contains("--offline"),
            "{label} --help missing expected flags: {help_text}"
        );

        // Unknown flag -> exit 2, empty stdout, zero writes.
        let mut unknown_cmd = make_cmd();
        unknown_cmd.arg("--not-a-real-flag");
        let unknown_out = run_command_output(script, &mut unknown_cmd);
        assert_usage_failure(&format!("{label} unknown flag"), &unknown_out);

        // Unexpected positional argument -> exit 2.
        let mut pos_cmd = make_cmd();
        pos_cmd.arg("unexpected-positional");
        let pos_out = run_command_output(script, &mut pos_cmd);
        assert_usage_failure(&format!("{label} positional arg"), &pos_out);

        // Missing --root value -> exit 2.
        let mut missing_cmd = make_cmd();
        missing_cmd.arg("--root");
        let missing_val = run_command_output(script, &mut missing_cmd);
        assert_usage_failure(&format!("{label} missing --root value"), &missing_val);

        // Parent traversal segment (..) -> exit 2 and nothing created.
        let traversal = temp.path().join("nested").join("..").join("escaped");
        let mut traversal_cmd = make_cmd();
        traversal_cmd.args(["--root", traversal.to_str().expect("UTF-8 path")]);
        let traversal_out = run_command_output(script, &mut traversal_cmd);
        assert_usage_failure(&format!("{label} traversal prefix"), &traversal_out);
        assert!(
            !temp.path().join("escaped").exists(),
            "{label}: traversal rejection must perform zero disk writes"
        );

        // Regular-file prefix -> exit 2 and file untouched.
        let file_prefix = temp.path().join("regular-file-prefix");
        fs::write(&file_prefix, b"sentinel").expect("write sentinel file");
        let mut file_cmd = make_cmd();
        file_cmd.args(["--root", file_prefix.to_str().expect("UTF-8 path")]);
        let file_out = run_command_output(script, &mut file_cmd);
        assert_usage_failure(&format!("{label} regular-file prefix"), &file_out);
        assert_eq!(
            fs::read(&file_prefix).expect("read sentinel file"),
            b"sentinel",
            "{label}: regular-file prefix must remain untouched"
        );

        // Symlinked --root prefix -> exit 2 and escape target untouched.
        let escape_root = temp.path().join("escape-root-target");
        fs::create_dir_all(&escape_root).expect("create escape root target");
        let symlink_root = temp.path().join("symlink-root");
        if try_create_escape_symlink(&escape_root, &symlink_root) {
            let mut sym_root_cmd = make_cmd();
            sym_root_cmd.args(["--root", symlink_root.to_str().expect("UTF-8 path")]);
            let sym_root_out = run_command_output(script, &mut sym_root_cmd);
            assert_usage_failure(&format!("{label} symlink --root"), &sym_root_out);
            assert_eq!(
                fs::read_dir(&escape_root)
                    .expect("read escape_root")
                    .count(),
                0,
                "{label}: symlinked --root target must stay empty"
            );
        }

        // Symlinked <prefix>/bin directory -> exit 2 and escape target untouched.
        let prefix_with_sym_bin = temp.path().join("prefix-with-sym-bin");
        fs::create_dir_all(&prefix_with_sym_bin).expect("create prefix dir");
        let escape_bin = temp.path().join("escape-bin-target");
        fs::create_dir_all(&escape_bin).expect("create escape bin target");
        let symlink_bin = prefix_with_sym_bin.join("bin");
        if try_create_escape_symlink(&escape_bin, &symlink_bin) {
            let mut sym_bin_cmd = make_cmd();
            sym_bin_cmd.args(["--root", prefix_with_sym_bin.to_str().expect("UTF-8 path")]);
            let sym_bin_out = run_command_output(script, &mut sym_bin_cmd);
            assert_usage_failure(&format!("{label} symlink bin dir"), &sym_bin_out);
            assert_eq!(
                fs::read_dir(&escape_bin).expect("read escape_bin").count(),
                0,
                "{label}: symlinked bin target must stay empty"
            );
        }
    }
}

#[test]
#[serial_test::file_serial]
fn v1_12_single_command_local_install_builds_locked_default_release_binaries_into_isolated_prefix()
{
    let root = workspace_root();
    let temp = tempfile::tempdir().expect("tempdir for isolated local install");
    let install_root = temp.path().join("install-prefix");
    let fake_home = temp.path().join("fake-home");
    let runtime_dir = temp.path().join("pwsh-runtime");
    fs::create_dir_all(&fake_home).expect("create fake_home");
    for subdir in ["cache", "data", "config", "dotnet"] {
        fs::create_dir_all(runtime_dir.join(subdir)).expect("create pwsh runtime subdir");
    }

    let real_cargo_home = resolve_real_cargo_home();
    let real_rustup_home = resolve_real_rustup_home();
    let real_bin_snapshots: Vec<(PathBuf, FileSnapshot)> = real_cargo_home
        .as_ref()
        .map(|ch| {
            let bin = ch.join("bin");
            [
                bin.join(installed_bin_name("turtles")),
                bin.join(installed_bin_name("cargo-turtles")),
                ch.join(".crates.toml"),
                ch.join(".crates2.json"),
            ]
            .into_iter()
            .map(|p| {
                let snap = snapshot_file(&p);
                (p, snap)
            })
            .collect()
        })
        .unwrap_or_default();

    let expected_version_line = format!("turtles {}\n", env!("CARGO_PKG_VERSION"));

    #[cfg(unix)]
    let primary_script = InstallScript::Posix;
    #[cfg(windows)]
    let primary_script = InstallScript::PowerShell;

    // 1. First install into clean isolated prefix (offline by default).
    let mut cmd1 = primary_script.command(&root);
    apply_isolated_install_env(
        &mut cmd1,
        &root,
        &fake_home,
        &runtime_dir,
        real_cargo_home.as_deref(),
        real_rustup_home.as_deref(),
    );
    cmd1.args(["--root", install_root.to_str().expect("UTF-8 prefix")]);
    let out1 = cmd1.output().expect("run primary install script");
    assert!(
        out1.status.success(),
        "{} failed (exit {:?}):\nstdout: {}\nstderr: {}",
        primary_script.label(),
        out1.status.code(),
        String::from_utf8_lossy(&out1.stdout),
        String::from_utf8_lossy(&out1.stderr)
    );
    assert_clean_plain_text(primary_script.label(), &out1.stdout);
    let stdout1 = String::from_utf8_lossy(&out1.stdout);
    assert!(
        stdout1.contains(env!("CARGO_PKG_VERSION")),
        "install stdout must report installed version: {stdout1:?}"
    );
    verify_installed_prefix(&install_root, &expected_version_line);

    // 2. Idempotent repeat install into the same isolated prefix (--force).
    let mut cmd2 = primary_script.command(&root);
    apply_isolated_install_env(
        &mut cmd2,
        &root,
        &fake_home,
        &runtime_dir,
        real_cargo_home.as_deref(),
        real_rustup_home.as_deref(),
    );
    cmd2.args(["--root", install_root.to_str().expect("UTF-8 prefix")]);
    let out2 = cmd2.output().expect("run repeat install script");
    assert!(
        out2.status.success(),
        "{} repeat install failed (exit {:?}):\nstdout: {}\nstderr: {}",
        primary_script.label(),
        out2.status.code(),
        String::from_utf8_lossy(&out2.stdout),
        String::from_utf8_lossy(&out2.stderr)
    );
    assert_clean_plain_text(primary_script.label(), &out2.stdout);
    verify_installed_prefix(&install_root, &expected_version_line);

    #[cfg(unix)]
    {
        let posix_home_entries: Vec<String> = fs::read_dir(&fake_home)
            .expect("read fake_home after install-local.sh")
            .map(|entry| {
                entry
                    .expect("read fake_home entry")
                    .file_name()
                    .to_string_lossy()
                    .into_owned()
            })
            .collect();
        assert!(
            posix_home_entries.is_empty(),
            "scripts/install-local.sh must never write into HOME/USERPROFILE; found entries: {posix_home_entries:?}"
        );
    }

    // 3. On Unix, when pwsh is present, also verify scripts/install-local.ps1 end to end
    // reusing the warm target/release build into a second isolated prefix.
    #[cfg(unix)]
    if pwsh_available() {
        let pwsh_root = temp.path().join("pwsh-prefix");
        let mut pwsh_cmd = InstallScript::PowerShell.command(&root);
        apply_isolated_install_env(
            &mut pwsh_cmd,
            &root,
            &fake_home,
            &runtime_dir,
            real_cargo_home.as_deref(),
            real_rustup_home.as_deref(),
        );
        pwsh_cmd.args(["--root", pwsh_root.to_str().expect("UTF-8 pwsh prefix")]);
        let pwsh_out = run_command_output(InstallScript::PowerShell, &mut pwsh_cmd);
        assert!(
            pwsh_out.status.success(),
            "scripts/install-local.ps1 via pwsh failed (exit {:?}):\nstdout: {}\nstderr: {}",
            pwsh_out.status.code(),
            String::from_utf8_lossy(&pwsh_out.stdout),
            String::from_utf8_lossy(&pwsh_out.stderr)
        );
        assert_clean_plain_text("scripts/install-local.ps1", &pwsh_out.stdout);
        verify_installed_prefix(&pwsh_root, &expected_version_line);
    }

    // 4. Confirm zero install artifacts in fake_home and zero mutations to real CARGO_HOME.
    assert_no_install_artifacts_in_home(&fake_home);
    for (bin_path, before) in &real_bin_snapshots {
        let after = snapshot_file(bin_path);
        assert_eq!(
            &after,
            before,
            "isolated local install must never mutate {}",
            bin_path.display()
        );
    }
}
