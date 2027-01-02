mod common;

use std::collections::{BTreeMap, BTreeSet};
use std::env;
use std::fs;
use std::path::Path;
use std::process::Command;

use common::{turtles_bin, workspace_root};
use turtles_model::FramedHasher;
use turtles_report::read_report_json;

const EXPECTED_CARGO_DIST_SHA256: &str =
    "7fee44ff3ff71ed0064b32d4ec62fee6b58bd37c5887b12a86aedddc5af0c7b5";
const EXPECTED_ZIG_SHA256: &str =
    "3581863e3cbcfd0fce0efc682ce7e9e93da96668a977791d356a26d2a7e9b17a";
const EXPECTED_BINSTALL_PREFIX: &str =
    "https://github.com/Turbolet85/turtles/releases/download/v{ version }/";
const EXPECTED_TARGETS: [&str; 4] = [
    "aarch64-apple-darwin",
    "aarch64-unknown-linux-gnu",
    "x86_64-unknown-linux-gnu",
    "x86_64-pc-windows-msvc",
];

const ALLOWED_PUBLIC_SCRIPTS: &[&str] = &[
    "scripts/ci-gates.sh",
    "scripts/ci-gates.ps1",
    "scripts/ci-gates.{sh,ps1}",
    "scripts/install-local.sh",
    "scripts/install-local.ps1",
    "scripts/install-local.{sh,ps1}",
];

const ALLOWED_PUBLIC_TARGET_DIRS: &[&str] = &[
    "ci-gates",
    "turtles",
    "gitleaks.json",
    "lcov.info",
    "coverage.json",
    "mutants-self",
    "release-diagnostics",
    "${TARGET}",
];

fn assert_only_public_scripts_referenced(label: &str, text: &str) {
    for (idx, _) in text.match_indices("scripts/") {
        let rest = &text[idx..];
        let end = rest
            .find(|c: char| {
                !(c.is_ascii_alphanumeric()
                    || matches!(c, '/' | '_' | '.' | ',' | '{' | '}' | '$' | '-'))
            })
            .unwrap_or(rest.len());
        let token = rest[..end].trim_end_matches(['.', ',']);
        assert!(
            ALLOWED_PUBLIC_SCRIPTS.contains(&token),
            "{label} referenced non-public script token: {token}"
        );
    }
}

fn assert_only_public_target_dirs(label: &str, text: &str) {
    for (idx, _) in text.match_indices("target/") {
        let rest = &text[idx + "target/".len()..];
        let seg = if let Some(after_dollar_brace) = rest.strip_prefix("${") {
            let end = after_dollar_brace
                .find('}')
                .map_or(rest.len(), |pos| pos + 3);
            &rest[..end]
        } else {
            let end = rest
                .find(|c: char| !(c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.')))
                .unwrap_or(rest.len());
            &rest[..end]
        };
        assert!(
            !seg.is_empty() && ALLOWED_PUBLIC_TARGET_DIRS.contains(&seg),
            "{label} referenced non-public target/ segment: target/{seg}"
        );
    }
}

fn is_40_char_lower_hex(value: &str) -> bool {
    value.len() == 40
        && value
            .bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

fn leading_spaces(line: &str) -> usize {
    line.bytes().take_while(|&b| b == b' ').count()
}

fn extract_jobs(raw: &str) -> BTreeMap<String, String> {
    let mut jobs = BTreeMap::new();
    let mut in_jobs = false;
    let mut current_name: Option<String> = None;
    let mut current_lines: Vec<&str> = Vec::new();

    for line in raw.lines() {
        let indent = leading_spaces(line);
        let trimmed = line.trim();
        if indent == 0 && !trimmed.is_empty() && !trimmed.starts_with('#') {
            if let Some(name) = current_name.take() {
                jobs.insert(name, current_lines.join("\n"));
                current_lines.clear();
            }
            in_jobs = trimmed == "jobs:";
            continue;
        }
        if !in_jobs {
            continue;
        }
        if indent == 2 && !trimmed.is_empty() && !trimmed.starts_with('#') && trimmed.ends_with(':')
        {
            if let Some(name) = current_name.take() {
                jobs.insert(name, current_lines.join("\n"));
                current_lines.clear();
            }
            current_name = Some(trimmed.trim_end_matches(':').to_owned());
        } else if current_name.is_some() {
            current_lines.push(line);
        }
    }

    if let Some(name) = current_name {
        jobs.insert(name, current_lines.join("\n"));
    }
    jobs
}

fn extract_run_blocks(raw: &str) -> Vec<(usize, String)> {
    let lines: Vec<&str> = raw.lines().collect();
    let mut blocks = Vec::new();
    let mut idx = 0usize;

    while idx < lines.len() {
        let line = lines[idx];
        let trimmed = line.trim();
        if let Some(rest) = trimmed.strip_prefix("run:") {
            let run_indent = leading_spaces(line);
            let rest_trimmed = rest.trim();
            if matches!(rest_trimmed, "|" | "|-" | "|+" | ">" | ">-" | ">+") {
                let start_line = idx + 1;
                let mut body = Vec::new();
                idx += 1;
                while idx < lines.len() {
                    let cur = lines[idx];
                    if !cur.trim().is_empty() && leading_spaces(cur) <= run_indent {
                        break;
                    }
                    body.push(cur);
                    idx += 1;
                }
                blocks.push((start_line, body.join("\n")));
                continue;
            }
            blocks.push((idx + 1, rest_trimmed.to_owned()));
        }
        idx += 1;
    }

    blocks
}

fn hash_target_sources(dir: &Path) -> String {
    let mut files = Vec::new();
    let mut stack = vec![(dir.to_path_buf(), String::new())];
    while let Some((cur, rel)) = stack.pop() {
        let mut entries: Vec<_> = fs::read_dir(&cur)
            .expect("read target dir")
            .map(|e| e.expect("dir entry"))
            .collect();
        entries.sort_by_key(|e| e.file_name());
        for entry in entries {
            let name = entry.file_name().to_string_lossy().into_owned();
            if rel.is_empty() && (name == "target" || name == ".turtles") {
                continue;
            }
            let full = cur.join(&name);
            let child_rel = if rel.is_empty() {
                name
            } else {
                format!("{rel}/{name}")
            };
            let meta = fs::symlink_metadata(&full).expect("symlink_metadata");
            if meta.file_type().is_dir() {
                stack.push((full, child_rel));
            } else if meta.file_type().is_file() {
                files.push((child_rel, fs::read(&full).expect("read target file")));
            }
        }
    }
    files.sort_by(|a, b| a.0.cmp(&b.0));

    let mut hasher = FramedHasher::new("turtles.int_release_integrity.target_tree.v1");
    hasher.update_u64(files.len() as u64);
    for (rel, bytes) in files {
        hasher.update_str(&rel);
        hasher.update_bytes(&bytes);
    }
    hasher.finalize_cache_key().as_str().to_owned()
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
    for env_key in ["HOME", "USERPROFILE"] {
        if let Ok(val) = env::var(env_key) {
            let normalized = val.trim();
            if normalized.len() >= 4 {
                assert!(
                    !text.contains(normalized),
                    "{label} must not leak host {env_key} path"
                );
            }
        }
    }
}

#[test]
fn all_github_workflows_enforce_least_privilege_sha_pins_oidc_scoping_and_no_shell_interpolation() {
    let root = workspace_root();
    let workflows_dir = root.join(".github/workflows");

    let mut workflow_files = BTreeMap::new();
    for entry in fs::read_dir(&workflows_dir).expect("read .github/workflows") {
        let path = entry.expect("workflow entry").path();
        let ext = path.extension().and_then(|e| e.to_str()).unwrap_or("");
        if matches!(ext, "yml" | "yaml") {
            let name = path
                .file_name()
                .expect("workflow filename")
                .to_string_lossy()
                .into_owned();
            let raw = fs::read_to_string(&path).expect("read workflow file");
            workflow_files.insert(name, raw);
        }
    }

    let actual_names: BTreeSet<&str> = workflow_files.keys().map(String::as_str).collect();
    let expected_names: BTreeSet<&str> = [
        "ci.yml",
        "stand-parity.yml",
        "release-plz.yml",
        "release.yml",
    ]
    .into_iter()
    .collect();
    assert_eq!(
        actual_names, expected_names,
        "unexpected workflow inventory in .github/workflows"
    );

    let mut action_pins: BTreeMap<String, String> = BTreeMap::new();

    for (name, raw) in &workflow_files {
        assert!(
            raw.lines().any(|line| line == "permissions: {}"),
            "{name} must declare top-level permissions: {{}}"
        );
        assert!(
            !raw.contains("CARGO_REGISTRY_TOKEN"),
            "{name} must never reference CARGO_REGISTRY_TOKEN"
        );

        let lines: Vec<&str> = raw.lines().collect();
        for (idx, line) in lines.iter().enumerate() {
            let trimmed = line.trim();
            if let Some(rest) = trimmed.strip_prefix("uses:") {
                let action_ref = rest.split('#').next().unwrap_or("").trim();
                let Some((action, sha)) = action_ref.rsplit_once('@') else {
                    panic!("{name}: action missing @<sha> pin: {action_ref}");
                };
                assert!(
                    is_40_char_lower_hex(sha),
                    "{name}: action must be pinned to a 40-char lowercase hex SHA, found: {action_ref}"
                );
                if let Some(prev) = action_pins.get(action) {
                    assert_eq!(
                        prev, sha,
                        "inconsistent SHA pin for {action} in {name}: expected {prev}, got {sha}"
                    );
                } else {
                    action_pins.insert(action.to_owned(), sha.to_owned());
                }

                if action == "actions/checkout" {
                    let window = &lines[idx..lines.len().min(idx + 7)];
                    assert!(
                        window
                            .iter()
                            .any(|l| l.trim() == "persist-credentials: false"),
                        "{name}: actions/checkout at line {} must set persist-credentials: false",
                        idx + 1
                    );
                }
            }
        }

        for (start_line, run_body) in extract_run_blocks(raw) {
            for forbidden in ["${{ github.ref_name", "${{ inputs.", "${{ matrix."] {
                assert!(
                    !run_body.contains(forbidden),
                    "{name}: run block at line {start_line} must not shell-interpolate {forbidden} (pass via env:)"
                );
            }
        }
    }

    // Non-release workflows must never request OIDC or attestation write permissions.
    for non_release in ["ci.yml", "stand-parity.yml"] {
        let raw = &workflow_files[non_release];
        assert!(
            !raw.contains("id-token: write"),
            "{non_release} must never request id-token: write"
        );
        assert!(
            !raw.contains("attestations: write"),
            "{non_release} must never request attestations: write"
        );
    }

    // Release workflows must never trigger on pull_request, must be hermetic (no rust-cache),
    // must set cancel-in-progress: false, and must run pre-publish-gate before publish/PR jobs.
    for release_wf in ["release-plz.yml", "release.yml"] {
        let raw = &workflow_files[release_wf];
        assert!(
            !raw.contains("pull_request"),
            "{release_wf} must never trigger on pull_request"
        );
        assert!(
            raw.contains("cancel-in-progress: false"),
            "{release_wf} must set concurrency cancel-in-progress: false"
        );
        assert!(
            !raw.contains("Swatinem/rust-cache"),
            "{release_wf} must stay hermetic without build cache restoration"
        );

        let jobs = extract_jobs(raw);
        let gate = jobs
            .get("pre-publish-gate")
            .unwrap_or_else(|| panic!("{release_wf} missing pre-publish-gate job"));
        assert!(
            !gate.contains("id-token: write") && !gate.contains("attestations: write"),
            "{release_wf}: pre-publish-gate must not request OIDC/attestation permissions"
        );
        for required in [
            "TURTLES_STRICT_TOOLS: \"1\"",
            "ci-gates.sh run --static-gates",
            "fetch-depth: 0",
            "cargo package --workspace --exclude turtles-runtime --locked --offline",
            EXPECTED_CARGO_DIST_SHA256,
            "cargo dist plan --output-format=json",
            EXPECTED_BINSTALL_PREFIX,
        ] {
            assert!(
                gate.contains(required),
                "{release_wf}: pre-publish-gate missing {required}"
            );
        }
        assert_only_public_scripts_referenced(release_wf, raw);
        assert_only_public_target_dirs(release_wf, raw);
    }

    // Strict OIDC & environment scoping on release-plz.yml.
    let rp_jobs = extract_jobs(&workflow_files["release-plz.yml"]);
    assert_eq!(
        rp_jobs.keys().map(String::as_str).collect::<BTreeSet<_>>(),
        ["pre-publish-gate", "release-plz-pr", "release-plz-publish"]
            .into_iter()
            .collect()
    );
    let rp_gate = &rp_jobs["pre-publish-gate"];
    assert!(!rp_gate.contains("CARGO_RESOLVER_INCOMPATIBLE_PUBLISH_AGE"));

    let rp_pr = &rp_jobs["release-plz-pr"];
    assert!(rp_pr.contains("needs: [pre-publish-gate]"));
    assert!(!rp_pr.contains("id-token: write"));
    assert!(!rp_pr.contains("attestations: write"));
    assert!(!rp_pr.contains("CARGO_RESOLVER_INCOMPATIBLE_PUBLISH_AGE"));
    assert!(rp_pr.contains("release-plz@0.4.3"));

    let rp_pub = &rp_jobs["release-plz-publish"];
    assert!(rp_pub.contains("needs: [pre-publish-gate]"));
    assert!(rp_pub.contains("environment: release"));
    assert!(rp_pub.contains("id-token: write"));
    assert!(rp_pub.contains("TURTLES_DEPLOYMENT_ENV: release"));
    assert!(rp_pub.contains("CARGO_RESOLVER_INCOMPATIBLE_PUBLISH_AGE"));
    assert!(rp_pub.contains("release-plz@0.4.3"));

    for other_wf in ["ci.yml", "stand-parity.yml", "release.yml"] {
        assert!(
            !workflow_files[other_wf].contains("CARGO_RESOLVER_INCOMPATIBLE_PUBLISH_AGE"),
            "{other_wf} must never set CARGO_RESOLVER_INCOMPATIBLE_PUBLISH_AGE"
        );
    }

    // Strict OIDC, attestation, and environment scoping on release.yml.
    let rel_raw = &workflow_files["release.yml"];
    assert!(!rel_raw.contains("cargo publish"));
    assert!(!rel_raw.contains("release-plz"));
    let rel_jobs = extract_jobs(rel_raw);
    assert_eq!(
        rel_jobs.keys().map(String::as_str).collect::<BTreeSet<_>>(),
        [
            "pre-publish-gate",
            "build-archives",
            "verify-checksums",
            "publish-release",
        ]
        .into_iter()
        .collect()
    );
    let build = &rel_jobs["build-archives"];
    assert!(build.contains("needs: [pre-publish-gate]"));
    assert!(build.contains("fail-fast: false"));
    assert!(!build.contains("id-token: write"));
    assert!(!build.contains("contents: write"));
    assert!(!build.contains("attestations: write"));
    assert!(build.contains("cargo-zigbuild@0.24.1"));
    assert!(build.contains(EXPECTED_ZIG_SHA256));
    for target in EXPECTED_TARGETS {
        assert!(
            build.contains(target),
            "release.yml build-archives missing target {target}"
        );
    }

    let verify = &rel_jobs["verify-checksums"];
    assert!(verify.contains("needs: [pre-publish-gate, build-archives]"));
    assert!(verify.contains("contents: read"));
    assert!(!verify.contains("contents: write"));
    assert!(!verify.contains("id-token: write"));
    assert!(!verify.contains("attestations: write"));
    assert!(!verify.contains("environment: release"));
    assert!(verify.contains("SHA256SUMS.txt"));
    assert!(verify.contains("release-checksums.json"));

    let publish = &rel_jobs["publish-release"];
    assert!(publish.contains("needs: [pre-publish-gate, build-archives, verify-checksums]"));
    assert!(publish.contains("environment: release"));
    assert!(publish.contains("contents: write"));
    assert!(publish.contains("id-token: write"));
    assert!(publish.contains("attestations: write"));
    for line in publish.lines() {
        let trimmed = line.trim();
        if trimmed.contains(": write") {
            let Some((_, comment)) = trimmed.split_once('#') else {
                panic!(
                    "release.yml publish-release write permission missing inline comment: {trimmed}"
                );
            };
            assert!(
                !comment.trim().is_empty(),
                "release.yml publish-release write permission has empty inline comment: {trimmed}"
            );
        }
    }
    assert!(publish.contains("actions/attest-build-provenance@"));
    assert!(publish.contains("SHA256SUMS.txt"));
    assert!(publish.contains("release-checksums.json"));
    assert!(publish.contains("dist-manifest.json"));
    assert!(publish.contains("gh release create"));

    // Cross-workflow tool version consistency.
    assert!(workflow_files["ci.yml"].contains("cargo-zigbuild@0.24.1"));
    assert!(workflow_files["ci.yml"].contains(EXPECTED_ZIG_SHA256));
    assert!(workflow_files["ci.yml"].contains(EXPECTED_CARGO_DIST_SHA256));
    for wf in [
        "ci.yml",
        "stand-parity.yml",
        "release-plz.yml",
        "release.yml",
    ] {
        assert!(
            workflow_files[wf].contains("cargo-nextest@0.9.152"),
            "{wf} missing consistent cargo-nextest@0.9.152 pin"
        );
    }
}

#[test]
fn release_plz_publish_age_tolerance_is_strictly_scoped_to_publish_step() {
    const VAR_NAME: &str = "CARGO_RESOLVER_INCOMPATIBLE_PUBLISH_AGE";
    const PUBLISH_STEP_NAME: &str =
        "Publish workspace crates using crates.io OIDC Trusted Publishing";

    let root = workspace_root();
    let workflows_dir = root.join(".github/workflows");
    let rp_raw = fs::read_to_string(workflows_dir.join("release-plz.yml"))
        .expect("read .github/workflows/release-plz.yml");

    assert_eq!(
        rp_raw.matches(VAR_NAME).count(),
        1,
        "{VAR_NAME} must occur exactly once in release-plz.yml"
    );

    for other in ["ci.yml", "release.yml", "stand-parity.yml"] {
        let raw = fs::read_to_string(workflows_dir.join(other))
            .unwrap_or_else(|e| panic!("read .github/workflows/{other}: {e}"));
        assert!(
            !raw.contains(VAR_NAME),
            "{other} must not contain {VAR_NAME}"
        );
    }

    let (top_level, _jobs_tail) = rp_raw
        .split_once("\njobs:")
        .expect("release-plz.yml must contain top-level jobs: section");
    assert!(
        !top_level.contains(VAR_NAME),
        "{VAR_NAME} must not appear in release-plz.yml top-level env/header before jobs:"
    );

    let rp_jobs = extract_jobs(&rp_raw);
    assert!(
        !rp_jobs["pre-publish-gate"].contains(VAR_NAME),
        "{VAR_NAME} must not appear in pre-publish-gate"
    );
    assert!(
        !rp_jobs["release-plz-pr"].contains(VAR_NAME),
        "{VAR_NAME} must not appear in release-plz-pr"
    );

    let rp_pub = &rp_jobs["release-plz-publish"];
    assert!(
        rp_pub.contains("environment: release"),
        "release-plz-publish must keep environment: release"
    );
    assert!(
        rp_pub.contains("id-token: write"),
        "release-plz-publish must keep id-token: write"
    );

    let pub_lines: Vec<&str> = rp_pub.lines().collect();
    let step_start = pub_lines
        .iter()
        .position(|line| line.trim() == format!("- name: {PUBLISH_STEP_NAME}"))
        .expect("release-plz-publish must contain OIDC publish step");
    let step_indent = leading_spaces(pub_lines[step_start]);
    let step_end = pub_lines[step_start + 1..]
        .iter()
        .position(|line| {
            let trimmed = line.trim();
            !trimmed.is_empty() && leading_spaces(line) <= step_indent && trimmed.starts_with("- ")
        })
        .map_or(pub_lines.len(), |offset| step_start + 1 + offset);
    let step_lines = &pub_lines[step_start..step_end];

    let env_idx = step_lines
        .iter()
        .position(|line| line.trim() == "env:")
        .expect("publish step must declare an env: block");
    let env_indent = leading_spaces(step_lines[env_idx]);
    let mut env_hits = Vec::new();
    for line in &step_lines[env_idx + 1..] {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        if leading_spaces(line) <= env_indent {
            break;
        }
        if trimmed.contains(VAR_NAME) {
            env_hits.push(trimmed);
        }
    }
    assert_eq!(
        env_hits,
        vec!["CARGO_RESOLVER_INCOMPATIBLE_PUBLISH_AGE: allow"],
        "{VAR_NAME} must be set exactly as 'CARGO_RESOLVER_INCOMPATIBLE_PUBLISH_AGE: allow' inside the publish step env: block"
    );

    for forbidden in ["printenv", "env |", "GITHUB_STEP_SUMMARY"] {
        assert!(
            !rp_raw.contains(forbidden),
            "release-plz.yml must not contain ambient env-dump pattern {forbidden:?}"
        );
    }

    let cargo_cfg_raw =
        fs::read_to_string(root.join(".cargo/config.toml")).expect("read .cargo/config.toml");
    let cargo_cfg: toml::Value = toml::from_str(&cargo_cfg_raw).expect("parse .cargo/config.toml");
    assert_eq!(
        cargo_cfg["registry"]["global-min-publish-age"].as_str(),
        Some("7 days"),
        ".cargo/config.toml must retain global-min-publish-age = \"7 days\""
    );
}

#[test]
fn release_configs_and_workspace_packaging_metadata_are_complete_and_consistent() {
    let root = workspace_root();

    // 1. .cargo/config.toml registry cooldown.
    let cargo_cfg_raw =
        fs::read_to_string(root.join(".cargo/config.toml")).expect("read .cargo/config.toml");
    let cargo_cfg: toml::Value = toml::from_str(&cargo_cfg_raw).expect("parse .cargo/config.toml");
    assert_eq!(
        cargo_cfg["registry"]["global-min-publish-age"].as_str(),
        Some("7 days")
    );

    // 2. dist-workspace.toml schema & pins.
    let dist_raw =
        fs::read_to_string(root.join("dist-workspace.toml")).expect("read dist-workspace.toml");
    let dist_doc: toml::Value = toml::from_str(&dist_raw).expect("parse dist-workspace.toml");
    let dist_members: Vec<&str> = dist_doc["workspace"]["members"]
        .as_array()
        .expect("dist [workspace].members")
        .iter()
        .map(|v| v.as_str().expect("member string"))
        .collect();
    assert_eq!(dist_members, vec!["cargo:."]);

    let dist = dist_doc["dist"].as_table().expect("[dist] table");
    assert_eq!(dist["cargo-dist-version"].as_str(), Some("0.34.0"));
    assert_eq!(dist["ci"].as_str(), Some("github"));
    assert_eq!(dist["hosting"].as_str(), Some("github"));
    assert_eq!(dist["github-attestations"].as_bool(), Some(true));
    assert_eq!(dist["checksum"].as_str(), Some("sha256"));
    assert_eq!(dist["unix-archive"].as_str(), Some(".tar.xz"));
    assert_eq!(dist["windows-archive"].as_str(), Some(".zip"));
    assert_eq!(dist["pr-run-mode"].as_str(), Some("plan"));
    assert_eq!(dist["install-updater"].as_bool(), Some(false));
    assert!(
        dist["publish-jobs"].as_array().is_some_and(Vec::is_empty),
        "dist publish-jobs must be empty (crates.io publishing owned by release-plz)"
    );
    let allow_dirty: Vec<&str> = dist["allow-dirty"]
        .as_array()
        .expect("dist allow-dirty")
        .iter()
        .map(|v| v.as_str().expect("allow-dirty entry"))
        .collect();
    assert_eq!(allow_dirty, vec!["ci"]);
    let installers: BTreeSet<&str> = dist["installers"]
        .as_array()
        .expect("dist installers")
        .iter()
        .map(|v| v.as_str().expect("installer string"))
        .collect();
    assert_eq!(
        installers,
        ["shell", "powershell"].into_iter().collect::<BTreeSet<_>>()
    );
    let targets: BTreeSet<&str> = dist["targets"]
        .as_array()
        .expect("dist targets")
        .iter()
        .map(|v| v.as_str().expect("target string"))
        .collect();
    assert_eq!(targets, EXPECTED_TARGETS.into_iter().collect());

    let commits = dist["github-action-commits"]
        .as_table()
        .expect("[dist.github-action-commits]");
    let expected_commits = [
        (
            "actions/checkout",
            "3d3c42e5aac5ba805825da76410c181273ba90b1",
        ),
        (
            "actions/upload-artifact",
            "cf430e030ddbb5b0abf93d22962f4752f3646cd9",
        ),
        (
            "actions/download-artifact",
            "37930b1c2abaa49bbe596cd826c3c89aef350131",
        ),
        (
            "actions/attest-build-provenance",
            "4d101475d8b20a2381f78447822ac1eab6504dd8",
        ),
    ];
    for (action, sha) in expected_commits {
        let actual = commits
            .get(action)
            .and_then(toml::Value::as_str)
            .unwrap_or_else(|| panic!("dist-workspace.toml missing commit pin for {action}"));
        assert!(is_40_char_lower_hex(actual));
        assert_eq!(actual, sha);
    }

    // 3. release-plz.toml schema & crate publishability.
    let rp_raw = fs::read_to_string(root.join("release-plz.toml")).expect("read release-plz.toml");
    let rp_doc: toml::Value = toml::from_str(&rp_raw).expect("parse release-plz.toml");
    let rp_ws = rp_doc["workspace"]
        .as_table()
        .expect("release-plz [workspace]");
    assert_eq!(rp_ws["publish"].as_bool(), Some(true));
    assert_eq!(rp_ws["git_release_enable"].as_bool(), Some(false));
    assert_eq!(rp_ws["git_tag_enable"].as_bool(), Some(false));
    assert_eq!(rp_ws["dependencies_update"].as_bool(), Some(false));
    assert_eq!(rp_ws["changelog_update"].as_bool(), Some(false));

    let rp_pkgs: BTreeMap<&str, &toml::value::Table> = rp_doc["package"]
        .as_array()
        .expect("release-plz [[package]]")
        .iter()
        .map(|entry| {
            let tbl = entry.as_table().expect("package table");
            (tbl["name"].as_str().expect("package name"), tbl)
        })
        .collect();
    assert_eq!(rp_pkgs["turtles-runtime"]["publish"].as_bool(), Some(false));
    assert_eq!(rp_pkgs["turtles-runtime"]["release"].as_bool(), Some(false));
    for name in [
        "turtles-model",
        "turtles-rewrite",
        "turtles-exec",
        "turtles-report",
        "turtles-cli",
    ] {
        assert_eq!(
            rp_pkgs[name]["publish"].as_bool(),
            Some(true),
            "release-plz.toml must enable publish on {name}"
        );
    }
    let rp_cli = rp_pkgs["turtles-cli"];
    assert_eq!(rp_cli["git_tag_enable"].as_bool(), Some(true));
    assert_eq!(rp_cli["git_tag_name"].as_str(), Some("v{{ version }}"));
    assert_eq!(rp_cli["git_release_enable"].as_bool(), Some(false));
    assert_eq!(rp_cli["changelog_update"].as_bool(), Some(true));
    assert_eq!(rp_cli["changelog_path"].as_str(), Some("./CHANGELOG.md"));
    let changelog_include: BTreeSet<&str> = rp_cli["changelog_include"]
        .as_array()
        .expect("turtles-cli changelog_include")
        .iter()
        .map(|v| v.as_str().expect("crate name"))
        .collect();
    assert_eq!(
        changelog_include,
        [
            "turtles-model",
            "turtles-rewrite",
            "turtles-exec",
            "turtles-report",
        ]
        .into_iter()
        .collect()
    );

    // 4. Root Cargo.toml + member Cargo.toml metadata + binstall config.
    let root_raw = fs::read_to_string(root.join("Cargo.toml")).expect("read Cargo.toml");
    let root_doc: toml::Value = toml::from_str(&root_raw).expect("parse Cargo.toml");
    let ws_pkg = root_doc["workspace"]["package"]
        .as_table()
        .expect("[workspace.package]");
    assert!(
        !ws_pkg.contains_key("homepage"),
        "[workspace.package] must omit redundant homepage field"
    );
    assert_eq!(
        ws_pkg["repository"].as_str(),
        Some("https://github.com/Turbolet85/turtles")
    );
    assert_eq!(
        root_doc["profile"]["dist"]["inherits"].as_str(),
        Some("release")
    );
    assert_eq!(root_doc["profile"]["dist"]["lto"].as_str(), Some("thin"));

    let publishable = [
        "turtles-model",
        "turtles-rewrite",
        "turtles-exec",
        "turtles-report",
        "turtles-cli",
    ];
    for name in publishable {
        let raw = fs::read_to_string(root.join("crates").join(name).join("Cargo.toml"))
            .expect("read crate Cargo.toml");
        let doc: toml::Value = toml::from_str(&raw).expect("parse crate Cargo.toml");
        let pkg = doc["package"].as_table().expect("[package]");
        let desc = pkg
            .get("description")
            .and_then(toml::Value::as_str)
            .unwrap_or("");
        assert!(
            !desc.trim().is_empty(),
            "{name} must have non-empty description"
        );
        assert_eq!(pkg["license"]["workspace"].as_bool(), Some(true));
        assert_eq!(pkg["repository"]["workspace"].as_bool(), Some(true));
        assert_eq!(pkg["readme"]["workspace"].as_bool(), Some(true));
        assert!(
            !pkg.contains_key("homepage"),
            "{name} must omit redundant homepage field"
        );
        assert_eq!(pkg["keywords"]["workspace"].as_bool(), Some(true));
        assert_eq!(pkg["publish"].as_bool(), Some(true));
        assert!(
            pkg.contains_key("categories"),
            "{name} must declare categories"
        );
    }

    let cli_raw =
        fs::read_to_string(root.join("crates/turtles-cli/Cargo.toml")).expect("read cli manifest");
    let cli_doc: toml::Value = toml::from_str(&cli_raw).expect("parse cli manifest");
    let binstall = cli_doc["package"]["metadata"]["binstall"]
        .as_table()
        .expect("[package.metadata.binstall]");
    let pkg_url = binstall["pkg-url"].as_str().expect("binstall pkg-url");
    assert!(
        pkg_url.starts_with(EXPECTED_BINSTALL_PREFIX)
            && pkg_url.ends_with("turtles-cli-{ target }.{ archive-format }"),
        "unexpected binstall pkg-url: {pkg_url}"
    );
    assert_eq!(binstall["pkg-fmt"].as_str(), Some("txz"));
    assert_eq!(
        binstall["bin-dir"].as_str(),
        Some("turtles-cli-{ target }/{ bin }{ binary-ext }")
    );
    assert_eq!(
        binstall["overrides"]["x86_64-pc-windows-msvc"]["pkg-fmt"].as_str(),
        Some("zip")
    );

    // 5. Offline cargo package --list check for all 5 publishable crates.
    for name in publishable {
        let output = Command::new("cargo")
            .current_dir(&root)
            .args([
                "package",
                "-p",
                name,
                "--locked",
                "--offline",
                "--allow-dirty",
                "--list",
            ])
            .output()
            .expect("run cargo package --list");
        let stderr = String::from_utf8_lossy(&output.stderr);
        let stdout = String::from_utf8_lossy(&output.stdout);
        assert!(
            output.status.success(),
            "cargo package --list failed for {name}: {stderr}"
        );
        assert!(
            !stderr.contains("warning: manifest has no description"),
            "{name} emitted missing-description warning: {stderr}"
        );
        assert!(
            !stderr.contains("cargo::redundant_homepage"),
            "{name} emitted cargo::redundant_homepage warning: {stderr}"
        );
        assert!(
            !stderr.contains("is redundant with"),
            "{name} emitted redundant manifest metadata warning: {stderr}"
        );
        if name == "turtles-exec" {
            let packaged: BTreeSet<&str> = stdout.lines().map(str::trim).collect();
            assert!(
                packaged.contains("runtime_template/Cargo.toml.tmpl"),
                "turtles-exec package must include runtime_template/Cargo.toml.tmpl"
            );
            assert!(
                packaged.contains("runtime_template/src/lib.rs"),
                "turtles-exec package must include runtime_template/src/lib.rs"
            );
            assert!(
                !packaged.contains("runtime_template/Cargo.toml"),
                "turtles-exec package must never contain literal runtime_template/Cargo.toml"
            );
        }
    }
}

#[test]
fn operator_docs_document_trust_boundaries_and_contain_zero_host_paths() {
    let root = workspace_root();
    let readme = fs::read_to_string(root.join("README.md")).expect("read README.md");
    let security = fs::read_to_string(root.join("SECURITY.md")).expect("read SECURITY.md");

    for (label, doc) in [("README.md", &readme), ("SECURITY.md", &security)] {
        for required in [
            "build.rs",
            "proc-macros",
            "OS privileges",
            "sandbox",
            "SHA256SUMS.txt",
            "gh attestation verify",
        ] {
            assert!(
                doc.contains(required),
                "{label} missing required trust-boundary or verification documentation: {required}"
            );
        }
    }

    for required in [
        "SECURITY.md",
        "cargo install turtles-cli",
        "cargo binstall turtles-cli",
        "unstable in `0.5.x`",
        "turtles-runtime",
    ] {
        assert!(
            readme.contains(required),
            "README.md missing required installation or publishability detail: {required}"
        );
    }

    for required in [
        "Configuration & Environment Boundary",
        "CLI & Stdin Diff Boundary",
        "Local IPC Boundary",
        "Deserialization & Persistent Cache Boundary",
        "Target Workspace & Child Process Isolation Boundary",
        "AF_UNIX",
        "SUN_LEN",
        "O_NOFOLLOW",
        "zero runtime network I/O",
        "OIDC Trusted Publishing",
        "RFC 3691",
        "release` Environment",
        "CARGO_REGISTRY_TOKEN",
        "workflow_dispatch",
        "24 hours",
        "72 hours",
        "7 days",
        "Incident Response",
    ] {
        assert!(
            security.contains(required),
            "SECURITY.md missing required security policy section/detail: {required}"
        );
    }

    let static_files = [
        "README.md",
        "SECURITY.md",
        "dist-workspace.toml",
        "release-plz.toml",
        ".cargo/config.toml",
    ];
    for rel in static_files {
        let content = fs::read_to_string(root.join(rel)).expect("read release config/doc");
        assert_no_host_paths(rel, &content);
    }
    for entry in fs::read_dir(root.join(".github/workflows")).expect("read workflows dir") {
        let path = entry.expect("workflow entry").path();
        if path.is_file() {
            let label = path.to_string_lossy().into_owned();
            let content = fs::read_to_string(&path).expect("read workflow");
            assert_no_host_paths(&label, &content);
        }
    }
}

const POISON_BINARIES: [&str; 5] = [
    "git",
    "llvm-cov",
    "grcov",
    "cargo-tarpaulin",
    "cargo-nextest",
];

#[cfg(unix)]
fn write_poison_shim(trap_bin: &Path, name: &str, marker_path: &Path) {
    use std::os::unix::fs::PermissionsExt;

    let shim_path = trap_bin.join(name);
    let marker = marker_path.to_str().expect("UTF-8 marker path");
    let script = format!("#!/bin/sh\nprintf '%s\\n' '{name}' >> '{marker}'\nexit 99\n");
    fs::write(&shim_path, script).expect("write unix poison shim");
    fs::set_permissions(&shim_path, fs::Permissions::from_mode(0o755))
        .expect("chmod 0755 unix poison shim");
}

#[cfg(windows)]
fn write_poison_shim(trap_bin: &Path, name: &str, marker_path: &Path) {
    let shim_path = trap_bin.join(format!("{name}.cmd"));
    let marker = marker_path.to_str().expect("UTF-8 marker path");
    let script = format!("@echo off\r\n>>\"{marker}\" echo {name}\r\nexit /b 99\r\n");
    fs::write(&shim_path, script).expect("write windows poison shim");
}

#[cfg(unix)]
fn build_poisoned_path(trap_bin: &Path, _temp_root: &Path) -> std::ffi::OsString {
    let mut path_entries = vec![trap_bin.to_path_buf()];
    if let Some(existing_path) = env::var_os("PATH") {
        path_entries.extend(env::split_paths(&existing_path));
    }
    env::join_paths(&path_entries).expect("join poisoned PATH")
}

#[cfg(windows)]
fn build_poisoned_path(trap_bin: &Path, temp_root: &Path) -> std::ffi::OsString {
    let clean_bin = temp_root.join("clean_bin");
    fs::create_dir_all(&clean_bin).expect("create clean_bin dir");

    let forbidden_names: BTreeSet<String> = POISON_BINARIES
        .iter()
        .flat_map(|name| {
            [
                format!("{name}.exe"),
                format!("{name}.cmd"),
                format!("{name}.bat"),
            ]
        })
        .collect();

    let mut path_entries = vec![trap_bin.to_path_buf()];
    if let Some(existing_path) = env::var_os("PATH") {
        for dir in env::split_paths(&existing_path) {
            let has_poisoned = forbidden_names.iter().any(|name| dir.join(name).exists());
            if !has_poisoned {
                path_entries.push(dir);
            } else if let Ok(entries) = fs::read_dir(&dir) {
                for entry in entries.flatten() {
                    let fname = entry.file_name();
                    let lower = fname.to_string_lossy().to_ascii_lowercase();
                    if forbidden_names.contains(&lower) {
                        continue;
                    }
                    let src = entry.path();
                    if src.is_file() {
                        let dst = clean_bin.join(&fname);
                        if !dst.exists() {
                            let _ = fs::copy(&src, &dst);
                        }
                    }
                }
            }
        }
    }
    path_entries.push(clean_bin);
    env::join_paths(&path_entries).expect("join poisoned PATH")
}

#[cfg(unix)]
fn invoke_armed_git_probe(
    target_dir: &Path,
    poisoned_path: &std::ffi::OsStr,
) -> std::process::Output {
    Command::new("git")
        .arg("--version")
        .current_dir(target_dir)
        .env("PATH", poisoned_path)
        .output()
        .expect("invoke armed poison git shim")
}

#[cfg(windows)]
fn invoke_armed_git_probe(
    target_dir: &Path,
    poisoned_path: &std::ffi::OsStr,
) -> std::process::Output {
    Command::new("cmd")
        .args(["/C", "git", "--version"])
        .current_dir(target_dir)
        .env("PATH", poisoned_path)
        .output()
        .expect("invoke armed poison git.cmd shim")
}

#[test]
fn diff_scoped_mutation_run_succeeds_without_external_git_llvm_or_test_runner_binaries() {
    let temp = tempfile::tempdir().expect("create tempdir");
    let target_dir = temp.path().join("crate");
    let trap_bin = temp.path().join("trap_bin");
    let marker_path = temp.path().join("poison_called.log");

    fs::create_dir_all(target_dir.join("src")).expect("create target src dir");
    fs::create_dir_all(&trap_bin).expect("create trap_bin dir");

    fs::write(
        target_dir.join("Cargo.toml"),
        "[package]\nname = \"zero_side_bin_fixture\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    )
    .expect("write fixture Cargo.toml");

    fs::write(
        target_dir.join("src/lib.rs"),
        "\
pub fn add(a: i32, b: i32) -> i32 {
    a + b
}

#[cfg(test)]
mod tests {
    use super::add;

    #[test]
    fn adds_numbers() {
        assert_eq!(add(2, 3), 5);
    }
}
",
    )
    .expect("write fixture src/lib.rs");

    fs::write(
        target_dir.join("diff.patch"),
        "\
--- a/src/lib.rs
+++ b/src/lib.rs
@@ -1,3 +1,3 @@
 pub fn add(a: i32, b: i32) -> i32 {
-    a
+    a + b
 }
",
    )
    .expect("write fixture diff.patch");

    for poison in POISON_BINARIES {
        write_poison_shim(&trap_bin, poison, &marker_path);
    }

    let poisoned_path = build_poisoned_path(&trap_bin, temp.path());

    // Armed-trap sanity check: invoking `git` under the poisoned PATH MUST hit our shim,
    // exit 99, and record its invocation in the marker file.
    let probe = invoke_armed_git_probe(&target_dir, &poisoned_path);
    assert_eq!(
        probe.status.code(),
        Some(99),
        "armed poison git shim must exit 99, got {:?}",
        probe.status.code()
    );
    assert!(
        marker_path.exists(),
        "armed poison git shim must create call-recording marker file"
    );
    let recorded = fs::read_to_string(&marker_path).expect("read armed-trap marker");
    assert!(
        recorded.lines().any(|line| line.trim() == "git"),
        "armed-trap marker must record git invocation, got: {recorded:?}"
    );
    fs::remove_file(&marker_path).expect("clear armed-trap marker");
    assert!(!marker_path.exists());

    let before_hash = hash_target_sources(&target_dir);

    let output = turtles_bin()
        .current_dir(&target_dir)
        .env("PATH", &poisoned_path)
        .args([
            "-q",
            "run",
            "--jobs",
            "2",
            "--in-diff",
            "diff.patch",
            "--cache-dir",
            ".turtles/cache",
            "--output-dir",
            "target/turtles/out",
        ])
        .output()
        .expect("run turtles with poisoned side-binary PATH");

    let code = output.status.code();
    assert!(
        matches!(code, Some(0 | 2)),
        "expected valid mutation exit code 0 or 2, got {:?}; stderr={}",
        code,
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(
        output.stdout.is_empty(),
        "quiet turtles run must emit zero stdout"
    );

    let report = read_report_json(
        fs::File::open(target_dir.join("target/turtles/out/report.json"))
            .expect("open report.json"),
    )
    .expect("parse report.json");
    assert!(
        report.scope.diff_scoped,
        "report.json must record scope.diff_scoped == true"
    );
    assert!(
        report.verdicts.caught > 0,
        "expected at least one caught mutant in diff-scoped run"
    );

    let after_hash = hash_target_sources(&target_dir);
    assert_eq!(
        before_hash, after_hash,
        "target workspace source BLAKE3 digest must remain untouched"
    );

    assert!(
        !marker_path.exists(),
        "poisoned side binaries must never be invoked during turtles run; marker contents: {:?}",
        fs::read_to_string(&marker_path).ok()
    );
}

fn extract_marked_block(raw: &str, begin_marker: &str, end_marker: &str) -> String {
    let mut lines = Vec::new();
    let mut capturing = false;
    for line in raw.lines() {
        let trimmed = line.trim();
        if trimmed == begin_marker {
            capturing = true;
            continue;
        }
        if trimmed == end_marker {
            break;
        }
        if capturing {
            lines.push(line);
        }
    }
    assert!(
        !lines.is_empty(),
        "failed to extract marked block {begin_marker}..{end_marker}"
    );
    let min_indent = lines
        .iter()
        .filter(|line| !line.trim().is_empty())
        .map(|line| leading_spaces(line))
        .min()
        .unwrap_or(0);
    lines
        .into_iter()
        .map(|line| {
            if line.len() >= min_indent {
                &line[min_indent..]
            } else {
                ""
            }
        })
        .collect::<Vec<_>>()
        .join("\n")
}

fn find_python3() -> (String, Vec<String>) {
    let candidates: &[(&str, &[&str])] = &[("python3", &[]), ("python", &[]), ("py", &["-3"])];
    for &(prog, prefix) in candidates {
        let mut cmd = Command::new(prog);
        cmd.args(prefix).args([
            "-c",
            "import hashlib, json, lzma, sys, tarfile, zipfile; assert sys.version_info >= (3, 10); print('ok')",
        ]);
        if let Ok(out) = cmd.output()
            && out.status.success()
            && String::from_utf8_lossy(&out.stdout).trim() == "ok"
        {
            return (
                prog.to_owned(),
                prefix.iter().map(|s| (*s).to_owned()).collect(),
            );
        }
    }
    panic!(
        "python3 (>= 3.10 with lzma/tarfile/zipfile/hashlib) is required for release dry-run verification test"
    );
}

fn is_valid_semver_tag(tag: &str) -> bool {
    let Some(rest) = tag.strip_prefix('v') else {
        return false;
    };
    let parts: Vec<&str> = rest.split('.').collect();
    parts.len() == 3
        && parts
            .iter()
            .all(|part| !part.is_empty() && part.bytes().all(|b| b.is_ascii_digit()))
}

fn validate_dispatch_inputs_model(
    event_name: &str,
    github_ref_name: &str,
    dispatch_tag: &str,
    dry_run: &str,
    draft: &str,
) -> bool {
    match event_name {
        "push" => is_valid_semver_tag(github_ref_name),
        "workflow_dispatch" => {
            if !matches!(dry_run, "" | "true" | "false") {
                return false;
            }
            if !matches!(draft, "" | "true" | "false") {
                return false;
            }
            if !dispatch_tag.is_empty() && !is_valid_semver_tag(dispatch_tag) {
                return false;
            }
            if draft == "true" && (dry_run == "true" || dispatch_tag.is_empty()) {
                return false;
            }
            true
        }
        _ => false,
    }
}

#[test]
fn minimalist_release_workflow_enforces_dispatch_dry_run_attestation_scoping_and_diagnostics() {
    let root = workspace_root();
    let raw = fs::read_to_string(root.join(".github/workflows/release.yml"))
        .expect("read .github/workflows/release.yml");
    let readme = fs::read_to_string(root.join("README.md")).expect("read README.md");
    let security = fs::read_to_string(root.join("SECURITY.md")).expect("read SECURITY.md");

    // Top-level least-privilege, concurrency, and trigger contracts.
    assert!(raw.lines().any(|line| line == "permissions: {}"));
    assert!(raw.contains("cancel-in-progress: false"));
    assert!(raw.contains("\"v[0-9]+.[0-9]+.[0-9]+\""));
    assert!(raw.contains("workflow_dispatch:"));
    for input_decl in [
        "tag:",
        "type: string",
        "dry_run:",
        "draft:",
        "type: boolean",
    ] {
        assert!(
            raw.contains(input_decl),
            "release.yml missing workflow_dispatch input declaration {input_decl}"
        );
    }

    // Forbidden patterns (crates.io OIDC independence, hermetic build, no static secrets/PATs).
    for forbidden in [
        "Swatinem/rust-cache",
        "actions/cache",
        "CARGO_REGISTRY_TOKEN",
        "GH_PAT",
        "PERSONAL_ACCESS_TOKEN",
        "chaos-failpoints",
        "cargo publish",
        "release-plz",
        "archive: false",
        "pull_request",
    ] {
        assert!(
            !raw.contains(forbidden),
            "release.yml must not contain forbidden pattern {forbidden:?}"
        );
    }

    // Zero unsafe template interpolation or ambient env dumps in any run: block.
    for (start_line, run_body) in extract_run_blocks(&raw) {
        for forbidden_expr in [
            "${{ inputs.",
            "${{ github.event.",
            "${{ github.ref_name",
            "${{ matrix.",
        ] {
            assert!(
                !run_body.contains(forbidden_expr),
                "release.yml run block at line {start_line} must not interpolate {forbidden_expr}"
            );
        }
        for line in run_body.lines() {
            let trimmed = line.trim();
            assert!(
                !trimmed.contains("printenv")
                    && !trimmed.contains("export -p")
                    && !trimmed.contains("Get-ChildItem Env:")
                    && trimmed != "env"
                    && trimmed != "set",
                "release.yml run block at line {start_line} must not dump ambient env: {trimmed}"
            );
        }
    }

    // Every uses: pinned to exact 40-char lowercase hex SHA, every checkout disables credential persistence,
    // and every actions/download-artifact explicitly filters payload artifacts (never downloading diagnostics).
    let lines: Vec<&str> = raw.lines().collect();
    let mut download_count = 0usize;
    for (idx, line) in lines.iter().enumerate() {
        let trimmed = line.trim();
        if let Some(rest) = trimmed.strip_prefix("uses:") {
            let action_ref = rest.split('#').next().unwrap_or("").trim();
            let (action, sha) = action_ref
                .rsplit_once('@')
                .unwrap_or_else(|| panic!("release.yml uses missing @sha: {action_ref}"));
            assert!(
                is_40_char_lower_hex(sha),
                "release.yml uses must pin 40-char SHA: {action_ref}"
            );
            if action == "actions/checkout" {
                let window = &lines[idx..lines.len().min(idx + 7)];
                assert!(
                    window
                        .iter()
                        .any(|l| l.trim() == "persist-credentials: false"),
                    "release.yml checkout at line {} missing persist-credentials: false",
                    idx + 1
                );
            }
            if action == "actions/download-artifact" {
                download_count += 1;
                let window = &lines[idx..lines.len().min(idx + 8)];
                let has_explicit_filter = window.iter().any(|l| {
                    let t = l.trim();
                    t == "pattern: archive-*"
                        || t == "name: dist-manifest"
                        || t == "name: release-checksums"
                });
                assert!(
                    has_explicit_filter,
                    "release.yml actions/download-artifact at line {} must explicitly filter release payloads",
                    idx + 1
                );
            }
        }
    }
    assert_eq!(
        download_count, 5,
        "expected 5 filtered actions/download-artifact steps across verify-checksums (2) and publish-release (3)"
    );

    let jobs = extract_jobs(&raw);
    assert_eq!(
        jobs.keys().map(String::as_str).collect::<BTreeSet<_>>(),
        [
            "pre-publish-gate",
            "build-archives",
            "verify-checksums",
            "publish-release",
        ]
        .into_iter()
        .collect()
    );

    // Every job must upload diagnostics unconditionally (if: always(), 30-day retention, SHA-pinned)
    // and write a sanitized failure summary (if: failure() -> GITHUB_STEP_SUMMARY).
    for (job_name, body) in &jobs {
        assert!(
            body.contains("if: always()")
                && body
                    .contains("actions/upload-artifact@cf430e030ddbb5b0abf93d22962f4752f3646cd9")
                && body.contains("name: release-diagnostics-")
                && body.contains("retention-days: 30")
                && body.contains("if-no-files-found: ignore"),
            "release.yml job {job_name} missing unconditional SHA-pinned 30-day diagnostic upload"
        );
        assert!(
            body.contains("if: failure()") && body.contains("GITHUB_STEP_SUMMARY"),
            "release.yml job {job_name} missing sanitized if: failure() GITHUB_STEP_SUMMARY step"
        );
    }

    // pre-publish-gate contracts.
    let gate = &jobs["pre-publish-gate"];
    for env_binding in [
        "EVENT_NAME: ${{ github.event_name }}",
        "GITHUB_REF_NAME: ${{ github.ref_name }}",
        "DISPATCH_TAG: ${{ inputs.tag }}",
        "DRY_RUN: ${{ inputs.dry_run }}",
        "DRAFT: ${{ inputs.draft }}",
    ] {
        assert!(
            gate.contains(env_binding),
            "pre-publish-gate missing env-bound input validation {env_binding}"
        );
    }
    for forbidden_dep in [
        "faultkit",
        "loom",
        "generator",
        "serial_test",
        "proptest",
        "mockall",
        "hdrhistogram",
    ] {
        assert!(
            gate.contains(forbidden_dep),
            "pre-publish-gate normal dependency check missing forbidden crate {forbidden_dep}"
        );
    }

    // build-archives contracts.
    let build = &jobs["build-archives"];
    assert!(build.contains("--bin turtles --bin cargo-turtles"));
    assert!(build.contains("native_smoke: \"true\""));
    assert!(build.contains("native_smoke: \"false\""));
    assert!(build.contains("NATIVE_SMOKE: ${{ matrix.native_smoke }}"));
    assert!(build.contains("--version"));
    assert!(build.contains("TURTLES_MUTANT_ID"));
    assert!(build.contains("TURTLES_REACH_OUT"));

    // verify-checksums contracts.
    let verify = &jobs["verify-checksums"];
    for required in [
        "needs: [pre-publish-gate, build-archives]",
        "contents: read",
        "tarfile",
        "zipfile",
        "SHA256SUMS.txt",
        "release-checksums.json",
        "LICENSE-APACHE",
        "LICENSE-MIT",
        "README.md",
        "SECURITY.md",
        "cargo-turtles",
        "name: release-checksums",
    ] {
        assert!(
            verify.contains(required),
            "verify-checksums missing required token {required}"
        );
    }
    assert!(!verify.contains(": write"));
    assert!(!verify.contains("environment: release"));

    // publish-release contracts.
    let publish = &jobs["publish-release"];
    for required in [
        "needs: [pre-publish-gate, build-archives, verify-checksums]",
        "inputs.dry_run != true",
        "environment: release",
        "contents: write #",
        "id-token: write #",
        "attestations: write #",
        "actions/attest-build-provenance@4d101475d8b20a2381f78447822ac1eab6504dd8",
        "DRAFT: ${{ inputs.draft }}",
        "--draft",
        "gh release create",
    ] {
        assert!(
            publish.contains(required),
            "publish-release missing required token {required}"
        );
    }

    // Documentation parity in README.md and SECURITY.md.
    for required in [
        ".github/workflows/release.yml",
        "workflow_dispatch",
        "dry_run",
        "draft",
        "without requiring crates.io OIDC bootstrap first",
        "cargo-turtles",
        "SHA256SUMS.txt",
        "release-checksums.json",
        "gh attestation verify",
    ] {
        assert!(
            readme.contains(required),
            "README.md missing minimalist release workflow detail: {required}"
        );
    }
    for required in [
        "dry_run",
        "draft",
        "verify-checksums",
        "without requiring crates.io OIDC bootstrap first",
        "if: always()",
        "if: failure()",
        "actions/download-artifact",
    ] {
        assert!(
            security.contains(required),
            "SECURITY.md missing minimalist release security detail: {required}"
        );
    }
}

#[test]
fn release_checksum_and_archive_dry_run_verification_succeeds_locally() {
    let root = workspace_root();
    let release_raw = fs::read_to_string(root.join(".github/workflows/release.yml"))
        .expect("read .github/workflows/release.yml");
    let verify_script = extract_marked_block(
        &release_raw,
        "# BEGIN_VERIFY_ARCHIVES",
        "# END_VERIFY_ARCHIVES",
    );
    let (py_prog, py_prefix) = find_python3();

    let temp = tempfile::tempdir().expect("create tempdir");
    let verify_py_path = temp.path().join("verify_archives.py");
    fs::write(&verify_py_path, &verify_script).expect("write verify_archives.py");

    let builder_py_path = temp.path().join("build_synthetic_archives.py");
    fs::write(
        &builder_py_path,
        r#"import hashlib, io, pathlib, sys, tarfile, zipfile

stage = pathlib.Path(sys.argv[1])
omit_target = sys.argv[2] if len(sys.argv) > 2 else ""
stage.mkdir(parents=True, exist_ok=True)

targets = [
    ("aarch64-apple-darwin", "tar.xz", ""),
    ("aarch64-unknown-linux-gnu", "tar.xz", ""),
    ("x86_64-unknown-linux-gnu", "tar.xz", ""),
    ("x86_64-pc-windows-msvc", "zip", ".exe"),
]
docs = ["LICENSE-APACHE", "LICENSE-MIT", "README.md", "SECURITY.md"]

for target, ext, bin_ext in targets:
    prefix = f"turtles-cli-{target}"
    archive_name = f"{prefix}.{ext}"
    archive_path = stage / archive_name
    members = [(f"{prefix}/turtles{bin_ext}", b"synthetic-turtles-binary\n")]
    if target != omit_target:
        members.append((f"{prefix}/cargo-turtles{bin_ext}", b"synthetic-cargo-turtles-binary\n"))
    for doc in docs:
        members.append((f"{prefix}/{doc}", f"synthetic-{doc}\n".encode("utf-8")))

    if ext == "tar.xz":
        with tarfile.open(archive_path, "w:xz") as tf:
            for rel, data in members:
                info = tarfile.TarInfo(name=rel)
                info.size = len(data)
                tf.addfile(info, io.BytesIO(data))
    else:
        with zipfile.ZipFile(archive_path, "w", compression=zipfile.ZIP_DEFLATED) as zf:
            for rel, data in members:
                zf.writestr(rel, data)

    digest = hashlib.sha256(archive_path.read_bytes()).hexdigest()
    (stage / f"{archive_name}.sha256").write_text(f"{digest}  {archive_name}\n", encoding="utf-8")
"#,
    )
    .expect("write build_synthetic_archives.py");

    let run_py = |args: &[&Path], extra: &[&str]| -> std::process::Output {
        let mut cmd = Command::new(&py_prog);
        cmd.args(&py_prefix);
        for p in args {
            cmd.arg(p);
        }
        cmd.args(extra);
        cmd.output().expect("execute python helper")
    };

    // 1. Positive path: all 4 archives with dual binaries + docs + valid .sha256 sidecars.
    let stage_ok = temp.path().join("stage-ok");
    let summary_ok = temp.path().join("diag-ok/checksum-summary.json");
    let build_ok = run_py(&[&builder_py_path, &stage_ok], &[]);
    assert!(
        build_ok.status.success(),
        "synthetic archive builder failed: {}",
        String::from_utf8_lossy(&build_ok.stderr)
    );

    let verify_ok = run_py(&[&verify_py_path, &stage_ok, &summary_ok], &[]);
    assert!(
        verify_ok.status.success(),
        "release archive dry-run verifier failed: {}",
        String::from_utf8_lossy(&verify_ok.stderr)
    );

    let sums_raw =
        fs::read_to_string(stage_ok.join("SHA256SUMS.txt")).expect("read SHA256SUMS.txt");
    let sum_lines: Vec<&str> = sums_raw.lines().collect();
    assert_eq!(
        sum_lines.len(),
        4,
        "expected 4 checksum entries in SHA256SUMS.txt"
    );
    let expected_archives = [
        "turtles-cli-aarch64-apple-darwin.tar.xz",
        "turtles-cli-aarch64-unknown-linux-gnu.tar.xz",
        "turtles-cli-x86_64-unknown-linux-gnu.tar.xz",
        "turtles-cli-x86_64-pc-windows-msvc.zip",
    ];
    let mut expected_digests = BTreeMap::new();
    for (line, expected_name) in sum_lines.iter().zip(expected_archives.iter()) {
        let (digest, name) = line
            .split_once("  ")
            .expect("SHA256SUMS.txt line formatted as '<sha256>  <name>'");
        assert_eq!(name, *expected_name);
        assert_eq!(digest.len(), 64);
        assert!(
            digest
                .bytes()
                .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
        );
        expected_digests.insert(name.to_owned(), digest.to_owned());
    }

    let checksums_json: serde_json::Value = serde_json::from_str(
        &fs::read_to_string(stage_ok.join("release-checksums.json"))
            .expect("read release-checksums.json"),
    )
    .expect("parse release-checksums.json");
    assert_eq!(checksums_json["algorithm"].as_str(), Some("sha256"));
    let artifacts = checksums_json["artifacts"]
        .as_object()
        .expect("artifacts object");
    assert_eq!(artifacts.len(), 4);
    for (name, digest) in &expected_digests {
        assert_eq!(
            artifacts.get(name).and_then(serde_json::Value::as_str),
            Some(digest.as_str())
        );
    }

    let summary_raw = fs::read_to_string(&summary_ok).expect("read checksum-summary.json");
    assert_no_host_paths("checksum-summary.json", &summary_raw);
    let summary_json: serde_json::Value =
        serde_json::from_str(&summary_raw).expect("parse checksum-summary.json");
    assert_eq!(summary_json["status"].as_str(), Some("ok"));
    assert_eq!(summary_json["artifact_count"].as_u64(), Some(4));

    #[cfg(unix)]
    {
        if let Ok(check_out) = Command::new("sha256sum")
            .current_dir(&stage_ok)
            .args(["-c", "SHA256SUMS.txt"])
            .output()
        {
            assert!(
                check_out.status.success(),
                "sha256sum -c SHA256SUMS.txt failed: {}",
                String::from_utf8_lossy(&check_out.stderr)
            );
        }
    }

    // 2a. Negative path: missing cargo-turtles binary inside Unix (.tar.xz) and Windows (.zip) archives.
    for (missing_target, expected_bin) in [
        ("x86_64-unknown-linux-gnu", "cargo-turtles"),
        ("x86_64-pc-windows-msvc", "cargo-turtles.exe"),
    ] {
        let stage_missing = temp.path().join(format!("stage-missing-{missing_target}"));
        let summary_missing = temp
            .path()
            .join(format!("diag-missing-{missing_target}.json"));
        let build_missing = run_py(&[&builder_py_path, &stage_missing], &[missing_target]);
        assert!(build_missing.status.success());

        let verify_missing = run_py(&[&verify_py_path, &stage_missing, &summary_missing], &[]);
        assert!(
            !verify_missing.status.success(),
            "verifier must fail closed when {expected_bin} is missing from {missing_target}"
        );
        let stderr = String::from_utf8_lossy(&verify_missing.stderr);
        assert!(
            stderr.contains(expected_bin),
            "expected missing-binary diagnostic mentioning {expected_bin}, got: {stderr}"
        );
    }

    // 2b. Negative path: tampered archive byte / SHA-256 mismatch.
    let tampered_zip = stage_ok.join("turtles-cli-x86_64-pc-windows-msvc.zip");
    let mut bytes = fs::read(&tampered_zip).expect("read windows zip");
    let last = bytes.last_mut().expect("non-empty zip");
    *last ^= 0xFF;
    fs::write(&tampered_zip, &bytes).expect("write tampered zip");

    let summary_tampered = temp.path().join("diag-tampered/checksum-summary.json");
    let verify_tampered = run_py(&[&verify_py_path, &stage_ok, &summary_tampered], &[]);
    assert!(
        !verify_tampered.status.success(),
        "verifier must fail closed on tampered archive byte / SHA-256 mismatch"
    );
    let tamper_stderr = String::from_utf8_lossy(&verify_tampered.stderr);
    assert!(
        tamper_stderr.contains("sha256 mismatch"),
        "expected sha256 mismatch diagnostic, got: {tamper_stderr}"
    );

    // 2c. Negative & positive dispatch input validation (both model check across all OSes
    // and live bash execution of the exact extracted workflow validation block on Unix).
    let dispatch_cases = [
        ("push", "v0.1.5", "", "", "", true),
        ("workflow_dispatch", "main", "", "true", "false", true),
        ("workflow_dispatch", "main", "", "false", "false", true),
        ("workflow_dispatch", "main", "v0.1.5", "true", "false", true),
        ("workflow_dispatch", "main", "v0.1.5", "false", "true", true),
        (
            "workflow_dispatch",
            "main",
            "v0.1.5",
            "false",
            "false",
            true,
        ),
        (
            "workflow_dispatch",
            "main",
            "v1.0;rm -rf /",
            "false",
            "false",
            false,
        ),
        ("push", "main", "", "", "", false),
        ("workflow_dispatch", "main", "v0.1.5", "yes", "false", false),
        ("workflow_dispatch", "main", "v0.1.5", "false", "1", false),
        ("workflow_dispatch", "main", "v0.1.5", "true", "true", false),
        ("workflow_dispatch", "main", "", "false", "true", false),
        ("pull_request", "main", "", "", "", false),
    ];

    for &(event_name, ref_name, tag, dry_run, draft, expected_ok) in &dispatch_cases {
        assert_eq!(
            validate_dispatch_inputs_model(event_name, ref_name, tag, dry_run, draft),
            expected_ok,
            "dispatch validation model mismatch for ({event_name}, {ref_name}, {tag}, {dry_run}, {draft})"
        );
    }

    #[cfg(unix)]
    {
        let dispatch_script = format!(
            "set -euo pipefail\n{}",
            extract_marked_block(
                &release_raw,
                "# BEGIN_VALIDATE_DISPATCH",
                "# END_VALIDATE_DISPATCH",
            )
        );
        for &(event_name, ref_name, tag, dry_run, draft, expected_ok) in &dispatch_cases {
            let out = Command::new("bash")
                .args(["-c", &dispatch_script])
                .env("EVENT_NAME", event_name)
                .env("GITHUB_REF_NAME", ref_name)
                .env("DISPATCH_TAG", tag)
                .env("DRY_RUN", dry_run)
                .env("DRAFT", draft)
                .output()
                .expect("run workflow dispatch validation bash block");
            assert_eq!(
                out.status.success(),
                expected_ok,
                "workflow dispatch bash validation mismatch for ({event_name}, {ref_name}, {tag}, {dry_run}, {draft}); stderr={}",
                String::from_utf8_lossy(&out.stderr)
            );
        }
    }
}

#[test]
fn public_launch_docs_templates_and_version_parity_are_clean() {
    let root = workspace_root();

    let public_docs = [
        "README.md",
        "docs/architecture.md",
        "docs/operators.md",
        "CHANGELOG.md",
        "CONTRIBUTING.md",
        "CODE_OF_CONDUCT.md",
        ".github/ISSUE_TEMPLATE/bug_report.yml",
        ".github/ISSUE_TEMPLATE/feature_request.yml",
        ".github/PULL_REQUEST_TEMPLATE.md",
    ];

    for rel in public_docs {
        let path = root.join(rel);
        let bytes = fs::read(&path).unwrap_or_else(|err| panic!("read {rel}: {err}"));
        assert!(
            !bytes.starts_with(&[0xEF, 0xBB, 0xBF]),
            "{rel} must not have a UTF-8 BOM"
        );
        let content = String::from_utf8(bytes).unwrap_or_else(|err| panic!("{rel} UTF-8: {err}"));
        assert!(
            !content.contains('\r'),
            "{rel} must use LF-only line endings"
        );
        assert!(!content.trim().is_empty(), "{rel} must not be empty");

        let lower = content.to_ascii_lowercase();
        for forbidden in ["/home/", "/users/", "c:\\users\\"] {
            assert!(
                !lower.contains(forbidden),
                "{rel} must not contain host-specific string: {forbidden}"
            );
        }
        assert_only_public_scripts_referenced(rel, &content);
    }

    let readme = fs::read_to_string(root.join("README.md")).expect("read README.md");
    for required in [
        "v0.5.5",
        "--no-scratch-reuse",
        "cargo-mutants",
        "docs/architecture.md",
        "docs/operators.md",
        "CHANGELOG.md",
        "CONTRIBUTING.md",
        "CODE_OF_CONDUCT.md",
        "SECURITY.md",
        "--in-diff",
        "--shard",
        "--list",
        "--dry-run",
        "--exclude-file",
        "--include-re",
        "--exclude-re",
        "--operators",
        "--exclude-operators",
        "--test-package",
        "--test-workspace",
        "--lib",
        "--test-target",
        "--manifest-path",
        "--extra-sibling-asset",
        "--min-score",
        "--timeout-as-caught",
        "--no-weak-mutation",
        "--locked",
        "--allow-unsafe",
        "--export-v2",
        ".gitignore",
        "PR_SET_CHILD_SUBREAPER",
        "E0015",
        "E0080",
        "cargo vet",
        "schema_version: 4",
        "scripts/ci-gates.sh",
    ] {
        assert!(
            readme.contains(required),
            "README.md missing expected 0.5.5 launch section/token: {required}"
        );
    }

    let arch = fs::read_to_string(root.join("docs/architecture.md")).expect("read architecture.md");
    for required in [
        "0.5.5",
        "operator_set_digest",
        "skip_rule_version",
        "docs/operators.md",
        "fn_value_excluded",
        "disjoint_bitflag",
        "inactive_cfg",
        "turtles-runtime",
        "turtles-model",
        "turtles-rewrite",
        "turtles-exec",
        "turtles-report",
        "turtles-cli",
        "AtomicU64",
        "O_NOFOLLOW",
        "BLAKE3",
        "process-wrap",
        "PR_SET_CHILD_SUBREAPER",
        "WorkspaceMirrorFilter",
        ".gitignore",
        "E0015",
        "E0080",
        "TURTLES_DIVERGENCE_OUT",
        "--lib",
        "--test-target",
        "--include-re",
        "--timeout-as-caught",
        "--manifest-path",
        "--extra-sibling-asset",
        "--min-score",
        "--no-weak-mutation",
        "schema_version: 4",
        "cargo vet",
        "SECURITY.md",
    ] {
        assert!(
            arch.contains(required),
            "docs/architecture.md missing required technical detail: {required}"
        );
    }

    let changelog = fs::read_to_string(root.join("CHANGELOG.md")).expect("read CHANGELOG.md");
    for ver in [
        "[0.5.5]", "[0.5.3]", "[0.5.2]", "[0.5.1]", "[0.5.0]", "[0.4.1]", "[0.4.0]", "[0.3.0]",
        "[0.2.0]", "[0.1.5]", "[0.1.0]",
    ] {
        assert!(
            changelog.contains(ver),
            "CHANGELOG.md missing release heading {ver}"
        );
    }

    let bug_template = fs::read_to_string(root.join(".github/ISSUE_TEMPLATE/bug_report.yml"))
        .expect("read bug_report.yml");
    assert!(
        bug_template.contains("turtles 0.5.5"),
        ".github/ISSUE_TEMPLATE/bug_report.yml placeholder must reference turtles 0.5.5"
    );

    let root_manifest = fs::read_to_string(root.join("Cargo.toml")).expect("read Cargo.toml");
    let root_doc: toml::Value = toml::from_str(&root_manifest).expect("parse Cargo.toml");
    assert_eq!(
        root_doc["workspace"]["package"]["version"].as_str(),
        Some("0.5.5"),
        "workspace version must be 0.5.5"
    );
    for dep in [
        "turtles-model",
        "turtles-rewrite",
        "turtles-exec",
        "turtles-report",
    ] {
        assert_eq!(
            root_doc["workspace"]["dependencies"][dep]["version"].as_str(),
            Some("0.5.5"),
            "workspace dependency {dep} version must be 0.5.5"
        );
    }

    let tmpl_raw =
        fs::read_to_string(root.join("crates/turtles-exec/runtime_template/Cargo.toml.tmpl"))
            .expect("read runtime_template/Cargo.toml.tmpl");
    let tmpl_doc: toml::Value = toml::from_str(&tmpl_raw).expect("parse Cargo.toml.tmpl");
    assert_eq!(
        tmpl_doc["package"]["version"].as_str(),
        Some("0.1.0"),
        "runtime_template/Cargo.toml.tmpl version must remain 0.1.0"
    );
    assert_eq!(
        tmpl_doc["package"]["publish"].as_bool(),
        Some(false),
        "runtime_template/Cargo.toml.tmpl must remain publish = false"
    );
}

#[test]
fn operator_catalog_doc_covers_all_13_families_policy_trust_boundary_and_parity() {
    use turtles_model::{OperatorFamily, SkipCategory, SkipMetricCategory};

    let root = workspace_root();
    let doc_path = root.join("docs/operators.md");
    let bytes = fs::read(&doc_path).expect("read docs/operators.md");
    assert!(
        !bytes.starts_with(&[0xEF, 0xBB, 0xBF]),
        "docs/operators.md must not have a UTF-8 BOM"
    );
    let content = String::from_utf8(bytes).expect("docs/operators.md must be valid UTF-8");
    assert!(
        !content.contains('\r'),
        "docs/operators.md must use LF-only line endings"
    );
    assert_no_host_paths("docs/operators.md", &content);
    assert_only_public_scripts_referenced("docs/operators.md", &content);

    // Every OperatorFamily::ALL slug (all 13 families).
    for family in OperatorFamily::ALL {
        assert!(
            content.contains(family.as_str()),
            "docs/operators.md missing operator family slug: {}",
            family.as_str()
        );
    }

    // Every SkipCategory::ALL (all 10) and SkipMetricCategory::ALL (all 15) slug.
    for cat in SkipCategory::ALL {
        assert!(
            content.contains(cat.as_str()),
            "docs/operators.md missing SkipCategory slug: {}",
            cat.as_str()
        );
    }
    for metric_cat in SkipMetricCategory::ALL {
        assert!(
            content.contains(metric_cat.as_str()),
            "docs/operators.md missing SkipMetricCategory slug: {}",
            metric_cat.as_str()
        );
    }

    // Bounds, default-off unsafe policy, CLI/TOML filters, trust boundary, and honest cargo-mutants parity matrix.
    for required in [
        "0.5.5",
        "SKIP_RULE_VERSION = 10",
        "non_default_return",
        "49 Operators",
        "MAX_FN_VALUE_TYPE_DEPTH",
        "MAX_FN_VALUE_CANDIDATES_PER_FN",
        "E0015",
        "E0080",
        "--lib",
        "--include-re",
        "--timeout-as-caught",
        "--no-weak-mutation",
        "--operators",
        "--exclude-operators",
        "--allow-unsafe",
        "allow_unsafe = true",
        "disabled by default",
        "build.rs",
        "proc-macros",
        "OS privileges",
        "sandbox",
        "SECURITY.md",
        "cargo-mutants",
        "27.1.0",
        "-> impl Trait",
        "disjoint_bitflag",
        "select!",
        "Single-build",
        "zero false-caught",
    ] {
        assert!(
            content.contains(required),
            "docs/operators.md missing required section/token: {required}"
        );
    }
}

#[test]
fn publish_release_uses_env_bound_repo_flag() {
    let root = workspace_root();
    let raw = fs::read_to_string(root.join(".github/workflows/release.yml"))
        .expect("read .github/workflows/release.yml");
    let jobs = extract_jobs(&raw);
    let publish = jobs
        .get("publish-release")
        .expect("release.yml missing publish-release job");

    // 1. publish-release must remain checkout-free and preserve least-privilege permissions.
    assert!(
        !publish.contains("actions/checkout"),
        "publish-release must not invoke actions/checkout"
    );
    assert!(publish.contains("contents: write #"));
    assert!(publish.contains("id-token: write #"));
    assert!(publish.contains("attestations: write #"));

    // 2. Payload-only download filters, 30-day diagnostic upload, and sanitized failure summary.
    for required in [
        "pattern: archive-*",
        "name: dist-manifest",
        "name: release-checksums",
        "name: release-diagnostics-publish-release",
        "retention-days: 30",
        "if: failure()",
        "GITHUB_STEP_SUMMARY",
    ] {
        assert!(
            publish.contains(required),
            "publish-release missing required hardening contract: {required}"
        );
    }

    // 3. Publish GitHub Release step binds GITHUB_REPOSITORY via env: and passes --repo "${GITHUB_REPOSITORY}".
    assert!(
        publish.contains("GITHUB_REPOSITORY: ${{ github.repository }}"),
        "publish-release must bind GITHUB_REPOSITORY via step env:"
    );
    assert!(
        publish.contains("--repo \"${GITHUB_REPOSITORY}\""),
        "gh release create must pass --repo \"${{GITHUB_REPOSITORY}}\""
    );

    // 4. Zero direct ${{ github.repository }} interpolation or env dumps in any run: block of release.yml.
    for (start_line, run_body) in extract_run_blocks(&raw) {
        assert!(
            !run_body.contains("${{ github.repository"),
            "release.yml run block at line {start_line} must not directly interpolate github.repository"
        );
        assert!(
            !run_body.contains("printenv"),
            "release.yml run block at line {start_line} must not dump ambient environment"
        );
    }
}
