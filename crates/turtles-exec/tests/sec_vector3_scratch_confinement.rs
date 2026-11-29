use std::collections::BTreeMap;
use std::fs;
use std::path::Path;
use std::sync::{Arc, Weak};
use std::time::Duration;

use opentelemetry::metrics::MeterProvider;
use opentelemetry_sdk::error::OTelSdkResult;
use opentelemetry_sdk::metrics::data::{AggregatedMetrics, MetricData, ResourceMetrics};
use opentelemetry_sdk::metrics::reader::MetricReader;
use opentelemetry_sdk::metrics::{
    InstrumentKind, ManualReader, Pipeline, SdkMeterProvider, Temporality,
};
use turtles_exec::{
    DiscoverOptions, ExecError, ScratchMetrics, ScratchOptions, discover_workspace, prepare_scratch,
};

#[derive(Debug, Clone)]
struct SharedManualReader(Arc<ManualReader>);

impl SharedManualReader {
    fn new() -> Self {
        Self(Arc::new(ManualReader::builder().build()))
    }
}

impl MetricReader for SharedManualReader {
    fn register_pipeline(&self, pipeline: Weak<Pipeline>) {
        self.0.register_pipeline(pipeline);
    }

    fn collect(&self, rm: &mut ResourceMetrics) -> OTelSdkResult {
        self.0.collect(rm)
    }

    fn force_flush(&self) -> OTelSdkResult {
        self.0.force_flush()
    }

    fn shutdown_with_timeout(&self, timeout: Duration) -> OTelSdkResult {
        self.0.shutdown_with_timeout(timeout)
    }

    fn temporality(&self, kind: InstrumentKind) -> Temporality {
        self.0.temporality(kind)
    }
}

fn write_file(path: &Path, content: &str) {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).expect("create parent dirs");
    }
    fs::write(path, content).expect("write fixture file");
}

fn write_minimal_crate(dir: &Path, name: &str, extra_toml: &str) {
    write_file(
        &dir.join("Cargo.toml"),
        &format!(
            "[package]\nname = \"{name}\"\nversion = \"0.1.0\"\nedition = \"2021\"\npublish = false\n{extra_toml}"
        ),
    );
    write_file(&dir.join("src/lib.rs"), "pub fn ok() -> i32 { 1 }\n");
}

fn hash_regular_files_blake3(root: &Path) -> BTreeMap<String, blake3::Hash> {
    let mut map = BTreeMap::new();
    let mut stack = vec![(root.to_path_buf(), String::new())];
    while let Some((dir, rel)) = stack.pop() {
        let mut entries: Vec<_> = fs::read_dir(&dir)
            .expect("read_dir")
            .map(|e| e.expect("entry"))
            .collect();
        entries.sort_by_key(|e| e.file_name());
        for entry in entries {
            let name = entry.file_name().to_string_lossy().into_owned();
            let full = dir.join(&name);
            let child_rel = if rel.is_empty() {
                name
            } else {
                format!("{rel}/{name}")
            };
            let meta = fs::symlink_metadata(&full).expect("symlink_metadata");
            if meta.file_type().is_symlink() {
                continue;
            }
            if meta.file_type().is_dir() {
                stack.push((full, child_rel));
            } else if meta.file_type().is_file() {
                let bytes = fs::read(&full).expect("read file");
                map.insert(child_rel, blake3::hash(&bytes));
            }
        }
    }
    map
}

fn read_confinement_rejected_total(reader: &SharedManualReader) -> u64 {
    let mut rm = ResourceMetrics::default();
    reader.collect(&mut rm).expect("collect metrics");
    let mut total = 0u64;
    for sm in rm.scope_metrics() {
        for metric in sm.metrics() {
            if metric.name() == "exec.scratch.confinement_rejected_total"
                && let AggregatedMetrics::U64(MetricData::Sum(sum)) = metric.data()
            {
                for dp in sum.data_points() {
                    assert!(
                        dp.attributes().any(|kv| kv.key.as_str() == "os.type"),
                        "confinement_rejected_total must carry os.type label"
                    );
                    total += dp.value();
                }
            }
        }
    }
    total
}

#[test]
fn valid_scratch_enforces_0700_permissions_and_zero_leak_on_drop() {
    let base = tempfile::tempdir().unwrap();
    let ws = base.path().join("clean_ws");
    let scratch_parent = base.path().join("isolated_scratch_parent");
    fs::create_dir_all(&scratch_parent).unwrap();
    write_minimal_crate(&ws, "clean-ws", "");

    let reader = SharedManualReader::new();
    let provider = SdkMeterProvider::builder()
        .with_reader(reader.clone())
        .build();
    let meter = provider.meter("turtles-sec-clean-test");
    let metrics = ScratchMetrics::new(&meter);

    let discovered = discover_workspace(&ws, &DiscoverOptions::default()).unwrap();
    let scratch = prepare_scratch(
        &discovered,
        &ScratchOptions {
            parent_dir: Some(scratch_parent.clone()),
            ..ScratchOptions::default()
        },
        Some(&metrics),
    )
    .unwrap();
    assert_eq!(read_confinement_rejected_total(&reader), 0);

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = fs::symlink_metadata(scratch.scratch_root())
            .unwrap()
            .permissions()
            .mode();
        assert_eq!(mode & 0o777, 0o700, "scratch root must carry mode 0700");
    }

    let root_path = scratch.scratch_root().to_path_buf();
    assert!(root_path.exists());
    drop(scratch);
    assert!(!root_path.exists());
    assert_eq!(fs::read_dir(&scratch_parent).unwrap().count(), 0);
}

#[cfg(unix)]
#[test]
fn vector3_rejects_file_dir_multihop_and_dangling_symlinks_with_zero_leaks() {
    use std::os::unix::fs::symlink;

    let reader = SharedManualReader::new();
    let provider = SdkMeterProvider::builder()
        .with_reader(reader.clone())
        .build();
    let meter = provider.meter("turtles-sec-test");
    let metrics = ScratchMetrics::new(&meter);

    let cases = [
        "single_hop_file",
        "directory_symlink",
        "multi_hop_chain",
        "dangling_symlink",
    ];

    for (idx, kind) in cases.iter().enumerate() {
        let base = tempfile::tempdir().unwrap();
        let ws = base.path().join("ws");
        let outside = base.path().join("outside");
        let scratch_parent = base.path().join("scratch_parent");
        fs::create_dir_all(&outside).unwrap();
        fs::create_dir_all(&scratch_parent).unwrap();

        write_minimal_crate(&ws, "trap-ws", "");
        write_file(&ws.join("src/aaa_regular.rs"), "pub fn regular() {}\n");
        let secret = outside.join("secret.txt");
        write_file(&secret, "TOP_SECRET_MARKER");

        match *kind {
            "single_hop_file" => {
                symlink(&secret, ws.join("src/evil.rs")).unwrap();
            }
            "directory_symlink" => {
                symlink(&outside, ws.join("linked_dir")).unwrap();
            }
            "multi_hop_chain" => {
                let hop2 = base.path().join("hop2.rs");
                symlink(&secret, &hop2).unwrap();
                symlink(&hop2, ws.join("src/hop1.rs")).unwrap();
            }
            "dangling_symlink" => {
                symlink(
                    base.path().join("does_not_exist.rs"),
                    ws.join("src/dangling.rs"),
                )
                .unwrap();
            }
            _ => unreachable!(),
        }

        let before_ws = hash_regular_files_blake3(&ws);
        let before_secret = blake3::hash(&fs::read(&secret).unwrap());

        let discovered = discover_workspace(&ws, &DiscoverOptions::default()).unwrap();
        let err = prepare_scratch(
            &discovered,
            &ScratchOptions {
                parent_dir: Some(scratch_parent.clone()),
                ..ScratchOptions::default()
            },
            Some(&metrics),
        )
        .unwrap_err();

        assert!(
            matches!(err, ExecError::ScratchMirror { .. }),
            "case {kind} must fail closed with ScratchMirror, got: {err:?}"
        );
        assert_eq!(
            fs::read_dir(&scratch_parent).unwrap().count(),
            0,
            "case {kind} must leak zero turtles-scratch-* dirs"
        );
        assert_eq!(
            before_ws,
            hash_regular_files_blake3(&ws),
            "case {kind} must leave target repo untouched"
        );
        assert_eq!(
            before_secret,
            blake3::hash(&fs::read(&secret).unwrap()),
            "case {kind} must leave outside secret untouched"
        );
        assert_eq!(
            read_confinement_rejected_total(&reader),
            (idx + 1) as u64,
            "case {kind} must increment exec.scratch.confinement_rejected_total"
        );
    }
}

#[cfg(unix)]
#[test]
fn vector3_rejects_symlinked_lockfile_and_manifest_in_discovery() {
    use std::os::unix::fs::symlink;

    let base = tempfile::tempdir().unwrap();
    let ws = base.path().join("ws_lock");
    let outside_lock = base.path().join("outside.lock");
    write_minimal_crate(&ws, "lock-trap", "");
    write_file(&outside_lock, "version = 3\n");
    symlink(&outside_lock, ws.join("Cargo.lock")).unwrap();

    let err = discover_workspace(&ws, &DiscoverOptions::default()).unwrap_err();
    assert!(
        matches!(err, ExecError::WorkspaceDiscovery { .. }),
        "symlinked Cargo.lock must be rejected fail-closed, got: {err:?}"
    );

    // Symlinked Cargo.toml must also be rejected fail-closed.
    let ws_manifest = base.path().join("ws_manifest");
    fs::create_dir_all(ws_manifest.join("src")).unwrap();
    let outside_manifest = base.path().join("outside_Cargo.toml");
    write_file(
        &outside_manifest,
        "[package]\nname = \"m\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    );
    symlink(&outside_manifest, ws_manifest.join("Cargo.toml")).unwrap();
    let err = discover_workspace(&ws_manifest, &DiscoverOptions::default()).unwrap_err();
    assert!(matches!(err, ExecError::WorkspaceDiscovery { .. }));
}

#[cfg(unix)]
#[test]
fn vector3_rejects_sibling_internal_symlink_and_ancestor_leg_symlinks() {
    use std::os::unix::fs::symlink;

    let reader = SharedManualReader::new();
    let provider = SdkMeterProvider::builder()
        .with_reader(reader.clone())
        .build();
    let meter = provider.meter("turtles-sec-sib-test");
    let metrics = ScratchMetrics::new(&meter);

    // 1. Real sibling crate containing an internal file symlink -> rejected during prepare_scratch.
    {
        let base = tempfile::tempdir().unwrap();
        let ws = base.path().join("ws");
        let sib = base.path().join("sib");
        let scratch_parent = base.path().join("scratch_parent");
        fs::create_dir_all(&scratch_parent).unwrap();

        write_minimal_crate(&sib, "sib", "");
        let secret = base.path().join("secret.txt");
        write_file(&secret, "SECRET");
        symlink(&secret, sib.join("src/sneaky.rs")).unwrap();

        write_minimal_crate(&ws, "ws", "\n[dependencies]\nsib = { path = \"../sib\" }\n");

        let before_ws = hash_regular_files_blake3(&ws);
        let before_sib = hash_regular_files_blake3(&sib);

        let discovered = discover_workspace(&ws, &DiscoverOptions::default()).unwrap();
        assert_eq!(discovered.siblings.len(), 1);

        let err = prepare_scratch(
            &discovered,
            &ScratchOptions {
                parent_dir: Some(scratch_parent.clone()),
                ..ScratchOptions::default()
            },
            Some(&metrics),
        )
        .unwrap_err();
        assert!(matches!(err, ExecError::ScratchMirror { .. }));
        assert_eq!(fs::read_dir(&scratch_parent).unwrap().count(), 0);
        assert_eq!(before_ws, hash_regular_files_blake3(&ws));
        assert_eq!(before_sib, hash_regular_files_blake3(&sib));
        assert_eq!(read_confinement_rejected_total(&reader), 1);
    }

    // 2. Sibling leg is a direct symlink (`../sib_link -> real_sib`) -> rejected in discovery.
    {
        let base = tempfile::tempdir().unwrap();
        let ws = base.path().join("ws");
        let real_sib = base.path().join("real_sib");
        write_minimal_crate(&real_sib, "sib", "");
        symlink(&real_sib, base.path().join("sib_link")).unwrap();
        write_minimal_crate(
            &ws,
            "ws",
            "\n[dependencies]\nsib = { path = \"../sib_link\" }\n",
        );

        let err = discover_workspace(&ws, &DiscoverOptions::default()).unwrap_err();
        assert!(
            matches!(err, ExecError::SiblingPathRejected { .. }),
            "direct symlinked sibling must fail with SiblingPathRejected, got: {err:?}"
        );
    }

    // 3. Sibling ancestor leg traverses a symlinked intermediate directory (`../link_dir/sib`).
    {
        let base = tempfile::tempdir().unwrap();
        let ws = base.path().join("ws");
        let real_container = base.path().join("real_container");
        let sib = real_container.join("sib");
        write_minimal_crate(&sib, "sib", "");
        symlink(&real_container, base.path().join("link_container")).unwrap();
        write_minimal_crate(
            &ws,
            "ws",
            "\n[dependencies]\nsib = { path = \"../link_container/sib\" }\n",
        );

        let err = discover_workspace(&ws, &DiscoverOptions::default()).unwrap_err();
        assert!(
            matches!(err, ExecError::SiblingPathRejected { .. }),
            "symlinked intermediate directory on sibling leg must fail, got: {err:?}"
        );
    }

    // 4. Workspace leg from common ancestor traverses a symlinked parent dir (`link_parent/ws` -> `../../sib`).
    {
        let base = tempfile::tempdir().unwrap();
        let real_parent = base.path().join("real_parent");
        let real_ws = real_parent.join("ws");
        let sib = base.path().join("sib");
        write_minimal_crate(&sib, "sib", "");
        write_minimal_crate(
            &real_ws,
            "ws",
            "\n[dependencies]\nsib = { path = \"../../sib\" }\n",
        );
        symlink(&real_parent, base.path().join("link_parent")).unwrap();

        let ws_via_symlink_parent = base.path().join("link_parent/ws");
        let err =
            discover_workspace(&ws_via_symlink_parent, &DiscoverOptions::default()).unwrap_err();
        assert!(
            matches!(err, ExecError::SiblingPathRejected { .. }),
            "symlinked ancestor on workspace leg must fail, got: {err:?}"
        );
    }
}
