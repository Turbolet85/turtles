#![forbid(unsafe_code)]
#![allow(dead_code)]

use std::collections::BTreeSet;
use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Weak};
use std::time::Duration;

use opentelemetry_sdk::error::OTelSdkResult;
use opentelemetry_sdk::metrics::data::{AggregatedMetrics, MetricData, ResourceMetrics};
use opentelemetry_sdk::metrics::reader::MetricReader;
use opentelemetry_sdk::metrics::{InstrumentKind, ManualReader, Pipeline, Temporality};
use turtles_exec::{
    CancellationToken, DiscoverOptions, ProcessCargoBuildRunner, PruneBuildOutcome, PruneConfig,
    ScratchOptions, ScratchWorkspace, TargetWorkspace, discover_workspace, prepare_scratch,
    prune_and_build_workspace,
};
use turtles_model::{
    Fingerprint, MutantId, PruneResplicer, RespliceResult, TurtlesError, WorkspaceAttributionMap,
    WorkspaceRelPath,
};

#[derive(Debug, Clone)]
pub struct TestManualReader(Arc<ManualReader>);

impl TestManualReader {
    pub fn new() -> Self {
        Self(Arc::new(ManualReader::builder().build()))
    }
}

impl Default for TestManualReader {
    fn default() -> Self {
        Self::new()
    }
}

impl MetricReader for TestManualReader {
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

pub fn counter_sum(reader: &TestManualReader, metric_name: &str) -> u64 {
    let mut rm = ResourceMetrics::default();
    reader.collect(&mut rm).unwrap();
    let mut total = 0u64;
    for scope in rm.scope_metrics() {
        for metric in scope.metrics() {
            if metric.name() == metric_name
                && let AggregatedMetrics::U64(MetricData::Sum(sum)) = metric.data()
            {
                for dp in sum.data_points() {
                    total += dp.value();
                }
            }
        }
    }
    total
}

pub fn cargo_bin() -> PathBuf {
    env::var_os("CARGO")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("cargo"))
}

pub fn write_file(path: &Path, content: &str) {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).expect("create parent dirs");
    }
    fs::write(path, content).expect("write fixture file");
}

pub fn mid(raw: u32) -> MutantId {
    MutantId::try_from(raw).unwrap()
}

pub fn rel(raw: &str) -> WorkspaceRelPath {
    WorkspaceRelPath::try_from(raw).unwrap()
}

pub fn fp(seed: u8) -> Fingerprint {
    let ch = char::from(b'a' + (seed % 6));
    Fingerprint::try_from(ch.to_string().repeat(64)).unwrap()
}

pub struct NoopResplicer(pub WorkspaceAttributionMap, pub Vec<MutantId>);

impl PruneResplicer for NoopResplicer {
    fn resplice_disabled(
        &mut self,
        _disabled_ids: &BTreeSet<MutantId>,
    ) -> Result<RespliceResult, TurtlesError> {
        Ok(RespliceResult {
            updated_files: vec![],
            active_mutant_ids: self.1.clone(),
            attribution_map: self.0.clone(),
        })
    }
}

pub fn build_fixture_workspace(
    ws_root: &Path,
    max_mutant_id: u32,
    active_ids: Vec<MutantId>,
    attr_map: WorkspaceAttributionMap,
) -> (TargetWorkspace, ScratchWorkspace, PruneBuildOutcome) {
    let workspace = discover_workspace(
        ws_root,
        &DiscoverOptions {
            cargo_path: Some(cargo_bin()),
            ..DiscoverOptions::default()
        },
    )
    .expect("discover fixture workspace");
    let scratch =
        prepare_scratch(&workspace, &ScratchOptions::default(), None).expect("prepare scratch");
    scratch
        .inject_runtime(&workspace, max_mutant_id)
        .expect("inject runtime");

    let mut resplicer = NoopResplicer(attr_map.clone(), active_ids.clone());
    let prune = prune_and_build_workspace(
        &scratch,
        &mut resplicer,
        attr_map,
        active_ids,
        &ProcessCargoBuildRunner,
        &PruneConfig {
            cargo_path: Some(cargo_bin()),
            offline: true,
            build_timeout: Duration::from_secs(120),
            ..PruneConfig::default()
        },
        &CancellationToken::new(),
        None,
    )
    .expect("single-build prune");

    (workspace, scratch, prune)
}

#[cfg(unix)]
pub fn try_create_file_symlink(target: &Path, link: &Path) -> bool {
    std::os::unix::fs::symlink(target, link).unwrap();
    true
}

#[cfg(windows)]
pub fn try_create_file_symlink(target: &Path, link: &Path) -> bool {
    match std::os::windows::fs::symlink_file(target, link) {
        Ok(()) => true,
        Err(err) if err.raw_os_error() == Some(1314) => false,
        Err(err) => panic!("failed to create Windows file symlink: {err}"),
    }
}

#[cfg(not(any(unix, windows)))]
pub fn try_create_file_symlink(_target: &Path, _link: &Path) -> bool {
    false
}
