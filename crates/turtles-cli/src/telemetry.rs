use std::borrow::Cow;
use std::collections::BTreeMap;
use std::fmt;
use std::io::{self, BufWriter, Write};
use std::panic::PanicHookInfo;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, MutexGuard, RwLock, Weak};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use clap::ValueEnum;
use clap_verbosity_flag::{InfoLevel, Verbosity};
use opentelemetry::metrics::{Counter, Histogram, MeterProvider as _};
use opentelemetry::trace::{Status, TraceContextExt, TracerProvider as _};
use opentelemetry::{Array, Context, KeyValue, StringValue, Value};
use opentelemetry_proto::tonic::collector::metrics::v1::ExportMetricsServiceRequest;
use opentelemetry_proto::tonic::collector::trace::v1::ExportTraceServiceRequest;
use opentelemetry_proto::transform::common::tonic::ResourceAttributesWithSchema;
use opentelemetry_proto::transform::trace::tonic::group_spans_by_resource_and_scope;
use opentelemetry_sdk::Resource;
use opentelemetry_sdk::error::{OTelSdkError, OTelSdkResult};
use opentelemetry_sdk::metrics::data::ResourceMetrics;
use opentelemetry_sdk::metrics::reader::MetricReader;
use opentelemetry_sdk::metrics::{
    InstrumentKind, ManualReader, Pipeline, SdkMeterProvider, Temporality,
};
use opentelemetry_sdk::trace::{SdkTracerProvider, Span, SpanData, SpanExporter, SpanProcessor};
use opentelemetry_semantic_conventions as semconv;
use serde_json::{Map, Value as JsonValue};
use tracing::field::{Field, Visit};
use tracing::level_filters::LevelFilter;
use tracing::{Event, Subscriber};
use tracing_subscriber::filter::{Targets, filter_fn};
use tracing_subscriber::fmt::format::{FmtSpan, Writer};
use tracing_subscriber::fmt::{FmtContext, FormatEvent, FormatFields, MakeWriter};
use tracing_subscriber::layer::SubscriberExt;
use tracing_subscriber::registry::LookupSpan;
use tracing_subscriber::{Layer, Registry};
use turtles_model::{
    DEFAULT_MAX_DIAGNOSTIC_BYTES, PathContainmentError, WorkspaceRelPath,
    open_confined_truncate_writable_owner_only, sanitize_diagnostic_with_paths,
};

pub const DIAGNOSTICS_FILENAME: &str = "diagnostics.jsonl";

const MAX_STDERR_LINE_BYTES: usize = DEFAULT_MAX_DIAGNOSTIC_BYTES - 1;

const ALLOWED_TELEMETRY_KEYS: &[&str] = &[
    "active_workers",
    "allow_unsafe",
    "artifact",
    "baseline.excluded_flaky_tests",
    "baseline.failed_tests",
    "baseline.failure_summary",
    "baseline.passed",
    "baseline.ready",
    "baseline_duration_ms",
    "build_duration_ms",
    "cache_dir",
    "cache_hit",
    "cache_hits",
    "cache_key",
    "cache_misses",
    "cache_written",
    "category",
    "caught_count",
    "chaos.type",
    "child_exit_signal",
    "command",
    "compacted",
    "completed_mutants",
    "conflict_detected",
    "const_fn_fallback_count",
    "const_fn_restored_count",
    "const_fn_stripped_count",
    "const_fn_trap_caught_count",
    "count",
    "declined_reason",
    "dedup_count",
    "deployment.environment.name",
    "diff_source",
    "duration_ms",
    "elapsed_ms",
    "encoded_rustflags_blake3",
    "error",
    "error.category",
    "error.type",
    "exclude_flaky",
    "excluded_files_count",
    "excluded_sites_count",
    "execution_mode",
    "exit_code",
    "exporter",
    "fallback_stage",
    "false_caught_count",
    "fault",
    "file",
    "fingerprint",
    "flake_suspect_kill_ratio",
    "flake_suspect_test_key",
    "gate.actual_score",
    "gate.min_score",
    "gate.status",
    "input_rejected_reason",
    "invalidation_reason",
    "jobs",
    "lines_after",
    "lines_before",
    "live_keys",
    "lock_wait_ms",
    "max_mutants",
    "max_prune_iterations",
    "min_timeout_ms",
    "mirrored_sibling_assets_count",
    "mutant_id",
    "not_infected",
    "operator",
    "os.type",
    "otel.kind",
    "otel.name",
    "otel.status_code",
    "otel.status_description",
    "outcome",
    "output_dir",
    "package",
    "panic.location",
    "panic.payload",
    "parity_workspace",
    "path",
    "phase",
    "prune_iteration",
    "prune_rounds",
    "pruned_count",
    "pruned_mutant_ids",
    "reach_out_confined",
    "reach_out_mode_ok",
    "reason",
    "run_id",
    "schema_version",
    "scope.active_operators",
    "scope.all_features",
    "scope.exclude_operators",
    "scope.extra_sibling_assets",
    "scope.features",
    "scope.files",
    "scope.locked",
    "scope.manifest_path",
    "scope.min_score",
    "scope.no_default_features",
    "scope.operators",
    "scope.packages",
    "scope.scratch_reuse",
    "scope.shard",
    "scope.test_lib",
    "scope.test_packages",
    "scope.test_targets",
    "scope.test_workspace",
    "scope.timeout_as_caught",
    "scope.weak_mutation_enabled",
    "score_series_break",
    "score_series_break_reason",
    "scratch_evicted_bytes",
    "scratch_evicted_slots",
    "scratch_reused",
    "scratch_stat_hits",
    "scratch_stat_misses",
    "service.name",
    "service.version",
    "shard",
    "shard_index",
    "shard_total",
    "skips_by_category",
    "stage",
    "status",
    "subcommand",
    "subreaper_status",
    "tail_parallel_slots",
    "termination_mechanism",
    "test_key",
    "timeout_limit_ms",
    "timeout_multiplier",
    "timeouts",
    "total_mutants",
    "unattributable_error",
    "unviable_count",
    "warm_fast_path",
    "warm_partial_reuse",
    "weak_mutation.enabled",
    "weak_mutation.infected_count",
    "weak_mutation.ipc_fallback_count",
    "weak_mutation.probed_count",
    "weak_mutation.short_circuited_count",
    "worker_id",
    "worker_tmp_confined",
];

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, ValueEnum)]
pub enum DeploymentEnvironment {
    #[default]
    Local,
    Ci,
    Release,
}

impl DeploymentEnvironment {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Local => "local",
            Self::Ci => "ci",
            Self::Release => "release",
        }
    }
}

pub const fn os_type_label() -> &'static str {
    if cfg!(target_os = "linux") {
        "linux"
    } else if cfg!(target_os = "macos") {
        "macos"
    } else if cfg!(target_os = "windows") {
        "windows"
    } else {
        "unknown"
    }
}

pub fn build_resource(deployment_env: DeploymentEnvironment) -> Resource {
    // Use builder_empty so ambient OTEL_* env vars are never scraped into telemetry identity.
    Resource::builder_empty()
        .with_attributes([
            KeyValue::new(semconv::resource::SERVICE_NAME, env!("CARGO_PKG_NAME")),
            KeyValue::new(
                semconv::resource::SERVICE_VERSION,
                env!("CARGO_PKG_VERSION"),
            ),
            KeyValue::new(semconv::resource::OS_TYPE, os_type_label()),
            KeyValue::new(
                semconv::resource::DEPLOYMENT_ENVIRONMENT_NAME,
                deployment_env.as_str(),
            ),
        ])
        .build()
}

pub fn is_allowed_telemetry_key(key: &str) -> bool {
    ALLOWED_TELEMETRY_KEYS.binary_search(&key).is_ok()
}

pub fn record_pre_init_input_rejected(reason: &'static str) {
    let meter = opentelemetry::global::meter(env!("CARGO_PKG_NAME"));
    let counter = meter
        .u64_counter("cli.input.rejected_total")
        .with_description("Total CLI inputs rejected during execution")
        .build();
    counter.add(1, &[KeyValue::new("reason", reason)]);
}

fn scrub_text(raw: &str, workspace_root: Option<&Path>) -> String {
    sanitize_diagnostic_with_paths(raw, workspace_root, DEFAULT_MAX_DIAGNOSTIC_BYTES)
}

fn scrub_otel_value(value: Value, workspace_root: Option<&Path>) -> Value {
    match value {
        Value::String(s) => {
            Value::String(StringValue::from(scrub_text(s.as_str(), workspace_root)))
        }
        Value::Array(Array::String(items)) => {
            let mut scrubbed = Vec::with_capacity(items.len());
            for item in items {
                scrubbed.push(StringValue::from(scrub_text(item.as_str(), workspace_root)));
            }
            Value::Array(Array::String(scrubbed))
        }
        other => other,
    }
}

fn format_rfc3339_utc_now() -> String {
    let duration = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or(Duration::ZERO);
    let secs = duration.as_secs();
    let millis = duration.subsec_millis();

    let days = (secs / 86_400) as i64;
    let rem = secs % 86_400;
    let hour = rem / 3_600;
    let minute = (rem % 3_600) / 60;
    let second = rem % 60;

    // Civil date from Unix epoch days (Howard Hinnant algorithm).
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = y + i64::from(month <= 2);

    format!("{year:04}-{month:02}-{day:02}T{hour:02}:{minute:02}:{second:02}.{millis:03}Z")
}

#[derive(Debug, Clone)]
pub struct TelemetryInstruments {
    pub panics_total: Counter<u64>,
    pub cli_input_rejected_total: Counter<u64>,
    pub cli_invocations_total: Counter<u64>,
    pub config_schema_rejected_total: Counter<u64>,
    pub run_warm_duration_ms: Histogram<f64>,
    pub build_overhead_ratio: Histogram<f64>,
    pub run_breakeven_ratio: Histogram<f64>,
}

impl TelemetryInstruments {
    fn new(meter_provider: &SdkMeterProvider) -> Self {
        let meter = meter_provider.meter(env!("CARGO_PKG_NAME"));
        let panics_total = meter
            .u64_counter("turtles.panics_total")
            .with_description("Total panics intercepted by turtles Stage-1 telemetry")
            .build();
        let cli_input_rejected_total = meter
            .u64_counter("cli.input.rejected_total")
            .with_description("Total CLI inputs rejected during execution")
            .build();
        let cli_invocations_total = meter
            .u64_counter("cli.invocations_total")
            .with_description("Total CLI invocations that entered Stage-1 telemetry")
            .build();
        let config_schema_rejected_total = meter
            .u64_counter("config.schema.rejected_total")
            .with_description("Total config or ledger artifacts rejected for schema violations")
            .build();
        let run_warm_duration_ms = meter
            .f64_histogram("turtles.run.warm.duration_ms")
            .with_description("Wall-clock duration of 100%-hit warm-cache turtles runs")
            .with_unit("ms")
            .with_boundaries(vec![
                100.0, 250.0, 500.0, 1000.0, 1500.0, 2000.0, 2500.0, 3500.0, 5000.0,
            ])
            .build();
        let build_overhead_ratio = meter
            .f64_histogram("turtles.build.overhead_ratio")
            .with_description(
                "Ratio of instrumented single-build duration to plain cargo test --no-run",
            )
            .with_boundaries(vec![0.5, 1.0, 1.25, 1.5, 1.75, 2.0, 2.5, 3.0])
            .build();
        let run_breakeven_ratio = meter
            .f64_histogram("turtles.run.breakeven_ratio")
            .with_description(
                "Ratio of turtles wall-clock duration to cargo-mutants baseline duration",
            )
            .with_boundaries(vec![0.25, 0.5, 0.75, 0.85, 1.0, 1.25, 1.5])
            .build();

        Self {
            panics_total,
            cli_input_rejected_total,
            cli_invocations_total,
            config_schema_rejected_total,
            run_warm_duration_ms,
            build_overhead_ratio,
            run_breakeven_ratio,
        }
    }

    pub fn note_config_schema_rejected(&self, artifact: &'static str) {
        self.config_schema_rejected_total
            .add(1, &[KeyValue::new("artifact", artifact)]);
    }

    pub fn record_warm_run_duration_ms(&self, duration_ms: f64) {
        self.run_warm_duration_ms
            .record(duration_ms, &[KeyValue::new("os.type", os_type_label())]);
    }

    pub fn record_build_overhead_ratio(&self, ratio: f64) {
        self.build_overhead_ratio
            .record(ratio, &[KeyValue::new("os.type", os_type_label())]);
    }

    pub fn record_breakeven_ratio(&self, ratio: f64) {
        if ratio.is_finite() && ratio >= 0.0 {
            self.run_breakeven_ratio
                .record(ratio, &[KeyValue::new("os.type", os_type_label())]);
        }
    }
}

#[derive(Debug, Clone)]
pub struct SharedManualReader(Arc<ManualReader>);

impl SharedManualReader {
    pub fn new() -> Self {
        Self(Arc::new(ManualReader::builder().build()))
    }
}

impl Default for SharedManualReader {
    fn default() -> Self {
        Self::new()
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

#[derive(Clone)]
struct SharedDiagnosticsWriter {
    inner: Arc<Mutex<BufWriter<Box<dyn Write + Send>>>>,
}

impl SharedDiagnosticsWriter {
    fn new<W: Write + Send + 'static>(writer: W) -> Self {
        Self {
            inner: Arc::new(Mutex::new(BufWriter::new(Box::new(writer)))),
        }
    }

    fn lock(&self) -> MutexGuard<'_, BufWriter<Box<dyn Write + Send>>> {
        match self.inner.lock() {
            Ok(guard) => guard,
            Err(poisoned) => poisoned.into_inner(),
        }
    }
}

impl Write for SharedDiagnosticsWriter {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.lock().write(buf)
    }

    fn write_all(&mut self, buf: &[u8]) -> io::Result<()> {
        self.lock().write_all(buf)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.lock().flush()
    }
}

impl<'a> MakeWriter<'a> for SharedDiagnosticsWriter {
    type Writer = Self;

    fn make_writer(&'a self) -> Self::Writer {
        self.clone()
    }
}

pub struct OtlpJsonFileSpanExporter {
    writer: SharedDiagnosticsWriter,
    resource: RwLock<Resource>,
}

impl fmt::Debug for OtlpJsonFileSpanExporter {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OtlpJsonFileSpanExporter")
            .finish_non_exhaustive()
    }
}

impl OtlpJsonFileSpanExporter {
    fn new(writer: SharedDiagnosticsWriter, resource: Resource) -> Self {
        Self {
            writer,
            resource: RwLock::new(resource),
        }
    }

    fn export_sync(&self, batch: Vec<SpanData>) -> OTelSdkResult {
        if batch.is_empty() {
            return Ok(());
        }
        let resource = match self.resource.read() {
            Ok(guard) => guard.clone(),
            Err(_) => {
                return Err(OTelSdkError::InternalFailure(
                    "resource lock poisoned".into(),
                ));
            }
        };
        let resource_attrs = ResourceAttributesWithSchema::from(&resource);
        let resource_spans = group_spans_by_resource_and_scope(batch, &resource_attrs);
        let req = ExportTraceServiceRequest { resource_spans };
        let mut payload = match serde_json::to_vec(&req) {
            Ok(payload) => payload,
            Err(err) => {
                return Err(OTelSdkError::InternalFailure(format!(
                    "serialize OTLP trace JSON: {err}"
                )));
            }
        };
        payload.push(b'\n');

        let mut writer = self.writer.clone();
        match writer.write_all(&payload) {
            Ok(()) => Ok(()),
            Err(err) => Err(OTelSdkError::InternalFailure(format!(
                "write OTLP trace: {err}"
            ))),
        }
    }
}

impl SpanExporter for OtlpJsonFileSpanExporter {
    fn export(
        &self,
        batch: Vec<SpanData>,
    ) -> impl std::future::Future<Output = OTelSdkResult> + Send {
        std::future::ready(self.export_sync(batch))
    }

    fn set_resource(&mut self, resource: &Resource) {
        if let Ok(mut guard) = self.resource.write() {
            *guard = resource.clone();
        }
    }
}

const SPAN_BATCH_FLUSH_THRESHOLD: usize = 256;

#[derive(Debug)]
pub struct SanitizingSpanProcessor {
    exporter: Mutex<OtlpJsonFileSpanExporter>,
    pending: Mutex<Vec<SpanData>>,
    workspace_root: Option<PathBuf>,
}

impl SanitizingSpanProcessor {
    fn new(exporter: OtlpJsonFileSpanExporter, workspace_root: Option<PathBuf>) -> Self {
        Self {
            exporter: Mutex::new(exporter),
            pending: Mutex::new(Vec::new()),
            workspace_root,
        }
    }

    fn sanitize_attributes(&self, attrs: Vec<KeyValue>) -> Vec<KeyValue> {
        let root = self.workspace_root.as_deref();
        attrs
            .into_iter()
            .filter(|kv| is_allowed_telemetry_key(kv.key.as_str()))
            .map(|kv| KeyValue::new(kv.key, scrub_otel_value(kv.value, root)))
            .collect()
    }

    fn flush_batch(&self, batch: Vec<SpanData>) -> OTelSdkResult {
        if batch.is_empty() {
            return Ok(());
        }
        let guard = match self.exporter.lock() {
            Ok(guard) => guard,
            Err(poisoned) => poisoned.into_inner(),
        };
        guard.export_sync(batch)
    }
}

impl SpanProcessor for SanitizingSpanProcessor {
    fn on_start(&self, _span: &mut Span, _cx: &Context) {}

    fn on_end(&self, mut span: SpanData) {
        let root = self.workspace_root.as_deref();
        span.name = Cow::Owned(scrub_text(&span.name, root));
        span.attributes = self.sanitize_attributes(span.attributes);

        for event in &mut span.events.events {
            event.name = Cow::Owned(scrub_text(&event.name, root));
            let existing = std::mem::take(&mut event.attributes);
            event.attributes = self.sanitize_attributes(existing);
        }

        if let Status::Error { description } = &mut span.status {
            *description = Cow::Owned(scrub_text(description, root));
        }

        let maybe_batch = {
            let mut guard = match self.pending.lock() {
                Ok(guard) => guard,
                Err(poisoned) => poisoned.into_inner(),
            };
            guard.push(span);
            if guard.len() >= SPAN_BATCH_FLUSH_THRESHOLD {
                Some(std::mem::take(&mut *guard))
            } else {
                None
            }
        };
        if let Some(batch) = maybe_batch {
            let _ = self.flush_batch(batch);
        }
    }

    fn force_flush(&self) -> OTelSdkResult {
        let batch = {
            let mut guard = match self.pending.lock() {
                Ok(guard) => guard,
                Err(poisoned) => poisoned.into_inner(),
            };
            std::mem::take(&mut *guard)
        };
        self.flush_batch(batch)
    }

    fn shutdown_with_timeout(&self, _timeout: Duration) -> OTelSdkResult {
        self.force_flush()
    }

    fn set_resource(&mut self, resource: &Resource) {
        let mut guard = match self.exporter.lock() {
            Ok(guard) => guard,
            Err(poisoned) => poisoned.into_inner(),
        };
        guard.set_resource(resource);
    }
}

struct SanitizingFieldVisitor<'a> {
    workspace_root: Option<&'a Path>,
    message: Option<String>,
    fields: BTreeMap<String, JsonValue>,
}

impl<'a> SanitizingFieldVisitor<'a> {
    fn new(workspace_root: Option<&'a Path>) -> Self {
        Self {
            workspace_root,
            message: None,
            fields: BTreeMap::new(),
        }
    }

    fn record_str_value(&mut self, name: &str, value: &str) {
        if name == "message" {
            self.message = Some(scrub_text(value, self.workspace_root));
            return;
        }
        if is_allowed_telemetry_key(name) {
            self.fields.insert(
                name.to_owned(),
                JsonValue::String(scrub_text(value, self.workspace_root)),
            );
        }
    }
}

impl Visit for SanitizingFieldVisitor<'_> {
    fn record_f64(&mut self, field: &Field, value: f64) {
        if is_allowed_telemetry_key(field.name())
            && let Some(num) = serde_json::Number::from_f64(value)
        {
            self.fields
                .insert(field.name().to_owned(), JsonValue::Number(num));
        }
    }

    fn record_i64(&mut self, field: &Field, value: i64) {
        if is_allowed_telemetry_key(field.name()) {
            self.fields
                .insert(field.name().to_owned(), JsonValue::from(value));
        }
    }

    fn record_u64(&mut self, field: &Field, value: u64) {
        if is_allowed_telemetry_key(field.name()) {
            self.fields
                .insert(field.name().to_owned(), JsonValue::from(value));
        }
    }

    fn record_bool(&mut self, field: &Field, value: bool) {
        if is_allowed_telemetry_key(field.name()) {
            self.fields
                .insert(field.name().to_owned(), JsonValue::Bool(value));
        }
    }

    fn record_str(&mut self, field: &Field, value: &str) {
        self.record_str_value(field.name(), value);
    }

    fn record_error(&mut self, field: &Field, value: &(dyn std::error::Error + 'static)) {
        // Use Display (`{value}`), never Debug, to avoid leaking backtraces.
        let rendered = value.to_string();
        self.record_str_value(field.name(), &rendered);
    }

    fn record_debug(&mut self, field: &Field, value: &dyn fmt::Debug) {
        let rendered = format!("{value:?}");
        let trimmed = if rendered.len() >= 2 && rendered.starts_with('"') && rendered.ends_with('"')
        {
            &rendered[1..rendered.len() - 1]
        } else {
            &rendered
        };
        self.record_str_value(field.name(), trimmed);
    }
}

#[derive(Debug, Clone)]
struct RecordedOtelIds {
    trace_id: String,
    span_id: String,
    parent_span_id: Option<String>,
}

struct SpanContextRecorderLayer;

impl<S> Layer<S> for SpanContextRecorderLayer
where
    S: Subscriber + for<'a> LookupSpan<'a>,
{
    fn on_enter(&self, id: &tracing::span::Id, ctx: tracing_subscriber::layer::Context<'_, S>) {
        let Some(span) = ctx.span(id) else {
            return;
        };
        if span.extensions().get::<RecordedOtelIds>().is_some() {
            return;
        }
        let otel_cx = Context::current();
        let otel_span = otel_cx.span();
        let sc = otel_span.span_context();
        if !sc.is_valid() {
            return;
        }
        let mut parent_span_id = None;
        if let Some(parent) = span.parent()
            && let Some(recorded) = parent.extensions().get::<RecordedOtelIds>()
        {
            parent_span_id = Some(recorded.span_id.clone());
        }
        span.extensions_mut().insert(RecordedOtelIds {
            trace_id: sc.trace_id().to_string(),
            span_id: sc.span_id().to_string(),
            parent_span_id,
        });
    }
}

#[derive(Debug, Clone)]
pub struct SanitizingOtelJsonFormatter {
    workspace_root: Option<PathBuf>,
    deployment_env: DeploymentEnvironment,
}

impl SanitizingOtelJsonFormatter {
    fn new(workspace_root: Option<PathBuf>, deployment_env: DeploymentEnvironment) -> Self {
        Self {
            workspace_root,
            deployment_env,
        }
    }
}

impl<S, N> FormatEvent<S, N> for SanitizingOtelJsonFormatter
where
    S: Subscriber + for<'a> LookupSpan<'a>,
    N: for<'a> FormatFields<'a> + 'static,
{
    fn format_event(
        &self,
        ctx: &FmtContext<'_, S, N>,
        mut writer: Writer<'_>,
        event: &Event<'_>,
    ) -> fmt::Result {
        let mut visitor = SanitizingFieldVisitor::new(self.workspace_root.as_deref());
        event.record(&mut visitor);

        let mut trace_id: Option<String> = None;
        let mut span_id: Option<String> = None;
        let mut parent_span_id: Option<String> = None;
        let mut span_name: Option<String> = None;

        if let Some(current_span) = ctx.lookup_current() {
            span_name = Some(scrub_text(
                current_span.name(),
                self.workspace_root.as_deref(),
            ));
            if let Some(recorded) = current_span.extensions().get::<RecordedOtelIds>() {
                trace_id = Some(recorded.trace_id.clone());
                span_id = Some(recorded.span_id.clone());
                parent_span_id = recorded.parent_span_id.clone();
            } else {
                let otel_cx = Context::current();
                let otel_span = otel_cx.span();
                let sc = otel_span.span_context();
                if sc.is_valid() {
                    trace_id = Some(sc.trace_id().to_string());
                    span_id = Some(sc.span_id().to_string());
                }
            }
        }

        let mut fields_obj = Map::new();
        for (k, v) in visitor.fields {
            fields_obj.insert(k, v);
        }

        let mut record = Map::new();
        record.insert(
            "timestamp".to_owned(),
            JsonValue::String(format_rfc3339_utc_now()),
        );
        record.insert(
            "level".to_owned(),
            JsonValue::String(event.metadata().level().as_str().to_owned()),
        );
        record.insert(
            "message".to_owned(),
            JsonValue::String(visitor.message.unwrap_or_default()),
        );
        record.insert(
            "trace_id".to_owned(),
            trace_id.map_or(JsonValue::Null, JsonValue::String),
        );
        record.insert(
            "span_id".to_owned(),
            span_id.map_or(JsonValue::Null, JsonValue::String),
        );
        record.insert(
            "parent_span_id".to_owned(),
            parent_span_id.map_or(JsonValue::Null, JsonValue::String),
        );
        record.insert(
            "span_name".to_owned(),
            span_name.map_or(JsonValue::Null, JsonValue::String),
        );
        record.insert(
            "service.name".to_owned(),
            JsonValue::String(env!("CARGO_PKG_NAME").to_owned()),
        );
        record.insert(
            "service.version".to_owned(),
            JsonValue::String(env!("CARGO_PKG_VERSION").to_owned()),
        );
        record.insert(
            "deployment.environment.name".to_owned(),
            JsonValue::String(self.deployment_env.as_str().to_owned()),
        );
        record.insert(
            "module".to_owned(),
            JsonValue::String(event.metadata().target().to_owned()),
        );
        record.insert(
            "os.type".to_owned(),
            JsonValue::String(os_type_label().to_owned()),
        );
        record.insert("fields".to_owned(), JsonValue::Object(fields_obj));

        let Ok(serialized) = serde_json::to_string(&JsonValue::Object(record)) else {
            return Err(fmt::Error);
        };
        writeln!(writer, "{serialized}")
    }
}

#[derive(Debug, Clone)]
pub struct SanitizingStderrFormatter {
    workspace_root: Option<PathBuf>,
}

impl SanitizingStderrFormatter {
    fn new(workspace_root: Option<PathBuf>) -> Self {
        Self { workspace_root }
    }
}

impl<S, N> FormatEvent<S, N> for SanitizingStderrFormatter
where
    S: Subscriber + for<'a> LookupSpan<'a>,
    N: for<'a> FormatFields<'a> + 'static,
{
    fn format_event(
        &self,
        _ctx: &FmtContext<'_, S, N>,
        mut writer: Writer<'_>,
        event: &Event<'_>,
    ) -> fmt::Result {
        let mut visitor = SanitizingFieldVisitor::new(self.workspace_root.as_deref());
        event.record(&mut visitor);

        let level = event.metadata().level().as_str();
        let target = event.metadata().target();
        let msg = visitor.message.unwrap_or_default();

        let raw = if msg.is_empty() {
            format!("turtles [{level}] {target}")
        } else {
            format!("turtles [{level}] {target}: {msg}")
        };
        let clean = sanitize_diagnostic_with_paths(
            &raw,
            self.workspace_root.as_deref(),
            MAX_STDERR_LINE_BYTES,
        );
        writeln!(writer, "{clean}")
    }
}

fn diagnostics_targets(verbosity: &Verbosity<InfoLevel>) -> Targets {
    let base = verbosity.tracing_level_filter();
    let model_level = match base {
        LevelFilter::TRACE => LevelFilter::DEBUG,
        LevelFilter::DEBUG => LevelFilter::INFO,
        LevelFilter::INFO => LevelFilter::WARN,
        other => other,
    };

    Targets::new()
        .with_default(LevelFilter::OFF)
        .with_target("turtles_cli", base)
        .with_target("turtles_exec::heartbeat", LevelFilter::INFO)
        .with_target("turtles_exec", base)
        .with_target("turtles_rewrite", base)
        .with_target("turtles_report", base)
        .with_target("turtles_model", model_level)
        .with_target("tracing_panic", LevelFilter::ERROR)
}

fn otel_span_targets(verbosity: &Verbosity<InfoLevel>) -> Targets {
    let base = verbosity.tracing_level_filter();
    if base >= LevelFilter::DEBUG {
        return diagnostics_targets(verbosity);
    }

    // Compact default OTLP trace profile: retain coarse critical-path lifecycle spans while
    // gating high-cardinality per-test, per-mutant, per-cache, per-file-rewrite, and per-IPC
    // spans behind `-v` / `-vv`.
    Targets::new()
        .with_default(LevelFilter::OFF)
        .with_target("turtles_cli", base)
        .with_target("turtles_exec::baseline", LevelFilter::OFF)
        .with_target("turtles_exec::cache_inputs", base)
        .with_target("turtles_exec::cache", LevelFilter::OFF)
        .with_target("turtles_exec::warm_cache", LevelFilter::OFF)
        .with_target("turtles_exec::execute::backend", LevelFilter::OFF)
        .with_target("turtles_exec::execute::pool", LevelFilter::OFF)
        .with_target("turtles_exec::ipc", LevelFilter::OFF)
        .with_target("turtles_exec::process", LevelFilter::OFF)
        .with_target("turtles_exec::heartbeat", LevelFilter::OFF)
        .with_target("turtles_exec", base)
        .with_target("turtles_rewrite::schemata", LevelFilter::OFF)
        .with_target("turtles_rewrite", base)
        .with_target("turtles_report::stream", LevelFilter::OFF)
        .with_target("turtles_report", base)
        .with_target("turtles_model", LevelFilter::OFF)
        .with_target("tracing_panic", LevelFilter::OFF)
}

fn stderr_targets(verbosity: &Verbosity<InfoLevel>) -> Targets {
    let base = verbosity.tracing_level_filter();
    let other_crates = match base {
        LevelFilter::TRACE => LevelFilter::DEBUG,
        LevelFilter::DEBUG => LevelFilter::INFO,
        LevelFilter::INFO => LevelFilter::WARN,
        LevelFilter::WARN => LevelFilter::ERROR,
        LevelFilter::ERROR | LevelFilter::OFF => LevelFilter::OFF,
    };

    // tracing_panic, turtles_exec::heartbeat, turtles_exec::prune, turtles_exec::baseline,
    // turtles_exec::execute, and turtles_exec::process fatal/diagnostic events are rendered
    // directly by the CLI boundary while diagnostics.jsonl records full structured logs and
    // heartbeats.
    Targets::new()
        .with_default(LevelFilter::OFF)
        .with_target("turtles_cli", base)
        .with_target("turtles_exec::baseline", LevelFilter::OFF)
        .with_target("turtles_exec::confined_symlink", LevelFilter::OFF)
        .with_target("turtles_exec::const_fn_attr", LevelFilter::OFF)
        .with_target("turtles_exec::const_fn_fallback", LevelFilter::OFF)
        .with_target("turtles_exec::enclosing", LevelFilter::OFF)
        .with_target("turtles_exec::execute", LevelFilter::OFF)
        .with_target("turtles_exec::heartbeat", LevelFilter::OFF)
        .with_target("turtles_exec::host_cfg", LevelFilter::OFF)
        .with_target("turtles_exec::process", LevelFilter::OFF)
        .with_target("turtles_exec::prune", LevelFilter::OFF)
        .with_target("turtles_exec::scope", LevelFilter::OFF)
        .with_target("turtles_exec::scratch_reuse::lru", LevelFilter::OFF)
        .with_target("turtles_exec::scratch_reuse::stat_index", LevelFilter::OFF)
        .with_target("turtles_exec::shard", LevelFilter::OFF)
        .with_target("turtles_exec::sibling_assets", LevelFilter::OFF)
        .with_target("turtles_exec::sibling_inherit", LevelFilter::OFF)
        .with_target("turtles_exec", other_crates)
        .with_target("turtles_rewrite", other_crates)
        .with_target("turtles_report::export", LevelFilter::OFF)
        .with_target("turtles_report::ledger", LevelFilter::OFF)
        .with_target("turtles_report::merge", LevelFilter::OFF)
        .with_target("turtles_report::render", LevelFilter::OFF)
        .with_target("turtles_report::series", LevelFilter::OFF)
        .with_target("turtles_report::stream", LevelFilter::OFF)
        .with_target("turtles_report", other_crates)
        .with_target("turtles_model", other_crates)
        .with_target("tracing_panic", LevelFilter::OFF)
}

fn admit_workspace_metadata(meta: &tracing::Metadata<'_>) -> bool {
    is_admitted_workspace_target(meta.target())
}

fn is_admitted_workspace_target(target: &str) -> bool {
    target == "tracing_panic"
        || target.starts_with("turtles_cli")
        || target.starts_with("turtles_exec")
        || target.starts_with("turtles_rewrite")
        || target.starts_with("turtles_report")
        || target.starts_with("turtles_model")
}

struct ActiveTelemetry {
    tracer_provider: SdkTracerProvider,
    meter_provider: SdkMeterProvider,
    manual_reader: SharedManualReader,
    writer: SharedDiagnosticsWriter,
}

impl ActiveTelemetry {
    fn flush_and_shutdown(self) {
        let _ = self.tracer_provider.force_flush();

        let mut rm = ResourceMetrics::default();
        if self.manual_reader.collect(&mut rm).is_ok() {
            let req = ExportMetricsServiceRequest::from(&rm);
            if let Ok(mut payload) = serde_json::to_vec(&req) {
                payload.push(b'\n');
                let mut writer = self.writer.clone();
                let _ = writer.write_all(&payload);
            }
        }

        let _ = self.meter_provider.shutdown();
        let _ = self.tracer_provider.shutdown();
        // Flush synchronously last so every buffered log, trace, and metric byte reaches the OS handle before return.
        let mut writer = self.writer;
        let _ = writer.flush();
    }
}

#[derive(Clone)]
pub struct TelemetryConfig {
    pub workspace_root: PathBuf,
    pub output_dir: WorkspaceRelPath,
    pub deployment_env: DeploymentEnvironment,
    pub verbosity: Verbosity<InfoLevel>,
    pub enable_stderr: bool,
}

pub struct TelemetryGuard {
    state: Arc<Mutex<Option<ActiveTelemetry>>>,
    instruments: TelemetryInstruments,
    diagnostics_path: PathBuf,
    restore_stage0_hook: bool,
}

impl TelemetryGuard {
    pub fn instruments(&self) -> &TelemetryInstruments {
        &self.instruments
    }

    pub fn diagnostics_path(&self) -> &Path {
        &self.diagnostics_path
    }

    pub fn meter(&self, name: &'static str) -> opentelemetry::metrics::Meter {
        let guard = match self.state.lock() {
            Ok(guard) => guard,
            Err(poisoned) => poisoned.into_inner(),
        };
        match guard.as_ref() {
            Some(active) => active.meter_provider.meter(name),
            None => opentelemetry::global::meter(name),
        }
    }

    pub fn shutdown(&self) {
        let active = match self.state.lock() {
            Ok(mut guard) => guard.take(),
            Err(poisoned) => poisoned.into_inner().take(),
        };
        if let Some(telemetry) = active {
            telemetry.flush_and_shutdown();
        }
    }
}

impl Drop for TelemetryGuard {
    fn drop(&mut self) {
        self.shutdown();
        if self.restore_stage0_hook && !std::thread::panicking() {
            install_stage0_panic_hook();
        }
    }
}

pub struct ScopedTelemetryGuard {
    // Field drop order matters: drop DefaultGuard first so no new events arrive during flush,
    // then drop TelemetryGuard to flush OTel providers and the diagnostics writer.
    _subscriber_guard: tracing::subscriber::DefaultGuard,
    guard: TelemetryGuard,
}

impl ScopedTelemetryGuard {
    pub fn instruments(&self) -> &TelemetryInstruments {
        self.guard.instruments()
    }

    pub fn diagnostics_path(&self) -> &Path {
        self.guard.diagnostics_path()
    }

    pub fn meter(&self, name: &'static str) -> opentelemetry::metrics::Meter {
        self.guard.meter(name)
    }

    pub fn shutdown(self) {
        let Self {
            _subscriber_guard,
            guard,
        } = self;
        drop(_subscriber_guard);
        guard.shutdown();
    }
}

pub fn install_stage0_panic_hook() {
    std::panic::set_hook(Box::new(|info| {
        let workspace_root = std::env::current_dir().ok();
        let line = crate::format_sanitized_panic(info, workspace_root.as_deref());
        let _ = writeln!(io::stderr(), "{line}");
    }));
}

fn install_stage1_panic_hook(
    state: Arc<Mutex<Option<ActiveTelemetry>>>,
    instruments: TelemetryInstruments,
    workspace_root: PathBuf,
) {
    std::panic::set_hook(Box::new(move |info: &PanicHookInfo<'_>| {
        tracing_panic::panic_hook(info);
        instruments
            .panics_total
            .add(1, &[KeyValue::new("os.type", os_type_label())]);

        let active = match state.lock() {
            Ok(mut guard) => guard.take(),
            Err(poisoned) => poisoned.into_inner().take(),
        };
        if let Some(telemetry) = active {
            telemetry.flush_and_shutdown();
        }

        let line = crate::format_sanitized_panic(info, Some(&workspace_root));
        let _ = writeln!(io::stderr(), "{line}");
    }));
}

type SharedTelemetryState = Arc<Mutex<Option<ActiveTelemetry>>>;

struct BuiltPipeline<S> {
    subscriber: S,
    guard: TelemetryGuard,
    state: SharedTelemetryState,
}

fn build_stage1_pipeline(
    cfg: &TelemetryConfig,
    restore_stage0_hook: bool,
) -> Result<BuiltPipeline<impl Subscriber + Send + Sync + 'static>, PathContainmentError> {
    let diag_rel_str = format!("{}/{}", cfg.output_dir.as_str(), DIAGNOSTICS_FILENAME);
    let diag_rel = WorkspaceRelPath::try_from(diag_rel_str)?;
    let file = open_confined_truncate_writable_owner_only(&cfg.workspace_root, &diag_rel)?;
    let diagnostics_path = diag_rel.to_confined_path(&cfg.workspace_root);

    let diagnostics_writer = SharedDiagnosticsWriter::new(file);

    let resource = build_resource(cfg.deployment_env);
    let span_exporter = OtlpJsonFileSpanExporter::new(diagnostics_writer.clone(), resource.clone());
    let span_processor =
        SanitizingSpanProcessor::new(span_exporter, Some(cfg.workspace_root.clone()));

    let tracer_provider = SdkTracerProvider::builder()
        .with_resource(resource.clone())
        .with_span_processor(span_processor)
        .build();
    let tracer = tracer_provider.tracer(env!("CARGO_PKG_NAME"));

    let manual_reader = SharedManualReader::new();
    let meter_provider = SdkMeterProvider::builder()
        .with_resource(resource)
        .with_reader(manual_reader.clone())
        .build();
    let instruments = TelemetryInstruments::new(&meter_provider);

    let diag_targets = diagnostics_targets(&cfg.verbosity);
    let otel_targets = otel_span_targets(&cfg.verbosity);
    let err_targets = stderr_targets(&cfg.verbosity);

    let otel_layer = tracing_opentelemetry::layer()
        .with_tracer(tracer)
        .with_location(false)
        .with_threads(false)
        .with_filter(otel_targets)
        .with_filter(filter_fn(admit_workspace_metadata));

    let json_layer = tracing_subscriber::fmt::layer()
        .with_span_events(FmtSpan::NONE)
        .event_format(SanitizingOtelJsonFormatter::new(
            Some(cfg.workspace_root.clone()),
            cfg.deployment_env,
        ))
        .with_writer(diagnostics_writer.clone())
        .with_filter(diag_targets)
        .with_filter(filter_fn(admit_workspace_metadata));

    let stderr_layer = if cfg.enable_stderr {
        Some(
            tracing_subscriber::fmt::layer()
                .with_span_events(FmtSpan::NONE)
                .event_format(SanitizingStderrFormatter::new(Some(
                    cfg.workspace_root.clone(),
                )))
                .with_writer(io::stderr)
                .with_filter(err_targets)
                .with_filter(filter_fn(admit_workspace_metadata)),
        )
    } else {
        None
    };

    let subscriber = Registry::default()
        .with(otel_layer)
        .with(SpanContextRecorderLayer)
        .with(json_layer)
        .with(stderr_layer);

    let state = Arc::new(Mutex::new(Some(ActiveTelemetry {
        tracer_provider,
        meter_provider,
        manual_reader,
        writer: diagnostics_writer,
    })));

    let guard = TelemetryGuard {
        state: Arc::clone(&state),
        instruments,
        diagnostics_path,
        restore_stage0_hook,
    };

    Ok(BuiltPipeline {
        subscriber,
        guard,
        state,
    })
}

pub fn init_stage1_global(cfg: &TelemetryConfig) -> Result<TelemetryGuard, PathContainmentError> {
    let BuiltPipeline {
        subscriber,
        guard,
        state,
    } = build_stage1_pipeline(cfg, true)?;
    let _ = tracing::subscriber::set_global_default(subscriber);
    install_stage1_panic_hook(
        state,
        guard.instruments().clone(),
        cfg.workspace_root.clone(),
    );
    Ok(guard)
}

pub fn init_stage1_scoped(
    cfg: &TelemetryConfig,
) -> Result<ScopedTelemetryGuard, PathContainmentError> {
    let BuiltPipeline {
        subscriber,
        guard,
        state: _state,
    } = build_stage1_pipeline(cfg, false)?;
    let subscriber_guard = tracing::subscriber::set_default(subscriber);
    Ok(ScopedTelemetryGuard {
        _subscriber_guard: subscriber_guard,
        guard,
    })
}

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
mod tests {
    use std::fs;
    use std::io::{self, Write};
    use std::path::Path;
    use std::sync::{Arc, Mutex};
    use std::time::Duration;

    use clap_verbosity_flag::{InfoLevel, Verbosity};
    use opentelemetry::{Array, KeyValue, StringValue, Value};
    use opentelemetry_sdk::metrics::InstrumentKind;
    use opentelemetry_sdk::metrics::reader::MetricReader;
    use opentelemetry_sdk::trace::SpanExporter;
    use serde_json::Value as JsonValue;
    use turtles_model::WorkspaceRelPath;

    use super::{
        ALLOWED_TELEMETRY_KEYS, DeploymentEnvironment, OtlpJsonFileSpanExporter,
        SharedDiagnosticsWriter, SharedManualReader, TelemetryConfig, build_resource,
        diagnostics_targets, init_stage1_scoped, is_allowed_telemetry_key, os_type_label,
        otel_span_targets, scrub_otel_value, stderr_targets,
    };

    fn parse_jsonl(path: &Path) -> Vec<JsonValue> {
        let raw = fs::read_to_string(path).expect("read diagnostics.jsonl");
        serde_json::Deserializer::from_str(&raw)
            .into_iter::<JsonValue>()
            .map(|entry| entry.expect("valid JSON line in diagnostics.jsonl"))
            .collect()
    }

    #[test]
    fn telemetry_resource_uses_compile_time_identity_only() {
        let resource = build_resource(DeploymentEnvironment::Ci);
        let mut attrs = std::collections::BTreeMap::new();
        for (k, v) in resource.iter() {
            attrs.insert(k.as_str().to_owned(), v.as_str().into_owned());
        }

        assert_eq!(
            attrs.get("service.name").map(String::as_str),
            Some(env!("CARGO_PKG_NAME"))
        );
        assert_eq!(
            attrs.get("service.version").map(String::as_str),
            Some(env!("CARGO_PKG_VERSION"))
        );
        assert_eq!(
            attrs.get("os.type").map(String::as_str),
            Some(os_type_label())
        );
        assert_eq!(
            attrs.get("deployment.environment.name").map(String::as_str),
            Some("ci")
        );
        assert_eq!(attrs.len(), 4);
    }

    #[test]
    fn telemetry_allowlist_drops_forbidden_and_unrecognized_keys() {
        assert!(
            ALLOWED_TELEMETRY_KEYS
                .windows(2)
                .all(|pair| pair[0] < pair[1]),
            "ALLOWED_TELEMETRY_KEYS must stay strictly sorted in ascending ASCII order for binary_search"
        );
        assert!(is_allowed_telemetry_key("baseline.failed_tests"));
        assert!(is_allowed_telemetry_key("baseline.failure_summary"));
        assert!(is_allowed_telemetry_key("scope.active_operators"));
        assert!(is_allowed_telemetry_key("scope.exclude_operators"));
        assert!(is_allowed_telemetry_key("scope.operators"));
        assert!(is_allowed_telemetry_key("scope.test_packages"));
        assert!(is_allowed_telemetry_key("scope.test_workspace"));
        assert!(is_allowed_telemetry_key("subreaper_status"));
        assert!(is_allowed_telemetry_key("command"));
        assert!(is_allowed_telemetry_key("category"));
        assert!(is_allowed_telemetry_key("score_series_break"));
        assert!(is_allowed_telemetry_key("score_series_break_reason"));
        assert!(is_allowed_telemetry_key("scratch_reused"));
        assert!(is_allowed_telemetry_key("warm_fast_path"));
        assert!(is_allowed_telemetry_key("skips_by_category"));
        assert!(is_allowed_telemetry_key("error"));
        assert!(is_allowed_telemetry_key("fault"));
        assert!(is_allowed_telemetry_key("max_prune_iterations"));
        assert!(is_allowed_telemetry_key("prune_iteration"));
        assert!(is_allowed_telemetry_key("prune_rounds"));
        assert!(is_allowed_telemetry_key("pruned_mutant_ids"));
        assert!(is_allowed_telemetry_key("active_workers"));
        assert!(is_allowed_telemetry_key("build_duration_ms"));
        assert!(is_allowed_telemetry_key("cache_hits"));
        assert!(is_allowed_telemetry_key("cache_misses"));
        assert!(is_allowed_telemetry_key("cache_written"));
        assert!(is_allowed_telemetry_key("completed_mutants"));
        assert!(is_allowed_telemetry_key("elapsed_ms"));
        assert!(is_allowed_telemetry_key("phase"));
        assert!(is_allowed_telemetry_key("timeouts"));
        assert!(is_allowed_telemetry_key("total_mutants"));
        assert!(is_allowed_telemetry_key("status"));
        assert!(is_allowed_telemetry_key("unattributable_error"));
        assert!(is_allowed_telemetry_key("declined_reason"));
        assert!(is_allowed_telemetry_key("diff_source"));
        assert!(is_allowed_telemetry_key("file"));
        assert!(is_allowed_telemetry_key("max_mutants"));
        assert!(is_allowed_telemetry_key("operator"));
        assert!(is_allowed_telemetry_key("package"));
        assert!(is_allowed_telemetry_key("pruned_count"));
        assert!(is_allowed_telemetry_key("allow_unsafe"));
        assert!(is_allowed_telemetry_key("caught_count"));
        assert!(is_allowed_telemetry_key("exporter"));
        assert!(is_allowed_telemetry_key("false_caught_count"));
        assert!(is_allowed_telemetry_key("input_rejected_reason"));
        assert!(is_allowed_telemetry_key("parity_workspace"));
        assert!(is_allowed_telemetry_key("scope.files"));
        assert!(is_allowed_telemetry_key("scope.packages"));
        assert!(is_allowed_telemetry_key("unviable_count"));
        assert!(is_allowed_telemetry_key("panic.payload"));
        assert!(is_allowed_telemetry_key("panic.location"));
        assert!(!is_allowed_telemetry_key("panic.backtrace"));
        assert!(!is_allowed_telemetry_key("code.filepath"));
        assert!(!is_allowed_telemetry_key("TURTLES_SECRET_TOKEN"));
        assert!(!is_allowed_telemetry_key("unrecognized_field"));
    }

    #[test]
    fn telemetry_stage1_scoped_emits_otlp_traces_metrics_and_scrubbed_ndjson_logs() {
        let workspace = tempfile::tempdir().unwrap();
        let cfg = TelemetryConfig {
            workspace_root: workspace.path().to_path_buf(),
            output_dir: WorkspaceRelPath::try_from("target/turtles").unwrap(),
            deployment_env: DeploymentEnvironment::Local,
            verbosity: Verbosity::<InfoLevel>::new(0, 0),
            enable_stderr: false,
        };

        let scoped = init_stage1_scoped(&cfg).expect("init stage1 scoped");
        let diag_path = scoped.diagnostics_path().to_path_buf();

        scoped
            .instruments()
            .cli_invocations_total
            .add(1, &[KeyValue::new("command", "run")]);

        {
            let root = tracing::info_span!(
                "cli.run",
                "otel.kind" = "server",
                command = "run",
                reason = "\x1b[31mred\x1b[0m /var/private/secret.pem",
                unrecognized_secret = "SHOULD_BE_DROPPED",
                "code.filepath" = "/var/private/source.rs",
            );
            let _entered = root.enter();
            tracing::info!(
                command = "run",
                reason = "\x1b]8;;https://evil.invalid\x07click\x1b]8;;\x07 /var/private/creds.p12",
                unrecognized_key = "NEVER_EMIT",
                "stage1 \x1b[32mbooted\x1b[0m at /var/private/key.pem"
            );
        }

        scoped.shutdown();

        let records = parse_jsonl(&diag_path);
        assert!(
            records.len() >= 3,
            "expected NDJSON log + OTLP trace + OTLP metrics, got {} records",
            records.len()
        );

        let raw_text = fs::read_to_string(&diag_path).unwrap();
        assert!(!raw_text.contains('\x1b'));
        assert!(!raw_text.contains('\x07'));
        assert!(!raw_text.contains("SHOULD_BE_DROPPED"));
        assert!(!raw_text.contains("NEVER_EMIT"));
        assert!(!raw_text.contains("/var/private/"));
        assert!(!raw_text.contains("code.filepath"));

        let log_rec = records
            .iter()
            .find(|r| {
                r.get("message").and_then(JsonValue::as_str)
                    == Some("stage1 booted at <external-path>")
            })
            .expect("scrubbed NDJSON log record");
        assert_eq!(log_rec["level"], "INFO");
        assert_eq!(log_rec["span_name"], "cli.run");
        assert!(log_rec["trace_id"].as_str().is_some_and(|s| s.len() == 32));
        assert!(log_rec["span_id"].as_str().is_some_and(|s| s.len() == 16));
        assert_eq!(log_rec["service.name"], env!("CARGO_PKG_NAME"));
        assert_eq!(log_rec["service.version"], env!("CARGO_PKG_VERSION"));
        assert_eq!(log_rec["deployment.environment.name"], "local");
        assert_eq!(log_rec["os.type"], os_type_label());
        assert_eq!(log_rec["fields"]["command"], "run");
        assert_eq!(log_rec["fields"]["reason"], "click <external-path>");
        assert!(log_rec["fields"].get("unrecognized_key").is_none());

        // Verify baseline.failure_summary is allowlisted, scrubbed, and 256-byte capped.
        let workspace2 = tempfile::tempdir().unwrap();
        let cfg2 = TelemetryConfig {
            workspace_root: workspace2.path().to_path_buf(),
            output_dir: WorkspaceRelPath::try_from("target/turtles-baseline").unwrap(),
            deployment_env: DeploymentEnvironment::Local,
            verbosity: Verbosity::<InfoLevel>::new(0, 0),
            enable_stderr: false,
        };
        let scoped2 = init_stage1_scoped(&cfg2).expect("init stage1 scoped for baseline summary");
        let diag2 = scoped2.diagnostics_path().to_path_buf();
        let oversized_summary = format!(
            "\x1b[31mpanicked at /etc/passwd ghp_1234567890abcdef {}\x1b[0m",
            "🦀".repeat(70)
        );
        tracing::error!(
            test_key = "demo::lib::demo::red",
            "baseline.failure_summary" = %oversized_summary,
            exit_code = 4_i64,
            "baseline test failed"
        );
        scoped2.shutdown();
        let recs2 = parse_jsonl(&diag2);
        let bl_rec = recs2
            .iter()
            .find(|r| r.get("message").and_then(JsonValue::as_str) == Some("baseline test failed"))
            .expect("baseline failure log record");
        let summary_val = bl_rec["fields"]["baseline.failure_summary"]
            .as_str()
            .expect("allowlisted baseline.failure_summary string");
        assert!(summary_val.len() <= turtles_model::DEFAULT_MAX_DIAGNOSTIC_BYTES);
        assert!(summary_val.contains("<external-path>"));
        assert!(summary_val.contains("<redacted>"));
        assert!(!summary_val.contains("/etc/passwd"));
        assert!(!summary_val.contains("ghp_1234567890abcdef"));
        assert!(!summary_val.contains('\x1b'));

        let has_trace = records.iter().any(|r| r.get("resourceSpans").is_some());
        let has_metrics = records.iter().any(|r| r.get("resourceMetrics").is_some());
        assert!(has_trace, "expected OTLP/JSON resourceSpans line");
        assert!(has_metrics, "expected OTLP/JSON resourceMetrics line");
    }

    #[test]
    fn telemetry_quiet_mode_keeps_tracing_panic_enabled() {
        let workspace = tempfile::tempdir().unwrap();
        let cfg = TelemetryConfig {
            workspace_root: workspace.path().to_path_buf(),
            output_dir: WorkspaceRelPath::try_from("target/turtles").unwrap(),
            deployment_env: DeploymentEnvironment::Local,
            verbosity: Verbosity::<InfoLevel>::new(0, 3), // -qqq => LevelFilter::OFF
            enable_stderr: false,
        };

        let scoped = init_stage1_scoped(&cfg).expect("init stage1 quiet scoped");
        let diag_path = scoped.diagnostics_path().to_path_buf();

        tracing::info!(command = "run", "suppressed info under -qqq");
        tracing::info!(
            target: "turtles_exec::heartbeat",
            phase = "mutant_execution",
            completed_mutants = 2_u64,
            total_mutants = 4_u64,
            active_workers = 1_u64,
            cache_hits = 1_u64,
            timeouts = 0_u64,
            elapsed_ms = 500_u64,
            "turtles.exec.heartbeat"
        );
        tracing::event!(
            target: "tracing_panic",
            tracing::Level::ERROR,
            "panic.payload" = "synthetic panic payload",
            "panic.location" = "/var/private/file.rs:10",
            "panic.backtrace" = "MUST_NOT_APPEAR",
            message = "A panic occurred"
        );

        scoped.shutdown();

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::symlink_metadata(&diag_path)
                .unwrap()
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(mode, 0o600, "diagnostics.jsonl must be owner-only 0600");
        }

        let records = parse_jsonl(&diag_path);
        assert!(
            !records
                .iter()
                .any(|r| r.get("message").and_then(JsonValue::as_str)
                    == Some("suppressed info under -qqq"))
        );

        let hb_rec = records
            .iter()
            .find(|r| {
                r.get("message").and_then(JsonValue::as_str) == Some("turtles.exec.heartbeat")
            })
            .expect("turtles.exec.heartbeat must remain active under -qqq");
        assert_eq!(hb_rec["module"], "turtles_exec::heartbeat");
        assert_eq!(hb_rec["fields"]["completed_mutants"], 2);

        let panic_rec = records
            .iter()
            .find(|r| r.get("module").and_then(JsonValue::as_str) == Some("tracing_panic"))
            .expect("tracing_panic event must remain active under -qqq");
        assert_eq!(panic_rec["level"], "ERROR");
        assert_eq!(
            panic_rec["fields"]["panic.payload"],
            "synthetic panic payload"
        );
        assert_eq!(panic_rec["fields"]["panic.location"], "<external-path>");
        assert!(panic_rec["fields"].get("panic.backtrace").is_none());
    }

    #[test]
    fn telemetry_helpers_visitor_field_types_readers_and_exporters() {
        assert_eq!(DeploymentEnvironment::Local.as_str(), "local");
        assert_eq!(DeploymentEnvironment::Ci.as_str(), "ci");
        assert_eq!(DeploymentEnvironment::Release.as_str(), "release");

        // Exercise diagnostics_targets / otel_span_targets / stderr_targets across verbosity levels
        for (v, q) in [(2, 0), (1, 0), (0, 0), (0, 1), (0, 2), (0, 3)] {
            let verbosity = Verbosity::<InfoLevel>::new(v, q);
            let _ = diagnostics_targets(&verbosity);
            let _ = otel_span_targets(&verbosity);
            let _ = stderr_targets(&verbosity);
        }

        // scrub_otel_value: String, Array(String), and non-string passthrough
        let root = Path::new("/work/repo");
        assert_eq!(
            scrub_otel_value(
                Value::String(StringValue::from("\x1b[31m/work/repo/src/lib.rs\x1b[0m")),
                Some(root)
            ),
            Value::String(StringValue::from("src/lib.rs"))
        );
        assert_eq!(
            scrub_otel_value(
                Value::Array(Array::String(vec![
                    StringValue::from("/work/repo/a.rs"),
                    StringValue::from("/etc/passwd"),
                ])),
                Some(root)
            ),
            Value::Array(Array::String(vec![
                StringValue::from("a.rs"),
                StringValue::from("<external-path>"),
            ]))
        );
        assert_eq!(scrub_otel_value(Value::I64(7), Some(root)), Value::I64(7));

        // SharedManualReader default, force_flush, temporality, shutdown
        let reader = SharedManualReader::default();
        let _ = reader.temporality(InstrumentKind::Counter);
        reader.force_flush().expect("manual reader force_flush");
        reader
            .shutdown_with_timeout(Duration::from_millis(50))
            .expect("manual reader shutdown");

        // OtlpJsonFileSpanExporter Debug + empty batch export + set_resource
        let writer = SharedDiagnosticsWriter::new(io::sink());
        let mut exporter =
            OtlpJsonFileSpanExporter::new(writer, build_resource(DeploymentEnvironment::Local));
        assert!(format!("{exporter:?}").contains("OtlpJsonFileSpanExporter"));
        exporter.set_resource(&build_resource(DeploymentEnvironment::Release));
        assert!(exporter.export_sync(Vec::new()).is_ok());
        drop(exporter.export(Vec::new()));

        // Exercise SanitizingFieldVisitor across f64, i64, u64, bool, error, debug (quoted & unquoted),
        // nested spans (parent_span_id), stderr formatter, and meter()
        let workspace = tempfile::tempdir().unwrap();
        let cfg = TelemetryConfig {
            workspace_root: workspace.path().to_path_buf(),
            output_dir: WorkspaceRelPath::try_from("target/turtles").unwrap(),
            deployment_env: DeploymentEnvironment::Release,
            verbosity: Verbosity::<InfoLevel>::new(2, 0),
            enable_stderr: true,
        };
        let scoped = init_stage1_scoped(&cfg).expect("init stage1 scoped with stderr");
        let diag_path = scoped.diagnostics_path().to_path_buf();
        let _meter = scoped.meter("turtles-cli-unit");

        {
            let parent = tracing::info_span!("parent_span", command = "run");
            let _p = parent.enter();
            let child = tracing::info_span!(
                "child_span",
                "otel.status_code" = "ERROR",
                "otel.status_description" = "fail /etc/secret"
            );
            let _c = child.enter();

            let sample_err = io::Error::other("io failure at /etc/secret");
            let err_ref: &dyn std::error::Error = &sample_err;
            #[derive(Debug)]
            struct UnquotedDebug;

            tracing::info!(
                timeout_multiplier = 2.5_f64,
                min_timeout_ms = 5000_u64,
                exit_code = -1_i64,
                exclude_flaky = true,
                reason = err_ref,
                stage = ?UnquotedDebug,
                command = ?"quoted_val",
                disallowed_f64 = 1.0_f64,
                disallowed_nan = f64::NAN,
                disallowed_i64 = -5_i64,
                disallowed_u64 = 5_u64,
                disallowed_bool = false,
                "field coverage check"
            );
            // Event with empty message to exercise both stderr formatter branches
            tracing::info!(command = "run");
        }

        scoped.shutdown();

        let records = parse_jsonl(&diag_path);
        let field_rec = records
            .iter()
            .find(|r| r.get("message").and_then(JsonValue::as_str) == Some("field coverage check"))
            .expect("field coverage log record");
        assert_eq!(field_rec["fields"]["timeout_multiplier"], 2.5);
        assert_eq!(field_rec["fields"]["min_timeout_ms"], 5000);
        assert_eq!(field_rec["fields"]["exit_code"], -1);
        assert_eq!(field_rec["fields"]["exclude_flaky"], true);
        assert_eq!(
            field_rec["fields"]["reason"],
            "io failure at <external-path>"
        );
        assert_eq!(field_rec["fields"]["stage"], "UnquotedDebug");
        assert_eq!(field_rec["fields"]["command"], "quoted_val");
        assert!(field_rec["parent_span_id"].is_string());
        assert!(field_rec["fields"].get("disallowed_f64").is_none());
        assert!(field_rec["fields"].get("disallowed_nan").is_none());
        assert!(field_rec["fields"].get("disallowed_i64").is_none());
        assert!(field_rec["fields"].get("disallowed_u64").is_none());
        assert!(field_rec["fields"].get("disallowed_bool").is_none());
    }

    #[test]
    fn telemetry_instruments_record_schema_rejection_warm_run_and_build_overhead_metrics() {
        let workspace = tempfile::tempdir().unwrap();
        let cfg = TelemetryConfig {
            workspace_root: workspace.path().to_path_buf(),
            output_dir: WorkspaceRelPath::try_from("target/turtles/instruments").unwrap(),
            deployment_env: DeploymentEnvironment::Local,
            verbosity: Verbosity::<InfoLevel>::new(0, 0),
            enable_stderr: false,
        };
        let scoped = init_stage1_scoped(&cfg).expect("init stage1 scoped");
        let diag_path = scoped.diagnostics_path().to_path_buf();

        scoped
            .instruments()
            .note_config_schema_rejected("score-series.json");
        scoped.instruments().record_warm_run_duration_ms(420.5);
        scoped.instruments().record_build_overhead_ratio(1.35);
        scoped.instruments().record_breakeven_ratio(0.45);
        scoped.instruments().record_breakeven_ratio(f64::NAN);
        scoped.instruments().record_breakeven_ratio(f64::INFINITY);
        scoped.instruments().record_breakeven_ratio(-0.25);

        scoped.shutdown();

        let records = parse_jsonl(&diag_path);
        let metrics_rec = records
            .iter()
            .find(|r| r.get("resourceMetrics").is_some())
            .expect("OTLP resourceMetrics record");
        let metrics_text = metrics_rec.to_string();
        assert!(metrics_text.contains("config.schema.rejected_total"));
        assert!(metrics_text.contains("score-series.json"));
        assert!(metrics_text.contains("turtles.run.warm.duration_ms"));
        assert!(metrics_text.contains("turtles.build.overhead_ratio"));
        assert!(metrics_text.contains("turtles.run.breakeven_ratio"));
        assert!(metrics_text.contains(os_type_label()));
    }

    #[test]
    fn telemetry_flush_and_shutdown_deterministically_flushes_all_streams_before_return() {
        let workspace = tempfile::tempdir().unwrap();
        let cfg = TelemetryConfig {
            workspace_root: workspace.path().to_path_buf(),
            output_dir: WorkspaceRelPath::try_from("target/turtles/sync-flush").unwrap(),
            deployment_env: DeploymentEnvironment::Ci,
            verbosity: Verbosity::<InfoLevel>::new(0, 0),
            enable_stderr: false,
        };

        let scoped = init_stage1_scoped(&cfg).expect("init stage1 scoped");
        let diag_path = scoped.diagnostics_path().to_path_buf();

        scoped
            .instruments()
            .cli_invocations_total
            .add(1, &[KeyValue::new("command", "run")]);
        {
            let span = tracing::info_span!(
                target: "turtles_cli",
                "cli.run",
                "otel.kind" = "server",
                command = "run"
            );
            let _entered = span.enter();
            tracing::info!(
                target: "turtles_cli",
                command = "run",
                "deterministic flush check"
            );
        }

        // Shutdown while `_subscriber_guard` is still alive (mirroring `init_stage1_global`
        // before process exit, where the global subscriber never drops `SharedDiagnosticsWriter`).
        scoped.guard.shutdown();

        let records = parse_jsonl(&diag_path);
        assert!(
            records.len() >= 3,
            "expected log + trace + metric records immediately after shutdown, got {}",
            records.len()
        );
        assert!(
            records.iter().any(|r| {
                r.get("message").and_then(JsonValue::as_str) == Some("deterministic flush check")
            }),
            "expected NDJSON log record flushed before shutdown returned"
        );
        assert!(
            records.iter().any(|r| {
                r.get("resourceSpans").is_some() && r.to_string().contains("\"cli.run\"")
            }),
            "expected OTLP resourceSpans record flushed before shutdown returned"
        );
        assert!(
            records.iter().any(|r| {
                r.get("resourceMetrics").is_some()
                    && r.to_string().contains("cli.invocations_total")
            }),
            "expected OTLP resourceMetrics record flushed before shutdown returned"
        );

        drop(scoped);
    }

    #[test]
    fn shared_diagnostics_writer_buffers_flushes_concurrently_and_recovers_from_poison() {
        #[derive(Clone, Default)]
        struct CaptureWriter {
            buf: Arc<Mutex<Vec<u8>>>,
            flushes: Arc<Mutex<usize>>,
        }

        impl Write for CaptureWriter {
            fn write(&mut self, data: &[u8]) -> io::Result<usize> {
                self.buf.lock().unwrap().extend_from_slice(data);
                Ok(data.len())
            }

            fn flush(&mut self) -> io::Result<()> {
                *self.flushes.lock().unwrap() += 1;
                Ok(())
            }
        }

        let sink = CaptureWriter::default();
        let mut shared = SharedDiagnosticsWriter::new(sink.clone());

        // Single-chunk write stays buffered until explicit flush.
        assert_eq!(shared.write(b"{\"k\":1}\n").unwrap(), 8);
        assert!(sink.buf.lock().unwrap().is_empty());
        shared.flush().unwrap();
        assert_eq!(sink.buf.lock().unwrap().as_slice(), b"{\"k\":1}\n");
        assert_eq!(*sink.flushes.lock().unwrap(), 1);

        // Multi-threaded atomic line writes.
        let mut handles = Vec::new();
        for tid in 0..4usize {
            let mut w = shared.clone();
            handles.push(std::thread::spawn(move || {
                for seq in 0..16usize {
                    let line = format!("{{\"tid\":{tid},\"seq\":{seq}}}\n");
                    w.write_all(line.as_bytes()).unwrap();
                }
            }));
        }
        for handle in handles {
            handle.join().unwrap();
        }
        shared.flush().unwrap();

        let text = String::from_utf8(sink.buf.lock().unwrap().clone()).unwrap();
        let parsed: Vec<JsonValue> = text
            .lines()
            .map(|line| serde_json::from_str(line).expect("atomic JSON line"))
            .collect();
        assert_eq!(parsed.len(), 1 + 4 * 16);

        // Poison the inner mutex and verify recovery still writes and flushes cleanly.
        let inner_ref = Arc::clone(&shared.inner);
        let _ = std::thread::spawn(move || {
            let _guard = inner_ref.lock().unwrap();
            panic!("intentional poison");
        })
        .join();
        shared.write_all(b"{\"recovered\":true}\n").unwrap();
        shared.flush().unwrap();
        let recovered = String::from_utf8(sink.buf.lock().unwrap().clone()).unwrap();
        assert!(recovered.ends_with("{\"recovered\":true}\n"));
    }

    #[test]
    fn decomposed_submodule_targets_preserve_filtering_and_shutdown_order() {
        use super::is_admitted_workspace_target;

        let info_v = Verbosity::<InfoLevel>::new(0, 0);
        let debug_v = Verbosity::<InfoLevel>::new(1, 0);
        let quiet_v = Verbosity::<InfoLevel>::new(0, 1);

        let diag_info = diagnostics_targets(&info_v);
        let otel_info = otel_span_targets(&info_v);
        let otel_debug = otel_span_targets(&debug_v);
        let stderr_info = stderr_targets(&info_v);
        let stderr_quiet = stderr_targets(&quiet_v);

        let cache_submodules = [
            "turtles_exec::cache",
            "turtles_exec::cache::keys",
            "turtles_exec::cache::store",
            "turtles_exec::cache::session",
            "turtles_exec::cache::metrics",
        ];
        for target in cache_submodules {
            assert!(is_admitted_workspace_target(target));
            assert!(diag_info.would_enable(target, &tracing::Level::INFO));
            assert!(!otel_info.would_enable(target, &tracing::Level::INFO));
            assert!(otel_debug.would_enable(target, &tracing::Level::DEBUG));
            // Default stderr step-down for turtles_exec is WARN (INFO silenced, WARN allowed).
            assert!(!stderr_info.would_enable(target, &tracing::Level::INFO));
            assert!(stderr_info.would_enable(target, &tracing::Level::WARN));
            assert!(!stderr_quiet.would_enable(target, &tracing::Level::WARN));
            assert!(stderr_quiet.would_enable(target, &tracing::Level::ERROR));
        }

        // turtles_exec::sibling_assets and turtles_exec::enclosing are silenced on CLI stderr
        // while captured in diagnostics.jsonl.
        for silenced in ["turtles_exec::sibling_assets", "turtles_exec::enclosing"] {
            assert!(is_admitted_workspace_target(silenced));
            assert!(diag_info.would_enable(silenced, &tracing::Level::WARN));
            assert!(!stderr_info.would_enable(silenced, &tracing::Level::WARN));
            assert!(!stderr_info.would_enable(silenced, &tracing::Level::ERROR));
        }

        let merge_submodules = [
            "turtles_report::merge",
            "turtles_report::merge::validate",
            "turtles_report::merge::persist",
        ];
        for target in merge_submodules {
            assert!(is_admitted_workspace_target(target));
            assert!(diag_info.would_enable(target, &tracing::Level::INFO));
            assert!(otel_info.would_enable(target, &tracing::Level::INFO));
            // turtles_report::merge* is silenced on stderr at all verbosity levels.
            assert!(!stderr_info.would_enable(target, &tracing::Level::ERROR));
            assert!(!stderr_quiet.would_enable(target, &tracing::Level::ERROR));
        }

        let cli_submodules = [
            "turtles_cli",
            "turtles_cli::commands",
            "turtles_cli::commands::run",
            "turtles_cli::commands::equivalent",
            "turtles_cli::commands::merge",
            "turtles_cli::commands::args",
        ];
        for target in cli_submodules {
            assert!(is_admitted_workspace_target(target));
            assert!(diag_info.would_enable(target, &tracing::Level::INFO));
            assert!(otel_info.would_enable(target, &tracing::Level::INFO));
            assert!(stderr_info.would_enable(target, &tracing::Level::INFO));
            assert!(!stderr_quiet.would_enable(target, &tracing::Level::INFO));
            assert!(stderr_quiet.would_enable(target, &tracing::Level::WARN));
        }

        // Verify end-to-end diagnostics emission and deterministic shutdown order across
        // decomposed submodule targets (traces flushed before final SharedManualReader metrics).
        let ws = tempfile::tempdir().unwrap();
        let cfg = TelemetryConfig {
            workspace_root: ws.path().to_path_buf(),
            output_dir: WorkspaceRelPath::try_from("out/decomp").unwrap(),
            deployment_env: DeploymentEnvironment::Local,
            verbosity: info_v,
            enable_stderr: false,
        };
        let scoped = init_stage1_scoped(&cfg).unwrap();
        let diag_path = scoped.diagnostics_path().to_path_buf();
        scoped
            .instruments()
            .cli_invocations_total
            .add(1, &[KeyValue::new("command", "run")]);
        {
            let run_span = tracing::info_span!(
                target: "turtles_cli::commands::run",
                "cli.run",
                "otel.kind" = "server",
                command = "run"
            );
            let _entered = run_span.enter();
            tracing::info!(
                target: "turtles_exec::cache::store",
                path = "v1/demo.ndjson",
                "decomposed cache store log"
            );
            tracing::info!(
                target: "turtles_report::merge::persist",
                shard_total = 2_u64,
                "decomposed merge persist log"
            );
        }
        scoped.shutdown();

        let records = parse_jsonl(&diag_path);
        let span_pos = records
            .iter()
            .position(|r| r.get("resourceSpans").is_some())
            .expect("expected flushed OTLP resourceSpans record");
        let metric_pos = records
            .iter()
            .position(|r| r.get("resourceMetrics").is_some())
            .expect("expected final SharedManualReader resourceMetrics record");
        assert!(
            span_pos < metric_pos,
            "OTLP spans must flush before final SharedManualReader metric snapshot"
        );
        assert!(records.iter().any(|r| {
            r.get("module").and_then(JsonValue::as_str) == Some("turtles_exec::cache::store")
        }));
        assert!(records.iter().any(|r| {
            r.get("module").and_then(JsonValue::as_str) == Some("turtles_report::merge::persist")
        }));
    }

    #[test]
    fn v5_telemetry_allowlist_is_strictly_ascii_sorted_unique_and_contains_all_24_v5_keys() {
        for pair in ALLOWED_TELEMETRY_KEYS.windows(2) {
            assert!(
                pair[0] < pair[1],
                "ALLOWED_TELEMETRY_KEYS must be strictly ascending ASCII without duplicates: {:?} >= {:?}",
                pair[0],
                pair[1]
            );
        }

        let v5_keys = [
            "const_fn_fallback_count",
            "const_fn_restored_count",
            "const_fn_stripped_count",
            "const_fn_trap_caught_count",
            "fallback_stage",
            "flake_suspect_kill_ratio",
            "flake_suspect_test_key",
            "gate.actual_score",
            "gate.min_score",
            "gate.status",
            "mirrored_sibling_assets_count",
            "not_infected",
            "scope.extra_sibling_assets",
            "scope.manifest_path",
            "scope.min_score",
            "scope.test_targets",
            "scope.weak_mutation_enabled",
            "tail_parallel_slots",
            "weak_mutation.enabled",
            "weak_mutation.infected_count",
            "weak_mutation.ipc_fallback_count",
            "weak_mutation.probed_count",
            "weak_mutation.short_circuited_count",
            "worker_tmp_confined",
        ];
        assert_eq!(v5_keys.len(), 24);
        for key in v5_keys {
            assert!(
                is_allowed_telemetry_key(key),
                "expected 0.5.0 telemetry key {key:?} in ALLOWED_TELEMETRY_KEYS"
            );
        }
        assert!(!is_allowed_telemetry_key("unregistered_v5_key"));
    }

    #[test]
    fn v5_16_worker_tmp_and_flake_diag_targets_respect_stderr_quiet_and_json_contract() {
        use super::is_admitted_workspace_target;

        let default_v = Verbosity::<InfoLevel>::new(0, 0);
        let quiet_v = Verbosity::<InfoLevel>::new(0, 1);

        let diag_default = diagnostics_targets(&default_v);
        let diag_quiet = diagnostics_targets(&quiet_v);
        let stderr_default = stderr_targets(&default_v);
        let stderr_quiet = stderr_targets(&quiet_v);

        for target in ["turtles_exec::worker_tmp", "turtles_exec::flake_diag"] {
            assert!(is_admitted_workspace_target(target));
            // Default stderr emits WARN while silencing INFO.
            assert!(stderr_default.would_enable(target, &tracing::Level::WARN));
            assert!(!stderr_default.would_enable(target, &tracing::Level::INFO));
            // Quiet (-q) suppresses WARN on stderr while keeping WARN in diagnostics.jsonl.
            assert!(!stderr_quiet.would_enable(target, &tracing::Level::WARN));
            assert!(diag_default.would_enable(target, &tracing::Level::WARN));
            assert!(diag_quiet.would_enable(target, &tracing::Level::WARN));
        }

        // Verify end-to-end JSON log emission preserves allowlisted keys, strips unknown keys,
        // emits trace_id under default verbosity, and preserves WARN records under -q.
        let ws = tempfile::tempdir().unwrap();
        for (out_dir, verbosity, expect_trace_id) in [
            ("out/v5_16_default", default_v, true),
            ("out/v5_16_quiet", quiet_v, false),
        ] {
            let cfg = TelemetryConfig {
                workspace_root: ws.path().to_path_buf(),
                output_dir: WorkspaceRelPath::try_from(out_dir).unwrap(),
                deployment_env: DeploymentEnvironment::Local,
                verbosity,
                enable_stderr: false,
            };
            let scoped = init_stage1_scoped(&cfg).unwrap();
            let diag_path = scoped.diagnostics_path().to_path_buf();
            {
                let span = tracing::info_span!(
                    target: "turtles_cli::commands::run",
                    "cli.run",
                    "otel.kind" = "server",
                    command = "run"
                );
                let _entered = span.enter();
                tracing::warn!(
                    target: "turtles_exec::worker_tmp",
                    worker_tmp_confined = false,
                    "os.type" = os_type_label(),
                    reason = "symlink_or_reparse",
                    path = "worker-tmp/worker-1",
                    forbidden_raw_path = "/tmp/should-be-dropped",
                    "worker temporary directory failed confinement check"
                );
                tracing::warn!(
                    target: "turtles_exec::flake_diag",
                    run_id = "run-1",
                    "os.type" = os_type_label(),
                    stage = "flake_diagnostic",
                    reason = "cross_file_single_test_collision",
                    jobs = 2_u64,
                    total_mutants = 6_u64,
                    count = 4_u64,
                    worker_tmp_confined = true,
                    flake_suspect_test_key = "demo::lib::demo::tests::collider",
                    flake_suspect_kill_ratio = 0.75_f64,
                    forbidden_secret = "drop-me",
                    "possible concurrency flake detected"
                );
            }
            scoped.shutdown();

            let records = parse_jsonl(&diag_path);
            let wt_rec = records
                .iter()
                .find(|r| {
                    r.get("module").and_then(JsonValue::as_str) == Some("turtles_exec::worker_tmp")
                })
                .expect("worker_tmp WARN record in diagnostics.jsonl");
            assert_eq!(wt_rec["level"], "WARN");
            if expect_trace_id {
                assert!(wt_rec["trace_id"].as_str().is_some_and(|s| !s.is_empty()));
            }
            assert_eq!(wt_rec["fields"]["worker_tmp_confined"], false);
            assert_eq!(wt_rec["fields"]["path"], "worker-tmp/worker-1");
            assert!(wt_rec["fields"].get("forbidden_raw_path").is_none());

            let fd_rec = records
                .iter()
                .find(|r| {
                    r.get("module").and_then(JsonValue::as_str) == Some("turtles_exec::flake_diag")
                })
                .expect("flake_diag WARN record in diagnostics.jsonl");
            assert_eq!(fd_rec["level"], "WARN");
            if expect_trace_id {
                assert!(fd_rec["trace_id"].as_str().is_some_and(|s| !s.is_empty()));
            }
            assert_eq!(fd_rec["fields"]["worker_tmp_confined"], true);
            assert_eq!(
                fd_rec["fields"]["flake_suspect_test_key"],
                "demo::lib::demo::tests::collider"
            );
            assert_eq!(fd_rec["fields"]["flake_suspect_kill_ratio"], 0.75);
            assert!(fd_rec["fields"].get("forbidden_secret").is_none());
        }
    }
}
