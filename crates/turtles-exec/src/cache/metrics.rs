use opentelemetry::KeyValue;
use opentelemetry::metrics::{Counter, Histogram, Meter};

use crate::os_type_label;

const CACHE_DURATION_MS_BUCKETS: &[f64] = &[
    0.1, 0.5, 1.0, 2.5, 5.0, 10.0, 20.0, 30.0, 50.0, 100.0, 250.0, 500.0, 1000.0,
];

/// Caller-injected OpenTelemetry metrics handle for verdict cache operations.
#[derive(Debug, Clone)]
pub struct CacheMetrics {
    verdicts_total: Counter<u64>,
    corrupt_line_discarded_total: Counter<u64>,
    compact_total: Counter<u64>,
    atomic_persist_error_total: Counter<u64>,
    confinement_rejected_total: Counter<u64>,
    json_depth_limit_rejected_total: Counter<u64>,
    lock_wait_ms: Histogram<f64>,
    compact_duration_ms: Histogram<f64>,
}

impl CacheMetrics {
    pub fn new(meter: &Meter) -> Self {
        let verdicts_total = meter
            .u64_counter("turtles.cache.verdicts_total")
            .with_description("Total verdict cache lookups by result")
            .build();
        let corrupt_line_discarded_total = meter
            .u64_counter("cache.corrupt_line_discarded_total")
            .with_description("Total corrupt or truncated cache shard lines discarded fail-closed")
            .build();
        let compact_total = meter
            .u64_counter("cache.compact_total")
            .with_description("Total cache shard atomic compactions completed")
            .build();
        let atomic_persist_error_total = meter
            .u64_counter("storage.atomic_persist.error_total")
            .with_description("Total atomic persist failures by storage artifact and chaos type")
            .build();
        let confinement_rejected_total = meter
            .u64_counter("storage.confinement.rejected_total")
            .with_description("Total storage confinement rejections by artifact")
            .build();
        let json_depth_limit_rejected_total = meter
            .u64_counter("json.depth_limit.rejected_total")
            .with_description("Total JSON payloads rejected for exceeding nesting depth limit")
            .build();
        let lock_wait_ms = meter
            .f64_histogram("cache.lock.wait_ms")
            .with_description("Wait duration to acquire persistent verdict cache shard file lock")
            .with_unit("ms")
            .with_boundaries(CACHE_DURATION_MS_BUCKETS.to_vec())
            .build();
        let compact_duration_ms = meter
            .f64_histogram("turtles.cache.compact.duration_ms")
            .with_description("Duration of atomic verdict cache shard compaction")
            .with_unit("ms")
            .with_boundaries(CACHE_DURATION_MS_BUCKETS.to_vec())
            .build();
        Self {
            verdicts_total,
            corrupt_line_discarded_total,
            compact_total,
            atomic_persist_error_total,
            confinement_rejected_total,
            json_depth_limit_rejected_total,
            lock_wait_ms,
            compact_duration_ms,
        }
    }

    pub fn record_lookup(&self, hit: bool) {
        let result = if hit { "hit" } else { "miss" };
        self.verdicts_total
            .add(1, &[KeyValue::new("result", result)]);
    }

    pub fn record_corrupt_line(&self, chaos_type: &'static str) {
        self.corrupt_line_discarded_total.add(
            1,
            &[
                KeyValue::new("os.type", os_type_label()),
                KeyValue::new("chaos.type", chaos_type),
            ],
        );
    }

    pub fn record_compaction(&self, chaos_type: &'static str, duration_ms: f64) {
        self.compact_total.add(
            1,
            &[
                KeyValue::new("os.type", os_type_label()),
                KeyValue::new("chaos.type", chaos_type),
            ],
        );
        self.compact_duration_ms
            .record(duration_ms, &[KeyValue::new("os.type", os_type_label())]);
    }

    pub fn record_atomic_persist_error(&self, artifact: &'static str, chaos_type: &'static str) {
        self.atomic_persist_error_total.add(
            1,
            &[
                KeyValue::new("os.type", os_type_label()),
                KeyValue::new("artifact", artifact),
                KeyValue::new("chaos.type", chaos_type),
            ],
        );
    }

    pub fn record_confinement_rejected(&self, artifact: &'static str) {
        self.confinement_rejected_total
            .add(1, &[KeyValue::new("artifact", artifact)]);
    }

    pub fn record_json_depth_limit_rejected(&self, artifact: &'static str) {
        self.json_depth_limit_rejected_total
            .add(1, &[KeyValue::new("artifact", artifact)]);
    }

    pub fn record_lock_wait_ms(&self, wait_ms: f64) {
        self.lock_wait_ms
            .record(wait_ms, &[KeyValue::new("os.type", os_type_label())]);
    }
}
