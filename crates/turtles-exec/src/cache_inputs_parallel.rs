//! Bounded zero-dependency parallel batch executor for workspace source reads,
//! BLAKE3 hashing, and static `.rs` reference scanning.

use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::thread;

use tracing::{Span, dispatcher};

use crate::ExecError;

/// Upper bound on concurrent source-hashing worker threads.
pub(crate) const MAX_HASH_WORKERS: usize = 8;

/// Clamps a requested worker count into the bounded `1..=MAX_HASH_WORKERS` range.
pub(crate) fn bounded_hash_workers(jobs: usize) -> usize {
    jobs.clamp(1, MAX_HASH_WORKERS)
}

/// Executes `f` over `items` across at most `bounded_hash_workers(jobs)` scoped
/// worker threads, propagating the active `tracing` dispatcher and current span
/// into every worker.
///
/// Uses an inline serial fast path when `worker_count <= 1` or `items.len() < 2`.
/// On error, sets a fail-closed abort flag so idle workers stop picking up new
/// items, joins all workers before returning, and returns the lowest-index error
/// deterministically regardless of thread scheduling order.
pub(crate) fn run_parallel_batch<T, R, F>(
    items: &[T],
    jobs: usize,
    f: F,
) -> Result<Vec<R>, ExecError>
where
    T: Sync,
    R: Send,
    F: Fn(&T) -> Result<R, ExecError> + Sync,
{
    run_parallel_batch_with_span(items, jobs, Span::current(), f)
}

/// Variant of [`run_parallel_batch`] accepting an explicit parent [`Span`] to
/// enter on every worker thread.
pub(crate) fn run_parallel_batch_with_span<T, R, F>(
    items: &[T],
    jobs: usize,
    parent_span: Span,
    f: F,
) -> Result<Vec<R>, ExecError>
where
    T: Sync,
    R: Send,
    F: Fn(&T) -> Result<R, ExecError> + Sync,
{
    if items.is_empty() {
        return Ok(Vec::new());
    }

    let worker_count = bounded_hash_workers(jobs).min(items.len());
    if worker_count <= 1 || items.len() < 2 {
        let mut results = Vec::with_capacity(items.len());
        for item in items {
            results.push(f(item)?);
        }
        return Ok(results);
    }

    let active_dispatch = dispatcher::get_default(Clone::clone);
    let next_index = AtomicUsize::new(0);
    let aborted = AtomicBool::new(false);
    let slots: Vec<Mutex<Option<Result<R, ExecError>>>> =
        (0..items.len()).map(|_| Mutex::new(None)).collect();
    let f_ref = &f;
    let next_ref = &next_index;
    let aborted_ref = &aborted;
    let slots_ref = &slots;

    thread::scope(|scope| {
        for _ in 0..worker_count {
            let worker_dispatch = active_dispatch.clone();
            let worker_span = parent_span.clone();
            scope.spawn(move || {
                dispatcher::with_default(&worker_dispatch, || {
                    let _span_guard = worker_span.enter();
                    loop {
                        if aborted_ref.load(Ordering::Acquire) {
                            break;
                        }
                        let idx = next_ref.fetch_add(1, Ordering::Relaxed);
                        if idx >= items.len() {
                            break;
                        }
                        let outcome = f_ref(&items[idx]);
                        if outcome.is_err() {
                            aborted_ref.store(true, Ordering::Release);
                        }
                        match slots_ref[idx].lock() {
                            Ok(mut guard) => *guard = Some(outcome),
                            Err(poisoned) => *poisoned.into_inner() = Some(outcome),
                        }
                    }
                });
            });
        }
    });

    let mut first_error: Option<ExecError> = None;
    let mut results = Vec::with_capacity(slots.len());
    for slot in slots {
        let cell = match slot.into_inner() {
            Ok(cell) => cell,
            Err(poisoned) => poisoned.into_inner(),
        };
        match cell {
            Some(Ok(value)) => {
                if first_error.is_none() {
                    results.push(value);
                }
            }
            Some(Err(err)) if first_error.is_none() => {
                first_error = Some(err);
            }
            Some(Err(_)) | None => {}
        }
    }

    if let Some(err) = first_error {
        return Err(err);
    }
    Ok(results)
}

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
mod tests {
    use std::cell::RefCell;
    use std::collections::BTreeMap;
    use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
    use std::sync::{Arc, Mutex};
    use std::time::Duration;

    use tracing::span::{Attributes, Id, Record};
    use tracing::{Event, Metadata, Subscriber, dispatcher};

    use super::{
        MAX_HASH_WORKERS, bounded_hash_workers, run_parallel_batch, run_parallel_batch_with_span,
    };
    use crate::ExecError;

    thread_local! {
        static TEST_SPAN_STACK: RefCell<Vec<u64>> = const { RefCell::new(Vec::new()) };
    }

    struct RecordingSubscriber {
        next_id: AtomicU64,
        span_names: Arc<Mutex<Vec<String>>>,
        names_by_id: Mutex<BTreeMap<u64, String>>,
        event_messages: Arc<Mutex<Vec<String>>>,
        event_spans: Arc<Mutex<Vec<Option<String>>>>,
        entered_count: Arc<AtomicUsize>,
    }

    impl RecordingSubscriber {
        fn new() -> Self {
            Self {
                next_id: AtomicU64::new(1),
                span_names: Arc::new(Mutex::new(Vec::new())),
                names_by_id: Mutex::new(BTreeMap::new()),
                event_messages: Arc::new(Mutex::new(Vec::new())),
                event_spans: Arc::new(Mutex::new(Vec::new())),
                entered_count: Arc::new(AtomicUsize::new(0)),
            }
        }
    }

    impl Subscriber for RecordingSubscriber {
        fn enabled(&self, _metadata: &Metadata<'_>) -> bool {
            true
        }

        fn new_span(&self, span: &Attributes<'_>) -> Id {
            let name = span.metadata().name().to_owned();
            self.span_names.lock().unwrap().push(name.clone());
            let raw = self.next_id.fetch_add(1, Ordering::Relaxed);
            self.names_by_id.lock().unwrap().insert(raw, name);
            Id::from_u64(raw)
        }

        fn record(&self, _span: &Id, _values: &Record<'_>) {}

        fn record_follows_from(&self, _span: &Id, _follows: &Id) {}

        fn event(&self, event: &Event<'_>) {
            struct MsgVisitor(String);
            impl tracing::field::Visit for MsgVisitor {
                fn record_debug(
                    &mut self,
                    field: &tracing::field::Field,
                    value: &dyn std::fmt::Debug,
                ) {
                    if field.name() == "message" {
                        self.0 = format!("{value:?}");
                    }
                }
            }
            let mut visitor = MsgVisitor(String::new());
            event.record(&mut visitor);
            let active_span = TEST_SPAN_STACK
                .with(|stack| stack.borrow().last().copied())
                .and_then(|id| self.names_by_id.lock().unwrap().get(&id).cloned());
            self.event_messages.lock().unwrap().push(visitor.0);
            self.event_spans.lock().unwrap().push(active_span);
        }

        fn enter(&self, span: &Id) {
            TEST_SPAN_STACK.with(|stack| stack.borrow_mut().push(span.into_u64()));
            self.entered_count.fetch_add(1, Ordering::Relaxed);
        }

        fn exit(&self, _span: &Id) {
            TEST_SPAN_STACK.with(|stack| {
                let _ = stack.borrow_mut().pop();
            });
        }
    }

    #[test]
    fn v5_parallel_snapshot_bounded_worker_clamping() {
        assert_eq!(bounded_hash_workers(0), 1);
        assert_eq!(bounded_hash_workers(1), 1);
        assert_eq!(bounded_hash_workers(4), 4);
        assert_eq!(bounded_hash_workers(MAX_HASH_WORKERS), MAX_HASH_WORKERS);
        assert_eq!(bounded_hash_workers(64), MAX_HASH_WORKERS);
    }

    #[test]
    fn v5_parallel_snapshot_batch_ordering_empty_and_single_item() {
        let empty: Vec<usize> = Vec::new();
        assert_eq!(run_parallel_batch(&empty, 4, |x| Ok(*x)).unwrap(), empty);
        assert_eq!(
            run_parallel_batch(&[42], 8, |x| Ok(x * 2)).unwrap(),
            vec![84]
        );

        let items: Vec<usize> = (0..64).collect();
        let serial = run_parallel_batch(&items, 1, |x| Ok(x * 3 + 1)).unwrap();
        for jobs in [2, 4, 8] {
            let parallel = run_parallel_batch(&items, jobs, |x| Ok(x * 3 + 1)).unwrap();
            assert_eq!(parallel, serial, "output order mismatch for jobs={jobs}");
        }
    }

    #[test]
    fn v5_parallel_snapshot_deterministic_first_error_and_abort() {
        let items: Vec<usize> = (0..16).collect();
        let err = run_parallel_batch(&items, 4, |&idx| {
            if idx == 5 {
                // Error at higher index finishes first.
                return Err(ExecError::ScratchMirror {
                    detail: "err-5".to_owned(),
                });
            }
            if idx == 2 {
                std::thread::sleep(Duration::from_millis(15));
                return Err(ExecError::ScratchMirror {
                    detail: "err-2".to_owned(),
                });
            }
            Ok(idx)
        })
        .unwrap_err();
        assert!(
            err.to_string().contains("err-2"),
            "expected lowest-index error err-2, got {err}"
        );

        let serial_err = run_parallel_batch(&items, 1, |&idx| {
            if idx == 3 {
                Err(ExecError::ScratchMirror {
                    detail: "serial-3".to_owned(),
                })
            } else {
                Ok(idx)
            }
        })
        .unwrap_err();
        assert!(serial_err.to_string().contains("serial-3"));
    }

    #[test]
    fn v5_parallel_snapshot_propagates_tracing_dispatcher_and_span() {
        let sub = RecordingSubscriber::new();
        let span_names = Arc::clone(&sub.span_names);
        let events = Arc::clone(&sub.event_messages);
        let event_spans = Arc::clone(&sub.event_spans);
        let entered = Arc::clone(&sub.entered_count);
        let dispatch = tracing::Dispatch::new(sub);

        dispatcher::with_default(&dispatch, || {
            let outer = tracing::info_span!("worker_parent_span");
            let _outer_guard = outer.enter();
            let items: Vec<usize> = (0..8).collect();
            let out = run_parallel_batch_with_span(&items, 4, outer.clone(), |&idx| {
                tracing::info!("item-{idx}");
                Ok(idx)
            })
            .unwrap();
            assert_eq!(out, items);
        });

        assert!(
            span_names
                .lock()
                .unwrap()
                .iter()
                .any(|s| s == "worker_parent_span")
        );
        let recorded = events.lock().unwrap();
        assert_eq!(recorded.len(), 8);
        let recorded_spans = event_spans.lock().unwrap();
        assert_eq!(recorded_spans.len(), 8);
        assert!(
            recorded_spans
                .iter()
                .all(|s| s.as_deref() == Some("worker_parent_span")),
            "every worker event must fire inside worker_parent_span: {recorded_spans:?}"
        );
        // 1 outer enter + at least 2 worker enters.
        assert!(entered.load(Ordering::Relaxed) >= 3);
    }
}
