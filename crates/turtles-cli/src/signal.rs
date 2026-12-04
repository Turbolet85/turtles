//! Pure-Rust cross-OS interrupt and termination signal bridge (`SIGINT`/`SIGTERM`
//! on Unix; Ctrl-C/Ctrl-Break/Close/Shutdown on Windows) forwarding OS signals into
//! [`turtles_exec::CancellationToken`] via an idempotent process-global handler and
//! an RAII slot guard.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Mutex, OnceLock};

use turtles_exec::CancellationToken;

struct SignalSlot {
    signaled: AtomicBool,
    active: Mutex<Option<CancellationToken>>,
}

impl SignalSlot {
    const fn new() -> Self {
        Self {
            signaled: AtomicBool::new(false),
            active: Mutex::new(None),
        }
    }

    fn bind(&self, cancel: CancellationToken) {
        let mut guard = match self.active.lock() {
            Ok(guard) => guard,
            Err(poisoned) => poisoned.into_inner(),
        };
        *guard = Some(cancel.clone());
        let already_signaled = self.signaled.load(Ordering::Acquire);
        drop(guard);
        if already_signaled {
            cancel.cancel();
        }
    }

    fn dispatch(&self) {
        self.signaled.store(true, Ordering::Release);
        let token = {
            let guard = match self.active.lock() {
                Ok(guard) => guard,
                Err(poisoned) => poisoned.into_inner(),
            };
            guard.clone()
        };
        if let Some(token) = token {
            token.cancel();
        }
    }

    fn clear(&self) {
        let mut guard = match self.active.lock() {
            Ok(guard) => guard,
            Err(poisoned) => poisoned.into_inner(),
        };
        *guard = None;
    }
}

static GLOBAL_SIGNAL_SLOT: SignalSlot = SignalSlot::new();
static HANDLER_INIT: OnceLock<Result<(), String>> = OnceLock::new();

fn ensure_global_handler_installed() -> Result<(), String> {
    HANDLER_INIT
        .get_or_init(|| {
            ctrlc::set_handler(|| {
                GLOBAL_SIGNAL_SLOT.dispatch();
            })
            .map_err(|err| err.to_string())
        })
        .clone()
}

/// RAII guard binding a [`CancellationToken`] to the process-global OS signal handler.
///
/// While alive, any delivered `SIGINT`/`SIGTERM`/Ctrl-C/Ctrl-Break/Close/Shutdown
/// signal immediately cancels the bound token. Dropping the guard unbinds the slot.
pub struct SignalCancellationGuard {
    slot: &'static SignalSlot,
}

impl SignalCancellationGuard {
    /// Installs the idempotent OS termination handler (once per process) and binds
    /// `cancel` to the active signal slot. If a termination signal was already observed
    /// before installation, `cancel` is cancelled immediately.
    pub fn install(cancel: CancellationToken) -> Result<Self, String> {
        ensure_global_handler_installed()?;
        GLOBAL_SIGNAL_SLOT.bind(cancel);
        Ok(Self {
            slot: &GLOBAL_SIGNAL_SLOT,
        })
    }
}

impl Drop for SignalCancellationGuard {
    fn drop(&mut self) {
        self.slot.clear();
    }
}

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
mod tests {
    use turtles_exec::CancellationToken;

    use super::{SignalCancellationGuard, SignalSlot};

    #[test]
    fn slot_bind_dispatch_and_clear_forwards_and_unbinds_cleanly() {
        let slot = SignalSlot::new();

        // Dispatching with no active token records signaled state safely without panicking.
        let idle = SignalSlot::new();
        idle.dispatch();

        // Binding before dispatch forwards signal immediately into the token and its child.
        let token = CancellationToken::new();
        let child = token.child();
        slot.bind(token.clone());
        assert!(!token.is_cancelled());
        assert!(!child.is_cancelled());

        slot.dispatch();
        assert!(token.is_cancelled());
        assert!(child.is_cancelled());

        // Clearing removes the active token from the slot.
        slot.clear();
        let fresh_slot = SignalSlot::new();
        let unbound_token = CancellationToken::new();
        fresh_slot.bind(unbound_token.clone());
        fresh_slot.clear();
        fresh_slot.dispatch();
        assert!(
            !unbound_token.is_cancelled(),
            "cleared slot must not cancel previously bound token"
        );
    }

    #[test]
    fn pre_signaled_slot_cancels_newly_bound_token_immediately() {
        let slot = SignalSlot::new();
        slot.dispatch();

        let late_token = CancellationToken::new();
        assert!(!late_token.is_cancelled());
        slot.bind(late_token.clone());
        assert!(
            late_token.is_cancelled(),
            "token bound after signal arrival must be cancelled immediately"
        );
        slot.clear();
    }

    #[test]
    fn guard_install_is_idempotent_across_multiple_runs_and_clears_on_drop() {
        let first = CancellationToken::new();
        let guard_one = SignalCancellationGuard::install(first.clone())
            .expect("first signal handler installation must succeed");
        assert!(!first.is_cancelled());
        drop(guard_one);

        let second = CancellationToken::new();
        let guard_two = SignalCancellationGuard::install(second.clone())
            .expect("second signal handler installation must be idempotent");
        assert!(!second.is_cancelled());
        drop(guard_two);
    }
}
