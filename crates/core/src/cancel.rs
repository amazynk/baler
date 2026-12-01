//! Cooperative cancellation shared between a UI and the threads doing the work.

use std::{
    cell::RefCell,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering::Relaxed},
    },
};

use crate::{Error, Result};

/// A cheap, cloneable cancel flag. Every clone observes the same flag; once cancelled it
/// stays cancelled. Work checks it per entry or per I/O block, never per byte.
#[derive(Debug, Clone, Default)]
pub struct Cancel(Arc<AtomicBool>);

impl Cancel {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Asks every operation holding a clone of this token to stop.
    pub fn cancel(&self) {
        self.0.store(true, Relaxed);
    }

    #[must_use]
    pub fn is_cancelled(&self) -> bool {
        self.0.load(Relaxed)
    }

    /// `Err(Error::Cancelled)` once cancelled.
    pub fn check(&self) -> Result<()> {
        if self.is_cancelled() {
            Err(Error::Cancelled)
        } else {
            Ok(())
        }
    }

    /// Runs `f` with this token as the thread's ambient one, which code that cannot be
    /// handed a token (encoders built behind a codec trait) picks up via
    /// [`Cancel::current`].
    pub fn scope<T>(&self, f: impl FnOnce() -> T) -> T {
        let outer = CURRENT.with(|c| c.replace(Some(self.clone())));
        let result = f();
        CURRENT.with(|c| *c.borrow_mut() = outer);
        result
    }

    /// The token of the innermost enclosing [`Cancel::scope`] on this thread.
    #[must_use]
    pub fn current() -> Option<Self> {
        CURRENT.with(|c| c.borrow().clone())
    }

    /// Turns any failure into [`Error::Cancelled`] if cancellation caused it, so callers see
    /// one distinct error no matter which layer noticed first.
    pub fn outcome<T>(&self, result: Result<T>) -> Result<T> {
        match result {
            Err(_) if self.is_cancelled() => Err(Error::Cancelled),
            other => other,
        }
    }
}

thread_local! {
    static CURRENT: RefCell<Option<Cancel>> = const { RefCell::new(None) };
}
