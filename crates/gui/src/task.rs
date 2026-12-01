//! Runs blocking backend calls on a worker thread and awaits them from
//! `slint::spawn_local`, so UI code stays on the UI thread without blocking it.

use std::{
    cell::Cell,
    future::Future,
    pin::Pin,
    sync::{Arc, Mutex},
    task::{Context, Poll, Waker},
};

struct Slot<T> {
    value: Option<T>,
    waker: Option<Waker>,
}

/// The pending result of [`background`].
pub struct Background<T> {
    slot: Arc<Mutex<Slot<T>>>,
}

impl<T> std::fmt::Debug for Background<T> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Background")
    }
}

impl<T> Future for Background<T> {
    type Output = T;

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<T> {
        let mut slot = self.slot.lock().expect("task slot");
        if let Some(v) = slot.value.take() {
            Poll::Ready(v)
        } else {
            slot.waker = Some(cx.waker().clone());
            Poll::Pending
        }
    }
}

/// Runs `work` on a new thread; the returned future resolves with its result.
pub fn background<T: Send + 'static>(work: impl FnOnce() -> T + Send + 'static) -> Background<T> {
    let slot = Arc::new(Mutex::new(Slot {
        value: None,
        waker: None,
    }));
    let theirs = Arc::clone(&slot);
    std::thread::spawn(move || {
        let value = work();
        let waker = {
            let mut slot = theirs.lock().expect("task slot");
            slot.value = Some(value);
            slot.waker.take()
        };
        if let Some(w) = waker {
            w.wake();
        }
    });
    Background { slot }
}

thread_local! {
    static INLINE: Cell<bool> = const { Cell::new(false) };
}

/// Makes [`run`] work inline, for screenshot mode, which has no event loop.
pub fn set_inline(inline: bool) {
    INLINE.with(|i| i.set(inline));
}

/// Runs `work` off the UI thread, then `done` with its result on the UI thread.
pub fn run<T: Send + 'static>(
    work: impl FnOnce() -> T + Send + 'static,
    done: impl FnOnce(T) + 'static,
) {
    if INLINE.with(Cell::get) {
        done(work());
        return;
    }
    let fut = async move { done(background(work).await) };
    if let Err(e) = slint::spawn_local(fut) {
        eprintln!("baler: could not start a task: {e}");
    }
}
