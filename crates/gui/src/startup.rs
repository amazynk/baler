//! `BALER_TRACE_STARTUP=1` prints a startup timeline to stderr, in milliseconds since
//! `main` was entered; `BALER_TRACE_STARTUP=quit` also exits once the first frame is shown,
//! so the whole cold start can be timed (or run under a profiler) from the outside.

use std::{sync::OnceLock, time::Instant};

struct Trace {
    start: Instant,
    quit: bool,
}

static TRACE: OnceLock<Option<Trace>> = OnceLock::new();

fn trace() -> Option<&'static Trace> {
    TRACE
        .get_or_init(|| {
            let mode = std::env::var("BALER_TRACE_STARTUP").ok()?;
            Some(Trace {
                start: Instant::now(),
                quit: mode == "quit",
            })
        })
        .as_ref()
}

/// Starts the clock; call first thing in `main`.
pub fn begin() {
    mark("main entered");
}

/// Logs `what` with the time since `main` was entered, when tracing.
pub fn mark(what: &str) {
    if let Some(t) = trace() {
        let ms = t.start.elapsed().as_secs_f64() * 1e3;
        eprintln!("[startup] {ms:9.2} ms  {what}");
    }
}

/// Whether tracing is on.
#[must_use]
pub fn enabled() -> bool {
    trace().is_some()
}

/// Watches `window`'s frames: tells [`crate::renderer`] which renderer it got and when the
/// GPU renderer has drawn, and when tracing logs the first frame (and quits then if asked).
pub fn watch_first_frame(window: &slint::Window) {
    let mut seen = false;
    let hooked = window.set_rendering_notifier(move |state, _| {
        if seen {
            return;
        }
        if matches!(state, slint::RenderingState::RenderingSetup) {
            mark("renderer set up (graphics context ready)");
        }
        if !matches!(state, slint::RenderingState::AfterRendering) {
            return;
        }
        seen = true;
        crate::renderer::drew_frame();
        mark("first frame rendered");
        if trace().is_some_and(|t| t.quit) {
            // Let the frame reach the screen before leaving.
            slint::Timer::single_shot(std::time::Duration::ZERO, || {
                mark("quitting");
                let _ = slint::quit_event_loop();
            });
        }
    });
    crate::renderer::set_active(hooked.is_ok());
    if hooked.is_err() && enabled() {
        // The software renderer has no notifier: [`window_event`] watches for the first
        // redraw instead.
        SOFTWARE.set(true);
    }
}

thread_local! {
    static SOFTWARE: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

/// Called with every winit window event: with the software renderer, the first redraw
/// marks the first frame (logged once it has been drawn).
pub fn window_event(event: &slint::winit_030::winit::event::WindowEvent) {
    if !matches!(
        event,
        slint::winit_030::winit::event::WindowEvent::RedrawRequested
    ) || !SOFTWARE.replace(false)
    {
        return;
    }
    // Runs after this event, so after the frame it asks for is drawn.
    slint::Timer::single_shot(std::time::Duration::ZERO, || {
        mark("first frame rendered (software)");
        if trace().is_some_and(|t| t.quit) {
            let _ = slint::quit_event_loop();
        }
    });
}
