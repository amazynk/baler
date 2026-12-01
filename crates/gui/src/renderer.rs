//! Picking how windows are drawn: femtovg on wgpu (the GPU) by default, Slint's software
//! renderer when the GPU can't be used.
//!
//! Two kinds of GPU failure are covered. With no hardware adapter at all (VMs, remote
//! desktops, no driver), Slint itself creates the window with the software renderer.
//! When an adapter exists but the device or surface cannot be created (broken drivers),
//! the error only shows once the event loop tries to open the window; in Automatic mode
//! baler then starts itself again with the software renderer, before anything was shown.
//! The normal path pays nothing for this: no probing, just a check of the event loop's
//! result.
//!
//! Precedence: `SLINT_BACKEND` (Slint's own, e.g. `winit-software`), then
//! `BALER_RENDERER=auto|gpu|software`, then Settings › Advanced.

use std::{
    process::Command,
    sync::atomic::{AtomicBool, AtomicU8, Ordering::Relaxed},
    time::{Duration, Instant},
};

use crate::settings::Renderer;

/// Overrides the setting for one run: `auto`, `gpu` or `software`.
pub const ENV: &str = "BALER_RENDERER";

/// What the windows use: unknown until the first one exists.
static ACTIVE: AtomicU8 = AtomicU8::new(0);
const GPU: u8 = 1;
const SOFTWARE: u8 = 2;
/// A frame was drawn with the GPU renderer.
static DREW: AtomicBool = AtomicBool::new(false);
/// The renderer asked for, after the environment had its say.
static CHOICE: AtomicU8 = AtomicU8::new(0);

/// The renderer to use: `BALER_RENDERER` if set (and valid), else `setting`.
#[must_use]
pub fn requested(setting: Renderer) -> Renderer {
    resolve(std::env::var(ENV).ok().as_deref(), setting)
}

fn resolve(env: Option<&str>, setting: Renderer) -> Renderer {
    match env.map(|v| (v, Renderer::parse(v))) {
        Some((_, Some(r))) => r,
        Some((v, None)) => {
            eprintln!("baler: ignoring {ENV}={v} (use auto, gpu or software)");
            setting
        }
        None => setting,
    }
}

/// How windows are framed. On a Mac: the system's own window (its corners, shadow and
/// the three buttons, which do what they do in every other app), with the title bar
/// see-through so that baler's own bar shows under the buttons. Elsewhere baler draws
/// the whole frame.
fn frame(
    attributes: slint::winit_030::winit::window::WindowAttributes,
) -> slint::winit_030::winit::window::WindowAttributes {
    #[cfg(target_os = "macos")]
    {
        use slint::winit_030::winit::platform::macos::WindowAttributesExtMacOS;
        attributes
            .with_titlebar_transparent(true)
            .with_title_hidden(true)
            .with_fullsize_content_view(true)
    }
    #[cfg(not(target_os = "macos"))]
    attributes
}

/// Whether windows get the system's frame (see [`frame`]): always on a Mac, elsewhere
/// only when asked for.
#[must_use]
pub fn system_frame(asked: bool) -> bool {
    asked || cfg!(target_os = "macos")
}

/// Selects winit with the renderer `choice` asks for. `SLINT_BACKEND` overrides it.
pub fn select(choice: Renderer) {
    CHOICE.store(choice.index() as u8, Relaxed);
    if std::env::var_os("SLINT_BACKEND").is_some() {
        return;
    }
    let pick = |renderer: &str| {
        slint::BackendSelector::new()
            .backend_name("winit".into())
            .renderer_name(renderer.into())
            .with_winit_window_attributes_hook(frame)
            .select()
    };
    let first = if choice == Renderer::Software {
        "software"
    } else {
        "femtovg-wgpu"
    };
    if let Err(e) = pick(first) {
        eprintln!("baler: {first} renderer unavailable ({e}); using the software renderer");
        if let Err(e) = pick("software") {
            eprintln!("baler: {e}");
        }
    }
}

/// Records which renderer a window got: `gpu` when it has a rendering notifier (the
/// software renderer has none).
pub fn set_active(gpu: bool) {
    ACTIVE.store(if gpu { GPU } else { SOFTWARE }, Relaxed);
}

/// Called after every frame the GPU renderer draws.
pub fn drew_frame() {
    DREW.store(true, Relaxed);
}

/// `Some(true)` for the GPU renderer, `Some(false)` for software, `None` before any
/// window exists.
#[must_use]
pub fn active() -> Option<bool> {
    match ACTIVE.load(Relaxed) {
        GPU => Some(true),
        SOFTWARE => Some(false),
        _ => None,
    }
}

/// Whether a failed event loop should be retried with the software renderer: Automatic
/// mode, the GPU renderer in use, and nothing drawn yet.
#[must_use]
pub fn should_fall_back() -> bool {
    std::env::var_os("SLINT_BACKEND").is_none()
        && Renderer::from_index(i32::from(CHOICE.load(Relaxed))) == Renderer::Auto
        && active() == Some(true)
        && !DREW.load(Relaxed)
}

/// How long the GPU renderer may take to create its window before it counts as failed.
const STALL: Duration = Duration::from_secs(3);
/// The watchdog gave up waiting for the window.
static STALLED: AtomicBool = AtomicBool::new(false);

thread_local! {
    static WATCHDOG: std::cell::RefCell<Option<slint::Timer>> = const { std::cell::RefCell::new(None) };
}

/// With the GPU renderer, watches `ui`'s window until it exists: when creating it fails
/// once the event loop runs, Slint 1.18 keeps the error to itself and runs on without a
/// window (when the failure happens outside `resumed`). After [`STALL`] the loop is
/// stopped, so [`finish`] can fall back. Costs one timer tick per 100 ms until the window
/// exists; nothing with the software renderer.
pub fn watch<C: slint::ComponentHandle + 'static>(ui: &C) {
    use slint::winit_030::WinitWindowAccessor as _;
    if active() != Some(true) {
        return;
    }
    let weak = ui.as_weak();
    let started = Instant::now();
    let timer = slint::Timer::default();
    timer.start(
        slint::TimerMode::Repeated,
        Duration::from_millis(100),
        move || {
            let created = weak
                .upgrade()
                .is_none_or(|ui| ui.window().has_winit_window());
            if created || DREW.load(Relaxed) {
                // Dropping the timer from inside its callback is fine in Slint.
                WATCHDOG.with_borrow_mut(Option::take);
            } else if started.elapsed() > STALL {
                STALLED.store(true, Relaxed);
                WATCHDOG.with_borrow_mut(Option::take);
                let _ = slint::quit_event_loop();
            }
        },
    );
    WATCHDOG.set(Some(timer));
}

/// Takes the event loop's `result`. When the GPU renderer failed before drawing anything
/// (an error, or the watchdog found no window), Automatic mode runs baler again (same
/// arguments, behind `--gui`) with the software renderer and exits with its status; GPU mode says how to
/// switch and returns the error.
pub fn finish(result: Result<(), slint::PlatformError>) -> Result<(), slint::PlatformError> {
    let failed = match result {
        Err(e) => e,
        Ok(()) if STALLED.load(Relaxed) => {
            slint::PlatformError::from("the window was never created".to_owned())
        }
        Ok(()) => return Ok(()),
    };
    if !should_fall_back() {
        if active() == Some(true) && !DREW.load(Relaxed) {
            eprintln!(
                "baler: the GPU renderer failed; start with {ENV}=software or pick \
                 Software in Settings › Advanced"
            );
        }
        return Err(failed);
    }
    eprintln!("baler: GPU rendering failed ({failed}); restarting with the software renderer");
    crate::startup::mark("restarting with the software renderer");
    // `--gui` first, whichever way this process chose the GUI (a bare double-click, the
    // windowed Windows build), so the restart lands in the GUI again.
    let mut args: Vec<_> = std::env::args_os().skip(1).collect();
    if args.first().is_none_or(|a| a != "--gui") {
        args.insert(0, "--gui".into());
    }
    let status = std::env::current_exe()
        .and_then(|exe| Command::new(exe).args(args).env(ENV, "software").status());
    match status {
        Ok(s) => std::process::exit(s.code().unwrap_or(1)),
        Err(e) => {
            eprintln!("baler: could not restart: {e}");
            Err(failed)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn environment_wins_over_the_setting() {
        assert_eq!(resolve(None, Renderer::Gpu), Renderer::Gpu);
        assert_eq!(
            resolve(Some("software"), Renderer::Auto),
            Renderer::Software
        );
        assert_eq!(resolve(Some("gpu"), Renderer::Software), Renderer::Gpu);
        // Nonsense keeps the setting.
        assert_eq!(
            resolve(Some("opengl"), Renderer::Software),
            Renderer::Software
        );
    }
}
