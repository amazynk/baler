//! baler's desktop GUI, built with Slint.
//!
//! A library: the `baler` binary (crate `baler-cli`) runs it for `baler --gui ...`, passing
//! the arguments after `--gui` to [`main_with`].
//!
//! `baler --gui [--mock] [archive...]` opens the given archives, or the start screen;
//! `--mock` runs on canned demo data instead of the real engine.
//! `baler --gui --extract-here|--extract-to-folder|--test FILE...` and
//! `baler --gui --compress FORMAT FILE...` are the desktop-integration actions
//! (`actions.rs`). `baler --gui --screenshot ...` renders a screen to a PNG (see
//! `screenshot.rs`).

// List rows and model indices are far below i32::MAX.
#![allow(clippy::cast_possible_wrap)]

pub mod actions;
pub mod app;
pub mod backend;
pub mod browsing;
pub mod checksums;
pub mod chrome;
pub mod clipboard;
pub mod crash;
pub mod create;
// The scripted demo-video tour (`examples/demo-video.rs`); never in the shipped binary.
#[cfg(feature = "demo")]
pub mod demo;
pub mod dialogs;
pub mod engine_backend;
pub mod entries;
pub mod errors;
pub mod format;
pub mod i18n;
pub mod inplace;
pub mod jobs;
pub mod keychain;
pub mod macos_menu;
pub mod meter;
pub mod mock;
pub mod palette;
pub mod panes;
pub mod preview;
pub mod renderer;
pub mod screenshot;
pub mod settings;
pub mod startup;
pub mod system;
pub mod task;
pub mod tree;
pub mod window;
pub mod zynk;

use std::{path::PathBuf, process::ExitCode, sync::Arc};

use crate::{
    app::App, backend::Backend, engine_backend::EngineBackend, mock::MockBackend,
    settings::Settings,
};

/// The GUI's entry point; `args` are the arguments after `baler --gui` (or all of them for
/// the windowed Windows build).
pub fn main_with(mut args: Vec<String>) -> ExitCode {
    startup::begin();
    crash::install();
    // For checking the crash report end to end (also with `panic = "abort"`).
    assert!(
        std::env::var_os("BALER_GUI_TEST_CRASH").is_none(),
        "crash test requested with BALER_GUI_TEST_CRASH, in /tmp/`secret.zip`"
    );
    if let Some(parsed) = actions::parse(&args) {
        let result = parsed.and_then(|(action, files)| actions::run(&action, files));
        return match result {
            Ok(()) => ExitCode::SUCCESS,
            Err(e) => {
                eprintln!("baler: {e}");
                ExitCode::FAILURE
            }
        };
    }
    let result = match args.first().map(String::as_str) {
        Some("--screenshot") => screenshot::run(&args[1..]),
        Some("-h" | "--help") => {
            println!(
                "usage: baler --gui [--mock] [archive...]\n       {}\n       {}",
                actions::USAGE,
                screenshot::USAGE
            );
            Ok(())
        }
        _ => {
            let mock = args.iter().any(|a| a == "--mock");
            args.retain(|a| a != "--mock");
            let files = args.into_iter().map(PathBuf::from).collect();
            let backend: Arc<dyn Backend> = if mock {
                Arc::new(MockBackend::new())
            } else {
                Arc::new(EngineBackend::new())
            };
            launch(backend, files, mock).map_err(|e| e.to_string())
        }
    };
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("baler: {e}");
            ExitCode::FAILURE
        }
    }
}

/// Picks winit with femtovg on wgpu, or the software renderer, as `setting` and
/// `BALER_RENDERER` ask (see [`renderer`]); `SLINT_BACKEND` overrides both.
pub(crate) fn select_backend(setting: settings::Renderer) {
    renderer::select(renderer::requested(setting));
}

/// Runs the GUI on `backend`, opening `files` (archives) at start.
pub fn run(backend: Arc<dyn Backend>, files: Vec<PathBuf>) -> Result<(), slint::PlatformError> {
    launch(backend, files, false)
}

/// Like [`run`]; `demo_recent` fills an empty recents list with the mock's demo archives.
fn launch(
    backend: Arc<dyn Backend>,
    files: Vec<PathBuf>,
    demo_recent: bool,
) -> Result<(), slint::PlatformError> {
    let settings_path = Settings::default_path();
    let mut settings = settings_path.as_deref().map_or_default(Settings::load);
    startup::mark("settings loaded");
    select_backend(settings.renderer);
    startup::mark("backend selected");
    // Matches the desktop file `com.amazynk.Baler.desktop`, so docks find its icon.
    let _ = slint::set_xdg_app_id("com.amazynk.Baler");
    if std::env::var_os("BALER_GUI_NATIVE_FRAME").is_some() {
        settings.native_decorations = true;
    }
    if demo_recent && settings.recent.is_empty() {
        settings.recent = MockBackend::demo_recent();
    }
    let app = App::new(backend, settings, settings_path);
    let window = app.new_window();
    startup::watch_first_frame(slint::ComponentHandle::window(&window.ui));
    for file in files {
        app.open_path(Some(&window), &file);
    }
    {
        // Runs once the event loop has drawn the first frame.
        let app = std::rc::Rc::clone(&app);
        slint::Timer::single_shot(std::time::Duration::from_millis(250), move || {
            app.after_first_frame();
        });
    }
    startup::mark("event loop starting");
    renderer::watch(&window.ui);
    // Does not return when it restarts baler with the software renderer.
    renderer::finish(slint::run_event_loop_until_quit())
}
