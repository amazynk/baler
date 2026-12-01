//! Window chrome: the drawn frame's buttons, file drops, and asking for attention,
//! through Slint's winit accessor. (Moving the window by its bar is `MoveArea` in
//! `ui/titlebar.slint`.)

use std::{
    cell::RefCell,
    path::PathBuf,
    rc::{Rc, Weak},
    time::{Duration, Instant},
};

use baler_gui_ui::{App as AppGlobal, MainWindow, SettingsWindow};
use slint::{
    ComponentHandle,
    winit_030::{EventResult, WinitWindowAccessor, winit},
};

use crate::{app::App, window::WindowCtl};

/// Minimum interval between GPU surface reconfigurations / frames during a corner-drag
/// resize burst (~60 Hz). Stops aggressive dragging from queuing unbounded swapchain
/// rebuilds and VSync-blocking presents.
const RESIZE_FRAME: Duration = Duration::from_millis(16);

/// How long after the last `Resized` event we still treat incoming `RedrawRequested`
/// events as part of an active resize drag.
const RESIZE_BURST: Duration = Duration::from_millis(120);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum PaceAction {
    Propagate,
    Drop,
    Defer(Duration),
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
enum RedrawPhase {
    #[default]
    Normal,
    Pending,
    Forced,
}

#[derive(Debug, Default)]
struct ResizeState {
    /// `None` until the first `Resized` event inspects the live display handle;
    /// `Some(true)` on Wayland where `set_size` updates Slint's adapter synchronously.
    coalesce_resize: Option<bool>,
    last_resize_seen: Option<Instant>,
    last_resize_forwarded: Option<Instant>,
    last_forwarded_size: Option<(u32, u32)>,
    pending_resize: Option<(u32, u32)>,
    resize_timer_armed: bool,
    last_redraw: Option<Instant>,
    redraw: RedrawPhase,
    redraw_timer_armed: bool,
}

impl ResizeState {
    fn on_scale_factor_changed(&mut self) {
        self.last_forwarded_size = None;
        self.last_resize_forwarded = None;
        self.pending_resize = None;
        self.redraw = RedrawPhase::Forced;
    }

    fn on_resized(&mut self, width: u32, height: u32, now: Instant) -> PaceAction {
        if width == 0 || height == 0 {
            self.last_forwarded_size = None;
            self.pending_resize = None;
            return PaceAction::Propagate;
        }
        self.last_resize_seen = Some(now);
        if self.last_forwarded_size == Some((width, height)) && self.pending_resize.is_none() {
            return PaceAction::Drop;
        }
        if self.coalesce_resize == Some(true)
            && let Some(prev) = self.last_resize_forwarded
            && now.saturating_duration_since(prev) < RESIZE_FRAME
        {
            self.pending_resize = Some((width, height));
            if !self.resize_timer_armed {
                self.resize_timer_armed = true;
                let wait = RESIZE_FRAME
                    .saturating_sub(now.saturating_duration_since(prev))
                    .max(Duration::from_millis(1));
                return PaceAction::Defer(wait);
            }
            return PaceAction::Drop;
        }
        self.last_resize_forwarded = Some(now);
        self.last_forwarded_size = Some((width, height));
        self.pending_resize = None;
        PaceAction::Propagate
    }

    fn on_resize_timer(&mut self, now: Instant) -> Option<(u32, u32)> {
        self.resize_timer_armed = false;
        let size = self.pending_resize.take()?;
        self.last_resize_forwarded = Some(now);
        self.last_forwarded_size = Some(size);
        self.redraw = RedrawPhase::Forced;
        Some(size)
    }

    fn on_redraw_requested(&mut self, now: Instant) -> PaceAction {
        if self.redraw == RedrawPhase::Forced {
            self.redraw = RedrawPhase::Normal;
            self.last_redraw = Some(now);
            return PaceAction::Propagate;
        }
        let resizing = self.pending_resize.is_some()
            || self
                .last_resize_seen
                .is_some_and(|t| now.saturating_duration_since(t) < RESIZE_BURST);
        if resizing {
            if self.pending_resize.is_some() {
                self.redraw = RedrawPhase::Pending;
                if !self.redraw_timer_armed && !self.resize_timer_armed {
                    self.redraw_timer_armed = true;
                    return PaceAction::Defer(RESIZE_FRAME);
                }
                return PaceAction::Drop;
            }
            if let Some(prev) = self.last_redraw
                && now.saturating_duration_since(prev) < RESIZE_FRAME
            {
                self.redraw = RedrawPhase::Pending;
                if !self.redraw_timer_armed {
                    self.redraw_timer_armed = true;
                    let wait = RESIZE_FRAME
                        .saturating_sub(now.saturating_duration_since(prev))
                        .max(Duration::from_millis(1));
                    return PaceAction::Defer(wait);
                }
                return PaceAction::Drop;
            }
        }
        self.redraw = RedrawPhase::Normal;
        self.last_redraw = Some(now);
        PaceAction::Propagate
    }

    fn on_redraw_timer(&mut self) -> bool {
        self.redraw_timer_armed = false;
        if self.redraw != RedrawPhase::Pending {
            return false;
        }
        self.redraw = RedrawPhase::Forced;
        true
    }
}

fn is_wayland(window: &slint::Window) -> bool {
    use winit::raw_window_handle::{HasDisplayHandle, RawDisplayHandle};
    window
        .with_winit_window(|w| {
            w.display_handle()
                .is_ok_and(|h| matches!(h.as_raw(), RawDisplayHandle::Wayland(_)))
        })
        .unwrap_or(false)
}

/// Paces rapid resize and redraw floods during corner dragging so WGPU swapchain
/// reconfigurations and VSync-blocking presents never pile up faster than the display.
fn pace_resize<C: ComponentHandle + 'static>(
    state: &Rc<RefCell<ResizeState>>,
    weak: &slint::Weak<C>,
    window: &slint::Window,
    event: &winit::event::WindowEvent,
) -> EventResult {
    let now = Instant::now();
    match event {
        winit::event::WindowEvent::ScaleFactorChanged { .. } => {
            state.borrow_mut().on_scale_factor_changed();
            EventResult::Propagate
        }
        winit::event::WindowEvent::Resized(size) => {
            let action = {
                let mut s = state.borrow_mut();
                if s.coalesce_resize.is_none() {
                    s.coalesce_resize = Some(is_wayland(window));
                }
                s.on_resized(size.width, size.height, now)
            };
            match action {
                PaceAction::Propagate => EventResult::Propagate,
                PaceAction::Drop => EventResult::PreventDefault,
                PaceAction::Defer(wait) => {
                    let state = Rc::clone(state);
                    let weak = weak.clone();
                    slint::Timer::single_shot(wait, move || {
                        let Some(ui) = weak.upgrade() else { return };
                        let Some(fallback) = state.borrow_mut().on_resize_timer(Instant::now())
                        else {
                            return;
                        };
                        let actual = ui
                            .window()
                            .with_winit_window(|w| {
                                let s = w.inner_size();
                                (s.width, s.height)
                            })
                            .unwrap_or(fallback);
                        if actual.0 > 0 && actual.1 > 0 {
                            state.borrow_mut().last_forwarded_size = Some(actual);
                            ui.window()
                                .set_size(slint::PhysicalSize::new(actual.0, actual.1));
                            ui.window()
                                .with_winit_window(winit::window::Window::request_redraw);
                        }
                    });
                    EventResult::PreventDefault
                }
            }
        }
        winit::event::WindowEvent::RedrawRequested => {
            let action = state.borrow_mut().on_redraw_requested(now);
            match action {
                PaceAction::Propagate => EventResult::Propagate,
                PaceAction::Drop => EventResult::PreventDefault,
                PaceAction::Defer(wait) => {
                    let state = Rc::clone(state);
                    let weak = weak.clone();
                    slint::Timer::single_shot(wait, move || {
                        let Some(ui) = weak.upgrade() else { return };
                        if state.borrow_mut().on_redraw_timer() {
                            // Call winit directly: Slint's own `pending_redraw` stays true while
                            // a `RedrawRequested` event was deferred via `PreventDefault`.
                            ui.window()
                                .with_winit_window(winit::window::Window::request_redraw);
                        }
                    });
                    EventResult::PreventDefault
                }
            }
        }
        _ => EventResult::Propagate,
    }
}

fn toggle_maximize(window: &slint::Window) -> bool {
    let max = !window.is_maximized();
    window.set_maximized(max);
    max
}

/// Wires the title bar buttons and closing of a main window.
pub fn wire_main(ctl: &Rc<WindowCtl>) {
    let app = ctl.ui.global::<AppGlobal>();
    let weak = ctl.ui.as_weak();
    app.on_minimize(move || {
        if let Some(ui) = weak.upgrade() {
            ui.window().set_minimized(true);
        }
    });
    let weak = ctl.ui.as_weak();
    app.on_toggle_maximize(move || {
        if let Some(ui) = weak.upgrade() {
            let max = toggle_maximize(ui.window());
            ui.global::<AppGlobal>().set_maximized(max);
        }
    });
    let this = Rc::downgrade(ctl);
    app.on_close(move || {
        if let Some(c) = this.upgrade() {
            c.close();
        }
    });
    let this = Rc::downgrade(ctl);
    ctl.ui.window().on_close_requested(move || {
        if let Some(c) = this.upgrade() {
            c.closed();
        }
        slint::CloseRequestResponse::HideWindow
    });
}

/// Applies whole-app UI zoom on top of the window's native OS DPI scale factor.
pub fn apply_zoom(window: &slint::Window, zoom: f32) {
    let native = window
        .with_winit_window(|w| w.scale_factor() as f32)
        .filter(|&sf| sf > 0.0)
        .unwrap_or(1.0);
    let effective = (native * zoom).max(0.25);
    if (window.scale_factor() - effective).abs() < 0.001 {
        return;
    }
    let phys = window.size();
    let _ = window.dispatch_event_with_result(slint::platform::WindowEvent::ScaleFactorChanged {
        scale_factor: effective,
    });
    if phys.width > 0 && phys.height > 0 {
        let size = phys.to_logical(effective);
        let _ = window.dispatch_event_with_result(slint::platform::WindowEvent::Resized { size });
    }
    window.request_redraw();
}

/// Listens for files dragged onto the window, OS DPI changes (so user zoom persists
/// across monitors), and rapid resize bursts. winit reports drops on X11, Windows and
/// macOS; on Wayland winit 0.30 has no drag and drop.
pub fn install_drop(ctl: &Rc<WindowCtl>) {
    let this = Rc::downgrade(ctl);
    let weak = ctl.ui.as_weak();
    let pending: Rc<RefCell<Vec<PathBuf>>> = Rc::default();
    let resize: Rc<RefCell<ResizeState>> = Rc::default();
    ctl.ui.window().on_winit_window_event(move |window, event| {
        if pace_resize(&resize, &weak, window, event) == EventResult::PreventDefault {
            return EventResult::PreventDefault;
        }
        crate::startup::window_event(event);
        let Some(c) = this.upgrade() else {
            return EventResult::Propagate;
        };
        match event {
            winit::event::WindowEvent::Focused(true) => {
                crate::macos_menu::schedule_sync();
            }
            winit::event::WindowEvent::ScaleFactorChanged { .. } => {
                if let Some(app) = c.app()
                    && app.settings().zoom != crate::settings::ZOOM_DEFAULT
                {
                    let weak = c.ui.as_weak();
                    let app_weak = Rc::downgrade(&app);
                    slint::Timer::single_shot(Duration::ZERO, move || {
                        if let (Some(ui), Some(a)) = (weak.upgrade(), app_weak.upgrade()) {
                            apply_zoom(ui.window(), a.settings().zoom_factor());
                        }
                    });
                }
            }
            winit::event::WindowEvent::HoveredFile(_) => {
                c.ui.global::<AppGlobal>().set_drop_hover(true);
            }
            winit::event::WindowEvent::HoveredFileCancelled => {
                c.ui.global::<AppGlobal>().set_drop_hover(false);
            }
            winit::event::WindowEvent::DroppedFile(path) => {
                c.ui.global::<AppGlobal>().set_drop_hover(false);
                // winit sends one event per file; handle them together.
                let first = pending.borrow().is_empty();
                pending.borrow_mut().push(path.clone());
                if first {
                    let pending = Rc::clone(&pending);
                    let this = Rc::downgrade(&c);
                    slint::Timer::single_shot(Duration::from_millis(30), move || {
                        let files = std::mem::take(&mut *pending.borrow_mut());
                        if let Some(c) = this.upgrade() {
                            c.files_dropped(files);
                        }
                    });
                }
            }
            _ => {}
        }
        EventResult::Propagate
    });
    crate::macos_menu::schedule_sync();
}

/// Flashes the taskbar entry when a long job ends in the background.
pub fn request_attention(ui: &MainWindow) {
    ui.window().with_winit_window(|w| {
        if !w.has_focus() {
            w.request_user_attention(Some(winit::window::UserAttentionType::Informational));
        }
    });
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum PresentAction {
    /// Window is hidden or not yet mapped: show it and focus once mapped.
    ShowAndFocus,
    /// Already visible on macOS/Windows/X11: raise and give keyboard focus.
    Focus,
    /// Minimized on macOS/Windows/X11: restore first, then focus.
    UnminimizeAndFocus,
    /// Buried on Wayland, where winit's `focus_window()` is a no-op: hide and re-show so
    /// the compositor maps a fresh surface on top with focus.
    ReopenWayland,
    /// Already visible and focused: nothing to do.
    None,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum WindowState {
    Hidden,
    Minimized,
    Visible { focused: bool },
}

const fn present_action(state: WindowState, wayland: bool) -> PresentAction {
    match (state, wayland) {
        (WindowState::Hidden, _) => PresentAction::ShowAndFocus,
        (WindowState::Visible { focused: true }, true) => PresentAction::None,
        (WindowState::Visible { focused: false } | WindowState::Minimized, true) => {
            PresentAction::ReopenWayland
        }
        (WindowState::Minimized, false) => PresentAction::UnminimizeAndFocus,
        (WindowState::Visible { .. }, false) => PresentAction::Focus,
    }
}

fn focus_winit_window(weak: slint::Weak<SettingsWindow>, follow_up: Duration) {
    if let Some(w) = weak.upgrade() {
        let _ = w
            .window()
            .with_winit_window(winit::window::Window::focus_window);
    }
    // Re-focus once after the current event / unminimize / macOS menu tracking finishes so
    // the OS does not hand focus back to the main window (or skip focusing while WM_STATE
    // is still transitioning from iconic / unmapped).
    slint::Timer::single_shot(follow_up, move || {
        if let Some(w) = weak.upgrade()
            && w.window().is_visible()
        {
            let _ = w
                .window()
                .with_winit_window(winit::window::Window::focus_window);
        }
    });
}

/// Shows the settings window, or brings it back to the front and focuses it if it is
/// already open behind another window or minimized.
///
/// Slint's `ComponentHandle::show` returns early as a no-op when a window is already
/// visible, so re-clicking Settings while the window is buried would otherwise appear
/// unresponsive.
pub fn present_settings(w: &SettingsWindow) -> Result<(), slint::PlatformError> {
    let window = w.window();
    let wayland = is_wayland(window);
    let state = if !window.is_visible() {
        WindowState::Hidden
    } else if window
        .with_winit_window(|win| win.is_minimized().unwrap_or(false))
        .unwrap_or(false)
    {
        WindowState::Minimized
    } else {
        let focused = window
            .with_winit_window(winit::window::Window::has_focus)
            .unwrap_or(false);
        WindowState::Visible { focused }
    };

    match present_action(state, wayland) {
        PresentAction::ShowAndFocus => {
            w.show()?;
            if !wayland {
                focus_winit_window(w.as_weak(), Duration::ZERO);
            }
        }
        PresentAction::Focus => {
            focus_winit_window(w.as_weak(), Duration::ZERO);
        }
        PresentAction::UnminimizeAndFocus => {
            window.set_minimized(false);
            focus_winit_window(w.as_weak(), Duration::from_millis(50));
        }
        PresentAction::ReopenWayland => {
            w.hide()?;
            w.show()?;
        }
        PresentAction::None => {}
    }
    Ok(())
}

/// Wires the settings window's title bar.
pub fn wire_settings(w: &SettingsWindow, app: Weak<App>) {
    let g = w.global::<AppGlobal>();
    let weak = w.as_weak();
    g.on_minimize(move || {
        if let Some(w) = weak.upgrade() {
            w.window().set_minimized(true);
        }
    });
    let weak = w.as_weak();
    g.on_toggle_maximize(move || {
        if let Some(w) = weak.upgrade() {
            let max = toggle_maximize(w.window());
            w.global::<AppGlobal>().set_maximized(max);
        }
    });
    let weak = w.as_weak();
    let on_close = app.clone();
    g.on_close(move || {
        if let Some(w) = weak.upgrade() {
            let _ = w.hide();
        }
        if let Some(a) = on_close.upgrade() {
            a.settings_closed();
        }
    });
    w.window().on_close_requested(move || {
        if let Some(a) = app.upgrade() {
            a.settings_closed();
        }
        slint::CloseRequestResponse::HideWindow
    });
}

/// Keeps user zoom intact when the settings window moves between monitors with different
/// DPI, and paces rapid corner-drag resize bursts.
pub fn install_settings_zoom(w: &SettingsWindow, app: Weak<App>) {
    let weak = w.as_weak();
    let resize: Rc<RefCell<ResizeState>> = Rc::default();
    w.window().on_winit_window_event(move |window, event| {
        if pace_resize(&resize, &weak, window, event) == EventResult::PreventDefault {
            return EventResult::PreventDefault;
        }
        if matches!(event, winit::event::WindowEvent::Focused(true)) {
            crate::macos_menu::schedule_sync();
            if let Some(a) = app.upgrade()
                && a.settings().zoom != crate::settings::ZOOM_DEFAULT
            {
                apply_zoom(window, a.settings().zoom_factor());
            }
        }
        if matches!(event, winit::event::WindowEvent::ScaleFactorChanged { .. })
            && let Some(a) = app.upgrade()
            && a.settings().zoom != crate::settings::ZOOM_DEFAULT
        {
            let weak = weak.clone();
            let app_weak = Rc::downgrade(&a);
            slint::Timer::single_shot(Duration::ZERO, move || {
                if let (Some(w), Some(a)) = (weak.upgrade(), app_weak.upgrade()) {
                    apply_zoom(w.window(), a.settings().zoom_factor());
                }
            });
        }
        EventResult::Propagate
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normal_redraws_are_not_throttled() {
        let mut s = ResizeState::default();
        let t0 = Instant::now();
        assert_eq!(s.on_redraw_requested(t0), PaceAction::Propagate);
        assert_eq!(
            s.on_redraw_requested(t0 + Duration::from_millis(2)),
            PaceAction::Propagate
        );
        assert_eq!(
            s.on_redraw_requested(t0 + Duration::from_millis(4)),
            PaceAction::Propagate
        );
    }

    #[test]
    fn wayland_coalesces_resize_bursts() {
        let mut s = ResizeState {
            coalesce_resize: Some(true),
            ..ResizeState::default()
        };
        let t0 = Instant::now();
        // First resize propagates immediately.
        assert_eq!(s.on_resized(900, 600, t0), PaceAction::Propagate);
        assert_eq!(s.on_redraw_requested(t0), PaceAction::Propagate);

        // Rapid follow-ups within 16 ms are coalesced behind a single timer.
        let t1 = t0 + Duration::from_millis(3);
        assert_eq!(
            s.on_resized(920, 610, t1),
            PaceAction::Defer(Duration::from_millis(13))
        );
        assert_eq!(
            s.on_resized(960, 630, t0 + Duration::from_millis(6)),
            PaceAction::Drop
        );
        // Redraws while a newer resize is pending wait for the resize flush.
        assert_eq!(
            s.on_redraw_requested(t0 + Duration::from_millis(7)),
            PaceAction::Drop
        );

        // When the timer fires, the final size flushes and unlocks the redraw.
        let t_flush = t0 + Duration::from_millis(16);
        assert_eq!(s.on_resize_timer(t_flush), Some((960, 630)));
        assert_eq!(s.on_redraw_requested(t_flush), PaceAction::Propagate);
    }

    #[test]
    fn non_wayland_paces_redraws_and_dedups_resizes() {
        let mut s = ResizeState {
            coalesce_resize: Some(false),
            ..ResizeState::default()
        };
        let t0 = Instant::now();
        assert_eq!(s.on_resized(900, 600, t0), PaceAction::Propagate);
        // Identical size is skipped.
        assert_eq!(
            s.on_resized(900, 600, t0 + Duration::from_millis(2)),
            PaceAction::Drop
        );
        assert_eq!(s.on_redraw_requested(t0), PaceAction::Propagate);

        // Distinct resize on X11/Win/Mac propagates so Slint's cached size never drifts,
        // while rapid Expose/RedrawRequested floods are paced to 16 ms.
        assert_eq!(
            s.on_resized(950, 640, t0 + Duration::from_millis(4)),
            PaceAction::Propagate
        );
        assert_eq!(
            s.on_redraw_requested(t0 + Duration::from_millis(4)),
            PaceAction::Defer(Duration::from_millis(12))
        );
        assert_eq!(
            s.on_redraw_requested(t0 + Duration::from_millis(8)),
            PaceAction::Drop
        );
        assert!(s.on_redraw_timer());
        assert_eq!(
            s.on_redraw_requested(t0 + Duration::from_millis(16)),
            PaceAction::Propagate
        );
    }

    #[test]
    fn zero_size_and_scale_change_reset_state() {
        let mut s = ResizeState {
            coalesce_resize: Some(true),
            ..ResizeState::default()
        };
        let t0 = Instant::now();
        assert_eq!(s.on_resized(900, 600, t0), PaceAction::Propagate);
        assert_eq!(
            s.on_resized(0, 0, t0 + Duration::from_millis(2)),
            PaceAction::Propagate
        );
        // Restoring to the same 900x600 after minimize is not dropped.
        assert_eq!(
            s.on_resized(900, 600, t0 + Duration::from_millis(20)),
            PaceAction::Propagate
        );
        s.on_scale_factor_changed();
        assert_eq!(
            s.on_resized(900, 600, t0 + Duration::from_millis(22)),
            PaceAction::Propagate
        );
    }

    #[test]
    fn present_action_raises_buried_and_minimized_windows() {
        // Hidden / newly created always shows and focuses.
        assert_eq!(
            present_action(WindowState::Hidden, false),
            PresentAction::ShowAndFocus
        );
        assert_eq!(
            present_action(WindowState::Hidden, true),
            PresentAction::ShowAndFocus
        );

        // Already visible behind the main window on macOS/Windows/X11: raise & focus.
        assert_eq!(
            present_action(WindowState::Visible { focused: false }, false),
            PresentAction::Focus
        );
        // Already visible and minimized: un-minimize then focus.
        assert_eq!(
            present_action(WindowState::Minimized, false),
            PresentAction::UnminimizeAndFocus
        );

        // On Wayland, buried/minimized windows hide+re-show; focused ones do not flicker.
        assert_eq!(
            present_action(WindowState::Visible { focused: false }, true),
            PresentAction::ReopenWayland
        );
        assert_eq!(
            present_action(WindowState::Minimized, true),
            PresentAction::ReopenWayland
        );
        assert_eq!(
            present_action(WindowState::Visible { focused: true }, true),
            PresentAction::None
        );
    }
}
