//! The application: settings, the backend, and every open window.

use std::{
    cell::{Cell, Ref, RefCell},
    collections::HashMap,
    path::{Path, PathBuf},
    rc::{Rc, Weak},
    sync::Arc,
};

use baler_gui_ui::{App as AppGlobal, Browse, MainWindow, Prefs, RecentRow, SettingsWindow, Theme};
use slint::{ComponentHandle, ModelRc, VecModel};

use crate::{
    backend::Backend,
    chrome, palette,
    settings::{
        Accent, ColorTheme, DefaultGoal, Density, Renderer, Settings, ThemeMode, ZOOM_DEFAULT,
        ZOOM_STEP, clamp_zoom,
    },
    window::WindowCtl,
};

pub struct App {
    pub backend: Arc<dyn Backend>,
    settings: RefCell<Settings>,
    settings_path: Option<PathBuf>,
    windows: RefCell<Vec<Rc<WindowCtl>>>,
    settings_window: RefCell<Option<SettingsWindow>>,
    next_id: Cell<u64>,
    /// Sizes shown in the recent list, looked up off the UI thread (a recent archive on a
    /// slow or sleeping drive must not hold up the first frame).
    recent_sizes: RefCell<HashMap<PathBuf, String>>,
    recent_lookup: Cell<bool>,
    /// The system asks for reduced motion (looked up after the first frame).
    reduce_motion: Cell<bool>,
    /// The crash report on offer, if any.
    crash_report: RefCell<Option<PathBuf>>,
    this: Weak<Self>,
}

impl std::fmt::Debug for App {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("App")
            .field("windows", &self.windows.borrow().len())
            .finish_non_exhaustive()
    }
}

/// Pushes the appearance settings into a window's `Theme` global.
macro_rules! apply_theme {
    ($ui:expr, $s:expr) => {{
        let theme = $ui.global::<Theme>();
        let (light_s, dark_s) = palette::surfaces($s.color_theme);
        let (light_a, dark_a) = palette::accents($s.accent);
        theme.set_mode($s.theme.index());
        theme.set_color_theme($s.color_theme.index());
        theme.set_accent($s.accent.index());
        theme.set_light_tokens(light_s.to_slint());
        theme.set_dark_tokens(dark_s.to_slint());
        theme.set_light_accent(light_a.to_slint());
        theme.set_dark_accent(dark_a.to_slint());
        theme.set_compact($s.density == Density::Compact);
        theme.set_animations($s.animations);
        theme.set_script_font(crate::i18n::script_font().into());
    }};
}

/// The language list in Settings: "system", English, then the shipped translations.
pub(crate) fn language_names() -> Vec<slint::SharedString> {
    let mut names = vec![crate::t!("System default").into(), "English".into()];
    names.extend(crate::i18n::LANGUAGES.iter().map(|(_, n)| (*n).into()));
    names
}

fn language_index(code: &str) -> i32 {
    match code {
        "" => 0,
        "en" => 1,
        code => crate::i18n::LANGUAGES
            .iter()
            .position(|(c, _)| *c == code)
            .map_or(0, |i| i as i32 + 2),
    }
}

fn language_code(index: i32) -> String {
    match index {
        1 => "en".to_owned(),
        i if i >= 2 => crate::i18n::LANGUAGES
            .get(i as usize - 2)
            .map_or_default(|(c, _)| (*c).to_owned()),
        _ => String::new(),
    }
}

impl App {
    pub fn new(
        backend: Arc<dyn Backend>,
        settings: Settings,
        settings_path: Option<PathBuf>,
    ) -> Rc<Self> {
        backend.set_mac_metadata(settings.mac_metadata);
        Rc::new_cyclic(|this| Self {
            backend,
            settings: RefCell::new(settings),
            settings_path,
            windows: RefCell::new(Vec::new()),
            settings_window: RefCell::new(None),
            next_id: Cell::new(1),
            recent_sizes: RefCell::default(),
            recent_lookup: Cell::new(false),
            reduce_motion: Cell::new(false),
            crash_report: RefCell::new(None),
            this: this.clone(),
        })
    }

    pub fn settings(&self) -> Ref<'_, Settings> {
        self.settings.borrow()
    }

    /// Shows or hides Mac metadata in every open archive.
    fn set_mac_metadata(&self, show: bool) {
        self.update_settings(|s| s.mac_metadata = show);
        self.backend.set_mac_metadata(show);
        let windows: Vec<_> = self.windows.borrow().iter().cloned().collect();
        for w in windows {
            w.reopen_sessions();
        }
    }

    /// Sets the whole-app zoom percentage (`70`–`200`), saves it, and scales every window.
    pub fn set_zoom(&self, percent: u16, notify: Option<&WindowCtl>) {
        let clamped = clamp_zoom(percent);
        let changed = self.settings.borrow().zoom != clamped;
        if changed {
            self.update_settings(|s| s.zoom = clamped);
        }
        if let Some(w) = notify {
            w.message(&crate::t!("Zoom {}%", clamped), false);
        }
    }

    pub fn zoom_in(&self, notify: Option<&WindowCtl>) {
        let next = self.settings.borrow().zoom.saturating_add(ZOOM_STEP);
        self.set_zoom(next, notify);
    }

    pub fn zoom_out(&self, notify: Option<&WindowCtl>) {
        let next = self.settings.borrow().zoom.saturating_sub(ZOOM_STEP);
        self.set_zoom(next, notify);
    }

    pub fn zoom_reset(&self, notify: Option<&WindowCtl>) {
        self.set_zoom(ZOOM_DEFAULT, notify);
    }

    /// Opens an external Amazynk/community URL in the system browser.
    pub fn open_link(&self, url: &str, notify: Option<&WindowCtl>) {
        if let Err(e) = crate::system::open_url(url) {
            if let Some(w) = notify {
                w.message(&crate::t!("Couldn't open the browser: {}", e), true);
            } else {
                eprintln!("baler: could not open {url}: {e}");
            }
        }
    }

    /// Opens the web page of another Amazynk companion app (`"zynk"`, `"pagebara"`, `"specular"`, `"dozed"`).
    pub fn open_companion_app(&self, app: &str, notify: Option<&WindowCtl>) {
        if let Some(url) = baler_core::links::app_page(app) {
            self.open_link(url, notify);
        }
    }

    /// Changes settings, saves them, and updates every window.
    pub fn update_settings(&self, change: impl FnOnce(&mut Settings)) {
        let language = self.settings.borrow().language.clone();
        change(&mut self.settings.borrow_mut());
        let changed_language = self.settings.borrow().language != language;
        if let Some(path) = &self.settings_path
            && let Err(e) = self.settings.borrow().save(path)
        {
            eprintln!("baler: could not save settings to {}: {e}", path.display());
        }
        if changed_language {
            crate::i18n::set_language(&self.settings.borrow().language);
            // Text built on the Rust side is rebuilt in the new language.
            for w in self.windows.borrow().iter() {
                if !w.sessions.borrow().is_empty() {
                    w.refresh_browse();
                }
                w.refresh_tabs();
            }
        }
        self.apply();
    }

    /// Applies the current settings to all windows.
    pub fn apply(&self) {
        let s = self.settings.borrow().clone();
        let recent = self.recent_rows();
        let reduce = self.reduce_motion.get();
        let zoom = s.zoom_factor();
        for w in self.windows.borrow().iter() {
            apply_theme!(w.ui, s);
            w.ui.global::<Theme>().set_reduce_motion(reduce);
            if w.ui.window().is_visible() {
                chrome::apply_zoom(w.ui.window(), zoom);
            }
            let app = w.ui.global::<AppGlobal>();
            app.set_recent(ModelRc::new(VecModel::from(recent.clone())));
            app.set_tabs_enabled(s.tabs);
            w.ui.global::<Prefs>()
                .set_dozed_offered(baler_core::links::DOZED_OFFERED);
            w.ui.global::<Browse>().set_preview_open(s.preview);
        }
        if let Some(sw) = self.settings_window.borrow().as_ref() {
            apply_theme!(sw, s);
            sw.global::<Theme>().set_reduce_motion(reduce);
            if sw.window().is_visible() {
                chrome::apply_zoom(sw.window(), zoom);
            }
            let prefs = sw.global::<Prefs>();
            prefs.set_zoom(i32::from(clamp_zoom(s.zoom)));
            prefs.set_default_goal(s.default_goal.index());
            prefs.set_test_after_create(s.test_after_create);
            prefs.set_open_after_extract(s.open_after_extract);
            prefs.set_confirm_delete(s.confirm_delete);
            prefs.set_tabs(s.tabs);
            prefs.set_notify(s.notify);
            prefs.set_mac_metadata(s.mac_metadata);
            prefs.set_languages(ModelRc::new(VecModel::from(language_names())));
            prefs.set_language(language_index(&s.language));
            prefs.set_crash_offer(s.crash_reports == Some(true));
            prefs.set_keychain_available(crate::keychain::supported());
            prefs.set_renderer(s.renderer.index());
            prefs.set_renderer_active(renderer_status().into());
        }
        crate::macos_menu::schedule_sync();
    }

    /// Work that must not delay the first frame: whether the system asks for reduced
    /// motion, and whether baler crashed last time. Both run on worker threads.
    pub fn after_first_frame(self: &Rc<Self>) {
        let this = self.this.clone();
        crate::task::run(reduced_motion, move |reduce| {
            if let Some(app) = this.upgrade()
                && reduce
            {
                app.reduce_motion.set(true);
                app.apply();
            }
        });
        if self.settings.borrow().crash_reports == Some(false) {
            return;
        }
        let this = self.this.clone();
        crate::task::run(
            || {
                let path = crate::crash::pending()?;
                let text = std::fs::read_to_string(&path).ok()?;
                Some((path, text))
            },
            move |found| {
                let (Some(app), Some((path, text))) = (this.upgrade(), found) else {
                    return;
                };
                let Some(w) = app.windows.borrow().first().cloned() else {
                    return;
                };
                let first = app.settings.borrow().crash_reports.is_none();
                let ui = w.ui.global::<AppGlobal>();
                ui.set_crash_report(text.into());
                ui.set_crash_first(first);
                ui.set_crash_offer(false);
                ui.set_crash_viewing(false);
                ui.set_crash_pending(true);
                *app.crash_report.borrow_mut() = Some(path);
            },
        );
    }

    fn close_crash_dialog(&self, w: &WindowCtl) {
        let ui = w.ui.global::<AppGlobal>();
        ui.set_crash_pending(false);
        if ui.get_crash_first() {
            let offer = ui.get_crash_offer();
            self.update_settings(|s| s.crash_reports = Some(offer));
        }
    }

    pub fn crash_copy(&self, w: &WindowCtl) {
        let text = w.ui.global::<AppGlobal>().get_crash_report();
        match crate::clipboard::put_text(&text) {
            Ok(()) => w.message(
                &crate::t!("Report copied; paste it into a new issue"),
                false,
            ),
            Err(e) => w.message(&crate::t!("Could not use the clipboard: {}", e), true),
        }
    }

    pub fn crash_issue(&self, w: &WindowCtl) {
        if let Err(e) = crate::system::open_url(baler_core::links::ISSUES) {
            w.message(&crate::t!("Couldn't open the browser: {}", e), true);
        }
    }

    pub fn crash_delete(&self, w: &WindowCtl) {
        crate::crash::delete_all();
        self.crash_report.borrow_mut().take();
        self.close_crash_dialog(w);
        w.message(&crate::t!("Crash reports deleted"), false);
    }

    pub fn crash_dismissed(&self, w: &WindowCtl) {
        if let Some(path) = self.crash_report.borrow_mut().take() {
            crate::crash::mark_seen(&path);
        }
        self.close_crash_dialog(w);
    }

    pub fn recent_rows(&self) -> Vec<RecentRow> {
        self.look_up_recent_sizes();
        let sizes = self.recent_sizes.borrow();
        self.settings
            .borrow()
            .recent
            .iter()
            .map(|p| recent_row(p, sizes.get(p).map_or("", String::as_str)))
            .collect()
    }

    /// Finds the sizes of recent archives not yet looked up, on a worker thread, then
    /// shows them.
    fn look_up_recent_sizes(&self) {
        if self.recent_lookup.get() {
            return;
        }
        let missing: Vec<PathBuf> = {
            let sizes = self.recent_sizes.borrow();
            let settings = self.settings.borrow();
            settings
                .recent
                .iter()
                .filter(|p| !sizes.contains_key(*p))
                .cloned()
                .collect()
        };
        if missing.is_empty() {
            return;
        }
        self.recent_lookup.set(true);
        let this = self.this.clone();
        crate::task::run(
            move || {
                missing
                    .into_iter()
                    .map(|p| {
                        let size =
                            std::fs::metadata(&p).map_or_default(|m| crate::format::size(m.len()));
                        (p, size)
                    })
                    .collect::<Vec<_>>()
            },
            move |found| {
                let Some(app) = this.upgrade() else { return };
                app.recent_sizes.borrow_mut().extend(found);
                app.recent_lookup.set(false);
                app.apply();
            },
        );
    }

    pub fn windows(&self) -> Vec<Rc<WindowCtl>> {
        self.windows.borrow().clone()
    }

    /// Creates and shows a new main window on the start screen.
    pub fn new_window(self: &Rc<Self>) -> Rc<WindowCtl> {
        let id = self.next_id.get();
        self.next_id.set(id + 1);
        let native = crate::renderer::system_frame(self.settings.borrow().native_decorations);
        let ctl = WindowCtl::new(id, self, native);
        ctl.ui
            .global::<AppGlobal>()
            .set_system_buttons(cfg!(target_os = "macos"));
        crate::startup::mark("main window component created (fonts registered)");
        if id == 1 {
            // Slint picked the system language when the component was created; a language
            // chosen in Settings replaces it now (the bundle exists only from here on).
            let language = self.settings.borrow().language.clone();
            if !language.is_empty() {
                crate::i18n::set_language(&language);
            }
        }
        self.windows.borrow_mut().push(Rc::clone(&ctl));
        self.apply();
        crate::startup::mark("settings and recents applied");
        if let Err(e) = ctl.ui.show() {
            eprintln!("baler: could not show a window: {e}");
        }
        chrome::apply_zoom(ctl.ui.window(), self.settings.borrow().zoom_factor());
        crate::startup::mark("window shown (renderer initialised)");
        ctl.install();
        ctl
    }

    /// Forgets a closed window; quits when nothing is left open.
    pub fn window_closed(&self, id: u64) {
        self.windows.borrow_mut().retain(|w| w.id != id);
        let settings_open = self
            .settings_window
            .borrow()
            .as_ref()
            .is_some_and(|w| w.window().is_visible());
        if self.windows.borrow().is_empty() && !settings_open {
            let _ = slint::quit_event_loop();
        }
    }

    /// Opens `path`: in `from` if it shows the start screen, as a tab when tabs
    /// are on, otherwise in a new window.
    pub fn open_path(self: &Rc<Self>, from: Option<&Rc<WindowCtl>>, path: &Path) {
        let tabs = self.settings.borrow().tabs;
        let target = match from {
            Some(w) if w.is_idle() || tabs => Rc::clone(w),
            _ => self.new_window(),
        };
        target.open_archive(path.to_path_buf(), None);
    }

    pub fn remember(&self, path: &Path) {
        self.update_settings(|s| s.touch_recent(path));
    }

    pub fn show_settings(self: &Rc<Self>) {
        self.open_settings_section(None);
    }

    pub fn show_about(self: &Rc<Self>) {
        self.open_settings_section(Some(7));
    }

    fn open_settings_section(self: &Rc<Self>, section: Option<i32>) {
        if self.settings_window.borrow().is_none() {
            match self.build_settings_window() {
                Ok(w) => *self.settings_window.borrow_mut() = Some(w),
                Err(e) => {
                    eprintln!("baler: could not create the settings window: {e}");
                    return;
                }
            }
            self.apply();
        }
        if let Some(w) = self.settings_window.borrow().as_ref() {
            if let Some(sec) = section {
                w.global::<Prefs>().set_section(sec);
            } else if w.global::<Prefs>().get_section() == 7 {
                w.global::<Prefs>().set_section(0);
            }
            if let Err(e) = chrome::present_settings(w) {
                eprintln!("baler: could not show settings: {e}");
            } else {
                chrome::apply_zoom(w.window(), self.settings.borrow().zoom_factor());
                crate::macos_menu::schedule_sync();
            }
        }
    }

    /// The settings window gets the same frame as the main windows.
    fn frame_settings(&self, w: &SettingsWindow) {
        let asked = self.settings.borrow().native_decorations;
        w.set_native_frame(crate::renderer::system_frame(asked));
        w.global::<AppGlobal>()
            .set_system_buttons(cfg!(target_os = "macos"));
    }

    #[allow(clippy::too_many_lines)] // one callback per setting control
    pub fn build_settings_window(self: &Rc<Self>) -> Result<SettingsWindow, slint::PlatformError> {
        let w = SettingsWindow::new()?;
        self.frame_settings(&w);
        w.global::<Prefs>()
            .set_languages(ModelRc::new(VecModel::from(language_names())));
        w.global::<Prefs>()
            .set_language(language_index(&self.settings.borrow().language));
        w.global::<Prefs>()
            .set_keychain_available(crate::keychain::supported());
        w.global::<Prefs>()
            .set_crash_offer(self.settings.borrow().crash_reports == Some(true));
        w.global::<Prefs>().set_config_path(
            self.settings_path
                .as_ref()
                .map_or_default(|p| p.display().to_string())
                .into(),
        );
        let s = self.settings.borrow().clone();
        apply_theme!(w, s);
        w.global::<Prefs>().set_zoom(i32::from(clamp_zoom(s.zoom)));
        w.global::<Prefs>().set_default_goal(s.default_goal.index());
        w.global::<Prefs>()
            .set_test_after_create(s.test_after_create);
        w.global::<Prefs>()
            .set_open_after_extract(s.open_after_extract);
        w.global::<Prefs>().set_confirm_delete(s.confirm_delete);
        w.global::<Prefs>()
            .set_version(env!("CARGO_PKG_VERSION").into());
        w.global::<Prefs>()
            .set_dozed_offered(baler_core::links::DOZED_OFFERED);
        w.global::<Prefs>().set_tabs(s.tabs);
        w.global::<Prefs>().set_notify(s.notify);
        w.global::<Prefs>().set_mac_metadata(s.mac_metadata);
        w.global::<Prefs>().set_renderer(s.renderer.index());
        w.global::<Prefs>()
            .set_renderer_active(renderer_status().into());

        let weak = Rc::downgrade(self);
        let app = w.global::<AppGlobal>();
        let on_theme = weak.clone();
        app.on_theme_picked(move |m| {
            if let Some(a) = on_theme.upgrade() {
                a.update_settings(|s| s.theme = ThemeMode::from_index(m));
            }
        });
        let on_density = weak.clone();
        app.on_density_picked(move |compact| {
            if let Some(a) = on_density.upgrade() {
                a.update_settings(|s| {
                    s.density = if compact {
                        Density::Compact
                    } else {
                        Density::Comfortable
                    }
                });
            }
        });
        let on_zin = weak.clone();
        app.on_zoom_in(move || {
            if let Some(a) = on_zin.upgrade() {
                a.zoom_in(None);
            }
        });
        let on_zout = weak.clone();
        app.on_zoom_out(move || {
            if let Some(a) = on_zout.upgrade() {
                a.zoom_out(None);
            }
        });
        let on_zreset = weak.clone();
        app.on_zoom_reset(move || {
            if let Some(a) = on_zreset.upgrade() {
                a.zoom_reset(None);
            }
        });
        let on_discord = weak.clone();
        app.on_open_discord(move || {
            if let Some(a) = on_discord.upgrade() {
                a.open_link(baler_core::links::DISCORD, None);
            }
        });
        let on_settings = weak.clone();
        app.on_open_settings(move || {
            if let Some(a) = on_settings.upgrade() {
                a.show_settings();
            }
        });
        let on_about = weak.clone();
        app.on_open_about(move || {
            if let Some(a) = on_about.upgrade() {
                a.show_about();
            }
        });
        let on_website = weak.clone();
        app.on_open_website(move || {
            if let Some(a) = on_website.upgrade() {
                a.open_link(baler_core::links::WEBSITE, None);
            }
        });
        let on_app = weak.clone();
        app.on_open_app(move |name| {
            if let Some(a) = on_app.upgrade() {
                a.open_companion_app(name.as_str(), None);
            }
        });
        let on_get_zynk = weak.clone();
        app.on_get_zynk(move || {
            if let Some(a) = on_get_zynk.upgrade() {
                a.open_link(baler_core::links::ZYNK_DOWNLOAD, None);
            }
        });
        let prefs = w.global::<Prefs>();
        let on_accent = weak.clone();
        prefs.on_accent_picked(move |i| {
            if let Some(a) = on_accent.upgrade() {
                a.update_settings(|s| s.accent = Accent::from_index(i));
            }
        });
        let on_color_theme = weak.clone();
        prefs.on_color_theme_picked(move |i| {
            if let Some(a) = on_color_theme.upgrade() {
                a.update_settings(|s| s.color_theme = ColorTheme::from_index(i));
            }
        });
        let on_zoom = weak.clone();
        prefs.on_zoom_changed(move |pct| {
            if let Some(a) = on_zoom.upgrade() {
                a.set_zoom(u16::try_from(pct.max(0)).unwrap_or(ZOOM_DEFAULT), None);
            }
        });
        let on_goal = weak.clone();
        prefs.on_default_goal_picked(move |i| {
            if let Some(a) = on_goal.upgrade() {
                a.update_settings(|s| s.default_goal = DefaultGoal::from_index(i));
            }
        });
        let on_test_after = weak.clone();
        prefs.on_test_after_create_toggled(move |v| {
            if let Some(a) = on_test_after.upgrade() {
                a.update_settings(|s| s.test_after_create = v);
            }
        });
        let on_open_extract = weak.clone();
        prefs.on_open_after_extract_toggled(move |v| {
            if let Some(a) = on_open_extract.upgrade() {
                a.update_settings(|s| s.open_after_extract = v);
            }
        });
        let on_confirm_del = weak.clone();
        prefs.on_confirm_delete_toggled(move |v| {
            if let Some(a) = on_confirm_del.upgrade() {
                a.update_settings(|s| s.confirm_delete = v);
            }
        });
        let on_tabs = weak.clone();
        prefs.on_tabs_toggled(move |v| {
            if let Some(a) = on_tabs.upgrade() {
                a.update_settings(|s| s.tabs = v);
            }
        });
        let on_anim = weak.clone();
        prefs.on_animations_toggled(move |v| {
            if let Some(a) = on_anim.upgrade() {
                a.update_settings(|s| s.animations = v);
            }
        });
        let on_notify = weak.clone();
        prefs.on_notify_toggled(move |v| {
            if let Some(a) = on_notify.upgrade() {
                a.update_settings(|s| s.notify = v);
            }
        });
        let on_mac_metadata = weak.clone();
        prefs.on_mac_metadata_toggled(move |v| {
            if let Some(a) = on_mac_metadata.upgrade() {
                a.set_mac_metadata(v);
            }
        });
        let on_language = weak.clone();
        prefs.on_language_picked(move |i| {
            if let Some(a) = on_language.upgrade() {
                a.update_settings(|s| s.language = language_code(i));
            }
        });
        let on_crash = weak.clone();
        prefs.on_crash_offer_toggled(move |v| {
            if let Some(a) = on_crash.upgrade() {
                a.update_settings(|s| s.crash_reports = Some(v));
            }
        });
        let on_renderer = weak.clone();
        prefs.on_renderer_picked(move |i| {
            if let Some(a) = on_renderer.upgrade() {
                a.update_settings(|s| s.renderer = Renderer::from_index(i));
            }
        });
        chrome::wire_settings(&w, weak.clone());
        chrome::install_settings_zoom(&w, weak);
        Ok(w)
    }

    /// Called when the settings window closes.
    pub fn settings_closed(&self) {
        if self.windows.borrow().is_empty() {
            let _ = slint::quit_event_loop();
        }
    }
}

/// What Settings › Advanced says about the renderer in use (empty before any window).
pub(crate) fn renderer_status() -> String {
    let mut text = match crate::renderer::active() {
        Some(true) => crate::t!("In use now: GPU (femtovg on wgpu)."),
        Some(false) => crate::t!("In use now: software drawing."),
        None => String::new(),
    };
    for var in ["SLINT_BACKEND", crate::renderer::ENV] {
        if std::env::var_os(var).is_some() {
            if !text.is_empty() {
                text.push(' ');
            }
            text.push_str(&crate::t!("{} is set and overrides this choice.", var));
            break;
        }
    }
    text
}

/// Whether the desktop asks for reduced motion: GNOME's (and most GTK desktops')
/// `enable-animations` via `gsettings` on Linux, the registry on Windows, `defaults` on
/// macOS. `BALER_REDUCE_MOTION=1` forces it on anywhere (`0` off). Blocks briefly; run
/// off the UI thread.
pub(crate) fn reduced_motion() -> bool {
    if let Some(v) = std::env::var_os("BALER_REDUCE_MOTION") {
        return v != "0";
    }
    system_reduced_motion()
}

#[cfg(all(unix, not(target_os = "macos")))]
fn system_reduced_motion() -> bool {
    std::process::Command::new("gsettings")
        .args(["get", "org.gnome.desktop.interface", "enable-animations"])
        .stderr(std::process::Stdio::null())
        .output()
        .is_ok_and(|o| o.status.success() && String::from_utf8_lossy(&o.stdout).trim() == "false")
}

/// "Reduce motion" in System Settings › Accessibility › Display.
#[cfg(target_os = "macos")]
fn system_reduced_motion() -> bool {
    std::process::Command::new("defaults")
        .args(["read", "com.apple.universalaccess", "reduceMotion"])
        .stderr(std::process::Stdio::null())
        .output()
        .is_ok_and(|o| o.status.success() && defaults_true(&String::from_utf8_lossy(&o.stdout)))
}

/// "Show animations in Windows" (Settings › Accessibility › Visual effects) off clears
/// `MinAnimate`; "Animate controls and elements inside windows" (Performance Options,
/// `SPI_GETCLIENTAREAANIMATION`) is bit 1 of byte 4 of `UserPreferencesMask`.
#[cfg(windows)]
fn system_reduced_motion() -> bool {
    use winreg::{RegKey, enums::HKEY_CURRENT_USER};
    let user = RegKey::predef(HKEY_CURRENT_USER);
    let min_animate = user
        .open_subkey(r"Control Panel\Desktop\WindowMetrics")
        .and_then(|k| k.get_value::<String, _>("MinAnimate"));
    let mask = user
        .open_subkey(r"Control Panel\Desktop")
        .and_then(|k| k.get_raw_value("UserPreferencesMask"));
    windows_reduced(
        min_animate.ok().as_deref(),
        mask.as_ref().ok().map(|v| &*v.bytes),
    )
}

#[cfg(not(any(unix, windows)))]
fn system_reduced_motion() -> bool {
    false
}

/// `defaults read` prints `1` (or `true`) for a set boolean.
#[cfg_attr(not(any(target_os = "macos", test)), allow(dead_code))]
fn defaults_true(out: &str) -> bool {
    matches!(out.trim(), "1" | "true" | "YES")
}

/// The Windows rule on the two registry values, when present.
#[cfg_attr(not(any(windows, test)), allow(dead_code))]
fn windows_reduced(min_animate: Option<&str>, mask: Option<&[u8]>) -> bool {
    min_animate.is_some_and(|v| v.trim() == "0")
        || mask.and_then(|m| m.get(4)).is_some_and(|b| b & 0x02 == 0)
}

/// A recent-list row: name, the folder (with `~` for home), the format, and `detail` (the
/// size, once known).
#[must_use]
pub fn recent_row(path: &Path, detail: &str) -> RecentRow {
    let name = path
        .file_name()
        .map_or_default(|n| n.to_string_lossy().into_owned());
    let folder = path.parent().map_or_default(tilde);
    RecentRow {
        tag: format_tag(&name).into(),
        name: name.into(),
        folder: folder.into(),
        detail: detail.into(),
    }
}

fn tilde(path: &Path) -> String {
    match dirs::home_dir().and_then(|h| path.strip_prefix(&h).ok().map(Path::to_path_buf)) {
        Some(rest) if rest.as_os_str().is_empty() => "~".to_owned(),
        Some(rest) => format!("~/{}", rest.display()),
        None => path.display().to_string(),
    }
}

/// The format tag from a file name: `zstd` for `.tar.zst`, `7z`, `zip`.
#[must_use]
pub fn format_tag(name: &str) -> String {
    // Any volume of a split archive (`x.7z.001`) opens as the whole archive.
    let name = baler_engine::split_stem(name).unwrap_or(name);
    if baler_core::Format::is_document(name) {
        return String::new();
    }
    baler_core::Format::from_file_name(name)
        .last()
        .filter(|f| baler_engine::can_read(**f))
        .map_or_default(|f| f.name().to_owned())
}

/// Whether a dropped file looks like an archive to open rather than compress.
#[must_use]
pub fn is_archive_path(path: &Path) -> bool {
    let name = path
        .file_name()
        .map_or_default(|n| n.to_string_lossy().into_owned());
    (!path.is_dir() || baler_engine::is_disk_bundle(path)) && !format_tag(&name).is_empty()
}

/// Shows the main window's recent list (also used by screenshot mode).
pub fn set_recent(ui: &MainWindow, rows: Vec<RecentRow>) {
    ui.global::<AppGlobal>()
        .set_recent(ModelRc::new(VecModel::from(rows)));
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reduced_motion_rules() {
        assert!(defaults_true("1\n"));
        assert!(!defaults_true("0\n"));
        assert!(!defaults_true(""));
        // Windows defaults: animations on.
        let default_mask = [0x9E, 0x1E, 0x07, 0x80, 0x12, 0x00, 0x00, 0x00];
        assert!(!windows_reduced(Some("1"), Some(&default_mask)));
        assert!(!windows_reduced(None, None));
        assert!(windows_reduced(Some("0"), Some(&default_mask)));
        // "Adjust for best performance".
        let best_performance = [0x90, 0x12, 0x03, 0x80, 0x10, 0x00, 0x00, 0x00];
        assert!(windows_reduced(Some("1"), Some(&best_performance)));
    }
}
