//! One main window: its open archives (one, or several as tabs), the screen
//! it shows, its running job, and the wiring of its UI callbacks.

use std::{
    cell::{Cell, RefCell},
    collections::HashMap,
    path::PathBuf,
    rc::{Rc, Weak},
    sync::{Arc, atomic::AtomicBool},
};

use baler_gui_ui::{App as AppGlobal, Browse, Create, MainWindow, TabInfo};
use slint::{ComponentHandle, ModelRc, VecModel};

use crate::{
    app::{self, App},
    backend::{ArchiveInfo, BackendError, Location, TestReport, UnsafePath},
    checksums::Computed,
    chrome,
    create::CreateState,
    entries::EntryModel,
    inplace::Opened,
    jobs::{self, Running},
    keychain,
    settings::{Density, ThemeMode},
    task,
    tree::{Place, Tree},
};

/// One open archive: where the user is in it, and what's known about it.
#[derive(Debug)]
pub struct Session {
    pub place: Place,
    pub back: Vec<Place>,
    pub forward: Vec<Place>,
    pub tree: Tree,
    /// Archive info per (nested) location.
    pub infos: HashMap<Location, ArchiveInfo>,
    pub unsafe_paths: Vec<UnsafePath>,
    /// Test results per (nested) location.
    pub tested: HashMap<Location, TestReport>,
    /// PAR2 recovery data next to the archive file (`archive.par2`), if any.
    pub recovery: Option<PathBuf>,
}

impl Session {
    #[must_use]
    pub fn new(root: Location, info: ArchiveInfo, unsafe_paths: Vec<UnsafePath>) -> Self {
        let mut infos = HashMap::new();
        infos.insert(root.clone(), info);
        Self {
            tree: Tree::new(root.clone()),
            place: Place::root(root),
            back: Vec::new(),
            forward: Vec::new(),
            infos,
            unsafe_paths,
            tested: HashMap::new(),
            recovery: None,
        }
    }

    #[must_use]
    pub fn info(&self) -> ArchiveInfo {
        self.infos.get(&self.place.loc).cloned().unwrap_or_default()
    }
}

/// What a confirmation dialog does when accepted.
type Confirmed = Box<dyn FnOnce(&Rc<WindowCtl>)>;

/// What to run again once the password for a location is known.
pub(crate) type Retry = Box<dyn FnOnce(&Rc<WindowCtl>)>;

/// The location a password is being asked for, and what needed it.
pub(crate) struct PendingPassword {
    pub location: Location,
    pub retry: Retry,
}

pub struct WindowCtl {
    pub id: u64,
    pub app: Weak<App>,
    pub ui: MainWindow,
    pub(crate) sessions: RefCell<Vec<Session>>,
    pub(crate) active: Cell<usize>,
    pub(crate) model: Rc<EntryModel>,
    /// Bumped per navigation and preview, so stale results are dropped.
    pub(crate) nav_gen: Cell<u64>,
    pub(crate) preview_gen: Cell<u64>,
    pub(crate) crumb_places: RefCell<Vec<Option<Place>>>,
    pub(crate) job: RefCell<Option<Running>>,
    pub(crate) create: RefCell<Option<CreateState>>,
    /// The location waiting for a password, and what to run once it is known.
    pub(crate) password_for: RefCell<Option<PendingPassword>>,
    pub(crate) confirm: RefCell<Option<Confirmed>>,
    pub(crate) rename_path: RefCell<Option<String>>,
    /// Files opened from archives, watched for changes to write back.
    pub(crate) opened: RefCell<Vec<Opened>>,
    pub(crate) watch: slint::Timer,
    /// The opened file whose change the bar offers to write back.
    pub(crate) changed: Cell<Option<usize>>,
    /// Cancels the preview being decoded when the selection moves on.
    pub(crate) preview_cancel: RefCell<Option<Arc<AtomicBool>>>,
    pub(crate) pane_gen: Cell<u64>,
    /// Whole-archive search: bumped per query; whether results are shown.
    pub(crate) search_gen: Cell<u64>,
    pub(crate) searching: Cell<bool>,
    /// The checksums dialog: its cancel flag, results and progress timer.
    pub(crate) sums_cancel: RefCell<Option<Arc<AtomicBool>>>,
    pub(crate) sums: RefCell<Vec<Computed>>,
    pub(crate) sums_timer: slint::Timer,
    /// What the message's button shows in the file manager: the path, and whether the
    /// folder is opened (not the path selected in its folder).
    pub(crate) reveal: RefCell<Option<(PathBuf, bool)>>,
}

impl std::fmt::Debug for WindowCtl {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("WindowCtl")
            .field("id", &self.id)
            .finish_non_exhaustive()
    }
}

/// Connects a UI callback to a method, holding the controller weakly.
macro_rules! on {
    ($ctl:expr, $global:ty, $setter:ident, |$c:ident $(, $arg:ident)*| $body:expr) => {{
        let weak = Rc::downgrade($ctl);
        $ctl.ui.global::<$global>().$setter(move |$($arg),*| {
            if let Some($c) = weak.upgrade() {
                $body;
            }
        });
    }};
}

pub const SCREEN_START: i32 = 0;
pub const SCREEN_BROWSE: i32 = 1;
pub const SCREEN_CREATE: i32 = 2;

impl WindowCtl {
    pub fn new(id: u64, app: &Rc<App>, native_frame: bool) -> Rc<Self> {
        let ui = MainWindow::new().expect("create the main window");
        ui.set_native_frame(native_frame);
        let model = Rc::new(EntryModel::new());
        ui.global::<Browse>()
            .set_rows(ModelRc::from(Rc::clone(&model)));
        let ctl = Rc::new(Self {
            id,
            app: Rc::downgrade(app),
            ui,
            sessions: RefCell::new(Vec::new()),
            active: Cell::new(0),
            model,
            nav_gen: Cell::new(0),
            preview_gen: Cell::new(0),
            crumb_places: RefCell::new(Vec::new()),
            job: RefCell::new(None),
            create: RefCell::new(None),
            password_for: RefCell::new(None),
            confirm: RefCell::new(None),
            rename_path: RefCell::new(None),
            opened: RefCell::new(Vec::new()),
            watch: slint::Timer::default(),
            changed: Cell::new(None),
            preview_cancel: RefCell::new(None),
            pane_gen: Cell::new(0),
            search_gen: Cell::new(0),
            searching: Cell::new(false),
            sums_cancel: RefCell::new(None),
            sums: RefCell::new(Vec::new()),
            sums_timer: slint::Timer::default(),
            reveal: RefCell::default(),
        });
        ctl.ui
            .global::<AppGlobal>()
            .set_keychain_available(keychain::supported());
        ctl.wire();
        chrome::wire_main(&ctl);
        ctl
    }

    /// Call after the window is shown: hooks winit events (file drops).
    pub fn install(self: &Rc<Self>) {
        chrome::install_drop(self);
    }

    pub fn app(&self) -> Option<Rc<App>> {
        self.app.upgrade()
    }

    /// True while the window shows only the start screen.
    pub fn is_idle(&self) -> bool {
        self.sessions.borrow().is_empty()
            && self.ui.global::<AppGlobal>().get_screen() == SCREEN_START
    }

    pub fn set_screen(&self, screen: i32) {
        self.ui.global::<AppGlobal>().set_screen(screen);
        if screen == SCREEN_BROWSE {
            self.ui.invoke_focus_list();
        }
        crate::macos_menu::schedule_sync();
    }

    pub fn message(&self, text: &str, error: bool) {
        let app = self.ui.global::<AppGlobal>();
        app.set_message(text.into());
        app.set_message_is_error(error);
        app.set_message_action("".into());
        self.reveal.borrow_mut().take();
    }

    /// A message about something that now exists on disk, with a button that shows it in
    /// the file manager: `path` selected in its folder, or (`inside`) the folder opened.
    pub fn message_about(&self, text: &str, path: PathBuf, inside: bool) {
        self.message(text, false);
        if !path.exists() {
            return;
        }
        let label = if cfg!(target_os = "macos") {
            crate::t!("Show in Finder")
        } else {
            crate::t!("Show in folder")
        };
        self.ui
            .global::<AppGlobal>()
            .set_message_action(label.into());
        *self.reveal.borrow_mut() = Some((path, inside));
    }

    fn reveal_message(&self) {
        let Some((path, inside)) = self.reveal.borrow().clone() else {
            return;
        };
        let shown = if inside {
            crate::system::open_path(&path)
        } else {
            crate::system::reveal(&path)
        };
        if let Err(e) = shown {
            self.message(&crate::t!("Couldn't open {}: {}", path.display(), e), true);
        }
    }

    #[allow(clippy::too_many_lines)] // one line per callback
    fn wire(self: &Rc<Self>) {
        on!(self, AppGlobal, on_theme_picked, |c, m| c.with_app(
            |a| a.update_settings(|s| s.theme = ThemeMode::from_index(m))
        ));
        on!(self, AppGlobal, on_density_picked, |c, compact| c.with_app(
            |a| a.update_settings(|s| s.density = if compact {
                Density::Compact
            } else {
                Density::Comfortable
            })
        ));
        on!(self, AppGlobal, on_zoom_in, |c| c
            .with_app(|a| a.zoom_in(Some(&c))));
        on!(self, AppGlobal, on_zoom_out, |c| c
            .with_app(|a| a.zoom_out(Some(&c))));
        on!(self, AppGlobal, on_zoom_reset, |c| c
            .with_app(|a| a.zoom_reset(Some(&c))));
        on!(self, AppGlobal, on_open_settings, |c| c
            .with_app(App::show_settings));
        on!(self, AppGlobal, on_open_about, |c| c
            .with_app(App::show_about));
        on!(self, AppGlobal, on_open_discord, |c| c.with_app(
            |a| a.open_link(baler_core::links::DISCORD, Some(&c))
        ));
        on!(self, AppGlobal, on_open_website, |c| c.with_app(
            |a| a.open_link(baler_core::links::WEBSITE, Some(&c))
        ));
        on!(self, AppGlobal, on_open_app, |c, name| c
            .with_app(|a| a.open_companion_app(name.as_str(), Some(&c))));
        on!(self, AppGlobal, on_get_zynk, |c| c.with_app(
            |a| a.open_link(baler_core::links::ZYNK_DOWNLOAD, Some(&c))
        ));
        on!(self, AppGlobal, on_open_dialog, |c| c.open_dialog());
        on!(self, AppGlobal, on_message_action_clicked, |c| c
            .reveal_message());
        on!(self, AppGlobal, on_new_archive, |c| c.new_archive_dialog());
        on!(self, AppGlobal, on_new_archive_files, |c| c
            .new_archive_files_dialog());
        on!(self, AppGlobal, on_new_archive_folders, |c| c
            .new_archive_folders_dialog());
        on!(self, AppGlobal, on_open_recent, |c, i| c.open_recent(i));
        on!(self, AppGlobal, on_close_archive, |c| c.close_archive());
        on!(self, AppGlobal, on_tab_selected, |c, i| c
            .select_tab(i as usize));
        on!(self, AppGlobal, on_tab_closed, |c, i| c
            .close_tab(i as usize));
        on!(self, AppGlobal, on_password_entered, |c, p| c
            .password_entered(p.as_str()));
        on!(self, AppGlobal, on_password_cancelled, |c| c
            .password_cancelled());
        on!(self, AppGlobal, on_rename_accepted, |c, name| c
            .rename_accepted(name.as_str()));
        on!(self, AppGlobal, on_rename_cancelled, |c| c
            .ui
            .global::<AppGlobal>()
            .set_renaming(false));
        on!(self, AppGlobal, on_confirm_accepted, |c| c
            .confirm_accepted());
        on!(self, AppGlobal, on_confirm_cancelled, |c| {
            c.confirm.borrow_mut().take();
            c.ui.global::<AppGlobal>().set_confirming(false);
        });
        on!(self, AppGlobal, on_comment_accepted, |c, text| c
            .comment_accepted(text.as_str()));
        on!(self, AppGlobal, on_comment_cancelled, |c| c
            .ui
            .global::<AppGlobal>()
            .set_editing_comment(false));
        on!(self, AppGlobal, on_charset_picked, |c, i| c
            .charset_picked(i));
        on!(self, AppGlobal, on_charset_cancelled, |c| c
            .ui
            .global::<AppGlobal>()
            .set_picking_charset(false));
        on!(self, AppGlobal, on_sums_cancel, |c| c.sums_cancel());
        on!(self, AppGlobal, on_sums_copy, |c| c.sums_copy());
        on!(self, AppGlobal, on_sums_close, |c| c.sums_close());
        on!(self, AppGlobal, on_open_formats, |c| c.open_formats());
        on!(self, AppGlobal, on_formats_filter, |c, q| c
            .filter_formats(q.as_str()));
        on!(self, AppGlobal, on_formats_close, |c| c
            .ui
            .global::<AppGlobal>()
            .set_formats_open(false));
        on!(self, AppGlobal, on_crash_copy, |c| c
            .with_app(|a| a.crash_copy(&c)));
        on!(self, AppGlobal, on_crash_issue, |c| c
            .with_app(|a| a.crash_issue(&c)));
        on!(self, AppGlobal, on_crash_delete, |c| c
            .with_app(|a| a.crash_delete(&c)));
        on!(self, AppGlobal, on_crash_dismissed, |c| c
            .with_app(|a| a.crash_dismissed(&c)));

        on!(self, Browse, on_back, |c| c.go_back());
        on!(self, Browse, on_forward, |c| c.go_forward());
        on!(self, Browse, on_up, |c| c.go_up());
        on!(self, Browse, on_nav_left, |c| c.nav_left());
        on!(self, Browse, on_nav_right, |c| c.nav_right());
        on!(self, Browse, on_crumb_clicked, |c, i| c
            .crumb_clicked(i as usize));
        on!(self, Browse, on_tree_clicked, |c, i| c
            .tree_clicked(i as usize));
        on!(self, Browse, on_tree_toggled, |c, i| c
            .tree_toggled(i as usize));
        on!(self, Browse, on_recent_clicked, |c, i| c.open_recent(i));
        on!(self, Browse, on_query_edited, |c, q| c
            .query_edited(q.as_str()));
        on!(self, Browse, on_query_accepted, |c, _q| c
            .ui
            .invoke_focus_list());
        on!(self, Browse, on_command_run, |c, i| c
            .run_command(i as usize));
        on!(self, Browse, on_row_pressed, |c, row, toggle, extend| c
            .row_pressed(row, toggle, extend));
        on!(self, Browse, on_row_activated, |c, row| c
            .row_activated(row));
        on!(self, Browse, on_move_cursor, |c, delta, extend| c
            .move_cursor(delta, extend));
        on!(self, Browse, on_select_all, |c| c.select_all());
        on!(self, Browse, on_sort_by, |c, col| c.sort_by(col));
        on!(self, Browse, on_extract, |c| c.extract_here());
        on!(self, Browse, on_extract_to, |c| c.extract_to_dialog());
        on!(self, Browse, on_copy_selected, |c| c.copy_selected());
        on!(self, Browse, on_add, |c| c.add_dialog());
        on!(self, Browse, on_add_folders, |c| c.add_folders_dialog());
        on!(self, Browse, on_open_current, |c| c.open_current());
        on!(self, Browse, on_test, |c| c.test_archive());
        on!(self, Browse, on_delete_selected, |c| c.delete_selected());
        on!(self, Browse, on_rename_current, |c| c.rename_current());
        on!(self, Browse, on_cancel_job, |c| c.cancel_job());
        on!(self, Browse, on_search_scope, |c, all| c.search_scope(all));
        on!(self, Browse, on_update_changed, |c| c.update_changed());
        on!(self, Browse, on_discard_changed, |c| c.discard_changed());
        on!(self, Browse, on_preview_toggled, |c, on| c
            .preview_toggled(on));
        on!(self, Browse, on_pick_charset, |c| c.pick_charset());
        on!(self, Browse, on_edit_comment, |c| c.edit_comment());
        on!(self, Browse, on_checksums, |c| c.checksums());
        on!(self, Browse, on_verify_recovery, |c| c.verify_recovery());
        on!(self, Browse, on_send_with_zynk, |c| c
            .hand_to_zynk(crate::zynk::Mode::Send));
        on!(self, Browse, on_share_with_zynk, |c| c
            .hand_to_zynk(crate::zynk::Mode::Share));

        on!(self, Create, on_pick, |c, i| c.create_pick(i));
        on!(self, Create, on_add_files, |c| c.create_add_files());
        on!(self, Create, on_add_folders, |c| c.create_add_folders());
        on!(self, Create, on_name_edited, |c, name| c
            .create_name_edited(name.as_str()));
        on!(self, Create, on_choose_destination, |c| c
            .create_choose_destination());
        on!(self, Create, on_level_changed, |c, level| c
            .create_level(level));
        on!(self, Create, on_options_changed, |c| c
            .create_refresh_command());
        on!(self, Create, on_copy_command, |c| c
            .message(&crate::t!("Command copied"), false));
        on!(self, Create, on_compress, |c| c.create_compress());
        on!(self, Create, on_cancel, |c| c.create_cancel());
    }

    pub fn with_app(&self, f: impl FnOnce(&Rc<App>)) {
        if let Some(a) = self.app() {
            f(&a);
        }
    }

    // ---- Opening archives ----

    /// Opens an archive file in this window (as a tab when tabs are on).
    pub fn open_archive(self: &Rc<Self>, path: PathBuf, password: Option<String>) {
        let Some(app) = self.app() else { return };
        let backend = app.backend.clone();
        let loc = Location::new(path.clone());
        self.message(&crate::t!("Opening {}…", loc.name()), false);
        crate::crash::note("open archive");
        let this = Rc::downgrade(self);
        task::run(
            move || {
                let info = backend.open(&loc, password.as_deref())?;
                let unsafe_paths = backend.unsafe_paths(&loc).unwrap_or_default();
                let par2 = baler_engine::par2_path_for(&loc.archive);
                let recovery = par2.is_file().then_some(par2);
                Ok::<_, BackendError>((loc, info, unsafe_paths, recovery))
            },
            move |result| {
                let Some(c) = this.upgrade() else { return };
                match result {
                    Ok((loc, info, unsafe_paths, recovery)) => {
                        c.archive_opened(&path, loc, info, unsafe_paths, recovery);
                    }
                    Err(BackendError::PasswordRequired { wrong }) => {
                        let again = path.clone();
                        c.ask_password(
                            Location::new(path),
                            wrong,
                            Box::new(move |c| c.open_archive(again, None)),
                        );
                    }
                    Err(e) => c.message(
                        &crate::t!(
                            "Couldn't open {}: {}",
                            path.display(),
                            crate::i18n::error(&e)
                        ),
                        true,
                    ),
                }
            },
        );
    }

    fn archive_opened(
        self: &Rc<Self>,
        path: &std::path::Path,
        loc: Location,
        info: ArchiveInfo,
        unsafe_paths: Vec<UnsafePath>,
        recovery: Option<PathBuf>,
    ) {
        let tabs = self.app().is_some_and(|a| a.settings().tabs);
        {
            let mut sessions = self.sessions.borrow_mut();
            let mut session = Session::new(loc, info, unsafe_paths);
            session.recovery = recovery;
            if tabs || sessions.is_empty() {
                sessions.push(session);
            } else {
                // Without tabs a window holds one archive.
                sessions[0] = session;
            }
            self.active.set(sessions.len() - 1);
        }
        self.message("", false);
        self.with_app(|a| a.remember(path));
        self.refresh_tabs();
        self.set_screen(SCREEN_BROWSE);
        let place = self.session_place();
        self.navigate(place, false, None);
    }

    /// Asks for the password of `location`, then runs `retry`. A password remembered in the
    /// keychain is tried first (off the UI thread); a wrong one is forgotten.
    pub(crate) fn ask_password(self: &Rc<Self>, location: Location, wrong: bool, retry: Retry) {
        if wrong || !keychain::supported() {
            self.show_password_prompt(location, wrong, retry, false);
            return;
        }
        let Some(app) = self.app() else { return };
        let backend = Arc::clone(&app.backend);
        let loc = location.clone();
        let this = Rc::downgrade(self);
        self.message(&crate::t!("Looking in the keychain…"), false);
        task::run(
            move || {
                let password = keychain::lookup(&loc)?;
                match backend.open(&loc, Some(&password)) {
                    Ok(_) => Some(true),
                    Err(BackendError::PasswordRequired { .. }) => {
                        keychain::forget(&loc);
                        Some(false)
                    }
                    Err(_) => Some(false),
                }
            },
            move |found| {
                let Some(c) = this.upgrade() else { return };
                c.message("", false);
                match found {
                    Some(true) => retry(&c),
                    Some(false) => c.show_password_prompt(location, true, retry, true),
                    None => c.show_password_prompt(location, false, retry, false),
                }
            },
        );
    }

    fn show_password_prompt(&self, location: Location, wrong: bool, retry: Retry, stale: bool) {
        let app = self.ui.global::<AppGlobal>();
        app.set_password_for(location.name().into());
        let error = if stale {
            crate::t!("The password in the keychain didn't work. Enter it again.")
        } else if wrong {
            crate::t!("That password didn't work. Try again.")
        } else {
            String::new()
        };
        app.set_password_error(error.into());
        app.set_asking_password(true);
        self.message("", false);
        *self.password_for.borrow_mut() = Some(PendingPassword { location, retry });
    }

    fn password_entered(self: &Rc<Self>, password: &str) {
        let ui = self.ui.global::<AppGlobal>();
        ui.set_asking_password(false);
        let remember = ui.get_password_remember() && keychain::supported();
        let Some(pending) = self.password_for.borrow_mut().take() else {
            return;
        };
        let Some(app) = self.app() else { return };
        let backend = Arc::clone(&app.backend);
        let password = password.to_owned();
        let loc = pending.location.clone();
        let this = Rc::downgrade(self);
        task::run(
            move || {
                let opened = backend.open(&loc, Some(&password));
                let stored = match (&opened, remember) {
                    (Ok(_), true) => Some(keychain::store(&loc, &password)),
                    _ => None,
                };
                (opened, stored)
            },
            move |(opened, stored)| {
                let Some(c) = this.upgrade() else { return };
                match opened {
                    Ok(_) => {
                        (pending.retry)(&c);
                        if let Some(Err(e)) = stored {
                            c.message(&crate::t!("Couldn't remember the password: {}", e), true);
                        }
                    }
                    Err(BackendError::PasswordRequired { .. }) => {
                        c.show_password_prompt(pending.location, true, pending.retry, false);
                    }
                    Err(e) => c.message(
                        &crate::t!(
                            "Couldn't open {}: {}",
                            pending.location.name(),
                            crate::i18n::error(&e)
                        ),
                        true,
                    ),
                }
            },
        );
    }

    fn password_cancelled(&self) {
        self.ui.global::<AppGlobal>().set_asking_password(false);
        self.password_for.borrow_mut().take();
    }

    fn open_recent(self: &Rc<Self>, index: i32) {
        let Some(app) = self.app() else { return };
        let path = app.settings().recent.get(index as usize).cloned();
        if let Some(path) = path {
            app.open_path(Some(self), &path);
        }
    }

    /// Files dropped on the window: open archives, compress anything else
    /// (or add it to the open archive).
    pub fn files_dropped(self: &Rc<Self>, files: Vec<PathBuf>) {
        let Some(app) = self.app() else { return };
        if files.is_empty() {
            return;
        }
        let screen = self.ui.global::<AppGlobal>().get_screen();
        if screen == SCREEN_CREATE {
            self.create_append_inputs(files);
        } else if files.iter().all(|f| app::is_archive_path(f)) {
            for f in &files {
                app.open_path(Some(self), f);
            }
        } else if screen == SCREEN_BROWSE && self.current_info().editable {
            self.add_files(files);
        } else {
            self.start_create(files);
        }
    }

    // ---- Tabs ----

    pub fn refresh_tabs(&self) {
        let sessions = self.sessions.borrow();
        let active = self.active.get();
        let tabs: Vec<TabInfo> = sessions
            .iter()
            .enumerate()
            .map(|(i, s)| TabInfo {
                title: s.place.loc.archive_name().into(),
                active: i == active,
            })
            .collect();
        self.ui
            .global::<AppGlobal>()
            .set_tabs(ModelRc::new(VecModel::from(tabs)));
        let title = sessions.get(active).map_or_else(
            || "Baler".to_owned(),
            |s| crate::t!("{} — Baler", s.place.loc.name()),
        );
        self.ui.set_window_title(title.into());
    }

    fn select_tab(self: &Rc<Self>, index: usize) {
        if index >= self.sessions.borrow().len() {
            return;
        }
        self.active.set(index);
        self.refresh_tabs();
        let place = self.session_place();
        self.navigate(place, false, None);
    }

    /// Closes the open archive (or active tab), returning to the start screen when none remain.
    pub(crate) fn close_archive(self: &Rc<Self>) {
        let active = self.active.get();
        self.close_tab(active);
    }

    fn close_tab(self: &Rc<Self>, index: usize) {
        {
            let mut sessions = self.sessions.borrow_mut();
            if index >= sessions.len() {
                return;
            }
            sessions.remove(index);
            let active = self.active.get().min(sessions.len().saturating_sub(1));
            self.active.set(active);
        }
        self.refresh_tabs();
        if self.sessions.borrow().is_empty() {
            self.cancel_job();
            jobs::finish(&self.ui);
            self.job.borrow_mut().take();
            self.watch.stop();
            self.opened.borrow_mut().clear();
            self.sums_close();
            let browse = self.ui.global::<Browse>();
            browse.set_changed_file("".into());
            browse.set_query("".into());
            browse.set_commands(ModelRc::default());
            browse.set_search_all(true);
            self.model.set_query("");
            self.message("", false);
            self.set_screen(SCREEN_START);
        } else {
            let place = self.session_place();
            self.navigate(place, false, None);
        }
    }

    // ---- Closing ----

    /// The close button: cancels any job and closes the window.
    pub fn close(&self) {
        let _ = self.ui.hide();
        self.closed();
    }

    /// The window is going away: stops jobs and removes the files opened from archives.
    pub fn closed(&self) {
        if let Some(job) = self.job.borrow().as_ref() {
            job.cancel();
        }
        self.watch.stop();
        self.opened.borrow_mut().clear();
        if let Some(cancel) = self.sums_cancel.borrow().as_ref() {
            cancel.store(true, std::sync::atomic::Ordering::Relaxed);
        }
        self.with_app(|a| a.window_closed(self.id));
    }

    // ---- Small helpers shared by the browse and create code ----

    /// Lists every open archive again from its top, after a change to what archives show.
    pub(crate) fn reopen_sessions(self: &Rc<Self>) {
        for s in self.sessions.borrow_mut().iter_mut() {
            let root = Place::root(Location::new(s.place.loc.archive.clone()));
            s.infos.clear();
            s.tested.clear();
            s.back.clear();
            s.forward.clear();
            s.tree = Tree::new(root.loc.clone());
            s.place = root;
        }
        if !self.sessions.borrow().is_empty() {
            self.navigate(self.session_place(), false, None);
        }
    }

    pub(crate) fn session_place(&self) -> Place {
        self.sessions
            .borrow()
            .get(self.active.get())
            .map_or_default(|s| s.place.clone())
    }

    pub(crate) fn current_info(&self) -> ArchiveInfo {
        self.sessions
            .borrow()
            .get(self.active.get())
            .map_or_default(Session::info)
    }

    pub(crate) fn with_session<T>(&self, f: impl FnOnce(&mut Session) -> T) -> Option<T> {
        self.sessions.borrow_mut().get_mut(self.active.get()).map(f)
    }

    /// Starts a job unless one is running; returns its context.
    pub(crate) fn begin_job(&self, label: &str) -> Option<crate::backend::JobContext> {
        if self.job.borrow().is_some() {
            self.message(
                &crate::t!("Wait for the current job to finish, or cancel it"),
                true,
            );
            return None;
        }
        let (running, ctx) = jobs::start(label, &self.ui);
        *self.job.borrow_mut() = Some(running);
        self.message("", false);
        Some(ctx)
    }

    /// Ends the running job; asks for attention after long background jobs.
    pub(crate) fn end_job(&self) {
        jobs::finish(&self.ui);
        if let Some(job) = self.job.borrow_mut().take()
            && job.started.elapsed().as_secs() >= 10
            && self.app().is_some_and(|a| a.settings().notify)
        {
            chrome::request_attention(&self.ui);
        }
    }

    pub(crate) fn cancel_job(&self) {
        if let Some(job) = self.job.borrow().as_ref() {
            job.cancel();
        }
    }

    pub(crate) fn ask_confirm(&self, title: &str, body: &str, action: &str, then: Confirmed) {
        let app = self.ui.global::<AppGlobal>();
        app.set_confirm_title(title.into());
        app.set_confirm_body(body.into());
        app.set_confirm_action(action.into());
        app.set_confirming(true);
        *self.confirm.borrow_mut() = Some(then);
    }

    fn confirm_accepted(self: &Rc<Self>) {
        self.ui.global::<AppGlobal>().set_confirming(false);
        let then = self.confirm.borrow_mut().take();
        if let Some(then) = then {
            then(self);
        }
    }

    fn open_formats(&self) {
        let app = self.ui.global::<AppGlobal>();
        app.set_formats_query("".into());
        self.filter_formats("");
        app.set_formats_open(true);
    }

    fn filter_formats(&self, query: &str) {
        let (rows, total) = crate::dialogs::supported_file_type_rows(query);
        let shown = rows.len();
        let summary = if query.trim().is_empty() {
            crate::t!(
                "{} file types · archives, compression, packages, disk images and game files",
                total
            )
        } else {
            crate::t!("Showing {} of {} file types", shown, total)
        };
        let app = self.ui.global::<AppGlobal>();
        app.set_formats(ModelRc::new(VecModel::from(rows)));
        app.set_formats_summary(summary.into());
    }
}
