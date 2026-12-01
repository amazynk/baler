//! The browse screen's behaviour: navigation and history, the breadcrumb and
//! tree, selection, the inspector, the search and command field, and the archive actions
//! (extract, test, add, delete, rename).

use std::{
    fmt::Write as _,
    path::{Path, PathBuf},
    rc::Rc,
    sync::Arc,
};

use baler_gui_ui::{
    App as AppGlobal, Browse, Command, Crumb, Detail, Inspector, PreviewLine, Span, TreeRow,
};
use slint::{ComponentHandle, Model, ModelRc, VecModel};

use crate::{
    actions, app,
    backend::{ArchiveInfo, BackendError, Entry, EntryKind, ExtractRequest, Location},
    dialogs,
    entries::SortColumn,
    format::{self, Dates},
    i18n::{self, tr},
    n, preview,
    settings::{Density, ThemeMode},
    t, task, tn,
    tree::Place,
    window::WindowCtl,
};

/// Whole-archive search shows at most this many matches.
const SEARCH_LIMIT: usize = 20_000;

/// What a successful navigation brings back from the worker thread.
struct Arrival {
    info: Option<ArchiveInfo>,
    levels: Vec<(Place, Vec<Entry>)>,
    entries: Vec<Entry>,
}

#[derive(Clone, Copy, Debug)]
enum Cmd {
    ExtractHere,
    ExtractTo,
    Copy,
    Checksums,
    Test,
    Add,
    AddFolders,
    SelectAll,
    Up,
    Open,
    New,
    NewFolders,
    CloseArchive,
    Settings,
    Preview,
    SearchAll,
    VerifyRecovery,
    Compact,
    Comfortable,
    Light,
    Dark,
    System,
    ThemeDefault,
    ThemeMidnight,
    ThemeNord,
    ThemeWarm,
    ThemeForest,
    ThemeRose,
    ZoomIn,
    ZoomOut,
    ZoomReset,
    ZynkSend,
    ZynkShare,
    Discord,
    GetZynk,
    GetPagebara,
    GetSpecular,
}

const COMMANDS: &[(&str, &str, Cmd)] = &[
    (n!("Extract here"), "", Cmd::ExtractHere),
    (n!("Extract to…"), "", Cmd::ExtractTo),
    (n!("Copy to clipboard"), "Ctrl C", Cmd::Copy),
    (n!("Checksums…"), "Ctrl Shift H", Cmd::Checksums),
    (n!("Send archive with Zynk…"), "", Cmd::ZynkSend),
    (n!("Share link with Zynk…"), "", Cmd::ZynkShare),
    (n!("Test archive"), "", Cmd::Test),
    (n!("Add files…"), "", Cmd::Add),
    (n!("Add folders…"), "", Cmd::AddFolders),
    (n!("Select all"), "Ctrl A", Cmd::SelectAll),
    (n!("Go up a level"), "Backspace", Cmd::Up),
    (n!("Open another archive…"), "Ctrl O", Cmd::Open),
    (n!("New archive…"), "Ctrl N", Cmd::New),
    (n!("New archive from folders…"), "", Cmd::NewFolders),
    (n!("Close archive"), "Ctrl W", Cmd::CloseArchive),
    (n!("Settings"), "Ctrl ,", Cmd::Settings),
    (n!("Show or hide the preview"), "F3", Cmd::Preview),
    (n!("Search the whole archive"), "", Cmd::SearchAll),
    (n!("Verify with recovery data"), "", Cmd::VerifyRecovery),
    (n!("Compact rows"), "", Cmd::Compact),
    (n!("Comfortable rows"), "", Cmd::Comfortable),
    (n!("Light theme"), "", Cmd::Light),
    (n!("Dark theme"), "", Cmd::Dark),
    (n!("Follow the system theme"), "", Cmd::System),
    (n!("Palette: Default"), "", Cmd::ThemeDefault),
    (n!("Palette: Midnight"), "", Cmd::ThemeMidnight),
    (n!("Palette: Nord"), "", Cmd::ThemeNord),
    (n!("Palette: Warm"), "", Cmd::ThemeWarm),
    (n!("Palette: Forest"), "", Cmd::ThemeForest),
    (n!("Palette: Rosé"), "", Cmd::ThemeRose),
    (n!("Zoom in"), "Ctrl +", Cmd::ZoomIn),
    (n!("Zoom out"), "Ctrl -", Cmd::ZoomOut),
    (n!("Actual size"), "Ctrl 0", Cmd::ZoomReset),
    (
        n!("Join the Amazynk! community on Discord"),
        "",
        Cmd::Discord,
    ),
    (n!("Get Zynk"), "", Cmd::GetZynk),
    (n!("Get Pagebara"), "", Cmd::GetPagebara),
    (n!("Get Specular"), "", Cmd::GetSpecular),
];

/// A command's shortcut as the platform writes it: with ⌘ and ⇧ on a Mac.
fn shortcut(hint: &'static str) -> &'static str {
    if !cfg!(target_os = "macos") {
        return hint;
    }
    match hint {
        "Ctrl C" => "⌘C",
        "Ctrl Shift H" => "⇧⌘H",
        "Ctrl A" => "⌘A",
        "Ctrl O" => "⌘O",
        "Ctrl N" => "⌘N",
        "Ctrl W" => "⌘W",
        "Ctrl ," => "⌘,",
        "Ctrl +" => "⌘+",
        "Ctrl -" => "⌘-",
        "Ctrl 0" => "⌘0",
        "Backspace" => "⌫",
        other => other,
    }
}

/// Commands matching what follows `>` in the search field (in English or the UI language).
fn matching_commands(query: &str) -> Vec<(String, &'static str, Cmd)> {
    let Some(rest) = query.strip_prefix('>') else {
        return Vec::new();
    };
    let rest = rest.trim().to_lowercase();
    COMMANDS
        .iter()
        .filter(|(name, _, _)| {
            name.to_lowercase().contains(&rest) || tr(name).to_lowercase().contains(&rest)
        })
        .map(|&(name, hint, cmd)| (tr(name).into_owned(), shortcut(hint), cmd))
        .collect()
}

fn kind_index(kind: EntryKind) -> i32 {
    match kind {
        EntryKind::Dir => 0,
        EntryKind::File => 1,
        EntryKind::Archive => 2,
    }
}

fn detail(label: &str, value: impl Into<slint::SharedString>) -> Detail {
    Detail {
        label: label.into(),
        value: value.into(),
    }
}

pub(crate) fn preview_model(lines: Vec<preview::Line>) -> ModelRc<PreviewLine> {
    let rows: Vec<PreviewLine> = lines
        .into_iter()
        .map(|line| PreviewLine {
            spans: ModelRc::new(VecModel::from(
                line.into_iter()
                    .map(|(text, tone)| Span {
                        text: text.into(),
                        tone: tone as i32,
                    })
                    .collect::<Vec<_>>(),
            )),
        })
        .collect();
    ModelRc::new(VecModel::from(rows))
}

impl WindowCtl {
    // ---- Navigation ----

    /// Shows `place`, optionally recording history and putting the cursor on
    /// the entry called `focus`.
    pub fn navigate(self: &Rc<Self>, place: Place, push: bool, focus: Option<String>) {
        let Some(app) = self.app() else { return };
        let generation = self.nav_gen.get() + 1;
        self.nav_gen.set(generation);
        let Some((need_open, missing)) =
            self.with_session(|s| (!s.infos.contains_key(&place.loc), s.tree.missing(&place)))
        else {
            return;
        };
        let backend = Arc::clone(&app.backend);
        let target = place.clone();
        let this = Rc::downgrade(self);
        task::run(
            move || -> Result<Arrival, BackendError> {
                let info = if need_open {
                    Some(backend.open(&target.loc, None)?)
                } else {
                    None
                };
                let entries = backend.list(&target.loc, &target.dir)?;
                let levels = missing
                    .into_iter()
                    .filter(|p| *p != target)
                    .filter_map(|p| backend.list(&p.loc, &p.dir).ok().map(|e| (p, e)))
                    .collect();
                Ok(Arrival {
                    info,
                    levels,
                    entries,
                })
            },
            move |result| {
                let Some(c) = this.upgrade() else { return };
                if c.nav_gen.get() != generation {
                    return;
                }
                match result {
                    Ok(arrival) => c.arrive(&place, push, focus.as_deref(), arrival),
                    Err(BackendError::PasswordRequired { wrong }) => {
                        let loc = place.loc.clone();
                        c.ask_password(
                            loc,
                            wrong,
                            Box::new(move |c| c.navigate(place, push, focus)),
                        );
                    }
                    Err(e) => c.message(
                        &t!("Couldn't open {}: {}", place.label(), i18n::error(&e)),
                        true,
                    ),
                }
            },
        );
    }

    fn arrive(self: &Rc<Self>, place: &Place, push: bool, focus: Option<&str>, arrival: Arrival) {
        self.with_session(|s| {
            if push && s.place != *place {
                let old = std::mem::replace(&mut s.place, place.clone());
                s.back.push(old);
                s.forward.clear();
            } else {
                s.place = place.clone();
            }
            if let Some(info) = arrival.info {
                s.infos.insert(place.loc.clone(), info);
            }
            for (p, entries) in &arrival.levels {
                s.tree.set_children(p, entries);
            }
            s.tree.set_children(place, &arrival.entries);
            s.tree.reveal(place);
        });
        // Leaving search results (or a command) behind: show the folder unfiltered.
        let query = self.model.query();
        if query.starts_with('>') || self.searching.get() {
            self.model.set_query("");
            self.ui.global::<Browse>().set_query("".into());
        }
        self.searching.set(false);
        self.search_gen.set(self.search_gen.get() + 1);
        self.model.set_entries(arrival.entries);
        if let Some(name) = focus {
            self.model.focus_name(name);
        }
        self.message("", false);
        self.refresh_browse();
        self.refresh_tabs();
    }

    /// Lists the current folder again (after edits).
    pub fn reload(self: &Rc<Self>, focus: Option<String>) {
        let place = self.session_place();
        self.with_session(|s| {
            s.tree.invalidate(&place);
            s.infos.remove(&place.loc);
        });
        self.navigate(place, false, focus);
    }

    pub(crate) fn go_back(self: &Rc<Self>) {
        let target = self.with_session(|s| {
            let prev = s.back.pop()?;
            let focus = (s.place.parent().as_ref() == Some(&prev)).then(|| s.place.label());
            s.forward.push(s.place.clone());
            Some((prev, focus))
        });
        if let Some(Some((place, focus))) = target {
            self.navigate(place, false, focus);
        }
    }

    pub(crate) fn go_forward(self: &Rc<Self>) {
        let target = self.with_session(|s| {
            let next = s.forward.pop()?;
            s.back.push(s.place.clone());
            Some(next)
        });
        if let Some(Some(place)) = target {
            self.navigate(place, false, None);
        }
    }

    pub(crate) fn go_up(self: &Rc<Self>) {
        let place = self.session_place();
        if let Some(parent) = place.parent() {
            self.navigate(parent, true, Some(place.label()));
        }
    }

    /// Left arrow in the file list: steps back in history, or up to the parent folder.
    pub(crate) fn nav_left(self: &Rc<Self>) {
        let has_back = self.with_session(|s| !s.back.is_empty()).unwrap_or(false);
        if has_back {
            self.go_back();
        } else {
            self.go_up();
        }
    }

    /// Right arrow in the file list: enters a highlighted folder or nested archive, or steps
    /// forward in history when on a regular file (never launches external apps by mistake).
    pub(crate) fn nav_right(self: &Rc<Self>) {
        if let Some(entry) = self.model.current()
            && matches!(entry.kind, EntryKind::Dir | EntryKind::Archive)
        {
            self.activate(&entry);
        } else {
            self.go_forward();
        }
    }

    pub(crate) fn crumb_clicked(self: &Rc<Self>, index: usize) {
        let place = self.crumb_places.borrow().get(index).cloned().flatten();
        if let Some(place) = place {
            self.navigate(place, true, None);
        }
    }

    fn tree_place(&self, index: usize) -> Option<(Place, bool, bool)> {
        self.with_session(|s| {
            s.tree.rows().get(index).map(|r| {
                (
                    r.node.place.clone(),
                    r.expanded,
                    s.tree.is_loaded(&r.node.place),
                )
            })
        })
        .flatten()
    }

    pub(crate) fn tree_clicked(self: &Rc<Self>, index: usize) {
        if let Some((place, _, _)) = self.tree_place(index) {
            self.navigate(place, true, None);
        }
    }

    pub(crate) fn tree_toggled(self: &Rc<Self>, index: usize) {
        let Some((place, expanded, loaded)) = self.tree_place(index) else {
            return;
        };
        if expanded || loaded {
            self.with_session(|s| s.tree.set_expanded(&place, !expanded));
            self.refresh_tree();
            return;
        }
        let Some(app) = self.app() else { return };
        let backend = Arc::clone(&app.backend);
        let this = Rc::downgrade(self);
        let target = place.clone();
        task::run(
            move || backend.list(&target.loc, &target.dir),
            move |result| {
                let Some(c) = this.upgrade() else { return };
                match result {
                    Ok(entries) => {
                        c.with_session(|s| {
                            s.tree.set_children(&place, &entries);
                            s.tree.set_expanded(&place, true);
                        });
                        c.refresh_tree();
                    }
                    Err(e) => c.message(
                        &t!("Couldn't list {}: {}", place.label(), i18n::error(&e)),
                        true,
                    ),
                }
            },
        );
    }

    // ---- Selection and keyboard ----

    pub(crate) fn row_pressed(self: &Rc<Self>, row: i32, toggle: bool, extend: bool) {
        if row >= 0 {
            self.model.press(row as usize, toggle, extend);
            self.selection_changed();
        }
    }

    pub(crate) fn move_cursor(self: &Rc<Self>, delta: i32, extend: bool) {
        self.model.move_cursor(i64::from(delta), extend);
        self.selection_changed();
    }

    pub(crate) fn select_all(self: &Rc<Self>) {
        self.model.select_all();
        self.selection_changed();
    }

    pub(crate) fn row_activated(self: &Rc<Self>, row: i32) {
        if row < 0 {
            return;
        }
        if let Some(entry) = self.model.entry(row as usize) {
            self.activate(&entry);
        }
    }

    pub(crate) fn open_current(self: &Rc<Self>) {
        if let Some(entry) = self.model.current() {
            self.activate(&entry);
        }
    }

    /// The path of `entry` inside the innermost archive: its own for a search result,
    /// otherwise in the folder shown.
    pub(crate) fn entry_path(&self, entry: &Entry) -> String {
        entry
            .path
            .clone()
            .unwrap_or_else(|| self.session_place().path_of(&entry.name))
    }

    fn activate(self: &Rc<Self>, entry: &Entry) {
        let place = self.session_place();
        if let Some(path) = &entry.path {
            // A search result: go to it (into it for folders and archives).
            let (dir, name) = path.rsplit_once('/').unwrap_or(("", path));
            let folder = Place {
                loc: place.loc.clone(),
                dir: dir.to_owned(),
            };
            match entry.kind {
                EntryKind::File => self.navigate(folder, true, Some(name.to_owned())),
                EntryKind::Dir | EntryKind::Archive => {
                    self.navigate(folder.child(entry), true, None);
                }
            }
            return;
        }
        match entry.kind {
            EntryKind::Dir | EntryKind::Archive => self.navigate(place.child(entry), true, None),
            EntryKind::File => self.open_file(entry),
        }
    }

    pub(crate) fn sort_by(&self, column: i32) {
        let column = SortColumn::from_index(column);
        let (current, descending) = self.model.sort();
        let descending = if current == column {
            !descending
        } else {
            column != SortColumn::Name
        };
        self.model.set_sort(column, descending);
        let browse = self.ui.global::<Browse>();
        browse.set_sort_column(column.index());
        browse.set_sort_descending(descending);
        self.selection_changed_quiet();
    }

    pub(crate) fn query_edited(self: &Rc<Self>, query: &str) {
        let commands = matching_commands(query);
        let rows: Vec<Command> = commands
            .iter()
            .map(|(name, hint, _)| Command {
                name: name.as_str().into(),
                hint: (*hint).into(),
            })
            .collect();
        self.ui
            .global::<Browse>()
            .set_commands(ModelRc::new(VecModel::from(rows)));
        if query.starts_with('>') {
            return;
        }
        if self.ui.global::<Browse>().get_search_all() {
            self.search_archive(query.trim());
            return;
        }
        self.model.set_query(query.trim());
        self.selection_changed();
    }

    /// The scope toggle under the search field (whole archive vs. current folder).
    pub(crate) fn search_scope(self: &Rc<Self>, all: bool) {
        let query = self.ui.global::<Browse>().get_query().to_string();
        if all {
            self.model.set_query("");
            if !query.trim().is_empty() && !query.starts_with('>') {
                self.search_archive(query.trim());
            }
        } else {
            // Cancel any in-flight archive search before returning to the folder filter.
            self.search_gen.set(self.search_gen.get() + 1);
            if self.searching.get() {
                // Back to the folder, filtered by the same text.
                self.searching.set(false);
                self.model.set_query(query.trim());
                let place = self.session_place();
                self.navigate(place, false, None);
            } else {
                self.model.set_query(query.trim());
                self.selection_changed();
            }
        }
    }

    /// Searches the whole (innermost) archive for `query`, off the UI thread, and shows the
    /// matches as a flat list with their folders.
    fn search_archive(self: &Rc<Self>, query: &str) {
        let generation = self.search_gen.get() + 1;
        self.search_gen.set(generation);
        let place = self.session_place();
        if query.is_empty() {
            if self.searching.get() {
                self.navigate(place, false, None);
            }
            return;
        }
        let Some(app) = self.app() else { return };
        let backend = Arc::clone(&app.backend);
        let query = query.to_owned();
        let this = Rc::downgrade(self);
        task::run(
            move || backend.search(&place.loc, &query, SEARCH_LIMIT),
            move |result| {
                let Some(c) = this.upgrade() else { return };
                if c.search_gen.get() != generation {
                    return;
                }
                match result {
                    Ok(found) => {
                        c.searching.set(true);
                        c.model.set_query("");
                        c.model.set_entries(found);
                        c.selection_changed();
                    }
                    Err(e) => c.message(&t!("Search failed: {}", i18n::error(&e)), true),
                }
            },
        );
    }

    pub(crate) fn run_command(self: &Rc<Self>, index: usize) {
        let query = self.ui.global::<Browse>().get_query().to_string();
        let Some(&(_, _, cmd)) = matching_commands(&query).get(index) else {
            return;
        };
        let browse = self.ui.global::<Browse>();
        browse.set_query("".into());
        browse.set_commands(ModelRc::default());
        self.model.set_query("");
        self.selection_changed();
        match cmd {
            Cmd::ExtractHere => self.extract_here(),
            Cmd::ExtractTo => self.extract_to_dialog(),
            Cmd::Copy => self.copy_selected(),
            Cmd::Checksums => self.checksums(),
            Cmd::Test => self.test_archive(),
            Cmd::Add => self.add_dialog(),
            Cmd::AddFolders => self.add_folders_dialog(),
            Cmd::SelectAll => self.select_all(),
            Cmd::Up => self.go_up(),
            Cmd::Open => self.open_dialog(),
            Cmd::New => self.new_archive_dialog(),
            Cmd::NewFolders => self.new_archive_folders_dialog(),
            Cmd::CloseArchive => self.close_archive(),
            Cmd::Settings => self.with_app(crate::app::App::show_settings),
            Cmd::Preview => {
                let on = !browse.get_preview_open();
                browse.set_preview_open(on);
                self.preview_toggled(on);
            }
            Cmd::VerifyRecovery => self.verify_recovery(),
            Cmd::SearchAll => {
                browse.set_search_all(true);
                self.ui.invoke_focus_search();
            }
            Cmd::Compact => self.with_app(|a| a.update_settings(|s| s.density = Density::Compact)),
            Cmd::Comfortable => {
                self.with_app(|a| a.update_settings(|s| s.density = Density::Comfortable));
            }
            Cmd::Light => self.with_app(|a| a.update_settings(|s| s.theme = ThemeMode::Light)),
            Cmd::Dark => self.with_app(|a| a.update_settings(|s| s.theme = ThemeMode::Dark)),
            Cmd::System => self.with_app(|a| a.update_settings(|s| s.theme = ThemeMode::System)),
            Cmd::ThemeDefault => self.with_app(|a| {
                a.update_settings(|s| s.color_theme = crate::settings::ColorTheme::Default);
            }),
            Cmd::ThemeMidnight => self.with_app(|a| {
                a.update_settings(|s| s.color_theme = crate::settings::ColorTheme::Midnight);
            }),
            Cmd::ThemeNord => self.with_app(|a| {
                a.update_settings(|s| s.color_theme = crate::settings::ColorTheme::Nord);
            }),
            Cmd::ThemeWarm => self.with_app(|a| {
                a.update_settings(|s| s.color_theme = crate::settings::ColorTheme::Warm);
            }),
            Cmd::ThemeForest => self.with_app(|a| {
                a.update_settings(|s| s.color_theme = crate::settings::ColorTheme::Forest);
            }),
            Cmd::ThemeRose => self.with_app(|a| {
                a.update_settings(|s| s.color_theme = crate::settings::ColorTheme::Rose);
            }),
            Cmd::ZoomIn => self.with_app(|a| a.zoom_in(Some(self))),
            Cmd::ZoomOut => self.with_app(|a| a.zoom_out(Some(self))),
            Cmd::ZoomReset => self.with_app(|a| a.zoom_reset(Some(self))),
            Cmd::ZynkSend => self.hand_to_zynk(crate::zynk::Mode::Send),
            Cmd::ZynkShare => self.hand_to_zynk(crate::zynk::Mode::Share),
            Cmd::Discord => {
                self.with_app(|a| a.open_link(baler_core::links::DISCORD, Some(self)));
            }
            Cmd::GetZynk => self.with_app(|a| a.open_companion_app("zynk", Some(self))),
            Cmd::GetPagebara => self.with_app(|a| a.open_companion_app("pagebara", Some(self))),
            Cmd::GetSpecular => self.with_app(|a| a.open_companion_app("specular", Some(self))),
        }
    }

    // ---- Refreshing the UI ----

    pub(crate) fn refresh_browse(self: &Rc<Self>) {
        let browse = self.ui.global::<Browse>();
        let (can_back, can_forward, unsafe_paths, info) = self
            .with_session(|s| {
                (
                    !s.back.is_empty(),
                    !s.forward.is_empty(),
                    s.unsafe_paths.clone(),
                    s.info(),
                )
            })
            .unwrap_or_default();
        browse.set_can_back(can_back);
        browse.set_can_forward(can_forward);
        browse.set_unsafe_count(unsafe_paths.len() as i32);
        browse.set_unsafe_tooltip(
            unsafe_paths
                .iter()
                .map(|u| format!("{} ({})", u.path, u.reason))
                .collect::<Vec<_>>()
                .join("\n")
                .into(),
        );
        browse.set_editable(info.editable);
        browse.set_read_only_reason(info.read_only.clone().unwrap_or_default().into());
        browse.set_charset(info.name_charset.clone().unwrap_or_default().into());
        browse.set_comment_editable(info.comment_editable);
        browse.set_has_recovery(
            self.with_session(|s| s.recovery.is_some())
                .unwrap_or_default(),
        );
        let (sort, descending) = self.model.sort();
        browse.set_sort_column(sort.index());
        browse.set_sort_descending(descending);
        self.refresh_crumbs();
        self.refresh_tree();
        self.selection_changed();
        crate::macos_menu::schedule_sync();
    }

    fn refresh_crumbs(&self) {
        let Some((place, infos)) = self.with_session(|s| (s.place.clone(), s.infos.clone())) else {
            return;
        };
        let mut crumbs = Vec::new();
        let mut places = Vec::new();
        let mut push = |label: String, tag: String, is_arc: bool, place: Option<Place>| {
            crumbs.push(Crumb {
                label: label.into(),
                tag: tag.into(),
                is_arc,
            });
            places.push(place);
        };
        // The path starts at the archive: the folder it is in is not a place to go here.
        let archive = &place.loc.archive;
        let mut loc = Location::new(archive.clone());
        let tag_of = |loc: &Location, name: &str| {
            infos
                .get(loc)
                .map(|i| i.format.clone())
                .filter(|t| !t.is_empty())
                .unwrap_or_else(|| app::format_tag(name))
        };
        push(
            loc.archive_name(),
            tag_of(&loc, &loc.archive_name()),
            true,
            Some(Place::root(loc.clone())),
        );
        let dirs_in =
            |loc: &Location,
             dir: &str,
             push: &mut dyn FnMut(String, String, bool, Option<Place>)| {
                let mut prefix = String::new();
                for part in dir.split('/').filter(|p| !p.is_empty()) {
                    if !prefix.is_empty() {
                        prefix.push('/');
                    }
                    prefix.push_str(part);
                    push(
                        part.to_owned(),
                        String::new(),
                        false,
                        Some(Place {
                            loc: loc.clone(),
                            dir: prefix.clone(),
                        }),
                    );
                }
            };
        for nested in &place.loc.nested {
            let (dir, name) = nested.rsplit_once('/').unwrap_or(("", nested));
            dirs_in(&loc, dir, &mut push);
            loc = loc.join(nested);
            push(
                name.to_owned(),
                tag_of(&loc, name),
                true,
                Some(Place::root(loc.clone())),
            );
        }
        dirs_in(&loc, &place.dir, &mut push);
        self.ui
            .global::<Browse>()
            .set_crumbs(ModelRc::new(VecModel::from(crumbs)));
        *self.crumb_places.borrow_mut() = places;
    }

    pub(crate) fn refresh_tree(&self) {
        let rows = self
            .with_session(|s| {
                s.tree
                    .rows()
                    .iter()
                    .map(|r| TreeRow {
                        label: r.node.label.as_str().into(),
                        depth: r.depth as i32,
                        kind: if r.node.is_archive { 2 } else { 0 },
                        expandable: r.node.expandable,
                        expanded: r.expanded,
                        current: r.node.place == s.place,
                    })
                    .collect::<Vec<_>>()
            })
            .unwrap_or_default();
        self.ui
            .global::<Browse>()
            .set_tree(ModelRc::new(VecModel::from(rows)));
    }

    fn selection_changed_quiet(&self) {
        let current = self.model.current_row().map_or(-1, |r| r as i32);
        self.ui.global::<Browse>().set_current(current);
    }

    pub(crate) fn selection_changed(self: &Rc<Self>) {
        self.selection_changed_quiet();
        self.refresh_counts();
        self.refresh_inspector();
    }

    fn refresh_counts(&self) {
        let browse = self.ui.global::<Browse>();
        let selected = self.model.selected();
        let shown = self.model.row_count();
        let total = self.model.len_all();
        let text = if selected.len() > 1 {
            let size: u64 = selected.iter().map(|e| e.size).sum();
            t!(
                "{} of {} selected · {}",
                format::count(selected.len() as u64),
                format::items(shown as u64),
                format::size(size)
            )
        } else if self.searching.get() {
            let more = if total >= SEARCH_LIMIT { "+" } else { "" };
            tn!(
                "{} match in the whole archive",
                "{} matches in the whole archive",
                total as u64,
                format!("{}{more}", format::count(total as u64))
            )
        } else {
            let entries = self.model.entries();
            let size: u64 = entries.iter().map(|e| e.size).sum();
            let mut text = format!("{} · {}", format::items(total as u64), format::size(size));
            if entries.iter().any(|e| e.packed.is_some()) {
                let packed: u64 = entries.iter().map(|e| e.packed.unwrap_or(e.size)).sum();
                text.push_str(&t!(", packed to {}", format::size(packed)));
            }
            if shown != total {
                text = t!("{} of {}", format::count(shown as u64), text);
            }
            text
        };
        browse.set_counts(text.into());
        let query = browse.get_query();
        browse.set_empty_text(
            if query.is_empty() || query.starts_with('>') {
                t!("This folder is empty")
            } else if browse.get_search_all() {
                t!("Nothing in this archive matches “{}”", query)
            } else {
                t!("Nothing here matches “{}”", query)
            }
            .into(),
        );
    }

    fn check_state(&self, path: &str, entry: &Entry) -> (i32, String) {
        let place = self.session_place();
        let report = self
            .with_session(|s| s.tested.get(&place.loc).cloned())
            .flatten();
        if let Some(report) = report {
            if let Some((_, why)) = report
                .failed
                .iter()
                .find(|(p, _)| p == path || p.starts_with(&format!("{path}/")))
            {
                return (3, t!("Damaged · {}", why));
            }
            // Formats without per-entry checksums (tar, cpio, CHM...) only show that the
            // data decoded cleanly; do not claim more.
            return if entry.crc32.is_some() {
                (2, t!("Intact · checksum verified"))
            } else {
                (2, t!("Read without errors · no checksum to verify"))
            };
        }
        if entry.encrypted {
            return (4, t!("Encrypted · needs the password to read"));
        }
        if entry.crc32.is_some() {
            return (1, t!("Checksum stored · Test to verify it"));
        }
        (0, String::new())
    }

    pub(crate) fn refresh_inspector(self: &Rc<Self>) {
        let dates = Dates::new();
        let selected = self.model.selected();
        let browse = self.ui.global::<Browse>();
        let place = self.session_place();
        let info = self.current_info();
        // The comment shown: the entry's own, else the archive's.
        let mut comment = info.comment.clone().unwrap_or_default();
        let mut of_entry = false;
        let inspector = if selected.len() > 1 {
            let size: u64 = selected.iter().map(|e| e.size).sum();
            let count = |k: EntryKind| selected.iter().filter(|e| e.kind == k).count() as u64;
            let mut details = vec![detail(&t!("Files"), format::count(count(EntryKind::File)))];
            if count(EntryKind::Dir) > 0 {
                details.push(detail(&t!("Folders"), format::count(count(EntryKind::Dir))));
            }
            if count(EntryKind::Archive) > 0 {
                details.push(detail(
                    &t!("Archives"),
                    format::count(count(EntryKind::Archive)),
                ));
            }
            Inspector {
                visible: true,
                multi: true,
                name: tn!(
                    "{} item selected",
                    "{} items selected",
                    selected.len() as u64,
                    format::count(selected.len() as u64)
                )
                .into(),
                kind_line: t!("{} in total", format::size(size)).into(),
                kind: 0,
                details: ModelRc::new(VecModel::from(details)),
                ..Inspector::default()
            }
        } else if let Some(entry) = self.model.current() {
            if let Some(c) = &entry.comment {
                comment.clone_from(c);
                of_entry = true;
            }
            self.entry_inspector(&entry, &dates)
        } else {
            self.folder_inspector(&place)
        };
        browse.set_inspector(inspector);
        browse.set_comment(comment.into());
        browse.set_comment_editable(info.comment_editable && !of_entry);
        let single = (selected.len() <= 1)
            .then(|| self.model.current())
            .flatten();
        if browse.get_preview_open() {
            self.load_pane(single.as_ref());
        } else if let Some(entry) = single
            && entry.kind == EntryKind::File
            && !entry.encrypted
            && !format::is_known_binary_extension(&entry.name)
        {
            self.load_preview(&place, &entry);
        } else {
            // Cancel any in-flight head preview from the previous selection so a stale
            // callback can never overwrite this entry's inspector.
            self.preview_gen.set(self.preview_gen.get() + 1);
        }
    }

    fn entry_inspector(&self, e: &Entry, dates: &Dates) -> Inspector {
        let path = self.entry_path(e);
        let (check, check_text) = if e.kind == EntryKind::Dir {
            (0, String::new())
        } else {
            self.check_state(&path, e)
        };
        let mut details = Vec::new();
        if e.path.is_some() {
            let folder = path.rsplit_once('/').map_or("/", |(d, _)| d);
            details.push(detail(&t!("Folder"), folder.to_owned()));
        }
        if e.kind != EntryKind::Dir {
            match (e.packed, e.method.as_deref()) {
                (Some(p), method) => {
                    let method = method.map_or_default(|m| format!(" · {m}"));
                    details.push(detail(
                        &t!("Packed"),
                        format!("{}{method}", format::size(p)),
                    ));
                }
                // Solid blocks have no packed size per entry; the method still says a lot.
                (None, Some(method)) => details.push(detail(&t!("Method"), method.to_owned())),
                (None, None) => {}
            }
        }
        if e.kind == EntryKind::Dir && e.size > 0 {
            details.push(detail(&t!("Size"), format::size(e.size)));
        }
        if e.modified.is_some() {
            details.push(detail(&t!("Modified"), dates.full(e.modified)));
        }
        if let Some(m) = e.mode {
            details.push(detail(&t!("Mode"), format::mode(m)));
        }
        if let Some(crc) = e.crc32 {
            details.push(detail("CRC-32", format!("{crc:08x}")));
        }
        let (kind_line, note) = match e.kind {
            EntryKind::Dir => (format::meta(e), t!("A folder. Press Enter to open it.")),
            EntryKind::Archive => (
                format!("{} · {}", format::kind_long(e), format::size(e.size)),
                t!("An archive inside this one. Open it like a folder."),
            ),
            EntryKind::File if e.encrypted => (
                format!("{} · {}", format::type_long(&e.name), format::size(e.size)),
                t!("Encrypted. The preview needs the password."),
            ),
            // Only reserve the text preview box immediately for known text extensions; binary
            // and unknown files stay steady without flickering a 164px "Loading preview…" box
            // above the details block and snapping it back up once read_head returns.
            EntryKind::File if format::is_text_extension(&e.name) => (
                format!("{} · {}", format::type_long(&e.name), format::size(e.size)),
                t!("Loading preview…"),
            ),
            EntryKind::File => (
                format!("{} · {}", format::type_long(&e.name), format::size(e.size)),
                String::new(),
            ),
        };
        Inspector {
            visible: true,
            multi: false,
            name: e.name.as_str().into(),
            kind_line: kind_line.into(),
            kind: kind_index(e.kind),
            preview: ModelRc::default(),
            preview_note: note.into(),
            preview_hex: false,
            check,
            check_text: check_text.into(),
            details: ModelRc::new(VecModel::from(details)),
            mac_hidden: 0,
            open_label: t!("Open").into(),
        }
    }

    fn folder_inspector(&self, place: &Place) -> Inspector {
        let entries = self.model.entries();
        let info = self.current_info();
        let size: u64 = entries.iter().map(|e| e.size).sum();
        let at_root = place.dir.is_empty();
        let tested = self
            .with_session(|s| s.tested.get(&place.loc).cloned())
            .flatten();
        let (check, check_text) = match &tested {
            Some(r) if r.failed.is_empty() => {
                (2, t!("Intact · {} checked", format::items(r.checked)))
            }
            Some(r) => (3, t!("{} damaged", format::items(r.failed.len() as u64))),
            None if at_root && info.has_checksums => (1, t!("Not tested yet · Test to verify")),
            None => (0, String::new()),
        };
        let mut details = vec![
            detail(&t!("Contains"), format::items(entries.len() as u64)),
            detail(&t!("Size"), format::size(size)),
        ];
        if at_root && info.packed > 0 {
            details.push(detail(&t!("Packed"), format::size(info.packed)));
            details.push(detail(&t!("Entries"), format::count(info.entries)));
        }
        if let Some(charset) = &info.name_charset {
            details.push(detail(&t!("Names"), charset.clone()));
        }
        Inspector {
            visible: true,
            multi: true,
            name: place.label().into(),
            kind_line: if at_root {
                t!("{} archive", info.format)
            } else {
                t!("Folder")
            }
            .into(),
            kind: if at_root { 2 } else { 0 },
            check,
            check_text: check_text.into(),
            details: ModelRc::new(VecModel::from(details)),
            mac_hidden: if at_root {
                i32::try_from(info.mac_metadata).unwrap_or(i32::MAX)
            } else {
                0
            },
            ..Inspector::default()
        }
    }

    fn load_preview(self: &Rc<Self>, place: &Place, entry: &Entry) {
        let Some(app) = self.app() else { return };
        let generation = self.preview_gen.get() + 1;
        self.preview_gen.set(generation);
        let backend = Arc::clone(&app.backend);
        let loc = place.loc.clone();
        let path = self.entry_path(entry);
        let name = entry.name.clone();
        let common = format::is_common_extension(&name);
        let this = Rc::downgrade(self);
        task::run(
            move || {
                backend
                    .read_head(&loc, &path, preview::HEAD_BYTES)
                    .map(|bytes| (preview::render(&name, &bytes), preview::is_binary(&bytes)))
            },
            move |result| {
                let Some(c) = this.upgrade() else { return };
                if c.preview_gen.get() != generation {
                    return;
                }
                let browse = c.ui.global::<Browse>();
                let mut inspector = browse.get_inspector();
                match result {
                    Ok((lines, _)) if lines.is_empty() => {
                        inspector.preview_note = t!("Empty file").into();
                    }
                    Ok((_, true)) if common => {
                        // Common file extensions do not show a `First bytes (hex)` dump in the
                        // inspector; leave the details block clean.
                        inspector.preview = ModelRc::default();
                        inspector.preview_note = "".into();
                        inspector.preview_hex = false;
                    }
                    Ok((lines, binary)) => {
                        inspector.preview = preview_model(lines);
                        inspector.preview_note = "".into();
                        inspector.preview_hex = binary;
                    }
                    Err(e) => {
                        inspector.preview_note = t!("No preview: {}", i18n::error(&e)).into();
                    }
                }
                browse.set_inspector(inspector);
            },
        );
    }

    // ---- Opening dialogs ----

    pub(crate) fn open_dialog(self: &Rc<Self>) {
        let this = Rc::downgrade(self);
        dialogs::pick_archive(move |path| {
            if let (Some(c), Some(path)) = (this.upgrade(), path)
                && let Some(app) = c.app()
            {
                app.open_path(Some(&c), &path);
            }
        });
    }

    pub(crate) fn new_archive_dialog(self: &Rc<Self>) {
        #[cfg(target_os = "macos")]
        {
            let this = Rc::downgrade(self);
            dialogs::pick_files_or_folders(
                &t!("Choose files or folders to compress"),
                move |items| {
                    if let Some(c) = this.upgrade()
                        && !items.is_empty()
                    {
                        c.start_create(items);
                    }
                },
            );
        }
        #[cfg(not(target_os = "macos"))]
        {
            self.ui.global::<AppGlobal>().set_picking_new_inputs(true);
        }
    }

    pub(crate) fn new_archive_files_dialog(self: &Rc<Self>) {
        let this = Rc::downgrade(self);
        dialogs::pick_files(&t!("Choose files to compress"), move |files| {
            if let Some(c) = this.upgrade()
                && !files.is_empty()
            {
                c.start_create(files);
            }
        });
    }

    pub(crate) fn new_archive_folders_dialog(self: &Rc<Self>) {
        let this = Rc::downgrade(self);
        dialogs::pick_folders(&t!("Choose folders to compress"), move |folders| {
            if let Some(c) = this.upgrade()
                && !folders.is_empty()
            {
                c.start_create(folders);
            }
        });
    }

    // ---- Actions ----

    pub(crate) fn selected_paths(&self) -> (Vec<String>, String) {
        let place = self.session_place();
        let selected = self.model.selected();
        let what = match selected.as_slice() {
            [] => place.loc.name(),
            [one] => one.name.clone(),
            many => format::items(many.len() as u64),
        };
        (selected.iter().map(|e| self.entry_path(e)).collect(), what)
    }

    /// "Extract here": a single item (the selection's, or the archive's only top-level one)
    /// lands next to the archive; several go into a folder named after the archive. Nothing
    /// is overwritten: a taken name gets " (2)".
    pub(crate) fn extract_here(self: &Rc<Self>) {
        let Some(app) = self.app() else { return };
        let place = self.session_place();
        let parent = place
            .loc
            .archive
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .map_or_else(|| PathBuf::from("."), Path::to_path_buf);
        let name = place.loc.name();
        let stem = actions::archive_stem(&name).to_owned();
        let exists = |p: &Path| std::fs::symlink_metadata(p).is_ok();
        let staging = actions::staging_dir(&parent, &stem, &exists);
        let (paths, what) = self.selected_paths();
        let Some(ctx) = self.begin_job(&t!("Extracting {} next to the archive", what)) else {
            return;
        };
        crate::crash::note("extract here");
        let request = ExtractRequest {
            location: place.loc.clone(),
            paths,
            destination: staging.clone(),
        };
        let backend = Arc::clone(&app.backend);
        let this = Rc::downgrade(self);
        task::run(
            move || {
                let done = backend.extract(&request, &ctx);
                let landed = match &done {
                    Ok(_) if staging.exists() => {
                        actions::promote(&staging, &parent, &stem).map(Some)
                    }
                    // The mock backend writes nothing.
                    Ok(_) | Err(_) => Ok(None),
                };
                if done.is_err() || landed.is_err() {
                    let _ = std::fs::remove_dir_all(&staging);
                }
                (done, landed)
            },
            move |(done, landed)| {
                let Some(c) = this.upgrade() else { return };
                c.end_job();
                match (done, landed) {
                    (Ok(s), Ok(landed)) => {
                        let at = landed
                            .as_deref()
                            .and_then(Path::file_name)
                            .map_or_else(String::new, |n| n.to_string_lossy().into_owned());
                        let mut text = if at.is_empty() {
                            t!("Extracted {}", format::items(s.files))
                        } else {
                            t!("Extracted {} to {}", format::items(s.files), at)
                        };
                        if s.skipped_unsafe > 0 {
                            text.push_str(&t!(
                                ", skipped {} unsafe",
                                format::count(s.skipped_unsafe)
                            ));
                        }
                        let open_after = c.app().is_some_and(|a| a.settings().open_after_extract);
                        match landed {
                            Some(path) => {
                                if open_after {
                                    let _ = if path.is_dir() {
                                        crate::system::open_path(&path)
                                    } else {
                                        crate::system::reveal(&path)
                                    };
                                }
                                c.message_about(&text, path, false);
                            }
                            None => c.message(&text, false),
                        }
                    }
                    (Ok(_), Err(e)) => c.message(&t!("Extraction failed: {}", e), true),
                    (Err(BackendError::Cancelled), _) => {
                        c.message(&t!("Extraction cancelled"), false);
                    }
                    (Err(BackendError::PasswordRequired { wrong }), _) => {
                        c.ask_password(place.loc, wrong, Box::new(Self::extract_here));
                    }
                    (Err(e), _) => c.message(&t!("Extraction failed: {}", i18n::error(&e)), true),
                }
            },
        );
    }

    pub(crate) fn extract_to_dialog(self: &Rc<Self>) {
        let start = self
            .session_place()
            .loc
            .archive
            .parent()
            .map(Path::to_path_buf);
        let this = Rc::downgrade(self);
        dialogs::pick_folder(&t!("Extract to"), start.as_deref(), move |dest| {
            if let (Some(c), Some(dest)) = (this.upgrade(), dest) {
                c.extract(dest);
            }
        });
    }

    fn extract(self: &Rc<Self>, dest: PathBuf) {
        let Some(app) = self.app() else { return };
        let (paths, what) = self.selected_paths();
        let folder = dest.file_name().map_or_else(
            || dest.display().to_string(),
            |n| n.to_string_lossy().into_owned(),
        );
        let Some(ctx) = self.begin_job(&t!("Extracting {} to {}", what, folder)) else {
            return;
        };
        crate::crash::note("extract to");
        let request = ExtractRequest {
            location: self.session_place().loc,
            paths,
            destination: dest.clone(),
        };
        let backend = Arc::clone(&app.backend);
        let this = Rc::downgrade(self);
        let location = request.location.clone();
        task::run(
            move || backend.extract(&request, &ctx),
            move |result| {
                let Some(c) = this.upgrade() else { return };
                c.end_job();
                match result {
                    Ok(s) => {
                        let mut text = t!("Extracted {} to {}", format::items(s.files), folder);
                        if s.skipped_unsafe > 0 {
                            let _ = write!(
                                text,
                                "{}",
                                t!(", skipped {} unsafe", format::count(s.skipped_unsafe))
                            );
                        }
                        if c.app().is_some_and(|a| a.settings().open_after_extract) {
                            let _ = crate::system::open_path(&dest);
                        }
                        c.message_about(&text, dest, true);
                    }
                    Err(BackendError::Cancelled) => c.message(&t!("Extraction cancelled"), false),
                    Err(BackendError::PasswordRequired { wrong }) => {
                        c.ask_password(location, wrong, Box::new(move |c| c.extract(dest)));
                    }
                    Err(e) => c.message(&t!("Extraction failed: {}", i18n::error(&e)), true),
                }
            },
        );
    }

    /// Extracts the selection to a scratch folder and puts the files on the clipboard, to
    /// paste into a file manager (the stand-in for dragging entries out).
    pub(crate) fn copy_selected(self: &Rc<Self>) {
        let Some(app) = self.app() else { return };
        let (paths, what) = self.selected_paths();
        let Some(ctx) = self.begin_job(&t!("Copying {}", what)) else {
            return;
        };
        let dest = crate::clipboard::scratch_dir();
        let request = ExtractRequest {
            location: self.session_place().loc,
            paths,
            destination: dest.clone(),
        };
        let backend = Arc::clone(&app.backend);
        let this = Rc::downgrade(self);
        let location = request.location.clone();
        task::run(
            move || backend.extract(&request, &ctx),
            move |result| {
                let Some(c) = this.upgrade() else { return };
                c.end_job();
                match result.map(|_| crate::clipboard::put_files(&dest)) {
                    Ok(Ok(n)) => c.message(
                        &t!(
                            "Copied {}; paste them in a file manager",
                            format::items(n as u64)
                        ),
                        false,
                    ),
                    Ok(Err(e)) => c.message(&t!("Could not use the clipboard: {}", e), true),
                    Err(BackendError::Cancelled) => c.message(&t!("Copy cancelled"), false),
                    Err(BackendError::PasswordRequired { wrong }) => {
                        c.ask_password(location, wrong, Box::new(Self::copy_selected));
                    }
                    Err(e) => c.message(&t!("Copy failed: {}", i18n::error(&e)), true),
                }
            },
        );
    }

    pub(crate) fn test_archive(self: &Rc<Self>) {
        let Some(app) = self.app() else { return };
        let loc = self.session_place().loc;
        let Some(ctx) = self.begin_job(&t!("Testing {}", loc.name())) else {
            return;
        };
        crate::crash::note("test archive");
        let backend = Arc::clone(&app.backend);
        let this = Rc::downgrade(self);
        let target = loc.clone();
        task::run(
            move || backend.test(&target, &ctx),
            move |result| {
                let Some(c) = this.upgrade() else { return };
                c.end_job();
                match result {
                    Ok(report) => {
                        let text = if report.failed.is_empty() {
                            tn!(
                                "The {} item is intact",
                                "All {} items are intact",
                                report.checked,
                                format::count(report.checked)
                            )
                        } else {
                            t!(
                                "{} of {} are damaged",
                                format::count(report.failed.len() as u64),
                                format::items(report.checked)
                            )
                        };
                        c.message(&text, !report.failed.is_empty());
                        c.with_session(|s| s.tested.insert(loc, report));
                        c.refresh_inspector();
                    }
                    Err(BackendError::Cancelled) => c.message(&t!("Test cancelled"), false),
                    Err(BackendError::PasswordRequired { wrong }) => {
                        c.ask_password(loc, wrong, Box::new(Self::test_archive));
                    }
                    Err(e) => c.message(&t!("Test failed: {}", i18n::error(&e)), true),
                }
            },
        );
    }

    /// Says why the archive can't be changed.
    pub(crate) fn read_only_message(&self) {
        let why = self.current_info().read_only.unwrap_or_default();
        self.message(&t!("This archive can't be changed. {}", why), true);
    }

    pub(crate) fn add_dialog(self: &Rc<Self>) {
        if !self.current_info().editable {
            self.read_only_message();
            return;
        }
        let this = Rc::downgrade(self);
        #[cfg(target_os = "macos")]
        dialogs::pick_files_or_folders(&t!("Add to the archive"), move |files| {
            if let Some(c) = this.upgrade()
                && !files.is_empty()
            {
                c.add_files(files);
            }
        });
        #[cfg(not(target_os = "macos"))]
        dialogs::pick_files(&t!("Add to the archive"), move |files| {
            if let Some(c) = this.upgrade()
                && !files.is_empty()
            {
                c.add_files(files);
            }
        });
    }

    pub(crate) fn add_folders_dialog(self: &Rc<Self>) {
        if !self.current_info().editable {
            self.read_only_message();
            return;
        }
        let this = Rc::downgrade(self);
        dialogs::pick_folders(&t!("Add folders to the archive"), move |folders| {
            if let Some(c) = this.upgrade()
                && !folders.is_empty()
            {
                c.add_files(folders);
            }
        });
    }

    pub(crate) fn add_files(self: &Rc<Self>, files: Vec<PathBuf>) {
        let Some(app) = self.app() else { return };
        let place = self.session_place();
        let Some(ctx) = self.begin_job(&t!(
            "Adding {} to {}",
            format::items(files.len() as u64),
            place.label()
        )) else {
            return;
        };
        crate::crash::note("add files");
        let backend = Arc::clone(&app.backend);
        let this = Rc::downgrade(self);
        let focus = files
            .first()
            .and_then(|f| f.file_name())
            .map(|n| n.to_string_lossy().into_owned());
        task::run(
            move || backend.add(&place.loc, &place.dir, &files, &ctx),
            move |result| {
                let Some(c) = this.upgrade() else { return };
                c.end_job();
                match result {
                    Ok(()) => c.reload(focus),
                    Err(BackendError::Cancelled) => c.message(&t!("Adding cancelled"), false),
                    Err(e) => c.message(&t!("Couldn't add: {}", i18n::error(&e)), true),
                }
            },
        );
    }

    pub(crate) fn delete_selected(self: &Rc<Self>) {
        if !self.current_info().editable {
            self.read_only_message();
            return;
        }
        let (paths, what) = self.selected_paths();
        if paths.is_empty() {
            return;
        }
        let place = self.session_place();
        let confirm = self.app().is_none_or(|a| a.settings().confirm_delete);
        let title = t!("Delete {} from {}?", what, place.loc.name());
        let run = move |c: &Rc<Self>| {
            let Some(app) = c.app() else { return };
            let Some(ctx) = c.begin_job(&t!("Deleting {}", what)) else {
                return;
            };
            crate::crash::note("delete entries");
            let backend = Arc::clone(&app.backend);
            let this = Rc::downgrade(c);
            task::run(
                move || backend.delete(&place.loc, &paths, &ctx),
                move |result| {
                    let Some(c) = this.upgrade() else { return };
                    c.end_job();
                    match result {
                        Ok(()) => c.reload(None),
                        Err(BackendError::Cancelled) => {
                            c.message(&t!("Delete cancelled"), false);
                        }
                        Err(e) => c.message(&t!("Couldn't delete: {}", i18n::error(&e)), true),
                    }
                },
            );
        };
        if confirm {
            self.ask_confirm(
                &title,
                &t!("The archive is rewritten without it. This can't be undone."),
                &t!("Delete"),
                Box::new(run),
            );
        } else {
            run(self);
        }
    }

    /// Hands the currently open archive to Zynk (Send or Share link), or shows the Zynk
    /// install offer if Zynk is not installed yet.
    pub(crate) fn hand_to_zynk(self: &Rc<Self>, mode: crate::zynk::Mode) {
        let archive = self.session_place().loc.archive;
        if archive.as_os_str().is_empty() {
            return;
        }
        let this = Rc::downgrade(self);
        self.message(&t!("Opening Zynk…"), false);
        task::run(
            move || {
                if let Err(why) = crate::zynk::available(mode) {
                    return Err(Ok(why));
                }
                crate::zynk::hand_over(mode, &[archive]).map_err(Err)
            },
            move |result| {
                let Some(c) = this.upgrade() else { return };
                match result {
                    Ok(()) => c.message("", false),
                    Err(Ok(crate::zynk::Unavailable::NotFound)) => {
                        c.message("", false);
                        let ui = c.ui.global::<AppGlobal>();
                        ui.set_zynk_offer_share(mode == crate::zynk::Mode::Share);
                        ui.set_zynk_offer_hint(crate::zynk::install_hint().into());
                        ui.set_zynk_offer(true);
                    }
                    #[cfg(windows)]
                    Err(Ok(crate::zynk::Unavailable::OldWindows)) => {
                        c.message(
                            &t!(
                                "Sending files with Zynk requires Windows 10 version 2004 or newer"
                            ),
                            true,
                        );
                    }
                    Err(Err(e)) => {
                        c.message(&t!("Couldn't open Zynk: {}", e), true);
                    }
                }
            },
        );
    }

    pub(crate) fn rename_current(&self) {
        if !self.current_info().editable {
            self.read_only_message();
            return;
        }
        let Some(entry) = self.model.current() else {
            return;
        };
        let app = self.ui.global::<AppGlobal>();
        app.set_rename_text(entry.name.as_str().into());
        app.set_renaming(true);
        *self.rename_path.borrow_mut() = Some(self.entry_path(&entry));
    }

    pub(crate) fn rename_accepted(self: &Rc<Self>, new_name: &str) {
        self.ui.global::<AppGlobal>().set_renaming(false);
        let Some(path) = self.rename_path.borrow_mut().take() else {
            return;
        };
        let Some(app) = self.app() else { return };
        let backend = Arc::clone(&app.backend);
        let loc = self.session_place().loc;
        let name = new_name.trim().to_owned();
        let this = Rc::downgrade(self);
        crate::crash::note("rename entry");
        task::run(
            {
                let name = name.clone();
                move || backend.rename(&loc, &path, &name)
            },
            move |result| {
                let Some(c) = this.upgrade() else { return };
                match result {
                    Ok(()) => c.reload(Some(name)),
                    Err(e) => c.message(&t!("Couldn't rename: {}", i18n::error(&e)), true),
                }
            },
        );
    }
}
