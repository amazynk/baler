//! Edit in place: a file opened from an archive is extracted to a private temp folder and
//! handed to its default application. Its modification time and size are polled; once they
//! change, a bar offers to write it back ("report.docx changed — Update archive / Discard"),
//! which replaces the entry through the engine's editor (nested archives included, where
//! the engine can rewrite them; read-only formats are refused with their reason). The temp
//! folders go when the window closes.

use std::{
    path::{Path, PathBuf},
    rc::Rc,
    sync::Arc,
    time::{Duration, SystemTime},
};

use baler_gui_ui::Browse;
use slint::ComponentHandle;

use crate::{
    backend::{BackendError, Entry, ExtractRequest, Location},
    i18n, t, task,
    window::WindowCtl,
};

/// How often opened files are checked for changes.
const POLL: Duration = Duration::from_secs(1);

type Stamp = Option<(SystemTime, u64)>;

fn stamp(path: &Path) -> Stamp {
    let m = std::fs::metadata(path).ok()?;
    Some((m.modified().ok()?, m.len()))
}

/// A file opened from an archive.
#[derive(Debug)]
pub struct Opened {
    /// The extracted copy.
    pub file: PathBuf,
    pub name: String,
    pub location: Location,
    /// Its path inside the archive at `location`.
    pub entry: String,
    /// What the copy looked like when last in sync with the archive.
    pub synced: Stamp,
    /// Removed (with the copy) when this is dropped.
    _dir: tempfile::TempDir,
}

/// The archive folder an entry path is in (`""` for the top level).
#[must_use]
pub fn folder_of(entry: &str) -> &str {
    entry.rsplit_once('/').map_or("", |(dir, _)| dir)
}

impl WindowCtl {
    /// Extracts one file to a private temporary folder, opens it with the desktop's
    /// default application, and starts watching it for changes.
    pub(crate) fn open_file(self: &Rc<Self>, entry: &Entry) {
        let Some(app) = self.app() else { return };
        let place = self.session_place();
        let path = self.entry_path(entry);
        // An open copy of the same entry is reused (and re-opened).
        let existing = self
            .opened
            .borrow()
            .iter()
            .find(|o| o.location == place.loc && o.entry == path)
            .map(|o| o.file.clone());
        if let Some(file) = existing {
            if let Err(e) = crate::system::open_path(&file) {
                self.message(&t!("Couldn't open it: {}", e), true);
            }
            return;
        }
        // `baler-gui-` marks it as scratch, where the backend may overwrite.
        let dir = match tempfile::Builder::new().prefix("baler-gui-open-").tempdir() {
            Ok(d) => d,
            Err(e) => {
                self.message(&t!("Couldn't open it: {}", e), true);
                return;
            }
        };
        let Some(ctx) = self.begin_job(&t!("Opening {}", entry.name)) else {
            return;
        };
        crate::crash::note("open file from archive");
        let request = ExtractRequest {
            location: place.loc.clone(),
            paths: vec![path.clone()],
            destination: dir.path().to_path_buf(),
        };
        let file = dir.path().join(&path);
        let name = entry.name.clone();
        let backend = Arc::clone(&app.backend);
        let this = Rc::downgrade(self);
        let again = entry.clone();
        let location = request.location.clone();
        task::run(
            move || backend.extract(&request, &ctx),
            move |result| {
                let Some(c) = this.upgrade() else { return };
                c.end_job();
                match result {
                    Ok(_) if file.exists() => {
                        if let Err(e) = crate::system::open_path(&file) {
                            c.message(&t!("Couldn't open it: {}", e), true);
                            return;
                        }
                        c.opened.borrow_mut().push(Opened {
                            synced: stamp(&file),
                            file,
                            name,
                            location,
                            entry: path,
                            _dir: dir,
                        });
                        c.start_watching();
                    }
                    Ok(_) => c.message(
                        &t!("Extracted, but the file isn't on disk (the demo backend writes nothing)"),
                        true,
                    ),
                    Err(BackendError::Cancelled) => {}
                    Err(BackendError::PasswordRequired { wrong }) => {
                        c.ask_password(location, wrong, Box::new(move |c| c.open_file(&again)));
                    }
                    Err(e) => c.message(&t!("Couldn't open it: {}", i18n::error(&e)), true),
                }
            },
        );
    }

    fn start_watching(self: &Rc<Self>) {
        if self.watch.running() {
            return;
        }
        let this = Rc::downgrade(self);
        self.watch.start(slint::TimerMode::Repeated, POLL, move || {
            if let Some(c) = this.upgrade() {
                c.poll_opened();
            }
        });
    }

    /// Looks for an opened file whose copy changed; offers the first one.
    fn poll_opened(&self) {
        if self.changed.get().is_some() {
            return;
        }
        let opened = self.opened.borrow();
        if opened.is_empty() {
            self.watch.stop();
            return;
        }
        let changed = opened.iter().position(|o| {
            let now = stamp(&o.file);
            now.is_some() && now != o.synced
        });
        if let Some(i) = changed {
            self.changed.set(Some(i));
            self.ui
                .global::<Browse>()
                .set_changed_file(opened[i].name.as_str().into());
        }
    }

    fn hide_changed_bar(&self) {
        self.changed.set(None);
        self.ui.global::<Browse>().set_changed_file("".into());
    }

    /// "Discard": keeps the archive as it is (later saves are offered again).
    pub(crate) fn discard_changed(&self) {
        if let Some(i) = self.changed.get()
            && let Some(o) = self.opened.borrow_mut().get_mut(i)
        {
            o.synced = stamp(&o.file);
        }
        self.hide_changed_bar();
    }

    /// "Update archive": puts the changed copy back in place of the entry.
    pub(crate) fn update_changed(self: &Rc<Self>) {
        let Some(i) = self.changed.get() else { return };
        let Some((file, name, location, entry, now)) = self.opened.borrow().get(i).map(|o| {
            (
                o.file.clone(),
                o.name.clone(),
                o.location.clone(),
                o.entry.clone(),
                stamp(&o.file),
            )
        }) else {
            self.hide_changed_bar();
            return;
        };
        let Some(app) = self.app() else { return };
        let Some(ctx) = self.begin_job(&t!("Updating {} in {}", name, location.name())) else {
            return;
        };
        crate::crash::note("update archive from edited file");
        let backend = Arc::clone(&app.backend);
        let this = Rc::downgrade(self);
        task::run(
            move || {
                // Read-only archives (RAR, split sets, inside unchangeable ones) say why.
                let info = backend.open(&location, None)?;
                if let Some(why) = info.read_only {
                    return Err(BackendError::Unsupported(why));
                }
                backend.add(&location, folder_of(&entry), &[file], &ctx)
            },
            move |result| {
                let Some(c) = this.upgrade() else { return };
                c.end_job();
                match result {
                    Ok(()) => {
                        if let Some(o) = c.opened.borrow_mut().get_mut(i) {
                            o.synced = now;
                        }
                        c.hide_changed_bar();
                        c.message(&t!("Updated {} in the archive", name), false);
                        c.reload(Some(name));
                    }
                    Err(BackendError::Cancelled) => c.message(&t!("Update cancelled"), false),
                    Err(BackendError::Unsupported(why)) => {
                        c.message(&t!("This archive can't be changed. {}", why), true);
                    }
                    Err(e) => c.message(
                        &t!("Couldn't update the archive: {}", i18n::error(&e)),
                        true,
                    ),
                }
            },
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn folders_of_entries() {
        assert_eq!(folder_of("report.docx"), "");
        assert_eq!(folder_of("docs/2026/report.docx"), "docs/2026");
    }

    #[test]
    fn stamps_change_with_content() {
        let dir = tempfile::tempdir().unwrap();
        let f = dir.path().join("a.txt");
        std::fs::write(&f, "one").unwrap();
        let before = stamp(&f);
        std::fs::write(&f, "one more").unwrap();
        assert_ne!(stamp(&f), before);
        assert_eq!(stamp(&dir.path().join("missing")), None);
    }
}
