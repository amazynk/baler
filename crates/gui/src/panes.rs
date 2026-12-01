//! The browse screen's side tools: the preview pane, the checksums dialog, the name-encoding
//! picker and the comment editor. Anything that reads archive data runs on a worker thread
//! and is cancelled when it is no longer wanted.

use std::{
    rc::Rc,
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicU64, Ordering::Relaxed},
    },
    time::Duration,
};

use baler_engine::Charset;
use baler_gui_ui::{App as AppGlobal, Browse, Detail, HashEntry, HashRow, PreviewData};
use slint::{ComponentHandle, ModelRc, SharedPixelBuffer, VecModel};

use crate::{
    backend::{BackendError, Entry, EntryKind, JobContext},
    browsing::preview_model,
    checksums::{self, ALGORITHMS, Computed, Sums},
    format, i18n,
    preview::{self, Pane},
    t, task,
    window::WindowCtl,
};

fn detail(label: String, value: String) -> Detail {
    Detail {
        label: label.into(),
        value: value.into(),
    }
}

impl WindowCtl {
    // ---- Preview pane ----

    /// F3, the toolbar button, or the pane's close button.
    pub(crate) fn preview_toggled(self: &Rc<Self>, on: bool) {
        self.with_app(|a| a.update_settings(|s| s.preview = on));
        if !on {
            self.cancel_pane();
        }
        self.refresh_inspector();
    }

    fn cancel_pane(&self) {
        if let Some(cancel) = self.preview_cancel.borrow_mut().take() {
            cancel.store(true, Relaxed);
        }
    }

    fn set_pane(&self, data: PreviewData) {
        self.ui.global::<Browse>().set_preview(data);
    }

    /// Shows `entry` in the preview pane: decoded on a worker thread, read at most
    /// [`preview::PANE_MAX_BYTES`], cancelled when the selection moves on.
    #[allow(clippy::too_many_lines)] // one flow: what to show, then decode off the UI thread
    pub(crate) fn load_pane(self: &Rc<Self>, entry: Option<&Entry>) {
        self.cancel_pane();
        let generation = self.pane_gen.get() + 1;
        self.pane_gen.set(generation);
        let Some(entry) = entry else {
            self.set_pane(PreviewData {
                kind: 0,
                note: t!("Select a file to preview it").into(),
                ..PreviewData::default()
            });
            return;
        };
        let title = entry.name.clone();
        let subtitle = format!(
            "{} · {}",
            format::kind_long(entry),
            format::size(entry.size)
        );
        let message = move |note: String| PreviewData {
            kind: 5,
            title: title.as_str().into(),
            subtitle: subtitle.as_str().into(),
            note: note.into(),
            ..PreviewData::default()
        };
        match entry.kind {
            EntryKind::Dir => {
                self.set_pane(PreviewData {
                    subtitle: format::meta(entry).into(),
                    ..message(t!("A folder. Press Enter to open it."))
                });
                return;
            }
            EntryKind::File if entry.encrypted => {
                self.set_pane(message(t!(
                    "Encrypted. Open the file to enter the password."
                )));
                return;
            }
            EntryKind::File
                if preview::is_image_name(&entry.name)
                    && entry.size > preview::PANE_MAX_BYTES as u64 =>
            {
                self.set_pane(message(t!(
                    "Too large to preview (over {})",
                    format::size(preview::PANE_MAX_BYTES as u64)
                )));
                return;
            }
            _ => {}
        }
        let Some(app) = self.app() else { return };
        self.set_pane(PreviewData {
            loading: true,
            ..message(String::new())
        });
        let cancel = Arc::new(AtomicBool::new(false));
        *self.preview_cancel.borrow_mut() = Some(Arc::clone(&cancel));
        let job = JobContext::new(Arc::clone(&cancel), |_| {});
        let backend = Arc::clone(&app.backend);
        let loc = self.session_place().loc;
        let path = self.entry_path(entry);
        let entry = entry.clone();
        let this = Rc::downgrade(self);
        task::run(
            move || -> Result<PaneResult, BackendError> {
                if entry.kind == EntryKind::Archive {
                    let info = backend.open(&loc.join(&path), None)?;
                    return Ok(PaneResult::Archive(info));
                }
                let bytes = backend.read_bytes(
                    &loc,
                    &path,
                    preview::pane_bytes(&entry.name, entry.size),
                    &job,
                )?;
                job.check()?;
                Ok(PaneResult::Pane(preview::pane(
                    &entry.name,
                    &bytes,
                    entry.size,
                )))
            },
            move |result| {
                let Some(c) = this.upgrade() else { return };
                if c.pane_gen.get() != generation {
                    return;
                }
                c.preview_cancel.borrow_mut().take();
                let data = match result {
                    Ok(PaneResult::Pane(pane)) => pane_data(pane, message(String::new())),
                    Ok(PaneResult::Archive(info)) => {
                        let mut details = vec![
                            detail(t!("Format"), info.format.clone()),
                            detail(t!("Entries"), format::count(info.entries)),
                            detail(t!("Size"), format::size(info.size)),
                            detail(t!("Packed"), format::size(info.packed)),
                        ];
                        if let Some(charset) = info.name_charset {
                            details.push(detail(t!("Names"), charset));
                        }
                        if let Some(comment) = info.comment {
                            details.push(detail(t!("Comment"), comment));
                        }
                        let note = info.read_only.map_or_else(
                            || t!("Press Enter to open it like a folder."),
                            |why| t!("Read-only: {}", why),
                        );
                        PreviewData {
                            kind: 4,
                            details: ModelRc::new(VecModel::from(details)),
                            ..message(note)
                        }
                    }
                    Err(BackendError::Cancelled) => return,
                    Err(BackendError::PasswordRequired { .. }) => {
                        message(t!("Encrypted. Open it to enter the password."))
                    }
                    Err(e) => message(t!("No preview: {}", i18n::error(&e))),
                };
                c.set_pane(data);
            },
        );
    }

    // ---- Checksums ----

    /// Computes the checksums of the selected files (or the one under the cursor).
    pub(crate) fn checksums(self: &Rc<Self>) {
        let Some(app) = self.app() else { return };
        let mut entries = self.model.selected();
        if entries.is_empty() {
            entries.extend(self.model.current());
        }
        let files: Vec<(Entry, String)> = entries
            .into_iter()
            .filter(|e| e.kind != EntryKind::Dir)
            .map(|e| {
                let path = self.entry_path(&e);
                (e, path)
            })
            .collect();
        let ui = self.ui.global::<AppGlobal>();
        if files.is_empty() {
            self.message(&t!("Select files to compute their checksums"), true);
            return;
        }
        crate::crash::note("checksums");
        if let Some(old) = self.sums_cancel.borrow_mut().take() {
            old.store(true, Relaxed);
        }
        let total: u64 = files.iter().map(|(e, _)| e.size).sum::<u64>().max(1);
        let done = Arc::new(AtomicU64::new(0));
        let cancel = Arc::new(AtomicBool::new(false));
        *self.sums_cancel.borrow_mut() = Some(Arc::clone(&cancel));
        self.sums.borrow_mut().clear();
        ui.set_sums(ModelRc::default());
        ui.set_sums_running(true);
        ui.set_sums_progress(0.0);
        ui.set_sums_status(tn_files(files.len(), total).into());
        ui.set_sums_open(true);
        {
            let weak = self.ui.as_weak();
            let done = Arc::clone(&done);
            self.sums_timer.start(
                slint::TimerMode::Repeated,
                Duration::from_millis(100),
                move || {
                    if let Some(ui) = weak.upgrade() {
                        let fraction = done.load(Relaxed) as f64 / total as f64;
                        ui.global::<AppGlobal>()
                            .set_sums_progress(fraction.min(1.0) as f32);
                    }
                },
            );
        }
        let backend = Arc::clone(&app.backend);
        let loc = self.session_place().loc;
        let job = JobContext::new(Arc::clone(&cancel), |_| {});
        let this = Rc::downgrade(self);
        task::run(
            move || {
                let mut out = Vec::new();
                for (entry, path) in files {
                    if job.is_cancelled() {
                        break;
                    }
                    let mut sums = Sums::new(Arc::clone(&done));
                    let result = backend
                        .stream(&loc, &path, &mut sums, &job)
                        .map(|_| sums.finish())
                        .map_err(|e| i18n::error(&e));
                    out.push(Computed {
                        name: entry.name,
                        path,
                        stored_crc: entry.crc32,
                        result,
                    });
                }
                (out, job.is_cancelled())
            },
            move |(computed, cancelled)| {
                let Some(c) = this.upgrade() else { return };
                c.sums_timer.stop();
                let ui = c.ui.global::<AppGlobal>();
                ui.set_sums_running(false);
                let mismatches = computed
                    .iter()
                    .filter(|x| x.crc_matches() == Some(false))
                    .count();
                let status = if cancelled {
                    t!("Cancelled")
                } else if mismatches > 0 {
                    t!(
                        "The stored CRC-32 differs for {}: the data is damaged",
                        format::items(mismatches as u64)
                    )
                } else {
                    format::items(computed.len() as u64)
                };
                ui.set_sums_status(status.into());
                ui.set_sums(ModelRc::new(VecModel::from(
                    computed.iter().map(hash_entry).collect::<Vec<_>>(),
                )));
                *c.sums.borrow_mut() = computed;
                c.sums_cancel.borrow_mut().take();
            },
        );
    }

    pub(crate) fn sums_cancel(&self) {
        if let Some(cancel) = self.sums_cancel.borrow().as_ref() {
            cancel.store(true, Relaxed);
        }
    }

    pub(crate) fn sums_close(&self) {
        self.sums_cancel();
        self.sums_timer.stop();
        self.ui.global::<AppGlobal>().set_sums_open(false);
    }

    pub(crate) fn sums_copy(&self) {
        let text = checksums::as_text(&self.sums.borrow());
        match crate::clipboard::put_text(&text) {
            Ok(()) => self.message(&t!("Checksums copied"), false),
            Err(e) => self.message(&t!("Could not use the clipboard: {}", e), true),
        }
    }

    // ---- Recovery data ----

    /// Checks the archive against its PAR2 recovery data; offers a repair if it is damaged.
    pub(crate) fn verify_recovery(self: &Rc<Self>) {
        let Some(par2) = self.with_session(|s| s.recovery.clone()).flatten() else {
            self.message(
                &t!("There is no recovery data (.par2) next to this archive"),
                true,
            );
            return;
        };
        let Some(app) = self.app() else { return };
        let name = self.session_place().loc.archive_name();
        let Some(ctx) = self.begin_job(&t!("Verifying {} with its recovery data", name)) else {
            return;
        };
        crate::crash::note("verify recovery data");
        let backend = Arc::clone(&app.backend);
        let this = Rc::downgrade(self);
        task::run(
            {
                let par2 = par2.clone();
                move || backend.verify_recovery(&par2, &ctx)
            },
            move |result| {
                let Some(c) = this.upgrade() else { return };
                c.end_job();
                match result {
                    Ok(check) if check.is_intact() => c.message(
                        &crate::tn!(
                            "Intact: the {} file checks out against the recovery data",
                            "Intact: all {} files check out against the recovery data",
                            check.files as u64,
                            check.files
                        ),
                        false,
                    ),
                    Ok(check) => c.offer_repair(par2, &check),
                    Err(BackendError::Cancelled) => c.message(&t!("Verification cancelled"), false),
                    Err(e) => c.message(&t!("Verification failed: {}", i18n::error(&e)), true),
                }
            },
        );
    }

    fn offer_repair(
        self: &Rc<Self>,
        par2: std::path::PathBuf,
        check: &crate::backend::RecoveryCheck,
    ) {
        let mut names = check.damaged.clone();
        names.extend(check.missing.iter().cloned());
        let listed = names.join(", ");
        if !check.repairable {
            self.message(
                &t!(
                    "Damaged: {}. There isn't enough recovery data to repair it.",
                    listed
                ),
                true,
            );
            return;
        }
        self.ask_confirm(
            &t!("Damage found in {}", listed),
            &t!("The recovery data can repair it. Damaged files are rebuilt and checked before they replace anything."),
            &t!("Repair"),
            Box::new(move |c| c.repair_recovery(par2)),
        );
    }

    fn repair_recovery(self: &Rc<Self>, par2: std::path::PathBuf) {
        let Some(app) = self.app() else { return };
        let Some(ctx) = self.begin_job(&t!("Repairing from the recovery data")) else {
            return;
        };
        crate::crash::note("repair from recovery data");
        let backend = Arc::clone(&app.backend);
        let this = Rc::downgrade(self);
        task::run(
            move || backend.repair_recovery(&par2, &ctx),
            move |result| {
                let Some(c) = this.upgrade() else { return };
                c.end_job();
                match result {
                    Ok(check) if check.is_intact() => {
                        c.message(&t!("Repaired: {}", check.repaired.join(", ")), false);
                        c.reload(None);
                    }
                    Ok(check) => {
                        let mut left = check.damaged;
                        left.extend(check.missing);
                        c.message(&t!("The repair left damage in {}", left.join(", ")), true);
                    }
                    Err(BackendError::Cancelled) => c.message(&t!("Repair cancelled"), false),
                    Err(e) => c.message(&t!("Repair failed: {}", i18n::error(&e)), true),
                }
            },
        );
    }

    // ---- Name encoding ----

    /// The status bar's "Names: CP437" chip: pick another charset for legacy names.
    pub(crate) fn pick_charset(&self) {
        let current = self.current_info().name_charset.unwrap_or_default();
        let names: Vec<slint::SharedString> =
            Charset::common().iter().map(|c| c.name().into()).collect();
        let index = names
            .iter()
            .position(|n| *n == current)
            .map_or(-1, |i| i as i32);
        let ui = self.ui.global::<AppGlobal>();
        ui.set_charsets(ModelRc::new(VecModel::from(names)));
        ui.set_charset_current(index);
        ui.set_picking_charset(true);
    }

    /// Reopens the archive with the picked charset: names (and so paths) change, so the
    /// session starts again at the top.
    pub(crate) fn charset_picked(self: &Rc<Self>, index: i32) {
        self.ui.global::<AppGlobal>().set_picking_charset(false);
        let Some(charset) = Charset::common().get(index as usize) else {
            return;
        };
        let Some(app) = self.app() else { return };
        let archive = self.session_place().loc.archive;
        app.backend.set_name_charset(&archive, Some(charset.name()));
        let root = crate::tree::Place::root(crate::backend::Location::new(archive));
        self.with_session(|s| {
            s.infos.clear();
            s.tested.clear();
            s.back.clear();
            s.forward.clear();
            s.tree = crate::tree::Tree::new(root.loc.clone());
        });
        self.message(&t!("Names shown as {}", charset.name()), false);
        self.navigate(root, false, None);
    }

    // ---- Comments ----

    pub(crate) fn edit_comment(&self) {
        let info = self.current_info();
        if !info.comment_editable {
            if info.editable {
                self.message(
                    &t!("Only zip archives keep a comment baler can change"),
                    true,
                );
            } else {
                self.read_only_message();
            }
            return;
        }
        let ui = self.ui.global::<AppGlobal>();
        ui.set_comment_for(self.session_place().loc.name().into());
        ui.set_comment_text(info.comment.unwrap_or_default().into());
        ui.set_editing_comment(true);
    }

    pub(crate) fn comment_accepted(self: &Rc<Self>, text: &str) {
        self.ui.global::<AppGlobal>().set_editing_comment(false);
        let Some(app) = self.app() else { return };
        let loc = self.session_place().loc;
        let Some(ctx) = self.begin_job(&t!("Saving the comment of {}", loc.name())) else {
            return;
        };
        crate::crash::note("set archive comment");
        let comment = Some(text.to_owned()).filter(|c| !c.trim().is_empty());
        let backend = Arc::clone(&app.backend);
        let this = Rc::downgrade(self);
        task::run(
            move || backend.set_comment(&loc, comment, &ctx),
            move |result| {
                let Some(c) = this.upgrade() else { return };
                c.end_job();
                match result {
                    Ok(()) => {
                        c.message(&t!("Comment saved"), false);
                        c.reload(None);
                    }
                    Err(e) => {
                        c.message(&t!("Couldn't save the comment: {}", i18n::error(&e)), true);
                    }
                }
            },
        );
    }
}

enum PaneResult {
    Pane(Pane),
    Archive(crate::backend::ArchiveInfo),
}

fn tn_files(files: usize, bytes: u64) -> String {
    crate::tn!(
        "Reading {} file ({})…",
        "Reading {} files ({})…",
        files as u64,
        format::count(files as u64),
        format::size(bytes)
    )
}

/// The pane's model for a decoded preview; `base` carries the title.
fn pane_data(pane: Pane, base: PreviewData) -> PreviewData {
    match pane {
        Pane::Image {
            width,
            height,
            rgba,
            source,
            format: kind,
        } => {
            let buffer =
                SharedPixelBuffer::<slint::Rgba8Pixel>::clone_from_slice(&rgba, width, height);
            PreviewData {
                kind: 1,
                image: slint::Image::from_rgba8(buffer),
                subtitle: t!("{} image · {} × {} pixels", kind, source.0, source.1).into(),
                note: "".into(),
                ..base
            }
        }
        Pane::Text {
            lines,
            charset,
            cut,
        } => PreviewData {
            kind: 2,
            lines: preview_model(lines),
            note: if cut {
                t!("{} · showing the start", charset)
            } else {
                charset.to_owned()
            }
            .into(),
            ..base
        },
        Pane::Hex { lines, cut } => PreviewData {
            kind: 3,
            lines: preview_model(lines),
            note: if cut {
                t!(
                    "Binary · showing the first {}",
                    format::size(preview::PANE_HEX_BYTES as u64)
                )
            } else {
                t!("Binary")
            }
            .into(),
            ..base
        },
        Pane::Empty => PreviewData {
            kind: 5,
            note: t!("Empty file").into(),
            ..base
        },
    }
}

fn hash_entry(c: &Computed) -> HashEntry {
    let (rows, note) = match &c.result {
        Ok((_, digests)) => {
            let matches = c.crc_matches();
            let mut rows: Vec<HashRow> = ALGORITHMS
                .iter()
                .zip(digests)
                .enumerate()
                .map(|(i, (name, value))| HashRow {
                    label: (*name).into(),
                    value: value.as_str().into(),
                    state: match (i, matches) {
                        (0, Some(true)) => 1,
                        (0, Some(false)) => 2,
                        _ => 0,
                    },
                })
                .collect();
            if let (Some(stored), Some(false)) = (c.stored_crc, matches) {
                rows.insert(
                    1,
                    HashRow {
                        label: t!("Stored").into(),
                        value: format!("{stored:08x}").into(),
                        state: 0,
                    },
                );
            }
            (rows, String::new())
        }
        Err(e) => (Vec::new(), e.clone()),
    };
    HashEntry {
        name: c.name.as_str().into(),
        path: c.path.as_str().into(),
        rows: ModelRc::new(VecModel::from(rows)),
        note: note.into(),
    }
}
