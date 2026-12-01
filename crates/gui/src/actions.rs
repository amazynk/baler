//! Desktop-integration entry points: file-manager context menus and Explorer verbs run
//! `baler --gui --extract-here FILES...`, `--extract-to-folder FILES...`,
//! `--compress FORMAT FILES...` or `--test FILES...`. Each runs the engine directly and shows
//! a small progress window, which closes by itself on success and stays open on failure.
//!
//! The planning (what lands where) is plain logic, tested without a display.

use std::{
    path::{Path, PathBuf},
    rc::Rc,
    sync::{
        Arc, Mutex,
        atomic::{AtomicU64, Ordering::Relaxed},
    },
    time::{Duration, Instant},
};

use baler_core::{Format, Progress};
use baler_engine::{CreateOptions, Destination, Engine, ExtractOptions};
use baler_gui_ui::{ActionWindow, Theme};
use slint::ComponentHandle;

use crate::{jobs, meter::Meter};

/// Formats offered by "Compress to"; anything baler can write is accepted.
pub const COMPRESS_FORMATS: [&str; 5] = ["zip", "7z", "tar.zst", "tar.gz", "tar.xz"];

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Action {
    /// Next to each archive; a single top-level item lands as is, otherwise a folder.
    ExtractHere,
    /// Into `<archive dir>/<archive name without extensions>/`.
    ExtractToFolder,
    /// All inputs into one archive of this format (an extension like `zip` or `tar.zst`).
    Compress(String),
    Test,
}

impl Action {
    fn heading(&self) -> String {
        match self {
            Self::ExtractHere | Self::ExtractToFolder => crate::t!("Extracting"),
            Self::Compress(f) => crate::t!("Compressing to .{}", f),
            Self::Test => crate::t!("Testing"),
        }
    }
}

pub const USAGE: &str = "baler --gui --extract-here FILE...\n       \
    baler --gui --extract-to-folder FILE...\n       \
    baler --gui --compress zip|7z|tar.zst|tar.gz|tar.xz FILE...\n       \
    baler --gui --test FILE...";

/// Recognises an action invocation; `None` when `args` are not one.
#[must_use]
pub fn parse(args: &[String]) -> Option<Result<(Action, Vec<PathBuf>), String>> {
    let (action, rest) = match args.first()?.as_str() {
        "--extract-here" => (Action::ExtractHere, &args[1..]),
        "--extract-to-folder" => (Action::ExtractToFolder, &args[1..]),
        "--test" => (Action::Test, &args[1..]),
        "--compress" => {
            let Some(format) = args.get(1) else {
                return Some(Err("--compress needs a format, e.g. zip".into()));
            };
            let format = format.trim_start_matches('.').to_owned();
            if Format::from_file_name(&format!("x.{format}")).is_empty() {
                return Some(Err(format!("unknown archive format `{format}`")));
            }
            (Action::Compress(format), &args[2..])
        }
        _ => return None,
    };
    let files: Vec<PathBuf> = rest.iter().map(PathBuf::from).collect();
    if files.is_empty() {
        return Some(Err(format!("no files given\nusage: {USAGE}")));
    }
    Some(Ok((action, files)))
}

fn parent_of(path: &Path) -> PathBuf {
    path.parent()
        .filter(|p| !p.as_os_str().is_empty())
        .map_or_else(|| PathBuf::from("."), Path::to_path_buf)
}

/// `dir/name`, or `dir/name (2)` ... when taken (`exists` is injectable for tests).
fn unique_in(dir: &Path, stem: &str, ext: &str, exists: &dyn Fn(&Path) -> bool) -> PathBuf {
    let dot = if ext.is_empty() { "" } else { "." };
    let first = dir.join(format!("{stem}{dot}{ext}"));
    if !exists(&first) {
        return first;
    }
    (2..=u32::MAX)
        .map(|n| dir.join(format!("{stem} ({n}){dot}{ext}")))
        .find(|p| !exists(p))
        .expect("some name is free")
}

/// `name` split for numbering: `report.pdf` -> (`report`, `pdf`), `site.tar.gz` ->
/// (`site`, `tar.gz`), `notes` and `.bashrc` keep the whole name.
fn split_name(name: &str) -> (&str, &str) {
    let stem = Format::strip_extensions(name);
    if stem.len() < name.len() && !stem.is_empty() {
        return (stem, &name[stem.len() + 1..]);
    }
    match name.rsplit_once('.') {
        Some((stem, ext)) if !stem.is_empty() => (stem, ext),
        _ => (name, ""),
    }
}

/// The folder "Extract here" stages into before it knows the final name, next to where the
/// result goes (so moving it into place is a rename on one filesystem).
#[must_use]
pub fn staging_dir(parent: &Path, stem: &str, exists: &dyn Fn(&Path) -> bool) -> PathBuf {
    unique_in(parent, &format!(".{stem}.baler-partial"), "", exists)
}

/// Where "Extract here" moves what was extracted into `staging`: a single top-level item
/// goes straight into `parent` (`report.pdf`, or `report (2).pdf` if that is taken);
/// several go into a folder named after the archive (`stem`, or `stem (2)`). Nothing is
/// ever overwritten. `children` are the names `staging` holds.
#[must_use]
pub fn here_target(
    parent: &Path,
    stem: &str,
    children: &[String],
    exists: &dyn Fn(&Path) -> bool,
) -> (PathBuf, bool) {
    if let [only] = children {
        let (name, ext) = split_name(only);
        return (unique_in(parent, name, ext, exists), true);
    }
    (unique_in(parent, stem, "", exists), false)
}

/// Moves what was extracted into `staging` into place (see [`here_target`]); returns the
/// result's path. On failure `staging` is left for the caller to remove.
pub fn promote(staging: &Path, parent: &Path, stem: &str) -> std::io::Result<PathBuf> {
    let mut children: Vec<String> = std::fs::read_dir(staging)?
        .map(|e| e.map(|e| e.file_name().to_string_lossy().into_owned()))
        .collect::<std::io::Result<_>>()?;
    children.sort();
    let exists = |p: &Path| std::fs::symlink_metadata(p).is_ok();
    let (target, single) = here_target(parent, stem, &children, &exists);
    if single {
        std::fs::rename(staging.join(&children[0]), &target)?;
        std::fs::remove_dir(staging)?;
    } else {
        std::fs::rename(staging, &target)?;
    }
    Ok(target)
}

/// The stem "Extract here" names a folder after: `photos.tar.gz` -> `photos`.
#[must_use]
pub fn archive_stem(name: &str) -> &str {
    let name = baler_engine::split_stem(name).unwrap_or(name);
    let stem = Format::strip_extensions(name);
    if stem.is_empty() { name } else { stem }
}

/// Where "Extract to folder" puts `archive`'s contents.
#[must_use]
pub fn extract_folder(archive: &Path, exists: &dyn Fn(&Path) -> bool) -> PathBuf {
    let name = archive
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("archive");
    let name = baler_engine::split_stem(name).unwrap_or(name);
    let stem = Format::strip_extensions(name);
    unique_in(&parent_of(archive), stem, "", exists)
}

/// The archive "Compress to" creates for `inputs`: named after the single input, or after
/// the folder holding several, next to the (first) input, never replacing anything.
#[must_use]
pub fn compress_target(inputs: &[PathBuf], ext: &str, exists: &dyn Fn(&Path) -> bool) -> PathBuf {
    let first = &inputs[0];
    let dir = parent_of(first);
    let stem = if let [only] = inputs {
        let name = only
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("archive");
        if only.is_dir() {
            name.to_owned()
        } else {
            // `report.pdf` -> `report.zip`, `.bashrc` -> `.bashrc.zip`.
            match name.rsplit_once('.') {
                Some((stem, _)) if !stem.is_empty() => stem.to_owned(),
                _ => name.to_owned(),
            }
        }
    } else {
        std::fs::canonicalize(&dir)
            .ok()
            .and_then(|d| d.file_name().and_then(|n| n.to_str()).map(str::to_owned))
            .unwrap_or_else(|| "archive".into())
    };
    unique_in(&dir, &stem, ext, exists)
}

/// Progress shared between the worker and the window's timer.
#[derive(Default)]
struct Shared {
    total: AtomicU64,
    done: AtomicU64,
    written: AtomicU64,
    label: Mutex<String>,
    entry: Mutex<String>,
    /// `Some` once finished: the error messages (empty on success) and warnings.
    outcome: Mutex<Option<(Vec<String>, Vec<String>)>>,
}

impl Progress for Shared {
    fn set_total(&self, bytes: u64) {
        self.total.store(bytes, Relaxed);
    }

    fn advance(&self, bytes: u64) {
        self.done.fetch_add(bytes, Relaxed);
    }

    fn written(&self, bytes: u64) {
        self.written.fetch_add(bytes, Relaxed);
    }

    fn entry(&self, path: &str) {
        if let Ok(mut e) = self.entry.try_lock() {
            path.clone_into(&mut e);
        }
    }
}

fn reset(shared: &Shared, label: String) {
    shared.total.store(0, Relaxed);
    shared.done.store(0, Relaxed);
    shared.written.store(0, Relaxed);
    *shared.label.lock().expect("label") = label;
}

/// Runs `action` on `files` in the worker; returns errors and warnings.
fn work(
    action: &Action,
    files: &[PathBuf],
    engine: &Engine,
    shared: &Arc<Shared>,
) -> (Vec<String>, Vec<String>) {
    let progress: Arc<dyn Progress> = Arc::clone(shared) as Arc<dyn Progress>;
    let exists = |p: &Path| std::fs::symlink_metadata(p).is_ok();
    let (mut errors, mut warnings) = (Vec::new(), Vec::new());
    let name = |p: &Path| {
        p.file_name().map_or_else(
            || p.display().to_string(),
            |n| n.to_string_lossy().into_owned(),
        )
    };
    match action {
        Action::ExtractHere | Action::ExtractToFolder => {
            for archive in files {
                reset(shared, name(archive));
                let parent = parent_of(archive);
                let stem = archive_stem(&name(archive)).to_owned();
                let dest = if *action == Action::ExtractHere {
                    staging_dir(&parent, &stem, &exists)
                } else {
                    extract_folder(archive, &exists)
                };
                let into = Destination::Into(dest.clone());
                let result = engine
                    .extract(archive, &into, ExtractOptions::default(), &progress)
                    .map_err(|e| crate::errors::message(&e))
                    .and_then(|done| {
                        if *action == Action::ExtractHere {
                            promote(&dest, &parent, &stem).map_err(|e| e.to_string())?;
                        }
                        Ok(done)
                    });
                match result {
                    Ok(done) => warnings.extend(done.report.warnings),
                    Err(e) => {
                        if *action == Action::ExtractHere {
                            let _ = std::fs::remove_dir_all(&dest);
                        }
                        errors.push(format!("{}: {e}", name(archive)));
                    }
                }
                if engine.cancel.is_cancelled() {
                    break;
                }
            }
        }
        Action::Test => {
            for archive in files {
                reset(shared, name(archive));
                match engine.test(archive, &progress) {
                    Ok(t) => warnings.extend(t.warnings),
                    Err(e) => {
                        let why = crate::errors::message(&e);
                        errors.push(format!("{}: {why}", name(archive)));
                    }
                }
                if engine.cancel.is_cancelled() {
                    break;
                }
            }
        }
        Action::Compress(ext) => {
            let output = compress_target(files, ext, &exists);
            reset(shared, name(&output));
            match engine.create(&output, files, &CreateOptions::default(), &**shared) {
                Ok(done) => warnings.extend(done.warnings),
                Err(e) => errors.push(format!("{}: {}", name(&output), crate::errors::message(&e))),
            }
        }
    }
    (errors, warnings)
}

/// The theme, accent and animation settings, and the system's reduced-motion preference
/// (looked up off the UI thread), as the main window has them.
fn apply_appearance(ui: &ActionWindow, settings: &crate::settings::Settings) {
    let theme = ui.global::<Theme>();
    let (light_s, dark_s) = crate::palette::surfaces(settings.color_theme);
    let (light_a, dark_a) = crate::palette::accents(settings.accent);
    theme.set_mode(settings.theme.index());
    theme.set_color_theme(settings.color_theme.index());
    theme.set_accent(settings.accent.index());
    theme.set_light_tokens(light_s.to_slint());
    theme.set_dark_tokens(dark_s.to_slint());
    theme.set_light_accent(light_a.to_slint());
    theme.set_dark_accent(dark_a.to_slint());
    theme.set_animations(settings.animations);
    theme.set_script_font(crate::i18n::script_font().into());
    let weak = ui.as_weak();
    crate::task::run(crate::app::reduced_motion, move |reduce| {
        if let Some(ui) = weak.upgrade() {
            ui.global::<Theme>().set_reduce_motion(reduce);
        }
    });
}

/// Shows the progress window and runs `action`; returns once the window is closed.
pub fn run(action: &Action, files: Vec<PathBuf>) -> Result<(), String> {
    let settings = crate::settings::Settings::default_path()
        .map_or_default(|p| crate::settings::Settings::load(&p));
    crate::select_backend(settings.renderer);
    let _ = slint::set_xdg_app_id("com.amazynk.Baler");
    let ui = ActionWindow::new().map_err(|e| e.to_string())?;
    crate::startup::watch_first_frame(ui.window());
    ui.set_heading(action.heading().into());
    apply_appearance(&ui, &settings);
    let engine = Engine::default();
    let cancel = engine.cancel.clone();
    let shared = Arc::new(Shared::default());
    {
        let shared = Arc::clone(&shared);
        let action = action.clone();
        std::thread::spawn(move || {
            let outcome = work(&action, &files, &engine, &shared);
            *shared.outcome.lock().expect("outcome") = Some(outcome);
        });
    }
    ui.on_cancel(move || cancel.cancel());
    ui.on_dismiss(|| {
        let _ = slint::quit_event_loop();
    });
    let failed = Rc::new(std::cell::Cell::new(false));
    let timer = slint::Timer::default();
    {
        let weak = ui.as_weak();
        let failed = Rc::clone(&failed);
        // One meter per archive: `reset` starts each from nothing.
        let mut meter = Meter::new();
        let mut meter_label = String::new();
        let mut meter_started = Instant::now();
        let mut finished = false;
        timer.start(slint::TimerMode::Repeated, jobs::TICK, move || {
            let Some(ui) = weak.upgrade() else { return };
            if finished {
                return;
            }
            let (total, done) = (shared.total.load(Relaxed), shared.done.load(Relaxed));
            let label = shared.label.lock().expect("label").clone();
            if label != meter_label || done < meter.done() {
                meter = Meter::new();
                meter_started = Instant::now();
                meter_label.clone_from(&label);
            }
            meter.set_written(shared.written.load(Relaxed));
            meter.update(meter_started.elapsed(), done, total);
            let entry = shared.entry.lock().expect("entry").clone();
            let mut job = jobs::job_row(&label, &meter, &entry);
            let outcome = shared.outcome.lock().expect("outcome").take();
            let Some((errors, warnings)) = outcome else {
                ui.set_job(job);
                return;
            };
            finished = true;
            job.eta = "".into();
            job.stalled = false;
            job.item_name = "".into();
            job.item_dir = "".into();
            if errors.is_empty() {
                job.progress = 1.0;
                job.indeterminate = false;
                job.percent = crate::format::percent(1.0).into();
                job.status = job.percent.clone();
            }
            ui.set_job(job);
            if errors.is_empty() && warnings.is_empty() {
                ui.set_state(1);
                ui.set_message(crate::t!("Done").into());
                slint::Timer::single_shot(Duration::from_millis(700), || {
                    let _ = slint::quit_event_loop();
                });
            } else {
                failed.set(!errors.is_empty());
                ui.set_state(if errors.is_empty() { 1 } else { 2 });
                let lines: Vec<String> = errors
                    .into_iter()
                    .chain(warnings.into_iter().map(|w| crate::t!("warning: {}", w)))
                    .collect();
                ui.set_message(lines.join("\n").into());
            }
        });
    }
    ui.show().map_err(|e| e.to_string())?;
    crate::renderer::watch(&ui);
    crate::renderer::finish(slint::run_event_loop_until_quit()).map_err(|e| e.to_string())?;
    drop(timer);
    if failed.get() {
        Err(crate::t!("some files failed"))
    } else {
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn args(a: &[&str]) -> Vec<String> {
        a.iter().map(|s| (*s).to_owned()).collect()
    }

    #[test]
    fn parses_actions() {
        assert!(parse(&args(&["a.zip"])).is_none());
        assert!(parse(&[]).is_none());
        let (a, f) = parse(&args(&["--extract-here", "a.zip", "b.7z"]))
            .unwrap()
            .unwrap();
        assert_eq!((a, f.len()), (Action::ExtractHere, 2));
        let (a, _) = parse(&args(&["--compress", ".tar.zst", "x"]))
            .unwrap()
            .unwrap();
        assert_eq!(a, Action::Compress("tar.zst".into()));
        assert!(
            parse(&args(&["--compress", "docx2", "x"]))
                .unwrap()
                .is_err()
        );
        assert!(parse(&args(&["--test"])).unwrap().is_err());
        assert!(parse(&args(&["--compress"])).unwrap().is_err());
        for f in COMPRESS_FORMATS {
            assert!(
                parse(&args(&["--compress", f, "x"])).unwrap().is_ok(),
                "{f}"
            );
        }
    }

    #[test]
    fn extract_here_plans() {
        let none = |_: &Path| false;
        let d = Path::new("/d");
        // One top-level item lands next to the archive, renamed only on a clash.
        assert_eq!(
            here_target(d, "foo", &["report.pdf".into()], &none),
            (PathBuf::from("/d/report.pdf"), true)
        );
        let taken = |p: &Path| p.ends_with("report.pdf") || p.ends_with("foo");
        assert_eq!(
            here_target(d, "foo", &["report.pdf".into()], &taken),
            (PathBuf::from("/d/report (2).pdf"), true)
        );
        assert_eq!(
            here_target(d, "foo", &["site.tar.gz".into()], &|p: &Path| p
                .ends_with("site.tar.gz")),
            (PathBuf::from("/d/site (2).tar.gz"), true)
        );
        assert_eq!(
            here_target(d, "foo", &["photos".into()], &|p: &Path| p
                .ends_with("photos")),
            (PathBuf::from("/d/photos (2)"), true)
        );
        // Several go into a folder named after the archive.
        assert_eq!(
            here_target(d, "foo", &["a".into(), "b".into()], &taken),
            (PathBuf::from("/d/foo (2)"), false)
        );
        assert_eq!(archive_stem("foo.tar.gz"), "foo");
        assert_eq!(archive_stem("foo.tar.zst"), "foo");
        assert_eq!(archive_stem("x.7z.001"), "x");
        assert_eq!(archive_stem("notes"), "notes");
        assert_eq!(split_name(".bashrc"), (".bashrc", ""));
    }

    #[test]
    fn promote_moves_into_place() {
        let tmp = tempfile::tempdir().unwrap();
        let parent = tmp.path();
        std::fs::write(parent.join("report.pdf"), "old").unwrap();
        // A single file, with its name taken.
        let staging = staging_dir(parent, "foo", &|p: &Path| p.exists());
        std::fs::create_dir(&staging).unwrap();
        std::fs::write(staging.join("report.pdf"), "new").unwrap();
        let landed = promote(&staging, parent, "foo").unwrap();
        assert_eq!(landed, parent.join("report (2).pdf"));
        assert_eq!(
            std::fs::read_to_string(parent.join("report.pdf")).unwrap(),
            "old"
        );
        assert!(!staging.exists());
        // Several items: a folder named after the archive.
        let staging = staging_dir(parent, "foo", &|p: &Path| p.exists());
        std::fs::create_dir(&staging).unwrap();
        std::fs::write(staging.join("a"), "a").unwrap();
        std::fs::write(staging.join("b"), "b").unwrap();
        let landed = promote(&staging, parent, "foo").unwrap();
        assert_eq!(landed, parent.join("foo"));
        assert!(landed.join("a").exists() && !staging.exists());
    }

    #[test]
    fn names() {
        let taken = |p: &Path| p.ends_with("photos") || p.ends_with("photos (2)");
        let none = |_: &Path| false;
        assert_eq!(
            extract_folder(Path::new("/d/photos.tar.gz"), &taken),
            Path::new("/d/photos (3)")
        );
        assert_eq!(
            extract_folder(Path::new("x.7z.001"), &none),
            Path::new("./x")
        );
        assert_eq!(
            compress_target(&[PathBuf::from("/d/report.pdf")], "zip", &none),
            Path::new("/d/report.zip")
        );
        assert_eq!(
            compress_target(&[PathBuf::from("/d/.bashrc")], "7z", &none),
            Path::new("/d/.bashrc.7z")
        );
        let taken_zip = |p: &Path| p.ends_with("report.zip");
        assert_eq!(
            compress_target(&[PathBuf::from("/d/report.pdf")], "zip", &taken_zip),
            Path::new("/d/report (2).zip")
        );
    }
}
