//! The create screen: the format advisor's predictions as goal cards and a
//! comparison table, the output name and folder, more options, and the
//! equivalent `baler c` command.

use std::{
    fmt::Write as _,
    path::{Path, PathBuf},
    rc::Rc,
    sync::Arc,
};

use baler_gui_ui::{App as AppGlobal, Create, FormatRow, GoalCard};
use slint::{ComponentHandle, ModelRc, VecModel};

use crate::{
    backend::{Advice, BackendError, CreateRequest, FormatAdvice, InputSummary, JobContext},
    dialogs, format, task,
    window::{SCREEN_BROWSE, SCREEN_CREATE, SCREEN_START, WindowCtl},
};

/// Time bars are log-scaled between these many seconds.
const TIME_FLOOR: f64 = 0.2;
const TIME_CEIL: f64 = 60.0;

#[derive(Debug, Default)]
pub struct CreateState {
    pub inputs: Vec<PathBuf>,
    pub advice: Option<Advice>,
    pub selected: usize,
    pub level: i32,
    pub destination: PathBuf,
    pub return_screen: i32,
    /// The self-extractor stub, or why there is none.
    pub sfx_stub: Option<Result<PathBuf, String>>,
}

/// Width of a time bar, 0–1, on a log scale.
#[must_use]
pub fn time_fraction(secs: f64) -> f32 {
    let f = (secs.max(TIME_FLOOR) / TIME_FLOOR).ln() / (TIME_CEIL / TIME_FLOOR).ln();
    f.clamp(0.02, 1.0) as f32
}

/// The base name for the archive: the first input without its extension.
fn stem(inputs: &[PathBuf]) -> String {
    let first = inputs
        .first()
        .map_or(Path::new("archive"), PathBuf::as_path);
    let name = first.file_name().map_or_else(
        || "archive".to_owned(),
        |n| n.to_string_lossy().into_owned(),
    );
    if first.is_dir() {
        name
    } else {
        name.rsplit_once('.')
            .map_or(name.clone(), |(s, _)| s.to_owned())
    }
}

/// Replaces a known archive extension on `name` with `ext`.
fn with_extension(name: &str, formats: &[FormatAdvice], ext: &str) -> String {
    let mut known: Vec<&str> = formats.iter().map(|f| f.format.as_str()).collect();
    known.sort_by_key(|k| std::cmp::Reverse(k.len()));
    let base = known
        .iter()
        .find_map(|k| name.strip_suffix(&format!(".{k}")))
        .unwrap_or(name);
    format!("{base}.{ext}")
}

fn quote(arg: &str) -> String {
    if arg
        .chars()
        .any(|c| c.is_whitespace() || "'\"$`\\!*?&;|<>()".contains(c))
    {
        format!("'{}'", arg.replace('\'', r"'\''"))
    } else {
        arg.to_owned()
    }
}

/// The `baler c` command line equivalent to the current choices.
#[must_use]
pub fn command(name: &str, inputs: &[PathBuf], format: &FormatAdvice, level: i32) -> String {
    let mut cmd = format!("baler c {}", quote(name));
    for input in inputs {
        let mut shown = input.file_name().map_or_else(
            || input.display().to_string(),
            |n| n.to_string_lossy().into_owned(),
        );
        if input.is_dir() {
            shown.push('/');
        }
        cmd.push(' ');
        cmd.push_str(&quote(&shown));
    }
    if !name.ends_with(&format!(".{}", format.format)) {
        let _ = write!(cmd, " -F {}", format.format);
    }
    if level != format.level {
        let _ = write!(cmd, " -l {level}");
    }
    cmd
}

/// Parses `1 GB`, `700M`, `4.7 GB` into bytes.
fn parse_size(text: &str) -> Option<u64> {
    let t = text.trim().to_ascii_uppercase();
    let split = t
        .find(|c: char| !(c.is_ascii_digit() || c == '.'))
        .unwrap_or(t.len());
    let (num, unit) = t.split_at(split);
    let num: f64 = num.parse().ok()?;
    let mult = match unit.trim().trim_end_matches('B').trim_end_matches('I') {
        "" => 1.0,
        "K" => 1024.0,
        "M" => 1024.0 * 1024.0,
        "G" => 1024.0 * 1024.0 * 1024.0,
        "T" => 1024.0f64.powi(4),
        _ => return None,
    };
    Some((num * mult) as u64)
}

fn summary_line(inputs: &[PathBuf], sizes: &InputSummary) -> String {
    let names: Vec<String> = inputs
        .iter()
        .map(|p| {
            p.file_name()
                .map_or_default(|n| n.to_string_lossy().into_owned())
        })
        .collect();
    let listed = match names.as_slice() {
        [] => String::new(),
        [one] => one.clone(),
        [init @ .., last] if init.len() <= 3 => crate::t!("{} and {}", init.join(", "), last),
        [first, second, rest @ ..] => {
            crate::t!("{}, {} and {} more", first, second, rest.len())
        }
    };
    format!(
        "{listed} · {}",
        crate::tn!(
            "{} file · {}",
            "{} files · {}",
            sizes.files,
            format::count(sizes.files),
            format::size(sizes.bytes)
        )
    )
}

impl WindowCtl {
    /// Shows the create screen for `inputs` and starts the advisor.
    pub fn start_create(self: &Rc<Self>, inputs: Vec<PathBuf>) {
        let Some(app) = self.app() else { return };
        let return_screen = match self.ui.global::<AppGlobal>().get_screen() {
            SCREEN_CREATE => SCREEN_START,
            s => s,
        };
        let destination = inputs
            .first()
            .and_then(|p| p.parent())
            .map(Path::to_path_buf)
            .or_else(dirs::document_dir)
            .unwrap_or_default();
        let create = self.ui.global::<Create>();
        create.set_title(
            match inputs.as_slice() {
                [one] => crate::t!(
                    "Compress {}",
                    one.file_name()
                        .map_or_default(|n| n.to_string_lossy().into_owned())
                ),
                many => crate::tn!(
                    "Compress {} item",
                    "Compress {} items",
                    many.len() as u64,
                    many.len()
                ),
            }
            .into(),
        );
        create.set_summary(crate::t!("Counting files…").into());
        create.set_sample_note("".into());
        create.set_analysing(true);
        create.set_goals(ModelRc::default());
        create.set_formats(ModelRc::default());
        create.set_selected(-1);
        create.set_name(stem(&inputs).into());
        create.set_destination(folder_label(&destination).into());
        create.set_command("".into());
        create.set_password("".into());
        create.set_split(false);
        create.set_sfx(false);
        create.set_recovery(0);
        create.set_test_after(app.settings().test_after_create);
        *self.create.borrow_mut() = Some(CreateState {
            inputs: inputs.clone(),
            destination,
            return_screen,
            ..CreateState::default()
        });
        self.set_screen(SCREEN_CREATE);
        self.analyse_create_inputs(inputs);
    }

    /// Adds more files or folders to the archive being configured and re-runs the advisor.
    pub fn create_append_inputs(self: &Rc<Self>, more: Vec<PathBuf>) {
        if more.is_empty() {
            return;
        }
        let inputs = {
            let mut guard = self.create.borrow_mut();
            let Some(state) = guard.as_mut() else {
                drop(guard);
                self.start_create(more);
                return;
            };
            let mut added = false;
            for path in more {
                if !state.inputs.contains(&path) {
                    state.inputs.push(path);
                    added = true;
                }
            }
            if !added {
                return;
            }
            state.inputs.clone()
        };
        let create = self.ui.global::<Create>();
        create.set_title(
            match inputs.as_slice() {
                [one] => crate::t!(
                    "Compress {}",
                    one.file_name()
                        .map_or_default(|n| n.to_string_lossy().into_owned())
                ),
                many => crate::tn!(
                    "Compress {} item",
                    "Compress {} items",
                    many.len() as u64,
                    many.len()
                ),
            }
            .into(),
        );
        create.set_summary(crate::t!("Counting files…").into());
        create.set_analysing(true);
        self.analyse_create_inputs(inputs);
    }

    pub(crate) fn create_add_files(self: &Rc<Self>) {
        let this = Rc::downgrade(self);
        dialogs::pick_files(&crate::t!("Add files to compress"), move |files| {
            if let Some(c) = this.upgrade() {
                c.create_append_inputs(files);
            }
        });
    }

    pub(crate) fn create_add_folders(self: &Rc<Self>) {
        let this = Rc::downgrade(self);
        dialogs::pick_folders(&crate::t!("Add folders to compress"), move |folders| {
            if let Some(c) = this.upgrade() {
                c.create_append_inputs(folders);
            }
        });
    }

    fn analyse_create_inputs(self: &Rc<Self>, inputs: Vec<PathBuf>) {
        let Some(app) = self.app() else { return };
        let backend = Arc::clone(&app.backend);
        let this = Rc::downgrade(self);
        task::run(
            move || {
                let sizes = backend.summarize(&inputs)?;
                let advice = backend.advise(&inputs, &JobContext::detached())?;
                let stub = backend.sfx_stub();
                Ok::<_, BackendError>((sizes, advice, stub))
            },
            move |result| {
                let Some(c) = this.upgrade() else { return };
                c.ui.global::<Create>().set_analysing(false);
                match result {
                    Ok((sizes, advice, stub)) => {
                        if let Some(state) = c.create.borrow_mut().as_mut() {
                            state.sfx_stub = Some(stub);
                        }
                        c.advice_ready(&sizes, advice);
                    }
                    Err(e) => c.message(
                        &crate::t!("Couldn't measure the files: {}", crate::i18n::error(&e)),
                        true,
                    ),
                }
            },
        );
    }

    fn advice_ready(&self, sizes: &InputSummary, advice: Advice) {
        let create = self.ui.global::<Create>();
        {
            let state = self.create.borrow();
            let Some(state) = state.as_ref() else { return };
            create.set_summary(summary_line(&state.inputs, sizes).into());
        }
        create.set_sample_note(
            crate::t!(
                "Sizes and times measured on a {}% sample of your files",
                format!("{:.0}", advice.sample_percent)
            )
            .into(),
        );
        let max_size = advice
            .formats
            .iter()
            .map(|f| f.predicted_size)
            .max()
            .unwrap_or(1)
            .max(1);
        let rows: Vec<FormatRow> = advice
            .formats
            .iter()
            .map(|f| FormatRow {
                name: f.format.as_str().into(),
                sub: f.detail.as_str().into(),
                size: format::size(f.predicted_size).into(),
                size_pct: (f.predicted_size as f64 / max_size as f64) as f32,
                time: format::seconds(f.predicted_secs).into(),
                time_pct: time_fraction(f.predicted_secs),
                opens: crate::i18n::tr_str(&f.opens_with).into(),
            })
            .collect();
        create.set_formats(ModelRc::new(VecModel::from(rows)));
        let pick_min = |key: &dyn Fn(&FormatAdvice) -> f64| {
            (0..advice.formats.len())
                .min_by(|&a, &b| key(&advice.formats[a]).total_cmp(&key(&advice.formats[b])))
                .unwrap_or(0)
        };
        let goals = [
            (crate::n!("Fastest"), pick_min(&|f| f.predicted_secs)),
            (crate::n!("Balanced"), advice.balanced),
            (crate::n!("Opens anywhere"), advice.anywhere),
            (
                crate::n!("Smallest"),
                pick_min(&|f| f.predicted_size as f64),
            ),
        ];
        let cards: Vec<GoalCard> = goals
            .iter()
            .filter_map(|&(goal, i)| {
                let f = advice.formats.get(i)?;
                Some(GoalCard {
                    goal: crate::i18n::tr(goal).as_ref().into(),
                    size: format::size(f.predicted_size).into(),
                    time: crate::t!("about {}", format::seconds(f.predicted_secs)).into(),
                    name: f.format.as_str().into(),
                    format: i as i32,
                })
            })
            .collect();
        create.set_goals(ModelRc::new(VecModel::from(cards)));
        let preferred = match self.app().map(|a| a.settings().default_goal) {
            Some(crate::settings::DefaultGoal::Fastest) => goals[0].1,
            Some(crate::settings::DefaultGoal::Anywhere) => goals[2].1,
            Some(crate::settings::DefaultGoal::Smallest) => goals[3].1,
            _ => advice.balanced,
        };
        if let Some(state) = self.create.borrow_mut().as_mut() {
            state.advice = Some(advice);
        }
        self.create_pick(preferred as i32);
    }

    pub(crate) fn create_pick(&self, index: i32) {
        let create = self.ui.global::<Create>();
        {
            let mut state = self.create.borrow_mut();
            let Some(state) = state.as_mut() else { return };
            let Some(advice) = &state.advice else { return };
            let Some(f) = advice.formats.get(index as usize) else {
                return;
            };
            state.selected = index as usize;
            state.level = f.level;
            create.set_selected(index);
            create.set_level(f.level);
            create.set_level_min(f.levels.0);
            create.set_level_max(f.levels.1);
            create.set_password_supported(f.supports_password);
            let container = matches!(f.format.as_str(), "7z" | "zip");
            let (possible, reason) = match (&state.sfx_stub, container) {
                (_, false) => (
                    false,
                    crate::t!("Only 7z and zip archives can be self-extracting."),
                ),
                (Some(Ok(_)), true) => (true, String::new()),
                (Some(Err(why)), true) => (false, why.clone()),
                (None, true) => (false, String::new()),
            };
            create.set_sfx_possible(possible);
            create.set_sfx_reason(reason.into());
            if !possible {
                create.set_sfx(false);
            }
            let name = with_extension(create.get_name().as_str(), &advice.formats, &f.format);
            create.set_name(name.into());
        }
        self.create_refresh_command();
    }

    pub(crate) fn create_name_edited(&self, _name: &str) {
        self.create_refresh_command();
    }

    pub(crate) fn create_level(&self, level: i32) {
        if let Some(state) = self.create.borrow_mut().as_mut() {
            state.level = level;
        }
        self.ui.global::<Create>().set_level(level);
        self.create_refresh_command();
    }

    pub(crate) fn create_refresh_command(&self) {
        let create = self.ui.global::<Create>();
        let state = self.create.borrow();
        let Some(state) = state.as_ref() else { return };
        let Some(f) = state
            .advice
            .as_ref()
            .and_then(|a| a.formats.get(state.selected))
        else {
            return;
        };
        let mut cmd = command(create.get_name().as_str(), &state.inputs, f, state.level);
        if create.get_split()
            && let Some(size) = parse_size(create.get_volume_size().as_str())
        {
            let _ = write!(cmd, " -v {size}");
        }
        create.set_command(cmd.into());
    }

    pub(crate) fn create_choose_destination(self: &Rc<Self>) {
        let start = self.create.borrow().as_ref().map(|s| s.destination.clone());
        let this = Rc::downgrade(self);
        dialogs::pick_folder(
            &crate::t!("Save the archive in"),
            start.as_deref(),
            move |dir| {
                let (Some(c), Some(dir)) = (this.upgrade(), dir) else {
                    return;
                };
                c.ui.global::<Create>()
                    .set_destination(folder_label(&dir).into());
                if let Some(state) = c.create.borrow_mut().as_mut() {
                    state.destination = dir;
                }
            },
        );
    }

    pub(crate) fn create_cancel(&self) {
        if self.job.borrow().is_some() {
            self.cancel_job();
            return;
        }
        let back = self
            .create
            .borrow_mut()
            .take()
            .map_or(SCREEN_START, |s| s.return_screen);
        self.set_screen(
            if back == SCREEN_BROWSE && self.sessions.borrow().is_empty() {
                SCREEN_START
            } else {
                back
            },
        );
    }

    pub(crate) fn create_compress(self: &Rc<Self>) {
        let Some(app) = self.app() else { return };
        let create = self.ui.global::<Create>();
        let request = {
            let state = self.create.borrow();
            let Some(state) = state.as_ref() else { return };
            let Some(f) = state
                .advice
                .as_ref()
                .and_then(|a| a.formats.get(state.selected))
            else {
                return;
            };
            let password = create.get_password().to_string();
            let sfx = create.get_sfx() && create.get_sfx_possible();
            let mut output = state.destination.join(create.get_name().as_str());
            if sfx {
                // `report.7z` becomes `report.exe`.
                let stem = crate::actions::archive_stem(create.get_name().as_str()).to_owned();
                output = state.destination.join(format!("{stem}.exe"));
            }
            CreateRequest {
                inputs: state.inputs.clone(),
                output,
                format: f.format.clone(),
                level: Some(state.level),
                password: (f.supports_password && !password.is_empty()).then_some(password),
                volume_size: if create.get_split() {
                    parse_size(create.get_volume_size().as_str())
                } else {
                    None
                },
                test_after: create.get_test_after(),
                recovery_percent: u32::try_from(create.get_recovery()).ok().filter(|&p| p > 0),
                sfx,
            }
        };
        if create.get_split() && request.volume_size.is_none() {
            self.message(
                &crate::t!("Volume size should look like 700 MB or 4 GB"),
                true,
            );
            return;
        }
        let name = request
            .output
            .file_name()
            .map_or_default(|n| n.to_string_lossy().into_owned());
        let Some(ctx) = self.begin_job(&crate::t!("Compressing to {}", name)) else {
            return;
        };
        let backend = Arc::clone(&app.backend);
        let this = Rc::downgrade(self);
        // A split archive opens from its first volume.
        let output = match request.volume_size {
            Some(_) => baler_engine::volume_path(&request.output, 1),
            None => request.output.clone(),
        };
        task::run(
            move || backend.create(&request, &ctx),
            move |result| {
                let Some(c) = this.upgrade() else { return };
                c.end_job();
                match result {
                    Ok(()) => {
                        c.create.borrow_mut().take();
                        c.with_app(|a| a.remember(&output));
                        c.open_archive(output.clone(), None);
                        c.message_about(&crate::t!("Created {}", name), output, false);
                    }
                    Err(BackendError::Cancelled) => {
                        c.message(&crate::t!("Compression cancelled"), false);
                    }
                    Err(e) => c.message(
                        &crate::t!("Couldn't create {}: {}", name, crate::i18n::error(&e)),
                        true,
                    ),
                }
            },
        );
    }
}

/// `Documents`, or the full path when it has no name.
fn folder_label(dir: &Path) -> String {
    dir.file_name().map_or_else(
        || dir.display().to_string(),
        |n| n.to_string_lossy().into_owned(),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn zst() -> FormatAdvice {
        FormatAdvice {
            format: "tar.zst".into(),
            detail: "zstd 3".into(),
            predicted_size: 1,
            predicted_secs: 0.41,
            opens_with: String::new(),
            supports_password: false,
            levels: (1, 22),
            level: 3,
        }
    }

    #[test]
    fn log_time_bars_match_the_mockup() {
        assert!((time_fraction(0.41) - 0.13).abs() < 0.01);
        assert!((time_fraction(5.4) - 0.58).abs() < 0.01);
        assert!((time_fraction(52.0) - 0.98).abs() < 0.01);
    }

    #[test]
    fn command_line() {
        let inputs = [PathBuf::from("/nope/README.md")];
        assert_eq!(
            command("project.tar.zst", &inputs, &zst(), 3),
            "baler c project.tar.zst README.md"
        );
        assert_eq!(
            command("my notes.tzst", &inputs, &zst(), 19),
            "baler c 'my notes.tzst' README.md -F tar.zst -l 19"
        );
        assert_eq!(
            with_extension("project.zip", &[zst()], "tar.zst"),
            "project.zip.tar.zst"
        );
        assert_eq!(parse_size("700 MB"), Some(700 * 1024 * 1024));
    }
}
