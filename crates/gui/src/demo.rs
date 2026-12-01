//! The demo video (feature `demo`, run by `scripts/demo-video.sh` through the `demo-video`
//! example): drives the real UI and the real engine through a scripted tour, offscreen with
//! the software renderer, and streams the frames as raw RGB24.
//!
//! Time is virtual: the platform clock advances one frame per rendered frame, so Slint's
//! animations play at their real speed and every run produces the same frames no matter
//! how loaded the machine is. Jobs run inline (as in screenshot mode). Captions are not
//! drawn here: their times go to a text file and ffmpeg draws them below the window.

use std::{
    cell::Cell,
    fmt::Write as _,
    io::Write as _,
    path::{Path, PathBuf},
    rc::Rc,
    sync::Arc,
    time::Duration,
};

use baler_gui_ui::{App as AppGlobal, Browse, Create};
use slint::{
    ComponentHandle, Model, PhysicalSize, PlatformError, Rgb8Pixel,
    platform::{
        Platform, WindowAdapter,
        software_renderer::{MinimalSoftwareWindow, RepaintBufferType},
    },
};

use crate::{
    app::App,
    backend::Backend,
    engine_backend::EngineBackend,
    settings::{Settings, ThemeMode},
    task,
    window::{SCREEN_START, WindowCtl},
};

pub const USAGE: &str =
    "demo-video <fixtures> <frames> <captions.txt> <poster.png> [--size WxH] [--fps N]
  <fixtures>: a home folder with Downloads/{website-backup.zip,old-docs.arj,readme-rar154.rar}
              and Documents/gui-sources/ (scripts/demo-video.sh builds it)
  <frames>:   raw RGB24 frames are written here (a FIFO that ffmpeg reads)";

/// Software rendering with a clock that only moves when a frame is rendered.
struct Studio {
    window: Rc<MinimalSoftwareWindow>,
    clock: Rc<Cell<Duration>>,
}

impl Platform for Studio {
    fn create_window_adapter(&self) -> Result<Rc<dyn WindowAdapter>, PlatformError> {
        Ok(self.window.clone())
    }

    fn duration_since_start(&self) -> Duration {
        self.clock.get()
    }
}

/// Renders frames at a fixed rate and writes them out; remembers caption times.
struct Recorder {
    window: Rc<MinimalSoftwareWindow>,
    clock: Rc<Cell<Duration>>,
    fps: u32,
    width: usize,
    /// What the renderer draws into (only damaged regions are redrawn).
    live: Vec<Rgb8Pixel>,
    out: std::io::BufWriter<std::fs::File>,
    bytes: Vec<u8>,
    frames: u64,
    /// Finished captions: start, end (seconds), text.
    captions: Vec<(f64, f64, String)>,
    open: Option<(f64, String)>,
}

impl Recorder {
    fn now(&self) -> f64 {
        self.frames as f64 / f64::from(self.fps)
    }

    /// Advances the clock by one frame, runs timers and animations, and redraws.
    fn step(&mut self) {
        let frame = Duration::from_secs(1) / self.fps;
        self.clock.set(self.clock.get() + frame);
        slint::platform::update_timers_and_animations();
        let (live, width) = (&mut self.live, self.width);
        self.window.draw_if_needed(|renderer| {
            renderer.render(live, width);
        });
    }

    fn emit(&mut self, pixels: &[Rgb8Pixel]) -> Result<(), String> {
        self.bytes.clear();
        self.bytes
            .extend(pixels.iter().flat_map(|p| [p.r, p.g, p.b]));
        self.out
            .write_all(&self.bytes)
            .map_err(|e| format!("writing frames: {e}"))?;
        self.frames += 1;
        Ok(())
    }

    fn frames_for(&self, secs: f64) -> u32 {
        (secs * f64::from(self.fps)).round().max(1.0) as u32
    }

    /// Shows the current state for `secs` (animations keep playing).
    fn hold(&mut self, secs: f64) -> Result<(), String> {
        for _ in 0..self.frames_for(secs) {
            self.step();
            let live = std::mem::take(&mut self.live);
            let done = self.emit(&live);
            self.live = live;
            done?;
        }
        Ok(())
    }

    /// Plays the status bar's job meter for `bytes` of input over `secs` of virtual time,
    /// at an uneven pace like real files of mixed sizes. Jobs run inline here and finish
    /// within one frame, so without this the video would never show the meter. The pace is
    /// staged, so the speed figures (which would be made up) are left out.
    fn job(&mut self, ctl: &WindowCtl, label: &str, bytes: u64, secs: f64) -> Result<(), String> {
        let mut meter = crate::meter::Meter::new();
        let frames = self.frames_for(secs);
        for i in 0..=frames {
            let t = f64::from(i) / f64::from(frames);
            // A slower stretch in the middle, as when a run of small files comes by.
            let pace = t + 0.06 * (t * std::f64::consts::TAU * 2.0).sin();
            let done = (bytes as f64 * pace.clamp(0.0, 1.0)) as u64;
            meter.update(Duration::from_secs_f64(t * secs), done, bytes);
            let mut row = crate::jobs::job_row(label, &meter, "");
            row.rate = "".into();
            row.peak = "".into();
            ctl.ui.global::<Browse>().set_job(row);
            self.hold(1.0 / f64::from(self.fps))?;
        }
        crate::jobs::finish(&ctl.ui);
        Ok(())
    }

    /// Applies `change` and cross-fades from the old picture to the new one over `secs`.
    fn fade(&mut self, secs: f64, change: impl FnOnce()) -> Result<(), String> {
        let from = self.live.clone();
        change();
        let n = self.frames_for(secs);
        let mut mixed = from.clone();
        for i in 1..=n {
            self.step();
            let t = ease(f64::from(i) / f64::from(n));
            for ((m, a), b) in mixed.iter_mut().zip(&from).zip(&self.live) {
                *m = mix(*a, *b, t);
            }
            self.emit(&mixed)?;
        }
        Ok(())
    }

    /// Starts a caption (ending the one shown); `""` just ends it.
    fn caption(&mut self, text: &str) {
        let now = self.now();
        if let Some((start, text)) = self.open.take() {
            self.captions.push((start, now, text));
        }
        if !text.is_empty() {
            self.open = Some((now, text.to_owned()));
        }
    }

    fn poster(&self, path: &Path) -> Result<(), String> {
        let size = (self.width as u32, (self.live.len() / self.width) as u32);
        crate::screenshot::write_png(path, &self.live, size)
            .map_err(|e| format!("writing {}: {e}", path.display()))
    }

    fn finish(mut self, captions: &Path) -> Result<f64, String> {
        self.caption("");
        self.out
            .flush()
            .map_err(|e| format!("writing frames: {e}"))?;
        let mut text = String::new();
        for (start, end, line) in &self.captions {
            let _ = writeln!(text, "{start:.3}\t{end:.3}\t{line}");
        }
        std::fs::write(captions, text)
            .map_err(|e| format!("writing {}: {e}", captions.display()))?;
        Ok(self.now())
    }
}

/// The bytes of the files under `dir`.
fn dir_size(dir: &Path) -> u64 {
    std::fs::read_dir(dir).map_or(0, |entries| {
        entries
            .flatten()
            .map(|e| match e.file_type() {
                Ok(t) if t.is_dir() => dir_size(&e.path()),
                Ok(t) if t.is_file() => e.metadata().map_or(0, |m| m.len()),
                _ => 0,
            })
            .sum()
    })
}

/// Smoothstep: slow in, slow out.
fn ease(t: f64) -> f64 {
    let t = t.clamp(0.0, 1.0);
    t * t * (3.0 - 2.0 * t)
}

fn mix(a: Rgb8Pixel, b: Rgb8Pixel, t: f64) -> Rgb8Pixel {
    let m = |x: u8, y: u8| (f64::from(x) + (f64::from(y) - f64::from(x)) * t).round() as u8;
    Rgb8Pixel::new(m(a.r, b.r), m(a.g, b.g), m(a.b, b.b))
}

struct Options {
    home: PathBuf,
    frames: PathBuf,
    captions: PathBuf,
    poster: PathBuf,
    size: (u32, u32),
    fps: u32,
}

fn parse(args: &[String]) -> Result<Options, String> {
    let [home, frames, captions, poster, rest @ ..] = args else {
        return Err(USAGE.to_owned());
    };
    let mut o = Options {
        home: PathBuf::from(home),
        frames: PathBuf::from(frames),
        captions: PathBuf::from(captions),
        poster: PathBuf::from(poster),
        size: (1280, 720),
        fps: 30,
    };
    let mut it = rest.iter();
    while let Some(flag) = it.next() {
        let value = it.next().ok_or_else(|| format!("{flag} needs a value"))?;
        match flag.as_str() {
            "--size" => {
                let parsed = value
                    .split_once('x')
                    .and_then(|(w, h)| Some((w.parse().ok()?, h.parse().ok()?)));
                o.size = parsed.ok_or_else(|| format!("--size wants WxH, not {value}"))?;
            }
            "--fps" => {
                o.fps = value
                    .parse()
                    .ok()
                    .filter(|&f| f > 0)
                    .ok_or_else(|| format!("--fps wants a number, not {value}"))?;
            }
            _ => return Err(format!("unknown option {flag}\n{USAGE}")),
        }
    }
    Ok(o)
}

/// Runs the tour; returns the video length in seconds.
pub fn run(args: &[String]) -> Result<f64, String> {
    let o = parse(args)?;
    let window = MinimalSoftwareWindow::new(RepaintBufferType::ReusedBuffer);
    let clock = Rc::new(Cell::new(Duration::ZERO));
    slint::platform::set_platform(Box::new(Studio {
        window: window.clone(),
        clock: clock.clone(),
    }))
    .map_err(|e| e.to_string())?;
    task::set_inline(true);
    crate::renderer::set_active(false);

    let settings = Settings {
        theme: ThemeMode::Light,
        tabs: true,
        ..Settings::default()
    };
    let backend: Arc<dyn Backend> = Arc::new(EngineBackend::new());
    let app = App::new(backend, settings, None);
    let ctl = app.new_window();
    crate::i18n::set_language("en");

    let (width, height) = o.size;
    window.set_size(PhysicalSize::new(width, height));
    window.request_redraw();
    let out = std::fs::OpenOptions::new()
        .write(true)
        .open(&o.frames)
        .map_err(|e| format!("opening {}: {e}", o.frames.display()))?;
    let mut rec = Recorder {
        window,
        clock,
        fps: o.fps,
        width: width as usize,
        live: vec![Rgb8Pixel::default(); (width * height) as usize],
        out: std::io::BufWriter::with_capacity(1 << 22, out),
        bytes: Vec::new(),
        frames: 0,
        captions: Vec::new(),
        open: None,
    };
    rec.step();
    tour(&mut rec, &ctl, &o)?;
    let secs = rec.finish(&o.captions)?;
    // Removes the scratch files of entries opened from archives.
    ctl.closed();
    eprintln!("demo: {secs:.1} s of video");
    Ok(secs)
}

/// The row showing `name` in the current folder.
fn row(ctl: &WindowCtl, name: &str) -> Result<i32, String> {
    (0..ctl.model.row_count())
        .find(|&r| ctl.model.entry(r).is_some_and(|e| e.name == name))
        .map(|r| r as i32)
        .ok_or_else(|| format!("no entry `{name}` in the folder shown"))
}

/// Stops the tour when the UI reports an error: a broken step must not end up in the video.
fn ok(ctl: &WindowCtl, step: &str) -> Result<(), String> {
    let app = ctl.ui.global::<AppGlobal>();
    if app.get_message_is_error() {
        return Err(format!("{step}: {}", app.get_message()));
    }
    Ok(())
}

fn press(ctl: &WindowCtl, name: &str, toggle: bool) -> Result<(), String> {
    let r = row(ctl, name)?;
    ctl.ui
        .global::<Browse>()
        .invoke_row_pressed(r, toggle, false);
    Ok(())
}

fn activate(ctl: &WindowCtl, name: &str) -> Result<(), String> {
    let r = row(ctl, name)?;
    ctl.ui.global::<Browse>().invoke_row_activated(r);
    ok(ctl, name)
}

/// The scripted tour; the numbered captions follow the storyboard in docs/demo.md.
#[allow(clippy::too_many_lines)] // one script, step by step
fn tour(rec: &mut Recorder, ctl: &Rc<WindowCtl>, o: &Options) -> Result<(), String> {
    let downloads = o.home.join("Downloads");
    let browse = ctl.ui.global::<Browse>();
    let app = ctl.ui.global::<AppGlobal>();

    // Intro: the start screen.
    rec.caption("baler: open, browse, extract and create archives in 60+ formats");
    rec.hold(3.5)?;

    // 1. Drop a zip that holds a .tar.zst, then browse into the nested archive.
    rec.caption("1  Drop an archive onto the window");
    rec.hold(1.0)?;
    app.set_drop_hover(true);
    rec.hold(1.2)?;
    rec.fade(0.5, || {
        app.set_drop_hover(false);
        ctl.files_dropped(vec![downloads.join("website-backup.zip")]);
    })?;
    ok(ctl, "open the zip")?;
    rec.hold(2.0)?;
    rec.caption("1  Archives inside archives open like folders");
    press(ctl, "site-2019.tar.zst", false)?;
    rec.hold(1.5)?;
    rec.fade(0.4, || {
        let _ = activate(ctl, "site-2019.tar.zst");
    })?;
    ok(ctl, "open the nested tar.zst")?;
    rec.hold(2.5)?;

    // 2. Preview a text file and an image inside the nested archive.
    rec.caption("2  Preview text and images without extracting (F3)");
    browse.invoke_preview_toggled(true);
    press(ctl, "README.md", false)?;
    rec.hold(3.2)?;
    press(ctl, "img", false)?;
    rec.hold(0.6)?;
    rec.fade(0.4, || {
        let _ = activate(ctl, "img");
    })?;
    ok(ctl, "open img/")?;
    press(ctl, "banner.png", false)?;
    ok(ctl, "preview banner.png")?;
    rec.hold(2.8)?;
    rec.poster(&o.poster)?;
    press(ctl, "terrace.png", false)?;
    rec.hold(2.0)?;
    rec.fade(0.4, || browse.invoke_back())?;
    ok(ctl, "back to the archive root")?;

    // 3. Extract a selection.
    rec.caption("3  Select a few items and extract only those");
    press(ctl, "README.md", false)?;
    rec.hold(0.7)?;
    press(ctl, "index.html", true)?;
    rec.hold(0.7)?;
    press(ctl, "css", true)?;
    rec.hold(1.0)?;
    let archive = o.home.join("Downloads").join("website-backup.zip");
    let size = std::fs::metadata(&archive).map_or(1 << 20, |m| m.len());
    rec.job(ctl, "Extracting 3 items", size, 2.2)?;
    browse.invoke_extract();
    ok(ctl, "extract the selection")?;
    rec.hold(3.5)?;

    // 4. Rename and delete entries: the nested tar.zst is rewritten inside the zip.
    rec.caption("4  Edit in place, even inside a nested archive: rename");
    press(ctl, "todo.txt", false)?;
    rec.hold(0.8)?;
    browse.invoke_rename_current();
    ok(ctl, "rename")?;
    rec.hold(0.8)?;
    let new_name = "done.txt";
    app.set_rename_text("".into());
    rec.hold(0.3)?;
    for end in 1..=new_name.len() {
        app.set_rename_text(new_name[..end].into());
        rec.hold(0.11)?;
    }
    rec.hold(0.6)?;
    app.invoke_rename_accepted(new_name.into());
    ok(ctl, "rename todo.txt")?;
    rec.hold(2.0)?;
    rec.caption("4  …and delete");
    press(ctl, "drafts", false)?;
    rec.hold(0.8)?;
    browse.invoke_delete_selected();
    ok(ctl, "delete")?;
    rec.hold(2.5)?;
    app.invoke_confirm_accepted();
    ok(ctl, "delete drafts/")?;
    rec.hold(2.5)?;

    // 5. Create an archive with the format advisor.
    rec.caption("5  Create an archive: the advisor measures a sample of your files");
    let sources = o.home.join("Documents").join("gui-sources");
    rec.fade(0.5, || ctl.start_create(vec![sources]))?;
    ok(ctl, "advisor")?;
    rec.hold(5.5)?;
    let create = ctl.ui.global::<Create>();
    let goals = create.get_goals();
    if let Some(smallest) = goals.row_data(goals.row_count().saturating_sub(1)) {
        rec.caption("5  Pick a goal: fastest, balanced, opens anywhere or smallest");
        create.invoke_pick(smallest.format);
        rec.hold(3.5)?;
    }
    rec.caption("5  Compress, and the new archive opens");
    // The format table fills the 720-pixel window; fold it so the bottom bar, where the
    // progress meter appears, is in view.
    create.set_compare_open(false);
    rec.hold(0.8)?;
    let input = dir_size(&o.home.join("Documents").join("gui-sources"));
    rec.job(ctl, "Compressing", input.max(1 << 20), 2.5)?;
    rec.fade(0.5, || create.invoke_compress())?;
    ok(ctl, "compress")?;
    rec.hold(2.5)?;

    // 6. Light to dark.
    rec.caption("6  Light and dark themes");
    rec.fade(0.4, || app.invoke_tab_selected(0))?;
    rec.hold(1.2)?;
    rec.fade(0.9, || app.invoke_theme_picked(ThemeMode::Dark.index()))?;
    rec.hold(3.5)?;

    // 7. Legacy archives.
    rec.caption("7  Old formats open too: an ARJ archive…");
    rec.fade(0.5, || {
        ctl.files_dropped(vec![downloads.join("old-docs.arj")]);
    })?;
    ok(ctl, "open the ARJ")?;
    rec.hold(1.2)?;
    rec.fade(0.4, || {
        let _ = activate(ctl, "docs");
    })?;
    ok(ctl, "open docs/")?;
    press(ctl, "text.txt", false)?;
    rec.hold(3.0)?;
    rec.caption("7  …and a RAR 1.5 archive from the DOS days");
    rec.fade(0.5, || {
        ctl.files_dropped(vec![downloads.join("readme-rar154.rar")]);
    })?;
    ok(ctl, "open the RAR")?;
    press(ctl, "README.md", false)?;
    ok(ctl, "preview the RAR's README")?;
    rec.hold(4.0)?;

    // Outro.
    rec.caption("baler: safe archiving for 60+ formats, in safe Rust");
    rec.fade(0.6, || ctl.set_screen(SCREEN_START))?;
    rec.hold(3.0)?;
    Ok(())
}
