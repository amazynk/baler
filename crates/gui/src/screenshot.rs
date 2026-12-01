//! `--screenshot`: renders one screen offscreen with Slint's software renderer
//! and writes a PNG, so the UI can be checked without a display.

use std::{
    path::{Path, PathBuf},
    rc::Rc,
    sync::Arc,
};

use baler_gui_ui::{ActionWindow, App as AppGlobal, Browse, Job, MainWindow, Prefs, Theme};
use slint::{
    ComponentHandle, PhysicalSize, PlatformError,
    platform::{
        Platform, WindowAdapter,
        software_renderer::{MinimalSoftwareWindow, RepaintBufferType},
    },
};

use crate::{
    app::App,
    backend::{Backend, JobContext, Location, TestReport},
    engine_backend::EngineBackend,
    mock::MockBackend,
    settings::{Accent, ColorTheme, Density, Settings, ThemeMode},
    task,
    tree::Place,
    window::WindowCtl,
};

const WIDTH: u32 = 1280;
const HEIGHT: u32 = 800;
/// The action window's preferred size (`action.slint`).
const ACTION_WIDTH: u32 = 520;
const ACTION_HEIGHT: u32 = 280;

struct Offscreen(Rc<MinimalSoftwareWindow>);

impl Platform for Offscreen {
    fn create_window_adapter(&self) -> Result<Rc<dyn WindowAdapter>, PlatformError> {
        Ok(self.0.clone())
    }
}

pub const USAGE: &str = "baler --gui --screenshot <start|browse|browse-big|create|create-options|create-job|action|settings|password|preview|preview-image|preview-archive|recovery|search|sums|charset|comment|changed|crash|focus|drop> <out.png>
       [--theme light|dark] [--density compact|comfortable] [--accent indigo|green] [--frame mac|other] [--lang de|fr|...] [--section general|appearance|extracting|safety|formats|system|advanced] [--size 1024x700]
       [--job running|unknown|stalled]   the job shown by browse, create-job and action (unknown: no total)
       [--open <archive> [--nested <path>]... [--dir <folder>] [--focus <name>]] [--input <path>]...
         --open/--input use the real engine on real files; without them the screen shows the mock's demo data
       [--do \"move X Y; click X Y; dbl X Y; rclick X Y; drag X Y X Y; key Tab; shift key Down; cmd key a; cmd click X Y; text abc; wait 200\"]
         pointer and keyboard input sent to the window before it is drawn, to check hover, focus and selection";

#[allow(clippy::struct_excessive_bools)] // one per look the tool can be asked for
struct Options {
    screen: String,
    out: PathBuf,
    dark: bool,
    compact: bool,
    accent: Accent,
    color_theme: ColorTheme,
    /// Draw the frame baler gives its windows off a Mac (the name, its own buttons).
    other_frame: bool,
    /// Real-engine staging: the archive to browse, the nested chain inside it, the folder
    /// shown and the entry under the cursor.
    open: Option<PathBuf>,
    nested: Vec<String>,
    dir: String,
    focus: Option<String>,
    /// Real-engine staging: what the create screen compresses.
    inputs: Vec<PathBuf>,
    /// The UI language (`""` keeps English, whatever the system says).
    lang: String,
    /// The settings section shown (0 general to 6 advanced, in the sidebar's order).
    section: i32,
    /// Whole-app zoom percentage (default 100).
    zoom: u16,
    /// The window size in pixels.
    size: (u32, u32),
    /// The sample job's state: running, unknown (no total) or stalled.
    job: String,
    /// Input sent to the window before it is drawn (`--do`).
    script: String,
}

impl Options {
    fn real(&self) -> bool {
        self.open.is_some() || !self.inputs.is_empty()
    }
}

fn parse(args: &[String]) -> Result<Options, String> {
    let [screen, out, rest @ ..] = args else {
        return Err(USAGE.to_owned());
    };
    let mut o = Options {
        screen: screen.clone(),
        out: PathBuf::from(out),
        dark: false,
        compact: false,
        accent: Accent::Indigo,
        color_theme: ColorTheme::Default,
        other_frame: false,
        open: None,
        nested: Vec::new(),
        dir: String::new(),
        focus: None,
        inputs: Vec::new(),
        lang: "en".into(),
        section: 1,
        zoom: crate::settings::ZOOM_DEFAULT,
        size: if screen == "action" {
            (ACTION_WIDTH, ACTION_HEIGHT)
        } else {
            (WIDTH, HEIGHT)
        },
        job: "running".into(),
        script: String::new(),
    };
    let mut it = rest.iter();
    while let Some(flag) = it.next() {
        let value = it.next().ok_or_else(|| format!("{flag} needs a value"))?;
        match (flag.as_str(), value.as_str()) {
            ("--theme", "light") => o.dark = false,
            ("--theme", "dark") => o.dark = true,
            ("--density", "compact") => o.compact = true,
            ("--density", "comfortable") => o.compact = false,
            ("--accent", v) => {
                o.accent = Accent::parse(v).ok_or_else(|| format!("unknown --accent {v}"))?;
            }
            ("--palette", v) => {
                o.color_theme =
                    ColorTheme::parse(v).ok_or_else(|| format!("unknown --palette {v}"))?;
            }
            ("--frame", "mac") => o.other_frame = false,
            ("--frame", "other") => o.other_frame = true,
            ("--open", v) => o.open = Some(PathBuf::from(v)),
            ("--nested", v) => o.nested.push(v.to_owned()),
            ("--dir", v) => v.clone_into(&mut o.dir),
            ("--focus", v) => o.focus = Some(v.to_owned()),
            ("--input", v) => o.inputs.push(PathBuf::from(v)),
            ("--lang", v) => v.clone_into(&mut o.lang),
            ("--do", v) => v.clone_into(&mut o.script),
            ("--section", "general") => o.section = 0,
            ("--section", "appearance") => o.section = 1,
            ("--section", "archives" | "extracting") => o.section = 2,
            ("--section", "safety") => o.section = 3,
            ("--section", "formats") => o.section = 4,
            ("--section", "system") => o.section = 5,
            ("--section", "advanced") => o.section = 6,
            ("--section", "about") => o.section = 7,
            ("--zoom", v) => {
                o.zoom = crate::settings::clamp_zoom(
                    v.parse::<u16>()
                        .map_err(|_| format!("--zoom wants a percentage, not {v}"))?,
                );
            }
            ("--job", v @ ("running" | "unknown" | "stalled")) => v.clone_into(&mut o.job),
            ("--size", v) => {
                let parsed = v
                    .split_once('x')
                    .and_then(|(w, h)| Some((w.parse().ok()?, h.parse().ok()?)));
                o.size = parsed.ok_or_else(|| format!("--size wants WxH, not {v}"))?;
            }
            _ => return Err(format!("unknown option {flag} {value}\n{USAGE}")),
        }
    }
    Ok(o)
}

#[allow(clippy::too_many_lines)]
pub fn run(args: &[String]) -> Result<(), String> {
    let o = parse(args)?;
    let window = MinimalSoftwareWindow::new(RepaintBufferType::NewBuffer);
    slint::platform::set_platform(Box::new(Offscreen(window.clone())))
        .map_err(|e| e.to_string())?;
    task::set_inline(true);
    // Truthfully: screenshots are drawn by the software renderer.
    crate::renderer::set_active(false);

    let settings = Settings {
        theme: ThemeMode::System,
        color_theme: o.color_theme,
        accent: o.accent,
        density: if o.compact {
            Density::Compact
        } else {
            Density::Comfortable
        },
        zoom: o.zoom,
        recent: if o.real() {
            o.open.iter().cloned().collect()
        } else {
            MockBackend::demo_recent()
        },
        ..Settings::default()
    };
    let backend: Arc<dyn Backend> = if o.real() {
        Arc::new(EngineBackend::new())
    } else {
        Arc::new(MockBackend::with_speed(true))
    };
    let app = App::new(Arc::clone(&backend), settings, None);

    // Keeps the shown component alive until it is drawn.
    let _keep: Box<dyn std::any::Any> = if o.screen == "settings" {
        let w = app.build_settings_window().map_err(|e| e.to_string())?;
        crate::i18n::set_language(&o.lang);
        w.global::<Prefs>().set_section(o.section);
        w.global::<Prefs>()
            .set_renderer_active(crate::app::renderer_status().into());
        w.global::<Prefs>()
            .set_languages(slint::ModelRc::new(slint::VecModel::from(
                crate::app::language_names(),
            )));
        force_scheme_settings(&w, o.dark);
        w.global::<Theme>().set_other_frame(o.other_frame);
        w.show().map_err(|e| e.to_string())?;
        Box::new(w)
    } else if o.screen == "action" {
        let w = ActionWindow::new().map_err(|e| e.to_string())?;
        crate::i18n::set_language(&o.lang);
        let theme = w.global::<Theme>();
        let (light_s, dark_s) = crate::palette::surfaces(o.color_theme);
        let (light_a, dark_a) = crate::palette::accents(o.accent);
        theme.set_use_override(true);
        theme.set_system_dark_override(o.dark);
        theme.set_script_font(crate::i18n::script_font().into());
        theme.set_color_theme(o.color_theme.index());
        theme.set_accent(o.accent.index());
        theme.set_light_tokens(light_s.to_slint());
        theme.set_dark_tokens(dark_s.to_slint());
        theme.set_light_accent(light_a.to_slint());
        theme.set_dark_accent(dark_a.to_slint());
        w.set_heading(crate::t!("Extracting").into());
        w.set_job(sample_job(
            &o.job,
            "backup-2026-11.tar.zst",
            "home/marta/Pictures/2024/lisbon/IMG_4127.HEIC",
            None,
            SAMPLE_TOTAL,
        ));
        w.show().map_err(|e| e.to_string())?;
        Box::new(w)
    } else {
        let ctl = app.new_window();
        crate::i18n::set_language(&o.lang);
        force_scheme(&ctl.ui, o.dark);
        ctl.ui.global::<Theme>().set_other_frame(o.other_frame);
        if o.real() {
            stage_real(&ctl, &*backend, &o)?;
        } else {
            stage(&ctl, &o.screen, &o.job)?;
        }
        Box::new(ctl)
    };

    let (width, height) = o.size;
    window.set_size(PhysicalSize::new(width, height));
    if o.zoom != crate::settings::ZOOM_DEFAULT {
        let scale = f32::from(o.zoom) / 100.0;
        window.dispatch_event(slint::platform::WindowEvent::ScaleFactorChanged {
            scale_factor: scale,
        });
        window.dispatch_event(slint::platform::WindowEvent::Resized {
            size: PhysicalSize::new(width, height).to_logical(scale),
        });
    }
    let mut pixels = vec![slint::Rgb8Pixel::default(); (width * height) as usize];
    if !o.script.is_empty() {
        // Laid out first, so that the input lands on what the picture will show.
        slint::platform::update_timers_and_animations();
        window.draw_if_needed(|renderer| {
            renderer.render(&mut pixels, width as usize);
        });
        play(&window, &o.script)?;
    }
    // A few passes let layouts, list views and transitions settle.
    for pass in 0..3 {
        if pass == 2 {
            std::thread::sleep(std::time::Duration::from_millis(200));
        }
        slint::platform::update_timers_and_animations();
        window.request_redraw();
        window.draw_if_needed(|renderer| {
            renderer.render(&mut pixels, width as usize);
        });
    }
    write_png(&o.out, &pixels, o.size).map_err(|e| format!("writing {}: {e}", o.out.display()))
}

/// The key a `--do` script names: `Tab`, `Down`, `F2`, or one character.
fn key_text(name: &str) -> Result<slint::SharedString, String> {
    use slint::platform::Key;
    Ok(match name {
        "Tab" => Key::Tab.into(),
        "Backtab" => Key::Backtab.into(),
        "Return" => Key::Return.into(),
        "Escape" => Key::Escape.into(),
        "Space" => " ".into(),
        "Up" => Key::UpArrow.into(),
        "Down" => Key::DownArrow.into(),
        "Left" => Key::LeftArrow.into(),
        "Right" => Key::RightArrow.into(),
        "Home" => Key::Home.into(),
        "End" => Key::End.into(),
        "PageDown" => Key::PageDown.into(),
        "PageUp" => Key::PageUp.into(),
        "Delete" => Key::Delete.into(),
        "Backspace" => Key::Backspace.into(),
        "F2" => Key::F2.into(),
        "F3" => Key::F3.into(),
        "Menu" => Key::Menu.into(),
        one if one.chars().count() == 1 => one.into(),
        other => return Err(format!("--do: unknown key {other}")),
    })
}

/// Sends the `--do` script's pointer and keyboard input to the window.
fn play(window: &Rc<MinimalSoftwareWindow>, script: &str) -> Result<(), String> {
    use slint::platform::{Key, PointerEventButton, WindowEvent};
    let send = |event: WindowEvent| {
        window.window().dispatch_event(event);
        slint::platform::update_timers_and_animations();
    };
    let at = |x: &str, y: &str| -> Result<slint::LogicalPosition, String> {
        let n = |v: &str| {
            v.parse::<f32>()
                .map_err(|_| format!("--do: {v} is not a number"))
        };
        Ok(slint::LogicalPosition::new(n(x)?, n(y)?))
    };
    let press = |position, button, count: usize| {
        for _ in 0..count {
            send(WindowEvent::PointerPressed { position, button });
            send(WindowEvent::PointerReleased { position, button });
        }
    };
    for step in script.split(';').map(str::trim).filter(|s| !s.is_empty()) {
        let mut words: Vec<&str> = step.split_whitespace().collect();
        // Leading modifiers are held for the step: `shift click 300 200`, `cmd key a`.
        let mut held = Vec::new();
        while let Some(m) = words.first().and_then(|w| match *w {
            "shift" => Some(Key::Shift),
            // What Slint calls control is the Command key on a Mac.
            "cmd" | "ctrl" => Some(Key::Control),
            "alt" => Some(Key::Alt),
            _ => None,
        }) {
            held.push(m);
            words.remove(0);
        }
        for m in &held {
            send(WindowEvent::KeyPressed { text: (*m).into() });
        }
        match words.as_slice() {
            ["move", x, y] => send(WindowEvent::PointerMoved {
                position: at(x, y)?,
            }),
            [kind @ ("click" | "dbl" | "rclick"), x, y] => {
                let position = at(x, y)?;
                send(WindowEvent::PointerMoved { position });
                let button = if *kind == "rclick" {
                    PointerEventButton::Right
                } else {
                    PointerEventButton::Left
                };
                press(position, button, if *kind == "dbl" { 2 } else { 1 });
            }
            ["drag", x1, y1, x2, y2] => {
                let (from, to) = (at(x1, y1)?, at(x2, y2)?);
                let button = PointerEventButton::Left;
                send(WindowEvent::PointerMoved { position: from });
                send(WindowEvent::PointerPressed {
                    position: from,
                    button,
                });
                for i in 1..=8u8 {
                    let t = f32::from(i) / 8.0;
                    send(WindowEvent::PointerMoved {
                        position: slint::LogicalPosition::new(
                            from.x + (to.x - from.x) * t,
                            from.y + (to.y - from.y) * t,
                        ),
                    });
                }
                send(WindowEvent::PointerReleased {
                    position: to,
                    button,
                });
            }
            ["key", name] => {
                let text = key_text(name)?;
                send(WindowEvent::KeyPressed { text: text.clone() });
                send(WindowEvent::KeyReleased { text });
            }
            ["text", rest @ ..] => {
                for c in rest.join(" ").chars() {
                    let text: slint::SharedString = c.to_string().into();
                    send(WindowEvent::KeyPressed { text: text.clone() });
                    send(WindowEvent::KeyReleased { text });
                }
            }
            ["wait", ms] => {
                let ms = ms.parse().map_err(|_| format!("--do: wait {ms}"))?;
                std::thread::sleep(std::time::Duration::from_millis(ms));
                slint::platform::update_timers_and_animations();
            }
            _ => return Err(format!("--do: cannot read \"{step}\"")),
        }
        for m in held.iter().rev() {
            send(WindowEvent::KeyReleased { text: (*m).into() });
        }
    }
    Ok(())
}

fn force_scheme(ui: &MainWindow, dark: bool) {
    let theme = ui.global::<Theme>();
    theme.set_use_override(true);
    theme.set_system_dark_override(dark);
    theme.set_script_font(crate::i18n::script_font().into());
    // No system here to draw the window buttons.
    ui.global::<AppGlobal>().set_system_buttons(false);
}

fn force_scheme_settings(ui: &baler_gui_ui::SettingsWindow, dark: bool) {
    let theme = ui.global::<Theme>();
    theme.set_use_override(true);
    theme.set_system_dark_override(dark);
    theme.set_script_font(crate::i18n::script_font().into());
    // No system here to draw the window buttons.
    ui.global::<AppGlobal>().set_system_buttons(false);
}

/// Puts the window into the state the mockups show.
#[allow(clippy::too_many_lines)] // one arm per screen
fn stage(ctl: &Rc<WindowCtl>, screen: &str, job: &str) -> Result<(), String> {
    let downloads = MockBackend::demo_recent()
        .into_iter()
        .next()
        .ok_or("no demo archive")?;
    let documents = dirs::document_dir()
        .or_else(|| dirs::home_dir().map(|h| h.join("Documents")))
        .unwrap_or_default();
    match screen {
        "start" => {}
        "browse" | "browse-big" | "drop" => {
            ctl.open_archive(downloads.clone(), None);
            let root = Location::new(downloads);
            if screen == "drop" {
                // Files held over the window.
                ctl.ui.global::<AppGlobal>().set_drop_hover(true);
            } else if screen == "browse" {
                let place = Place {
                    loc: root.join("site.zip"),
                    dir: "assets".into(),
                };
                ctl.navigate(place.clone(), true, Some("manifest.json".into()));
                ctl.with_session(|s| {
                    s.tested.insert(
                        place.loc.clone(),
                        TestReport {
                            checked: 9,
                            failed: Vec::new(),
                        },
                    )
                });
                ctl.refresh_inspector();
                ctl.ui.global::<Browse>().set_job(sample_job(
                    job,
                    &crate::t!("Extracting {} to {}", "photos", "Desktop"),
                    "photos/2019/terrace/IMG_0412.jpg",
                    None,
                    SAMPLE_TOTAL,
                ));
            } else {
                ctl.navigate(
                    Place {
                        loc: root,
                        dir: "photos".into(),
                    },
                    true,
                    None,
                );
                ctl.model.press(41_998, false, false);
                ctl.model.press(42_003, false, true);
                ctl.selection_changed();
            }
        }
        "create" | "create-options" | "create-job" => {
            ctl.start_create(vec![
                documents.join("project"),
                documents.join("design-assets"),
                documents.join("README.md"),
            ]);
            ctl.ui.set_show_more_options(screen == "create-options");
            if screen == "create-job" {
                ctl.ui.global::<Browse>().set_job(sample_job(
                    job,
                    &crate::t!("Compressing to {}", "project.tar.zst"),
                    "project/src/assets/fonts/Inter-SemiBold.woff2",
                    Some(0.38),
                    // The demo inputs' size, as the summary above says.
                    641 << 20,
                ));
            }
        }
        "password" => ctl.open_archive(downloads.with_file_name("photos-2019.7z"), None),
        "preview" | "preview-image" | "preview-archive" | "sums" | "changed" | "focus"
        | "zynk-offer" => {
            ctl.open_archive(downloads.clone(), None);
            let place = Place {
                loc: Location::new(downloads).join("site.zip"),
                dir: "assets".into(),
            };
            let focus = match screen {
                "preview-image" => "icon-512.png",
                "preview-archive" => "fonts.7z",
                _ => "manifest.json",
            };
            if screen.starts_with("preview") {
                ctl.ui.global::<Browse>().set_preview_open(true);
            }
            ctl.navigate(place, true, Some(focus.into()));
            match screen {
                "sums" => ctl.checksums(),
                "zynk-offer" => {
                    let ui = ctl.ui.global::<AppGlobal>();
                    ui.set_zynk_offer_share(false);
                    ui.set_zynk_offer_hint(crate::zynk::install_hint().into());
                    ui.set_zynk_offer(true);
                }
                "changed" => {
                    ctl.ui
                        .global::<Browse>()
                        .set_changed_file("report.docx".into());
                }
                "focus" => {
                    // Tab from the list to the next controls shows the keyboard focus ring.
                    ctl.ui.invoke_focus_list();
                    for _ in 0..2 {
                        let tab: slint::SharedString = slint::platform::Key::Tab.into();
                        ctl.ui
                            .window()
                            .dispatch_event(slint::platform::WindowEvent::KeyPressed {
                                text: tab.clone(),
                            });
                        ctl.ui
                            .window()
                            .dispatch_event(slint::platform::WindowEvent::KeyReleased {
                                text: tab,
                            });
                    }
                }
                _ => {}
            }
        }
        "recovery" => {
            let par2 = baler_engine::par2_path_for(&downloads);
            ctl.open_archive(downloads, None);
            ctl.with_session(|s| s.recovery = Some(par2));
            ctl.refresh_browse();
            ctl.verify_recovery();
        }
        "search" => {
            ctl.open_archive(downloads, None);
            let browse = ctl.ui.global::<Browse>();
            browse.set_search_all(true);
            browse.set_query("*.sql*".into());
            ctl.query_edited("*.sql*");
        }
        "charset" | "comment" => {
            ctl.open_archive(
                downloads
                    .with_file_name("invoices.zip")
                    .with_file_name("invoices.zip"),
                None,
            );
            if screen == "charset" {
                ctl.pick_charset();
            } else {
                ctl.edit_comment();
            }
        }
        "crash" => {
            let ui = ctl.ui.global::<AppGlobal>();
            ui.set_crash_report(SAMPLE_REPORT.into());
            ui.set_crash_first(true);
            ui.set_crash_viewing(true);
            ui.set_crash_pending(true);
        }
        other => return Err(format!("unknown screen `{other}`\n{USAGE}")),
    }
    Ok(())
}

/// A job part way through, as the screenshots show it: `state` is running, unknown (no
/// total yet) or stalled.
fn sample_job(state: &str, label: &str, item: &str, ratio: Option<f64>, total: u64) -> Job {
    let done = total * 64 / 100;
    let mut meter = match state {
        "unknown" => crate::jobs::sample_meter(done, 0, 14.0, 0.0),
        "stalled" => crate::jobs::sample_meter(done, total, 14.0, 3.0),
        _ => crate::jobs::sample_meter(done, total, 14.0, 0.0),
    };
    if let Some(r) = ratio {
        meter.set_written((meter.done() as f64 * r) as u64);
    }
    crate::jobs::job_row(label, &meter, item)
}

/// 3.4 GB: the browse and action screenshots' job.
const SAMPLE_TOTAL: u64 = (1 << 30) * 34 / 10;

const SAMPLE_REPORT: &str = "baler crash report
version: 0.1.0
os: linux x86_64 (unix)
time: 2026-11-12T09:41:07Z
thread: main
message: called <redacted> on a <redacted> value
location: crates/gui/src/browsing.rs:412:30

recent events (oldest first):
  open archive
  extract here

backtrace:
   0: baler_gui::browsing::<impl baler_gui::window::WindowCtl>::extract_here
             at crates/gui/src/browsing.rs:412:30
   1: baler_gui::window::WindowCtl::wire::{{closure}}
             at crates/gui/src/window.rs:233:9
";

/// Puts the window into a state on real files, through the real engine.
fn stage_real(ctl: &Rc<WindowCtl>, backend: &dyn Backend, o: &Options) -> Result<(), String> {
    match (o.screen.as_str(), &o.open) {
        ("browse" | "password", Some(archive)) => {
            ctl.open_archive(archive.clone(), None);
            if o.screen == "password" {
                return Ok(());
            }
            let mut loc = Location::new(archive.clone());
            for n in &o.nested {
                loc = loc.join(n);
            }
            let place = Place {
                loc,
                dir: o.dir.clone(),
            };
            ctl.navigate(place.clone(), true, o.focus.clone());
            let report = backend
                .test(&place.loc, &JobContext::detached())
                .map_err(|e| format!("testing {}: {e}", place.loc.name()))?;
            ctl.with_session(|s| s.tested.insert(place.loc.clone(), report));
            ctl.refresh_inspector();
        }
        ("create" | "create-options", _) if !o.inputs.is_empty() => {
            ctl.start_create(o.inputs.clone());
            ctl.ui.set_show_more_options(o.screen == "create-options");
        }
        ("start", _) => {}
        (other, _) => {
            return Err(format!(
                "`{other}` needs --open <archive> (browse, password) or --input <path> (create)\n{USAGE}"
            ));
        }
    }
    Ok(())
}

pub(crate) fn write_png(
    path: &Path,
    pixels: &[slint::Rgb8Pixel],
    (width, height): (u32, u32),
) -> std::io::Result<()> {
    if let Some(dir) = path.parent() {
        std::fs::create_dir_all(dir)?;
    }
    let file = std::io::BufWriter::new(std::fs::File::create(path)?);
    let mut encoder = png::Encoder::new(file, width, height);
    encoder.set_color(png::ColorType::Rgb);
    encoder.set_depth(png::BitDepth::Eight);
    let mut writer = encoder.write_header().map_err(std::io::Error::other)?;
    let bytes: Vec<u8> = pixels.iter().flat_map(|p| [p.r, p.g, p.b]).collect();
    writer
        .write_image_data(&bytes)
        .map_err(std::io::Error::other)
}
