//! User settings, saved as TOML in the platform config directory
//! (e.g. `~/.config/baler/gui.toml`).

use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ThemeMode {
    #[default]
    System,
    Light,
    Dark,
}

impl ThemeMode {
    /// The index used by `Theme.mode` in the UI.
    #[must_use]
    pub fn index(self) -> i32 {
        match self {
            Self::System => 0,
            Self::Light => 1,
            Self::Dark => 2,
        }
    }

    #[must_use]
    pub fn from_index(i: i32) -> Self {
        match i {
            1 => Self::Light,
            2 => Self::Dark,
            _ => Self::System,
        }
    }
}

/// Named surface colour theme (each has a paired light and dark look, so "Follow system"
/// switches smoothly between daytime and nighttime variants of the chosen palette).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ColorTheme {
    #[default]
    Default,
    Midnight,
    Nord,
    Warm,
    Forest,
    Rose,
}

impl ColorTheme {
    pub const ALL: [Self; 6] = [
        Self::Default,
        Self::Midnight,
        Self::Nord,
        Self::Warm,
        Self::Forest,
        Self::Rose,
    ];

    /// The index used by `Prefs.color-theme` in the UI.
    #[must_use]
    pub fn index(self) -> i32 {
        match self {
            Self::Default => 0,
            Self::Midnight => 1,
            Self::Nord => 2,
            Self::Warm => 3,
            Self::Forest => 4,
            Self::Rose => 5,
        }
    }

    #[must_use]
    pub fn from_index(i: i32) -> Self {
        match i {
            1 => Self::Midnight,
            2 => Self::Nord,
            3 => Self::Warm,
            4 => Self::Forest,
            5 => Self::Rose,
            _ => Self::Default,
        }
    }

    /// Parses CLI/screenshot names (`default`, `midnight`, `nord`, `warm`, `forest`, `rose`).
    #[must_use]
    pub fn parse(s: &str) -> Option<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "default" | "neutral" => Some(Self::Default),
            "midnight" | "slate" => Some(Self::Midnight),
            "nord" => Some(Self::Nord),
            "warm" | "paper" | "sepia" => Some(Self::Warm),
            "forest" | "sage" => Some(Self::Forest),
            "rose" | "rosepine" | "rose-pine" => Some(Self::Rose),
            _ => None,
        }
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Accent {
    #[default]
    Indigo,
    #[serde(alias = "green")]
    Lime,
    Teal,
    Amber,
    Rose,
    Violet,
}

impl Accent {
    pub const ALL: [Self; 6] = [
        Self::Indigo,
        Self::Lime,
        Self::Teal,
        Self::Amber,
        Self::Rose,
        Self::Violet,
    ];

    /// The index used by `Theme.accent` in the UI.
    #[must_use]
    pub fn index(self) -> i32 {
        match self {
            Self::Indigo => 0,
            Self::Lime => 1,
            Self::Teal => 2,
            Self::Amber => 3,
            Self::Rose => 4,
            Self::Violet => 5,
        }
    }

    #[must_use]
    pub fn from_index(i: i32) -> Self {
        match i {
            1 => Self::Lime,
            2 => Self::Teal,
            3 => Self::Amber,
            4 => Self::Rose,
            5 => Self::Violet,
            _ => Self::Indigo,
        }
    }

    #[must_use]
    pub fn parse(s: &str) -> Option<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "indigo" | "blue" => Some(Self::Indigo),
            "lime" | "green" => Some(Self::Lime),
            "teal" | "cyan" => Some(Self::Teal),
            "amber" | "orange" | "gold" => Some(Self::Amber),
            "rose" | "pink" | "berry" => Some(Self::Rose),
            "violet" | "purple" => Some(Self::Violet),
            _ => None,
        }
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Density {
    #[default]
    Comfortable,
    Compact,
}

/// How the window is drawn (Settings › Advanced; `BALER_RENDERER` overrides it).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Renderer {
    /// The GPU (femtovg on wgpu) when it works, otherwise the software renderer.
    #[default]
    Auto,
    /// Always the GPU renderer; no fallback after a failure.
    Gpu,
    /// Always the software renderer (no GPU needed; best over remote desktop).
    Software,
}

impl Renderer {
    /// The index used by `Prefs.renderer` in the UI.
    #[must_use]
    pub fn index(self) -> i32 {
        match self {
            Self::Auto => 0,
            Self::Gpu => 1,
            Self::Software => 2,
        }
    }

    #[must_use]
    pub fn from_index(i: i32) -> Self {
        match i {
            1 => Self::Gpu,
            2 => Self::Software,
            _ => Self::Auto,
        }
    }

    /// `auto`, `gpu` or `software` (also `sw`, `cpu`), as `BALER_RENDERER` takes them.
    #[must_use]
    pub fn parse(s: &str) -> Option<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "auto" | "automatic" => Some(Self::Auto),
            "gpu" | "wgpu" | "femtovg-wgpu" => Some(Self::Gpu),
            "software" | "sw" | "cpu" => Some(Self::Software),
            _ => None,
        }
    }
}

/// Recent archives kept on the start screen and in the sidebar.
const MAX_RECENT: usize = 8;

/// Whole-app zoom percentage bounds and step size.
pub const ZOOM_MIN: u16 = 70;
pub const ZOOM_MAX: u16 = 200;
pub const ZOOM_STEP: u16 = 10;
pub const ZOOM_DEFAULT: u16 = 100;

/// Clamps a zoom percentage into `[ZOOM_MIN, ZOOM_MAX]`, treating `0` as the default `100%`.
#[must_use]
pub fn clamp_zoom(zoom: u16) -> u16 {
    if zoom == 0 {
        ZOOM_DEFAULT
    } else {
        zoom.clamp(ZOOM_MIN, ZOOM_MAX)
    }
}

/// Which recommendation the create screen picks first (Settings › Archives).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum DefaultGoal {
    #[default]
    Balanced,
    Fastest,
    Anywhere,
    Smallest,
}

impl DefaultGoal {
    /// The index used by `Prefs.default-goal` in the UI.
    #[must_use]
    pub fn index(self) -> i32 {
        match self {
            Self::Balanced => 0,
            Self::Fastest => 1,
            Self::Anywhere => 2,
            Self::Smallest => 3,
        }
    }

    #[must_use]
    pub fn from_index(i: i32) -> Self {
        match i {
            1 => Self::Fastest,
            2 => Self::Anywhere,
            3 => Self::Smallest,
            _ => Self::Balanced,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
#[allow(clippy::struct_excessive_bools)] // one per switch in Settings
pub struct Settings {
    pub theme: ThemeMode,
    pub color_theme: ColorTheme,
    pub accent: Accent,
    pub density: Density,
    /// Whole-app UI zoom percentage (`70`–`200`, default `100`).
    pub zoom: u16,
    /// Open archives as tabs instead of one window each.
    pub tabs: bool,
    pub animations: bool,
    /// Ask for attention when a long job finishes in the background.
    pub notify: bool,
    /// Use the platform's window decorations instead of the drawn title bar.
    pub native_decorations: bool,
    /// The UI language (a folder under `crates/gui/translations`, or `en`); empty follows
    /// the system.
    pub language: String,
    /// Show the preview pane in the browse screen (F3 toggles it).
    pub preview: bool,
    /// Which goal card the create screen selects by default.
    pub default_goal: DefaultGoal,
    /// Default value for "Test after creating" on the create screen.
    pub test_after_create: bool,
    /// Open the destination folder in the file manager after extraction finishes.
    pub open_after_extract: bool,
    /// Ask for confirmation before deleting entries from an archive.
    pub confirm_delete: bool,
    /// Offer the saved report after a crash. `None` until the first crash asks.
    pub crash_reports: Option<bool>,
    /// Takes effect at the next start.
    pub renderer: Renderer,
    /// List the `__MACOSX` folder and the `._` files macOS adds to archives. Off, archives
    /// show what extracting gives.
    pub mac_metadata: bool,
    pub recent: Vec<PathBuf>,
}

impl Default for Settings {
    fn default() -> Self {
        Self {
            theme: ThemeMode::System,
            color_theme: ColorTheme::Default,
            accent: Accent::Indigo,
            density: Density::Comfortable,
            zoom: ZOOM_DEFAULT,
            tabs: false,
            animations: true,
            notify: true,
            native_decorations: false,
            language: String::new(),
            preview: false,
            default_goal: DefaultGoal::Balanced,
            test_after_create: true,
            open_after_extract: false,
            confirm_delete: true,
            mac_metadata: false,
            crash_reports: None,
            renderer: Renderer::Auto,
            recent: Vec::new(),
        }
    }
}

impl Settings {
    /// `<config dir>/baler/gui.toml`, if the platform has a config directory.
    #[must_use]
    pub fn default_path() -> Option<PathBuf> {
        dirs::config_dir().map(|d| d.join("baler").join("gui.toml"))
    }

    /// Loads settings; a missing or unreadable file gives the defaults.
    #[must_use]
    pub fn load(path: &Path) -> Self {
        let mut settings: Self = std::fs::read_to_string(path)
            .ok()
            .and_then(|s| toml::from_str(&s).ok())
            .unwrap_or_default();
        settings.zoom = clamp_zoom(settings.zoom);
        settings
    }

    /// Whole-app zoom multiplier (`0.7`–`2.0`).
    #[must_use]
    pub fn zoom_factor(&self) -> f32 {
        f32::from(clamp_zoom(self.zoom)) / 100.0
    }

    pub fn save(&self, path: &Path) -> std::io::Result<()> {
        if let Some(dir) = path.parent() {
            std::fs::create_dir_all(dir)?;
        }
        let text = toml::to_string_pretty(self).map_err(std::io::Error::other)?;
        // Write then rename, so a crash never leaves half a file.
        let tmp = path.with_extension("toml.tmp");
        std::fs::write(&tmp, text)?;
        std::fs::rename(tmp, path)
    }

    /// Moves `path` to the front of the recent list.
    pub fn touch_recent(&mut self, path: &Path) {
        self.recent.retain(|p| p != path);
        self.recent.insert(0, path.to_path_buf());
        self.recent.truncate(MAX_RECENT);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trips_through_toml() {
        let dir = std::env::temp_dir().join(format!("baler-gui-settings-{}", std::process::id()));
        let path = dir.join("gui.toml");
        let mut s = Settings {
            theme: ThemeMode::Dark,
            accent: Accent::Lime,
            density: Density::Compact,
            ..Settings::default()
        };
        s.touch_recent(Path::new("/a.zip"));
        s.save(&path).unwrap();
        assert_eq!(Settings::load(&path), s);
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn unknown_or_missing_fields_fall_back() {
        let s: Settings = toml::from_str("theme = \"light\"\nfuture = 1\n").unwrap();
        assert_eq!(s.theme, ThemeMode::Light);
        assert!(s.animations);
        assert_eq!(
            (s.language.as_str(), s.preview, s.crash_reports),
            ("", false, None)
        );
        let s: Settings =
            toml::from_str("language = \"de\"\npreview = true\ncrash_reports = false\n").unwrap();
        assert_eq!(
            (s.language.as_str(), s.preview, s.crash_reports),
            ("de", true, Some(false))
        );
        assert_eq!(s.renderer, Renderer::Auto);
        let s: Settings = toml::from_str("renderer = \"software\"\n").unwrap();
        assert_eq!(s.renderer, Renderer::Software);
    }

    #[test]
    fn renderer_names() {
        assert_eq!(Renderer::parse(" Software "), Some(Renderer::Software));
        assert_eq!(Renderer::parse("gpu"), Some(Renderer::Gpu));
        assert_eq!(Renderer::parse("auto"), Some(Renderer::Auto));
        assert_eq!(Renderer::parse("vulkan"), None);
        for r in [Renderer::Auto, Renderer::Gpu, Renderer::Software] {
            assert_eq!(Renderer::from_index(r.index()), r);
        }
    }

    #[test]
    fn zoom_and_archive_prefs() {
        assert_eq!(clamp_zoom(0), ZOOM_DEFAULT);
        assert_eq!(clamp_zoom(20), ZOOM_MIN);
        assert_eq!(clamp_zoom(500), ZOOM_MAX);
        assert_eq!(clamp_zoom(130), 130);
        for g in [
            DefaultGoal::Balanced,
            DefaultGoal::Fastest,
            DefaultGoal::Anywhere,
            DefaultGoal::Smallest,
        ] {
            assert_eq!(DefaultGoal::from_index(g.index()), g);
        }
        let s: Settings = toml::from_str(
            "zoom = 140\ndefault_goal = \"smallest\"\ntest_after_create = false\nopen_after_extract = true\nconfirm_delete = false\n",
        )
        .unwrap();
        assert_eq!(s.zoom, 140);
        assert!((s.zoom_factor() - 1.4).abs() < 0.001);
        assert_eq!(s.default_goal, DefaultGoal::Smallest);
        assert!(!s.test_after_create);
        assert!(s.open_after_extract);
        assert!(!s.confirm_delete);

        for ct in ColorTheme::ALL {
            assert_eq!(ColorTheme::from_index(ct.index()), ct);
        }
        for ac in Accent::ALL {
            assert_eq!(Accent::from_index(ac.index()), ac);
        }
        let s: Settings = toml::from_str("color_theme = \"nord\"\naccent = \"green\"\n").unwrap();
        assert_eq!(s.color_theme, ColorTheme::Nord);
        assert_eq!(s.accent, Accent::Lime);
        let s: Settings = toml::from_str("color_theme = \"rose\"\naccent = \"amber\"\n").unwrap();
        assert_eq!(s.color_theme, ColorTheme::Rose);
        assert_eq!(s.accent, Accent::Amber);
    }
}
