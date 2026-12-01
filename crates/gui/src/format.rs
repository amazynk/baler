//! Human-readable sizes, times, modes and file kinds.

use crate::{
    backend::{Entry, EntryKind},
    i18n::tr,
    n, t, tn,
};

/// `68 B`, `2.1 KB`, `384 KB`, `1.2 MB` (binary units, like most file managers).
#[must_use]
pub fn size(bytes: u64) -> String {
    if bytes < 100 {
        return format!("{bytes} B");
    }
    let units = ["KB", "MB", "GB", "TB", "PB"];
    let mut value = bytes as f64 / 1024.0;
    let mut unit = 0;
    while value >= 1000.0 && unit + 1 < units.len() {
        value /= 1024.0;
        unit += 1;
    }
    format!("{} {}", short_number(value), units[unit])
}

/// One decimal below 100, none above; drops a trailing `.0`.
fn short_number(value: f64) -> String {
    if value >= 100.0 {
        format!("{value:.0}")
    } else {
        let s = format!("{value:.1}");
        s.strip_suffix(".0").map_or(s.clone(), str::to_owned)
    }
}

/// `1.9 GB/s`.
#[must_use]
pub fn rate(bytes_per_sec: f64) -> String {
    format!("{}/s", size(bytes_per_sec.max(0.0) as u64))
}

/// `0.41 s`, `5.4 s`, `49 s`, `3 min`, `1 h 5 min`.
#[must_use]
pub fn seconds(secs: f64) -> String {
    if secs < 1.0 {
        format!("{secs:.2} s")
    } else if secs < 10.0 {
        format!("{secs:.1} s")
    } else if secs < 90.0 {
        format!("{secs:.0} s")
    } else if secs < 3600.0 {
        format!("{:.0} min", secs / 60.0)
    } else {
        let mins = (secs / 60.0).round() as u64;
        format!("{} h {} min", mins / 60, mins % 60)
    }
}

/// `2 s left`, `4 min left`.
#[must_use]
pub fn time_left(secs: f64) -> String {
    if secs < 1.5 {
        t!("1 s left")
    } else if secs < 90.0 {
        t!("{} s left", format!("{secs:.0}"))
    } else {
        t!("{} left", seconds(secs))
    }
}

/// Elapsed time as a clock: `0:07`, `4:32`, `1:02:09`.
#[must_use]
pub fn clock(elapsed: std::time::Duration) -> String {
    let secs = elapsed.as_secs();
    let (h, m, s) = (secs / 3600, secs / 60 % 60, secs % 60);
    if h > 0 {
        format!("{h}:{m:02}:{s:02}")
    } else {
        format!("{m}:{s:02}")
    }
}

/// `64%`: rounded down, so it reads 100% only when everything is done.
#[must_use]
pub fn percent(fraction: f64) -> String {
    format!("{}%", (fraction.clamp(0.0, 1.0) * 100.0).floor())
}

/// `21,612`.
#[must_use]
pub fn count(n: u64) -> String {
    let digits = n.to_string();
    let mut out = String::with_capacity(digits.len() + digits.len() / 3);
    for (i, c) in digits.chars().enumerate() {
        if i > 0 && (digits.len() - i) % 3 == 0 {
            out.push(',');
        }
        out.push(c);
    }
    out
}

/// `1 item`, `14 items`.
#[must_use]
pub fn items(n: u64) -> String {
    tn!("{} item", "{} items", n, count(n))
}

/// Short month names, translated where shown.
const MONTHS: [&str; 12] = [
    n!("Jan"),
    n!("Feb"),
    n!("Mar"),
    n!("Apr"),
    n!("May"),
    n!("Jun"),
    n!("Jul"),
    n!("Aug"),
    n!("Sep"),
    n!("Oct"),
    n!("Nov"),
    n!("Dec"),
];

/// Dates for list rows, relative to `today`: `Today`, `3 Nov`, `2 Jun 2019`.
#[derive(Debug, Clone)]
pub struct Dates {
    zone: jiff::tz::TimeZone,
    today: jiff::civil::Date,
}

impl Dates {
    #[must_use]
    pub fn new() -> Self {
        let zone = jiff::tz::TimeZone::system();
        let today = jiff::Timestamp::now().to_zoned(zone.clone()).date();
        Self { zone, today }
    }

    fn civil(&self, secs: i64) -> Option<jiff::civil::DateTime> {
        jiff::Timestamp::from_second(secs)
            .ok()
            .map(|t| t.to_zoned(self.zone.clone()).datetime())
    }

    #[must_use]
    pub fn short(&self, secs: Option<i64>) -> String {
        let Some(dt) = secs.and_then(|s| self.civil(s)) else {
            return String::new();
        };
        let date = dt.date();
        let month = tr(MONTHS[(date.month() as usize).clamp(1, 12) - 1]);
        if date == self.today {
            t!("Today")
        } else if date.year() == self.today.year() {
            // Day and month, e.g. `3 Nov`; translations reorder as they need.
            t!("{0} {1}", date.day(), month)
        } else {
            t!("{0} {1} {2}", date.day(), month, date.year())
        }
    }

    /// `2026-11-03 14:22`.
    #[must_use]
    pub fn full(&self, secs: Option<i64>) -> String {
        secs.and_then(|s| self.civil(s))
            .map_or_default(|dt| dt.strftime("%Y-%m-%d %H:%M").to_string())
    }
}

impl Default for Dates {
    fn default() -> Self {
        Self::new()
    }
}

/// `rw-r--r--`.
#[must_use]
pub fn mode(mode: u32) -> String {
    let bits = [
        (0o400, 'r'),
        (0o200, 'w'),
        (0o100, 'x'),
        (0o040, 'r'),
        (0o020, 'w'),
        (0o010, 'x'),
        (0o004, 'r'),
        (0o002, 'w'),
        (0o001, 'x'),
    ];
    bits.iter()
        .map(|&(bit, c)| if mode & bit != 0 { c } else { '-' })
        .collect()
}

fn extension(name: &str) -> String {
    name.rsplit_once('.')
        .map_or_default(|(_, e)| e.to_ascii_lowercase())
}

const TEXT_EXTS: &[&str] = &[
    "txt",
    "md",
    "markdown",
    "log",
    "json",
    "jsonc",
    "jsonl",
    "xml",
    "html",
    "htm",
    "xhtml",
    "svg",
    "css",
    "scss",
    "sass",
    "less",
    "js",
    "mjs",
    "cjs",
    "jsx",
    "ts",
    "tsx",
    "rs",
    "c",
    "h",
    "cc",
    "cpp",
    "cxx",
    "hpp",
    "py",
    "rb",
    "go",
    "java",
    "kt",
    "kts",
    "swift",
    "cs",
    "php",
    "lua",
    "pl",
    "r",
    "sh",
    "bash",
    "zsh",
    "fish",
    "ps1",
    "bat",
    "cmd",
    "sql",
    "csv",
    "tsv",
    "toml",
    "yaml",
    "yml",
    "ini",
    "cfg",
    "conf",
    "env",
    "properties",
    "gitignore",
    "gitattributes",
    "editorconfig",
    "lock",
    "diff",
    "patch",
    "srt",
    "vtt",
    "po",
    "pot",
    "slint",
    "map",
];

const BINARY_EXTS: &[&str] = &[
    // Images
    "png", "jpg", "jpeg", "jpe", "gif", "webp", "avif", "heic", "heif", "bmp", "ico", "icns", "tif",
    "tiff", "psd", "raw", "dng", "cr2", "cr3", "nef", "arw", "orf", "rw2", "jxl",
    // Video
    "mp4", "m4v", "mov", "mkv", "webm", "avi", "wmv", "flv", "mpg", "mpeg", "3gp", "ogv",
    // Audio
    "mp3", "m4a", "aac", "flac", "wav", "ogg", "opus", "wma", "aiff", "aif", "mid", "midi",
    // Documents, office & ebooks
    "pdf", "doc", "docx", "xls", "xlsx", "ppt", "pptx", "odt", "ods", "odp", "rtf", "epub", "pages",
    "numbers", "key", // Fonts
    "woff", "woff2", "ttf", "otf", "eot", // Archives, packages & disk images
    "zip", "7z", "rar", "tar", "gz", "tgz", "bz2", "xz", "zst", "lz4", "lz", "iso", "dmg", "vhd",
    "vhdx", "vmdk", "qcow2", "vdi", "cab", "msi", "deb", "rpm", "apk", "ipa", "jar", "war", "whl",
    "pkg", "arj", "lha", "lzh", "zoo", "ace", "sit", "lzx", "wim", "xar", "chm", "par2",
    // Programs & compiled libraries
    "exe", "dll", "so", "dylib", "wasm", "pyc", "class", "o", "a", "lib", "pdb", "mo",
];

/// Whether `name` has a common text/code/config extension whose inspector shows a text snippet.
#[must_use]
pub fn is_text_extension(name: &str) -> bool {
    TEXT_EXTS.contains(&extension(name).as_str())
}

/// Whether `name` has a common binary format extension (media, documents, fonts, archives,
/// executables) that should neither show a text-loading placeholder nor offer `First bytes (hex)`.
#[must_use]
pub fn is_known_binary_extension(name: &str) -> bool {
    BINARY_EXTS.contains(&extension(name).as_str())
}

/// Whether `name` has a common everyday file extension where the inspector should NOT clutter
/// the details pane with a `First bytes (hex)` toggle.
#[must_use]
pub fn is_common_extension(name: &str) -> bool {
    is_known_binary_extension(name) || is_text_extension(name)
}

/// A short type name in English (the translation key): `JSON`, `JavaScript`, `SVG image`.
#[must_use]
pub fn type_name(name: &str) -> &'static str {
    if name.ends_with(".js.map") || name.ends_with(".css.map") {
        return n!("Source map");
    }
    match extension(name).as_str() {
        "json" => "JSON",
        "js" | "mjs" | "cjs" => "JavaScript",
        "ts" | "tsx" => "TypeScript",
        "css" => n!("Stylesheet"),
        "html" | "htm" => n!("Web page"),
        "svg" => n!("SVG image"),
        "png" | "jpg" | "jpeg" | "gif" | "webp" | "avif" | "heic" | "bmp" | "ico" => n!("Image"),
        "txt" | "log" => n!("Text"),
        "md" => "Markdown",
        "sql" => "SQL",
        "rs" | "c" | "h" | "cpp" | "py" | "go" | "java" | "sh" => n!("Source code"),
        "pdf" => n!("PDF document"),
        "woff" | "woff2" | "ttf" | "otf" => n!("Font"),
        "mp4" | "mov" | "mkv" | "webm" => n!("Video"),
        "mp3" | "flac" | "wav" | "ogg" => n!("Audio"),
        "toml" | "yaml" | "yml" | "ini" | "conf" => n!("Settings file"),
        "xml" => "XML",
        "csv" => n!("Spreadsheet data"),
        "exe" | "dll" | "so" | "dylib" => n!("Program"),
        _ => n!("File"),
    }
}

/// [`type_name`] in the UI language.
#[must_use]
pub fn type_label(name: &str) -> String {
    tr(type_name(name)).into_owned()
}

/// A longer type name for the inspector: `JSON document`.
#[must_use]
pub fn type_long(name: &str) -> String {
    match type_name(name) {
        "JSON" | "XML" | "Markdown" => t!("{} document", type_name(name)),
        "Text" => t!("Text file"),
        "Image" => t!("{} image", extension(name).to_ascii_uppercase()),
        "File" if !extension(name).is_empty() => {
            t!("{} file", extension(name).to_ascii_uppercase())
        }
        _ => type_label(name),
    }
}

/// The line under an entry's name in the details and the preview: `JSON document`, and
/// `7z archive` for an archive inside this one, as the list calls it.
#[must_use]
pub fn kind_long(entry: &Entry) -> String {
    match (entry.kind, entry.format.as_deref()) {
        (EntryKind::Archive, Some(tag)) => t!("{} archive", tag),
        _ => type_long(&entry.name),
    }
}

/// How much smaller the packed size is, 0–1.
#[must_use]
pub fn saving(entry: &Entry) -> Option<f32> {
    let packed = entry.packed?;
    if entry.size == 0 {
        return None;
    }
    Some((1.0 - packed as f64 / entry.size as f64).clamp(0.0, 1.0) as f32)
}

/// The plain-English second line of a comfortable row.
#[must_use]
pub fn meta(entry: &Entry) -> String {
    match entry.kind {
        EntryKind::Dir => match entry.children {
            Some(n) => format!("{} · {}", t!("Folder"), items(n)),
            None => t!("Folder"),
        },
        EntryKind::Archive => match entry.format.as_deref() {
            Some(tag) => t!("{} archive · opens like a folder", tag),
            None => t!("Archive · opens like a folder"),
        },
        EntryKind::File => {
            let mut parts = vec![type_label(&entry.name)];
            match saving(entry) {
                Some(s) if s >= 0.005 => parts.push(t!("{}% smaller", format!("{:.0}", s * 100.0))),
                Some(_) => parts.push(t!("stored as is")),
                None => {}
            }
            if entry.encrypted {
                parts.push(t!("encrypted"));
            }
            parts.join(" · ")
        }
    }
}

/// The ratio column text: `75%` or `stored`.
#[must_use]
pub fn ratio_text(entry: &Entry) -> String {
    match (entry.kind, saving(entry)) {
        (EntryKind::Dir, _) | (_, None) => String::new(),
        (_, Some(s))
            if s < 0.005
                && entry.method.as_deref() == Some("stored")
                && entry.kind == EntryKind::File =>
        {
            t!("stored")
        }
        (_, Some(s)) => format!("{:.0}%", s * 100.0),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sizes_match_the_mockups() {
        assert_eq!(size(68), "68 B");
        assert_eq!(size(820), "0.8 KB");
        assert_eq!(size(2150), "2.1 KB");
        assert_eq!(size(12_700), "12.4 KB");
        assert_eq!(size(41 * 1024), "41 KB");
        assert_eq!(size(384 * 1024), "384 KB");
        assert_eq!(size(1229 * 1024), "1.2 MB");
        assert_eq!(size(211 * 1024 * 1024), "211 MB");
    }

    #[test]
    fn other_formats() {
        assert_eq!(seconds(0.41), "0.41 s");
        assert_eq!(seconds(5.4), "5.4 s");
        assert_eq!(seconds(49.0), "49 s");
        assert_eq!(count(21_612), "21,612");
        assert_eq!(clock(std::time::Duration::from_secs(7)), "0:07");
        assert_eq!(clock(std::time::Duration::from_secs(272)), "4:32");
        assert_eq!(clock(std::time::Duration::from_secs(3729)), "1:02:09");
        assert_eq!(percent(0.649), "64%");
        assert_eq!(percent(0.999), "99%");
        assert_eq!(percent(1.0), "100%");
        assert_eq!(mode(0o644), "rw-r--r--");
        assert_eq!(type_long("manifest.json"), "JSON document");
        // An archive inside another is called what the list calls it, not "7Z file".
        let entry = |name: &str, kind, format: Option<&str>| Entry {
            name: name.into(),
            kind,
            format: format.map(str::to_owned),
            size: 0,
            packed: None,
            method: None,
            modified: None,
            mode: None,
            crc32: None,
            encrypted: false,
            children: None,
            comment: None,
            path: None,
        };
        assert_eq!(
            kind_long(&entry("fonts.7z", EntryKind::Archive, Some("7z"))),
            "7z archive"
        );
        assert_eq!(
            kind_long(&entry("manifest.json", EntryKind::File, None)),
            "JSON document"
        );
    }

    #[test]
    fn common_extensions_skip_hex() {
        for name in [
            "DSC_0024.JPG",
            "photo.png",
            "movie.mp4",
            "song.mp3",
            "report.pdf",
            "letter.docx",
            "font.woff2",
            "backup.zip",
            "app.exe",
        ] {
            assert!(is_known_binary_extension(name), "{name}");
            assert!(is_common_extension(name), "{name}");
            assert!(!is_text_extension(name), "{name}");
        }
        for name in ["README.md", "manifest.json", "main.rs", "notes.txt"] {
            assert!(is_text_extension(name), "{name}");
            assert!(is_common_extension(name), "{name}");
            assert!(!is_known_binary_extension(name), "{name}");
        }
        for name in ["blob.bin", "save.dat", "doom.wad", "Makefile", "noext"] {
            assert!(!is_common_extension(name), "{name}");
            assert!(!is_known_binary_extension(name), "{name}");
        }
    }
}
