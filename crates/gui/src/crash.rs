//! Opt-in crash reports. A panic hook writes a plain-text report to the app's data folder
//! (`<data dir>/baler/crashes/`): the version, the OS, the panic message and location, the
//! backtrace, and the last few app events. Never file names, paths outside baler's own
//! source, or anything read from an archive: the message is scrubbed of paths and quoted
//! text, and the event log only takes `&'static str`s, so nothing user-supplied can get in.
//!
//! Nothing is sent anywhere. On the next start (off the UI thread, after the first frame) the
//! GUI offers the report, if the user allows that ("Offer to send crash reports", off by
//! default, asked on the first crash): view, copy, open the issue page, or delete.
//!
//! The release profile has `panic = "abort"`; the hook still runs first (the panic runtime
//! calls it before aborting), so the report is written either way.

use std::{
    collections::VecDeque,
    fmt::Write as _,
    path::{Path, PathBuf},
    sync::Mutex,
    time::{SystemTime, UNIX_EPOCH},
};

/// Recent app events, newest last.
static EVENTS: Mutex<VecDeque<&'static str>> = Mutex::new(VecDeque::new());
const MAX_EVENTS: usize = 40;

/// Records an app event for the next crash report. Static text only, by design.
pub fn note(event: &'static str) {
    if let Ok(mut events) = EVENTS.try_lock() {
        if events.len() == MAX_EVENTS {
            events.pop_front();
        }
        events.push_back(event);
    }
}

/// `<data dir>/baler/crashes`.
#[must_use]
pub fn folder() -> Option<PathBuf> {
    dirs::data_dir().map(|d| d.join("baler").join("crashes"))
}

/// Installs the panic hook (cheap: no I/O until something panics).
pub fn install() {
    let previous = std::panic::take_hook();
    std::panic::set_hook(Box::new(move |info| {
        if let Some(dir) = folder() {
            let report = report(info);
            let name = format!("crash-{}.txt", unix_now());
            if std::fs::create_dir_all(&dir).is_ok() {
                let _ = std::fs::write(dir.join(name), report);
            }
        }
        previous(info);
    }));
}

fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

fn report(info: &std::panic::PanicHookInfo<'_>) -> String {
    let message = info
        .payload()
        .downcast_ref::<&str>()
        .map(|s| (*s).to_owned())
        .or_else(|| info.payload().downcast_ref::<String>().cloned())
        .unwrap_or_else(|| "(no message)".to_owned());
    let location = info.location().map_or_else(String::new, |l| {
        format!("{}:{}:{}", scrub_source(l.file()), l.line(), l.column())
    });
    let thread = std::thread::current();
    let backtrace = std::backtrace::Backtrace::force_capture().to_string();
    let events: Vec<&'static str> = EVENTS
        .try_lock()
        .map_or_default(|e| e.iter().copied().collect());
    build(&Facts {
        message: &message,
        location: &location,
        thread: thread.name().unwrap_or("unnamed"),
        backtrace: &backtrace,
        events: &events,
        time: unix_now(),
    })
}

struct Facts<'a> {
    message: &'a str,
    location: &'a str,
    thread: &'a str,
    backtrace: &'a str,
    events: &'a [&'static str],
    time: u64,
}

fn build(f: &Facts<'_>) -> String {
    let mut out = String::new();
    let _ = writeln!(out, "baler crash report");
    let _ = writeln!(out, "version: {}", env!("CARGO_PKG_VERSION"));
    let _ = writeln!(
        out,
        "os: {} {} ({})",
        std::env::consts::OS,
        std::env::consts::ARCH,
        std::env::consts::FAMILY
    );
    let time = jiff::Timestamp::from_second(f.time as i64)
        .map_or_else(|_| f.time.to_string(), |t| t.to_string());
    let _ = writeln!(out, "time: {time}");
    let _ = writeln!(out, "thread: {}", scrub_message(f.thread));
    let _ = writeln!(out, "message: {}", scrub_message(f.message));
    let _ = writeln!(out, "location: {}", f.location);
    let _ = writeln!(out, "\nrecent events (oldest first):");
    if f.events.is_empty() {
        let _ = writeln!(out, "  (none)");
    }
    for e in f.events {
        let _ = writeln!(out, "  {e}");
    }
    let _ = writeln!(out, "\nbacktrace:");
    for line in f.backtrace.lines() {
        let _ = writeln!(out, "{}", scrub_backtrace_line(line));
    }
    out
}

/// A source path from a panic location or backtrace, cut down to the part inside baler or a
/// dependency (`crates/gui/src/app.rs`, `slint-1.18.1/src/lib.rs`, `library/std/...`), so the
/// build machine's folders don't appear.
fn scrub_source(path: &str) -> String {
    let p = path.replace('\\', "/");
    for marker in ["/crates/", "/library/"] {
        if let Some(i) = p.rfind(marker) {
            return p[i + 1..].to_owned();
        }
    }
    if let Some(i) = p.find("/registry/src/") {
        // `.../registry/src/index.crates.io-xxxx/slint-1.18.1/src/lib.rs`
        let rest = &p[i + "/registry/src/".len()..];
        return rest.split_once('/').map_or(rest, |(_, r)| r).to_owned();
    }
    if p.starts_with("crates/") || p.starts_with("src/") || !p.contains('/') {
        return p;
    }
    // Anything else: the file name only.
    p.rsplit('/').next().unwrap_or("").to_owned()
}

/// Removes what could name the user's files from a panic message: anything quoted
/// (`` `x` ``, `'x'`, `"x"`) and any word that looks like a path.
fn scrub_message(message: &str) -> String {
    let mut out = String::with_capacity(message.len());
    let mut chars = message.chars().peekable();
    while let Some(c) = chars.next() {
        if matches!(c, '`' | '"' | '“' | '«') {
            let close = match c {
                '“' => '”',
                '«' => '»',
                other => other,
            };
            let mut found = false;
            for d in chars.by_ref() {
                if d == close {
                    found = true;
                    break;
                }
            }
            out.push_str(if found { "<redacted>" } else { "<redacted…" });
            continue;
        }
        out.push(c);
    }
    out.split(' ')
        .map(|word| {
            let looks_like_path = word.contains('/')
                || word.contains('\\')
                || (word.len() > 2
                    && word.as_bytes()[1] == b':'
                    && word.as_bytes()[0].is_ascii_alphabetic());
            if looks_like_path { "<path>" } else { word }
        })
        .collect::<Vec<_>>()
        .join(" ")
}

/// Backtrace lines are either `  N: symbol` or `             at /path/file.rs:12:5`.
fn scrub_backtrace_line(line: &str) -> String {
    let trimmed = line.trim_start();
    match trimmed.strip_prefix("at ") {
        Some(path) => {
            let indent = &line[..line.len() - trimmed.len()];
            format!("{indent}at {}", scrub_source(path))
        }
        None => line.to_owned(),
    }
}

/// The newest report not yet shown, if any.
#[must_use]
pub fn pending() -> Option<PathBuf> {
    let dir = folder()?;
    newest_unseen(&dir)
}

fn newest_unseen(dir: &Path) -> Option<PathBuf> {
    std::fs::read_dir(dir)
        .ok()?
        .filter_map(Result::ok)
        .map(|e| e.path())
        .filter(|p| {
            p.file_name().and_then(|n| n.to_str()).is_some_and(|n| {
                n.starts_with("crash-")
                    && Path::new(n).extension().is_some_and(|e| e == "txt")
                    && !n.ends_with(".seen.txt")
            })
        })
        .max()
}

/// Marks a report as shown, so it is not offered again (it stays on disk).
pub fn mark_seen(report: &Path) {
    let seen = report.with_extension("seen.txt");
    let _ = std::fs::rename(report, seen);
}

/// Deletes every saved report.
pub fn delete_all() {
    let Some(dir) = folder() else { return };
    if let Ok(entries) = std::fs::read_dir(&dir) {
        for e in entries.filter_map(Result::ok) {
            if e.file_name().to_string_lossy().starts_with("crash-") {
                let _ = std::fs::remove_file(e.path());
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn scrubs_paths_and_quotes() {
        assert_eq!(
            scrub_message("failed to open `secret report.docx`: /home/ann/x.zip not found"),
            "failed to open <redacted>: <path> not found"
        );
        assert_eq!(
            scrub_message("index out of bounds: 3 >= 2"),
            "index out of bounds: 3 >= 2"
        );
        assert_eq!(scrub_message(r"C:\Users\ann\a.7z broke"), "<path> broke");
        assert_eq!(
            scrub_source("/home/ann/src/compde/crates/gui/src/app.rs"),
            "crates/gui/src/app.rs"
        );
        assert_eq!(
            scrub_source(
                "/home/ann/.cargo/registry/src/index.crates.io-1949cf8c6b5b557f/slint-1.18.1/lib.rs"
            ),
            "slint-1.18.1/lib.rs"
        );
        assert_eq!(
            scrub_source("/rustc/abc123/library/std/src/panicking.rs"),
            "library/std/src/panicking.rs"
        );
        assert_eq!(scrub_source("/opt/elsewhere/thing.rs"), "thing.rs");
        assert_eq!(
            scrub_backtrace_line("             at /home/ann/compde/crates/gui/src/lib.rs:12:5"),
            "             at crates/gui/src/lib.rs:12:5"
        );
    }

    #[test]
    fn report_has_the_facts_and_no_paths() {
        let text = build(&Facts {
            message: "called `Option::unwrap()` on a `None` value in /home/ann/x.zip",
            location: "crates/gui/src/window.rs:10:5",
            thread: "main",
            backtrace: "   0: baler_gui::main\n             at /home/ann/compde/crates/gui/src/lib.rs:1:1",
            events: &["window shown", "open archive"],
            time: 1_700_000_000,
        });
        assert!(text.contains("version: "));
        assert!(text.contains("os: "));
        assert!(text.contains("  open archive"));
        assert!(text.contains("at crates/gui/src/lib.rs:1:1"));
        assert!(!text.contains("/home/ann"), "{text}");
        assert!(!text.contains("x.zip"), "{text}");
    }

    #[test]
    fn finds_the_newest_unseen_report() {
        let dir = tempfile::tempdir().unwrap();
        assert!(newest_unseen(dir.path()).is_none());
        std::fs::write(dir.path().join("crash-100.txt"), "a").unwrap();
        std::fs::write(dir.path().join("crash-200.txt"), "b").unwrap();
        let newest = newest_unseen(dir.path()).unwrap();
        assert!(newest.ends_with("crash-200.txt"));
        mark_seen(&newest);
        assert!(
            newest_unseen(dir.path())
                .unwrap()
                .ends_with("crash-100.txt")
        );
        assert!(dir.path().join("crash-200.seen.txt").exists());
    }
}
