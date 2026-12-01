//! "Copy" for archive entries: they are extracted to a scratch folder and the extracted
//! files are put on the system clipboard as a file list (`text/uri-list` on Linux, `CF_HDROP`
//! on Windows, file URLs on macOS, all through `arboard`), so they can be pasted into a file
//! manager. This stands in for dragging entries out of the window: neither Slint nor winit
//! can act as an OS drag source yet.

use std::{
    cell::RefCell,
    path::{Path, PathBuf},
    sync::atomic::{AtomicU32, Ordering::Relaxed},
    time::{Duration, SystemTime},
};

thread_local! {
    /// Kept alive for the life of the app: on X11 and Wayland the clipboard is served by
    /// its owner, so dropping it would empty the clipboard.
    static CLIPBOARD: RefCell<Option<arboard::Clipboard>> = const { RefCell::new(None) };
}

/// A fresh scratch folder for one copy (`<tmp>/baler-gui-clip-<pid>-<n>`).
#[must_use]
pub fn scratch_dir() -> PathBuf {
    static NEXT: AtomicU32 = AtomicU32::new(0);
    sweep_old();
    std::env::temp_dir().join(format!(
        "baler-gui-clip-{}-{}",
        std::process::id(),
        NEXT.fetch_add(1, Relaxed)
    ))
}

/// Removes copy folders more than a day old (pasting from them is long over).
fn sweep_old() {
    let Ok(dir) = std::fs::read_dir(std::env::temp_dir()) else {
        return;
    };
    let day_ago = SystemTime::now() - Duration::from_hours(24);
    for entry in dir.flatten() {
        let name = entry.file_name();
        if name.to_string_lossy().starts_with("baler-gui-clip-")
            && entry
                .metadata()
                .and_then(|m| m.modified())
                .is_ok_and(|t| t < day_ago)
        {
            let _ = std::fs::remove_dir_all(entry.path());
        }
    }
}

/// Puts everything directly inside `dir` on the clipboard as files; returns how many.
pub fn put_files(dir: &Path) -> Result<usize, String> {
    let mut files: Vec<PathBuf> = std::fs::read_dir(dir)
        .map_err(|e| e.to_string())?
        .filter_map(|e| e.ok().map(|e| e.path()))
        .collect();
    files.sort();
    if files.is_empty() {
        return Err(crate::t!("nothing was extracted"));
    }
    CLIPBOARD.with(|slot| {
        let mut slot = slot.borrow_mut();
        if slot.is_none() {
            *slot = Some(arboard::Clipboard::new().map_err(|e| e.to_string())?);
        }
        let clipboard = slot.as_mut().expect("just set");
        clipboard.set().file_list(&files).map_err(|e| e.to_string())
    })?;
    Ok(files.len())
}

/// Puts `text` on the clipboard (checksums, a crash report).
pub fn put_text(text: &str) -> Result<(), String> {
    CLIPBOARD.with(|slot| {
        let mut slot = slot.borrow_mut();
        if slot.is_none() {
            *slot = Some(arboard::Clipboard::new().map_err(|e| e.to_string())?);
        }
        let clipboard = slot.as_mut().expect("just set");
        clipboard.set_text(text).map_err(|e| e.to_string())
    })
}
