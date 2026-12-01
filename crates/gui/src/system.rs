//! Handing things to the desktop: a file to its default application, a web page to the
//! browser, a file to the file manager. Spawns `xdg-open`, `open` or `explorer` (no C, no
//! extra crate) and does not wait.

use std::{
    ffi::{OsStr, OsString},
    io,
    path::Path,
    process::Command,
};

fn launcher() -> &'static str {
    if cfg!(target_os = "windows") {
        "explorer"
    } else if cfg!(target_os = "macos") {
        "open"
    } else {
        "xdg-open"
    }
}

fn spawn(target: &OsStr) -> io::Result<()> {
    let mut command = Command::new(launcher());
    command.arg(target);
    run(command)
}

fn run(mut command: Command) -> io::Result<()> {
    let mut child = command.spawn()?;
    // Reap it in the background so no zombie is left; its exit status means little
    // (`explorer` returns 1 on success).
    std::thread::spawn(move || {
        let _ = child.wait();
    });
    Ok(())
}

/// Opens a file with the application the desktop associates with it.
pub fn open_path(path: &std::path::Path) -> io::Result<()> {
    spawn(path.as_os_str())
}

/// Shows `path` in the file manager: selected in its folder where the desktop can do that
/// (Finder, Explorer); elsewhere its folder is opened.
pub fn reveal(path: &Path) -> io::Result<()> {
    let mut command = Command::new(launcher());
    if cfg!(target_os = "macos") {
        command.arg("-R").arg(path);
    } else if cfg!(target_os = "windows") {
        let mut select = OsString::from("/select,");
        select.push(path);
        command.arg(select);
    } else {
        command.arg(
            path.parent()
                .filter(|p| !p.as_os_str().is_empty())
                .unwrap_or(path),
        );
    }
    run(command)
}

/// Opens a web page in the default browser.
pub fn open_url(url: &str) -> io::Result<()> {
    spawn(OsStr::new(url))
}
