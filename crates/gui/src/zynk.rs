//! Hands archive files (or folders) to the Zynk desktop app.
//!
//! - "Send with Zynk…" hands the file to Zynk's picker of contacts and your devices.
//! - "Share link with Zynk…" opens Zynk's web-share form to create a download link.
//!
//! Without Zynk installed, Baler explains what Zynk does and offers `baler_core::links::ZYNK_DOWNLOAD`.
//!
//! 100% safe Rust (respects workspace `unsafe_code = "forbid"`):
//! - macOS: invokes Zynk's `"Send with Zynk"` / `"Share Link with Zynk"` `AppKit` Service via
//!   `osascript -l JavaScript` (`NSPerformService`), passing paths through `argv` (works with
//!   sandboxed App Store Zynk without needing FFI).
//! - Windows: writes to `\\.\pipe\ZynkShare` / `\\.\pipe\ZynkWebShare`, launches `Zynk.exe`
//!   with `--share`/`--web-share`, or launches the Microsoft Store package.
//! - Linux: spawns `zynk --share` / `zynk --web-share` (or `.desktop` `Exec=`).

use std::{
    ffi::OsString,
    io,
    path::{Path, PathBuf},
    process::{Command, Stdio},
};

/// What the file is handed to Zynk for.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Mode {
    /// Send to a contact or one of the user's devices.
    Send,
    /// Create a web-share link in Zynk's web share form.
    Share,
}

/// Why the Zynk desktop app cannot receive files right now.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Unavailable {
    /// Zynk is not installed in any known location.
    NotFound,
    /// Windows before 10 version 2004, where Zynk cannot accept send handoffs.
    #[cfg(windows)]
    OldWindows,
}

/// Optional override pointing directly at `Zynk.app`, `Zynk.exe`, or the Linux `zynk` binary.
const APP_ENV: &str = "BALER_ZYNK_APP";

/// Checks whether the Zynk desktop app is available for `mode`.
pub fn available(mode: Mode) -> Result<(), Unavailable> {
    #[cfg(target_os = "macos")]
    {
        let _ = mode;
        macos::app_path()
            .is_some()
            .then_some(())
            .ok_or(Unavailable::NotFound)
    }
    #[cfg(windows)]
    {
        if windows::app_exe().is_none() && windows::package_family().is_none() {
            return Err(Unavailable::NotFound);
        }
        if mode == Mode::Send && !windows::takes_sends() {
            return Err(Unavailable::OldWindows);
        }
        Ok(())
    }
    #[cfg(not(any(target_os = "macos", windows)))]
    {
        let _ = mode;
        linux::app_exe().map(|_| ()).ok_or(Unavailable::NotFound)
    }
}

/// Hands existing local `paths` to the Zynk desktop app for `mode`.
/// May block briefly while Zynk launches — call off the UI thread.
pub fn hand_over(mode: Mode, paths: &[PathBuf]) -> io::Result<()> {
    let resolved = resolve_existing(paths)?;
    #[cfg(target_os = "macos")]
    {
        macos::hand_over(mode, &resolved)
    }
    #[cfg(windows)]
    {
        windows::hand_over(mode, &resolved)
    }
    #[cfg(not(any(target_os = "macos", windows)))]
    {
        linux::hand_over(mode, &resolved)
    }
}

/// Platform-specific install note shown when Zynk isn't installed yet.
#[must_use]
pub fn install_hint() -> String {
    #[cfg(target_os = "macos")]
    {
        crate::t!("Get Zynk from the Mac App Store, open it once, then try again.")
    }
    #[cfg(windows)]
    {
        crate::t!("Get Zynk from the Microsoft Store, open it once, then try again.")
    }
    #[cfg(not(any(target_os = "macos", windows)))]
    {
        crate::t!("Download Zynk for Linux from zynk.it, install or run it, then try again.")
    }
}

fn env_path(name: &str) -> Option<PathBuf> {
    std::env::var_os(name)
        .filter(|v| !v.is_empty())
        .map(PathBuf::from)
}

fn resolve_existing(paths: &[PathBuf]) -> io::Result<Vec<PathBuf>> {
    let mut out = Vec::with_capacity(paths.len());
    for p in paths {
        if p.exists() {
            out.push(std::fs::canonicalize(p).unwrap_or_else(|_| p.clone()));
        }
    }
    if out.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::NotFound,
            "file does not exist on disk",
        ));
    }
    Ok(out)
}

/// Clears `AppImage` dynamic-linker environment overrides so child apps run against the host OS.
#[cfg(not(any(target_os = "macos", windows)))]
fn scrub_child_env(cmd: &mut Command) {
    if std::env::var_os("APPIMAGE").is_some() {
        for var in [
            "LD_LIBRARY_PATH",
            "LD_PRELOAD",
            "APPIMAGE",
            "APPDIR",
            "OWD",
            "ARGV0",
        ] {
            cmd.env_remove(var);
        }
    }
}

#[cfg(target_os = "macos")]
mod macos {
    use std::time::{Duration, Instant};

    use super::{APP_ENV, Command, Mode, PathBuf, Stdio, env_path, io};

    const BUNDLE_ID: &str = "it.zynk";
    const START_WAIT: Duration = Duration::from_secs(12);
    const POLL: Duration = Duration::from_millis(250);

    /// JXA script invoking `NSPerformService` with paths passed safely through `argv`.
    const PERFORM_SERVICE_JXA: &str = r#"
ObjC.import("AppKit");
function run(argv) {
    if (argv.length < 2) { return "missing args"; }
    var service = argv[0];
    var pb = $.NSPasteboard.pasteboardWithUniqueName;
    var urls = $.NSMutableArray.alloc.init;
    for (var i = 1; i < argv.length; i++) {
        urls.addObject($.NSURL.fileURLWithPath(argv[i]));
    }
    pb.clearContents;
    pb.writeObjects(urls);
    var ok = $.NSPerformService(service, pb);
    pb.releaseGlobally;
    return ok ? "ok" : "unavailable";
}
"#;

    pub(super) fn app_path() -> Option<PathBuf> {
        if let Some(p) = env_path(APP_ENV) {
            return p.exists().then_some(p);
        }
        for base in [
            Some(PathBuf::from("/Applications/Zynk.app")),
            dirs::home_dir().map(|h| h.join("Applications/Zynk.app")),
        ]
        .into_iter()
        .flatten()
        {
            if base.exists() {
                return Some(base);
            }
        }
        // Ask LaunchServices via JXA if Zynk is installed elsewhere.
        let out = Command::new("osascript")
            .args([
                "-l",
                "JavaScript",
                "-e",
                r#"ObjC.import("AppKit"); var u = $.NSWorkspace.sharedWorkspace.URLForApplicationWithBundleIdentifier("it.zynk"); u && !u.isNil() ? ObjC.unwrap(u.path) : "";"#,
            ])
            .stdin(Stdio::null())
            .stderr(Stdio::null())
            .output()
            .ok()?;
        let found = String::from_utf8_lossy(&out.stdout).trim().to_owned();
        if !found.is_empty() {
            let p = PathBuf::from(found);
            if p.exists() {
                return Some(p);
            }
        }
        None
    }

    fn service_name(mode: Mode) -> &'static str {
        match mode {
            Mode::Send => "Send with Zynk",
            Mode::Share => "Share Link with Zynk",
        }
    }

    fn perform_service(mode: Mode, paths: &[PathBuf]) -> io::Result<bool> {
        let mut cmd = Command::new("osascript");
        cmd.args(["-l", "JavaScript", "-e", PERFORM_SERVICE_JXA, "--"]);
        cmd.arg(service_name(mode));
        for p in paths {
            cmd.arg(p);
        }
        let out = cmd.stdin(Stdio::null()).output()?;
        if !out.status.success() {
            return Ok(false);
        }
        Ok(String::from_utf8_lossy(&out.stdout).trim() == "ok")
    }

    fn launch_zynk() {
        let mut cmd = Command::new("open");
        cmd.arg("-g");
        if let Some(p) = env_path(APP_ENV).filter(|p| p.exists()) {
            cmd.arg("-a").arg(p);
        } else {
            cmd.arg("-b").arg(BUNDLE_ID);
        }
        let _ = cmd
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status();
    }

    pub(super) fn hand_over(mode: Mode, paths: &[PathBuf]) -> io::Result<()> {
        if perform_service(mode, paths)? {
            return Ok(());
        }
        launch_zynk();
        let deadline = Instant::now() + START_WAIT;
        while Instant::now() < deadline {
            std::thread::sleep(POLL);
            if perform_service(mode, paths)? {
                return Ok(());
            }
        }
        Err(io::Error::other(format!(
            "Zynk did not respond to the '{}' service",
            service_name(mode)
        )))
    }
}

#[cfg(windows)]
mod windows {
    use std::{
        fs::OpenOptions,
        io::Write as _,
        time::{Duration, Instant},
    };

    use winreg::{RegKey, enums::HKEY_LOCAL_MACHINE};

    use super::{APP_ENV, Command, Mode, PathBuf, Stdio, env_path, io};

    const SEND_PIPE: &str = r"\\.\pipe\ZynkShare";
    const SHARE_PIPE: &str = r"\\.\pipe\ZynkWebShare";
    const PACKAGE_PREFIX: &str = "GlobalZoneLimited.Zynk_";
    const START_WAIT: Duration = Duration::from_secs(12);
    const POLL: Duration = Duration::from_millis(250);

    pub(super) fn takes_sends() -> bool {
        let hklm = RegKey::predef(HKEY_LOCAL_MACHINE);
        let build = hklm
            .open_subkey(r"SOFTWARE\Microsoft\Windows NT\CurrentVersion")
            .and_then(|k| k.get_value::<String, _>("CurrentBuildNumber"))
            .ok()
            .and_then(|s| s.trim().parse::<u32>().ok());
        build.is_none_or(|b| b >= 19041)
    }

    pub(super) fn app_exe() -> Option<PathBuf> {
        if let Some(p) = env_path(APP_ENV) {
            return p.is_file().then_some(p);
        }
        let mut candidates = Vec::new();
        if let Some(local) = std::env::var_os("LOCALAPPDATA") {
            candidates.push(PathBuf::from(&local).join(r"Programs\Zynk\Zynk.exe"));
            candidates.push(PathBuf::from(local).join(r"Zynk\Zynk.exe"));
        }
        if let Some(pf) = std::env::var_os("ProgramFiles") {
            candidates.push(PathBuf::from(pf).join(r"Zynk\Zynk.exe"));
        }
        candidates.into_iter().find(|p| p.is_file())
    }

    pub(super) fn package_family() -> Option<String> {
        let local = std::env::var_os("LOCALAPPDATA")?;
        let packages = PathBuf::from(local).join("Packages");
        let entries = std::fs::read_dir(packages).ok()?;
        for entry in entries.flatten() {
            let name = entry.file_name().to_string_lossy().into_owned();
            if name.starts_with(PACKAGE_PREFIX) {
                return Some(name);
            }
        }
        None
    }

    fn pipe_name(mode: Mode) -> &'static str {
        match mode {
            Mode::Send => SEND_PIPE,
            Mode::Share => SHARE_PIPE,
        }
    }

    fn write_pipe(mode: Mode, paths: &[PathBuf]) -> io::Result<()> {
        let mut pipe = OpenOptions::new().write(true).open(pipe_name(mode))?;
        let mut payload = String::new();
        for p in paths {
            payload.push_str(&p.to_string_lossy());
            payload.push('\n');
        }
        pipe.write_all(payload.as_bytes())?;
        pipe.flush()
    }

    pub(super) fn hand_over(mode: Mode, paths: &[PathBuf]) -> io::Result<()> {
        if write_pipe(mode, paths).is_ok() {
            return Ok(());
        }
        if let Some(exe) = app_exe() {
            let flag = match mode {
                Mode::Send => "--share",
                Mode::Share => "--web-share",
            };
            Command::new(exe)
                .arg(flag)
                .args(paths)
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .spawn()?;
            return Ok(());
        }
        if let Some(family) = package_family() {
            let target = format!(r"shell:AppsFolder\{family}!Zynk");
            Command::new("explorer.exe")
                .arg(target)
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .spawn()?;
            let deadline = Instant::now() + START_WAIT;
            while Instant::now() < deadline {
                std::thread::sleep(POLL);
                if write_pipe(mode, paths).is_ok() {
                    return Ok(());
                }
            }
            return Err(io::Error::other("Zynk did not accept files in time"));
        }
        Err(io::Error::new(
            io::ErrorKind::NotFound,
            "Zynk is not installed",
        ))
    }
}

#[cfg(not(any(target_os = "macos", windows)))]
mod linux {
    use super::{
        APP_ENV, Command, Mode, PathBuf, Stdio, env_path, exec_from_desktop, io, scrub_child_env,
    };

    pub(super) fn app_exe() -> Option<PathBuf> {
        if let Some(p) = env_path(APP_ENV) {
            return p.is_file().then_some(p);
        }
        if let Some(path) = std::env::var_os("PATH")
            && let Some(found) = std::env::split_paths(&path)
                .map(|d| d.join("zynk"))
                .find(|p| p.is_file())
        {
            return Some(found);
        }
        for dir in desktop_dirs() {
            for name in ["it.zynk.desktop", "zynk.desktop"] {
                let file = dir.join(name);
                if let Ok(text) = std::fs::read_to_string(&file)
                    && let Some(prog) = exec_from_desktop(&text)
                {
                    let p = PathBuf::from(&prog);
                    if p.is_file() {
                        return Some(p);
                    }
                }
            }
        }
        None
    }

    fn desktop_dirs() -> Vec<PathBuf> {
        let mut dirs = Vec::new();
        if let Some(data) = std::env::var_os("XDG_DATA_HOME").filter(|v| !v.is_empty()) {
            dirs.push(PathBuf::from(data).join("applications"));
        } else if let Some(home) = dirs::home_dir() {
            dirs.push(home.join(".local/share/applications"));
        }
        dirs.push(PathBuf::from("/usr/local/share/applications"));
        dirs.push(PathBuf::from("/usr/share/applications"));
        dirs
    }

    pub(super) fn hand_over(mode: Mode, paths: &[PathBuf]) -> io::Result<()> {
        let exe = app_exe()
            .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "Zynk is not installed"))?;
        let flag = match mode {
            Mode::Send => "--share",
            Mode::Share => "--web-share",
        };
        let mut cmd = Command::new(exe);
        scrub_child_env(&mut cmd);
        cmd.arg(flag)
            .args(paths)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()?;
        Ok(())
    }
}

/// Extracts the program path from a freedesktop `.desktop` file's `Exec=` line, handling
/// quoted paths with spaces and backslash escapes.
#[cfg_attr(any(target_os = "macos", windows), allow(dead_code))]
fn exec_from_desktop(contents: &str) -> Option<OsString> {
    for line in contents.lines() {
        let trimmed = line.trim();
        if let Some(rest) = trimmed.strip_prefix("Exec=") {
            return parse_desktop_exec_program(rest);
        }
    }
    None
}

#[cfg_attr(any(target_os = "macos", windows), allow(dead_code))]
fn parse_desktop_exec_program(exec: &str) -> Option<OsString> {
    let mut chars = exec.trim_start().chars().peekable();
    let mut out = String::new();
    let mut quoted = false;
    while let Some(c) = chars.next() {
        match c {
            '"' => quoted = !quoted,
            '\\' if quoted => {
                if let Some(next) = chars.next() {
                    out.push(next);
                }
            }
            c if c.is_whitespace() && !quoted => break,
            c => out.push(c),
        }
    }
    (!out.is_empty()).then(|| OsString::from(out))
}

/// Keeps helper usage visible across all target platforms.
#[allow(dead_code)]
fn _check_path(p: &Path) -> bool {
    p.exists()
}

#[cfg(test)]
mod tests {
    use super::{OsString, exec_from_desktop, parse_desktop_exec_program};

    #[test]
    fn parses_desktop_exec_with_spaces() {
        let desktop = "[Desktop Entry]\nName=Zynk\nExec=\"/home/user/My Apps/Zynk.AppImage\" %F\n";
        assert_eq!(
            exec_from_desktop(desktop),
            Some(OsString::from("/home/user/My Apps/Zynk.AppImage"))
        );
        assert_eq!(
            parse_desktop_exec_program("/usr/bin/zynk --share %F"),
            Some(OsString::from("/usr/bin/zynk"))
        );
    }
}
