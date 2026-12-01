//! Mark-of-the-Web: when an archive carries a `Zone.Identifier` alternate data stream (it
//! was downloaded), every extracted file gets the same zone information, so Windows keeps
//! warning about downloaded executables and Office opens documents in Protected View (as
//! 7-Zip's `-snz` does).
//!
//! On macOS the same job falls to the `com.apple.quarantine` extended attribute: a
//! quarantined archive passes its value on to every extracted file and folder (as Archive
//! Utility does), so Gatekeeper still checks apps and executables that came out of a
//! download. Mac executables need no extension, so there every policy but `Off` marks all.
//!
//! Parsing, rendering and the policy are plain logic, tested everywhere; reading and
//! writing the stream (`path:Zone.Identifier`) only happens on Windows, the attribute only
//! on macOS (and on Linux in this crate's own tests, under a `user.` name).

use std::{fmt::Write as _, path::Path};

pub use baler_io::MarkOfTheWeb;

/// The `[ZoneTransfer]` section of a `Zone.Identifier` stream, keys in their original
/// order (`ZoneId`, `ReferrerUrl`, `HostUrl`, `LastWriterPackageFamilyName` ...).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ZoneInfo {
    pub fields: Vec<(String, String)>,
}

impl ZoneInfo {
    /// Parses a `Zone.Identifier` stream; `None` without a numeric `ZoneId`.
    #[must_use]
    pub fn parse(text: &str) -> Option<Self> {
        let text = text.strip_prefix('\u{feff}').unwrap_or(text);
        let mut in_section = false;
        let mut fields = Vec::new();
        for line in text.lines() {
            let line = line.trim();
            if line.starts_with('[') {
                in_section = line.eq_ignore_ascii_case("[ZoneTransfer]");
                continue;
            }
            if !in_section || line.is_empty() || line.starts_with(';') {
                continue;
            }
            if let Some((k, v)) = line.split_once('=') {
                let (k, v) = (k.trim(), v.trim());
                // Keep values on one line, whatever the source held.
                if !k.is_empty() && !v.contains(['\r', '\n']) {
                    fields.push((k.to_owned(), v.to_owned()));
                }
            }
        }
        let info = Self { fields };
        info.zone_id()?;
        Some(info)
    }

    fn get(&self, key: &str) -> Option<&str> {
        self.fields
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(key))
            .map(|(_, v)| v.as_str())
    }

    /// 0 local machine, 1 intranet, 2 trusted, 3 Internet, 4 restricted.
    #[must_use]
    pub fn zone_id(&self) -> Option<u32> {
        self.get("ZoneId")?.parse().ok()
    }

    #[must_use]
    pub fn referrer_url(&self) -> Option<&str> {
        self.get("ReferrerUrl")
    }

    #[must_use]
    pub fn host_url(&self) -> Option<&str> {
        self.get("HostUrl")
    }

    /// The stream to write to extracted files: `ZoneId` first, other fields as found, and
    /// CRLF line endings as Windows writes them.
    #[must_use]
    pub fn render(&self) -> String {
        let mut out = String::from("[ZoneTransfer]\r\n");
        let zone = self.zone_id().unwrap_or(3);
        let _ = write!(out, "ZoneId={zone}\r\n");
        for (k, v) in &self.fields {
            if !k.eq_ignore_ascii_case("ZoneId") {
                let _ = write!(out, "{k}={v}\r\n");
            }
        }
        out
    }

    /// Whether extracted files should be marked at all: only zones that make Windows warn
    /// (Internet and Restricted).
    #[must_use]
    pub fn is_untrusted(&self) -> bool {
        self.zone_id().is_some_and(|z| z >= 3)
    }
}

/// Extensions Windows (Attachment Manager) and Office treat as risky when downloaded:
/// executables, scripts, installers, shortcuts, disk images and macro-capable documents.
const RISKY: &[&str] = &[
    "ade",
    "adp",
    "app",
    "application",
    "appref-ms",
    "appx",
    "appxbundle",
    "asp",
    "aspx",
    "bas",
    "bat",
    "bgi",
    "cab",
    "cer",
    "chm",
    "cmd",
    "cnt",
    "com",
    "cpl",
    "crt",
    "csh",
    "der",
    "diagcab",
    "dll",
    "doc",
    "docm",
    "docx",
    "dot",
    "dotm",
    "dotx",
    "exe",
    "fxp",
    "gadget",
    "grp",
    "hlp",
    "hpj",
    "hta",
    "htm",
    "html",
    "img",
    "inf",
    "ins",
    "iso",
    "isp",
    "its",
    "jar",
    "jnlp",
    "js",
    "jse",
    "ksh",
    "lnk",
    "mad",
    "maf",
    "mag",
    "mam",
    "maq",
    "mar",
    "mas",
    "mat",
    "mau",
    "mav",
    "maw",
    "mcf",
    "mda",
    "mdb",
    "mde",
    "mdt",
    "mdw",
    "mdz",
    "mht",
    "mhtml",
    "msc",
    "msh",
    "msh1",
    "msh1xml",
    "msh2",
    "msh2xml",
    "mshxml",
    "msi",
    "msix",
    "msixbundle",
    "msp",
    "mst",
    "msu",
    "one",
    "onepkg",
    "ops",
    "osd",
    "pcd",
    "pdf",
    "pif",
    "pl",
    "plg",
    "pot",
    "potm",
    "potx",
    "ppa",
    "ppam",
    "pps",
    "ppsm",
    "ppsx",
    "ppt",
    "pptm",
    "pptx",
    "prf",
    "prg",
    "ps1",
    "ps1xml",
    "ps2",
    "ps2xml",
    "psc1",
    "psc2",
    "psd1",
    "psdm1",
    "psm1",
    "pst",
    "py",
    "pyc",
    "pyo",
    "pyw",
    "pyz",
    "pyzw",
    "reg",
    "rtf",
    "scf",
    "scr",
    "sct",
    "settingcontent-ms",
    "shb",
    "shs",
    "slk",
    "svg",
    "theme",
    "tmp",
    "url",
    "vb",
    "vbe",
    "vbp",
    "vbs",
    "vhd",
    "vhdx",
    "vsmacros",
    "vsw",
    "webpnp",
    "website",
    "ws",
    "wsb",
    "wsc",
    "wsf",
    "wsh",
    "xbap",
    "xla",
    "xlam",
    "xll",
    "xls",
    "xlsb",
    "xlsm",
    "xlsx",
    "xlt",
    "xltm",
    "xltx",
    "xnk",
];

/// Whether a file name has an extension Windows treats as risky.
#[must_use]
pub fn is_risky(name: &str) -> bool {
    name.rsplit_once('.').is_some_and(|(stem, ext)| {
        !stem.is_empty() && RISKY.iter().any(|r| r.eq_ignore_ascii_case(ext))
    })
}

/// Whether a file extracted as `name` gets the mark under `policy`.
#[must_use]
pub fn should_mark(policy: MarkOfTheWeb, name: &str) -> bool {
    match policy {
        MarkOfTheWeb::Off => false,
        MarkOfTheWeb::All => true,
        MarkOfTheWeb::Risky => is_risky(name),
    }
}

/// Where a downloaded archive came from, as the platform records it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Provenance {
    /// Windows: the archive's untrusted `Zone.Identifier`.
    Zone(ZoneInfo),
    /// macOS: the archive's `com.apple.quarantine` value, copied as is.
    Quarantine(Vec<u8>),
}

impl Provenance {
    /// Whether folders are marked too (a macOS app is a folder).
    #[must_use]
    pub fn marks_dirs(&self) -> bool {
        matches!(self, Self::Quarantine(_))
    }
}

/// Where `archive` came from, when it was downloaded and `policy` is not `Off`. Always
/// `None` off Windows and macOS.
#[must_use]
pub fn archive_provenance(archive: &Path, policy: MarkOfTheWeb) -> Option<Provenance> {
    if policy == MarkOfTheWeb::Off {
        return None;
    }
    if let Some(value) = quarantine::read(archive) {
        return Some(Provenance::Quarantine(value));
    }
    let text = read_stream(archive)?;
    ZoneInfo::parse(&text)
        .filter(ZoneInfo::is_untrusted)
        .map(Provenance::Zone)
}

/// Marks the extracted file or folder at `path` (named `name` in the archive) if `policy`
/// says so.
pub fn mark(
    path: &Path,
    name: &str,
    from: &Provenance,
    policy: MarkOfTheWeb,
) -> std::io::Result<()> {
    match from {
        Provenance::Zone(zone) if should_mark(policy, name) => write_stream(path, &zone.render()),
        Provenance::Zone(_) => Ok(()),
        Provenance::Quarantine(_) if policy == MarkOfTheWeb::Off => Ok(()),
        Provenance::Quarantine(value) => quarantine::write(path, value),
    }
}

/// The quarantine attribute, where there is one to read and write.
#[cfg(any(target_os = "macos", all(test, target_os = "linux")))]
mod quarantine {
    use std::path::Path;

    #[cfg(target_os = "macos")]
    pub(super) const NAME: &str = "com.apple.quarantine";
    /// Linux keeps unprivileged attributes under `user.`; used by the tests only.
    #[cfg(not(target_os = "macos"))]
    pub(super) const NAME: &str = "user.com.apple.quarantine";

    pub(super) fn read(path: &Path) -> Option<Vec<u8>> {
        xattr::get(path, NAME)
            .ok()
            .flatten()
            .filter(|v| !v.is_empty())
    }

    pub(super) fn write(path: &Path, value: &[u8]) -> std::io::Result<()> {
        xattr::set(path, NAME, value)
    }
}

#[cfg(not(any(target_os = "macos", all(test, target_os = "linux"))))]
mod quarantine {
    use std::path::Path;

    pub(super) fn read(_path: &Path) -> Option<Vec<u8>> {
        None
    }

    #[allow(clippy::unnecessary_wraps)] // the macOS twin can fail
    pub(super) fn write(_path: &Path, _value: &[u8]) -> std::io::Result<()> {
        Ok(())
    }
}

#[cfg(windows)]
fn stream_path(path: &Path) -> std::path::PathBuf {
    let mut s = path.as_os_str().to_owned();
    s.push(":Zone.Identifier");
    s.into()
}

#[cfg(windows)]
fn read_stream(path: &Path) -> Option<String> {
    let bytes = std::fs::read(stream_path(path)).ok()?;
    // Usually ANSI/UTF-8; tolerate anything.
    Some(String::from_utf8_lossy(&bytes).into_owned())
}

#[cfg(windows)]
fn write_stream(path: &Path, text: &str) -> std::io::Result<()> {
    std::fs::write(stream_path(path), text)
}

#[cfg(not(windows))]
fn read_stream(_path: &Path) -> Option<String> {
    None
}

#[cfg(not(windows))]
#[allow(clippy::unnecessary_wraps)] // the Windows twin can fail
fn write_stream(_path: &Path, _text: &str) -> std::io::Result<()> {
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A quarantined zip passes its attribute to every file and folder extracted, also
    /// folders only implied by a path, and to nothing outside the destination.
    #[cfg(target_os = "linux")]
    #[test]
    fn quarantine_reaches_files_and_folders() {
        use crate::{CreateOptions, Destination, Engine, ExtractOptions};
        const VALUE: &[u8] = b"0083;6740a1b2;Safari;6A1E0F1B-2C3D-4E5F-8091-A2B3C4D5E6F7";
        let tmp = tempfile::tempdir().unwrap();
        let src = tmp.path().join("src");
        std::fs::create_dir_all(src.join("Tool.app/Contents/MacOS")).unwrap();
        std::fs::write(src.join("Tool.app/Contents/MacOS/tool"), b"#!/bin/sh\n").unwrap();
        std::fs::write(src.join("readme.txt"), b"hi").unwrap();
        let zip = tmp.path().join("dl.zip");
        Engine::default()
            .create(
                &zip,
                &[src],
                &CreateOptions::default(),
                &baler_core::NoProgress,
            )
            .unwrap();
        if xattr::set(&zip, quarantine::NAME, VALUE).is_err() {
            eprintln!("skipped: no user xattrs on this file system");
            return;
        }
        let progress: std::sync::Arc<dyn baler_core::Progress> =
            std::sync::Arc::new(baler_core::NoProgress);
        for (policy, marked) in [
            (MarkOfTheWeb::All, true),
            (MarkOfTheWeb::Risky, true),
            (MarkOfTheWeb::Off, false),
        ] {
            let dest = tmp.path().join(format!("out-{policy:?}"));
            std::fs::create_dir(&dest).unwrap();
            let opts = ExtractOptions {
                mark_of_the_web: policy,
                ..ExtractOptions::default()
            };
            Engine::default()
                .extract(&zip, &Destination::Into(dest.clone()), opts, &progress)
                .unwrap();
            for rel in [
                "src/readme.txt",
                "src/Tool.app",
                "src/Tool.app/Contents/MacOS",
                "src/Tool.app/Contents/MacOS/tool",
            ] {
                let got = quarantine::read(&dest.join(rel));
                assert_eq!(got.as_deref() == Some(VALUE), marked, "{policy:?} {rel}");
            }
            assert!(quarantine::read(&dest).is_none(), "the destination itself");
        }
    }

    const EDGE: &str = "[ZoneTransfer]\r\nZoneId=3\r\nReferrerUrl=https://example.com/page\r\n\
                        HostUrl=https://cdn.example.com/x.zip\r\n";

    #[test]
    fn parses_and_renders() {
        let z = ZoneInfo::parse(EDGE).unwrap();
        assert_eq!(z.zone_id(), Some(3));
        assert_eq!(z.referrer_url(), Some("https://example.com/page"));
        assert_eq!(z.host_url(), Some("https://cdn.example.com/x.zip"));
        assert!(z.is_untrusted());
        assert_eq!(z.render(), EDGE);
        assert_eq!(ZoneInfo::parse(&z.render()), Some(z));
    }

    #[test]
    fn tolerant_parsing() {
        let z = ZoneInfo::parse("\u{feff}[zonetransfer]\nZoneId = 4\nLastWriterPackageFamilyName=Microsoft.Edge\n[Other]\nZoneId=0\n").unwrap();
        assert_eq!(z.zone_id(), Some(4));
        assert_eq!(
            z.render(),
            "[ZoneTransfer]\r\nZoneId=4\r\nLastWriterPackageFamilyName=Microsoft.Edge\r\n"
        );
        assert!(ZoneInfo::parse("[ZoneTransfer]\nHostUrl=x\n").is_none());
        assert!(ZoneInfo::parse("ZoneId=3\n").is_none());
        assert!(ZoneInfo::parse("[ZoneTransfer]\nZoneId=abc\n").is_none());
        assert!(
            !ZoneInfo::parse("[ZoneTransfer]\nZoneId=2\n")
                .unwrap()
                .is_untrusted()
        );
    }

    #[test]
    fn policy() {
        for (name, risky) in [
            ("setup.exe", true),
            ("SETUP.EXE", true),
            ("doc.docm", true),
            ("run.ps1", true),
            ("a.tar.lnk", true),
            ("photo.jpg", false),
            ("readme.txt", false),
            ("exe", false),
            (".bat", false),
            ("dir/x.Bat", true),
        ] {
            assert_eq!(is_risky(name), risky, "{name}");
            assert_eq!(should_mark(MarkOfTheWeb::Risky, name), risky, "{name}");
            assert!(should_mark(MarkOfTheWeb::All, name));
            assert!(!should_mark(MarkOfTheWeb::Off, name));
        }
        assert_eq!(MarkOfTheWeb::default(), MarkOfTheWeb::All);
    }

    #[test]
    fn no_stream_off_windows() {
        let dir = tempfile::tempdir().unwrap();
        let f = dir.path().join("a.zip");
        std::fs::write(&f, b"x").unwrap();
        if cfg!(not(windows)) {
            assert!(archive_provenance(&f, MarkOfTheWeb::All).is_none());
        }
        assert!(archive_provenance(&f, MarkOfTheWeb::Off).is_none());
    }

    #[cfg(windows)]
    #[test]
    fn stream_round_trip_on_ntfs() {
        let dir = tempfile::tempdir().unwrap();
        let archive = dir.path().join("a.zip");
        std::fs::write(&archive, b"x").unwrap();
        if write_stream(&archive, EDGE).is_err() {
            return; // not NTFS
        }
        let zone = archive_provenance(&archive, MarkOfTheWeb::All).unwrap();
        let out = dir.path().join("setup.exe");
        std::fs::write(&out, b"y").unwrap();
        mark(&out, "setup.exe", &zone, MarkOfTheWeb::Risky).unwrap();
        assert_eq!(read_stream(&out).unwrap(), EDGE);
    }
}
