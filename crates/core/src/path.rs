use std::{
    borrow::Cow,
    fmt,
    path::{Component, Path, PathBuf},
};

use unicode_normalization::{IsNormalized, UnicodeNormalization, is_nfc_quick};

use crate::{Error, Result, error::UnsafeReason};

/// A relative, normalised, `/`-separated path that can never escape its extraction root.
///
/// Leading separators are stripped (like GNU tar), `.` and empty components dropped, and
/// `..` rejected outright, as are Windows drive prefixes (`C:`) and UNC/device prefixes
/// (`\\server`, `\\?\`, `//?/`). Platform-specific rules are applied by
/// [`ArchivePath::to_native`].
#[derive(Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct ArchivePath(String);

impl ArchivePath {
    pub fn new(raw: &str) -> Result<Self> {
        if has_drive_prefix(raw) {
            return Err(Error::unsafe_path(raw, UnsafeReason::DrivePrefix));
        }
        if is_unc_or_device(raw) {
            return Err(Error::unsafe_path(raw, UnsafeReason::UncOrDevice));
        }
        let mut out = String::with_capacity(raw.len());
        for part in raw.split(['/', '\\']) {
            match part {
                "" | "." => {}
                ".." => return Err(Error::unsafe_path(raw, UnsafeReason::ParentDir)),
                p if p.contains('\0') => return Err(Error::unsafe_path(raw, UnsafeReason::Nul)),
                p => {
                    if !out.is_empty() {
                        out.push('/');
                    }
                    out.push_str(p);
                }
            }
        }
        if out.is_empty() {
            return Err(Error::unsafe_path(raw, UnsafeReason::Empty));
        }
        Ok(Self(out))
    }

    /// True for names that denote the archive root itself, like `./` (skipped, not errors).
    #[must_use]
    pub fn is_root(raw: &str) -> bool {
        !raw.is_empty() && raw.split(['/', '\\']).all(|p| p.is_empty() || p == ".")
    }

    pub fn from_bytes(raw: &[u8]) -> Result<Self> {
        Self::new(&String::from_utf8_lossy(raw))
    }

    /// Builds an archive path from a relative filesystem path.
    pub fn from_fs(rel: &Path) -> Result<Self> {
        let mut parts = Vec::new();
        for c in rel.components() {
            match c {
                // Stored in NFC, so names read the same everywhere (macOS file systems hand
                // out decomposed NFD names).
                Component::Normal(p) => parts.push(nfc(p.to_str().ok_or_else(|| {
                    Error::Unsupported(format!("non-UTF-8 file name `{}`", rel.display()))
                })?)),
                Component::CurDir => {}
                _ => {
                    return Err(Error::unsafe_path(
                        &rel.to_string_lossy(),
                        UnsafeReason::NotRelative,
                    ));
                }
            }
        }
        Self::new(&parts.join("/"))
    }

    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }

    pub fn components(&self) -> impl Iterator<Item = &str> {
        self.0.split('/')
    }

    #[must_use]
    pub fn top_level(&self) -> &str {
        self.0.split('/').next().unwrap_or(&self.0)
    }

    #[must_use]
    pub fn file_name(&self) -> &str {
        self.0.rsplit('/').next().unwrap_or(&self.0)
    }

    #[must_use]
    pub fn parent(&self) -> Option<Self> {
        self.0.rsplit_once('/').map(|(p, _)| Self(p.to_owned()))
    }

    /// Both sides are already validated, so concatenation stays valid.
    #[must_use]
    pub fn join(&self, child: &Self) -> Self {
        Self(format!("{}/{}", self.0, child.0))
    }

    /// Replaces the last component; `name` must be a single valid component.
    pub fn with_file_name(&self, name: &str) -> Result<Self> {
        let leaf = Self::new(name)?;
        if leaf.depth() != 1 {
            return Err(Error::unsafe_path(name, UnsafeReason::NotSingleComponent));
        }
        Ok(self.parent().map_or(leaf.clone(), |p| p.join(&leaf)))
    }

    #[must_use]
    pub fn depth(&self) -> usize {
        self.0.split('/').count()
    }

    /// Joins onto `root`. On Windows, names the file system cannot hold (reserved device
    /// names, `<>:"|?*`, trailing dots or spaces) are mapped to safe ones by
    /// [`windows_safe_name`]; anything still not a plain file name is rejected.
    pub fn to_native(&self, root: &Path) -> Result<PathBuf> {
        let mut out = root.to_path_buf();
        for part in self.components() {
            let part = native_name(part);
            if let Err(reason) = single_normal(&part) {
                return Err(Error::unsafe_path(&self.0, reason));
            }
            out.push(&*part);
        }
        Ok(out)
    }

    /// Whether [`ArchivePath::to_native`] accepts this path, without building it.
    pub fn check_native(&self) -> Result<()> {
        for part in self.components() {
            if let Err(reason) = single_normal(&native_name(part)) {
                return Err(Error::unsafe_path(&self.0, reason));
            }
        }
        Ok(())
    }

    /// The same path in Unicode NFC.
    #[must_use]
    pub fn to_nfc(&self) -> Cow<'_, Self> {
        match nfc(&self.0) {
            Cow::Borrowed(_) => Cow::Borrowed(self),
            Cow::Owned(s) => Cow::Owned(Self(s)),
        }
    }

    /// Equal up to Unicode normalisation (`é` precomposed or as `e` + accent), the way
    /// macOS file systems compare names.
    #[must_use]
    pub fn same_name(&self, other: &Self) -> bool {
        self.0 == other.0 || (!self.0.is_ascii() && nfc(&self.0) == nfc(&other.0))
    }

    /// Lexically resolves a symlink stored at `self` pointing to `target`, failing if the
    /// result would leave the extraction root.
    pub fn resolve_link(&self, target: &str) -> Result<Self> {
        let escape = |reason: UnsafeReason| Error::UnsafeLink {
            path: self.0.clone(),
            target: target.to_owned(),
            reason: reason.as_str(),
        };
        if target.starts_with(['/', '\\']) || has_drive_prefix(target) {
            return Err(escape(UnsafeReason::AbsoluteTarget));
        }
        let mut stack: Vec<&str> = self.components().collect();
        stack.pop();
        for part in target.split(['/', '\\']) {
            match part {
                "" | "." => {}
                ".." => {
                    stack
                        .pop()
                        .ok_or_else(|| escape(UnsafeReason::TargetEscapes))?;
                }
                p => stack.push(p),
            }
        }
        if stack.is_empty() {
            return Err(escape(UnsafeReason::TargetIsRoot));
        }
        Self::new(&stack.join("/"))
    }
}

fn has_drive_prefix(s: &str) -> bool {
    let b = s.as_bytes();
    b.len() >= 2 && b[0].is_ascii_alphabetic() && b[1] == b':'
}

/// `\\server\share`, `\\?\C:\x`, `\\.\device` and their `/` spellings of the verbatim
/// and device forms. (`//x` alone is an absolute POSIX path and is made relative.)
fn is_unc_or_device(s: &str) -> bool {
    s.starts_with("\\\\")
        || s.starts_with("\\/")
        || s.starts_with("/\\")
        || s.starts_with("//?/")
        || s.starts_with("//./")
}

/// `s` in Unicode NFC; borrows when it already is (always for ASCII).
#[must_use]
pub fn nfc(s: &str) -> Cow<'_, str> {
    if s.is_ascii() || is_nfc_quick(s.chars()) == IsNormalized::Yes {
        Cow::Borrowed(s)
    } else {
        Cow::Owned(s.nfc().collect())
    }
}

/// Device names Windows reserves in every directory, with or without an extension.
const WINDOWS_RESERVED: [&str; 30] = [
    "CON",
    "PRN",
    "AUX",
    "NUL",
    "COM0",
    "COM1",
    "COM2",
    "COM3",
    "COM4",
    "COM5",
    "COM6",
    "COM7",
    "COM8",
    "COM9",
    "COM\u{b9}",
    "COM\u{b2}",
    "COM\u{b3}",
    "LPT0",
    "LPT1",
    "LPT2",
    "LPT3",
    "LPT4",
    "LPT5",
    "LPT6",
    "LPT7",
    "LPT8",
    "LPT9",
    "LPT\u{b9}",
    "LPT\u{b2}",
    "LPT\u{b3}",
];

/// Maps one path component to a name Windows can create, the way 7-Zip does: characters
/// Windows forbids (`<>:"|?*`, control characters) and trailing dots and spaces become `_`,
/// and reserved device names (`CON`, `nul.txt`, `COM1` ...) get a leading `_`. Names that
/// need no change are borrowed. Pure logic, so it is tested on every platform.
#[must_use]
pub fn windows_safe_name(part: &str) -> Cow<'_, str> {
    let bad = |c: char| c.is_control() || "<>:\"|?*".contains(c);
    let trailing = part.len() - part.trim_end_matches(['.', ' ']).len();
    let stem = part.split('.').next().unwrap_or(part).trim_end_matches(' ');
    let reserved = WINDOWS_RESERVED
        .iter()
        .any(|r| r.eq_ignore_ascii_case(stem))
        || ["CONIN$", "CONOUT$"]
            .iter()
            .any(|r| r.eq_ignore_ascii_case(stem));
    if trailing == 0 && !reserved && !part.contains(bad) {
        return Cow::Borrowed(part);
    }
    let keep = part.len() - trailing;
    let mut out = String::with_capacity(part.len() + 1);
    if reserved {
        out.push('_');
    }
    out.extend(part[..keep].chars().map(|c| if bad(c) { '_' } else { c }));
    out.extend(std::iter::repeat_n('_', trailing));
    Cow::Owned(out)
}

#[cfg(windows)]
fn native_name(part: &str) -> Cow<'_, str> {
    windows_safe_name(part)
}

#[cfg(not(windows))]
fn native_name(part: &str) -> Cow<'_, str> {
    Cow::Borrowed(part)
}

fn single_normal(part: &str) -> std::result::Result<(), UnsafeReason> {
    // The common case, without `Path`'s component parser (on every extracted entry).
    #[cfg(unix)]
    if !matches!(part, "" | "." | "..") && !part.contains('/') {
        return Ok(());
    }
    let mut comps = Path::new(part).components();
    match (comps.next(), comps.next()) {
        (Some(Component::Normal(_)), None) => Ok(()),
        _ => Err(UnsafeReason::NotPlainName),
    }
}

/// Hashes and compares as its string, so maps keyed by paths can be searched with `&str`.
impl std::borrow::Borrow<str> for ArchivePath {
    fn borrow(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for ArchivePath {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl fmt::Debug for ArchivePath {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Debug::fmt(&self.0, f)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalises() {
        assert_eq!(ArchivePath::new("/a//./b/").unwrap().as_str(), "a/b");
        assert_eq!(ArchivePath::new("a\\b").unwrap().as_str(), "a/b");
    }

    #[test]
    fn rejects_traversal() {
        for bad in ["..", "a/../b", "../../etc/passwd", "", "/", "a\0b", "..\\x"] {
            assert!(ArchivePath::new(bad).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn joins() {
        let p = ArchivePath::new("a/b.zip").unwrap();
        assert_eq!(p.file_name(), "b.zip");
        assert_eq!(p.with_file_name("b").unwrap().as_str(), "a/b");
        assert!(p.with_file_name("x/y").is_err());
        assert_eq!(
            p.join(&ArchivePath::new("c").unwrap()).as_str(),
            "a/b.zip/c"
        );
        assert_eq!(
            ArchivePath::new("top")
                .unwrap()
                .with_file_name("t")
                .unwrap()
                .as_str(),
            "t"
        );
    }

    #[test]
    fn root_names() {
        assert!(ArchivePath::is_root("./"));
        assert!(ArchivePath::is_root("/"));
        assert!(!ArchivePath::is_root(""));
        assert!(!ArchivePath::is_root("./a"));
    }

    #[test]
    fn links() {
        let p = ArchivePath::new("a/b/link").unwrap();
        assert_eq!(p.resolve_link("../c").unwrap().as_str(), "a/c");
        assert_eq!(p.resolve_link("x/./y").unwrap().as_str(), "a/b/x/y");
        for bad in ["/etc", "../../..", "../../../x", "C:\\x", "\\\\server\\x"] {
            assert!(p.resolve_link(bad).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn rejects_drive_and_unc_prefixes() {
        for bad in [
            "C:x",
            "C:\\Windows\\x",
            "c:/x",
            "\\\\server\\share\\x",
            "\\\\?\\C:\\x",
            "\\\\.\\PhysicalDrive0",
            "//?/C:/x",
            "//./pipe/x",
        ] {
            assert!(ArchivePath::new(bad).is_err(), "{bad:?}");
        }
        // A POSIX `//x` is just an absolute path, made relative.
        assert_eq!(ArchivePath::new("//x/y").unwrap().as_str(), "x/y");
        assert_eq!(ArchivePath::new("a/C:b").unwrap().as_str(), "a/C:b");
    }

    #[test]
    fn windows_name_mapping() {
        let table = [
            ("plain.txt", "plain.txt"),
            ("con", "_con"),
            ("CON", "_CON"),
            ("nul.txt", "_nul.txt"),
            ("Aux.tar.gz", "_Aux.tar.gz"),
            ("com1", "_com1"),
            ("LPT9.log", "_LPT9.log"),
            ("COM\u{b9}", "_COM\u{b9}"),
            ("conin$", "_conin$"),
            ("con .txt", "_con .txt"),
            ("console", "console"),
            ("com10", "com10"),
            ("nullable.c", "nullable.c"),
            ("a?b", "a_b"),
            ("a<b>c:d\"e|f*g", "a_b_c_d_e_f_g"),
            ("tab\there", "tab_here"),
            ("trail.", "trail_"),
            ("trail. .", "trail___"),
            ("space ", "space_"),
            (".hidden", ".hidden"),
            ("...", "___"),
            ("caf\u{e9}", "caf\u{e9}"),
        ];
        for (input, want) in table {
            assert_eq!(windows_safe_name(input), want, "{input:?}");
        }
        assert!(matches!(windows_safe_name("ok"), Cow::Borrowed(_)));
    }

    #[cfg(windows)]
    #[test]
    fn windows_paths_are_mapped() {
        let root = Path::new("C:\\out");
        let p = ArchivePath::new("con/a?b/trail.").unwrap();
        assert_eq!(
            p.to_native(root).unwrap(),
            Path::new("C:\\out\\_con\\a_b\\trail_")
        );
    }

    #[test]
    fn unicode_normalisation() {
        let nfd = ArchivePath::new("dir/cafe\u{301}.txt").unwrap();
        let nfc_path = ArchivePath::new("dir/caf\u{e9}.txt").unwrap();
        assert_ne!(nfd, nfc_path);
        assert!(nfd.same_name(&nfc_path));
        assert_eq!(*nfd.to_nfc(), nfc_path);
        assert!(matches!(nfc_path.to_nfc(), Cow::Borrowed(_)));
        assert_eq!(
            ArchivePath::from_fs(Path::new("cafe\u{301}"))
                .unwrap()
                .as_str(),
            "caf\u{e9}"
        );
        assert!(
            !ArchivePath::new("a")
                .unwrap()
                .same_name(&ArchivePath::new("A").unwrap())
        );
    }
}
