//! Plain byte-split archives: the volumes are cut from one file and read back to back.
//!
//! Three namings are recognised:
//! - `x.7z.001`, `x.7z.002` ... (7-Zip and other splitters, `baler c -v`; any number of digits from 3);
//! - `x.tar.gz.00`, `x.tar.gz.01` ... (`split -d`);
//! - `x.tar.gz.aa`, `x.tar.gz.ab` ... (`split`).
//!
//! The short `split` forms only count when the stem is an archive name (`x.tar.gz`), so
//! ordinary files ending in two letters are left alone. Any volume opens the whole set.

use std::path::{Path, PathBuf};

use baler_core::{Error, Format, Result};

/// The longest set looked for.
const MAX_VOLUMES: u32 = 100_000;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Suffix {
    /// Zero-padded to `width` digits; `.001` first for 3 or more, `.00` for 2.
    Digits { n: u32, width: usize },
    /// `aa`, `ab` ... `zz`.
    Letters { n: u32 },
}

impl Suffix {
    fn first(self) -> Self {
        match self {
            Self::Digits { width, .. } => Self::Digits {
                n: u32::from(width >= 3),
                width,
            },
            Self::Letters { .. } => Self::Letters { n: 0 },
        }
    }

    fn n(self) -> u32 {
        match self {
            Self::Digits { n, .. } | Self::Letters { n } => n,
        }
    }

    fn with(self, n: u32) -> Option<Self> {
        match self {
            Self::Digits { width, .. } => {
                // `split -d` stops at `.99`; the longer forms grow past their width.
                (width >= 3 || n < 100).then_some(Self::Digits { n, width })
            }
            Self::Letters { .. } => (n < 26 * 26).then_some(Self::Letters { n }),
        }
    }

    fn render(self) -> String {
        match self {
            Self::Digits { n, width } => format!("{n:0width$}"),
            Self::Letters { n } => {
                let letter = |i: u32| char::from(b'a' + u8::try_from(i).expect("below 26"));
                format!("{}{}", letter(n / 26), letter(n % 26))
            }
        }
    }
}

/// Splits `name` into its stem and volume suffix, when it looks like a split volume.
fn parse(name: &str) -> Option<(&str, Suffix)> {
    let (stem, ext) = name.rsplit_once('.')?;
    if stem.is_empty() {
        return None;
    }
    let archive_stem = || !Format::from_file_name(stem).is_empty();
    if ext.len() >= 3 && ext.bytes().all(|b| b.is_ascii_digit()) {
        let n = ext.parse().ok()?;
        // 7-Zip goes from `.999` to `.1000`; a leading zero says the width was chosen.
        let width = if ext.starts_with('0') { ext.len() } else { 3 };
        return (n >= 1).then_some((stem, Suffix::Digits { n, width }));
    }
    if ext.len() == 2 && ext.bytes().all(|b| b.is_ascii_digit()) && archive_stem() {
        let n = ext.parse().ok()?;
        return Some((stem, Suffix::Digits { n, width: 2 }));
    }
    if ext.len() == 2
        && ext.bytes().all(|b| b.is_ascii_lowercase())
        // `x.tar.xz` is xz, not the 595th volume of `x.tar`.
        && Format::from_file_name(&format!("x.{ext}")).is_empty()
        && archive_stem()
    {
        let [a, b] = ext.as_bytes() else { return None };
        let n = u32::from(a - b'a') * 26 + u32::from(b - b'a');
        return Some((stem, Suffix::Letters { n }));
    }
    None
}

/// The archive's name without a volume suffix (`x.7z.001` is `x.7z`), when `name` looks like
/// a volume of a split set. Names only: nothing is checked on disk.
#[must_use]
pub fn split_stem(name: &str) -> Option<&str> {
    parse(name).map(|(stem, _)| stem)
}

/// Whether `path` is a volume of a split set whose first volume is beside it.
#[must_use]
pub fn is_split(path: &Path) -> bool {
    first_volume(path).is_some()
}

/// The first volume of the split set `path` belongs to, when it is there.
fn first_volume(path: &Path) -> Option<(PathBuf, &str, Suffix)> {
    let name = path.file_name()?.to_str()?;
    let (stem, suffix) = parse(name)?;
    let first = suffix.first();
    let first_path = path.with_file_name(format!("{stem}.{}", first.render()));
    if suffix.n() == first.n() {
        // The 7-Zip form counts from its own `.001` even when it is the only volume.
        let short = !matches!(suffix, Suffix::Digits { width: 3.., .. });
        if short
            && !path
                .with_file_name(format!("{stem}.{}", first.with(1)?.render()))
                .is_file()
        {
            return None;
        }
        return Some((path.to_owned(), stem, first));
    }
    first_path.is_file().then_some((first_path, stem, first))
}

/// The volumes of the split set `path` belongs to, in order, when it is one. A gap in the
/// numbering is an error naming the missing volume.
pub(crate) fn split_set(path: &Path) -> Result<Option<Vec<PathBuf>>> {
    let Some((first, stem, start)) = first_volume(path) else {
        return Ok(None);
    };
    let volume = |n: u32| {
        start
            .with(n)
            .map(|s| path.with_file_name(format!("{stem}.{}", s.render())))
    };
    let mut volumes = vec![first];
    let mut n = start.n() + 1;
    while n < MAX_VOLUMES
        && let Some(next) = volume(n)
        && next.is_file()
    {
        volumes.push(next);
        n += 1;
    }
    // A later volume present after a missing one: the set is incomplete.
    if let Some(missing) = volume(n)
        && (n + 1..n + 4).any(|later| volume(later).is_some_and(|p| p.is_file()))
    {
        return Err(Error::Invalid(format!(
            "volume `{}` of the split archive is missing",
            missing.file_name().unwrap_or_default().to_string_lossy()
        )));
    }
    Ok(Some(volumes))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn touch(dir: &Path, names: &[&str]) {
        for n in names {
            std::fs::write(dir.join(n), b"x").unwrap();
        }
    }

    fn names(set: Option<Vec<PathBuf>>) -> Vec<String> {
        set.unwrap_or_default()
            .iter()
            .map(|p| p.file_name().unwrap().to_string_lossy().into_owned())
            .collect()
    }

    #[test]
    fn stems() {
        assert_eq!(split_stem("x.7z.001"), Some("x.7z"));
        assert_eq!(split_stem("x.7z.0012"), Some("x.7z"));
        assert_eq!(split_stem("x.tar.gz.00"), Some("x.tar.gz"));
        assert_eq!(split_stem("x.tar.gz.ab"), Some("x.tar.gz"));
        assert_eq!(split_stem("x.tar.xz"), None);
        assert_eq!(split_stem("notes.ab"), None);
        assert_eq!(split_stem("photo.12"), None);
        assert_eq!(split_stem(".001"), None);
        assert_eq!(split_stem("x.7z.000"), None);
    }

    #[test]
    fn any_volume_opens_the_set() {
        let dir = tempfile::tempdir().unwrap();
        touch(dir.path(), &["a.7z.001", "a.7z.002", "a.7z.003"]);
        let want = ["a.7z.001", "a.7z.002", "a.7z.003"];
        for v in want {
            assert_eq!(names(split_set(&dir.path().join(v)).unwrap()), want);
        }
    }

    #[test]
    fn unix_split_namings() {
        let dir = tempfile::tempdir().unwrap();
        touch(
            dir.path(),
            &["b.tar.gz.aa", "b.tar.gz.ab", "c.zip.00", "c.zip.01"],
        );
        assert_eq!(
            names(split_set(&dir.path().join("b.tar.gz.ab")).unwrap()),
            ["b.tar.gz.aa", "b.tar.gz.ab"]
        );
        assert_eq!(
            names(split_set(&dir.path().join("c.zip.00")).unwrap()),
            ["c.zip.00", "c.zip.01"]
        );
        // A lone `.aa` is a file of its own.
        touch(dir.path(), &["d.tar.aa"]);
        assert!(split_set(&dir.path().join("d.tar.aa")).unwrap().is_none());
    }

    #[test]
    fn a_gap_names_the_missing_volume() {
        let dir = tempfile::tempdir().unwrap();
        touch(dir.path(), &["e.zip.001", "e.zip.002", "e.zip.004"]);
        let err = split_set(&dir.path().join("e.zip.001")).unwrap_err();
        assert!(err.to_string().contains("e.zip.003"), "{err}");
    }

    #[test]
    fn later_volume_without_the_first_is_not_a_set() {
        let dir = tempfile::tempdir().unwrap();
        touch(dir.path(), &["f.7z.002"]);
        assert!(split_set(&dir.path().join("f.7z.002")).unwrap().is_none());
    }
}
