//! Finding the rest of a multi-volume set next to its first volume.

use std::path::{Path, PathBuf};

/// The volumes following `first` that exist on disk, in order: `x.part1.rar`, `x.part2.rar`,
/// ... or the older `x.rar`, `x.r00`, `x.r01`, ...
#[must_use]
pub fn volume_paths(first: &Path) -> Vec<PathBuf> {
    let Some(name) = first.file_name().and_then(|n| n.to_str()) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    let mut current = name.to_owned();
    while let Some(next) = successor(&current) {
        let path = first.with_file_name(&next);
        if !path.is_file() {
            break;
        }
        out.push(path);
        current = next;
    }
    out
}

/// The first volume of the set `path` is a later volume of (`x.part3.rar` -> `x.part1.rar`,
/// `x.r05` -> `x.rar`), when that first volume is beside it. `None` for a first volume or a
/// file that is not part of a set.
#[must_use]
pub fn first_volume(path: &Path) -> Option<PathBuf> {
    let name = path.file_name()?.to_str()?;
    let first = first_name(name)?;
    let first = path.with_file_name(first);
    first.is_file().then_some(first)
}

fn first_name(name: &str) -> Option<String> {
    let (stem, ext) = name.rsplit_once('.')?;
    if ext.eq_ignore_ascii_case("rar") {
        let (base, part) = stem.rsplit_once('.')?;
        let digits = part
            .strip_prefix("part")
            .or_else(|| part.strip_prefix("PART"))?;
        let n: u64 = digits.parse().ok()?;
        if digits.is_empty() || !digits.bytes().all(|b| b.is_ascii_digit()) || n <= 1 {
            return None;
        }
        let width = digits.len();
        return Some(format!("{base}.{}{:0width$}.{ext}", &part[..4], 1));
    }
    // Old style: `.r00` ... `.r99`, `.s00` ... follow `.rar`.
    let mut chars = ext.chars();
    let letter = chars.next()?;
    let digits = chars.as_str();
    // Up to `.t99`: later letters reach `.z01`, a split zip's volume.
    if !matches!(letter.to_ascii_lowercase(), 'r'..='t')
        || digits.len() != 2
        || !digits.bytes().all(|b| b.is_ascii_digit())
    {
        return None;
    }
    let rar = if letter.is_ascii_uppercase() {
        "RAR"
    } else {
        "rar"
    };
    Some(format!("{stem}.{rar}"))
}

fn successor(name: &str) -> Option<String> {
    let (stem, ext) = name.rsplit_once('.')?;
    if ext.eq_ignore_ascii_case("rar") {
        if let Some((base, part)) = stem.rsplit_once('.')
            && let Some(digits) = part
                .strip_prefix("part")
                .or_else(|| part.strip_prefix("PART"))
            && !digits.is_empty()
            && digits.bytes().all(|b| b.is_ascii_digit())
        {
            let n: u64 = digits.parse().ok()?;
            let tag = &part[..4];
            let width = digits.len();
            return Some(format!("{base}.{tag}{:0width$}.{ext}", n + 1));
        }
        let r = if ext.starts_with('R') { 'R' } else { 'r' };
        return Some(format!("{stem}.{r}00"));
    }
    // Old style: .r00 ... .r99, then .s00 ...
    let mut chars = ext.chars();
    let letter = chars.next()?;
    let digits = chars.as_str();
    if !letter.is_ascii_alphabetic()
        || digits.len() != 2
        || !digits.bytes().all(|b| b.is_ascii_digit())
    {
        return None;
    }
    let n: u32 = digits.parse().ok()?;
    if n < 99 {
        return Some(format!("{stem}.{letter}{:02}", n + 1));
    }
    let next = char::from_u32(letter as u32 + 1).filter(char::is_ascii_alphabetic)?;
    Some(format!("{stem}.{next}00"))
}

#[cfg(test)]
mod tests {
    use super::{first_name, successor};

    #[test]
    fn first_names() {
        assert_eq!(first_name("a.part3.rar").as_deref(), Some("a.part1.rar"));
        assert_eq!(first_name("a.part03.rar").as_deref(), Some("a.part01.rar"));
        assert_eq!(first_name("A.PART2.RAR").as_deref(), Some("A.PART1.RAR"));
        assert_eq!(first_name("a.part1.rar"), None);
        assert_eq!(first_name("a.rar"), None);
        assert_eq!(first_name("a.r05").as_deref(), Some("a.rar"));
        assert_eq!(first_name("A.S00").as_deref(), Some("A.RAR"));
        assert_eq!(first_name("a.zip"), None);
    }

    #[test]
    fn names() {
        assert_eq!(successor("a.part1.rar").as_deref(), Some("a.part2.rar"));
        assert_eq!(successor("a.part09.rar").as_deref(), Some("a.part10.rar"));
        assert_eq!(successor("A.PART1.RAR").as_deref(), Some("A.PART2.RAR"));
        assert_eq!(successor("a.rar").as_deref(), Some("a.r00"));
        assert_eq!(successor("A.RAR").as_deref(), Some("A.R00"));
        assert_eq!(successor("a.r00").as_deref(), Some("a.r01"));
        assert_eq!(successor("a.r99").as_deref(), Some("a.s00"));
        assert_eq!(successor("a.zip"), None);
    }
}
