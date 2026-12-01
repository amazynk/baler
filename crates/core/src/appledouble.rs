//! `AppleDouble` `._name` files, as macOS Archive Utility (and `ditto -c -k --sequesterRsrc`)
//! stores a file's extended attributes and resource fork in zip archives: next to the data,
//! under `__MACOSX/<folder>/._<name>`. macOS `tar`, and `ditto` without `--sequesterRsrc`,
//! store the same file in the entry's own folder instead: `<folder>/._<name>`.
//!
//! The layout follows Apple's `copyfile`: an `AppleDouble` v2 header with a Finder-info entry
//! (id 9) and a resource-fork entry (id 2). The Finder-info entry is extended past its 32
//! bytes with an `ATTR` block holding the other attributes. Everything is big-endian.
//! Encoding and decoding are byte work only, the same on every platform; reading and
//! setting the attributes is up to the caller.

use crate::{ArchivePath, Error, Result};

/// The folder Archive Utility keeps `AppleDouble` files in.
pub const MACOSX_DIR: &str = "__MACOSX";
/// The attribute holding the 32-byte Finder info.
pub const FINDER_INFO: &str = "com.apple.FinderInfo";
/// The attribute holding a file's resource fork.
pub const RESOURCE_FORK: &str = "com.apple.ResourceFork";

const MAGIC: u32 = 0x0005_1607;
const VERSION: u32 = 0x0002_0000;
const ATTR_MAGIC: u32 = 0x4154_5452; // "ATTR"
const ID_RESOURCE_FORK: u32 = 2;
const ID_FINDER_INFO: u32 = 9;
/// Header (26 bytes) and two entry descriptors (12 each).
const HEADER_LEN: usize = 50;
const FINDER_INFO_LEN: usize = 32;
/// Where the `ATTR` block starts: after the Finder info and two bytes of padding.
const ATTR_HEADER_AT: usize = HEADER_LEN + FINDER_INFO_LEN + 2;
const ATTR_HEADER_LEN: usize = 36;
/// Longest attribute name the format holds (the length byte counts the NUL).
const MAX_NAME: usize = 127;
/// The text in the empty resource map Apple stores for files without a fork.
const BLANK_FORK: &[u8] = b"This resource fork intentionally left blank";
/// Entries beyond this are not looked at (a real file has two).
const MAX_ENTRIES: usize = 64;

/// Whether `path` is inside `__MACOSX/`.
#[must_use]
pub fn is_macosx(path: &str) -> bool {
    path.split('/').next() == Some(MACOSX_DIR)
}

/// Where the `AppleDouble` file of `path` goes: `a/b` → `__MACOSX/a/._b`.
#[must_use]
pub fn sidecar(path: &ArchivePath) -> ArchivePath {
    let name = format!("._{}", path.file_name());
    let mut out = String::from(MACOSX_DIR);
    if let Some(parent) = path.parent() {
        out.push('/');
        out.push_str(parent.as_str());
    }
    out.push('/');
    out.push_str(&name);
    ArchivePath::new(&out).expect("built from a valid path")
}

/// The file an `AppleDouble` path describes: `__MACOSX/a/._b` → `a/b`. `None` for anything
/// else, folders under `__MACOSX/` included.
#[must_use]
pub fn owner(path: &str) -> Option<ArchivePath> {
    let rest = path.strip_prefix(MACOSX_DIR)?.strip_prefix('/')?;
    let (dir, name) = match rest.rsplit_once('/') {
        Some((dir, name)) => (Some(dir), name),
        None => (None, rest),
    };
    let name = name.strip_prefix("._").filter(|n| !n.is_empty())?;
    let full = match dir {
        Some(dir) => format!("{dir}/{name}"),
        None => name.to_owned(),
    };
    ArchivePath::new(&full).ok()
}

/// The `AppleDouble` file for these extended attributes (`(name, value)`): the Finder info
/// and resource fork go into their own entries, every other attribute into the `ATTR`
/// block. `None` when there is nothing to store. Names longer than 127 bytes are left out.
#[must_use]
pub fn encode(xattrs: &[(String, Vec<u8>)]) -> Option<Vec<u8>> {
    let mut finder_info = [0u8; FINDER_INFO_LEN];
    let mut fork: &[u8] = &[];
    let mut attrs = Vec::new();
    for (name, value) in xattrs {
        match name.as_str() {
            FINDER_INFO if value.len() == FINDER_INFO_LEN => finder_info.copy_from_slice(value),
            RESOURCE_FORK => fork = value,
            _ if !name.is_empty() && name.len() <= MAX_NAME && !name.contains('\0') => {
                attrs.push((name.as_bytes(), value.as_slice()));
            }
            _ => {}
        }
    }
    if attrs.is_empty() && fork.is_empty() && finder_info == [0; FINDER_INFO_LEN] {
        return None;
    }
    let entry_len = |name: &[u8]| (11 + name.len() + 1 + 3) & !3;
    let mut out = Vec::new();
    out.extend_from_slice(&MAGIC.to_be_bytes());
    out.extend_from_slice(&VERSION.to_be_bytes());
    out.extend_from_slice(b"Mac OS X        ");
    out.extend_from_slice(&2u16.to_be_bytes());
    // Descriptors are filled in once the sizes are known.
    out.resize(HEADER_LEN, 0);
    out.extend_from_slice(&finder_info);
    out.extend_from_slice(&[0, 0]);
    let finder_end = if attrs.is_empty() {
        // No `ATTR` block: the Finder info is exactly 32 bytes, the fork follows it.
        HEADER_LEN + FINDER_INFO_LEN
    } else {
        let entries: usize = attrs.iter().map(|(n, _)| entry_len(n)).sum();
        let data_start = ATTR_HEADER_AT + ATTR_HEADER_LEN + entries;
        let data_len: usize = attrs.iter().map(|(_, v)| v.len()).sum();
        let total = data_start + data_len;
        let mut header = Vec::with_capacity(ATTR_HEADER_LEN);
        for field in [ATTR_MAGIC, 0, be32(total), be32(data_start), be32(data_len)] {
            header.extend_from_slice(&field.to_be_bytes());
        }
        header.extend_from_slice(&[0; 12]);
        header.extend_from_slice(&0u16.to_be_bytes());
        header.extend_from_slice(&(attrs.len() as u16).to_be_bytes());
        out.extend_from_slice(&header);
        let mut at = data_start;
        for (name, value) in &attrs {
            let start = out.len();
            out.extend_from_slice(&be32(at).to_be_bytes());
            out.extend_from_slice(&be32(value.len()).to_be_bytes());
            out.extend_from_slice(&0u16.to_be_bytes());
            out.push((name.len() + 1) as u8);
            out.extend_from_slice(name);
            out.push(0);
            out.resize(start + entry_len(name), 0);
            at += value.len();
        }
        for (_, value) in &attrs {
            out.extend_from_slice(value);
        }
        total
    };
    // Without attributes the two padding bytes are dropped again: the fork starts at 82.
    out.truncate(finder_end);
    let fork_at = out.len();
    out.extend_from_slice(fork);
    let descriptors = [
        (ID_FINDER_INFO, HEADER_LEN, finder_end - HEADER_LEN),
        (ID_RESOURCE_FORK, fork_at, fork.len()),
    ];
    for (i, (id, offset, len)) in descriptors.into_iter().enumerate() {
        let at = 26 + i * 12;
        out[at..at + 4].copy_from_slice(&id.to_be_bytes());
        out[at + 4..at + 8].copy_from_slice(&be32(offset).to_be_bytes());
        out[at + 8..at + 12].copy_from_slice(&be32(len).to_be_bytes());
    }
    Some(out)
}

fn be32(n: usize) -> u32 {
    u32::try_from(n).unwrap_or(u32::MAX)
}

/// The file an `AppleDouble` file stored in the same folder describes, as macOS `tar` and
/// `ditto` store them: `a/._b` → `a/b`. `None` for any other name. The name alone does not
/// make a file `AppleDouble`: see [`is_apple_double`].
#[must_use]
pub fn beside(path: &ArchivePath) -> Option<ArchivePath> {
    let name = path
        .file_name()
        .strip_prefix("._")
        .filter(|n| !n.is_empty())?;
    path.with_file_name(name).ok()
}

/// The entry a path describes if it is Mac metadata, going by its name alone:
/// `__MACOSX/a/._b` and `a/._b` → `a/b`. `None` for anything else, the other entries under
/// `__MACOSX/` included.
#[must_use]
pub fn described(path: &ArchivePath) -> Option<ArchivePath> {
    if is_macosx(path.as_str()) {
        owner(path.as_str())
    } else {
        beside(path)
    }
}

/// Whether a file that starts with `head` is an `AppleDouble` file (magic and version).
#[must_use]
pub fn is_apple_double(head: &[u8]) -> bool {
    head.get(..4) == Some(&MAGIC.to_be_bytes()) && head.get(4..8) == Some(&VERSION.to_be_bytes())
}

/// Whether an `AppleDouble` file holds more than attributes: a resource fork (other than
/// the empty one Apple writes), or something that cannot be read. Attributes mean nothing
/// off a Mac; a resource fork is the file's own data (classic Mac programs and fonts are
/// little else), so it is worth keeping even where it cannot be restored.
#[must_use]
pub fn holds_fork(data: &[u8]) -> bool {
    decode(data).map_or(true, |attrs| {
        attrs.iter().any(|(name, _)| name == RESOURCE_FORK)
    })
}

/// The extended attributes an `AppleDouble` file holds, in file order: the Finder info (when
/// not all zeros) as [`FINDER_INFO`], the `ATTR` block's attributes, and the resource fork
/// (when not empty) as [`RESOURCE_FORK`].
pub fn decode(data: &[u8]) -> Result<Vec<(String, Vec<u8>)>> {
    let bad = |what: &str| Error::corrupt("AppleDouble", what);
    let u16_at = |at: usize| -> Result<u16> {
        data.get(at..at + 2)
            .map(|b| u16::from_be_bytes([b[0], b[1]]))
            .ok_or_else(|| bad("truncated"))
    };
    let u32_at = |at: usize| -> Result<u32> {
        data.get(at..at + 4)
            .map(|b| u32::from_be_bytes([b[0], b[1], b[2], b[3]]))
            .ok_or_else(|| bad("truncated"))
    };
    let slice = |offset: u32, len: u32| -> Result<&[u8]> {
        let start = offset as usize;
        start
            .checked_add(len as usize)
            .and_then(|end| data.get(start..end))
            .ok_or_else(|| bad("an entry points past the end"))
    };
    if u32_at(0)? != MAGIC {
        return Err(bad("not an AppleDouble file"));
    }
    if u32_at(4)? != VERSION {
        return Err(bad("unknown version"));
    }
    let count = usize::from(u16_at(24)?).min(MAX_ENTRIES);
    let mut out = Vec::new();
    let mut fork = None;
    for i in 0..count {
        let at = 26 + i * 12;
        let (id, offset, len) = (u32_at(at)?, u32_at(at + 4)?, u32_at(at + 8)?);
        match id {
            ID_FINDER_INFO => {
                let entry = slice(offset, len)?;
                if let Some(info) = entry.get(..FINDER_INFO_LEN)
                    && info.iter().any(|&b| b != 0)
                {
                    out.push((FINDER_INFO.to_owned(), info.to_vec()));
                }
                // The `ATTR` block follows the Finder info and two padding bytes.
                let attr_at = offset as usize + FINDER_INFO_LEN + 2;
                if entry.len() >= FINDER_INFO_LEN + 2 + ATTR_HEADER_LEN
                    && u32_at(attr_at)? == ATTR_MAGIC
                {
                    read_attrs(data, attr_at, &mut out)?;
                }
            }
            ID_RESOURCE_FORK if len > 0 => {
                let data = slice(offset, len)?;
                // Apple writes an empty resource map into files that have no fork.
                if !data.windows(BLANK_FORK.len()).any(|w| w == BLANK_FORK) {
                    fork = Some(data.to_vec());
                }
            }
            _ => {}
        }
    }
    if let Some(fork) = fork {
        out.push((RESOURCE_FORK.to_owned(), fork));
    }
    Ok(out)
}

/// The attributes of the `ATTR` block at `at`.
fn read_attrs(data: &[u8], at: usize, out: &mut Vec<(String, Vec<u8>)>) -> Result<()> {
    let bad = |what: &str| Error::corrupt("AppleDouble", what);
    let get = |from: usize, len: usize| {
        from.checked_add(len)
            .and_then(|end| data.get(from..end))
            .ok_or_else(|| bad("truncated attribute block"))
    };
    let u32_at = |from: usize| get(from, 4).map(|b| u32::from_be_bytes([b[0], b[1], b[2], b[3]]));
    let count = get(at + 34, 2).map(|b| u16::from_be_bytes([b[0], b[1]]))?;
    let mut pos = at + ATTR_HEADER_LEN;
    for _ in 0..count {
        let (offset, len) = (u32_at(pos)? as usize, u32_at(pos + 4)? as usize);
        let name_len = usize::from(get(pos + 10, 1)?[0]);
        let name = get(pos + 11, name_len)?;
        let name = name.strip_suffix(&[0]).unwrap_or(name);
        let name = std::str::from_utf8(name).map_err(|_| bad("attribute name is not UTF-8"))?;
        let value = get(offset, len)?;
        if !name.is_empty() {
            out.push((name.to_owned(), value.to_vec()));
        }
        pos += (11 + name_len + 3) & !3;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn attrs(list: &[(&str, &[u8])]) -> Vec<(String, Vec<u8>)> {
        list.iter()
            .map(|(n, v)| ((*n).to_owned(), v.to_vec()))
            .collect()
    }

    #[test]
    fn paths() {
        let p = |s| ArchivePath::new(s).unwrap();
        assert_eq!(sidecar(&p("a/b.txt")).as_str(), "__MACOSX/a/._b.txt");
        assert_eq!(sidecar(&p("top")).as_str(), "__MACOSX/._top");
        assert_eq!(owner("__MACOSX/a/._b.txt"), Some(p("a/b.txt")));
        assert_eq!(owner("__MACOSX/._top"), Some(p("top")));
        assert_eq!(owner("__MACOSX/a"), None);
        assert_eq!(owner("__MACOSX/._"), None);
        assert_eq!(owner("a/._b"), None);
        assert!(is_macosx("__MACOSX/a/._b") && is_macosx("__MACOSX"));
        assert!(!is_macosx("x/__MACOSX"));
        assert_eq!(beside(&p("a/._b.txt")), Some(p("a/b.txt")));
        assert_eq!(beside(&p("._top")), Some(p("top")));
        assert_eq!(beside(&p("a/._")), None);
        assert_eq!(beside(&p("a/b._c")), None);
        assert_eq!(beside(&p("._a/b")), None);
        assert_eq!(described(&p("__MACOSX/a/._b")), Some(p("a/b")));
        assert_eq!(described(&p("a/._b")), Some(p("a/b")));
        assert_eq!(described(&p("__MACOSX/a")), None);
        assert_eq!(described(&p("a/b")), None);
        let file = encode(&attrs(&[("user.a", b"v")])).unwrap();
        assert!(!holds_fork(&file));
        assert!(holds_fork(
            &encode(&attrs(&[(RESOURCE_FORK, b"rsrc")])).unwrap()
        ));
        assert!(holds_fork(&file[..60]), "damaged: kept");
        assert!(is_apple_double(&file) && is_apple_double(&file[..8]));
        assert!(!is_apple_double(&file[..7]) && !is_apple_double(b"._notes, a text file"));
    }

    #[test]
    fn round_trips() {
        let mut finder = [0u8; 32];
        finder[..8].copy_from_slice(b"TEXTttxt");
        let all = attrs(&[
            (FINDER_INFO, &finder),
            ("com.apple.quarantine", b"0083;5f0e0a00;Safari;"),
            ("com.apple.metadata:kMDItemWhereFroms", b"bplist00\x01\x02"),
            ("user.x", b""),
            (RESOURCE_FORK, b"resource fork bytes"),
        ]);
        let file = encode(&all).unwrap();
        assert_eq!(&file[..4], &MAGIC.to_be_bytes());
        assert_eq!(&file[ATTR_HEADER_AT..ATTR_HEADER_AT + 4], b"ATTR");
        assert_eq!(decode(&file).unwrap(), all);
        // Attribute entries are 4-byte aligned.
        let first = ATTR_HEADER_AT + ATTR_HEADER_LEN;
        assert_eq!(first % 4, 0);

        // Fork only, no attributes: the fork follows the 32-byte Finder info.
        let fork = attrs(&[(RESOURCE_FORK, b"rsrc")]);
        let file = encode(&fork).unwrap();
        assert_eq!(file.len(), 82 + 4);
        assert_eq!(decode(&file).unwrap(), fork);

        assert_eq!(encode(&[]), None);
        assert_eq!(encode(&attrs(&[(FINDER_INFO, &[0; 32])])), None);
        let long = "n".repeat(200);
        assert_eq!(encode(&[(long, vec![1])]), None);
    }

    /// A `._` file as Archive Utility wrote it (one quarantine attribute, an empty fork).
    #[test]
    fn reads_archive_utility_files() {
        let value = b"0081;65f0c3a1;Safari;";
        let mut file = Vec::new();
        file.extend_from_slice(&MAGIC.to_be_bytes());
        file.extend_from_slice(&VERSION.to_be_bytes());
        file.extend_from_slice(b"Mac OS X        ");
        file.extend_from_slice(&2u16.to_be_bytes());
        let name = b"com.apple.quarantine\0";
        let entries = (11 + name.len() + 3) & !3;
        let data_start = (ATTR_HEADER_AT + ATTR_HEADER_LEN + entries) as u32;
        let total = data_start + value.len() as u32;
        for (id, off, len) in [(9u32, 50u32, total - 50), (2, 0xEE2, 0x11E)] {
            file.extend_from_slice(&id.to_be_bytes());
            file.extend_from_slice(&off.to_be_bytes());
            file.extend_from_slice(&len.to_be_bytes());
        }
        file.extend_from_slice(&[0; 34]);
        for f in [
            ATTR_MAGIC,
            0x1d,
            total,
            data_start,
            value.len() as u32,
            0,
            0,
            0,
        ] {
            file.extend_from_slice(&f.to_be_bytes());
        }
        file.extend_from_slice(&[0, 0, 0, 1]);
        file.extend_from_slice(&data_start.to_be_bytes());
        file.extend_from_slice(&(value.len() as u32).to_be_bytes());
        file.extend_from_slice(&[0, 0, name.len() as u8]);
        file.extend_from_slice(name);
        file.resize(data_start as usize, 0);
        file.extend_from_slice(value);
        // The empty resource fork Apple writes: 286 bytes of resource map.
        file.resize(0xEE2 + 0x10, 0);
        file.extend_from_slice(BLANK_FORK);
        file.resize(0xEE2 + 0x11E, 0);
        let got = decode(&file).unwrap();
        assert_eq!(got, [("com.apple.quarantine".to_owned(), value.to_vec())]);
    }

    #[test]
    fn rejects_damaged_files() {
        assert!(decode(b"").is_err());
        assert!(decode(&[0; 64]).is_err());
        let mut file = encode(&attrs(&[("user.a", b"value")])).unwrap();
        // The attribute's data offset points past the end.
        let entry = ATTR_HEADER_AT + ATTR_HEADER_LEN;
        file[entry..entry + 4].copy_from_slice(&u32::MAX.to_be_bytes());
        assert!(decode(&file).is_err());
        let file = encode(&attrs(&[("user.a", b"value")])).unwrap();
        assert!(decode(&file[..60]).is_err());
    }
}
