//! RPM packages: a 96-byte lead, a signature header and the main header, followed by the
//! payload (a cpio archive, usually compressed). Opening one reads the main header's file
//! list, which modern RPMs need: their payload is "stripped" cpio (`07070X` headers that
//! only carry an index into that list).

use std::io::{self, Read};

use baler_core::{Error, Result};

const NAME: &str = "rpm";
const MAX_HEADER: u64 = 256 << 20;

/// One file of the package, from the main header.
#[derive(Debug, Clone)]
pub struct RpmFile {
    pub path: String,
    pub size: u64,
    pub mode: u32,
    pub mtime: u64,
    pub link_to: String,
    /// `(device, inode)`, shared by hard links.
    pub inode: Option<(u32, u32)>,
}

/// Consumes the lead and both headers from `r`, leaving it at the payload. Returns the
/// package's file list (empty if the header has none).
pub fn read_headers<R: Read>(r: &mut R) -> Result<Vec<RpmFile>> {
    let mut lead = [0u8; 96];
    r.read_exact(&mut lead)
        .map_err(|_| Error::corrupt(NAME, "truncated lead"))?;
    if lead[0..4] != [0xed, 0xab, 0xee, 0xdb] {
        return Err(Error::corrupt(NAME, "not an RPM package"));
    }
    let (_, signature) = header(r)?;
    // The signature header is padded to a multiple of 8 bytes.
    let pad = (8 - (16 + signature.len() as u64) % 8) % 8;
    if io::copy(&mut r.take(pad), &mut io::sink())? < pad {
        return Err(Error::corrupt(NAME, "truncated header"));
    }
    let (entries, main) = header(r)?;
    files(entries, &main)
}

/// Reads one header structure: its entry count, and its index entries followed by data.
fn header<R: Read>(r: &mut R) -> Result<(usize, Vec<u8>)> {
    let mut intro = [0u8; 16];
    r.read_exact(&mut intro)
        .map_err(|_| Error::corrupt(NAME, "truncated header"))?;
    if intro[0..3] != [0x8e, 0xad, 0xe8] {
        return Err(Error::corrupt(NAME, "bad header magic"));
    }
    let entries = u64::from(be32(&intro, 8));
    let data = u64::from(be32(&intro, 12));
    let len = entries * 16 + data;
    if len > MAX_HEADER {
        return Err(Error::corrupt(NAME, "header too large"));
    }
    let mut body = vec![0u8; len as usize];
    r.read_exact(&mut body)
        .map_err(|_| Error::corrupt(NAME, "truncated header"))?;
    Ok((entries as usize, body))
}

fn be32(b: &[u8], at: usize) -> u32 {
    u32::from_be_bytes(b[at..at + 4].try_into().expect("4 bytes"))
}

/// A header's tag table.
struct Tags<'a> {
    index: &'a [u8],
    store: &'a [u8],
}

impl Tags<'_> {
    fn find(&self, tag: u32) -> Option<(u32, usize, usize)> {
        self.index.as_chunks::<16>().0.iter().find_map(|e| {
            (be32(e, 0) == tag).then(|| (be32(e, 4), be32(e, 8) as usize, be32(e, 12) as usize))
        })
    }

    fn ints(&self, tag: u32) -> Result<Option<Vec<u64>>> {
        let Some((ty, off, count)) = self.find(tag) else {
            return Ok(None);
        };
        let width = match ty {
            2 => 1,
            3 => 2,
            4 => 4,
            5 => 8,
            _ => return Err(Error::corrupt(NAME, "unexpected tag type")),
        };
        let bytes = self
            .store
            .get(off..off.saturating_add(count.saturating_mul(width)))
            .ok_or_else(|| Error::corrupt(NAME, "tag data out of range"))?;
        Ok(Some(
            bytes
                .chunks_exact(width)
                .map(|c| c.iter().fold(0u64, |v, &b| v << 8 | u64::from(b)))
                .collect(),
        ))
    }

    fn strings(&self, tag: u32) -> Result<Option<Vec<String>>> {
        let Some((ty, off, count)) = self.find(tag) else {
            return Ok(None);
        };
        if !matches!(ty, 6 | 8 | 9) {
            return Err(Error::corrupt(NAME, "unexpected tag type"));
        }
        let mut at = off;
        let mut out = Vec::with_capacity(count.min(1 << 16));
        for _ in 0..count {
            let tail = self
                .store
                .get(at..)
                .ok_or_else(|| Error::corrupt(NAME, "tag data out of range"))?;
            let len = tail
                .iter()
                .position(|&b| b == 0)
                .ok_or_else(|| Error::corrupt(NAME, "unterminated string"))?;
            out.push(String::from_utf8_lossy(&tail[..len]).into_owned());
            at += len + 1;
        }
        Ok(Some(out))
    }
}

fn files(entries: usize, main: &[u8]) -> Result<Vec<RpmFile>> {
    let tags = Tags {
        index: &main[..entries * 16],
        store: &main[entries * 16..],
    };
    let names = match (tags.strings(1117)?, tags.strings(1118)?, tags.ints(1116)?) {
        (Some(base), Some(dirs), Some(index)) => base
            .iter()
            .zip(&index)
            .map(|(b, &i)| {
                let dir = dirs.get(i as usize).map_or("", String::as_str);
                format!("{dir}{b}")
            })
            .collect(),
        _ => tags.strings(1027)?.unwrap_or_default(),
    };
    let n = names.len();
    let sizes = tags.ints(5008)?.or(tags.ints(1028)?).unwrap_or_default();
    let modes = tags.ints(1030)?.unwrap_or_default();
    let mtimes = tags.ints(1034)?.unwrap_or_default();
    let links = tags.strings(1036)?.unwrap_or_default();
    let devices = tags.ints(1095)?.unwrap_or_default();
    let inodes = tags.ints(1096)?.unwrap_or_default();
    Ok((0..n)
        .map(|i| RpmFile {
            path: names[i].clone(),
            size: sizes.get(i).copied().unwrap_or(0),
            mode: modes.get(i).copied().unwrap_or(0o100_644) as u32,
            mtime: mtimes.get(i).copied().unwrap_or(0),
            link_to: links.get(i).cloned().unwrap_or_default(),
            inode: inodes
                .get(i)
                .map(|&ino| (devices.get(i).copied().unwrap_or(0) as u32, ino as u32)),
        })
        .collect())
}
