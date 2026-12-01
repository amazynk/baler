//! Tar metadata beyond the basic header: extended attributes and ACLs in PAX records
//! (`SCHILY.xattr.*` as GNU tar and star write them, `LIBARCHIVE.xattr.*` as bsdtar does;
//! POSIX ACLs as `SCHILY.acl.*` text, see [`crate::acl`]),
//! owners, and sparse files (GNU `S` entries via the `tar` crate, PAX sparse format 1.0
//! here, both ways).

use std::{
    fmt::Write as _,
    io::{self, Read, Seek, SeekFrom},
};

use baler_core::{Error, Meta, Result};

use crate::acl;

/// A PAX 1.0 sparse member: its real name and size; the data starts with the map.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Pax10 {
    pub name: String,
    pub real_size: u64,
}

/// What the PAX records of one entry say beyond name, link and size.
#[derive(Debug, Default)]
pub(crate) struct PaxMeta {
    pub meta: Meta,
    pub sparse: Option<Pax10>,
}

/// Reads `item`'s PAX records into metadata; owner ids come from the header.
pub(crate) fn read<R: Read>(item: &mut tar::Entry<'_, R>) -> Result<PaxMeta> {
    let header = item.header();
    let sparse_entry = header.entry_type().is_gnu_sparse();
    let mut out = PaxMeta {
        meta: Meta {
            uid: header.uid().ok().filter(|&u| u != 0),
            gid: header.gid().ok().filter(|&g| g != 0),
            ..Meta::default()
        },
        sparse: None,
    };
    if sparse_entry {
        // The `tar` crate expands GNU sparse entries; the flag keeps holes on extract.
        out.meta.sparse = Some(Vec::new());
    }
    let (mut major, mut minor, mut name, mut real_size) = (None, None, None, None);
    // Text ACLs (`SCHILY.acl.*`), converted once all records are known.
    let mut acls: Vec<(&str, String)> = Vec::new();
    if let Some(records) = item.pax_extensions()? {
        for record in records {
            let record = record?;
            let Ok(key) = record.key() else { continue };
            let value = record.value_bytes();
            if let Some(attr) = key.strip_prefix("SCHILY.xattr.") {
                out.meta.xattrs.push((attr.to_owned(), value.to_vec()));
            } else if let Some(attr) = key.strip_prefix("LIBARCHIVE.xattr.") {
                if let (Some(attr), Some(value)) = (percent_decode(attr), base64_decode(value)) {
                    out.meta.xattrs.push((attr, value));
                }
            } else {
                let text = || std::str::from_utf8(value).ok().map(str::trim);
                let num = || text().and_then(|t| t.parse::<u64>().ok());
                match key {
                    "GNU.sparse.major" => major = num(),
                    "GNU.sparse.minor" => minor = num(),
                    "GNU.sparse.name" => name = text().map(str::to_owned),
                    "GNU.sparse.realsize" => real_size = num(),
                    acl::ACCESS_RECORD | acl::DEFAULT_RECORD => {
                        let xattr = if key == acl::ACCESS_RECORD {
                            acl::ACCESS_XATTR
                        } else {
                            acl::DEFAULT_XATTR
                        };
                        acls.push((xattr, String::from_utf8_lossy(value).into_owned()));
                    }
                    "uid" => out.meta.uid = num().filter(|&u| u != 0),
                    "gid" => out.meta.gid = num().filter(|&g| g != 0),
                    _ => {}
                }
            }
        }
    }
    for (xattr, text) in acls {
        // A binary attribute of the same ACL (`SCHILY.xattr.system.posix_acl_*`) wins.
        if out.meta.xattrs.iter().any(|(n, _)| n == xattr) {
            continue;
        }
        if let Some(bin) = acl::text_to_xattr(&text, &acl::accounts::id_of) {
            out.meta.xattrs.push((xattr.to_owned(), bin));
        }
    }
    if (major, minor) == (Some(1), Some(0)) {
        let (Some(name), Some(real_size)) = (name, real_size) else {
            return Err(Error::corrupt(
                "tar",
                "PAX sparse entry without name or size",
            ));
        };
        out.meta.sparse = Some(Vec::new());
        out.sparse = Some(Pax10 { name, real_size });
    }
    Ok(out)
}

/// `%xx` escapes, as bsdtar writes xattr names.
fn percent_decode(s: &str) -> Option<String> {
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'%' {
            let hex = std::str::from_utf8(b.get(i + 1..i + 3)?).ok()?;
            out.push(u8::from_str_radix(hex, 16).ok()?);
            i += 3;
        } else {
            out.push(b[i]);
            i += 1;
        }
    }
    String::from_utf8(out).ok()
}

/// Standard base64, padding optional.
fn base64_decode(s: &[u8]) -> Option<Vec<u8>> {
    let val = |c: u8| match c {
        b'A'..=b'Z' => Some(c - b'A'),
        b'a'..=b'z' => Some(c - b'a' + 26),
        b'0'..=b'9' => Some(c - b'0' + 52),
        b'+' => Some(62),
        b'/' => Some(63),
        _ => None,
    };
    let s: Vec<u8> = s
        .iter()
        .copied()
        .filter(|c| !c.is_ascii_whitespace() && *c != b'=')
        .collect();
    let mut out = Vec::with_capacity(s.len() * 3 / 4);
    let (mut acc, mut bits) = (0u32, 0);
    for &c in &s {
        acc = (acc << 6) | u32::from(val(c)?);
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push((acc >> bits) as u8);
        }
    }
    Some(out)
}

/// Upper bound on map entries, so a corrupt count cannot allocate without bound.
const MAX_REGIONS: u64 = 1 << 20;

/// Expands a PAX 1.0 sparse member: reads the map at the start of `inner`, then yields
/// `real_size` bytes, zeros in the holes.
pub(crate) struct SparseExpand<R: Read> {
    inner: R,
    regions: Vec<(u64, u64)>,
    next: usize,
    pos: u64,
    real_size: u64,
}

impl<R: Read> SparseExpand<R> {
    pub(crate) fn new(mut inner: R, real_size: u64) -> io::Result<Self> {
        let mut consumed = 0u64;
        let mut line = || -> io::Result<u64> {
            let mut digits = Vec::new();
            loop {
                let mut b = [0u8];
                inner.read_exact(&mut b)?;
                consumed += 1;
                if b[0] == b'\n' {
                    break;
                }
                if !b[0].is_ascii_digit() || digits.len() > 20 {
                    return Err(bad("bad sparse map"));
                }
                digits.push(b[0]);
            }
            std::str::from_utf8(&digits)
                .ok()
                .and_then(|d| d.parse().ok())
                .ok_or_else(|| bad("bad sparse map"))
        };
        let count = line()?;
        if count > MAX_REGIONS {
            return Err(bad("sparse map too large"));
        }
        let mut regions = Vec::with_capacity(count as usize);
        let mut end = 0u64;
        for _ in 0..count {
            let (offset, len) = (line()?, line()?);
            let stop = offset
                .checked_add(len)
                .ok_or_else(|| bad("bad sparse map"))?;
            if offset < end || stop > real_size {
                return Err(bad("sparse map out of order or past the end"));
            }
            end = stop;
            regions.push((offset, len));
        }
        // The map is padded to a block boundary.
        let pad = (512 - consumed % 512) % 512;
        io::copy(&mut (&mut inner).take(pad), &mut io::sink())?;
        Ok(Self {
            inner,
            regions,
            next: 0,
            pos: 0,
            real_size,
        })
    }
}

fn bad(msg: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, format!("tar: {msg}"))
}

impl<R: Read> Read for SparseExpand<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if self.pos >= self.real_size || buf.is_empty() {
            return Ok(0);
        }
        let room = (self.real_size - self.pos).min(buf.len() as u64);
        match self.regions.get(self.next).copied() {
            Some((offset, len)) if self.pos >= offset => {
                let left = offset + len - self.pos;
                if left == 0 {
                    self.next += 1;
                    return self.read(buf);
                }
                let want = room.min(left) as usize;
                let n = self.inner.read(&mut buf[..want])?;
                if n == 0 {
                    return Err(io::ErrorKind::UnexpectedEof.into());
                }
                self.pos += n as u64;
                Ok(n)
            }
            region => {
                let hole_end = region.map_or(self.real_size, |(offset, _)| offset);
                let n = room.min(hole_end - self.pos) as usize;
                buf[..n].fill(0);
                self.pos += n as u64;
                Ok(n)
            }
        }
    }
}

/// PAX records as `(key, value)`.
pub(crate) type Records = Vec<(String, Vec<u8>)>;

/// How a sparse file is stored: its PAX records, the map that starts the member's data
/// (padded to a block), and the member's stored size (map plus data regions).
pub(crate) struct SparseLayout {
    pub records: Records,
    pub map: Vec<u8>,
    pub stored: u64,
}

/// PAX records for `meta`: POSIX ACLs as `SCHILY.acl.access`/`default` text (what GNU
/// tar, star and bsdtar read), other xattrs as `SCHILY.xattr.*`.
pub(crate) fn pax_records(meta: &Meta) -> Records {
    meta.xattrs
        .iter()
        .map(|(name, value)| {
            let text =
                acl::PAIRS
                    .iter()
                    .find(|(_, xattr)| xattr == name)
                    .and_then(|(record, _)| {
                        let text = acl::xattr_to_text(value, &acl::accounts::name_of)?;
                        Some(((*record).to_owned(), text.into_bytes()))
                    });
            // A malformed ACL attribute is kept as it is.
            text.unwrap_or_else(|| (format!("SCHILY.xattr.{name}"), value.clone()))
        })
        .collect()
}

/// The PAX 1.0 layout of a sparse file; `None` when `regions` cover the whole file
/// (nothing to gain).
pub(crate) fn sparse_layout(
    name: &str,
    real_size: u64,
    regions: &[(u64, u64)],
) -> Option<SparseLayout> {
    let stored: u64 = regions.iter().map(|r| r.1).sum();
    if stored >= real_size {
        return None;
    }
    let mut map = format!("{}\n", regions.len());
    for (offset, len) in regions {
        let _ = write!(map, "{offset}\n{len}\n");
    }
    let mut map = map.into_bytes();
    map.resize(map.len().div_ceil(512) * 512, 0);
    let records = vec![
        ("GNU.sparse.major".to_owned(), b"1".to_vec()),
        ("GNU.sparse.minor".to_owned(), b"0".to_vec()),
        ("GNU.sparse.name".to_owned(), name.as_bytes().to_vec()),
        (
            "GNU.sparse.realsize".to_owned(),
            real_size.to_string().into_bytes(),
        ),
    ];
    Some(SparseLayout {
        stored: map.len() as u64 + stored,
        records,
        map,
    })
}

/// Reads the data regions of a sparse file in order (what follows the map in the member).
pub(crate) struct Regions<R: Read + Seek> {
    inner: R,
    spans: Vec<(u64, u64)>,
    next: usize,
    left: u64,
}

impl<R: Read + Seek> Regions<R> {
    pub(crate) fn new(inner: R, regions: &[(u64, u64)]) -> Self {
        Self {
            inner,
            spans: regions.to_vec(),
            next: 0,
            left: 0,
        }
    }
}

impl<R: Read + Seek> Read for Regions<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        while self.left == 0 {
            let Some(&(offset, len)) = self.spans.get(self.next) else {
                return Ok(0);
            };
            self.next += 1;
            self.inner.seek(SeekFrom::Start(offset))?;
            self.left = len;
        }
        let want = self.left.min(buf.len() as u64) as usize;
        let n = self.inner.read(&mut buf[..want])?;
        // A file that shrank reads short; the caller pads to the declared size.
        if n == 0 {
            self.left = 0;
            self.next = self.spans.len();
        }
        self.left -= n as u64;
        Ok(n)
    }
}

#[cfg(test)]
mod tests {
    use std::io::Cursor;

    use super::*;

    #[test]
    fn decoders() {
        assert_eq!(base64_decode(b"aGVsbG8=").unwrap(), b"hello");
        assert_eq!(base64_decode(b"AAEC").unwrap(), [0, 1, 2]);
        assert!(base64_decode(b"a*b").is_none());
        assert_eq!(percent_decode("user.a%3Db").unwrap(), "user.a=b");
        assert!(percent_decode("x%4").is_none());
    }

    #[test]
    fn sparse_round_trip() {
        let mut file = vec![0u8; 20_000];
        file[100..200].fill(1);
        file[15_000..15_010].fill(2);
        let regions = [(100, 100), (15_000, 10)];
        let layout = sparse_layout("big.img", 20_000, &regions).unwrap();
        assert_eq!(layout.records[2].1, b"big.img");
        let size = layout.stored;
        let mut member = layout.map.clone();
        Regions::new(Cursor::new(&file), &regions)
            .read_to_end(&mut member)
            .unwrap();
        assert_eq!(member.len() as u64, size);
        let mut out = Vec::new();
        SparseExpand::new(&member[..], 20_000)
            .unwrap()
            .read_to_end(&mut out)
            .unwrap();
        assert_eq!(out, file);
        assert!(sparse_layout("f", 10, &[(0, 10)]).is_none());
        // A trailing hole and an empty map.
        let map = sparse_layout("f", 4096, &[]).unwrap().map;
        let mut out = Vec::new();
        SparseExpand::new(&map[..], 4096)
            .unwrap()
            .read_to_end(&mut out)
            .unwrap();
        assert_eq!(out, vec![0; 4096]);
    }

    #[test]
    fn rejects_bad_maps() {
        for map in [
            &b"2\n0\n10\n5\n1\n"[..],
            b"1\n0\n99999\n",
            b"x\n",
            b"1\n0\n",
        ] {
            let mut padded = map.to_vec();
            padded.resize(512, 0);
            assert!(SparseExpand::new(&padded[..], 100).is_err(), "{map:?}");
        }
    }
}
