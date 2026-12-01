//! Apple disk images (UDIF `.dmg`): the `koly` trailer, the XML property list's `blkx`
//! block tables (`mish`), and chunks stored raw, as zeros, or compressed with zlib, bzip2,
//! ADC, LZFSE or XZ (LZMA). The image opens to the disk inside as a [`Volume`]; chunks are
//! decoded when read, through a small shared cache. Encrypted images (`encrcdsa` v2, see
//! [`encrypted`]), sparse images and sparse bundles (see [`sparse`]) open through
//! [`open_with`]. Images from before Mac OS X 10.2 keep their tables in a classic resource
//! fork instead of the property list (`blkx` resources); segmented images
//! (`x.dmg`, `x.002.dmgpart` ...) open from their first segment on disk
//! ([`open_segments`]).
//!
//! Layout per the community documentation of UDIF (and 7-Zip's `DmgHandler`).

pub mod encrypted;
pub mod sparse;

use std::{
    io,
    path::{Path, PathBuf},
    sync::Arc,
};

use baler_codec_bzip2::Bzip2;
use baler_codec_lzfse::Lzfse;
use baler_codec_xz::Xz;
use baler_codec_zlib::Zlib;
use baler_core::{Error, Result};
use baler_format_legacy::CodecReader;
use baler_format_volume::{
    BlobVolume, BlockCache, ReadAt, Volume, be16, be32, be64, decode_block, read_exact_at, read_vec,
};

const NAME: &str = "dmg";
const SECTOR: u64 = 512;
/// Largest chunk decoded at once (Apple writes at most 1 MiB).
const MAX_CHUNK: u64 = 64 << 20;
const MAX_CHUNKS: usize = 1 << 22;
/// Largest resource fork read (7-Zip assumes 24-bit offsets in it, so 16 MiB).
const MAX_RSRC: u64 = 16 << 20;
/// Segments of a segmented image, at most.
const MAX_SEGMENTS: u32 = 999;

fn bad(what: impl std::fmt::Display) -> Error {
    Error::corrupt(NAME, what)
}

fn trailer(vol: &dyn ReadAt) -> Option<Vec<u8>> {
    let at = vol.size().checked_sub(512)?;
    let mut k = vec![0u8; 512];
    read_exact_at(vol, at, &mut k, NAME).ok()?;
    (&k[0..4] == b"koly" && be32(&k, 4) == 4 && be32(&k, 8) == 512).then_some(k)
}

/// Whether `vol` ends with a UDIF `koly` trailer.
#[must_use]
pub fn probe(vol: &dyn ReadAt) -> bool {
    trailer(vol).is_some()
}

/// Whether `vol` is any Apple disk image [`open_with`] reads: UDIF, encrypted or sparse.
#[must_use]
pub fn probe_any(vol: &dyn ReadAt) -> bool {
    probe(vol) || encrypted::probe(vol) || encrypted::probe_v1(vol) || sparse::probe(vol)
}

/// Opens any Apple disk image: UDIF, a sparse image, or an encrypted image (decrypted with
/// `password`) holding either or a raw disk.
pub fn open_with(vol: Volume, password: Option<&[u8]>) -> Result<Volume> {
    open_at(vol, None, password)
}

/// Like [`open_with`], for an image that is the file `path` on disk: a segmented image
/// finds its other segments next to it.
pub fn open_at(vol: Volume, path: Option<&Path>, password: Option<&[u8]>) -> Result<Volume> {
    if let Some(k) = trailer(&*vol)
        && be32(&k, 60) > 1
    {
        return open_segments(&vol, &k, path);
    }
    if encrypted::probe(&*vol) {
        return inner(encrypted::open(vol, password)?);
    }
    if encrypted::probe_v1(&*vol) {
        return inner(encrypted::open_v1(vol, password)?);
    }
    if sparse::probe(&*vol) {
        return sparse::open(vol);
    }
    open(vol)
}

/// What a decrypted image holds: UDIF, a sparse image, or the raw disk.
pub fn inner(vol: Volume) -> Result<Volume> {
    if probe(&*vol) {
        open(vol)
    } else if sparse::probe(&*vol) {
        sparse::open(vol)
    } else {
        Ok(vol)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Kind {
    Zero,
    Raw,
    Adc,
    Zlib,
    Bzip2,
    Lzfse,
    Xz,
}

#[derive(Debug, Clone, Copy)]
struct Chunk {
    /// Start and length on the virtual disk, in bytes.
    start: u64,
    len: u64,
    kind: Kind,
    /// Stored data: offset in the file and length.
    at: u64,
    stored: u64,
}

/// Opens a DMG's virtual disk.
pub fn open(vol: Volume) -> Result<Volume> {
    let k = trailer(&*vol).ok_or_else(|| bad("no koly trailer"))?;
    if be32(&k, 60) > 1 {
        return Err(Error::Unsupported(
            "segmented DMG images inside other archives (open the first segment, \
             `x.dmg`, from a folder holding its `.dmgpart` files)"
                .into(),
        ));
    }
    let data_fork = be64(&k, 24);
    open_tables(&k, &*vol.clone(), vol, data_fork)
}

/// The virtual disk described by trailer `k`: its tables read from `meta` (the property
/// list or the resource fork), chunk offsets relative to `data_fork` on `data`.
fn open_tables(k: &[u8], meta: &dyn ReadAt, data: Volume, data_fork: u64) -> Result<Volume> {
    if &k[488..492] == b"encr" || be32(k, 12) & 0x8000_0000 != 0 {
        return Err(Error::Unsupported("encrypted DMG images".into()));
    }
    let (xml_at, xml_len) = (be64(k, 216), be64(k, 224));
    let tables = if xml_len == 0 {
        // Mac OS X 10.1 and older: the tables are `blkx` resources.
        let (at, len) = (be64(k, 40), be64(k, 48));
        if len == 0 {
            return Err(bad("no property list and no resource fork"));
        }
        if len > MAX_RSRC {
            return Err(bad("resource fork too large"));
        }
        rsrc_tables(&read_vec(meta, at, len, NAME)?)?
    } else {
        let xml = read_vec(meta, xml_at, xml_len, NAME)?;
        blkx_tables(&String::from_utf8_lossy(&xml))?
    };
    let vol = data;
    let mut chunks = Vec::new();
    for table in tables {
        parse_mish(&table, data_fork, &mut chunks)?;
        if chunks.len() > MAX_CHUNKS {
            return Err(bad("too many chunks"));
        }
    }
    chunks.sort_by_key(|c| c.start);
    if chunks
        .windows(2)
        .any(|w| w[0].start + w[0].len > w[1].start)
    {
        return Err(bad("overlapping chunks"));
    }
    let size = chunks.last().map_or(0, |c| c.start + c.len);
    let file = vol.size();
    if chunks
        .iter()
        .any(|c| c.kind != Kind::Zero && c.at.checked_add(c.stored).is_none_or(|e| e > file))
    {
        return Err(bad("chunk data past the end of the image"));
    }
    Ok(Arc::new(Dmg {
        vol,
        chunks,
        size,
        cache: BlockCache::new(32),
    }))
}

/// The data of every `blkx` resource in a classic Mac resource fork: a 16-byte header
/// (data offset, map offset, data length, map length), the resources (each behind its
/// big-endian length) and the map, whose type list names each type's reference list;
/// a reference's low 24 bits of its fifth to eighth bytes locate its data.
fn rsrc_tables(r: &[u8]) -> Result<Vec<Vec<u8>>> {
    let err = || bad("bad resource fork");
    if r.len() < 16 {
        return Err(err());
    }
    let (data_at, map_at, data_len, map_len) = (
        be32(r, 0) as usize,
        be32(r, 4) as usize,
        be32(r, 8) as usize,
        be32(r, 12) as usize,
    );
    let data = r
        .get(data_at..data_at.checked_add(data_len).ok_or_else(err)?)
        .ok_or_else(err)?;
    let map = r
        .get(map_at..map_at.checked_add(map_len).ok_or_else(err)?)
        .ok_or_else(err)?;
    if map.len() < 30 {
        return Err(err());
    }
    let types_at = usize::from(be16(map, 24));
    let types = map.get(types_at..).ok_or_else(err)?;
    let type_count = usize::from(be16(types, 0)).wrapping_add(1) & 0xffff;
    let mut out = Vec::new();
    for t in 0..type_count {
        let e = types.get(2 + t * 8..10 + t * 8).ok_or_else(err)?;
        if &e[..4] != b"blkx" {
            continue;
        }
        let count = usize::from(be16(e, 4)) + 1;
        let refs_at = usize::from(be16(e, 6));
        for i in 0..count {
            let r = types
                .get(refs_at + i * 12..refs_at + i * 12 + 12)
                .ok_or_else(err)?;
            let at = (be32(r, 4) & 0x00ff_ffff) as usize;
            let len = be32(data, at) as usize;
            let table = data
                .get(at + 4..(at + 4).checked_add(len).ok_or_else(err)?)
                .ok_or_else(err)?;
            out.push(table.to_vec());
        }
    }
    if out.is_empty() {
        return Err(bad("resource fork has no blkx tables"));
    }
    Ok(out)
}

/// One part of a segmented image: its data fork's place in the whole data fork.
struct Segment {
    vol: Volume,
    /// Where its data fork starts in its file, and its length.
    at: u64,
    len: u64,
    /// Where it starts in the whole data fork.
    start: u64,
}

/// The data forks of a segmented image's parts, one after the other.
struct Segments(Vec<Segment>);

impl ReadAt for Segments {
    fn read_at(&self, offset: u64, buf: &mut [u8]) -> io::Result<usize> {
        let i = self.0.partition_point(|s| s.start + s.len <= offset);
        let Some(s) = self.0.get(i) else {
            return Ok(0);
        };
        let within = offset - s.start;
        let n = buf
            .len()
            .min(usize::try_from(s.len - within).unwrap_or(usize::MAX));
        read_exact_at(&*s.vol, s.at + within, &mut buf[..n], NAME).map_err(io::Error::other)?;
        Ok(n)
    }

    fn size(&self) -> u64 {
        self.0.last().map_or(0, |s| s.start + s.len)
    }
}

/// The names segment `n` (2, 3, ...) of the set whose first segment is `first` may have:
/// `x.002.dmgpart` beside `x.dmg`, as `hdiutil segment` names them.
fn segment_path(first: &Path, n: u32) -> Option<PathBuf> {
    let name = first.file_name()?.to_str()?;
    let stem = match name.rsplit_once('.') {
        Some((stem, ext)) if ext.eq_ignore_ascii_case("dmg") => stem,
        _ => name,
    };
    Some(first.with_file_name(format!("{stem}.{n:03}.dmgpart")))
}

/// Opens a segmented image from its first segment `vol` (whose trailer is `k`), the file
/// `path`: the other segments must lie beside it, with the same segment ID.
pub fn open_segments(vol: &Volume, k: &[u8], path: Option<&Path>) -> Result<Volume> {
    let (number, count) = (be32(k, 56), be32(k, 60));
    if count > MAX_SEGMENTS {
        return Err(bad("too many segments"));
    }
    if number != 1 {
        return Err(Error::Invalid(format!(
            "this is segment {number} of {count} of a segmented DMG image: open the first \
             one (`x.dmg`) instead"
        )));
    }
    let Some(path) = path else {
        return Err(Error::Unsupported(
            "segmented DMG images inside other archives (open the first segment, `x.dmg`, \
             from a folder holding its `.dmgpart` files)"
                .into(),
        ));
    };
    let id = &k[64..80];
    let mut parts = vec![Segment {
        vol: vol.clone(),
        at: be64(k, 24),
        len: be64(k, 32),
        start: 0,
    }];
    let mut start = parts[0].len;
    for n in 2..=count {
        let p = segment_path(path, n).ok_or_else(|| bad("bad segment file name"))?;
        let file = std::fs::File::open(&p).map_err(|e| {
            Error::Invalid(format!(
                "segment {n} of {count} of this DMG image (`{}`): {e}",
                p.display()
            ))
        })?;
        let part = BlobVolume::volume(baler_core::io::Blob::from_file(file)?.reader())?;
        let pk = trailer(&*part).ok_or_else(|| {
            Error::Invalid(format!(
                "`{}` is not a DMG segment (no trailer)",
                p.display()
            ))
        })?;
        if &pk[64..80] != id || be32(&pk, 60) != count {
            return Err(Error::Invalid(format!(
                "`{}` belongs to another segmented DMG image (its segment ID differs)",
                p.display()
            )));
        }
        if be32(&pk, 56) != n {
            return Err(Error::Invalid(format!(
                "`{}` is segment {} of the set, not {n}",
                p.display(),
                be32(&pk, 56)
            )));
        }
        let len = be64(&pk, 32);
        parts.push(Segment {
            vol: part,
            at: be64(&pk, 24),
            len,
            start,
        });
        start = start
            .checked_add(len)
            .ok_or_else(|| bad("segments too large"))?;
    }
    for s in &parts {
        if s.at.checked_add(s.len).is_none_or(|e| e > s.vol.size()) {
            return Err(bad("segment data fork past the end of its file"));
        }
    }
    let data: Volume = Arc::new(Segments(parts));
    open_tables(k, &**vol, data, 0)
}

/// The base64 `Data` of every `blkx` entry in the property list.
fn blkx_tables(xml: &str) -> Result<Vec<Vec<u8>>> {
    let start = xml
        .find("<key>blkx</key>")
        .ok_or_else(|| bad("property list has no blkx tables"))?;
    let rest = &xml[start..];
    let end = rest.find("</array>").unwrap_or(rest.len());
    let mut out = Vec::new();
    let mut s = &rest[..end];
    while let Some(k) = s.find("<key>Data</key>") {
        s = &s[k + 15..];
        let Some(open) = s.find("<data>") else { break };
        let Some(close) = s[open..].find("</data>") else {
            break;
        };
        out.push(base64(&s[open + 6..open + close])?);
        s = &s[open + close..];
    }
    Ok(out)
}

fn base64(text: &str) -> Result<Vec<u8>> {
    let mut out = Vec::with_capacity(text.len() * 3 / 4);
    let (mut acc, mut bits) = (0u32, 0);
    for c in text.bytes() {
        let v = match c {
            b'A'..=b'Z' => c - b'A',
            b'a'..=b'z' => c - b'a' + 26,
            b'0'..=b'9' => c - b'0' + 52,
            b'+' => 62,
            b'/' => 63,
            b'=' => break,
            c if c.is_ascii_whitespace() => continue,
            _ => return Err(bad("bad base64 in the property list")),
        };
        acc = (acc << 6) | u32::from(v);
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push((acc >> bits) as u8);
        }
    }
    Ok(out)
}

fn parse_mish(t: &[u8], data_fork: u64, out: &mut Vec<Chunk>) -> Result<()> {
    if t.len() < 204 || &t[0..4] != b"mish" {
        return Err(bad("bad block table"));
    }
    let first = be64(t, 8);
    let count = be32(t, 200) as usize;
    let entries = t
        .get(204..204 + count * 40)
        .ok_or_else(|| bad("block table is truncated"))?;
    for e in entries.as_chunks::<40>().0 {
        let kind = match be32(e, 0) {
            0 | 2 => Kind::Zero,
            1 => Kind::Raw,
            0x8000_0004 => Kind::Adc,
            0x8000_0005 => Kind::Zlib,
            0x8000_0006 => Kind::Bzip2,
            0x8000_0007 => Kind::Lzfse,
            0x8000_0008 => Kind::Xz,
            // Comments and the end marker.
            0x7fff_fffe | 0xffff_ffff => continue,
            other => return Err(Error::Unsupported(format!("DMG chunk type {other:#x}"))),
        };
        let start = first
            .checked_add(be64(e, 8))
            .and_then(|s| s.checked_mul(SECTOR))
            .ok_or_else(|| bad("chunk out of range"))?;
        let len = be64(e, 16)
            .checked_mul(SECTOR)
            .filter(|&l| l <= MAX_CHUNK)
            .ok_or_else(|| bad("chunk too large"))?;
        if len == 0 {
            continue;
        }
        out.push(Chunk {
            start,
            len,
            kind,
            at: data_fork.saturating_add(be64(e, 24)),
            stored: be64(e, 32),
        });
    }
    Ok(())
}

struct Dmg {
    vol: Volume,
    chunks: Vec<Chunk>,
    size: u64,
    cache: BlockCache,
}

impl Dmg {
    fn decode(&self, c: &Chunk) -> Result<Vec<u8>> {
        if c.stored > MAX_CHUNK {
            return Err(bad("chunk too large"));
        }
        let raw = read_vec(&*self.vol, c.at, c.stored, NAME)?;
        let max = c.len as usize;
        let out = match c.kind {
            Kind::Zlib => decode_block(&Zlib, &raw, max, NAME)?,
            Kind::Bzip2 => decode_block(&Bzip2, &raw, max, NAME)?,
            Kind::Lzfse => decode_block(&Lzfse, &raw, max, NAME)?,
            Kind::Xz => decode_block(&Xz, &raw, max, NAME)?,
            Kind::Adc => {
                let mut out = Vec::with_capacity(max);
                io::Read::read_to_end(
                    &mut io::Read::take(
                        CodecReader::new(compcol::adc::Decoder::new(), &raw[..], NAME),
                        max as u64,
                    ),
                    &mut out,
                )?;
                out
            }
            Kind::Zero | Kind::Raw => unreachable!("not decoded"),
        };
        if out.len() < max {
            return Err(bad("chunk decodes short"));
        }
        Ok(out)
    }
}

impl ReadAt for Dmg {
    fn read_at(&self, offset: u64, buf: &mut [u8]) -> io::Result<usize> {
        if offset >= self.size || buf.is_empty() {
            return Ok(0);
        }
        let i = self.chunks.partition_point(|c| c.start + c.len <= offset);
        let Some(c) = self.chunks.get(i) else {
            return Ok(0);
        };
        if offset < c.start {
            // A gap between tables reads as zeros.
            let n = buf
                .len()
                .min(usize::try_from(c.start - offset).unwrap_or(usize::MAX));
            buf[..n].fill(0);
            return Ok(n);
        }
        let within = offset - c.start;
        let n = buf
            .len()
            .min(usize::try_from(c.len - within).unwrap_or(usize::MAX));
        match c.kind {
            Kind::Zero => buf[..n].fill(0),
            Kind::Raw => {
                if within + n as u64 > c.stored {
                    return Err(io::Error::other(bad("raw chunk shorter than its sectors")));
                }
                read_exact_at(&*self.vol, c.at + within, &mut buf[..n], NAME)
                    .map_err(io::Error::other)?;
            }
            _ => {
                let data = self
                    .cache
                    .get(i as u64, || self.decode(c))
                    .map_err(io::Error::other)?;
                buf[..n].copy_from_slice(&data[within as usize..within as usize + n]);
            }
        }
        Ok(n)
    }

    fn size(&self) -> u64 {
        self.size
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn base64_and_tables() {
        assert_eq!(base64("aGVs\nbG8=").unwrap(), b"hello");
        let xml = "<key>blkx</key><array><dict><key>Data</key><data>bWlzaA==</data></dict></array>";
        assert_eq!(blkx_tables(xml).unwrap(), [b"mish".to_vec()]);
    }
}
