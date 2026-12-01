//! NSIS (Nullsoft Scriptable Install System) installers: the files an installer writes,
//! listed and extracted the way 7-Zip does.
//!
//! An installer is a PE stub followed, at a 512-byte boundary, by the NSIS "first header"
//! (flags, `0xDEADBEEF`, `NullsoftInst`, header and archive lengths) and the data: the
//! install script's header and every file, each as a block prefixed by its `u32` length.
//! Solid installers compress all blocks as one stream (zlib/raw deflate, NSIS's bzip2
//! dialect, or LZMA, optionally behind an x86 BCJ filter); others compress each block on
//! its own, flagging compressed ones with the length's top bit. File names come from the
//! script's `File` commands, with output directories (`SetOutPath`) and variables such as
//! `$PLUGINSDIR` rendered as leading folders and `$INSTDIR\` dropped. NSIS 2.x, 3.x (ANSI
//! and Unicode) and Jim Park's Unicode forks are recognised.
//!
//! The layout and header handling are ported from 7-Zip's `NsisIn.cpp`, `NsisDecode.cpp`
//! and `NsisHandler.cpp` (Igor Pavlov, LGPL-2.1-or-later).

mod header;
mod inflate;

use std::{
    borrow::Cow,
    io::{self, Read},
    ops::Range,
    sync::Arc,
};

use baler_codec_deflate::InflateReader;
use baler_core::{EntryKind, Error, Result, io::BlobReader};
use baler_format_legacy::{
    Checked, CodecReader, Container, IndexVisitor, Member, MemberIndex, Sum,
    index::{blob_len, read_at, read_upto, section},
};
use header::{ItemKind, NsisType};

pub(crate) const NAME: &str = "nsis";

const SIGNATURE: [u8; 16] = *b"\xef\xbe\xad\xdeNullsoftInst";
const FIRST_HEADER: u64 = 28;
const COMPRESSED: u32 = 1 << 31;
/// Largest script header accepted.
const HEADER_LIMIT: u32 = 1 << 28;
/// Largest uninstaller icon patch accepted.
const PATCH_LIMIT: u32 = 16 << 20;
/// Largest exe stub kept for rebuilding the uninstaller (as 7-Zip).
const STUB_LIMIT: u64 = 1 << 20;
/// How far past the PE image `find` looks for the first header.
const SCAN_LIMIT: u64 = 16 << 20;

fn le16(b: &[u8], at: usize) -> u16 {
    b.get(at..at + 2)
        .map_or(0, |s| u16::from_le_bytes([s[0], s[1]]))
}

fn le32(b: &[u8], at: usize) -> u32 {
    b.get(at..at + 4)
        .map_or(0, |s| u32::from_le_bytes([s[0], s[1], s[2], s[3]]))
}

/// A bare NSIS data file: it starts with the first header (flags, then the signature).
#[must_use]
pub fn sniff(head: &[u8]) -> bool {
    head.len() >= FIRST_HEADER as usize && head[4..20] == SIGNATURE && le32(head, 0) & !0xf == 0
}

/// Where the NSIS first header starts: 0 for a bare NSIS data file, or its offset after
/// the PE image of an installer (searched at 512-byte boundaries, within 16 MiB).
#[must_use]
pub fn find(src: &BlobReader) -> Option<u64> {
    let head = read_upto(src, 0, 4096).ok()?;
    if sniff(&head) {
        return Some(0);
    }
    if head.get(..2) != Some(b"MZ") {
        return None;
    }
    let start = pe_image_end(src, &head)
        .unwrap_or(512)
        .max(512)
        .next_multiple_of(512);
    let total = blob_len(src).ok()?;
    let end = total.min(start.saturating_add(SCAN_LIMIT));
    let mut at = start;
    while at < end {
        let chunk = read_upto(src, at, 64 << 10).ok()?;
        if chunk.is_empty() {
            break;
        }
        for off in (0..chunk.len()).step_by(512) {
            if sniff(&chunk[off..]) {
                return Some(at + off as u64);
            }
        }
        at += chunk.len().next_multiple_of(512) as u64;
    }
    None
}

/// The end of the PE image's section data: where an appended payload starts.
fn pe_image_end(src: &BlobReader, head: &[u8]) -> Option<u64> {
    let pe = le32(head, 0x3c) as usize;
    if !(0x40..=0x1000).contains(&pe) || head.get(pe..pe + 4)? != b"PE\0\0" {
        return None;
    }
    let sections = usize::from(le16(head, pe + 6));
    let table = pe + 24 + usize::from(le16(head, pe + 20));
    let bytes = read_at(src, table as u64, sections * 40, NAME).ok()?;
    bytes
        .as_chunks::<40>()
        .0
        .iter()
        .map(|s| u64::from(le32(s, 20)) + u64::from(le32(s, 16)))
        .max()
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Method {
    Copy,
    Deflate,
    Bzip2,
    Lzma,
}

/// The installer's data area and how it is compressed.
#[derive(Debug)]
#[allow(clippy::struct_excessive_bools, clippy::struct_field_names)]
pub struct Nsis {
    data_start: u64,
    data_len: u64,
    method: Method,
    solid: bool,
    /// LZMA streams start with a BCJ-filter flag byte.
    filter_flag: bool,
    /// The solid stream is BCJ-filtered.
    filtered: bool,
    /// NSIS 2's deflate (stored blocks without `NLEN`).
    nsis_deflate: bool,
    header_len: u32,
    /// Non-solid: where the blocks after the header start.
    items_base: u64,
    nsis_type: NsisType,
    unicode: bool,
}

#[derive(Debug, Clone)]
pub struct Meta {
    /// Solid: position of the data block (its length prefix) in the stream after the
    /// header. Non-solid: its offset in the file.
    at: u64,
    /// The block's length prefix (non-solid: with the compressed flag).
    block: u32,
    /// Bytes handed out before the block's data: the uninstaller's patched exe stub.
    head: Option<Arc<[u8]>>,
    empty: bool,
}

/// The solid stream, positioned after the header.
struct Solid {
    r: Box<dyn Read + Send>,
    cur: u64,
}

impl Solid {
    fn skip_to(&mut self, pos: u64) -> Result<()> {
        if pos < self.cur {
            return Err(Error::corrupt(NAME, "overlapping data blocks"));
        }
        let want = pos - self.cur;
        if io::copy(&mut (&mut self.r).take(want), &mut io::sink())? != want {
            return Err(Error::corrupt(NAME, "data stream is truncated"));
        }
        self.cur = pos;
        Ok(())
    }

    fn u32(&mut self) -> Result<u32> {
        let mut b = [0u8; 4];
        self.r
            .read_exact(&mut b)
            .map_err(|e| truncated(e, "data stream is truncated"))?;
        self.cur += 4;
        Ok(u32::from_le_bytes(b))
    }

    fn bytes(&mut self, len: u32) -> Result<Vec<u8>> {
        let mut v = Vec::new();
        (&mut self.r).take(u64::from(len)).read_to_end(&mut v)?;
        if v.len() != len as usize {
            return Err(Error::corrupt(NAME, "data stream is truncated"));
        }
        self.cur += u64::from(len);
        Ok(v)
    }
}

fn truncated(e: io::Error, what: &'static str) -> Error {
    if e.kind() == io::ErrorKind::UnexpectedEof {
        Error::corrupt(NAME, what)
    } else {
        e.into()
    }
}

/// Reads exactly `len` decoded bytes.
fn read_exact_vec(r: &mut dyn Read, len: u32, what: &'static str) -> Result<Vec<u8>> {
    let mut v = Vec::new();
    r.take(u64::from(len)).read_to_end(&mut v)?;
    if v.len() != len as usize {
        return Err(Error::corrupt(NAME, what));
    }
    Ok(v)
}

fn is_lzma(p: &[u8]) -> bool {
    p.len() >= 7 && p[0] == 0x5d && p[1] == 0 && p[2] == 0 && p[5] == 0 && p[6] & 0x80 == 0
}

/// LZMA props, possibly after a filter flag byte.
fn lzma_at(p: &[u8]) -> Option<bool> {
    if is_lzma(p) {
        Some(false)
    } else if p.first().is_some_and(|&f| f <= 1) && is_lzma(&p[1..]) {
        Some(true)
    } else {
        None
    }
}

fn is_bzip2(p: &[u8]) -> bool {
    p.len() >= 2 && p[0] == 0x31 && p[1] < 14
}

/// Applies the uninstaller's icon patch list (`len`, `offset`, bytes; ended by a zero
/// length) to a copy of the exe stub.
fn patch_stub(stub: &[u8], mut p: &[u8]) -> Result<Vec<u8>> {
    let bad = || Error::corrupt(NAME, "bad uninstaller patch");
    let mut out = stub.to_vec();
    loop {
        let len = le32(p, 0) as usize;
        if p.len() < 4 {
            return Err(bad());
        }
        if len == 0 {
            return if p.len() == 4 { Ok(out) } else { Err(bad()) };
        }
        let offs = le32(p, 4) as usize;
        let data = p.get(8..8 + len).ok_or_else(bad)?;
        out.get_mut(offs..offs.checked_add(len).ok_or_else(bad)?)
            .ok_or_else(bad)?
            .copy_from_slice(data);
        p = &p[8 + len..];
    }
}

/// Opens an installer (or a bare NSIS data file).
#[allow(clippy::too_many_lines)] // first header, method detection, header and size scan
pub fn open(src: BlobReader) -> Result<MemberIndex<Nsis>> {
    let start = find(&src).ok_or_else(|| Error::corrupt(NAME, "no NSIS header found"))?;
    let first = read_at(&src, start, FIRST_HEADER as usize, NAME)?;
    if le32(&first, 0) & !0xf != 0 {
        return Err(Error::Unsupported("NSIS installer flags".into()));
    }
    let header_len = le32(&first, 20);
    let arc_len = u64::from(le32(&first, 24));
    if arc_len <= FIRST_HEADER || header_len == 0 {
        return Err(Error::corrupt(NAME, "bad first header"));
    }
    if header_len > HEADER_LIMIT {
        return Err(Error::Unsupported("NSIS header too large".into()));
    }
    let total = blob_len(&src)?;
    let data_start = start + FIRST_HEADER;
    let data_len = (start + arc_len).min(total).saturating_sub(data_start);
    let sig = read_upto(&src, data_start, 16)?;
    if sig.len() < 12 {
        return Err(Error::corrupt(NAME, "truncated installer"));
    }
    let raw = le32(&sig, 0);
    let mut nsis = Nsis {
        data_start,
        data_len,
        method: Method::Deflate,
        solid: true,
        filter_flag: false,
        filtered: false,
        nsis_deflate: false,
        header_len,
        items_base: 0,
        nsis_type: NsisType::Nsis2,
        unicode: false,
    };
    if raw == header_len {
        nsis.solid = false;
        nsis.method = Method::Copy;
    } else if let Some(flag) = lzma_at(&sig) {
        nsis.method = Method::Lzma;
        nsis.filter_flag = flag;
        nsis.filtered = flag && sig[0] == 1;
    } else if sig[3] == 0x80 {
        nsis.solid = false;
        if let Some(flag) = lzma_at(&sig[4..]) {
            nsis.method = Method::Lzma;
            nsis.filter_flag = flag;
        } else if is_bzip2(&sig[4..]) {
            nsis.method = Method::Bzip2;
        }
    } else if is_bzip2(&sig) {
        nsis.method = Method::Bzip2;
    }
    if !nsis.solid {
        nsis.items_base = data_start + 4 + u64::from(raw & !COMPRESSED);
    }

    // The header, trying standard deflate before NSIS 2's dialect.
    let modes: &[bool] = if nsis.method == Method::Deflate {
        &[false, true]
    } else {
        &[false]
    };
    let mut header = Err(Error::corrupt(NAME, "no header"));
    for &mode in modes {
        nsis.nsis_deflate = mode;
        header = nsis.read_header(&src, raw);
        if header.is_ok() {
            break;
        }
    }
    let header = header?;
    let parsed = header::parse(&header)?;
    drop(header);
    nsis.nsis_type = parsed.nsis_type;
    nsis.unicode = parsed.unicode;
    nsis.nsis_deflate |= parsed.nsis_type != NsisType::Nsis3;

    let stub = if (1..STUB_LIMIT).contains(&start) {
        read_at(&src, 0, start as usize, NAME)?
    } else {
        Vec::new()
    };
    let mut members = Vec::with_capacity(parsed.items.len());
    let mut solid = if nsis.solid {
        Some(nsis.solid_stream(&src)?)
    } else {
        None
    };
    let mut prev: Option<(u32, ItemKind, Meta, u64, u64)> = None;
    for item in parsed.items {
        let mut name = item.name;
        let patched = matches!(item.kind, ItemKind::Uninstaller { patch } if patch != 0);
        if patched && stub.is_empty() {
            name.push_str(".nsis");
        }
        let mut m = Member::new(
            name,
            EntryKind::File,
            Meta {
                at: 0,
                block: 0,
                head: None,
                empty: item.kind == ItemKind::Empty,
            },
        );
        m.mtime = item.mtime;
        if let Some(attrib) = item.attrib {
            m.mode = Some(if attrib & 1 != 0 { 0o444 } else { 0o644 });
        }
        if item.kind == ItemKind::Empty {
            members.push(m);
            continue;
        }
        if let Some((pos, kind, meta, size, packed)) = &prev
            && *pos == item.pos
            && *kind == item.kind
        {
            m.meta = meta.clone();
            m.size = *size;
            m.packed = *packed;
            members.push(m);
            continue;
        }
        let patch = match item.kind {
            ItemKind::Uninstaller { patch } if patch != 0 => Some(patch),
            _ => None,
        };
        if let Some(s) = &mut solid {
            s.skip_to(u64::from(item.pos))?;
            let mut len = s.u32()?;
            if let Some(patch) = patch {
                if len != patch {
                    return Err(Error::corrupt(NAME, "uninstaller patch size mismatch"));
                }
                if len > PATCH_LIMIT {
                    return Err(Error::Unsupported("uninstaller patch too large".into()));
                }
                let data = s.bytes(len)?;
                if !stub.is_empty() {
                    m.meta.head = Some(patch_stub(&stub, &data)?.into());
                }
                len = s.u32()?;
            }
            m.meta.at = s.cur - 4;
            m.meta.block = len;
            m.size = u64::from(len);
        } else {
            let mut at = nsis.items_base + u64::from(item.pos);
            let mut raw = le32(&read_at(&src, at, 4, NAME)?, 0);
            if let Some(patch) = patch {
                if patch > PATCH_LIMIT {
                    return Err(Error::Unsupported("uninstaller patch too large".into()));
                }
                let data = read_exact_vec(
                    &mut nsis.block(&src, at, raw)?,
                    patch,
                    "uninstaller patch is truncated",
                )?;
                if !stub.is_empty() {
                    m.meta.head = Some(patch_stub(&stub, &data)?.into());
                }
                at += 4 + u64::from(raw & !COMPRESSED);
                raw = le32(&read_at(&src, at, 4, NAME)?, 0);
            }
            m.meta.at = at;
            m.meta.block = raw;
            m.packed = u64::from(raw & !COMPRESSED);
            m.size = if raw & COMPRESSED == 0 {
                u64::from(raw)
            } else {
                // NSIS sizes are 32-bit: refuse to decode a bomb past that.
                let limit = u64::from(u32::MAX) + 1;
                let n = io::copy(&mut nsis.block(&src, at, raw)?.take(limit), &mut io::sink())?;
                if n == limit {
                    return Err(Error::corrupt(NAME, "member larger than 4 GiB"));
                }
                n
            };
        }
        m.size += m.meta.head.as_ref().map_or(0, |h| h.len() as u64);
        prev = Some((item.pos, item.kind, m.meta.clone(), m.size, m.packed));
        members.push(m);
    }
    Ok(MemberIndex::new(nsis, members, src))
}

impl Nsis {
    /// A decoder over compressed bytes, for this installer's method.
    fn decoder(&self, mut input: impl Read + Send + 'static) -> Result<Box<dyn Read + Send>> {
        Ok(match self.method {
            Method::Copy => {
                return Err(Error::Unsupported(
                    "compressed block in an uncompressed NSIS installer".into(),
                ));
            }
            Method::Deflate if self.nsis_deflate => Box::new(inflate::NsisInflate::new(input)),
            Method::Deflate => Box::new(InflateReader::new(input, None)),
            Method::Bzip2 => Box::new(baler_format_legacy::bzip2::HeaderlessBzip2::new(
                input,
                baler_format_legacy::bzip2::Dialect::Nsis,
            )),
            Method::Lzma => {
                let mut filter = false;
                if self.filter_flag {
                    let mut f = [0u8];
                    input
                        .read_exact(&mut f)
                        .map_err(|e| truncated(e, "truncated LZMA stream"))?;
                    if f[0] > 1 {
                        return Err(Error::Unsupported("NSIS filter".into()));
                    }
                    filter = f[0] == 1;
                }
                let mut props = [0u8; 5];
                input
                    .read_exact(&mut props)
                    .map_err(|e| truncated(e, "truncated LZMA stream"))?;
                let r = lzma_rust2::LzmaReader::new_with_props(
                    input,
                    u64::MAX,
                    props[0],
                    le32(&props, 1),
                    None,
                )
                .map_err(|e| Error::corrupt(NAME, e))?;
                if filter {
                    Box::new(CodecReader::new(
                        compcol::bcj::X86Decoder::new(compcol::bcj::Config::default()),
                        r,
                        NAME,
                    ))
                } else {
                    Box::new(r)
                }
            }
        })
    }

    /// The contents of a non-solid block at `at` whose length prefix is `raw`.
    fn block(&self, src: &BlobReader, at: u64, raw: u32) -> Result<Box<dyn Read + Send>> {
        let data = section(src, at + 4, u64::from(raw & !COMPRESSED))?;
        if raw & COMPRESSED == 0 {
            Ok(Box::new(data))
        } else {
            self.decoder(data)
        }
    }

    fn read_header(&self, src: &BlobReader, raw: u32) -> Result<Vec<u8>> {
        let len = self.header_len;
        let what = "header is truncated";
        if self.method == Method::Copy {
            return read_exact_vec(
                &mut section(src, self.data_start + 4, u64::from(len))?,
                len,
                what,
            );
        }
        if self.solid {
            let mut r = self.decoder(section(src, self.data_start, self.data_len)?)?;
            let mut b = [0u8; 4];
            r.read_exact(&mut b).map_err(|e| truncated(e, what))?;
            if u32::from_le_bytes(b) != len {
                return Err(Error::corrupt(NAME, "header size mismatch"));
            }
            return read_exact_vec(&mut r, len, what);
        }
        read_exact_vec(&mut self.block(src, self.data_start, raw)?, len, what)
    }

    /// The solid stream, positioned after the header.
    fn solid_stream(&self, src: &BlobReader) -> Result<Solid> {
        let mut r = self.decoder(section(src, self.data_start, self.data_len)?)?;
        let skip = 4 + u64::from(self.header_len);
        if io::copy(&mut (&mut r).take(skip), &mut io::sink())? != skip {
            return Err(Error::corrupt(NAME, "header is truncated"));
        }
        Ok(Solid { r, cur: 0 })
    }

    /// Moves `s` to a solid member's block and checks its length prefix.
    fn enter_block(s: &mut Solid, member: &Member<Meta>) -> Result<u64> {
        s.skip_to(member.meta.at)?;
        let len = s.u32()?;
        if len != member.meta.block {
            return Err(Error::corrupt(NAME, "data block size mismatch"));
        }
        Ok(u64::from(len))
    }

    fn method_name(&self) -> String {
        let base = match self.method {
            Method::Copy => "Copy",
            Method::Deflate => "Deflate",
            Method::Bzip2 => "BZip2",
            Method::Lzma if self.filtered => "BCJ LZMA",
            Method::Lzma => "LZMA",
        };
        if self.solid {
            format!("{base} solid")
        } else {
            base.to_owned()
        }
    }

    /// The installer's flavour, as 7-Zip names it (`NSIS-3 Unicode`).
    #[must_use]
    pub fn version(&self) -> &'static str {
        match (self.nsis_type, self.unicode) {
            (NsisType::Nsis2, _) => "NSIS-2",
            (NsisType::Nsis3, false) => "NSIS-3",
            (NsisType::Nsis3, true) => "NSIS-3 Unicode",
            (NsisType::Park1 | NsisType::Park2 | NsisType::Park3, false) => "NSIS-Park",
            (NsisType::Park1 | NsisType::Park2 | NsisType::Park3, true) => "NSIS-Park Unicode",
        }
    }
}

impl Container for Nsis {
    type Meta = Meta;

    fn method(&self, member: &Member<Meta>) -> Option<Cow<'static, str>> {
        if member.meta.empty {
            return None;
        }
        if !self.solid && member.meta.block & COMPRESSED == 0 {
            return Some("Copy".into());
        }
        Some(self.method_name().into())
    }

    fn open<'a>(
        &'a self,
        src: &BlobReader,
        member: &'a Member<Meta>,
    ) -> Result<Box<dyn Read + Send + 'a>> {
        if member.meta.empty {
            return Ok(Box::new(io::empty()));
        }
        if self.solid {
            let mut s = self.solid_stream(src)?;
            let len = Self::enter_block(&mut s, member)?;
            let head = member.meta.head.clone().unwrap_or_else(|| Arc::from([]));
            return Ok(Box::new(Checked::new(
                io::Cursor::new(head).chain(s.r.take(len)),
                member.size,
                Sum::None,
                NAME,
            )));
        }
        let head = member.meta.head.clone().unwrap_or_else(|| Arc::from([]));
        Ok(Box::new(Checked::new(
            io::Cursor::new(head).chain(self.block(src, member.meta.at, member.meta.block)?),
            member.size,
            Sum::None,
            NAME,
        )))
    }

    #[allow(clippy::single_range_in_vec_init)] // one solid run
    fn runs(&self, members: &[Member<Meta>]) -> Option<Vec<Range<usize>>> {
        (self.solid && !members.is_empty()).then(|| vec![0..members.len()])
    }

    fn visit_run(
        &self,
        src: &BlobReader,
        members: &[Member<Meta>],
        run: Range<usize>,
        visitor: &mut IndexVisitor<'_>,
    ) -> Result<()> {
        if !self.solid {
            for i in run {
                match baler_format_legacy::index::visit_one(self, src, &members[i], &mut |e, r| {
                    visitor(i, e, r)
                }) {
                    Err(e) if e.is_unsafe_name() && members[i].entry().is_err() => {}
                    other => other?,
                }
            }
            return Ok(());
        }
        let mut s: Option<Solid> = None;
        for i in run {
            let m = &members[i];
            let entry = match m.entry() {
                Ok(entry) => entry,
                // Unsafe names are skipped; readers find them through `entry`.
                Err(e) if e.is_unsafe_name() => continue,
                Err(e) => return Err(e),
            };
            if m.meta.empty {
                visitor(i, entry, &mut io::empty())?;
                continue;
            }
            if s.is_none() {
                s = Some(self.solid_stream(src)?);
            }
            let stream = s.as_mut().expect("just set");
            if m.meta.at < stream.cur {
                // A block shared with an earlier member: decode it again on its own.
                let mut r = self.open(src, m)?;
                visitor(i, entry, &mut r)?;
                continue;
            }
            let len = Self::enter_block(stream, m)?;
            let mut data = (&mut stream.r).take(len);
            let head = m.meta.head.clone().unwrap_or_else(|| Arc::from([]));
            visitor(
                i,
                entry,
                &mut Checked::new(
                    io::Cursor::new(head).chain(&mut data),
                    m.size,
                    Sum::None,
                    NAME,
                ),
            )?;
            let left = data.limit();
            if io::copy(&mut data, &mut io::sink())? != left {
                return Err(Error::corrupt(NAME, "data stream is truncated"));
            }
            stream.cur += len;
        }
        Ok(())
    }
}
