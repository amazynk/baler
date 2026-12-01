//! Microsoft Compiled HTML Help (`.chm`): the pages, images and index files inside, listed
//! and extracted the way 7-Zip does (the `::DataSpace` storage that holds the compressed
//! section is not shown).
//!
//! A CHM is an ITSF container: a header, a directory of PMGL listing blocks (names with
//! their section, offset and length, as variable-length integers) and the content. Section
//! 0 is stored as is; section 1 is one LZX stream (the `MSCompressed` data space), cut into
//! 32 KiB frames with the decoder's tables reset at the intervals its reset table records.
//! Members of section 1 decode together in offset order; one read on its own decodes the
//! stream from the start up to it. CHM stores no checksums, so only sizes are checked.
//!
//! The layout checks and the LZX reset handling follow binid's `formats/ebook/chm.rs`
//! (same author, MIT OR Apache-2.0); LZX is compcol's decoder in its CHM profile.

use std::{
    borrow::Cow,
    io::{self, Read},
    ops::Range,
};

use baler_core::{EntryKind, Error, Result, io::BlobReader};
use baler_format_legacy::{
    Checked, Container, IndexVisitor, Member, MemberIndex, Sum,
    index::{blob_len, read_at, section},
};
use compcol::Decoder as _;

const NAME: &str = "chm";
const ITSF: &[u8; 4] = b"ITSF";
const ITSP: &[u8; 4] = b"ITSP";
const ITSP_LEN: u64 = 0x54;
const PMGL_HEADER: usize = 0x14;
const MAX_BLOCKS: u32 = 1 << 16;
const MAX_BLOCK_LEN: u32 = 1 << 20;
const MAX_ENTRIES: usize = 1_000_000;
const MAX_RESETS: u64 = 1 << 22;
/// LZX frames, the unit of CHM's reset table.
const FRAME: u64 = 0x8000;

const CONTROL_DATA: &str = "::dataspace/storage/mscompressed/controldata";
const CONTENT: &str = "::dataspace/storage/mscompressed/content";
const RESET_TABLE: &str = "::dataspace/storage/mscompressed/transform/\
    {7fc28940-9d31-11d0-9b27-00a0c91e9c7c}/instancedata/resettable";

fn bad(what: impl std::fmt::Display) -> Error {
    Error::corrupt(NAME, what)
}

fn le32(b: &[u8], at: usize) -> u32 {
    b.get(at..at + 4)
        .map_or(0, |s| u32::from_le_bytes([s[0], s[1], s[2], s[3]]))
}

fn le64(b: &[u8], at: usize) -> u64 {
    b.get(at..at + 8)
        .map_or(0, |s| u64::from_le_bytes(s.try_into().expect("8 bytes")))
}

/// Whether `head` starts a CHM.
#[must_use]
pub fn probe(head: &[u8]) -> bool {
    head.len() >= 12 && head.starts_with(ITSF) && matches!(le32(head, 4), 2 | 3)
}

/// Where a member is.
#[derive(Debug, Clone, Copy)]
pub struct Meta {
    section: u32,
    /// Into the section.
    start: u64,
}

/// The compressed section's stream and its reset points.
#[derive(Debug)]
struct Lzx {
    window_bits: u8,
    /// Where the compressed bytes are in the file, and how many.
    at: u64,
    packed: u64,
    size: u64,
    /// The compressed offset of every frame, from the reset table.
    resets: Vec<u64>,
    /// Frames between resets.
    every: u64,
}

#[derive(Debug)]
pub struct Chm {
    /// Where section 0 starts in the file.
    content: u64,
    lzx: Option<Lzx>,
}

/// One directory entry as stored.
struct Raw {
    name: String,
    section: u32,
    offset: u64,
    length: u64,
}

/// Opens a CHM.
#[allow(clippy::too_many_lines)] // the header, directory and member checks in order
pub fn open(src: BlobReader) -> Result<MemberIndex<Chm>> {
    let file_len = blob_len(&src)?;
    let h = read_at(&src, 0, 0x60.min(file_len as usize), NAME)?;
    if !probe(&h) {
        return Err(bad("no ITSF header"));
    }
    let version = le32(&h, 4);
    let header_len = u64::from(le32(&h, 8));
    if header_len < if version == 3 { 0x60 } else { 0x58 } || header_len > file_len {
        return Err(bad("bad header length"));
    }
    let dir_at = le64(&h, 0x48);
    let dir_len = le64(&h, 0x50);
    let dir_end = dir_at
        .checked_add(dir_len)
        .filter(|&e| e <= file_len && dir_at >= header_len && dir_len >= ITSP_LEN)
        .ok_or_else(|| bad("the directory is outside the file"))?;
    let content = if version == 3 {
        le64(&h, 0x58)
    } else {
        dir_end
    };
    if content < dir_end || content > file_len {
        return Err(bad("the content is outside the file"));
    }

    let p = read_at(&src, dir_at, ITSP_LEN as usize, NAME)?;
    if !p.starts_with(ITSP) || le32(&p, 4) != 1 {
        return Err(bad("no ITSP directory header"));
    }
    let itsp_len = u64::from(le32(&p, 8));
    let block_len = le32(&p, 0x10);
    let blocks = le32(&p, 0x2c);
    if itsp_len < ITSP_LEN || itsp_len > dir_len {
        return Err(bad("bad directory header length"));
    }
    if !block_len.is_power_of_two() || block_len > MAX_BLOCK_LEN || blocks > MAX_BLOCKS {
        return Err(bad("bad directory geometry"));
    }
    if u64::from(blocks) * u64::from(block_len) > dir_len - itsp_len {
        return Err(bad("directory blocks run past the directory"));
    }
    let mut raw = Vec::new();
    for b in 0..blocks {
        let at = dir_at + itsp_len + u64::from(b) * u64::from(block_len);
        let block = read_at(&src, at, block_len as usize, NAME)?;
        if block.starts_with(b"PMGL") {
            pmgl(&block, &mut raw)?;
        } else if !block.starts_with(b"PMGI") {
            return Err(bad("a directory block is neither a listing nor an index"));
        }
    }

    let find = |want: &str| {
        raw.iter()
            .find(|e| e.section == 0 && e.name.eq_ignore_ascii_case(want))
    };
    let lzx = if raw.iter().any(|e| e.section == 1) {
        let (Some(control), Some(data), Some(table)) =
            (find(CONTROL_DATA), find(CONTENT), find(RESET_TABLE))
        else {
            return Err(bad("the compressed section's control data is missing"));
        };
        let stored = |e: &Raw| -> Result<Vec<u8>> {
            if e.length > 64 << 20 || end(content, e).is_none_or(|end| end > file_len) {
                return Err(bad("control data outside the file"));
            }
            read_at(&src, content + e.offset, e.length as usize, NAME)
        };
        Some(lzx(
            &stored(control)?,
            &stored(table)?,
            content + data.offset,
            data.length,
        )?)
    } else {
        None
    };

    let mut members = Vec::with_capacity(raw.len());
    for e in raw {
        // The data-space storage, the root and the empty names are not content.
        let name = e.name.trim_start_matches('/');
        if e.name.starts_with("::") || name.is_empty() {
            continue;
        }
        let dir = name.ends_with('/');
        let mut m = Member::new(
            name.trim_end_matches('/').to_owned(),
            if dir { EntryKind::Dir } else { EntryKind::File },
            Meta {
                section: e.section,
                start: e.offset,
            },
        );
        if !dir {
            match (e.section, &lzx) {
                (0, _) => {
                    if end(content, &e).is_none_or(|end| end > file_len) {
                        return Err(bad(format!("`{name}` runs past the end of the file")));
                    }
                    m.offset = content + e.offset;
                    m.packed = e.length;
                }
                (1, Some(l)) if e.offset + e.length <= l.size => {}
                (1, _) => return Err(bad(format!("`{name}` runs past the compressed section"))),
                (s, _) => return Err(bad(format!("`{name}` is in unknown section {s}"))),
            }
            m.size = e.length;
        }
        members.push(m);
    }
    // Section 1 in stream order, so it decodes in one pass.
    members.sort_by_key(|m| (m.kind != EntryKind::Dir, m.meta.section, m.meta.start));
    Ok(MemberIndex::new(Chm { content, lzx }, members, src))
}

/// Where a section-0 entry ends in the file.
fn end(content: u64, e: &Raw) -> Option<u64> {
    content.checked_add(e.offset)?.checked_add(e.length)
}

/// The entries of one listing block.
fn pmgl(block: &[u8], out: &mut Vec<Raw>) -> Result<()> {
    let free = le32(block, 4) as usize;
    let end = block
        .len()
        .checked_sub(free)
        .filter(|&e| e >= PMGL_HEADER)
        .ok_or_else(|| bad("bad listing block"))?;
    let mut at = PMGL_HEADER;
    while at < end {
        if out.len() >= MAX_ENTRIES {
            return Err(bad("too many entries"));
        }
        let len = encint(block, &mut at, end)? as usize;
        let name = block
            .get(at..at + len)
            .filter(|_| at + len <= end && len > 0)
            .ok_or_else(|| bad("a name runs past its block"))?;
        at += len;
        let name = String::from_utf8_lossy(name).into_owned();
        let section =
            u32::try_from(encint(block, &mut at, end)?).map_err(|_| bad("bad section"))?;
        let offset = encint(block, &mut at, end)?;
        let length = encint(block, &mut at, end)?;
        offset
            .checked_add(length)
            .ok_or_else(|| bad("an entry's extent overflows"))?;
        out.push(Raw {
            name,
            section,
            offset,
            length,
        });
    }
    Ok(())
}

/// A variable-length integer: 7 bits per byte, most significant first.
fn encint(b: &[u8], at: &mut usize, end: usize) -> Result<u64> {
    let mut v = 0u64;
    for _ in 0..9 {
        let byte = *b
            .get(*at)
            .filter(|_| *at < end)
            .ok_or_else(|| bad("truncated directory entry"))?;
        *at += 1;
        v = v << 7 | u64::from(byte & 0x7f);
        if byte & 0x80 == 0 {
            return Ok(v);
        }
    }
    Err(bad("directory number too long"))
}

/// Reads the LZXC control data and reset table.
fn lzx(control: &[u8], table: &[u8], at: u64, stored: u64) -> Result<Lzx> {
    if control.len() < 0x18 || &control[4..8] != b"LZXC" {
        return Err(bad("bad LZX control data"));
    }
    let unit = match le32(control, 8) {
        1 => 1,
        2 => FRAME,
        v => {
            return Err(Error::Unsupported(format!(
                "CHM LZX control data version {v}"
            )));
        }
    };
    let reset = u64::from(le32(control, 12)) * unit;
    let window = u64::from(le32(control, 16)) * unit;
    if le32(control, 20) != 1 || reset == 0 || reset % FRAME != 0 {
        return Err(Error::Unsupported("this CHM's LZX reset layout".into()));
    }
    if !window.is_power_of_two() || !(1 << 15..=1 << 21).contains(&window) {
        return Err(bad(format!("LZX window of {window} bytes")));
    }
    if table.len() < 0x28 || le32(table, 0) != 2 {
        return Err(bad("bad LZX reset table"));
    }
    let count = u64::from(le32(table, 4));
    let entries_at = u64::from(le32(table, 12));
    let size = le64(table, 16);
    let packed = le64(table, 24);
    if le64(table, 32) != FRAME {
        return Err(Error::Unsupported(
            "CHM LZX frames other than 32 KiB".into(),
        ));
    }
    if count == 0
        || count > MAX_RESETS
        || count != size.div_ceil(FRAME)
        || packed == 0
        || packed > stored
        || entries_at < 0x28
        || entries_at + count * 8 > table.len() as u64
    {
        return Err(bad("bad LZX reset table"));
    }
    let resets: Vec<u64> = (0..count)
        .map(|i| le64(table, (entries_at + i * 8) as usize))
        .collect();
    if resets[0] != 0
        || resets.windows(2).any(|w| w[1] <= w[0])
        || resets[resets.len() - 1] >= packed
    {
        return Err(bad("LZX reset points out of order"));
    }
    Ok(Lzx {
        window_bits: window.trailing_zeros() as u8,
        at,
        packed,
        size,
        resets,
        every: reset / FRAME,
    })
}

/// The compressed section's bytes, decoded from the start.
struct Stream {
    decoder: compcol::lzx::Decoder,
    input: Vec<u8>,
    /// Read position in `input`.
    used: usize,
    resets: Vec<u64>,
    every: u64,
    size: u64,
    /// Frames decoded, and bytes.
    frame: u64,
    produced: u64,
    buf: Vec<u8>,
    pos: usize,
}

impl Stream {
    fn new(src: &BlobReader, l: &Lzx) -> Result<Self> {
        Ok(Self {
            decoder: compcol::lzx::Decoder::new_chm(l.window_bits, l.size)
                .map_err(|e| bad(format!("LZX: {e}")))?,
            input: read_at(
                src,
                l.at,
                usize::try_from(l.packed).map_err(|_| bad("too large"))?,
                NAME,
            )?,
            used: 0,
            resets: l.resets.clone(),
            every: l.every,
            size: l.size,
            frame: 0,
            produced: 0,
            buf: Vec::with_capacity(FRAME as usize),
            pos: 0,
        })
    }

    /// Decodes the next frame into `buf`.
    fn frame(&mut self) -> Result<()> {
        let index = self.frame;
        let fail = |what: &str| bad(format!("LZX frame {index}: {what}"));
        if self.frame > 0 && self.frame.is_multiple_of(self.every) {
            // A reset point: the bit stream restarts where the table says.
            let at = usize::try_from(self.resets[self.frame as usize]).unwrap_or(usize::MAX);
            if at < self.used {
                return Err(fail("overlaps the previous one"));
            }
            self.used = at;
            self.decoder
                .reset_chm_checkpoint()
                .map_err(|e| fail(&e.to_string()))?;
        }
        let next_reset = (self.frame / self.every + 1) * self.every;
        let limit = self
            .resets
            .get(next_reset as usize)
            .map_or(self.input.len(), |&r| r as usize)
            .min(self.input.len());
        let want = (self.size - self.produced).min(FRAME) as usize;
        self.buf.resize(want, 0);
        let mut got = 0;
        while got < want {
            let (p, status) = self
                .decoder
                .decode(
                    &self.input[self.used.min(limit)..limit],
                    &mut self.buf[got..],
                )
                .map_err(|e| fail(&e.to_string()))?;
            self.used += p.consumed;
            got += p.written;
            if p.consumed == 0 && p.written == 0 {
                return Err(fail("truncated"));
            }
            if status == compcol::Status::StreamEnd && got < want {
                return Err(fail("the stream ends early"));
            }
        }
        self.produced += want as u64;
        self.frame += 1;
        self.pos = 0;
        if self.produced < self.size {
            let n = self
                .decoder
                .align_cab_frame(&self.input[self.used.min(limit)..limit])
                .map_err(|e| fail(&e.to_string()))?;
            self.used += n;
        }
        Ok(())
    }
}

impl Read for Stream {
    fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
        if self.pos == self.buf.len() {
            if self.produced >= self.size {
                return Ok(0);
            }
            self.frame().map_err(io::Error::other)?;
        }
        let n = out.len().min(self.buf.len() - self.pos);
        out[..n].copy_from_slice(&self.buf[self.pos..self.pos + n]);
        self.pos += n;
        Ok(n)
    }
}

impl Chm {
    fn stream(&self, src: &BlobReader) -> Result<Stream> {
        let l = self
            .lzx
            .as_ref()
            .ok_or_else(|| bad("no compressed section"))?;
        Stream::new(src, l)
    }
}

impl Container for Chm {
    type Meta = Meta;

    fn method(&self, member: &Member<Meta>) -> Option<Cow<'static, str>> {
        match (member.meta.section, &self.lzx) {
            (1, Some(l)) => Some(format!("LZX:{}", l.window_bits).into()),
            _ => Some("Stored".into()),
        }
    }

    fn open<'a>(
        &'a self,
        src: &BlobReader,
        member: &'a Member<Meta>,
    ) -> Result<Box<dyn Read + Send + 'a>> {
        if member.meta.section == 0 {
            let data = section(src, self.content + member.meta.start, member.size)?;
            return Ok(Box::new(Checked::new(data, member.size, Sum::None, NAME)));
        }
        let mut stream = self.stream(src)?;
        io::copy(&mut (&mut stream).take(member.meta.start), &mut io::sink())?;
        Ok(Box::new(Checked::new(
            stream.take(member.size),
            member.size,
            Sum::None,
            NAME,
        )))
    }

    fn runs(&self, members: &[Member<Meta>]) -> Option<Vec<Range<usize>>> {
        let first = members
            .iter()
            .position(|m| m.meta.section == 1 && m.kind == EntryKind::File);
        let mut runs: Vec<Range<usize>> = (0..first.unwrap_or(members.len()))
            .map(|i| i..i + 1)
            .collect();
        if let Some(f) = first {
            runs.push(f..members.len());
        }
        Some(runs)
    }

    fn visit_run(
        &self,
        src: &BlobReader,
        members: &[Member<Meta>],
        run: Range<usize>,
        visitor: &mut IndexVisitor<'_>,
    ) -> Result<()> {
        let first = &members[run.start];
        if run.len() == 1 || first.meta.section != 1 {
            for i in run {
                match baler_format_legacy::index::visit_one(self, src, &members[i], &mut |e, r| {
                    visitor(i, e, r)
                }) {
                    // Unsafe names are skipped; readers find them through `entry`.
                    Err(e) if e.is_unsafe_name() && members[i].entry().is_err() => {}
                    other => other?,
                }
            }
            return Ok(());
        }
        let mut stream = self.stream(src)?;
        let mut pos = 0u64;
        for i in run {
            let m = &members[i];
            let entry = match m.entry() {
                Ok(entry) => entry,
                Err(e) if e.is_unsafe_name() => continue,
                Err(e) => return Err(e),
            };
            if m.meta.start < pos {
                // Overlapping members: decode this one on its own.
                let mut r = self.open(src, m)?;
                visitor(i, entry, &mut r)?;
                continue;
            }
            io::copy(&mut (&mut stream).take(m.meta.start - pos), &mut io::sink())?;
            let mut data = Checked::new((&mut stream).take(m.size), m.size, Sum::None, NAME);
            visitor(i, entry, &mut data)?;
            io::copy(&mut data, &mut io::sink())?;
            pos = m.meta.start + m.size;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::encint;

    #[test]
    fn variable_length_integers() {
        let b = [0x05, 0x81, 0x00, 0xff, 0x7f, 0x80];
        let mut at = 0;
        assert_eq!(encint(&b, &mut at, b.len()).unwrap(), 5);
        assert_eq!(encint(&b, &mut at, b.len()).unwrap(), 128);
        assert_eq!(encint(&b, &mut at, b.len()).unwrap(), 0x3fff);
        assert!(encint(&b, &mut at, b.len()).is_err());
    }
}
