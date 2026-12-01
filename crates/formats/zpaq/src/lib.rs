//! ZPAQ archives (levels 1 and 2): the journaling format of zpaq 6.x/7.x, with its
//! versions, deduplicated fragments and SHA-1 fragment checks, and the older streaming
//! format, whose segments are listed as files.
//!
//! Blocks are decoded by a port of libzpaq 7.15 (Matt Mahoney, public domain): the ZPAQL
//! machine (interpreted, without the JIT), the predictor with all nine component types,
//! the arithmetic decoder and the postprocessor. The journaling layout follows zpaq.cpp's
//! `read_archive` and `extract`. Encrypted archives are not supported.

// Portable SIMD for the mixers' 16-bit dot products and weight updates.
#![feature(portable_simd)]

mod block;
mod crypt;
#[cfg(test)]
mod encode;
mod model;
mod tables;
#[cfg(test)]
mod tests;
mod vm;

use std::{
    borrow::{BorrowMut, Cow},
    collections::{BTreeMap, HashMap},
    io::{self, Read},
    ops::Range,
    sync::{Arc, Mutex},
    time::SystemTime,
};

use baler_core::{
    EntryKind, Error, Result,
    io::BlobReader,
    time::{Civil, to_system_time},
};
use baler_format_legacy::{
    Checked, Container, IndexVisitor, Member, MemberIndex, Sum, digest::Sha1, index::visit_one,
};

use crate::block::{BlockDecoder, Input, TAG, bad};

const NAME: &str = "zpaq";
/// Largest decoded c/h/i block accepted.
const MAX_INDEX_BLOCK: usize = 1 << 28;
/// Decoded data blocks kept for members that share them.
const CACHE_BYTES: usize = 256 << 20;

/// Whether `head` starts like an unencrypted ZPAQ archive: a journaling archive's locator
/// tag (`7kSt` ...) and `zPQ`, or a bare `zPQ` block header (level 1 or 2).
#[must_use]
pub fn sniff(head: &[u8]) -> bool {
    (head.len() >= 16 && head[..13] == TAG && &head[13..16] == b"zPQ")
        || (head.len() >= 5
            && head.starts_with(b"zPQ")
            && (head[3] == 1 || head[3] == 2)
            && head[4] == 1)
}

pub use crypt::{SALT_LEN, plausible as plausible_encrypted};

/// Opens the latest version.
pub fn open(src: BlobReader) -> Result<MemberIndex<Zpaq>> {
    open_version(src, None)
}

/// Decoded encrypted archives are kept in memory up to this size, beyond it in a temporary
/// file.
const DECRYPTED_IN_MEMORY: usize = 64 << 20;

/// Opens a plain archive, or an encrypted one (`zpaq -key`) with `password`: without one
/// it is [`Error::PasswordRequired`], with a wrong one [`Error::WrongPassword`].
pub fn open_with_password(src: BlobReader, password: Option<&[u8]>) -> Result<MemberIndex<Zpaq>> {
    let head = baler_format_legacy::index::read_upto(&src, 0, 16)?;
    if sniff(&head) {
        return open(src);
    }
    let salt: [u8; SALT_LEN] = baler_format_legacy::index::read_at(&src, 0, SALT_LEN, NAME)?
        .try_into()
        .expect("SALT_LEN bytes");
    if salt[0] == b'z' || salt[0] == b'7' {
        return Err(bad("not a ZPAQ archive"));
    }
    let Some(password) = password else {
        return Err(Error::password_required("this ZPAQ archive"));
    };
    let ctr = crypt::Ctr::new(&crypt::key(password, &salt), &salt);
    let len = baler_format_legacy::index::blob_len(&src)?;
    let mut plain = crypt::Decrypting {
        src: baler_format_legacy::index::section(&src, SALT_LEN as u64, len)?,
        ctr,
        pos: SALT_LEN as u64,
    };
    // zpaq's own check: the data must decrypt to a locator tag or a block header.
    let mut first = Vec::with_capacity(4);
    (&mut plain).take(4).read_to_end(&mut first)?;
    if !crypt::starts_right(&first) {
        return Err(crypt::wrong());
    }
    let blob = baler_core::io::Blob::spill(first.chain(plain), DECRYPTED_IN_MEMORY)?;
    open(blob.reader())
}

/// Opens the archive as it was after transaction `version` (1-based; `None` for the
/// latest). Each file is listed in its latest state up to that version.
pub fn open_version(src: BlobReader, version: Option<u32>) -> Result<MemberIndex<Zpaq>> {
    let (zpaq, members) = scan(&src, version)?;
    Ok(MemberIndex::new(zpaq, members, src))
}

/// One transaction of a journaling archive.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Version {
    /// 1-based.
    pub number: u32,
    /// As stored: decimal `YYYYMMDDHHMMSS`, UTC.
    pub date: u64,
}

impl Version {
    #[must_use]
    pub fn time(&self) -> Option<SystemTime> {
        decimal_time(self.date)
    }
}

/// Converts zpaq's decimal `YYYYMMDDHHMMSS` (UTC) date.
fn decimal_time(date: u64) -> Option<SystemTime> {
    let part = |div: u64, m: u64| (date / div % m) as u8;
    let c = Civil {
        year: i64::try_from(date / 10_000_000_000).ok()?,
        month: part(100_000_000, 100),
        day: part(1_000_000, 100),
        hour: part(10_000, 100),
        minute: part(100, 100),
        second: part(1, 100),
    };
    if !(1..=12).contains(&c.month)
        || !(1..=31).contains(&c.day)
        || c.hour > 23
        || c.minute > 59
        || c.second > 60
        || c.year < 1900
    {
        return None;
    }
    to_system_time(c)
}

#[derive(Debug, Clone)]
struct Frag {
    block: usize,
    /// Offset in the block's decoded data.
    start: usize,
    size: usize,
    sha1: [u8; 20],
}

#[derive(Debug)]
struct DataBlock {
    offset: u64,
    /// Fragment IDs in the block, in order.
    frags: Range<u32>,
    /// Bytes of fragment data at the block's start.
    len: usize,
    cell: Mutex<Option<Arc<Vec<u8>>>>,
}

/// One segment of a streaming archive.
#[derive(Debug, Clone)]
pub struct Part {
    block: u64,
    /// Index of the segment in its block.
    seg: usize,
    size: u64,
    sha1: Option<[u8; 20]>,
}

#[derive(Debug, Clone)]
pub enum Meta {
    Journal { frags: Vec<u32> },
    Stream { parts: Vec<Part> },
}

#[derive(Debug)]
pub struct Zpaq {
    versions: Vec<Version>,
    frags: HashMap<u32, Frag>,
    blocks: Vec<DataBlock>,
    /// Methods of blocks, by offset.
    methods: HashMap<u64, String>,
    /// Most recently used data blocks, newest last.
    lru: Mutex<Vec<usize>>,
}

impl Zpaq {
    /// All transactions in the archive (whatever version was opened).
    #[must_use]
    pub fn versions(&self) -> &[Version] {
        &self.versions
    }

    /// The decoded, verified fragment data of a data block.
    fn block_data(&self, src: &BlobReader, index: usize) -> Result<Arc<Vec<u8>>> {
        let block = &self.blocks[index];
        let data = {
            let mut cell = block
                .cell
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if let Some(data) = cell.as_ref() {
                data.clone()
            } else {
                let data = Arc::new(self.decode_block(src, block)?);
                *cell = Some(data.clone());
                data
            }
        };
        // Evict the least recently used blocks beyond the cache budget.
        let mut lru = self
            .lru
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        lru.retain(|&i| i != index);
        lru.push(index);
        let mut total = 0usize;
        for k in (0..lru.len()).rev() {
            total = total.saturating_add(self.blocks[lru[k]].len);
            if total > CACHE_BYTES && k + 1 < lru.len() {
                for &old in &lru[..=k] {
                    *self.blocks[old]
                        .cell
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner) = None;
                }
                lru.drain(..=k);
                break;
            }
        }
        Ok(data)
    }

    fn decode_block(&self, src: &BlobReader, block: &DataBlock) -> Result<Vec<u8>> {
        let mut dec = BlockDecoder::open(src, block.offset)?;
        let mut out = Vec::new();
        // Room for the fragment size list that follows the fragments.
        let limit = block
            .len
            .saturating_add(8 + 4 * (block.frags.end - block.frags.start) as usize);
        while out.len() < block.len {
            if dec.next_segment()?.is_none() {
                return Err(bad("data block is shorter than its fragments"));
            }
            let from = out.len();
            dec.read_all(&mut out, limit)?;
            if let Some(sum) = dec.end_segment()? {
                let mut sha = Sha1::default();
                sha.update(&out[from..]);
                if sha.finish() != sum {
                    return Err(bad("data block checksum mismatch"));
                }
            }
        }
        out.truncate(block.len);
        for id in block.frags.clone() {
            let frag = &self.frags[&id];
            let mut sha = Sha1::default();
            sha.update(&out[frag.start..frag.start + frag.size]);
            if sha.finish() != frag.sha1 {
                return Err(bad("fragment checksum mismatch"));
            }
        }
        Ok(out)
    }
}

/// Reads a journaling member's fragments.
struct FragReader<'a> {
    zpaq: &'a Zpaq,
    src: BlobReader,
    frags: std::slice::Iter<'a, u32>,
    data: Option<Arc<Vec<u8>>>,
    at: Range<usize>,
}

impl Read for FragReader<'_> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        while self.at.is_empty() {
            let Some(id) = self.frags.next() else {
                return Ok(0);
            };
            let frag = self
                .zpaq
                .frags
                .get(id)
                .ok_or_else(|| bad("file refers to a missing fragment"))?;
            self.data = Some(self.zpaq.block_data(&self.src, frag.block)?);
            self.at = frag.start..frag.start + frag.size;
        }
        let data = self.data.as_ref().map_or(&[][..], |d| &d[self.at.clone()]);
        let n = buf.len().min(data.len());
        buf[..n].copy_from_slice(&data[..n]);
        self.at.start += n;
        Ok(n)
    }
}

/// Reads streaming segments in archive order, keeping the current block's decoder.
struct SegmentWalker {
    src: BlobReader,
    dec: Option<(u64, usize, BlockDecoder)>,
}

impl SegmentWalker {
    /// Positions the decoder at the start of the data of segment `seg` of `block`.
    fn goto(&mut self, block: u64, seg: usize) -> Result<()> {
        if !matches!(&self.dec, Some((b, s, _)) if *b == block && *s <= seg) {
            self.dec = Some((block, 0, BlockDecoder::open(&self.src, block)?));
            if let Some((_, _, dec)) = self.dec.as_mut() {
                dec.next_segment()?
                    .ok_or_else(|| bad("streaming segment not found"))?;
            }
        }
        let Some((_, at, dec)) = self.dec.as_mut() else {
            return Err(bad("streaming segment not found"));
        };
        while *at < seg {
            // The model carries over between segments, so earlier ones are decoded.
            io::copy(&mut DataReader { dec, sha: None }, &mut io::sink())?;
            dec.end_segment()?;
            dec.next_segment()?
                .ok_or_else(|| bad("streaming segment not found"))?;
            *at += 1;
        }
        Ok(())
    }
}

struct DataReader<'d> {
    dec: &'d mut BlockDecoder,
    sha: Option<&'d mut Sha1>,
}

impl Read for DataReader<'_> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let n = self.dec.read_data(buf)?;
        if let Some(sha) = self.sha.as_mut() {
            sha.update(&buf[..n]);
        }
        Ok(n)
    }
}

/// A streaming member: its segments one after another, each checked against its SHA-1.
struct StreamReader<'p, W> {
    walker: W,
    parts: &'p [Part],
    /// The running checksum and length of the current part, once positioned on it.
    current: Option<(Sha1, u64)>,
}

impl<W: BorrowMut<SegmentWalker>> Read for StreamReader<'_, W> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        loop {
            let Some(part) = self.parts.first() else {
                return Ok(0);
            };
            let walker = self.walker.borrow_mut();
            let (sha, seen) = match &mut self.current {
                Some((sha, seen)) => (sha, seen),
                none => {
                    walker.goto(part.block, part.seg)?;
                    let (sha, seen) = none.insert((Sha1::default(), 0));
                    (sha, seen)
                }
            };
            let Some((_, _, dec)) = walker.dec.as_mut() else {
                return Err(bad("streaming segment not found").into());
            };
            let n = dec.read_data(buf)?;
            if n > 0 {
                sha.update(&buf[..n]);
                *seen += n as u64;
                return Ok(n);
            }
            let (sha, seen) = self.current.take().unwrap_or_default();
            if seen != part.size {
                return Err(bad("streaming segment size mismatch").into());
            }
            if part.sha1.is_some_and(|s| s != sha.finish()) {
                return Err(bad("streaming segment checksum mismatch").into());
            }
            self.parts = &self.parts[1..];
        }
    }
}

impl Container for Zpaq {
    type Meta = Meta;

    fn open<'a>(
        &'a self,
        src: &BlobReader,
        member: &'a Member<Meta>,
    ) -> Result<Box<dyn Read + Send + 'a>> {
        match &member.meta {
            Meta::Journal { frags } => Ok(Box::new(Checked::new(
                FragReader {
                    zpaq: self,
                    src: src.clone(),
                    frags: frags.iter(),
                    data: None,
                    at: 0..0,
                },
                member.size,
                Sum::None,
                NAME,
            ))),
            Meta::Stream { parts } => Ok(Box::new(Checked::new(
                StreamReader {
                    walker: SegmentWalker {
                        src: src.clone(),
                        dec: None,
                    },
                    parts,
                    current: None,
                },
                member.size,
                Sum::None,
                NAME,
            ))),
        }
    }

    fn method(&self, member: &Member<Meta>) -> Option<Cow<'static, str>> {
        let offset = match &member.meta {
            Meta::Journal { frags } => self.blocks[self.frags.get(frags.first()?)?.block].offset,
            Meta::Stream { parts } => parts.first()?.block,
        };
        Some(self.methods.get(&offset)?.clone().into())
    }

    fn runs(&self, members: &[Member<Meta>]) -> Option<Vec<Range<usize>>> {
        // Streaming members that share a block decode together.
        let mut runs: Vec<Range<usize>> = Vec::new();
        let mut last_block = None;
        for (i, m) in members.iter().enumerate() {
            match &m.meta {
                Meta::Stream { parts } if !parts.is_empty() => {
                    let first = parts[0].block;
                    match runs.last_mut() {
                        Some(r) if last_block == Some(first) && r.end == i => r.end = i + 1,
                        _ => runs.push(i..i + 1),
                    }
                    last_block = parts.last().map(|p| p.block);
                }
                _ => {
                    runs.push(i..i + 1);
                    last_block = None;
                }
            }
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
        let mut walker = SegmentWalker {
            src: src.clone(),
            dec: None,
        };
        for i in run {
            let m = &members[i];
            let Meta::Stream { parts } = &m.meta else {
                match visit_one(self, src, m, &mut |e, r| visitor(i, e, r)) {
                    Err(e) if e.is_unsafe_name() && m.entry().is_err() => {}
                    other => other?,
                }
                continue;
            };
            let entry = match m.entry() {
                Ok(entry) => entry,
                Err(e) if e.is_unsafe_name() => continue,
                Err(e) => return Err(e),
            };
            let mut reader = Checked::new(
                StreamReader {
                    walker: &mut walker,
                    parts,
                    current: None,
                },
                m.size,
                Sum::None,
                NAME,
            );
            visitor(i, entry, &mut reader)?;
            io::copy(&mut reader, &mut io::sink())?;
        }
        Ok(())
    }
}

fn le32(b: &[u8]) -> u32 {
    u32::from_le_bytes([b[0], b[1], b[2], b[3]])
}

fn le64(b: &[u8]) -> u64 {
    u64::from(le32(b)) | u64::from(le32(&b[4..])) << 32
}

/// A file's state in the index.
#[derive(Debug, Clone)]
struct DtEntry {
    date: u64,
    attr: u64,
    frags: Vec<u32>,
}

/// What a scan collects.
#[derive(Default)]
struct Scan {
    versions: Vec<Version>,
    frags: HashMap<u32, Frag>,
    blocks: Vec<DataBlock>,
    methods: HashMap<u64, String>,
    files: BTreeMap<String, DtEntry>,
    streams: BTreeMap<String, Vec<Part>>,
    /// Version limit: index blocks after it are ignored.
    until: Option<u32>,
}

impl Scan {
    fn active(&self) -> bool {
        self.until
            .is_none_or(|u| self.versions.len() as u64 <= u64::from(u))
    }

    fn h_block(&mut self, data: &[u8], num: u32, data_offset: &mut u64) -> Result<()> {
        if data.len() % 24 != 4 {
            return Err(bad("bad fragment table size"));
        }
        let n = u32::try_from((data.len() - 4) / 24).map_err(|_| bad("bad fragment table"))?;
        let end = num
            .checked_add(n)
            .filter(|_| num >= 1)
            .ok_or_else(|| bad("bad fragment number"))?;
        let bsize = u64::from(le32(data));
        let block = self.blocks.len();
        let mut start = 0usize;
        for (i, rec) in data[4..].as_chunks::<24>().0.iter().enumerate() {
            let size = le32(&rec[20..]) as usize;
            if size > 0x7fff_ffff {
                return Err(bad("fragment too big"));
            }
            let mut sha1 = [0u8; 20];
            sha1.copy_from_slice(&rec[..20]);
            self.frags.insert(
                num + i as u32,
                Frag {
                    block,
                    start,
                    size,
                    sha1,
                },
            );
            start = start
                .checked_add(size)
                .ok_or_else(|| bad("data block too big"))?;
        }
        self.blocks.push(DataBlock {
            offset: *data_offset,
            frags: num..end,
            len: start,
            cell: Mutex::new(None),
        });
        *data_offset = data_offset.saturating_add(bsize);
        Ok(())
    }

    fn i_block(&mut self, bytes: &[u8]) -> Result<()> {
        let mut s = bytes;
        while s.len() >= 9 {
            let date = le64(s);
            s = &s[8..];
            let len = s
                .iter()
                .position(|&b| b == 0)
                .ok_or_else(|| bad("unterminated file name"))?;
            let name = String::from_utf8_lossy(&s[..len]).into_owned();
            s = &s[len + 1..];
            if date == 0 {
                self.files.remove(&name);
                continue;
            }
            let field = |s: &mut &[u8], what| -> Result<u32> {
                if s.len() < 4 {
                    return Err(bad(what));
                }
                let v = le32(s);
                *s = &s[4..];
                Ok(v)
            };
            let na = field(&mut s, "missing attributes")? as usize;
            if na > s.len() {
                return Err(bad("attributes too long"));
            }
            let attr = s[..na.min(8)]
                .iter()
                .enumerate()
                .fold(0u64, |a, (i, &b)| a | u64::from(b) << (8 * i));
            s = &s[na..];
            let ni = field(&mut s, "missing fragment list")? as usize;
            if ni > s.len() / 4 {
                return Err(bad("fragment list too long"));
            }
            let frags = s[..ni * 4]
                .as_chunks::<4>()
                .0
                .iter()
                .map(|c| le32(c))
                .collect();
            s = &s[ni * 4..];
            self.files.insert(name, DtEntry { date, attr, frags });
        }
        Ok(())
    }
}

/// The decimal number a comment starts with (a streaming segment's size).
fn leading_number(s: &[u8]) -> Option<u64> {
    let digits = s.iter().take_while(|c| c.is_ascii_digit());
    let mut any = false;
    let n = digits.clone().try_fold(0u64, |a, &c| {
        any = true;
        a.checked_mul(10)?.checked_add(u64::from(c - b'0'))
    })?;
    any.then_some(n)
}

/// Parses a journaling block name `jDC<date:14><type><number:10>`.
fn journal_name(name: &[u8]) -> Result<(u64, u8, u32)> {
    let digits = |b: &[u8]| -> Option<u64> {
        b.iter().try_fold(0u64, |a, &c| {
            c.is_ascii_digit().then(|| a * 10 + u64::from(c - b'0'))
        })
    };
    if name.len() != 28 || !name.starts_with(b"jDC") {
        return Err(bad("bad journaling block name"));
    }
    let date = digits(&name[3..17])
        .filter(|d| (19_000_000_000_000..30_000_000_000_000).contains(d))
        .ok_or_else(|| bad("bad journaling block date"))?;
    let num = digits(&name[18..28])
        .and_then(|n| u32::try_from(n).ok())
        .ok_or_else(|| bad("bad journaling block number"))?;
    Ok((date, name[17], num))
}

/// Decodes a whole index segment (c, h or i) and checks its size and SHA-1.
fn index_data(dec: &mut BlockDecoder, size: usize) -> Result<Vec<u8>> {
    let mut out = Vec::new();
    dec.read_all(&mut out, size)?;
    if out.len() != size {
        return Err(bad("journaling block size mismatch"));
    }
    if let Some(sum) = dec.end_segment()? {
        let mut sha = Sha1::default();
        sha.update(&out);
        if sha.finish() != sum {
            return Err(bad("journaling block checksum mismatch"));
        }
    }
    Ok(out)
}

#[allow(clippy::too_many_lines)] // one pass over the archive's blocks, as zpaq's read_archive
fn scan(src: &BlobReader, until: Option<u32>) -> Result<(Zpaq, Vec<Member<Meta>>)> {
    let mut st = Scan {
        until,
        ..Scan::default()
    };
    let mut input = Input::new(src, 0)?;
    let mut data_offset = 0u64;
    let mut found = false;
    let mut last_stream: Option<String> = None;
    'blocks: while let Some(block_at) = input.find_block(u64::MAX)? {
        found = true;
        let mut dec = BlockDecoder::after_magic(input)?;
        st.methods.insert(block_at, dec.header.method());
        let mut skip_to = None;
        let mut seg = 0usize;
        let mut journal = false;
        let mut measure = false;
        let mut stream: Vec<(Option<String>, Part)> = Vec::new();
        while let Some(segment) = dec.next_segment()? {
            if segment.comment.ends_with(b"jDC\x01") {
                if !stream.is_empty() {
                    return Err(bad("mixed journaling and streaming block"));
                }
                journal = true;
                let (stamp, kind, num) = journal_name(&segment.filename)?;
                let size = segment
                    .comment
                    .iter()
                    .take_while(|c| c.is_ascii_digit())
                    .try_fold(0usize, |a, &c| {
                        a.checked_mul(10)?.checked_add(usize::from(c - b'0'))
                    })
                    .filter(|&s| s <= MAX_INDEX_BLOCK)
                    .ok_or_else(|| bad("journaling block too big"))?;
                match kind {
                    b'c' => {
                        let decoded = index_data(&mut dec, size)?;
                        if decoded.len() < 8 {
                            return Err(bad("transaction header too small"));
                        }
                        let Ok(jmp) = i64::try_from(le64(&decoded)) else {
                            break 'blocks; // an incomplete transaction ends the archive
                        };
                        if jmp < 0 {
                            break 'blocks; // an incomplete transaction ends the archive
                        }
                        let number = u32::try_from(st.versions.len() + 1)
                            .map_err(|_| bad("too many versions"))?;
                        st.versions.push(Version {
                            number,
                            date: stamp,
                        });
                        skip_to = Some(jmp as u64);
                    }
                    b'h' => {
                        let decoded = index_data(&mut dec, size)?;
                        if st.versions.is_empty() {
                            return Err(bad("fragment table outside a transaction"));
                        }
                        st.h_block(&decoded, num, &mut data_offset)?;
                    }
                    b'i' => {
                        let decoded = index_data(&mut dec, size)?;
                        if st.versions.is_empty() {
                            return Err(bad("index outside a transaction"));
                        }
                        if st.active() {
                            st.i_block(&decoded)?;
                        }
                    }
                    b'd' => {
                        dec.end_segment()?;
                    }
                    _ => return Err(bad("unknown journaling block type")),
                }
            } else {
                // Streaming: a named segment starts a file, an unnamed one continues it.
                if journal {
                    return Err(bad("mixed journaling and streaming block"));
                }
                let stated = leading_number(&segment.comment);
                let (size, sha1) = match stated {
                    Some(size) if !measure => (size, dec.end_segment()?),
                    _ if seg > 0 && !measure => {
                        // Earlier segments were skipped; decode the block from its start.
                        dec = BlockDecoder::open(src, block_at)?;
                        measure = true;
                        stream.clear();
                        seg = 0;
                        continue;
                    }
                    _ => {
                        measure = true;
                        let mut sha = Sha1::default();
                        let size = io::copy(
                            &mut DataReader {
                                dec: &mut dec,
                                sha: Some(&mut sha),
                            },
                            &mut io::sink(),
                        )?;
                        let sum = dec.end_segment()?;
                        if sum.is_some_and(|s| s != sha.finish()) {
                            return Err(bad("streaming segment checksum mismatch"));
                        }
                        (size, sum)
                    }
                };
                let name = (!segment.filename.is_empty())
                    .then(|| String::from_utf8_lossy(&segment.filename).replace('\\', "/"));
                stream.push((
                    name,
                    Part {
                        block: block_at,
                        seg,
                        size,
                        sha1,
                    },
                ));
            }
            seg += 1;
        }
        if st.active() {
            for (name, part) in stream {
                let name = match name {
                    Some(name) => {
                        st.streams.insert(name.clone(), Vec::new());
                        name
                    }
                    None => last_stream.clone().unwrap_or_else(|| "unnamed".into()),
                };
                st.streams.entry(name.clone()).or_default().push(part);
                last_stream = Some(name);
            }
        }
        input = dec.into_input();
        if let Some(jmp) = skip_to {
            data_offset = input.pos();
            if jmp > 0 {
                input = Input::new(src, data_offset.saturating_add(jmp))?;
            }
        }
    }
    if !found {
        return Err(Error::Unsupported(
            "no ZPAQ blocks found (encrypted ZPAQ archives are not supported)".into(),
        ));
    }
    let mut members = Vec::new();
    for (name, e) in std::mem::take(&mut st.files) {
        let dir = name.ends_with('/');
        let mut m = Member::new(
            name,
            if dir { EntryKind::Dir } else { EntryKind::File },
            Meta::Journal { frags: e.frags },
        );
        m.mtime = decimal_time(e.date);
        match e.attr & 0xff {
            0x75 => {
                // 'u': Unix mode in the next 16 bits
                let mode = ((e.attr >> 8) & 0xffff) as u32;
                m.mode = Some(mode & 0o7777);
                if mode & 0o170_000 == 0o040_000 {
                    m.kind = EntryKind::Dir;
                }
            }
            0x77 => {
                // 'w': Windows attributes
                let a = e.attr >> 8;
                if a & 0x10 != 0 {
                    m.kind = EntryKind::Dir;
                }
                m.mode = Some(if a & 1 != 0 { 0o444 } else { 0o644 });
            }
            _ => {}
        }
        if m.kind == EntryKind::File {
            let Meta::Journal { frags } = &m.meta else {
                unreachable!()
            };
            m.size = frags
                .iter()
                .filter_map(|id| st.frags.get(id))
                .map(|f| f.size as u64)
                .sum();
        }
        members.push(m);
    }
    // Members in fragment order, so blocks are decoded once when extracting in order.
    members.sort_by_key(|m| match &m.meta {
        Meta::Journal { frags } => frags.first().copied().unwrap_or(0),
        Meta::Stream { .. } => 0,
    });
    let mut streams: Vec<_> = std::mem::take(&mut st.streams).into_iter().collect();
    streams.sort_by_key(|(_, parts)| parts.first().map(|p| (p.block, p.seg)));
    for (name, parts) in streams {
        let mut m = Member::new(name, EntryKind::File, Meta::Stream { parts });
        if let Meta::Stream { parts } = &m.meta {
            m.size = parts.iter().map(|p| p.size).sum();
        }
        members.push(m);
    }
    members.retain(|m| !baler_core::ArchivePath::is_root(&m.name));
    for block in &st.blocks {
        if let Ok(method) = block::read_header(src, block.offset).map(|h| h.method()) {
            st.methods.insert(block.offset, method);
        }
    }
    let zpaq = Zpaq {
        versions: st.versions,
        frags: st.frags,
        blocks: st.blocks,
        methods: st.methods,
        lru: Mutex::new(Vec::new()),
    };
    Ok((zpaq, members))
}
