//! ARJ archives: methods 0 (stored), 1-3 (LZ77 + static Huffman, including ARJZ's wider
//! windows), 4 (bit-coded LZ77) and 7 (64 KiB window). Every header and member is checked
//! against its CRC-32. Multi-volume sets (`x.arj`, `x.a01`, `x.a02` ...) read as one when
//! their volumes are concatenated ([`volume_paths`]): a member cut across volumes is
//! stored as independently compressed pieces, each checked against its own CRC-32.
//! Decoders adapted from binid's `arj_content.rs` (same author,
//! MIT OR Apache-2.0).

use std::{
    io::{Cursor, Read},
    path::{Path, PathBuf},
};

use baler_core::{
    ArchiveInfo, EntryKind, Error, Result,
    io::BlobReader,
    text::{self, Charset, Origin},
};
use baler_format_legacy::{
    Checked, Container, Huffman, Member, MemberIndex, MsbBits, Sum,
    index::{blob_len, packed_data, read_upto, section},
    time,
};

/// Declared sizes come from untrusted headers: reserve at most this much up front and
/// let the output grow as it is actually decoded.
const PREALLOC: usize = 1 << 20;

const NAME: &str = "arj";
const MAGIC: [u8; 2] = [0x60, 0xea];
const MAX_BASIC: usize = 2600;
const MAX_MEMBERS: usize = 1 << 20;

#[derive(Debug, Clone)]
pub struct Meta {
    pub method: u8,
    pub min_version: u8,
    pub version: u8,
    pub crc32: u32,
    /// Every piece after the first, for a member cut across volumes.
    more: Vec<Piece>,
    /// The member continues in a volume that is not here.
    continues: bool,
    /// The member started in a volume that is not here.
    continued: bool,
    comment: Option<String>,
}

/// One volume's share of a member: compressed on its own, with its own CRC-32.
#[derive(Debug, Clone)]
struct Piece {
    method: u8,
    offset: u64,
    packed: u64,
    size: u64,
    crc32: u32,
}

/// Main-header flag: the archive continues in another volume.
const VOLUME: u8 = 0x04;
/// File-header flag: the member continues in the next volume.
const CONTINUES: u8 = 0x04;
/// File-header flag: the member is continued from the previous volume (its extended file
/// position says where in the file this piece starts).
const CONTINUED: u8 = 0x08;
/// Volumes after `.a99` are not looked for.
const MAX_VOLUMES: u32 = 99;

/// The volumes of a multi-volume set `path` belongs to, in order (`x.arj`, `x.a01`,
/// `x.a02` ...), when there is more than one. Any volume finds the rest.
#[must_use]
pub fn volume_paths(path: &Path) -> Option<Vec<PathBuf>> {
    let name = path.file_name()?.to_str()?;
    let (stem, ext) = name.rsplit_once('.')?;
    let lower = ext.to_ascii_lowercase();
    let numbered = lower.len() == 3
        && lower.starts_with('a')
        && lower[1..].bytes().all(|b| b.is_ascii_digit());
    if stem.is_empty() || (lower != "arj" && !numbered) {
        return None;
    }
    let upper = ext.starts_with('A');
    let sibling = |ext: &str| {
        let ext = if upper {
            ext.to_ascii_uppercase()
        } else {
            ext.to_owned()
        };
        path.with_file_name(format!("{stem}.{ext}"))
    };
    let first = [sibling("arj"), path.with_file_name(format!("{stem}.arj"))]
        .into_iter()
        .find(|p| p.is_file())?;
    let mut volumes = vec![first];
    for n in 1..=MAX_VOLUMES {
        let next = sibling(&format!("a{n:02}"));
        if !next.is_file() {
            break;
        }
        volumes.push(next);
    }
    (volumes.len() > 1).then_some(volumes)
}

#[derive(Debug)]
pub struct Arj {
    info: ArchiveInfo,
}

fn le16(b: &[u8], at: usize) -> Result<u16> {
    b.get(at..at + 2)
        .map(|s| u16::from_le_bytes([s[0], s[1]]))
        .ok_or_else(|| Error::corrupt(NAME, "truncated header"))
}

fn le32(b: &[u8], at: usize) -> Result<u32> {
    b.get(at..at + 4)
        .map(|s| u32::from_le_bytes([s[0], s[1], s[2], s[3]]))
        .ok_or_else(|| Error::corrupt(NAME, "truncated header"))
}

/// Reads the header at `pos`: `None` for the end-of-archive marker, else the basic header
/// and the offset after its extended headers.
fn read_header(src: &BlobReader, pos: u64) -> Result<Option<(Vec<u8>, u64)>> {
    let head = read_upto(src, pos, 4)?;
    if head.len() < 4 || head[0..2] != MAGIC {
        return Err(Error::corrupt(NAME, "missing header signature"));
    }
    let size = usize::from(le16(&head, 2)?);
    if size == 0 {
        return Ok(None);
    }
    if !(30..=MAX_BASIC).contains(&size) {
        return Err(Error::corrupt(NAME, "bad header size"));
    }
    let block = read_upto(src, pos + 4, size + 4)?;
    if block.len() < size + 4 {
        return Err(Error::corrupt(NAME, "truncated header"));
    }
    let (basic, crc) = block.split_at(size);
    if crc32fast::hash(basic) != le32(crc, 0)? {
        return Err(Error::corrupt(NAME, "header CRC mismatch"));
    }
    // Extended headers: (size, data, CRC-32) until a zero size.
    let mut at = pos + 4 + size as u64 + 4;
    for _ in 0..256 {
        let n = u64::from(le16(&read_upto(src, at, 2)?, 0)?);
        at += 2;
        if n == 0 {
            return Ok(Some((basic.to_vec(), at)));
        }
        at += n + 4;
    }
    Err(Error::corrupt(NAME, "too many extended headers"))
}

fn cstring(b: &[u8], at: usize) -> Result<(Vec<u8>, usize)> {
    let tail = b
        .get(at..)
        .ok_or_else(|| Error::corrupt(NAME, "truncated header"))?;
    let len = tail
        .iter()
        .position(|&c| c == 0)
        .ok_or_else(|| Error::corrupt(NAME, "unterminated name"))?;
    Ok((tail[..len].to_vec(), at + len + 1))
}

/// Decodes stored text: valid UTF-8 as is, else with the archive's charset (CP437 when
/// nothing needed detecting).
fn text(bytes: &[u8], charset: Option<Charset>) -> String {
    match (std::str::from_utf8(bytes), charset) {
        (_, Some(c)) if c != Charset::UTF8 => c.decode(bytes).into_owned(),
        (Ok(s), _) => s.to_owned(),
        (Err(_), _) => Charset::CP437.decode(bytes).into_owned(),
    }
}

/// The comment after a header's name, if any.
fn comment(basic: &[u8], name_end: usize) -> Option<Vec<u8>> {
    cstring(basic, name_end)
        .ok()
        .map(|(c, _)| c)
        .filter(|c| !c.is_empty())
}

pub fn open(src: BlobReader) -> Result<MemberIndex<Arj>> {
    open_with(src, None)
}

/// Like [`open`], decoding names that are not UTF-8 with `force` instead of a detected
/// one (ARJ stores the host's code page: an OEM one from DOS and Windows).
pub fn open_with(src: BlobReader, force: Option<Charset>) -> Result<MemberIndex<Arj>> {
    let total = blob_len(&src)?;
    let (mut main, mut pos) =
        read_header(&src, 0)?.ok_or_else(|| Error::corrupt(NAME, "empty main header"))?;
    if main[6] != 2 {
        return Err(Error::corrupt(NAME, "missing main header"));
    }
    let main_comment = {
        let first = usize::from(main[0]).min(main.len());
        cstring(&main, first)
            .ok()
            .and_then(|(_, end)| comment(&main, end))
    };
    let mut members: Vec<Member<Meta>> = Vec::new();
    // Raw name, raw comment and whether the host uses OEM code pages, per member.
    let mut raw: Vec<RawName> = Vec::new();
    while pos < total {
        if members.len() >= MAX_MEMBERS {
            return Err(Error::corrupt(NAME, "too many members"));
        }
        let Some((basic, data)) = read_header(&src, pos)? else {
            // The end of one volume; the next, when the set was joined, starts right after.
            match next_volume(&src, pos + 4, total, &main)? {
                Some((next, after)) => (main, pos) = (next, after),
                None => break,
            }
            continue;
        };
        let first = usize::from(basic[0]);
        if first < 30 || first > basic.len() {
            return Err(Error::corrupt(NAME, "bad first-header size"));
        }
        let (name, name_end) = cstring(&basic, first)?;
        let flags = basic[4];
        let host_os = basic[3];
        let packed = u64::from(le32(&basic, 12)?);
        let size = u64::from(le32(&basic, 16)?);
        pos = data
            .checked_add(packed)
            .filter(|&end| end <= total)
            .ok_or_else(|| Error::corrupt(NAME, "member data runs past the end of the archive"))?;
        // A volume's later piece of the member before it.
        if flags & CONTINUED != 0
            && let Some(prev) = members.last_mut()
            && prev.meta.continues
            && raw.last().is_some_and(|(n, ..)| *n == name)
        {
            join_piece(prev, &basic, data)?;
            continue;
        }
        let kind = match basic[6] {
            0 | 1 => EntryKind::File,
            3 => EntryKind::Dir,
            _ => continue, // comments, volume and chapter labels
        };
        if baler_core::ArchivePath::is_root(&text(&name, None)) {
            continue;
        }
        let mut m = Member::new(
            String::new(),
            kind,
            Meta {
                method: basic[5],
                min_version: basic[2],
                version: basic[1],
                crc32: le32(&basic, 20)?,
                more: Vec::new(),
                continues: flags & CONTINUES != 0,
                continued: flags & CONTINUED != 0,
                comment: None,
            },
        );
        // MS-DOS, OS/2, Windows 95 and Windows NT.
        raw.push((
            name,
            comment(&basic, name_end),
            matches!(host_os, 0 | 5 | 10 | 11),
        ));
        m.size = size;
        m.packed = packed;
        m.offset = data;
        m.crc32 = Some(m.meta.crc32);
        m.encrypted = flags & 0x01 != 0;
        // ARJ for Unix (and NeXT) stores Unix time; everything else a DOS timestamp.
        let stamp = le32(&basic, 8)?;
        m.mtime = if matches!(host_os, 2 | 8) {
            time::unix(i64::from(stamp))
        } else {
            time::dos(stamp)
        };
        if matches!(host_os, 2 | 8) {
            m.mode = Some(u32::from(le16(&basic, 26)?));
        }
        members.push(m);
    }
    let info = decode_names(&mut members, &raw, main_comment, force);
    Ok(MemberIndex::new(Arj { info }, members, src))
}

/// A member's name and comment as stored, and whether its host uses OEM code pages.
type RawName = (Vec<u8>, Option<Vec<u8>>, bool);

/// Decodes the stored names and comments with the charset they were written in (detected,
/// or `force`), returning the archive's info.
fn decode_names(
    members: &mut [Member<Meta>],
    raw: &[RawName],
    main_comment: Option<Vec<u8>>,
    force: Option<Charset>,
) -> ArchiveInfo {
    let legacy = raw.iter().filter(|(n, ..)| !n.is_ascii());
    let dos = legacy.clone().filter(|(.., dos)| *dos).count();
    let origin = if dos * 2 >= legacy.clone().count() {
        Origin::Dos
    } else {
        Origin::Other
    };
    let stored = raw
        .iter()
        .flat_map(|(n, c, _)| std::iter::once(&n[..]).chain(c.as_deref()))
        .chain(main_comment.as_deref());
    let charset = text::detect(stored, origin).map(|detected| force.unwrap_or(detected));
    for (m, (name, comment, _)) in members.iter_mut().zip(raw) {
        m.name = text(name, charset);
        m.meta.comment = comment.as_deref().map(|c| text(c, charset));
    }
    ArchiveInfo {
        comment: main_comment.map(|c| text(&c, charset)),
        name_charset: charset,
    }
}

/// The main header of the volume after the end marker at `pos - 4`, and where its members
/// start: `None` when the archive ends there.
fn next_volume(
    src: &BlobReader,
    pos: u64,
    total: u64,
    main: &[u8],
) -> Result<Option<(Vec<u8>, u64)>> {
    if pos >= total || main[4] & VOLUME == 0 {
        return Ok(None);
    }
    let (next, after) = read_header(src, pos)?
        .ok_or_else(|| Error::corrupt(NAME, "empty main header in a later volume"))?;
    if next[6] != 2 {
        return Err(Error::corrupt(
            NAME,
            "missing main header in a later volume",
        ));
    }
    Ok(Some((next, after)))
}

/// Appends a later volume's piece (header `basic`, data at `data`) to the member it continues.
fn join_piece(prev: &mut Member<Meta>, basic: &[u8], data: u64) -> Result<()> {
    let at = u64::from(le32(basic, 30)?);
    if at != prev.size {
        return Err(Error::corrupt(NAME, "volume piece at the wrong position"));
    }
    let piece = Piece {
        method: basic[5],
        offset: data,
        packed: u64::from(le32(basic, 12)?),
        size: u64::from(le32(basic, 16)?),
        crc32: le32(basic, 20)?,
    };
    prev.size += piece.size;
    prev.packed += piece.packed;
    prev.crc32 = None;
    prev.meta.continues = basic[4] & CONTINUES != 0;
    prev.meta.more.push(piece);
    Ok(())
}

impl Container for Arj {
    type Meta = Meta;

    fn comment(&self, member: &Member<Meta>) -> Option<String> {
        member.meta.comment.clone()
    }

    fn info(&self) -> ArchiveInfo {
        self.info.clone()
    }

    fn method(&self, member: &Member<Meta>) -> Option<std::borrow::Cow<'static, str>> {
        Some(match member.meta.method {
            0 => "Stored".into(),
            m => format!("ARJ {m}").into(),
        })
    }

    fn open<'a>(
        &'a self,
        src: &BlobReader,
        member: &'a Member<Meta>,
    ) -> Result<Box<dyn Read + Send + 'a>> {
        let meta = &member.meta;
        if member.encrypted {
            return Err(Error::Unsupported("encrypted ARJ members".into()));
        }
        if meta.continued {
            return Err(Error::Invalid(format!(
                "`{}` starts in an earlier ARJ volume: open the set from its first volume",
                member.name
            )));
        }
        if meta.continues {
            return Err(Error::Invalid(format!(
                "`{}` continues in an ARJ volume that is missing",
                member.name
            )));
        }
        let first = Piece {
            method: meta.method,
            offset: member.offset,
            packed: member.packed - meta.more.iter().map(|p| p.packed).sum::<u64>(),
            size: member.size - meta.more.iter().map(|p| p.size).sum::<u64>(),
            crc32: meta.crc32,
        };
        let current = open_piece(src, meta, &first)?;
        if meta.more.is_empty() {
            return Ok(current);
        }
        Ok(Box::new(Pieces {
            src: src.clone(),
            meta,
            next: meta.more.iter(),
            current,
        }))
    }
}

/// Decodes one piece of a member (all of it, unless it spans volumes).
fn open_piece(src: &BlobReader, meta: &Meta, piece: &Piece) -> Result<Box<dyn Read + Send>> {
    let sum = Sum::crc32(piece.crc32);
    if piece.method == 0 {
        if piece.packed != piece.size {
            return Err(Error::corrupt(NAME, "stored member sizes differ"));
        }
        let raw = section(src, piece.offset, piece.packed)?;
        return Ok(Box::new(Checked::new(raw, piece.size, sum, NAME)));
    }
    let expected =
        usize::try_from(piece.size).map_err(|_| Error::corrupt(NAME, "member too large"))?;
    let window = match (piece.method, meta.min_version) {
        (1..=3, 50) => 32_768,
        (1..=3, 51) => 65_520,
        (1..=3, 0..=7) => 26_624,
        (7, _) => 65_536,
        (4, _) if meta.version != 1 => 0,
        _ => {
            return Err(Error::Unsupported(format!(
                "ARJ method {} (version {})",
                piece.method, meta.min_version
            )));
        }
    };
    let payload = packed_data(src, piece.offset, piece.packed, NAME)?;
    let out = if piece.method == 4 {
        method4(&payload, expected)?
    } else {
        method1(&payload, expected, window)?
    };
    sum.verify(&out, NAME)?;
    Ok(Box::new(Cursor::new(out)))
}

/// A member's pieces read in turn, each decoded only when the one before is done.
struct Pieces<'a> {
    src: BlobReader,
    meta: &'a Meta,
    next: std::slice::Iter<'a, Piece>,
    current: Box<dyn Read + Send>,
}

impl Read for Pieces<'_> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        loop {
            let n = self.current.read(buf)?;
            if n > 0 || buf.is_empty() {
                return Ok(n);
            }
            let Some(piece) = self.next.next() else {
                return Ok(0);
            };
            self.current =
                open_piece(&self.src, self.meta, piece).map_err(std::io::Error::other)?;
        }
    }
}

const NC: usize = 511;
const NP: usize = 17;
const NT: usize = 19;

fn bad(what: &str) -> Error {
    Error::corrupt(NAME, what)
}

fn read_pt_lengths(
    bits: &mut MsbBits<'_>,
    count: usize,
    count_bits: u32,
    special: Option<usize>,
) -> Result<Huffman> {
    let n = bits.bits(count_bits) as usize;
    if n > count {
        return Err(bad("Huffman table too long"));
    }
    if n == 0 {
        let sym = bits.bits(count_bits) as usize;
        if sym >= count {
            return Err(bad("bad constant Huffman symbol"));
        }
        return Ok(Huffman::single(sym as u16));
    }
    let mut lengths = Vec::with_capacity(count);
    while lengths.len() < n {
        let mut len = bits.bits(3) as u8;
        if len == 7 {
            while bits.bit() {
                len += 1;
                if len > 16 {
                    return Err(bad("Huffman code too long"));
                }
            }
        }
        lengths.push(len);
        if special == Some(lengths.len()) {
            let zeros = bits.bits(2) as usize;
            lengths.extend(std::iter::repeat_n(0, zeros));
        }
    }
    if lengths.len() > count {
        return Err(bad("zero run past the table"));
    }
    lengths.resize(count, 0);
    Huffman::new(&lengths, NAME)
}

fn read_char_lengths(bits: &mut MsbBits<'_>, pt: &Huffman) -> Result<Huffman> {
    let n = bits.bits(9) as usize;
    if n == 0 {
        let sym = bits.bits(9) as usize;
        if sym >= NC {
            return Err(bad("bad constant Huffman symbol"));
        }
        return Ok(Huffman::single(sym as u16));
    }
    if n > NC {
        return Err(bad("character table too long"));
    }
    let mut lengths = vec![0u8; NC];
    let mut at = 0;
    while at < n {
        match pt.decode(bits, NAME)? {
            0 => at += 1,
            1 => at += 3 + bits.bits(4) as usize,
            2 => at += 20 + bits.bits(9) as usize,
            sym => {
                let len = sym - 2;
                if len > 16 {
                    return Err(bad("character code too long"));
                }
                lengths[at] = len as u8;
                at += 1;
            }
        }
    }
    if at > n {
        return Err(bad("zero run past the table"));
    }
    Huffman::new(&lengths, NAME)
}

/// Methods 1-3 and 7: LHA-style blocks of static Huffman tables over an LZ77 window.
fn method1(input: &[u8], expected: usize, window_size: usize) -> Result<Vec<u8>> {
    let mut bits = MsbBits::new(input);
    let mut out: Vec<u8> = Vec::with_capacity(expected.min(PREALLOC));
    while out.len() < expected {
        let mut left = bits.bits(16);
        if left == 0 || bits.overran() {
            return Err(bad("bad block header"));
        }
        let pt = read_pt_lengths(&mut bits, NT, 5, Some(3))?;
        let chars = read_char_lengths(&mut bits, &pt)?;
        let positions = read_pt_lengths(&mut bits, NP, 5, None)?;
        while left > 0 && out.len() < expected {
            left -= 1;
            let code = usize::from(chars.decode(&mut bits, NAME)?);
            if code < 256 {
                out.push(code as u8);
                continue;
            }
            let len = code - 253;
            let pc = u32::from(positions.decode(&mut bits, NAME)?);
            let distance = if pc == 0 {
                0
            } else {
                (1usize << (pc - 1)) + bits.bits(pc - 1) as usize
            };
            if distance >= out.len() || distance >= window_size {
                return Err(bad("match reaches before the start"));
            }
            if out.len() + len > expected {
                return Err(bad("match runs past the declared size"));
            }
            let from = out.len() - distance - 1;
            for k in 0..len {
                let b = out[from + k];
                out.push(b);
            }
        }
        if bits.overran() {
            return Err(bad("compressed data is truncated"));
        }
    }
    Ok(out)
}

/// Method 4: unary-prefixed lengths and offsets, no entropy coding.
fn method4(input: &[u8], expected: usize) -> Result<Vec<u8>> {
    let mut bits = MsbBits::new(input);
    let mut out: Vec<u8> = Vec::with_capacity(expected.min(PREALLOC));
    while out.len() < expected {
        if bits.bit() {
            let mut ones = 0;
            while ones < 6 && bits.bit() {
                ones += 1;
            }
            let extra = if ones == 6 { 7 } else { ones + 1 };
            let len = (2usize << ones) + bits.bits(extra) as usize + 1;
            let mut class = 0;
            while class < 4 && bits.bit() {
                class += 1;
            }
            let offset = ((512usize << class) + bits.bits(9 + class) as usize) - 511;
            if offset > out.len() {
                return Err(bad("match reaches before the start"));
            }
            if out.len() + len > expected {
                return Err(bad("match runs past the declared size"));
            }
            let from = out.len() - offset;
            for k in 0..len {
                let b = out[from + k];
                out.push(b);
            }
        } else {
            out.push(bits.bits(8) as u8);
        }
        if bits.overran() {
            return Err(bad("compressed data is truncated"));
        }
    }
    Ok(out)
}
