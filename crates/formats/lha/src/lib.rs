//! LHA/LZH archives (`.lzh`, `.lha`, `LArc` `.lzs`, `PMarc` `.pma`), header levels 0-3.
//!
//! Methods: stored (`-lh0-`, `-lz4-`, `-pm0-`), `-lh1-`, `-lh3-`, `-lh4-` through `-lh7-`,
//! `-lhx-`, `LHark`'s `-lh7-` variant, `LArc` `-lzs-`/`-lz5-` and `PMarc` `-pm1-`/`-pm2-`. Every
//! member is checked against its CRC-16. Unix permissions, timestamps and symlinks
//! (`name|target`) are kept.

mod decode;
mod pmarc;

use std::io::{Cursor, Read};

use baler_core::{
    EntryKind, Error, Result,
    io::BlobReader,
    text::{self, Charset, Origin},
};
use baler_format_legacy::{
    Checked, Container, Member, MemberIndex, Sum,
    index::{blob_len, packed_data, read_upto, section},
    time,
};

const NAME: &str = "lha";
const MAX_MEMBERS: usize = 1 << 20;

/// What the five-byte method id means.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Method {
    Stored,
    Dir,
    Lh1,
    Lh2,
    Lh3,
    /// Static-Huffman LZSS with this many history bits (`-lh4-`..`-lh7-`, `-lhx-`).
    Static {
        history: u32,
        np: usize,
        pbit: u32,
    },
    Lhark,
    Lzs,
    Lz5,
    Pm1,
    Pm2,
    Unknown,
}

impl Method {
    fn parse(id: &[u8]) -> Self {
        let st = |history, np, pbit| Self::Static { history, np, pbit };
        match id {
            b"-lh0-" | b"-lz4-" | b"-pm0-" => Self::Stored,
            b"-lhd-" => Self::Dir,
            b"-lh1-" => Self::Lh1,
            b"-lh2-" => Self::Lh2,
            b"-lh3-" => Self::Lh3,
            b"-lh4-" => st(12, 14, 4),
            b"-lh5-" => st(14, 14, 4),
            b"-lh6-" => st(16, 17, 5),
            b"-lh7-" => st(17, 18, 5),
            b"-lhx-" => st(20, 21, 5),
            b"-lzs-" => Self::Lzs,
            b"-lz5-" => Self::Lz5,
            b"-pm1-" => Self::Pm1,
            b"-pm2-" => Self::Pm2,
            _ => Self::Unknown,
        }
    }
}

#[derive(Debug, Clone)]
pub struct Meta {
    pub method: Method,
    pub method_id: [u8; 5],
    pub crc16: u16,
    /// From the comment extended header (0x3F).
    pub comment: Option<String>,
}

/// True if `head` starts with a plausible LHA header.
#[must_use]
pub fn sniff(head: &[u8]) -> bool {
    if head.len() < 24 || head[2] != b'-' || head[6] != b'-' {
        return false;
    }
    if !matches!(&head[3..5], b"lh" | b"lz" | b"pm")
        || Method::parse(&head[2..7]) == Method::Unknown
    {
        return false;
    }
    match head[20] {
        0 | 1 => {
            let hs = usize::from(head[0]);
            hs >= 22
                && (2 + hs > head.len()
                    || head[2..2 + hs].iter().fold(0u8, |s, &b| s.wrapping_add(b)) == head[1])
        }
        2 => u16::from_le_bytes([head[0], head[1]]) >= 26,
        3 => head[0..2] == [4, 0],
        _ => false,
    }
}

#[derive(Debug)]
pub struct Lha {
    name_charset: Option<Charset>,
}

/// Parses every header; member data is decoded on demand.
pub fn open(src: BlobReader) -> Result<MemberIndex<Lha>> {
    open_with(src, None)
}

/// Like [`open`], decoding names that are not UTF-8 with `force` instead of a detected
/// charset (LHA stores the host's code page, Shift-JIS on Japanese systems).
pub fn open_with(src: BlobReader, force: Option<Charset>) -> Result<MemberIndex<Lha>> {
    let mut names = Names::default();
    let first = parse_all(&src, &mut names)?;
    let detected = text::detect(names.seen.iter().map(Vec::as_slice), Origin::Dos);
    let Some(charset) = detected.map(|d| force.unwrap_or(d)) else {
        return Ok(MemberIndex::new(Lha { name_charset: None }, first, src));
    };
    // Headers are small: parse them again, decoding every name with the one charset.
    let mut names = Names {
        charset: Some(charset),
        seen: Vec::new(),
    };
    let members = parse_all(&src, &mut names)?;
    Ok(MemberIndex::new(
        Lha {
            name_charset: Some(charset),
        },
        members,
        src,
    ))
}

/// How stored names are decoded, and the non-ASCII ones seen so far.
#[derive(Default)]
struct Names {
    charset: Option<Charset>,
    seen: Vec<Vec<u8>>,
}

fn parse_all(src: &BlobReader, names: &mut Names) -> Result<Vec<Member<Meta>>> {
    let src = src.clone();
    let total = blob_len(&src)?;
    let mut members = Vec::new();
    let mut pos = 0u64;
    while pos < total {
        let head = read_upto(&src, pos, 512)?;
        if head[0] == 0 || (head.len() < 24 && !members.is_empty()) {
            break; // end marker, or trailing padding
        }
        if members.len() >= MAX_MEMBERS {
            return Err(Error::corrupt(NAME, "too many members"));
        }
        let (member, next) = match parse_header(&src, pos, &head, names) {
            Ok(found) => found,
            // Trailing garbage after valid members (padding, SFX tails) ends the archive.
            Err(_) if !members.is_empty() && !sniff(&head) => break,
            Err(e) => return Err(e),
        };
        if next > total {
            return Err(Error::corrupt(
                NAME,
                "member data runs past the end of the archive",
            ));
        }
        if let Some(m) = member {
            members.push(m);
        }
        pos = next;
    }
    if members.is_empty() && total > 0 && !sniff(&read_upto(&src, 0, 64)?) {
        return Err(Error::corrupt(NAME, "not an LHA archive"));
    }
    Ok(members)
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

/// Facts gathered from the extended headers.
#[derive(Default)]
struct Ext {
    name: Option<Vec<u8>>,
    dir: Option<Vec<u8>>,
    unicode_name: Option<String>,
    unicode_dir: Option<String>,
    comment: Option<Vec<u8>>,
    mode: Option<u32>,
    mtime: Option<std::time::SystemTime>,
    sizes: Option<(u64, u64)>,
}

impl Ext {
    fn apply(&mut self, kind: u8, data: &[u8]) {
        let u16_at = |i: usize| data.get(i..i + 2).map(|s| u16::from_le_bytes([s[0], s[1]]));
        match kind {
            0x01 => self.name = Some(data.to_vec()),
            0x02 => self.dir = Some(data.to_vec()),
            0x3f => self.comment = Some(data.to_vec()),
            0x41 if data.len() >= 24 => {
                let ft = u64::from_le_bytes(data[8..16].try_into().expect("8 bytes"));
                self.mtime = time::filetime(ft).or(self.mtime);
            }
            0x42 if data.len() >= 16 => {
                let packed = u64::from_le_bytes(data[0..8].try_into().expect("8 bytes"));
                let size = u64::from_le_bytes(data[8..16].try_into().expect("8 bytes"));
                self.sizes = Some((packed, size));
            }
            0x44 => self.unicode_name = Some(utf16(data)),
            0x45 => self.unicode_dir = Some(utf16(data)),
            0x50 => self.mode = u16_at(0).map(u32::from),
            0x54 if data.len() >= 4 => {
                let t = u32::from_le_bytes(data[0..4].try_into().expect("4 bytes"));
                self.mtime = time::unix(i64::from(t));
            }
            _ => {}
        }
    }
}

fn utf16(data: &[u8]) -> String {
    let units: Vec<u16> = data
        .as_chunks::<2>()
        .0
        .iter()
        .map(|c| u16::from_le_bytes([c[0], c[1]]))
        .take_while(|&u| u != 0)
        .collect();
    String::from_utf16_lossy(&units).replace('\u{ffff}', "/")
}

/// Text for a stored name: with the archive's charset once known, else UTF-8 if valid,
/// else CP437. `0xFF` separates directories.
fn text(names: &mut Names, bytes: &[u8]) -> String {
    let bytes: Vec<u8> = bytes
        .iter()
        .map(|&b| if b == 0xff { b'/' } else { b })
        .take_while(|&b| b != 0)
        .collect();
    if !bytes.is_ascii() && names.seen.len() < 4096 {
        names.seen.push(bytes.clone());
    }
    match (names.charset, String::from_utf8(bytes)) {
        (Some(c), Err(e)) => c.decode(e.as_bytes()).into_owned(),
        (Some(c), Ok(s)) if c != Charset::UTF8 => c.decode(s.as_bytes()).into_owned(),
        (_, Ok(s)) => s,
        (None, Err(e)) => Charset::CP437.decode(e.as_bytes()).into_owned(),
    }
}

/// Walks an extended-header chain whose first size field is at `p`. Returns the offset
/// just past the terminating zero size.
fn walk_ext(src: &BlobReader, mut p: u64, wide: bool, ext: &mut Ext, limit: u64) -> Result<u64> {
    let size_len: u64 = if wide { 4 } else { 2 };
    let mut total = 0u64;
    loop {
        let sb = read_upto(src, p, size_len as usize)?;
        let n = if wide {
            u64::from(le32(&sb, 0)?)
        } else {
            u64::from(le16(&sb, 0)?)
        };
        if n == 0 {
            return Ok(p + size_len);
        }
        if n < size_len + 1 {
            return Err(Error::corrupt(NAME, "invalid extended header size"));
        }
        total += n;
        if total > limit {
            return Err(Error::corrupt(NAME, "extended headers are too large"));
        }
        let block = read_upto(src, p, usize::try_from(n).unwrap_or(usize::MAX))?;
        if (block.len() as u64) < n {
            return Err(Error::corrupt(NAME, "truncated extended header"));
        }
        let sl = size_len as usize;
        ext.apply(block[sl], &block[sl + 1..]);
        p += n;
    }
}

/// Parses the header at `pos`; returns the member (if it names something) and the offset
/// of the next header.
#[allow(clippy::too_many_lines)]
fn parse_header(
    src: &BlobReader,
    pos: u64,
    head: &[u8],
    names: &mut Names,
) -> Result<(Option<Member<Meta>>, u64)> {
    if head.len() < 24 {
        return Err(Error::corrupt(NAME, "truncated header"));
    }
    let level = head[20];
    let mut method_id = [0u8; 5];
    method_id.copy_from_slice(&head[2..7]);
    let mut method = Method::parse(&method_id);
    let mut packed = u64::from(le32(head, 7)?);
    let mut size = u64::from(le32(head, 11)?);
    let stamp = le32(head, 15)?;
    let mut ext = Ext::default();
    let mut name_bytes = Vec::new();
    let crc16;
    let data_start;
    let mut mtime;
    match level {
        0 | 1 => {
            let hs = usize::from(head[0]);
            if hs < 22 || head.len() < 2 + hs {
                return Err(Error::corrupt(NAME, "truncated header"));
            }
            let sum = head[2..2 + hs].iter().fold(0u8, |s, &b| s.wrapping_add(b));
            if sum != head[1] {
                return Err(Error::corrupt(NAME, "header checksum mismatch"));
            }
            let name_len = usize::from(head[21]);
            let name_end = 22 + name_len;
            if name_end + 2 > 2 + hs {
                return Err(Error::corrupt(NAME, "name runs past the header"));
            }
            name_bytes = head[22..name_end].to_vec();
            crc16 = le16(head, name_end)?;
            mtime = time::dos(stamp);
            let after_crc = name_end + 2;
            if level == 0 {
                // Optional LHa-for-Unix extension: 'U', version, mtime, mode, uid, gid.
                let extra = &head[after_crc..2 + hs];
                if extra.len() >= 12 && extra[0] == b'U' {
                    mtime = time::unix(i64::from(le32(extra, 2)?));
                    ext.mode = Some(u32::from(le16(extra, 6)?));
                }
                data_start = pos + 2 + hs as u64;
            } else {
                if after_crc + 3 > 2 + hs {
                    return Err(Error::corrupt(NAME, "truncated level-1 header"));
                }
                let chain_start = pos + hs as u64; // the last two bytes of the base header
                let end = walk_ext(src, chain_start, false, &mut ext, packed)?;
                let ext_len = end - chain_start - 2;
                packed = packed.checked_sub(ext_len).ok_or_else(|| {
                    Error::corrupt(NAME, "extended headers exceed the packed size")
                })?;
                data_start = end;
            }
        }
        2 => {
            let hs = u64::from(le16(head, 0)?);
            if hs < 26 {
                return Err(Error::corrupt(NAME, "truncated level-2 header"));
            }
            crc16 = le16(head, 21)?;
            mtime = time::unix(i64::from(stamp));
            let end = walk_ext(src, pos + 24, false, &mut ext, hs)?;
            if end > pos + hs {
                return Err(Error::corrupt(
                    NAME,
                    "extended headers exceed the header size",
                ));
            }
            data_start = pos + hs;
        }
        3 => {
            if head[0..2] != [4, 0] {
                return Err(Error::corrupt(NAME, "invalid level-3 header"));
            }
            crc16 = le16(head, 21)?;
            mtime = time::unix(i64::from(stamp));
            let hs = u64::from(le32(head, 24)?);
            let end = walk_ext(src, pos + 28, true, &mut ext, hs)?;
            if end > pos + hs {
                return Err(Error::corrupt(
                    NAME,
                    "extended headers exceed the header size",
                ));
            }
            data_start = pos + hs;
        }
        _ => return Err(Error::corrupt(NAME, "unknown header level")),
    }
    if let Some((p, s)) = ext.sizes {
        packed = p;
        size = s;
    }
    if ext.mtime.is_some() {
        mtime = ext.mtime;
    }
    let mut name = match (ext.unicode_name, ext.name) {
        (Some(n), _) => n,
        (None, Some(n)) => text(names, &n),
        (None, None) => text(names, &name_bytes),
    };
    let dir = match (ext.unicode_dir, ext.dir) {
        (Some(d), _) => Some(d),
        (None, Some(d)) => Some(text(names, &d)),
        (None, None) => None,
    };
    if let Some(dir) = dir.filter(|d| !d.is_empty()) {
        name = if name.is_empty() {
            dir
        } else {
            format!("{}/{name}", dir.trim_end_matches(['/', '\\']))
        };
    }
    let next = data_start
        .checked_add(packed)
        .ok_or_else(|| Error::corrupt(NAME, "member size overflows"))?;
    // LHark reused `-lh7-` for its own codec; it marks level-1 headers with OS id ' '.
    if level == 1 && &method_id == b"-lh7-" && head.get(24 + usize::from(head[21])) == Some(&b' ') {
        method = Method::Lhark;
    }
    let is_link_mode = ext.mode.is_some_and(|m| m & 0o170_000 == 0o120_000);
    let kind = if method == Method::Dir || is_link_mode {
        match name.split_once('|') {
            Some((link, target)) => {
                let (cut, target) = (link.len(), target.to_owned());
                name.truncate(cut);
                EntryKind::Symlink(target)
            }
            None => EntryKind::Dir,
        }
    } else {
        EntryKind::File
    };
    if baler_core::ArchivePath::is_root(&name) {
        return Ok((None, next));
    }
    let mut member = Member::new(
        name,
        kind,
        Meta {
            method,
            method_id,
            crc16,
            comment: ext
                .comment
                .as_deref()
                .map(|c| text(names, c))
                .filter(|c| !c.is_empty()),
        },
    );
    member.size = size;
    member.packed = packed;
    member.offset = data_start;
    member.mode = ext.mode;
    member.mtime = mtime;
    Ok((Some(member), next))
}

impl Container for Lha {
    type Meta = Meta;

    fn comment(&self, member: &Member<Meta>) -> Option<String> {
        member.meta.comment.clone()
    }

    fn info(&self) -> baler_core::ArchiveInfo {
        baler_core::ArchiveInfo {
            comment: None,
            name_charset: self.name_charset,
        }
    }

    fn method(&self, member: &Member<Meta>) -> Option<std::borrow::Cow<'static, str>> {
        // `-lh5-` → `lh5`.
        let id = &member.meta.method_id;
        Some(
            String::from_utf8_lossy(
                id.strip_prefix(b"-")
                    .unwrap_or(id)
                    .strip_suffix(b"-")
                    .unwrap_or(id),
            )
            .into_owned()
            .into(),
        )
    }

    fn open<'a>(
        &'a self,
        src: &BlobReader,
        member: &'a Member<Meta>,
    ) -> Result<Box<dyn Read + Send + 'a>> {
        let meta = &member.meta;
        let sum = Sum::crc16_arc(meta.crc16);
        if meta.method == Method::Stored {
            if member.packed != member.size {
                return Err(Error::corrupt(NAME, "stored member sizes differ"));
            }
            let raw = section(src, member.offset, member.packed)?;
            return Ok(Box::new(Checked::new(raw, member.size, sum, NAME)));
        }
        let unsupported = || {
            Error::Unsupported(format!(
                "LHA method {}",
                String::from_utf8_lossy(&meta.method_id)
            ))
        };
        let expected =
            usize::try_from(member.size).map_err(|_| Error::corrupt(NAME, "member too large"))?;
        let payload = packed_data(src, member.offset, member.packed, NAME)?;
        let codec = |e: compcol::Error| Error::corrupt(NAME, e);
        let out = match meta.method {
            Method::Lh1 => {
                compcol::lha::lzhuf::decode_payload(&payload, expected).map_err(codec)?
            }
            Method::Lh3 => decode::lh3(&payload, expected)?,
            Method::Static { history, np, pbit } => compcol::lha::static_huff::decode_payload(
                &payload,
                Some(expected),
                compcol::lha::static_huff::Params {
                    ring_size: 1 << history,
                    pbit,
                    np,
                },
            )
            .map_err(codec)?,
            Method::Lhark => compcol::lha::static_huff::decode_lhark_payload(&payload, expected)
                .map_err(codec)?,
            Method::Lzs => decode::lzs(&payload, expected)?,
            Method::Lz5 => decode::lz5(&payload, expected)?,
            Method::Pm1 => pmarc::pm1(&payload, expected)?,
            Method::Pm2 => pmarc::pm2(&payload, expected)?,
            Method::Lh2 | Method::Unknown | Method::Stored | Method::Dir => {
                return Err(unsupported());
            }
        };
        if out.len() != expected {
            return Err(Error::corrupt(NAME, "decoded size mismatch"));
        }
        sum.verify(&out, NAME)?;
        Ok(Box::new(Cursor::new(out)))
    }
}
