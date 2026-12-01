//! Windows Imaging (`.wim`, `.esd`) files: stored, XPRESS, LZX (compcol's decoders) and
//! LZMS (our own decoder) resources, solid resources (WIM version 0xE00, as in `.esd`
//! files), every image's directory tree, hard links and symlink/junction reparse points.
//! Each stream is checked against its SHA-1 from the blob table. With several images, each
//! goes under a directory named after its index.
//!
//! The members of one solid resource come after the other entries, ordered by their
//! position in it, and members sharing a chunk form a run that decodes each chunk once;
//! reading a single member decodes only the chunks it needs.
//!
//! Split sets (`x.swm`, `x2.swm` ...) open from their first part with the others given to
//! [`open_split`]: every part's blob table is read, and each blob is read from the part its
//! entry names. Encrypted `.esd` files are refused (their keys are not public), and solid
//! metadata resources are not supported. The on-disk layout follows wimlib's documentation
//! of the format.
//!
//! Detect by the magic `MSWIM\0\0\0` at offset 0 (see [`sniff`]).

mod lzms;

use std::{
    borrow::Cow,
    collections::{HashMap, HashSet},
    io::{self, Read},
    ops::Range,
    path::{Path, PathBuf},
};

use baler_core::{ArchivePath, EntryKind, Error, Result, io::BlobReader};
use baler_format_legacy::{
    Container, IndexVisitor, Member, MemberIndex,
    digest::Sha1,
    index::{blob_len, read_at},
    time,
};

/// Declared sizes come from untrusted headers: reserve at most this much up front and
/// let the output grow as it is actually decoded.
const PREALLOC: usize = 1 << 20;

const NAME: &str = "wim";
const MAX_METADATA: u64 = 512 << 20;
const MAX_XML: u64 = 16 << 20;
const MAX_MEMBERS: usize = 1 << 22;
const MAX_DEPTH: usize = 512;
const MAX_CHUNK: u64 = lzms::MAX_BLOCK as u64;
/// Stored data is handed out in pieces of this size.
const RAW_PIECE: u64 = 1 << 20;

const VERSION_SOLID: u32 = 0xe00;
const SOLID_MAGIC: u64 = 0x1_0000_0000;

const RES_METADATA: u8 = 0x02;
const RES_COMPRESSED: u8 = 0x04;
const RES_SPANNED: u8 = 0x08;
const RES_SOLID: u8 = 0x10;

/// Parts a split set may have (the part number is 16 bits; real sets have a handful).
const MAX_PARTS: u16 = 1024;

/// Whether `head` starts like a WIM (or ESD) file.
#[must_use]
pub fn sniff(head: &[u8]) -> bool {
    head.starts_with(b"MSWIM\0\0\0")
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Codec {
    None,
    Xpress,
    Lzx,
    Lzms,
}

impl Codec {
    fn name(self) -> &'static str {
        match self {
            Self::None => "Stored",
            Self::Xpress => "XPRESS",
            Self::Lzx => "LZX",
            Self::Lzms => "LZMS",
        }
    }
}

#[derive(Debug, Clone, Copy)]
struct Res {
    stored: u64,
    flags: u8,
    offset: u64,
    size: u64,
    /// Index of the part of a split set holding it (0: the first, or only, file).
    part: usize,
}

impl Res {
    fn parse(b: &[u8]) -> Self {
        let mut stored = [0u8; 8];
        stored[..7].copy_from_slice(&b[0..7]);
        Self {
            stored: u64::from_le_bytes(stored),
            flags: b[7],
            offset: u64::from_le_bytes(b[8..16].try_into().expect("8 bytes")),
            size: u64::from_le_bytes(b[16..24].try_into().expect("8 bytes")),
            part: 0,
        }
    }
}

/// Streams by SHA-1.
type Blobs = HashMap<[u8; 20], Loc>;

/// Where a stream's bytes are.
#[derive(Debug, Clone, Copy)]
enum Loc {
    /// A resource of its own.
    Res(Res),
    /// A range of a solid resource's uncompressed data.
    Solid {
        solid: usize,
        offset: u64,
        size: u64,
    },
}

impl Loc {
    fn size(self) -> u64 {
        match self {
            Self::Res(r) => r.size,
            Self::Solid { size, .. } => size,
        }
    }

    fn packed(self) -> u64 {
        match self {
            Self::Res(r) => r.stored,
            Self::Solid { .. } => 0,
        }
    }
}

#[derive(Debug, Clone)]
pub struct Meta {
    /// The stream's location and SHA-1 (`None` for empty files).
    stream: Option<(Loc, [u8; 20])>,
    /// The stream's hash is not in the blob table: reading fails.
    missing: bool,
    /// A symlink whose data is its target (7-Zip's POSIX symlinks), not reparse data.
    posix_link: bool,
}

impl Meta {
    fn solid(&self) -> Option<(usize, u64, u64)> {
        match self.stream {
            Some((
                Loc::Solid {
                    solid,
                    offset,
                    size,
                },
                _,
            )) => Some((solid, offset, size)),
            _ => None,
        }
    }
}

#[derive(Debug)]
pub struct Wim {
    codec: Codec,
    chunk: u64,
    solids: Vec<Chunks>,
    /// Every part of a split set, the first included; just the file otherwise.
    parts: Vec<BlobReader>,
    /// Their lengths.
    lens: Vec<u64>,
    /// The part number in the first part's header.
    part: u16,
}

fn bad(what: impl std::fmt::Display) -> Error {
    Error::corrupt(NAME, what)
}

fn le16(b: &[u8], at: usize) -> Result<u16> {
    at.checked_add(2)
        .and_then(|end| b.get(at..end))
        .map(|s| u16::from_le_bytes([s[0], s[1]]))
        .ok_or_else(|| bad("truncated metadata"))
}

fn le32(b: &[u8], at: usize) -> Result<u32> {
    at.checked_add(4)
        .and_then(|end| b.get(at..end))
        .map(|s| u32::from_le_bytes(s.try_into().expect("4 bytes")))
        .ok_or_else(|| bad("truncated metadata"))
}

fn le64(b: &[u8], at: usize) -> Result<u64> {
    at.checked_add(8)
        .and_then(|end| b.get(at..end))
        .map(|s| u64::from_le_bytes(s.try_into().expect("8 bytes")))
        .ok_or_else(|| bad("truncated metadata"))
}

/// `p` moved past an entry of `len` bytes, rounded up to the 8-byte alignment entries keep;
/// `None` when that overflows (lengths are untrusted).
fn skip(p: usize, len: u64) -> Option<usize> {
    p.checked_add(usize::try_from(len.div_ceil(8).checked_mul(8)?).ok()?)
}

fn fits(res: Res, total: u64) -> bool {
    res.offset
        .checked_add(res.stored)
        .is_some_and(|end| end <= total)
}

/// The part number and part count of a WIM header (`head` holds at least 44 bytes).
#[must_use]
pub fn part_of(head: &[u8]) -> Option<(u16, u16)> {
    if !sniff(head) || head.len() < 44 {
        return None;
    }
    Some((
        u16::from_le_bytes([head[40], head[41]]),
        u16::from_le_bytes([head[42], head[43]]),
    ))
}

/// The other parts of the split set whose first part is `first` (its header in `head`):
/// `x2.swm`, `x3.swm` ... as `imagex /split` names them, or else `x.swm2` ...; `None` when
/// `first` is not the first part of a split set.
#[must_use]
pub fn part_paths(first: &Path, head: &[u8]) -> Option<Vec<PathBuf>> {
    let (1, total @ 2..=MAX_PARTS) = part_of(head)? else {
        return None;
    };
    let name = first.file_name()?.to_string_lossy().into_owned();
    let (stem, ext) = match name.rsplit_once('.') {
        Some((stem, ext)) if !stem.is_empty() => (stem.to_owned(), format!(".{ext}")),
        _ => (name.clone(), String::new()),
    };
    Some(
        (2..=total)
            .map(|n| {
                let usual = first.with_file_name(format!("{stem}{n}{ext}"));
                let other = first.with_file_name(format!("{name}{n}"));
                if !usual.exists() && other.exists() {
                    other
                } else {
                    usual
                }
            })
            .collect(),
    )
}

pub fn open(src: BlobReader) -> Result<MemberIndex<Wim>> {
    open_split(src, Vec::new())
}

/// Opens a WIM; for a split set, `src` is its first part and `rest` the others in order.
pub fn open_split(src: BlobReader, rest: Vec<BlobReader>) -> Result<MemberIndex<Wim>> {
    let total = blob_len(&src)?;
    let h = read_at(&src, 0, 208, NAME)?;
    if !sniff(&h) {
        return Err(bad("not a WIM file"));
    }
    let version = le32(&h, 12)?;
    let flags = le32(&h, 16)?;
    let codec = if flags & 0x2 == 0 {
        Codec::None
    } else if flags & 0x2_0000 != 0 {
        Codec::Xpress
    } else if flags & 0x4_0000 != 0 {
        Codec::Lzx
    } else if flags & 0x8_0000 != 0 {
        Codec::Lzms
    } else {
        return Err(Error::Unsupported("WIM compression type".into()));
    };
    let chunk = match u64::from(le32(&h, 20)?) {
        0 => 32_768,
        c if c > MAX_CHUNK => return Err(bad("chunk size too large")),
        c => c,
    };
    let part = le16(&h, 40)?;
    let parts = le16(&h, 42)?;
    let mut wim = Wim {
        codec,
        chunk,
        solids: Vec::new(),
        parts: vec![src.clone()],
        lens: vec![total],
        part,
    };
    if parts != 1 {
        wim.join_parts(&h, parts, rest)?;
    }
    let image_count = le32(&h, 44)?;
    if version == VERSION_SOLID {
        // wimlib refuses these too: the blob table is encrypted, with keys Microsoft hands
        // out only through Windows Update metadata.
        let xml = Res::parse(&h[72..96]);
        if xml.size <= MAX_XML
            && fits(xml, total)
            && let Ok(text) = wim.resource(&src, xml)
            && contains_utf16(&text, "<ENCRYPTED")
        {
            return Err(Error::Invalid(
                "encrypted ESD: key not available (Microsoft publishes ESD keys only in \
                 Windows Update metadata)"
                    .into(),
            ));
        }
    }
    let mut blobs = Blobs::new();
    let mut images = Vec::new();
    for at in 0..wim.parts.len() {
        let src = wim.parts[at].clone();
        let h = if at == 0 {
            h.clone()
        } else {
            read_at(&src, 0, 208, NAME)?
        };
        let table = Res::parse(&h[48..72]);
        if !fits(table, wim.lens[at]) || table.size % 50 != 0 || table.size > MAX_METADATA {
            return Err(bad("bad blob table"));
        }
        let raw_table = wim.resource(&src, table)?;
        let found = wim.blob_table(&src, &raw_table, version, at, &mut blobs)?;
        // Images come from the first part (the others carry no metadata).
        if at == 0 {
            images = found;
        }
    }
    if images.len() != image_count as usize {
        return Err(bad("image count does not match the metadata resources"));
    }
    let mut members = Vec::new();
    for (i, image) in images.iter().enumerate() {
        if image.size > MAX_METADATA {
            return Err(bad("metadata resource too large"));
        }
        let meta = wim.resource(&src, *image)?;
        let prefix = if images.len() > 1 {
            (i + 1).to_string()
        } else {
            String::new()
        };
        Walk {
            meta: &meta,
            blobs: &blobs,
            members: &mut members,
            links: HashMap::new(),
            seen: HashSet::new(),
        }
        .image(&prefix)?;
    }
    wim.resolve_links(&src, &mut members);
    if !wim.solids.is_empty() {
        members = solid_order(members);
    }
    Ok(MemberIndex::new(wim, members, src))
}

fn contains_utf16(data: &[u8], needle: &str) -> bool {
    let pattern: Vec<u8> = needle.encode_utf16().flat_map(u16::to_le_bytes).collect();
    data.windows(pattern.len()).any(|w| w == pattern)
}

/// Puts the members stored in solid resources after the rest, in resource order, and
/// hard links (which may point at them) last.
fn solid_order(members: Vec<Member<Meta>>) -> Vec<Member<Meta>> {
    let (mut solid, rest): (Vec<_>, Vec<_>) = members
        .into_iter()
        .partition(|m| m.kind == EntryKind::File && m.meta.solid().is_some());
    let (links, mut out): (Vec<_>, Vec<_>) = rest
        .into_iter()
        .partition(|m| matches!(m.kind, EntryKind::Hardlink(_)));
    solid.sort_by_key(|m| m.meta.solid().map(|(s, o, _)| (s, o)));
    out.extend(solid);
    out.extend(links);
    out
}

struct Walk<'a> {
    meta: &'a [u8],
    blobs: &'a HashMap<[u8; 20], Loc>,
    members: &'a mut Vec<Member<Meta>>,
    /// Hard-link group id to the first path seen.
    links: HashMap<u64, String>,
    seen: HashSet<u64>,
}

impl Walk<'_> {
    fn image(&mut self, prefix: &str) -> Result<()> {
        let security = u64::from(le32(self.meta, 0)?);
        let root = security.div_ceil(8) * 8;
        let root = usize::try_from(root).map_err(|_| bad("bad security data"))?;
        let subdir = le64(self.meta, root + 16)?;
        if !prefix.is_empty() {
            let mut m = Member::new(
                prefix.to_owned(),
                EntryKind::Dir,
                Meta {
                    stream: None,
                    missing: false,
                    posix_link: false,
                },
            );
            m.mtime = time::filetime(le64(self.meta, root + 56)?);
            self.members.push(m);
        }
        self.dir(subdir, prefix, 0)
    }

    fn stream(&self, hash: [u8; 20]) -> Result<Option<(Loc, [u8; 20])>> {
        if hash == [0; 20] {
            return Ok(None);
        }
        self.blobs
            .get(&hash)
            .map(|&r| Some((r, hash)))
            .ok_or_else(|| bad("stream missing from the blob table"))
    }

    fn dir(&mut self, offset: u64, prefix: &str, depth: usize) -> Result<()> {
        if offset == 0 {
            return Ok(());
        }
        if depth > MAX_DEPTH || !self.seen.insert(offset) {
            return Err(bad("directory tree loops or is too deep"));
        }
        let mut p = usize::try_from(offset).map_err(|_| bad("bad directory offset"))?;
        loop {
            let len = le64(self.meta, p)?;
            if len <= 8 {
                return Ok(());
            }
            if self.members.len() >= MAX_MEMBERS {
                return Err(bad("too many entries"));
            }
            let d = self
                .meta
                .get(p..p.saturating_add(usize::try_from(len).unwrap_or(usize::MAX)))
                .ok_or_else(|| bad("entry runs past the metadata"))?;
            if d.len() < 102 {
                return Err(bad("entry too short"));
            }
            let attributes = le32(d, 8)?;
            let subdir = le64(d, 16)?;
            let mtime = time::filetime(le64(d, 56)?);
            let mut hash: [u8; 20] = d[64..84].try_into().expect("20 bytes");
            let link_group = le64(d, 88)?;
            let reparse_tag = le32(d, 88)?;
            let extra = le16(d, 96)?;
            let name_len = usize::from(le16(d, 100)?);
            let name: Vec<u16> = d
                .get(102..102 + name_len)
                .ok_or_else(|| bad("name runs past the entry"))?
                .as_chunks::<2>()
                .0
                .iter()
                .map(|c| u16::from_le_bytes([c[0], c[1]]))
                .collect();
            let name = String::from_utf16_lossy(&name);
            p = skip(p, len).ok_or_else(|| bad("bad entry length"))?;
            // Named and unnamed streams follow; the unnamed one (if listed) is the data.
            for _ in 0..extra {
                let slen = le64(self.meta, p)?;
                let entry = self
                    .meta
                    .get(p..p + 38)
                    .ok_or_else(|| bad("stream entry runs past the metadata"))?;
                if le16(entry, 36)? == 0 {
                    hash = entry[16..36].try_into().expect("20 bytes");
                }
                p = skip(p, slen.max(8)).ok_or_else(|| bad("bad stream entry length"))?;
            }
            let path = if prefix.is_empty() {
                name.clone()
            } else {
                format!("{prefix}/{name}")
            };
            let is_dir = attributes & 0x10 != 0;
            let reparse = attributes & 0x400 != 0;
            let mut kind = if is_dir && !reparse {
                EntryKind::Dir
            } else {
                EntryKind::File
            };
            let found = self.stream(hash);
            let mut meta = Meta {
                missing: found.is_err(),
                stream: found.unwrap_or(None),
                posix_link: false,
            };
            // 7-Zip keeps a POSIX mode in the high half (with 0x8000); a symlink's data is
            // its target.
            if !reparse && attributes & 0x8000 != 0 && (attributes >> 16) & 0o170_000 == 0o120_000 {
                kind = EntryKind::Symlink(String::new());
                meta.posix_link = true;
            } else if reparse {
                // Symlinks (0xA000000C) and junctions (0xA0000003); other reparse points
                // (deduplication, cloud placeholders) are left as empty files.
                if matches!(reparse_tag, 0xa000_000c | 0xa000_0003) {
                    kind = EntryKind::Symlink(String::new());
                } else {
                    meta.stream = None;
                }
            } else if !is_dir && link_group != 0 {
                if let Some(first) = self.links.get(&link_group) {
                    kind = EntryKind::Hardlink(ArchivePath::new(first)?);
                    meta.stream = None;
                } else {
                    self.links.insert(link_group, path.clone());
                }
            }
            let size = meta.stream.map_or(0, |(l, _)| l.size());
            let mut m = Member::new(path.clone(), kind, meta);
            m.mtime = mtime;
            if m.kind == EntryKind::File {
                m.size = size;
                m.packed = m.meta.stream.map_or(0, |(l, _)| l.packed());
            }
            self.members.push(m);
            if is_dir && !reparse {
                self.dir(subdir, &path, depth + 1)?;
            }
        }
    }
}

impl Wim {
    /// Checks the other parts of a split set against the first one's header `h` and keeps
    /// them.
    fn join_parts(&mut self, h: &[u8], parts: u16, rest: Vec<BlobReader>) -> Result<()> {
        if self.part != 1 || parts == 0 || parts > MAX_PARTS {
            return Err(Error::Invalid(format!(
                "this is part {} of a split WIM set of {parts}: open the first part",
                self.part
            )));
        }
        if rest.len() + 1 != usize::from(parts) {
            return Err(Error::Invalid(format!(
                "split WIM set of {parts} parts: {} found next to the first",
                rest.len()
            )));
        }
        for (i, src) in rest.into_iter().enumerate() {
            let number = i + 2;
            let p = read_at(&src, 0, 208, NAME)?;
            if !sniff(&p)
                || p[24..40] != h[24..40]
                || usize::from(le16(&p, 40)?) != number
                || le16(&p, 42)? != parts
            {
                return Err(bad(format!(
                    "part {number} does not belong to this split set"
                )));
            }
            if p[16..24] != h[16..24] {
                return Err(bad(format!("part {number} is compressed differently")));
            }
            self.lens.push(blob_len(&src)?);
            self.parts.push(src);
        }
        Ok(())
    }

    /// Which part (an index into `parts`) a blob-table entry's part number names.
    fn part_index(&self, number: u16) -> Option<usize> {
        if self.parts.len() == 1 {
            return (number == self.part).then_some(0);
        }
        let i = usize::from(number).checked_sub(1)?;
        (i < self.parts.len()).then_some(i)
    }

    /// The file a resource is in.
    fn src_of<'s>(&'s self, src: &'s BlobReader, res: Res) -> &'s BlobReader {
        if res.part == 0 {
            src
        } else {
            &self.parts[res.part]
        }
    }

    /// Reads the blob table of part `at` into `blobs` (streams by hash, wherever they
    /// are); returns the images' metadata resources it lists.
    fn blob_table(
        &mut self,
        src: &BlobReader,
        raw: &[u8],
        version: u32,
        at: usize,
        blobs: &mut Blobs,
    ) -> Result<Vec<Res>> {
        let total = self.lens[at];
        let entries = raw.as_chunks::<50>().0;
        let mut images = Vec::new();
        let mut i = 0;
        while i < entries.len() {
            let mut res = Res::parse(&entries[i][0..24]);
            if version != VERSION_SOLID {
                res.flags &= !RES_SOLID;
            }
            if res.flags & RES_SOLID != 0 {
                if self.parts.len() > 1 {
                    return Err(Error::Unsupported(
                        "solid resources in split WIM sets".into(),
                    ));
                }
                let end = (i..entries.len())
                    .find(|&j| entries[j][7] & RES_SOLID == 0)
                    .unwrap_or(entries.len());
                self.solid_run(src, total, &entries[i..end], blobs)?;
                i = end;
                continue;
            }
            let e = &entries[i];
            i += 1;
            let hash: [u8; 20] = e[30..50].try_into().expect("20 bytes");
            let number = u16::from_le_bytes([e[24], e[25]]);
            if res.flags & RES_METADATA != 0 {
                if !fits(res, total) {
                    return Err(bad("blob runs past the end of the file"));
                }
                images.push(res);
                continue;
            }
            // In a split set, an entry may name another part (the first part's table
            // can list them all).
            let Some(part) = self.part_index(number) else {
                continue;
            };
            res.part = part;
            if !fits(res, self.lens[part]) {
                return Err(bad("blob runs past the end of the file"));
            }
            blobs.entry(hash).or_insert(Loc::Res(res));
        }
        Ok(images)
    }

    /// A whole (small) resource: the blob table, XML data or an image's metadata.
    fn resource(&self, src: &BlobReader, res: Res) -> Result<Vec<u8>> {
        let mut out = Vec::new();
        ChunkReader::new(src, Cow::Owned(self.chunks(src, res)?), 0, res.size)
            .take(res.size + 1)
            .read_to_end(&mut out)?;
        if out.len() as u64 != res.size {
            return Err(bad("resource has the wrong size"));
        }
        Ok(out)
    }

    /// The chunk layout of a resource of its own.
    fn chunks(&self, src: &BlobReader, res: Res) -> Result<Chunks> {
        if res.flags & RES_SOLID != 0 {
            return Err(Error::Unsupported("solid WIM metadata".into()));
        }
        if res.flags & RES_SPANNED != 0 {
            return Err(Error::Unsupported("WIM resources spanning parts".into()));
        }
        if res.flags & RES_COMPRESSED == 0 || self.codec == Codec::None {
            if res.stored != res.size {
                return Err(bad("stored resource sizes differ"));
            }
            return Ok(Chunks {
                codec: Codec::None,
                chunk: RAW_PIECE,
                size: res.size,
                offsets: Vec::new(),
                base: res.offset,
            });
        }
        let chunks = res.size.div_ceil(self.chunk);
        let width: u64 = if res.size > u64::from(u32::MAX) { 8 } else { 4 };
        let table_len = chunks
            .saturating_sub(1)
            .checked_mul(width)
            .filter(|&t| t <= res.stored)
            .ok_or_else(|| bad("chunk table larger than the resource"))?;
        let table = read_at(src, res.offset, table_len as usize, NAME)?;
        let base = res.offset + table_len;
        let mut offsets = Vec::with_capacity(table.len() / width as usize + 2);
        offsets.push(base);
        for e in table.chunks_exact(width as usize) {
            let off = if width == 8 {
                u64::from_le_bytes(e.try_into().expect("8 bytes"))
            } else {
                u64::from(u32::from_le_bytes(e.try_into().expect("4 bytes")))
            };
            offsets.push(
                base.checked_add(off)
                    .ok_or_else(|| bad("bad chunk table"))?,
            );
        }
        offsets.push(res.offset + res.stored);
        if offsets.windows(2).any(|w| w[0] > w[1]) {
            return Err(bad("chunk table out of order"));
        }
        Ok(Chunks {
            codec: self.codec,
            chunk: self.chunk,
            size: res.size,
            offsets,
            base,
        })
    }

    /// Reads one run of blob-table entries flagged solid: resource entries (their
    /// uncompressed size field holds a magic number) and blob entries, whose offsets count
    /// through the run's resources one after the other.
    fn solid_run(
        &mut self,
        src: &BlobReader,
        total: u64,
        entries: &[[u8; 50]],
        blobs: &mut HashMap<[u8; 20], Loc>,
    ) -> Result<()> {
        let mut resources = Vec::new();
        for e in entries {
            let res = Res::parse(&e[0..24]);
            if res.size == SOLID_MAGIC {
                if !fits(res, total) {
                    return Err(bad("solid resource runs past the end of the file"));
                }
                let chunks = solid_chunks(src, res)?;
                resources.push((self.solids.len(), chunks.size));
                self.solids.push(chunks);
            }
        }
        for e in entries {
            let res = Res::parse(&e[0..24]);
            let hash: [u8; 20] = e[30..50].try_into().expect("20 bytes");
            if res.size == SOLID_MAGIC
                || hash == [0; 20]
                || res.stored == 0
                || self.part_index(u16::from_le_bytes([e[24], e[25]])) != Some(0)
            {
                continue;
            }
            if res.flags & RES_METADATA != 0 {
                return Err(Error::Unsupported("solid WIM metadata".into()));
            }
            let (size, mut offset) = (res.stored, res.offset);
            let mut loc = None;
            for &(solid, len) in &resources {
                if offset.checked_add(size).is_some_and(|end| end <= len) {
                    loc = Some(Loc::Solid {
                        solid,
                        offset,
                        size,
                    });
                    break;
                }
                match offset.checked_sub(len) {
                    Some(o) => offset = o,
                    None => break,
                }
            }
            let loc = loc.ok_or_else(|| bad("blob outside its solid resources"))?;
            blobs.entry(hash).or_insert(loc);
        }
        Ok(())
    }

    /// Resolves symlink targets from their reparse data, reading solid streams in order so
    /// that each chunk is decoded once.
    fn resolve_links(&self, src: &BlobReader, members: &mut [Member<Meta>]) {
        let mut links: Vec<usize> = (0..members.len())
            .filter(|&i| members[i].kind == EntryKind::Symlink(String::new()))
            .collect();
        links.sort_by_key(|&i| members[i].meta.solid().map(|(s, o, _)| (s, o)));
        let mut reader: Option<ChunkReader> = None;
        for i in links {
            let m = &mut members[i];
            let target = self
                .stream(src, &m.meta, &mut reader)
                .and_then(|mut r| {
                    let mut data = Vec::new();
                    r.read_to_end(&mut data)?;
                    Ok(data)
                })
                .ok()
                .and_then(|data| {
                    if m.meta.posix_link {
                        String::from_utf8(data).ok().filter(|t| !t.is_empty())
                    } else {
                        reparse_target(&data, true).or_else(|| reparse_target(&data, false))
                    }
                });
            m.kind = target.map_or(EntryKind::Special, EntryKind::Symlink);
            m.size = 0;
            m.meta.stream = None;
        }
    }

    /// A checked reader for a member's stream, reusing `reader` (and its decoded chunk)
    /// for streams in the same solid resource.
    fn stream<'r, 'a: 'r>(
        &'a self,
        src: &BlobReader,
        meta: &Meta,
        reader: &'r mut Option<ChunkReader<'a>>,
    ) -> Result<Hashed<&'r mut ChunkReader<'a>>> {
        if meta.missing {
            return Err(bad("stream missing from the blob table"));
        }
        let (loc, hash) = meta.stream.ok_or_else(|| bad("no stream"))?;
        let r = match loc {
            Loc::Res(res) => {
                let src = self.src_of(src, res);
                reader.insert(ChunkReader::new(
                    src,
                    Cow::Owned(self.chunks(src, res)?),
                    0,
                    res.size,
                ))
            }
            Loc::Solid {
                solid,
                offset,
                size,
            } => {
                let chunks = &self.solids[solid];
                let r = match reader {
                    Some(r) if r.solid == Some(solid) => r,
                    _ => {
                        let mut r = ChunkReader::new(src, Cow::Borrowed(chunks), 0, 0);
                        r.solid = Some(solid);
                        reader.insert(r)
                    }
                };
                r.seek(offset, offset + size);
                r
            }
        };
        Ok(Hashed {
            inner: r,
            sha1: Some(Sha1::default()),
            expected: hash,
            left: loc.size(),
        })
    }
}

/// The header of a solid resource (uncompressed size, chunk size, compression format) and
/// its table of compressed chunk sizes.
fn solid_chunks(src: &BlobReader, res: Res) -> Result<Chunks> {
    if res.stored < 16 {
        return Err(bad("solid resource too short"));
    }
    let h = read_at(src, res.offset, 16, NAME)?;
    let size = le64(&h, 0)?;
    let chunk = u64::from(le32(&h, 8)?);
    let codec = match le32(&h, 12)? {
        0 => Codec::None,
        1 => Codec::Xpress,
        2 => Codec::Lzx,
        3 => Codec::Lzms,
        _ => return Err(Error::Unsupported("WIM compression type".into())),
    };
    if !chunk.is_power_of_two() || chunk > MAX_CHUNK {
        return Err(bad("bad solid chunk size"));
    }
    let count = size.div_ceil(chunk);
    let table_len = count
        .checked_mul(4)
        .filter(|&t| t <= res.stored - 16)
        .ok_or_else(|| bad("chunk table larger than the resource"))?;
    let table = read_at(src, res.offset + 16, table_len as usize, NAME)?;
    let base = res.offset + 16 + table_len;
    let mut offsets = Vec::with_capacity(table.len() / 4 + 1);
    let mut at = base;
    offsets.push(at);
    for e in table.as_chunks::<4>().0 {
        at += u64::from(u32::from_le_bytes(*e));
        offsets.push(at);
    }
    if at > res.offset + res.stored {
        return Err(bad("solid chunks run past the resource"));
    }
    Ok(Chunks {
        codec,
        chunk,
        size,
        offsets,
        base,
    })
}

impl Container for Wim {
    type Meta = Meta;

    fn method(&self, member: &Member<Meta>) -> Option<Cow<'static, str>> {
        Some(match member.meta.stream {
            Some((Loc::Solid { solid, .. }, _)) => {
                format!("{} solid", self.solids[solid].codec.name()).into()
            }
            Some((Loc::Res(r), _)) if r.flags & RES_COMPRESSED == 0 => "Stored".into(),
            _ => self.codec.name().into(),
        })
    }

    fn open<'a>(
        &'a self,
        src: &BlobReader,
        member: &'a Member<Meta>,
    ) -> Result<Box<dyn Read + Send + 'a>> {
        if member.meta.stream.is_none() && !member.meta.missing {
            return Ok(Box::new(io::empty()));
        }
        let mut reader = None;
        let hashed = self.stream(src, &member.meta, &mut reader)?;
        let (sha1, expected, left) = (hashed.sha1, hashed.expected, hashed.left);
        Ok(Box::new(Hashed {
            inner: reader.expect("set by stream"),
            sha1,
            expected,
            left,
        }))
    }

    /// Each solid file joins the run before it when they share a chunk; everything else
    /// is on its own.
    fn runs(&self, members: &[Member<Meta>]) -> Option<Vec<Range<usize>>> {
        if self.solids.is_empty() {
            return None;
        }
        let mut runs: Vec<Range<usize>> = Vec::new();
        let mut last: Option<(usize, u64)> = None;
        for (i, m) in members.iter().enumerate() {
            let solid = m.meta.solid().filter(|_| m.kind == EntryKind::File);
            let Some((s, offset, size)) = solid else {
                runs.push(i..i + 1);
                last = None;
                continue;
            };
            let chunk = self.solids[s].chunk;
            let (first, end) = (offset / chunk, (offset + size.max(1) - 1) / chunk);
            match (&mut last, runs.last_mut()) {
                (Some((ls, lend)), Some(run)) if *ls == s && first <= *lend => {
                    run.end = i + 1;
                    *lend = (*lend).max(end);
                }
                _ => {
                    runs.push(i..i + 1);
                    last = Some((s, end));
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
        let mut reader = None;
        for i in run {
            let member = &members[i];
            let entry = member.entry();
            // Unsafe names are skipped inside runs; readers find them through `entry`.
            if entry.as_ref().is_err_and(Error::is_unsafe_name) {
                continue;
            }
            let entry = entry?;
            if entry.kind == EntryKind::File && member.meta.solid().is_some() {
                let mut data = self.stream(src, &member.meta, &mut reader)?;
                visitor(i, entry, &mut data)?;
            } else if entry.kind == EntryKind::File {
                visitor(i, entry, &mut self.open(src, member)?)?;
            } else {
                visitor(i, entry, &mut io::empty())?;
            }
        }
        Ok(())
    }
}

/// Reparse data for a symlink or junction: the substitute or print name, as a path.
fn reparse_target(data: &[u8], tag: bool) -> Option<String> {
    let w = |at: usize| {
        data.get(at..at + 2)
            .map(|s| usize::from(u16::from_le_bytes([s[0], s[1]])))
    };
    // wimlib stores the reparse buffer without its 8-byte header.
    let (sub_off, sub_len, print_off, print_len) = (w(0)?, w(2)?, w(4)?, w(6)?);
    let base = if tag { 12 } else { 8 };
    let pick = |off: usize, len: usize| {
        let units: Vec<u16> = data
            .get(base + off..base + off + len)?
            .as_chunks::<2>()
            .0
            .iter()
            .map(|c| u16::from_le_bytes([c[0], c[1]]))
            .collect();
        Some(String::from_utf16_lossy(&units))
    };
    let target = pick(print_off, print_len)
        .filter(|s| !s.is_empty())
        .or_else(|| pick(sub_off, sub_len))?;
    Some(target.replace('\\', "/"))
}

struct Hashed<R> {
    inner: R,
    sha1: Option<Sha1>,
    expected: [u8; 20],
    left: u64,
}

impl<R: Read> Read for Hashed<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let n = self.inner.read(buf)?;
        self.left = self.left.saturating_sub(n as u64);
        if n > 0 {
            if let Some(h) = &mut self.sha1 {
                h.update(&buf[..n]);
            }
        } else if !buf.is_empty() {
            if self.left > 0 {
                return Err(bad("stream is truncated").into());
            }
            if let Some(h) = self.sha1.take()
                && h.finish() != self.expected
            {
                return Err(bad("stream SHA-1 mismatch").into());
            }
        }
        Ok(n)
    }
}

/// A resource's chunk layout.
#[derive(Debug, Clone)]
struct Chunks {
    codec: Codec,
    /// Uncompressed bytes per chunk (all but the last).
    chunk: u64,
    /// Uncompressed size.
    size: u64,
    /// File offsets where each chunk starts, then where the last ends; empty for stored
    /// data, which starts at `base`.
    offsets: Vec<u64>,
    base: u64,
}

impl Chunks {
    fn decode(&self, src: &BlobReader, index: u64) -> Result<Vec<u8>> {
        let start = index * self.chunk;
        let size = usize::try_from((self.size - start).min(self.chunk))
            .map_err(|_| bad("chunk too large"))?;
        if self.offsets.is_empty() {
            return read_at(src, self.base + start, size, NAME);
        }
        let i = usize::try_from(index).map_err(|_| bad("bad chunk index"))?;
        let (from, to) = (self.offsets[i], self.offsets[i + 1]);
        let packed = usize::try_from(to - from).map_err(|_| bad("chunk too large"))?;
        // As wimlib: a chunk never grows, and one stored as is has the same size.
        if packed == 0 || packed > size {
            return Err(bad("bad compressed chunk size"));
        }
        let data = read_at(src, from, packed, NAME)?;
        let out = if packed == size {
            data
        } else {
            decode_chunk(self.codec, &data, size)?
        };
        if out.len() != size {
            return Err(bad("chunk decodes to the wrong size"));
        }
        Ok(out)
    }
}

/// A range of a resource's uncompressed bytes, decoding a chunk at a time and keeping the
/// last one for the next range.
struct ChunkReader<'a> {
    src: BlobReader,
    chunks: Cow<'a, Chunks>,
    /// The solid resource this reads, if any.
    solid: Option<usize>,
    cached: Option<(u64, Vec<u8>)>,
    pos: u64,
    end: u64,
}

impl<'a> ChunkReader<'a> {
    fn new(src: &BlobReader, chunks: Cow<'a, Chunks>, pos: u64, end: u64) -> Self {
        Self {
            src: src.clone(),
            chunks,
            solid: None,
            cached: None,
            pos,
            end,
        }
    }

    fn seek(&mut self, pos: u64, end: u64) {
        self.pos = pos;
        self.end = end;
    }
}

impl Read for ChunkReader<'_> {
    fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
        let end = self.end.min(self.chunks.size);
        if self.pos >= end || out.is_empty() {
            return Ok(0);
        }
        let index = self.pos / self.chunks.chunk;
        if self.cached.as_ref().is_none_or(|(i, _)| *i != index) {
            self.cached = None;
            self.cached = Some((index, self.chunks.decode(&self.src, index)?));
        }
        let buf = &self.cached.as_ref().expect("just decoded").1;
        let at = usize::try_from(self.pos - index * self.chunks.chunk).unwrap_or(usize::MAX);
        let avail = buf.get(at..).unwrap_or_default();
        let left = usize::try_from(end - self.pos).unwrap_or(usize::MAX);
        let n = out.len().min(avail.len()).min(left);
        out[..n].copy_from_slice(&avail[..n]);
        self.pos += n as u64;
        Ok(n)
    }
}

fn decode_chunk(codec: Codec, data: &[u8], size: usize) -> Result<Vec<u8>> {
    use compcol::Algorithm;
    let mut out = Vec::with_capacity(size.min(PREALLOC));
    match codec {
        Codec::Xpress => {
            // compcol frames XPRESS Huffman with the output length up front.
            let mut framed = u32::try_from(size)
                .map_err(|_| bad("chunk too large"))?
                .to_le_bytes()
                .to_vec();
            framed.extend_from_slice(data);
            let decoder = compcol::xpress_huffman::XpressHuffman::decoder();
            baler_format_legacy::CodecReader::new(decoder, &framed[..], NAME)
                .take(size as u64 + 1)
                .read_to_end(&mut out)?;
        }
        Codec::Lzx => {
            let decoder = compcol::lzx::Decoder::new_wim_chunk(size).map_err(bad)?;
            baler_format_legacy::CodecReader::new(decoder, data, NAME)
                .take(size as u64 + 1)
                .read_to_end(&mut out)?;
        }
        Codec::Lzms => out = lzms::decompress(data, size).map_err(bad)?,
        Codec::None => return Err(bad("stored chunk has the wrong size")),
    }
    Ok(out)
}
