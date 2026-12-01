//! Blizzard MPQ archives (format versions 1 to 4): the encrypted hash and block tables (with
//! v2's high offset words, v4's compressed tables, and v3/v4 HET/BET tables where the classic
//! ones are missing), names from `(listfile)`, sector-wise zlib, bzip2, LZMA, PKWARE DCL,
//! sparse, Huffman and ADPCM data, encrypted files (keys from the name, or recovered from the
//! sector offset table), sector checksums and the CRC32/MD5/time records of `(attributes)`.
//! Encryption needs no password: it is undone transparently and only shown in the method.
//!
//! Members whose name is not in `(listfile)` are listed as `FileNNNNNNNN.xxx` (block index),
//! as `StormLib` does. Patch files (incremental updates of another archive, `PTCH` with
//! `COPY` or `BSD0` data, see `patch.rs`) are applied over the base archives given to
//! [`open_with_bases`], as `StormLib`'s patch chains do; without a base they are listed but
//! not extracted. [`open_at`] also finds the base chain beside an archive on disk by the
//! games' naming (see `chain.rs`). A delete marker in a patch archive hides the file of the
//! archives below it. Table layouts follow binid's `mpq.rs` (same author, MIT OR Apache-2.0).

mod adpcm;
mod chain;
mod crypt;
mod decode;
mod explode;
mod het;
mod huffman;
mod patch;

use std::{
    borrow::Cow,
    collections::{HashMap, HashSet},
    io::{self, Read},
    path::{Path, PathBuf},
    sync::OnceLock,
};

use baler_core::{
    EntryKind, Error, Result,
    io::{Blob, BlobReader},
};
use baler_format_legacy::{
    Container, Member, MemberIndex,
    digest::Md5,
    index::{blob_len, read_at, read_upto, section},
    time,
};

pub(crate) const NAME: &str = "MPQ";

const IMPLODE: u32 = 0x0000_0100;
const COMPRESS: u32 = 0x0000_0200;
const ENCRYPTED: u32 = 0x0001_0000;
const FIX_KEY: u32 = 0x0002_0000;
const PATCH_FILE: u32 = 0x0010_0000;
const SINGLE_UNIT: u32 = 0x0100_0000;
const DELETE_MARKER: u32 = 0x0200_0000;
const SECTOR_CRC: u32 = 0x0400_0000;
const EXISTS: u32 = 0x8000_0000;

/// How far into a file to look for an archive header (at 512-byte steps).
const SCAN_LIMIT: u64 = 64 << 20;
/// Largest sector size accepted (`512 << 15`).
const MAX_SECTOR_SHIFT: u16 = 15;
/// Largest single-unit file decoded in memory.
const MAX_SINGLE_UNIT: u64 = 512 << 20;
/// Largest table entry count taken from a compressed (v4) table.
const MAX_PACKED_TABLE_ENTRIES: u64 = 1 << 22;
const MAX_LISTFILE: u64 = 64 << 20;

const SPECIAL_NAMES: [&str; 5] = [
    "(listfile)",
    "(attributes)",
    "(signature)",
    "(user data)",
    "(patch_metadata)",
];

/// Whether `head` starts with an MPQ header (`MPQ\x1a`) or user-data header (`MPQ\x1b`).
#[must_use]
pub fn sniff(head: &[u8]) -> bool {
    head.starts_with(b"MPQ\x1a") || head.starts_with(b"MPQ\x1b")
}

fn bad(what: impl std::fmt::Display) -> Error {
    Error::corrupt(NAME, what)
}

fn le16(b: &[u8], at: usize) -> u16 {
    u16::from_le_bytes([b[at], b[at + 1]])
}

fn le32(b: &[u8], at: usize) -> u32 {
    u32::from_le_bytes([b[at], b[at + 1], b[at + 2], b[at + 3]])
}

fn le64(b: &[u8], at: usize) -> u64 {
    u64::from(le32(b, at)) | u64::from(le32(b, at + 4)) << 32
}

#[derive(Debug, Default)]
struct Header {
    sector_shift: u16,
    hash_pos: u64,
    hash_entries: u32,
    /// Bytes the table occupies on disk (v4 only; smaller when compressed).
    hash_disk: Option<u64>,
    block_pos: u64,
    block_entries: u32,
    block_disk: Option<u64>,
    hi_pos: u64,
    het: Option<(u64, Option<u64>)>,
    bet: Option<(u64, Option<u64>)>,
}

/// Finds the archive header: at offset 0 or a multiple of 512, directly or through a
/// user-data header.
fn find_header(src: &BlobReader, total: u64) -> Result<u64> {
    let mut chunk_at = 0u64;
    while chunk_at < total.min(SCAN_LIMIT) {
        let chunk = read_upto(src, chunk_at, 1 << 16)?;
        for at in (0..chunk.len()).step_by(512) {
            let Some(magic) = chunk.get(at..at + 4) else {
                break;
            };
            let pos = chunk_at + at as u64;
            if magic == b"MPQ\x1a" {
                return Ok(pos);
            }
            if magic == b"MPQ\x1b" {
                let ud = read_upto(src, pos, 16)?;
                if ud.len() == 16 {
                    let hdr = pos + u64::from(le32(&ud, 8));
                    if read_upto(src, hdr, 4)? == b"MPQ\x1a" {
                        return Ok(hdr);
                    }
                }
            }
        }
        chunk_at += 1 << 16;
    }
    Err(bad("no MPQ header found"))
}

fn parse_header(src: &BlobReader, base: u64) -> Result<Header> {
    let h = read_upto(src, base, 0xd0)?;
    if h.len() < 32 {
        return Err(bad("truncated header"));
    }
    let header_size = le32(&h, 4) as usize;
    let version = le16(&h, 0x0c);
    let mut hdr = Header {
        sector_shift: le16(&h, 0x0e),
        hash_pos: u64::from(le32(&h, 0x10)),
        block_pos: u64::from(le32(&h, 0x14)),
        hash_entries: le32(&h, 0x18),
        block_entries: le32(&h, 0x1c),
        ..Header::default()
    };
    let has = |len: usize| header_size >= len && h.len() >= len;
    if (1..=3).contains(&version) {
        if !has(0x2c) {
            return Err(bad("header too short for its version"));
        }
        hdr.hi_pos = le64(&h, 0x20);
        hdr.hash_pos |= u64::from(le16(&h, 0x28)) << 32;
        hdr.block_pos |= u64::from(le16(&h, 0x2a)) << 32;
    }
    if (2..=3).contains(&version) && has(0x44) {
        let (het, bet) = (le64(&h, 0x34), le64(&h, 0x3c));
        hdr.het = (het != 0).then_some((het, None));
        hdr.bet = (bet != 0).then_some((bet, None));
    }
    if version == 3 {
        if !has(0xd0) {
            return Err(bad("header too short for its version"));
        }
        hdr.hash_disk = Some(le64(&h, 0x44));
        hdr.block_disk = Some(le64(&h, 0x4c));
        hdr.het = hdr.het.map(|(pos, _)| (pos, Some(le64(&h, 0x5c))));
        hdr.bet = hdr.bet.map(|(pos, _)| (pos, Some(le64(&h, 0x64))));
    }
    if hdr.sector_shift > MAX_SECTOR_SHIFT {
        return Err(Error::Unsupported(format!(
            "MPQ sector size 512 << {}",
            hdr.sector_shift
        )));
    }
    Ok(hdr)
}

/// Reads, decrypts and (for v4) decompresses a table of `entries` records of `width`
/// bytes. Tables cut short by the end of the file keep their whole records, as `StormLib`
/// allows for some protected archives.
fn read_table(
    src: &BlobReader,
    total: u64,
    at: u64,
    entries: u32,
    disk: Option<u64>,
    key: u32,
) -> Result<Vec<u8>> {
    let full = u64::from(entries) * 16;
    if entries == 0 {
        return Ok(Vec::new());
    }
    let stored = disk.unwrap_or(full);
    if at >= total {
        return Err(bad("table starts past the end of the file"));
    }
    if stored < full {
        if u64::from(entries) > MAX_PACKED_TABLE_ENTRIES || stored < 1 {
            return Err(bad("compressed table is too large"));
        }
        let len = usize::try_from(stored).map_err(|_| bad("table too large"))?;
        let mut data = read_at(src, at, len, NAME)?;
        crypt::decrypt(&mut data, key);
        return decode::masked(&data, full as usize);
    }
    let len = full.min(total - at);
    let len = usize::try_from(len - len % 16).map_err(|_| bad("table too large"))?;
    let mut data = read_at(src, at, len, NAME)?;
    crypt::decrypt(&mut data, key);
    Ok(data)
}

#[derive(Debug, Clone, Copy)]
struct Block {
    offset: u64,
    packed: u32,
    size: u32,
    flags: u32,
}

/// How names are hashed to find their slots.
#[derive(Debug, Clone, Copy)]
enum Lookup {
    Classic,
    /// HET hashes of this many bits.
    Het(u32),
}

impl Lookup {
    fn hash(self, name: &str) -> u64 {
        match self {
            Self::Classic => {
                u64::from(crypt::hash(name.as_bytes(), crypt::HASH_NAME_A)) << 32
                    | u64::from(crypt::hash(name.as_bytes(), crypt::HASH_NAME_B))
            }
            Self::Het(bits) => het::name_hash(name, bits),
        }
    }
}

#[derive(Debug, Clone)]
pub struct Meta {
    block: u32,
    /// The name hash of the member's slot.
    hash: u64,
    flags: u32,
    /// Low 32 bits of the block offset (for `FIX_KEY`).
    raw_offset: u32,
    /// The decryption key, when the name is known.
    key: Option<u32>,
    md5: Option<[u8; 16]>,
    method: OnceLock<String>,
}

#[derive(Debug)]
pub struct Mpq {
    src: BlobReader,
    sector_size: u32,
    lookup: Lookup,
    /// Members by name hash.
    by_hash: HashMap<u64, Vec<usize>>,
    /// Name hashes of delete markers: files this patch archive removes from those below.
    deleted: HashSet<u64>,
    /// The archive this one patches (itself possibly patching another), when given.
    base: Option<Box<MemberIndex<Mpq>>>,
    /// Added to the error for a patch file without a base: what was found beside it.
    hint: Option<String>,
}

/// Patch archives chained deeper than this are refused.
const MAX_CHAIN: usize = 64;

/// Opens an MPQ archive. Patch files in it are listed but cannot be extracted.
pub fn open(src: BlobReader) -> Result<MemberIndex<Mpq>> {
    open_one(src, None)
}

/// Opens a patch archive over its base chain: `bases[0]` is the original archive, each later
/// one a patch archive of those before it, and `src` the newest patch. A patch file is
/// applied to the same file (by name, or with leading folders of the patch's name left out,
/// as `StormLib`'s patch prefixes do) as found in the newest base that has it, itself
/// patched as needed. Each patch's MD5s before and after are checked.
pub fn open_with_bases(src: BlobReader, bases: Vec<BlobReader>) -> Result<MemberIndex<Mpq>> {
    if bases.len() > MAX_CHAIN {
        return Err(Error::Invalid(format!(
            "more than {MAX_CHAIN} MPQ base archives"
        )));
    }
    let mut chain: Option<Box<MemberIndex<Mpq>>> = None;
    for base in bases {
        chain = Some(Box::new(open_one(base, chain)?));
    }
    open_one(src, chain)
}

/// An MPQ archive opened from a file, with the base archives it was opened over.
#[derive(Debug)]
pub struct Located {
    pub index: MemberIndex<Mpq>,
    /// The base chain the patch files are applied over, oldest first: the one given, or the
    /// one found beside the archive. Empty when there is none.
    pub bases: Vec<PathBuf>,
    /// For the user: which bases were found beside the archive, or why none were used.
    pub note: Option<String>,
}

/// Opens the MPQ archive at `path` (read through `src`). Given `bases` (oldest first, as
/// for [`open_with_bases`]), it is opened over them. Otherwise, if it holds patch files,
/// its base chain is looked for in the same directory by the naming the games use, and used
/// only if it is unambiguous and the patches' MD5s confirm it; `note` says what was found.
pub fn open_at(src: BlobReader, path: &Path, bases: &[PathBuf]) -> Result<Located> {
    if !bases.is_empty() {
        let readers = bases
            .iter()
            .map(|p| Ok(Blob::from_file(std::fs::File::open(p)?)?.reader()))
            .collect::<Result<Vec<_>>>()?;
        return Ok(Located {
            index: open_with_bases(src, readers)?,
            bases: bases.to_vec(),
            note: None,
        });
    }
    let mut index = open(src.clone())?;
    if !has_patches(&index) {
        return Ok(Located {
            index,
            bases: Vec::new(),
            note: None,
        });
    }
    let name = path.file_name().map_or_else(
        || path.display().to_string(),
        |n| n.to_string_lossy().into_owned(),
    );
    Ok(match chain::discover(path, &src) {
        chain::Found::Chain(bases, patched) => Located {
            note: Some(format!(
                "`{name}` is an MPQ patch archive; its patches are applied over {}, found \
                 beside it (oldest first; --mpq-base overrides)",
                chain::names(&bases)
            )),
            index: *patched,
            bases,
        },
        chain::Found::Nothing => Located {
            index,
            bases: Vec::new(),
            note: None,
        },
        chain::Found::Unresolved { found, why } => {
            let found = chain::names(&found);
            index.container.hint = Some(format!("found beside it but not used ({why}): {found}"));
            Located {
                index,
                bases: Vec::new(),
                note: Some(format!(
                    "`{name}` is an MPQ patch archive, but no base chain beside it was used \
                     ({why}); found: {found}. Give the bases with --mpq-base, oldest first"
                )),
            }
        }
    })
}

/// Whether the archive holds patch files.
fn has_patches(index: &MemberIndex<Mpq>) -> bool {
    index.members.iter().any(|m| m.meta.flags & PATCH_FILE != 0)
}

#[allow(clippy::too_many_lines)] // one pass over header, tables and name resolution
fn open_one(
    src: BlobReader,
    base_chain: Option<Box<MemberIndex<Mpq>>>,
) -> Result<MemberIndex<Mpq>> {
    let total = blob_len(&src)?;
    let base = find_header(&src, total)?;
    let hdr = parse_header(&src, base)?;
    let abs = |pos: u64| {
        base.checked_add(pos)
            .ok_or_else(|| bad("table offset overflows"))
    };

    // The blocks, and (name hash, block) for each name slot in use.
    let (blocks, entries, lookup): (Vec<Block>, Vec<(u64, u32)>, Lookup) =
        if hdr.hash_entries > 0 && hdr.hash_pos != 0 {
            let hashes = read_table(
                &src,
                total,
                abs(hdr.hash_pos)?,
                hdr.hash_entries,
                hdr.hash_disk,
                crypt::hash(b"(hash table)", crypt::HASH_KEY),
            )?;
            let raw = read_table(
                &src,
                total,
                abs(hdr.block_pos)?,
                hdr.block_entries,
                hdr.block_disk,
                crypt::hash(b"(block table)", crypt::HASH_KEY),
            )?;
            let count = raw.len() / 16;
            let hi = if hdr.hi_pos != 0 && count > 0 {
                Some(read_at(&src, abs(hdr.hi_pos)?, count * 2, NAME)?)
            } else {
                None
            };
            let blocks = raw
                .as_chunks::<16>()
                .0
                .iter()
                .enumerate()
                .map(|(i, b)| Block {
                    offset: u64::from(le32(b, 0))
                        | hi.as_ref().map_or(0, |hi| u64::from(le16(hi, i * 2)) << 32),
                    packed: le32(b, 4),
                    size: le32(b, 8),
                    flags: le32(b, 12),
                })
                .collect();
            let entries = hashes
                .as_chunks::<16>()
                .0
                .iter()
                .map(|e| {
                    (
                        u64::from(le32(e, 0)) << 32 | u64::from(le32(e, 4)),
                        le32(e, 12),
                    )
                })
                .filter(|&(_, block)| block < 0xffff_fffe)
                .collect();
            (blocks, entries, Lookup::Classic)
        } else if let (Some(het), Some(bet)) = (hdr.het, hdr.bet) {
            let (blocks, entries, bits) =
                het::read(&src, total, abs(het.0)?, het.1, abs(bet.0)?, bet.1)?;
            (blocks, entries, Lookup::Het(bits))
        } else {
            return Err(bad("archive has no file table"));
        };

    // One member per block that some name slot refers to; delete markers are not members.
    let mut seen = vec![false; blocks.len()];
    let mut members = Vec::new();
    let mut deleted = HashSet::new();
    for &(hash, block) in &entries {
        let Some(b) = blocks.get(block as usize) else {
            continue;
        };
        if b.flags & EXISTS != 0 && b.flags & DELETE_MARKER != 0 {
            deleted.insert(hash);
            continue;
        }
        if seen[block as usize] || b.flags & EXISTS == 0 {
            continue;
        }
        seen[block as usize] = true;
        let mut m = Member::new(
            format!("File{block:08}.xxx"),
            EntryKind::File,
            Meta {
                block,
                hash,
                flags: b.flags,
                raw_offset: b.offset as u32,
                key: None,
                md5: None,
                method: OnceLock::new(),
            },
        );
        m.size = u64::from(b.size);
        m.packed = u64::from(b.packed);
        m.offset = base
            .checked_add(b.offset)
            .ok_or_else(|| bad("file offset overflows"))?;
        members.push(m);
    }
    members.sort_by_key(|m| m.meta.block);
    let mut by_hash: HashMap<u64, Vec<usize>> = HashMap::new();
    for (i, m) in members.iter().enumerate() {
        by_hash.entry(m.meta.hash).or_default().push(i);
    }

    let mut mpq = Mpq {
        src: src.clone(),
        sector_size: 512 << hdr.sector_shift,
        lookup,
        by_hash: HashMap::new(),
        deleted,
        base: base_chain,
        hint: None,
    };
    let name_member = |members: &mut Vec<Member<Meta>>, name: &str| {
        let key = lookup.hash(name);
        let mut first = None;
        for &i in by_hash.get(&key).into_iter().flatten() {
            let m = &mut members[i];
            m.name = name.replace('\\', "/");
            m.meta.key = Some(crypt::file_key(
                name,
                m.meta.raw_offset,
                m.size as u32,
                m.meta.flags & FIX_KEY != 0,
            ));
            first.get_or_insert(i);
        }
        first
    };
    for name in SPECIAL_NAMES {
        name_member(&mut members, name);
    }
    let listfile = name_member(&mut members, "(listfile)")
        .and_then(|i| mpq.read_small(&src, &members[i], MAX_LISTFILE).ok());
    if let Some(list) = listfile {
        for name in list
            .split(|&b| matches!(b, b'\r' | b'\n' | b';' | 0))
            .filter(|n| !n.is_empty())
        {
            if let Ok(name) = std::str::from_utf8(name) {
                name_member(&mut members, name.trim());
            }
        }
    }
    if let Some(i) = name_member(&mut members, "(attributes)")
        && let Ok(data) = mpq.read_small(&src, &members[i], MAX_LISTFILE)
    {
        apply_attributes(&data, blocks.len(), &mut members);
    }
    mpq.by_hash = by_hash;
    Ok(MemberIndex::new(mpq, members, src))
}

/// Takes CRC32s, times and MD5s from `(attributes)`: a version (100), a flags word and
/// one array per flag, each with an entry per block.
fn apply_attributes(data: &[u8], blocks: usize, members: &mut [Member<Meta>]) {
    if data.len() < 8 || le32(data, 0) != 100 {
        return;
    }
    let flags = le32(data, 4);
    let need = |n: usize| {
        8 + if flags & 1 != 0 { n * 4 } else { 0 }
            + if flags & 2 != 0 { n * 8 } else { 0 }
            + if flags & 4 != 0 { n * 16 } else { 0 }
    };
    // Some writers leave out the entry of `(attributes)` itself (the last block).
    let n = if data.len() >= need(blocks) {
        blocks
    } else if blocks > 0 && data.len() >= need(blocks - 1) {
        blocks - 1
    } else {
        return;
    };
    let crc_at = 8;
    let time_at = crc_at + if flags & 1 != 0 { n * 4 } else { 0 };
    let md5_at = time_at + if flags & 2 != 0 { n * 8 } else { 0 };
    for m in members {
        let b = m.meta.block as usize;
        if b >= n {
            continue;
        }
        if flags & 1 != 0 {
            let crc = le32(data, crc_at + b * 4);
            // Writers store 0 for files they skipped, (attributes) included.
            m.crc32 = (crc != 0).then_some(crc);
        }
        if flags & 2 != 0 {
            m.mtime = time::filetime(le64(data, time_at + b * 8));
        }
        if flags & 4 != 0 {
            let md5: [u8; 16] = data[md5_at + b * 16..md5_at + b * 16 + 16]
                .try_into()
                .expect("16 bytes");
            m.meta.md5 = (md5 != [0; 16]).then_some(md5);
        }
    }
}

impl Mpq {
    /// The member stored under `name`, if any.
    fn find(&self, members: &[Member<Meta>], name: &str) -> Option<usize> {
        let key = self.lookup.hash(&name.replace('/', "\\"));
        self.by_hash
            .get(&key)?
            .iter()
            .copied()
            .find(|&i| members[i].meta.flags & DELETE_MARKER == 0)
    }

    /// Whether this archive has a delete marker for `name`.
    fn deletes(&self, name: &str) -> bool {
        self.deleted
            .contains(&self.lookup.hash(&name.replace('/', "\\")))
    }

    /// A patch file's decoded patch data (after its `TPatchInfo`), checked against the MD5
    /// there.
    fn patch_data(&self, src: &BlobReader, m: &Member<Meta>) -> Result<Vec<u8>> {
        let head = read_at(
            src,
            m.offset,
            (patch::INFO_LEN as usize).min(m.packed as usize),
            NAME,
        )?;
        let info = patch::info(&head)?;
        if u64::from(info.len) > m.packed || u64::from(info.data_size) > patch::MAX_PATCH_FILE {
            return Err(bad("bad patch information header"));
        }
        let mut inner = m.clone();
        inner.meta.flags &= !PATCH_FILE;
        inner.offset += u64::from(info.len);
        inner.packed -= u64::from(info.len);
        inner.size = u64::from(info.data_size);
        let mut out = Vec::with_capacity(info.data_size as usize);
        self.data(src, &inner)?.read_to_end(&mut out)?;
        if out.len() as u64 != inner.size {
            return Err(bad("patch data is truncated"));
        }
        if info.md5 != [0; 16] && patch::md5(&out) != info.md5 {
            return Err(bad("patch data MD5 mismatch"));
        }
        Ok(out)
    }

    /// A patch member's patched contents, from the base chain.
    fn patched(&self, src: &BlobReader, m: &Member<Meta>) -> Result<Vec<u8>> {
        let Some(base) = &self.base else {
            let hint = self
                .hint
                .as_ref()
                .map_or_else(String::new, |h| format!("; {h}"));
            return Err(Error::Invalid(format!(
                "`{}` is an MPQ patch file; give the archive it patches (baler x --mpq-base \
                 BASE.mpq ...) to extract it{hint}",
                m.name
            )));
        };
        let old = resolve(base, &m.name, 0)?.ok_or_else(|| {
            Error::corrupt(
                NAME,
                format!(
                    "`{}` is a patch, but no base archive holds the file",
                    m.name
                ),
            )
        })?;
        patch::apply(&self.patch_data(src, m)?, &old)
    }

    /// Reads a whole (small) member, verified, refusing ones larger than `limit`.
    fn read_small(&self, src: &BlobReader, m: &Member<Meta>, limit: u64) -> Result<Vec<u8>> {
        if m.size > limit {
            return Err(Error::Unsupported("oversized MPQ list".into()));
        }
        let mut out = Vec::new();
        self.open(src, m)?.read_to_end(&mut out)?;
        Ok(out)
    }

    /// The member's decoded bytes, not yet checked against the size and digests.
    fn data<'a>(&self, src: &BlobReader, m: &'a Member<Meta>) -> Result<Box<dyn Read + Send + 'a>> {
        let flags = m.meta.flags;
        if flags & PATCH_FILE != 0 {
            return Err(Error::Unsupported("MPQ patch files".into()));
        }
        let packed_end = m.offset.checked_add(m.packed);
        if packed_end.is_none_or(|end| end > blob_len(src).unwrap_or(0)) {
            return Err(bad("file data runs past the end of the archive"));
        }
        if m.size == 0 {
            return Ok(Box::new(io::empty()));
        }
        let compressed = flags & (IMPLODE | COMPRESS) != 0;
        if flags & ENCRYPTED == 0
            && (!compressed || (flags & SINGLE_UNIT != 0 && m.packed == m.size))
        {
            return Ok(Box::new(section(src, m.offset, m.size)?));
        }
        if flags & SINGLE_UNIT != 0 {
            if m.size > MAX_SINGLE_UNIT || m.packed > MAX_SINGLE_UNIT {
                return Err(Error::Unsupported(
                    "single-unit MPQ file over 512 MiB".into(),
                ));
            }
            let mut raw = read_at(src, m.offset, m.packed as usize, NAME)?;
            if flags & ENCRYPTED != 0 {
                let key = m.meta.key.ok_or_else(unknown_key)?;
                crypt::decrypt(&mut raw, key);
            }
            let out = decode_unit(raw, m.size as usize, flags)?;
            return Ok(Box::new(io::Cursor::new(out)));
        }
        Ok(Box::new(Sectors::new(src.clone(), m, self.sector_size)?))
    }

    fn describe(&self, m: &Member<Meta>) -> String {
        let flags = m.meta.flags;
        let base = if flags & PATCH_FILE != 0 {
            "Patch".to_string()
        } else if flags & IMPLODE != 0 {
            "PKWARE".to_string()
        } else if flags & COMPRESS != 0 {
            self.probe(m).unwrap_or_else(|| "Compressed".into())
        } else {
            "Stored".to_string()
        };
        if flags & ENCRYPTED != 0 {
            format!("{base}, encrypted")
        } else {
            base
        }
    }

    /// The compression of the first compressed sector, from its mask byte.
    fn probe(&self, m: &Member<Meta>) -> Option<String> {
        let first_byte = |at: u64, len: u64, key: Option<u32>| -> Option<u8> {
            let mut head = read_at(&self.src, at, len.min(4) as usize, NAME).ok()?;
            if let Some(key) = key {
                crypt::decrypt(&mut head, key);
            }
            head.first().copied()
        };
        let encrypted = m.meta.flags & ENCRYPTED != 0;
        if m.meta.flags & SINGLE_UNIT != 0 {
            if m.packed >= m.size {
                return Some("Stored".into());
            }
            let key = if encrypted { Some(m.meta.key?) } else { None };
            return Some(decode::mask_name(first_byte(m.offset, m.packed, key)?));
        }
        let s = Sectors::new(self.src.clone(), m, self.sector_size).ok()?;
        for i in 0..s.count().min(16) {
            let (start, len) = s.span(i);
            if len < s.expected(i) {
                let key = s.key.map(|k| k.wrapping_add(i as u32));
                return Some(decode::mask_name(first_byte(start, len, key)?));
            }
        }
        Some("Stored".into())
    }
}

/// The newest version of `name` in `archive` or the archives it patches: the file itself,
/// or a patch applied over the version below it. Names are tried whole, then without their
/// leading folders (patch prefixes such as `base\\`). A delete marker ends the search: the
/// file is gone, whatever the archives below hold (`StormLib`'s `ERROR_FILE_DELETED`).
fn resolve(archive: &MemberIndex<Mpq>, name: &str, depth: usize) -> Result<Option<Vec<u8>>> {
    if depth > MAX_CHAIN {
        return Err(bad("MPQ patch chain is too deep"));
    }
    let mpq = &archive.container;
    let mut candidate = name;
    let found = loop {
        if let Some(i) = mpq.find(&archive.members, candidate) {
            break Some(&archive.members[i]);
        }
        if mpq.deletes(candidate) {
            return Err(Error::corrupt(
                NAME,
                format!("`{name}` is patched, but a newer patch archive deleted the file"),
            ));
        }
        match candidate.split_once(['/', '\\']) {
            Some((_, rest)) if !rest.is_empty() => candidate = rest,
            _ => break None,
        }
    };
    let Some(m) = found else {
        return match &mpq.base {
            Some(base) => resolve(base, name, depth + 1),
            None => Ok(None),
        };
    };
    if m.size > patch::MAX_PATCH_FILE {
        return Err(Error::Unsupported("MPQ patch base over 512 MiB".into()));
    }
    if m.meta.flags & PATCH_FILE != 0 {
        let Some(base) = &mpq.base else {
            return Ok(None);
        };
        let Some(old) = resolve(base, &m.name, depth + 1)? else {
            return Ok(None);
        };
        return patch::apply(&mpq.patch_data(&mpq.src, m)?, &old).map(Some);
    }
    let mut out = Vec::new();
    mpq.open(&mpq.src, m)?.read_to_end(&mut out)?;
    Ok(Some(out))
}

fn unknown_key() -> Error {
    Error::Unsupported("encrypted MPQ file whose name (and so key) is unknown".into())
}

/// Decodes a single-unit file or one sector of `size` bytes stored as `raw`.
fn decode_unit(mut raw: Vec<u8>, size: usize, flags: u32) -> Result<Vec<u8>> {
    if raw.len() >= size {
        raw.truncate(size);
        return Ok(raw);
    }
    if flags & COMPRESS != 0 {
        decode::masked(&raw, size)
    } else if flags & IMPLODE != 0 {
        let out = explode::explode(&raw, size).map_err(bad)?;
        if out.len() != size {
            return Err(bad("sector does not decode to its declared size"));
        }
        Ok(out)
    } else {
        Err(bad("stored sector is shorter than its data"))
    }
}

/// A sectorised file, decoded sector by sector.
struct Sectors {
    src: BlobReader,
    base: u64,
    flags: u32,
    size: u64,
    sector: u64,
    /// Sector start offsets relative to `base`, plus the end of the last.
    offsets: Vec<u64>,
    crcs: Option<Vec<u32>>,
    key: Option<u32>,
    next: usize,
    buf: Vec<u8>,
    pos: usize,
}

impl Sectors {
    fn new(src: BlobReader, m: &Member<Meta>, sector_size: u32) -> Result<Self> {
        let sector = u64::from(sector_size);
        let n = m.size.div_ceil(sector);
        let flags = m.meta.flags;
        let mut key = if flags & ENCRYPTED != 0 {
            m.meta.key
        } else {
            None
        };
        let mut crcs = None;
        let offsets = if flags & (IMPLODE | COMPRESS) != 0 {
            let with_crc = flags & SECTOR_CRC != 0;
            let words = n + 1 + u64::from(with_crc);
            if words * 4 > m.packed {
                return Err(bad("sector offset table runs past the file data"));
            }
            let mut table = read_at(&src, m.offset, (words * 4) as usize, NAME)?;
            if flags & ENCRYPTED != 0 {
                if key.is_none() && table.len() >= 8 {
                    let enc = [le32(&table, 0), le32(&table, 4)];
                    key = crypt::detect_key(enc, (words * 4) as u32, sector_size)
                        .or_else(|| crypt::detect_key(enc, ((n + 1) * 4) as u32, sector_size));
                }
                let key = key.ok_or_else(unknown_key)?;
                crypt::decrypt(&mut table, key.wrapping_sub(1));
            }
            let mut offsets: Vec<u64> = table
                .as_chunks::<4>()
                .0
                .iter()
                .map(|w| u64::from(u32::from_le_bytes(*w)))
                .collect();
            // Writers that set the CRC flag without a checksum table start the data right
            // after n + 1 words.
            let crc_table = with_crc && offsets[0] == words * 4;
            if with_crc && !crc_table {
                offsets.pop();
            }
            if offsets.windows(2).any(|w| w[0] > w[1]) || offsets[offsets.len() - 1] > m.packed {
                return Err(bad("bad sector offset table"));
            }
            if crc_table {
                let crc_end = offsets.pop().expect("n + 2 words");
                let crc_start = offsets[offsets.len() - 1];
                if crc_end > crc_start {
                    crcs = Some(read_crcs(
                        &src,
                        m.offset + crc_start,
                        crc_end - crc_start,
                        n,
                    )?);
                }
            }
            offsets
        } else {
            if flags & ENCRYPTED != 0 && key.is_none() {
                return Err(unknown_key());
            }
            (0..=n).map(|i| (i * sector).min(m.size)).collect()
        };
        Ok(Self {
            src,
            base: m.offset,
            flags,
            size: m.size,
            sector,
            offsets,
            crcs,
            key,
            next: 0,
            buf: Vec::new(),
            pos: 0,
        })
    }

    fn count(&self) -> usize {
        self.offsets.len() - 1
    }

    /// Absolute start and stored length of sector `i`.
    fn span(&self, i: usize) -> (u64, u64) {
        (
            self.base + self.offsets[i],
            self.offsets[i + 1] - self.offsets[i],
        )
    }

    fn expected(&self, i: usize) -> u64 {
        self.sector.min(self.size - i as u64 * self.sector)
    }

    fn fill(&mut self) -> Result<()> {
        let i = self.next;
        self.next += 1;
        self.pos = 0;
        let (start, len) = self.span(i);
        let mut raw = read_at(&self.src, start, len as usize, NAME)?;
        if self.flags & ENCRYPTED != 0 {
            let key = self.key.ok_or_else(unknown_key)?;
            crypt::decrypt(&mut raw, key.wrapping_add(i as u32));
        }
        if let Some(&want) = self.crcs.as_ref().and_then(|c| c.get(i))
            && want != 0
            && want != decode::adler32(&raw, 0)
            && want != decode::adler32(&raw, 1)
        {
            return Err(bad("sector checksum mismatch"));
        }
        self.buf = decode_unit(raw, self.expected(i) as usize, self.flags)?;
        Ok(())
    }
}

fn read_crcs(src: &BlobReader, at: u64, len: u64, n: u64) -> Result<Vec<u32>> {
    let need = (n * 4) as usize;
    let raw = read_at(src, at, len as usize, NAME)?;
    let plain = if raw.len() >= need {
        raw
    } else {
        decode::masked(&raw, need)?
    };
    Ok(plain[..need]
        .as_chunks::<4>()
        .0
        .iter()
        .map(|w| u32::from_le_bytes(*w))
        .collect())
}

impl Read for Sectors {
    fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
        if self.pos == self.buf.len() {
            if self.next >= self.count() {
                return Ok(0);
            }
            self.fill()?;
        }
        let n = out.len().min(self.buf.len() - self.pos);
        out[..n].copy_from_slice(&self.buf[self.pos..self.pos + n]);
        self.pos += n;
        Ok(n)
    }
}

/// Passes a member's bytes on, failing at the end if the size, CRC32 or MD5 is wrong.
struct Verified<R> {
    inner: R,
    left: u64,
    crc: Option<(crc32fast::Hasher, u32)>,
    md5: Option<(Box<Md5>, [u8; 16])>,
}

impl<R: Read> Read for Verified<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        let want = buf
            .len()
            .min(usize::try_from(self.left).unwrap_or(usize::MAX));
        let n = if want == 0 {
            0
        } else {
            self.inner.read(&mut buf[..want])?
        };
        if n == 0 {
            if self.left > 0 {
                return Err(bad("file data is truncated").into());
            }
            if let Some((h, want)) = self.crc.take()
                && h.finalize() != want
            {
                return Err(bad("CRC32 mismatch").into());
            }
            if let Some((h, want)) = self.md5.take()
                && h.finish() != want
            {
                return Err(bad("MD5 mismatch").into());
            }
            return Ok(0);
        }
        self.left -= n as u64;
        if let Some((h, _)) = &mut self.crc {
            h.update(&buf[..n]);
        }
        if let Some((h, _)) = &mut self.md5 {
            h.update(&buf[..n]);
        }
        Ok(n)
    }
}

impl Container for Mpq {
    type Meta = Meta;

    fn method(&self, member: &Member<Meta>) -> Option<Cow<'static, str>> {
        Some(
            member
                .meta
                .method
                .get_or_init(|| self.describe(member))
                .clone()
                .into(),
        )
    }

    fn open<'a>(
        &'a self,
        src: &BlobReader,
        member: &'a Member<Meta>,
    ) -> Result<Box<dyn Read + Send + 'a>> {
        if member.meta.flags & PATCH_FILE != 0 {
            // The patch's own MD5s vouch for the result.
            let out = self.patched(src, member)?;
            return Ok(Box::new(Verified {
                left: out.len() as u64,
                inner: io::Cursor::new(out),
                crc: None,
                md5: None,
            }));
        }
        let inner = self.data(src, member)?;
        Ok(Box::new(Verified {
            inner,
            left: member.size,
            crc: member.crc32.map(|c| (crc32fast::Hasher::new(), c)),
            md5: member.meta.md5.map(|m| (Box::new(Md5::default()), m)),
        }))
    }
}
