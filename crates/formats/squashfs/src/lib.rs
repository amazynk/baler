//! `SquashFS` 4.0 images (`.squashfs`, `.sqfs`, `.snap`): gzip, LZMA, LZO, XZ, LZ4 and
//! Zstandard compression, fragments, sparse blocks, hard links (shared inodes), symlinks
//! and device nodes. Extended attributes (`user.`, `trusted.` and `security.`, values
//! stored inline or out of line) become each entry's [`Meta`](baler_core::Meta) xattrs, as
//! tar's PAX records do. Layout per the kernel's `Documentation/filesystems/squashfs.rst`
//! and squashfs-tools.
//!
//! The inode and directory tables are decoded once when opening; file blocks are decoded
//! when a file is read, and fragment blocks go through a small shared cache.

use std::{
    collections::HashMap,
    io::{self, Read},
    sync::Arc,
};

use baler_codec_lzma_alone::LzmaAlone;
use baler_codec_xz::Xz;
use baler_codec_zlib::Zlib;
use baler_codec_zstd::Zstd;
use baler_core::{ArchivePath, EntryKind, Error, Meta, Result};
use baler_format_legacy::{Member, time};
use baler_format_volume::{
    BlockCache, Data, FileSystem, Listing, MAX_DEPTH, MAX_ENTRIES, MAX_METADATA, ReadAt, Volume,
    component, decode_block, join, le16, le32, le64, read_exact_at, read_vec,
};

const NAME: &str = "squashfs";
const METADATA: usize = 8192;
const NONE: u32 = 0xffff_ffff;

fn bad(what: impl std::fmt::Display) -> Error {
    Error::corrupt(NAME, what)
}

/// Whether `vol` starts with a `SquashFS` superblock (any version).
#[must_use]
pub fn probe(vol: &dyn ReadAt) -> bool {
    let mut m = [0u8; 4];
    read_exact_at(vol, 0, &mut m, NAME).is_ok() && (&m == b"hsqs" || &m == b"sqsh")
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Compressor {
    Gzip,
    Lzma,
    Lzo,
    Xz,
    Lz4,
    Zstd,
}

impl Compressor {
    fn name(self) -> &'static str {
        match self {
            Self::Gzip => "Deflate",
            Self::Lzma => "LZMA",
            Self::Lzo => "LZO",
            Self::Xz => "XZ",
            Self::Lz4 => "LZ4",
            Self::Zstd => "Zstandard",
        }
    }

    fn decode(self, input: &[u8], max: usize) -> Result<Vec<u8>> {
        let compcol_err = |e: compcol::Error| bad(e);
        match self {
            Self::Gzip => decode_block(&Zlib, input, max, NAME),
            Self::Lzma => decode_block(&LzmaAlone, input, max, NAME),
            Self::Xz => decode_block(&Xz, input, max, NAME),
            Self::Zstd => decode_block(&Zstd, input, max, NAME),
            Self::Lzo => {
                let mut out = Vec::new();
                compcol::lzo::block::decode_block(input, &mut out, max).map_err(compcol_err)?;
                Ok(out)
            }
            Self::Lz4 => {
                let mut out = Vec::new();
                compcol::lz4::block::decode_block(input, &mut out, max).map_err(compcol_err)?;
                Ok(out)
            }
        }
    }
}

#[derive(Debug, Clone, Copy)]
struct Super {
    block: u32,
    fragments: u32,
    compressor: Compressor,
    root: u64,
    bytes_used: u64,
    inode_table: u64,
    dir_table: u64,
    frag_table: u64,
    export_table: u64,
    id_table: u64,
    xattr_table: u64,
}

fn superblock(vol: &dyn ReadAt) -> Result<Super> {
    let b = read_vec(vol, 0, 96, NAME)?;
    if &b[0..4] == b"sqsh" {
        return Err(Error::Unsupported("big-endian (pre-4.0) SquashFS".into()));
    }
    if &b[0..4] != b"hsqs" {
        return Err(bad("no superblock"));
    }
    if le16(&b, 28) != 4 {
        return Err(Error::Unsupported(format!(
            "SquashFS version {}.{}",
            le16(&b, 28),
            le16(&b, 30)
        )));
    }
    let compressor = match le16(&b, 20) {
        1 => Compressor::Gzip,
        2 => Compressor::Lzma,
        3 => Compressor::Lzo,
        4 => Compressor::Xz,
        5 => Compressor::Lz4,
        6 => Compressor::Zstd,
        n => return Err(Error::Unsupported(format!("SquashFS compressor {n}"))),
    };
    let block = le32(&b, 12);
    if !block.is_power_of_two()
        || !(4096..=1 << 20).contains(&block)
        || u32::from(le16(&b, 22)) != block.trailing_zeros()
    {
        return Err(bad("bad block size"));
    }
    Ok(Super {
        block,
        fragments: le32(&b, 16),
        compressor,
        root: le64(&b, 32),
        bytes_used: le64(&b, 40),
        id_table: le64(&b, 48),
        xattr_table: le64(&b, 56),
        inode_table: le64(&b, 64),
        dir_table: le64(&b, 72),
        frag_table: le64(&b, 80),
        export_table: le64(&b, 88),
    })
}

/// A metadata table decoded whole, with where each of its blocks starts.
struct Table {
    data: Vec<u8>,
    /// Offset of each block (relative to the table start) → its position in `data`.
    blocks: HashMap<u64, usize>,
}

impl Table {
    fn read(vol: &dyn ReadAt, c: Compressor, start: u64, end: u64) -> Result<Self> {
        if end < start || end - start > MAX_METADATA {
            return Err(bad("bad metadata table bounds"));
        }
        let raw = read_vec(vol, start, end - start, NAME)?;
        let mut t = Self {
            data: Vec::new(),
            blocks: HashMap::new(),
        };
        let mut p = 0usize;
        while p + 2 <= raw.len() {
            t.blocks.insert(p as u64, t.data.len());
            let (block, used) = metadata_block(&raw[p..], c)?;
            t.data.extend_from_slice(&block);
            p += used;
            if t.data.len() as u64 > MAX_METADATA {
                return Err(bad("metadata table too large"));
            }
        }
        Ok(t)
    }

    /// The decoded bytes from a `(block, offset)` reference on.
    fn at(&self, block: u64, offset: usize) -> Result<&[u8]> {
        let start = self
            .blocks
            .get(&block)
            .ok_or_else(|| bad("reference to no metadata block"))?;
        self.data
            .get(start + offset..)
            .ok_or_else(|| bad("reference past the metadata"))
    }
}

/// Decodes one metadata block; returns it and the bytes it took.
fn metadata_block(raw: &[u8], c: Compressor) -> Result<(Vec<u8>, usize)> {
    let head = le16(raw, 0);
    let len = usize::from(head & 0x7fff);
    let body = raw
        .get(2..2 + len)
        .ok_or_else(|| bad("metadata block runs past its table"))?;
    let data = if head & 0x8000 != 0 {
        body.to_vec()
    } else {
        c.decode(body, METADATA)?
    };
    Ok((data, 2 + len))
}

/// Reads one metadata block at an absolute offset.
fn metadata_at(vol: &dyn ReadAt, c: Compressor, at: u64) -> Result<Vec<u8>> {
    let mut head = [0u8; 2];
    read_exact_at(vol, at, &mut head, NAME)?;
    let len = u64::from(u16::from_le_bytes(head) & 0x7fff);
    let raw = read_vec(vol, at, 2 + len, NAME)?;
    Ok(metadata_block(&raw, c)?.0)
}

/// A regular file's layout.
#[derive(Debug, Clone)]
struct File {
    start: u64,
    /// Stored size of each full block (bit 24: stored uncompressed; 0: sparse).
    sizes: Vec<u32>,
    /// Fragment index and offset of the tail, if it has one.
    fragment: Option<(u32, u32)>,
}

struct Squash {
    vol: Volume,
    sb: Super,
    files: Vec<File>,
    /// Fragment table: `(start, stored size)`.
    fragments: Vec<(u64, u32)>,
    cache: BlockCache,
}

impl FileSystem for Squash {
    fn volume(&self) -> &Volume {
        &self.vol
    }

    fn open_custom(&self, id: u64, size: u64) -> Result<Box<dyn Read + Send + '_>> {
        let file = self
            .files
            .get(usize::try_from(id).unwrap_or(usize::MAX))
            .ok_or_else(|| bad("no such file"))?;
        Ok(Box::new(FileReader {
            fs: self,
            file,
            next: 0,
            at: file.start,
            buf: Arc::from(&[][..]),
            pos: 0,
            left: size,
            size,
        }))
    }

    fn method(&self, _data: &Data) -> Option<std::borrow::Cow<'static, str>> {
        Some(self.sb.compressor.name().into())
    }
}

impl Squash {
    /// One data block, decoded (`size` is the stored-size word).
    fn block(&self, at: u64, word: u32, out_len: usize) -> Result<Vec<u8>> {
        let stored = u64::from(word & 0x00ff_ffff);
        if stored == 0 {
            return Ok(vec![0; out_len]);
        }
        if stored > u64::from(self.sb.block) * 2 {
            return Err(bad("data block too large"));
        }
        let raw = read_vec(&*self.vol, at, stored, NAME)?;
        let data = if word & 0x0100_0000 != 0 {
            raw
        } else {
            self.sb.compressor.decode(&raw, self.sb.block as usize)?
        };
        if data.len() < out_len {
            return Err(bad("data block decodes short"));
        }
        Ok(data)
    }

    fn fragment(&self, index: u32) -> Result<Arc<[u8]>> {
        let &(start, word) = self
            .fragments
            .get(index as usize)
            .ok_or_else(|| bad("no such fragment"))?;
        self.cache
            .get(u64::from(index), || self.block(start, word, 0))
    }
}

struct FileReader<'a> {
    fs: &'a Squash,
    file: &'a File,
    next: usize,
    at: u64,
    buf: Arc<[u8]>,
    pos: usize,
    left: u64,
    size: u64,
}

impl FileReader<'_> {
    fn fill(&mut self) -> Result<()> {
        let block = u64::from(self.fs.sb.block);
        let done = self.next as u64 * block;
        self.pos = 0;
        if let Some(&word) = self.file.sizes.get(self.next) {
            let want = (self.size - done).min(block) as usize;
            let data = self.fs.block(self.at, word, want)?;
            self.at += u64::from(word & 0x00ff_ffff);
            self.next += 1;
            self.buf = Arc::from(&data[..want]);
            return Ok(());
        }
        let (index, offset) = self
            .file
            .fragment
            .ok_or_else(|| bad("file is longer than its blocks"))?;
        let frag = self.fs.fragment(index)?;
        let want = usize::try_from(self.size - done).map_err(|_| bad("bad tail"))?;
        let tail = frag
            .get(offset as usize..offset as usize + want)
            .ok_or_else(|| bad("tail runs past its fragment"))?;
        self.buf = Arc::from(tail);
        Ok(())
    }
}

impl Read for FileReader<'_> {
    fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
        if self.left == 0 || out.is_empty() {
            return Ok(0);
        }
        if self.pos == self.buf.len() {
            self.fill()?;
        }
        let n = out
            .len()
            .min(self.buf.len() - self.pos)
            .min(usize::try_from(self.left).unwrap_or(usize::MAX));
        out[..n].copy_from_slice(&self.buf[self.pos..self.pos + n]);
        self.pos += n;
        self.left -= n as u64;
        Ok(n)
    }
}

/// Lists a `SquashFS` image.
pub fn open(vol: Volume) -> Result<Listing> {
    let sb = superblock(&*vol)?;
    let size = vol.size();
    if sb.bytes_used > size {
        return Err(bad("image is truncated"));
    }
    // Each table ends where the next one on disk starts.
    let ends: Vec<u64> = [
        sb.frag_table,
        sb.export_table,
        sb.id_table,
        sb.xattr_table,
        sb.dir_table,
        sb.bytes_used,
    ]
    .into_iter()
    .filter(|&t| t != u64::MAX && t <= sb.bytes_used)
    .collect();
    let end_of = |start: u64| -> u64 {
        ends.iter()
            .copied()
            .filter(|&e| e > start)
            .min()
            .unwrap_or(sb.bytes_used)
    };
    let inodes = Table::read(&*vol, sb.compressor, sb.inode_table, sb.dir_table)?;
    let dirs = Table::read(&*vol, sb.compressor, sb.dir_table, end_of(sb.dir_table))?;
    let fragments = fragment_table(&*vol, &sb)?;
    // Extended attributes that cannot be read are left out, not fatal.
    let xattrs = Xattrs::read(&*vol, &sb).ok().flatten();
    let mut walk = Walk {
        sb: &sb,
        inodes: &inodes,
        dirs: &dirs,
        files: Vec::new(),
        members: Vec::new(),
        links: HashMap::new(),
        open_dirs: Vec::new(),
        xattrs: xattrs.as_ref(),
        meta: HashMap::new(),
    };
    let root = walk.inode(sb.root >> 16, (sb.root & 0xffff) as usize)?;
    if let Inode::Dir {
        block,
        offset,
        size,
        ..
    } = root.kind
    {
        walk.dir(root.number, block, offset, size, "", 0)?;
    } else {
        return Err(bad("root is not a directory"));
    }
    let Walk {
        files,
        members,
        meta,
        ..
    } = walk;
    Ok(Listing {
        members,
        fs: Box::new(Squash {
            vol,
            sb,
            files,
            fragments,
            cache: BlockCache::new(16),
        }),
        meta,
        notes: Vec::new(),
        name_charset: None,
    })
}

fn fragment_table(vol: &dyn ReadAt, sb: &Super) -> Result<Vec<(u64, u32)>> {
    if sb.fragments == 0 || sb.frag_table == u64::MAX {
        return Ok(Vec::new());
    }
    let count = u64::from(sb.fragments);
    let blocks = count.div_ceil(512);
    let index = read_vec(vol, sb.frag_table, blocks * 8, NAME)?;
    let mut out = Vec::with_capacity(count as usize);
    for i in 0..blocks as usize {
        let block = metadata_at(vol, sb.compressor, le64(&index, i * 8))?;
        for e in block.as_chunks::<16>().0 {
            if out.len() as u64 == count {
                break;
            }
            out.push((le64(e, 0), le32(e, 8)));
        }
    }
    Ok(out)
}

/// The extended attributes: the key/value table and, per id, where its list starts.
struct Xattrs {
    table: Table,
    /// `(reference into the table, count)` per xattr id.
    ids: Vec<(u64, u32)>,
}

impl Xattrs {
    fn read(vol: &dyn ReadAt, sb: &Super) -> Result<Option<Self>> {
        if sb.xattr_table == u64::MAX {
            return Ok(None);
        }
        let head = read_vec(vol, sb.xattr_table, 16, NAME)?;
        let kv_start = le64(&head, 0);
        let count = u64::from(le32(&head, 8));
        if count == 0 {
            return Ok(None);
        }
        let blocks = (count * 16).div_ceil(METADATA as u64);
        if blocks > 1 << 16 {
            return Err(bad("too many xattr ids"));
        }
        let index = read_vec(vol, sb.xattr_table + 16, blocks * 8, NAME)?;
        let first = le64(&index, 0);
        let table = Table::read(vol, sb.compressor, kv_start, first)?;
        let mut ids = Vec::with_capacity(count as usize);
        for i in 0..blocks as usize {
            let block = metadata_at(vol, sb.compressor, le64(&index, i * 8))?;
            for e in block.as_chunks::<16>().0 {
                if ids.len() as u64 == count {
                    break;
                }
                ids.push((le64(e, 0), le32(e, 8)));
            }
        }
        Ok(Some(Self { table, ids }))
    }

    /// The attributes of xattr id `id`, with their namespace prefixes.
    fn get(&self, id: u32) -> Result<Vec<(String, Vec<u8>)>> {
        let &(start, count) = self
            .ids
            .get(id as usize)
            .ok_or_else(|| bad("no such xattr id"))?;
        let list = self.table.at(start >> 16, (start & 0xffff) as usize)?;
        let mut out = Vec::new();
        let mut p = 0;
        for _ in 0..count.min(1 << 16) {
            let ty = le16(list, p);
            let len = usize::from(le16(list, p + 2));
            let name = list
                .get(p + 4..p + 4 + len)
                .ok_or_else(|| bad("truncated xattr name"))?;
            let prefix = match ty & 0xff {
                0 => "user.",
                1 => "trusted.",
                2 => "security.",
                _ => return Err(bad("unknown xattr namespace")),
            };
            p += 4 + len;
            let size = le32(list, p) as usize;
            let raw = list
                .get(p + 4..p + 4 + size)
                .ok_or_else(|| bad("truncated xattr value"))?;
            p += 4 + size;
            let value = if ty & 0x100 != 0 {
                // Out of line: a reference to the value, stored once for several files.
                let at = le64(raw, 0);
                let v = self.table.at(at >> 16, (at & 0xffff) as usize)?;
                let n = le32(v, 0) as usize;
                v.get(4..4 + n)
                    .ok_or_else(|| bad("truncated xattr value"))?
                    .to_vec()
            } else {
                raw.to_vec()
            };
            out.push((format!("{prefix}{}", String::from_utf8_lossy(name)), value));
        }
        Ok(out)
    }
}

struct Parsed {
    number: u32,
    mode: u16,
    mtime: u32,
    links: u32,
    kind: Inode,
    /// Index into the xattr id table (extended inodes only).
    xattr: Option<u32>,
}

enum Inode {
    Dir {
        block: u64,
        offset: usize,
        size: u64,
    },
    File {
        size: u64,
        file: File,
    },
    Symlink(String),
    Special,
}

struct Walk<'a> {
    sb: &'a Super,
    inodes: &'a Table,
    dirs: &'a Table,
    files: Vec<File>,
    members: Vec<Member<Data>>,
    links: HashMap<u32, String>,
    open_dirs: Vec<u32>,
    xattrs: Option<&'a Xattrs>,
    meta: HashMap<usize, Arc<Meta>>,
}

impl Walk<'_> {
    fn inode(&self, block: u64, offset: usize) -> Result<Parsed> {
        let b = self.inodes.at(block, offset)?;
        if b.len() < 16 {
            return Err(bad("truncated inode"));
        }
        let ty = le16(b, 0);
        let need = |n: usize| -> Result<()> {
            if b.len() < n {
                Err(bad("truncated inode"))
            } else {
                Ok(())
            }
        };
        let mut links = 1;
        let mut xattr = NONE;
        let kind = match ty {
            1 => {
                need(32)?;
                links = le32(b, 20);
                Inode::Dir {
                    block: u64::from(le32(b, 16)),
                    size: u64::from(le16(b, 24)),
                    offset: usize::from(le16(b, 26)),
                }
            }
            8 => {
                need(40)?;
                links = le32(b, 16);
                xattr = le32(b, 36);
                Inode::Dir {
                    size: u64::from(le32(b, 20)),
                    block: u64::from(le32(b, 24)),
                    offset: usize::from(le16(b, 34)),
                }
            }
            2 => {
                need(32)?;
                let size = u64::from(le32(b, 28));
                let file = self.layout(
                    b,
                    32,
                    u64::from(le32(b, 16)),
                    le32(b, 20),
                    le32(b, 24),
                    size,
                )?;
                Inode::File { size, file }
            }
            9 => {
                need(56)?;
                let size = le64(b, 24);
                links = le32(b, 40);
                xattr = le32(b, 52);
                let file = self.layout(b, 56, le64(b, 16), le32(b, 44), le32(b, 48), size)?;
                Inode::File { size, file }
            }
            3 | 10 => {
                need(24)?;
                links = le32(b, 16);
                let len = le32(b, 20) as usize;
                let target = b
                    .get(24..24 + len)
                    .ok_or_else(|| bad("truncated symlink"))?;
                if ty == 10 {
                    xattr = b.get(24 + len..28 + len).map_or(NONE, |x| le32(x, 0));
                }
                Inode::Symlink(String::from_utf8_lossy(target).into_owned())
            }
            4..=7 => Inode::Special,
            11 | 12 => {
                need(28)?;
                xattr = le32(b, 24);
                Inode::Special
            }
            13 | 14 => {
                need(24)?;
                xattr = le32(b, 20);
                Inode::Special
            }
            _ => return Err(bad(format!("unknown inode type {ty}"))),
        };
        Ok(Parsed {
            number: le32(b, 12),
            mode: le16(b, 2),
            mtime: le32(b, 8),
            links,
            kind,
            xattr: (xattr != NONE).then_some(xattr),
        })
    }

    fn layout(
        &self,
        b: &[u8],
        list: usize,
        start: u64,
        frag: u32,
        offset: u32,
        size: u64,
    ) -> Result<File> {
        let block = u64::from(self.sb.block);
        let has_frag = frag != NONE;
        let count = if has_frag {
            size / block
        } else {
            size.div_ceil(block)
        };
        let words = usize::try_from(count).map_err(|_| bad("file too large"))?;
        let raw = b
            .get(list..list.saturating_add(words.saturating_mul(4)))
            .ok_or_else(|| bad("block list runs past the inode table"))?;
        Ok(File {
            start,
            sizes: raw
                .as_chunks::<4>()
                .0
                .iter()
                .map(|c| u32::from_le_bytes(*c))
                .collect(),
            fragment: has_frag.then_some((frag, offset)),
        })
    }

    fn dir(
        &mut self,
        ino: u32,
        block: u64,
        offset: usize,
        size: u64,
        prefix: &str,
        depth: usize,
    ) -> Result<()> {
        if depth > MAX_DEPTH || self.open_dirs.contains(&ino) {
            return Err(bad("directory tree loops or is too deep"));
        }
        self.open_dirs.push(ino);
        // The stored size counts 3 bytes for the implicit `.` and `..`.
        let len = usize::try_from(size.saturating_sub(3)).map_err(|_| bad("bad directory size"))?;
        let listing = self
            .dirs
            .at(block, offset)?
            .get(..len)
            .ok_or_else(|| bad("directory runs past its table"))?
            .to_vec();
        let mut p = 0;
        while p + 12 <= listing.len() {
            let count = le32(&listing, p) as usize + 1;
            let start = u64::from(le32(&listing, p + 4));
            p += 12;
            for _ in 0..count {
                if p + 8 > listing.len() {
                    return Err(bad("truncated directory entry"));
                }
                let off = usize::from(le16(&listing, p));
                let name_len = usize::from(le16(&listing, p + 6)) + 1;
                let name = listing
                    .get(p + 8..p + 8 + name_len)
                    .ok_or_else(|| bad("truncated name"))?;
                let name = String::from_utf8_lossy(name).into_owned();
                p += 8 + name_len;
                let Some(name) = component(&name) else {
                    continue;
                };
                if self.members.len() >= MAX_ENTRIES {
                    return Err(bad("too many entries"));
                }
                let path = join(prefix, &name);
                self.entry(start, off, path, depth)?;
            }
        }
        self.open_dirs.pop();
        Ok(())
    }

    fn entry(&mut self, block: u64, offset: usize, path: String, depth: usize) -> Result<()> {
        let inode = self.inode(block, offset)?;
        if let (Some(id), Some(x)) = (inode.xattr, self.xattrs)
            && let Ok(list) = x.get(id)
            && !list.is_empty()
        {
            let meta = Meta {
                xattrs: list,
                ..Meta::default()
            };
            self.meta.insert(self.members.len(), Arc::new(meta));
        }
        let mut m = Member::new(path.clone(), EntryKind::File, Data::Empty);
        m.mode = Some(u32::from(inode.mode & 0o7777));
        m.mtime = time::unix(i64::from(inode.mtime));
        match inode.kind {
            Inode::Dir {
                block,
                offset,
                size,
            } => {
                m.kind = EntryKind::Dir;
                self.members.push(m);
                return self.dir(inode.number, block, offset, size, &path, depth + 1);
            }
            Inode::Symlink(target) => m.kind = EntryKind::Symlink(target),
            Inode::Special => m.kind = EntryKind::Special,
            Inode::File { size, file } => {
                if inode.links > 1 {
                    if let Some(first) = self.links.get(&inode.number) {
                        m.kind = EntryKind::Hardlink(ArchivePath::new(first)?);
                        self.members.push(m);
                        return Ok(());
                    }
                    self.links.insert(inode.number, path);
                }
                m.size = size;
                m.packed = file.sizes.iter().map(|w| u64::from(w & 0x00ff_ffff)).sum();
                if size > 0 {
                    self.files.push(file);
                    m.meta = Data::Custom(self.files.len() as u64 - 1);
                }
            }
        }
        self.members.push(m);
        Ok(())
    }
}
