//! A small reader for Microsoft's Compound File Binary format (MS-CFB): version 3
//! (512-byte sectors) and version 4 (4096-byte sectors), the FAT, DIFAT, mini FAT and
//! mini stream, and the directory's red-black trees flattened into one list. Every chain
//! is bounds- and cycle-checked, and nothing is allocated beyond what the file holds.

use std::{
    io::{self, Read, Seek, SeekFrom},
    time::SystemTime,
};

use baler_core::{Error, Result, io::BlobReader};
use baler_format_legacy::{
    index::{blob_len, read_at},
    time,
};

const NAME: &str = "cfb";
pub const MAGIC: [u8; 8] = [0xd0, 0xcf, 0x11, 0xe0, 0xa1, 0xb1, 0x1a, 0xe1];

const END: u32 = 0xffff_fffe;
const MAX_REGULAR: u32 = 0xffff_fffa;
const NONE: u32 = 0xffff_ffff;
const MINI_SHIFT: u32 = 6;
const MAX_DEPTH: usize = 256;

pub(crate) const TYPE_STORAGE: u8 = 1;
pub(crate) const TYPE_STREAM: u8 = 2;
pub(crate) const TYPE_ROOT: u8 = 5;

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
    u64::from(le32(b, at)) | (u64::from(le32(b, at + 4)) << 32)
}

#[derive(Debug, Clone)]
pub(crate) struct DirEntry {
    /// The name as stored (UTF-16 code units, without the terminator).
    pub(crate) name: Vec<u16>,
    pub(crate) kind: u8,
    left: u32,
    right: u32,
    child: u32,
    pub(crate) clsid: [u8; 16],
    pub(crate) mtime: Option<SystemTime>,
    start: u32,
    pub(crate) size: u64,
}

/// One entry of the flattened tree: a storage or stream with its parent's index in
/// [`Cfb::nodes`] (`None` at the top level).
#[derive(Debug, Clone, Copy)]
pub(crate) struct Node {
    pub(crate) entry: u32,
    pub(crate) parent: Option<usize>,
}

#[derive(Debug)]
pub(crate) struct Cfb {
    shift: u32,
    len: u64,
    fat: Vec<u32>,
    minifat: Vec<u32>,
    /// The root entry's stream (which holds the mini sectors), as regular sectors.
    mini_stream: Vec<u32>,
    mini_cutoff: u64,
    pub(crate) entries: Vec<DirEntry>,
    /// Every reachable storage and stream, parents before children.
    pub(crate) nodes: Vec<Node>,
}

/// Whether the bytes start with the compound file signature.
#[must_use]
pub(crate) fn sniff(head: &[u8]) -> bool {
    head.starts_with(&MAGIC)
}

impl Cfb {
    #[allow(clippy::too_many_lines)] // header, DIFAT, FAT, directory and mini FAT in order
    pub(crate) fn open(src: &BlobReader) -> Result<Self> {
        let len = blob_len(src)?;
        let head = read_at(src, 0, 512, NAME)?;
        if !sniff(&head) {
            return Err(bad("not a compound file"));
        }
        if le16(&head, 0x1c) != 0xfffe {
            return Err(bad("bad byte order mark"));
        }
        let shift = u32::from(le16(&head, 0x1e));
        if shift != 9 && shift != 12 {
            return Err(Error::Unsupported(format!(
                "compound file sector size 2^{shift}"
            )));
        }
        if u32::from(le16(&head, 0x20)) != MINI_SHIFT {
            return Err(bad("unexpected mini sector size"));
        }
        let ss = 1u64 << shift;
        // Sectors that exist in the file (a short last sector counts).
        let sectors = len.saturating_sub(ss).div_ceil(ss);
        let sector_limit =
            u32::try_from(sectors.min(u64::from(MAX_REGULAR))).unwrap_or(MAX_REGULAR);
        let mut this = Self {
            shift,
            len,
            fat: Vec::new(),
            minifat: Vec::new(),
            mini_stream: Vec::new(),
            mini_cutoff: u64::from(le32(&head, 0x38)),
            entries: Vec::new(),
            nodes: Vec::new(),
        };

        // DIFAT: 109 entries in the header, then a chain of DIFAT sectors.
        let fat_count = le32(&head, 0x2c).min(sector_limit) as usize;
        let mut fat_sectors: Vec<u32> = (0..109)
            .map(|i| le32(&head, 0x4c + 4 * i))
            .take_while(|&s| s <= MAX_REGULAR)
            .take(fat_count)
            .collect();
        let mut difat = le32(&head, 0x44);
        let per = (ss / 4) as usize;
        let mut hops = 0u32;
        while fat_sectors.len() < fat_count && difat <= MAX_REGULAR {
            hops += 1;
            if hops > sector_limit {
                return Err(bad("DIFAT chain loops"));
            }
            let s = this.sector(src, difat)?;
            for i in 0..per - 1 {
                let id = le32(&s, 4 * i);
                if id > MAX_REGULAR || fat_sectors.len() == fat_count {
                    break;
                }
                fat_sectors.push(id);
            }
            difat = le32(&s, 4 * (per - 1));
        }
        let mut fat = Vec::with_capacity(fat_sectors.len() * per);
        for &id in &fat_sectors {
            let s = this.sector(src, id)?;
            fat.extend((0..per).map(|i| le32(&s, 4 * i)));
        }
        // Entries past the end of the file are useless; drop them so chains stay bounded.
        fat.truncate(sector_limit as usize);
        this.fat = fat;

        // Directory.
        let dir_chain = chain(&this.fat, le32(&head, 0x30), usize::MAX)?;
        if dir_chain.is_empty() {
            return Err(bad("empty directory"));
        }
        let v3 = shift == 9;
        for &id in &dir_chain {
            let s = this.sector(src, id)?;
            for e in s.as_chunks::<128>().0 {
                this.entries.push(parse_entry(e, v3));
            }
        }
        let root = &this.entries[0];
        if root.kind != TYPE_ROOT {
            return Err(bad("first directory entry is not the root"));
        }

        // Mini FAT and mini stream.
        let mini_len = root.size;
        let mini_start = root.start;
        let minifat_chain = chain(&this.fat, le32(&head, 0x3c), usize::MAX)?;
        for &id in &minifat_chain {
            let s = this.sector(src, id)?;
            this.minifat.extend((0..per).map(|i| le32(&s, 4 * i)));
        }
        let mini_sectors = usize::try_from(mini_len.div_ceil(ss)).unwrap_or(usize::MAX);
        this.mini_stream = chain(&this.fat, mini_start, mini_sectors)?;
        if (this.mini_stream.len() as u64) < mini_len.div_ceil(ss) {
            return Err(bad("mini stream chain is shorter than its size"));
        }
        // Mini sectors past the mini stream's end are useless.
        this.minifat
            .truncate(usize::try_from(mini_len.div_ceil(1 << MINI_SHIFT)).unwrap_or(usize::MAX));

        this.flatten()?;
        Ok(this)
    }

    fn sector(&self, src: &BlobReader, id: u32) -> Result<Vec<u8>> {
        let ss = 1u64 << self.shift;
        let at = (u64::from(id) + 1) << self.shift;
        if at.checked_add(ss).is_none_or(|end| end > self.len) {
            // A short final sector is padded; anything further is out of range.
            if at >= self.len {
                return Err(bad("sector past the end of the file"));
            }
            let mut s = read_at(src, at, usize::try_from(self.len - at).unwrap_or(0), NAME)?;
            s.resize(1 << self.shift, 0);
            return Ok(s);
        }
        read_at(src, at, 1 << self.shift, NAME)
    }

    /// Walks the directory's trees from the root, recording every reachable entry once.
    fn flatten(&mut self) -> Result<()> {
        let count = self.entries.len();
        let mut seen = vec![false; count];
        seen[0] = true;
        // (storage's child pointer, its node index, depth)
        let mut pending = vec![(self.entries[0].child, None::<usize>, 0usize)];
        while let Some((top, parent, depth)) = pending.pop() {
            if depth > MAX_DEPTH {
                return Err(bad("storages nested too deeply"));
            }
            let mut stack = vec![top];
            let mut siblings = Vec::new();
            while let Some(id) = stack.pop() {
                if id == NONE {
                    continue;
                }
                let i = id as usize;
                if i >= count {
                    return Err(bad("directory entry index out of range"));
                }
                if std::mem::replace(&mut seen[i], true) {
                    return Err(bad("directory tree loops"));
                }
                let e = &self.entries[i];
                stack.push(e.right);
                stack.push(e.left);
                siblings.push(id);
            }
            // Tree order is by length, then case-insensitively; list by name instead.
            siblings.sort_by(|&a, &b| {
                self.entries[a as usize]
                    .name
                    .cmp(&self.entries[b as usize].name)
            });
            for id in siblings {
                let e = &self.entries[id as usize];
                match e.kind {
                    TYPE_STORAGE => {
                        let node = self.nodes.len();
                        self.nodes.push(Node { entry: id, parent });
                        pending.push((e.child, Some(node), depth + 1));
                    }
                    TYPE_STREAM => self.nodes.push(Node { entry: id, parent }),
                    _ => {}
                }
            }
        }
        Ok(())
    }

    /// The file ranges holding a stream's bytes, in order and merged where adjacent.
    pub(crate) fn extents(&self, entry: &DirEntry) -> Result<Vec<(u64, u64)>> {
        let mut out: Vec<(u64, u64)> = Vec::new();
        let mut push = |at: u64, len: u64| -> Result<()> {
            if at.checked_add(len).is_none_or(|end| end > self.len) {
                return Err(bad("stream data runs past the end of the file"));
            }
            match out.last_mut() {
                Some((a, l)) if *a + *l == at => *l += len,
                _ => out.push((at, len)),
            }
            Ok(())
        };
        let size = entry.size;
        if size == 0 {
            return Ok(out);
        }
        if size < self.mini_cutoff {
            let unit = 1u64 << MINI_SHIFT;
            let need = size.div_ceil(unit);
            let ids = chain(
                &self.minifat,
                entry.start,
                usize::try_from(need).unwrap_or(usize::MAX),
            )?;
            if (ids.len() as u64) < need {
                return Err(bad("mini stream chain is shorter than its size"));
            }
            let mask = (1u64 << self.shift) - 1;
            let mut left = size;
            for id in ids {
                let off = u64::from(id) << MINI_SHIFT;
                let sector = self
                    .mini_stream
                    .get(usize::try_from(off >> self.shift).unwrap_or(usize::MAX))
                    .ok_or_else(|| bad("mini sector outside the mini stream"))?;
                let at = ((u64::from(*sector) + 1) << self.shift) + (off & mask);
                let n = left.min(unit);
                push(at, n)?;
                left -= n;
            }
        } else {
            let unit = 1u64 << self.shift;
            let need = size.div_ceil(unit);
            let ids = chain(
                &self.fat,
                entry.start,
                usize::try_from(need).unwrap_or(usize::MAX),
            )?;
            if (ids.len() as u64) < need {
                return Err(bad("stream chain is shorter than its size"));
            }
            let mut left = size;
            for id in ids {
                let n = left.min(unit);
                push((u64::from(id) + 1) << self.shift, n)?;
                left -= n;
            }
        }
        Ok(out)
    }

    /// A reader over one stream's bytes.
    pub(crate) fn reader(&self, src: &BlobReader, entry: &DirEntry) -> Result<StreamReader> {
        Ok(StreamReader {
            src: src.clone(),
            extents: self.extents(entry)?,
            next: 0,
            left: 0,
        })
    }

    /// Reads a whole stream (bounded by the file's size, which its chain was checked
    /// against).
    pub(crate) fn read(&self, src: &BlobReader, entry: &DirEntry) -> Result<Vec<u8>> {
        let mut r = self.reader(src, entry)?;
        let mut buf = Vec::with_capacity(usize::try_from(entry.size).unwrap_or(0));
        r.read_to_end(&mut buf)?;
        if buf.len() as u64 != entry.size {
            return Err(bad("stream is truncated"));
        }
        Ok(buf)
    }
}

/// Follows a sector chain for at most `limit` sectors.
fn chain(table: &[u32], start: u32, limit: usize) -> Result<Vec<u32>> {
    let mut out = Vec::new();
    let mut id = start;
    while id != END && id != NONE && out.len() < limit {
        if id as usize >= table.len() {
            return Err(bad("sector chain points outside the file"));
        }
        if out.len() >= table.len() {
            return Err(bad("sector chain loops"));
        }
        out.push(id);
        id = table[id as usize];
    }
    Ok(out)
}

fn parse_entry(e: &[u8], v3: bool) -> DirEntry {
    let name_len = usize::from(le16(e, 0x40)).min(64) / 2;
    let mut name: Vec<u16> = (0..name_len.saturating_sub(1))
        .map(|i| le16(e, 2 * i))
        .collect();
    if let Some(end) = name.iter().position(|&c| c == 0) {
        name.truncate(end);
    }
    let mut clsid = [0u8; 16];
    clsid.copy_from_slice(&e[0x50..0x60]);
    let size = le64(e, 0x78);
    let mtime = le64(e, 0x6c);
    DirEntry {
        name,
        kind: e[0x42],
        left: le32(e, 0x44),
        right: le32(e, 0x48),
        child: le32(e, 0x4c),
        clsid,
        mtime: if mtime == 0 {
            None
        } else {
            time::filetime(mtime)
        },
        start: le32(e, 0x74),
        // Version 3 files may hold junk in the high half.
        size: if v3 { size & 0xffff_ffff } else { size },
    }
}

/// Reads a stream's extents in order.
#[derive(Debug)]
pub(crate) struct StreamReader {
    src: BlobReader,
    extents: Vec<(u64, u64)>,
    next: usize,
    left: u64,
}

impl Read for StreamReader {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        while self.left == 0 {
            let Some(&(at, len)) = self.extents.get(self.next) else {
                return Ok(0);
            };
            self.next += 1;
            self.src.seek(SeekFrom::Start(at))?;
            self.left = len;
        }
        let want = buf
            .len()
            .min(usize::try_from(self.left).unwrap_or(usize::MAX));
        let n = self.src.read(&mut buf[..want])?;
        if n == 0 && want > 0 {
            return Err(bad("stream is truncated").into());
        }
        self.left -= n as u64;
        Ok(n)
    }
}
