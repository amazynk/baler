//! ext2, ext3 and ext4 file systems: block maps and extent trees (uninitialized extents
//! read as zeros), inline data, fast and slow symlinks, hard links, device nodes as special
//! entries, `meta_bg` descriptor layouts and 64-bit block numbers. Directories are read
//! linearly, which also covers hashed (htree) ones. A volume that needs recovery has its
//! journal replayed in memory first (see [`journal`]), then its fast commits (see
//! [`fast_commit`]).
//!
//! Directories are read while listing; a file's block map is only resolved when it is
//! opened. Layout per the kernel's ext4 documentation (`Documentation/filesystems/ext4`).

mod fast_commit;
mod journal;

use std::{collections::HashMap, fmt::Write as _, io::Read, sync::Arc, time::SystemTime};

use baler_core::{ArchivePath, EntryKind, Error, Result};
use baler_format_legacy::{Member, time};
use baler_format_volume::{
    Data, FileSystem, Listing, MAX_DEPTH, MAX_ENTRIES, MAX_METADATA, ReadAt, Run, RunReader,
    Volume, component, join, le16, le32, push_run, read_exact_at, read_vec, truncate_runs,
};

const NAME: &str = "ext";
const ROOT: u32 = 2;
const EXTENTS_FL: u32 = 0x8_0000;
const INLINE_DATA_FL: u32 = 0x1000_0000;
const INCOMPAT_FILETYPE: u32 = 0x2;
const INCOMPAT_META_BG: u32 = 0x10;
const INCOMPAT_64BIT: u32 = 0x80;
const RO_COMPAT_SPARSE_SUPER: u32 = 0x1;
const COMPAT_HAS_JOURNAL: u32 = 0x4;
const INCOMPAT_RECOVER: u32 = 0x4;
/// Runs per file; real files rarely have more than a few thousand extents.
const MAX_RUNS: usize = 1 << 20;

fn bad(what: impl std::fmt::Display) -> Error {
    Error::corrupt(NAME, what)
}

/// Whether `vol` holds an ext2/3/4 superblock.
#[must_use]
pub fn probe(vol: &dyn ReadAt) -> bool {
    let mut sb = [0u8; 1024];
    read_exact_at(vol, 1024, &mut sb, NAME).is_ok() && Geometry::parse(&sb).is_ok()
}

#[derive(Debug)]
struct Geometry {
    block: u64,
    inode_size: u64,
    inodes_per_group: u32,
    inodes: u32,
    incompat: u32,
    /// Each group's inode table, as a block number.
    inode_tables: Vec<u64>,
}

impl Geometry {
    fn parse(sb: &[u8]) -> Result<Self> {
        if le16(sb, 56) != 0xef53 {
            return Err(bad("no superblock"));
        }
        let log = le32(sb, 24);
        if log > 6 {
            return Err(bad("unusual block size"));
        }
        let block = 1024u64 << log;
        let rev = le32(sb, 76);
        let inode_size = if rev == 0 {
            128
        } else {
            u64::from(le16(sb, 88))
        };
        let inodes_per_group = le32(sb, 40);
        let blocks_per_group = le32(sb, 32);
        if inode_size < 128
            || !inode_size.is_power_of_two()
            || inode_size > block
            || inodes_per_group == 0
            || blocks_per_group == 0
        {
            return Err(bad("bad superblock geometry"));
        }
        Ok(Self {
            block,
            inode_size,
            inodes_per_group,
            inodes: le32(sb, 0),
            incompat: if rev == 0 { 0 } else { le32(sb, 96) },
            inode_tables: Vec::new(),
        })
    }
}

fn has_super(group: u64, sparse: bool) -> bool {
    if !sparse || group <= 1 {
        return true;
    }
    [3u64, 5, 7].iter().any(|&base| {
        let mut n = base;
        while n < group {
            n *= base;
        }
        n == group
    })
}

/// Reads the group descriptors' inode-table locations.
fn inode_tables(vol: &dyn ReadAt, sb: &[u8], g: &Geometry) -> Result<Vec<u64>> {
    let blocks = u64::from(le32(sb, 4))
        | if g.incompat & INCOMPAT_64BIT != 0 {
            u64::from(le32(sb, 0x150)) << 32
        } else {
            0
        };
    let first_data = u64::from(le32(sb, 20));
    let per_group = u64::from(le32(sb, 32));
    let groups = blocks.saturating_sub(first_data).div_ceil(per_group);
    let desc = if g.incompat & INCOMPAT_64BIT != 0 {
        u64::from(le16(sb, 254)).max(32)
    } else {
        32
    };
    if groups == 0 || groups.saturating_mul(desc) > MAX_METADATA {
        return Err(bad("bad group count"));
    }
    if u64::from(g.inodes).div_ceil(u64::from(g.inodes_per_group)) > groups {
        return Err(bad("more inodes than groups hold"));
    }
    let per_block = g.block / desc;
    let sparse = le32(sb, 100) & RO_COMPAT_SPARSE_SUPER != 0;
    let first_meta = if g.incompat & INCOMPAT_META_BG != 0 {
        u64::from(le32(sb, 0x104))
    } else {
        u64::MAX
    };
    let mut tables = Vec::with_capacity(groups as usize);
    let mut block_cache: Option<(u64, Vec<u8>)> = None;
    for group in 0..groups {
        let meta_group = group / per_block;
        let block_no = if meta_group < first_meta {
            first_data + 1 + meta_group
        } else {
            let first = meta_group * per_block;
            first_data + first * per_group + u64::from(has_super(first, sparse))
        };
        if block_cache.as_ref().is_none_or(|(b, _)| *b != block_no) {
            let data = read_vec(vol, block_no * g.block, g.block, NAME)?;
            block_cache = Some((block_no, data));
        }
        let d = &block_cache.as_ref().expect("filled").1;
        let at = ((group % per_block) * desc) as usize;
        let mut table = u64::from(le32(d, at + 8));
        if desc >= 64 {
            table |= u64::from(le32(d, at + 0x28)) << 32;
        }
        tables.push(table);
    }
    Ok(tables)
}

#[derive(Debug, Clone)]
struct Inode {
    ino: u32,
    raw: Vec<u8>,
    mode: u16,
    size: u64,
    flags: u32,
    links: u16,
}

impl Inode {
    fn kind(&self) -> u16 {
        self.mode & 0xf000
    }

    fn mtime(&self) -> Option<SystemTime> {
        let base = i64::from(le32(&self.raw, 16).cast_signed());
        let extra = if self.raw.len() >= 0x8c && u64::from(le16(&self.raw, 128)) + 128 >= 0x8c {
            i64::from(le32(&self.raw, 0x88) & 3) << 32
        } else {
            0
        };
        time::unix(base + extra)
    }

    /// The `i_block` area: block map, extent root, inline data or a fast symlink.
    fn i_block(&self) -> &[u8] {
        &self.raw[40..100]
    }

    /// The `system.data` extended attribute that continues inline data.
    fn inline_xattr(&self) -> Option<&[u8]> {
        let extra = usize::from(le16(&self.raw, 128));
        let start = 128 + extra;
        if self.raw.len() < start + 4 || le32(&self.raw, start) != 0xea02_0000 {
            return None;
        }
        let base = start + 4;
        let mut p = base;
        while p + 16 <= self.raw.len() && le32(&self.raw, p) != 0 {
            let name_len = usize::from(self.raw[p]);
            let index = self.raw[p + 1];
            let off = usize::from(le16(&self.raw, p + 2));
            let size = le32(&self.raw, p + 8) as usize;
            let name = self.raw.get(p + 16..p + 16 + name_len)?;
            if index == 7 && name == b"data" {
                return self.raw.get(base + off..base + off + size);
            }
            p += (16 + name_len).div_ceil(4) * 4;
        }
        None
    }

    fn inline_data(&self) -> Vec<u8> {
        let mut out = self.i_block().to_vec();
        if let Some(more) = self.inline_xattr() {
            out.extend_from_slice(more);
        }
        out
    }
}

struct Ext {
    vol: Volume,
    g: Geometry,
    /// Fast commits replayed over the volume, if any.
    fc: Option<fast_commit::FastCommits>,
}

impl Ext {
    fn inode(&self, n: u32) -> Result<Inode> {
        if n == 0 || n > self.g.inodes {
            return Err(bad(format!("inode {n} out of range")));
        }
        let group = (n - 1) / self.g.inodes_per_group;
        let index = u64::from((n - 1) % self.g.inodes_per_group);
        let table = *self
            .g
            .inode_tables
            .get(group as usize)
            .ok_or_else(|| bad("inode group out of range"))?;
        let at = table
            .checked_mul(self.g.block)
            .and_then(|t| t.checked_add(index * self.g.inode_size))
            .ok_or_else(|| bad("inode table out of range"))?;
        let mut raw = read_vec(&*self.vol, at, self.g.inode_size, NAME)?;
        if let Some(fc) = &self.fc {
            fc.merge_inode(n, &mut raw);
        }
        let size = u64::from(le32(&raw, 4)) | (u64::from(le32(&raw, 108)) << 32);
        Ok(Inode {
            ino: n,
            mode: le16(&raw, 0),
            size,
            flags: le32(&raw, 32),
            links: le16(&raw, 26),
            raw,
        })
    }

    /// The runs holding an inode's first `size` bytes.
    fn runs(&self, inode: &Inode) -> Result<Vec<Run>> {
        let blocks = inode.size.div_ceil(self.g.block);
        let mut map: Vec<(u64, u64, Option<u64>)> = Vec::new();
        if inode.flags & EXTENTS_FL != 0 {
            self.extents(inode.i_block(), 0, &mut map)?;
        } else {
            self.block_map(inode.i_block(), blocks, &mut map)?;
        }
        if let Some(fc) = &self.fc {
            fc.apply_ranges(inode.ino, &mut map);
        }
        map.sort_by_key(|e| e.0);
        let mut runs = Vec::new();
        let mut next = 0u64;
        for (logical, len, physical) in map {
            if logical >= blocks {
                break;
            }
            if logical < next {
                return Err(bad("overlapping extents"));
            }
            push_run(&mut runs, Run::hole((logical - next) * self.g.block));
            let len = len.min(blocks - logical);
            let run = match physical {
                Some(p) => Run::at(
                    p.checked_mul(self.g.block)
                        .ok_or_else(|| bad("extent out of range"))?,
                    len * self.g.block,
                ),
                None => Run::hole(len * self.g.block),
            };
            push_run(&mut runs, run);
            next = logical + len;
            if runs.len() > MAX_RUNS {
                return Err(bad("too many extents"));
            }
        }
        truncate_runs(&mut runs, inode.size);
        Ok(runs)
    }

    /// Collects `(logical block, length, physical block)` from an extent (sub)tree.
    fn extents(
        &self,
        node: &[u8],
        depth: u32,
        out: &mut Vec<(u64, u64, Option<u64>)>,
    ) -> Result<()> {
        if le16(node, 0) != 0xf30a || depth > 5 {
            return Err(bad("bad extent header"));
        }
        let entries = usize::from(le16(node, 2));
        let level = le16(node, 6);
        if 12 + entries * 12 > node.len() {
            return Err(bad("extent node overflows"));
        }
        for i in 0..entries {
            let e = &node[12 + i * 12..24 + i * 12];
            if level == 0 {
                let logical = u64::from(le32(e, 0));
                let raw_len = le16(e, 4);
                let (len, initialized) = if raw_len > 32768 {
                    (raw_len - 32768, false)
                } else {
                    (raw_len, true)
                };
                let start = (u64::from(le16(e, 6)) << 32) | u64::from(le32(e, 8));
                out.push((logical, u64::from(len), initialized.then_some(start)));
                if out.len() > MAX_RUNS {
                    return Err(bad("too many extents"));
                }
            } else {
                let leaf = (u64::from(le16(e, 8)) << 32) | u64::from(le32(e, 4));
                let child = read_vec(
                    &*self.vol,
                    leaf.checked_mul(self.g.block)
                        .ok_or_else(|| bad("extent out of range"))?,
                    self.g.block,
                    NAME,
                )?;
                self.extents(&child, depth + 1, out)?;
            }
        }
        Ok(())
    }

    /// Collects the mapped blocks of a classic (ext2/3) block map.
    fn block_map(
        &self,
        i_block: &[u8],
        blocks: u64,
        out: &mut Vec<(u64, u64, Option<u64>)>,
    ) -> Result<()> {
        let per = self.g.block / 4;
        let mut logical = 0u64;
        for i in 0..12 {
            if logical >= blocks {
                return Ok(());
            }
            push_block(out, logical, le32(i_block, i * 4));
            logical += 1;
        }
        for (level, slot) in [(1u32, 12usize), (2, 13), (3, 14)] {
            if logical >= blocks {
                return Ok(());
            }
            let span = per.pow(level);
            let ptr = le32(i_block, slot * 4);
            if ptr != 0 {
                self.indirect(ptr, level, logical, blocks, out)?;
            }
            logical += span;
        }
        Ok(())
    }

    fn indirect(
        &self,
        ptr: u32,
        level: u32,
        first: u64,
        blocks: u64,
        out: &mut Vec<(u64, u64, Option<u64>)>,
    ) -> Result<()> {
        let per = self.g.block / 4;
        let data = read_vec(
            &*self.vol,
            u64::from(ptr) * self.g.block,
            self.g.block,
            NAME,
        )?;
        let span = per.pow(level - 1);
        for i in 0..per {
            let logical = first + i * span;
            if logical >= blocks {
                break;
            }
            let p = le32(&data, (i * 4) as usize);
            if p == 0 {
                continue;
            }
            if level == 1 {
                push_block(out, logical, p);
            } else {
                self.indirect(p, level - 1, logical, blocks, out)?;
            }
            if out.len() > MAX_RUNS {
                return Err(bad("too many blocks"));
            }
        }
        Ok(())
    }

    fn contents(&self, inode: &Inode) -> Result<Data> {
        if inode.flags & INLINE_DATA_FL != 0 {
            let mut data = inode.inline_data();
            data.truncate(usize::try_from(inode.size).unwrap_or(usize::MAX));
            return Ok(Data::Inline(data.into()));
        }
        Ok(Data::Runs(self.runs(inode)?.into()))
    }

    fn read_all(&self, inode: &Inode) -> Result<Vec<u8>> {
        if inode.size > MAX_METADATA {
            return Err(bad("directory too large"));
        }
        let data = self.contents(inode)?;
        let mut out = Vec::new();
        baler_format_volume::open_data(self, &data, inode.size)?.read_to_end(&mut out)?;
        Ok(out)
    }

    fn symlink_target(&self, inode: &Inode) -> Result<String> {
        let fast = inode.flags & (EXTENTS_FL | INLINE_DATA_FL) == 0
            && inode.size < 60
            && le32(&inode.raw, 28)
                == if le32(&inode.raw, 104) == 0 {
                    0
                } else {
                    (self.g.block / 512) as u32
                };
        let bytes = if fast {
            inode.i_block()[..inode.size as usize].to_vec()
        } else {
            if inode.size > 4096 {
                return Err(bad("symlink target too long"));
            }
            self.read_all(inode)?
        };
        Ok(String::from_utf8_lossy(&bytes).into_owned())
    }
}

fn push_block(out: &mut Vec<(u64, u64, Option<u64>)>, logical: u64, physical: u32) {
    if physical == 0 {
        return;
    }
    if let Some(last) = out.last_mut()
        && let Some(p) = last.2
        && last.0 + last.1 == logical
        && p + last.1 == u64::from(physical)
    {
        last.1 += 1;
        return;
    }
    out.push((logical, 1, Some(u64::from(physical))));
}

impl FileSystem for Ext {
    fn volume(&self) -> &Volume {
        &self.vol
    }

    fn open_custom(&self, id: u64, size: u64) -> Result<Box<dyn Read + Send + '_>> {
        let inode = self.inode(u32::try_from(id).map_err(|_| bad("bad inode"))?)?;
        let runs = self.runs(&inode)?;
        Ok(Box::new(RunReader::new(self.vol.clone(), runs, size)))
    }
}

/// Lists an ext2/3/4 volume.
pub fn open(vol: Volume) -> Result<Listing> {
    let sb = read_vec(&*vol, 1024, 1024, NAME)?;
    let mut g = Geometry::parse(&sb)?;
    g.inode_tables = inode_tables(&*vol, &sb, &g)?;
    let mut ext = Ext { vol, g, fc: None };
    let mut notes = Vec::new();
    if le32(&sb, 92) & COMPAT_HAS_JOURNAL != 0 && ext.g.incompat & INCOMPAT_RECOVER != 0 {
        match recover(&ext, &sb) {
            Ok(Some((replayed, fc, note))) => {
                // Read everything again through the replayed blocks.
                let vol: Volume = Arc::new(replayed);
                let sb = read_vec(&*vol, 1024, 1024, NAME)?;
                let mut g = Geometry::parse(&sb)?;
                g.inode_tables = inode_tables(&*vol, &sb, &g)?;
                ext = Ext { vol, g, fc };
                notes.push(note);
            }
            Ok(None) => {}
            Err(e) => notes.push(format!(
                "the volume was not cleanly unmounted and its journal could not be replayed \
                 ({e}); files are shown as last written to their place"
            )),
        }
    }
    let mut walk = Walk {
        ext: &ext,
        members: Vec::new(),
        links: HashMap::new(),
        open_dirs: Vec::new(),
    };
    let root = ext.inode(ROOT)?;
    walk.dir(ROOT, &root, "", 0)?;
    let members = walk.members;
    Ok(Listing {
        notes,
        ..Listing::new(Box::new(ext), members)
    })
}

/// What recovery found: the volume with the replayed blocks laid over it, the fast commits
/// to apply on top, and a note saying so.
type Recovered = (journal::Overlay, Option<fast_commit::FastCommits>, String);

/// Replays the journal of a volume that needs recovery (`None` if there was nothing to
/// replay).
fn recover(ext: &Ext, sb: &[u8]) -> Result<Option<Recovered>> {
    let inum = le32(sb, 0xe0);
    if inum == 0 {
        return Err(Error::Unsupported("external journals".into()));
    }
    let inode = ext.inode(inum)?;
    let runs = ext.runs(&inode)?;
    let r = journal::replay(&*ext.vol, &runs, inode.size)?;
    let fc = fast_commit::scan(&r.fast_commits, r.next_tid);
    if r.blocks.is_empty() && fc.is_empty() {
        return Ok(None);
    }
    let mut note = format!(
        "the volume was not cleanly unmounted: {} journal transaction{} replayed in memory \
         ({} block{})",
        r.transactions,
        if r.transactions == 1 { "" } else { "s" },
        r.blocks.len(),
        if r.blocks.len() == 1 { "" } else { "s" },
    );
    if !fc.is_empty() {
        let _ = write!(
            note,
            ", then {} fast commit{} ({} change{})",
            fc.commits,
            if fc.commits == 1 { "" } else { "s" },
            fc.tags,
            if fc.tags == 1 { "" } else { "s" },
        );
    }
    if r.bad_blocks > 0 {
        let one = r.bad_blocks == 1;
        let _ = write!(
            note,
            "; {} logged block{} failed {} checksum and {} skipped",
            r.bad_blocks,
            if one { "" } else { "s" },
            if one { "its" } else { "their" },
            if one { "was" } else { "were" },
        );
    }
    Ok(Some((
        journal::Overlay {
            inner: ext.vol.clone(),
            block: ext.g.block,
            blocks: r.blocks,
        },
        (!fc.is_empty()).then_some(fc),
        note,
    )))
}

struct Walk<'a> {
    ext: &'a Ext,
    members: Vec<Member<Data>>,
    /// Inodes with several names: the first path seen.
    links: HashMap<u32, String>,
    /// Directory inodes being walked, to catch loops.
    open_dirs: Vec<u32>,
}

impl Walk<'_> {
    fn dir(&mut self, ino: u32, inode: &Inode, prefix: &str, depth: usize) -> Result<()> {
        if depth > MAX_DEPTH || self.open_dirs.contains(&ino) {
            return Err(bad("directory tree loops or is too deep"));
        }
        self.open_dirs.push(ino);
        let data = self.ext.read_all(inode)?;
        let mut found = Vec::new();
        if inode.flags & INLINE_DATA_FL != 0 {
            // Inline directories start with the parent's inode number instead of `.`/`..`.
            // The `i_block` part and the xattr part are separate entry areas.
            let first = data.get(4..data.len().min(60)).unwrap_or_default().to_vec();
            let rest = data.get(60..).unwrap_or_default().to_vec();
            self.entries(&first, &mut found)?;
            self.entries(&rest, &mut found)?;
        } else {
            let block = self.ext.g.block as usize;
            for chunk in data.chunks(block) {
                self.entries(chunk, &mut found)?;
            }
        }
        if let Some(fc) = &self.ext.fc {
            fc.apply_dentries(ino, &mut found);
        }
        for (name, child) in found {
            let Some(name) = component(&String::from_utf8_lossy(&name)) else {
                continue;
            };
            if self.members.len() >= MAX_ENTRIES {
                return Err(bad("too many entries"));
            }
            self.entry(child, &join(prefix, &name), depth)?;
        }
        self.open_dirs.pop();
        Ok(())
    }

    /// Collects a directory block's live entries: `(name, inode)`.
    fn entries(&self, b: &[u8], found: &mut Vec<(Vec<u8>, u32)>) -> Result<()> {
        let filetype = self.ext.g.incompat & INCOMPAT_FILETYPE != 0;
        let mut p = 0;
        while p + 8 <= b.len() {
            let ino = le32(b, p);
            let rec_len = usize::from(le16(b, p + 4));
            let name_len = usize::from(b[p + 6]);
            if rec_len < 8 || p + rec_len > b.len() {
                // Inline areas end with padding; anything else is corrupt.
                break;
            }
            let name = b.get(p + 8..p + 8 + name_len).unwrap_or_default();
            let type_byte = b[p + 7];
            p += rec_len;
            if ino == 0 || (filetype && type_byte == 0xde) {
                continue;
            }
            if found.len() >= MAX_ENTRIES {
                return Err(bad("too many entries"));
            }
            found.push((name.to_vec(), ino));
        }
        Ok(())
    }

    fn entry(&mut self, ino: u32, path: &str, depth: usize) -> Result<()> {
        let inode = match self.ext.inode(ino) {
            Ok(i) => i,
            Err(e) => {
                let mut m = Member::new(
                    path.to_owned(),
                    EntryKind::File,
                    Data::unreadable(format!("this file ({e})")),
                );
                m.size = 0;
                self.members.push(m);
                return Ok(());
            }
        };
        let mut m = Member::new(path.to_owned(), EntryKind::File, Data::Empty);
        m.mode = Some(u32::from(inode.mode & 0o7777));
        m.mtime = inode.mtime();
        match inode.kind() {
            0x4000 => {
                m.kind = EntryKind::Dir;
                self.members.push(m);
                return self.dir(ino, &inode, path, depth + 1);
            }
            0xa000 => {
                m.kind = match self.ext.symlink_target(&inode) {
                    Ok(t) => EntryKind::Symlink(t),
                    Err(_) => EntryKind::Special,
                };
            }
            0x8000 => {
                if inode.links > 1 {
                    if let Some(first) = self.links.get(&ino) {
                        m.kind = EntryKind::Hardlink(ArchivePath::new(first)?);
                        self.members.push(m);
                        return Ok(());
                    }
                    self.links.insert(ino, path.to_owned());
                }
                m.size = inode.size;
                m.packed = u64::from(le32(&inode.raw, 28)) * 512;
                m.meta = if inode.size == 0 {
                    Data::Empty
                } else if inode.flags & INLINE_DATA_FL != 0 {
                    self.ext.contents(&inode)?
                } else {
                    Data::Custom(u64::from(ino))
                };
            }
            _ => m.kind = EntryKind::Special,
        }
        self.members.push(m);
        Ok(())
    }
}
