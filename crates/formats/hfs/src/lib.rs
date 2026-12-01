//! HFS+ and HFSX volumes (also inside a classic HFS wrapper): the catalog B-tree, data
//! forks with extents-overflow records, hard links (through the private metadata folder),
//! directory hard links (Time Machine; through the private directory-data folder),
//! symlinks, and decmpfs transparent compression (zlib, LZVN and LZFSE, inline or in the
//! resource fork). A non-empty resource fork becomes an `AppleDouble` file `._name` beside
//! its file, as macOS writes on file systems without forks (and as baler's `StuffIt` reader
//! does). Names come out in NFC. Layout per Apple's TN1150; decmpfs per afsctool and
//! 7-Zip's `HfsHandler`.

pub mod decmpfs;

use std::{
    collections::{HashMap, HashSet},
    io::{Cursor, Read},
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use baler_core::{ArchivePath, EntryKind, Error, Result};
use baler_format_legacy::Member;
use baler_format_volume::{
    Data, FileSystem, Listing, MAX_ENTRIES, MAX_METADATA, ReadAt, Run, RunReader, Slice, Volume,
    be16, be32, be64, component, join, push_run, read_exact_at, read_runs_at, read_vec,
    truncate_runs, utf16be,
};
use decmpfs::Decmpfs;
use unicode_normalization::UnicodeNormalization;

const NAME: &str = "hfs";
const ROOT_PARENT: u32 = 1;
const ROOT: u32 = 2;
const EXTENTS_FILE: u32 = 3;
const CATALOG_FILE: u32 = 4;
const ATTRIBUTES_FILE: u32 = 8;
const MAX_NODES: u32 = 1 << 24;

fn bad(what: impl std::fmt::Display) -> Error {
    Error::corrupt(NAME, what)
}

/// Where the HFS+ volume starts: 0, or inside a classic HFS wrapper.
fn locate(vol: &dyn ReadAt) -> Option<u64> {
    let mut h = [0u8; 512];
    read_exact_at(vol, 1024, &mut h, NAME).ok()?;
    match &h[0..2] {
        b"H+" | b"HX" => Some(0),
        b"BD" if &h[0x7c..0x7e] == b"H+" => {
            let block = u64::from(be32(&h, 0x14));
            let first = u64::from(be16(&h, 0x1c));
            let start = u64::from(be16(&h, 0x7e));
            Some(first * 512 + start * block)
        }
        _ => None,
    }
}

/// Whether `vol` holds an HFS+ or HFSX volume.
#[must_use]
pub fn probe(vol: &dyn ReadAt) -> bool {
    locate(vol).is_some()
}

#[derive(Debug, Clone, Copy)]
struct Fork {
    size: u64,
    extents: [(u32, u32); 8],
}

impl Fork {
    fn parse(b: &[u8]) -> Self {
        let mut extents = [(0, 0); 8];
        for (i, e) in extents.iter_mut().enumerate() {
            *e = (be32(b, 16 + i * 8), be32(b, 20 + i * 8));
        }
        Self {
            size: be64(b, 0),
            extents,
        }
    }
}

/// Extents-overflow records: `(fork type, file ID)` → `(start block, extents)`.
type Overflow = HashMap<(u8, u32), Vec<(u32, [(u32, u32); 8])>>;

struct Hfs {
    vol: Volume,
    block: u64,
    /// Extents-overflow records: `(fork type, file ID)` → `(start block, extents)`.
    overflow: Overflow,
    custom: Vec<Custom>,
}

enum Custom {
    /// An `AppleDouble` header, then the resource fork.
    AppleDouble {
        header: Vec<u8>,
        runs: Vec<Run>,
    },
    Compressed(Decmpfs),
}

impl Hfs {
    /// A fork's runs, with its overflow extents.
    fn runs(&self, fork: &Fork, kind: u8, id: u32) -> Result<Vec<Run>> {
        let mut runs = Vec::new();
        let add = |exts: &[(u32, u32)], runs: &mut Vec<Run>| {
            for &(start, count) in exts {
                if count == 0 {
                    continue;
                }
                push_run(
                    runs,
                    Run::at(u64::from(start) * self.block, u64::from(count) * self.block),
                );
            }
        };
        add(&fork.extents, &mut runs);
        let mut have: u64 = runs.iter().map(|r| r.len).sum();
        if have < fork.size
            && let Some(more) = self.overflow.get(&(kind, id))
        {
            for (_, exts) in more {
                add(exts, &mut runs);
            }
            have = runs.iter().map(|r| r.len).sum();
        }
        if have < fork.size {
            return Err(bad("fork extents are shorter than the fork"));
        }
        truncate_runs(&mut runs, fork.size);
        Ok(runs)
    }

    fn read_fork(&self, runs: &[Run], len: u64) -> Result<Vec<u8>> {
        if len > MAX_METADATA {
            return Err(bad("fork too large to read whole"));
        }
        let mut out = vec![0u8; len as usize];
        read_runs_at(&*self.vol, runs, 0, &mut out, NAME)?;
        Ok(out)
    }
}

impl FileSystem for Hfs {
    fn volume(&self) -> &Volume {
        &self.vol
    }

    fn open_custom(&self, id: u64, size: u64) -> Result<Box<dyn Read + Send + '_>> {
        let c = self
            .custom
            .get(usize::try_from(id).unwrap_or(usize::MAX))
            .ok_or_else(|| bad("no such stream"))?;
        Ok(match c {
            Custom::AppleDouble { header, runs } => Box::new(
                Cursor::new(header.clone())
                    .chain(RunReader::new(self.vol.clone(), runs.clone(), size))
                    .take(size),
            ),
            Custom::Compressed(c) => Box::new(c.reader(&*self.vol, size)),
        })
    }

    fn method(&self, data: &Data) -> Option<std::borrow::Cow<'static, str>> {
        let Data::Custom(id) = data else {
            return None;
        };
        match self.custom.get(*id as usize)? {
            Custom::Compressed(c) => Some(c.method().into()),
            Custom::AppleDouble { .. } => None,
        }
    }
}

/// A B-tree file: its runs and node size.
struct Tree {
    runs: Vec<Run>,
    node: u64,
    first_leaf: u32,
    nodes: u32,
}

impl Tree {
    fn open(fs: &Hfs, fork: &Fork, id: u32) -> Result<Option<Self>> {
        if fork.size == 0 {
            return Ok(None);
        }
        let runs = fs.runs(fork, 0, id)?;
        let mut head = [0u8; 512];
        read_runs_at(&*fs.vol, &runs, 0, &mut head, NAME)?;
        if head[8] != 1 {
            return Err(bad("B-tree has no header node"));
        }
        let node = u64::from(be16(&head, 14 + 18));
        if !node.is_power_of_two() || !(512..=32768).contains(&node) {
            return Err(bad("bad B-tree node size"));
        }
        let nodes = be32(&head, 14 + 22).min(u32::try_from(fork.size / node).unwrap_or(u32::MAX));
        Ok(Some(Self {
            runs,
            node,
            first_leaf: be32(&head, 14 + 10),
            nodes: nodes.min(MAX_NODES),
        }))
    }

    /// Every leaf record, in key order.
    fn leaves(&self, vol: &dyn ReadAt, mut visit: impl FnMut(&[u8]) -> Result<()>) -> Result<()> {
        let mut n = self.first_leaf;
        let mut seen = HashSet::new();
        let mut buf = vec![0u8; self.node as usize];
        while n != 0 {
            if n >= self.nodes || !seen.insert(n) {
                return Err(bad("B-tree leaf chain loops or leaves the tree"));
            }
            read_runs_at(vol, &self.runs, u64::from(n) * self.node, &mut buf, NAME)?;
            if buf[8] != 0xff {
                return Err(bad("B-tree leaf chain reaches a non-leaf node"));
            }
            let count = usize::from(be16(&buf, 10));
            let size = buf.len();
            for i in 0..count {
                let at = size
                    .checked_sub(2 * (i + 1))
                    .ok_or_else(|| bad("bad node"))?;
                let start = usize::from(be16(&buf, at));
                let end = if i + 1 < count && at >= 2 {
                    usize::from(be16(&buf, at - 2))
                } else {
                    size - 2 * (count + 1)
                };
                let rec = buf
                    .get(start..end.max(start))
                    .ok_or_else(|| bad("record outside its node"))?;
                visit(rec)?;
            }
            n = be32(&buf, 0);
        }
        Ok(())
    }
}

/// Splits a record into key and data (data starts at an even offset).
fn key_data(rec: &[u8]) -> Option<(&[u8], &[u8])> {
    let klen = usize::from(be16(rec, 0)) + 2;
    let data = klen + klen % 2;
    Some((rec.get(2..klen)?, rec.get(data..)?))
}

#[derive(Debug, Clone)]
struct Node {
    parent: u32,
    name: String,
    folder: bool,
    id: u32,
    mode: u16,
    owner_flags: u8,
    special: u32,
    mtime: u32,
    file_type: [u8; 4],
    creator: [u8; 4],
    finder: [u8; 32],
    data: Fork,
    rsrc: Fork,
}

fn mac_time(secs: u32) -> Option<SystemTime> {
    // HFS+ dates are UTC seconds since 1904.
    let secs = u64::from(secs).checked_sub(2_082_844_800)?;
    UNIX_EPOCH.checked_add(Duration::from_secs(secs))
}

fn catalog_node(key: &[u8], d: &[u8]) -> Option<Node> {
    let kind = be16(d, 0);
    if !matches!(kind, 1 | 2) {
        return None;
    }
    let parent = be32(key, 0);
    let len = usize::from(be16(key, 4));
    let name: String = utf16be(key.get(6..6 + len * 2)?).nfc().collect();
    let folder = kind == 1;
    if d.len() < if folder { 88 } else { 248 } {
        return None;
    }
    let mut finder = [0u8; 32];
    finder[..16].copy_from_slice(&d[48..64]);
    finder[16..].copy_from_slice(&d[64..80]);
    Some(Node {
        parent,
        name,
        folder,
        id: be32(d, 8),
        mode: be16(d, 42),
        owner_flags: d[41],
        special: be32(d, 44),
        mtime: be32(d, 16),
        file_type: d[48..52].try_into().ok()?,
        creator: d[52..56].try_into().ok()?,
        finder,
        data: if folder {
            Fork::parse(&[0; 80])
        } else {
            Fork::parse(&d[88..168])
        },
        rsrc: if folder {
            Fork::parse(&[0; 80])
        } else {
            Fork::parse(&d[168..248])
        },
    })
}

/// Lists an HFS+ or HFSX volume.
pub fn open(vol: Volume) -> Result<Listing> {
    let start = locate(&*vol).ok_or_else(|| bad("no HFS+ volume header"))?;
    let vol = if start == 0 {
        vol
    } else {
        let size = vol.size();
        Slice::volume(vol, start, size - start.min(size))
    };
    let h = read_vec(&*vol, 1024, 512, NAME)?;
    let block = u64::from(be32(&h, 40));
    if !block.is_power_of_two() || !(512..=1 << 20).contains(&block) {
        return Err(bad("bad allocation block size"));
    }
    let mut fs = Hfs {
        vol,
        block,
        overflow: HashMap::new(),
        custom: Vec::new(),
    };
    if let Some(ext) = Tree::open(&fs, &Fork::parse(&h[192..272]), EXTENTS_FILE)? {
        let mut overflow = Overflow::new();
        ext.leaves(&*fs.vol, |rec| {
            if let Some((key, d)) = key_data(rec)
                && key.len() >= 10
                && d.len() >= 64
            {
                let mut exts = [(0, 0); 8];
                for (i, e) in exts.iter_mut().enumerate() {
                    *e = (be32(d, i * 8), be32(d, i * 8 + 4));
                }
                overflow
                    .entry((key[0], be32(key, 2)))
                    .or_default()
                    .push((be32(key, 6), exts));
            }
            Ok(())
        })?;
        for v in overflow.values_mut() {
            v.sort_by_key(|e| e.0);
        }
        fs.overflow = overflow;
    }
    let catalog = Tree::open(&fs, &Fork::parse(&h[272..352]), CATALOG_FILE)?
        .ok_or_else(|| bad("no catalog"))?;
    let mut nodes: Vec<Node> = Vec::new();
    catalog.leaves(&*fs.vol, |rec| {
        if let Some((key, d)) = key_data(rec)
            && let Some(n) = catalog_node(key, d)
        {
            if nodes.len() >= MAX_ENTRIES {
                return Err(bad("too many catalog records"));
            }
            nodes.push(n);
        }
        Ok(())
    })?;
    let decmpfs = match Tree::open(&fs, &Fork::parse(&h[352..432]), ATTRIBUTES_FILE)? {
        Some(t) => decmpfs_attributes(&fs, &t)?,
        None => HashMap::new(),
    };
    let members = Builder::new(&mut fs, nodes, decmpfs).build()?;
    Ok(Listing::new(Box::new(fs), members))
}

/// The `com.apple.decmpfs` attribute of each file that has one.
fn decmpfs_attributes(fs: &Hfs, tree: &Tree) -> Result<HashMap<u32, Vec<u8>>> {
    let mut out = HashMap::new();
    tree.leaves(&*fs.vol, |rec| {
        let Some((key, d)) = key_data(rec) else {
            return Ok(());
        };
        let len = usize::from(be16(key, 10));
        let Some(name) = key.get(12..12 + len * 2) else {
            return Ok(());
        };
        if utf16be(name) != "com.apple.decmpfs" {
            return Ok(());
        }
        let id = be32(key, 2);
        match be32(d, 0) {
            0x10 => {
                let size = be32(d, 12) as usize;
                if let Some(v) = d.get(16..16 + size) {
                    out.insert(id, v.to_vec());
                }
            }
            0x20 if d.len() >= 88 => {
                let fork = Fork::parse(&d[8..88]);
                if fork.size <= 1 << 20 {
                    let runs = fs.runs(&fork, 0, id)?;
                    out.insert(id, fs.read_fork(&runs, fork.size)?);
                }
            }
            _ => {}
        }
        Ok(())
    })?;
    Ok(out)
}

struct Builder<'a> {
    fs: &'a mut Hfs,
    nodes: Vec<Node>,
    decmpfs: HashMap<u32, Vec<u8>>,
    /// Folder ID → its index in `nodes`.
    folders: HashMap<u32, usize>,
    /// Hard-link targets: inode number → index of the `iNode<n>` file.
    inodes: HashMap<u32, usize>,
    private: HashSet<u32>,
    /// Directory hard links: the linked folder's ID → the links' indices in `nodes`, in
    /// catalog order. The first link whose own place resolves shows the folder; the others
    /// become symlinks to it.
    dir_links: HashMap<u32, Vec<usize>>,
    /// A directory hard link's ID → the folder it links to.
    link_targets: HashMap<u32, u32>,
}

/// Whether a catalog file record is a directory hard link.
fn is_dir_link(n: &Node) -> bool {
    !n.folder && &n.file_type == b"fdrp" && &n.creator == b"MACS"
}

/// `to` as a path relative to the directory `from`.
fn relative(from: &str, to: &str) -> String {
    let up = if from.is_empty() {
        0
    } else {
        from.split('/').count()
    };
    format!("{}{to}", "../".repeat(up))
}

impl<'a> Builder<'a> {
    fn new(fs: &'a mut Hfs, nodes: Vec<Node>, decmpfs: HashMap<u32, Vec<u8>>) -> Self {
        let mut folders = HashMap::new();
        let mut private = HashSet::new();
        for (i, n) in nodes.iter().enumerate() {
            if n.folder {
                folders.insert(n.id, i);
                if n.parent == ROOT
                    && (n.name == "\0\0\0\0HFS+ Private Data"
                        || n.name == ".HFS+ Private Directory Data\r")
                {
                    private.insert(n.id);
                }
            }
        }
        let inodes = nodes
            .iter()
            .enumerate()
            .filter(|(_, n)| !n.folder && private.contains(&n.parent))
            .filter_map(|(i, n)| Some((n.name.strip_prefix("iNode")?.parse().ok()?, i)))
            .collect();
        // Directory inodes are folders `dir_<n>` in the private directory-data folder.
        let dir_inodes: HashMap<u32, u32> = nodes
            .iter()
            .filter(|n| n.folder && private.contains(&n.parent))
            .filter_map(|n| Some((n.name.strip_prefix("dir_")?.parse().ok()?, n.id)))
            .collect();
        let mut dir_links: HashMap<u32, Vec<usize>> = HashMap::new();
        let mut link_targets = HashMap::new();
        for (i, n) in nodes.iter().enumerate() {
            if is_dir_link(n)
                && let Some(&target) = dir_inodes.get(&n.special)
            {
                dir_links.entry(target).or_default().push(i);
                link_targets.insert(n.id, target);
            }
        }
        Self {
            fs,
            nodes,
            decmpfs,
            folders,
            inodes,
            private,
            dir_links,
            link_targets,
        }
    }

    /// A folder's path (`""` for the root), or `None` if hidden, orphaned or looping.
    fn path(
        &self,
        id: u32,
        memo: &mut HashMap<u32, Option<String>>,
        depth: usize,
    ) -> Option<String> {
        if id == ROOT {
            return Some(String::new());
        }
        if self.private.contains(&id) || depth > baler_format_volume::MAX_DEPTH {
            return None;
        }
        if let Some(p) = memo.get(&id) {
            return p.clone();
        }
        memo.insert(id, None);
        // A linked directory shows where its first reachable link is (a link inside its
        // own tree finds the folder still being resolved: that is a cycle, not a place).
        if let Some(links) = self.dir_links.get(&id) {
            let p = links.iter().find_map(|&i| {
                let l = &self.nodes[i];
                let parent = self.path(l.parent, memo, depth + 1)?;
                Some(join(&parent, &name(&l.name)?))
            });
            memo.insert(id, p.clone());
            return p;
        }
        let n = &self.nodes[*self.folders.get(&id)?];
        let parent = self.path(n.parent, memo, depth + 1)?;
        let p = Some(join(&parent, &name(&n.name)?));
        memo.insert(id, p.clone());
        p
    }

    fn build(mut self) -> Result<Vec<Member<Data>>> {
        let mut memo = HashMap::new();
        let mut out = Vec::new();
        let mut linked: HashMap<u32, String> = HashMap::new();
        for i in 0..self.nodes.len() {
            let n = self.nodes[i].clone();
            if n.parent == ROOT_PARENT
                || (n.folder && (n.id == ROOT || self.private.contains(&n.id)))
            {
                continue;
            }
            let Some(dir) = self.path(n.parent, &mut memo, 0) else {
                continue;
            };
            let Some(leaf) = name(&n.name) else {
                continue;
            };
            let path = join(&dir, &leaf);
            let mut m = Member::new(path.clone(), EntryKind::Dir, Data::Empty);
            m.mtime = mac_time(n.mtime);
            if n.mode & 0xf000 != 0 {
                m.mode = Some(u32::from(n.mode & 0o7777));
            }
            if n.folder {
                out.push(m);
                continue;
            }
            // File hard links point at `iNode<n>` in the private folder.
            let target = if &n.file_type == b"hlnk" && &n.creator == b"hfs+" {
                if let Some(first) = linked.get(&n.special) {
                    m.kind = EntryKind::Hardlink(ArchivePath::new(first)?);
                    out.push(m);
                    continue;
                }
                let Some(&t) = self.inodes.get(&n.special) else {
                    m.kind = EntryKind::File;
                    m.meta = Data::unreadable("HFS+ hard links whose target is missing");
                    out.push(m);
                    continue;
                };
                linked.insert(n.special, path.clone());
                self.nodes[t].clone()
            } else if is_dir_link(&n) {
                // A directory hard link: the folder itself at its first link, a symlink to
                // there at the others, and a special entry if it cannot be placed (its
                // target is missing, or every link lies inside the folder itself).
                let folder = self.link_targets.get(&n.id).copied();
                let shown = folder.and_then(|f| self.path(f, &mut memo, 0));
                match (folder, shown) {
                    (Some(id), Some(at)) if at == path => {
                        let inode = &self.nodes[self.folders[&id]];
                        m.mtime = mac_time(inode.mtime);
                        if inode.mode & 0xf000 != 0 {
                            m.mode = Some(u32::from(inode.mode & 0o7777));
                        }
                    }
                    (Some(_), Some(at)) => {
                        m.kind = EntryKind::Symlink(relative(&dir, &at));
                        m.mode = None;
                    }
                    _ => m.kind = EntryKind::Special,
                }
                out.push(m);
                continue;
            } else {
                n
            };
            if target.mode & 0xf000 != 0 && m.mode.is_none() {
                m.mode = Some(u32::from(target.mode & 0o7777));
            }
            out.extend(self.file(&target, m)?);
        }
        Ok(out)
    }

    /// A file's member (and its `AppleDouble` resource fork, if any).
    fn file(&mut self, n: &Node, mut m: Member<Data>) -> Result<Vec<Member<Data>>> {
        m.kind = EntryKind::File;
        let compressed = n.owner_flags & 0x20 != 0;
        if n.mode & 0xf000 == 0xa000 {
            let runs = self.fs.runs(&n.data, 0, n.id)?;
            let target = self.fs.read_fork(&runs, n.data.size.min(4096))?;
            m.kind = EntryKind::Symlink(String::from_utf8_lossy(&target).into_owned());
            return Ok(vec![m]);
        }
        if !matches!(n.mode & 0xf000, 0 | 0x8000) {
            m.kind = EntryKind::Special;
            return Ok(vec![m]);
        }
        if compressed && let Some(attr) = self.decmpfs.get(&n.id).cloned() {
            match self.compressed(n, &attr) {
                Ok((size, data)) => {
                    m.size = size;
                    m.packed = n.rsrc.size.max(attr.len() as u64);
                    m.meta = data;
                }
                Err(e) => m.meta = Data::unreadable(format!("this HFS+ compressed file ({e})")),
            }
            return Ok(vec![m]);
        }
        m.size = n.data.size;
        m.packed = n.data.size;
        m.meta = match self.fs.runs(&n.data, 0, n.id) {
            Ok(runs) if !runs.is_empty() => Data::Runs(runs.into()),
            Ok(_) => Data::Empty,
            Err(e) => Data::unreadable(format!("this file ({e})")),
        };
        let mut out = vec![m];
        if n.rsrc.size > 0 {
            let path = &out[0].name;
            let double = match path.rsplit_once('/') {
                Some((dir, name)) => format!("{dir}/._{name}"),
                None => format!("._{path}"),
            };
            let header = apple_double(&n.finder, n.rsrc.size);
            let mut d = Member::new(double, EntryKind::File, Data::Empty);
            d.size = header.len() as u64 + n.rsrc.size;
            d.packed = n.rsrc.size;
            d.mtime = out[0].mtime;
            d.meta = match self.fs.runs(&n.rsrc, 0xff, n.id) {
                Ok(runs) => {
                    self.fs.custom.push(Custom::AppleDouble { header, runs });
                    Data::Custom(self.fs.custom.len() as u64 - 1)
                }
                Err(e) => Data::unreadable(format!("this resource fork ({e})")),
            };
            out.push(d);
        }
        Ok(out)
    }

    fn compressed(&mut self, n: &Node, attr: &[u8]) -> Result<(u64, Data)> {
        let (kind, _) = decmpfs::header(attr)?;
        let rsrc = if decmpfs::in_resource_fork(kind) {
            self.fs.runs(&n.rsrc, 0xff, n.id)?
        } else {
            Vec::new()
        };
        let (c, size) = Decmpfs::new(attr, rsrc, n.rsrc.size)?;
        self.fs.custom.push(Custom::Compressed(c));
        Ok((size, Data::Custom(self.fs.custom.len() as u64 - 1)))
    }
}

/// A catalog name as a path component (`/` in HFS+ names shows as `:` on macOS).
fn name(raw: &str) -> Option<String> {
    component(&raw.replace('/', ":"))
}

/// The `AppleDouble` (version 2) header for a resource fork of `len` bytes.
fn apple_double(finder: &[u8; 32], len: u64) -> Vec<u8> {
    let mut h = Vec::with_capacity(82);
    h.extend_from_slice(&0x0005_1607u32.to_be_bytes());
    h.extend_from_slice(&0x0002_0000u32.to_be_bytes());
    h.extend_from_slice(&[0u8; 16]);
    h.extend_from_slice(&2u16.to_be_bytes());
    for (id, off, l) in [
        (9u32, 50u32, 32u32),
        (2, 82, u32::try_from(len).unwrap_or(u32::MAX)),
    ] {
        h.extend_from_slice(&id.to_be_bytes());
        h.extend_from_slice(&off.to_be_bytes());
        h.extend_from_slice(&l.to_be_bytes());
    }
    h.extend_from_slice(finder);
    h
}
