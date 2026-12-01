//! APFS containers (read-only): the container superblock (`NXSB`) and the latest valid
//! checkpoint in its descriptor area, object maps, every volume (`APSB`), and each
//! volume's file-system tree: inodes, directory records (plain, or hashed as on
//! case- and normalization-insensitive volumes), file extents (holes read as zeros, so
//! sparse files work), extended attributes, symlinks, hard links and decmpfs compression
//! (zlib, LZVN, LZFSE, inline or in the resource fork; decoded by the HFS+ reader's
//! [`decmpfs`](baler_format_hfs::decmpfs)). Sealed (signed system) volumes read their
//! extents from the file-extent tree. Every object's Fletcher-64 checksum is verified.
//!
//! Snapshots are listed from each volume's snapshot metadata tree
//! (`APFS_TYPE_SNAP_METADATA`): a snapshot's volume superblock names the file-system tree
//! as it was, and its virtual objects resolve through the volume's object map at the
//! snapshot's transaction (the newest version not after it). Encrypted volumes are listed
//! as one locked entry, as their metadata cannot be read without the keys.
//!
//! Hashed directory records carry a 22-bit hash of their name ([`name_hash`]); it is
//! recomputed and mismatches counted ([`ApfsVolume::hash_mismatches`]), never rejected.
//!
//! Layout per Apple's "Apple File System Reference" (2020).

use std::{
    collections::{HashMap, HashSet},
    io::Read,
    sync::Arc,
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use baler_core::{ArchivePath, EntryKind, Error, Meta, Result};
use baler_format_hfs::decmpfs::{self, Decmpfs};
use baler_format_legacy::Member;
use baler_format_volume::{
    Data, FileSystem, Listing, MAX_DEPTH, MAX_ENTRIES, ReadAt, Run, RunReader, Volume, component,
    join, le16, le32, le64, push_run, read_exact_at, read_vec, truncate_runs,
};

const NAME: &str = "apfs";
const NXSB: &[u8; 4] = b"NXSB";
const APSB: &[u8; 4] = b"APSB";

// Object types (`o_type & OBJECT_TYPE_MASK`) and flags.
const TYPE_NX_SUPERBLOCK: u32 = 0x1;
const TYPE_BTREE: u32 = 0x2;
const TYPE_BTREE_NODE: u32 = 0x3;
const TYPE_OMAP: u32 = 0xb;
const TYPE_FS: u32 = 0xd;
const OBJ_PHYSICAL: u32 = 0x4000_0000;
const OBJ_NOHEADER: u32 = 0x2000_0000;

// B-tree node flags.
const BTNODE_ROOT: u16 = 0x1;
const BTNODE_LEAF: u16 = 0x2;
const BTNODE_FIXED_KV_SIZE: u16 = 0x4;
/// `btree_info_t` at the end of a root node.
const BTREE_INFO: usize = 40;
const NODE_HEADER: usize = 56;
/// B-trees deeper than this are corrupt (real ones have a handful of levels).
const MAX_LEVELS: u16 = 16;

// File-system record types (`obj_id_and_type >> 60`).
const J_SNAP_METADATA: u64 = 1;
const J_INODE: u64 = 3;
const J_XATTR: u64 = 4;
const J_FILE_EXTENT: u64 = 8;
const J_DIR_REC: u64 = 9;
const OBJ_ID_MASK: u64 = 0x0fff_ffff_ffff_ffff;

const ROOT_DIR: u64 = 2;

// Volume flags and features.
const APFS_FS_UNENCRYPTED: u64 = 0x1;
const INCOMPAT_CASE_INSENSITIVE: u64 = 0x1;
const INCOMPAT_NORMALIZATION_INSENSITIVE: u64 = 0x8;
const INCOMPAT_SEALED_VOLUME: u64 = 0x20;

// Extended attributes.
const XATTR_DATA_STREAM: u16 = 0x1;
const XATTR_DATA_EMBEDDED: u16 = 0x2;
const XATTR_FILE_SYSTEM_OWNED: u16 = 0x4;
const DECMPFS: &str = "com.apple.decmpfs";
const RESOURCE_FORK: &str = "com.apple.ResourceFork";
const SYMLINK: &str = "com.apple.fs.symlink";
/// `UF_COMPRESSED` in the BSD flags.
const UF_COMPRESSED: u32 = 0x20;
/// Extended attributes kept in memory per volume (they become [`Meta`] xattrs).
const MAX_XATTR_BYTES: u64 = 64 << 20;
/// A streamed attribute larger than this is not read into an entry's metadata.
const MAX_STREAM_XATTR: u64 = 1 << 20;

// Inode extended fields.
const INO_EXT_TYPE_DSTREAM: u8 = 8;

/// Snapshots listed per volume, at most.
const MAX_SNAPSHOTS: usize = 256;

/// Called with each leaf record's key and value.
type Visit<'a> = dyn FnMut(&[u8], &[u8]) -> Result<()> + 'a;

fn bad(what: impl std::fmt::Display) -> Error {
    Error::corrupt(NAME, what)
}

/// The Fletcher-64 checksum APFS keeps in the first 8 bytes of every object.
#[must_use]
pub fn fletcher64(block: &[u8]) -> u64 {
    const MOD: u64 = 0xffff_ffff;
    let (mut a, mut b) = (0u64, 0u64);
    for w in block.get(8..).unwrap_or_default().as_chunks::<4>().0 {
        a = (a + u64::from(u32::from_le_bytes(*w))) % MOD;
        b = (b + a) % MOD;
    }
    let c1 = MOD - (a + b) % MOD;
    let c2 = MOD - (a + c1) % MOD;
    (c2 << 32) | c1
}

fn checksum_ok(block: &[u8]) -> bool {
    block.len() >= 32 && le64(block, 0) == fletcher64(block)
}

/// Whether `vol` starts with an APFS container superblock.
#[must_use]
pub fn probe(vol: &dyn ReadAt) -> bool {
    let mut b = [0u8; 48];
    read_exact_at(vol, 0, &mut b, NAME).is_ok()
        && &b[32..36] == NXSB
        && valid_block_size(u64::from(le32(&b, 36)))
}

fn valid_block_size(bs: u64) -> bool {
    bs.is_power_of_two() && (4096..=65536).contains(&bs)
}

/// The container: its blocks and the checkpoint being read.
struct Container {
    vol: Volume,
    block: u64,
    blocks: u64,
    xid: u64,
}

impl Container {
    /// Reads block `paddr` as an object, checking its checksum (and type, if given).
    fn object(&self, paddr: u64, kind: Option<u32>) -> Result<Vec<u8>> {
        if paddr == 0 || paddr >= self.blocks {
            return Err(bad(format!(
                "object at block {paddr} is outside the container"
            )));
        }
        let b = read_vec(&*self.vol, paddr * self.block, self.block, NAME)?;
        let ty = le32(&b, 24);
        if ty & OBJ_NOHEADER == 0 && !checksum_ok(&b) {
            return Err(bad(format!("bad checksum on the object at block {paddr}")));
        }
        if let Some(want) = kind
            && ty & 0xffff != want
        {
            return Err(bad(format!(
                "expected object type {want:#x} at block {paddr}, found {:#x}",
                ty & 0xffff
            )));
        }
        Ok(b)
    }

    /// Visits every leaf record of the B-tree rooted at `root`. `map` turns a child
    /// pointer into a block number (the identity for physical trees, the object map for
    /// virtual ones).
    fn walk(
        &self,
        root: u64,
        map: &dyn Fn(u64) -> Result<u64>,
        visit: &mut Visit<'_>,
    ) -> Result<()> {
        let mut stack = vec![(map(root)?, None::<u16>)];
        let mut seen = HashSet::new();
        let mut fixed: Option<(usize, usize)> = None;
        let mut first = true;
        while let Some((paddr, level)) = stack.pop() {
            if !seen.insert(paddr) || seen.len() > MAX_ENTRIES {
                return Err(bad("B-tree loops or is too large"));
            }
            let n = self.object(paddr, None)?;
            let ty = le32(&n, 24) & 0xffff;
            if ty != TYPE_BTREE && ty != TYPE_BTREE_NODE {
                return Err(bad(format!("expected a B-tree node at block {paddr}")));
            }
            let flags = le16(&n, 32);
            let lvl = le16(&n, 34);
            if lvl > MAX_LEVELS || level.is_some_and(|l| l != lvl) {
                return Err(bad("B-tree levels are inconsistent"));
            }
            let root_node = flags & BTNODE_ROOT != 0;
            if first {
                if !root_node {
                    return Err(bad("B-tree root is not a root node"));
                }
                if flags & BTNODE_FIXED_KV_SIZE != 0 {
                    let info = n.len() - BTREE_INFO;
                    fixed = Some((le32(&n, info + 8) as usize, le32(&n, info + 12) as usize));
                }
                first = false;
            }
            let leaf = flags & BTNODE_LEAF != 0;
            if leaf != (lvl == 0) {
                return Err(bad("B-tree leaf flag and level disagree"));
            }
            let nkeys = le32(&n, 36) as usize;
            let toc = NODE_HEADER + usize::from(le16(&n, 40));
            let toc_len = usize::from(le16(&n, 42));
            let keys = toc + toc_len;
            let vals = n.len() - if root_node { BTREE_INFO } else { 0 };
            let fixed_kv = flags & BTNODE_FIXED_KV_SIZE != 0;
            let entry = if fixed_kv { 4 } else { 8 };
            if keys > vals || nkeys > toc_len / entry {
                return Err(bad("B-tree node table overflows"));
            }
            for i in 0..nkeys {
                let e = toc + i * entry;
                let (k, klen, v, vlen) = if fixed_kv {
                    let (ks, vs) =
                        fixed.ok_or_else(|| bad("fixed-size node in a variable tree"))?;
                    let vs = if leaf { vs } else { 8 };
                    (le16(&n, e), ks, le16(&n, e + 2), vs)
                } else {
                    (
                        le16(&n, e),
                        usize::from(le16(&n, e + 2)),
                        le16(&n, e + 4),
                        usize::from(le16(&n, e + 6)),
                    )
                };
                if v == 0xffff {
                    continue;
                }
                let key = n
                    .get(keys + usize::from(k)..keys + usize::from(k) + klen)
                    .ok_or_else(|| bad("B-tree key outside its node"))?;
                let at = vals
                    .checked_sub(usize::from(v))
                    .filter(|&a| a >= keys)
                    .ok_or_else(|| bad("B-tree value outside its node"))?;
                let val = n
                    .get(at..at + vlen)
                    .filter(|_| at + vlen <= vals)
                    .ok_or_else(|| bad("B-tree value outside its node"))?;
                if leaf {
                    visit(key, val)?;
                } else {
                    if val.len() < 8 {
                        return Err(bad("B-tree index entry too short"));
                    }
                    stack.push((map(le64(val, 0))?, Some(lvl - 1)));
                }
            }
        }
        Ok(())
    }

    /// An object map's mappings as of transaction `max_xid`: virtual object → block (the
    /// latest version at or before it), and whether the object is encrypted.
    fn omap(&self, paddr: u64, max_xid: u64) -> Result<HashMap<u64, (u64, bool)>> {
        let om = self.object(paddr, Some(TYPE_OMAP))?;
        let tree = le64(&om, 48);
        let mut best: HashMap<u64, (u64, u64, u32)> = HashMap::new();
        self.walk(tree, &|p| Ok(p), &mut |k, v| {
            if k.len() < 16 || v.len() < 16 {
                return Err(bad("short object map record"));
            }
            let (oid, xid) = (le64(k, 0), le64(k, 8));
            if xid > max_xid {
                return Ok(());
            }
            let (flags, paddr) = (le32(v, 0), le64(v, 8));
            if best.get(&oid).is_none_or(|b| b.0 <= xid) {
                best.insert(oid, (xid, paddr, flags));
            }
            Ok(())
        })?;
        Ok(best
            .into_iter()
            // Flag 1: deleted.
            .filter(|(_, (_, _, flags))| flags & 1 == 0)
            .map(|(oid, (_, paddr, flags))| (oid, (paddr, flags & 4 != 0)))
            .collect())
    }
}

/// The newest checkpoint's container superblock: the descriptor area's superblock with
/// the highest transaction whose checksum holds, else block 0.
fn latest_superblock(vol: &dyn ReadAt) -> Result<Vec<u8>> {
    let sb0 = read_vec(vol, 0, 4096, NAME)?;
    if &sb0[32..36] != NXSB {
        return Err(bad("no container superblock"));
    }
    let bs = u64::from(le32(&sb0, 36));
    if !valid_block_size(bs) {
        return Err(bad("bad block size"));
    }
    let sb0 = read_vec(vol, 0, bs, NAME)?;
    let mut best = checksum_ok(&sb0).then(|| sb0.clone());
    let desc_blocks = le32(&sb0, 104);
    let base = le64(&sb0, 112);
    // The high bit marks a non-contiguous area (a B-tree of ranges): block 0 will do.
    if desc_blocks & 0x8000_0000 == 0 {
        for i in 0..u64::from(desc_blocks.min(1 << 16)) {
            let Some(at) = base.checked_add(i).and_then(|b| b.checked_mul(bs)) else {
                break;
            };
            let Ok(b) = read_vec(vol, at, bs, NAME) else {
                break;
            };
            if le32(&b, 24) & 0xffff == TYPE_NX_SUPERBLOCK
                && &b[32..36] == NXSB
                && u64::from(le32(&b, 36)) == bs
                && checksum_ok(&b)
                && best.as_ref().is_none_or(|s| le64(&b, 16) > le64(s, 16))
            {
                best = Some(b);
            }
        }
    }
    best.ok_or_else(|| bad("no valid container superblock"))
}

/// One volume of a container.
#[derive(Debug)]
pub struct ApfsVolume {
    /// The volume's name (`Macintosh HD`, `Preboot`, ...).
    pub name: String,
    /// Its role (`APFS_VOL_ROLE_*`; 0 for none).
    pub role: u16,
    /// Encrypted volumes cannot be read; `listing` is then empty.
    pub encrypted: bool,
    pub listing: Listing,
    /// Its snapshots, oldest first.
    pub snapshots: Vec<ApfsSnapshot>,
    /// Hashed directory records whose stored hash differs from [`name_hash`] of their
    /// name (in the live tree): 0 on a sound volume. Never an error.
    pub hash_mismatches: usize,
}

/// A snapshot of a volume: its file-system tree as of transaction `xid`.
#[derive(Debug)]
pub struct ApfsSnapshot {
    pub name: String,
    pub xid: u64,
    pub created: Option<SystemTime>,
    pub listing: Listing,
}

/// Lists every volume of an APFS container, in superblock order.
pub fn open(vol: Volume) -> Result<Vec<ApfsVolume>> {
    let sb = latest_superblock(&*vol)?;
    let block = u64::from(le32(&sb, 36));
    let blocks = le64(&sb, 40).min(vol.size() / block);
    let c = Arc::new(Container {
        vol,
        block,
        blocks,
        xid: le64(&sb, 16),
    });
    let omap = c.omap(le64(&sb, 160), c.xid)?;
    let max = (le32(&sb, 180) as usize).clamp(1, 100);
    let mut out = Vec::new();
    for i in 0..max {
        let oid = le64(&sb, 184 + i * 8);
        if oid == 0 {
            continue;
        }
        let &(paddr, _) = omap
            .get(&oid)
            .ok_or_else(|| bad(format!("volume {oid} is not in the object map")))?;
        out.push(volume(&c, paddr)?);
    }
    if out.is_empty() {
        return Err(bad("the container has no volumes"));
    }
    Ok(out)
}

fn volume(c: &Arc<Container>, paddr: u64) -> Result<ApfsVolume> {
    let s = c.object(paddr, Some(TYPE_FS))?;
    if &s[32..36] != APSB {
        return Err(bad("bad volume superblock"));
    }
    let raw_name = s.get(704..960).unwrap_or_default();
    let name = cstr(raw_name);
    let role = le16(&s, 964);
    let encrypted = le64(&s, 264) & APFS_FS_UNENCRYPTED == 0;
    if encrypted {
        return Ok(ApfsVolume {
            name,
            role,
            encrypted,
            listing: Listing::new(Box::new(Apfs::new(c.clone())), Vec::new()),
            snapshots: Vec::new(),
            hash_mismatches: 0,
        });
    }
    let (listing, hash_mismatches) = tree(c, &s, c.xid)?;
    let snapshots = snapshots(c, &s)?;
    Ok(ApfsVolume {
        name,
        role,
        encrypted,
        listing,
        snapshots,
        hash_mismatches,
    })
}

/// The snapshots named in a volume's snapshot metadata tree, oldest first.
fn snapshots(c: &Arc<Container>, s: &[u8]) -> Result<Vec<ApfsSnapshot>> {
    let tree_oid = le64(s, 0x98);
    if tree_oid == 0 {
        return Ok(Vec::new());
    }
    // The tree is physical; a virtual one resolves through the volume's object map.
    let omap = if le32(s, 0x7c) & OBJ_PHYSICAL == 0 {
        Some(c.omap(le64(s, 0x80), c.xid)?)
    } else {
        None
    };
    let map = |oid: u64| -> Result<u64> {
        match &omap {
            None => Ok(oid),
            Some(m) => m
                .get(&oid)
                .map(|&(p, _)| p)
                .ok_or_else(|| bad(format!("snapshot tree node {oid} is not mapped"))),
        }
    };
    let mut found = Vec::new();
    c.walk(tree_oid, &map, &mut |k, v| {
        if le64(k, 0) >> 60 != J_SNAP_METADATA {
            return Ok(());
        }
        if v.len() < 50 || found.len() >= MAX_SNAPSHOTS {
            return Err(bad("bad snapshot metadata record"));
        }
        let len = usize::from(le16(v, 48));
        let name = cstr(v.get(50..50 + len).unwrap_or_default());
        found.push((le64(k, 0) & OBJ_ID_MASK, le64(v, 8), le64(v, 16), name));
        Ok(())
    })?;
    found.sort_by_key(|f| f.0);
    let mut out = Vec::new();
    for (xid, sblock, created, name) in found {
        // A snapshot whose superblock or tree cannot be read is listed empty and unreadable
        // rather than failing the live volume.
        let listing = c
            .object(sblock, Some(TYPE_FS))
            .and_then(|ss| {
                if &ss[32..36] != APSB {
                    return Err(bad("bad snapshot volume superblock"));
                }
                tree(c, &ss, xid)
            })
            .map_or_else(
                |e| {
                    let mut m = Member::new(
                        "[unreadable snapshot]".to_owned(),
                        EntryKind::File,
                        Data::unreadable(format!("this snapshot ({e})")),
                    );
                    m.size = 0;
                    Listing::new(Box::new(Apfs::new(c.clone())), vec![m])
                },
                |(l, _)| l,
            );
        out.push(ApfsSnapshot {
            name,
            xid,
            created: apfs_time(created),
            listing,
        });
    }
    Ok(out)
}

/// The file-system tree named by volume superblock `s`, its virtual objects resolved as
/// of transaction `xid`; also the number of directory-record hash mismatches.
fn tree(c: &Arc<Container>, s: &[u8], xid: u64) -> Result<(Listing, usize)> {
    let incompat = le64(s, 56);
    let omap = c.omap(le64(s, 128), xid)?;
    let root_type = le32(s, 116);
    let root = le64(s, 136);
    let map = |oid: u64| -> Result<u64> {
        if root_type & OBJ_PHYSICAL != 0 {
            return Ok(oid);
        }
        match omap.get(&oid) {
            Some(&(_, true)) => Err(Error::Unsupported("encrypted APFS metadata".into())),
            Some(&(p, false)) => Ok(p),
            None => Err(bad(format!(
                "object {oid} is not in the volume's object map"
            ))),
        }
    };
    let mut records = Records {
        hashed: incompat & (INCOMPAT_CASE_INSENSITIVE | INCOMPAT_NORMALIZATION_INSENSITIVE) != 0,
        case_insensitive: incompat & INCOMPAT_CASE_INSENSITIVE != 0,
        ..Records::default()
    };
    c.walk(root, &map, &mut |k, v| records.add(k, v))?;
    if incompat & INCOMPAT_SEALED_VOLUME != 0 {
        let fext = le64(s, 1032);
        if fext != 0 {
            c.walk(fext, &|p| Ok(p), &mut |k, v| {
                if k.len() >= 16 && v.len() >= 16 {
                    records.extent(le64(k, 0), le64(k, 8), le64(v, 0), le64(v, 8))?;
                }
                Ok(())
            })?;
        }
    }
    let mut fs = Apfs::new(c.clone());
    let mut walk = Walk {
        fs: &mut fs,
        r: &records,
        members: Vec::new(),
        meta: HashMap::new(),
        links: HashMap::new(),
        open_dirs: HashSet::new(),
        xattr_bytes: 0,
    };
    walk.dir(ROOT_DIR, "", 0)?;
    let (members, meta) = (walk.members, walk.meta);
    Ok((
        Listing {
            meta,
            ..Listing::new(Box::new(fs), members)
        },
        records.hash_mismatches,
    ))
}

#[derive(Debug, Clone)]
struct Inode {
    private_id: u64,
    mtime: u64,
    nlink: u32,
    bsd_flags: u32,
    mode: u16,
    /// The data stream's size, if it has one.
    size: Option<u64>,
}

#[derive(Debug, Clone)]
struct Xattr {
    name: String,
    flags: u16,
    /// Embedded data, or the stream's `(id, size)`.
    data: Vec<u8>,
    stream: Option<(u64, u64)>,
}

/// A directory entry: its name and the inode it names.
#[derive(Debug, Clone)]
struct DirRec {
    name: String,
    id: u64,
}

/// A volume's file-system records, gathered from its tree.
#[derive(Default)]
struct Records {
    hashed: bool,
    case_insensitive: bool,
    hash_mismatches: usize,
    inodes: HashMap<u64, Inode>,
    children: HashMap<u64, Vec<DirRec>>,
    /// Data stream → `(logical offset, length, physical block or 0 for a hole)`.
    extents: HashMap<u64, Vec<(u64, u64, u64)>>,
    xattrs: HashMap<u64, Vec<Xattr>>,
    count: usize,
}

impl Records {
    fn add(&mut self, k: &[u8], v: &[u8]) -> Result<()> {
        if k.len() < 8 {
            return Err(bad("short file-system record key"));
        }
        self.count += 1;
        if self.count > MAX_ENTRIES * 4 {
            return Err(bad("too many file-system records"));
        }
        let hdr = le64(k, 0);
        let id = hdr & OBJ_ID_MASK;
        match hdr >> 60 {
            J_INODE => {
                if v.len() < 92 {
                    return Err(bad("short inode record"));
                }
                let size = xfields(&v[92..])
                    .find(|(ty, _)| *ty == INO_EXT_TYPE_DSTREAM)
                    .map(|(_, d)| le64(d, 0));
                self.inodes.insert(
                    id,
                    Inode {
                        private_id: le64(v, 8),
                        mtime: le64(v, 24),
                        nlink: le32(v, 56),
                        bsd_flags: le32(v, 68),
                        mode: le16(v, 80),
                        size,
                    },
                );
            }
            J_DIR_REC => {
                if v.len() < 18 {
                    return Err(bad("short directory record"));
                }
                let (name, hashed) = match drec_name(k, self.hashed) {
                    Some(n) => (n, self.hashed),
                    None => (
                        drec_name(k, !self.hashed)
                            .ok_or_else(|| bad("bad directory record name"))?,
                        !self.hashed,
                    ),
                };
                if hashed && le32(k, 8) >> 10 != name_hash(&name, self.case_insensitive) {
                    self.hash_mismatches += 1;
                }
                self.children.entry(id).or_default().push(DirRec {
                    name,
                    id: le64(v, 0),
                });
            }
            J_FILE_EXTENT => {
                if k.len() < 16 || v.len() < 16 {
                    return Err(bad("short file extent record"));
                }
                self.extent(id, le64(k, 8), le64(v, 0), le64(v, 8))?;
            }
            J_XATTR => {
                let len = usize::from(le16(k, 8));
                let name = k
                    .get(10..10 + len)
                    .ok_or_else(|| bad("bad extended attribute name"))?;
                let name = cstr(name);
                if v.len() < 4 {
                    return Err(bad("short extended attribute record"));
                }
                let flags = le16(v, 0);
                let dlen = usize::from(le16(v, 2));
                let data = v
                    .get(4..4 + dlen)
                    .ok_or_else(|| bad("extended attribute data overflows"))?;
                let x = if flags & XATTR_DATA_STREAM != 0 {
                    if data.len() < 16 {
                        return Err(bad("short extended attribute stream"));
                    }
                    Xattr {
                        name,
                        flags,
                        data: Vec::new(),
                        stream: Some((le64(data, 0), le64(data, 8))),
                    }
                } else if flags & XATTR_DATA_EMBEDDED != 0 {
                    Xattr {
                        name,
                        flags,
                        data: data.to_vec(),
                        stream: None,
                    }
                } else {
                    return Ok(());
                };
                self.xattrs.entry(id).or_default().push(x);
            }
            _ => {}
        }
        Ok(())
    }

    fn extent(&mut self, stream: u64, logical: u64, len_flags: u64, phys: u64) -> Result<()> {
        let len = len_flags & 0x00ff_ffff_ffff_ffff;
        let list = self.extents.entry(stream).or_default();
        list.push((logical, len, phys));
        if list.len() > 1 << 20 {
            return Err(bad("too many extents"));
        }
        Ok(())
    }
}

/// A directory record key's name: `j_drec_hashed_key_t` (length in the low 10 bits of a
/// word whose upper 22 bits hash the name) or the older `j_drec_key_t`.
fn drec_name(k: &[u8], hashed: bool) -> Option<String> {
    let (len, at) = if hashed {
        ((le32(k, 8) & 0x3ff) as usize, 12)
    } else {
        (usize::from(le16(k, 8)), 10)
    };
    if at + len != k.len() || len == 0 {
        return None;
    }
    Some(cstr(&k[at..]))
}

/// The 22-bit hash a hashed directory record (`j_drec_hashed_key_t`) keeps of its name,
/// per the APFS reference: the name in canonical decomposition (NFD) as UTF-32
/// (little-endian code points, without the terminating NUL), CRC-32C, complemented, the
/// low 22 bits. On case-insensitive volumes the name is case-folded first (full folding,
/// then NFD again), as Apple's implementation does; the reference leaves that step out.
#[must_use]
pub fn name_hash(name: &str, case_insensitive: bool) -> u32 {
    use unicode_normalization::UnicodeNormalization;
    let nfd: String = name.nfd().collect();
    let folded: String = if case_insensitive {
        nfd.chars()
            .flat_map(case_fold)
            .collect::<String>()
            .nfd()
            .collect()
    } else {
        nfd
    };
    let mut crc = !0u32;
    for c in folded.chars() {
        crc = crc32c_update(crc, &u32::from(c).to_le_bytes());
    }
    // The CRC's own final complement and the reference's complement cancel out.
    crc & 0x003f_ffff
}

/// CRC-32C (Castagnoli) register update, without the initial or final complement.
fn crc32c_update(mut crc: u32, data: &[u8]) -> u32 {
    for &b in data {
        crc ^= u32::from(b);
        for _ in 0..8 {
            crc = (crc >> 1) ^ (0x82f6_3b78 & (crc & 1).wrapping_neg());
        }
    }
    crc
}

/// Unicode full case folding (`CaseFolding.txt`, statuses C and F): lower case, plus
/// the characters whose folding differs from their lower case.
fn case_fold(c: char) -> Vec<char> {
    let special: Option<&str> = match c {
        '\u{df}' | '\u{1e9e}' => Some("ss"),
        '\u{130}' => Some("i\u{307}"),
        '\u{149}' => Some("\u{2bc}n"),
        '\u{17f}' => Some("s"),
        '\u{1f0}' => Some("j\u{30c}"),
        '\u{345}' | '\u{3b9}' | '\u{1fbe}' => Some("\u{3b9}"),
        '\u{390}' => Some("\u{3b9}\u{308}\u{301}"),
        '\u{3b0}' => Some("\u{3c5}\u{308}\u{301}"),
        '\u{3c2}' => Some("\u{3c3}"),
        '\u{3d0}' => Some("\u{3b2}"),
        '\u{3d1}' => Some("\u{3b8}"),
        '\u{3d5}' => Some("\u{3c6}"),
        '\u{3d6}' => Some("\u{3c0}"),
        '\u{3f0}' => Some("\u{3ba}"),
        '\u{3f1}' => Some("\u{3c1}"),
        '\u{3f5}' => Some("\u{3b5}"),
        '\u{587}' => Some("\u{565}\u{582}"),
        '\u{1e96}' => Some("h\u{331}"),
        '\u{1e97}' => Some("t\u{308}"),
        '\u{1e98}' => Some("w\u{30a}"),
        '\u{1e99}' => Some("y\u{30a}"),
        '\u{1e9a}' => Some("a\u{2be}"),
        '\u{1e9b}' => Some("\u{1e61}"),
        '\u{fb00}' => Some("ff"),
        '\u{fb01}' => Some("fi"),
        '\u{fb02}' => Some("fl"),
        '\u{fb03}' => Some("ffi"),
        '\u{fb04}' => Some("ffl"),
        '\u{fb05}' | '\u{fb06}' => Some("st"),
        _ => None,
    };
    if let Some(s) = special {
        return s.chars().collect();
    }
    // Cherokee folds to its capital letters.
    match u32::from(c) {
        0x13f8..=0x13fd => return vec![char::from_u32(u32::from(c) - 8).unwrap_or(c)],
        0xab70..=0xabbf => {
            return vec![char::from_u32(u32::from(c) - 0xab70 + 0x13a0).unwrap_or(c)];
        }
        _ => {}
    }
    c.to_lowercase().collect()
}

fn cstr(b: &[u8]) -> String {
    let end = b.iter().position(|&c| c == 0).unwrap_or(b.len());
    String::from_utf8_lossy(&b[..end]).into_owned()
}

/// An inode's extended fields: `(type, data)`.
fn xfields(b: &[u8]) -> impl Iterator<Item = (u8, &[u8])> {
    let count = usize::from(le16(b, 0)).min(64);
    let mut at = 4 + count * 4;
    (0..count).map_while(move |i| {
        let ty = *b.get(4 + i * 4)?;
        let size = usize::from(le16(b, 4 + i * 4 + 2));
        let data = b.get(at..at + size)?;
        at += size.div_ceil(8) * 8;
        Some((ty, data))
    })
}

fn apfs_time(ns: u64) -> Option<SystemTime> {
    UNIX_EPOCH.checked_add(Duration::from_nanos(ns))
}

/// One volume's file contents and compressed files.
struct Apfs {
    c: Arc<Container>,
    vol: Volume,
    compressed: Vec<Decmpfs>,
}

impl Apfs {
    fn new(c: Arc<Container>) -> Self {
        let vol = c.vol.clone();
        Self {
            c,
            vol,
            compressed: Vec::new(),
        }
    }
}

impl FileSystem for Apfs {
    fn volume(&self) -> &Volume {
        &self.vol
    }

    fn open_custom(&self, id: u64, size: u64) -> Result<Box<dyn Read + Send + '_>> {
        let c = self
            .compressed
            .get(usize::try_from(id).unwrap_or(usize::MAX))
            .ok_or_else(|| bad("no such stream"))?;
        Ok(Box::new(c.reader(&*self.c.vol, size)))
    }

    fn method(&self, data: &Data) -> Option<std::borrow::Cow<'static, str>> {
        match data {
            Data::Custom(id) => Some(self.compressed.get(*id as usize)?.method().into()),
            _ => None,
        }
    }
}

struct Walk<'a> {
    fs: &'a mut Apfs,
    r: &'a Records,
    members: Vec<Member<Data>>,
    meta: HashMap<usize, Arc<Meta>>,
    /// Inodes with several names: the first path seen.
    links: HashMap<u64, String>,
    open_dirs: HashSet<u64>,
    xattr_bytes: u64,
}

impl Walk<'_> {
    fn dir(&mut self, id: u64, prefix: &str, depth: usize) -> Result<()> {
        if depth > MAX_DEPTH || !self.open_dirs.insert(id) {
            return Err(bad("directory tree loops or is too deep"));
        }
        let r = self.r;
        let mut kids: Vec<&DirRec> = r
            .children
            .get(&id)
            .map_or_else(Vec::new, |v| v.iter().collect());
        kids.sort_by(|a, b| a.name.cmp(&b.name));
        for d in kids {
            let Some(name) = component(&d.name) else {
                continue;
            };
            if self.members.len() >= MAX_ENTRIES {
                return Err(bad("too many entries"));
            }
            self.entry(d.id, &join(prefix, &name), depth)?;
        }
        self.open_dirs.remove(&id);
        Ok(())
    }

    fn entry(&mut self, id: u64, path: &str, depth: usize) -> Result<()> {
        let Some(inode) = self.r.inodes.get(&id) else {
            let mut m = Member::new(
                path.to_owned(),
                EntryKind::File,
                Data::unreadable("this file (its inode is missing)"),
            );
            m.size = 0;
            self.members.push(m);
            return Ok(());
        };
        let mut m = Member::new(path.to_owned(), EntryKind::File, Data::Empty);
        m.mode = Some(u32::from(inode.mode & 0o7777));
        m.mtime = apfs_time(inode.mtime);
        let xattrs: &[Xattr] = self.r.xattrs.get(&id).map_or(&[], Vec::as_slice);
        let compressed = inode.bsd_flags & UF_COMPRESSED != 0;
        match inode.mode & 0o170_000 {
            0o040_000 => {
                m.kind = EntryKind::Dir;
                self.push(m, xattrs, false);
                return self.dir(id, path, depth + 1);
            }
            0o120_000 => {
                let target = xattrs
                    .iter()
                    .find(|x| x.name == SYMLINK)
                    .map(|x| cstr(&x.data));
                m.kind = target.map_or(EntryKind::Special, EntryKind::Symlink);
                self.members.push(m);
                return Ok(());
            }
            0o100_000 | 0 => {}
            _ => {
                m.kind = EntryKind::Special;
                self.push(m, xattrs, false);
                return Ok(());
            }
        }
        if inode.nlink > 1 {
            if let Some(first) = self.links.get(&id) {
                m.kind = EntryKind::Hardlink(ArchivePath::new(first)?);
                self.members.push(m);
                return Ok(());
            }
            self.links.insert(id, path.to_owned());
        }
        let decmpfs = compressed
            .then(|| xattrs.iter().find(|x| x.name == DECMPFS))
            .flatten();
        if let Some(attr) = decmpfs {
            match self.compressed(attr, xattrs) {
                Ok((size, packed, data)) => {
                    m.size = size;
                    m.packed = packed;
                    m.meta = data;
                }
                Err(e) => m.meta = Data::unreadable(format!("this compressed file ({e})")),
            }
        } else {
            let size = inode.size.unwrap_or(0);
            m.size = size;
            m.meta = match self.runs(inode.private_id, size) {
                Ok(runs) if runs.is_empty() => Data::Empty,
                Ok(runs) => {
                    m.packed = runs
                        .iter()
                        .filter(|r| r.start.is_some())
                        .map(|r| r.len)
                        .sum();
                    Data::Runs(runs.into())
                }
                Err(e) => Data::unreadable(format!("this file ({e})")),
            };
        }
        self.push(m, xattrs, decmpfs.is_some());
        Ok(())
    }

    /// Adds a member, with its extended attributes as metadata.
    fn push(&mut self, m: Member<Data>, xattrs: &[Xattr], compressed: bool) {
        let mut meta = Meta::default();
        for x in xattrs {
            if x.flags & XATTR_FILE_SYSTEM_OWNED != 0
                || x.name == SYMLINK
                || (compressed && (x.name == DECMPFS || x.name == RESOURCE_FORK))
            {
                continue;
            }
            let value = match x.stream {
                None => x.data.clone(),
                Some((sid, size)) => {
                    if size > MAX_STREAM_XATTR || self.xattr_bytes + size > MAX_XATTR_BYTES {
                        continue;
                    }
                    match self.read_stream(sid, size) {
                        Ok(v) => v,
                        Err(_) => continue,
                    }
                }
            };
            self.xattr_bytes += value.len() as u64;
            if self.xattr_bytes > MAX_XATTR_BYTES {
                break;
            }
            meta.xattrs.push((x.name.clone(), value));
        }
        if !meta.is_empty() {
            self.meta.insert(self.members.len(), Arc::new(meta));
        }
        self.members.push(m);
    }

    /// A data stream's runs, `size` bytes long: its extents in order, gaps and extents
    /// without a block as holes.
    fn runs(&self, stream: u64, size: u64) -> Result<Vec<Run>> {
        let bs = self.fs.c.block;
        let mut ext = self.r.extents.get(&stream).cloned().unwrap_or_default();
        ext.sort_unstable_by_key(|e| e.0);
        let mut runs = Vec::new();
        let mut next = 0u64;
        for (logical, len, phys) in ext {
            if next >= size {
                break;
            }
            if logical < next {
                return Err(bad("overlapping file extents"));
            }
            push_run(&mut runs, Run::hole(logical - next));
            let run = if phys == 0 {
                Run::hole(len)
            } else {
                let blocks = len.div_ceil(bs);
                if phys
                    .checked_add(blocks)
                    .is_none_or(|end| end > self.fs.c.blocks)
                {
                    return Err(bad("file extent outside the container"));
                }
                Run::at(phys * bs, len)
            };
            push_run(&mut runs, run);
            next = logical
                .checked_add(len)
                .ok_or_else(|| bad("file extent out of range"))?;
            if runs.len() > 1 << 20 {
                return Err(bad("too many extents"));
            }
        }
        truncate_runs(&mut runs, size);
        Ok(runs)
    }

    fn read_stream(&self, stream: u64, size: u64) -> Result<Vec<u8>> {
        let runs = self.runs(stream, size)?;
        let mut out = Vec::new();
        RunReader::new(self.fs.vol.clone(), runs, size).read_to_end(&mut out)?;
        Ok(out)
    }

    /// A decmpfs-compressed file: `(size, packed size, data)`.
    fn compressed(&mut self, attr: &Xattr, xattrs: &[Xattr]) -> Result<(u64, u64, Data)> {
        let header = match attr.stream {
            None => attr.data.clone(),
            Some((sid, size)) if size <= MAX_STREAM_XATTR => self.read_stream(sid, size)?,
            Some(_) => return Err(bad("decmpfs attribute too large")),
        };
        let (kind, _) = decmpfs::header(&header)?;
        let (rsrc, rsrc_len) = if decmpfs::in_resource_fork(kind) {
            let fork = xattrs
                .iter()
                .find(|x| x.name == RESOURCE_FORK)
                .ok_or_else(|| bad("compressed file without its resource fork"))?;
            match fork.stream {
                Some((sid, size)) => (self.runs(sid, size)?, size),
                None => {
                    return Err(Error::Unsupported(
                        "an embedded resource fork holding compressed data".into(),
                    ));
                }
            }
        } else {
            (Vec::new(), 0)
        };
        let packed = rsrc_len.max(header.len() as u64);
        let (c, size) = Decmpfs::new(&header, rsrc, rsrc_len)?;
        self.fs.compressed.push(c);
        Ok((
            size,
            packed,
            Data::Custom(self.fs.compressed.len() as u64 - 1),
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fletcher64_of_a_known_block() {
        // A block of zeros after the checksum: both sums stay zero.
        let b = vec![0u8; 4096];
        assert_eq!(fletcher64(&b), 0xffff_ffff_ffff_ffff);
        let mut b = vec![0u8; 64];
        b[8] = 1;
        let c = fletcher64(&b);
        b[..8].copy_from_slice(&c.to_le_bytes());
        assert!(checksum_ok(&b));
        b[9] = 1;
        assert!(!checksum_ok(&b));
    }

    #[test]
    fn name_hashes_match_the_generator() {
        // Values from apfs_make.py's `name_hash` (Python's NFD and full case folding).
        for (name, ci, cs) in [
            ("hello.txt", 0x0038_96e4, 0x0038_96e4),
            ("Ünïcødé.txt", 0x0027_977c, 0x000f_dc7f),
            ("Straße", 0x0014_6c83, 0x0005_e73a),
            ("\u{fb01}le", 0x000e_7c61, 0x002e_2f93),
            ("ΣΑΣ", 0x001e_d530, 0x0029_2baf),
        ] {
            assert_eq!(name_hash(name, true), ci, "{name}");
            assert_eq!(name_hash(name, false), cs, "{name}");
        }
        // Composed and decomposed spellings hash alike; so do cases when folded.
        assert_eq!(name_hash("e\u{301}", false), name_hash("\u{e9}", false));
        assert_eq!(name_hash("README", true), name_hash("readme", true));
        assert_ne!(name_hash("README", false), name_hash("readme", false));
    }

    #[test]
    fn directory_record_names() {
        let mut k = vec![0u8; 8];
        k.extend_from_slice(&((0x1234u32 << 10) | 4).to_le_bytes());
        k.extend_from_slice(b"abc\0");
        assert_eq!(drec_name(&k, true).as_deref(), Some("abc"));
        assert_eq!(drec_name(&k, false), None);
        let mut k = vec![0u8; 8];
        k.extend_from_slice(&4u16.to_le_bytes());
        k.extend_from_slice(b"xyz\0");
        assert_eq!(drec_name(&k, false).as_deref(), Some("xyz"));
    }
}
