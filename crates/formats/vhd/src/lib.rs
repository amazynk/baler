//! Virtual PC / Hyper-V disks: VHD (fixed, dynamic and differencing) and VHDX (dynamic and
//! differencing). Each opens to the virtual disk inside as a [`Volume`], read through the
//! block allocation table on demand; unallocated blocks read as zeros.
//!
//! A differencing disk only holds the sectors that changed; the rest comes from its parent.
//! The parent is looked up beside the child's file, by the parent locators (VHD: `W2ru`
//! relative and `W2ku` absolute Windows paths, `MacX` file URLs, and the parent's name;
//! VHDX: `relative_path`, `absolute_win32_path`, `volume_path`), and must carry the identity
//! the child records (VHD unique ID, VHDX `parent_linkage` data-write GUID). Chains are
//! followed up to [`MAX_CHAIN`] parents. A disk opened from inside an archive has no
//! directory to look in, so a differencing one fails with a clear error. A VHDX closed
//! uncleanly has writes left in its log: they are replayed in memory (see [`log`]), never
//! written to the file.
//!
//! Layout per Microsoft's VHD specification and [MS-VHDX].

use std::{
    fs::File,
    io,
    path::{Path, PathBuf},
    sync::Arc,
};

mod log;

use baler_core::{Error, Result, io::Blob};
use baler_format_volume::{
    BlobVolume, ReadAt, Slice, Volume, be32, be64, le16, le32, le64, read_exact_at, read_vec,
    utf16be, utf16le,
};

const NAME: &str = "vhd";
const MAX_BAT: u64 = 1 << 26;
/// Parents followed from a differencing disk (each may be differencing too).
pub const MAX_CHAIN: usize = 16;

fn bad(what: impl std::fmt::Display) -> Error {
    Error::corrupt(NAME, what)
}

/// The VHD footer: at the end of the file (or, for dynamic disks, its copy at the start).
fn footer(vol: &dyn ReadAt) -> Option<Vec<u8>> {
    let size = vol.size();
    for at in [size.checked_sub(512), size.checked_sub(511), Some(0)]
        .into_iter()
        .flatten()
    {
        let mut b = vec![0u8; 512];
        if read_exact_at(vol, at, &mut b[..511], NAME).is_ok() && &b[0..8] == b"conectix" {
            return Some(b);
        }
    }
    None
}

/// Whether `vol` is a VHD.
#[must_use]
pub fn probe(vol: &dyn ReadAt) -> bool {
    footer(vol).is_some_and(|f| matches!(be32(&f, 60), 2..=4))
}

/// Where a disk lives, for finding the parents of differencing disks.
#[derive(Debug, Clone, Default)]
struct Chain {
    /// The disk's own file; `None` inside an archive.
    path: Option<PathBuf>,
    /// Files already in the chain (loops).
    seen: Vec<PathBuf>,
}

impl Chain {
    fn new(path: Option<&Path>) -> Self {
        Self {
            path: path.map(Path::to_path_buf),
            seen: path.map_or_else(Vec::new, |p| vec![canonical(p)]),
        }
    }

    /// Opens the parent: the first candidate path that exists, is a VHD or VHDX and
    /// passes `identity`.
    fn parent(
        &self,
        name: &str,
        candidates: &[String],
        identity: &dyn Fn(&Volume) -> bool,
    ) -> Result<Volume> {
        let Some(child) = &self.path else {
            return Err(Error::Invalid(format!(
                "this is a differencing disk: it only holds changes to its parent `{name}`, \
                 which cannot be looked up from inside an archive (extract both disks, then \
                 open this one)"
            )));
        };
        if self.seen.len() > MAX_CHAIN {
            return Err(Error::Invalid(format!(
                "differencing disks chained more than {MAX_CHAIN} deep"
            )));
        }
        let dir = child.parent().unwrap_or(Path::new("."));
        let mut tried = Vec::new();
        let mut wrong = None;
        for c in candidates {
            for path in locations(dir, c) {
                if tried.contains(&path) {
                    continue;
                }
                tried.push(path.clone());
                let Ok(file) = File::open(&path) else {
                    continue;
                };
                if !file.metadata().is_ok_and(|m| m.is_file()) {
                    continue;
                }
                let key = canonical(&path);
                if self.seen.contains(&key) {
                    return Err(bad("differencing disks form a loop"));
                }
                let vol = BlobVolume::volume(Blob::from_file(file)?.reader())?;
                if !identity(&vol) {
                    wrong = Some(path);
                    continue;
                }
                let mut next = self.clone();
                next.path = Some(path);
                next.seen.push(key);
                return if probe_vhdx(&*vol) {
                    open_vhdx_chain(vol, &next)
                } else if probe(&*vol) {
                    open_chain(vol, &next)
                } else {
                    Err(bad("the parent disk is not a VHD or VHDX"))
                };
            }
        }
        if let Some(p) = wrong {
            return Err(Error::Invalid(format!(
                "the parent disk `{}` is not the one this differencing disk was made from \
                 (its identity differs)",
                p.display()
            )));
        }
        Err(Error::Invalid(format!(
            "this differencing disk's parent `{name}` was not found (looked for {})",
            tried
                .iter()
                .map(|p| format!("`{}`", p.display()))
                .collect::<Vec<_>>()
                .join(", ")
        )))
    }
}

fn canonical(p: &Path) -> PathBuf {
    std::fs::canonicalize(p).unwrap_or_else(|_| p.to_path_buf())
}

/// Where a locator's path may point, given the child's directory: the path itself
/// (relative to the child's directory, or absolute), then its file name beside the child.
fn locations(dir: &Path, raw: &str) -> Vec<PathBuf> {
    let mut text = raw.trim_end_matches('\0').trim().to_owned();
    if let Some(rest) = text.strip_prefix("file://") {
        // A `MacX` URL: `file://localhost/Users/...` (percent-escaped).
        let rest = rest.strip_prefix("localhost").unwrap_or(rest);
        text = percent_decode(rest);
    }
    if text.is_empty() {
        return Vec::new();
    }
    let unix = text.replace('\\', "/");
    let mut out = Vec::new();
    let windows_absolute = unix.as_bytes().get(1) == Some(&b':') || unix.starts_with("//");
    if windows_absolute {
        if cfg!(windows) {
            out.push(PathBuf::from(&text));
        }
    } else if unix.starts_with('/') {
        out.push(PathBuf::from(&unix));
    } else {
        out.push(dir.join(&unix));
    }
    if let Some(file) = unix
        .rsplit('/')
        .next()
        .filter(|f| !f.is_empty() && *f != "..")
    {
        out.push(dir.join(file));
    }
    out
}

fn percent_decode(s: &str) -> String {
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'%'
            && let Some(v) = s
                .get(i + 1..i + 3)
                .and_then(|h| u8::from_str_radix(h, 16).ok())
        {
            out.push(v);
            i += 3;
            continue;
        }
        out.push(b[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// Opens a VHD's virtual disk. A differencing disk fails: without a location there is no
/// parent to find (see [`open_at`]).
pub fn open(vol: Volume) -> Result<Volume> {
    open_at(vol, None)
}

/// Opens a VHD stored at `path` (for a differencing disk, its parent is looked up there).
pub fn open_at(vol: Volume, path: Option<&Path>) -> Result<Volume> {
    open_chain(vol, &Chain::new(path))
}

fn open_chain(vol: Volume, chain: &Chain) -> Result<Volume> {
    let f = footer(&*vol).ok_or_else(|| bad("no VHD footer"))?;
    let size = be64(&f, 48);
    let kind = be32(&f, 60);
    match kind {
        2 => {
            if size > vol.size() {
                return Err(bad("fixed disk is truncated"));
            }
            Ok(Slice::volume(vol, 0, size))
        }
        3 | 4 => {
            let h = read_vec(&*vol, be64(&f, 16), 1024, NAME).map_err(|e| {
                if kind == 4 {
                    Error::Invalid(format!("damaged VHD differencing disk ({e})"))
                } else {
                    e
                }
            })?;
            if &h[0..8] != b"cxsparse" {
                return Err(bad("no dynamic disk header"));
            }
            let table = be64(&h, 16);
            let entries = u64::from(be32(&h, 28));
            let block = u64::from(be32(&h, 32));
            if !block.is_power_of_two() || block < 512 || entries > MAX_BAT {
                return Err(bad("bad dynamic disk geometry"));
            }
            if entries * block < size {
                return Err(bad("block table does not cover the disk"));
            }
            let raw = read_vec(&*vol, table, entries * 4, NAME)?;
            // Each block starts with a sector bitmap, padded to whole sectors.
            let bitmap = (block / 512).div_ceil(8).div_ceil(512) * 512;
            let parent = if kind == 4 {
                Some(vhd_parent(&vol, &h, chain)?)
            } else {
                None
            };
            let blocks = raw
                .as_chunks::<4>()
                .0
                .iter()
                .map(|c| match u32::from_be_bytes(*c) {
                    u32::MAX if parent.is_some() => Block::Parent,
                    u32::MAX => Block::Zero,
                    s if parent.is_some() => Block::Partial {
                        data: u64::from(s) * 512 + bitmap,
                        bitmap: u64::from(s) * 512,
                    },
                    s => Block::Stored(u64::from(s) * 512 + bitmap),
                })
                .collect();
            Ok(Arc::new(Disk {
                vol,
                parent,
                block,
                sector: 512,
                msb_first: true,
                size,
                blocks,
            }))
        }
        t => Err(bad(format!("unknown disk type {t}"))),
    }
}

/// A VHD differencing disk's parent, by its locators.
fn vhd_parent(vol: &Volume, h: &[u8], chain: &Chain) -> Result<Volume> {
    let name = utf16be(&h[64..576]).trim_end_matches('\0').to_owned();
    let want: [u8; 16] = h[40..56].try_into().expect("16 bytes");
    let mut candidates = Vec::new();
    // Relative paths first, then absolute ones, then the bare name.
    let mut locs: Vec<(u32, String)> = Vec::new();
    for i in 0..8 {
        let e = &h[576 + i * 24..600 + i * 24];
        let code = be32(e, 0);
        let len = u64::from(be32(e, 8)).min(4096);
        let at = be64(e, 16);
        if code == 0 || len == 0 {
            continue;
        }
        let Ok(raw) = read_vec(&**vol, at, len, NAME) else {
            continue;
        };
        let text = match &code.to_be_bytes() {
            b"W2ru" | b"W2ku" => utf16le(&raw),
            b"MacX" => String::from_utf8_lossy(&raw).into_owned(),
            // `Wi2r`/`Wi2k` (deprecated) and `Mac ` (an alias record) are not paths.
            _ => continue,
        };
        let rank = match &code.to_be_bytes() {
            b"W2ru" => 0,
            b"MacX" => 1,
            _ => 2,
        };
        locs.push((rank, text));
    }
    locs.sort_by_key(|l| l.0);
    candidates.extend(locs.into_iter().map(|l| l.1));
    if !name.is_empty() {
        candidates.push(name.clone());
    }
    chain.parent(&name, &candidates, &|p| {
        footer(&**p).is_some_and(|f| f[68..84] == want || want == [0; 16])
    })
}

/// How one block of a virtual disk is stored.
#[derive(Debug, Clone, Copy)]
enum Block {
    /// Reads as zeros.
    Zero,
    /// Read from the parent disk.
    Parent,
    /// Wholly in the file, at this offset.
    Stored(u64),
    /// In the file at `data` where the sector bitmap at `bitmap` says so, else from the
    /// parent.
    Partial { data: u64, bitmap: u64 },
}

/// A virtual disk made of fixed-size blocks, each stored in the file, absent, or (for a
/// differencing disk) in the parent.
struct Disk {
    vol: Volume,
    parent: Option<Volume>,
    block: u64,
    sector: u64,
    /// VHD bitmaps number sectors from the high bit, VHDX ones from the low bit.
    msb_first: bool,
    size: u64,
    blocks: Vec<Block>,
}

impl Disk {
    fn read_parent(&self, offset: u64, buf: &mut [u8]) -> io::Result<()> {
        let Some(p) = &self.parent else {
            buf.fill(0);
            return Ok(());
        };
        // A parent smaller than the child reads as zeros past its end.
        let n = usize::try_from(p.size().saturating_sub(offset))
            .unwrap_or(usize::MAX)
            .min(buf.len());
        read_exact_at(&**p, offset, &mut buf[..n], NAME).map_err(io::Error::other)?;
        buf[n..].fill(0);
        Ok(())
    }
}

impl ReadAt for Disk {
    fn read_at(&self, offset: u64, buf: &mut [u8]) -> io::Result<usize> {
        if offset >= self.size || buf.is_empty() {
            return Ok(0);
        }
        let index = offset / self.block;
        let within = offset % self.block;
        let mut n = buf
            .len()
            .min(usize::try_from(self.block - within).unwrap_or(usize::MAX))
            .min(usize::try_from(self.size - offset).unwrap_or(usize::MAX));
        match self
            .blocks
            .get(index as usize)
            .copied()
            .unwrap_or(Block::Zero)
        {
            Block::Zero => buf[..n].fill(0),
            Block::Parent => self.read_parent(offset, &mut buf[..n])?,
            Block::Stored(at) => {
                read_exact_at(&*self.vol, at + within, &mut buf[..n], NAME)
                    .map_err(io::Error::other)?;
            }
            Block::Partial { data, bitmap } => {
                let first = within / self.sector;
                let last = (within + n as u64 - 1) / self.sector;
                let map = read_vec(
                    &*self.vol,
                    bitmap + first / 8,
                    last / 8 - first / 8 + 1,
                    NAME,
                )
                .map_err(io::Error::other)?;
                let bit = |s: u64| {
                    let i = s - first / 8 * 8;
                    let byte = map[(i / 8) as usize];
                    let shift = if self.msb_first { 7 - i % 8 } else { i % 8 };
                    byte >> shift & 1 != 0
                };
                let present = bit(first);
                let mut end = first + 1;
                while end <= last && bit(end) == present {
                    end += 1;
                }
                n = n.min(usize::try_from(end * self.sector - within).unwrap_or(usize::MAX));
                if present {
                    read_exact_at(&*self.vol, data + within, &mut buf[..n], NAME)
                        .map_err(io::Error::other)?;
                } else {
                    self.read_parent(offset, &mut buf[..n])?;
                }
            }
        }
        Ok(n)
    }

    fn size(&self) -> u64 {
        self.size
    }
}

/// Whether `vol` is a VHDX.
#[must_use]
pub fn probe_vhdx(vol: &dyn ReadAt) -> bool {
    let mut b = [0u8; 8];
    read_exact_at(vol, 0, &mut b, NAME).is_ok() && &b == b"vhdxfile"
}

/// A GUID as stored on disk (the first three fields little-endian), from its text form.
fn guid(s: &str) -> Option<[u8; 16]> {
    let digits: Vec<u8> = s.bytes().filter(u8::is_ascii_hexdigit).collect();
    if digits.len() != 32 {
        return None;
    }
    let mut g = [0u8; 16];
    for (i, pair) in digits.chunks(2).enumerate() {
        g[i] = u8::from_str_radix(std::str::from_utf8(pair).ok()?, 16).ok()?;
    }
    g[0..4].reverse();
    g[4..6].reverse();
    g[6..8].reverse();
    Some(g)
}

fn known(s: &str) -> [u8; 16] {
    guid(s).expect("a valid GUID")
}

/// The data-write GUID of a VHDX's current header (the one with the higher sequence
/// number).
fn data_write_guid(vol: &dyn ReadAt) -> Option<[u8; 16]> {
    [64u64 << 10, 128 << 10]
        .into_iter()
        .filter_map(|at| read_vec(vol, at, 64, NAME).ok())
        .filter(|h| &h[0..4] == b"head")
        .max_by_key(|h| le64(h, 8))
        .and_then(|h| h[32..48].try_into().ok())
}

/// Opens a VHDX's virtual disk. A differencing disk fails: without a location there is no
/// parent to find (see [`open_vhdx_at`]).
pub fn open_vhdx(vol: Volume) -> Result<Volume> {
    open_vhdx_at(vol, None)
}

/// Opens a VHDX stored at `path` (for a differencing disk, its parent is looked up there).
pub fn open_vhdx_at(vol: Volume, path: Option<&Path>) -> Result<Volume> {
    open_vhdx_chain(vol, &Chain::new(path))
}

#[allow(clippy::too_many_lines)] // one pass over the metadata
fn open_vhdx_chain(vol: Volume, chain: &Chain) -> Result<Volume> {
    let (vol, _) = log::replay(vol)?;
    let bat_id = known("2DC27766-F623-4200-9D64-115E9BFD4A08");
    let meta_id = known("8B7CA206-4790-4B9A-B8FE-575F050F886E");
    // Two copies of the region table; the first valid one will do.
    let mut regions = None;
    for at in [192 << 10, 256 << 10] {
        let r = read_vec(&*vol, at, 64 << 10, NAME)?;
        if &r[0..4] == b"regi" {
            regions = Some(r);
            break;
        }
    }
    let r = regions.ok_or_else(|| bad("no region table"))?;
    let count = (le32(&r, 8) as usize).min(2047);
    let (mut bat, mut meta) = (None, None);
    for i in 0..count {
        let e = &r[16 + i * 32..48 + i * 32];
        let place = (le64(e, 16), u64::from(le32(e, 24)));
        if e[0..16] == bat_id {
            bat = Some(place);
        } else if e[0..16] == meta_id {
            meta = Some(place);
        }
    }
    let (bat, meta) = bat
        .zip(meta)
        .ok_or_else(|| bad("missing BAT or metadata region"))?;
    let m = read_vec(&*vol, meta.0, meta.1.min(1 << 20), NAME)?;
    if &m[0..8] != b"metadata" {
        return Err(bad("bad metadata table"));
    }
    let item = |id: &str| -> Option<&[u8]> {
        let id = known(id);
        (0..usize::from(le16(&m, 10)).min(2047)).find_map(|i| {
            let e = m.get(32 + i * 32..64 + i * 32)?;
            (e[0..16] == id).then(|| {
                let (off, len) = (le32(e, 16) as usize, le32(e, 20) as usize);
                m.get(off..off.checked_add(len)?)
            })?
        })
    };
    let params =
        item("CAA16737-FA36-4D43-B3B6-33F0AA44E76B").ok_or_else(|| bad("no file parameters"))?;
    let block = u64::from(le32(params, 0));
    let differencing = le32(params, 4) & 2 != 0;
    let size = item("2FA54224-CD1B-4876-B211-5DBED83BF4B8")
        .map(|v| le64(v, 0))
        .ok_or_else(|| bad("no virtual disk size"))?;
    let sector =
        item("8141BF1D-A96F-4709-BA47-F233A8FAAB5F").map_or(512, |v| u64::from(le32(v, 0)));
    if !block.is_power_of_two()
        || !(1 << 20..=256 << 20).contains(&block)
        || !matches!(sector, 512 | 4096)
    {
        return Err(bad("bad VHDX geometry"));
    }
    let parent = if differencing {
        let locator = item("A8D35F2D-B30B-454D-ABF7-D3D84834AB0C")
            .ok_or_else(|| bad("differencing disk without a parent locator"))?;
        Some(vhdx_parent(locator, chain)?)
    } else {
        None
    };
    // A sector-bitmap entry follows every `ratio` payload entries.
    let ratio = (1u64 << 23) * sector / block;
    let payload = size.div_ceil(block);
    // Entries up to the last payload block's (and, for a differencing disk, its chunk's
    // sector bitmap's); a short table leaves the rest unallocated.
    let last = payload.saturating_sub(1);
    let entries = if differencing {
        last / ratio * (ratio + 1) + ratio + 1
    } else {
        last + last / ratio + 1
    };
    if entries > MAX_BAT {
        return Err(bad("BAT too large"));
    }
    let raw = read_vec(&*vol, bat.0, (entries * 8).min(bat.1), NAME)?;
    let file = vol.size();
    let blocks = (0..payload)
        .map(|i| {
            let e = le64(&raw, ((i + i / ratio) * 8) as usize);
            let at = (e >> 20) << 20;
            match e & 7 {
                // Partially present: the chunk's sector bitmap says which sectors.
                7 if parent.is_some() => {
                    let chunk = i / ratio;
                    let b = le64(&raw, ((chunk * (ratio + 1) + ratio) * 8) as usize);
                    if b & 7 == 6 {
                        let first_sector = (i % ratio) * (block / sector);
                        Block::Partial {
                            data: at,
                            bitmap: ((b >> 20) << 20) + first_sector / 8,
                        }
                    } else {
                        Block::Stored(at)
                    }
                }
                // Fully present (or partially, with no parent to fill the rest).
                6 | 7 => Block::Stored(at),
                // Not present (or undefined): the parent's, if there is one.
                0 | 1 if parent.is_some() => Block::Parent,
                _ => Block::Zero,
            }
        })
        .map(|b| match b {
            Block::Stored(at) | Block::Partial { data: at, .. } if at >= file => Block::Zero,
            b => b,
        })
        .collect();
    Ok(Arc::new(Disk {
        vol,
        parent,
        block,
        sector,
        msb_first: false,
        size,
        blocks,
    }))
}

/// A VHDX differencing disk's parent, by its locator's key/value pairs.
fn vhdx_parent(loc: &[u8], chain: &Chain) -> Result<Volume> {
    let count = usize::from(le16(loc, 18)).min(256);
    let mut pairs = Vec::new();
    for i in 0..count {
        let e = loc
            .get(20 + i * 12..32 + i * 12)
            .ok_or_else(|| bad("parent locator overflows"))?;
        let text = |off: u32, len: u16| {
            loc.get(off as usize..off as usize + usize::from(len))
                .map(utf16le)
        };
        if let (Some(k), Some(v)) = (text(le32(e, 0), le16(e, 8)), text(le32(e, 4), le16(e, 10))) {
            pairs.push((k, v));
        }
    }
    let get = |k: &str| pairs.iter().find(|p| p.0 == k).map(|p| p.1.clone());
    let linkage = get("parent_linkage").and_then(|g| guid(&g));
    let linkage2 = get("parent_linkage2").and_then(|g| guid(&g));
    let candidates: Vec<String> = ["relative_path", "volume_path", "absolute_win32_path"]
        .iter()
        .filter_map(|k| get(k))
        .collect();
    let name = candidates
        .iter()
        .find_map(|c| c.replace('\\', "/").rsplit('/').next().map(str::to_owned))
        .unwrap_or_else(|| "?".into());
    chain.parent(&name, &candidates, &|p| {
        let have = data_write_guid(&**p);
        linkage.is_none() || have == linkage || (linkage2.is_some() && have == linkage2)
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn guids_are_mixed_endian() {
        let g = known("2DC27766-F623-4200-9D64-115E9BFD4A08");
        assert_eq!(&g[..8], &[0x66, 0x77, 0xc2, 0x2d, 0x23, 0xf6, 0x00, 0x42]);
        assert_eq!(&g[8..], &[0x9d, 0x64, 0x11, 0x5e, 0x9b, 0xfd, 0x4a, 0x08]);
        assert_eq!(guid("{2DC27766}"), None);
    }

    #[test]
    fn parent_paths() {
        let dir = Path::new("/vm");
        assert_eq!(
            locations(dir, ".\\base.vhd"),
            [
                PathBuf::from("/vm/./base.vhd"),
                PathBuf::from("/vm/base.vhd")
            ]
        );
        let abs = locations(dir, "C:\\VMs\\base.vhd");
        assert_eq!(abs.last(), Some(&PathBuf::from("/vm/base.vhd")));
        assert_eq!(
            locations(dir, "file://localhost/Users/me/My%20Disk.vhd"),
            [
                PathBuf::from("/Users/me/My Disk.vhd"),
                PathBuf::from("/vm/My Disk.vhd")
            ]
        );
        assert_eq!(locations(dir, ""), Vec::<PathBuf>::new());
    }
}
