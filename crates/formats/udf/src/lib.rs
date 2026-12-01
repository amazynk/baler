//! UDF 1.02 to 2.60 (DVD and Blu-ray video, Windows install media, UDF bridge discs):
//! physical, sparable (read without remapping, as on a disk image) and metadata partitions;
//! file entries and extended file entries with short, long or embedded allocation
//! descriptors (and their continuation extents); hard links, symlinks and permissions.
//! Virtual partitions (CD-R and DVD-R discs written incrementally) are read through their
//! virtual allocation table: the UDF 2.00+ VAT (file type 248, with a header) and the
//! older 1.50 one (entries followed by a `*UDF Virtual Alloc Tbl` identifier), found in
//! the last recorded blocks. Named streams are not supported.
//!
//! Layout per ECMA-167 and the OSTA UDF specification.

use std::{
    collections::{HashMap, HashSet},
    time::{Duration, SystemTime},
};

use baler_core::{
    ArchivePath, EntryKind, Error, Result,
    time::{Civil, to_system_time},
};
use baler_format_legacy::Member;
use baler_format_volume::{
    Data, FileSystem, Listing, MAX_DEPTH, MAX_ENTRIES, MAX_METADATA, ReadAt, Run, Volume,
    component, join, le16, le32, le64, push_run, read_exact_at, read_runs_at, read_vec,
};

const NAME: &str = "udf";
const MAX_EXTENTS: usize = 1 << 20;

fn bad(what: impl std::fmt::Display) -> Error {
    Error::corrupt(NAME, what)
}

/// Whether `vol` has a UDF volume recognition sequence (`BEA01` ... `NSR02`/`NSR03`).
#[must_use]
pub fn probe(vol: &dyn ReadAt) -> bool {
    let mut d = [0u8; 6];
    let mut bea = false;
    for i in 0..64u64 {
        if read_exact_at(vol, 32768 + i * 2048, &mut d, NAME).is_err() {
            return false;
        }
        match &d[1..6] {
            b"BEA01" => bea = true,
            b"NSR02" | b"NSR03" if bea => return anchor(vol).is_some(),
            b"CD001" | b"CDW02" | b"BOOT2" => {}
            b"TEA01" => return false,
            _ if d.iter().all(|&b| b == 0) && !bea => return false,
            _ => {}
        }
    }
    false
}

/// A descriptor tag's identifier, if its checksum holds.
fn tag(b: &[u8]) -> Option<u16> {
    if b.len() < 16 {
        return None;
    }
    let sum = b[..16]
        .iter()
        .enumerate()
        .filter(|(i, _)| *i != 4)
        .fold(0u8, |s, (_, &x)| s.wrapping_add(x));
    (sum == b[4]).then(|| le16(b, 0))
}

/// The block size and anchor volume descriptor pointer.
fn anchor(vol: &dyn ReadAt) -> Option<(u64, Vec<u8>)> {
    for block in [2048u64, 512, 4096, 1024] {
        let mut b = vec![0u8; 512];
        if read_exact_at(vol, 256 * block, &mut b, NAME).is_ok()
            && tag(&b) == Some(2)
            && le32(&b, 12) == 256
        {
            return Some((block, b));
        }
    }
    None
}

#[derive(Debug, Clone)]
enum Map {
    Physical {
        start: u64,
    },
    /// Blocks of the metadata file, as byte runs of the volume.
    Metadata {
        runs: Vec<Run>,
    },
    /// A virtual partition: block `n` is block `table[n]` of the physical partition that
    /// starts at block `start` (`u32::MAX`: unused).
    Virtual {
        start: u64,
        table: Vec<u32>,
    },
}

struct Udf {
    vol: Volume,
    block: u64,
    maps: Vec<Map>,
}

impl FileSystem for Udf {
    fn volume(&self) -> &Volume {
        &self.vol
    }
}

/// One allocation descriptor, resolved: where it is and how long, or a hole.
#[derive(Debug, Clone, Copy)]
struct Extent {
    at: Option<(u16, u32)>,
    len: u64,
}

impl Udf {
    /// Byte runs of `len` bytes from logical block `lb` of partition map `part`.
    fn runs(&self, part: u16, lb: u32, len: u64, out: &mut Vec<Run>) -> Result<()> {
        let map = self
            .maps
            .get(usize::from(part))
            .ok_or_else(|| bad("reference to a missing partition"))?;
        let off = u64::from(lb) * self.block;
        match map {
            Map::Physical { start } => {
                push_run(out, Run::at(start * self.block + off, len));
            }
            Map::Virtual { start, table } => {
                let mut left = len;
                let mut n = u64::from(lb);
                while left > 0 {
                    let phys = table
                        .get(usize::try_from(n).unwrap_or(usize::MAX))
                        .copied()
                        .filter(|&p| p != u32::MAX)
                        .ok_or_else(|| bad("reference to an unmapped virtual block"))?;
                    let take = left.min(self.block);
                    push_run(out, Run::at((start + u64::from(phys)) * self.block, take));
                    left -= take;
                    n += 1;
                    if out.len() > MAX_EXTENTS {
                        return Err(bad("too many extents"));
                    }
                }
            }
            Map::Metadata { runs } => {
                // Walk the metadata file's runs from `off`.
                let mut pos = 0u64;
                let mut left = len;
                let mut at = off;
                for r in runs {
                    if left == 0 {
                        break;
                    }
                    if at >= pos + r.len {
                        pos += r.len;
                        continue;
                    }
                    let within = at - pos;
                    let n = left.min(r.len - within);
                    push_run(
                        out,
                        match r.start {
                            Some(s) => Run::at(s + within, n),
                            None => Run::hole(n),
                        },
                    );
                    left -= n;
                    at += n;
                    pos += r.len;
                }
                if left > 0 {
                    return Err(bad("reference past the metadata file"));
                }
            }
        }
        if out.len() > MAX_EXTENTS {
            return Err(bad("too many extents"));
        }
        Ok(())
    }

    fn read(&self, part: u16, lb: u32, len: u64) -> Result<Vec<u8>> {
        if len > MAX_METADATA {
            return Err(bad("structure too large"));
        }
        let mut runs = Vec::new();
        self.runs(part, lb, len, &mut runs)?;
        let mut out = vec![0u8; len as usize];
        read_runs_at(&*self.vol, &runs, 0, &mut out, NAME)?;
        Ok(out)
    }
}

/// A parsed (extended) file entry.
struct Entry {
    file_type: u8,
    permissions: u32,
    links: u16,
    size: u64,
    mtime: Option<SystemTime>,
    /// Embedded data, or the allocation descriptors' extents.
    embedded: Option<Vec<u8>>,
    extents: Vec<Extent>,
}

fn timestamp(t: &[u8]) -> Option<SystemTime> {
    let tz = le16(t, 0);
    let year = le16(t, 2);
    if year == 0 {
        return None;
    }
    let local = to_system_time(Civil {
        year: i64::from(year),
        month: t[4],
        day: t[5],
        hour: t[6],
        minute: t[7],
        second: t[8],
    })?;
    // The offset is a signed 12-bit count of minutes; -2047 means unspecified.
    let mut minutes = i64::from(tz & 0x0fff);
    if minutes >= 0x800 {
        minutes -= 0x1000;
    }
    if tz >> 12 != 1 || minutes == -2047 {
        return Some(local);
    }
    let shift = Duration::from_secs(minutes.unsigned_abs() * 60);
    if minutes >= 0 {
        local.checked_sub(shift)
    } else {
        local.checked_add(shift)
    }
}

impl Udf {
    fn entry(&self, part: u16, lb: u32) -> Result<Entry> {
        let b = self.read(part, lb, self.block)?;
        let kind = tag(&b).ok_or_else(|| bad("bad file entry tag"))?;
        let (ea_at, mtime_at, base) = match kind {
            261 => (168, 84, 176),
            266 => (208, 92, 216),
            _ => return Err(bad(format!("expected a file entry, found tag {kind}"))),
        };
        let icb_flags = le16(&b, 16 + 18);
        let l_ea = le32(&b, ea_at) as usize;
        let l_ad = le32(&b, ea_at + 4) as usize;
        let ads = b
            .get(base + l_ea..base + l_ea + l_ad)
            .ok_or_else(|| bad("allocation descriptors overflow the entry"))?;
        let mut e = Entry {
            file_type: b[16 + 11],
            permissions: le32(&b, 44),
            links: le16(&b, 48),
            size: le64(&b, 56),
            mtime: timestamp(&b[mtime_at..mtime_at + 12]),
            embedded: None,
            extents: Vec::new(),
        };
        match icb_flags & 7 {
            3 => e.embedded = Some(ads.to_vec()),
            ty @ 0..=2 => self.descriptors(ads, ty, part, &mut e.extents, 0)?,
            _ => return Err(bad("unknown allocation descriptor type")),
        }
        Ok(e)
    }

    /// Parses allocation descriptors (`ty` 0 short, 1 long, 2 extended), following
    /// continuation extents.
    fn descriptors(
        &self,
        ads: &[u8],
        ty: u16,
        part: u16,
        out: &mut Vec<Extent>,
        depth: usize,
    ) -> Result<()> {
        if depth > 64 {
            return Err(bad("allocation extents loop"));
        }
        let size = match ty {
            0 => 8,
            1 => 16,
            _ => 20,
        };
        for d in ads.chunks_exact(size) {
            let raw = le32(d, 0);
            let len = u64::from(raw & 0x3fff_ffff);
            if len == 0 {
                break;
            }
            let (lb, p) = match ty {
                0 => (le32(d, 4), part),
                1 => (le32(d, 4), le16(d, 8)),
                _ => (le32(d, 12), le16(d, 16)),
            };
            match raw >> 30 {
                0 => out.push(Extent {
                    at: Some((p, lb)),
                    len,
                }),
                3 => {
                    // The next allocation extent descriptor.
                    let aed = self.read(p, lb, self.block.min(len.max(24)))?;
                    if tag(&aed) != Some(258) {
                        return Err(bad("bad allocation extent descriptor"));
                    }
                    let l = le32(&aed, 20) as usize;
                    let more = aed
                        .get(24..24 + l)
                        .ok_or_else(|| bad("bad allocation extent"))?;
                    self.descriptors(more, ty, p, out, depth + 1)?;
                    return Ok(());
                }
                _ => out.push(Extent { at: None, len }),
            }
            if out.len() > MAX_EXTENTS {
                return Err(bad("too many extents"));
            }
        }
        Ok(())
    }

    fn data_runs(&self, e: &Entry) -> Result<Vec<Run>> {
        let mut runs = Vec::new();
        let mut done = 0u64;
        for x in &e.extents {
            if done >= e.size {
                break;
            }
            let len = x.len.min(e.size - done);
            match x.at {
                Some((p, lb)) => self.runs(p, lb, len, &mut runs)?,
                None => push_run(&mut runs, Run::hole(len)),
            }
            done += len;
        }
        Ok(runs)
    }

    fn contents(&self, e: &Entry) -> Result<Vec<u8>> {
        if let Some(d) = &e.embedded {
            return Ok(d[..d.len().min(e.size as usize)].to_vec());
        }
        if e.size > MAX_METADATA {
            return Err(bad("directory too large"));
        }
        let runs = self.data_runs(e)?;
        let mut out = vec![0u8; e.size as usize];
        read_runs_at(&*self.vol, &runs, 0, &mut out, NAME)?;
        Ok(out)
    }
}

/// Blocks searched back from the end of the image for the VAT's file entry (discs may
/// end with run-out or padding blocks).
const VAT_SEARCH: u64 = 512;
/// The identifier ending an old-style (UDF 1.50) VAT.
const VAT15_ID: &[u8] = b"*UDF Virtual Alloc Tbl";

/// Finds and reads the virtual allocation table of the physical partition `phys` (map
/// index), which starts at block `start`: the newest VAT file entry in the last recorded
/// blocks.
fn vat(udf: &Udf, phys: u16, start: u64) -> Result<Vec<u32>> {
    let last = (udf.vol.size() / udf.block).saturating_sub(1);
    for block in (last.saturating_sub(VAT_SEARCH)..=last).rev() {
        let Some(lb) = block.checked_sub(start).and_then(|l| u32::try_from(l).ok()) else {
            break;
        };
        let mut head = vec![0u8; 512];
        if read_exact_at(&*udf.vol, block * udf.block, &mut head, NAME).is_err()
            || !matches!(tag(&head), Some(261 | 266))
            || le32(&head, 12) != lb
        {
            continue;
        }
        let Ok(e) = udf.entry(phys, lb) else {
            continue;
        };
        if e.size > MAX_METADATA {
            return Err(bad("allocation table too large"));
        }
        let data = udf.contents(&e)?;
        let entries = if e.file_type == 248 {
            // UDF 2.00+: a header (its length first), then the entries.
            let header = usize::from(le16(&data, 0));
            data.get(header..)
                .ok_or_else(|| bad("bad allocation table header"))?
        } else {
            // UDF 1.50: the entries, then the identifier and the previous VAT's location.
            let end = data
                .len()
                .checked_sub(36)
                .ok_or_else(|| bad("allocation table too short"))?;
            if !data[end + 1..].starts_with(VAT15_ID) {
                continue;
            }
            &data[..end]
        };
        return Ok(entries
            .as_chunks::<4>()
            .0
            .iter()
            .map(|c| u32::from_le_bytes(*c))
            .collect());
    }
    Err(bad("virtual partition without an allocation table"))
}

/// An OSTA compressed-Unicode `d`-string.
fn dstring(b: &[u8]) -> String {
    match b.split_first() {
        Some((8 | 254, rest)) => rest.iter().map(|&c| char::from(c)).collect(),
        Some((16 | 255, rest)) => baler_format_volume::utf16be(rest),
        _ => String::new(),
    }
}

/// Partitions (number, start block) and the logical volume descriptor.
type Descriptors = (Vec<(u16, u64)>, Vec<u8>);

/// Reads the volume descriptor sequence: partitions and the logical volume.
fn volume_descriptors(vol: &dyn ReadAt, block: u64, avdp: &[u8]) -> Result<Descriptors> {
    let len = u64::from(le32(avdp, 16));
    let loc = u64::from(le32(avdp, 20));
    let count = (len / block).min(256);
    let mut partitions = Vec::new();
    let mut lvd = None;
    for i in 0..count {
        let d = read_vec(vol, (loc + i) * block, block.min(2048), NAME)?;
        match tag(&d) {
            Some(5) => partitions.push((le16(&d, 22), u64::from(le32(&d, 188)))),
            Some(6) if lvd.is_none() => {
                lvd = Some(read_vec(vol, (loc + i) * block, block.max(512), NAME)?);
            }
            Some(8) => break,
            _ => {}
        }
    }
    Ok((
        partitions,
        lvd.ok_or_else(|| bad("no logical volume descriptor"))?,
    ))
}

/// Lists a UDF volume.
#[allow(clippy::too_many_lines)] // the descriptors, maps and partitions in order
pub fn open(vol: Volume) -> Result<Listing> {
    let (block, avdp) = anchor(&*vol).ok_or_else(|| bad("no anchor volume descriptor"))?;
    let (partitions, lvd) = volume_descriptors(&*vol, block, &avdp)?;
    if u64::from(le32(&lvd, 212)) != block {
        return Err(Error::Unsupported(
            "UDF logical blocks unlike the sector size".into(),
        ));
    }
    let physical = |number: u16| -> Result<u64> {
        partitions
            .iter()
            .find(|p| p.0 == number)
            .map(|p| p.1)
            .ok_or_else(|| bad(format!("no partition {number}")))
    };
    let map_count = le32(&lvd, 268) as usize;
    let table_len = le32(&lvd, 264) as usize;
    let table = lvd
        .get(440..440 + table_len)
        .ok_or_else(|| bad("partition maps overflow"))?;
    let mut udf = Udf {
        vol,
        block,
        maps: Vec::new(),
    };
    let mut metadata: Vec<(usize, u16, u32)> = Vec::new();
    let mut virtual_maps: Vec<(usize, u64)> = Vec::new();
    let mut p = 0;
    for _ in 0..map_count.min(64) {
        let (ty, len) = (table.get(p).copied(), table.get(p + 1).copied());
        let (Some(ty), Some(len)) = (ty, len) else {
            return Err(bad("truncated partition map"));
        };
        let m = table
            .get(p..p + usize::from(len))
            .ok_or_else(|| bad("truncated partition map"))?;
        match ty {
            1 => udf.maps.push(Map::Physical {
                start: physical(le16(m, 4))?,
            }),
            2 => {
                let ident = &m[5..28];
                let number = le16(m, 38);
                if ident.starts_with(b"*UDF Virtual Partition") {
                    virtual_maps.push((udf.maps.len(), physical(number)?));
                    udf.maps.push(Map::Physical { start: 0 });
                } else if ident.starts_with(b"*UDF Metadata Partition") {
                    metadata.push((udf.maps.len(), number, le32(m, 40)));
                    udf.maps.push(Map::Physical { start: 0 });
                } else if ident.starts_with(b"*UDF Sparable Partition") {
                    udf.maps.push(Map::Physical {
                        start: physical(number)?,
                    });
                } else {
                    return Err(Error::Unsupported(format!(
                        "UDF partition type `{}`",
                        String::from_utf8_lossy(ident).trim_end_matches('\0')
                    )));
                }
            }
            _ => return Err(bad("unknown partition map type")),
        }
        p += usize::from(len);
    }
    // Virtual partitions: the allocation table is the last file recorded.
    for (index, start) in virtual_maps {
        let phys = udf
            .maps
            .iter()
            .position(|m| matches!(m, Map::Physical { start: s } if *s == start))
            .ok_or_else(|| bad("virtual partition without its physical partition"))?;
        let table = vat(&udf, phys as u16, start)?;
        udf.maps[index] = Map::Virtual { start, table };
    }
    // Metadata partitions: the metadata file lives in the physical partition they name.
    for (index, number, file) in metadata {
        let want = physical(number)?;
        let phys = udf
            .maps
            .iter()
            .position(|m| matches!(m, Map::Physical { start } if *start == want))
            .ok_or_else(|| bad("metadata partition without its physical partition"))?;
        let e = udf.entry(phys as u16, file)?;
        let runs = udf.data_runs(&Entry {
            size: e.extents.iter().map(|x| x.len).sum(),
            ..e
        })?;
        udf.maps[index] = Map::Metadata { runs };
    }
    // The file set descriptor, then the root directory.
    let fsd_len = u64::from(le32(&lvd, 248) & 0x3fff_ffff).max(block);
    let fsd = udf.read(le16(&lvd, 256), le32(&lvd, 252), fsd_len.min(block))?;
    if tag(&fsd) != Some(256) {
        return Err(bad("no file set descriptor"));
    }
    let root = (le16(&fsd, 400 + 8), le32(&fsd, 400 + 4));
    let mut walk = Walk {
        udf: &udf,
        members: Vec::new(),
        seen: HashSet::new(),
        links: HashMap::new(),
    };
    walk.dir(root, "", 0)?;
    let members = walk.members;
    Ok(Listing::new(Box::new(udf), members))
}

struct Walk<'a> {
    udf: &'a Udf,
    members: Vec<Member<Data>>,
    seen: HashSet<(u16, u32)>,
    links: HashMap<(u16, u32), String>,
}

impl Walk<'_> {
    fn dir(&mut self, icb: (u16, u32), prefix: &str, depth: usize) -> Result<()> {
        if depth > MAX_DEPTH || !self.seen.insert(icb) {
            return Err(bad("directory tree loops or is too deep"));
        }
        let e = self.udf.entry(icb.0, icb.1)?;
        let data = self.udf.contents(&e)?;
        let mut p = 0;
        while p + 38 <= data.len() {
            let fid = &data[p..];
            if tag(fid) != Some(257) {
                return Err(bad("bad file identifier descriptor"));
            }
            let flags = fid[18];
            let l_fi = usize::from(fid[19]);
            let l_iu = usize::from(le16(fid, 36));
            let total = (38 + l_iu + l_fi).div_ceil(4) * 4;
            let name = fid
                .get(38 + l_iu..38 + l_iu + l_fi)
                .map_or_else(String::new, dstring);
            let child = (le16(fid, 28), le32(fid, 24));
            p += total;
            if flags & 0x0c != 0 {
                // Deleted, or the parent entry.
                continue;
            }
            let Some(name) = component(&name) else {
                continue;
            };
            if self.members.len() >= MAX_ENTRIES {
                return Err(bad("too many entries"));
            }
            let path = join(prefix, &name);
            match self.entry(child, &path, depth) {
                Ok(()) => {}
                Err(e @ Error::Corrupt { .. }) if flags & 0x02 == 0 => {
                    let mut m = Member::new(
                        path,
                        EntryKind::File,
                        Data::unreadable(format!("this file ({e})")),
                    );
                    m.size = 0;
                    self.members.push(m);
                }
                Err(e) => return Err(e),
            }
        }
        Ok(())
    }

    fn entry(&mut self, icb: (u16, u32), path: &str, depth: usize) -> Result<()> {
        let e = self.udf.entry(icb.0, icb.1)?;
        let p = e.permissions;
        let mode = ((p >> 10) & 7) << 6 | ((p >> 5) & 7) << 3 | (p & 7);
        let mut m = Member::new(path.to_owned(), EntryKind::File, Data::Empty);
        m.mtime = e.mtime;
        m.mode = Some(mode);
        match e.file_type {
            4 => {
                m.kind = EntryKind::Dir;
                self.members.push(m);
                return self.dir(icb, path, depth + 1);
            }
            12 => {
                let raw = self.udf.contents(&e)?;
                m.kind = EntryKind::Symlink(symlink(&raw));
            }
            5 | 0 => {
                if e.links > 1 {
                    if let Some(first) = self.links.get(&icb) {
                        m.kind = EntryKind::Hardlink(ArchivePath::new(first)?);
                        self.members.push(m);
                        return Ok(());
                    }
                    self.links.insert(icb, path.to_owned());
                }
                m.size = e.size;
                m.packed = e.size;
                m.meta = if e.size == 0 {
                    Data::Empty
                } else if let Some(d) = &e.embedded {
                    Data::Inline(d[..d.len().min(e.size as usize)].to_vec().into())
                } else {
                    Data::Runs(self.udf.data_runs(&e)?.into())
                };
            }
            _ => m.kind = EntryKind::Special,
        }
        self.members.push(m);
        Ok(())
    }
}

/// A symlink's path components.
fn symlink(mut b: &[u8]) -> String {
    let mut parts: Vec<String> = Vec::new();
    let mut absolute = false;
    while b.len() >= 4 {
        let kind = b[0];
        let len = usize::from(b[1]);
        let Some(id) = b.get(4..4 + len) else {
            break;
        };
        match kind {
            1 | 2 => {
                absolute = true;
                parts.clear();
            }
            3 => parts.push("..".into()),
            4 => parts.push(".".into()),
            5 => parts.push(dstring(id)),
            _ => {}
        }
        b = &b[4 + len..];
    }
    let joined = parts.join("/");
    if absolute {
        format!("/{joined}")
    } else {
        joined
    }
}
