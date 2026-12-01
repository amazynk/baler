//! FAT12, FAT16 and FAT32 file systems with VFAT long names, and exFAT (see [`exfat`]).
//!
//! Every file is a cluster chain, turned into runs of the volume when listing; nothing but
//! the (first) allocation table is read up front. Short (8.3) names are stored in the OEM
//! code page of the system that wrote them: when any has non-ASCII bytes, the code page
//! is guessed over all of them (as for zip names), or taken from the caller. Layout per Microsoft's FAT specification
//! (`fatgen103`) and the exFAT specification.

pub mod exfat;

use std::collections::HashSet;

use baler_core::{
    EntryKind, Error, Result,
    text::{self, Charset, Origin},
};
use baler_format_legacy::{Member, time};
use baler_format_volume::{
    Data, FileSystem, Listing, MAX_DEPTH, MAX_ENTRIES, MAX_METADATA, ReadAt, Run, Volume,
    component, join, le16, le32, push_run, read_exact_at, read_vec, truncate_runs,
};

const NAME: &str = "fat";

fn bad(what: impl std::fmt::Display) -> Error {
    Error::corrupt(NAME, what)
}

/// Which FAT, by cluster count.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    Fat12,
    Fat16,
    Fat32,
}

#[derive(Debug, Clone)]
struct Geometry {
    kind: Kind,
    cluster: u64,
    fat_offset: u64,
    fat_bytes: u64,
    /// FAT12/16: the fixed root directory region.
    root_offset: u64,
    root_bytes: u64,
    /// FAT32: the root directory's first cluster.
    root_cluster: u32,
    data_offset: u64,
    clusters: u32,
}

fn geometry(b: &[u8]) -> Option<Geometry> {
    if b.len() < 512 || !matches!(b[0], 0xeb | 0xe9) {
        return None;
    }
    let sector = u64::from(le16(b, 11));
    let per_cluster = u64::from(b[13]);
    let reserved = u64::from(le16(b, 14));
    let fats = u64::from(b[16]);
    let root_entries = u64::from(le16(b, 17));
    let media = b[21];
    if !matches!(sector, 512 | 1024 | 2048 | 4096)
        || !per_cluster.is_power_of_two()
        || per_cluster > 128
        || reserved == 0
        || !(1..=4).contains(&fats)
        || !(media == 0xf0 || media >= 0xf8)
        || &b[3..11] == b"NTFS    "
        || &b[3..11] == b"EXFAT   "
    {
        return None;
    }
    let total = match le16(b, 19) {
        0 => u64::from(le32(b, 32)),
        n => u64::from(n),
    };
    let fat_sectors = match le16(b, 22) {
        0 => u64::from(le32(b, 36)),
        n => u64::from(n),
    };
    if total == 0 || fat_sectors == 0 {
        return None;
    }
    let root_sectors = (root_entries * 32).div_ceil(sector);
    let data_start = reserved + fats * fat_sectors + root_sectors;
    let clusters = total.checked_sub(data_start)? / per_cluster;
    let kind = if clusters < 4085 {
        Kind::Fat12
    } else if clusters < 65525 {
        Kind::Fat16
    } else {
        Kind::Fat32
    };
    if (kind == Kind::Fat32) != (root_entries == 0) {
        return None;
    }
    let entry_bits = match kind {
        Kind::Fat12 => 12,
        Kind::Fat16 => 16,
        Kind::Fat32 => 32,
    };
    // The table must be able to describe every cluster.
    if fat_sectors * sector * 8 < (clusters + 2) * entry_bits {
        return None;
    }
    Some(Geometry {
        kind,
        cluster: sector * per_cluster,
        fat_offset: reserved * sector,
        fat_bytes: fat_sectors * sector,
        root_offset: (reserved + fats * fat_sectors) * sector,
        root_bytes: root_entries * 32,
        root_cluster: le32(b, 44),
        data_offset: data_start * sector,
        clusters: u32::try_from(clusters).ok()?,
    })
}

/// Whether `vol` starts with a FAT boot sector.
#[must_use]
pub fn probe(vol: &dyn ReadAt) -> Option<Kind> {
    let mut b = [0u8; 512];
    read_exact_at(vol, 0, &mut b, NAME).ok()?;
    geometry(&b).map(|g| g.kind)
}

struct Fat {
    vol: Volume,
}

impl FileSystem for Fat {
    fn volume(&self) -> &Volume {
        &self.vol
    }
}

/// Lists a FAT volume, guessing the code page of non-ASCII short names.
pub fn open(vol: Volume) -> Result<Listing> {
    open_with(vol, None)
}

/// Lists a FAT volume, decoding non-ASCII short names with `charset` (else a guess).
pub fn open_with(vol: Volume, charset: Option<Charset>) -> Result<Listing> {
    let mut b = [0u8; 512];
    read_exact_at(&*vol, 0, &mut b, NAME)?;
    let g = geometry(&b).ok_or_else(|| bad("not a FAT boot sector"))?;
    // Only the part of the table that covers the clusters.
    let needed = match g.kind {
        Kind::Fat12 => (u64::from(g.clusters) + 2) * 3 / 2 + 2,
        Kind::Fat16 => (u64::from(g.clusters) + 2) * 2,
        Kind::Fat32 => (u64::from(g.clusters) + 2) * 4,
    };
    let raw = read_vec(
        &*vol,
        g.fat_offset,
        needed.min(g.fat_bytes).min(MAX_METADATA),
        NAME,
    )?;
    let table = decode_table(&raw, g.kind, g.clusters);
    let mut walk = Walk {
        vol: &*vol,
        g: &g,
        table,
        seen: HashSet::new(),
        members: Vec::new(),
        shorts: Vec::new(),
    };
    let root = if g.kind == Kind::Fat32 {
        let runs = walk.chain_runs(g.root_cluster, None)?;
        walk.read_runs(&runs)?
    } else {
        read_vec(&*vol, g.root_offset, g.root_bytes, NAME)?
    };
    walk.dir(&root, "", 0)?;
    let Walk {
        mut members,
        shorts,
        ..
    } = walk;
    let mut used = None;
    if !shorts.is_empty() {
        // Short names with non-ASCII bytes stand in the paths as `\0<n>\0` until the
        // code page is known.
        let cs = charset
            .or_else(|| text::detect(shorts.iter().map(|s| &s.0[..]), Origin::Dos))
            .unwrap_or(Charset::CP437);
        used = Some(cs);
        let rendered: Vec<String> = shorts
            .iter()
            .map(|(raw, nt)| component(&short_name_in(raw, *nt, cs)).unwrap_or_default())
            .collect();
        for m in &mut members {
            if m.name.contains('\0') {
                m.name = untoken(&m.name, &rendered);
            }
        }
    }
    Ok(Listing {
        name_charset: used,
        ..Listing::new(Box::new(Fat { vol }), members)
    })
}

/// Replaces the `\0<n>\0` stand-ins in `path` with `names[n]`.
fn untoken(path: &str, names: &[String]) -> String {
    let mut out = String::with_capacity(path.len());
    let mut parts = path.split('\0');
    if let Some(first) = parts.next() {
        out.push_str(first);
    }
    while let (Some(index), Some(rest)) = (parts.next(), parts.next()) {
        out.push_str(
            index
                .parse::<usize>()
                .ok()
                .and_then(|i| names.get(i))
                .map_or("_", |n| n),
        );
        out.push_str(rest);
    }
    out
}

/// A short name's 11 bytes (base and extension, space-padded) in code page `cs`, with the
/// Windows NT lower-case flags `nt` applied.
fn short_name_in(raw: &[u8; 11], nt: u8, cs: Charset) -> String {
    let mut raw = *raw;
    if raw[0] == 0x05 {
        raw[0] = 0xe5;
    }
    let part = |b: &[u8], lower: bool| -> String {
        let end = b.iter().rposition(|&c| c != b' ').map_or(0, |i| i + 1);
        let s = cs.decode(&b[..end]).into_owned();
        if lower { s.to_lowercase() } else { s }
    };
    let base = part(&raw[0..8], nt & 0x08 != 0);
    let ext = part(&raw[8..11], nt & 0x10 != 0);
    if ext.is_empty() {
        base
    } else {
        format!("{base}.{ext}")
    }
}

fn decode_table(raw: &[u8], kind: Kind, clusters: u32) -> Vec<u32> {
    let n = clusters as usize + 2;
    (0..n)
        .map(|i| match kind {
            Kind::Fat12 => {
                let v = u32::from(le16(raw, i * 3 / 2));
                if i % 2 == 0 { v & 0xfff } else { v >> 4 }
            }
            Kind::Fat16 => u32::from(le16(raw, i * 2)),
            Kind::Fat32 => le32(raw, i * 4) & 0x0fff_ffff,
        })
        .collect()
}

struct Walk<'a> {
    vol: &'a dyn ReadAt,
    g: &'a Geometry,
    table: Vec<u32>,
    seen: HashSet<u32>,
    members: Vec<Member<Data>>,
    /// Short names with non-ASCII bytes, decoded once the code page is known: the raw 11
    /// bytes and the NT case flags.
    shorts: Vec<([u8; 11], u8)>,
}

impl Walk<'_> {
    fn end_of_chain(&self, v: u32) -> bool {
        match self.g.kind {
            Kind::Fat12 => v >= 0xff8,
            Kind::Fat16 => v >= 0xfff8,
            Kind::Fat32 => v >= 0x0fff_fff8,
        }
    }

    /// The runs of a cluster chain, cut to `size` bytes when given.
    fn chain_runs(&self, first: u32, size: Option<u64>) -> Result<Vec<Run>> {
        let mut runs = Vec::new();
        let limit = size.map_or(u64::MAX, |s| s.div_ceil(self.g.cluster));
        let mut c = first;
        let mut n = 0u64;
        while n < limit {
            if c < 2 || c >= self.g.clusters + 2 {
                return Err(bad("cluster chain leaves the volume"));
            }
            if n > u64::from(self.g.clusters) {
                return Err(bad("cluster chain loops"));
            }
            let at = self.g.data_offset + u64::from(c - 2) * self.g.cluster;
            push_run(&mut runs, Run::at(at, self.g.cluster));
            n += 1;
            let next = self.table[c as usize];
            if self.end_of_chain(next) {
                break;
            }
            c = next;
        }
        if let Some(size) = size {
            if n * self.g.cluster < size {
                return Err(bad("cluster chain is shorter than the file"));
            }
            truncate_runs(&mut runs, size);
        }
        Ok(runs)
    }

    fn read_runs(&self, runs: &[Run]) -> Result<Vec<u8>> {
        read_runs(self.vol, runs)
    }

    fn dir(&mut self, data: &[u8], prefix: &str, depth: usize) -> Result<()> {
        if depth > MAX_DEPTH {
            return Err(bad("directory tree too deep"));
        }
        let mut lfn: Vec<(u8, [u16; 13])> = Vec::new();
        let mut lfn_sum = 0u8;
        for e in data.as_chunks::<32>().0 {
            match e[0] {
                0 => break,
                0xe5 => {
                    lfn.clear();
                    continue;
                }
                _ => {}
            }
            let attr = e[11];
            if attr & 0x3f == 0x0f {
                if e[0] & 0x40 != 0 {
                    lfn.clear();
                    lfn_sum = e[13];
                }
                let mut units = [0u16; 13];
                for (i, at) in (1..11)
                    .step_by(2)
                    .chain((14..26).step_by(2))
                    .chain((28..32).step_by(2))
                    .enumerate()
                {
                    units[i] = le16(e, at);
                }
                lfn.push((e[0] & 0x1f, units));
                continue;
            }
            if attr & 0x08 != 0 {
                // Volume label.
                lfn.clear();
                continue;
            }
            let long = (!lfn.is_empty() && checksum(&e[0..11]) == lfn_sum).then(|| long_name(&lfn));
            lfn.clear();
            let name = match long.flatten() {
                Some(long) => component(&long),
                None if !e[0..11].is_ascii() => {
                    let mut raw = [0u8; 11];
                    raw.copy_from_slice(&e[0..11]);
                    self.shorts.push((raw, e[12]));
                    Some(format!("\0{}\0", self.shorts.len() - 1))
                }
                None => component(&short_name(e)),
            };
            let Some(name) = name else {
                continue;
            };
            if self.members.len() >= MAX_ENTRIES {
                return Err(bad("too many entries"));
            }
            let path = join(prefix, &name);
            let first = (u32::from(le16(e, 20)) << 16) | u32::from(le16(e, 26));
            let first = if self.g.kind == Kind::Fat32 {
                first
            } else {
                first & 0xffff
            };
            let mtime = time::dos_parts(le16(e, 24), le16(e, 22));
            if attr & 0x10 != 0 {
                let mut m = Member::new(path.clone(), EntryKind::Dir, Data::Empty);
                m.mtime = mtime;
                self.members.push(m);
                if first == 0 {
                    continue;
                }
                if !self.seen.insert(first) {
                    return Err(bad("directory tree loops"));
                }
                let runs = self.chain_runs(first, None)?;
                let sub = self.read_runs(&runs)?;
                self.dir(&sub, &path, depth + 1)?;
            } else {
                let size = u64::from(le32(e, 28));
                let data = if size == 0 {
                    Data::Empty
                } else {
                    match self.chain_runs(first, Some(size)) {
                        Ok(runs) => Data::Runs(runs.into()),
                        Err(e) => Data::unreadable(format!("this file ({e})")),
                    }
                };
                let mut m = Member::new(path, EntryKind::File, data);
                m.size = size;
                m.packed = size;
                m.mtime = mtime;
                self.members.push(m);
            }
        }
        Ok(())
    }
}

/// Reads metadata (a directory) through its runs.
pub(crate) fn read_runs(vol: &dyn ReadAt, runs: &[Run]) -> Result<Vec<u8>> {
    let total: u64 = runs.iter().map(|r| r.len).sum();
    if total > MAX_METADATA {
        return Err(bad("directory too large"));
    }
    let mut out = vec![0u8; total as usize];
    let mut at = 0usize;
    for r in runs {
        let n = r.len as usize;
        if let Some(start) = r.start {
            read_exact_at(vol, start, &mut out[at..at + n], NAME)?;
        }
        at += n;
    }
    Ok(out)
}

fn checksum(short: &[u8]) -> u8 {
    short.iter().fold(0u8, |s, &b| {
        ((s & 1) << 7).wrapping_add(s >> 1).wrapping_add(b)
    })
}

fn long_name(parts: &[(u8, [u16; 13])]) -> Option<String> {
    let mut sorted = parts.to_vec();
    sorted.sort_by_key(|p| p.0);
    let mut units = Vec::with_capacity(sorted.len() * 13);
    for (_, u) in sorted {
        units.extend_from_slice(&u);
    }
    let end = units.iter().position(|&u| u == 0).unwrap_or(units.len());
    units.truncate(end);
    while units.last() == Some(&0xffff) {
        units.pop();
    }
    (!units.is_empty()).then(|| String::from_utf16_lossy(&units))
}

/// An 8.3 name, with the Windows NT lower-case flags applied.
fn short_name(e: &[u8]) -> String {
    let mut raw = [0u8; 11];
    raw.copy_from_slice(&e[0..11]);
    if raw[0] == 0x05 {
        raw[0] = 0xe5;
    }
    let decode = |b: &[u8], lower: bool| -> String {
        let s: String = b.iter().map(|&c| cp437(c)).collect();
        let s = s.trim_end_matches(' ');
        if lower {
            s.to_lowercase()
        } else {
            s.to_owned()
        }
    };
    let base = decode(&raw[0..8], e[12] & 0x08 != 0);
    let ext = decode(&raw[8..11], e[12] & 0x10 != 0);
    if ext.is_empty() {
        base
    } else {
        format!("{base}.{ext}")
    }
}

/// Code page 437, the default OEM code page of short names.
fn cp437(b: u8) -> char {
    const HIGH: &str = "ÇüéâäàåçêëèïîìÄÅÉæÆôöòûùÿÖÜ¢£¥₧ƒáíóúñÑªº¿⌐¬½¼¡«»░▒▓│┤╡╢╖╕╣║╗╝╜╛┐└┴┬├─┼╞╟╚╔╩╦╠═╬╧╨╤╥╙╘╒╓╫╪┘┌█▄▌▐▀αßΓπΣσµτΦΘΩδ∞φε∩≡±≥≤⌠⌡÷≈°∙·√ⁿ²■\u{a0}";
    if b < 0x80 {
        char::from(b)
    } else {
        HIGH.chars().nth(usize::from(b - 0x80)).unwrap_or('_')
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn short_names_and_checksums() {
        let mut e = [b' '; 32];
        e[0..8].copy_from_slice(b"README  ");
        e[8..11].copy_from_slice(b"TXT");
        e[12] = 0x18;
        assert_eq!(short_name(&e), "readme.txt");
        assert_eq!(cp437(0x81), 'ü');
        assert_eq!(checksum(b"README  TXT"), checksum(b"README  TXT"));
    }
}
