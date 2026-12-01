//! exFAT: directory entry sets (file, stream extension, names), contiguous (`NoFatChain`)
//! or FAT-chained allocations, and valid-data lengths shorter than the file (the rest
//! reads as zeros).

use std::collections::HashSet;

use baler_core::{EntryKind, Error, Result};
use baler_format_legacy::{Member, time};
use baler_format_volume::{
    Data, FileSystem, Listing, MAX_DEPTH, MAX_ENTRIES, MAX_METADATA, ReadAt, Run, Volume,
    component, join, le16, le32, le64, push_run, read_exact_at, read_vec, truncate_runs, utf16le,
};

use crate::read_runs;

const NAME: &str = "exfat";

fn bad(what: impl std::fmt::Display) -> Error {
    Error::corrupt(NAME, what)
}

/// Whether `vol` starts with an exFAT boot sector.
#[must_use]
pub fn probe(vol: &dyn ReadAt) -> bool {
    let mut b = [0u8; 512];
    read_exact_at(vol, 0, &mut b, NAME).is_ok() && geometry(&b).is_some()
}

struct Geometry {
    cluster: u64,
    fat_offset: u64,
    heap_offset: u64,
    clusters: u32,
    root: u32,
}

fn geometry(b: &[u8]) -> Option<Geometry> {
    if &b[3..11] != b"EXFAT   " || b[11..64].iter().any(|&x| x != 0) {
        return None;
    }
    let sector_shift = u32::from(b[108]);
    let cluster_shift = u32::from(b[109]);
    if !(9..=12).contains(&sector_shift) || sector_shift + cluster_shift > 25 {
        return None;
    }
    let sector = 1u64 << sector_shift;
    let clusters = le32(b, 92);
    Some(Geometry {
        cluster: sector << cluster_shift,
        fat_offset: u64::from(le32(b, 80)) * sector,
        heap_offset: u64::from(le32(b, 88)) * sector,
        clusters,
        root: le32(b, 96),
    })
}

struct ExFat {
    vol: Volume,
}

impl FileSystem for ExFat {
    fn volume(&self) -> &Volume {
        &self.vol
    }
}

/// Lists an exFAT volume.
pub fn open(vol: Volume) -> Result<Listing> {
    let mut b = [0u8; 512];
    read_exact_at(&*vol, 0, &mut b, NAME)?;
    let g = geometry(&b).ok_or_else(|| bad("not an exFAT boot sector"))?;
    let fat_len = (u64::from(g.clusters) + 2) * 4;
    if fat_len > MAX_METADATA {
        return Err(bad("allocation table too large"));
    }
    let raw = read_vec(&*vol, g.fat_offset, fat_len, NAME)?;
    let table: Vec<u32> = raw
        .as_chunks::<4>()
        .0
        .iter()
        .map(|c| u32::from_le_bytes(*c))
        .collect();
    let mut walk = Walk {
        vol: &*vol,
        g: &g,
        table,
        seen: HashSet::new(),
        members: Vec::new(),
    };
    let root = walk.runs(g.root, None, false)?;
    let root = read_runs(&*vol, &root)?;
    walk.dir(&root, "", 0)?;
    let members = walk.members;
    Ok(Listing::new(Box::new(ExFat { vol }), members))
}

struct Walk<'a> {
    vol: &'a dyn ReadAt,
    g: &'a Geometry,
    table: Vec<u32>,
    seen: HashSet<u32>,
    members: Vec<Member<Data>>,
}

impl Walk<'_> {
    fn offset(&self, c: u32) -> Result<u64> {
        if c < 2 || c - 2 >= self.g.clusters {
            return Err(bad("cluster outside the volume"));
        }
        Ok(self.g.heap_offset + u64::from(c - 2) * self.g.cluster)
    }

    /// The runs of an allocation of `len` bytes (or a whole FAT chain when `None`).
    fn runs(&self, first: u32, len: Option<u64>, contiguous: bool) -> Result<Vec<Run>> {
        let mut runs = Vec::new();
        if contiguous {
            let len = len.unwrap_or(0);
            let count = len.div_ceil(self.g.cluster);
            let start = self.offset(first)?;
            if u64::from(first - 2) + count > u64::from(self.g.clusters) {
                return Err(bad("allocation runs past the volume"));
            }
            runs.push(Run::at(start, len));
            return Ok(runs);
        }
        let limit = len.map_or(u64::MAX, |l| l.div_ceil(self.g.cluster));
        let mut c = first;
        let mut n = 0u64;
        while n < limit {
            if n > u64::from(self.g.clusters) {
                return Err(bad("cluster chain loops"));
            }
            push_run(&mut runs, Run::at(self.offset(c)?, self.g.cluster));
            n += 1;
            let next = *self.table.get(c as usize).unwrap_or(&0);
            if next >= 0xffff_fff7 {
                break;
            }
            c = next;
        }
        if let Some(len) = len {
            if n * self.g.cluster < len {
                return Err(bad("cluster chain is shorter than the file"));
            }
            truncate_runs(&mut runs, len);
        }
        Ok(runs)
    }

    fn dir(&mut self, data: &[u8], prefix: &str, depth: usize) -> Result<()> {
        if depth > MAX_DEPTH {
            return Err(bad("directory tree too deep"));
        }
        let entries = data.as_chunks::<32>().0;
        let mut i = 0;
        while i < entries.len() {
            let e = &entries[i];
            i += 1;
            match e[0] {
                0 => break,
                0x85 => {}
                _ => continue,
            }
            let secondary = usize::from(e[1]);
            let set = entries
                .get(i..i + secondary)
                .ok_or_else(|| bad("entry set runs past the directory"))?;
            i += secondary;
            let Some(stream) = set.first().filter(|s| s[0] == 0xc0) else {
                continue;
            };
            let name_len = usize::from(stream[3]);
            let mut name = Vec::with_capacity(name_len * 2);
            for n in set[1..].iter().filter(|n| n[0] == 0xc1) {
                name.extend_from_slice(&n[2..32]);
            }
            name.truncate(name_len * 2);
            let Some(name) = component(&utf16le(&name)) else {
                continue;
            };
            if self.members.len() >= MAX_ENTRIES {
                return Err(bad("too many entries"));
            }
            let path = join(prefix, &name);
            let attributes = le16(e, 4);
            let modified = le32(e, 12);
            let mtime = time::dos(modified).map(|t| {
                // Up to 1990 ms in 10 ms steps; the UTC offset is ignored, as for zip.
                t + std::time::Duration::from_millis(u64::from(e[21]) * 10)
            });
            let contiguous = stream[1] & 0x02 != 0;
            let valid = le64(stream, 8);
            let first = le32(stream, 20);
            let len = le64(stream, 24);
            if attributes & 0x10 != 0 {
                let mut m = Member::new(path.clone(), EntryKind::Dir, Data::Empty);
                m.mtime = mtime;
                self.members.push(m);
                if first == 0 || len == 0 {
                    continue;
                }
                if !self.seen.insert(first) {
                    return Err(bad("directory tree loops"));
                }
                let runs = self.runs(first, Some(len), contiguous)?;
                let sub = read_runs(self.vol, &runs)?;
                self.dir(&sub, &path, depth + 1)?;
            } else {
                let data = if len == 0 || valid == 0 {
                    Data::Empty
                } else {
                    match self.runs(first, Some(valid.min(len)), contiguous) {
                        Ok(runs) => Data::Runs(runs.into()),
                        Err(e) => Data::unreadable(format!("this file ({e})")),
                    }
                };
                let mut m = Member::new(path, EntryKind::File, data);
                m.size = len;
                m.packed = len;
                m.mtime = mtime;
                if valid == 0 && len > 0 {
                    // Preallocated but never written: all zeros.
                    m.meta = Data::Runs(vec![Run::hole(len)].into());
                }
                self.members.push(m);
            }
        }
        Ok(())
    }
}
