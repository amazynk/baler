//! ISO 9660 images (`.iso`): the primary volume with Rock Ridge (POSIX names, permissions,
//! symlinks, relocated directories), Joliet (Unicode names) when there is no Rock Ridge,
//! multi-extent files, and El Torito boot images, which are listed under `[BOOT]` as
//! 7-Zip does.
//!
//! Layout per ECMA-119, IEEE P1282 (Rock Ridge), SUSP and the El Torito specification.

use std::{
    collections::HashSet,
    time::{Duration, SystemTime},
};

use baler_core::{
    EntryKind, Error, Result,
    time::{Civil, to_system_time},
};
use baler_format_legacy::Member;
use baler_format_volume::{
    Data, FileSystem, Listing, MAX_DEPTH, MAX_ENTRIES, ReadAt, Run, Volume, component, join, le16,
    le32, push_run, read_exact_at, read_vec, utf16be,
};

const NAME: &str = "iso";
const SECTOR: u64 = 2048;
/// Volume descriptors start at sector 16; real images have a handful.
const MAX_DESCRIPTORS: u64 = 64;
/// Continuation areas followed per directory record.
const MAX_CONTINUATIONS: usize = 32;

fn bad(what: impl std::fmt::Display) -> Error {
    Error::corrupt(NAME, what)
}

/// Whether `vol` holds an ISO 9660 volume descriptor set.
#[must_use]
pub fn probe(vol: &dyn ReadAt) -> bool {
    let mut d = [0u8; 6];
    read_exact_at(vol, 16 * SECTOR, &mut d, NAME).is_ok() && &d[1..6] == b"CD001"
}

struct Descriptors {
    primary: Option<Vec<u8>>,
    joliet: Option<Vec<u8>>,
    boot_catalog: Option<u32>,
}

fn descriptors(vol: &dyn ReadAt) -> Result<Descriptors> {
    let mut found = Descriptors {
        primary: None,
        joliet: None,
        boot_catalog: None,
    };
    for i in 0..MAX_DESCRIPTORS {
        let mut d = vec![0u8; SECTOR as usize];
        read_exact_at(vol, (16 + i) * SECTOR, &mut d, NAME)?;
        if &d[1..6] != b"CD001" {
            // UDF bridge images continue with BEA01/NSR02/TEA01 descriptors.
            break;
        }
        match d[0] {
            0 if d[7..30].starts_with(b"EL TORITO SPECIFICATION") => {
                found.boot_catalog = Some(le32(&d, 0x47));
            }
            1 if found.primary.is_none() => found.primary = Some(d),
            2 if matches!(&d[88..91], b"%/@" | b"%/C" | b"%/E") && found.joliet.is_none() => {
                found.joliet = Some(d);
            }
            255 => break,
            _ => {}
        }
    }
    Ok(found)
}

/// The file system: only plain extents, so it just names the volume.
struct Iso {
    vol: Volume,
}

impl FileSystem for Iso {
    fn volume(&self) -> &Volume {
        &self.vol
    }
}

/// The El Torito boot images (under `[BOOT]`), for images read through their UDF side.
#[must_use]
pub fn boot_entries(vol: &dyn ReadAt) -> Vec<Member<Data>> {
    descriptors(vol)
        .ok()
        .and_then(|d| d.boot_catalog)
        .and_then(|catalog| boot_images(vol, catalog).ok())
        .unwrap_or_default()
}

/// Lists the image's files.
pub fn open(vol: Volume) -> Result<Listing> {
    let d = descriptors(&*vol)?;
    let primary = d
        .primary
        .ok_or_else(|| bad("no primary volume descriptor"))?;
    let mut walk = Walk {
        vol: &*vol,
        block: u64::from(le16(&primary, 128)),
        joliet: false,
        rr_skip: None,
        seen: HashSet::new(),
        members: Vec::new(),
    };
    if !matches!(walk.block, 512 | 1024 | 2048) {
        return Err(bad("unusual logical block size"));
    }
    let root = Record::parse(&primary[156..190]).ok_or_else(|| bad("bad root directory"))?;
    // Rock Ridge is announced by an SP entry in the root's `.` record.
    walk.rr_skip = walk.rock_ridge_skip(&root)?;
    let use_joliet = walk.rr_skip.is_none() && d.joliet.is_some();
    let root = if use_joliet {
        let j = d.joliet.as_ref().expect("checked");
        walk.joliet = true;
        Record::parse(&j[156..190]).ok_or_else(|| bad("bad Joliet root directory"))?
    } else {
        root
    };
    walk.dir(&root, "", 0)?;
    let mut members = walk.members;
    if let Some(catalog) = d.boot_catalog {
        // A broken boot catalog should not hide the files.
        if let Ok(boot) = boot_images(&*vol, catalog) {
            members.extend(boot);
        }
    }
    Ok(Listing::new(Box::new(Iso { vol }), members))
}

#[derive(Debug, Clone)]
struct Record {
    extent: u32,
    size: u32,
    flags: u8,
    unit: u8,
    gap: u8,
    mtime: Option<SystemTime>,
    name: Vec<u8>,
    system_use: Vec<u8>,
}

impl Record {
    fn parse(r: &[u8]) -> Option<Self> {
        let len = usize::from(*r.first()?);
        if len < 34 || len > r.len() {
            return None;
        }
        let name_len = usize::from(r[32]);
        let name = r.get(33..33 + name_len)?.to_vec();
        let su_start = 33 + name_len + usize::from(name_len % 2 == 0);
        Some(Self {
            extent: le32(r, 2),
            size: le32(r, 10),
            flags: r[25],
            unit: r[26],
            gap: r[27],
            mtime: record_time(&r[18..25]),
            name,
            system_use: r.get(su_start..len).unwrap_or_default().to_vec(),
        })
    }

    fn is_dir(&self) -> bool {
        self.flags & 0x02 != 0
    }
}

/// The 7-byte recording time: years since 1900 and a GMT offset in 15-minute units.
fn record_time(t: &[u8]) -> Option<SystemTime> {
    if t.iter().all(|&b| b == 0) {
        return None;
    }
    let local = to_system_time(Civil {
        year: 1900 + i64::from(t[0]),
        month: t[1],
        day: t[2],
        hour: t[3],
        minute: t[4],
        second: t[5],
    })?;
    shift(local, i64::from(t[6].cast_signed()) * 15 * 60)
}

/// The 17-byte decimal time of Rock Ridge `TF` entries in long form.
fn long_time(t: &[u8]) -> Option<SystemTime> {
    let num = |r: std::ops::Range<usize>| -> Option<u32> {
        std::str::from_utf8(t.get(r)?).ok()?.parse().ok()
    };
    let local = to_system_time(Civil {
        year: i64::from(num(0..4)?),
        month: u8::try_from(num(4..6)?).ok()?,
        day: u8::try_from(num(6..8)?).ok()?,
        hour: u8::try_from(num(8..10)?).ok()?,
        minute: u8::try_from(num(10..12)?).ok()?,
        second: u8::try_from(num(12..14)?).ok()?,
    })?;
    shift(local, i64::from(t.get(16)?.cast_signed()) * 15 * 60)
}

fn shift(local: SystemTime, offset_secs: i64) -> Option<SystemTime> {
    if offset_secs >= 0 {
        local.checked_sub(Duration::from_secs(offset_secs.unsigned_abs()))
    } else {
        local.checked_add(Duration::from_secs(offset_secs.unsigned_abs()))
    }
}

/// What Rock Ridge says about one record.
#[derive(Default)]
struct RockRidge {
    name: Option<Vec<u8>>,
    mode: Option<u32>,
    link: Option<String>,
    mtime: Option<SystemTime>,
    /// `CL`: a relocated directory's real location.
    child: Option<u32>,
    /// `RE`: this is the relocated directory itself (listed where `CL` points instead).
    relocated: bool,
    /// `SP` with its skip length.
    sp: Option<u8>,
}

struct Walk<'a> {
    vol: &'a dyn ReadAt,
    block: u64,
    joliet: bool,
    /// Bytes to skip at the start of each System Use area, when Rock Ridge is in use.
    rr_skip: Option<u8>,
    seen: HashSet<u32>,
    members: Vec<Member<Data>>,
}

impl Walk<'_> {
    fn read_dir(&self, rec: &Record) -> Result<Vec<u8>> {
        read_vec(
            self.vol,
            u64::from(rec.extent) * self.block,
            u64::from(rec.size),
            NAME,
        )
    }

    fn rock_ridge_skip(&self, root: &Record) -> Result<Option<u8>> {
        let data = self.read_dir(root)?;
        let Some(dot) = Record::parse(&data) else {
            return Ok(None);
        };
        let rr = self.susp(&dot.system_use, 0)?;
        Ok(rr.sp)
    }

    /// Parses SUSP entries, following `CE` continuations.
    fn susp(&self, area: &[u8], skip: u8) -> Result<RockRidge> {
        let mut rr = RockRidge::default();
        let mut name = Vec::new();
        let mut name_done = false;
        let mut link = String::new();
        let mut link_seen = false;
        let mut link_continues = false;
        let mut pending = area.get(usize::from(skip)..).unwrap_or_default().to_vec();
        for _ in 0..MAX_CONTINUATIONS {
            let mut next = None;
            let mut p = 0;
            while p + 4 <= pending.len() {
                let e = &pending[p..];
                let len = usize::from(e[2]);
                if len < 4 || len > e.len() {
                    break;
                }
                let body = &e[4..len];
                match &e[0..2] {
                    b"SP" if body.len() >= 3 && body[0..2] == [0xbe, 0xef] => rr.sp = Some(body[2]),
                    b"CE" if body.len() >= 24 => {
                        next = Some((le32(body, 0), le32(body, 8), le32(body, 16)));
                    }
                    b"PX" if body.len() >= 8 => rr.mode = Some(le32(body, 0)),
                    b"NM" if !body.is_empty() && !name_done => {
                        let flags = body[0];
                        if flags & 0x06 == 0 {
                            name.extend_from_slice(&body[1..]);
                        }
                        name_done = flags & 0x01 == 0;
                        rr.name = Some(name.clone());
                    }
                    b"SL" if !body.is_empty() => {
                        link_seen = true;
                        sl_components(&body[1..], &mut link, &mut link_continues);
                    }
                    b"TF" if !body.is_empty() => rr.mtime = rr.mtime.or_else(|| tf_mtime(body)),
                    b"CL" if body.len() >= 8 => rr.child = Some(le32(body, 0)),
                    b"RE" => rr.relocated = true,
                    b"ST" => break,
                    _ => {}
                }
                p += len;
            }
            let Some((block, offset, len)) = next else {
                break;
            };
            pending = read_vec(
                self.vol,
                u64::from(block) * self.block + u64::from(offset),
                u64::from(len).min(SECTOR),
                NAME,
            )?;
        }
        if link_seen {
            rr.link = Some(link);
        }
        Ok(rr)
    }

    fn dir(&mut self, rec: &Record, prefix: &str, depth: usize) -> Result<()> {
        if depth > MAX_DEPTH || !self.seen.insert(rec.extent) {
            return Err(bad("directory tree loops or is too deep"));
        }
        let data = self.read_dir(rec)?;
        let mut p = 0usize;
        let mut pending: Option<(Record, Vec<Run>, u64)> = None;
        while p < data.len() {
            let len = usize::from(data[p]);
            if len == 0 {
                // Records never straddle a sector: skip to the next one.
                p = (p / SECTOR as usize + 1) * SECTOR as usize;
                continue;
            }
            let Some(r) = Record::parse(&data[p..]) else {
                return Err(bad("bad directory record"));
            };
            p += len;
            if r.name == [0] || r.name == [1] {
                continue;
            }
            // Multi-extent files: every part but the last has flag 0x80.
            let (mut runs, mut size) = pending.take().map_or((Vec::new(), 0), |(_, r, s)| (r, s));
            self.extent_runs(&r, &mut runs)?;
            size += u64::from(r.size);
            if r.flags & 0x80 != 0 && !r.is_dir() {
                pending = Some((r, runs, size));
                continue;
            }
            self.entry(&r, runs, size, prefix, depth)?;
        }
        Ok(())
    }

    fn extent_runs(&self, r: &Record, runs: &mut Vec<Run>) -> Result<()> {
        let start = u64::from(r.extent) * self.block;
        let size = u64::from(r.size);
        if r.unit == 0 || r.is_dir() {
            push_run(runs, Run::at(start, size));
            return Ok(());
        }
        // Interleaved: `unit` blocks of data, then `gap` blocks skipped.
        let unit = u64::from(r.unit) * self.block;
        let stride = unit + u64::from(r.gap) * self.block;
        let mut done = 0;
        let mut at = start;
        while done < size {
            if runs.len() > 1 << 20 {
                return Err(bad("too many interleaved units"));
            }
            let n = unit.min(size - done);
            push_run(runs, Run::at(at, n));
            done += n;
            at += stride;
        }
        Ok(())
    }

    fn entry(
        &mut self,
        r: &Record,
        runs: Vec<Run>,
        size: u64,
        prefix: &str,
        depth: usize,
    ) -> Result<()> {
        if self.members.len() >= MAX_ENTRIES {
            return Err(bad("too many entries"));
        }
        let rr = match self.rr_skip {
            Some(skip) => self.susp(&r.system_use, skip)?,
            None => RockRidge::default(),
        };
        if rr.relocated {
            return Ok(());
        }
        let raw_name = match &rr.name {
            Some(n) => String::from_utf8_lossy(n).into_owned(),
            None if self.joliet => utf16be(&r.name),
            None => plain_name(&r.name, r.is_dir()),
        };
        let raw_name = if self.joliet && rr.name.is_none() {
            strip_version(&raw_name).to_owned()
        } else {
            raw_name
        };
        let Some(name) = component(&raw_name) else {
            return Ok(());
        };
        let path = join(prefix, &name);
        let is_dir = r.is_dir() || rr.child.is_some();
        let kind = match (&rr.link, is_dir) {
            (Some(target), _) => EntryKind::Symlink(target.clone()),
            (None, true) => EntryKind::Dir,
            (None, false) => EntryKind::File,
        };
        let mut m = Member::new(path.clone(), kind.clone(), Data::Empty);
        m.mtime = rr.mtime.or(r.mtime);
        m.mode = rr.mode.map(|mode| mode & 0o7777);
        if kind == EntryKind::File {
            m.size = size;
            m.packed = size;
            m.offset = runs.first().and_then(|r| r.start).unwrap_or(0);
            m.meta = Data::Runs(runs.into());
        }
        self.members.push(m);
        if kind == EntryKind::Dir {
            let target = match rr.child {
                Some(extent) => {
                    // The relocated directory's own `.` record has its size.
                    let data = read_vec(self.vol, u64::from(extent) * self.block, 256, NAME)?;
                    Record::parse(&data).ok_or_else(|| bad("bad relocated directory"))?
                }
                None => r.clone(),
            };
            self.dir(&target, &path, depth + 1)?;
        }
        Ok(())
    }
}

/// Rock Ridge `TF`: flags, then times in order (creation, modify, ...), short or long form.
fn tf_mtime(body: &[u8]) -> Option<SystemTime> {
    let flags = body[0];
    let width = if flags & 0x80 != 0 { 17 } else { 7 };
    if flags & 0x02 == 0 {
        return None;
    }
    let at = 1 + usize::from(flags & 0x01 != 0) * width;
    let t = body.get(at..at + width)?;
    if width == 17 {
        long_time(t)
    } else {
        record_time(t)
    }
}

/// Appends the components of one `SL` entry to `link`.
fn sl_components(mut c: &[u8], link: &mut String, continues: &mut bool) {
    while c.len() >= 2 {
        let flags = c[0];
        let len = usize::from(c[1]);
        let Some(content) = c.get(2..2 + len) else {
            break;
        };
        let part: &str = if flags & 0x02 != 0 {
            "."
        } else if flags & 0x04 != 0 {
            ".."
        } else if flags & 0x08 != 0 {
            "/"
        } else {
            ""
        };
        if !*continues && !link.is_empty() && !link.ends_with('/') {
            link.push('/');
        }
        if part.is_empty() {
            link.push_str(&String::from_utf8_lossy(content));
        } else if part == "/" {
            link.clear();
            link.push('/');
        } else {
            link.push_str(part);
        }
        *continues = flags & 0x01 != 0;
        c = &c[2 + len..];
    }
}

/// `NAME.TXT;1` → `NAME.TXT`, `DIR.` → `DIR` (case kept, as 7-Zip does).
fn plain_name(raw: &[u8], dir: bool) -> String {
    let s = String::from_utf8_lossy(raw);
    let s = if dir { &s[..] } else { strip_version(&s) };
    let s = s.strip_suffix('.').unwrap_or(s);
    s.to_owned()
}

fn strip_version(s: &str) -> &str {
    match s.rsplit_once(';') {
        Some((base, v)) if !v.is_empty() && v.bytes().all(|b| b.is_ascii_digit()) => base,
        _ => s,
    }
}

/// El Torito boot images, under `[BOOT]` with 7-Zip's names.
fn boot_images(vol: &dyn ReadAt, catalog: u32) -> Result<Vec<Member<Data>>> {
    let cat = read_vec(vol, u64::from(catalog) * SECTOR, SECTOR, NAME)?;
    if cat[0] != 1 || cat[30..32] != [0x55, 0xaa] {
        return Err(bad("bad boot catalog"));
    }
    let mut out: Vec<Member<Data>> = Vec::new();
    let add = |e: &[u8], out: &mut Vec<Member<Data>>| {
        if e[0] != 0x88 {
            return;
        }
        let media = e[1] & 0x0f;
        let rba = u64::from(le32(e, 8));
        let (kind, size) = match media {
            1 => ("1.2M", 1_228_800),
            2 => ("1.44M", 1_474_560),
            3 => ("2.88M", 2_949_120),
            4 => ("HardDisk", hard_disk_size(vol, rba * SECTOR).unwrap_or(0)),
            _ => ("NoEmul", u64::from(le16(e, 6).max(1)) * 512),
        };
        let start = rba * SECTOR;
        let size = size.min(vol.size().saturating_sub(start));
        let n = out.len();
        let name = if n == 0 {
            format!("[BOOT]/Boot-{kind}.img")
        } else {
            format!("[BOOT]/Boot-{kind}-{n}.img")
        };
        let mut m = Member::new(
            name,
            EntryKind::File,
            Data::Runs(vec![Run::at(start, size)].into()),
        );
        m.size = size;
        m.packed = size;
        m.offset = start;
        out.push(m);
    };
    add(&cat[32..64], &mut out);
    // Section headers (0x90, 0x91 for the last) each followed by their entries.
    let mut p = 64;
    while p + 32 <= cat.len() && matches!(cat[p], 0x90 | 0x91) {
        let last = cat[p] == 0x91;
        let count = usize::from(le16(&cat, p + 2));
        p += 32;
        for _ in 0..count {
            if p + 32 > cat.len() {
                break;
            }
            if cat[p] == 0x44 {
                // Extension records belong to the previous entry.
                p += 32;
                continue;
            }
            add(&cat[p..p + 32], &mut out);
            p += 32;
        }
        if last {
            break;
        }
    }
    Ok(out)
}

/// A hard-disk emulation image is as large as the partition its MBR describes.
fn hard_disk_size(vol: &dyn ReadAt, at: u64) -> Option<u64> {
    let mut mbr = [0u8; 512];
    read_exact_at(vol, at, &mut mbr, NAME).ok()?;
    if mbr[510..512] != [0x55, 0xaa] {
        return None;
    }
    let e = &mbr[446..462];
    Some((u64::from(le32(e, 8)) + u64::from(le32(e, 12))) * 512)
}
