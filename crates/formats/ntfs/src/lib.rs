//! NTFS volumes, read the way 7-Zip does: every MFT record is scanned once and the tree is
//! rebuilt from the parent references in the file-name attributes, so attribute lists
//! (attributes spilling into extension records) need no special handling.
//!
//! Supported: resident and non-resident data, sparse runs, initialized sizes shorter than
//! the file (the rest reads as zeros), LZNT1-compressed attributes, alternate data streams
//! (listed as `file:stream`, as 7-Zip does), hard links (several file names on one record),
//! symlinks and junctions (reparse points, WSL symlinks, and the Interix symlinks ntfs-3g
//! writes). Metafiles (`$MFT`, `$Extend`, ...) are left out. EFS-encrypted files are listed
//! but cannot be read.
//!
//! The `$LogFile` is not replayed: NTFS logs metadata operations (not blocks) as redo/undo
//! records against its own restart areas and LSNs, which needs most of a writable NTFS
//! driver to apply, and Windows replays it at the next mount anyway. A volume marked dirty
//! (`$Volume`'s `VOLUME_IS_DIRTY` flag, left by a crash or a hibernated Windows) is listed
//! as it is on disk, with a note saying so.

mod lznt1;

use std::{
    collections::{BTreeMap, HashMap},
    io::{self, Read},
    sync::Arc,
    time::SystemTime,
};

use baler_core::{ArchivePath, EntryKind, Error, Result};
use baler_format_legacy::{Member, time};
use baler_format_volume::{
    Data, FileSystem, Listing, MAX_DEPTH, MAX_ENTRIES, ReadAt, Run, RunReader, Volume, le16, le32,
    le64, push_run, read_exact_at, read_runs_at, read_small, read_vec, truncate_runs, utf16le,
};

const NAME: &str = "ntfs";
const ROOT: u64 = 5;
const EXTEND: u64 = 11;
/// Records below this are metafiles.
const FIRST_USER: u64 = 16;

const ATTR_STANDARD: u32 = 0x10;
const ATTR_LIST: u32 = 0x20;
const ATTR_FILE_NAME: u32 = 0x30;
const ATTR_DATA: u32 = 0x80;
const ATTR_VOLUME_INFORMATION: u32 = 0x70;
/// The MFT record of `$Volume`.
const VOLUME_RECORD: u64 = 3;
const ATTR_REPARSE: u32 = 0xc0;

const FLAG_COMPRESSED: u16 = 0x0001;
const FLAG_ENCRYPTED: u16 = 0x4000;

fn bad(what: impl std::fmt::Display) -> Error {
    Error::corrupt(NAME, what)
}

/// Whether `vol` starts with an NTFS boot sector.
#[must_use]
pub fn probe(vol: &dyn ReadAt) -> bool {
    let mut b = [0u8; 512];
    read_exact_at(vol, 0, &mut b, NAME).is_ok() && Boot::parse(&b).is_ok()
}

#[derive(Debug, Clone, Copy)]
struct Boot {
    cluster: u64,
    record: u64,
    mft: u64,
}

impl Boot {
    fn parse(b: &[u8]) -> Result<Self> {
        if &b[3..11] != b"NTFS    " {
            return Err(bad("not an NTFS boot sector"));
        }
        let sector = u64::from(le16(b, 11));
        let spc = b[13];
        let per_cluster = if spc > 0x80 {
            1u64.checked_shl(256 - u32::from(spc)).unwrap_or(0)
        } else {
            u64::from(spc)
        };
        let cluster = sector * per_cluster;
        let rec = b[64].cast_signed();
        let record = if rec < 0 {
            1u64.checked_shl(u32::from(rec.unsigned_abs())).unwrap_or(0)
        } else {
            u64::from(rec.unsigned_abs()) * cluster
        };
        if !matches!(sector, 256..=4096)
            || !sector.is_power_of_two()
            || !(512..=(2 << 20)).contains(&cluster)
            || !cluster.is_power_of_two()
            || !(256..=65536).contains(&record)
            || !record.is_power_of_two()
        {
            return Err(bad("bad boot sector geometry"));
        }
        Ok(Self {
            cluster,
            record,
            mft: le64(b, 48),
        })
    }
}

/// Applies the update sequence: the last two bytes of every 512-byte stride.
fn fixup(rec: &mut [u8]) -> Result<()> {
    let off = usize::from(le16(rec, 4));
    let count = usize::from(le16(rec, 6));
    if count == 0 || off + count * 2 > rec.len() || (count - 1) * 512 > rec.len() {
        return Err(bad("bad update sequence"));
    }
    let usn = [rec[off], rec[off + 1]];
    for i in 1..count {
        let end = i * 512;
        if rec[end - 2..end] != usn {
            return Err(bad("torn MFT record"));
        }
        rec[end - 2] = rec[off + i * 2];
        rec[end - 1] = rec[off + i * 2 + 1];
    }
    Ok(())
}

/// One attribute of a record.
struct Attr<'a> {
    ty: u32,
    name: String,
    flags: u16,
    body: Body<'a>,
}

enum Body<'a> {
    Resident(&'a [u8]),
    NonResident(NonRes),
}

#[derive(Debug, Clone)]
struct NonRes {
    start_vcn: u64,
    unit: u32,
    size: u64,
    init: u64,
    /// `(clusters, LCN or a hole)`.
    runs: Vec<(u64, Option<u64>)>,
}

fn attributes(rec: &[u8]) -> Result<Vec<Attr<'_>>> {
    let mut out = Vec::new();
    let mut p = usize::from(le16(rec, 20));
    while p + 16 <= rec.len() {
        let ty = le32(rec, p);
        if ty == 0xffff_ffff {
            break;
        }
        let len = le32(rec, p + 4) as usize;
        let a = rec
            .get(p..p.saturating_add(len))
            .filter(|_| len >= 16)
            .ok_or_else(|| bad("attribute overflows its record"))?;
        let name_len = usize::from(a[9]);
        let name_off = usize::from(le16(a, 10));
        let name = a
            .get(name_off..name_off + name_len * 2)
            .map_or_else(String::new, utf16le);
        let flags = le16(a, 12);
        let body = if a[8] == 0 {
            let vlen = le32(a, 16) as usize;
            let voff = usize::from(le16(a, 20));
            Body::Resident(
                a.get(voff..voff + vlen)
                    .ok_or_else(|| bad("resident value overflows"))?,
            )
        } else {
            if a.len() < 64 {
                return Err(bad("short non-resident attribute"));
            }
            let roff = usize::from(le16(a, 32));
            Body::NonResident(NonRes {
                start_vcn: le64(a, 16),
                unit: u32::from(le16(a, 34)),
                size: le64(a, 48),
                init: le64(a, 56),
                runs: runlist(a.get(roff..).unwrap_or_default())?,
            })
        };
        out.push(Attr {
            ty,
            name,
            flags,
            body,
        });
        p += len;
    }
    Ok(out)
}

/// Decodes a mapping-pairs array.
fn runlist(mut b: &[u8]) -> Result<Vec<(u64, Option<u64>)>> {
    let mut out = Vec::new();
    let mut lcn: i64 = 0;
    while let Some(&head) = b.first() {
        if head == 0 {
            break;
        }
        let (ln, on) = (usize::from(head & 0x0f), usize::from(head >> 4));
        if ln == 0 || ln > 8 || on > 8 || b.len() < 1 + ln + on {
            return Err(bad("bad run list"));
        }
        let mut len = 0u64;
        for (i, &x) in b[1..=ln].iter().enumerate() {
            len |= u64::from(x) << (8 * i);
        }
        let start = if on == 0 {
            None
        } else {
            let mut delta = 0i64;
            for (i, &x) in b[1 + ln..1 + ln + on].iter().enumerate() {
                delta |= i64::from(x) << (8 * i);
            }
            // Sign-extend.
            let shift = 64 - 8 * on as u32;
            delta = (delta << shift) >> shift;
            lcn = lcn
                .checked_add(delta)
                .ok_or_else(|| bad("bad run offset"))?;
            Some(u64::try_from(lcn).map_err(|_| bad("negative cluster number"))?)
        };
        out.push((len, start));
        if out.len() > 1 << 20 {
            return Err(bad("run list too long"));
        }
        b = &b[1 + ln + on..];
    }
    Ok(out)
}

/// `(clusters, LCN or a hole)` pairs.
type RunList = Vec<(u64, Option<u64>)>;

/// A named or unnamed data attribute, possibly in pieces across extension records.
#[derive(Debug, Clone, Default)]
struct Stream {
    flags: u16,
    resident: Option<Vec<u8>>,
    size: u64,
    init: u64,
    unit: u32,
    /// `(start VCN, runs)`.
    pieces: Vec<(u64, RunList)>,
}

impl Stream {
    fn add(&mut self, a: &Attr<'_>) {
        match &a.body {
            Body::Resident(v) => {
                self.flags = a.flags;
                self.resident = Some(v.to_vec());
                self.size = v.len() as u64;
                self.init = self.size;
            }
            Body::NonResident(n) => {
                if n.start_vcn == 0 {
                    self.flags = a.flags;
                    self.size = n.size;
                    self.init = n.init.min(n.size);
                    self.unit = n.unit;
                }
                self.pieces.push((n.start_vcn, n.runs.clone()));
            }
        }
    }

    /// `(VCN, clusters, LCN)` in order.
    fn extents(&self) -> Vec<(u64, u64, Option<u64>)> {
        let mut pieces = self.pieces.clone();
        pieces.sort_by_key(|p| p.0);
        let mut out = Vec::new();
        for (start, runs) in pieces {
            let mut vcn = start;
            for (len, lcn) in runs {
                out.push((vcn, len, lcn));
                vcn += len;
            }
        }
        out
    }
}

#[derive(Debug, Default)]
struct Record {
    in_use: bool,
    dir: bool,
    /// `(parent, name)`, DOS 8.3 aliases left out.
    names: Vec<(u64, String)>,
    mtime: Option<SystemTime>,
    attributes: u32,
    streams: BTreeMap<String, Stream>,
    reparse: Option<Vec<u8>>,
}

struct Ntfs {
    vol: Volume,
    cluster: u64,
    compressed: Vec<Compressed>,
}

/// A compressed stream: its extents, compression unit and sizes.
struct Compressed {
    extents: Vec<(u64, u64, Option<u64>)>,
    unit: u64,
    init: u64,
}

impl FileSystem for Ntfs {
    fn volume(&self) -> &Volume {
        &self.vol
    }

    fn open_custom(&self, id: u64, size: u64) -> Result<Box<dyn Read + Send + '_>> {
        let c = self
            .compressed
            .get(usize::try_from(id).unwrap_or(usize::MAX))
            .ok_or_else(|| bad("no such stream"))?;
        Ok(Box::new(CompressedReader {
            fs: self,
            c,
            unit_index: 0,
            buf: Vec::new(),
            pos: 0,
            left: size,
            done: 0,
        }))
    }

    fn method(&self, data: &Data) -> Option<std::borrow::Cow<'static, str>> {
        matches!(data, Data::Custom(_)).then_some("LZNT1".into())
    }
}

/// Lists an NTFS volume.
pub fn open(vol: Volume) -> Result<Listing> {
    let mut b = [0u8; 512];
    read_exact_at(&*vol, 0, &mut b, NAME)?;
    let boot = Boot::parse(&b)?;
    let mft = mft_stream(&*vol, &boot)?;
    let mut records: HashMap<u64, Record> = HashMap::new();
    let count = mft.size / boot.record;
    let runs = plain_runs(&mft, boot.cluster);
    // Read the MFT in large pieces: it is scanned front to back.
    let mut reader = io::BufReader::with_capacity(
        1 << 20,
        RunReader::new(vol.clone(), runs, count * boot.record),
    );
    let mut raw = vec![0u8; boot.record as usize];
    let mut dirty = false;
    for n in 0..count {
        reader.read_exact(&mut raw)?;
        if &raw[0..4] != b"FILE" || fixup(&mut raw).is_err() {
            continue;
        }
        let flags = le16(&raw, 22);
        if flags & 1 == 0 {
            continue;
        }
        let base = le64(&raw, 32) & 0xffff_ffff_ffff;
        let owner = if base == 0 { n } else { base };
        if records.len() >= MAX_ENTRIES {
            return Err(bad("too many records"));
        }
        let rec = records.entry(owner).or_default();
        if base == 0 {
            rec.in_use = true;
            rec.dir = flags & 2 != 0;
        }
        let Ok(attrs) = attributes(&raw) else {
            continue;
        };
        for a in &attrs {
            match (a.ty, &a.body) {
                // `$Volume`'s volume information: bit 0 of its flags is "dirty".
                (ATTR_VOLUME_INFORMATION, Body::Resident(v))
                    if n == VOLUME_RECORD && v.len() >= 12 =>
                {
                    dirty = le16(v, 10) & 1 != 0;
                }
                (ATTR_STANDARD, Body::Resident(v)) if v.len() >= 36 => {
                    rec.mtime = time::filetime(le64(v, 8));
                    rec.attributes = le32(v, 32);
                }
                (ATTR_FILE_NAME, Body::Resident(v)) if v.len() >= 66 => {
                    let len = usize::from(v[64]);
                    let namespace = v[65];
                    if namespace != 2
                        && let Some(name) = v.get(66..66 + len * 2)
                    {
                        let parent = le64(v, 0) & 0xffff_ffff_ffff;
                        let name = utf16le(name);
                        if !rec.names.contains(&(parent, name.clone())) {
                            rec.names.push((parent, name));
                        }
                    }
                }
                (ATTR_DATA, _) => rec.streams.entry(a.name.clone()).or_default().add(a),
                (ATTR_REPARSE, Body::Resident(v)) => rec.reparse = Some(v.to_vec()),
                _ => {}
            }
        }
    }
    let mut fs = Ntfs {
        vol,
        cluster: boot.cluster,
        compressed: Vec::new(),
    };
    let members = tree(&mut fs, &records)?;
    let mut listing = Listing::new(Box::new(fs), members);
    if dirty {
        listing.notes.push(
            "the NTFS volume is marked dirty (not cleanly unmounted, or Windows is \
             hibernated): changes still in its $LogFile are not applied (Windows replays it \
             at the next mount)"
                .into(),
        );
    }
    Ok(listing)
}

/// The `$MFT` data stream: record 0, plus pieces listed in its attribute list.
fn mft_stream(vol: &dyn ReadAt, boot: &Boot) -> Result<Stream> {
    let at = boot
        .mft
        .checked_mul(boot.cluster)
        .ok_or_else(|| bad("bad MFT location"))?;
    let mut raw = read_vec(vol, at, boot.record, NAME)?;
    if &raw[0..4] != b"FILE" {
        return Err(bad("no MFT at the location in the boot sector"));
    }
    fixup(&mut raw)?;
    let mut stream = Stream::default();
    let mut list = None;
    for a in attributes(&raw)? {
        match (a.ty, &a.body) {
            (ATTR_DATA, _) if a.name.is_empty() => stream.add(&a),
            (ATTR_LIST, Body::Resident(v)) => list = Some(v.to_vec()),
            _ => {}
        }
    }
    if let Some(list) = list {
        // Extension records holding the rest of $MFT's runs. They are found through the
        // runs known so far, which always cover the start of the MFT.
        let mut p = 0;
        while p + 26 <= list.len() {
            let len = usize::from(le16(&list, p + 4));
            if len < 26 {
                break;
            }
            let ty = le32(&list, p);
            let rec_no = le64(&list, p + 16) & 0xffff_ffff_ffff;
            p += len;
            if ty != ATTR_DATA || rec_no == 0 {
                continue;
            }
            let runs = plain_runs(&stream, boot.cluster);
            let mut ext = vec![0u8; boot.record as usize];
            read_runs_at(vol, &runs, rec_no * boot.record, &mut ext, NAME)?;
            fixup(&mut ext)?;
            for a in attributes(&ext)? {
                if a.ty == ATTR_DATA && a.name.is_empty() {
                    stream.add(&a);
                }
            }
        }
    }
    if stream.size == 0 || stream.size / boot.record > (MAX_ENTRIES as u64) * 4 {
        return Err(bad("bad MFT size"));
    }
    Ok(stream)
}

/// Byte runs of an uncompressed non-resident stream, cut at its initialized size.
fn plain_runs(s: &Stream, cluster: u64) -> Vec<Run> {
    let mut runs = Vec::new();
    for (_, len, lcn) in s.extents() {
        let bytes = len.saturating_mul(cluster);
        push_run(
            &mut runs,
            match lcn {
                Some(l) => Run::at(l.saturating_mul(cluster), bytes),
                None => Run::hole(bytes),
            },
        );
    }
    truncate_runs(&mut runs, s.init);
    runs
}

/// Rebuilds paths from parent references and makes the members.
fn tree(fs: &mut Ntfs, records: &HashMap<u64, Record>) -> Result<Vec<Member<Data>>> {
    let mut paths: HashMap<u64, Option<String>> = HashMap::new();
    let mut numbers: Vec<u64> = records
        .iter()
        .filter(|(n, r)| r.in_use && **n >= FIRST_USER && !r.names.is_empty())
        .map(|(n, _)| *n)
        .collect();
    numbers.sort_unstable();
    let mut members = Vec::new();
    for n in numbers {
        let rec = &records[&n];
        let mut first: Option<String> = None;
        for (parent, name) in &rec.names {
            let Some(dir) = dir_path(*parent, records, &mut paths, 0) else {
                continue;
            };
            let Some(name) = baler_format_volume::component(name) else {
                continue;
            };
            let path = baler_format_volume::join(&dir, &name);
            if let Some(target) = &first {
                if !rec.dir {
                    let m = Member::new(
                        path,
                        EntryKind::Hardlink(ArchivePath::new(target)?),
                        Data::Empty,
                    );
                    members.push(m);
                }
                continue;
            }
            first = Some(path.clone());
            members.extend(entries(fs, rec, &path));
            if rec.dir {
                // Directories are listed once.
                break;
            }
        }
    }
    Ok(members)
}

/// A directory record's path (`""` for the root), or `None` for metafiles, orphans and
/// loops.
fn dir_path(
    n: u64,
    records: &HashMap<u64, Record>,
    memo: &mut HashMap<u64, Option<String>>,
    depth: usize,
) -> Option<String> {
    if n == ROOT {
        return Some(String::new());
    }
    if n < FIRST_USER || n == EXTEND || depth > MAX_DEPTH {
        return None;
    }
    if let Some(known) = memo.get(&n) {
        return known.clone();
    }
    // Mark as in progress, so a loop resolves to `None`.
    memo.insert(n, None);
    let rec = records.get(&n).filter(|r| r.in_use && r.dir)?;
    let (parent, name) = rec.names.first()?;
    let path = dir_path(*parent, records, memo, depth + 1).and_then(|dir| {
        Some(baler_format_volume::join(
            &dir,
            &baler_format_volume::component(name)?,
        ))
    });
    memo.insert(n, path.clone());
    path
}

/// The entries for one record: the file or directory, then its alternate streams.
fn entries(fs: &mut Ntfs, rec: &Record, path: &str) -> Vec<Member<Data>> {
    let mut out = Vec::new();
    let mut m = Member::new(path.to_owned(), EntryKind::File, Data::Empty);
    m.mtime = rec.mtime;
    if rec.attributes & 0x1 != 0 {
        m.mode = Some(0o444);
    }
    let link = rec.reparse.as_deref().and_then(reparse_target);
    if let Some(target) = link {
        m.kind = EntryKind::Symlink(target);
    } else if rec.dir {
        m.kind = EntryKind::Dir;
    } else if let Some(s) = rec.streams.get("") {
        m.size = s.size;
        m.meta = fs.data(s);
        m.packed = packed(s, fs.cluster);
        // ntfs-3g's Interix symlinks: a system file holding `IntxLNK\1` and the target.
        if rec.attributes & 0x4 != 0
            && (8..1024).contains(&s.size)
            && let Ok(head) = read_small(fs, &m.meta, s.size, 1024)
            && head.starts_with(b"IntxLNK\x01")
        {
            m.kind = EntryKind::Symlink(utf16le(&head[8..]));
            m.size = 0;
            m.meta = Data::Empty;
        }
    }
    out.push(m);
    for (name, s) in &rec.streams {
        if name.is_empty() {
            continue;
        }
        let Some(stream) = baler_format_volume::component(name) else {
            continue;
        };
        let mut m = Member::new(format!("{path}:{stream}"), EntryKind::File, fs.data(s));
        m.size = s.size;
        m.packed = packed(s, fs.cluster);
        m.mtime = rec.mtime;
        out.push(m);
    }
    out
}

fn packed(s: &Stream, cluster: u64) -> u64 {
    match &s.resident {
        Some(v) => v.len() as u64,
        None => s
            .extents()
            .iter()
            .filter(|e| e.2.is_some())
            .map(|e| e.1 * cluster)
            .sum(),
    }
}

impl Ntfs {
    fn data(&mut self, s: &Stream) -> Data {
        if s.size == 0 {
            return Data::Empty;
        }
        if s.flags & FLAG_ENCRYPTED != 0 {
            return Data::unreadable("EFS-encrypted NTFS files");
        }
        if let Some(v) = &s.resident {
            return Data::Inline(Arc::from(v.as_slice()));
        }
        if s.flags & FLAG_COMPRESSED != 0 && s.unit > 0 {
            if s.unit > 8 || self.cluster > 4096 {
                return Data::unreadable("this NTFS compression unit");
            }
            self.compressed.push(Compressed {
                extents: s.extents(),
                unit: 1 << s.unit,
                init: s.init,
            });
            return Data::Custom(self.compressed.len() as u64 - 1);
        }
        Data::Runs(plain_runs(s, self.cluster).into())
    }
}

/// Symlink and junction targets from reparse data.
fn reparse_target(d: &[u8]) -> Option<String> {
    let tag = le32(d, 0);
    let body = d.get(8..)?;
    let (base, raw) = match tag {
        0xa000_000c => (12, true),
        0xa000_0003 => (8, true),
        // WSL symlinks: a version, then the UTF-8 target.
        0xa000_001d => return Some(String::from_utf8_lossy(body.get(4..)?).into_owned()),
        _ => (0, false),
    };
    if !raw {
        return None;
    }
    let (sub_off, sub_len) = (usize::from(le16(body, 0)), usize::from(le16(body, 2)));
    let (print_off, print_len) = (usize::from(le16(body, 4)), usize::from(le16(body, 6)));
    let pick = |off: usize, len: usize| body.get(base + off..base + off + len).map(utf16le);
    let target = pick(print_off, print_len)
        .filter(|s| !s.is_empty())
        .or_else(|| pick(sub_off, sub_len))?;
    let target = target.strip_prefix(r"\??\").unwrap_or(&target);
    Some(target.replace('\\', "/"))
}

/// Decodes a compressed stream one compression unit at a time.
struct CompressedReader<'a> {
    fs: &'a Ntfs,
    c: &'a Compressed,
    unit_index: u64,
    buf: Vec<u8>,
    pos: usize,
    left: u64,
    /// Bytes handed out so far.
    done: u64,
}

impl CompressedReader<'_> {
    fn fill(&mut self) -> Result<()> {
        let unit = self.c.unit;
        let cluster = self.fs.cluster;
        let first = self.unit_index * unit;
        self.unit_index += 1;
        let unit_bytes = (unit * cluster) as usize;
        // The unit's clusters, in order.
        let mut clusters: Vec<Option<u64>> = Vec::with_capacity(unit as usize);
        for &(vcn, len, lcn) in &self.c.extents {
            if vcn + len <= first || vcn >= first + unit {
                continue;
            }
            for v in vcn.max(first)..(vcn + len).min(first + unit) {
                clusters.push(lcn.map(|l| l + (v - vcn)));
            }
        }
        clusters.resize(unit as usize, None);
        let stored = clusters.iter().filter(|c| c.is_some()).count();
        self.buf.clear();
        self.pos = 0;
        if stored == 0 {
            self.buf.resize(unit_bytes, 0);
        } else {
            let mut raw = vec![0u8; stored * cluster as usize];
            for (i, lcn) in clusters.iter().flatten().enumerate() {
                read_exact_at(
                    &*self.fs.vol,
                    lcn * cluster,
                    &mut raw[i * cluster as usize..(i + 1) * cluster as usize],
                    NAME,
                )?;
            }
            if stored == unit as usize {
                // Did not compress: stored as is.
                self.buf = raw;
            } else {
                lznt1::decode_unit(&raw, unit_bytes, &mut self.buf)?;
            }
        }
        // Past the initialized size the stream reads as zeros.
        let start = first * cluster;
        if start + unit_bytes as u64 > self.c.init {
            let keep = usize::try_from(self.c.init.saturating_sub(start)).unwrap_or(0);
            self.buf[keep.min(unit_bytes)..].fill(0);
        }
        Ok(())
    }
}

impl Read for CompressedReader<'_> {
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
        self.done += n as u64;
        Ok(n)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn run_lists() {
        // 0x18 clusters at LCN 0x5634, then 0x10 sparse, then 4 at LCN 0x5634 - 0x10.
        let runs = runlist(&[0x21, 0x18, 0x34, 0x56, 0x01, 0x10, 0x11, 0x04, 0xf0, 0x00]).unwrap();
        assert_eq!(
            runs,
            [(0x18, Some(0x5634)), (0x10, None), (4, Some(0x5624))]
        );
    }

    #[test]
    fn reparse_points() {
        let t: Vec<u8> = "..\\a".encode_utf16().flat_map(u16::to_le_bytes).collect();
        let mut d = vec![0x0c, 0, 0, 0xa0, 0, 0, 0, 0];
        for v in [0u16, 8, 8, 8] {
            d.extend_from_slice(&v.to_le_bytes());
        }
        d.extend_from_slice(&1u32.to_le_bytes());
        d.extend_from_slice(&t);
        d.extend_from_slice(&t);
        assert_eq!(reparse_target(&d).as_deref(), Some("../a"));
    }
}
