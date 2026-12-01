//! PAR2 2.0 recovery sets: create, verify and repair, interoperable with par2cmdline.
//!
//! A set protects files cut into equal slices (the last one zero-padded). Each recovery
//! slice is a Reed-Solomon combination of every input slice over GF(2^16), as the
//! [PAR2 specification](https://parchive.github.io/doc/Parity%20Volume%20Set%20Specification%20v2.0.html)
//! defines it: recovery slice `e` is `sum(c_i^e * slice_i)` with input constants
//! `c_i = 2^n_i`. Any `k` damaged or missing slices come back from any `k` recovery slices
//! whose matrix is invertible. Written from the specification; the code is our own.
//!
//! [`create`] writes `name.par2` (the description packets) and `name.vol000+NN.par2` (the
//! recovery slices plus a copy of the description). [`verify`] and [`repair`] take any
//! file of a set and also read the other `name.*.par2` files next to it. Work on slices
//! runs on the rayon pool; memory for recovery data is bounded by passing over slices in
//! ranges.

mod gf;
mod packet;
mod scan;

use std::{
    collections::{BTreeMap, HashMap},
    fs::{self, File, OpenOptions},
    io::{self, BufReader, BufWriter, Read, Seek, SeekFrom, Write},
    path::{Component, Path, PathBuf},
};

use baler_core::{Cancel, Error, Progress, Result};
use md5::{Digest, Md5};
use packet::{Hash, md5};
use rayon::prelude::*;

const NAME: &str = "par2";
/// The specification's limit on input slices (constants with distinct logs).
const MAX_SOURCE_SLICES: u64 = 32_768;
const MAX_RECOVERY_SLICES: u32 = 65_535;

/// How much recovery data to make.
#[derive(Debug, Clone, Copy, PartialEq)]
pub enum Redundancy {
    /// Recovery slices as a percentage of the input slices (rounded up, at least one).
    Percent(f64),
    /// This many recovery slices.
    Blocks(u32),
}

#[derive(Debug, Clone)]
pub struct CreateOptions {
    pub redundancy: Redundancy,
    /// Bytes per slice, a multiple of 4; chosen from the input size when `None`.
    pub slice_size: Option<u64>,
    /// Bound on the recovery (or repair) buffers held at once; larger sets take several
    /// passes over the input.
    pub memory_limit: usize,
    /// Written into the Creator packet.
    pub creator: String,
    /// Replace existing `.par2` files of the same names.
    pub overwrite: bool,
}

impl Default for CreateOptions {
    fn default() -> Self {
        Self {
            redundancy: Redundancy::Percent(10.0),
            slice_size: None,
            memory_limit: 256 << 20,
            creator: concat!("baler ", env!("CARGO_PKG_VERSION")).into(),
            overwrite: false,
        }
    }
}

#[derive(Debug, Clone)]
pub struct Created {
    /// `name.par2`.
    pub index: PathBuf,
    /// `name.vol000+NN.par2`.
    pub volumes: Vec<PathBuf>,
    pub slice_size: u64,
    pub source_slices: u64,
    pub recovery_slices: u32,
    pub bytes_out: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FileState {
    Complete,
    /// Present with damaged slices (or the wrong length).
    Damaged,
    Missing,
    /// Damaged or missing before, restored by [`repair`].
    Repaired,
}

#[derive(Debug, Clone)]
pub struct FileReport {
    /// The name stored in the set (relative, `/`-separated).
    pub name: String,
    pub path: PathBuf,
    pub size: u64,
    pub slices: u64,
    /// Slices found nowhere: they need recovery data.
    pub bad_slices: u64,
    /// Intact slices found at another offset (bytes were inserted or deleted before them)
    /// or in another file of the set; repair moves them into place.
    pub found_slices: u64,
    pub state: FileState,
}

#[derive(Debug, Clone)]
pub struct Report {
    pub files: Vec<FileReport>,
    pub slice_size: u64,
    pub source_slices: u64,
    /// Input slices that are damaged or missing (and not found anywhere else).
    pub bad_slices: u64,
    /// Intact slices found away from their place (see [`FileReport::found_slices`]).
    pub found_slices: u64,
    /// Intact recovery slices found.
    pub recovery_slices: u64,
    /// The `.par2` files read.
    pub par2_files: Vec<PathBuf>,
    pub creator: Option<String>,
}

impl Report {
    /// Every file is intact.
    #[must_use]
    pub fn is_complete(&self) -> bool {
        self.bad_slices == 0 && self.files.iter().all(|f| f.state == FileState::Complete)
    }

    /// There are at least as many recovery slices as bad input slices. (A rare singular
    /// combination can still need one more.)
    #[must_use]
    pub fn is_repairable(&self) -> bool {
        self.recovery_slices >= self.bad_slices
    }
}

/// The index file for an archive: `a.7z` -> `a.7z.par2`.
#[must_use]
pub fn par2_path_for(archive: &Path) -> PathBuf {
    let mut name = archive.as_os_str().to_owned();
    name.push(".par2");
    PathBuf::from(name)
}

// ---------------------------------------------------------------------------------------
// Creating
// ---------------------------------------------------------------------------------------

struct Source {
    name: String,
    path: PathBuf,
    size: u64,
    md5_16k: Hash,
    id: Hash,
    md5: Hash,
    slices: Vec<(Hash, u32)>,
    /// Index of its first slice in the set.
    first: u64,
}

impl Source {
    fn slice_count(&self, slice: u64) -> u64 {
        self.size.div_ceil(slice)
    }
}

/// Sorts as the specification and par2cmdline do: IDs compared as little-endian numbers.
fn id_order(a: &Hash, b: &Hash) -> std::cmp::Ordering {
    a.iter().rev().cmp(b.iter().rev())
}

fn file_id(md5_16k: &Hash, size: u64, name: &str) -> Hash {
    let mut h = Md5::new();
    h.update(md5_16k);
    h.update(size.to_le_bytes());
    h.update(name.as_bytes());
    h.finalize().into()
}

fn pad4(bytes: &[u8]) -> Vec<u8> {
    let mut v = bytes.to_vec();
    v.resize(bytes.len().next_multiple_of(4), 0);
    v
}

/// `path` relative to `base`, `/`-separated; refuses anything outside `base`.
fn relative_name(base: &Path, path: &Path) -> Result<String> {
    let full = fs::canonicalize(path)?;
    let rel = full.strip_prefix(base).map_err(|_| {
        Error::Invalid(format!(
            "`{}` is not inside `{}`, where the recovery files go",
            path.display(),
            base.display()
        ))
    })?;
    let parts: Vec<String> = rel
        .components()
        .map(|c| c.as_os_str().to_string_lossy().into_owned())
        .collect();
    if parts.is_empty() {
        return Err(Error::Invalid(format!(
            "`{}` is not a file",
            path.display()
        )));
    }
    Ok(parts.join("/"))
}

/// Default slice size: about 2000 slices (par2cmdline's default count), at least 4 KiB
/// unless the input is smaller, a multiple of 4, and few enough slices in all.
fn auto_slice_size(sizes: &[u64]) -> u64 {
    let total: u64 = sizes.iter().sum();
    let mut slice = total
        .div_ceil(2000)
        .max(4096)
        .min(total.max(4))
        .next_multiple_of(4);
    while sizes.iter().map(|s| s.div_ceil(slice)).sum::<u64>() > MAX_SOURCE_SLICES {
        slice *= 2;
    }
    slice
}

/// Reads up to `buf.len()` bytes at `pos`, zero-filling past the end of the file.
fn read_padded(
    file: &mut BufReader<File>,
    pos: u64,
    buf: &mut [u8],
    have: &mut u64,
) -> io::Result<()> {
    if *have != pos {
        file.seek(SeekFrom::Start(pos))?;
    }
    let mut n = 0;
    while n < buf.len() {
        match file.read(&mut buf[n..]) {
            Ok(0) => break,
            Ok(k) => n += k,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
            Err(e) => return Err(e),
        }
    }
    buf[n..].fill(0);
    *have = pos + n as u64;
    Ok(())
}

/// One input slice's bytes (or a range of them) and its weight for every output.
struct Job {
    data: Vec<u8>,
    coefs: Vec<u16>,
}

/// `outputs[j] ^= coefs[j] * data` over a batch, one output per rayon task.
fn accumulate(outputs: &mut [Vec<u8>], batch: &[Job]) {
    outputs.par_iter_mut().enumerate().for_each(|(j, out)| {
        for job in batch {
            gf::MulTable::new(job.coefs[j]).mul_add(out, &job.data);
        }
    });
}

/// Up to this many bytes of input slices are batched per parallel step.
const BATCH_BYTES: usize = 8 << 20;

/// Byte ranges of a slice handled per pass so that `outputs * range <= limit`.
fn pass_ranges(slice: u64, outputs: usize, limit: usize) -> Vec<(u64, u64)> {
    let per = (limit / outputs.max(1)) as u64;
    let step = per
        .clamp(8, slice.max(8))
        .next_multiple_of(8)
        .min(slice.next_multiple_of(4));
    let mut out = Vec::new();
    let mut off = 0;
    while off < slice {
        let len = step.min(slice - off);
        out.push((off, len));
        off += len;
    }
    out
}

/// Creates a recovery set for `files` (all inside the directory of `par2`).
#[allow(clippy::too_many_lines)] // one pipeline: plan, hash, encode, write
pub fn create(
    par2: &Path,
    files: &[PathBuf],
    opts: &CreateOptions,
    progress: &dyn Progress,
    cancel: &Cancel,
) -> Result<Created> {
    if files.is_empty() {
        return Err(Error::Invalid("no files to protect".into()));
    }
    let dir = par2
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    let base = fs::canonicalize(dir)?;
    let mut sources = Vec::new();
    for path in files {
        let meta = fs::metadata(path)?;
        if !meta.is_file() {
            return Err(Error::Invalid(format!(
                "`{}` is not a file",
                path.display()
            )));
        }
        let name = relative_name(&base, path)?;
        let mut head = Vec::with_capacity(16 << 10);
        File::open(path)?.take(16 << 10).read_to_end(&mut head)?;
        let md5_16k = md5(&head);
        let size = meta.len();
        sources.push(Source {
            id: file_id(&md5_16k, size, &name),
            name,
            path: path.clone(),
            size,
            md5_16k,
            md5: [0; 16],
            slices: Vec::new(),
            first: 0,
        });
    }
    sources.sort_by(|a, b| id_order(&a.id, &b.id));
    sources.dedup_by(|a, b| a.id == b.id);
    let sizes: Vec<u64> = sources.iter().map(|s| s.size).collect();
    let slice = match opts.slice_size {
        Some(s) if s == 0 || s % 4 != 0 => {
            return Err(Error::Invalid(
                "the slice size must be a positive multiple of 4".into(),
            ));
        }
        Some(s) => s,
        None => auto_slice_size(&sizes),
    };
    let mut total_slices = 0;
    for s in &mut sources {
        s.first = total_slices;
        total_slices += s.slice_count(slice);
    }
    if total_slices > MAX_SOURCE_SLICES {
        return Err(Error::Invalid(format!(
            "{total_slices} slices; PAR2 allows {MAX_SOURCE_SLICES}, use larger slices"
        )));
    }
    let recovery = match opts.redundancy {
        Redundancy::Blocks(n) => n,
        Redundancy::Percent(p) if p > 0.0 && p.is_finite() => {
            ((total_slices as f64 * p / 100.0).ceil() as u32).max(1)
        }
        Redundancy::Percent(_) => {
            return Err(Error::Invalid("the redundancy must be positive".into()));
        }
    };
    if recovery == 0 || recovery > MAX_RECOVERY_SLICES {
        return Err(Error::Invalid(format!(
            "{recovery} recovery slices; PAR2 allows 1 to {MAX_RECOVERY_SLICES}"
        )));
    }
    let index = par2.to_owned();
    let volume = volume_path(par2, 0, recovery);
    if !opts.overwrite {
        for path in [&index, &volume] {
            if fs::symlink_metadata(path).is_ok() {
                return Err(Error::Exists(path.clone()));
            }
        }
    }
    let constants = gf::input_constants(total_slices as usize);
    let exponents: Vec<u32> = (0..recovery).collect();
    let ranges = pass_ranges(slice, recovery as usize, opts.memory_limit);
    let total_bytes: u64 = sizes.iter().sum();
    progress.set_total(total_bytes * ranges.len() as u64 + total_bytes);

    // Pass 1: hashes (and, when one range covers the slice, the recovery data too).
    let single = ranges.len() == 1;
    let mut outputs: Vec<Vec<u8>> = if single {
        vec![vec![0u8; slice as usize]; recovery as usize]
    } else {
        Vec::new()
    };
    let mut batch: Vec<Job> = Vec::new();
    let mut batch_bytes = 0;
    for s in &mut sources {
        let mut file = BufReader::with_capacity(1 << 20, File::open(&s.path)?);
        let mut whole = Md5::new();
        let mut have = 0;
        for k in 0..s.slice_count(slice) {
            cancel.check()?;
            let mut buf = vec![0u8; slice as usize];
            read_padded(&mut file, k * slice, &mut buf, &mut have)?;
            let real = (s.size - k * slice).min(slice) as usize;
            whole.update(&buf[..real]);
            let crc = crc32fast::hash(&buf);
            s.slices.push((md5(&buf), crc));
            progress.advance(real as u64);
            if single {
                let c = constants[(s.first + k) as usize];
                let coefs = exponents.iter().map(|&e| gf::pow(c, e)).collect();
                batch_bytes += buf.len();
                batch.push(Job { data: buf, coefs });
                if batch_bytes >= BATCH_BYTES {
                    accumulate(&mut outputs, &batch);
                    batch.clear();
                    batch_bytes = 0;
                }
            }
        }
        if have != s.size {
            return Err(Error::Invalid(format!(
                "`{}` changed while being read",
                s.path.display()
            )));
        }
        s.md5 = whole.finalize().into();
    }
    if single {
        accumulate(&mut outputs, &batch);
        batch.clear();
    }

    // The description packets.
    let mut main_body = Vec::new();
    main_body.extend_from_slice(&slice.to_le_bytes());
    main_body.extend_from_slice(&(sources.len() as u32).to_le_bytes());
    for s in &sources {
        main_body.extend_from_slice(&s.id);
    }
    let set = md5(&main_body);
    let mut critical = packet::build(&set, packet::MAIN, &main_body);
    for s in &sources {
        let mut body = Vec::new();
        body.extend_from_slice(&s.id);
        body.extend_from_slice(&s.md5);
        body.extend_from_slice(&s.md5_16k);
        body.extend_from_slice(&s.size.to_le_bytes());
        body.extend_from_slice(&pad4(s.name.as_bytes()));
        critical.extend_from_slice(&packet::build(&set, packet::FILE_DESC, &body));
        let mut body = s.id.to_vec();
        for (h, crc) in &s.slices {
            body.extend_from_slice(h);
            body.extend_from_slice(&crc.to_le_bytes());
        }
        critical.extend_from_slice(&packet::build(&set, packet::IFSC, &body));
    }
    let creator = packet::build(&set, packet::CREATOR, &pad4(opts.creator.as_bytes()));

    let index_partial = partial_path(&index);
    let volume_partial = partial_path(&volume);
    let written = (|| -> Result<()> {
        let mut out = BufWriter::new(File::create(&index_partial)?);
        out.write_all(&critical)?;
        out.write_all(&creator)?;
        out.into_inner()
            .map_err(io::IntoInnerError::into_error)?
            .sync_all()?;

        let mut out = File::create(&volume_partial)?;
        out.write_all(&critical)?;
        out.write_all(&creator)?;
        let start = (critical.len() + creator.len()) as u64;
        let packet_len = packet::HEADER as u64 + 4 + slice;
        out.set_len(start + packet_len * u64::from(recovery))?;
        let mut hashers: Vec<packet::RecoveryHasher> = exponents
            .iter()
            .map(|&e| packet::RecoveryHasher::new(&set, e))
            .collect();
        for (pass, &(off, len)) in ranges.iter().enumerate() {
            if !single {
                outputs = vec![vec![0u8; len as usize]; recovery as usize];
                let mut batch = Vec::new();
                let mut batch_bytes = 0;
                for s in &sources {
                    let mut file = BufReader::with_capacity(1 << 20, File::open(&s.path)?);
                    let mut have = 0;
                    for k in 0..s.slice_count(slice) {
                        cancel.check()?;
                        let mut buf = vec![0u8; len as usize];
                        read_padded(&mut file, k * slice + off, &mut buf, &mut have)?;
                        progress.advance(len.min(s.size.saturating_sub(k * slice + off)));
                        let c = constants[(s.first + k) as usize];
                        let coefs = exponents.iter().map(|&e| gf::pow(c, e)).collect();
                        batch_bytes += buf.len();
                        batch.push(Job { data: buf, coefs });
                        if batch_bytes >= BATCH_BYTES {
                            accumulate(&mut outputs, &batch);
                            batch.clear();
                            batch_bytes = 0;
                        }
                    }
                }
                accumulate(&mut outputs, &batch);
            } else if pass == 0 {
                progress.advance(total_bytes);
            }
            for (j, data) in outputs.iter().enumerate() {
                hashers[j].update(data);
                out.seek(SeekFrom::Start(
                    start + packet_len * j as u64 + packet::HEADER as u64 + 4 + off,
                ))?;
                out.write_all(data)?;
            }
        }
        for (j, h) in hashers.into_iter().enumerate() {
            let mut head = h.header(&set, slice);
            head[packet::HEADER..].copy_from_slice(&exponents[j].to_le_bytes());
            out.seek(SeekFrom::Start(start + packet_len * j as u64))?;
            out.write_all(&head)?;
        }
        out.sync_all()?;
        Ok(())
    })();
    if let Err(e) = written {
        let _ = fs::remove_file(&index_partial);
        let _ = fs::remove_file(&volume_partial);
        return Err(e);
    }
    fs::rename(&index_partial, &index)?;
    fs::rename(&volume_partial, &volume)?;
    let bytes_out = fs::metadata(&index)?.len() + fs::metadata(&volume)?.len();
    Ok(Created {
        index,
        volumes: vec![volume],
        slice_size: slice,
        source_slices: total_slices,
        recovery_slices: recovery,
        bytes_out,
    })
}

fn partial_path(path: &Path) -> PathBuf {
    let name = path
        .file_name()
        .map_or_else(String::new, |n| n.to_string_lossy().into_owned());
    path.with_file_name(format!(".{name}.baler-partial"))
}

/// `name.par2` -> `name.vol000+10.par2` for slices `first..first + count`.
#[must_use]
pub fn volume_path(par2: &Path, first: u32, count: u32) -> PathBuf {
    let name = par2
        .file_name()
        .map_or_else(String::new, |n| n.to_string_lossy().into_owned());
    let stem = name
        .strip_suffix(".par2")
        .or_else(|| name.strip_suffix(".PAR2"))
        .unwrap_or(&name);
    par2.with_file_name(format!("{stem}.vol{first:03}+{count:02}.par2"))
}

// ---------------------------------------------------------------------------------------
// Reading a set
// ---------------------------------------------------------------------------------------

struct Described {
    name: String,
    path: PathBuf,
    size: u64,
    md5: Hash,
    slices: Vec<(Hash, u32)>,
    first: u64,
}

struct Set {
    slice: u64,
    files: Vec<Described>,
    /// Exponent -> (file, offset of the slice data).
    recovery: BTreeMap<u32, (PathBuf, u64)>,
    par2_files: Vec<PathBuf>,
    creator: Option<String>,
}

/// The base name shared by a set's files: `a.7z.vol000+10.par2` -> `a.7z`.
fn set_stem(name: &str) -> &str {
    let mut stem = if is_par2(name) {
        &name[..name.len() - 5]
    } else {
        name
    };
    if let Some(i) = stem.to_ascii_lowercase().rfind(".vol") {
        let tail = &stem[i + 4..];
        let mut parts = tail.splitn(2, ['+', '-']);
        let digits = |s: Option<&str>| {
            s.is_some_and(|s| !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit()))
        };
        if digits(parts.next()) && digits(parts.next()) {
            stem = &stem[..i];
        }
    }
    stem
}

/// A stored name as a path under `base`, refusing absolute paths and `..`.
fn safe_join(base: &Path, name: &str) -> Result<PathBuf> {
    let rel = Path::new(name);
    let mut out = base.to_owned();
    for c in rel.components() {
        match c {
            Component::Normal(p) => out.push(p),
            Component::CurDir => {}
            _ => {
                return Err(Error::UnsafePath {
                    path: name.into(),
                    reason: "it leaves the recovery set's folder",
                });
            }
        }
    }
    if out == base {
        return Err(Error::corrupt(NAME, "a file has an empty name"));
    }
    Ok(out)
}

fn is_par2(name: &str) -> bool {
    Path::new(name)
        .extension()
        .is_some_and(|e| e.eq_ignore_ascii_case("par2"))
}

#[allow(clippy::too_many_lines)] // gathers every packet kind
fn load(par2: &Path) -> Result<Set> {
    let dir = par2
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    let own = par2
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .ok_or_else(|| Error::Invalid(format!("bad recovery file name `{}`", par2.display())))?;
    let stem = set_stem(&own).to_owned();
    let mut paths = vec![par2.to_owned()];
    for entry in fs::read_dir(dir)? {
        let entry = entry?;
        let name = entry.file_name().to_string_lossy().into_owned();
        if name != own
            && is_par2(&name)
            && set_stem(&name) == stem
            && entry.file_type().is_ok_and(|t| t.is_file())
        {
            paths.push(entry.path());
        }
    }
    paths[1..].sort();
    let mut packets = Vec::new();
    for p in &paths {
        packets.push((p.clone(), packet::scan(p)?));
    }
    // The set: the one with a main packet, preferring the named file's.
    let set_id = packets
        .iter()
        .flat_map(|(_, f)| f)
        .find(|f| f.kind == *packet::MAIN)
        .map(|f| f.set)
        .ok_or_else(|| Error::corrupt(NAME, "no intact main packet in the recovery files"))?;
    let mut main = None;
    let mut descs: HashMap<Hash, (Hash, u64, String)> = HashMap::new();
    let mut ifsc: HashMap<Hash, Vec<(Hash, u32)>> = HashMap::new();
    let mut recovery = BTreeMap::new();
    let mut creator = None;
    for (path, found) in &packets {
        for f in found.iter().filter(|f| f.set == set_id) {
            let b = &f.body;
            if f.kind == *packet::MAIN && b.len() >= 12 {
                main.get_or_insert_with(|| b.clone());
            } else if f.kind == *packet::FILE_DESC && b.len() >= 56 {
                let id: Hash = b[..16].try_into().expect("16");
                let md5: Hash = b[16..32].try_into().expect("16");
                let size = u64::from_le_bytes(b[48..56].try_into().expect("8"));
                let raw = &b[56..];
                let end = raw.iter().position(|&c| c == 0).unwrap_or(raw.len());
                let name = String::from_utf8_lossy(&raw[..end]).replace('\\', "/");
                descs.entry(id).or_insert((md5, size, name));
            } else if f.kind == *packet::IFSC && b.len() >= 16 && (b.len() - 16) % 20 == 0 {
                let id: Hash = b[..16].try_into().expect("16");
                let list = b[16..]
                    .as_chunks::<20>()
                    .0
                    .iter()
                    .map(|c| {
                        (
                            c[..16].try_into().expect("16"),
                            u32::from_le_bytes(c[16..].try_into().expect("4")),
                        )
                    })
                    .collect();
                ifsc.entry(id).or_insert(list);
            } else if f.kind == *packet::RECOVERY && f.body.len() >= 4 {
                let e = u32::from_le_bytes(f.body[..4].try_into().expect("4"));
                recovery.entry(e).or_insert((path.clone(), f.offset + 4));
            } else if f.kind == *packet::CREATOR {
                let end = b.iter().position(|&c| c == 0).unwrap_or(b.len());
                creator.get_or_insert_with(|| String::from_utf8_lossy(&b[..end]).into_owned());
            }
        }
    }
    let main = main.expect("found above");
    let slice = u64::from_le_bytes(main[..8].try_into().expect("8"));
    let count = u32::from_le_bytes(main[8..12].try_into().expect("4")) as usize;
    if slice == 0 || slice % 4 != 0 || main.len() < 12 + 16 * count {
        return Err(Error::corrupt(NAME, "bad main packet"));
    }
    let mut files = Vec::new();
    let mut first = 0;
    for k in 0..count {
        let id: Hash = main[12 + 16 * k..28 + 16 * k].try_into().expect("16");
        let (md5, size, name) = descs
            .get(&id)
            .cloned()
            .ok_or_else(|| Error::corrupt(NAME, "a file's description packet is missing"))?;
        let n = size.div_ceil(slice);
        let slices = ifsc.get(&id).cloned().unwrap_or_default();
        if slices.len() as u64 != n {
            return Err(Error::corrupt(
                NAME,
                format!("`{name}`: its slice checksums are missing"),
            ));
        }
        files.push(Described {
            path: safe_join(dir, &name)?,
            name,
            size,
            md5,
            slices,
            first,
        });
        first += n;
    }
    if first > MAX_SOURCE_SLICES {
        return Err(Error::corrupt(NAME, "too many slices"));
    }
    // Recovery slices of the wrong length cannot be used.
    let mut usable = BTreeMap::new();
    for (e, (path, off)) in recovery {
        if e < gf::ORDER {
            usable.insert(e, (path, off));
        }
    }
    let lens: HashMap<_, _> = packets
        .iter()
        .flat_map(|(p, f)| {
            f.iter()
                .filter(|f| f.kind == *packet::RECOVERY)
                .map(move |f| ((p.clone(), f.offset + 4), f.len))
        })
        .collect();
    usable.retain(|_, v| lens.get(v) == Some(&(slice + 4)));
    Ok(Set {
        slice,
        files,
        recovery: usable,
        par2_files: paths,
        creator,
    })
}

// ---------------------------------------------------------------------------------------
// Verifying
// ---------------------------------------------------------------------------------------

/// Where an input slice's intact bytes are: the set's file index and the byte offset.
type Place = Option<(usize, u64)>;

/// Bad slice indices (within the file) of one described file, and its length on disk.
fn check_file(
    f: &Described,
    slice: u64,
    progress: &dyn Progress,
    cancel: &Cancel,
) -> Result<(Option<u64>, Vec<u64>)> {
    let all = || (0..f.slices.len() as u64).collect::<Vec<_>>();
    let file = match File::open(&f.path) {
        Ok(file) => file,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok((None, all())),
        Err(e) => return Err(e.into()),
    };
    let actual = file.metadata()?.len();
    let mut file = BufReader::with_capacity(1 << 20, file);
    let mut bad = Vec::new();
    let mut have = 0;
    let mut buf = vec![0u8; slice as usize];
    for (k, (hash, crc)) in f.slices.iter().enumerate() {
        cancel.check()?;
        let pos = k as u64 * slice;
        let real = (f.size - pos).min(slice);
        // Bytes past the stored length are not part of the slice.
        let avail = actual.saturating_sub(pos).min(real) as usize;
        read_padded(&mut file, pos, &mut buf[..avail], &mut have)?;
        buf[avail..].fill(0);
        progress.advance(real);
        if crc32fast::hash(&buf) != *crc || md5(&buf) != *hash {
            bad.push(k as u64);
        }
    }
    Ok((Some(actual), bad))
}

/// Looks for the slices without a place in the damaged files of the set, at any offset.
fn find_moved(
    set: &Set,
    places: &mut [Place],
    scan_files: &[usize],
    cancel: &Cancel,
) -> Result<()> {
    let mut full: HashMap<u32, Vec<scan::Wanted>> = HashMap::new();
    let mut tails = Vec::new();
    for f in &set.files {
        for (k, (md5, crc)) in f.slices.iter().enumerate() {
            let g = f.first + k as u64;
            if places[g as usize].is_some() {
                continue;
            }
            let len = (f.size - k as u64 * set.slice).min(set.slice) as usize;
            let want = scan::Wanted {
                index: g,
                md5: *md5,
                len,
            };
            if len as u64 == set.slice {
                full.entry(*crc).or_default().push(want);
            } else {
                tails.push((*crc, want));
            }
        }
    }
    if full.is_empty() && tails.is_empty() {
        return Ok(());
    }
    for &i in scan_files {
        scan::scan(
            &set.files[i].path,
            set.slice as usize,
            &full,
            &tails,
            cancel,
            &mut |g, at| {
                places[g as usize].get_or_insert((i, at));
            },
        )?;
    }
    Ok(())
}

fn verify_set(set: &Set, progress: &dyn Progress, cancel: &Cancel) -> Result<(Report, Vec<Place>)> {
    progress.set_total(set.files.iter().map(|f| f.size).sum());
    let total = set.files.iter().map(|f| f.slices.len()).sum();
    let mut places: Vec<Place> = vec![None; total];
    let mut lengths = Vec::new();
    for (i, f) in set.files.iter().enumerate() {
        progress.entry(&f.name);
        let (actual, bad) = check_file(f, set.slice, progress, cancel)?;
        for k in 0..f.slices.len() as u64 {
            if bad.binary_search(&k).is_err() {
                places[(f.first + k) as usize] = Some((i, k * set.slice));
            }
        }
        lengths.push(actual);
    }
    // Inserted or deleted bytes shift the slices after them: look for those in the files
    // that are present but damaged.
    let damaged: Vec<usize> = (0..set.files.len())
        .filter(|&i| {
            let f = &set.files[i];
            lengths[i].is_some_and(|len| {
                len != f.size || (0..f.slices.len()).any(|k| places[f.first as usize + k].is_none())
            })
        })
        .collect();
    if !damaged.is_empty() && places.iter().any(Option::is_none) {
        find_moved(set, &mut places, &damaged, cancel)?;
    }
    let mut files = Vec::new();
    let (mut bad_total, mut found_total) = (0, 0);
    for (i, f) in set.files.iter().enumerate() {
        let mine = &places[f.first as usize..f.first as usize + f.slices.len()];
        let bad = mine.iter().filter(|p| p.is_none()).count() as u64;
        let found = mine
            .iter()
            .enumerate()
            .filter(|(k, p)| p.is_some_and(|p| p != (i, *k as u64 * set.slice)))
            .count() as u64;
        let state = match lengths[i] {
            None => FileState::Missing,
            Some(len) if len == f.size && bad == 0 && found == 0 => FileState::Complete,
            Some(_) => FileState::Damaged,
        };
        bad_total += bad;
        found_total += found;
        files.push(FileReport {
            name: f.name.clone(),
            path: f.path.clone(),
            size: f.size,
            slices: f.slices.len() as u64,
            bad_slices: bad,
            found_slices: found,
            state,
        });
    }
    let report = Report {
        files,
        slice_size: set.slice,
        source_slices: set.files.iter().map(|f| f.slices.len() as u64).sum(),
        bad_slices: bad_total,
        found_slices: found_total,
        recovery_slices: set.recovery.len() as u64,
        par2_files: set.par2_files.clone(),
        creator: set.creator.clone(),
    };
    Ok((report, places))
}

/// Checks every file of the set that `par2` belongs to.
pub fn verify(par2: &Path, progress: &dyn Progress, cancel: &Cancel) -> Result<Report> {
    let set = load(par2)?;
    Ok(verify_set(&set, progress, cancel)?.0)
}

// ---------------------------------------------------------------------------------------
// Repairing
// ---------------------------------------------------------------------------------------

/// Picks recovery exponents whose rows over the `missing` constants are independent.
fn choose_rows(missing: &[u16], exponents: &[u32]) -> Option<Vec<u32>> {
    let k = missing.len();
    let mut basis: Vec<(usize, Vec<u16>)> = Vec::new();
    let mut chosen = Vec::new();
    for &e in exponents {
        let mut row: Vec<u16> = missing.iter().map(|&c| gf::pow(c, e)).collect();
        for (pivot, b) in &basis {
            let f = row[*pivot];
            if f != 0 {
                for (x, y) in row.iter_mut().zip(b) {
                    *x ^= gf::mul(f, *y);
                }
            }
        }
        if let Some(pivot) = row.iter().position(|&x| x != 0) {
            let f = gf::inv(row[pivot]);
            for x in &mut row {
                *x = gf::mul(*x, f);
            }
            // Keep the basis reduced on its pivot columns.
            for (_, b) in &mut basis {
                let g = b[pivot];
                if g != 0 {
                    for (x, y) in b.iter_mut().zip(&row) {
                        *x ^= gf::mul(g, *y);
                    }
                }
            }
            basis.push((pivot, row));
            chosen.push(e);
            if chosen.len() == k {
                return Some(chosen);
            }
        }
    }
    None
}

/// Repairs the set that `par2` belongs to: damaged and missing files are rebuilt, checked
/// against their MD5 and then put in place.
pub fn repair(par2: &Path, progress: &dyn Progress, cancel: &Cancel) -> Result<Report> {
    repair_with_limit(par2, 256 << 20, progress, cancel)
}

/// [`repair`] holding at most about `memory_limit` bytes of rebuilt slices at once.
#[allow(clippy::too_many_lines)] // one pipeline: choose, solve, rebuild, check, place
pub fn repair_with_limit(
    par2: &Path,
    memory_limit: usize,
    progress: &dyn Progress,
    cancel: &Cancel,
) -> Result<Report> {
    let set = load(par2)?;
    let (mut report, places) = verify_set(&set, progress, cancel)?;
    let to_fix: Vec<usize> = (0..set.files.len())
        .filter(|&i| report.files[i].state != FileState::Complete)
        .collect();
    if to_fix.is_empty() {
        return Ok(report);
    }
    let slice = set.slice;
    let constants = gf::input_constants(report.source_slices as usize);
    // Global indices of the slices found nowhere.
    let missing: Vec<u64> = (0..places.len() as u64)
        .filter(|&g| places[g as usize].is_none())
        .collect();
    let k = missing.len();
    let mut rows = None;
    if k > 0 {
        let available: Vec<u32> = set.recovery.keys().copied().collect();
        if available.len() < k {
            return Err(Error::Invalid(format!(
                "not enough recovery data: {k} slices are damaged or missing, {} recovery slices are intact",
                available.len()
            )));
        }
        let cs: Vec<u16> = missing.iter().map(|&i| constants[i as usize]).collect();
        let chosen = choose_rows(&cs, &available).ok_or_else(|| {
            Error::Invalid(
                "the intact recovery slices cannot rebuild these slices (singular matrix)".into(),
            )
        })?;
        let m: Vec<u16> = chosen
            .iter()
            .flat_map(|&e| cs.iter().map(move |&c| gf::pow(c, e)))
            .collect();
        let inverse =
            gf::invert(m, k).ok_or_else(|| Error::Invalid("singular recovery matrix".into()))?;
        rows = Some((chosen, inverse));
    }

    // Rebuild into partial files next to the originals.
    let mut partials = Vec::new();
    let result = (|| -> Result<()> {
        for &i in &to_fix {
            let f = &set.files[i];
            if let Some(parent) = f.path.parent() {
                fs::create_dir_all(parent)?;
            }
            let partial = partial_path(&f.path);
            match fs::copy(&f.path, &partial) {
                Ok(_) => {}
                Err(e) if e.kind() == io::ErrorKind::NotFound => {
                    File::create(&partial)?;
                }
                Err(e) => return Err(e.into()),
            }
            partials.push(partial.clone());
            let mut out = OpenOptions::new().write(true).open(&partial)?;
            out.set_len(f.size)?;
            // Intact slices found elsewhere move into place (read from the originals, which
            // stay untouched until the end).
            for s in 0..f.slices.len() as u64 {
                let want = s * slice;
                let Some((from, at)) = places[(f.first + s) as usize] else {
                    continue;
                };
                if (from, at) == (i, want) {
                    continue;
                }
                cancel.check()?;
                let len = (f.size - want).min(slice) as usize;
                let mut buf = vec![0u8; len];
                let mut src = File::open(&set.files[from].path)?;
                src.seek(SeekFrom::Start(at))?;
                src.read_exact(&mut buf)?;
                out.seek(SeekFrom::Start(want))?;
                out.write_all(&buf)?;
            }
        }
        if let Some((chosen, inverse)) = &rows {
            // out[m] = sum_j inv[m][j] * (R_j + sum_{i intact} c_i^e_j * D_i)
            let mut outputs_file: Vec<File> = Vec::new();
            let mut slot_of = HashMap::new();
            for (n, &i) in to_fix.iter().enumerate() {
                slot_of.insert(i, n);
                outputs_file.push(OpenOptions::new().write(true).open(&partials[n])?);
            }
            let ranges = pass_ranges(slice, k, memory_limit);
            let intact_bytes: u64 = set.files.iter().map(|f| f.size).sum();
            progress.set_total(intact_bytes * ranges.len() as u64);
            for &(off, len) in &ranges {
                let mut outputs = vec![vec![0u8; len as usize]; k];
                let mut batch = Vec::new();
                let mut batch_bytes = 0;
                // Each intact slice is read where it was found, mostly in file order.
                let mut readers: Vec<Option<(BufReader<File>, u64)>> =
                    (0..set.files.len()).map(|_| None).collect();
                for f in &set.files {
                    for s in 0..f.slices.len() as u64 {
                        let g = f.first + s;
                        let Some((from, at)) = places[g as usize] else {
                            continue;
                        };
                        cancel.check()?;
                        let mut buf = vec![0u8; len as usize];
                        let real = (f.size - s * slice).min(slice);
                        let avail = real.saturating_sub(off).min(len) as usize;
                        let (file, have) = match &mut readers[from] {
                            Some(r) => r,
                            slot => slot.insert((
                                BufReader::with_capacity(
                                    1 << 20,
                                    File::open(&set.files[from].path)?,
                                ),
                                0,
                            )),
                        };
                        read_padded(file, at + off, &mut buf[..avail], have)?;
                        progress.advance(avail as u64);
                        let c = constants[g as usize];
                        let ce: Vec<u16> = chosen.iter().map(|&e| gf::pow(c, e)).collect();
                        let coefs = (0..k)
                            .map(|m| {
                                inverse[m * k..(m + 1) * k]
                                    .iter()
                                    .zip(&ce)
                                    .fold(0, |acc, (&a, &b)| acc ^ gf::mul(a, b))
                            })
                            .collect();
                        batch_bytes += buf.len();
                        batch.push(Job { data: buf, coefs });
                        if batch_bytes >= BATCH_BYTES {
                            accumulate(&mut outputs, &batch);
                            batch.clear();
                            batch_bytes = 0;
                        }
                    }
                }
                for (j, e) in chosen.iter().enumerate() {
                    cancel.check()?;
                    let (path, data_off) = &set.recovery[e];
                    let mut file = File::open(path)?;
                    file.seek(SeekFrom::Start(data_off + off))?;
                    let mut buf = vec![0u8; len as usize];
                    file.read_exact(&mut buf)?;
                    let coefs = (0..k).map(|m| inverse[m * k + j]).collect();
                    batch.push(Job { data: buf, coefs });
                }
                accumulate(&mut outputs, &batch);
                for (m, &g) in missing.iter().enumerate() {
                    let i = set
                        .files
                        .iter()
                        .position(|f| g >= f.first && g < f.first + f.slices.len() as u64)
                        .expect("slice belongs to a file");
                    let f = &set.files[i];
                    let pos = (g - f.first) * slice + off;
                    let n = f.size.saturating_sub(pos).min(len) as usize;
                    if n > 0 {
                        let out = &mut outputs_file[slot_of[&i]];
                        out.seek(SeekFrom::Start(pos))?;
                        out.write_all(&outputs[m][..n])?;
                    }
                }
            }
            for f in &outputs_file {
                f.sync_all()?;
            }
        }
        // Check every rebuilt file before it replaces anything.
        for (n, &i) in to_fix.iter().enumerate() {
            let mut h = Md5::new();
            let mut r = BufReader::with_capacity(1 << 20, File::open(&partials[n])?);
            let mut buf = vec![0u8; 1 << 20];
            loop {
                let got = r.read(&mut buf)?;
                if got == 0 {
                    break;
                }
                h.update(&buf[..got]);
            }
            let got: Hash = h.finalize().into();
            if got != set.files[i].md5 {
                return Err(Error::corrupt(
                    NAME,
                    format!(
                        "`{}` does not match its MD5 after repair",
                        set.files[i].name
                    ),
                ));
            }
        }
        Ok(())
    })();
    if let Err(e) = result {
        for p in &partials {
            let _ = fs::remove_file(p);
        }
        return Err(e);
    }
    for (n, &i) in to_fix.iter().enumerate() {
        fs::rename(&partials[n], &set.files[i].path)?;
        let r = &mut report.files[i];
        r.state = FileState::Repaired;
    }
    Ok(report)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn set_stems() {
        assert_eq!(set_stem("a.7z.par2"), "a.7z");
        assert_eq!(set_stem("a.7z.vol000+10.par2"), "a.7z");
        assert_eq!(set_stem("a.7z.vol07+08.PAR2"), "a.7z");
        assert_eq!(set_stem("a.volume.par2"), "a.volume");
    }

    #[test]
    fn names() {
        assert_eq!(
            volume_path(Path::new("d/a.zip.par2"), 0, 5),
            Path::new("d/a.zip.vol000+05.par2")
        );
        assert_eq!(par2_path_for(Path::new("x/a.7z")), Path::new("x/a.7z.par2"));
        assert!(safe_join(Path::new("/b"), "../x").is_err());
        assert!(safe_join(Path::new("/b"), "/etc/x").is_err());
        assert_eq!(
            safe_join(Path::new("/b"), "c/d").unwrap(),
            Path::new("/b/c/d")
        );
    }

    #[test]
    fn slice_sizes() {
        assert_eq!(auto_slice_size(&[10]), 12);
        assert_eq!(auto_slice_size(&[100_000]), 4096);
        assert_eq!(
            auto_slice_size(&[100 << 20]),
            (100u64 << 20).div_ceil(2000).next_multiple_of(4)
        );
        assert_eq!(pass_ranges(4096, 10, 1 << 20), [(0, 4096)]);
        assert_eq!(
            pass_ranges(4096, 10, 20_000),
            [(0, 2000), (2000, 2000), (4000, 96)]
        );
    }
}
