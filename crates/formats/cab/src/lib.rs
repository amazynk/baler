//! Microsoft Cabinet files: stored, MSZIP, Quantum and LZX folders. A folder is one
//! continuous compressed stream, so its files decode together, front to back, as one run;
//! every CFDATA block's checksum and size are verified as it is read.
//!
//! Cabinet sets: a cabinet opened from a file ([`open_at`]) that names a next cabinet
//! brings in the rest of the set from beside it, by the stored names (as libmspack's
//! `cabd_merge` documents it: the last folder of one cabinet continues as the first of the
//! next, a data block may be split between them, and files continued across cabinets are
//! listed in each but kept once). Without the rest of the set (inside an archive, or a
//! cabinet missing), files that need it are listed but not extracted.
//!
//! The layout handling and the LZX/Quantum frame rules follow binid's `cab_content.rs`
//! (same author, MIT OR Apache-2.0); LZX and Quantum are compcol's decoders (with the
//! vendored LZX frame-alignment and decoder fixes, see `vendor/compcol/BINAL_PATCHES.md`),
//! MSZIP is baler's own inflater.

use std::{
    fs::File,
    io::{self, Read},
    ops::Range,
    path::{Path, PathBuf},
};

use baler_codec_deflate::inflate::{Inflater, Status as InflateStatus};
use baler_core::{
    EntryKind, Error, Result,
    io::{Blob, BlobReader},
};
use baler_format_legacy::{
    Checked, Container, IndexVisitor, Member, MemberIndex, Sum,
    index::{blob_len, read_at, read_upto},
    time,
};

const NAME: &str = "cab";
const FRAME: usize = 32_768;

#[derive(Debug, Clone, Copy)]
struct Record {
    /// Which cabinet of the set holds it (0: the one opened).
    volume: u16,
    /// Offset of the CFDATA header.
    offset: u64,
    checksum: u32,
    packed: u16,
    size: u16,
    /// Reserved bytes after each CFDATA header in its cabinet.
    reserve: u8,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Codec {
    Stored,
    Mszip,
    Quantum { window: u8 },
    Lzx { window: u8 },
    Unsupported(u16),
}

#[derive(Debug)]
struct Folder {
    codec: Codec,
    records: Vec<Record>,
    size: u64,
}

#[derive(Debug, Clone)]
pub struct Meta {
    folder: u16,
    /// Offset of the file in its folder's uncompressed stream.
    start: u64,
    /// Why the file cannot be read: it is continued from or into a cabinet of the set that
    /// is not at hand.
    split: Option<String>,
}

#[derive(Debug)]
pub struct Cab {
    folders: Vec<Folder>,
    /// The other cabinets of a set, in order after the one opened.
    volumes: Vec<BlobReader>,
}

fn le16(b: &[u8], at: usize) -> u16 {
    u16::from_le_bytes([b[at], b[at + 1]])
}

fn le32(b: &[u8], at: usize) -> u32 {
    u32::from_le_bytes([b[at], b[at + 1], b[at + 2], b[at + 3]])
}

/// Reads a NUL-terminated string at `*at`.
fn cstring(src: &BlobReader, at: &mut u64) -> Result<Vec<u8>> {
    let bytes = read_upto(src, *at, 257)?;
    let len = bytes
        .iter()
        .position(|&b| b == 0)
        .ok_or_else(|| Error::corrupt(NAME, "unterminated name"))?;
    *at += len as u64 + 1;
    Ok(bytes[..len].to_vec())
}

fn cab_checksum(bytes: &[u8], mut seed: u32) -> u32 {
    let (words, rest) = bytes.as_chunks::<4>();
    for word in words {
        seed ^= u32::from_le_bytes(*word);
    }
    let mut tail = 0u32;
    for byte in rest {
        tail = (tail << 8) | u32::from(*byte);
    }
    seed ^ tail
}

fn codec(type_compress: u16) -> Codec {
    let param = type_compress >> 4;
    match type_compress & 0x000f {
        0 => Codec::Stored,
        1 => Codec::Mszip,
        2 => {
            let level = param & 0xf;
            let window = ((param >> 4) & 0x1f) as u8;
            if (1..=7).contains(&level) && (10..=21).contains(&window) {
                Codec::Quantum { window }
            } else {
                Codec::Unsupported(type_compress)
            }
        }
        3 => match u8::try_from(param >> 4) {
            Ok(window) if param.is_multiple_of(16) && (15..=21).contains(&window) => {
                Codec::Lzx { window }
            }
            _ => Codec::Unsupported(type_compress),
        },
        _ => Codec::Unsupported(type_compress),
    }
}

/// `iFolder` values of files continued across cabinets.
const CONTINUED_FROM_PREV: u16 = 0xfffd;
const CONTINUED_TO_NEXT: u16 = 0xfffe;
const CONTINUED_PREV_AND_NEXT: u16 = 0xffff;
/// Cabinets in one set, at most (the format numbers them with 16 bits).
const MAX_SET: usize = 1024;

/// One file record as stored.
#[derive(Debug)]
struct RawFile {
    name: String,
    folder: u16,
    size: u64,
    start: u64,
    date: u16,
    time: u16,
    attributes: u16,
}

/// One cabinet's headers.
#[derive(Debug)]
struct Parsed {
    folders: Vec<Folder>,
    files: Vec<RawFile>,
    next: Option<String>,
    set_id: u16,
    index: u16,
}

/// Reads one cabinet's headers; its data blocks are recorded as being in `volume`.
fn parse(src: &BlobReader, volume: u16) -> Result<Parsed> {
    let total = blob_len(src)?;
    let head = read_upto(src, 0, 36)?;
    if head.len() < 36 || &head[0..4] != b"MSCF" {
        return Err(Error::corrupt(NAME, "not a cabinet"));
    }
    let files_at = u64::from(le32(&head, 16));
    let folder_count = usize::from(le16(&head, 26));
    let file_count = usize::from(le16(&head, 28));
    let flags = le16(&head, 30);
    let mut at = 36u64;
    let (mut folder_reserve, mut data_reserve) = (0u64, 0u8);
    if flags & 4 != 0 {
        let r = read_at(src, at, 4, NAME)?;
        folder_reserve = u64::from(r[2]);
        data_reserve = r[3];
        at += 4 + u64::from(le16(&r, 0));
    }
    if flags & 1 != 0 {
        cstring(src, &mut at)?; // previous cabinet and disk names
        cstring(src, &mut at)?;
    }
    let mut next = None;
    if flags & 2 != 0 {
        next = Some(String::from_utf8_lossy(&cstring(src, &mut at)?).into_owned());
        cstring(src, &mut at)?;
    }
    let mut folders = Vec::with_capacity(folder_count);
    for _ in 0..folder_count {
        let f = read_at(src, at, 8, NAME)?;
        at += 8 + folder_reserve;
        let mut records = Vec::new();
        let mut size = 0u64;
        let mut rec_at = u64::from(le32(&f, 0));
        for _ in 0..le16(&f, 4) {
            let h = read_at(src, rec_at, 8, NAME)?;
            let record = Record {
                volume,
                offset: rec_at,
                checksum: le32(&h, 0),
                packed: le16(&h, 4),
                size: le16(&h, 6),
                reserve: data_reserve,
            };
            rec_at += 8 + u64::from(data_reserve) + u64::from(record.packed);
            if rec_at > total {
                return Err(Error::corrupt(
                    NAME,
                    "data block runs past the end of the cabinet",
                ));
            }
            size += u64::from(record.size);
            records.push(record);
        }
        folders.push(Folder {
            codec: codec(le16(&f, 6)),
            records,
            size,
        });
    }
    let mut files = Vec::with_capacity(file_count);
    at = files_at;
    for _ in 0..file_count {
        let f = read_at(src, at, 16, NAME)?;
        at += 16;
        let raw = cstring(src, &mut at)?;
        let attributes = le16(&f, 14);
        let name = if attributes & 0x80 != 0 {
            String::from_utf8_lossy(&raw).into_owned()
        } else {
            String::from_utf8(raw)
                .unwrap_or_else(|e| e.into_bytes().iter().map(|&b| char::from(b)).collect())
        };
        files.push(RawFile {
            name,
            folder: le16(&f, 8),
            size: u64::from(le32(&f, 0)),
            start: u64::from(le32(&f, 4)),
            date: le16(&f, 10),
            time: le16(&f, 12),
            attributes,
        });
    }
    Ok(Parsed {
        folders,
        files,
        next,
        set_id: le16(&head, 32),
        index: le16(&head, 34),
    })
}

/// Opens a cabinet read from memory or from inside another archive: files continued from or
/// into other cabinets of a set are listed but cannot be extracted.
pub fn open(src: BlobReader) -> Result<MemberIndex<Cab>> {
    open_at(src, None)
}

/// Opens a cabinet stored at `path`. When it is the first of a set (it names a next
/// cabinet), the rest of the set is looked up beside it by the stored names, and folders
/// continued across cabinets decode as one stream.
#[allow(clippy::too_many_lines)] // follows the set cabinet by cabinet, then lists
pub fn open_at(src: BlobReader, path: Option<&Path>) -> Result<MemberIndex<Cab>> {
    let first = parse(&src, 0)?;
    let mut folders = first.folders;
    let mut volumes = Vec::new();
    let mut files: Vec<(RawFile, Option<u16>)> = Vec::with_capacity(first.files.len());
    let last_folder = |n: usize| u16::try_from(n.saturating_sub(1)).ok();
    let continues = |files: &[RawFile]| {
        files
            .iter()
            .any(|f| matches!(f.folder, CONTINUED_TO_NEXT | CONTINUED_PREV_AND_NEXT))
    };
    let mut prev_continues = continues(&first.files);
    for f in first.files {
        let folder = match f.folder {
            CONTINUED_FROM_PREV | CONTINUED_PREV_AND_NEXT => None,
            CONTINUED_TO_NEXT => last_folder(folders.len()),
            i => Some(i),
        };
        files.push((f, folder));
    }
    let mut missing = None;
    let (mut next, mut set_id, mut index) = (first.next, first.set_id, first.index);
    let mut seen: Vec<PathBuf> = path.map(canonical).into_iter().collect();
    while let Some(name) = next.take() {
        let Some(dir) = path.map(|p| p.parent().unwrap_or(Path::new("."))) else {
            missing = Some(format!(
                "it is continued in cabinet `{name}`, which cannot be looked up from inside \
                 an archive (extract the cabinets of the set, then open the first)"
            ));
            break;
        };
        if volumes.len() + 1 >= MAX_SET {
            return Err(bad("cabinet set has too many cabinets"));
        }
        let Some(found) = sibling(dir, &name) else {
            missing = Some(format!(
                "it is continued in cabinet `{name}`, which was not found beside this one"
            ));
            break;
        };
        let key = canonical(&found);
        if seen.contains(&key) {
            return Err(bad("cabinet set refers back to one of its own cabinets"));
        }
        seen.push(key);
        let reader = Blob::from_file(File::open(&found)?)?.reader();
        let volume = u16::try_from(volumes.len() + 1).expect("set size is capped");
        let more = parse(&reader, volume)?;
        if more.set_id != set_id || more.index != index.wrapping_add(1) {
            missing = Some(format!(
                "it is continued in cabinet `{name}`, but `{}` belongs to another set",
                found.display()
            ));
            break;
        }
        volumes.push(reader);
        (next, set_id, index) = (more.next, more.set_id, more.index);
        let from_prev = more
            .files
            .iter()
            .any(|f| matches!(f.folder, CONTINUED_FROM_PREV | CONTINUED_PREV_AND_NEXT));
        // The first folder continues the previous cabinet's last one.
        let merge = from_prev || prev_continues;
        prev_continues = continues(&more.files);
        let mut new_folders = more.folders.into_iter();
        let base = if merge {
            let (Some(tail), Some(head)) = (folders.last_mut(), new_folders.next()) else {
                return Err(bad("continued folder is missing"));
            };
            if tail.codec != head.codec {
                return Err(bad("continued folder changes compression"));
            }
            tail.records.extend(head.records);
            tail.size += head.size;
            folders.len() - 1
        } else {
            folders.len()
        };
        folders.extend(new_folders);
        for f in more.files {
            let folder = match f.folder {
                // Listed already by the cabinet the file starts in.
                CONTINUED_FROM_PREV | CONTINUED_PREV_AND_NEXT => continue,
                CONTINUED_TO_NEXT => last_folder(folders.len()),
                i => u16::try_from(base + usize::from(i)).ok(),
            };
            files.push((f, folder));
        }
    }
    // With a cabinet missing, the last folder holds only the data before it.
    let cut_short = missing.as_ref().and_then(|_| last_folder(folders.len()));
    let mut members = Vec::with_capacity(files.len());
    for (f, folder) in files {
        let unresolved = match folder {
            None => Some(
                "it is continued from an earlier cabinet of its set (open the first \
                 cabinet of the set)"
                    .to_owned(),
            ),
            Some(i)
                if Some(i) == cut_short
                    && folders
                        .get(usize::from(i))
                        .is_some_and(|fo| f.start + f.size > fo.size) =>
            {
                missing.clone()
            }
            Some(_) => None,
        };
        let folder = folder.unwrap_or(f.folder);
        if unresolved.is_none() {
            let fo = folders
                .get(usize::from(folder))
                .ok_or_else(|| Error::corrupt(NAME, "file refers to a missing folder"))?;
            if f.start + f.size > fo.size {
                return Err(Error::corrupt(NAME, "file runs past the end of its folder"));
            }
        }
        if baler_core::ArchivePath::is_root(&f.name) {
            continue;
        }
        let mut m = Member::new(
            f.name,
            EntryKind::File,
            Meta {
                folder,
                start: f.start,
                split: unresolved,
            },
        );
        m.size = f.size;
        m.mtime = time::dos_parts(f.date, f.time);
        m.mode = Some(
            if f.attributes & 0x01 != 0 {
                0o444
            } else {
                0o644
            } | if f.attributes & 0x40 != 0 { 0o111 } else { 0 },
        );
        members.push(m);
    }
    // Folder order, then position in the folder, so each folder is one run.
    members.sort_by_key(|m| (m.meta.split.is_some(), m.meta.folder, m.meta.start));
    Ok(MemberIndex::new(Cab { folders, volumes }, members, src))
}

fn canonical(p: &Path) -> PathBuf {
    std::fs::canonicalize(p).unwrap_or_else(|_| p.to_path_buf())
}

/// The next cabinet of a set: the stored name (its last component; names are often
/// stored in upper case and the files renamed since) beside the current one, matched
/// exactly, else ignoring ASCII case.
fn sibling(dir: &Path, stored: &str) -> Option<PathBuf> {
    let name = stored.rsplit(['\\', '/']).next()?;
    if name.is_empty() || name == "." || name == ".." {
        return None;
    }
    let is_file = |p: &Path| std::fs::metadata(p).is_ok_and(|m| m.is_file());
    let exact = dir.join(name);
    if is_file(&exact) {
        return Some(exact);
    }
    std::fs::read_dir(dir)
        .ok()?
        .filter_map(std::result::Result::ok)
        .map(|e| e.path())
        .find(|p| {
            p.file_name()
                .and_then(|n| n.to_str())
                .is_some_and(|n| n.eq_ignore_ascii_case(name))
                && is_file(p)
        })
}

impl Cab {
    fn stream(&self, src: &BlobReader, folder: u16) -> Result<FolderStream<'_>> {
        let folder = &self.folders[usize::from(folder)];
        let mut sources = Vec::with_capacity(1 + self.volumes.len());
        sources.push(src.clone());
        sources.extend(self.volumes.iter().cloned());
        FolderStream::new(sources, folder)
    }

    /// How many cabinets the set opened with (1 for a lone cabinet).
    #[must_use]
    pub fn cabinets(&self) -> usize {
        1 + self.volumes.len()
    }

    fn check(member: &Member<Meta>) -> Result<()> {
        if let Some(why) = &member.meta.split {
            return Err(Error::Invalid(format!(
                "`{}` cannot be extracted: {why}",
                member.name
            )));
        }
        Ok(())
    }
}

impl Container for Cab {
    type Meta = Meta;

    fn method(&self, member: &Member<Meta>) -> Option<std::borrow::Cow<'static, str>> {
        let folder = self.folders.get(usize::from(member.meta.folder))?;
        Some(match folder.codec {
            Codec::Stored => "Stored".into(),
            Codec::Mszip => "MSZIP".into(),
            Codec::Quantum { .. } => "Quantum".into(),
            Codec::Lzx { .. } => "LZX".into(),
            Codec::Unsupported(m) => format!("Method {m}").into(),
        })
    }

    fn open<'a>(
        &'a self,
        src: &BlobReader,
        member: &'a Member<Meta>,
    ) -> Result<Box<dyn Read + Send + 'a>> {
        Self::check(member)?;
        let mut stream = self.stream(src, member.meta.folder)?;
        io::copy(&mut (&mut stream).take(member.meta.start), &mut io::sink())?;
        Ok(Box::new(Checked::new(stream, member.size, Sum::None, NAME)))
    }

    fn runs(&self, members: &[Member<Meta>]) -> Option<Vec<Range<usize>>> {
        let mut runs: Vec<Range<usize>> = Vec::new();
        for (i, m) in members.iter().enumerate() {
            match runs.last_mut() {
                Some(r)
                    if m.meta.split.is_none()
                        && members[r.start].meta.split.is_none()
                        && members[r.start].meta.folder == m.meta.folder =>
                {
                    r.end = i + 1;
                }
                _ => runs.push(i..i + 1),
            }
        }
        Some(runs)
    }

    fn visit_run(
        &self,
        src: &BlobReader,
        members: &[Member<Meta>],
        run: Range<usize>,
        visitor: &mut IndexVisitor<'_>,
    ) -> Result<()> {
        let first = &members[run.start];
        if first.meta.split.is_some() {
            for i in run {
                match baler_format_legacy::index::visit_one(self, src, &members[i], &mut |e, r| {
                    visitor(i, e, r)
                }) {
                    // Unsafe names are skipped; readers find them through `entry`.
                    Err(e) if e.is_unsafe_name() && members[i].entry().is_err() => {}
                    other => other?,
                }
            }
            return Ok(());
        }
        let mut stream = self.stream(src, first.meta.folder)?;
        let mut pos = 0u64;
        for i in run {
            let m = &members[i];
            let entry = match m.entry() {
                Ok(entry) => entry,
                // Unsafe names are skipped (the stream reads past them); readers find them
                // through `entry`.
                Err(e) if e.is_unsafe_name() => continue,
                Err(e) => return Err(e),
            };
            if m.meta.start < pos {
                // Overlapping files: decode this one on its own.
                let mut r = self.open(src, m)?;
                visitor(i, entry, &mut r)?;
                continue;
            }
            io::copy(&mut (&mut stream).take(m.meta.start - pos), &mut io::sink())?;
            let mut data = Checked::new((&mut stream).take(m.size), m.size, Sum::None, NAME);
            visitor(i, entry, &mut data)?;
            io::copy(&mut data, &mut io::sink())?;
            pos = m.meta.start + m.size;
        }
        Ok(())
    }
}

enum Decoder {
    Stored,
    Mszip(Box<Inflater<u8>>, Vec<u8>),
    Lzx {
        decoder: Box<compcol::lzx::Decoder>,
        input: Vec<u8>,
        at: usize,
        ended: bool,
    },
    Quantum {
        decoder: Box<compcol::quantum::Decoder>,
        input: Vec<u8>,
        at: usize,
    },
}

/// A folder's uncompressed bytes, decoded block by block.
struct FolderStream<'a> {
    /// The cabinets of the set, by `Record::volume`.
    sources: Vec<BlobReader>,
    folder: &'a Folder,
    next: usize,
    decoder: Decoder,
    buf: Vec<u8>,
    pos: usize,
    produced: u64,
}

fn bad(what: &str) -> Error {
    Error::corrupt(NAME, what)
}

impl<'a> FolderStream<'a> {
    fn new(sources: Vec<BlobReader>, folder: &'a Folder) -> Result<Self> {
        let mut s = Self {
            sources,
            folder,
            next: 0,
            decoder: Decoder::Stored,
            buf: Vec::new(),
            pos: 0,
            produced: 0,
        };
        s.decoder = match folder.codec {
            Codec::Stored => Decoder::Stored,
            Codec::Mszip => Decoder::Mszip(Box::new(Inflater::new(2 * FRAME)), Vec::new()),
            Codec::Lzx { window } => {
                use compcol::Decoder as _;
                // compcol's CAB mode takes the window size and folder length up front.
                let mut decoder = Box::new(compcol::lzx::Decoder::new());
                let mut header = [0u8; 5];
                header[0] = window;
                header[1..].copy_from_slice(&(folder.size as u32).to_le_bytes());
                let mut scratch = [0u8; 16];
                let (p, _) = decoder
                    .decode(&header, &mut scratch)
                    .map_err(|e| bad(&e.to_string()))?;
                if p.consumed != header.len() || p.written != 0 {
                    return Err(bad("LZX stream rejected its header"));
                }
                let input = s.all_payloads(false)?;
                Decoder::Lzx {
                    decoder,
                    input,
                    at: 0,
                    ended: false,
                }
            }
            Codec::Quantum { window } => {
                let decoder = Box::new(
                    compcol::quantum::Decoder::with_window_bits(u32::from(window))
                        .map_err(|e| bad(&e.to_string()))?,
                );
                Decoder::Quantum {
                    decoder,
                    input: s.all_payloads(true)?,
                    at: 0,
                }
            }
            Codec::Unsupported(t) => {
                return Err(Error::Unsupported(format!("CAB compression type {t:#06x}")));
            }
        };
        Ok(s)
    }

    /// Reads and verifies the next CFDATA block's payload. A block split between two
    /// cabinets of a set is stored as a piece with uncompressed size 0 at the end of one
    /// and the rest at the start of the next; the pieces are joined.
    fn record(&mut self) -> Result<Option<(Vec<u8>, usize)>> {
        let mut payload = Vec::new();
        loop {
            let Some(&r) = self.folder.records.get(self.next) else {
                return Ok((!payload.is_empty()).then_some((payload, 0)));
            };
            self.next += 1;
            let head_len = 8 + usize::from(r.reserve);
            let src = self
                .sources
                .get(usize::from(r.volume))
                .ok_or_else(|| bad("data block in a missing cabinet"))?;
            let block = read_at(src, r.offset, head_len + usize::from(r.packed), NAME)?;
            if r.checksum != 0 {
                let sum = cab_checksum(&block[4..head_len], cab_checksum(&block[head_len..], 0));
                if sum != r.checksum {
                    return Err(bad("data block checksum mismatch"));
                }
            }
            payload.extend_from_slice(&block[head_len..]);
            let continues = self
                .folder
                .records
                .get(self.next)
                .is_some_and(|n| n.volume != r.volume);
            if r.size != 0 || !continues {
                return Ok(Some((payload, usize::from(r.size))));
            }
        }
    }

    /// Every payload of the folder, verified (Quantum gets the `0xFF` frame sentinel that
    /// libmspack inserts after each block).
    fn all_payloads(&mut self, sentinel: bool) -> Result<Vec<u8>> {
        let mut all = Vec::new();
        while let Some((payload, _)) = self.record()? {
            all.extend_from_slice(&payload);
            if sentinel {
                all.push(0xff);
            }
        }
        Ok(all)
    }

    /// Produces the next piece of output into `buf`; empty at the end.
    #[allow(clippy::too_many_lines)]
    fn fill(&mut self) -> Result<()> {
        use compcol::{Decoder as _, Status};
        self.buf.clear();
        self.pos = 0;
        let left = self.folder.size - self.produced;
        match &mut self.decoder {
            Decoder::Stored => {
                if let Some((payload, size)) = self.record()? {
                    if payload.len() != size {
                        return Err(bad("stored block sizes differ"));
                    }
                    self.buf = payload;
                }
            }
            Decoder::Mszip(..) => {
                let Some((payload, size)) = self.record()? else {
                    return Ok(());
                };
                let Decoder::Mszip(inflater, history) = &mut self.decoder else {
                    unreachable!()
                };
                if payload.get(..2) != Some(b"CK".as_slice()) {
                    return Err(bad("MSZIP block lacks its CK signature"));
                }
                inflater.reset(history);
                let base = inflater.output().len();
                let mut bitpos = 0;
                let status = inflater
                    .inflate(&payload[2..], &mut bitpos, true)
                    .map_err(|e| bad(&e.to_string()))?;
                let out = &inflater.output()[base..];
                if status != InflateStatus::Done || out.len() != size {
                    return Err(bad("MSZIP block does not decode to its declared size"));
                }
                self.buf.extend_from_slice(out);
                history.extend_from_slice(out);
                if history.len() > FRAME {
                    history.drain(..history.len() - FRAME);
                }
            }
            Decoder::Lzx {
                decoder,
                input,
                at,
                ended,
            } => {
                if left == 0 || *ended {
                    return Ok(());
                }
                let cap = (left as usize).min(FRAME - (self.produced as usize % FRAME));
                self.buf.resize(cap, 0);
                let mut written = 0;
                let mut finishing = false;
                while written == 0 {
                    let (p, status) = if *at < input.len() && !finishing {
                        decoder.decode(&input[*at..], &mut self.buf[..cap])
                    } else {
                        decoder.finish(&mut self.buf[..cap])
                    }
                    .map_err(|e| {
                        bad(&format!(
                            "{e} at {} of {} produced {} finishing {finishing}",
                            *at,
                            input.len(),
                            self.produced
                        ))
                    })?;
                    *at += p.consumed;
                    written = p.written;
                    *ended = status == Status::StreamEnd;
                    if *ended {
                        break;
                    }
                    if p.consumed == 0 && p.written == 0 {
                        if *at >= input.len() && !finishing {
                            finishing = true;
                            continue;
                        }
                        return Err(bad(&format!(
                            "LZX stream ended early at {} of {}, produced {}",
                            *at,
                            input.len(),
                            self.produced
                        )));
                    }
                }
                self.buf.truncate(written);
                let done = self.produced + written as u64;
                if !*ended
                    && done < self.folder.size
                    && done.is_multiple_of(FRAME as u64)
                    && written > 0
                {
                    *at += decoder
                        .align_cab_frame(input.get(*at..).unwrap_or_default())
                        .map_err(|e| bad(&e.to_string()))?;
                }
            }
            Decoder::Quantum { decoder, input, at } => {
                if left == 0 {
                    return Ok(());
                }
                let cap = (left as usize).min(FRAME);
                self.buf.resize(cap, 0);
                let (p, _) = decoder
                    .decode(&input[*at..], &mut self.buf)
                    .map_err(|e| bad(&e.to_string()))?;
                *at += p.consumed;
                if p.written == 0 {
                    return Err(bad("Quantum stream ended early"));
                }
                self.buf.truncate(p.written);
            }
        }
        self.produced += self.buf.len() as u64;
        if self.produced > self.folder.size {
            return Err(bad("folder decodes past its declared size"));
        }
        Ok(())
    }
}

impl Read for FolderStream<'_> {
    fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
        if self.pos == self.buf.len() {
            self.fill()?;
        }
        let n = out.len().min(self.buf.len() - self.pos);
        out[..n].copy_from_slice(&self.buf[self.pos..self.pos + n]);
        self.pos += n;
        Ok(n)
    }
}
