//! Salvaging damaged archives without recovery data (`baler salvage`): whatever can still be
//! read is extracted, and what is lost is reported entry by entry.
//!
//! - A zip whose central directory is damaged or missing is read from its local headers,
//!   found by scanning the file: stored, deflate, bzip2 and zstd members, each checked
//!   against its CRC-32 (from the local header, or the data descriptor after the data).
//! - A cut-off or damaged compressed tarball (`.tar.gz`, `.tar.zst`, `.tar.xz` ...) is
//!   decoded as far as the data goes; every complete entry before the damage comes out,
//!   and the entry cut short is named.
//!
//! Every entry is read in full (in memory, spilling to a temporary file when large) and
//! checked before it is handed on, so a damaged entry never leaves a half-written file and
//! never stops the ones after it. Extraction itself is the normal one: names are checked and
//! unsafe ones refused as always. A 7z whose header is lost cannot be salvaged this way (its
//! index of where the files are is at the end), and is refused with that explanation.

use std::{
    io::{self, BufRead, BufReader, Read},
    path::Path,
    sync::{Arc, Mutex},
};

use baler_core::{
    ArchivePath, Entry, EntryKind, Error, Format, Progress, Result, StreamArchive, Visitor,
    format::SNIFF_LEN,
    io::{Blob, peek},
    text::Charset,
};

use crate::{
    Destination, Engine, ExtractOptions, Extracted,
    extract::{ExtractJob, archive_name},
    open::{Content, Opened, codec},
    walk::Mount,
};

/// Entries larger than this are spilled to a temporary file while they are checked.
const MEM_LIMIT: usize = 64 << 20;
/// How many compression layers are peeled before giving up.
const MAX_LAYERS: usize = 4;
/// Deflate expands by at most about 1032:1; nothing is decoded past that.
const MAX_RATIO: u64 = 1032;

/// What a salvage got out, and what it could not.
#[derive(Debug)]
pub struct Salvaged {
    pub extracted: Extracted,
    /// Entries handed on to extraction (complete and checked).
    pub recovered: usize,
    /// One line per entry or stretch that was lost, with the reason.
    pub lost: Vec<String>,
}

type Lost = Arc<Mutex<Vec<String>>>;

fn note(lost: &Lost, line: String) {
    lost.lock().expect("lost").push(line);
}

impl Engine {
    /// Extracts what can still be read from the damaged archive at `archive`.
    pub fn salvage(
        &self,
        archive: &Path,
        dest: &Destination,
        opts: ExtractOptions,
        progress: &Arc<dyn Progress>,
    ) -> Result<Salvaged> {
        let run = || {
            let blob = Blob::from_file(std::fs::File::open(archive)?)?;
            let lost: Lost = Arc::default();
            let recovered = Arc::new(Mutex::new(0usize));
            let (layers, content): (Vec<Format>, Box<dyn StreamArchive>) =
                salvageable(&blob, &lost, &recovered)?;
            let name = archive_name(archive);
            let mount = Mount::top(name, 0, &layers)?;
            let job = ExtractJob {
                name,
                opts,
                progress,
                select: None,
                count_output: false,
                zone: None,
            };
            let opened = Opened {
                layers,
                content: Content::Stream(content),
            };
            let extracted = self.extract_opened(opened, &mount, dest, &job)?;
            let recovered = *recovered.lock().expect("recovered");
            let lost = std::mem::take(&mut *lost.lock().expect("lost"));
            Ok(Salvaged {
                extracted,
                recovered,
                lost,
            })
        };
        self.cancel.outcome(run())
    }
}

/// Picks the way to salvage `blob`: the layers found and the entries.
fn salvageable(
    blob: &Blob,
    lost: &Lost,
    recovered: &Arc<Mutex<usize>>,
) -> Result<(Vec<Format>, Box<dyn StreamArchive>)> {
    let mut head = vec![0u8; SNIFF_LEN.min(blob.len() as usize)];
    blob.read_exact_at(&mut head, 0)?;
    match Format::sniff(&head) {
        Some(Format::Zip) | None if find(blob, 0, LOCAL).is_some() => {
            return Ok((
                vec![Format::Zip],
                Box::new(ZipSalvage {
                    blob: blob.clone(),
                    len: blob.len(),
                    lost: Arc::clone(lost),
                    recovered: Arc::clone(recovered),
                }),
            ));
        }
        Some(Format::SevenZ) => {
            return Err(Error::Unsupported(
                "salvaging 7z archives: a 7z keeps the index of its files at the end, and \
                 without it there is nothing to scan for"
                    .into(),
            ));
        }
        _ => {}
    }
    // Compression layers around a tar.
    let mut layers = Vec::new();
    let mut input: Box<dyn BufRead + Send> = Box::new(BufReader::new(blob.reader()));
    loop {
        let (head, back) = peek(input, SNIFF_LEN)?;
        input = back;
        let format = Format::sniff(&head);
        match format.and_then(|f| codec(f).map(|c| (f, c))) {
            Some((f, c)) if layers.len() < MAX_LAYERS => {
                layers.insert(0, f);
                let decoded = c.decoder(input)?;
                input = Box::new(BufReader::new(Tolerant {
                    inner: decoded,
                    read: 0,
                    format: f,
                    lost: Arc::clone(lost),
                    done: false,
                }));
            }
            _ => {
                // Inside a compression layer that broke before giving anything (xz decodes
                // whole blocks): nothing before the damage, which the layer has noted.
                let nothing = !layers.is_empty() && head.is_empty();
                if format == Some(Format::Tar) || is_tar(&head) || nothing {
                    layers.insert(0, Format::Tar);
                    return Ok((
                        layers,
                        Box::new(TarSalvage {
                            input,
                            lost: Arc::clone(lost),
                            recovered: Arc::clone(recovered),
                        }),
                    ));
                }
                return Err(Error::Unsupported(
                    "salvaging this kind of file: baler salvages zip archives and \
                     (compressed) tar archives"
                        .into(),
                ));
            }
        }
    }
}

/// A tar header: its checksum adds up.
fn is_tar(head: &[u8]) -> bool {
    if head.len() < 512 {
        return false;
    }
    let field = String::from_utf8_lossy(&head[148..156]);
    let Ok(want) = u32::from_str_radix(field.trim_matches(|c: char| c == ' ' || c == '\0'), 8)
    else {
        return false;
    };
    let sum: u32 = head[..512]
        .iter()
        .enumerate()
        .map(|(i, &b)| {
            if (148..156).contains(&i) {
                32
            } else {
                u32::from(b)
            }
        })
        .sum();
    sum == want
}

/// Decoded data that ends, instead of failing, where it is damaged or cut off (noting
/// where).
struct Tolerant {
    inner: Box<dyn Read + Send>,
    read: u64,
    format: Format,
    lost: Lost,
    done: bool,
}

impl Read for Tolerant {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if self.done {
            return Ok(0);
        }
        match self.inner.read(buf) {
            Ok(n) => {
                self.read += n as u64;
                Ok(n)
            }
            Err(e) => {
                self.done = true;
                note(
                    &self.lost,
                    format!(
                        "the {} data is damaged or cut off after {} decoded bytes ({e}); \
                         everything after that is lost",
                        self.format, self.read
                    ),
                );
                Ok(0)
            }
        }
    }
}

/// Reads `data` in full; `None` when it fails or is shorter than `size`.
fn take_whole(data: &mut dyn Read, size: Option<u64>) -> Option<Blob> {
    let blob = Blob::spill(data, MEM_LIMIT).ok()?;
    size.is_none_or(|s| s == blob.len()).then_some(blob)
}

struct TarSalvage {
    input: Box<dyn BufRead + Send>,
    lost: Lost,
    recovered: Arc<Mutex<usize>>,
}

impl StreamArchive for TarSalvage {
    fn visit(self: Box<Self>, visitor: &mut Visitor<'_>) -> Result<()> {
        let Self {
            input,
            lost,
            recovered,
        } = *self;
        let tar: Box<dyn StreamArchive> = Box::new(baler_format_tar::TarReader::new(input));
        let mut cut = false;
        let mut outer_error = None;
        let result = tar.visit(&mut |entry, data| {
            if cut {
                return Ok(());
            }
            let size = (entry.kind == EntryKind::File).then_some(entry.size);
            let Some(blob) = take_whole(data, size) else {
                note(&lost, format!("`{}`: cut short", entry.path));
                cut = true;
                return Ok(());
            };
            *recovered.lock().expect("recovered") += 1;
            if let Err(e) = visitor(entry, &mut blob.reader()) {
                // A failure writing out (disk full, cancelled) is not damage.
                outer_error = Some(e);
                return Err(Error::Cancelled);
            }
            Ok(())
        });
        if let Some(e) = outer_error {
            return Err(e);
        }
        // After an entry cut short, the end of the data is already explained.
        if let (Err(e), false) = (result, cut) {
            note(
                &lost,
                format!("the tar data ends in a damaged header ({e})"),
            );
        }
        Ok(())
    }
}

const LOCAL: [u8; 4] = *b"PK\x03\x04";
const DESCRIPTOR: [u8; 4] = *b"PK\x07\x08";

/// The first `sig` at or after `from`.
fn find(blob: &Blob, from: u64, sig: [u8; 4]) -> Option<u64> {
    let mut at = from;
    let chunk = 1u64 << 20;
    while at + 4 <= blob.len() {
        let len = (blob.len() - at).min(chunk) as usize;
        let mut buf = vec![0u8; len];
        blob.read_exact_at(&mut buf, at).ok()?;
        if let Some(i) = buf.windows(4).position(|w| w == sig) {
            return Some(at + i as u64);
        }
        if len < 4 || at + len as u64 >= blob.len() {
            return None;
        }
        at += len as u64 - 3;
    }
    None
}

struct ZipSalvage {
    blob: Blob,
    len: u64,
    lost: Lost,
    recovered: Arc<Mutex<usize>>,
}

/// One local header.
struct Local {
    name: String,
    flags: u16,
    method: u16,
    dos: u32,
    crc: u32,
    packed: u64,
    size: u64,
    data: u64,
}

fn le16(b: &[u8], at: usize) -> u16 {
    u16::from_le_bytes([b[at], b[at + 1]])
}

fn le32(b: &[u8], at: usize) -> u32 {
    u32::from_le_bytes(b[at..at + 4].try_into().expect("4 bytes"))
}

fn le64(b: &[u8], at: usize) -> u64 {
    u64::from_le_bytes(b[at..at + 8].try_into().expect("8 bytes"))
}

impl ZipSalvage {
    fn blob(&self) -> Blob {
        self.blob.clone()
    }

    fn local(&self, at: u64) -> Option<Local> {
        let blob = self.blob();
        let mut h = [0u8; 30];
        blob.read_exact_at(&mut h, at).ok()?;
        let name_len = u64::from(le16(&h, 26));
        let extra_len = u64::from(le16(&h, 28));
        let mut rest = vec![0u8; (name_len + extra_len) as usize];
        blob.read_exact_at(&mut rest, at + 30).ok()?;
        let (raw_name, extra) = rest.split_at(name_len as usize);
        let flags = le16(&h, 6);
        let name = if flags & (1 << 11) != 0 {
            String::from_utf8_lossy(raw_name).into_owned()
        } else {
            std::str::from_utf8(raw_name).map_or_else(
                |_| Charset::CP437.decode(raw_name).into_owned(),
                str::to_owned,
            )
        };
        let (mut packed, mut size) = (u64::from(le32(&h, 18)), u64::from(le32(&h, 22)));
        // Zip64 sizes.
        let mut i = 0;
        while i + 4 <= extra.len() {
            let (id, n) = (le16(extra, i), usize::from(le16(extra, i + 2)));
            if id == 1 && n >= 16 && i + 4 + 16 <= extra.len() {
                size = le64(extra, i + 4);
                packed = le64(extra, i + 12);
            }
            i += 4 + n;
        }
        let data = at + 30 + name_len + extra_len;
        (data <= self.len).then_some(Local {
            name,
            flags,
            method: le16(&h, 8),
            dos: le32(&h, 10),
            crc: le32(&h, 14),
            packed,
            size,
            data,
        })
    }

    /// For a member with a data descriptor: where its data ends, and the descriptor's CRC
    /// and size, found by the stored size that matches the distance.
    fn descriptor(&self, data: u64) -> Option<(u64, u32, u64)> {
        let blob = self.blob();
        let mut at = data;
        while let Some(pos) = find(&blob, at, DESCRIPTOR) {
            let mut d = [0u8; 16];
            if blob.read_exact_at(&mut d, pos).is_ok() && u64::from(le32(&d, 8)) == pos - data {
                return Some((pos, le32(&d, 4), u64::from(le32(&d, 12))));
            }
            at = pos + 1;
        }
        None
    }

    /// The member's data, decoded and checked; the reason when it cannot be.
    fn member(&self, l: &Local) -> std::result::Result<(Blob, u64), String> {
        if l.flags & 1 != 0 {
            return Err("encrypted".into());
        }
        let streams = l.flags & 8 != 0;
        let (end, crc, size) = if streams {
            match self.descriptor(l.data) {
                Some((end, crc, size)) => (end, crc, Some(size)),
                // A deflate stream ends by itself; check what it decodes to.
                None if l.method == 8 => (self.len, 0, None),
                None => return Err("its data descriptor was not found".into()),
            }
        } else {
            let end = l.data.checked_add(l.packed).filter(|&e| e <= self.len);
            let Some(end) = end else {
                return Err(format!(
                    "cut short ({} of {} bytes)",
                    self.len - l.data,
                    l.packed
                ));
            };
            (end, l.crc, Some(l.size))
        };
        let raw = baler_format_legacy::index::section(&self.blob.reader(), l.data, end - l.data)
            .map_err(|e| e.to_string())?;
        let limit = (end - l.data).saturating_mul(MAX_RATIO).max(1 << 20);
        let mut decoded: Box<dyn Read> = match l.method {
            0 => Box::new(raw),
            8 => Box::new(baler_codec_deflate::InflateReader::new(
                BufReader::new(raw),
                size,
            )),
            12 => baler_codec_bzip2::Bzip2
                .decoder(Box::new(BufReader::new(raw)))
                .map_err(|e| e.to_string())?,
            93 => baler_codec_zstd::Zstd
                .decoder(Box::new(BufReader::new(raw)))
                .map_err(|e| e.to_string())?,
            m => return Err(format!("compression method {m} cannot be salvaged")),
        };
        let mut hasher = Crc(crc32fast::Hasher::new(), &mut *decoded);
        let blob = Blob::spill((&mut hasher).take(limit), MEM_LIMIT)
            .map_err(|e| format!("damaged ({e})"))?;
        let got = hasher.0.finalize();
        if size.is_some_and(|s| s != blob.len()) {
            return Err(format!(
                "damaged (decodes to {} bytes, not {})",
                blob.len(),
                size.unwrap_or(0)
            ));
        }
        // Without a descriptor's CRC the deflate stream's own end is the only check.
        if (crc != 0 || size.is_some()) && got != crc {
            return Err("damaged (CRC-32 mismatch)".into());
        }
        Ok((blob, end))
    }
}

/// Hashes what it reads.
struct Crc<'a>(crc32fast::Hasher, &'a mut dyn Read);

impl Read for Crc<'_> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let n = self.1.read(buf)?;
        self.0.update(&buf[..n]);
        Ok(n)
    }
}

use baler_core::Codec as _;

impl StreamArchive for ZipSalvage {
    fn visit(self: Box<Self>, visitor: &mut Visitor<'_>) -> Result<()> {
        let blob = self.blob();
        let mut at = 0u64;
        while let Some(pos) = find(&blob, at, LOCAL) {
            let Some(l) = self.local(pos) else {
                at = pos + 1;
                continue;
            };
            let dir = l.name.ends_with('/') || l.name.ends_with('\\');
            let Ok(path) = ArchivePath::new(l.name.trim_end_matches(['/', '\\'])) else {
                note(&self.lost, format!("`{}`: an unusable name", l.name));
                at = l.data;
                continue;
            };
            let mtime = baler_format_legacy::time::dos(l.dos);
            if dir {
                let mut e = Entry::new(path, EntryKind::Dir);
                e.mtime = mtime;
                *self.recovered.lock().expect("recovered") += 1;
                visitor(e, &mut io::empty())?;
                at = l.data;
                continue;
            }
            match self.member(&l) {
                Ok((data, end)) => {
                    let mut e = Entry::new(path, EntryKind::File);
                    e.size = data.len();
                    e.mtime = mtime;
                    *self.recovered.lock().expect("recovered") += 1;
                    visitor(e, &mut data.reader())?;
                    at = end.max(pos + 1);
                }
                Err(why) => {
                    note(&self.lost, format!("`{}`: {why}", l.name));
                    at = pos + 1;
                }
            }
        }
        if *self.recovered.lock().expect("recovered") == 0
            && self.lost.lock().expect("lost").is_empty()
        {
            return Err(Error::corrupt("zip", "no readable members"));
        }
        Ok(())
    }
}
