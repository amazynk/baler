//! Zip reading and writing for baler.
//!
//! Reading (via the `zip` crate) shares one parsed central directory across threads, each with
//! its own positional handle, so entries decompress in parallel. Writing is our own: small
//! entries are compressed many at a time, large ones are split into parallel deflate chunks.
//! Editing copies untouched entries raw ([`RawZip`], [`ZipOut::copy_raw`]).
//!
//! Deflated and Zstandard entries are decoded by our own codecs from their raw bytes, as are
//! encrypted stored ones; `ZipCrypto` and `WinZip` AES are decrypted by `crypt`. Other methods
//! go through the zip crate. Modification times come from the UTC extra fields when present, else from the
//! DOS fields read as local time.

mod audit;
mod crypt;
mod names;
mod raw;
mod span;
mod write;

use std::{
    io::{self, BufReader, Read, Seek, SeekFrom},
    sync::{Arc, Mutex},
    time::{Duration, SystemTime, UNIX_EPOCH},
};

pub use audit::audit;
use baler_codec_deflate::{Framing, InflateReader, ParallelInflate};
use baler_core::{
    ArchiveInfo, ArchivePath, Entry, EntryDetails, EntryKind, Error, IndexedArchive, IndexedCursor,
    Result, Visitor,
    io::BlobReader,
    text::Charset,
    time::{self, Civil},
};
pub use raw::{RawEntry, RawZip};
pub use span::{MIN_VOLUME, join as join_volumes, split as split_volumes, volume_paths};
pub use write::ZipOut;
use zip::{
    CompressionMethod, ExtraField, ZipArchive,
    read::{HasZipMetadata, ZipFile},
    result::ZipError,
};

use crate::crypt::{Encryption, ZipCryptoReader};

/// Entries at least this large are decoded with every core.
const PARALLEL_ENTRY: u64 = 16 << 20;
/// Longest symlink target read from a Zstandard entry.
const MAX_LINK: u64 = 64 << 10;

/// Local headers looked up at once for listing, and the most read in one go for them.
const PRIME_ENTRIES: usize = 256;
const PRIME_SPAN: u64 = 1 << 20;
/// Headers this close together share a read.
const PRIME_GAP: u64 = 16 << 10;
/// Extraction reads up to this many small entries, headers and data, in one go.
const WINDOW_ENTRIES: usize = 16;
const WINDOW_SPAN: u64 = 512 << 10;
/// Entries packed this small have their data in an extraction window.
const WINDOW_DATA: u64 = 256 << 10;
/// Room for a local header's name and extra field.
const LOCAL_SLACK: u64 = 1 << 10;

/// Reads the local headers of entries from `first` on through `reader`, with one read per
/// run of nearby headers instead of one each, and records where each entry's data starts.
/// The zip crate then has nothing left to read before an entry's data, and listing reads
/// local headers in a handful of large reads. With `window`, reads only the first run (of at
/// most that many entries), including the data of its small entries, and leaves it in
/// `reader` for extraction. Headers that are unreadable or lack their signature are left for
/// the zip crate to report as before. Returns the index after the last entry covered.
fn prime(
    archive: &ZipArchive<BlobReader>,
    reader: &mut BlobReader,
    first: usize,
    window: Option<usize>,
) -> usize {
    let (max_entries, max_span) = match window {
        Some(entries) => (entries, WINDOW_SPAN),
        None => (PRIME_ENTRIES, PRIME_SPAN),
    };
    let window = window.is_some();
    let last = archive.len().min(first + max_entries);
    let mut i = first;
    while i < last {
        // One run: entries in order on disk, each close to the end of the one before.
        let start = header_start(archive, i);
        let (mut end, mut j) = (start, i);
        while j < last {
            let Ok(file) = archive.by_index_data(j) else {
                break;
            };
            let data = file.get_metadata();
            let at = data.header_start;
            let mut need = at.saturating_add(30);
            if window && data.compressed_size <= WINDOW_DATA {
                need = need
                    .saturating_add(file.name_raw().len() as u64 + LOCAL_SLACK)
                    .saturating_add(data.compressed_size);
            }
            if j > i && (at < start || at > end + PRIME_GAP || need - start > max_span) {
                break;
            }
            end = end.max(need);
            j += 1;
        }
        let j = j.max(i + 1);
        if reader
            .prefetch(start, usize::try_from(end - start).unwrap_or(0))
            .is_err()
        {
            return j;
        }
        for k in i..j {
            let Ok(file) = archive.by_index_data(k) else {
                continue;
            };
            let data = file.get_metadata();
            if data.data_start.get().is_some() {
                continue;
            }
            let mut fixed = [0u8; 30];
            let read = reader
                .seek(SeekFrom::Start(data.header_start))
                .and_then(|_| reader.read_exact(&mut fixed));
            if read.is_err() || raw::u32_at(&fixed, 0) != 0x0403_4b50 {
                continue;
            }
            // As the zip crate computes it.
            let lengths = u64::from(raw::u16_at(&fixed, 26)) + u64::from(raw::u16_at(&fixed, 28));
            if let Some(start) = data.header_start.checked_add(30 + lengths) {
                let _ = data.data_start.set(start);
            }
        }
        i = j;
        if window {
            break;
        }
    }
    i
}

fn header_start(archive: &ZipArchive<BlobReader>, index: usize) -> u64 {
    archive
        .by_index_data(index)
        .map_or(0, |f| f.get_metadata().header_start)
}

/// The entries whose local header lies inside the span of another entry (its header and
/// data, at least 30 bytes plus the compressed size the central directory records). No
/// writer produces these; a zip bomb does, letting many entries share one highly
/// compressed kernel so a small file expands without limit while every CRC still checks
/// (David Fifield's "better zip bomb"). As Info-ZIP's `unzip` does, their data is refused.
fn overlapping(archive: &ZipArchive<BlobReader>) -> Arc<[usize]> {
    let mut spans: Vec<(u64, u64, usize)> = (0..archive.len())
        .filter_map(|i| {
            let file = archive.by_index_data(i).ok()?;
            let start = file.get_metadata().header_start;
            let end = start
                .saturating_add(30)
                .saturating_add(file.compressed_size());
            Some((start, end, i))
        })
        .collect();
    spans.sort_unstable();
    let mut covered = 0;
    let mut found = Vec::new();
    for (start, end, i) in spans {
        if start < covered {
            found.push(i);
        }
        covered = covered.max(end);
    }
    found.sort_unstable();
    found.into()
}

fn data_start(archive: &ZipArchive<BlobReader>, index: usize) -> Option<u64> {
    let file = archive.by_index_data(index).ok()?;
    file.get_metadata().data_start.get().copied()
}

pub struct ZipIndex {
    archive: ZipArchive<BlobReader>,
    /// The reader metadata lookups use when free: walking entries in order, each local
    /// header then comes out of the same read-ahead instead of a read of its own.
    meta: Mutex<ZipArchive<BlobReader>>,
    /// For reading large entries' raw data on worker threads.
    source: BlobReader,
    /// Reads local headers in batches for metadata lookups (see [`prime`]).
    headers: Mutex<BlobReader>,
    password: Option<Arc<[u8]>>,
    /// For names stored without the UTF-8 flag.
    charset: Option<Charset>,
    comment: Option<String>,
    /// Entries whose data is refused (see [`overlapping`]).
    overlapping: Arc<[usize]>,
}

impl ZipIndex {
    pub fn open(file: BlobReader, password: Option<&[u8]>) -> Result<Self> {
        Self::open_with(file, password, None)
    }

    /// Like [`ZipIndex::open`], decoding names stored without the UTF-8 flag with
    /// `charset` instead of a detected one.
    pub fn open_with(
        file: BlobReader,
        password: Option<&[u8]>,
        charset: Option<Charset>,
    ) -> Result<Self> {
        let archive = ZipArchive::new(file.clone()).map_err(zip_err)?;
        let entries: Vec<_> = (0..archive.len())
            .filter_map(|i| archive.by_index_data(i).ok())
            .collect();
        let detected = names::choose(
            entries.iter().map(|e| names::Stored {
                name: e.name_raw(),
                flags: e.flags().as_u16(),
                made_by: u16::from(e.system() as u8) << 8,
            }),
            charset,
        );
        drop(entries);
        let raw = archive.comment();
        let comment = (!raw.is_empty()).then(|| match std::str::from_utf8(raw) {
            Ok(text) if charset.is_none() => text.to_owned(),
            _ => names::decode(raw, 0, detected.or(charset)).into_owned(),
        });
        let overlapping = overlapping(&archive);
        Ok(Self {
            headers: Mutex::new(file.clone()),
            source: file,
            meta: Mutex::new(archive.clone()),
            archive,
            password: password.map(Arc::from),
            charset: detected,
            comment,
            overlapping,
        })
    }
}

impl ZipIndex {
    /// Runs `f` on the shared metadata reader, or on a fresh clone while another thread
    /// holds it. Entry `index`'s local header, and those of the entries after it, are read
    /// first, in as few reads as their offsets allow.
    fn with_meta<T>(
        &self,
        index: usize,
        f: impl FnOnce(&mut ZipArchive<BlobReader>) -> Result<T>,
    ) -> Result<T> {
        if data_start(&self.archive, index).is_none()
            && let Ok(mut headers) = self.headers.try_lock()
        {
            prime(&self.archive, &mut headers, index, None);
        }
        match self.meta.try_lock() {
            Ok(mut archive) => f(&mut archive),
            Err(_) => f(&mut self.archive.clone()),
        }
    }

    fn details_of(&self, archive: &mut ZipArchive<BlobReader>, index: usize) -> EntryDetails {
        let Ok(file) = archive.by_index_raw(index) else {
            return EntryDetails::default();
        };
        let raw = Some(name_of(&file, self.charset).into_owned());
        let renamed = raw.as_deref().is_some_and(|raw| {
            ArchivePath::new(raw).map_or(true, |p| p.as_str() != raw.trim_end_matches('/'))
        });
        let encrypted = file.encrypted();
        EntryDetails {
            packed: Some(file.compressed_size()),
            // AE-2 stores no CRC-32 (the field is 0); the HMAC checks the data instead.
            crc32: (aes_version(&file) != Some(2)).then(|| file.crc32()),
            encrypted,
            method: (!file.is_dir()).then(|| method_name(file.compression())),
            encryption: encrypted.then(|| encryption_name(&file)),
            raw_name: raw.filter(|_| renamed),
        }
    }
}

impl IndexedArchive for ZipIndex {
    fn len(&self) -> usize {
        self.archive.len()
    }

    fn entry(&self, index: usize) -> Result<Entry> {
        let (entry, is_link) = self.with_meta(index, |archive| {
            let file = archive.by_index_raw(index).map_err(zip_err)?;
            Ok((metadata(&file, self.charset)?, file.is_symlink()))
        })?;
        if is_link {
            // Targets are stored as (possibly compressed) contents.
            let mut cursor = ZipCursor::new(self);
            let mut found = entry;
            cursor.visit(index, &mut |e, _| {
                found = e;
                Ok(())
            })?;
            return Ok(found);
        }
        Ok(entry)
    }

    fn details(&self, index: usize) -> EntryDetails {
        self.with_meta(index, |archive| Ok(self.details_of(archive, index)))
            .unwrap_or_default()
    }

    fn comment(&self, index: usize) -> Option<String> {
        let file = self.archive.by_index_data(index).ok()?;
        let comment = file.comment();
        if comment.is_empty() {
            return None;
        }
        let flags = file.flags().as_u16();
        // The zip crate decoded an unflagged comment as CP437; decode it like the names.
        Some(match self.charset {
            Some(charset) if flags & names::UTF8_FLAG == 0 && charset != Charset::CP437 => {
                Charset::CP437.encode(comment).map_or_else(
                    || comment.to_owned(),
                    |raw| charset.decode(&raw).into_owned(),
                )
            }
            _ => comment.to_owned(),
        })
    }

    fn info(&self) -> ArchiveInfo {
        ArchiveInfo {
            comment: self.comment.clone(),
            name_charset: self.charset,
        }
    }

    fn cursor(&self) -> Result<Box<dyn IndexedCursor + '_>> {
        Ok(Box::new(ZipCursor::new(self)))
    }
}

impl std::fmt::Debug for ZipIndex {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ZipIndex")
            .field("entries", &self.archive.len())
            .finish_non_exhaustive()
    }
}

struct ZipCursor {
    archive: ZipArchive<BlobReader>,
    /// Reads ahead over small entries (see [`prime`]); cloned for large ones.
    source: BlobReader,
    password: Option<Arc<[u8]>>,
    charset: Option<Charset>,
    overlapping: Arc<[usize]>,
    /// The index a sequential walk visits next, and how many entries to read ahead: it
    /// doubles while visits stay sequential, so a cursor given only a few entries reads
    /// little more than it needs.
    next: usize,
    ahead: usize,
}

impl ZipCursor {
    fn new(index: &ZipIndex) -> Self {
        Self {
            archive: index.archive.clone(),
            source: index.source.clone(),
            password: index.password.clone(),
            charset: index.charset,
            overlapping: index.overlapping.clone(),
            next: usize::MAX,
            ahead: 1,
        }
    }
}

impl IndexedCursor for ZipCursor {
    fn visit(&mut self, index: usize, visitor: &mut Visitor<'_>) -> Result<()> {
        self.ahead = if index == self.next {
            (self.ahead * 2).min(WINDOW_ENTRIES)
        } else {
            1
        };
        self.next = index + 1;
        if index < self.archive.len()
            && (data_start(&self.archive, index).is_none()
                || !self.source.holds(header_start(&self.archive, index), 30))
        {
            // This entry and the small ones after it, headers and data, in one read.
            prime(&self.archive, &mut self.source, index, Some(self.ahead));
        }
        let raw = self.archive.by_index_raw(index).map_err(zip_err)?;
        if raw.compressed_size() > 0 && self.overlapping.binary_search(&index).is_ok() {
            return Err(Error::corrupt(
                "zip",
                format!(
                    "`{}` shares its data with another entry (a zip bomb?); refused",
                    name_of(&raw, self.charset)
                ),
            ));
        }
        let method = raw.compression();
        if is_zstd(method)
            || (raw.encrypted()
                && matches!(
                    method,
                    CompressionMethod::Stored | CompressionMethod::Deflated
                ))
        {
            // The zip crate's Zstandard support links C code, and we decrypt ourselves so
            // Zstandard, `ZipCrypto` entries with odd DOS times and big entries all work.
            drop(raw);
            return self.visit_raw(index, visitor);
        }
        let plain = matches!(
            method,
            CompressionMethod::Deflated | CompressionMethod::Stored
        ) && !raw.encrypted()
            && !raw.is_symlink();
        if let (true, Some(start)) = (plain, raw.data_start()) {
            // Our inflater is faster than the zip crate's; check the CRC ourselves. Small
            // entries come out of the read-ahead `prime` filled.
            let entry = metadata(&raw, self.charset)?;
            let (crc, size, packed) = (raw.crc32(), raw.size(), raw.compressed_size());
            drop(raw);
            self.source.seek(SeekFrom::Start(start))?;
            let data = (&mut self.source).take(packed);
            if method == CompressionMethod::Stored {
                return visitor(entry, &mut Checked::new(data, Some(crc), size));
            }
            if size < PARALLEL_ENTRY {
                let inflate = InflateReader::new(data, Some(size));
                return visitor(entry, &mut Checked::new(inflate, Some(crc), size));
            }
            // Big entries decode on all cores, like a single gzip stream.
            let mut src = self.source.clone();
            src.seek(SeekFrom::Start(start))?;
            let inner = ParallelInflate::spawn(
                Box::new(BufReader::with_capacity(1 << 20, src.take(packed))),
                threads(),
                Framing::Raw,
            );
            return visitor(entry, &mut Checked::new(inner, Some(crc), size));
        }
        let shown = format!("`{}`", name_of(&raw, self.charset));
        drop(raw);
        let mut file = match &self.password {
            Some(pw) => self.archive.by_index_decrypt(index, pw),
            None => self.archive.by_index(index),
        }
        .map_err(|e| match zip_err(e) {
            Error::PasswordRequired { .. } => Error::password_required(&shown),
            Error::WrongPassword { or_corrupt, .. } => Error::WrongPassword {
                what: shown.clone(),
                or_corrupt,
            },
            other => other,
        })?;
        let mut entry = metadata(&file, self.charset)?;
        if file.is_symlink() {
            let mut target = String::new();
            file.read_to_string(&mut target)?;
            entry.kind = EntryKind::Symlink(target);
            entry.size = 0;
            return visitor(entry, &mut io::empty());
        }
        visitor(entry, &mut file)
    }
}

/// The display name of a compression method.
#[allow(deprecated)] // `to_u16` is the only way to name every method by number
fn method_name(method: CompressionMethod) -> std::borrow::Cow<'static, str> {
    match method.to_u16() {
        0 => "Stored".into(),
        1 => "Shrink".into(),
        2..=5 => "Reduce".into(),
        6 => "Implode".into(),
        8 => "Deflate".into(),
        9 => "Deflate64".into(),
        12 => "BZip2".into(),
        14 => "LZMA".into(),
        20 | 93 => "Zstandard".into(),
        95 => "XZ".into(),
        98 => "PPMd".into(),
        m => format!("Method {m}").into(),
    }
}

/// How an encrypted entry is encrypted: `WinZip` AES (with its key size) or `ZipCrypto`.
/// The `WinZip` AES version (1 for AE-1, 2 for AE-2) of an AES entry.
fn aes_version<R: Read>(file: &ZipFile<'_, R>) -> Option<u16> {
    file.extra_data_fields().find_map(|field| match field {
        ExtraField::AeXEncryption(aes) => {
            // Serialised as id, size, version, vendor, strength, method.
            let mut raw = Vec::new();
            aes.write(&mut raw).ok()?;
            Some(u16::from_le_bytes([*raw.get(4)?, *raw.get(5)?]))
        }
        _ => None,
    })
}

fn encryption_name<R: Read>(file: &ZipFile<'_, R>) -> &'static str {
    for field in file.extra_data_fields() {
        if let ExtraField::AeXEncryption(aes) = field {
            // The field's fields are private; its serialised form is id, size, version,
            // vendor, strength, method.
            let mut raw = Vec::new();
            return match aes.write(&mut raw).ok().and(raw.get(8).copied()) {
                Some(1) => "AES-128",
                Some(2) => "AES-192",
                _ => "AES-256",
            };
        }
    }
    if file.flags().as_u16() & 0x40 != 0 {
        "PKWARE strong"
    } else {
        "ZipCrypto"
    }
}

/// Methods [`ZipCursor::visit_raw`] decodes.
enum Method {
    Stored,
    Deflated,
    Zstd,
}

impl ZipCursor {
    /// Decodes an entry from its raw data: Zstandard ones (method 93, or 20 from APPNOTE
    /// 6.3.7) and encrypted stored or deflated ones, decrypting `ZipCrypto` and `WinZip` AES.
    fn visit_raw(&mut self, index: usize, visitor: &mut Visitor<'_>) -> Result<()> {
        let raw = self.archive.by_index_raw(index).map_err(zip_err)?;
        let mut entry = metadata(&raw, self.charset)?;
        let is_link = raw.is_symlink();
        let (crc, size, packed) = (raw.crc32(), raw.size(), raw.compressed_size());
        let header_start = raw.header_start();
        drop(raw);
        if is_link && size > MAX_LINK {
            return Err(Error::corrupt("zip", "symlink target too long"));
        }
        let local = Local::read(&mut self.source, header_start)?;
        // Nothing to decrypt without data (some tools flag empty directories).
        let encryption = if packed == 0 {
            Encryption::None
        } else {
            Encryption::of(local.flags, local.method, &local.extra)?
        };
        let method = match encryption {
            Encryption::Aes(info) => info.method,
            _ => local.method,
        };
        let method = match method {
            0 => Method::Stored,
            8 => Method::Deflated,
            20 | 93 => Method::Zstd,
            m => return Err(Error::Unsupported(format!("zip compression method {m}"))),
        };
        let src: Box<dyn Read + Send> =
            if packed <= WINDOW_DATA && self.source.holds(local.data_start, packed) {
                // Already read ahead with its header: copy it out rather than read it again.
                let mut data = vec![0; packed as usize];
                self.source.seek(SeekFrom::Start(local.data_start))?;
                self.source.read_exact(&mut data)?;
                Box::new(io::Cursor::new(data))
            } else {
                let mut src = self.source.clone();
                src.seek(SeekFrom::Start(local.data_start))?;
                Box::new(src.take(packed))
            };
        let password = || {
            self.password
                .as_deref()
                .ok_or_else(|| Error::password_required(format!("`{}`", entry.path)))
        };
        let (plain, crc): (Box<dyn Read + Send>, _) = match encryption {
            Encryption::None => (Box::new(src), Some(crc)),
            Encryption::ZipCrypto => {
                let checks = crypt::zipcrypto_checks(local.flags, crc, local.dos_time);
                let reader = ZipCryptoReader::new(src, password()?, checks)
                    .map_err(|e| named(e, &entry.path))?;
                (Box::new(reader), Some(crc))
            }
            // AE-2 stores no CRC; the authentication tag covers the data.
            Encryption::Aes(info) => (
                crypt::aes_reader(src, password()?, info, packed)
                    .map_err(|e| named(e, &entry.path))?,
                (info.version == 1).then_some(crc),
            ),
        };
        let parallel = size >= PARALLEL_ENTRY && !is_link;
        let decoded: Box<dyn Read + Send> = match method {
            Method::Stored => plain,
            Method::Deflated if parallel => Box::new(ParallelInflate::spawn(
                Box::new(BufReader::with_capacity(1 << 20, plain)),
                threads(),
                Framing::Raw,
            )),
            Method::Deflated => Box::new(InflateReader::new(plain, Some(size))),
            // Multi-frame entries decode on all cores.
            Method::Zstd if parallel => Box::new(baler_codec_zstd::ParallelReader::spawn(
                Box::new(BufReader::with_capacity(1 << 20, plain)),
                threads(),
            )),
            Method::Zstd => Box::new(baler_codec_zstd::FrameReader::new(
                BufReader::with_capacity(64 << 10, plain),
            )),
        };
        let mut reader = Checked::new(decoded, crc, size);
        if encryption == Encryption::ZipCrypto {
            // One check byte lets 1 in 256 wrong passwords through to here.
            reader.password_for = Some(entry.path.clone());
        }
        if is_link {
            let mut target = String::new();
            reader.read_to_string(&mut target)?;
            entry.kind = EntryKind::Symlink(target);
            entry.size = 0;
            return visitor(entry, &mut io::empty());
        }
        visitor(entry, &mut reader)
    }
}

fn threads() -> std::num::NonZeroUsize {
    std::thread::available_parallelism().unwrap_or(std::num::NonZeroUsize::MIN)
}

/// What an entry's local header says, read directly: flags, method and DOS time as stored
/// (the zip crate drops invalid DOS times, which `ZipCrypto` may check against).
struct Local {
    flags: u16,
    method: u16,
    dos_time: u16,
    extra: Vec<u8>,
    data_start: u64,
}

impl Local {
    fn read(src: &mut BlobReader, header_start: u64) -> Result<Self> {
        let truncated = |_| Error::corrupt("zip", "truncated local header");
        src.seek(SeekFrom::Start(header_start))?;
        let mut fixed = [0u8; 30];
        src.read_exact(&mut fixed).map_err(truncated)?;
        if raw::u32_at(&fixed, 0) != 0x0403_4b50 {
            return Err(Error::corrupt("zip", "bad local header"));
        }
        let name_len = raw::u16_at(&fixed, 26);
        let mut extra = vec![0; usize::from(raw::u16_at(&fixed, 28))];
        src.seek(SeekFrom::Current(name_len.into()))?;
        src.read_exact(&mut extra).map_err(truncated)?;
        Ok(Self {
            flags: raw::u16_at(&fixed, 6),
            method: raw::u16_at(&fixed, 8),
            dos_time: raw::u16_at(&fixed, 10),
            data_start: header_start + 30 + u64::from(name_len) + extra.len() as u64,
            extra,
        })
    }
}

/// Zstandard is method 93, or 20 as APPNOTE 6.3.7 briefly assigned. The zip crate only names
/// it with its (C-based) `zstd` feature, so it arrives as an unsupported method.
#[allow(deprecated)]
fn is_zstd(method: CompressionMethod) -> bool {
    matches!(method, CompressionMethod::Unsupported(20 | 93))
}

/// Verifies size and CRC-32 (unless the entry has none: AE-2) at the end of an entry's data.
struct Checked<R> {
    inner: R,
    hasher: crc32fast::Hasher,
    crc: Option<u32>,
    size: u64,
    seen: u64,
    /// A CRC mismatch means a wrong password (or damage) for this encrypted entry.
    password_for: Option<ArchivePath>,
}

impl<R> Checked<R> {
    fn new(inner: R, crc: Option<u32>, size: u64) -> Self {
        Self {
            inner,
            hasher: crc32fast::Hasher::new(),
            crc,
            size,
            seen: 0,
            password_for: None,
        }
    }
}

impl<R: Read> Read for Checked<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let n = self.inner.read(buf)?;
        if self.crc.is_some() {
            self.hasher.update(&buf[..n]);
        }
        self.seen += n as u64;
        if self.seen > self.size || (n == 0 && !buf.is_empty() && self.seen < self.size) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "zip entry size mismatch",
            ));
        }
        if n == 0
            && !buf.is_empty()
            && self
                .crc
                .is_some_and(|crc| self.hasher.clone().finalize() != crc)
        {
            return Err(match &self.password_for {
                Some(path) => Error::wrong_password_or_corrupt(format!("`{path}`")).into(),
                None => io::Error::new(io::ErrorKind::InvalidData, "zip entry CRC mismatch"),
            });
        }
        Ok(n)
    }
}

/// The entry's name, decoded with the archive's charset unless flagged UTF-8.
fn name_of<'a, R: Read>(
    file: &'a ZipFile<'_, R>,
    charset: Option<Charset>,
) -> std::borrow::Cow<'a, str> {
    names::decode(file.name_raw(), file.flags().as_u16(), charset)
}

fn metadata<R: Read>(file: &ZipFile<'_, R>, charset: Option<Charset>) -> Result<Entry> {
    let name = name_of(file, charset);
    if ArchivePath::is_root(&name) {
        return Err(Error::corrupt("zip", "entry names the archive root"));
    }
    let kind = if file.is_dir() {
        EntryKind::Dir
    } else if file.is_symlink() {
        EntryKind::Symlink(String::new())
    } else {
        EntryKind::File
    };
    Ok(Entry {
        path: ArchivePath::new(&name)?,
        size: if kind == EntryKind::File {
            file.size()
        } else {
            0
        },
        kind,
        mode: file.unix_mode().map(|m| m & 0o7777),
        mtime: mtime(file),
        meta: None,
    })
}

/// The modification time: from the NTFS (0x000a) or extended timestamp (0x5455) extra
/// field, both UTC, else the DOS time, which is local time.
fn mtime<R: Read>(file: &ZipFile<'_, R>) -> Option<SystemTime> {
    /// 100 ns ticks from 1601 to 1970.
    const FILETIME_UNIX: u64 = 116_444_736_000_000_000;
    let mut unix = None;
    for field in file.extra_data_fields() {
        match field {
            ExtraField::Ntfs(ntfs) => {
                if let Some(ticks) = ntfs.mtime().checked_sub(FILETIME_UNIX) {
                    let nanos = (ticks % 10_000_000) as u32 * 100;
                    return UNIX_EPOCH.checked_add(Duration::new(ticks / 10_000_000, nanos));
                }
            }
            ExtraField::ExtendedTimestamp(ts) => unix = unix.or(ts.mod_time()),
            _ => {}
        }
    }
    if let Some(secs) = unix {
        return UNIX_EPOCH.checked_add(Duration::from_secs(secs.into()));
    }
    let t = file.last_modified()?;
    time::local_to_system_time(Civil {
        year: t.year().into(),
        month: t.month(),
        day: t.day(),
        hour: t.hour(),
        minute: t.minute(),
        second: t.second(),
    })
}

/// Names the entry in a password error from code that did not know it.
fn named(e: Error, path: &ArchivePath) -> Error {
    match e {
        Error::PasswordRequired { .. } => Error::password_required(format!("`{path}`")),
        Error::WrongPassword { or_corrupt, .. } => Error::WrongPassword {
            what: format!("`{path}`"),
            or_corrupt,
        },
        other => other,
    }
}

fn zip_err(e: ZipError) -> Error {
    match e {
        ZipError::Io(e) => Error::Io(e),
        ZipError::UnsupportedArchive(ZipError::PASSWORD_REQUIRED) => {
            Error::password_required("the zip entry")
        }
        ZipError::UnsupportedArchive(what) => Error::Unsupported(what.to_owned()),
        ZipError::CompressionMethodNotSupported(m) => {
            Error::Unsupported(format!("zip compression method {m}"))
        }
        ZipError::InvalidPassword => Error::wrong_password("the zip entry"),
        other => Error::corrupt("zip", other),
    }
}
