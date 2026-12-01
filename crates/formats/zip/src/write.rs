//! Zip writer (APPNOTE 6.3).
//!
//! Entries up to [`WHOLE_LIMIT`] are read and compressed whole, many in parallel. Larger
//! ones are streamed through the parallel deflate encoder and their header is patched
//! afterwards, so every core works on big files too and memory stays bounded.
//!
//! With a password, files are encrypted with `WinZip` AES-256, AE-2 (method 99, CRC-32 stored
//! as 0): a fresh random salt per entry, and the HMAC tag authenticates the data, so the CRC
//! adds no integrity but would leak a checksum of the plaintext (why `WinZip` itself picks AE-2
//! for small files). 7-Zip, `WinZip`, libarchive and the zip crate all read AE-2. Directories
//! and symlinks stay unencrypted, like their names. DOS times are written as local time,
//! with the UTC time in an extended timestamp field, as Info-ZIP does.

use std::{
    io::{self, Read, Seek, SeekFrom, Write},
    num::NonZeroUsize,
};

use baler_codec_deflate::{self as deflate, zlib_level};
use baler_core::{
    ArchiveWriter, Entry, EntryKind, Error, Level, Progress, Result, SourceEntry,
    progress::Counted,
    sample::looks_incompressible,
    time::{self, unix_secs},
};
use rayon::prelude::*;
use zeroize::Zeroizing;

use crate::{
    crypt::{self, AesCore, AesInfo, AesWriter},
    raw::{self, RawEntry},
};

/// Entries up to this size are compressed in one piece on a worker thread.
const WHOLE_LIMIT: u64 = 8 << 20;
/// Uncompressed sizes from here on get zip64 headers (margin for deflate expansion).
const ZIP64_THRESHOLD: u64 = 0xF000_0000;
const SAMPLE: usize = 64 * 1024;
/// Buffer for copying existing entries raw.
const COPY_BUF: usize = 1 << 20;

const STORED: u16 = 0;
const DEFLATED: u16 = 8;
/// What we encrypt with; `method` is filled in per entry.
const AES: AesInfo = AesInfo {
    version: 2,
    strength: 3,
    method: STORED,
};
/// "Version needed to extract" for `WinZip` AES.
const AES_NEEDED: u16 = 51;
const VERSION_MADE_BY: u16 = (3 << 8) | 63; // Unix, spec 6.3
const S_IFREG: u32 = 0o100_000;
const S_IFDIR: u32 = 0o040_000;
const S_IFLNK: u32 = 0o120_000;

struct Record {
    name: Vec<u8>,
    method: u16,
    crc: u32,
    compressed: u64,
    raw: u64,
    offset: u64,
    dos: (u16, u16),
    mtime: Option<u32>,
    external: u32,
    /// Encrypted with [`AES`]; `method` is the compression inside.
    aes: bool,
    /// Central directory fields carried over from an entry copied raw.
    copied: Option<Box<Copied>>,
}

struct Copied {
    made_by: u16,
    needed: u16,
    flags: u16,
    internal: u16,
    extra: Vec<u8>,
    comment: Vec<u8>,
}

impl Record {
    fn new(entry: &Entry, name: Vec<u8>, kind_bits: u32, default_mode: u32) -> Self {
        let mode = entry.mode.map_or(default_mode, |m| m & 0o7777);
        let dos_dir = if kind_bits == S_IFDIR { 0x10 } else { 0 };
        Self {
            name,
            method: STORED,
            crc: 0,
            compressed: 0,
            raw: 0,
            offset: 0,
            dos: entry.mtime.map_or((0, 0x21), dos_time),
            mtime: entry.mtime.and_then(|t| u32::try_from(unix_secs(t)).ok()),
            external: ((kind_bits | mode) << 16) | dos_dir,
            aes: false,
            copied: None,
        }
    }

    fn flags(&self) -> u16 {
        match &self.copied {
            Some(c) => c.flags,
            None if self.name.is_ascii() => u16::from(self.aes),
            None => (1 << 11) | u16::from(self.aes),
        }
    }

    /// The method field: 99 for AES, whose extra field names the real one.
    fn header_method(&self) -> u16 {
        if self.aes {
            crypt::AES_METHOD
        } else {
            self.method
        }
    }

    fn put_aes(&self, extra: &mut Vec<u8>) {
        if self.aes {
            let method = self.method;
            crypt::put_aes_extra(extra, AesInfo { method, ..AES });
        }
    }
}

/// Compressed in memory, ready to append.
struct Prepared {
    method: u16,
    crc: u32,
    raw: u64,
    data: Vec<u8>,
    /// `data` is encrypted (see [`seal`]).
    aes: bool,
}

/// Tracks the write position so offsets never need a flush-inducing `stream_position`.
struct Counting<W> {
    inner: W,
    pos: u64,
}

impl<W: Write> Write for Counting<W> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        let n = self.inner.write(buf)?;
        self.pos += n as u64;
        Ok(n)
    }

    fn write_all(&mut self, buf: &[u8]) -> io::Result<()> {
        self.inner.write_all(buf)?;
        self.pos += buf.len() as u64;
        Ok(())
    }

    fn flush(&mut self) -> io::Result<()> {
        self.inner.flush()
    }
}

pub struct ZipOut<W: Write + Seek> {
    out: Counting<W>,
    level: u32,
    threads: NonZeroUsize,
    records: Vec<Record>,
    /// Encrypts added files (not raw copies) with `WinZip` AES-256.
    password: Option<Zeroizing<Vec<u8>>>,
    /// The archive comment, as stored (at most 65535 bytes).
    comment: Vec<u8>,
}

impl<W: Write + Seek + Send> ZipOut<W> {
    pub fn new(output: W, level: Level, threads: NonZeroUsize) -> Self {
        Self {
            out: Counting {
                inner: output,
                pos: 0,
            },
            level: zlib_level(level),
            threads,
            records: Vec::new(),
            password: None,
            comment: Vec::new(),
        }
    }

    /// Sets the archive comment, stored as given (UTF-8 text is stored as is: the format
    /// has no flag for it). Fails if longer than 65535 bytes.
    pub fn with_comment(mut self, comment: &[u8]) -> Result<Self> {
        if comment.len() > usize::from(u16::MAX) {
            return Err(Error::Invalid(format!(
                "a zip comment holds at most 65535 bytes, not {}",
                comment.len()
            )));
        }
        self.comment = comment.to_vec();
        Ok(self)
    }

    /// Encrypts the files added from now on with `WinZip` AES-256 (AE-2) under `password`.
    /// Entries copied raw keep whatever encryption they have.
    #[must_use]
    pub fn with_password(mut self, password: Option<&[u8]>) -> Self {
        self.password = password.map(|p| Zeroizing::new(p.to_vec()));
        self
    }

    fn write_local(&mut self, rec: &Record, zip64: bool) -> io::Result<()> {
        let (crc, compressed, raw) = if zip64 {
            (rec.crc, u32::MAX, u32::MAX)
        } else {
            (rec.crc, rec.compressed as u32, rec.raw as u32)
        };
        let mut extra = Vec::new();
        if zip64 {
            put_zip64(&mut extra, &[rec.raw, rec.compressed]);
        }
        put_timestamp(&mut extra, rec.mtime);
        rec.put_aes(&mut extra);
        let needed = match (rec.aes, zip64) {
            (true, _) => AES_NEEDED,
            (false, true) => 45,
            (false, false) => 20,
        };
        let mut h = Vec::with_capacity(30 + rec.name.len() + extra.len());
        h.extend_from_slice(&0x0403_4b50u32.to_le_bytes());
        h.extend_from_slice(&needed.to_le_bytes());
        h.extend_from_slice(&rec.flags().to_le_bytes());
        h.extend_from_slice(&rec.header_method().to_le_bytes());
        h.extend_from_slice(&rec.dos.0.to_le_bytes());
        h.extend_from_slice(&rec.dos.1.to_le_bytes());
        h.extend_from_slice(&crc.to_le_bytes());
        h.extend_from_slice(&compressed.to_le_bytes());
        h.extend_from_slice(&raw.to_le_bytes());
        h.extend_from_slice(&(rec.name.len() as u16).to_le_bytes());
        h.extend_from_slice(&(extra.len() as u16).to_le_bytes());
        h.extend_from_slice(&rec.name);
        h.extend_from_slice(&extra);
        self.out.write_all(&h)
    }

    /// Writes a complete entry whose contents are already in memory.
    fn append(
        &mut self,
        mut rec: Record,
        method: u16,
        crc: u32,
        raw: u64,
        data: &[u8],
    ) -> io::Result<()> {
        debug_assert!(!rec.aes || crc == 0, "AE-2 stores no CRC");
        rec.method = method;
        rec.crc = crc;
        rec.raw = raw;
        rec.compressed = data.len() as u64;
        rec.offset = self.out.pos;
        self.write_local(&rec, false)?;
        self.out.write_all(data)?;
        self.records.push(rec);
        Ok(())
    }

    /// Streams a large file, compressing it across all threads, then patches its header.
    fn stream(
        &mut self,
        mut rec: Record,
        source: &SourceEntry,
        progress: &dyn Progress,
    ) -> Result<()> {
        let zip64 = source.entry.size >= ZIP64_THRESHOLD;
        let mut input = Counted::new(source.data.open()?, progress).take(source.entry.size);
        let mut head = Vec::with_capacity(SAMPLE);
        (&mut input).take(SAMPLE as u64).read_to_end(&mut head)?;
        rec.method = if self.level == 0 || looks_incompressible(&head) {
            STORED
        } else {
            DEFLATED
        };
        rec.offset = self.out.pos;
        rec.aes = self.password.is_some();
        self.write_local(&rec, zip64)?;

        let summary = if let Some(password) = &self.password {
            let (core, salt) = AesCore::seal(password)?;
            self.out.write_all(&salt)?;
            let mut sink = AesWriter::new(&mut self.out, core);
            let mut summary = if rec.method == STORED {
                copy_stored(&head, &mut input, &mut sink)?
            } else {
                let mut enc = deflate::encoder(&mut sink, self.level, self.threads);
                enc.write_all(&head)?;
                io::copy(&mut input, &mut enc)?;
                enc.finish()?.1
            };
            sink.finish()?;
            summary.compressed_len += AES.overhead();
            summary.crc = 0;
            summary
        } else if rec.method == STORED {
            copy_stored(&head, &mut input, &mut self.out)?
        } else {
            let mut enc = deflate::encoder(&mut self.out, self.level, self.threads);
            enc.write_all(&head)?;
            io::copy(&mut input, &mut enc)?;
            enc.finish()?.1
        };

        rec.crc = summary.crc;
        rec.raw = summary.raw_len;
        rec.compressed = summary.compressed_len;
        let end = self.out.pos;
        let w = &mut self.out.inner;
        w.seek(SeekFrom::Start(rec.offset + 14))?;
        w.write_all(&rec.crc.to_le_bytes())?;
        if zip64 {
            // Sizes live in the zip64 extra field, right after the name.
            w.seek(SeekFrom::Start(rec.offset + 30 + rec.name.len() as u64 + 4))?;
            w.write_all(&rec.raw.to_le_bytes())?;
            w.write_all(&rec.compressed.to_le_bytes())?;
        } else {
            w.write_all(&(rec.compressed as u32).to_le_bytes())?;
            w.write_all(&(rec.raw as u32).to_le_bytes())?;
        }
        w.seek(SeekFrom::Start(end))?;
        self.records.push(rec);
        Ok(())
    }

    /// Copies an entry of an existing archive without recompressing it: local header, data
    /// and data descriptor go across byte for byte (encrypted data too). With `rename`, only
    /// the name in both headers changes. Directory names should end with `/`.
    pub fn copy_raw<R: Read + Seek>(
        &mut self,
        source: &mut R,
        entry: &RawEntry,
        rename: Option<&str>,
        progress: &dyn Progress,
    ) -> Result<()> {
        let local = raw::local(source, entry)?;
        let offset = self.out.pos;
        let (name, flags, extra) = match rename {
            None => {
                self.out.write_all(&local.header)?;
                (entry.name.clone(), entry.flags, entry.extra.clone())
            }
            Some(name) => {
                let name = name.as_bytes().to_vec();
                let utf8 = if name.is_ascii() { 0 } else { 1 << 11 };
                let flags = (entry.flags & !(1 << 11)) | utf8;
                let local_name_len = usize::from(raw::u16_at(&local.header, 26));
                let local_extra = raw::without(
                    &local.header[30 + local_name_len..],
                    &[raw::UNICODE_PATH_EXTRA],
                );
                let mut h = Vec::with_capacity(30 + name.len() + local_extra.len());
                h.extend_from_slice(&local.header[..6]);
                h.extend_from_slice(&flags.to_le_bytes());
                h.extend_from_slice(&local.header[8..26]);
                h.extend_from_slice(&(name.len() as u16).to_le_bytes());
                h.extend_from_slice(&(local_extra.len() as u16).to_le_bytes());
                h.extend_from_slice(&name);
                h.extend_from_slice(&local_extra);
                self.out.write_all(&h)?;
                let extra = raw::without(&entry.extra, &[raw::UNICODE_PATH_EXTRA]);
                (name, flags, extra)
            }
        };
        source.seek(SeekFrom::Start(local.data_start))?;
        let mut left = local.body_len;
        let mut buf = vec![0; usize::try_from(left).unwrap_or(usize::MAX).min(COPY_BUF)];
        while left > 0 {
            let n = buf.len().min(usize::try_from(left).unwrap_or(usize::MAX));
            source
                .read_exact(&mut buf[..n])
                .map_err(|_| Error::corrupt("zip", "entry data is truncated"))?;
            self.out.write_all(&buf[..n])?;
            progress.advance(n as u64);
            left -= n as u64;
        }
        self.records.push(Record {
            name,
            method: entry.method,
            crc: entry.crc,
            compressed: entry.compressed,
            raw: entry.size,
            offset,
            dos: entry.dos,
            mtime: None,
            external: entry.external,
            aes: false,
            copied: Some(Box::new(Copied {
                made_by: entry.made_by,
                needed: entry.needed,
                flags,
                internal: entry.internal,
                extra,
                comment: entry.comment.clone(),
            })),
        });
        Ok(())
    }

    fn central_directory(&mut self) -> io::Result<()> {
        let start = self.out.pos;
        let mut cd = Vec::new();
        for rec in &self.records {
            let big = [rec.raw, rec.compressed, rec.offset].map(|v| v >= u64::from(u32::MAX));
            let overflowed: Vec<u64> = [rec.raw, rec.compressed, rec.offset]
                .into_iter()
                .zip(big)
                .filter_map(|(v, b)| b.then_some(v))
                .collect();
            let clamp = |v: u64, b: bool| if b { u32::MAX } else { v as u32 };
            let mut extra = Vec::new();
            if !overflowed.is_empty() {
                put_zip64(&mut extra, &overflowed);
            }
            put_timestamp(&mut extra, rec.mtime);
            rec.put_aes(&mut extra);
            let (made_by, mut needed, internal, comment) = match &rec.copied {
                Some(c) => {
                    extra.extend_from_slice(&c.extra);
                    (c.made_by, c.needed, c.internal, &c.comment[..])
                }
                None if rec.aes => (VERSION_MADE_BY, AES_NEEDED, 0, &[][..]),
                None => (VERSION_MADE_BY, 20, 0, &[][..]),
            };
            if !overflowed.is_empty() {
                needed = needed.max(45);
            }
            cd.extend_from_slice(&0x0201_4b50u32.to_le_bytes());
            cd.extend_from_slice(&made_by.to_le_bytes());
            cd.extend_from_slice(&needed.to_le_bytes());
            cd.extend_from_slice(&rec.flags().to_le_bytes());
            cd.extend_from_slice(&rec.header_method().to_le_bytes());
            cd.extend_from_slice(&rec.dos.0.to_le_bytes());
            cd.extend_from_slice(&rec.dos.1.to_le_bytes());
            cd.extend_from_slice(&rec.crc.to_le_bytes());
            cd.extend_from_slice(&clamp(rec.compressed, big[1]).to_le_bytes());
            cd.extend_from_slice(&clamp(rec.raw, big[0]).to_le_bytes());
            cd.extend_from_slice(&(rec.name.len() as u16).to_le_bytes());
            cd.extend_from_slice(&(extra.len() as u16).to_le_bytes());
            cd.extend_from_slice(&(comment.len() as u16).to_le_bytes());
            cd.extend_from_slice(&0u16.to_le_bytes()); // disk
            cd.extend_from_slice(&internal.to_le_bytes());
            cd.extend_from_slice(&rec.external.to_le_bytes());
            cd.extend_from_slice(&clamp(rec.offset, big[2]).to_le_bytes());
            cd.extend_from_slice(&rec.name);
            cd.extend_from_slice(&extra);
            cd.extend_from_slice(comment);
            if cd.len() >= 1 << 20 {
                self.out.write_all(&cd)?;
                cd.clear();
            }
        }
        self.out.write_all(&cd)?;
        let size = self.out.pos - start;
        let count = self.records.len() as u64;
        let mut end = Vec::new();
        if count >= 0xFFFF || size >= u64::from(u32::MAX) || start >= u64::from(u32::MAX) {
            let zip64_end = self.out.pos;
            end.extend_from_slice(&0x0606_4b50u32.to_le_bytes());
            end.extend_from_slice(&44u64.to_le_bytes());
            end.extend_from_slice(&VERSION_MADE_BY.to_le_bytes());
            end.extend_from_slice(&45u16.to_le_bytes());
            end.extend_from_slice(&[0; 8]); // this disk, CD disk
            end.extend_from_slice(&count.to_le_bytes());
            end.extend_from_slice(&count.to_le_bytes());
            end.extend_from_slice(&size.to_le_bytes());
            end.extend_from_slice(&start.to_le_bytes());
            end.extend_from_slice(&0x0706_4b50u32.to_le_bytes());
            end.extend_from_slice(&0u32.to_le_bytes());
            end.extend_from_slice(&zip64_end.to_le_bytes());
            end.extend_from_slice(&1u32.to_le_bytes());
        }
        let count16 = u16::try_from(count).unwrap_or(u16::MAX);
        end.extend_from_slice(&0x0605_4b50u32.to_le_bytes());
        end.extend_from_slice(&[0; 4]); // this disk, CD disk
        end.extend_from_slice(&count16.to_le_bytes());
        end.extend_from_slice(&count16.to_le_bytes());
        end.extend_from_slice(&u32::try_from(size).unwrap_or(u32::MAX).to_le_bytes());
        end.extend_from_slice(&u32::try_from(start).unwrap_or(u32::MAX).to_le_bytes());
        end.extend_from_slice(&(self.comment.len() as u16).to_le_bytes());
        end.extend_from_slice(&self.comment);
        self.out.write_all(&end)
    }
}

impl<W: Write + Seek + Send> ArchiveWriter for ZipOut<W> {
    fn add_all(&mut self, entries: &[SourceEntry], progress: &dyn Progress) -> Result<()> {
        let level = self.level;
        let password = self.password.as_deref().map(Vec::as_slice);
        let prepared: Vec<Option<Result<Prepared>>> = entries
            .par_iter()
            .map(|s| {
                (s.entry.is_file() && s.entry.size <= WHOLE_LIMIT)
                    .then(|| prepare(level, s, progress).and_then(|p| seal(p, password)))
            })
            .collect();
        for (source, prepared) in entries.iter().zip(prepared) {
            let entry = &source.entry;
            let name = entry.path.as_str().as_bytes().to_vec();
            match (&entry.kind, prepared) {
                (EntryKind::File, Some(p)) => {
                    let p = p?;
                    let mut rec = Record::new(entry, name, S_IFREG, 0o644);
                    rec.aes = p.aes;
                    self.append(rec, p.method, p.crc, p.raw, &p.data)?;
                }
                (EntryKind::File, None) => {
                    let rec = Record::new(entry, name, S_IFREG, 0o644);
                    self.stream(rec, source, progress)?;
                }
                (EntryKind::Dir, _) => {
                    let mut name = name;
                    name.push(b'/');
                    self.append(Record::new(entry, name, S_IFDIR, 0o755), STORED, 0, 0, &[])?;
                }
                (EntryKind::Symlink(target), _) => {
                    let t = target.as_bytes();
                    let rec = Record::new(entry, name, S_IFLNK, 0o777);
                    self.append(rec, STORED, crc32fast::hash(t), t.len() as u64, t)?;
                }
                (EntryKind::Hardlink(_) | EntryKind::Special, _) => {
                    progress.warn(&format!(
                        "zip cannot store `{}` (link or special file); skipped",
                        entry.path
                    ));
                }
            }
        }
        Ok(())
    }

    fn finish(mut self: Box<Self>) -> Result<()> {
        self.central_directory()?;
        self.out.flush()?;
        Ok(())
    }
}

impl<W: Write + Seek> std::fmt::Debug for ZipOut<W> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ZipOut")
            .field("level", &self.level)
            .field("entries", &self.records.len())
            .finish_non_exhaustive()
    }
}

/// Reads and compresses one file on a worker thread; stores it if compression does not pay.
fn prepare(level: u32, source: &SourceEntry, progress: &dyn Progress) -> Result<Prepared> {
    let mut data = Vec::with_capacity(usize::try_from(source.entry.size).unwrap_or(0));
    Counted::new(source.data.open()?, progress)
        .take(source.entry.size)
        .read_to_end(&mut data)?;
    let crc = crc32fast::hash(&data);
    let raw = data.len() as u64;
    if level > 0 && data.len() >= 32 && !looks_incompressible(&data) {
        let packed = deflate::compress(&data, level)?;
        if packed.len() < data.len() {
            return Ok(Prepared {
                method: DEFLATED,
                crc,
                raw,
                data: packed,
                aes: false,
            });
        }
    }
    Ok(Prepared {
        method: STORED,
        crc,
        raw,
        data,
        aes: false,
    })
}

/// Encrypts a prepared entry when there is a password (AE-2: no CRC).
fn seal(p: Prepared, password: Option<&[u8]>) -> Result<Prepared> {
    let Some(password) = password else {
        return Ok(p);
    };
    Ok(Prepared {
        data: crypt::seal_all(password, &p.data)?,
        crc: 0,
        aes: true,
        ..p
    })
}

/// Copies `head` and then `input` to `out` unchanged, summing them up.
fn copy_stored(
    head: &[u8],
    input: &mut impl Read,
    out: &mut impl Write,
) -> io::Result<deflate::Summary> {
    let mut crc = crc32fast::Hasher::new();
    crc.update(head);
    out.write_all(head)?;
    let mut raw = head.len() as u64;
    let mut buf = vec![0; deflate::CHUNK];
    loop {
        let n = input.read(&mut buf)?;
        if n == 0 {
            break;
        }
        crc.update(&buf[..n]);
        out.write_all(&buf[..n])?;
        raw += n as u64;
    }
    Ok(deflate::Summary {
        crc: crc.finalize(),
        raw_len: raw,
        compressed_len: raw,
    })
}

fn put_zip64(extra: &mut Vec<u8>, values: &[u64]) {
    extra.extend_from_slice(&1u16.to_le_bytes());
    extra.extend_from_slice(&((values.len() * 8) as u16).to_le_bytes());
    for v in values {
        extra.extend_from_slice(&v.to_le_bytes());
    }
}

/// Extended timestamp (0x5455) with the modification time, for second precision past 2107.
fn put_timestamp(extra: &mut Vec<u8>, mtime: Option<u32>) {
    if let Some(t) = mtime {
        extra.extend_from_slice(&0x5455u16.to_le_bytes());
        extra.extend_from_slice(&5u16.to_le_bytes());
        extra.push(1);
        extra.extend_from_slice(&t.to_le_bytes());
    }
}

/// DOS date and time fields, in local time as zip readers expect.
fn dos_time(t: std::time::SystemTime) -> (u16, u16) {
    let c = time::to_local(t);
    if c.year < 1980 {
        return (0, 0x21);
    }
    let year = c.year.min(2107) - 1980;
    let time = (u16::from(c.hour) << 11) | (u16::from(c.minute) << 5) | u16::from(c.second / 2);
    let date = ((year as u16) << 9) | (u16::from(c.month) << 5) | u16::from(c.day);
    (time, date)
}

#[cfg(test)]
mod tests {
    use std::{io::Cursor, sync::Arc, time::UNIX_EPOCH};

    use baler_core::{ArchivePath, Data, NoProgress};

    use super::*;

    fn source(path: &str, kind: EntryKind, data: &[u8]) -> SourceEntry {
        let mut entry = Entry::new(ArchivePath::new(path).unwrap(), kind);
        entry.size = data.len() as u64;
        entry.mode = Some(0o640);
        entry.mtime = Some(UNIX_EPOCH + std::time::Duration::from_secs(1_700_000_000));
        SourceEntry {
            entry,
            data: Data::Bytes(Arc::from(data)),
        }
    }

    fn write(entries: &[SourceEntry]) -> Vec<u8> {
        let mut out = Cursor::new(Vec::new());
        let mut w = Box::new(ZipOut::new(
            &mut out,
            Level::Default,
            NonZeroUsize::new(4).unwrap(),
        ));
        w.add_all(entries, &NoProgress).unwrap();
        w.finish().unwrap();
        out.into_inner()
    }

    fn noise(len: usize) -> Vec<u8> {
        let mut x = 0x2545_f491_4f6c_dd1du64;
        (0..len)
            .map(|_| {
                x ^= x << 13;
                x ^= x >> 7;
                x ^= x << 17;
                x as u8
            })
            .collect()
    }

    #[test]
    fn readable_by_zip_crate() {
        let big_text: Vec<u8> = b"streamed in parallel chunks\n".repeat(400_000);
        let big_noise = noise(9 << 20);
        let entries = [
            source("dir", EntryKind::Dir, b""),
            source("dir/small.txt", EntryKind::File, &b"hello zip ".repeat(100)),
            source("dir/empty", EntryKind::File, b""),
            source("dir/ünïcode.txt", EntryKind::File, b"utf-8 names"),
            source("big.txt", EntryKind::File, &big_text),
            source("noise.bin", EntryKind::File, &big_noise),
            source("link", EntryKind::Symlink("dir/small.txt".into()), b""),
        ];
        let bytes = write(&entries);
        let mut z = zip::ZipArchive::new(Cursor::new(bytes)).unwrap();
        assert_eq!(z.len(), entries.len());
        for (i, src) in entries.iter().enumerate() {
            let mut f = z.by_index(i).unwrap();
            let mut body = Vec::new();
            f.read_to_end(&mut body).unwrap();
            match &src.entry.kind {
                EntryKind::Dir => assert!(f.is_dir()),
                EntryKind::Symlink(t) => {
                    assert!(f.is_symlink());
                    assert_eq!(body, t.as_bytes());
                }
                _ => {
                    let Data::Bytes(want) = &src.data else {
                        unreachable!()
                    };
                    assert_eq!(&body[..], &want[..], "{}", src.entry.path);
                    assert_eq!(f.unix_mode().unwrap() & 0o777, 0o640);
                }
            }
            let want = src.entry.path.as_str().to_owned() + if f.is_dir() { "/" } else { "" };
            assert_eq!(f.name().unwrap(), want);
        }
        let (packed, size) = {
            let big = z.by_name("big.txt").unwrap();
            (big.compressed_size(), big.size())
        };
        assert!(packed < size / 10, "big entry was not compressed");
        assert_eq!(
            z.by_name("noise.bin").unwrap().compression(),
            zip::CompressionMethod::Stored
        );
    }

    #[test]
    fn encrypted_entries_read_back_with_the_zip_crate() {
        let big_text: Vec<u8> = b"streamed and encrypted\n".repeat(500_000);
        let big_noise = noise(9 << 20);
        let entries = [
            source("dir", EntryKind::Dir, b""),
            source("small.txt", EntryKind::File, &b"hello aes ".repeat(100)),
            source("empty", EntryKind::File, b""),
            source("tiny", EntryKind::File, b"x"),
            source("big.txt", EntryKind::File, &big_text),
            source("noise.bin", EntryKind::File, &big_noise),
            source("link", EntryKind::Symlink("small.txt".into()), b""),
        ];
        let mut out = Cursor::new(Vec::new());
        let mut w = Box::new(
            ZipOut::new(&mut out, Level::Default, NonZeroUsize::new(4).unwrap())
                .with_password(Some(b"secret")),
        );
        w.add_all(&entries, &NoProgress).unwrap();
        w.finish().unwrap();
        let bytes = out.into_inner();
        let mut z = zip::ZipArchive::new(Cursor::new(bytes.clone())).unwrap();
        for src in &entries {
            let name = src.entry.path.as_str().to_owned()
                + if src.entry.kind == EntryKind::Dir {
                    "/"
                } else {
                    ""
                };
            let raw = z.by_name_raw(name.as_bytes()).unwrap();
            let file = src.entry.kind == EntryKind::File;
            assert_eq!(raw.encrypted(), file, "{name}");
            if file {
                // AE-2: no CRC.
                assert_eq!(raw.crc32(), 0, "{name}");
            }
            drop(raw);
            if let (EntryKind::File, Data::Bytes(want)) = (&src.entry.kind, &src.data) {
                assert!(z.by_name(&name).is_err(), "{name} needs the password");
                assert!(z.by_name_decrypt(&name, b"wrong").is_err());
                let mut body = Vec::new();
                z.by_name_decrypt(&name, b"secret")
                    .unwrap()
                    .read_to_end(&mut body)
                    .unwrap();
                assert!(body == want[..], "{name}");
            }
        }
        // The central directory names method 99 and AES-256 holding the real method.
        let cd = bytes
            .windows(4)
            .enumerate()
            .filter(|(_, w)| *w == b"PK\x01\x02")
            .nth(1) // small.txt, after the directory
            .unwrap()
            .0;
        assert_eq!(&bytes[cd + 10..cd + 12], &99u16.to_le_bytes());
        assert!(
            bytes
                .windows(9)
                .any(|w| w == [0x01, 0x99, 7, 0, 2, 0, b'A', b'E', 3])
        );
    }

    #[test]
    fn dos_time_is_local_and_the_extra_field_utc() {
        let t = UNIX_EPOCH + std::time::Duration::from_secs(1_700_000_000);
        let local = time::to_local(t);
        let (dos_t, dos_d) = dos_time(t);
        assert_eq!(dos_t >> 11, u16::from(local.hour));
        assert_eq!((dos_t >> 5) & 63, u16::from(local.minute));
        assert_eq!(dos_d & 31, u16::from(local.day));
        let bytes = write(&[source("f", EntryKind::File, b"x")]);
        let ut = [0x55, 0x54, 5, 0, 1];
        let at = bytes.windows(5).position(|w| w == ut).unwrap();
        assert_eq!(&bytes[at + 5..at + 9], &1_700_000_000u32.to_le_bytes());
    }

    #[test]
    fn zip64_end_record_for_many_entries() {
        let entries: Vec<_> = (0..70_000)
            .map(|i| source(&format!("f{i}"), EntryKind::File, b""))
            .collect();
        let z = zip::ZipArchive::new(Cursor::new(write(&entries))).unwrap();
        assert_eq!(z.len(), 70_000);
    }
}
