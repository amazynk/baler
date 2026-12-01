//! cpio archives, read front to back: SVR4 `newc` and `crc` (with its checksum checked),
//! POSIX `odc`, and old binary headers in either byte order. Hard links of `newc` archives
//! (whose data travels with the last link) come out as one file plus hard links to it.
//!
//! [`rpm`] skips an RPM package's lead and headers, leaving the compressed cpio payload.

pub mod rpm;

use std::{
    collections::HashMap,
    io::{self, BufRead, BufReader, Read},
    time::{Duration, UNIX_EPOCH},
};

use baler_core::{
    ArchivePath, DetailedVisitor, Entry, EntryDetails, EntryKind, Error, Result, StreamArchive,
    Visitor,
};

const NAME: &str = "cpio";
const MAX_NAME: usize = 64 << 10;

pub struct CpioReader<R: Read> {
    inner: BufReader<R>,
    rpm: Vec<rpm::RpmFile>,
}

impl<R: Read + Send> CpioReader<R> {
    pub fn new(reader: R) -> Self {
        Self::with_rpm_files(reader, Vec::new())
    }

    /// A package payload, whose stripped (`07070X`) entries refer to `files`.
    pub fn with_rpm_files(reader: R, files: Vec<rpm::RpmFile>) -> Self {
        Self {
            inner: BufReader::with_capacity(1 << 16, reader),
            rpm: files,
        }
    }
}

impl<R: Read> std::fmt::Debug for CpioReader<R> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("CpioReader")
    }
}

impl<R: Read + Send> StreamArchive for CpioReader<R> {
    fn visit(self: Box<Self>, visitor: &mut Visitor<'_>) -> Result<()> {
        run(self.inner, &self.rpm, &mut |entry, _, data| {
            visitor(entry?, data)
        })
    }

    fn visit_detailed(self: Box<Self>, visitor: &mut DetailedVisitor<'_>) -> Result<()> {
        run(self.inner, &self.rpm, visitor)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Kind {
    Newc {
        crc: bool,
    },
    /// RPM's stripped entries: just an index into the package's file list.
    Stripped,
    Odc,
    Binary {
        big: bool,
    },
}

struct Header {
    kind: Kind,
    ino: u64,
    dev: (u64, u64),
    mode: u32,
    nlink: u64,
    mtime: u64,
    size: u64,
    name_size: usize,
    check: u32,
}

fn bad(what: impl std::fmt::Display) -> Error {
    Error::corrupt(NAME, what)
}

fn num(field: &[u8], radix: u32) -> Result<u64> {
    let s = std::str::from_utf8(field).map_err(|_| bad("bad header field"))?;
    u64::from_str_radix(s, radix).map_err(|_| bad(format!("bad header field `{s}`")))
}

/// Reads a header; `None` at a clean end of input.
fn header<R: BufRead>(r: &mut R) -> Result<Option<Header>> {
    let mut magic = [0u8; 6];
    let got = read_full(r, &mut magic)?;
    if got == 0 {
        return Ok(None);
    }
    if got < 2 {
        return Err(bad("truncated header"));
    }
    let word = |b: [u8; 2], big: bool| {
        if big {
            u16::from_be_bytes(b)
        } else {
            u16::from_le_bytes(b)
        }
    };
    if let Some(big) = [false, true]
        .into_iter()
        .find(|&big| word([magic[0], magic[1]], big) == 0o070_707)
    {
        let mut h = [0u8; 26];
        h[..got].copy_from_slice(&magic[..got]);
        if got < 6 || read_full(r, &mut h[6..])? < 20 {
            return Err(bad("truncated header"));
        }
        let w = |i: usize| u64::from(word([h[2 * i], h[2 * i + 1]], big));
        return Ok(Some(Header {
            kind: Kind::Binary { big },
            dev: (w(1), 0),
            ino: w(2),
            mode: w(3) as u32,
            nlink: w(6),
            mtime: w(8) << 16 | w(9),
            name_size: w(10) as usize,
            size: w(11) << 16 | w(12),
            check: 0,
        }));
    }
    if got < 6 {
        return Err(bad("truncated header"));
    }
    match &magic {
        b"07070X" => {
            let mut h = [0u8; 8];
            r.read_exact(&mut h).map_err(|_| bad("truncated header"))?;
            Ok(Some(Header {
                kind: Kind::Stripped,
                ino: num(&h, 16)?,
                dev: (0, 0),
                mode: 0,
                nlink: 0,
                mtime: 0,
                size: 0,
                name_size: 0,
                check: 0,
            }))
        }
        b"070701" | b"070702" => {
            let mut h = [0u8; 104];
            r.read_exact(&mut h).map_err(|_| bad("truncated header"))?;
            let f = |i: usize| num(&h[i * 8..i * 8 + 8], 16);
            Ok(Some(Header {
                kind: Kind::Newc {
                    crc: &magic == b"070702",
                },
                ino: f(0)?,
                mode: f(1)? as u32,
                nlink: f(4)?,
                mtime: f(5)?,
                size: f(6)?,
                dev: (f(7)?, f(8)?),
                name_size: f(11)? as usize,
                check: f(12)? as u32,
            }))
        }
        b"070707" => {
            let mut h = [0u8; 70];
            r.read_exact(&mut h).map_err(|_| bad("truncated header"))?;
            let f = |at: usize, len: usize| num(&h[at - 6..at - 6 + len], 8);
            Ok(Some(Header {
                kind: Kind::Odc,
                dev: (f(6, 6)?, 0),
                ino: f(12, 6)?,
                mode: f(18, 6)? as u32,
                nlink: f(36, 6)?,
                mtime: f(48, 11)?,
                name_size: f(59, 6)? as usize,
                size: f(65, 11)?,
                check: 0,
            }))
        }
        _ => Err(bad("bad header magic")),
    }
}

/// Fills as much of `buf` as the input allows.
fn read_full<R: Read>(r: &mut R, buf: &mut [u8]) -> Result<usize> {
    let mut n = 0;
    while n < buf.len() {
        match r.read(&mut buf[n..]) {
            Ok(0) => break,
            Ok(k) => n += k,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
            Err(e) => return Err(e.into()),
        }
    }
    Ok(n)
}

fn skip<R: Read>(r: &mut R, n: u64) -> Result<()> {
    let copied = io::copy(&mut r.take(n), &mut io::sink())?;
    if copied < n {
        return Err(bad("truncated archive"));
    }
    Ok(())
}

/// Sums the bytes passed through, for the `crc` format's checksum.
struct Summed<'a, R> {
    inner: R,
    sum: &'a mut u32,
}

impl<R: Read> Read for Summed<'_, R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let n = self.inner.read(buf)?;
        for &b in &buf[..n] {
            *self.sum = self.sum.wrapping_add(u32::from(b));
        }
        Ok(n)
    }
}

/// A hard-link group waiting for the member that carries the data.
type Pending = Vec<(Result<Entry>, EntryDetails)>;

#[allow(clippy::too_many_lines)]
fn run<R: Read>(
    mut r: BufReader<R>,
    rpm: &[rpm::RpmFile],
    visitor: &mut DetailedVisitor<'_>,
) -> Result<()> {
    let mut pending: HashMap<(u64, u64, u64), Pending> = HashMap::new();
    while let Some(mut h) = header(&mut r)? {
        let (head_len, align) = match h.kind {
            Kind::Newc { .. } | Kind::Stripped => (110, 4),
            Kind::Odc => (76, 1),
            Kind::Binary { .. } => (26, 2),
        };
        let pad = |n: u64| (align - n % align) % align;
        let name = if h.kind == Kind::Stripped {
            skip(&mut r, pad(14))?;
            let file = rpm
                .get(usize::try_from(h.ino).unwrap_or(usize::MAX))
                .ok_or_else(|| bad("stripped entry refers to a missing package file"))?;
            h.mode = file.mode;
            h.mtime = file.mtime;
            h.size = file.size;
            (h.dev, h.ino) = file
                .inode
                .map_or(((0, 0), h.ino), |(d, i)| ((u64::from(d), 1), u64::from(i)));
            // With inode numbers known, any file may belong to a hard-link group.
            h.nlink = if file.inode.is_some() { 2 } else { 1 };
            if h.mode & 0o170_000 == 0o100_000 && h.size > 0 {
                // Hard links carry their data only once; the others are followed directly
                // by the next header.
                let next = r.fill_buf()?;
                if next.starts_with(b"07070X") || next.starts_with(b"070701") {
                    h.size = 0;
                    h.nlink = 2;
                }
            }
            if h.mode & 0o170_000 == 0o120_000 {
                let target = file.link_to.clone();
                skip(&mut r, h.size + pad(h.size))?;
                emit_stripped_link(&file.path, target, &h, visitor)?;
                continue;
            }
            file.path.clone()
        } else {
            if h.name_size == 0 || h.name_size > MAX_NAME {
                return Err(bad("bad name length"));
            }
            let mut name = vec![0u8; h.name_size];
            r.read_exact(&mut name).map_err(|_| bad("truncated name"))?;
            skip(&mut r, pad(head_len + h.name_size as u64))?;
            String::from_utf8_lossy(
                &name[..name.iter().position(|&b| b == 0).unwrap_or(name.len())],
            )
            .into_owned()
        };
        if name == "TRAILER!!!" {
            break;
        }
        let kind = match h.mode & 0o170_000 {
            0o100_000 | 0 => EntryKind::File,
            0o040_000 => EntryKind::Dir,
            0o120_000 => {
                let len = usize::try_from(h.size)
                    .ok()
                    .filter(|&n| n <= MAX_NAME)
                    .ok_or_else(|| bad("symlink target too long"))?;
                let mut target = vec![0u8; len];
                r.read_exact(&mut target)
                    .map_err(|_| bad("truncated symlink"))?;
                skip(&mut r, pad(h.size))?;
                EntryKind::Symlink(String::from_utf8_lossy(&target).into_owned())
            }
            _ => EntryKind::Special,
        };
        let data_len = if matches!(kind, EntryKind::Symlink(_)) {
            0
        } else {
            h.size
        };
        let entry = if ArchivePath::is_root(&name) {
            None
        } else {
            Some(ArchivePath::new(&name).map(|path| Entry {
                meta: None,
                path,
                size: if kind == EntryKind::File { h.size } else { 0 },
                kind: kind.clone(),
                mode: Some(h.mode & 0o7777),
                mtime: UNIX_EPOCH.checked_add(Duration::from_secs(h.mtime)),
            }))
        };
        let renamed = entry.as_ref().is_some_and(|e| {
            e.as_ref()
                .map_or(true, |e| e.path.as_str() != name.trim_end_matches('/'))
        });
        let details = EntryDetails {
            raw_name: renamed.then_some(name),
            ..EntryDetails::default()
        };
        let link_key = (h.dev.0, h.dev.1, h.ino);
        let newc = matches!(h.kind, Kind::Newc { .. } | Kind::Stripped);
        if let Some(entry) = entry {
            if newc && kind == EntryKind::File && h.nlink > 1 && h.size == 0 {
                // Its data (if any) comes with a later link.
                pending.entry(link_key).or_default().push((entry, details));
            } else {
                let mut sum = 0u32;
                let mut data = Summed {
                    inner: (&mut r).take(data_len),
                    sum: &mut sum,
                };
                let path = entry.as_ref().ok().map(|e| e.path.clone());
                visitor(entry, &details, &mut data)?;
                io::copy(&mut data, &mut io::sink())?;
                if data.inner.limit() > 0 {
                    return Err(bad("truncated member"));
                }
                if h.kind == (Kind::Newc { crc: true }) && kind == EntryKind::File && sum != h.check
                {
                    return Err(bad("member checksum mismatch"));
                }
                if newc && kind == EntryKind::File && h.nlink > 1 {
                    for (link, details) in pending.remove(&link_key).unwrap_or_default() {
                        let link = match (link, &path) {
                            (Ok(mut l), Some(target)) => {
                                l.kind = EntryKind::Hardlink(target.clone());
                                l.size = 0;
                                Ok(l)
                            }
                            (other, _) => other,
                        };
                        visitor(link, &details, &mut io::empty())?;
                    }
                }
            }
        } else {
            skip(&mut r, data_len)?;
        }
        skip(&mut r, pad(data_len))?;
    }
    // Links whose data never came are empty files.
    for (_, group) in pending {
        for (entry, details) in group {
            visitor(entry, &details, &mut io::empty())?;
        }
    }
    // Reach EOF so outer layers verify their checksums.
    io::copy(&mut r, &mut io::sink())?;
    Ok(())
}

fn emit_stripped_link(
    path: &str,
    target: String,
    h: &Header,
    visitor: &mut DetailedVisitor<'_>,
) -> Result<()> {
    if ArchivePath::is_root(path) {
        return Ok(());
    }
    let entry = ArchivePath::new(path).map(|path| Entry {
        meta: None,
        path,
        size: 0,
        kind: EntryKind::Symlink(target),
        mode: Some(h.mode & 0o7777),
        mtime: UNIX_EPOCH.checked_add(Duration::from_secs(h.mtime)),
    });
    let details = EntryDetails {
        raw_name: Some(path.to_owned()),
        ..EntryDetails::default()
    };
    visitor(entry, &details, &mut io::empty())
}
