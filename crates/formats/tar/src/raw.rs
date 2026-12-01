//! Record-level tar access for editing: each entry comes with its exact header bytes
//! (extension headers included) so untouched entries are copied verbatim, and renamed ones
//! only get new headers in front of their unchanged data.

use std::{
    io::{self, Read, Write},
    time::{Duration, UNIX_EPOCH},
};

use baler_core::{ArchivePath, Entry, EntryKind, Error, Result, text::Charset};
use tar::{EntryType, Header, PaxExtensions};

const BLOCK: usize = 512;
/// Extension headers (long names, pax records) larger than this are treated as corrupt.
const MAX_EXTENSION: u64 = 16 << 20;
const COPY_BUF: usize = 1 << 20;

/// Reads a tar stream record by record.
pub struct TarScan<R: Read> {
    input: R,
    /// For names that are not UTF-8 (given, or detected over the archive).
    charset: Option<Charset>,
    /// Unconsumed data and padding of the current record.
    pending: u64,
    done: bool,
}

/// One entry's headers; its data follows in the stream.
#[derive(Debug, Clone)]
pub struct RawRecord {
    header: Vec<u8>,
    /// Extension records before the main header: type flag and byte range in `header`.
    parts: Vec<(u8, usize, usize)>,
    main: usize,
    entry: Option<Entry>,
    data_len: u64,
}

impl<R: Read> TarScan<R> {
    pub fn new(input: R) -> Self {
        Self {
            input,
            charset: None,
            pending: 0,
            done: false,
        }
    }

    /// Like [`TarScan::new`], decoding names that are not UTF-8 as reading does: with
    /// `charset` if given, else with the one detected over the start of the archive (see
    /// [`crate::detect_charset`]), so edits find the entries a listing shows.
    pub fn with_charset(
        input: R,
        charset: Option<Charset>,
    ) -> io::Result<TarScan<io::Chain<io::Cursor<Vec<u8>>, R>>> {
        let (ahead, input, charset) = crate::look_ahead(input, charset)?;
        Ok(TarScan {
            input: io::Cursor::new(ahead).chain(input),
            charset,
            pending: 0,
            done: false,
        })
    }

    /// The next record, skipping whatever data of the previous one was not copied.
    pub fn next_record(&mut self) -> Result<Option<RawRecord>> {
        self.skip()?;
        if self.done {
            return Ok(None);
        }
        let mut header = Vec::new();
        let mut parts = Vec::new();
        loop {
            let start = header.len();
            if !read_block(&mut self.input, &mut header)? {
                self.done = true;
                return if start == 0 {
                    Ok(None)
                } else {
                    Err(corrupt("archive ends inside a header"))
                };
            }
            let block = &header[start..];
            if block.iter().all(|&b| b == 0) {
                self.done = true;
                return if start == 0 {
                    Ok(None)
                } else {
                    Err(corrupt("extension header without an entry"))
                };
            }
            let h = Header::from_byte_slice(block);
            if h.cksum().ok() != Some(checksum(block)) {
                return Err(corrupt("header checksum mismatch"));
            }
            let kind = block[156];
            if matches!(kind, b'L' | b'K' | b'x' | b'g') {
                let size = h.entry_size()?;
                if size > MAX_EXTENSION {
                    return Err(corrupt("oversized extension header"));
                }
                let padded = padded(size) as usize;
                let at = header.len();
                header.resize(at + padded, 0);
                self.input
                    .read_exact(&mut header[at..])
                    .map_err(|_| corrupt("truncated extension header"))?;
                parts.push((kind, start, header.len()));
                if kind == b'g' {
                    // A global pax header stands alone; keep it as an entry-less record.
                    return Ok(Some(RawRecord {
                        header,
                        parts,
                        main: start,
                        entry: None,
                        data_len: 0,
                    }));
                }
                continue;
            }
            let extended = h.entry_type() == EntryType::GNUSparse
                && h.as_gnu().is_some_and(tar::GnuHeader::is_extended);
            if extended {
                loop {
                    let at = header.len();
                    if !read_block(&mut self.input, &mut header)? {
                        return Err(corrupt("truncated sparse header"));
                    }
                    if header[at + 504] == 0 {
                        break;
                    }
                }
            }
            let mut record = RawRecord {
                header,
                parts,
                main: start,
                entry: None,
                data_len: 0,
            };
            record.parse(self.charset)?;
            self.pending = padded(record.data_len);
            return Ok(Some(record));
        }
    }

    /// Copies the current record's data and padding verbatim.
    pub fn copy_data(&mut self, out: &mut dyn Write) -> io::Result<()> {
        let mut buf = vec![
            0;
            usize::try_from(self.pending)
                .unwrap_or(COPY_BUF)
                .min(COPY_BUF)
        ];
        while self.pending > 0 {
            let n = buf
                .len()
                .min(usize::try_from(self.pending).unwrap_or(COPY_BUF));
            self.input.read_exact(&mut buf[..n])?;
            out.write_all(&buf[..n])?;
            self.pending -= n as u64;
        }
        Ok(())
    }

    /// Reads past the end-of-archive marker to EOF, so outer layers verify their checksums.
    pub fn finish(mut self) -> io::Result<()> {
        self.skip()?;
        io::copy(&mut self.input, &mut io::sink())?;
        Ok(())
    }

    fn skip(&mut self) -> io::Result<()> {
        if self.pending > 0 {
            let n = io::copy(&mut (&mut self.input).take(self.pending), &mut io::sink())?;
            if n != self.pending {
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "tar entry data is truncated",
                ));
            }
            self.pending = 0;
        }
        Ok(())
    }
}

impl<R: Read> std::fmt::Debug for TarScan<R> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TarScan")
            .field("pending", &self.pending)
            .finish_non_exhaustive()
    }
}

impl RawRecord {
    /// `None` for records that are not entries (global headers) or whose name baler does
    /// not accept; such records are best left untouched.
    #[must_use]
    pub fn entry(&self) -> Option<&Entry> {
        self.entry.as_ref()
    }

    /// Every header block of this record, exactly as read.
    #[must_use]
    pub fn header(&self) -> &[u8] {
        &self.header
    }

    /// Headers for the same entry under a new path and/or hard link target. Everything
    /// else (owner, times, pax attributes, sparse maps) is kept as it was.
    pub fn renamed(
        &self,
        path: Option<&ArchivePath>,
        link: Option<&ArchivePath>,
    ) -> Result<Vec<u8>> {
        let main_block = &self.header[self.main..self.main + BLOCK];
        let mut main = Header::from_byte_slice(main_block).clone();
        let path = path.map(|p| {
            if main.entry_type() == EntryType::Directory {
                format!("{p}/")
            } else {
                p.to_string()
            }
        });
        let link = link.map(ArchivePath::as_str);
        let (mut path_in_pax, mut link_in_pax) = (false, false);
        let mut out = Vec::with_capacity(self.header.len() + BLOCK);
        for &(kind, start, end) in &self.parts {
            let bytes = &self.header[start..end];
            match kind {
                b'L' if path.is_some() => {}
                b'K' if link.is_some() => {}
                b'x' if path.is_some() || link.is_some() => {
                    let h = Header::from_byte_slice(&bytes[..BLOCK]);
                    let len = h.entry_size()? as usize;
                    let mut records = Vec::with_capacity(len + 64);
                    for ext in PaxExtensions::new(&bytes[BLOCK..BLOCK + len]) {
                        let ext = ext?;
                        match (ext.key_bytes(), &path, link) {
                            (b"path", Some(_), _) => path_in_pax = true,
                            (b"linkpath", _, Some(_)) => link_in_pax = true,
                            // A PAX 1.0 sparse file's real name.
                            (b"GNU.sparse.name", Some(p), _) => {
                                pax_record(&mut records, b"GNU.sparse.name", p.as_bytes());
                            }
                            (key, ..) => pax_record(&mut records, key, ext.value_bytes()),
                        }
                    }
                    if let (true, Some(p)) = (path_in_pax, &path) {
                        pax_record(&mut records, b"path", p.as_bytes());
                    }
                    if let (true, Some(l)) = (link_in_pax, link) {
                        pax_record(&mut records, b"linkpath", l.as_bytes());
                    }
                    let mut h = h.clone();
                    h.set_size(records.len() as u64);
                    h.set_cksum();
                    out.extend_from_slice(h.as_bytes());
                    out.extend_from_slice(&records);
                    pad(&mut out);
                }
                _ => out.extend_from_slice(bytes),
            }
        }
        if let Some(p) = &path
            && main.set_path(p).is_err()
        {
            if !path_in_pax {
                long_record(&mut out, EntryType::GNULongName, p.as_bytes());
            }
            set_field(&mut main.as_old_mut().name, p.as_bytes());
            if let Some(ustar) = main.as_ustar_mut() {
                ustar.prefix.fill(0);
            }
        }
        if let Some(l) = link
            && main.set_link_name(l).is_err()
        {
            if !link_in_pax {
                long_record(&mut out, EntryType::GNULongLink, l.as_bytes());
            }
            set_field(&mut main.as_old_mut().linkname, l.as_bytes());
        }
        main.set_cksum();
        out.extend_from_slice(main.as_bytes());
        out.extend_from_slice(&self.header[self.main + BLOCK..]);
        Ok(out)
    }

    fn parse(&mut self, charset: Option<Charset>) -> Result<()> {
        let h = Header::from_byte_slice(&self.header[self.main..self.main + BLOCK]);
        let (mut path, mut link, mut size) = (None, None, None);
        // PAX 1.0 sparse files keep their real name and size in records of their own.
        let (mut sparse_name, mut real_size) = (None, None);
        for &(kind, start, _) in &self.parts {
            let ext = Header::from_byte_slice(&self.header[start..start + BLOCK]);
            let len = ext.entry_size()? as usize;
            let data = &self.header[start + BLOCK..start + BLOCK + len];
            let text = || {
                let end = data.iter().position(|&b| b == 0).unwrap_or(data.len());
                crate::decode_name(&data[..end], charset).into_owned()
            };
            match kind {
                b'L' => path = Some(text()),
                b'K' => link = Some(text()),
                b'x' => {
                    for ext in PaxExtensions::new(data) {
                        let ext = ext?;
                        let value = || String::from_utf8_lossy(ext.value_bytes()).into_owned();
                        match ext.key_bytes() {
                            b"path" => path = Some(value()),
                            b"linkpath" => link = Some(value()),
                            b"size" => size = value().parse::<u64>().ok(),
                            b"GNU.sparse.name" => sparse_name = Some(value()),
                            b"GNU.sparse.realsize" => real_size = value().parse::<u64>().ok(),
                            _ => {}
                        }
                    }
                }
                _ => {}
            }
        }
        self.data_len = match size {
            Some(s) => s,
            None => h.entry_size()?,
        };
        // Decoded as reading decodes them, so edits find the entries listing shows.
        let path = sparse_name
            .or(path)
            .unwrap_or_else(|| crate::decode_name(&h.path_bytes(), charset).into_owned());
        let link = link.or_else(|| {
            h.link_name_bytes()
                .map(|l| crate::decode_name(&l, charset).into_owned())
        });
        if ArchivePath::is_root(&path) {
            return Ok(());
        }
        let Ok(archive_path) = ArchivePath::new(&path) else {
            return Ok(());
        };
        let kind = match h.entry_type() {
            EntryType::Regular | EntryType::Continuous | EntryType::GNUSparse => EntryKind::File,
            EntryType::Directory => EntryKind::Dir,
            EntryType::Symlink => EntryKind::Symlink(link.unwrap_or_default()),
            EntryType::Link => match link.as_deref().map(ArchivePath::new) {
                Some(Ok(target)) => EntryKind::Hardlink(target),
                _ => EntryKind::Special,
            },
            _ => EntryKind::Special,
        };
        let size = match (&kind, h.as_gnu()) {
            (EntryKind::File, Some(gnu)) if h.entry_type() == EntryType::GNUSparse => {
                gnu.real_size().unwrap_or(self.data_len)
            }
            (EntryKind::File, _) => real_size.unwrap_or(self.data_len),
            _ => 0,
        };
        self.entry = Some(Entry {
            meta: None,
            path: archive_path,
            kind,
            size,
            mode: h.mode().ok(),
            mtime: h.mtime().ok().map(|s| UNIX_EPOCH + Duration::from_secs(s)),
        });
        Ok(())
    }
}

/// Appends one 512-byte block; `false` at a clean end of input.
fn read_block(input: &mut impl Read, buf: &mut Vec<u8>) -> Result<bool> {
    let at = buf.len();
    buf.resize(at + BLOCK, 0);
    let mut filled = 0;
    while filled < BLOCK {
        match input.read(&mut buf[at + filled..]) {
            Ok(0) => break,
            Ok(n) => filled += n,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
            Err(e) => return Err(e.into()),
        }
    }
    match filled {
        0 => {
            buf.truncate(at);
            Ok(false)
        }
        BLOCK => Ok(true),
        _ => Err(corrupt("truncated header block")),
    }
}

/// Raw names and link targets in the headers of `prefix` (the start of a tar stream, cut
/// anywhere): ustar prefix and name, link names, GNU long names. Pax records are UTF-8 by
/// definition and left out. Stops at the end of the archive, a bad header, or the end of
/// `prefix`.
pub(crate) fn header_names(prefix: &[u8]) -> Vec<Vec<u8>> {
    let field = |b: &[u8]| b[..b.iter().position(|&c| c == 0).unwrap_or(b.len())].to_vec();
    let mut names = Vec::new();
    let mut at = 0usize;
    while let Some(block) = prefix.get(at..at + BLOCK) {
        if block.iter().all(|&b| b == 0) {
            break;
        }
        let h = Header::from_byte_slice(block);
        if h.cksum().ok() != Some(checksum(block)) {
            break;
        }
        let Ok(size) = h.entry_size() else { break };
        let kind = block[156];
        let data_at = at + BLOCK;
        match kind {
            b'L' | b'K' => {
                let len = usize::try_from(size).unwrap_or(usize::MAX);
                let end = data_at.saturating_add(len).min(prefix.len());
                if let Some(data) = prefix.get(data_at..end) {
                    names.push(field(data));
                }
            }
            b'x' | b'g' => {}
            _ => {
                let mut name = field(&block[..100]);
                let prefix_field = field(&block[345..500]);
                // POSIX ustar only: GNU headers keep times in that field.
                if &block[257..263] == b"ustar\0" && !prefix_field.is_empty() {
                    let mut full = prefix_field;
                    full.push(b'/');
                    full.append(&mut name);
                    name = full;
                }
                names.push(name);
                let link = field(&block[157..257]);
                if !link.is_empty() {
                    names.push(link);
                }
            }
        }
        let Some(next) = size
            .checked_next_multiple_of(BLOCK as u64)
            .and_then(|d| usize::try_from(d).ok())
            .and_then(|d| data_at.checked_add(d))
        else {
            break;
        };
        at = next;
    }
    names
}

fn checksum(block: &[u8]) -> u32 {
    block
        .iter()
        .enumerate()
        .map(|(i, &b)| {
            if (148..156).contains(&i) {
                32
            } else {
                u32::from(b)
            }
        })
        .sum()
}

fn padded(len: u64) -> u64 {
    len.div_ceil(BLOCK as u64) * BLOCK as u64
}

fn pad(out: &mut Vec<u8>) {
    out.resize(padded(out.len() as u64) as usize, 0);
}

/// `"<len> <key>=<value>\n"`, where `len` counts the whole record including itself.
fn pax_record(out: &mut Vec<u8>, key: &[u8], value: &[u8]) {
    let rest = key.len() + value.len() + 3;
    let mut len = rest + 1;
    while len != rest + len.to_string().len() {
        len = rest + len.to_string().len();
    }
    out.extend_from_slice(len.to_string().as_bytes());
    out.push(b' ');
    out.extend_from_slice(key);
    out.push(b'=');
    out.extend_from_slice(value);
    out.push(b'\n');
}

/// A GNU long name/link record (`././@LongLink`) carrying `name`.
fn long_record(out: &mut Vec<u8>, kind: EntryType, name: &[u8]) {
    let mut h = Header::new_gnu();
    set_field(&mut h.as_old_mut().name, b"././@LongLink");
    h.set_mode(0o644);
    h.set_uid(0);
    h.set_gid(0);
    h.set_mtime(0);
    h.set_size(name.len() as u64 + 1);
    h.set_entry_type(kind);
    h.set_cksum();
    out.extend_from_slice(h.as_bytes());
    out.extend_from_slice(name);
    out.push(0);
    pad(out);
}

/// Fills a fixed-size header field, truncating and NUL-padding.
fn set_field(field: &mut [u8], value: &[u8]) {
    let n = value.len().min(field.len());
    field[..n].copy_from_slice(&value[..n]);
    field[n..].fill(0);
}

fn corrupt(detail: &str) -> Error {
    Error::corrupt("tar", detail)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pax_lengths_count_themselves() {
        for value_len in [0, 5, 90, 95, 96, 994, 995, 996] {
            let mut out = Vec::new();
            pax_record(&mut out, b"path", &vec![b'a'; value_len]);
            let text = String::from_utf8(out.clone()).unwrap();
            let (len, _) = text.split_once(' ').unwrap();
            assert_eq!(len.parse::<usize>().unwrap(), out.len(), "{value_len}");
        }
    }
}
