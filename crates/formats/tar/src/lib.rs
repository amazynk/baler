//! Tar (ustar, GNU, pax) reading and writing for baler.

mod acl;
mod meta;
mod raw;

use std::{
    io::{self, BufReader, Cursor, Read},
    num::NonZeroUsize,
    sync::Arc,
    time::{Duration, UNIX_EPOCH},
};

use baler_core::{
    ArchiveInfo, ArchivePath, ArchiveWriter, DetailedVisitor, Encoder, Entry, EntryDetails,
    EntryKind, Error, Progress, Result, SourceEntry, StreamArchive, Visitor,
    io::{BUF_SIZE, read_ahead},
    progress::Counted,
    text::{self, Charset, Origin},
    time::unix_secs,
};
pub use raw::{RawRecord, TarScan};
use tar::{Archive, Builder, EntryType, Header};

pub struct TarReader<R: Read> {
    /// The input, and once read ahead (for `info` or the first visit) the bytes read and
    /// the charset picked.
    state: std::sync::Mutex<Ahead<R>>,
    charset: Option<Charset>,
}

/// Bytes read ahead and the charset picked from them.
type Looked = (Vec<u8>, Option<Charset>);

/// The archive over the bytes read ahead and the rest of the input.
type Joined<R> = Archive<io::Chain<Cursor<Vec<u8>>, R>>;

struct Ahead<R> {
    input: R,
    read: Option<std::result::Result<Looked, String>>,
}

impl<R: Read> Ahead<R> {
    fn fill(&mut self, given: Option<Charset>) {
        if self.read.is_none() {
            self.read = Some(
                look_ahead(&mut self.input, given)
                    .map(|(ahead, _, charset)| (ahead, charset))
                    .map_err(|e| e.to_string()),
            );
        }
    }
}

impl<R: Read + Send> TarReader<R> {
    pub fn new(reader: R) -> Self {
        Self {
            state: std::sync::Mutex::new(Ahead {
                input: reader,
                read: None,
            }),
            charset: None,
        }
    }

    /// Decodes names that are not UTF-8 with `charset` instead of detecting one.
    #[must_use]
    pub fn with_charset(mut self, charset: Option<Charset>) -> Self {
        self.charset = charset;
        self
    }

    /// The archive, its first [`DETECT_WINDOW`] bytes read ahead to detect the names'
    /// charset (unless one was given).
    fn open(self) -> Result<(Joined<R>, Option<Charset>)> {
        let mut state = self
            .state
            .into_inner()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        state.fill(self.charset);
        let (ahead, charset) = state
            .read
            .take()
            .expect("just filled")
            .map_err(|e| Error::Io(io::Error::other(e)))?;
        Ok((Archive::new(Cursor::new(ahead).chain(state.input)), charset))
    }
}

/// Bytes at the start of a tar stream whose headers' names decide the charset of names
/// that are not UTF-8 (tar records none), like zip's per-archive detection.
pub const DETECT_WINDOW: usize = 4 << 20;

/// Reads up to [`DETECT_WINDOW`] bytes of `input` and picks the charset for its names:
/// `given` if any, else the one detected over the names in that window. Returns the bytes
/// read, the rest of the input and the charset.
pub(crate) fn look_ahead<R: Read>(
    mut input: R,
    given: Option<Charset>,
) -> io::Result<(Vec<u8>, R, Option<Charset>)> {
    if given.is_some() {
        return Ok((Vec::new(), input, given));
    }
    // Room for the whole window up front: growing would copy what is read so far.
    let mut ahead = Vec::with_capacity(DETECT_WINDOW);
    (&mut input)
        .take(DETECT_WINDOW as u64)
        .read_to_end(&mut ahead)?;
    let charset = detect_charset(&ahead);
    Ok((ahead, input, charset))
}

/// The charset of the names in the headers of `prefix`, the start of a tar stream: `None`
/// when they are all ASCII or UTF-8 (names that are not then still get a guess of their
/// own).
#[must_use]
pub fn detect_charset(prefix: &[u8]) -> Option<Charset> {
    let names = raw::header_names(prefix);
    text::detect(names.iter().map(Vec::as_slice), Origin::Other).filter(|&c| c != Charset::UTF8)
}

/// A stored name or link target: UTF-8 when valid (pax names always are), else `charset`
/// (given, or detected over the archive), else the best guess for the name on its own.
#[must_use]
pub fn decode_name(raw: &[u8], charset: Option<Charset>) -> std::borrow::Cow<'_, str> {
    match (std::str::from_utf8(raw), charset) {
        (Ok(s), _) => std::borrow::Cow::Borrowed(s),
        (Err(_), Some(c)) => c.decode(raw),
        (Err(_), None) => text::decode_guess(raw, Origin::Other),
    }
}

impl<R: Read> std::fmt::Debug for TarReader<R> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("TarReader")
    }
}

impl<R: Read + Send> StreamArchive for TarReader<R> {
    fn info(&self) -> ArchiveInfo {
        let mut state = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        state.fill(self.charset);
        ArchiveInfo {
            name_charset: match &state.read {
                Some(Ok((_, charset))) => *charset,
                _ => None,
            },
            ..ArchiveInfo::default()
        }
    }

    fn visit(self: Box<Self>, visitor: &mut Visitor<'_>) -> Result<()> {
        let (mut archive, charset) = self.open()?;
        for item in archive.entries()? {
            let mut item = item?;
            if let Some((entry, sparse)) = convert(&mut item, charset)? {
                match sparse {
                    Some(real) => visitor(entry, &mut meta::SparseExpand::new(&mut item, real)?)?,
                    None => visitor(entry, &mut item)?,
                }
            }
        }
        // Reach EOF so outer layers (gzip/zstd trailers) verify their checksums.
        io::copy(&mut archive.into_inner(), &mut io::sink())?;
        Ok(())
    }

    fn visit_detailed(self: Box<Self>, visitor: &mut DetailedVisitor<'_>) -> Result<()> {
        let (mut archive, charset) = self.open()?;
        for item in archive.entries()? {
            let mut item = item?;
            let (entry, sparse) = match convert(&mut item, charset) {
                Ok(None) => continue,
                Ok(Some((entry, sparse))) => (Ok(entry), sparse),
                Err(e) => (Err(e), None),
            };
            // Only renamed entries pay for a copy of the stored name.
            let raw_name = {
                let raw_bytes = item.path_bytes();
                let raw = decode_name(&raw_bytes, charset);
                let renamed = entry.as_ref().map_or(true, |e| e.path.as_str() != raw);
                renamed.then(|| raw.into_owned())
            };
            let details = EntryDetails {
                raw_name,
                ..EntryDetails::default()
            };
            match sparse {
                Some(real) => {
                    visitor(
                        entry,
                        &details,
                        &mut meta::SparseExpand::new(&mut item, real)?,
                    )?;
                }
                None => visitor(entry, &details, &mut item)?,
            }
        }
        io::copy(&mut archive.into_inner(), &mut io::sink())?;
        Ok(())
    }
}

/// The entry, and for a PAX 1.0 sparse member its real size (its data must be expanded).
fn convert<R: Read>(
    item: &mut tar::Entry<'_, R>,
    charset: Option<Charset>,
) -> Result<Option<(Entry, Option<u64>)>> {
    let skip = matches!(
        item.header().entry_type(),
        EntryType::XGlobalHeader
            | EntryType::XHeader
            | EntryType::GNULongName
            | EntryType::GNULongLink
    );
    let pax = if skip {
        meta::PaxMeta::default()
    } else {
        meta::read(item)?
    };
    let header = item.header();
    let raw = match &pax.sparse {
        Some(sparse) => std::borrow::Cow::Borrowed(sparse.name.as_bytes()),
        None => item.path_bytes(),
    };
    let raw = decode_name(&raw, charset);
    if ArchivePath::is_root(&raw) {
        return Ok(None);
    }
    let link = || {
        item.link_name_bytes()
            .map(|l| decode_name(&l, charset).into_owned())
            .ok_or_else(|| Error::corrupt("tar", format!("link `{raw}` has no target")))
    };
    let kind = match header.entry_type() {
        EntryType::Regular | EntryType::Continuous | EntryType::GNUSparse => EntryKind::File,
        EntryType::Directory => EntryKind::Dir,
        EntryType::Symlink => EntryKind::Symlink(link()?),
        EntryType::Link => EntryKind::Hardlink(ArchivePath::new(&link()?)?),
        EntryType::XGlobalHeader
        | EntryType::XHeader
        | EntryType::GNULongName
        | EntryType::GNULongLink => {
            return Ok(None);
        }
        _ => EntryKind::Special,
    };
    let real_size = pax.sparse.as_ref().map(|s| s.real_size);
    Ok(Some((
        Entry {
            path: ArchivePath::new(&raw)?,
            size: if kind == EntryKind::File {
                real_size.unwrap_or_else(|| item.size())
            } else {
                0
            },
            kind,
            mode: header.mode().ok(),
            mtime: header
                .mtime()
                .ok()
                .map(|s| UNIX_EPOCH + Duration::from_secs(s)),
            meta: (!pax.meta.is_empty()).then(|| Arc::new(pax.meta)),
        },
        real_size,
    )))
}

pub struct TarWriter<'a> {
    builder: Builder<Box<dyn Encoder + 'a>>,
    threads: NonZeroUsize,
}

impl<'a> TarWriter<'a> {
    /// `threads` read small input files ahead of the (sequential) tar stream.
    #[must_use]
    pub fn new(output: Box<dyn Encoder + 'a>, threads: NonZeroUsize) -> Self {
        Self {
            builder: Builder::new(output),
            threads,
        }
    }

    /// The stream under the tar layer, for records copied verbatim from another archive.
    /// Only whole, block-aligned records may be written to it.
    pub fn raw(&mut self) -> &mut (dyn Encoder + 'a) {
        self.builder.get_mut().as_mut()
    }

    fn add(
        &mut self,
        source: &SourceEntry,
        loaded: Option<&[u8]>,
        progress: &dyn Progress,
    ) -> Result<()> {
        let entry = &source.entry;
        let path = entry.path.as_str();
        let mut header = Header::new_gnu();
        header.set_mtime(entry.mtime.map_or(0, unix_secs));
        if let Some(meta) = entry.meta.as_deref() {
            header.set_uid(meta.uid.unwrap_or(0));
            header.set_gid(meta.gid.unwrap_or(0));
            let mut records = meta::pax_records(meta);
            if entry.kind == EntryKind::File
                && let Some(regions) = &meta.sparse
                && let Some(layout) = meta::sparse_layout(path, entry.size, regions)
            {
                records.extend(layout.records);
                self.append_records(&records)?;
                return self.add_sparse(
                    source,
                    loaded,
                    regions,
                    layout.map,
                    layout.stored,
                    progress,
                );
            }
            self.append_records(&records)?;
        }
        match &entry.kind {
            EntryKind::File => {
                header.set_entry_type(EntryType::Regular);
                header.set_size(entry.size);
                header.set_mode(entry.mode.unwrap_or(0o644));
                let data: Box<dyn Read + '_> = match loaded {
                    Some(bytes) => Box::new(bytes),
                    None => Box::new(BufReader::with_capacity(BUF_SIZE, source.data.open()?)),
                };
                let data = Counted::new(data, progress);
                let mut data = ExactLen::new(data, entry.size);
                self.builder.append_data(&mut header, path, &mut data)?;
                if data.padded > 0 {
                    progress.warn(&format!(
                        "`{path}` shrank while archiving; padded {} bytes",
                        data.padded
                    ));
                }
            }
            EntryKind::Dir => {
                header.set_entry_type(EntryType::Directory);
                header.set_size(0);
                header.set_mode(entry.mode.unwrap_or(0o755));
                self.builder
                    .append_data(&mut header, format!("{path}/"), io::empty())?;
            }
            EntryKind::Symlink(target) => {
                header.set_entry_type(EntryType::Symlink);
                header.set_size(0);
                header.set_mode(entry.mode.unwrap_or(0o777));
                self.builder.append_link(&mut header, path, target)?;
            }
            EntryKind::Hardlink(target) => {
                header.set_entry_type(EntryType::Link);
                header.set_size(0);
                header.set_mode(entry.mode.unwrap_or(0o644));
                self.builder
                    .append_link(&mut header, path, target.as_str())?;
            }
            EntryKind::Special => progress.warn(&format!("skipping special file `{path}`")),
        }
        Ok(())
    }
}

impl TarWriter<'_> {
    fn append_records(&mut self, records: &[(String, Vec<u8>)]) -> Result<()> {
        if !records.is_empty() {
            self.builder
                .append_pax_extensions(records.iter().map(|(k, v)| (k.as_str(), v.as_slice())))?;
        }
        Ok(())
    }

    /// A sparse file as a PAX 1.0 member: map, then only the data regions.
    fn add_sparse(
        &mut self,
        source: &SourceEntry,
        loaded: Option<&[u8]>,
        regions: &[(u64, u64)],
        map: Vec<u8>,
        stored: u64,
        progress: &dyn Progress,
    ) -> Result<()> {
        let entry = &source.entry;
        let path = entry.path.as_str();
        let (dir, file) = path.rsplit_once('/').map_or(("", path), |(d, f)| (d, f));
        let member = if dir.is_empty() {
            format!("GNUSparseFile.0/{file}")
        } else {
            format!("{dir}/GNUSparseFile.0/{file}")
        };
        let mut header = Header::new_gnu();
        header.set_mtime(entry.mtime.map_or(0, unix_secs));
        if let Some(meta) = entry.meta.as_deref() {
            header.set_uid(meta.uid.unwrap_or(0));
            header.set_gid(meta.gid.unwrap_or(0));
        }
        header.set_entry_type(EntryType::Regular);
        header.set_size(stored);
        header.set_mode(entry.mode.unwrap_or(0o644));
        let body: Box<dyn Read + '_> = match loaded {
            Some(bytes) => Box::new(meta::Regions::new(Cursor::new(bytes), regions)),
            None => Box::new(meta::Regions::new(source.data.open_seekable()?, regions)),
        };
        let data = Counted::new(Cursor::new(map).chain(body), progress);
        let mut data = ExactLen::new(data, stored);
        self.builder.append_data(&mut header, member, &mut data)?;
        Ok(())
    }
}

impl ArchiveWriter for TarWriter<'_> {
    fn add_all(&mut self, entries: &[SourceEntry], progress: &dyn Progress) -> Result<()> {
        let threads = self.threads;
        read_ahead(entries, threads, |e, loaded| {
            self.add(e, loaded.as_deref(), progress)
        })
    }

    fn finish(self: Box<Self>) -> Result<()> {
        self.builder.into_inner()?.finish()?;
        Ok(())
    }
}

impl std::fmt::Debug for TarWriter<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("TarWriter")
    }
}

/// Yields exactly `len` bytes: truncates a file that grew, zero-pads one that shrank,
/// so the header's size always matches and the archive stays valid.
struct ExactLen<R> {
    inner: io::Take<R>,
    remaining: u64,
    padded: u64,
}

impl<R: Read> ExactLen<R> {
    fn new(inner: R, len: u64) -> Self {
        Self {
            inner: inner.take(len),
            remaining: len,
            padded: 0,
        }
    }
}

impl<R: Read> Read for ExactLen<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let want = buf
            .len()
            .min(usize::try_from(self.remaining).unwrap_or(usize::MAX));
        if want == 0 {
            return Ok(0);
        }
        let mut n = self.inner.read(&mut buf[..want])?;
        if n == 0 {
            buf[..want].fill(0);
            self.padded += want as u64;
            n = want;
        }
        self.remaining -= n as u64;
        Ok(n)
    }
}

#[cfg(test)]
mod tests {
    use std::sync::{Arc, Mutex};

    use baler_core::{Data, NoProgress, codec::Plain};

    use super::*;

    #[test]
    fn round_trip() {
        struct Shared(Arc<Mutex<Vec<u8>>>);
        impl io::Write for Shared {
            fn write(&mut self, b: &[u8]) -> io::Result<usize> {
                self.0.lock().unwrap().extend_from_slice(b);
                Ok(b.len())
            }
            fn flush(&mut self) -> io::Result<()> {
                Ok(())
            }
        }
        let buf = Arc::new(Mutex::new(Vec::new()));
        let long = format!("dir/{}", "x".repeat(150));
        let entries = vec![
            SourceEntry {
                entry: Entry::new(ArchivePath::new("dir").unwrap(), EntryKind::Dir),
                data: Data::None,
            },
            SourceEntry {
                entry: Entry::file(ArchivePath::new(&long).unwrap(), 5),
                data: Data::Bytes(Arc::from(&b"hello"[..])),
            },
            SourceEntry {
                entry: Entry::new(
                    ArchivePath::new("dir/ln").unwrap(),
                    EntryKind::Symlink("../t".into()),
                ),
                data: Data::None,
            },
        ];
        let mut w = Box::new(TarWriter::new(
            Box::new(Plain(Shared(buf.clone()))),
            NonZeroUsize::new(2).unwrap(),
        ));
        w.add_all(&entries, &NoProgress).unwrap();
        w.finish().unwrap();

        let bytes = buf.lock().unwrap().clone();
        let mut seen = Vec::new();
        Box::new(TarReader::new(&bytes[..]))
            .visit(&mut |e, r| {
                let mut body = String::new();
                r.read_to_string(&mut body)?;
                seen.push((e.path.to_string(), e.kind, body));
                Ok(())
            })
            .unwrap();
        assert_eq!(seen[0], ("dir".into(), EntryKind::Dir, String::new()));
        assert_eq!(seen[1], (long, EntryKind::File, "hello".into()));
        assert_eq!(seen[2].1, EntryKind::Symlink("../t".into()));
    }

    /// ACLs go out as `SCHILY.acl.*` text and come back as the same binary attributes;
    /// other attributes stay `SCHILY.xattr.*`.
    #[test]
    fn acls_round_trip_as_text_records() {
        let access = {
            let mut b = 2u32.to_le_bytes().to_vec();
            for (tag, perms, id) in [
                (1u16, 6u16, u32::MAX),
                (2, 4, 4242),
                (4, 4, u32::MAX),
                (0x10, 4, u32::MAX),
                (0x20, 0, u32::MAX),
            ] {
                b.extend_from_slice(&tag.to_le_bytes());
                b.extend_from_slice(&perms.to_le_bytes());
                b.extend_from_slice(&id.to_le_bytes());
            }
            b
        };
        let mut entry = Entry::file(ArchivePath::new("f").unwrap(), 2);
        entry.meta = Some(Arc::new(baler_core::Meta {
            xattrs: vec![
                ("system.posix_acl_access".into(), access.clone()),
                ("user.note".into(), b"hi".to_vec()),
            ],
            ..baler_core::Meta::default()
        }));
        let mut out = Vec::new();
        {
            let mut w = Box::new(TarWriter::new(
                Box::new(Plain(&mut out)),
                NonZeroUsize::new(1).unwrap(),
            ));
            let source = SourceEntry {
                entry,
                data: Data::Bytes(Arc::from(&b"ok"[..])),
            };
            w.add_all(&[source], &NoProgress).unwrap();
            w.finish().unwrap();
        }
        let text = String::from_utf8_lossy(&out);
        assert!(text.contains("SCHILY.acl.access=user::rw-,user:"), "{text}");
        assert!(text.contains(":r--:4242,group::r--,mask::r--,other::---"));
        assert!(!text.contains("SCHILY.xattr.system.posix_acl_access"));
        assert!(text.contains("SCHILY.xattr.user.note=hi"));
        let mut xattrs = Vec::new();
        Box::new(TarReader::new(&out[..]))
            .visit(&mut |e, _| {
                xattrs = e.meta.as_ref().map_or_default(|m| m.xattrs.clone());
                Ok(())
            })
            .unwrap();
        xattrs.sort();
        assert_eq!(
            xattrs,
            [
                ("system.posix_acl_access".to_owned(), access),
                ("user.note".to_owned(), b"hi".to_vec()),
            ]
        );
    }

    /// GNU tar's `--acls` text: libacl's multi-line form with names, not ids.
    #[test]
    fn reads_gnu_tar_multi_line_acls() {
        let text = "user::rw-\nuser:4242:r--\ngroup::r--\nmask::r--\nother::r--\n";
        let body = format!(" SCHILY.acl.access={text}\n");
        // The length prefix counts itself (two digits here).
        let record = format!("{}{body}", body.len() + 2);
        assert_eq!(record.len().to_string().len(), 2);
        let mut builder = Builder::new(Vec::new());
        let mut pax = Header::new_ustar();
        pax.set_entry_type(EntryType::XHeader);
        pax.set_size(record.len() as u64);
        pax.set_cksum();
        builder.append(&pax, record.as_bytes()).unwrap();
        let mut header = Header::new_ustar();
        header.set_size(2);
        header.set_mode(0o644);
        header.set_cksum();
        builder.append_data(&mut header, "f", &b"ok"[..]).unwrap();
        let out = builder.into_inner().unwrap();
        let mut xattrs = Vec::new();
        Box::new(TarReader::new(&out[..]))
            .visit(&mut |e, _| {
                xattrs = e.meta.as_ref().map_or_default(|m| m.xattrs.clone());
                Ok(())
            })
            .unwrap();
        assert_eq!(xattrs.len(), 1, "{xattrs:?}");
        assert_eq!(xattrs[0].0, "system.posix_acl_access");
        // user:4242:r-- is the second entry (tag 2, perms 4, id 4242).
        assert_eq!(&xattrs[0].1[12..20], &[2, 0, 4, 0, 0x92, 0x10, 0, 0]);
    }

    #[test]
    fn exact_len_pads_and_truncates() {
        let mut out = Vec::new();
        ExactLen::new(&b"abc"[..], 5).read_to_end(&mut out).unwrap();
        assert_eq!(out, b"abc\0\0");
        out.clear();
        ExactLen::new(&b"abcdef"[..], 2)
            .read_to_end(&mut out)
            .unwrap();
        assert_eq!(out, b"ab");
    }
}
