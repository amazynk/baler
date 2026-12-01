//! Shared plumbing for baler's disk-image and file-system readers.
//!
//! A [`Volume`] is random-access bytes: an archive [`Blob`](baler_core::io::Blob), a slice
//! of one (a partition), or a virtual disk decoded on demand (DMG, VHD, VHDX). File systems
//! read their metadata with positioned reads and describe each file's contents as [`Data`]:
//! runs of blocks on the volume (holes read as zeros), a few inline bytes, or something
//! only the file system itself can decode (compressed NTFS, `SquashFS` blocks). Nothing is
//! loaded whole: contents stream from the volume when an entry is visited.
//!
//! Each file system produces a [`Listing`]; a [`DiskBuilder`] places one or more of them
//! (one per partition) under path prefixes and turns them into a single
//! [`IndexedArchive`](baler_core::IndexedArchive).

use std::{
    borrow::Cow,
    collections::HashMap,
    io::{self, Cursor, Read, Seek, SeekFrom},
    sync::{Arc, Mutex},
};

use baler_core::{ArchivePath, EntryKind, Error, Meta, Result, io::BlobReader};
use baler_format_legacy::{Container, Member, MemberIndex};

/// Directory trees deeper than this are treated as corrupt (or as loops).
pub const MAX_DEPTH: usize = 256;
/// Entries per image, across all partitions.
pub const MAX_ENTRIES: usize = 1 << 22;
/// Largest piece of metadata (a directory, an inode table, a B-tree node run) read whole.
pub const MAX_METADATA: u64 = 256 << 20;

/// Random-access bytes.
pub trait ReadAt: Send + Sync {
    /// Reads up to `buf.len()` bytes at `offset`. Short only at the end of the volume.
    fn read_at(&self, offset: u64, buf: &mut [u8]) -> io::Result<usize>;

    fn size(&self) -> u64;
}

pub type Volume = Arc<dyn ReadAt>;

/// A volume over an archive's bytes.
#[derive(Debug)]
pub struct BlobVolume {
    src: BlobReader,
    size: u64,
}

impl BlobVolume {
    pub fn new(src: BlobReader) -> Result<Self> {
        let size = src.clone().seek(SeekFrom::End(0))?;
        Ok(Self { src, size })
    }

    pub fn volume(src: BlobReader) -> Result<Volume> {
        Ok(Arc::new(Self::new(src)?))
    }
}

impl ReadAt for BlobVolume {
    fn read_at(&self, offset: u64, buf: &mut [u8]) -> io::Result<usize> {
        if offset >= self.size || buf.is_empty() {
            return Ok(0);
        }
        let want = buf
            .len()
            .min(usize::try_from(self.size - offset).unwrap_or(usize::MAX));
        let mut r = self.src.clone();
        r.seek(SeekFrom::Start(offset))?;
        let mut got = 0;
        while got < want {
            match r.read(&mut buf[got..want]) {
                Ok(0) => break,
                Ok(n) => got += n,
                Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
                Err(e) => return Err(e),
            }
        }
        Ok(got)
    }

    fn size(&self) -> u64 {
        self.size
    }
}

/// Bytes in memory (decoded metadata, tests).
#[derive(Debug)]
pub struct MemVolume(pub Vec<u8>);

impl ReadAt for MemVolume {
    fn read_at(&self, offset: u64, buf: &mut [u8]) -> io::Result<usize> {
        let start = usize::try_from(offset)
            .unwrap_or(usize::MAX)
            .min(self.0.len());
        let n = buf.len().min(self.0.len() - start);
        buf[..n].copy_from_slice(&self.0[start..start + n]);
        Ok(n)
    }

    fn size(&self) -> u64 {
        self.0.len() as u64
    }
}

/// `len` bytes of another volume starting at `start` (a partition), clamped to its end.
pub struct Slice {
    inner: Volume,
    start: u64,
    len: u64,
}

impl Slice {
    #[must_use]
    pub fn volume(inner: Volume, start: u64, len: u64) -> Volume {
        let size = inner.size();
        let start = start.min(size);
        let len = len.min(size - start);
        Arc::new(Self { inner, start, len })
    }
}

impl std::fmt::Debug for Slice {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Slice")
            .field("start", &self.start)
            .field("len", &self.len)
            .finish_non_exhaustive()
    }
}

impl ReadAt for Slice {
    fn read_at(&self, offset: u64, buf: &mut [u8]) -> io::Result<usize> {
        if offset >= self.len {
            return Ok(0);
        }
        let n = buf
            .len()
            .min(usize::try_from(self.len - offset).unwrap_or(usize::MAX));
        self.inner.read_at(self.start + offset, &mut buf[..n])
    }

    fn size(&self) -> u64 {
        self.len
    }
}

/// Fills `buf` from `offset`, failing if the volume ends first.
pub fn read_exact_at(
    vol: &dyn ReadAt,
    offset: u64,
    buf: &mut [u8],
    format: &'static str,
) -> Result<()> {
    let mut got = 0;
    while got < buf.len() {
        let at = offset
            .checked_add(got as u64)
            .ok_or_else(|| Error::corrupt(format, "offset overflows"))?;
        match vol.read_at(at, &mut buf[got..]) {
            Ok(0) => return Err(Error::corrupt(format, "truncated image")),
            Ok(n) => got += n,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
            Err(e) => return Err(e.into()),
        }
    }
    Ok(())
}

/// Reads `len` bytes at `offset`, refusing ranges past the volume or over
/// [`MAX_METADATA`] before allocating.
pub fn read_vec(vol: &dyn ReadAt, offset: u64, len: u64, format: &'static str) -> Result<Vec<u8>> {
    if len > MAX_METADATA {
        return Err(Error::corrupt(format, "structure too large"));
    }
    if offset.checked_add(len).is_none_or(|end| end > vol.size()) {
        return Err(Error::corrupt(
            format,
            "structure runs past the end of the image",
        ));
    }
    let mut buf = vec![0; len as usize];
    read_exact_at(vol, offset, &mut buf, format)?;
    Ok(buf)
}

/// A sequential reader over `[start, end)` of a volume.
pub struct VolumeReader {
    vol: Volume,
    pos: u64,
    end: u64,
}

impl VolumeReader {
    #[must_use]
    pub fn new(vol: Volume, start: u64, len: u64) -> Self {
        let end = start.saturating_add(len).min(vol.size());
        Self {
            vol,
            pos: start.min(end),
            end,
        }
    }
}

impl std::fmt::Debug for VolumeReader {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("VolumeReader")
            .field("pos", &self.pos)
            .field("end", &self.end)
            .finish_non_exhaustive()
    }
}

impl Read for VolumeReader {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let n = buf
            .len()
            .min(usize::try_from(self.end - self.pos).unwrap_or(usize::MAX));
        if n == 0 {
            return Ok(0);
        }
        let got = self.vol.read_at(self.pos, &mut buf[..n])?;
        if got == 0 {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "image ends inside a file",
            ));
        }
        self.pos += got as u64;
        Ok(got)
    }
}

/// A stretch of a file's contents: `len` bytes at volume offset `start`, or a hole of
/// zeros when `start` is `None`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Run {
    pub start: Option<u64>,
    pub len: u64,
}

impl Run {
    #[must_use]
    pub fn at(start: u64, len: u64) -> Self {
        Self {
            start: Some(start),
            len,
        }
    }

    #[must_use]
    pub fn hole(len: u64) -> Self {
        Self { start: None, len }
    }
}

/// Appends a run, merging it with the previous one when they are contiguous.
pub fn push_run(runs: &mut Vec<Run>, run: Run) {
    if run.len == 0 {
        return;
    }
    if let Some(last) = runs.last_mut() {
        match (last.start, run.start) {
            (Some(a), Some(b)) if a.checked_add(last.len) == Some(b) => {
                last.len += run.len;
                return;
            }
            (None, None) => {
                last.len += run.len;
                return;
            }
            _ => {}
        }
    }
    runs.push(run);
}

/// Reads `buf.len()` bytes at `offset` within a file made of `runs` (holes read as zeros).
pub fn read_runs_at(
    vol: &dyn ReadAt,
    runs: &[Run],
    offset: u64,
    buf: &mut [u8],
    format: &'static str,
) -> Result<()> {
    let mut pos = 0u64;
    let mut done = 0usize;
    for r in runs {
        if done == buf.len() {
            break;
        }
        let at = offset + done as u64;
        if at >= pos + r.len {
            pos += r.len;
            continue;
        }
        let within = at - pos;
        let n = (buf.len() - done).min(usize::try_from(r.len - within).unwrap_or(usize::MAX));
        match r.start {
            Some(s) => read_exact_at(vol, s + within, &mut buf[done..done + n], format)?,
            None => buf[done..done + n].fill(0),
        }
        done += n;
        pos += r.len;
    }
    if done < buf.len() {
        return Err(Error::corrupt(format, "read past the end of a file's runs"));
    }
    Ok(())
}

/// Cuts runs to `size` bytes in total.
pub fn truncate_runs(runs: &mut Vec<Run>, size: u64) {
    let mut left = size;
    runs.retain_mut(|r| {
        if left == 0 {
            return false;
        }
        r.len = r.len.min(left);
        left -= r.len;
        true
    });
}

/// Reads `size` bytes through a list of runs. Past the last run it reads zeros (file
/// systems leave the tail of sparse or preallocated files unmapped).
pub struct RunReader<R: AsRef<[Run]>> {
    vol: Volume,
    runs: R,
    at: usize,
    off: u64,
    left: u64,
}

impl<R: AsRef<[Run]>> RunReader<R> {
    pub fn new(vol: Volume, runs: R, size: u64) -> Self {
        Self {
            vol,
            runs,
            at: 0,
            off: 0,
            left: size,
        }
    }
}

impl<R: AsRef<[Run]>> std::fmt::Debug for RunReader<R> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RunReader")
            .field("at", &self.at)
            .field("left", &self.left)
            .finish_non_exhaustive()
    }
}

impl<R: AsRef<[Run]>> Read for RunReader<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let runs = self.runs.as_ref();
        while self.at < runs.len() && self.off >= runs[self.at].len {
            self.at += 1;
            self.off = 0;
        }
        let cap = buf
            .len()
            .min(usize::try_from(self.left).unwrap_or(usize::MAX));
        if cap == 0 {
            return Ok(0);
        }
        let (start, avail) = match runs.get(self.at) {
            Some(run) => (run.start, run.len - self.off),
            None => (None, self.left),
        };
        let n = cap.min(usize::try_from(avail).unwrap_or(usize::MAX));
        let got = match start {
            None => {
                buf[..n].fill(0);
                n
            }
            Some(s) => {
                let got = self.vol.read_at(s + self.off, &mut buf[..n])?;
                if got == 0 {
                    return Err(io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        "file data runs past the end of the image",
                    ));
                }
                got
            }
        };
        self.off += got as u64;
        self.left -= got as u64;
        Ok(got)
    }
}

/// Where a file's contents come from.
#[derive(Debug, Clone)]
pub enum Data {
    Empty,
    /// Blocks of the file system's volume.
    Runs(Arc<[Run]>),
    /// Stored in the metadata itself (resident NTFS data, ext4 inline data).
    Inline(Arc<[u8]>),
    /// Something only the file system can decode; the number is its own reference.
    Custom(u64),
    /// Listed, but its contents cannot be read; opening it fails with this reason.
    Unreadable(Arc<str>),
}

impl Data {
    /// File data that cannot be read, for this reason.
    #[must_use]
    pub fn unreadable(why: impl Into<Arc<str>>) -> Self {
        Self::Unreadable(why.into())
    }
}

/// What a file-system reader contributes beyond its listing.
pub trait FileSystem: Send + Sync {
    /// The volume [`Data::Runs`] refer to.
    fn volume(&self) -> &Volume;

    /// Opens [`Data::Custom`] contents, `size` bytes long.
    fn open_custom(&self, id: u64, size: u64) -> Result<Box<dyn Read + Send + '_>> {
        let _ = (id, size);
        Err(Error::Unsupported("this kind of file data".into()))
    }

    /// How a file is stored, for display.
    fn method(&self, data: &Data) -> Option<Cow<'static, str>> {
        let _ = data;
        None
    }
}

/// One file system's entries, named relative to its root.
pub struct Listing {
    pub fs: Box<dyn FileSystem>,
    pub members: Vec<Member<Data>>,
    /// Extended attributes and owners of some members, by index in `members`.
    pub meta: HashMap<usize, Arc<Meta>>,
    /// Things worth telling about the volume (a journal replayed, an unclean shutdown);
    /// they show as the archive's comment.
    pub notes: Vec<String>,
    /// The code page names stored without one were decoded with, when any needed one.
    pub name_charset: Option<baler_core::text::Charset>,
}

impl Listing {
    #[must_use]
    pub fn new(fs: Box<dyn FileSystem>, members: Vec<Member<Data>>) -> Self {
        Self {
            fs,
            members,
            meta: HashMap::new(),
            notes: Vec::new(),
            name_charset: None,
        }
    }
}

impl std::fmt::Debug for Listing {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Listing")
            .field("members", &self.members.len())
            .finish_non_exhaustive()
    }
}

/// Plain bytes as a file system with nothing in it but [`Data::Runs`]: raw partitions,
/// boot images, undecodable disks.
#[derive(Debug)]
pub struct RawFs(pub Volume);

impl std::fmt::Debug for dyn ReadAt {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "Volume({} bytes)", self.size())
    }
}

impl FileSystem for RawFs {
    fn volume(&self) -> &Volume {
        &self.0
    }
}

/// An entry's place in a [`Disk`]: which file system, and its data there.
#[derive(Debug, Clone)]
pub struct Loc {
    pub part: usize,
    pub data: Data,
    pub meta: Option<Arc<Meta>>,
}

/// Every file system of an image, as one archive.
pub struct Disk {
    parts: Vec<Box<dyn FileSystem>>,
    notes: Vec<String>,
    name_charset: Option<baler_core::text::Charset>,
}

impl std::fmt::Debug for Disk {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Disk")
            .field("parts", &self.parts.len())
            .field("notes", &self.notes)
            .field("name_charset", &self.name_charset)
            .finish()
    }
}

impl Container for Disk {
    type Meta = Loc;

    fn open<'a>(
        &'a self,
        _src: &BlobReader,
        member: &'a Member<Loc>,
    ) -> Result<Box<dyn Read + Send + 'a>> {
        let fs = self
            .parts
            .get(member.meta.part)
            .ok_or_else(|| Error::Invalid("no such partition".into()))?;
        open_data(&**fs, &member.meta.data, member.size)
    }

    fn method(&self, member: &Member<Loc>) -> Option<Cow<'static, str>> {
        self.parts
            .get(member.meta.part)
            .and_then(|fs| fs.method(&member.meta.data))
    }

    fn entry_meta(&self, member: &Member<Loc>) -> Option<Arc<Meta>> {
        member.meta.meta.clone()
    }

    /// A locked folder ([`DiskBuilder::locked_because`]) says why it is empty.
    fn comment(&self, member: &Member<Loc>) -> Option<String> {
        match (&member.kind, &member.meta.data) {
            (EntryKind::Dir, Data::Unreadable(why)) => Some(format!("not readable: {why}")),
            _ => None,
        }
    }

    fn info(&self) -> baler_core::ArchiveInfo {
        baler_core::ArchiveInfo {
            comment: (!self.notes.is_empty()).then(|| self.notes.join("\n")),
            name_charset: self.name_charset,
        }
    }
}

/// Opens `size` bytes of `data` on `fs`.
pub fn open_data<'a>(
    fs: &'a dyn FileSystem,
    data: &Data,
    size: u64,
) -> Result<Box<dyn Read + Send + 'a>> {
    Ok(match data {
        Data::Empty => Box::new(io::empty()),
        Data::Runs(runs) => Box::new(RunReader::new(fs.volume().clone(), runs.clone(), size)),
        Data::Inline(bytes) => {
            if (bytes.len() as u64) < size {
                return Err(Error::Invalid("inline data shorter than the file".into()));
            }
            Box::new(Cursor::new(bytes.clone()).take(size))
        }
        Data::Custom(id) => fs.open_custom(*id, size)?,
        Data::Unreadable(why) => return Err(Error::Unsupported(why.to_string())),
    })
}

/// Reads a small file whole (a symlink target, a decmpfs header), up to `max` bytes.
pub fn read_small(fs: &dyn FileSystem, data: &Data, size: u64, max: u64) -> Result<Vec<u8>> {
    if size > max {
        return Err(Error::Invalid("file too large to read as metadata".into()));
    }
    let mut out = Vec::new();
    open_data(fs, data, size)?.read_to_end(&mut out)?;
    Ok(out)
}

/// Collects listings under path prefixes into one archive.
#[derive(Default)]
pub struct DiskBuilder {
    parts: Vec<Box<dyn FileSystem>>,
    members: Vec<Member<Loc>>,
    notes: Vec<String>,
    name_charset: Option<baler_core::text::Charset>,
}

impl std::fmt::Debug for DiskBuilder {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DiskBuilder")
            .field("parts", &self.parts.len())
            .field("notes", &self.notes)
            .field("name_charset", &self.name_charset)
            .field("members", &self.members.len())
            .finish()
    }
}

impl DiskBuilder {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.members.is_empty()
    }

    /// Adds a file system's entries below `prefix` (`""` for the root), with a directory
    /// entry for the prefix itself.
    pub fn mount(&mut self, prefix: &str, listing: Listing) -> Result<()> {
        if self.members.len() + listing.members.len() > MAX_ENTRIES {
            return Err(Error::Invalid("too many entries in the image".into()));
        }
        let part = self.parts.len();
        self.parts.push(listing.fs);
        self.name_charset = self.name_charset.or(listing.name_charset);
        for note in listing.notes {
            self.notes.push(if prefix.is_empty() {
                note
            } else {
                format!("{prefix}: {note}")
            });
        }
        if !prefix.is_empty() {
            self.members.push(Member::new(
                prefix.to_owned(),
                EntryKind::Dir,
                Loc {
                    part,
                    data: Data::Empty,
                    meta: None,
                },
            ));
        }
        let mut metas = listing.meta;
        for (i, m) in listing.members.into_iter().enumerate() {
            let kind = match m.kind {
                EntryKind::Hardlink(target) if !prefix.is_empty() => {
                    EntryKind::Hardlink(ArchivePath::new(&join(prefix, target.as_str()))?)
                }
                other => other,
            };
            self.members.push(Member {
                name: join(prefix, &m.name),
                kind,
                size: m.size,
                mode: m.mode,
                mtime: m.mtime,
                offset: m.offset,
                packed: m.packed,
                crc32: m.crc32,
                encrypted: m.encrypted,
                meta: Loc {
                    part,
                    data: m.meta,
                    meta: metas.remove(&i),
                },
            });
        }
        Ok(())
    }

    /// Adds an empty folder named `name`.
    pub fn dir(&mut self, name: &str) {
        let part = self.parts.len();
        self.parts
            .push(Box::new(RawFs(Arc::new(MemVolume(Vec::new())))));
        self.members.push(Member::new(
            name.to_owned(),
            EntryKind::Dir,
            Loc {
                part,
                data: Data::Empty,
                meta: None,
            },
        ));
    }

    /// Adds `vol` as one plain file named `name`.
    pub fn raw(&mut self, name: &str, vol: Volume) {
        let size = vol.size();
        let part = self.parts.len();
        self.parts.push(Box::new(RawFs(vol)));
        let mut m = Member::new(
            name.to_owned(),
            EntryKind::File,
            Loc {
                part,
                data: Data::Runs(vec![Run::at(0, size)].into()),
                meta: None,
            },
        );
        m.size = size;
        m.packed = size;
        self.members.push(m);
    }

    /// Adds a folder for something listed but not readable (an encrypted volume): empty,
    /// and marked encrypted so listings show why.
    pub fn locked(&mut self, name: &str) {
        self.locked_because(name, "");
    }

    /// Like [`DiskBuilder::locked`], saying why (shown as the folder's comment, and in the
    /// warning extracting it gives).
    pub fn locked_because(&mut self, name: &str, why: &str) {
        let part = self.parts.len();
        self.parts
            .push(Box::new(RawFs(Arc::new(MemVolume(Vec::new())))));
        let mut m = Member::new(
            name.to_owned(),
            EntryKind::Dir,
            Loc {
                part,
                data: if why.is_empty() {
                    Data::Empty
                } else {
                    Data::unreadable(why)
                },
                meta: None,
            },
        );
        m.encrypted = true;
        self.members.push(m);
    }

    /// The archive; `src` is only kept for the index's bookkeeping.
    #[must_use]
    pub fn finish(self, src: BlobReader) -> MemberIndex<Disk> {
        MemberIndex::new(
            Disk {
                parts: self.parts,
                notes: self.notes,
                name_charset: self.name_charset,
            },
            self.members,
            src,
        )
    }
}

/// Decodes one compressed block whole with a stream codec, refusing more than `max` bytes
/// of output (decompression bombs).
pub fn decode_block(
    codec: &dyn baler_core::Codec,
    input: &[u8],
    max: usize,
    format: &'static str,
) -> Result<Vec<u8>> {
    let mut out = Vec::new();
    codec
        .decoder(Box::new(input))?
        .take(max as u64 + 1)
        .read_to_end(&mut out)?;
    if out.len() > max {
        return Err(Error::corrupt(format, "block decodes larger than it may"));
    }
    Ok(out)
}

/// `dir/name`, or `name` at the root.
#[must_use]
pub fn join(dir: &str, name: &str) -> String {
    if dir.is_empty() {
        name.to_owned()
    } else {
        format!("{dir}/{name}")
    }
}

/// A directory entry's name made safe as one path component: `None` for `.`, `..` and
/// empty names (which are skipped), with `/` and NUL replaced.
#[must_use]
pub fn component(name: &str) -> Option<String> {
    match name {
        "" | "." | ".." => None,
        _ => Some(name.replace(['/', '\0'], "_")),
    }
}

/// A small shared cache of decoded blocks (DMG chunks, `SquashFS` fragments), so parallel
/// readers and neighbouring files do not decode the same block again.
pub struct BlockCache {
    slots: Mutex<Vec<(u64, Arc<[u8]>)>>,
    cap: usize,
}

impl std::fmt::Debug for BlockCache {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("BlockCache")
            .field("cap", &self.cap)
            .finish_non_exhaustive()
    }
}

impl BlockCache {
    #[must_use]
    pub fn new(cap: usize) -> Self {
        Self {
            slots: Mutex::new(Vec::with_capacity(cap)),
            cap: cap.max(1),
        }
    }

    /// The block for `key`, decoding it with `decode` on a miss (outside the lock).
    pub fn get(&self, key: u64, decode: impl FnOnce() -> Result<Vec<u8>>) -> Result<Arc<[u8]>> {
        {
            let mut slots = self
                .slots
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if let Some(i) = slots.iter().position(|(k, _)| *k == key) {
                let hit = slots.remove(i);
                let data = hit.1.clone();
                slots.push(hit);
                return Ok(data);
            }
        }
        let data: Arc<[u8]> = decode()?.into();
        let mut slots = self
            .slots
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if !slots.iter().any(|(k, _)| *k == key) {
            if slots.len() >= self.cap {
                slots.remove(0);
            }
            slots.push((key, data.clone()));
        }
        Ok(data)
    }
}

macro_rules! int_readers {
    ($($name:ident: $t:ty, $from:ident;)*) => {$(
        /// Reads an integer at `at`, or 0 when `b` is too short (callers check lengths
        /// of the structures they parse up front).
        #[must_use]
        pub fn $name(b: &[u8], at: usize) -> $t {
            const N: usize = std::mem::size_of::<$t>();
            b.get(at..at.wrapping_add(N))
                .and_then(|s| <[u8; N]>::try_from(s).ok())
                .map_or(0, <$t>::$from)
        }
    )*};
}

int_readers! {
    le16: u16, from_le_bytes;
    le32: u32, from_le_bytes;
    le64: u64, from_le_bytes;
    be16: u16, from_be_bytes;
    be32: u32, from_be_bytes;
    be64: u64, from_be_bytes;
}

/// UTF-16 little-endian text.
#[must_use]
pub fn utf16le(b: &[u8]) -> String {
    let units: Vec<u16> = b
        .as_chunks::<2>()
        .0
        .iter()
        .map(|c| u16::from_le_bytes(*c))
        .collect();
    String::from_utf16_lossy(&units)
}

/// UTF-16 big-endian text.
#[must_use]
pub fn utf16be(b: &[u8]) -> String {
    let units: Vec<u16> = b
        .as_chunks::<2>()
        .0
        .iter()
        .map(|c| u16::from_be_bytes(*c))
        .collect();
    String::from_utf16_lossy(&units)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn runs_read_holes_and_tails_as_zeros() {
        let vol: Volume = Arc::new(MemVolume((0u8..32).collect()));
        let runs: Vec<Run> = vec![Run::at(4, 3), Run::hole(2), Run::at(10, 2)];
        let mut out = Vec::new();
        RunReader::new(vol, runs, 10).read_to_end(&mut out).unwrap();
        assert_eq!(out, [4, 5, 6, 0, 0, 10, 11, 0, 0, 0]);
    }

    #[test]
    fn slices_clamp_and_merge() {
        let vol: Volume = Arc::new(MemVolume(vec![7; 10]));
        let s = Slice::volume(vol.clone(), 8, 100);
        assert_eq!(s.size(), 2);
        assert!(read_vec(&*s, 0, 3, "test").is_err());
        let mut runs = Vec::new();
        push_run(&mut runs, Run::at(0, 4));
        push_run(&mut runs, Run::at(4, 4));
        push_run(&mut runs, Run::hole(1));
        push_run(&mut runs, Run::hole(1));
        assert_eq!(runs, [Run::at(0, 8), Run::hole(2)]);
        assert_eq!(le32(&[1, 0, 0, 0], 0), 1);
        assert_eq!(le32(&[1, 0, 0], 0), 0);
        assert_eq!(component(".."), None);
        assert_eq!(component("a/b").as_deref(), Some("a_b"));
    }
}
