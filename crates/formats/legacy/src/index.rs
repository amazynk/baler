//! A generic [`IndexedArchive`] over a parsed member list: each format supplies the list
//! and a way to open one member's (decoded, verified) contents.

use std::{
    borrow::Cow,
    io::{self, Read, Seek, SeekFrom},
    ops::Range,
    sync::Arc,
    time::SystemTime,
};

use baler_core::{
    ArchivePath, Entry, EntryDetails, EntryKind, Error, IndexedArchive, IndexedCursor, Meta,
    Result, Visitor, io::BlobReader,
};

/// One stored entry, as parsed from the archive's headers.
#[derive(Debug, Clone)]
pub struct Member<M> {
    /// The name as stored (decoded to text); turned into a safe path on demand.
    pub name: String,
    pub kind: EntryKind,
    pub size: u64,
    pub mode: Option<u32>,
    pub mtime: Option<SystemTime>,
    /// Where the member's stored data starts, and how long it is.
    pub offset: u64,
    pub packed: u64,
    pub crc32: Option<u32>,
    pub encrypted: bool,
    pub meta: M,
}

impl<M> Member<M> {
    pub fn new(name: String, kind: EntryKind, meta: M) -> Self {
        Self {
            name,
            kind,
            size: 0,
            mode: None,
            mtime: None,
            offset: 0,
            packed: 0,
            crc32: None,
            encrypted: false,
            meta,
        }
    }

    pub fn entry(&self) -> Result<Entry> {
        let path = ArchivePath::new(&self.name)?;
        Ok(Entry {
            meta: None,
            path,
            size: if self.kind == EntryKind::File {
                self.size
            } else {
                0
            },
            kind: self.kind.clone(),
            mode: self.mode.map(|m| m & 0o7777),
            mtime: self.mtime,
        })
    }

    #[must_use]
    pub fn details(&self) -> EntryDetails {
        let normalised = ArchivePath::new(&self.name).ok();
        EntryDetails {
            // Members of solid blocks (CAB folders) have no packed size of their own.
            packed: (self.packed > 0 || self.size == 0).then_some(self.packed),
            crc32: self.crc32,
            encrypted: self.encrypted,
            method: None,
            encryption: None,
            raw_name: normalised
                .is_none_or(|p| p.as_str() != self.name.trim_end_matches('/'))
                .then(|| self.name.clone()),
        }
    }
}

/// What a format contributes to a [`MemberIndex`].
pub trait Container: Send + Sync + 'static {
    type Meta: Send + Sync + 'static;

    /// Opens one regular file's decoded contents. The reader must fail at its end if the
    /// size or checksum is wrong.
    fn open<'a>(
        &'a self,
        src: &BlobReader,
        member: &'a Member<Self::Meta>,
    ) -> Result<Box<dyn Read + Send + 'a>>;

    /// How a member is compressed, for display (`lh5`, `LZX`, `Stored`).
    fn method(&self, _member: &Member<Self::Meta>) -> Option<Cow<'static, str>> {
        None
    }

    /// The comment stored with a member, if any.
    fn comment(&self, _member: &Member<Self::Meta>) -> Option<String> {
        None
    }

    /// Owner, extended attributes and the like ([`Entry::meta`]), for formats that store
    /// them (file systems).
    fn entry_meta(&self, _member: &Member<Self::Meta>) -> Option<Arc<Meta>> {
        None
    }

    /// The archive comment and other archive-wide facts.
    fn info(&self) -> baler_core::ArchiveInfo {
        baler_core::ArchiveInfo::default()
    }

    /// Groups of members that decode together (solid blocks), as for
    /// [`IndexedArchive::runs`].
    fn runs(&self, _members: &[Member<Self::Meta>]) -> Option<Vec<Range<usize>>> {
        None
    }

    /// Decodes one of [`Container::runs`] (or a prefix of one) in a single pass, handing
    /// each member on with its index. The default opens each member on its own.
    fn visit_run(
        &self,
        src: &BlobReader,
        members: &[Member<Self::Meta>],
        run: Range<usize>,
        visitor: &mut IndexVisitor<'_>,
    ) -> Result<()> {
        for i in run {
            match visit_one(self, src, &members[i], &mut |e, r| visitor(i, e, r)) {
                // Unsafe names are skipped inside runs; readers find them through `entry`.
                Err(e) if e.is_unsafe_name() && members[i].entry().is_err() => {}
                other => other?,
            }
        }
        Ok(())
    }
}

/// Like [`Visitor`], with the member's index.
pub type IndexVisitor<'v> = dyn FnMut(usize, Entry, &mut dyn Read) -> Result<()> + 'v;

pub fn visit_one<C: Container + ?Sized>(
    container: &C,
    src: &BlobReader,
    member: &Member<C::Meta>,
    visitor: &mut Visitor<'_>,
) -> Result<()> {
    let mut entry = member.entry()?;
    entry.meta = container.entry_meta(member);
    if entry.kind == EntryKind::File {
        let mut reader = container.open(src, member)?;
        visitor(entry, &mut reader)
    } else {
        visitor(entry, &mut io::empty())
    }
}

pub struct MemberIndex<C: Container> {
    pub container: C,
    pub members: Vec<Member<C::Meta>>,
    src: BlobReader,
    runs: Option<Vec<Range<usize>>>,
}

impl<C: Container> std::fmt::Debug for MemberIndex<C> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MemberIndex")
            .field("members", &self.members.len())
            .finish_non_exhaustive()
    }
}

impl<C: Container> MemberIndex<C> {
    pub fn new(container: C, members: Vec<Member<C::Meta>>, src: BlobReader) -> Self {
        let runs = container.runs(&members);
        Self {
            container,
            members,
            src,
            runs,
        }
    }
}

impl<C: Container> IndexedArchive for MemberIndex<C> {
    fn len(&self) -> usize {
        self.members.len()
    }

    fn entry(&self, index: usize) -> Result<Entry> {
        let member = self
            .members
            .get(index)
            .ok_or_else(|| Error::Invalid(format!("no entry {index}")))?;
        let mut entry = member.entry()?;
        entry.meta = self.container.entry_meta(member);
        Ok(entry)
    }

    fn details(&self, index: usize) -> EntryDetails {
        self.members.get(index).map_or_default(|member| {
            let mut details = member.details();
            if member.kind == EntryKind::File {
                details.method = self.container.method(member);
            }
            details
        })
    }

    fn comment(&self, index: usize) -> Option<String> {
        self.members
            .get(index)
            .and_then(|member| self.container.comment(member))
    }

    fn info(&self) -> baler_core::ArchiveInfo {
        self.container.info()
    }

    fn cursor(&self) -> Result<Box<dyn IndexedCursor + '_>> {
        Ok(Box::new(MemberCursor { index: self }))
    }

    fn runs(&self) -> Option<Vec<Range<usize>>> {
        self.runs.clone()
    }
}

struct MemberCursor<'a, C: Container> {
    index: &'a MemberIndex<C>,
}

impl<C: Container> IndexedCursor for MemberCursor<'_, C> {
    fn visit(&mut self, index: usize, visitor: &mut Visitor<'_>) -> Result<()> {
        let ix = self.index;
        let member = ix
            .members
            .get(index)
            .ok_or_else(|| Error::Invalid(format!("no entry {index}")))?;
        if let Some(run) = ix
            .runs
            .as_ref()
            .and_then(|runs| runs.iter().find(|r| r.contains(&index)))
            && run.start < index
            && member.kind == EntryKind::File
        {
            // A solid member: decode its block up to it, handing only it on.
            return ix.container.visit_run(
                &ix.src,
                &ix.members,
                run.start..index + 1,
                &mut |i, entry, data| {
                    if i == index {
                        visitor(entry, data)
                    } else {
                        io::copy(data, &mut io::sink())?;
                        Ok(())
                    }
                },
            );
        }
        visit_one(&ix.container, &ix.src, member, visitor)
    }

    fn visit_run(&mut self, run: Range<usize>, visitor: &mut Visitor<'_>) -> Result<()> {
        let ix = self.index;
        ix.container
            .visit_run(&ix.src, &ix.members, run, &mut |_, e, r| visitor(e, r))
    }
}

/// Reads exactly `len` bytes at `offset`.
pub fn read_at(src: &BlobReader, offset: u64, len: usize, format: &'static str) -> Result<Vec<u8>> {
    let mut buf = Vec::new();
    section(src, offset, len as u64)?.read_to_end(&mut buf)?;
    if buf.len() < len {
        return Err(Error::corrupt(format, "truncated archive"));
    }
    Ok(buf)
}

/// Reads up to `len` bytes at `offset` (short only at the end of the archive).
pub fn read_upto(src: &BlobReader, offset: u64, len: usize) -> Result<Vec<u8>> {
    let mut buf = Vec::new();
    section(src, offset, len as u64)?.read_to_end(&mut buf)?;
    Ok(buf)
}

/// A reader over `len` bytes at `offset`.
pub fn section(src: &BlobReader, offset: u64, len: u64) -> Result<io::Take<BlobReader>> {
    let mut r = src.clone();
    r.seek(SeekFrom::Start(offset))?;
    Ok(r.take(len))
}

/// The archive's total length.
pub fn blob_len(src: &BlobReader) -> Result<u64> {
    Ok(src.clone().seek(SeekFrom::End(0))?)
}

/// Reads a member's whole stored data, refusing absurd sizes before allocating.
pub fn packed_data(
    src: &BlobReader,
    offset: u64,
    len: u64,
    format: &'static str,
) -> Result<Vec<u8>> {
    let total = blob_len(src)?;
    if offset.checked_add(len).is_none_or(|end| end > total) {
        return Err(Error::corrupt(
            format,
            "member data runs past the end of the archive",
        ));
    }
    read_at(
        src,
        offset,
        usize::try_from(len).map_err(|_| Error::corrupt(format, "member too large"))?,
        format,
    )
}
