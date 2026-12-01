use std::{io::Read, ops::Range};

use crate::{Entry, EntryDetails, Progress, Result, SourceEntry, text::Charset};

/// Archive-wide facts for browsing.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ArchiveInfo {
    /// The archive comment, decoded to text.
    pub comment: Option<String>,
    /// The charset names stored without a declared one were decoded with (detected, or the
    /// override), when any name needed one.
    pub name_charset: Option<Charset>,
}

/// Receives each entry with a reader over its contents (empty for non-files).
pub type Visitor<'v> = dyn FnMut(Entry, &mut dyn Read) -> Result<()> + 'v;

/// For browsing: each entry, or the error that made it unreadable (an unsafe name, say),
/// with whatever extra facts the format has. Returning `Ok` after an `Err` entry skips it.
pub type DetailedVisitor<'v> =
    dyn FnMut(Result<Entry>, &EntryDetails, &mut dyn Read) -> Result<()> + 'v;

/// Archives that can only be read front to back (tar and friends).
pub trait StreamArchive: Send {
    /// The archive comment and other archive-wide facts known before visiting.
    fn info(&self) -> ArchiveInfo {
        ArchiveInfo::default()
    }

    /// Visits every entry, then drains the input so outer checksums get verified.
    fn visit(self: Box<Self>, visitor: &mut Visitor<'_>) -> Result<()>;

    /// Like [`StreamArchive::visit`], but tolerant of bad entries so a browser can show them.
    fn visit_detailed(self: Box<Self>, visitor: &mut DetailedVisitor<'_>) -> Result<()> {
        let none = EntryDetails::default();
        self.visit(&mut |entry, data| visitor(Ok(entry), &none, data))
    }
}

/// Archives with a central index, whose entries can be decoded independently and in parallel.
pub trait IndexedArchive: Send + Sync {
    fn len(&self) -> usize;

    fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Metadata only; does not decompress anything except symlink targets.
    fn entry(&self, index: usize) -> Result<Entry>;

    /// The error [`IndexedArchive::entry`] fails with for an entry whose stored name is
    /// unsafe ([`crate::Error::is_unsafe_name`]), found without decompressing anything.
    fn name_error(&self, index: usize) -> Option<crate::Error> {
        self.entry(index).err().filter(crate::Error::is_unsafe_name)
    }

    /// Extra facts for browsing; never decompresses anything.
    fn details(&self, _index: usize) -> EntryDetails {
        EntryDetails::default()
    }

    /// The comment stored with one entry, if any.
    fn comment(&self, _index: usize) -> Option<String> {
        None
    }

    /// The archive comment and other archive-wide facts.
    fn info(&self) -> ArchiveInfo {
        ArchiveInfo::default()
    }

    /// An independent reader handle; create one per thread.
    fn cursor(&self) -> Result<Box<dyn IndexedCursor + '_>>;

    /// Consecutive entries that can only be decoded together, in order (7z solid blocks),
    /// covering every index once. `None` means every entry is independent.
    fn runs(&self) -> Option<Vec<Range<usize>>> {
        None
    }
}

pub trait IndexedCursor: Send {
    fn visit(&mut self, index: usize, visitor: &mut Visitor<'_>) -> Result<()>;

    /// Visits one of [`IndexedArchive::runs`] in order, decoding it once.
    fn visit_run(&mut self, run: Range<usize>, visitor: &mut Visitor<'_>) -> Result<()> {
        run.into_iter().try_for_each(|i| self.visit(i, visitor))
    }
}

pub enum ArchiveReader<'a> {
    Stream(Box<dyn StreamArchive + 'a>),
    Indexed(Box<dyn IndexedArchive + 'a>),
}

impl std::fmt::Debug for ArchiveReader<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::Stream(_) => "ArchiveReader::Stream",
            Self::Indexed(_) => "ArchiveReader::Indexed",
        })
    }
}

pub trait ArchiveWriter: Send {
    /// Appends entries in order. Implementations may compress them in parallel but must
    /// keep the output order deterministic.
    fn add_all(&mut self, entries: &[SourceEntry], progress: &dyn Progress) -> Result<()>;

    /// Finishes any work still queued from [`ArchiveWriter::add_all`] while progress can
    /// still be reported. Called once after the last `add_all`; more entries may follow.
    fn flush_pending(&mut self, _progress: &dyn Progress) -> Result<()> {
        Ok(())
    }

    fn finish(self: Box<Self>) -> Result<()>;
}
