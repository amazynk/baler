//! Walks an opened archive, rebasing entry paths for nested archives and recursing into them.

use std::{
    io::{self, Cursor, Read},
    ops::Range,
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, AtomicU64, Ordering::Relaxed},
        mpmc,
    },
    thread,
};

use baler_core::{
    ArchivePath, Entry, EntryKind, Error, Format, IndexedArchive, Result, StreamArchive, Visitor,
    format::{DEEP_SNIFF_LEN, SNIFF_LEN},
    io::{Blob, Fingerprint, read_head},
};
use rayon::prelude::*;

use crate::{
    Engine, UnsafeEntry,
    open::{Content, Opened, can_open},
};

/// Files at most this big are read whole and handed to a worker thread.
const SMALL_FILE: u64 = 1 << 20;
/// Walks of fewer entries than this run on the calling thread: starting worker threads (or
/// rayon's pool) costs more than it saves on tiny archives. Stream walks start their
/// workers once this many entries have gone by.
const INLINE_ENTRIES: usize = 32;

/// What to do with entries; implemented by extract, list and test.
pub(crate) trait Handler: Sync {
    fn entry(&self, entry: Entry, data: &mut dyn Read) -> Result<()>;

    /// [`Handler::entry`] for contents already in memory.
    fn entry_bytes(&self, entry: Entry, data: &[u8]) -> Result<()> {
        self.entry(entry, &mut &data[..])
    }

    /// `false` lets the walker skip decompressing contents it does not need to inspect.
    fn wants_data(&self) -> bool {
        true
    }

    /// Process entries strictly in archive order, on one thread.
    fn ordered(&self) -> bool {
        false
    }

    /// Where the contents of a nested archive stored at `archive` go. `single` means the
    /// nested archive is plain compressed data, so the result names a file, not a directory.
    fn mount(&self, archive: &ArchivePath, single: bool) -> Result<ArchivePath>;

    fn nested(&self, _archive: &Entry, _layers: &[Format]) {}

    /// Plain compressed data; `size_known` is `false` when the format does not record the
    /// decoded size, so `entry.size` is 0.
    fn single(&self, entry: Entry, _size_known: bool, data: &mut dyn Read) -> Result<()> {
        self.entry(entry, data)
    }

    fn warn(&self, message: String);

    /// An entry skipped because its name or link target is unsafe (`..`, a link out of the
    /// destination). The walk goes on without it.
    fn refuse(&self, entry: UnsafeEntry) {
        self.warn(format!("skipped `{}`: {}", entry.name, entry.reason));
    }

    /// Whether [`Handler::admit`] filters the outermost archive's entries.
    fn filters(&self) -> bool {
        false
    }

    /// Entries of the outermost archive pass through this first, if [`Handler::filters`];
    /// `None` skips one, without decoding it where the format allows.
    fn admit(&self, entry: Entry) -> Option<Entry> {
        Some(entry)
    }
}

/// Where one (possibly nested) archive's entries land.
#[derive(Debug, Clone)]
pub(crate) struct Mount {
    pub dir: Option<ArchivePath>,
    /// Path for plain compressed data at this level.
    pub single: ArchivePath,
    pub depth: usize,
    pub ancestry: Vec<Fingerprint>,
    /// The outermost archive of this walk, whose entries [`Handler::admit`] filters.
    pub top: bool,
    /// Entries visited inside nested archives so far, shared by the whole walk (see
    /// [`crate::Nested::max_entries`]).
    pub nested_entries: Arc<AtomicU64>,
    /// Said as warnings when the walk starts (the MPQ bases found beside the archive).
    pub notes: Vec<String>,
    /// The MPQ base archives the archive was opened over, oldest first.
    pub mpq_bases: Vec<std::path::PathBuf>,
}

impl Mount {
    /// The mount for an archive file named `name` with these `layers`, opened at nesting
    /// `depth`.
    pub(crate) fn top(name: &str, depth: usize, layers: &[Format]) -> Result<Self> {
        let stem = Format::strip_extensions(name);
        let single = if let Some(ext) = single_extension(layers) {
            renamed_single(name, ext)
        } else if stem == name {
            format!("{name}.out")
        } else {
            stem.to_owned()
        };
        Ok(Self {
            dir: None,
            single: ArchivePath::new(&single)?,
            depth,
            ancestry: Vec::new(),
            top: true,
            nested_entries: Arc::default(),
            notes: Vec::new(),
            mpq_bases: Vec::new(),
        })
    }

    /// Counts one more entry of a nested archive against `limit`.
    fn count_nested(&self, limit: u64) -> Result<()> {
        if self.top {
            return Ok(());
        }
        let seen = self.nested_entries.fetch_add(1, Relaxed) + 1;
        if seen > limit {
            return Err(Error::Invalid(format!(
                "more than {limit} entries inside nested archives (an archive bomb?); \
                 raise the limit (--max-entries) or extract without recursion"
            )));
        }
        Ok(())
    }

    fn filtered(&self, h: &dyn Handler) -> bool {
        self.top && h.filters()
    }

    /// Rebases an entry into this mount and applies the handler's filter.
    fn place(&self, entry: Entry, h: &dyn Handler) -> Option<Entry> {
        let entry = rebase(entry, self);
        if self.filtered(h) {
            h.admit(entry)
        } else {
            Some(entry)
        }
    }
}

/// Small files handed to writer threads: each buffer's first `usize` bytes are the file.
type Feed = mpmc::Sender<(Entry, Vec<u8>, usize)>;

/// Small-file buffers the writers are done with, for the reading side to fill again.
/// Their bytes stay initialized, so reading the next file into one zeroes nothing.
struct Recycle {
    spent: Mutex<Vec<Vec<u8>>>,
    keep: usize,
}

impl Recycle {
    fn new(keep: usize) -> Self {
        Self {
            spent: Mutex::new(Vec::new()),
            keep,
        }
    }

    fn take(&self) -> Vec<u8> {
        self.spent
            .lock()
            .expect("poisoned")
            .pop()
            .unwrap_or_default()
    }

    fn give(&self, buf: Vec<u8>) {
        let mut spent = self.spent.lock().expect("poisoned");
        if spent.len() < self.keep {
            spent.push(buf);
        }
    }

    /// Reads all of `reader` (`size` bytes expected) into a recycled buffer; returns it
    /// with the length read.
    fn read(&self, reader: &mut dyn Read, size: usize) -> io::Result<(Vec<u8>, usize)> {
        let mut buf = self.take();
        if buf.len() < size {
            buf.resize(size, 0);
        }
        let mut filled = 0;
        while filled < size {
            match reader.read(&mut buf[filled..size]) {
                Ok(0) => return Ok((buf, filled)),
                Ok(n) => filled += n,
                Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
                Err(e) => return Err(e),
            }
        }
        // More than the entry declared: keep it, as reading to the end always did.
        let mut more = [0u8; 64];
        loop {
            match reader.read(&mut more) {
                Ok(0) => return Ok((buf, filled)),
                Ok(n) => {
                    buf.truncate(filled);
                    buf.extend_from_slice(&more[..n]);
                    filled += n;
                }
                Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
                Err(e) => return Err(e),
            }
        }
    }
}

enum Payload<'r> {
    Reader(&'r mut dyn Read),
    Bytes(Vec<u8>),
}

impl Engine {
    pub(crate) fn walk(&self, opened: Opened, mount: &Mount, h: &dyn Handler) -> Result<()> {
        for note in &mount.notes {
            h.warn(note.clone());
        }
        match opened.content {
            Content::Single(mut reader, size) => {
                mount.count_nested(self.nested.max_entries)?;
                let entry = Entry::file(mount.single.clone(), size.unwrap_or(0));
                match mount.place(entry, h) {
                    Some(entry) => h.single(entry, size.is_some(), &mut reader),
                    None => Ok(()),
                }
            }
            Content::Indexed(index) => self.walk_indexed(&*index, mount, h),
            Content::Stream(stream) => self.walk_stream(stream, mount, h),
        }
    }

    fn parallel(&self, h: &dyn Handler) -> bool {
        self.threads.get() > 1 && !h.ordered()
    }

    /// Like [`Engine::parallel`], for a walk over `entries` entries.
    fn parallel_for(&self, h: &dyn Handler, entries: usize) -> bool {
        self.parallel(h) && entries >= INLINE_ENTRIES
    }

    fn walk_indexed(
        &self,
        index: &dyn IndexedArchive,
        mount: &Mount,
        h: &dyn Handler,
    ) -> Result<()> {
        if !h.wants_data() && !self.nested.recurse {
            return (0..index.len()).try_for_each(|i| {
                self.cancel.check()?;
                let entry = match index.entry(i) {
                    Ok(e) => e,
                    Err(e) => return refuse_named(e, mount, h),
                };
                match mount.place(entry, h) {
                    Some(entry) => tolerate(h.entry(entry, &mut io::empty()), h),
                    None => Ok(()),
                }
            });
        }
        // Filtering on metadata first means unselected entries are never decoded.
        let wanted: Vec<usize> = if mount.filtered(h) {
            let mut wanted = Vec::new();
            for i in 0..index.len() {
                let entry = match index.entry(i) {
                    Ok(e) => e,
                    // Unsafe names cannot have been selected.
                    Err(Error::UnsafePath { .. } | Error::UnsafeLink { .. }) => continue,
                    Err(e) => return Err(e),
                };
                if h.admit(rebase(entry, mount)).is_some() {
                    wanted.push(i);
                }
            }
            wanted
        } else {
            (0..index.len()).collect()
        };
        if let Some(mut runs) = index.runs() {
            // Formats skip entries they cannot name safely inside a solid run (the run is
            // decoded anyway), so find and report those up front.
            if !mount.filtered(h) {
                for e in (0..index.len()).filter_map(|i| index.name_error(i)) {
                    refuse_named(e, mount, h)?;
                }
            }
            if wanted.len() < index.len() {
                runs.retain(|r| {
                    let at = wanted.partition_point(|&i| i < r.start);
                    wanted.get(at).is_some_and(|&i| i < r.end)
                });
            }
            return self.walk_runs(index, runs, mount, h);
        }
        let visit = |cursor: &mut Box<dyn baler_core::IndexedCursor + '_>, i| {
            let visited = cursor.visit(i, &mut |e, r| match mount.place(e, h) {
                Some(e) => {
                    warn_locked(index, i, &e, h);
                    tolerate(self.emit(e, Payload::Reader(r), mount, h), h)
                }
                None => Ok(()),
            });
            visited.or_else(|e| refuse_named(e, mount, h))
        };
        if !self.parallel_for(h, wanted.len()) {
            let mut cursor = index.cursor()?;
            return wanted.into_iter().try_for_each(|i| visit(&mut cursor, i));
        }
        // Pieces of consecutive entries, at least eight per thread: a cursor walking a piece
        // in order can read ahead over its small entries (zip does).
        let piece = (wanted.len() / (self.threads.get() * 8)).clamp(1, 16);
        wanted
            .into_par_iter()
            .with_min_len(piece)
            .try_for_each_init(
                || index.cursor(),
                |cursor, i| match cursor {
                    Ok(c) => visit(c, i),
                    Err(e) => Err(Error::Invalid(format!("cannot open archive cursor: {e}"))),
                },
            )
    }

    /// Solid runs (7z blocks) decode in parallel with each other, each in order; small files
    /// go to writer threads so a single large run is not limited by one writing thread.
    fn walk_runs(
        &self,
        index: &dyn IndexedArchive,
        runs: Vec<Range<usize>>,
        mount: &Mount,
        h: &dyn Handler,
    ) -> Result<()> {
        let entries = runs.iter().map(ExactSizeIterator::len).sum();
        if !self.parallel_for(h, entries) {
            let mut cursor = index.cursor()?;
            return runs.into_iter().try_for_each(|run| {
                cursor.visit_run(run, &mut |e, r| match mount.place(e, h) {
                    Some(e) => tolerate(self.emit(e, Payload::Reader(r), mount, h), h),
                    None => Ok(()),
                })
            });
        }
        let failed = AtomicBool::new(false);
        let aborted = || Error::Invalid("aborted after a worker failed".into());
        let recycle = Recycle::new(self.threads.get() * 4);
        let recycle = &recycle;
        thread::scope(|s| {
            let (tx, rx) = mpmc::sync_channel::<(Entry, Vec<u8>, usize)>(self.threads.get() * 4);
            let workers: Vec<_> = (0..self.threads.get())
                .map(|_| {
                    let (rx, failed) = (rx.clone(), &failed);
                    s.spawn(move || {
                        for (entry, data, len) in rx {
                            let emitted = self.emit_small(entry, data, len, recycle, mount, h);
                            if let Err(e) = tolerate(emitted, h) {
                                failed.store(true, Relaxed);
                                return Err(e);
                            }
                        }
                        Ok(())
                    })
                })
                .collect();
            drop(rx);
            let produced = runs.into_par_iter().try_for_each_init(
                || index.cursor(),
                |cursor, run| {
                    let cursor = cursor
                        .as_mut()
                        .map_err(|e| Error::Invalid(format!("cannot open archive cursor: {e}")))?;
                    cursor.visit_run(run, &mut |entry, reader| {
                        if failed.load(Relaxed) {
                            return Err(aborted());
                        }
                        let Some(entry) = mount.place(entry, h) else {
                            return Ok(());
                        };
                        if entry.is_file() && entry.size <= SMALL_FILE {
                            let (buf, len) = recycle.read(reader, entry.size as usize)?;
                            tx.send((entry, buf, len)).map_err(|_| aborted())
                        } else {
                            tolerate(self.emit(entry, Payload::Reader(reader), mount, h), h)
                        }
                    })
                },
            );
            drop(tx);
            let mut first_err = None;
            for w in workers {
                if let Err(e) = w.join().expect("extraction worker panicked") {
                    first_err.get_or_insert(e);
                }
            }
            first_err.map_or(produced, Err)
        })
    }

    /// Decodes on this thread while workers write small files; large files stream inline.
    fn walk_stream(
        &self,
        stream: Box<dyn StreamArchive>,
        mount: &Mount,
        h: &dyn Handler,
    ) -> Result<()> {
        if !self.parallel(h) || !h.wants_data() {
            return visit_stream(stream, mount, h, &mut |e, r| match mount.place(e, h) {
                Some(e) => tolerate(self.emit(e, Payload::Reader(r), mount, h), h),
                None => Ok(()),
            });
        }
        let failed = AtomicBool::new(false);
        let aborted = || Error::Invalid("aborted after a worker failed".into());
        let recycle = Recycle::new(self.threads.get() * 4);
        let recycle = &recycle;
        thread::scope(|s| {
            // Workers start once the archive proves to have more than a few entries.
            let mut pool: Option<(Feed, Vec<_>)> = None;
            let mut seen = 0usize;
            let produced = visit_stream(stream, mount, h, &mut |entry, reader| {
                if failed.load(Relaxed) {
                    return Err(aborted());
                }
                let Some(entry) = mount.place(entry, h) else {
                    return Ok(());
                };
                seen += 1;
                if !(entry.is_file() && entry.size <= SMALL_FILE) || seen < INLINE_ENTRIES {
                    return tolerate(self.emit(entry, Payload::Reader(reader), mount, h), h);
                }
                let (tx, _) = pool.get_or_insert_with(|| {
                    let (tx, rx) =
                        mpmc::sync_channel::<(Entry, Vec<u8>, usize)>(self.threads.get() * 4);
                    let workers = (0..self.threads.get())
                        .map(|_| {
                            let (rx, failed) = (rx.clone(), &failed);
                            s.spawn(move || {
                                for (entry, data, len) in rx {
                                    let emitted =
                                        self.emit_small(entry, data, len, recycle, mount, h);
                                    if let Err(e) = tolerate(emitted, h) {
                                        failed.store(true, Relaxed);
                                        return Err(e);
                                    }
                                }
                                Ok(())
                            })
                        })
                        .collect();
                    (tx, workers)
                });
                let (buf, len) = recycle.read(reader, entry.size as usize)?;
                tx.send((entry, buf, len)).map_err(|_| aborted())
            });
            let workers = pool.map(|(tx, workers)| {
                drop(tx);
                workers
            });

            let mut first_err = None;
            for w in workers.into_iter().flatten() {
                if let Err(e) = w.join().expect("extraction worker panicked") {
                    first_err.get_or_insert(e);
                }
            }
            first_err.map_or(produced, Err)
        })
    }

    /// Whether an entry is opened to see if it is itself an archive.
    fn probes(&self, entry: &Entry) -> bool {
        self.nested.recurse
            && entry.is_file()
            && entry.size > 0
            && !Format::is_document(entry.path.as_str())
    }

    /// [`Engine::emit`] for a small file read into `data[..len]`; the buffer goes back to
    /// `recycle` once written.
    fn emit_small(
        &self,
        entry: Entry,
        mut data: Vec<u8>,
        len: usize,
        recycle: &Recycle,
        mount: &Mount,
        h: &dyn Handler,
    ) -> Result<()> {
        if self.probes(&entry) {
            data.truncate(len);
            return self.emit(entry, Payload::Bytes(data), mount, h);
        }
        self.cancel.check()?;
        mount.count_nested(self.nested.max_entries)?;
        let done = h.entry_bytes(entry, &data[..len]);
        recycle.give(data);
        done
    }

    /// Hands an entry to the handler, or recurses if it is itself an archive.
    fn emit(
        &self,
        entry: Entry,
        payload: Payload<'_>,
        mount: &Mount,
        h: &dyn Handler,
    ) -> Result<()> {
        self.cancel.check()?;
        mount.count_nested(self.nested.max_entries)?;
        if !self.probes(&entry) {
            return match payload {
                Payload::Reader(r) => h.entry(entry, r),
                Payload::Bytes(b) => h.entry_bytes(entry, &b),
            };
        }

        let (mut head, mut payload) = match payload {
            Payload::Reader(r) => (read_head(r, SNIFF_LEN)?, Payload::Reader(r)),
            Payload::Bytes(b) => (b[..b.len().min(SNIFF_LEN)].to_vec(), Payload::Bytes(b)),
        };
        let name = entry.path.file_name();
        let mut sniffed = Format::sniff_named(&head, name);
        // A bare ext or HFS+ image: its superblock is past the head.
        if sniffed.is_none() && Format::wants_deep_sniff(&head) {
            match &mut payload {
                Payload::Reader(r) => {
                    let more = (DEEP_SNIFF_LEN - head.len()) as u64;
                    r.take(more).read_to_end(&mut head)?;
                }
                Payload::Bytes(b) => head = b[..b.len().min(DEEP_SNIFF_LEN)].to_vec(),
            }
            sniffed = Format::sniff_deep(&head);
        }
        let Some(format) = sniffed.filter(|f| can_open(*f)) else {
            return match payload {
                Payload::Reader(r) => h.entry(entry, &mut Cursor::new(head).chain(r)),
                Payload::Bytes(b) => h.entry_bytes(entry, &b),
            };
        };

        let blob = match payload {
            Payload::Reader(r) => Blob::spill(Cursor::new(head).chain(r), self.spill_limit)?,
            Payload::Bytes(b) => Blob::from_vec(b),
        };
        let keep_as_file = |why: String| {
            h.warn(format!("`{}` {why}; kept as a file", entry.path));
            h.entry(entry.clone(), &mut blob.reader())
        };
        if mount.depth >= self.nested.max_depth {
            return keep_as_file(format!(
                "exceeds the nesting limit of {}",
                self.nested.max_depth
            ));
        }
        let fingerprint = blob
            .fingerprint()
            .expect("buffered blobs are fingerprinted");
        if mount.ancestry.contains(&fingerprint) {
            return keep_as_file("contains itself".into());
        }
        let opened = match self.open_named(&blob, Some(name), None, mount.depth + 1) {
            Ok(o) => o,
            Err(e) => {
                return keep_as_file(format!("looks like {format} but could not be opened ({e})"));
            }
        };

        let single = matches!(opened.content, Content::Single(..));
        let mut target = h.mount(&entry.path, single)?;
        if single && let Some(ext) = single_extension(&opened.layers) {
            target = target.with_file_name(&renamed_single(target.file_name(), ext))?;
        }
        h.nested(&entry, &opened.layers);
        let mut ancestry = mount.ancestry.clone();
        ancestry.push(fingerprint);
        let child = Mount {
            dir: (!single).then(|| target.clone()),
            single: target,
            depth: mount.depth + 1,
            ancestry,
            top: false,
            nested_entries: Arc::clone(&mount.nested_entries),
            notes: Vec::new(),
            mpq_bases: Vec::new(),
        };
        self.walk(opened, &child, h)
    }
}

/// The extension of plain content that is not just the archive's name minus its own
/// extensions: a DMS disk image unpacks to an ADF.
fn single_extension(layers: &[Format]) -> Option<&'static str> {
    (layers.first() == Some(&Format::Dms)).then_some("adf")
}

/// `disk.dms.gz` → `disk.adf`.
fn renamed_single(name: &str, ext: &str) -> String {
    let stem = Format::strip_extensions(name);
    let stem = match stem.rsplit_once('.') {
        Some((base, last)) if last.eq_ignore_ascii_case("dms") && !base.is_empty() => base,
        _ => stem,
    };
    format!("{stem}.{ext}")
}

/// Entries whose names are unsafe are skipped instead of failing the walk: reported to the
/// handler, or silently when only some entries are wanted (they cannot be among them).
fn visit_stream(
    stream: Box<dyn StreamArchive>,
    mount: &Mount,
    h: &dyn Handler,
    visitor: &mut Visitor<'_>,
) -> Result<()> {
    let filtered = mount.filtered(h);
    stream.visit_detailed(&mut |entry, _, data| match entry {
        Ok(entry) => visitor(entry, data),
        Err(Error::UnsafePath { .. } | Error::UnsafeLink { .. }) if filtered => Ok(()),
        Err(e) => refuse_named(e, mount, h),
    })
}

/// A folder marked encrypted whose contents cannot be read (an encrypted APFS volume):
/// its entries are missing, so say so rather than leave an empty folder silently.
fn warn_locked(index: &dyn IndexedArchive, i: usize, entry: &Entry, h: &dyn Handler) {
    if entry.kind == EntryKind::Dir
        && index.details(i).encrypted
        && let Some(why) = index.comment(i)
    {
        h.warn(format!("skipped the contents of `{}`: {why}", entry.path));
    }
}

/// Skips an entry the handler refused for an unsafe name or link (the error names the
/// entry by its full path), failing on any other error.
fn tolerate(result: Result<()>, h: &dyn Handler) -> Result<()> {
    match result {
        Err(e) => match UnsafeEntry::refused(&e) {
            Some(refused) => {
                h.refuse(refused);
                Ok(())
            }
            None => Err(e),
        },
        ok => ok,
    }
}

/// Like [`tolerate`] for an error from the format, which names the entry as stored in the
/// (possibly nested) archive at `mount`.
fn refuse_named(err: Error, mount: &Mount, h: &dyn Handler) -> Result<()> {
    let Some(mut refused) = UnsafeEntry::refused(&err) else {
        return Err(err);
    };
    if let Some(dir) = &mount.dir {
        refused.name = format!("{dir}/{}", refused.name);
    }
    h.refuse(refused);
    Ok(())
}

fn rebase(mut entry: Entry, mount: &Mount) -> Entry {
    if let Some(dir) = &mount.dir {
        entry.path = dir.join(&entry.path);
        if let EntryKind::Hardlink(target) = &entry.kind {
            entry.kind = EntryKind::Hardlink(dir.join(target));
        }
    }
    entry
}
