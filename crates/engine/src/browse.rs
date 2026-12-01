//! Browsing for the GUI: open a location (an archive file, possibly nested inside other
//! archives), index it, read single entries and extract a selection.

use std::{
    borrow::Cow,
    collections::{HashMap, HashSet},
    io::{self, Read},
    path::PathBuf,
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering::Relaxed},
    },
    time::SystemTime,
};

use baler_core::{
    ArchivePath, Cancel, Entry, EntryDetails, EntryKind, Error, Format, IndexedArchive, Progress,
    Result, appledouble,
    format::{DEEP_SNIFF_LEN, SNIFF_LEN},
    io::{Blob, read_head},
};

use crate::{
    Destination, Engine, ExtractOptions, Extracted, Tested,
    extract::{ExtractJob, archive_name, lists_fork_files},
    open::{Content, Opened, can_open},
    platform::motw,
    walk::Mount,
};

/// An archive file plus the chain of entries leading to a nested archive, outermost first:
/// `backup.tar.zst › site.zip › fonts.7z` is `file: "backup.tar.zst"`,
/// `nested: ["site.zip", "assets/fonts.7z"]`.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Location {
    pub file: PathBuf,
    pub nested: Vec<ArchivePath>,
}

impl Location {
    #[must_use]
    pub fn new(file: impl Into<PathBuf>) -> Self {
        Self {
            file: file.into(),
            nested: Vec::new(),
        }
    }

    /// The archive stored at `entry` inside this one.
    #[must_use]
    pub fn join(&self, entry: ArchivePath) -> Self {
        let mut nested = self.nested.clone();
        nested.push(entry);
        Self {
            file: self.file.clone(),
            nested,
        }
    }

    /// The archive containing this one, if it is nested.
    #[must_use]
    pub fn parent(&self) -> Option<Self> {
        let mut parent = self.clone();
        parent.nested.pop().map(|_| parent)
    }

    /// The file name of the innermost archive.
    #[must_use]
    pub fn name(&self) -> &str {
        self.nested
            .last()
            .map_or_else(|| archive_name(&self.file), ArchivePath::file_name)
    }
}

/// One entry of an [`Index`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BrowseEntry {
    pub path: ArchivePath,
    pub kind: EntryKind,
    /// Uncompressed size of files; 0 for everything else and for the single entry of plain
    /// compressed data (`notes.txt.xz`), whose size is unknown without decoding it.
    pub size: u64,
    /// Compressed size, when the format stores the entry on its own (zip, rar, unsolid 7z).
    pub packed: Option<u64>,
    pub mtime: Option<SystemTime>,
    pub mode: Option<u32>,
    pub crc32: Option<u32>,
    pub encrypted: bool,
    /// How the entry's data is compressed, e.g. `Deflate`, `LZMA2`, `lh5`; for tar streams
    /// and plain compressed data, the codec around them (`Zstandard`).
    pub method: Option<Cow<'static, str>>,
    /// How it is encrypted, e.g. `AES-256` or `ZipCrypto`, when known.
    pub encryption: Option<&'static str>,
    /// Outermost format of a supported archive stored in this file, so the UI can offer to
    /// open it. Sniffed from contents for tar streams and plain compressed data (where the
    /// bytes pass by anyway), guessed from the name for everything else.
    pub archive: Option<Format>,
    /// A directory with no entry of its own, implied by the paths below it.
    pub implied: bool,
    /// The comment stored with the entry (zip, RAR, ARJ, LHA).
    pub comment: Option<String>,
}

/// Paths in archives are attacker-chosen, so the hasher stays randomly seeded; foldhash is
/// several times faster than `SipHash` on these short keys.
type FastHash = foldhash::fast::RandomState;

/// An entry extraction would refuse (the extraction fails) or defuse (rewrite).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UnsafeEntry {
    /// The name as stored.
    pub name: String,
    pub reason: String,
    /// `true`: extraction skips it (with a warning). `false`: it is
    /// extracted, but somewhere other than its name says (e.g. `/etc/x` lands in `etc/x`).
    pub refused: bool,
}

impl UnsafeEntry {
    /// The refused entry an unsafe-name or unsafe-link error stands for.
    #[must_use]
    pub fn refused(err: &Error) -> Option<Self> {
        let (name, reason) = match err {
            Error::UnsafePath { path, reason } => (path.clone(), (*reason).to_owned()),
            Error::UnsafeLink {
                path,
                target,
                reason,
            } => (path.clone(), format!("link to `{target}`: {reason}")),
            _ => return None,
        };
        Some(Self {
            name,
            reason,
            refused: true,
        })
    }
}

/// Everything known about an archive's contents without extracting it.
#[derive(Debug, Clone, Default)]
pub struct Index {
    /// Innermost first, e.g. `[Tar, Zstd]`.
    pub layers: Vec<Format>,
    /// Reading one entry means decoding the entries stored before it.
    pub solid: bool,
    /// Archive order; implied directories come just before their first child. Unsafe
    /// entries that extraction would refuse are not here (see `unsafe_entries`).
    pub entries: Vec<BrowseEntry>,
    pub warnings: Vec<String>,
    pub unsafe_entries: Vec<UnsafeEntry>,
    /// The archive comment, decoded to text.
    pub comment: Option<String>,
    /// The charset names stored without a declared one were decoded with: detected per
    /// archive, or [`Engine::name_charset`] when set. `None` when no name needed one.
    pub name_charset: Option<baler_core::text::Charset>,
    /// For an MPQ patch archive: the base archives it was opened over, oldest first (those
    /// in [`Engine::mpq_bases`], or found beside it; a warning says which).
    pub mpq_bases: Vec<PathBuf>,
    /// Mac metadata files left out of `entries` (see [`Engine::mac_metadata`]).
    pub mac_metadata: u64,
    by_path: HashMap<ArchivePath, usize, FastHash>,
    children: HashMap<String, Vec<usize>, FastHash>,
}

impl Index {
    /// The entries directly inside `dir` (`None` for the top level), in archive order.
    pub fn children(
        &self,
        dir: Option<&ArchivePath>,
    ) -> impl ExactSizeIterator<Item = &BrowseEntry> + '_ {
        let key = dir.map_or("", ArchivePath::as_str);
        self.children
            .get(key)
            .map_or(&[][..], Vec::as_slice)
            .iter()
            .map(|&i| &self.entries[i])
    }

    #[must_use]
    pub fn get(&self, path: &ArchivePath) -> Option<&BrowseEntry> {
        self.by_path.get(path).map(|&i| &self.entries[i])
    }

    /// Adds an entry (replacing an earlier one with the same path, as extraction would),
    /// first adding implied parent directories.
    fn add(&mut self, entry: BrowseEntry, each: &mut dyn FnMut(&BrowseEntry)) {
        // Parents are looked up as slices of the path; only missing ones are allocated.
        let mut missing = Vec::new();
        let mut rest = entry.path.as_str();
        while let Some((dir, _)) = rest.rsplit_once('/') {
            if self.by_path.contains_key(dir) {
                break;
            }
            missing.push(dir);
            rest = dir;
        }
        for dir in missing.into_iter().rev() {
            let dir = ArchivePath::new(dir).expect("a prefix of a valid path is valid");
            self.push(implied_dir(dir), each);
        }
        match self.by_path.get(&entry.path) {
            Some(&at) => {
                let old = &self.entries[at];
                let both_dirs = old.kind == EntryKind::Dir && entry.kind == EntryKind::Dir;
                if !old.implied && !both_dirs {
                    self.warnings.push(format!(
                        "`{}` is stored more than once; the last copy wins",
                        entry.path
                    ));
                }
                each(&entry);
                self.entries[at] = entry;
            }
            None => self.push(entry, each),
        }
    }

    fn push(&mut self, entry: BrowseEntry, each: &mut dyn FnMut(&BrowseEntry)) {
        each(&entry);
        let at = self.entries.len();
        self.by_path.insert(entry.path.clone(), at);
        self.entries.push(entry);
    }

    /// Leaves out Mac metadata, as extraction does: what is under a top-level `__MACOSX/`,
    /// and each `._name` file beside an entry called `name` (but see
    /// [`lists_fork_files`]). Counts the files left out.
    fn hide_mac_metadata(&mut self) {
        let by_path = &self.by_path;
        let forks = lists_fork_files(&self.layers);
        let hidden: Vec<bool> = self
            .entries
            .iter()
            .map(|e| {
                appledouble::is_macosx(e.path.as_str())
                    || e.kind == EntryKind::File
                        && !forks
                        && appledouble::beside(&e.path).is_some_and(|o| by_path.contains_key(&o))
            })
            .collect();
        if !hidden.contains(&true) {
            return;
        }
        let entries = std::mem::take(&mut self.entries);
        self.by_path.clear();
        for (entry, hidden) in entries.into_iter().zip(hidden) {
            if hidden {
                self.mac_metadata += u64::from(entry.kind == EntryKind::File);
            } else {
                self.by_path.insert(entry.path.clone(), self.entries.len());
                self.entries.push(entry);
            }
        }
    }

    fn link_children(&mut self) {
        for (i, e) in self.entries.iter().enumerate() {
            let parent = e.path.as_str().rsplit_once('/').map_or("", |(p, _)| p);
            match self.children.get_mut(parent) {
                Some(list) => list.push(i),
                None => {
                    self.children.insert(parent.to_owned(), vec![i]);
                }
            }
        }
    }

    /// Records an entry the format could not even name safely; `false` for other errors.
    fn refuse(&mut self, err: &Error) -> bool {
        let Some(refused) = UnsafeEntry::refused(err) else {
            return false;
        };
        self.unsafe_entries.push(refused);
        true
    }

    /// Applies baler-io's extraction rules to an entry that parsed.
    fn check(&mut self, entry: &Entry, details: &EntryDetails) {
        if let Some(raw) = &details.raw_name
            && is_absolute(raw)
        {
            self.unsafe_entries.push(UnsafeEntry {
                name: raw.clone(),
                reason: format!("absolute path; extracted as `{}`", entry.path),
                refused: false,
            });
        }
        if let Err(e) = check_extractable(entry)
            && !self.refuse(&e)
        {
            self.warnings.push(format!("`{}`: {e}", entry.path));
        }
        if entry.kind == EntryKind::Special {
            self.warnings.push(format!(
                "`{}` is a special file and is skipped on extract",
                entry.path
            ));
        }
    }
}

/// Applies baler-io's rules for names and link targets to an entry that parsed: the error
/// extraction would refuse it with, if any.
pub(crate) fn check_extractable(entry: &Entry) -> Result<()> {
    entry.path.check_native()?;
    match &entry.kind {
        EntryKind::Symlink(target) => entry.path.resolve_link(target)?.check_native(),
        EntryKind::Hardlink(target) => target.check_native(),
        _ => Ok(()),
    }
}

fn is_absolute(raw: &str) -> bool {
    let b = raw.as_bytes();
    raw.starts_with(['/', '\\']) || (b.len() >= 2 && b[0].is_ascii_alphabetic() && b[1] == b':')
}

fn implied_dir(path: ArchivePath) -> BrowseEntry {
    BrowseEntry {
        path,
        kind: EntryKind::Dir,
        size: 0,
        packed: None,
        mtime: None,
        mode: None,
        crc32: None,
        encrypted: false,
        method: None,
        encryption: None,
        archive: None,
        implied: true,
        comment: None,
    }
}

fn browse_entry(entry: Entry, details: &EntryDetails, archive: Option<Format>) -> BrowseEntry {
    let file = entry.is_file();
    BrowseEntry {
        path: entry.path,
        kind: entry.kind,
        size: entry.size,
        packed: details.packed,
        mtime: entry.mtime,
        mode: entry.mode,
        crc32: details.crc32,
        encrypted: details.encrypted,
        method: details.method.clone().filter(|_| file),
        encryption: details.encryption.filter(|_| details.encrypted),
        archive,
        implied: false,
        comment: None,
    }
}

/// The display name of a compression layer, as a method.
fn codec_method(format: Format) -> &'static str {
    match format {
        Format::Gzip | Format::Zlib => "Deflate",
        Format::Zstd => "Zstandard",
        Format::Xz => "LZMA2",
        Format::Lzip | Format::Lzma => "LZMA",
        Format::Bzip2 => "BZip2",
        Format::Lz4 => "LZ4",
        Format::Brotli => "Brotli",
        Format::Compress => "LZW",
        Format::Lzop => "LZO",
        Format::Snappy => "Snappy",
        Format::Lzfse => "LZFSE",
        Format::Pbzx => "pbzx",
        other => other.name(),
    }
}

/// The compression around a stream's entries (`[Tar, Zstd]` → `Zstandard`), `None` when
/// there is none.
fn layers_method(codecs: &[Format]) -> Option<Cow<'static, str>> {
    let codecs: Vec<&str> = codecs
        .iter()
        .filter(|f| f.is_compression())
        .map(|&f| codec_method(f))
        .collect();
    match codecs.as_slice() {
        [] => None,
        [one] => Some(Cow::Borrowed(*one)),
        many => Some(Cow::Owned(many.join(" + "))),
    }
}

/// Whether an entry is worth checking for being an archive at all.
fn may_be_archive(entry: &Entry) -> bool {
    entry.is_file() && entry.size > 0 && !Format::is_document(entry.path.as_str())
}

fn archive_by_name(entry: &Entry) -> Option<Format> {
    if !may_be_archive(entry) {
        return None;
    }
    let layers = Format::from_file_name(entry.path.file_name());
    layers.last().copied().filter(|f| can_open(*f))
}

fn archive_by_content(entry: &Entry, data: &mut dyn Read) -> Result<Option<Format>> {
    if !may_be_archive(entry) {
        return Ok(None);
    }
    let mut head = read_head(data, SNIFF_LEN)?;
    let mut sniffed = Format::sniff_named(&head, entry.path.file_name());
    // A bare ext or HFS+ image: its superblock is past the head.
    if sniffed.is_none() && Format::wants_deep_sniff(&head) {
        data.take((DEEP_SNIFF_LEN - head.len()) as u64)
            .read_to_end(&mut head)?;
        sniffed = Format::sniff_deep(&head);
    }
    Ok(sniffed.filter(|f| can_open(*f)))
}

/// Which entries to extract: each path selects that entry and, for a directory, everything
/// below it; or the entries matching name patterns ([`Selection::matching`]). A selected
/// entry brings its Mac metadata (`__MACOSX/a/._b` and `a/._b` for `a/b`), so it keeps its
/// attributes.
#[derive(Debug, Clone, Default)]
pub struct Selection {
    paths: HashSet<ArchivePath>,
    base: Option<ArchivePath>,
    /// Set for a pattern selection: `paths` is then unused.
    patterns: Option<Patterns>,
}

#[derive(Debug, Clone)]
struct Patterns {
    include: Vec<Pattern>,
    exclude: Vec<Pattern>,
}

/// One name pattern: a glob (`*`, `?`; case-insensitive) or an exact name. Either matches
/// the file name, or the whole path when it has a `/`.
#[derive(Debug, Clone)]
enum Pattern {
    Glob(crate::NameFilter),
    Exact(String),
}

impl Pattern {
    fn new(text: &str) -> Option<Self> {
        let text = text.trim().trim_start_matches("./").trim_matches('/');
        let filter = crate::NameFilter::new(text)?;
        Some(if filter.is_glob() {
            Self::Glob(filter)
        } else {
            Self::Exact(text.to_owned())
        })
    }

    fn matches(&self, path: &str) -> bool {
        match self {
            Self::Glob(f) => f.matches_path(path),
            Self::Exact(e) if e.contains('/') => path == e,
            Self::Exact(e) => path.rsplit('/').next() == Some(e),
        }
    }

    /// Whether the pattern matches `path` or a folder it is in.
    fn covers(&self, path: &ArchivePath) -> bool {
        let mut at = Some(path.clone());
        while let Some(p) = at {
            if self.matches(p.as_str()) {
                return true;
            }
            at = p.parent();
        }
        false
    }
}

impl Selection {
    pub fn new(paths: impl IntoIterator<Item = ArchivePath>) -> Self {
        Self {
            paths: paths.into_iter().collect(),
            base: None,
            patterns: None,
        }
    }

    /// The entries matching any of `include` (all of them when it is empty) and none of
    /// `exclude`. A pattern is a glob (`*.txt`, `docs/*`, `IMG_00?.jpg`; case-insensitive)
    /// or an exact name, matching the file name, or the whole path when it has a `/`; a
    /// folder that matches brings everything in it (or keeps it out).
    #[must_use]
    pub fn matching<S: AsRef<str>>(include: &[S], exclude: &[S]) -> Self {
        let compile = |list: &[S]| {
            list.iter()
                .filter_map(|p| Pattern::new(p.as_ref()))
                .collect()
        };
        Self {
            paths: HashSet::new(),
            base: None,
            patterns: Some(Patterns {
                include: compile(include),
                exclude: compile(exclude),
            }),
        }
    }

    /// Writes paths relative to `base` (typically the folder being shown), so selecting
    /// `docs/a.txt` while in `docs` extracts `a.txt`. Entries outside `base` are skipped.
    #[must_use]
    pub fn relative_to(mut self, base: ArchivePath) -> Self {
        self.base = Some(base);
        self
    }

    #[must_use]
    pub fn contains(&self, path: &ArchivePath) -> bool {
        self.selects(path) || appledouble::described(path).is_some_and(|o| self.selects(&o))
    }

    fn selects(&self, path: &ArchivePath) -> bool {
        if let Some(p) = &self.patterns {
            return (p.include.is_empty() || p.include.iter().any(|i| i.covers(path)))
                && !p.exclude.iter().any(|x| x.covers(path));
        }
        let mut at = Some(path.clone());
        while let Some(p) = at {
            if self.paths.contains(&p) {
                return true;
            }
            at = p.parent();
        }
        false
    }

    /// The entry as it should be written, or `None` if it is not selected.
    pub(crate) fn admit(&self, mut entry: Entry) -> Option<Entry> {
        if !self.contains(&entry.path) {
            return None;
        }
        let Some(base) = &self.base else {
            return Some(entry);
        };
        // Metadata under `__MACOSX/` mirrors the tree: `__MACOSX/docs/._a` of `docs/a`
        // becomes `__MACOSX/._a` when paths are written relative to `docs`.
        let macosx = ArchivePath::new(appledouble::MACOSX_DIR).expect("a plain name");
        entry.path = match strip(&entry.path, &macosx) {
            Some(mirrored) => macosx.join(&strip(&mirrored, base)?),
            None => strip(&entry.path, base)?,
        };
        if let EntryKind::Hardlink(target) = &entry.kind
            && let Some(t) = strip(target, base)
        {
            entry.kind = EntryKind::Hardlink(t);
        }
        Some(entry)
    }
}

fn strip(path: &ArchivePath, base: &ArchivePath) -> Option<ArchivePath> {
    let rest = path
        .as_str()
        .strip_prefix(base.as_str())?
        .strip_prefix('/')?;
    ArchivePath::new(rest).ok()
}

/// Forwards progress and remembers how far it got, so the remainder can be filled in.
struct Tally {
    inner: Arc<dyn Progress>,
    total: AtomicU64,
    done: AtomicU64,
}

impl Tally {
    fn new(inner: &Arc<dyn Progress>) -> Arc<Self> {
        Arc::new(Self {
            inner: Arc::clone(inner),
            total: AtomicU64::new(0),
            done: AtomicU64::new(0),
        })
    }

    fn complete(&self) {
        let rest = self
            .total
            .load(Relaxed)
            .saturating_sub(self.done.load(Relaxed));
        self.inner.advance(rest);
    }
}

impl Progress for Tally {
    fn set_total(&self, bytes: u64) {
        self.total.store(bytes, Relaxed);
        self.inner.set_total(bytes);
    }

    fn advance(&self, bytes: u64) {
        self.done.fetch_add(bytes, Relaxed);
        self.inner.advance(bytes);
    }

    fn warn(&self, message: &str) {
        self.inner.warn(message);
    }

    fn entry(&self, path: &str) {
        self.inner.entry(path);
    }
}

#[derive(Debug, Clone)]
enum Source {
    /// A file on disk (with its RAR volumes, if any).
    File(PathBuf),
    /// A nested archive's bytes: in memory, or spilled to an anonymous temp file.
    Nested(Blob),
}

/// An opened [`Location`], ready to index, read from and extract from any number of times.
/// Cheap to clone. Nested archives are kept decoded (in memory up to
/// [`Engine::spill_limit`], in an anonymous temp file beyond), so working inside one never
/// decodes its parents again.
///
/// Every operation honours the engine's password and [`Engine::cancel`] token: give each job
/// its own token with [`OpenArchive::with_cancel`]. The password is this archive's own:
/// archives nested in it can have others (see [`OpenArchive::open_nested_with`]).
#[derive(Debug, Clone)]
pub struct OpenArchive {
    engine: Engine,
    location: Location,
    source: Source,
    layers: Vec<Format>,
}

impl Engine {
    /// Opens `location`, decoding each enclosing archive up to the next nested one (see
    /// [`OpenArchive::read`] for what that costs per format). Progress covers those decodes.
    /// Every level is read with [`Engine::password`].
    pub fn open_location(
        &self,
        location: &Location,
        progress: &Arc<dyn Progress>,
    ) -> Result<OpenArchive> {
        self.open_location_with(location, &[], progress)
    }

    /// Like [`Engine::open_location`], with a password per level: `passwords[0]` for the
    /// archive file, `passwords[i]` for the archive at `location.nested[i - 1]`. Levels
    /// without one (`None`, or past the end) use [`Engine::password`].
    pub fn open_location_with(
        &self,
        location: &Location,
        passwords: &[Option<Arc<[u8]>>],
        progress: &Arc<dyn Progress>,
    ) -> Result<OpenArchive> {
        let run = || {
            let mut archive = OpenArchive {
                engine: self.at_level(passwords, 0),
                location: Location::new(&location.file),
                source: Source::File(location.file.clone()),
                layers: Vec::new(),
            };
            archive.layers = archive.open(None)?.0.layers;
            for (depth, entry) in location.nested.iter().enumerate() {
                let password = self.at_level(passwords, depth + 1).password;
                archive = archive.open_nested_with(entry, password, progress)?;
            }
            Ok(archive)
        };
        self.cancel.outcome(run())
    }

    /// This engine with the password for nesting level `depth` (see
    /// [`Engine::open_location_with`]).
    pub(crate) fn at_level(&self, passwords: &[Option<Arc<[u8]>>], depth: usize) -> Self {
        match passwords.get(depth).cloned().flatten() {
            Some(password) => Self {
                password: Some(password),
                ..self.clone()
            },
            None => self.clone(),
        }
    }
}

impl OpenArchive {
    #[must_use]
    pub fn location(&self) -> &Location {
        &self.location
    }

    /// Innermost first, e.g. `[Tar, Zstd]`.
    #[must_use]
    pub fn layers(&self) -> &[Format] {
        &self.layers
    }

    /// The same archive driven by another engine configuration, e.g. after the user typed a
    /// password. Nothing is decoded again.
    #[must_use]
    pub fn with_engine(&self, engine: &Engine) -> Self {
        Self {
            engine: engine.clone(),
            ..self.clone()
        }
    }

    /// The same archive, its entries read with `password` (e.g. once the user typed it).
    /// Nothing is decoded again.
    #[must_use]
    pub fn with_password(&self, password: Option<Arc<[u8]>>) -> Self {
        let mut engine = self.engine.clone();
        engine.password = password;
        self.with_engine(&engine)
    }

    /// The same archive, with operations stopped by `cancel`.
    #[must_use]
    pub fn with_cancel(&self, cancel: Cancel) -> Self {
        let mut engine = self.engine.clone();
        engine.cancel = cancel;
        self.with_engine(&engine)
    }

    fn depth(&self) -> usize {
        self.location.nested.len()
    }

    fn open(&self, progress: Option<&Arc<dyn Progress>>) -> Result<(Opened, Mount)> {
        match &self.source {
            Source::File(path) => self.engine.open_path(path, progress),
            Source::Nested(blob) => {
                if let Some(p) = progress {
                    p.set_total(blob.len());
                }
                let name = Some(self.location.name());
                let opened = self.engine.open_named(blob, name, progress, self.depth())?;
                let mount = Mount::top(self.location.name(), self.depth(), &opened.layers)?;
                Ok((opened, mount))
            }
        }
    }

    /// Lists every entry, calling `each` as entries are found (the same path may come again
    /// if the archive stores it twice; the later one wins), and returns the full index.
    /// Progress counts the archive's (innermost) bytes.
    ///
    /// Cost: zip, 7z and unsolid rar read only their central directory (near-instant); 7z
    /// and rar archives with symlinks decode those links' contents. Tar streams and solid
    /// rar decode the whole stream once, as `list` does.
    pub fn index(
        &self,
        progress: &Arc<dyn Progress>,
        each: &mut dyn FnMut(&BrowseEntry),
    ) -> Result<Index> {
        self.engine.cancel.outcome(self.index_inner(progress, each))
    }

    fn index_inner(
        &self,
        progress: &Arc<dyn Progress>,
        each: &mut dyn FnMut(&BrowseEntry),
    ) -> Result<Index> {
        let tally = Tally::new(progress);
        let (opened, mount) = self.open(Some(&(Arc::clone(&tally) as Arc<dyn Progress>)))?;
        let mut index = Index {
            layers: opened.layers.clone(),
            warnings: mount.notes.clone(),
            mpq_bases: mount.mpq_bases.clone(),
            ..Index::default()
        };
        let cancel = &self.engine.cancel;
        match opened.content {
            Content::Indexed(archive) => {
                index.solid = index_archive(&*archive, &mut index, cancel, each)?;
            }
            Content::Stream(stream) => {
                // Tar data streams past anyway, so sniffing it is free; a solid RAR decodes
                // nothing until read, so it is only judged by name.
                let sniff = opened.layers.first() == Some(&Format::Tar);
                index.solid = !sniff || opened.layers.len() > 1;
                let around = layers_method(opened.layers.get(1..).unwrap_or_default());
                let info = stream.info();
                index.comment = info.comment;
                index.name_charset = info.name_charset;
                stream.visit_detailed(&mut |entry, details, data| {
                    cancel.check()?;
                    let entry = match entry {
                        Ok(e) => e,
                        Err(e) if index.refuse(&e) => return Ok(()),
                        Err(e) => return Err(e),
                    };
                    index.check(&entry, details);
                    let archive = if sniff {
                        archive_by_content(&entry, data)?
                    } else {
                        archive_by_name(&entry)
                    };
                    let mut entry = browse_entry(entry, details, archive);
                    if entry.method.is_none() && entry.kind == EntryKind::File {
                        entry.method.clone_from(&around);
                    }
                    index.add(entry, each);
                    Ok(())
                })?;
            }
            Content::Single(mut data, size) => {
                let entry = Entry::file(mount.single.clone(), 1);
                let archive = archive_by_content(&entry, &mut data)?;
                let mut entry = browse_entry(entry, &EntryDetails::default(), archive);
                entry.size = size.unwrap_or(0);
                entry.method = layers_method(&opened.layers);
                index.add(entry, each);
            }
        }
        tally.complete();
        if !self.engine.mac_metadata {
            index.hide_mac_metadata();
        }
        index.link_children();
        Ok(index)
    }

    /// Reads the entry at `path`: all of it, or its first `limit` bytes. Fails for anything
    /// but a regular file.
    ///
    /// Cost: zip and unsolid rar seek to the entry and decode only it, and only as far as
    /// `limit`. 7z decodes the entry's solid block from its start up to the entry. Tar
    /// streams (`.tar.zst` ...) and solid rar decode the archive from the start up to the
    /// entry; plain tar reads through the headers before it. Everything stops as soon as
    /// `limit` bytes are read.
    pub fn read(&self, path: &ArchivePath, limit: u64) -> Result<Vec<u8>> {
        let run = || {
            self.with_entry(path, None, &mut |entry, data| {
                let mut out = Vec::with_capacity(entry.size.min(limit).min(1 << 26) as usize);
                read_bounded(data, limit, &mut out, &self.engine.cancel)?;
                Ok(out)
            })
        };
        self.engine.cancel.outcome(run())
    }

    /// Streams the whole entry at `path` into `out` (costs as in [`OpenArchive::read`], but
    /// without holding the data in memory); returns the bytes written. Checks the cancel
    /// token per read.
    pub fn read_to(&self, path: &ArchivePath, out: &mut dyn io::Write) -> Result<u64> {
        let copied = self.with_entry(path, None, &mut |_, data| {
            let mut data = Guard {
                inner: data,
                cancel: &self.engine.cancel,
            };
            io::copy(&mut data, out).map_err(baler_core::error::from_io)
        });
        self.engine.cancel.outcome(copied)
    }

    /// Opens the archive stored at `path` inside this one, for browsing into it. It is
    /// decoded once (costs as in [`OpenArchive::read`]) and kept: in memory up to the spill
    /// limit, in an anonymous temp file beyond. It is read with this archive's password; see
    /// [`OpenArchive::open_nested_with`] for one of its own.
    pub fn open_nested(
        &self,
        path: &ArchivePath,
        progress: &Arc<dyn Progress>,
    ) -> Result<OpenArchive> {
        self.open_nested_with(path, self.engine.password.clone(), progress)
    }

    /// Like [`OpenArchive::open_nested`], for an inner archive with its own `password`:
    /// `path` is read out of this archive with this archive's password, and the inner
    /// archive (its header, its entries) with `password`.
    pub fn open_nested_with(
        &self,
        path: &ArchivePath,
        password: Option<Arc<[u8]>>,
        progress: &Arc<dyn Progress>,
    ) -> Result<OpenArchive> {
        let mut engine = self.engine.clone();
        engine.password = password;
        let run = || {
            if self.depth() >= self.engine.nested.max_depth {
                return Err(Error::Invalid(format!(
                    "`{path}` exceeds the nesting limit of {}",
                    self.engine.nested.max_depth
                )));
            }
            let limit = self.engine.spill_limit;
            let cancel = self.engine.cancel.clone();
            let blob = self.with_entry(path, Some(progress), &mut |_, data| {
                Ok(Blob::spill(
                    Guard {
                        inner: data,
                        cancel: &cancel,
                    },
                    limit,
                )?)
            })?;
            let mut nested = Self {
                engine,
                location: self.location.join(path.clone()),
                source: Source::Nested(blob),
                layers: Vec::new(),
            };
            nested.layers = nested.open(None)?.0.layers;
            Ok(nested)
        };
        self.engine.cancel.outcome(run())
    }

    /// Calls `f` with the regular file at `path` and its contents, decoding as little as
    /// the format allows.
    fn with_entry<T>(
        &self,
        path: &ArchivePath,
        progress: Option<&Arc<dyn Progress>>,
        f: &mut dyn FnMut(&Entry, &mut dyn Read) -> Result<T>,
    ) -> Result<T> {
        let (opened, mount) = self.open(progress)?;
        let not_file = || Error::Invalid(format!("`{path}` is not a regular file"));
        let missing = || Error::Invalid(format!("no entry `{path}` in {}", self.location.name()));
        match opened.content {
            Content::Single(mut data, size) => {
                if *path != mount.single {
                    return Err(missing());
                }
                f(&Entry::file(mount.single, size.unwrap_or(0)), &mut data)
            }
            Content::Indexed(archive) => {
                let at = (0..archive.len())
                    .find(|&i| archive.entry(i).is_ok_and(|e| e.path == *path))
                    .ok_or_else(missing)?;
                let mut found = None;
                archive
                    .cursor()?
                    .visit(at, &mut |entry, data| {
                        if !entry.is_file() {
                            return Err(not_file());
                        }
                        found = Some(f(&entry, data)?);
                        // Stops 7z decoding the rest of the block.
                        Err(Error::Cancelled)
                    })
                    .or_else(|e| if found.is_some() { Ok(()) } else { Err(e) })?;
                found.ok_or_else(missing)
            }
            Content::Stream(stream) => {
                let mut found = None;
                let cancel = &self.engine.cancel;
                let walked = stream.visit_detailed(&mut |entry, _, data| {
                    cancel.check()?;
                    let Ok(entry) = entry else { return Ok(()) };
                    if entry.path != *path {
                        return Ok(());
                    }
                    if !entry.is_file() {
                        return Err(not_file());
                    }
                    found = Some(f(&entry, data)?);
                    // Ends the decode early; the outcome is in `found`.
                    Err(Error::Cancelled)
                });
                match (found, walked) {
                    (Some(found), _) => Ok(found),
                    (None, Err(e)) => Err(e),
                    (None, Ok(())) => Err(missing()),
                }
            }
        }
    }

    /// Tests the archive: decodes every entry, verifying every checksum the format carries,
    /// straight from where it is (a nested archive from its kept bytes; nothing is
    /// extracted). Archives inside it are opened too when [`Engine::nested`] says so.
    /// Progress counts the archive's (innermost) bytes.
    pub fn test(&self, progress: &Arc<dyn Progress>) -> Result<Tested> {
        let run = || {
            let (opened, mount) = self.open(Some(progress))?;
            self.engine.test_opened(opened, &mount, progress)
        };
        self.engine.cancel.outcome(run())
    }

    /// Extracts the selected entries (directories with everything below them).
    ///
    /// Cost: zip and unsolid rar decode only the selected entries; 7z only the solid blocks
    /// holding them. Streams decode in full. Progress counts written bytes for the former,
    /// the archive's bytes for streams; either way the total is set before any work.
    pub fn extract(
        &self,
        selection: &Selection,
        dest: &Destination,
        opts: ExtractOptions,
        progress: &Arc<dyn Progress>,
    ) -> Result<Extracted> {
        let run = || {
            let (mut opened, mut mount) = self.open(None)?;
            let indexed = matches!(opened.content, Content::Indexed(_));
            if let Content::Indexed(archive) = &opened.content {
                let mut total = 0;
                for i in 0..archive.len() {
                    if let Ok(e) = archive.entry(i)
                        && e.is_file()
                        && selection.contains(&e.path)
                    {
                        total += e.size;
                    }
                }
                progress.set_total(total);
            } else {
                (opened, mount) = self.open(Some(progress))?;
            }
            let zone = motw::archive_provenance(&self.location.file, opts.mark_of_the_web);
            let job = ExtractJob {
                name: self.location.name(),
                opts,
                progress,
                select: Some(selection),
                count_output: indexed,
                zone: zone.as_ref(),
            };
            self.engine.extract_opened(opened, &mount, dest, &job)
        };
        self.engine.cancel.outcome(run())
    }
}

/// Indexes a central-directory archive; returns whether it is solid.
fn index_archive(
    archive: &dyn IndexedArchive,
    index: &mut Index,
    cancel: &Cancel,
    each: &mut dyn FnMut(&BrowseEntry),
) -> Result<bool> {
    let mut sizes = Vec::with_capacity(archive.len());
    for i in 0..archive.len() {
        cancel.check()?;
        let entry = match archive.entry(i) {
            Ok(e) => e,
            Err(e) if index.refuse(&e) => {
                sizes.push(0);
                continue;
            }
            Err(e) => return Err(e),
        };
        sizes.push(entry.size);
        let details = archive.details(i);
        index.check(&entry, &details);
        let nested = archive_by_name(&entry);
        let mut entry = browse_entry(entry, &details, nested);
        entry.comment = archive.comment(i);
        index.add(entry, each);
    }
    let info = archive.info();
    index.comment = info.comment;
    index.name_charset = info.name_charset;
    // Solid if some block holds two entries with data.
    Ok(archive.runs().is_some_and(|runs| {
        runs.iter()
            .any(|r| sizes[r.clone()].iter().filter(|&&s| s > 0).count() > 1)
    }))
}

/// Copies at most `limit` bytes, checking for cancellation between blocks.
fn read_bounded(data: &mut dyn Read, limit: u64, out: &mut Vec<u8>, cancel: &Cancel) -> Result<()> {
    let mut data = Guard {
        inner: data,
        cancel,
    }
    .take(limit);
    data.read_to_end(out).map_err(baler_core::error::from_io)?;
    Ok(())
}

/// Fails reads once cancelled; checked per read call.
struct Guard<'a, R: ?Sized> {
    inner: &'a mut R,
    cancel: &'a Cancel,
}

impl<R: Read + ?Sized> Read for Guard<'_, R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        self.cancel.check()?;
        self.inner.read(buf)
    }
}
