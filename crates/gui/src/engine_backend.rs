//! The [`Backend`] on baler's real engine.
//!
//! Opened locations are cached (the [`OpenArchive`] with its decoded nested bytes, and the
//! [`Index`]), so moving around the tree, listing folders and previewing files never decodes
//! anything twice. The cache is bounded by count and by an estimate of the memory it holds,
//! and drops whatever belongs to an archive file once that file changes on disk (or is edited
//! through here).

use std::{
    collections::{HashMap, HashSet},
    fs,
    io::Write,
    num::NonZeroUsize,
    path::{Path, PathBuf},
    sync::{
        Arc, Mutex, MutexGuard,
        atomic::{AtomicBool, AtomicU64, Ordering::Relaxed},
    },
    thread,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

use baler_core::{
    ArchivePath, Cancel, EntryKind as CoreKind, Error, Format, Level, NoProgress,
    Progress as EngineProgress,
};
use baler_engine::{
    Advised, BrowseEntry, Charset, Conflict, CreateOptions, Destination, EditOp, EditOptions,
    Engine, ExtractOptions, Index, Location as EngineLocation, NameFilter, OpenArchive, Overwrite,
    RecoveryFileState, RecoveryReport, Redundancy, Selection, SfxOptions, Tested,
};

use crate::backend::{
    Advice, ArchiveInfo, Backend, BackendError, CreateRequest, Entry, EntryKind, ExtractRequest,
    ExtractSummary, FormatAdvice, InputSummary, JobContext, Location, Progress, RecoveryCheck,
    Result, TestReport, UnsafePath,
};

/// Locations kept open at most.
const CACHE_ENTRIES: usize = 16;
/// Rough memory the cache may hold: indexes plus nested archives buffered in memory.
const CACHE_BYTES: usize = 384 << 20;
/// Estimated memory per index entry (path, metadata, lookup tables).
const BYTES_PER_ENTRY: usize = 192;
/// Nested archives up to this size stay in memory; larger ones go to a temp file.
const SPILL_LIMIT: usize = 32 << 20;
/// How often progress reaches the job, at most.
const REPORT_EVERY: Duration = Duration::from_millis(30);
/// How often the cancel bridge looks at the job's flag.
const CANCEL_POLL: Duration = Duration::from_millis(25);

/// Compression layers the editor can decode and encode again around a tar, zip or 7z.
const EDIT_CODECS: &[Format] = &[
    Format::Gzip,
    Format::Bzip2,
    Format::Lz4,
    Format::Zstd,
    Format::Xz,
    Format::Lzip,
];

/// Totals for a directory row.
#[derive(Clone, Copy)]
struct DirStats {
    /// Size of all the files below it.
    size: u64,
    /// Packed size of those files, when every one of them has one.
    packed: Option<u64>,
    /// Direct children.
    children: u64,
}

impl Default for DirStats {
    fn default() -> Self {
        Self {
            size: 0,
            packed: Some(0),
            children: 0,
        }
    }
}

/// An opened location and what the GUI asks of it.
struct Cached {
    archive: OpenArchive,
    index: Index,
    info: ArchiveInfo,
    /// Per directory, what its row shows.
    dirs: HashMap<String, DirStats>,
    /// The password it was opened with.
    password: Option<Arc<[u8]>>,
    weight: usize,
}

struct Slot {
    cached: Arc<Cached>,
    used: u64,
}

#[derive(Default)]
struct Cache {
    slots: HashMap<Location, Slot>,
    /// Size and mtime of each archive file when its locations were opened.
    stamps: HashMap<PathBuf, Stamp>,
    tick: u64,
}

type Stamp = (u64, Option<SystemTime>);

fn stamp(file: &Path) -> Option<Stamp> {
    fs::metadata(file)
        .ok()
        .map(|m| (m.len(), m.modified().ok()))
}

impl Cache {
    /// Drops every location inside `file`.
    fn forget_file(&mut self, file: &Path) {
        self.slots.retain(|loc, _| loc.archive != file);
        self.stamps.remove(file);
    }

    /// Drops `location` and every location nested in it.
    fn forget_below(&mut self, location: &Location) {
        self.slots.retain(|loc, _| {
            loc.archive != location.archive || !loc.nested.starts_with(&location.nested)
        });
    }

    fn get(&mut self, location: &Location) -> Option<Arc<Cached>> {
        let current = stamp(&location.archive);
        if self.stamps.get(&location.archive).copied() != current {
            self.forget_file(&location.archive);
            return None;
        }
        self.tick += 1;
        let tick = self.tick;
        let slot = self.slots.get_mut(location)?;
        slot.used = tick;
        Some(Arc::clone(&slot.cached))
    }

    fn insert(&mut self, location: &Location, cached: Arc<Cached>, stamped: Option<Stamp>) {
        if self.stamps.get(&location.archive).copied() != stamped {
            // The file changed since we started (or nothing is cached for it yet).
            self.forget_file(&location.archive);
            if let Some(s) = stamped {
                self.stamps.insert(location.archive.clone(), s);
            }
        }
        self.tick += 1;
        self.slots.insert(
            location.clone(),
            Slot {
                cached,
                used: self.tick,
            },
        );
        // Least recently used first, never the one just added.
        loop {
            let weight: usize = self.slots.values().map(|s| s.cached.weight).sum();
            if self.slots.len() <= CACHE_ENTRIES && weight <= CACHE_BYTES {
                break;
            }
            let victim = self
                .slots
                .iter()
                .filter(|(loc, _)| *loc != location)
                .min_by_key(|(_, s)| s.used)
                .map(|(loc, _)| loc.clone());
            match victim {
                Some(v) => {
                    self.slots.remove(&v);
                }
                None => break,
            }
        }
    }
}

/// The real engine behind the GUI.
pub struct EngineBackend {
    engine: Engine,
    cache: Mutex<Cache>,
    /// Passwords that opened a location.
    passwords: Mutex<HashMap<Location, Arc<[u8]>>>,
    /// Charsets picked for legacy names, per archive file.
    charsets: Mutex<HashMap<PathBuf, Charset>>,
    /// List Mac metadata with the other entries.
    mac_metadata: std::sync::atomic::AtomicBool,
}

impl std::fmt::Debug for EngineBackend {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("EngineBackend")
            .field("threads", &self.engine.threads)
            .field("cached", &lock(&self.cache).slots.len())
            .finish_non_exhaustive()
    }
}

impl Default for EngineBackend {
    fn default() -> Self {
        Self::new()
    }
}

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
}

impl EngineBackend {
    #[must_use]
    pub fn new() -> Self {
        Self::with_engine(Engine {
            spill_limit: SPILL_LIMIT,
            ..Engine::default()
        })
    }

    /// A backend on a configured engine (threads, nesting limit, spill limit).
    #[must_use]
    pub fn with_engine(engine: Engine) -> Self {
        Self {
            engine,
            cache: Mutex::default(),
            passwords: Mutex::default(),
            charsets: Mutex::default(),
            mac_metadata: std::sync::atomic::AtomicBool::new(false),
        }
    }

    /// Uses at most `threads` threads.
    #[must_use]
    pub fn with_threads(mut self, threads: NonZeroUsize) -> Self {
        self.engine.threads = threads;
        self
    }

    fn engine_with(&self, password: Option<Arc<[u8]>>, cancel: Cancel) -> Engine {
        Engine {
            password,
            cancel,
            ..self.engine.clone()
        }
    }

    /// The password for `location`: its own, else the nearest enclosing archive's.
    fn password_for(&self, location: &Location) -> Option<Arc<[u8]>> {
        let passwords = lock(&self.passwords);
        let mut at = location.clone();
        loop {
            if let Some(p) = passwords.get(&at) {
                return Some(Arc::clone(p));
            }
            at.nested.pop()?;
        }
    }

    /// The opened location, from the cache or opened now.
    fn get(&self, location: &Location) -> Result<Arc<Cached>> {
        if let Some(c) = lock(&self.cache).get(location) {
            return Ok(c);
        }
        let password = self.password_for(location);
        self.load(location, password, false)
    }

    /// Opens `location` (its enclosing archives from the cache) and caches it.
    fn load(
        &self,
        location: &Location,
        password: Option<Arc<[u8]>>,
        explicit: bool,
    ) -> Result<Arc<Cached>> {
        let stamped = stamp(&location.archive);
        if stamped.is_none() {
            return Err(BackendError::NotFound(
                location.archive.display().to_string(),
            ));
        }
        let had = password.is_some();
        let fail = |e: Error| map_error(e, had && explicit);
        let mut engine = self.engine_with(password.clone(), Cancel::new());
        engine.name_charset = lock(&self.charsets).get(&location.archive).copied();
        engine.mac_metadata = self.mac_metadata.load(Relaxed);
        let none: Arc<dyn EngineProgress> = Arc::new(NoProgress);
        let (archive, packed, parent) = match location.nested.split_last() {
            None => {
                let archive = engine
                    .open_location(&EngineLocation::new(&location.archive), &none)
                    .map_err(fail)?;
                (archive, stamped.map_or(0, |s| s.0), None)
            }
            Some((last, _)) => {
                let parent = self.get(&parent_of(location))?;
                let entry = archive_path(last)?;
                let found = parent
                    .index
                    .get(&entry)
                    .ok_or_else(|| BackendError::NotFound(last.clone()))?;
                let packed = found.packed.unwrap_or(found.size);
                // Read out of the parent with the parent's password, opened with its own.
                let archive = parent
                    .archive
                    .open_nested_with(&entry, password.clone(), &none)
                    .map_err(fail)?
                    .with_engine(&engine);
                (archive, packed, Some(parent.info.clone()))
            }
        };
        let index = archive.index(&none, &mut |_| {}).map_err(fail)?;
        // A wrong or missing password shows up only once encrypted data is read.
        if let Some(first) = index
            .entries
            .iter()
            .find(|e| e.encrypted && e.kind == CoreKind::File && e.size > 0)
            && let Err(e) = archive.read(&first.path, 1)
        {
            return Err(map_error(e, had && explicit));
        }
        let split = location.nested.is_empty() && is_split(&location.archive);
        let cached = Arc::new(build(
            archive,
            index,
            packed,
            (parent.as_ref(), split),
            password.clone(),
        ));
        if explicit && let Some(p) = password {
            lock(&self.passwords).insert(location.clone(), p);
        }
        lock(&self.cache).insert(location, Arc::clone(&cached), stamped);
        Ok(cached)
    }

    /// Runs an edit of `location`, then forgets everything cached for its archive file.
    fn edit(&self, location: &Location, ops: &[EditOp], job: &JobContext) -> Result<()> {
        job.check()?;
        let cached = self.get(location)?;
        if let Some(why) = &cached.info.read_only {
            return Err(BackendError::Unsupported(why.clone()));
        }
        let target = engine_location(location)?;
        // Added files keep what creating records (owners, holes; tar stores them).
        let options = EditOptions {
            conflict: Conflict::Replace,
            level: Level::Default,
            ..EditOptions::default()
        };
        // Each enclosing archive is rewritten with its own password.
        let passwords: Vec<Option<Arc<[u8]>>> = (0..=location.nested.len())
            .map(|depth| {
                let mut at = location.clone();
                at.nested.truncate(depth);
                self.password_for(&at)
            })
            .collect();
        let result = run_job(job, |cancel, progress| {
            self.engine_with(None, cancel)
                .edit_at_with(&target, &passwords, ops, &options, &progress)
        });
        lock(&self.cache).forget_file(&location.archive);
        result.map(|_| ()).map_err(|e| map_error(e, false))
    }

    /// Tests the archive at `location` where it is: a nested one straight from its kept
    /// bytes, nothing extracted.
    fn test_at(&self, location: &Location, job: &JobContext) -> Result<TestReport> {
        let cached = self.get(location)?;
        let had = cached.password.is_some();
        self.tested(had, job, |cancel, progress| {
            cached.archive.with_cancel(cancel).test(&progress)
        })
    }

    /// Tests an archive file, e.g. one just created.
    fn test_file(
        &self,
        file: &Path,
        password: Option<&Arc<[u8]>>,
        job: &JobContext,
    ) -> Result<TestReport> {
        self.tested(password.is_some(), job, |cancel, progress| {
            self.engine_with(password.cloned(), cancel)
                .test(file, &progress)
        })
    }

    /// Runs a test, turning a failed entry into a report (and anything that stopped the
    /// test from running at all into an error).
    #[allow(clippy::unused_self)] // a method, like the other job runners
    fn tested(
        &self,
        had_password: bool,
        job: &JobContext,
        work: impl FnOnce(Cancel, Arc<dyn EngineProgress>) -> baler_core::Result<Tested>,
    ) -> Result<TestReport> {
        let mut entries = 0;
        let mut item = String::new();
        let result = run_job_with(job, work, |bridge| {
            entries = bridge.entries.load(Relaxed);
            item.clone_from(&lock(&bridge.state).item);
        });
        match result.map_err(|e| match e {
            Error::Io(io) => baler_core::error::from_io(io),
            other => other,
        }) {
            Ok(tested) => Ok(TestReport {
                checked: tested.files,
                failed: Vec::new(),
            }),
            Err(
                e @ (Error::Cancelled
                | Error::UnknownFormat
                | Error::Unsupported(_)
                | Error::PasswordRequired { .. }
                | Error::WrongPassword { .. }),
            ) => Err(map_error(e, had_password)),
            Err(e) => Ok(TestReport {
                checked: entries,
                failed: vec![(item, crate::errors::message(&e))],
            }),
        }
    }
}

fn parent_of(location: &Location) -> Location {
    let mut parent = location.clone();
    parent.nested.pop();
    parent
}

fn archive_path(path: &str) -> Result<ArchivePath> {
    ArchivePath::new(path).map_err(|_| BackendError::NotFound(path.to_owned()))
}

fn engine_location(location: &Location) -> Result<EngineLocation> {
    Ok(EngineLocation {
        file: location.archive.clone(),
        nested: location
            .nested
            .iter()
            .map(|p| archive_path(p))
            .collect::<Result<_>>()?,
    })
}

/// The format tag for chips: the outermost layer, e.g. `zstd` for `.tar.zst`.
fn format_tag(layers: &[Format]) -> String {
    layers
        .last()
        .map_or_else(String::new, |f| f.name().to_owned())
}

/// Why the editor cannot rewrite an archive with these layers (innermost first), in words
/// for the UI; `None` when it can.
fn read_only_reason(layers: &[Format]) -> Option<String> {
    match layers.split_first() {
        Some((Format::Tar | Format::Zip | Format::SevenZ, codecs)) => codecs
            .iter()
            .find(|c| !EDIT_CODECS.contains(c))
            .map(|c| crate::t!("baler can read {} compression but not write it", c)),
        Some((Format::Rar, _)) => Some(crate::t!(
            "RAR archives are read-only: RAR's licence forbids creating them. Convert it to change it"
        )),
        Some((Format::Dms, _)) => Some(crate::t!("DMS disk images are read-only")),
        Some((f, _)) if f.is_compression() => {
            Some(crate::t!("This is a compressed file, not an archive"))
        }
        Some((f, _)) => Some(crate::t!(
            "{} archives are read-only in baler",
            f.name().to_ascii_uppercase()
        )),
        None => Some(crate::t!("Unknown format")),
    }
}

/// A split archive's volume: it opens, but cannot be rewritten in place.
fn is_split(file: &Path) -> bool {
    file.file_name()
        .and_then(|n| n.to_str())
        .is_some_and(|n| baler_engine::split_stem(n).is_some())
        || baler_engine::is_split(file)
}

/// `(parent, split)`: the enclosing archive's info for a nested one, and whether this is a
/// split archive's first volume.
fn build(
    archive: OpenArchive,
    index: Index,
    packed: u64,
    (parent, split): (Option<&ArchiveInfo>, bool),
    password: Option<Arc<[u8]>>,
) -> Cached {
    let nested = parent.is_some();
    let mut dirs: HashMap<String, DirStats> = HashMap::new();
    let mut size = 0;
    for e in &index.entries {
        if e.kind == CoreKind::Dir {
            dirs.entry(e.path.as_str().to_owned()).or_default();
        }
        let parent = e.path.parent();
        dirs.entry(parent.as_ref().map_or("", ArchivePath::as_str).to_owned())
            .or_default()
            .children += 1;
        if e.kind == CoreKind::File {
            size += e.size;
            let mut at = parent;
            while let Some(dir) = at {
                let d = dirs.entry(dir.as_str().to_owned()).or_default();
                d.size += e.size;
                d.packed = d.packed.zip(e.packed).map(|(a, b)| a + b);
                at = dir.parent();
            }
        }
    }
    let layers = index.layers.clone();
    // Plain tar has header checksums only; everything else checks the data.
    let has_checksums = layers != [Format::Tar];
    let comment_editable = baler_engine::can_set_comment(&layers);
    let read_only = match parent.and_then(|p| p.read_only.as_ref()) {
        Some(why) => Some(crate::t!(
            "It is inside an archive that can't be changed. {}",
            why
        )),
        None if split => Some(crate::t!(
            "Split archives (.001, .002 …) can't be changed in place. Convert it to change it"
        )),
        None => read_only_reason(&layers),
    };
    let info = ArchiveInfo {
        format: format_tag(&layers),
        entries: index.entries.len() as u64,
        size,
        packed,
        editable: read_only.is_none(),
        comment_editable: comment_editable && read_only.is_none(),
        read_only,
        has_checksums,
        comment: index.comment.clone().filter(|c| !c.trim().is_empty()),
        name_charset: index.name_charset.map(|c| c.name().to_owned()),
        mac_metadata: index.mac_metadata,
    };
    let weight = index.entries.len() * BYTES_PER_ENTRY
        + if nested {
            (packed as usize).min(SPILL_LIMIT)
        } else {
            0
        };
    Cached {
        archive,
        index,
        info,
        dirs,
        password,
        weight,
    }
}

fn unix_secs(t: SystemTime) -> i64 {
    match t.duration_since(UNIX_EPOCH) {
        Ok(d) => d.as_secs() as i64,
        Err(e) => -(e.duration().as_secs() as i64),
    }
}

fn gui_entry(e: &BrowseEntry, dirs: &HashMap<String, DirStats>) -> Entry {
    let (kind, size, packed, children) = match e.kind {
        CoreKind::Dir => {
            let d = dirs.get(e.path.as_str()).copied().unwrap_or_default();
            (EntryKind::Dir, d.size, d.packed, Some(d.children))
        }
        _ if e.archive.is_some() => (EntryKind::Archive, e.size, e.packed, None),
        _ => (EntryKind::File, e.size, e.packed, None),
    };
    Entry {
        name: e.path.file_name().to_owned(),
        kind,
        format: e.archive.map(|f| f.name().to_owned()),
        size,
        packed,
        method: method_label(e),
        modified: e.mtime.map(unix_secs),
        mode: e.mode,
        crc32: e.crc32,
        encrypted: e.encrypted,
        children,
        comment: e.comment.clone().filter(|c| !c.trim().is_empty()),
        path: None,
    }
}

/// The method column: encryption and compression, e.g. `AES-256 · Zstandard`.
fn method_label(e: &BrowseEntry) -> Option<String> {
    let encryption = e
        .encryption
        .or(e.encrypted.then_some("Encrypted"))
        .filter(|_| e.encrypted);
    match (encryption, e.method.as_deref()) {
        (Some(enc), Some(method)) => Some(format!("{enc} · {method}")),
        (Some(enc), None) => Some(enc.to_owned()),
        (None, method) => method.map(str::to_owned),
    }
}

/// Turns an engine error into what the GUI shows. `had_password`: the user typed one (so a
/// wrong one is theirs, not one inherited from an enclosing archive).
fn map_error(e: Error, had_password: bool) -> BackendError {
    let e = match e {
        Error::Io(io) => baler_core::error::from_io(io),
        other => other,
    };
    match e {
        Error::PasswordRequired { .. } => BackendError::PasswordRequired { wrong: false },
        Error::WrongPassword { .. } => BackendError::PasswordRequired {
            wrong: had_password,
        },
        Error::Cancelled => BackendError::Cancelled,
        Error::Io(io) if io.kind() == std::io::ErrorKind::NotFound => {
            BackendError::NotFound(io.to_string())
        }
        Error::Unsupported(what) => BackendError::Unsupported(what),
        Error::UnknownFormat => {
            BackendError::Unsupported(crate::t!("this file isn't an archive baler can read"))
        }
        Error::Invalid(m) if m.starts_with("no entry") || m.starts_with("no file") => {
            BackendError::NotFound(m)
        }
        Error::ReadOnly(why) => BackendError::Unsupported(crate::errors::read_only(&why)),
        other => BackendError::Failed(crate::errors::message(&other)),
    }
}

#[derive(Default)]
struct BridgeState {
    item: String,
    last: Option<Instant>,
}

/// Engine progress into a [`JobContext`]; also fires the engine's cancel token once the user
/// cancels.
struct Bridge {
    job: JobContext,
    cancel: Cancel,
    total: AtomicU64,
    done: AtomicU64,
    written: AtomicU64,
    entries: AtomicU64,
    state: Mutex<BridgeState>,
}

impl Bridge {
    fn poll(&self) {
        if self.job.is_cancelled() {
            self.cancel.cancel();
        }
    }

    fn report(&self, force: bool) {
        let item = {
            let mut s = lock(&self.state);
            let now = Instant::now();
            if !force && s.last.is_some_and(|t| now - t < REPORT_EVERY) {
                return;
            }
            s.last = Some(now);
            s.item.clone()
        };
        let total = self.total.load(Relaxed);
        self.job.report(&Progress {
            done: self.done.load(Relaxed).min(total.max(1)),
            total,
            item,
            written: self.written.load(Relaxed),
        });
        self.poll();
    }
}

impl EngineProgress for Bridge {
    fn set_total(&self, bytes: u64) {
        self.total.store(bytes, Relaxed);
        self.report(true);
    }

    fn advance(&self, bytes: u64) {
        self.done.fetch_add(bytes, Relaxed);
        self.poll();
        self.report(false);
    }

    fn written(&self, bytes: u64) {
        self.written.fetch_add(bytes, Relaxed);
        self.report(false);
    }

    fn entry(&self, path: &str) {
        self.entries.fetch_add(1, Relaxed);
        path.clone_into(&mut lock(&self.state).item);
        self.report(false);
    }
}

fn run_job<T>(
    job: &JobContext,
    work: impl FnOnce(Cancel, Arc<dyn EngineProgress>) -> baler_core::Result<T>,
) -> baler_core::Result<T> {
    run_job_with(job, work, |_| {})
}

/// Runs `work` with its own cancel token, fired when `job` is cancelled (watched by a small
/// thread, so even work that reports no progress stops), and progress reported to `job`.
/// `after` sees the bridge once the work is done.
fn run_job_with<T>(
    job: &JobContext,
    work: impl FnOnce(Cancel, Arc<dyn EngineProgress>) -> baler_core::Result<T>,
    after: impl FnOnce(&Bridge),
) -> baler_core::Result<T> {
    if job.is_cancelled() {
        return Err(Error::Cancelled);
    }
    let cancel = Cancel::new();
    let bridge = Arc::new(Bridge {
        job: job.clone(),
        cancel: cancel.clone(),
        total: AtomicU64::new(0),
        done: AtomicU64::new(0),
        written: AtomicU64::new(0),
        entries: AtomicU64::new(0),
        state: Mutex::default(),
    });
    let finished = AtomicBool::new(false);
    let result = thread::scope(|s| {
        let watcher = s.spawn(|| {
            while !finished.load(Relaxed) {
                if job.is_cancelled() {
                    cancel.cancel();
                    break;
                }
                thread::park_timeout(CANCEL_POLL);
            }
        });
        let result = work(
            cancel.clone(),
            Arc::clone(&bridge) as Arc<dyn EngineProgress>,
        );
        finished.store(true, Relaxed);
        watcher.thread().unpark();
        result
    });
    if result.is_ok() {
        bridge.done.store(bridge.total.load(Relaxed), Relaxed);
        bridge.report(true);
    }
    after(&bridge);
    match result {
        Err(_) if cancel.is_cancelled() => Err(Error::Cancelled),
        other => other,
    }
}

/// `tar.zst` → `[Tar, Zstd]`.
fn layers_of(format: &str) -> Vec<Format> {
    Format::from_file_name(&format!("archive.{format}"))
}

/// What the GUI shows for a format: its detail line, levels, and who can open it.
struct Describe {
    detail: String,
    levels: (i32, i32),
    level: i32,
    opens_with: &'static str,
}

fn describe(layers: &[Format]) -> Describe {
    let (codec, levels, level) = match layers.last() {
        Some(Format::Tar) => ("no compression", (0, 0), 0),
        Some(Format::Zip) => ("deflate", (0, 9), 6),
        Some(Format::SevenZ) => ("LZMA2", (0, 9), 6),
        Some(Format::Zstd) => ("zstd", (1, 19), 3),
        Some(Format::Lz4) => ("lz4", (1, 1), 1),
        Some(Format::Gzip) => ("gzip", (1, 9), 6),
        Some(Format::Bzip2) => ("bzip2", (1, 9), 9),
        Some(Format::Xz) => ("xz", (0, 9), 6),
        Some(Format::Lzip) => ("lzip", (0, 9), 6),
        Some(f) => (f.name(), (0, 0), 0),
        None => ("", (0, 0), 0),
    };
    let detail = if levels.0 == levels.1 {
        codec.to_owned()
    } else {
        format!("{codec} {level}")
    };
    let opens_with = match layers {
        // Translated where shown (`create.rs`).
        [Format::Zip] => crate::n!("everything"),
        [Format::Tar | Format::Gzip] | [Format::Tar, Format::Gzip] => {
            crate::n!("almost everything")
        }
        [Format::Tar, Format::Bzip2 | Format::Xz] | [Format::Bzip2 | Format::Xz] => {
            crate::n!("most tools")
        }
        [Format::SevenZ] => "baler, 7-Zip",
        [Format::Tar, Format::Zstd] => "baler, zstd, tar",
        [.., Format::Zstd] => "baler, zstd",
        [.., Format::Lz4] => "baler, lz4",
        [.., Format::Lzip] => "baler, lzip",
        _ => "baler",
    };
    Describe {
        detail,
        levels,
        level,
        opens_with,
    }
}

/// Maps the advisor's verdict to the create screen's model: every format with its detail,
/// the format for "Balanced" (the smallest of those within reach of the fastest) and the one
/// that "Opens anywhere" (zip). The UI finds "Fastest" and "Smallest" itself.
fn to_advice(advised: &Advised) -> Advice {
    let formats: Vec<FormatAdvice> = advised
        .formats
        .iter()
        .map(|a| {
            let d = describe(&a.layers);
            FormatAdvice {
                format: a.extension.to_owned(),
                detail: d.detail,
                predicted_size: a.size,
                predicted_secs: a.time.as_secs_f64(),
                opens_with: d.opens_with.to_owned(),
                supports_password: a.encryption,
                levels: d.levels,
                level: d.level,
            }
        })
        .collect();
    let fastest = formats
        .iter()
        .map(|f| f.predicted_secs)
        .fold(f64::INFINITY, f64::min);
    // Within twice the fastest (or a tenth of a second): quick enough not to wait for.
    let reach = (fastest * 2.0).max(0.1);
    let compressed = |f: &FormatAdvice| f.format != "tar";
    let balanced = (0..formats.len())
        .filter(|&i| formats[i].predicted_secs <= reach && compressed(&formats[i]))
        .min_by_key(|&i| formats[i].predicted_size)
        .or_else(|| {
            (0..formats.len()).min_by(|&a, &b| {
                formats[a]
                    .predicted_secs
                    .total_cmp(&formats[b].predicted_secs)
            })
        })
        .unwrap_or(0);
    let anywhere = formats
        .iter()
        .position(|f| f.format == "zip")
        .or_else(|| formats.iter().position(|f| f.format == "tar.gz"))
        .unwrap_or(balanced);
    let sample_percent = if advised.bytes == 0 {
        100.0
    } else {
        (advised.sampled as f64 * 100.0 / advised.bytes as f64).min(100.0) as f32
    };
    Advice {
        inputs: InputSummary {
            files: advised.entries,
            bytes: advised.bytes,
        },
        sample_percent,
        formats,
        balanced,
        anywhere,
    }
}

fn count_inputs(path: &Path, summary: &mut InputSummary, seen: &mut HashSet<PathBuf>) {
    let Ok(meta) = fs::symlink_metadata(path) else {
        return;
    };
    if meta.is_dir() {
        if !seen.insert(path.to_owned()) {
            return;
        }
        if let Ok(dir) = fs::read_dir(path) {
            for entry in dir.flatten() {
                count_inputs(&entry.path(), summary, seen);
            }
        }
    } else {
        summary.files += 1;
        if meta.is_file() {
            summary.bytes += meta.len();
        }
    }
}

/// Where the GUI extracts a file to open it; overwriting there is expected.
fn is_scratch(dest: &Path) -> bool {
    dest.starts_with(std::env::temp_dir())
        && dest
            .file_name()
            .and_then(|n| n.to_str())
            .is_some_and(|n| n.starts_with("baler-gui-"))
}

impl Backend for EngineBackend {
    fn open(&self, location: &Location, password: Option<&str>) -> Result<ArchiveInfo> {
        let Some(password) = password else {
            return self.get(location).map(|c| c.info.clone());
        };
        lock(&self.cache).forget_below(location);
        let password: Arc<[u8]> = Arc::from(password.as_bytes());
        self.load(location, Some(password), true)
            .map(|c| c.info.clone())
    }

    fn list(&self, location: &Location, dir: &str) -> Result<Vec<Entry>> {
        let cached = self.get(location)?;
        let dir = dir.trim_matches('/');
        let children = if dir.is_empty() {
            cached.index.children(None)
        } else {
            let path = archive_path(dir)?;
            if cached
                .index
                .get(&path)
                .is_none_or(|e| e.kind != CoreKind::Dir)
            {
                return Err(BackendError::NotFound(dir.to_owned()));
            }
            cached.index.children(Some(&path))
        };
        Ok(children.map(|e| gui_entry(e, &cached.dirs)).collect())
    }

    fn read_head(&self, location: &Location, path: &str, max: usize) -> Result<Vec<u8>> {
        let cached = self.get(location)?;
        let path = archive_path(path)?;
        if cached.index.get(&path).is_none() {
            return Err(BackendError::NotFound(path.to_string()));
        }
        cached
            .archive
            .read(&path, max as u64)
            .map_err(|e| map_error(e, cached.password.is_some()))
    }

    fn unsafe_paths(&self, location: &Location) -> Result<Vec<UnsafePath>> {
        let cached = self.get(location)?;
        Ok(cached
            .index
            .unsafe_entries
            .iter()
            .filter(|u| u.refused)
            .map(|u| UnsafePath {
                path: u.name.clone(),
                reason: sentence(&u.reason),
            })
            .collect())
    }

    fn extract(&self, request: &ExtractRequest, job: &JobContext) -> Result<ExtractSummary> {
        job.check()?;
        let cached = self.get(&request.location)?;
        let paths: Vec<ArchivePath> = if request.paths.is_empty() {
            // Everything that is safe: unsafe names are never part of a selection.
            cached
                .index
                .children(None)
                .map(|e| e.path.clone())
                .collect()
        } else {
            request
                .paths
                .iter()
                .map(|p| archive_path(p))
                .collect::<Result<_>>()?
        };
        let skipped_unsafe = if request.paths.is_empty() {
            cached
                .index
                .unsafe_entries
                .iter()
                .filter(|u| u.refused)
                .count() as u64
        } else {
            0
        };
        let opts = ExtractOptions {
            overwrite: if is_scratch(&request.destination) {
                Overwrite::Replace
            } else {
                Overwrite::Error
            },
            ..ExtractOptions::default()
        };
        let selection = Selection::new(paths);
        let dest = Destination::Into(request.destination.clone());
        let extracted = run_job(job, |cancel, progress| {
            cached
                .archive
                .with_cancel(cancel)
                .extract(&selection, &dest, opts, &progress)
        })
        .map_err(|e| map_error(e, cached.password.is_some()))?;
        Ok(ExtractSummary {
            files: extracted.report.files,
            bytes: extracted.report.bytes,
            skipped_unsafe,
        })
    }

    fn test(&self, location: &Location, job: &JobContext) -> Result<TestReport> {
        job.check()?;
        self.test_at(location, job)
    }

    fn summarize(&self, inputs: &[PathBuf]) -> Result<InputSummary> {
        if inputs.is_empty() {
            return Err(BackendError::Failed(crate::t!("Nothing to compress")));
        }
        let mut summary = InputSummary::default();
        let mut seen = HashSet::new();
        for input in inputs {
            if fs::symlink_metadata(input).is_err() {
                return Err(BackendError::NotFound(input.display().to_string()));
            }
            count_inputs(input, &mut summary, &mut seen);
        }
        Ok(summary)
    }

    fn advise(&self, inputs: &[PathBuf], job: &JobContext) -> Result<Advice> {
        if inputs.is_empty() {
            return Err(BackendError::Failed(crate::t!("Nothing to compress")));
        }
        let mut advised = run_job(job, |cancel, _| {
            self.engine_with(None, cancel)
                .advise(inputs, Level::Default)
        })
        .map_err(|e| map_error(e, false))?;
        // Only what the engine says it can write.
        let writable: HashSet<Format> = baler_engine::supported()
            .into_iter()
            .filter_map(|(f, _, write)| write.then_some(f))
            .collect();
        advised
            .formats
            .retain(|a| a.layers.iter().all(|f| writable.contains(f)));
        if advised.formats.is_empty() {
            return Err(BackendError::Failed(crate::t!(
                "No format fits these files"
            )));
        }
        Ok(to_advice(&advised))
    }

    fn create(&self, request: &CreateRequest, job: &JobContext) -> Result<()> {
        if request.inputs.is_empty() {
            return Err(BackendError::Failed(crate::t!("Nothing to compress")));
        }
        if request.volume_size == Some(0) {
            return Err(BackendError::Failed(crate::t!(
                "The volume size can't be zero"
            )));
        }
        let layers = layers_of(&request.format);
        if layers.is_empty() {
            return Err(BackendError::Unsupported(format!(
                "the format `{}`",
                request.format
            )));
        }
        let opts = CreateOptions {
            level: request.level.map_or(Level::Default, Level::Exact),
            layers: Some(layers),
            overwrite: false,
            password: request
                .password
                .as_deref()
                .filter(|p| !p.is_empty())
                .map(|p| Arc::from(p.as_bytes())),
            volume_size: request.volume_size,
            recovery: request
                .recovery_percent
                .map(|p| Redundancy::Percent(f64::from(p))),
            sfx: request.sfx.then(SfxOptions::default),
            ..CreateOptions::default()
        };
        let created = run_job(job, |cancel, progress| {
            self.engine_with(None, cancel).create(
                &request.output,
                &request.inputs,
                &opts,
                &*progress,
            )
        })
        .map_err(|e| map_error(e, false))?;
        if request.test_after {
            let report = self.test_file(&created.path, opts.password.as_ref(), job)?;
            if let Some((path, why)) = report.failed.first() {
                return Err(BackendError::Failed(crate::t!(
                    "The new archive failed its test at {}: {}",
                    path,
                    why
                )));
            }
        }
        Ok(())
    }

    fn add(
        &self,
        location: &Location,
        dir: &str,
        files: &[PathBuf],
        job: &JobContext,
    ) -> Result<()> {
        if files.is_empty() {
            return Ok(());
        }
        let dir = dir.trim_matches('/');
        let into = if dir.is_empty() {
            None
        } else {
            Some(archive_path(dir)?)
        };
        self.edit(
            location,
            &[EditOp::Add {
                sources: files.to_vec(),
                into,
            }],
            job,
        )
    }

    fn delete(&self, location: &Location, paths: &[String], job: &JobContext) -> Result<()> {
        if paths.is_empty() {
            return Ok(());
        }
        let ops = paths
            .iter()
            .map(|p| archive_path(p).map(EditOp::Delete))
            .collect::<Result<Vec<_>>>()?;
        self.edit(location, &ops, job)
    }

    fn rename(&self, location: &Location, path: &str, new_name: &str) -> Result<()> {
        if new_name.is_empty() || new_name.contains(['/', '\\']) || matches!(new_name, "." | "..") {
            return Err(BackendError::Failed(crate::t!(
                "Names can't be empty or contain /"
            )));
        }
        let from = archive_path(path)?;
        let to = from
            .with_file_name(new_name)
            .map_err(|e| BackendError::Failed(crate::errors::message(&e)))?;
        if from == to {
            return Ok(());
        }
        let cached = self.get(location)?;
        if cached.index.get(&from).is_none() {
            return Err(BackendError::NotFound(path.to_owned()));
        }
        if cached.index.get(&to).is_some() {
            return Err(BackendError::Failed(crate::t!(
                "{} already exists",
                new_name
            )));
        }
        self.edit(
            location,
            &[EditOp::Rename { from, to }],
            &JobContext::detached(),
        )
    }

    fn read_bytes(
        &self,
        location: &Location,
        path: &str,
        max: usize,
        job: &JobContext,
    ) -> Result<Vec<u8>> {
        job.check()?;
        let cached = self.get(location)?;
        let path = archive_path(path)?;
        if cached.index.get(&path).is_none() {
            return Err(BackendError::NotFound(path.to_string()));
        }
        run_job(job, |cancel, _| {
            cached.archive.with_cancel(cancel).read(&path, max as u64)
        })
        .map_err(|e| map_error(e, cached.password.is_some()))
    }

    fn stream(
        &self,
        location: &Location,
        path: &str,
        out: &mut dyn Write,
        job: &JobContext,
    ) -> Result<u64> {
        job.check()?;
        let cached = self.get(location)?;
        let path = archive_path(path)?;
        if cached.index.get(&path).is_none() {
            return Err(BackendError::NotFound(path.to_string()));
        }
        run_job(job, |cancel, _| {
            cached.archive.with_cancel(cancel).read_to(&path, out)
        })
        .map_err(|e| map_error(e, cached.password.is_some()))
    }

    fn search(&self, location: &Location, query: &str, limit: usize) -> Result<Vec<Entry>> {
        let cached = self.get(location)?;
        let Some(filter) = NameFilter::new(query) else {
            return Ok(Vec::new());
        };
        Ok(cached
            .index
            .search(&filter)
            .take(limit)
            .map(|e| Entry {
                path: Some(e.path.as_str().to_owned()),
                ..gui_entry(e, &cached.dirs)
            })
            .collect())
    }

    fn sfx_stub(&self) -> std::result::Result<PathBuf, String> {
        baler_engine::find_sfx_stub(&SfxOptions::default()).map_err(|e| crate::errors::message(&e))
    }

    fn verify_recovery(&self, par2: &Path, job: &JobContext) -> Result<RecoveryCheck> {
        run_job(job, |cancel, progress| {
            self.engine_with(None, cancel)
                .verify_recovery(par2, &*progress)
        })
        .map(|r| recovery_check(&r))
        .map_err(|e| map_error(e, false))
    }

    fn repair_recovery(&self, par2: &Path, job: &JobContext) -> Result<RecoveryCheck> {
        let result = run_job(job, |cancel, progress| {
            self.engine_with(None, cancel).repair(par2, &*progress)
        })
        .map(|r| recovery_check(&r))
        .map_err(|e| map_error(e, false));
        // The repaired files differ from what is cached.
        let mut cache = lock(&self.cache);
        let stale: Vec<PathBuf> = cache.stamps.keys().cloned().collect();
        for file in stale {
            cache.forget_file(&file);
        }
        result
    }

    fn set_name_charset(&self, archive: &Path, charset: Option<&str>) {
        {
            let mut charsets = lock(&self.charsets);
            match charset.and_then(Charset::from_label) {
                Some(c) => charsets.insert(archive.to_path_buf(), c),
                None => charsets.remove(archive),
            };
        }
        lock(&self.cache).forget_file(archive);
    }

    fn set_mac_metadata(&self, show: bool) {
        if self.mac_metadata.swap(show, Relaxed) != show {
            *lock(&self.cache) = Cache::default();
        }
    }

    fn set_comment(
        &self,
        location: &Location,
        comment: Option<String>,
        job: &JobContext,
    ) -> Result<()> {
        let cached = self.get(location)?;
        if !cached.info.comment_editable {
            return Err(BackendError::Unsupported(
                cached.info.read_only.clone().unwrap_or_else(|| {
                    crate::t!("Only zip archives keep a comment baler can change")
                }),
            ));
        }
        let comment = comment.filter(|c| !c.trim().is_empty());
        self.edit(location, &[EditOp::SetComment(comment)], job)
    }
}

fn recovery_check(r: &RecoveryReport) -> RecoveryCheck {
    let names = |state: RecoveryFileState| {
        r.files
            .iter()
            .filter(|f| f.state == state)
            .map(|f| f.name.clone())
            .collect::<Vec<_>>()
    };
    RecoveryCheck {
        files: r.files.len(),
        damaged: names(RecoveryFileState::Damaged),
        missing: names(RecoveryFileState::Missing),
        repaired: names(RecoveryFileState::Repaired),
        repairable: r.is_repairable(),
    }
}

/// `leaves the destination` → `Leaves the destination`.
fn sentence(text: &str) -> String {
    let mut chars = text.chars();
    chars.next().map_or_else(String::new, |c| {
        c.to_uppercase().chain(chars).collect::<String>()
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Whether the editor can rewrite an archive with these layers (innermost first).
    fn editable(layers: &[Format]) -> bool {
        read_only_reason(layers).is_none()
    }

    #[test]
    fn editable_layers() {
        assert!(editable(&[Format::Zip]));
        assert!(editable(&[Format::Tar, Format::Zstd]));
        assert!(editable(&[Format::SevenZ]));
        assert!(!editable(&[Format::Rar]));
        assert!(!editable(&[Format::Zstd]));
        assert!(!editable(&[Format::Tar, Format::Compress]));
    }

    #[test]
    fn layer_names() {
        assert_eq!(layers_of("tar.zst"), [Format::Tar, Format::Zstd]);
        assert_eq!(layers_of("zip"), [Format::Zip]);
        assert_eq!(describe(&[Format::Tar, Format::Zstd]).detail, "zstd 3");
        assert_eq!(describe(&[Format::Tar, Format::Lz4]).detail, "lz4");
    }

    #[test]
    fn password_errors() {
        assert_eq!(
            map_error(Error::wrong_password("x"), true),
            BackendError::PasswordRequired { wrong: true }
        );
        // A password inherited from an enclosing archive is not the user's mistake.
        assert_eq!(
            map_error(Error::wrong_password_or_corrupt("x"), false),
            BackendError::PasswordRequired { wrong: false }
        );
        assert_eq!(
            map_error(Error::password_required("this 7z archive"), false),
            BackendError::PasswordRequired { wrong: false }
        );
        // Also when it travelled through an `io::Error`.
        let io: std::io::Error = Error::password_required("`a`").into();
        assert_eq!(
            map_error(Error::Io(io), false),
            BackendError::PasswordRequired { wrong: false }
        );
        // Text that merely mentions passwords is not a password error.
        assert_eq!(
            map_error(Error::Invalid("password field".into()), false),
            BackendError::Failed("password field".into())
        );
        assert_eq!(map_error(Error::Cancelled, true), BackendError::Cancelled);
    }

    #[test]
    fn read_only_reasons() {
        assert_eq!(read_only_reason(&[Format::Zip]), None);
        assert!(read_only_reason(&[Format::Rar]).unwrap().contains("RAR"));
        assert!(read_only_reason(&[Format::Lha]).unwrap().contains("LHA"));
        assert!(
            read_only_reason(&[Format::Tar, Format::Compress])
                .unwrap()
                .contains("compress")
        );
        assert!(is_split(Path::new("/a/b.7z.001")));
        assert!(is_split(Path::new("/a/b.tar.gz.ab")));
        assert!(!is_split(Path::new("/a/b.7z")));
    }

    #[test]
    fn sentences() {
        assert_eq!(sentence("contains `..`"), "Contains `..`");
        assert_eq!(sentence(""), "");
    }
}
