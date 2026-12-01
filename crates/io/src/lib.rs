//! Materialises archive entries on disk, safely and in parallel.
//!
//! Every path is validated by [`ArchivePath`] before it touches the filesystem. Links are
//! validated on arrival but created only after all regular files, so an archive can never
//! plant a symlink and then write through it. Directory metadata is applied last.

use std::{
    collections::HashSet,
    fs::{self, File, OpenOptions},
    io::{self, BufWriter, Read, Write},
    path::{Path, PathBuf},
    sync::{
        Mutex,
        atomic::{AtomicU64, Ordering::Relaxed},
    },
    time::SystemTime,
};

use baler_core::{ArchivePath, Entry, EntryKind, Error, Result, appledouble};

mod meta;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Overwrite {
    /// Fail on the first existing file.
    #[default]
    Error,
    Replace,
    Skip,
}

/// Whether extracted files inherit the archive's Windows Mark-of-the-Web
/// (`Zone.Identifier`), like 7-Zip's `-snz`, or on macOS its `com.apple.quarantine`
/// attribute (where `Risky` marks everything too: Mac executables need no extension).
/// No effect elsewhere.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum MarkOfTheWeb {
    /// Every extracted file.
    #[default]
    All,
    /// Only files with risky extensions (executables, scripts, Office documents ...).
    Risky,
    Off,
}

#[derive(Debug, Clone, Copy)]
#[allow(clippy::struct_excessive_bools)] // independent switches
pub struct ExtractOptions {
    pub overwrite: Overwrite,
    pub permissions: bool,
    pub times: bool,
    /// Abort once this many bytes have been written (decompression-bomb guard).
    pub max_bytes: Option<u64>,
    /// Restore setuid/setgid/sticky bits (with `permissions`); stripped by default.
    pub special_bits: bool,
    /// Restore owner and group, when running as root.
    pub owner: bool,
    /// Restore extended attributes stored in the archive (POSIX ACLs excepted).
    pub xattrs: bool,
    /// Restore POSIX ACLs (`system.posix_acl_*` attributes).
    pub acls: bool,
    /// Write runs of zeros as holes in every file, not just in entries stored sparse.
    pub sparse: bool,
    pub mark_of_the_web: MarkOfTheWeb,
    /// Extract `AppleDouble` `._name` files as plain files: those under `__MACOSX/` (as
    /// Archive Utility stores extended attributes and resource forks in zips) and those
    /// beside the file they describe (as macOS `tar` and `ditto` store them, and as baler
    /// shows the resource forks in `StuffIt` archives and HFS volumes). Off: on macOS they
    /// become the attributes and resource fork of the files they belong to (with
    /// `xattrs`); elsewhere they are left out, except that one beside its file that holds
    /// a resource fork stays a file, the fork being data that has nowhere else to go.
    pub keep_apple_double: bool,
}

impl Default for ExtractOptions {
    fn default() -> Self {
        Self {
            overwrite: Overwrite::Error,
            permissions: true,
            times: true,
            max_bytes: None,
            special_bits: false,
            owner: false,
            xattrs: true,
            acls: false,
            sparse: false,
            mark_of_the_web: MarkOfTheWeb::All,
            keep_apple_double: false,
        }
    }
}

#[derive(Debug, Default, Clone)]
pub struct Report {
    pub files: u64,
    pub dirs: u64,
    pub links: u64,
    pub bytes: u64,
    pub skipped: u64,
    pub warnings: Vec<String>,
}

/// A directory's path, depth, mode, time, and its entry when it has metadata to restore.
type DeferredDir = (
    PathBuf,
    usize,
    Option<u32>,
    Option<SystemTime>,
    Option<Entry>,
);

#[derive(Default)]
struct Deferred {
    dirs: Vec<DeferredDir>,
    hardlinks: Vec<(PathBuf, PathBuf)>,
    symlinks: Vec<(PathBuf, String, PathBuf)>,
    apple_double: Vec<AppleDouble>,
}

/// An `AppleDouble` file to apply in [`Sink::finish`].
struct AppleDouble {
    /// The entry it describes.
    owner: ArchivePath,
    bytes: Vec<u8>,
    /// Its own entry, when it was stored beside its owner: without the owner it is
    /// extracted as the plain file it then is. Not for those under `__MACOSX/`.
    own: Option<Entry>,
}

/// `AppleDouble` files larger than this are left out (they hold attributes and a resource
/// fork, normally a few KiB).
const MAX_APPLE_DOUBLE: u64 = 64 << 20;

#[derive(Default)]
struct Counters {
    files: AtomicU64,
    dirs: AtomicU64,
    bytes: AtomicU64,
    skipped: AtomicU64,
}

/// Gives every [`Sink`] its own id.
static NEXT_SINK: AtomicU64 = AtomicU64::new(0);

thread_local! {
    /// The directory this thread last made sure of, per sink.
    static LAST_PARENT: std::cell::RefCell<Option<(u64, PathBuf)>> =
        const { std::cell::RefCell::new(None) };
}

pub struct Sink {
    root: PathBuf,
    opts: ExtractOptions,
    deferred: Mutex<Deferred>,
    warnings: Mutex<Vec<String>>,
    counters: Counters,
    /// Directories known to exist, so each file costs no extra `stat`.
    made_dirs: Mutex<HashSet<PathBuf>>,
    /// Tells this sink's entries in the per-thread [`LAST_PARENT`] cache from others'.
    id: u64,
    /// Permission bits the process umask strips, if known; files whose mode survives it
    /// get their mode at creation instead of a separate `chmod`.
    umask: Option<u32>,
    /// `opts.owner`, and we are root.
    owner: bool,
    /// `AppleDouble` files become extended attributes (macOS); otherwise they are dropped.
    restore_apple_double: bool,
}

impl Sink {
    pub fn new(root: impl Into<PathBuf>, opts: ExtractOptions) -> Result<Self> {
        let root = root.into();
        fs::create_dir_all(&root)?;
        let umask = probe_umask(&root);
        let owner = opts.owner && meta::is_root(&root);
        Ok(Self {
            root,
            opts,
            deferred: Mutex::default(),
            warnings: Mutex::default(),
            counters: Counters::default(),
            made_dirs: Mutex::default(),
            id: NEXT_SINK.fetch_add(1, Relaxed),
            umask,
            owner,
            restore_apple_double: cfg!(target_os = "macos"),
        })
    }

    #[must_use]
    pub fn root(&self) -> &Path {
        &self.root
    }

    pub fn warn(&self, message: String) {
        self.warnings.lock().expect("poisoned").push(message);
    }

    /// Safe to call concurrently from many threads. `false` when nothing is extracted at
    /// the entry's own path: it is Mac metadata (see
    /// [`ExtractOptions::keep_apple_double`]).
    pub fn accept(&self, entry: &Entry, data: &mut dyn Read) -> Result<bool> {
        self.accept_from(entry, Source::Reader(data))
    }

    /// [`Sink::accept`] for contents already in memory: they are written straight from
    /// `data`, without a copy through a buffer.
    pub fn accept_bytes(&self, entry: &Entry, data: &[u8]) -> Result<bool> {
        self.accept_from(entry, Source::Bytes(data))
    }

    fn accept_from(&self, entry: &Entry, data: Source<'_>) -> Result<bool> {
        if !self.opts.keep_apple_double {
            if appledouble::is_macosx(entry.path.as_str()) {
                match data {
                    Source::Reader(r) => self.apple_double(entry, r),
                    Source::Bytes(b) => self.apple_double(entry, &mut &b[..]),
                }?;
                return Ok(false);
            }
            if entry.is_file()
                && entry.size <= MAX_APPLE_DOUBLE
                && let Some(owner) = appledouble::beside(&entry.path)
            {
                return self.beside(entry, owner, data);
            }
        }
        self.place(entry, data)?;
        Ok(true)
    }

    fn place(&self, entry: &Entry, data: Source<'_>) -> Result<()> {
        let dest = entry.path.to_native(&self.root)?;
        match &entry.kind {
            EntryKind::File => self.write_file(&dest, entry, data)?,
            EntryKind::Dir => {
                fs::create_dir_all(&dest)?;
                self.counters.dirs.fetch_add(1, Relaxed);
                // Directories with metadata to restore keep their entry until `finish`.
                let meta = entry.meta.is_some().then(|| entry.clone());
                let item = (dest, entry.path.depth(), entry.mode, entry.mtime, meta);
                self.deferred.lock().expect("poisoned").dirs.push(item);
            }
            EntryKind::Symlink(target) => {
                let resolved = entry.path.resolve_link(target)?.to_native(&self.root)?;
                let native = native_separators(target);
                self.deferred
                    .lock()
                    .expect("poisoned")
                    .symlinks
                    .push((dest, native, resolved));
            }
            EntryKind::Hardlink(target) => {
                let source = target.to_native(&self.root)?;
                self.deferred
                    .lock()
                    .expect("poisoned")
                    .hardlinks
                    .push((source, dest));
            }
            EntryKind::Special => {
                self.counters.skipped.fetch_add(1, Relaxed);
                self.warn(format!("skipped special file `{}`", entry.path));
            }
        }
        Ok(())
    }

    /// An entry under `__MACOSX/`: `AppleDouble` files are kept for [`Sink::finish`] when
    /// they can be restored as attributes, everything else there is left out.
    fn apple_double(&self, entry: &Entry, data: &mut dyn Read) -> Result<()> {
        if !self.restore_apple_double || !self.opts.xattrs || !entry.is_file() {
            return Ok(());
        }
        let Some(owner) = appledouble::owner(entry.path.as_str()) else {
            return Ok(());
        };
        if entry.size > MAX_APPLE_DOUBLE {
            self.warn(format!("`{}` is too large; left out", entry.path));
            return Ok(());
        }
        let mut bytes = Vec::new();
        data.take(MAX_APPLE_DOUBLE)
            .read_to_end(&mut bytes)
            .map_err(baler_core::error::from_io)?;
        self.deferred
            .lock()
            .expect("poisoned")
            .apple_double
            .push(AppleDouble {
                owner,
                bytes,
                own: None,
            });
        Ok(())
    }

    /// A file named `._name`, as macOS `tar` and `ditto` store the metadata of `name` (the
    /// `owner`). Only one that starts as an `AppleDouble` file is taken for that: it is kept
    /// for [`Sink::finish`] where it can be restored as attributes; elsewhere it is left
    /// out, unless it holds a resource fork. Anything else is extracted as the ordinary
    /// file it is.
    fn beside(&self, entry: &Entry, owner: ArchivePath, data: Source<'_>) -> Result<bool> {
        let mut bytes: &[u8];
        let data: &mut dyn Read = match data {
            Source::Reader(r) => r,
            Source::Bytes(b) => {
                bytes = b;
                &mut bytes
            }
        };
        let mut head = [0u8; 8];
        let mut filled = 0;
        while filled < head.len() {
            match data.read(&mut head[filled..]) {
                Ok(0) => break,
                Ok(n) => filled += n,
                Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
                Err(e) => return Err(baler_core::error::from_io(e)),
            }
        }
        let head = &head[..filled];
        if !appledouble::is_apple_double(head) {
            let mut whole = head.chain(data);
            self.place(entry, Source::Reader(&mut whole))?;
            return Ok(true);
        }
        let mut bytes = head.to_vec();
        data.take(MAX_APPLE_DOUBLE)
            .read_to_end(&mut bytes)
            .map_err(baler_core::error::from_io)?;
        if self.restore_apple_double && self.opts.xattrs {
            self.deferred
                .lock()
                .expect("poisoned")
                .apple_double
                .push(AppleDouble {
                    owner,
                    bytes,
                    own: Some(entry.clone()),
                });
            return Ok(false);
        }
        if appledouble::holds_fork(&bytes) {
            self.place(entry, Source::Bytes(&bytes))?;
            return Ok(true);
        }
        Ok(false)
    }

    /// Sets the attributes of collected `AppleDouble` files on the files they describe (when
    /// those were extracted and are not links).
    fn apply_apple_double(&self, files: Vec<AppleDouble>, warnings: &mut Vec<String>) {
        for AppleDouble { owner, bytes, own } in files {
            let Ok(path) = owner.to_native(&self.root) else {
                continue;
            };
            let target = match fs::symlink_metadata(&path) {
                Ok(m) if m.is_dir() => open_dir(&path),
                Ok(m) if m.is_file() => File::open(&path),
                // A link: nothing to do.
                Ok(_) => continue,
                // Missing (not in the archive, not selected, or skipped): nothing to do for
                // one under `__MACOSX/`; one stored beside its owner is a file of its own.
                Err(_) => {
                    if let Some(own) = own
                        && let Err(e) = self.place(&own, Source::Bytes(&bytes))
                    {
                        warnings.push(format!("`{}`: {e}", own.path));
                    }
                    continue;
                }
            };
            let xattrs = match appledouble::decode(&bytes) {
                Ok(x) if !x.is_empty() => x,
                Ok(_) => continue,
                Err(e) => {
                    warnings.push(format!("AppleDouble data of `{owner}`: {e}"));
                    continue;
                }
            };
            let file = match target {
                Ok(f) => f,
                Err(e) => {
                    warnings.push(format!("attributes of `{owner}`: {e}"));
                    continue;
                }
            };
            let mut entry = Entry::new(owner, EntryKind::File);
            entry.meta = Some(std::sync::Arc::new(baler_core::Meta {
                xattrs,
                ..baler_core::Meta::default()
            }));
            let opts = ExtractOptions {
                owner: false,
                ..self.opts
            };
            meta::apply(&file, &entry, &opts, &|w| self.warn(w));
        }
    }

    fn make_parent(&self, dest: &Path) -> Result<()> {
        let Some(parent) = dest.parent() else {
            return Ok(());
        };
        // Files of one directory mostly arrive together, so a thread usually finds the
        // parent it just made without touching the shared set (and its lock).
        let recent = |last: &Option<(u64, PathBuf)>| {
            last.as_ref()
                .is_some_and(|(id, dir)| *id == self.id && dir == parent)
        };
        if LAST_PARENT.with_borrow(recent) {
            return Ok(());
        }
        if !self.made_dirs.lock().expect("poisoned").contains(parent) {
            fs::create_dir_all(parent)?;
            self.made_dirs
                .lock()
                .expect("poisoned")
                .insert(parent.to_owned());
        }
        LAST_PARENT.set(Some((self.id, parent.to_owned())));
        Ok(())
    }

    /// The mode to create a file with, and whether it still needs a `chmod` afterwards.
    fn create_mode(&self, entry: &Entry) -> (u32, bool) {
        let wanted = file_mode(entry.mode, 0o644);
        // Writing (and chown) clears setuid/setgid, so special bits are set afterwards.
        let special = self.opts.special_bits && entry.mode.is_some_and(|m| m & 0o7000 != 0);
        match (self.opts.permissions, wanted, self.umask) {
            (false, _, _) | (true, None, _) => (0o666, false),
            (true, Some(m), Some(umask)) if m & umask == 0 && !special => (m, false),
            (true, Some(m), _) => (m, true),
        }
    }

    /// Times, owner and xattrs, and (if the umask or special bits got in the way) mode
    /// for a freshly written file.
    fn finish_file(&self, file: &File, entry: &Entry, chmod: bool) -> Result<()> {
        if self.opts.times
            && let Some(t) = entry.mtime
        {
            file.set_modified(t)?;
        }
        if entry.meta.is_some() {
            self.apply_meta(file, entry);
        }
        if chmod {
            set_mode(file, entry.mode, 0o644, self.opts.special_bits)?;
        }
        self.counters.files.fetch_add(1, Relaxed);
        Ok(())
    }

    fn write_file(&self, dest: &Path, entry: &Entry, data: Source<'_>) -> Result<()> {
        self.make_parent(dest)?;
        let (mode, chmod) = self.create_mode(entry);
        let Some(file) = self.create(dest, mode)? else {
            return Ok(());
        };
        let capacity = usize::try_from(entry.size)
            .unwrap_or(usize::MAX)
            .clamp(8 << 10, 1 << 20);
        let sparse = self.opts.sparse || entry.meta.as_ref().is_some_and(|m| m.sparse.is_some());
        let file = if sparse {
            let mut bytes: &[u8];
            let data: &mut dyn Read = match data {
                Source::Reader(r) => r,
                Source::Bytes(b) => {
                    bytes = b;
                    &mut bytes
                }
            };
            let writer = meta::SparseWriter::new(file);
            let mut out = BufWriter::with_capacity(
                capacity,
                Budgeted {
                    file: writer,
                    sink: self,
                },
            );
            io::copy(data, &mut out).map_err(baler_core::error::from_io)?;
            out.into_inner()
                .map_err(|e| baler_core::error::from_io(e.into_error()))?
                .file
                .finish(|f, len| f.set_len(len))?
        } else {
            let mut out = Budgeted { file, sink: self };
            match data {
                Source::Bytes(b) => out.write_all(b),
                Source::Reader(r) => copy_chunked(r, &mut out, capacity),
            }
            .map_err(baler_core::error::from_io)?;
            out.file
        };
        self.finish_file(&file, entry, chmod)
    }

    /// Owner and xattrs from the entry's [`baler_core::Meta`].
    fn apply_meta(&self, file: &File, entry: &Entry) {
        let opts = ExtractOptions {
            owner: self.owner,
            ..self.opts
        };
        meta::apply(file, entry, &opts, &|w| self.warn(w));
    }

    /// Opens `dest` for writing according to the overwrite policy; `None` means skip.
    fn create(&self, dest: &Path, mode: u32) -> Result<Option<File>> {
        let open = || {
            let mut o = OpenOptions::new();
            o.write(true).create_new(true);
            #[cfg(unix)]
            std::os::unix::fs::OpenOptionsExt::mode(&mut o, mode);
            #[cfg(not(unix))]
            let _ = mode;
            o.open(dest)
        };
        match open() {
            Ok(f) => Ok(Some(f)),
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {
                if self.make_room(dest)? {
                    Ok(Some(open()?))
                } else {
                    Ok(None)
                }
            }
            Err(e) => Err(e.into()),
        }
    }

    /// Applies the overwrite policy to an existing path; `false` means skip.
    fn make_room(&self, dest: &Path) -> Result<bool> {
        let Ok(meta) = fs::symlink_metadata(dest) else {
            return Ok(true);
        };
        match self.opts.overwrite {
            Overwrite::Error => Err(Error::Exists(dest.to_owned())),
            Overwrite::Skip => {
                self.counters.skipped.fetch_add(1, Relaxed);
                Ok(false)
            }
            // Remove rather than truncate, so an existing symlink is replaced, never followed.
            Overwrite::Replace if meta.is_dir() => Err(Error::Exists(dest.to_owned())),
            Overwrite::Replace => fs::remove_file(dest).map(|()| true).map_err(Into::into),
        }
    }

    /// Creates deferred links and applies directory metadata.
    pub fn finish(self) -> Result<Report> {
        let deferred = std::mem::take(&mut *self.deferred.lock().expect("poisoned"));
        let mut warnings = std::mem::take(&mut *self.warnings.lock().expect("poisoned"));
        let mut links = 0;

        for (source, dest) in deferred.hardlinks {
            if !self.make_room_finish(&dest, &mut warnings)? {
                continue;
            }
            match fs::hard_link(&source, &dest) {
                Ok(()) => links += 1,
                Err(e) => warnings.push(format!("hard link `{}`: {e}", dest.display())),
            }
        }
        for (dest, target, resolved) in deferred.symlinks {
            if !self.make_room_finish(&dest, &mut warnings)? {
                continue;
            }
            match symlink(&target, &dest, &resolved) {
                Ok(()) => links += 1,
                Err(e) => warnings.push(format!("symlink `{}`: {e}", dest.display())),
            }
        }
        if !deferred.apple_double.is_empty() {
            self.apply_apple_double(deferred.apple_double, &mut warnings);
            warnings.append(&mut self.warnings.lock().expect("poisoned"));
        }
        let mut dirs = deferred.dirs;
        dirs.sort_by_key(|d| std::cmp::Reverse(d.1));
        for (path, _, mode, mtime, entry) in dirs {
            if let Some(entry) = &entry
                && let Ok(dir) = open_dir(&path)
            {
                self.apply_meta(&dir, entry);
            }
            if let Err(e) = self.dir_metadata(&path, mode, mtime) {
                warnings.push(format!("metadata for `{}`: {e}", path.display()));
            }
        }

        let c = &self.counters;
        Ok(Report {
            files: c.files.load(Relaxed),
            dirs: c.dirs.load(Relaxed),
            links,
            bytes: c.bytes.load(Relaxed),
            skipped: c.skipped.load(Relaxed),
            warnings,
        })
    }

    fn make_room_finish(&self, dest: &Path, warnings: &mut Vec<String>) -> Result<bool> {
        if let Some(parent) = dest.parent() {
            fs::create_dir_all(parent)?;
        }
        match self.make_room(dest) {
            Err(Error::Exists(p)) if self.opts.overwrite == Overwrite::Replace => {
                warnings.push(format!(
                    "`{}` is a directory; link not created",
                    p.display()
                ));
                Ok(false)
            }
            other => other,
        }
    }

    fn dir_metadata(
        &self,
        path: &Path,
        mode: Option<u32>,
        mtime: Option<SystemTime>,
    ) -> io::Result<()> {
        if self.opts.times
            && let Some(t) = mtime
        {
            open_dir(path)?.set_modified(t)?;
        }
        if self.opts.permissions && mode.is_some() {
            set_mode(&open_dir(path)?, mode, 0o755, self.opts.special_bits)?;
        }
        Ok(())
    }
}

impl std::fmt::Debug for Sink {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Sink")
            .field("root", &self.root)
            .finish_non_exhaustive()
    }
}

/// Where a file's contents come from.
enum Source<'a> {
    Reader(&'a mut dyn Read),
    Bytes(&'a [u8]),
}

/// Copies `data` to `out` in writes of up to `chunk` bytes, through a buffer each thread
/// keeps: unlike a fresh `BufWriter` per file, nothing is zeroed again for every file.
fn copy_chunked(data: &mut dyn Read, out: &mut impl Write, chunk: usize) -> io::Result<()> {
    thread_local! {
        static BUF: std::cell::RefCell<Vec<u8>> = const { std::cell::RefCell::new(Vec::new()) };
    }
    BUF.with(|cell| {
        // A reader that extracts through this sink itself gets a buffer of its own.
        let mut own = Vec::new();
        let mut held = cell.try_borrow_mut();
        let buf = held.as_deref_mut().unwrap_or(&mut own);
        if buf.len() < chunk {
            buf.resize(chunk, 0);
        }
        let buf = &mut buf[..chunk];
        loop {
            let mut filled = 0;
            while filled < chunk {
                match data.read(&mut buf[filled..]) {
                    Ok(0) => break,
                    Ok(n) => filled += n,
                    Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
                    Err(e) => return Err(e),
                }
            }
            out.write_all(&buf[..filled])?;
            if filled < chunk {
                return Ok(());
            }
        }
    })
}

/// Counts written bytes against the sink's global budget.
struct Budgeted<'s, W = File> {
    file: W,
    sink: &'s Sink,
}

impl<W: Write> Write for Budgeted<'_, W> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        let n = self.file.write(buf)?;
        let total = self.sink.counters.bytes.fetch_add(n as u64, Relaxed) + n as u64;
        if let Some(limit) = self.sink.opts.max_bytes
            && total > limit
        {
            return Err(Error::TooLarge { limit }.into());
        }
        Ok(n)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.file.flush()
    }
}

fn native_separators(target: &str) -> String {
    if cfg!(windows) {
        target.replace('/', "\\")
    } else {
        target.replace('\\', "/")
    }
}

/// The permission bits to restore: setuid/setgid/sticky are never restored.
fn file_mode(mode: Option<u32>, default: u32) -> Option<u32> {
    let perms = mode? & 0o777;
    Some(if perms == 0 { default } else { perms })
}

/// The bits the process umask removes, found by creating a probe file (std has no way to
/// read the umask without changing it).
#[cfg(unix)]
fn probe_umask(dir: &Path) -> Option<u32> {
    use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
    let probe = dir.join(format!(".baler-umask-{}", std::process::id()));
    let file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o777)
        .open(&probe)
        .ok()?;
    let mode = file.metadata().ok().map(|m| m.permissions().mode() & 0o777);
    drop(file);
    fs::remove_file(&probe).ok()?;
    mode.map(|m| !m & 0o777)
}

#[cfg(not(unix))]
fn probe_umask(_dir: &Path) -> Option<u32> {
    None
}

#[cfg(unix)]
fn set_mode(file: &File, mode: Option<u32>, default: u32, special: bool) -> io::Result<()> {
    use std::os::unix::fs::PermissionsExt;
    // setuid/setgid/sticky bits only when asked for.
    let Some(mode) = mode else { return Ok(()) };
    let mode = meta::restorable_mode(mode, default, special);
    file.set_permissions(fs::Permissions::from_mode(mode))
}

/// Windows has no mode bits; a mode without any write bit becomes the read-only attribute.
#[cfg(not(unix))]
fn set_mode(file: &File, mode: Option<u32>, _default: u32, _special: bool) -> io::Result<()> {
    if let Some(mode) = mode
        && mode & 0o222 == 0
    {
        let mut perms = file.metadata()?.permissions();
        perms.set_readonly(true);
        file.set_permissions(perms)?;
    }
    Ok(())
}

#[cfg(windows)]
fn open_dir(path: &Path) -> io::Result<File> {
    use std::os::windows::fs::OpenOptionsExt;
    const FILE_FLAG_BACKUP_SEMANTICS: u32 = 0x0200_0000;
    OpenOptions::new()
        .write(true)
        .custom_flags(FILE_FLAG_BACKUP_SEMANTICS)
        .open(path)
}

#[cfg(not(windows))]
fn open_dir(path: &Path) -> io::Result<File> {
    File::open(path)
}

#[cfg(unix)]
fn symlink(target: &str, dest: &Path, _resolved: &Path) -> io::Result<()> {
    std::os::unix::fs::symlink(target, dest)
}

/// Without Developer Mode or `SeCreateSymbolicLinkPrivilege` Windows refuses symlinks
/// (`ERROR_PRIVILEGE_NOT_HELD`); a link to a file is then replaced by a copy of it, and the
/// error still reaches the report as a warning saying so.
#[cfg(windows)]
fn symlink(target: &str, dest: &Path, resolved: &Path) -> io::Result<()> {
    const ERROR_PRIVILEGE_NOT_HELD: i32 = 1314;
    let made = if resolved.is_dir() {
        std::os::windows::fs::symlink_dir(target, dest)
    } else {
        std::os::windows::fs::symlink_file(target, dest)
    };
    match made {
        Err(e) if e.raw_os_error() == Some(ERROR_PRIVILEGE_NOT_HELD) => {
            if resolved.is_file() {
                fs::copy(resolved, dest)?;
                Err(io::Error::other(
                    "creating symlinks needs Developer Mode or admin rights; copied the target instead",
                ))
            } else {
                Err(io::Error::other(
                    "creating symlinks needs Developer Mode or admin rights; skipped",
                ))
            }
        }
        other => other,
    }
}

#[cfg(not(any(unix, windows)))]
fn symlink(_target: &str, _dest: &Path, _resolved: &Path) -> io::Result<()> {
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "symlinks are not supported here",
    ))
}

#[cfg(test)]
mod tests {
    use baler_core::ArchivePath;

    use super::*;

    fn entry(path: &str, kind: EntryKind) -> Entry {
        Entry::new(ArchivePath::new(path).unwrap(), kind)
    }

    #[test]
    fn apple_double_files_are_hidden_restored_or_kept() {
        let sidecar = appledouble::encode(&[("user.baler".to_owned(), b"v".to_vec())]).unwrap();
        let entries = [
            (entry("__MACOSX", EntryKind::Dir), Vec::new()),
            (entry("a.txt", EntryKind::File), b"data".to_vec()),
            (entry("__MACOSX/._a.txt", EntryKind::File), sidecar.clone()),
            (entry("__MACOSX/._gone", EntryKind::File), sidecar),
        ];
        for (keep, restore) in [(false, false), (false, true), (true, false)] {
            let dir = tempfile::tempdir().unwrap();
            let opts = ExtractOptions {
                keep_apple_double: keep,
                ..ExtractOptions::default()
            };
            let mut sink = Sink::new(dir.path(), opts).unwrap();
            // What macOS does, also elsewhere (Linux has `user.` attributes too).
            sink.restore_apple_double = restore;
            for (e, data) in &entries {
                let mut e = e.clone();
                e.size = data.len() as u64;
                sink.accept(&e, &mut &data[..]).unwrap();
            }
            let report = sink.finish().unwrap();
            assert_eq!(dir.path().join("__MACOSX").exists(), keep);
            assert_eq!(fs::read(dir.path().join("a.txt")).unwrap(), b"data");
            assert!(report.warnings.is_empty(), "{:?}", report.warnings);
            #[cfg(any(target_os = "linux", target_os = "macos"))]
            if restore {
                let file = dir.path().join("a.txt");
                // Not every file system takes `user.` attributes.
                if xattr::set(&file, "user.probe", b"1").is_ok() {
                    assert_eq!(
                        xattr::get(&file, "user.baler").unwrap(),
                        Some(b"v".to_vec())
                    );
                }
            }
        }
    }

    /// As macOS `tar` and `ditto` store them: `._name` beside `name`.
    #[test]
    fn apple_double_files_beside_their_owner() {
        let sidecar = appledouble::encode(&[("user.baler".to_owned(), b"v".to_vec())]).unwrap();
        let fork =
            appledouble::encode(&[(appledouble::RESOURCE_FORK.to_owned(), b"rsrc".to_vec())])
                .unwrap();
        let entries = [
            (entry("._d", EntryKind::File), sidecar.clone()),
            (entry("d", EntryKind::Dir), Vec::new()),
            (entry("d/._a.txt", EntryKind::File), sidecar.clone()),
            (entry("d/a.txt", EntryKind::File), b"data".to_vec()),
            // Its owner is not here.
            (entry("d/._gone", EntryKind::File), sidecar.clone()),
            // Only the name is like one, and this one is shorter than the magic.
            (entry("d/._notes", EntryKind::File), b"plain text".to_vec()),
            (entry("d/._x", EntryKind::File), b"abc".to_vec()),
            // A resource fork: the file's own data.
            (entry("d/._font", EntryKind::File), fork.clone()),
            (entry("d/font", EntryKind::File), Vec::new()),
        ];
        for (keep, restore, bytes) in [
            (false, false, false),
            (false, true, false),
            (false, true, true),
            (true, false, false),
        ] {
            let dir = tempfile::tempdir().unwrap();
            let opts = ExtractOptions {
                keep_apple_double: keep,
                ..ExtractOptions::default()
            };
            let mut sink = Sink::new(dir.path(), opts).unwrap();
            sink.restore_apple_double = restore;
            // Only macOS has somewhere to restore a resource fork to.
            let with_fork = !restore || cfg!(target_os = "macos");
            for (e, data) in &entries {
                if !with_fork && e.path.file_name().ends_with("font") {
                    continue;
                }
                let mut e = e.clone();
                e.size = data.len() as u64;
                let placed = if bytes {
                    sink.accept_bytes(&e, data).unwrap()
                } else {
                    sink.accept(&e, &mut &data[..]).unwrap()
                };
                // Attributes are never a file of their own; a fork is one where it can't
                // be restored.
                let own_file = match e.path.file_name() {
                    "._d" | "._a.txt" | "._gone" => keep,
                    "._font" => keep || !restore,
                    _ => true,
                };
                assert_eq!(placed, own_file, "{}", e.path);
            }
            let report = sink.finish().unwrap();
            assert!(report.warnings.is_empty(), "{:?}", report.warnings);
            let at = |name: &str| dir.path().join(name);
            assert_eq!(fs::read(at("d/a.txt")).unwrap(), b"data");
            assert_eq!(fs::read(at("d/._notes")).unwrap(), b"plain text");
            assert_eq!(fs::read(at("d/._x")).unwrap(), b"abc");
            assert_eq!(at("._d").exists(), keep);
            assert_eq!(at("d/._a.txt").exists(), keep);
            assert_eq!(at("d/._font").exists(), keep || !restore);
            if keep || !restore {
                assert_eq!(fs::read(at("d/._font")).unwrap(), fork);
            }
            #[cfg(target_os = "macos")]
            if restore {
                assert_eq!(
                    xattr::get(at("d/font"), appledouble::RESOURCE_FORK).unwrap(),
                    Some(b"rsrc".to_vec())
                );
            }
            // Without its owner it stays a file where attributes are restored, and is
            // left out with the others where they are not.
            assert_eq!(at("d/._gone").exists(), keep || restore);
            if keep || restore {
                assert_eq!(fs::read(at("d/._gone")).unwrap(), sidecar);
            }
            #[cfg(any(target_os = "linux", target_os = "macos"))]
            if restore && xattr::set(at("d/a.txt"), "user.probe", b"1").is_ok() {
                for name in ["d", "d/a.txt"] {
                    assert_eq!(
                        xattr::get(at(name), "user.baler").unwrap(),
                        Some(b"v".to_vec()),
                        "{name}"
                    );
                }
            }
        }
    }

    #[test]
    fn files_honour_overwrite_mode_and_times() {
        use std::time::{Duration, UNIX_EPOCH};
        for overwrite in [Overwrite::Replace, Overwrite::Skip, Overwrite::Error] {
            let dir = tempfile::tempdir().unwrap();
            fs::create_dir_all(dir.path().join("d1")).unwrap();
            fs::write(dir.path().join("d1/f7"), b"old").unwrap();
            let opts = ExtractOptions {
                overwrite,
                ..ExtractOptions::default()
            };
            let sink = Sink::new(dir.path(), opts).unwrap();
            let mut failed = false;
            for i in 0..300u32 {
                let mut e = entry(&format!("d{}/f{i}", i % 3), EntryKind::File);
                e.mode = Some(if i % 2 == 0 { 0o640 } else { 0o604 });
                e.mtime = Some(UNIX_EPOCH + Duration::from_secs(1_000_000 + u64::from(i)));
                let data = vec![i as u8; (i as usize * 13) % 3000];
                failed |= sink.accept(&e, &mut &data[..]).is_err();
            }
            let result = sink.finish();
            if overwrite == Overwrite::Error {
                assert!(failed || result.is_err(), "existing file must be an error");
                continue;
            }
            let report = result.unwrap();
            assert_eq!(
                report.files,
                if overwrite == Overwrite::Skip {
                    299
                } else {
                    300
                }
            );
            for i in 0..300u32 {
                let p = dir.path().join(format!("d{}/f{i}", i % 3));
                let got = fs::read(&p).unwrap();
                if i == 7 && overwrite == Overwrite::Skip {
                    assert_eq!(got, b"old");
                    continue;
                }
                assert_eq!(got, vec![i as u8; (i as usize * 13) % 3000], "file {i}");
                let meta = fs::metadata(&p).unwrap();
                assert_eq!(
                    meta.modified().unwrap(),
                    UNIX_EPOCH + Duration::from_secs(1_000_000 + u64::from(i))
                );
                #[cfg(unix)]
                {
                    use std::os::unix::fs::PermissionsExt;
                    let want = if i % 2 == 0 { 0o640 } else { 0o604 };
                    assert_eq!(meta.permissions().mode() & 0o777, want, "mode of {i}");
                }
            }
        }
    }

    #[test]
    fn writes_files_and_links() {
        let dir = tempfile::tempdir().unwrap();
        let sink = Sink::new(dir.path(), ExtractOptions::default()).unwrap();
        sink.accept(&entry("a/b.txt", EntryKind::File), &mut &b"hi"[..])
            .unwrap();
        sink.accept(
            &entry("a/ln", EntryKind::Symlink("b.txt".into())),
            &mut io::empty(),
        )
        .unwrap();
        let report = sink.finish().unwrap();
        assert_eq!((report.files, report.bytes), (1, 2));
        assert_eq!(fs::read(dir.path().join("a/b.txt")).unwrap(), b"hi");
        #[cfg(unix)]
        assert_eq!(fs::read(dir.path().join("a/ln")).unwrap(), b"hi");
    }

    #[test]
    fn refuses_escaping_links() {
        let dir = tempfile::tempdir().unwrap();
        let sink = Sink::new(dir.path(), ExtractOptions::default()).unwrap();
        for target in ["../../etc/passwd", "/etc/passwd", "..\\..\\x"] {
            let e = entry("a/ln", EntryKind::Symlink(target.into()));
            assert!(matches!(
                sink.accept(&e, &mut io::empty()),
                Err(Error::UnsafeLink { .. })
            ));
        }
    }

    #[test]
    fn overwrite_policies() {
        let dir = tempfile::tempdir().unwrap();
        let e = entry("f", EntryKind::File);
        let run = |overwrite, body: &[u8]| {
            let sink = Sink::new(
                dir.path(),
                ExtractOptions {
                    overwrite,
                    ..Default::default()
                },
            )
            .unwrap();
            sink.accept(&e, &mut &body[..])
                .map(|_| sink.finish().unwrap())
        };
        run(Overwrite::Error, b"one").unwrap();
        assert!(matches!(
            run(Overwrite::Error, b"two"),
            Err(Error::Exists(_))
        ));
        assert_eq!(run(Overwrite::Skip, b"two").unwrap().skipped, 1);
        run(Overwrite::Replace, b"three").unwrap();
        assert_eq!(fs::read(dir.path().join("f")).unwrap(), b"three");
    }

    #[cfg(unix)]
    #[test]
    fn replace_never_follows_existing_symlink() {
        let dir = tempfile::tempdir().unwrap();
        let outside = tempfile::NamedTempFile::new().unwrap();
        std::os::unix::fs::symlink(outside.path(), dir.path().join("f")).unwrap();
        let sink = Sink::new(
            dir.path(),
            ExtractOptions {
                overwrite: Overwrite::Replace,
                ..Default::default()
            },
        )
        .unwrap();
        sink.accept(&entry("f", EntryKind::File), &mut &b"payload"[..])
            .unwrap();
        assert_eq!(fs::read(outside.path()).unwrap(), [] as [u8; 0]);
    }

    #[test]
    fn byte_budget() {
        let dir = tempfile::tempdir().unwrap();
        let opts = ExtractOptions {
            max_bytes: Some(4),
            ..Default::default()
        };
        let sink = Sink::new(dir.path(), opts).unwrap();
        let err = sink
            .accept(&entry("big", EntryKind::File), &mut &[0u8; 64][..])
            .unwrap_err();
        assert!(matches!(err, Error::TooLarge { limit: 4 }), "{err:?}");
    }
}
