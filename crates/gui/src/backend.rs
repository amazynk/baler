//! What the GUI needs from an archive engine.
//!
//! Every method blocks. The GUI calls the quick ones (`open`, `list`, `read_head`,
//! `unsafe_paths`, `rename`) on a worker thread too, so a slow engine never
//! freezes the window. Long jobs get a [`JobContext`] to report progress and to
//! check for cancellation.

use std::{
    fmt,
    io::Write,
    path::{Path, PathBuf},
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
};

/// An archive file plus a chain of nested archives inside it.
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
pub struct Location {
    pub archive: PathBuf,
    /// Paths of nested archives, each relative to the archive before it,
    /// e.g. `["site.zip", "assets/fonts.7z"]`.
    pub nested: Vec<String>,
}

impl Location {
    pub fn new(archive: impl Into<PathBuf>) -> Self {
        Self {
            archive: archive.into(),
            nested: Vec::new(),
        }
    }

    /// The location of an archive nested at `path` inside this one.
    #[must_use]
    pub fn join(&self, path: &str) -> Self {
        let mut nested = self.nested.clone();
        nested.push(path.to_owned());
        Self {
            archive: self.archive.clone(),
            nested,
        }
    }

    /// The outer archive's file name.
    #[must_use]
    pub fn archive_name(&self) -> String {
        self.archive.file_name().map_or_else(
            || self.archive.display().to_string(),
            |n| n.to_string_lossy().into_owned(),
        )
    }

    /// The display name of the innermost archive.
    #[must_use]
    pub fn name(&self) -> String {
        match self.nested.last() {
            Some(p) => p.rsplit('/').next().unwrap_or(p).to_owned(),
            None => self.archive_name(),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum EntryKind {
    Dir,
    File,
    /// A file the engine can open as an archive.
    Archive,
}

/// One entry of a directory listing.
#[derive(Clone, Debug)]
pub struct Entry {
    /// The file name, without the directory.
    pub name: String,
    pub kind: EntryKind,
    /// For archives: the format tag shown in chips, e.g. `zip` or `zstd`.
    pub format: Option<String>,
    /// Uncompressed size; for directories the sum of their contents when known.
    pub size: u64,
    /// Compressed size when the format stores one per entry.
    pub packed: Option<u64>,
    /// Encryption and compression method, e.g. `Deflate`, `Stored` or `AES-256 · LZMA2`.
    pub method: Option<String>,
    /// Modification time, seconds since the Unix epoch.
    pub modified: Option<i64>,
    /// Unix permission bits.
    pub mode: Option<u32>,
    pub crc32: Option<u32>,
    pub encrypted: bool,
    /// For directories: the number of direct children when known.
    pub children: Option<u64>,
    /// The entry's own comment, where the format stores one (zip, RAR, LHA ...).
    pub comment: Option<String>,
    /// The full path inside the archive, set on search results (which come from anywhere
    /// in the archive, not one folder).
    pub path: Option<String>,
}

/// Summary of an opened archive.
#[derive(Clone, Debug, Default)]
pub struct ArchiveInfo {
    /// The format tag shown in the breadcrumb chip, e.g. `zstd` for `.tar.zst`.
    pub format: String,
    pub entries: u64,
    pub size: u64,
    /// The archive's own size on disk (or inside its parent).
    pub packed: u64,
    /// Whether adding, deleting and renaming are possible.
    pub editable: bool,
    /// Why not, in words for the UI, when not `editable`.
    pub read_only: Option<String>,
    /// Whether the format stores checksums that `test` can verify.
    pub has_checksums: bool,
    /// The archive comment, decoded to text.
    pub comment: Option<String>,
    /// Whether the comment can be changed (zip only, and only when `editable`).
    pub comment_editable: bool,
    /// The charset legacy names were decoded with (`CP437`, `Shift_JIS` ...): detected, or
    /// the one picked with [`Backend::set_name_charset`]. `None` when every name declared
    /// its own encoding.
    pub name_charset: Option<String>,
    /// Mac metadata files (`__MACOSX`, `._name`) the archive holds that are not listed.
    pub mac_metadata: u64,
}

/// A path that extraction will refuse to write.
#[derive(Clone, Debug)]
pub struct UnsafePath {
    pub path: String,
    /// Plain-English reason, e.g. "Leaves the destination folder".
    pub reason: String,
}

#[derive(Clone, Debug)]
pub struct ExtractRequest {
    pub location: Location,
    /// Paths inside the innermost archive; empty means everything.
    pub paths: Vec<String>,
    pub destination: PathBuf,
}

#[derive(Clone, Debug, Default)]
pub struct ExtractSummary {
    pub files: u64,
    pub bytes: u64,
    pub skipped_unsafe: u64,
}

#[derive(Clone, Debug, Default)]
pub struct TestReport {
    pub checked: u64,
    /// Paths that failed, with the reason.
    pub failed: Vec<(String, String)>,
}

/// What the inputs to a new archive add up to.
#[derive(Clone, Debug, Default)]
pub struct InputSummary {
    pub files: u64,
    pub bytes: u64,
}

/// The advisor's prediction for one output format.
#[derive(Clone, Debug)]
pub struct FormatAdvice {
    /// The extension and the `-F` layer stack, e.g. `tar.zst`.
    pub format: String,
    /// The codec and level, e.g. `zstd 3`.
    pub detail: String,
    pub predicted_size: u64,
    pub predicted_secs: f64,
    /// Plain-English "opens with" text, e.g. `baler, 7-Zip`.
    pub opens_with: String,
    pub supports_password: bool,
    /// Levels the format accepts and the one the prediction used.
    pub levels: (i32, i32),
    pub level: i32,
}

#[derive(Clone, Debug, Default)]
pub struct Advice {
    pub inputs: InputSummary,
    /// The share of the input the predictions were measured on, 0–100.
    pub sample_percent: f32,
    pub formats: Vec<FormatAdvice>,
    /// Index of the format for "Balanced".
    pub balanced: usize,
    /// Index of the format for "Opens anywhere".
    pub anywhere: usize,
}

#[derive(Clone, Debug)]
pub struct CreateRequest {
    pub inputs: Vec<PathBuf>,
    pub output: PathBuf,
    /// The layer stack, e.g. `tar.zst`.
    pub format: String,
    pub level: Option<i32>,
    pub password: Option<String>,
    /// Split into volumes of this many bytes.
    pub volume_size: Option<u64>,
    pub test_after: bool,
    /// Also write PAR2 recovery data, this percentage of the archive.
    pub recovery_percent: Option<u32>,
    /// Make a self-extracting executable (7z or zip payload).
    pub sfx: bool,
}

/// What checking an archive against its PAR2 recovery data found.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct RecoveryCheck {
    /// Files the recovery set covers.
    pub files: usize,
    pub damaged: Vec<String>,
    pub missing: Vec<String>,
    /// Restored by a repair.
    pub repaired: Vec<String>,
    /// There is enough recovery data to repair what is damaged.
    pub repairable: bool,
}

impl RecoveryCheck {
    #[must_use]
    pub fn is_intact(&self) -> bool {
        self.damaged.is_empty() && self.missing.is_empty()
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum BackendError {
    Cancelled,
    /// The archive or entry needs a password, or the one given was wrong.
    PasswordRequired {
        wrong: bool,
    },
    NotFound(String),
    Unsupported(String),
    Failed(String),
}

impl fmt::Display for BackendError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Cancelled => f.write_str("Cancelled"),
            Self::PasswordRequired { wrong: false } => f.write_str("A password is needed"),
            Self::PasswordRequired { wrong: true } => f.write_str("That password is wrong"),
            Self::NotFound(what) => write!(f, "Not found: {what}"),
            Self::Unsupported(what) => write!(f, "Not supported: {what}"),
            Self::Failed(why) => f.write_str(why),
        }
    }
}

impl std::error::Error for BackendError {}

pub type Result<T> = std::result::Result<T, BackendError>;

/// Progress of a long job.
#[derive(Clone, Debug, Default)]
pub struct Progress {
    pub done: u64,
    pub total: u64,
    /// The entry being worked on, if any.
    pub item: String,
    /// Bytes of output so far (the archive's size when compressing; 0 when the job does
    /// not report it).
    pub written: u64,
}

type ProgressSink = Arc<dyn Fn(&Progress) + Send + Sync>;

/// Handed to long jobs: report progress, and stop when cancelled.
#[derive(Clone)]
pub struct JobContext {
    cancel: Arc<AtomicBool>,
    sink: ProgressSink,
}

impl fmt::Debug for JobContext {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("JobContext")
            .field("cancelled", &self.is_cancelled())
            .finish_non_exhaustive()
    }
}

impl JobContext {
    pub fn new(cancel: Arc<AtomicBool>, sink: impl Fn(&Progress) + Send + Sync + 'static) -> Self {
        Self {
            cancel,
            sink: Arc::new(sink),
        }
    }

    /// A context that ignores progress and is never cancelled.
    #[must_use]
    pub fn detached() -> Self {
        Self::new(Arc::new(AtomicBool::new(false)), |_| {})
    }

    pub fn report(&self, progress: &Progress) {
        (self.sink)(progress);
    }

    #[must_use]
    pub fn is_cancelled(&self) -> bool {
        self.cancel.load(Ordering::Relaxed)
    }

    /// `Err(Cancelled)` once the user has cancelled, for use with `?`.
    pub fn check(&self) -> Result<()> {
        if self.is_cancelled() {
            Err(BackendError::Cancelled)
        } else {
            Ok(())
        }
    }
}

/// Everything the GUI asks of an archive engine.
pub trait Backend: Send + Sync {
    /// Opens an archive (or a nested one). `password` is `None` until the
    /// user has been asked after a [`BackendError::PasswordRequired`]; once an
    /// open succeeds with a password, the backend keeps it for that location.
    fn open(&self, location: &Location, password: Option<&str>) -> Result<ArchiveInfo>;

    /// Lists one directory of the innermost archive. `dir` is `""` for the
    /// root, otherwise a `/`-separated path without a trailing slash.
    fn list(&self, location: &Location, dir: &str) -> Result<Vec<Entry>>;

    /// Reads up to `max` bytes from the start of a file, for the preview.
    fn read_head(&self, location: &Location, path: &str, max: usize) -> Result<Vec<u8>>;

    /// Paths that extraction will skip because they are unsafe.
    fn unsafe_paths(&self, location: &Location) -> Result<Vec<UnsafePath>>;

    fn extract(&self, request: &ExtractRequest, job: &JobContext) -> Result<ExtractSummary>;

    /// Reads every entry and verifies its checksum.
    fn test(&self, location: &Location, job: &JobContext) -> Result<TestReport>;

    /// Counts the files and bytes behind the inputs; should be quick.
    fn summarize(&self, inputs: &[PathBuf]) -> Result<InputSummary>;

    /// Predicts size and time per output format, from a sample of the inputs.
    fn advise(&self, inputs: &[PathBuf], job: &JobContext) -> Result<Advice>;

    fn create(&self, request: &CreateRequest, job: &JobContext) -> Result<()>;

    /// Adds files and folders from disk into `dir` of the innermost archive.
    fn add(
        &self,
        location: &Location,
        dir: &str,
        files: &[PathBuf],
        job: &JobContext,
    ) -> Result<()>;

    fn delete(&self, location: &Location, paths: &[String], job: &JobContext) -> Result<()>;

    /// Renames the entry at `path` to `new_name` within the same directory.
    fn rename(&self, location: &Location, path: &str, new_name: &str) -> Result<()>;

    /// Like [`Backend::read_head`], but stops early when `job` is cancelled; for previews
    /// that may read megabytes.
    fn read_bytes(
        &self,
        location: &Location,
        path: &str,
        max: usize,
        job: &JobContext,
    ) -> Result<Vec<u8>> {
        job.check()?;
        let bytes = self.read_head(location, path, max)?;
        job.check()?;
        Ok(bytes)
    }

    /// Streams the whole file at `path` into `out` (checksums); returns the bytes written.
    fn stream(
        &self,
        location: &Location,
        path: &str,
        out: &mut dyn Write,
        job: &JobContext,
    ) -> Result<u64> {
        let bytes = self.read_bytes(location, path, usize::MAX, job)?;
        out.write_all(&bytes)
            .map_err(|e| BackendError::Failed(e.to_string()))?;
        Ok(bytes.len() as u64)
    }

    /// Entries anywhere in the innermost archive whose name matches `query` (a substring or
    /// a glob, case-insensitive; see `baler_engine::NameFilter`), at most `limit`, each with
    /// [`Entry::path`] set.
    fn search(&self, location: &Location, query: &str, limit: usize) -> Result<Vec<Entry>>;

    /// Decodes legacy names in `archive` (and archives nested in it) with `charset` (a
    /// [`baler_engine::Charset`] name) instead of the detected one; `None` goes back to
    /// detection. The next `open` sees the change.
    fn set_name_charset(&self, archive: &Path, charset: Option<&str>);

    /// Lists Mac metadata (`__MACOSX`, the `._name` file beside `name`) with the other
    /// entries, or leaves it out as extraction does (the default). The next `open` sees
    /// the change.
    fn set_mac_metadata(&self, _show: bool) {}

    /// The self-extractor stub `create` would use, or why there is none (in words).
    fn sfx_stub(&self) -> std::result::Result<PathBuf, String>;

    /// Checks the archive set that the PAR2 file `par2` protects.
    fn verify_recovery(&self, par2: &Path, job: &JobContext) -> Result<RecoveryCheck>;

    /// Rebuilds what is damaged or missing from the recovery data at `par2`.
    fn repair_recovery(&self, par2: &Path, job: &JobContext) -> Result<RecoveryCheck>;

    /// Sets (or with `None` removes) the archive comment; see [`ArchiveInfo::comment_editable`].
    fn set_comment(
        &self,
        location: &Location,
        comment: Option<String>,
        job: &JobContext,
    ) -> Result<()>;
}
