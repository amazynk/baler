//! Extract, list and test: three handlers over the same walker.

use std::{
    fs::{self, File},
    io::{self, Read},
    path::{Path, PathBuf},
    sync::{
        Arc, Mutex,
        atomic::{AtomicU64, Ordering::Relaxed},
    },
};

use baler_core::{
    ArchivePath, Entry, Error, Format, NoProgress, Progress, Result, appledouble,
    format::SNIFF_LEN,
    io::{Blob, BlobReader, read_head},
    progress::Counted,
};
use baler_io::{ExtractOptions, Report, Sink};

use crate::{
    Engine, UnsafeEntry,
    browse::{Selection, check_extractable},
    open::Opened,
    platform::motw::{self, Provenance},
    walk::{Handler, Mount},
};

#[derive(Debug, Clone)]
pub enum Destination {
    /// Extract into exactly this directory.
    Into(PathBuf),
    /// Extract next to the archive without ever spilling loose files: a single top-level
    /// item is moved into `parent` as is, anything else gets its own directory.
    Smart(PathBuf),
}

#[derive(Debug)]
pub struct Extracted {
    pub path: PathBuf,
    pub layers: Vec<Format>,
    pub report: Report,
    /// Entries skipped for unsafe names or links (also among the report's warnings).
    pub refused: Vec<UnsafeEntry>,
}

#[derive(Debug, Clone)]
pub struct Listed {
    pub entry: Entry,
    /// Set when this entry is itself an archive that was opened.
    pub nested: Option<Vec<Format>>,
    /// `false` when `entry.size` is not known: plain compressed data whose format does not
    /// record the decoded size.
    pub size_known: bool,
}

/// What [`Engine::list_all`] found besides the entries.
#[derive(Debug, Clone, Default)]
pub struct Listing {
    /// Innermost first, e.g. `[Tar, Zstd]`.
    pub layers: Vec<Format>,
    pub warnings: Vec<String>,
    /// Mac metadata files left out (see [`Engine::mac_metadata`]).
    pub mac_metadata: u64,
}

#[derive(Debug, Default)]
pub struct Tested {
    pub layers: Vec<Format>,
    pub files: u64,
    pub bytes: u64,
    pub nested: u64,
    pub warnings: Vec<String>,
    /// Entries skipped for unsafe names or links (also among the warnings).
    pub refused: Vec<UnsafeEntry>,
}

impl Engine {
    pub(crate) fn open_path(
        &self,
        archive: &Path,
        progress: Option<&Arc<dyn Progress>>,
    ) -> Result<(Opened, Mount)> {
        // A disk image stored as a directory (`.sparsebundle`).
        if baler_format_disk::is_bundle(archive) {
            let opened = self.open_bundle(archive)?;
            let mount = Mount::top(archive_name(archive), 0, &opened.layers)?;
            return Ok((opened, mount));
        }
        // A later RAR volume (`x.part3.rar`, `x.r05`) opens the set from its first.
        let first_rar = baler_format_rar::first_volume(archive);
        let archive = first_rar.as_deref().unwrap_or(archive);
        let volumes = crate::split::split_set(archive)?
            // A multi-volume ARJ (`x.arj`, `x.a01` ...) or ACE (`x.ace`, `x.c00` ...) is read
            // as its volumes joined.
            .or_else(|| baler_format_arj::volume_paths(archive))
            .or_else(|| baler_format_ace::volume_paths(archive));
        let blob = match &volumes {
            Some(paths) => {
                Blob::from_files(paths.iter().map(File::open).collect::<io::Result<_>>()?)?
            }
            // A split zip (`.z01` … `.zip`) reads as one zip with absolute offsets.
            None => match baler_format_zip::volume_paths(archive) {
                Some(paths) => baler_format_zip::join_volumes(
                    paths.iter().map(File::open).collect::<io::Result<_>>()?,
                )?,
                // A split ALZ (`.alz`, `.a00` …) reads with each volume's header and trailer
                // left out.
                None => match baler_format_alz::volume_paths(archive) {
                    Some(paths) => baler_format_alz::join_volumes(
                        paths.iter().map(File::open).collect::<io::Result<_>>()?,
                    )?,
                    // A split EGG: its volumes are found by the IDs in their headers.
                    None => match baler_format_egg::volume_paths(archive) {
                        Some(paths) => baler_format_egg::join_volumes(
                            paths.iter().map(File::open).collect::<io::Result<_>>()?,
                        )?,
                        None => Blob::from_file(File::open(archive)?)?,
                    },
                },
            },
        };
        if let Some(p) = progress {
            p.set_total(blob.len());
        }
        let name = archive_name(archive);
        let head = read_head(&mut blob.reader(), SNIFF_LEN)?;
        let sniffed = volumes.is_none().then(|| Format::sniff(&head)).flatten();
        // The first part of a split WIM (`x.swm`) opens with the parts next to it.
        let wim_parts = (sniffed == Some(Format::Wim))
            .then(|| baler_format_wim::part_paths(archive, &head))
            .flatten();
        let opened = if sniffed == Some(Format::Rar) {
            self.open_rar_volumes(archive, &blob, progress)?
        } else if let Some(parts) = wim_parts {
            self.open_wim_parts(&blob, &parts, progress)?
        } else if sniffed == Some(Format::Mpq) {
            // Over the given bases, or the patch chain found beside it.
            let (opened, bases, note) = self.open_mpq_at(&blob, archive, progress)?;
            let mut mount = Mount::top(name, 0, &opened.layers)?;
            mount.mpq_bases = bases;
            mount.notes.extend(note);
            return Ok((opened, mount));
        } else {
            let path = volumes.is_none().then_some(archive);
            self.open_named_at(&blob, Some(name), path, progress, 0)?
        };
        let mount = Mount::top(name, 0, &opened.layers)?;
        Ok((opened, mount))
    }

    /// Opens a RAR archive together with the volumes that follow it on disk.
    fn open_rar_volumes(
        &self,
        first: &Path,
        blob: &Blob,
        progress: Option<&Arc<dyn Progress>>,
    ) -> Result<Opened> {
        let counted = |r: BlobReader| {
            let r = r.with_cancel(self.cancel.clone());
            match progress {
                Some(p) => r.with_progress(Arc::clone(p)),
                None => r,
            }
        };
        self.open_rar(counted(blob.reader()), || {
            let mut total = blob.len();
            let volumes = baler_format_rar::volume_paths(first)
                .into_iter()
                .map(|path| {
                    let volume = Blob::from_file(File::open(path)?)?;
                    total += volume.len();
                    Ok(counted(volume.reader()))
                })
                .collect::<Result<Vec<_>>>()?;
            if let Some(p) = progress {
                p.set_total(total);
            }
            Ok(volumes)
        })
    }

    /// Opens the first part of a split WIM set together with its other parts.
    fn open_wim_parts(
        &self,
        first: &Blob,
        parts: &[PathBuf],
        progress: Option<&Arc<dyn Progress>>,
    ) -> Result<Opened> {
        let counted = |r: BlobReader| {
            let r = r.with_cancel(self.cancel.clone());
            match progress {
                Some(p) => r.with_progress(Arc::clone(p)),
                None => r,
            }
        };
        let mut total = first.len();
        let rest = parts
            .iter()
            .map(|path| {
                let part = Blob::from_file(File::open(path).map_err(|e| {
                    Error::Invalid(format!("split WIM part `{}`: {e}", path.display()))
                })?)?;
                total += part.len();
                Ok(counted(part.reader()))
            })
            .collect::<Result<Vec<_>>>()?;
        if let Some(p) = progress {
            p.set_total(total);
        }
        let index = baler_format_wim::open_split(counted(first.reader()), rest)?;
        Ok(Opened {
            layers: vec![Format::Wim],
            content: crate::open::Content::Indexed(Box::new(index)),
        })
    }

    /// Extracts everything; on failure or cancel a `Smart` destination leaves nothing behind.
    pub fn extract(
        &self,
        archive: &Path,
        dest: &Destination,
        opts: ExtractOptions,
        progress: &Arc<dyn Progress>,
    ) -> Result<Extracted> {
        self.extract_selected(archive, dest, opts, None, progress)
    }

    /// [`Engine::extract`] of only the entries `select` admits (the outermost archive's;
    /// a selected nested archive comes out whole).
    pub fn extract_selected(
        &self,
        archive: &Path,
        dest: &Destination,
        opts: ExtractOptions,
        select: Option<&Selection>,
        progress: &Arc<dyn Progress>,
    ) -> Result<Extracted> {
        let run = || {
            let (opened, mount) = self.open_path(archive, Some(progress))?;
            let zone = motw::archive_provenance(archive, opts.mark_of_the_web);
            let job = ExtractJob {
                name: archive_name(archive),
                opts,
                progress,
                select,
                count_output: false,
                zone: zone.as_ref(),
            };
            self.extract_opened(opened, &mount, dest, &job)
        };
        self.cancel.outcome(run())
    }

    /// Writes the contents of the files `select` admits (all, without one) to `out`, one
    /// after another in archive order, like `unzip -p` or `tar -O`. Returns the bytes
    /// written and the warnings.
    pub fn cat(
        &self,
        archive: &Path,
        select: Option<&Selection>,
        out: &mut (dyn io::Write + Send),
    ) -> Result<(u64, Vec<String>)> {
        let mut run = move || {
            let (opened, mount) = self.open_path(archive, None)?;
            let handler = Cat {
                out: Mutex::new(out),
                select,
                bytes: AtomicU64::new(0),
                warnings: Mutex::default(),
            };
            self.walk(opened, &mount, &handler)?;
            handler.out.into_inner().expect("poisoned").flush()?;
            Ok((
                handler.bytes.load(Relaxed),
                handler.warnings.into_inner().expect("poisoned"),
            ))
        };
        self.cancel.outcome(run())
    }

    pub(crate) fn extract_opened(
        &self,
        opened: Opened,
        mount: &Mount,
        dest: &Destination,
        job: &ExtractJob<'_>,
    ) -> Result<Extracted> {
        let layers = opened.layers.clone();
        match dest {
            Destination::Into(dir) => {
                let (report, refused) = self.extract_into(opened, mount, dir, job)?;
                Ok(Extracted {
                    path: dir.clone(),
                    layers,
                    report,
                    refused,
                })
            }
            Destination::Smart(parent) => {
                let stem = Format::strip_extensions(job.name).to_owned();
                let staging = unique(parent, &format!(".{stem}.baler-partial"));
                let (report, refused) = match self.extract_into(opened, mount, &staging, job) {
                    Ok(r) => r,
                    Err(e) => {
                        let _ = fs::remove_dir_all(&staging);
                        return Err(e);
                    }
                };
                let path = promote(&staging, parent, &stem)?;
                Ok(Extracted {
                    path,
                    layers,
                    report,
                    refused,
                })
            }
        }
    }

    fn extract_into(
        &self,
        opened: Opened,
        mount: &Mount,
        dir: &Path,
        job: &ExtractJob<'_>,
    ) -> Result<(Report, Vec<UnsafeEntry>)> {
        let handler = Extract {
            sink: Sink::new(dir, job.opts)?,
            job,
            refused: Mutex::default(),
            marked: Mutex::default(),
        };
        self.walk(opened, mount, &handler)?;
        let refused = handler.refused.into_inner().expect("poisoned");
        Ok((handler.sink.finish()?, refused))
    }

    /// Calls `each` for every entry in archive order; returns layers and warnings. Entries
    /// with unsafe names or links are left out, with a warning each, and so is Mac metadata
    /// (see [`Engine::mac_metadata`]).
    pub fn list(
        &self,
        archive: &Path,
        each: &(dyn Fn(Listed) + Sync),
    ) -> Result<(Vec<Format>, Vec<String>)> {
        let listing = self.list_all(archive, each, None)?;
        Ok((listing.layers, listing.warnings))
    }

    /// Like [`Engine::list`]; entries with unsafe names or links go to `refused`, in
    /// archive order with the others, instead of becoming warnings.
    pub fn list_all(
        &self,
        archive: &Path,
        each: &(dyn Fn(Listed) + Sync),
        refused: Option<&(dyn Fn(UnsafeEntry) + Sync)>,
    ) -> Result<Listing> {
        let run = || {
            let (opened, mount) = self.open_path(archive, None)?;
            let layers = opened.layers.clone();
            let handler = List {
                each,
                refused,
                warnings: Mutex::default(),
                mac: (!self.mac_metadata).then(|| {
                    Mutex::new(MacMetadata {
                        forks: lists_fork_files(&layers),
                        ..MacMetadata::default()
                    })
                }),
            };
            self.walk(opened, &mount, &handler)?;
            Ok(Listing {
                layers,
                mac_metadata: handler.finish(),
                warnings: handler.warnings.into_inner().expect("poisoned"),
            })
        };
        self.cancel.outcome(run())
    }

    /// Decodes everything, verifying every checksum the formats carry.
    /// Structural anomalies in `archive` that make tools disagree about its contents, one
    /// sentence each (`baler t --strict`). A zip is checked byte by byte (headers that
    /// disagree, hidden or overlapping entries, concatenated archives); every format for
    /// names stored twice or differing only in case.
    pub fn audit(&self, archive: &Path) -> Result<Vec<String>> {
        let run = || {
            let (opened, _) = self.open_path(archive, None)?;
            let mut found = Vec::new();
            let whole_file = crate::split::split_set(archive)?.is_none()
                && baler_format_zip::volume_paths(archive).is_none();
            if opened.layers == [Format::Zip] && whole_file {
                let mut file = io::BufReader::new(File::open(archive)?);
                found = baler_format_zip::audit(&mut file)?;
            } else {
                let paths = Mutex::new(Vec::new());
                self.list(archive, &|item| {
                    paths
                        .lock()
                        .expect("poisoned")
                        .push(item.entry.path.to_string());
                })?;
                name_clashes(&paths.into_inner().expect("poisoned"), &mut found);
            }
            Ok(found)
        };
        self.cancel.outcome(run())
    }

    pub fn test(&self, archive: &Path, progress: &Arc<dyn Progress>) -> Result<Tested> {
        let run = || {
            let (opened, mount) = self.open_path(archive, Some(progress))?;
            self.test_opened(opened, &mount, progress)
        };
        self.cancel.outcome(run())
    }

    pub(crate) fn test_opened(
        &self,
        opened: Opened,
        mount: &Mount,
        progress: &Arc<dyn Progress>,
    ) -> Result<Tested> {
        let layers = opened.layers.clone();
        let handler = Test {
            progress: &**progress,
            ..Test::default()
        };
        self.walk(opened, mount, &handler)?;
        Ok(Tested {
            layers,
            files: handler.files.load(Relaxed),
            bytes: handler.bytes.load(Relaxed),
            nested: handler.nested.load(Relaxed),
            warnings: handler.warnings.into_inner().expect("poisoned"),
            refused: handler.refused.into_inner().expect("poisoned"),
        })
    }
}

/// Paths stored more than once, or differing only in case.
fn name_clashes(paths: &[String], found: &mut Vec<String>) {
    let mut seen = std::collections::HashSet::new();
    let mut folded = std::collections::HashMap::new();
    for path in paths {
        if !seen.insert(path.as_str()) {
            found.push(format!("`{path}` is stored more than once"));
            continue;
        }
        if let Some(other) = folded.insert(path.to_lowercase(), path.as_str()) {
            found.push(format!(
                "`{path}` and `{other}` differ only in case: one replaces the other on \
                 Windows and macOS"
            ));
        }
    }
}

/// The archive's file name; for a split archive, without the volume number (`x.7z.001` is
/// `x.7z`).
pub(crate) fn archive_name(path: &Path) -> &str {
    let name = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("archive");
    crate::split::split_stem(name).unwrap_or(name)
}

/// Moves extracted content from `staging` into `parent`, avoiding clobbering anything.
fn promote(staging: &Path, parent: &Path, stem: &str) -> Result<PathBuf> {
    let children: Vec<PathBuf> = fs::read_dir(staging)?
        .map(|e| e.map(|e| e.path()))
        .collect::<io::Result<_>>()?;
    if let [only] = &children[..] {
        let target = parent.join(only.file_name().expect("directory entries have names"));
        if fs::symlink_metadata(&target).is_err() {
            fs::rename(only, &target)?;
            fs::remove_dir(staging)?;
            return Ok(target);
        }
    }
    let target = unique(parent, stem);
    fs::rename(staging, &target)?;
    Ok(target)
}

fn unique(parent: &Path, name: &str) -> PathBuf {
    let first = parent.join(name);
    if fs::symlink_metadata(&first).is_err() {
        return first;
    }
    let mut n = 1u64;
    loop {
        let candidate = parent.join(format!("{name}-{n}"));
        if fs::symlink_metadata(&candidate).is_err() {
            return candidate;
        }
        n += 1;
    }
}

/// Nested archives at `a/x.tar.gz` unpack into `a/x`.
fn strip_mount(archive: &ArchivePath) -> Result<ArchivePath> {
    let name = archive.file_name();
    archive.with_file_name(Format::strip_extensions(name))
}

/// For list/test: nested entries appear under the archive's own name (`a/x.zip/inner`).
fn keep_mount(archive: &ArchivePath, single: bool) -> Result<ArchivePath> {
    if single {
        Ok(archive.join(&ArchivePath::new(Format::strip_extensions(
            archive.file_name(),
        ))?))
    } else {
        Ok(archive.clone())
    }
}

/// What one extraction does besides walking.
pub(crate) struct ExtractJob<'j> {
    /// File name of the archive, for naming `Smart` destinations.
    pub name: &'j str,
    pub opts: ExtractOptions,
    pub progress: &'j Arc<dyn Progress>,
    pub select: Option<&'j Selection>,
    /// Report written bytes as progress, for when input progress would mislead.
    pub count_output: bool,
    /// Where the archive came from (Mark-of-the-Web on Windows, quarantine on macOS),
    /// passed on to what is extracted.
    pub zone: Option<&'j Provenance>,
}

struct Extract<'j> {
    sink: Sink,
    job: &'j ExtractJob<'j>,
    refused: Mutex<Vec<UnsafeEntry>>,
    /// Folders already marked, when folders are.
    marked: Mutex<std::collections::HashSet<PathBuf>>,
}

impl Extract<'_> {
    /// Passes the archive's provenance on to an extracted entry: files always; folders,
    /// including those made for an entry's path, where the platform marks them too.
    fn mark(&self, entry: &Entry) {
        let Some(from) = self.job.zone else { return };
        let dir = entry.kind == baler_core::EntryKind::Dir;
        if !(entry.is_file() || dir && from.marks_dirs()) {
            return;
        }
        let policy = self.job.opts.mark_of_the_web;
        let root = self.sink.root();
        let Ok(path) = entry.path.to_native(root) else {
            return;
        };
        let mut targets = Vec::new();
        if from.marks_dirs() {
            let mut marked = self.marked.lock().expect("poisoned");
            let first = if dir {
                Some(path.as_path())
            } else {
                path.parent()
            };
            for folder in first.into_iter().flat_map(Path::ancestors) {
                if folder == root || !folder.starts_with(root) || !marked.insert(folder.into()) {
                    break;
                }
                targets.push(folder.to_owned());
            }
        }
        if !dir {
            targets.push(path);
        }
        for target in targets {
            if let Err(e) = motw::mark(&target, entry.path.file_name(), from, policy) {
                let what = match from {
                    Provenance::Zone(_) => "Mark-of-the-Web",
                    Provenance::Quarantine(_) => "Quarantine",
                };
                self.sink.warn(format!("{what} on `{}`: {e}", entry.path));
            }
        }
    }
}

impl Handler for Extract<'_> {
    fn entry(&self, entry: Entry, data: &mut dyn Read) -> Result<()> {
        self.job.progress.entry(entry.path.as_str());
        let placed = if self.job.count_output {
            self.sink
                .accept(&entry, &mut Counted::new(data, &**self.job.progress))?
        } else {
            self.sink.accept(&entry, data)?
        };
        // Mac metadata is not extracted at its own path: there is nothing there to mark.
        if placed {
            self.mark(&entry);
        }
        Ok(())
    }

    fn entry_bytes(&self, entry: Entry, data: &[u8]) -> Result<()> {
        self.job.progress.entry(entry.path.as_str());
        let placed = self.sink.accept_bytes(&entry, data)?;
        if self.job.count_output {
            self.job.progress.advance(data.len() as u64);
        }
        if placed {
            self.mark(&entry);
        }
        Ok(())
    }

    fn admit(&self, entry: Entry) -> Option<Entry> {
        match self.job.select {
            Some(s) => s.admit(entry),
            None => Some(entry),
        }
    }

    fn filters(&self) -> bool {
        self.job.select.is_some()
    }

    fn mount(&self, archive: &ArchivePath, _single: bool) -> Result<ArchivePath> {
        strip_mount(archive)
    }

    fn warn(&self, message: String) {
        self.sink.warn(message);
    }

    fn refuse(&self, entry: UnsafeEntry) {
        self.sink
            .warn(format!("skipped `{}`: {}", entry.name, entry.reason));
        self.refused.lock().expect("poisoned").push(entry);
    }
}

struct List<'f> {
    each: &'f (dyn Fn(Listed) + Sync),
    refused: Option<&'f (dyn Fn(UnsafeEntry) + Sync)>,
    warnings: Mutex<Vec<String>>,
    /// Set when Mac metadata is left out of the listing.
    mac: Option<Mutex<MacMetadata>>,
}

/// Whether the `._name` files of an archive with these layers are resource forks its
/// reader shows that way (`StuffIt`, `PackIt`, HFS). Extraction restores them on macOS and
/// keeps them as files elsewhere, so only on macOS are they left out of listings.
pub(crate) fn lists_fork_files(layers: &[Format]) -> bool {
    !cfg!(target_os = "macos")
        && matches!(
            layers.first(),
            Some(Format::StuffIt | Format::PackIt | Format::Hfs)
        )
}

/// Tells Mac metadata from the rest while entries go by in archive order. A `._name` file
/// is metadata when an entry called `name` is beside it, which may come before it (zips
/// from `ditto`) or after (tars from macOS): until then it waits.
#[derive(Default)]
struct MacMetadata {
    /// The archive's own `._name` files are listed (see [`lists_fork_files`]).
    forks: bool,
    /// The same for the nested archives at these paths.
    fork_archives: Vec<ArchivePath>,
    /// Hashes of the paths gone by: all that is kept of them, so a listing of millions of
    /// entries stays small. (A false match would only hide a `._name` file.)
    seen: std::collections::HashSet<u64>,
    /// `._name` files whose entry has not come yet, by that entry's path.
    waiting: std::collections::HashMap<ArchivePath, Listed>,
    /// The order the waiting ones came in.
    order: Vec<ArchivePath>,
    hasher: std::hash::RandomState,
    hidden: u64,
}

impl MacMetadata {
    fn hash(&self, path: &ArchivePath) -> u64 {
        std::hash::BuildHasher::hash_one(&self.hasher, path.as_str())
    }

    /// The item if it is to be listed now.
    fn pass(&mut self, item: Listed) -> Option<Listed> {
        let path = &item.entry.path;
        if appledouble::is_macosx(path.as_str()) {
            self.hidden += u64::from(item.entry.is_file());
            return None;
        }
        let forks = self.forks
            || self.fork_archives.iter().any(|a| {
                let inside = path.as_str().strip_prefix(a.as_str());
                inside.is_some_and(|rest| rest.starts_with('/'))
            });
        if item.entry.is_file()
            && item.nested.is_none()
            && !forks
            && let Some(owner) = appledouble::beside(path)
        {
            if self.seen.contains(&self.hash(&owner)) {
                self.hidden += 1;
            } else {
                self.order.push(owner.clone());
                self.waiting.insert(owner, item);
            }
            return None;
        }
        self.seen.insert(self.hash(path));
        if self.waiting.remove(path).is_some() {
            self.hidden += 1;
        }
        Some(item)
    }
}

impl List<'_> {
    fn show(&self, item: Listed) {
        let item = match &self.mac {
            Some(mac) => mac.lock().expect("poisoned").pass(item),
            None => Some(item),
        };
        if let Some(item) = item {
            (self.each)(item);
        }
    }

    /// Lists the `._name` files whose entry never came (they are files of their own) and
    /// returns how many Mac metadata files were left out.
    fn finish(&self) -> u64 {
        let Some(mac) = &self.mac else { return 0 };
        let mut mac = mac.lock().expect("poisoned");
        for owner in std::mem::take(&mut mac.order) {
            if let Some(item) = mac.waiting.remove(&owner) {
                (self.each)(item);
            }
        }
        mac.hidden
    }
}

impl Handler for List<'_> {
    fn entry(&self, entry: Entry, _data: &mut dyn Read) -> Result<()> {
        // Shown as extraction would treat it.
        check_extractable(&entry)?;
        self.show(Listed {
            entry,
            nested: None,
            size_known: true,
        });
        Ok(())
    }

    fn single(&self, entry: Entry, size_known: bool, _data: &mut dyn Read) -> Result<()> {
        self.show(Listed {
            entry,
            nested: None,
            size_known,
        });
        Ok(())
    }

    fn refuse(&self, entry: UnsafeEntry) {
        match self.refused {
            Some(refused) => refused(entry),
            None => self.warn(format!("skipped `{}`: {}", entry.name, entry.reason)),
        }
    }

    fn wants_data(&self) -> bool {
        false
    }

    fn ordered(&self) -> bool {
        true
    }

    fn mount(&self, archive: &ArchivePath, single: bool) -> Result<ArchivePath> {
        keep_mount(archive, single)
    }

    fn nested(&self, archive: &Entry, layers: &[Format]) {
        if let Some(mac) = &self.mac
            && lists_fork_files(layers)
        {
            let mut mac = mac.lock().expect("poisoned");
            mac.fork_archives.push(archive.path.clone());
        }
        self.show(Listed {
            entry: archive.clone(),
            nested: Some(layers.to_vec()),
            size_known: true,
        });
    }

    fn warn(&self, message: String) {
        self.warnings.lock().expect("poisoned").push(message);
    }
}

/// Streams file contents to one writer, in archive order.
struct Cat<'a> {
    out: Mutex<&'a mut (dyn io::Write + Send)>,
    select: Option<&'a Selection>,
    bytes: AtomicU64,
    warnings: Mutex<Vec<String>>,
}

impl Handler for Cat<'_> {
    fn entry(&self, entry: Entry, data: &mut dyn Read) -> Result<()> {
        if entry.is_file() {
            let mut out = self.out.lock().expect("poisoned");
            let n = io::copy(data, &mut *out)?;
            self.bytes.fetch_add(n, Relaxed);
        }
        Ok(())
    }

    fn single(&self, entry: Entry, _size_known: bool, data: &mut dyn Read) -> Result<()> {
        self.entry(entry, data)
    }

    fn ordered(&self) -> bool {
        true
    }

    fn filters(&self) -> bool {
        self.select.is_some()
    }

    fn admit(&self, entry: Entry) -> Option<Entry> {
        match self.select {
            Some(s) => s.admit(entry),
            None => Some(entry),
        }
    }

    fn mount(&self, archive: &ArchivePath, single: bool) -> Result<ArchivePath> {
        keep_mount(archive, single)
    }

    fn warn(&self, message: String) {
        self.warnings.lock().expect("poisoned").push(message);
    }
}

struct Test<'p> {
    progress: &'p dyn Progress,
    files: AtomicU64,
    bytes: AtomicU64,
    nested: AtomicU64,
    warnings: Mutex<Vec<String>>,
    refused: Mutex<Vec<UnsafeEntry>>,
}

impl Default for Test<'_> {
    fn default() -> Self {
        Self {
            progress: &NoProgress,
            files: AtomicU64::default(),
            bytes: AtomicU64::default(),
            nested: AtomicU64::default(),
            warnings: Mutex::default(),
            refused: Mutex::default(),
        }
    }
}

impl Handler for Test<'_> {
    fn entry(&self, entry: Entry, data: &mut dyn Read) -> Result<()> {
        self.progress.entry(entry.path.as_str());
        let n = io::copy(data, &mut io::sink()).map_err(|e| {
            match baler_core::error::from_io(e) {
                // Typed errors stay typed (a wrong password is not damage).
                e @ (Error::PasswordRequired { .. }
                | Error::WrongPassword { .. }
                | Error::Cancelled) => e,
                e => Error::corrupt("entry", format!("`{}`: {e}", entry.path)),
            }
        })?;
        self.bytes.fetch_add(n, Relaxed);
        // Verified, but extraction would refuse it.
        check_extractable(&entry)?;
        if entry.is_file() {
            self.files.fetch_add(1, Relaxed);
        }
        Ok(())
    }

    fn mount(&self, archive: &ArchivePath, single: bool) -> Result<ArchivePath> {
        keep_mount(archive, single)
    }

    fn nested(&self, _archive: &Entry, _layers: &[Format]) {
        self.nested.fetch_add(1, Relaxed);
    }

    fn warn(&self, message: String) {
        self.warnings.lock().expect("poisoned").push(message);
    }

    fn refuse(&self, entry: UnsafeEntry) {
        self.warn(format!("skipped `{}`: {}", entry.name, entry.reason));
        self.refused.lock().expect("poisoned").push(entry);
    }
}
