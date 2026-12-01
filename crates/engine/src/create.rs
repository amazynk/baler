//! Archive creation: gathers inputs deterministically, then streams them through the writer
//! for the requested layer stack. Output appears atomically via a rename.

use std::{
    collections::{HashMap, HashSet},
    fs::{self, File},
    io::{self, BufWriter, Read, Seek, SeekFrom, Write},
    mem,
    path::{Path, PathBuf},
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering::Relaxed},
        mpsc,
    },
    thread,
};

use baler_core::{
    ArchivePath, ArchiveWriter, Cancel, Data, EncodeOptions, Encoder, Entry, EntryKind, Error,
    Format, Level, Progress, Result, SourceEntry, appledouble,
    io::BUF_SIZE,
    progress::{Counted, Written},
};
use baler_format_sevenz::SevenZOut;
use baler_format_tar::TarWriter;
use baler_format_zip::ZipOut;
use walkdir::WalkDir;

use crate::{
    Engine,
    open::codec,
    platform::{self, meta::MetaOptions},
    recovery::{RecoveryCreated, RecoveryOptions, Redundancy},
    sfx_write::{self, SfxOptions},
};

/// Entries stream from the walker to the writer in batches of this many entries or bytes.
const BATCH_ENTRIES: usize = 1024;
const BATCH_BYTES: u64 = 64 << 20;

#[derive(Debug, Clone, Default)]
pub struct CreateOptions {
    pub level: Level,
    /// Innermost first; inferred from the output name when `None`.
    pub layers: Option<Vec<Format>>,
    pub overwrite: bool,
    /// Encrypts with AES-256: a zip's file contents (`WinZip` AE-2; names stay readable), or
    /// a 7z's contents and header (names too). Other formats refuse a password.
    pub password: Option<Arc<[u8]>>,
    /// Splits the output into volumes of this many bytes, `name.001`, `name.002` ... (plain
    /// byte splits, as 7-Zip makes and reads them; baler opens them from the `.001`).
    pub volume_size: Option<u64>,
    /// Owner, xattrs, ACLs and holes to record, for formats that store them (tar).
    pub meta: MetaOptions,
    /// Also writes PAR2 recovery data for the archive (all its volumes): `name.par2` and
    /// `name.vol000+NN.par2` next to it.
    pub recovery: Option<Redundancy>,
    /// Writes a self-extracting executable: a 7z archive (zip when `layers` says so)
    /// behind an extractor stub. Not with `volume_size`.
    pub sfx: Option<SfxOptions>,
}

#[derive(Debug)]
pub struct Created {
    /// The archive, or its first volume.
    pub path: PathBuf,
    /// Number of volumes written (1 unless split).
    pub volumes: u32,
    pub layers: Vec<Format>,
    pub entries: u64,
    pub bytes_in: u64,
    pub bytes_out: u64,
    pub warnings: Vec<String>,
    /// Every file of the archive, in order: its volumes, or just `path`.
    pub files: Vec<PathBuf>,
    /// The recovery set written with [`CreateOptions::recovery`].
    pub recovery: Option<RecoveryCreated>,
}

pub(crate) enum Plan<'l> {
    Container(Format, &'l [Format]),
    Single(&'l [Format]),
}

impl Engine {
    /// Archives `inputs` into `output`, which appears only once complete: on failure or
    /// cancel nothing is left behind.
    pub fn create(
        &self,
        output: &Path,
        inputs: &[PathBuf],
        opts: &CreateOptions,
        progress: &dyn Progress,
    ) -> Result<Created> {
        self.cancel
            .outcome(self.create_inner(output, inputs, opts, progress))
    }

    #[allow(clippy::too_many_lines)] // one linear pipeline: walk, write, place
    fn create_inner(
        &self,
        output: &Path,
        inputs: &[PathBuf],
        opts: &CreateOptions,
        progress: &dyn Progress,
    ) -> Result<Created> {
        let name = output
            .file_name()
            .and_then(|n| n.to_str())
            .ok_or_else(|| Error::Invalid(format!("bad output name `{}`", output.display())))?;
        let layers = opts.layers.clone().unwrap_or_else(|| {
            if opts.sfx.is_some() {
                vec![Format::SevenZ]
            } else {
                Format::from_file_name(name)
            }
        });
        let plan = plan(&layers, name)?;
        check_password(opts.password.as_deref(), &plan)?;
        if opts.volume_size == Some(0) {
            return Err(Error::Invalid("the volume size is zero".into()));
        }
        let stub = match &opts.sfx {
            Some(sfx) => {
                if !matches!(plan, Plan::Container(Format::SevenZ | Format::Zip, [])) {
                    return Err(Error::Unsupported(
                        "self-extractors other than 7z and zip".into(),
                    ));
                }
                if opts.volume_size.is_some() {
                    return Err(Error::Invalid(
                        "a self-extractor cannot be split into volumes".into(),
                    ));
                }
                Some(sfx_write::find_stub(sfx)?)
            }
            None => None,
        };
        // Zip splits the Info-ZIP way (`.z01`, `.z02` ... `.zip`); everything else into
        // plain byte volumes (`.001`, `.002` ...).
        let spanned = matches!(plan, Plan::Container(Format::Zip, []));
        let first = match opts.volume_size {
            Some(_) if spanned => zip_volume_path(output, 1),
            Some(_) => volume_path(output, 1),
            None => output.to_owned(),
        };
        if !opts.overwrite && fs::symlink_metadata(&first).is_ok() {
            return Err(Error::Exists(first));
        }

        let dir = output
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or(Path::new("."));
        let partial = dir.join(format!(".{name}.baler-partial"));
        let canon_dir = fs::canonicalize(dir)?;
        let exclude = [
            canon_dir.join(name),
            canon_dir.join(partial.file_name().expect("has name")),
        ];
        let exclude: &[PathBuf] = &exclude;
        let hardlinks = matches!(plan, Plan::Container(Format::Tar, _));
        // Tar stores metadata itself; zip and 7z only as `AppleDouble` files.
        let walk_record = if hardlinks {
            MetaOptions {
                apple_double: false,
                ..opts.meta
            }
        } else if matches!(plan, Plan::Container(Format::Zip | Format::SevenZ, _)) {
            MetaOptions {
                apple_double: opts.meta.apple_double,
                ..MetaOptions::none()
            }
        } else {
            MetaOptions::none()
        };
        let (mut entries, mut bytes_in) = (0u64, 0u64);
        // The walk runs on its own thread and streams batches, so compression starts with
        // the first files instead of after a full scan of the inputs.
        // A second, metadata-only walk races ahead to learn the total early for an ETA, when
        // anyone is watching.
        let total = AtomicU64::new(0);
        let (written, walked) = thread::scope(|s| {
            let _early_total = progress.wants_total().then(|| {
                s.spawn(|| {
                    let mut sum = 0;
                    let sized = gather(inputs, exclude, hardlinks, &mut Vec::new(), &mut |e| {
                        self.cancel.check()?;
                        if e.entry.is_file() {
                            sum += e.entry.size;
                        }
                        Ok(())
                    });
                    if sized.is_ok() {
                        total.store(sum, Relaxed);
                        progress.set_total(sum);
                    }
                })
            });
            let (tx, rx) = mpsc::sync_channel::<Vec<SourceEntry>>(4);
            let walker = s.spawn(move || {
                let mut warnings = Vec::new();
                let (mut batch, mut bytes) = (Vec::new(), 0u64);
                let record = walk_record;
                gather_meta(
                    inputs,
                    exclude,
                    hardlinks,
                    record,
                    &mut warnings,
                    &mut |e| {
                        self.cancel.check()?;
                        bytes += e.entry.size;
                        batch.push(e);
                        if batch.len() >= BATCH_ENTRIES || bytes >= BATCH_BYTES {
                            bytes = 0;
                            tx.send(mem::take(&mut batch))
                                .map_err(|_| Error::Invalid("archive writer stopped".into()))?;
                        }
                        Ok(())
                    },
                )?;
                if !batch.is_empty() {
                    let _ = tx.send(batch);
                }
                Ok::<_, Error>(warnings)
            });
            let batches = rx.into_iter().inspect(|batch| {
                entries += batch.len() as u64;
                bytes_in += batch
                    .iter()
                    .filter(|e| e.entry.is_file())
                    .map(|e| e.entry.size)
                    .sum::<u64>();
                progress.set_total(bytes_in.max(total.load(Relaxed)));
            });
            let written = File::create(&partial)
                .map_err(Error::from)
                .and_then(|file| {
                    let password = opts.password.as_deref();
                    self.write(file, &plan, batches, opts.level, password, progress)
                });
            (written, walker.join().expect("input walker panicked"))
        });
        // A failed walk also cuts the writer short, so its error comes first.
        let result = match (walked, written) {
            (Err(e), _) | (Ok(_), Err(e)) => Err(e),
            (Ok(w), Ok(())) => Ok(w),
        };
        let warnings = match result {
            Ok(w) => w,
            Err(e) => {
                let _ = fs::remove_file(&partial);
                return Err(e);
            }
        };
        let placed = if let Some(size) = opts.volume_size {
            if spanned {
                split_zip(&partial, output, size, opts.overwrite)
            } else {
                split_volumes(&partial, output, size, opts.overwrite)
                    .map(|n| (1..=n).map(|n| volume_path(output, n)).collect())
            }
        } else if let Some(stub) = &stub {
            sfx_write::write(&partial, output, stub, opts.overwrite).map(|()| {
                let _ = fs::remove_file(&partial);
                vec![output.to_owned()]
            })
        } else {
            fs::rename(&partial, output)
                .map(|()| vec![output.to_owned()])
                .map_err(Error::from)
        };
        let files = placed.inspect_err(|_| {
            let _ = fs::remove_file(&partial);
        })?;
        let recovery = match opts.recovery {
            Some(redundancy) => {
                let ropts = RecoveryOptions {
                    redundancy,
                    overwrite: opts.overwrite,
                    ..RecoveryOptions::default()
                };
                Some(self.create_recovery(&files, &ropts, progress)?)
            }
            None => None,
        };
        let mut bytes_out = 0;
        for f in &files {
            bytes_out += fs::metadata(f)?.len();
        }
        Ok(Created {
            bytes_out,
            path: files[0].clone(),
            volumes: files.len() as u32,
            layers,
            entries,
            bytes_in,
            warnings,
            files,
            recovery,
        })
    }

    /// Streams `batches` through the writer for `plan` into `out`, encrypting zip and 7z
    /// archives with `password`.
    pub(crate) fn write<W: Write + Seek + Send>(
        &self,
        out: W,
        plan: &Plan<'_>,
        batches: impl Iterator<Item = Vec<SourceEntry>>,
        level: Level,
        password: Option<&[u8]>,
        progress: &dyn Progress,
    ) -> Result<()> {
        // Encoders built inside pick up the token, so waits for slow blocks end on cancel.
        self.cancel
            .scope(|| self.write_scoped(out, plan, batches, level, password, progress))
    }

    fn write_scoped<W: Write + Seek + Send>(
        &self,
        out: W,
        plan: &Plan<'_>,
        batches: impl Iterator<Item = Vec<SourceEntry>>,
        level: Level,
        password: Option<&[u8]>,
        progress: &dyn Progress,
    ) -> Result<()> {
        // Counts what reaches the archive (under every buffer, so in large batches).
        let file = Guarded {
            inner: Written::new(out, progress),
            cancel: self.cancel.clone(),
        };
        match *plan {
            Plan::Container(Format::Zip, []) => {
                let writer = ZipOut::new(
                    BufWriter::with_capacity(BUF_SIZE, file),
                    level,
                    self.threads,
                )
                .with_password(password);
                write_batched(Box::new(writer), batches, progress)
            }
            // Zip needs to seek while writing, so build it aside, then compress it.
            Plan::Container(Format::SevenZ, []) => {
                let writer = SevenZOut::with_password(
                    BufWriter::with_capacity(BUF_SIZE, file),
                    level,
                    self.threads,
                    password,
                )?;
                write_batched(Box::new(writer), batches, progress)
            }
            Plan::Container(Format::Zip, codecs) => {
                let scratch = tempfile::tempfile()?;
                let mut readback = scratch.try_clone()?;
                let scratch = Guarded {
                    inner: scratch,
                    cancel: self.cancel.clone(),
                };
                let writer = ZipOut::new(
                    BufWriter::with_capacity(BUF_SIZE, scratch),
                    level,
                    self.threads,
                )
                .with_password(password);
                write_batched(Box::new(writer), batches, progress)?;
                readback.seek(SeekFrom::Start(0))?;
                let mut encoder = self.encoder_chain(file, codecs, level)?;
                io::copy(&mut readback, &mut encoder)?;
                encoder.finish()?;
                Ok(())
            }
            Plan::Container(_, codecs) => {
                let writer = TarWriter::new(self.encoder_chain(file, codecs, level)?, self.threads);
                write_batched(Box::new(writer), batches, progress)
            }
            Plan::Single(codecs) => {
                let entries: Vec<_> = batches.flatten().collect();
                let [source] = &entries[..] else {
                    return Err(Error::Invalid(
                        "compressing without a container needs exactly one input file".into(),
                    ));
                };
                if !source.entry.is_file() {
                    return Err(Error::Invalid(format!(
                        "`{}` is not a regular file",
                        source.entry.path
                    )));
                }
                let mut encoder = self.encoder_chain(file, codecs, level)?;
                io::copy(
                    &mut Counted::new(source.data.open()?, progress),
                    &mut encoder,
                )?;
                encoder.finish()?;
                Ok(())
            }
        }
    }

    /// Builds `file <- outermost codec <- ... <- innermost codec`, checking for cancellation
    /// on every write into it.
    fn encoder_chain<'w, W: Write + Send + 'w>(
        &self,
        file: W,
        codecs: &[Format],
        level: Level,
    ) -> Result<Box<dyn Encoder + 'w>> {
        let opts = EncodeOptions {
            level,
            threads: self.threads,
        };
        let mut encoder: Box<dyn Encoder + 'w> = Box::new(BufWriter::with_capacity(BUF_SIZE, file));
        for format in codecs.iter().rev() {
            encoder = codec(*format)
                .expect("validated by plan")
                .encoder(encoder, &opts)?;
        }
        if codecs.is_empty() {
            return Ok(encoder);
        }
        Ok(Box::new(Guarded {
            inner: encoder,
            cancel: self.cancel.clone(),
        }))
    }
}

/// A writer that fails once cancelled. Wrapped around encoder inputs (checked per write
/// call, not per byte) and outputs, so slow codecs stop at the next block they finish.
struct Guarded<W> {
    inner: W,
    cancel: Cancel,
}

impl<W: Write> Write for Guarded<W> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.cancel.check()?;
        self.inner.write(buf)
    }

    fn write_all(&mut self, buf: &[u8]) -> io::Result<()> {
        self.cancel.check()?;
        self.inner.write_all(buf)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.inner.flush()
    }
}

impl<W: Seek> Seek for Guarded<W> {
    fn seek(&mut self, pos: SeekFrom) -> io::Result<u64> {
        self.inner.seek(pos)
    }
}

impl Encoder for Guarded<Box<dyn Encoder + '_>> {
    fn finish(self: Box<Self>) -> io::Result<()> {
        self.cancel.check()?;
        self.inner.finish()
    }
}

/// Whether baler writes archives with these layers (innermost first) encrypted: zip (also
/// under compression) and 7z.
#[must_use]
pub fn can_encrypt(layers: &[Format]) -> bool {
    matches!(layers, [Format::Zip, ..] | [Format::SevenZ])
}

/// Zip and 7z can be password protected when writing.
pub(crate) fn check_password(password: Option<&[u8]>, plan: &Plan<'_>) -> Result<()> {
    let Some(password) = password else {
        return Ok(());
    };
    if password.is_empty() {
        return Err(Error::Invalid("the password is empty".into()));
    }
    match plan {
        Plan::Container(Format::Zip, _) | Plan::Container(Format::SevenZ, []) => Ok(()),
        Plan::Container(format, _) => Err(Error::Unsupported(format!(
            "password protection for {format} archives"
        ))),
        Plan::Single(_) => Err(Error::Unsupported(
            "password protection without a container".into(),
        )),
    }
}

pub(crate) fn plan<'l>(layers: &'l [Format], name: &str) -> Result<Plan<'l>> {
    let check_codecs = |codecs: &[Format]| {
        codecs.iter().try_for_each(|f| match codec(*f) {
            Some(c) if c.can_encode() => Ok(()),
            Some(_) => Err(Error::Unsupported(format!("writing {f} (it is read-only)"))),
            None if f.is_compression() => Err(Error::Unsupported(format!("{f} compression"))),
            None => Err(Error::Invalid(format!(
                "{f} can only be the innermost layer"
            ))),
        })
    };
    match layers {
        [] => Err(Error::Invalid(format!(
            "cannot infer a format from `{name}`; add an extension or --format"
        ))),
        [Format::Zip, codecs @ ..] => {
            check_codecs(codecs).map(|()| Plan::Container(Format::Zip, codecs))
        }
        [Format::SevenZ] => Ok(Plan::Container(Format::SevenZ, &[])),
        [Format::Tar, codecs @ ..] => {
            check_codecs(codecs).map(|()| Plan::Container(Format::Tar, codecs))
        }
        [first, ..] if first.is_compression() => {
            check_codecs(layers).map(|()| Plan::Single(layers))
        }
        [first, ..] => Err(Error::Unsupported(format!("creating {first} archives"))),
    }
}

/// Walks inputs in a stable order. Archive names are relative to each input's parent, so
/// `baler c out.tar dir` stores `dir/...`; `.` stores the contents without a prefix.
pub(crate) fn gather(
    inputs: &[PathBuf],
    exclude: &[PathBuf],
    hardlinks: bool,
    warnings: &mut Vec<String>,
    emit: &mut dyn FnMut(SourceEntry) -> Result<()>,
) -> Result<()> {
    gather_meta(
        inputs,
        exclude,
        hardlinks,
        MetaOptions::none(),
        warnings,
        emit,
    )
}

/// [`gather`], also recording the metadata `record` asks for.
pub(crate) fn gather_meta(
    inputs: &[PathBuf],
    exclude: &[PathBuf],
    hardlinks: bool,
    record: MetaOptions,
    warnings: &mut Vec<String>,
    emit: &mut dyn FnMut(SourceEntry) -> Result<()>,
) -> Result<()> {
    let mut seen_inodes: HashMap<(u64, u64), ArchivePath> = HashMap::new();
    // `__MACOSX/` folders already emitted for `AppleDouble` files.
    let mut sidecar_dirs: HashSet<ArchivePath> = HashSet::new();
    for input in inputs {
        let (root, base) = if let Some(leaf) = input.file_name() {
            let parent = input
                .parent()
                .filter(|p| !p.as_os_str().is_empty())
                .unwrap_or(Path::new("."));
            let parent = fs::canonicalize(parent)?;
            (parent.join(leaf), parent)
        } else {
            let root = fs::canonicalize(input)?;
            (root.clone(), root)
        };
        for item in WalkDir::new(&root).follow_links(false).sort_by_file_name() {
            let item = item.map_err(|e| Error::Io(e.into()))?;
            let path = item.path();
            if exclude.iter().any(|x| x == path) {
                continue;
            }
            let rel = path.strip_prefix(&base).expect("walk stays under its base");
            if rel.as_os_str().is_empty() {
                continue;
            }
            let meta = item.metadata().map_err(|e| Error::Io(e.into()))?;
            let archive_path = ArchivePath::from_fs(rel)?;
            let mut entry = Entry::new(archive_path.clone(), EntryKind::Special);
            entry.mode = mode(&meta);
            entry.mtime = meta.modified().ok();
            let mut data = Data::None;
            let ft = meta.file_type();
            if ft.is_dir() {
                entry.kind = EntryKind::Dir;
            } else if ft.is_symlink() {
                let target = fs::read_link(path)?;
                let target = target.to_str().ok_or_else(|| {
                    Error::Unsupported(format!("non-UTF-8 link target in `{}`", path.display()))
                })?;
                entry.kind = EntryKind::Symlink(target.to_owned());
            } else if ft.is_file() {
                match hardlinks.then(|| inode(&meta)).flatten() {
                    Some(key) if seen_inodes.contains_key(&key) => {
                        entry.kind = EntryKind::Hardlink(seen_inodes[&key].clone());
                    }
                    key => {
                        if let Some(key) = key {
                            seen_inodes.insert(key, archive_path);
                        }
                        entry.kind = EntryKind::File;
                        entry.size = meta.len();
                        data = Data::Path(path.to_owned());
                    }
                }
            } else {
                warnings.push(format!("skipping special file `{}`", path.display()));
                continue;
            }
            let sidecar = (record.apple_double && !matches!(entry.kind, EntryKind::Symlink(_)))
                .then(|| platform::meta::apple_double(path, warnings))
                .flatten()
                .map(|bytes| (appledouble::sidecar(&entry.path), bytes));
            let record = MetaOptions {
                apple_double: false,
                ..record
            };
            if record.any() {
                platform::meta::collect(path, &meta, &mut entry, record, warnings);
            }
            let mtime = entry.mtime;
            emit(SourceEntry { entry, data })?;
            if let Some((name, bytes)) = sidecar {
                emit_sidecar(&name, bytes, mtime, &mut sidecar_dirs, emit)?;
            }
        }
    }
    Ok(())
}

/// Emits an `AppleDouble` file and the `__MACOSX/` folders above it not emitted yet.
fn emit_sidecar(
    name: &ArchivePath,
    bytes: Vec<u8>,
    mtime: Option<std::time::SystemTime>,
    made: &mut HashSet<ArchivePath>,
    emit: &mut dyn FnMut(SourceEntry) -> Result<()>,
) -> Result<()> {
    let mut dirs = Vec::new();
    let mut at = name.parent();
    while let Some(dir) = at {
        if made.contains(&dir) {
            break;
        }
        at = dir.parent();
        dirs.push(dir);
    }
    for dir in dirs.into_iter().rev() {
        made.insert(dir.clone());
        let mut entry = Entry::new(dir, EntryKind::Dir);
        entry.mode = Some(0o755);
        entry.mtime = mtime;
        emit(SourceEntry {
            entry,
            data: Data::None,
        })?;
    }
    let mut entry = Entry::file(name.clone(), bytes.len() as u64);
    entry.mode = Some(0o644);
    entry.mtime = mtime;
    emit(SourceEntry {
        entry,
        data: Data::Bytes(bytes.into()),
    })
}

/// `archive.7z` → `archive.7z.003` for volume 3.
#[must_use]
pub fn volume_path(output: &Path, n: u32) -> PathBuf {
    let mut name = output.as_os_str().to_owned();
    name.push(format!(".{n:03}"));
    PathBuf::from(name)
}

/// `archive.zip` → `archive.z03` for volume 3 of a split zip (the last volume keeps the
/// `.zip` name).
#[must_use]
pub fn zip_volume_path(output: &Path, n: u32) -> PathBuf {
    output.with_extension(format!("z{n:02}"))
}

/// Rewrites the finished zip at `partial` as an Info-ZIP split set: `name.z01`,
/// `name.z02` ... and `name.zip` last, offsets counted per volume as `zip -s` writes them.
/// An archive that fits one volume stays a plain zip. Returns the files in order.
fn split_zip(partial: &Path, output: &Path, size: u64, overwrite: bool) -> Result<Vec<PathBuf>> {
    if fs::metadata(partial)?.len() <= size {
        if !overwrite && fs::symlink_metadata(output).is_ok() {
            return Err(Error::Exists(output.to_owned()));
        }
        fs::rename(partial, output)?;
        return Ok(vec![output.to_owned()]);
    }
    let dir = partial.parent().unwrap_or(Path::new("."));
    let mut temps = Vec::new();
    let mut source = io::BufReader::with_capacity(BUF_SIZE, File::open(partial)?);
    let count = baler_format_zip::split_volumes(&mut source, size, |_| {
        let temp = tempfile::Builder::new()
            .prefix(".baler-volume.")
            .tempfile_in(dir)?;
        let file = temp.reopen()?;
        temps.push(temp);
        Ok(file)
    })?;
    debug_assert_eq!(count as usize, temps.len());
    let targets: Vec<PathBuf> = (1..count)
        .map(|n| zip_volume_path(output, n))
        .chain([output.to_owned()])
        .collect();
    if !overwrite && let Some(t) = targets.iter().find(|t| fs::symlink_metadata(t).is_ok()) {
        return Err(Error::Exists(t.clone()));
    }
    let mut placed: Vec<PathBuf> = Vec::new();
    // Volumes get the permissions a plain archive would (temp files start private).
    let permissions = fs::metadata(partial)?.permissions();
    let result = (|| {
        for (temp, target) in temps.into_iter().zip(&targets) {
            temp.as_file().set_permissions(permissions.clone())?;
            temp.as_file().sync_all()?;
            temp.persist(target).map_err(|e| Error::Io(e.error))?;
            placed.push(target.clone());
        }
        fs::remove_file(partial)?;
        Ok(())
    })();
    if let Err(e) = result {
        for path in placed {
            let _ = fs::remove_file(path);
        }
        return Err(e);
    }
    Ok(targets)
}

/// Cuts the finished archive at `partial` into volumes `output.001`, `.002` ...: the tail
/// volumes are copied out, then the file itself, cut short, becomes the first. Returns how
/// many there are. On failure the volumes written so far are removed.
fn split_volumes(partial: &Path, output: &Path, size: u64, overwrite: bool) -> Result<u32> {
    let len = fs::metadata(partial)?.len();
    let count = u32::try_from(len.div_ceil(size).max(1))
        .ok()
        .filter(|&n| n <= 999)
        .ok_or_else(|| Error::Invalid("the volume size is too small for this archive".into()))?;
    let dir = partial.parent().unwrap_or(Path::new("."));
    // Only volumes this call put in place are ever removed again.
    let mut placed: Vec<PathBuf> = Vec::new();
    let result = (|| {
        let mut source = File::open(partial)?;
        let mut temps = Vec::new();
        for n in 2..=count {
            let target = volume_path(output, n);
            if !overwrite && fs::symlink_metadata(&target).is_ok() {
                return Err(Error::Exists(target));
            }
            let temp = tempfile::Builder::new()
                .prefix(".baler-volume.")
                .tempfile_in(dir)?;
            source.seek(SeekFrom::Start(u64::from(n - 1) * size))?;
            let mut out = BufWriter::with_capacity(BUF_SIZE, temp.as_file());
            io::copy(&mut (&mut source).take(size), &mut out)?;
            out.flush()?;
            drop(out);
            temps.push((temp, target));
        }
        File::options()
            .write(true)
            .open(partial)?
            .set_len(size.min(len))?;
        for (temp, target) in temps {
            temp.persist(&target).map_err(|e| Error::Io(e.error))?;
            placed.push(target);
        }
        fs::rename(partial, volume_path(output, 1))?;
        Ok(count)
    })();
    if result.is_err() {
        for path in placed {
            let _ = fs::remove_file(path);
        }
    }
    result
}

fn write_batched(
    mut writer: Box<dyn ArchiveWriter + '_>,
    batches: impl Iterator<Item = Vec<SourceEntry>>,
    progress: &dyn Progress,
) -> Result<()> {
    for batch in batches {
        writer.add_all(&batch, progress)?;
    }
    writer.flush_pending(progress)?;
    writer.finish()
}

#[cfg(unix)]
#[allow(clippy::unnecessary_wraps)] // matches the non-unix signature
fn mode(meta: &fs::Metadata) -> Option<u32> {
    use std::os::unix::fs::PermissionsExt;
    Some(meta.permissions().mode() & 0o7777)
}

#[cfg(not(unix))]
fn mode(meta: &fs::Metadata) -> Option<u32> {
    meta.permissions().readonly().then_some(0o444)
}

#[cfg(unix)]
fn inode(meta: &fs::Metadata) -> Option<(u64, u64)> {
    use std::os::unix::fs::MetadataExt;
    (meta.nlink() > 1).then(|| (meta.dev(), meta.ino()))
}

#[cfg(not(unix))]
fn inode(_meta: &fs::Metadata) -> Option<(u64, u64)> {
    None
}
