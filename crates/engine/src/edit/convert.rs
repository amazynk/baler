//! Converting an archive to another format. Tar to tar under any compression streams the
//! records through verbatim and only swaps the codecs; anything else is decoded entry by
//! entry into the new format's writer, with large files spilled next to the output.

use std::{
    fs::{self, File},
    io::{self, BufWriter, Read, Write},
    path::{Path, PathBuf},
    sync::{
        Arc, Mutex,
        atomic::{AtomicU64, Ordering::Relaxed},
    },
};

use baler_core::{
    ArchivePath, ArchiveWriter, Data, Entry, EntryKind, Error, Format, NoProgress, Progress,
    Result, SourceEntry,
    io::{BUF_SIZE, Blob},
};
use baler_format_sevenz::SevenZOut;
use baler_format_tar::TarWriter;
use baler_format_zip::ZipOut;
use tempfile::{NamedTempFile, TempDir};

use super::{BATCH_BYTES, BATCH_ENTRIES, Ctx, Edited, guard, plan::Plan as EditPlan};
use crate::{
    CreateOptions, Created, Engine, Nested,
    create::{Plan, check_password, plan},
    walk::Handler,
};

/// Decoded files up to this size are buffered in memory on their way to the writer.
const IN_MEMORY: u64 = 1 << 20;

impl Engine {
    /// Converts `input` (any readable archive) into a new archive at `output`, whose format
    /// follows its name unless `opts.layers` says otherwise. Like `create`, the output appears
    /// only once complete.
    pub fn convert(
        &self,
        input: &Path,
        output: &Path,
        opts: &CreateOptions,
        progress: &Arc<dyn Progress>,
    ) -> Result<Created> {
        self.cancel
            .outcome(self.convert_inner(input, output, opts, progress))
    }

    fn convert_inner(
        &self,
        input: &Path,
        output: &Path,
        opts: &CreateOptions,
        progress: &Arc<dyn Progress>,
    ) -> Result<Created> {
        let name = output
            .file_name()
            .and_then(|n| n.to_str())
            .ok_or_else(|| Error::Invalid(format!("bad output name `{}`", output.display())))?;
        let layers = opts
            .layers
            .clone()
            .unwrap_or_else(|| Format::from_file_name(name));
        let plan = plan(&layers, name)?;
        check_password(opts.password.as_deref(), &plan)?;
        if opts.volume_size.is_some() {
            return Err(Error::Unsupported(
                "splitting converted archives into volumes".into(),
            ));
        }
        let Plan::Container(container, codecs) = plan else {
            return Err(Error::Invalid(
                "converting needs an archive format for the output (.zip, .7z, .tar.zst ...)"
                    .into(),
            ));
        };
        if container != Format::Tar && !codecs.is_empty() {
            return Err(Error::Unsupported(format!(
                "converting to compressed {container}"
            )));
        }
        if !opts.overwrite && fs::symlink_metadata(output).is_ok() {
            return Err(Error::Exists(output.to_owned()));
        }
        let dir = output
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or(Path::new("."));
        let temp = new_output(dir, name)?;
        let ctx = Ctx {
            engine: self,
            level: opts.level,
            progress,
            scratch: dir,
        };
        let blob = Blob::from_file(File::open(input)?)?;
        let (entries, warnings) = if container == Format::Tar
            && self.open(&blob, None, 0)?.layers.first() == Some(&Format::Tar)
        {
            progress.set_total(blob.len());
            let mut edited = Edited::default();
            let empty = EditPlan::new(Vec::new())?;
            self.rewrite_stream(
                &blob,
                empty,
                temp.reopen()?,
                Some(codecs),
                &ctx,
                &mut edited,
            )?;
            (edited.copied, edited.warnings)
        } else {
            let password = opts.password.as_deref();
            self.convert_entries(input, &temp, (container, codecs), password, &ctx)?
        };
        self.cancel.check()?;
        temp.as_file().sync_all()?;
        if opts.overwrite {
            temp.persist(output).map_err(|e| Error::Io(e.error))?;
        } else {
            temp.persist_noclobber(output)
                .map_err(|e| Error::Io(e.error))?;
        }
        Ok(Created {
            path: output.to_owned(),
            volumes: 1,
            layers,
            entries,
            bytes_in: blob.len(),
            bytes_out: fs::metadata(output)?.len(),
            warnings,
            files: vec![output.to_owned()],
            recovery: None,
        })
    }

    /// Decodes every entry of `input` into a writer for `container`.
    fn convert_entries(
        &self,
        input: &Path,
        temp: &NamedTempFile,
        (container, codecs): (Format, &[Format]),
        password: Option<&[u8]>,
        ctx: &Ctx<'_>,
    ) -> Result<(u64, Vec<String>)> {
        // Nested archives are converted as the files they are.
        let engine = Engine {
            nested: Nested {
                recurse: false,
                ..self.nested
            },
            ..self.clone()
        };
        let (opened, mount) = engine.open_path(input, Some(ctx.progress))?;
        let spill = TempDir::new_in(ctx.scratch)?;
        let out = || -> Result<_> { Ok(guard(temp.reopen()?, ctx)) };
        let writer: Box<dyn ArchiveWriter + '_> = match container {
            Format::Zip => Box::new(
                ZipOut::new(
                    BufWriter::with_capacity(BUF_SIZE, out()?),
                    ctx.level,
                    self.threads,
                )
                .with_password(password),
            ),
            Format::SevenZ => Box::new(SevenZOut::with_password(
                BufWriter::with_capacity(BUF_SIZE, out()?),
                ctx.level,
                self.threads,
                password,
            )?),
            _ => Box::new(TarWriter::new(
                self.edit_encoders(temp.reopen()?, codecs, ctx)?,
                self.threads,
            )),
        };
        let feed = Feed {
            writer: Mutex::new(writer),
            batch: Mutex::default(),
            spill: spill.path(),
            // 7z reads its inputs only when it compresses a solid block, at the latest in
            // `finish`; the others are done with a batch once it is added.
            keep_spilled: container == Format::SevenZ,
            next: AtomicU64::new(0),
            entries: AtomicU64::new(0),
            warnings: Mutex::default(),
        };
        engine.walk(opened, &mount, &feed)?;
        feed.flush()?;
        feed.writer.into_inner().expect("poisoned").finish()?;
        Ok((
            feed.entries.load(Relaxed),
            feed.warnings.into_inner().expect("poisoned"),
        ))
    }
}

/// A temp file for the output, with the permissions a newly created file would get.
fn new_output(dir: &Path, name: &str) -> Result<NamedTempFile> {
    let prefix = format!(".{name}.");
    let mut builder = tempfile::Builder::new();
    builder.prefix(&prefix).suffix(".baler-partial");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        builder.permissions(fs::Permissions::from_mode(0o666));
    }
    Ok(builder.tempfile_in(dir)?)
}

#[derive(Default)]
struct Batch {
    entries: Vec<SourceEntry>,
    bytes: u64,
}

/// Walk handler that feeds decoded entries to the new archive's writer, in order.
struct Feed<'w> {
    writer: Mutex<Box<dyn ArchiveWriter + 'w>>,
    batch: Mutex<Batch>,
    spill: &'w Path,
    keep_spilled: bool,
    next: AtomicU64,
    entries: AtomicU64,
    warnings: Mutex<Vec<String>>,
}

impl Feed<'_> {
    fn flush(&self) -> Result<()> {
        let batch = std::mem::take(&mut *self.batch.lock().expect("poisoned"));
        if batch.entries.is_empty() {
            return Ok(());
        }
        self.writer
            .lock()
            .expect("poisoned")
            .add_all(&batch.entries, &NoProgress)?;
        if !self.keep_spilled {
            for e in &batch.entries {
                if let Data::Path(p) = &e.data {
                    let _ = fs::remove_file(p);
                }
            }
        }
        Ok(())
    }

    /// Buffers a file's contents, spilling to disk past [`IN_MEMORY`]. Sizes are taken from
    /// the data, since plain compressed inputs do not know theirs up front.
    fn load(&self, data: &mut dyn Read) -> Result<(Data, u64)> {
        let mut head = Vec::new();
        data.take(IN_MEMORY + 1).read_to_end(&mut head)?;
        if head.len() as u64 <= IN_MEMORY {
            let len = head.len() as u64;
            return Ok((Data::Bytes(Arc::from(head)), len));
        }
        let path: PathBuf = self.spill.join(self.next.fetch_add(1, Relaxed).to_string());
        let mut file = BufWriter::with_capacity(BUF_SIZE, File::create(&path)?);
        file.write_all(&head)?;
        let len = head.len() as u64 + io::copy(data, &mut file)?;
        file.flush()?;
        Ok((Data::Path(path), len))
    }
}

impl Handler for Feed<'_> {
    fn entry(&self, mut entry: Entry, data: &mut dyn Read) -> Result<()> {
        let data = if entry.kind == EntryKind::File {
            let (data, len) = self.load(data)?;
            entry.size = len;
            data
        } else {
            Data::None
        };
        self.entries.fetch_add(1, Relaxed);
        let full = {
            let mut batch = self.batch.lock().expect("poisoned");
            batch.bytes += entry.size;
            batch.entries.push(SourceEntry { entry, data });
            batch.entries.len() >= BATCH_ENTRIES || batch.bytes >= BATCH_BYTES
        };
        if full {
            self.flush()?;
        }
        Ok(())
    }

    fn ordered(&self) -> bool {
        true
    }

    fn mount(&self, archive: &ArchivePath, _single: bool) -> Result<ArchivePath> {
        Ok(archive.clone())
    }

    fn warn(&self, message: String) {
        self.warnings.lock().expect("poisoned").push(message);
    }
}
