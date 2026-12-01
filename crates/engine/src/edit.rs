//! Editing existing archives: add, delete, rename/move and new folders.
//!
//! The edited archive is written to a temp file next to the original, synced, given the
//! original's permissions, and renamed over it only once complete; on any error or cancel the
//! original stays byte-identical. Each format keeps as much as it can untouched:
//!
//! - zip copies every kept entry's compressed bytes (encrypted ones too); renames rewrite headers;
//! - 7z copies untouched solid blocks packed; blocks that lost an entry are decoded and the
//!   rest compressed again;
//! - tar copies records verbatim. Compressed tars are decoded and compressed again in one
//!   streaming pass, at `EditOptions::level` (the original level is not recorded in the file);
//! - RAR cannot be edited (there is no RAR writer, and RAR's licence forbids creating them).
//!
//! An archive nested in another ([`Location::nested`]) is edited innermost first: it is pulled
//! out to a temp file, edited, and put back in place of the original entry.

mod convert;
mod plan;
mod sevenz;
mod tar;
mod zip;

use std::{
    fs::{self, File},
    io::{self, BufRead, BufReader, BufWriter, Read, Seek, SeekFrom, Write},
    path::{Path, PathBuf},
    sync::Arc,
    time::SystemTime,
};

use baler_core::{
    ArchivePath, ArchiveWriter, Cancel, Data, EncodeOptions, Encoder, Entry, EntryKind, Error,
    Format, Level, Progress, Result, SourceEntry,
    error::ReadOnly,
    format::SNIFF_LEN,
    io::{BUF_SIZE, Blob, ThreadedReader, peek, read_head},
};
use tempfile::NamedTempFile;

use self::plan::{Change, Plan};
use crate::{
    Engine, Location,
    create::gather_meta,
    open::{Content, codec},
    platform::meta::MetaOptions,
};

/// The nested entries still to descend through, with the passwords of each level from here.
type Levels<'a> = (&'a [ArchivePath], &'a [Option<Arc<[u8]>>]);

/// Additions reach the writer in batches of this many entries or bytes, like `create`.
const BATCH_ENTRIES: usize = 1024;
const BATCH_BYTES: u64 = 64 << 20;

/// One change to an archive. Operations apply in order, so later ones see the results of
/// earlier ones (e.g. a rename can move what an `Add` just added).
#[derive(Debug, Clone)]
pub enum EditOp {
    /// Adds files and directories from disk, recursively, into the archive directory `into`
    /// (the root when `None`). Each source keeps its own name, like `create` does.
    Add {
        sources: Vec<PathBuf>,
        into: Option<ArchivePath>,
    },
    /// Removes an entry, or a directory with everything in it.
    Delete(ArchivePath),
    /// Renames or moves an entry, or a directory with everything in it, to `to`.
    Rename { from: ArchivePath, to: ArchivePath },
    /// Creates an empty directory, and entries for its parents that have none; folders
    /// that already exist are left as they are.
    NewFolder(ArchivePath),
    /// Sets the archive comment (`None` removes it). Zip only.
    SetComment(Option<String>),
}

/// Whether [`EditOp::SetComment`] works on an archive with these layers (innermost first):
/// only plain zip stores an archive comment baler can write.
#[must_use]
pub fn can_set_comment(layers: &[Format]) -> bool {
    layers == [Format::Zip]
}

/// What to do when an added entry's path already exists in the archive. A folder added onto
/// a folder always merges; a file and a folder never replace each other.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum Conflict {
    Replace,
    Skip,
    #[default]
    Error,
}

#[derive(Debug, Clone, Default)]
pub struct EditOptions {
    pub conflict: Conflict,
    /// For added files and for data that has to be compressed again.
    pub level: Level,
    /// What to record about added files, as when creating (tar stores it; zip and 7z
    /// ignore it). `apple_double` is not used when editing.
    pub meta: MetaOptions,
}

#[derive(Debug, Default)]
pub struct Edited {
    /// Layers of the edited archive, innermost first.
    pub layers: Vec<Format>,
    /// Entries carried over without recompressing them (zip entries, 7z blocks, tar records).
    pub copied: u64,
    /// Entries kept but decoded and compressed again (7z blocks that lost an entry).
    pub reencoded: u64,
    pub added: u64,
    pub removed: u64,
    /// Kept entries that changed path (included in `copied` or `reencoded`).
    pub renamed: u64,
    pub bytes_out: u64,
    pub warnings: Vec<String>,
}

/// Shared by every level of one edit.
struct Ctx<'a> {
    engine: &'a Engine,
    level: Level,
    progress: &'a Arc<dyn Progress>,
    /// Where temp files go: next to the archive, so the final rename stays on one filesystem.
    scratch: &'a Path,
}

impl Ctx<'_> {
    fn cancel(&self) -> &Cancel {
        &self.engine.cancel
    }

    fn warn(&self, edited: &mut Edited, message: String) {
        self.progress.warn(&message);
        edited.warnings.push(message);
    }
}

impl Engine {
    /// Applies `ops` to `archive` in place (atomically; see the module docs).
    pub fn edit(
        &self,
        archive: &Path,
        ops: &[EditOp],
        options: &EditOptions,
        progress: &Arc<dyn Progress>,
    ) -> Result<Edited> {
        self.edit_at(&Location::new(archive), ops, options, progress)
    }

    /// Applies `ops` to the archive at `location`, rewriting each enclosing archive in turn.
    /// Every level is read (and, if encrypted, written) with [`Engine::password`].
    pub fn edit_at(
        &self,
        location: &Location,
        ops: &[EditOp],
        options: &EditOptions,
        progress: &Arc<dyn Progress>,
    ) -> Result<Edited> {
        self.edit_at_with(location, &[], ops, options, progress)
    }

    /// Like [`Engine::edit_at`], with a password per nesting level, as
    /// [`Engine::open_location_with`] takes them. An encrypted enclosing archive gets the
    /// edited inner archive back encrypted with its own password.
    pub fn edit_at_with(
        &self,
        location: &Location,
        passwords: &[Option<Arc<[u8]>>],
        ops: &[EditOp],
        options: &EditOptions,
        progress: &Arc<dyn Progress>,
    ) -> Result<Edited> {
        self.cancel
            .outcome(self.edit_inner(location, passwords, ops, options, progress))
    }

    fn edit_inner(
        &self,
        location: &Location,
        passwords: &[Option<Arc<[u8]>>],
        ops: &[EditOp],
        options: &EditOptions,
        progress: &Arc<dyn Progress>,
    ) -> Result<Edited> {
        if crate::split::is_split(&location.file)
            || baler_format_arj::volume_paths(&location.file).is_some()
            || baler_format_ace::volume_paths(&location.file).is_some()
            || baler_format_alz::volume_paths(&location.file).is_some()
            || baler_format_egg::volume_paths(&location.file).is_some()
        {
            return Err(Error::ReadOnly(ReadOnly::Split));
        }
        // Edit the real file, so a symlink to the archive stays a symlink.
        let target = fs::canonicalize(&location.file)?;
        let dir = target.parent().unwrap_or(Path::new("/"));
        let name = target
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("archive");
        let meta = fs::metadata(&target)?;
        let temp = tempfile::Builder::new()
            .prefix(&format!(".{name}."))
            .suffix(".baler-edit")
            .tempfile_in(dir)?;
        let mut edited = Edited::default();
        let changes = self.changes(
            ops,
            options,
            &[target.clone(), temp.path().to_owned()],
            &mut edited,
        )?;
        let ctx = Ctx {
            engine: self,
            level: options.level,
            progress,
            scratch: dir,
        };
        let blob = Blob::from_file(File::open(&target)?)?;
        let adding: u64 = changes
            .iter()
            .map(|c| match c {
                Change::Add { entries, .. } => added_bytes(entries),
                _ => 0,
            })
            .sum();
        progress.set_total(blob.len() + adding);
        self.rewrite(
            &blob,
            (&location.nested, passwords),
            changes,
            temp.as_file().try_clone()?,
            &ctx,
            &mut edited,
        )?;
        self.cancel.check()?;
        temp.as_file().sync_all()?;
        fs::set_permissions(temp.path(), meta.permissions())?;
        keep_owner(temp.as_file(), &meta);
        // Close the original before replacing it: Windows refuses to rename over a file
        // that is still open without delete sharing (other programs may hold it that way).
        drop(blob);
        temp.persist(&target).map_err(|e| Error::Io(e.error))?;
        sync_dir(dir);
        edited.bytes_out = fs::metadata(&target)?.len();
        Ok(edited)
    }

    /// Turns operations into changes, reading additions from disk.
    fn changes(
        &self,
        ops: &[EditOp],
        options: &EditOptions,
        exclude: &[PathBuf],
        edited: &mut Edited,
    ) -> Result<Vec<Change>> {
        ops.iter()
            .map(|op| {
                Ok(match op {
                    EditOp::Delete(path) => Change::Delete(path.clone()),
                    EditOp::SetComment(text) => Change::SetComment(text.clone()),
                    EditOp::Rename { from, to } => Change::Rename {
                        from: from.clone(),
                        to: to.clone(),
                    },
                    EditOp::NewFolder(path) => {
                        // Parents get entries of their own too (folders that exist merge).
                        let now = SystemTime::now();
                        let mut dirs = vec![path.clone()];
                        while let Some(parent) = dirs.last().and_then(ArchivePath::parent) {
                            dirs.push(parent);
                        }
                        let entries = dirs
                            .into_iter()
                            .rev()
                            .map(|dir| {
                                let mut entry = Entry::new(dir, EntryKind::Dir);
                                entry.mode = Some(0o755);
                                entry.mtime = Some(now);
                                SourceEntry {
                                    entry,
                                    data: Data::None,
                                }
                            })
                            .collect();
                        Change::Add {
                            entries,
                            conflict: options.conflict,
                        }
                    }
                    EditOp::Add { sources, into } => {
                        let mut entries = Vec::new();
                        // Hard-linked files are added as separate copies.
                        let record = MetaOptions {
                            apple_double: false,
                            ..options.meta
                        };
                        gather_meta(
                            sources,
                            exclude,
                            false,
                            record,
                            &mut edited.warnings,
                            &mut |mut e| {
                                self.cancel.check()?;
                                if let Some(dir) = into {
                                    e.entry.path = dir.join(&e.entry.path);
                                }
                                entries.push(e);
                                Ok(())
                            },
                        )?;
                        Change::Add {
                            entries,
                            conflict: options.conflict,
                        }
                    }
                })
            })
            .collect()
    }

    /// Writes the edited form of `blob` to `out`, descending through `inner` first. Each
    /// level is handled by an engine with that level's password (the first of `passwords`;
    /// the rest go to the levels below).
    fn rewrite(
        &self,
        blob: &Blob,
        (inner, passwords): Levels<'_>,
        changes: Vec<Change>,
        out: File,
        ctx: &Ctx<'_>,
        edited: &mut Edited,
    ) -> Result<()> {
        let engine = self.at_level(passwords, 0);
        let ctx = &Ctx {
            engine: &engine,
            level: ctx.level,
            progress: ctx.progress,
            scratch: ctx.scratch,
        };
        let below = passwords.get(1..).unwrap_or_default();
        let Some((first, rest)) = inner.split_first() else {
            return engine.rewrite_archive(blob, Plan::new(changes)?, out, ctx, edited);
        };
        let (original, extracted) = engine.extract_entry(blob, first, ctx.scratch)?;
        let replaced = NamedTempFile::new_in(ctx.scratch)?;
        {
            let inner_blob = Blob::from_file(extracted.reopen()?)?;
            self.rewrite(
                &inner_blob,
                (rest, below),
                changes,
                replaced.reopen()?,
                ctx,
                edited,
            )?;
        }
        drop(extracted);
        let mut entry = Entry::file(first.clone(), replaced.as_file().metadata()?.len());
        entry.mode = original.mode;
        entry.mtime = Some(SystemTime::now());
        let put = Change::Add {
            entries: vec![SourceEntry {
                entry,
                data: Data::Path(replaced.path().to_owned()),
            }],
            conflict: Conflict::Replace,
        };
        // The enclosing archive's own counts are not reported; only the inner edit's are.
        let layers = std::mem::take(&mut edited.layers);
        let mut outer = Edited::default();
        engine.rewrite_archive(blob, Plan::new(vec![put])?, out, ctx, &mut outer)?;
        edited.layers = layers;
        edited.warnings.append(&mut outer.warnings);
        Ok(())
    }

    /// Copies entry `path` of the archive in `blob` into a temp file.
    fn extract_entry(
        &self,
        blob: &Blob,
        path: &ArchivePath,
        scratch: &Path,
    ) -> Result<(Entry, NamedTempFile)> {
        let mut file = NamedTempFile::new_in(scratch)?;
        let mut found = None;
        let mut take = |entry: Entry, data: &mut dyn Read| -> Result<()> {
            if found.is_none() && entry.path == *path && entry.is_file() {
                io::copy(
                    data,
                    &mut BufWriter::with_capacity(BUF_SIZE, file.as_file_mut()),
                )?;
                found = Some(entry);
            }
            Ok(())
        };
        match self.open(blob, None, 0)?.content {
            Content::Indexed(index) => {
                let mut cursor = index.cursor()?;
                for i in 0..index.len() {
                    if index.entry(i)?.path == *path {
                        cursor.visit(i, &mut take)?;
                        break;
                    }
                }
            }
            Content::Stream(stream) => stream.visit(&mut take)?,
            Content::Single(..) => {
                return Err(Error::Invalid("compressed data is not an archive".into()));
            }
        }
        let entry =
            found.ok_or_else(|| Error::Invalid(format!("no file `{path}` in the archive")))?;
        Ok((entry, file))
    }

    fn rewrite_archive(
        &self,
        blob: &Blob,
        plan: Plan,
        out: File,
        ctx: &Ctx<'_>,
        edited: &mut Edited,
    ) -> Result<()> {
        let format = Format::sniff(&read_head(&mut blob.reader(), SNIFF_LEN)?);
        if plan.comment().is_some()
            && let Some(f) = format.filter(|f| *f != Format::Zip)
        {
            // 7z has no archive comment field; RAR has one, but baler does not write RAR.
            let why = match f {
                Format::SevenZ => "the 7z format has no archive comment",
                Format::Rar => "baler cannot write RAR archives (convert to zip to keep a comment)",
                _ => "only zip archive comments can be set",
            };
            return Err(Error::Invalid(format!(
                "cannot set the comment of a {f} archive: {why}"
            )));
        }
        match format {
            Some(Format::Zip) => {
                edited.layers = vec![Format::Zip];
                zip::rewrite(blob, plan, guard(out, ctx), ctx, edited)
            }
            Some(Format::SevenZ) => {
                edited.layers = vec![Format::SevenZ];
                sevenz::rewrite(blob, plan, guard(out, ctx), ctx, edited)
            }
            Some(Format::Rar) => Err(rar_unsupported()),
            Some(f) if f == Format::Tar || codec(f).is_some() => {
                self.rewrite_stream(blob, plan, out, None, ctx, edited)
            }
            Some(f) => Err(Error::ReadOnly(ReadOnly::Format(f.to_string()))),
            None => Err(Error::UnknownFormat),
        }
    }

    /// Tar under any number of compression layers: decoded and encoded again in one pass,
    /// with the same codecs unless `recodec` (innermost first) replaces them.
    fn rewrite_stream(
        &self,
        blob: &Blob,
        plan: Plan,
        out: File,
        recodec: Option<&[Format]>,
        ctx: &Ctx<'_>,
        edited: &mut Edited,
    ) -> Result<()> {
        let input = blob
            .reader()
            .with_progress(Arc::clone(ctx.progress))
            .with_cancel(self.cancel.clone());
        let mut stream: Box<dyn BufRead + Send> =
            Box::new(BufReader::with_capacity(BUF_SIZE, input));
        // Outermost first while peeling.
        let mut peeled: Vec<Format> = Vec::new();
        loop {
            let (head, rest) = peek(stream, SNIFF_LEN)?;
            stream = rest;
            let codecs: Vec<Format> = peeled.iter().rev().copied().collect();
            match Format::sniff(&head) {
                Some(Format::Tar) => {
                    let codecs = recodec.unwrap_or(&codecs);
                    edited.layers = [Format::Tar]
                        .into_iter()
                        .chain(codecs.iter().copied())
                        .collect();
                    let input: Box<dyn Read + Send> =
                        if !peeled.is_empty() && self.threads.get() > 1 {
                            Box::new(ThreadedReader::spawn(stream, BUF_SIZE, 4))
                        } else {
                            stream
                        };
                    let encoder = self.edit_encoders(out, codecs, ctx)?;
                    return tar::rewrite(input, plan, encoder, ctx, edited);
                }
                Some(f) if f.is_compression() && codec(f).is_some() => {
                    if peeled.len() >= self.nested.max_depth {
                        return Err(Error::Invalid(format!(
                            "more than {} stacked layers",
                            self.nested.max_depth
                        )));
                    }
                    let decoder = codec(f)
                        .expect("checked above")
                        .parallel_decoder(stream, self.threads)?;
                    peeled.push(f);
                    stream = Box::new(BufReader::with_capacity(BUF_SIZE, decoder));
                }
                // A seekable container under compression: decode aside, edit, compress again.
                Some(Format::Zip | Format::SevenZ) if !peeled.is_empty() => {
                    let mut decoded = tempfile::tempfile_in(ctx.scratch)?;
                    io::copy(
                        &mut stream,
                        &mut BufWriter::with_capacity(BUF_SIZE, &mut decoded),
                    )?;
                    let mut edited_plain = tempfile::tempfile_in(ctx.scratch)?;
                    let decoded = Blob::from_file(decoded)?;
                    self.rewrite_archive(&decoded, plan, edited_plain.try_clone()?, ctx, edited)?;
                    edited.layers.extend(codecs.iter().copied());
                    edited_plain.seek(SeekFrom::Start(0))?;
                    let mut encoder = self.edit_encoders(out, &codecs, ctx)?;
                    io::copy(&mut edited_plain, &mut encoder)?;
                    encoder.finish()?;
                    return Ok(());
                }
                Some(Format::Rar) => return Err(rar_unsupported()),
                _ if !peeled.is_empty() => {
                    return Err(Error::Invalid(
                        "this is a compressed file, not an archive; there is nothing to edit"
                            .into(),
                    ));
                }
                _ => return Err(Error::UnknownFormat),
            }
        }
    }

    /// `out <- outermost codec <- ... <- innermost codec`, failing writes once cancelled.
    fn edit_encoders(
        &self,
        out: File,
        codecs: &[Format],
        ctx: &Ctx<'_>,
    ) -> Result<Box<dyn Encoder>> {
        let opts = EncodeOptions {
            level: ctx.level,
            threads: self.threads,
        };
        let mut encoder: Box<dyn Encoder> =
            Box::new(BufWriter::with_capacity(BUF_SIZE, guard(out, ctx)));
        for format in codecs.iter().rev() {
            let codec =
                codec(*format).ok_or_else(|| Error::Unsupported(format!("writing {format}")))?;
            encoder = codec.encoder(encoder, &opts)?;
        }
        Ok(encoder)
    }
}

/// Feeds additions to a writer in bounded batches, checking for cancellation in between.
fn add_all(
    writer: &mut dyn ArchiveWriter,
    additions: &[SourceEntry],
    ctx: &Ctx<'_>,
    edited: &mut Edited,
) -> Result<()> {
    let mut start = 0;
    while start < additions.len() {
        ctx.cancel().check()?;
        let mut end = start;
        let mut bytes = 0;
        while end < additions.len() && end - start < BATCH_ENTRIES && bytes < BATCH_BYTES {
            bytes += additions[end].entry.size;
            end += 1;
        }
        writer.add_all(&additions[start..end], &**ctx.progress)?;
        start = end;
    }
    writer.flush_pending(&**ctx.progress)?;
    edited.added += additions.len() as u64;
    Ok(())
}

/// Bytes of added files, for progress totals.
fn added_bytes(additions: &[SourceEntry]) -> u64 {
    additions
        .iter()
        .filter(|s| s.entry.is_file())
        .map(|s| s.entry.size)
        .sum()
}

fn rar_unsupported() -> Error {
    Error::ReadOnly(ReadOnly::Rar)
}

/// A file whose writes fail once the edit is cancelled.
struct Guarded {
    file: File,
    cancel: Cancel,
}

fn guard(file: File, ctx: &Ctx<'_>) -> Guarded {
    Guarded {
        file,
        cancel: ctx.cancel().clone(),
    }
}

impl Write for Guarded {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.cancel.check()?;
        self.file.write(buf)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.file.flush()
    }
}

impl Seek for Guarded {
    fn seek(&mut self, pos: SeekFrom) -> io::Result<u64> {
        self.file.seek(pos)
    }
}

#[cfg(unix)]
fn keep_owner(file: &File, meta: &fs::Metadata) {
    use std::os::unix::fs::MetadataExt;
    // Only possible when we own the file or are privileged; otherwise we become the owner.
    let _ = std::os::unix::fs::fchown(file, Some(meta.uid()), Some(meta.gid()));
}

#[cfg(not(unix))]
fn keep_owner(_file: &File, _meta: &fs::Metadata) {}

/// Makes the rename durable.
fn sync_dir(dir: &Path) {
    #[cfg(unix)]
    if let Ok(d) = File::open(dir) {
        let _ = d.sync_all();
    }
    #[cfg(not(unix))]
    let _ = dir;
}
