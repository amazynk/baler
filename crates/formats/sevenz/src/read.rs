use std::{
    borrow::Cow,
    collections::HashMap,
    io::{self, Read},
    num::NonZeroUsize,
    ops::Range,
    sync::{Arc, OnceLock},
};

use baler_core::{
    ArchivePath, Entry, EntryDetails, EntryKind, Error, IndexedArchive, IndexedCursor, Result,
    Visitor, io::BlobReader,
};
use sevenz_rust2::{Archive, ArchiveEntry, BlockDecoder, EncoderMethod, Password};

use crate::{ATTR_DIRECTORY, S_IFDIR, S_IFLNK, S_IFMT, UNIX_EXTENSION};

/// Symlink targets are stored as contents and capped at this size.
const MAX_LINK: u64 = 64 << 10;

pub struct SevenZIndex {
    pub(crate) archive: Archive,
    pub(crate) source: BlobReader,
    password: Password,
    runs: Vec<Range<usize>>,
    /// Block of each run, `None` for entries without data outside any block.
    pub(crate) run_blocks: Vec<Option<usize>>,
    /// Threads for multi-threaded LZMA2 inside one block.
    block_threads: u32,
    /// Per block: its compression methods for display, and whether it is encrypted.
    methods: Vec<(Cow<'static, str>, bool)>,
    links: OnceLock<std::result::Result<Arc<HashMap<usize, String>>, String>>,
}

impl SevenZIndex {
    pub fn open(
        source: BlobReader,
        password: Option<&[u8]>,
        threads: NonZeroUsize,
    ) -> Result<Self> {
        let password = password.map_or_else(Password::empty, |p| {
            Password::new(&String::from_utf8_lossy(p))
        });
        let archive = Archive::read(&mut source.clone(), &password).map_err(sz_err)?;
        let (mut runs, mut run_blocks) = (Vec::new(), Vec::new());
        let mut next = 0;
        let mut scratch = source.clone();
        for block in 0..archive.blocks.len() {
            let Some(&start) = archive.stream_map.block_first_file_index.get(block) else {
                break;
            };
            let len = BlockDecoder::new(1, block, &archive, &password, &mut scratch).entry_count();
            if len == 0 {
                continue;
            }
            if start < next || start + len > archive.files.len() {
                return Err(Error::corrupt("7z", "overlapping blocks"));
            }
            if start > next {
                runs.push(next..start);
                run_blocks.push(None);
            }
            runs.push(start..start + len);
            run_blocks.push(Some(block));
            next = start + len;
        }
        if next < archive.files.len() {
            runs.push(next..archive.files.len());
            run_blocks.push(None);
        }
        let blocks = run_blocks.iter().flatten().count().max(1);
        let block_threads = (threads.get() / blocks.min(threads.get())).max(1) as u32;
        let methods = archive.blocks.iter().map(block_methods).collect();
        Ok(Self {
            archive,
            source,
            password,
            runs,
            run_blocks,
            block_threads,
            methods,
            links: OnceLock::new(),
        })
    }

    pub(crate) fn block_encrypted(&self, block: usize) -> bool {
        self.methods.get(block).is_some_and(|(_, aes)| *aes)
    }

    pub(crate) fn cursor_impl(&self) -> SevenZCursor<'_> {
        SevenZCursor {
            index: self,
            source: self.source.clone(),
        }
    }

    fn run_of(&self, index: usize) -> usize {
        self.runs.partition_point(|r| r.end <= index)
    }

    fn links(&self) -> Result<Arc<HashMap<usize, String>>> {
        let links = self.links.get_or_init(|| {
            let mut found = HashMap::new();
            let mut cursor = self.cursor_impl();
            for (run, range) in self.runs.iter().enumerate() {
                let has_link = range
                    .clone()
                    .any(|i| matches!(kind(&self.archive.files[i]), EntryKind::Symlink(_)));
                if !has_link {
                    continue;
                }
                cursor
                    .visit_run_at(run, &mut |i, e, _| {
                        if let EntryKind::Symlink(target) = e.kind {
                            found.insert(i, target);
                        }
                        Ok(())
                    })
                    .map_err(|e| e.to_string())?;
            }
            Ok(Arc::new(found))
        });
        links
            .clone()
            .map_err(|e| Error::corrupt("7z", format!("reading link targets: {e}")))
    }
}

impl IndexedArchive for SevenZIndex {
    fn len(&self) -> usize {
        self.archive.files.len()
    }

    fn entry(&self, index: usize) -> Result<Entry> {
        let file = self
            .archive
            .files
            .get(index)
            .ok_or_else(|| Error::Invalid(format!("no 7z entry {index}")))?;
        let mut entry = metadata(file)?;
        if let EntryKind::Symlink(_) = entry.kind {
            let target = self.links()?.get(&index).cloned().unwrap_or_default();
            entry.kind = EntryKind::Symlink(target);
        }
        Ok(entry)
    }

    fn name_error(&self, index: usize) -> Option<Error> {
        // Unlike `entry`, never decodes symlink targets.
        metadata(self.archive.files.get(index)?)
            .err()
            .filter(Error::is_unsafe_name)
    }

    fn details(&self, index: usize) -> EntryDetails {
        let Some(file) = self.archive.files.get(index) else {
            return EntryDetails::default();
        };
        // Packed sizes are per block, so only meaningful for an entry alone in its block.
        let run = self.run_of(index);
        let alone = self.runs.get(run).is_some_and(|r| r.len() == 1)
            && self.run_blocks.get(run).copied().flatten().is_some();
        let renamed = ArchivePath::new(&file.name)
            .map_or(true, |p| p.as_str() != file.name.trim_end_matches('/'));
        let block = self
            .archive
            .stream_map
            .file_block_index
            .get(index)
            .copied()
            .flatten()
            .filter(|_| file.has_stream)
            .and_then(|b| self.methods.get(b));
        let encrypted = block.is_some_and(|(_, aes)| *aes);
        EntryDetails {
            packed: alone.then_some(file.compressed_size),
            crc32: file.has_crc.then_some(file.crc as u32),
            encrypted,
            method: block.map(|(m, _)| m.clone()),
            encryption: encrypted.then_some("AES-256"),
            raw_name: renamed.then(|| file.name.clone()),
        }
    }

    fn cursor(&self) -> Result<Box<dyn IndexedCursor + '_>> {
        Ok(Box::new(self.cursor_impl()))
    }

    fn runs(&self) -> Option<Vec<Range<usize>>> {
        Some(self.runs.clone())
    }
}

impl std::fmt::Debug for SevenZIndex {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SevenZIndex")
            .field("entries", &self.archive.files.len())
            .field("blocks", &self.archive.blocks.len())
            .finish_non_exhaustive()
    }
}

pub(crate) struct SevenZCursor<'a> {
    index: &'a SevenZIndex,
    source: BlobReader,
}

pub(crate) type IndexedVisitor<'v> = dyn FnMut(usize, Entry, &mut dyn Read) -> Result<()> + 'v;

impl SevenZCursor<'_> {
    /// Decodes run `run` once, passing every entry with its index.
    pub(crate) fn visit_run_at(
        &mut self,
        run: usize,
        visitor: &mut IndexedVisitor<'_>,
    ) -> Result<()> {
        let index = self.index;
        let range = index.runs[run].clone();
        let Some(block) = index.run_blocks[run] else {
            for i in range {
                match metadata(&index.archive.files[i]) {
                    Ok(entry) => visitor(i, entry, &mut io::empty())?,
                    // Unsafe names are skipped; readers find them through `entry`.
                    Err(e) if e.is_unsafe_name() => {}
                    Err(e) => return Err(e),
                }
            }
            return Ok(());
        };
        // Decoding errors in an encrypted block usually mean a wrong password.
        let encrypted = index.block_encrypted(block) && !index.password.is_empty();
        let decoder = BlockDecoder::new(
            index.block_threads,
            block,
            &index.archive,
            &index.password,
            &mut self.source,
        );
        let mut i = range.start;
        let mut failure = None;
        let result = decoder.for_each_entries(&mut |file: &ArchiveEntry, reader: &mut dyn Read| {
            let at = i;
            i += 1;
            let outcome = match metadata(file) {
                // Unsafe names are skipped (their data still decoded and checked); readers
                // find them through `entry`.
                Err(e) if e.is_unsafe_name() => io::copy(reader, &mut io::sink())
                    .map(drop)
                    .map_err(Error::from),
                entry => entry.and_then(|mut entry| {
                    if let EntryKind::Symlink(_) = entry.kind {
                        let mut target = String::new();
                        reader.take(MAX_LINK).read_to_string(&mut target)?;
                        entry.kind = EntryKind::Symlink(target);
                        entry.size = 0;
                        visitor(at, entry, &mut io::empty())
                    } else if encrypted {
                        visitor(at, entry, &mut PasswordHint(reader))
                    } else {
                        visitor(at, entry, reader)
                    }
                }),
            };
            match outcome {
                Ok(()) => Ok(true),
                Err(e) => {
                    failure = Some(e);
                    Err(sevenz_rust2::Error::Other("visitor failed".into()))
                }
            }
        });
        if let Some(e) = failure {
            return Err(e);
        }
        result.map_err(sz_err)?;
        if i != range.end {
            return Err(Error::corrupt("7z", "block ended early"));
        }
        Ok(())
    }
}

impl IndexedCursor for SevenZCursor<'_> {
    fn visit(&mut self, index: usize, visitor: &mut Visitor<'_>) -> Result<()> {
        let run = self.index.run_of(index);
        if run >= self.index.runs.len() {
            return Err(Error::Invalid(format!("no 7z entry {index}")));
        }
        self.visit_run_at(run, &mut |i, entry, reader| {
            if i == index {
                visitor(entry, reader)
            } else {
                Ok(())
            }
        })
    }

    fn visit_run(&mut self, run: Range<usize>, visitor: &mut Visitor<'_>) -> Result<()> {
        let at = self.index.run_of(run.start);
        if self.index.runs.get(at) != Some(&run) {
            return run.into_iter().try_for_each(|i| self.visit(i, visitor));
        }
        self.visit_run_at(at, &mut |_, entry, reader| visitor(entry, reader))
    }
}

/// Reports read errors from an encrypted block as a wrong password (or damaged data): with
/// AES-CBC, a wrong key decodes to garbage that the decoder or the CRC check rejects.
struct PasswordHint<'r>(&'r mut dyn Read);

impl Read for PasswordHint<'_> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        self.0.read(buf).map_err(|e| {
            if e.get_ref()
                .and_then(|inner| inner.downcast_ref::<Error>())
                .is_some()
            {
                // Ours already, e.g. cancelled.
                e
            } else {
                Error::wrong_password_or_corrupt("this 7z archive").into()
            }
        })
    }
}

/// A block's coders for display (`LZMA2`, `BCJ + LZMA2`), and whether it is AES-encrypted.
fn block_methods(block: &sevenz_rust2::Block) -> (Cow<'static, str>, bool) {
    let mut aes = false;
    let mut names: Vec<&'static str> = Vec::new();
    for coder in &block.coders {
        let id = coder.encoder_method_id();
        if id == EncoderMethod::ID_AES256_SHA256 {
            aes = true;
            continue;
        }
        names.push(match id {
            EncoderMethod::ID_COPY => "Copy",
            EncoderMethod::ID_LZMA => "LZMA",
            EncoderMethod::ID_LZMA2 => "LZMA2",
            EncoderMethod::ID_PPMD => "PPMd",
            EncoderMethod::ID_BZIP2 => "BZip2",
            EncoderMethod::ID_ZSTD => "Zstandard",
            EncoderMethod::ID_BROTLI => "Brotli",
            EncoderMethod::ID_LZ4 => "LZ4",
            EncoderMethod::ID_DEFLATE => "Deflate",
            EncoderMethod::ID_DEFLATE64 => "Deflate64",
            EncoderMethod::ID_DELTA => "Delta",
            EncoderMethod::ID_BCJ2 => "BCJ2",
            EncoderMethod::ID_BCJ_X86 => "BCJ",
            EncoderMethod::ID_BCJ_ARM64 => "ARM64",
            EncoderMethod::ID_BCJ_ARM | EncoderMethod::ID_BCJ_ARM_THUMB => "ARM",
            EncoderMethod::ID_BCJ_PPC => "PPC",
            EncoderMethod::ID_BCJ_IA64 => "IA64",
            EncoderMethod::ID_BCJ_SPARC => "SPARC",
            EncoderMethod::ID_BCJ_RISCV => "RISCV",
            _ => "unknown",
        });
    }
    let method = match names.as_slice() {
        [one] => Cow::Borrowed(*one),
        many => Cow::Owned(many.join(" + ")),
    };
    (method, aes)
}

/// Unix mode from the attributes, when the archiver stored one.
fn unix_mode(file: &ArchiveEntry) -> Option<u32> {
    (file.has_windows_attributes && file.windows_attributes & UNIX_EXTENSION != 0)
        .then_some(file.windows_attributes >> 16)
}

fn kind(file: &ArchiveEntry) -> EntryKind {
    let mode = unix_mode(file).unwrap_or(0);
    if file.is_anti_item {
        EntryKind::Special
    } else if file.is_directory
        || mode & S_IFMT == S_IFDIR
        || (file.has_windows_attributes && file.windows_attributes & ATTR_DIRECTORY != 0)
    {
        EntryKind::Dir
    } else if mode & S_IFMT == S_IFLNK && file.has_stream {
        EntryKind::Symlink(String::new())
    } else {
        EntryKind::File
    }
}

pub(crate) fn metadata(file: &ArchiveEntry) -> Result<Entry> {
    if ArchivePath::is_root(&file.name) {
        return Err(Error::corrupt("7z", "entry names the archive root"));
    }
    let kind = kind(file);
    Ok(Entry {
        meta: None,
        path: ArchivePath::new(&file.name)?,
        size: if kind == EntryKind::File {
            file.size
        } else {
            0
        },
        kind,
        mode: unix_mode(file).map(|m| m & 0o7777).filter(|&m| m != 0),
        mtime: file
            .has_last_modified_date
            .then(|| file.last_modified_date.into()),
    })
}

pub(crate) fn sz_err(e: sevenz_rust2::Error) -> Error {
    use sevenz_rust2::Error as E;
    match e {
        E::Io(e, _) | E::FileOpen(e, _) => Error::Io(e),
        E::PasswordRequired => Error::password_required("this 7z archive"),
        E::MaybeBadPassword(_) => Error::wrong_password_or_corrupt("this 7z archive"),
        E::UnsupportedCompressionMethod(m) => Error::Unsupported(format!("7z method {m}")),
        E::Unsupported(what) => Error::Unsupported(format!("7z {what}")),
        E::ExternalUnsupported => Error::Unsupported("7z external streams".into()),
        other => Error::corrupt("7z", other),
    }
}
