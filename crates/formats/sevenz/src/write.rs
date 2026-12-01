use std::{
    collections::VecDeque,
    fs::File,
    io::{self, Cursor, Read, Seek, Write},
    num::NonZeroUsize,
    sync::{Arc, mpmc, mpsc},
    thread::{self, JoinHandle},
};

use baler_codec_xz::{block_size, encoder_threads, preset};
use baler_core::{
    ArchiveWriter, Data, EntryKind, Error, Level, Progress, Result, SourceEntry, progress::Counted,
};
use sevenz_rust2::{
    ArchiveEntry, EncoderConfiguration, EncoderMethod, NtTime, Password, PreparedBlock,
    SourceReader,
    encoder_options::{AesEncoderOptions, EncoderOptions, Lzma2Options},
    prepare_block,
};

use crate::{ATTR_DIRECTORY, S_IFDIR, S_IFLNK, S_IFREG, UNIX_EXTENSION, read::sz_err};

type Job = (
    Vec<(ArchiveEntry, Data)>,
    mpsc::SyncSender<Result<PreparedBlock>>,
);

pub(crate) enum Item {
    Block(mpsc::Receiver<Result<PreparedBlock>>, u64),
    Empty(ArchiveEntry),
}

/// 7-Zip's key derivation work factor: 2^19 SHA-256 rounds.
const AES_CYCLES_POWER: u8 = 19;

/// AES-256 settings shared by every block of one archive: the password and one random salt
/// (so the slow key derivation runs once). Each block gets its own random IV.
#[derive(Clone)]
struct Aes(AesEncoderOptions);

impl Aes {
    fn new(password: &[u8]) -> Self {
        let password = Password::new(&String::from_utf8_lossy(password));
        let mut options = AesEncoderOptions::new(password);
        options.num_cycles_power = AES_CYCLES_POWER;
        Self(options)
    }

    /// The coder for one block (or the header), with a fresh IV.
    fn coder(&self) -> EncoderConfiguration {
        let mut options = self.0.clone();
        options.iv = AesEncoderOptions::new(Password::empty()).iv;
        options.into()
    }

    /// `[AES, compression]` with encryption, else `[compression]`. Data passes through the
    /// last coder first, so AES is applied to the compressed bytes.
    fn chain(aes: Option<&Self>, compression: EncoderConfiguration) -> Vec<EncoderConfiguration> {
        aes.map(Self::coder)
            .into_iter()
            .chain([compression])
            .collect()
    }
}

/// Writes 7z archives: small files go into solid blocks compressed in parallel, each large
/// file into its own block with multi-threaded LZMA2. With a password, every block and the
/// header (names included, like `7z -mhe=on`) are encrypted with AES-256.
pub struct SevenZOut<W: Write + Seek + Send> {
    pub(crate) out: sevenz_rust2::ArchiveWriter<W>,
    aes: Option<Aes>,
    preset: u32,
    threads: NonZeroUsize,
    target: u64,
    batch: Vec<(ArchiveEntry, Data)>,
    batch_bytes: u64,
    pub(crate) queue: VecDeque<Item>,
    jobs: Option<mpmc::Sender<Job>>,
    workers: Vec<JoinHandle<()>>,
}

impl<W: Write + Seek + Send> SevenZOut<W> {
    pub fn new(output: W, level: Level, threads: NonZeroUsize) -> Result<Self> {
        Self::with_password(output, level, threads, None)
    }

    /// Like [`SevenZOut::new`]; a password encrypts contents and header with AES-256.
    pub fn with_password(
        output: W,
        level: Level,
        threads: NonZeroUsize,
        password: Option<&[u8]>,
    ) -> Result<Self> {
        if password.is_some_and(<[u8]>::is_empty) {
            return Err(Error::Invalid("the password is empty".into()));
        }
        let aes = password.map(Aes::new);
        let preset = preset(level);
        let lzma = Lzma2Options::from_level(preset);
        let methods = EncoderConfiguration::new(EncoderMethod::LZMA2)
            .with_options(EncoderOptions::Lzma2(lzma));
        let dict = lzma_rust2_dict(preset);
        let target = block_size(dict) as u64;
        let per_thread = lzma_rust2::LzmaOptions::with_preset(preset).get_memory_usage();
        let workers_n = encoder_threads(threads, u64::from(per_thread) + 2 * target / 1024);
        let (jobs, rx) = mpmc::sync_channel::<Job>(workers_n.get());
        let workers = (0..workers_n.get())
            .map(|_| {
                let (rx, methods, aes) = (rx.clone(), methods.clone(), aes.clone());
                thread::spawn(move || {
                    for (files, reply) in rx {
                        let chain = Arc::new(Aes::chain(aes.as_ref(), methods.clone()));
                        let _ = reply.send(compress(&chain, files));
                    }
                })
            })
            .collect();
        let mut out = sevenz_rust2::ArchiveWriter::new(output).map_err(sz_err)?;
        if let Some(aes) = &aes {
            // The header is encrypted with the AES coder of the content methods.
            out.set_content_methods(Aes::chain(Some(aes), methods));
            out.set_encrypt_header(true);
        }
        Ok(Self {
            out,
            aes,
            preset,
            threads: workers_n,
            target,
            batch: Vec::new(),
            batch_bytes: 0,
            queue: VecDeque::new(),
            jobs: Some(jobs),
            workers,
        })
    }

    pub(crate) fn is_encrypted(&self) -> bool {
        self.aes.is_some()
    }

    pub(crate) fn dispatch(&mut self) -> Result<()> {
        if self.batch.is_empty() {
            return Ok(());
        }
        let (tx, rx) = mpsc::sync_channel(1);
        let files = std::mem::take(&mut self.batch);
        self.jobs
            .as_ref()
            .expect("not finished")
            .send((files, tx))
            .map_err(|_| lost())?;
        self.queue.push_back(Item::Block(rx, self.batch_bytes));
        self.batch_bytes = 0;
        Ok(())
    }

    /// Appends finished items in order, waiting while more than `keep` blocks are queued.
    pub(crate) fn drain(&mut self, keep: usize, progress: &dyn Progress) -> Result<()> {
        loop {
            let blocks = self
                .queue
                .iter()
                .filter(|i| matches!(i, Item::Block(..)))
                .count();
            match self.queue.front() {
                Some(Item::Empty(_)) => {
                    let Some(Item::Empty(e)) = self.queue.pop_front() else {
                        unreachable!()
                    };
                    self.out
                        .push_archive_entry::<&[u8]>(e, None)
                        .map_err(sz_err)?;
                }
                Some(Item::Block(..)) if blocks > keep => {
                    let Some(Item::Block(rx, bytes)) = self.queue.pop_front() else {
                        unreachable!()
                    };
                    let block = rx.recv().map_err(|_| lost())??;
                    self.out.push_prepared_block(block).map_err(sz_err)?;
                    progress.advance(bytes);
                }
                _ => return Ok(()),
            }
        }
    }

    /// A large file: its own block, multi-threaded LZMA2, streamed straight to the output.
    fn big(&mut self, entry: ArchiveEntry, data: &Data, progress: &dyn Progress) -> Result<()> {
        self.dispatch()?;
        self.drain(0, progress)?;
        let mut lzma =
            Lzma2Options::from_level_mt(self.preset, self.threads.get() as u32, self.target);
        lzma.set_dictionary_size(lzma_rust2_dict(self.preset));
        self.out.set_content_methods(Aes::chain(
            self.aes.as_ref(),
            EncoderConfiguration::new(EncoderMethod::LZMA2)
                .with_options(EncoderOptions::Lzma2(lzma)),
        ));
        let reader = Counted::new(data.open()?, progress);
        self.out
            .push_archive_entries(vec![entry], vec![SourceReader::new(reader)])
            .map_err(sz_err)?;
        Ok(())
    }
}

impl<W: Write + Seek + Send> SevenZOut<W> {
    /// Queues one entry with data: batched into a solid block, or its own block when large.
    pub(crate) fn push(
        &mut self,
        entry: ArchiveEntry,
        data: Data,
        size: u64,
        progress: &dyn Progress,
    ) -> Result<()> {
        if size >= self.target {
            return self.big(entry, &data, progress);
        }
        self.batch_bytes += size;
        self.batch.push((entry, data));
        if self.batch_bytes >= self.target {
            self.dispatch()?;
        }
        self.drain(self.threads.get() * 2, progress)
    }
}

fn lzma_rust2_dict(preset: u32) -> u32 {
    lzma_rust2::LzmaOptions::with_preset(preset).dict_size
}

fn lost() -> Error {
    Error::Io(io::Error::other(
        "7z compression worker exited unexpectedly",
    ))
}

/// Opens files only when the solid block reaches them, so a batch never holds many fds.
struct Lazy {
    data: Data,
    open: Option<Box<dyn Read + Send>>,
}

impl Read for Lazy {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if self.open.is_none() {
            self.open = Some(match &self.data {
                Data::None => Box::new(io::empty()),
                Data::Path(p) => Box::new(File::open(p)?),
                Data::Bytes(b) => Box::new(Cursor::new(b.clone())),
            });
        }
        let n = self.open.as_mut().expect("opened above").read(buf)?;
        if n == 0 && !buf.is_empty() {
            self.open = Some(Box::new(io::empty()));
        }
        Ok(n)
    }
}

fn compress(
    methods: &Arc<Vec<EncoderConfiguration>>,
    files: Vec<(ArchiveEntry, Data)>,
) -> Result<PreparedBlock> {
    let (entries, readers): (Vec<_>, Vec<_>) = files
        .into_iter()
        .map(|(e, data)| (e, SourceReader::new(Lazy { data, open: None })))
        .unzip();
    prepare_block(methods.clone(), entries, readers).map_err(sz_err)
}

fn archive_entry(source: &SourceEntry) -> Option<ArchiveEntry> {
    let e = &source.entry;
    let mode = e.mode.unwrap_or(0o644) & 0o7777;
    let (type_bits, dir) = match e.kind {
        EntryKind::File => (S_IFREG, false),
        EntryKind::Dir => (S_IFDIR, true),
        EntryKind::Symlink(_) => (S_IFLNK, false),
        EntryKind::Hardlink(_) | EntryKind::Special => return None,
    };
    let mut entry = ArchiveEntry {
        name: e.path.as_str().to_owned(),
        is_directory: dir,
        has_windows_attributes: true,
        windows_attributes: UNIX_EXTENSION
            | ((type_bits | mode) << 16)
            | if dir { ATTR_DIRECTORY } else { 0 },
        ..ArchiveEntry::default()
    };
    if let Some(t) = e.mtime.and_then(|t| NtTime::try_from(t).ok()) {
        entry.has_last_modified_date = true;
        entry.last_modified_date = t;
    }
    Some(entry)
}

impl<W: Write + Seek + Send> ArchiveWriter for SevenZOut<W> {
    fn add_all(&mut self, entries: &[SourceEntry], progress: &dyn Progress) -> Result<()> {
        for source in entries {
            let Some(mut entry) = archive_entry(source) else {
                progress.warn(&format!("7z cannot store `{}`; skipped", source.entry.path));
                continue;
            };
            let data = match &source.entry.kind {
                EntryKind::Symlink(target) => Data::Bytes(Arc::from(target.as_bytes())),
                EntryKind::File if source.entry.size > 0 => source.data.clone(),
                _ => {
                    self.queue.push_back(Item::Empty(entry));
                    continue;
                }
            };
            entry.has_stream = true;
            self.push(entry, data, source.entry.size, progress)?;
        }
        Ok(())
    }

    fn flush_pending(&mut self, progress: &dyn Progress) -> Result<()> {
        self.dispatch()?;
        self.drain(0, progress)
    }

    fn finish(mut self: Box<Self>) -> Result<()> {
        self.dispatch()?;
        self.drain(0, &baler_core::NoProgress)?;
        self.jobs = None;
        for w in self.workers.drain(..) {
            w.join().map_err(|_| lost())?;
        }
        let mut out = self.out.finish()?;
        out.flush()?;
        Ok(())
    }
}

impl<W: Write + Seek + Send> std::fmt::Debug for SevenZOut<W> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SevenZOut")
            .field("queued", &self.queue.len())
            .field("encrypted", &self.aes.is_some())
            .finish_non_exhaustive()
    }
}
