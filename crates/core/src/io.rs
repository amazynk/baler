//! I/O helpers shared by formats and the engine.

use std::{
    collections::VecDeque,
    fs::{self, File},
    io::{self, BufRead, Cursor, Read, Seek, SeekFrom, Write},
    num::NonZeroUsize,
    sync::{Arc, mpmc, mpsc},
    thread,
};

use crate::{Cancel, Data, Error, Progress, SourceEntry};

/// Content identity used to detect self-containing ("quine") archives.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Fingerprint {
    pub len: u64,
    pub crc: u32,
}

enum Backing {
    File(File),
    Memory(Vec<u8>),
    /// Files read as one, back to back (a split archive's volumes), with where each starts.
    Volumes(Vec<(u64, File)>),
    /// Blobs read as one, back to back, with where each starts.
    Concat(Vec<(u64, Blob)>),
    /// The bytes of a blob from an offset on.
    Slice(Blob, u64),
}

/// Cheaply cloneable random-access bytes: an open file, a temp spill file, or memory.
#[derive(Clone)]
pub struct Blob {
    backing: Arc<Backing>,
    len: u64,
    fingerprint: Option<Fingerprint>,
}

impl Blob {
    pub fn from_file(file: File) -> io::Result<Self> {
        let len = file.metadata()?.len();
        Ok(Self {
            backing: Arc::new(Backing::File(file)),
            len,
            fingerprint: None,
        })
    }

    /// The files as one blob, in order: the volumes of a split archive.
    pub fn from_files(files: Vec<File>) -> io::Result<Self> {
        let mut volumes = Vec::with_capacity(files.len());
        let mut len = 0u64;
        for file in files {
            let size = file.metadata()?.len();
            volumes.push((len, file));
            len += size;
        }
        Ok(Self {
            backing: Arc::new(Backing::Volumes(volumes)),
            len,
            fingerprint: None,
        })
    }

    /// The blobs as one, in order (e.g. split volumes plus a rebuilt directory).
    #[must_use]
    pub fn concat(parts: Vec<Blob>) -> Self {
        let mut len = 0u64;
        let parts = parts
            .into_iter()
            .map(|part| {
                let start = len;
                len += part.len;
                (start, part)
            })
            .collect();
        Self {
            backing: Arc::new(Backing::Concat(parts)),
            len,
            fingerprint: None,
        }
    }

    /// The bytes from `start` to the end (e.g. an archive appended to an executable).
    #[must_use]
    pub fn slice_from(&self, start: u64) -> Self {
        let start = start.min(self.len);
        Self {
            len: self.len - start,
            backing: Arc::new(Backing::Slice(self.clone(), start)),
            fingerprint: None,
        }
    }

    /// `len` bytes from `start` (clamped to the end), e.g. one volume's data between its
    /// header and trailer.
    #[must_use]
    pub fn slice(&self, start: u64, len: u64) -> Self {
        let start = start.min(self.len);
        Self {
            len: len.min(self.len - start),
            backing: Arc::new(Backing::Slice(self.clone(), start)),
            fingerprint: None,
        }
    }

    #[must_use]
    pub fn from_vec(data: Vec<u8>) -> Self {
        let fingerprint = Fingerprint {
            len: data.len() as u64,
            crc: crc32fast::hash(&data),
        };
        Self {
            len: data.len() as u64,
            backing: Arc::new(Backing::Memory(data)),
            fingerprint: Some(fingerprint),
        }
    }

    /// Buffers a stream: in memory up to `mem_limit`, beyond that in an anonymous temp file.
    pub fn spill(mut reader: impl Read, mem_limit: usize) -> io::Result<Self> {
        let mut head = Vec::new();
        (&mut reader)
            .take(mem_limit as u64 + 1)
            .read_to_end(&mut head)?;
        if head.len() <= mem_limit {
            return Ok(Self::from_vec(head));
        }
        let mut file = tempfile::tempfile()?;
        let mut crc = crc32fast::Hasher::new();
        let mut len = head.len() as u64;
        crc.update(&head);
        file.write_all(&head)?;
        drop(head);
        let mut buf = vec![0; BUF_SIZE];
        loop {
            let n = match reader.read(&mut buf) {
                Ok(0) => break,
                Ok(n) => n,
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(e) => return Err(e),
            };
            crc.update(&buf[..n]);
            file.write_all(&buf[..n])?;
            len += n as u64;
        }
        Ok(Self {
            backing: Arc::new(Backing::File(file)),
            len,
            fingerprint: Some(Fingerprint {
                len,
                crc: crc.finalize(),
            }),
        })
    }

    #[must_use]
    pub fn len(&self) -> u64 {
        self.len
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// Known for spilled/in-memory blobs; top-level files are not hashed up front.
    #[must_use]
    pub fn fingerprint(&self) -> Option<Fingerprint> {
        self.fingerprint
    }

    #[must_use]
    pub fn reader(&self) -> BlobReader {
        BlobReader {
            blob: self.clone(),
            pos: 0,
            progress: None,
            cancel: None,
            ahead: Vec::new(),
            ahead_at: 0,
            ahead_len: 0,
        }
    }

    /// Fills `buf` from `offset`, failing if the blob ends first.
    pub fn read_exact_at(&self, mut buf: &mut [u8], mut offset: u64) -> io::Result<()> {
        while !buf.is_empty() {
            match self.read_at(buf, offset)? {
                0 => return Err(io::ErrorKind::UnexpectedEof.into()),
                n => {
                    buf = &mut buf[n..];
                    offset += n as u64;
                }
            }
        }
        Ok(())
    }

    fn read_at(&self, buf: &mut [u8], offset: u64) -> io::Result<usize> {
        match &*self.backing {
            Backing::File(f) => read_at(f, buf, offset),
            Backing::Volumes(volumes) => {
                if offset >= self.len {
                    return Ok(0);
                }
                // Reads stop at the end of a volume; callers read again for the rest.
                let at = volumes.partition_point(|(start, _)| *start <= offset) - 1;
                let (start, file) = &volumes[at];
                let end = volumes.get(at + 1).map_or(self.len, |(next, _)| *next);
                let n = buf
                    .len()
                    .min(usize::try_from(end - offset).unwrap_or(usize::MAX));
                read_at(file, &mut buf[..n], offset - start)
            }
            Backing::Slice(inner, start) => {
                if offset >= self.len {
                    return Ok(0);
                }
                let n = buf
                    .len()
                    .min(usize::try_from(self.len - offset).unwrap_or(usize::MAX));
                inner.read_at(&mut buf[..n], start + offset)
            }
            Backing::Concat(parts) => {
                if offset >= self.len || parts.is_empty() {
                    return Ok(0);
                }
                let at = parts.partition_point(|(start, _)| *start <= offset) - 1;
                let (start, part) = &parts[at];
                part.read_at(buf, offset - start)
            }
            Backing::Memory(data) => {
                let start = usize::try_from(offset)
                    .unwrap_or(usize::MAX)
                    .min(data.len());
                let n = buf.len().min(data.len() - start);
                buf[..n].copy_from_slice(&data[start..start + n]);
                Ok(n)
            }
        }
    }
}

#[cfg(unix)]
fn read_at(file: &File, buf: &mut [u8], offset: u64) -> io::Result<usize> {
    std::os::unix::fs::FileExt::read_at(file, buf, offset)
}

#[cfg(windows)]
fn read_at(file: &File, buf: &mut [u8], offset: u64) -> io::Result<usize> {
    std::os::windows::fs::FileExt::seek_read(file, buf, offset)
}

impl std::fmt::Debug for Blob {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let kind = match &*self.backing {
            Backing::File(_) => "file",
            Backing::Memory(_) => "memory",
            Backing::Volumes(_) => "volumes",
            Backing::Concat(_) => "concat",
            Backing::Slice(..) => "slice",
        };
        f.debug_struct("Blob")
            .field("kind", &kind)
            .field("len", &self.len)
            .field("fingerprint", &self.fingerprint)
            .finish()
    }
}

/// Small reads from a file-backed [`BlobReader`] fetch this much at once, so parsers that
/// read headers field by field (zip's central directory, 7z and rar headers, local headers
/// followed by small entries) cost one system call per block, not per field.
const READ_AHEAD: usize = 16 << 10;

/// An independent cursor over a [`Blob`]. Clones never contend on a shared seek position.
pub struct BlobReader {
    blob: Blob,
    pos: u64,
    progress: Option<Arc<dyn Progress>>,
    cancel: Option<Cancel>,
    /// `ahead_len` bytes read ahead from `ahead_at`, for small reads.
    ahead: Vec<u8>,
    ahead_at: u64,
    ahead_len: usize,
}

impl Clone for BlobReader {
    /// A clone starts without the read-ahead, so clones handed to other threads stay cheap.
    fn clone(&self) -> Self {
        Self {
            blob: self.blob.clone(),
            pos: self.pos,
            progress: self.progress.clone(),
            cancel: self.cancel.clone(),
            ahead: Vec::new(),
            ahead_at: 0,
            ahead_len: 0,
        }
    }
}

impl BlobReader {
    #[must_use]
    pub fn with_progress(mut self, progress: Arc<dyn Progress>) -> Self {
        self.progress = Some(progress);
        self
    }

    /// Makes reads fail with [`Error::Cancelled`] once `cancel` fires. Clones keep it.
    #[must_use]
    pub fn with_cancel(mut self, cancel: Cancel) -> Self {
        self.cancel = Some(cancel);
        self
    }
}

impl Read for BlobReader {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if let Some(c) = &self.cancel
            && c.is_cancelled()
        {
            return Err(Error::Cancelled.into());
        }
        let n = self.read_buffered(buf)?;
        self.pos += n as u64;
        if let Some(p) = &self.progress {
            p.advance(n as u64);
        }
        Ok(n)
    }
}

impl BlobReader {
    /// Reads `len` bytes from `at` (fewer at the end) into the read-ahead in one go, so the
    /// reads that follow within that span cost no system call: for formats that know from
    /// an index where the next few small items lie. Does nothing for blobs in memory.
    pub fn prefetch(&mut self, at: u64, len: usize) -> io::Result<()> {
        if matches!(*self.blob.backing, Backing::Memory(_)) || len == 0 {
            return Ok(());
        }
        if self.ahead.len() < len {
            self.ahead.resize(len, 0);
        }
        self.ahead_len = 0;
        let mut filled = 0;
        while filled < len {
            match self
                .blob
                .read_at(&mut self.ahead[filled..len], at + filled as u64)?
            {
                0 => break,
                n => filled += n,
            }
        }
        self.ahead_at = at;
        self.ahead_len = filled;
        Ok(())
    }

    /// Whether `[at, at + len)` is all in the read-ahead.
    #[must_use]
    pub fn holds(&self, at: u64, len: u64) -> bool {
        at >= self.ahead_at && at + len <= self.ahead_at + self.ahead_len as u64
    }

    /// Reads at `pos`: from the read-ahead when it covers `pos`, else straight into `buf`
    /// for large reads (and memory), else by refilling the read-ahead.
    fn read_buffered(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if let Some(skip) = self
            .pos
            .checked_sub(self.ahead_at)
            .and_then(|d| usize::try_from(d).ok())
            .filter(|&d| d < self.ahead_len)
        {
            let n = buf.len().min(self.ahead_len - skip);
            buf[..n].copy_from_slice(&self.ahead[skip..skip + n]);
            return Ok(n);
        }
        if buf.len() >= READ_AHEAD || matches!(*self.blob.backing, Backing::Memory(_)) {
            return self.blob.read_at(buf, self.pos);
        }
        if self.ahead.len() < READ_AHEAD {
            self.ahead.resize(READ_AHEAD, 0);
        }
        self.ahead_len = 0;
        let filled = self.blob.read_at(&mut self.ahead[..READ_AHEAD], self.pos)?;
        self.ahead_len = filled;
        self.ahead_at = self.pos;
        let n = buf.len().min(filled);
        buf[..n].copy_from_slice(&self.ahead[..n]);
        Ok(n)
    }
}

impl Seek for BlobReader {
    fn seek(&mut self, pos: SeekFrom) -> io::Result<u64> {
        let target = match pos {
            SeekFrom::Start(n) => Some(n),
            SeekFrom::End(d) => self.blob.len.checked_add_signed(d),
            SeekFrom::Current(d) => self.pos.checked_add_signed(d),
        };
        self.pos = target
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "seek before start"))?;
        Ok(self.pos)
    }
}

impl std::fmt::Debug for BlobReader {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("BlobReader")
            .field("pos", &self.pos)
            .field("blob", &self.blob)
            .finish_non_exhaustive()
    }
}

/// Reads up to `n` bytes from a borrowed reader. Short only at end of input.
pub fn read_head(reader: &mut dyn Read, n: usize) -> io::Result<Vec<u8>> {
    let mut head = Vec::with_capacity(n);
    reader.take(n as u64).read_to_end(&mut head)?;
    Ok(head)
}

/// Reads up to `n` bytes without losing them: returns the head and a reader that replays it.
/// The reader is already buffered, so the replay lends its bytes on rather than copying
/// them through another buffer.
pub fn peek<'a>(
    mut reader: Box<dyn BufRead + Send + 'a>,
    n: usize,
) -> io::Result<(Vec<u8>, Box<dyn BufRead + Send + 'a>)> {
    let mut head = Vec::with_capacity(n);
    (&mut reader).take(n as u64).read_to_end(&mut head)?;
    let replay = Cursor::new(head.clone()).chain(reader);
    Ok((head, Box::new(replay)))
}

pub const BUF_SIZE: usize = 1 << 20;

/// Moves a reader onto its own thread so decoding overlaps with whatever consumes it.
pub struct ThreadedReader {
    rx: mpsc::Receiver<io::Result<Vec<u8>>>,
    /// Chunks go back to the reading thread once consumed, so their memory is reused
    /// instead of allocated and zeroed again for every chunk.
    back: mpsc::Sender<Vec<u8>>,
    current: Cursor<Vec<u8>>,
    done: bool,
}

impl ThreadedReader {
    #[must_use]
    pub fn spawn(mut inner: Box<dyn Read + Send>, chunk: usize, depth: usize) -> Self {
        let (tx, rx) = mpsc::sync_channel(depth);
        let (back, returned) = mpsc::channel::<Vec<u8>>();
        thread::spawn(move || {
            loop {
                let mut buf = returned.try_recv().unwrap_or_default();
                // Only a fresh buffer (or a short last one) is cleared here.
                buf.resize(chunk, 0);
                let mut filled = 0;
                let result = loop {
                    match inner.read(&mut buf[filled..]) {
                        Ok(0) => break Ok(()),
                        Ok(n) => {
                            filled += n;
                            if filled == chunk {
                                break Ok(());
                            }
                        }
                        Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
                        Err(e) => break Err(e),
                    }
                };
                buf.truncate(filled);
                match result {
                    Ok(()) if filled == 0 => break,
                    Ok(()) => {
                        if tx.send(Ok(buf)).is_err() {
                            break;
                        }
                    }
                    Err(e) => {
                        let _ = tx.send(Err(e));
                        break;
                    }
                }
            }
        });
        Self {
            rx,
            back,
            current: Cursor::new(Vec::new()),
            done: false,
        }
    }
}

impl Read for ThreadedReader {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let available = self.fill_buf()?;
        let n = available.len().min(buf.len());
        buf[..n].copy_from_slice(&available[..n]);
        self.consume(n);
        Ok(n)
    }
}

impl BufRead for ThreadedReader {
    fn fill_buf(&mut self) -> io::Result<&[u8]> {
        if self.current.position() as usize >= self.current.get_ref().len() && !self.done {
            match self.rx.recv() {
                Ok(chunk) => {
                    let used = std::mem::replace(&mut self.current, Cursor::new(chunk?));
                    let _ = self.back.send(used.into_inner());
                }
                Err(_) => self.done = true,
            }
        }
        self.current.fill_buf()
    }

    fn consume(&mut self, amt: usize) {
        self.current.consume(amt);
    }
}

impl std::fmt::Debug for ThreadedReader {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("ThreadedReader")
    }
}

/// Files up to this size are read whole by [`read_ahead`].
pub const READ_AHEAD_FILE: u64 = 1 << 20;
const AHEAD_ENTRIES: usize = 1024;
const AHEAD_BYTES: u64 = 64 << 20;

/// Visits `entries` in order while worker threads read upcoming small files, so a
/// sequential writer never waits on `open`/`read`. `each` gets the contents of files it
/// read ahead, `None` for everything else.
pub fn read_ahead(
    entries: &[SourceEntry],
    threads: NonZeroUsize,
    mut each: impl FnMut(&SourceEntry, Option<Vec<u8>>) -> crate::Result<()>,
) -> crate::Result<()> {
    type Job<'p> = (&'p std::path::Path, mpsc::SyncSender<io::Result<Vec<u8>>>);
    if threads.get() == 1 {
        return entries.iter().try_for_each(|e| each(e, None));
    }
    thread::scope(|s| {
        let (jobs, rx) = mpmc::channel::<Job<'_>>();
        for _ in 0..threads.get() {
            let rx = rx.clone();
            s.spawn(move || {
                for (path, reply) in rx {
                    let _ = reply.send(fs::read(path));
                }
            });
        }
        drop(rx);
        let mut queue = VecDeque::new();
        let (mut next, mut ahead) = (0, 0u64);
        for (i, e) in entries.iter().enumerate() {
            while next < entries.len() && next < i + AHEAD_ENTRIES && ahead < AHEAD_BYTES {
                let n = &entries[next];
                let promise = match &n.data {
                    Data::Path(p) if n.entry.is_file() && n.entry.size <= READ_AHEAD_FILE => {
                        let (tx, rx) = mpsc::sync_channel(1);
                        jobs.send((p, tx)).expect("readers outlive the queue");
                        ahead += n.entry.size;
                        Some(rx)
                    }
                    _ => None,
                };
                queue.push_back(promise);
                next += 1;
            }
            let data = match queue.pop_front().expect("queued above") {
                Some(rx) => {
                    ahead -= e.entry.size;
                    Some(rx.recv().expect("reader thread alive")?)
                }
                None => None,
            };
            each(e, data)?;
        }
        Ok(())
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn spill_to_memory_and_disk() {
        let data: Vec<u8> = (0..10_000u32).map(|i| i as u8).collect();
        for limit in [usize::MAX / 2, 100] {
            let blob = Blob::spill(&data[..], limit).unwrap();
            assert_eq!(blob.len(), data.len() as u64);
            assert_eq!(blob.fingerprint().unwrap().crc, crc32fast::hash(&data));
            let mut r = blob.reader();
            r.seek(SeekFrom::Start(9_990)).unwrap();
            let mut tail = Vec::new();
            r.read_to_end(&mut tail).unwrap();
            assert_eq!(tail, &data[9_990..]);
        }
    }

    #[test]
    fn read_ahead_keeps_order() {
        let dir = tempfile::tempdir().unwrap();
        let entries: Vec<SourceEntry> = (0..300)
            .map(|i| {
                let path = dir.path().join(format!("{i}"));
                std::fs::write(&path, i.to_string()).unwrap();
                SourceEntry {
                    entry: crate::Entry::file(
                        crate::ArchivePath::new(&i.to_string()).unwrap(),
                        i.to_string().len() as u64,
                    ),
                    data: if i % 7 == 0 {
                        Data::Bytes(Arc::from(i.to_string().as_bytes()))
                    } else {
                        Data::Path(path)
                    },
                }
            })
            .collect();
        let mut seen = Vec::new();
        read_ahead(&entries, NonZeroUsize::new(4).unwrap(), |e, data| {
            let mut body = data.unwrap_or_default();
            if body.is_empty() {
                e.data.open()?.read_to_end(&mut body)?;
            }
            seen.push(String::from_utf8(body).unwrap());
            Ok(())
        })
        .unwrap();
        let want: Vec<String> = (0..300).map(|i: i32| i.to_string()).collect();
        assert_eq!(seen, want);
    }
}
