//! RAR5 decompression (LZ77 + Huffman with filters).
//!
//! Written for baler after compcol's streaming decoder (MIT, see THIRD-PARTY-NOTICES.md),
//! which documents the format; this one decodes each block into a compact token stream and
//! then runs the LZ copies against a flat window, so whole stages can move between threads.

mod bits;
mod lz;
mod tokens;

use std::{
    io::{Read, Seek, SeekFrom},
    ops::Range,
    sync::{
        Arc, Mutex,
        mpsc::{Receiver, SyncSender, sync_channel},
    },
    thread,
};

use baler_core::{Error, Result, io::BlobReader};
use lz::Window;
use tokens::{BlockDecoder, BlockHeader, Cursor, Tables, Tokens};

/// Why decoding stopped.
#[derive(Debug)]
pub(crate) enum Corrupt {
    Data,
    Unsupported,
    /// The output side went away.
    Stopped,
}

fn corrupt() -> Corrupt {
    Corrupt::Data
}

impl From<Corrupt> for Error {
    fn from(c: Corrupt) -> Self {
        match c {
            Corrupt::Data => Error::corrupt("rar", "corrupt rar5 data"),
            Corrupt::Unsupported => Error::Unsupported("this rar5 filter".into()),
            Corrupt::Stopped => Error::Io(std::io::ErrorKind::BrokenPipe.into()),
        }
    }
}

/// What to decode: one solid run of members.
pub(crate) struct Job<'a> {
    pub(crate) raw: &'a BlobReader,
    /// Packed data of each member, in order; together they form one block stream.
    pub(crate) ranges: Vec<Range<u64>>,
    /// Unpacked size of each member.
    pub(crate) sizes: Vec<u64>,
    pub(crate) dictionary: u64,
    /// RAR compression algorithm version (1 allows longer distances).
    pub(crate) version: u8,
}

/// Decodes `job`, handing the output to `sink` in order.
pub(crate) fn unpack(
    job: &Job<'_>,
    sink: &mut dyn FnMut(&[u8]) -> std::result::Result<(), Corrupt>,
) -> Result<()> {
    let packed: u64 = (job.ranges.iter())
        .map(|r| r.end.saturating_sub(r.start))
        .sum();
    let workers =
        thread::available_parallelism().map_or(1, |n| n.get().saturating_sub(2).min(MAX_WORKERS));
    let workers = if packed >= PARALLEL_MIN { workers } else { 1 };
    unpack_with(job, workers, JOB_BYTES, sink)
}

/// Decodes `job` with `workers` entropy-decoding threads (none if 1) taking `job_bytes` of
/// packed data at a time.
fn unpack_with(
    job: &Job<'_>,
    workers: usize,
    job_bytes: usize,
    sink: &mut dyn FnMut(&[u8]) -> std::result::Result<(), Corrupt>,
) -> Result<()> {
    let total: u64 = job.sizes.iter().sum();
    if total == 0 {
        return Ok(());
    }
    let mut files = Vec::with_capacity(job.sizes.len());
    let mut at = 0;
    for &s in &job.sizes {
        files.push(at);
        at += s;
    }
    // Matches cannot reach back past the start, so small outputs need only a small window.
    let dict = job.dictionary.min(total);
    let dict = usize::try_from(dict).map_err(|_| Error::Unsupported("rar5 dictionary".into()))?;
    let dec = BlockDecoder::new(dict as u64, job.dictionary, job.version == 1);
    let mut win = Window::new(dict, total, files);
    if workers > 1 {
        parallel(job, dec, &mut win, workers, job_bytes, sink)?;
    } else {
        serial(job, dec, &mut win, sink)?;
    }
    win.finish(sink)?;
    Ok(())
}

/// Below this much packed data, threads are not worth starting.
const PARALLEL_MIN: u64 = 1 << 20;
const MAX_WORKERS: usize = 3;
/// Packed bytes per entropy-decoding job.
const JOB_BYTES: usize = 128 << 10;

fn serial(
    job: &Job<'_>,
    dec: BlockDecoder,
    win: &mut Window,
    sink: &mut dyn FnMut(&[u8]) -> std::result::Result<(), Corrupt>,
) -> Result<()> {
    let mut input = Input::new(job);
    let mut tables = Tables::new();
    let mut tokens = Tokens::default();
    while !win.done() {
        let Some((header, body)) = input.next_block()? else {
            break;
        };
        let mut cursor = dec.start(&mut tables, &header, body)?;
        while !cursor.done() && !win.done() {
            tokens.clear();
            dec.decode(&tables, body, &mut cursor, &mut tokens)?;
            win.run(&tokens, sink)?;
        }
    }
    Ok(())
}

/// Blocks to entropy-decode together.
struct Work {
    data: Vec<u8>,
    blocks: Vec<(Range<usize>, Cursor, Arc<Tables>)>,
    done: SyncSender<Result<Vec<Tokens>>>,
}

/// Entropy-decodes blocks on worker threads while this thread runs the LZ stage in order.
fn parallel(
    job: &Job<'_>,
    dec: BlockDecoder,
    win: &mut Window,
    workers: usize,
    job_bytes: usize,
    sink: &mut dyn FnMut(&[u8]) -> std::result::Result<(), Corrupt>,
) -> Result<()> {
    thread::scope(|s| {
        let (work_tx, work_rx) = sync_channel::<Work>(workers);
        let work_rx = Arc::new(Mutex::new(work_rx));
        let (order_tx, order_rx) = sync_channel::<Receiver<Result<Vec<Tokens>>>>(workers * 2 + 2);
        for _ in 0..workers {
            let work_rx = Arc::clone(&work_rx);
            s.spawn(move || {
                loop {
                    let next = work_rx
                        .lock()
                        .map_err(drop)
                        .and_then(|r| r.recv().map_err(drop));
                    let Ok(work) = next else {
                        return;
                    };
                    let _ = work.done.send(entropy(dec, &work));
                }
            });
        }
        s.spawn(move || scan(job, dec, job_bytes, &work_tx, &order_tx));
        for done in order_rx {
            let batches = done
                .recv()
                .map_err(|_| Error::corrupt("rar", "rar5 worker failed"))??;
            for tokens in &batches {
                win.run(tokens, sink)?;
                if win.done() {
                    return Ok(());
                }
            }
        }
        Ok(())
    })
}

/// Splits the packed data into jobs, reading each block's tables on the way.
fn scan(
    job: &Job<'_>,
    dec: BlockDecoder,
    job_bytes: usize,
    work_tx: &SyncSender<Work>,
    order_tx: &SyncSender<Receiver<Result<Vec<Tokens>>>>,
) {
    let fail = |e: Error| {
        let (tx, rx) = sync_channel(1);
        let _ = tx.send(Err(e));
        let _ = order_tx.send(rx);
    };
    let mut input = Input::new(job);
    let mut tables: Option<Arc<Tables>> = None;
    let mut data = Vec::new();
    let mut blocks = Vec::new();
    let send = |data: &mut Vec<u8>, blocks: &mut Vec<_>| {
        let (tx, rx) = sync_channel(1);
        let work = Work {
            data: std::mem::replace(data, Vec::with_capacity(job_bytes + (64 << 10))),
            blocks: std::mem::take(blocks),
            done: tx,
        };
        order_tx.send(rx).is_ok() && work_tx.send(work).is_ok()
    };
    loop {
        let (header, body) = match input.next_block() {
            Ok(Some(b)) => b,
            Ok(None) => break,
            Err(e) => return fail(e),
        };
        let cursor = if header.tables {
            let mut fresh = Tables::new();
            match dec.start(&mut fresh, &header, body) {
                Ok(c) => {
                    tables = Some(Arc::new(fresh));
                    c
                }
                Err(e) => return fail(e.into()),
            }
        } else {
            Cursor {
                bit: 0,
                end: header.bit_len(),
            }
        };
        let Some(t) = &tables else {
            return fail(corrupt().into());
        };
        let at = data.len();
        data.extend_from_slice(body);
        blocks.push((at..data.len(), cursor, Arc::clone(t)));
        if data.len() >= job_bytes && !send(&mut data, &mut blocks) {
            return;
        }
    }
    if !blocks.is_empty() {
        send(&mut data, &mut blocks);
    }
}

fn entropy(dec: BlockDecoder, work: &Work) -> Result<Vec<Tokens>> {
    let mut out = vec![Tokens::default()];
    for (range, cursor, tables) in &work.blocks {
        let body = &work.data[range.clone()];
        let mut cursor = *cursor;
        while !cursor.done() {
            let last = out.last_mut().expect("one batch");
            dec.decode(tables, body, &mut cursor, last)?;
            if !cursor.done() {
                out.push(Tokens::default());
            }
        }
    }
    Ok(out)
}

/// The packed data of a run of members, read block by block.
struct Input {
    src: BlobReader,
    ranges: std::vec::IntoIter<Range<u64>>,
    /// Bytes left in the current range.
    left: u64,
    buf: Vec<u8>,
    start: usize,
    end: usize,
    /// Read size: a chunk, or all of a smaller input.
    chunk: usize,
}

const READ_CHUNK: usize = 1 << 20;

impl Input {
    fn new(job: &Job<'_>) -> Self {
        // Empty members carry a stub stream (unrar never decodes it), so it is skipped.
        let ranges: Vec<_> = (job.ranges.iter().zip(&job.sizes))
            .filter(|&(_, &size)| size > 0)
            .map(|(r, _)| r.clone())
            .collect();
        Self {
            src: job.raw.clone(),
            chunk: usize::try_from(
                ranges
                    .iter()
                    .map(|r| r.end.saturating_sub(r.start))
                    .sum::<u64>(),
            )
            .map_or(READ_CHUNK, |n| n.min(READ_CHUNK)),
            ranges: ranges.into_iter(),
            left: 0,
            buf: Vec::new(),
            start: 0,
            end: 0,
        }
    }

    /// Makes at least `need` unread bytes available; false at the end of the data.
    fn fill(&mut self, need: usize) -> Result<bool> {
        if self.end - self.start >= need {
            return Ok(true);
        }
        if self.buf.len() - self.start < need.max(self.chunk / 2) {
            self.buf.copy_within(self.start..self.end, 0);
            self.end -= self.start;
            self.start = 0;
            if self.buf.len() < need.max(self.chunk) {
                self.buf.resize(need.max(self.chunk), 0);
            }
        }
        while self.end - self.start < need {
            while self.left == 0 {
                let Some(r) = self.ranges.next() else {
                    return Ok(false);
                };
                self.src.seek(SeekFrom::Start(r.start))?;
                self.left = r.end.saturating_sub(r.start);
            }
            let room =
                (self.buf.len() - self.end).min(usize::try_from(self.left).unwrap_or(usize::MAX));
            let n = self.src.read(&mut self.buf[self.end..self.end + room])?;
            if n == 0 {
                return Err(Error::corrupt("rar", "truncated rar5 data"));
            }
            self.end += n;
            self.left -= n as u64;
        }
        Ok(true)
    }

    /// The next block's header and body, or `None` at the end of the data.
    fn next_block(&mut self) -> Result<Option<(BlockHeader, &[u8])>> {
        if !self.fill(1)? {
            return Ok(None);
        }
        let mut need = 2;
        let header = loop {
            if !self.fill(need)? {
                return Err(Error::corrupt("rar", "truncated rar5 block"));
            }
            match BlockHeader::parse(&self.buf[self.start..self.end])? {
                Some(h) => break h,
                None => need += 1,
            }
        };
        let len = header.header_len + header.size;
        if !self.fill(len)? {
            return Err(Error::corrupt("rar", "truncated rar5 block"));
        }
        let body = &self.buf[self.start + header.header_len..self.start + len];
        self.start += len;
        Ok(Some((header, body)))
    }
}

#[cfg(test)]
mod tests {
    use std::{fs::File, path::Path};

    use baler_core::io::Blob;

    use super::*;

    /// Every solid group of a test archive, decoded serially and with tiny parallel jobs.
    #[test]
    fn parallel_matches_serial() {
        for name in ["solid.rar", "solid_exe.rar", "plain.rar", "exe.rar"] {
            let path = Path::new(env!("CARGO_MANIFEST_DIR"))
                .join("tests/data/rar5")
                .join(name);
            let raw = Blob::from_file(File::open(&path).unwrap())
                .unwrap()
                .reader();
            let archive = rars::ArchiveReader::read_path(&path).unwrap();
            let rars::Archive::Rar50Plus(a) = &archive else {
                panic!("{name} is not rar5");
            };
            let mut ranges = Vec::new();
            let mut sizes = Vec::new();
            let mut dictionary = 0;
            for f in a.files() {
                let Ok(info) = f.decoded_compression_info() else {
                    continue;
                };
                if f.is_stored() || f.is_directory() {
                    continue;
                }
                let r = &f.block.data_range;
                ranges.push(r.start as u64..r.end as u64);
                sizes.push(f.unpacked_size);
                dictionary = dictionary.max(info.dictionary_size);
                assert!(
                    info.solid || !name.starts_with("solid") || sizes.len() == 1,
                    "{name}: unexpected non-solid member"
                );
            }
            let jobs: Vec<Job<'_>> = if name.starts_with("solid") {
                vec![Job {
                    raw: &raw,
                    ranges,
                    sizes,
                    dictionary,
                    version: 0,
                }]
            } else {
                (ranges.into_iter().zip(sizes))
                    .map(|(r, s)| Job {
                        raw: &raw,
                        ranges: vec![r],
                        sizes: vec![s],
                        dictionary,
                        version: 0,
                    })
                    .collect()
            };
            for job in &jobs {
                let mut serial = Vec::new();
                unpack_with(job, 1, JOB_BYTES, &mut |d| {
                    serial.extend_from_slice(d);
                    Ok(())
                })
                .unwrap();
                assert_eq!(serial.len() as u64, job.sizes.iter().sum::<u64>(), "{name}");
                for job_bytes in [1, 4096] {
                    let mut parallel = Vec::new();
                    unpack_with(job, 3, job_bytes, &mut |d| {
                        parallel.extend_from_slice(d);
                        Ok(())
                    })
                    .unwrap();
                    assert!(serial == parallel, "{name}");
                }
            }
        }
    }
}
