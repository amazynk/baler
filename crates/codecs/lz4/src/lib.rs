//! LZ4 frame format for baler, on top of `lz4_flex`'s safe block codec.
//!
//! Compression writes independent 4 MiB blocks compressed on all cores; each block carries
//! its own xxh32 (computed on the workers, unlike a whole-content checksum). Decompression
//! hands independent blocks to worker threads and reassembles them in order; frames with
//! linked blocks (`lz4 -BD`) are decoded sequentially.

#![feature(mpmc_channel)]

use std::{
    hash::Hasher as _,
    io::{self, BufRead, Read},
    num::NonZeroUsize,
    sync::{Arc, Mutex, mpmc, mpsc},
    thread,
};

use baler_core::{
    Codec, EncodeOptions, Encoder, Format, Result,
    chunked::{BlockSink, Chunk, ChunkCodec, ChunkedEncoder},
    io::Blob,
};
use lz4_flex::block::{
    compress_into, decompress_into, decompress_into_with_dict, get_maximum_output_size,
};
use twox_hash::XxHash32;

const MAGIC: u32 = 0x184D_2204;
/// Block size written by the encoder (`BD` code 7, the largest the format allows).
pub const BLOCK: usize = 4 << 20;
/// Linked blocks may reference this much preceding output.
const WINDOW: usize = 64 << 10;
/// Independent blocks are batched into jobs of about this much output.
const JOB: usize = 4 << 20;

fn corrupt(msg: &str) -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidData,
        format!("corrupt lz4 data: {msg}"),
    )
}

fn xxh32(data: &[u8]) -> u32 {
    XxHash32::oneshot(0, data)
}

/// Recycles large buffers *with their length*, so reusing one never re-zeroes it.
#[derive(Debug, Default)]
struct Buffers(Mutex<Vec<Vec<u8>>>);

impl Buffers {
    /// A buffer of at least `len` initialised bytes (contents unspecified).
    fn take(&self, len: usize) -> Vec<u8> {
        let mut v = self
            .0
            .lock()
            .ok()
            .and_then(|mut p| p.pop())
            .unwrap_or_default();
        if v.len() < len {
            v.resize(len, 0);
        }
        v
    }

    fn give(&self, v: Vec<u8>) {
        if let Ok(mut p) = self.0.lock()
            && p.len() < 64
        {
            p.push(v);
        }
    }
}

#[derive(Debug, Clone, Copy, Default)]
pub struct Lz4;

impl Codec for Lz4 {
    fn format(&self) -> Format {
        Format::Lz4
    }

    fn decoder<'a>(
        &self,
        input: Box<dyn BufRead + Send + 'a>,
    ) -> Result<Box<dyn Read + Send + 'a>> {
        Ok(Box::new(FrameReader::new(input)))
    }

    fn parallel_decoder(
        &self,
        input: Box<dyn BufRead + Send>,
        threads: NonZeroUsize,
    ) -> Result<Box<dyn Read + Send>> {
        if threads.get() == 1 {
            return Ok(Box::new(FrameReader::new(input)));
        }
        Ok(Box::new(ParallelReader::spawn(input, threads)))
    }

    /// `lz4_flex` has a single (fast) level, so the level is ignored.
    /// The sum of every frame's content size, walking frame and block headers only; `None`
    /// if any frame leaves its size out.
    fn decoded_size(&self, data: &Blob) -> Option<u64> {
        frames_content_size(data)
    }

    fn encoder<'a>(
        &self,
        output: Box<dyn Encoder + 'a>,
        opts: &EncodeOptions,
    ) -> Result<Box<dyn Encoder + 'a>> {
        let bufs = Arc::new(Buffers::default());
        let sink = FrameSink {
            out: output,
            bufs: bufs.clone(),
            started: false,
        };
        Ok(Box::new(ChunkedEncoder::new(
            BlockCodec(bufs),
            sink,
            BLOCK,
            opts.threads,
        )))
    }
}

/// A framed block (size word, data, checksum) in the first `len` bytes of `buf`.
struct Framed {
    buf: Vec<u8>,
    len: usize,
}

struct BlockCodec(Arc<Buffers>);

impl ChunkCodec for BlockCodec {
    type Block = Framed;

    fn encode(&self, chunk: &Chunk<'_>) -> io::Result<Framed> {
        let data = chunk.data;
        if data.is_empty() {
            return Ok(Framed {
                buf: Vec::new(),
                len: 0,
            });
        }
        let mut buf = self.0.take(get_maximum_output_size(data.len()) + 8);
        let end = buf.len() - 4;
        let n = compress_into(data, &mut buf[4..end]).map_err(io::Error::other)?;
        let size = if n < data.len() {
            n as u32
        } else {
            buf[4..4 + data.len()].copy_from_slice(data);
            data.len() as u32 | 0x8000_0000
        };
        let n = (size & 0x7FFF_FFFF) as usize;
        buf[..4].copy_from_slice(&size.to_le_bytes());
        let sum = xxh32(&buf[4..4 + n]);
        buf[4 + n..8 + n].copy_from_slice(&sum.to_le_bytes());
        Ok(Framed { buf, len: n + 8 })
    }
}

struct FrameSink<'a> {
    out: Box<dyn Encoder + 'a>,
    bufs: Arc<Buffers>,
    started: bool,
}

impl BlockSink<Framed> for FrameSink<'_> {
    type Output = ();

    fn push(&mut self, block: Framed) -> io::Result<()> {
        if !self.started {
            // Version 01, independent blocks, block checksums; 4 MiB blocks.
            let desc = [0x70, 0x70];
            let mut header = MAGIC.to_le_bytes().to_vec();
            header.extend_from_slice(&desc);
            header.push((xxh32(&desc) >> 8) as u8);
            self.out.write_all(&header)?;
            self.started = true;
        }
        self.out.write_all(&block.buf[..block.len])?;
        self.bufs.give(block.buf);
        Ok(())
    }

    fn finish(mut self) -> io::Result<()> {
        self.out.write_all(&[0; 4])?;
        self.out.finish()
    }
}

/// See [`Codec::decoded_size`]: walks the frames of a whole `.lz4` file by their headers.
fn frames_content_size(data: &Blob) -> Option<u64> {
    let read = |at: u64, buf: &mut [u8]| data.read_exact_at(buf, at).ok();
    let u32_at = |at: u64| {
        let mut b = [0u8; 4];
        read(at, &mut b).map(|()| u32::from_le_bytes(b))
    };
    let (len, mut at, mut total, mut frames) = (data.len(), 0u64, 0u64, 0u32);
    while at < len {
        let magic = u32_at(at)?;
        if magic & 0xFFFF_FFF0 == 0x184D_2A50 {
            at = at.checked_add(8 + u64::from(u32_at(at + 4)?))?;
            continue;
        }
        if magic != MAGIC {
            return None;
        }
        let mut head = [0u8; 10];
        read(at + 4, &mut head)?;
        let flg = head[0];
        if flg & 0b1000 == 0 || flg & 1 != 0 {
            return None;
        }
        let size = u64::from_le_bytes(head[2..10].try_into().expect("8 bytes"));
        total = total.checked_add(size)?;
        at += 4 + 2 + 8 + 1;
        let block_checksum = if flg & 0b1_0000 != 0 { 4 } else { 0 };
        loop {
            let word = u32_at(at)?;
            at += 4;
            if word == 0 {
                break;
            }
            at += u64::from(word & 0x7FFF_FFFF) + block_checksum;
        }
        at += if flg & 0b100 != 0 { 4 } else { 0 };
        frames += 1;
    }
    (at == len && frames > 0).then_some(total)
}

#[derive(Debug, Clone, Copy)]
struct FrameHeader {
    independent: bool,
    block_checksum: bool,
    content_size: Option<u64>,
    content_checksum: bool,
    block_max: usize,
}

fn read_exact_or_corrupt(src: &mut impl Read, buf: &mut [u8], what: &str) -> io::Result<()> {
    src.read_exact(buf).map_err(|e| {
        if e.kind() == io::ErrorKind::UnexpectedEof {
            corrupt(what)
        } else {
            e
        }
    })
}

fn read_u32(src: &mut impl Read, what: &str) -> io::Result<u32> {
    let mut b = [0; 4];
    read_exact_or_corrupt(src, &mut b, what)?;
    Ok(u32::from_le_bytes(b))
}

/// Parses the next frame header, skipping skippable frames; `None` at end of input.
fn next_frame(src: &mut impl BufRead) -> io::Result<Option<FrameHeader>> {
    loop {
        if src.fill_buf()?.is_empty() {
            return Ok(None);
        }
        let magic = read_u32(src, "truncated frame")?;
        if magic & 0xFFFF_FFF0 == 0x184D_2A50 {
            let size = u64::from(read_u32(src, "truncated skippable frame")?);
            if io::copy(&mut src.take(size), &mut io::sink())? != size {
                return Err(corrupt("truncated skippable frame"));
            }
            continue;
        }
        if magic != MAGIC {
            return Err(corrupt("unknown frame magic"));
        }
        let mut desc = [0; 2];
        read_exact_or_corrupt(src, &mut desc, "truncated frame header")?;
        let [flg, bd] = desc;
        if flg >> 6 != 1 || flg & 0b10 != 0 || bd & 0x8F != 0 {
            return Err(corrupt("unsupported frame descriptor"));
        }
        if flg & 1 != 0 {
            return Err(corrupt("dictionaries are not supported"));
        }
        let block_max = match (bd >> 4) & 7 {
            4 => 64 << 10,
            5 => 256 << 10,
            6 => 1 << 20,
            7 => 4 << 20,
            _ => return Err(corrupt("invalid block size")),
        };
        let mut all = desc.to_vec();
        let content_size = if flg & 0b1000 != 0 {
            let mut b = [0; 8];
            read_exact_or_corrupt(src, &mut b, "truncated frame header")?;
            all.extend_from_slice(&b);
            Some(u64::from_le_bytes(b))
        } else {
            None
        };
        let mut hc = [0];
        read_exact_or_corrupt(src, &mut hc, "truncated frame header")?;
        if hc[0] != (xxh32(&all) >> 8) as u8 {
            return Err(corrupt("frame header checksum mismatch"));
        }
        return Ok(Some(FrameHeader {
            independent: flg & 0b10_0000 != 0,
            block_checksum: flg & 0b1_0000 != 0,
            content_size,
            content_checksum: flg & 0b100 != 0,
            block_max,
        }));
    }
}

/// One block's place in a buffer of compressed blocks.
#[derive(Debug, Clone, Copy)]
struct BlockRef {
    start: usize,
    len: usize,
    raw: bool,
    checksum: Option<u32>,
}

/// Appends the next block of `frame` to `buf`; `None` at the end mark.
fn read_block(
    src: &mut impl Read,
    frame: &FrameHeader,
    buf: &mut Vec<u8>,
) -> io::Result<Option<BlockRef>> {
    let word = read_u32(src, "truncated block header")?;
    if word == 0 {
        return Ok(None);
    }
    let len = (word & 0x7FFF_FFFF) as usize;
    if len > frame.block_max {
        return Err(corrupt("block larger than the frame's maximum"));
    }
    let start = buf.len();
    buf.resize(start + len, 0);
    read_exact_or_corrupt(src, &mut buf[start..], "truncated block")?;
    let checksum = if frame.block_checksum {
        Some(read_u32(src, "truncated block checksum")?)
    } else {
        None
    };
    Ok(Some(BlockRef {
        start,
        len,
        raw: word & 0x8000_0000 != 0,
        checksum,
    }))
}

/// Decodes one block into `out`, returning its length; `dict` is preceding output.
fn decode_block(
    input: &[u8],
    b: &BlockRef,
    out: &mut [u8],
    dict: &[u8],
    block_max: usize,
) -> io::Result<usize> {
    let src = &input[b.start..b.start + b.len];
    if b.checksum.is_some_and(|c| c != xxh32(src)) {
        return Err(corrupt("block checksum mismatch"));
    }
    if b.raw {
        out[..src.len()].copy_from_slice(src);
        return Ok(src.len());
    }
    let out = &mut out[..block_max];
    if dict.is_empty() {
        decompress_into(src, out)
    } else {
        decompress_into_with_dict(src, out, dict)
    }
    .map_err(|e| corrupt(&e.to_string()))
}

/// Tracks the end-of-frame checks over the frame's output.
struct Check {
    hasher: Option<XxHash32>,
    produced: u64,
}

impl Check {
    fn new(frame: &FrameHeader) -> Self {
        Self {
            hasher: frame.content_checksum.then(|| XxHash32::with_seed(0)),
            produced: 0,
        }
    }

    fn update(&mut self, data: &[u8]) {
        if let Some(h) = &mut self.hasher {
            h.write(data);
        }
        self.produced += data.len() as u64;
    }

    fn finish(&self, size: Option<u64>, checksum: Option<u32>) -> io::Result<()> {
        if size.is_some_and(|n| n != self.produced) {
            return Err(corrupt("content size mismatch"));
        }
        if let (Some(h), Some(want)) = (&self.hasher, checksum)
            && h.finish_32() != want
        {
            return Err(corrupt("content checksum mismatch"));
        }
        Ok(())
    }
}

fn read_trailer(src: &mut impl Read, frame: &FrameHeader) -> io::Result<Option<u32>> {
    if frame.content_checksum {
        read_u32(src, "truncated content checksum").map(Some)
    } else {
        Ok(None)
    }
}

/// Decodes blocks of a frame one at a time, keeping the window that linked blocks need.
struct Sequential {
    frame: FrameHeader,
    history: Vec<u8>,
    input: Vec<u8>,
}

impl Sequential {
    fn new(frame: FrameHeader) -> Self {
        Self {
            frame,
            history: Vec::new(),
            input: Vec::new(),
        }
    }

    /// Decodes the next block into `out` (resized to fit); `false` at the end mark.
    fn block(&mut self, src: &mut impl Read, out: &mut Vec<u8>) -> io::Result<bool> {
        self.input.clear();
        let Some(b) = read_block(src, &self.frame, &mut self.input)? else {
            return Ok(false);
        };
        if out.len() < self.frame.block_max {
            out.resize(self.frame.block_max, 0);
        }
        let dict = if self.frame.independent {
            &[][..]
        } else {
            &self.history
        };
        let n = decode_block(&self.input, &b, out, dict, self.frame.block_max)?;
        out.truncate(n);
        if !self.frame.independent {
            if n >= WINDOW {
                self.history.clear();
            }
            self.history.extend_from_slice(&out[n - n.min(WINDOW)..]);
            let excess = self.history.len().saturating_sub(WINDOW);
            self.history.drain(..excess);
        }
        Ok(true)
    }
}

/// Single-threaded decoder for any sequence of lz4 and skippable frames.
pub struct FrameReader<R> {
    src: R,
    frame: Option<(Sequential, Check)>,
    out: Vec<u8>,
    pos: usize,
}

impl<R: BufRead> FrameReader<R> {
    pub fn new(src: R) -> Self {
        Self {
            src,
            frame: None,
            out: Vec::new(),
            pos: 0,
        }
    }
}

impl<R: BufRead> Read for FrameReader<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        loop {
            if self.pos < self.out.len() {
                let n = buf.len().min(self.out.len() - self.pos);
                buf[..n].copy_from_slice(&self.out[self.pos..self.pos + n]);
                self.pos += n;
                return Ok(n);
            }
            if buf.is_empty() {
                return Ok(0);
            }
            self.pos = 0;
            self.out.clear();
            match &mut self.frame {
                Some((seq, check)) => {
                    if seq.block(&mut self.src, &mut self.out)? {
                        check.update(&self.out);
                    } else {
                        let trailer = read_trailer(&mut self.src, &seq.frame)?;
                        check.finish(seq.frame.content_size, trailer)?;
                        self.frame = None;
                    }
                }
                None => match next_frame(&mut self.src)? {
                    Some(f) => self.frame = Some((Sequential::new(f), Check::new(&f))),
                    None => return Ok(0),
                },
            }
        }
    }
}

impl<R> std::fmt::Debug for FrameReader<R> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("FrameReader")
            .field("in_frame", &self.frame.is_some())
            .finish_non_exhaustive()
    }
}

/// Decoded output in the first `len` bytes of `buf`.
struct Piece {
    buf: Vec<u8>,
    len: usize,
}

type Promise = mpsc::Receiver<io::Result<Piece>>;

enum Item {
    Start(FrameHeader),
    Data(Promise),
    End {
        size: Option<u64>,
        checksum: Option<u32>,
    },
}

struct Job {
    input: Vec<u8>,
    blocks: Vec<BlockRef>,
    block_max: usize,
    reply: mpsc::SyncSender<io::Result<Piece>>,
}

/// Decodes independent blocks on worker threads, emitting output in input order.
pub struct ParallelReader {
    pieces: mpsc::Receiver<io::Result<Piece>>,
    bufs: Arc<Buffers>,
    current: Piece,
    pos: usize,
    failed: bool,
}

impl ParallelReader {
    #[must_use]
    pub fn spawn(src: Box<dyn BufRead + Send>, threads: NonZeroUsize) -> Self {
        let bufs = Arc::new(Buffers::default());
        let (order_tx, order) = mpsc::sync_channel::<Item>(threads.get() * 2);
        let (jobs_tx, jobs_rx) = mpmc::sync_channel::<Job>(threads.get());
        for _ in 0..threads.get() {
            let (jobs, bufs) = (jobs_rx.clone(), bufs.clone());
            thread::spawn(move || {
                for job in jobs {
                    let result = decode_job(&job, &bufs);
                    bufs.give(job.input);
                    let _ = job.reply.send(result);
                }
            });
        }
        let reader_bufs = bufs.clone();
        thread::spawn(move || {
            if let Err(e) = split(src, &order_tx, &jobs_tx, &reader_bufs) {
                let _ = order_tx.send(Item::Data(ready(Err(e))));
            }
        });
        // Content checksums are sequential, so they get a thread of their own.
        let (pieces_tx, pieces) = mpsc::sync_channel(4);
        thread::spawn(move || {
            if let Err(e) = sequence(&order, &pieces_tx) {
                let _ = pieces_tx.send(Err(e));
            }
        });
        Self {
            pieces,
            bufs,
            current: Piece {
                buf: Vec::new(),
                len: 0,
            },
            pos: 0,
            failed: false,
        }
    }
}

fn decode_job(job: &Job, bufs: &Buffers) -> io::Result<Piece> {
    let need = job
        .blocks
        .iter()
        .map(|b| if b.raw { b.len } else { job.block_max })
        .sum();
    let mut buf = bufs.take(need);
    let mut len = 0;
    for b in &job.blocks {
        len += decode_block(&job.input, b, &mut buf[len..], &[], job.block_max)?;
    }
    Ok(Piece { buf, len })
}

fn ready(result: io::Result<Piece>) -> Promise {
    let (tx, rx) = mpsc::sync_channel(1);
    let _ = tx.send(result);
    rx
}

/// Reader thread: walks frames, batching independent blocks into jobs.
fn split(
    mut src: Box<dyn BufRead + Send>,
    order: &mpsc::SyncSender<Item>,
    jobs: &mpmc::Sender<Job>,
    bufs: &Buffers,
) -> io::Result<()> {
    let gone = || io::Error::other("lz4 reader dropped");
    while let Some(frame) = next_frame(&mut src)? {
        order.send(Item::Start(frame)).map_err(|_| gone())?;
        if frame.independent {
            let mut done = false;
            while !done {
                let mut input = bufs.take(0);
                input.clear();
                let mut blocks = Vec::new();
                let mut out = 0;
                while out < JOB {
                    let Some(b) = read_block(&mut src, &frame, &mut input)? else {
                        done = true;
                        break;
                    };
                    out += frame.block_max;
                    blocks.push(b);
                }
                if blocks.is_empty() {
                    bufs.give(input);
                    continue;
                }
                let (tx, rx) = mpsc::sync_channel(1);
                order.send(Item::Data(rx)).map_err(|_| gone())?;
                let job = Job {
                    input,
                    blocks,
                    block_max: frame.block_max,
                    reply: tx,
                };
                jobs.send(job).map_err(|_| gone())?;
            }
        } else {
            let mut seq = Sequential::new(frame);
            loop {
                let mut out = bufs.take(0);
                out.clear();
                if !seq.block(&mut src, &mut out)? {
                    break;
                }
                let len = out.len();
                let piece = Piece { buf: out, len };
                order
                    .send(Item::Data(ready(Ok(piece))))
                    .map_err(|_| gone())?;
            }
        }
        let checksum = read_trailer(&mut src, &frame)?;
        let end = Item::End {
            size: frame.content_size,
            checksum,
        };
        order.send(end).map_err(|_| gone())?;
    }
    Ok(())
}

impl Read for ParallelReader {
    fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
        if self.failed {
            return Err(corrupt("stream already failed"));
        }
        let result = self.next(out);
        self.failed = result.is_err();
        result
    }
}

impl ParallelReader {
    fn next(&mut self, out: &mut [u8]) -> io::Result<usize> {
        loop {
            if self.pos < self.current.len {
                let n = out.len().min(self.current.len - self.pos);
                out[..n].copy_from_slice(&self.current.buf[self.pos..self.pos + n]);
                self.pos += n;
                return Ok(n);
            }
            if out.is_empty() {
                return Ok(0);
            }
            let Ok(piece) = self.pieces.recv() else {
                return Ok(0);
            };
            let old = std::mem::replace(&mut self.current, piece?);
            self.bufs.give(old.buf);
            self.pos = 0;
        }
    }
}

/// Resolves pieces in order and runs the end-of-frame checks.
fn sequence(
    order: &mpsc::Receiver<Item>,
    pieces: &mpsc::SyncSender<io::Result<Piece>>,
) -> io::Result<()> {
    let mut check = None;
    for item in order {
        match item {
            Item::Start(frame) => check = Some(Check::new(&frame)),
            Item::Data(promise) => {
                let piece = promise
                    .recv()
                    .map_err(|_| io::Error::other("lz4 worker exited"))??;
                if let Some(c) = &mut check {
                    c.update(&piece.buf[..piece.len]);
                }
                if pieces.send(Ok(piece)).is_err() {
                    return Ok(());
                }
            }
            Item::End { size, checksum } => {
                if let Some(c) = check.take() {
                    c.finish(size, checksum)?;
                }
            }
        }
    }
    Ok(())
}

impl std::fmt::Debug for ParallelReader {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("ParallelReader")
    }
}

#[cfg(test)]
mod tests;
