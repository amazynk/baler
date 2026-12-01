//! Zstandard (RFC 8878), implemented from scratch in safe Rust.
//!
//! Compression cuts input into independent frames compressed in parallel (levels 1–19).
//! Decompression streams any zstd input; frames with a declared size (ours, pzstd's) are
//! decoded on all cores and reassembled in order.

#![feature(mpmc_channel)]
// Hot loops of an entropy codec: forced inlining is measured, not guessed.
#![allow(clippy::inline_always)]

mod bits;
mod decode;
mod encode;
mod fse;
mod huf;
mod matcher;
mod tables;
mod xxhash;

use std::{
    io::{self, BufRead, Read},
    num::NonZeroUsize,
    sync::{Arc, mpmc, mpsc},
    thread,
};

use baler_core::{
    Codec, EncodeOptions, Encoder, Format, Level, Result,
    chunked::{BlockSink, Chunk, ChunkCodec, ChunkedEncoder, Pool},
    io::Blob,
};
use decode::{
    Decoded, Decoder, Entropy, FrameHeader, MAGIC, MAX_BLOCK, SLACK, Window, header_len,
    parse_header,
};

pub(crate) type Error = io::Error;

pub(crate) fn corrupt(msg: &'static str) -> Error {
    Error::new(
        io::ErrorKind::InvalidData,
        format!("corrupt zstd data: {msg}"),
    )
}

/// zstd's own level scale; `Default` is 3 like the reference CLI.
#[must_use]
pub fn zstd_level(level: Level) -> i32 {
    match level {
        Level::Fastest => 1,
        Level::Default | Level::Exact(0) => 3,
        Level::Best => matcher::MAX_LEVEL,
        Level::Exact(n) => n.clamp(1, matcher::MAX_LEVEL),
    }
}

/// Compresses a buffer as a single frame.
#[must_use]
pub fn compress(data: &[u8], level: i32) -> Vec<u8> {
    let mut out = Vec::with_capacity(data.len() / 2 + 64);
    encode::compress_frame(data, level, &mut out);
    out
}

/// Decompresses a complete stream of one or more frames.
pub fn decompress(data: &[u8]) -> io::Result<Vec<u8>> {
    let mut out = Vec::new();
    FrameReader::new(data).read_all(&mut out)?;
    Ok(out)
}

#[derive(Debug, Clone, Copy, Default)]
pub struct Zstd;

impl Codec for Zstd {
    fn format(&self) -> Format {
        Format::Zstd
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

    /// The decoders keep their output (the window, or whole decoded frames) and lend it
    /// out, so nothing is copied into a separate buffer on the way to the reader.
    fn parallel_buf_decoder(
        &self,
        input: Box<dyn BufRead + Send>,
        threads: NonZeroUsize,
    ) -> Result<(Box<dyn BufRead + Send>, bool)> {
        if threads.get() == 1 {
            return Ok((Box::new(FrameReader::new(input)), false));
        }
        Ok((Box::new(ParallelReader::spawn(input, threads)), true))
    }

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
        let level = zstd_level(opts.level);
        let window = matcher::Params::for_level(level, usize::MAX >> 1).window_log;
        // Fast levels: 1 MiB frames keep tables and input in cache and collide less, which
        // measured both faster and smaller. Slow levels: long frames for long matches.
        let chunk = if level < 10 {
            1 << 20
        } else {
            (2usize << window).clamp(4 << 20, 32 << 20)
        };
        let pool = Arc::new(Pool::default());
        let sink = FrameSink(output, pool.clone());
        // Slow levels are bound by the match finder's memory latency, which an SMT sibling
        // hides: two encoders on one core measured 1.35-1.5x the throughput of one (levels
        // 12-19, Zen 5). Fast levels keep to physical cores, where the rest of the pipeline
        // competes for the siblings.
        let threads = if level >= 10 {
            opts.threads
        } else {
            opts.threads
                .min(NonZeroUsize::new(baler_cpu::physical_cores()).unwrap_or(NonZeroUsize::MIN))
        };
        Ok(Box::new(ChunkedEncoder::new(
            FrameCodec { level, pool },
            sink,
            chunk,
            threads,
        )))
    }
}

struct FrameCodec {
    level: i32,
    pool: Arc<Pool>,
}

impl ChunkCodec for FrameCodec {
    type Block = Vec<u8>;

    fn encode(&self, chunk: &Chunk<'_>) -> io::Result<Vec<u8>> {
        // The trailing empty chunk only needs a frame if it is the whole stream.
        if chunk.data.is_empty() && chunk.seq > 0 {
            return Ok(Vec::new());
        }
        let mut out = self.pool.take(chunk.data.len() / 2 + 64);
        encode::compress_frame(chunk.data, self.level, &mut out);
        Ok(out)
    }
}

struct FrameSink<'a>(Box<dyn Encoder + 'a>, Arc<Pool>);

impl BlockSink<Vec<u8>> for FrameSink<'_> {
    type Output = ();

    fn push(&mut self, block: Vec<u8>) -> io::Result<()> {
        self.0.write_all(&block)?;
        self.1.give(block);
        Ok(())
    }

    fn finish(self) -> io::Result<()> {
        self.0.finish()
    }
}

fn read_exact_or_corrupt(
    src: &mut impl Read,
    buf: &mut [u8],
    what: &'static str,
) -> io::Result<()> {
    src.read_exact(buf).map_err(|e| {
        if e.kind() == io::ErrorKind::UnexpectedEof {
            corrupt(what)
        } else {
            e
        }
    })
}

fn read_u32(src: &mut impl Read) -> io::Result<u32> {
    let mut b = [0; 4];
    read_exact_or_corrupt(src, &mut b, "truncated frame")?;
    Ok(u32::from_le_bytes(b))
}

/// Raw bytes of the next frame header (descriptor onwards), or `None` at end of input.
fn next_frame_header(src: &mut impl BufRead) -> io::Result<Option<Vec<u8>>> {
    loop {
        if src.fill_buf()?.is_empty() {
            return Ok(None);
        }
        let magic = read_u32(src)?;
        if magic == MAGIC {
            let mut d = [0];
            read_exact_or_corrupt(src, &mut d, "truncated frame header")?;
            let mut h = vec![0; header_len(d[0])];
            h[0] = d[0];
            read_exact_or_corrupt(src, &mut h[1..], "truncated frame header")?;
            return Ok(Some(h));
        }
        if magic & 0xFFFF_FFF0 != 0x184D_2A50 {
            return Err(corrupt("unknown frame magic"));
        }
        let size = u64::from(read_u32(src)?);
        if io::copy(&mut src.take(size), &mut io::sink())? != size {
            return Err(corrupt("truncated skippable frame"));
        }
    }
}

/// Block header: `(last, kind, size field, content length)`.
fn block_header(h: [u8; 3]) -> io::Result<(bool, u8, usize, usize)> {
    let v = u32::from_le_bytes([h[0], h[1], h[2], 0]);
    let (last, kind, size) = (v & 1 == 1, ((v >> 1) & 3) as u8, (v >> 3) as usize);
    let content = if kind == 1 { 1 } else { size };
    if kind != 1 && size > MAX_BLOCK {
        return Err(corrupt("block larger than 128 KiB"));
    }
    Ok((last, kind, size, content))
}

/// Streaming decoder for any sequence of zstd and skippable frames.
pub struct FrameReader<R> {
    src: R,
    dec: Decoder,
    pos: usize,
    frame: Option<FrameHeader>,
    block: Vec<u8>,
}

impl<R: BufRead> FrameReader<R> {
    pub fn new(src: R) -> Self {
        Self::with_decoder(src, Decoder::new())
    }

    fn with_decoder(src: R, mut dec: Decoder) -> Self {
        dec.out.len = 0;
        Self {
            src,
            dec,
            pos: 0,
            frame: None,
            block: Vec::with_capacity(MAX_BLOCK),
        }
    }

    fn begin(&mut self, raw_header: &[u8]) -> io::Result<()> {
        let header = parse_header(raw_header)?;
        self.dec.start_frame(&header);
        self.pos = 0;
        self.frame = Some(header);
        Ok(())
    }

    /// Decodes everything into `out`; unlike `read_to_end`, never zero-fills spare capacity.
    fn read_all(&mut self, out: &mut Vec<u8>) -> io::Result<()> {
        loop {
            if self.pos < self.dec.out.len {
                out.extend_from_slice(&self.dec.out.buf[self.pos..self.dec.out.len]);
                self.pos = self.dec.out.len;
            }
            if self.frame.is_some() {
                self.step()?;
            } else {
                match next_frame_header(&mut self.src)? {
                    Some(h) => self.begin(&h)?,
                    None => return Ok(()),
                }
            }
        }
    }

    /// Decodes the one frame of `self.src` with `buf` as its window, so the output needs no
    /// copy; returns the buffer, its first `len` bytes the frame's content.
    fn decode_frame_into(&mut self, mut buf: Vec<u8>, size: usize) -> io::Result<Piece> {
        // Room for the whole frame up front: growing would copy what is decoded so far.
        let need = size + MAX_BLOCK + 64;
        if buf.len() < need {
            buf = vec![0; need];
        }
        let window = std::mem::replace(&mut self.dec.out.buf, buf);
        let result = self.decode_frame();
        let buf = std::mem::replace(&mut self.dec.out.buf, window);
        result.map(|()| (buf, 0, self.dec.out.len))
    }

    fn decode_frame(&mut self) -> io::Result<()> {
        let header = next_frame_header(&mut self.src)?.ok_or_else(|| corrupt("missing frame"))?;
        self.begin(&header)?;
        // Nothing is consumed, so the window is never compacted: it is the whole output.
        while self.frame.is_some() {
            self.step()?;
        }
        Ok(())
    }

    /// Decodes one block of the current frame, closing the frame after its last block.
    fn step(&mut self) -> io::Result<()> {
        self.pos -= self.dec.out.compact(self.pos);
        let mut h = [0; 3];
        read_exact_or_corrupt(&mut self.src, &mut h, "truncated block header")?;
        let (last, kind, size, content) = block_header(h)?;
        // Decode straight from the source's buffer when it holds the whole block.
        let direct = self.src.fill_buf()?.len() >= content;
        if !direct {
            self.block.resize(content, 0);
            read_exact_or_corrupt(&mut self.src, &mut self.block, "truncated block")?;
        }
        let data = if direct {
            &self.src.fill_buf()?[..content]
        } else {
            &self.block[..]
        };
        self.dec.block(kind, size, data)?;
        if direct {
            self.src.consume(content);
        }
        if last {
            let header = self.frame.take().expect("in a frame");
            if header
                .content_size
                .is_some_and(|n| n != self.dec.out.produced)
            {
                return Err(corrupt("frame size mismatch"));
            }
            if let Some(want) = self.dec.out.checksum()
                && read_u32(&mut self.src)? != want
            {
                return Err(corrupt("checksum mismatch"));
            }
        }
        Ok(())
    }
}

impl<R: BufRead> Read for FrameReader<R> {
    fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
        loop {
            if self.pos < self.dec.out.len {
                let n = out.len().min(self.dec.out.len - self.pos);
                out[..n].copy_from_slice(&self.dec.out.buf[self.pos..self.pos + n]);
                self.pos += n;
                return Ok(n);
            }
            if out.is_empty() {
                return Ok(0);
            }
            if self.frame.is_some() {
                self.step()?;
            } else {
                match next_frame_header(&mut self.src)? {
                    Some(h) => self.begin(&h)?,
                    None => return Ok(0),
                }
            }
        }
    }
}

impl<R: BufRead> BufRead for FrameReader<R> {
    /// Lends the decoded bytes straight from the window.
    fn fill_buf(&mut self) -> io::Result<&[u8]> {
        while self.pos >= self.dec.out.len {
            if self.frame.is_some() {
                self.step()?;
            } else {
                match next_frame_header(&mut self.src)? {
                    Some(h) => self.begin(&h)?,
                    None => break,
                }
            }
        }
        Ok(&self.dec.out.buf[self.pos..self.dec.out.len])
    }

    fn consume(&mut self, amt: usize) {
        self.pos = (self.pos + amt).min(self.dec.out.len);
    }
}

impl<R> std::fmt::Debug for FrameReader<R> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("FrameReader")
            .field("in_frame", &self.frame.is_some())
            .finish_non_exhaustive()
    }
}

/// Frames up to this declared size are decoded whole on worker threads.
const PARALLEL_FRAME: u64 = 64 << 20;
/// Streamed output is handed over in pieces of about this size when the window is too
/// large to start a fresh buffer per piece.
const PIECE: usize = 1 << 20;
/// Streamed frames with windows up to this size (every level without `--long`) decode
/// into a fresh buffer per piece that is handed over whole; see [`execute`].
const REBASE_WINDOW: usize = 8 << 20;
/// Entropy-decoded blocks queued for the execution thread.
const IN_FLIGHT: usize = 16;

/// Decoded bytes: `buffer[start..end]`.
type Piece = (Vec<u8>, usize, usize);
/// Output of one frame in order: a single buffer, or pieces for a streamed frame.
type Promise = mpsc::Receiver<io::Result<Piece>>;
type Job = (Vec<u8>, mpsc::SyncSender<io::Result<Piece>>);

/// Decodes independent frames concurrently. Output order is kept by queueing one promise
/// per piece in input order.
pub struct ParallelReader {
    order: mpsc::Receiver<Promise>,
    promise: Option<Promise>,
    /// The piece being read; its start advances as it is read.
    current: Piece,
    /// Read pieces go back to the workers (and the streaming executor), which decode the
    /// next output into them: their memory is reused, not allocated and zeroed again.
    spare: mpmc::Sender<Vec<u8>>,
}

/// See [`Codec::decoded_size`]: walks the frames of a whole `.zst` file by their headers.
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
        let mut descriptor = [0u8];
        read(at + 4, &mut descriptor)?;
        let mut header = [0u8; 14];
        let header = &mut header[..header_len(descriptor[0])];
        read(at + 4, header)?;
        let frame = parse_header(header).ok()?;
        total = total.checked_add(frame.content_size?)?;
        at += 4 + header.len() as u64;
        loop {
            let mut b = [0u8; 4];
            read(at, &mut b[..3])?;
            let block = u32::from_le_bytes(b);
            at += 3 + match (block >> 1) & 3 {
                1 => 1,
                3 => return None,
                _ => u64::from(block >> 3),
            };
            if block & 1 == 1 {
                break;
            }
        }
        at += if frame.checksum { 4 } else { 0 };
        frames += 1;
    }
    (at == len && frames > 0).then_some(total)
}

impl ParallelReader {
    #[must_use]
    pub fn spawn(src: Box<dyn BufRead + Send>, threads: NonZeroUsize) -> Self {
        let (order_tx, order) = mpsc::sync_channel::<Promise>(threads.get() * 2);
        let (jobs_tx, jobs_rx) = mpmc::sync_channel::<Job>(threads.get());
        let (spare, spares) = mpmc::sync_channel::<Vec<u8>>(threads.get() * 2);
        for _ in 0..threads.get() {
            let (jobs, spares) = (jobs_rx.clone(), spares.clone());
            thread::spawn(move || {
                let mut dec = Some(Decoder::new());
                for (frame, reply) in jobs {
                    let mut reader =
                        FrameReader::with_decoder(&frame[..], dec.take().expect("reused"));
                    let size = parse_header(&frame[4..]).map_or(0, |h| h.content_size.unwrap_or(0));
                    let buf = spares.try_recv().unwrap_or_default();
                    let result = reader.decode_frame_into(buf, size as usize);
                    dec = Some(reader.dec);
                    let _ = reply.send(result);
                }
            });
        }
        thread::spawn(move || {
            if let Err(e) = split(src, &order_tx, &jobs_tx, &spares) {
                let _ = order_tx.send(ready(Err(e)));
            }
        });
        Self {
            order,
            promise: None,
            current: (Vec::new(), 0, 0),
            spare,
        }
    }
}

fn ready(result: io::Result<Piece>) -> Promise {
    let (tx, rx) = mpsc::sync_channel(1);
    let _ = tx.send(result);
    rx
}

/// Reader thread: farms out frames with a declared size, streams the rest itself.
fn split(
    mut src: Box<dyn BufRead + Send>,
    order: &mpsc::SyncSender<Promise>,
    jobs: &mpmc::Sender<Job>,
    buffers: &mpmc::Receiver<Vec<u8>>,
) -> io::Result<()> {
    let gone = || io::Error::other("zstd reader dropped");
    while let Some(raw_header) = next_frame_header(&mut src)? {
        let header = parse_header(&raw_header)?;
        if header.content_size.is_some_and(|n| n <= PARALLEL_FRAME) {
            let mut frame = MAGIC.to_le_bytes().to_vec();
            frame.extend_from_slice(&raw_header);
            loop {
                let mut h = [0; 3];
                read_exact_or_corrupt(&mut src, &mut h, "truncated block header")?;
                let (last, _, _, content) = block_header(h)?;
                frame.extend_from_slice(&h);
                let at = frame.len();
                frame.resize(at + content, 0);
                read_exact_or_corrupt(&mut src, &mut frame[at..], "truncated block")?;
                if last {
                    if header.checksum {
                        frame.extend_from_slice(&read_u32(&mut src)?.to_le_bytes());
                    }
                    break;
                }
            }
            let (tx, rx) = mpsc::sync_channel(1);
            order.send(rx).map_err(|_| gone())?;
            jobs.send((frame, tx)).map_err(|_| gone())?;
        } else {
            stream_frame(&mut src, &header, order, buffers)?;
        }
    }
    Ok(())
}

enum Step {
    Block(Decoded),
    End(Option<u32>),
}

/// Decodes one frame on two threads: this one reads blocks and entropy-decodes them while
/// a second executes sequences into the window, hashes, and emits pieces.
fn stream_frame(
    src: &mut Box<dyn BufRead + Send>,
    header: &FrameHeader,
    order: &mpsc::SyncSender<Promise>,
    buffers: &mpmc::Receiver<Vec<u8>>,
) -> io::Result<()> {
    let stopped = || io::Error::other("zstd stream stopped");
    // Pieces are 8-16 MiB when handed over whole (see `execute`), 1 MiB otherwise.
    let (piece_tx, pieces) = mpsc::sync_channel(1);
    order.send(pieces).map_err(|_| stopped())?;
    let (work_tx, work) = mpsc::sync_channel::<io::Result<Step>>(IN_FLIGHT);
    let (spare_tx, spare) = mpsc::channel::<Decoded>();
    thread::scope(|s| {
        s.spawn(move || {
            if let Err(e) = execute(header, &work, &spare_tx, &piece_tx, buffers) {
                let _ = piece_tx.send(Err(e));
            }
        });
        let mut entropy = Entropy::new();
        let mut block = Vec::with_capacity(MAX_BLOCK);
        let mut read_blocks = || -> io::Result<bool> {
            loop {
                let mut h = [0; 3];
                read_exact_or_corrupt(src, &mut h, "truncated block header")?;
                let (last, kind, size, content) = block_header(h)?;
                let mut d = spare.try_recv().unwrap_or_else(|_| Decoded::new());
                // Straight from the source's buffer when it holds the whole block.
                if src.fill_buf()?.len() >= content {
                    entropy.decode(kind, size, &src.fill_buf()?[..content], &mut d)?;
                    src.consume(content);
                } else {
                    block.resize(content, 0);
                    read_exact_or_corrupt(src, &mut block, "truncated block")?;
                    entropy.decode(kind, size, &block, &mut d)?;
                }
                if work_tx.send(Ok(Step::Block(d))).is_err() {
                    return Ok(false);
                }
                if last {
                    let checksum = if header.checksum {
                        Some(read_u32(src)?)
                    } else {
                        None
                    };
                    return Ok(work_tx.send(Ok(Step::End(checksum))).is_ok());
                }
            }
        };
        match read_blocks() {
            Ok(true) => Ok(()),
            // The execution thread already reported its error downstream.
            Ok(false) => Err(stopped()),
            Err(e) => {
                let _ = work_tx.send(Err(e));
                Err(stopped())
            }
        }
    })
}

/// Executes a streamed frame's blocks and emits its output in pieces.
///
/// With a window of at most [`REBASE_WINDOW`], each piece is a buffer of its own that is
/// handed over whole once full; the next one starts with a copy of just the window, so the
/// output is copied about `window / piece` times (a quarter or less). Larger windows keep
/// one buffer that slides (moved once at least as much can go as is kept) and copy each piece out of it.
fn execute(
    header: &FrameHeader,
    work: &mpsc::Receiver<io::Result<Step>>,
    spare: &mpsc::Sender<Decoded>,
    pieces: &mpsc::SyncSender<io::Result<Piece>>,
    buffers: &mpmc::Receiver<Vec<u8>>,
) -> io::Result<()> {
    let stopped = || io::Error::other("zstd stream stopped");
    let mut w = Window::new();
    w.start_frame(header);
    let history = w.history();
    let rebase = history <= REBASE_WINDOW;
    let size = history + history.saturating_mul(4).clamp(8 << 20, 16 << 20) + MAX_BLOCK + SLACK;
    // Read buffers come back from the reader; any long enough is reused.
    let buffer = || {
        buffers
            .try_recv()
            .ok()
            .filter(|b| b.len() >= size)
            .unwrap_or_else(|| vec![0; size])
    };
    if rebase {
        w.buf = buffer();
    }
    let mut pos = 0;
    for step in work {
        match step? {
            Step::Block(d) => {
                if !rebase {
                    pos -= w.compact(pos);
                } else if w.len + MAX_BLOCK + SLACK > w.buf.len() {
                    let (full, end) = w.rebase(buffer());
                    pieces.send(Ok((full, pos, end))).map_err(|_| stopped())?;
                    pos = w.len;
                }
                w.execute(&d)?;
                let _ = spare.send(d);
                if !rebase && w.len - pos >= PIECE {
                    let piece = w.buf[pos..w.len].to_vec();
                    let n = piece.len();
                    pieces.send(Ok((piece, 0, n))).map_err(|_| stopped())?;
                    pos = w.len;
                }
            }
            Step::End(checksum) => {
                if header.content_size.is_some_and(|n| n != w.produced) {
                    return Err(corrupt("frame size mismatch"));
                }
                if checksum.is_some() && checksum != w.checksum() {
                    return Err(corrupt("checksum mismatch"));
                }
                if pos < w.len {
                    let piece = (std::mem::take(&mut w.buf), pos, w.len);
                    pieces.send(Ok(piece)).map_err(|_| stopped())?;
                }
                return Ok(());
            }
        }
    }
    Err(stopped())
}

impl Read for ParallelReader {
    fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
        if out.is_empty() {
            return Ok(0);
        }
        let available = self.fill_buf()?;
        let n = available.len().min(out.len());
        out[..n].copy_from_slice(&available[..n]);
        self.consume(n);
        Ok(n)
    }
}

impl BufRead for ParallelReader {
    /// Lends the decoded frames as they are, without copying them into a buffer.
    fn fill_buf(&mut self) -> io::Result<&[u8]> {
        while self.current.1 >= self.current.2 {
            if let Some(promise) = &self.promise
                && let Ok(piece) = promise.recv()
            {
                let spent = std::mem::replace(&mut self.current, piece?);
                if spent.0.capacity() > 0 {
                    let _ = self.spare.try_send(spent.0);
                }
                continue;
            }
            match self.order.recv() {
                Ok(next) => self.promise = Some(next),
                Err(_) => break,
            }
        }
        let (buf, start, end) = &self.current;
        Ok(&buf[*start..*end])
    }

    fn consume(&mut self, amt: usize) {
        self.current.1 = (self.current.1 + amt).min(self.current.2);
    }
}

impl std::fmt::Debug for ParallelReader {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("ParallelReader")
    }
}

#[cfg(test)]
mod tests;
