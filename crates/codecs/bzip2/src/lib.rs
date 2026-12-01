//! bzip2 for baler, on top of the `bzip2` crate's pure-Rust `libbz2-rs-sys` backend.
//!
//! Compression works like pbzip2: each input chunk becomes an independent bzip2 stream,
//! compressed on all cores and concatenated (multi-stream files are standard bzip2).
//! Decompression works like lbzip2: a scanner thread finds the bit-aligned block magics,
//! each block is re-wrapped as a one-block stream and decoded on a worker, and output is
//! emitted in order while the stream CRCs are checked. A magic that turns out to be a
//! coincidence inside compressed data is handled by merging it back into its block.

#![feature(mpmc_channel)]

mod bits;

use std::{
    io::{self, BufRead, Read},
    num::NonZeroUsize,
    sync::{Arc, mpmc, mpsc},
    thread,
};

use baler_core::{
    Codec, EncodeOptions, Encoder, Format, Level, Result,
    chunked::{BlockSink, Chunk, ChunkCodec, ChunkedEncoder, Pool},
};
use bits::{BitWriter, read_bits};
use bzip2::{Action, Compress, Compression, Decompress, Status, bufread::MultiBzDecoder};

const BLOCK_MAGIC: u64 = 0x3141_5926_5359;
const EOS_MAGIC: u64 = 0x1772_4538_5090;
/// No genuine block comes close to this many compressed bytes.
const MAX_SEGMENT: u64 = 8 << 20;

fn corrupt(msg: &str) -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidData,
        format!("corrupt bzip2 data: {msg}"),
    )
}

/// bzip2's block-size digit; `Default` is 9 like the reference CLI.
#[must_use]
pub fn bzip2_level(level: Level) -> u32 {
    match level {
        Level::Fastest => 1,
        Level::Default | Level::Best | Level::Exact(0) => 9,
        Level::Exact(n) => n.clamp(1, 9) as u32,
    }
}

#[derive(Debug, Clone, Copy, Default)]
pub struct Bzip2;

impl Codec for Bzip2 {
    fn format(&self) -> Format {
        Format::Bzip2
    }

    fn decoder<'a>(
        &self,
        input: Box<dyn BufRead + Send + 'a>,
    ) -> Result<Box<dyn Read + Send + 'a>> {
        Ok(Box::new(MultiBzDecoder::new(input)))
    }

    fn parallel_decoder(
        &self,
        input: Box<dyn BufRead + Send>,
        threads: NonZeroUsize,
    ) -> Result<Box<dyn Read + Send>> {
        if threads.get() == 1 {
            return Ok(Box::new(MultiBzDecoder::new(input)));
        }
        Ok(Box::new(ParallelReader::spawn(input, threads)))
    }

    fn encoder<'a>(
        &self,
        output: Box<dyn Encoder + 'a>,
        opts: &EncodeOptions,
    ) -> Result<Box<dyn Encoder + 'a>> {
        let level = bzip2_level(opts.level);
        let pool = Arc::new(Pool::default());
        let sink = StreamSink(output, pool.clone());
        Ok(Box::new(ChunkedEncoder::new(
            StreamCodec { level, pool },
            sink,
            level as usize * 100_000,
            opts.threads,
        )))
    }
}

/// Compresses a buffer as one complete bzip2 stream.
pub fn compress(data: &[u8], level: u32, out: &mut Vec<u8>) -> io::Result<()> {
    let mut c = Compress::new(Compression::new(level), 30);
    out.reserve(data.len() + data.len() / 64 + 1024);
    loop {
        if out.len() == out.capacity() {
            out.reserve(64 << 10);
        }
        let done = c.total_in() as usize;
        match c.compress_vec(&data[done..], out, Action::Finish) {
            Ok(Status::StreamEnd) => return Ok(()),
            Ok(_) => {}
            Err(e) => return Err(io::Error::other(e)),
        }
    }
}

struct StreamCodec {
    level: u32,
    pool: Arc<Pool>,
}

impl ChunkCodec for StreamCodec {
    type Block = Vec<u8>;

    fn encode(&self, chunk: &Chunk<'_>) -> io::Result<Vec<u8>> {
        // The trailing empty chunk only needs a stream if it is the whole input.
        if chunk.data.is_empty() && chunk.seq > 0 {
            return Ok(Vec::new());
        }
        let mut out = self.pool.take(chunk.data.len() / 3 + 1024);
        compress(chunk.data, self.level, &mut out)?;
        Ok(out)
    }
}

struct StreamSink<'a>(Box<dyn Encoder + 'a>, Arc<Pool>);

impl BlockSink<Vec<u8>> for StreamSink<'_> {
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

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Kind {
    /// Everything before the first magic: the `BZh` header.
    Head,
    Block,
    /// End-of-stream marker, CRC, padding, and the next stream's header if any.
    End,
}

/// The bits between one magic and the next.
#[derive(Debug)]
struct Segment {
    kind: Kind,
    /// Bytes covering the segment.
    data: Vec<u8>,
    /// Bit offset of the segment within `data[0]`.
    off: u8,
    bits: u64,
}

impl Segment {
    fn bits_at(&self, pos: u64, n: u32) -> Option<u32> {
        (pos + u64::from(n) <= self.bits)
            .then(|| read_bits(&self.data, u64::from(self.off) + pos, n))
    }
}

/// Bit-shift sets at which a byte can be the second-last byte of either magic.
const PREFILTER: [u16; 256] = {
    let mut t = [0u16; 256];
    let mut s = 0;
    while s < 8 {
        t[((BLOCK_MAGIC << s) >> 8) as usize & 0xFF] |= 1 << s;
        t[((EOS_MAGIC << s) >> 8) as usize & 0xFF] |= 1 << (s + 8);
        s += 1;
    }
    t
};

/// Finds magics in a byte stream and cuts it into segments.
struct Scanner {
    buf: Vec<u8>,
    /// Absolute byte index of `buf[0]`.
    base: u64,
    window: u64,
    /// Absolute start bit and kind of the open segment.
    start: u64,
    kind: Kind,
}

impl Scanner {
    fn new() -> Self {
        Self {
            buf: Vec::new(),
            base: 0,
            window: 0,
            start: 0,
            kind: Kind::Head,
        }
    }

    fn run(
        &mut self,
        src: &mut dyn BufRead,
        mut emit: impl FnMut(Segment) -> io::Result<()>,
    ) -> io::Result<()> {
        loop {
            let chunk = src.fill_buf()?;
            if chunk.is_empty() {
                break;
            }
            let n = chunk.len();
            let from = self.buf.len();
            self.buf.extend_from_slice(chunk);
            src.consume(n);
            for i in from..self.buf.len() {
                self.window = (self.window << 8) | u64::from(self.buf[i]);
                let m = PREFILTER[(self.window >> 8) as usize & 0xFF];
                if m != 0 {
                    self.check(self.base + i as u64, m, &mut emit)?;
                }
            }
            let keep = (self.start / 8 - self.base) as usize;
            if keep >= 1 << 20 {
                self.buf.drain(..keep);
                self.base += keep as u64;
            }
            if (self.base + self.buf.len() as u64) * 8 - self.start > MAX_SEGMENT * 8 {
                return Err(corrupt(if self.kind == Kind::Block {
                    "block too large"
                } else {
                    "too much trailing data"
                }));
            }
        }
        let end = (self.base + self.buf.len() as u64) * 8;
        emit(self.cut(end))
    }

    /// Looks for magics ending in byte `at` at each shift flagged in `m`.
    fn check(
        &mut self,
        at: u64,
        m: u16,
        emit: &mut impl FnMut(Segment) -> io::Result<()>,
    ) -> io::Result<()> {
        for s in (0..8).rev() {
            let kind = if m & (1 << s) != 0 && (self.window >> s) & 0xFFFF_FFFF_FFFF == BLOCK_MAGIC
            {
                Kind::Block
            } else if m & (1 << (s + 8)) != 0 && (self.window >> s) & 0xFFFF_FFFF_FFFF == EOS_MAGIC
            {
                Kind::End
            } else {
                continue;
            };
            let Some(pos) = ((at + 1) * 8).checked_sub(48 + s) else {
                continue;
            };
            // The magics cannot overlap themselves, so an overlapping match is spurious.
            let open_magic = if self.kind == Kind::Head { 0 } else { 48 };
            if pos < self.start + open_magic {
                continue;
            }
            emit(self.cut(pos))?;
            self.kind = kind;
        }
        Ok(())
    }

    /// Closes the open segment at absolute bit `end` and opens the next one there.
    fn cut(&mut self, end: u64) -> Segment {
        let first = (self.start / 8 - self.base) as usize;
        let last = (end.div_ceil(8) - self.base) as usize;
        let seg = Segment {
            kind: self.kind,
            data: self.buf[first..last].to_vec(),
            off: (self.start % 8) as u8,
            bits: end - self.start,
        };
        self.start = end;
        seg
    }
}

/// Decodes one block segment as a standalone stream, returning its output and stored CRC.
fn decode_block(seg: &Segment, pool: &Pool) -> io::Result<(Vec<u8>, u32)> {
    let crc = seg
        .bits_at(48, 32)
        .ok_or_else(|| corrupt("truncated block"))?;
    let mut w = BitWriter::with_capacity(seg.bits as usize / 8 + 24);
    w.put_bytes(b"BZh9");
    w.append(&seg.data, u64::from(seg.off), seg.bits);
    w.put((EOS_MAGIC >> 24) as u32, 24);
    w.put(EOS_MAGIC as u32 & 0xFF_FFFF, 24);
    w.put(crc, 32);
    let input = w.finish();

    let mut d = Decompress::new(false);
    let mut out = pool.take(4 * input.len() + (64 << 10));
    loop {
        if out.len() == out.capacity() {
            out.reserve(out.capacity());
        }
        let (read, wrote) = (d.total_in(), d.total_out());
        let status = d
            .decompress_vec(&input[read as usize..], &mut out)
            .map_err(|e| corrupt(&e.to_string()))?;
        if status == Status::StreamEnd {
            break;
        }
        if d.total_in() == read && d.total_out() == wrote && out.len() < out.capacity() {
            return Err(corrupt("truncated block"));
        }
    }
    // Leftover bits mean the segment held more than one block's worth of data.
    if d.total_in() as usize != input.len() {
        return Err(corrupt("data after block end"));
    }
    Ok((out, crc))
}

type Decoded = io::Result<(Vec<u8>, u32)>;
type Promise = mpsc::Receiver<Decoded>;
type Job = (Arc<Segment>, mpsc::SyncSender<Decoded>);

/// Parallel multi-stream decoder.
pub struct ParallelReader {
    order: mpsc::Receiver<io::Result<(Arc<Segment>, Option<Promise>)>>,
    pool: Arc<Pool>,
    current: Vec<u8>,
    pos: usize,
    state: State,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum State {
    /// Expecting a stream header.
    Header,
    /// Inside a stream; the combined CRC of its blocks so far.
    Stream(u32),
    /// After a stream; only the end of input may follow.
    Ended,
    Done,
    Failed,
}

impl ParallelReader {
    #[must_use]
    pub fn spawn(mut src: Box<dyn BufRead + Send>, threads: NonZeroUsize) -> Self {
        let pool = Arc::new(Pool::default());
        let (order_tx, order) = mpsc::sync_channel(threads.get() * 2);
        let (jobs_tx, jobs_rx) = mpmc::sync_channel::<Job>(threads.get());
        for _ in 0..threads.get() {
            let (jobs, pool) = (jobs_rx.clone(), pool.clone());
            thread::spawn(move || {
                for (seg, reply) in jobs {
                    let _ = reply.send(decode_block(&seg, &pool));
                }
            });
        }
        thread::spawn(move || {
            let gone = || io::Error::other("bzip2 reader dropped");
            let result = Scanner::new().run(&mut src, |seg| {
                let seg = Arc::new(seg);
                if seg.kind == Kind::Block {
                    let (tx, rx) = mpsc::sync_channel(1);
                    order_tx
                        .send(Ok((seg.clone(), Some(rx))))
                        .map_err(|_| gone())?;
                    jobs_tx.send((seg, tx)).map_err(|_| gone())
                } else {
                    order_tx.send(Ok((seg, None))).map_err(|_| gone())
                }
            });
            if let Err(e) = result {
                let _ = order_tx.send(Err(e));
            }
        });
        Self {
            order,
            pool,
            current: Vec::new(),
            pos: 0,
            state: State::Header,
        }
    }

    fn next_segment(&self) -> io::Result<Option<(Arc<Segment>, Option<Promise>)>> {
        self.order.recv().ok().transpose()
    }

    /// Advances to the next output piece; `false` at the end of input.
    fn advance(&mut self) -> io::Result<bool> {
        loop {
            let Some((seg, promise)) = self.next_segment()? else {
                return match self.state {
                    State::Stream(_) => Err(corrupt("missing end of stream")),
                    _ => Ok(false),
                };
            };
            match (self.state, seg.kind) {
                (State::Header, Kind::Head) => {
                    if seg.bits != 32 || !is_header(&seg.data) {
                        return Err(corrupt("bad stream header"));
                    }
                    self.state = State::Stream(0);
                }
                (State::Stream(crc), Kind::Block) => {
                    let decoded = promise
                        .expect("blocks have promises")
                        .recv()
                        .map_err(|_| io::Error::other("bzip2 worker exited"))?;
                    let (out, block_crc) = match decoded {
                        Ok(d) => d,
                        Err(e) => self.merge(&seg, e)?,
                    };
                    self.state = State::Stream(crc.rotate_left(1) ^ block_crc);
                    self.pool.give(std::mem::replace(&mut self.current, out));
                    self.pos = 0;
                    return Ok(true);
                }
                (State::Stream(crc), Kind::End) => {
                    if seg.bits_at(48, 32) != Some(crc) {
                        return Err(corrupt("stream CRC mismatch"));
                    }
                    // The next stream (if any) starts at the next byte boundary.
                    let pad = (8 - (u64::from(seg.off) + 80) % 8) % 8;
                    let rest = seg.bits - 80.min(seg.bits);
                    let at = (usize::from(seg.off) + 80 + pad as usize) / 8;
                    let rest_bytes = seg.data.get(at..).unwrap_or_default();
                    if rest <= pad {
                        self.state = State::Ended;
                    } else if rest == pad + 32 && is_header(rest_bytes) {
                        self.state = State::Stream(0);
                    } else if rest_bytes.starts_with(b"BZh") {
                        return Err(corrupt("bad stream header"));
                    } else {
                        // Trailing garbage after the last stream, which bzip2 also ignores.
                        return Ok(false);
                    }
                }
                _ => return Err(corrupt("unexpected stream structure")),
            }
        }
    }

    /// A block failed to decode: maybe a spurious magic split it, so retry with the
    /// following segments appended until it decodes or grows implausibly large.
    fn merge(&self, first: &Segment, err: io::Error) -> io::Result<(Vec<u8>, u32)> {
        let mut w = BitWriter::with_capacity(first.data.len() * 2);
        w.append(&first.data, u64::from(first.off), first.bits);
        let mut bits = first.bits;
        while bits < MAX_SEGMENT * 8 {
            let Some((next, _)) = self.next_segment()? else {
                break;
            };
            w.append(&next.data, u64::from(next.off), next.bits);
            bits += next.bits;
            let merged = Segment {
                kind: Kind::Block,
                data: w.snapshot(),
                off: 0,
                bits,
            };
            if let Ok(done) = decode_block(&merged, &self.pool) {
                return Ok(done);
            }
        }
        Err(err)
    }
}

fn is_header(b: &[u8]) -> bool {
    b.len() >= 4 && b.starts_with(b"BZh") && (b'1'..=b'9').contains(&b[3])
}

impl Read for ParallelReader {
    fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
        loop {
            if self.pos < self.current.len() {
                let n = out.len().min(self.current.len() - self.pos);
                out[..n].copy_from_slice(&self.current[self.pos..self.pos + n]);
                self.pos += n;
                return Ok(n);
            }
            if out.is_empty() {
                return Ok(0);
            }
            match self.state {
                State::Failed => return Err(corrupt("stream already failed")),
                State::Done => return Ok(0),
                _ => {}
            }
            match self.advance() {
                Ok(true) => {}
                Ok(false) => {
                    self.state = State::Done;
                    return Ok(0);
                }
                Err(e) => {
                    self.state = State::Failed;
                    return Err(e);
                }
            }
        }
    }
}

impl std::fmt::Debug for ParallelReader {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ParallelReader")
            .field("state", &self.state)
            .finish_non_exhaustive()
    }
}

#[cfg(test)]
mod tests;
