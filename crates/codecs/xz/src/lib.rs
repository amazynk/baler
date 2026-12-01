//! xz for baler, on top of `lzma-rust2`'s LZMA2.
//!
//! Compression cuts the input into independent blocks compressed on all cores, like `xz -T0`,
//! and records both sizes in every block header so any multi-threaded decoder (ours,
//! `xz -T0 -d`) can split the stream. Decompression farms such blocks out to workers and
//! streams everything else (plain single-threaded `xz` output) sequentially.

use std::{
    io::{self, BufRead, Cursor, Read, Write},
    num::NonZeroUsize,
    sync::Arc,
};

use baler_core::{
    Codec, EncodeOptions, Encoder, Format, Level, Result,
    chunked::{BlockSink, Chunk, ChunkCodec, ChunkedEncoder, Pool},
    io::Blob,
    ordered::{OrderedReader, Splitter},
};
use lzma_rust2::{Lzma2Options, Lzma2Writer, LzmaOptions, XzReader};

const MAGIC: [u8; 6] = [0xfd, b'7', b'z', b'X', b'Z', 0];
const FOOTER_MAGIC: [u8; 2] = *b"YZ";
const CHECK_CRC32: u8 = 1;
const CHECK_CRC64: u8 = 4;
const LZMA2_ID: u8 = 0x21;
/// Blocks up to this size are decoded whole on worker threads; larger ones stream.
const PARALLEL_BLOCK: u64 = 32 << 20;
const PIECE: usize = 1 << 20;
/// Decoder memory cap per block, in KiB (xz's largest dictionary is 1.5 GiB).
const MEM_LIMIT_KB: u32 = 2 << 20;

fn corrupt(msg: &str) -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidData,
        format!("corrupt xz data: {msg}"),
    )
}

/// See [`Codec::decoded_size`]: walks a whole `.xz` file's streams backwards through their
/// footers and indexes.
fn streams_size(data: &Blob) -> Option<u64> {
    let (mut end, mut total) = (data.len(), 0u64);
    while end > 0 {
        let mut word = [0u8; 4];
        data.read_exact_at(&mut word, end.checked_sub(4)?).ok()?;
        if word == [0; 4] {
            end -= 4; // stream padding
            continue;
        }
        let mut footer = [0u8; 12];
        data.read_exact_at(&mut footer, end.checked_sub(12)?).ok()?;
        if footer[10..] != FOOTER_MAGIC {
            return None;
        }
        let index_len = (u64::from(u32::from_le_bytes(footer[4..8].try_into().ok()?)) + 1) * 4;
        let index_at = end.checked_sub(12 + index_len)?;
        let mut index = vec![0u8; usize::try_from(index_len).ok()?];
        data.read_exact_at(&mut index, index_at).ok()?;
        let (blocks, size) = index_sums(&index)?;
        total = total.checked_add(size)?;
        end = index_at.checked_sub(blocks)?.checked_sub(12)?;
        let mut magic = [0u8; 6];
        data.read_exact_at(&mut magic, end).ok()?;
        if magic != MAGIC {
            return None;
        }
    }
    Some(total)
}

/// An xz index's total padded block size and uncompressed size.
fn index_sums(index: &[u8]) -> Option<(u64, u64)> {
    let mut at = 1; // the index indicator
    let mut varint = || {
        let mut value = 0u64;
        for shift in (0..63).step_by(7) {
            let b = *index.get(at)?;
            at += 1;
            value |= u64::from(b & 0x7F) << shift;
            if b & 0x80 == 0 {
                return Some(value);
            }
        }
        None
    };
    let records = varint()?;
    let (mut blocks, mut size) = (0u64, 0u64);
    for _ in 0..records {
        blocks = blocks.checked_add(varint()?.checked_add(3)? & !3)?;
        size = size.checked_add(varint()?)?;
    }
    (index.first() == Some(&0)).then_some((blocks, size))
}

/// xz presets: `Default` is 6 like the reference CLI.
#[must_use]
pub fn preset(level: Level) -> u32 {
    match level {
        Level::Fastest => 0,
        Level::Default => 6,
        Level::Best => 9,
        Level::Exact(n) => n.clamp(0, 9) as u32,
    }
}

/// Encoder threads: all requested (LZMA's match finder gains from SMT, measured), fewer if
/// their match finders would not fit in a quarter of RAM, as `xz -T0` limits itself.
#[must_use]
pub fn encoder_threads(requested: NonZeroUsize, per_thread_kib: u64) -> NonZeroUsize {
    let budget_kib = total_memory_kib().map_or(4 << 20, |m| m / 4);
    let by_memory = usize::try_from(budget_kib / per_thread_kib.max(1)).unwrap_or(usize::MAX);
    NonZeroUsize::new(requested.get().min(by_memory)).unwrap_or(NonZeroUsize::MIN)
}

fn total_memory_kib() -> Option<u64> {
    let info = std::fs::read_to_string("/proc/meminfo").ok()?;
    let line = info.lines().find(|l| l.starts_with("MemTotal:"))?;
    line.split_whitespace().nth(1)?.parse().ok()
}

/// Uncompressed bytes per independent block the encoder writes at `level`: at most this
/// many blocks' worth of input keeps that many threads busy.
#[must_use]
pub fn level_block_size(level: Level) -> usize {
    block_size(LzmaOptions::with_preset(preset(level)).dict_size)
}

/// Uncompressed bytes per block: one dictionary. `xz -T0` uses three, but many smaller blocks
/// balance across cores far better (25% faster on the bench corpus) for about 0.5% in size.
#[must_use]
pub fn block_size(dict: u32) -> usize {
    (dict as usize).max(1 << 20)
}

#[derive(Debug, Clone, Copy, Default)]
pub struct Xz;

impl Codec for Xz {
    fn format(&self) -> Format {
        Format::Xz
    }

    fn decoder<'a>(
        &self,
        input: Box<dyn BufRead + Send + 'a>,
    ) -> Result<Box<dyn Read + Send + 'a>> {
        Ok(Box::new(XzReader::new_mem_limit(input, true, MEM_LIMIT_KB)))
    }

    fn parallel_decoder(
        &self,
        input: Box<dyn BufRead + Send>,
        threads: NonZeroUsize,
    ) -> Result<Box<dyn Read + Send>> {
        if threads.get() == 1 {
            return self.decoder(input);
        }
        // Block outputs come back once read, inputs once decoded: reuse beats refaulting.
        let (outputs, inputs) = (Arc::new(Pool::default()), Arc::new(Pool::default()));
        let (o, i) = (Arc::clone(&outputs), Arc::clone(&inputs));
        Ok(Box::new(
            OrderedReader::spawn(
                threads,
                move |job| decode_block(job, &o, &i),
                move |s| split(input, s, &inputs),
            )
            .recycling(outputs),
        ))
    }

    /// The sum of the uncompressed sizes in every stream's index, read from the end.
    fn decoded_size(&self, data: &Blob) -> Option<u64> {
        streams_size(data)
    }

    fn encoder<'a>(
        &self,
        output: Box<dyn Encoder + 'a>,
        opts: &EncodeOptions,
    ) -> Result<Box<dyn Encoder + 'a>> {
        let lzma = LzmaOptions::with_preset(preset(opts.level));
        let chunk = block_size(lzma.dict_size);
        let threads = encoder_threads(
            opts.threads,
            u64::from(lzma.get_memory_usage()) + 2 * chunk as u64 / 1024,
        );
        let pool = Arc::new(Pool::default());
        let sink = XzSink {
            out: output,
            pool: pool.clone(),
            records: Vec::new(),
            started: false,
        };
        Ok(Box::new(ChunkedEncoder::new(
            BlockCodec { lzma, pool },
            sink,
            chunk,
            threads,
        )))
    }
}

/// Raw LZMA2 data of one block plus what its header and trailer need.
struct Block {
    data: Vec<u8>,
    len: u64,
    crc: u32,
    dict: u32,
}

struct BlockCodec {
    lzma: LzmaOptions,
    pool: Arc<Pool>,
}

impl ChunkCodec for BlockCodec {
    type Block = Block;

    fn encode(&self, chunk: &Chunk<'_>) -> io::Result<Block> {
        let data = chunk.data;
        let mut lzma = self.lzma.clone();
        // A dictionary larger than the block only costs memory.
        let fit = (data.len().max(4096).next_power_of_two()).min(u32::MAX as usize) as u32;
        lzma.dict_size = lzma.dict_size.min(fit);
        let out = self.pool.take(data.len() / 3 + 64);
        if data.is_empty() {
            return Ok(Block {
                data: out,
                len: 0,
                crc: 0,
                dict: lzma.dict_size,
            });
        }
        let dict = lzma.dict_size;
        let mut w = Lzma2Writer::new(
            out,
            Lzma2Options {
                lzma_options: lzma,
                chunk_size: None,
            },
        );
        w.write_all(data)?;
        Ok(Block {
            data: w.finish()?,
            len: data.len() as u64,
            crc: crc32fast::hash(data),
            dict,
        })
    }
}

struct XzSink<'a> {
    out: Box<dyn Encoder + 'a>,
    pool: Arc<Pool>,
    /// `(unpadded size, uncompressed size)` per block, for the index.
    records: Vec<(u64, u64)>,
    started: bool,
}

impl XzSink<'_> {
    fn start(&mut self) -> io::Result<()> {
        if !self.started {
            self.started = true;
            self.out.write_all(&stream_header(CHECK_CRC32))?;
        }
        Ok(())
    }
}

impl BlockSink<Block> for XzSink<'_> {
    type Output = ();

    fn push(&mut self, block: Block) -> io::Result<()> {
        self.start()?;
        if block.len > 0 {
            let header = block_header(block.data.len() as u64, block.len, dict_byte(block.dict));
            self.out.write_all(&header)?;
            self.out.write_all(&block.data)?;
            let pad = block.data.len().next_multiple_of(4) - block.data.len();
            self.out.write_all(&[0; 3][..pad])?;
            self.out.write_all(&block.crc.to_le_bytes())?;
            self.records
                .push(((header.len() + block.data.len() + 4) as u64, block.len));
        }
        self.pool.give(block.data);
        Ok(())
    }

    fn finish(mut self) -> io::Result<()> {
        self.start()?;
        let index = index(&self.records);
        self.out.write_all(&index)?;
        self.out.write_all(&footer(index.len(), CHECK_CRC32))?;
        self.out.finish()
    }
}

fn put_vli(out: &mut Vec<u8>, mut n: u64) {
    while n >= 0x80 {
        out.push(n as u8 | 0x80);
        n >>= 7;
    }
    out.push(n as u8);
}

fn put_crc(out: &mut Vec<u8>, from: usize) {
    let crc = crc32fast::hash(&out[from..]);
    out.extend_from_slice(&crc.to_le_bytes());
}

fn pad4(out: &mut Vec<u8>) {
    out.resize(out.len().next_multiple_of(4), 0);
}

/// Smallest LZMA2 dictionary-size property covering `dict`.
fn dict_byte(dict: u32) -> u8 {
    (0..40u8)
        .find(|b| (2 | u64::from(b & 1)) << (b / 2 + 11) >= u64::from(dict))
        .unwrap_or(40)
}

fn stream_header(check: u8) -> Vec<u8> {
    let mut h = MAGIC.to_vec();
    h.extend_from_slice(&[0, check]);
    put_crc(&mut h, 6);
    h
}

fn block_header(compressed: u64, uncompressed: u64, dict: u8) -> Vec<u8> {
    // One filter, both sizes present.
    let mut h = vec![0, 0x40 | 0x80];
    put_vli(&mut h, compressed);
    put_vli(&mut h, uncompressed);
    h.extend_from_slice(&[LZMA2_ID, 1, dict]);
    h.resize((h.len() + 4).next_multiple_of(4) - 4, 0);
    h[0] = ((h.len() + 4) / 4 - 1) as u8;
    put_crc(&mut h, 0);
    h
}

fn index(records: &[(u64, u64)]) -> Vec<u8> {
    let mut idx = vec![0];
    put_vli(&mut idx, records.len() as u64);
    for &(unpadded, uncompressed) in records {
        put_vli(&mut idx, unpadded);
        put_vli(&mut idx, uncompressed);
    }
    pad4(&mut idx);
    put_crc(&mut idx, 0);
    idx
}

fn footer(index_len: usize, check: u8) -> Vec<u8> {
    let mut f = vec![0; 4];
    f.extend_from_slice(&((index_len / 4 - 1) as u32).to_le_bytes());
    f.extend_from_slice(&[0, check]);
    let crc = crc32fast::hash(&f[4..]);
    f[..4].copy_from_slice(&crc.to_le_bytes());
    f.extend_from_slice(&FOOTER_MAGIC);
    f
}

fn read_exact(src: &mut dyn Read, buf: &mut [u8], what: &str) -> io::Result<()> {
    src.read_exact(buf).map_err(|e| {
        if e.kind() == io::ErrorKind::UnexpectedEof {
            corrupt(&format!("truncated {what}"))
        } else {
            e
        }
    })
}

fn read_u8(src: &mut dyn Read, what: &str) -> io::Result<u8> {
    let mut b = [0];
    read_exact(src, &mut b, what)?;
    Ok(b[0])
}

/// Reads a variable-length integer, keeping the raw bytes for the CRC.
fn read_vli(src: &mut dyn Read, raw: &mut Vec<u8>) -> io::Result<u64> {
    let mut n = 0u64;
    for i in 0..9 {
        let b = read_u8(src, "index")?;
        raw.push(b);
        n |= u64::from(b & 0x7f) << (7 * i);
        if b & 0x80 == 0 {
            if b == 0 && i > 0 {
                return Err(corrupt("non-minimal integer"));
            }
            return Ok(n);
        }
    }
    Err(corrupt("integer too long"))
}

fn check_size(flags: [u8; 2]) -> io::Result<u64> {
    if flags[0] != 0 || flags[1] & 0xf0 != 0 {
        return Err(corrupt("unsupported stream flags"));
    }
    Ok(match flags[1] {
        0 => 0,
        c => 4 << ((c - 1) / 3),
    })
}

/// A block for a worker.
enum Job {
    /// A plain LZMA2 block: its data, padding and check, decoded by `baler-codec-lzma`.
    Lzma2 {
        data: Vec<u8>,
        compressed: usize,
        uncompressed: usize,
        dict: u32,
        check: u8,
    },
    /// Anything else, wrapped in a one-block stream for `lzma-rust2`.
    Stream(Vec<u8>, u64),
}

fn decode_block(job: Job, outputs: &Pool, inputs: &Pool) -> io::Result<Vec<u8>> {
    match job {
        Job::Lzma2 {
            data,
            compressed,
            uncompressed,
            dict,
            check,
        } => {
            let mut out = outputs.take_len(uncompressed);
            let used = baler_codec_lzma::decode_into(&data[..compressed], dict, &mut out)?;
            if used != compressed {
                return Err(corrupt("block size mismatch"));
            }
            let pad = compressed.next_multiple_of(4);
            if data[compressed..pad].iter().any(|&b| b != 0) {
                return Err(corrupt("bad block padding"));
            }
            let mut sum = Check::new(check);
            sum.update(&out);
            if data[pad..] != sum.finish()[..] {
                return Err(corrupt("block check mismatch"));
            }
            inputs.give(data);
            Ok(out)
        }
        Job::Stream(stream, len) => {
            let mut out = Vec::with_capacity(len as usize);
            XzReader::new_mem_limit(&stream[..], false, MEM_LIMIT_KB).read_to_end(&mut out)?;
            if out.len() as u64 != len {
                return Err(corrupt("block size mismatch"));
            }
            Ok(out)
        }
    }
}

/// The integrity checks the fast path computes itself.
enum Check {
    None,
    Crc32(crc32fast::Hasher),
    Crc64(crc64fast::Digest),
}

impl Check {
    fn supported(id: u8) -> bool {
        matches!(id, 0 | CHECK_CRC32 | CHECK_CRC64)
    }

    fn new(id: u8) -> Self {
        match id {
            CHECK_CRC32 => Self::Crc32(crc32fast::Hasher::new()),
            CHECK_CRC64 => Self::Crc64(crc64fast::Digest::new()),
            _ => Self::None,
        }
    }

    fn update(&mut self, data: &[u8]) {
        match self {
            Self::None => {}
            Self::Crc32(h) => h.update(data),
            Self::Crc64(d) => d.write(data),
        }
    }

    /// The stored form: little-endian, as long as the check.
    fn finish(self) -> Vec<u8> {
        match self {
            Self::None => Vec::new(),
            Self::Crc32(h) => h.finalize().to_le_bytes().to_vec(),
            Self::Crc64(d) => d.sum64().to_le_bytes().to_vec(),
        }
    }
}

/// Counts the bytes read through it.
struct Counting<'a> {
    inner: &'a mut dyn Read,
    n: u64,
}

impl Read for Counting<'_> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let n = self.inner.read(buf)?;
        self.n += n as u64;
        Ok(n)
    }
}

/// Decodes a plain LZMA2 block on the splitter thread, streaming its output; for blocks too
/// large to buffer or without sizes. Returns its compressed and uncompressed sizes.
fn inline_block(
    src: &mut dyn Read,
    dict: u32,
    check: u8,
    sizes: (Option<u64>, Option<u64>),
    s: &Splitter<Job>,
) -> io::Result<(u64, u64)> {
    let (compressed, uncompressed) = sizes;
    let counted = Counting { inner: src, n: 0 };
    let mut r =
        baler_codec_lzma::Lzma2Reader::new(counted.take(compressed.unwrap_or(u64::MAX)), dict);
    let out = s.inline()?;
    let mut sum = Check::new(check);
    let mut total = 0u64;
    loop {
        let mut piece = Vec::with_capacity(PIECE);
        (&mut r).take(PIECE as u64).read_to_end(&mut piece)?;
        if piece.is_empty() {
            break;
        }
        total += piece.len() as u64;
        if uncompressed.is_some_and(|u| total > u) {
            return Err(corrupt("block size mismatch"));
        }
        sum.update(&piece);
        out.send(piece)?;
    }
    if !r.saw_end_marker() {
        return Err(corrupt("truncated block"));
    }
    let used = r.into_inner().into_inner().n;
    if compressed.is_some_and(|c| c != used) || uncompressed.is_some_and(|u| u != total) {
        return Err(corrupt("block size mismatch"));
    }
    let mut tail = vec![0; (used.next_multiple_of(4) - used) as usize];
    read_exact(src, &mut tail, "block")?;
    if tail.iter().any(|&b| b != 0) {
        return Err(corrupt("bad block padding"));
    }
    let want = sum.finish();
    let mut stored = vec![0; want.len()];
    read_exact(src, &mut stored, "block check")?;
    if stored != want {
        return Err(corrupt("block check mismatch"));
    }
    Ok((used, total))
}

/// Dictionary size of a lone LZMA2 filter whose header fields (after the sizes) are
/// `fields`, if the block can take the fast path.
fn lone_lzma2(flags: u8, mut fields: &[u8]) -> Option<u32> {
    if flags & 3 != 0 {
        return None;
    }
    let mut scratch = Vec::new();
    let id = read_vli(&mut fields, &mut scratch).ok()?;
    let len = read_vli(&mut fields, &mut scratch).ok()?;
    let (&b, pad) = fields.split_first()?;
    if id != u64::from(LZMA2_ID) || len != 1 || b > 40 || pad.iter().any(|&p| p != 0) {
        return None;
    }
    Some(if b == 40 {
        u32::MAX
    } else {
        (2 | u32::from(b & 1)) << (b / 2 + 11)
    })
}

/// Splitter thread: walks streams and blocks, farming out blocks whose headers carry sizes.
fn split(mut src: Box<dyn BufRead + Send>, s: &Splitter<Job>, inputs: &Pool) -> io::Result<()> {
    let mut streams = 0;
    loop {
        let mut padding = 0;
        loop {
            let buf = src.fill_buf()?;
            let zeros = buf.iter().take_while(|&&b| b == 0).count();
            if zeros == 0 {
                break;
            }
            padding += zeros;
            src.consume(zeros);
        }
        if padding % 4 != 0 {
            return Err(corrupt("stream padding is not a multiple of four bytes"));
        }
        if src.fill_buf()?.is_empty() {
            return if streams == 0 {
                Err(corrupt("no stream"))
            } else {
                Ok(())
            };
        }
        let mut header = [0; 12];
        read_exact(&mut src, &mut header, "stream header")?;
        if header[..6] != MAGIC {
            return Err(corrupt(if streams == 0 {
                "bad magic"
            } else {
                "trailing garbage"
            }));
        }
        if crc32fast::hash(&header[6..8]).to_le_bytes() != header[8..12] {
            return Err(corrupt("stream header checksum mismatch"));
        }
        streams += 1;
        if let Some(prefix) = stream(&mut src, header, s, inputs)? {
            // Blocks without sizes can only be decoded in order: hand over everything left.
            let mut rest =
                XzReader::new_mem_limit(Cursor::new(prefix).chain(src), true, MEM_LIMIT_KB);
            return s.inline()?.copy(&mut rest, PIECE);
        }
    }
}

/// Decodes one stream after its header. Returns the bytes read so far if its first block
/// has no sizes, so the caller can fall back to a sequential decoder.
fn stream(
    src: &mut Box<dyn BufRead + Send>,
    header: [u8; 12],
    s: &Splitter<Job>,
    inputs: &Pool,
) -> io::Result<Option<Vec<u8>>> {
    let check = check_size([header[6], header[7]])?;
    let mut records: Vec<(u64, u64)> = Vec::new();
    loop {
        let size = read_u8(src, "block header")?;
        if size == 0 {
            return finish_stream(src, header, &records).map(|()| None);
        }
        let mut bh = vec![0; (usize::from(size) + 1) * 4];
        bh[0] = size;
        read_exact(src, &mut bh[1..], "block header")?;
        let body = bh.len() - 4;
        if crc32fast::hash(&bh[..body]).to_le_bytes() != bh[body..] {
            return Err(corrupt("block header checksum mismatch"));
        }
        let flags = bh[1];
        if flags & 0x3c != 0 {
            return Err(corrupt("unsupported block flags"));
        }
        let mut fields = &bh[2..body];
        let mut scratch = Vec::new();
        let compressed = (flags & 0x40 != 0)
            .then(|| read_vli(&mut fields, &mut scratch))
            .transpose()?;
        let uncompressed = (flags & 0x80 != 0)
            .then(|| read_vli(&mut fields, &mut scratch))
            .transpose()?;
        if let Some(dict) = lone_lzma2(flags, fields).filter(|_| Check::supported(header[7])) {
            if let (Some(c), Some(u)) = (compressed, uncompressed)
                && u <= PARALLEL_BLOCK
                && c <= PARALLEL_BLOCK * 2
            {
                let padded = c.next_multiple_of(4) + check;
                let mut data = inputs.take(padded as usize);
                let got = (&mut *src).take(padded).read_to_end(&mut data)?;
                if got as u64 != padded {
                    return Err(corrupt("truncated block"));
                }
                s.job(Job::Lzma2 {
                    data,
                    compressed: c as usize,
                    uncompressed: u as usize,
                    dict,
                    check: header[7],
                })?;
                records.push((bh.len() as u64 + c + check, u));
            } else {
                let (c, u) = inline_block(src, dict, header[7], (compressed, uncompressed), s)?;
                records.push((bh.len() as u64 + c + check, u));
            }
            continue;
        }
        let (Some(compressed), Some(uncompressed)) = (compressed, uncompressed) else {
            if records.is_empty() {
                let mut prefix = header.to_vec();
                prefix.extend_from_slice(&bh);
                return Ok(Some(prefix));
            }
            return Err(corrupt("block without sizes after blocks with sizes"));
        };
        let padded = compressed
            .checked_next_multiple_of(4)
            .and_then(|n| n.checked_add(check))
            .ok_or_else(|| corrupt("block too large"))?;
        let unpadded = bh.len() as u64 + compressed + check;
        records.push((unpadded, uncompressed));
        // A one-block stream around the block, so the library verifies sizes and check.
        let idx = index(&[(unpadded, uncompressed)]);
        let mut suffix = idx.clone();
        suffix.extend_from_slice(&footer(idx.len(), header[7]));
        if uncompressed <= PARALLEL_BLOCK && compressed <= PARALLEL_BLOCK * 2 {
            let mut mini = Vec::with_capacity(12 + bh.len() + padded as usize + suffix.len());
            mini.extend_from_slice(&header);
            mini.extend_from_slice(&bh);
            let got = (&mut *src).take(padded).read_to_end(&mut mini)?;
            if got as u64 != padded {
                return Err(corrupt("truncated block"));
            }
            mini.extend_from_slice(&suffix);
            s.job(Job::Stream(mini, uncompressed))?;
        } else {
            let mut prefix = header.to_vec();
            prefix.extend_from_slice(&bh);
            let body = (&mut *src).take(padded);
            let mut r = XzReader::new_mem_limit(
                Cursor::new(prefix).chain(body).chain(Cursor::new(suffix)),
                false,
                MEM_LIMIT_KB,
            );
            s.inline()?.copy(&mut r, PIECE)?;
        }
    }
}

/// Checks the index against the blocks seen, then the footer.
fn finish_stream(
    src: &mut Box<dyn BufRead + Send>,
    header: [u8; 12],
    records: &[(u64, u64)],
) -> io::Result<()> {
    let mut raw = vec![0];
    let count = read_vli(src, &mut raw)?;
    if count != records.len() as u64 {
        return Err(corrupt("index does not match the blocks"));
    }
    for &(unpadded, uncompressed) in records {
        if read_vli(src, &mut raw)? != unpadded || read_vli(src, &mut raw)? != uncompressed {
            return Err(corrupt("index does not match the blocks"));
        }
    }
    while raw.len() % 4 != 0 {
        if read_u8(src, "index")? != 0 {
            return Err(corrupt("bad index padding"));
        }
        raw.push(0);
    }
    let mut crc = [0; 4];
    read_exact(src, &mut crc, "index")?;
    if crc32fast::hash(&raw).to_le_bytes() != crc {
        return Err(corrupt("index checksum mismatch"));
    }
    let mut f = [0; 12];
    read_exact(src, &mut f, "stream footer")?;
    let backward = (u64::from(u32::from_le_bytes([f[4], f[5], f[6], f[7]])) + 1) * 4;
    if crc32fast::hash(&f[4..10]).to_le_bytes() != f[..4]
        || backward != raw.len() as u64 + 4
        || f[8..10] != header[6..8]
        || f[10..] != FOOTER_MAGIC
    {
        return Err(corrupt("bad stream footer"));
    }
    Ok(())
}

#[cfg(test)]
mod tests;
