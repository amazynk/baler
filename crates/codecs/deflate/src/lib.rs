//! Parallel raw DEFLATE (RFC 1951).
//!
//! Each chunk is deflated with the previous 32 KiB as a preset dictionary and sync-flushed,
//! so the concatenation is one ordinary deflate stream at essentially single-stream ratio
//! (the pigz technique). gzip and zip add their own framing around it.

#![feature(mpmc_channel)]
// Hot loops of an entropy codec: forced inlining is measured, not guessed.
#![allow(clippy::inline_always)]

mod compress;
pub mod gzip_header;
pub mod inflate;
mod parallel;
mod reader;

use std::{io, num::NonZeroUsize, sync::Arc};

use baler_core::{
    Level,
    chunked::{BlockSink, Chunk, ChunkCodec, ChunkedEncoder, Pool},
};
use crc32fast::Hasher;
pub use parallel::{Framing, PIECE, ParallelInflate};
pub use reader::InflateReader;

pub const CHUNK: usize = 1 << 20;
const WINDOW: usize = 32 * 1024;

/// Maps baler levels onto zlib's 0..=9.
#[must_use]
pub fn zlib_level(level: Level) -> u32 {
    match level {
        Level::Fastest => 1,
        Level::Default => 6,
        Level::Best => 9,
        Level::Exact(n) => n.clamp(0, 9).cast_unsigned(),
    }
}

/// Deflates chunks; output buffers come from (and should go back to) [`Self::pool`].
#[derive(Debug, Clone)]
pub struct RawDeflate {
    level: u32,
    pool: Arc<Pool>,
}

impl RawDeflate {
    #[must_use]
    pub fn new(level: u32) -> Self {
        Self {
            level,
            pool: Arc::default(),
        }
    }

    /// Where sinks return block buffers once written.
    #[must_use]
    pub fn pool(&self) -> Arc<Pool> {
        self.pool.clone()
    }
}

#[derive(Debug)]
pub struct DeflateBlock {
    pub data: Vec<u8>,
    pub crc: Hasher,
    pub len: u64,
}

impl ChunkCodec for RawDeflate {
    type Block = DeflateBlock;

    fn history(&self) -> usize {
        WINDOW
    }

    fn encode(&self, chunk: &Chunk<'_>) -> io::Result<DeflateBlock> {
        let mut out = self.pool.take(chunk.data.len() + chunk.data.len() / 8 + 64);
        out.clear();
        compress::compress_chunk(chunk.history, chunk.data, self.level, chunk.last, &mut out);
        let mut crc = Hasher::new();
        crc.update(chunk.data);
        Ok(DeflateBlock {
            data: out,
            crc,
            len: chunk.data.len() as u64,
        })
    }
}

/// Totals of a finished raw stream.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Summary {
    pub crc: u32,
    pub raw_len: u64,
    pub compressed_len: u64,
}

/// Writes blocks straight to `out`, tracking CRC-32 and sizes.
#[derive(Debug)]
pub struct RawSink<W> {
    out: W,
    pool: Arc<Pool>,
    crc: Hasher,
    raw_len: u64,
    compressed_len: u64,
}

impl<W> RawSink<W> {
    pub fn new(out: W, pool: Arc<Pool>) -> Self {
        Self {
            out,
            pool,
            crc: Hasher::new(),
            raw_len: 0,
            compressed_len: 0,
        }
    }
}

impl<W: io::Write + Send> BlockSink<DeflateBlock> for RawSink<W> {
    type Output = (W, Summary);

    fn push(&mut self, block: DeflateBlock) -> io::Result<()> {
        self.out.write_all(&block.data)?;
        self.crc.combine(&block.crc);
        self.raw_len += block.len;
        self.compressed_len += block.data.len() as u64;
        self.pool.give(block.data);
        Ok(())
    }

    fn finish(self) -> io::Result<(W, Summary)> {
        let summary = Summary {
            crc: self.crc.finalize(),
            raw_len: self.raw_len,
            compressed_len: self.compressed_len,
        };
        Ok((self.out, summary))
    }
}

/// A parallel raw-deflate writer; `finish()` returns the output and a [`Summary`].
pub fn encoder<W: io::Write + Send>(
    out: W,
    level: u32,
    threads: NonZeroUsize,
) -> ChunkedEncoder<RawDeflate, RawSink<W>> {
    let codec = RawDeflate::new(level);
    let sink = RawSink::new(out, codec.pool());
    ChunkedEncoder::new(codec, sink, CHUNK, threads)
}

/// Deflates a whole in-memory buffer on the calling thread.
pub fn compress(data: &[u8], level: u32) -> io::Result<Vec<u8>> {
    let mut out = Vec::with_capacity(data.len() / 2 + 64);
    compress::compress_chunk(&[], data, level, true, &mut out);
    Ok(out)
}

#[cfg(test)]
mod tests {
    use std::io::{Read, Write};

    use super::*;

    fn sample(len: usize) -> Vec<u8> {
        (0..len).map(|i| (i % 7 * 31 + i / 997) as u8).collect()
    }

    #[test]
    fn parallel_stream_is_one_deflate_stream() {
        for len in [0, 10, CHUNK + 1, 3 * CHUNK + 5] {
            let data = sample(len);
            let mut enc = encoder(Vec::new(), 6, NonZeroUsize::new(4).unwrap());
            enc.write_all(&data).unwrap();
            let (out, summary) = enc.finish().unwrap();
            assert_eq!(summary.raw_len, len as u64);
            assert_eq!(summary.compressed_len, out.len() as u64);
            assert_eq!(summary.crc, crc32fast::hash(&data));
            let mut back = Vec::new();
            flate2::read::DeflateDecoder::new(&out[..])
                .read_to_end(&mut back)
                .unwrap();
            assert_eq!(back, data);
        }
    }

    fn inflate_all(data: &[u8], piece: usize) -> Vec<u8> {
        use inflate::{Inflater, Status};
        let mut inf = Inflater::<u8>::new(1 << 16);
        let mut out = Vec::new();
        let mut bitpos = 0;
        let mut rd = 0;
        let mut fed = piece.min(data.len());
        loop {
            let last = fed == data.len();
            match inf.inflate(&data[..fed], &mut bitpos, last).unwrap() {
                Status::NeedInput => fed = (fed + piece).min(data.len()),
                Status::OutputFull => {
                    out.extend_from_slice(&inf.output()[rd..]);
                    rd = inf.slide();
                }
                Status::Done => {
                    out.extend_from_slice(&inf.output()[rd..]);
                    return out;
                }
                Status::BlockEnd => {}
            }
        }
    }

    #[test]
    fn inflate_matches_zlib() {
        let mut inputs = vec![sample(0), sample(1), sample(300_000), vec![7u8; 100_000]];
        let mut x = 1u64;
        inputs.push(
            (0..200_000)
                .map(|_| {
                    x = x.wrapping_mul(6_364_136_223_846_793_005).wrapping_add(1);
                    ((x >> 59) as u8)
                        .wrapping_mul(13)
                        .wrapping_add((x >> 33) as u8 % 3)
                })
                .collect(),
        );
        inputs.push((0..300_000u64).map(|i| (i * i / 7 % 251) as u8).collect());
        for data in &inputs {
            for level in [0, 1, 6, 9] {
                let mut z =
                    flate2::write::DeflateEncoder::new(Vec::new(), flate2::Compression::new(level));
                z.write_all(data).unwrap();
                let z = z.finish().unwrap();
                for piece in [1, 7, 4096, usize::MAX] {
                    assert_eq!(&inflate_all(&z, piece), data, "level {level} piece {piece}");
                }
            }
        }
    }

    #[test]
    fn parallel_raw_stream() {
        let data: Vec<u8> = (0..3_000_000u64)
            .map(|i| {
                if i % 5000 < 300 {
                    (i * 7919 % 251) as u8
                } else {
                    (i % 64) as u8 + b'a'
                }
            })
            .collect();
        let mut z = flate2::write::DeflateEncoder::new(Vec::new(), flate2::Compression::new(6));
        z.write_all(&data).unwrap();
        let z = z.finish().unwrap();
        let mut back = Vec::new();
        ParallelInflate::with_piece_size(
            Box::new(std::io::Cursor::new(z)),
            NonZeroUsize::new(4).unwrap(),
            Framing::Raw,
            32 << 10,
        )
        .read_to_end(&mut back)
        .unwrap();
        assert!(back == data);
    }

    #[test]
    fn compressor_round_trips_at_every_level() {
        let mut inputs = vec![Vec::new(), vec![1], sample(70_000), vec![0; 300_000]];
        let mut x = 9u64;
        inputs.push(
            (0..150_000)
                .map(|_| {
                    x = x.wrapping_mul(6_364_136_223_846_793_005).wrapping_add(1);
                    (x >> 56) as u8
                })
                .collect(),
        );
        let text: Vec<u8> = (0..400_000u64)
            .flat_map(|i| format!("{} item={} ", i % 977, i * 31 % 1013).into_bytes())
            .take(400_000)
            .collect();
        inputs.push(text);
        for data in &inputs {
            for level in 0..=9 {
                let z = compress(data, level).unwrap();
                let mut back = Vec::new();
                flate2::read::DeflateDecoder::new(&z[..])
                    .read_to_end(&mut back)
                    .unwrap();
                assert!(back == *data, "level {level} len {}", data.len());
                assert_eq!(inflate_all(&z, usize::MAX), *data);
            }
        }
    }

    #[test]
    fn single_shot() {
        let data = sample(100_000);
        let mut back = Vec::new();
        flate2::read::DeflateDecoder::new(&compress(&data, 9).unwrap()[..])
            .read_to_end(&mut back)
            .unwrap();
        assert_eq!(back, data);
    }
}
