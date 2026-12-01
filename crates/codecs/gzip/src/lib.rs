//! Gzip (RFC 1952) for baler.
//!
//! Compression is parallel and pigz-compatible: each chunk is raw-deflated with the previous
//! 32 KiB as a preset dictionary and sync-flushed, so the concatenation is a single ordinary
//! deflate stream that every gzip implementation reads, at essentially single-stream ratio.

#[cfg(test)]
mod parallel_tests;
mod read;

use std::{
    io::{self, BufRead, Read, Write},
    num::NonZeroUsize,
    sync::Arc,
};

use baler_codec_deflate::{CHUNK, DeflateBlock, Framing, ParallelInflate, RawDeflate, zlib_level};
use baler_core::{
    Codec, EncodeOptions, Encoder, Format, Result,
    chunked::{BlockSink, ChunkedEncoder, Pool},
    io::Blob,
};
use crc32fast::Hasher;
pub use read::GzReader;

#[derive(Debug, Clone, Copy, Default)]
pub struct Gzip;

impl Codec for Gzip {
    fn format(&self) -> Format {
        Format::Gzip
    }

    fn decoder<'a>(
        &self,
        input: Box<dyn BufRead + Send + 'a>,
    ) -> Result<Box<dyn Read + Send + 'a>> {
        Ok(Box::new(GzReader::new(input)))
    }

    fn parallel_decoder(
        &self,
        input: Box<dyn BufRead + Send>,
        threads: NonZeroUsize,
    ) -> Result<Box<dyn Read + Send>> {
        if threads.get() == 1 {
            return self.decoder(input);
        }
        Ok(Box::new(ParallelInflate::spawn(
            input,
            threads,
            Framing::Gzip,
        )))
    }

    /// ISIZE from the trailer: the size of the last member, modulo 4 GiB. Dropped when
    /// deflate could not have produced the file from that little data (a wrapped size, or a
    /// small last member). Like `gzip -l`, a file of several members otherwise reports its
    /// last member's size; baler and pigz write a single member.
    fn decoded_size(&self, data: &Blob) -> Option<u64> {
        let len = data.len();
        if !(18..1 << 32).contains(&len) {
            return None;
        }
        let mut trailer = [0u8; 4];
        data.read_exact_at(&mut trailer, len - 4).ok()?;
        let size = u64::from(u32::from_le_bytes(trailer));
        // Deflate grows data by at most 5 bytes per 64 KiB stored block; the header may hold
        // a name and comment.
        let floor = len.saturating_sub(18 + 4096 + 5 * (len / 65_535 + 1));
        (size >= floor).then_some(size)
    }

    fn encoder<'a>(
        &self,
        output: Box<dyn Encoder + 'a>,
        opts: &EncodeOptions,
    ) -> Result<Box<dyn Encoder + 'a>> {
        let level = zlib_level(opts.level);
        let codec = RawDeflate::new(level);
        let sink = GzSink {
            out: output,
            pool: codec.pool(),
            crc: Hasher::new(),
            len: 0,
            level,
            started: false,
        };
        Ok(Box::new(ChunkedEncoder::new(
            codec,
            sink,
            CHUNK,
            opts.threads,
        )))
    }
}

/// Adds the RFC 1952 header and trailer around the raw deflate blocks.
struct GzSink<'a> {
    out: Box<dyn Encoder + 'a>,
    pool: Arc<Pool>,
    crc: Hasher,
    len: u64,
    level: u32,
    started: bool,
}

impl GzSink<'_> {
    fn header(&mut self) -> io::Result<()> {
        let xfl = match self.level {
            9 => 2,
            1 => 4,
            _ => 0,
        };
        // No name, mtime 0, OS "unknown": reproducible across platforms.
        self.out
            .write_all(&[0x1f, 0x8b, 8, 0, 0, 0, 0, 0, xfl, 255])
    }
}

impl BlockSink<DeflateBlock> for GzSink<'_> {
    type Output = ();

    fn push(&mut self, block: DeflateBlock) -> io::Result<()> {
        if !self.started {
            self.header()?;
            self.started = true;
        }
        self.out.write_all(&block.data)?;
        self.crc.combine(&block.crc);
        self.len += block.len;
        self.pool.give(block.data);
        Ok(())
    }

    fn finish(mut self) -> io::Result<()> {
        self.out
            .write_all(&self.crc.clone().finalize().to_le_bytes())?;
        self.out.write_all(&(self.len as u32).to_le_bytes())?;
        self.out.finish()
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use std::sync::{Arc, Mutex};

    use baler_core::Level;
    use flate2::Compression;

    use super::*;

    struct Shared(Arc<Mutex<Vec<u8>>>);
    impl Write for Shared {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            self.0.lock().unwrap().extend_from_slice(buf);
            Ok(buf.len())
        }
        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }
    impl Encoder for Shared {
        fn finish(self: Box<Self>) -> io::Result<()> {
            Ok(())
        }
    }

    fn sample(len: usize) -> Vec<u8> {
        let words = [
            "baler ",
            "archive ",
            "zstd ",
            "deflate ",
            "rust\n",
            "parallel ",
        ];
        let mut x = 0x9e37_79b9_u32;
        let mut out = Vec::with_capacity(len + 16);
        while out.len() < len {
            x ^= x << 13;
            x ^= x >> 17;
            x ^= x << 5;
            out.extend_from_slice(words[x as usize % words.len()].as_bytes());
        }
        out.truncate(len);
        out
    }

    pub(crate) fn compress_with(data: &[u8], threads: usize) -> Vec<u8> {
        compress(data, threads)
    }

    fn compress(data: &[u8], threads: usize) -> Vec<u8> {
        let buf = Arc::new(Mutex::new(Vec::new()));
        let opts = EncodeOptions {
            level: Level::Default,
            threads: NonZeroUsize::new(threads).unwrap(),
        };
        let mut enc = Gzip.encoder(Box::new(Shared(buf.clone())), &opts).unwrap();
        enc.write_all(data).unwrap();
        enc.finish().unwrap();
        Arc::try_unwrap(buf).unwrap().into_inner().unwrap()
    }

    #[test]
    fn round_trips_as_single_member() {
        for len in [0, 1, 1000, CHUNK - 1, CHUNK, CHUNK + 1, 3 * CHUNK + 17] {
            let data = sample(len);
            let gz = compress(&data, 4);
            // A single-member decoder proves the output is one continuous stream.
            let mut back = Vec::new();
            flate2::read::GzDecoder::new(&gz[..])
                .read_to_end(&mut back)
                .unwrap();
            assert_eq!(back, data, "len {len}");
        }
    }

    #[test]
    fn ratio_matches_single_stream() {
        // Chunking for parallelism must cost (almost) nothing against one deflate stream.
        let data = sample(4 * CHUNK);
        let parallel = compress(&data, 8).len();
        let single = baler_codec_deflate::compress(&data, 6).unwrap().len() + 18;
        assert!(
            parallel as f64 <= single as f64 * 1.01,
            "{parallel} vs {single}"
        );
    }

    #[test]
    fn reader_handles_members_and_errors() {
        let a = sample(3 * CHUNK + 5);
        let b = sample(1000);
        let mut gz = compress(&a, 4);
        let mut z = flate2::write::GzEncoder::new(Vec::new(), Compression::new(9));
        z.write_all(&b).unwrap();
        gz.extend_from_slice(&z.finish().unwrap());
        gz.extend_from_slice(&[0; 7]);
        let mut back = Vec::new();
        GzReader::new(&gz[..]).read_to_end(&mut back).unwrap();
        assert_eq!(back.len(), a.len() + b.len());
        assert!(back[..a.len()] == a[..] && back[a.len()..] == b[..]);

        let mut named = flate2::GzBuilder::new()
            .filename("x.txt")
            .comment("hi")
            .extra(vec![1, 2, 3])
            .write(Vec::new(), Compression::new(6));
        named.write_all(&b).unwrap();
        let named = named.finish().unwrap();
        let mut back = Vec::new();
        GzReader::new(&named[..]).read_to_end(&mut back).unwrap();
        assert_eq!(back, b);

        let mut bad = named.clone();
        let n = bad.len();
        bad[n - 6] ^= 1;
        assert!(
            GzReader::new(&bad[..])
                .read_to_end(&mut Vec::new())
                .is_err()
        );
        assert!(
            GzReader::new(&named[..n - 3])
                .read_to_end(&mut Vec::new())
                .is_err()
        );
        let mut junk = named.clone();
        junk.extend_from_slice(b"junk");
        assert!(
            GzReader::new(&junk[..])
                .read_to_end(&mut Vec::new())
                .is_err()
        );
    }
}
