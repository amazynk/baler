//! Brotli (RFC 7932, `.br`) for baler, on top of the pure-Rust `brotli` and
//! `brotli-decompressor` crates (built without their FFI, so free of unsafe code apart
//! from an allocator helper of `alloc-no-stdlib` that is never called).
//!
//! Brotli has no magic number, so the engine only tries it for `.br` names whose first
//! bits are a valid window size. The stream ends with an explicit last meta-block, so
//! truncation is detected; there is no checksum.
//!
//! compcol's decoder, which binid uses, was tried first but rejects some streams the
//! reference encoder writes (quality 9, 16 MiB window), so it is not used here.

use std::io::{self, BufRead, Read, Write};

use baler_core::{Codec, EncodeOptions, Encoder, Format, Level, Result};
use brotli::{CompressorWriter, Decompressor};

const BUF: usize = 64 << 10;
/// log2 of the window the encoder uses: 4 MiB, a good ratio without much memory.
const LG_WINDOW: u32 = 22;

/// Brotli qualities: `Default` is 9, a little below the CLI's very slow 11.
#[must_use]
pub fn quality(level: Level) -> u32 {
    match level {
        Level::Fastest => 1,
        Level::Default => 9,
        Level::Best => 11,
        Level::Exact(n) => n.clamp(0, 11) as u32,
    }
}

#[derive(Debug, Clone, Copy, Default)]
pub struct Brotli;

impl Codec for Brotli {
    fn format(&self) -> Format {
        Format::Brotli
    }

    fn decoder<'a>(
        &self,
        input: Box<dyn BufRead + Send + 'a>,
    ) -> Result<Box<dyn Read + Send + 'a>> {
        Ok(Box::new(BrotliReader(Decompressor::new(input, BUF))))
    }

    fn encoder<'a>(
        &self,
        output: Box<dyn Encoder + 'a>,
        opts: &EncodeOptions,
    ) -> Result<Box<dyn Encoder + 'a>> {
        let sink = Sink {
            inner: output,
            error: None,
        };
        Ok(Box::new(BrotliWriter(CompressorWriter::new(
            sink,
            BUF,
            quality(opts.level),
            LG_WINDOW,
        ))))
    }
}

struct BrotliReader<R: Read>(Decompressor<R>);

impl<R: Read> Read for BrotliReader<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        self.0.read(buf).map_err(|e| match e.kind() {
            io::ErrorKind::InvalidData | io::ErrorKind::UnexpectedEof | io::ErrorKind::Other => {
                io::Error::new(e.kind(), format!("corrupt brotli data: {e}"))
            }
            _ => e,
        })
    }
}

/// The encoder's output; it keeps the first write error, which `CompressorWriter` would
/// otherwise swallow while finishing.
struct Sink<'a> {
    inner: Box<dyn Encoder + 'a>,
    error: Option<io::Error>,
}

impl Write for Sink<'_> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.inner.write_all(buf).map_err(|e| {
            let copy = io::Error::new(e.kind(), e.to_string());
            self.error.get_or_insert(e);
            copy
        })?;
        Ok(buf.len())
    }
    fn flush(&mut self) -> io::Result<()> {
        self.inner.flush()
    }
}

struct BrotliWriter<'a>(CompressorWriter<Sink<'a>>);

impl Write for BrotliWriter<'_> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.0.write(buf)
    }
    fn flush(&mut self) -> io::Result<()> {
        self.0.flush()
    }
}

impl Encoder for BrotliWriter<'_> {
    fn finish(self: Box<Self>) -> io::Result<()> {
        let sink = self.0.into_inner();
        if let Some(e) = sink.error {
            return Err(e);
        }
        sink.inner.finish()
    }
}

#[cfg(test)]
mod tests;
