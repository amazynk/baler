//! LZMA-alone (`.lzma`, the format of `lzma` from LZMA Utils and `xz --format=lzma`) for
//! baler, on top of `lzma-rust2`.
//!
//! The format is a 13-byte header (properties, dictionary size, decoded size or "unknown")
//! and one raw LZMA stream; it has no magic number and no checksum. The engine therefore
//! only tries it for `.lzma`/`.tlz` names whose header looks plausible. Encoding writes an
//! end-of-stream marker and an unknown size, as `lzma` does when writing to a pipe.

use std::io::{self, BufRead, Read, Write};

use baler_codec_xz::preset;
use baler_core::{Codec, EncodeOptions, Encoder, Format, Result};
use lzma_rust2::{LzmaOptions, LzmaReader, LzmaWriter};

/// Decoder memory limit: enough for the largest dictionary any encoder writes (1.5 GiB,
/// from 7-Zip), but not for whatever a corrupt header claims.
const MEM_LIMIT_KIB: u32 = 1600 << 10;

#[derive(Debug, Clone, Copy, Default)]
pub struct LzmaAlone;

impl Codec for LzmaAlone {
    fn format(&self) -> Format {
        Format::Lzma
    }

    fn decoder<'a>(
        &self,
        input: Box<dyn BufRead + Send + 'a>,
    ) -> Result<Box<dyn Read + Send + 'a>> {
        let reader = LzmaReader::new_mem_limit(input, MEM_LIMIT_KIB, None).map_err(|e| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                format!("corrupt lzma data: {e}"),
            )
        })?;
        Ok(Box::new(reader))
    }

    fn encoder<'a>(
        &self,
        output: Box<dyn Encoder + 'a>,
        opts: &EncodeOptions,
    ) -> Result<Box<dyn Encoder + 'a>> {
        let options = LzmaOptions::with_preset(preset(opts.level));
        let writer = LzmaWriter::new_use_header(output, &options, None)?;
        Ok(Box::new(AloneWriter(writer)))
    }
}

struct AloneWriter<'a>(LzmaWriter<Box<dyn Encoder + 'a>>);

impl Write for AloneWriter<'_> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.0.write(buf)
    }
    fn write_all(&mut self, buf: &[u8]) -> io::Result<()> {
        self.0.write_all(buf)
    }
    fn flush(&mut self) -> io::Result<()> {
        self.0.flush()
    }
}

impl Encoder for AloneWriter<'_> {
    fn finish(self: Box<Self>) -> io::Result<()> {
        self.0.finish()?.finish()
    }
}

#[cfg(test)]
mod tests;
