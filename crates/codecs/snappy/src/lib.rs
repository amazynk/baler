//! Snappy's framing format (`.sz`, as written by `snzip -t framing2`, python-snappy's
//! `-c`, and most libraries' "stream" APIs) for baler.
//!
//! A stream is a sequence of chunks: the `sNaPpY` identifier, compressed or uncompressed
//! data chunks of at most 64 KiB decoded, each with a masked CRC-32C of its decoded bytes
//! (always verified), and skippable or padding chunks. Raw Snappy blocks are decoded by
//! our own decoder; encoding uses compcol's (MIT) block compressor.
//!
//! The chunk rules follow the framing specification and binid's `snappy_content` module
//! (MIT OR Apache-2.0, same author), reworked as a streaming reader.

use std::io::{self, BufRead, Read, Write};

use baler_core::{Codec, EncodeOptions, Encoder, Format, Result};
use compcol::snappy::Snappy as RawSnappy;

mod crc32c;
mod raw;

pub use crc32c::crc32c;
pub use raw::decompress_raw;

const IDENTIFIER: &[u8; 10] = b"\xff\x06\x00\x00sNaPpY";
const COMPRESSED: u8 = 0x00;
const UNCOMPRESSED: u8 = 0x01;
const PADDING: u8 = 0xfe;
const STREAM_ID: u8 = 0xff;
/// Decoded bytes per data chunk.
const MAX_CHUNK: usize = 1 << 16;

#[derive(Debug, Clone, Copy, Default)]
pub struct Snappy;

impl Codec for Snappy {
    fn format(&self) -> Format {
        Format::Snappy
    }

    fn decoder<'a>(
        &self,
        input: Box<dyn BufRead + Send + 'a>,
    ) -> Result<Box<dyn Read + Send + 'a>> {
        Ok(Box::new(SnappyReader::new(input)))
    }

    fn encoder<'a>(
        &self,
        output: Box<dyn Encoder + 'a>,
        _opts: &EncodeOptions,
    ) -> Result<Box<dyn Encoder + 'a>> {
        Ok(Box::new(SnappyWriter::new(output)?))
    }
}

pub(crate) fn corrupt(msg: &str) -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidData,
        format!("corrupt snappy data: {msg}"),
    )
}

/// The checksum stored in data chunks.
fn masked_crc(data: &[u8]) -> u32 {
    let c = crc32c(data);
    c.rotate_right(15).wrapping_add(0xa282_ead8)
}

/// Decodes a Snappy framed stream.
#[derive(Debug)]
pub struct SnappyReader<R> {
    input: R,
    started: bool,
    chunk: Vec<u8>,
    out: Vec<u8>,
    pos: usize,
}

impl<R: BufRead> SnappyReader<R> {
    pub fn new(input: R) -> Self {
        Self {
            input,
            started: false,
            chunk: Vec::new(),
            out: Vec::new(),
            pos: 0,
        }
    }

    /// Reads chunks until one with data; false at the end of the stream.
    fn next_chunk(&mut self) -> io::Result<bool> {
        loop {
            if self.input.fill_buf()?.is_empty() {
                if !self.started {
                    return Err(corrupt("empty stream"));
                }
                return Ok(false);
            }
            let mut head = [0u8; 4];
            self.input
                .read_exact(&mut head)
                .map_err(|_| corrupt("truncated chunk header"))?;
            let kind = head[0];
            let len = usize::from(head[1]) | usize::from(head[2]) << 8 | usize::from(head[3]) << 16;
            if !self.started && kind != STREAM_ID {
                return Err(corrupt("missing stream identifier"));
            }
            match kind {
                COMPRESSED | UNCOMPRESSED if len < 4 => return Err(corrupt("chunk too short")),
                // A compressed chunk holds at most what its 64 KiB of output can need.
                COMPRESSED if len > 4 + 76_490 => return Err(corrupt("chunk too long")),
                UNCOMPRESSED if len > 4 + MAX_CHUNK => return Err(corrupt("chunk too long")),
                0x02..=0x7f => return Err(corrupt("reserved unskippable chunk")),
                _ => {}
            }
            self.chunk.resize(len, 0);
            self.input
                .read_exact(&mut self.chunk)
                .map_err(|_| corrupt("truncated chunk"))?;
            match kind {
                STREAM_ID => {
                    if self.chunk != IDENTIFIER[4..] {
                        return Err(corrupt("bad stream identifier"));
                    }
                    self.started = true;
                }
                COMPRESSED | UNCOMPRESSED => {
                    let expected = u32::from_le_bytes(self.chunk[..4].try_into().expect("4 bytes"));
                    let body = &self.chunk[4..];
                    if kind == COMPRESSED {
                        decompress_raw(body, &mut self.out, MAX_CHUNK)?;
                    } else {
                        self.out.clear();
                        self.out.extend_from_slice(body);
                    }
                    if masked_crc(&self.out) != expected {
                        return Err(corrupt("checksum mismatch"));
                    }
                    self.pos = 0;
                    return Ok(true);
                }
                // Padding and skippable chunks (0x80..=0xfe).
                _ => debug_assert!(kind >= 0x80 || kind == PADDING),
            }
        }
    }
}

impl<R: BufRead> Read for SnappyReader<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        while self.pos == self.out.len() {
            self.out.clear();
            self.pos = 0;
            if !self.next_chunk()? {
                return Ok(0);
            }
        }
        let n = buf.len().min(self.out.len() - self.pos);
        buf[..n].copy_from_slice(&self.out[self.pos..self.pos + n]);
        self.pos += n;
        Ok(n)
    }
}

/// Writes a Snappy framed stream: compressed chunks, or uncompressed ones where
/// compression does not pay.
struct SnappyWriter<'a> {
    out: Box<dyn Encoder + 'a>,
    raw: Vec<u8>,
}

impl<'a> SnappyWriter<'a> {
    fn new(mut out: Box<dyn Encoder + 'a>) -> io::Result<Self> {
        out.write_all(IDENTIFIER)?;
        Ok(Self {
            out,
            raw: Vec::with_capacity(MAX_CHUNK),
        })
    }

    fn flush_chunk(&mut self) -> io::Result<()> {
        if self.raw.is_empty() {
            return Ok(());
        }
        let crc = masked_crc(&self.raw);
        let packed =
            compcol::vec::compress_to_vec::<RawSnappy>(&self.raw).map_err(io::Error::from)?;
        // Store when compression saves less than 1/8, as the reference encoder does.
        let (kind, body) = if packed.len() < self.raw.len() - self.raw.len() / 8 {
            (COMPRESSED, &packed[..])
        } else {
            (UNCOMPRESSED, &self.raw[..])
        };
        let len = (body.len() + 4) as u32;
        let head = [kind, len as u8, (len >> 8) as u8, (len >> 16) as u8];
        self.out.write_all(&head)?;
        self.out.write_all(&crc.to_le_bytes())?;
        self.out.write_all(body)?;
        self.raw.clear();
        Ok(())
    }
}

impl Write for SnappyWriter<'_> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        let n = buf.len().min(MAX_CHUNK - self.raw.len());
        self.raw.extend_from_slice(&buf[..n]);
        if self.raw.len() == MAX_CHUNK {
            self.flush_chunk()?;
        }
        Ok(n)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.out.flush()
    }
}

impl Encoder for SnappyWriter<'_> {
    fn finish(mut self: Box<Self>) -> io::Result<()> {
        self.flush_chunk()?;
        self.out.finish()
    }
}

#[cfg(test)]
mod tests;
