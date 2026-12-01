//! lzop (`.lzo`) for baler.
//!
//! An lzop file is a header (with its own Adler-32 or CRC-32) followed by blocks of up to
//! 256 KiB, each LZO1X-compressed or stored, with optional Adler-32/CRC-32 checksums of the
//! decoded and the compressed bytes; a zero length ends the member. All checksums present
//! are verified. Decoding accepts LZO1X methods 1 to 3 (`-1` to `-9`), the delta filter 1,
//! and concatenated members (`lzop` writes one per input file to a common output).
//! Encoding writes LZO1X-1 blocks with Adler-32 checksums, like plain `lzop`.
//!
//! Header parsing and checksum rules are adapted from binid's `lzop_content` module (MIT OR
//! Apache-2.0, same author); the LZO1X block codec is compcol's (MIT), and the streaming
//! reader and the writer are baler's own.

use std::io::{self, BufRead, Read, Write};

use baler_core::{Codec, EncodeOptions, Encoder, Format, Result};
use compcol::lzo::block;

mod header;

use header::{Checksum, Header};

pub(crate) const MAGIC: &[u8; 9] = b"\x89LZO\0\r\n\x1a\n";
pub(crate) const F_ADLER32_D: u32 = 0x0000_0001;
pub(crate) const F_ADLER32_C: u32 = 0x0000_0002;
pub(crate) const F_CRC32_D: u32 = 0x0000_0100;
pub(crate) const F_CRC32_C: u32 = 0x0000_0200;
/// lzop's own limit on a block's decoded size.
const MAX_BLOCK: usize = 64 << 20;
/// The block size `lzop` writes.
const BLOCK: usize = 256 << 10;

#[derive(Debug, Clone, Copy, Default)]
pub struct Lzop;

impl Codec for Lzop {
    fn format(&self) -> Format {
        Format::Lzop
    }

    fn decoder<'a>(
        &self,
        input: Box<dyn BufRead + Send + 'a>,
    ) -> Result<Box<dyn Read + Send + 'a>> {
        Ok(Box::new(LzopReader::new(input)?))
    }

    fn encoder<'a>(
        &self,
        output: Box<dyn Encoder + 'a>,
        _opts: &EncodeOptions,
    ) -> Result<Box<dyn Encoder + 'a>> {
        Ok(Box::new(LzopWriter::new(output)?))
    }
}

pub(crate) fn corrupt(msg: &str) -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidData,
        format!("corrupt lzop data: {msg}"),
    )
}

pub(crate) fn adler32(data: &[u8]) -> u32 {
    adler32_update(1, data)
}

fn adler32_update(adler: u32, data: &[u8]) -> u32 {
    const MOD: u32 = 65_521;
    // The largest run before the sums can overflow a u32.
    const NMAX: usize = 5552;
    let (mut a, mut b) = (adler & 0xffff, adler >> 16);
    for chunk in data.chunks(NMAX) {
        for &x in chunk {
            a += u32::from(x);
            b += a;
        }
        a %= MOD;
        b %= MOD;
    }
    (b << 16) | a
}

/// Reads exactly `buf.len()` bytes, reporting a short read as truncation.
pub(crate) fn read_full(input: &mut impl Read, buf: &mut [u8]) -> io::Result<()> {
    input.read_exact(buf).map_err(|e| {
        if e.kind() == io::ErrorKind::UnexpectedEof {
            corrupt("truncated")
        } else {
            e
        }
    })
}

fn read_u32(input: &mut impl Read) -> io::Result<u32> {
    let mut b = [0u8; 4];
    read_full(input, &mut b)?;
    Ok(u32::from_be_bytes(b))
}

/// Decodes an lzop stream.
#[derive(Debug)]
pub struct LzopReader<R> {
    input: R,
    header: Header,
    compressed: Vec<u8>,
    out: Vec<u8>,
    pos: usize,
    done: bool,
}

impl<R: BufRead> LzopReader<R> {
    pub fn new(mut input: R) -> io::Result<Self> {
        let header = Header::read(&mut input)?;
        Ok(Self {
            input,
            header,
            compressed: Vec::new(),
            out: Vec::new(),
            pos: 0,
            done: false,
        })
    }

    /// Decodes the next block into `out`; false at the end of the stream.
    fn block(&mut self) -> io::Result<bool> {
        let flags = self.header.flags;
        let dst_len = read_u32(&mut self.input)? as usize;
        if dst_len == 0 {
            // End of this member; another may follow.
            if self.input.fill_buf()?.is_empty() {
                return Ok(false);
            }
            self.header = Header::read(&mut self.input)?;
            return Ok(true);
        }
        let src_len = read_u32(&mut self.input)? as usize;
        if dst_len > MAX_BLOCK || src_len == 0 || src_len > dst_len {
            return Err(corrupt("bad block size"));
        }
        let mut sums = Vec::with_capacity(4);
        for (flag, kind, of_data) in [
            (F_ADLER32_D, Checksum::Adler32, true),
            (F_CRC32_D, Checksum::Crc32, true),
            (F_ADLER32_C, Checksum::Adler32, false),
            (F_CRC32_C, Checksum::Crc32, false),
        ] {
            // Stored blocks carry no checksum of their (identical) compressed bytes.
            if flags & flag != 0 && (of_data || src_len < dst_len) {
                sums.push((kind, of_data, read_u32(&mut self.input)?));
            }
        }
        self.compressed.resize(src_len, 0);
        read_full(&mut self.input, &mut self.compressed)?;
        if src_len == dst_len {
            std::mem::swap(&mut self.out, &mut self.compressed);
        } else {
            block::decode_block(&self.compressed, &mut self.out, dst_len)
                .map_err(|e| corrupt(&e.to_string()))?;
            if self.out.len() != dst_len {
                return Err(corrupt("block size mismatch"));
            }
        }
        // Data checksums cover the original bytes, so unfilter first.
        if self.header.delta_filter {
            // Undo filter 1: each byte was stored as the difference from the previous one.
            let mut prev = 0u8;
            for b in &mut self.out {
                prev = prev.wrapping_add(*b);
                *b = prev;
            }
        }
        for (kind, of_data, expected) in sums {
            let data = if of_data { &self.out } else { &self.compressed };
            if kind.of(data) != expected {
                return Err(corrupt("checksum mismatch"));
            }
        }
        self.pos = 0;
        Ok(true)
    }
}

impl<R: BufRead> Read for LzopReader<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        while self.pos == self.out.len() {
            if self.done {
                return Ok(0);
            }
            self.out.clear();
            self.pos = 0;
            if !self.block()? {
                self.done = true;
            }
        }
        let n = buf.len().min(self.out.len() - self.pos);
        buf[..n].copy_from_slice(&self.out[self.pos..self.pos + n]);
        self.pos += n;
        Ok(n)
    }
}

/// Writes an lzop stream of LZO1X-1 blocks with Adler-32 checksums.
struct LzopWriter<'a> {
    out: Box<dyn Encoder + 'a>,
    raw: Vec<u8>,
    compressed: Vec<u8>,
}

impl<'a> LzopWriter<'a> {
    fn new(mut out: Box<dyn Encoder + 'a>) -> io::Result<Self> {
        out.write_all(&header::write(F_ADLER32_D | F_ADLER32_C))?;
        Ok(Self {
            out,
            raw: Vec::with_capacity(BLOCK),
            compressed: Vec::with_capacity(block::compress_bound(BLOCK)),
        })
    }

    fn flush_block(&mut self) -> io::Result<()> {
        if self.raw.is_empty() {
            return Ok(());
        }
        self.compressed.clear();
        block::encode_block(&self.raw, &mut self.compressed);
        let mut head = Vec::with_capacity(16);
        head.extend_from_slice(&(self.raw.len() as u32).to_be_bytes());
        let stored = self.compressed.len() >= self.raw.len();
        let body = if stored { &self.raw } else { &self.compressed };
        head.extend_from_slice(&(body.len() as u32).to_be_bytes());
        head.extend_from_slice(&adler32(&self.raw).to_be_bytes());
        if !stored {
            head.extend_from_slice(&adler32(&self.compressed).to_be_bytes());
        }
        self.out.write_all(&head)?;
        self.out.write_all(body)?;
        self.raw.clear();
        Ok(())
    }
}

impl Write for LzopWriter<'_> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        let n = buf.len().min(BLOCK - self.raw.len());
        self.raw.extend_from_slice(&buf[..n]);
        if self.raw.len() == BLOCK {
            self.flush_block()?;
        }
        Ok(n)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.out.flush()
    }
}

impl Encoder for LzopWriter<'_> {
    fn finish(mut self: Box<Self>) -> io::Result<()> {
        self.flush_block()?;
        self.out.write_all(&0u32.to_be_bytes())?;
        self.out.finish()
    }
}

#[cfg(test)]
mod tests;
