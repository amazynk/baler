//! Unix `compress` (`.Z`) for baler.
//!
//! Decoding is our own streaming LZW decoder with the exact semantics of gzip's `unlzw`
//! (and `ncompress`): 9- to 16-bit codes, with or without block mode (the `CLEAR` code),
//! and the code-group padding `compress` inserts whenever the code width changes. The
//! format has no length or checksum, so a corrupt stream is only caught when it yields an
//! impossible code. Encoding uses compcol's LZW and writes block mode with 16-bit codes,
//! like `compress -b16`.

use std::io::{self, BufRead, Read, Write};

use baler_core::{Codec, EncodeOptions, Encoder, Format, Result};
use compcol::{io::EncoderWriter, lzw};

const MAGIC: [u8; 2] = [0x1f, 0x9d];
const BLOCK_MODE: u8 = 0x80;
const BIT_MASK: u8 = 0x1f;
/// Reserved header bits.
const RESERVED: u8 = 0x60;
const INIT_BITS: u32 = 9;
const MAX_BITS: u32 = 16;
const CLEAR: u32 = 256;
const FIRST: u32 = 257;

#[derive(Debug, Clone, Copy, Default)]
pub struct Compress;

impl Codec for Compress {
    fn format(&self) -> Format {
        Format::Compress
    }

    fn decoder<'a>(
        &self,
        input: Box<dyn BufRead + Send + 'a>,
    ) -> Result<Box<dyn Read + Send + 'a>> {
        Ok(Box::new(ZReader::new(input)))
    }

    fn encoder<'a>(
        &self,
        output: Box<dyn Encoder + 'a>,
        _opts: &EncodeOptions,
    ) -> Result<Box<dyn Encoder + 'a>> {
        Ok(Box::new(ZWriter(EncoderWriter::new(
            output,
            lzw::Encoder::new(),
        ))))
    }
}

fn corrupt(msg: &str) -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidData,
        format!("corrupt compress data: {msg}"),
    )
}

/// Decodes a `.Z` stream.
#[derive(Debug)]
pub struct ZReader<R> {
    input: R,
    started: bool,
    block_mode: bool,
    max_bits: u32,
    n_bits: u32,
    /// Largest code at the current width before it grows.
    max_code: u32,
    /// One past the largest code the table can hold.
    max_max_code: u32,
    free_ent: u32,
    old_code: Option<u32>,
    fin_char: u8,
    prefix: Vec<u16>,
    suffix: Vec<u8>,
    /// Bit accumulator, LSB first.
    acc: u64,
    acc_bits: u32,
    /// Bits consumed since the code width last changed (or the table was cleared); the
    /// encoder pads to a whole group of eight codes at such points.
    group_bits: u64,
    eof: bool,
    /// Decoded bytes not yet returned.
    pending: Vec<u8>,
    pending_pos: usize,
}

impl<R: BufRead> ZReader<R> {
    pub fn new(input: R) -> Self {
        Self {
            input,
            started: false,
            block_mode: true,
            max_bits: MAX_BITS,
            n_bits: INIT_BITS,
            max_code: (1 << INIT_BITS) - 1,
            max_max_code: 1 << MAX_BITS,
            free_ent: FIRST,
            old_code: None,
            fin_char: 0,
            prefix: Vec::new(),
            suffix: Vec::new(),
            acc: 0,
            acc_bits: 0,
            group_bits: 0,
            eof: false,
            pending: Vec::new(),
            pending_pos: 0,
        }
    }

    fn header(&mut self) -> io::Result<()> {
        let mut head = [0u8; 3];
        self.input.read_exact(&mut head).map_err(|e| {
            if e.kind() == io::ErrorKind::UnexpectedEof {
                corrupt("truncated header")
            } else {
                e
            }
        })?;
        if head[..2] != MAGIC {
            return Err(corrupt("bad magic"));
        }
        let flags = head[2];
        self.max_bits = u32::from(flags & BIT_MASK);
        if flags & RESERVED != 0 || !(INIT_BITS..=MAX_BITS).contains(&self.max_bits) {
            return Err(io::Error::new(
                io::ErrorKind::Unsupported,
                format!("compress data with flags {flags:#04x} is not supported"),
            ));
        }
        self.block_mode = flags & BLOCK_MODE != 0;
        self.max_max_code = 1 << self.max_bits;
        self.free_ent = if self.block_mode { FIRST } else { 256 };
        let size = self.max_max_code as usize;
        self.prefix = vec![0; size];
        self.suffix = (0..size).map(|i| i as u8).collect();
        self.started = true;
        Ok(())
    }

    /// Tops the accumulator up to at least `bits` bits, unless the input ends first.
    fn fill(&mut self, bits: u32) -> io::Result<()> {
        while self.acc_bits < bits && !self.eof {
            let buf = self.input.fill_buf()?;
            if buf.is_empty() {
                self.eof = true;
                break;
            }
            let take = ((64 - self.acc_bits) / 8).min(buf.len() as u32) as usize;
            for &b in &buf[..take] {
                self.acc |= u64::from(b) << self.acc_bits;
                self.acc_bits += 8;
            }
            self.input.consume(take);
        }
        Ok(())
    }

    /// The next code, or `None` once fewer than a whole code's bits remain.
    fn code(&mut self) -> io::Result<Option<u32>> {
        if self.acc_bits < self.n_bits {
            self.fill(self.n_bits)?;
            if self.acc_bits < self.n_bits {
                return Ok(None);
            }
        }
        let code = (self.acc & ((1 << self.n_bits) - 1)) as u32;
        self.acc >>= self.n_bits;
        self.acc_bits -= self.n_bits;
        self.group_bits += u64::from(self.n_bits);
        Ok(Some(code))
    }

    /// Skips the padding up to the end of the current group of eight codes.
    fn align(&mut self) -> io::Result<()> {
        let group = u64::from(self.n_bits) * 8;
        let mut skip = (group - self.group_bits % group) % group;
        while skip > 0 {
            self.fill(1)?;
            if self.acc_bits == 0 {
                break;
            }
            let n = skip.min(u64::from(self.acc_bits)) as u32;
            self.acc = if n == 64 { 0 } else { self.acc >> n };
            self.acc_bits -= n;
            skip -= u64::from(n);
        }
        self.group_bits = 0;
        Ok(())
    }

    /// Decodes the next code into `pending`; false at the end of the stream.
    fn step(&mut self) -> io::Result<bool> {
        if self.free_ent > self.max_code {
            self.align()?;
            self.n_bits += 1;
            self.max_code = if self.n_bits == self.max_bits {
                self.max_max_code
            } else {
                (1 << self.n_bits) - 1
            };
        }
        let Some(code) = self.code()? else {
            return Ok(false);
        };
        let Some(old_code) = self.old_code else {
            if code >= 256 {
                return Err(corrupt("first code is not a literal"));
            }
            self.fin_char = code as u8;
            self.old_code = Some(code);
            self.pending.push(code as u8);
            return Ok(true);
        };
        if code == CLEAR && self.block_mode {
            self.free_ent = FIRST - 1;
            self.align()?;
            self.n_bits = INIT_BITS;
            self.max_code = (1 << INIT_BITS) - 1;
            return Ok(true);
        }
        let start = self.pending.len();
        let mut c = code;
        if c >= self.free_ent {
            // Only the entry being defined right now may be referenced early; once the
            // table is full nothing is being defined.
            if c > self.free_ent || self.free_ent >= self.max_max_code {
                return Err(corrupt("code beyond the table"));
            }
            // The KwKwK case: the code being defined right now.
            self.pending.push(self.fin_char);
            c = old_code;
        }
        while c >= 256 {
            self.pending.push(self.suffix[c as usize]);
            c = u32::from(self.prefix[c as usize]);
        }
        self.fin_char = c as u8;
        self.pending.push(self.fin_char);
        self.pending[start..].reverse();
        if self.free_ent < self.max_max_code {
            self.prefix[self.free_ent as usize] = old_code as u16;
            self.suffix[self.free_ent as usize] = self.fin_char;
            self.free_ent += 1;
        }
        self.old_code = Some(code);
        Ok(true)
    }
}

impl<R: BufRead> Read for ZReader<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if !self.started {
            self.header()?;
        }
        let mut written = 0;
        while written < buf.len() {
            if self.pending_pos < self.pending.len() {
                let n = (self.pending.len() - self.pending_pos).min(buf.len() - written);
                buf[written..written + n]
                    .copy_from_slice(&self.pending[self.pending_pos..self.pending_pos + n]);
                self.pending_pos += n;
                written += n;
                continue;
            }
            self.pending.clear();
            self.pending_pos = 0;
            // Decode a batch of codes at once to keep the per-call overhead low.
            while self.pending.len() < buf.len() - written {
                if !self.step()? {
                    break;
                }
            }
            if self.pending.is_empty() {
                break;
            }
        }
        Ok(written)
    }
}

struct ZWriter<'a>(EncoderWriter<Box<dyn Encoder + 'a>, lzw::Encoder>);

impl Write for ZWriter<'_> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.0.write(buf)
    }
    fn flush(&mut self) -> io::Result<()> {
        self.0.flush()
    }
}

impl Encoder for ZWriter<'_> {
    fn finish(self: Box<Self>) -> io::Result<()> {
        self.0.finish()?.finish()
    }
}

#[cfg(test)]
mod tests;
