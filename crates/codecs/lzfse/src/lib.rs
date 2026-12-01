//! Apple LZFSE (`.lzfse`, `bvx*` blocks) for baler: read-only.
//!
//! A stream is a sequence of blocks — `bvx-` stored, `bvxn` LZVN, `bvx1`/`bvx2` LZFSE
//! (LZ77 with finite-state-entropy coding; v1 headers store the frequency tables plainly,
//! v2 compress them) — ended by `bvx$`. Matches may reach back into earlier blocks, so
//! the decoder keeps a sliding history across blocks. Every block declares its decoded
//! size, which is checked; there is no checksum.
//!
//! The block decoders (`bits`, `fse`, `lzfse_v2`, `lzvn`) are adapted from compcol 0.6.11
//! (MIT, Copyright KarpelesLab): baler lets matches cross block boundaries (compcol's
//! block-local check rejects Apple's multi-block streams) and adds `bvx1` headers. The
//! stream framing is baler's own, after binid's `lzfse_content` module (MIT OR Apache-2.0,
//! same author).

use std::io::{self, BufRead, Read};

use baler_core::{Codec, EncodeOptions, Encoder, Format, Result};

mod fse;
mod lzvn;

/// Block-decoder failures (the subset of compcol's error kinds these modules use).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Error {
    Corrupt,
    UnexpectedEnd,
}

impl From<Error> for io::Error {
    fn from(e: Error) -> Self {
        corrupt(match e {
            Error::Corrupt => "invalid block",
            Error::UnexpectedEnd => "truncated block",
        })
    }
}

/// Matches reach at most 262,139 bytes back (LZFSE v2); LZVN less.
const HISTORY: usize = 1 << 20;

#[derive(Debug, Clone, Copy, Default)]
pub struct Lzfse;

impl Codec for Lzfse {
    fn format(&self) -> Format {
        Format::Lzfse
    }

    fn decoder<'a>(
        &self,
        input: Box<dyn BufRead + Send + 'a>,
    ) -> Result<Box<dyn Read + Send + 'a>> {
        Ok(Box::new(LzfseReader::new(input)))
    }

    fn encoder<'a>(
        &self,
        _output: Box<dyn Encoder + 'a>,
        _opts: &EncodeOptions,
    ) -> Result<Box<dyn Encoder + 'a>> {
        Err(baler_core::Error::Unsupported("writing LZFSE".into()))
    }

    fn can_encode(&self) -> bool {
        false
    }
}

fn corrupt(msg: &str) -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidData,
        format!("corrupt LZFSE data: {msg}"),
    )
}

/// Decodes an LZFSE stream.
#[derive(Debug)]
pub struct LzfseReader<R> {
    input: R,
    /// Recent output (the match history) followed by the block being returned.
    window: Vec<u8>,
    /// Next byte of `window` to return.
    pos: usize,
    block: Vec<u8>,
    done: bool,
}

impl<R: BufRead> LzfseReader<R> {
    pub fn new(input: R) -> Self {
        Self {
            input,
            window: Vec::new(),
            pos: 0,
            block: Vec::new(),
            done: false,
        }
    }

    /// Appends exactly `n` more input bytes to `block`, growing it as data arrives so a
    /// corrupt size cannot force a huge allocation.
    fn take(&mut self, n: usize) -> io::Result<()> {
        let want = self.block.len() + n;
        (&mut self.input)
            .take(n as u64)
            .read_to_end(&mut self.block)?;
        if self.block.len() != want {
            return Err(corrupt("truncated"));
        }
        Ok(())
    }

    fn u32_at(&self, at: usize) -> u32 {
        u32::from_le_bytes(self.block[at..at + 4].try_into().expect("4 bytes"))
    }

    /// Decodes the next block onto `window`; false at the end-of-stream block.
    fn next_block(&mut self) -> io::Result<bool> {
        // Keep only the history matches can reach, moving it down now and then.
        if self.window.len() > 4 * HISTORY {
            self.window.drain(..self.window.len() - HISTORY);
        }
        self.pos = self.window.len();
        self.block.clear();
        self.take(4)?;
        let magic: [u8; 4] = self.block[..4].try_into().expect("4 bytes");
        self.block.clear();
        match &magic {
            b"bvx$" => return Ok(false),
            b"bvx-" => {
                self.take(4)?;
                let n = self.u32_at(0) as usize;
                self.block.clear();
                self.take(n)?;
                self.window.extend_from_slice(&self.block);
            }
            b"bvxn" => {
                self.take(8)?;
                let raw = self.u32_at(0) as usize;
                let payload = self.u32_at(4) as usize;
                self.block.clear();
                self.take(payload)?;
                lzvn::decode_block(&self.block, payload, raw, &mut self.window)?;
            }
            b"bvx1" => {
                self.take(fse::V1_HEADER)?;
                let header = fse::Header::v1(&self.block)?;
                self.block.clear();
                self.take(header.payload_len())?;
                fse::decode(&header, &self.block, &mut self.window)?;
            }
            b"bvx2" => {
                self.take(fse::V2_FIXED)?;
                let (header_size, payload) = fse::v2_sizes(&self.block);
                let rest = header_size
                    .checked_sub(4 + fse::V2_FIXED)
                    .ok_or_else(|| corrupt("bad header size"))?;
                self.take(rest)?;
                let header = fse::Header::v2(&self.block)?;
                self.block.clear();
                self.take(payload)?;
                fse::decode(&header, &self.block, &mut self.window)?;
            }
            _ => return Err(corrupt("bad block magic")),
        }
        Ok(true)
    }
}

impl<R: BufRead> Read for LzfseReader<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        while self.pos == self.window.len() {
            if self.done {
                return Ok(0);
            }
            if !self.next_block()? {
                self.done = true;
            }
        }
        let n = buf.len().min(self.window.len() - self.pos);
        buf[..n].copy_from_slice(&self.window[self.pos..self.pos + n]);
        self.pos += n;
        Ok(n)
    }
}

#[cfg(test)]
mod tests;
