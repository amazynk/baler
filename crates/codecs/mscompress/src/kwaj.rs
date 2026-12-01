//! KWAJ headers and payloads.

use std::io::{self, BufRead, Read};

use flate2::{Decompress, FlushDecompress, Status};

use crate::{corrupt, lzh::LzhReader, lzss::LzssReader};

const MAGIC: &[u8; 8] = b"KWAJ\x88\xf0\x27\xd1";
const FIXED: usize = 14;
const KNOWN_FLAGS: u16 = 0x003f;
const FLAG_LENGTH: u16 = 0x0001;
/// MS-ZIP blocks hold at most this much output, which is also the deflate window.
const MSZIP_BLOCK: usize = 32 * 1024;

/// Opens KWAJ streams.
#[derive(Debug)]
pub struct KwajReader;

impl KwajReader {
    /// Parses the header and returns a reader for the decoded payload.
    pub fn open<'a, R: BufRead + Send + 'a>(mut input: R) -> io::Result<Box<dyn Read + Send + 'a>> {
        let mut head = [0u8; FIXED];
        input
            .read_exact(&mut head)
            .map_err(|_| corrupt("KWAJ", "truncated header"))?;
        if &head[..8] != MAGIC {
            return Err(corrupt("KWAJ", "bad magic"));
        }
        let method = u16::from_le_bytes([head[8], head[9]]);
        let offset = usize::from(u16::from_le_bytes([head[10], head[11]]));
        let flags = u16::from_le_bytes([head[12], head[13]]);
        if flags & !KNOWN_FLAGS != 0 || offset < FIXED {
            return Err(corrupt("KWAJ", "bad header"));
        }
        // The optional fields (length, name, extension, ...) lie before the data offset;
        // only the decoded length, which comes first, matters here.
        let mut extra = vec![0u8; offset - FIXED];
        input
            .read_exact(&mut extra)
            .map_err(|_| corrupt("KWAJ", "truncated header"))?;
        let size = if flags & FLAG_LENGTH != 0 {
            let field = extra
                .get(..4)
                .ok_or_else(|| corrupt("KWAJ", "bad data offset"))?;
            Some(u64::from(u32::from_le_bytes(
                field.try_into().expect("4 bytes"),
            )))
        } else {
            None
        };
        let payload: Box<dyn Read + Send + 'a> = match method {
            0 => Box::new(input),
            1 => Box::new(Xor(input)),
            2 => Box::new(LzssReader::new(input, None, "KWAJ")),
            3 => Box::new(LzhReader::new(input)),
            4 => Box::new(MsZip::new(input)),
            m => {
                return Err(io::Error::new(
                    io::ErrorKind::Unsupported,
                    format!("KWAJ compression method {m} is not supported"),
                ));
            }
        };
        Ok(match size {
            Some(size) => Box::new(Sized {
                inner: payload,
                remaining: size,
            }),
            None => payload,
        })
    }
}

/// Checks the declared length: the payload must produce at least that much, and anything
/// beyond it is ignored (as `expand` does).
struct Sized<R> {
    inner: R,
    remaining: u64,
}

impl<R: Read> Read for Sized<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if self.remaining == 0 || buf.is_empty() {
            return Ok(0);
        }
        let want = buf
            .len()
            .min(usize::try_from(self.remaining).unwrap_or(usize::MAX));
        let n = self.inner.read(&mut buf[..want])?;
        if n == 0 {
            return Err(corrupt("KWAJ", "shorter than its declared length"));
        }
        self.remaining -= n as u64;
        Ok(n)
    }
}

struct Xor<R>(R);

impl<R: Read> Read for Xor<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let n = self.0.read(buf)?;
        for b in &mut buf[..n] {
            *b ^= 0xff;
        }
        Ok(n)
    }
}

/// MS-ZIP: blocks of `u16` length, `CK`, then a deflate stream whose history carries over
/// from the previous block. A zero length or the end of input ends the data.
struct MsZip<R> {
    input: R,
    inflate: Decompress,
    /// The current block's output; the previous block's is its preset dictionary.
    out: Vec<u8>,
    pos: usize,
    done: bool,
}

impl<R: BufRead> MsZip<R> {
    fn new(input: R) -> Self {
        Self {
            input,
            inflate: Decompress::new(false),
            out: Vec::with_capacity(MSZIP_BLOCK),
            pos: 0,
            done: false,
        }
    }

    /// Decodes the next block into `out`; false at the end.
    fn block(&mut self) -> io::Result<bool> {
        let mut head = [0u8; 4];
        let got = read_up_to(&mut self.input, &mut head[..2])?;
        if got == 0 || head[..2] == [0, 0] {
            return Ok(false);
        }
        if got < 2 || read_up_to(&mut self.input, &mut head[2..])? < 2 || &head[2..] != b"CK" {
            return Err(corrupt("KWAJ", "bad MS-ZIP block header"));
        }
        self.inflate.reset(false);
        if !self.out.is_empty() {
            let from = self.out.len().saturating_sub(MSZIP_BLOCK);
            self.inflate
                .set_dictionary(&self.out[from..])
                .map_err(|e| corrupt("KWAJ", &e.to_string()))?;
        }
        self.out.clear();
        self.pos = 0;
        loop {
            let buf = self.input.fill_buf()?;
            let (before_in, before_out) = (self.inflate.total_in(), self.out.len());
            if self.out.len() == self.out.capacity() {
                self.out.reserve(MSZIP_BLOCK);
            }
            let status = self
                .inflate
                .decompress_vec(buf, &mut self.out, FlushDecompress::None)
                .map_err(|e| corrupt("KWAJ", &e.to_string()))?;
            let used = (self.inflate.total_in() - before_in) as usize;
            let at_end = buf.is_empty();
            self.input.consume(used);
            match status {
                Status::StreamEnd => return Ok(true),
                _ if used == 0 && self.out.len() == before_out && at_end => {
                    return Err(corrupt("KWAJ", "truncated MS-ZIP block"));
                }
                _ => {}
            }
        }
    }
}

impl<R: BufRead> Read for MsZip<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        while self.pos == self.out.len() {
            if self.done || !self.block()? {
                self.done = true;
                return Ok(0);
            }
        }
        let n = buf.len().min(self.out.len() - self.pos);
        buf[..n].copy_from_slice(&self.out[self.pos..self.pos + n]);
        self.pos += n;
        Ok(n)
    }
}

fn read_up_to(r: &mut impl Read, buf: &mut [u8]) -> io::Result<usize> {
    let mut n = 0;
    while n < buf.len() {
        match r.read(&mut buf[n..])? {
            0 => break,
            k => n += k,
        }
    }
    Ok(n)
}
