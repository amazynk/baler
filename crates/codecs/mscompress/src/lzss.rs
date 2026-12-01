//! The LZSS of SZDD and KWAJ method 2.

use std::io::{self, BufRead, Read};

use crate::corrupt;

const WINDOW: usize = 4096;
const MASK: usize = WINDOW - 1;

/// Decodes `expand`'s LZSS: a flag byte (LSB first: 1 = literal) before every eight items;
/// a match is 12 bits of absolute window position and 4 bits of length minus 3.
#[derive(Debug)]
pub struct LzssReader<R> {
    input: R,
    /// The declared output size, when known; otherwise the data runs to the end of input.
    remaining: Option<u64>,
    format: &'static str,
    window: Box<[u8; WINDOW]>,
    pos: usize,
    flags: u32,
    /// A match still being copied: (window position, bytes left).
    copy: (usize, usize),
}

impl<R: BufRead> LzssReader<R> {
    pub fn new(input: R, size: Option<u64>, format: &'static str) -> Self {
        Self {
            input,
            remaining: size,
            format,
            window: Box::new([b' '; WINDOW]),
            pos: WINDOW - 16,
            flags: 0,
            copy: (0, 0),
        }
    }

    /// The next input byte; `None` at the end of input.
    fn byte(&mut self) -> io::Result<Option<u8>> {
        let buf = self.input.fill_buf()?;
        let Some(&b) = buf.first() else {
            return Ok(None);
        };
        self.input.consume(1);
        Ok(Some(b))
    }

    fn truncated(&self) -> io::Error {
        corrupt(self.format, "truncated")
    }
}

impl<R: BufRead> Read for LzssReader<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let want = match self.remaining {
            Some(r) => buf.len().min(usize::try_from(r).unwrap_or(usize::MAX)),
            None => buf.len(),
        };
        let mut n = 0;
        while n < want {
            let (from, left) = self.copy;
            if left > 0 {
                let take = left.min(want - n);
                for (i, slot) in buf[n..n + take].iter_mut().enumerate() {
                    let b = self.window[(from + i) & MASK];
                    *slot = b;
                    self.window[self.pos] = b;
                    self.pos = (self.pos + 1) & MASK;
                }
                n += take;
                self.copy = ((from + take) & MASK, left - take);
                continue;
            }
            if self.flags <= 1 {
                match self.byte()? {
                    Some(f) => self.flags = u32::from(f) | 0x100,
                    None if self.remaining.is_none() => break,
                    None => return Err(self.truncated()),
                }
            }
            let literal = self.flags & 1 != 0;
            self.flags >>= 1;
            if literal {
                let Some(b) = self.byte()? else {
                    // Unknown size: the stream may end after any item.
                    if self.remaining.is_none() {
                        break;
                    }
                    return Err(self.truncated());
                };
                buf[n] = b;
                n += 1;
                self.window[self.pos] = b;
                self.pos = (self.pos + 1) & MASK;
            } else {
                let Some(lo) = self.byte()? else {
                    // Unknown size: the stream may end after any item.
                    if self.remaining.is_none() {
                        break;
                    }
                    return Err(self.truncated());
                };
                let hi = self.byte()?.ok_or_else(|| self.truncated())?;
                let from = usize::from(lo) | (usize::from(hi & 0xf0) << 4);
                self.copy = (from, usize::from(hi & 0x0f) + 3);
            }
        }
        if let Some(r) = &mut self.remaining {
            *r -= n as u64;
        }
        Ok(n)
    }
}
