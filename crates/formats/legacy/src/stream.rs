//! Readers that decode and verify member data.

use std::io::{self, Read};

use crate::crc::{crc16_arc, crc16_xmodem};

/// A running checksum and the value it must end at.
#[derive(Debug, Clone)]
pub enum Sum {
    None,
    Crc16Arc {
        state: u16,
        expected: u16,
    },
    Crc16Xmodem {
        state: u16,
        expected: u16,
    },
    Crc32 {
        hasher: crc32fast::Hasher,
        expected: u32,
    },
}

impl Sum {
    #[must_use]
    pub fn crc16_arc(expected: u16) -> Self {
        Self::Crc16Arc { state: 0, expected }
    }

    #[must_use]
    pub fn crc16_xmodem(expected: u16) -> Self {
        Self::Crc16Xmodem { state: 0, expected }
    }

    #[must_use]
    pub fn crc32(expected: u32) -> Self {
        Self::Crc32 {
            hasher: crc32fast::Hasher::new(),
            expected,
        }
    }

    pub fn update(&mut self, data: &[u8]) {
        match self {
            Self::None => {}
            Self::Crc16Arc { state, .. } => *state = crc16_arc(*state, data),
            Self::Crc16Xmodem { state, .. } => *state = crc16_xmodem(*state, data),
            Self::Crc32 { hasher, .. } => hasher.update(data),
        }
    }

    #[must_use]
    pub fn matches(&self) -> bool {
        match self {
            Self::None => true,
            Self::Crc16Arc { state, expected } | Self::Crc16Xmodem { state, expected } => {
                state == expected
            }
            Self::Crc32 { hasher, expected } => hasher.clone().finalize() == *expected,
        }
    }

    /// Checks a complete buffer.
    pub fn verify(mut self, data: &[u8], format: &'static str) -> baler_core::Result<()> {
        self.update(data);
        if self.matches() {
            Ok(())
        } else {
            Err(baler_core::Error::corrupt(format, "checksum mismatch"))
        }
    }
}

/// Passes data through, failing at the end if the size or checksum is wrong. Reads at most
/// `size` bytes from the inner reader, so trailing decoder output is never handed out.
#[derive(Debug)]
pub struct Checked<R> {
    inner: R,
    sum: Sum,
    size: u64,
    seen: u64,
    format: &'static str,
}

impl<R: Read> Checked<R> {
    pub fn new(inner: R, size: u64, sum: Sum, format: &'static str) -> Self {
        Self {
            inner,
            sum,
            size,
            seen: 0,
            format,
        }
    }

    fn fail(&self, what: &str) -> io::Error {
        baler_core::Error::corrupt(self.format, what).into()
    }
}

impl<R: Read> Read for Checked<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        let left = self.size - self.seen;
        let n = if left == 0 {
            0
        } else {
            let want = buf.len().min(usize::try_from(left).unwrap_or(usize::MAX));
            self.inner.read(&mut buf[..want])?
        };
        self.sum.update(&buf[..n]);
        self.seen += n as u64;
        if n == 0 {
            if self.seen < self.size {
                return Err(self.fail("member data is truncated"));
            }
            if !self.sum.matches() {
                return Err(self.fail("checksum mismatch"));
            }
        }
        Ok(n)
    }
}

/// Streams a compcol decoder over a reader of compressed bytes.
pub struct CodecReader<D, R> {
    decoder: D,
    inner: R,
    input: Vec<u8>,
    start: usize,
    end: usize,
    output: Vec<u8>,
    out_start: usize,
    out_end: usize,
    eof: bool,
    done: bool,
    format: &'static str,
}

impl<D, R> std::fmt::Debug for CodecReader<D, R> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CodecReader")
            .field("format", &self.format)
            .finish_non_exhaustive()
    }
}

impl<D: compcol::Decoder, R: Read> CodecReader<D, R> {
    pub fn new(decoder: D, inner: R, format: &'static str) -> Self {
        Self {
            decoder,
            inner,
            input: vec![0; 64 << 10],
            start: 0,
            end: 0,
            output: vec![0; 256 << 10],
            out_start: 0,
            out_end: 0,
            eof: false,
            done: false,
            format,
        }
    }

    fn err(&self, e: compcol::Error) -> io::Error {
        baler_core::Error::corrupt(self.format, e).into()
    }

    /// Runs the decoder until it produces output or ends.
    fn fill(&mut self) -> io::Result<()> {
        use compcol::Status;
        self.out_start = 0;
        self.out_end = 0;
        while !self.done {
            if self.start == self.end && !self.eof {
                self.start = 0;
                self.end = self.inner.read(&mut self.input)?;
                self.eof = self.end == 0;
            }
            let (progress, status) = if self.start == self.end && self.eof {
                self.decoder.finish(&mut self.output)
            } else {
                self.decoder
                    .decode(&self.input[self.start..self.end], &mut self.output)
            }
            .map_err(|e| self.err(e))?;
            self.start += progress.consumed;
            self.out_end = progress.written;
            if status == Status::StreamEnd {
                self.done = true;
            } else if progress.written == 0
                && progress.consumed == 0
                && (self.eof || status == Status::OutputFull)
            {
                return Err(self.err(compcol::Error::UnexpectedEnd));
            }
            if self.out_end > 0 {
                break;
            }
        }
        Ok(())
    }
}

impl<D: compcol::Decoder, R: Read> Read for CodecReader<D, R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        if self.out_start == self.out_end {
            self.fill()?;
        }
        let n = buf.len().min(self.out_end - self.out_start);
        buf[..n].copy_from_slice(&self.output[self.out_start..self.out_start + n]);
        self.out_start += n;
        Ok(n)
    }
}
