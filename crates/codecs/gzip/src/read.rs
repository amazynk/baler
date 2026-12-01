//! Sequential gzip decoding on our own inflater, members concatenated.

use std::io::{self, BufRead, Read};

use baler_codec_deflate::{
    gzip_header::{corrupt, parse_header},
    inflate::{Inflater, Status},
};
use crc32fast::Hasher;

const OUT: usize = 1 << 20;
const MIN_READ: usize = 256 << 10;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum State {
    Header,
    Body,
    Trailer,
    End,
}

/// Decodes a gzip stream (any number of members) from `src`.
#[allow(missing_debug_implementations)]
pub struct GzReader<R> {
    src: R,
    eof: bool,
    input: Vec<u8>,
    /// Byte offset of unparsed input outside a member body.
    at: usize,
    bitpos: usize,
    inf: Inflater<u8>,
    drained: usize,
    full: bool,
    crc: Hasher,
    len: u32,
    state: State,
    members: usize,
    /// An error met with decoded bytes still to hand out: reported once they are.
    failed: Option<io::Error>,
}

impl<R: BufRead> GzReader<R> {
    pub fn new(src: R) -> Self {
        Self {
            src,
            eof: false,
            input: Vec::with_capacity(2 * MIN_READ),
            at: 0,
            bitpos: 0,
            inf: Inflater::new(OUT),
            drained: 0,
            full: false,
            crc: Hasher::new(),
            len: 0,
            state: State::Header,
            members: 0,
            failed: None,
        }
    }

    /// Drops consumed input before `keep` and appends at least `MIN_READ` more bytes.
    fn fill(&mut self, keep: usize) -> io::Result<()> {
        self.input.drain(..keep);
        self.at -= keep.min(self.at);
        self.bitpos = self.bitpos.saturating_sub(keep * 8);
        let want = self.input.len() + MIN_READ;
        while self.input.len() < want {
            let got = self.src.fill_buf()?;
            if got.is_empty() {
                self.eof = true;
                break;
            }
            let n = got.len();
            self.input.extend_from_slice(got);
            self.src.consume(n);
        }
        Ok(())
    }

    fn step(&mut self) -> io::Result<()> {
        match self.state {
            State::Header => {
                if let Some(n) = parse_header(&self.input[self.at..])? {
                    self.at += n;
                    self.bitpos = self.at * 8;
                    self.inf.reset(&[]);
                    self.drained = 0;
                    self.crc = Hasher::new();
                    self.len = 0;
                    self.state = State::Body;
                } else if self.eof {
                    return Err(corrupt("truncated header"));
                } else {
                    self.fill(self.at)?;
                }
            }
            State::Body => {
                if self.full {
                    self.drained = self.inf.slide();
                    self.full = false;
                }
                match self.inf.inflate(&self.input, &mut self.bitpos, self.eof)? {
                    Status::NeedInput => self.fill(self.bitpos / 8)?,
                    Status::OutputFull => self.full = true,
                    Status::Done => {
                        self.at = self.bitpos.div_ceil(8);
                        self.state = State::Trailer;
                    }
                    Status::BlockEnd => {}
                }
            }
            State::Trailer => {
                let Some(t) = self.input.get(self.at..self.at + 8) else {
                    if self.eof {
                        return Err(corrupt("truncated trailer"));
                    }
                    return self.fill(self.at);
                };
                let crc = u32::from_le_bytes(t[..4].try_into().expect("4 bytes"));
                let len = u32::from_le_bytes(t[4..].try_into().expect("4 bytes"));
                if crc != std::mem::take(&mut self.crc).finalize() {
                    return Err(corrupt("CRC mismatch"));
                }
                if len != self.len {
                    return Err(corrupt("length mismatch"));
                }
                self.at += 8;
                self.members += 1;
                self.state = State::Header;
                // Another member, or the end (tolerating zero padding, like gzip).
                while self.input.len() - self.at < 2 && !self.eof {
                    self.fill(self.at)?;
                }
                let rest = &self.input[self.at..];
                if rest.starts_with(&[0x1f, 0x8b]) {
                    return Ok(());
                }
                if rest.iter().any(|&b| b != 0) {
                    return Err(corrupt("trailing garbage"));
                }
                let mut tail = Vec::new();
                self.src.read_to_end(&mut tail)?;
                if tail.iter().any(|&b| b != 0) {
                    return Err(corrupt("trailing garbage"));
                }
                self.state = State::End;
            }
            State::End => {}
        }
        Ok(())
    }
}

impl<R: BufRead> Read for GzReader<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        loop {
            let out = self.inf.output();
            if self.drained < out.len() && self.state != State::Header {
                let n = buf.len().min(out.len() - self.drained);
                let piece = &out[self.drained..self.drained + n];
                buf[..n].copy_from_slice(piece);
                self.crc.update(piece);
                self.len = self.len.wrapping_add(n as u32);
                self.drained += n;
                return Ok(n);
            }
            if let Some(e) = self.failed.take() {
                return Err(e);
            }
            if self.state == State::End || buf.is_empty() {
                return Ok(0);
            }
            if let Err(e) = self.step() {
                // What was decoded before the damage is handed out first (a salvage keeps
                // it); the error comes next, and nothing is decoded after it.
                if self.state == State::Body && self.drained < self.inf.output().len() {
                    self.failed = Some(e);
                    continue;
                }
                return Err(e);
            }
        }
    }
}
