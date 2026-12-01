//! LZMA2 decoding for baler's xz and 7z support.
//!
//! The decoder writes straight into a flat output buffer that doubles as the dictionary, so
//! matches are plain in-buffer copies and nothing is copied out of a ring afterwards. Data
//! known in advance to be small enough (xz blocks, 7z segments between dictionary resets)
//! decodes in one piece; [`Lzma2Reader`] streams anything else through a sliding window, and
//! [`ParallelReader`] decodes the independent segments of one stream on several threads.

#![feature(mpmc_channel)]

mod decoder;
mod parallel;
#[cfg(test)]
mod tests;

use std::io::{self, Read};

use decoder::Lzma;
pub use parallel::ParallelReader;

pub(crate) fn corrupt(msg: &str) -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidData,
        format!("corrupt LZMA2 data: {msg}"),
    )
}

/// Largest match distance allowed by a dictionary of `dict` bytes, rounded like liblzma.
fn dict_limit(dict: u32) -> usize {
    (dict as usize).max(4096).next_multiple_of(16)
}

/// One LZMA2 chunk header.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Header {
    control: u8,
    props: u8,
    /// Header bytes.
    len: usize,
    unpacked: usize,
    /// Data bytes following the header.
    data: usize,
}

impl Header {
    const END: Self = Self {
        control: 0,
        props: 0,
        len: 1,
        unpacked: 0,
        data: 0,
    };

    /// Bytes in a header starting with `control`.
    fn size(control: u8) -> usize {
        match control {
            0 => 1,
            1 | 2 => 3,
            0x80..=0xbf => 5,
            _ => 6,
        }
    }

    /// Parses the header at the start of `b`, which must hold [`Self::size`] bytes.
    fn parse(b: &[u8]) -> io::Result<Self> {
        let control = *b.first().ok_or_else(|| corrupt("truncated chunk header"))?;
        let len = Self::size(control);
        if control == 0 {
            return Ok(Self::END);
        }
        if (3..0x80).contains(&control) {
            return Err(corrupt("bad chunk control byte"));
        }
        let b = b
            .get(..len)
            .ok_or_else(|| corrupt("truncated chunk header"))?;
        let be16 = |i: usize| usize::from(u16::from_be_bytes([b[i], b[i + 1]])) + 1;
        Ok(if control < 0x80 {
            let n = be16(1);
            Self {
                control,
                props: 0,
                len,
                unpacked: n,
                data: n,
            }
        } else {
            Self {
                control,
                props: if len == 6 { b[5] } else { 0 },
                len,
                unpacked: (usize::from(control & 0x1f) << 16) + be16(1),
                data: be16(3),
            }
        })
    }

    fn is_end(&self) -> bool {
        self.control == 0
    }

    fn resets_dict(&self) -> bool {
        self.control == 1 || self.control >= 0xe0
    }
}

/// LZMA2 stream state: the LZMA model plus the reset bookkeeping.
pub(crate) struct Lzma2 {
    lzma: Lzma,
    dict: usize,
    since_reset: u64,
    need_dict_reset: bool,
    need_props: bool,
}

impl Lzma2 {
    fn new(dict: u32) -> Self {
        Self {
            lzma: Lzma::new(),
            dict: dict_limit(dict),
            since_reset: 0,
            need_dict_reset: true,
            need_props: true,
        }
    }

    /// History the next chunk may reference.
    fn history(&self) -> usize {
        usize::try_from(self.since_reset)
            .unwrap_or(usize::MAX)
            .min(self.dict)
    }

    /// Decodes chunk `h` with its `data` into `buf[start..start + h.unpacked]`; the history
    /// it may reference precedes `start`.
    fn chunk(&mut self, h: &Header, data: &[u8], buf: &mut [u8], start: usize) -> io::Result<()> {
        if h.resets_dict() {
            self.need_props = true;
            self.need_dict_reset = false;
            self.since_reset = 0;
        } else if self.need_dict_reset {
            return Err(corrupt("missing dictionary reset"));
        }
        let end = start + h.unpacked;
        if h.control >= 0x80 {
            if h.control >= 0xc0 {
                self.need_props = false;
                self.lzma.set_props(h.props)?;
            } else if self.need_props {
                return Err(corrupt("missing properties"));
            } else if h.control >= 0xa0 {
                self.lzma.reset();
            }
            self.lzma
                .chunk(data, buf, start, end, self.since_reset, self.dict)?;
        } else {
            buf.get_mut(start..end)
                .ok_or_else(|| corrupt("internal window error"))?
                .copy_from_slice(data);
        }
        self.since_reset += h.unpacked as u64;
        Ok(())
    }
}

/// Decodes a whole LZMA2 stream from the start of `input` into `out`, which it must fill
/// exactly. Returns the bytes of `input` used, end marker included.
pub fn decode_into(input: &[u8], dict: u32, out: &mut [u8]) -> io::Result<usize> {
    let mut lz = Lzma2::new(dict);
    let (mut ip, mut pos) = (0, 0);
    loop {
        let h = Header::parse(&input[ip.min(input.len())..])?;
        ip += h.len;
        if h.is_end() {
            if pos != out.len() {
                return Err(corrupt("less data than declared"));
            }
            return Ok(ip);
        }
        let data = input
            .get(ip..ip + h.data)
            .ok_or_else(|| corrupt("truncated chunk"))?;
        if h.unpacked > out.len() - pos {
            return Err(corrupt("more data than declared"));
        }
        lz.chunk(&h, data, out, pos)?;
        pos += h.unpacked;
        ip += h.data;
    }
}

/// Decodes a whole LZMA2 stream of known size into a new buffer.
pub fn decode(input: &[u8], dict: u32, size: usize) -> io::Result<(Vec<u8>, usize)> {
    let mut out = vec![0; size];
    let used = decode_into(input, dict, &mut out)?;
    Ok((out, used))
}

/// Output decoded so far plus the history behind it, sliding once full.
pub(crate) struct Window {
    lz: Lzma2,
    buf: Vec<u8>,
    /// Output not yet taken.
    start: usize,
    pos: usize,
    cap: usize,
}

impl Window {
    fn new(dict: u32) -> Self {
        let lz = Lzma2::new(dict);
        let cap = lz.dict + lz.dict.max(8 << 20);
        Self {
            lz,
            buf: Vec::new(),
            start: 0,
            pos: 0,
            cap,
        }
    }

    fn output(&self) -> &[u8] {
        &self.buf[self.start..self.pos]
    }

    fn take(&mut self, out: &mut [u8]) -> usize {
        let n = out.len().min(self.pos - self.start);
        out[..n].copy_from_slice(&self.buf[self.start..self.start + n]);
        self.start += n;
        n
    }

    fn push(&mut self, h: &Header, data: &[u8]) -> io::Result<()> {
        if self.pos + h.unpacked > self.buf.len() {
            let keep = if h.resets_dict() {
                0
            } else {
                self.lz.history()
            };
            let from = self.start.min(self.pos.saturating_sub(keep));
            let need = self.pos - from + h.unpacked;
            if need > self.buf.len() {
                // A fresh zeroed allocation costs nothing until touched, unlike `resize`.
                let len = (self.buf.len() * 4).clamp(4 << 20, self.cap).max(need);
                let mut grown = vec![0; len];
                grown[..self.pos - from].copy_from_slice(&self.buf[from..self.pos]);
                self.buf = grown;
            } else {
                self.buf.copy_within(from..self.pos, 0);
            }
            self.start -= from;
            self.pos -= from;
        }
        self.lz.chunk(h, data, &mut self.buf, self.pos)?;
        self.pos += h.unpacked;
        Ok(())
    }
}

/// Reads one chunk header; `None` at a clean end of input.
fn read_header(src: &mut dyn Read) -> io::Result<Option<(Header, [u8; 6])>> {
    let mut b = [0; 6];
    if src.read(&mut b[..1])? == 0 {
        return Ok(None);
    }
    let len = Header::size(b[0]);
    src.read_exact(&mut b[1..len]).map_err(truncated)?;
    Ok(Some((Header::parse(&b)?, b)))
}

fn truncated(e: io::Error) -> io::Error {
    if e.kind() == io::ErrorKind::UnexpectedEof {
        corrupt("truncated chunk")
    } else {
        e
    }
}

fn read_data(src: &mut dyn Read, h: &Header, data: &mut Vec<u8>) -> io::Result<()> {
    data.resize(h.data, 0);
    src.read_exact(data).map_err(truncated)
}

/// Streams one LZMA2 stream on the calling thread. Like 7-Zip, input that ends at a chunk
/// boundary without an end marker counts as the end; containers check the size.
pub struct Lzma2Reader<R> {
    input: R,
    window: Window,
    data: Vec<u8>,
    done: bool,
    marker: bool,
}

impl<R: Read> Lzma2Reader<R> {
    pub fn new(input: R, dict: u32) -> Self {
        Self {
            input,
            window: Window::new(dict),
            data: Vec::new(),
            done: false,
            marker: false,
        }
    }

    /// Whether the stream ended with an end marker rather than at the end of input.
    pub fn saw_end_marker(&self) -> bool {
        self.marker
    }

    pub fn into_inner(self) -> R {
        self.input
    }
}

impl<R> std::fmt::Debug for Lzma2Reader<R> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Lzma2Reader").finish_non_exhaustive()
    }
}

impl<R: Read> Read for Lzma2Reader<R> {
    fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
        while self.window.output().is_empty() && !self.done && !out.is_empty() {
            match read_header(&mut self.input)? {
                Some((h, _)) if !h.is_end() => {
                    read_data(&mut self.input, &h, &mut self.data)?;
                    self.window.push(&h, &self.data)?;
                }
                end => {
                    self.done = true;
                    self.marker = end.is_some();
                }
            }
        }
        Ok(self.window.take(out))
    }
}
