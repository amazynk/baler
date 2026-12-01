//! A small raw-deflate decoder for NSIS 2 installers, whose zlib writes stored blocks with
//! only `LEN` (no `NLEN` complement), as 7-Zip's `_deflateNSIS` mode reads them. Standard
//! streams (NSIS 3) go through baler's own fast inflater instead.

use std::io::{self, Read};

use baler_core::Error;

use crate::NAME;

const WINDOW: usize = 32 << 10;
const CHUNK: usize = 64 << 10;

const LEN_BASE: [u16; 29] = [
    3, 4, 5, 6, 7, 8, 9, 10, 11, 13, 15, 17, 19, 23, 27, 31, 35, 43, 51, 59, 67, 83, 99, 115, 131,
    163, 195, 227, 258,
];
const LEN_EXTRA: [u8; 29] = [
    0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 2, 2, 3, 3, 3, 3, 4, 4, 4, 4, 5, 5, 5, 5, 0,
];
const DIST_BASE: [u16; 30] = [
    1, 2, 3, 4, 5, 7, 9, 13, 17, 25, 33, 49, 65, 97, 129, 193, 257, 385, 513, 769, 1025, 1537,
    2049, 3073, 4097, 6145, 8193, 12289, 16385, 24577,
];
const DIST_EXTRA: [u8; 30] = [
    0, 0, 0, 0, 1, 1, 2, 2, 3, 3, 4, 4, 5, 5, 6, 6, 7, 7, 8, 8, 9, 9, 10, 10, 11, 11, 12, 12, 13,
    13,
];
const CL_ORDER: [usize; 19] = [
    16, 17, 18, 0, 8, 7, 9, 6, 10, 5, 11, 4, 12, 3, 13, 2, 14, 1, 15,
];

fn corrupt(what: &str) -> io::Error {
    Error::corrupt(NAME, format!("deflate: {what}")).into()
}

/// Canonical Huffman code, decoded a bit at a time (as zlib's `puff`).
struct Huff {
    count: [u16; 16],
    symbol: Vec<u16>,
}

impl Huff {
    fn new(lengths: &[u8]) -> io::Result<Self> {
        let mut count = [0u16; 16];
        for &l in lengths {
            count[usize::from(l)] += 1;
        }
        let mut left = 1i32;
        for &c in &count[1..] {
            left = (left << 1) - i32::from(c);
            if left < 0 {
                return Err(corrupt("over-subscribed code"));
            }
        }
        let mut offs = [0u16; 16];
        for len in 1..15 {
            offs[len + 1] = offs[len] + count[len];
        }
        let mut symbol = vec![0u16; lengths.len()];
        for (sym, &l) in lengths.iter().enumerate() {
            if l != 0 {
                symbol[usize::from(offs[usize::from(l)])] = sym as u16;
                offs[usize::from(l)] += 1;
            }
        }
        count[0] = 0;
        Ok(Self { count, symbol })
    }
}

enum State {
    Header,
    Stored(u32),
    Codes(Box<(Huff, Huff)>),
}

/// Streams one raw deflate stream in NSIS 2's dialect.
pub(crate) struct NsisInflate<R> {
    src: R,
    input: Vec<u8>,
    pos: u64,
    eof: bool,
    out: Vec<u8>,
    read_at: usize,
    state: State,
    last: bool,
    done: bool,
}

impl<R> std::fmt::Debug for NsisInflate<R> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("NsisInflate").finish_non_exhaustive()
    }
}

impl<R: Read> NsisInflate<R> {
    pub(crate) fn new(src: R) -> Self {
        Self {
            src,
            input: Vec::new(),
            pos: 0,
            eof: false,
            out: Vec::new(),
            read_at: 0,
            state: State::Header,
            last: false,
            done: false,
        }
    }

    fn available(&self) -> u64 {
        (self.input.len() as u64 * 8).saturating_sub(self.pos)
    }

    /// Makes sure `bytes` more input bytes are buffered, unless the input ends first.
    fn ensure(&mut self, bytes: usize) -> io::Result<()> {
        if self.eof || self.available() >= bytes as u64 * 8 {
            return Ok(());
        }
        let used = usize::try_from(self.pos / 8).unwrap_or(0);
        self.input.drain(..used);
        self.pos -= used as u64 * 8;
        let mut filled = self.input.len();
        self.input.resize(filled + bytes.max(CHUNK), 0);
        while filled < self.input.len() {
            let n = self.src.read(&mut self.input[filled..])?;
            if n == 0 {
                self.eof = true;
                break;
            }
            filled += n;
        }
        self.input.truncate(filled);
        Ok(())
    }

    fn bits(&mut self, n: u32) -> io::Result<u32> {
        if n == 0 {
            return Ok(0);
        }
        if self.available() < u64::from(n) {
            return Err(corrupt("truncated stream"));
        }
        let i = usize::try_from(self.pos >> 3).unwrap_or(usize::MAX);
        let mut w = 0u32;
        for k in (0..4).rev() {
            w = (w << 8) | u32::from(self.input.get(i + k).copied().unwrap_or(0));
        }
        let shift = self.pos & 7;
        self.pos += u64::from(n);
        Ok((w >> shift) & ((1u32 << n) - 1))
    }

    fn decode(&mut self, h: &Huff) -> io::Result<u16> {
        let (mut code, mut first, mut index) = (0i32, 0i32, 0i32);
        for len in 1..16 {
            code |= self.bits(1)?.cast_signed();
            let count = i32::from(h.count[len]);
            if code - count < first {
                return h
                    .symbol
                    .get((index + code - first) as usize)
                    .copied()
                    .ok_or_else(|| corrupt("bad code"));
            }
            index += count;
            first = (first + count) << 1;
            code <<= 1;
        }
        Err(corrupt("bad code"))
    }

    fn dynamic(&mut self) -> io::Result<(Huff, Huff)> {
        let nlen = self.bits(5)? as usize + 257;
        let ndist = self.bits(5)? as usize + 1;
        let ncode = self.bits(4)? as usize + 4;
        if nlen > 286 || ndist > 30 {
            return Err(corrupt("bad table counts"));
        }
        let mut cl = [0u8; 19];
        for &i in &CL_ORDER[..ncode] {
            cl[i] = self.bits(3)? as u8;
        }
        let clh = Huff::new(&cl)?;
        let mut lengths = vec![0u8; nlen + ndist];
        let mut i = 0;
        while i < lengths.len() {
            let sym = self.decode(&clh)?;
            let (val, rep) = match sym {
                0..=15 => (sym as u8, 1),
                16 => {
                    let prev = *lengths
                        .get(i.wrapping_sub(1))
                        .ok_or_else(|| corrupt("repeat with no previous length"))?;
                    (prev, 3 + self.bits(2)? as usize)
                }
                17 => (0, 3 + self.bits(3)? as usize),
                _ => (0, 11 + self.bits(7)? as usize),
            };
            if i + rep > lengths.len() {
                return Err(corrupt("too many lengths"));
            }
            lengths[i..i + rep].fill(val);
            i += rep;
        }
        if lengths[256] == 0 {
            return Err(corrupt("no end-of-block code"));
        }
        Ok((Huff::new(&lengths[..nlen])?, Huff::new(&lengths[nlen..])?))
    }

    /// Decodes until a chunk of output is ready or the stream ends.
    fn produce(&mut self) -> io::Result<()> {
        if self.read_at == self.out.len() && self.out.len() > 2 * WINDOW {
            self.out.drain(..self.out.len() - WINDOW);
            self.read_at = WINDOW;
        }
        while !self.done && self.out.len() - self.read_at < CHUNK {
            match std::mem::replace(&mut self.state, State::Header) {
                State::Header => {
                    if self.last {
                        self.done = true;
                        break;
                    }
                    self.ensure(1024)?;
                    self.last = self.bits(1)? == 1;
                    match self.bits(2)? {
                        0 => {
                            let skip = (8 - (self.pos & 7)) & 7;
                            self.pos += skip;
                            let len = self.bits(16)?;
                            self.state = State::Stored(len);
                        }
                        1 => {
                            let mut l = [8u8; 288];
                            l[144..256].fill(9);
                            l[256..280].fill(7);
                            let d = [5u8; 30];
                            self.state = State::Codes(Box::new((Huff::new(&l)?, Huff::new(&d)?)));
                        }
                        2 => self.state = State::Codes(Box::new(self.dynamic()?)),
                        _ => return Err(corrupt("bad block type")),
                    }
                }
                State::Stored(left) => {
                    if left == 0 {
                        continue;
                    }
                    self.ensure(1)?;
                    let at = usize::try_from(self.pos / 8).unwrap_or(usize::MAX);
                    let have = self.input.len().saturating_sub(at);
                    if have == 0 {
                        return Err(corrupt("truncated stored block"));
                    }
                    let n = have.min(left as usize).min(CHUNK);
                    self.out.extend_from_slice(&self.input[at..at + n]);
                    self.pos += n as u64 * 8;
                    self.state = State::Stored(left - n as u32);
                }
                State::Codes(tables) => {
                    let mut end = false;
                    while self.out.len() - self.read_at < CHUNK {
                        self.ensure(64)?;
                        let sym = self.decode(&tables.0)?;
                        if sym < 256 {
                            self.out.push(sym as u8);
                            continue;
                        }
                        if sym == 256 {
                            end = true;
                            break;
                        }
                        let li = usize::from(sym - 257);
                        let (Some(&base), Some(&extra)) = (LEN_BASE.get(li), LEN_EXTRA.get(li))
                        else {
                            return Err(corrupt("bad length code"));
                        };
                        let len = usize::from(base) + self.bits(u32::from(extra))? as usize;
                        let di = usize::from(self.decode(&tables.1)?);
                        let (Some(&base), Some(&extra)) = (DIST_BASE.get(di), DIST_EXTRA.get(di))
                        else {
                            return Err(corrupt("bad distance code"));
                        };
                        let dist = usize::from(base) + self.bits(u32::from(extra))? as usize;
                        if dist > self.out.len() {
                            return Err(corrupt("distance too far back"));
                        }
                        let from = self.out.len() - dist;
                        for k in 0..len {
                            let b = self.out[from + k];
                            self.out.push(b);
                        }
                    }
                    if !end {
                        self.state = State::Codes(tables);
                    }
                }
            }
        }
        Ok(())
    }
}

impl<R: Read> Read for NsisInflate<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if self.read_at == self.out.len() {
            self.produce()?;
        }
        let n = buf.len().min(self.out.len() - self.read_at);
        buf[..n].copy_from_slice(&self.out[self.read_at..self.read_at + n]);
        self.read_at += n;
        Ok(n)
    }
}

#[cfg(test)]
mod tests {
    use std::io::Read;

    use super::NsisInflate;

    #[test]
    fn decodes_huffman_blocks() {
        let mut x = 0x2545_f491_4f6c_dd1du64;
        let data: Vec<u8> = (0..300_000)
            .map(|i| {
                x ^= x << 13;
                x ^= x >> 7;
                x ^= x << 17;
                if x % 3 == 0 {
                    b"abcdefgh"[i % 8]
                } else {
                    (x % 16) as u8 + b'a'
                }
            })
            .collect();
        for level in [1, 6, 9] {
            let packed = baler_codec_deflate::compress(&data, level).unwrap();
            let mut out = Vec::new();
            NsisInflate::new(&packed[..]).read_to_end(&mut out).unwrap();
            assert!(out == data, "level {level}");
        }
    }

    #[test]
    fn stored_blocks_have_no_nlen() {
        let stream = [0x01, 5, 0, b'h', b'e', b'l', b'l', b'o'];
        let mut out = Vec::new();
        NsisInflate::new(&stream[..]).read_to_end(&mut out).unwrap();
        assert_eq!(out, b"hello");
        let mut out = Vec::new();
        assert!(
            NsisInflate::new(&stream[..6])
                .read_to_end(&mut out)
                .is_err()
        );
    }
}
