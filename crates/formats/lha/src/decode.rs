//! Decoders for the rarer LZH-family methods compcol lacks: `LHarc` 2.x `-lh3-` and `LArc`'s
//! `-lzs-`/`-lz5-`. Format details follow the descriptions in oxiarc-lzhuf (Apache-2.0)
//! and lhasa (ISC); the code is our own.

use baler_core::{Error, Result};
use baler_format_legacy::{Huffman, MsbBits};

/// Declared sizes come from untrusted headers: reserve at most this much up front and
/// let the output grow as it is actually decoded.
const PREALLOC: usize = 1 << 20;

const NAME: &str = "lha";

fn truncated() -> Error {
    Error::corrupt(NAME, "compressed data is truncated")
}

/// A history ring addressed absolutely, as `LArc` and `LHarc` do.
struct Ring {
    buf: Vec<u8>,
    mask: usize,
    cursor: usize,
}

impl Ring {
    fn new(buf: Vec<u8>, start: usize) -> Self {
        let mask = buf.len() - 1;
        Self {
            buf,
            mask,
            cursor: start & mask,
        }
    }

    #[inline]
    fn push(&mut self, out: &mut Vec<u8>, byte: u8) {
        out.push(byte);
        self.buf[self.cursor] = byte;
        self.cursor = (self.cursor + 1) & self.mask;
    }

    /// Copies byte by byte so overlapping copies repeat, stopping at `limit` output bytes.
    fn copy(&mut self, out: &mut Vec<u8>, index: usize, len: usize, limit: usize) {
        for k in 0..len.min(limit - out.len()) {
            let b = self.buf[(index + k) & self.mask];
            self.push(out, b);
        }
    }
}

/// `LArc` `-lzs-`: 2 KiB history, flag bit, then a literal byte or an 11-bit absolute index
/// and a 4-bit length (2..=17).
pub(crate) fn lzs(data: &[u8], size: usize) -> Result<Vec<u8>> {
    let mut bits = MsbBits::new(data);
    let mut ring = Ring::new(vec![b' '; 2048], 2048 - 17);
    let mut out = Vec::with_capacity(size.min(PREALLOC));
    while out.len() < size {
        if bits.bit() {
            let b = bits.bits(8) as u8;
            ring.push(&mut out, b);
        } else {
            let index = bits.bits(11) as usize;
            let len = bits.bits(4) as usize + 2;
            ring.copy(&mut out, index, len, size);
        }
        if bits.overran() {
            return Err(truncated());
        }
    }
    Ok(out)
}

/// The history `LArc` seeds `-lz5-` with.
fn lz5_image() -> Vec<u8> {
    let mut image = Vec::with_capacity(4096);
    for value in 0..=255u8 {
        image.extend(std::iter::repeat_n(value, 13));
    }
    image.extend(0..=255u8);
    image.extend((0..=255u8).rev());
    image.extend(std::iter::repeat_n(0u8, 128));
    image.extend(std::iter::repeat_n(b' ', 110));
    image.extend(std::iter::repeat_n(0u8, 18));
    image
}

/// `LArc` `-lz5-`: 4 KiB seeded history, byte-oriented flag groups (LSB first): a literal
/// byte, or a 12-bit absolute index and 4-bit length (3..=18) in two bytes.
pub(crate) fn lz5(data: &[u8], size: usize) -> Result<Vec<u8>> {
    let mut ring = Ring::new(lz5_image(), 4096 - 18);
    let mut out = Vec::with_capacity(size.min(PREALLOC));
    let mut at = 0usize;
    let mut next = || -> Result<u8> {
        let b = *data.get(at).ok_or_else(truncated)?;
        at += 1;
        Ok(b)
    };
    let mut flags: u16 = 1;
    while out.len() < size {
        if flags == 1 {
            flags = u16::from(next()?) | 0x100;
        }
        if flags & 1 == 1 {
            let b = next()?;
            ring.push(&mut out, b);
        } else {
            let lo = usize::from(next()?);
            let hi = usize::from(next()?);
            let index = ((hi & 0xf0) << 4) | lo;
            ring.copy(&mut out, index, (hi & 0x0f) + 3, size);
        }
        flags >>= 1;
    }
    Ok(out)
}

const LH3_DICT: usize = 1 << 13;
const LH3_NC: usize = 286;
const LH3_NP: usize = LH3_DICT / 64;

/// `LArc`'s built-in position table for `-lh3-` blocks that do not send one.
fn lh3_ready_made() -> Vec<u8> {
    const STEPS: [usize; 7] = [1, 1, 3, 6, 13, 31, 78];
    let mut len = 2u8;
    let mut cursor = 0;
    (0..LH3_NP)
        .map(|group| {
            while cursor < STEPS.len() && STEPS[cursor] == group {
                len += 1;
                cursor += 1;
            }
            len
        })
        .collect()
}

fn lh3_code_table(bits: &mut MsbBits<'_>) -> Result<Huffman> {
    let mut lens = vec![0u8; LH3_NC];
    for i in 0..LH3_NC {
        lens[i] = if bits.bit() {
            bits.bits(4) as u8 + 1
        } else {
            0
        };
        if i == 2 && lens[..3] == [1, 1, 1] {
            let sym = bits.bits(9) as u16;
            if usize::from(sym) >= LH3_NC {
                return Err(Error::corrupt(NAME, "bad -lh3- table"));
            }
            return Ok(Huffman::single(sym));
        }
    }
    Huffman::new(&lens, NAME)
}

fn lh3_position_table(bits: &mut MsbBits<'_>) -> Result<Huffman> {
    let mut lens = vec![0u8; LH3_NP];
    for i in 0..LH3_NP {
        lens[i] = bits.bits(4) as u8;
        if i == 2 && lens[..3] == [1, 1, 1] {
            let sym = bits.bits(7) as u16;
            if usize::from(sym) >= LH3_NP {
                return Err(Error::corrupt(NAME, "bad -lh3- table"));
            }
            return Ok(Huffman::single(sym));
        }
    }
    Huffman::new(&lens, NAME)
}

/// `LHarc` 2.x `-lh3-`: 8 KiB window, block-static Huffman with crude 4-bit length tables.
pub(crate) fn lh3(data: &[u8], size: usize) -> Result<Vec<u8>> {
    let mut bits = MsbBits::new(data);
    let mut ring = Ring::new(vec![b' '; LH3_DICT], 0);
    let mut out = Vec::with_capacity(size.min(PREALLOC));
    let mut left = 0u32;
    let mut codes = Huffman::single(0);
    let mut positions = Huffman::single(0);
    while out.len() < size {
        if left == 0 {
            left = bits.bits(16);
            if left == 0 || bits.overran() {
                return Err(Error::corrupt(NAME, "bad -lh3- block header"));
            }
            codes = lh3_code_table(&mut bits)?;
            positions = if bits.bit() {
                lh3_position_table(&mut bits)?
            } else {
                Huffman::new(&lh3_ready_made(), NAME)?
            };
        }
        left -= 1;
        let mut sym = usize::from(codes.decode(&mut bits, NAME)?);
        if sym == LH3_NC - 1 {
            sym += bits.bits(8) as usize;
        }
        if sym < 256 {
            ring.push(&mut out, sym as u8);
        } else {
            let len = sym - 253;
            let group = usize::from(positions.decode(&mut bits, NAME)?);
            let distance = (group << 6) + bits.bits(6) as usize + 1;
            let index = (ring.cursor + LH3_DICT - distance) & ring.mask;
            ring.copy(&mut out, index, len, size);
        }
        if bits.overran() {
            return Err(truncated());
        }
    }
    Ok(out)
}
