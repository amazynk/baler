//! Freeze/Melt (`.F`) for baler: read-only.
//!
//! Freeze 2.x (`1F 9F`) is LZSS with an 8 KiB window, matches of up to 256 bytes, an
//! adaptive Huffman code for literals/lengths and a static Huffman code, declared in the
//! header, for the high bits of match positions. Freeze 1.x (`1F 9E`) is the same scheme
//! with a 4 KiB window, 60-byte matches and a fixed position code. The window starts out
//! full of spaces. Streams end with an explicit end code followed by zero padding; there
//! is no length or checksum.
//!
//! Header and position-code handling are adapted from binid's `freeze_content` module (MIT
//! OR Apache-2.0, same author), restructured as a streaming reader. Its adaptive Huffman
//! model is replaced by a direct implementation of the LZHUF tree Freeze inherits, which
//! (unlike binid's) reproduces the Ancient project's Freeze test corpus exactly.

use std::io::{self, BufRead, Read};

use baler_core::{Codec, EncodeOptions, Encoder, Error, Format, Result};

const MAGIC: [u8; 2] = [0x1f, 0x9f];
const LEGACY_MAGIC: [u8; 2] = [0x1f, 0x9e];
/// Literals, the end code, and match lengths 3..=256.
const SYMBOLS: usize = 511;
/// Literals, the end code, and match lengths 3..=60.
const LEGACY_SYMBOLS: usize = 315;
const END: usize = 256;
const POSITION_SYMBOLS: usize = 62;
const LEGACY_POSITION_COUNTS: [u8; 8] = [0, 0, 1, 3, 8, 12, 24, 16];
const LEGACY_POSITION_SYMBOLS: usize = 64;
/// The adaptive tree is rescaled once its total weight reaches this.
const MAX_FREQ: u32 = 0x8000;

#[derive(Debug, Clone, Copy, Default)]
pub struct Freeze;

impl Codec for Freeze {
    fn format(&self) -> Format {
        Format::Freeze
    }

    fn decoder<'a>(
        &self,
        input: Box<dyn BufRead + Send + 'a>,
    ) -> Result<Box<dyn Read + Send + 'a>> {
        Ok(Box::new(FreezeReader::new(input)?))
    }

    fn encoder<'a>(
        &self,
        _output: Box<dyn Encoder + 'a>,
        _opts: &EncodeOptions,
    ) -> Result<Box<dyn Encoder + 'a>> {
        Err(Error::Unsupported("writing freeze".into()))
    }

    fn can_encode(&self) -> bool {
        false
    }
}

fn corrupt(msg: &str) -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidData,
        format!("corrupt freeze data: {msg}"),
    )
}

/// Decodes a Freeze 2.x or 1.x stream.
#[derive(Debug)]
pub struct FreezeReader<R> {
    bits: BitReader<R>,
    symbols: AdaptiveHuffman,
    positions: StaticHuffman,
    /// Bits of the match position below the static code.
    low_bits: u32,
    window: Vec<u8>,
    pos: usize,
    /// A match still being copied: (distance, bytes left).
    copy: Option<(usize, usize)>,
    done: bool,
}

impl<R: BufRead> FreezeReader<R> {
    pub fn new(mut input: R) -> io::Result<Self> {
        let mut magic = [0u8; 2];
        input.read_exact(&mut magic)?;
        let (symbols, positions, low_bits, window) = if magic == MAGIC {
            let mut table = [0u8; 3];
            input
                .read_exact(&mut table)
                .map_err(|_| corrupt("truncated header"))?;
            (
                SYMBOLS,
                StaticHuffman::new(position_counts(table)?, POSITION_SYMBOLS)?,
                7,
                8192,
            )
        } else if magic == LEGACY_MAGIC {
            // gzip 0.5 used this magic too, followed by its method byte 8.
            if input.fill_buf()?.first() == Some(&8) {
                return Err(io::Error::new(
                    io::ErrorKind::Unsupported,
                    "gzip 0.5 data is not supported",
                ));
            }
            (
                LEGACY_SYMBOLS,
                StaticHuffman::new(LEGACY_POSITION_COUNTS, LEGACY_POSITION_SYMBOLS)?,
                6,
                4096,
            )
        } else {
            return Err(corrupt("bad magic"));
        };
        Ok(Self {
            bits: BitReader {
                input,
                acc: 0,
                acc_bits: 0,
            },
            symbols: AdaptiveHuffman::new(symbols),
            positions,
            low_bits,
            window: vec![b' '; window],
            pos: 0,
            copy: None,
            done: false,
        })
    }

    fn put(&mut self, b: u8) {
        self.window[self.pos] = b;
        self.pos = (self.pos + 1) & (self.window.len() - 1);
    }

    /// Reads the position of a match of `symbol - 254` bytes.
    fn start_match(&mut self, symbol: usize) -> io::Result<()> {
        let high = u32::from(self.positions.decode(&mut self.bits)?);
        let low = self.bits.read(self.low_bits)?;
        let distance = ((high << self.low_bits) | low) as usize + 1;
        if distance > self.window.len() {
            return Err(corrupt("match before the window"));
        }
        self.copy = Some((distance, symbol - 254));
        Ok(())
    }

    /// After the end code: zero padding to the byte boundary.
    fn finish(&mut self) -> io::Result<()> {
        let pad = self.bits.acc_bits % 8;
        if pad > 0 && self.bits.acc >> (64 - pad) != 0 {
            return Err(corrupt("nonzero padding"));
        }
        self.done = true;
        Ok(())
    }
}

impl<R: BufRead> Read for FreezeReader<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let mut n = 0;
        while n < buf.len() {
            if let Some((distance, left)) = self.copy {
                let mask = self.window.len() - 1;
                let take = left.min(buf.len() - n);
                for slot in &mut buf[n..n + take] {
                    let b = self.window[(self.pos.wrapping_sub(distance)) & mask];
                    *slot = b;
                    self.put(b);
                }
                n += take;
                self.copy = (left > take).then_some((distance, left - take));
                continue;
            }
            if self.done {
                break;
            }
            let symbol = self.symbols.decode(&mut self.bits)?;
            self.symbols.update(symbol);
            match symbol.cmp(&END) {
                std::cmp::Ordering::Less => {
                    let b = symbol as u8;
                    buf[n] = b;
                    n += 1;
                    self.put(b);
                }
                std::cmp::Ordering::Equal => self.finish()?,
                std::cmp::Ordering::Greater => self.start_match(symbol)?,
            }
        }
        Ok(n)
    }
}

/// The 2.x header packs the position code's leaf counts for lengths 1 to 6; the counts
/// for lengths 7 and 8 follow from the code being complete with 62 symbols.
fn position_counts(table: [u8; 3]) -> io::Result<[u8; 8]> {
    let packed = u16::from_le_bytes([table[0], table[1]]);
    let last = table[2];
    let bad = || corrupt("bad position table");
    if packed & 0x8000 != 0 || last & 0xc0 != 0 {
        return Err(bad());
    }
    let mut counts = [
        (packed & 1) as u8,
        ((packed >> 1) & 3) as u8,
        ((packed >> 3) & 7) as u8,
        ((packed >> 6) & 15) as u8,
        ((packed >> 10) & 31) as u8,
        last & 63,
        0,
        0,
    ];
    let used: usize = counts[..6].iter().map(|&c| usize::from(c)).sum();
    let weight: usize = counts[..6]
        .iter()
        .enumerate()
        .map(|(i, &c)| usize::from(c) << (7 - i))
        .sum();
    let remaining = POSITION_SYMBOLS.checked_sub(used).ok_or_else(bad)?;
    let weight_left = 256usize.checked_sub(weight).ok_or_else(bad)?;
    if weight_left < remaining || weight_left > remaining * 2 {
        return Err(bad());
    }
    counts[6] = (weight_left - remaining) as u8;
    counts[7] = (remaining * 2 - weight_left) as u8;
    Ok(counts)
}

#[derive(Debug)]
struct BitReader<R> {
    input: R,
    /// MSB-first accumulator.
    acc: u64,
    acc_bits: u32,
}

impl<R: BufRead> BitReader<R> {
    fn refill(&mut self) -> io::Result<()> {
        let buf = self.input.fill_buf()?;
        if buf.is_empty() {
            return Err(corrupt("truncated"));
        }
        let take = ((64 - self.acc_bits) / 8).min(buf.len() as u32) as usize;
        for &b in &buf[..take] {
            self.acc |= u64::from(b) << (56 - self.acc_bits);
            self.acc_bits += 8;
        }
        self.input.consume(take);
        Ok(())
    }

    fn bit(&mut self) -> io::Result<usize> {
        if self.acc_bits == 0 {
            self.refill()?;
        }
        let b = (self.acc >> 63) as usize;
        self.acc <<= 1;
        self.acc_bits -= 1;
        Ok(b)
    }

    fn read(&mut self, n: u32) -> io::Result<u32> {
        while self.acc_bits < n {
            self.refill()?;
        }
        let v = (self.acc >> (64 - n)) as u32;
        self.acc <<= n;
        self.acc_bits -= n;
        Ok(v)
    }
}

/// A canonical Huffman code given by its leaf count per length (1 to 8 bits).
#[derive(Debug)]
struct StaticHuffman {
    first_code: [u16; 9],
    first_symbol: [u8; 9],
    counts: [u8; 8],
}

impl StaticHuffman {
    fn new(counts: [u8; 8], symbols: usize) -> io::Result<Self> {
        let bad = || corrupt("bad position table");
        let mut first_code = [0u16; 9];
        let mut first_symbol = [0u8; 9];
        let mut code = 0u16;
        let mut symbol = 0usize;
        for len in 1..=8 {
            if len > 1 {
                code = (code + u16::from(counts[len - 2])) << 1;
            }
            if u32::from(code) + u32::from(counts[len - 1]) > 1 << len {
                return Err(bad());
            }
            first_code[len] = code;
            first_symbol[len] = symbol as u8;
            symbol += usize::from(counts[len - 1]);
        }
        if symbol != symbols || code + u16::from(counts[7]) != 256 {
            return Err(bad());
        }
        Ok(Self {
            first_code,
            first_symbol,
            counts,
        })
    }

    fn decode<R: BufRead>(&self, bits: &mut BitReader<R>) -> io::Result<u8> {
        let mut code = 0u16;
        for len in 1..=8 {
            code = (code << 1) | bits.bit()? as u16;
            let offset = code.wrapping_sub(self.first_code[len]);
            if code >= self.first_code[len] && offset < u16::from(self.counts[len - 1]) {
                return Ok(self.first_symbol[len] + offset as u8);
            }
        }
        Err(corrupt("invalid position code"))
    }
}

/// Freeze's adaptive Huffman tree, the LZHUF scheme (Okumura and Yoshizaki) that Freeze
/// inherits: nodes live at positions sorted by frequency, the root last; `son[p]` is the
/// lower of a node's two adjacent children (or `T + symbol` for a leaf) and `parent[p]`
/// its parent, with `parent[T + symbol]` locating each leaf.
#[derive(Debug)]
struct AdaptiveHuffman {
    /// Number of nodes, `T`.
    t: usize,
    freq: Vec<u32>,
    son: Vec<usize>,
    parent: Vec<usize>,
}

impl AdaptiveHuffman {
    fn new(symbols: usize) -> Self {
        let t = symbols * 2 - 1;
        let mut freq = vec![0; t + 1];
        let mut son = vec![0; t];
        let mut parent = vec![0; t + symbols];
        for i in 0..symbols {
            freq[i] = 1;
            son[i] = i + t;
            parent[i + t] = i;
        }
        let mut i = 0;
        for j in symbols..t {
            freq[j] = freq[i] + freq[i + 1];
            son[j] = i;
            parent[i] = j;
            parent[i + 1] = j;
            i += 2;
        }
        // A sentinel above every real frequency ends the searches in `update`.
        freq[t] = u32::MAX;
        parent[t - 1] = 0;
        Self {
            t,
            freq,
            son,
            parent,
        }
    }

    fn total(&self) -> u32 {
        self.freq[self.t - 1]
    }

    fn decode<R: BufRead>(&self, bits: &mut BitReader<R>) -> io::Result<usize> {
        let mut c = self.son[self.t - 1];
        while c < self.t {
            c = self.son[c + bits.bit()?];
        }
        Ok(c - self.t)
    }

    /// Counts one more `symbol`, swapping nodes to keep positions sorted by frequency.
    /// The names follow LZHUF's `update`.
    #[allow(clippy::many_single_char_names)]
    fn update(&mut self, symbol: usize) {
        // Rescaling happens after decoding the symbol that reached the limit.
        if self.total() >= MAX_FREQ {
            self.halve();
        }
        let t = self.t;
        let mut c = self.parent[symbol + t];
        loop {
            self.freq[c] += 1;
            let k = self.freq[c];
            if k > self.freq[c + 1] {
                let mut l = c + 1;
                while k > self.freq[l + 1] {
                    l += 1;
                }
                self.freq[c] = self.freq[l];
                self.freq[l] = k;
                let i = self.son[c];
                self.parent[i] = l;
                if i < t {
                    self.parent[i + 1] = l;
                }
                let j = self.son[l];
                self.son[l] = i;
                self.parent[j] = c;
                if j < t {
                    self.parent[j + 1] = c;
                }
                self.son[c] = j;
                c = l;
            }
            c = self.parent[c];
            if c == 0 {
                break;
            }
        }
    }

    /// Halves every leaf weight and rebuilds the tree (LZHUF's `reconst`).
    #[allow(clippy::many_single_char_names)]
    fn halve(&mut self) {
        let t = self.t;
        let symbols = t.div_ceil(2);
        let mut j = 0;
        for i in 0..t {
            if self.son[i] >= t {
                self.freq[j] = self.freq[i].div_ceil(2);
                self.son[j] = self.son[i];
                j += 1;
            }
        }
        let mut i = 0;
        for j in symbols..t {
            let f = self.freq[i] + self.freq[i + 1];
            let mut k = j;
            while k > 0 && f < self.freq[k - 1] {
                k -= 1;
            }
            self.freq.copy_within(k..j, k + 1);
            self.freq[k] = f;
            self.son.copy_within(k..j, k + 1);
            self.son[k] = i;
            i += 2;
        }
        for i in 0..t {
            let k = self.son[i];
            self.parent[k] = i;
            if k < t {
                self.parent[k + 1] = i;
            }
        }
    }
}

#[cfg(test)]
mod tests;
