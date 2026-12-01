//! The headerless bzip2 dialects of NSIS and ALZip: no `BZh` stream header, no block or
//! stream CRCs and no randomisation bit; each block is introduced by a short marker
//! instead of the 48-bit magic (NSIS: the byte `0x31`; ALZ: `DLZ\x01`), and the stream is
//! ended by another (`0x17`; `DLZ\x02`). Blocks are at most 900 000 bytes (level 9). The
//! NSIS form follows 7-Zip's `CNsisDecoder`, the block layout the reference bzip2 decoder.

use std::io::{self, Read};

use baler_core::Error;

const NAME: &str = "bzip2";

/// Which markers frame the blocks.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Dialect {
    Nsis,
    Alz,
}

impl Dialect {
    /// The block and end markers, and their width in bits.
    fn markers(self) -> (u32, u32, u32) {
        match self {
            Self::Nsis => (0x31, 0x17, 8),
            Self::Alz => (
                u32::from_be_bytes(*b"DLZ\x01"),
                u32::from_be_bytes(*b"DLZ\x02"),
                32,
            ),
        }
    }
}

const BLOCK_MAX: usize = 900_000;
const MAX_LEN: usize = 20;
const MAX_SELECTORS: usize = 18_002;
const GROUP: u32 = 50;

fn corrupt(what: &str) -> io::Error {
    Error::corrupt(NAME, what).into()
}

/// MSB-first bits over a slice, at an exact bit position; reads past the end yield zeros and
/// are noticed through `overran`.
struct Bits<'a> {
    data: &'a [u8],
    pos: u64,
}

impl Bits<'_> {
    fn peek(&self, n: u32) -> u32 {
        debug_assert!((1..=24).contains(&n));
        let i = usize::try_from(self.pos >> 3).unwrap_or(usize::MAX);
        let mut w = 0u32;
        for k in 0..4 {
            w = (w << 8) | u32::from(self.data.get(i.saturating_add(k)).copied().unwrap_or(0));
        }
        (w << (self.pos & 7)) >> (32 - n)
    }

    fn bits(&mut self, n: u32) -> u32 {
        let v = self.peek(n);
        self.pos += u64::from(n);
        v
    }

    fn bit(&mut self) -> bool {
        self.bits(1) == 1
    }

    fn overran(&self) -> bool {
        self.pos > self.data.len() as u64 * 8
    }
}

/// A bzip2 Huffman table in the reference decoder's limit/base/perm form.
struct Table {
    limit: [i32; MAX_LEN + 2],
    base: [i32; MAX_LEN + 2],
    perm: Vec<u16>,
    min_len: u32,
    max_len: u32,
}

impl Table {
    fn new(lengths: &[u8]) -> Self {
        let min_len = u32::from(lengths.iter().copied().min().unwrap_or(1));
        let max_len = u32::from(lengths.iter().copied().max().unwrap_or(1));
        let mut perm = Vec::with_capacity(lengths.len());
        for len in min_len..=max_len {
            for (sym, &l) in lengths.iter().enumerate() {
                if u32::from(l) == len {
                    perm.push(sym as u16);
                }
            }
        }
        let mut base = [0i32; MAX_LEN + 2];
        for &l in lengths {
            base[usize::from(l) + 1] += 1;
        }
        for i in 1..base.len() {
            base[i] += base[i - 1];
        }
        let mut limit = [-1i32; MAX_LEN + 2];
        let mut vec = 0i32;
        for i in min_len as usize..=max_len as usize {
            vec += base[i + 1] - base[i];
            limit[i] = vec - 1;
            vec <<= 1;
        }
        for i in min_len as usize + 1..=max_len as usize {
            base[i] = ((limit[i - 1] + 1) << 1) - base[i];
        }
        Self {
            limit,
            base,
            perm,
            min_len,
            max_len,
        }
    }

    fn decode(&self, bits: &mut Bits<'_>) -> io::Result<u16> {
        let window = bits.peek(self.max_len);
        for len in self.min_len..=self.max_len {
            let code = (window >> (self.max_len - len)).cast_signed();
            if code <= self.limit[len as usize] {
                bits.pos += u64::from(len);
                return usize::try_from(code - self.base[len as usize])
                    .ok()
                    .and_then(|i| self.perm.get(i).copied())
                    .ok_or_else(|| corrupt("bad Huffman code"));
            }
        }
        Err(corrupt("bad Huffman code"))
    }
}

enum Step {
    Block { orig: usize },
    End,
    NeedInput,
}

/// Decodes one block's symbols into `tt` (as the reference decoder's `tt` array, bytes in
/// the low 8 bits) and builds the inverse-BWT links.
#[allow(clippy::too_many_lines)] // one block header and body, straight through
fn read_block(bits: &mut Bits<'_>, tt: &mut Vec<u32>, dialect: Dialect) -> io::Result<Step> {
    macro_rules! need {
        () => {
            if bits.overran() {
                return Ok(Step::NeedInput);
            }
        };
    }
    let (block, end, width) = dialect.markers();
    let sig = if width == 32 {
        bits.bits(16) << 16 | bits.bits(16)
    } else {
        bits.bits(width)
    };
    need!();
    if sig == end {
        return Ok(Step::End);
    }
    if sig != block {
        return Err(corrupt("bad block signature"));
    }
    let orig = bits.bits(24) as usize;
    let used16 = bits.bits(16);
    let mut seq_to_unseq = Vec::with_capacity(256);
    for i in 0..16u32 {
        if used16 & (0x8000 >> i) != 0 {
            let used = bits.bits(16);
            for j in 0..16u32 {
                if used & (0x8000 >> j) != 0 {
                    seq_to_unseq.push((i * 16 + j) as u8);
                }
            }
        }
    }
    need!();
    if seq_to_unseq.is_empty() {
        return Err(corrupt("no symbols in use"));
    }
    let alpha = seq_to_unseq.len() + 2;
    let groups = bits.bits(3) as usize;
    if !(2..=6).contains(&groups) {
        return Err(corrupt("bad number of tables"));
    }
    let selectors_n = bits.bits(15) as usize;
    if selectors_n == 0 {
        return Err(corrupt("no selectors"));
    }
    let mut mtf_groups: Vec<u8> = (0..groups as u8).collect();
    let mut selectors = Vec::with_capacity(selectors_n.min(MAX_SELECTORS));
    for _ in 0..selectors_n {
        let mut j = 0usize;
        while bits.bit() {
            j += 1;
            if j >= groups {
                return Err(corrupt("bad selector"));
            }
        }
        need!();
        if selectors.len() < MAX_SELECTORS {
            let v = mtf_groups[j];
            mtf_groups.copy_within(0..j, 1);
            mtf_groups[0] = v;
            selectors.push(v);
        }
    }
    let mut tables = Vec::with_capacity(groups);
    let mut lengths = vec![0u8; alpha];
    for _ in 0..groups {
        let mut curr = bits.bits(5).cast_signed();
        for l in &mut lengths {
            loop {
                if !(1..=20).contains(&curr) {
                    need!();
                    return Err(corrupt("bad code length"));
                }
                if !bits.bit() {
                    break;
                }
                curr += if bits.bit() { -1 } else { 1 };
            }
            *l = curr as u8;
        }
        need!();
        tables.push(Table::new(&lengths));
    }

    let eob = (alpha - 1) as u16;
    let mut yy: Vec<u8> = (0..=255u8).collect();
    let mut counts = [0u32; 256];
    tt.clear();
    let mut group_no = 0usize;
    let mut group_left = 0u32;
    let mut table = &tables[0];
    let mut next = |bits: &mut Bits<'_>| -> io::Result<u16> {
        if group_left == 0 {
            let sel = *selectors
                .get(group_no)
                .ok_or_else(|| corrupt("ran out of selectors"))?;
            group_no += 1;
            group_left = GROUP;
            table = &tables[usize::from(sel)];
        }
        group_left -= 1;
        table.decode(bits)
    };
    let mut sym = next(bits)?;
    loop {
        if bits.overran() {
            return Ok(Step::NeedInput);
        }
        if sym == eob {
            break;
        }
        if sym <= 1 {
            let mut es = 0usize;
            let mut n = 1usize;
            while sym <= 1 {
                if bits.overran() {
                    return Ok(Step::NeedInput);
                }
                if n >= 2 << 20 {
                    return Err(corrupt("run too long"));
                }
                es += n << sym;
                n <<= 1;
                sym = next(bits)?;
            }
            let uc = seq_to_unseq[usize::from(yy[0])];
            if tt.len() + es > BLOCK_MAX {
                return Err(corrupt("block too large"));
            }
            counts[usize::from(uc)] += es as u32;
            tt.resize(tt.len() + es, u32::from(uc));
            continue;
        }
        if tt.len() >= BLOCK_MAX {
            return Err(corrupt("block too large"));
        }
        let nn = usize::from(sym - 1);
        let v = *yy.get(nn).ok_or_else(|| corrupt("bad symbol"))?;
        yy.copy_within(0..nn, 1);
        yy[0] = v;
        let uc = *seq_to_unseq
            .get(usize::from(v))
            .ok_or_else(|| corrupt("bad symbol"))?;
        counts[usize::from(uc)] += 1;
        tt.push(u32::from(uc));
        sym = next(bits)?;
    }
    if orig >= tt.len() {
        return Err(corrupt("bad origin pointer"));
    }
    let mut cf = [0u32; 256];
    let mut sum = 0u32;
    for (c, n) in cf.iter_mut().zip(counts) {
        *c = sum;
        sum += n;
    }
    for i in 0..tt.len() {
        let uc = (tt[i] & 0xff) as usize;
        let at = cf[uc] as usize;
        tt[at] |= (i as u32) << 8;
        cf[uc] += 1;
    }
    Ok(Step::Block { orig })
}

/// Streams the decoded bytes of a headerless bzip2 stream.
pub struct HeaderlessBzip2<R> {
    src: R,
    dialect: Dialect,
    input: Vec<u8>,
    /// Bit position in `input` of the next block.
    bitpos: u64,
    eof: bool,
    done: bool,
    tt: Vec<u32>,
    t_pos: u32,
    left: usize,
    last: Option<u8>,
    run: u8,
    rep: (u8, u8),
}

impl<R> std::fmt::Debug for HeaderlessBzip2<R> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("HeaderlessBzip2").finish_non_exhaustive()
    }
}

impl<R: Read> HeaderlessBzip2<R> {
    pub fn new(src: R, dialect: Dialect) -> Self {
        Self {
            src,
            dialect,
            input: Vec::new(),
            bitpos: 0,
            eof: false,
            done: false,
            tt: Vec::new(),
            t_pos: 0,
            left: 0,
            last: None,
            run: 0,
            rep: (0, 0),
        }
    }

    fn more_input(&mut self) -> io::Result<()> {
        let used = usize::try_from(self.bitpos / 8).unwrap_or(0);
        self.input.drain(..used);
        self.bitpos -= used as u64 * 8;
        let want = self.input.len().max(64 << 10);
        let at = self.input.len();
        self.input.resize(at + want, 0);
        let mut filled = at;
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

    /// Starts the next block; false at the end of the stream.
    fn next_block(&mut self) -> io::Result<bool> {
        loop {
            let mut bits = Bits {
                data: &self.input,
                pos: self.bitpos,
            };
            match read_block(&mut bits, &mut self.tt, self.dialect)? {
                Step::End => {
                    self.done = true;
                    return Ok(false);
                }
                Step::Block { orig } => {
                    self.bitpos = bits.pos;
                    self.t_pos = self.tt[orig] >> 8;
                    self.left = self.tt.len();
                    self.last = None;
                    self.run = 0;
                    return Ok(true);
                }
                Step::NeedInput => {
                    if self.eof {
                        return Err(corrupt("truncated stream"));
                    }
                    self.more_input()?;
                }
            }
        }
    }
}

impl<R: Read> Read for HeaderlessBzip2<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let mut n = 0;
        while n < buf.len() {
            if self.rep.1 > 0 {
                let k = usize::from(self.rep.1).min(buf.len() - n);
                buf[n..n + k].fill(self.rep.0);
                n += k;
                self.rep.1 -= k as u8;
                continue;
            }
            if self.left == 0 {
                if n > 0 || self.done || !self.next_block()? {
                    break;
                }
                continue;
            }
            let entry = *self
                .tt
                .get(self.t_pos as usize)
                .ok_or_else(|| corrupt("bad block"))?;
            let ch = entry as u8;
            self.t_pos = entry >> 8;
            self.left -= 1;
            if self.run == 4 {
                self.rep = (self.last.unwrap_or(0), ch);
                self.run = 0;
                self.last = None;
                continue;
            }
            if self.last == Some(ch) {
                self.run += 1;
            } else {
                self.run = 1;
                self.last = Some(ch);
            }
            buf[n] = ch;
            n += 1;
        }
        Ok(n)
    }
}

#[cfg(test)]
mod tests {
    use std::io::{Read, Write};

    use super::{Dialect, HeaderlessBzip2};

    fn bit(data: &[u8], pos: usize) -> u8 {
        (data[pos / 8] >> (7 - pos % 8)) & 1
    }

    /// Rewrites a standard bzip2 stream into a dialect: drops `BZh9`, turns each block's
    /// magic + CRC + randomised bit into the dialect's block marker and the end trailer into
    /// its end marker.
    fn to_dialect(bz: &[u8], dialect: Dialect) -> Vec<u8> {
        const BLOCK: u64 = 0x3141_5926_5359;
        const END: u64 = 0x1772_4538_5090;
        let (block, end_mark, width) = dialect.markers();
        let total = bz.len() * 8;
        let mut marks = Vec::new();
        let mut w = 0u64;
        for pos in 32..total {
            w = ((w << 1) | u64::from(bit(bz, pos))) & 0xffff_ffff_ffff;
            if pos >= 32 + 47 && (w == BLOCK || w == END) {
                marks.push((pos + 1 - 48, w == END));
            }
        }
        let mut out = Vec::new();
        let (mut acc, mut n) = (0u8, 0);
        let mut put = |b: u8, out: &mut Vec<u8>| {
            acc = (acc << 1) | b;
            n += 1;
            if n == 8 {
                out.push(acc);
                (acc, n) = (0, 0);
            }
        };
        for (i, &(at, end)) in marks.iter().enumerate() {
            let sig = if end { end_mark } else { block };
            for k in (0..width).rev() {
                put(((sig >> k) & 1) as u8, &mut out);
            }
            if end {
                break;
            }
            let next = marks[i + 1].0;
            for pos in at + 48 + 32 + 1..next {
                put(bit(bz, pos), &mut out);
            }
        }
        for _ in 0..7 {
            put(0, &mut out);
        }
        out
    }

    #[test]
    fn decodes_multi_block_streams() {
        let mut x = 0x9e37_79b9_7f4a_7c15u64;
        let mut data = Vec::new();
        while data.len() < 2_100_000 {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            match x % 4 {
                0 => data.extend_from_slice(b"the quick brown fox "),
                1 => data.extend(std::iter::repeat_n(
                    (x >> 8) as u8,
                    (x >> 16) as usize % 300,
                )),
                _ => data.push((x >> 24) as u8),
            }
        }
        let mut enc = bzip2::write::BzEncoder::new(Vec::new(), bzip2::Compression::best());
        enc.write_all(&data).unwrap();
        let bz = enc.finish().unwrap();
        for dialect in [Dialect::Nsis, Dialect::Alz] {
            let stream = to_dialect(&bz, dialect);
            let mut out = Vec::new();
            HeaderlessBzip2::new(&stream[..], dialect)
                .read_to_end(&mut out)
                .unwrap();
            assert!(out == data, "{dialect:?}");
            // Truncated input fails instead of ending early.
            let mut out = Vec::new();
            assert!(
                HeaderlessBzip2::new(&stream[..stream.len() / 2], dialect)
                    .read_to_end(&mut out)
                    .is_err()
            );
            // The other dialect's markers are refused.
            let other = if dialect == Dialect::Nsis {
                Dialect::Alz
            } else {
                Dialect::Nsis
            };
            assert!(
                HeaderlessBzip2::new(&stream[..], other)
                    .read_to_end(&mut Vec::new())
                    .is_err()
            );
        }
    }
}
