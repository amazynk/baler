//! Canonical Huffman decoding (codes assigned in symbol order within each length, shorter
//! codes first) for MSB-first bit streams: LHA, ARJ, ACE, ZOO and friends all use it.

use baler_core::{Error, Result};

use crate::bits::MsbBits;

const FAST_BITS: u32 = 10;
const MAX_LEN: usize = 24;

/// A decoding table built from per-symbol code lengths (0 = unused).
#[derive(Debug, Clone)]
pub struct Huffman {
    /// `(symbol, length)` for every `FAST_BITS`-bit prefix; length 0 means "longer code".
    fast: Vec<(u16, u8)>,
    /// For lengths 1..=max: first canonical code, and index of its symbol in `sorted`.
    first: [u32; MAX_LEN + 1],
    start: [u32; MAX_LEN + 1],
    count: [u32; MAX_LEN + 1],
    sorted: Vec<u16>,
    max_len: u32,
    /// A one-symbol code that consumes no bits.
    single: Option<u16>,
}

impl Huffman {
    /// A table that always yields `symbol` without reading any bits.
    #[must_use]
    pub fn single(symbol: u16) -> Self {
        Self {
            fast: Vec::new(),
            first: [0; MAX_LEN + 1],
            start: [0; MAX_LEN + 1],
            count: [0; MAX_LEN + 1],
            sorted: Vec::new(),
            max_len: 0,
            single: Some(symbol),
        }
    }

    /// Builds a table; over-subscribed codes are rejected, incomplete ones accepted (unused
    /// codes fail when met). A table with exactly one used symbol decodes it from a 1-bit
    /// code, as the LHA family transmits such tables.
    pub fn new(lengths: &[u8], format: &'static str) -> Result<Self> {
        let mut count = [0u32; MAX_LEN + 1];
        for &l in lengths {
            if usize::from(l) > MAX_LEN {
                return Err(Error::corrupt(format, "Huffman code too long"));
            }
            count[usize::from(l)] += 1;
        }
        count[0] = 0;
        let max_len = (1..=MAX_LEN).rev().find(|&l| count[l] > 0).unwrap_or(0) as u32;
        if max_len == 0 {
            return Err(Error::corrupt(format, "empty Huffman table"));
        }
        // Kraft check.
        let mut left: i64 = 1;
        for &c in &count[1..=MAX_LEN] {
            left = (left << 1) - i64::from(c);
            if left < 0 {
                return Err(Error::corrupt(format, "over-subscribed Huffman table"));
            }
        }
        let mut first = [0u32; MAX_LEN + 1];
        let mut start = [0u32; MAX_LEN + 1];
        let mut code = 0u32;
        let mut index = 0u32;
        for len in 1..=MAX_LEN {
            first[len] = code;
            start[len] = index;
            code = (code + count[len]) << 1;
            index += count[len];
        }
        let mut sorted = vec![0u16; index as usize];
        let mut next = start;
        for (sym, &l) in lengths.iter().enumerate() {
            if l > 0 {
                sorted[next[usize::from(l)] as usize] = sym as u16;
                next[usize::from(l)] += 1;
            }
        }
        let mut fast = vec![(0u16, 0u8); 1 << FAST_BITS];
        for len in 1..=(max_len.min(FAST_BITS) as usize) {
            for i in 0..count[len] {
                let code = first[len] + i;
                let sym = sorted[(start[len] + i) as usize];
                let shift = FAST_BITS - len as u32;
                let base = (code << shift) as usize;
                for slot in &mut fast[base..base + (1 << shift)] {
                    *slot = (sym, len as u8);
                }
            }
        }
        Ok(Self {
            fast,
            first,
            start,
            count,
            sorted,
            max_len,
            single: None,
        })
    }

    #[inline]
    pub fn decode(&self, bits: &mut MsbBits<'_>, format: &'static str) -> Result<u16> {
        if let Some(sym) = self.single {
            return Ok(sym);
        }
        let (sym, len) = self.fast[bits.peek(FAST_BITS) as usize];
        if len > 0 {
            bits.skip(u32::from(len));
            return Ok(sym);
        }
        let window = bits.peek(self.max_len);
        for len in (FAST_BITS + 1)..=self.max_len {
            let code = window >> (self.max_len - len);
            let l = len as usize;
            let offset = code.wrapping_sub(self.first[l]);
            if code >= self.first[l] && offset < self.count[l] {
                bits.skip(len);
                return Ok(self.sorted[(self.start[l] + offset) as usize]);
            }
        }
        Err(Error::corrupt(format, "invalid Huffman code"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn canonical() {
        // a=1 bit "0", b=2 bits "10", c,d=3 bits "110","111"
        let h = Huffman::new(&[1, 2, 3, 3], "t").unwrap();
        let mut bits = MsbBits::new(&[0b0101_1011, 0b1000_0000]);
        let got: Vec<u16> = (0..5).map(|_| h.decode(&mut bits, "t").unwrap()).collect();
        assert_eq!(got, [0, 1, 2, 3, 0]);
        assert!(Huffman::new(&[1, 1, 1], "t").is_err());
    }

    #[test]
    fn long_codes() {
        let mut lens = vec![0u8; 20];
        for (i, l) in lens.iter_mut().enumerate() {
            *l = (i + 1).min(19) as u8;
        }
        let h = Huffman::new(&lens, "t").unwrap();
        // Symbol 14 has code 1111_1111_1111_110 (15 bits).
        let mut bits = MsbBits::new(&[0xff, 0xfc]);
        assert_eq!(h.decode(&mut bits, "t").unwrap(), 14);
    }
}
