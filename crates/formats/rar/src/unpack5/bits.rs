//! MSB-first bit reading and canonical Huffman decoding for RAR5 blocks.

use super::{Corrupt, corrupt};

/// MSB-first reader over one block. Reads past the end yield zero bits; callers compare
/// [`BitReader::consumed`] with the block's bit length to detect overruns.
pub(super) struct BitReader<'a> {
    data: &'a [u8],
    /// Next byte to load.
    pos: usize,
    /// Pending bits, left-aligned; bits below `count` are zero or already-loaded duplicates.
    buf: u64,
    count: u32,
}

impl<'a> BitReader<'a> {
    pub(super) fn new(data: &'a [u8]) -> Self {
        Self {
            data,
            pos: 0,
            buf: 0,
            count: 0,
        }
    }

    /// Bits consumed so far.
    pub(super) fn consumed(&self) -> u64 {
        self.pos as u64 * 8 - u64::from(self.count)
    }

    /// Tops the buffer up to at least 56 bits.
    #[inline(always)]
    pub(super) fn refill(&mut self) {
        if let Some(bytes) = self.data.get(self.pos..self.pos + 8) {
            let word = u64::from_be_bytes(bytes.try_into().expect("eight bytes"));
            self.buf |= word >> self.count;
            let added = (63 - self.count) >> 3;
            self.pos += added as usize;
            self.count += added << 3;
        } else {
            self.refill_tail();
        }
    }

    #[cold]
    fn refill_tail(&mut self) {
        while self.count <= 56 {
            let byte = self.data.get(self.pos).copied().unwrap_or(0);
            self.buf |= u64::from(byte) << (56 - self.count);
            self.pos += 1;
            self.count += 8;
        }
    }

    /// The next `n` (1..=32) bits, right-aligned; needs `count >= n`.
    #[inline(always)]
    pub(super) fn peek(&self, n: u32) -> u32 {
        (self.buf >> (64 - n)) as u32
    }

    #[inline(always)]
    pub(super) fn skip(&mut self, n: u32) {
        self.buf <<= n;
        self.count -= n;
    }

    /// Reads `n` (0..=32) bits after refilling.
    #[inline(always)]
    pub(super) fn read(&mut self, n: u32) -> u32 {
        if n == 0 {
            return 0;
        }
        self.refill();
        let v = self.peek(n);
        self.skip(n);
        v
    }

    /// Reads `n` bits without refilling; needs `count >= n` (and `n >= 1`).
    #[inline(always)]
    pub(super) fn read_fast(&mut self, n: u32) -> u32 {
        let v = self.peek(n);
        self.skip(n);
        v
    }

    /// Reads `n` (1..=56) bits without refilling; needs `count >= n`.
    #[inline(always)]
    pub(super) fn read_wide(&mut self, n: u32) -> u64 {
        let v = self.buf >> (64 - n);
        self.skip(n);
        v
    }
}

/// Bits resolved by one table lookup.
const QUICK: u32 = 10;

/// A canonical Huffman code with code lengths up to 15.
pub(super) struct Huffman {
    /// Indexed by the next `QUICK` bits: `len << 12 | symbol`, or 0 for longer codes.
    quick: Box<[u16; 1 << QUICK]>,
    /// Left-aligned (16-bit) exclusive upper bound of the codes of each length.
    limit: [u32; 16],
    /// Left-aligned first code of each length.
    first: [u32; 16],
    /// Index into `symbols` of each length's first code.
    start: [u16; 16],
    symbols: Vec<u16>,
    max_len: u32,
}

impl Huffman {
    pub(super) fn new() -> Self {
        Self {
            quick: Box::new([0; 1 << QUICK]),
            limit: [0; 16],
            first: [0; 16],
            start: [0; 16],
            symbols: Vec::new(),
            max_len: 0,
        }
    }

    /// Rebuilds the code from `lengths` (each 0..=15).
    pub(super) fn build(&mut self, lengths: &[u8]) -> Result<(), Corrupt> {
        let mut counts = [0u32; 16];
        for &l in lengths {
            *counts.get_mut(usize::from(l)).ok_or_else(corrupt)? += 1;
        }
        counts[0] = 0;
        let mut code = 0u32;
        let mut index = 0u32;
        self.max_len = 0;
        for len in 1..16 {
            code <<= 1;
            self.first[len] = code << (16 - len);
            self.start[len] = index as u16;
            code += counts[len];
            index += counts[len];
            if code > 1 << len {
                return Err(corrupt());
            }
            self.limit[len] = code << (16 - len);
            if counts[len] > 0 {
                self.max_len = len as u32;
            }
        }
        self.symbols.clear();
        self.symbols.resize(index as usize, 0);
        let mut next = self.start;
        for (sym, &l) in lengths.iter().enumerate() {
            if l > 0 {
                let slot = &mut next[usize::from(l)];
                self.symbols[usize::from(*slot)] = sym as u16;
                *slot += 1;
            }
        }
        self.quick.fill(0);
        let mut next_code = self.first;
        for (sym, &l) in lengths.iter().enumerate() {
            let len = u32::from(l);
            if len == 0 {
                continue;
            }
            let code = next_code[len as usize];
            next_code[len as usize] += 1 << (16 - len);
            if len > QUICK {
                continue;
            }
            let from = (code >> (16 - QUICK)) as usize;
            let span = 1usize << (QUICK - len);
            self.quick[from..from + span].fill(((len as u16) << 12) | sym as u16);
        }
        Ok(())
    }

    pub(super) fn is_empty(&self) -> bool {
        self.max_len == 0
    }

    /// Decodes one symbol; needs at least 15 buffered bits.
    #[inline(always)]
    pub(super) fn decode(&self, bits: &mut BitReader) -> Result<u16, Corrupt> {
        let entry = self.quick[bits.peek(QUICK) as usize];
        if entry != 0 {
            bits.skip(u32::from(entry >> 12));
            return Ok(entry & 0xfff);
        }
        self.decode_long(bits)
    }

    #[cold]
    fn decode_long(&self, bits: &mut BitReader) -> Result<u16, Corrupt> {
        let look = bits.peek(16);
        for len in QUICK + 1..=self.max_len {
            let l = len as usize;
            if look < self.limit[l] {
                let offset = (look - self.first[l]) >> (16 - len);
                let sym = self
                    .symbols
                    .get(usize::from(self.start[l]) + offset as usize);
                bits.skip(len);
                return sym.copied().ok_or_else(corrupt);
            }
        }
        Err(corrupt())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_msb_first() {
        let data = [0xB4, 0xE1, 0x12, 0x34];
        let mut r = BitReader::new(&data);
        assert_eq!(r.read(4), 0b1011);
        assert_eq!(r.read(4), 0b0100);
        assert_eq!(r.read(3), 0b111);
        assert_eq!(r.read(9), 0b0_0001_0001);
        assert_eq!(r.consumed(), 20);
        r.refill();
        assert_eq!(r.read_wide(36), 0x2_3400_0000);
    }

    #[test]
    fn decodes_short_and_long_codes() {
        // Symbol 0 has a 1-bit code, 1..=12 share the rest with up to 12-bit codes.
        let mut lengths = vec![1u8, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 12];
        let mut h = Huffman::new();
        h.build(&lengths).unwrap();
        // Codes: 0, 10, 110, ..., 111111111110, 111111111111.
        let data = [0b0101_1011, 0b1011_1111, 0b1111_1111, 0b1111_1000];
        let mut r = BitReader::new(&data);
        let mut got = Vec::new();
        for _ in 0..5 {
            r.refill();
            got.push(h.decode(&mut r).unwrap());
        }
        assert_eq!(got, [0, 1, 2, 3, 12]);
        lengths[0] = 0;
        lengths.push(1);
        lengths.push(1);
        assert!(h.build(&lengths).is_err());
    }
}
