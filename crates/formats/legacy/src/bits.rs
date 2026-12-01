//! Bit readers over in-memory buffers. Reading past the end yields zero bits (the
//! convention of most legacy decoders) and sets an overrun flag the caller checks.

/// Most-significant-bit-first reader (LHA, ARJ, ACE, ...).
#[derive(Debug, Clone)]
pub struct MsbBits<'a> {
    data: &'a [u8],
    pos: usize,
    buf: u64,
    count: u32,
    /// Zero bits handed out after the end of the data.
    padding: u64,
}

impl<'a> MsbBits<'a> {
    #[must_use]
    pub fn new(data: &'a [u8]) -> Self {
        Self {
            data,
            pos: 0,
            buf: 0,
            count: 0,
            padding: 0,
        }
    }

    fn refill(&mut self) {
        while self.count <= 56 {
            let byte = if let Some(&b) = self.data.get(self.pos) {
                self.pos += 1;
                b
            } else {
                self.padding += 8;
                0
            };
            self.buf |= u64::from(byte) << (56 - self.count);
            self.count += 8;
        }
    }

    /// The next `n` (at most 32) bits without consuming them.
    #[inline]
    pub fn peek(&mut self, n: u32) -> u32 {
        debug_assert!(n <= 32);
        if n == 0 {
            return 0;
        }
        if self.count < n {
            self.refill();
        }
        (self.buf >> (64 - n)) as u32
    }

    #[inline]
    pub fn skip(&mut self, n: u32) {
        if self.count < n {
            self.refill();
        }
        self.buf <<= n;
        self.count -= n;
    }

    #[inline]
    pub fn bits(&mut self, n: u32) -> u32 {
        let v = self.peek(n);
        self.skip(n);
        v
    }

    #[inline]
    pub fn bit(&mut self) -> bool {
        self.bits(1) == 1
    }

    /// True once more bits were consumed than the data holds.
    #[must_use]
    pub fn overran(&self) -> bool {
        self.padding > u64::from(self.count)
    }

    /// Bytes of input consumed so far (rounded up to whole bytes).
    #[must_use]
    pub fn byte_pos(&self) -> usize {
        self.pos - (self.count / 8) as usize
    }

    /// Drops bits up to the next byte boundary.
    pub fn align(&mut self) {
        let drop = self.count % 8;
        self.skip(drop);
    }
}

/// Least-significant-bit-first reader (ZOO LZW, DEFLATE-like streams).
#[derive(Debug, Clone)]
pub struct LsbBits<'a> {
    data: &'a [u8],
    pos: usize,
    buf: u64,
    count: u32,
    padding: u64,
}

impl<'a> LsbBits<'a> {
    #[must_use]
    pub fn new(data: &'a [u8]) -> Self {
        Self {
            data,
            pos: 0,
            buf: 0,
            count: 0,
            padding: 0,
        }
    }

    fn refill(&mut self) {
        while self.count <= 56 {
            let byte = if let Some(&b) = self.data.get(self.pos) {
                self.pos += 1;
                b
            } else {
                self.padding += 8;
                0
            };
            self.buf |= u64::from(byte) << self.count;
            self.count += 8;
        }
    }

    #[inline]
    pub fn peek(&mut self, n: u32) -> u32 {
        debug_assert!(n <= 32);
        if self.count < n {
            self.refill();
        }
        (self.buf & ((1u64 << n) - 1)) as u32
    }

    #[inline]
    pub fn skip(&mut self, n: u32) {
        if self.count < n {
            self.refill();
        }
        self.buf >>= n;
        self.count -= n;
    }

    #[inline]
    pub fn bits(&mut self, n: u32) -> u32 {
        let v = self.peek(n);
        self.skip(n);
        v
    }

    #[must_use]
    pub fn overran(&self) -> bool {
        self.padding > u64::from(self.count)
    }

    /// True when every input byte has been consumed and no buffered bits remain.
    #[must_use]
    pub fn exhausted(&self) -> bool {
        self.pos >= self.data.len() && self.count <= self.padding as u32
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn msb() {
        let mut b = MsbBits::new(&[0b1010_0000, 0xff]);
        assert_eq!(b.bits(3), 0b101);
        assert_eq!(b.bits(5), 0);
        assert_eq!(b.bits(8), 0xff);
        assert!(!b.overran());
        assert_eq!(b.bits(1), 0);
        assert!(b.overran());
    }

    #[test]
    fn lsb() {
        let mut b = LsbBits::new(&[0b0000_0101, 0xff]);
        assert_eq!(b.bits(3), 0b101);
        assert_eq!(b.bits(5), 0);
        assert_eq!(b.bits(8), 0xff);
        assert!(!b.overran());
        assert!(b.exhausted());
    }
}
