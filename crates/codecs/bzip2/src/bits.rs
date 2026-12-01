//! MSB-first bit helpers for cutting and re-wrapping bzip2 blocks.

/// Reads `n <= 32` bits starting at bit `pos` of `data`; bits past the end read as zero.
pub(crate) fn read_bits(data: &[u8], pos: u64, n: u32) -> u32 {
    if n == 0 {
        return 0;
    }
    let first = (pos / 8) as usize;
    let mut v = 0u64;
    for i in 0..5 {
        v = (v << 8) | u64::from(data.get(first + i).copied().unwrap_or(0));
    }
    let shift = 40 - (pos % 8) as u32 - n;
    ((v >> shift) & ((1 << n) - 1)) as u32
}

#[derive(Debug)]
pub(crate) struct BitWriter {
    out: Vec<u8>,
    acc: u64,
    /// Pending bits in `acc`, always fewer than 8 between calls.
    n: u32,
}

impl BitWriter {
    pub(crate) fn with_capacity(bytes: usize) -> Self {
        Self {
            out: Vec::with_capacity(bytes),
            acc: 0,
            n: 0,
        }
    }

    pub(crate) fn put(&mut self, v: u32, bits: u32) {
        if bits == 0 {
            return;
        }
        self.acc = (self.acc << bits) | u64::from(v & (u32::MAX >> (32 - bits)));
        self.n += bits;
        while self.n >= 8 {
            self.n -= 8;
            self.out.push((self.acc >> self.n) as u8);
        }
    }

    pub(crate) fn put_bytes(&mut self, bytes: &[u8]) {
        if self.n == 0 {
            self.out.extend_from_slice(bytes);
        } else {
            for &b in bytes {
                self.put(u32::from(b), 8);
            }
        }
    }

    /// Appends `bits` bits of `data` starting at bit `off`.
    pub(crate) fn append(&mut self, data: &[u8], off: u64, bits: u64) {
        let whole = bits / 8;
        let first = (off / 8) as usize;
        let shift = (off % 8) as u32;
        if self.n == 0 && shift == 0 {
            self.out
                .extend_from_slice(&data[first..first + whole as usize]);
        } else if self.n == 0 {
            let src = &data[first..];
            self.out.extend(
                src.windows(2)
                    .take(whole as usize)
                    .map(|w| (w[0] << shift) | (w[1] >> (8 - shift))),
            );
        } else {
            for i in 0..whole {
                self.put(read_bits(data, off + i * 8, 8), 8);
            }
        }
        let rest = (bits % 8) as u32;
        self.put(read_bits(data, off + whole * 8, rest), rest);
    }

    /// The bytes written so far, the last one zero-padded.
    pub(crate) fn snapshot(&self) -> Vec<u8> {
        let mut v = self.out.clone();
        if self.n > 0 {
            v.push((self.acc << (8 - self.n)) as u8);
        }
        v
    }

    pub(crate) fn finish(mut self) -> Vec<u8> {
        if self.n > 0 {
            self.out.push((self.acc << (8 - self.n)) as u8);
        }
        self.out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn append_matches_bitwise_copy() {
        let data: Vec<u8> = (0..40u8).map(|i| i.wrapping_mul(37) ^ 0x5a).collect();
        for pre in 0..9 {
            for off in 0..17 {
                for bits in [0, 1, 7, 8, 9, 63, 100, 200] {
                    let mut w = BitWriter::with_capacity(64);
                    w.put(0b1_0110_1101, pre);
                    w.append(&data, off, bits);
                    let fast = w.finish();
                    let mut slow = BitWriter::with_capacity(64);
                    slow.put(0b1_0110_1101, pre);
                    for i in 0..bits {
                        slow.put(read_bits(&data, off + i, 1), 1);
                    }
                    assert_eq!(fast, slow.finish(), "pre {pre} off {off} bits {bits}");
                }
            }
        }
    }
}
