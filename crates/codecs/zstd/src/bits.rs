//! Bit streams. Entropy-coded zstd streams are written forwards (LSB first) and read
//! backwards from a 1-bit end marker; table headers are read forwards.

use crate::{Error, corrupt};

/// Reads a backward bitstream from its end towards its start.
#[derive(Debug)]
pub(crate) struct BackwardReader<'a> {
    src: &'a [u8],
    /// Start of the 8-byte window loaded into `container`.
    pos: usize,
    container: u64,
    consumed: u32,
}

impl<'a> BackwardReader<'a> {
    pub(crate) fn new(src: &'a [u8]) -> Result<Self, Error> {
        let last = *src.last().ok_or_else(|| corrupt("empty bitstream"))?;
        if last == 0 {
            return Err(corrupt("bitstream without end marker"));
        }
        let marker = 8 - last.ilog2();
        let mut r = if src.len() >= 8 {
            let pos = src.len() - 8;
            Self {
                src,
                pos,
                container: read64(src, pos),
                consumed: 0,
            }
        } else {
            let container = src
                .iter()
                .enumerate()
                .fold(0u64, |c, (i, &b)| c | u64::from(b) << (8 * i));
            Self {
                src,
                pos: 0,
                container,
                consumed: (8 - src.len() as u32) * 8,
            }
        };
        r.consumed += marker;
        Ok(r)
    }

    /// Next `n` bits (n <= 56) without consuming them.
    #[inline(always)]
    pub(crate) fn peek(&self, n: u32) -> u64 {
        (self.container << (self.consumed & 63)) >> 1 >> (63 - n)
    }

    #[inline(always)]
    pub(crate) fn skip(&mut self, n: u32) {
        self.consumed += n;
    }

    #[inline(always)]
    pub(crate) fn read(&mut self, n: u32) -> u64 {
        let v = self.peek(n);
        self.consumed += n;
        v
    }

    /// Refills so at least 57 bits are available, unless the stream start is near.
    ///
    /// Callers never consume more than 57 bits between reloads (table limits guarantee it,
    /// whatever the input), so far from the start no overflow checks are needed.
    #[inline(always)]
    pub(crate) fn reload(&mut self) {
        if self.pos >= 16 {
            self.pos -= (self.consumed >> 3) as usize;
            self.consumed &= 7;
            self.container = read64(self.src, self.pos);
        } else {
            // By value, not `&mut self`: the reader never has its address taken, so it can
            // live in registers in hot loops.
            (self.pos, self.consumed, self.container) =
                reload_slow(self.src, self.pos, self.consumed, self.container);
        }
    }

    /// The reader as `(pos, bits)` for sentinel-style decoding: `bits` holds the unread
    /// bits of the 8 bytes at `pos` left-aligned, followed by a marker 1 whose trailing-zero
    /// count is the number of bits consumed. `None` unless a full window is loaded.
    pub(crate) fn to_sentinel(&self) -> Option<(usize, u64)> {
        (self.src.len() >= 8 && self.consumed <= 8).then(|| {
            let window = read64(self.src, self.pos);
            (self.pos, (window | 1) << self.consumed)
        })
    }

    /// Resumes from a sentinel-style `(pos, bits)` state over the same stream.
    pub(crate) fn from_sentinel(src: &'a [u8], pos: usize, bits: u64) -> Self {
        Self {
            src,
            pos,
            container: read64(src, pos),
            consumed: bits.trailing_zeros(),
        }
    }

    /// Read past the start: the stream was corrupt or mis-sized.
    pub(crate) fn overflowed(&self) -> bool {
        self.consumed > 64
    }

    /// Every bit consumed, exactly.
    pub(crate) fn finished(&self) -> bool {
        self.pos == 0 && self.consumed == 64
    }
}

#[cold]
fn reload_slow(src: &[u8], mut pos: usize, mut consumed: u32, container: u64) -> (usize, u32, u64) {
    if consumed > 64 {
        return (pos, consumed, container);
    }
    let mut bytes = (consumed >> 3) as usize;
    if pos < 8 {
        if pos == 0 {
            return (pos, consumed, container);
        }
        bytes = bytes.min(pos);
    }
    pos -= bytes;
    consumed -= bytes as u32 * 8;
    (pos, consumed, read64(src, pos))
}

#[inline(always)]
fn read64(src: &[u8], pos: usize) -> u64 {
    u64::from_le_bytes(src[pos..pos + 8].try_into().expect("8 bytes"))
}

/// Reads LSB-first bits forwards (table descriptions).
#[derive(Debug)]
pub(crate) struct ForwardReader<'a> {
    src: &'a [u8],
    bit: usize,
}

impl<'a> ForwardReader<'a> {
    pub(crate) fn new(src: &'a [u8]) -> Self {
        Self { src, bit: 0 }
    }

    /// Next `n` bits (n <= 32); bytes past the end read as zero.
    pub(crate) fn peek(&self, n: u32) -> u32 {
        let byte = self.bit / 8;
        let mut window = [0u8; 8];
        let avail = self.src.len().saturating_sub(byte).min(8);
        window[..avail].copy_from_slice(&self.src[byte..byte + avail]);
        let v = u64::from_le_bytes(window) >> (self.bit % 8);
        (v & ((1u64 << n) - 1)) as u32
    }

    pub(crate) fn skip(&mut self, n: u32) {
        self.bit += n as usize;
    }

    pub(crate) fn bytes_consumed(&self) -> usize {
        self.bit.div_ceil(8)
    }

    pub(crate) fn overrun(&self) -> bool {
        self.bytes_consumed() > self.src.len()
    }
}

/// `(1 << n) - 1` for `n` in `0..=32`, by table: cheaper than a variable shift.
#[inline(always)]
pub(crate) fn low_mask(n: u32) -> u32 {
    const MASKS: [u32; 64] = {
        let mut m = [0u32; 64];
        let mut i = 0;
        while i < 32 {
            m[i] = (1u32 << i) - 1;
            i += 1;
        }
        let mut j = 32;
        while j < 64 {
            m[j] = u32::MAX;
            j += 1;
        }
        m
    };
    MASKS[(n & 63) as usize]
}

/// Writes LSB-first bits forwards. Flushes store a whole word and advance by the complete
/// bytes, so the hot path has no per-byte work.
#[derive(Debug, Default)]
pub(crate) struct BitWriter {
    buf: Vec<u8>,
    pos: usize,
    container: u64,
    bits: u32,
}

impl BitWriter {
    pub(crate) fn with_capacity(n: usize) -> Self {
        Self {
            buf: vec![0; n.max(16)],
            pos: 0,
            container: 0,
            bits: 0,
        }
    }

    /// Appends the low `n` bits of `value` (n <= 32).
    #[inline(always)]
    pub(crate) fn add(&mut self, value: u64, n: u32) {
        if self.bits + n > 64 {
            self.flush();
        }
        self.push(value, n);
    }

    /// Appends without checking for room: callers flush often enough that at most 64 bits
    /// are ever pending.
    #[inline(always)]
    pub(crate) fn push(&mut self, value: u64, n: u32) {
        debug_assert!(self.bits + n <= 64);
        self.container |= (value & ((1u64 << n) - 1)) << (self.bits & 63);
        self.bits += n;
    }

    /// Moves whole bytes out of the container.
    #[inline(always)]
    pub(crate) fn flush(&mut self) {
        if self.pos + 8 > self.buf.len() {
            self.grow();
        }
        self.buf[self.pos..self.pos + 8].copy_from_slice(&self.container.to_le_bytes());
        let bytes = self.bits >> 3;
        self.pos += bytes as usize;
        self.container = self.container.checked_shr(bytes * 8).unwrap_or(0);
        self.bits &= 7;
    }

    #[cold]
    fn grow(&mut self) {
        let len = (self.buf.len() * 2).max(64);
        self.buf.resize(len, 0);
    }

    /// Flushes everything, padding the final partial byte with zeros.
    pub(crate) fn finish(mut self) -> Vec<u8> {
        self.flush();
        if self.bits > 0 {
            self.pos += 1;
        }
        self.buf.truncate(self.pos);
        self.buf
    }

    /// Adds the 1-bit end marker backward readers look for, then finishes.
    pub(crate) fn finish_marked(mut self) -> Vec<u8> {
        self.add(1, 1);
        self.finish()
    }
}

/// Bytes of block scratch: a compressed block body (literals and sequences) always fits.
pub(crate) const SCRATCH: usize = 1 << 20;

/// Per-thread output buffer for one block body, with room for an 8-byte store at any
/// in-range position.
pub(crate) type Scratch = [u8; SCRATCH + 16];

pub(crate) fn new_scratch() -> Box<Scratch> {
    vec![0; SCRATCH + 16]
        .into_boxed_slice()
        .try_into()
        .expect("scratch size")
}

/// [`BitWriter`] for hot paths, writing into a [`Scratch`]. Store positions are masked to
/// the scratch size, so flushes carry no bounds checks; callers keep at most 63 bits pending
/// and stay within [`SCRATCH`] (checked when finishing).
#[derive(Debug)]
pub(crate) struct FastWriter<'a> {
    buf: &'a mut Scratch,
    pos: usize,
    container: u64,
    bits: u32,
}

impl<'a> FastWriter<'a> {
    pub(crate) fn new(buf: &'a mut Scratch, pos: usize) -> Self {
        Self {
            buf,
            pos,
            container: 0,
            bits: 0,
        }
    }

    /// Appends a value known to fit in `n` bits.
    #[inline(always)]
    pub(crate) fn push_exact(&mut self, value: u64, n: u32) {
        debug_assert!(self.bits + n <= 63 && value >> n == 0);
        self.container |= value << (self.bits & 63);
        self.bits += n;
    }

    /// Appends the low `n` bits of `value` (n <= 32), flushing first if needed.
    #[inline(always)]
    pub(crate) fn add(&mut self, value: u64, n: u32) {
        if self.bits + n > 63 {
            self.flush();
        }
        self.push_exact(value & u64::from(low_mask(n)), n);
    }

    #[inline(always)]
    pub(crate) fn pending(&self) -> u32 {
        self.bits
    }

    /// Moves whole bytes out of the container.
    #[inline(always)]
    pub(crate) fn flush(&mut self) {
        debug_assert!(self.bits <= 63 && self.pos < SCRATCH);
        let at = self.pos & (SCRATCH - 1);
        *self.buf[at..].first_chunk_mut().expect("8 bytes") = self.container.to_le_bytes();
        self.pos += (self.bits >> 3) as usize;
        self.container >>= self.bits & 0x38;
        self.bits &= 7;
    }

    /// Adds the 1-bit end marker backward readers look for and flushes; returns the end
    /// position.
    pub(crate) fn finish_marked(mut self) -> usize {
        self.add(1, 1);
        self.flush();
        if self.bits > 0 {
            self.pos += 1;
        }
        assert!(self.pos <= SCRATCH, "block scratch overflow");
        self.pos
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn backward_round_trip() {
        for count in [1usize, 3, 10, 200] {
            let mut w = BitWriter::default();
            let values: Vec<(u64, u32)> = (0..count)
                .map(|i| ((i * 7919) as u64 % 1000, 10 + (i % 3) as u32))
                .collect();
            for &(v, n) in &values {
                w.add(v, n);
            }
            let bytes = w.finish_marked();
            let mut r = BackwardReader::new(&bytes).unwrap();
            for &(v, n) in values.iter().rev() {
                r.reload();
                assert_eq!(r.read(n), v);
            }
            assert!(r.finished(), "count {count}");
        }
    }

    #[test]
    fn forward_round_trip() {
        let mut w = BitWriter::default();
        for i in 0..50u64 {
            w.add(i, 6);
        }
        let bytes = w.finish();
        let mut r = ForwardReader::new(&bytes);
        for i in 0..50 {
            assert_eq!(r.peek(6), i);
            r.skip(6);
        }
        assert_eq!(r.bytes_consumed(), bytes.len());
    }
}
