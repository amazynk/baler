//! LZFSE blocks (`bvx1`, `bvx2`): LZ77 commands and literals coded with finite-state
//! entropy, decoded the way Apple's reference `lzfse_decode_base.c` does.

// Field widths bound every value cast here (states < 1024, deltas < 2^16, bases < 2^18).
#![allow(clippy::cast_possible_wrap, clippy::unreadable_literal)]

use crate::Error;

const L_SYMBOLS: usize = 20;
const M_SYMBOLS: usize = 20;
const D_SYMBOLS: usize = 64;
const LITERAL_SYMBOLS: usize = 256;
const L_STATES: usize = 64;
const M_STATES: usize = 64;
const D_STATES: usize = 256;
const LITERAL_STATES: usize = 1024;

const L_EXTRA_BITS: [u8; L_SYMBOLS] = [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2, 3, 5, 8];
const L_BASE: [i32; L_SYMBOLS] = [
    0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 20, 28, 60,
];
const M_EXTRA_BITS: [u8; M_SYMBOLS] = [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 3, 5, 8, 11];
const M_BASE: [i32; M_SYMBOLS] = [
    0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 24, 56, 312,
];
const D_EXTRA_BITS: [u8; D_SYMBOLS] = [
    0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 2, 2, 3, 3, 3, 3, 4, 4, 4, 4, 5, 5, 5, 5, 6, 6, 6, 6, 7, 7, 7, 7,
    8, 8, 8, 8, 9, 9, 9, 9, 10, 10, 10, 10, 11, 11, 11, 11, 12, 12, 12, 12, 13, 13, 13, 13, 14, 14,
    14, 14, 15, 15, 15, 15,
];
const D_BASE: [i32; D_SYMBOLS] = [
    0, 1, 2, 3, 4, 6, 8, 10, 12, 16, 20, 24, 28, 36, 44, 52, 60, 76, 92, 108, 124, 156, 188, 220,
    252, 316, 380, 444, 508, 636, 764, 892, 1020, 1276, 1532, 1788, 2044, 2556, 3068, 3580, 4092,
    5116, 6140, 7164, 8188, 10236, 12284, 14332, 16380, 20476, 24572, 28668, 32764, 40956, 49148,
    57340, 65532, 81916, 98300, 114684, 131068, 163836, 196604, 229372,
];

/// Bytes after the magic of a v2 header's fixed part: `n_raw_bytes` and three packed words.
pub(crate) const V2_FIXED: usize = 28;
/// Bytes after the magic of a v1 header: Apple's `lzfse_compressed_block_header_v1` is
/// 770 bytes of fields plus 2 bytes of struct padding, magic included.
pub(crate) const V1_HEADER: usize = 772 - 4;

/// A block header in v1 form (v2 headers are unpacked into it, as Apple's decoder does).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Header {
    pub(crate) n_raw_bytes: u32,
    pub(crate) n_literals: u32,
    pub(crate) n_matches: u32,
    pub(crate) n_literal_payload_bytes: u32,
    pub(crate) n_lmd_payload_bytes: u32,
    /// Bits of the final partial byte of each stream, as -7..=0.
    pub(crate) literal_bits: i32,
    pub(crate) literal_state: [u16; 4],
    pub(crate) lmd_bits: i32,
    pub(crate) l_state: u16,
    pub(crate) m_state: u16,
    pub(crate) d_state: u16,
    pub(crate) l_freq: [u16; L_SYMBOLS],
    pub(crate) m_freq: [u16; M_SYMBOLS],
    pub(crate) d_freq: [u16; D_SYMBOLS],
    pub(crate) literal_freq: [u16; LITERAL_SYMBOLS],
}

fn u16_at(b: &[u8], at: usize) -> u16 {
    u16::from_le_bytes([b[at], b[at + 1]])
}

fn u32_at(b: &[u8], at: usize) -> u32 {
    u32::from_le_bytes([b[at], b[at + 1], b[at + 2], b[at + 3]])
}

fn u64_at(b: &[u8], at: usize) -> u64 {
    u64::from_le_bytes(b[at..at + 8].try_into().expect("8 bytes"))
}

fn field(v: u64, offset: u32, bits: u32) -> u32 {
    ((v >> offset) & ((1 << bits) - 1)) as u32
}

/// `header_size` (magic included) and total payload size of a v2 block, from the
/// `V2_FIXED` bytes after the magic.
pub(crate) fn v2_sizes(fixed: &[u8]) -> (usize, usize) {
    let (v0, v1, v2) = (u64_at(fixed, 4), u64_at(fixed, 12), u64_at(fixed, 20));
    let payload = field(v0, 20, 20) as usize + field(v1, 40, 20) as usize;
    ((v2 & 0xffff_ffff) as usize, payload)
}

impl Header {
    /// Bytes of the literal and L/M/D streams that follow the header.
    pub(crate) fn payload_len(&self) -> usize {
        self.n_literal_payload_bytes as usize + self.n_lmd_payload_bytes as usize
    }

    /// Parses a v2 header; `b` starts after the magic and holds the whole header.
    pub(crate) fn v2(b: &[u8]) -> Result<Self, Error> {
        let (v0, v1, v2) = (u64_at(b, 4), u64_at(b, 12), u64_at(b, 20));
        let mut h = Header {
            n_raw_bytes: u32_at(b, 0),
            n_literals: field(v0, 0, 20),
            n_literal_payload_bytes: field(v0, 20, 20),
            n_matches: field(v0, 40, 20),
            literal_bits: field(v0, 60, 3) as i32 - 7,
            literal_state: [
                field(v1, 0, 10) as u16,
                field(v1, 10, 10) as u16,
                field(v1, 20, 10) as u16,
                field(v1, 30, 10) as u16,
            ],
            n_lmd_payload_bytes: field(v1, 40, 20),
            lmd_bits: field(v1, 60, 3) as i32 - 7,
            l_state: field(v2, 32, 10) as u16,
            m_state: field(v2, 42, 10) as u16,
            d_state: field(v2, 52, 10) as u16,
            l_freq: [0; L_SYMBOLS],
            m_freq: [0; M_SYMBOLS],
            d_freq: [0; D_SYMBOLS],
            literal_freq: [0; LITERAL_SYMBOLS],
        };
        // The frequency tables, bit-packed with a small prefix code; they may be absent.
        let tables = &b[V2_FIXED..];
        if !tables.is_empty() {
            let mut src = tables.iter();
            let (mut acc, mut acc_bits) = (0u32, 0u32);
            let freqs = h
                .l_freq
                .iter_mut()
                .chain(&mut h.m_freq)
                .chain(&mut h.d_freq)
                .chain(&mut h.literal_freq);
            for f in freqs {
                while acc_bits + 8 <= 32 {
                    let Some(&byte) = src.next() else { break };
                    acc |= u32::from(byte) << acc_bits;
                    acc_bits += 8;
                }
                let (value, bits) = freq_value(acc);
                if bits > acc_bits {
                    return Err(Error::Corrupt);
                }
                *f = value;
                acc >>= bits;
                acc_bits -= bits;
            }
            if acc_bits >= 8 || src.next().is_some() {
                return Err(Error::Corrupt);
            }
        }
        h.check()?;
        Ok(h)
    }

    /// Parses a v1 header; `b` starts after the magic and holds `V1_HEADER` bytes.
    pub(crate) fn v1(b: &[u8]) -> Result<Self, Error> {
        let table = |at: usize, out: &mut [u16]| {
            for (i, f) in out.iter_mut().enumerate() {
                *f = u16_at(b, at + 2 * i);
            }
        };
        let mut h = Header {
            n_raw_bytes: u32_at(b, 0),
            n_literals: u32_at(b, 8),
            n_matches: u32_at(b, 12),
            n_literal_payload_bytes: u32_at(b, 16),
            n_lmd_payload_bytes: u32_at(b, 20),
            literal_bits: u32_at(b, 24) as i32,
            literal_state: [u16_at(b, 28), u16_at(b, 30), u16_at(b, 32), u16_at(b, 34)],
            lmd_bits: u32_at(b, 36) as i32,
            l_state: u16_at(b, 40),
            m_state: u16_at(b, 42),
            d_state: u16_at(b, 44),
            l_freq: [0; L_SYMBOLS],
            m_freq: [0; M_SYMBOLS],
            d_freq: [0; D_SYMBOLS],
            literal_freq: [0; LITERAL_SYMBOLS],
        };
        table(46, &mut h.l_freq);
        table(86, &mut h.m_freq);
        table(126, &mut h.d_freq);
        table(254, &mut h.literal_freq);
        h.check()?;
        Ok(h)
    }

    /// The consistency checks of Apple's `lzfse_check_block_header_v1`.
    fn check(&self) -> Result<(), Error> {
        let sum = |f: &[u16]| f.iter().map(|&x| usize::from(x)).sum::<usize>();
        let ok = (-7..=0).contains(&self.literal_bits)
            && (-7..=0).contains(&self.lmd_bits)
            && self
                .literal_state
                .iter()
                .all(|&s| usize::from(s) < LITERAL_STATES)
            && usize::from(self.l_state) < L_STATES
            && usize::from(self.m_state) < M_STATES
            && usize::from(self.d_state) < D_STATES
            && sum(&self.l_freq) <= L_STATES
            && sum(&self.m_freq) <= M_STATES
            && sum(&self.d_freq) <= D_STATES
            && sum(&self.literal_freq) <= LITERAL_STATES;
        if ok { Ok(()) } else { Err(Error::Corrupt) }
    }
}

/// One frequency from the low bits of `bits`: (value, bits used).
fn freq_value(bits: u32) -> (u16, u32) {
    const NBITS: [u8; 32] = [
        2, 3, 2, 5, 2, 3, 2, 8, 2, 3, 2, 5, 2, 3, 2, 14, 2, 3, 2, 5, 2, 3, 2, 8, 2, 3, 2, 5, 2, 3,
        2, 14,
    ];
    const VALUE: [u8; 32] = [
        0, 2, 1, 4, 0, 3, 1, 0, 0, 2, 1, 5, 0, 3, 1, 0, 0, 2, 1, 6, 0, 3, 1, 0, 0, 2, 1, 7, 0, 3,
        1, 0,
    ];
    let b = (bits & 31) as usize;
    match NBITS[b] {
        8 => (8 + ((bits >> 4) & 0xf) as u16, 8),
        14 => (24 + ((bits >> 4) & 0x3ff) as u16, 14),
        n => (u16::from(VALUE[b]), u32::from(n)),
    }
}

/// A literal decoder entry: state bits to read, the symbol, and the next-state base.
#[derive(Debug, Clone, Copy, Default)]
struct Entry {
    k: u8,
    symbol: u8,
    delta: i16,
}

/// An L/M/D decoder entry.
#[derive(Debug, Clone, Copy, Default)]
struct ValueEntry {
    total_bits: u8,
    value_bits: u8,
    delta: i16,
    base: i32,
}

/// For each state of a symbol with frequency `f`: (state bits, next-state base). States
/// are assigned to symbols in order, without spreading (`fse_init_decoder_table`).
fn spread(n_states: usize, f: usize, mut each: impl FnMut(u8, i16)) {
    let k = f.leading_zeros() - n_states.leading_zeros();
    let j0 = ((2 * n_states) >> k) - f;
    for j in 0..f {
        if j < j0 {
            each(k as u8, (((f + j) << k) - n_states) as i16);
        } else {
            each((k - 1) as u8, ((j - j0) << (k - 1)) as i16);
        }
    }
}

fn literal_table(freq: &[u16]) -> Vec<Entry> {
    let mut t = Vec::with_capacity(LITERAL_STATES);
    for (symbol, &f) in freq.iter().enumerate() {
        if f > 0 {
            spread(LITERAL_STATES, usize::from(f), |k, delta| {
                t.push(Entry {
                    k,
                    symbol: symbol as u8,
                    delta,
                });
            });
        }
    }
    // States beyond the frequencies' sum are unreachable in valid data.
    t.resize(LITERAL_STATES, Entry::default());
    t
}

fn value_table(freq: &[u16], n_states: usize, extra: &[u8], base: &[i32]) -> Vec<ValueEntry> {
    let mut t = Vec::with_capacity(n_states);
    for (i, &f) in freq.iter().enumerate() {
        if f > 0 {
            spread(n_states, usize::from(f), |k, delta| {
                t.push(ValueEntry {
                    total_bits: k + extra[i],
                    value_bits: extra[i],
                    delta,
                    base: base[i],
                });
            });
        }
    }
    t.resize(n_states, ValueEntry::default());
    t
}

/// Apple's `fse_in_stream64`: a stream read backwards from its end, 64 bits at a time,
/// taking bits from the top of the accumulator. Reads below the stream start (which the
/// reference decoder takes from whatever precedes it) yield zeros; valid streams never
/// use those bits.
struct BackBits<'a> {
    buf: &'a [u8],
    /// Index just past the next byte to read.
    pos: isize,
    accum: u64,
    bits: u32,
}

impl<'a> BackBits<'a> {
    /// `buf[..end]` is everything up to the end of the stream; `n` is -7..=0.
    fn new(buf: &'a [u8], end: usize, n: i32) -> Result<Self, Error> {
        let mut s = BackBits {
            buf,
            pos: end as isize,
            accum: 0,
            bits: 0,
        };
        let bytes = if n == 0 { 7 } else { 8 };
        s.accum = s.load(bytes);
        s.bits = (n + 8 * bytes as i32) as u32;
        if s.bits < 56 || s.bits >= 64 || s.accum >> s.bits != 0 {
            return Err(Error::Corrupt);
        }
        Ok(s)
    }

    /// The `n` bytes before `pos`, little-endian, moving `pos` down.
    fn load(&mut self, n: usize) -> u64 {
        self.pos -= n as isize;
        let mut v = 0u64;
        for i in (0..n).rev() {
            let at = self.pos + i as isize;
            let b = if at >= 0 { self.buf[at as usize] } else { 0 };
            v = (v << 8) | u64::from(b);
        }
        v
    }

    /// Tops the accumulator up to at least 56 bits.
    fn flush(&mut self) -> Result<(), Error> {
        let n = (63 - self.bits) & !7;
        if n > 0 {
            if self.pos < -8 {
                return Err(Error::Corrupt);
            }
            let incoming = self.load(n as usize / 8);
            self.accum = (self.accum << n) | incoming;
            self.bits += n;
        }
        Ok(())
    }

    fn pull(&mut self, n: u32) -> u64 {
        self.bits -= n;
        let v = self.accum >> self.bits;
        self.accum &= (1u64 << self.bits) - 1;
        v
    }
}

/// Decodes a `bvx1`/`bvx2` block whose header is `h` and whose two streams are `payload`,
/// appending to `out`, which holds the earlier output matches may refer to.
pub(crate) fn decode(h: &Header, payload: &[u8], out: &mut Vec<u8>) -> Result<(), Error> {
    let lit_len = h.n_literal_payload_bytes as usize;
    if payload.len() != h.payload_len() {
        return Err(Error::Corrupt);
    }
    // Literals: four interleaved streams, decoded in groups of four.
    let table = literal_table(&h.literal_freq);
    let n_literals = h.n_literals as usize;
    let mut literals = vec![0u8; n_literals.next_multiple_of(4)];
    let mut bits = BackBits::new(payload, lit_len, h.literal_bits)?;
    let mut states = h.literal_state.map(usize::from);
    for group in literals.as_chunks_mut::<4>().0 {
        bits.flush()?;
        for (slot, state) in group.iter_mut().zip(&mut states) {
            let e = table[*state];
            *slot = e.symbol;
            *state = (i64::from(e.delta) + bits.pull(u32::from(e.k)) as i64) as usize;
            if *state >= LITERAL_STATES {
                return Err(Error::Corrupt);
            }
        }
    }
    literals.truncate(n_literals);

    // L/M/D triples: copy L literals, then M bytes from D back.
    let l_table = value_table(&h.l_freq, L_STATES, &L_EXTRA_BITS, &L_BASE);
    let m_table = value_table(&h.m_freq, M_STATES, &M_EXTRA_BITS, &M_BASE);
    let d_table = value_table(&h.d_freq, D_STATES, &D_EXTRA_BITS, &D_BASE);
    let mut bits = BackBits::new(payload, payload.len(), h.lmd_bits)?;
    let (mut l_state, mut m_state, mut d_state) = (
        usize::from(h.l_state),
        usize::from(h.m_state),
        usize::from(h.d_state),
    );
    let value = |table: &[ValueEntry], state: &mut usize, bits: &mut BackBits<'_>| {
        let e = table[*state];
        let pulled = bits.pull(u32::from(e.total_bits));
        *state = (i64::from(e.delta) + (pulled >> e.value_bits) as i64) as usize;
        let extra = pulled & ((1u64 << e.value_bits) - 1);
        (e.base + extra as i32) as usize
    };
    let start = out.len();
    let end = start + h.n_raw_bytes as usize;
    let mut lit = 0;
    let mut d = 0;
    for _ in 0..h.n_matches {
        bits.flush()?;
        let l = value(&l_table, &mut l_state, &mut bits);
        let m = value(&m_table, &mut m_state, &mut bits);
        let new_d = value(&d_table, &mut d_state, &mut bits);
        if l_state >= L_STATES || m_state >= M_STATES || d_state >= D_STATES {
            return Err(Error::Corrupt);
        }
        if new_d != 0 {
            d = new_d;
        }
        let literal_run = literals.get(lit..lit + l).ok_or(Error::Corrupt)?;
        if out.len() + l + m > end {
            return Err(Error::Corrupt);
        }
        out.extend_from_slice(literal_run);
        lit += l;
        if m > 0 {
            if d == 0 || d > out.len() {
                return Err(Error::Corrupt);
            }
            copy_match(out, d, m);
        }
    }
    if out.len() != end {
        return Err(Error::Corrupt);
    }
    Ok(())
}

/// Appends `n` bytes copied from `d` back, which may overlap what is being written.
pub(crate) fn copy_match(out: &mut Vec<u8>, d: usize, n: usize) {
    let from = out.len() - d;
    if d >= n {
        out.extend_from_within(from..from + n);
    } else if d == 1 {
        let b = out[from];
        out.resize(out.len() + n, b);
    } else {
        // Overlapping: each pass doubles what can be copied at once.
        let mut left = n;
        let mut src = from;
        while left > 0 {
            let chunk = left.min(out.len() - src);
            out.extend_from_within(src..src + chunk);
            src += chunk;
            left -= chunk;
        }
    }
}
