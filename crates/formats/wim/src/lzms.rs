//! LZMS decompression, one WIM chunk at a time.
//!
//! Written from the format description and decompressor in wimlib (`lzms_decompress.c`,
//! `lzms_common.c` and the Huffman code builder in `compress_common.c`; Copyright (C)
//! 2012-2016 Eric Biggers, LGPL-2.1-or-later / GPL-3.0-or-later). The Huffman lengths must
//! come out exactly as wimlib's builder makes them, so that part follows it closely.
//!
//! A block is read from both ends in 16-bit little-endian units: a range coder reads
//! forwards (item types, with adaptive bit probabilities) and a bit reader reads backwards
//! (adaptive Huffman symbols and verbatim bits). Items are literals, LZ matches and delta
//! matches, each match with an explicit offset or one from a small repeat queue. At the end
//! an x86 call/jump address translation is undone.

/// wimlib's limit for a block (Microsoft's software uses up to 64 MiB).
pub(crate) const MAX_BLOCK: usize = 1 << 30;

const NUM_OFFSET_SLOTS: usize = 799;
const NUM_LENGTH_SLOTS: usize = 54;
const MAX_CODEWORD_LEN: u32 = 15;

/// Runs of (extra bits, slot count); slot bases follow from them, starting at 1.
const OFFSET_RUNS: [(u8, u16); 21] = [
    (0, 8),
    (2, 9),
    (3, 7),
    (4, 10),
    (5, 15),
    (6, 15),
    (7, 20),
    (8, 20),
    (9, 30),
    (10, 33),
    (11, 40),
    (12, 42),
    (13, 45),
    (14, 60),
    (15, 73),
    (16, 80),
    (17, 85),
    (18, 95),
    (19, 105),
    (20, 6),
    (30, 1),
];
const LENGTH_RUNS: [(u8, u16); 13] = [
    (0, 26),
    (1, 4),
    (2, 6),
    (3, 4),
    (4, 5),
    (5, 2),
    (6, 1),
    (7, 1),
    (8, 1),
    (9, 1),
    (10, 1),
    (16, 1),
    (30, 1),
];

const fn slots<const N: usize>(runs: &[(u8, u16)]) -> ([u32; N], [u8; N]) {
    let (mut base, mut extra) = ([0u32; N], [0u8; N]);
    let (mut slot, mut next, mut r) = (0, 1u32, 0);
    while r < runs.len() {
        let mut k = 0;
        while k < runs[r].1 {
            base[slot] = next;
            extra[slot] = runs[r].0;
            next += 1 << runs[r].0;
            slot += 1;
            k += 1;
        }
        r += 1;
    }
    (base, extra)
}

const OFFSET_SLOTS: ([u32; NUM_OFFSET_SLOTS], [u8; NUM_OFFSET_SLOTS]) = slots(&OFFSET_RUNS);
const LENGTH_SLOTS: ([u32; NUM_LENGTH_SLOTS], [u8; NUM_LENGTH_SLOTS]) = slots(&LENGTH_RUNS);

/// The number of offset slots needed for a block of `size` bytes.
fn num_offset_slots(size: usize) -> usize {
    if size < 2 {
        return 0;
    }
    let max = u32::try_from(size - 1).unwrap_or(u32::MAX);
    OFFSET_SLOTS.0.partition_point(|&b| b <= max)
}

type Error = &'static str;

/// An adaptive bit probability: the last 64 bits coded with it.
#[derive(Clone, Copy)]
struct Prob {
    zeros: u32,
    recent: u64,
}

impl Prob {
    const INIT: Self = Self {
        zeros: 48,
        recent: 0x5555_5555,
    };

    /// The chance out of 64 that the next bit is 0, kept within 1..=63.
    fn get(self) -> u32 {
        self.zeros.clamp(1, 63)
    }

    fn update(&mut self, bit: u32) {
        let oldest = u32::try_from(self.recent >> 63).unwrap_or(0);
        self.zeros = (self.zeros + oldest).wrapping_sub(bit);
        self.recent = (self.recent << 1) | u64::from(bit);
    }
}

/// A binary decision class: its probabilities, indexed by the class's recent bits.
struct Class<const N: usize> {
    state: usize,
    probs: [Prob; N],
}

impl<const N: usize> Class<N> {
    fn new() -> Self {
        Self {
            state: 0,
            probs: [Prob::INIT; N],
        }
    }
}

struct RangeDecoder<'a> {
    data: &'a [u8],
    pos: usize,
    range: u32,
    code: u32,
}

impl RangeDecoder<'_> {
    fn bit<const N: usize>(&mut self, class: &mut Class<N>) -> bool {
        let prob = &mut class.probs[class.state];
        let p = prob.get();
        if self.range & 0xffff_0000 == 0 {
            self.range <<= 16;
            self.code <<= 16;
            if let Some(w) = self.data.get(self.pos..self.pos + 2) {
                self.code |= u32::from(u16::from_le_bytes([w[0], w[1]]));
                self.pos += 2;
            }
        }
        let bound = (self.range >> 6) * p;
        let bit = if self.code < bound {
            self.range = bound;
            0
        } else {
            self.range -= bound;
            self.code -= bound;
            1
        };
        prob.update(bit);
        class.state = ((class.state << 1) | bit as usize) & (N - 1);
        bit != 0
    }
}

/// Reads bits high-to-low from 16-bit units, walking backwards from the end of the block;
/// past the start it reads zeros.
struct BackBits<'a> {
    data: &'a [u8],
    pos: usize,
    buf: u64,
    count: u32,
}

impl BackBits<'_> {
    fn ensure(&mut self, n: u32) {
        while self.count < n {
            let word = if self.pos >= 2 {
                self.pos -= 2;
                u16::from_le_bytes([self.data[self.pos], self.data[self.pos + 1]])
            } else {
                0
            };
            self.buf |= u64::from(word) << (48 - self.count);
            self.count += 16;
        }
    }

    fn peek(&self, n: u32) -> u32 {
        // n <= 32, so the shift is below 64 and the result fits.
        u32::try_from((self.buf >> 1) >> (63 - n)).unwrap_or(0)
    }

    fn consume(&mut self, n: u32) {
        self.buf <<= n;
        self.count -= n;
    }

    fn read(&mut self, n: u32) -> u32 {
        if n == 0 {
            return 0;
        }
        self.ensure(n);
        let v = self.peek(n);
        self.consume(n);
        v
    }
}

/// An adaptive Huffman code, rebuilt from its symbol frequencies every `period` symbols.
struct Code {
    freqs: Vec<u32>,
    lens: Vec<u8>,
    period: u32,
    until_rebuild: u32,
    table_bits: u32,
    /// Codes up to `table_bits` long: `symbol << 4 | length`, or `LONG`.
    table: Vec<u16>,
    /// Canonical decoding of longer codes: per length, its first code and where its
    /// symbols start in `sorted`.
    first: [u32; 16],
    start: [u16; 16],
    count: [u16; 16],
    sorted: Vec<u16>,
}

const LONG: u16 = u16::MAX;

impl Code {
    fn new(num_syms: usize, period: u32, table_bits: u32) -> Self {
        let mut code = Self {
            freqs: vec![1; num_syms],
            lens: vec![0; num_syms],
            period,
            until_rebuild: 0,
            table_bits,
            table: vec![LONG; 1 << table_bits],
            first: [0; 16],
            start: [0; 16],
            count: [0; 16],
            sorted: Vec::with_capacity(num_syms),
        };
        code.build();
        code
    }

    fn build(&mut self) {
        make_lengths(&self.freqs, &mut self.lens);
        self.until_rebuild = self.period;
        self.count = [0; 16];
        for &l in &self.lens {
            self.count[usize::from(l)] += 1;
        }
        self.count[0] = 0;
        let (mut code, mut at) = (0u32, 0u16);
        for len in 1..16 {
            self.first[len] = code;
            self.start[len] = at;
            code = (code + u32::from(self.count[len])) << 1;
            at += self.count[len];
        }
        self.sorted.clear();
        self.sorted.resize(self.lens.len(), 0);
        let mut next = self.start;
        for (s, &l) in self.lens.iter().enumerate() {
            if l > 0 {
                let at = &mut next[usize::from(l)];
                self.sorted[usize::from(*at)] = u16::try_from(s).unwrap_or(0);
                *at += 1;
            }
        }
        self.table.fill(LONG);
        let tb = self.table_bits;
        for len in 1..=tb {
            let l = len as usize;
            for k in 0..usize::from(self.count[l]) {
                let sym = self.sorted[usize::from(self.start[l]) + k];
                let c = (self.first[l] as usize + k) << (tb - len);
                let entry = (sym << 4) | u16::try_from(len).unwrap_or(0);
                if let Some(slots) = self.table.get_mut(c..c + (1 << (tb - len))) {
                    slots.fill(entry);
                }
            }
        }
    }

    fn decode(&mut self, bits: &mut BackBits) -> Result<usize, Error> {
        bits.ensure(MAX_CODEWORD_LEN);
        let entry = self.table[bits.peek(self.table_bits) as usize];
        let (sym, len) = if entry == LONG {
            let mut found = None;
            for len in self.table_bits + 1..=MAX_CODEWORD_LEN {
                let l = len as usize;
                let delta = bits.peek(len).wrapping_sub(self.first[l]);
                if delta < u32::from(self.count[l]) {
                    found = Some((
                        usize::from(self.sorted[usize::from(self.start[l]) + delta as usize]),
                        len,
                    ));
                    break;
                }
            }
            found.ok_or("invalid Huffman code")?
        } else {
            (usize::from(entry >> 4), u32::from(entry & 15))
        };
        bits.consume(len);
        self.freqs[sym] += 1;
        self.until_rebuild -= 1;
        if self.until_rebuild == 0 {
            self.build();
            for f in &mut self.freqs {
                *f = (*f >> 1) + 1;
            }
        }
        Ok(sym)
    }
}

const SYM_BITS: u32 = 10;
const SYM_MASK: u32 = (1 << SYM_BITS) - 1;
const FREQ_MASK: u32 = !SYM_MASK;

/// Huffman code lengths as wimlib's `make_canonical_huffman_code` computes them: symbols
/// sorted by (frequency, symbol), a two-queue tree build that prefers leaves on ties, and
/// its length limiting. All frequencies are nonzero and small here.
fn make_lengths(freqs: &[u32], lens: &mut [u8]) {
    let num = freqs.len();
    lens.fill(0);
    if num == 0 {
        return;
    }
    if num == 1 {
        lens[0] = 1;
        return;
    }
    let mut nodes: Vec<u32> = (0..num)
        .map(|s| (freqs[s] << SYM_BITS) | u32::try_from(s).unwrap_or(0))
        .collect();
    nodes.sort_unstable();
    // build_tree
    let last = num - 1;
    let (mut leaf, mut inner, mut next) = (0usize, 0usize, 0usize);
    let tag = |node: usize| u32::try_from(node).unwrap_or(0) << SYM_BITS;
    loop {
        let new_freq;
        if leaf < last && (inner == next || nodes[leaf + 1] & FREQ_MASK <= nodes[inner] & FREQ_MASK)
        {
            new_freq = (nodes[leaf] & FREQ_MASK) + (nodes[leaf + 1] & FREQ_MASK);
            leaf += 2;
        } else if inner + 2 <= next
            && (leaf > last || nodes[inner + 1] & FREQ_MASK < nodes[leaf] & FREQ_MASK)
        {
            new_freq = (nodes[inner] & FREQ_MASK) + (nodes[inner + 1] & FREQ_MASK);
            nodes[inner] = tag(next) | (nodes[inner] & SYM_MASK);
            nodes[inner + 1] = tag(next) | (nodes[inner + 1] & SYM_MASK);
            inner += 2;
        } else {
            new_freq = (nodes[leaf] & FREQ_MASK) + (nodes[inner] & FREQ_MASK);
            nodes[inner] = tag(next) | (nodes[inner] & SYM_MASK);
            leaf += 1;
            inner += 1;
        }
        nodes[next] = new_freq | (nodes[next] & SYM_MASK);
        next += 1;
        if next >= last {
            break;
        }
    }
    // compute_length_counts
    let max = MAX_CODEWORD_LEN as usize;
    let mut counts = [0u32; 16];
    counts[1] = 2;
    let root = num - 2;
    nodes[root] &= SYM_MASK;
    for node in (0..root).rev() {
        let parent = (nodes[node] >> SYM_BITS) as usize;
        let depth = (nodes[parent] >> SYM_BITS) + 1;
        nodes[node] = (nodes[node] & SYM_MASK) | (depth << SYM_BITS);
        let mut len = depth as usize;
        if len >= max {
            len = max;
            loop {
                len -= 1;
                if counts[len] != 0 {
                    break;
                }
            }
        }
        counts[len] -= 1;
        counts[len + 1] += 2;
    }
    // gen_codewords: the rarest symbols get the longest codes.
    let mut at = 0;
    for len in (1..=max).rev() {
        for _ in 0..counts[len] {
            lens[(nodes[at] & SYM_MASK) as usize] = u8::try_from(len).unwrap_or(0);
            at += 1;
        }
    }
}

/// Decompresses one LZMS block to exactly `size` bytes.
pub(crate) fn decompress(input: &[u8], size: usize) -> Result<Vec<u8>, Error> {
    if input.len() % 2 != 0 || input.len() < 4 {
        return Err("LZMS block has a bad length");
    }
    if size > MAX_BLOCK {
        return Err("LZMS block too large");
    }
    let mut rd = RangeDecoder {
        data: input,
        pos: 4,
        range: u32::MAX,
        code: (u32::from(u16::from_le_bytes([input[0], input[1]])) << 16)
            | u32::from(u16::from_le_bytes([input[2], input[3]])),
    };
    let mut bits = BackBits {
        data: input,
        pos: input.len(),
        buf: 0,
        count: 0,
    };
    let mut main = Class::<16>::new();
    let mut match_ = Class::<32>::new();
    let mut lz = Class::<64>::new();
    let mut delta = Class::<64>::new();
    let mut lz_rep = [Class::<64>::new(), Class::<64>::new()];
    let mut delta_rep = [Class::<64>::new(), Class::<64>::new()];

    let slots = num_offset_slots(size);
    let mut literal = Code::new(256, 1024, 10);
    let mut lz_offset = Code::new(slots, 1024, 11);
    let mut length = Code::new(NUM_LENGTH_SLOTS, 512, 9);
    let mut delta_offset = Code::new(slots, 1024, 11);
    let mut delta_power = Code::new(8, 512, 7);

    let offset_value = |sym: usize, bits: &mut BackBits| -> Result<u32, Error> {
        let base = *OFFSET_SLOTS.0.get(sym).ok_or("bad offset slot")?;
        Ok(base + bits.read(u32::from(OFFSET_SLOTS.1[sym])))
    };
    let length_value = |code: &mut Code, bits: &mut BackBits| -> Result<usize, Error> {
        let sym = code.decode(bits)?;
        Ok((LENGTH_SLOTS.0[sym] + bits.read(u32::from(LENGTH_SLOTS.1[sym]))) as usize)
    };

    // Repeat queues have a fourth overflow slot; an insertion at the front takes effect one
    // item late, which `prev` (0 literal, 1 LZ, 2 delta) accounts for.
    let mut lz_recent: [u32; 4] = [1, 2, 3, 4];
    let mut delta_recent: [(u32, u32); 4] = [(0, 1), (0, 2), (0, 3), (0, 4)];
    let mut prev = 0usize;
    let mut out: Vec<u8> = Vec::with_capacity(size.min(1 << 24));

    while out.len() < size {
        if !rd.bit(&mut main) {
            out.push(u8::try_from(literal.decode(&mut bits)?).unwrap_or(0));
            prev = 0;
        } else if !rd.bit(&mut match_) {
            let offset = if rd.bit(&mut lz) {
                take_rep(&mut lz_recent, rep_index(&mut rd, &mut lz_rep), prev & 1)
            } else {
                let sym = lz_offset.decode(&mut bits)?;
                let offset = offset_value(sym, &mut bits)?;
                lz_recent.copy_within(0..3, 1);
                offset
            };
            lz_recent[0] = offset;
            prev = 1;
            let len = length_value(&mut length, &mut bits)?;
            lz_copy(&mut out, offset as usize, len, size)?;
        } else {
            let pair = if rd.bit(&mut delta) {
                take_rep(
                    &mut delta_recent,
                    rep_index(&mut rd, &mut delta_rep),
                    prev >> 1,
                )
            } else {
                let power = u32::try_from(delta_power.decode(&mut bits)?).unwrap_or(0);
                let sym = delta_offset.decode(&mut bits)?;
                let raw = offset_value(sym, &mut bits)?;
                delta_recent.copy_within(0..3, 1);
                (power, raw)
            };
            delta_recent[0] = pair;
            prev = 2;
            let len = length_value(&mut length, &mut bits)?;
            delta_copy(&mut out, pair, len, size)?;
        }
    }
    x86_undo(&mut out);
    Ok(out)
}

/// Which of the first three repeat sources a match uses.
fn rep_index(rd: &mut RangeDecoder, classes: &mut [Class<64>; 2]) -> usize {
    if !rd.bit(&mut classes[0]) {
        0
    } else if !rd.bit(&mut classes[1]) {
        1
    } else {
        2
    }
}

/// Takes repeat source `k` out of its queue, shifting the newer ones back. When the
/// previous item was a match of the same kind, its source is still waiting to go in at the
/// front, so everything is one slot further (`shift`). The caller puts the result at 0.
fn take_rep<T: Copy>(q: &mut [T; 4], k: usize, shift: usize) -> T {
    let v = q[k + shift];
    q[k + shift] = q[k];
    for d in (1..=k).rev() {
        q[d] = q[d - 1];
    }
    v
}

fn lz_copy(out: &mut Vec<u8>, offset: usize, len: usize, size: usize) -> Result<(), Error> {
    if offset > out.len() || len > size - out.len() {
        return Err("LZMS match out of range");
    }
    let from = out.len() - offset;
    if offset >= len {
        out.extend_from_within(from..from + len);
    } else {
        for k in 0..len {
            out.push(out[from + k]);
        }
    }
    Ok(())
}

/// Each byte is the one `offset` back plus the change over `span` bytes seen there.
fn delta_copy(
    out: &mut Vec<u8>,
    (power, raw): (u32, u32),
    len: usize,
    size: usize,
) -> Result<(), Error> {
    let span = 1u64 << power;
    let offset = u64::from(raw) << power;
    if offset + span > out.len() as u64 || len > size - out.len() {
        return Err("LZMS delta match out of range");
    }
    #[expect(clippy::cast_possible_truncation, reason = "below out.len()")]
    let (offset, span) = (offset as usize, span as usize);
    for _ in 0..len {
        let n = out.len();
        let b = out[n - offset]
            .wrapping_add(out[n - span])
            .wrapping_sub(out[n - offset - span]);
        out.push(b);
    }
    Ok(())
}

const X86_MAX_TRANSLATION: i64 = 1023;
const X86_ID_WINDOW: i64 = 65535;

/// Turns the absolute addresses the compressor put into likely x86 instructions back into
/// relative ones (wimlib's `lzms_x86_filter` with `undo`).
fn x86_undo(data: &mut [u8]) {
    let size = data.len();
    if size <= 17 {
        return;
    }
    let mut last_target = vec![-X86_ID_WINDOW - 1; 65536];
    let mut last_x86 = -X86_MAX_TRANSLATION - 1;
    let tail = size - 16;
    // The first byte is never an opcode.
    let mut p = 1;
    while p < tail {
        let (op, b1, b2) = (data[p], data[p + 1], data[p + 2]);
        let (opcode_len, max_offset) = match op {
            0xff if b1 == 0x15 => (2, X86_MAX_TRANSLATION),
            0xf0 if b1 == 0x83 && b2 == 0x05 => (3, X86_MAX_TRANSLATION),
            0x48 | 0x4c
                if b2 & 0x07 == 0x05
                    && (b1 == 0x8d || (b1 == 0x8b && op & 0x04 == 0 && b2 & 0xf0 == 0)) =>
            {
                (3, X86_MAX_TRANSLATION)
            }
            0xe8 => (1, X86_MAX_TRANSLATION >> 1),
            0xe9 => {
                p += 5;
                continue;
            }
            _ => {
                p += 1;
                continue;
            }
        };
        let i = i64::try_from(p).unwrap_or(0);
        let iu = u32::try_from(p).unwrap_or(0);
        let at = p + opcode_len;
        let field = &mut data[at..at + 4];
        if i - last_x86 <= max_offset {
            let n = u32::from_le_bytes([field[0], field[1], field[2], field[3]]);
            field.copy_from_slice(&n.wrapping_sub(iu).to_le_bytes());
        }
        let low = u16::from_le_bytes([field[0], field[1]]);
        let target = usize::from(low.wrapping_add(u16::try_from(iu & 0xffff).unwrap_or(0)));
        let end = i + i64::try_from(opcode_len).unwrap_or(0) + 3;
        if end - last_target[target] <= X86_ID_WINDOW {
            last_x86 = end;
        }
        last_target[target] = end;
        p = at + 4;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn slot_tables() {
        assert_eq!(OFFSET_SLOTS.0[9], 0x0d);
        assert_eq!(OFFSET_SLOTS.0[798], 0x065b_e4a5);
        assert_eq!(LENGTH_SLOTS.0[53], 0x0001_08ab);
        assert_eq!(num_offset_slots(2), 1);
    }

    #[test]
    fn lengths_are_complete() {
        let freqs: Vec<u32> = (0..799).map(|i| (i * 7919 % 97) + 1).collect();
        let mut lens = vec![0; 799];
        make_lengths(&freqs, &mut lens);
        let kraft: f64 = lens.iter().map(|&l| 0.5f64.powi(i32::from(l))).sum();
        assert!((kraft - 1.0).abs() < 1e-9 && lens.iter().all(|&l| (1..=15).contains(&l)));
    }

    #[test]
    fn garbage_does_not_panic() {
        let mut seed = 0x1234_5678u32;
        for size in [0, 1, 2, 17, 100, 5000] {
            for len in [4, 6, 64, 1000] {
                let data: Vec<u8> = (0..len)
                    .map(|_| {
                        seed = seed.wrapping_mul(1_103_515_245).wrapping_add(12345);
                        (seed >> 16) as u8
                    })
                    .collect();
                let _ = decompress(&data, size);
            }
        }
    }
}
