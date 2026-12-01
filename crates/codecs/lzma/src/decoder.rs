//! LZMA symbol decoding for one LZMA2 chunk, straight into a flat output buffer that doubles
//! as the dictionary.

// The hot loop relies on these helpers being inlined into it.
#![allow(clippy::inline_always)]

use std::{hint::select_unpredictable, io};

use crate::corrupt;

const STATES: usize = 12;
const IS_MATCH: usize = 0;
const IS_REP: usize = IS_MATCH + STATES * 16;
const IS_REP0: usize = IS_REP + STATES;
const IS_REP1: usize = IS_REP0 + STATES;
const IS_REP2: usize = IS_REP1 + STATES;
const IS_REP0_LONG: usize = IS_REP2 + STATES;
const DIST_SLOT: usize = IS_REP0_LONG + STATES * 16;
const DIST_SPECIAL: usize = DIST_SLOT + 4 * 64;
const ALIGN: usize = DIST_SPECIAL + 114;
const LEN: usize = ALIGN + 16;
/// Length coder layout: choice, choice2, low[16][8], mid[16][8], high[256].
const LEN_SIZE: usize = 2 + 16 * 8 + 16 * 8 + 256;
const REP_LEN: usize = LEN + LEN_SIZE;
const LITERAL: usize = REP_LEN + LEN_SIZE;
/// LZMA2 allows `lc + lp <= 4`.
const PROBS: usize = LITERAL + (LIT_STRIDE << 4);
/// Probabilities per literal coder.
const LIT_STRIDE: usize = 0x300;

const TOP: u32 = 1 << 24;
const INIT_PROB: u16 = 1 << 10;

/// Range decoder over one chunk's compressed bytes. Reads past the end yield zeros and are
/// caught by the end-of-chunk check.
struct Rc<'a> {
    input: &'a [u8],
    ip: usize,
    range: u32,
    code: u32,
}

impl<'a> Rc<'a> {
    fn new(input: &'a [u8]) -> io::Result<Self> {
        match input {
            [0, a, b, c, d, ..] => Ok(Self {
                input,
                ip: 5,
                range: u32::MAX,
                code: u32::from_be_bytes([*a, *b, *c, *d]),
            }),
            _ => Err(corrupt("bad range coder start")),
        }
    }

    #[inline(always)]
    fn normalize(&mut self) {
        if self.range < TOP {
            let b = self.input.get(self.ip).copied().unwrap_or(0);
            self.ip += 1;
            self.range <<= 8;
            self.code = (self.code << 8) | u32::from(b);
        }
    }

    #[inline(always)]
    fn bit(&mut self, p: &mut u16) -> bool {
        self.normalize();
        let bound = (self.range >> 11) * u32::from(*p);
        if self.code < bound {
            self.range = bound;
            *p += (2048 - *p) >> 5;
            false
        } else {
            self.range -= bound;
            self.code -= bound;
            *p -= *p >> 5;
            true
        }
    }

    /// A bit tree over `probs[1..N]`, `N` a power of two.
    #[inline(always)]
    fn tree<const N: usize>(&mut self, probs: &mut [u16; N]) -> usize {
        // Masks keep indices provably in bounds; they never change a value.
        let mask = N - 1;
        let mut m = 1;
        let mut p = probs[1];
        for _ in 1..N.trailing_zeros() {
            let (c0, c1) = (probs[(2 * m) & mask], probs[(2 * m + 1) & mask]);
            let (b, np) = self.decide(p);
            probs[m & mask] = np;
            m = 2 * m + b;
            p = select_unpredictable(b != 0, c1, c0);
        }
        let (b, np) = self.decide(p);
        probs[m & mask] = np;
        2 * m + b - N
    }

    /// Branch-free bit decode from a probability value; returns the bit and the new value.
    #[inline(always)]
    fn decide(&mut self, prob: u16) -> (usize, u16) {
        self.normalize();
        let prob = u32::from(prob);
        let bound = (self.range >> 11) * prob;
        let one = self.code >= bound;
        self.range = select_unpredictable(one, self.range.wrapping_sub(bound), bound);
        self.code = select_unpredictable(one, self.code.wrapping_sub(bound), self.code);
        let offset = select_unpredictable(one, 0, 31u32.wrapping_sub(2048));
        (
            usize::from(one),
            prob.wrapping_sub(prob.wrapping_add(offset) >> 5) as u16,
        )
    }

    /// An 8-bit literal. Both children's probabilities load while the current bit decodes,
    /// which takes the load off the critical path.
    #[inline(always)]
    fn literal(&mut self, probs: &mut [u16; LIT_STRIDE]) -> usize {
        let mut m = 1;
        let mut p = probs[1];
        for _ in 0..8 {
            let (c0, c1) = (probs[2 * m], probs[2 * m + 1]);
            let (b, np) = self.decide(p);
            probs[m] = np;
            m = 2 * m + b;
            p = select_unpredictable(b != 0, c1, c0);
        }
        m - 0x100
    }

    /// An 8-bit literal coded against the byte at the last match distance.
    #[inline(always)]
    fn matched_literal(&mut self, probs: &mut [u16; LIT_STRIDE], match_byte: u8) -> usize {
        // `offs` is 0x100 while the decoded bits equal the match byte's, then 0; `bit` is its
        // value before masking with the current match bit.
        let mut mb = usize::from(match_byte) << 1;
        let mut bit = 0x100;
        let mut offs = bit & mb;
        let mut sym = 1;
        let mut i = offs + bit + sym;
        let mut p = probs[i];
        for _ in 0..7 {
            let next = mb << 1;
            let (o0, o1) = (offs ^ bit, offs);
            let i0 = (o0 & next) + o0 + 2 * sym;
            let i1 = (o1 & next) + o1 + 2 * sym + 1;
            let (c0, c1) = (probs[i0], probs[i1]);
            let (b, np) = self.decide(p);
            probs[i] = np;
            let one = b != 0;
            sym = 2 * sym + b;
            bit = select_unpredictable(one, o1, o0);
            offs = bit & next;
            mb = next;
            i = select_unpredictable(one, i1, i0);
            p = select_unpredictable(one, c1, c0);
        }
        let (b, np) = self.decide(p);
        probs[i] = np;
        2 * sym + b - 0x100
    }

    #[inline(always)]
    fn reverse_tree(&mut self, probs: &mut [u16], n: u32) -> u32 {
        let mut m = 1;
        let mut out = 0;
        for i in 0..n {
            let (b, np) = self.decide(probs[m]);
            probs[m] = np;
            m = (m << 1) | b;
            out |= (b as u32) << i;
        }
        out
    }

    #[inline(always)]
    fn direct(&mut self, n: u32) -> u32 {
        let mut out = 0u32;
        let mut n = n;
        while n > 0 {
            self.normalize();
            // `range >= 2^24` now, so the next `8 - leading_zeros` bits need no normalizing.
            let k = (8 - self.range.leading_zeros()).min(n);
            n -= k;
            for _ in 0..k {
                self.range >>= 1;
                let t = self.code.wrapping_sub(self.range);
                // All ones when `code < range`, i.e. the bit is 0.
                let mask = (t.cast_signed() >> 31).cast_unsigned();
                self.code = t.wrapping_add(self.range & mask);
                out = out.wrapping_add(out).wrapping_add(mask.wrapping_add(1));
            }
        }
        out
    }

    #[inline(always)]
    fn len(&mut self, probs: &mut [u16; PROBS], base: usize, ps: usize) -> usize {
        if !self.bit(&mut probs[base]) {
            2 + self.tree(sub::<8>(probs, base + 2 + ps * 8))
        } else if !self.bit(&mut probs[base + 1]) {
            10 + self.tree(sub::<8>(probs, base + 2 + 128 + ps * 8))
        } else {
            18 + self.tree(sub::<256>(probs, base + 2 + 256))
        }
    }

    /// A match distance minus one; `u32::MAX` is the end marker.
    #[inline(always)]
    fn dist(&mut self, probs: &mut [u16; PROBS], len: usize) -> u32 {
        let slot = self.tree(sub::<64>(probs, DIST_SLOT + (len - 2).min(3) * 64)) as u32;
        if slot < 4 {
            return slot;
        }
        let n = (slot >> 1) - 1;
        let base = (2 | (slot & 1)) << n;
        if slot < 14 {
            let at = DIST_SPECIAL + base as usize - slot as usize - 1;
            base + self.reverse_tree(&mut probs[at..], n)
        } else {
            let mid = self.direct(n - 4) << 4;
            base.wrapping_add(mid) | self.reverse_tree(sub::<16>(probs, ALIGN), 4)
        }
    }
}

/// `probs[at..at + N]` as an array.
#[inline(always)]
fn sub<const N: usize>(probs: &mut [u16; PROBS], at: usize) -> &mut [u16; N] {
    (&mut probs[at..at + N]).try_into().expect("length matches")
}

/// LZMA model state carried across the chunks of one LZMA2 stream.
pub(crate) struct Lzma {
    probs: Box<[u16; PROBS]>,
    state: usize,
    reps: [usize; 4],
    lc: u32,
    lp_mask: usize,
    pb_mask: usize,
}

impl Lzma {
    pub(crate) fn new() -> Self {
        Self {
            probs: vec![INIT_PROB; PROBS]
                .into_boxed_slice()
                .try_into()
                .expect("length matches"),
            state: 0,
            reps: [0; 4],
            lc: 0,
            lp_mask: 0,
            pb_mask: 0,
        }
    }

    /// Applies an LZMA2 properties byte, then resets the state.
    pub(crate) fn set_props(&mut self, props: u8) -> io::Result<()> {
        if props > (4 * 5 + 4) * 9 + 8 {
            return Err(corrupt("bad LZMA properties"));
        }
        let lc = u32::from(props % 9);
        let lp = u32::from(props / 9 % 5);
        let pb = u32::from(props / 45);
        if lc + lp > 4 {
            return Err(corrupt("lc + lp exceeds 4"));
        }
        self.lc = lc;
        self.lp_mask = (1 << lp) - 1;
        self.pb_mask = (1 << pb) - 1;
        self.reset();
        Ok(())
    }

    pub(crate) fn reset(&mut self) {
        let used = LITERAL + (LIT_STRIDE << (self.lc + self.lp_mask.count_ones()));
        self.probs[..used].fill(INIT_PROB);
        self.state = 0;
        self.reps = [0; 4];
    }

    /// Decodes one chunk from `input` (exactly its compressed bytes) into `buf[start..end]`.
    /// `since_reset` counts the bytes output since the last dictionary reset, of which
    /// `min(since_reset, dict)` precede `start` in `buf` and may be referenced.
    #[allow(clippy::too_many_lines)]
    pub(crate) fn chunk(
        &mut self,
        input: &[u8],
        buf: &mut [u8],
        start: usize,
        end: usize,
        since_reset: u64,
        dict: usize,
    ) -> io::Result<()> {
        let hist = usize::try_from(since_reset).unwrap_or(usize::MAX).min(dict);
        if hist > start || end > buf.len() || start > end {
            return Err(corrupt("internal window error"));
        }
        let mut rc = Rc::new(input)?;
        let probs = &mut *self.probs;
        let (lc, lp_mask, pb_mask) = (self.lc, self.lp_mask, self.pb_mask);
        let mut state = self.state;
        let [mut r0, mut r1, mut r2, mut r3] = self.reps;
        // Bytes that may be referenced at `pos`: `min(pos + lim, dict)`.
        let lim = hist.wrapping_sub(start);
        // Stream position (for the low bits) at `pos`: `pos + adj`.
        let adj = (since_reset as usize).wrapping_sub(start);
        let mut pos = start;
        while pos < end {
            let ps = pos.wrapping_add(adj) & pb_mask;
            if !rc.bit(&mut probs[IS_MATCH + state * 16 + ps]) {
                let prev = if pos.wrapping_add(lim) == 0 {
                    0
                } else {
                    usize::from(buf[pos - 1])
                };
                let ctx = ((pos.wrapping_add(adj) & lp_mask) << lc) + (prev >> (8 - lc));
                let base = LITERAL + LIT_STRIDE * ctx;
                let lit: &mut [u16; LIT_STRIDE] = (&mut probs[base..base + LIT_STRIDE])
                    .try_into()
                    .expect("length matches");
                let sym = if state < 7 {
                    rc.literal(lit)
                } else {
                    let mb = buf.get(pos.wrapping_sub(r0 + 1)).copied();
                    rc.matched_literal(lit, mb.unwrap_or_default())
                };
                buf[pos] = sym as u8;
                pos += 1;
                state = if state < 4 {
                    0
                } else if state < 10 {
                    state - 3
                } else {
                    state - 6
                };
                continue;
            }
            let len;
            if rc.bit(&mut probs[IS_REP + state]) {
                if rc.bit(&mut probs[IS_REP0 + state]) {
                    let d;
                    if rc.bit(&mut probs[IS_REP1 + state]) {
                        if rc.bit(&mut probs[IS_REP2 + state]) {
                            d = r3;
                            r3 = r2;
                        } else {
                            d = r2;
                        }
                        r2 = r1;
                    } else {
                        d = r1;
                    }
                    r1 = r0;
                    r0 = d;
                } else if !rc.bit(&mut probs[IS_REP0_LONG + state * 16 + ps]) {
                    if r0 >= pos.wrapping_add(lim).min(dict) {
                        return Err(corrupt("distance beyond the dictionary"));
                    }
                    buf[pos] = buf[pos - r0 - 1];
                    pos += 1;
                    state = if state < 7 { 9 } else { 11 };
                    continue;
                }
                len = rc.len(probs, REP_LEN, ps);
                state = if state < 7 { 8 } else { 11 };
            } else {
                r3 = r2;
                r2 = r1;
                r1 = r0;
                len = rc.len(probs, LEN, ps);
                state = if state < 7 { 7 } else { 10 };
                let d = rc.dist(probs, len);
                if d == u32::MAX {
                    return Err(corrupt("end marker inside an LZMA2 chunk"));
                }
                r0 = d as usize;
            }
            if r0 >= pos.wrapping_add(lim).min(dict) {
                return Err(corrupt("distance beyond the dictionary"));
            }
            if len > end - pos {
                return Err(corrupt("match crosses the chunk end"));
            }
            copy_match(buf, pos, r0 + 1, len);
            pos += len;
        }
        rc.normalize();
        if rc.code != 0 || rc.ip != input.len() {
            return Err(corrupt("chunk does not end cleanly"));
        }
        self.state = state;
        self.reps = [r0, r1, r2, r3];
        Ok(())
    }
}

/// Copies `len` bytes from `dist` back; `dist <= pos` and `pos + len <= buf.len()`.
#[inline(always)]
fn copy_match(buf: &mut [u8], pos: usize, dist: usize, len: usize) {
    let src = pos - dist;
    if dist >= 16 && buf.len() - pos >= len + 16 {
        let mut i = 0;
        while i < len {
            buf.copy_within(src + i..src + i + 16, pos + i);
            i += 16;
        }
    } else if dist == 1 {
        let b = buf[src];
        buf[pos..pos + len].fill(b);
    } else {
        for i in 0..len {
            buf[pos + i] = buf[src + i];
        }
    }
}
