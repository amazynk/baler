//! The context-mixing predictor: a port of libzpaq's `Predictor::predict0`/`update0`
//! (interpreted, no JIT) with the same integer arithmetic, so it reproduces the exact
//! probabilities the compressor used.

// The casts mirror libzpaq's C integer conversions, which the format depends on. The
// per-bit code is forced inline where instruction counts showed it pays (the components'
// train/predict halves into each pass, the hash row lookups into their callers).
#![allow(
    clippy::inline_always,
    clippy::cast_possible_wrap,
    clippy::cast_possible_truncation,
    clippy::cast_sign_loss,
    clippy::many_single_char_names,
    clippy::similar_names
)]

use std::simd::prelude::*;

use baler_core::Result;

use crate::{
    block::Header,
    tables::{SDT, SDT2K, SNS, SSQUASHT, STDT},
    vm::Vm,
};

pub(crate) const CONS: u8 = 1;
pub(crate) const CM: u8 = 2;
pub(crate) const ICM: u8 = 3;
pub(crate) const MATCH: u8 = 4;
pub(crate) const AVG: u8 = 5;
pub(crate) const MIX2: u8 = 6;
pub(crate) const MIX: u8 = 7;
pub(crate) const ISSE: u8 = 8;
pub(crate) const SSE: u8 = 9;

/// Bytes of each component's description (type byte included), by type.
pub(crate) fn comp_size(t: u8) -> usize {
    match t {
        CONS | ICM => 2,
        CM | MATCH | ISSE => 3,
        AVG => 4,
        SSE => 5,
        MIX2 | MIX => 6,
        _ => 0,
    }
}

/// A mixer's inputs and weights per context, padded to whole lanes of this many.
pub(crate) const LANES: usize = 8;

/// libzpaq's squash table: 4096 probabilities (0..32767) for stretched -2048..2047.
static SQUASH: [u16; 4096] = {
    let mut t = [0u16; 4096];
    let mut i = 0;
    while i < SSQUASHT.len() {
        t[1376 + i] = SSQUASHT[i];
        i += 1;
    }
    let mut i = 2720;
    while i < 4096 {
        t[i] = 32767;
        i += 1;
    }
    t
};

/// libzpaq's stretch table, the inverse of squash, from its run lengths.
static STRETCH: [i16; 32768] = {
    let mut t = [0i16; 32768];
    let mut k = 16384;
    let mut i = 0;
    while i < STDT.len() {
        let mut n = STDT[i];
        while n > 0 {
            t[k] = i as i16;
            k += 1;
            n -= 1;
        }
        i += 1;
    }
    let mut i = 0;
    while i < 16384 {
        t[i] = -t[32767 - i];
        i += 1;
    }
    t
};

#[inline]
fn squash(x: i32) -> i32 {
    i32::from(SQUASH[(x + 2048).clamp(0, 4095) as usize])
}

/// `squash` of a value already in -2048..=2047, as every component output is
/// (stretch, clamp2k and averages of those): the mask only keeps the index in bounds.
#[inline]
fn squash_p(x: i32) -> i32 {
    i32::from(SQUASH[((x + 2048) & 4095) as usize])
}

#[inline]
fn stretch(x: u32) -> i32 {
    i32::from(STRETCH[(x & 32767) as usize])
}

#[inline]
fn clamp2k(x: i32) -> i32 {
    x.clamp(-2048, 2047)
}

#[inline]
fn clamp512k(x: i32) -> i32 {
    x.clamp(-(1 << 19), (1 << 19) - 1)
}

#[inline]
fn next_state(state: u8, y: u32) -> u8 {
    SNS[(usize::from(state) * 4 + y as usize) & 1023]
}

fn cminit(state: usize) -> u32 {
    let n0 = u32::from(SNS[state * 4 + 2]);
    let n1 = u32::from(SNS[state * 4 + 3]);
    ((n1 * 2 + 1) << 22) / (n0 + n1 + 1)
}

#[inline]
fn train(cm: &mut [u32], i: usize, limit: usize, y: u32) {
    let pn = cm[i];
    let count = (pn & 0x3ff) as usize;
    let error = (y * 32767) as i32 - (pn >> 17) as i32;
    let delta = (error.wrapping_mul(SDT[count]) & -1024) as u32;
    cm[i] = pn
        .wrapping_add(delta)
        .wrapping_add(u32::from(count < limit));
}

/// libzpaq's `find`: the row of `ht` for context `cxt` (16 bytes, first a check byte),
/// replacing the least used of 3 candidates on a miss.
#[inline(always)]
fn find(ht: &mut [u8], sizebits: u32, cxt: u32) -> usize {
    let chk = (cxt.checked_shr(sizebits).unwrap_or(0) & 255) as u8;
    let h0 = cxt.wrapping_mul(16) as usize & (ht.len() - 16);
    let h1 = h0 ^ 16;
    let h2 = h0 ^ 32;
    for h in [h0, h1, h2] {
        if ht[h] == chk {
            return h;
        }
    }
    let row = if ht[h0 + 1] <= ht[h1 + 1] && ht[h0 + 1] <= ht[h2 + 1] {
        h0
    } else if ht[h1 + 1] < ht[h2 + 1] {
        h1
    } else {
        h2
    };
    ht[row..row + 16].fill(0);
    ht[row] = chk;
    row
}

/// Writes the working copy of the current row back, finds the row for `cxt` and loads it.
#[inline(always)]
fn next_row(ht: &mut [u8], row: usize, cur: &mut [u8; 16], sizebits: u32, cxt: u32) -> usize {
    ht[row..row + 16].copy_from_slice(cur);
    let row = find(ht, sizebits, cxt);
    cur.copy_from_slice(&ht[row..row + 16]);
    row
}

/// `p` (component outputs, as 16 bits), with room for a mixer's last lanes of inputs to
/// run past slot 255.
const P_LEN: usize = 256 + LANES;

/// Puts `v` into the order `order` (a permutation of its indexes).
fn reorder<T>(v: &mut Vec<T>, order: &[usize]) {
    let mut slots: Vec<Option<T>> = v.drain(..).map(Some).collect();
    v.extend(
        order
            .iter()
            .map(|&i| slots[i].take().expect("a permutation")),
    );
}

/// What one bit's pass over the components needs: the bit just coded (for training) and
/// the contexts of the next one (for predicting).
#[derive(Clone, Copy)]
struct Bit {
    /// The bit, and `y * 32767`.
    y: u32,
    target: i32,
    /// The nibble slot of the bit just coded.
    nib_was: usize,
    c8: u32,
    hmap4: u32,
    /// The nibble slot of the next bit, and whether it starts a nibble (new rows).
    nib: usize,
    new_row: bool,
}

// The components live in one array per type ("struct of arrays" over component kinds),
// built once from the block header, so the per-bit loops are monomorphic instead of a
// `match` per component. Each bit makes one pass over them that trains each component
// on the bit just coded and then predicts the next one; it runs every component without
// inputs (CM, ICM, MATCH) first, then the rest in index order, merging runs of one type.
// Components refer only to lower indexes, so this respects every dependency, and
// training uses only values a component kept from its own prediction. Each component
// remembers its output slot `i` in `p`.

struct CmC {
    i: usize,
    cm: Vec<u32>,
    mask: usize,
    limit: usize,
    cxt: usize,
}

impl CmC {
    #[inline(always)]
    fn train(&mut self, b: Bit) {
        train(&mut self.cm, self.cxt, self.limit, b.y);
    }

    #[inline(always)]
    fn predict(&mut self, b: Bit, h: &[u32; 256], p: &mut [i16; P_LEN]) {
        self.cxt = (h[self.i & 255] ^ b.hmap4) as usize & self.mask;
        p[self.i & 255] = stretch(self.cm[self.cxt] >> 17) as i16;
    }
}

struct IcmC {
    i: usize,
    cm: Box<[u32; 256]>,
    ht: Vec<u8>,
    sizebits: u32,
    /// The current row of `ht` (its offset) and a working copy of it, written back
    /// before the next `find`: the bits of a nibble read and update only this row.
    row: usize,
    cur: [u8; 16],
    cxt: u8,
}

impl IcmC {
    #[inline(always)]
    fn train(&mut self, b: Bit) {
        let k = usize::from(self.cxt);
        self.cur[b.nib_was & 15] = next_state(self.cxt, b.y);
        let pn = self.cm[k];
        let d = (b.target - (pn >> 8) as i32) >> 2;
        self.cm[k] = pn.wrapping_add(d as u32);
    }

    #[inline(always)]
    fn predict<const NEW_ROW: bool>(&mut self, b: Bit, h: &[u32; 256], p: &mut [i16; P_LEN]) {
        if NEW_ROW {
            let cxt = h[self.i & 255].wrapping_add(16 * b.c8);
            self.row = next_row(&mut self.ht, self.row, &mut self.cur, self.sizebits, cxt);
        }
        self.cxt = self.cur[b.nib & 15];
        p[self.i & 255] = stretch(self.cm[usize::from(self.cxt)] >> 8) as i16;
    }
}

struct MatchC {
    i: usize,
    /// Last position of each context hash.
    cm: Vec<u32>,
    cm_mask: usize,
    /// The history buffer.
    ht: Vec<u8>,
    ht_mask: usize,
    /// Predicted match length, offset, predicted bit, bit position, write position.
    len: usize,
    off: usize,
    bit: usize,
    bitpos: usize,
    at: usize,
}

impl MatchC {
    /// `h` is the hash of the byte just completed, if this bit completes one.
    #[inline(always)]
    fn train(&mut self, b: Bit, h: &[u32; 256]) {
        if self.bit != b.y as usize {
            self.len = 0;
        }
        let k = self.at & self.ht_mask;
        self.ht[k] = self.ht[k].wrapping_add(self.ht[k]).wrapping_add(b.y as u8);
        self.bitpos += 1;
        if self.bitpos == 8 {
            self.bitpos = 0;
            self.at = (self.at + 1) & self.ht_mask;
            let hk = h[self.i & 255] as usize & self.cm_mask;
            if self.len == 0 {
                self.off = self.at.wrapping_sub(self.cm[hk] as usize);
                if self.off & self.ht_mask != 0 {
                    while self.len < 255 {
                        let x = self.at.wrapping_sub(self.len + 1) & self.ht_mask;
                        let z = self
                            .at
                            .wrapping_sub(self.len)
                            .wrapping_sub(self.off)
                            .wrapping_sub(1)
                            & self.ht_mask;
                        if self.ht[x] != self.ht[z] {
                            break;
                        }
                        self.len += 1;
                    }
                }
            } else if self.len < 255 {
                self.len += 1;
            }
            self.cm[hk] = self.at as u32;
        }
    }

    #[inline(always)]
    fn predict(&mut self, p: &mut [i16; P_LEN]) {
        let out = if self.len == 0 {
            0
        } else {
            let byte = self.ht[self.at.wrapping_sub(self.off) & self.ht_mask];
            self.bit = usize::from((byte >> (7 - self.bitpos)) & 1);
            let sign = 1 - 2 * self.bit as i32;
            stretch(((SDT2K[self.len & 255] * sign) & 32767) as u32)
        };
        p[self.i & 255] = out as i16;
    }
}

struct AvgC {
    i: usize,
    j: usize,
    k: usize,
    w: i32,
}

impl AvgC {
    #[inline(always)]
    fn predict(&self, p: &mut [i16; P_LEN]) {
        let (x, z) = (i32::from(p[self.j & 255]), i32::from(p[self.k & 255]));
        p[self.i & 255] = ((x * self.w + z * (256 - self.w)) >> 8) as i16;
    }
}

struct Mix2C {
    i: usize,
    a16: Vec<u16>,
    mask: usize,
    j: usize,
    k: usize,
    sel: u32,
    rate: i32,
    cxt: usize,
    /// `squash` of the output and the difference of the inputs, from `predict` for
    /// training.
    pr: i32,
    dx: i32,
}

impl Mix2C {
    #[inline(always)]
    fn train(&mut self, b: Bit) {
        let err = ((b.target - self.pr) * self.rate) >> 5;
        let mut w = i32::from(self.a16[self.cxt]);
        w += (err.wrapping_mul(self.dx).wrapping_add(1 << 12)) >> 13;
        self.a16[self.cxt] = w.clamp(0, 65535) as u16;
    }

    #[inline(always)]
    fn predict(&mut self, b: Bit, h: &[u32; 256], p: &mut [i16; P_LEN]) {
        self.cxt = h[self.i & 255].wrapping_add(b.c8 & self.sel) as usize & self.mask;
        let w = i32::from(self.a16[self.cxt]);
        let (x, z) = (i32::from(p[self.j & 255]), i32::from(p[self.k & 255]));
        self.dx = x - z;
        let out = (w * x + (65536 - w) * z) >> 16;
        self.pr = squash_p(out);
        p[self.i & 255] = out as i16;
    }
}

struct MixC {
    i: usize,
    /// Weights (within +-2^19) of each context, `lanes` groups of [`LANES`] (as two
    /// halves), and the same as `w >> 8` (16 bits) for the dot product. Lanes past the
    /// `m` inputs keep weight 0: their input is 0, so training never moves them.
    w: Vec<[[i32; LANES / 2]; 2]>,
    w16: Vec<[i16; LANES]>,
    mask: usize,
    lanes: usize,
    j: usize,
    sel: u32,
    rate: i32,
    /// First group of the current context's weights.
    cxt: usize,
    pr: i32,
    /// Per group of inputs, all ones for the `m` real inputs, zero past them.
    keep: Vec<[i16; LANES]>,
    /// The inputs of the last prediction, for training, as `(x << 4, x)` pairs (see
    /// `train`), zero past `m`.
    xx: Vec<[[i16; LANES]; 2]>,
}

/// pmaddwd: the sums of adjacent products, exact in 32 bits (the operands here never
/// are both -32768).
#[inline(always)]
fn madd(a: i16x8, b: i16x8) -> i32x4 {
    let ae: i16x4 = simd_swizzle!(a, [0, 2, 4, 6]);
    let ao: i16x4 = simd_swizzle!(a, [1, 3, 5, 7]);
    let be: i16x4 = simd_swizzle!(b, [0, 2, 4, 6]);
    let bo: i16x4 = simd_swizzle!(b, [1, 3, 5, 7]);
    ao.cast::<i32>() * bo.cast::<i32>() + ae.cast::<i32>() * be.cast::<i32>()
}

impl MixC {
    #[inline(always)]
    fn train(&mut self, b: Bit) {
        let err = ((b.target - self.pr) * self.rate) >> 4;
        // `err * x` from 16-bit products (pmaddwd): |err| < 2^19 (|target - pr| < 2^15,
        // rate < 2^8, >> 4), so `err = hi * 2^15 + lo` with 0 <= lo < 2^15 and
        // -16 <= hi < 16, and `err * x = (x << 4) * (hi << 11) + x * lo`, every factor
        // within 16 bits (|x| <= 2^11) and the sum exact.
        let lo = (err & 0x7fff) as i16;
        let hi = ((err >> 15) << 11) as i16;
        let e = i16x8::from_array([hi, lo, hi, lo, hi, lo, hi, lo]);
        let round = i32x4::splat(1 << 12);
        let (min, max) = (i32x4::splat(-(1 << 19)), i32x4::splat((1 << 19) - 1));
        let end = self.cxt + self.lanes;
        let (Some(w), Some(w16)) = (
            self.w.get_mut(self.cxt..end),
            self.w16.get_mut(self.cxt..end),
        ) else {
            return;
        };
        let xx = &self.xx;
        for g in 0..w.len().min(w16.len()).min(xx.len()) {
            let da = (madd(i16x8::from_array(xx[g][0]), e) + round) >> 13;
            let db = (madd(i16x8::from_array(xx[g][1]), e) + round) >> 13;
            let mut na = i32x4::from_array(w[g][0]) + da;
            let mut nb = i32x4::from_array(w[g][1]) + db;
            // Clamping is rarely needed: a lane is within -2^19..2^19 iff adding 2^19
            // leaves no bits from 2^20 up.
            let out = ((na - min) | (nb - min)) >> 20;
            if out.simd_ne(i32x4::splat(0)).any() {
                na = na.simd_clamp(min, max);
                nb = nb.simd_clamp(min, max);
            }
            w[g] = [na.to_array(), nb.to_array()];
            // Within +-2^11 after the shift: the saturating narrowing (packssdw) is exact.
            let n: i32x8 = simd_swizzle!(na >> 8, nb >> 8, [0, 1, 2, 3, 4, 5, 6, 7]);
            w16[g] = n
                .simd_clamp(i32x8::splat(-32768), i32x8::splat(32767))
                .cast::<i16>()
                .to_array();
        }
    }

    #[inline(always)]
    fn predict(&mut self, b: Bit, h: &[u32; 256], p: &mut [i16; P_LEN]) {
        self.cxt =
            (h[self.i & 255].wrapping_add(b.c8 & self.sel) as usize & self.mask) * self.lanes;
        // Weights within +-2^19 and inputs within +-2^11: `w >> 8` and the input both fit
        // 16 bits, so the dot product is 16 x 16 bits (pmaddwd), exactly as the 32-bit
        // products libzpaq sums.
        let mut sum = i32x4::splat(0);
        let Some(w) = self.w16.get(self.cxt..self.cxt + self.lanes) else {
            return;
        };
        let (keep, xx) = (&self.keep, &mut self.xx);
        let mut at = self.j;
        for g in 0..w.len().min(keep.len()).min(xx.len()) {
            let Some(x) = p.get(at..at + LANES) else {
                break;
            };
            at += LANES;
            let x = i16x8::from_slice(x) & i16x8::from_array(keep[g]);
            let (xa, xb) = (x << 4).interleave(x);
            xx[g] = [xa.to_array(), xb.to_array()];
            sum += madd(i16x8::from_array(w[g]), x);
        }
        let out = clamp2k(sum.reduce_sum() >> 8);
        self.pr = squash_p(out);
        p[self.i & 255] = out as i16;
    }
}

struct IsseC {
    i: usize,
    /// Inline (not boxed): one less pointer to chase per bit.
    cm: [i32; 512],
    ht: Vec<u8>,
    sizebits: u32,
    j: usize,
    /// As in [`IcmC`].
    row: usize,
    cur: [u8; 16],
    cxt: u8,
    pr: i32,
    /// The input, from `predict` for training.
    x: i32,
}

impl IsseC {
    #[inline(always)]
    fn train(&mut self, b: Bit) {
        let err = b.target - self.pr;
        let at = usize::from(self.cxt) * 2;
        let d = (err.wrapping_mul(self.x).wrapping_add(1 << 12)) >> 13;
        self.cm[at] = clamp512k(self.cm[at].wrapping_add(d));
        self.cm[at + 1] = clamp512k(self.cm[at + 1].wrapping_add((err + 16) >> 5));
        self.cur[b.nib_was & 15] = next_state(self.cxt, b.y);
    }

    #[inline(always)]
    fn predict<const NEW_ROW: bool>(&mut self, b: Bit, h: &[u32; 256], p: &mut [i16; P_LEN]) {
        if NEW_ROW {
            let cxt = h[self.i & 255].wrapping_add(16 * b.c8);
            self.row = next_row(&mut self.ht, self.row, &mut self.cur, self.sizebits, cxt);
        }
        self.cxt = self.cur[b.nib & 15];
        let at = usize::from(self.cxt) * 2;
        let x = i32::from(p[self.j & 255]);
        self.x = x;
        let out = clamp2k(
            self.cm[at]
                .wrapping_mul(x)
                .wrapping_add(self.cm[at + 1].wrapping_mul(64))
                >> 16,
        );
        self.pr = squash_p(out);
        p[self.i & 255] = out as i16;
    }
}

struct SseC {
    i: usize,
    cm: Vec<u32>,
    mask: usize,
    j: usize,
    limit: usize,
    cxt: usize,
}

impl SseC {
    #[inline(always)]
    fn train(&mut self, b: Bit) {
        train(&mut self.cm, self.cxt, self.limit, b.y);
    }

    #[inline(always)]
    fn predict(&mut self, b: Bit, h: &[u32; 256], p: &mut [i16; P_LEN]) {
        let mut cx = (h[self.i & 255].wrapping_add(b.c8) as usize).wrapping_mul(32);
        let pq = (i32::from(p[self.j & 255]) + 992).clamp(0, 1983);
        let wt = pq & 63;
        cx = cx.wrapping_add((pq >> 6) as usize);
        let lo = (self.cm[cx & self.mask] >> 10) as i32;
        let hi = (self.cm[cx.wrapping_add(1) & self.mask] >> 10) as i32;
        self.cxt = cx.wrapping_add((wt >> 5) as usize) & self.mask;
        let out =
            stretch((lo.wrapping_mul(64 - wt).wrapping_add(hi.wrapping_mul(wt)) >> 13) as u32);
        p[self.i & 255] = out as i16;
    }
}

/// The ISSE stage of a pass (out of line: the chain is long and its own registers pay).
#[inline(never)]
fn isse_stage<const TRAIN: bool, const PREDICT: bool, const NEW_ROW: bool>(
    isses: &mut [IsseC],
    b: Bit,
    h: &[u32; 256],
    p: &mut [i16; P_LEN],
) {
    for c in isses {
        if TRAIN {
            c.train(b);
        }
        if PREDICT {
            c.predict::<NEW_ROW>(b, h, p);
        }
    }
}

/// The MIX stage of a pass (out of line, as `isse_stage`).
#[inline(never)]
fn mix_stage<const TRAIN: bool, const PREDICT: bool>(
    mixes: &mut [MixC],
    b: Bit,
    h: &[u32; 256],
    p: &mut [i16; P_LEN],
) {
    for c in mixes {
        if TRAIN {
            c.train(b);
        }
        if PREDICT {
            c.predict(b, h, p);
        }
    }
}

/// One step of the schedule: a range of one type's array.
#[derive(Clone, Copy)]
enum Stage {
    Cm(usize, usize),
    Icm(usize, usize),
    Match(usize, usize),
    Avg(usize, usize),
    Mix2(usize, usize),
    Mix(usize, usize),
    Isse(usize, usize),
    Sse(usize, usize),
}

pub(crate) struct Predictor {
    c8: u32,
    hmap4: u32,
    /// Component outputs (stretched probabilities, within -2048..=2047).
    p: Box<[i16; P_LEN]>,
    h: Box<[u32; 256]>,
    n: usize,
    cms: Vec<CmC>,
    icms: Vec<IcmC>,
    matches: Vec<MatchC>,
    avgs: Vec<AvgC>,
    mix2s: Vec<Mix2C>,
    mixes: Vec<MixC>,
    isses: Vec<IsseC>,
    sses: Vec<SseC>,
    plan: Vec<Stage>,
    /// The probability of a 1 for the next bit, computed after the last one.
    next: u32,
    pub(crate) vm: Vm,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Kind {
    Cm,
    Icm,
    Match,
    Avg,
    Mix2,
    Mix,
    Isse,
    Sse,
}

impl Predictor {
    /// Builds the model of a block whose header has already been validated
    /// (component references, sizes within the memory cap).
    #[allow(clippy::too_many_lines)] // one case per component type
    pub(crate) fn new(header: &Header) -> Self {
        let mut p = Box::new([0i16; P_LEN]);
        let mut pr = Self {
            c8: 1,
            hmap4: 1,
            p: Box::new([0; P_LEN]),
            h: Box::new([0; 256]),
            n: header.n,
            cms: Vec::new(),
            icms: Vec::new(),
            matches: Vec::new(),
            avgs: Vec::new(),
            mix2s: Vec::new(),
            mixes: Vec::new(),
            isses: Vec::new(),
            sses: Vec::new(),
            plan: Vec::new(),
            next: 0,
            vm: Vm::new(&header.hcomp, header.hh, header.hm),
        };
        // (kind, index in its array, has inputs) per component, in index order.
        let mut order: Vec<(Kind, usize, bool)> = Vec::with_capacity(header.n);
        let mut at = 0;
        for i in 0..header.n {
            let t = header.comps[at];
            let len = comp_size(t);
            let mut s = [0u8; 6];
            s[..len].copy_from_slice(&header.comps[at..at + len]);
            at += len;
            let i8 = i & 255;
            match t {
                CONS => p[i8] = ((i32::from(s[1]) - 128) * 4) as i16,
                CM => {
                    order.push((Kind::Cm, pr.cms.len(), false));
                    pr.cms.push(CmC {
                        i: i8,
                        cm: vec![0x8000_0000; 1 << s[1]],
                        mask: (1 << s[1]) - 1,
                        limit: usize::from(s[2]) * 4,
                        cxt: 0,
                    });
                }
                ICM => {
                    order.push((Kind::Icm, pr.icms.len(), false));
                    pr.icms.push(IcmC {
                        i: i8,
                        cm: Box::new(std::array::from_fn(cminit)),
                        ht: vec![0; 64 << s[1]],
                        sizebits: u32::from(s[1]) + 2,
                        row: 0,
                        cur: [0; 16],
                        cxt: 0,
                    });
                }
                MATCH => {
                    let mut ht = vec![0; 1 << s[2]];
                    ht[0] = 1;
                    order.push((Kind::Match, pr.matches.len(), false));
                    pr.matches.push(MatchC {
                        i: i8,
                        cm: vec![0; 1 << s[1]],
                        cm_mask: (1 << s[1]) - 1,
                        ht,
                        ht_mask: (1 << s[2]) - 1,
                        len: 0,
                        off: 0,
                        bit: 0,
                        bitpos: 0,
                        at: 0,
                    });
                }
                AVG => {
                    order.push((Kind::Avg, pr.avgs.len(), true));
                    pr.avgs.push(AvgC {
                        i: i8,
                        j: usize::from(s[1]),
                        k: usize::from(s[2]),
                        w: i32::from(s[3]),
                    });
                }
                MIX2 => {
                    order.push((Kind::Mix2, pr.mix2s.len(), true));
                    pr.mix2s.push(Mix2C {
                        i: i8,
                        a16: vec![32768; 1 << s[1]],
                        mask: (1 << s[1]) - 1,
                        j: usize::from(s[2]),
                        k: usize::from(s[3]),
                        sel: u32::from(s[5]),
                        rate: i32::from(s[4]),
                        cxt: 0,
                        pr: 0,
                        dx: 0,
                    });
                }
                MIX => {
                    let m = usize::from(s[3]);
                    let lanes = m.div_ceil(LANES);
                    let w0 = (65536 / m as u32) as i32;
                    let row: Vec<[[i32; LANES / 2]; 2]> = (0..lanes)
                        .map(|g| {
                            std::array::from_fn(|half| {
                                std::array::from_fn(|k| {
                                    let lane = g * LANES + half * LANES / 2 + k;
                                    if lane < m { w0 } else { 0 }
                                })
                            })
                        })
                        .collect();
                    let w = row.repeat(1usize << s[1]);
                    let w16 = w
                        .iter()
                        .map(|g| {
                            std::array::from_fn(|k| {
                                (g[k / (LANES / 2)][k % (LANES / 2)] >> 8) as i16
                            })
                        })
                        .collect();
                    let keep = (0..lanes)
                        .map(|g| std::array::from_fn(|k| if g * LANES + k < m { -1 } else { 0 }))
                        .collect();
                    order.push((Kind::Mix, pr.mixes.len(), true));
                    pr.mixes.push(MixC {
                        i: i8,
                        w,
                        w16,
                        mask: (1 << s[1]) - 1,
                        lanes,
                        j: usize::from(s[2]),
                        sel: u32::from(s[5]),
                        rate: i32::from(s[4]),
                        cxt: 0,
                        pr: 0,
                        keep,
                        xx: vec![[[0; LANES]; 2]; lanes],
                    });
                }
                ISSE => {
                    order.push((Kind::Isse, pr.isses.len(), true));
                    pr.isses.push(IsseC {
                        i: i8,
                        cm: std::array::from_fn(|k| {
                            if k % 2 == 0 {
                                1 << 15
                            } else {
                                clamp512k(stretch(cminit(k / 2) >> 8) * 1024)
                            }
                        }),
                        ht: vec![0; 64 << s[1]],
                        sizebits: u32::from(s[1]) + 2,
                        j: usize::from(s[2]),
                        row: 0,
                        cur: [0; 16],
                        cxt: 0,
                        pr: 0,
                        x: 0,
                    });
                }
                SSE => {
                    order.push((Kind::Sse, pr.sses.len(), true));
                    // Every context starts with the same 32 interpolation points.
                    let row: [u32; 32] = std::array::from_fn(|j| {
                        ((squash(j as i32 * 64 - 992) as u32) << 17) | u32::from(s[3])
                    });
                    pr.sses.push(SseC {
                        i: i8,
                        cm: row.repeat(1usize << s[1]),
                        mask: (32 << s[1]) - 1,
                        j: usize::from(s[2]),
                        limit: usize::from(s[4]) * 4,
                        cxt: 0,
                    });
                }
                _ => {} // validated away
            }
        }
        let sources = order.iter().filter(|o| !o.2);
        let rest = order.iter().filter(|o| o.2);
        let mut sorted: Vec<(Kind, usize)> = sources.map(|o| (o.0, o.1)).collect();
        // Sources only: group them by type (they are independent of each other).
        sorted.sort_by_key(|&(k, idx)| (k as u8, idx));
        sorted.extend(rest.map(|o| (o.0, o.1)));
        // The arrays must follow schedule order for ranges: re-order each array.
        let mut plan: Vec<(Kind, usize, usize)> = Vec::new();
        let mut perm: Vec<Vec<usize>> = vec![Vec::new(); 8];
        for &(kind, idx) in &sorted {
            let list = &mut perm[kind as usize];
            let pos = list.len();
            list.push(idx);
            match plan.last_mut() {
                Some((k, _, end)) if *k == kind && *end == pos => *end = pos + 1,
                _ => plan.push((kind, pos, pos + 1)),
            }
        }
        reorder(&mut pr.cms, &perm[Kind::Cm as usize]);
        reorder(&mut pr.icms, &perm[Kind::Icm as usize]);
        reorder(&mut pr.matches, &perm[Kind::Match as usize]);
        reorder(&mut pr.avgs, &perm[Kind::Avg as usize]);
        reorder(&mut pr.mix2s, &perm[Kind::Mix2 as usize]);
        reorder(&mut pr.mixes, &perm[Kind::Mix as usize]);
        reorder(&mut pr.isses, &perm[Kind::Isse as usize]);
        reorder(&mut pr.sses, &perm[Kind::Sse as usize]);
        pr.plan = plan
            .into_iter()
            .map(|(k, a, b)| match k {
                Kind::Cm => Stage::Cm(a, b),
                Kind::Icm => Stage::Icm(a, b),
                Kind::Match => Stage::Match(a, b),
                Kind::Avg => Stage::Avg(a, b),
                Kind::Mix2 => Stage::Mix2(a, b),
                Kind::Mix => Stage::Mix(a, b),
                Kind::Isse => Stage::Isse(a, b),
                Kind::Sse => Stage::Sse(a, b),
            })
            .collect();
        pr.p = p;
        let b = pr.bit(0, 0);
        pr.next = pr.pass::<false, true, true>(b);
        pr
    }

    pub(crate) fn is_modeled(&self) -> bool {
        self.n > 0
    }

    /// Probability (0..32767) that the next bit is 1.
    #[inline]
    pub(crate) fn predict(&self) -> u32 {
        self.next
    }

    /// The pass parameters after bit `y` (in nibble slot `nib_was`), with the contexts
    /// as they stand.
    fn bit(&self, y: u32, nib_was: usize) -> Bit {
        let c8 = self.c8;
        Bit {
            y,
            target: (y * 32767) as i32,
            nib_was,
            c8,
            hmap4: self.hmap4,
            nib: (self.hmap4 & 15) as usize,
            new_row: c8 == 1 || (c8 & 0xf0) == 16,
        }
    }

    /// Trains the model on bit `y`; after each whole byte, runs HCOMP for new contexts.
    /// Then predicts the next bit.
    pub(crate) fn update(&mut self, y: u32) -> Result<()> {
        let nib_was = (self.hmap4 & 15) as usize;
        let c8 = 2 * self.c8 + y;
        if c8 >= 256 {
            // Train with the old contexts (MATCH files the byte under its hash), then
            // compute the next byte's.
            let b = self.bit(y, nib_was);
            self.pass::<true, false, false>(b);
            self.vm.run(c8 - 256)?;
            self.hmap4 = 1;
            self.c8 = 1;
            for i in 0..self.n {
                self.h[i & 255] = self.vm.h(i);
            }
            let b = self.bit(y, nib_was);
            self.next = self.pass::<false, true, true>(b);
        } else {
            self.c8 = c8;
            if (16..32).contains(&c8) {
                self.hmap4 = ((self.hmap4 & 0xf) << 5) | (y << 4) | 1;
            } else {
                self.hmap4 = (self.hmap4 & 0x1f0) | (((self.hmap4 & 0xf) * 2 + y) & 0xf);
            }
            let b = self.bit(y, nib_was);
            self.next = if b.new_row {
                self.pass::<true, true, true>(b)
            } else {
                self.pass::<true, true, false>(b)
            };
        }
        Ok(())
    }

    /// One pass over the components in schedule order: each trains on the bit just
    /// coded (`TRAIN`), then predicts the next (`PREDICT`, starting a nibble if
    /// `NEW_ROW`). Returns the prediction.
    #[inline(always)]
    fn pass<const TRAIN: bool, const PREDICT: bool, const NEW_ROW: bool>(&mut self, b: Bit) -> u32 {
        let p = &mut *self.p;
        let h = &*self.h;
        for stage in &self.plan {
            match *stage {
                Stage::Cm(a, z) => {
                    for c in &mut self.cms[a..z] {
                        if TRAIN {
                            c.train(b);
                        }
                        if PREDICT {
                            c.predict(b, h, p);
                        }
                    }
                }
                Stage::Icm(a, z) => {
                    for c in &mut self.icms[a..z] {
                        if TRAIN {
                            c.train(b);
                        }
                        if PREDICT {
                            c.predict::<NEW_ROW>(b, h, p);
                        }
                    }
                }
                Stage::Match(a, z) => {
                    for c in &mut self.matches[a..z] {
                        if TRAIN {
                            c.train(b, h);
                        }
                        if PREDICT {
                            c.predict(p);
                        }
                    }
                }
                Stage::Avg(a, z) => {
                    if PREDICT {
                        for c in &self.avgs[a..z] {
                            c.predict(p);
                        }
                    }
                }
                Stage::Mix2(a, z) => {
                    for c in &mut self.mix2s[a..z] {
                        if TRAIN {
                            c.train(b);
                        }
                        if PREDICT {
                            c.predict(b, h, p);
                        }
                    }
                }
                Stage::Mix(a, z) => {
                    mix_stage::<TRAIN, PREDICT>(&mut self.mixes[a..z], b, h, p);
                }
                Stage::Isse(a, z) => {
                    isse_stage::<TRAIN, PREDICT, NEW_ROW>(&mut self.isses[a..z], b, h, p);
                }
                Stage::Sse(a, z) => {
                    for c in &mut self.sses[a..z] {
                        if TRAIN {
                            c.train(b);
                        }
                        if PREDICT {
                            c.predict(b, h, p);
                        }
                    }
                }
            }
        }
        if PREDICT {
            squash_p(i32::from(p[self.n.wrapping_sub(1) & 255])) as u32
        } else {
            0
        }
    }
}
