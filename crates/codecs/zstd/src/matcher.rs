//! Match finders producing zstd sequences, modelled on the reference strategies.

mod opt;

use crate::{decode::MAX_BLOCK, tables::highbit};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Strategy {
    Fast,
    DoubleFast,
    Greedy,
    Lazy,
    Lazy2,
    /// Lazy2 over a binary tree instead of a hash chain.
    BtLazy2,
    /// Optimal parsing with whole-bit prices.
    BtOpt,
    /// Optimal parsing with fractional prices.
    BtUltra,
    /// `BtUltra`, with the first block planned twice to seed its statistics.
    BtUltra2,
}

#[derive(Debug, Clone, Copy)]
pub(crate) struct Params {
    pub(crate) window_log: u32,
    pub(crate) chain_log: u32,
    pub(crate) hash_log: u32,
    pub(crate) search_log: u32,
    pub(crate) min_match: u32,
    pub(crate) target_len: u32,
    pub(crate) strategy: Strategy,
}

pub(crate) const MAX_LEVEL: i32 = 19;

/// Fast strategies widen their search step every this many bytes without a match.
const STEP_INCR: usize = 1 << 7;

impl Params {
    /// Reference parameters for a frame of `src_len` bytes: the table for its size class
    /// (`ZSTD_defaultCParameters`: over 256 KiB, up to 256 KiB, 128 KiB and 16 KiB), then
    /// shrunk to fit it (`ZSTD_adjustCParams_internal`).
    pub(crate) fn for_level(level: i32, src_len: usize) -> Self {
        let class = usize::from(src_len <= 256 << 10)
            + usize::from(src_len <= 128 << 10)
            + usize::from(src_len <= 16 << 10);
        let (window_log, chain_log, hash_log, search_log, min_match, target_len, strategy) =
            LEVELS[class][(level.clamp(1, MAX_LEVEL) - 1) as usize];
        // The window shrinks to the input (at least 64 bytes), and the tables to the window:
        // the hash to twice its size, the chain (half of it for a binary tree) to its size.
        let src_log = if src_len < 1 << 6 {
            6
        } else {
            highbit(src_len as u32 - 1) + 1
        };
        let window_log = window_log.min(src_log);
        let tree = u32::from(matches!(
            strategy,
            Strategy::BtLazy2 | Strategy::BtOpt | Strategy::BtUltra | Strategy::BtUltra2
        ));
        // The hash-chain searches stop at a match of `target_len`, a shortcut the reference
        // does not take; the small-input rows' lengths (2-8) were tuned without it and cost
        // 4-6 % of output there, so the stop moves out to 32 bytes.
        let target_len = if class > 0
            && matches!(
                strategy,
                Strategy::Greedy | Strategy::Lazy | Strategy::Lazy2
            ) {
            target_len.max(32)
        } else {
            target_len
        };
        Self {
            // The smallest window a frame header can declare.
            window_log: window_log.max(10),
            chain_log: chain_log.min(window_log + tree),
            hash_log: hash_log.min(window_log + 1),
            search_log,
            min_match,
            target_len,
            strategy,
        }
    }
}

/// Window, chain, hash and search logs, minimum match, target length and strategy.
type Row = (u32, u32, u32, u32, u32, u32, Strategy);

/// The reference's compression parameters per input size class and level.
#[rustfmt::skip]
const LEVELS: [[Row; 19]; 4] = {
    use Strategy::{BtLazy2, BtOpt, BtUltra, BtUltra2, DoubleFast, Fast, Greedy, Lazy, Lazy2};
    [
        // Over 256 KiB.
        [
            (19, 13, 14, 1, 7, 0, Fast),
            (20, 15, 16, 1, 6, 0, Fast),
            (21, 16, 17, 1, 5, 0, DoubleFast),
            (21, 18, 18, 1, 5, 0, DoubleFast),
            (21, 18, 19, 3, 5, 2, Greedy),
            (21, 18, 19, 3, 5, 4, Lazy),
            (21, 19, 20, 4, 5, 8, Lazy),
            (21, 19, 20, 4, 5, 16, Lazy2),
            (22, 20, 21, 4, 5, 16, Lazy2),
            (22, 21, 22, 5, 5, 16, Lazy2),
            (22, 21, 22, 6, 5, 16, Lazy2),
            (22, 22, 23, 6, 5, 32, Lazy2),
            (22, 22, 22, 4, 5, 32, BtLazy2),
            (22, 22, 23, 5, 5, 32, BtLazy2),
            (22, 23, 23, 6, 5, 32, BtLazy2),
            (22, 22, 22, 5, 5, 48, BtOpt),
            (23, 23, 22, 5, 4, 64, BtOpt),
            (23, 23, 22, 6, 3, 64, BtUltra),
            (23, 24, 22, 7, 3, 256, BtUltra2),
        ],
        // Up to 256 KiB.
        [
            (18, 13, 14, 1, 6, 0, Fast),
            (18, 14, 14, 1, 5, 0, DoubleFast),
            (18, 16, 16, 1, 4, 0, DoubleFast),
            (18, 16, 17, 3, 5, 2, Greedy),
            (18, 17, 18, 5, 5, 2, Greedy),
            (18, 18, 19, 3, 5, 4, Lazy),
            (18, 18, 19, 4, 4, 4, Lazy),
            (18, 18, 19, 4, 4, 8, Lazy2),
            (18, 18, 19, 5, 4, 8, Lazy2),
            (18, 18, 19, 6, 4, 8, Lazy2),
            (18, 18, 19, 5, 4, 12, BtLazy2),
            (18, 19, 19, 7, 4, 12, BtLazy2),
            (18, 18, 19, 4, 4, 16, BtOpt),
            (18, 18, 19, 4, 3, 32, BtOpt),
            (18, 18, 19, 6, 3, 128, BtOpt),
            (18, 19, 19, 6, 3, 128, BtUltra),
            (18, 19, 19, 8, 3, 256, BtUltra),
            (18, 19, 19, 6, 3, 128, BtUltra2),
            (18, 19, 19, 8, 3, 256, BtUltra2),
        ],
        // Up to 128 KiB.
        [
            (17, 12, 13, 1, 6, 0, Fast),
            (17, 13, 15, 1, 5, 0, Fast),
            (17, 15, 16, 2, 5, 0, DoubleFast),
            (17, 17, 17, 2, 4, 0, DoubleFast),
            (17, 16, 17, 3, 4, 2, Greedy),
            (17, 16, 17, 3, 4, 4, Lazy),
            (17, 16, 17, 3, 4, 8, Lazy2),
            (17, 16, 17, 4, 4, 8, Lazy2),
            (17, 16, 17, 5, 4, 8, Lazy2),
            (17, 16, 17, 6, 4, 8, Lazy2),
            (17, 17, 17, 5, 4, 8, BtLazy2),
            (17, 18, 17, 7, 4, 12, BtLazy2),
            (17, 18, 17, 3, 4, 12, BtOpt),
            (17, 18, 17, 4, 3, 32, BtOpt),
            (17, 18, 17, 6, 3, 256, BtOpt),
            (17, 18, 17, 6, 3, 128, BtUltra),
            (17, 18, 17, 8, 3, 256, BtUltra),
            (17, 18, 17, 10, 3, 512, BtUltra),
            (17, 18, 17, 5, 3, 256, BtUltra2),
        ],
        // Up to 16 KiB.
        [
            (14, 14, 15, 1, 5, 0, Fast),
            (14, 14, 15, 1, 4, 0, Fast),
            (14, 14, 15, 2, 4, 0, DoubleFast),
            (14, 14, 14, 4, 4, 2, Greedy),
            (14, 14, 14, 3, 4, 4, Lazy),
            (14, 14, 14, 4, 4, 8, Lazy2),
            (14, 14, 14, 6, 4, 8, Lazy2),
            (14, 14, 14, 8, 4, 8, Lazy2),
            (14, 15, 14, 5, 4, 8, BtLazy2),
            (14, 15, 14, 9, 4, 8, BtLazy2),
            (14, 15, 14, 3, 4, 12, BtOpt),
            (14, 15, 14, 4, 3, 24, BtOpt),
            (14, 15, 14, 5, 3, 32, BtUltra),
            (14, 15, 15, 6, 3, 64, BtUltra),
            (14, 15, 15, 7, 3, 256, BtUltra),
            (14, 15, 15, 5, 3, 48, BtUltra2),
            (14, 15, 15, 6, 3, 128, BtUltra2),
            (14, 15, 15, 7, 3, 256, BtUltra2),
            (14, 15, 15, 8, 3, 256, BtUltra2),
        ],
    ]
};

#[derive(Debug, Clone, Copy)]
pub(crate) struct Seq {
    pub(crate) lit_len: u32,
    /// RFC 8878 offset value: 1..=3 repeat codes, otherwise offset + 3.
    pub(crate) of_value: u32,
    pub(crate) match_len: u32,
}

/// One block's worth of output from a matcher.
#[derive(Debug, Default)]
pub(crate) struct Block {
    pub(crate) seqs: Vec<Seq>,
    /// Literal bytes are `lit_buf[..lit_len]`; the rest is room for 16-byte copies.
    lit_buf: Vec<u8>,
    lit_len: usize,
}

impl Block {
    pub(crate) fn clear(&mut self) {
        self.seqs.clear();
        self.lit_len = 0;
        if self.lit_buf.len() < MAX_BLOCK + 16 {
            self.lit_buf.resize(MAX_BLOCK + 16, 0);
        }
    }

    pub(crate) fn lits(&self) -> &[u8] {
        &self.lit_buf[..self.lit_len]
    }

    /// Appends `src[from..to]`, copying in 16-byte chunks while the source allows.
    #[inline(always)]
    fn push_lits<S: Src + ?Sized>(&mut self, src: &S, from: usize, to: usize) {
        let n = to - from;
        let at = self.lit_len;
        if n <= 16
            && let Some(chunk) = src.chunk16(from)
        {
            self.lit_buf[at..at + 16].copy_from_slice(&chunk);
        } else {
            self.lit_buf[at..at + n].copy_from_slice(&src.bytes()[from..to]);
        }
        self.lit_len += n;
    }

    /// Emits a match of `len` bytes at `at`, `offset` back, after literals from `anchor`;
    /// picks the repeat code the decoder will resolve and updates `rep` the same way.
    #[inline(always)]
    fn emit<S: Src + ?Sized>(
        &mut self,
        src: &S,
        rep: &mut [u32; 3],
        anchor: usize,
        at: usize,
        offset: u32,
        len: usize,
    ) {
        let lit = at - anchor;
        self.push_lits(src, anchor, at);
        #[cfg(debug_assertions)]
        let mut check = *rep;
        let [r0, r1, r2] = *rep;
        let value = if lit != 0 {
            if offset == r0 {
                1
            } else if offset == r1 {
                *rep = [r1, r0, r2];
                2
            } else if offset == r2 {
                *rep = [r2, r0, r1];
                3
            } else {
                *rep = [offset, r0, r1];
                offset + 3
            }
        } else if offset == r1 {
            *rep = [r1, r0, r2];
            1
        } else if offset == r2 {
            *rep = [r2, r0, r1];
            2
        } else if offset == r0.wrapping_sub(1) {
            *rep = [offset, r0, r1];
            3
        } else {
            *rep = [offset, r0, r1];
            offset + 3
        };
        #[cfg(debug_assertions)]
        {
            let resolved =
                crate::decode::resolve_offset(&mut check, value, lit == 0).expect("valid offset");
            debug_assert_eq!((resolved, check), (offset, *rep));
        }
        self.seqs.push(Seq {
            lit_len: lit as u32,
            of_value: value,
            match_len: len as u32,
        });
    }

    /// A sequence chosen by the optimal parser, whose offset value is already final.
    #[inline(always)]
    fn push_seq(&mut self, src: &[u8], anchor: usize, lit: usize, of_value: u32, len: usize) {
        self.push_lits(src, anchor, anchor + lit);
        self.seqs.push(Seq {
            lit_len: lit as u32,
            of_value,
            match_len: len as u32,
        });
    }

    /// A match at `rep[0]` after at least one literal: the repeat history stays.
    #[inline(always)]
    fn emit_rep0<S: Src + ?Sized>(&mut self, src: &S, anchor: usize, at: usize, len: usize) {
        debug_assert!(at > anchor);
        self.push_lits(src, anchor, at);
        self.seqs.push(Seq {
            lit_len: (at - anchor) as u32,
            of_value: 1,
            match_len: len as u32,
        });
    }

    /// A match at `rep[1]` straight after the previous one: the first two swap.
    #[inline(always)]
    fn emit_rep1_now(&mut self, rep: &mut [u32; 3], len: usize) {
        rep.swap(0, 1);
        self.seqs.push(Seq {
            lit_len: 0,
            of_value: 1,
            match_len: len as u32,
        });
    }
}

/// Byte source of a frame for the match finders.
pub(crate) trait Src {
    fn bytes(&self) -> &[u8];
    fn r32(&self, p: usize) -> u32;
    fn r64(&self, p: usize) -> u64;
    fn byte(&self, p: usize) -> u8;
    /// 16 bytes from `p`, if the source has them.
    fn chunk16(&self, p: usize) -> Option<[u8; 16]>;
    /// Length of the common prefix of `self[a..]` and `self[b..]`, with `a < b <= limit`.
    fn count(&self, a: usize, b: usize, limit: usize) -> usize;
}

impl Src for [u8] {
    #[inline(always)]
    fn bytes(&self) -> &[u8] {
        self
    }

    #[inline(always)]
    fn r32(&self, p: usize) -> u32 {
        read32(self, p)
    }

    #[inline(always)]
    fn r64(&self, p: usize) -> u64 {
        read64(self, p)
    }

    #[inline(always)]
    fn byte(&self, p: usize) -> u8 {
        self[p]
    }

    #[inline(always)]
    fn chunk16(&self, p: usize) -> Option<[u8; 16]> {
        self.get(p..)?.first_chunk().copied()
    }

    #[inline(always)]
    fn count(&self, a: usize, b: usize, limit: usize) -> usize {
        count(self, a, b, limit)
    }
}

/// Frames up to this size are matched in a padded copy (see [`Padded`]).
pub(crate) const PAD_FRAME: usize = 1 << 20;
const PADDED: usize = PAD_FRAME + 32;

/// A fixed-size copy of a small frame: positions are masked to the frame size, which the
/// compiler can prove in bounds, so the match finders' reads carry no bounds checks.
/// Every position used is below the frame length, so the mask never changes one.
type Padded = [u8; PADDED];

impl Src for Padded {
    #[inline(always)]
    fn bytes(&self) -> &[u8] {
        self
    }

    #[inline(always)]
    fn r32(&self, p: usize) -> u32 {
        debug_assert!(p < PAD_FRAME);
        u32::from_le_bytes(*self[p & (PAD_FRAME - 1)..].first_chunk().expect("4 bytes"))
    }

    #[inline(always)]
    fn r64(&self, p: usize) -> u64 {
        debug_assert!(p < PAD_FRAME);
        u64::from_le_bytes(*self[p & (PAD_FRAME - 1)..].first_chunk().expect("8 bytes"))
    }

    #[inline(always)]
    fn byte(&self, p: usize) -> u8 {
        debug_assert!(p < PAD_FRAME);
        self[p & (PAD_FRAME - 1)]
    }

    #[inline(always)]
    fn chunk16(&self, p: usize) -> Option<[u8; 16]> {
        Some(*self[p.min(PAD_FRAME)..].first_chunk().expect("16 bytes"))
    }

    #[inline(always)]
    fn count(&self, mut a: usize, mut b: usize, limit: usize) -> usize {
        debug_assert!(a < b && limit <= PAD_FRAME);
        let start = b;
        while b + 8 <= limit {
            let diff = self.r64(a) ^ self.r64(b);
            if diff != 0 {
                return b - start + (diff.trailing_zeros() / 8) as usize;
            }
            a += 8;
            b += 8;
        }
        while b < limit && self.byte(a) == self.byte(b) {
            a += 1;
            b += 1;
        }
        b - start
    }
}

#[inline(always)]
fn read32(src: &[u8], p: usize) -> u32 {
    u32::from_le_bytes(*src[p..].first_chunk().expect("4 bytes"))
}

#[inline(always)]
fn read64(src: &[u8], p: usize) -> u64 {
    u64::from_le_bytes(*src[p..].first_chunk().expect("8 bytes"))
}

#[inline(always)]
fn hash(v: u64, bits: u32, mls: u32) -> usize {
    let h = match mls {
        4 => u64::from((v as u32).wrapping_mul(2_654_435_761)) << 32,
        5 => (v << 24).wrapping_mul(889_523_592_379),
        6 => (v << 16).wrapping_mul(227_718_039_650_203),
        7 => (v << 8).wrapping_mul(58_295_818_150_454_627),
        _ => v.wrapping_mul(0xCF1B_BCDC_B7A5_6463),
    };
    (h >> (64 - bits)) as usize
}

/// Length of the common prefix of `src[a..]` and `src[b..]`, with `a < b <= limit`.
#[inline(always)]
fn count(src: &[u8], older: usize, newer: usize, limit: usize) -> usize {
    debug_assert!(older < newer);
    let (old, new) = (&src[older..limit], &src[newer..limit]);
    // Most candidates differ within a word: settle those before any setup.
    if let (Some(p), Some(q)) = (old.first_chunk::<8>(), new.first_chunk::<8>()) {
        let diff = u64::from_le_bytes(*p) ^ u64::from_le_bytes(*q);
        if diff != 0 {
            return (diff.trailing_zeros() / 8) as usize;
        }
    }
    // Whole-word steps over exact chunks carry no per-step bounds checks.
    let mut len = 0;
    for (p, q) in old.as_chunks::<16>().0.iter().zip(new.as_chunks::<16>().0) {
        let diff = u128::from_le_bytes(*p) ^ u128::from_le_bytes(*q);
        if diff != 0 {
            return len + (diff.trailing_zeros() / 8) as usize;
        }
        len += 16;
    }
    if let (Some(p), Some(q)) = (old[len..].first_chunk::<8>(), new[len..].first_chunk::<8>()) {
        let diff = u64::from_le_bytes(*p) ^ u64::from_le_bytes(*q);
        if diff != 0 {
            return len + (diff.trailing_zeros() / 8) as usize;
        }
        len += 8;
    }
    len + old[len..]
        .iter()
        .zip(&new[len..])
        .take_while(|(p, q)| p == q)
        .count()
}

/// Hash tables persist across the blocks of one frame.
#[derive(Debug)]
pub(crate) struct Matcher {
    p: Params,
    hash: Vec<u32>,
    chain: Vec<u32>,
    next_insert: usize,
    /// Copy of the current frame for the fast strategies, when it fits.
    padded: Option<Box<Padded>>,
    /// 3-byte match heads for the optimal parsers at minimum match 3.
    hash3: Vec<u32>,
    hash3_log: u32,
    next3: usize,
    opt: opt::Opt,
}

impl Matcher {
    pub(crate) fn new(p: Params) -> Self {
        let mut m = Self {
            p,
            hash: Vec::new(),
            chain: Vec::new(),
            next_insert: 0,
            padded: None,
            hash3: Vec::new(),
            hash3_log: 0,
            next3: 0,
            opt: opt::Opt::default(),
        };
        m.reset(p);
        m
    }

    /// Starts a new frame, reusing the table allocations.
    pub(crate) fn reset(&mut self, p: Params) {
        let chain = match p.strategy {
            Strategy::Fast => 0,
            _ => 1 << p.chain_log,
        };
        let optimal = matches!(
            p.strategy,
            Strategy::BtOpt | Strategy::BtUltra | Strategy::BtUltra2
        );
        self.hash3_log = if optimal && p.min_match == 3 {
            p.window_log.min(opt::HASH3_LOG_MAX)
        } else {
            0
        };
        let hash3 = if self.hash3_log > 0 {
            1 << self.hash3_log
        } else {
            0
        };
        for (table, len) in [
            (&mut self.hash, 1 << p.hash_log),
            (&mut self.chain, chain),
            (&mut self.hash3, hash3),
        ] {
            table.clear();
            table.resize(len, 0);
        }
        self.p = p;
        self.next_insert = 0;
        self.reset_opt();
    }

    /// Finds sequences for `src[start..end]`, using everything before `start` as history.
    pub(crate) fn block(
        &mut self,
        src: &[u8],
        start: usize,
        end: usize,
        rep: &mut [u32; 3],
        out: &mut Block,
    ) {
        out.clear();
        // Matches must end inside the block and hashing reads 8 bytes, so the last 8 bytes of
        // every block are literals.
        let limit = end.saturating_sub(8);
        let fast = matches!(self.p.strategy, Strategy::Fast | Strategy::DoubleFast);
        let tree = matches!(
            self.p.strategy,
            Strategy::BtLazy2 | Strategy::BtOpt | Strategy::BtUltra | Strategy::BtUltra2
        );
        if tree && start > self.next_insert + 384 {
            // After a very long match only the tail end is indexed (as the reference does):
            // inserting every skipped position into the tree costs much and finds little.
            self.next_insert = start - 192.min(start - self.next_insert - 384);
        }
        let anchor = if limit <= start + 1 {
            start
        } else if fast && src.len() <= PAD_FRAME {
            let mut pad = self
                .padded
                .take()
                .unwrap_or_else(|| vec![0; PADDED].into_boxed_slice().try_into().expect("size"));
            if start == 0 {
                pad[..src.len()].copy_from_slice(src);
            }
            let anchor = self.fast_strategy(&*pad, start, end, rep, out);
            self.padded = Some(pad);
            anchor
        } else if fast {
            self.fast_strategy(src, start, end, rep, out)
        } else if matches!(self.p.strategy, Strategy::BtOpt | Strategy::BtUltra) {
            self.optimal(src, start, end, rep, out, false)
        } else if self.p.strategy == Strategy::BtUltra2 {
            self.optimal(src, start, end, rep, out, true)
        } else {
            let depth = match self.p.strategy {
                Strategy::Greedy => 0,
                Strategy::Lazy => 1,
                _ => 2,
            };
            self.lazy(src, start, end, limit, rep, out, depth)
        };
        out.push_lits(src, anchor, end);
    }

    /// Fast or double-fast, specialised per minimum match length so hashing compiles to
    /// straight code.
    fn fast_strategy<S: Src + ?Sized>(
        &mut self,
        src: &S,
        start: usize,
        end: usize,
        rep: &mut [u32; 3],
        out: &mut Block,
    ) -> usize {
        if self.p.strategy == Strategy::Fast {
            match self.p.min_match.clamp(4, 7) {
                4 => self.fast::<4, S>(src, start, end, rep, out),
                5 => self.fast::<5, S>(src, start, end, rep, out),
                6 => self.fast::<6, S>(src, start, end, rep, out),
                _ => self.fast::<7, S>(src, start, end, rep, out),
            }
        } else {
            match self.p.min_match.clamp(4, 7) {
                4 => self.double_fast::<4, S>(src, start, end, rep, out),
                5 => self.double_fast::<5, S>(src, start, end, rep, out),
                6 => self.double_fast::<6, S>(src, start, end, rep, out),
                _ => self.double_fast::<7, S>(src, start, end, rep, out),
            }
        }
    }

    fn window(&self) -> usize {
        1 << self.p.window_log
    }

    /// After a match, keep taking zero-literal matches at the second repeat offset.
    #[inline(always)]
    fn repeat_run(
        src: &[u8],
        rep: &mut [u32; 3],
        ip: &mut usize,
        end: usize,
        limit: usize,
        out: &mut Block,
    ) {
        while *ip < limit {
            let r1 = rep[1] as usize;
            if r1 == 0 || r1 > *ip || read32(src, *ip) != read32(src, *ip - r1) {
                break;
            }
            let len = 4 + count(src, *ip + 4 - r1, *ip + 4, end);
            out.emit(src, rep, *ip, *ip, r1 as u32, len);
            *ip += len;
        }
    }

    /// Single hash table, two positions per step, accelerating over incompressible data
    /// (the reference `ZSTD_compressBlock_fast` loop).
    fn fast<const MLS: u32, S: Src + ?Sized>(
        &mut self,
        src: &S,
        start: usize,
        end: usize,
        rep: &mut [u32; 3],
        out: &mut Block,
    ) -> usize {
        let limit = end - 8;
        let bits = self.p.hash_log;
        let low = end.saturating_sub(self.window());
        let target = self.p.target_len as usize;
        let step_size = target + usize::from(target == 0) + 1;
        let table = &mut self.hash[..];
        let mask = table.len() - 1;
        let h = |p: usize| hash(src.r64(p), bits, MLS) & mask;
        let mut anchor = start;
        let mut ip0 = start + usize::from(start == 0);
        'search: loop {
            let mut step = step_size;
            let mut next_step = ip0 + STEP_INCR;
            let mut ip1 = ip0 + 1;
            let mut ip2 = ip0 + step;
            let mut ip3 = ip2 + 1;
            if ip3 >= limit {
                break;
            }
            let mut h0 = h(ip0);
            let mut h1 = h(ip1);
            let mut idx = table[h0] as usize;
            let r0 = rep[0] as usize;
            let current;
            let (mut at, mut from, mut len);
            loop {
                table[h0] = ip0 as u32;
                if r0.wrapping_sub(1) < ip2 && src.r32(ip2) == src.r32(ip2 - r0) {
                    current = ip0;
                    (at, from) = (ip2, ip2 - r0);
                    let back = usize::from(from > 0 && src.byte(at - 1) == src.byte(from - 1));
                    (at, from) = (at - back, from - back);
                    len = 4 + back;
                    len += src.count(from + len, at + len, end);
                    table[h1] = ip1 as u32;
                    out.emit_rep0(src, anchor, at, len);
                    break;
                }
                if idx >= low && src.r32(idx) == src.r32(ip0) {
                    table[h1] = ip1 as u32;
                    current = ip0;
                    (at, from, len) = (ip0, idx, 4);
                    Self::found(src, anchor, &mut at, &mut from, &mut len, end);
                    out.emit(src, rep, anchor, at, (at - from) as u32, len);
                    break;
                }
                idx = table[h1] as usize;
                h0 = h1;
                h1 = h(ip2);
                (ip0, ip1, ip2) = (ip1, ip2, ip3);
                table[h0] = ip0 as u32;
                if idx >= low && src.r32(idx) == src.r32(ip0) {
                    // ip1 may lie past where the match ends; only insert it when it cannot.
                    if step <= 4 {
                        table[h1] = ip1 as u32;
                    }
                    current = ip0;
                    (at, from, len) = (ip0, idx, 4);
                    Self::found(src, anchor, &mut at, &mut from, &mut len, end);
                    out.emit(src, rep, anchor, at, (at - from) as u32, len);
                    break;
                }
                idx = table[h1] as usize;
                h0 = h1;
                h1 = h(ip2);
                (ip0, ip1) = (ip1, ip2);
                (ip2, ip3) = (ip0 + step, ip1 + step);
                if ip2 >= next_step {
                    step += 1;
                    next_step += STEP_INCR;
                }
                if ip3 >= limit {
                    break 'search;
                }
            }
            ip0 = at + len;
            anchor = ip0;
            if ip0 <= limit {
                table[h(current + 2)] = (current + 2) as u32;
                table[h(ip0 - 2)] = (ip0 - 2) as u32;
                while ip0 <= limit {
                    let r1 = rep[1] as usize;
                    if r1.wrapping_sub(1) >= ip0 || src.r32(ip0) != src.r32(ip0 - r1) {
                        break;
                    }
                    let len = 4 + src.count(ip0 + 4 - r1, ip0 + 4, end);
                    out.emit_rep1_now(rep, len);
                    table[h(ip0)] = ip0 as u32;
                    ip0 += len;
                    anchor = ip0;
                }
            }
        }
        anchor
    }

    /// Extends a new-offset match of `len` known bytes backwards over the pending literals
    /// and forwards to its end.
    #[inline(always)]
    fn found<S: Src + ?Sized>(
        src: &S,
        anchor: usize,
        at: &mut usize,
        from: &mut usize,
        len: &mut usize,
        end: usize,
    ) {
        debug_assert!(*from < *at);
        *len += src.count(*from + *len, *at + *len, end);
        while *at > anchor && *from > 0 && src.byte(*at - 1) == src.byte(*from - 1) {
            *at -= 1;
            *from -= 1;
            *len += 1;
        }
    }

    /// Long (8-byte) and short hash tables (the reference `ZSTD_compressBlock_doubleFast`).
    fn double_fast<const MLS: u32, S: Src + ?Sized>(
        &mut self,
        src: &S,
        start: usize,
        end: usize,
        rep: &mut [u32; 3],
        out: &mut Block,
    ) -> usize {
        let limit = end - 8;
        let (long_bits, short_bits) = (self.p.hash_log, self.p.chain_log);
        let low = end.saturating_sub(self.window());
        let (htab, ctab) = (&mut self.hash[..], &mut self.chain[..]);
        let (hmask, cmask) = (htab.len() - 1, ctab.len() - 1);
        let hl = |p: usize| hash(src.r64(p), long_bits, 8) & hmask;
        let hs = |p: usize| hash(src.r64(p), short_bits, MLS) & cmask;
        let mut anchor = start;
        let mut ip = start + usize::from(start == 0);
        'search: while ip < limit {
            let mut step = 1;
            let mut next_step = ip + STEP_INCR;
            let mut ip1 = ip + step;
            let mut hl0 = hl(ip);
            let mut long0 = htab[hl0] as usize;
            let mut current;
            loop {
                let hs0 = hs(ip);
                let short0 = ctab[hs0] as usize;
                current = ip;
                htab[hl0] = ip as u32;
                ctab[hs0] = ip as u32;
                let r0 = rep[0] as usize;
                if r0.wrapping_sub(1) < ip + 1 && src.r32(ip + 1) == src.r32(ip + 1 - r0) {
                    let len = 4 + src.count(ip + 5 - r0, ip + 5, end);
                    out.emit_rep0(src, anchor, ip + 1, len);
                    ip += 1 + len;
                    break;
                }
                let hl1 = hl(ip1);
                let (mut at, mut from, mut len);
                if long0 >= low && src.r64(long0) == src.r64(ip) {
                    (at, from, len) = (ip, long0, 8);
                } else {
                    let long1 = htab[hl1] as usize;
                    if short0 >= low && src.r32(short0) == src.r32(ip) {
                        // A long match one byte later usually beats the short one.
                        let hl3 = hl(ip + 1);
                        let long_next = htab[hl3] as usize;
                        htab[hl3] = (ip + 1) as u32;
                        if long_next >= low && src.r64(long_next) == src.r64(ip + 1) {
                            (at, from, len) = (ip + 1, long_next, 8);
                        } else {
                            (at, from, len) = (ip, short0, 4);
                        }
                    } else {
                        if ip1 >= next_step {
                            step += 1;
                            next_step += STEP_INCR;
                        }
                        ip = ip1;
                        ip1 += step;
                        hl0 = hl1;
                        long0 = long1;
                        if ip1 > limit {
                            break 'search;
                        }
                        continue;
                    }
                }
                Self::found(src, anchor, &mut at, &mut from, &mut len, end);
                // Only safe while ip1 is certainly before the match end.
                if step < 4 {
                    htab[hl1] = ip1 as u32;
                }
                out.emit(src, rep, anchor, at, (at - from) as u32, len);
                ip = at + len;
                break;
            }
            anchor = ip;
            if ip <= limit {
                let i = current + 2;
                htab[hl(i)] = i as u32;
                htab[hl(ip - 2)] = (ip - 2) as u32;
                ctab[hs(i)] = i as u32;
                ctab[hs(ip - 1)] = (ip - 1) as u32;
                while ip <= limit {
                    let r1 = rep[1] as usize;
                    if r1.wrapping_sub(1) >= ip || src.r32(ip) != src.r32(ip - r1) {
                        break;
                    }
                    let len = 4 + src.count(ip + 4 - r1, ip + 4, end);
                    out.emit_rep1_now(rep, len);
                    ctab[hs(ip)] = ip as u32;
                    htab[hl(ip)] = ip as u32;
                    ip += len;
                    anchor = ip;
                }
            }
        }
        anchor
    }

    fn insert_upto(&mut self, src: &[u8], target: usize) {
        let (bits, mls, mask) = (
            self.p.hash_log,
            self.p.min_match.clamp(4, 7),
            self.chain.len() - 1,
        );
        for p in self.next_insert..target {
            let h = hash(read64(src, p), bits, mls);
            self.chain[p & mask] = self.hash[h];
            self.hash[h] = p as u32;
        }
        self.next_insert = self.next_insert.max(target);
    }

    /// Best `(len, offset)` at `ip` from the hash chain.
    fn search(&mut self, src: &[u8], ip: usize, end: usize) -> (usize, usize) {
        if self.p.strategy == Strategy::BtLazy2 {
            return self.dubt_search(src, ip, end);
        }
        self.insert_upto(src, ip);
        let mls = self.p.min_match.clamp(4, 7) as usize;
        let mask = self.chain.len() - 1;
        let lowest = ip.saturating_sub(self.window().min(self.chain.len()));
        let target = self.p.target_len.max(1) as usize;
        let mut cand = self.hash[hash(read64(src, ip), self.p.hash_log, mls as u32)] as usize;
        let (mut best, mut best_off) = (mls - 1, 0);
        let mut attempts = 1usize << self.p.search_log;
        while attempts > 0 && cand < ip && cand >= lowest && cand > 0 {
            if src[cand + best] == src[ip + best] && read32(src, cand) == read32(src, ip) {
                let len = count(src, cand, ip, end);
                if len > best {
                    best = len;
                    best_off = ip - cand;
                    if len >= target || ip + len == end {
                        break;
                    }
                }
            }
            let next = self.chain[cand & mask] as usize;
            if next >= cand {
                break;
            }
            cand = next;
            attempts -= 1;
        }
        if best_off == 0 {
            (0, 0)
        } else {
            (best, best_off)
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn lazy(
        &mut self,
        src: &[u8],
        start: usize,
        end: usize,
        limit: usize,
        rep: &mut [u32; 3],
        out: &mut Block,
        depth: u32,
    ) -> usize {
        let mut anchor = start;
        let mut ip = start + usize::from(start == 0);
        let rep_len = |rep: &[u32; 3], at: usize| {
            let r0 = rep[0] as usize;
            if r0 > 0 && r0 <= at && at < limit && read32(src, at) == read32(src, at - r0) {
                4 + count(src, at + 4 - r0, at + 4, end)
            } else {
                0
            }
        };
        // Cost proxy: longer is better, larger offsets cost more bits.
        let gain = |len: usize, off: usize, rep0: u32| -> i64 {
            let value = if off == rep0 as usize { 1 } else { off + 3 };
            (len as u64 * 4).cast_signed() - i64::from(highbit(value as u32))
        };
        while ip < limit {
            let (mut len, mut off, mut at) = (0usize, 0usize, ip + 1);
            let r = rep_len(rep, ip + 1);
            if r >= 4 {
                (len, off) = (r, rep[0] as usize);
            }
            if depth > 0 || len == 0 {
                let (l2, o2) = self.search(src, ip, end);
                if l2 > len {
                    (len, off, at) = (l2, o2, ip);
                }
            }
            if len < 4 {
                ip += 1 + ((ip - anchor) >> 8);
                continue;
            }
            // Lazy evaluation: would a match starting one or two bytes later pay off?
            let mut probe = ip;
            let better = |probe: usize,
                          bonus: i64,
                          len: &mut usize,
                          off: &mut usize,
                          at: &mut usize,
                          rep: &[u32; 3],
                          me: &mut Self| {
                let r = rep_len(rep, probe);
                let mut found = false;
                if r >= 4 && gain(r, rep[0] as usize, rep[0]) > gain(*len, *off, rep[0]) + 1 {
                    (*len, *off, *at) = (r, rep[0] as usize, probe);
                    found = true;
                }
                let (l2, o2) = me.search(src, probe, end);
                if l2 >= 4 && gain(l2, o2, rep[0]) > gain(*len, *off, rep[0]) + bonus {
                    (*len, *off, *at) = (l2, o2, probe);
                    found = true;
                }
                found
            };
            while depth > 0 && probe + 1 < limit {
                probe += 1;
                if better(probe, 4, &mut len, &mut off, &mut at, rep, self) {
                    continue;
                }
                if depth == 2 && probe + 1 < limit {
                    probe += 1;
                    if better(probe, 7, &mut len, &mut off, &mut at, rep, self) {
                        continue;
                    }
                }
                break;
            }
            if off != rep[0] as usize {
                while at > anchor && at > off && src[at - 1] == src[at - 1 - off] {
                    at -= 1;
                    len += 1;
                }
            }
            out.emit(src, rep, anchor, at, off as u32, len);
            ip = at + len;
            Self::repeat_run(src, rep, &mut ip, end, limit, out);
            anchor = ip;
        }
        anchor
    }
}
