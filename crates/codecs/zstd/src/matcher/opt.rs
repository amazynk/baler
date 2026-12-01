//! Binary-tree match finder and price-driven optimal parser: the reference btlazy2 search
//! and the btopt / btultra / btultra2 strategies, ported from zstd's `zstd_opt.c`
//! (BSD-licensed, see THIRD-PARTY-NOTICES.md).
//!
//! The tree keeps, for every position, the earlier positions with the same hash sorted by
//! their suffixes, so one descent finds the longest matches at every length; the parser
//! then prices each way of covering the next stretch of input with literals and matches
//! (bit costs from adaptive symbol statistics) and keeps the cheapest.

// Prices are in 1/256 bits and codes, lengths and logs are small: `i32` holds them all.
#![allow(clippy::cast_possible_wrap)]

use super::{Block, Matcher, count, hash, read32, read64};
use crate::{
    decode::MAX_BLOCK,
    tables::{LL_BITS, MAX_LL, MAX_ML, MAX_OF, ML_BITS, highbit, ll_code, ml_code},
};

/// Longest stretch the parser plans at once (`ZSTD_OPT_NUM`).
const OPT_NUM: usize = 1 << 12;
/// Prices are in 1/256 bits.
const BIT: i32 = 1 << 8;
const MAX_PRICE: i32 = 1 << 30;
/// Blocks this small use fixed prices when nothing is known yet.
const PREDEF_THRESHOLD: usize = 8;
pub(super) const HASH3_LOG_MAX: u32 = 17;
/// Second link of a tree node not yet sorted (btlazy2).
const UNSORTED: u32 = 1;

/// One candidate: `off` is an RFC 8878 offset value (1..=3 repeat codes, else offset + 3).
#[derive(Debug, Clone, Copy, Default)]
struct Cand {
    off: u32,
    len: u32,
}

/// A parse position. While planning it holds a "stretch" ending here: a match of `mlen`
/// (none at the start) followed by `litlen` literals, with the repeat offsets after it.
#[derive(Debug, Clone, Copy, Default)]
struct Node {
    price: i32,
    off: u32,
    mlen: u32,
    litlen: u32,
    rep: [u32; 3],
}

/// Symbol statistics and planning buffers, kept across the blocks of a frame.
#[derive(Debug)]
pub(super) struct Opt {
    lit_freq: [u32; 256],
    ll_freq: [u32; MAX_LL + 1],
    ml_freq: [u32; MAX_ML + 1],
    of_freq: [u32; MAX_OF + 1],
    lit_sum: u32,
    ll_sum: u32,
    ml_sum: u32,
    of_sum: u32,
    lit_base: i32,
    ll_base: i32,
    ml_base: i32,
    of_base: i32,
    predef: bool,
    /// Prices per offset, match-length and literal-length code, refreshed with the
    /// statistics (unused while `predef`).
    of_price: [i32; 32],
    ml_price: [i32; 64],
    ll_price: [i32; 64],
    /// Fractional bit weights (btultra and up) instead of whole bits.
    frac: bool,
    /// The reference `optLevel`: 0 for btopt, 2 for btultra(2).
    level: u32,
    nodes: Vec<Node>,
    matches: Vec<Cand>,
}

impl Default for Opt {
    fn default() -> Self {
        Self {
            lit_freq: [0; 256],
            ll_freq: [0; MAX_LL + 1],
            ml_freq: [0; MAX_ML + 1],
            of_freq: [0; MAX_OF + 1],
            lit_sum: 0,
            ll_sum: 0,
            ml_sum: 0,
            of_sum: 0,
            lit_base: 0,
            ll_base: 0,
            ml_base: 0,
            of_base: 0,
            predef: false,
            of_price: [0; 32],
            ml_price: [0; 64],
            ll_price: [0; 64],
            frac: false,
            level: 0,
            nodes: Vec::new(),
            matches: Vec::new(),
        }
    }
}

#[inline(always)]
fn bit_weight(stat: u32) -> i32 {
    (highbit(stat + 1) as i32) * BIT
}

/// Approximates `log2(stat + 1)` with 8 fractional bits.
#[inline(always)]
fn frac_weight(raw: u32) -> i32 {
    let stat = raw + 1;
    let hb = highbit(stat);
    (hb as i32) * BIT + ((stat << 8) >> hb) as i32
}

/// Halves (by `shift`) every count; the result is the new total.
fn downscale(table: &mut [u32], shift: u32, keep_all: bool) -> u32 {
    let mut sum = 0;
    for t in table {
        let base = if keep_all { 1 } else { u32::from(*t > 0) };
        *t = base + (*t >> shift);
        sum += *t;
    }
    sum
}

/// Scales a table down so its total is around `1 << log`.
fn rescale(table: &mut [u32], log: u32) -> u32 {
    let sum: u32 = table.iter().sum();
    let factor = sum >> log;
    if factor <= 1 {
        return sum;
    }
    downscale(table, highbit(factor), true)
}

/// The repeat offsets after a sequence with offset value `off` (decoder semantics).
#[inline(always)]
fn new_rep(rep: [u32; 3], off: u32, ll0: bool) -> [u32; 3] {
    if off > 3 {
        return [off - 3, rep[0], rep[1]];
    }
    let code = off - 1 + u32::from(ll0);
    match code {
        0 => rep,
        1 => [rep[1], rep[0], rep[2]],
        2 => [rep[2], rep[0], rep[1]],
        _ => [rep[0].wrapping_sub(1), rep[0], rep[1]],
    }
}

#[inline(always)]
fn hash3(src: &[u8], p: usize, log: u32) -> usize {
    ((read32(src, p) << 8).wrapping_mul(506_832_829) >> (32 - log)) as usize
}

impl Opt {
    #[inline(always)]
    fn weight(&self, stat: u32) -> i32 {
        if self.frac {
            frac_weight(stat)
        } else {
            bit_weight(stat)
        }
    }

    fn set_base_prices(&mut self) {
        self.lit_base = self.weight(self.lit_sum);
        self.ll_base = self.weight(self.ll_sum);
        self.ml_base = self.weight(self.ml_sum);
        self.of_base = self.weight(self.of_sum);
        for c in 0..=MAX_OF {
            let mut price = c as i32 * BIT + self.of_base - self.weight(self.of_freq[c]);
            if self.level < 2 && c >= 20 {
                // Long offsets cost the decoder cache misses; the lighter modes avoid them.
                price += (c as i32 - 19) * 2 * BIT;
            }
            self.of_price[c] = price;
        }
        for c in 0..=MAX_ML {
            self.ml_price[c] =
                i32::from(ML_BITS[c]) * BIT + self.ml_base - self.weight(self.ml_freq[c]) + BIT / 5;
        }
        for c in 0..=MAX_LL {
            self.ll_price[c] =
                i32::from(LL_BITS[c]) * BIT + self.ll_base - self.weight(self.ll_freq[c]);
        }
    }

    /// Prepares the statistics for a new block: seeded from its bytes in the first block of
    /// a frame, otherwise the previous blocks' counts scaled down.
    fn start_block(&mut self, block: &[u8]) {
        self.predef = false;
        if self.ll_sum == 0 {
            self.predef = block.len() <= PREDEF_THRESHOLD;
            self.lit_freq = [0; 256];
            for &b in block {
                self.lit_freq[usize::from(b)] += 1;
            }
            self.lit_sum = downscale(&mut self.lit_freq, 8, false);
            self.ll_freq = [1; MAX_LL + 1];
            self.ll_freq[0] = 4;
            self.ll_freq[1] = 2;
            self.ll_sum = self.ll_freq.iter().sum();
            self.ml_freq = [1; MAX_ML + 1];
            self.ml_sum = self.ml_freq.iter().sum();
            self.of_freq = [1; MAX_OF + 1];
            self.of_freq[..11].copy_from_slice(&[6, 2, 1, 1, 2, 3, 4, 4, 4, 3, 2]);
            self.of_sum = self.of_freq.iter().sum();
        } else {
            self.lit_sum = rescale(&mut self.lit_freq, 12);
            self.ll_sum = rescale(&mut self.ll_freq, 11);
            self.ml_sum = rescale(&mut self.ml_freq, 11);
            self.of_sum = rescale(&mut self.of_freq, 11);
        }
        self.set_base_prices();
    }

    #[inline(always)]
    fn lit_price(&self, b: u8) -> i32 {
        if self.predef {
            return 6 * BIT;
        }
        let w = self
            .weight(self.lit_freq[usize::from(b)])
            .min(self.lit_base - BIT);
        self.lit_base - w
    }

    #[inline(always)]
    fn ll_price(&self, ll: u32) -> i32 {
        if self.predef {
            return self.weight(ll);
        }
        if ll as usize >= MAX_BLOCK {
            return BIT + self.ll_price(MAX_BLOCK as u32 - 1);
        }
        self.ll_price[usize::from(ll_code(ll)) & 63]
    }

    /// Price change from growing a literal run to `ll`.
    #[inline(always)]
    fn ll_inc(&self, ll: u32) -> i32 {
        self.ll_price(ll) - self.ll_price(ll - 1)
    }

    /// The offset's share of a match price; plus [`Self::len_price`] is the whole.
    #[inline(always)]
    fn off_price(&self, off: u32) -> i32 {
        let of_code = highbit(off);
        if self.predef {
            return (16 + of_code as i32) * BIT;
        }
        self.of_price[of_code as usize & 31]
    }

    #[inline(always)]
    fn len_price(&self, mlen: u32) -> i32 {
        if self.predef {
            return self.weight(mlen - 3);
        }
        self.ml_price[usize::from(ml_code(mlen - 3)) & 63]
    }

    fn update_stats(&mut self, lits: &[u8], off: u32, mlen: u32) {
        for &b in lits {
            self.lit_freq[usize::from(b)] += 2;
        }
        self.lit_sum += 2 * lits.len() as u32;
        self.ll_freq[usize::from(ll_code(lits.len() as u32))] += 1;
        self.ll_sum += 1;
        self.of_freq[highbit(off) as usize] += 1;
        self.of_sum += 1;
        self.ml_freq[usize::from(ml_code(mlen - 3))] += 1;
        self.ml_sum += 1;
    }
}

impl Matcher {
    /// Forgets the symbol statistics: the next block starts a frame.
    pub(super) fn reset_opt(&mut self) {
        self.opt.ll_sum = 0;
        self.next3 = 0;
    }

    fn mls(&self) -> u32 {
        self.p.min_match.clamp(3, 6)
    }

    /// Lowest position a match may start at from `curr` (position 0 doubles as "empty").
    #[inline(always)]
    fn match_low(&self, curr: usize) -> usize {
        curr.saturating_sub(self.window()).max(1)
    }

    /// Adds `idx` to the tree (`ZSTD_insertBt1`); returns how far insertion may skip ahead.
    fn insert_bt(&mut self, src: &[u8], idx: usize, end: usize) -> usize {
        let mask = (1usize << (self.p.chain_log - 1)) - 1;
        let h = hash(read64(src, idx), self.p.hash_log, self.mls().max(4)) & (self.hash.len() - 1);
        let mut m = self.hash[h] as usize;
        self.hash[h] = idx as u32;
        let low = self.match_low(idx);
        let bt_low = idx.saturating_sub(mask);
        let bt = &mut self.chain[..];
        // A power of two: masking proves every index in bounds.
        let bm = bt.len() - 1;
        // Ends at `end`, so the byte after a common prefix that stops short is in bounds.
        let win = &src[..end];
        let (mut small, mut large) = (2 * (idx & mask), 2 * (idx & mask) + 1);
        let (mut small_len, mut large_len) = (0usize, 0usize);
        let mut best = 8;
        let mut match_end = idx + 9;
        let mut compares = 1u32 << self.p.search_log;
        // `usize::MAX` stands for a discarded link.
        while compares > 0 && m >= low {
            compares -= 1;
            let next = 2 * (m & mask);
            let mut len = small_len.min(large_len);
            len += count(src, m + len, idx + len, end);
            if len > best {
                best = len;
                if len > match_end - m {
                    match_end = m + len;
                }
            }
            if idx + len >= end {
                // Equal up to the end: no way to order them.
                break;
            }
            if win[m + len] < win[idx + len] {
                bt[small & bm] = m as u32;
                small_len = len;
                if m <= bt_low {
                    small = usize::MAX;
                    break;
                }
                small = next + 1;
                m = bt[(next + 1) & bm] as usize;
            } else {
                bt[large & bm] = m as u32;
                large_len = len;
                if m <= bt_low {
                    large = usize::MAX;
                    break;
                }
                large = next;
                m = bt[next & bm] as usize;
            }
        }
        for slot in [small, large] {
            if let Some(s) = bt.get_mut(slot) {
                *s = 0;
            }
        }
        // Inside long repeats, inserting every position costs much and finds nothing new.
        let skip = if best > 384 { (best - 384).min(192) } else { 0 };
        skip.max(match_end - (idx + 8))
    }

    fn update_tree(&mut self, src: &[u8], ip: usize, end: usize) {
        let mut idx = self.next_insert;
        while idx < ip {
            idx += self.insert_bt(src, idx, end);
        }
        self.next_insert = ip;
    }

    /// Earliest candidate for a 3-byte match at `ip`, indexing everything before it.
    fn hash3_candidate(&mut self, src: &[u8], ip: usize) -> usize {
        let log = self.hash3_log;
        let mask = self.hash3.len() - 1;
        for i in self.next3..ip {
            self.hash3[hash3(src, i, log) & mask] = i as u32;
        }
        self.next3 = self.next3.max(ip);
        self.hash3[hash3(src, ip, log) & mask] as usize
    }

    /// Every match at `ip` longer than all before it, shortest first, into `opt.matches`
    /// (`ZSTD_btGetAllMatches`), repeat offsets `rep` first (`ll0`: no literals before).
    /// Inserts `ip` and everything before it into the tree.
    #[allow(clippy::too_many_lines)]
    fn bt_matches(
        &mut self,
        src: &[u8],
        ip: usize,
        end: usize,
        rep: [u32; 3],
        ll0: bool,
        min_len: usize,
    ) -> usize {
        self.opt.matches.clear();
        if ip < self.next_insert {
            // Skipped as part of a long match already found.
            return 0;
        }
        self.update_tree(src, ip, end);
        let mls = self.mls() as usize;
        let low = self.match_low(ip);
        let mask = (1usize << (self.p.chain_log - 1)) - 1;
        let bt_low = ip.saturating_sub(mask);
        let sufficient = (self.p.target_len as usize).min(OPT_NUM - 1);
        let mut best = min_len - 1;
        let wlow = ip.saturating_sub(self.window());
        let matches = &mut self.opt.matches;
        {
            let min = if mls == 3 { 3 } else { 4 };
            let shift = if min == 3 { 8 } else { 0 };
            let head = read32(src, ip) << shift;
            for code in usize::from(ll0)..3 + usize::from(ll0) {
                let off = if code == 3 {
                    rep[0].wrapping_sub(1)
                } else {
                    rep[code]
                } as usize;
                if off.wrapping_sub(1) >= ip
                    || ip - off < wlow
                    || read32(src, ip - off) << shift != head
                {
                    continue;
                }
                let len = min + count(src, ip + min - off, ip + min, end);
                if len > best {
                    best = len;
                    matches.push(Cand {
                        off: (code - usize::from(ll0) + 1) as u32,
                        len: len as u32,
                    });
                    if len > sufficient || ip + len == end {
                        return matches.len();
                    }
                }
            }
        }
        if mls == 3 && best < 3 {
            let m = self.hash3_candidate(src, ip);
            let matches = &mut self.opt.matches;
            if m >= low && m < ip && ip - m < 1 << 18 {
                let len = count(src, m, ip, end);
                if len >= 3 {
                    best = len;
                    matches.push(Cand {
                        off: (ip - m + 3) as u32,
                        len: len as u32,
                    });
                    if len > sufficient || ip + len == end {
                        self.next_insert = ip + 1;
                        return 1;
                    }
                }
            }
        }
        let h = hash(read64(src, ip), self.p.hash_log, mls.max(4) as u32) & (self.hash.len() - 1);
        let mut m = self.hash[h] as usize;
        self.hash[h] = ip as u32;
        let bt = &mut self.chain[..];
        // A power of two: masking proves every index in bounds.
        let bm = bt.len() - 1;
        // Ends at `end`, so the byte after a common prefix that stops short is in bounds.
        let win = &src[..end];
        let matches = &mut self.opt.matches;
        let (mut small, mut large) = (2 * (ip & mask), 2 * (ip & mask) + 1);
        let (mut small_len, mut large_len) = (0usize, 0usize);
        let mut match_end = ip + 9;
        let mut compares = 1u32 << self.p.search_log;
        while compares > 0 && m >= low {
            compares -= 1;
            let next = 2 * (m & mask);
            let mut len = small_len.min(large_len);
            len += count(src, m + len, ip + len, end);
            if len > best {
                if len > match_end - m {
                    match_end = m + len;
                }
                best = len;
                matches.push(Cand {
                    off: (ip - m + 3) as u32,
                    len: len as u32,
                });
                if len > OPT_NUM {
                    // Long enough; the tree misses a little to stay consistent.
                    break;
                }
            }
            if ip + len >= end {
                break;
            }
            if win[m + len] < win[ip + len] {
                bt[small & bm] = m as u32;
                small_len = len;
                if m <= bt_low {
                    small = usize::MAX;
                    break;
                }
                small = next + 1;
                m = bt[(next + 1) & bm] as usize;
            } else {
                bt[large & bm] = m as u32;
                large_len = len;
                if m <= bt_low {
                    large = usize::MAX;
                    break;
                }
                large = next;
                m = bt[next & bm] as usize;
            }
        }
        for slot in [small, large] {
            if let Some(s) = bt.get_mut(slot) {
                *s = 0;
            }
        }
        self.next_insert = match_end - 8;
        matches.len()
    }

    /// Links positions up to `ip` into their hash chains, marked as not yet sorted into
    /// the tree (`ZSTD_updateDUBT`).
    fn update_dubt(&mut self, src: &[u8], ip: usize) {
        let mask = (1usize << (self.p.chain_log - 1)) - 1;
        let (hm, bm) = (self.hash.len() - 1, self.chain.len() - 1);
        let mls = self.mls().max(4);
        for idx in self.next_insert..ip {
            let h = hash(read64(src, idx), self.p.hash_log, mls) & hm;
            let node = 2 * (idx & mask);
            self.chain[node & bm] = self.hash[h];
            self.chain[(node + 1) & bm] = UNSORTED;
            self.hash[h] = idx as u32;
        }
        self.next_insert = self.next_insert.max(ip);
    }

    /// Sorts the already chained position `curr` into the tree (`ZSTD_insertDUBT1`).
    fn insert_dubt(&mut self, src: &[u8], curr: usize, end: usize, compares: u32, bt_low: usize) {
        let mask = (1usize << (self.p.chain_log - 1)) - 1;
        let low = curr.saturating_sub(self.window());
        let bt = &mut self.chain[..];
        let bm = bt.len() - 1;
        let win = &src[..end];
        let (mut small, mut large) = (2 * (curr & mask), 2 * (curr & mask) + 1);
        // Unsorted: the first link is the next candidate, the second is free.
        let mut m = bt[small & bm] as usize;
        let (mut small_len, mut large_len) = (0usize, 0usize);
        let mut compares = compares;
        while compares > 0 && m > low {
            compares -= 1;
            let next = 2 * (m & mask);
            let mut len = small_len.min(large_len);
            len += count(src, m + len, curr + len, end);
            if curr + len >= end {
                break;
            }
            if win[m + len] < win[curr + len] {
                bt[small & bm] = m as u32;
                small_len = len;
                if m <= bt_low {
                    small = usize::MAX;
                    break;
                }
                small = next + 1;
                m = bt[(next + 1) & bm] as usize;
            } else {
                bt[large & bm] = m as u32;
                large_len = len;
                if m <= bt_low {
                    large = usize::MAX;
                    break;
                }
                large = next;
                m = bt[next & bm] as usize;
            }
        }
        for slot in [small, large] {
            if let Some(s) = bt.get_mut(slot) {
                *s = 0;
            }
        }
    }

    /// btlazy2's search (`ZSTD_DUBT_findBestMatch`): positions join the tree unsorted and
    /// are sorted in batches only when a search reaches them, so the ones a match skips
    /// cost almost nothing. Returns `(len, offset)`.
    pub(super) fn dubt_search(&mut self, src: &[u8], ip: usize, end: usize) -> (usize, usize) {
        if ip < self.next_insert {
            return (0, 0);
        }
        self.update_dubt(src, ip);
        let mask = (1usize << (self.p.chain_log - 1)) - 1;
        let h = hash(read64(src, ip), self.p.hash_log, self.mls().max(4)) & (self.hash.len() - 1);
        let low = ip.saturating_sub(self.window());
        let bt_low = ip.saturating_sub(mask);
        let unsort_limit = bt_low.max(low);
        let mut compares = 1u32 << self.p.search_log;
        let mut candidates = compares;
        let bm = self.chain.len() - 1;
        // Walk the unsorted run, reversing it through the free links...
        let mut m = self.hash[h] as usize;
        let mut prev = 0u32;
        while m > unsort_limit
            && self.chain[(2 * (m & mask) + 1) & bm] == UNSORTED
            && candidates > 1
        {
            self.chain[(2 * (m & mask) + 1) & bm] = prev;
            prev = m as u32;
            m = self.chain[(2 * (m & mask)) & bm] as usize;
            candidates -= 1;
        }
        if m > unsort_limit && self.chain[(2 * (m & mask) + 1) & bm] == UNSORTED {
            // Too deep: cut the chain rather than sort it.
            self.chain[(2 * (m & mask)) & bm] = 0;
            self.chain[(2 * (m & mask) + 1) & bm] = 0;
        }
        // ...then sort it into the tree oldest first.
        let mut m = prev as usize;
        while m != 0 {
            let next = self.chain[(2 * (m & mask) + 1) & bm] as usize;
            self.insert_dubt(src, m, end, candidates, unsort_limit);
            m = next;
            candidates += 1;
        }

        let mut m = self.hash[h] as usize;
        self.hash[h] = ip as u32;
        let bt = &mut self.chain[..];
        let win = &src[..end];
        let (mut small, mut large) = (2 * (ip & mask), 2 * (ip & mask) + 1);
        let (mut small_len, mut large_len) = (0usize, 0usize);
        let mut match_end = ip + 9;
        let (mut best, mut best_off) = (0usize, 999_999_999usize);
        while compares > 0 && m > low {
            compares -= 1;
            let next = 2 * (m & mask);
            let mut len = small_len.min(large_len);
            len += count(src, m + len, ip + len, end);
            if len > best {
                if len > match_end - m {
                    match_end = m + len;
                }
                // Longer only pays if it covers the extra offset bits.
                let off = ip - m + 3;
                if 4 * (len - best) as i32
                    > highbit((ip - m + 1) as u32) as i32 - highbit(best_off as u32) as i32
                {
                    (best, best_off) = (len, off);
                }
            }
            if ip + len >= end {
                break;
            }
            if win[m + len] < win[ip + len] {
                bt[small & bm] = m as u32;
                small_len = len;
                if m <= bt_low {
                    small = usize::MAX;
                    break;
                }
                small = next + 1;
                m = bt[(next + 1) & bm] as usize;
            } else {
                bt[large & bm] = m as u32;
                large_len = len;
                if m <= bt_low {
                    large = usize::MAX;
                    break;
                }
                large = next;
                m = bt[next & bm] as usize;
            }
        }
        for slot in [small, large] {
            if let Some(s) = bt.get_mut(slot) {
                *s = 0;
            }
        }
        self.next_insert = match_end - 8;
        if best == 0 {
            return (0, 0);
        }
        (best, best_off - 3)
    }

    /// btopt / btultra / btultra2 for one block; returns where trailing literals start.
    pub(super) fn optimal(
        &mut self,
        src: &[u8],
        start: usize,
        end: usize,
        rep: &mut [u32; 3],
        out: &mut Block,
        ultra2: bool,
    ) -> usize {
        let level = if self.p.strategy == super::Strategy::BtOpt {
            0
        } else {
            2
        };
        self.opt.level = level;
        self.opt.frac = level > 0;
        if ultra2 && start == 0 && self.opt.ll_sum == 0 && end - start > PREDEF_THRESHOLD {
            // Plan the first block twice: once only to learn its statistics, then for real
            // with the tables emptied (`ZSTD_initStats_ultra`).
            let mut scratch = *rep;
            self.optimal_pass(src, start, end, &mut scratch, out);
            out.clear();
            self.hash.fill(0);
            self.hash3.fill(0);
            self.next_insert = 0;
            self.next3 = 0;
        }
        self.optimal_pass(src, start, end, rep, out)
    }

    #[allow(clippy::too_many_lines)]
    fn optimal_pass(
        &mut self,
        src: &[u8],
        start: usize,
        end: usize,
        rep: &mut [u32; 3],
        out: &mut Block,
    ) -> usize {
        let ilimit = end - 8;
        let sufficient = (self.p.target_len as usize).min(OPT_NUM - 1);
        let min_match: usize = if self.p.min_match == 3 { 3 } else { 4 };
        let level = self.opt.level;
        self.opt.start_block(&src[start..end]);
        let mut nodes = std::mem::take(&mut self.opt.nodes);
        nodes.resize(OPT_NUM + 3, Node::default());
        #[cfg(debug_assertions)]
        let mut check = *rep;
        let mut anchor = start;
        let mut ip = start + usize::from(start == 0);
        while ip < ilimit {
            let litlen = (ip - anchor) as u32;
            let n = self.bt_matches(src, ip, end, *rep, litlen == 0, min_match);
            if n == 0 {
                ip += 1;
                continue;
            }
            nodes[0] = Node {
                price: self.opt.ll_price(litlen),
                off: 0,
                mlen: 0,
                litlen,
                rep: *rep,
            };
            // Plan forward, then find the end of the cheapest path: `(last stretch, where its
            // match starts, plan length)`.
            let (last, mut cur, last_pos) = 'plan: {
                let longest = self.opt.matches[n - 1];
                if longest.len as usize > sufficient {
                    // A long match is taken straight away.
                    let last = Node {
                        mlen: longest.len,
                        off: longest.off,
                        ..Node::default()
                    };
                    break 'plan (last, 0, longest.len as usize);
                }
                let o = &self.opt;
                for (pos, node) in nodes.iter_mut().enumerate().take(min_match).skip(1) {
                    *node = Node {
                        price: MAX_PRICE,
                        mlen: 0,
                        litlen: litlen + pos as u32,
                        ..*node
                    };
                }
                let mut pos = min_match;
                let base = nodes[0].price + o.ll_price(0);
                for c in &o.matches[..n] {
                    let base = base + o.off_price(c.off);
                    while pos <= c.len as usize {
                        nodes[pos] = Node {
                            price: base + o.len_price(pos as u32),
                            off: c.off,
                            mlen: pos as u32,
                            litlen: 0,
                            rep: nodes[pos].rep,
                        };
                        pos += 1;
                    }
                }
                let mut last_pos = pos - 1;
                nodes[pos].price = MAX_PRICE;

                let mut cur = 1;
                while cur <= last_pos {
                    let inr = ip + cur;
                    let o = &self.opt;
                    // Reaching here with one more literal may be cheaper.
                    let prev = nodes[cur - 1];
                    let ll = prev.litlen + 1;
                    let price = prev.price + o.lit_price(src[inr - 1]) + o.ll_inc(ll);
                    if price <= nodes[cur].price {
                        let replaced = nodes[cur];
                        nodes[cur] = Node {
                            price,
                            litlen: ll,
                            ..prev
                        };
                        // The match ending here may still be best followed by one literal.
                        if level >= 1 && replaced.litlen == 0 && o.ll_inc(1) < 0 && inr < end {
                            let lit = o.lit_price(src[inr]);
                            let with1 = replaced.price + lit + o.ll_inc(1);
                            let more = price + lit + o.ll_inc(ll + 1);
                            if with1 < more && with1 < nodes[cur + 1].price {
                                let p = cur - replaced.mlen as usize;
                                nodes[cur + 1] = Node {
                                    price: with1,
                                    litlen: 1,
                                    rep: new_rep(nodes[p].rep, replaced.off, nodes[p].litlen == 0),
                                    ..replaced
                                };
                                if last_pos < cur + 1 {
                                    last_pos = cur + 1;
                                    nodes[last_pos + 1].price = MAX_PRICE;
                                }
                            }
                        }
                    }
                    if nodes[cur].litlen == 0 {
                        // A match ends here: its repeat offsets are now settled.
                        let p = cur - nodes[cur].mlen as usize;
                        nodes[cur].rep =
                            new_rep(nodes[p].rep, nodes[cur].off, nodes[p].litlen == 0);
                    }
                    // The last match must start at least 8 bytes before the block end.
                    if inr > ilimit {
                        cur += 1;
                        continue;
                    }
                    if cur == last_pos {
                        break;
                    }
                    if level == 0 && nodes[cur + 1].price <= nodes[cur].price + BIT / 2 {
                        cur += 1;
                        continue;
                    }
                    let here = nodes[cur];
                    let n = self.bt_matches(src, inr, end, here.rep, here.litlen == 0, min_match);
                    let o = &self.opt;
                    if n > 0 {
                        let longest = o.matches[n - 1];
                        let len = longest.len as usize;
                        if len > sufficient || cur + len >= OPT_NUM || inr + len >= end {
                            let last = Node {
                                mlen: longest.len,
                                off: longest.off,
                                ..Node::default()
                            };
                            break 'plan (last, cur, cur + len);
                        }
                        let base = here.price + o.ll_price(0);
                        let mut start_ml = min_match;
                        for c in &o.matches[..n] {
                            let base = base + o.off_price(c.off);
                            for mlen in (start_ml..=c.len as usize).rev() {
                                let pos = cur + mlen;
                                let price = base + o.len_price(mlen as u32);
                                if pos > last_pos || price < nodes[pos].price {
                                    while last_pos < pos {
                                        last_pos += 1;
                                        nodes[last_pos].price = MAX_PRICE;
                                        nodes[last_pos].litlen = 1;
                                    }
                                    nodes[pos] = Node {
                                        price,
                                        off: c.off,
                                        mlen: mlen as u32,
                                        litlen: 0,
                                        rep: nodes[pos].rep,
                                    };
                                } else if level == 0 {
                                    break;
                                }
                            }
                            start_ml = c.len as usize + 1;
                        }
                    }
                    nodes[last_pos + 1].price = MAX_PRICE;
                    cur += 1;
                }
                let last = nodes[last_pos];
                (last, last_pos - last.mlen as usize, last_pos)
            };

            if last.mlen == 0 {
                // Literals all the way: nothing to store yet.
                ip += last_pos;
                continue;
            }
            if last.litlen == 0 {
                *rep = new_rep(nodes[cur].rep, last.off, nodes[cur].litlen == 0);
            } else {
                *rep = last.rep;
                cur -= last.litlen as usize;
            }
            // Walk the stretches back from the end, rewriting them in place (from `cur + 2`
            // down) as sequences: literals, then a match.
            let store_end = cur + 2;
            let mut store_start = store_end;
            nodes[store_end] = last;
            let mut stretch = cur;
            loop {
                let next = nodes[stretch];
                nodes[store_start].litlen = next.litlen;
                if next.mlen == 0 {
                    break;
                }
                store_start -= 1;
                nodes[store_start] = next;
                stretch -= (next.litlen + next.mlen) as usize;
            }
            for node in &nodes[store_start..=store_end] {
                let (ll, ml) = (node.litlen as usize, node.mlen as usize);
                if ml == 0 {
                    ip = anchor + ll;
                    continue;
                }
                #[cfg(debug_assertions)]
                {
                    let off = crate::decode::resolve_offset(&mut check, node.off, ll == 0)
                        .expect("valid offset") as usize;
                    let at = anchor + ll;
                    debug_assert!(off <= at && at + ml <= end);
                    debug_assert!(src[at..at + ml] == src[at - off..at - off + ml]);
                }
                self.opt
                    .update_stats(&src[anchor..anchor + ll], node.off, node.mlen);
                out.push_seq(src, anchor, ll, node.off, ml);
                anchor += ll + ml;
                ip = anchor;
            }
            self.opt.set_base_prices();
        }
        #[cfg(debug_assertions)]
        debug_assert_eq!(check, *rep);
        self.opt.nodes = nodes;
        anchor
    }
}
