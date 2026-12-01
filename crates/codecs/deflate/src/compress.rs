//! DEFLATE compressor (RFC 1951): hash-chain match finding with lazy evaluation, and per
//! block the cheapest of dynamic Huffman, fixed Huffman and stored encodings.

use std::cell::RefCell;

const WINDOW: usize = 32 * 1024;
const MIN_MATCH: usize = 4;
const MAX_MATCH: usize = 258;
const HASH_BITS: u32 = 16;

/// Symbols per block: small enough to adapt, large enough to amortize headers.
const BLOCK_SYMBOLS: usize = 1 << 15;

#[derive(Clone, Copy)]
struct Params {
    lazy: bool,
    depth: u32,
    nice: usize,
    /// A match at least this long is taken without looking one byte ahead.
    lazy_limit: usize,
    /// Once a match this long is in hand, chains are searched a quarter as deep.
    good: usize,
}

/// Tuned on mixed source/log/binary tars to match or beat zlib's size at each level.
fn params(level: u32) -> Params {
    let (lazy, depth, nice, lazy_limit, good) = match level {
        0 | 1 => (false, 2, 16, 0, 8),
        2 => (false, 4, 24, 0, 8),
        3 => (false, 8, 32, 0, 8),
        4 => (true, 8, 32, 16, 8),
        5 => (true, 12, 32, 16, 8),
        6 => (true, 24, 64, 16, 24),
        7 => (true, 32, 96, 32, 32),
        8 => (true, 48, 128, 64, 16),
        _ => (true, 64, 258, 128, 32),
    };
    Params {
        lazy,
        depth,
        nice,
        lazy_limit,
        good,
    }
}

const LENGTH_BASE: [u16; 29] = [
    3, 4, 5, 6, 7, 8, 9, 10, 11, 13, 15, 17, 19, 23, 27, 31, 35, 43, 51, 59, 67, 83, 99, 115, 131,
    163, 195, 227, 258,
];
const LENGTH_EXTRA: [u8; 29] = [
    0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 2, 2, 3, 3, 3, 3, 4, 4, 4, 4, 5, 5, 5, 5, 0,
];
const DIST_BASE: [u16; 30] = [
    1, 2, 3, 4, 5, 7, 9, 13, 17, 25, 33, 49, 65, 97, 129, 193, 257, 385, 513, 769, 1025, 1537,
    2049, 3073, 4097, 6145, 8193, 12289, 16385, 24577,
];
const DIST_EXTRA: [u8; 30] = [
    0, 0, 0, 0, 1, 1, 2, 2, 3, 3, 4, 4, 5, 5, 6, 6, 7, 7, 8, 8, 9, 9, 10, 10, 11, 11, 12, 12, 13,
    13,
];
const CODE_LENGTH_ORDER: [usize; 19] = [
    16, 17, 18, 0, 8, 7, 9, 6, 10, 5, 11, 4, 12, 3, 13, 2, 14, 1, 15,
];

/// Length (3..=258) to length code index (0..29).
static LENGTH_CODE: std::sync::LazyLock<[u8; 259]> = std::sync::LazyLock::new(|| {
    let mut t = [0u8; 259];
    for (code, &base) in LENGTH_BASE.iter().enumerate() {
        let end = if code == 28 {
            259
        } else {
            usize::from(base) + (1 << LENGTH_EXTRA[code])
        };
        t[usize::from(base)..end.min(259)].fill(code as u8);
    }
    t[258] = 28;
    t
});

/// Distance code for `dist` (1..=32768).
#[inline(always)]
fn dist_code(dist: u32) -> usize {
    let d = dist - 1;
    if d < 4 {
        d as usize
    } else {
        // Two codes per power of two: the top two bits of `d` pick the code.
        let bits = d.ilog2();
        (2 * bits + ((d >> (bits - 1)) & 1)) as usize
    }
}

struct Scratch {
    /// Most recent position (plus one) per hash.
    head: Box<[u32; 1 << HASH_BITS]>,
    /// Previous position with the same hash, as a ring over the window (like zlib).
    prev: Box<[u32; WINDOW]>,

    buf: Vec<u8>,
    syms: Vec<u32>,
}

thread_local! {
    static SCRATCH: RefCell<Option<Scratch>> = const { RefCell::new(None) };
}

/// Compresses `data`, which follows `history` (at most the last 32 KiB are used), appending
/// to `out`. Unless `last`, the output ends with a sync flush (an empty stored block), so
/// consecutive chunks concatenate into one stream; otherwise it ends the stream.
pub(crate) fn compress_chunk(
    history: &[u8],
    data: &[u8],
    level: u32,
    last: bool,
    out: &mut Vec<u8>,
) {
    let mut scratch = SCRATCH.take().unwrap_or_else(|| Scratch {
        head: vec![0; 1 << HASH_BITS].try_into().expect("sized"),
        prev: vec![0; WINDOW].try_into().expect("sized"),

        buf: Vec::new(),
        syms: Vec::new(),
    });
    let history = &history[history.len().saturating_sub(WINDOW)..];
    scratch.buf.clear();
    scratch.buf.extend_from_slice(history);
    scratch.buf.extend_from_slice(data);
    let mut w = BitWriter::new(std::mem::take(out));
    if level == 0 {
        stored_blocks(&mut w, data, last);
    } else {
        Compressor::new(&mut scratch, params(level)).run(history.len(), &mut w, last);
    }
    if !last {
        // Sync flush: an empty stored block ending on a byte boundary.
        w.put(0, 3);
        w.align();
        w.put(0xffff_0000, 32);
    }
    *out = w.finish();
    SCRATCH.set(Some(scratch));
}

struct Compressor<'a> {
    s: &'a mut Scratch,
    p: Params,
    lit_freq: [u32; 286],
    dist_freq: [u32; 30],
}

impl<'a> Compressor<'a> {
    fn new(s: &'a mut Scratch, p: Params) -> Self {
        s.head.fill(0);

        s.syms.clear();
        Self {
            s,
            p,
            lit_freq: [0; 286],
            dist_freq: [0; 30],
        }
    }

    #[inline(always)]
    fn hash(buf: &[u8], pos: usize) -> usize {
        let v = u32::from_le_bytes(*buf[pos..].first_chunk::<4>().expect("4 bytes"));
        (v.wrapping_mul(0x9e37_79b1) >> (32 - HASH_BITS)) as usize
    }

    /// Links `pos` into its hash chain (positions are stored plus one; zero ends a chain).
    #[inline(always)]
    fn insert(&mut self, pos: usize) {
        let h = Self::hash(&self.s.buf, pos) & ((1 << HASH_BITS) - 1);
        self.s.prev[pos & (WINDOW - 1)] = self.s.head[h];
        self.s.head[h] = pos as u32 + 1;
    }

    /// The longest match for `pos` among earlier positions: `(len, dist)`.
    #[inline(always)]
    fn find(&self, pos: usize, beat: usize) -> (usize, usize) {
        let buf = &self.s.buf[..];
        let max = (buf.len() - pos).min(MAX_MATCH);
        if beat >= max {
            return (0, 0);
        }
        let floor = pos.saturating_sub(WINDOW);
        let mut cand = self.s.head[Self::hash(buf, pos) & ((1 << HASH_BITS) - 1)] as usize;
        let mut found = (beat.max(MIN_MATCH - 1), 0);
        let mut depth = if beat >= self.p.good {
            self.p.depth / 4
        } else {
            self.p.depth
        };
        let read4 = |i: usize| u32::from_le_bytes(*buf[i..].first_chunk::<4>().expect("4 bytes"));
        let here = read4(pos);
        let mut tail = read4(pos + found.0 - 3);
        while cand > floor && depth > 0 {
            let c = cand - 1;
            depth -= 1;
            // Cheap rejects: the four bytes ending where a longer match would, then the
            // first four.
            if read4(c + found.0 - 3) == tail && read4(c) == here {
                let len = match_len(buf, c, pos, max);
                if len > found.0 {
                    found = (len, pos - c);
                    if len >= self.p.nice || len == max {
                        break;
                    }
                    tail = read4(pos + found.0 - 3);
                }
            }
            // Links of positions inside the window are intact in the ring.
            cand = self.s.prev[c & (WINDOW - 1)] as usize;
        }
        if found.1 == 0 { (0, 0) } else { found }
    }

    #[inline(always)]
    fn literal(&mut self, byte: u8) {
        self.lit_freq[usize::from(byte)] += 1;
        self.s.syms.push(u32::from(byte));
    }

    #[inline(always)]
    fn matched(&mut self, len: usize, dist: usize) {
        self.lit_freq[257 + usize::from(LENGTH_CODE[len])] += 1;
        self.dist_freq[dist_code(dist as u32)] += 1;
        self.s
            .syms
            .push(1 << 31 | ((len - 3) as u32) << 16 | (dist - 1) as u32);
    }

    fn run(mut self, start: usize, w: &mut BitWriter, last: bool) {
        let end = self.s.buf.len();
        let hashable = end.saturating_sub(MIN_MATCH - 1);
        for q in start.saturating_sub(WINDOW)..start.min(hashable) {
            self.insert(q);
        }
        let mut block_start = start;
        let mut p = start;
        // A match found at `p - 1`, held back to see whether `p` does better.
        let mut pending: Option<(usize, usize)> = None;
        while p < end {
            if self.s.syms.len() >= BLOCK_SYMBOLS && pending.is_none() {
                self.flush_block(w, block_start, p, false);
                block_start = p;
            }
            let cur = if p < hashable {
                let m = self.find(p, pending.map_or(0, |m| m.0));
                self.insert(p);
                m
            } else {
                (0, 0)
            };
            if let Some((plen, pdist)) = pending {
                if cur.0 > plen {
                    self.literal(self.s.buf[p - 1]);
                    pending = Some(cur);
                    p += 1;
                    continue;
                }
                self.matched(plen, pdist);
                let stop = (p - 1 + plen).min(hashable);
                for q in p + 1..stop {
                    self.insert(q);
                }
                p = p - 1 + plen;
                pending = None;
                continue;
            }
            if cur.0 < MIN_MATCH {
                self.literal(self.s.buf[p]);
                p += 1;
            } else if self.p.lazy && cur.0 < self.p.lazy_limit && p + 1 < end {
                pending = Some(cur);
                p += 1;
            } else {
                self.matched(cur.0, cur.1);
                // Fast levels skip indexing inside long matches.
                if self.p.lazy || cur.0 <= 16 {
                    for q in p + 1..(p + cur.0).min(hashable) {
                        self.insert(q);
                    }
                }
                p += cur.0;
            }
        }
        if let Some((plen, pdist)) = pending {
            self.matched(plen, pdist);
        }
        self.flush_block(w, block_start, end, last);
    }

    /// Emits the buffered symbols, covering input `from..to`, as one block (or stored ones).
    fn flush_block(&mut self, w: &mut BitWriter, from: usize, to: usize, last: bool) {
        self.lit_freq[256] = 1;
        let mut lit_lens = [0u8; 286];
        let mut dist_lens = [0u8; 30];
        huffman_lengths(&self.lit_freq, 15, &mut lit_lens);
        huffman_lengths(&self.dist_freq, 15, &mut dist_lens);
        let header = DynamicHeader::new(&lit_lens, &dist_lens);
        let extra: u64 = (0..29)
            .map(|i| u64::from(self.lit_freq[257 + i]) * u64::from(LENGTH_EXTRA[i]))
            .chain((0..30).map(|i| u64::from(self.dist_freq[i]) * u64::from(DIST_EXTRA[i])))
            .sum();
        let cost = |ll: &[u8], dl: &[u8]| -> u64 {
            let lits: u64 = self
                .lit_freq
                .iter()
                .zip(ll)
                .map(|(&f, &l)| u64::from(f) * u64::from(l))
                .sum();
            let dists: u64 = self
                .dist_freq
                .iter()
                .zip(dl)
                .map(|(&f, &l)| u64::from(f) * u64::from(l))
                .sum();
            lits + dists + extra
        };
        let dynamic = 3 + header.bits + cost(&lit_lens, &dist_lens);
        let (fixed_lit, fixed_dist) = fixed_lengths();
        let fixed = 3 + cost(&fixed_lit, &fixed_dist);
        let raw = &self.s.buf[from..to];
        let stored = (raw.len() as u64).div_ceil(65_535).max(1) * 40 + raw.len() as u64 * 8 + 7;
        if stored < dynamic.min(fixed) {
            stored_blocks(w, raw, last);
        } else if fixed <= dynamic {
            w.put(u64::from(last) | 1 << 1, 3);
            self.write_symbols(w, &fixed_lit, &fixed_dist);
        } else {
            w.put(u64::from(last) | 2 << 1, 3);
            header.write(w);
            self.write_symbols(w, &lit_lens, &dist_lens);
        }
        self.s.syms.clear();
        self.lit_freq = [0; 286];
        self.dist_freq = [0; 30];
    }

    fn write_symbols(&self, w: &mut BitWriter, lit_lens: &[u8], dist_lens: &[u8]) {
        let lit_codes = canonical(lit_lens);
        let dist_codes = canonical(dist_lens);
        // Every length's code and extra bits as one bit string, indexed by `len - 3`.
        let mut lengths = [(0u32, 0u32); 256];
        for (i, l) in lengths.iter_mut().enumerate() {
            let lc = usize::from(LENGTH_CODE[i + 3]);
            let c = lit_codes[257 + lc];
            let extra = (i + 3) as u32 - u32::from(LENGTH_BASE[lc]);
            *l = (c.0 | extra << c.1, c.1 + u32::from(LENGTH_EXTRA[lc]));
        }
        let mut lits = [(0u32, 0u32); 256];
        lits.copy_from_slice(&lit_codes[..256]);
        let mut dists = [(0u32, 0u32, 0u32); 32];
        for (dc, d) in dists.iter_mut().take(30).enumerate() {
            let c = dist_codes[dc];
            *d = (c.0, c.1, u32::from(DIST_BASE[dc]));
        }
        for &s in &self.s.syms {
            if s & 1 << 31 == 0 {
                let c = lits[(s & 0xff) as usize];
                w.put(u64::from(c.0), c.1);
                continue;
            }
            let l = lengths[((s >> 16) & 0xff) as usize];
            let dist = (s & 0xffff) + 1;
            let dc = dist_code(dist) & 31;
            let (dcode, dbits, dbase) = dists[dc];
            let dextra = u64::from(dist - dbase);
            // At most 20 + 28 bits: two puts keep each under the writer's 32-bit limit.
            w.put(u64::from(l.0), l.1);
            w.put(
                u64::from(dcode) | dextra << dbits,
                dbits + u32::from(DIST_EXTRA[dc.min(29)]),
            );
        }
        let eob = lit_codes[256];
        w.put(u64::from(eob.0), eob.1);
    }
}

/// How many bytes at `earlier` and `later` agree, up to `max`.
fn match_len(buf: &[u8], earlier: usize, later: usize, max: usize) -> usize {
    let (x, y) = (&buf[earlier..earlier + max], &buf[later..later + max]);
    let mut n = 0;
    while n + 8 <= max {
        let xw = u64::from_le_bytes(*x[n..].first_chunk::<8>().expect("8 bytes"));
        let yw = u64::from_le_bytes(*y[n..].first_chunk::<8>().expect("8 bytes"));
        if xw != yw {
            return n + ((xw ^ yw).trailing_zeros() / 8) as usize;
        }
        n += 8;
    }
    while n < max && x[n] == y[n] {
        n += 1;
    }
    n
}

/// The fixed code; its canonical assignment needs all 288 literal/length symbols.
fn fixed_lengths() -> ([u8; 288], [u8; 30]) {
    let mut lit = [8u8; 288];
    lit[144..256].fill(9);
    lit[256..280].fill(7);
    (lit, [5; 30])
}

/// Stores `data` uncompressed in blocks of at most 65535 bytes.
fn stored_blocks(w: &mut BitWriter, data: &[u8], last: bool) {
    let mut chunks = data.chunks(65_535).peekable();
    if chunks.peek().is_none() {
        w.put(u64::from(last), 3);
        w.align();
        w.put(0xffff_0000, 32);
        return;
    }
    while let Some(c) = chunks.next() {
        let final_block = last && chunks.peek().is_none();
        w.put(u64::from(final_block), 3);
        w.align();
        let len = c.len() as u64;
        w.put(len | (!len & 0xffff) << 16, 32);
        w.bytes(c);
    }
}

/// Canonical codes (bit-reversed for LSB-first output) with their lengths.
fn canonical(lens: &[u8]) -> Vec<(u32, u32)> {
    let mut count = [0u32; 16];
    for &l in lens {
        count[usize::from(l)] += 1;
    }
    count[0] = 0;
    let mut next = [0u32; 16];
    let mut code = 0;
    for l in 1..16 {
        code = (code + count[l - 1]) << 1;
        next[l] = code;
    }
    lens.iter()
        .map(|&l| {
            if l == 0 {
                return (0, 0);
            }
            let c = next[usize::from(l)];
            next[usize::from(l)] += 1;
            (c.reverse_bits() >> (32 - u32::from(l)), u32::from(l))
        })
        .collect()
}

/// Length-limited Huffman code lengths for `freq`. At least two symbols always get codes,
/// as some decoders require.
fn huffman_lengths(freq: &[u32], limit: u32, lens: &mut [u8]) {
    let mut syms: Vec<(u32, usize)> = freq
        .iter()
        .enumerate()
        .filter(|&(_, &f)| f > 0)
        .map(|(i, &f)| (f, i))
        .collect();
    for filler in 0..2 {
        if syms.len() < 2 && !syms.iter().any(|&(_, i)| i == filler) {
            syms.push((1, filler));
        }
    }
    syms.sort_unstable();
    let mut a: Vec<u32> = syms.iter().map(|&(f, _)| f).collect();
    minimum_redundancy(&mut a);
    // Bit-length histogram, then pushed under the limit while keeping the code complete.
    let mut count = [0u32; 33];
    for &l in &a {
        count[l as usize] += 1;
    }
    let limit = limit as usize;
    for l in limit + 1..33 {
        count[limit] += count[l];
        count[l] = 0;
    }
    let mut total: u64 = (1..=limit)
        .map(|l| u64::from(count[l]) << (limit - l))
        .sum();
    while total > 1 << limit {
        count[limit] -= 1;
        for l in (1..limit).rev() {
            if count[l] > 0 {
                count[l] -= 1;
                count[l + 1] += 2;
                break;
            }
        }
        total -= 1;
    }
    // Rarest symbols get the longest codes.
    lens.fill(0);
    let mut it = syms.iter();
    for l in (1..=limit).rev() {
        for _ in 0..count[l] {
            let &(_, sym) = it.next().expect("counts match symbols");
            lens[sym] = l as u8;
        }
    }
}

/// In-place minimum-redundancy code lengths (Moffat and Katajainen) for frequencies sorted
/// ascending; on return `a[i]` is the length for the i-th symbol.
fn minimum_redundancy(a: &mut [u32]) {
    let n = a.len();
    if n == 0 {
        return;
    }
    if n == 1 {
        a[0] = 1;
        return;
    }
    a[0] += a[1];
    let (mut root, mut leaf) = (0usize, 2usize);
    for next in 1..n - 1 {
        if leaf >= n || a[root] < a[leaf] {
            a[next] = a[root];
            a[root] = next as u32;
            root += 1;
        } else {
            a[next] = a[leaf];
            leaf += 1;
        }
        if leaf >= n || (root < next && a[root] < a[leaf]) {
            a[next] += a[root];
            a[root] = next as u32;
            root += 1;
        } else {
            a[next] += a[leaf];
            leaf += 1;
        }
    }
    a[n - 2] = 0;
    for next in (0..n - 2).rev() {
        a[next] = a[a[next] as usize] + 1;
    }
    let (mut avail, mut used, mut depth) = (1i64, 0i64, 0u32);
    // Code tables have at most 288 symbols, so these fit easily.
    let mut root = i64::try_from(n).expect("small") - 2;
    let mut next = i64::try_from(n).expect("small") - 1;
    while avail > 0 {
        while root >= 0 && a[root as usize] == depth {
            used += 1;
            root -= 1;
        }
        while avail > used {
            a[next as usize] = depth;
            next -= 1;
            avail -= 1;
        }
        avail = 2 * used;
        depth += 1;
        used = 0;
    }
}

/// A dynamic block header: code lengths run-length coded under a code-length code.
struct DynamicHeader {
    nlit: usize,
    ndist: usize,
    nclen: usize,
    clen_lens: [u8; 19],
    /// (symbol, extra value) pairs.
    runs: Vec<(u8, u8)>,
    bits: u64,
}

impl DynamicHeader {
    fn new(lit_lens: &[u8; 286], dist_lens: &[u8; 30]) -> Self {
        let nlit = 257.max(286 - lit_lens.iter().rev().take_while(|&&l| l == 0).count());
        let ndist = 1.max(30 - dist_lens.iter().rev().take_while(|&&l| l == 0).count());
        let all: Vec<u8> = lit_lens[..nlit]
            .iter()
            .chain(&dist_lens[..ndist])
            .copied()
            .collect();
        let mut runs = Vec::new();
        let mut i = 0;
        while i < all.len() {
            let l = all[i];
            let run = all[i..].iter().take_while(|&&x| x == l).count();
            if l == 0 && run >= 3 {
                let n = run.min(138);
                if n >= 11 {
                    runs.push((18, (n - 11) as u8));
                } else {
                    runs.push((17, (n - 3) as u8));
                }
                i += n;
            } else if l != 0 && run >= 4 {
                runs.push((l, 0));
                let n = (run - 1).min(6);
                runs.push((16, (n - 3) as u8));
                i += 1 + n;
            } else {
                runs.push((l, 0));
                i += 1;
            }
        }
        let mut freq = [0u32; 19];
        for &(s, _) in &runs {
            freq[usize::from(s)] += 1;
        }
        let mut clen_lens = [0u8; 19];
        huffman_lengths(&freq, 7, &mut clen_lens);
        let nclen = 4.max(
            19 - CODE_LENGTH_ORDER
                .iter()
                .rev()
                .take_while(|&&i| clen_lens[i] == 0)
                .count(),
        );
        let extra_bits = |s: u8| match s {
            16 => 2,
            17 => 3,
            18 => 7,
            _ => 0,
        };
        let bits = 14
            + 3 * nclen as u64
            + runs
                .iter()
                .map(|&(s, _)| u64::from(clen_lens[usize::from(s)]) + extra_bits(s))
                .sum::<u64>();
        Self {
            nlit,
            ndist,
            nclen,
            clen_lens,
            runs,
            bits,
        }
    }

    fn write(&self, w: &mut BitWriter) {
        w.put((self.nlit - 257) as u64, 5);
        w.put((self.ndist - 1) as u64, 5);
        w.put((self.nclen - 4) as u64, 4);
        for &i in &CODE_LENGTH_ORDER[..self.nclen] {
            w.put(u64::from(self.clen_lens[i]), 3);
        }
        let codes = canonical(&self.clen_lens);
        for &(s, extra) in &self.runs {
            let c = codes[usize::from(s)];
            w.put(u64::from(c.0), c.1);
            match s {
                16 => w.put(u64::from(extra), 2),
                17 => w.put(u64::from(extra), 3),
                18 => w.put(u64::from(extra), 7),
                _ => {}
            }
        }
    }
}

/// LSB-first bit output.
struct BitWriter {
    out: Vec<u8>,
    acc: u64,
    n: u32,
}

impl BitWriter {
    fn new(out: Vec<u8>) -> Self {
        Self { out, acc: 0, n: 0 }
    }

    /// Appends the low `bits` (at most 32) of `v`.
    #[inline(always)]
    fn put(&mut self, v: u64, bits: u32) {
        self.acc |= v << self.n;
        self.n += bits;
        if self.n >= 32 {
            self.out.extend_from_slice(&(self.acc as u32).to_le_bytes());
            self.acc >>= 32;
            self.n -= 32;
        }
    }

    fn align(&mut self) {
        let pad = (8 - self.n % 8) % 8;
        self.put(0, pad);
        while self.n >= 8 {
            self.out.push(self.acc as u8);
            self.acc >>= 8;
            self.n -= 8;
        }
    }

    /// Appends whole bytes; the writer must be aligned.
    fn bytes(&mut self, b: &[u8]) {
        debug_assert_eq!(self.n % 8, 0);
        while self.n >= 8 {
            self.out.push(self.acc as u8);
            self.acc >>= 8;
            self.n -= 8;
        }
        self.out.extend_from_slice(b);
    }

    fn finish(mut self) -> Vec<u8> {
        self.align();
        self.out
    }
}
