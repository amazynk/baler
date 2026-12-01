//! Huffman coding of literals (RFC 8878 §4.2).

use crate::{
    Error,
    bits::{BackwardReader, BitWriter, FastWriter, Scratch},
    corrupt,
    fse::{self, CTable, build_dtable, read_ncount, write_ncount},
    tables::highbit,
};

pub(crate) const MAX_BITS: u32 = 11;
const TABLE: usize = 1 << MAX_BITS;
const WEIGHT_LOG: u32 = 6;

/// Decoding table indexed by the next [`MAX_BITS`] bits whatever the tree depth, so lookups
/// shift by a constant: `symbol << 8 | code length` per entry.
#[derive(Debug, Clone)]
pub(crate) struct DecodeTable {
    cells: Box<[u16; TABLE]>,
}

/// Reads a tree description; returns the table and the bytes it used.
pub(crate) fn read_table(src: &[u8]) -> Result<(DecodeTable, usize), Error> {
    let header = usize::from(
        *src.first()
            .ok_or_else(|| corrupt("missing Huffman header"))?,
    );
    let (mut weights, used) = if header < 128 {
        let data = src
            .get(1..1 + header)
            .ok_or_else(|| corrupt("truncated Huffman weights"))?;
        (fse_weights(data)?, 1 + header)
    } else {
        let n = header - 127;
        let data = src
            .get(1..1 + n.div_ceil(2))
            .ok_or_else(|| corrupt("truncated Huffman weights"))?;
        let weights = (0..n)
            .map(|i| {
                if i % 2 == 0 {
                    data[i / 2] >> 4
                } else {
                    data[i / 2] & 15
                }
            })
            .collect();
        (weights, 1 + n.div_ceil(2))
    };
    let mut total = 0u32;
    for &w in &weights {
        if u32::from(w) > MAX_BITS {
            return Err(corrupt("Huffman weight too large"));
        }
        total += (1 << w) >> 1;
    }
    if total == 0 {
        return Err(corrupt("empty Huffman tree"));
    }
    let log = highbit(total) + 1;
    if log > MAX_BITS {
        return Err(corrupt("Huffman tree too deep"));
    }
    let rest = (1 << log) - total;
    if !rest.is_power_of_two() || weights.len() > 255 {
        return Err(corrupt("incomplete Huffman tree"));
    }
    weights.push((highbit(rest) + 1) as u8);

    let mut start = [0u32; MAX_BITS as usize + 2];
    let mut count = [0u32; MAX_BITS as usize + 2];
    for &w in &weights {
        count[usize::from(w)] += 1;
    }
    let mut next = 0;
    for w in 1..=log as usize {
        start[w] = next;
        next += count[w] << (w - 1);
    }
    let mut cells = Box::new([0u16; TABLE]);
    // Each code of length `log + 1 - w` covers 2^(w - 1) slots of a `log`-bit table, and
    // 2^(MAX_BITS - log) times as many of the full-size one.
    let scale = MAX_BITS - log;
    for (s, &w) in weights.iter().enumerate() {
        if w == 0 {
            continue;
        }
        let len = 1usize << (u32::from(w) - 1 + scale);
        let at = (start[usize::from(w)] as usize) << scale;
        let cell = (s as u16) << 8 | (log + 1 - u32::from(w)) as u16;
        cells[at..at + len].fill(cell);
        start[usize::from(w)] += 1 << (w - 1);
    }
    Ok((DecodeTable { cells }, used))
}

/// FSE-compressed weights: two interleaved states over one backward stream.
fn fse_weights(src: &[u8]) -> Result<Vec<u8>, Error> {
    let (norm, log, used) = read_ncount(src, 15, WEIGHT_LOG)?;
    let table = build_dtable(&norm, log)?;
    let mut r = BackwardReader::new(
        src.get(used..)
            .ok_or_else(|| corrupt("truncated weights"))?,
    )?;
    let mut s1 = r.read(log) as usize;
    let mut s2 = r.read(log) as usize;
    let mut out = Vec::with_capacity(255);
    let step = |state: &mut usize, r: &mut BackwardReader<'_>| {
        let e = table[*state];
        r.reload();
        *state = usize::from(e.base) + r.read(u32::from(e.bits)) as usize;
        e.symbol
    };
    loop {
        if out.len() > 253 {
            return Err(corrupt("too many Huffman weights"));
        }
        out.push(step(&mut s1, &mut r));
        if r.overflowed() {
            out.push(table[s2].symbol);
            break;
        }
        out.push(step(&mut s2, &mut r));
        if r.overflowed() {
            out.push(table[s1].symbol);
            break;
        }
    }
    Ok(out)
}

impl DecodeTable {
    #[inline(always)]
    fn decode(&self, r: &mut BackwardReader<'_>) -> u8 {
        let c = self.cells[r.peek(MAX_BITS) as usize & (TABLE - 1)];
        r.skip(u32::from(c & 0xFF));
        (c >> 8) as u8
    }

    /// One symbol from a sentinel-style bit window (see [`BackwardReader::to_sentinel`]).
    #[inline(always)]
    fn decode_fast(&self, bits: &mut u64) -> u8 {
        let c = self.cells[(*bits >> (64 - MAX_BITS)) as usize];
        *bits <<= c & 0x3F;
        (c >> 8) as u8
    }

    /// Decodes one stream filling `out` exactly.
    pub(crate) fn decode_1x(&self, src: &[u8], out: &mut [u8]) -> Result<(), Error> {
        let mut r = BackwardReader::new(src)?;
        let (quads, tail) = out.as_chunks_mut::<4>();
        for c in quads {
            r.reload();
            c[0] = self.decode(&mut r);
            c[1] = self.decode(&mut r);
            c[2] = self.decode(&mut r);
            c[3] = self.decode(&mut r);
        }
        for o in tail {
            r.reload();
            *o = self.decode(&mut r);
        }
        if r.finished() {
            Ok(())
        } else {
            Err(corrupt("Huffman stream size mismatch"))
        }
    }

    /// Four streams behind a 6-byte jump table, decoded interleaved.
    pub(crate) fn decode_4x(&self, src: &[u8], out: &mut [u8]) -> Result<(), Error> {
        if src.len() < 10 {
            return Err(corrupt("4-stream literals too short"));
        }
        let size = |i: usize| usize::from(u16::from_le_bytes([src[i], src[i + 1]]));
        let (l1, l2, l3) = (size(0), size(2), size(4));
        let l4 = (src.len() - 6)
            .checked_sub(l1 + l2 + l3)
            .ok_or_else(|| corrupt("bad jump table"))?;
        if l1 == 0 || l2 == 0 || l3 == 0 || l4 == 0 {
            return Err(corrupt("empty Huffman stream"));
        }
        let seg = out.len().div_ceil(4);
        if seg * 3 > out.len() {
            return Err(corrupt("too few literals for 4 streams"));
        }
        let streams = &src[6..];
        let s = [
            &streams[..l1],
            &streams[l1..l1 + l2],
            &streams[l1 + l2..l1 + l2 + l3],
            &streams[l1 + l2 + l3..],
        ];
        let mut r = [
            BackwardReader::new(s[0])?,
            BackwardReader::new(s[1])?,
            BackwardReader::new(s[2])?,
            BackwardReader::new(s[3])?,
        ];
        let (o1, rest) = out.split_at_mut(seg);
        let (o2, rest) = rest.split_at_mut(seg);
        let (o3, o4) = rest.split_at_mut(seg);
        let done = self.decode_4x_fast(s, &mut r, [&mut *o1, &mut *o2, &mut *o3, &mut *o4]);
        for (o, r) in [o1, o2, o3, o4].into_iter().zip(&mut r) {
            for byte in &mut o[done..] {
                r.reload();
                *byte = self.decode(r);
            }
            if !r.finished() {
                return Err(corrupt("Huffman stream size mismatch"));
            }
        }
        Ok(())
    }

    /// The bulk of [`Self::decode_4x`]: five symbols per stream per refill, with a fixed
    /// shift per lookup and refills that need no consumed-bit counters (as the reference's
    /// fast loop does). Stops while every stream still has a full window behind it, hands
    /// the readers back, and returns how many symbols each stream produced.
    fn decode_4x_fast<'a>(
        &self,
        s: [&'a [u8]; 4],
        r: &mut [BackwardReader<'a>; 4],
        out: [&mut [u8]; 4],
    ) -> usize {
        let mut state = [(0usize, 0u64); 4];
        for (st, r) in state.iter_mut().zip(r.iter()) {
            match r.to_sentinel() {
                Some(v) => *st = v,
                None => return 0,
            }
        }
        // A refill moves back at most 7 bytes: stop while every window can still do so.
        let [o1, o2, o3, o4] = out;
        let n = o4.len() / 5;
        let groups = o1.as_chunks_mut::<5>().0[..n]
            .iter_mut()
            .zip(&mut o2.as_chunks_mut::<5>().0[..n])
            .zip(&mut o3.as_chunks_mut::<5>().0[..n])
            .zip(&mut o4.as_chunks_mut::<5>().0[..n]);
        let mut done = 0;
        for (((a, b), c), d) in groups {
            if state.iter().any(|&(pos, _)| pos < 8) {
                break;
            }
            for (k, (pos, bits)) in state.iter_mut().enumerate() {
                let ctz = bits.trailing_zeros();
                *pos -= (ctz >> 3) as usize;
                *bits = (u64::from_le_bytes(*s[k][*pos..].first_chunk().expect("8 bytes")) | 1)
                    << (ctz & 7);
            }
            // At most 7 + 5 * 11 = 62 bits are consumed per refill, so the marker bit is
            // never read as data.
            for (o, (_, bits)) in [a, b, c, d].into_iter().zip(&mut state) {
                for byte in o.iter_mut() {
                    *byte = self.decode_fast(bits);
                }
            }
            done += 5;
        }
        for ((rk, &(pos, bits)), sk) in r.iter_mut().zip(&state).zip(s) {
            *rk = BackwardReader::from_sentinel(sk, pos, bits);
        }
        done
    }
}

/// Encoder for one block's literals.
#[derive(Debug, Clone)]
pub(crate) struct Encoder {
    /// Per symbol: code in the low 16 bits, length above.
    codes: [u32; 256],
    pub(crate) description: Vec<u8>,
}

impl Encoder {
    /// A code no longer than `max_bits` (at most [`MAX_BITS`]); `None` when Huffman coding
    /// is impossible or pointless (one symbol, undescribable tree).
    pub(crate) fn build(counts: &[u32; 256], max_bits: u32) -> Option<Self> {
        let max_symbol = counts.iter().rposition(|&c| c > 0)?;
        let used = counts.iter().filter(|&&c| c > 0).count();
        if used < 2 || max_bits > MAX_BITS || used > 1 << max_bits {
            return None;
        }
        let lengths = limited_lengths(&counts[..=max_symbol], max_bits);
        let log = u32::from(*lengths.iter().max()?);
        let weights: Vec<u8> = lengths
            .iter()
            .map(|&l| {
                if l == 0 {
                    0
                } else {
                    (log + 1 - u32::from(l)) as u8
                }
            })
            .collect();

        let mut start = [0u32; MAX_BITS as usize + 2];
        let mut count = [0u32; MAX_BITS as usize + 2];
        for &w in &weights {
            count[usize::from(w)] += 1;
        }
        let mut next = 0;
        for w in 1..=log as usize {
            start[w] = next;
            next += count[w] << (w - 1);
        }
        let mut codes = [0u32; 256];
        for (s, &w) in weights.iter().enumerate() {
            if w > 0 {
                let w = usize::from(w);
                codes[s] = (start[w] >> (w - 1)) | u32::from(lengths[s]) << 16;
                start[w] += 1 << (w - 1);
            }
        }
        let description = describe(&weights[..max_symbol])?;
        Some(Self { codes, description })
    }

    /// The code with the depth limit that makes description plus payload smallest
    /// (`HUF_optimalTableLog` with `HUF_flags_optimalDepth`): limits are tried from the
    /// fewest bits that fit every symbol up, until the size grows or the limit stops
    /// binding.
    pub(crate) fn build_smallest(counts: &[u32; 256]) -> Option<Self> {
        let used = counts.iter().filter(|&&c| c > 0).count() as u32;
        let min_log = highbit(used.max(1)) + 1;
        let mut best: Option<(u64, Self)> = None;
        for limit in min_log..=MAX_BITS {
            let Some(enc) = Self::build(counts, limit) else {
                continue;
            };
            if enc.max_bits() < limit && limit > min_log {
                break;
            }
            let size = (enc.cost_bits(counts) >> 3) + enc.description.len() as u64;
            match &best {
                Some((b, _)) if size > b + 1 => break,
                Some((b, _)) if size >= *b => {}
                _ => best = Some((size, enc)),
            }
        }
        best.map(|(_, enc)| enc)
    }

    /// Longest code length.
    fn max_bits(&self) -> u32 {
        self.codes.iter().map(|&e| e >> 16).max().unwrap_or(0)
    }

    /// Whether every symbol of `counts` has a code, so this table can be repeated.
    pub(crate) fn covers(&self, counts: &[u32; 256]) -> bool {
        counts
            .iter()
            .zip(&self.codes)
            .all(|(&c, &e)| c == 0 || e >> 16 != 0)
    }

    /// Payload bits for `counts` with this code.
    pub(crate) fn cost_bits(&self, counts: &[u32; 256]) -> u64 {
        counts
            .iter()
            .zip(&self.codes)
            .map(|(&c, &e)| u64::from(c) * u64::from(e >> 16))
            .sum()
    }

    /// Writes one stream for `lits` into `buf` at `pos`; returns where it ends.
    pub(crate) fn encode_1x(&self, lits: &[u8], buf: &mut Scratch, pos: usize) -> usize {
        let mut w = FastWriter::new(buf, pos);
        let put = |w: &mut FastWriter<'_>, b: u8| {
            let e = self.codes[usize::from(b)];
            w.push_exact(u64::from(e & 0xFFFF), e >> 16);
        };
        // Symbols go in last to first; five codes (at most 55 bits) per flush.
        let (head, groups) = lits.as_rchunks::<5>();
        for g in groups.iter().rev() {
            for &b in g.iter().rev() {
                put(&mut w, b);
            }
            w.flush();
        }
        for &b in head.iter().rev() {
            put(&mut w, b);
        }
        w.finish_marked()
    }

    /// Four streams behind a jump table, written into `buf` at `pos`; returns where they
    /// end, or `None` if a stream is too long for the table.
    pub(crate) fn encode_4x(&self, lits: &[u8], buf: &mut Scratch, pos: usize) -> Option<usize> {
        let seg = lits.len().div_ceil(4);
        let mut sizes = [0usize; 4];
        let mut end = pos + 6;
        let mut k = 0;
        for c in lits.chunks(seg) {
            let e = self.encode_1x(c, buf, end);
            *sizes.get_mut(k)? = e - end;
            end = e;
            k += 1;
        }
        if k != 4 {
            return None;
        }
        for (i, &n) in sizes[..3].iter().enumerate() {
            buf[pos + 2 * i..pos + 2 * i + 2]
                .copy_from_slice(&u16::try_from(n).ok()?.to_le_bytes());
        }
        Some(end)
    }
}

/// The cheap depth limit for `len` literals up to `max_symbol` (`HUF_optimalTableLog`
/// without the depth search, i.e. `FSE_optimalTableLog_internal(11, len, max_symbol, 1)`):
/// short inputs get shallower codes.
pub(crate) fn table_log(len: usize, max_symbol: u32) -> u32 {
    let len = len.max(2) as u32;
    let max_bits_src = highbit(len - 1).saturating_sub(1);
    let min_bits = (highbit(len) + 1).min(highbit(max_symbol.max(1)) + 2);
    MAX_BITS.min(max_bits_src).max(min_bits).clamp(5, MAX_BITS)
}

/// Weights for every symbol but the last (implied), FSE-compressed when that is smaller.
fn describe(weights: &[u8]) -> Option<Vec<u8>> {
    if let Some(fse) = fse_describe(weights)
        && fse.len() < weights.len() / 2
    {
        let mut out = vec![fse.len() as u8];
        out.extend_from_slice(&fse);
        return Some(out);
    }
    if weights.len() > 128 {
        return None;
    }
    let mut out = vec![(127 + weights.len()) as u8];
    out.extend(
        weights
            .chunks(2)
            .map(|p| (p[0] << 4) | p.get(1).copied().unwrap_or(0)),
    );
    Some(out)
}

fn fse_describe(weights: &[u8]) -> Option<Vec<u8>> {
    if weights.len() < 2 {
        return None;
    }
    let mut counts = [0u32; 16];
    for &w in weights {
        counts[usize::from(w)] += 1;
    }
    let max = counts.iter().rposition(|&c| c > 0)?;
    if counts.iter().filter(|&&c| c > 0).count() < 2 {
        return None;
    }
    let counts = &counts[..=max];
    let log = fse::optimal_log(WEIGHT_LOG, weights.len() as u32, max as u32);
    let norm = fse::normalize(counts, log);
    let table = CTable::new(&norm, log);
    let mut w = BitWriter::default();
    let mut i = weights.len();
    let (mut s1, mut s2);
    if i % 2 == 1 {
        s1 = table.init(weights[i - 1]);
        s2 = table.init(weights[i - 2]);
        table.encode(&mut s1, weights[i - 3], &mut w);
        i -= 3;
    } else {
        s2 = table.init(weights[i - 1]);
        s1 = table.init(weights[i - 2]);
        i -= 2;
    }
    while i > 0 {
        table.encode(&mut s2, weights[i - 1], &mut w);
        table.encode(&mut s1, weights[i - 2], &mut w);
        i -= 2;
    }
    table.flush(s2, &mut w);
    table.flush(s1, &mut w);
    let mut out = write_ncount(&norm, log);
    out.extend_from_slice(&w.finish_marked());
    // The reference decoder infers the count from where the stream ends; make sure it agrees.
    (out.len() < 128 && fse_weights(&out).is_ok_and(|back| back == weights)).then_some(out)
}

/// Huffman code lengths limited to `max` bits, forming a complete prefix code.
fn limited_lengths(counts: &[u32], max: u32) -> Vec<u8> {
    let mut lengths = huffman_lengths(counts);
    let max = max as u8;
    if lengths.iter().all(|&l| l <= max) {
        return lengths;
    }
    // Kraft sum in units of 2^-max; clamp, then lengthen cheap codes until it fits.
    let unit = |l: u8| 1u64 << (max - l);
    for l in &mut lengths {
        *l = (*l).min(max);
    }
    let target = 1u64 << max;
    let mut kraft: u64 = lengths.iter().filter(|&&l| l > 0).map(|&l| unit(l)).sum();
    let mut order: Vec<usize> = (0..counts.len()).filter(|&s| counts[s] > 0).collect();
    order.sort_by_key(|&s| (counts[s], std::cmp::Reverse(lengths[s])));
    while kraft > target {
        // Lengthen the rarest symbol among the deepest non-maximal codes.
        let deepest = order
            .iter()
            .filter(|&&s| lengths[s] < max)
            .map(|&s| lengths[s])
            .max()
            .expect("fixable");
        let s = *order
            .iter()
            .find(|&&s| lengths[s] == deepest)
            .expect("exists");
        kraft -= unit(lengths[s]) / 2;
        lengths[s] += 1;
    }
    while kraft < target {
        let deepest = order
            .iter()
            .filter(|&&s| lengths[s] > 1)
            .map(|&s| lengths[s])
            .max()
            .expect("fixable");
        if kraft + unit(deepest) > target {
            break;
        }
        let s = *order
            .iter()
            .rev()
            .find(|&&s| lengths[s] == deepest)
            .expect("exists");
        kraft += unit(lengths[s]);
        lengths[s] -= 1;
    }
    debug_assert_eq!(kraft, target);
    lengths
}

/// Unrestricted Huffman code lengths (two-queue construction).
fn huffman_lengths(counts: &[u32]) -> Vec<u8> {
    let mut leaves: Vec<(u64, usize)> = counts
        .iter()
        .enumerate()
        .filter(|&(_, &c)| c > 0)
        .map(|(s, &c)| (u64::from(c), s))
        .collect();
    leaves.sort_unstable();
    let n = leaves.len();
    let mut lengths = vec![0u8; counts.len()];
    if n == 1 {
        lengths[leaves[0].1] = 1;
        return lengths;
    }
    // Nodes 0..n are leaves, then internal nodes in creation order.
    let mut weight: Vec<u64> = leaves.iter().map(|l| l.0).collect();
    let mut parent = vec![0usize; 2 * n - 1];
    let (mut leaf, mut inner) = (0, n);
    for node in n..2 * n - 1 {
        let mut pick = || {
            if leaf < n && (inner >= weight.len() || weight[leaf] <= weight[inner]) {
                leaf += 1;
                leaf - 1
            } else {
                inner += 1;
                inner - 1
            }
        };
        let (a, b) = (pick(), pick());
        weight.push(weight[a] + weight[b]);
        parent[a] = node;
        parent[b] = node;
    }
    let mut depth = vec![0u8; 2 * n - 1];
    for node in (0..2 * n - 2).rev() {
        depth[node] = depth[parent[node]] + 1;
    }
    for (i, &(_, s)) in leaves.iter().enumerate() {
        lengths[s] = depth[i];
    }
    lengths
}

#[cfg(test)]
mod tests {
    use super::*;

    fn round_trip(lits: &[u8]) {
        let mut counts = [0u32; 256];
        for &b in lits {
            counts[usize::from(b)] += 1;
        }
        let enc = Encoder::build(&counts, MAX_BITS).expect("encodable");
        let small = Encoder::build_smallest(&counts).expect("encodable");
        let (table, used) = read_table(&small.description).unwrap();
        assert_eq!(used, small.description.len());
        let mut out = vec![0u8; lits.len()];
        let mut buf = crate::bits::new_scratch();
        let end = small.encode_1x(lits, &mut buf, 3);
        table.decode_1x(&buf[3..end], &mut out).unwrap();
        assert_eq!(out, lits);
        let (table, used) = read_table(&enc.description).unwrap();
        assert_eq!(used, enc.description.len());
        let mut out = vec![0u8; lits.len()];
        let mut buf = crate::bits::new_scratch();
        let end = enc.encode_1x(lits, &mut buf, 3);
        table.decode_1x(&buf[3..end], &mut out).unwrap();
        assert_eq!(out, lits);
        if lits.len() >= 16 {
            let end = enc.encode_4x(lits, &mut buf, 1).unwrap();
            table.decode_4x(&buf[1..end], &mut out).unwrap();
            assert_eq!(out, lits);
        }
    }

    #[test]
    fn text_and_skewed_and_wide() {
        round_trip(b"the quick brown fox jumps over the lazy dog, again and again and again");
        let skewed: Vec<u8> = (0..5000u32)
            .map(|i| {
                if i % 97 == 0 {
                    (i % 251) as u8
                } else {
                    b'a' + (i % 3) as u8
                }
            })
            .collect();
        round_trip(&skewed);
        // Fibonacci-like counts force the length limiter to work.
        let mut fib = Vec::new();
        let (mut a, mut b) = (1usize, 1usize);
        for s in 0..20u8 {
            fib.extend(std::iter::repeat_n(s, a));
            (a, b) = (b, a + b);
        }
        round_trip(&fib);
        // Over 128 symbols, so only the FSE-compressed description can express it.
        let wide: Vec<u8> = (0..60_000u32)
            .map(|i| (i.wrapping_mul(2_654_435_761) >> 13) as u8 % ((i % 7 + 1) * 36) as u8)
            .collect();
        round_trip(&wide);
    }

    #[test]
    fn many_stream_endings() {
        // Streams end in every kind of marker byte, which changes how the fast 4-stream
        // loop starts; lengths vary where it hands over to the careful one.
        let mut x = 0x2545_F491_4F6C_DD1Du64;
        for n in 0..300usize {
            let len = 20 + n * 7;
            let data: Vec<u8> = (0..len)
                .map(|_| {
                    x ^= x << 13;
                    x ^= x >> 7;
                    x ^= x << 17;
                    (x % 61) as u8 & (x >> 8) as u8
                })
                .collect();
            if data.iter().any(|&b| b != data[0]) {
                round_trip(&data);
            }
        }
    }
}
