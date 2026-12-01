//! Finite State Entropy (tANS): table descriptions, decoding and encoding tables.

use crate::{
    Error,
    bits::{BitWriter, ForwardReader},
    corrupt,
    tables::highbit,
};

/// Reads a normalized-count table description: `(counts, table_log, bytes_used)`.
pub(crate) fn read_ncount(
    src: &[u8],
    max_symbol: usize,
    max_log: u32,
) -> Result<(Vec<i16>, u32, usize), Error> {
    let mut r = ForwardReader::new(src);
    let log = r.peek(4) + 5;
    r.skip(4);
    if log > max_log {
        return Err(corrupt("FSE table log too large"));
    }
    let mut remaining: i32 = (1 << log) + 1;
    let mut threshold: i32 = 1 << log;
    let mut nb_bits = log + 1;
    let mut counts: Vec<i16> = Vec::with_capacity(max_symbol + 1);
    let mut previous0 = false;
    while remaining > 1 {
        if previous0 {
            let mut n0 = counts.len();
            loop {
                let repeat = r.peek(2);
                r.skip(2);
                n0 += repeat as usize;
                if repeat != 3 || r.overrun() {
                    break;
                }
            }
            if n0 > max_symbol {
                return Err(corrupt("FSE zero run past the alphabet"));
            }
            counts.resize(n0, 0);
        }
        if counts.len() > max_symbol {
            return Err(corrupt("FSE description has too many symbols"));
        }
        let max = (2 * threshold - 1) - remaining;
        let v = r.peek(nb_bits).cast_signed();
        let count = if (v & (threshold - 1)) < max {
            r.skip(nb_bits - 1);
            v & (threshold - 1)
        } else {
            r.skip(nb_bits);
            let c = v & (2 * threshold - 1);
            if c >= threshold { c - max } else { c }
        } - 1;
        remaining -= count.abs();
        counts.push(count as i16);
        previous0 = count == 0;
        while remaining < threshold {
            nb_bits -= 1;
            threshold >>= 1;
        }
        if r.overrun() {
            return Err(corrupt("truncated FSE description"));
        }
    }
    if remaining != 1 {
        return Err(corrupt("FSE description does not sum up"));
    }
    Ok((counts, log, r.bytes_consumed()))
}

/// Writes a normalized-count table description (the inverse of [`read_ncount`]).
pub(crate) fn write_ncount(norm: &[i16], log: u32) -> Vec<u8> {
    let mut w = BitWriter::with_capacity(64);
    w.add(u64::from(log - 5), 4);
    let mut remaining: i32 = (1 << log) + 1;
    let mut threshold: i32 = 1 << log;
    let mut nb_bits = log + 1;
    let mut previous0 = false;
    let mut s = 0;
    while s < norm.len() && remaining > 1 {
        if previous0 {
            let mut start = s;
            while s < norm.len() && norm[s] == 0 {
                s += 1;
            }
            debug_assert!(s < norm.len(), "trailing zero counts must be trimmed");
            while s >= start + 24 {
                start += 24;
                w.add(0xFFFF, 16);
            }
            while s >= start + 3 {
                start += 3;
                w.add(3, 2);
            }
            w.add((s - start) as u64, 2);
        }
        let mut count = i32::from(norm[s]);
        s += 1;
        let max = (2 * threshold - 1) - remaining;
        remaining -= count.abs();
        count += 1;
        if count >= threshold {
            count += max;
        }
        w.add(count as u64, nb_bits - u32::from(count < max));
        previous0 = count == 1;
        while remaining < threshold {
            nb_bits -= 1;
            threshold >>= 1;
        }
    }
    w.finish()
}

#[derive(Debug, Clone, Copy, Default)]
pub(crate) struct DEntry {
    pub(crate) symbol: u8,
    pub(crate) bits: u8,
    pub(crate) base: u16,
}

/// Largest table any zstd FSE stream uses.
const MAX_TABLE: usize = 1 << 9;

/// Spreads symbols over `symbols` (length `1 << log`) exactly as the reference does.
fn spread(norm: &[i16], log: u32, symbols: &mut [u8]) -> Result<(), Error> {
    let size = 1usize << log;
    let mut high = size;
    for (s, &n) in norm.iter().enumerate() {
        if n == -1 {
            high = high
                .checked_sub(1)
                .ok_or_else(|| corrupt("FSE table overfull"))?;
            symbols[high] = s as u8;
        }
    }
    let step = (size >> 1) + (size >> 3) + 3;
    let mask = size - 1;
    let mut pos = 0;
    for (s, &n) in norm.iter().enumerate() {
        for _ in 0..n.max(0) {
            symbols[pos] = s as u8;
            loop {
                pos = (pos + step) & mask;
                if pos < high {
                    break;
                }
            }
        }
    }
    if pos != 0 {
        return Err(corrupt("invalid FSE distribution"));
    }
    Ok(())
}

/// Calls `f(state, entry)` for every decoding state, without allocating.
pub(crate) fn for_each_dentry(
    norm: &[i16],
    log: u32,
    mut f: impl FnMut(usize, DEntry),
) -> Result<(), Error> {
    let size = 1usize << log;
    if size > MAX_TABLE || norm.len() > 256 {
        return Err(corrupt("FSE table too large"));
    }
    let mut symbols = [0u8; MAX_TABLE];
    spread(norm, log, &mut symbols[..size])?;
    let mut next = [0u32; 256];
    for (slot, &n) in next.iter_mut().zip(norm) {
        *slot = if n == -1 { 1 } else { n.max(0) as u32 };
    }
    for (u, &s) in symbols[..size].iter().enumerate() {
        let state = next[usize::from(s)];
        next[usize::from(s)] += 1;
        let bits = log - highbit(state);
        f(
            u,
            DEntry {
                symbol: s,
                bits: bits as u8,
                base: ((state << bits) - size as u32) as u16,
            },
        );
    }
    Ok(())
}

pub(crate) fn build_dtable(norm: &[i16], log: u32) -> Result<Vec<DEntry>, Error> {
    let mut table = vec![DEntry::default(); 1 << log];
    for_each_dentry(norm, log, |u, e| table[u] = e)?;
    Ok(table)
}

#[derive(Debug, Clone, Copy, Default)]
struct SymbolTransform {
    delta_nb_bits: u32,
    delta_find_state: i32,
}

/// Symbols any sequence or weight table can have (codes are at most 52).
const CT_SYMBOLS: usize = 64;

#[derive(Debug, Clone)]
pub(crate) struct CTable {
    log: u32,
    norm: Vec<i16>,
    // Fixed sizes with masked indices: lookups in the hot loop need no bounds checks.
    states: Box<[u16; MAX_TABLE]>,
    symbols: Box<[SymbolTransform; CT_SYMBOLS]>,
}

impl CTable {
    pub(crate) fn new(norm: &[i16], log: u32) -> Self {
        let size = 1u32 << log;
        let mut symbols = vec![0u8; size as usize];
        spread(norm, log, &mut symbols).expect("encoder builds valid distributions");
        let mut cumul = vec![0u32; norm.len() + 1];
        for (s, &n) in norm.iter().enumerate() {
            cumul[s + 1] = cumul[s] + if n == -1 { 1 } else { n.max(0) as u32 };
        }
        let mut states = Box::new([0u16; MAX_TABLE]);
        for (u, &s) in symbols.iter().enumerate() {
            let slot = &mut cumul[usize::from(s)];
            states[*slot as usize] = (size + u as u32) as u16;
            *slot += 1;
        }
        let mut total = 0i32;
        let mut transforms = Box::new([SymbolTransform::default(); CT_SYMBOLS]);
        for (t, &n) in transforms.iter_mut().zip(norm) {
            *t = match n {
                0 => SymbolTransform {
                    delta_nb_bits: ((log + 1) << 16) - size,
                    delta_find_state: 0,
                },
                -1 | 1 => {
                    total += 1;
                    SymbolTransform {
                        delta_nb_bits: (log << 16) - size,
                        delta_find_state: total - 2,
                    }
                }
                n => {
                    let n = i32::from(n);
                    let max_bits_out = log - highbit((n - 1) as u32);
                    let min_state_plus = (n as u32) << max_bits_out;
                    let t = SymbolTransform {
                        delta_nb_bits: (max_bits_out << 16) - min_state_plus,
                        delta_find_state: total - n,
                    };
                    total += n;
                    t
                }
            };
        }
        Self {
            log,
            norm: norm.to_vec(),
            states,
            symbols: transforms,
        }
    }

    /// The first (last-encoded) symbol sets the state without emitting bits.
    #[inline(always)]
    pub(crate) fn init(&self, symbol: u8) -> u32 {
        let t = self.symbols[usize::from(symbol) & (CT_SYMBOLS - 1)];
        let nb = (t.delta_nb_bits + (1 << 15)) >> 16;
        let value = (nb << 16).wrapping_sub(t.delta_nb_bits);
        self.next_state(value >> nb, t)
    }

    #[inline(always)]
    fn next_state(&self, base: u32, t: SymbolTransform) -> u32 {
        let i = base.cast_signed() + t.delta_find_state;
        u32::from(self.states[i as usize & (MAX_TABLE - 1)])
    }

    #[inline(always)]
    pub(crate) fn encode(&self, state: &mut u32, symbol: u8, w: &mut BitWriter) {
        let t = self.symbols[usize::from(symbol) & (CT_SYMBOLS - 1)];
        let nb = (*state + t.delta_nb_bits) >> 16;
        w.add(u64::from(*state), nb);
        *state = self.next_state(*state >> nb, t);
    }

    /// One encoding step without writing: the bits to emit (already masked) and their count.
    #[inline(always)]
    pub(crate) fn step(&self, state: &mut u32, symbol: u8) -> (u64, u32) {
        let t = self.symbols[usize::from(symbol) & (CT_SYMBOLS - 1)];
        let nb = (*state + t.delta_nb_bits) >> 16;
        let bits = u64::from(*state & crate::bits::low_mask(nb));
        *state = self.next_state(*state >> nb, t);
        (bits, nb)
    }

    /// A table for a single symbol: every code costs zero bits.
    pub(crate) fn rle(symbol: u8) -> Self {
        let mut norm = vec![0i16; usize::from(symbol) + 1];
        norm[usize::from(symbol)] = 1;
        Self {
            log: 0,
            norm,
            states: Box::new([0; MAX_TABLE]),
            symbols: Box::new([SymbolTransform::default(); CT_SYMBOLS]),
        }
    }

    pub(crate) fn flush(&self, state: u32, w: &mut BitWriter) {
        w.add(u64::from(state), self.log);
    }

    pub(crate) fn flush_fast(&self, state: u32, w: &mut crate::bits::FastWriter<'_>) {
        w.add(u64::from(state), self.log);
    }

    /// Estimated cost in bits of coding `counts`; `None` if a used symbol has no slot.
    pub(crate) fn cost(&self, counts: &[u32]) -> Option<f64> {
        let mut bits = 0.0;
        for (s, &c) in counts.iter().enumerate() {
            if c == 0 {
                continue;
            }
            let n = match self.norm.get(s)? {
                0 => return None,
                -1 => 1,
                &n => n,
            };
            bits += f64::from(c) * (f64::from(self.log) - f64::from(n).log2());
        }
        Some(bits)
    }
}

/// Approximates counts with a distribution summing to `1 << log`; every used symbol keeps
/// at least one slot. Trailing unused symbols must already be trimmed.
pub(crate) fn normalize(counts: &[u32], log: u32) -> Vec<i16> {
    let total: u64 = counts.iter().map(|&c| u64::from(c)).sum();
    let target = 1i64 << log;
    let mut norm: Vec<i16> = counts
        .iter()
        .map(|&c| {
            if c == 0 {
                0
            } else {
                ((u64::from(c) * target as u64 + total / 2) / total).max(1) as i16
            }
        })
        .collect();
    let mut sum: i64 = norm.iter().map(|&n| i64::from(n)).sum();
    while sum > target {
        let i = (0..norm.len())
            .filter(|&i| norm[i] > 1)
            .max_by_key(|&i| norm[i])
            .expect("room to shrink");
        norm[i] -= 1;
        sum -= 1;
    }
    if sum < target {
        let i = (0..counts.len())
            .max_by_key(|&i| counts[i])
            .expect("non-empty");
        norm[i] += (target - sum) as i16;
    }
    norm
}

/// Table log choice from the reference implementation (`FSE_optimalTableLog`).
pub(crate) fn optimal_log(max_log: u32, total: u32, max_symbol: u32) -> u32 {
    let max_bits_src = highbit(total.max(2) - 1).saturating_sub(2);
    let min_bits = (highbit(total.max(1)) + 1).min(highbit(max_symbol.max(1)) + 2);
    max_log.min(max_bits_src).max(min_bits).clamp(5, max_log)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ncount_round_trip() {
        let counts = [
            500u32, 0, 0, 0, 0, 3, 90, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
            0, 0, 7,
        ];
        for log in 5..=9 {
            let norm = normalize(&counts, log);
            assert_eq!(
                norm.iter().map(|&n| i32::from(n.abs())).sum::<i32>(),
                1 << log
            );
            let bytes = write_ncount(&norm, log);
            let (back, back_log, used) = read_ncount(&bytes, 35, 9).unwrap();
            assert_eq!((back, back_log, used), (norm, log, bytes.len()));
        }
    }

    #[test]
    fn encode_decode() {
        let counts = [40u32, 10, 3, 1, 25];
        let log = 6;
        let norm = normalize(&counts, log);
        let ct = CTable::new(&norm, log);
        let dt = build_dtable(&norm, log).unwrap();
        let msg: Vec<u8> = (0..300).map(|i| [0, 4, 1, 0, 2, 4, 0, 3][i % 8]).collect();
        // Encode backwards so the decoder sees the message in order.
        let mut w = BitWriter::default();
        let mut state = ct.init(*msg.last().unwrap());
        for &s in msg[..msg.len() - 1].iter().rev() {
            ct.encode(&mut state, s, &mut w);
        }
        ct.flush(state, &mut w);
        let bytes = w.finish_marked();
        let mut r = crate::bits::BackwardReader::new(&bytes).unwrap();
        let mut st = r.read(log) as usize;
        for (i, &want) in msg.iter().enumerate() {
            let e = dt[st];
            assert_eq!(e.symbol, want, "at {i}");
            r.reload();
            st = usize::from(e.base) + r.read(u32::from(e.bits)) as usize;
        }
    }
}
