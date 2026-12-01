//! Frame and block encoding.

use std::{cell::RefCell, sync::OnceLock};

use crate::{
    bits::{FastWriter, Scratch, new_scratch},
    decode::{MAGIC, MAX_BLOCK},
    fse::{self, CTable, write_ncount},
    huf,
    matcher::{Block, Matcher, Params, Seq, Strategy},
    tables::{
        LL_DEFAULT, LL_MAX_LOG, MAX_LL, MAX_ML, MAX_OF, ML_DEFAULT, ML_MAX_LOG, OF_DEFAULT,
        OF_MAX_LOG, highbit, ll_code, ml_code,
    },
    xxhash::Xxh64,
};

/// The table chosen for one sequence field. RLE is kept apart because it has its own
/// mode and cost rule, but encodes through an equivalent zero-bit table.
#[derive(Debug, Clone)]
enum Table {
    Rle(u8, CTable),
    Fse(CTable),
}

impl Table {
    fn rle(symbol: u8) -> Self {
        Self::Rle(symbol, CTable::rle(symbol))
    }

    fn ctable(&self) -> &CTable {
        match self {
            Self::Rle(_, t) | Self::Fse(t) => t,
        }
    }

    fn cost(&self, counts: &[u32]) -> Option<f64> {
        match self {
            Self::Rle(s, _) => counts
                .iter()
                .enumerate()
                .all(|(i, &c)| c == 0 || i == usize::from(*s))
                .then_some(0.0),
            Self::Fse(t) => t.cost(counts),
        }
    }
}

struct Defaults {
    ll: CTable,
    of: CTable,
    ml: CTable,
}

fn defaults() -> &'static Defaults {
    static D: OnceLock<Defaults> = OnceLock::new();
    D.get_or_init(|| Defaults {
        ll: CTable::new(LL_DEFAULT.1, LL_DEFAULT.0),
        of: CTable::new(OF_DEFAULT.1, OF_DEFAULT.0),
        ml: CTable::new(ML_DEFAULT.1, ML_DEFAULT.0),
    })
}

/// Entropy state carried between the compressed blocks of a frame.
#[derive(Debug, Clone, Default)]
struct State {
    ll: Option<Table>,
    of: Option<Table>,
    ml: Option<Table>,
    /// The Huffman table of the last block whose literals carried one.
    huf: Option<huf::Encoder>,
}

/// Compresses `src` as one complete frame with a checksum, appending to `out`.
pub(crate) fn compress_frame(src: &[u8], level: i32, out: &mut Vec<u8>) {
    out.extend_from_slice(&MAGIC.to_le_bytes());
    let len = src.len() as u64;
    let (flag, fcs): (u8, Vec<u8>) = match len {
        0..256 => (0, vec![len as u8]),
        256..65_792 => (1, ((len - 256) as u16).to_le_bytes().to_vec()),
        65_792..=0xFFFF_FFFF => (2, (len as u32).to_le_bytes().to_vec()),
        _ => (3, len.to_le_bytes().to_vec()),
    };
    out.push((flag << 6) | 0x20 | 0x04);
    out.extend_from_slice(&fcs);

    let params = Params::for_level(level, src.len());
    // Tables and buffers stay with the thread: fresh multi-megabyte allocations per frame
    // cost page faults and, on many threads, TLB shootdowns.
    thread_local! {
        static STATE: RefCell<Option<(Matcher, Block, Box<Scratch>)>> = const { RefCell::new(None) };
    }
    let (mut matcher, mut block, mut body) = STATE
        .take()
        .unwrap_or_else(|| (Matcher::new(params), Block::default(), new_scratch()));
    matcher.reset(params);
    let lits = LitPolicy::for_strategy(params.strategy);
    // As the reference: the optimal parsers' blocks are split where statistics change.
    let split = matches!(
        params.strategy,
        Strategy::BtOpt | Strategy::BtUltra | Strategy::BtUltra2
    ) && params.window_log >= 17;
    frame_blocks(src, &mut matcher, &mut block, &mut body, lits, split, out);
    STATE.set(Some((matcher, block, body)));
    let mut hash = Xxh64::new();
    hash.update(src);
    out.extend_from_slice(&(hash.digest() as u32).to_le_bytes());
}

/// When and how literals are Huffman-coded.
#[derive(Debug, Clone, Copy)]
struct LitPolicy {
    /// Fewer literals stay raw.
    min_len: usize,
    /// The coded size must save at least `(len >> gain_log) + 2` bytes.
    gain_log: u32,
    /// Search the code depth for the smallest output instead of deriving it from the size.
    smallest: bool,
    /// Repeat the previous table for up to 1 KiB of literals without building a new one.
    prefer_repeat: bool,
}

impl LitPolicy {
    /// As the reference (`ZSTD_minLiteralsToCompress`, `ZSTD_minGain`, and the flags of
    /// `ZSTD_compressLiterals`): the optimal parsers spend more effort and accept smaller
    /// gains, since their literals are what matching could not remove, so often nearly flat
    /// yet still worth coding; the fastest strategies reuse tables on small blocks.
    fn for_strategy(s: Strategy) -> Self {
        let (min_len, gain_log) = match s {
            Strategy::BtOpt => (32, 6),
            Strategy::BtUltra => (16, 7),
            Strategy::BtUltra2 => (8, 8),
            _ => (64, 6),
        };
        Self {
            min_len,
            gain_log,
            smallest: matches!(s, Strategy::BtUltra | Strategy::BtUltra2),
            prefer_repeat: matches!(s, Strategy::Fast | Strategy::DoubleFast | Strategy::Greedy),
        }
    }

    /// Smallest saving for which coding `len` literals is worth it.
    fn min_gain(self, len: usize) -> usize {
        (len >> self.gain_log) + 2
    }

    /// A new Huffman table for `counts` of `len` literals.
    fn table(self, counts: &[u32; 256], len: usize) -> Option<huf::Encoder> {
        if self.smallest {
            huf::Encoder::build_smallest(counts)
        } else {
            let max_symbol = counts.iter().rposition(|&c| c > 0).unwrap_or(0) as u32;
            huf::Encoder::build(counts, huf::table_log(len, max_symbol))
        }
    }
}

fn frame_blocks(
    src: &[u8],
    matcher: &mut Matcher,
    block: &mut Block,
    body: &mut Scratch,
    lits: LitPolicy,
    split: bool,
    out: &mut Vec<u8>,
) {
    let mut state = State::default();
    let mut rep = [1u32, 4, 8];
    let mut start = 0;
    loop {
        let end = (start + MAX_BLOCK).min(src.len());
        let last = end == src.len();
        let raw = &src[start..end];
        let saved_rep = rep;
        matcher.block(src, start, end, &mut rep, block);
        let header = |kind: u32, size: usize| {
            ((size as u32) << 3 | kind << 1 | u32::from(last)).to_le_bytes()
        };
        let mark = out.len();
        if raw.len() > 1 && raw.iter().all(|&b| b == raw[0]) {
            out.extend_from_slice(&header(1, raw.len())[..3]);
            out.push(raw[0]);
            rep = saved_rep;
        } else if split && encode_split(block, raw, last, &mut state, body, lits, out) {
            // Written as several blocks with their own tables.
        } else {
            let mut next = state.clone();
            out.extend_from_slice(&[0; 3]);
            if !raw.is_empty()
                && encode_block(&block.seqs, block.lits(), &mut next, body, lits, out)
                && out.len() - mark - 3 < raw.len()
            {
                let size = out.len() - mark - 3;
                out[mark..mark + 3].copy_from_slice(&header(2, size)[..3]);
                state = next;
            } else {
                out.truncate(mark);
                out.extend_from_slice(&header(0, raw.len())[..3]);
                out.extend_from_slice(raw);
                // The decoder never saw these sequences, so their repeat offsets do not count.
                rep = saved_rep;
            }
        }
        if last {
            break;
        }
        start = end;
    }
}

/// Appends a compressed block body to `out`, using `body` as scratch; `false` if it cannot
/// be represented or cannot beat a raw block.
fn encode_block(
    seqs: &[Seq],
    lits: &[u8],
    state: &mut State,
    body: &mut Scratch,
    policy: LitPolicy,
    out: &mut Vec<u8>,
) -> bool {
    let n = encode_literals(lits, body, policy, &mut state.huf);
    if n == 0 {
        // Raw literals and nothing else: the block cannot shrink.
        if seqs.is_empty() {
            return false;
        }
        let h = raw_literals_header(0, lits.len(), body);
        out.extend_from_slice(&body[..h]);
        out.extend_from_slice(lits);
    } else {
        out.extend_from_slice(&body[..n]);
    }
    match encode_sequences(seqs, state, body) {
        Some(n) => {
            out.extend_from_slice(&body[..n]);
            true
        }
        None => false,
    }
}

/// Fewest sequences on each side of a split (the reference's
/// `MIN_SEQUENCES_BLOCK_SPLITTING`), and most splits per block.
const SPLIT_MIN_SEQS: usize = 300;
const MAX_SPLITS: usize = 196;

/// Writes one matcher block as several compressed blocks where separate entropy tables
/// pay off (`ZSTD_compressBlock_splitBlock`); `false` (nothing written) when no split
/// helps or a part would not compress, so the caller writes the block whole.
fn encode_split(
    block: &Block,
    raw: &[u8],
    last: bool,
    state: &mut State,
    body: &mut Scratch,
    policy: LitPolicy,
    out: &mut Vec<u8>,
) -> bool {
    let seqs = &block.seqs[..];
    if seqs.len() < 2 * SPLIT_MIN_SEQS {
        return false;
    }
    // Literal and source offsets where each sequence starts.
    let mut lit_at = Vec::with_capacity(seqs.len() + 1);
    let mut src_at = Vec::with_capacity(seqs.len() + 1);
    let (mut l, mut p) = (0usize, 0usize);
    for s in seqs {
        lit_at.push(l);
        src_at.push(p);
        l += s.lit_len as usize;
        p += (s.lit_len + s.match_len) as usize;
    }
    lit_at.push(l);
    src_at.push(p);
    let lits = block.lits();
    // The last part also carries the literals after the last sequence.
    let part = |a: usize, b: usize| {
        let lit_end = if b == seqs.len() {
            lits.len()
        } else {
            lit_at[b]
        };
        let src_end = if b == seqs.len() {
            raw.len()
        } else {
            src_at[b]
        };
        (&seqs[a..b], &lits[lit_at[a]..lit_end], src_at[a]..src_end)
    };
    let mut cuts = Vec::new();
    split_points(0, seqs.len(), &mut cuts, &|a, b| {
        let (s, l, _) = part(a, b);
        estimate_block(s, l, state, policy)
    });
    if cuts.is_empty() {
        return false;
    }
    cuts.push(seqs.len());
    let mark = out.len();
    let mut next = state.clone();
    let mut from = 0;
    for &to in &cuts {
        let (s, l, range) = part(from, to);
        let len = range.len();
        let at = out.len();
        out.extend_from_slice(&[0; 3]);
        if !encode_block(s, l, &mut next, body, policy, out) || out.len() - at - 3 >= len {
            // A raw part would hide its sequences' repeat offsets from the decoder.
            out.truncate(mark);
            return false;
        }
        let end = last && to == seqs.len();
        let h = ((out.len() - at - 3) as u32) << 3 | 2 << 1 | u32::from(end);
        out[at..at + 3].copy_from_slice(&h.to_le_bytes()[..3]);
        from = to;
    }
    *state = next;
    true
}

/// Recursively halves `[a, b)` while the halves are estimated smaller than the whole
/// (`ZSTD_deriveBlockSplitsHelper`), collecting the cut points in order.
fn split_points(
    a: usize,
    b: usize,
    cuts: &mut Vec<usize>,
    estimate: &dyn Fn(usize, usize) -> usize,
) {
    if b - a < SPLIT_MIN_SEQS || cuts.len() >= MAX_SPLITS {
        return;
    }
    let mid = usize::midpoint(a, b);
    if estimate(a, mid) + estimate(mid, b) < estimate(a, b) {
        split_points(a, mid, cuts, estimate);
        cuts.push(mid);
        split_points(mid, b, cuts, estimate);
    }
}

/// Estimated compressed size of a block of `seqs` and `lits`, with the tables of `state`
/// available for reuse.
fn estimate_block(seqs: &[Seq], lits: &[u8], state: &State, policy: LitPolicy) -> usize {
    let raw_lits = lits.len() + 3;
    let lit_size = if lits.len() >= policy.min_len {
        let counts = histogram(lits);
        let max = counts.iter().copied().max().unwrap_or(0) as usize;
        if max == lits.len() {
            4
        } else if max <= (lits.len() >> 7) + 4 {
            raw_lits
        } else {
            // No depth search here: estimates run many times per block.
            let fresh = huf::Encoder::build(&counts, huf::MAX_BITS)
                .map(|enc| enc.description.len() + (enc.cost_bits(&counts) as usize).div_ceil(8));
            let repeat = state
                .huf
                .as_ref()
                .filter(|old| old.covers(&counts))
                .map(|old| (old.cost_bits(&counts) as usize).div_ceil(8));
            match fresh.into_iter().chain(repeat).min() {
                Some(est) if est + 6 < lits.len() - policy.min_gain(lits.len()) => est + 11,
                _ => raw_lits,
            }
        }
    } else {
        raw_lits
    };
    let n = seqs.len();
    if n == 0 {
        return lit_size + 1;
    }
    let (mut ll_counts, mut of_counts, mut ml_counts) = ([0u32; 64], [0u32; 64], [0u32; 64]);
    let mut extra = 0u64;
    for s in seqs {
        let (ll, ml) = (
            usize::from(ll_code(s.lit_len)),
            usize::from(ml_code(s.match_len - 3)),
        );
        let of = (highbit(s.of_value) as usize).min(63);
        ll_counts[ll & 63] += 1;
        ml_counts[ml & 63] += 1;
        of_counts[of] += 1;
        extra += u64::from(LL_BITS_64[ll & 63]) + u64::from(ML_BITS_64[ml & 63]) + of as u64;
    }
    if of_counts[MAX_OF + 1..].iter().any(|&c| c > 0) {
        return usize::MAX / 4;
    }
    let d = defaults();
    let (.., ll) = choose(
        &ll_counts[..=MAX_LL],
        n,
        &d.ll,
        state.ll.as_ref(),
        LL_MAX_LOG,
    );
    let (.., of) = choose(
        &of_counts[..=MAX_OF],
        n,
        &d.of,
        state.of.as_ref(),
        OF_MAX_LOG,
    );
    let (.., ml) = choose(
        &ml_counts[..=MAX_ML],
        n,
        &d.ml,
        state.ml.as_ref(),
        ML_MAX_LOG,
    );
    lit_size + 4 + ((ll + of + ml) as usize + extra as usize).div_ceil(8)
}

/// Writes a raw or RLE literals header at the start of `body`; returns its length.
fn raw_literals_header(kind: u8, n: usize, body: &mut Scratch) -> usize {
    match n {
        0..32 => {
            body[0] = kind | (n as u8) << 3;
            1
        }
        32..4096 => {
            body[..2].copy_from_slice(&(u16::from(kind) | 1 << 2 | (n as u16) << 4).to_le_bytes());
            2
        }
        _ => {
            body[..3]
                .copy_from_slice(&(u32::from(kind) | 3 << 2 | (n as u32) << 4).to_le_bytes()[..3]);
            3
        }
    }
}

/// Writes an RLE or Huffman literals section at the start of `body` and returns its length,
/// or 0 if the literals should stay raw. `huf` is the previous block's table, replaced when
/// a new one is written.
fn encode_literals(
    lits: &[u8],
    body: &mut Scratch,
    policy: LitPolicy,
    huf: &mut Option<huf::Encoder>,
) -> usize {
    if lits.len() > 1 && lits.iter().all(|&b| b == lits[0]) {
        let h = raw_literals_header(1, lits.len(), body);
        body[h] = lits[0];
        return h + 1;
    }
    if lits.len() >= policy.min_len {
        return huffman_literals(lits, body, policy, huf).unwrap_or(0);
    }
    0
}

/// Byte histogram, spread over four tables so repeated bytes do not serialise on one
/// counter.
fn histogram(data: &[u8]) -> [u32; 256] {
    let mut c = [[0u32; 256]; 4];
    let (quads, tail) = data.as_chunks::<4>();
    for q in quads {
        c[0][usize::from(q[0])] += 1;
        c[1][usize::from(q[1])] += 1;
        c[2][usize::from(q[2])] += 1;
        c[3][usize::from(q[3])] += 1;
    }
    for &b in tail {
        c[0][usize::from(b)] += 1;
    }
    let mut out = [0u32; 256];
    for (i, o) in out.iter_mut().enumerate() {
        *o = c[0][i] + c[1][i] + c[2][i] + c[3][i];
    }
    out
}

/// Huffman-coded literals section at the start of `body`, if it beats raw by a margin;
/// returns its length. Reuses the previous table (`set_repeat`) when that is no larger than
/// a new table with its description (`HUF_compress_internal`).
fn huffman_literals(
    lits: &[u8],
    body: &mut Scratch,
    policy: LitPolicy,
    prev: &mut Option<huf::Encoder>,
) -> Option<usize> {
    let len = lits.len();
    let counts = histogram(lits);
    // Nearly flat statistics cannot pay for a table (the reference's quick rejection).
    let max = counts.iter().copied().max().unwrap_or(0) as usize;
    if max <= (len >> 7) + 4 {
        return None;
    }
    let old = prev.as_ref().filter(|t| t.covers(&counts));
    let fresh = if old.is_some() && policy.prefer_repeat && len <= 1024 {
        None
    } else {
        policy.table(&counts, len)
    };
    let fresh = match (fresh, old) {
        (None, None) => return None,
        (None, Some(_)) => None,
        (Some(new), None) => Some(new),
        (Some(new), Some(old)) => {
            let h = new.description.len();
            let (old_size, new_size) = (old.cost_bits(&counts) >> 3, new.cost_bits(&counts) >> 3);
            (old_size > h as u64 + new_size && h + 12 < len).then_some(new)
        }
    };
    let enc = match (&fresh, old) {
        (Some(new), _) => {
            if new.description.len() + 12 >= len {
                return None;
            }
            new
        }
        (None, Some(old)) => old,
        (None, None) => unreachable!("one table is chosen"),
    };
    let description: &[u8] = if fresh.is_some() {
        &enc.description
    } else {
        &[]
    };
    let min_gain = policy.min_gain(len);
    let estimate = description.len() + (enc.cost_bits(&counts) as usize).div_ceil(8) + 6;
    if estimate >= len - min_gain {
        return None;
    }
    let single = len < 256;
    let (format, bits, header) = match len {
        n if single && n < 1024 => (0u64, 10, 3),
        0..1024 => (1, 10, 3),
        1024..16_384 => (2, 14, 4),
        16_384..262_144 => (3, 18, 5),
        _ => return None,
    };
    let streams = header + description.len();
    body[header..streams].copy_from_slice(description);
    let end = if single {
        enc.encode_1x(lits, body, streams)
    } else {
        enc.encode_4x(lits, body, streams)?
    };
    let size = end - header;
    if size >= len - min_gain {
        return None;
    }
    let kind = if fresh.is_some() { 2 } else { 3 };
    let h = kind | format << 2 | (len as u64) << 4 | (size as u64) << (4 + bits);
    body[..header].copy_from_slice(&h.to_le_bytes()[..header]);
    if let Some(new) = fresh {
        *prev = Some(new);
    }
    Some(end)
}

/// Picks the cheapest table for one field: RLE, predefined, repeat or a new distribution.
fn choose(
    counts: &[u32],
    total: usize,
    default: &CTable,
    previous: Option<&Table>,
    max_log: u32,
) -> (u8, Table, Vec<u8>, f64) {
    let max_symbol = counts
        .iter()
        .rposition(|&c| c > 0)
        .expect("at least one sequence");
    if counts.iter().filter(|&&c| c > 0).count() == 1 && total > 2 {
        return (1, Table::rle(max_symbol as u8), vec![max_symbol as u8], 8.0);
    }
    let mut best: (f64, u8, Option<Table>, Vec<u8>) = (f64::INFINITY, 0, None, Vec::new());
    if let Some(c) = default.cost(counts) {
        best = (c, 0, Some(Table::Fse(default.clone())), Vec::new());
    }
    if let Some(prev) = previous
        && let Some(c) = prev.cost(counts)
        && c < best.0
    {
        best = (c, 3, Some(prev.clone()), Vec::new());
    }
    // A custom table only pays for its header with enough sequences.
    if total >= 8 || best.2.is_none() {
        let log = fse::optimal_log(max_log, total as u32, max_symbol as u32);
        let norm = fse::normalize(&counts[..=max_symbol], log);
        let table = CTable::new(&norm, log);
        let header = write_ncount(&norm, log);
        let c = table.cost(counts).expect("covers every symbol") + header.len() as f64 * 8.0;
        if c < best.0 {
            best = (c, 2, Some(Table::Fse(table)), header);
        }
    }
    (best.1, best.2.expect("a table always fits"), best.3, best.0)
}

/// Writes the sequences section at the start of `body`; returns its length.
fn encode_sequences(seqs: &[Seq], state: &mut State, body: &mut Scratch) -> Option<usize> {
    let n = seqs.len();
    let mut pos = 0;
    let mut put = |bytes: &[u8]| {
        body[pos..pos + bytes.len()].copy_from_slice(bytes);
        pos += bytes.len();
    };
    match n {
        0..128 => put(&[n as u8]),
        128..0x7F00 => put(&[((n >> 8) + 128) as u8, n as u8]),
        _ => put(&[255, (n - 0x7F00) as u8, ((n - 0x7F00) >> 8) as u8]),
    }
    if n == 0 {
        return Some(pos);
    }
    let mut codes = Vec::with_capacity(n);
    // Sized past the largest code so indexing needs no bounds checks.
    let (mut ll_counts, mut of_counts, mut ml_counts) = ([0u32; 64], [0u32; 64], [0u32; 64]);
    for s in seqs {
        let (ll, ml) = (ll_code(s.lit_len), ml_code(s.match_len - 3));
        let of = highbit(s.of_value) as u8;
        if usize::from(of) > MAX_OF {
            return None;
        }
        ll_counts[usize::from(ll) & 63] += 1;
        ml_counts[usize::from(ml) & 63] += 1;
        of_counts[usize::from(of) & 63] += 1;
        codes.push((ll, of, ml));
    }
    let d = defaults();
    let (ll_counts, of_counts, ml_counts) = (
        &ll_counts[..=MAX_LL],
        &of_counts[..=MAX_OF],
        &ml_counts[..=MAX_ML],
    );
    let (ll_mode, ll_t, ll_h, _) = choose(ll_counts, n, &d.ll, state.ll.as_ref(), LL_MAX_LOG);
    let (of_mode, of_t, of_h, _) = choose(of_counts, n, &d.of, state.of.as_ref(), OF_MAX_LOG);
    let (ml_mode, ml_t, ml_h, _) = choose(ml_counts, n, &d.ml, state.ml.as_ref(), ML_MAX_LOG);
    put(&[ll_mode << 6 | of_mode << 4 | ml_mode << 2]);
    put(&ll_h);
    put(&of_h);
    put(&ml_h);

    // Per sequence: FSE states take at most 9 + 9 + 8 bits, literal and match extras 16
    // each, offset extras 31. Flushes are placed so no more than 63 bits are ever pending.
    let (lit_table, off_table, len_table) = (ll_t.ctable(), of_t.ctable(), ml_t.ctable());
    let mut w = FastWriter::new(body, pos);
    let last = n - 1;
    let (ll, of, ml) = codes[last];
    let mut ml_state = len_table.init(ml);
    let mut of_state = off_table.init(of);
    let mut ll_state = lit_table.init(ll);
    sequence_extras(&seqs[last], codes[last], &mut w);
    for (s, &(ll, of, ml)) in seqs[..last].iter().zip(&codes[..last]).rev() {
        // The three state transitions (at most 26 bits) go in as one value.
        let (ob, on) = off_table.step(&mut of_state, of);
        let (mb, mn) = len_table.step(&mut ml_state, ml);
        let (lb, ln) = lit_table.step(&mut ll_state, ll);
        w.push_exact(ob | mb << on | lb << (on + mn), on + mn + ln);
        sequence_extras(s, (ll, of, ml), &mut w);
    }
    len_table.flush_fast(ml_state, &mut w);
    off_table.flush_fast(of_state, &mut w);
    lit_table.flush_fast(ll_state, &mut w);
    let end = w.finish_marked();
    state.ll = Some(ll_t);
    state.of = Some(of_t);
    state.ml = Some(ml_t);
    Some(end)
}

/// Copies `table` into a 64-entry array, so codes masked to 6 bits index it unchecked.
const fn widen<T: Copy, const N: usize>(table: [T; N], fill: T) -> [T; 64] {
    let mut out = [fill; 64];
    let mut i = 0;
    while i < N {
        out[i] = table[i];
        i += 1;
    }
    out
}

const LL_BITS_64: [u8; 64] = widen(crate::tables::LL_BITS, 0);
const ML_BITS_64: [u8; 64] = widen(crate::tables::ML_BITS, 0);
const LL_BASE_64: [u32; 64] = widen(crate::tables::LL_BASE, 0);
const ML_BASE_64: [u32; 64] = widen(crate::tables::ML_BASE, 0);

/// Literal, match and offset extra bits of one sequence; at most 7 bits are pending after.
#[inline(always)]
fn sequence_extras(s: &Seq, (ll, of, ml): (u8, u8, u8), w: &mut FastWriter<'_>) {
    let (ll, ml) = (usize::from(ll) & 63, usize::from(ml) & 63);
    let (lb, mb) = (u32::from(LL_BITS_64[ll]), u32::from(ML_BITS_64[ml]));
    // Both length extras go in as one value; they are already exact, so no masking.
    if lb + mb > 63 - 7 - 26 {
        w.flush();
    }
    let ll_extra = u64::from(s.lit_len - LL_BASE_64[ll]);
    let ml_extra = u64::from(s.match_len - ML_BASE_64[ml]);
    w.push_exact(ll_extra | ml_extra << lb, lb + mb);
    if w.pending() + u32::from(of) > 63 {
        w.flush();
    }
    w.push_exact(u64::from(s.of_value - (1 << of)), u32::from(of));
    w.flush();
}
