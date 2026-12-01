//! DEFLATE decoder (RFC 1951), table-driven in the style of libdeflate.
//!
//! Decoding is resumable at symbol granularity: when input runs out, the decoder rewinds to
//! the start of the symbol (or block header) it was in and reports that exact bit position,
//! so callers may feed input in arbitrary pieces. Output is generic over the element type:
//! bytes normally, or `u16` when the preceding 32 KiB are unknown. In that mode the window is
//! pre-filled with marker values `256..` which copies propagate untouched, to be resolved once
//! the real window is known (the rapidgzip technique for parallel decoding).

use std::io;

pub const WINDOW: usize = 32 * 1024;
const MAX_MATCH: usize = 258;
/// Output room one symbol may touch, including wild-copy overshoot.
const SYMBOL_ROOM: usize = MAX_MATCH + 32;
/// Input bytes that must remain for the unchecked fast loop.
const FAST_INPUT: usize = 16;

const LIT_BITS: u32 = 11;
const DIST_BITS: u32 = 8;
const LEN_BITS: u32 = 7;

// Literal/length entry: bits 0..8 = bits consumed (code + extra), 8..16 = code length (or
// subtable bits), 16..28 = value (literal, length base or subtable start), 28.. = flags.
const LITERAL: u32 = 1 << 31;
const EXCEPTIONAL: u32 = 1 << 30;
const SUBTABLE: u32 = 1 << 29;
const END_OF_BLOCK: u32 = 1 << 28;
// Distance entry: bits 0..8 consumed, 8..12 code length (or subtable bits), 12.. flags,
// 16.. base (or subtable start).
const D_SUBTABLE: u32 = 1 << 14;
const D_INVALID: u32 = 1 << 13;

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

/// An output element: a byte, or a byte-or-marker.
pub trait Sym: Copy + Default + Send + Sync + 'static {
    fn lit(b: u8) -> Self;
    /// A placeholder for an unknown window byte.
    fn is_marker(self) -> bool;
}

impl Sym for u8 {
    #[inline(always)]
    fn lit(b: u8) -> Self {
        b
    }
    fn is_marker(self) -> bool {
        false
    }
}

impl Sym for u16 {
    #[inline(always)]
    fn lit(b: u8) -> Self {
        Self::from(b)
    }
    fn is_marker(self) -> bool {
        self > 255
    }
}

/// The 32 KiB marker window for decoding with unknown history: element `k` stands for the
/// byte `WINDOW - k` positions before the start.
#[must_use]
pub fn marker_window() -> Vec<u16> {
    (0..WINDOW as u16).map(|k| k + 256).collect()
}

/// Replaces markers in `data` using `window`, the bytes that preceded it (only the last
/// 32 KiB matter), writing `data.len()` bytes to `out`. Fails if a marker points before the
/// start of the stream.
pub fn resolve(data: &[u16], window: &[u8], out: &mut [u8]) -> io::Result<()> {
    let out = &mut out[..data.len()];
    if window.len() >= WINDOW {
        // Every value maps through one table, sized for every u16 so indexing needs no
        // bounds check: literals to themselves, markers to the window.
        let mut lut = vec![0u8; 1 << 16].into_boxed_slice();
        let lut: &mut [u8; 1 << 16] = (&mut *lut).try_into().expect("64 KiB");
        for (i, l) in lut[..256].iter_mut().enumerate() {
            *l = i as u8;
        }
        lut[256..256 + WINDOW].copy_from_slice(&window[window.len() - WINDOW..]);
        for (o, &v) in out.iter_mut().zip(data) {
            *o = lut[usize::from(v)];
        }
        return Ok(());
    }
    let missing = WINDOW - window.len();
    for (o, &v) in out.iter_mut().zip(data) {
        *o = if v < 256 {
            v as u8
        } else {
            let k = usize::from(v - 256);
            if k < missing {
                return Err(corrupt("distance beyond start of output"));
            }
            window[k - missing]
        };
    }
    Ok(())
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Status {
    /// Input ran out mid-stream; call again from the returned position with more input.
    NeedInput,
    /// The output buffer is full; drain it (or grow it) and call again.
    OutputFull,
    /// A block ended and [`Inflater::pause_at_blocks`] is set.
    BlockEnd,
    /// The final block ended.
    Done,
}

pub(crate) fn corrupt(msg: &str) -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidData,
        format!("corrupt deflate data: {msg}"),
    )
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum State {
    Header,
    Huffman,
    Stored(usize),
    Done,
}

/// LSB-first bit reader. Past the end of input it reads zeros while still advancing `ip`, so
/// over-reads are detected afterwards by comparing [`Bits::pos`] with the input length.
#[derive(Debug, Clone, Copy)]
struct Bits<'a> {
    input: &'a [u8],
    ip: usize,
    buf: u64,
    cnt: u32,
}

impl<'a> Bits<'a> {
    fn at(input: &'a [u8], bitpos: usize) -> Self {
        let mut b = Self {
            input,
            ip: bitpos / 8,
            buf: 0,
            cnt: 0,
        };
        b.refill();
        b.consume((bitpos % 8) as u32);
        b
    }

    /// Ensures at least 56 bits are buffered.
    #[inline(always)]
    fn refill(&mut self) {
        if let Some(w) = self.input.get(self.ip..).and_then(<[u8]>::first_chunk::<8>) {
            self.buf |= u64::from_le_bytes(*w) << self.cnt;
            self.ip += (63 - self.cnt as usize) >> 3;
            self.cnt |= 0b11_1000;
        } else {
            self.refill_slow();
        }
    }

    #[inline(never)]
    fn refill_slow(&mut self) {
        while self.cnt <= 56 {
            let byte = self.input.get(self.ip).copied().unwrap_or(0);
            self.buf |= u64::from(byte) << self.cnt;
            self.ip += 1;
            self.cnt += 8;
        }
    }

    #[inline(always)]
    fn consume(&mut self, n: u32) {
        self.buf >>= n;
        self.cnt -= n;
    }

    #[inline(always)]
    fn take(&mut self, n: u32) -> u32 {
        let v = (self.buf & low_mask(n)) as u32;
        self.consume(n);
        v
    }

    fn pos(&self) -> usize {
        self.ip * 8 - self.cnt as usize
    }

    fn overrun(&self) -> bool {
        self.pos() > self.input.len() * 8
    }
}

#[inline(always)]
fn low_mask(n: u32) -> u64 {
    (1u64 << n) - 1
}

/// A streaming inflater writing into its own buffer of `T`.
#[derive(Debug)]
pub struct Inflater<T> {
    out: Vec<T>,
    op: usize,
    state: State,
    last: bool,
    /// Return [`Status::BlockEnd`] after every block.
    pub pause_at_blocks: bool,
    litlen: Vec<u32>,
    dist: Vec<u32>,
    lens: [u8; 320],
}

impl<T: Sym> Inflater<T> {
    /// An inflater whose buffer holds `capacity` elements of output (plus internal slack).
    #[must_use]
    pub fn new(capacity: usize) -> Self {
        Self {
            out: vec![T::default(); capacity.max(WINDOW) + SYMBOL_ROOM],
            op: 0,
            state: State::Header,
            last: false,
            pause_at_blocks: false,
            litlen: Vec::with_capacity(1 << (LIT_BITS + 1)),
            dist: Vec::with_capacity(1 << (DIST_BITS + 1)),
            lens: [0; 320],
        }
    }

    /// An inflater writing into `buf` (reused as is; it is grown only if too small).
    #[must_use]
    pub fn with_buffer(mut buf: Vec<T>) -> Self {
        if buf.len() < WINDOW + SYMBOL_ROOM {
            buf.resize(WINDOW + SYMBOL_ROOM, T::default());
        }
        let mut inf = Self::new(0);
        inf.out = buf;
        inf
    }

    /// The output buffer and how much of it was written.
    #[must_use]
    pub fn into_output(self) -> (Vec<T>, usize) {
        (self.out, self.op)
    }

    /// Starts a new stream with `window` as history (at most the last 32 KiB matter).
    pub fn reset(&mut self, window: &[T]) {
        let window = &window[window.len().saturating_sub(WINDOW)..];
        self.out[..window.len()].copy_from_slice(window);
        self.op = window.len();
        self.state = State::Header;
        self.last = false;
    }

    /// Everything written so far, history included.
    #[must_use]
    pub fn output(&self) -> &[T] {
        &self.out[..self.op]
    }

    #[must_use]
    pub fn is_done(&self) -> bool {
        self.state == State::Done
    }

    /// True between blocks, where decoding can be handed to another inflater.
    #[must_use]
    pub fn at_block_boundary(&self) -> bool {
        matches!(self.state, State::Header | State::Done)
    }

    /// Discards drained output, keeping the last 32 KiB as history. Returns the new length.
    pub fn slide(&mut self) -> usize {
        let keep = self.op.min(WINDOW);
        self.out.copy_within(self.op - keep..self.op, 0);
        self.op = keep;
        keep
    }

    /// Makes room for at least `extra` more elements without discarding anything.
    pub fn grow(&mut self, extra: usize) {
        let want = self.op + extra + SYMBOL_ROOM;
        if want > self.out.len() {
            self.out.resize(want.max(self.out.len() * 2), T::default());
        }
    }

    /// Takes the output buffer (truncated to what was written), leaving an empty one.
    pub fn take_output(&mut self) -> Vec<T> {
        let mut out = std::mem::take(&mut self.out);
        out.truncate(self.op);
        self.op = 0;
        out
    }

    /// Whether a valid dynamic-Huffman block header starts at `bitpos` (used to find block
    /// starts in the middle of a stream). Leaves the inflater needing a [`Self::reset`].
    pub fn dynamic_header_at(&mut self, input: &[u8], bitpos: usize) -> bool {
        let mut b = Bits::at(input, bitpos);
        b.refill();
        if b.take(3) >> 1 != 2 {
            return false;
        }
        self.dynamic_header(&mut b).is_ok() && !b.overrun()
    }

    /// Decodes from bit `*bitpos` of `input`; `*bitpos` is updated to where decoding stopped.
    /// `final_input` says no more input will follow, making a shortfall an error.
    pub fn inflate(
        &mut self,
        input: &[u8],
        bitpos: &mut usize,
        final_input: bool,
    ) -> io::Result<Status> {
        if self.out.len() < SYMBOL_ROOM + 1 {
            self.out.resize(WINDOW + SYMBOL_ROOM, T::default());
        }
        let mut b = Bits::at(input, *bitpos);
        let result = self.run(&mut b, final_input);
        *bitpos = b.pos();
        result
    }

    fn run(&mut self, b: &mut Bits<'_>, final_input: bool) -> io::Result<Status> {
        loop {
            match self.state {
                State::Done => return Ok(Status::Done),
                State::Header => {
                    let start = *b;
                    let parsed = self.header(b);
                    if b.overrun() {
                        *b = start;
                        self.state = State::Header;
                        return short(final_input);
                    }
                    parsed?;
                }
                State::Stored(left) => {
                    let room = self.out.len() - SYMBOL_ROOM - self.op;
                    if room == 0 {
                        return Ok(Status::OutputFull);
                    }
                    let at = b.pos() / 8;
                    let n = left.min(room).min(b.input.len().saturating_sub(at));
                    for (o, &i) in self.out[self.op..self.op + n]
                        .iter_mut()
                        .zip(&b.input[at..at + n])
                    {
                        *o = T::lit(i);
                    }
                    self.op += n;
                    *b = Bits::at(b.input, (at + n) * 8);
                    if n < left {
                        self.state = State::Stored(left - n);
                        if n == 0 {
                            return short(final_input);
                        }
                        continue;
                    }
                    if let Some(s) = self.end_block() {
                        return Ok(s);
                    }
                }
                State::Huffman => {
                    let fast = b.input.len() - (b.pos() / 8).min(b.input.len()) > FAST_INPUT;
                    let status = if fast {
                        match self.huffman::<false>(b, final_input)? {
                            Some(Status::NeedInput) => self.huffman::<true>(b, final_input)?,
                            other => other,
                        }
                    } else {
                        self.huffman::<true>(b, final_input)?
                    };
                    match status {
                        Some(s) => return Ok(s),
                        None => {
                            if let Some(s) = self.end_block() {
                                return Ok(s);
                            }
                        }
                    }
                }
            }
        }
    }

    fn end_block(&mut self) -> Option<Status> {
        if self.last {
            self.state = State::Done;
            return Some(Status::Done);
        }
        self.state = State::Header;
        self.pause_at_blocks.then_some(Status::BlockEnd)
    }

    fn header(&mut self, b: &mut Bits<'_>) -> io::Result<()> {
        b.refill();
        let h = b.take(3);
        self.last = h & 1 == 1;
        match h >> 1 {
            0 => {
                let pad = (8 - b.pos() % 8) % 8;
                b.consume(pad as u32);
                b.refill();
                let len = b.take(16);
                let nlen = b.take(16);
                if b.overrun() {
                    return Ok(());
                }
                if len != !nlen & 0xffff {
                    return Err(corrupt("stored block length mismatch"));
                }
                self.state = State::Stored(len as usize);
                Ok(())
            }
            1 => {
                self.lens[..288].fill(8);
                self.lens[144..256].fill(9);
                self.lens[256..280].fill(7);
                self.lens[288..320].fill(5);
                self.build_tables(288, 32)?;
                self.state = State::Huffman;
                Ok(())
            }
            2 => {
                self.dynamic_header(b)?;
                self.state = State::Huffman;
                Ok(())
            }
            _ => Err(corrupt("invalid block type")),
        }
    }

    fn dynamic_header(&mut self, b: &mut Bits<'_>) -> io::Result<()> {
        b.refill();
        let nlit = b.take(5) as usize + 257;
        let ndist = b.take(5) as usize + 1;
        let nclen = b.take(4) as usize + 4;
        let mut clens = [0u8; 19];
        for &i in &CODE_LENGTH_ORDER[..nclen] {
            b.refill();
            clens[i] = b.take(3) as u8;
        }
        if b.overrun() {
            return Ok(());
        }
        let mut table = Vec::with_capacity(1 << LEN_BITS);
        build(&clens, LEN_BITS, &mut table, false, |s| {
            ((s as u32) << 16, 0)
        })
        .map_err(|()| corrupt("invalid code-length code"))?;
        let total = nlit + ndist;
        let mut i = 0;
        while i < total {
            b.refill();
            let e = table[(b.buf & low_mask(LEN_BITS)) as usize];
            b.consume(e & 0xff);
            let sym = e >> 16;
            let (value, repeat) = match sym {
                0..=15 => (sym as u8, 1),
                16 => {
                    if i == 0 {
                        return Err(corrupt("repeat with no previous length"));
                    }
                    (self.lens[i - 1], 3 + b.take(2) as usize)
                }
                17 => (0, 3 + b.take(3) as usize),
                _ => (0, 11 + b.take(7) as usize),
            };
            if b.overrun() {
                return Ok(());
            }
            if i + repeat > total {
                return Err(corrupt("code lengths overflow"));
            }
            self.lens[i..i + repeat].fill(value);
            i += repeat;
        }
        if self.lens[256] == 0 {
            return Err(corrupt("missing end-of-block code"));
        }
        // Distances live at 288.. so fixed and dynamic tables share one layout.
        self.lens.copy_within(nlit..total, 288);
        self.lens[nlit..288].fill(0);
        self.lens[288 + ndist..].fill(0);
        self.build_tables(288, 32)
    }

    fn build_tables(&mut self, nlit: usize, ndist: usize) -> io::Result<()> {
        build(
            &self.lens[..nlit],
            LIT_BITS,
            &mut self.litlen,
            true,
            |s| match s {
                0..256 => (LITERAL | (s as u32) << 16, 0),
                256 => (EXCEPTIONAL | END_OF_BLOCK, 0),
                257..286 => (
                    u32::from(LENGTH_BASE[s - 257]) << 16,
                    u32::from(LENGTH_EXTRA[s - 257]),
                ),
                _ => (EXCEPTIONAL, 0),
            },
        )
        .map_err(|()| corrupt("invalid literal/length code"))?;
        build(
            &self.lens[288..288 + ndist],
            DIST_BITS,
            &mut self.dist,
            true,
            |s| {
                if s < 30 {
                    (u32::from(DIST_BASE[s]) << 16, u32::from(DIST_EXTRA[s]))
                } else {
                    (D_INVALID, 0)
                }
            },
        )
        .map_err(|()| corrupt("invalid distance code"))
    }

    /// Decodes symbols until end of block (`None`) or a stop. `CAREFUL` checks input and
    /// output bounds per symbol; the fast variant hands over to it near either end.
    #[inline(always)]
    fn huffman<const CAREFUL: bool>(
        &mut self,
        b: &mut Bits<'_>,
        final_input: bool,
    ) -> io::Result<Option<Status>> {
        let litlen = &self.litlen[..];
        let dists = &self.dist[..];
        let out = &mut self.out[..];
        let fast_end = b.input.len().saturating_sub(FAST_INPUT);
        let room_end = out.len() - SYMBOL_ROOM;
        let mut op = self.op;
        let result = loop {
            if op > room_end {
                break Ok(Some(Status::OutputFull));
            }
            if !CAREFUL && b.ip > fast_end {
                break Ok(Some(Status::NeedInput));
            }
            let start = *b;
            b.refill();
            let mut e = litlen[(b.buf & low_mask(LIT_BITS)) as usize];
            if e & SUBTABLE != 0 {
                b.consume(LIT_BITS);
                let sub = (e >> 16) & 0xfff;
                e = litlen[(sub + (b.buf & low_mask((e >> 8) & 0xf)) as u32) as usize];
            }
            if e & LITERAL != 0 {
                b.consume(e & 0xff);
                out[op] = T::lit((e >> 16) as u8);
                op += 1;
                // A second literal fits in the same refill.
                let e2 = litlen[(b.buf & low_mask(LIT_BITS)) as usize];
                if e2 & LITERAL != 0 {
                    b.consume(e2 & 0xff);
                    out[op] = T::lit((e2 >> 16) as u8);
                    op += 1;
                }
                if CAREFUL && b.overrun() {
                    *b = start;
                    op = self.op;
                    break short(final_input).map(Some);
                }
                if CAREFUL {
                    self.op = op;
                }
                continue;
            }
            if e & EXCEPTIONAL != 0 {
                b.consume(e & 0xff);
                if CAREFUL && b.overrun() {
                    *b = start;
                    break short(final_input).map(Some);
                }
                if e & END_OF_BLOCK != 0 {
                    break Ok(None);
                }
                break Err(corrupt("invalid literal/length symbol"));
            }
            let saved = b.buf;
            let code = (e >> 8) & 0xf;
            let total = e & 0xff;
            b.consume(total);
            let len = ((e >> 16) & 0xfff) as usize + ((saved & low_mask(total)) >> code) as usize;
            let mut d = dists[(b.buf & low_mask(DIST_BITS)) as usize];
            if d & D_SUBTABLE != 0 {
                b.consume(DIST_BITS);
                let sub = d >> 16;
                d = dists[(sub + (b.buf & low_mask((d >> 8) & 0xf)) as u32) as usize];
            }
            let saved = b.buf;
            let code = (d >> 8) & 0xf;
            let total = d & 0xff;
            b.consume(total);
            if CAREFUL && b.overrun() {
                *b = start;
                break short(final_input).map(Some);
            }
            if d & D_INVALID != 0 {
                break Err(corrupt("invalid distance symbol"));
            }
            let dist = (d >> 16) as usize + ((saved & low_mask(total)) >> code) as usize;
            if dist > op {
                break Err(corrupt("distance beyond start of output"));
            }
            copy_match(out, op, dist, len);
            op += len;
            if CAREFUL {
                self.op = op;
            }
        };
        self.op = op;
        result
    }
}

fn short(final_input: bool) -> io::Result<Status> {
    if final_input {
        Err(io::Error::new(
            io::ErrorKind::UnexpectedEof,
            "truncated deflate stream",
        ))
    } else {
        Ok(Status::NeedInput)
    }
}

/// Copies an LZ77 match of `len` from `dist` back; may write up to 31 elements past the end.
#[inline(always)]
fn copy_match<T: Copy>(out: &mut [T], op: usize, dist: usize, len: usize) {
    let src = op - dist;
    if dist >= 16 {
        let mut k = 0;
        while k < len {
            out.copy_within(src + k..src + k + 16, op + k);
            k += 16;
        }
    } else if dist == 1 {
        let v = out[src];
        out[op..op + len + 15].fill(v);
    } else if dist >= len {
        out.copy_within(src..src + len, op);
    } else {
        for i in 0..len {
            out[op + i] = out[src + i];
        }
    }
}

/// Builds a two-level lookup table from canonical code lengths. `entry(sym)` gives the
/// payload and extra-bit count; code lengths are added here. Incomplete codes are accepted
/// only when `lenient` and they hold at most a single code (as zlib does).
fn build(
    lens: &[u8],
    root: u32,
    table: &mut Vec<u32>,
    lenient: bool,
    entry: impl Fn(usize) -> (u32, u32),
) -> Result<(), ()> {
    let mut count = [0u16; 16];
    for &l in lens {
        count[l as usize] += 1;
    }
    count[0] = 0;
    let mut left: i32 = 1;
    for &c in &count[1..] {
        left = (left << 1) - i32::from(c);
        if left < 0 {
            return Err(());
        }
    }
    let used: u16 = count.iter().sum();
    if left > 0 && used > 0 && (!lenient || used > 1) {
        return Err(());
    }
    let max_len = (1..16).rev().find(|&l| count[l] > 0).unwrap_or(0) as u32;
    if left == 0 && max_len <= root {
        build_complete(lens, &count, max_len, root, table, entry);
        return Ok(());
    }
    let mut next = [0u32; 16];
    let mut code = 0u32;
    for l in 1..16 {
        code = (code + u32::from(count[l - 1])) << 1;
        next[l] = code;
    }
    let is_dist = root == DIST_BITS;
    // Unused slots (incomplete codes) decode as invalid symbols.
    let invalid = if is_dist { D_INVALID } else { EXCEPTIONAL };
    table.clear();
    table.resize(1 << root, invalid);
    if max_len > root {
        // Subtable size per root prefix: the longest code sharing that prefix.
        let mut sub_bits = vec![0u32; 1 << root];
        let mut probe = next;
        for &l in lens {
            let l = u32::from(l);
            if l > root {
                let c = probe[l as usize];
                probe[l as usize] += 1;
                let prefix = reverse(c >> (l - root), root) as usize;
                sub_bits[prefix] = sub_bits[prefix].max(l - root);
            }
        }
        for (prefix, &bits) in sub_bits.iter().enumerate() {
            if bits > 0 {
                let start = table.len() as u32;
                table.resize(table.len() + (1 << bits), invalid);
                let flags = if is_dist {
                    D_SUBTABLE
                } else {
                    EXCEPTIONAL | SUBTABLE
                };
                table[prefix] = flags | start << 16 | bits << 8;
            }
        }
    }
    for (sym, &l) in lens.iter().enumerate() {
        let l = u32::from(l);
        if l == 0 {
            continue;
        }
        let c = next[l as usize];
        next[l as usize] += 1;
        let (payload, extra) = entry(sym);
        let (base, step_bits, len, c) = if l <= root {
            (0, root, l, c)
        } else {
            let head = table[reverse(c >> (l - root), root) as usize];
            let start = if is_dist {
                head >> 16
            } else {
                (head >> 16) & 0xfff
            };
            let sl = l - root;
            (
                start as usize,
                (head >> 8) & 0xf,
                sl,
                c & low_mask(sl) as u32,
            )
        };
        let e = payload | len << 8 | (len + extra);
        let mut i = reverse(c, len) as usize;
        while i < 1 << step_bits {
            table[base + i] = e;
            i += 1 << len;
        }
    }
    Ok(())
}

/// [`build`] for the common case of a complete code that fits the root table, as
/// libdeflate does it: codewords in canonical order, the table doubled (one sequential copy)
/// before each longer length, so every slot is written once and none needs clearing first.
/// Small blocks (small zip entries, say) spend most of their time here.
fn build_complete(
    lens: &[u8],
    count: &[u16; 16],
    max_len: u32,
    root: u32,
    table: &mut Vec<u32>,
    entry: impl Fn(usize) -> (u32, u32),
) {
    // Symbols sorted by code length, then by symbol: canonical code order.
    let mut offset = [0u16; 16];
    for l in 1..15 {
        offset[l + 1] = offset[l] + count[l];
    }
    let mut sorted = [0u16; 320];
    for (sym, &l) in lens.iter().enumerate() {
        if l != 0 {
            sorted[usize::from(offset[usize::from(l)])] = sym as u16;
            offset[usize::from(l)] += 1;
        }
    }
    table.clear();
    table.push(0);
    let (mut code, mut at) = (0u32, 0usize);
    for len in 1..=max_len {
        table.extend_from_within(..);
        for &sym in &sorted[at..at + usize::from(count[len as usize])] {
            let (payload, extra) = entry(usize::from(sym));
            table[reverse(code, len) as usize] = payload | len << 8 | (len + extra);
            code += 1;
        }
        at += usize::from(count[len as usize]);
        code <<= 1;
    }
    while table.len() < 1 << root {
        table.extend_from_within(..);
    }
}

fn reverse(code: u32, len: u32) -> u32 {
    code.reverse_bits() >> (32 - len)
}
