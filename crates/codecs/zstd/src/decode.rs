//! Frame and block decoding (RFC 8878 §3).
//!
//! Output is produced straight into a window buffer that keeps [`SLACK`] spare bytes past
//! the end, so literal and match copies can move 16 bytes at a time and overshoot safely.

use crate::{
    Error,
    bits::BackwardReader,
    corrupt,
    fse::{for_each_dentry, read_ncount},
    huf::{self, DecodeTable},
    tables::{
        LL_BASE, LL_BITS, LL_DEFAULT, LL_MAX_LOG, MAX_LL, MAX_ML, MAX_OF, ML_BASE, ML_BITS,
        ML_DEFAULT, ML_MAX_LOG, OF_DEFAULT, OF_MAX_LOG,
    },
    xxhash::Xxh64,
};

pub(crate) const MAGIC: u32 = 0xFD2F_B528;
pub(crate) const MAX_BLOCK: usize = 128 << 10;
/// Largest window accepted (`--long=31`); memory still only grows with actual content.
pub(crate) const MAX_WINDOW: u64 = 1 << 31;
pub(crate) const SLACK: usize = 64; // room for 32-byte overshooting copies
const SEQ_TABLE: usize = 512;

#[derive(Debug, Clone, Copy)]
pub(crate) struct FrameHeader {
    pub(crate) window: u64,
    pub(crate) content_size: Option<u64>,
    pub(crate) checksum: bool,
}

/// Size of the frame header that follows the magic number, from its first byte.
pub(crate) fn header_len(descriptor: u8) -> usize {
    let single = descriptor & 0x20 != 0;
    let fcs = match descriptor >> 6 {
        0 => usize::from(single),
        1 => 2,
        2 => 4,
        _ => 8,
    };
    let dict = [0, 1, 2, 4][usize::from(descriptor & 3)];
    1 + usize::from(!single) + dict + fcs
}

/// Parses a frame header (without the magic number).
pub(crate) fn parse_header(h: &[u8]) -> Result<FrameHeader, Error> {
    let d = h[0];
    if d & 0x08 != 0 {
        return Err(corrupt("reserved frame header bit set"));
    }
    let single = d & 0x20 != 0;
    let mut pos = 1;
    let mut window = 0;
    if !single {
        let w = h[pos];
        pos += 1;
        let log = 10 + u32::from(w >> 3);
        let base = 1u64 << log;
        window = base + (base / 8) * u64::from(w & 7);
    }
    let dict_len = [0, 1, 2, 4][usize::from(d & 3)];
    let dict = h[pos..pos + dict_len]
        .iter()
        .rev()
        .fold(0u32, |a, &b| (a << 8) | u32::from(b));
    pos += dict_len;
    if dict != 0 {
        return Err(Error::new(
            std::io::ErrorKind::Unsupported,
            "zstd dictionaries are not supported yet",
        ));
    }
    let le = |b: &[u8]| b.iter().rev().fold(0u64, |a, &x| (a << 8) | u64::from(x));
    let content_size = match (d >> 6, single) {
        (0, false) => None,
        (0, true) => Some(u64::from(h[pos])),
        (1, _) => Some(le(&h[pos..pos + 2]) + 256),
        (2, _) => Some(le(&h[pos..pos + 4])),
        _ => Some(le(&h[pos..pos + 8])),
    };
    if single {
        window = content_size.expect("single segment frames carry a size");
    }
    if window > MAX_WINDOW {
        return Err(Error::new(
            std::io::ErrorKind::Unsupported,
            "zstd window larger than 2 GiB",
        ));
    }
    Ok(FrameHeader {
        window,
        content_size,
        checksum: d & 0x04 != 0,
    })
}

#[derive(Debug, Clone, Copy, Default)]
struct SeqCell {
    base: u32,
    extra: u8,
    bits: u8,
    next: u16,
}

// Inline rather than boxed, so the three live tables sit at fixed offsets from one pointer.
#[derive(Debug, Clone)]
struct SeqTable {
    log: u32,
    cells: [SeqCell; SEQ_TABLE],
}

#[derive(Debug, Clone, Copy)]
enum Kind {
    Literal,
    Offset,
    Match,
}

impl Kind {
    fn limits(self) -> (usize, u32) {
        match self {
            Self::Literal => (MAX_LL, LL_MAX_LOG),
            Self::Offset => (MAX_OF, OF_MAX_LOG),
            Self::Match => (MAX_ML, ML_MAX_LOG),
        }
    }

    fn cell(self, symbol: u8, bits: u8, next: u16) -> SeqCell {
        let s = usize::from(symbol);
        let (base, extra) = match self {
            Self::Literal => (LL_BASE[s], LL_BITS[s]),
            Self::Match => (ML_BASE[s], ML_BITS[s]),
            Self::Offset => (1u32 << s, symbol),
        };
        SeqCell {
            base,
            extra,
            bits,
            next,
        }
    }
}

impl SeqTable {
    fn new() -> Self {
        Self {
            log: 0,
            cells: [SeqCell::default(); SEQ_TABLE],
        }
    }

    /// Rebuilds in place: no allocation, only the live `1 << log` cells are written.
    fn fill(&mut self, kind: Kind, norm: &[i16], log: u32) -> Result<(), Error> {
        let cells = &mut self.cells;
        for_each_dentry(norm, log, |u, e| {
            cells[u] = kind.cell(e.symbol, e.bits, e.base);
        })?;
        self.log = log;
        Ok(())
    }

    fn rle(&mut self, kind: Kind, symbol: u8) {
        self.cells[0] = kind.cell(symbol, 0, 0);
        self.log = 0;
    }

    fn copy_from(&mut self, other: &Self) {
        let n = 1 << other.log;
        self.cells[..n].copy_from_slice(&other.cells[..n]);
        self.log = other.log;
    }
}

/// The current table for one field, and whether a block has set it in this frame.
#[derive(Debug)]
struct Slot {
    table: SeqTable,
    set: bool,
}

#[derive(Debug)]
struct Predefined {
    ll: SeqTable,
    of: SeqTable,
    ml: SeqTable,
}

/// One sequence with its offset still in repeat-code form.
#[derive(Debug, Clone, Copy, Default)]
pub(crate) struct RawSeq {
    lit: u32,
    ml: u32,
    value: u32,
}

/// A block after entropy decoding: literals, and the sequences that splice them with
/// matches. Raw and RLE blocks are literals only.
#[derive(Debug)]
pub(crate) struct Decoded {
    lits: Box<[u8; LITS]>,
    lit_len: usize,
    seqs: Vec<RawSeq>,
}

impl Decoded {
    pub(crate) fn new() -> Self {
        Self {
            lits: vec![0; LITS].into_boxed_slice().try_into().expect("size"),
            lit_len: 0,
            seqs: Vec::new(),
        }
    }
}

/// Stage one: turns compressed blocks into [`Decoded`]; owns the entropy tables.
#[derive(Debug)]
pub(crate) struct Entropy {
    huf: Option<DecodeTable>,
    ll: Slot,
    of: Slot,
    ml: Slot,
    predefined: Predefined,
}

impl Entropy {
    pub(crate) fn new() -> Self {
        let table = |kind, (log, norm): (u32, &[i16])| {
            let mut t = SeqTable::new();
            t.fill(kind, norm, log).expect("valid defaults");
            t
        };
        let slot = || Slot {
            table: SeqTable::new(),
            set: false,
        };
        Self {
            huf: None,
            ll: slot(),
            of: slot(),
            ml: slot(),
            predefined: Predefined {
                ll: table(Kind::Literal, LL_DEFAULT),
                of: table(Kind::Offset, OF_DEFAULT),
                ml: table(Kind::Match, ML_DEFAULT),
            },
        }
    }

    /// Forgets tables from the previous frame.
    pub(crate) fn reset(&mut self) {
        self.huf = None;
        self.ll.set = false;
        self.of.set = false;
        self.ml.set = false;
    }

    /// Decodes one block. `kind` is the 2-bit block type, `size` its header size field.
    pub(crate) fn decode(
        &mut self,
        kind: u8,
        size: usize,
        src: &[u8],
        out: &mut Decoded,
    ) -> Result<(), Error> {
        out.seqs.clear();
        match kind {
            0 => {
                if src.len() > MAX_BLOCK {
                    return Err(corrupt("raw block too large"));
                }
                out.lits[..src.len()].copy_from_slice(src);
                out.lit_len = src.len();
            }
            1 => {
                if size > MAX_BLOCK {
                    return Err(corrupt("RLE block too large"));
                }
                let b = *src.first().ok_or_else(|| corrupt("missing RLE byte"))?;
                out.lits[..size].fill(b);
                out.lit_len = size;
            }
            2 => {
                let (lit_len, used) = self.literals(src, &mut out.lits[..])?;
                out.lit_len = lit_len;
                self.sequences(&src[used..], &mut out.seqs)?;
            }
            _ => return Err(corrupt("reserved block type")),
        }
        Ok(())
    }

    fn literals(&mut self, src: &[u8], lits: &mut [u8]) -> Result<(usize, usize), Error> {
        let b = |i: usize| {
            src.get(i)
                .copied()
                .map(usize::from)
                .ok_or_else(|| corrupt("truncated literals header"))
        };
        let b0 = b(0)?;
        let (kind, format) = (b0 & 3, (b0 >> 2) & 3);
        if kind < 2 {
            let (regen, header) = match format {
                0 | 2 => (b0 >> 3, 1),
                1 => ((b0 >> 4) + (b(1)? << 4), 2),
                _ => ((b0 >> 4) + (b(1)? << 4) + (b(2)? << 12), 3),
            };
            if regen > MAX_BLOCK {
                return Err(corrupt("too many literals"));
            }
            if kind == 0 {
                let raw = src
                    .get(header..header + regen)
                    .ok_or_else(|| corrupt("truncated raw literals"))?;
                lits[..regen].copy_from_slice(raw);
                return Ok((regen, header + regen));
            }
            lits[..regen].fill(b(header)? as u8);
            return Ok((regen, header + 1));
        }
        let (four, bits, header) = match format {
            0 => (false, 10, 3),
            1 => (true, 10, 3),
            2 => (true, 14, 4),
            _ => (true, 18, 5),
        };
        let mut h = 0u64;
        for i in 0..header {
            h |= (b(i)? as u64) << (8 * i);
        }
        let mask = (1u64 << bits) - 1;
        let regen = ((h >> 4) & mask) as usize;
        let size = ((h >> (4 + bits)) & mask) as usize;
        if regen > MAX_BLOCK {
            return Err(corrupt("too many literals"));
        }
        let data = src
            .get(header..header + size)
            .ok_or_else(|| corrupt("truncated literals"))?;
        let stream = if kind == 2 {
            let (table, used) = huf::read_table(data)?;
            self.huf = Some(table);
            &data[used..]
        } else {
            data
        };
        let table = self
            .huf
            .as_ref()
            .ok_or_else(|| corrupt("treeless literals without a previous tree"))?;
        let out = &mut lits[..regen];
        if four {
            table.decode_4x(stream, out)?;
        } else {
            table.decode_1x(stream, out)?;
        }
        Ok((regen, header + size))
    }

    fn table(&mut self, kind: Kind, mode: u8, src: &[u8]) -> Result<usize, Error> {
        let (max_symbol, max_log) = kind.limits();
        let (slot, default) = match kind {
            Kind::Literal => (&mut self.ll, &self.predefined.ll),
            Kind::Offset => (&mut self.of, &self.predefined.of),
            Kind::Match => (&mut self.ml, &self.predefined.ml),
        };
        let used = match mode {
            0 => {
                slot.table.copy_from(default);
                0
            }
            1 => {
                let s = *src.first().ok_or_else(|| corrupt("missing RLE symbol"))?;
                if usize::from(s) > max_symbol {
                    return Err(corrupt("RLE symbol out of range"));
                }
                slot.table.rle(kind, s);
                1
            }
            2 => {
                let (norm, log, used) = read_ncount(src, max_symbol, max_log)?;
                slot.table.fill(kind, &norm, log)?;
                used
            }
            _ if slot.set => 0,
            _ => return Err(corrupt("repeat mode without a previous table")),
        };
        slot.set = true;
        Ok(used)
    }

    /// Decodes the sequences section, handing each sequence to `sink` in order.
    #[allow(clippy::many_single_char_names)] // o/m/l: offset, match, literal cells
    #[inline(always)]
    fn sequences(&mut self, src: &[u8], sink: &mut impl Sink) -> Result<(), Error> {
        let b = |i: usize| {
            src.get(i)
                .copied()
                .map(usize::from)
                .ok_or_else(|| corrupt("truncated sequences header"))
        };
        let b0 = b(0)?;
        let (count, mut pos) = match b0 {
            0 => (0, 1),
            1..128 => (b0, 1),
            128..255 => (((b0 - 128) << 8) + b(1)?, 2),
            _ => (b(1)? + (b(2)? << 8) + 0x7F00, 3),
        };
        if count == 0 {
            return Ok(());
        }
        let modes = b(pos)? as u8;
        pos += 1;
        if modes & 3 != 0 {
            return Err(corrupt("reserved sequence mode bits"));
        }
        pos += self.table(Kind::Literal, modes >> 6, &src[pos..])?;
        pos += self.table(
            Kind::Offset,
            (modes >> 4) & 3,
            src.get(pos..).unwrap_or(&[]),
        )?;
        pos += self.table(Kind::Match, (modes >> 2) & 3, src.get(pos..).unwrap_or(&[]))?;
        let stream = src
            .get(pos..)
            .ok_or_else(|| corrupt("truncated sequences"))?;

        let (ll_t, of_t, ml_t) = (&self.ll.table, &self.of.table, &self.ml.table);
        let (ll, of, ml) = (&ll_t.cells, &of_t.cells, &ml_t.cells);
        let mut r = BackwardReader::new(stream)?;
        let mut ll_state = r.read(ll_t.log) as usize;
        let mut of_state = r.read(of_t.log) as usize;
        let mut ml_state = r.read(ml_t.log) as usize;
        r.reload();

        let mut left = count;
        loop {
            let o = of[of_state & (SEQ_TABLE - 1)];
            let m = ml[ml_state & (SEQ_TABLE - 1)];
            let l = ll[ll_state & (SEQ_TABLE - 1)];
            // Extra bits: offset, then match length, then literal length. Up to 31 of them
            // fit alongside the 26 state bits in one refill; long offsets need a second.
            let (oe, me, le) = (u32::from(o.extra), u32::from(m.extra), u32::from(l.extra));
            let s = if oe + me + le <= 31 {
                let v = r.read(oe + me + le);
                RawSeq {
                    value: o.base.wrapping_add((v >> (me + le)) as u32),
                    ml: m.base + ((v >> le) as u32 & mask(me)),
                    lit: l.base + (v as u32 & mask(le)),
                }
            } else {
                let value = o.base.wrapping_add(r.read(oe) as u32);
                r.reload();
                let v = r.read(me + le);
                RawSeq {
                    value,
                    ml: m.base + (v >> le) as u32,
                    lit: l.base + (v as u32 & mask(le)),
                }
            };
            sink.seq(s)?;
            left -= 1;
            if left == 0 {
                break;
            }
            let (lb, mb, ob) = (u32::from(l.bits), u32::from(m.bits), u32::from(o.bits));
            let v = r.read(lb + mb + ob) as u32;
            ll_state = usize::from(l.next) + (v >> (mb + ob)) as usize;
            ml_state = usize::from(m.next) + ((v >> ob) & mask(mb)) as usize;
            of_state = usize::from(o.next) + (v & mask(ob)) as usize;
            r.reload();
        }
        r.reload();
        if !r.finished() {
            return Err(corrupt("sequence stream size mismatch"));
        }
        Ok(())
    }
}

/// Stage two: executes [`Decoded`] blocks into a sliding window and checks the result.
#[derive(Debug)]
pub(crate) struct Window {
    /// Window plus pending output; `len` bytes are valid, the rest is slack.
    pub(crate) buf: Vec<u8>,
    pub(crate) len: usize,
    max_offset: usize,
    rep: [u32; 3],
    hash: Option<Xxh64>,
    pub(crate) produced: u64,
}

impl Window {
    pub(crate) fn new() -> Self {
        Self {
            buf: Vec::new(),
            len: 0,
            max_offset: 0,
            rep: [1, 4, 8],
            hash: None,
            produced: 0,
        }
    }

    /// Starts a new frame; the window must already have been drained.
    pub(crate) fn start_frame(&mut self, header: &FrameHeader) {
        self.len = 0;
        self.max_offset = header.window as usize;
        self.rep = [1, 4, 8];
        self.hash = header.checksum.then(Xxh64::new);
        self.produced = 0;
    }

    /// Drops output that is both consumed and outside the window; returns bytes dropped.
    /// Waits until at least 8 MiB can go, so a small window is moved rarely.
    pub(crate) fn compact(&mut self, consumed: usize) -> usize {
        let keep = self.max_offset.min(self.len);
        let drop = (self.len - keep).min(consumed);
        if drop >= keep.max(8 << 20) {
            self.buf.copy_within(drop..self.len, 0);
            self.len -= drop;
            return drop;
        }
        0
    }

    /// The most history a match may reach back into.
    pub(crate) fn history(&self) -> usize {
        self.max_offset
    }

    /// Continues in `next` (at least as long as the current buffer must be): copies over
    /// only the history matches can still reach, and returns the old buffer with its
    /// length, so its output can be handed on without copying it.
    pub(crate) fn rebase(&mut self, mut next: Vec<u8>) -> (Vec<u8>, usize) {
        let keep = self.max_offset.min(self.len);
        next[..keep].copy_from_slice(&self.buf[self.len - keep..self.len]);
        let full = std::mem::replace(&mut self.buf, next);
        let len = std::mem::replace(&mut self.len, keep);
        (full, len)
    }

    pub(crate) fn checksum(&self) -> Option<u32> {
        self.hash.as_ref().map(|h| h.digest() as u32)
    }

    fn reserve_block(&mut self) {
        let need = self.len + MAX_BLOCK + SLACK;
        if self.buf.len() < need {
            self.buf
                .resize(need.max(self.buf.len() * 2).min(need + (64 << 20)), 0);
        }
    }

    /// Appends one decoded block.
    pub(crate) fn execute(&mut self, d: &Decoded) -> Result<(), Error> {
        let mut x = self.begin(&d.lits, d.lit_len);
        for &s in &d.seqs {
            x.execute(s)?;
        }
        let done = x.finish()?;
        self.end(done);
        Ok(())
    }

    /// Appends a raw block.
    fn raw(&mut self, src: &[u8]) -> Result<(), Error> {
        if src.len() > MAX_BLOCK {
            return Err(corrupt("raw block too large"));
        }
        self.reserve_block();
        let start = self.len;
        self.buf[start..start + src.len()].copy_from_slice(src);
        self.appended(start, src.len());
        Ok(())
    }

    /// Appends an RLE block.
    fn rle(&mut self, byte: u8, size: usize) -> Result<(), Error> {
        if size > MAX_BLOCK {
            return Err(corrupt("RLE block too large"));
        }
        self.reserve_block();
        let start = self.len;
        self.buf[start..start + size].fill(byte);
        self.appended(start, size);
        Ok(())
    }

    fn appended(&mut self, start: usize, n: usize) {
        self.len = start + n;
        if let Some(h) = &mut self.hash {
            h.update(&self.buf[start..self.len]);
        }
        self.produced += n as u64;
    }

    /// Starts executing a block whose literals are `lits[..lit_len]`.
    fn begin<'a>(&'a mut self, lits: &'a [u8; LITS], lit_len: usize) -> Exec<'a> {
        self.reserve_block();
        let start = self.len;
        Exec {
            rep: self.rep,
            op: start,
            lp: 0,
            // Clamped so the compiler knows literal reads stay inside the array.
            lit_len: lit_len.min(MAX_BLOCK),
            block_end: start + MAX_BLOCK,
            start,
            lits,
            w: self,
        }
    }

    /// Records a block finished by [`Exec::finish`].
    fn end(&mut self, done: Done) {
        self.rep = done.rep;
        self.appended(done.start, done.end - done.start);
    }
}

/// Where an executed block ended, and the repeat offsets after it.
#[derive(Clone, Copy)]
struct Done {
    start: usize,
    end: usize,
    rep: [u32; 3],
}

/// Receives decoded sequences in order.
trait Sink {
    fn seq(&mut self, s: RawSeq) -> Result<(), Error>;
}

impl Sink for Vec<RawSeq> {
    #[inline(always)]
    fn seq(&mut self, s: RawSeq) -> Result<(), Error> {
        self.push(s);
        Ok(())
    }
}

impl Sink for Exec<'_> {
    #[inline(always)]
    fn seq(&mut self, s: RawSeq) -> Result<(), Error> {
        self.execute(s)
    }
}

/// Size of a literals buffer: a block's worth plus slack for overshooting copies.
pub(crate) const LITS: usize = MAX_BLOCK + SLACK;

/// One block being executed into a [`Window`].
struct Exec<'a> {
    w: &'a mut Window,
    lits: &'a [u8; LITS],
    lit_len: usize,
    rep: [u32; 3],
    /// Output and literal positions.
    op: usize,
    lp: usize,
    start: usize,
    block_end: usize,
}

impl Exec<'_> {
    /// Copies one sequence's literals, then its match.
    #[inline(always)]
    fn execute(&mut self, s: RawSeq) -> Result<(), Error> {
        let (lit, match_len) = (s.lit as usize, s.ml as usize);
        let offset = resolve_offset(&mut self.rep, s.value, lit == 0)? as usize;
        let (op, lp) = (self.op, self.lp);
        let m = op + lit;
        let end = m + match_len + 32;
        // Checked against the buffer, which also proves the copies below in bounds; the
        // block size limit itself is checked once in `finish`.
        if lp + lit > self.lit_len || end > self.w.buf.len() {
            return Err(corrupt("sequence exceeds block"));
        }
        if offset > m || offset > self.w.max_offset {
            return Err(corrupt("match offset beyond window"));
        }
        // The window keeps SLACK bytes past every block, so both copies may overshoot by 32.
        let buf = &mut self.w.buf[..end];
        copy_literals(&mut buf[op..], &self.lits[lp.min(MAX_BLOCK)..], lit);
        copy_match(&mut buf[m - offset..], offset, match_len);
        self.op = m + match_len;
        self.lp = lp + lit;
        Ok(())
    }

    /// Appends the trailing literals.
    fn finish(self) -> Result<Done, Error> {
        let (op, lp) = (self.op, self.lp);
        let rest = self.lit_len - lp;
        if op > self.block_end || op + rest > self.block_end {
            return Err(corrupt("block too large"));
        }
        self.w.buf[op..op + rest].copy_from_slice(&self.lits[lp..lp + rest]);
        Ok(Done {
            start: self.start,
            end: op + rest,
            rep: self.rep,
        })
    }
}

/// Both stages on one thread.
#[derive(Debug)]
pub(crate) struct Decoder {
    pub(crate) entropy: Entropy,
    pub(crate) out: Window,
    scratch: Decoded,
}

impl Decoder {
    pub(crate) fn new() -> Self {
        Self {
            entropy: Entropy::new(),
            out: Window::new(),
            scratch: Decoded::new(),
        }
    }

    pub(crate) fn start_frame(&mut self, header: &FrameHeader) {
        self.entropy.reset();
        self.out.start_frame(header);
    }

    pub(crate) fn block(&mut self, kind: u8, size: usize, src: &[u8]) -> Result<(), Error> {
        match kind {
            0 => self.out.raw(src),
            1 => self.out.rle(
                *src.first().ok_or_else(|| corrupt("missing RLE byte"))?,
                size,
            ),
            2 => {
                let lits = &mut self.scratch.lits;
                let (lit_len, used) = self.entropy.literals(src, &mut lits[..])?;
                let mut x = self.out.begin(lits, lit_len);
                self.entropy.sequences(&src[used..], &mut x)?;
                let done = x.finish()?;
                self.out.end(done);
                Ok(())
            }
            _ => Err(corrupt("reserved block type")),
        }
    }
}

#[inline(always)]
fn mask(bits: u32) -> u32 {
    const MASKS: [u32; 64] = {
        let mut m = [0u32; 64];
        let mut i = 0;
        while i < 32 {
            m[i] = (1u32 << i) - 1;
            i += 1;
        }
        m[32] = u32::MAX;
        m
    };
    MASKS[(bits & 63) as usize]
}

/// Applies RFC 8878 repeat-offset rules; shared by the encoder so both sides agree exactly.
#[inline(always)]
pub(crate) fn resolve_offset(rep: &mut [u32; 3], value: u32, lit_zero: bool) -> Result<u32, Error> {
    if value > 3 {
        let offset = value - 3;
        *rep = [offset, rep[0], rep[1]];
        return Ok(offset);
    }
    let offset = match value - 1 + u32::from(lit_zero) {
        0 => return Ok(rep[0]),
        1 => {
            let o = rep[1];
            *rep = [o, rep[0], rep[2]];
            o
        }
        2 => {
            let o = rep[2];
            *rep = [o, rep[0], rep[1]];
            o
        }
        _ => {
            let o = rep[0].wrapping_sub(1);
            if o == 0 {
                return Err(corrupt("zero repeat offset"));
            }
            *rep = [o, rep[0], rep[1]];
            o
        }
    };
    Ok(offset)
}

#[inline(always)]
fn copy16(buf: &mut [u8], from: usize, to: usize) {
    let chunk: [u8; 16] = *buf[from..].first_chunk().expect("16 bytes");
    *buf[to..].first_chunk_mut().expect("16 bytes") = chunk;
}

#[inline(always)]
fn copy8(buf: &mut [u8], from: usize, to: usize) {
    let chunk: [u8; 8] = *buf[from..].first_chunk().expect("8 bytes");
    *buf[to..].first_chunk_mut().expect("8 bytes") = chunk;
}

/// Copies `len` literals to the start of `out` (`len + 32` bytes long), overshooting by up
/// to 32 bytes; `lits` has at least that many readable bytes past `len`.
#[inline(always)]
fn copy_literals(out: &mut [u8], lits: &[u8], len: usize) {
    let head: [u8; 32] = *lits.first_chunk().expect("32 bytes");
    *out.first_chunk_mut().expect("32 bytes") = head;
    if len > 32 {
        out[32..len].copy_from_slice(&lits[32..len]);
    }
}

/// Copies a match of `len` bytes into `w[offset..]` from `w[..]`, where `w` ends 32 bytes
/// past the match. Chunks may overshoot into those bytes; a chunk's source always ends at
/// or before its destination starts, so bytes are never read before they are written.
#[inline(always)]
fn copy_match(w: &mut [u8], offset: usize, len: usize) {
    if offset >= 16 {
        copy16(w, 0, offset);
        copy16(w, 16, offset + 16);
        let mut i = 32;
        while i < len {
            copy16(w, i, offset + i);
            copy16(w, i + 16, offset + i + 16);
            i += 32;
        }
    } else if offset == 1 {
        let b = w[0];
        w[1..=len].fill(b);
    } else {
        // Spread the pattern until source and destination are 8 apart (as the reference
        // does), then copy 8 bytes at a time.
        const SPREAD: [usize; 8] = [0, 1, 2, 1, 4, 4, 4, 4];
        const BACK: [usize; 8] = [8, 8, 8, 7, 8, 9, 10, 11];
        let mut src = if offset < 8 {
            for k in 0..4 {
                w[offset + k] = w[k];
            }
            let chunk: [u8; 4] = *w[SPREAD[offset]..].first_chunk().expect("4 bytes");
            *w[offset + 4..].first_chunk_mut().expect("4 bytes") = chunk;
            SPREAD[offset] + 8 - BACK[offset]
        } else {
            copy8(w, 0, offset);
            8
        };
        let mut dst = offset + 8;
        while dst < offset + len {
            copy8(w, src, dst);
            src += 8;
            dst += 8;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Byte-at-a-time reference for an overlapping match copy.
    fn naive(w: &mut [u8], offset: usize, len: usize) {
        for i in 0..len {
            w[offset + i] = w[i];
        }
    }

    #[test]
    fn match_copies_overlap_like_bytewise() {
        for offset in 1..=40 {
            for len in 1..=100 {
                let mut a: Vec<u8> = (0..offset + len + 32)
                    .map(|i| (i * 37 + 11) as u8)
                    .collect();
                let mut b = a.clone();
                copy_match(&mut a, offset, len);
                naive(&mut b, offset, len);
                // Bytes past the match are slack and may differ.
                assert_eq!(
                    a[..offset + len],
                    b[..offset + len],
                    "offset {offset} len {len}"
                );
            }
        }
    }

    #[test]
    fn literal_copies_stop_at_slack() {
        let lits: Vec<u8> = (0..200u8).collect();
        for len in 0..=150 {
            let mut out = vec![0xEE; len + 32];
            copy_literals(&mut out, &lits, len);
            assert_eq!(out[..len], lits[..len], "len {len}");
        }
    }
}
