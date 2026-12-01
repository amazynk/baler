//! Entropy decoding of RAR5 blocks into LZ tokens, independent of the window.

use super::{
    Corrupt,
    bits::{BitReader, Huffman},
    corrupt,
};

const NC: usize = 306;
const DC: usize = 64;
const DCX: usize = 80;
const LDC: usize = 16;
const RC: usize = 44;
const BC: usize = 20;

/// Longest filtered region.
const MAX_FILTER: u32 = 0x40_0000;

/// One block's framing.
#[derive(Clone, Copy, Debug)]
pub(super) struct BlockHeader {
    pub(super) header_len: usize,
    pub(super) size: usize,
    /// Valid bits in the final byte.
    pub(super) last_bits: u32,
    pub(super) tables: bool,
}

impl BlockHeader {
    /// Parses a header from the front of `data`; `Ok(None)` when more bytes are needed.
    pub(super) fn parse(data: &[u8]) -> Result<Option<Self>, Corrupt> {
        let Some(&flags) = data.first() else {
            return Ok(None);
        };
        let count = usize::from((flags >> 3) & 7) + 1;
        if count > 3 {
            return Err(corrupt());
        }
        let header_len = 2 + count;
        let Some(head) = data.get(..header_len) else {
            return Ok(None);
        };
        let mut size = [0u8; 4];
        size[..count].copy_from_slice(&head[2..]);
        if head[1] != 0x5a ^ flags ^ size[0] ^ size[1] ^ size[2] {
            return Err(corrupt());
        }
        let size = u32::from_le_bytes(size) as usize;
        if size == 0 {
            return Err(corrupt());
        }
        Ok(Some(Self {
            header_len,
            size,
            last_bits: u32::from(flags & 7) + 1,
            tables: flags & 0x80 != 0,
        }))
    }

    pub(super) fn bit_len(&self) -> u64 {
        (self.size as u64 - 1) * 8 + u64::from(self.last_bits)
    }
}

/// The current Huffman codes.
pub(super) struct Tables {
    nc: Huffman,
    dc: Huffman,
    ldc: Huffman,
    rc: Huffman,
    ready: bool,
}

impl Tables {
    pub(super) fn new() -> Self {
        Self {
            nc: Huffman::new(),
            dc: Huffman::new(),
            ldc: Huffman::new(),
            rc: Huffman::new(),
            ready: false,
        }
    }

    /// Reads the code lengths at the start of a `tables` block.
    fn read(&mut self, bits: &mut BitReader, extended: bool) -> Result<(), Corrupt> {
        self.ready = false;
        let mut bc_lens = [0u8; BC];
        let mut i = 0;
        while i < BC {
            let n = bits.read(4) as u8;
            if n == 15 {
                let zeros = bits.read(4) as usize;
                if zeros == 0 {
                    bc_lens[i] = 15;
                    i += 1;
                } else {
                    i = (i + zeros + 2).min(BC);
                }
            } else {
                bc_lens[i] = n;
                i += 1;
            }
        }
        let mut bc = Huffman::new();
        bc.build(&bc_lens)?;
        if bc.is_empty() {
            return Err(corrupt());
        }
        let dc = if extended { DCX } else { DC };
        let size = NC + dc + LDC + RC;
        let mut lens = [0u8; NC + DCX + LDC + RC];
        let mut i = 0;
        while i < size {
            bits.refill();
            let sym = bc.decode(bits)?;
            if sym < 16 {
                lens[i] = sym as u8;
                i += 1;
                continue;
            }
            let (n, value) = match sym {
                16 | 17 => {
                    let n = if sym == 16 {
                        bits.read(3) + 3
                    } else {
                        bits.read(7) + 11
                    };
                    let prev = *lens.get(i.wrapping_sub(1)).ok_or_else(corrupt)?;
                    (n as usize, prev)
                }
                18 => (bits.read(3) as usize + 3, 0),
                _ => (bits.read(7) as usize + 11, 0),
            };
            let end = (i + n).min(size);
            lens[i..end].fill(value);
            i = end;
        }
        let (nc, rest) = lens[..size].split_at(NC);
        let (dcl, rest) = rest.split_at(dc);
        let (ldc, rc) = rest.split_at(LDC);
        self.nc.build(nc)?;
        self.dc.build(dcl)?;
        self.ldc.build(ldc)?;
        self.rc.build(rc)?;
        if self.nc.is_empty() {
            return Err(corrupt());
        }
        self.ready = true;
        Ok(())
    }
}

/// Kinds of [`Seq`], stored in the top bits of `Seq::len`. Distances and lengths that depend
/// on state from before the batch refer to it instead: `dist` then indexes the batch's
/// starting distance history, and the length is the previous batch's last length.
pub(super) const MATCH: u32 = 0;
pub(super) const OLD_DIST: u32 = 1;
pub(super) const OLD_LEN: u32 = 2;
pub(super) const OLD_BOTH: u32 = 3;
/// Takes the next entry of `Tokens::filters`.
pub(super) const FILTER: u32 = 6;
/// Literals only.
pub(super) const NONE: u32 = 7;
pub(super) const KIND_SHIFT: u32 = 13;
pub(super) const LEN_MASK: u32 = (1 << KIND_SHIFT) - 1;

/// Marks a value carried over from before the batch (`OLD | index`).
pub(super) const OLD: u64 = 1 << 32;

/// Literals followed by one command.
#[derive(Clone, Copy, Debug)]
pub(super) struct Seq {
    pub(super) lits: u16,
    /// Match length (adjusted for distance), tagged with the kind.
    pub(super) len: u16,
    pub(super) dist: u32,
}

#[derive(Clone, Copy, Debug)]
pub(super) enum FilterKind {
    Delta(u8),
    E8,
    E8E9,
    Arm,
}

/// A filter as read: its start is relative to the output position where it appears.
#[derive(Clone, Copy, Debug)]
pub(super) struct FilterDesc {
    pub(super) offset: u32,
    pub(super) len: u32,
    pub(super) kind: FilterKind,
}

/// Decoded commands of (part of) a block.
pub(super) struct Tokens {
    pub(super) lits: Vec<u8>,
    pub(super) seqs: Vec<Seq>,
    pub(super) filters: Vec<FilterDesc>,
    /// Distance history and last match length after these commands, as known values or
    /// `OLD`-tagged references to the state before them.
    pub(super) reps: [u64; 4],
    pub(super) last_len: u64,
}

impl Default for Tokens {
    fn default() -> Self {
        Self {
            lits: Vec::new(),
            seqs: Vec::new(),
            filters: Vec::new(),
            reps: [OLD, OLD | 1, OLD | 2, OLD | 3],
            last_len: OLD,
        }
    }
}

impl Tokens {
    pub(super) fn clear(&mut self) {
        self.lits.clear();
        self.seqs.clear();
        self.filters.clear();
        self.reps = [OLD, OLD | 1, OLD | 2, OLD | 3];
        self.last_len = OLD;
    }
}

/// Stops a batch once it holds this many literals or commands.
const BATCH_LITS: usize = 1 << 18;
const BATCH_SEQS: usize = 1 << 16;

/// Entropy-decodes RAR5 blocks.
#[derive(Clone, Copy)]
pub(super) struct BlockDecoder {
    extended: bool,
    /// Longest valid distance.
    window: u64,
    dictionary: u64,
}

/// Position inside a block being decoded.
#[derive(Clone, Copy, Debug, Default)]
pub(super) struct Cursor {
    pub(super) bit: u64,
    pub(super) end: u64,
}

impl Cursor {
    pub(super) fn done(&self) -> bool {
        self.bit >= self.end
    }
}

impl BlockDecoder {
    pub(super) fn new(window: u64, dictionary: u64, extended: bool) -> Self {
        Self {
            extended,
            window,
            dictionary,
        }
    }

    /// Reads the block's tables if it has any; returns the cursor at its first command.
    pub(super) fn start(
        self,
        tables: &mut Tables,
        header: &BlockHeader,
        body: &[u8],
    ) -> Result<Cursor, Corrupt> {
        let end = header.bit_len();
        let mut bit = 0;
        if header.tables {
            let mut bits = BitReader::new(body);
            tables.read(&mut bits, self.extended)?;
            bit = bits.consumed();
            if bit > end {
                return Err(corrupt());
            }
        }
        if !tables.ready {
            return Err(corrupt());
        }
        Ok(Cursor { bit, end })
    }

    /// Decodes commands from `body` at `cursor` into `out` until the block ends or the batch
    /// is full.
    pub(super) fn decode(
        self,
        t: &Tables,
        body: &[u8],
        cursor: &mut Cursor,
        out: &mut Tokens,
    ) -> Result<(), Corrupt> {
        let start = (cursor.bit / 8) as usize;
        let mut bits = BitReader::new(body.get(start..).ok_or_else(corrupt)?);
        bits.refill();
        bits.skip((cursor.bit % 8) as u32);
        let end = cursor.end - start as u64 * 8;
        let mut lit_start = out.lits.len();
        while bits.consumed() < end {
            if out.lits.len() >= BATCH_LITS || out.seqs.len() >= BATCH_SEQS {
                break;
            }
            bits.refill();
            let sym = u32::from(t.nc.decode(&mut bits)?);
            if sym < 256 {
                out.lits.push(sym as u8);
                // Usually a few more literals follow; take one more without a refill.
                if bits.consumed() < end {
                    let sym = u32::from(t.nc.decode(&mut bits)?);
                    if sym < 256 {
                        out.lits.push(sym as u8);
                        continue;
                    }
                    self.command(t, sym, &mut bits, out, &mut lit_start)?;
                }
                continue;
            }
            self.command(t, sym, &mut bits, out, &mut lit_start)?;
        }
        let consumed = bits.consumed();
        if consumed > end {
            return Err(corrupt());
        }
        let lits = out.lits.len() - lit_start;
        if lits > 0 {
            let lits = split_lits(out, lits);
            out.seqs.push(Seq {
                lits,
                len: (NONE << KIND_SHIFT) as u16,
                dist: 0,
            });
        }
        cursor.bit = start as u64 * 8 + consumed;
        Ok(())
    }

    #[inline(always)]
    fn command(
        self,
        t: &Tables,
        sym: u32,
        bits: &mut BitReader,
        out: &mut Tokens,
        lit_start: &mut usize,
    ) -> Result<(), Corrupt> {
        let lits = split_lits(out, out.lits.len() - *lit_start);
        *lit_start = out.lits.len();
        let (len, dist) = if sym >= 262 {
            bits.refill();
            let len = length(bits, sym - 262);
            let slot = u32::from(t.dc.decode(bits)?);
            let dist = self.distance(t, bits, slot)?;
            let len = len + u32::from(dist > 0x100) + u32::from(dist > 0x2000);
            let len = len + u32::from(dist > 0x40000);
            let r = &mut out.reps;
            *r = [dist, r[0], r[1], r[2]];
            out.last_len = u64::from(len);
            (len, dist as u32)
        } else if sym >= 258 {
            bits.refill();
            let len_sym = u32::from(t.rc.decode(bits)?);
            let len = length(bits, len_sym);
            let i = (sym - 258) as usize;
            let dist = out.reps[i];
            out.reps.copy_within(0..i, 1);
            out.reps[0] = dist;
            out.last_len = u64::from(len);
            if dist & OLD == 0 {
                (len, dist as u32)
            } else {
                (len | OLD_DIST << KIND_SHIFT, dist as u32 & 3)
            }
        } else if sym == 257 {
            let dist = out.reps[0];
            let kind = match (out.last_len & OLD != 0, dist & OLD != 0) {
                (false, _) if out.last_len == 0 => NONE,
                (false, false) => MATCH,
                (false, true) => OLD_DIST,
                (true, false) => OLD_LEN,
                (true, true) => OLD_BOTH,
            };
            let len = if kind == MATCH || kind == OLD_DIST {
                out.last_len as u32
            } else {
                0
            };
            (
                len | kind << KIND_SHIFT,
                dist as u32 & if dist & OLD != 0 { 3 } else { u32::MAX },
            )
        } else if sym == 256 {
            let f = self.filter(bits)?;
            out.filters.push(f);
            (FILTER << KIND_SHIFT, 0)
        } else {
            return Err(corrupt());
        };
        out.seqs.push(Seq {
            lits,
            len: len as u16,
            dist,
        });
        Ok(())
    }

    #[inline(always)]
    fn distance(self, t: &Tables, bits: &mut BitReader, slot: u32) -> Result<u64, Corrupt> {
        let mut dist = if slot < 4 {
            u64::from(slot) + 1
        } else {
            let dbits = slot / 2 - 1;
            let mut dist = 1 + (u64::from(2 | (slot & 1)) << dbits);
            if dbits >= 4 {
                // At most 34 + 15 bits, which one refill covers.
                bits.refill();
                if dbits > 4 {
                    dist += bits.read_wide(dbits - 4) << 4;
                }
                dist += u64::from(t.ldc.decode(bits)?);
            } else {
                dist += u64::from(bits.read_fast(dbits));
            }
            dist
        };
        if slot as usize >= if self.extended { DCX } else { DC } {
            dist = u64::MAX;
        }
        if dist > self.window || dist > u64::from(u32::MAX) {
            return Err(corrupt());
        }
        Ok(dist)
    }

    fn filter(self, bits: &mut BitReader) -> Result<FilterDesc, Corrupt> {
        let offset = filter_uint(bits);
        let len = filter_uint(bits);
        if !(4..=MAX_FILTER).contains(&len) || u64::from(len) > self.dictionary / 2 {
            return Err(corrupt());
        }
        let kind = match bits.read(3) {
            0 => FilterKind::Delta(bits.read(5) as u8 + 1),
            1 => FilterKind::E8,
            2 => FilterKind::E8E9,
            3 => FilterKind::Arm,
            _ => return Err(Corrupt::Unsupported),
        };
        Ok(FilterDesc { offset, len, kind })
    }
}

/// Emits literal-only commands until fewer than 64 KiB of `lits` literals remain.
#[inline(always)]
fn split_lits(out: &mut Tokens, mut lits: usize) -> u16 {
    while lits > usize::from(u16::MAX) {
        out.seqs.push(Seq {
            lits: u16::MAX,
            len: (NONE << KIND_SHIFT) as u16,
            dist: 0,
        });
        lits -= usize::from(u16::MAX);
    }
    lits as u16
}

/// Match length for length symbol `code` (0..44), before the distance bonus.
#[inline(always)]
fn length(bits: &mut BitReader, code: u32) -> u32 {
    if code < 8 {
        return code + 2;
    }
    let extra = code / 4 - 1;
    2 + ((4 | (code & 3)) << extra) + bits.read_fast(extra)
}

fn filter_uint(bits: &mut BitReader) -> u32 {
    let n = bits.read(2);
    let mut v = 0;
    for i in 0..=n {
        v |= bits.read(8) << (i * 8);
    }
    v
}
