//! Executes RAR5 tokens against the sliding window and applies filters to the output.

use std::hint::{Locality, prefetch_read};

use super::{
    Corrupt, corrupt,
    tokens::{
        FILTER, FilterDesc, FilterKind, KIND_SHIFT, LEN_MASK, MATCH, OLD, OLD_BOTH, OLD_DIST,
        OLD_LEN, Seq, Tokens,
    },
};

/// Spare window bytes, so matches may copy in whole 16-byte chunks: bytes written past a
/// match's end lie further back than any valid distance.
const SLACK: usize = 64;

/// How many commands ahead match sources are prefetched.
const AHEAD: usize = 24;

/// Walks upcoming commands to prefetch the window bytes their matches will read.
struct Ahead {
    next: usize,
    /// Window position before command `next`.
    pos: usize,
}

impl Ahead {
    #[inline(always)]
    fn prefetch(&mut self, seqs: &[Seq], upto: usize, buf: &[u8], old: &Old) {
        let size = buf.len();
        while self.next < upto.min(seqs.len()) {
            let s = seqs[self.next];
            self.next += 1;
            self.pos += usize::from(s.lits);
            if self.pos >= size {
                self.pos %= size;
            }
            let (len, dist) = old.resolve(s);
            if len != 0 {
                let dist = (dist as usize).min(size);
                let src = if self.pos >= dist {
                    self.pos - dist
                } else {
                    self.pos + size - dist
                };
                prefetch_read(buf.as_ptr().wrapping_add(src), Locality::L1);
                self.pos += len as usize;
            }
        }
    }
}

/// The distance history and last length from before a batch.
struct Old {
    reps: [u32; 4],
    last_len: u32,
}

impl Old {
    /// A command's match length (0 for none) and distance.
    #[inline(always)]
    fn resolve(&self, s: Seq) -> (u32, u32) {
        let len = u32::from(s.len) & LEN_MASK;
        match u32::from(s.len) >> KIND_SHIFT {
            MATCH => (len, s.dist),
            OLD_DIST => (len, self.reps[s.dist as usize & 3]),
            OLD_LEN => (self.last_len, s.dist),
            OLD_BOTH => (self.last_len, self.reps[s.dist as usize & 3]),
            _ => (0, 0),
        }
    }

    fn map(&self, v: u64) -> u32 {
        if v & OLD == 0 {
            v as u32
        } else {
            self.reps[v as usize & 3]
        }
    }
}

/// A filter with its absolute position in the output.
#[derive(Clone, Copy)]
struct Pending {
    start: u64,
    len: u32,
    kind: FilterKind,
}

/// The LZ state of one solid group.
pub(super) struct Window {
    buf: Vec<u8>,
    /// Largest valid distance.
    dict: usize,
    /// Write position in `buf` (`produced % buf.len()`).
    pos: usize,
    produced: u64,
    flushed: u64,
    total: u64,
    flush_at: u64,
    reps: [u32; 4],
    last_len: u32,
    filters: Vec<Pending>,
    /// Sorted starts of the group's members, for file-relative x86 filter positions.
    files: Vec<u64>,
    scratch: Vec<u8>,
}

impl Window {
    /// A window for `total` bytes of output with distances up to `dict`.
    pub(super) fn new(dict: usize, total: u64, files: Vec<u64>) -> Self {
        Self {
            buf: vec![0; dict + SLACK],
            dict,
            pos: 0,
            produced: 0,
            flushed: 0,
            total,
            // Windows under 32 KiB never wrap (they hold all the output).
            flush_at: (dict as u64 / 8).clamp(4 << 10, 1 << 20),
            reps: [0; 4],
            last_len: 0,
            filters: Vec::new(),
            files,
            scratch: Vec::new(),
        }
    }

    pub(super) fn done(&self) -> bool {
        self.produced == self.total
    }

    /// Runs `tokens`, handing finished output to `sink`; stops at the declared total.
    pub(super) fn run(
        &mut self,
        tokens: &Tokens,
        sink: &mut dyn FnMut(&[u8]) -> Result<(), Corrupt>,
    ) -> Result<(), Corrupt> {
        let mut lits = tokens.lits.as_slice();
        let mut filters = tokens.filters.iter();
        let old = Old {
            reps: self.reps,
            last_len: self.last_len,
        };
        let mut ahead = Ahead {
            next: 0,
            pos: self.pos,
        };
        for (i, s) in tokens.seqs.iter().enumerate() {
            ahead.prefetch(&tokens.seqs, i + AHEAD, &self.buf, &old);
            let n = usize::from(s.lits);
            if n <= 16
                && lits.len() >= 16
                && self.pos + 16 <= self.buf.len()
                && n as u64 <= self.total - self.produced
            {
                // Bytes copied past the run are overwritten before anything reads them.
                let chunk: [u8; 16] = lits[..16].try_into().expect("16");
                self.buf[self.pos..self.pos + 16].copy_from_slice(&chunk);
                self.advance(n);
                lits = &lits[n..];
            } else {
                let (now, rest) = lits.split_at_checked(n).ok_or_else(corrupt)?;
                lits = rest;
                self.literals(now, sink)?;
            }
            let (len, dist) = old.resolve(*s);
            if len != 0 {
                self.copy(len, dist)?;
            } else if u32::from(s.len) >> KIND_SHIFT == FILTER {
                let f = filters.next().ok_or_else(corrupt)?;
                self.add_filter(f);
            }
            if self.produced - self.flushed >= self.flush_at {
                self.flush(sink)?;
            }
            if self.done() {
                break;
            }
        }
        self.reps = tokens.reps.map(|r| old.map(r));
        self.last_len = if tokens.last_len & OLD == 0 {
            tokens.last_len as u32
        } else {
            old.last_len
        };
        Ok(())
    }

    fn literals(
        &mut self,
        mut lits: &[u8],
        sink: &mut dyn FnMut(&[u8]) -> Result<(), Corrupt>,
    ) -> Result<(), Corrupt> {
        while !lits.is_empty() && !self.done() {
            let room = (self.buf.len() - self.pos) as u64;
            let n = (lits.len() as u64)
                .min(room)
                .min(self.flush_at)
                .min(self.total - self.produced) as usize;
            self.buf[self.pos..self.pos + n].copy_from_slice(&lits[..n]);
            lits = &lits[n..];
            self.advance(n);
            if self.produced - self.flushed >= self.flush_at {
                self.flush(sink)?;
            }
        }
        Ok(())
    }

    #[inline(always)]
    fn advance(&mut self, n: usize) {
        self.pos += n;
        if self.pos == self.buf.len() {
            self.pos = 0;
        }
        self.produced += n as u64;
    }

    #[inline(always)]
    fn copy(&mut self, len: u32, dist: u32) -> Result<(), Corrupt> {
        let dist = dist as usize;
        if dist == 0 || dist > self.dict {
            return Err(corrupt());
        }
        let len = (len as usize).min((self.total - self.produced) as usize);
        let size = self.buf.len();
        let src = if self.pos >= dist {
            self.pos - dist
        } else {
            self.pos + size - dist
        };
        let pos = self.pos;
        if pos.max(src) + len + 16 <= size {
            let buf = &mut self.buf;
            if dist >= 16 {
                let mut i = 0;
                while i < len {
                    let chunk: [u8; 16] = buf[src + i..src + i + 16].try_into().expect("16");
                    buf[pos + i..pos + i + 16].copy_from_slice(&chunk);
                    i += 16;
                }
            } else if dist == 1 {
                let b = buf[src];
                buf[pos..pos + len].fill(b);
            } else {
                for i in 0..len {
                    buf[pos + i] = buf[src + i];
                }
            }
            self.pos += len;
            self.produced += len as u64;
        } else {
            let mut src = src;
            for _ in 0..len {
                self.buf[self.pos] = self.buf[src];
                src += 1;
                if src == size {
                    src = 0;
                }
                self.advance(1);
            }
        }
        Ok(())
    }

    fn add_filter(&mut self, f: &FilterDesc) {
        let p = Pending {
            start: self.produced + u64::from(f.offset),
            len: f.len,
            kind: f.kind,
        };
        let at = self.filters.partition_point(|q| q.start <= p.start);
        self.filters.insert(at, p);
    }

    /// Hands over all output not held back by an incomplete filter.
    pub(super) fn flush(
        &mut self,
        sink: &mut dyn FnMut(&[u8]) -> Result<(), Corrupt>,
    ) -> Result<(), Corrupt> {
        loop {
            let limit = self
                .filters
                .first()
                .map_or(self.produced, |f| f.start.min(self.produced));
            if self.flushed < limit {
                self.emit(limit, sink)?;
            }
            let Some(&f) = self.filters.first() else {
                return Ok(());
            };
            let end = f.start + u64::from(f.len);
            if f.start < self.flushed {
                return Err(corrupt());
            }
            if f.start > self.flushed || end > self.produced {
                return Ok(());
            }
            self.filters.remove(0);
            let mut region = std::mem::take(&mut self.scratch);
            region.clear();
            self.copy_out(self.flushed, end, |s| region.extend_from_slice(s));
            let file = self.files[self.files.partition_point(|&s| s <= f.start) - 1];
            apply(f.kind, f.start - file, &mut region);
            sink(&region)?;
            self.scratch = region;
            self.flushed = end;
        }
    }

    /// Emits the unfiltered output up to `to`.
    fn emit(
        &mut self,
        to: u64,
        sink: &mut dyn FnMut(&[u8]) -> Result<(), Corrupt>,
    ) -> Result<(), Corrupt> {
        let mut result = Ok(());
        self.copy_out(self.flushed, to, |s| {
            if result.is_ok() {
                result = sink(s);
            }
        });
        self.flushed = to;
        result
    }

    /// Visits the window bytes for output positions `from..to` (at most one window back).
    fn copy_out(&self, from: u64, to: u64, mut f: impl FnMut(&[u8])) {
        let size = self.buf.len() as u64;
        let start = (from % size) as usize;
        let len = (to - from) as usize;
        if start + len <= self.buf.len() {
            f(&self.buf[start..start + len]);
        } else {
            f(&self.buf[start..]);
            f(&self.buf[..len - (self.buf.len() - start)]);
        }
    }

    /// Flushes everything at the end of the stream.
    pub(super) fn finish(
        &mut self,
        sink: &mut dyn FnMut(&[u8]) -> Result<(), Corrupt>,
    ) -> Result<(), Corrupt> {
        self.flush(sink)?;
        if self.flushed != self.total {
            return Err(corrupt());
        }
        Ok(())
    }
}

/// Undoes a filter on `data`, which starts `pos` bytes into its file.
fn apply(kind: FilterKind, pos: u64, data: &mut [u8]) {
    match kind {
        FilterKind::Delta(channels) => delta(usize::from(channels), data),
        FilterKind::E8 => x86(pos, data, false),
        FilterKind::E8E9 => x86(pos, data, true),
        FilterKind::Arm => arm(pos, data),
    }
}

fn delta(channels: usize, data: &mut [u8]) {
    let src = data.to_vec();
    let mut src = src.iter();
    for ch in 0..channels {
        let mut prev = 0u8;
        for b in data.iter_mut().skip(ch).step_by(channels) {
            prev = prev.wrapping_sub(*src.next().expect("one source byte per output byte"));
            *b = prev;
        }
    }
}

/// x86 CALL (and JMP) targets were made absolute within a 16 MiB virtual file.
fn x86(pos: u64, data: &mut [u8], e9: bool) {
    const SIZE: u32 = 0x100_0000;
    let mut i = 0;
    while i + 4 < data.len() {
        let op = data[i];
        if op != 0xe8 && !(e9 && op == 0xe9) {
            i += 1;
            continue;
        }
        let off = ((pos + i as u64 + 1) as u32) & (SIZE - 1);
        let addr = u32::from_le_bytes(data[i + 1..i + 5].try_into().expect("4"));
        let new = if addr & 0x8000_0000 != 0 {
            if addr.wrapping_add(off) & 0x8000_0000 == 0 {
                addr.wrapping_add(SIZE)
            } else {
                addr
            }
        } else if addr.wrapping_sub(SIZE) & 0x8000_0000 != 0 {
            addr.wrapping_sub(off)
        } else {
            addr
        };
        data[i + 1..i + 5].copy_from_slice(&new.to_le_bytes());
        i += 5;
    }
}

/// ARM BL targets (word offsets) were made absolute.
fn arm(pos: u64, data: &mut [u8]) {
    for (i, word) in data.as_chunks_mut::<4>().0.iter_mut().enumerate() {
        if word[3] == 0xeb {
            let target = u32::from_le_bytes([word[0], word[1], word[2], 0]);
            let at = ((pos + i as u64 * 4) / 4) as u32;
            let rel = target.wrapping_sub(at).to_le_bytes();
            word[..3].copy_from_slice(&rel[..3]);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn x86_matches_reference_cases() {
        let mut buf = [0x00, 0x00, 0xE8, 0x10, 0x00, 0x00, 0x00, 0x90, 0x90];
        x86(0, &mut buf, false);
        assert_eq!(&buf[3..7], &0x0du32.to_le_bytes());
        let mut buf = [0xE8, 0x06, 0x00, 0x00, 0xCC, 0x90, 0x90];
        let orig = buf;
        x86(5496, &mut buf, false);
        assert_eq!(buf, orig);
        let mut buf = [0xE8, 0xF0, 0xFF, 0xFF, 0xFF, 0x90, 0x90];
        x86(0x1F, &mut buf, false);
        assert_eq!(
            &buf[1..5],
            &0xFFFF_FFF0u32.wrapping_add(0x0100_0000).to_le_bytes()
        );
    }

    #[test]
    fn delta_and_arm() {
        let mut buf = [1u8, 1, 2, 2, 3, 3];
        delta(3, &mut buf);
        assert_eq!(buf, [0xFF, 0xFE, 0xFD, 0xFE, 0xFC, 0xFA]);
        let mut buf = [1, 2, 3, 4, 0x05, 0x01, 0x00, 0xEB];
        arm(8, &mut buf);
        assert_eq!(buf, [1, 2, 3, 4, 0x02, 0x01, 0x00, 0xEB]);
    }
}
