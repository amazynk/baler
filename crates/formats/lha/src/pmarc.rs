//! `PMarc` `-pm1-` and `-pm2-` decoders, ported to safe Rust from delharc 0.8 (MIT OR
//! Apache-2.0, Rafał Michalski), itself a port of lhasa's `pm1_decoder.c`/`pm2_decoder.c`
//! (ISC, Simon Howard). Whole-buffer, sequential versions.

use baler_core::{Error, Result};
use baler_format_legacy::{Huffman, MsbBits};

/// Declared sizes come from untrusted headers: reserve at most this much up front and
/// let the output grow as it is actually decoded.
const PREALLOC: usize = 1 << 20;

const NAME: &str = "lha";

/// Recently used bytes, most recent first; literals are coded as positions in this list.
struct History {
    prev: [u8; 256],
    next: [u8; 256],
    head: u8,
}

impl History {
    fn new() -> Self {
        let mut h = Self {
            prev: [0; 256],
            next: [0; 256],
            head: 0x20,
        };
        for i in 0..=255u8 {
            h.prev[usize::from(i)] = i.wrapping_add(1);
            h.next[usize::from(i)] = i.wrapping_sub(1);
        }
        for (from, to) in [
            (0x7f, 0x00),
            (0x1f, 0xa0),
            (0xdf, 0x80),
            (0x9f, 0xe0),
            (0xff, 0x20),
        ] {
            h.prev[from] = to as u8;
            h.next[to] = from as u8;
        }
        h
    }

    fn find(&self, count: u8) -> u8 {
        let mut code = self.head;
        if count < 128 {
            for _ in 0..count {
                code = self.prev[usize::from(code)];
            }
        } else {
            for _ in 0..0u8.wrapping_sub(count) {
                code = self.next[usize::from(code)];
            }
        }
        code
    }

    fn update(&mut self, byte: u8) {
        let head = self.head;
        if head == byte {
            return;
        }
        let (b, h) = (usize::from(byte), usize::from(head));
        let (np, nn) = (self.prev[b], self.next[b]);
        self.prev[usize::from(nn)] = np;
        self.next[usize::from(np)] = nn;
        let old_next = self.next[h];
        self.prev[b] = head;
        self.next[b] = old_next;
        self.prev[usize::from(old_next)] = byte;
        self.next[h] = byte;
        self.head = byte;
    }
}

struct Ring {
    buf: Vec<u8>,
    cursor: usize,
}

impl Ring {
    fn new(size: usize, fill: u8) -> Self {
        Self {
            buf: vec![fill; size],
            cursor: 0,
        }
    }

    fn push(&mut self, byte: u8) {
        self.buf[self.cursor] = byte;
        self.cursor = (self.cursor + 1) & (self.buf.len() - 1);
    }

    /// The byte `offset + 1` positions back.
    fn back(&self, offset: usize) -> u8 {
        let mask = self.buf.len() - 1;
        self.buf[self.cursor.wrapping_sub(offset + 1) & mask]
    }
}

fn var(bits: &mut MsbBits<'_>, (offs, n): (u16, u32)) -> u16 {
    bits.bits(n) as u16 + offs
}

// ---- -pm2- ----

const PM2_COMMANDS: usize = 29;

struct Pm2<'a> {
    bits: MsbBits<'a>,
    commands: Huffman,
    offsets: Huffman,
    need_offsets: bool,
}

impl Pm2<'_> {
    fn read_commands(&mut self) -> Result<()> {
        let num = self.bits.bits(5) as usize;
        if num > PM2_COMMANDS {
            return Err(Error::corrupt(NAME, "bad -pm2- command table"));
        }
        let min_len = self.bits.bits(3) as u8;
        self.need_offsets = num >= 10 && !(num == PM2_COMMANDS && min_len == 0);
        if min_len == 0 {
            let code = num
                .checked_sub(1)
                .ok_or_else(|| Error::corrupt(NAME, "bad -pm2- command table"))?;
            self.commands = Huffman::single(code as u16);
            return Ok(());
        }
        let len_bits = self.bits.bits(3);
        let mut lens = [0u8; PM2_COMMANDS];
        for l in &mut lens[..num] {
            let v = self.bits.bits(len_bits) as u8;
            if v != 0 {
                *l = min_len + v - 1;
            }
        }
        self.commands = Huffman::new(&lens[..num], NAME)?;
        Ok(())
    }

    fn read_offsets(&mut self, num: usize) -> Result<()> {
        if !self.need_offsets {
            return Ok(());
        }
        let mut lens = [0u8; 8];
        let mut used = 0;
        let mut single = 0u16;
        for (off, l) in lens[..num].iter_mut().enumerate() {
            *l = self.bits.bits(3) as u8;
            if *l != 0 {
                single = off as u16;
                used += 1;
            }
        }
        self.offsets = if used == 1 {
            Huffman::single(single)
        } else {
            Huffman::new(&lens[..num], NAME)?
        };
        Ok(())
    }
}

#[allow(clippy::too_many_lines)]
pub(crate) fn pm2(data: &[u8], size: usize) -> Result<Vec<u8>> {
    const HISTORY_DECODE: [(u16, u32); 8] = [
        (0, 3),
        (8, 3),
        (16, 4),
        (32, 5),
        (64, 5),
        (96, 5),
        (128, 6),
        (192, 6),
    ];
    const COPY_DECODE: [(u16, u32); 6] = [(17, 3), (25, 3), (33, 5), (65, 6), (129, 7), (256, 0)];

    let mut out = Vec::with_capacity(size.min(PREALLOC));
    if size == 0 {
        return Ok(out);
    }
    let mut d = Pm2 {
        bits: MsbBits::new(data),
        commands: Huffman::single(0),
        offsets: Huffman::single(0),
        need_offsets: false,
    };
    let mut ring = Ring::new(8192, b' ');
    let mut history = History::new();
    // Tree rebuild schedule: (stage, bytes until the next rebuild).
    let mut stage = 0u8;
    let mut remaining: u32;
    d.bits.bit(); // the first bit is unused
    d.read_commands()?;
    d.read_offsets(5)?;
    remaining = 1024;
    let rebuild = |d: &mut Pm2<'_>, stage: &mut u8| -> Result<u32> {
        Ok(match *stage {
            0 => {
                d.read_offsets(6)?;
                *stage = 1;
                1024
            }
            1 => {
                d.read_offsets(7)?;
                *stage = 2;
                2048
            }
            2 => {
                if d.bits.bit() {
                    d.read_commands()?;
                }
                d.read_offsets(8)?;
                *stage = 3;
                4096
            }
            _ => {
                if d.bits.bit() {
                    d.read_commands()?;
                    d.read_offsets(8)?;
                }
                4096
            }
        })
    };
    while out.len() < size {
        let code = d.commands.decode(&mut d.bits, NAME)?;
        if code < 8 {
            let offset = var(&mut d.bits, HISTORY_DECODE[usize::from(code)]);
            let byte = history.find(offset as u8);
            out.push(byte);
            ring.push(byte);
            history.update(byte);
            remaining -= 1;
            if remaining == 0 && out.len() < size {
                remaining = rebuild(&mut d, &mut stage)?;
            }
            continue;
        }
        let code = code - 8;
        let count = if code < 15 {
            code + 2
        } else {
            let entry = COPY_DECODE
                .get(usize::from(code - 15))
                .ok_or_else(|| Error::corrupt(NAME, "bad -pm2- command"))?;
            var(&mut d.bits, *entry)
        };
        let offset = match code {
            0 => d.bits.bits(6),
            1..=19 => {
                let val = d.offsets.decode(&mut d.bits, NAME)?;
                if val == 0 {
                    d.bits.bits(6)
                } else {
                    let n = u32::from(val) + 5;
                    (1 << n) | d.bits.bits(n)
                }
            }
            _ => 0,
        } as usize;
        for _ in 0..count {
            if out.len() == size {
                break;
            }
            let byte = ring.back(offset);
            out.push(byte);
            ring.push(byte);
            history.update(byte);
            remaining -= 1;
            if remaining == 0 && out.len() < size {
                remaining = rebuild(&mut d, &mut stage)?;
            }
        }
        if d.bits.overran() {
            return Err(Error::corrupt(NAME, "-pm2- data is truncated"));
        }
    }
    Ok(out)
}

// ---- -pm1- ----

const BYTE_DECODE_TREES: [[u8; 5]; 32] = [
    [0x12, 0x2d, 0xef, 0x1c, 0xab],
    [0x12, 0x23, 0xde, 0xab, 0xcf],
    [0x12, 0x2c, 0xd2, 0xab, 0xef],
    [0x12, 0xa2, 0xd2, 0xbc, 0xef],
    [0x12, 0xa2, 0xc2, 0xbd, 0xef],
    [0x12, 0xa2, 0xcd, 0xb1, 0xef],
    [0x12, 0xab, 0x12, 0xcd, 0xef],
    [0x12, 0xab, 0x1d, 0xc1, 0xef],
    [0x12, 0xab, 0xc1, 0xd1, 0xef],
    [0xa1, 0x12, 0x2c, 0xde, 0xbf],
    [0xa1, 0x1d, 0x1c, 0xb1, 0xef],
    [0xa1, 0x12, 0x2d, 0xef, 0xbc],
    [0xa1, 0x12, 0xb2, 0xde, 0xcf],
    [0xa1, 0x12, 0xbc, 0xd1, 0xef],
    [0xa1, 0x1c, 0xb1, 0xd1, 0xef],
    [0xa1, 0xb1, 0x12, 0xcd, 0xef],
    [0xa1, 0xb1, 0xc1, 0xd1, 0xef],
    [0x12, 0x1c, 0xde, 0xab, 0],
    [0x12, 0xa2, 0xcd, 0xbe, 0],
    [0x12, 0xab, 0xc1, 0xde, 0],
    [0xa1, 0x1d, 0x1c, 0xbe, 0],
    [0xa1, 0x12, 0xbc, 0xde, 0],
    [0xa1, 0x1c, 0xb1, 0xde, 0],
    [0xa1, 0xb1, 0xc1, 0xde, 0],
    [0x1d, 0x1c, 0xab, 0, 0],
    [0x1c, 0xa1, 0xbd, 0, 0],
    [0x12, 0xab, 0xcd, 0, 0],
    [0xa1, 0x1c, 0xbd, 0, 0],
    [0xa1, 0xb1, 0xcd, 0, 0],
    [0xa1, 0xbc, 0, 0, 0],
    [0xab, 0, 0, 0, 0],
    [0x00; 5],
];

struct Pm1<'a> {
    bits: MsbBits<'a>,
    tree: [u8; 5],
    ring: Ring,
    history: History,
    pos: u16,
    out: Vec<u8>,
    size: usize,
}

impl Pm1<'_> {
    fn byte_block_count(&mut self) -> u8 {
        let x = self.bits.bits(2) as u8;
        if x < 3 {
            return x + 1;
        }
        let x = self.bits.bits(3) as u8;
        if x < 7 {
            return x + 4;
        }
        match self.bits.bits(4) as u8 {
            15 => self.bits.bits(7) as u8 + 89,
            14 => self.bits.bits(6) as u8 + 25,
            x => x + 11,
        }
    }

    fn copy_byte_count(&mut self) -> u8 {
        let x = self.bits.bits(2) as u8;
        if x < 3 {
            return x + 3;
        }
        match self.bits.bits(3) as u8 {
            7 => match self.bits.bits(6) as u8 {
                63 => self.bits.bits(7) as u8 + 117,
                62 => self.bits.bits(5) as u8 + 85,
                x => x + 23,
            },
            6 => self.bits.bits(3) as u8 + 15,
            5 => self.bits.bits(2) as u8 + 11,
            x => x + 6,
        }
    }

    fn copy_type_range(&mut self) -> usize {
        let t = self.pos;
        if t < 64 {
            return (self.bits.bits(1) as usize) * 2;
        }
        let x = self.bits.bits(2) as usize;
        if t < 576 {
            return ((x >> 1) ^ x) & 3;
        }
        match x {
            0 => self.bits.bits(1) as usize,
            1 => 4,
            2 => 3,
            _ => {
                if t < 2624 || self.bits.bit() {
                    2
                } else {
                    5
                }
            }
        }
    }

    fn emit(&mut self, byte: u8) {
        if self.out.len() < self.size {
            self.out.push(byte);
        }
        self.ring.push(byte);
        self.history.update(byte);
        self.pos = self.pos.saturating_add(1);
    }

    fn copy_command(&mut self) -> Result<()> {
        const COPY_RANGES: [(u16, u32); 6] =
            [(0, 6), (64, 8), (0, 6), (64, 9), (576, 11), (2624, 13)];
        let range = self.copy_type_range();
        let count = if range < 2 { 2 } else { self.copy_byte_count() };
        let (offs, mut n) = COPY_RANGES[range];
        if n > 8 {
            let width = self.pos.saturating_sub(offs).bit_width();
            n = width.clamp(8, n);
        }
        let offset = var(&mut self.bits, (offs, n));
        if offset >= self.pos {
            return Err(Error::corrupt(NAME, "-pm1- copy reaches before the start"));
        }
        for _ in 0..count {
            let b = self.ring.back(usize::from(offset));
            self.emit(b);
        }
        Ok(())
    }

    fn byte_range(&mut self) -> (u16, u32) {
        const BYTE_RANGES: [(u16, u32); 6] =
            [(0, 4), (16, 4), (32, 5), (64, 6), (128, 6), (192, 6)];
        if self.tree[0] == 0 {
            return BYTE_RANGES[0];
        }
        let mut at = 0usize;
        loop {
            let node = self.tree[at];
            let child = usize::from(if self.bits.bit() { node } else { node >> 4 }) & 0xf;
            if child >= 10 {
                return BYTE_RANGES[child - 10];
            }
            at += child;
            if at >= self.tree.len() {
                // Only reachable through the broken tree 17; treat as corrupt data.
                return BYTE_RANGES[0];
            }
        }
    }
}

pub(crate) fn pm1(data: &[u8], size: usize) -> Result<Vec<u8>> {
    let mut d = Pm1 {
        bits: MsbBits::new(data),
        tree: [0; 5],
        ring: Ring::new(16384, 0),
        history: History::new(),
        pos: 0,
        out: Vec::with_capacity(size.min(PREALLOC)),
        size,
    };
    if size == 0 {
        return Ok(d.out);
    }
    d.tree = BYTE_DECODE_TREES[d.bits.bits(5) as usize & 0x1f];
    while d.out.len() < size {
        if d.bits.bit() {
            let count = d.byte_block_count();
            for _ in 0..count {
                let range = d.byte_range();
                let offset = var(&mut d.bits, range);
                let b = d.history.find(offset as u8);
                d.emit(b);
            }
            if count < 216 && d.out.len() < size {
                d.copy_command()?;
            }
        } else {
            d.copy_command()?;
        }
        if d.bits.overran() {
            return Err(Error::corrupt(NAME, "-pm1- data is truncated"));
        }
    }
    Ok(d.out)
}
