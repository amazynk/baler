//! Decoder for the compressed ("normal", pack mode 2) Amiga LZX stream, ported from
//! unarc-rs 0.8 (`src/lzx/decoder.rs`, MIT OR Apache-2.0, Mike Krüger): reads from any
//! `Read` instead of a seekable archive, and is itself a `Read` over the decoded bytes.
//!
//! Written (upstream) from the format description in unarc-rs's `doc/lzx.md`. The stream is an LZ77
//! stream over a 64 KiB window, coded with canonical Huffman codes in blocks:
//!
//! - Bits are read from big-endian 16-bit words, least significant bit first.
//!   Huffman codes are canonical and their first bit is the most significant one.
//! - A block header holds a 3-bit type (1 = reuse the previous tree, 2 = verbatim,
//!   3 = aligned offsets), for type 3 eight 3-bit aligned-offset code lengths, and
//!   the number of bytes the block decodes to as three bytes, most significant first.
//!   Types 2 and 3 then send the 768-symbol main tree as deltas against the previous
//!   lengths, in two sections (literals, then matches), each with its own pretree.
//! - Main symbols 0-255 are literals. Symbol `256 + length_slot * 32 + position_slot`
//!   is a match; position slot 0 repeats the last match offset.
//!
//! The code lengths, the last offset and the window persist from block to block and,
//! for merged groups, from file to file.

#![allow(clippy::all, clippy::pedantic, dead_code)]

use std::io::{self, Read};

const WINDOW_SIZE: usize = 1 << 16;
const WINDOW_MASK: usize = WINDOW_SIZE - 1;
const MAIN_SYMBOLS: usize = 768;
const LITERALS: usize = 256;
const ALIGNED_SYMBOLS: usize = 8;
const PRETREE_SYMBOLS: usize = 20;
const MAX_CODE_LENGTH: usize = 16;
const MAIN_TABLE_BITS: u32 = 12;
const ALIGNED_TABLE_BITS: u32 = 7;
const PRETREE_TABLE_BITS: u32 = 6;
const MIN_MATCH: u32 = 3;
/// Compressed bytes read from the archive at a time
const INPUT_CHUNK: usize = 32 * 1024;
/// Decoded bytes collected before they are handed out; with the longest match this stays well below the window size
const OUTPUT_BATCH: u64 = 32 * 1024;

/// Footer bits of each position or length slot
const FOOTER_BITS: [u8; 32] = [
    0, 0, 0, 0, 1, 1, 2, 2, 3, 3, 4, 4, 5, 5, 6, 6, 7, 7, 8, 8, 9, 9, 10, 10, 11, 11, 12, 12, 13,
    13, 14, 14,
];
/// Smallest value of each position or length slot
const SLOT_BASE: [u32; 32] = [
    0, 1, 2, 3, 4, 6, 8, 12, 16, 24, 32, 48, 64, 96, 128, 192, 256, 384, 512, 768, 1024, 1536,
    2048, 3072, 4096, 6144, 8192, 12288, 16384, 24576, 32768, 49152,
];

/// Why decoding stopped
#[derive(Debug)]
pub(crate) enum DecodeError {
    Io(io::Error),
    Corrupt(&'static str),
}

impl From<io::Error> for DecodeError {
    fn from(e: io::Error) -> Self {
        Self::Io(e)
    }
}

type DecodeResult<T> = std::result::Result<T, DecodeError>;

/// Reads the packed data of a group from the archive in chunks
struct BitReader {
    chunk: Vec<u8>,
    pos: usize,
    /// Archive offset of the first packed byte not yet in `chunk`
    next_offset: u64,
    /// Packed bytes not yet read into `chunk`
    unread: u64,
    /// Buffered bits; the next bit is bit 0
    bits: u64,
    count: u32,
    consumed: u64,
    /// Bits in the packed data, rounded up to whole words
    limit: u64,
}

impl BitReader {
    fn new(offset: u64, size: u64) -> Self {
        Self {
            chunk: Vec::new(),
            pos: 0,
            next_offset: offset,
            unread: size,
            bits: 0,
            count: 0,
            consumed: 0,
            limit: size.div_ceil(2).saturating_mul(16),
        }
    }

    /// Makes at least `n` (at most 32) bits available. Past the end of the data the
    /// buffer is padded with zeros; consuming them is an error.
    fn ensure<R: Read>(&mut self, reader: &mut R, n: u32) -> DecodeResult<()> {
        while self.count < n {
            if self.chunk.len() - self.pos < 2 && self.unread > 0 {
                self.load(reader)?;
            }
            let word = match self.chunk.get(self.pos..) {
                Some([high, low, ..]) => {
                    self.pos += 2;
                    u16::from_be_bytes([*high, *low])
                }
                // An odd trailing byte is the high half of a word.
                Some([high]) => {
                    self.pos += 1;
                    u16::from(*high) << 8
                }
                _ => 0,
            };
            self.bits |= u64::from(word) << self.count;
            self.count += 16;
        }
        Ok(())
    }

    fn load<R: Read>(&mut self, reader: &mut R) -> DecodeResult<()> {
        self.chunk.drain(..self.pos);
        self.pos = 0;
        let want = usize::try_from(self.unread)
            .unwrap_or(usize::MAX)
            .min(INPUT_CHUNK);
        let start = self.chunk.len();
        self.chunk.resize(start + want, 0);
        reader.read_exact(&mut self.chunk[start..])?;
        self.next_offset += want as u64;
        self.unread -= want as u64;
        Ok(())
    }

    fn peek(&self) -> u32 {
        self.bits as u32
    }

    fn consume(&mut self, n: u32) -> DecodeResult<()> {
        self.consumed += u64::from(n);
        if self.consumed > self.limit {
            return Err(DecodeError::Corrupt("compressed data ends early"));
        }
        self.bits >>= n;
        self.count -= n;
        Ok(())
    }

    fn read<R: Read>(&mut self, reader: &mut R, n: u32) -> DecodeResult<u32> {
        if n == 0 {
            return Ok(0);
        }
        self.ensure(reader, n)?;
        let value = self.peek() & ((1 << n) - 1);
        self.consume(n)?;
        Ok(value)
    }
}

/// Canonical Huffman decoding table
struct Huffman {
    table_bits: u32,
    /// Indexed by the next `table_bits` input bits: `length << 10 | symbol`, or 0 for longer codes
    table: Vec<u16>,
    /// Number of codes of each length
    counts: [u16; MAX_CODE_LENGTH + 1],
    /// Symbols ordered by code length, then symbol value
    symbols: Vec<u16>,
}

impl Huffman {
    /// Builds the table from code lengths. Over-subscribed lengths are rejected; incomplete
    /// ones are accepted, and decoding fails only if an unassigned code is read.
    fn new(lengths: &[u8], table_bits: u32) -> DecodeResult<Self> {
        let mut counts = [0u16; MAX_CODE_LENGTH + 1];
        for &length in lengths {
            counts[usize::from(length)] += 1;
        }
        counts[0] = 0;
        let mut left = 1i32;
        for &count in &counts[1..] {
            left = left * 2 - i32::from(count);
            if left < 0 {
                return Err(DecodeError::Corrupt("invalid Huffman code lengths"));
            }
        }

        let mut next_code = [0u32; MAX_CODE_LENGTH + 1];
        let mut offsets = [0usize; MAX_CODE_LENGTH + 2];
        let mut code = 0u32;
        for length in 1..=MAX_CODE_LENGTH {
            code = (code + u32::from(counts[length - 1])) << 1;
            next_code[length] = code;
            offsets[length + 1] = offsets[length] + usize::from(counts[length]);
        }

        let mut symbols = vec![0u16; offsets[MAX_CODE_LENGTH + 1]];
        let mut table = vec![0u16; 1 << table_bits];
        for (symbol, &length) in lengths.iter().enumerate() {
            let length = usize::from(length);
            if length == 0 {
                continue;
            }
            symbols[offsets[length]] = symbol as u16;
            offsets[length] += 1;
            let code = next_code[length];
            next_code[length] += 1;
            if length as u32 <= table_bits {
                // The first input bit is the code's most significant bit.
                let reversed = (code.reverse_bits() >> (32 - length)) as usize;
                let entry = (length as u16) << 10 | symbol as u16;
                for index in (reversed..table.len()).step_by(1 << length) {
                    table[index] = entry;
                }
            }
        }
        Ok(Self {
            table_bits,
            table,
            counts,
            symbols,
        })
    }

    fn decode<R: Read>(&self, bits: &mut BitReader, reader: &mut R) -> DecodeResult<u16> {
        bits.ensure(reader, MAX_CODE_LENGTH as u32)?;
        let input = bits.peek();
        let entry = self.table[(input & ((1 << self.table_bits) - 1)) as usize];
        if entry != 0 {
            bits.consume(u32::from(entry >> 10))?;
            return Ok(entry & 0x3FF);
        }
        // Longer code: walk the canonical code one bit at a time.
        let (mut code, mut first, mut index) = (0u32, 0u32, 0usize);
        for length in 1..=MAX_CODE_LENGTH {
            code |= (input >> (length - 1)) & 1;
            let count = u32::from(self.counts[length]);
            if code < first + count {
                bits.consume(length as u32)?;
                return Ok(self.symbols[index + (code - first) as usize]);
            }
            index += count as usize;
            first = (first + count) << 1;
            code <<= 1;
        }
        Err(DecodeError::Corrupt("invalid Huffman code"))
    }
}

/// Parameters for one section of the main tree's code lengths
struct Section {
    range: std::ops::Range<usize>,
    /// Smallest run for symbols 17 (zeros, 4 extra bits) and 19 (same length, 1 extra bit)
    short_run: u32,
    /// Extra bits and smallest run for symbol 18 (zeros)
    long_bits: u32,
    long_run: u32,
}

const LITERAL_SECTION: Section = Section {
    range: 0..LITERALS,
    short_run: 4,
    long_bits: 5,
    long_run: 20,
};

const MATCH_SECTION: Section = Section {
    range: LITERALS..MAIN_SYMBOLS,
    short_run: 3,
    long_bits: 6,
    long_run: 19,
};

/// Decoding state of one compressed stream (a file, or a merged group of files)
pub(crate) struct Decoder {
    bits: BitReader,
    window: Vec<u8>,
    /// Bytes decoded so far
    produced: u64,
    /// Bytes handed out so far; the rest of `produced` is still in the window
    delivered: u64,
    main_lengths: [u8; MAIN_SYMBOLS],
    main: Option<Huffman>,
    aligned: Option<Huffman>,
    block_type: u32,
    block_remaining: u32,
    last_offset: u32,
}

impl Decoder {
    /// Starts decoding `size` packed bytes at archive offset `offset`
    pub(crate) fn new(offset: u64, size: u64) -> Self {
        Self {
            bits: BitReader::new(offset, size),
            window: vec![0; WINDOW_SIZE],
            produced: 0,
            delivered: 0,
            main_lengths: [0; MAIN_SYMBOLS],
            main: None,
            aligned: None,
            block_type: 0,
            block_remaining: 0,
            last_offset: 1,
        }
    }

    /// Number of decoded bytes handed out so far
    pub(crate) const fn position(&self) -> u64 {
        self.delivered
    }

    /// Decoded bytes still buffered, not yet handed out
    pub(crate) const fn buffered_bytes(&self) -> u64 {
        self.produced - self.delivered
    }

    /// Decodes the next `len` bytes and passes them to `sink`
    pub(crate) fn read<R: Read>(
        &mut self,
        reader: &mut R,
        len: u64,
        sink: &mut dyn FnMut(&[u8]),
    ) -> DecodeResult<()> {
        let mut left = len;
        loop {
            let pending = (self.produced - self.delivered).min(left);
            if pending > 0 {
                let start = (self.delivered as usize) & WINDOW_MASK;
                let end = start + pending as usize;
                if end <= WINDOW_SIZE {
                    sink(&self.window[start..end]);
                } else {
                    sink(&self.window[start..]);
                    sink(&self.window[..end - WINDOW_SIZE]);
                }
                self.delivered += pending;
                left -= pending;
            }
            if left == 0 {
                return Ok(());
            }
            let target = left.min(OUTPUT_BATCH);
            while self.produced - self.delivered < target {
                self.decode_token(reader)?;
            }
        }
    }

    fn decode_token<R: Read>(&mut self, reader: &mut R) -> DecodeResult<()> {
        while self.block_remaining == 0 {
            self.read_block_header(reader)?;
        }
        let main = self.main.as_ref().ok_or(DecodeError::Corrupt(
            "block reuses a tree that was never sent",
        ))?;
        let symbol = usize::from(main.decode(&mut self.bits, reader)?);
        if symbol < LITERALS {
            self.window[(self.produced as usize) & WINDOW_MASK] = symbol as u8;
            self.produced += 1;
            self.block_remaining -= 1;
            return Ok(());
        }

        let position_slot = (symbol - LITERALS) & 31;
        let length_slot = (symbol - LITERALS) >> 5;
        let footer = u32::from(FOOTER_BITS[position_slot]);
        let mut offset = SLOT_BASE[position_slot];
        if self.block_type == 3 && footer >= 3 {
            offset += self.bits.read(reader, footer - 3)? << 3;
            let aligned = self
                .aligned
                .as_ref()
                .ok_or(DecodeError::Corrupt("missing aligned offset tree"))?;
            offset += u32::from(aligned.decode(&mut self.bits, reader)?);
        } else {
            offset += self.bits.read(reader, footer)?;
        }
        // Position slot 0 repeats the previous offset.
        if offset != 0 {
            self.last_offset = offset;
        }
        let length = SLOT_BASE[length_slot]
            + self
                .bits
                .read(reader, u32::from(FOOTER_BITS[length_slot]))?
            + MIN_MATCH;

        let distance = self.last_offset as usize;
        let mut dest = (self.produced as usize) & WINDOW_MASK;
        for _ in 0..length {
            self.window[dest] = self.window[dest.wrapping_sub(distance) & WINDOW_MASK];
            dest = (dest + 1) & WINDOW_MASK;
        }
        self.produced += u64::from(length);
        // A match may end past the block; the next block starts after it.
        self.block_remaining = self.block_remaining.saturating_sub(length);
        Ok(())
    }

    fn read_block_header<R: Read>(&mut self, reader: &mut R) -> DecodeResult<()> {
        let block_type = self.bits.read(reader, 3)?;
        if !(1..=3).contains(&block_type) {
            return Err(DecodeError::Corrupt("invalid block type"));
        }
        if block_type == 3 {
            let mut lengths = [0u8; ALIGNED_SYMBOLS];
            for length in &mut lengths {
                *length = self.bits.read(reader, 3)? as u8;
            }
            self.aligned = Some(Huffman::new(&lengths, ALIGNED_TABLE_BITS)?);
        }
        let mut length = 0;
        for _ in 0..3 {
            length = length << 8 | self.bits.read(reader, 8)?;
        }
        if block_type != 1 {
            self.read_lengths(reader, &LITERAL_SECTION)?;
            self.read_lengths(reader, &MATCH_SECTION)?;
            self.main = Some(Huffman::new(&self.main_lengths, MAIN_TABLE_BITS)?);
        }
        self.block_type = block_type;
        self.block_remaining = length;
        Ok(())
    }

    /// Updates one section of the main tree's code lengths
    fn read_lengths<R: Read>(&mut self, reader: &mut R, section: &Section) -> DecodeResult<()> {
        let mut pretree_lengths = [0u8; PRETREE_SYMBOLS];
        for length in &mut pretree_lengths {
            *length = self.bits.read(reader, 4)? as u8;
        }
        let pretree = Huffman::new(&pretree_lengths, PRETREE_TABLE_BITS)?;
        // New length from a pretree symbol 0-16: the previous length minus the symbol, modulo 17
        let delta = |previous: u8, symbol: u16| (previous + 17 - symbol as u8) % 17;

        let mut index = section.range.start;
        while index < section.range.end {
            let symbol = pretree.decode(&mut self.bits, reader)?;
            let (run, value) = match symbol {
                0..=16 => (1, delta(self.main_lengths[index], symbol)),
                17 => (self.bits.read(reader, 4)? + section.short_run, 0),
                18 => (
                    self.bits.read(reader, section.long_bits)? + section.long_run,
                    0,
                ),
                _ => {
                    let run = self.bits.read(reader, 1)? + section.short_run;
                    let symbol = pretree.decode(&mut self.bits, reader)?;
                    if symbol > 16 {
                        return Err(DecodeError::Corrupt("invalid code length delta"));
                    }
                    (run, delta(self.main_lengths[index], symbol))
                }
            };
            let end = index + run as usize;
            if end > section.range.end {
                return Err(DecodeError::Corrupt("code length run overruns its table"));
            }
            self.main_lengths[index..end].fill(value);
            index = end;
        }
        Ok(())
    }
}

/// The decoded bytes of one stream of `total` bytes, packed in `packed` bytes of `reader`.
pub(crate) struct LzxReader<R> {
    reader: R,
    decoder: Decoder,
    total: u64,
    buf: Vec<u8>,
    pos: usize,
}

impl<R: Read> LzxReader<R> {
    pub(crate) fn new(reader: R, packed: u64, total: u64) -> Self {
        Self {
            reader,
            decoder: Decoder::new(0, packed),
            total,
            buf: Vec::new(),
            pos: 0,
        }
    }
}

impl<R: Read> Read for LzxReader<R> {
    fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
        if self.pos == self.buf.len() {
            let left = self.total - self.decoder.position();
            if left == 0 || out.is_empty() {
                return Ok(0);
            }
            self.buf.clear();
            self.pos = 0;
            let buf = &mut self.buf;
            self.decoder
                .read(&mut self.reader, left.min(OUTPUT_BATCH), &mut |s| {
                    buf.extend_from_slice(s)
                })
                .map_err(|e| match e {
                    DecodeError::Io(e) => e,
                    DecodeError::Corrupt(what) => baler_core::Error::corrupt("lzx", what).into(),
                })?;
        }
        let n = out.len().min(self.buf.len() - self.pos);
        out[..n].copy_from_slice(&self.buf[self.pos..self.pos + n]);
        self.pos += n;
        Ok(n)
    }
}
