//! Taken from binid (same author, MIT OR Apache-2.0).

#![allow(clippy::all, clippy::pedantic)]

//! Bounded decoder for classic StuffIt compression method 13 (LZ+Huffman).
//!
//! This is an independent Rust implementation: it buffers no additional data
//! beyond the already selected fork, validates canonical prefix tables, and
//! never allows expansion beyond the caller-provided declared size.

use crate::method13_tables as tables;

const NONE: usize = usize::MAX;
const WINDOW: usize = 65_536;
const EOS: u32 = 0x140;

#[derive(Clone, Copy)]
struct BitReader<'a> {
    bytes: &'a [u8],
    bit: usize,
}

impl<'a> BitReader<'a> {
    fn new(bytes: &'a [u8]) -> Self {
        Self { bytes, bit: 0 }
    }

    fn read(&mut self, count: u32) -> Result<u32, String> {
        let end = self
            .bit
            .checked_add(count as usize)
            .ok_or_else(|| "StuffIt method-13 bit offset overflows".to_owned())?;
        if end > self.bytes.len().saturating_mul(8) {
            return Err("truncated StuffIt method-13 bitstream".into());
        }
        let mut value = 0u32;
        for shift in 0..count {
            let byte = self.bytes[self.bit >> 3];
            value |= u32::from((byte >> (self.bit & 7)) & 1) << shift;
            self.bit += 1;
        }
        Ok(value)
    }
}

struct Huffman {
    links: Vec<[usize; 2]>,
    leaves: Vec<Option<u32>>,
}

impl Huffman {
    fn empty() -> Self {
        Self {
            links: vec![[NONE; 2]],
            leaves: vec![None],
        }
    }

    fn insert(&mut self, code: u32, length: u32, symbol: u32) -> Result<(), String> {
        if length == 0 || length > 32 {
            return Err("invalid StuffIt method-13 Huffman code length".into());
        }
        let mut node = 0usize;
        for shift in 0..length {
            if self.leaves[node].is_some() {
                return Err("conflicting StuffIt method-13 Huffman prefixes".into());
            }
            let branch = ((code >> shift) & 1) as usize;
            let next = self.links[node][branch];
            if next == NONE {
                let new_node = self.leaves.len();
                self.links[node][branch] = new_node;
                self.links.push([NONE; 2]);
                self.leaves.push(None);
                node = new_node;
            } else {
                node = next;
            }
        }
        if self.leaves[node].is_some() || self.links[node] != [NONE; 2] {
            return Err("duplicate or prefix-conflicting StuffIt method-13 code".into());
        }
        self.leaves[node] = Some(symbol);
        Ok(())
    }

    fn from_codes(values: &[u32], lengths: &[u8]) -> Result<Self, String> {
        if values.len() != lengths.len() {
            return Err("invalid StuffIt method-13 Huffman table".into());
        }
        let mut tree = Self::empty();
        for (symbol, (&code, &length)) in values.iter().zip(lengths).enumerate() {
            if length != 0 {
                tree.insert(code, u32::from(length), symbol as u32)?;
            }
        }
        Ok(tree)
    }

    fn from_lengths(lengths: &[u8]) -> Result<Self, String> {
        let mut counts = [0u32; 33];
        let mut max_len = 0usize;
        for &length in lengths {
            let length = usize::from(length);
            if length > 32 {
                return Err("invalid StuffIt method-13 Huffman code length".into());
            }
            if length != 0 {
                counts[length] = counts[length]
                    .checked_add(1)
                    .ok_or_else(|| "StuffIt method-13 Huffman table overflows".to_owned())?;
                max_len = max_len.max(length);
            }
        }
        if max_len == 0 {
            return Ok(Self::empty());
        }

        let mut kraft = 0u64;
        for (length, &count) in counts.iter().enumerate().take(max_len + 1).skip(1) {
            kraft = kraft
                .checked_add(u64::from(count) << (max_len - length))
                .ok_or_else(|| "StuffIt method-13 Huffman table overflows".to_owned())?;
        }
        if kraft != (1u64 << max_len) {
            return Err("incomplete or oversubscribed StuffIt method-13 Huffman table".into());
        }

        let mut next_code = [0u32; 33];
        let mut code = 0u32;
        for length in 1..=max_len {
            next_code[length] = code;
            code = code
                .checked_add(counts[length])
                .and_then(|next| next.checked_shl(1))
                .ok_or_else(|| "StuffIt method-13 Huffman codes overflow".to_owned())?;
        }

        let mut tree = Self::empty();
        for (symbol, &length) in lengths.iter().enumerate() {
            let length = usize::from(length);
            if length == 0 {
                continue;
            }
            let canonical = next_code[length];
            next_code[length] += 1;
            let mut reversed = 0u32;
            for bit in 0..length {
                reversed |= ((canonical >> bit) & 1) << (length - bit - 1);
            }
            tree.insert(reversed, length as u32, symbol as u32)?;
        }
        Ok(tree)
    }

    fn decode(&self, bits: &mut BitReader<'_>) -> Result<u32, String> {
        let mut node = 0usize;
        loop {
            if let Some(symbol) = self.leaves[node] {
                return Ok(symbol);
            }
            let branch = bits.read(1)? as usize;
            node = self.links[node][branch];
            if node == NONE {
                return Err("invalid StuffIt method-13 Huffman code".into());
            }
        }
    }
}

/// Decode one raw method-13 fork to exactly the size in its StuffIt header.
pub(crate) fn decode(payload: &[u8], expected: usize) -> Result<Vec<u8>, String> {
    if expected == 0 {
        return if payload.is_empty() {
            Ok(Vec::new())
        } else {
            Err("non-empty StuffIt method-13 payload declares an empty fork".into())
        };
    }
    if payload.is_empty() {
        return Err("truncated StuffIt method-13 bitstream".into());
    }

    let mut bits = BitReader::new(payload);
    let control = bits.read(8)? as u8;
    let selector = usize::from(control >> 4);
    let (first, second, offsets) = if selector == 0 {
        let meta = Huffman::from_codes(&tables::META_CODE_VALUES, &tables::META_CODE_LENGTHS)?;
        let offset_count = usize::from(control & 7) + 10;
        let a = read_lengths(&mut bits, &meta, tables::LITLEN_SYMBOLS)?;
        let first = Huffman::from_lengths(&a)?;
        let second = if control & 8 != 0 {
            Huffman::from_lengths(&a)?
        } else {
            Huffman::from_lengths(&read_lengths(&mut bits, &meta, tables::LITLEN_SYMBOLS)?)?
        };
        let offsets = Huffman::from_lengths(&read_lengths(&mut bits, &meta, offset_count)?)?;
        (first, second, offsets)
    } else if (1..=5).contains(&selector) {
        let index = selector - 1;
        (
            Huffman::from_lengths(tables::PREDEFINED_FIRST[index])?,
            Huffman::from_lengths(tables::PREDEFINED_SECOND[index])?,
            Huffman::from_lengths(tables::PREDEFINED_OFFSET[index])?,
        )
    } else {
        return Err("invalid StuffIt method-13 control byte".into());
    };

    let mut output = Vec::with_capacity(expected.min(1 << 20));
    let mut use_first = true;
    while output.len() < expected {
        let symbol = if use_first {
            first.decode(&mut bits)?
        } else {
            second.decode(&mut bits)?
        };
        if symbol <= 0xff {
            output.push(symbol as u8);
            use_first = true;
            continue;
        }
        if symbol == EOS {
            break;
        }

        let length = if symbol <= 0x13d {
            symbol as usize - 0x100 + 3
        } else if symbol == 0x13e {
            bits.read(10)? as usize + 65
        } else if symbol == 0x13f {
            bits.read(15)? as usize + 65
        } else {
            return Err("invalid StuffIt method-13 length symbol".into());
        };
        let offset_bits = offsets.decode(&mut bits)?;
        let distance = match offset_bits {
            0 => 1usize,
            1 => 2usize,
            n if n <= 32 => (1usize << (n - 1))
                .checked_add(bits.read(n - 1)? as usize)
                .and_then(|value| value.checked_add(1))
                .ok_or_else(|| "StuffIt method-13 distance overflows".to_owned())?,
            _ => return Err("invalid StuffIt method-13 offset symbol".into()),
        };
        if distance == 0 || distance > WINDOW || distance > output.len() {
            return Err("invalid StuffIt method-13 back-reference".into());
        }
        let end = output
            .len()
            .checked_add(length)
            .ok_or_else(|| "StuffIt method-13 output size overflows".to_owned())?;
        if end > expected {
            return Err("StuffIt method-13 output exceeds declared fork size".into());
        }
        for _ in 0..length {
            output.push(output[output.len() - distance]);
        }
        use_first = false;
    }
    if output.len() != expected {
        return Err("StuffIt method-13 output does not match declared fork size".into());
    }
    Ok(output)
}

fn read_lengths(bits: &mut BitReader<'_>, meta: &Huffman, count: usize) -> Result<Vec<u8>, String> {
    let mut lengths = Vec::with_capacity(count);
    let mut previous = 0i32;
    while lengths.len() < count {
        let opcode = meta.decode(bits)?;
        let mut repeats = 0usize;
        match opcode {
            0..=30 => previous = opcode as i32 + 1,
            31 => previous = -1,
            32 => {
                previous = previous
                    .checked_add(1)
                    .ok_or_else(|| "invalid method-13 code lengths".to_owned())?;
            }
            33 => {
                previous = previous
                    .checked_sub(1)
                    .ok_or_else(|| "invalid method-13 code lengths".to_owned())?;
            }
            34 => repeats = bits.read(1)? as usize,
            35 => repeats = bits.read(3)? as usize + 2,
            36 => repeats = bits.read(6)? as usize + 10,
            _ => return Err("invalid StuffIt method-13 code-length opcode".into()),
        }
        if !(-1..=32).contains(&previous) {
            return Err("invalid StuffIt method-13 Huffman code length".into());
        }
        let value = if previous > 0 { previous as u8 } else { 0 };
        for _ in 0..=repeats {
            if lengths.len() == count {
                break;
            }
            lengths.push(value);
        }
    }
    Ok(lengths)
}
