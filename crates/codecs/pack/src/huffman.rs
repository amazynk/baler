//! The `1F 1E` stream: canonical Huffman over bytes plus an end-of-file code.

use std::io::{self, BufRead, Read};

use crate::{corrupt, read_header};

const MAX_CODE_LENGTH: usize = 24;

/// The code book, numbered the way `pack` builds its one-sided tree: at every depth the
/// internal nodes take the lowest code values and the leaves the rest; the end-of-file
/// leaf is the last one at the deepest level.
#[derive(Debug)]
struct Tree {
    max_len: usize,
    /// First leaf code at each depth.
    first: [u32; MAX_CODE_LENGTH + 1],
    /// Leaves at each depth.
    leaves: [u32; MAX_CODE_LENGTH + 1],
    /// Index in `symbols` of the first leaf at each depth.
    base: [u32; MAX_CODE_LENGTH + 1],
    symbols: Vec<u8>,
}

impl Tree {
    fn read(input: &mut impl Read) -> io::Result<(u32, Tree)> {
        let mut head = [0u8; 7];
        read_header(input, &mut head)?;
        let size = u32::from_be_bytes(head[2..6].try_into().expect("4 bytes"));
        let max_len = usize::from(head[6]);
        if max_len == 0 || max_len > MAX_CODE_LENGTH {
            return Err(corrupt("bad code length"));
        }
        let mut counts = [0u8; MAX_CODE_LENGTH];
        read_header(input, &mut counts[..max_len])?;
        let mut leaves = [0u32; MAX_CODE_LENGTH + 1];
        for len in 1..=max_len {
            leaves[len] = u32::from(counts[len - 1]);
        }
        // The deepest count is stored two short: one for the last transmitted literal and
        // one for the implicit end-of-file leaf.
        leaves[max_len] += 2;
        let total: u32 = leaves.iter().sum();
        if total > 257 {
            return Err(corrupt("too many symbols"));
        }
        // A complete prefix code uses up every slot.
        let mut slots = 1u64;
        for &count in &leaves[1..=max_len] {
            slots *= 2;
            if u64::from(count) > slots {
                return Err(corrupt("invalid tree"));
            }
            slots -= u64::from(count);
        }
        if slots != 0 {
            return Err(corrupt("invalid tree"));
        }
        let mut symbols = vec![0u8; total as usize - 1];
        read_header(input, &mut symbols)?;
        let mut seen = [false; 256];
        for &s in &symbols {
            if std::mem::replace(&mut seen[usize::from(s)], true) {
                return Err(corrupt("repeated symbol"));
            }
        }
        let mut first = [0u32; MAX_CODE_LENGTH + 1];
        let mut internal = 0u32;
        for len in (1..=max_len).rev() {
            internal >>= 1;
            first[len] = internal;
            if len > 1 {
                internal += leaves[len];
            }
        }
        let mut base = [0u32; MAX_CODE_LENGTH + 1];
        let mut prior = 0;
        for len in 1..=max_len {
            base[len] = prior;
            prior += leaves[len];
        }
        Ok((
            size,
            Tree {
                max_len,
                first,
                leaves,
                base,
                symbols,
            },
        ))
    }
}

/// Decodes a `1F 1E` pack stream.
#[derive(Debug)]
pub struct PackReader<R> {
    input: R,
    tree: Tree,
    remaining: u64,
    acc: u64,
    acc_bits: u32,
    eof: bool,
    done: bool,
}

impl<R: BufRead> PackReader<R> {
    pub fn new(mut input: R) -> io::Result<Self> {
        let (size, tree) = Tree::read(&mut input)?;
        Ok(Self {
            input,
            tree,
            remaining: u64::from(size),
            acc: 0,
            acc_bits: 0,
            eof: false,
            done: false,
        })
    }

    /// Tops the accumulator up (MSB first) to at least 32 bits where the input allows.
    fn fill(&mut self) -> io::Result<()> {
        while self.acc_bits <= 56 && !self.eof {
            let buf = self.input.fill_buf()?;
            if buf.is_empty() {
                self.eof = true;
                break;
            }
            let take = ((64 - self.acc_bits) / 8).min(buf.len() as u32) as usize;
            for &b in &buf[..take] {
                self.acc |= u64::from(b) << (56 - self.acc_bits);
                self.acc_bits += 8;
            }
            self.input.consume(take);
        }
        Ok(())
    }

    /// The next symbol, or `None` for the end-of-file code.
    fn symbol(&mut self) -> io::Result<Option<u8>> {
        if self.acc_bits < MAX_CODE_LENGTH as u32 {
            self.fill()?;
        }
        let Self {
            tree: t,
            acc,
            acc_bits,
            ..
        } = self;
        let mut code = 0u32;
        for len in 1..=t.max_len {
            if len as u32 > *acc_bits {
                return Err(corrupt("truncated"));
            }
            code = (code << 1) | ((*acc >> (64 - len)) & 1) as u32;
            let offset = code.wrapping_sub(t.first[len]);
            if code >= t.first[len] && offset < t.leaves[len] {
                *acc <<= len;
                *acc_bits -= len as u32;
                let index = t.base[len] + offset;
                return Ok(t.symbols.get(index as usize).copied());
            }
        }
        Err(corrupt("invalid code"))
    }

    /// After the end-of-file code: zero padding to the byte, then nothing.
    fn finish(&mut self) -> io::Result<()> {
        let pad = self.acc_bits % 8;
        if pad > 0 && self.acc >> (64 - pad) != 0 {
            return Err(corrupt("nonzero padding"));
        }
        self.fill()?;
        if self.acc_bits > pad || !self.input.fill_buf()?.is_empty() {
            return Err(corrupt("trailing data"));
        }
        self.done = true;
        Ok(())
    }
}

impl<R: BufRead> Read for PackReader<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let mut n = 0;
        while n < buf.len() && !self.done {
            match self.symbol()? {
                Some(_) if self.remaining == 0 => return Err(corrupt("missing end code")),
                Some(b) => {
                    buf[n] = b;
                    n += 1;
                    self.remaining -= 1;
                }
                None if self.remaining != 0 => return Err(corrupt("ends early")),
                None => self.finish()?,
            }
        }
        Ok(n)
    }
}
