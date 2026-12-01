//! The older `1F 1F` stream: a pointer-pair decoding tree and 16-bit little-endian words.

use std::io::{self, BufRead, Read};

use crate::{corrupt, read_header};

const MAX_TREE_ENTRIES: usize = 1024;
const MAX_TREE_DEPTH: usize = 24;

/// Decodes a `1F 1F` pack stream.
#[derive(Debug)]
pub struct OldPackReader<R> {
    input: R,
    /// Pairs of entries: an internal node holds the relative offsets of its two children,
    /// a leaf holds 0 and its byte.
    nodes: Vec<u16>,
    remaining: u64,
    word: u16,
    word_bits: u32,
    done: bool,
}

impl<R: BufRead> OldPackReader<R> {
    pub fn new(mut input: R) -> io::Result<Self> {
        let mut head = [0u8; 8];
        read_header(&mut input, &mut head)?;
        // Two little-endian 16-bit words in PDP-11 order: high word first.
        let size = (u32::from(u16::from_le_bytes([head[2], head[3]])) << 16)
            | u32::from(u16::from_le_bytes([head[4], head[5]]));
        let entries = usize::from(u16::from_le_bytes([head[6], head[7]]));
        if !(2..MAX_TREE_ENTRIES).contains(&entries) || entries % 2 != 0 {
            return Err(corrupt("bad tree size"));
        }
        let mut nodes = Vec::with_capacity(entries);
        for _ in 0..entries {
            let mut b = [0u8; 1];
            read_header(&mut input, &mut b)?;
            nodes.push(if b[0] == 0xff {
                let mut pair = [0u8; 2];
                read_header(&mut input, &mut pair)?;
                u16::from_le_bytes(pair)
            } else {
                u16::from(b[0])
            });
        }
        let mut occupied = vec![false; entries];
        let mut seen = [false; 256];
        validate(0, 0, &nodes, &mut occupied, &mut seen)?;
        if occupied.iter().any(|o| !o) {
            return Err(corrupt("invalid tree"));
        }
        Ok(Self {
            input,
            nodes,
            remaining: u64::from(size),
            word: 0,
            word_bits: 0,
            done: size == 0,
        })
    }

    fn bit(&mut self) -> io::Result<u16> {
        if self.word_bits == 0 {
            let mut w = [0u8; 2];
            self.input.read_exact(&mut w).map_err(|e| {
                if e.kind() == io::ErrorKind::UnexpectedEof {
                    corrupt("truncated")
                } else {
                    e
                }
            })?;
            self.word = u16::from_le_bytes(w);
            self.word_bits = 16;
        }
        self.word_bits -= 1;
        Ok((self.word >> self.word_bits) & 1)
    }

    fn byte(&mut self) -> io::Result<u8> {
        let mut node = 0;
        while self.nodes[node] != 0 {
            let bit = usize::from(self.bit()?);
            let offset = self.nodes[node + bit];
            node += usize::from(offset);
        }
        Ok(self.nodes[node + 1] as u8)
    }

    /// Zero padding to the end of the word, then nothing.
    fn finish(&mut self) -> io::Result<()> {
        if self.word_bits > 0 && self.word & ((1 << self.word_bits) - 1) != 0 {
            return Err(corrupt("nonzero padding"));
        }
        if !self.input.fill_buf()?.is_empty() {
            return Err(corrupt("trailing data"));
        }
        self.done = true;
        Ok(())
    }
}

/// Checks that the tree from `node` is a proper binary tree whose leaves are distinct
/// bytes, so decoding can follow it without bounds or cycle checks.
fn validate(
    node: usize,
    depth: usize,
    nodes: &[u16],
    occupied: &mut [bool],
    seen: &mut [bool; 256],
) -> io::Result<()> {
    let bad = || corrupt("invalid tree");
    if node + 1 >= nodes.len() || occupied[node] || occupied[node + 1] {
        return Err(bad());
    }
    occupied[node] = true;
    occupied[node + 1] = true;
    if nodes[node] == 0 {
        let symbol = usize::from(nodes[node + 1]);
        if depth == 0 || symbol > 255 || std::mem::replace(&mut seen[symbol], true) {
            return Err(bad());
        }
        return Ok(());
    }
    if depth >= MAX_TREE_DEPTH || nodes[node + 1] == 0 {
        return Err(bad());
    }
    // Children always lie after their parent, which rules out cycles.
    validate(
        node + usize::from(nodes[node]),
        depth + 1,
        nodes,
        occupied,
        seen,
    )?;
    validate(
        node + usize::from(nodes[node + 1]),
        depth + 1,
        nodes,
        occupied,
        seen,
    )
}

impl<R: BufRead> Read for OldPackReader<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let mut n = 0;
        while n < buf.len() && !self.done {
            if self.remaining == 0 {
                self.finish()?;
                break;
            }
            buf[n] = self.byte()?;
            n += 1;
            self.remaining -= 1;
        }
        Ok(n)
    }
}
