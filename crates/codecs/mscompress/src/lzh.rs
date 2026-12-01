//! KWAJ method 3, "LZ+Huffman": LZSS over a 4 KiB window (initially spaces) whose tokens
//! are coded with five canonical Huffman tables sent up front.
//!
//! The format, as libmspack's `kwajd.c` documents it (LGPL-2.1, Stuart Caie; the decoder
//! here is baler's own, written from that description):
//!
//! * Bits are read MSB first. Six 4-bit "encoding types" come first (only five are used),
//!   then the code lengths of the five tables, each in the way its type says:
//!   MATCHLEN1 (16 symbols), MATCHLEN2 (16), LITLEN (32), OFFSET (64), LITERAL (256).
//!   * type 0: every length is the same (4, 5, 6 or 8 bits for 16, 32, 64, 256 symbols);
//!   * type 1: a 4-bit first length, then per symbol `0` = same as the previous, `10` =
//!     previous plus one, `11` + 4 bits = that length;
//!   * type 2: a 4-bit first length, then per symbol 2 bits: 0..2 = previous - 1 + value,
//!     3 + 4 bits = that length;
//!   * type 3: every length as 4 bits.
//! * Tokens: a match length symbol (MATCHLEN2 right after a literal run that was not a
//!   full 32 long, else MATCHLEN1). Non-zero `n` is a match of `n + 2` bytes at distance
//!   `OFFSET-symbol << 6 | 6 raw bits` back in the window. Zero is a literal run: a LITLEN
//!   symbol `k`, then `k + 1` LITERAL symbols.
//! * There is no end marker: the data ends where a token would need bits past the end of
//!   the input; anything after it (the zero padding of the last byte) is ignored.

use std::io::{self, BufRead, Read};

use crate::corrupt;

const WINDOW: usize = 4096;
const MASK: usize = WINDOW - 1;
const MAX_BITS: usize = 16;

/// A canonical Huffman code (codes assigned in order of length, then symbol).
struct Table {
    /// Codes per length.
    count: [u16; MAX_BITS + 1],
    /// Symbols in code order.
    symbols: Vec<u16>,
}

impl Table {
    fn new(lens: &[u8]) -> io::Result<Self> {
        let mut count = [0u16; MAX_BITS + 1];
        for &l in lens {
            if usize::from(l) > MAX_BITS {
                return Err(bad_table());
            }
            count[usize::from(l)] += 1;
        }
        count[0] = 0;
        let used: u16 = count.iter().sum();
        if used > 0 {
            // Every real KWAJ table is complete; libmspack rejects the others too.
            let mut left: i32 = 1;
            for &c in &count[1..] {
                left = left * 2 - i32::from(c);
                if left < 0 {
                    return Err(bad_table());
                }
            }
            if left != 0 {
                return Err(bad_table());
            }
        }
        let mut symbols = Vec::with_capacity(usize::from(used));
        for len in 1..=MAX_BITS {
            for (sym, &l) in lens.iter().enumerate() {
                if usize::from(l) == len {
                    symbols.push(sym as u16);
                }
            }
        }
        Ok(Self { count, symbols })
    }
}

fn bad_table() -> io::Error {
    corrupt("KWAJ", "bad Huffman table")
}

/// Reads bits MSB first; past the end of input it supplies zero bits and remembers that it
/// did, so a token that needed them is recognised as the end of the data.
struct Bits<R> {
    input: R,
    buf: u32,
    have: u32,
    /// Zero bits supplied past the end of input and not yet consumed... or consumed.
    fake: u32,
    eof: bool,
}

impl<R: BufRead> Bits<R> {
    fn refill(&mut self) -> io::Result<()> {
        while self.have <= 24 {
            let byte = if self.eof {
                None
            } else {
                let data = self.input.fill_buf()?;
                if let Some(&b) = data.first() {
                    self.input.consume(1);
                    Some(b)
                } else {
                    self.eof = true;
                    None
                }
            };
            let b = byte.unwrap_or_else(|| {
                self.fake += 8;
                0
            });
            self.buf |= u32::from(b) << (24 - self.have);
            self.have += 8;
        }
        Ok(())
    }

    fn bits(&mut self, n: u32) -> io::Result<u32> {
        debug_assert!((1..=16).contains(&n));
        if self.have < n {
            self.refill()?;
        }
        let v = self.buf >> (32 - n);
        self.buf <<= n;
        self.have -= n;
        Ok(v)
    }

    /// Whether any of the zero bits past the end of input have been consumed.
    fn overrun(&self) -> bool {
        self.fake > self.have
    }

    fn symbol(&mut self, t: &Table) -> io::Result<u16> {
        if t.symbols.is_empty() {
            return Err(corrupt("KWAJ", "symbol from an empty Huffman table"));
        }
        let (mut code, mut first, mut index) = (0i32, 0i32, 0i32);
        for len in 1..=MAX_BITS {
            code |= i32::from(self.bits(1)? != 0);
            let count = i32::from(t.count[len]);
            if code - first < count {
                return Ok(t.symbols[(index + code - first) as usize]);
            }
            index += count;
            first = (first + count) << 1;
            code <<= 1;
        }
        // Unreachable for a complete table.
        Err(bad_table())
    }
}

/// What the decoder is in the middle of.
#[derive(Clone, Copy)]
enum Pending {
    None,
    Match { distance: usize, left: usize },
    Literals { left: usize },
}

/// Decodes a KWAJ method 3 payload.
pub(crate) struct LzhReader<R> {
    bits: Bits<R>,
    tables: Option<[Table; 5]>,
    window: Box<[u8; WINDOW]>,
    pos: usize,
    lit_run: bool,
    pending: Pending,
    done: bool,
}

const MATCHLEN1: usize = 0;
const MATCHLEN2: usize = 1;
const LITLEN: usize = 2;
const OFFSET: usize = 3;
const LITERAL: usize = 4;
const SYMBOLS: [usize; 5] = [16, 16, 32, 64, 256];

impl<R: BufRead> LzhReader<R> {
    pub(crate) fn new(input: R) -> Self {
        Self {
            bits: Bits {
                input,
                buf: 0,
                have: 0,
                fake: 0,
                eof: false,
            },
            tables: None,
            window: Box::new([b' '; WINDOW]),
            pos: 0,
            lit_run: false,
            pending: Pending::None,
            done: false,
        }
    }

    /// Reads one 4-bit-or-less header field; the header must not run past the input.
    fn header_bits(&mut self, n: u32) -> io::Result<u32> {
        let v = self.bits.bits(n)?;
        if self.bits.overrun() {
            return Err(corrupt("KWAJ", "truncated LZ+Huffman tables"));
        }
        Ok(v)
    }

    fn read_tables(&mut self) -> io::Result<[Table; 5]> {
        let mut types = [0u32; 6];
        for t in &mut types {
            *t = self.header_bits(4)?;
        }
        let mut tables = Vec::with_capacity(5);
        for (i, &n) in SYMBOLS.iter().enumerate() {
            let mut lens = vec![0u8; n];
            match types[i] {
                0 => {
                    let l = match n {
                        16 => 4,
                        32 => 5,
                        64 => 6,
                        _ => 8,
                    };
                    lens.fill(l);
                }
                1 => {
                    let mut c = self.header_bits(4)?;
                    lens[0] = c as u8;
                    for l in &mut lens[1..] {
                        if self.header_bits(1)? == 1 {
                            if self.header_bits(1)? == 0 {
                                c += 1;
                            } else {
                                c = self.header_bits(4)?;
                            }
                        }
                        *l = len_byte(c)?;
                    }
                }
                2 => {
                    let mut c = self.header_bits(4)?;
                    lens[0] = c as u8;
                    for l in &mut lens[1..] {
                        let sel = self.header_bits(2)?;
                        c = if sel == 3 {
                            self.header_bits(4)?
                        } else {
                            (c + sel).checked_sub(1).ok_or_else(bad_table)?
                        };
                        *l = len_byte(c)?;
                    }
                }
                3 => {
                    for l in &mut lens {
                        *l = self.header_bits(4)? as u8;
                    }
                }
                _ => return Err(corrupt("KWAJ", "unknown Huffman table encoding")),
            }
            tables.push(Table::new(&lens)?);
        }
        Ok(tables.try_into().ok().expect("five tables"))
    }

    /// Decodes the next token into `pending`; false at the end of the data.
    fn token(&mut self) -> io::Result<bool> {
        let tables = self.tables.as_ref().expect("tables read");
        let bits = &mut self.bits;
        let len = bits.symbol(&tables[if self.lit_run { MATCHLEN2 } else { MATCHLEN1 }])?;
        if bits.overrun() {
            return Ok(false);
        }
        if len > 0 {
            let high = usize::from(bits.symbol(&tables[OFFSET])?);
            let low = bits.bits(6)? as usize;
            if bits.overrun() {
                return Ok(false);
            }
            self.lit_run = false;
            self.pending = Pending::Match {
                distance: high << 6 | low,
                left: usize::from(len) + 2,
            };
        } else {
            let run = bits.symbol(&tables[LITLEN])?;
            if bits.overrun() {
                return Ok(false);
            }
            let run = usize::from(run) + 1;
            self.lit_run = run != 32;
            self.pending = Pending::Literals { left: run };
        }
        Ok(true)
    }
}

fn len_byte(c: u32) -> io::Result<u8> {
    u8::try_from(c)
        .ok()
        .filter(|&c| usize::from(c) <= MAX_BITS)
        .ok_or_else(bad_table)
}

impl<R: BufRead> Read for LzhReader<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if self.tables.is_none() {
            self.tables = Some(self.read_tables()?);
        }
        let mut n = 0;
        while n < buf.len() && !self.done {
            match self.pending {
                Pending::None => {
                    if !self.token()? {
                        self.done = true;
                    }
                }
                Pending::Match { distance, left } => {
                    let take = left.min(buf.len() - n);
                    for out in &mut buf[n..n + take] {
                        let b = self.window[(self.pos + WINDOW - distance) & MASK];
                        self.window[self.pos] = b;
                        *out = b;
                        self.pos = (self.pos + 1) & MASK;
                    }
                    n += take;
                    self.pending = if take == left {
                        Pending::None
                    } else {
                        Pending::Match {
                            distance,
                            left: left - take,
                        }
                    };
                }
                Pending::Literals { left } => {
                    let tables = self.tables.as_ref().expect("tables read");
                    let b = self.bits.symbol(&tables[LITERAL])? as u8;
                    if self.bits.overrun() {
                        self.done = true;
                        break;
                    }
                    self.window[self.pos] = b;
                    self.pos = (self.pos + 1) & MASK;
                    buf[n] = b;
                    n += 1;
                    self.pending = if left == 1 {
                        Pending::None
                    } else {
                        Pending::Literals { left: left - 1 }
                    };
                }
            }
        }
        Ok(n)
    }
}
