//! A small LZX compressor and CAB writer for tests: verbatim, aligned-offset and
//! uncompressed blocks, the E8 call translation, per-frame realignment and CFDATA
//! records. It follows the bitstream as Microsoft's decoders and libmspack's `lzxd.c`
//! read it (consulted for behaviour only; this is our own code), so cabextract can
//! cross-check what it writes. It favours exercising every decoder path over ratio:
//! greedy matching, repeat offsets, pretree codes 17/18/19, odd-length uncompressed
//! blocks and blocks that span frames.

#![allow(
    dead_code,
    unreachable_pub,
    clippy::cast_possible_wrap,
    clippy::cast_lossless,
    clippy::many_single_char_names,
    clippy::struct_field_names,
    clippy::too_many_lines
)]

use std::{cmp::Reverse, collections::BinaryHeap};

pub const FRAME: usize = 32_768;
const NUM_CHARS: usize = 256;
const MIN_MATCH: usize = 2;
const MAX_MATCH: usize = 257;
const NUM_LENGTHS: usize = 249;
const POSITION_SLOTS: [usize; 7] = [30, 32, 34, 36, 38, 42, 50];
const EXTRA_BITS: [u8; 50] = [
    0, 0, 0, 0, 1, 1, 2, 2, 3, 3, 4, 4, 5, 5, 6, 6, 7, 7, 8, 8, 9, 9, 10, 10, 11, 11, 12, 12, 13,
    13, 14, 14, 15, 15, 16, 16, 17, 17, 17, 17, 17, 17, 17, 17, 17, 17, 17, 17, 17, 17,
];

fn position_base(slot: usize) -> u32 {
    (0..slot).map(|s| 1u32 << EXTRA_BITS[s]).sum()
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    Verbatim,
    Aligned,
    Uncompressed,
}

/// One block of the plan: its kind and uncompressed length.
#[derive(Debug, Clone, Copy)]
pub struct Block {
    pub kind: Kind,
    pub len: usize,
}

#[derive(Debug, Clone, Copy)]
enum Token {
    Lit(u8),
    Match { len: usize, dist: usize },
}

/// One 32-KiB output frame: its compressed bytes and uncompressed length.
#[derive(Debug, Clone)]
pub struct Frame {
    pub packed: Vec<u8>,
    pub size: usize,
}

#[derive(Debug, Default)]
pub struct Stream {
    pub frames: Vec<Frame>,
    /// Bit offset (mod 16) at which each uncompressed block header ended.
    pub uncompressed_header_end_mod16: Vec<u32>,
}

struct Writer {
    frames: Vec<Frame>,
    cur: Vec<u8>,
    acc: u64,
    nbits: u32,
    pos: usize,
    frame_start: usize,
    total: usize,
}

impl Writer {
    fn bits(&mut self, value: u32, n: u32) {
        if n > 16 {
            self.bits(value >> 16, n - 16);
            self.bits(value & 0xffff, 16);
            return;
        }
        debug_assert!(n == 32 || value < (1 << n));
        self.acc = (self.acc << n) | u64::from(value);
        self.nbits += n;
        while self.nbits >= 16 {
            let word = (self.acc >> (self.nbits - 16)) as u16;
            self.cur.extend_from_slice(&word.to_le_bytes());
            self.nbits -= 16;
            self.acc &= (1 << self.nbits) - 1;
        }
    }

    fn align(&mut self) {
        if self.nbits > 0 {
            self.bits(0, 16 - self.nbits);
        }
    }

    fn raw(&mut self, b: u8) {
        assert_eq!(self.nbits, 0);
        self.cur.push(b);
    }

    /// Records `n` more output bytes; closes the frame at a 32-KiB boundary or the end.
    fn advance(&mut self, n: usize) {
        self.pos += n;
        assert!(
            self.pos - self.frame_start <= FRAME,
            "token crosses a frame"
        );
        if self.pos - self.frame_start == FRAME || self.pos == self.total {
            self.align();
            self.frames.push(Frame {
                packed: std::mem::take(&mut self.cur),
                size: self.pos - self.frame_start,
            });
            self.frame_start = self.pos;
        }
    }
}

/// The encoder side of the E8 call translation, frame by frame.
pub fn e8_encode(data: &mut [u8], filesize: u32) {
    let filesize = i64::from(filesize);
    for (f, frame) in data.chunks_mut(FRAME).enumerate() {
        let start = (f * FRAME) as i64;
        if start >= 0x4000_0000 || frame.len() <= 10 {
            continue;
        }
        let mut i = 0;
        while i < frame.len() - 10 {
            if frame[i] != 0xe8 {
                i += 1;
                continue;
            }
            let curpos = start + i as i64;
            let rel = i64::from(i32::from_le_bytes(frame[i + 1..i + 5].try_into().unwrap()));
            if rel >= -curpos && rel < filesize {
                let abs = if rel < filesize - curpos {
                    rel + curpos
                } else {
                    rel - filesize
                };
                frame[i + 1..i + 5].copy_from_slice(&(abs as i32).to_le_bytes());
            }
            i += 5;
        }
    }
}

/// Greedy LZ77 parse of `data[start..end]` with matches inside one frame.
fn tokenize(data: &[u8], start: usize, end: usize, window: usize, reps: [usize; 3]) -> Vec<Token> {
    const HASH: usize = 1 << 15;
    let hash = |p: usize| -> usize {
        let v = u32::from(data[p]) | u32::from(data[p + 1]) << 8 | u32::from(data[p + 2]) << 16;
        (v.wrapping_mul(2_654_435_761) >> 17) as usize & (HASH - 1)
    };
    let mut head = vec![usize::MAX; HASH];
    let mut prev = vec![usize::MAX; end - start];
    let lo = start.saturating_sub(window.min(1 << 16));
    let mut chain_prev = std::collections::HashMap::new();
    for p in lo..start {
        if p + 3 <= data.len() {
            let h = hash(p);
            chain_prev.insert(p, head[h]);
            head[h] = p;
        }
    }
    let link =
        |p: usize, prev: &Vec<usize>, chain_prev: &std::collections::HashMap<usize, usize>| {
            if p >= start {
                prev[p - start]
            } else {
                chain_prev.get(&p).copied().unwrap_or(usize::MAX)
            }
        };
    let mut reps = reps;
    let mut out = Vec::new();
    let mut p = start;
    while p < end {
        let frame_end = (p / FRAME + 1) * FRAME;
        let limit = end.min(frame_end).min(p + MAX_MATCH) - p;
        let match_len = |src: usize| {
            (0..limit)
                .take_while(|&k| data[src + k] == data[p + k])
                .count()
        };
        let mut best = (0, 0);
        for &d in &reps {
            if d <= p && d > 0 && d <= window {
                let l = match_len(p - d);
                if l > best.0 {
                    best = (l, d);
                }
            }
        }
        if p + 3 <= end && limit >= 3 {
            let mut cand = head[hash(p)];
            let mut steps = 0;
            while cand != usize::MAX && steps < 24 && p - cand <= window - 3 {
                let l = match_len(cand);
                if l > best.0 + 1 {
                    best = (l, p - cand);
                }
                cand = link(cand, &prev, &chain_prev);
                steps += 1;
            }
        }
        let n = if best.0 >= 3 || (best.0 == 2 && reps.contains(&best.1)) {
            out.push(Token::Match {
                len: best.0,
                dist: best.1,
            });
            if let Some(i) = reps.iter().position(|&r| r == best.1) {
                reps.swap(0, i);
            } else {
                reps = [best.1, reps[0], reps[1]];
            }
            best.0
        } else {
            out.push(Token::Lit(data[p]));
            1
        };
        for q in p..p + n {
            if q + 3 <= data.len() {
                let h = hash(q);
                prev[q - start] = head[h];
                head[h] = q;
            }
        }
        p += n;
    }
    out
}

/// Length-limited Huffman code lengths (frequencies halved until the limit holds); a
/// lone used symbol gets a partner so that every non-empty code is complete.
pub fn code_lengths(freqs: &[u32], limit: u8) -> Vec<u8> {
    let mut f: Vec<u64> = freqs.iter().map(|&x| u64::from(x)).collect();
    let used: Vec<usize> = (0..f.len()).filter(|&i| f[i] > 0).collect();
    let mut lens = vec![0u8; f.len()];
    match used.len() {
        0 => return lens,
        1 => {
            lens[used[0]] = 1;
            lens[usize::from(used[0] == 0)] = 1;
            return lens;
        }
        _ => {}
    }
    loop {
        let mut heap = BinaryHeap::new();
        let mut parent = vec![usize::MAX; f.len() * 2];
        let mut next = f.len();
        for &i in &used {
            heap.push(Reverse((f[i], i)));
        }
        while heap.len() > 1 {
            let Reverse((a, i)) = heap.pop().unwrap();
            let Reverse((b, j)) = heap.pop().unwrap();
            parent[i] = next;
            parent[j] = next;
            heap.push(Reverse((a + b, next)));
            next += 1;
        }
        let mut max = 0;
        for &i in &used {
            let mut d = 0u8;
            let mut n = i;
            while parent[n] != usize::MAX {
                n = parent[n];
                d += 1;
            }
            lens[i] = d;
            max = max.max(d);
        }
        if max <= limit {
            return lens;
        }
        for &i in &used {
            f[i] = (f[i] >> 1) | 1;
        }
    }
}

fn canonical(lens: &[u8]) -> Vec<u32> {
    let mut codes = vec![0u32; lens.len()];
    let mut code = 0u32;
    for len in 1..=16u8 {
        for (sym, &l) in lens.iter().enumerate() {
            if l == len {
                codes[sym] = code;
                code += 1;
            }
        }
        code <<= 1;
    }
    codes
}

struct Code {
    lens: Vec<u8>,
    codes: Vec<u32>,
}

impl Code {
    fn new(lens: Vec<u8>) -> Self {
        let codes = canonical(&lens);
        Self { lens, codes }
    }
    fn put(&self, w: &mut Writer, sym: usize) {
        assert!(self.lens[sym] > 0, "symbol {sym} has no code");
        w.bits(self.codes[sym], u32::from(self.lens[sym]));
    }
}

/// Writes `new[range]` as pretree-coded deltas against `prev[range]`.
fn write_lengths(w: &mut Writer, prev: &[u8], new: &[u8]) {
    // (pretree symbol, extra bits, extra width, follow-up pretree symbol)
    let mut items: Vec<(usize, u32, u32, Option<usize>)> = Vec::new();
    let delta = |p: u8, n: u8| usize::from((p + 17 - n) % 17);
    let mut i = 0;
    while i < new.len() {
        let run = new[i..].iter().take_while(|&&x| x == new[i]).count();
        if new[i] == 0 && run >= 20 {
            let n = run.min(51);
            items.push((18, (n - 20) as u32, 5, None));
            i += n;
        } else if new[i] == 0 && run >= 4 {
            let n = run.min(19);
            items.push((17, (n - 4) as u32, 4, None));
            i += n;
        } else if run >= 4 {
            // Code 19: one value for the whole run, from the first symbol's previous
            // length. Deliberately used even when the previous lengths differ.
            let n = run.min(5);
            items.push((19, (n - 4) as u32, 1, Some(delta(prev[i], new[i]))));
            i += n;
        } else {
            items.push((delta(prev[i], new[i]), 0, 0, None));
            i += 1;
        }
    }
    let mut freqs = [0u32; 20];
    for &(s, _, _, z) in &items {
        freqs[s] += 1;
        if let Some(z) = z {
            freqs[z] += 1;
        }
    }
    let pre = Code::new(code_lengths(&freqs, 15));
    for &l in &pre.lens {
        w.bits(u32::from(l), 4);
    }
    for (s, extra, width, z) in items {
        pre.put(w, s);
        if width > 0 {
            w.bits(extra, width);
        }
        if let Some(z) = z {
            pre.put(w, z);
        }
    }
}

struct Sym {
    main: usize,
    len_sym: Option<usize>,
    /// Verbatim footer bits (value, width).
    footer: (u32, u32),
    aligned: Option<usize>,
    bytes: usize,
}

/// Compresses `data` (already E8-translated if `e8` is set) following `plan`.
pub fn compress(data: &[u8], window_bits: u8, e8: Option<u32>, plan: &[Block]) -> Stream {
    let window = 1usize << window_bits;
    let slots = POSITION_SLOTS[usize::from(window_bits - 15)];
    let main_size = NUM_CHARS + slots * 8;
    assert_eq!(plan.iter().map(|b| b.len).sum::<usize>(), data.len());
    let mut w = Writer {
        frames: Vec::new(),
        cur: Vec::new(),
        acc: 0,
        nbits: 0,
        pos: 0,
        frame_start: 0,
        total: data.len(),
    };
    let mut stream = Stream::default();
    match e8 {
        Some(size) => {
            w.bits(1, 1);
            w.bits(size >> 16, 16);
            w.bits(size & 0xffff, 16);
        }
        None => w.bits(0, 1),
    }
    let mut reps = [1usize; 3];
    let mut main_prev = vec![0u8; main_size];
    let mut len_prev = vec![0u8; NUM_LENGTHS];
    let mut start = 0;
    for block in plan {
        let end = start + block.len;
        w.bits(block.kind as u32 + 1, 3);
        w.bits((block.len >> 8) as u32, 16);
        w.bits((block.len & 0xff) as u32, 8);
        if block.kind == Kind::Uncompressed {
            stream.uncompressed_header_end_mod16.push(w.nbits);
            // 1-16 padding bits: a header that ends on a word boundary is followed by
            // a whole zero word.
            if w.nbits == 0 {
                w.bits(0, 16);
            } else {
                w.align();
            }
            for r in reps {
                for b in (r as u32).to_le_bytes() {
                    w.raw(b);
                }
            }
            for &b in &data[start..end] {
                w.raw(b);
                w.advance(1);
            }
            if block.len % 2 == 1 {
                if w.pos == w.total {
                    w.frames.last_mut().unwrap().packed.push(0);
                } else {
                    w.raw(0);
                }
            }
            start = end;
            continue;
        }
        let aligned = block.kind == Kind::Aligned;
        let tokens = tokenize(data, start, end, window, reps);
        let mut syms = Vec::with_capacity(tokens.len());
        for t in tokens {
            match t {
                Token::Lit(b) => syms.push(Sym {
                    main: usize::from(b),
                    len_sym: None,
                    footer: (0, 0),
                    aligned: None,
                    bytes: 1,
                }),
                Token::Match { len, dist } => {
                    let (slot, footer) = if let Some(i) = reps.iter().position(|&r| r == dist) {
                        reps.swap(0, i);
                        (i, 0)
                    } else {
                        reps = [dist, reps[0], reps[1]];
                        let formatted = dist as u32 + 2;
                        let slot = (3..slots)
                            .rev()
                            .find(|&s| position_base(s) <= formatted)
                            .unwrap();
                        (slot, formatted - position_base(slot))
                    };
                    let header = (len - MIN_MATCH).min(7);
                    let extra = u32::from(EXTRA_BITS[slot]);
                    let (footer, aligned_sym) = if slot < 3 {
                        ((0, 0), None)
                    } else if aligned && extra >= 3 {
                        ((footer >> 3, extra - 3), Some((footer & 7) as usize))
                    } else {
                        ((footer, extra), None)
                    };
                    syms.push(Sym {
                        main: NUM_CHARS + slot * 8 + header,
                        len_sym: (header == 7).then(|| len - MIN_MATCH - 7),
                        footer,
                        aligned: aligned_sym,
                        bytes: len,
                    });
                }
            }
        }
        let mut main_f = vec![0u32; main_size];
        let mut len_f = vec![0u32; NUM_LENGTHS];
        let mut al_f = [0u32; 8];
        for s in &syms {
            main_f[s.main] += 1;
            if let Some(l) = s.len_sym {
                len_f[l] += 1;
            }
            if let Some(a) = s.aligned {
                al_f[a] += 1;
            }
        }
        if aligned {
            // Every aligned length is written; keep the code complete.
            let al = Code::new(code_lengths(&al_f.map(|x| x + 1), 7));
            for &l in &al.lens {
                w.bits(u32::from(l), 3);
            }
            write_trees(
                &mut w,
                &mut main_prev,
                &mut len_prev,
                &main_f,
                &len_f,
                &syms,
                Some(&al),
            );
        } else {
            write_trees(
                &mut w,
                &mut main_prev,
                &mut len_prev,
                &main_f,
                &len_f,
                &syms,
                None,
            );
        }
        start = end;
    }
    w.align();
    assert!(w.cur.is_empty(), "every frame is closed");
    stream.frames = w.frames;
    stream
}

fn write_trees(
    w: &mut Writer,
    main_prev: &mut [u8],
    len_prev: &mut [u8],
    main_f: &[u32],
    len_f: &[u32],
    syms: &[Sym],
    al: Option<&Code>,
) {
    let main = Code::new(code_lengths(main_f, 16));
    let len = Code::new(code_lengths(len_f, 16));
    write_lengths(w, &main_prev[..NUM_CHARS], &main.lens[..NUM_CHARS]);
    write_lengths(w, &main_prev[NUM_CHARS..], &main.lens[NUM_CHARS..]);
    write_lengths(w, len_prev, &len.lens);
    main_prev.copy_from_slice(&main.lens);
    len_prev.copy_from_slice(&len.lens);
    for s in syms {
        main.put(w, s.main);
        if let Some(l) = s.len_sym {
            len.put(w, l);
        }
        if s.footer.1 > 0 {
            w.bits(s.footer.0, s.footer.1);
        }
        if let Some(a) = s.aligned {
            al.unwrap().put(w, a);
        }
        w.advance(s.bytes);
    }
}

/// A single-folder cabinet holding `files` (concatenated in order) as `frames`.
pub fn cabinet(files: &[(&str, &[u8])], type_compress: u16, frames: &[Frame]) -> Vec<u8> {
    let names: usize = files.iter().map(|(n, _)| 16 + n.len() + 1).sum();
    let coff_files = 36 + 8;
    let data_start = coff_files + names;
    let total = data_start + frames.iter().map(|f| 8 + f.packed.len()).sum::<usize>();
    let mut out = Vec::with_capacity(total);
    out.extend_from_slice(b"MSCF");
    out.extend_from_slice(&0u32.to_le_bytes());
    out.extend_from_slice(&(total as u32).to_le_bytes());
    out.extend_from_slice(&0u32.to_le_bytes());
    out.extend_from_slice(&(coff_files as u32).to_le_bytes());
    out.extend_from_slice(&0u32.to_le_bytes());
    out.extend_from_slice(&[3, 1]);
    out.extend_from_slice(&1u16.to_le_bytes());
    out.extend_from_slice(&(files.len() as u16).to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes()); // flags
    out.extend_from_slice(&0x1234u16.to_le_bytes()); // set id
    out.extend_from_slice(&0u16.to_le_bytes()); // cabinet number
    out.extend_from_slice(&(data_start as u32).to_le_bytes());
    out.extend_from_slice(&(frames.len() as u16).to_le_bytes());
    out.extend_from_slice(&type_compress.to_le_bytes());
    let mut offset = 0u32;
    for (name, data) in files {
        out.extend_from_slice(&(data.len() as u32).to_le_bytes());
        out.extend_from_slice(&offset.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes()); // folder
        out.extend_from_slice(&0x5b2cu16.to_le_bytes()); // 2025-09-12
        out.extend_from_slice(&0x6000u16.to_le_bytes()); // 12:00:00
        out.extend_from_slice(&0x20u16.to_le_bytes()); // archive
        out.extend_from_slice(name.as_bytes());
        out.push(0);
        offset += data.len() as u32;
    }
    for f in frames {
        let mut head = Vec::new();
        head.extend_from_slice(&(f.packed.len() as u16).to_le_bytes());
        head.extend_from_slice(&(f.size as u16).to_le_bytes());
        let sum = checksum(&head, checksum(&f.packed, 0));
        out.extend_from_slice(&sum.to_le_bytes());
        out.extend_from_slice(&head);
        out.extend_from_slice(&f.packed);
    }
    assert_eq!(out.len(), total);
    out
}

/// The CFDATA checksum (MS-CAB 2.4.1).
pub fn checksum(data: &[u8], seed: u32) -> u32 {
    let mut sum = seed;
    let (words, rest) = data.as_chunks::<4>();
    for w in words {
        sum ^= u32::from_le_bytes(*w);
    }
    let mut tail = 0u32;
    for &b in rest {
        tail = (tail << 8) | u32::from(b);
    }
    sum ^ tail
}

/// Deterministic test data: text, incompressible noise and x86-like code with E8
/// calls, in segments whose statistics differ (so trees change between blocks).
pub fn sample(len: usize, seed: u64) -> Vec<u8> {
    let mut x = seed | 1;
    let mut rnd = move || {
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        x
    };
    let words = [
        "the", "cabinet", "frame", "window", "of", "and", "verbatim", "aligned", "tree", "decoder",
        "a", "match", "to", "offset", "length", "in", "stream", "block", "huffman",
    ];
    let mut out = Vec::with_capacity(len);
    let mut segment = 0;
    while out.len() < len {
        let seg_len = 7_000 + (rnd() % 20_000) as usize;
        match segment % 4 {
            0 => {
                let target = out.len() + seg_len;
                while out.len() < target {
                    out.extend_from_slice(words[(rnd() % words.len() as u64) as usize].as_bytes());
                    out.push(if rnd() % 9 == 0 { b'\n' } else { b' ' });
                }
            }
            1 => {
                for _ in 0..seg_len {
                    out.push(rnd() as u8);
                }
            }
            2 => {
                // "Code": E8 calls to nearby targets, some out of range, and filler.
                for _ in 0..seg_len / 8 {
                    if rnd() % 3 == 0 {
                        out.push(0xe8);
                        let rel = (rnd() % 200_000) as i32 - 100_000;
                        out.extend_from_slice(&rel.to_le_bytes());
                    } else {
                        out.extend_from_slice(&[0x55, 0x48, 0x89, 0xe5]);
                    }
                    out.extend_from_slice(&[0x90, (rnd() % 4) as u8, 0xc3]);
                }
            }
            _ => {
                // A long-distance repeat of earlier data.
                if out.len() > 4096 {
                    let from = (rnd() as usize) % (out.len() - 2048);
                    let n = 2048.min(out.len() - from);
                    let copy = out[from..from + n].to_vec();
                    out.extend_from_slice(&copy);
                }
            }
        }
        segment += 1;
    }
    out.truncate(len);
    out
}
