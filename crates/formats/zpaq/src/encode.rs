//! A test-only ZPAQ compressor: libzpaq's `Encoder` on top of the shared predictor, and
//! builders for streaming and journaling archives. Round trips through it only show
//! that encoder and decoder agree; the real-archive fixtures check compatibility.

use baler_core::io::Blob;
use baler_format_legacy::digest::Sha1;

use crate::{
    block::{Header, Input, TAG},
    model::Predictor,
};

/// libzpaq's built-in models for `compress()` levels 1-3 (min.cfg, mid.cfg, max.cfg), as
/// compiled block headers (public domain).
pub(crate) const MIN: &[u8] = &[
    26, 0, 1, 2, 0, 0, 2, 3, 16, 8, 19, 0, 0, 96, 4, 28, 59, 10, 59, 112, 25, 10, 59, 10, 59, 112,
    56, 0,
];
pub(crate) const MID: &[u8] = &[
    69, 0, 3, 3, 0, 0, 8, 3, 5, 8, 13, 0, 8, 17, 1, 8, 18, 2, 8, 18, 3, 8, 19, 4, 4, 22, 24, 7, 16,
    0, 7, 24, 255, 0, 17, 104, 74, 4, 95, 1, 59, 112, 10, 25, 59, 112, 10, 25, 59, 112, 10, 25, 59,
    112, 10, 25, 59, 112, 10, 25, 59, 10, 59, 112, 25, 69, 207, 8, 112, 56, 0,
];
pub(crate) const MAX: &[u8] = &[
    196, 0, 5, 9, 0, 0, 22, 1, 160, 3, 5, 8, 13, 1, 8, 16, 2, 8, 18, 3, 8, 19, 4, 8, 19, 5, 8, 20,
    6, 4, 22, 24, 3, 17, 8, 19, 9, 3, 13, 3, 13, 3, 13, 3, 14, 7, 16, 0, 15, 24, 255, 7, 8, 0, 16,
    10, 255, 6, 0, 15, 16, 24, 0, 9, 8, 17, 32, 255, 6, 8, 17, 18, 16, 255, 9, 16, 19, 32, 255, 6,
    0, 19, 20, 16, 0, 0, 17, 104, 74, 4, 95, 2, 59, 112, 10, 25, 59, 112, 10, 25, 59, 112, 10, 25,
    59, 112, 10, 25, 59, 112, 10, 25, 59, 10, 59, 112, 10, 25, 59, 112, 10, 25, 69, 183, 32, 239,
    64, 47, 14, 231, 91, 47, 10, 25, 60, 26, 48, 134, 151, 20, 112, 63, 9, 70, 223, 0, 39, 3, 25,
    112, 26, 52, 25, 25, 74, 10, 4, 59, 112, 25, 10, 4, 59, 112, 25, 10, 4, 59, 112, 25, 65, 143,
    212, 72, 4, 59, 112, 8, 143, 216, 8, 68, 175, 60, 60, 25, 69, 207, 9, 112, 25, 25, 25, 25, 25,
    112, 56, 0,
];
/// No model: stored data (zpaq's method 0).
pub(crate) const STORED: &[u8] = &[7, 0, 0, 0, 0, 0, 0, 0, 0];
/// A hand-written model using every component type, including CONS, CM and AVG, which
/// the libzpaq models above lack.
pub(crate) const ALL: &[u8] = &[
    0, 0, // hsize, patched by `header`
    4, 0, 0, 0, 9, // hh hm ph pm n
    1, 200, // 0 CONS
    2, 10, 20, // 1 CM
    5, 0, 1, 128, // 2 AVG
    3, 8, // 3 ICM
    4, 12, 14, // 4 MATCH
    7, 8, 0, 5, 24, 255, // 5 MIX
    6, 4, 5, 3, 16, 255, // 6 MIX2
    9, 8, 6, 32, 255, // 7 SSE
    8, 10, 7, // 8 ISSE
    0, // end of COMP
    80, 7, 0, 207, 8, 130, 95, 3, 112, 95, 4, 112, 60, 95, 8, 112, 66, 55, 0, 207, 8, 95, 1, 112,
    95, 7, 114, 56, 0,
];
/// A postprocessor that XORs each byte with 0x55 (ph = pm = 0).
pub(crate) const XOR_PCOMP: &[u8] = &[239, 255, 39, 3, 199, 85, 57, 56];

/// A block header with its size field filled in.
pub(crate) fn header(config: &[u8]) -> Vec<u8> {
    let mut h = config.to_vec();
    let size = u16::try_from(h.len() - 2).unwrap();
    h[..2].copy_from_slice(&size.to_le_bytes());
    h
}

/// libzpaq's `Encoder`.
struct Encoder {
    out: Vec<u8>,
    pred: Predictor,
    low: u32,
    high: u32,
    buf: Vec<u8>,
}

impl Encoder {
    fn new(header: &Header) -> Self {
        let pred = Predictor::new(header);
        let low = u32::from(pred.is_modeled());
        Self {
            out: Vec::new(),
            pred,
            low,
            high: u32::MAX,
            buf: Vec::new(),
        }
    }

    fn encode(&mut self, y: u32, p: u32) {
        let mid = self.low + ((u64::from(self.high - self.low) * u64::from(p)) >> 16) as u32;
        if y == 1 {
            self.high = mid;
        } else {
            self.low = mid + 1;
        }
        while (self.high ^ self.low) < 0x0100_0000 {
            self.out.push((self.high >> 24) as u8);
            self.high = (self.high << 8) | 255;
            self.low <<= 8;
            self.low += u32::from(self.low == 0);
        }
    }

    fn compress(&mut self, c: Option<u8>) {
        if self.pred.is_modeled() {
            let Some(c) = c else {
                self.encode(1, 0);
                return;
            };
            self.encode(0, 0);
            for i in (0..8).rev() {
                let p = self.pred.predict() * 2 + 1;
                let y = u32::from(c >> i & 1);
                self.encode(y, p);
                self.pred.update(y).unwrap();
            }
        } else {
            if !self.buf.is_empty() && (c.is_none() || self.buf.len() == 1 << 16) {
                let n = u32::try_from(self.buf.len()).unwrap();
                self.out.extend_from_slice(&n.to_be_bytes());
                self.out.append(&mut self.buf);
            }
            if let Some(c) = c {
                self.buf.push(c);
            }
        }
    }
}

/// Applies the inverse of a postprocessor before encoding.
pub(crate) type Transform = fn(&[u8]) -> Vec<u8>;

/// One segment to write: name, comment, the bytes to encode (already transformed for the
/// postprocessor) and the original bytes, whose SHA-1 is stored if `sha1` is set.
pub(crate) struct Seg<'a> {
    pub name: &'a str,
    pub comment: &'a str,
    pub coded: &'a [u8],
    pub plain: &'a [u8],
    pub sha1: bool,
}

/// Writes one block (with the locator tag if `tag`).
pub(crate) fn block(
    out: &mut Vec<u8>,
    config: &[u8],
    pcomp: Option<&[u8]>,
    segs: &[Seg<'_>],
    tag: bool,
) {
    let hdr = header(config);
    let level = if hdr[6] == 0 { 2 } else { 1 };
    let mut level_hdr = vec![b'z', b'P', b'Q', level, 1];
    level_hdr.extend_from_slice(&hdr);
    let parse = Blob::from_vec(level_hdr[3..].to_vec()).reader();
    let header = Header::read(&mut Input::new(&parse, 0).unwrap()).unwrap();
    if tag {
        out.extend_from_slice(&TAG);
    }
    out.extend_from_slice(&level_hdr);
    let mut enc = Encoder::new(&header);
    for (k, s) in segs.iter().enumerate() {
        out.push(1);
        out.extend_from_slice(s.name.as_bytes());
        out.push(0);
        out.extend_from_slice(s.comment.as_bytes());
        out.extend_from_slice(&[0, 0]);
        if k == 0 {
            match pcomp {
                Some(code) => {
                    enc.compress(Some(1));
                    let n = u16::try_from(code.len()).unwrap();
                    for &b in n.to_le_bytes().iter().chain(code) {
                        enc.compress(Some(b));
                    }
                }
                None => enc.compress(Some(0)),
            }
        }
        for &b in s.coded {
            enc.compress(Some(b));
        }
        enc.compress(None);
        out.append(&mut enc.out);
        out.extend_from_slice(&[0, 0, 0, 0]);
        if s.sha1 {
            let mut h = Sha1::default();
            h.update(s.plain);
            out.push(253);
            out.extend_from_slice(&h.finish());
        } else {
            out.push(254);
        }
    }
    out.push(255);
}

/// One plain segment block helper.
pub(crate) fn simple_block(
    out: &mut Vec<u8>,
    config: &[u8],
    name: &str,
    comment: &str,
    data: &[u8],
) {
    block(
        out,
        config,
        None,
        &[Seg {
            name,
            comment,
            coded: data,
            plain: data,
            sha1: true,
        }],
        true,
    );
}

/// A file in a journaling version: `None` contents deletes it.
pub(crate) struct File<'a> {
    pub name: &'a str,
    pub data: Option<&'a [u8]>,
    /// Stored attribute bytes (`u` + mode, `w` + attributes) or empty.
    pub attr: &'a [u8],
    pub date: u64,
}

/// Builds journaling archives the way zpaq 7 lays them out: per version a transaction
/// header (c), data blocks (d), fragment tables (h) and an index (i).
#[derive(Default)]
pub(crate) struct Journal {
    pub out: Vec<u8>,
    /// SHA-1 and size of each fragment so far (ID = index + 1).
    frags: Vec<([u8; 20], usize)>,
}

fn sha1(data: &[u8]) -> [u8; 20] {
    let mut h = Sha1::default();
    h.update(data);
    h.finish()
}

impl Journal {
    /// Appends a version. Contents are split into fragments of at most `frag` bytes,
    /// deduplicated against earlier fragments, and stored `per_block` fragments per data
    /// block compressed with `config` (and `pcomp`, given as (code, transform)).
    pub(crate) fn version(
        &mut self,
        date: u64,
        files: &[File<'_>],
        config: &[u8],
        pcomp: Option<(&[u8], Transform)>,
        frag: usize,
        per_block: usize,
    ) {
        let mut index = Vec::new();
        let mut new: Vec<Vec<u8>> = Vec::new();
        let first_new = self.frags.len() + 1;
        for f in files {
            index.extend_from_slice(&if f.data.is_some() { f.date } else { 0 }.to_le_bytes());
            index.extend_from_slice(f.name.as_bytes());
            index.push(0);
            let Some(content) = f.data else { continue };
            index.extend_from_slice(&u32::try_from(f.attr.len()).unwrap().to_le_bytes());
            index.extend_from_slice(f.attr);
            let mut ids = Vec::new();
            for piece in content.chunks(frag.max(1)) {
                let sum = sha1(piece);
                let known = self
                    .frags
                    .iter()
                    .position(|(s, n)| *s == sum && *n == piece.len());
                let id = if let Some(i) = known {
                    i + 1
                } else {
                    self.frags.push((sum, piece.len()));
                    new.push(piece.to_vec());
                    self.frags.len()
                };
                ids.push(u32::try_from(id).unwrap());
            }
            index.extend_from_slice(&u32::try_from(ids.len()).unwrap().to_le_bytes());
            for id in ids {
                index.extend_from_slice(&id.to_le_bytes());
            }
        }
        // Data blocks and their fragment tables.
        let mut dblocks = Vec::new();
        let mut tables = Vec::new();
        for (b, group) in new.chunks(per_block.max(1)).enumerate() {
            let first = first_new + b * per_block.max(1);
            let mut plain: Vec<u8> = group.concat();
            for g in group {
                plain.extend_from_slice(&u32::try_from(g.len()).unwrap().to_le_bytes());
            }
            plain.extend_from_slice(&0u32.to_le_bytes());
            plain.extend_from_slice(&u32::try_from(group.len()).unwrap().to_le_bytes());
            let coded = pcomp.map_or_else(|| plain.clone(), |(_, t)| t(&plain));
            let start = dblocks.len();
            block(
                &mut dblocks,
                config,
                pcomp.map(|(code, _)| code),
                &[Seg {
                    name: &format!("jDC{date:014}d{first:010}"),
                    comment: &format!("{} jDC\x01", plain.len()),
                    coded: &coded,
                    plain: &plain,
                    sha1: false,
                }],
                true,
            );
            let mut h = u32::try_from(dblocks.len() - start)
                .unwrap()
                .to_le_bytes()
                .to_vec();
            for (k, g) in group.iter().enumerate() {
                h.extend_from_slice(&self.frags[first - 1 + k].0);
                h.extend_from_slice(&u32::try_from(g.len()).unwrap().to_le_bytes());
            }
            tables.push((first, h));
        }
        let jmp = dblocks.len() as u64;
        simple_block(
            &mut self.out,
            STORED,
            &format!("jDC{date:014}c{:010}", self.frags.len() + 1),
            "8 jDC\x01",
            &jmp.to_le_bytes(),
        );
        self.out.extend_from_slice(&dblocks);
        for (first, h) in tables {
            simple_block(
                &mut self.out,
                STORED,
                &format!("jDC{date:014}h{first:010}"),
                &format!("{} jDC\x01", h.len()),
                &h,
            );
        }
        // The index goes through the XOR postprocessor, as zpaq's goes through LZ77.
        let coded: Vec<u8> = index.iter().map(|b| b ^ 0x55).collect();
        block(
            &mut self.out,
            STORED,
            Some(XOR_PCOMP),
            &[Seg {
                name: &format!("jDC{date:014}i{:010}", 1),
                comment: &format!("{} jDC\x01", index.len()),
                coded: &coded,
                plain: &index,
                sha1: true,
            }],
            true,
        );
    }
}
