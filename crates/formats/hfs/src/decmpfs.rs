//! decmpfs transparent compression, shared by HFS+ and APFS: the `com.apple.decmpfs`
//! attribute's header, data inline after it or in 64 KiB blocks in the resource fork, each
//! compressed with zlib, LZVN or LZFSE (or stored). Layout per afsctool and 7-Zip's
//! `HfsHandler`.

use std::io::{self, Read};

use baler_codec_lzfse::LzfseReader;
use baler_core::{Codec, Error, Result};
use baler_format_volume::{ReadAt, Run, be32, le32, le64, read_runs_at};

const NAME: &str = "decmpfs";
/// Decompressed size of one decmpfs block.
const CHUNK: usize = 64 << 10;
/// The attribute's magic, `fpmc` read little-endian.
const MAGIC: u32 = 0x636d_7066;

fn bad(what: impl std::fmt::Display) -> Error {
    Error::corrupt(NAME, what)
}

/// A decmpfs-compressed file: how, and where its compressed data lives.
#[derive(Debug, Clone)]
pub struct Decmpfs {
    kind: u32,
    /// Inline data (after the 16-byte header).
    inline: Vec<u8>,
    /// The resource fork, for kinds that keep their data there.
    rsrc: Vec<Run>,
    rsrc_len: u64,
}

/// The decmpfs header of `attr`: `(compression type, uncompressed size)`.
pub fn header(attr: &[u8]) -> Result<(u32, u64)> {
    if attr.len() < 16 || le32(attr, 0) != MAGIC {
        return Err(bad("bad decmpfs header"));
    }
    let kind = le32(attr, 4);
    if !matches!(kind, 1 | 3 | 4 | 7 | 8 | 9 | 10 | 11 | 12) {
        return Err(Error::Unsupported(format!(
            "decmpfs compression type {kind}"
        )));
    }
    Ok((kind, le64(attr, 8)))
}

/// Whether compression type `kind` keeps its data in the resource fork.
#[must_use]
pub fn in_resource_fork(kind: u32) -> bool {
    matches!(kind, 4 | 8 | 10 | 12)
}

impl Decmpfs {
    /// A compressed file from its attribute and (for resource-fork kinds) the fork's runs
    /// and length. Returns it with the uncompressed size.
    pub fn new(attr: &[u8], rsrc: Vec<Run>, rsrc_len: u64) -> Result<(Self, u64)> {
        let (kind, size) = header(attr)?;
        let (rsrc, rsrc_len) = if in_resource_fork(kind) {
            (rsrc, rsrc_len)
        } else {
            (Vec::new(), 0)
        };
        Ok((
            Self {
                kind,
                inline: attr[16..].to_vec(),
                rsrc,
                rsrc_len,
            },
            size,
        ))
    }

    /// The compression method, for display.
    #[must_use]
    pub fn method(&self) -> &'static str {
        match self.kind {
            3 | 4 => "zlib",
            7 | 8 => "LZVN",
            11 | 12 => "LZFSE",
            _ => "Stored",
        }
    }

    /// Streams the `size` decompressed bytes; the resource fork is read from `vol`.
    pub fn reader<'a>(&'a self, vol: &'a dyn ReadAt, size: u64) -> impl Read + Send + 'a {
        Decompressing {
            vol,
            c: self,
            offsets: None,
            next: 0,
            buf: Vec::new(),
            pos: 0,
            left: size,
        }
    }
}

/// Streams a decmpfs-compressed file, one 64 KiB block at a time.
struct Decompressing<'a> {
    vol: &'a dyn ReadAt,
    c: &'a Decmpfs,
    /// Block `(offset, length)` within the resource fork's data, once read.
    offsets: Option<Vec<(u64, u64)>>,
    next: usize,
    buf: Vec<u8>,
    pos: usize,
    left: u64,
}

impl Decompressing<'_> {
    fn rsrc_bytes(&self, offset: u64, len: u64) -> Result<Vec<u8>> {
        if len > 2 * CHUNK as u64 || offset.saturating_add(len) > self.c.rsrc_len {
            return Err(bad("compressed block out of range"));
        }
        let mut b = vec![0u8; len as usize];
        read_runs_at(self.vol, &self.c.rsrc, offset, &mut b, NAME)?;
        Ok(b)
    }

    /// The block table of a resource-fork kind.
    fn table(&self) -> Result<Vec<(u64, u64)>> {
        let blocks = usize::try_from(self.left.div_ceil(CHUNK as u64)).unwrap_or(usize::MAX);
        if blocks > 1 << 20 {
            return Err(bad("too many compressed blocks"));
        }
        if self.c.kind == 4 {
            // Resource-fork layout: header, then (at 0x100) a size, a count and
            // `(offset, length)` pairs relative to 0x104.
            let head = self.rsrc_bytes(0, 16)?;
            let data = u64::from(be32(&head, 0));
            let count_at = data + 4;
            let count = le32(&self.rsrc_bytes(count_at, 4)?, 0) as usize;
            if count > blocks + 1 {
                return Err(bad("bad compressed block count"));
            }
            let raw = self.rsrc_bytes(count_at + 4, count as u64 * 8)?;
            return Ok((0..count)
                .map(|i| {
                    (
                        count_at + u64::from(le32(&raw, i * 8)),
                        u64::from(le32(&raw, i * 8 + 4)),
                    )
                })
                .collect());
        }
        // LZVN, LZFSE and stored: `blocks + 1` offsets.
        let raw = self.rsrc_bytes(0, (blocks as u64 + 1) * 4)?;
        Ok((0..blocks)
            .map(|i| {
                let (a, b) = (
                    u64::from(le32(&raw, i * 4)),
                    u64::from(le32(&raw, i * 4 + 4)),
                );
                (a, b.saturating_sub(a))
            })
            .collect())
    }

    fn fill(&mut self) -> Result<()> {
        let inline = !in_resource_fork(self.c.kind);
        let raw = if inline {
            if self.next > 0 {
                return Err(bad("inline data is shorter than the file"));
            }
            self.c.inline.clone()
        } else {
            if self.offsets.is_none() {
                self.offsets = Some(self.table()?);
            }
            let &(off, len) = self
                .offsets
                .as_ref()
                .expect("set")
                .get(self.next)
                .ok_or_else(|| bad("file is longer than its compressed blocks"))?;
            self.rsrc_bytes(off, len)?
        };
        self.next += 1;
        let want = if inline {
            // Inline data is one block, at most 64 KiB in practice; refuse bombs.
            usize::try_from(self.left)
                .ok()
                .filter(|&n| n <= 1 << 26)
                .ok_or_else(|| bad("inline data claims too large a file"))?
        } else {
            (self.left as usize).min(CHUNK)
        };
        self.buf = decode(self.c.kind, &raw, want)?;
        self.pos = 0;
        if self.buf.len() < want {
            return Err(bad("compressed block decodes short"));
        }
        Ok(())
    }
}

/// Decodes one decmpfs block of `cap` bytes.
fn decode(kind: u32, raw: &[u8], cap: usize) -> Result<Vec<u8>> {
    let take = |r: &mut dyn Read| -> Result<Vec<u8>> {
        let mut out = Vec::new();
        r.take(cap as u64).read_to_end(&mut out)?;
        Ok(out)
    };
    match kind {
        1 | 9 | 10 => Ok(raw[..raw.len().min(cap)].to_vec()),
        3 | 4 => {
            // A first byte with low nibble 0xF marks a stored block.
            if raw.first().is_some_and(|b| b & 0x0f == 0x0f) {
                return Ok(raw[1..].iter().copied().take(cap).collect());
            }
            take(&mut *baler_codec_zlib::Zlib.decoder(Box::new(raw))?)
        }
        7 | 8 => {
            if raw.first() == Some(&0x06) {
                return Ok(raw[1..].iter().copied().take(cap).collect());
            }
            // Raw LZVN: frame it as an LZFSE `bvxn` block.
            let mut framed = Vec::with_capacity(raw.len() + 16);
            framed.extend_from_slice(b"bvxn");
            framed.extend_from_slice(&(cap as u32).to_le_bytes());
            framed.extend_from_slice(&(raw.len() as u32).to_le_bytes());
            framed.extend_from_slice(raw);
            framed.extend_from_slice(b"bvx$");
            take(&mut LzfseReader::new(&framed[..]))
        }
        11 | 12 => {
            if raw.first() == Some(&0x06) {
                return Ok(raw[1..].iter().copied().take(cap).collect());
            }
            take(&mut LzfseReader::new(raw))
        }
        _ => Err(Error::Unsupported(format!(
            "decmpfs compression type {kind}"
        ))),
    }
}

impl Read for Decompressing<'_> {
    fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
        if self.left == 0 || out.is_empty() {
            return Ok(0);
        }
        if self.pos == self.buf.len() {
            self.fill()?;
        }
        let n = out
            .len()
            .min(self.buf.len() - self.pos)
            .min(usize::try_from(self.left).unwrap_or(usize::MAX));
        out[..n].copy_from_slice(&self.buf[self.pos..self.pos + n]);
        self.pos += n;
        self.left -= n as u64;
        Ok(n)
    }
}
