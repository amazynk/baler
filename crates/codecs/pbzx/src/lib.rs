//! Apple's block-compressed container, as Apple Archive (`.aar`), OTA updates and installer
//! `Payload` files use it: `pbz` and a letter for the algorithm, the block size, then
//! blocks of (decoded size, stored size, data), each compressed on its own; a block whose
//! stored size equals its decoded size is kept as is. Decoded: `e` LZFSE, `x` LZMA (xz
//! streams), `z` zlib (or bare deflate) and `4` LZ4 (Apple's `bv41` frames). LZBITMAP (`b`)
//! and LZRAVEN (`m`) are Apple's own and refused by name. Read-only.

use std::io::{self, BufRead, Read};

use baler_core::{Codec, EncodeOptions, Encoder, Error, Format, Result};

const NAME: &str = "pbzx";
/// The largest block accepted (Apple writes 1 to 16 MiB).
const MAX_BLOCK: u64 = 256 << 20;

fn corrupt(what: impl std::fmt::Display) -> io::Error {
    Error::corrupt(NAME, what).into()
}

#[derive(Debug, Clone, Copy, Default)]
pub struct Pbzx;

impl Codec for Pbzx {
    fn format(&self) -> Format {
        Format::Pbzx
    }

    fn decoder<'a>(
        &self,
        input: Box<dyn BufRead + Send + 'a>,
    ) -> Result<Box<dyn Read + Send + 'a>> {
        Ok(Box::new(PbzxReader::new(input)?))
    }

    fn encoder<'a>(
        &self,
        _output: Box<dyn Encoder + 'a>,
        _opts: &EncodeOptions,
    ) -> Result<Box<dyn Encoder + 'a>> {
        Err(Error::Unsupported("writing pbzx".into()))
    }

    fn can_encode(&self) -> bool {
        false
    }
}

/// Decodes the blocks one after another.
pub struct PbzxReader<R> {
    input: R,
    algorithm: u8,
    block: Vec<u8>,
    pos: usize,
    done: bool,
}

impl<R> std::fmt::Debug for PbzxReader<R> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PbzxReader").finish_non_exhaustive()
    }
}

/// Reads exactly `buf.len()` bytes, or none at a clean end.
fn read_or_end(r: &mut impl Read, buf: &mut [u8]) -> io::Result<bool> {
    let mut got = 0;
    while got < buf.len() {
        match r.read(&mut buf[got..])? {
            0 if got == 0 => return Ok(false),
            0 => return Err(corrupt("truncated block header")),
            n => got += n,
        }
    }
    Ok(true)
}

impl<R: Read> PbzxReader<R> {
    pub fn new(mut input: R) -> Result<Self> {
        let mut head = [0u8; 12];
        input
            .read_exact(&mut head)
            .map_err(|_| Error::corrupt(NAME, "truncated header"))?;
        if &head[..3] != b"pbz" {
            return Err(Error::corrupt(NAME, "no pbz header"));
        }
        let algorithm = head[3];
        match algorithm {
            b'e' | b'x' | b'z' | b'4' => {}
            b'b' => {
                return Err(Error::Unsupported(
                    "LZBITMAP compression (Apple's own)".into(),
                ));
            }
            b'm' => {
                return Err(Error::Unsupported(
                    "LZRAVEN compression (Apple's own)".into(),
                ));
            }
            a => {
                return Err(Error::Unsupported(format!(
                    "pbz compression `{}`",
                    char::from(a).escape_default()
                )));
            }
        }
        Ok(Self {
            input,
            algorithm,
            block: Vec::new(),
            pos: 0,
            done: false,
        })
    }

    /// Decodes the next block into `block`; false at the end.
    fn next_block(&mut self) -> io::Result<bool> {
        let mut h = [0u8; 16];
        if !read_or_end(&mut self.input, &mut h)? {
            return Ok(false);
        }
        let size = u64::from_be_bytes(h[..8].try_into().expect("8 bytes"));
        let stored = u64::from_be_bytes(h[8..].try_into().expect("8 bytes"));
        if size > MAX_BLOCK || stored > MAX_BLOCK {
            return Err(corrupt("block too large"));
        }
        let mut data = vec![0u8; stored as usize];
        self.input
            .read_exact(&mut data)
            .map_err(|_| corrupt("truncated block"))?;
        self.block = if stored == size {
            data
        } else {
            decode(self.algorithm, &data, size as usize)?
        };
        self.pos = 0;
        Ok(true)
    }
}

/// Decodes one block that must yield `size` bytes.
fn decode(algorithm: u8, data: &[u8], size: usize) -> io::Result<Vec<u8>> {
    let mut out = Vec::with_capacity(size);
    let read = |mut r: Box<dyn Read + '_>, out: &mut Vec<u8>| -> io::Result<()> {
        r.by_ref().take(size as u64 + 1).read_to_end(out)?;
        Ok(())
    };
    match algorithm {
        b'e' => read(baler_codec_lzfse::Lzfse.decoder(Box::new(data))?, &mut out)?,
        b'x' => read(baler_codec_xz::Xz.decoder(Box::new(data))?, &mut out)?,
        b'z' => {
            let zlib = data.len() >= 2
                && data[0] & 0x0f == 8
                && (u16::from(data[0]) << 8 | u16::from(data[1])) % 31 == 0;
            if zlib {
                read(Box::new(flate2::read::ZlibDecoder::new(data)), &mut out)?;
            } else {
                read(Box::new(flate2::read::DeflateDecoder::new(data)), &mut out)?;
            }
        }
        b'4' => out = lz4_frames(data, size)?,
        _ => return Err(corrupt("unknown algorithm")),
    }
    if out.len() != size {
        return Err(corrupt("a block decodes to the wrong size"));
    }
    Ok(out)
}

/// Apple's LZ4 framing: `bv41` blocks (decoded and stored sizes, then a raw LZ4 block),
/// `bv4-` stored blocks, ended by `bv4$`. Apple's encoder cuts a block into frames of
/// 64 KiB and lets each refer back into the frames before it, so they are decoded as one
/// run of data.
fn lz4_frames(mut data: &[u8], size: usize) -> io::Result<Vec<u8>> {
    let mut out = Vec::with_capacity(size);
    loop {
        let magic = data
            .get(..4)
            .ok_or_else(|| corrupt("truncated LZ4 frame"))?;
        let le = |b: &[u8]| u32::from_le_bytes(b.try_into().expect("4 bytes")) as usize;
        match magic {
            b"bv4$" => return Ok(out),
            b"bv41" => {
                let h = data
                    .get(4..12)
                    .ok_or_else(|| corrupt("truncated LZ4 frame"))?;
                let (n, stored) = (le(&h[..4]), le(&h[4..]));
                let body = data
                    .get(12..12 + stored)
                    .ok_or_else(|| corrupt("truncated LZ4 frame"))?;
                if out.len() + n > size {
                    return Err(corrupt("LZ4 frames decode too large"));
                }
                let start = out.len();
                out.resize(start + n, 0);
                let (before, frame) = out.split_at_mut(start);
                let got = lz4_flex::block::decompress_into_with_dict(body, frame, before)
                    .map_err(|e| corrupt(format!("LZ4: {e}")))?;
                if got != n {
                    return Err(corrupt("an LZ4 frame decodes short"));
                }
                data = &data[12 + stored..];
            }
            b"bv4-" => {
                let n = le(data
                    .get(4..8)
                    .ok_or_else(|| corrupt("truncated LZ4 frame"))?);
                let body = data
                    .get(8..8 + n)
                    .ok_or_else(|| corrupt("truncated LZ4 frame"))?;
                if out.len() + n > size {
                    return Err(corrupt("LZ4 frames decode too large"));
                }
                out.extend_from_slice(body);
                data = &data[8 + n..];
            }
            _ => return Err(corrupt("bad LZ4 frame")),
        }
    }
}

impl<R: Read> Read for PbzxReader<R> {
    fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
        while self.pos == self.block.len() {
            if self.done || !self.next_block()? {
                self.done = true;
                return Ok(0);
            }
        }
        let n = out.len().min(self.block.len() - self.pos);
        out[..n].copy_from_slice(&self.block[self.pos..self.pos + n]);
        self.pos += n;
        Ok(n)
    }
}

#[cfg(test)]
mod tests {
    use std::io::{Read, Write};

    use super::PbzxReader;

    fn container(algorithm: u8, blocks: &[(&[u8], Vec<u8>)]) -> Vec<u8> {
        let mut out = b"pbz".to_vec();
        out.push(algorithm);
        out.extend_from_slice(&(1u64 << 20).to_be_bytes());
        for (plain, stored) in blocks {
            out.extend_from_slice(&(plain.len() as u64).to_be_bytes());
            out.extend_from_slice(&(stored.len() as u64).to_be_bytes());
            out.extend_from_slice(stored);
        }
        out
    }

    fn zlib(data: &[u8]) -> Vec<u8> {
        let mut e = flate2::write::ZlibEncoder::new(Vec::new(), flate2::Compression::default());
        e.write_all(data).unwrap();
        e.finish().unwrap()
    }

    fn lz4(data: &[u8]) -> Vec<u8> {
        let block = lz4_flex::block::compress(data);
        let mut out = b"bv41".to_vec();
        out.extend_from_slice(&(data.len() as u32).to_le_bytes());
        out.extend_from_slice(&(block.len() as u32).to_le_bytes());
        out.extend_from_slice(&block);
        out.extend_from_slice(b"bv4$");
        out
    }

    /// A frame may copy from the frames before it (here: a stored one), not from before
    /// the block.
    #[test]
    fn lz4_frames_refer_back() {
        let mut frames = b"bv4-".to_vec();
        frames.extend_from_slice(&8u32.to_le_bytes());
        frames.extend_from_slice(b"abcdefgh");
        // No literals, a match of 8 bytes at distance 8; then 5 literals.
        let block = [&[0x04, 8, 0, 0x50][..], b"12345"].concat();
        frames.extend_from_slice(b"bv41");
        frames.extend_from_slice(&13u32.to_le_bytes());
        frames.extend_from_slice(&(block.len() as u32).to_le_bytes());
        frames.extend_from_slice(&block);
        frames.extend_from_slice(b"bv4$");
        assert_eq!(
            super::lz4_frames(&frames, 21).unwrap(),
            b"abcdefghabcdefgh12345"
        );
        // The same frame first has nothing to copy from.
        let alone = &frames[16..];
        assert!(super::lz4_frames(alone, 13).is_err());
    }

    #[test]
    fn decodes_blocks() {
        let a = b"hello hello hello hello hello hello".repeat(40);
        let b = b"stored as is".to_vec();
        for (alg, enc) in [(b'z', zlib as fn(&[u8]) -> Vec<u8>), (b'4', lz4)] {
            let raw = container(alg, &[(&a, enc(&a)), (&b, b.clone())]);
            let mut out = Vec::new();
            PbzxReader::new(&raw[..])
                .unwrap()
                .read_to_end(&mut out)
                .unwrap();
            assert_eq!(out, [a.clone(), b.clone()].concat());
            // A block cut short fails.
            assert!(
                PbzxReader::new(&raw[..raw.len() - 3])
                    .unwrap()
                    .read_to_end(&mut Vec::new())
                    .is_err()
            );
        }
        assert!(PbzxReader::new(&b"pbzm\0\0\0\0\0\x40\0\0"[..]).is_err());
    }
}
