//! Decoding one stored sector (or a single-unit file) into its plain bytes.

use std::io::Read;

use baler_codec_deflate::inflate::{Inflater, Status};
use baler_core::{Error, Result};

use crate::{NAME, adpcm, explode, huffman};

pub(crate) const HUFFMAN: u8 = 0x01;
pub(crate) const ZLIB: u8 = 0x02;
pub(crate) const PKWARE: u8 = 0x08;
pub(crate) const BZIP2: u8 = 0x10;
pub(crate) const LZMA: u8 = 0x12;
pub(crate) const SPARSE: u8 = 0x20;
pub(crate) const ADPCM_MONO: u8 = 0x40;
pub(crate) const ADPCM_STEREO: u8 = 0x80;

/// The decompressions a mask byte calls for, in the order they are undone.
const ORDER: [(u8, &str); 7] = [
    (BZIP2, "BZip2"),
    (PKWARE, "PKWARE"),
    (ZLIB, "zlib"),
    (HUFFMAN, "Huffman"),
    (ADPCM_STEREO, "ADPCM"),
    (ADPCM_MONO, "ADPCM"),
    (SPARSE, "Sparse"),
];

fn bad(what: impl std::fmt::Display) -> Error {
    Error::corrupt(NAME, what)
}

/// A display name for a compression mask byte.
#[must_use]
pub(crate) fn mask_name(mask: u8) -> String {
    if mask == LZMA {
        return "LZMA".into();
    }
    if mask & !ORDER.iter().fold(0, |m, (bit, _)| m | bit) != 0 {
        return format!("Method {mask:#04x}");
    }
    let names: Vec<&str> = ORDER
        .iter()
        .filter(|(bit, _)| mask & bit != 0)
        .map(|(_, name)| *name)
        .collect();
    if names.is_empty() {
        "Stored".into()
    } else {
        names.join("+")
    }
}

/// Decodes data that starts with a compression mask byte into exactly `size` bytes.
pub(crate) fn masked(raw: &[u8], size: usize) -> Result<Vec<u8>> {
    let Some((&mask, data)) = raw.split_first() else {
        return Err(bad("empty compressed sector"));
    };
    let out = if mask == LZMA {
        lzma(data, size)?
    } else {
        if mask & !ORDER.iter().fold(0, |m, (bit, _)| m | bit) != 0 {
            return Err(Error::Unsupported(format!(
                "MPQ compression mask {mask:#04x}"
            )));
        }
        let mut cur: Option<Vec<u8>> = None;
        for (bit, _) in ORDER {
            if mask & bit == 0 {
                continue;
            }
            let input = cur.as_deref().unwrap_or(data);
            cur = Some(match bit {
                BZIP2 => bzip2(input, size)?,
                PKWARE => explode::explode(input, size).map_err(bad)?,
                ZLIB => zlib(input, size)?,
                HUFFMAN => huffman::decompress(input, size)?,
                ADPCM_STEREO => adpcm::decompress(input, size, 2),
                ADPCM_MONO => adpcm::decompress(input, size, 1),
                _ => sparse(input, size)?,
            });
        }
        cur.unwrap_or_else(|| data.to_vec())
    };
    if out.len() != size {
        return Err(bad("sector does not decode to its declared size"));
    }
    Ok(out)
}

pub(crate) fn adler32(data: &[u8], start: u32) -> u32 {
    let (mut a, mut b) = (start & 0xffff, start >> 16);
    for chunk in data.chunks(5552) {
        for &x in chunk {
            a += u32::from(x);
            b += a;
        }
        a %= 65_521;
        b %= 65_521;
    }
    (b << 16) | a
}

fn zlib(input: &[u8], limit: usize) -> Result<Vec<u8>> {
    if input.len() < 6
        || input[0] & 0x0f != 8
        || input[0] >> 4 > 7
        || input[1] & 0x20 != 0
        || (u16::from(input[0]) << 8 | u16::from(input[1])) % 31 != 0
    {
        return Err(bad("bad zlib header"));
    }
    let body = &input[2..];
    let mut inf = Inflater::<u8>::new(limit.min(1 << 20));
    let mut bitpos = 0;
    loop {
        match inf.inflate(body, &mut bitpos, true).map_err(bad)? {
            Status::Done => break,
            Status::OutputFull => {
                if inf.output().len() > limit {
                    return Err(bad("zlib data decodes past its declared size"));
                }
                inf.grow((inf.output().len()).clamp(1 << 16, 16 << 20));
            }
            Status::BlockEnd => {}
            Status::NeedInput => return Err(bad("zlib stream is truncated")),
        }
    }
    let out = inf.output();
    if out.len() > limit {
        return Err(bad("zlib data decodes past its declared size"));
    }
    let end = bitpos.div_ceil(8);
    let trailer = body
        .get(end..end + 4)
        .ok_or_else(|| bad("zlib stream lacks its checksum"))?;
    if u32::from_be_bytes([trailer[0], trailer[1], trailer[2], trailer[3]]) != adler32(out, 1) {
        return Err(bad("zlib checksum mismatch"));
    }
    Ok(out.to_vec())
}

fn read_limited(mut r: impl Read, limit: usize, what: &str) -> Result<Vec<u8>> {
    let mut out = Vec::with_capacity(limit.min(1 << 16));
    (&mut r)
        .take(limit as u64 + 1)
        .read_to_end(&mut out)
        .map_err(|e| bad(format!("{what}: {e}")))?;
    if out.len() > limit {
        return Err(bad(format!("{what} data decodes past its declared size")));
    }
    Ok(out)
}

fn bzip2(input: &[u8], limit: usize) -> Result<Vec<u8>> {
    read_limited(bzip2::read::BzDecoder::new(input), limit, "bzip2")
}

/// `StormLib`'s layout: a filter byte (0), the 5 LZMA property bytes, the 64-bit size and
/// the raw LZMA stream.
fn lzma(input: &[u8], size: usize) -> Result<Vec<u8>> {
    if input.len() < 14 {
        return Err(bad("LZMA sector is truncated"));
    }
    if input[0] != 0 {
        return Err(Error::Unsupported(format!(
            "MPQ LZMA filter {:#04x}",
            input[0]
        )));
    }
    let props = input[1];
    let dict = u32::from_le_bytes([input[2], input[3], input[4], input[5]]);
    // No match reaches further back than the output, so a smaller dictionary suffices.
    let dict = dict.min(u32::try_from(size).unwrap_or(u32::MAX).max(4096));
    let reader =
        lzma_rust2::LzmaReader::new_with_props(&input[14..], size as u64, props, dict, None)
            .map_err(|e| bad(format!("LZMA: {e}")))?;
    read_limited(reader, size, "LZMA")
}

fn sparse(input: &[u8], limit: usize) -> Result<Vec<u8>> {
    let Some((head, mut rest)) = input.split_first_chunk::<4>() else {
        return Err(bad("sparse stream is truncated"));
    };
    let size = u32::from_be_bytes(*head) as usize;
    if size > limit {
        return Err(bad("sparse data decodes past its declared size"));
    }
    let mut out = Vec::with_capacity(size.min(1 << 20));
    while let Some((&b, tail)) = rest.split_first() {
        rest = tail;
        let room = size - out.len();
        if b & 0x80 != 0 {
            let n = usize::from(b & 0x7f) + 1;
            let chunk = rest
                .get(..n)
                .ok_or_else(|| bad("sparse stream is truncated"))?;
            out.extend_from_slice(&chunk[..n.min(room)]);
            rest = &rest[n..];
        } else {
            let n = (usize::from(b & 0x7f) + 3).min(room);
            out.resize(out.len() + n, 0);
        }
    }
    out.resize(size, 0);
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names() {
        assert_eq!(mask_name(0x02), "zlib");
        assert_eq!(mask_name(0x41), "Huffman+ADPCM");
        assert_eq!(mask_name(0x22), "zlib+Sparse");
        assert_eq!(mask_name(0x12), "LZMA");
        assert_eq!(mask_name(0x04), "Method 0x04");
    }

    #[test]
    fn adler() {
        assert_eq!(adler32(b"Wikipedia", 1), 0x11e6_0398);
    }
}
