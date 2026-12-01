//! Raw Snappy blocks.

use std::io;

use crate::corrupt;

/// Decodes one raw Snappy block into `out` (cleared first), refusing to produce more
/// than `max` bytes.
pub fn decompress_raw(input: &[u8], out: &mut Vec<u8>, max: usize) -> io::Result<()> {
    out.clear();
    let (len, mut ip) = varint(input)?;
    if len > max {
        return Err(corrupt("block too large"));
    }
    out.reserve(len);
    while ip < input.len() {
        let tag = input[ip];
        ip += 1;
        let (offset, length) = match tag & 3 {
            0 => {
                let mut n = usize::from(tag >> 2);
                if n >= 60 {
                    let extra = n - 59;
                    let bytes = input
                        .get(ip..ip + extra)
                        .ok_or_else(|| corrupt("truncated literal"))?;
                    n = bytes
                        .iter()
                        .rev()
                        .fold(0usize, |acc, &b| (acc << 8) | usize::from(b));
                    ip += extra;
                }
                let n = n + 1;
                let lit = input
                    .get(ip..ip + n)
                    .ok_or_else(|| corrupt("truncated literal"))?;
                if out.len() + n > len {
                    return Err(corrupt("too much output"));
                }
                out.extend_from_slice(lit);
                ip += n;
                continue;
            }
            1 => {
                let b = *input.get(ip).ok_or_else(|| corrupt("truncated copy"))?;
                ip += 1;
                (
                    usize::from(tag >> 5) << 8 | usize::from(b),
                    usize::from((tag >> 2) & 7) + 4,
                )
            }
            2 => {
                let b = input
                    .get(ip..ip + 2)
                    .ok_or_else(|| corrupt("truncated copy"))?;
                ip += 2;
                (
                    usize::from(u16::from_le_bytes([b[0], b[1]])),
                    usize::from(tag >> 2) + 1,
                )
            }
            _ => {
                let b = input
                    .get(ip..ip + 4)
                    .ok_or_else(|| corrupt("truncated copy"))?;
                ip += 4;
                (
                    u32::from_le_bytes([b[0], b[1], b[2], b[3]]) as usize,
                    usize::from(tag >> 2) + 1,
                )
            }
        };
        if offset == 0 || offset > out.len() {
            return Err(corrupt("bad copy offset"));
        }
        if out.len() + length > len {
            return Err(corrupt("too much output"));
        }
        let start = out.len() - offset;
        if offset >= length {
            out.extend_from_within(start..start + length);
        } else {
            for i in 0..length {
                out.push(out[start + i]);
            }
        }
    }
    if out.len() != len {
        return Err(corrupt("block shorter than declared"));
    }
    Ok(())
}

fn varint(input: &[u8]) -> io::Result<(usize, usize)> {
    let mut v = 0u64;
    for (i, &b) in input.iter().take(5).enumerate() {
        v |= u64::from(b & 0x7f) << (7 * i);
        if b & 0x80 == 0 {
            let v = u32::try_from(v).map_err(|_| corrupt("bad length"))?;
            return Ok((v as usize, i + 1));
        }
    }
    Err(corrupt("bad length"))
}
