//! LZNT1 ([MS-XCA] 2.5), as NTFS stores it: a compression unit is a sequence of chunks, each
//! standing for 4096 bytes of output; a chunk that decodes short and the space after the
//! last chunk read as zeros.

use baler_core::{Error, Result};

const CHUNK: usize = 4096;

fn bad(what: &str) -> Error {
    Error::corrupt("ntfs", format!("LZNT1: {what}"))
}

/// Decodes one compression unit of `unit` bytes into `out` (replacing its contents).
pub(crate) fn decode_unit(input: &[u8], unit: usize, out: &mut Vec<u8>) -> Result<()> {
    out.clear();
    out.reserve(unit);
    let mut p = 0;
    while out.len() < unit && p + 2 <= input.len() {
        let head = u16::from_le_bytes([input[p], input[p + 1]]);
        if head == 0 {
            break;
        }
        let size = usize::from(head & 0x0fff) + 1;
        let body = input
            .get(p + 2..p + 2 + size)
            .ok_or_else(|| bad("chunk runs past the unit"))?;
        p += 2 + size;
        let start = out.len();
        if head & 0x8000 == 0 {
            out.extend_from_slice(&body[..body.len().min(CHUNK)]);
        } else {
            chunk(body, out, start)?;
        }
        // Every chunk but the unit's last covers a full 4096 bytes.
        out.resize(start + CHUNK, 0);
    }
    out.resize(unit, 0);
    Ok(())
}

fn chunk(body: &[u8], out: &mut Vec<u8>, start: usize) -> Result<()> {
    let mut p = 0;
    while p < body.len() {
        let flags = body[p];
        p += 1;
        for bit in 0..8 {
            if p >= body.len() {
                break;
            }
            if out.len() - start >= CHUNK {
                return Err(bad("chunk decodes past 4096 bytes"));
            }
            if flags >> bit & 1 == 0 {
                out.push(body[p]);
                p += 1;
                continue;
            }
            let token = u16::from_le_bytes([
                body[p],
                *body.get(p + 1).ok_or_else(|| bad("truncated match"))?,
            ]);
            p += 2;
            let pos = out.len() - start;
            if pos == 0 {
                return Err(bad("match before any literal"));
            }
            // The offset field grows with the output: 4 bits up to 16 bytes, then one more
            // bit each time the position doubles.
            let mut shift = 0;
            let mut i = pos - 1;
            while i >= 0x10 {
                i >>= 1;
                shift += 1;
            }
            let offset = usize::from(token >> (12 - shift)) + 1;
            let len = usize::from(token & (0x0fff >> shift)) + 3;
            if offset > pos || pos + len > CHUNK {
                return Err(bad("match out of range"));
            }
            let from = out.len() - offset;
            for k in 0..len {
                let b = out[from + k];
                out.push(b);
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn literals_and_a_match() {
        // "abcabcabc...": three literals, then a match of length 9 at offset 3.
        let token: u16 = (2 << 12) | (9 - 3);
        let mut body = vec![0b0000_1000, b'a', b'b', b'c'];
        body.extend_from_slice(&token.to_le_bytes());
        let head: u16 = 0xb000 | (body.len() as u16 - 1);
        let mut input = head.to_le_bytes().to_vec();
        input.extend_from_slice(&body);
        let mut out = Vec::new();
        decode_unit(&input, 8192, &mut out).unwrap();
        assert_eq!(&out[..12], b"abcabcabcabc");
        assert!(out[12..].iter().all(|&b| b == 0));
        assert_eq!(out.len(), 8192);
    }
}
