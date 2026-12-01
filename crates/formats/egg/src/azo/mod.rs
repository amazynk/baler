//! AZO, ALZip's own compression for EGG: an LZ77 variant over a bit-level range coder with
//! adaptive models (literals predicted from the previous byte, a dual fine/coarse
//! predictor, most-recently-used distance and match lists), in blocks of up to
//! [`MAX_BLOCK`] bytes, optionally behind an x86 CALL/JMP filter.
//!
//! Ported from the libazo crate 0.1.1 (github.com/alkegi/libazo, MIT, © 2026 Sungjoon
//! Moon), which follows the CC0 description in github.com/alkegi/docs (`egg.md`, Appendix
//! A). Changes: the stream is decoded from a slice into a vector with a size limit, the
//! range decoder never underflows on hostile input, and errors are baler's.

mod match_code;
mod model;
mod range;
mod recent;
mod table;
mod x86;

use baler_core::{Error, Result};

use self::{
    match_code::MatchCode,
    model::{BoolState, PredictProb},
    range::RangeDecoder,
};

/// The largest block decoded (one block's buffer is live at a time).
const MAX_BLOCK: usize = 256 << 20;

fn bad(what: impl std::fmt::Display) -> Error {
    Error::corrupt("egg", format!("AZO: {what}"))
}

/// Decodes an AZO stream (version byte, flags, blocks, terminal block) that must produce
/// exactly `size` bytes.
pub(crate) fn decode(data: &[u8], size: u64) -> Result<Vec<u8>> {
    if data.len() < 2 {
        return Err(bad("stream too short"));
    }
    if data[0] != b'1' {
        return Err(Error::Unsupported(format!("AZO version {}", data[0])));
    }
    let x86 = data[1] & 1 != 0;
    let mut out = Vec::new();
    let mut pos = 2;
    loop {
        let head = data
            .get(pos..pos + 12)
            .ok_or_else(|| bad("truncated block header"))?;
        let be = |i: usize| u32::from_be_bytes(head[i..i + 4].try_into().expect("4 bytes"));
        let (block, packed, check) = (be(0), be(4), be(8));
        pos += 12;
        if block == 0 && packed == 0 {
            break;
        }
        if block ^ packed != check || block == 0 || packed == 0 {
            return Err(bad("bad block header"));
        }
        if block as usize > MAX_BLOCK || out.len() as u64 + u64::from(block) > size {
            return Err(bad("blocks decode larger than the file"));
        }
        let body = pos
            .checked_add(packed as usize)
            .and_then(|end| data.get(pos..end))
            .ok_or_else(|| bad("truncated block"))?;
        pos += packed as usize;
        let start = out.len();
        if packed == block {
            out.extend_from_slice(body);
        } else {
            out.resize(start + block as usize, 0);
            decode_block(body, &mut out[start..])?;
        }
        if x86 {
            x86::x86_filter(&mut out[start..]);
        }
    }
    if out.len() as u64 != size {
        return Err(bad("the stream decodes short"));
    }
    Ok(out)
}

/// Decodes one range-coded block into `buf`, which it must fill exactly.
fn decode_block(data: &[u8], buf: &mut [u8]) -> Result<()> {
    let mut entropy = RangeDecoder::new(data);
    entropy.initialize();
    let mut alpha = PredictProb::new(256, 256, 5);
    let mut match_flag = BoolState::new(8);
    let mut matches = MatchCode::new();

    buf[0] = alpha.decode(&mut entropy, 0) as u8;
    let mut i = 1;
    while i < buf.len() {
        if match_flag.decode(&mut entropy) == 0 {
            let context = usize::from(buf[i - 1]);
            buf[i] = alpha.decode(&mut entropy, context) as u8;
            i += 1;
        } else {
            let (distance, length) = matches.decode(&mut entropy, i as u32);
            let distance = distance as usize;
            if distance == 0 || distance > i {
                return Err(bad(format!("match distance {distance} at {i}")));
            }
            let end = (i + length as usize).min(buf.len());
            for j in i..end {
                buf[j] = buf[j - distance];
            }
            i = end.max(i + 1);
        }
    }
    if !entropy.fully_consumed() {
        return Err(bad("trailing bytes in a block"));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::decode;

    fn stream(block: u32, packed: u32, body: &[u8]) -> Vec<u8> {
        let mut s = vec![b'1', 0];
        s.extend_from_slice(&block.to_be_bytes());
        s.extend_from_slice(&packed.to_be_bytes());
        s.extend_from_slice(&(block ^ packed).to_be_bytes());
        s.extend_from_slice(body);
        s.extend_from_slice(&[0; 12]);
        s
    }

    #[test]
    fn stored_blocks_and_limits() {
        assert_eq!(decode(&stream(3, 3, b"abc"), 3).unwrap(), b"abc");
        // More than the file holds, a zero-sized block, a bad check, truncation.
        assert!(decode(&stream(3, 3, b"abc"), 2).is_err());
        assert!(decode(&stream(0, 1, b"a"), 0).is_err());
        let mut s = stream(3, 3, b"abc");
        s[10] ^= 1;
        assert!(decode(&s, 3).is_err());
        assert!(decode(&stream(0xffff_ffff, 1, b"a"), u64::MAX).is_err());
        assert!(decode(b"1", 0).is_err());
    }
}
