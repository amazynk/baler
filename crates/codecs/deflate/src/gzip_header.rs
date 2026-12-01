//! gzip (RFC 1952) member headers, shared by the gzip codec and the parallel decoder.

use std::io;

#[must_use]
pub fn corrupt(msg: &str) -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidData,
        format!("corrupt gzip data: {msg}"),
    )
}

/// Parses a member header at the start of `b`: its length, or `Ok(None)` if more bytes are
/// needed.
pub fn parse_header(b: &[u8]) -> io::Result<Option<usize>> {
    if b.len() < 10 {
        return Ok(None);
    }
    if b[..2] != [0x1f, 0x8b] {
        return Err(corrupt("bad magic"));
    }
    if b[2] != 8 {
        return Err(corrupt("unknown compression method"));
    }
    let flags = b[3];
    if flags & 0xe0 != 0 {
        return Err(corrupt("reserved header flags set"));
    }
    let mut at = 10;
    if flags & 4 != 0 {
        let Some(x) = b.get(at..at + 2) else {
            return Ok(None);
        };
        at += 2 + usize::from(u16::from_le_bytes([x[0], x[1]]));
    }
    for flag in [8, 16] {
        if flags & flag != 0 {
            let Some(end) = b.get(at..).and_then(|r| r.iter().position(|&c| c == 0)) else {
                return Ok(None);
            };
            at += end + 1;
        }
    }
    if flags & 2 != 0 {
        at += 2;
    }
    Ok((at <= b.len()).then_some(at))
}
