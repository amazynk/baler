//! ZOO archives: stored (0), LZW (1) and LZH (2) members, type-1 and type-2 directory
//! entries with long names and directories. Every member is checked against its CRC-16.
//! Parsing and the LZW decoder are adapted from binid's `zoo_content.rs` (same author,
//! MIT OR Apache-2.0); LZH goes through compcol's `-lh5-` decoder with an 8 KiB window.

use std::{
    collections::HashSet,
    io::{Cursor, Read},
};

use baler_core::{EntryKind, Error, Result, io::BlobReader};
use baler_format_legacy::{
    Checked, Container, Member, MemberIndex, Sum,
    index::{blob_len, packed_data, read_upto, section},
    time,
};

/// Declared sizes come from untrusted headers: reserve at most this much up front and
/// let the output grow as it is actually decoded.
const PREALLOC: usize = 1 << 20;

const NAME: &str = "zoo";
const TAG: u32 = 0xfdc4_a7dc;
const MAX_MEMBERS: usize = 1 << 20;

#[derive(Debug, Clone)]
pub struct Meta {
    pub method: u8,
    pub crc16: u16,
}

#[derive(Debug)]
pub struct Zoo;

fn le16(b: &[u8], at: usize) -> u16 {
    u16::from_le_bytes([b[at], b[at + 1]])
}

fn le32(b: &[u8], at: usize) -> u32 {
    u32::from_le_bytes([b[at], b[at + 1], b[at + 2], b[at + 3]])
}

fn text(bytes: &[u8]) -> String {
    let bytes = &bytes[..bytes.iter().position(|&b| b == 0).unwrap_or(bytes.len())];
    match std::str::from_utf8(bytes) {
        Ok(s) => s.to_owned(),
        Err(_) => bytes.iter().map(|&b| char::from(b)).collect(),
    }
}

pub fn open(src: BlobReader) -> Result<MemberIndex<Zoo>> {
    let total = blob_len(&src)?;
    let head = read_upto(&src, 0, 42)?;
    if head.len() < 34 || le32(&head, 20) != TAG {
        return Err(Error::corrupt(NAME, "not a ZOO archive"));
    }
    let start = u64::from(le32(&head, 24));
    if start == 0 || (le32(&head, 24)).wrapping_add(le32(&head, 28)) != 0 || start >= total {
        return Err(Error::corrupt(NAME, "bad directory offset"));
    }
    let mut members = Vec::new();
    let mut seen = HashSet::new();
    let mut current = start;
    while current != 0 {
        if members.len() >= MAX_MEMBERS || !seen.insert(current) {
            return Err(Error::corrupt(NAME, "directory loops or is too long"));
        }
        let fixed = read_upto(&src, current, 56 + 600)?;
        if fixed.len() < 51 || le32(&fixed, 0) != TAG {
            return Err(Error::corrupt(NAME, "bad directory entry"));
        }
        let entry_type = fixed[4];
        if !matches!(entry_type, 1 | 2) || (entry_type == 2 && fixed.len() < 56) {
            return Err(Error::corrupt(NAME, "unknown directory entry type"));
        }
        if entry_type == 2 && fixed[5..54].iter().all(|&b| b == 0) {
            break; // ZOO 2.10's end-of-directory record
        }
        let next = u64::from(le32(&fixed, 6));
        let data = u64::from(le32(&fixed, 10));
        let size = u64::from(le32(&fixed, 20));
        let packed = u64::from(le32(&fixed, 24));
        if data.checked_add(packed).is_none_or(|end| end > total) {
            return Err(Error::corrupt(
                NAME,
                "member data runs past the end of the archive",
            ));
        }
        let short = text(&fixed[38..51]);
        let (name, mode) = if entry_type == 1 {
            (short, None)
        } else {
            let var_len = usize::from(le16(&fixed, 51));
            let var = fixed
                .get(56..56 + var_len)
                .ok_or_else(|| Error::corrupt(NAME, "bad variable directory part"))?;
            let name_len = usize::from(*var.first().unwrap_or(&0));
            let dir_len = usize::from(*var.get(1).unwrap_or(&0));
            let names_end = 2 + name_len + dir_len;
            if var.len() < 2 || names_end > var.len() {
                return Err(Error::corrupt(NAME, "bad variable directory part"));
            }
            let long = text(&var[2..2 + name_len]);
            let dir = text(&var[2 + name_len..names_end]);
            let file = if long.is_empty() { short } else { long };
            let path = if dir.is_empty() {
                file
            } else {
                format!("{}/{file}", dir.trim_end_matches(['/', '\\']))
            };
            // System id (0 = Unix), then 24-bit attributes; bit 22 marks valid Unix modes.
            let rest = &var[names_end..];
            let mode = (rest.len() >= 5 && le16(rest, 0) == 0)
                .then(|| u32::from(rest[2]) | u32::from(rest[3]) << 8 | u32::from(rest[4]) << 16)
                .filter(|a| a & 1 << 22 != 0)
                .map(|a| a & 0o7777);
            (path, mode)
        };
        let deleted = fixed[30] != 0;
        if next != 0 && next <= current {
            return Err(Error::corrupt(NAME, "directory does not move forward"));
        }
        current = next;
        if deleted || baler_core::ArchivePath::is_root(&name) {
            continue;
        }
        let mut m = Member::new(
            name,
            EntryKind::File,
            Meta {
                method: fixed[5],
                crc16: le16(&fixed, 18),
            },
        );
        m.size = size;
        m.packed = packed;
        m.offset = data;
        m.mode = mode;
        m.mtime = time::dos_parts(le16(&fixed, 14), le16(&fixed, 16));
        members.push(m);
    }
    Ok(MemberIndex::new(Zoo, members, src))
}

impl Container for Zoo {
    type Meta = Meta;

    fn method(&self, member: &Member<Meta>) -> Option<std::borrow::Cow<'static, str>> {
        Some(match member.meta.method {
            0 => "Stored".into(),
            1 => "LZW".into(),
            2 => "lh5".into(),
            m => format!("Method {m}").into(),
        })
    }

    fn open<'a>(
        &'a self,
        src: &BlobReader,
        member: &'a Member<Meta>,
    ) -> Result<Box<dyn Read + Send + 'a>> {
        let sum = Sum::crc16_arc(member.meta.crc16);
        if member.meta.method == 0 {
            if member.packed != member.size {
                return Err(Error::corrupt(NAME, "stored member sizes differ"));
            }
            let raw = section(src, member.offset, member.packed)?;
            return Ok(Box::new(Checked::new(raw, member.size, sum, NAME)));
        }
        let size =
            usize::try_from(member.size).map_err(|_| Error::corrupt(NAME, "member too large"))?;
        let input = packed_data(src, member.offset, member.packed, NAME)?;
        let out = match member.meta.method {
            1 => lzw(&input, size)?,
            2 => compcol::lha::static_huff::decode_payload(
                &input,
                Some(size),
                compcol::lha::static_huff::Params {
                    ring_size: 1 << 13,
                    pbit: 4,
                    np: 14,
                },
            )
            .map_err(|e| Error::corrupt(NAME, e))?,
            m => return Err(Error::Unsupported(format!("ZOO method {m}"))),
        };
        if out.len() != size {
            return Err(Error::corrupt(NAME, "decoded size mismatch"));
        }
        sum.verify(&out, NAME)?;
        Ok(Box::new(Cursor::new(out)))
    }
}

/// ZOO's LZW: LSB-first 9-13-bit codes, CLEAR = 256, EOF = 257, first free code 258.
fn lzw(input: &[u8], expected: usize) -> Result<Vec<u8>> {
    const CLEAR: usize = 256;
    const EOF: usize = 257;
    const FIRST: usize = 258;
    const MAX_CODES: usize = 1 << 13;
    let bad = |what: &str| Error::corrupt(NAME, what);
    let mut bits = baler_format_legacy::LsbBits::new(input);
    let mut out = Vec::with_capacity(expected.min(PREALLOC));
    let mut prefix = vec![0u16; MAX_CODES];
    let mut suffix = vec![0u8; MAX_CODES];
    let mut stack = Vec::with_capacity(MAX_CODES);
    let mut width = 9;
    let mut next = FIRST;
    let mut previous: Option<usize> = None;
    let first_byte = |mut code: usize, prefix: &[u16]| {
        while code >= 256 {
            code = usize::from(prefix[code]);
        }
        code as u8
    };
    loop {
        let code = bits.bits(width) as usize;
        if bits.overran() {
            return Err(bad("LZW data is truncated"));
        }
        if code == EOF {
            break;
        }
        if code == CLEAR {
            width = 9;
            next = FIRST;
            previous = None;
            continue;
        }
        if code > next || (code == next && previous.is_none()) {
            return Err(bad("invalid LZW code"));
        }
        stack.clear();
        let mut walk = code;
        if code == next {
            let prev = previous.expect("checked above");
            stack.push(first_byte(prev, &prefix));
            walk = prev;
        }
        while walk >= 256 {
            if stack.len() >= MAX_CODES {
                return Err(bad("invalid LZW chain"));
            }
            stack.push(suffix[walk]);
            walk = usize::from(prefix[walk]);
        }
        let first = walk as u8;
        stack.push(first);
        if out.len() + stack.len() > expected {
            return Err(bad("LZW output exceeds the declared size"));
        }
        out.extend(stack.iter().rev());
        if let Some(prev) = previous
            && next < MAX_CODES
        {
            prefix[next] = prev as u16;
            suffix[next] = first;
            next += 1;
            if next >= 1 << width && width < 13 {
                width += 1;
            }
        }
        previous = Some(code);
    }
    Ok(out)
}
