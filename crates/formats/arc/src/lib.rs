//! SEA ARC and PKPAK/PAK archives: stored (1, 2), packed/RLE90 (3), squeezed (4), crunched
//! LZW (5-8), squashed (9), PAK crushed (10) and distilled (11). Every member is checked
//! against its CRC-16. ARC names are flat 12-character DOS names.

mod decode;

use std::io::{Cursor, Read};

use baler_core::{EntryKind, Error, Result, io::BlobReader};
use baler_format_legacy::{
    Checked, Container, Member, MemberIndex, Sum,
    index::{blob_len, packed_data, read_upto, section},
    time,
};

const NAME: &str = "arc";
const MAX_MEMBERS: usize = 1 << 20;

#[derive(Debug, Clone)]
pub struct Meta {
    pub method: u8,
    pub crc16: u16,
}

#[derive(Debug)]
pub struct Arc;

pub fn open(src: BlobReader) -> Result<MemberIndex<Arc>> {
    let total = blob_len(&src)?;
    let mut members = Vec::new();
    let mut pos = 0u64;
    loop {
        let head = read_upto(&src, pos, 29)?;
        if head.len() < 2 || head[0] != 0x1a {
            if members.is_empty() {
                return Err(Error::corrupt(NAME, "missing header marker"));
            }
            break; // a missing end marker is tolerated, as by ARC itself
        }
        let method = head[1];
        if method == 0 {
            break;
        }
        if members.len() >= MAX_MEMBERS {
            return Err(Error::corrupt(NAME, "too many members"));
        }
        let header_len = if method == 1 { 25 } else { 29 };
        if head.len() < header_len {
            return Err(Error::corrupt(NAME, "truncated header"));
        }
        let le16 = |at: usize| u16::from_le_bytes([head[at], head[at + 1]]);
        let le32 =
            |at: usize| u32::from_le_bytes([head[at], head[at + 1], head[at + 2], head[at + 3]]);
        let packed = u64::from(le32(15));
        let size = if method == 1 {
            packed
        } else {
            u64::from(le32(25))
        };
        let data = pos + header_len as u64;
        pos = data
            .checked_add(packed)
            .filter(|&end| end <= total)
            .ok_or_else(|| Error::corrupt(NAME, "member data runs past the end of the archive"))?;
        if (20..30).contains(&method) {
            continue; // archive/file information records
        }
        let raw = &head[2..15];
        let name: String = raw[..raw.iter().position(|&b| b == 0).unwrap_or(raw.len())]
            .iter()
            .map(|&b| char::from(b))
            .collect();
        let mut m = Member::new(
            name,
            EntryKind::File,
            Meta {
                method,
                crc16: le16(23),
            },
        );
        m.size = size;
        m.packed = packed;
        m.offset = data;
        m.mtime = time::dos_parts(le16(19), le16(21));
        members.push(m);
    }
    Ok(MemberIndex::new(Arc, members, src))
}

impl Container for Arc {
    type Meta = Meta;

    fn method(&self, member: &Member<Meta>) -> Option<std::borrow::Cow<'static, str>> {
        Some(match member.meta.method {
            1 | 2 => "Stored".into(),
            3 => "Packed".into(),
            4 => "Squeezed".into(),
            5..=8 => "Crunched".into(),
            9 => "Squashed".into(),
            10 => "Crushed".into(),
            11 => "Distilled".into(),
            m => format!("Method {m}").into(),
        })
    }

    fn open<'a>(
        &'a self,
        src: &BlobReader,
        member: &'a Member<Meta>,
    ) -> Result<Box<dyn Read + Send + 'a>> {
        let meta = &member.meta;
        let sum = Sum::crc16_arc(meta.crc16);
        if matches!(meta.method, 1 | 2) {
            if member.packed != member.size {
                return Err(Error::corrupt(NAME, "stored member sizes differ"));
            }
            let raw = section(src, member.offset, member.packed)?;
            return Ok(Box::new(Checked::new(raw, member.size, sum, NAME)));
        }
        let size =
            usize::try_from(member.size).map_err(|_| Error::corrupt(NAME, "member too large"))?;
        let input = packed_data(src, member.offset, member.packed, NAME)?;
        let twice = size.saturating_mul(2);
        let out = match meta.method {
            3 => decode::decode_rle90(&input, size),
            4 => decode::decode_squeeze(&input, twice)
                .and_then(|p| decode::decode_rle90_upto(&p, size)),
            5 => decode::decode_crunch5(&input, size),
            6 => decode::decode_crunch5(&input, twice).and_then(|p| decode::decode_rle90(&p, size)),
            7 => decode::decode_crunch7(&input, twice).and_then(|p| decode::decode_rle90(&p, size)),
            8 => decode::decode_crunch8(&input, twice).and_then(|p| decode::decode_rle90(&p, size)),
            9 => decode::decode_squash9(&input, size),
            10 => {
                decode::decode_crushed10(&input, twice).and_then(|p| decode::decode_rle90(&p, size))
            }
            11 => decode::decode_distilled11(&input, size),
            m => return Err(Error::Unsupported(format!("ARC method {m}"))),
        }
        .map_err(|e| Error::corrupt(NAME, e))?;
        if out.len() != size {
            return Err(Error::corrupt(NAME, "decoded size mismatch"));
        }
        sum.verify(&out, NAME)?;
        Ok(Box::new(Cursor::new(out)))
    }
}
