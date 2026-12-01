//! `StuffIt` 5 archives: entries linked to their parent folders by offset, each with an
//! optional resource fork followed by the data fork. Adapted from binid's
//! `stuffit5_content.rs`.

use std::collections::HashMap;

use baler_core::{Error, Result, io::BlobReader};
use baler_format_legacy::{
    Member,
    index::{blob_len, read_at, read_upto},
};

use crate::{Fork, Meta, NAME, component, finder, push_dir, push_file};

const HEADER_LEN: u64 = 100;
const ENTRY_ID: u32 = 0xa5a5_a5a5;

fn bad(what: &'static str) -> Error {
    Error::corrupt(NAME, what)
}

/// A bounded reader over a window of the archive.
struct Cur {
    buf: Vec<u8>,
    at: usize,
}

impl Cur {
    fn take(&mut self, n: usize) -> Result<&[u8]> {
        let end = self.at.checked_add(n).filter(|&e| e <= self.buf.len());
        let end = end.ok_or_else(|| bad("truncated entry"))?;
        let s = &self.buf[self.at..end];
        self.at = end;
        Ok(s)
    }

    fn skip(&mut self, n: usize) -> Result<()> {
        self.take(n).map(|_| ())
    }

    fn u8(&mut self) -> Result<u8> {
        Ok(self.take(1)?[0])
    }

    fn u16(&mut self) -> Result<u16> {
        Ok(u16::from_be_bytes(
            self.take(2)?.try_into().expect("2 bytes"),
        ))
    }

    fn u32(&mut self) -> Result<u32> {
        Ok(u32::from_be_bytes(
            self.take(4)?.try_into().expect("4 bytes"),
        ))
    }

    /// A fork's key: empty unless encrypted.
    fn key(&mut self, encrypted: bool) -> Result<()> {
        let n = usize::from(self.u8()?);
        if n != 0 && !encrypted {
            return Err(bad("unexpected fork key"));
        }
        self.skip(n)
    }
}

fn header_crc(bytes: &[u8]) -> u16 {
    let mut zeroed = bytes.to_vec();
    zeroed[32] = 0;
    zeroed[33] = 0;
    baler_format_legacy::crc::crc16_arc(0, &zeroed)
}

#[allow(clippy::similar_names, clippy::too_many_lines)]
pub(crate) fn parse(src: &BlobReader) -> Result<Vec<Member<Meta>>> {
    let total = blob_len(src)?;
    let h = read_at(src, 0, HEADER_LEN as usize, NAME)?;
    let flags = h[83];
    if h[82] != 5 {
        return Err(Error::Unsupported("StuffIt 5 archive version".into()));
    }
    let size = u64::from(u32::from_be_bytes(h[84..88].try_into().expect("4 bytes"))).min(total);
    let mut wanted = usize::from(u16::from_be_bytes([h[92], h[93]]));
    let first = u64::from(u32::from_be_bytes(h[94..98].try_into().expect("4 bytes")));
    let encrypted_archive = flags & 0x80 != 0;
    let mut members = Vec::new();
    let mut dirs: HashMap<u64, String> = HashMap::new();
    let mut pos = first;
    let mut seen = 0usize;
    while seen < wanted {
        if seen > 1 << 20 || pos + 34 > size {
            return Err(bad("entries run past the end of the archive"));
        }
        let record = pos;
        let head = read_at(src, record, 8, NAME)?;
        if u32::from_be_bytes(head[0..4].try_into().expect("4 bytes")) != ENTRY_ID {
            return Err(bad("bad entry identifier"));
        }
        let version = head[4];
        let header_len = usize::from(u16::from_be_bytes([head[6], head[7]]));
        if header_len < 34 || !matches!(version, 1 | 2) {
            return Err(bad("bad entry header"));
        }
        let mut c = Cur {
            buf: read_upto(src, record, header_len + 64)?,
            at: 8,
        };
        if c.buf.len() < header_len
            || header_crc(&c.buf[..header_len]) != u16::from_be_bytes([c.buf[32], c.buf[33]])
        {
            return Err(bad("entry header CRC mismatch"));
        }
        c.skip(1)?;
        let entry_flags = c.u8()?;
        let _created = c.u32()?;
        let modified = c.u32()?;
        c.skip(8)?;
        let parent = u64::from(c.u32()?);
        let name_len = usize::from(c.u16()?);
        c.skip(2)?; // header CRC
        let data_size = c.u32()?;
        let data_packed = c.u32()?;
        let data_crc = c.u16()?;
        c.skip(2)?;
        let is_dir = entry_flags & 0x40 != 0;
        let encrypted = encrypted_archive || entry_flags & 0x20 != 0;
        let mut data_method = 0;
        if is_dir {
            wanted += usize::from(c.u16()?);
            if data_size == u32::MAX {
                // A sentinel record: counted, not shown; the next one follows directly.
                seen += 1;
                pos = record + c.at as u64;
                continue;
            }
        } else {
            data_method = c.u8()?;
            c.key(encrypted && data_size != 0)?;
        }
        let name = component(c.take(name_len)?);
        if name.is_empty() {
            return Err(bad("empty entry name"));
        }
        let header_end = header_len;
        if c.at > header_end {
            return Err(bad("entry fields exceed the header"));
        }
        c.at = header_end;
        let parent_path = if parent == 0 {
            String::new()
        } else {
            dirs.get(&parent)
                .cloned()
                .ok_or_else(|| bad("parent is not an earlier folder"))?
        };
        let path = if parent_path.is_empty() {
            name
        } else {
            format!("{parent_path}/{name}")
        };
        let rsrc_present = c.u16()? & 1 != 0;
        c.skip(2)?;
        let file_type: [u8; 4] = c.take(4)?.try_into().expect("4 bytes");
        let creator: [u8; 4] = c.take(4)?.try_into().expect("4 bytes");
        let finder_flags = c.u16()?;
        c.skip(if version == 1 { 22 } else { 18 })?;
        let mut rsrc = Fork {
            method: 0,
            offset: 0,
            packed: 0,
            size: 0,
            crc: 0,
        };
        if rsrc_present {
            rsrc.size = u64::from(c.u32()?);
            rsrc.packed = u64::from(c.u32()?);
            rsrc.crc = c.u16()?;
            c.skip(2)?;
            rsrc.method = c.u8()?;
            c.key(encrypted && rsrc.size != 0)?;
        }
        rsrc.offset = record + c.at as u64;
        let data = Fork {
            method: data_method,
            offset: rsrc.offset + rsrc.packed,
            packed: u64::from(data_packed),
            size: u64::from(data_size),
            crc: data_crc,
        };
        if is_dir {
            push_dir(&mut members, &path, modified);
            dirs.insert(record, path);
            pos = rsrc.offset;
        } else {
            if data.offset + data.packed > size {
                return Err(bad("fork data runs past the end of the archive"));
            }
            let enc = |mut f: Fork| {
                if encrypted {
                    f.method |= 0x80;
                }
                f
            };
            push_file(
                &mut members,
                &path,
                modified,
                Meta::Sit {
                    fork: enc(data),
                    finder: None,
                },
                data.size,
                Some((
                    Meta::Sit {
                        fork: enc(rsrc),
                        finder: Some(finder(&file_type, &creator, finder_flags)),
                    },
                    rsrc.size,
                )),
            )?;
            pos = data.offset + data.packed;
        }
        seen += 1;
    }
    Ok(members)
}
