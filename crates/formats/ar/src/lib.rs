//! Unix `ar` archives: System V/GNU (with the `//` long-name table), BSD (`#1/len` names)
//! and IBM AIX big (`<bigaf>`) and small (`<aiaff>`) archives. Symbol tables are skipped.
//! Debian packages are `ar` archives; their `control.tar.*`/`data.tar.*` members are
//! opened as nested archives when recursing.

use std::io::Read;

use baler_core::{EntryKind, Error, Result, io::BlobReader};
use baler_format_legacy::{
    Checked, Container, Member, MemberIndex, Sum,
    index::{blob_len, read_at, read_upto, section},
    time,
};

const NAME: &str = "ar";
const MAX_MEMBERS: usize = 1 << 20;

#[derive(Debug)]
pub struct Ar;

fn field(b: &[u8]) -> &str {
    std::str::from_utf8(b)
        .unwrap_or("")
        .trim_matches([' ', '\0'])
}

fn dec(b: &[u8]) -> Result<u64> {
    let s = field(b);
    if s.is_empty() {
        return Ok(0);
    }
    s.parse()
        .map_err(|_| Error::corrupt(NAME, format!("bad number `{s}`")))
}

fn oct(b: &[u8]) -> Option<u32> {
    u32::from_str_radix(field(b), 8).ok()
}

fn text(bytes: &[u8]) -> String {
    match std::str::from_utf8(bytes) {
        Ok(s) => s.to_owned(),
        Err(_) => bytes.iter().map(|&b| char::from(b)).collect(),
    }
}

fn member(name: String, size: u64, offset: u64, mtime: u64, mode: Option<u32>) -> Member<()> {
    let mut m = Member::new(name, EntryKind::File, ());
    m.size = size;
    m.packed = size;
    m.offset = offset;
    m.mtime = time::unix(i64::try_from(mtime).unwrap_or(0));
    m.mode = mode;
    m
}

pub fn open(src: BlobReader) -> Result<MemberIndex<Ar>> {
    let magic = read_upto(&src, 0, 8)?;
    let members = match magic.as_slice() {
        b"!<arch>\n" => classic(&src)?,
        b"<bigaf>\n" => aix(&src, true)?,
        b"<aiaff>\n" => aix(&src, false)?,
        _ => return Err(Error::corrupt(NAME, "not an ar archive")),
    };
    Ok(MemberIndex::new(Ar, members, src))
}

fn classic(src: &BlobReader) -> Result<Vec<Member<()>>> {
    let total = blob_len(src)?;
    let mut members = Vec::new();
    let mut long_names: Vec<u8> = Vec::new();
    let mut pos = 8u64;
    while pos + 60 <= total {
        if members.len() >= MAX_MEMBERS {
            return Err(Error::corrupt(NAME, "too many members"));
        }
        let h = read_at(src, pos, 60, NAME)?;
        if &h[58..60] != b"`\n" {
            return Err(Error::corrupt(NAME, "bad member header"));
        }
        let size = dec(&h[48..58])?;
        let mut data = pos + 60;
        let next = data
            .checked_add(size + size % 2)
            .ok_or_else(|| Error::corrupt(NAME, "bad member size"))?;
        if data + size > total {
            return Err(Error::corrupt(
                NAME,
                "member data runs past the end of the archive",
            ));
        }
        let raw = &h[0..16];
        let mut len = size;
        let name = if raw.starts_with(b"#1/") {
            // BSD: the name follows the header and counts towards the size.
            let n = dec(&raw[3..])?;
            if n > size {
                return Err(Error::corrupt(NAME, "name longer than the member"));
            }
            let bytes = read_at(src, data, n as usize, NAME)?;
            data += n;
            len -= n;
            text(&bytes[..bytes.iter().position(|&b| b == 0).unwrap_or(bytes.len())])
        } else if raw.starts_with(b"// ") || raw.starts_with(b"//\0") || raw == b"//              "
        {
            long_names = read_at(src, data, usize::try_from(size).unwrap_or(0), NAME)?;
            pos = next;
            continue;
        } else if raw[0] == b'/' && raw[1].is_ascii_digit() {
            let at = usize::try_from(dec(&raw[1..])?).unwrap_or(usize::MAX);
            let tail = long_names
                .get(at..)
                .ok_or_else(|| Error::corrupt(NAME, "long name outside the name table"))?;
            let end = tail
                .iter()
                .position(|&b| b == b'\n' || b == 0)
                .unwrap_or(tail.len());
            text(&tail[..end]).trim_end_matches('/').to_owned()
        } else {
            let s = text(raw);
            let s = s.trim_end_matches(' ');
            s.strip_suffix('/').unwrap_or(s).to_owned()
        };
        pos = next;
        // Symbol tables: `/`, `/SYM64/`, BSD `__.SYMDEF*`.
        if name.is_empty()
            || name == "/SYM64"
            || name.starts_with("__.SYMDEF")
            || baler_core::ArchivePath::is_root(&name)
        {
            continue;
        }
        let mode = oct(&h[40..48]);
        members.push(member(name, len, data, dec(&h[16..28]).unwrap_or(0), mode));
    }
    Ok(members)
}

fn aix(src: &BlobReader, big: bool) -> Result<Vec<Member<()>>> {
    let total = blob_len(src)?;
    // Field widths differ between the big and small formats.
    let (w, head_len) = if big { (20, 128) } else { (12, 68) };
    let fixed = read_at(src, 0, head_len, NAME)?;
    let first = if big {
        dec(&fixed[68..88])?
    } else {
        dec(&fixed[32..44])?
    };
    let mut members = Vec::new();
    let mut pos = first;
    let mut seen = std::collections::HashSet::new();
    while pos != 0 {
        if members.len() >= MAX_MEMBERS || !seen.insert(pos) || pos >= total {
            return Err(Error::corrupt(
                NAME,
                "member chain loops or leaves the archive",
            ));
        }
        // size, next, prev (w each), date, uid, gid (12), mode (12), name length (4)
        let hlen = 3 * w + 4 * 12 + 4;
        let h = read_at(src, pos, hlen, NAME)?;
        let size = dec(&h[0..w])?;
        let next = dec(&h[w..2 * w])?;
        let date = dec(&h[3 * w..3 * w + 12]).unwrap_or(0);
        let mode = oct(&h[3 * w + 36..3 * w + 48]);
        let name_len = dec(&h[3 * w + 48..hlen])?;
        let name = read_at(
            src,
            pos + hlen as u64,
            usize::try_from(name_len).unwrap_or(0),
            NAME,
        )?;
        let data_at = pos + hlen as u64 + name_len + name_len % 2 + 2;
        if data_at + size > total {
            return Err(Error::corrupt(
                NAME,
                "member data runs past the end of the archive",
            ));
        }
        let name = text(&name);
        if !baler_core::ArchivePath::is_root(&name) && !name.is_empty() {
            members.push(member(name, size, data_at, date, mode));
        }
        pos = next;
    }
    Ok(members)
}

impl Container for Ar {
    type Meta = ();

    fn method(&self, _member: &Member<()>) -> Option<std::borrow::Cow<'static, str>> {
        Some("Stored".into())
    }

    fn open<'a>(
        &'a self,
        src: &BlobReader,
        member: &'a Member<()>,
    ) -> Result<Box<dyn Read + Send + 'a>> {
        let raw = section(src, member.offset, member.size)?;
        Ok(Box::new(Checked::new(raw, member.size, Sum::None, NAME)))
    }
}
