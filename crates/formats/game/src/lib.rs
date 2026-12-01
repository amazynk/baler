//! Uncompressed game data containers: Build engine (Duke Nukem 3D) `.grp`, Quake `.pak`
//! and Doom `.wad`. None of them carries checksums, so sizes and extents are what get
//! checked. WAD lumps of a map (`E1M1`, `MAP01`, ...) go into a directory named after the
//! map, and other repeated names get a `.N` suffix, so nothing is overwritten.

use std::{collections::HashMap, io::Read};

use baler_core::{EntryKind, Error, Result, io::BlobReader};
use baler_format_legacy::{
    Checked, Container, Member, MemberIndex, Sum,
    index::{blob_len, read_at},
};

const MAX_MEMBERS: usize = 1 << 20;

#[derive(Debug)]
pub struct Game;

fn le32(b: &[u8], at: usize) -> u64 {
    u64::from(u32::from_le_bytes(
        b[at..at + 4].try_into().expect("4 bytes"),
    ))
}

fn name(raw: &[u8]) -> String {
    let raw = &raw[..raw.iter().position(|&b| b == 0).unwrap_or(raw.len())];
    raw.iter().map(|&b| char::from(b)).collect()
}

fn member(
    path: String,
    offset: u64,
    size: u64,
    total: u64,
    format: &'static str,
) -> Result<Member<()>> {
    if offset.checked_add(size).is_none_or(|end| end > total) {
        return Err(Error::corrupt(
            format,
            "entry runs past the end of the file",
        ));
    }
    let mut m = Member::new(path, EntryKind::File, ());
    m.offset = offset;
    m.size = size;
    m.packed = size;
    Ok(m)
}

fn count(n: u64, entry: u64, total: u64, format: &'static str) -> Result<usize> {
    if n > MAX_MEMBERS as u64 || n * entry > total {
        return Err(Error::corrupt(format, "directory too large"));
    }
    Ok(n as usize)
}

/// Build engine GRP: `KenSilverman`, a count, 16-byte entries (name, size), then the data.
pub fn open_grp(src: BlobReader) -> Result<MemberIndex<Game>> {
    const F: &str = "grp";
    let total = blob_len(&src)?;
    let h = read_at(&src, 0, 16, F)?;
    let n = count(le32(&h, 12), 16, total, F)?;
    let dir = read_at(&src, 16, n * 16, F)?;
    let mut offset = 16 + n as u64 * 16;
    let mut members = Vec::with_capacity(n);
    let mut names = Names::default();
    for e in dir.as_chunks::<16>().0 {
        let size = le32(e, 12);
        members.push(member(
            names.unique(name(&e[..12])),
            offset,
            size,
            total,
            F,
        )?);
        offset += size;
    }
    Ok(MemberIndex::new(Game, members, src))
}

/// Quake PAK: `PACK`, directory offset and length; 64-byte entries (path, offset, size).
pub fn open_pak(src: BlobReader) -> Result<MemberIndex<Game>> {
    const F: &str = "pak";
    let total = blob_len(&src)?;
    let h = read_at(&src, 0, 12, F)?;
    let (dir_at, dir_len) = (le32(&h, 4), le32(&h, 8));
    let n = count(dir_len / 64, 64, total, F)?;
    let dir = read_at(&src, dir_at, n * 64, F)?;
    let mut names = Names::default();
    let members = dir
        .as_chunks::<64>()
        .0
        .iter()
        .map(|e| {
            member(
                names.unique(name(&e[..56])),
                le32(e, 56),
                le32(e, 60),
                total,
                F,
            )
        })
        .collect::<Result<_>>()?;
    Ok(MemberIndex::new(Game, members, src))
}

/// Doom WAD: `IWAD`/`PWAD`, lump count and directory offset; 16-byte entries (offset,
/// size, 8-byte name).
pub fn open_wad(src: BlobReader) -> Result<MemberIndex<Game>> {
    const F: &str = "wad";
    let total = blob_len(&src)?;
    let h = read_at(&src, 0, 12, F)?;
    let n = count(le32(&h, 4), 16, total, F)?;
    let dir = read_at(&src, le32(&h, 8), n * 16, F)?;
    let mut names = Names::default();
    let mut map: Option<String> = None;
    let mut members = Vec::with_capacity(n);
    for e in dir.as_chunks::<16>().0 {
        let lump = name(&e[8..16]);
        let (offset, size) = (le32(e, 0), le32(e, 4));
        let path = if is_map_marker(&lump) {
            let dir = names.unique(lump);
            map = Some(dir.clone());
            dir
        } else if let (Some(m), true) = (&map, is_map_lump(&lump)) {
            format!("{m}/{lump}")
        } else {
            map = None;
            names.unique(lump)
        };
        members.push(member(path, offset, size, total, F)?);
    }
    Ok(MemberIndex::new(Game, members, src))
}

fn is_map_marker(name: &str) -> bool {
    let b = name.as_bytes();
    (b.len() == 4 && b[0] == b'E' && b[2] == b'M' && b[1].is_ascii_digit() && b[3].is_ascii_digit())
        || (b.len() == 5
            && name.starts_with("MAP")
            && b[3].is_ascii_digit()
            && b[4].is_ascii_digit())
}

fn is_map_lump(name: &str) -> bool {
    matches!(
        name,
        "THINGS"
            | "LINEDEFS"
            | "SIDEDEFS"
            | "VERTEXES"
            | "SEGS"
            | "SSECTORS"
            | "NODES"
            | "SECTORS"
            | "REJECT"
            | "BLOCKMAP"
            | "BEHAVIOR"
            | "SCRIPTS"
            | "TEXTMAP"
            | "ZNODES"
            | "DIALOGUE"
            | "ENDMAP"
    )
}

/// Makes repeated names unique with a `.N` suffix (the first one keeps its name).
#[derive(Default)]
struct Names(HashMap<String, usize>);

impl Names {
    fn unique(&mut self, name: String) -> String {
        let n = self.0.entry(name.to_ascii_lowercase()).or_insert(0);
        *n += 1;
        if *n == 1 {
            name
        } else {
            format!("{name}.{}", *n - 1)
        }
    }
}

impl Container for Game {
    type Meta = ();

    fn method(&self, _member: &Member<()>) -> Option<std::borrow::Cow<'static, str>> {
        Some("Stored".into())
    }

    fn open<'a>(
        &'a self,
        src: &BlobReader,
        member: &'a Member<()>,
    ) -> Result<Box<dyn Read + Send + 'a>> {
        let raw = baler_format_legacy::section(src, member.offset, member.size)?;
        Ok(Box::new(Checked::new(raw, member.size, Sum::None, "game")))
    }
}
