//! ACE archives (1.x and 2.0): stored, ACE 1.0 LZ77 and ACE 2.0 blocked members, including
//! solid archives, which decode front to back as one run. Headers are checked against their
//! CRC-16 and members against their CRC-32. Header parsing follows binid's
//! `ace_content.rs` (same author, MIT OR Apache-2.0); see [`decode`] for the codecs.
//!
//! Multi-volume sets (`x.ace`, `x.c00`, `x.c01` ...) read as one when their volumes are
//! joined ([`volume_paths`]): each volume starts with its own main header, and a member cut
//! across volumes is a piece in each, behind a copy of its header flagged "continued";
//! the pieces join into the member's data, whose size the first header gives and whose
//! CRC-32 the last does (as acefile reads them). A member whose start or end is in a volume
//! that is not there is listed, and says so when read.

mod decode;

use std::{
    io::{Cursor, Read},
    ops::Range,
};

use baler_core::{EntryKind, Error, Result, io::BlobReader};
use baler_format_legacy::{
    Checked, Container, IndexVisitor, Member, MemberIndex, Sum,
    index::{blob_len, packed_data, read_upto, section},
    time,
};

const NAME: &str = "ace";
const MAX_MEMBERS: usize = 1 << 20;
const FLAG_ADDSIZE: u16 = 1;
const FLAG_COMMENT: u16 = 2;
const FLAG_64BIT: u16 = 4;
const FLAG_MULTIVOLUME: u16 = 1 << 11;
const FLAG_CONTPREV: u16 = 1 << 12;
const FLAG_CONTNEXT: u16 = 1 << 13;
/// Why a member cut across volumes cannot be read.
const CONTINUES: &str = "it continues in a volume that is not here";
const STARTED: &str = "it starts in a volume that is not here";
const FLAG_PASSWORD: u16 = 1 << 14;
const FLAG_SOLID: u16 = 1 << 15;

#[derive(Debug, Clone)]
pub struct Meta {
    pub method: u8,
    pub params: u16,
    pub crc32: u32,
    solid: bool,
    /// The member's data, piece by piece (more than one when cut across volumes).
    pieces: Vec<(u64, u64)>,
    /// Why the member cannot be read: a piece is in a volume that is not here.
    missing: Option<&'static str>,
}

#[derive(Debug)]
pub struct Ace;

/// Reads the header at `pos`: (type, flags, body, offset after the body).
fn read_header(src: &BlobReader, pos: u64) -> Result<(u8, u16, Vec<u8>, u64)> {
    let head = read_upto(src, pos, 4)?;
    if head.len() < 4 {
        return Err(Error::corrupt(NAME, "truncated header"));
    }
    let crc = u16::from_le_bytes([head[0], head[1]]);
    let size = usize::from(u16::from_le_bytes([head[2], head[3]]));
    if size < 3 {
        return Err(Error::corrupt(NAME, "bad header size"));
    }
    let body = read_upto(src, pos + 4, size)?;
    if body.len() < size {
        return Err(Error::corrupt(NAME, "truncated header"));
    }
    if (!crc32fast::hash(&body)) as u16 != crc {
        return Err(Error::corrupt(NAME, "header CRC mismatch"));
    }
    let flags = u16::from_le_bytes([body[1], body[2]]);
    Ok((body[0], flags, body, pos + 4 + size as u64))
}

fn le16(b: &[u8], at: usize) -> Result<u16> {
    b.get(at..at + 2)
        .map(|s| u16::from_le_bytes([s[0], s[1]]))
        .ok_or_else(|| Error::corrupt(NAME, "truncated header"))
}

fn le32(b: &[u8], at: usize) -> Result<u32> {
    b.get(at..at + 4)
        .map(|s| u32::from_le_bytes(s.try_into().expect("4 bytes")))
        .ok_or_else(|| Error::corrupt(NAME, "truncated header"))
}

fn le64(b: &[u8], at: usize) -> Result<u64> {
    b.get(at..at + 8)
        .map(|s| u64::from_le_bytes(s.try_into().expect("8 bytes")))
        .ok_or_else(|| Error::corrupt(NAME, "truncated header"))
}

#[allow(clippy::too_many_lines)] // the header walk, with volume continuations, in order
pub fn open(src: BlobReader) -> Result<MemberIndex<Ace>> {
    let total = blob_len(&src)?;
    let (kind, _, main, mut pos) = read_header(&src, 0)?;
    if kind != 0 || main.get(3..10) != Some(b"**ACE**".as_slice()) || main.len() < 27 {
        return Err(Error::corrupt(NAME, "missing main header"));
    }
    let archive_flags = u16::from_le_bytes([main[1], main[2]]);
    let mut members: Vec<Member<Meta>> = Vec::new();
    while pos < total {
        if read_upto(&src, pos, 64)?.iter().all(|&b| b == 0) {
            break;
        }
        if members.len() >= MAX_MEMBERS {
            return Err(Error::corrupt(NAME, "too many members"));
        }
        let (kind, flags, body, data) = read_header(&src, pos)?;
        if kind == 0 {
            // The next volume of a joined set starts with its own main header.
            if body.get(3..10) != Some(b"**ACE**".as_slice()) || flags & FLAG_MULTIVOLUME == 0 {
                return Err(Error::corrupt(
                    NAME,
                    "a main header in the middle of the archive",
                ));
            }
            pos = data;
            continue;
        }
        let wide = flags & FLAG_64BIT != 0;
        let add_size = if flags & FLAG_ADDSIZE == 0 {
            0
        } else if wide {
            le64(&body, 3)?
        } else {
            u64::from(le32(&body, 3)?)
        };
        pos = data
            .checked_add(add_size)
            .filter(|&end| end <= total)
            .ok_or_else(|| Error::corrupt(NAME, "member data runs past the end of the archive"))?;
        if !matches!(kind, 1 | 3) {
            continue; // recovery records and other auxiliary headers
        }
        let w = if wide { 8 } else { 4 };
        let size = if wide {
            le64(&body, 3 + w)?
        } else {
            u64::from(le32(&body, 3 + w)?)
        };
        let f = 3 + 2 * w;
        let attributes = le32(&body, f + 4)?;
        let name_len = usize::from(le16(&body, f + 18)?);
        let raw_name = body
            .get(f + 20..f + 20 + name_len)
            .ok_or_else(|| Error::corrupt(NAME, "name runs past the header"))?;
        let raw_name = &raw_name[..raw_name
            .iter()
            .position(|&b| b == 0)
            .unwrap_or(raw_name.len())];
        let name = match std::str::from_utf8(raw_name) {
            Ok(s) => s.to_owned(),
            Err(_) => raw_name.iter().map(|&b| char::from(b)).collect(),
        };
        let _ = FLAG_COMMENT;
        let kind = if attributes & 0x10 != 0 {
            EntryKind::Dir
        } else {
            EntryKind::File
        };
        if baler_core::ArchivePath::is_root(&name) {
            continue;
        }
        let crc32 = le32(&body, f + 8)?;
        let multi = archive_flags & FLAG_MULTIVOLUME != 0;
        if multi && flags & FLAG_CONTPREV != 0 {
            match members.last_mut() {
                // The next piece of the member cut at the end of the previous volume.
                Some(prev) if prev.meta.missing == Some(CONTINUES) && prev.name == name => {
                    prev.meta.pieces.push((data, add_size));
                    prev.packed += add_size;
                    prev.meta.crc32 = crc32;
                    prev.crc32 = Some(!crc32);
                    prev.meta.missing = (flags & FLAG_CONTNEXT != 0).then_some(CONTINUES);
                    continue;
                }
                _ => {}
            }
        }
        let missing = if multi && flags & FLAG_CONTPREV != 0 {
            Some(STARTED)
        } else if multi && flags & FLAG_CONTNEXT != 0 {
            Some(CONTINUES)
        } else {
            None
        };
        let mut m = Member::new(
            name,
            kind,
            Meta {
                method: body[f + 12],
                params: le16(&body, f + 14)?,
                crc32,
                solid: flags & FLAG_SOLID != 0,
                pieces: vec![(data, add_size)],
                missing,
            },
        );
        m.size = size;
        m.packed = add_size;
        m.offset = data;
        m.crc32 = Some(!crc32);
        m.encrypted = flags & FLAG_PASSWORD != 0;
        m.mtime = time::dos(le32(&body, f)?);
        members.push(m);
    }
    Ok(MemberIndex::new(Ace, members, src))
}

impl Ace {
    fn check(member: &Member<Meta>) -> Result<()> {
        if member.encrypted {
            return Err(Error::Unsupported("encrypted ACE members".into()));
        }
        if let Some(why) = member.meta.missing {
            return Err(Error::Invalid(format!(
                "`{}` cannot be read: {why}",
                member.name
            )));
        }
        Ok(())
    }

    /// Decodes a compressed member, continuing the dictionary `dict` (solid archives).
    fn decode(
        src: &BlobReader,
        member: &Member<Meta>,
        dict: &mut decode::Dictionary,
    ) -> Result<Vec<u8>> {
        let meta = &member.meta;
        let mut payload = Vec::new();
        for &(at, len) in &meta.pieces {
            payload.extend(packed_data(src, at, len, NAME)?);
        }
        let out = match meta.method {
            0 => {
                if member.packed != member.size {
                    return Err(Error::corrupt(NAME, "stored member sizes differ"));
                }
                // Stored bytes join the dictionary of a solid archive too.
                dict.extend(&payload);
                payload
            }
            1 | 2 => decode::decode_member(&payload, member.size, meta.method == 2, dict)
                .map_err(|e| Error::corrupt(NAME, e.0))?,
            m => return Err(Error::Unsupported(format!("ACE method {m}"))),
        };
        Sum::crc32(!meta.crc32).verify(&out, NAME)?;
        Ok(out)
    }
}

impl Container for Ace {
    type Meta = Meta;

    fn method(&self, member: &Member<Meta>) -> Option<std::borrow::Cow<'static, str>> {
        Some(match member.meta.method {
            0 => "Stored".into(),
            1 => "ACE 1.0".into(),
            2 => "ACE 2.0".into(),
            m => format!("Method {m}").into(),
        })
    }

    fn open<'a>(
        &'a self,
        src: &BlobReader,
        member: &'a Member<Meta>,
    ) -> Result<Box<dyn Read + Send + 'a>> {
        Self::check(member)?;
        if member.meta.method == 0 {
            if member.packed != member.size {
                return Err(Error::corrupt(NAME, "stored member sizes differ"));
            }
            let mut raw: Box<dyn Read + Send + 'a> = Box::new(std::io::empty());
            for &(at, len) in &member.meta.pieces {
                raw = Box::new(raw.chain(section(src, at, len)?));
            }
            let sum = Sum::crc32(!member.meta.crc32);
            return Ok(Box::new(Checked::new(raw, member.size, sum, NAME)));
        }
        Ok(Box::new(Cursor::new(Self::decode(
            src,
            member,
            &mut decode::Dictionary::new(),
        )?)))
    }

    /// A solid member continues the previous member's dictionary, so each chain of solid
    /// members decodes together.
    fn runs(&self, members: &[Member<Meta>]) -> Option<Vec<Range<usize>>> {
        if !members.iter().any(|m| m.meta.solid) {
            return None;
        }
        let mut runs: Vec<Range<usize>> = Vec::new();
        for (i, m) in members.iter().enumerate() {
            match runs.last_mut() {
                Some(run) if m.meta.solid || m.kind != EntryKind::File => run.end = i + 1,
                _ => runs.push(i..i + 1),
            }
        }
        Some(runs)
    }

    fn visit_run(
        &self,
        src: &BlobReader,
        members: &[Member<Meta>],
        run: Range<usize>,
        visitor: &mut IndexVisitor<'_>,
    ) -> Result<()> {
        let mut dict = decode::Dictionary::new();
        for i in run {
            let member = &members[i];
            let entry = member.entry();
            // Unsafe names are skipped inside runs; readers find them through `entry`.
            let skip = entry.as_ref().is_err_and(Error::is_unsafe_name);
            if member.kind != EntryKind::File {
                if !skip {
                    visitor(i, entry?, &mut std::io::empty())?;
                }
                continue;
            }
            if !member.meta.solid {
                dict = decode::Dictionary::new();
            }
            Self::check(member)?;
            let out = Self::decode(src, member, &mut dict)?;
            if !skip {
                visitor(i, entry?, &mut &out[..])?;
            }
        }
        Ok(())
    }
}

/// The volumes of the multi-volume set `path` belongs to, in order (`x.ace`, `x.c00`,
/// `x.c01` ...), when there is more than one. Any volume finds the rest.
#[must_use]
pub fn volume_paths(path: &std::path::Path) -> Option<Vec<std::path::PathBuf>> {
    let ext = path.extension()?.to_str()?.to_ascii_lowercase();
    let is_volume =
        ext.len() == 3 && ext.starts_with('c') && ext[1..].bytes().all(|b| b.is_ascii_digit());
    if ext != "ace" && !is_volume {
        return None;
    }
    let first = ["ace", "ACE"]
        .into_iter()
        .map(|e| path.with_extension(e))
        .find(|p| p.is_file())?;
    // The first volume must say it is one of a set.
    let src = baler_core::io::Blob::from_file(std::fs::File::open(&first).ok()?).ok()?;
    let (_, flags, main, _) = read_header(&src.reader(), 0).ok()?;
    if main.get(3..10) != Some(b"**ACE**".as_slice()) || flags & FLAG_MULTIVOLUME == 0 {
        return None;
    }
    let mut volumes = vec![first.clone()];
    for n in 0..100 {
        let next = [format!("c{n:02}"), format!("C{n:02}")]
            .into_iter()
            .map(|e| first.with_extension(e))
            .find(|p| p.is_file());
        match next {
            Some(p) => volumes.push(p),
            None => break,
        }
    }
    (volumes.len() > 1).then_some(volumes)
}
