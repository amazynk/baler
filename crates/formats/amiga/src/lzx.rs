//! Amiga LZX archives: a 10-byte info header, then entries (31-byte header, name, comment,
//! data). Merged groups share one compressed stream that follows the group's last entry.
//! Each file is checked against its CRC-32. Layout per unarc-rs's `doc/lzx.md` and binid's
//! `amiga_lzx_content.rs`; the LZX decoder is ported from unarc-rs (see [`crate::lzxdec`]).

use std::{
    io::{self, Read},
    ops::Range,
};

use baler_core::{
    EntryKind, Error, Result,
    io::BlobReader,
    time::{Civil, to_system_time},
};
use baler_format_legacy::{
    Checked, Container, IndexVisitor, Member, MemberIndex, Sum,
    index::{blob_len, read_at, section},
};

const NAME: &str = "lzx";
const MAX_MEMBERS: usize = 1 << 20;

#[derive(Debug, Clone)]
pub struct Meta {
    /// The stream this member is part of: offset, packed size, method, total size.
    stream: (u64, u64, u8, u64),
    /// Where the member starts in its stream's output.
    start: u64,
    crc: u32,
}

#[derive(Debug)]
pub struct AmigaLzx;

fn le32(b: &[u8], at: usize) -> u32 {
    u32::from_le_bytes(b[at..at + 4].try_into().expect("4 bytes"))
}

fn date(raw: u32) -> Option<std::time::SystemTime> {
    let y = (raw >> 17) & 63;
    let year = match y {
        8..=29 => y + 1970,
        58..=63 => y + 1942,
        30..=57 => y + 1976,
        _ => y + 2034,
    };
    to_system_time(Civil {
        year: i64::from(year),
        month: ((raw >> 23) & 15) as u8 + 1,
        day: (raw >> 27) as u8,
        hour: ((raw >> 12) & 31) as u8,
        minute: ((raw >> 6) & 63) as u8,
        second: (raw & 63) as u8,
    })
}

pub fn open(src: BlobReader) -> Result<MemberIndex<AmigaLzx>> {
    let total = blob_len(&src)?;
    let head = read_at(&src, 0, 10, NAME)?;
    if &head[0..3] != b"LZX" {
        return Err(Error::corrupt(NAME, "not an LZX archive"));
    }
    let mut members: Vec<Member<Meta>> = Vec::new();
    // Members waiting for their merged group's stream.
    let mut group: Vec<usize> = Vec::new();
    let mut pos = 10u64;
    while pos + 31 <= total {
        if members.len() >= MAX_MEMBERS {
            return Err(Error::corrupt(NAME, "too many members"));
        }
        let h = read_at(&src, pos, 31, NAME)?;
        let (name_len, comment_len) = (usize::from(h[30]), usize::from(h[14]));
        let var = read_at(&src, pos + 31, name_len + comment_len, NAME)?;
        let mut crc = crc32fast::Hasher::new();
        let mut zeroed = h.clone();
        zeroed[26..30].fill(0);
        crc.update(&zeroed);
        crc.update(&var);
        if crc.finalize() != le32(&h, 26) {
            return Err(Error::corrupt(NAME, "entry header CRC mismatch"));
        }
        let size = u64::from(le32(&h, 2));
        let packed = u64::from(le32(&h, 6));
        let data = pos + 31 + (name_len + comment_len) as u64;
        pos = data + packed;
        if pos > total {
            return Err(Error::corrupt(
                NAME,
                "member data runs past the end of the archive",
            ));
        }
        let raw = &var[..name_len];
        let name: String = raw.iter().map(|&b| char::from(b)).collect();
        let kind = if name.ends_with('/') {
            EntryKind::Dir
        } else {
            EntryKind::File
        };
        let merged = h[12] & 1 != 0;
        let mut m = Member::new(
            name,
            kind,
            Meta {
                stream: (0, 0, h[11], 0),
                start: 0,
                crc: le32(&h, 22),
            },
        );
        m.size = size;
        m.mtime = date(u32::from_be_bytes(h[18..22].try_into().expect("4 bytes")));
        let index = members.len();
        members.push(m);
        if packed == 0 && (merged || size > 0) {
            group.push(index);
            continue;
        }
        // This entry closes a stream: itself plus any members waiting for one.
        group.push(index);
        let mut start = 0;
        for &i in &group {
            members[i].meta.start = start;
            start += members[i].size;
        }
        for &i in &group {
            members[i].meta.stream = (data, packed, h[11], start);
        }
        group.clear();
    }
    if group.iter().any(|&i| members[i].size > 0) {
        return Err(Error::corrupt(NAME, "merged group has no data"));
    }
    for m in &mut members {
        m.packed = m.meta.stream.1;
        m.crc32 = Some(m.meta.crc);
    }
    Ok(MemberIndex::new(AmigaLzx, members, src))
}

/// A stream's decoded bytes.
fn stream(
    src: &BlobReader,
    (offset, packed, method, size): (u64, u64, u8, u64),
) -> Result<Box<dyn Read + Send>> {
    let raw = section(src, offset, packed)?;
    match method {
        0 => {
            if packed != size {
                return Err(Error::corrupt(NAME, "stored stream sizes differ"));
            }
            Ok(Box::new(raw))
        }
        2 => Ok(Box::new(crate::lzxdec::LzxReader::new(raw, packed, size))),
        m => Err(Error::Unsupported(format!("LZX pack mode {m}"))),
    }
}

impl Container for AmigaLzx {
    type Meta = Meta;

    fn method(&self, member: &Member<Meta>) -> Option<std::borrow::Cow<'static, str>> {
        Some(match member.meta.stream.2 {
            0 => "Stored".into(),
            2 => "LZX".into(),
            m => format!("Pack mode {m}").into(),
        })
    }

    fn open<'a>(
        &'a self,
        src: &BlobReader,
        member: &'a Member<Meta>,
    ) -> Result<Box<dyn Read + Send + 'a>> {
        let mut s = stream(src, member.meta.stream)?;
        io::copy(&mut (&mut s).take(member.meta.start), &mut io::sink())?;
        Ok(Box::new(Checked::new(
            s.take(member.size),
            member.size,
            Sum::crc32(member.meta.crc),
            NAME,
        )))
    }

    /// Members of a merged group decode together.
    fn runs(&self, members: &[Member<Meta>]) -> Option<Vec<Range<usize>>> {
        let mut runs: Vec<Range<usize>> = Vec::new();
        for (i, m) in members.iter().enumerate() {
            match runs.last_mut() {
                Some(r)
                    if members[r.start].meta.stream.0 == m.meta.stream.0 && m.meta.stream.1 > 0 =>
                {
                    r.end = i + 1;
                }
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
        let first = &members[run.start];
        if first.meta.stream.1 == 0 {
            for i in run {
                match baler_format_legacy::index::visit_one(self, src, &members[i], &mut |e, r| {
                    visitor(i, e, r)
                }) {
                    // Unsafe names are skipped; readers find them through `entry`.
                    Err(e) if e.is_unsafe_name() && members[i].entry().is_err() => {}
                    other => other?,
                }
            }
            return Ok(());
        }
        let mut s = stream(src, first.meta.stream)?;
        io::copy(&mut (&mut s).take(first.meta.start), &mut io::sink())?;
        for i in run {
            let m = &members[i];
            let entry = match m.entry() {
                Ok(entry) => Some(entry),
                // Unsafe names are skipped (their data still checked); readers find them
                // through `entry`.
                Err(e) if e.is_unsafe_name() => None,
                Err(e) => return Err(e),
            };
            if m.kind != EntryKind::File {
                if let Some(entry) = entry {
                    visitor(i, entry, &mut io::empty())?;
                }
                continue;
            }
            let mut data =
                Checked::new((&mut s).take(m.size), m.size, Sum::crc32(m.meta.crc), NAME);
            if let Some(entry) = entry {
                visitor(i, entry, &mut data)?;
            }
            io::copy(&mut data, &mut io::sink())?;
        }
        Ok(())
    }
}
