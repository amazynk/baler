//! Raw access to the entries of an existing zip, so an edit can copy their compressed bytes
//! (and any encryption) verbatim instead of recompressing them.

use std::io::{Read, Seek, SeekFrom};

use baler_core::{Error, Result, text::Charset};

use crate::{
    crypt::{self, Encryption},
    names,
};

pub(crate) const LOCAL_SIG: u32 = 0x0403_4b50;
const CENTRAL_SIG: u32 = 0x0201_4b50;
pub(crate) const END_SIG: u32 = 0x0605_4b50;
const ZIP64_END_SIG: u32 = 0x0606_4b50;
const ZIP64_LOCATOR_SIG: u32 = 0x0706_4b50;
const DESCRIPTOR_SIG: u32 = 0x0807_4b50;
pub(crate) const ZIP64_EXTRA: u16 = 0x0001;
/// Info-ZIP Unicode Path: holds a copy of the name, so it must go when the name changes.
pub(crate) const UNICODE_PATH_EXTRA: u16 = 0x7075;
/// End record plus the largest possible comment.
const MAX_END_SEARCH: u64 = 22 + 0xFFFF;

/// One entry of an existing archive, as its central directory describes it.
#[derive(Debug, Clone)]
pub struct RawEntry {
    pub(crate) name: Vec<u8>,
    pub(crate) made_by: u16,
    pub(crate) needed: u16,
    pub(crate) flags: u16,
    pub(crate) method: u16,
    pub(crate) dos: (u16, u16),
    pub(crate) crc: u32,
    pub(crate) compressed: u64,
    pub(crate) size: u64,
    pub(crate) internal: u16,
    pub(crate) external: u32,
    /// Extra fields without the zip64 one, which is rebuilt for the new offsets.
    pub(crate) extra: Vec<u8>,
    pub(crate) comment: Vec<u8>,
    /// Absolute position of the local header in the source.
    pub(crate) header_start: u64,
}

impl RawEntry {
    /// The stored name, `/`-terminated for directories.
    #[must_use]
    pub fn name(&self) -> &[u8] {
        &self.name
    }

    #[must_use]
    pub fn is_dir(&self) -> bool {
        const S_IFMT: u32 = 0o170_000;
        const S_IFDIR: u32 = 0o040_000;
        let unix = self.made_by >> 8 == 3 && (self.external >> 16) & S_IFMT == S_IFDIR;
        self.name.ends_with(b"/") || unix
    }

    #[must_use]
    pub fn compressed_size(&self) -> u64 {
        self.compressed
    }

    #[must_use]
    pub fn size(&self) -> u64 {
        self.size
    }

    #[must_use]
    pub fn is_encrypted(&self) -> bool {
        self.flags & 1 != 0
    }
}

/// The central directory of an existing archive.
#[derive(Debug)]
pub struct RawZip {
    entries: Vec<RawEntry>,
    comment: Vec<u8>,
    pub(crate) layout: Layout,
}

/// Where the archive's parts lie in the source, for [`crate::audit`].
#[derive(Debug, Clone, Copy)]
pub(crate) struct Layout {
    /// Absolute start of the central directory.
    pub cd_start: u64,
    /// Absolute end of the end record and its comment, as stated.
    pub end: u64,
    /// Length of the source.
    pub len: u64,
}

impl RawZip {
    pub fn read<R: Read + Seek>(source: &mut R) -> Result<Self> {
        let len = source.seek(SeekFrom::End(0))?;
        let tail_len = len.min(MAX_END_SEARCH);
        let tail = read_at(source, len - tail_len, tail_len as usize)?;
        let end = (0..tail.len().saturating_sub(21))
            .rev()
            .find(|&i| u32_at(&tail, i) == END_SIG)
            .ok_or_else(|| corrupt("no end of central directory record"))?;
        let end_pos = len - tail_len + end as u64;
        if u16_at(&tail, end + 4) != 0 || u16_at(&tail, end + 6) != 0 {
            return Err(Error::Unsupported(
                "editing split (spanned) zip archives".into(),
            ));
        }
        let comment_len = usize::from(u16_at(&tail, end + 20));
        let comment = tail[end + 22..(end + 22 + comment_len).min(tail.len())].to_vec();
        let mut count = u64::from(u16_at(&tail, end + 10));
        let mut cd_size = u64::from(u32_at(&tail, end + 12));
        let mut cd_offset = u64::from(u32_at(&tail, end + 16));
        let mut cd_end = end_pos;
        if end_pos >= 20 {
            let locator = read_at(source, end_pos - 20, 20)?;
            if u32_at(&locator, 0) == ZIP64_LOCATOR_SIG {
                let at = u64_at(&locator, 8);
                let z = read_at(source, at, 56)?;
                if u32_at(&z, 0) != ZIP64_END_SIG {
                    return Err(corrupt("bad zip64 end record"));
                }
                count = u64_at(&z, 32);
                cd_size = u64_at(&z, 40);
                cd_offset = u64_at(&z, 48);
                cd_end = at;
            }
        }
        // Data prepended to the archive (self-extractors) shifts every stored offset.
        let shift = cd_end
            .checked_sub(cd_size)
            .and_then(|start| start.checked_sub(cd_offset))
            .ok_or_else(|| corrupt("central directory out of bounds"))?;
        let cd = read_at(
            source,
            cd_offset + shift,
            usize::try_from(cd_size).unwrap_or(0),
        )?;
        let mut entries = Vec::with_capacity(usize::try_from(count).unwrap_or(0).min(1 << 20));
        let mut at = 0;
        while at + 46 <= cd.len() && u32_at(&cd, at) == CENTRAL_SIG {
            let (entry, next) = parse_central(&cd, at, shift)?;
            entries.push(entry);
            at = next;
        }
        if entries.len() as u64 != count && count != 0xFFFF {
            return Err(corrupt("central directory entry count mismatch"));
        }
        let layout = Layout {
            cd_start: cd_offset + shift,
            end: end_pos + 22 + comment_len as u64,
            len,
        };
        Ok(Self {
            entries,
            comment,
            layout,
        })
    }

    #[must_use]
    pub fn entries(&self) -> &[RawEntry] {
        &self.entries
    }

    /// The archive comment as stored.
    #[must_use]
    pub fn comment(&self) -> &[u8] {
        &self.comment
    }

    /// Every entry's name decoded as [`crate::ZipIndex`] decodes it (Info-ZIP Unicode Path
    /// fields, the UTF-8 flag, else the detected or forced charset), in entry order.
    #[must_use]
    pub fn names(&self, force: Option<Charset>) -> Vec<String> {
        let effective: Vec<(&[u8], u16)> = self
            .entries
            .iter()
            .map(|e| match unicode_path(e) {
                Some(path) => (path, e.flags | names::UTF8_FLAG),
                None => (&e.name[..], e.flags),
            })
            .collect();
        let charset = names::choose(
            effective
                .iter()
                .zip(&self.entries)
                .map(|(&(name, flags), e)| names::Stored {
                    name,
                    flags,
                    made_by: e.made_by,
                }),
            force,
        );
        effective
            .iter()
            .map(|&(name, flags)| names::decode(name, flags, charset).into_owned())
            .collect()
    }

    /// Checks `password` against the encrypted entries' check values (the first few; AES
    /// has a 2-byte verifier, `ZipCrypto` one byte per entry). `None` when there is nothing
    /// to check it against.
    pub fn check_password<R: Read + Seek>(
        &self,
        source: &mut R,
        password: &[u8],
    ) -> Result<Option<bool>> {
        const MAX_CHECKED: usize = 4;
        let mut checked = 0;
        for entry in self
            .entries
            .iter()
            .filter(|e| e.is_encrypted() && e.compressed > 0)
        {
            let local = local(source, entry)?;
            let h = &local.header;
            let flags = u16_at(h, 6);
            let extra = &h[30 + usize::from(u16_at(h, 26))..];
            let matches = match Encryption::of(flags, u16_at(h, 8), extra) {
                Ok(Encryption::ZipCrypto) => {
                    let head = read_at(source, local.data_start, 12)?;
                    let checks = crypt::zipcrypto_checks(flags, entry.crc, u16_at(h, 10));
                    let head: &[u8; 12] = head[..].try_into().expect("12 bytes");
                    crypt::zipcrypto_matches(head, password, checks)
                }
                Ok(Encryption::Aes(info)) => {
                    let head = read_at(source, local.data_start, info.salt_len() + 2)?;
                    crypt::aes_matches(&head, password, info)
                }
                _ => continue,
            };
            if !matches {
                return Ok(Some(false));
            }
            checked += 1;
            if checked == MAX_CHECKED {
                break;
            }
        }
        Ok((checked > 0).then_some(true))
    }
}

/// The Info-ZIP Unicode Path (0x7075) of an entry, when its CRC matches the stored name.
pub(crate) fn unicode_path(entry: &RawEntry) -> Option<&[u8]> {
    extra_fields(&entry.extra)
        .find(|(id, ..)| *id == UNICODE_PATH_EXTRA)
        .and_then(|(_, body, _)| {
            let (head, path) = body.split_at_checked(5)?;
            (head[0] == 1
                && u32_at(head, 1) == crc32fast::hash(&entry.name)
                && std::str::from_utf8(path).is_ok())
            .then_some(path)
        })
}

fn parse_central(cd: &[u8], at: usize, shift: u64) -> Result<(RawEntry, usize)> {
    let name_len = usize::from(u16_at(cd, at + 28));
    let extra_len = usize::from(u16_at(cd, at + 30));
    let comment_len = usize::from(u16_at(cd, at + 32));
    let name_at = at + 46;
    let next = name_at + name_len + extra_len + comment_len;
    if next > cd.len() {
        return Err(corrupt("truncated central directory"));
    }
    let extra_raw = &cd[name_at + name_len..name_at + name_len + extra_len];
    let mut size = u64::from(u32_at(cd, at + 24));
    let mut compressed = u64::from(u32_at(cd, at + 20));
    let mut offset = u64::from(u32_at(cd, at + 42));
    let mut extra = Vec::with_capacity(extra_raw.len());
    for (id, body, whole) in extra_fields(extra_raw) {
        if id != ZIP64_EXTRA {
            extra.extend_from_slice(whole);
            continue;
        }
        let mut values = body
            .as_chunks::<8>()
            .0
            .iter()
            .map(|c| u64::from_le_bytes(*c));
        for field in [&mut size, &mut compressed, &mut offset] {
            if *field == u64::from(u32::MAX) {
                *field = values
                    .next()
                    .ok_or_else(|| corrupt("short zip64 extra field"))?;
            }
        }
    }
    Ok((
        RawEntry {
            name: cd[name_at..name_at + name_len].to_vec(),
            made_by: u16_at(cd, at + 4),
            needed: u16_at(cd, at + 6),
            flags: u16_at(cd, at + 8),
            method: u16_at(cd, at + 10),
            dos: (u16_at(cd, at + 12), u16_at(cd, at + 14)),
            crc: u32_at(cd, at + 16),
            compressed,
            size,
            internal: u16_at(cd, at + 36),
            external: u32_at(cd, at + 38),
            extra,
            comment: cd[next - comment_len..next].to_vec(),
            header_start: offset + shift,
        },
        next,
    ))
}

/// Where an entry's bytes live in the source, from its local header.
pub(crate) struct Local {
    pub header: Vec<u8>,
    pub data_start: u64,
    /// Compressed data plus any data descriptor.
    pub body_len: u64,
}

pub(crate) fn local<R: Read + Seek>(source: &mut R, entry: &RawEntry) -> Result<Local> {
    let fixed = read_at(source, entry.header_start, 30)?;
    if u32_at(&fixed, 0) != LOCAL_SIG {
        return Err(corrupt("bad local header"));
    }
    let var = usize::from(u16_at(&fixed, 26)) + usize::from(u16_at(&fixed, 28));
    let mut header = fixed;
    header.extend_from_slice(&read_at(source, entry.header_start + 30, var)?);
    let data_start = entry.header_start + header.len() as u64;
    let mut body_len = entry.compressed;
    if entry.flags & 8 != 0 {
        let local_extra = &header[30 + usize::from(u16_at(&header, 26))..];
        let zip64 = extra_fields(local_extra).any(|(id, ..)| id == ZIP64_EXTRA)
            || entry.compressed >= u64::from(u32::MAX)
            || entry.size >= u64::from(u32::MAX);
        let sig = read_at(source, data_start + entry.compressed, 4)?;
        let signed = u32_at(&sig, 0) == DESCRIPTOR_SIG;
        body_len += u64::from(signed) * 4 + 4 + if zip64 { 16 } else { 8 };
    }
    Ok(Local {
        header,
        data_start,
        body_len,
    })
}

/// `(id, body, whole field)` for each well-formed extra field.
pub(crate) fn extra_fields(extra: &[u8]) -> impl Iterator<Item = (u16, &[u8], &[u8])> {
    let mut at = 0;
    std::iter::from_fn(move || {
        if at + 4 > extra.len() {
            return None;
        }
        let id = u16_at(extra, at);
        let len = usize::from(u16_at(extra, at + 2));
        let end = (at + 4 + len).min(extra.len());
        let field = (id, &extra[at + 4..end], &extra[at..end]);
        at = end;
        Some(field)
    })
}

/// Drops the extra fields `drop` names.
pub(crate) fn without(extra: &[u8], drop: &[u16]) -> Vec<u8> {
    extra_fields(extra)
        .filter(|(id, ..)| !drop.contains(id))
        .flat_map(|(_, _, whole)| whole.iter().copied())
        .collect()
}

pub(crate) fn read_at<R: Read + Seek>(source: &mut R, at: u64, len: usize) -> Result<Vec<u8>> {
    source.seek(SeekFrom::Start(at))?;
    let mut buf = vec![0; len];
    source
        .read_exact(&mut buf)
        .map_err(|_| corrupt("truncated archive"))?;
    Ok(buf)
}

pub(crate) fn u16_at(b: &[u8], at: usize) -> u16 {
    u16::from_le_bytes([b[at], b[at + 1]])
}

pub(crate) fn u32_at(b: &[u8], at: usize) -> u32 {
    u32::from_le_bytes(b[at..at + 4].try_into().expect("4 bytes"))
}

pub(crate) fn u64_at(b: &[u8], at: usize) -> u64 {
    u64::from_le_bytes(b[at..at + 8].try_into().expect("8 bytes"))
}

fn corrupt(detail: &str) -> Error {
    Error::corrupt("zip", detail)
}
