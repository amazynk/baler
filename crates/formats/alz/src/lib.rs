//! ALZip archives (`.alz`), the Korean format of `ESTsoft`'s ALZip: zip-like local headers
//! read front to back, each member stored, raw deflate, or ALZip's headerless bzip2
//! (`DLZ` block markers), optionally under traditional zip encryption, and checked against
//! its CRC-32. Names are UTF-8 when they decode as such, else CP949 (or the charset the
//! user chose). Split archives (`x.alz`, `x.a00`, `x.a01` ...) read as one once their
//! volumes are joined ([`volume_paths`], [`join_volumes`]).
//!
//! Layout per the CC0 description in github.com/alkegi/docs (`alz.md`), checked against
//! the real-archiver samples of its `unalz` project.

use std::{
    borrow::Cow,
    fs::File,
    io::{self, Read},
    path::{Path, PathBuf},
    sync::Arc,
};

use baler_codec_deflate::InflateReader;
use baler_core::{
    EntryKind, Error, Result,
    io::{Blob, BlobReader},
    text::Charset,
};
use baler_format_legacy::{
    Checked, Container, Member, MemberIndex, Sum,
    bzip2::{Dialect, HeaderlessBzip2},
    index::{blob_len, read_at, section},
    time,
    zipcrypto::{Decrypt, Keys},
};

const NAME: &str = "alz";
const ALZ: u32 = 0x015a_4c41;
const LOCAL: u32 = 0x015a_4c42;
const CENTRAL: u32 = 0x015a_4c43;
const END: u32 = 0x025a_4c43;
const COMMENT: u32 = 0x015a_4c45;
const SPLIT: u32 = 0x035a_4c43;
/// A volume's header (after the first) and trailer (before the last).
const VOLUME_HEADER: u64 = 8;
const VOLUME_TAIL: u64 = 16;
const MAX_VOLUMES: usize = 1000;
const MAX_MEMBERS: usize = 1 << 20;

fn bad(what: impl std::fmt::Display) -> Error {
    Error::corrupt(NAME, what)
}

fn le16(b: &[u8], at: usize) -> u16 {
    u16::from_le_bytes([b[at], b[at + 1]])
}

fn le32(b: &[u8], at: usize) -> u32 {
    u32::from_le_bytes([b[at], b[at + 1], b[at + 2], b[at + 3]])
}

/// Whether `head` starts an ALZ archive.
#[must_use]
pub fn probe(head: &[u8]) -> bool {
    head.len() >= 8 && le32(head, 0) == ALZ
}

/// How a member is stored.
#[derive(Debug, Clone, Copy)]
pub struct Meta {
    method: u8,
    /// The 12-byte encryption header is at `offset - 12`; the byte it must end with.
    check: Option<u8>,
    comment: Option<usize>,
}

#[derive(Debug)]
pub struct Alz {
    password: Option<Arc<[u8]>>,
    name_charset: Option<Charset>,
    comments: Vec<String>,
    archive_comment: Option<String>,
}

/// Opens an ALZ archive (all volumes joined, for a split one).
pub fn open(src: BlobReader) -> Result<MemberIndex<Alz>> {
    open_with(src, None, None)
}

/// Like [`open`], decrypting with `password` and decoding names that are not UTF-8 with
/// `charset` instead of CP949.
#[allow(clippy::too_many_lines)] // the record loop, straight through
pub fn open_with(
    src: BlobReader,
    password: Option<Arc<[u8]>>,
    charset: Option<Charset>,
) -> Result<MemberIndex<Alz>> {
    let len = blob_len(&src)?;
    if len < 8 || le32(&read_at(&src, 0, 8, NAME)?, 0) != ALZ {
        return Err(bad("no ALZ header"));
    }
    let tail = if len >= 24 {
        read_at(&src, len - 16, 16, NAME)?
    } else {
        vec![0; 16]
    };
    let comment_len = u64::from(le32(&tail, 4));
    let korean = Charset::from_label("cp949").expect("known charset");
    let decode = |raw: &[u8]| -> String {
        let text = match (std::str::from_utf8(raw), charset) {
            (Ok(s), _) => Cow::Borrowed(s),
            (Err(_), Some(c)) => c.decode(raw),
            (Err(_), None) => korean.decode(raw),
        };
        text.replace('\\', "/")
    };

    let mut members = Vec::new();
    let mut comments = Vec::new();
    let mut archive_comment = None;
    let mut at = 8u64;
    let mut used_charset = None;
    while at + 4 <= len {
        let sig = le32(&read_at(&src, at, 4, NAME)?, 0);
        at += 4;
        match sig {
            ALZ => at += 4,
            SPLIT => {}
            CENTRAL => at += 12,
            END => break,
            COMMENT => {
                let body = comment_len.saturating_sub(4);
                if at + body > len || body > 16 << 20 {
                    return Err(bad("the comment section runs past the end"));
                }
                let raw = read_at(&src, at, body as usize, NAME)?;
                let mut i = 0;
                while i + 6 <= raw.len() {
                    let index = le32(&raw, i);
                    let n = usize::from(le16(&raw, i + 4));
                    let text = raw
                        .get(i + 6..i + 6 + n)
                        .ok_or_else(|| bad("bad comment"))?;
                    let text = decode(text);
                    if index == u32::MAX {
                        archive_comment = Some(text);
                    } else if let Some(m) = members.get_mut(index as usize) {
                        let m: &mut Member<Meta> = m;
                        m.meta.comment = Some(comments.len());
                        comments.push(text);
                    }
                    i += 6 + n;
                }
                at += body;
            }
            LOCAL => {
                if members.len() >= MAX_MEMBERS {
                    return Err(bad("too many members"));
                }
                let h = read_at(&src, at, 9, NAME)?;
                at += 9;
                let name_len = u64::from(le16(&h, 0));
                let attr = h[2];
                let dos = le32(&h, 3);
                let flags = h[7];
                let width = match flags & 0xf0 {
                    0x00 => 0,
                    0x10 => 1,
                    0x20 => 2,
                    0x40 => 4,
                    0x80 => 8,
                    w => return Err(bad(format!("size field width {w:#x}"))),
                };
                let (mut method, mut crc, mut packed, mut size) = (0, 0, 0, 0);
                if width > 0 {
                    let v = read_at(&src, at, 6 + 2 * width, NAME)?;
                    at += 6 + 2 * width as u64;
                    method = v[0];
                    crc = le32(&v, 2);
                    let int = |b: &[u8]| b.iter().rev().fold(0u64, |a, &x| a << 8 | u64::from(x));
                    packed = int(&v[6..6 + width]);
                    size = int(&v[6 + width..6 + 2 * width]);
                }
                if name_len == 0 || name_len > 4096 {
                    return Err(bad("bad name length"));
                }
                let raw_name = read_at(&src, at, name_len as usize, NAME)?;
                at += name_len;
                if std::str::from_utf8(&raw_name).is_err() {
                    used_charset = Some(charset.unwrap_or(korean));
                }
                let encrypted = flags & 1 != 0;
                // With a data descriptor the check byte comes from the time, as in zip.
                let check = encrypted.then_some(if flags & 8 != 0 {
                    (dos >> 8) as u8
                } else {
                    (crc >> 24) as u8
                });
                if encrypted {
                    at += 12;
                }
                // Empty files have no size fields either; only the attribute marks a directory.
                let dir = attr & 0x10 != 0;
                let mut m = Member::new(
                    decode(&raw_name).trim_end_matches('/').to_owned(),
                    if dir { EntryKind::Dir } else { EntryKind::File },
                    Meta {
                        method,
                        check,
                        comment: None,
                    },
                );
                m.mtime = time::dos(dos);
                m.mode = Some(if dir {
                    0o755
                } else if attr & 1 != 0 {
                    0o444
                } else {
                    0o644
                });
                if !dir {
                    if at.checked_add(packed).is_none_or(|e| e > len) {
                        return Err(bad(format!("`{}` runs past the end", m.name)));
                    }
                    m.offset = at;
                    m.packed = packed;
                    m.size = size;
                    m.crc32 = Some(crc);
                    m.encrypted = encrypted;
                }
                at += packed;
                members.push(m);
            }
            _ if members.is_empty() => return Err(bad("unknown record")),
            // Whatever follows the members (an unknown trailer) ends the listing.
            _ => break,
        }
    }
    Ok(MemberIndex::new(
        Alz {
            password,
            name_charset: used_charset,
            comments,
            archive_comment,
        },
        members,
        src,
    ))
}

impl Container for Alz {
    type Meta = Meta;

    fn method(&self, member: &Member<Meta>) -> Option<Cow<'static, str>> {
        let m = match member.meta.method {
            0 => "Stored",
            1 => "bzip2",
            2 => "Deflate",
            _ => return Some(format!("Method {}", member.meta.method).into()),
        };
        Some(if member.encrypted {
            format!("ZipCrypto · {m}").into()
        } else {
            m.into()
        })
    }

    fn comment(&self, member: &Member<Meta>) -> Option<String> {
        member
            .meta
            .comment
            .and_then(|i| self.comments.get(i).cloned())
    }

    fn info(&self) -> baler_core::ArchiveInfo {
        baler_core::ArchiveInfo {
            comment: self.archive_comment.clone(),
            name_charset: self.name_charset,
        }
    }

    fn open<'a>(
        &'a self,
        src: &BlobReader,
        member: &'a Member<Meta>,
    ) -> Result<Box<dyn Read + Send + 'a>> {
        let raw = section(src, member.offset, member.packed)?;
        let raw: Box<dyn Read + Send> = match member.meta.check {
            None => Box::new(raw),
            Some(check) => {
                let what = member.name.clone();
                let Some(password) = &self.password else {
                    return Err(Error::PasswordRequired { what });
                };
                let mut keys = Keys::new(password);
                let header: [u8; 12] = read_at(src, member.offset - 12, 12, NAME)?
                    .try_into()
                    .expect("12 bytes");
                if keys.header(&header) != check {
                    return Err(Error::WrongPassword {
                        what,
                        or_corrupt: false,
                    });
                }
                Box::new(Decrypt::new(raw, keys))
            }
        };
        let data: Box<dyn Read + Send> = match member.meta.method {
            0 => raw,
            1 => Box::new(HeaderlessBzip2::new(raw, Dialect::Alz)),
            2 => Box::new(InflateReader::new(
                io::BufReader::new(raw),
                Some(member.size),
            )),
            m => return Err(Error::Unsupported(format!("ALZ compression method {m}"))),
        };
        Ok(Box::new(Checked::new(
            data,
            member.size,
            Sum::crc32(member.crc32.unwrap_or(0)),
            NAME,
        )))
    }
}

/// The volumes of the split archive `path` belongs to, in order (`x.alz`, `x.a00`,
/// `x.a01` ... `x.a99`, `x.b00` ...), when it is split. Any volume finds the rest.
#[must_use]
pub fn volume_paths(path: &Path) -> Option<Vec<PathBuf>> {
    let ext = path.extension()?.to_str()?;
    let lower = ext.to_ascii_lowercase();
    let b = lower.as_bytes();
    let is_volume =
        b.len() == 3 && b[0].is_ascii_lowercase() && b[1..].iter().all(u8::is_ascii_digit);
    if lower != "alz" && !is_volume {
        return None;
    }
    let first = ["alz", "ALZ"]
        .into_iter()
        .map(|e| path.with_extension(e))
        .find(|p| p.is_file())?;
    let mut head = [0u8; 4];
    File::open(&first).ok()?.read_exact(&mut head).ok()?;
    if le32(&head, 0) != ALZ {
        return None;
    }
    let mut volumes = vec![first.clone()];
    for i in 0..MAX_VOLUMES - 1 {
        let letter = char::from(b'a' + (i / 100) as u8);
        let ext = format!("{letter}{:02}", i % 100);
        let next = [ext.clone(), ext.to_ascii_uppercase()]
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

/// The volumes of a split archive as one archive: each volume's 8-byte header (after the
/// first) and 16-byte trailer (before the last) left out.
pub fn join_volumes(files: Vec<File>) -> io::Result<Blob> {
    let count = files.len();
    let mut parts = Vec::with_capacity(count);
    for (i, f) in files.into_iter().enumerate() {
        let blob = Blob::from_file(f)?;
        let start = if i == 0 { 0 } else { VOLUME_HEADER };
        let end = if i + 1 == count {
            blob.len()
        } else {
            blob.len().saturating_sub(VOLUME_TAIL)
        };
        parts.push(blob.slice(start, end.saturating_sub(start)));
    }
    Ok(Blob::concat(parts))
}
