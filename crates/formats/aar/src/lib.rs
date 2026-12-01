//! Apple Archive (`.aar`, `.yaa`), the format of macOS's `aa` tool and of OTA updates:
//! entries one after another, each an `AA01` (or older `YAA1`) header of typed fields —
//! a three-letter key and a type letter (`TYP`, `PAT`, `LNK`, `MOD`, `UID`, `GID`, `MTM`,
//! hashes) — followed by the blobs its fields declare (`DAT` holds a file's contents;
//! extended attributes and ACLs come as other blobs and are skipped). A compressed `.aar`
//! is this inside Apple's block container, which the engine peels first (`pbzx` codec).
//! When an entry carries a SHA-1 or SHA-256 of its data (`SH1`, `SH2`), it is checked.
//!
//! Layout per libNeoAppleArchive (MIT), the open reimplementation of `libAppleArchive`.

use std::{
    borrow::Cow,
    io::{self, Read},
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use baler_core::{EntryKind, Error, Result, io::BlobReader};
use baler_format_legacy::{
    Checked, Container, Member, MemberIndex, Sum,
    index::{blob_len, read_at, section},
};
use sha1::Digest;

const NAME: &str = "aar";
const MAX_MEMBERS: usize = 1 << 22;

fn bad(what: impl std::fmt::Display) -> Error {
    Error::corrupt(NAME, what)
}

/// Whether `head` starts an Apple Archive.
#[must_use]
pub fn probe(head: &[u8]) -> bool {
    head.len() >= 6
        && (head.starts_with(b"AA01") || head.starts_with(b"YAA1"))
        && u16::from_le_bytes([head[4], head[5]]) >= 6
}

/// A hash of a member's data to check.
#[derive(Debug, Clone)]
pub enum Hash {
    Sha1([u8; 20]),
    Sha256([u8; 32]),
}

#[derive(Debug, Clone, Default)]
pub struct Meta {
    hash: Option<Hash>,
}

#[derive(Debug)]
pub struct Aar;

/// One field's value.
enum Value<'a> {
    Uint(u64),
    Bytes(&'a [u8]),
    Time(SystemTime),
    Blob(u64),
    Flag,
}

/// The fields of one header, after the magic and size.
fn fields(h: &[u8]) -> Result<Vec<([u8; 3], Value<'_>)>> {
    let mut out = Vec::new();
    let mut i = 6;
    while i < h.len() {
        let key: [u8; 3] = h
            .get(i..i + 3)
            .ok_or_else(|| bad("truncated field"))?
            .try_into()
            .expect("3 bytes");
        let ty = *h.get(i + 3).ok_or_else(|| bad("truncated field"))?;
        i += 4;
        let take = |n: usize, i: &mut usize| -> Result<&[u8]> {
            let v = h.get(*i..*i + n).ok_or_else(|| bad("truncated field"))?;
            *i += n;
            Ok(v)
        };
        let uint = |b: &[u8]| b.iter().rev().fold(0u64, |a, &x| a << 8 | u64::from(x));
        let value = match ty {
            b'*' => Value::Flag,
            b'1' => Value::Uint(uint(take(1, &mut i)?)),
            b'2' => Value::Uint(uint(take(2, &mut i)?)),
            b'4' => Value::Uint(uint(take(4, &mut i)?)),
            b'8' => Value::Uint(uint(take(8, &mut i)?)),
            b'A' => Value::Blob(uint(take(2, &mut i)?)),
            b'B' => Value::Blob(uint(take(4, &mut i)?)),
            b'C' => Value::Blob(uint(take(8, &mut i)?)),
            b'F' => Value::Bytes(take(4, &mut i)?),
            b'G' => Value::Bytes(take(20, &mut i)?),
            b'H' => Value::Bytes(take(32, &mut i)?),
            b'I' => Value::Bytes(take(48, &mut i)?),
            b'J' => Value::Bytes(take(64, &mut i)?),
            b'S' | b'T' => {
                let v = take(if ty == b'S' { 8 } else { 12 }, &mut i)?;
                let secs = i64::from_le_bytes(v[..8].try_into().expect("8 bytes"));
                let nanos = if ty == b'T' {
                    u32::from_le_bytes(v[8..12].try_into().expect("4 bytes")).min(999_999_999)
                } else {
                    0
                };
                let t = if secs >= 0 {
                    UNIX_EPOCH.checked_add(Duration::new(secs.unsigned_abs(), nanos))
                } else {
                    UNIX_EPOCH.checked_sub(Duration::from_secs(secs.unsigned_abs()))
                };
                t.map_or(Value::Flag, Value::Time)
            }
            b'P' => {
                let n = usize::from(u16::from_le_bytes(take(2, &mut i)?.try_into().expect("2")));
                Value::Bytes(take(n, &mut i)?)
            }
            t => {
                return Err(bad(format!(
                    "field `{}` has unknown type `{}`",
                    String::from_utf8_lossy(&key),
                    char::from(t).escape_default()
                )));
            }
        };
        out.push((key, value));
    }
    Ok(out)
}

/// Text from a string field, trailing NULs dropped.
fn text(b: &[u8]) -> String {
    String::from_utf8_lossy(b).trim_end_matches('\0').to_owned()
}

/// Parses every entry; member data is read on demand.
pub fn open(src: BlobReader) -> Result<MemberIndex<Aar>> {
    let len = blob_len(&src)?;
    let mut members = Vec::new();
    let mut at = 0u64;
    while at < len {
        if members.len() >= MAX_MEMBERS {
            return Err(bad("too many entries"));
        }
        let head = read_at(&src, at, 6.min((len - at) as usize), NAME)?;
        if !probe(&head) {
            if members.is_empty() {
                return Err(bad("no Apple Archive header"));
            }
            return Err(bad(format!("no entry header at {at}")));
        }
        let size = u64::from(u16::from_le_bytes([head[4], head[5]]));
        let h = read_at(&src, at, size as usize, NAME)?;
        let mut blobs = at + size;
        let mut kind = None;
        let mut path = None;
        let mut link = None;
        let mut mode = None;
        let mut mtime = None;
        let mut data = None;
        let mut hash = None;
        for (key, value) in fields(&h)? {
            match (&key, value) {
                (b"TYP", Value::Uint(t)) => kind = Some(t),
                (b"PAT", Value::Bytes(p)) => path = Some(text(p)),
                (b"LNK", Value::Bytes(p)) => link = Some(text(p)),
                (b"MOD", Value::Uint(m)) => mode = Some((m & 0o7777) as u32),
                (b"MTM", Value::Time(t)) => mtime = Some(t),
                (b"SH1", Value::Bytes(d)) if d.len() == 20 => {
                    hash = Some(Hash::Sha1(d.try_into().expect("20 bytes")));
                }
                (b"SH2", Value::Bytes(d)) if d.len() == 32 => {
                    hash = Some(Hash::Sha256(d.try_into().expect("32 bytes")));
                }
                (key, Value::Blob(n)) => {
                    // Blobs follow the header in field order; only `DAT` is the contents.
                    if key == b"DAT" {
                        data = Some((blobs, n));
                    }
                    blobs = blobs.checked_add(n).ok_or_else(|| bad("blob too large"))?;
                }
                _ => {}
            }
        }
        if blobs > len {
            return Err(bad("an entry's data runs past the end"));
        }
        at = blobs;
        let Some(path) = path else { continue };
        // The archive's root (an empty path) is not an entry of its own.
        let path = path
            .trim_start_matches("./")
            .trim_end_matches('/')
            .to_owned();
        if path.is_empty() || path == "." {
            continue;
        }
        let kind = match kind.map(|t| t as u8) {
            Some(b'D') => EntryKind::Dir,
            Some(b'L') => EntryKind::Symlink(link.unwrap_or_default()),
            Some(b'H') => link
                .as_deref()
                .and_then(|l| baler_core::ArchivePath::new(l.trim_start_matches("./")).ok())
                .map_or(EntryKind::Special, EntryKind::Hardlink),
            Some(b'F') | None => EntryKind::File,
            Some(_) => EntryKind::Special,
        };
        let is_file = kind == EntryKind::File;
        let mut m = Member::new(path, kind, Meta { hash });
        m.mode = mode;
        m.mtime = mtime;
        if is_file && let Some((offset, size)) = data {
            m.offset = offset;
            m.size = size;
            m.packed = size;
        }
        members.push(m);
    }
    Ok(MemberIndex::new(Aar, members, src))
}

/// Checks a hash at the end of the data.
struct Hashed<R> {
    inner: R,
    state: HashState,
}

enum HashState {
    Sha1(sha1::Sha1, [u8; 20]),
    Sha256(sha2::Sha256, [u8; 32]),
    Done,
}

impl<R: Read> Read for Hashed<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let n = self.inner.read(buf)?;
        if n > 0 {
            match &mut self.state {
                HashState::Sha1(h, _) => h.update(&buf[..n]),
                HashState::Sha256(h, _) => h.update(&buf[..n]),
                HashState::Done => {}
            }
            return Ok(n);
        }
        let ok = match std::mem::replace(&mut self.state, HashState::Done) {
            HashState::Sha1(h, want) => h.finalize()[..] == want,
            HashState::Sha256(h, want) => h.finalize()[..] == want,
            HashState::Done => true,
        };
        if ok {
            Ok(0)
        } else {
            Err(bad("hash mismatch").into())
        }
    }
}

impl Container for Aar {
    type Meta = Meta;

    fn method(&self, member: &Member<Meta>) -> Option<Cow<'static, str>> {
        (member.kind == EntryKind::File).then(|| "Stored".into())
    }

    fn open<'a>(
        &'a self,
        src: &BlobReader,
        member: &'a Member<Meta>,
    ) -> Result<Box<dyn Read + Send + 'a>> {
        let data = Checked::new(
            section(src, member.offset, member.size)?,
            member.size,
            Sum::None,
            NAME,
        );
        let state = match &member.meta.hash {
            Some(Hash::Sha1(d)) => HashState::Sha1(sha1::Sha1::new(), *d),
            Some(Hash::Sha256(d)) => HashState::Sha256(sha2::Sha256::new(), *d),
            None => return Ok(Box::new(data)),
        };
        Ok(Box::new(Hashed { inner: data, state }))
    }
}
