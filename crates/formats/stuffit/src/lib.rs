//! Classic Mac archives: `StuffIt` 1.5-4.x (`SIT!`), `StuffIt` 5 and `PackIt`.
//!
//! A Mac file has a data fork and a resource fork. The data fork becomes the file; a
//! non-empty resource fork (with the Finder type, creator and flags) becomes an
//! `AppleDouble` file `._name` beside it, the convention macOS itself uses on file systems
//! without forks, so nothing is lost and other systems see ordinary files.
//!
//! Methods: stored, `StuffIt` method 5 (LZAH), 13 (LZ + Huffman) and 15 (Arsenic), `PackIt` stored
//! (`PMag`) and Huffman (`PMa4`). Every fork is checked against its CRC-16. Parsing and the
//! method-13 and `PackIt` decoders are adapted from binid's `stuffit*.rs` and
//! `packit_content.rs` (same author, MIT OR Apache-2.0); Arsenic is compcol's decoder.

mod method13;
mod method13_tables;
mod packit;
mod sit5;

use std::io::{Cursor, Read};

use baler_core::{EntryKind, Error, Result, io::BlobReader};
use baler_format_legacy::{
    Checked, Container, Member, MemberIndex, Sum,
    crc::crc16_arc,
    index::{blob_len, packed_data, read_at},
    time,
};

/// Declared sizes come from untrusted headers: reserve at most this much up front and
/// let the output grow as it is actually decoded.
const PREALLOC: usize = 1 << 20;

const NAME: &str = "stuffit";
const MAX_MEMBERS: usize = 1 << 20;

/// One fork's storage.
#[derive(Debug, Clone, Copy)]
pub struct Fork {
    pub method: u8,
    pub offset: u64,
    pub packed: u64,
    pub size: u64,
    pub crc: u16,
}

#[derive(Debug, Clone)]
pub enum Meta {
    /// A `StuffIt` fork; `finder` is set for resource forks, which come out as `AppleDouble`.
    Sit {
        fork: Fork,
        finder: Option<[u8; 32]>,
    },
    /// A `PackIt` fork: the record and which fork.
    PackIt {
        record: u64,
        huffman: bool,
        resource: bool,
        finder: Option<[u8; 32]>,
    },
    Dir,
}

#[derive(Debug)]
pub struct Mac;

/// Mac OS Roman text (control characters kept as is).
pub(crate) fn mac_roman(bytes: &[u8]) -> String {
    const HIGH: &str = "ÄÅÇÉÑÖÜáàâäãåçéèêëíìîïñóòôöõúùûü†°¢£§•¶ß®©™´¨≠ÆØ∞±≤≥¥µ∂∑∏π∫ªºΩæø¿¡¬√ƒ≈∆«»…\u{a0}ÀÃÕŒœ–—“”‘’÷◊ÿŸ⁄€‹›ﬁﬂ‡·‚„‰ÂÊÁËÈÍÎÏÌÓÔ\u{f8ff}ÒÚÛÙıˆ˜¯˘˙˚¸˝˛ˇ";
    let high: Vec<char> = HIGH.chars().collect();
    bytes
        .iter()
        .map(|&b| {
            if b < 0x80 {
                char::from(b)
            } else {
                high[usize::from(b - 0x80)]
            }
        })
        .collect()
}

/// A Mac name as one path component: `/` is legal in Mac names and becomes `:`.
pub(crate) fn component(bytes: &[u8]) -> String {
    mac_roman(bytes).replace('/', ":")
}

/// Finder info: type, creator, flags (the rest of the 32 bytes stays zero).
pub(crate) fn finder(file_type: &[u8], creator: &[u8], flags: u16) -> [u8; 32] {
    let mut f = [0u8; 32];
    f[0..4].copy_from_slice(file_type);
    f[4..8].copy_from_slice(creator);
    f[8..10].copy_from_slice(&flags.to_be_bytes());
    f
}

/// The `AppleDouble` (version 2) header for a resource fork of `len` bytes.
pub(crate) fn apple_double(finder: &[u8; 32], len: u64) -> Vec<u8> {
    let mut h = Vec::with_capacity(82);
    h.extend_from_slice(&0x0005_1607u32.to_be_bytes());
    h.extend_from_slice(&0x0002_0000u32.to_be_bytes());
    h.extend_from_slice(&[0u8; 16]);
    h.extend_from_slice(&2u16.to_be_bytes());
    // Entry 9: Finder info (32 bytes at 50); entry 2: resource fork at 82.
    for (id, off, l) in [
        (9u32, 50u32, 32u32),
        (2, 82, u32::try_from(len).unwrap_or(u32::MAX)),
    ] {
        h.extend_from_slice(&id.to_be_bytes());
        h.extend_from_slice(&off.to_be_bytes());
        h.extend_from_slice(&l.to_be_bytes());
    }
    h.extend_from_slice(finder);
    h
}

/// The `AppleDouble` name for `path`'s resource fork.
pub(crate) fn double_name(path: &str) -> String {
    match path.rsplit_once('/') {
        Some((dir, name)) => format!("{dir}/._{name}"),
        None => format!("._{path}"),
    }
}

/// Adds the members for one Mac file: its data fork, and its resource fork if any.
pub(crate) fn push_file(
    members: &mut Vec<Member<Meta>>,
    path: &str,
    mtime: u32,
    data: Meta,
    data_size: u64,
    resource: Option<(Meta, u64)>,
) -> Result<()> {
    if members.len() >= MAX_MEMBERS {
        return Err(Error::corrupt(NAME, "too many members"));
    }
    let mut m = Member::new(path.to_owned(), EntryKind::File, data);
    m.size = data_size;
    m.mtime = time::mac(mtime);
    members.push(m);
    if let Some((meta, size)) = resource
        && size > 0
    {
        let mut m = Member::new(double_name(path), EntryKind::File, meta);
        m.size = 82 + size;
        m.mtime = time::mac(mtime);
        members.push(m);
    }
    Ok(())
}

pub(crate) fn push_dir(members: &mut Vec<Member<Meta>>, path: &str, mtime: u32) {
    let mut m = Member::new(path.to_owned(), EntryKind::Dir, Meta::Dir);
    m.mtime = time::mac(mtime);
    members.push(m);
}

pub fn open(src: BlobReader) -> Result<MemberIndex<Mac>> {
    let head = read_at(
        &src,
        0,
        16.min(usize::try_from(blob_len(&src)?).unwrap_or(16)),
        NAME,
    )?;
    let members = if head.starts_with(b"StuffIt (c)1997-") {
        sit5::parse(&src)?
    } else if head.starts_with(b"PMag") || head.starts_with(b"PMa") {
        packit::parse(&src)?
    } else {
        classic(&src)?
    };
    Ok(MemberIndex::new(Mac, members, src))
}

fn be16(b: &[u8], at: usize) -> u16 {
    u16::from_be_bytes([b[at], b[at + 1]])
}

fn be32(b: &[u8], at: usize) -> u32 {
    u32::from_be_bytes(b[at..at + 4].try_into().expect("4 bytes"))
}

/// `StuffIt` 1.5-4.x: a 22-byte archive header, then 112-byte member headers, each followed
/// by its resource and data forks. Folders are bracketed by start/end markers.
fn classic(src: &BlobReader) -> Result<Vec<Member<Meta>>> {
    let total = blob_len(src)?;
    let h = read_at(src, 0, 22, NAME)?;
    if &h[10..14] != b"rLau" {
        return Err(Error::corrupt(NAME, "not a StuffIt archive"));
    }
    let size = u64::from(be32(&h, 6)).min(total);
    let mut members = Vec::new();
    let mut dirs: Vec<String> = Vec::new();
    let mut pos = 22u64;
    while pos + 112 <= size {
        let h = read_at(src, pos, 112, NAME)?;
        // Some writers leave the header CRC zero.
        if be16(&h, 110) != 0 && crc16_arc(0, &h[..110]) != be16(&h, 110) {
            return Err(Error::corrupt(NAME, "member header CRC mismatch"));
        }
        let (rmethod, dmethod) = (h[0], h[1]);
        let name_len = usize::from(h[2]).min(63);
        let name = component(&h[3..3 + name_len]);
        let parent = dirs.last().cloned().unwrap_or_default();
        let path = if parent.is_empty() {
            name
        } else {
            format!("{parent}/{name}")
        };
        let mtime = be32(&h, 80);
        let (rsize, dsize) = (u64::from(be32(&h, 84)), u64::from(be32(&h, 88)));
        let (rpacked, dpacked) = (u64::from(be32(&h, 92)), u64::from(be32(&h, 96)));
        let start = pos + 112;
        pos = start + rpacked + dpacked;
        if pos > size {
            return Err(Error::corrupt(
                NAME,
                "fork data runs past the end of the archive",
            ));
        }
        if rmethod == 32 || dmethod == 32 {
            push_dir(&mut members, &path, mtime);
            if dirs.len() > 1024 {
                return Err(Error::corrupt(NAME, "folders nested too deeply"));
            }
            dirs.push(path);
            continue;
        }
        if rmethod == 33 || dmethod == 33 {
            dirs.pop();
            continue;
        }
        let fork = |method, offset, packed, size, crc| Fork {
            method,
            offset,
            packed,
            size,
            crc,
        };
        let finder = finder(&h[66..70], &h[70..74], be16(&h, 74));
        push_file(
            &mut members,
            &path,
            mtime,
            Meta::Sit {
                fork: fork(dmethod, start + rpacked, dpacked, dsize, be16(&h, 102)),
                finder: None,
            },
            dsize,
            Some((
                Meta::Sit {
                    fork: fork(rmethod, start, rpacked, rsize, be16(&h, 100)),
                    finder: Some(finder),
                },
                rsize,
            )),
        )?;
    }
    Ok(members)
}

/// Decodes one `StuffIt` fork, checking its size and CRC-16.
fn sit_fork(src: &BlobReader, fork: Fork) -> Result<Box<dyn Read + Send>> {
    if fork.method & 0x80 != 0 {
        return Err(Error::Unsupported("encrypted StuffIt forks".into()));
    }
    let sum = Sum::crc16_arc(fork.crc);
    let method = fork.method & 0x0f;
    if method == 0 {
        if fork.packed != fork.size {
            return Err(Error::corrupt(NAME, "stored fork sizes differ"));
        }
        let raw = baler_format_legacy::section(src, fork.offset, fork.packed)?;
        return Ok(Box::new(Checked::new(raw, fork.size, sum, NAME)));
    }
    let size = usize::try_from(fork.size).map_err(|_| Error::corrupt(NAME, "fork too large"))?;
    let packed = packed_data(src, fork.offset, fork.packed, NAME)?;
    let out = match method {
        13 => method13::decode(&packed, size).map_err(|e| Error::corrupt(NAME, e))?,
        5 => {
            use compcol::Algorithm;
            let decoder =
                compcol::lzah::Lzah::decoder_with(compcol::lzah::DecoderConfig::with_len(size));
            let mut out = Vec::with_capacity(size.min(PREALLOC));
            baler_format_legacy::CodecReader::new(decoder, &packed[..], NAME)
                .take(fork.size + 1)
                .read_to_end(&mut out)?;
            out
        }
        15 => {
            compcol::vec::decompress_to_vec_capped::<compcol::arsenic::Arsenic>(&packed, fork.size)
                .map_err(|e| Error::corrupt(NAME, e))?
        }
        m => return Err(Error::Unsupported(format!("StuffIt method {m}"))),
    };
    if out.len() != size {
        return Err(Error::corrupt(NAME, "decoded fork has the wrong size"));
    }
    // StuffIt 5 forks compressed with Arsenic carry no separate CRC-16 (it is zero).
    if !(method == 15 && fork.crc == 0) {
        sum.verify(&out, NAME)?;
    }
    Ok(Box::new(Cursor::new(out)))
}

impl Container for Mac {
    type Meta = Meta;

    fn method(&self, member: &Member<Meta>) -> Option<std::borrow::Cow<'static, str>> {
        Some(match &member.meta {
            Meta::Sit { fork, .. } => match fork.method & 0x0f {
                0 => "Stored".into(),
                1 => "RLE".into(),
                2 => "LZW".into(),
                3 => "Huffman".into(),
                5 => "LZAH".into(),
                8 => "Miller-Wegman".into(),
                13 => "LZ + Huffman".into(),
                15 => "Arsenic".into(),
                m => format!("Method {m}").into(),
            },
            Meta::PackIt { huffman, .. } => if *huffman { "Huffman" } else { "Stored" }.into(),
            Meta::Dir => return None,
        })
    }

    fn open<'a>(
        &'a self,
        src: &BlobReader,
        member: &'a Member<Meta>,
    ) -> Result<Box<dyn Read + Send + 'a>> {
        let (data, finder): (Box<dyn Read + Send>, Option<[u8; 32]>) = match &member.meta {
            Meta::Sit { fork, finder } => (sit_fork(src, *fork)?, *finder),
            Meta::PackIt {
                record,
                huffman,
                resource,
                finder,
            } => (packit::fork(src, *record, *huffman, *resource)?, *finder),
            Meta::Dir => return Ok(Box::new(std::io::empty())),
        };
        Ok(match finder {
            Some(finder) => {
                Box::new(Cursor::new(apple_double(&finder, member.size - 82)).chain(data))
            }
            None => data,
        })
    }
}
