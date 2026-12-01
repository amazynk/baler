//! xar archives (`.xar`, also the outer layer of macOS `.pkg`/`.xip`): a zlib-compressed
//! XML table of contents followed by a heap of member data, each stored, zlib, bzip2 or xz
//! compressed. The TOC checksum and every member's extracted checksum (SHA-1, SHA-256 or
//! MD5) are verified. Files, directories, symlinks and hard links are kept.

mod xml;

use std::{
    collections::HashMap,
    io::{self, BufReader, Read},
};

use baler_codec_deflate::InflateReader;
use baler_core::{
    ArchivePath, Codec, EntryKind, Error, Result,
    io::BlobReader,
    time::{Civil, to_system_time},
};
use baler_format_legacy::{
    Checked, Container, Member, MemberIndex, Sum,
    digest::Digest,
    index::{blob_len, read_at, section},
};

const NAME: &str = "xar";
const MAX_TOC: u64 = 256 << 20;
const MAX_MEMBERS: usize = 1 << 20;

#[derive(Debug, Clone)]
pub struct Meta {
    encoding: String,
    /// Extracted-data checksum: algorithm and hex value.
    checksum: Option<(String, String)>,
}

#[derive(Debug)]
pub struct Xar;

fn bad(what: impl std::fmt::Display) -> Error {
    Error::corrupt(NAME, what)
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().fold(String::new(), |mut s, b| {
        use std::fmt::Write;
        let _ = write!(s, "{b:02x}");
        s
    })
}

#[allow(clippy::similar_names)]
pub fn open(src: BlobReader) -> Result<MemberIndex<Xar>> {
    let total = blob_len(&src)?;
    let head = read_at(&src, 0, 28, NAME)?;
    if &head[0..4] != b"xar!" {
        return Err(bad("not a xar archive"));
    }
    let header_len = u64::from(u16::from_be_bytes([head[4], head[5]]));
    let toc_packed = u64::from_be_bytes(head[8..16].try_into().expect("8 bytes"));
    let toc_size = u64::from_be_bytes(head[16..24].try_into().expect("8 bytes"));
    let toc_hash = u32::from_be_bytes(head[24..28].try_into().expect("4 bytes"));
    if toc_packed > MAX_TOC || toc_size > MAX_TOC || header_len + toc_packed > total {
        return Err(bad("table of contents is too large"));
    }
    let packed = read_at(&src, header_len, toc_packed as usize, NAME)?;
    let heap = header_len + toc_packed;
    let mut toc = Vec::with_capacity(toc_size as usize);
    zlib(&packed[..]).take(toc_size + 1).read_to_end(&mut toc)?;
    if toc.len() as u64 != toc_size {
        return Err(bad("table of contents has the wrong size"));
    }
    let text = std::str::from_utf8(&toc).map_err(|_| bad("table of contents is not UTF-8"))?;
    let doc = xml::parse(text).map_err(bad)?;
    let toc = doc
        .child("xar")
        .and_then(|x| x.child("toc"))
        .ok_or_else(|| bad("missing <toc>"))?;

    // The heap starts with the TOC's own checksum.
    if let Some(sum) = toc.child("checksum") {
        let algo = match toc_hash {
            1 => Some("sha1"),
            2 => Some("md5"),
            3 => sum.attr("style"),
            _ => None,
        };
        if let Some(mut digest) = algo.and_then(Digest::by_name) {
            let offset: u64 = sum.text_of("offset").unwrap_or("0").parse().map_err(bad)?;
            let size: usize = sum.text_of("size").unwrap_or("0").parse().map_err(bad)?;
            digest.update(&packed);
            let expected = read_at(&src, heap + offset, size, NAME)?;
            if digest.finish() != expected {
                return Err(bad("table of contents checksum mismatch"));
            }
        }
    }

    let mut members = Vec::new();
    let mut paths_by_id = HashMap::new();
    let mut links = Vec::new();
    walk(
        toc,
        "",
        heap,
        total,
        &mut members,
        &mut paths_by_id,
        &mut links,
    )?;
    for (index, id) in links {
        let target: &String = paths_by_id
            .get(&id)
            .ok_or_else(|| bad(format!("hard link to missing file {id}")))?;
        let m: &mut Member<Meta> = &mut members[index];
        m.kind = EntryKind::Hardlink(ArchivePath::new(target)?);
    }
    Ok(MemberIndex::new(Xar, members, src))
}

/// A member's name. xar writes a name as text only when all of it is Latin-1; any other
/// (Greek, Turkish, Japanese, an emoji, or bytes that are not UTF-8) as base64, marked
/// `enctype="base64"`.
fn name_of(file: &xml::Element) -> Result<String> {
    let Some(name) = file.child("name") else {
        return Ok(String::new());
    };
    let text = name.text.trim();
    if name.attr("enctype") != Some("base64") {
        return Ok(text.to_owned());
    }
    let bytes = base64(text).ok_or_else(|| bad("a name is not base64"))?;
    Ok(String::from_utf8_lossy(&bytes).into_owned())
}

/// Decodes standard base64, padded or not; white space is skipped.
fn base64(text: &str) -> Option<Vec<u8>> {
    let mut out = Vec::with_capacity(text.len() / 4 * 3);
    let (mut bits, mut count) = (0u32, 0u32);
    for c in text.bytes().filter(|c| !c.is_ascii_whitespace()) {
        let value = match c {
            b'A'..=b'Z' => c - b'A',
            b'a'..=b'z' => c - b'a' + 26,
            b'0'..=b'9' => c - b'0' + 52,
            b'+' => 62,
            b'/' => 63,
            b'=' => break,
            _ => return None,
        };
        bits = bits << 6 | u32::from(value);
        count += 6;
        if count >= 8 {
            count -= 8;
            out.push((bits >> count) as u8);
        }
    }
    // What is left over is padding bits: a lone character is cut-off data.
    (count < 6).then_some(out)
}

fn walk(
    parent: &xml::Element,
    prefix: &str,
    heap: u64,
    total: u64,
    members: &mut Vec<Member<Meta>>,
    paths_by_id: &mut HashMap<String, String>,
    links: &mut Vec<(usize, String)>,
) -> Result<()> {
    for file in parent.children("file") {
        if members.len() >= MAX_MEMBERS {
            return Err(bad("too many members"));
        }
        let name = name_of(file)?;
        let path = if prefix.is_empty() {
            name
        } else {
            format!("{prefix}/{name}")
        };
        if let Some(id) = file.attr("id") {
            paths_by_id.insert(id.to_owned(), path.clone());
        }
        let ty = file.child("type");
        let kind = match ty.map(|t| t.text.trim()) {
            Some("directory") => EntryKind::Dir,
            Some("symlink") => EntryKind::Symlink(file.text_of("link").unwrap_or("").to_owned()),
            Some("hardlink") => match ty.and_then(|t| t.attr("link")) {
                Some("original") | None => EntryKind::File,
                Some(id) => {
                    links.push((members.len(), id.to_owned()));
                    EntryKind::File
                }
            },
            Some("file") | None => EntryKind::File,
            Some(_) => EntryKind::Special,
        };
        let data = file.child("data");
        let num = |el: Option<&xml::Element>, name: &str| -> Result<u64> {
            el.and_then(|d| d.text_of(name))
                .map_or(Ok(0), |s| s.parse().map_err(bad))
        };
        let length = num(data, "length")?;
        let offset = num(data, "offset")?;
        let size = num(data, "size")?;
        if data.is_some()
            && heap
                .checked_add(offset)
                .and_then(|o| o.checked_add(length))
                .is_none_or(|end| end > total)
        {
            return Err(bad("member data runs past the end of the archive"));
        }
        let encoding = data
            .and_then(|d| d.child("encoding"))
            .and_then(|e| e.attr("style"))
            .unwrap_or("application/octet-stream")
            .to_owned();
        let checksum = data
            .and_then(|d| d.child("extracted-checksum"))
            .and_then(|c| {
                Some((
                    c.attr("style")?.to_owned(),
                    c.text.trim().to_ascii_lowercase(),
                ))
            });
        let mut m = Member::new(path.clone(), kind, Meta { encoding, checksum });
        m.size = size;
        m.packed = length;
        m.offset = heap + offset;
        m.mode = file
            .text_of("mode")
            .and_then(|s| u32::from_str_radix(s, 8).ok());
        m.mtime = file.text_of("mtime").and_then(iso8601);
        if !ArchivePath::is_root(&path) {
            members.push(m);
        }
        walk(file, &path, heap, total, members, paths_by_id, links)?;
    }
    Ok(())
}

/// `YYYY-MM-DDTHH:MM:SS[Z]` as UTC.
fn iso8601(s: &str) -> Option<std::time::SystemTime> {
    let b = s.as_bytes();
    if b.len() < 19 {
        return None;
    }
    let n = |r: std::ops::Range<usize>| s.get(r)?.parse::<u32>().ok();
    to_system_time(Civil {
        year: i64::from(n(0..4)?),
        month: n(5..7)? as u8,
        day: n(8..10)? as u8,
        hour: n(11..13)? as u8,
        minute: n(14..16)? as u8,
        second: n(17..19)? as u8,
    })
}

/// A zlib stream: the two-byte header is skipped and the deflate data inflated (the Adler-32
/// trailer is not checked; members have their own checksums).
fn zlib<'a, R: Read + Send + 'a>(mut r: R) -> Box<dyn Read + Send + 'a> {
    let mut head = [0u8; 2];
    if r.read_exact(&mut head).is_err() || head[0] & 0x0f != 8 || head[1] & 0x20 != 0 {
        return Box::new(Failing("bad zlib header"));
    }
    Box::new(InflateReader::new(r, None))
}

struct Failing(&'static str);

impl Read for Failing {
    fn read(&mut self, _: &mut [u8]) -> io::Result<usize> {
        Err(bad(self.0).into())
    }
}

/// Hashes what passes through and compares at the end.
struct Hashed<R> {
    inner: R,
    digest: Option<Digest>,
    expected: String,
}

impl<R: Read> Read for Hashed<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let n = self.inner.read(buf)?;
        if n > 0 {
            if let Some(d) = &mut self.digest {
                d.update(&buf[..n]);
            }
        } else if !buf.is_empty()
            && let Some(d) = self.digest.take()
            && hex(&d.finish()) != self.expected
        {
            return Err(bad("member checksum mismatch").into());
        }
        Ok(n)
    }
}

impl Container for Xar {
    type Meta = Meta;

    fn method(&self, member: &Member<Meta>) -> Option<std::borrow::Cow<'static, str>> {
        Some(
            match member.meta.encoding.as_str() {
                "application/octet-stream" => "Stored",
                "application/x-gzip" => "Deflate",
                "application/x-bzip2" => "BZip2",
                "application/x-xz" => "XZ",
                "application/x-lzma" => "LZMA",
                _ => return Some(member.meta.encoding.clone().into()),
            }
            .into(),
        )
    }

    fn open<'a>(
        &'a self,
        src: &BlobReader,
        member: &'a Member<Meta>,
    ) -> Result<Box<dyn Read + Send + 'a>> {
        let raw = section(src, member.offset, member.packed)?;
        let style = member.meta.encoding.as_str();
        let decoded: Box<dyn Read + Send> = match style {
            "application/octet-stream" => Box::new(raw),
            "application/x-gzip" => zlib(raw),
            "application/x-bzip2" => {
                baler_codec_bzip2::Bzip2.decoder(Box::new(BufReader::new(raw)))?
            }
            "application/x-xz" | "application/x-lzma" => {
                baler_codec_xz::Xz.decoder(Box::new(BufReader::new(raw)))?
            }
            other => return Err(Error::Unsupported(format!("xar encoding `{other}`"))),
        };
        let checked = Checked::new(decoded, member.size, Sum::None, NAME);
        Ok(match &member.meta.checksum {
            Some((algo, expected)) => Box::new(Hashed {
                inner: checked,
                digest: Digest::by_name(algo),
                expected: expected.clone(),
            }),
            None => Box::new(checked),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::base64;

    #[test]
    fn decodes_base64() {
        assert_eq!(base64("").unwrap(), b"");
        assert_eq!(base64("Zg==").unwrap(), b"f");
        assert_eq!(base64("Zm8=").unwrap(), b"fo");
        assert_eq!(base64("Zm9v").unwrap(), b"foo");
        assert_eq!(base64("Zm9vYg").unwrap(), b"foob");
        assert_eq!(base64(" Zm9v\nYmFy ").unwrap(), b"foobar");
        assert_eq!(base64("+/+/").unwrap(), [0xfb, 0xff, 0xbf]);
        assert_eq!(base64("Zm9vY"), None);
        assert_eq!(base64("Zm9v!"), None);
    }
}
