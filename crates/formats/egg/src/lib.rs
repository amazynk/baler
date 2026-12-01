//! EGG archives (`.egg`), `ESTsoft`'s successor to ALZ: tagged records read front to back,
//! each file a header, sub-headers (name, comment, Windows or POSIX info, encryption) and
//! blocks of at most 4 GiB, each block stored, raw deflate, bzip2, AZO ([`azo`]) or LZMA
//! and checked against its own CRC-32. Files may be encrypted with zip encryption, AES or
//! LEA ([`crypt`]). In a solid archive the blocks of all files form one compressed stream
//! (decoded together in archive order). Split archives are chained by volume IDs, not
//! names: [`volume_paths`] finds a set's volumes among the EGG files beside one of them,
//! and [`join_volumes`] reads them as one archive.
//!
//! Layout per the CC0 description in github.com/alkegi/docs (`egg.md`), checked against
//! the real-archiver samples of its `unegg` project.

mod azo;
mod crypt;

use std::{
    borrow::Cow,
    collections::HashMap,
    fs::File,
    io::{self, BufReader, Read},
    ops::Range,
    path::{Path, PathBuf},
    sync::Arc,
};

use baler_codec_deflate::InflateReader;
use baler_core::{
    Codec, EntryKind, Error, Result,
    io::{Blob, BlobReader},
    text::Charset,
};
use baler_format_legacy::{
    Checked, Container, IndexVisitor, Member, MemberIndex, Sum,
    index::{blob_len, read_at, section},
    time,
};
use crypt::{Cipher, Scheme};

const NAME: &str = "egg";
const EGG: u32 = 0x4147_4745;
const SPLIT: u32 = 0x24f5_a262;
const SOLID: u32 = 0x24e5_a060;
const SKIP: u32 = 0xffff_0000;
const FILE: u32 = 0x0a85_90e3;
const FILENAME: u32 = 0x0a85_91ac;
const COMMENT: u32 = 0x04c6_3672;
const WINDOWS: u32 = 0x2c86_950b;
const POSIX: u32 = 0x1ee9_22e5;
const ENCRYPT: u32 = 0x08d1_470f;
const BLOCK: u32 = 0x02b5_0c13;
const DUMMY: u32 = 0x0746_3307;
const END: u32 = 0x08e2_8222;
const MAX_MEMBERS: usize = 1 << 20;
/// An AZO block is decoded in memory.
const MAX_AZO_PACKED: u64 = 1 << 30;
/// EGG files looked at when chaining a split set by volume IDs.
const MAX_SCAN: usize = 4096;

fn bad(what: impl std::fmt::Display) -> Error {
    Error::corrupt(NAME, what)
}

fn le32(b: &[u8], at: usize) -> u32 {
    u32::from_le_bytes(b[at..at + 4].try_into().expect("4 bytes"))
}

fn le64(b: &[u8], at: usize) -> u64 {
    u64::from_le_bytes(b[at..at + 8].try_into().expect("8 bytes"))
}

/// Whether `head` starts an EGG archive.
#[must_use]
pub fn probe(head: &[u8]) -> bool {
    head.len() >= 14 && le32(head, 0) == EGG
}

/// One compressed block of a file.
#[derive(Debug, Clone, Copy)]
pub struct Block {
    method: u8,
    size: u64,
    packed: u64,
    crc: u32,
    /// Where the block's data starts.
    at: u64,
}

#[derive(Debug, Clone, Default)]
pub struct Meta {
    /// In a solid archive: where the member starts in the stream of all blocks.
    start: u64,
    blocks: Vec<Block>,
    scheme: Option<Scheme>,
    comment: Option<String>,
}

#[derive(Debug)]
pub struct Egg {
    password: Option<Arc<[u8]>>,
    solid: bool,
    /// In a solid archive, every block, in order: one stream, cut into the files by size.
    solid_blocks: Vec<Block>,
    solid_encrypted: bool,
    comment: Option<String>,
    name_charset: Option<Charset>,
}

/// Reads records front to back.
struct Cursor<'a> {
    src: &'a BlobReader,
    at: u64,
    len: u64,
}

impl Cursor<'_> {
    fn bytes(&mut self, n: u64) -> Result<Vec<u8>> {
        if self.at + n > self.len || n > 64 << 20 {
            return Err(bad("truncated archive"));
        }
        let b = read_at(self.src, self.at, n as usize, NAME)?;
        self.at += n;
        Ok(b)
    }

    fn u32(&mut self) -> Result<u32> {
        Ok(le32(&self.bytes(4)?, 0))
    }

    fn peek(&self) -> Result<Option<u32>> {
        if self.at + 4 > self.len {
            return Ok(None);
        }
        Ok(Some(le32(&read_at(self.src, self.at, 4, NAME)?, 0)))
    }

    /// An extra field: its flags and data.
    fn extra(&mut self) -> Result<(u8, Vec<u8>)> {
        let (flags, len) = self.extra_head()?;
        Ok((flags, self.bytes(len)?))
    }

    /// An extra field's prefix: its flags and the size it declares.
    fn extra_head(&mut self) -> Result<(u8, u64)> {
        let flags = self.bytes(1)?[0];
        let len = if flags & 1 != 0 {
            u64::from(self.u32()?)
        } else {
            u64::from(u16::from_le_bytes(
                self.bytes(2)?.try_into().expect("2 bytes"),
            ))
        };
        Ok((flags, len))
    }

    /// An Encrypt Info payload: the method byte and as much as the method defines. Real
    /// archivers write a larger size than that, which readers must not follow.
    fn encrypt_info(&mut self) -> Result<Vec<u8>> {
        self.extra_head()?;
        let method = self.bytes(1)?[0];
        let len = match method {
            0 => 16,
            1 | 5 => 20,
            2 | 6 => 28,
            m => return Err(Error::Unsupported(format!("EGG encryption method {m}"))),
        };
        let mut d = vec![method];
        d.extend(self.bytes(len)?);
        Ok(d)
    }
}

/// Text stored with a flags byte whose bit 3 says "local code page" (then a two-byte code
/// page comes first).
fn text(flags: u8, data: &[u8], force: Option<Charset>, used: &mut Option<Charset>) -> String {
    let (page, raw) = if flags & 8 != 0 && data.len() >= 2 {
        (u16::from_le_bytes([data[0], data[1]]), &data[2..])
    } else {
        (0, data)
    };
    if flags & 8 == 0
        && let Ok(s) = std::str::from_utf8(raw)
    {
        return s.to_owned();
    }
    let charset = force.unwrap_or_else(|| {
        Charset::from_label(if page == 932 { "shift_jis" } else { "cp949" }).expect("known")
    });
    *used = Some(charset);
    charset.decode(raw).into_owned()
}

/// What the header and its prefix sub-headers say: the split IDs (previous, next), whether
/// the archive is solid, and the volume's own ID.
type Prefix = (Option<(u32, u32)>, bool, u32);

/// Reads the header and its prefix sub-headers, leaving `cur` where the records start.
fn prefix(cur: &mut Cursor<'_>) -> Result<Prefix> {
    if cur.u32()? != EGG {
        return Err(bad("no EGG header"));
    }
    let h = cur.bytes(10)?;
    let id = le32(&h, 2);
    let mut split = None;
    let mut solid = false;
    loop {
        match cur.u32()? {
            END => return Ok((split, solid, id)),
            SPLIT => {
                let (_, d) = cur.extra()?;
                if d.len() >= 8 {
                    split = Some((le32(&d, 0), le32(&d, 4)));
                }
            }
            SOLID => {
                cur.extra()?;
                solid = true;
            }
            SKIP => {
                cur.extra()?;
            }
            sig => return Err(bad(format!("unknown header record {sig:#010x}"))),
        }
    }
}

/// Opens an EGG archive (all volumes joined, for a split one).
pub fn open(src: BlobReader) -> Result<MemberIndex<Egg>> {
    open_with(src, None, None)
}

/// Like [`open`], decrypting with `password` and decoding names stored in a local code
/// page with `charset` instead of the one recorded.
#[allow(clippy::too_many_lines)] // the record loop, straight through
pub fn open_with(
    src: BlobReader,
    password: Option<Arc<[u8]>>,
    charset: Option<Charset>,
) -> Result<MemberIndex<Egg>> {
    let len = blob_len(&src)?;
    let mut cur = Cursor {
        src: &src,
        at: 0,
        len,
    };
    let (_, solid, _) = prefix(&mut cur)?;
    // A solid archive lists every file, then the blocks of all of them.
    let mut solid_pos = 0u64;
    let mut solid_blocks = Vec::new();
    let mut members: Vec<Member<Meta>> = Vec::new();
    let mut by_id: HashMap<u32, String> = HashMap::new();
    let mut comment = None;
    let mut used = None;
    while let Some(sig) = cur.peek()? {
        cur.at += 4;
        match sig {
            END => break,
            DUMMY => {
                cur.extra()?;
            }
            COMMENT => {
                let (flags, d) = cur.extra()?;
                comment = Some(text(flags, &d, charset, &mut used));
            }
            FILE => {
                if members.len() >= MAX_MEMBERS {
                    return Err(bad("too many members"));
                }
                let h = cur.bytes(12)?;
                let id = le32(&h, 0);
                let size = le64(&h, 4);
                let mut name = None;
                let mut meta = Meta {
                    start: solid_pos,
                    ..Meta::default()
                };
                let mut mtime = None;
                let mut mode = None;
                let mut dir = false;
                loop {
                    let sig = cur.u32()?;
                    if sig == END {
                        break;
                    }
                    if sig == ENCRYPT {
                        meta.scheme = Some(Scheme::parse(&cur.encrypt_info()?)?);
                        continue;
                    }
                    let (flags, d) = cur.extra()?;
                    match sig {
                        FILENAME => {
                            let mut body = d;
                            let mut parent = None;
                            if flags & 0x10 != 0 {
                                // A parent entry's ID, after the code page if there is one.
                                let at = if flags & 8 != 0 { 2 } else { 0 };
                                if body.len() < at + 4 {
                                    return Err(bad("bad file name"));
                                }
                                parent = Some(le32(&body, at));
                                body.drain(at..at + 4);
                            }
                            name = Some((text(flags, &body, charset, &mut used), parent));
                        }
                        COMMENT => meta.comment = Some(text(flags, &d, charset, &mut used)),
                        WINDOWS if d.len() >= 9 => {
                            mtime = time::filetime(le64(&d, 0));
                            let attr = d[8];
                            dir |= attr & 0x80 != 0;
                            mode.get_or_insert(if attr & 1 != 0 { 0o444 } else { 0o644 });
                        }
                        POSIX if d.len() >= 20 => {
                            let m = le32(&d, 0);
                            dir |= m & 0o170_000 == 0o040_000;
                            mode = Some(m & 0o7777);
                            mtime = i64::try_from(le64(&d, 12)).ok().and_then(time::unix);
                        }
                        // Other sub-headers carry their size and are skipped.
                        _ => {}
                    }
                }
                let mut packed = 0u64;
                let mut unpacked = 0u64;
                while cur.peek()? == Some(BLOCK) {
                    cur.at += 4;
                    let b = cur.bytes(14)?;
                    if cur.u32()? != END {
                        return Err(bad("a block header is not terminated"));
                    }
                    let block = Block {
                        method: b[0],
                        size: u64::from(le32(&b, 2)),
                        packed: u64::from(le32(&b, 6)),
                        crc: le32(&b, 10),
                        at: cur.at,
                    };
                    if cur.at + block.packed > len {
                        return Err(bad("a block runs past the end"));
                    }
                    cur.at += block.packed;
                    packed += block.packed;
                    unpacked += block.size;
                    meta.blocks.push(block);
                }
                let (raw_name, parent) = name.ok_or_else(|| bad("a file without a name"))?;
                let mut path = raw_name.replace('\\', "/");
                if let Some(base) = parent.and_then(|p| by_id.get(&p)) {
                    path = format!("{}/{path}", base.trim_end_matches('/'));
                }
                by_id.insert(id, path.clone());
                if solid {
                    if !dir {
                        solid_pos = solid_pos
                            .checked_add(size)
                            .ok_or_else(|| bad("files too large"))?;
                    }
                    solid_blocks.append(&mut meta.blocks);
                } else if !dir && unpacked != size {
                    return Err(bad(format!(
                        "`{path}`: its blocks do not add up to its size"
                    )));
                }
                let encrypted = meta.scheme.is_some();
                let mut m = Member::new(
                    path.trim_end_matches('/').to_owned(),
                    if dir { EntryKind::Dir } else { EntryKind::File },
                    meta,
                );
                m.mtime = mtime;
                m.mode = mode.map(|md| if dir { md | 0o111 } else { md });
                if !dir {
                    m.size = size;
                    m.packed = packed;
                    m.offset = m.meta.blocks.first().map_or(0, |b| b.at);
                    m.encrypted = encrypted;
                    if let [b] = m.meta.blocks[..] {
                        m.crc32 = Some(b.crc);
                    }
                }
                members.push(m);
            }
            s => return Err(bad(format!("unknown record {s:#010x}"))),
        }
    }
    if solid && solid_blocks.iter().map(|b| b.size).sum::<u64>() != solid_pos {
        return Err(bad("the solid blocks do not add up to the files"));
    }
    let solid_encrypted = members.iter().any(|m| m.meta.scheme.is_some());
    Ok(MemberIndex::new(
        Egg {
            password,
            solid,
            solid_blocks,
            solid_encrypted,
            comment,
            name_charset: used,
        },
        members,
        src,
    ))
}

fn method_name(m: u8) -> Cow<'static, str> {
    match m {
        0 => "Stored".into(),
        1 => "Deflate".into(),
        2 => "bzip2".into(),
        3 => "AZO".into(),
        4 => "LZMA".into(),
        m => format!("Method {m}").into(),
    }
}

/// Decrypts what `inner` reads, `offset` bytes into the file's encrypted data.
struct Decrypt<R> {
    inner: R,
    cipher: Cipher,
    offset: u64,
}

impl<R: Read> Read for Decrypt<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let n = self.inner.read(buf)?;
        self.cipher.apply(self.offset, &mut buf[..n]);
        self.offset += n as u64;
        Ok(n)
    }
}

/// A block's decoded data, over its (decrypted) compressed bytes.
fn decoder<'a>(raw: Box<dyn Read + Send + 'a>, b: &Block) -> Result<Box<dyn Read + Send + 'a>> {
    Ok(match b.method {
        0 => raw,
        1 => Box::new(InflateReader::new(BufReader::new(raw), Some(b.size))),
        2 => baler_codec_bzip2::Bzip2.decoder(Box::new(BufReader::new(raw)))?,
        3 => {
            if b.packed > MAX_AZO_PACKED {
                return Err(Error::Unsupported("AZO blocks over 1 GiB".into()));
            }
            let mut data = Vec::new();
            raw.take(b.packed).read_to_end(&mut data)?;
            Box::new(io::Cursor::new(azo::decode(&data, b.size)?))
        }
        4 => {
            let mut raw = raw;
            let mut h = [0u8; 9];
            raw.read_exact(&mut h)
                .map_err(|_| bad("truncated LZMA header"))?;
            // The window never needs to exceed what the block holds.
            let dict = le32(&h, 5).min(u32::try_from(b.size.max(4096)).unwrap_or(u32::MAX));
            Box::new(
                lzma_rust2::LzmaReader::new_with_props(raw, b.size, h[4], dict, None)
                    .map_err(|e| bad(format!("LZMA: {e}")))?,
            )
        }
        m => return Err(Error::Unsupported(format!("EGG compression method {m}"))),
    })
}

/// A file's blocks one after another, each decoded on its own and checked against its
/// CRC-32 (in a solid archive, all from one decoder that runs on).
struct Blocks<'a> {
    src: BlobReader,
    list: &'a [Block],
    cipher: Option<Cipher>,
    /// Bytes of encrypted data before the current block (CTR offset).
    enc_at: u64,
    next: usize,
    cur: Option<Box<dyn Read + Send + 'a>>,
    /// In a solid archive: the shared decoder, read through (and handed on to the next file).
    solid: Option<Box<dyn Read + Send + 'a>>,
    left: u64,
    crc: crc32fast::Hasher,
    expect: u32,
}

impl<'a> Blocks<'a> {
    fn new(src: &BlobReader, blocks: &'a [Block], cipher: Option<Cipher>) -> Self {
        Self {
            src: src.clone(),
            list: blocks,
            cipher,
            enc_at: 0,
            next: 0,
            cur: None,
            solid: None,
            left: 0,
            crc: crc32fast::Hasher::new(),
            expect: 0,
        }
    }

    /// Starts block `next`; false when there are no more.
    fn start(&mut self) -> Result<bool> {
        let Some(&b) = self.list.get(self.next) else {
            return Ok(false);
        };
        self.next += 1;
        self.left = b.size;
        self.crc = crc32fast::Hasher::new();
        self.expect = b.crc;
        if self.solid.is_some() {
            return Ok(true);
        }
        let raw: Box<dyn Read + Send + 'a> = Box::new(section(&self.src, b.at, b.packed)?);
        let raw: Box<dyn Read + Send + 'a> = match &mut self.cipher {
            None => raw,
            Some(c) => {
                let block_cipher = c.clone();
                if let Cipher::Zip(keys) = c {
                    // Zip encryption runs on through the file: advance past this block.
                    let mut data = read_at(
                        &self.src,
                        b.at,
                        usize::try_from(b.packed).unwrap_or(usize::MAX),
                        NAME,
                    )?;
                    keys.decrypt(&mut data);
                }
                let r = Decrypt {
                    inner: raw,
                    cipher: block_cipher,
                    offset: self.enc_at,
                };
                self.enc_at += b.packed;
                Box::new(r)
            }
        };
        self.cur = Some(decoder(raw, &b)?);
        Ok(true)
    }
}

impl Read for Blocks<'_> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        loop {
            if self.left == 0 {
                if self.next > 0 && self.crc.clone().finalize() != self.expect {
                    return Err(bad("CRC-32 mismatch").into());
                }
                self.cur = None;
                if !self.start()? {
                    return Ok(0);
                }
                continue;
            }
            if buf.is_empty() {
                return Ok(0);
            }
            let want = buf
                .len()
                .min(usize::try_from(self.left).unwrap_or(usize::MAX));
            let n = match self.solid.as_mut().or(self.cur.as_mut()) {
                Some(d) => d.read(&mut buf[..want])?,
                None => 0,
            };
            if n == 0 {
                return Err(bad("a block decodes short").into());
            }
            self.crc.update(&buf[..n]);
            self.left -= n as u64;
            return Ok(n);
        }
    }
}

impl Egg {
    fn cipher(&self, member: &Member<Meta>) -> Result<Option<Cipher>> {
        let Some(scheme) = &member.meta.scheme else {
            return Ok(None);
        };
        let what = member.name.clone();
        let Some(password) = &self.password else {
            return Err(Error::PasswordRequired { what });
        };
        scheme
            .unlock(password)
            .map(Some)
            .ok_or(Error::WrongPassword {
                what,
                or_corrupt: false,
            })
    }

    /// The decoded stream of every block of a solid archive, each block checked against its
    /// CRC-32.
    fn solid_stream(&self, src: &BlobReader) -> Result<Blocks<'_>> {
        let mut stream = Blocks::new(src, &self.solid_blocks, None);
        let Some(first) = self.solid_blocks.first() else {
            return Ok(stream);
        };
        if self.solid_encrypted {
            return Err(Error::Unsupported("encrypted solid EGG archives".into()));
        }
        if self.solid_blocks.iter().any(|b| b.method != first.method)
            || !matches!(first.method, 0..=2)
        {
            return Err(Error::Unsupported(format!(
                "solid EGG archives compressed with {}",
                method_name(first.method)
            )));
        }
        let mut raw: Box<dyn Read + Send + '_> = Box::new(io::empty());
        for b in &self.solid_blocks {
            raw = Box::new(raw.chain(section(src, b.at, b.packed)?));
        }
        stream.solid = Some(decoder(
            raw,
            &Block {
                size: self.solid_blocks.iter().map(|b| b.size).sum(),
                packed: self.solid_blocks.iter().map(|b| b.packed).sum(),
                ..*first
            },
        )?);
        stream.start()?;
        Ok(stream)
    }
}

impl Container for Egg {
    type Meta = Meta;

    fn method(&self, member: &Member<Meta>) -> Option<Cow<'static, str>> {
        let m = method_name(member.meta.blocks.first()?.method);
        Some(match &member.meta.scheme {
            Some(s) => format!("{} · {m}", s.name()).into(),
            None => m,
        })
    }

    fn comment(&self, member: &Member<Meta>) -> Option<String> {
        member.meta.comment.clone()
    }

    fn info(&self) -> baler_core::ArchiveInfo {
        baler_core::ArchiveInfo {
            comment: self.comment.clone(),
            name_charset: self.name_charset,
        }
    }

    fn open<'a>(
        &'a self,
        src: &BlobReader,
        member: &'a Member<Meta>,
    ) -> Result<Box<dyn Read + Send + 'a>> {
        if self.solid {
            // Decode the stream from the start up to this member.
            let mut stream = self.solid_stream(src)?;
            io::copy(&mut (&mut stream).take(member.meta.start), &mut io::sink())?;
            return Ok(Box::new(Checked::new(
                stream.take(member.size),
                member.size,
                Sum::None,
                NAME,
            )));
        }
        let mut b = Blocks::new(src, &member.meta.blocks, self.cipher(member)?);
        b.start()?;
        Ok(Box::new(b))
    }

    #[allow(clippy::single_range_in_vec_init)] // one solid run
    fn runs(&self, members: &[Member<Meta>]) -> Option<Vec<Range<usize>>> {
        self.solid.then(|| vec![0..members.len()])
    }

    fn visit_run(
        &self,
        src: &BlobReader,
        members: &[Member<Meta>],
        run: Range<usize>,
        visitor: &mut IndexVisitor<'_>,
    ) -> Result<()> {
        if !self.solid {
            for i in run {
                match baler_format_legacy::index::visit_one(self, src, &members[i], &mut |e, r| {
                    visitor(i, e, r)
                }) {
                    Err(e) if e.is_unsafe_name() && members[i].entry().is_err() => {}
                    other => other?,
                }
            }
            return Ok(());
        }
        let mut stream = self.solid_stream(src)?;
        let mut pos = 0u64;
        for i in run {
            let m = &members[i];
            let entry = match m.entry() {
                Ok(entry) => entry,
                // The stream reads past an unsafe name; readers find it through `entry`.
                Err(e) if e.is_unsafe_name() => continue,
                Err(e) => return Err(e),
            };
            if m.kind != EntryKind::File {
                visitor(i, entry, &mut io::empty())?;
                continue;
            }
            if m.meta.start < pos {
                return Err(bad("solid members out of order"));
            }
            io::copy(&mut (&mut stream).take(m.meta.start - pos), &mut io::sink())?;
            let mut data = Checked::new((&mut stream).take(m.size), m.size, Sum::None, NAME);
            visitor(i, entry, &mut data)?;
            io::copy(&mut data, &mut io::sink())?;
            pos = m.meta.start + m.size;
        }
        Ok(())
    }
}

/// The volume IDs of the EGG file at `path`: (its own, previous, next).
fn volume_ids(path: &Path) -> Option<(u32, u32, u32)> {
    let mut head = vec![0u8; 64];
    let n = File::open(path).ok()?.read(&mut head).ok()?;
    head.truncate(n);
    let src = Blob::from_vec(head.clone()).reader();
    let mut cur = Cursor {
        src: &src,
        at: 0,
        len: n as u64,
    };
    let (split, _, id) = prefix(&mut cur).ok()?;
    let (prev, next) = split?;
    Some((id, prev, next))
}

/// The volumes of the split set `path` belongs to, in order, when it is split. Volumes are
/// chained by the IDs in their headers, so every EGG file beside it is looked at.
#[must_use]
pub fn volume_paths(path: &Path) -> Option<Vec<PathBuf>> {
    // Only `.egg` files are looked into: this runs for every archive opened.
    if !path
        .extension()
        .is_some_and(|e| e.eq_ignore_ascii_case("egg"))
    {
        return None;
    }
    let (mut id, mut prev, _) = volume_ids(path)?;
    let dir = path
        .parent()
        .filter(|d| !d.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    let mut known: HashMap<u32, (PathBuf, u32, u32)> = HashMap::new();
    for entry in std::fs::read_dir(dir).ok()?.flatten().take(MAX_SCAN) {
        let p = entry.path();
        if p.extension().is_some_and(|e| e.eq_ignore_ascii_case("egg"))
            && let Some((i, pv, nx)) = volume_ids(&p)
        {
            known.insert(i, (p, pv, nx));
        }
    }
    // Back to the first volume, then forward to the last.
    let mut steps = 0;
    while prev != 0 {
        let (_, pv, _) = known.get(&prev)?;
        id = prev;
        prev = *pv;
        steps += 1;
        if steps > known.len() {
            return None;
        }
    }
    let mut volumes = Vec::new();
    let mut at = id;
    while at != 0 {
        let (p, _, next) = known.get(&at)?;
        volumes.push(p.clone());
        at = *next;
        if volumes.len() > known.len() {
            return None;
        }
    }
    (volumes.len() > 1).then_some(volumes)
}

/// The volumes of a split archive as one archive: every volume after the first read from
/// the end of its header records on.
pub fn join_volumes(files: Vec<File>) -> io::Result<Blob> {
    let mut parts = Vec::with_capacity(files.len());
    for (i, f) in files.into_iter().enumerate() {
        let blob = Blob::from_file(f)?;
        if i == 0 {
            parts.push(blob);
            continue;
        }
        let src = blob.reader();
        let mut cur = Cursor {
            src: &src,
            at: 0,
            len: blob.len(),
        };
        prefix(&mut cur).map_err(io::Error::other)?;
        parts.push(blob.slice_from(cur.at));
    }
    Ok(Blob::concat(parts))
}
