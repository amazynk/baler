//! RAR reading for baler (RAR 1.3 through 7), on top of the pure-Rust `rars` crate: solid
//! streams, volume sets, and encrypted headers and payloads.
//!
//! Non-solid archives are indexed: members decode independently, so entries extract in
//! parallel. Solid archives and volume sets are one decode stream, run on a helper thread that
//! starts only once contents are first read, so listing decodes nothing. Plain RAR5 data goes
//! through baler's own decoder instead (see `fast5`).

#![feature(hint_prefetch)]
#![allow(clippy::inline_always)]

mod fast5;
mod pipe;
mod unpack5;
mod volumes;

use std::{
    io::{self, Read, Write},
    sync::{
        Arc,
        mpsc::{Receiver, SyncSender, sync_channel},
    },
    thread::{self, Scope, ScopedJoinHandle},
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use baler_core::{
    ArchiveInfo, ArchivePath, ArchiveReader, DetailedVisitor, Entry, EntryDetails, EntryKind,
    Error, IndexedArchive, IndexedCursor, Result, StreamArchive, Visitor,
    io::BlobReader,
    text::{self, Charset, Origin},
    time::{self, Civil},
};
use pipe::{PipeReader, PipeWriter};
use rars::{
    ArchiveFamily, ArchiveMember, ArchiveMemberDetail, ArchiveReadOptions, ExtractionDecision,
    ReadCancellation,
};
pub use volumes::{first_volume, volume_paths};

/// Members up to this size decode straight into memory; larger ones stream through a pipe.
const INLINE_LIMIT: u64 = 16 << 20;
/// Longest symlink target accepted from file contents (legacy Unix links).
const LINK_LIMIT: u64 = 64 << 10;

/// Opens a RAR archive. `more_volumes` is asked for the following volumes, in order, only
/// when the first one belongs to a multi-volume set.
pub fn open(
    first: BlobReader,
    password: Option<&[u8]>,
    more_volumes: impl FnOnce() -> Result<Vec<BlobReader>>,
) -> Result<ArchiveReader<'static>> {
    open_with(first, password, more_volumes, None)
}

/// Like [`open`], decoding RAR 1.x-4 names stored without Unicode (OEM code pages) with
/// `charset` instead of a detected one.
pub fn open_with(
    first: BlobReader,
    password: Option<&[u8]>,
    more_volumes: impl FnOnce() -> Result<Vec<BlobReader>>,
    charset: Option<Charset>,
) -> Result<ArchiveReader<'static>> {
    let options = ArchiveReadOptions::with_optional_password(password);
    let read = |r| rars::ArchiveReader::read_reader_with_options(r, options).map_err(rar_err);
    let packed = first.clone();
    let archive = read(first)?;
    let password = password.map(Arc::from);
    if is_volume(&archive) {
        let mut set = vec![archive];
        for r in more_volumes()? {
            set.push(read(r)?);
        }
        if set.len() > 1 {
            let raw = rars::volume_members(&set).map_err(rar_err)?;
            let mut members: Vec<Member> = raw.iter().map(Member::new).collect();
            let info = archive_info(&set[0], &raw, &mut members, password.as_deref(), charset);
            return Ok(ArchiveReader::Stream(Box::new(RarStream {
                members,
                source: Source::Volumes(set),
                password,
                fast: None,
                info,
            })));
        }
        let archive = set.pop().expect("one volume");
        return Ok(single(archive, password, packed, charset));
    }
    Ok(single(archive, password, packed, charset))
}

/// Decodes legacy (non-Unicode) names with one charset for the archive, and reads the
/// archive comment.
fn archive_info(
    archive: &rars::Archive,
    raw: &[ArchiveMember],
    members: &mut [Member],
    password: Option<&[u8]>,
    force: Option<Charset>,
) -> ArchiveInfo {
    let legacy: Vec<usize> = (0..raw.len())
        .filter(|&i| !raw[i].name_is_unicode() && !raw[i].meta.name.is_ascii())
        .collect();
    // DOS, OS/2 and Windows hosts store OEM code pages.
    let dos = legacy
        .iter()
        .filter(|&&i| raw[i].meta.host_os.is_none_or(|h| h <= 2))
        .count();
    let origin = if dos * 2 >= legacy.len() {
        Origin::Dos
    } else {
        Origin::Other
    };
    let charset = if legacy.is_empty() {
        None
    } else {
        force.or_else(|| text::detect(legacy.iter().map(|&i| &raw[i].meta.name[..]), origin))
    };
    if let Some(charset) = charset {
        for &i in &legacy {
            members[i].name = charset.decode(&raw[i].meta.name).into_owned();
        }
    }
    let comment = archive.comment(password).ok().flatten().map(|c| {
        let c = &c[..c.iter().rposition(|&b| b != 0).map_or(0, |end| end + 1)];
        match std::str::from_utf8(c) {
            Ok(s) => s.to_owned(),
            Err(_) => charset.unwrap_or(Charset::CP437).decode(c).into_owned(),
        }
    });
    ArchiveInfo {
        comment,
        name_charset: charset,
    }
}

fn single(
    archive: rars::Archive,
    password: Option<Arc<[u8]>>,
    packed: BlobReader,
    charset: Option<Charset>,
) -> ArchiveReader<'static> {
    let raw: Vec<ArchiveMember> = archive.members().collect();
    let mut members: Vec<Member> = raw.iter().map(Member::new).collect();
    let info = archive_info(&archive, &raw, &mut members, password.as_deref(), charset);
    let split = raw
        .iter()
        .any(|m| m.meta.is_split_before || m.meta.is_split_after);
    if split || is_solid(&archive) {
        let fast = match &archive {
            rars::Archive::Rar50Plus(a) => {
                fast5::plan(a, &members, &header_positions(&archive)).map(|plan| (plan, packed))
            }
            _ => None,
        };
        return ArchiveReader::Stream(Box::new(RarStream {
            source: Source::Single(archive),
            members,
            password,
            fast,
            info,
        }));
    }
    let order = header_positions(&archive)
        .into_iter()
        .enumerate()
        .filter(|&(m, _)| members.get(m).is_some_and(|m| !m.is_root_dir()))
        .collect();
    ArchiveReader::Indexed(Box::new(RarIndex {
        archive,
        members,
        order,
        password,
        packed,
        info,
    }))
}

fn is_volume(archive: &rars::Archive) -> bool {
    match archive {
        rars::Archive::Rar13(a) => a.main.is_volume(),
        rars::Archive::Rar15To40(a) => a.main.is_volume(),
        rars::Archive::Rar50Plus(a) => a.main.is_volume(),
        _ => false,
    }
}

/// Mirrors `rars`' own conservative rule: any member flag makes the whole archive solid.
fn is_solid(archive: &rars::Archive) -> bool {
    match archive {
        rars::Archive::Rar13(a) => a.main.is_solid(),
        rars::Archive::Rar15To40(a) => {
            a.main.is_solid() || a.files().any(rars::rar15_40::FileHeader::is_solid)
        }
        rars::Archive::Rar50Plus(a) => {
            a.main.is_solid() || a.files().any(|f| f.compression_info & 0x40 != 0)
        }
        _ => true,
    }
}

/// Where each member's header lives, in `members()` order.
fn header_positions(archive: &rars::Archive) -> Vec<usize> {
    match archive {
        rars::Archive::Rar13(a) => (0..a.entries.len()).collect(),
        rars::Archive::Rar15To40(a) => (a.blocks.iter().enumerate())
            .filter(|(_, b)| matches!(b, rars::rar15_40::Block::File(_)))
            .map(|(i, _)| i)
            .collect(),
        rars::Archive::Rar50Plus(a) => (a.blocks.iter().enumerate())
            .filter(|(_, b)| matches!(b, rars::rar50::Block::File(_)))
            .map(|(i, _)| i)
            .collect(),
        _ => Vec::new(),
    }
}

#[derive(Debug, Clone)]
enum Kind {
    File,
    Dir,
    Symlink(String),
    /// Unix symlink whose target is stored as the member's contents (RAR 2.x-4.x).
    LegacySymlink,
    Hardlink(String),
    Special,
}

#[derive(Debug)]
struct Member {
    raw_name: Vec<u8>,
    name: String,
    kind: Kind,
    size: u64,
    packed: u64,
    encrypted: bool,
    /// Display names of the compression method and the encryption.
    method: &'static str,
    encryption: &'static str,
    mode: Option<u32>,
    mtime: Option<SystemTime>,
}

impl Member {
    fn new(m: &ArchiveMember) -> Self {
        let meta = &m.meta;
        let name = m.decoded_name(None).map_or_else(
            |_| String::from_utf8_lossy(&meta.name).into_owned(),
            |n| String::from_utf8_lossy(&n).into_owned(),
        );
        let unix = match meta.family {
            ArchiveFamily::Rar50Plus => meta.host_os == Some(1),
            ArchiveFamily::Rar15To40 => meta.host_os == Some(3),
            _ => false,
        };
        let file_type = if unix { meta.file_attr & 0o170_000 } else { 0 };
        let redirection = match &m.detail {
            ArchiveMemberDetail::Rar50Plus { redirection, .. } => redirection.as_ref(),
            _ => None,
        };
        let kind = if let Some(r) = redirection {
            let target = String::from_utf8_lossy(&r.target_name).into_owned();
            match r.redirection_type {
                1 | 2 => Kind::Symlink(target),
                // Hard links and file copies both name an earlier member with the same data.
                4 | 5 => Kind::Hardlink(target),
                _ => Kind::Special,
            }
        } else if meta.is_directory {
            Kind::Dir
        } else if file_type == 0o120_000 {
            Kind::LegacySymlink
        } else if file_type == 0 || file_type == 0o100_000 {
            Kind::File
        } else {
            Kind::Special
        };
        Self {
            raw_name: meta.name.clone(),
            name,
            kind,
            size: meta.unpacked_size,
            packed: meta.packed_size,
            encrypted: meta.is_encrypted,
            method: method_name(m),
            encryption: match meta.family {
                ArchiveFamily::Rar50Plus => "AES-256",
                ArchiveFamily::Rar15To40 => match &m.detail {
                    ArchiveMemberDetail::Rar15To40 { unpack_version, .. }
                        if *unpack_version < 29 =>
                    {
                        "RAR 2.0 cipher"
                    }
                    _ => "AES-128",
                },
                _ => "RAR 1.x cipher",
            },
            mode: unix.then_some((meta.file_attr & 0o7777) as u32),
            mtime: meta.file_time.and_then(|t| match meta.family {
                ArchiveFamily::Rar50Plus => {
                    UNIX_EPOCH.checked_add(Duration::from_secs(u64::from(t)))
                }
                _ => dos_time(t),
            }),
        }
    }

    fn details(&self) -> EntryDetails {
        let renamed = ArchivePath::new(&self.name).map_or(true, |p| {
            p.as_str() != self.name.trim_end_matches(['/', '\\'])
        });
        EntryDetails {
            packed: Some(self.packed),
            crc32: None,
            encrypted: self.encrypted,
            method: matches!(self.kind, Kind::File).then_some(self.method.into()),
            encryption: self.encrypted.then_some(self.encryption),
            raw_name: renamed.then(|| self.name.clone()),
        }
    }

    /// Whether `rars` produces a data stream for this member.
    fn has_data(&self) -> bool {
        matches!(self.kind, Kind::File | Kind::LegacySymlink)
    }

    fn is_root_dir(&self) -> bool {
        matches!(self.kind, Kind::Dir) && ArchivePath::is_root(&self.name)
    }

    /// The entry, with legacy symlink targets still to be filled in from the contents.
    fn entry(&self) -> Result<Entry> {
        let kind = match &self.kind {
            Kind::File => EntryKind::File,
            Kind::Dir => EntryKind::Dir,
            Kind::Symlink(t) => EntryKind::Symlink(t.clone()),
            Kind::LegacySymlink => EntryKind::Symlink(String::new()),
            Kind::Hardlink(t) => EntryKind::Hardlink(ArchivePath::new(t)?),
            Kind::Special => EntryKind::Special,
        };
        Ok(Entry {
            meta: None,
            path: ArchivePath::new(&self.name)?,
            size: if kind == EntryKind::File {
                self.size
            } else {
                0
            },
            kind,
            mode: self.mode,
            mtime: self.mtime,
        })
    }

    fn check_link_size(&self) -> Result<()> {
        if self.size > LINK_LIMIT {
            return Err(Error::corrupt(
                "rar",
                format!("`{}`: oversized symlink", self.name),
            ));
        }
        Ok(())
    }
}

/// The compression method of a member: `Stored`, or the RAR algorithm version.
fn method_name(m: &ArchiveMember) -> &'static str {
    if m.meta.is_stored {
        return "Stored";
    }
    match &m.detail {
        ArchiveMemberDetail::Rar13 { .. } => "RAR 1.3",
        ArchiveMemberDetail::Rar15To40 { unpack_version, .. } => match unpack_version {
            ..=15 => "RAR 1.5",
            16..=20 => "RAR 2.0",
            26 => "RAR 2.6",
            _ => "RAR 2.9",
        },
        ArchiveMemberDetail::Rar50Plus {
            compression_info, ..
        } => {
            if compression_info.trailing_zeros() >= 6 {
                "RAR5"
            } else {
                "RAR7"
            }
        }
        _ => "RAR",
    }
}

/// DOS date and time, treated as UTC like zip's.
fn dos_time(raw: u32) -> Option<SystemTime> {
    let (date, t) = (raw >> 16, raw & 0xffff);
    time::to_system_time(Civil {
        year: 1980 + i64::from(date >> 9),
        month: ((date >> 5) & 15) as u8,
        day: (date & 31) as u8,
        hour: (t >> 11) as u8,
        minute: ((t >> 5) & 63) as u8,
        second: ((t & 31) * 2) as u8,
    })
}

/// `rars`' RAR 1.x-4.x decoders read zeros once a member's packed data runs out instead of
/// failing, so a header claiming gigabytes over a few packed bytes made them decode garbage
/// up to that size (found by fuzzing: a 1 KiB RAR 1.3 file claiming 4 GiB). No real
/// member compresses this well; such a header is corrupt.
const MAX_RATIO: u64 = 16 << 10;
const RATIO_SLACK: u64 = 1 << 20;

fn check_ratio(archive: &rars::Archive, name: &str, size: u64, packed: u64) -> Result<()> {
    let legacy = matches!(
        archive,
        rars::Archive::Rar13(_) | rars::Archive::Rar15To40(_)
    );
    let most = packed.saturating_mul(MAX_RATIO).saturating_add(RATIO_SLACK);
    if legacy && size > most {
        return Err(Error::corrupt(
            "rar",
            format!("{name}: {size} bytes cannot unpack from {packed} packed bytes"),
        ));
    }
    Ok(())
}

fn check_size(member: &Member, len: usize) -> Result<()> {
    if len as u64 == member.size {
        Ok(())
    } else {
        Err(Error::corrupt(
            "rar",
            format!("`{}`: size differs from its header", member.name),
        ))
    }
}

fn link_target(data: &[u8]) -> String {
    String::from_utf8_lossy(data).into_owned()
}

/// A non-solid archive whose members decode independently.
pub struct RarIndex {
    archive: rars::Archive,
    members: Vec<Member>,
    /// Visible entries as (member, header position).
    order: Vec<(usize, usize)>,
    password: Option<Arc<[u8]>>,
    packed: BlobReader,
    info: ArchiveInfo,
}

impl std::fmt::Debug for RarIndex {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RarIndex")
            .field("entries", &self.order.len())
            .finish_non_exhaustive()
    }
}

impl RarIndex {
    fn slot(&self, index: usize) -> Result<(&Member, usize)> {
        let &(m, pos) = self
            .order
            .get(index)
            .ok_or_else(|| Error::Invalid(format!("rar entry {index} out of range")))?;
        Ok((&self.members[m], pos))
    }

    fn decode(&self, pos: usize, mut out: &mut dyn Write) -> Result<()> {
        let pw = self.password.as_deref();
        let result = match &self.archive {
            rars::Archive::Rar13(a) => a.entries[pos].write_to(a, pw, &mut out),
            rars::Archive::Rar15To40(a) => match &a.blocks[pos] {
                rars::rar15_40::Block::File(f) => f.write_to(a, pw, &mut out),
                _ => unreachable!("positions only name file headers"),
            },
            rars::Archive::Rar50Plus(a) => {
                if let Some(done) = fast5::decode_member(a, pos, &self.packed, out) {
                    return done;
                }
                match &a.blocks[pos] {
                    rars::rar50::Block::File(f) => f.write_to(a, pw, &mut out),
                    _ => unreachable!("positions only name file headers"),
                }
            }
            _ => return Err(Error::Unsupported("this rar family".into())),
        };
        result.map_err(rar_err)
    }

    fn decode_link(&self, member: &Member, pos: usize) -> Result<String> {
        member.check_link_size()?;
        let mut buf = Vec::new();
        self.decode(pos, &mut buf)?;
        check_size(member, buf.len())?;
        Ok(link_target(&buf))
    }
}

impl IndexedArchive for RarIndex {
    fn len(&self) -> usize {
        self.order.len()
    }

    fn entry(&self, index: usize) -> Result<Entry> {
        let (member, pos) = self.slot(index)?;
        let mut entry = member.entry()?;
        if matches!(member.kind, Kind::LegacySymlink) {
            entry.kind = EntryKind::Symlink(self.decode_link(member, pos)?);
        }
        Ok(entry)
    }

    fn details(&self, index: usize) -> EntryDetails {
        self.slot(index)
            .map_or_else(|_| EntryDetails::default(), |(member, _)| member.details())
    }

    fn info(&self) -> ArchiveInfo {
        self.info.clone()
    }

    fn cursor(&self) -> Result<Box<dyn IndexedCursor + '_>> {
        Ok(Box::new(RarCursor(self)))
    }
}

struct RarCursor<'a>(&'a RarIndex);

impl IndexedCursor for RarCursor<'_> {
    fn visit(&mut self, index: usize, visitor: &mut Visitor<'_>) -> Result<()> {
        let index_ = self.0;
        let (member, pos) = index_.slot(index)?;
        let mut entry = member.entry()?;
        match member.kind {
            Kind::File => {}
            Kind::LegacySymlink => {
                entry.kind = EntryKind::Symlink(index_.decode_link(member, pos)?);
                return visitor(entry, &mut io::empty());
            }
            _ => return visitor(entry, &mut io::empty()),
        }
        check_ratio(
            &index_.archive,
            &format!("`{}`", member.name),
            member.size,
            member.packed,
        )?;
        if member.size <= INLINE_LIMIT {
            let mut buf = Vec::with_capacity(member.size as usize);
            index_.decode(pos, &mut buf)?;
            check_size(member, buf.len())?;
            return visitor(entry, &mut buf.as_slice());
        }
        thread::scope(|s| {
            let (mut writer, mut reader) = pipe::pipe(member.size);
            s.spawn(move || {
                let result = index_.decode(pos, &mut writer);
                writer.finish(result);
            });
            // Dropping the reader early makes the decoder's next write fail, ending it.
            visitor(entry, &mut reader)
        })
    }
}

enum Source {
    Single(rars::Archive),
    Volumes(Vec<rars::Archive>),
}

/// A solid archive or a volume set: one decode stream, read front to back.
pub struct RarStream {
    source: Source,
    members: Vec<Member>,
    password: Option<Arc<[u8]>>,
    /// Linear solid RAR5 decoding, with a reader for the packed data.
    fast: Option<(fast5::Plan, BlobReader)>,
    info: ArchiveInfo,
}

impl std::fmt::Debug for RarStream {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RarStream")
            .field("entries", &self.members.len())
            .field("linear_rar5", &self.fast.is_some())
            .finish_non_exhaustive()
    }
}

impl StreamArchive for RarStream {
    fn info(&self) -> ArchiveInfo {
        self.info.clone()
    }

    fn visit(self: Box<Self>, visitor: &mut Visitor<'_>) -> Result<()> {
        self.walk(&mut |entry, _, data| visitor(entry?, data))
    }

    fn visit_detailed(self: Box<Self>, visitor: &mut DetailedVisitor<'_>) -> Result<()> {
        self.walk(visitor)
    }
}

impl RarStream {
    /// [`check_ratio`] for a solid stream or volume set: members share one decoder, so only
    /// the totals can be judged.
    fn check_ratio(&self) -> Result<()> {
        let archive = match &self.source {
            Source::Single(a) => a,
            Source::Volumes(set) => &set[0],
        };
        let files = self.members.iter().filter(|m| matches!(m.kind, Kind::File));
        let (size, packed) = files.fold((0u64, 0u64), |(s, p), m| {
            (s.saturating_add(m.size), p.saturating_add(m.packed))
        });
        check_ratio(archive, "solid stream", size, packed)
    }

    fn walk(&self, visitor: &mut DetailedVisitor<'_>) -> Result<()> {
        self.check_ratio()?;
        let stream = self;
        thread::scope(|scope| {
            let mut feed: Box<dyn Members> = match (&stream.source, &stream.fast) {
                (Source::Single(rars::Archive::Rar50Plus(a)), Some((plan, raw))) => {
                    Box::new(fast5::Feed::new(scope, a, plan, raw))
                }
                _ => Box::new(Feed {
                    scope,
                    stream,
                    cancel: ReadCancellation::new(),
                    ctl: None,
                    producer: None,
                    current: None,
                }),
            };
            for (i, member) in stream.members.iter().enumerate() {
                if member.is_root_dir() {
                    continue;
                }
                let details = member.details();
                let mut entry = match member.entry() {
                    Ok(entry) => entry,
                    Err(e) => {
                        visitor(Err(e), &details, &mut io::empty())?;
                        continue;
                    }
                };
                match member.kind {
                    Kind::File => visitor(
                        Ok(entry),
                        &details,
                        &mut EntryReader {
                            feed: &mut *feed,
                            index: i,
                        },
                    )?,
                    Kind::LegacySymlink => {
                        member.check_link_size()?;
                        let mut target = Vec::new();
                        EntryReader {
                            feed: &mut *feed,
                            index: i,
                        }
                        .take(LINK_LIMIT)
                        .read_to_end(&mut target)
                        .map_err(baler_core::error::from_io)?;
                        entry.kind = EntryKind::Symlink(link_target(&target));
                        visitor(Ok(entry), &details, &mut io::empty())?;
                    }
                    _ => visitor(Ok(entry), &details, &mut io::empty())?,
                }
            }
            feed.finish()
        })
    }
}

/// Decoded member data, handed out in member order.
trait Members {
    /// Reads from member `index`, skipping (but verifying) earlier members.
    fn read(&mut self, index: usize, buf: &mut [u8]) -> io::Result<usize>;
    /// Decodes whatever is left so trailing members get verified too.
    fn finish(self: Box<Self>) -> Result<()>;
}

/// Hands decoded members from the producer thread to entry readers, in order.
struct Feed<'scope, 'env> {
    scope: &'scope Scope<'scope, 'env>,
    stream: &'env RarStream,
    cancel: ReadCancellation,
    ctl: Option<Receiver<(usize, PipeReader)>>,
    producer: Option<ScopedJoinHandle<'scope, Result<()>>>,
    current: Option<(usize, PipeReader)>,
}

impl Feed<'_, '_> {
    fn start(&mut self) {
        let (tx, rx) = sync_channel(2);
        let (stream, cancel) = (self.stream, self.cancel.clone());
        self.producer = Some(self.scope.spawn(move || stream.produce(&tx, &cancel)));
        self.ctl = Some(rx);
    }

    /// The pipe carrying member `index`, discarding (but verifying) earlier members.
    fn pipe(&mut self, index: usize) -> Result<&mut PipeReader> {
        if self.ctl.is_none() {
            self.start();
        }
        loop {
            match &mut self.current {
                Some((j, _)) if *j == index => break,
                Some((j, _)) if *j > index => {
                    return Err(Error::corrupt("rar", "member missing from decoded stream"));
                }
                Some((_, reader)) => {
                    io::copy(reader, &mut io::sink()).map_err(baler_core::error::from_io)?;
                }
                None => {}
            }
            let next = self.ctl.as_ref().expect("started").recv();
            match next {
                Ok(next) => self.current = Some(next),
                Err(_) => return Err(self.producer_error()),
            }
        }
        Ok(&mut self.current.as_mut().expect("just matched").1)
    }

    fn producer_error(&mut self) -> Error {
        match self.producer.take().map(ScopedJoinHandle::join) {
            Some(Ok(Err(e))) => e,
            Some(Err(_)) => Error::Invalid("rar decoder thread panicked".into()),
            _ => Error::corrupt("rar", "member missing from decoded stream"),
        }
    }
}

impl Members for Feed<'_, '_> {
    fn read(&mut self, index: usize, buf: &mut [u8]) -> io::Result<usize> {
        self.pipe(index)?.read(buf)
    }

    fn finish(mut self: Box<Self>) -> Result<()> {
        if self.ctl.is_none() {
            return Ok(());
        }
        loop {
            if let Some((_, reader)) = &mut self.current {
                io::copy(reader, &mut io::sink()).map_err(baler_core::error::from_io)?;
            }
            match self.ctl.as_ref().expect("started").recv() {
                Ok(next) => self.current = Some(next),
                Err(_) => break,
            }
        }
        match self.producer.take().map(ScopedJoinHandle::join) {
            Some(Ok(result)) => result,
            Some(Err(_)) => Err(Error::Invalid("rar decoder thread panicked".into())),
            None => Ok(()),
        }
    }
}

impl Drop for Feed<'_, '_> {
    fn drop(&mut self) {
        // Stops an abandoned producer early instead of at its next write.
        self.cancel.cancel();
    }
}

struct EntryReader<'f> {
    feed: &'f mut dyn Members,
    index: usize,
}

impl Read for EntryReader<'_> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        self.feed.read(self.index, buf)
    }
}

/// Producer-side bookkeeping: each callback from `rars` means the previous member is done.
struct Announcer<'a> {
    ctl: &'a SyncSender<(usize, PipeReader)>,
    open: Option<PipeWriter>,
}

impl Announcer<'_> {
    fn begin(&mut self, member: Option<(usize, u64)>) -> rars::Result<Option<PipeWriter>> {
        if let Some(previous) = self.open.take() {
            previous.finish(Ok(()));
        }
        let Some((index, size)) = member else {
            return Ok(None);
        };
        let (writer, reader) = pipe::pipe(size);
        self.ctl
            .send((index, reader))
            .map_err(|_| rars::Error::from(io::Error::from(io::ErrorKind::BrokenPipe)))?;
        self.open = Some(writer.clone());
        Ok(Some(writer))
    }
}

impl RarStream {
    fn produce(
        &self,
        ctl: &SyncSender<(usize, PipeReader)>,
        cancel: &ReadCancellation,
    ) -> Result<()> {
        let options = ArchiveReadOptions::with_optional_password(self.password.as_deref())
            .with_cancellation(cancel);
        let mut announcer = Announcer { ctl, open: None };
        let mut next = 0;
        let result = match &self.source {
            Source::Single(archive) => archive
                .extract_with_control(options, |m| {
                    let i = next;
                    next += 1;
                    let ours = self.members.get(i).filter(|o| o.raw_name == m.meta.name);
                    let Some(ours) = ours else {
                        return Err(rars::Error::InvalidHeader("member order changed"));
                    };
                    Ok(
                        match announcer.begin(ours.has_data().then_some((i, ours.size)))? {
                            Some(w) => ExtractionDecision::Extract(Box::new(w)),
                            None => ExtractionDecision::Skip,
                        },
                    )
                })
                .map(drop),
            Source::Volumes(set) => rars::extract_volumes_to_with_options(set, options, |meta| {
                if meta.is_directory {
                    announcer.begin(None)?;
                    return Ok(Box::new(io::sink()) as Box<dyn Write>);
                }
                let found = (next..self.members.len()).find(|&j| {
                    let m = &self.members[j];
                    m.has_data() && m.raw_name == meta.name
                });
                let Some(i) = found else {
                    return Err(rars::Error::InvalidHeader(
                        "unexpected member in volume set",
                    ));
                };
                next = i + 1;
                let size = self.members[i].size;
                let writer = announcer.begin(Some((i, size)))?.expect("member given");
                Ok(Box::new(writer) as Box<dyn Write>)
            }),
        };
        match (result, announcer.open.take()) {
            (Ok(()), open) => {
                if let Some(w) = open {
                    w.finish(Ok(()));
                }
                Ok(())
            }
            // The member being decoded carries the error to whoever reads it.
            (Err(e), Some(w)) => {
                w.finish(Err(rar_err(e)));
                Ok(())
            }
            (Err(e), None) => Err(rar_err(e)),
        }
    }
}

fn rar_err(e: rars::Error) -> Error {
    use rars::ErrorKind as K;
    match e.kind() {
        K::PasswordRequired => Error::password_required("this rar archive"),
        K::BadPassword => Error::wrong_password("this rar archive"),
        K::UnsupportedFeature | K::UnsupportedFormat => Error::Unsupported(format!("rar: {e}")),
        K::Io => Error::Io(io::Error::other(e.to_string())),
        K::UnsafePath => Error::UnsafePath {
            path: e.to_string(),
            reason: "rejected by the rar reader",
        },
        K::ResourceLimit | K::Cancelled => Error::Invalid(format!("rar: {e}")),
        _ => Error::corrupt("rar", e),
    }
}

#[cfg(test)]
mod tests {
    use std::path::Path;

    /// Whether `single` would hand this archive to the linear solid RAR5 decoder.
    fn linear(name: &str) -> bool {
        let path = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("tests/data/rar5")
            .join(name);
        let archive = rars::ArchiveReader::read_path(path).unwrap();
        let members: Vec<_> = archive.members().map(|m| super::Member::new(&m)).collect();
        match &archive {
            rars::Archive::Rar50Plus(a) if super::is_solid(&archive) => {
                super::fast5::plan(a, &members, &super::header_positions(&archive)).is_some()
            }
            _ => false,
        }
    }

    #[test]
    fn solid_rar5_takes_the_linear_path() {
        assert!(linear("solid.rar"));
        assert!(linear("solid_exe.rar"));
        assert!(!linear("plain.rar"));
    }
}
