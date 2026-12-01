//! RAR5 decoding with baler's own decoder (`unpack5`), used where it beats `rars`.
//!
//! Solid groups run as one continuous LZ stream: `rars` re-copies its dictionary history
//! after every member, so a big solid archive of small files costs members x dictionary,
//! while this is linear. The decoder thread hands out large chunks of the joined output;
//! readers split them into members and check CRCs on their own thread.
//! Encrypted, split, stored or BLAKE2-hashed members stay with `rars`.

use std::{
    io::{self, Write},
    sync::mpsc::{Receiver, Sender, SyncSender, TryRecvError, channel, sync_channel},
    thread::{Scope, ScopedJoinHandle},
};

use baler_core::{Error, Result, io::BlobReader};
use rars::rar50::{Archive, Block, FileHeader};

use crate::{
    Member, Members,
    unpack5::{self, Corrupt, Job},
};

/// Largest dictionary accepted (as for unrar's default memory limit).
const MAX_WINDOW: u64 = 1 << 30;

/// Dictionary size and algorithm version, when `unpack5` can decode this member.
fn eligible(f: &FileHeader) -> Option<(u64, u8, bool)> {
    if f.encrypted || f.is_split_before() || f.is_split_after() || f.hash.is_some() {
        return None;
    }
    if f.is_stored() {
        return None;
    }
    let info = f.decoded_compression_info().ok()?;
    if info.dictionary_size > MAX_WINDOW || info.algorithm_version > 1 {
        return None;
    }
    Some((info.dictionary_size, info.algorithm_version, info.solid))
}

fn header(archive: &Archive, pos: usize) -> Option<&FileHeader> {
    match archive.blocks.get(pos) {
        Some(Block::File(f)) => Some(f),
        _ => None,
    }
}

fn range(f: &FileHeader) -> std::ops::Range<u64> {
    f.block.data_range.start as u64..f.block.data_range.end as u64
}

/// Decodes one independent member to `out`, or returns `None` to leave it to `rars`.
pub(crate) fn decode_member(
    archive: &Archive,
    pos: usize,
    raw: &BlobReader,
    out: &mut dyn Write,
) -> Option<Result<()>> {
    let f = header(archive, pos)?;
    let (dictionary, version, solid) = eligible(f)?;
    if solid {
        return None;
    }
    let job = Job {
        raw,
        ranges: vec![range(f)],
        sizes: vec![f.unpacked_size],
        dictionary,
        version,
    };
    let mut crc = crc32fast::Hasher::new();
    let mut failed = None;
    let result = unpack5::unpack(&job, &mut |data| {
        crc.update(data);
        out.write_all(data).map_err(|e| {
            failed = Some(e);
            Corrupt::Stopped
        })
    });
    Some(match (result, failed) {
        (_, Some(e)) => Err(e.into()),
        (Err(e), None) => Err(e),
        (Ok(()), None) => check_crc(f.data_crc32, crc.finalize()),
    })
}

fn check_crc(want: Option<u32>, got: u32) -> Result<()> {
    match want {
        Some(want) if want != got => Err(Error::corrupt("rar", "checksum mismatch")),
        _ => Ok(()),
    }
}

struct Part {
    member: usize,
    pos: usize,
    size: u64,
}

struct Group {
    parts: Vec<Part>,
    dictionary: u64,
    version: u8,
}

pub(crate) struct Plan(Vec<Group>);

/// How to decode a solid archive here, or `None` to leave it to `rars`.
pub(crate) fn plan(archive: &Archive, members: &[Member], positions: &[usize]) -> Option<Plan> {
    let mut groups: Vec<Group> = Vec::new();
    for (i, member) in members.iter().enumerate() {
        if !member.has_data() {
            continue;
        }
        let pos = *positions.get(i)?;
        let f = header(archive, pos)?;
        let part = Part {
            member: i,
            pos,
            size: f.unpacked_size,
        };
        if f.is_stored() && f.unpacked_size == 0 && !f.encrypted {
            // Empty files carry no stream; they join whatever group is open.
            match groups.last_mut() {
                Some(g) => g.parts.push(part),
                None => groups.push(Group {
                    parts: vec![part],
                    dictionary: 0,
                    version: 0,
                }),
            }
            continue;
        }
        let (dictionary, version, solid) = eligible(f)?;
        match groups.last_mut() {
            Some(g) if solid => {
                if g.version != version {
                    return None;
                }
                g.dictionary = g.dictionary.max(dictionary);
                g.parts.push(part);
            }
            _ => groups.push(Group {
                parts: vec![part],
                dictionary,
                version,
            }),
        }
    }
    Some(Plan(groups))
}

/// Output handed from the decoder thread to the readers.
enum Msg {
    Data(Vec<u8>),
    Fail(Error),
}

const CHUNK: usize = 1 << 20;
const DEPTH: usize = 8;

/// Decodes a planned solid archive into chunks of joined member data.
fn produce(
    archive: &Archive,
    plan: &Plan,
    raw: &BlobReader,
    tx: &SyncSender<Msg>,
    spare: &Receiver<Vec<u8>>,
) {
    let fresh = || match spare.try_recv() {
        Ok(mut v) => {
            v.clear();
            v
        }
        Err(TryRecvError::Empty | TryRecvError::Disconnected) => Vec::with_capacity(CHUNK),
    };
    let mut out = fresh();
    for group in &plan.0 {
        let headers: Vec<&FileHeader> = (group.parts.iter())
            .map(|p| header(archive, p.pos).expect("planned positions name file headers"))
            .collect();
        let job = Job {
            raw,
            ranges: headers.iter().map(|f| range(f)).collect(),
            sizes: group.parts.iter().map(|p| p.size).collect(),
            dictionary: group.dictionary,
            version: group.version,
        };
        let result = unpack5::unpack(&job, &mut |mut data| {
            while !data.is_empty() {
                let n = data.len().min(CHUNK - out.len());
                out.extend_from_slice(&data[..n]);
                data = &data[n..];
                if out.len() == CHUNK {
                    let full = std::mem::replace(&mut out, fresh());
                    tx.send(Msg::Data(full)).map_err(|_| Corrupt::Stopped)?;
                }
            }
            Ok(())
        });
        if let Err(e) = result {
            if !out.is_empty() {
                let _ = tx.send(Msg::Data(std::mem::take(&mut out)));
            }
            let _ = tx.send(Msg::Fail(e));
            return;
        }
    }
    if !out.is_empty() {
        let _ = tx.send(Msg::Data(out));
    }
}

/// Splits the decoder's output into members, checking each one's CRC.
pub(crate) struct Feed<'scope, 'env> {
    scope: &'scope Scope<'scope, 'env>,
    archive: &'env Archive,
    plan: &'env Plan,
    raw: &'env BlobReader,
    rx: Option<Receiver<Msg>>,
    spare: Option<Sender<Vec<u8>>>,
    producer: Option<ScopedJoinHandle<'scope, ()>>,
    chunk: Vec<u8>,
    off: usize,
    failed: bool,
    /// Data members in decode order: (member, size, crc).
    order: Vec<(usize, u64, Option<u32>)>,
    /// Index into `order` of the member being read.
    next: usize,
    left: u64,
    crc: crc32fast::Hasher,
}

impl<'scope, 'env> Feed<'scope, 'env> {
    pub(crate) fn new(
        scope: &'scope Scope<'scope, 'env>,
        archive: &'env Archive,
        plan: &'env Plan,
        raw: &'env BlobReader,
    ) -> Self {
        let order = (plan.0.iter().flat_map(|g| &g.parts))
            .map(|p| {
                let f = header(archive, p.pos).expect("planned positions name file headers");
                (p.member, p.size, f.data_crc32)
            })
            .collect();
        Self {
            scope,
            archive,
            plan,
            raw,
            rx: None,
            spare: None,
            producer: None,
            chunk: Vec::new(),
            off: 0,
            failed: false,
            order,
            next: 0,
            left: 0,
            crc: crc32fast::Hasher::new(),
        }
    }

    fn start(&mut self) {
        let (tx, rx) = sync_channel(DEPTH);
        let (spare_tx, spare_rx) = channel();
        let (archive, plan, raw) = (self.archive, self.plan, self.raw);
        self.producer = Some(
            self.scope
                .spawn(move || produce(archive, plan, raw, &tx, &spare_rx)),
        );
        self.rx = Some(rx);
        self.spare = Some(spare_tx);
        if let Some(&(_, size, _)) = self.order.first() {
            self.left = size;
        }
    }

    /// Makes unread decoded bytes available.
    fn refill(&mut self) -> Result<()> {
        if self.failed {
            return Err(Error::corrupt("rar", "rar5 decoding failed"));
        }
        while self.off == self.chunk.len() {
            match self.rx.as_ref().expect("started").recv() {
                Ok(Msg::Data(data)) => {
                    let old = std::mem::replace(&mut self.chunk, data);
                    self.off = 0;
                    if let Some(s) = &self.spare {
                        let _ = s.send(old);
                    }
                }
                Ok(Msg::Fail(e)) => {
                    self.failed = true;
                    return Err(e);
                }
                Err(_) => {
                    self.failed = true;
                    return Err(Error::corrupt("rar", "rar5 data ended early"));
                }
            }
        }
        Ok(())
    }

    /// Reads from the current member; `Ok(0)` once it is complete and verified.
    fn read_current(&mut self, buf: &mut [u8]) -> Result<usize> {
        let Some(&(_, _, want)) = self.order.get(self.next) else {
            return Ok(0);
        };
        if self.left == 0 {
            check_crc(want, std::mem::take(&mut self.crc).finalize())?;
            self.advance();
            return Ok(0);
        }
        self.refill()?;
        let n = buf
            .len()
            .min(self.chunk.len() - self.off)
            .min(usize::try_from(self.left).unwrap_or(usize::MAX));
        let data = &self.chunk[self.off..self.off + n];
        buf[..n].copy_from_slice(data);
        self.crc.update(data);
        self.off += n;
        self.left -= n as u64;
        if self.left == 0 {
            check_crc(want, std::mem::take(&mut self.crc).finalize())?;
            self.advance();
        }
        Ok(n)
    }

    fn advance(&mut self) {
        self.next += 1;
        self.left = self.order.get(self.next).map_or(0, |o| o.1);
        self.crc = crc32fast::Hasher::new();
    }

    /// Skips (but verifies) whatever is left of the current member.
    fn skip_current(&mut self) -> Result<()> {
        let start = self.next;
        while self.next == start && self.next < self.order.len() {
            if self.left == 0 {
                self.read_current(&mut [])?;
                continue;
            }
            self.refill()?;
            let n =
                (self.chunk.len() - self.off).min(usize::try_from(self.left).unwrap_or(usize::MAX));
            self.crc.update(&self.chunk[self.off..self.off + n]);
            self.off += n;
            self.left -= n as u64;
            if self.left == 0 {
                self.read_current(&mut [])?;
            }
        }
        Ok(())
    }

    /// Positions the stream at member `index`.
    fn seek(&mut self, index: usize) -> Result<()> {
        if self.rx.is_none() {
            self.start();
        }
        loop {
            match self.order.get(self.next) {
                Some(&(m, ..)) if m == index => return Ok(()),
                Some(&(m, ..)) if m < index => self.skip_current()?,
                _ => return Err(Error::corrupt("rar", "member missing from decoded stream")),
            }
        }
    }
}

impl Members for Feed<'_, '_> {
    fn read(&mut self, index: usize, buf: &mut [u8]) -> io::Result<usize> {
        if self.order.get(self.next).is_none_or(|o| o.0 > index) {
            // The member was fully read and verified already.
            return Ok(0);
        }
        self.seek(index)?;
        Ok(self.read_current(buf)?)
    }

    fn finish(mut self: Box<Self>) -> Result<()> {
        if self.rx.is_none() {
            return Ok(());
        }
        while self.next < self.order.len() {
            self.skip_current()?;
        }
        drop(self.rx.take());
        match self.producer.take().map(ScopedJoinHandle::join) {
            Some(Err(_)) => Err(Error::Invalid("rar decoder thread panicked".into())),
            _ => Ok(()),
        }
    }
}
