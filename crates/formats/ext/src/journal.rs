//! jbd2 journal replay, in memory: when an ext3/ext4 volume was not cleanly unmounted
//! (`needs_recovery`), its committed but unapplied transactions are found in the journal and
//! laid over the volume's blocks before any metadata is read. Nothing is ever written.
//!
//! Like the kernel's recovery: the log is scanned from `s_start`, transaction by
//! transaction (descriptor, data, revoke and commit blocks with the expected sequence
//! number, wrapping at the end of the log); only committed transactions count; a block
//! revoked by a transaction is not replayed from it or any earlier one; later transactions
//! win. Escaped data blocks get their magic number back. 64-bit block numbers and the v2
//! and v3 checksums (CRC-32C of the journal superblock, descriptor and revoke block tails,
//! commit blocks and every data block) are checked: a bad descriptor, revoke or commit
//! block ends the log there, a bad data block is not replayed. With fast commits the log
//! ends before the fast-commit area, whose blocks are handed on (see
//! [`crate::fast_commit`]). External journals are not supported (the volume is then read
//! as it is).
//!
//! Layout per the kernel's `Documentation/filesystems/ext4/journal.rst`.

use std::{collections::HashMap, io, sync::Arc};

use baler_core::{Error, Result};
use baler_format_volume::{ReadAt, Run, Volume, be16, be32, read_exact_at, read_runs_at};

const NAME: &str = "ext journal";
const MAGIC: u32 = 0xc03b_3998;
const DESCRIPTOR: u32 = 1;
const COMMIT: u32 = 2;
const SUPERBLOCK_V1: u32 = 3;
const SUPERBLOCK_V2: u32 = 4;
const REVOKE: u32 = 5;
const INCOMPAT_REVOKE: u32 = 0x1;
const INCOMPAT_64BIT: u32 = 0x2;
const INCOMPAT_ASYNC_COMMIT: u32 = 0x4;
const INCOMPAT_CSUM_V2: u32 = 0x8;
const INCOMPAT_CSUM_V3: u32 = 0x10;
const INCOMPAT_FAST_COMMIT: u32 = 0x20;
const KNOWN_INCOMPAT: u32 = INCOMPAT_REVOKE
    | INCOMPAT_64BIT
    | INCOMPAT_ASYNC_COMMIT
    | INCOMPAT_CSUM_V2
    | INCOMPAT_CSUM_V3
    | INCOMPAT_FAST_COMMIT;
const FLAG_ESCAPE: u32 = 1;
const FLAG_SAME_UUID: u32 = 2;
const FLAG_LAST_TAG: u32 = 8;
/// Replayed blocks kept in memory at most (bytes).
const MAX_OVERLAY: u64 = 512 << 20;

fn bad(what: impl std::fmt::Display) -> Error {
    Error::corrupt(NAME, what)
}

/// CRC-32C without the initial and final inversion, continuing from `crc` (as jbd2 and
/// e2fsprogs chain it).
fn crc32c(mut crc: u32, data: &[u8]) -> u32 {
    for &b in data {
        crc ^= u32::from(b);
        for _ in 0..8 {
            crc = (crc >> 1) ^ (0x82f6_3b78 & 0u32.wrapping_sub(crc & 1));
        }
    }
    crc
}

/// `a` is after `b` in the wrapping sequence-number space.
fn after(a: u32, b: u32) -> bool {
    a.wrapping_sub(b).cast_signed() > 0
}

/// The result of a replay: blocks to lay over the volume, and what happened.
#[derive(Debug, Default)]
pub(crate) struct Replay {
    pub blocks: HashMap<u64, Arc<[u8]>>,
    pub transactions: usize,
    pub bad_blocks: usize,
    /// The fast-commit area's blocks, in order, and the transaction ID its commits must
    /// carry (the one after the last committed transaction).
    pub fast_commits: Vec<Vec<u8>>,
    pub next_tid: u32,
}

/// The journal: its blocks (as runs of the volume) and its superblock's parameters.
struct Journal<'a> {
    vol: &'a dyn ReadAt,
    runs: &'a [Run],
    block: u64,
    first: u64,
    last: u64,
    incompat: u32,
    seed: u32,
}

impl Journal<'_> {
    fn read(&self, n: u64) -> Result<Vec<u8>> {
        let mut b = vec![0u8; self.block as usize];
        read_runs_at(self.vol, self.runs, n * self.block, &mut b, NAME)?;
        Ok(b)
    }

    fn next(&self, n: u64) -> u64 {
        if n + 1 >= self.last {
            self.first
        } else {
            n + 1
        }
    }

    fn csum(&self) -> bool {
        self.incompat & (INCOMPAT_CSUM_V2 | INCOMPAT_CSUM_V3) != 0
    }

    /// A descriptor or revoke block's tail checksum holds (or there is none).
    fn tail_ok(&self, b: &[u8]) -> bool {
        if !self.csum() {
            return true;
        }
        let at = b.len() - 4;
        let mut copy = b.to_vec();
        copy[at..].fill(0);
        crc32c(self.seed, &copy) == be32(b, at)
    }

    fn commit_ok(&self, b: &[u8]) -> bool {
        if !self.csum() {
            return true;
        }
        let mut copy = b.to_vec();
        copy[16..20].fill(0);
        crc32c(self.seed, &copy) == be32(b, 16)
    }

    /// Bytes per descriptor tag: the v3 tag, else 8 plus the high block number (64-bit)
    /// plus 2 bytes of padding with v2 checksums (as the kernel's `journal_tag_bytes`).
    fn tag_size(&self) -> usize {
        if self.incompat & INCOMPAT_CSUM_V3 != 0 {
            return 16;
        }
        8 + if self.incompat & INCOMPAT_64BIT != 0 {
            4
        } else {
            0
        } + if self.incompat & INCOMPAT_CSUM_V2 != 0 {
            2
        } else {
            0
        }
    }
}

/// One logged block: where it goes, where it is in the log, and how to check it.
struct Tag {
    target: u64,
    log: u64,
    escaped: bool,
    checksum: u32,
}

#[allow(clippy::too_many_lines)] // the scan follows the log's block types
/// Scans and replays the journal whose blocks are `runs` of `vol` (`len` bytes).
pub(crate) fn replay(vol: &dyn ReadAt, runs: &[Run], len: u64) -> Result<Replay> {
    let mut sb = [0u8; 1024];
    read_runs_at(vol, runs, 0, &mut sb, NAME)?;
    if be32(&sb, 0) != MAGIC || !matches!(be32(&sb, 4), SUPERBLOCK_V1 | SUPERBLOCK_V2) {
        return Err(bad("no journal superblock"));
    }
    let block = u64::from(be32(&sb, 12));
    if !block.is_power_of_two() || !(1024..=65536).contains(&block) {
        return Err(bad("bad journal block size"));
    }
    let v2 = be32(&sb, 4) == SUPERBLOCK_V2;
    let incompat = if v2 { be32(&sb, 40) } else { 0 };
    if incompat & !KNOWN_INCOMPAT != 0 {
        return Err(Error::Unsupported(format!(
            "journal features {:#x}",
            incompat & !KNOWN_INCOMPAT
        )));
    }
    let csum = incompat & (INCOMPAT_CSUM_V2 | INCOMPAT_CSUM_V3) != 0;
    if csum {
        let mut copy = sb;
        copy[0xfc..0x100].fill(0);
        if crc32c(!0, &copy) != be32(&sb, 0xfc) {
            return Err(bad("journal superblock checksum mismatch"));
        }
    }
    let maxlen = u64::from(be32(&sb, 16)).min(len / block);
    // The fast-commit area is the journal's last blocks (0 means the default 256); as in
    // the kernel and e2fsck, the log ends before it and its first block is one further.
    let fc_blocks = if incompat & INCOMPAT_FAST_COMMIT != 0 {
        match be32(&sb, 0x54) {
            0 => 256,
            n => u64::from(n),
        }
    } else {
        0
    };
    let last = maxlen.saturating_sub(fc_blocks);
    let first = u64::from(be32(&sb, 20));
    let mut seq = be32(&sb, 24);
    let start = u64::from(be32(&sb, 28));
    let mut out = Replay::default();
    if start == 0 {
        // A clean journal: nothing to replay.
        return Ok(out);
    }
    if first == 0 || first >= last || start < first || start >= last {
        return Err(bad("bad journal geometry"));
    }
    let j = Journal {
        vol,
        runs,
        block,
        first,
        last,
        incompat,
        seed: crc32c(!0, &sb[48..64]),
    };

    // Pass 1: the committed transactions, and the revokes they carry.
    let mut committed: Vec<(u32, Vec<Tag>)> = Vec::new();
    let mut revoked: HashMap<u64, u32> = HashMap::new();
    let mut tags: Vec<Tag> = Vec::new();
    let mut pending_revokes: Vec<u64> = Vec::new();
    let mut n = start;
    // Each log block is visited at most once per pass around the log.
    for _ in 0..(last - first) {
        let b = j.read(n)?;
        if be32(&b, 0) != MAGIC || be32(&b, 8) != seq {
            break;
        }
        match be32(&b, 4) {
            DESCRIPTOR => {
                if !j.tail_ok(&b) {
                    break;
                }
                let end = b.len() - if csum { 4 } else { 0 };
                let size = j.tag_size();
                let mut p = 12;
                let mut data = n;
                while p + size <= end {
                    let flags = if size == 16 {
                        be32(&b, p + 4)
                    } else {
                        u32::from(be16(&b, p + 6))
                    };
                    let mut target = u64::from(be32(&b, p));
                    if incompat & INCOMPAT_64BIT != 0 {
                        target |= u64::from(be32(&b, p + 8)) << 32;
                    }
                    let checksum = if size == 16 {
                        be32(&b, p + 12)
                    } else {
                        u32::from(be16(&b, p + 4))
                    };
                    data = j.next(data);
                    tags.push(Tag {
                        target,
                        log: data,
                        escaped: flags & FLAG_ESCAPE != 0,
                        checksum,
                    });
                    p += size;
                    if flags & FLAG_SAME_UUID == 0 {
                        p += 16;
                    }
                    if flags & FLAG_LAST_TAG != 0 {
                        break;
                    }
                }
                n = j.next(data);
            }
            COMMIT => {
                if !j.commit_ok(&b) {
                    break;
                }
                for r in pending_revokes.drain(..) {
                    let e = revoked.entry(r).or_insert(seq);
                    if after(seq, *e) {
                        *e = seq;
                    }
                }
                committed.push((seq, std::mem::take(&mut tags)));
                seq = seq.wrapping_add(1);
                n = j.next(n);
            }
            REVOKE => {
                if !j.tail_ok(&b) {
                    break;
                }
                let used = (be32(&b, 12) as usize).min(b.len());
                let size = if incompat & INCOMPAT_64BIT != 0 { 8 } else { 4 };
                let mut p = 16;
                while p + size <= used {
                    pending_revokes.push(if size == 8 {
                        (u64::from(be32(&b, p)) << 32) | u64::from(be32(&b, p + 4))
                    } else {
                        u64::from(be32(&b, p))
                    });
                    p += size;
                }
                n = j.next(n);
            }
            _ => break,
        }
    }

    out.next_tid = seq;
    if fc_blocks > 1 {
        for n in last + 1..maxlen {
            out.fast_commits.push(j.read(n)?);
        }
    }

    // Pass 2: replay, oldest first, skipping revoked blocks and bad data.
    let mut kept = 0u64;
    for (seq, tags) in committed {
        out.transactions += 1;
        for t in tags {
            if revoked.get(&t.target).is_some_and(|&r| !after(seq, r)) {
                continue;
            }
            let mut data = j.read(t.log)?;
            if csum {
                let c = crc32c(crc32c(j.seed, &seq.to_be_bytes()), &data);
                let ok = if incompat & INCOMPAT_CSUM_V3 != 0 {
                    c == t.checksum
                } else {
                    c & 0xffff == t.checksum
                };
                if !ok {
                    out.bad_blocks += 1;
                    continue;
                }
            }
            if t.escaped {
                data[..4].copy_from_slice(&MAGIC.to_be_bytes());
            }
            if out.blocks.insert(t.target, data.into()).is_none() {
                kept += block;
                if kept > MAX_OVERLAY {
                    return Err(Error::Unsupported("replaying a journal this large".into()));
                }
            }
        }
    }
    Ok(out)
}

/// A volume with replayed blocks laid over it.
pub(crate) struct Overlay {
    pub inner: Volume,
    pub block: u64,
    pub blocks: HashMap<u64, Arc<[u8]>>,
}

impl ReadAt for Overlay {
    fn read_at(&self, offset: u64, buf: &mut [u8]) -> io::Result<usize> {
        if offset >= self.inner.size() || buf.is_empty() {
            return Ok(0);
        }
        let index = offset / self.block;
        let within = (offset % self.block) as usize;
        let n = buf
            .len()
            .min(self.block as usize - within)
            .min(usize::try_from(self.inner.size() - offset).unwrap_or(usize::MAX));
        match self.blocks.get(&index) {
            Some(b) => buf[..n].copy_from_slice(&b[within..within + n]),
            None => read_exact_at(&*self.inner, offset, &mut buf[..n], NAME)
                .map_err(io::Error::other)?,
        }
        Ok(n)
    }

    fn size(&self) -> u64 {
        self.inner.size()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn raw_crc32c_and_sequence_order() {
        // The standard CRC-32C check value, with the usual inversions applied around it.
        assert_eq!(!crc32c(!0, b"123456789"), 0xe306_9283);
        assert!(after(1, 0));
        assert!(after(0, u32::MAX));
        assert!(!after(5, 5));
    }
}
