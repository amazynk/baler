//! ext4 fast commits, replayed in memory: after the jbd2 log, a volume mounted with
//! `fast_commit` may hold logical updates in the journal's fast-commit area (its last
//! `s_num_fc_blks` blocks) that no full transaction has written yet. They are applied the
//! way e2fsck's `ext4_fc_replay` applies them, but to the listing rather than to the
//! volume: inode updates, extent additions and removals, and directory entries added or
//! removed. Nothing is written.
//!
//! Tags (`fs/ext4/fast_commit.h`, little-endian): `{u16 tag, u16 len}` then `len` bytes;
//! `HEAD {features, tid}` must open the area with the expected transaction ID (the one
//! after the last committed jbd2 transaction); `ADD_RANGE {ino, ext4_extent}`, `DEL_RANGE`
//! `{ino, lblk, len}`, `CREAT`/`LINK`/`UNLINK` `{parent ino, ino, name}`, `INODE {ino, raw
//! inode}`, `PAD`, and `TAIL {tid, crc}`: the CRC-32C (raw, seeded 0) of every tag since the
//! previous TAIL up to this one's tid. Tags never cross a block. Only tags up to the last
//! TAIL whose tid and CRC hold are replayed; an unknown tag or a bad TAIL ends the area.

use std::collections::HashMap;

use baler_format_volume::{le16, le32};

const ADD_RANGE: u16 = 1;
const DEL_RANGE: u16 = 2;
const CREAT: u16 = 3;
const LINK: u16 = 4;
const UNLINK: u16 = 5;
const INODE: u16 = 6;
const PAD: u16 = 7;
const TAIL: u16 = 8;
const HEAD: u16 = 9;

/// CRC-32C without the inversions (the kernel's `crc32c()`).
fn crc32c(mut crc: u32, data: &[u8]) -> u32 {
    for &b in data {
        crc ^= u32::from(b);
        for _ in 0..8 {
            crc = (crc >> 1) ^ (0x82f6_3b78 & 0u32.wrapping_sub(crc & 1));
        }
    }
    crc
}

/// A change to an inode's block mapping, in log order.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Range {
    /// `len` blocks from `logical` now map to `physical` (`None`: unwritten, reads zeros).
    Add {
        logical: u64,
        len: u64,
        physical: Option<u64>,
    },
    /// `len` blocks from `logical` are unmapped.
    Del { logical: u64, len: u64 },
}

/// A change to a directory, in log order.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Dentry {
    Add(Vec<u8>, u32),
    Remove(Vec<u8>),
}

/// The replayable fast commits.
#[derive(Debug, Default)]
pub(crate) struct FastCommits {
    /// Inode updates: the logged raw inode (the latest).
    pub inodes: HashMap<u32, Vec<u8>>,
    pub ranges: HashMap<u32, Vec<Range>>,
    pub dentries: HashMap<u32, Vec<Dentry>>,
    /// Fast commits (TAILs) replayed, and tags.
    pub commits: usize,
    pub tags: usize,
}

impl FastCommits {
    pub(crate) fn is_empty(&self) -> bool {
        self.tags == 0
    }

    /// Lays logged inode fields over the on-disk inode, as e2fsck does: everything but
    /// `i_block`, which stays (or starts as an empty extent tree, or comes from the log
    /// for inline data).
    pub(crate) fn merge_inode(&self, ino: u32, raw: &mut [u8]) {
        let Some(fc) = self.inodes.get(&ino) else {
            return;
        };
        let n = fc.len().min(raw.len());
        if n < 128 {
            return;
        }
        raw[..40].copy_from_slice(&fc[..40]);
        raw[100..n].copy_from_slice(&fc[100..n]);
        let flags = le32(raw, 32);
        if flags & crate::INLINE_DATA_FL != 0 {
            raw[40..100].copy_from_slice(&fc[40..100]);
        } else if flags & crate::EXTENTS_FL != 0 && le16(raw, 40) != 0xf30a {
            raw[40..100].fill(0);
            raw[40..48].copy_from_slice(&[0x0a, 0xf3, 0, 0, 4, 0, 0, 0]);
        }
    }

    /// Applies an inode's logged range changes to its mapping `(logical, len, physical)`.
    pub(crate) fn apply_ranges(&self, ino: u32, map: &mut Vec<(u64, u64, Option<u64>)>) {
        let Some(ops) = self.ranges.get(&ino) else {
            return;
        };
        for op in ops {
            let (start, len, new) = match *op {
                Range::Add {
                    logical,
                    len,
                    physical,
                } => (logical, len, Some(physical)),
                Range::Del { logical, len } => (logical, len, None),
            };
            let end = start.saturating_add(len);
            let mut out = Vec::with_capacity(map.len() + 2);
            for &(l, n, p) in map.iter() {
                let e = l + n;
                if e <= start || l >= end {
                    out.push((l, n, p));
                    continue;
                }
                if l < start {
                    out.push((l, start - l, p));
                }
                if e > end {
                    out.push((end, e - end, p.map(|p| p + (end - l))));
                }
            }
            if let Some(physical) = new {
                out.push((start, len, physical));
            }
            out.sort_by_key(|e| e.0);
            *map = out;
        }
    }

    /// Applies a directory's logged entry changes to its entries `(name, inode)`.
    pub(crate) fn apply_dentries(&self, dir: u32, entries: &mut Vec<(Vec<u8>, u32)>) {
        let Some(ops) = self.dentries.get(&dir) else {
            return;
        };
        for op in ops {
            match op {
                Dentry::Remove(name) => entries.retain(|(n, _)| n != name),
                Dentry::Add(name, ino) => {
                    entries.retain(|(n, _)| n != name);
                    entries.push((name.clone(), *ino));
                }
            }
        }
    }
}

/// Scans the fast-commit area `blocks` (in order) for commits of transaction `tid`.
pub(crate) fn scan(blocks: &[Vec<u8>], tid: u32) -> FastCommits {
    let mut out = FastCommits::default();
    let mut pending: Vec<(u16, Vec<u8>)> = Vec::new();
    let mut crc = 0u32;
    let mut first = true;
    'blocks: for b in blocks {
        let mut p = 0usize;
        while p + 4 <= b.len() {
            let t = le16(b, p);
            let len = usize::from(le16(b, p + 2));
            let Some(value) = b.get(p + 4..p + 4 + len) else {
                break 'blocks;
            };
            let whole = &b[p..p + 4 + len];
            if first {
                // The area must open with a HEAD for this transaction, with no features.
                if t != HEAD || len < 8 || le32(value, 0) != 0 || le32(value, 4) != tid {
                    return out;
                }
                first = false;
                crc = crc32c(crc, whole);
                p += 4 + len;
                continue;
            }
            match t {
                ADD_RANGE | DEL_RANGE | CREAT | LINK | UNLINK | INODE | PAD | HEAD => {
                    crc = crc32c(crc, whole);
                    pending.push((t, value.to_vec()));
                }
                TAIL => {
                    if len < 8 {
                        break 'blocks;
                    }
                    crc = crc32c(crc, &whole[..8]);
                    if le32(value, 0) != tid || le32(value, 4) != crc {
                        break 'blocks;
                    }
                    crc = 0;
                    out.commits += 1;
                    for (t, v) in pending.drain(..) {
                        apply(&mut out, t, &v);
                    }
                }
                _ => break 'blocks,
            }
            p += 4 + len;
        }
    }
    out
}

fn apply(out: &mut FastCommits, t: u16, v: &[u8]) {
    out.tags += 1;
    let ino = le32(v, 0);
    match t {
        INODE if v.len() >= 4 + 128 => {
            out.inodes.insert(ino, v[4..].to_vec());
        }
        ADD_RANGE if v.len() >= 16 => {
            let e = &v[4..16];
            let raw_len = le16(e, 4);
            let (len, written) = if raw_len > 32768 {
                (raw_len - 32768, false)
            } else {
                (raw_len, true)
            };
            let start = (u64::from(le16(e, 6)) << 32) | u64::from(le32(e, 8));
            out.ranges.entry(ino).or_default().push(Range::Add {
                logical: u64::from(le32(e, 0)),
                len: u64::from(len),
                physical: written.then_some(start),
            });
        }
        DEL_RANGE if v.len() >= 12 => {
            out.ranges.entry(ino).or_default().push(Range::Del {
                logical: u64::from(le32(v, 4)),
                len: u64::from(le32(v, 8)),
            });
        }
        CREAT | LINK | UNLINK if v.len() >= 8 => {
            let (child, name) = (le32(v, 4), v[8..].to_vec());
            let op = if t == UNLINK {
                Dentry::Remove(name)
            } else {
                Dentry::Add(name, child)
            };
            out.dentries.entry(ino).or_default().push(op);
        }
        _ => {}
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tag(t: u16, v: &[u8]) -> Vec<u8> {
        let mut out = t.to_le_bytes().to_vec();
        out.extend_from_slice(&(v.len() as u16).to_le_bytes());
        out.extend_from_slice(v);
        out
    }

    #[test]
    fn only_tags_before_a_good_tail_replay() {
        let tid = 7u32;
        let mut b = tag(HEAD, &[0, 0, 0, 0, 7, 0, 0, 0]);
        let mut v = 12u32.to_le_bytes().to_vec();
        v.extend_from_slice(&[0, 0, 0, 0, 2, 0, 0, 0, 0x34, 0x12, 0, 0]);
        b.extend(tag(ADD_RANGE, &v));
        let crc = crc32c(0, &b);
        let mut t = tag(TAIL, &[7, 0, 0, 0, 0, 0, 0, 0]);
        let crc = crc32c(crc, &t[..8]);
        t[8..].copy_from_slice(&crc.to_le_bytes());
        b.extend(t);
        // A second commit whose TAIL is wrong.
        let mut d = 2u32.to_le_bytes().to_vec();
        d.extend_from_slice(&12u32.to_le_bytes());
        d.extend_from_slice(b"x");
        b.extend(tag(UNLINK, &d));
        b.extend(tag(TAIL, &[7, 0, 0, 0, 1, 2, 3, 4]));
        b.resize(1024, 0);
        let fc = scan(&[b.clone()], tid);
        assert_eq!((fc.commits, fc.tags), (1, 1));
        let mut map = vec![(0, 4, Some(100))];
        fc.apply_ranges(12, &mut map);
        assert_eq!(map, [(0, 2, Some(0x1234)), (2, 2, Some(102))]);
        assert!(fc.dentries.is_empty());
        // Another transaction's commits are not replayed.
        assert!(scan(&[b], 8).is_empty());
    }

    #[test]
    fn dentries_and_holes() {
        let mut fc = FastCommits::default();
        fc.ranges.insert(5, vec![Range::Del { logical: 1, len: 1 }]);
        let mut map = vec![(0, 3, Some(10))];
        fc.apply_ranges(5, &mut map);
        assert_eq!(map, [(0, 1, Some(10)), (2, 1, Some(12))]);
        fc.dentries.insert(
            2,
            vec![Dentry::Remove(b"a".to_vec()), Dentry::Add(b"b".to_vec(), 9)],
        );
        let mut e = vec![(b"a".to_vec(), 3), (b"b".to_vec(), 4)];
        fc.apply_dentries(2, &mut e);
        assert_eq!(e, [(b"b".to_vec(), 9)]);
    }
}
