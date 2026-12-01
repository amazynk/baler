//! VHDX log replay, in memory: a disk closed uncleanly keeps metadata (and possibly data)
//! writes in its log, which must be applied before the BAT and metadata are read. The
//! file is never written; replayed sectors overlay it ([`Replayed`]).
//!
//! Per [MS-VHDX] 2.3: the current header's `LogGuid` is non-zero; log entries (`loge`, a
//! multiple of 4 KiB, CRC-32C over the whole entry with its checksum field zeroed, the
//! header's `LogGuid`) hold zero descriptors and data descriptors whose 4 KiB data sectors
//! (`data`, the entry's sequence number split around 4084 bytes) are reassembled with the
//! descriptor's leading 8 and trailing 4 bytes. The active sequence is the run of
//! consecutive entries (each at the end of the previous one, its sequence number one
//! higher, the log wrapping around) from the newest entry's `Tail` to it, the valid run with
//! the highest sequence number. Entries are applied oldest first; each needs the file to
//! reach its `FlushedFileOffset` and grows it to its `LastFileOffset`.

use std::{collections::BTreeMap, io, sync::Arc};

use baler_core::{Error, Result};
use baler_format_volume::{ReadAt, Volume, le32, le64, read_exact_at, read_vec};

const NAME: &str = "vhdx";
const SECTOR: u64 = 4096;
/// Largest log read (Hyper-V uses 1 MiB; the format allows more).
const MAX_LOG: u64 = 64 << 20;
/// Entries examined while looking for the active sequence, at most.
const MAX_STEPS: usize = 1 << 20;

fn bad(what: impl std::fmt::Display) -> Error {
    Error::corrupt(NAME, what)
}

/// CRC-32C (Castagnoli), as VHDX checksums use it.
pub(crate) fn crc32c(data: &[u8]) -> u32 {
    let mut crc = !0u32;
    for &b in data {
        crc ^= u32::from(b);
        for _ in 0..8 {
            crc = (crc >> 1) ^ (0x82f6_3b78 & (crc & 1).wrapping_neg());
        }
    }
    !crc
}

/// The current header (valid checksum, highest sequence number), if any.
fn current_header(vol: &dyn ReadAt) -> Option<Vec<u8>> {
    [64u64 << 10, 128 << 10]
        .into_iter()
        .filter_map(|at| read_vec(vol, at, SECTOR, NAME).ok())
        .filter(|h| {
            let mut copy = h.clone();
            copy[4..8].fill(0);
            &h[0..4] == b"head" && crc32c(&copy) == le32(h, 4)
        })
        .max_by_key(|h| le64(h, 8))
}

/// One parsed log entry.
struct Entry {
    seq: u64,
    len: u64,
    tail: u64,
    flushed: u64,
    last: u64,
    /// Data sectors (file offset, bytes) and zeroed ranges (file offset, length), in
    /// descriptor order.
    writes: Vec<(u64, Option<Vec<u8>>, u64)>,
}

/// `len` bytes of the circular log from `at`.
fn wrapped(log: &[u8], at: u64, len: u64) -> Vec<u8> {
    let n = log.len() as u64;
    (0..len).map(|i| log[((at + i) % n) as usize]).collect()
}

fn parse_entry(log: &[u8], at: u64, guid: &[u8]) -> Option<Entry> {
    let n = log.len() as u64;
    let head = wrapped(log, at, 64);
    let len = u64::from(le32(&head, 8));
    let seq = le64(&head, 16);
    let count = u64::from(le32(&head, 24));
    if &head[0..4] != b"loge"
        || len == 0
        || !len.is_multiple_of(SECTOR)
        || len > n
        || seq == 0
        || head[32..48] != *guid
        || 64 + count * 32 > len
    {
        return None;
    }
    let mut e = wrapped(log, at, len);
    let sum = le32(&e, 4);
    e[4..8].fill(0);
    if crc32c(&e) != sum {
        return None;
    }
    let desc_sectors = (count + 2).div_ceil(128);
    let mut data = desc_sectors * SECTOR;
    let mut writes = Vec::new();
    for i in 0..count as usize {
        let d = &e[64 + i * 32..96 + i * 32];
        let offset = le64(d, 16);
        if le64(d, 24) != seq || !offset.is_multiple_of(SECTOR) {
            return None;
        }
        match &d[0..4] {
            b"zero" => {
                let zlen = le64(d, 8);
                if !zlen.is_multiple_of(SECTOR) {
                    return None;
                }
                writes.push((offset, None, zlen));
            }
            b"desc" => {
                let s = e.get(data as usize..(data + SECTOR) as usize)?;
                let stamp = (u64::from(le32(s, 4)) << 32) | u64::from(le32(s, 4092));
                if &s[0..4] != b"data" || stamp != seq {
                    return None;
                }
                let mut sector = Vec::with_capacity(SECTOR as usize);
                sector.extend_from_slice(&le64(d, 8).to_le_bytes());
                sector.extend_from_slice(&s[8..4092]);
                sector.extend_from_slice(&le32(d, 4).to_le_bytes());
                writes.push((offset, Some(sector), SECTOR));
                data += SECTOR;
            }
            _ => return None,
        }
    }
    (data <= len).then_some(Entry {
        seq,
        len,
        tail: u64::from(le32(&head, 12)),
        flushed: le64(&head, 48),
        last: le64(&head, 56),
        writes,
    })
}

/// The active sequence: from the newest entry whose run back from its Tail is complete,
/// its entries oldest first.
fn active(log: &[u8], guid: &[u8]) -> Result<Vec<Entry>> {
    let n = log.len() as u64;
    let mut entries: BTreeMap<u64, Entry> = BTreeMap::new();
    for at in (0..n).step_by(SECTOR as usize) {
        if let Some(e) = parse_entry(log, at, guid) {
            entries.insert(at, e);
        }
    }
    let mut heads: Vec<(u64, u64)> = entries.iter().map(|(&at, e)| (e.seq, at)).collect();
    heads.sort_unstable_by(|a, b| b.cmp(a));
    let mut steps = 0;
    'heads: for (_, head_at) in heads {
        let tail = entries[&head_at].tail;
        let mut chain = Vec::new();
        let mut at = tail;
        let mut prev: Option<u64> = None;
        loop {
            steps += 1;
            if steps > MAX_STEPS {
                return Err(bad("VHDX log too long to replay"));
            }
            let Some(e) = entries.get(&at) else {
                continue 'heads;
            };
            if prev.is_some_and(|p| e.seq != p + 1) || chain.len() as u64 > n / SECTOR {
                continue 'heads;
            }
            prev = Some(e.seq);
            chain.push(at);
            if at == head_at {
                break;
            }
            at = (at + e.len) % n;
        }
        return Ok(chain
            .into_iter()
            .filter_map(|at| entries.remove(&at))
            .collect());
    }
    Ok(Vec::new())
}

/// Replays `vol`'s log in memory, if its current header names one; otherwise `vol` as it
/// is. Returns whether a log was replayed.
pub(crate) fn replay(vol: Volume) -> Result<(Volume, bool)> {
    let Some(h) = current_header(&*vol) else {
        return Ok((vol, false));
    };
    let guid = &h[48..64];
    if guid.iter().all(|&b| b == 0) {
        return Ok((vol, false));
    }
    let (log_len, log_at) = (u64::from(le32(&h, 68)), le64(&h, 72));
    if le32(&h, 64) & 0xffff != 0 {
        return Err(Error::Unsupported("VHDX log version other than 0".into()));
    }
    if log_len == 0
        || !log_len.is_multiple_of(1 << 20)
        || !log_at.is_multiple_of(1 << 20)
        || log_at == 0
    {
        return Err(bad("bad VHDX log location"));
    }
    if log_len > MAX_LOG {
        return Err(bad("VHDX log too large"));
    }
    let log = read_vec(&*vol, log_at, log_len, NAME)?;
    let entries = active(&log, guid)?;
    if entries.is_empty() {
        return Ok((vol, false));
    }
    let mut r = Replayed {
        size: vol.size(),
        base: vol,
        patches: BTreeMap::new(),
    };
    for e in entries {
        if e.flushed > r.size {
            return Err(bad(
                "VHDX log refers to data past the end of the file (truncated image)",
            ));
        }
        for (at, data, len) in e.writes {
            let end = at
                .checked_add(len)
                .ok_or_else(|| bad("log write out of range"))?;
            r.patch(at, end, data.map(Arc::from));
            if r.patches.len() > 1 << 22 {
                return Err(bad("VHDX log too large"));
            }
        }
        r.size = r.size.max(e.last);
    }
    Ok((Arc::new(r), true))
}

/// A replayed range: its end, and its data sector (`None`: zeros).
type Patch = (u64, Option<Arc<[u8]>>);

/// A VHDX file with its log replayed over it.
struct Replayed {
    base: Volume,
    size: u64,
    /// Non-overlapping ranges `start → (end, data)`: a data sector, or zeros.
    patches: BTreeMap<u64, Patch>,
}

impl Replayed {
    /// Overlays `[start, end)` (4 KiB aligned) with `data` (one sector) or zeros.
    fn patch(&mut self, start: u64, end: u64, data: Option<Arc<[u8]>>) {
        let overlapping: Vec<u64> = self
            .patches
            .range(..end)
            .rev()
            .take_while(|(_, (e, _))| *e > start)
            .map(|(&s, _)| s)
            .collect();
        for s in overlapping {
            let (e, d) = self.patches.remove(&s).expect("listed");
            // Data patches are single aligned sectors, so only zero ranges are cut.
            if s < start {
                self.patches.insert(s, (start, d.clone()));
            }
            if e > end {
                self.patches.insert(end, (e, d));
            }
        }
        self.patches.insert(start, (end, data));
    }
}

impl ReadAt for Replayed {
    fn read_at(&self, offset: u64, buf: &mut [u8]) -> io::Result<usize> {
        if offset >= self.size || buf.is_empty() {
            return Ok(0);
        }
        let cap = buf
            .len()
            .min(usize::try_from(self.size - offset).unwrap_or(usize::MAX));
        if let Some((&s, (e, data))) = self.patches.range(..=offset).next_back()
            && offset < *e
        {
            let n = cap.min(usize::try_from(e - offset).unwrap_or(usize::MAX));
            match data {
                Some(d) => {
                    let within = (offset - s) as usize;
                    buf[..n].copy_from_slice(&d[within..within + n]);
                }
                None => buf[..n].fill(0),
            }
            return Ok(n);
        }
        let next = self
            .patches
            .range(offset..)
            .next()
            .map_or(self.size, |(&s, _)| s);
        let n = cap.min(usize::try_from(next - offset).unwrap_or(usize::MAX));
        let base = self.base.size();
        if offset >= base {
            // Grown by the log past the end of the file.
            buf[..n].fill(0);
            return Ok(n);
        }
        let n = n.min(usize::try_from(base - offset).unwrap_or(usize::MAX));
        read_exact_at(&*self.base, offset, &mut buf[..n], NAME).map_err(io::Error::other)?;
        Ok(n)
    }

    fn size(&self) -> u64 {
        self.size
    }
}

#[cfg(test)]
mod tests {
    use baler_format_volume::MemVolume;

    use super::*;

    #[test]
    fn patches_split_and_override() {
        let base: Volume = Arc::new(MemVolume(vec![1; 5 * 4096]));
        let mut r = Replayed {
            size: 6 * 4096,
            base,
            patches: BTreeMap::new(),
        };
        r.patch(0, 4 * 4096, None);
        r.patch(4096, 8192, Some(vec![7u8; 4096].into()));
        r.patch(2 * 4096, 3 * 4096, Some(vec![8u8; 4096].into()));
        let all = read_vec(&r, 0, 6 * 4096, "test").unwrap();
        let at = |s: usize| all[s * 4096];
        assert_eq!(
            (at(0), at(1), at(2), at(3), at(4), at(5)),
            (0, 7, 8, 0, 1, 0)
        );
        assert_eq!(crc32c(b"123456789"), 0xe306_9283);
    }
}
