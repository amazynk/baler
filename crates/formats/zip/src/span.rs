//! Split ("spanned") zips as `zip -s` and `WinZip` write them: `x.z01`, `x.z02`, …, `x.zip`,
//! where every offset counts from the start of its own volume (disk). Reading joins the
//! volumes into one [`Blob`] and appends a rebuilt central directory with absolute offsets,
//! so the result reads like any single-file zip (encryption, zip64 and all).

use std::{
    fs::File,
    path::{Path, PathBuf},
};

use baler_core::{Error, Result, io::Blob};

use crate::raw::{ZIP64_EXTRA, extra_fields, u16_at, u32_at};

const CENTRAL_SIG: u32 = 0x0201_4b50;
const END_SIG: u32 = 0x0605_4b50;
const ZIP64_END_SIG: u32 = 0x0606_4b50;
const ZIP64_LOCATOR_SIG: u32 = 0x0706_4b50;
/// End record plus the largest possible comment.
const MAX_END_SEARCH: u64 = 22 + 0xFFFF;
/// Central directories larger than this are refused (they are held in memory).
const MAX_CD: u64 = 1 << 30;
const MAX_VOLUMES: u32 = 65_535;

/// The volumes of the split zip `path` belongs to, in order, when it is one: `x.zip` with
/// `x.z01` beside it, or any `x.zNN` with `x.zip` beside it.
#[must_use]
pub fn volume_paths(path: &Path) -> Option<Vec<PathBuf>> {
    let name = path.file_name()?.to_str()?;
    let (stem, ext) = name.rsplit_once('.')?;
    let lower = ext.to_ascii_lowercase();
    let numbered = lower
        .strip_prefix('z')
        .is_some_and(|n| n.len() >= 2 && n.bytes().all(|b| b.is_ascii_digit()));
    if lower != "zip" && !numbered {
        return None;
    }
    // Volume names follow the case of the last one's extension.
    let upper = ext.starts_with('Z');
    let sibling = |ext: String| {
        let ext = if upper { ext.to_ascii_uppercase() } else { ext };
        path.with_file_name(format!("{stem}.{ext}"))
    };
    let last = if lower == "zip" {
        path.to_owned()
    } else {
        [
            sibling("zip".into()),
            path.with_file_name(format!("{stem}.zip")),
        ]
        .into_iter()
        .find(|p| p.is_file())?
    };
    let mut volumes = Vec::new();
    for n in 1..MAX_VOLUMES {
        let next = sibling(format!("z{n:02}"));
        if !next.is_file() {
            break;
        }
        volumes.push(next);
    }
    if volumes.is_empty() {
        return None;
    }
    volumes.push(last);
    Some(volumes)
}

/// Joins a split zip's volumes (in order, the `.zip` last) into one blob that reads as a
/// plain zip.
pub fn join(volumes: Vec<File>) -> Result<Blob> {
    let mut starts = Vec::with_capacity(volumes.len());
    let mut parts = Vec::with_capacity(volumes.len());
    let mut len = 0u64;
    for file in volumes {
        let part = Blob::from_file(file)?;
        starts.push(len);
        len += part.len();
        parts.push(part);
    }
    let joined = Blob::concat(parts);
    let tail = rebuild(&joined, &starts)?;
    Ok(Blob::concat(vec![joined, Blob::from_vec(tail)]))
}

fn corrupt(detail: &str) -> Error {
    Error::corrupt("zip", detail)
}

fn read(blob: &Blob, at: u64, len: u64) -> Result<Vec<u8>> {
    let len = usize::try_from(len).map_err(|_| corrupt("record too large"))?;
    let mut buf = vec![0; len];
    blob.read_exact_at(&mut buf, at)
        .map_err(|_| corrupt("split archive is truncated (missing volumes?)"))?;
    Ok(buf)
}

fn u64_at(b: &[u8], at: usize) -> u64 {
    u64::from_le_bytes(b[at..at + 8].try_into().expect("8 bytes"))
}

/// Where the central directory is, per the end records: (disk, offset in it, size, count).
struct End {
    disks: u64,
    cd_disk: u64,
    cd_offset: u64,
    cd_size: u64,
    count: u64,
    comment: Vec<u8>,
}

fn find_end(blob: &Blob, starts: &[u64]) -> Result<End> {
    let len = blob.len();
    let tail_len = len.min(MAX_END_SEARCH);
    let tail = read(blob, len - tail_len, tail_len)?;
    let at = (0..tail.len().saturating_sub(21))
        .rev()
        .find(|&i| u32_at(&tail, i) == END_SIG)
        .ok_or_else(|| corrupt("no end of central directory record"))?;
    let comment_len = usize::from(u16_at(&tail, at + 20));
    let mut end = End {
        disks: u64::from(u16_at(&tail, at + 4)) + 1,
        cd_disk: u64::from(u16_at(&tail, at + 6)),
        count: u64::from(u16_at(&tail, at + 10)),
        cd_size: u64::from(u32_at(&tail, at + 12)),
        cd_offset: u64::from(u32_at(&tail, at + 16)),
        comment: tail[at + 22..(at + 22 + comment_len).min(tail.len())].to_vec(),
    };
    let end_pos = len - tail_len + at as u64;
    if end_pos >= 20 {
        let locator = read(blob, end_pos - 20, 20)?;
        if u32_at(&locator, 0) == ZIP64_LOCATOR_SIG {
            let disk = usize::try_from(u32_at(&locator, 4)).unwrap_or(usize::MAX);
            let start = starts
                .get(disk)
                .ok_or_else(|| corrupt("bad zip64 locator"))?;
            let z = read(blob, start + u64_at(&locator, 8), 56)?;
            if u32_at(&z, 0) != ZIP64_END_SIG {
                return Err(corrupt("bad zip64 end record"));
            }
            end.disks = u64::from(u32_at(&z, 16)) + 1;
            end.cd_disk = u64::from(u32_at(&z, 20));
            end.count = u64_at(&z, 32);
            end.cd_size = u64_at(&z, 40);
            end.cd_offset = u64_at(&z, 48);
        }
    }
    Ok(end)
}

/// The central directory with absolute offsets on disk 0, then the end records.
#[allow(clippy::too_many_lines)]
fn rebuild(blob: &Blob, starts: &[u64]) -> Result<Vec<u8>> {
    let end = find_end(blob, starts)?;
    if end.disks != starts.len() as u64 {
        return Err(Error::Invalid(format!(
            "this split zip has {} volumes, but {} were found",
            end.disks,
            starts.len()
        )));
    }
    let start_of = |disk: u64| {
        usize::try_from(disk)
            .ok()
            .and_then(|d| starts.get(d))
            .copied()
            .ok_or_else(|| corrupt("entry on a volume that does not exist"))
    };
    if end.cd_size > MAX_CD || end.cd_size > blob.len() {
        return Err(corrupt("central directory too large"));
    }
    let cd = read(blob, start_of(end.cd_disk)? + end.cd_offset, end.cd_size)?;
    let mut out = Vec::with_capacity(cd.len() + 128);
    let mut count = 0u64;
    let mut at = 0;
    while at + 46 <= cd.len() && u32_at(&cd, at) == CENTRAL_SIG {
        let name_len = usize::from(u16_at(&cd, at + 28));
        let extra_len = usize::from(u16_at(&cd, at + 30));
        let comment_len = usize::from(u16_at(&cd, at + 32));
        let name_at = at + 46;
        let next = name_at + name_len + extra_len + comment_len;
        if next > cd.len() {
            return Err(corrupt("truncated central directory"));
        }
        let extra = &cd[name_at + name_len..name_at + name_len + extra_len];
        let (size, compressed) = (u32_at(&cd, at + 24), u32_at(&cd, at + 20));
        let mut offset = u64::from(u32_at(&cd, at + 42));
        let mut disk = u64::from(u16_at(&cd, at + 34));
        let mut sizes = Vec::new();
        if let Some((_, body, _)) = extra_fields(extra).find(|(id, ..)| *id == ZIP64_EXTRA) {
            // Present in this order, each only when its fixed field is saturated.
            let mut pos = 0;
            let mut take = |n: usize| {
                let field = body
                    .get(pos..pos + n)
                    .ok_or_else(|| corrupt("short zip64 extra field"));
                pos += n;
                field
            };
            for field in [size, compressed] {
                if field == u32::MAX {
                    sizes.push(u64_at(take(8)?, 0));
                }
            }
            if offset == u64::from(u32::MAX) {
                offset = u64_at(take(8)?, 0);
            }
            if disk == 0xFFFF {
                disk = u64::from(u32_at(take(4)?, 0));
            }
        }
        let absolute = start_of(disk)?
            .checked_add(offset)
            .ok_or_else(|| corrupt("entry offset out of range"))?;
        let big = absolute >= u64::from(u32::MAX);
        let mut zip64 = Vec::new();
        for value in &sizes {
            zip64.extend_from_slice(&value.to_le_bytes());
        }
        if big {
            zip64.extend_from_slice(&absolute.to_le_bytes());
        }
        let mut new_extra: Vec<u8> = extra_fields(extra)
            .filter(|(id, ..)| *id != ZIP64_EXTRA)
            .flat_map(|(_, _, whole)| whole.iter().copied())
            .collect();
        if !zip64.is_empty() {
            new_extra.extend_from_slice(&ZIP64_EXTRA.to_le_bytes());
            new_extra.extend_from_slice(&(zip64.len() as u16).to_le_bytes());
            new_extra.extend_from_slice(&zip64);
        }
        let new_extra_len =
            u16::try_from(new_extra.len()).map_err(|_| corrupt("extra field too long"))?;
        let mut fixed = cd[at..at + 46].to_vec();
        fixed[30..32].copy_from_slice(&new_extra_len.to_le_bytes());
        fixed[34..36].copy_from_slice(&0u16.to_le_bytes());
        let stored = if big { u32::MAX } else { absolute as u32 };
        fixed[42..46].copy_from_slice(&stored.to_le_bytes());
        out.extend_from_slice(&fixed);
        out.extend_from_slice(&cd[name_at..name_at + name_len]);
        out.extend_from_slice(&new_extra);
        out.extend_from_slice(&cd[next - comment_len..next]);
        count += 1;
        at = next;
    }
    if count != end.count {
        return Err(corrupt("central directory entry count mismatch"));
    }
    let cd_start = blob.len();
    let cd_size = out.len() as u64;
    if count >= 0xFFFF || cd_size >= u64::from(u32::MAX) || cd_start >= u64::from(u32::MAX) {
        let zip64_end = cd_start + cd_size;
        out.extend_from_slice(&ZIP64_END_SIG.to_le_bytes());
        out.extend_from_slice(&44u64.to_le_bytes());
        out.extend_from_slice(&45u16.to_le_bytes());
        out.extend_from_slice(&45u16.to_le_bytes());
        out.extend_from_slice(&[0; 8]);
        out.extend_from_slice(&count.to_le_bytes());
        out.extend_from_slice(&count.to_le_bytes());
        out.extend_from_slice(&cd_size.to_le_bytes());
        out.extend_from_slice(&cd_start.to_le_bytes());
        out.extend_from_slice(&ZIP64_LOCATOR_SIG.to_le_bytes());
        out.extend_from_slice(&0u32.to_le_bytes());
        out.extend_from_slice(&zip64_end.to_le_bytes());
        out.extend_from_slice(&1u32.to_le_bytes());
    }
    let count16 = u16::try_from(count).unwrap_or(u16::MAX);
    out.extend_from_slice(&END_SIG.to_le_bytes());
    out.extend_from_slice(&[0; 4]);
    out.extend_from_slice(&count16.to_le_bytes());
    out.extend_from_slice(&count16.to_le_bytes());
    out.extend_from_slice(&u32::try_from(cd_size).unwrap_or(u32::MAX).to_le_bytes());
    out.extend_from_slice(&u32::try_from(cd_start).unwrap_or(u32::MAX).to_le_bytes());
    out.extend_from_slice(&(end.comment.len() as u16).to_le_bytes());
    out.extend_from_slice(&end.comment);
    Ok(out)
}

/// Where output goes while splitting: the current volume, and how full it is.
struct Volumes<W, F> {
    size: u64,
    disk: u32,
    used: u64,
    out: W,
    open: F,
}

impl<W: std::io::Write, F: FnMut(u32) -> std::io::Result<W>> Volumes<W, F> {
    /// Starts a new volume unless `n` more bytes fit in this one (or it is empty).
    fn reserve(&mut self, n: u64) -> Result<()> {
        if self.used > 0 && self.used + n > self.size {
            self.next()?;
        }
        Ok(())
    }

    fn next(&mut self) -> Result<()> {
        self.out.flush()?;
        self.disk += 1;
        if self.disk >= MAX_VOLUMES {
            return Err(Error::Invalid("too many volumes for a split zip".into()));
        }
        self.out = (self.open)(self.disk)?;
        self.used = 0;
        Ok(())
    }

    /// Writes `data`, spilling into new volumes as they fill.
    fn write(&mut self, mut data: &[u8]) -> Result<()> {
        while !data.is_empty() {
            if self.used == self.size {
                self.next()?;
            }
            let n = data
                .len()
                .min(usize::try_from(self.size - self.used).unwrap_or(usize::MAX));
            self.out.write_all(&data[..n])?;
            self.used += n as u64;
            data = &data[n..];
        }
        Ok(())
    }
}

/// Rewrites the single-file zip `source` as a split set like `zip -s` makes: volumes of at
/// most `size` bytes (at least [`MIN_VOLUME`]), written in order to what `open(n)` returns for
/// volume `n` (from 0). Headers never straddle volumes; entry data may. The caller names
/// the volumes `.z01`, `.z02`, … and the last one `.zip`. Returns how many there are.
#[allow(clippy::too_many_lines)]
pub fn split<R, W, F>(source: &mut R, size: u64, open: F) -> Result<u32>
where
    R: std::io::Read + std::io::Seek,
    W: std::io::Write,
    F: FnMut(u32) -> std::io::Result<W>,
{
    use crate::raw::{self, RawZip};

    if size < MIN_VOLUME {
        return Err(Error::Invalid(format!(
            "split zip volumes must hold at least {MIN_VOLUME} bytes"
        )));
    }
    let zip = RawZip::read(source)?;
    let mut open = open;
    let first = open(0)?;
    let mut out = Volumes {
        size,
        disk: 0,
        used: 0,
        out: first,
        open,
    };
    // The split archive signature.
    out.write(&0x0807_4b50u32.to_le_bytes())?;
    let mut order: Vec<usize> = (0..zip.entries().len()).collect();
    order.sort_by_key(|&i| zip.entries()[i].header_start);
    let mut placed = vec![(0u32, 0u64); order.len()];
    let mut buf = vec![0; 1 << 16];
    for i in order {
        let entry = &zip.entries()[i];
        let local = raw::local(source, entry)?;
        out.reserve(local.header.len() as u64)?;
        placed[i] = (out.disk, out.used);
        out.write(&local.header)?;
        source.seek(std::io::SeekFrom::Start(local.data_start))?;
        let mut left = local.body_len;
        while left > 0 {
            let n = buf.len().min(usize::try_from(left).unwrap_or(usize::MAX));
            source
                .read_exact(&mut buf[..n])
                .map_err(|_| corrupt("entry data is truncated"))?;
            out.write(&buf[..n])?;
            left -= n as u64;
        }
    }
    let mut cd_start = None;
    let mut cd_size = 0u64;
    let mut on_last = 0u64;
    for (entry, &(disk, offset)) in zip.entries().iter().zip(&placed) {
        let record = central_record(entry, disk, offset)?;
        let before = out.disk;
        out.reserve(record.len() as u64)?;
        if out.disk != before {
            on_last = 0;
        }
        cd_start.get_or_insert((out.disk, out.used));
        out.write(&record)?;
        cd_size += record.len() as u64;
        on_last += 1;
    }
    let (cd_disk, cd_offset) = cd_start.unwrap_or((out.disk, out.used));
    let count = zip.entries().len() as u64;
    let comment = zip.comment();
    let zip64 = count >= 0xFFFF
        || cd_size >= u64::from(u32::MAX)
        || cd_offset >= u64::from(u32::MAX)
        || out.disk >= 0xFFFF;
    let end_len = 22 + comment.len() as u64 + if zip64 { 56 + 20 } else { 0 };
    let before = out.disk;
    out.reserve(end_len)?;
    if out.disk != before {
        on_last = 0;
    }
    let mut end = Vec::new();
    if zip64 {
        let at = out.used;
        end.extend_from_slice(&ZIP64_END_SIG.to_le_bytes());
        end.extend_from_slice(&44u64.to_le_bytes());
        end.extend_from_slice(&45u16.to_le_bytes());
        end.extend_from_slice(&45u16.to_le_bytes());
        end.extend_from_slice(&out.disk.to_le_bytes());
        end.extend_from_slice(&cd_disk.to_le_bytes());
        end.extend_from_slice(&on_last.to_le_bytes());
        end.extend_from_slice(&count.to_le_bytes());
        end.extend_from_slice(&cd_size.to_le_bytes());
        end.extend_from_slice(&cd_offset.to_le_bytes());
        end.extend_from_slice(&ZIP64_LOCATOR_SIG.to_le_bytes());
        end.extend_from_slice(&out.disk.to_le_bytes());
        end.extend_from_slice(&at.to_le_bytes());
        end.extend_from_slice(&(out.disk + 1).to_le_bytes());
    }
    let sat16 = |v: u64| u16::try_from(v).unwrap_or(u16::MAX);
    let sat32 = |v: u64| u32::try_from(v).unwrap_or(u32::MAX);
    end.extend_from_slice(&END_SIG.to_le_bytes());
    end.extend_from_slice(&sat16(out.disk.into()).to_le_bytes());
    end.extend_from_slice(&sat16(cd_disk.into()).to_le_bytes());
    end.extend_from_slice(&sat16(on_last).to_le_bytes());
    end.extend_from_slice(&sat16(count).to_le_bytes());
    end.extend_from_slice(&sat32(cd_size).to_le_bytes());
    end.extend_from_slice(&sat32(cd_offset).to_le_bytes());
    end.extend_from_slice(&(comment.len() as u16).to_le_bytes());
    end.extend_from_slice(comment);
    out.write(&end)?;
    out.out.flush()?;
    Ok(out.disk + 1)
}

/// Smallest volume [`split`] writes (`zip -s` itself insists on 64 KiB).
pub const MIN_VOLUME: u64 = 1 << 10;

/// A central directory record for `entry`, its local header on `disk` at `offset`.
fn central_record(entry: &crate::RawEntry, disk: u32, offset: u64) -> Result<Vec<u8>> {
    let big = |v: u64| v >= u64::from(u32::MAX);
    let mut zip64 = Vec::new();
    for value in [entry.size, entry.compressed, offset] {
        if big(value) {
            zip64.extend_from_slice(&value.to_le_bytes());
        }
    }
    if disk >= 0xFFFF {
        zip64.extend_from_slice(&disk.to_le_bytes());
    }
    let mut extra = entry.extra.clone();
    if !zip64.is_empty() {
        extra.extend_from_slice(&ZIP64_EXTRA.to_le_bytes());
        extra.extend_from_slice(&(zip64.len() as u16).to_le_bytes());
        extra.extend_from_slice(&zip64);
    }
    let len16 = |v: usize| u16::try_from(v).map_err(|_| corrupt("header field too long"));
    let sat32 = |v: u64| if big(v) { u32::MAX } else { v as u32 };
    let mut r = Vec::with_capacity(46 + entry.name.len() + extra.len() + entry.comment.len());
    r.extend_from_slice(&CENTRAL_SIG.to_le_bytes());
    r.extend_from_slice(&entry.made_by.to_le_bytes());
    let needed = if zip64.is_empty() {
        entry.needed
    } else {
        entry.needed.max(45)
    };
    r.extend_from_slice(&needed.to_le_bytes());
    r.extend_from_slice(&entry.flags.to_le_bytes());
    r.extend_from_slice(&entry.method.to_le_bytes());
    r.extend_from_slice(&entry.dos.0.to_le_bytes());
    r.extend_from_slice(&entry.dos.1.to_le_bytes());
    r.extend_from_slice(&entry.crc.to_le_bytes());
    r.extend_from_slice(&sat32(entry.compressed).to_le_bytes());
    r.extend_from_slice(&sat32(entry.size).to_le_bytes());
    r.extend_from_slice(&len16(entry.name.len())?.to_le_bytes());
    r.extend_from_slice(&len16(extra.len())?.to_le_bytes());
    r.extend_from_slice(&len16(entry.comment.len())?.to_le_bytes());
    r.extend_from_slice(&u16::try_from(disk).unwrap_or(0xFFFF).to_le_bytes());
    r.extend_from_slice(&entry.internal.to_le_bytes());
    r.extend_from_slice(&entry.external.to_le_bytes());
    r.extend_from_slice(&sat32(offset).to_le_bytes());
    r.extend_from_slice(&entry.name);
    r.extend_from_slice(&extra);
    r.extend_from_slice(&entry.comment);
    Ok(r)
}
