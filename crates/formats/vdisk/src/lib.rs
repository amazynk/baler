//! The virtual disks of VMware (VMDK), VirtualBox (VDI) and QEMU (QCOW2). Each opens to the
//! disk inside as a [`Volume`], read through the image's allocation tables on demand:
//! unallocated clusters read as zeros (or from the parent disk), compressed ones are
//! decoded when read, through a small cache.
//!
//! - VMDK: monolithic and split sparse extents (`KDMV`), stream-optimized ones (compressed
//!   grains, grain directory at the start or the end), flat and zero extents, and
//!   snapshots over a parent (`parentFileNameHint`, checked against `parentCID`). A
//!   descriptor that names other files is read with them.
//! - VDI: dynamic and fixed images. Differencing images find their parent through
//!   VirtualBox's media registry, not a path, so they are refused with that explanation.
//! - QCOW2: versions 2 and 3, zlib and zstd compressed clusters, zero clusters, and backing
//!   files (QCOW2, VMDK, VDI or raw). Encrypted images, external data files and extended L2
//!   entries are refused. Snapshots are not shown: the disk is read as it is now.
//!
//! Files an image names (parents, extents) are looked up only in its own directory and
//! below it, never at an absolute path or above: an image from elsewhere must not be able to
//! pull arbitrary local files into what is extracted. A disk opened from inside an archive
//! has no directory, so one that needs other files fails with a clear error. Chains are
//! followed up to [`MAX_CHAIN`] files.

use std::{
    fs::File,
    io::{self, Read},
    path::{Component, Path, PathBuf},
    sync::Arc,
};

mod qcow2;
mod vdi;
mod vmdk;

use baler_core::{Codec, Error, Format, Result, io::Blob};
use baler_format_volume::{BlobVolume, BlockCache, ReadAt, Volume, read_exact_at};

/// Files followed from one disk: parents and extents, each of which may need more.
pub const MAX_CHAIN: usize = 16;
/// Entries in one allocation table read whole (VDI block map, QCOW2 L1, VMDK directory).
const MAX_TABLE: u64 = 1 << 26;
/// The largest cluster or grain accepted (QCOW2 allows 2 MiB, VMDK grains are usually
/// 64 KiB, VDI blocks 1 MiB).
const MAX_CLUSTER: u64 = 32 << 20;

/// Which of the three `vol` is, if any.
#[must_use]
pub fn probe(vol: &dyn ReadAt) -> Option<Format> {
    let mut head = [0u8; 512];
    let n = vol.read_at(0, &mut head).ok()?;
    let head = &head[..n];
    if qcow2::probe(head) {
        Some(Format::Qcow2)
    } else if vdi::probe(head) {
        Some(Format::Vdi)
    } else if vmdk::probe(head) {
        Some(Format::Vmdk)
    } else {
        None
    }
}

/// Opens the virtual disk in `vol`, an image stored at `path` when it is a file of its own
/// (parents and extents are looked up beside it).
pub fn open_at(vol: Volume, path: Option<&Path>) -> Result<Volume> {
    open_place(vol, &Place::new(path))
}

fn open_place(vol: Volume, place: &Place) -> Result<Volume> {
    match probe(&*vol) {
        Some(Format::Qcow2) => qcow2::open(vol, place),
        Some(Format::Vdi) => vdi::open(vol),
        Some(Format::Vmdk) => vmdk::open(vol, place),
        _ => Err(Error::UnknownFormat),
    }
}

/// Where an image lives, for the files it names.
#[derive(Debug, Clone, Default)]
struct Place {
    /// The image's own file; `None` inside an archive.
    path: Option<PathBuf>,
    /// Files already opened along this chain (loops).
    seen: Vec<PathBuf>,
}

impl Place {
    fn new(path: Option<&Path>) -> Self {
        Self {
            path: path.map(Path::to_path_buf),
            seen: path.map_or_else(Vec::new, |p| vec![canonical(p)]),
        }
    }

    /// Opens `name`, a file the image refers to as its `what` ("parent disk", "extent"),
    /// with the place to resolve that file's own references from.
    fn open(&self, name: &str, what: &str) -> Result<(Volume, Self)> {
        let Some(image) = &self.path else {
            return Err(Error::Invalid(format!(
                "this disk's {what} is the separate file `{name}`, which cannot be looked up \
                 from inside an archive (extract both, then open this one)"
            )));
        };
        if self.seen.len() > MAX_CHAIN {
            return Err(Error::Invalid(format!(
                "virtual disk files chained more than {MAX_CHAIN} deep"
            )));
        }
        let dir = image.parent().unwrap_or(Path::new("."));
        let tried = candidates(dir, name);
        for path in &tried {
            let Ok(file) = File::open(path) else {
                continue;
            };
            if !file.metadata().is_ok_and(|m| m.is_file()) {
                continue;
            }
            let key = canonical(path);
            if self.seen.contains(&key) {
                return Err(Error::corrupt(
                    "vdisk",
                    "virtual disk files refer to each other in a loop",
                ));
            }
            let mut next = self.clone();
            next.path = Some(path.clone());
            next.seen.push(key);
            return Ok((BlobVolume::volume(Blob::from_file(file)?.reader())?, next));
        }
        Err(Error::Invalid(format!(
            "this disk's {what} `{name}` was not found{}",
            if tried.is_empty() {
                " (only files beside the image are looked at)".to_owned()
            } else {
                format!(
                    " (looked for {})",
                    tried
                        .iter()
                        .map(|p| format!("`{}`", p.display()))
                        .collect::<Vec<_>>()
                        .join(", ")
                )
            }
        )))
    }
}

fn canonical(p: &Path) -> PathBuf {
    std::fs::canonicalize(p).unwrap_or_else(|_| p.to_path_buf())
}

/// Where a referenced file may be: its relative path under `dir` (when it stays there),
/// then its bare name beside the image. Absolute paths and `..` are only used for the name.
fn candidates(dir: &Path, raw: &str) -> Vec<PathBuf> {
    let text = raw.trim_end_matches('\0').trim().replace('\\', "/");
    let mut out = Vec::new();
    let rel = Path::new(&text);
    let windows_absolute = text.as_bytes().get(1) == Some(&b':');
    if !text.is_empty()
        && !windows_absolute
        && rel
            .components()
            .all(|c| matches!(c, Component::Normal(_) | Component::CurDir))
    {
        out.push(dir.join(rel));
    }
    if let Some(file) = text
        .rsplit('/')
        .next()
        .filter(|f| !f.is_empty() && *f != "..")
        && file != "."
    {
        let beside = dir.join(file);
        if !out.contains(&beside) {
            out.push(beside);
        }
    }
    out
}

/// How a compressed cluster is stored.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Packing {
    /// RFC 1951 (QCOW2).
    Deflate,
    /// RFC 1950, or bare deflate when there is no zlib header (VMDK grains).
    Zlib,
    Zstd,
}

/// Where one cluster of a virtual disk is.
#[derive(Debug, Clone, Copy)]
enum Cluster {
    /// Reads as zeros.
    Zero,
    /// Read from the parent disk (zeros without one).
    Parent,
    /// Stored as is, at this offset.
    Stored(u64),
    /// Compressed: `len` bytes at `at`.
    Packed { at: u64, len: u64 },
}

/// An image's allocation tables.
trait Map: Send + Sync {
    /// Where cluster `index` is.
    fn cluster(&self, vol: &dyn ReadAt, index: u64) -> Result<Cluster>;
}

impl Map for Vec<Cluster> {
    fn cluster(&self, _: &dyn ReadAt, index: u64) -> Result<Cluster> {
        Ok(usize::try_from(index)
            .ok()
            .and_then(|i| self.get(i))
            .copied()
            .unwrap_or(Cluster::Zero))
    }
}

/// A virtual disk made of equal clusters, each found through `map`.
struct Mapped<M> {
    vol: Volume,
    map: M,
    format: &'static str,
    /// The disk this one holds changes to; its byte `parent_at` is this disk's byte 0.
    parent: Option<Volume>,
    parent_at: u64,
    cluster: u64,
    size: u64,
    packing: Packing,
    cache: BlockCache,
}

impl<M: Map> Mapped<M> {
    fn new(vol: Volume, map: M, format: &'static str, cluster: u64, size: u64) -> Self {
        Self {
            vol,
            map,
            format,
            parent: None,
            parent_at: 0,
            cluster,
            size,
            packing: Packing::Deflate,
            cache: BlockCache::new(32),
        }
    }

    fn read_parent(&self, offset: u64, buf: &mut [u8]) -> Result<()> {
        let Some(p) = &self.parent else {
            buf.fill(0);
            return Ok(());
        };
        // A parent smaller than the child reads as zeros past its end.
        let offset = offset + self.parent_at;
        let n = usize::try_from(p.size().saturating_sub(offset))
            .unwrap_or(usize::MAX)
            .min(buf.len());
        read_exact_at(&**p, offset, &mut buf[..n], self.format)?;
        buf[n..].fill(0);
        Ok(())
    }

    /// Decodes compressed cluster `index`: exactly a cluster's bytes (or what is left of
    /// the disk, for the last one).
    fn unpack(&self, index: u64, at: u64, len: u64) -> Result<Vec<u8>> {
        let bad =
            |what: &str| Error::corrupt(self.format, format!("compressed cluster {index}: {what}"));
        let len = len.min(self.vol.size().saturating_sub(at));
        if len == 0 || len > self.cluster * 2 + 4096 {
            return Err(bad("bad size"));
        }
        let mut raw = vec![0u8; len as usize];
        read_exact_at(&*self.vol, at, &mut raw, self.format)?;
        let want = self.cluster.min(self.size - index * self.cluster) as usize;
        let mut out = vec![0u8; want];
        let input: &[u8] = &raw;
        let mut decoder: Box<dyn Read + Send + '_> = match self.packing {
            Packing::Zlib if is_zlib(input) => Box::new(flate2::bufread::ZlibDecoder::new(input)),
            Packing::Deflate | Packing::Zlib => {
                Box::new(flate2::bufread::DeflateDecoder::new(input))
            }
            Packing::Zstd => baler_codec_zstd::Zstd.decoder(Box::new(input))?,
        };
        match decoder.read_exact(&mut out) {
            Ok(()) => Ok(out),
            Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => Err(bad("decodes short")),
            Err(e) => Err(bad(&e.to_string())),
        }
    }
}

fn is_zlib(b: &[u8]) -> bool {
    b.len() >= 2 && b[0] & 0x0f == 8 && (u16::from(b[0]) << 8 | u16::from(b[1])) % 31 == 0
}

impl<M: Map> ReadAt for Mapped<M> {
    fn read_at(&self, offset: u64, buf: &mut [u8]) -> io::Result<usize> {
        if offset >= self.size || buf.is_empty() {
            return Ok(0);
        }
        let index = offset / self.cluster;
        let within = offset % self.cluster;
        let n = buf
            .len()
            .min(usize::try_from(self.cluster - within).unwrap_or(usize::MAX))
            .min(usize::try_from(self.size - offset).unwrap_or(usize::MAX));
        let buf = &mut buf[..n];
        let done = match self
            .map
            .cluster(&*self.vol, index)
            .map_err(io::Error::other)?
        {
            Cluster::Zero => {
                buf.fill(0);
                Ok(())
            }
            Cluster::Parent => self.read_parent(offset, buf),
            Cluster::Stored(at) => read_exact_at(&*self.vol, at + within, buf, self.format),
            Cluster::Packed { at, len } => self
                .cache
                .get(index, || self.unpack(index, at, len))
                .map(|data| buf.copy_from_slice(&data[within as usize..within as usize + n])),
        };
        done.map_err(io::Error::other)?;
        Ok(n)
    }

    fn size(&self) -> u64 {
        self.size
    }
}

/// Volumes one after another (a VMDK's extents).
struct Concat {
    /// Each part with where it starts.
    parts: Vec<(u64, Volume)>,
    size: u64,
}

impl Concat {
    fn volume(parts: Vec<Volume>) -> Volume {
        if parts.len() == 1 {
            return parts.into_iter().next().expect("one part");
        }
        let mut at = 0;
        let parts = parts
            .into_iter()
            .map(|p| {
                let start = at;
                at += p.size();
                (start, p)
            })
            .collect();
        Arc::new(Self { parts, size: at })
    }
}

impl ReadAt for Concat {
    fn read_at(&self, offset: u64, buf: &mut [u8]) -> io::Result<usize> {
        if offset >= self.size || buf.is_empty() {
            return Ok(0);
        }
        let i = self.parts.partition_point(|p| p.0 <= offset) - 1;
        let (start, part) = &self.parts[i];
        let within = offset - start;
        let n = buf
            .len()
            .min(usize::try_from(part.size() - within).unwrap_or(usize::MAX));
        part.read_at(within, &mut buf[..n])
    }

    fn size(&self) -> u64 {
        self.size
    }
}

/// Zeros (a VMDK `ZERO` extent).
struct Zeros(u64);

impl ReadAt for Zeros {
    fn read_at(&self, offset: u64, buf: &mut [u8]) -> io::Result<usize> {
        let n = usize::try_from(self.0.saturating_sub(offset))
            .unwrap_or(usize::MAX)
            .min(buf.len());
        buf[..n].fill(0);
        Ok(n)
    }

    fn size(&self) -> u64 {
        self.0
    }
}

#[cfg(test)]
mod tests {
    use std::path::{Path, PathBuf};

    use super::candidates;

    #[test]
    fn references_stay_beside_the_image() {
        let dir = Path::new("/vm");
        assert_eq!(
            candidates(dir, "disks/base.qcow2"),
            [
                PathBuf::from("/vm/disks/base.qcow2"),
                PathBuf::from("/vm/base.qcow2")
            ]
        );
        assert_eq!(
            candidates(dir, "/etc/passwd"),
            [PathBuf::from("/vm/passwd")]
        );
        assert_eq!(
            candidates(dir, "../../etc/shadow"),
            [PathBuf::from("/vm/shadow")]
        );
        assert_eq!(
            candidates(dir, "C:\\VMs\\base.vmdk"),
            [PathBuf::from("/vm/base.vmdk")]
        );
        assert_eq!(candidates(dir, ".."), Vec::<PathBuf>::new());
        assert_eq!(candidates(dir, ""), Vec::<PathBuf>::new());
    }
}
