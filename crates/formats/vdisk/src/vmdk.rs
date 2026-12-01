//! VMware virtual disks: a text descriptor naming the extents the disk is made of, embedded
//! in a sparse extent or stored as a file of its own. Sparse extents (`KDMV`) map grains
//! through a grain directory and grain tables; stream-optimized ones compress every grain.
//! Layout per VMware's "Virtual Disk Format 5.0".

use std::sync::Arc;

use baler_core::{Error, Result};
use baler_format_volume::{ReadAt, Slice, Volume, le16, le32, le64, read_exact_at, read_vec};

use crate::{Cluster, Concat, MAX_CLUSTER, MAX_TABLE, Map, Mapped, Packing, Place, Zeros};

const NAME: &str = "vmdk";
const SPARSE_MAGIC: &[u8; 4] = b"KDMV";
const ESX_MAGIC: &[u8; 4] = b"COWD";
const DESCRIPTOR: &[u8] = b"# Disk DescriptorFile";
/// A stream-optimized extent's grain directory is found through the footer.
const GD_AT_END: u64 = u64::MAX;
/// The largest descriptor read.
const MAX_DESCRIPTOR: u64 = 1 << 20;

/// Header flags.
const ZEROED_GRAINS: u32 = 1 << 2;
const MARKERS: u32 = 1 << 17;

fn bad(what: impl std::fmt::Display) -> Error {
    Error::corrupt(NAME, what)
}

pub(crate) fn probe(head: &[u8]) -> bool {
    (head.len() >= 512 && head.starts_with(SPARSE_MAGIC) && matches!(le32(head, 4), 1..=3))
        || (head.len() >= 8 && head.starts_with(ESX_MAGIC) && le32(head, 4) == 1)
        || head.starts_with(DESCRIPTOR)
}

/// A sparse extent's header.
#[derive(Debug, Clone, Copy)]
struct Sparse {
    flags: u32,
    /// In sectors.
    capacity: u64,
    grain: u64,
    descriptor_at: u64,
    descriptor_len: u64,
    gtes: u64,
    gd_at: u64,
    compressed: bool,
}

impl Sparse {
    fn parse(h: &[u8]) -> Result<Self> {
        if !h.starts_with(SPARSE_MAGIC) {
            return Err(bad("no sparse extent header"));
        }
        if le16(h, 77) > 1 {
            return Err(Error::Unsupported(
                "VMDK grain compression other than deflate".into(),
            ));
        }
        Ok(Self {
            flags: le32(h, 8),
            capacity: le64(h, 12),
            grain: le64(h, 20),
            descriptor_at: le64(h, 28),
            descriptor_len: le64(h, 36),
            gtes: u64::from(le32(h, 44)),
            gd_at: le64(h, 56),
            compressed: le16(h, 77) == 1,
        })
    }

    fn read(vol: &dyn ReadAt) -> Result<Self> {
        let mut s = Self::parse(&read_vec(vol, 0, 512, NAME)?)?;
        if s.gd_at == GD_AT_END {
            // Stream-optimized: the footer (a copy of the header, with the real directory
            // offset) is the second-to-last sector.
            let at = vol
                .size()
                .checked_sub(1024)
                .ok_or_else(|| bad("no footer"))?;
            s = Self::parse(&read_vec(vol, at, 512, NAME)?)?;
            if s.gd_at == GD_AT_END {
                return Err(bad("the footer does not locate the grain directory"));
            }
        }
        if !s.grain.is_power_of_two() || s.grain > MAX_CLUSTER / 512 {
            return Err(bad(format!("grains of {} sectors", s.grain)));
        }
        if s.gtes == 0 || s.gtes > 1 << 16 {
            return Err(bad("bad grain table size"));
        }
        Ok(s)
    }

    /// The embedded descriptor, if any.
    fn descriptor(&self, vol: &dyn ReadAt) -> Result<Option<Descriptor>> {
        if self.descriptor_at == 0 || self.descriptor_len == 0 {
            return Ok(None);
        }
        let len = (self.descriptor_len * 512).min(MAX_DESCRIPTOR);
        let raw = read_vec(vol, self.descriptor_at * 512, len, NAME)?;
        Ok(Some(Descriptor::parse(&raw)))
    }
}

/// How a sparse extent stores its grains.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Storage {
    Plain,
    Compressed,
    /// Compressed, each behind a marker giving its length (stream-optimized).
    Marked,
}

/// A sparse extent's grain directory and tables.
struct Grains {
    directory: Vec<u32>,
    gtes: u64,
    zeroed: bool,
    storage: Storage,
    grain: u64,
    parent: bool,
}

impl Map for Grains {
    fn cluster(&self, vol: &dyn ReadAt, index: u64) -> Result<Cluster> {
        let absent = if self.parent {
            Cluster::Parent
        } else {
            Cluster::Zero
        };
        let table = usize::try_from(index / self.gtes)
            .ok()
            .and_then(|i| self.directory.get(i))
            .copied()
            .unwrap_or(0);
        if table == 0 {
            return Ok(absent);
        }
        let mut e = [0u8; 4];
        read_exact_at(
            vol,
            u64::from(table) * 512 + index % self.gtes * 4,
            &mut e,
            NAME,
        )?;
        let at = u64::from(u32::from_le_bytes(e)) * 512;
        Ok(match at {
            0 => absent,
            512 if self.zeroed => Cluster::Zero,
            _ if self.storage == Storage::Plain => Cluster::Stored(at),
            _ if self.storage == Storage::Marked => {
                // A grain marker: the grain's sector number, then the compressed length.
                let mut m = [0u8; 12];
                read_exact_at(vol, at, &mut m, NAME)?;
                Cluster::Packed {
                    at: at + 12,
                    len: u64::from(le32(&m, 8)),
                }
            }
            _ => Cluster::Packed {
                at,
                len: self.grain,
            },
        })
    }
}

/// A sparse extent `len` bytes long, holding changes to `parent` (whose byte `start` is
/// the extent's first) when there is one.
fn sparse(vol: Volume, s: &Sparse, len: u64, parent: Option<(Volume, u64)>) -> Result<Volume> {
    let grain = s.grain * 512;
    let count = s.capacity.div_ceil(s.grain).div_ceil(s.gtes);
    if count > MAX_TABLE {
        return Err(bad("grain directory too large"));
    }
    let raw = read_vec(&*vol, s.gd_at * 512, count * 4, NAME)?;
    let directory = raw
        .as_chunks::<4>()
        .0
        .iter()
        .map(|c| u32::from_le_bytes(*c))
        .collect();
    let map = Grains {
        directory,
        gtes: s.gtes,
        zeroed: s.flags & ZEROED_GRAINS != 0,
        storage: match (s.compressed, s.flags & MARKERS != 0) {
            (false, _) => Storage::Plain,
            (true, false) => Storage::Compressed,
            (true, true) => Storage::Marked,
        },
        grain,
        parent: parent.is_some(),
    };
    let mut disk = Mapped::new(
        vol,
        map,
        NAME,
        grain,
        len.min(s.capacity.saturating_mul(512)),
    );
    disk.packing = Packing::Zlib;
    if let Some((p, start)) = parent {
        disk.parent = Some(p);
        disk.parent_at = start;
    }
    Ok(Arc::new(disk))
}

/// One line of a descriptor's extent list.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Extent {
    access: String,
    sectors: u64,
    kind: String,
    file: Option<String>,
    /// Sectors into the file (flat extents).
    offset: u64,
}

#[derive(Debug, Default, Clone, PartialEq, Eq)]
struct Descriptor {
    cid: Option<u32>,
    parent_cid: Option<u32>,
    parent_hint: Option<String>,
    create_type: String,
    extents: Vec<Extent>,
}

impl Descriptor {
    fn parse(raw: &[u8]) -> Self {
        let text = String::from_utf8_lossy(raw.split(|&b| b == 0).next().unwrap_or_default());
        let mut d = Self::default();
        for line in text.lines() {
            let line = line.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            if let Some((key, value)) = line.split_once('=')
                && !key.contains('"')
            {
                let value = value.trim().trim_matches('"');
                match key.trim() {
                    "CID" => d.cid = u32::from_str_radix(value, 16).ok(),
                    "parentCID" => d.parent_cid = u32::from_str_radix(value, 16).ok(),
                    "parentFileNameHint" => d.parent_hint = Some(value.to_owned()),
                    "createType" => value.clone_into(&mut d.create_type),
                    _ => {}
                }
                continue;
            }
            if let Some(e) = extent(line) {
                d.extents.push(e);
            }
        }
        d
    }

    /// Whether this disk is a snapshot over a parent.
    fn has_parent(&self) -> bool {
        self.parent_cid.is_some_and(|c| c != u32::MAX)
    }

    /// The parent disk, checked against the CID recorded for it.
    fn parent(&self, place: &Place) -> Result<Option<Volume>> {
        if !self.has_parent() {
            return Ok(None);
        }
        let Some(hint) = &self.parent_hint else {
            return Err(bad("a snapshot that does not name its parent"));
        };
        let (vol, next) = place.open(hint, "parent disk")?;
        if let Some(cid) = cid(&*vol)?
            && Some(cid) != self.parent_cid
        {
            return Err(Error::Invalid(format!(
                "the parent disk `{hint}` has changed since this snapshot was taken (its \
                 content ID is {cid:08x}, the snapshot expects {:08x})",
                self.parent_cid.unwrap_or_default()
            )));
        }
        crate::open_place(vol, &next).map(Some)
    }
}

/// `RW 16384 SPARSE "disk-s001.vmdk"`, `RW 16384 FLAT "disk-flat.vmdk" 0`, `RW 16384 ZERO`.
fn extent(line: &str) -> Option<Extent> {
    let (access, rest) = line.split_once(char::is_whitespace)?;
    if !matches!(access, "RW" | "RDONLY" | "NOACCESS") {
        return None;
    }
    let mut words = rest.trim_start().splitn(2, char::is_whitespace);
    let sectors = words.next()?.parse().ok()?;
    let rest = words.next().unwrap_or("").trim_start();
    let (kind, rest) = rest.split_once(char::is_whitespace).unwrap_or((rest, ""));
    let rest = rest.trim_start();
    let (file, rest) = match rest.strip_prefix('"') {
        Some(r) => {
            let (name, after) = r.split_once('"')?;
            (Some(name.to_owned()), after)
        }
        None => (None, rest),
    };
    let offset = rest
        .split_whitespace()
        .next()
        .and_then(|o| o.parse().ok())
        .unwrap_or(0);
    Some(Extent {
        access: access.to_owned(),
        sectors,
        kind: kind.to_owned(),
        file,
        offset,
    })
}

/// The content ID of the VMDK in `vol` (`None` for other formats).
fn cid(vol: &dyn ReadAt) -> Result<Option<u32>> {
    let head = read_vec(vol, 0, 512.min(vol.size()), NAME)?;
    if head.starts_with(SPARSE_MAGIC) {
        Ok(Sparse::read(vol)?.descriptor(vol)?.and_then(|d| d.cid))
    } else if head.starts_with(DESCRIPTOR) {
        let raw = read_vec(vol, 0, vol.size().min(MAX_DESCRIPTOR), NAME)?;
        Ok(Descriptor::parse(&raw).cid)
    } else {
        Ok(None)
    }
}

pub(crate) fn open(vol: Volume, place: &Place) -> Result<Volume> {
    let head = read_vec(&*vol, 0, 512.min(vol.size()), NAME)?;
    if head.starts_with(ESX_MAGIC) {
        return Err(Error::Unsupported(
            "ESXi snapshot (`-delta.vmdk`) extents".into(),
        ));
    }
    if head.starts_with(SPARSE_MAGIC) {
        // A disk in one sparse file, its descriptor embedded (or a lone extent of a split
        // disk, read by itself).
        let s = Sparse::read(&*vol)?;
        let d = s.descriptor(&*vol)?.unwrap_or_default();
        let parent = d.parent(place)?.map(|p| (p, 0));
        return sparse(vol, &s, s.capacity.saturating_mul(512), parent);
    }
    if vol.size() > MAX_DESCRIPTOR {
        return Err(bad("descriptor file too large"));
    }
    let d = Descriptor::parse(&read_vec(&*vol, 0, vol.size(), NAME)?);
    if d.extents.is_empty() {
        return Err(bad("the descriptor lists no extents"));
    }
    let parent = d.parent(place)?;
    let mut parts = Vec::with_capacity(d.extents.len());
    let mut start = 0u64;
    for e in &d.extents {
        let len = e
            .sectors
            .checked_mul(512)
            .ok_or_else(|| bad("extent too large"))?;
        let part: Volume = match (e.kind.as_str(), &e.file) {
            ("ZERO", _) => Arc::new(Zeros(len)),
            _ if e.access == "NOACCESS" => Arc::new(Zeros(len)),
            ("FLAT" | "VMFS", Some(file)) => {
                let (f, _) = place.open(file, "extent")?;
                let at = e.offset.saturating_mul(512);
                if at.checked_add(len).is_none_or(|end| end > f.size()) {
                    return Err(bad(format!(
                        "the extent `{file}` is shorter than described"
                    )));
                }
                Slice::volume(f, at, len)
            }
            ("SPARSE", Some(file)) => {
                let (f, _) = place.open(file, "extent")?;
                let s = Sparse::read(&*f)?;
                sparse(f, &s, len, parent.clone().map(|p| (p, start)))?
            }
            ("VMFSSPARSE" | "SESPARSE", _) => {
                return Err(Error::Unsupported(
                    "ESXi snapshot (`-delta.vmdk`, `-sesparse.vmdk`) extents".into(),
                ));
            }
            ("VMFSRDM" | "VMFSRAW", _) => {
                return Err(Error::Unsupported(
                    "VMDKs mapping a physical device (raw device mappings)".into(),
                ));
            }
            (kind, _) => return Err(bad(format!("extent type `{kind}`"))),
        };
        if part.size() < len {
            return Err(bad("an extent is smaller than described"));
        }
        start = start
            .checked_add(len)
            .ok_or_else(|| bad("extents too large"))?;
        parts.push(part);
    }
    Ok(Concat::volume(parts))
}

#[cfg(test)]
mod tests {
    use super::{Descriptor, Extent, extent};

    #[test]
    fn descriptor() {
        let d = Descriptor::parse(
            b"# Disk DescriptorFile\nversion=1\nCID=fffffffe\nparentCID=1a2b3c4d\n\
              createType=\"twoGbMaxExtentSparse\"\nparentFileNameHint=\"base disk.vmdk\"\n\
              RW 4192256 SPARSE \"a b-s001.vmdk\"\nRW 100 ZERO\nRDONLY 8 FLAT \"f.vmdk\" 16\n\
              ddb.adapterType = \"ide\"\n\0\0garbage",
        );
        assert_eq!(d.cid, Some(0xffff_fffe));
        assert_eq!(d.parent_cid, Some(0x1a2b_3c4d));
        assert!(d.has_parent());
        assert_eq!(d.parent_hint.as_deref(), Some("base disk.vmdk"));
        assert_eq!(d.create_type, "twoGbMaxExtentSparse");
        assert_eq!(d.extents.len(), 3);
        assert_eq!(d.extents[0].file.as_deref(), Some("a b-s001.vmdk"));
        assert_eq!(d.extents[1].kind, "ZERO");
        assert_eq!(
            extent("RDONLY 8 FLAT \"f.vmdk\" 16"),
            Some(Extent {
                access: "RDONLY".into(),
                sectors: 8,
                kind: "FLAT".into(),
                file: Some("f.vmdk".into()),
                offset: 16
            })
        );
        assert_eq!(extent("RW lots SPARSE \"x\""), None);
    }
}
