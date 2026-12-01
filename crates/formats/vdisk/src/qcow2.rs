//! QEMU copy-on-write disks, versions 2 and 3: a two-level table (L1, then L2 tables of one
//! cluster each) maps every cluster to its place in the file, to zeros, to the backing file,
//! or to a compressed run. Layout per QEMU's `docs/interop/qcow2.rst`.

use std::sync::Arc;

use baler_core::{Error, Result};
use baler_format_volume::{ReadAt, Volume, be32, be64, read_exact_at, read_vec};

use crate::{Cluster, MAX_CLUSTER, MAX_TABLE, Map, Mapped, Packing, Place};

const NAME: &str = "qcow2";
const MAGIC: &[u8; 4] = b"QFI\xfb";
/// Host offsets in L1 and standard L2 entries.
const OFFSET_MASK: u64 = 0x00ff_ffff_ffff_fe00;

/// Incompatible feature bits.
const DIRTY: u64 = 1;
const CORRUPT: u64 = 1 << 1;
const EXTERNAL_DATA: u64 = 1 << 2;
const COMPRESSION_TYPE: u64 = 1 << 3;
const EXTENDED_L2: u64 = 1 << 4;

/// Header extensions.
const BACKING_FORMAT: u32 = 0xe279_2aca;

fn bad(what: impl std::fmt::Display) -> Error {
    Error::corrupt(NAME, what)
}

pub(crate) fn probe(head: &[u8]) -> bool {
    head.len() >= 72 && head.starts_with(MAGIC) && matches!(be32(head, 4), 1..=3)
}

struct Tables {
    l1: Vec<u64>,
    /// Entries per L2 table.
    per_l2: u64,
    cluster_bits: u32,
    version: u32,
    backing: bool,
}

impl Map for Tables {
    fn cluster(&self, vol: &dyn ReadAt, index: u64) -> Result<Cluster> {
        let absent = if self.backing {
            Cluster::Parent
        } else {
            Cluster::Zero
        };
        let Some(&l1) = usize::try_from(index / self.per_l2)
            .ok()
            .and_then(|i| self.l1.get(i))
        else {
            return Ok(absent);
        };
        let table = l1 & OFFSET_MASK;
        if table == 0 {
            return Ok(absent);
        }
        let mut e = [0u8; 8];
        read_exact_at(vol, table + index % self.per_l2 * 8, &mut e, NAME)?;
        let e = u64::from_be_bytes(e);
        if e >> 62 & 1 != 0 {
            // Compressed: the offset in the low bits, then the count of further 512-byte
            // sectors it spans.
            let shift = 62 - (self.cluster_bits - 8);
            let at = e & ((1 << shift) - 1);
            let sectors = (e >> shift & ((1 << (self.cluster_bits - 8)) - 1)) + 1;
            return Ok(Cluster::Packed {
                at,
                len: sectors * 512 - (at & 511),
            });
        }
        let at = e & OFFSET_MASK;
        Ok(if self.version >= 3 && e & 1 != 0 {
            Cluster::Zero
        } else if at == 0 {
            absent
        } else {
            Cluster::Stored(at)
        })
    }
}

pub(crate) fn open(vol: Volume, place: &Place) -> Result<Volume> {
    let h = read_vec(&*vol, 0, 104.min(vol.size()), NAME)?;
    if h.len() < 72 {
        return Err(bad("header truncated"));
    }
    let version = be32(&h, 4);
    if version == 1 {
        return Err(Error::Unsupported(
            "QCOW version 1 images (convert with `qemu-img convert -O qcow2`)".into(),
        ));
    }
    let backing_at = be64(&h, 8);
    let backing_len = u64::from(be32(&h, 16));
    let cluster_bits = be32(&h, 20);
    let size = be64(&h, 24);
    if be32(&h, 32) != 0 {
        return Err(Error::Unsupported("encrypted QCOW2 images".into()));
    }
    let l1_len = u64::from(be32(&h, 36));
    let l1_at = be64(&h, 40);
    if !(9..=21).contains(&cluster_bits) {
        return Err(bad(format!("cluster size 2^{cluster_bits}")));
    }
    let cluster = 1u64 << cluster_bits;
    debug_assert!(cluster <= MAX_CLUSTER);
    let per_l2 = cluster / 8;
    if l1_len > MAX_TABLE || size.div_ceil(cluster).div_ceil(per_l2) > l1_len {
        return Err(bad("the L1 table does not cover the disk"));
    }

    let mut packing = Packing::Deflate;
    let mut header_len = 72;
    if version >= 3 {
        if h.len() < 104 {
            return Err(bad("header truncated"));
        }
        let incompatible = be64(&h, 72);
        header_len = u64::from(be32(&h, 100));
        if incompatible & EXTERNAL_DATA != 0 {
            return Err(Error::Unsupported(
                "QCOW2 images with an external data file".into(),
            ));
        }
        if incompatible & EXTENDED_L2 != 0 {
            return Err(Error::Unsupported("QCOW2 images with subclusters".into()));
        }
        let unknown = incompatible & !(DIRTY | CORRUPT | COMPRESSION_TYPE);
        if unknown != 0 {
            return Err(Error::Unsupported(format!(
                "QCOW2 incompatible features {unknown:#x}"
            )));
        }
        if incompatible & COMPRESSION_TYPE != 0 {
            let kind = read_vec(&*vol, 104, 1, NAME)?[0];
            packing = match kind {
                0 => Packing::Deflate,
                1 => Packing::Zstd,
                t => return Err(Error::Unsupported(format!("QCOW2 compression type {t}"))),
            };
        }
    }
    if header_len < 72 || header_len > cluster {
        return Err(bad("bad header length"));
    }

    let raw = read_vec(&*vol, l1_at, l1_len * 8, NAME)?;
    let l1 = raw
        .as_chunks::<8>()
        .0
        .iter()
        .map(|c| u64::from_be_bytes(*c))
        .collect();

    let parent = if backing_at == 0 || backing_len == 0 {
        None
    } else {
        if backing_len > 1023 {
            return Err(bad("backing file name too long"));
        }
        let name =
            String::from_utf8_lossy(&read_vec(&*vol, backing_at, backing_len, NAME)?).into_owned();
        let format = backing_format(&*vol, header_len, cluster)?;
        Some(backing(&name, format.as_deref(), place)?)
    };
    let mut disk = Mapped::new(
        vol,
        Tables {
            l1,
            per_l2,
            cluster_bits,
            version,
            backing: parent.is_some(),
        },
        NAME,
        cluster,
        size,
    );
    disk.packing = packing;
    disk.parent = parent;
    Ok(Arc::new(disk))
}

/// The backing file's format, from the header extensions (`None` when not recorded).
fn backing_format(vol: &dyn ReadAt, mut at: u64, cluster: u64) -> Result<Option<String>> {
    while at + 8 <= cluster {
        let e = read_vec(vol, at, 8, NAME)?;
        let (kind, len) = (be32(&e, 0), u64::from(be32(&e, 4)));
        if kind == 0 {
            break;
        }
        if kind == BACKING_FORMAT {
            if len > 64 {
                return Err(bad("backing format name too long"));
            }
            let name = read_vec(vol, at + 8, len, NAME)?;
            return Ok(Some(String::from_utf8_lossy(&name).into_owned()));
        }
        at += 8 + len.div_ceil(8) * 8;
    }
    Ok(None)
}

/// Opens the backing file `name`: an image of a format this crate reads, or raw bytes when
/// the header says `raw` (or names no format and the file is no image).
fn backing(name: &str, format: Option<&str>, place: &Place) -> Result<Volume> {
    let (vol, next) = place.open(name, "backing file")?;
    match format {
        Some("raw") => Ok(vol),
        Some("qcow2" | "vmdk" | "vdi") | None => {
            if crate::probe(&*vol).is_some() {
                crate::open_place(vol, &next)
            } else if format.is_none() {
                Ok(vol)
            } else {
                Err(bad(format!(
                    "the backing file `{name}` is not a {}",
                    format.unwrap_or("?")
                )))
            }
        }
        Some(other) => Err(Error::Unsupported(format!(
            "QCOW2 backing files in {other} format"
        ))),
    }
}
