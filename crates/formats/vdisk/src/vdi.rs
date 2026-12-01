//! VirtualBox disk images (header version 1.1): a block map gives each block's place in the
//! file, or marks it unallocated or zero. Layout per VirtualBox's `VDICore.h`.

use std::sync::Arc;

use baler_core::{Error, Result};
use baler_format_volume::{Volume, le32, le64, read_vec};

use crate::{Cluster, MAX_CLUSTER, MAX_TABLE, Mapped};

const NAME: &str = "vdi";
const SIGNATURE: u32 = 0xbeda_107f;
/// Block map entries for blocks with no data: never written, or zeroed.
const FREE: u32 = u32::MAX;
const ZERO: u32 = u32::MAX - 1;

fn bad(what: impl std::fmt::Display) -> Error {
    Error::corrupt(NAME, what)
}

pub(crate) fn probe(head: &[u8]) -> bool {
    head.len() >= 0x190 && le32(head, 0x40) == SIGNATURE
}

pub(crate) fn open(vol: Volume) -> Result<Volume> {
    let h = read_vec(&*vol, 0, 0x1c8.min(vol.size()), NAME)?;
    if h.len() < 0x1c8 {
        return Err(bad("header truncated"));
    }
    let version = le32(&h, 0x44);
    if version >> 16 != 1 {
        return Err(Error::Unsupported(format!(
            "VDI header version {}.{}",
            version >> 16,
            version & 0xffff
        )));
    }
    match le32(&h, 0x4c) {
        1 | 2 => {}
        3 | 4 => {
            return Err(Error::Invalid(
                "this is a VirtualBox differencing image: it only holds changes to a parent \
                 that VirtualBox finds through its media registry, not a file name (make a \
                 full copy with `VBoxManage clonemedium`, then open that)"
                    .into(),
            ));
        }
        t => return Err(bad(format!("image type {t}"))),
    }
    let map_at = u64::from(le32(&h, 0x154));
    let data_at = u64::from(le32(&h, 0x158));
    let sector = le32(&h, 0x168);
    let size = le64(&h, 0x170);
    let block = u64::from(le32(&h, 0x178));
    let extra = u64::from(le32(&h, 0x17c));
    let blocks = u64::from(le32(&h, 0x180));
    if sector != 512 && sector != 0 {
        return Err(Error::Unsupported(format!("VDI sectors of {sector} bytes")));
    }
    if block == 0 || block % 512 != 0 || block > MAX_CLUSTER || blocks > MAX_TABLE {
        return Err(bad("bad block geometry"));
    }
    if blocks * block < size {
        return Err(bad("the block map does not cover the disk"));
    }
    let raw = read_vec(&*vol, map_at, blocks * 4, NAME)?;
    let map = raw
        .as_chunks::<4>()
        .0
        .iter()
        .map(|c| match u32::from_le_bytes(*c) {
            FREE | ZERO => Ok(Cluster::Zero),
            i if u64::from(i) < blocks => Ok(Cluster::Stored(
                data_at + u64::from(i) * (block + extra) + extra,
            )),
            i => Err(bad(format!(
                "block map entry {i} past the allocated blocks"
            ))),
        })
        .collect::<Result<Vec<_>>>()?;
    Ok(Arc::new(Mapped::new(vol, map, NAME, block, size)))
}
