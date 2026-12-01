//! Partition tables: MBR (with extended partitions), GPT and the Apple partition map.

use baler_core::{Error, Result};
use baler_format_volume::{ReadAt, be16, be32, le32, le64, read_exact_at, read_vec, utf16le};

const NAME: &str = "partition table";
/// Logical partitions followed in an extended-partition chain.
const MAX_LOGICAL: usize = 128;
const MAX_GPT_ENTRIES: u64 = 1024;
const MAX_APM_ENTRIES: u32 = 256;

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Partition {
    pub start: u64,
    pub len: u64,
    /// The partition's name (GPT, APM), if any.
    pub name: String,
    /// Typed as an APFS container (GPT type 7C3457EF-0000-11AA-AA11-00306543ECAC, APM
    /// `Apple_APFS`).
    pub apfs: bool,
}

/// The APFS partition type GUID as stored (first three fields little-endian).
const APFS_GUID: [u8; 16] = [
    0xef, 0x57, 0x34, 0x7c, 0x00, 0x00, 0xaa, 0x11, 0xaa, 0x11, 0x00, 0x30, 0x65, 0x43, 0xec, 0xac,
];

fn bad(what: &str) -> Error {
    Error::corrupt(NAME, what)
}

fn sector0(vol: &dyn ReadAt) -> Option<[u8; 512]> {
    let mut b = [0u8; 512];
    read_exact_at(vol, 0, &mut b, NAME).ok()?;
    Some(b)
}

/// The GPT header's offset (sector size 512 or 4096), if there is one.
pub(crate) fn gpt_header(vol: &dyn ReadAt) -> Option<u64> {
    [512u64, 4096].into_iter().find(|&at| {
        let mut sig = [0u8; 8];
        read_exact_at(vol, at, &mut sig, NAME).is_ok() && &sig == b"EFI PART"
    })
}

/// Whether sector 0 is an MBR with sane, non-empty entries.
pub(crate) fn is_mbr(vol: &dyn ReadAt) -> bool {
    sector0(vol).is_some_and(|b| {
        b[510..512] == [0x55, 0xaa]
            && (0..4).all(|i| b[446 + i * 16].trailing_zeros() >= 7)
            && (0..4).any(|i| b[446 + i * 16 + 4] != 0 && le32(&b, 446 + i * 16 + 12) != 0)
    })
}

/// Whether the volume has an Apple partition map.
pub(crate) fn is_apm(vol: &dyn ReadAt) -> bool {
    let mut b = [0u8; 2];
    read_exact_at(vol, 512, &mut b, NAME).is_ok()
        && &b == b"PM"
        && sector0(vol).is_some_and(|s| &s[0..2] == b"ER" || s.iter().all(|&x| x == 0))
}

pub(crate) fn mbr(vol: &dyn ReadAt) -> Result<Vec<Partition>> {
    let b = sector0(vol).ok_or_else(|| bad("no MBR"))?;
    let mut out = Vec::new();
    for i in 0..4 {
        let e = &b[446 + i * 16..462 + i * 16];
        let (kind, start, len) = (e[4], u64::from(le32(e, 8)), u64::from(le32(e, 12)));
        if kind == 0 || len == 0 {
            continue;
        }
        if matches!(kind, 0x05 | 0x0f | 0x85) {
            logical(vol, start, &mut out)?;
        } else {
            out.push(Partition {
                start: start * 512,
                len: len * 512,
                name: String::new(),
                apfs: false,
            });
        }
    }
    Ok(out)
}

/// Follows an extended partition's chain of boot records.
fn logical(vol: &dyn ReadAt, ext_start: u64, out: &mut Vec<Partition>) -> Result<()> {
    let mut ebr = ext_start;
    let mut seen = Vec::new();
    for _ in 0..MAX_LOGICAL {
        if seen.contains(&ebr) {
            return Err(bad("extended partitions loop"));
        }
        seen.push(ebr);
        let b = read_vec(vol, ebr * 512, 512, NAME)?;
        if b[510..512] != [0x55, 0xaa] {
            return Err(bad("bad extended boot record"));
        }
        let (kind, start, len) = (
            b[446 + 4],
            u64::from(le32(&b, 446 + 8)),
            u64::from(le32(&b, 446 + 12)),
        );
        if kind != 0 && len != 0 {
            out.push(Partition {
                start: (ebr + start) * 512,
                len: len * 512,
                name: String::new(),
                apfs: false,
            });
        }
        let next = &b[462..478];
        if next[4] == 0 || le32(next, 12) == 0 {
            return Ok(());
        }
        ebr = ext_start + u64::from(le32(next, 8));
    }
    Err(bad("too many logical partitions"))
}

pub(crate) fn gpt(vol: &dyn ReadAt) -> Result<Vec<Partition>> {
    let at = gpt_header(vol).ok_or_else(|| bad("no GPT header"))?;
    let sector = at;
    let h = read_vec(vol, at, 92, NAME)?;
    let table = le64(&h, 72);
    let count = u64::from(le32(&h, 80));
    let size = u64::from(le32(&h, 84));
    if count > MAX_GPT_ENTRIES || !(128..=4096).contains(&size) {
        return Err(bad("bad GPT header"));
    }
    let raw = read_vec(
        vol,
        table
            .checked_mul(sector)
            .ok_or_else(|| bad("bad GPT table"))?,
        count * size,
        NAME,
    )?;
    let mut out = Vec::new();
    for e in raw.chunks_exact(size as usize) {
        if e[0..16].iter().all(|&b| b == 0) {
            continue;
        }
        let (first, last) = (le64(e, 32), le64(e, 40));
        if last < first {
            continue;
        }
        let name = utf16le(&e[56..128]);
        out.push(Partition {
            start: first.saturating_mul(sector),
            len: (last - first + 1).saturating_mul(sector),
            name: name.trim_end_matches('\0').to_owned(),
            apfs: e[0..16] == APFS_GUID,
        });
    }
    Ok(out)
}

/// Apple partition map entries holding data (not the map itself, drivers or free space).
pub(crate) fn apm(vol: &dyn ReadAt) -> Result<Vec<Partition>> {
    let s0 = sector0(vol).ok_or_else(|| bad("no driver descriptor"))?;
    let block = match be16(&s0, 2) {
        b @ (512 | 1024 | 2048 | 4096) if &s0[0..2] == b"ER" => u64::from(b),
        _ => 512,
    };
    let first = read_vec(vol, 512, 512, NAME)?;
    let count = be32(&first, 4).min(MAX_APM_ENTRIES);
    let mut out = Vec::new();
    for i in 1..=u64::from(count) {
        let e = read_vec(vol, i * 512, 512, NAME)?;
        if &e[0..2] != b"PM" {
            break;
        }
        let name = cstr(&e[16..48]);
        let kind = cstr(&e[48..80]);
        if matches!(
            kind.as_str(),
            "Apple_partition_map" | "Apple_Free" | "Apple_Void" | "Apple_Extra" | "Apple_Scratch"
        ) || kind.starts_with("Apple_Driver")
            || kind.starts_with("Apple_Patches")
            || kind.starts_with("Apple_FWDriver")
        {
            continue;
        }
        out.push(Partition {
            start: u64::from(be32(&e, 8)) * block,
            len: u64::from(be32(&e, 12)) * block,
            apfs: kind == "Apple_APFS",
            name: if name.is_empty() { kind } else { name },
        });
    }
    Ok(out)
}

fn cstr(b: &[u8]) -> String {
    let end = b.iter().position(|&c| c == 0).unwrap_or(b.len());
    String::from_utf8_lossy(&b[..end]).into_owned()
}
