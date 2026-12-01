//! Recognition of disk images and file systems (ISO 9660, UDF, DMG, VHD, VHDX, VMDK, VDI,
//! QCOW2, `SquashFS`, partition tables, FAT, exFAT, NTFS, ext, HFS+).
//!
//! Only what shows in the first 512 bytes is sniffed here, strictly enough that the start
//! of an ordinary file does not pass. Images whose signature lies further in (ISO and UDF
//! at 32 KiB, ext and HFS+ at 1 KiB, the DMG and fixed-VHD trailers at the end) are
//! recognised by name here and confirmed by the engine, which can read the whole image.

use super::Format;

pub(super) const fn name(f: Format) -> Option<&'static str> {
    Some(match f {
        Format::Iso => "iso",
        Format::Udf => "udf",
        Format::Dmg => "dmg",
        Format::Vhd => "vhd",
        Format::Vhdx => "vhdx",
        Format::Vmdk => "vmdk",
        Format::Vdi => "vdi",
        Format::Qcow2 => "qcow2",
        Format::SquashFs => "squashfs",
        Format::Mbr => "mbr",
        Format::Gpt => "gpt",
        Format::Apm => "apm",
        Format::Fat => "fat",
        Format::ExFat => "exfat",
        Format::Ntfs => "ntfs",
        Format::Ext => "ext",
        Format::Hfs => "hfs",
        Format::Apfs => "apfs",
        _ => return None,
    })
}

/// Disk images and file systems, as opposed to archives and compressors.
pub(super) const fn is_disk(f: Format) -> bool {
    name(f).is_some()
}

/// The ones with nothing to see in the first 512 bytes (or nothing reliable).
pub(super) const fn name_gated(f: Format) -> bool {
    matches!(
        f,
        Format::Iso
            | Format::Udf
            | Format::Dmg
            | Format::Vhd
            | Format::Apm
            | Format::Ext
            | Format::Hfs
    )
}

pub(super) fn extension_layers(ext: &str) -> Option<&'static [Format]> {
    use Format::{
        Apfs, Apm, Dmg, ExFat, Ext, Fat, Gpt, Hfs, Iso, Mbr, Ntfs, Qcow2, SquashFs, Udf, Vdi, Vhd,
        Vhdx, Vmdk,
    };
    Some(match ext.to_ascii_lowercase().as_str() {
        "iso" => &[Iso],
        "udf" => &[Udf],
        "dmg" | "sparseimage" | "sparsebundle" => &[Dmg],
        "vhd" => &[Vhd],
        "vhdx" | "avhdx" => &[Vhdx],
        "vmdk" => &[Vmdk],
        "vdi" => &[Vdi],
        "qcow2" | "qcow" => &[Qcow2],
        "squashfs" | "sqfs" | "sqsh" | "snap" => &[SquashFs],
        "mbr" => &[Mbr],
        "gpt" => &[Gpt],
        "apm" => &[Apm],
        "fat" => &[Fat],
        "exfat" => &[ExFat],
        "ntfs" => &[Ntfs],
        "ext" | "ext2" | "ext3" | "ext4" => &[Ext],
        "hfs" | "hfsx" => &[Hfs],
        "apfs" => &[Apfs],
        _ => return None,
    })
}

fn le16(b: &[u8], at: usize) -> u16 {
    b.get(at..at + 2)
        .map_or(0, |s| u16::from_le_bytes([s[0], s[1]]))
}

fn le32(b: &[u8], at: usize) -> u32 {
    b.get(at..at + 4)
        .map_or(0, |s| u32::from_le_bytes([s[0], s[1], s[2], s[3]]))
}

pub(super) fn sniff(head: &[u8]) -> Option<Format> {
    let at = |off: usize, magic: &[u8]| head.get(off..off + magic.len()) == Some(magic);
    let boot_sig = at(510, &[0x55, 0xaa]);
    if at(0, b"hsqs") && le16(head, 28) == 4 {
        Some(Format::SquashFs)
    } else if at(32, b"NXSB") && le32(head, 36).is_power_of_two() && le32(head, 36) >= 4096 {
        // An APFS container superblock (its object header comes first).
        Some(Format::Apfs)
    } else if at(0, b"encrcdsa") || (at(0, b"sprs") && head.get(8..12) != Some(&[0; 4])) {
        // An encrypted Apple disk image, or a sparse image.
        Some(Format::Dmg)
    } else if at(0, b"vhdxfile") {
        Some(Format::Vhdx)
    } else if at(0, b"QFI\xfb") && matches!(head.get(4..8), Some([0, 0, 0, 1..=3])) {
        Some(Format::Qcow2)
    } else if at(0x40, &[0x7f, 0x10, 0xda, 0xbe]) {
        Some(Format::Vdi)
    } else if (at(0, b"KDMV") && matches!(head.get(4..8), Some([1..=3, 0, 0, 0])))
        || at(0, b"# Disk DescriptorFile")
    {
        Some(Format::Vmdk)
    } else if at(0, b"conectix") {
        // Dynamic and differencing disks start with a copy of the footer.
        Some(Format::Vhd)
    } else if at(3, b"NTFS    ") && boot_sig {
        Some(Format::Ntfs)
    } else if at(3, b"EXFAT   ") && head.get(11..64).is_some_and(|z| z.iter().all(|&b| b == 0)) {
        Some(Format::ExFat)
    } else if is_fat(head) {
        Some(Format::Fat)
    } else if boot_sig {
        mbr(head)
    } else {
        None
    }
}

fn be16(b: &[u8], at: usize) -> u16 {
    b.get(at..at + 2)
        .map_or(0, |s| u16::from_be_bytes([s[0], s[1]]))
}

/// The first 512 bytes of an ext or HFS+ volume: zeros, or (HFS+) a boot block.
pub(super) fn blank_boot_area(head: &[u8]) -> bool {
    head.len() >= 512 && (head.starts_with(b"LK") || head[..512].iter().all(|&b| b == 0))
}

/// ext2/3/4 and HFS+ (or HFSX, bare or in an HFS wrapper) by the superblock at 1 KiB.
pub(super) fn sniff_superblock(head: &[u8]) -> Option<Format> {
    let sb = head.get(1024..)?;
    // ext: magic, block size up to 64 KiB, revision 0 or 1, non-empty groups.
    if le16(sb, 56) == 0xef53
        && le32(sb, 24) <= 6
        && le32(sb, 76) <= 1
        && le32(sb, 0) > 0
        && le32(sb, 32) > 0
        && le32(sb, 40) > 0
    {
        return Some(Format::Ext);
    }
    let block = le32(sb, 40).swap_bytes();
    let hfs_plus = matches!((sb.get(..2)?, be16(sb, 2)), (b"H+", 4) | (b"HX", 5))
        && block >= 512
        && block.is_power_of_two();
    // A classic HFS volume wrapping an HFS+ one ("BD", embedded signature "H+").
    let wrapped = sb.starts_with(b"BD") && sb.get(0x7c..0x7e) == Some(b"H+".as_slice());
    (hfs_plus || wrapped).then_some(Format::Hfs)
}

/// A FAT boot sector: a jump, then a BIOS parameter block with sane values.
fn is_fat(b: &[u8]) -> bool {
    if b.len() < 512 || !matches!(b[0], 0xeb | 0xe9) {
        return false;
    }
    let sector = le16(b, 11);
    let per_cluster = b[13];
    let media = b[21];
    let total = if le16(b, 19) == 0 {
        le32(b, 32)
    } else {
        u32::from(le16(b, 19))
    };
    let fat = if le16(b, 22) == 0 {
        le32(b, 36)
    } else {
        u32::from(le16(b, 22))
    };
    matches!(sector, 512 | 1024 | 2048 | 4096)
        && per_cluster.is_power_of_two()
        && le16(b, 14) > 0
        && (1..=2).contains(&b[16])
        && (media == 0xf0 || media >= 0xf8)
        && total > 0
        && fat > 0
        && fat < total
}

/// An MBR whose partition entries all make sense, with at least one in use. A protective
/// entry (type `EE`) means GPT.
fn mbr(b: &[u8]) -> Option<Format> {
    let mut used = 0;
    let mut gpt = false;
    for i in 0..4 {
        let e = &b[446 + i * 16..462 + i * 16];
        let (status, kind, start, len) = (e[0], e[4], le32(e, 8), le32(e, 12));
        if status & 0x7f != 0 {
            return None;
        }
        if kind == 0 {
            if start != 0 || len != 0 {
                return None;
            }
            continue;
        }
        if start == 0 || len == 0 {
            return None;
        }
        used += 1;
        gpt |= kind == 0xee;
    }
    match (used, gpt) {
        (0, _) => None,
        (_, true) => Some(Format::Gpt),
        _ => Some(Format::Mbr),
    }
}

#[cfg(test)]
mod tests {
    use super::{super::Format, sniff};

    #[test]
    fn boot_sectors_and_partition_tables() {
        let mut mbr = vec![0u8; 512];
        mbr[510] = 0x55;
        mbr[511] = 0xaa;
        assert_eq!(sniff(&mbr), None, "no partitions");
        mbr[446 + 4] = 0x0c;
        mbr[446 + 8] = 0x3f;
        mbr[446 + 12] = 0x80;
        assert_eq!(sniff(&mbr), Some(Format::Mbr));
        mbr[446 + 4] = 0xee;
        assert_eq!(sniff(&mbr), Some(Format::Gpt));
        mbr[446] = 0x12;
        assert_eq!(sniff(&mbr), None, "bad status byte");
        let mut ntfs = mbr.clone();
        ntfs[3..11].copy_from_slice(b"NTFS    ");
        assert_eq!(sniff(&ntfs), Some(Format::Ntfs));
        let mut fat = vec![0u8; 512];
        fat[0] = 0xeb;
        fat[12] = 0x02; // 512-byte sectors
        fat[13] = 4;
        fat[14] = 1;
        fat[16] = 2;
        fat[19] = 0x40;
        fat[20] = 0x0b; // 2880 sectors
        fat[21] = 0xf0;
        fat[22] = 9;
        assert_eq!(sniff(&fat), Some(Format::Fat));
        let mut sq = b"hsqs".to_vec();
        sq.resize(96, 0);
        sq[28] = 4;
        assert_eq!(sniff(&sq), Some(Format::SquashFs));
        assert_eq!(sniff(b"vhdxfile\0\0"), Some(Format::Vhdx));
        assert_eq!(sniff(b"QFI\xfb\0\0\0\x03"), Some(Format::Qcow2));
        assert_eq!(sniff(b"QFI\xfb\0\0\0\x09"), None);
        assert_eq!(sniff(b"KDMV\x01\0\0\0"), Some(Format::Vmdk));
        assert_eq!(
            sniff(b"# Disk DescriptorFile\nversion=1\n"),
            Some(Format::Vmdk)
        );
        let mut vdi = vec![0u8; 512];
        vdi[0x40..0x44].copy_from_slice(&0xbeda_107f_u32.to_le_bytes());
        assert_eq!(sniff(&vdi), Some(Format::Vdi));
        let mut apfs = vec![0u8; 512];
        apfs[32..36].copy_from_slice(b"NXSB");
        apfs[37] = 0x10; // 4 KiB blocks
        assert_eq!(sniff(&apfs), Some(Format::Apfs));
    }

    #[test]
    fn superblocks_past_the_head() {
        use super::{blank_boot_area, sniff_superblock};
        let mut ext = vec![0u8; 4096];
        assert!(blank_boot_area(&ext));
        assert_eq!(sniff_superblock(&ext), None);
        let sb = 1024;
        ext[sb..sb + 4].copy_from_slice(&64u32.to_le_bytes()); // inodes
        ext[sb + 24] = 2; // 4 KiB blocks
        ext[sb + 32..sb + 36].copy_from_slice(&32768u32.to_le_bytes());
        ext[sb + 40..sb + 44].copy_from_slice(&64u32.to_le_bytes());
        ext[sb + 56..sb + 58].copy_from_slice(&0xef53u16.to_le_bytes());
        ext[sb + 76] = 1;
        assert_eq!(sniff_superblock(&ext), Some(Format::Ext));
        assert_eq!(sniff_superblock(&ext[..1024 + 57]), None, "truncated");
        ext[sb + 24] = 9;
        assert_eq!(sniff_superblock(&ext), None, "absurd block size");

        let mut hfs = vec![0u8; 1536];
        hfs[..2].copy_from_slice(b"LK");
        assert!(blank_boot_area(&hfs));
        hfs[sb..sb + 4].copy_from_slice(b"HX\0\x05");
        hfs[sb + 40..sb + 44].copy_from_slice(&4096u32.to_be_bytes());
        assert_eq!(sniff_superblock(&hfs), Some(Format::Hfs));
        hfs[sb + 3] = 4;
        assert_eq!(sniff_superblock(&hfs), None, "HFSX is version 5");

        let mut text = vec![b'a'; 4096];
        assert!(!blank_boot_area(&text));
        text[..512].fill(0);
        assert!(!blank_boot_area(&text[..100]), "too short to be an image");
    }
}
