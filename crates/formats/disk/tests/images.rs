//! Every disk-image fixture of the file-system crates, opened the way the engine does:
//! detection, containers, partition tables and file systems together. Also checks that
//! damaged images fail cleanly (no panics, no runaway allocations).

use std::io::Read;

use baler_core::{EntryKind, Format, IndexedArchive, io::Blob};

fn gunzip(rel: &str) -> Vec<u8> {
    let path = format!("{}/../{rel}.gz", env!("CARGO_MANIFEST_DIR"));
    let mut raw = Vec::new();
    flate2::read::GzDecoder::new(
        std::fs::File::open(&path).unwrap_or_else(|e| panic!("{path}: {e}")),
    )
    .read_to_end(&mut raw)
    .unwrap();
    raw
}

type Contents = Vec<(String, EntryKind, Vec<u8>)>;

fn open(raw: Vec<u8>) -> baler_core::Result<(Vec<Format>, Contents)> {
    let src = Blob::from_vec(raw).reader();
    let (layers, index) = baler_format_disk::open(src)?;
    let mut cursor = index.cursor()?;
    let mut all = Vec::new();
    for i in 0..index.len() {
        cursor.visit(i, &mut |e, r| {
            let mut buf = Vec::new();
            r.read_to_end(&mut buf)?;
            all.push((e.path.to_string(), e.kind, buf));
            Ok(())
        })?;
    }
    Ok((layers, all))
}

fn get<'a>(all: &'a Contents, p: &str) -> &'a (String, EntryKind, Vec<u8>) {
    all.iter().find(|e| e.0 == p).unwrap_or_else(|| {
        panic!(
            "{p} missing: {:?}",
            all.iter().map(|e| &e.0).collect::<Vec<_>>()
        )
    })
}

#[test]
fn mbr_with_extended_partitions() {
    let raw = gunzip("disk/tests/fixtures/mbr.img");
    assert_eq!(
        baler_format_disk::detect(&Blob::from_vec(raw.clone()).reader()).unwrap(),
        Some(Format::Mbr)
    );
    let (layers, all) = open(raw).unwrap();
    assert_eq!(layers, [Format::Mbr]);
    for part in ["0.fat", "2.fat", "3.fat"] {
        assert_eq!(get(&all, part).1, EntryKind::Dir);
        assert_eq!(get(&all, &format!("{part}/hello.txt")).2, b"hello world\n");
        assert_eq!(
            get(&all, &format!("{part}/dir/sub/deep.txt")).2,
            b"deep file\n"
        );
    }
    // The partition of unknown type comes out as its raw bytes.
    assert_eq!(get(&all, "1.img").2.len(), 512 * 1024);
}

#[test]
fn gpt_with_named_partitions() {
    let (layers, all) = open(gunzip("disk/tests/fixtures/gpt.img")).unwrap();
    assert_eq!(layers, [Format::Gpt]);
    assert_eq!(get(&all, "0.EFI.fat/Ünïcødé.txt").2, b"umlaut\n");
    assert_eq!(get(&all, "1.linux.ext/Ünïcødé.txt").2, b"umlaut\n");
    assert_eq!(get(&all, "1.linux.ext/big.bin").2.len(), 40000);
}

#[test]
fn apfs_volumes_are_folders_and_encrypted_ones_locked() {
    let raw = gunzip("apfs/tests/fixtures/apfs.img");
    let src = Blob::from_vec(raw).reader();
    let (layers, index) = baler_format_disk::open(src).unwrap();
    assert_eq!(layers, [Format::Apfs]);
    let names: Vec<String> = (0..index.len())
        .map(|i| index.entry(i).unwrap().path.to_string())
        .collect();
    assert!(names.contains(&"Data/hello.txt".to_owned()), "{names:?}");
    assert!(names.contains(&"Plain/hello.txt".to_owned()), "{names:?}");
    let locked = names.iter().position(|n| n == "Locked").unwrap();
    // The encrypted volume: an empty folder marked encrypted.
    assert!(index.details(locked).encrypted);
    assert_eq!(index.entry(locked).unwrap().kind, EntryKind::Dir);
    assert!(!names.iter().any(|n| n.starts_with("Locked/")));
    // Extended attributes reach the entries.
    let hard = names
        .iter()
        .position(|n| n == "Data/dir/hardlink.txt")
        .unwrap();
    let meta = index.entry(hard).unwrap().meta.unwrap();
    assert!(meta.xattrs.iter().any(|x| x.0 == "user.comment"));
}

#[test]
fn apple_partition_map_with_one_volume() {
    let (layers, all) = open(gunzip("disk/tests/fixtures/apm.img")).unwrap();
    assert_eq!(layers, [Format::Hfs, Format::Apm]);
    assert_eq!(get(&all, "hello.txt").2, b"hello world\n");
}

#[test]
fn containers_and_file_systems() {
    let cases: &[(&str, &[Format], &str)] = &[
        (
            "iso/tests/fixtures/rr_joliet.iso",
            &[Format::Iso],
            "hello.txt",
        ),
        ("udf/tests/fixtures/udf.iso", &[Format::Udf], "hello.txt"),
        ("fat/tests/fixtures/fat12.img", &[Format::Fat], "hello.txt"),
        (
            "fat/tests/fixtures/exfat.img",
            &[Format::ExFat],
            "hello.txt",
        ),
        ("ntfs/tests/fixtures/ntfs.img", &[Format::Ntfs], "hello.txt"),
        (
            "ext/tests/fixtures/ext4.img",
            &[Format::Ext],
            "dir/sub/deep.txt",
        ),
        (
            "squashfs/tests/fixtures/xz.sqfs",
            &[Format::SquashFs],
            "dir/sub/deep.txt",
        ),
        ("hfs/tests/fixtures/hfsx.img", &[Format::Hfs], "hello.txt"),
        (
            "apfs/tests/fixtures/apfs.img",
            &[Format::Apfs],
            "Data/dir/hardlink.txt",
        ),
        (
            "dmg/tests/fixtures/apfs_gpt.dmg",
            &[Format::Apfs, Format::Gpt, Format::Dmg],
            "dir/hardlink.txt",
        ),
        (
            "dmg/tests/fixtures/hfsx.dmg",
            &[Format::Hfs, Format::Dmg],
            "hello.txt",
        ),
        (
            "vhd/tests/fixtures/fixed.vhd",
            &[Format::Mbr, Format::Vhd],
            "0.fat/hello.txt",
        ),
        (
            "vhd/tests/fixtures/dynamic.vhd",
            &[Format::Mbr, Format::Vhd],
            "3.fat/hello.txt",
        ),
        (
            "vhd/tests/fixtures/dynamic.vhdx",
            &[Format::Gpt, Format::Vhdx],
            "1.linux.ext/hello.txt",
        ),
        (
            "vdisk/tests/fixtures/plain.qcow2",
            &[Format::Mbr, Format::Qcow2],
            "0.fat/hello.txt",
        ),
        (
            "vdisk/tests/fixtures/zstd.qcow2",
            &[Format::Gpt, Format::Qcow2],
            "1.linux.ext/hello.txt",
        ),
        (
            "vdisk/tests/fixtures/dynamic.vdi",
            &[Format::Mbr, Format::Vdi],
            "3.fat/hello.txt",
        ),
        (
            "vdisk/tests/fixtures/stream.vmdk",
            &[Format::Gpt, Format::Vmdk],
            "1.linux.ext/hello.txt",
        ),
    ];
    for &(rel, want, file) in cases {
        let raw = gunzip(rel);
        assert_eq!(
            baler_format_disk::detect(&Blob::from_vec(raw.clone()).reader()).unwrap(),
            want.last().copied(),
            "{rel}"
        );
        let (layers, all) = open(raw).unwrap_or_else(|e| panic!("{rel}: {e}"));
        assert_eq!(layers, want, "{rel}");
        let content = &get(&all, file).2;
        assert!(
            content == b"hello world\n" || content == b"deep file\n",
            "{rel}"
        );
    }
    let err = open(gunzip("vhd/tests/fixtures/child.vhd")).err().unwrap();
    assert!(err.to_string().contains("differencing"), "{err}");
    assert!(matches!(
        open(vec![0; 1 << 16]),
        Err(baler_core::Error::UnknownFormat)
    ));
}

/// A tiny deterministic generator for the damage below.
struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }
}

#[test]
fn damaged_images_fail_cleanly() {
    let fixtures = [
        "iso/tests/fixtures/rr_joliet.iso",
        "udf/tests/fixtures/udf.iso",
        "fat/tests/fixtures/fat12.img",
        "fat/tests/fixtures/exfat.img",
        "ntfs/tests/fixtures/ntfs.img",
        "ext/tests/fixtures/ext2.img",
        "ext/tests/fixtures/ext4_inline.img",
        "squashfs/tests/fixtures/gzip.sqfs",
        "hfs/tests/fixtures/hfsx.img",
        "apfs/tests/fixtures/apfs.img",
        "dmg/tests/fixtures/hfsx.dmg",
        "vhd/tests/fixtures/dynamic.vhd",
        "vhd/tests/fixtures/dynamic.vhdx",
        "vdisk/tests/fixtures/plain.qcow2",
        "vdisk/tests/fixtures/dynamic.vdi",
        "vdisk/tests/fixtures/sparse.vmdk",
        "disk/tests/fixtures/mbr.img",
        "disk/tests/fixtures/gpt.img",
    ];
    let mut rng = Rng(0x9e37_79b9_7f4a_7c15);
    for rel in fixtures {
        let raw = gunzip(rel);
        // Damage where the metadata lives: the first 128 KiB (boot sectors, superblocks,
        // descriptors, inode and catalog tables) and the last 64 KiB (trailers, footers).
        for round in 0..12 {
            let mut bad = raw.clone();
            for _ in 0..24 {
                let span = 128 << 10;
                let at = if rng.next() % 3 == 0 {
                    bad.len() - 1 - (rng.next() as usize % (64 << 10)).min(bad.len() - 1)
                } else {
                    rng.next() as usize % span.min(bad.len())
                };
                bad[at] = rng.next() as u8;
            }
            // Errors are fine; panics and hangs are not.
            let _ = open(bad);
            let cut = raw.len() * (round + 1) / 14;
            let _ = open(raw[..cut].to_vec());
        }
    }
}
