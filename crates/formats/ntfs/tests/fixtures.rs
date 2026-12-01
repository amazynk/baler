//! An image made with mkntfs + ntfs-3g (see `tests/fixtures/NOTICE`); contents cross-checked
//! with 7-Zip.

use std::{io::Read, sync::Arc};

use baler_core::{EntryKind, IndexedArchive, io::Blob};
use baler_format_volume::{BlobVolume, DiskBuilder, Volume};

#[test]
fn ntfs_image() {
    let path = format!("{}/tests/fixtures/ntfs.img.gz", env!("CARGO_MANIFEST_DIR"));
    let mut raw = Vec::new();
    flate2::read::GzDecoder::new(std::fs::File::open(path).unwrap())
        .read_to_end(&mut raw)
        .unwrap();
    let src = Blob::from_vec(raw).reader();
    let vol: Volume = Arc::new(BlobVolume::new(src.clone()).unwrap());
    assert!(baler_format_ntfs::probe(&*vol));
    let mut disk = DiskBuilder::new();
    disk.mount("", baler_format_ntfs::open(vol).unwrap())
        .unwrap();
    let index = disk.finish(src);
    let mut cursor = index.cursor().unwrap();
    let mut all = Vec::new();
    for i in 0..index.len() {
        cursor
            .visit(i, &mut |e, r| {
                let mut buf = Vec::new();
                r.read_to_end(&mut buf)?;
                assert_eq!(buf.len() as u64, e.size, "{}", e.path);
                all.push((e.path.to_string(), e.kind, buf));
                Ok(())
            })
            .unwrap();
    }
    let names: Vec<&String> = all.iter().map(|e| &e.0).collect();
    let get = |p: &str| {
        all.iter()
            .find(|e| e.0 == p)
            .unwrap_or_else(|| panic!("{p} missing: {names:?}"))
    };
    assert_eq!(get("hello.txt").2, b"hello world\n");
    assert_eq!(get("hello.txt:myads").2, b"stream data\n");
    assert_eq!(
        get("dir/hardlink.txt").1,
        EntryKind::Hardlink(baler_core::ArchivePath::new("hello.txt").unwrap())
    );
    assert_eq!(get("dir/sub/deep.txt").2, b"deep file\n");
    assert_eq!(get("Ünïcødé.txt").2, b"umlaut\n");
    assert_eq!(get("Long File Name with spaces.txt").2, b"with spaces\n");
    assert_eq!(get("empty.txt").2, b"");
    assert_eq!(get("empty_dir").1, EntryKind::Dir);
    assert_eq!(get("link").1, EntryKind::Symlink("hello.txt".into()));
    assert_eq!(
        get("dir/sub/uplink").1,
        EntryKind::Symlink("../../hello.txt".into())
    );
    assert_eq!(get("winlink").1, EntryKind::Symlink("hello.txt".into()));
    let big = &get("big.bin").2;
    assert_eq!((big.len(), &big[1..4]), (40000, &[31u8, 62, 93][..]));
    let sparse = &get("sparse.bin").2;
    assert_eq!(sparse.len(), 1_048_580);
    assert!(sparse[..1_048_576].iter().all(|&b| b == 0));
    assert_eq!(&sparse[1_048_576..], b"tail");
    let text: Vec<u8> = (0..5000)
        .flat_map(|i| format!("line {i} of compressible text\n").into_bytes())
        .collect();
    assert_eq!(get("comp/text.txt").2, text);
    let mixed = &get("comp/mixed.bin").2;
    assert_eq!(mixed.len(), 100_000);
    assert!(
        (0..100_000)
            .filter(|i| i % 7 != 0)
            .all(|i| mixed[i] == ((i * 31) % 251) as u8)
    );
    // No metafiles.
    assert!(names.iter().all(|n| !n.starts_with('$')), "{names:?}");
    let methods: Vec<_> = (0..index.len())
        .filter_map(|i| index.details(i).method)
        .collect();
    assert!(methods.iter().any(|m| m == "LZNT1"), "{methods:?}");
}

/// A volume marked dirty is read as it is, with a note; `$LogFile` is not replayed.
#[test]
fn dirty_volumes_are_noted() {
    let path = format!("{}/tests/fixtures/ntfs.img.gz", env!("CARGO_MANIFEST_DIR"));
    let mut raw = Vec::new();
    flate2::read::GzDecoder::new(std::fs::File::open(path).unwrap())
        .read_to_end(&mut raw)
        .unwrap();
    let note = |raw: Vec<u8>| {
        let vol: Volume = Arc::new(BlobVolume::new(Blob::from_vec(raw).reader()).unwrap());
        baler_format_ntfs::open(vol).unwrap().notes
    };
    assert_eq!(note(raw.clone()), Vec::<String>::new());
    // `$Volume` is MFT record 3; set bit 0 of its volume information's flags.
    let le16 = |b: &[u8], at: usize| usize::from(u16::from_le_bytes([b[at], b[at + 1]]));
    let cluster = le16(&raw, 11) * usize::from(raw[13]);
    let mft = u64::from_le_bytes(raw[48..56].try_into().unwrap()) as usize * cluster;
    let rec = mft + 3 * 1024;
    let mut at = rec + le16(&raw, rec + 0x14);
    while u32::from_le_bytes(raw[at..at + 4].try_into().unwrap()) != 0x70 {
        at += u32::from_le_bytes(raw[at + 4..at + 8].try_into().unwrap()) as usize;
    }
    let flags = at + le16(&raw, at + 0x14) + 10;
    raw[flags] |= 1;
    let notes = note(raw);
    assert!(
        notes.iter().any(|n| n.contains("marked dirty")),
        "{notes:?}"
    );
}
