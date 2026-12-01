//! Images made by mksquashfs (see `tests/fixtures/NOTICE`); contents cross-checked with 7-Zip.

use std::{io::Read, sync::Arc};

use baler_core::{EntryKind, IndexedArchive, io::Blob};
use baler_format_volume::{BlobVolume, DiskBuilder, Volume};

#[test]
fn every_compressor() {
    for c in ["gzip", "lzma", "lzo", "lz4", "xz", "zstd"] {
        let path = format!("{}/tests/fixtures/{c}.sqfs.gz", env!("CARGO_MANIFEST_DIR"));
        let mut raw = Vec::new();
        flate2::read::GzDecoder::new(std::fs::File::open(path).unwrap())
            .read_to_end(&mut raw)
            .unwrap();
        let src = Blob::from_vec(raw).reader();
        let vol: Volume = Arc::new(BlobVolume::new(src.clone()).unwrap());
        assert!(baler_format_squashfs::probe(&*vol));
        let mut disk = DiskBuilder::new();
        disk.mount("", baler_format_squashfs::open(vol).unwrap())
            .unwrap();
        let index = disk.finish(src);
        let mut cursor = index.cursor().unwrap();
        let mut all = Vec::new();
        for i in 0..index.len() {
            cursor
                .visit(i, &mut |e, r| {
                    let mut buf = Vec::new();
                    r.read_to_end(&mut buf)?;
                    assert_eq!(buf.len() as u64, e.size, "{c}: {}", e.path);
                    all.push((e.path.to_string(), e.kind, buf, e.mode));
                    Ok(())
                })
                .unwrap_or_else(|e| panic!("{c}: {e}"));
        }
        let names: Vec<&String> = all.iter().map(|e| &e.0).collect();
        let get = |p: &str| {
            all.iter()
                .find(|e| e.0 == p)
                .unwrap_or_else(|| panic!("{c}: {p} missing: {names:?}"))
        };
        let hello = [get("hello.txt"), get("dir/hardlink.txt")];
        assert!(
            hello
                .iter()
                .any(|e| e.1 == EntryKind::File && e.2 == b"hello world\n"),
            "{c}"
        );
        assert!(
            hello.iter().any(|e| matches!(e.1, EntryKind::Hardlink(_))),
            "{c}"
        );
        assert_eq!(get("dir/sub/deep.txt").2, b"deep file\n");
        assert_eq!(get("dir/sub/deep.txt").3, Some(0o640));
        assert_eq!(get("Ünïcødé.txt").2, b"umlaut\n");
        assert_eq!(get("empty.txt").2, b"");
        assert_eq!(get("empty_dir").1, EntryKind::Dir);
        assert_eq!(get("fifo").1, EntryKind::Special);
        assert_eq!(get("link").1, EntryKind::Symlink("hello.txt".into()));
        let big = &get("big.bin").2;
        assert_eq!((big.len(), &big[1..4]), (40000, &[31u8, 62, 93][..]), "{c}");
        let sparse = &get("sparse.bin").2;
        assert_eq!(sparse.len(), 1_048_580);
        assert!(sparse[..1_048_576].iter().all(|&b| b == 0));
        assert_eq!(&sparse[1_048_576..], b"tail");
    }
}

/// Extended attributes (see `tests/fixtures/NOTICE`), as unsquashfs restores them.
#[test]
fn xattrs() {
    let path = format!(
        "{}/tests/fixtures/xattr.sqfs.gz",
        env!("CARGO_MANIFEST_DIR")
    );
    let mut raw = Vec::new();
    flate2::read::GzDecoder::new(std::fs::File::open(path).unwrap())
        .read_to_end(&mut raw)
        .unwrap();
    let src = Blob::from_vec(raw).reader();
    let vol: Volume = Arc::new(BlobVolume::new(src.clone()).unwrap());
    let mut disk = DiskBuilder::new();
    disk.mount("", baler_format_squashfs::open(vol).unwrap())
        .unwrap();
    let index = disk.finish(src);
    let attrs = |p: &str| -> Vec<(String, Vec<u8>)> {
        let i = (0..index.len())
            .find(|&i| index.entry(i).unwrap().path.as_str() == p)
            .unwrap_or_else(|| panic!("{p} missing"));
        index
            .entry(i)
            .unwrap()
            .meta
            .map_or_else(Vec::new, |m| m.xattrs.clone())
    };
    assert_eq!(
        attrs("hello.txt"),
        [("user.comment".to_owned(), b"a squashfs attribute".to_vec())]
    );
    assert_eq!(
        attrs("dir"),
        [("user.dir".to_owned(), b"on a directory".to_vec())]
    );
    // The 300-byte value both twins share is stored once, out of line.
    let shared = vec![b'v'; 300];
    let mut twin1 = attrs("twin1.txt");
    twin1.sort();
    assert_eq!(
        twin1,
        [
            ("user.bin".to_owned(), vec![0, 0xff, 0x10]),
            ("user.shared".to_owned(), shared.clone())
        ]
    );
    assert_eq!(attrs("twin2.txt"), [("user.shared".to_owned(), shared)]);
    assert_eq!(attrs("link"), Vec::new());
}
