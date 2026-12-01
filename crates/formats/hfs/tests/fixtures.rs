//! An HFSX volume written by `hfsx_make.py` (see `tests/fixtures/NOTICE`); checked with
//! fsck.hfsplus and 7-Zip.

use std::{io::Read, sync::Arc};

use baler_core::{EntryKind, IndexedArchive, io::Blob};
use baler_format_volume::{BlobVolume, DiskBuilder, Volume};

#[test]
fn hfsx_volume() {
    let path = format!("{}/tests/fixtures/hfsx.img.gz", env!("CARGO_MANIFEST_DIR"));
    let mut raw = Vec::new();
    flate2::read::GzDecoder::new(std::fs::File::open(path).unwrap())
        .read_to_end(&mut raw)
        .unwrap();
    let src = Blob::from_vec(raw).reader();
    let vol: Volume = Arc::new(BlobVolume::new(src.clone()).unwrap());
    assert!(baler_format_hfs::probe(&*vol));
    let mut disk = DiskBuilder::new();
    disk.mount("", baler_format_hfs::open(vol).unwrap())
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
                all.push((e.path.to_string(), e.kind, buf, e.mode));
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
    assert_eq!(get("hello.txt").3, Some(0o755));
    assert_eq!(get("dir/sub/deep.txt").2, b"deep file\n");
    // Stored decomposed (NFD), listed composed.
    assert_eq!(get("Ünïcødé.txt").2, b"umlaut\n");
    assert_eq!(get("empty_dir").1, EntryKind::Dir);
    assert_eq!(get("link").1, EntryKind::Symlink("hello.txt".into()));
    let big = &get("big.bin").2;
    assert_eq!((big.len(), &big[1..4]), (40000, &[31u8, 62, 93][..]));
    let inline: Vec<u8> = (0..200)
        .flat_map(|i| format!("compressed line {i}\n").into_bytes())
        .collect();
    assert_eq!(get("compressed_inline.txt").2, inline);
    let rsrc: Vec<u8> = (0..7000)
        .flat_map(|i| format!("resource fork line {i:06}\n").into_bytes())
        .collect();
    assert_eq!(get("compressed_rsrc.txt").2, rsrc);
    assert_eq!(get("lzvn_stored.txt").2, b"stored as is\n");
    assert_eq!(get("lzvn.txt").2, b"lzvn literals\n");
    assert_eq!(get("lzfse.txt").2, b"lzfse stored block\n");
    assert_eq!(get("withfork.txt").2, b"data fork\n");
    let double = &get("._withfork.txt").2;
    assert_eq!(&double[0..4], &[0, 5, 0x16, 0x07]);
    assert_eq!(&double[50..54], b"TEXT");
    assert_eq!(&double[82..], b"resource fork bytes");
    assert_eq!(all.len(), 17, "{names:?}");
    let methods: Vec<_> = (0..index.len())
        .filter_map(|i| index.details(i).method)
        .collect();
    for m in ["zlib", "LZVN", "LZFSE"] {
        assert!(methods.iter().any(|x| x == m), "{m}: {methods:?}");
    }
}

/// Directory hard links (`hfsx_make.py --dirlinks`, which fsck.hfsplus finds clean): the
/// linked folder shows at its first link, the second link is a symlink to it. With
/// `--loop`, a link inside the folder to itself (a cycle) is a symlink to its ancestor,
/// never followed.
#[test]
fn directory_hard_links() {
    for (fixture, has_loop) in [("dirlinks.img", false), ("dirlinks_loop.img", true)] {
        let all = dirlinks(fixture);
        let get = |p: &str| {
            all.iter()
                .find(|e| e.0 == p)
                .unwrap_or_else(|| panic!("{fixture}: {p} missing"))
        };
        assert_eq!(get("linkdir1").1, EntryKind::Dir);
        assert_eq!(get("linkdir1/inside.txt").2, b"inside a linked dir\n");
        assert_eq!(
            get("dir/linkdir2").1,
            EntryKind::Symlink("../linkdir1".into())
        );
        let names: Vec<&String> = all.iter().map(|e| &e.0).collect();
        if has_loop {
            assert_eq!(
                get("linkdir1/loop").1,
                EntryKind::Symlink("../linkdir1".into())
            );
        } else {
            assert!(!names.iter().any(|n| n.contains("loop")), "{names:?}");
        }
        assert!(!names.iter().any(|n| n.contains("Private")), "{names:?}");
        assert_eq!(get("dir/sub/deep.txt").2, b"deep file\n");
    }
}

fn dirlinks(fixture: &str) -> Vec<(String, EntryKind, Vec<u8>)> {
    let path = format!("{}/tests/fixtures/{fixture}.gz", env!("CARGO_MANIFEST_DIR"));
    let mut raw = Vec::new();
    flate2::read::GzDecoder::new(std::fs::File::open(path).unwrap())
        .read_to_end(&mut raw)
        .unwrap();
    let src = Blob::from_vec(raw).reader();
    let vol: Volume = Arc::new(BlobVolume::new(src.clone()).unwrap());
    let mut disk = DiskBuilder::new();
    disk.mount("", baler_format_hfs::open(vol).unwrap())
        .unwrap();
    let index = disk.finish(src);
    let mut cursor = index.cursor().unwrap();
    let mut all = Vec::new();
    for i in 0..index.len() {
        cursor
            .visit(i, &mut |e, r| {
                let mut buf = Vec::new();
                r.read_to_end(&mut buf)?;
                all.push((e.path.to_string(), e.kind, buf));
                Ok(())
            })
            .unwrap();
    }
    all
}
