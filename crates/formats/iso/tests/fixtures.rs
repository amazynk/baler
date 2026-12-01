//! Images made by genisoimage (see `tests/fixtures/NOTICE`); contents cross-checked with 7-Zip.

use std::{io::Read, sync::Arc};

use baler_core::{EntryKind, IndexedArchive, io::Blob};
use baler_format_volume::{BlobVolume, DiskBuilder};

fn open(name: &str) -> impl IndexedArchive + use<> {
    let path = format!("{}/tests/fixtures/{name}.gz", env!("CARGO_MANIFEST_DIR"));
    let mut raw = Vec::new();
    flate2::read::GzDecoder::new(std::fs::File::open(path).unwrap())
        .read_to_end(&mut raw)
        .unwrap();
    let src = Blob::from_vec(raw).reader();
    let vol = Arc::new(BlobVolume::new(src.clone()).unwrap());
    assert!(baler_format_iso::probe(&*vol));
    let mut disk = DiskBuilder::new();
    disk.mount("", baler_format_iso::open(vol).unwrap())
        .unwrap();
    disk.finish(src)
}

/// `(path, kind, contents)` for every entry, sorted.
fn contents(name: &str) -> Vec<(String, EntryKind, Vec<u8>)> {
    let index = open(name);
    let mut cursor = index.cursor().unwrap();
    let mut out = Vec::new();
    for i in 0..index.len() {
        cursor
            .visit(i, &mut |e, r| {
                let mut buf = Vec::new();
                r.read_to_end(&mut buf)?;
                assert_eq!(buf.len() as u64, e.size);
                out.push((e.path.to_string(), e.kind, buf));
                Ok(())
            })
            .unwrap();
    }
    out.sort_by(|a, b| a.0.cmp(&b.0));
    out
}

fn find<'a>(
    all: &'a [(String, EntryKind, Vec<u8>)],
    path: &str,
) -> &'a (String, EntryKind, Vec<u8>) {
    all.iter().find(|e| e.0 == path).unwrap_or_else(|| {
        panic!(
            "{path} missing from {:?}",
            all.iter().map(|e| &e.0).collect::<Vec<_>>()
        )
    })
}

#[test]
fn rock_ridge_and_el_torito() {
    let all = contents("rr_joliet.iso");
    assert_eq!(find(&all, "hello.txt").2, b"hello world\n");
    assert_eq!(find(&all, "dir/sub/deep.txt").2, b"deep file\n");
    assert_eq!(find(&all, "Ünïcødé.txt").2, b"umlaut\n");
    assert_eq!(
        find(&all, "Long File Name with spaces.txt").2,
        b"with spaces\n"
    );
    assert_eq!(find(&all, "big.bin").2.len(), 40000);
    assert_eq!(find(&all, "empty_dir").1, EntryKind::Dir);
    assert_eq!(find(&all, "link").1, EntryKind::Symlink("hello.txt".into()));
    assert_eq!(
        find(&all, "dir/sub/uplink").1,
        EntryKind::Symlink("../../hello.txt".into())
    );
    assert_eq!(find(&all, "[BOOT]/Boot-NoEmul.img").2, vec![b'B'; 2048]);
    let index = open("rr_joliet.iso");
    let deep = (0..index.len())
        .map(|i| index.entry(i).unwrap())
        .find(|e| e.path.as_str() == "dir/sub/deep.txt")
        .unwrap();
    assert_eq!(deep.mode, Some(0o640));
    assert!(deep.mtime.is_some());
}

#[test]
fn joliet_names() {
    let all = contents("joliet.iso");
    assert_eq!(find(&all, "Ünïcødé.txt").2, b"umlaut\n");
    assert_eq!(
        find(&all, "Long File Name with spaces.txt").2,
        b"with spaces\n"
    );
    assert_eq!(find(&all, "empty.txt").2, b"");
}

#[test]
fn plain_names() {
    let all = contents("plain.iso");
    assert_eq!(find(&all, "HELLO.TXT").2, b"hello world\n");
    assert_eq!(find(&all, "DIR/SUB/DEEP.TXT").2, b"deep file\n");
}
