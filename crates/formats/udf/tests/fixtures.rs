//! A UDF bridge image made by genisoimage (see `tests/fixtures/NOTICE`); cross-checked with
//! 7-Zip.

use std::{io::Read, sync::Arc};

use baler_core::{EntryKind, IndexedArchive, io::Blob};
use baler_format_volume::{BlobVolume, DiskBuilder, Volume};

#[test]
fn udf_bridge_image() {
    let path = format!("{}/tests/fixtures/udf.iso.gz", env!("CARGO_MANIFEST_DIR"));
    let mut raw = Vec::new();
    flate2::read::GzDecoder::new(std::fs::File::open(path).unwrap())
        .read_to_end(&mut raw)
        .unwrap();
    let src = Blob::from_vec(raw).reader();
    let vol: Volume = Arc::new(BlobVolume::new(src.clone()).unwrap());
    assert!(baler_format_udf::probe(&*vol));
    let mut disk = DiskBuilder::new();
    disk.mount("", baler_format_udf::open(vol).unwrap())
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
    assert_eq!(get("dir/sub/deep.txt").2, b"deep file\n");
    assert_eq!(get("Ünïcødé.txt").2, b"umlaut\n");
    assert_eq!(get("Long File Name with spaces.txt").2, b"with spaces\n");
    assert_eq!(get("empty.txt").2, b"");
    assert_eq!(get("empty_dir").1, EntryKind::Dir);
    let big = &get("big.bin").2;
    assert_eq!((big.len(), &big[1..4]), (40000, &[31u8, 62, 93][..]));
    assert_eq!(all.len(), 9, "{names:?}");
}

/// Images with a virtual partition made by `udf_vat_make.py`: the old-style UDF 1.50 VAT
/// and the UDF 2.01 one, each with a superseded VAT before the current one. 7-Zip has no
/// VAT support; contents are what the generator wrote.
#[test]
fn virtual_partitions() {
    for name in ["vat150.img", "vat201.img"] {
        let path = format!("{}/tests/fixtures/{name}.gz", env!("CARGO_MANIFEST_DIR"));
        let mut raw = Vec::new();
        flate2::read::GzDecoder::new(std::fs::File::open(path).unwrap())
            .read_to_end(&mut raw)
            .unwrap();
        let src = Blob::from_vec(raw).reader();
        let vol: Volume = Arc::new(BlobVolume::new(src.clone()).unwrap());
        assert!(baler_format_udf::probe(&*vol), "{name}");
        let mut disk = DiskBuilder::new();
        disk.mount("", baler_format_udf::open(vol).unwrap())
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
        let get = |p: &str| {
            all.iter()
                .find(|e| e.0 == p)
                .unwrap_or_else(|| panic!("{name}: {p} missing: {all:?}"))
        };
        assert_eq!(get("hello.txt").2, b"hello world\n", "{name}");
        // deep.txt's data is in a virtual block too.
        assert_eq!(get("dir/sub/deep.txt").2, b"deep file\n", "{name}");
        assert_eq!(get("Ünïcødé.txt").2, b"umlaut\n", "{name}");
        assert_eq!(get("empty.txt").2, b"", "{name}");
        assert_eq!(get("empty_dir").1, EntryKind::Dir, "{name}");
        let big = &get("big.bin").2;
        assert_eq!(big.len(), 40000, "{name}");
        assert!(
            big.iter()
                .enumerate()
                .all(|(i, &b)| b == (i * 31 % 251) as u8)
        );
        assert_eq!(all.len(), 8, "{name}: {all:?}");
    }
}
