//! Images made by mkfs.fat + mtools and mkfs.exfat + a filler script (see
//! `tests/fixtures/NOTICE`); FAT contents cross-checked with 7-Zip.

use std::{io::Read, sync::Arc};

use baler_core::{EntryKind, IndexedArchive, io::Blob};
use baler_format_volume::{BlobVolume, DiskBuilder, Listing, Volume};

fn open(name: &str, fs: fn(Volume) -> baler_core::Result<Listing>) -> impl IndexedArchive + use<> {
    let path = format!("{}/tests/fixtures/{name}.gz", env!("CARGO_MANIFEST_DIR"));
    let mut raw = Vec::new();
    flate2::read::GzDecoder::new(std::fs::File::open(path).unwrap())
        .read_to_end(&mut raw)
        .unwrap();
    let src = Blob::from_vec(raw).reader();
    let vol: Volume = Arc::new(BlobVolume::new(src.clone()).unwrap());
    let mut disk = DiskBuilder::new();
    disk.mount("", fs(vol).unwrap()).unwrap();
    disk.finish(src)
}

fn contents(index: &dyn IndexedArchive) -> Vec<(String, EntryKind, Vec<u8>)> {
    let mut cursor = index.cursor().unwrap();
    let mut out = Vec::new();
    for i in 0..index.len() {
        cursor
            .visit(i, &mut |e, r| {
                let mut buf = Vec::new();
                r.read_to_end(&mut buf)?;
                assert_eq!(buf.len() as u64, e.size, "{}", e.path);
                out.push((e.path.to_string(), e.kind, buf));
                Ok(())
            })
            .unwrap();
    }
    out.sort_by(|a, b| a.0.cmp(&b.0));
    out
}

fn check_tree(all: &[(String, EntryKind, Vec<u8>)]) {
    let get = |p: &str| {
        all.iter().find(|e| e.0 == p).unwrap_or_else(|| {
            panic!(
                "{p} missing: {:?}",
                all.iter().map(|e| &e.0).collect::<Vec<_>>()
            )
        })
    };
    assert_eq!(get("hello.txt").2, b"hello world\n");
    assert_eq!(get("dir/sub/deep.txt").2, b"deep file\n");
    assert_eq!(get("Ünïcødé.txt").2, b"umlaut\n");
    assert_eq!(get("Long File Name with spaces.txt").2, b"with spaces\n");
    assert_eq!(get("empty.txt").2, b"");
    assert_eq!(get("empty_dir").1, EntryKind::Dir);
    let big = &get("big.bin").2;
    assert_eq!(big.len(), 40000);
    assert_eq!(&big[1..4], &[31, 62, 93]);
    assert_eq!(
        all.len(),
        9,
        "{:?}",
        all.iter().map(|e| &e.0).collect::<Vec<_>>()
    );
}

#[test]
fn fat12_16_32() {
    for (name, kind) in [
        ("fat12.img", baler_format_fat::Kind::Fat12),
        ("fat16.img", baler_format_fat::Kind::Fat16),
        ("fat32.img", baler_format_fat::Kind::Fat32),
    ] {
        let index = open(name, baler_format_fat::open);
        check_tree(&contents(&index));
        let path = format!("{}/tests/fixtures/{name}.gz", env!("CARGO_MANIFEST_DIR"));
        let mut raw = Vec::new();
        flate2::read::GzDecoder::new(std::fs::File::open(path).unwrap())
            .read_to_end(&mut raw)
            .unwrap();
        let vol = baler_format_volume::MemVolume(raw);
        assert_eq!(baler_format_fat::probe(&vol), Some(kind), "{name}");
        assert!(!baler_format_fat::exfat::probe(&vol));
    }
}

#[test]
fn exfat() {
    let index = open("exfat.img", baler_format_fat::exfat::open);
    check_tree(&contents(&index));
}

/// Short names only (no long names) in code page 866, as DOS in a Russian locale writes
/// them (mtools with `default_codepage=866`; see `tests/fixtures/NOTICE`).
#[test]
fn short_names_in_other_code_pages() {
    use baler_core::text::Charset;
    let path = format!("{}/tests/fixtures/cp866.img.gz", env!("CARGO_MANIFEST_DIR"));
    let mut raw = Vec::new();
    flate2::read::GzDecoder::new(std::fs::File::open(path).unwrap())
        .read_to_end(&mut raw)
        .unwrap();
    let names = |charset: Option<Charset>| {
        let vol: Volume = Arc::new(BlobVolume::new(Blob::from_vec(raw.clone()).reader()).unwrap());
        let listing = baler_format_fat::open_with(vol, charset).unwrap();
        let mut n: Vec<String> = listing.members.iter().map(|m| m.name.clone()).collect();
        n.sort();
        (n, listing.name_charset)
    };
    let want = ["ДОК.TXT", "ПАПКА", "ПАПКА/ФАЙЛ.TXT", "ПРИВЕТ.TXT"];
    // Guessed from the names themselves, and given.
    let (guessed, used) = names(None);
    assert_eq!(guessed, want);
    assert_eq!(
        used.map(Charset::name),
        Charset::from_label("866").map(Charset::name)
    );
    assert_eq!(names(Charset::from_label("cp866")).0, want);
    // Another code page reads the same bytes differently.
    let (latin, used) = names(Some(Charset::CP437));
    assert_eq!(used, Some(Charset::CP437));
    assert_ne!(latin, want);
}
