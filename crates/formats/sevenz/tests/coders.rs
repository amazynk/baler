//! Every 7z coder baler reads, checked against what independent tools extract
//! (see `data/NOTICE` and `data/expected.tsv`).

use std::{
    collections::BTreeMap,
    num::NonZeroUsize,
    path::{Path, PathBuf},
};

use baler_core::{EntryKind, IndexedArchive, Result, io::Blob};
use baler_format_sevenz::SevenZIndex;

fn data(name: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/data")
        .join(name)
}

type Seen = BTreeMap<String, (u64, u32)>;

/// Path to (size, CRC-32) of every file, decoding each block once.
fn read_all(bytes: Vec<u8>) -> Result<Seen> {
    let blob = Blob::from_vec(bytes);
    let index = SevenZIndex::open(blob.reader(), None, NonZeroUsize::new(2).unwrap())?;
    let mut cursor = index.cursor()?;
    let mut seen = Seen::new();
    for run in index.runs().unwrap() {
        cursor.visit_run(run, &mut |entry, data| {
            let mut bytes = Vec::new();
            data.read_to_end(&mut bytes)?;
            if entry.kind == EntryKind::File {
                seen.insert(
                    entry.path.as_str().to_owned(),
                    (bytes.len() as u64, crc32fast::hash(&bytes)),
                );
            }
            Ok(())
        })?;
    }
    Ok(seen)
}

fn expected() -> BTreeMap<String, Seen> {
    let tsv = std::fs::read_to_string(data("expected.tsv")).unwrap();
    let mut out = BTreeMap::<String, Seen>::new();
    for line in tsv.lines().filter(|l| !l.is_empty()) {
        let f: Vec<&str> = line.split('\t').collect();
        let [archive, path, size, crc] = f[..] else {
            panic!("bad line {line:?}");
        };
        out.entry(archive.to_owned()).or_default().insert(
            path.to_owned(),
            (size.parse().unwrap(), u32::from_str_radix(crc, 16).unwrap()),
        );
    }
    out
}

#[test]
fn every_coder_matches_independent_extractors() {
    let expected = expected();
    assert!(expected.len() >= 20);
    for (archive, want) in &expected {
        let bytes = std::fs::read(data(archive)).unwrap();
        let got = read_all(bytes).unwrap_or_else(|e| panic!("{archive}: {e}"));
        assert_eq!(&got, want, "{archive}");
    }
}

/// Damaged packed data in the newly supported coders errors (CRC or format), never panics.
#[test]
fn damaged_streams_fail_cleanly() {
    for archive in [
        "deflate64.7z",
        "7zip_zstd.7z",
        "swap2.7z",
        "swap4.7z",
        "bcj2.7z",
        "ppmd.7z",
    ] {
        let clean = std::fs::read(data(archive)).unwrap();
        // Packed streams start right after the 32-byte signature header.
        for at in [40, 64, 200, 1000, 3000] {
            if at >= clean.len() / 2 {
                continue;
            }
            let mut bytes = clean.clone();
            bytes[at] ^= 0x55;
            assert!(read_all(bytes).is_err(), "{archive}: byte {at} flipped");
        }
    }
}
