//! Fixtures from unarc-rs's test suite (MIT OR Apache-2.0; see THIRD-PARTY-NOTICES.md):
//! the project's 11357-byte LICENSE, compressed by ACE 1.0 (method 1) and ACE 2.0
//! (method 2, blocked).

use baler_core::{IndexedArchive, io::Blob};

fn read(name: &str) -> Vec<(String, u64, u32)> {
    let path = format!("{}/tests/fixtures/{name}", env!("CARGO_MANIFEST_DIR"));
    read_blob(name, &Blob::from_vec(std::fs::read(path).unwrap()))
}

fn read_blob(name: &str, blob: &Blob) -> Vec<(String, u64, u32)> {
    let index = baler_format_ace::open(blob.reader()).unwrap();
    let mut out = Vec::new();
    let mut visit = |entry: baler_core::Entry, data: &mut dyn std::io::Read| {
        let mut buf = Vec::new();
        data.read_to_end(&mut buf)?;
        out.push((entry.path.to_string(), entry.size, crc32fast::hash(&buf)));
        Ok(())
    };
    let mut cursor = index.cursor().unwrap();
    match index.runs() {
        Some(runs) => runs
            .into_iter()
            .try_for_each(|r| cursor.visit_run(r, &mut visit)),
        None => (0..index.len()).try_for_each(|i| cursor.visit(i, &mut visit)),
    }
    .unwrap_or_else(|e| panic!("{name}: {e}"));
    out
}

#[test]
fn ace1_and_ace2() {
    for name in ["license1.ace", "license2.ace"] {
        assert_eq!(
            read(name),
            [("LICENSE".into(), 11357, 0x7b5d_04bc)],
            "{name}"
        );
    }
}

/// Every ACE 2.0 mode in one member (EXE rel32/rel16, DELTA twice, SOUND 8/16/32A/32B,
/// PIC with one and three planes, LZ77 between them), then a solid member matching into
/// the first; made by `make_filters.py`, the CRC-32s are acefile's.
#[test]
fn ace2_filters() {
    assert_eq!(
        read("filters.ace"),
        [
            ("filters.bin".into(), 7672, 0xf859_8622),
            ("solid.txt".into(), 440, 0x3b01_66ca),
        ]
    );
    // One member at a time: the first decodes alone, the solid one needs the first.
    let path = format!("{}/tests/fixtures/filters.ace", env!("CARGO_MANIFEST_DIR"));
    let index =
        baler_format_ace::open(Blob::from_vec(std::fs::read(path).unwrap()).reader()).unwrap();
    let mut cursor = index.cursor().unwrap();
    let mut crc = 0;
    cursor
        .visit(0, &mut |_, data| {
            let mut buf = Vec::new();
            data.read_to_end(&mut buf)?;
            crc = crc32fast::hash(&buf);
            Ok(())
        })
        .unwrap();
    assert_eq!(crc, 0xf859_8622);
}

#[test]
fn corrupt_data_is_caught() {
    let path = format!("{}/tests/fixtures/license1.ace", env!("CARGO_MANIFEST_DIR"));
    let mut data = std::fs::read(path).unwrap();
    let n = data.len();
    data[n - 500] ^= 0x10;
    let index = baler_format_ace::open(Blob::from_vec(data).reader()).unwrap();
    let result = index.cursor().unwrap().visit(0, &mut |_, data| {
        std::io::copy(data, &mut std::io::sink())?;
        Ok(())
    });
    assert!(result.is_err());
}

/// Compares an archive outside the repository with a reference listing (`name`, size,
/// CRC-32 as hex, tab-separated), e.g. from acefile:
/// `BALER_ACE_SAMPLE=x.ace BALER_ACE_EXPECTED=x.tsv cargo test -p baler-format-ace -- --ignored`
#[test]
#[ignore = "needs BALER_ACE_SAMPLE and BALER_ACE_EXPECTED"]
fn external_sample_matches_reference() {
    let sample = std::env::var("BALER_ACE_SAMPLE").unwrap();
    let expected = std::fs::read_to_string(std::env::var("BALER_ACE_EXPECTED").unwrap()).unwrap();
    let blob = Blob::from_file(std::fs::File::open(&sample).unwrap()).unwrap();
    let index = baler_format_ace::open(blob.reader()).unwrap();
    let mut got = std::collections::HashMap::new();
    let mut cursor = index.cursor().unwrap();
    for run in index
        .runs()
        .unwrap_or_else(|| (0..index.len()).map(|i| i..i + 1).collect())
    {
        cursor
            .visit_run(run, &mut |entry, data| {
                let mut buf = Vec::new();
                data.read_to_end(&mut buf)?;
                got.insert(entry.path.to_string(), (buf.len(), crc32fast::hash(&buf)));
                Ok(())
            })
            .unwrap();
    }
    let mut n = 0;
    for line in expected.lines() {
        let f: Vec<&str> = line.split('\t').collect();
        let want = (
            f[1].parse().unwrap(),
            u32::from_str_radix(f[2], 16).unwrap(),
        );
        assert_eq!(got.get(f[0]), Some(&want), "{}", f[0]);
        n += 1;
    }
    eprintln!("{n} members match");
}

fn fixture(name: &str) -> std::path::PathBuf {
    std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures")
        .join(name)
}

/// `multi.ace`, `multi.c00`, `multi.c01` (made from `filters.ace` by `make_volumes.py`):
/// its first member is cut across all three volumes and the solid member after it is in
/// the last. Joined, the set reads as the single-volume archive does.
#[test]
fn multi_volume_set() {
    for name in ["multi.ace", "multi.c00", "multi.c01"] {
        let volumes = baler_format_ace::volume_paths(&fixture(name)).unwrap();
        assert_eq!(
            volumes,
            ["multi.ace", "multi.c00", "multi.c01"].map(fixture),
            "{name}"
        );
    }
    assert!(baler_format_ace::volume_paths(&fixture("filters.ace")).is_none());
    let files = baler_format_ace::volume_paths(&fixture("multi.ace"))
        .unwrap()
        .iter()
        .map(|p| std::fs::File::open(p).unwrap())
        .collect();
    let joined = Blob::from_files(files).unwrap();
    assert_eq!(read_blob("multi", &joined), read("filters.ace"));

    // The last volume alone: the member started earlier says so; nothing panics.
    let last = Blob::from_vec(std::fs::read(fixture("multi.c01")).unwrap());
    let index = baler_format_ace::open(last.reader()).unwrap();
    let mut cursor = index.cursor().unwrap();
    let err = cursor.visit(0, &mut |_, r| {
        std::io::copy(r, &mut std::io::sink())?;
        Ok(())
    });
    assert!(err.unwrap_err().to_string().contains("starts in a volume"));
}
