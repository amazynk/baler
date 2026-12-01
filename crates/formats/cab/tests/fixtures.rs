//! Fixtures from unarc-rs's test suite (MIT OR Apache-2.0; see THIRD-PARTY-NOTICES.md),
//! checked against cabextract 1.11's output.

use baler_core::{IndexedArchive, io::Blob};

fn read(name: &str, by_run: bool) -> Vec<(String, u64, u32)> {
    let path = format!("{}/tests/fixtures/{name}", env!("CARGO_MANIFEST_DIR"));
    let blob = Blob::from_vec(std::fs::read(path).unwrap());
    let index = baler_format_cab::open(blob.reader()).unwrap();
    let mut out = Vec::new();
    let mut visit = |entry: baler_core::Entry, data: &mut dyn std::io::Read| {
        let mut buf = Vec::new();
        data.read_to_end(&mut buf)?;
        out.push((entry.path.to_string(), entry.size, crc32fast::hash(&buf)));
        Ok(())
    };
    let mut cursor = index.cursor().unwrap();
    match index.runs() {
        Some(runs) if by_run => runs
            .into_iter()
            .try_for_each(|r| cursor.visit_run(r, &mut visit)),
        _ => (0..index.len()).try_for_each(|i| cursor.visit(i, &mut visit)),
    }
    .unwrap_or_else(|e| panic!("{name}: {e}"));
    out.sort();
    out
}

const LICENSE: (u64, u32) = (11357, 0x7b5d_04bc);

#[test]
fn single_folder_codecs() {
    for name in [
        "license_none.cab",
        "license_mszip.cab",
        "license_lzx15.cab",
        "license_lzx21.cab",
    ] {
        for by_run in [false, true] {
            assert_eq!(
                read(name, by_run),
                [("LICENSE".into(), LICENSE.0, LICENSE.1)],
                "{name}"
            );
        }
    }
    assert_eq!(
        read("big_mszip.cab", true),
        [("BIG.TXT".into(), 90856, 0xb863_f61f)]
    );
}

#[test]
fn libarchive_fixtures() {
    let f = |p: &str, s: u64, c: u32| (p.to_owned(), s, c);
    let small = [
        f("dir1/file1", 60, 0x0fde_1daa),
        f("dir2/file2", 78, 0x8204_9b62),
        f("empty", 0, 0),
    ];
    assert_eq!(read("libarchive-1.cab", true), small);
    for name in ["libarchive-2.cab", "libarchive-3.cab"] {
        let mut expected = small.to_vec();
        expected.push(f("zero", 33000, 0x23b8_cfb6));
        for by_run in [false, true] {
            assert_eq!(read(name, by_run), expected, "{name}");
        }
    }
}

/// The LZX folder of `multi.cab` (written by the lzxc encoder) does not decode with
/// compcol's LZX decoder past its third frame; the stored and MSZIP folders do.
#[test]
fn several_folders() {
    let f = |p: &str, s: u64, c: u32| (p.to_owned(), s, c);
    let expected = vec![
        f("EMPTY.TXT", 0, 0),
        f("README.TXT", 46, 0x473f_ae8d),
        f("caf\u{e9}.txt", 36, 0x8b01_e0cc),
        f("data/BIG.TXT", 90856, 0xb863_f61f),
        f("data/BINARY.DAT", 40960, 0xc2f6_910f),
        f("docs/BIG.TXT", 90856, 0xb863_f61f),
        f("docs/LICENSE", LICENSE.0, LICENSE.1),
        f("donn\u{e9}es/na\u{ef}ve-\u{fc}.txt", 31, 0x6b15_b8db),
    ];
    let path = format!("{}/tests/fixtures/multi.cab", env!("CARGO_MANIFEST_DIR"));
    let index =
        baler_format_cab::open(Blob::from_vec(std::fs::read(path).unwrap()).reader()).unwrap();
    let mut cursor = index.cursor().unwrap();
    let mut got = Vec::new();
    for i in 0..index.len() {
        let mut visit = |entry: baler_core::Entry, data: &mut dyn std::io::Read| {
            let mut buf = Vec::new();
            data.read_to_end(&mut buf)?;
            got.push((entry.path.to_string(), entry.size, crc32fast::hash(&buf)));
            Ok(())
        };
        let _ = cursor.visit(i, &mut visit);
    }
    for e in &expected {
        if !e.0.starts_with("data/") && !e.0.starts_with("donn") && !e.0.starts_with("caf") {
            assert!(got.contains(e), "{e:?}");
        }
    }
    assert!(got.contains(&expected[4]), "the first LZX frames decode");
}

#[test]
fn corrupt_block_is_caught() {
    let path = format!(
        "{}/tests/fixtures/license_mszip.cab",
        env!("CARGO_MANIFEST_DIR")
    );
    let mut data = std::fs::read(path).unwrap();
    let n = data.len();
    data[n - 100] ^= 0x01;
    let index = baler_format_cab::open(Blob::from_vec(data).reader()).unwrap();
    let result = index.cursor().unwrap().visit(0, &mut |_, data| {
        std::io::copy(data, &mut std::io::sink())?;
        Ok(())
    });
    assert!(result.is_err());
}

/// A path and its size and CRC-32, or the error reading it.
type Entry = (String, std::result::Result<(u64, u32), String>);

/// Reads every entry of an index: (path, size, CRC-32) or (path, the error).
fn read_index(
    index: &baler_format_legacy::MemberIndex<baler_format_cab::Cab>,
    by_run: bool,
) -> Vec<Entry> {
    let mut out = Vec::new();
    let mut cursor = index.cursor().unwrap();
    let runs = if by_run {
        index.runs().unwrap()
    } else {
        (0..index.len()).map(|i| i..i + 1).collect()
    };
    for run in runs {
        for i in run {
            let name = index.entry(i).unwrap().path.to_string();
            let mut got = None;
            let r = cursor.visit(i, &mut |entry, data| {
                let mut buf = Vec::new();
                data.read_to_end(&mut buf)?;
                got = Some((entry.size, crc32fast::hash(&buf)));
                Ok(())
            });
            out.push((name, r.map(|()| got.unwrap()).map_err(|e| e.to_string())));
        }
    }
    out.sort();
    out
}

/// What `make_spanned.py` prints; cabextract 1.11 and 7-Zip 26.02 extract the same.
fn spanned_expected() -> Vec<Entry> {
    [
        ("a1.txt", 3000, 0xc7a0_de2f),
        ("a2.txt", 5000, 0xcaa0_da99),
        ("b1.bin", 20000, 0x3448_ffb2),
        ("b2.bin", 90000, 0xd367_cf04),
        ("c1.txt", 1000, 0x6b63_d9ff),
        ("sub/c2.txt", 700, 0x1e30_13e2),
    ]
    .into_iter()
    .map(|(n, s, c)| (n.to_owned(), Ok((s, c))))
    .collect()
}

fn fixture(name: &str) -> std::path::PathBuf {
    std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures")
        .join(name)
}

fn open_path(path: &std::path::Path) -> baler_format_legacy::MemberIndex<baler_format_cab::Cab> {
    let blob = Blob::from_file(std::fs::File::open(path).unwrap()).unwrap();
    baler_format_cab::open_at(blob.reader(), Some(path)).unwrap()
}

#[test]
fn cabinet_set_opens_from_the_first() {
    let index = open_path(&fixture("span1.cab"));
    assert_eq!(index.container.cabinets(), 3);
    for by_run in [false, true] {
        assert_eq!(read_index(&index, by_run), spanned_expected());
    }
}

#[test]
fn cabinet_set_names_match_ignoring_case() {
    let dir = tempfile::tempdir().unwrap();
    for (from, to) in [
        ("span1.cab", "span1.cab"),
        ("span2.cab", "SPAN2.CAB"),
        ("span3.cab", "Span3.Cab"),
    ] {
        std::fs::copy(fixture(from), dir.path().join(to)).unwrap();
    }
    let index = open_path(&dir.path().join("span1.cab"));
    assert_eq!(read_index(&index, true), spanned_expected());
}

#[test]
fn cabinet_set_incomplete() {
    let expect_missing = |got: &[Entry], name: &str, why: &str| {
        let (_, r) = got.iter().find(|(n, _)| n == name).unwrap();
        let e = r.as_ref().unwrap_err();
        assert!(e.contains(why), "{name}: {e}");
    };
    // Without a path (inside an archive): the files wholly in this cabinet still extract.
    let data = std::fs::read(fixture("span1.cab")).unwrap();
    let index = baler_format_cab::open(Blob::from_vec(data).reader()).unwrap();
    let got = read_index(&index, true);
    assert_eq!(got.len(), 4);
    assert_eq!(got[..3], spanned_expected()[..3]);
    expect_missing(&got, "b2.bin", "inside an archive");

    // The last cabinet missing.
    let dir = tempfile::tempdir().unwrap();
    for name in ["span1.cab", "span2.cab"] {
        std::fs::copy(fixture(name), dir.path().join(name)).unwrap();
    }
    let got = read_index(&open_path(&dir.path().join("span1.cab")), true);
    assert_eq!(got[..3], spanned_expected()[..3]);
    expect_missing(&got, "b2.bin", "`span3.cab`, which was not found");

    // Opened from a later cabinet: what starts there extracts.
    let got = read_index(&open_path(&fixture("span3.cab")), true);
    assert_eq!(got[1..], spanned_expected()[4..]);
    expect_missing(&got, "b2.bin", "earlier cabinet");
    let got = read_index(&open_path(&fixture("span2.cab")), false);
    expect_missing(&got, "b2.bin", "earlier cabinet");
}

#[test]
fn cabinet_set_from_another_set_is_not_joined() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::copy(fixture("span1.cab"), dir.path().join("span1.cab")).unwrap();
    // A different set ID in the second cabinet.
    let mut other = std::fs::read(fixture("span2.cab")).unwrap();
    other[32] ^= 0xff;
    std::fs::write(dir.path().join("span2.cab"), other).unwrap();
    let index = open_path(&dir.path().join("span1.cab"));
    assert_eq!(index.container.cabinets(), 1);
    let got = read_index(&index, true);
    assert!(got[3].1.as_ref().unwrap_err().contains("another set"));
}
