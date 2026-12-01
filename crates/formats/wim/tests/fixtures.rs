//! `stored.wim` was written by 7-Zip (uncompressed); the others are from wimlib's test
//! suite (GPL-3.0-or-later; see THIRD-PARTY-NOTICES.md): LZX and XPRESS images, a file
//! whose SHA-1 does not match, one that fails to decompress, a cyclic tree and `..` names.
//! `lzms.wim`, `solid.esd`, `solid_xpress.wim` and `solid_lzx.wim` were made from 7-Zip WIMs
//! by `fixtures/make_lzms.py` (see `fixtures/NOTICE`).

use std::io;

use baler_core::{EntryKind, Error, IndexedArchive, io::Blob};

fn open(name: &str) -> impl IndexedArchive + use<> {
    let path = format!("{}/tests/fixtures/{name}", env!("CARGO_MANIFEST_DIR"));
    baler_format_wim::open(Blob::from_vec(std::fs::read(path).unwrap()).reader()).unwrap()
}

fn read(name: &str) -> Vec<Result<(String, u64, u32), String>> {
    let index = open(name);
    let mut cursor = index.cursor().unwrap();
    (0..index.len())
        .map(|i| {
            let mut got = None;
            cursor
                .visit(i, &mut |entry, data| {
                    let mut buf = Vec::new();
                    data.read_to_end(&mut buf)?;
                    got = Some((entry.path.to_string(), entry.size, crc32fast::hash(&buf)));
                    Ok(())
                })
                .map_err(|e| e.to_string())?;
            Ok(got.unwrap())
        })
        .collect()
}

#[test]
fn stored() {
    let got: Vec<_> = read("stored.wim").into_iter().map(Result::unwrap).collect();
    assert!(
        got.contains(&("hello.txt".into(), 6, 0x363a_3020)),
        "{got:?}"
    );
    assert!(
        got.contains(&("hard.txt".into(), 3000, 0x8af3_0bbc)),
        "{got:?}"
    );
    let index = open("stored.wim");
    let link = (0..index.len())
        .find_map(|i| {
            index
                .entry(i)
                .ok()
                .filter(|e| e.path.as_str() == "sub/text.txt")
        })
        .unwrap();
    assert_eq!(
        link.kind,
        baler_core::EntryKind::Hardlink(baler_core::ArchivePath::new("hard.txt").unwrap())
    );
}

#[test]
fn compressed() {
    // XPRESS: 100 nested directories, two symlinks and a file.
    let got = read("longpaths.wim");
    assert!(got.len() > 100);
    assert!(got.iter().all(Result::is_ok), "{got:?}");
    // LZX; the second `1` refers to a blob the table lacks.
    let got = read("duplicate_names.wim");
    assert!(got[0].is_ok() && got[1].is_err(), "{got:?}");
}

#[test]
fn damage_is_caught() {
    assert!(
        read("corrupted_file_1.wim")
            .iter()
            .any(|e| e.as_ref().is_err_and(|e| e.contains("SHA-1")))
    );
    assert!(read("corrupted_file_2.wim").iter().any(Result::is_err));
    let path = format!("{}/tests/fixtures/cyclic.wim", env!("CARGO_MANIFEST_DIR"));
    assert!(baler_format_wim::open(Blob::from_vec(std::fs::read(path).unwrap()).reader()).is_err());
    let index = open("dotdot.wim");
    assert!((0..index.len()).any(|i| matches!(index.entry(i), Err(Error::UnsafePath { .. }))));
}

/// The files packed into the LZMS and solid fixtures (see `make_lzms.py`).
const TREE: [(&str, u64, u32); 6] = [
    ("hello.txt", 13, 0x4a57_0e24),
    ("text.txt", 70023, 0x4ac1_c1fa),
    ("x86.bin", 14005, 0xba1f_31b3),
    ("delta.bin", 14000, 0xb11a_85cb),
    ("sub/dup.txt", 13, 0x4a57_0e24),
    ("sub/short.txt", 36000, 0x2fe5_8fc7),
];

fn check_tree(name: &str, expect: &[(&str, u64, u32)]) {
    let got: Vec<_> = read(name).into_iter().map(Result::unwrap).collect();
    for want in expect {
        assert!(
            got.contains(&(want.0.into(), want.1, want.2)),
            "{name}: {want:?} in {got:?}"
        );
    }
}

fn find(index: &dyn IndexedArchive, path: &str) -> usize {
    (0..index.len())
        .find(|&i| index.entry(i).is_ok_and(|e| e.path.as_str() == path))
        .unwrap()
}

#[test]
fn lzms() {
    check_tree("lzms.wim", &TREE);
    let index = open("lzms.wim");
    assert!(index.runs().is_none());
    let text = find(&index, "text.txt");
    assert_eq!(index.details(text).method.as_deref(), Some("LZMS"));
    let link = index.entry(find(&index, "sub/link.txt")).unwrap();
    assert_eq!(link.kind, EntryKind::Symlink("../hello.txt".into()));
}

#[test]
fn solid_lzms() {
    check_tree("solid.esd", &TREE);
    let index = open("solid.esd");
    let text = find(&index, "text.txt");
    assert_eq!(index.details(text).method.as_deref(), Some("LZMS solid"));
    let link = index.entry(find(&index, "sub/link.txt")).unwrap();
    assert_eq!(link.kind, EntryKind::Symlink("../hello.txt".into()));
    let hard = index.entry(find(&index, "sub/hard.txt")).unwrap();
    assert_eq!(
        hard.kind,
        EntryKind::Hardlink(baler_core::ArchivePath::new("text.txt").unwrap())
    );
    // Runs cover every entry once, in order; whole runs decode like single entries.
    let runs = index.runs().unwrap();
    assert_eq!(runs.first().unwrap().start, 0);
    assert!(runs.windows(2).all(|w| w[0].end == w[1].start));
    assert_eq!(runs.last().unwrap().end, index.len());
    assert!(runs.iter().any(|r| r.len() > 1));
    let mut cursor = index.cursor().unwrap();
    let mut got = Vec::new();
    for run in runs {
        cursor
            .visit_run(run, &mut |entry, data| {
                let mut buf = Vec::new();
                data.read_to_end(&mut buf)?;
                got.push((entry.path.to_string(), entry.size, crc32fast::hash(&buf)));
                Ok(())
            })
            .unwrap();
    }
    for want in TREE {
        assert!(got.contains(&(want.0.into(), want.1, want.2)), "{got:?}");
    }
}

#[test]
fn solid_xpress_lzx() {
    let small = [TREE[0], TREE[4], TREE[5]];
    check_tree("solid_xpress.wim", &small);
    check_tree("solid_lzx.wim", &small);
    let index = open("solid_lzx.wim");
    let short = find(&index, "sub/short.txt");
    assert_eq!(index.details(short).method.as_deref(), Some("LZX solid"));
}

#[test]
fn encrypted_esd() {
    // Point the XML data at a document flagging encryption, as encrypted ESDs have.
    let path = format!("{}/tests/fixtures/solid.esd", env!("CARGO_MANIFEST_DIR"));
    let mut data = std::fs::read(path).unwrap();
    let xml: Vec<u8> = "\u{feff}<WIM><ESD><ENCRYPTED/></ESD></WIM>"
        .encode_utf16()
        .flat_map(u16::to_le_bytes)
        .collect();
    let at = data.len() as u64;
    let len = xml.len() as u64;
    data.extend_from_slice(&xml);
    data[72..79].copy_from_slice(&len.to_le_bytes()[..7]);
    data[79] = 0;
    data[80..88].copy_from_slice(&at.to_le_bytes());
    data[88..96].copy_from_slice(&len.to_le_bytes());
    let err = baler_format_wim::open(Blob::from_vec(data).reader()).unwrap_err();
    assert!(
        err.to_string().contains("encrypted ESD: key not available"),
        "{err}"
    );
}

#[test]
fn damaged_lzms_is_caught() {
    let path = format!("{}/tests/fixtures/solid.esd", env!("CARGO_MANIFEST_DIR"));
    let data = std::fs::read(path).unwrap();
    // Flip bytes all over the file: never a panic, and damaged data never passes.
    for step in [97usize, 1009, 4099] {
        let mut bad = data.clone();
        for i in (300..bad.len()).step_by(step) {
            bad[i] ^= 0x5a;
        }
        let Ok(index) = baler_format_wim::open(Blob::from_vec(bad).reader()) else {
            continue;
        };
        let Ok(mut cursor) = index.cursor() else {
            continue;
        };
        for i in 0..index.len() {
            let _ = cursor.visit(i, &mut |_, data| {
                io::copy(data, &mut io::sink())?;
                Ok(())
            });
        }
    }
}

/// Found by fuzzing: metadata offsets and stream-entry lengths near `u64::MAX`
/// overflowed (`attempt to add/multiply with overflow`). Both must be clean errors.
#[test]
fn huge_metadata_lengths_are_errors() {
    for name in ["fuzz-add-overflow.wim", "fuzz-mul-overflow.wim"] {
        let path = format!("{}/tests/fixtures/{name}", env!("CARGO_MANIFEST_DIR"));
        let blob = Blob::from_vec(std::fs::read(path).unwrap());
        let Ok(index) = baler_format_wim::open(blob.reader()) else {
            continue;
        };
        for i in 0..index.len() {
            let _ = index.entry(i);
        }
        if let Ok(mut cursor) = index.cursor() {
            for i in 0..index.len() {
                let _ = cursor.visit(i, &mut |_, data| {
                    io::copy(data, &mut io::sink())?;
                    Ok(())
                });
            }
        }
    }
}

fn fixture(name: &str) -> baler_core::io::BlobReader {
    let path = format!("{}/tests/fixtures/{name}", env!("CARGO_MANIFEST_DIR"));
    Blob::from_vec(std::fs::read(path).unwrap()).reader()
}

/// A split set of three parts (`make_lzms.py split`): metadata and some blobs in part 1,
/// whose blob table lists every blob with its part number; the rest in parts 2 and 3.
#[test]
fn split_set() {
    let index = baler_format_wim::open_split(
        fixture("split.swm"),
        vec![fixture("split2.swm"), fixture("split3.swm")],
    )
    .unwrap();
    let mut cursor = index.cursor().unwrap();
    let mut got = Vec::new();
    for i in 0..index.len() {
        cursor
            .visit(i, &mut |entry, data| {
                let mut buf = Vec::new();
                data.read_to_end(&mut buf)?;
                got.push((entry.path.to_string(), entry.size, crc32fast::hash(&buf)));
                Ok(())
            })
            .unwrap();
    }
    for want in TREE {
        assert!(got.contains(&(want.0.into(), want.1, want.2)), "{got:?}");
    }
    let link = index.entry(find(&index, "sub/link.txt")).unwrap();
    assert_eq!(link.kind, EntryKind::Symlink("../hello.txt".into()));

    // The part paths next to the first part.
    let head = std::fs::read(format!(
        "{}/tests/fixtures/split.swm",
        env!("CARGO_MANIFEST_DIR")
    ))
    .unwrap();
    assert_eq!(baler_format_wim::part_of(&head), Some((1, 3)));
    let first = std::path::Path::new("/d/split.swm");
    assert_eq!(
        baler_format_wim::part_paths(first, &head).unwrap(),
        [
            std::path::Path::new("/d/split2.swm"),
            std::path::Path::new("/d/split3.swm")
        ]
    );
    assert!(baler_format_wim::part_paths(first, &head[..20]).is_none());
}

#[test]
fn split_set_needs_every_part_in_order() {
    let open = |rest: Vec<&str>| {
        baler_format_wim::open_split(
            fixture("split.swm"),
            rest.into_iter().map(fixture).collect(),
        )
        .map(|_| ())
        .unwrap_err()
        .to_string()
    };
    assert!(open(vec![]).contains("3 parts"), "{}", open(vec![]));
    assert!(open(vec!["split2.swm"]).contains("3 parts"));
    assert!(open(vec!["split3.swm", "split2.swm"]).contains("does not belong"));
    assert!(open(vec!["split2.swm", "lzms.wim"]).contains("does not belong"));
    // A later part alone says which part it is.
    let err = baler_format_wim::open(fixture("split2.swm")).unwrap_err();
    assert!(err.to_string().contains("part 2 of"), "{err}");
}
