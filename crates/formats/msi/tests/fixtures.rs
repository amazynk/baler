//! Fixtures made with Wine's `msidb`/`cabarc` and a small compound-file writer; see
//! `tests/fixtures/NOTICE`. Contents were cross-checked against `7z x` (raw streams) and
//! the files the cabinets were made from.

use std::io::Read;

use baler_core::{EntryKind, Error, IndexedArchive, io::Blob};

fn open(name: &str) -> Box<dyn IndexedArchive> {
    let path = format!("{}/tests/fixtures/{name}", env!("CARGO_MANIFEST_DIR"));
    let bytes = std::fs::read(path).unwrap();
    assert!(baler_format_msi::sniff(&bytes));
    baler_format_msi::open(Blob::from_vec(bytes).reader()).unwrap()
}

/// (path, kind is dir, size, method)
fn listing(index: &dyn IndexedArchive) -> Vec<(String, bool, u64, Option<String>)> {
    (0..index.len())
        .map(|i| {
            let e = index.entry(i).unwrap();
            let d = index.details(i);
            (
                e.path.to_string(),
                e.kind == EntryKind::Dir,
                e.size,
                d.method.map(std::borrow::Cow::into_owned),
            )
        })
        .collect()
}

/// Every extractable file's (path, size, CRC-32), plus the paths that failed and why.
fn extract(index: &dyn IndexedArchive, by_run: bool) -> (Vec<(String, u64, u32)>, Vec<String>) {
    let mut out = Vec::new();
    let mut failed = Vec::new();
    let mut cursor = index.cursor().unwrap();
    let mut visit = |entry: baler_core::Entry, data: &mut dyn Read| {
        let mut buf = Vec::new();
        data.read_to_end(&mut buf)?;
        if entry.kind == EntryKind::File {
            out.push((entry.path.to_string(), entry.size, crc32fast::hash(&buf)));
        }
        Ok(())
    };
    let runs = if by_run {
        index.runs().unwrap()
    } else {
        (0..index.len()).map(|i| i..i + 1).collect()
    };
    for run in runs {
        let r = if run.len() == 1 {
            cursor.visit(run.start, &mut visit)
        } else {
            cursor.visit_run(run.clone(), &mut visit)
        };
        if let Err(e) = r {
            let kind = match e {
                Error::Unsupported(_) => "unsupported",
                _ => "other",
            };
            failed.push(format!("{} {kind}", index.entry(run.start).unwrap().path));
        }
    }
    out.sort();
    (out, failed)
}

const APP: &str = "ProgramFilesFolder/My App/app.exe";

#[test]
fn msi_tree() {
    let index = open("test.msi");
    let list = listing(&*index);
    let dirs: Vec<&str> = list.iter().filter(|e| e.1).map(|e| e.0.as_str()).collect();
    assert_eq!(
        dirs,
        [
            "ProgramFilesFolder",
            "ProgramFilesFolder/My App",
            "ProgramFilesFolder/My App/Empty",
            "ProgramFilesFolder/My App/docs",
            "[streams]",
        ]
    );
    let file = |p: &str| list.iter().find(|e| e.0 == p).unwrap().clone();
    assert_eq!(file(APP).2, 60526);
    assert_eq!(file(APP).3.as_deref(), Some("MSZIP"));
    assert_eq!(
        file("ProgramFilesFolder/My App/docs/License.txt")
            .3
            .as_deref(),
        Some("LZX:21")
    );
    assert_eq!(
        file("ProgramFilesFolder/My App/notes.md").3.as_deref(),
        Some("Stored")
    );
    assert_eq!(file("[streams]/Binary.logo").3.as_deref(), Some("Stored"));
    // Table streams stay hidden.
    assert!(!list.iter().any(|e| e.0.contains('!')));
    // Each cabinet folder is one run.
    let runs = index.runs().unwrap();
    assert!(runs.iter().any(|r| r.len() == 3));
}

#[test]
fn msi_extract() {
    let index = open("test.msi");
    for by_run in [false, true] {
        let (files, failed) = extract(&*index, by_run);
        let f = |p: &str, s: u64, c: u32| (p.to_owned(), s, c);
        let expected = [
            f("ProgramFilesFolder/My App/app.exe", 60526, 0x2b69_ad33),
            f(
                "ProgramFilesFolder/My App/docs/License.txt",
                11357,
                0x7b5d_04bc,
            ),
            f(
                "ProgramFilesFolder/My App/docs/Read Me.txt",
                27,
                0x5f19_1f7e,
            ),
            f("ProgramFilesFolder/My App/docs/empty.dat", 0, 0),
            f("ProgramFilesFolder/My App/notes.md", 10240, 0xbbce_3b9d),
            f("[streams]/Binary.logo", 17, 0xb6d9_463d),
            f("[streams]/data.cab", 6791, 0x9ca1_36fb),
            f("[streams]/license.cab", 4404, 0x0c12_fb66),
            f("[streams]/plain.cab", 10317, 0xeaae_d369),
        ];
        assert_eq!(files, expected, "by_run {by_run}");
        // ext.cab is not beside the package (opened from memory): see msi_external_cabinet.
        assert_eq!(failed, ["ProgramFilesFolder/My App/ext.bin other"]);
    }
}

/// The generator's byte pattern (`mkcfb.py`).
fn pattern(n: usize, seed: u32) -> Vec<u8> {
    let mut x = seed;
    (0..n)
        .map(|_| {
            x = x.wrapping_mul(1_103_515_245).wrapping_add(12345) & 0x7fff_ffff;
            (x >> 16) as u8
        })
        .collect()
}

#[test]
fn raw_compound_files() {
    let f = |p: &str, data: &[u8]| (p.to_owned(), data.len() as u64, crc32fast::hash(data));
    for name in ["raw_v3.cfb", "raw_v4.cfb"] {
        let index = open(name);
        let list = listing(&*index);
        let dirs: Vec<&str> = list.iter().filter(|e| e.1).map(|e| e.0.as_str()).collect();
        assert_eq!(dirs, ["ObjectPool", "ObjectPool/_1234"], "{name}");
        let mtime = (0..index.len())
            .find(|&i| index.entry(i).unwrap().path.to_string() == "ObjectPool")
            .and_then(|i| index.entry(i).unwrap().mtime);
        assert!(mtime.is_some());
        for by_run in [false, true] {
            let (files, failed) = extract(&*index, by_run);
            assert_eq!(failed, Vec::<String>::new());
            let mut expected = vec![
                f("ObjectPool/_1234/CONTENTS", &pattern(5000, 4)),
                f("ObjectPool/_1234/[1]Ole", &pattern(20, 3)),
                f("WordDocument", &pattern(8000, 2)),
                f("[5]SummaryInformation", &pattern(300, 1)),
                f("big", &pattern(30000, 5)),
                f("empty", &[]),
            ];
            expected.sort();
            assert_eq!(files, expected, "{name}");
        }
    }
}

#[test]
fn hostile_inputs_do_not_panic() {
    for name in ["test.msi", "raw_v3.cfb", "raw_v4.cfb"] {
        let path = format!("{}/tests/fixtures/{name}", env!("CARGO_MANIFEST_DIR"));
        let bytes = std::fs::read(path).unwrap();
        let mut seed = 0x1234_5678u32;
        for round in 0..300 {
            let mut b = bytes.clone();
            if round % 10 == 0 {
                b.truncate(bytes.len() * (round % 7 + 1) / 8);
            }
            for _ in 0..8 {
                seed = seed.wrapping_mul(1_103_515_245).wrapping_add(12345);
                let at = (seed >> 8) as usize % b.len().max(1);
                if let Some(x) = b.get_mut(at) {
                    *x = (seed >> 3) as u8;
                }
            }
            if let Ok(index) = baler_format_msi::open(Blob::from_vec(b).reader()) {
                let _ = extract(&*index, round % 2 == 0);
            }
        }
    }
}

/// The reason a file failed to extract.
fn failure(index: &dyn IndexedArchive, path: &str) -> String {
    let i = (0..index.len())
        .find(|&i| index.entry(i).unwrap().path.to_string() == path)
        .unwrap();
    index
        .cursor()
        .unwrap()
        .visit(i, &mut |_, data| {
            std::io::copy(data, &mut std::io::sink())?;
            Ok(())
        })
        .unwrap_err()
        .to_string()
}

const EXT: &str = "ProgramFilesFolder/My App/ext.bin";

/// `ext.cab` (Media row 4, no `#`) beside the package: found ignoring case, extracted.
#[test]
fn msi_external_cabinet() {
    let fixtures = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures");
    let dir = tempfile::tempdir().unwrap();
    let msi = dir.path().join("test.msi");
    std::fs::copy(fixtures.join("test.msi"), &msi).unwrap();
    let open_at = |p: &std::path::Path| {
        let blob = Blob::from_file(std::fs::File::open(p).unwrap()).unwrap();
        baler_format_msi::open_at(blob.reader(), Some(p)).unwrap()
    };
    // Missing: listed, and says why.
    let index = open_at(&msi);
    assert!(
        failure(&*index, EXT).contains("`ext.cab`, which was not found beside the package"),
        "{}",
        failure(&*index, EXT)
    );
    // Inside an archive: no directory to look in.
    assert!(failure(&*open("test.msi"), EXT).contains("inside an archive"));

    std::fs::copy(fixtures.join("ext.cab"), dir.path().join("EXT.CAB")).unwrap();
    let index = open_at(&msi);
    let list = listing(&*index);
    let ext = list.iter().find(|e| e.0 == EXT).unwrap();
    assert_eq!((ext.2, ext.3.as_deref()), (5, Some("MSZIP")));
    for by_run in [false, true] {
        let (files, failed) = extract(&*index, by_run);
        assert!(failed.is_empty(), "{failed:?}");
        assert!(files.contains(&(EXT.to_owned(), 5, crc32fast::hash(b"EXT!\n"))));
        assert_eq!(files.len(), 10);
    }
}
