//! Installers built with makensis 3.10 and 2.46 (see `fixtures/NOTICE`); expected names,
//! sizes and CRCs cross-checked against `7z l -slt` / `7z x` (7-Zip 26.02).

use baler_core::{IndexedArchive, io::Blob};
use baler_format_nsis::{find, open, sniff};

const README: &[u8] = b"Hello from the NSIS fixture.\nLine two.\n";
const NOTES: &[u8] = b"Some notes: one\nSome notes: two\nSome notes: three\nSome notes: four\n\
Some notes: five\nSome notes: six\nSome notes: seven\nSome notes: eight\nSome notes: nine\n\
Some notes: ten\n";
const DATA: &[u8] = b"Data in a subdirectory.\n";
const NAIVE: &[u8] = "Ünïcödé content\n".as_bytes();

fn fixture(name: &str) -> Vec<u8> {
    std::fs::read(format!(
        "{}/tests/fixtures/{name}",
        env!("CARGO_MANIFEST_DIR")
    ))
    .unwrap()
}

fn crc(data: &[u8]) -> u32 {
    crc32fast::hash(data)
}

/// (name, size, CRC-32, method)
type Want = (&'static str, u64, u32, &'static str);

fn text(name: &'static str, data: &[u8], method: &'static str) -> Want {
    (name, data.len() as u64, crc(data), method)
}

#[allow(clippy::single_range_in_vec_init)]
fn check(file: &str, offset: u64, version: &str, solid: bool, want: &[Want]) {
    let bytes = fixture(file);
    let blob = Blob::from_vec(bytes.clone());
    assert_eq!(find(&blob.reader()), Some(offset), "{file}");
    assert!(sniff(&bytes[offset as usize..]), "{file}");
    assert!(!sniff(&bytes), "{file}");
    let archive = open(blob.reader()).unwrap();
    assert_eq!(archive.container.version(), version, "{file}");
    assert_eq!(archive.len(), want.len(), "{file}");
    for (i, &(name, size, _, method)) in want.iter().enumerate() {
        let entry = archive.entry(i).unwrap();
        assert_eq!(entry.path.as_str(), name, "{file}");
        assert_eq!(entry.size, size, "{file} {name}");
        assert_eq!(
            archive.details(i).method.as_deref(),
            Some(method),
            "{file} {name}"
        );
    }
    // Each member on its own.
    let mut cursor = archive.cursor().unwrap();
    for (i, &(name, size, sum, _)) in want.iter().enumerate() {
        cursor
            .visit(i, &mut |entry, r| {
                let mut v = Vec::new();
                r.read_to_end(&mut v)?;
                assert_eq!(entry.path.as_str(), name);
                assert_eq!(v.len() as u64, size, "{file} {name}");
                assert_eq!(crc(&v), sum, "{file} {name}");
                Ok(())
            })
            .unwrap();
    }
    // Solid installers decode as one run.
    assert_eq!(archive.runs(), solid.then(|| vec![0..want.len()]), "{file}");
    if solid {
        let mut seen = Vec::new();
        cursor
            .visit_run(0..want.len(), &mut |entry, r| {
                let mut v = Vec::new();
                r.read_to_end(&mut v)?;
                seen.push((entry.path.as_str().to_owned(), crc(&v)));
                Ok(())
            })
            .unwrap();
        let expected: Vec<_> = want.iter().map(|w| (w.0.to_owned(), w.2)).collect();
        assert_eq!(seen, expected, "{file}");
    }
}

#[test]
fn nsis3_zlib() {
    check(
        "nsis3-zlib.exe",
        0x9200,
        "NSIS-3",
        false,
        &[
            text("readme.txt", README, "Copy"),
            text("notes.txt", NOTES, "Deflate"),
            text("sub/data.txt", DATA, "Copy"),
            ("uninstall.exe", 37980, 0xb0d7_f913, "Copy"),
        ],
    );
}

#[test]
fn nsis3_zlib_solid_unicode() {
    let m = "Deflate solid";
    check(
        "nsis3-zlib-solid-unicode.exe",
        0x9a00,
        "NSIS-3 Unicode",
        true,
        &[
            text("readme.txt", README, m),
            text("$PLUGINSDIR/notes-copy.txt", NOTES, m),
            text("notes.txt", NOTES, m),
            text("sub/data.txt", DATA, m),
            text("sub/naïve-ü.txt", NAIVE, m),
        ],
    );
}

#[test]
fn nsis3_bzip2() {
    check(
        "nsis3-bzip2.exe",
        0x8c00,
        "NSIS-3",
        false,
        &[
            text("readme.txt", README, "Copy"),
            text("notes.txt", NOTES, "BZip2"),
            text("sub/data.txt", DATA, "Copy"),
        ],
    );
}

#[test]
fn nsis3_lzma_solid_unicode() {
    let m = "LZMA solid";
    check(
        "nsis3-lzma-solid-unicode.exe",
        0x9200,
        "NSIS-3 Unicode",
        true,
        &[
            text("readme.txt", README, m),
            text("$PLUGINSDIR/notes-copy.txt", NOTES, m),
            text("notes.txt", NOTES, m),
            text("sub/data.txt", DATA, m),
            text("sub/naïve-ü.txt", NAIVE, m),
            ("uninstall.exe", 38011, 0xbad6_2494, m),
        ],
    );
}

#[test]
fn nsis3_lzma() {
    check(
        "nsis3-lzma.exe",
        0x8c00,
        "NSIS-3",
        false,
        &[
            text("readme.txt", README, "Copy"),
            text("notes.txt", NOTES, "LZMA"),
            text("sub/data.txt", DATA, "Copy"),
            ("random.bin", 2000, 0x7d2d_8d54, "Copy"),
        ],
    );
}

#[test]
fn nsis2_zlib() {
    check(
        "nsis2-zlib.exe",
        0x8400,
        "NSIS-2",
        false,
        &[
            text("readme.txt", README, "Copy"),
            text("notes.txt", NOTES, "Deflate"),
            text("sub/data.txt", DATA, "Copy"),
            // Holds stored deflate blocks in NSIS 2's dialect (no NLEN).
            ("mixed.bin", 50000, 0x4d78_9be6, "Deflate"),
            ("uninstall.exe", 34405, 0x75ea_27cb, "Copy"),
        ],
    );
}

#[test]
fn bare_data_file() {
    // The NSIS data without its exe stub, as 7-Zip names it: the uninstaller has no stub
    // to patch, so only its own data is listed.
    let bytes = fixture("nsis3-zlib.exe");
    let bare = bytes[0x9200..].to_vec();
    let blob = Blob::from_vec(bare);
    assert_eq!(find(&blob.reader()), Some(0));
    let archive = open(blob.reader()).unwrap();
    let names: Vec<_> = (0..archive.len())
        .map(|i| archive.entry(i).unwrap().path.as_str().to_owned())
        .collect();
    assert_eq!(
        names,
        [
            "readme.txt",
            "notes.txt",
            "sub/data.txt",
            "uninstall.exe.nsis"
        ]
    );
    let mut cursor = archive.cursor().unwrap();
    cursor
        .visit(3, &mut |_, r| {
            let mut v = Vec::new();
            r.read_to_end(&mut v)?;
            assert!(sniff(&v));
            Ok(())
        })
        .unwrap();
}

#[test]
fn not_nsis() {
    assert!(open(Blob::from_vec(b"MZ not an installer".to_vec()).reader()).is_err());
    assert!(open(Blob::from_vec(Vec::new()).reader()).is_err());
}

/// Damaged installers fail cleanly.
#[test]
fn damaged() {
    for file in [
        "nsis3-zlib.exe",
        "nsis3-zlib-solid-unicode.exe",
        "nsis3-bzip2.exe",
        "nsis3-lzma-solid-unicode.exe",
        "nsis3-lzma.exe",
        "nsis2-zlib.exe",
    ] {
        let bytes = fixture(file);
        let start = find(&Blob::from_vec(bytes.clone()).reader()).unwrap() as usize;
        let mut x = 0x1234_5678_9abc_def0u64;
        for round in 0..48 {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            let mut b = bytes.clone();
            if round % 4 == 0 {
                b.truncate(start + (x as usize) % (bytes.len() - start));
            } else {
                let at = start + (x as usize) % (bytes.len() - start).min(2048);
                b[at] ^= 1 << ((x >> 40) % 8);
            }
            let Ok(archive) = open(Blob::from_vec(b).reader()) else {
                continue;
            };
            let Ok(mut cursor) = archive.cursor() else {
                continue;
            };
            for i in 0..archive.len() {
                let _ = archive.entry(i);
                let _ = cursor.visit(i, &mut |_, r| {
                    std::io::copy(r, &mut std::io::sink())?;
                    Ok(())
                });
            }
        }
    }
}
