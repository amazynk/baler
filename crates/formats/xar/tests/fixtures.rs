//! Archives written by bsdtar 3.8 (`--format xar`, with gzip/zlib, bzip2, xz and no
//! compression) from a small tree with a symlink and a hard link.

use baler_core::{ArchivePath, EntryKind, IndexedArchive, io::Blob};

fn read(name: &str) -> Vec<(String, EntryKind, u64, u32)> {
    let path = format!("{}/tests/fixtures/{name}", env!("CARGO_MANIFEST_DIR"));
    let blob = Blob::from_vec(std::fs::read(path).unwrap());
    let index = baler_format_xar::open(blob.reader()).unwrap();
    let mut cursor = index.cursor().unwrap();
    let mut out = Vec::new();
    for i in 0..index.len() {
        cursor
            .visit(i, &mut |entry, data| {
                let mut buf = Vec::new();
                data.read_to_end(&mut buf)?;
                out.push((
                    entry.path.to_string(),
                    entry.kind,
                    entry.size,
                    crc32fast::hash(&buf),
                ));
                Ok(())
            })
            .unwrap_or_else(|e| panic!("{name}: {e}"));
    }
    out
}

#[test]
fn encodings() {
    for name in ["t.xar", "bz.xar", "xz.xar", "none.xar"] {
        let got = read(name);
        let paths: Vec<&str> = got.iter().map(|e| e.0.as_str()).collect();
        assert_eq!(
            paths,
            [
                "empty",
                "link",
                "hard.txt",
                "hello.txt",
                "sub",
                "sub/text.txt"
            ],
            "{name}"
        );
        assert_eq!(got[1].1, EntryKind::Symlink("sub/text.txt".into()));
        assert_eq!((got[2].2, got[2].3), (3000, 0x8af3_0bbc), "{name}");
        assert_eq!((got[3].2, got[3].3), (6, 0x363a_3020), "{name}");
        assert_eq!(got[4].1, EntryKind::Dir);
        assert_eq!(
            got[5].1,
            EntryKind::Hardlink(ArchivePath::new("hard.txt").unwrap())
        );
    }
}

/// An archive macOS's `xar` made (see NOTICE): names with characters outside Latin-1 are
/// stored as base64.
#[test]
fn base64_names() {
    let got = read("names.xar");
    let paths: Vec<&str> = got.iter().map(|e| e.0.as_str()).collect();
    assert_eq!(
        paths,
        [
            "in2",
            "in2/日本語 😀.txt",
            "in2/klasör ğ",
            "in2/klasör ğ/şiir ıİ.txt",
            "in2/plain.txt"
        ]
    );
    assert_eq!(got[3].2, 6, "dört and a line feed");
}

#[test]
fn checksums_are_verified() {
    let path = format!("{}/tests/fixtures/none.xar", env!("CARGO_MANIFEST_DIR"));
    let mut data = std::fs::read(path).unwrap();
    let at = data.windows(6).position(|w| w == b"hello\n").unwrap();
    data[at] = b'j';
    let index = baler_format_xar::open(Blob::from_vec(data).reader()).unwrap();
    let result = index.cursor().unwrap().visit(3, &mut |_, d| {
        std::io::copy(d, &mut std::io::sink())?;
        Ok(())
    });
    assert!(result.is_err());
}
