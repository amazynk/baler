//! cpio archives written by GNU cpio 2.15 (`-H newc|crc|odc|bin`, plus `binbe.cpio`, the
//! binary one with its header words byte-swapped), and RPMs built by rpmbuild with gzip,
//! xz and zstd payloads.

use baler_core::{EntryKind, StreamArchive};

fn read(name: &str) -> Vec<(String, EntryKind, u64, u32)> {
    let path = format!("{}/tests/fixtures/{name}", env!("CARGO_MANIFEST_DIR"));
    let data = std::fs::read(path).unwrap();
    let reader = Box::new(baler_format_cpio::CpioReader::new(std::io::Cursor::new(
        data,
    )));
    let mut out = Vec::new();
    reader
        .visit(&mut |entry, data| {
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
    out.sort_by(|a, b| a.0.cmp(&b.0));
    out
}

#[test]
fn formats() {
    let text = (3000, 0x8af3_0bbc);
    for name in [
        "newc.cpio",
        "crc.cpio",
        "odc.cpio",
        "bin.cpio",
        "binbe.cpio",
    ] {
        let got = read(name);
        let paths: Vec<&str> = got.iter().map(|e| e.0.as_str()).collect();
        assert_eq!(
            paths,
            [
                "empty",
                "hard.txt",
                "hello.txt",
                "link",
                "sub",
                "sub/text.txt"
            ],
            "{name}"
        );
        assert_eq!(
            got[2],
            ("hello.txt".into(), EntryKind::File, 6, 0x363a_3020),
            "{name}"
        );
        assert_eq!(
            got[3].1,
            EntryKind::Symlink("sub/text.txt".into()),
            "{name}"
        );
        assert_eq!(got[4].1, EntryKind::Dir, "{name}");
        assert_eq!((got[5].2, got[5].3), text, "{name}");
        if name.starts_with("newc") || name.starts_with("crc") {
            // Hard-link data travels with the last link.
            assert_eq!(
                got[1].1,
                EntryKind::Hardlink(baler_core::ArchivePath::new("sub/text.txt").unwrap())
            );
        } else {
            assert_eq!((got[1].2, got[1].3), text, "{name}");
        }
    }
}

#[test]
fn crc_checksum_is_verified() {
    let path = format!("{}/tests/fixtures/crc.cpio", env!("CARGO_MANIFEST_DIR"));
    let mut data = std::fs::read(path).unwrap();
    let at = data.windows(6).position(|w| w == b"hello\n").unwrap();
    data[at] = b'j';
    let reader = Box::new(baler_format_cpio::CpioReader::new(std::io::Cursor::new(
        data,
    )));
    assert!(
        reader
            .visit(&mut |_, d| {
                std::io::copy(d, &mut std::io::sink())?;
                Ok(())
            })
            .is_err()
    );
}

#[test]
fn rpm_payload() {
    for (name, magic) in [
        ("rpm-gzdio.rpm", &[0x1f, 0x8b][..]),
        ("rpm-xzdio.rpm", &[0xfd, b'7', b'z', b'X', b'Z'][..]),
        ("rpm-zstdio.rpm", &[0x28, 0xb5, 0x2f, 0xfd][..]),
    ] {
        let path = format!("{}/tests/fixtures/{name}", env!("CARGO_MANIFEST_DIR"));
        let data = std::fs::read(path).unwrap();
        let mut r = &data[..];
        let files = baler_format_cpio::rpm::read_headers(&mut r).unwrap();
        assert!(r.starts_with(magic), "{name}");
        let paths: Vec<&str> = files.iter().map(|f| f.path.as_str()).collect();
        assert_eq!(
            paths,
            [
                "/usr/share/balertest",
                "/usr/share/balertest/hello.txt",
                "/usr/share/balertest/link"
            ]
        );
    }
}
