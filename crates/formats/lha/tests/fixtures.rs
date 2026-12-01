//! Archives from lhasa's test suite (ISC; see THIRD-PARTY-NOTICES.md), checked against
//! contents extracted by The Unarchiver where it supports the method.

use baler_core::{EntryKind, IndexedArchive, io::Blob};

fn list(name: &str) -> Vec<(String, EntryKind, u64, u32)> {
    let path = format!("{}/tests/fixtures/{name}", env!("CARGO_MANIFEST_DIR"));
    let blob = Blob::from_vec(std::fs::read(path).unwrap());
    let index = baler_format_lha::open(blob.reader()).unwrap();
    let mut cursor = index.cursor().unwrap();
    let mut out = Vec::new();
    for i in 0..index.len() {
        cursor
            .visit(i, &mut |entry, data| {
                let mut buf = Vec::new();
                data.read_to_end(&mut buf)?;
                assert_eq!(buf.len() as u64, entry.size);
                out.push((
                    entry.path.to_string(),
                    entry.kind,
                    entry.size,
                    crc32fast::hash(&buf),
                ));
                Ok(())
            })
            .unwrap_or_else(|e| panic!("{name}: entry {i}: {e}"));
    }
    out
}

const GPL2: (u64, u32) = (18092, 0x4e46_f4a1);
const GPL2_GZ: (u64, u32) = (6829, 0xe469_0583);

fn single(name: &str, path: &str, (size, crc): (u64, u32)) {
    let got = list(name);
    assert_eq!(
        got,
        [(path.to_owned(), EntryKind::File, size, crc)],
        "{name}"
    );
}

#[test]
fn static_huffman_levels() {
    single("explzh_723-h0_lh5.lzh", "gpl-2", GPL2);
    single("explzh_723-h1_lh6.lzh", "gpl-2", GPL2);
    single("explzh_723-h2_lh7.lzh", "gpl-2", GPL2);
    single("lha_os2_208-h3_lh5.lzh", "GPL-2", GPL2);
    single("lha_amiga_122-lh4.lzh", "gpl-2", GPL2);
    single("unlha32-h2_lhx.lzh", "GPL-2", GPL2);
    single("lhark04d-lh7.lzh", "GPL-2", GPL2);
}

#[test]
fn other_methods() {
    single("lha_amiga_122-lh1.lzh", "gpl-2", GPL2);
    single("lha_osk_201-h0_lh0.lzh", "gpl-2.gz", GPL2_GZ);
    single("larc333-lz4.lzs", "GPL-2.GZ", GPL2_GZ);
    single("larc333-lz5.lzs", "GPL-2", GPL2);
    single("unlha32-lh3.lzh", "LICENSE.MIT", (2853, 0x2cfe_6fc4));
    single("pmarc124-pm0.pma", "GPL-2.GZ", (6912, 0xe3cf_61d2));
    single("pmarc124-pm1.pma", "COPYING.TXT", (25284, 0xb7d0_e42c));
    single("pmarc2-pm2.pma", "GPL-2.", (18176, 0x8e20_93a7));
    let lzs = list("generated-lzs.lzs");
    assert_eq!(lzs.len(), 1);
}

#[test]
fn directories_and_links() {
    let got = list("explzh_723-h2_subdir.lzh");
    assert_eq!(got[0].0, "subdir");
    assert_eq!(got[0].1, EntryKind::Dir);
    assert_eq!(
        got[2],
        (
            "subdir/subdir2/hello.txt".into(),
            EntryKind::File,
            12,
            0xaf08_3b2d
        )
    );
    let got = list("lha_os2_208-h3_subdir.lzh");
    assert_eq!(got[2].0, "subdir/subdir2/HELLO.TXT");
    let got = list("lha_amiga_212-level0.lzh");
    assert_eq!(got[0].0, "subdir/subdir2/hello.txt");
    for name in [
        "lha_unix114i-h0_symlink.lzh",
        "lha_unix114i-h1_symlink.lzh",
        "lha_unix114i-h2_symlink.lzh",
    ] {
        let got = list(name);
        assert_eq!(got[0].0, "symlink", "{name}");
        assert_eq!(got[0].1, EntryKind::Symlink("target".into()), "{name}");
    }
}

#[test]
fn unsupported_and_unsafe() {
    let blob = Blob::from_vec(
        std::fs::read(format!(
            "{}/tests/fixtures/unlha32-lh2.lzh",
            env!("CARGO_MANIFEST_DIR")
        ))
        .unwrap(),
    );
    let index = baler_format_lha::open(blob.reader()).unwrap();
    assert_eq!(index.entry(0).unwrap().path.as_str(), "LICENSE.MIT");
    let blob = Blob::from_vec(
        std::fs::read(format!(
            "{}/tests/fixtures/regression-dotdot.lzh",
            env!("CARGO_MANIFEST_DIR")
        ))
        .unwrap(),
    );
    let index = baler_format_lha::open(blob.reader()).unwrap();
    assert!(
        (0..index.len())
            .any(|i| matches!(index.entry(i), Err(baler_core::Error::UnsafePath { .. })))
    );
}

#[test]
fn sniffs() {
    for f in std::fs::read_dir(format!("{}/tests/fixtures", env!("CARGO_MANIFEST_DIR"))).unwrap() {
        let path = f.unwrap().path();
        if path.file_name().is_some_and(|n| n == "NOTICE") {
            continue;
        }
        let data = std::fs::read(path).unwrap();
        assert!(baler_format_lha::sniff(&data[..data.len().min(512)]));
    }
}

/// Found by the size-field sweep: a member claiming ~4 GiB made the `-lh3-` decoder reserve
/// all of it up front (an abort under a memory limit). It must fail as corrupt data.
#[test]
fn huge_declared_size_is_not_preallocated() {
    let path = format!(
        "{}/tests/fixtures/unlha32-lh3.lzh",
        env!("CARGO_MANIFEST_DIR")
    );
    let mut data = std::fs::read(path).unwrap();
    data[11..15].copy_from_slice(&0xffff_fff0u32.to_le_bytes());
    let blob = Blob::from_vec(data);
    let Ok(index) = baler_format_lha::open(blob.reader()) else {
        return;
    };
    let mut cursor = index.cursor().unwrap();
    let failed = (0..index.len()).any(|i| {
        cursor
            .visit(i, &mut |_, data| {
                std::io::copy(data, &mut std::io::sink())?;
                Ok(())
            })
            .is_err()
    });
    assert!(failed);
}
