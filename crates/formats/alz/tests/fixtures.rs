//! Real ALZip archives (see `tests/fixtures/NOTICE`): each member must decode to its
//! recorded length and CRC-32, with the right password where one is needed.

use std::{path::Path, sync::Arc};

use baler_core::{EntryKind, Error, IndexedArchive, io::Blob};

fn path(name: &str) -> std::path::PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures")
        .join(name)
}

fn open(
    name: &str,
    password: Option<&str>,
) -> baler_format_legacy::MemberIndex<baler_format_alz::Alz> {
    let blob = Blob::from_vec(std::fs::read(path(name)).unwrap());
    baler_format_alz::open_with(
        blob.reader(),
        password.map(|p| Arc::from(p.as_bytes())),
        None,
    )
    .unwrap()
}

/// Files as (path, length, CRC-32), and directories.
type Listing = (Vec<(String, u64, u32)>, Vec<String>);

/// Every file: (path, length, CRC-32); directories by path.
fn extract(
    index: &baler_format_legacy::MemberIndex<baler_format_alz::Alz>,
) -> baler_core::Result<Listing> {
    let mut files = Vec::new();
    let mut dirs = Vec::new();
    let mut cursor = index.cursor()?;
    for i in 0..index.len() {
        cursor.visit(i, &mut |entry, r| {
            let mut data = Vec::new();
            r.read_to_end(&mut data)?;
            match entry.kind {
                EntryKind::Dir => dirs.push(entry.path.to_string()),
                _ => files.push((
                    entry.path.to_string(),
                    data.len() as u64,
                    crc32fast::hash(&data),
                )),
            }
            Ok(())
        })?;
    }
    files.sort();
    Ok((files, dirs))
}

const COMMON: &[(&str, u64, u32)] = &[
    ("empty.txt", 0, 0x0000_0000),
    ("precompressed.gz", 95, 0x6a94_d1bc),
    ("prog.sys", 2060, 0xb54c_cab2),
    ("random.bin", 4096, 0x1bb9_2dfc),
    ("text.txt", 3150, 0x7a55_3a9d),
];

#[test]
fn samples_match_their_recorded_contents() {
    #[allow(clippy::type_complexity)] // a table
    let cases: &[(&str, Option<&str>, &[(&str, u64, u32)])] = &[
        ("bzip2_dlz.alz", None, &[("text.txt", 3600, 0x2c19_aec0)]),
        (
            "bzip2.alz",
            None,
            &[("a.txt", 2340, 0xcf5a_f352), ("b.txt", 2160, 0x7b62_17fe)],
        ),
        ("deflate_empty.alz", None, COMMON),
        ("store_empty.alz", None, COMMON),
        ("deflate_pure.alz", None, &[("text.txt", 9000, 0x1859_c604)]),
        (
            "enc_deflate.alz",
            Some("test1234"),
            &[("a.txt", 3150, 0x7a55_3a9d), ("b.bin", 512, 0x7735_137b)],
        ),
        (
            "enc_store.alz",
            Some("test1234"),
            &[("text.txt", 3600, 0x2c19_aec0)],
        ),
        ("store_old.alz", None, &[("text.txt", 3600, 0x2c19_aec0)]),
    ];
    for &(name, password, want) in cases {
        let (files, _) = extract(&open(name, password)).unwrap_or_else(|e| panic!("{name}: {e}"));
        let want: Vec<_> = want.iter().map(|&(p, l, c)| (p.to_owned(), l, c)).collect();
        assert_eq!(files, want, "{name}");
    }
}

#[test]
fn deflate_levels_and_encryption_decode() {
    for (name, password) in [
        ("normal.alz", None),
        ("low.alz", None),
        ("zip20.alz", Some("test1234")),
    ] {
        let index = open(name, password);
        assert_eq!(index.len(), 10, "{name}");
        let (files, _) = extract(&index).unwrap_or_else(|e| panic!("{name}: {e}"));
        assert_eq!(files.len(), 10, "{name}");
    }
}

#[test]
fn passwords() {
    let index = open("zip20.alz", None);
    assert!(matches!(
        extract(&index),
        Err(Error::PasswordRequired { .. })
    ));
    let index = open("zip20.alz", Some("wrong"));
    assert!(extract(&index).is_err());
}

#[test]
fn directory_tree() {
    let (files, dirs) = extract(&open("dir_tree.alz", None)).unwrap();
    for (p, l, c) in [
        ("work/tree/top.txt", 10, 0xfb2e_a7cf),
        ("work/tree/sub/one.txt", 8, 0xd874_ffc9),
        ("work/tree/sub/deeper/two.txt", 8, 0xf359_ac0a),
        ("work/tree/sub/deeper/deepest/three.txt", 16, 0x75ec_5dfb),
    ] {
        assert!(files.contains(&(p.to_owned(), l, c)), "{p}: {files:?}");
    }
    assert!(
        dirs.iter().any(|d| d == "work/tree/empty_folder"),
        "{dirs:?}"
    );
}

#[test]
fn split_volumes_join() {
    for name in ["split_store.alz", "split_store.a00", "split_store.a01"] {
        let volumes = baler_format_alz::volume_paths(&path(name)).unwrap();
        assert_eq!(volumes.len(), 3, "{name}");
        assert_eq!(volumes[0], path("split_store.alz"));
    }
    assert!(baler_format_alz::volume_paths(&path("normal.alz")).is_none());
    let files = baler_format_alz::volume_paths(&path("split_store.alz"))
        .unwrap()
        .iter()
        .map(|p| std::fs::File::open(p).unwrap())
        .collect();
    let blob = baler_format_alz::join_volumes(files).unwrap();
    let index = baler_format_alz::open(blob.reader()).unwrap();
    let (files, _) = extract(&index).unwrap();
    assert_eq!(
        files,
        [
            ("part0.bin".to_owned(), 40000, 0xcee0_afee),
            ("part1.bin".to_owned(), 40000, 0x00bd_73ad),
            ("part2.bin".to_owned(), 40000, 0x18b8_48e0),
            ("part3.bin".to_owned(), 40000, 0xd033_3732),
        ]
    );
}

/// A tiny deterministic generator for the damage below.
struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }
}

#[test]
fn damaged_archives_fail_cleanly() {
    let mut rng = Rng(0x7f4a_7c15_9e37_79b9);
    for name in ["bzip2.alz", "normal.alz", "enc_deflate.alz", "dir_tree.alz"] {
        let raw = std::fs::read(path(name)).unwrap();
        for _ in 0..80 {
            let mut bad = raw.clone();
            for _ in 0..=(rng.next() % 6) {
                let at = (rng.next() % bad.len() as u64) as usize;
                bad[at] = rng.next() as u8;
            }
            let Ok(index) = baler_format_alz::open_with(
                Blob::from_vec(bad).reader(),
                Some(Arc::from(&b"test1234"[..])),
                None,
            ) else {
                continue;
            };
            let _ = extract(&index);
        }
    }
}
