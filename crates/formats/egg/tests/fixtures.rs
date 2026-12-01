//! Real EGG archives (see `tests/fixtures/NOTICE`): each file must decode to its recorded
//! length and CRC-32, in one pass and read on its own, with the password where needed.

use std::{path::Path, sync::Arc};

use baler_core::{EntryKind, Error, IndexedArchive, io::Blob};
use baler_format_egg::Egg;
use baler_format_legacy::MemberIndex;

fn path(name: &str) -> std::path::PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures")
        .join(name)
}

fn open_path(p: &Path, password: Option<&str>) -> baler_core::Result<MemberIndex<Egg>> {
    let blob = Blob::from_vec(std::fs::read(p).unwrap());
    baler_format_egg::open_with(
        blob.reader(),
        password.map(|p| Arc::from(p.as_bytes())),
        None,
    )
}

fn open(name: &str, password: Option<&str>) -> MemberIndex<Egg> {
    open_path(&path(name), password).unwrap_or_else(|e| panic!("{name}: {e}"))
}

/// Files as (path, length, CRC-32), and directories.
type Listing = (Vec<(String, u64, u32)>, Vec<String>);

/// Every member, through the runs extraction uses and then one at a time; both must agree.
fn extract(index: &MemberIndex<Egg>) -> baler_core::Result<Listing> {
    let mut files = Vec::new();
    let mut dirs = Vec::new();
    let mut cursor = index.cursor()?;
    let runs = index
        .runs()
        .unwrap_or_else(|| (0..index.len()).map(|i| i..i + 1).collect());
    for run in runs {
        cursor.visit_run(run, &mut |entry, r| {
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
    let mut single = Vec::new();
    for i in 0..index.len() {
        cursor.visit(i, &mut |entry, r| {
            let mut data = Vec::new();
            r.read_to_end(&mut data)?;
            if entry.kind != EntryKind::Dir {
                single.push((
                    entry.path.to_string(),
                    data.len() as u64,
                    crc32fast::hash(&data),
                ));
            }
            Ok(())
        })?;
    }
    files.sort();
    single.sort();
    assert_eq!(files, single, "one pass and one at a time disagree");
    Ok((files, dirs))
}

const COMMON: &[(&str, u64, u32)] = &[
    ("empty.txt", 0, 0x0000_0000),
    ("precompressed.gz", 95, 0x6a94_d1bc),
    ("prog.sys", 2060, 0xb54c_cab2),
    ("random.bin", 4096, 0x1bb9_2dfc),
    ("text.txt", 3150, 0x7a55_3a9d),
];
const AB: &[(&str, u64, u32)] = &[("a.txt", 3150, 0x7a55_3a9d), ("b.bin", 512, 0x7735_137b)];

#[test]
fn samples_match_their_recorded_contents() {
    #[allow(clippy::type_complexity)] // a table
    let cases: &[(&str, Option<&str>, &[(&str, u64, u32)])] = &[
        ("azo_pe.egg", None, &[("hello.sys", 148_781, 0xb9a7_aa7c)]),
        (
            "bzip2_big.egg",
            None,
            &[("huge.txt", 8_100_000, 0xf471_0e9f)],
        ),
        ("deflate5.egg", None, COMMON),
        ("empty_noblock.egg", None, &[("empty.txt", 0, 0)]),
        ("enc_aes128.egg", Some("test1234"), AB),
        ("enc_aes256.egg", Some("test1234"), AB),
        (
            "enc_aes256_bzip2.egg",
            Some("test1234"),
            &[("text.txt", 9000, 0x1859_c604)],
        ),
        ("enc_zip20.egg", Some("test1234"), AB),
        (
            "enc_zip20_bzip2.egg",
            Some("test1234"),
            &[("text.txt", 9000, 0x1859_c604)],
        ),
        (
            "enc_lea_bzip2.egg",
            Some("test1234"),
            &[("text.txt", 3600, 0x2c19_aec0)],
        ),
        ("lzma5.egg", None, COMMON),
        ("mixed_store_deflate5.egg", None, COMMON),
        ("optimal5.egg", None, COMMON),
        ("store5.egg", None, COMMON),
    ];
    for &(name, password, want) in cases {
        let (files, _) = extract(&open(name, password)).unwrap_or_else(|e| panic!("{name}: {e}"));
        let want: Vec<_> = want.iter().map(|&(p, l, c)| (p.to_owned(), l, c)).collect();
        assert_eq!(files, want, "{name}");
    }
}

#[test]
fn azo_lea_posix_and_solid() {
    for (name, password, count) in [
        ("azo.egg", None, 1),
        ("lea128.egg", Some("test1234"), 10),
        ("posix.egg", None, 3),
        ("solid.egg", None, 5),
    ] {
        let (files, _) = extract(&open(name, password)).unwrap_or_else(|e| panic!("{name}: {e}"));
        assert_eq!(files.len(), count, "{name}: {files:?}");
    }
    // One stream for all files, cut by their sizes: the empty and one-byte files in the
    // middle sit on the boundaries.
    assert_eq!(
        extract(&open("solid.egg", None)).unwrap().0,
        [
            ("a".to_owned(), 1, 0xe8b7_be43),
            ("empty.txt".to_owned(), 0, 0),
            ("hello.txt".to_owned(), 45, 0xeb50_cc6a),
            ("lorem.txt".to_owned(), 2200, 0xcc0c_6d8d),
            ("random.bin".to_owned(), 4096, 0xb4c1_d904),
        ]
    );
}

#[test]
fn passwords() {
    for name in ["enc_zip20.egg", "enc_aes256.egg", "enc_lea_bzip2.egg"] {
        assert!(matches!(
            extract(&open(name, None)),
            Err(Error::PasswordRequired { .. })
        ));
        assert!(matches!(
            extract(&open(name, Some("wrong"))),
            Err(Error::WrongPassword { .. })
        ));
    }
}

#[test]
fn split_volumes_chain_by_id() {
    for name in ["split_store.vol1.egg", "split_store.vol3.egg"] {
        let volumes = baler_format_egg::volume_paths(&path(name)).unwrap();
        assert_eq!(
            volumes,
            [
                "split_store.vol1.egg",
                "split_store.vol2.egg",
                "split_store.vol3.egg"
            ]
            .map(path),
            "{name}"
        );
    }
    assert!(baler_format_egg::volume_paths(&path("store5.egg")).is_none());
    let files = baler_format_egg::volume_paths(&path("split_store.vol2.egg"))
        .unwrap()
        .iter()
        .map(|p| std::fs::File::open(p).unwrap())
        .collect();
    let blob = baler_format_egg::join_volumes(files).unwrap();
    let (files, _) = extract(&baler_format_egg::open(blob.reader()).unwrap()).unwrap();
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

/// Every sample in a directory (`BALER_EGG_SAMPLES`, e.g. unegg's `tests/data`) opens and
/// decodes with the password `test1234`.
#[test]
#[ignore = "needs BALER_EGG_SAMPLES"]
fn external_samples() {
    let dir = std::env::var("BALER_EGG_SAMPLES").unwrap();
    for entry in std::fs::read_dir(dir).unwrap() {
        let p = entry.unwrap().path();
        let name = p.file_name().unwrap().to_string_lossy().into_owned();
        if !p.extension().is_some_and(|e| e.eq_ignore_ascii_case("egg")) || name.contains(".vol") {
            continue;
        }
        let r = open_path(&p, Some("test1234")).and_then(|i| extract(&i));
        println!("{name}: {:?}", r.as_ref().map(|l| l.0.len()));
        if !name.starts_with("oversized") {
            r.unwrap_or_else(|e| panic!("{name}: {e}"));
        }
    }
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
    let mut rng = Rng(0x2545_f491_4f6c_dd1d);
    for name in [
        "azo_pe.egg",
        "lzma5.egg",
        "enc_aes128.egg",
        "solid.egg",
        "optimal5.egg",
    ] {
        let raw = std::fs::read(path(name)).unwrap();
        for _ in 0..60 {
            let mut bad = raw.clone();
            for _ in 0..=(rng.next() % 6) {
                let at = (rng.next() % bad.len() as u64) as usize;
                bad[at] = rng.next() as u8;
            }
            let Ok(index) = baler_format_egg::open_with(
                Blob::from_vec(bad).reader(),
                Some(Arc::from(&b"test1234"[..])),
                None,
            ) else {
                continue;
            };
            let mut cursor = index.cursor().unwrap();
            for i in 0..index.len() {
                let _ = cursor.visit(i, &mut |_, r| {
                    std::io::copy(r, &mut std::io::sink())?;
                    Ok(())
                });
            }
        }
    }
}
