use std::{
    fs::{self, File},
    num::NonZeroUsize,
    path::Path,
    process::Command,
    sync::Arc,
};

use baler_core::{
    ArchivePath, ArchiveWriter, Data, Entry, EntryKind, IndexedArchive, Level, NoProgress,
    SourceEntry, io::Blob,
};

use crate::{SevenZIndex, SevenZOut};

fn text(len: usize, seed: u32) -> Vec<u8> {
    let words = ["baler ", "seven ", "zip ", "solid ", "block\n", "lzma2 "];
    let mut x = seed | 1;
    let mut out = Vec::with_capacity(len + 8);
    while out.len() < len {
        x ^= x << 13;
        x ^= x >> 17;
        x ^= x << 5;
        out.extend_from_slice(words[x as usize % words.len()].as_bytes());
    }
    out.truncate(len);
    out
}

fn sources() -> Vec<SourceEntry> {
    let mut v = vec![SourceEntry {
        entry: Entry::new(ArchivePath::new("d").unwrap(), EntryKind::Dir),
        data: Data::None,
    }];
    // Level 0 targets 3 MiB blocks: many small files span several, the big one gets its own.
    for (i, len) in [
        0, 1, 1000, 700_000, 900_000, 1_500_000, 4_000_000, 2_000_000,
    ]
    .into_iter()
    .enumerate()
    {
        let data = text(len, i as u32 + 7);
        let mut entry = Entry::file(ArchivePath::new(&format!("d/f{i}")).unwrap(), len as u64);
        entry.mode = Some(0o640);
        v.push(SourceEntry {
            entry,
            data: Data::Bytes(Arc::from(data)),
        });
    }
    v.push(SourceEntry {
        entry: Entry::new(
            ArchivePath::new("d/link").unwrap(),
            EntryKind::Symlink("f1".into()),
        ),
        data: Data::None,
    });
    v
}

fn write(path: &Path, entries: &[SourceEntry]) {
    let mut w: Box<dyn ArchiveWriter> = Box::new(
        SevenZOut::new(
            File::create(path).unwrap(),
            Level::Fastest,
            NonZeroUsize::new(4).unwrap(),
        )
        .unwrap(),
    );
    w.add_all(entries, &NoProgress).unwrap();
    w.finish().unwrap();
}

type Contents = Vec<(String, EntryKind, Vec<u8>, Option<u32>)>;

fn read_all(path: &Path) -> baler_core::Result<Contents> {
    read_all_with(path, None)
}

fn read_all_with(path: &Path, password: Option<&[u8]>) -> baler_core::Result<Contents> {
    let blob = Blob::from_file(File::open(path)?)?;
    let index = SevenZIndex::open(blob.reader(), password, NonZeroUsize::new(4).unwrap())?;
    let mut out = Vec::new();
    let mut cursor = index.cursor()?;
    for run in index.runs().unwrap() {
        cursor.visit_run(run, &mut |e, r| {
            let mut data = Vec::new();
            r.read_to_end(&mut data)?;
            out.push((e.path.as_str().to_owned(), e.kind, data, e.mode));
            Ok(())
        })?;
    }
    for i in 0..index.len() {
        let e = index.entry(i)?;
        let seen = out.iter().find(|o| o.0 == e.path.as_str()).unwrap();
        assert_eq!(seen.1, e.kind);
    }
    out.sort_by(|a, b| a.0.cmp(&b.0));
    Ok(out)
}

fn expected(entries: &[SourceEntry]) -> Contents {
    let mut want: Contents = entries
        .iter()
        .map(|s| {
            let data = match &s.data {
                Data::Bytes(b) => b.to_vec(),
                _ => Vec::new(),
            };
            let mode = s.entry.mode.or(match s.entry.kind {
                EntryKind::Dir | EntryKind::Symlink(_) => Some(0o644),
                _ => None,
            });
            (
                s.entry.path.as_str().to_owned(),
                s.entry.kind.clone(),
                data,
                mode,
            )
        })
        .collect();
    want.sort_by(|a, b| a.0.cmp(&b.0));
    want
}

#[test]
fn round_trips_with_several_blocks() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("a.7z");
    let entries = sources();
    write(&path, &entries);
    assert_eq!(read_all(&path).unwrap(), expected(&entries));

    let empty = dir.path().join("empty.7z");
    write(&empty, &[]);
    assert_eq!(read_all(&empty).unwrap(), Contents::new());
}

#[test]
fn corrupt_and_truncated_archives_error() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("a.7z");
    write(&path, &sources());
    let good = fs::read(&path).unwrap();
    let bad = dir.path().join("bad.7z");
    for cut in [10, 40, good.len() / 2, good.len() - 1] {
        fs::write(&bad, &good[..cut]).unwrap();
        assert!(read_all(&bad).is_err(), "cut {cut}");
    }
    for at in [40, good.len() / 3, good.len() / 2, good.len() - 30] {
        let mut b = good.clone();
        b[at] ^= 0x55;
        fs::write(&bad, &b).unwrap();
        assert!(read_all(&bad).is_err(), "flip {at}");
    }
}

#[test]
fn damage_without_encryption_is_corruption_even_with_a_password() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("a.7z");
    write(&path, &sources());
    let good = fs::read(&path).unwrap();
    let bad = dir.path().join("bad.7z");
    // Data blocks, the LZMA-compressed header near the end and a truncation.
    let mut damaged: Vec<Vec<u8>> = [good.len() / 3, good.len() / 2, good.len() - 30]
        .into_iter()
        .map(|at| {
            let mut b = good.clone();
            b[at] ^= 0x55;
            b
        })
        .collect();
    damaged.push(good[..good.len() / 2].to_vec());
    for (i, b) in damaged.iter().enumerate() {
        fs::write(&bad, b).unwrap();
        let err = read_all_with(&bad, Some(b"pw")).unwrap_err();
        assert!(!err.is_password(), "case {i}: {err}");
    }
    // An encrypted archive still blames the password.
    let enc = dir.path().join("enc.7z");
    let mut w: Box<dyn ArchiveWriter> = Box::new(
        SevenZOut::with_password(
            File::create(&enc).unwrap(),
            Level::Fastest,
            NonZeroUsize::new(2).unwrap(),
            Some(b"right"),
        )
        .unwrap(),
    );
    w.add_all(&sources(), &NoProgress).unwrap();
    w.finish().unwrap();
    assert!(
        read_all_with(&enc, Some(b"wrong"))
            .unwrap_err()
            .is_password()
    );
}

#[test]
fn plain_header_with_encrypted_data() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("a.7z");
    let mut out = SevenZOut::with_password(
        File::create(&path).unwrap(),
        Level::Fastest,
        NonZeroUsize::new(2).unwrap(),
        Some(b"pw"),
    )
    .unwrap();
    out.set_header_encrypted(false);
    let mut w: Box<dyn ArchiveWriter> = Box::new(out);
    w.add_all(&sources(), &NoProgress).unwrap();
    w.finish().unwrap();
    // Names list without the password; data needs it.
    let blob = Blob::from_file(File::open(&path).unwrap()).unwrap();
    let index = SevenZIndex::open(blob.reader(), None, NonZeroUsize::new(2).unwrap()).unwrap();
    assert!(!index.header_encrypted());
    assert!(index.is_encrypted());
    assert!(read_all(&path).unwrap_err().is_password());
    assert_eq!(
        read_all_with(&path, Some(b"pw")).unwrap(),
        expected(&sources())
    );
    let mut enc = SevenZOut::with_password(
        File::create(dir.path().join("b.7z")).unwrap(),
        Level::Fastest,
        NonZeroUsize::new(2).unwrap(),
        Some(b"pw"),
    )
    .unwrap();
    enc.set_header_encrypted(true);
    let mut w: Box<dyn ArchiveWriter> = Box::new(enc);
    w.add_all(&sources(), &NoProgress).unwrap();
    w.finish().unwrap();
    let blob = Blob::from_file(File::open(dir.path().join("b.7z")).unwrap()).unwrap();
    let index =
        SevenZIndex::open(blob.reader(), Some(b"pw"), NonZeroUsize::new(2).unwrap()).unwrap();
    assert!(index.header_encrypted());
}

#[test]
fn rejects_traversal_names() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("evil.7z");
    let mut w = sevenz_rust2::ArchiveWriter::create(&path).unwrap();
    w.push_archive_entry(
        sevenz_rust2::ArchiveEntry::new_file("../escape"),
        Some(&b"x"[..]),
    )
    .unwrap();
    w.finish().unwrap();
    assert!(matches!(
        read_all(&path),
        Err(baler_core::Error::UnsafePath { .. })
    ));
}

fn seven_zip() -> Option<&'static str> {
    ["7zz", "7z", "7za"].into_iter().find(|t| {
        Command::new(t)
            .arg("i")
            .stdout(std::process::Stdio::null())
            .status()
            .is_ok_and(|s| s.success())
    })
}

#[test]
fn interoperates_with_7zip() {
    let Some(tool) = seven_zip() else {
        eprintln!("7-Zip not installed; skipping");
        return;
    };
    let dir = tempfile::tempdir().unwrap();
    let ours = dir.path().join("ours.7z");
    let entries = sources();
    write(&ours, &entries);
    let out = dir.path().join("out");
    let st = Command::new(tool)
        .args(["x", "-y", "-bd"])
        .arg(format!("-o{}", out.display()))
        .arg(&ours)
        .stdout(std::process::Stdio::null())
        .status()
        .unwrap();
    assert!(st.success());
    for s in &entries {
        if let Data::Bytes(b) = &s.data {
            assert_eq!(fs::read(out.join(s.entry.path.as_str())).unwrap(), &b[..]);
        }
    }

    // 7-Zip's own output: solid, multi-threaded LZMA2, and with BCJ2 on an executable.
    let src = dir.path().join("src");
    fs::create_dir_all(src.join("sub")).unwrap();
    fs::write(src.join("sub/a.txt"), text(3_000_000, 3)).unwrap();
    fs::write(src.join("b.txt"), text(1000, 5)).unwrap();
    fs::write(src.join("empty"), b"").unwrap();
    fs::copy("/bin/ls", src.join("ls")).ok();
    for (name, args) in [
        ("solid.7z", &["-mx=5", "-mmt=4"][..]),
        ("nonsolid.7z", &["-mx=1", "-ms=off"][..]),
        (
            "bcj2.7z",
            &["-m0=BCJ2", "-m1=LZMA", "-m2=LZMA", "-mb0:1", "-mb0s1:2"][..],
        ),
        ("ppmd.7z", &["-m0=PPMd"][..]),
    ] {
        let theirs = dir.path().join(name);
        let st = Command::new(tool)
            .args(["a", "-bd"])
            .args(args)
            .arg(&theirs)
            .arg(src.join("."))
            .stdout(std::process::Stdio::null())
            .status()
            .unwrap();
        assert!(st.success(), "{name}");
        let got = read_all(&theirs).unwrap();
        let a = got.iter().find(|g| g.0 == "sub/a.txt").expect(name);
        assert_eq!(a.2, text(3_000_000, 3), "{name}");
        if let Ok(ls) = fs::read(src.join("ls")) {
            assert_eq!(got.iter().find(|g| g.0 == "ls").unwrap().2, ls, "{name}");
        }
    }

    // Encrypted contents and headers.
    let enc = dir.path().join("enc.7z");
    let st = Command::new(tool)
        .args(["a", "-bd", "-psecret", "-mhe=on"])
        .arg(&enc)
        .arg(src.join("b.txt"))
        .stdout(std::process::Stdio::null())
        .status()
        .unwrap();
    assert!(st.success());
    assert!(read_all(&enc).is_err());
    let blob = Blob::from_file(File::open(&enc).unwrap()).unwrap();
    let index = SevenZIndex::open(blob.reader(), Some(b"secret"), NonZeroUsize::MIN).unwrap();
    let mut data = Vec::new();
    index
        .cursor()
        .unwrap()
        .visit(0, &mut |_, r| Ok(r.read_to_end(&mut data).map(|_| ())?))
        .unwrap();
    assert_eq!(data, text(1000, 5));
    assert!(SevenZIndex::open(blob.reader(), Some(b"wrong"), NonZeroUsize::MIN).is_err());
}
