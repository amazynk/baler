use std::{
    collections::BTreeMap,
    fs::{self, File},
    io::Read,
    path::{Path, PathBuf},
    sync::Mutex,
};

use baler_core::{ArchiveReader, Entry, EntryKind, Error, Result, io::Blob};
use rayon::prelude::*;

fn data(rel: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/data")
        .join(rel)
}

fn open_bytes(bytes: Vec<u8>, password: Option<&str>) -> Result<ArchiveReader<'static>> {
    baler_format_rar::open(
        Blob::from_vec(bytes).reader(),
        password.map(str::as_bytes),
        || Ok(Vec::new()),
    )
}

fn open(path: &Path, password: Option<&str>) -> Result<ArchiveReader<'static>> {
    let blob = Blob::from_file(File::open(path)?)?;
    baler_format_rar::open(blob.reader(), password.map(str::as_bytes), || {
        baler_format_rar::volume_paths(path)
            .into_iter()
            .map(|p| Ok(Blob::from_file(File::open(p)?)?.reader()))
            .collect()
    })
}

/// path -> "size crc" for files, "-> target" for links, "dir" for directories.
type Seen = BTreeMap<String, String>;

fn describe(entry: &Entry, data: &mut dyn Read) -> Result<(String, String)> {
    let what = match &entry.kind {
        EntryKind::File => {
            let mut buf = Vec::new();
            data.read_to_end(&mut buf)
                .map_err(baler_core::error::from_io)?;
            assert_eq!(buf.len() as u64, entry.size, "{}", entry.path);
            format!("{} {:08x}", buf.len(), crc32fast::hash(&buf))
        }
        EntryKind::Symlink(t) => format!("-> {t}"),
        EntryKind::Dir => "dir".into(),
        other => format!("{other:?}"),
    };
    Ok((entry.path.to_string(), what))
}

fn read_all(reader: ArchiveReader<'_>) -> Result<Seen> {
    let seen = Mutex::new(Seen::new());
    let mut record = |e: Entry, r: &mut dyn Read| {
        let (k, v) = describe(&e, r)?;
        seen.lock().unwrap().insert(k, v);
        Ok(())
    };
    match reader {
        ArchiveReader::Stream(s) => s.visit(&mut record)?,
        ArchiveReader::Indexed(index) => {
            (0..index.len()).into_par_iter().try_for_each_init(
                || index.cursor(),
                |cursor, i| {
                    let cursor = cursor.as_mut().map_err(|e| Error::Invalid(e.to_string()))?;
                    cursor.visit(i, &mut |e, r| {
                        let (k, v) = describe(&e, r)?;
                        seen.lock().unwrap().insert(k, v);
                        Ok(())
                    })
                },
            )?;
        }
    }
    Ok(seen.into_inner().unwrap())
}

fn names(reader: ArchiveReader<'_>) -> Result<Vec<String>> {
    let mut out = Vec::new();
    match reader {
        ArchiveReader::Stream(s) => s.visit(&mut |e, _| {
            out.push(e.path.to_string());
            Ok(())
        })?,
        ArchiveReader::Indexed(index) => {
            for i in 0..index.len() {
                out.push(index.entry(i)?.path.to_string());
            }
        }
    }
    Ok(out)
}

/// Every archive `unrar` was run on, with what it extracted.
fn expected() -> BTreeMap<(String, String), Seen> {
    let mut all: BTreeMap<(String, String), Seen> = BTreeMap::new();
    for line in fs::read_to_string(data("expected.tsv")).unwrap().lines() {
        let f: Vec<&str> = line.split('\t').collect();
        let what = if f[3] == "link" {
            format!("-> {}", f[4])
        } else {
            format!("{} {}", f[3], f[4])
        };
        all.entry((f[0].into(), f[1].into()))
            .or_default()
            .insert(f[2].into(), what);
    }
    all
}

#[test]
fn every_version_matches_unrar() {
    for ((archive, password), want) in expected() {
        let password = (!password.is_empty()).then_some(password.as_str());
        let reader = open(&data(&archive), password).unwrap_or_else(|e| panic!("{archive}: {e}"));
        let mut got = read_all(reader).unwrap_or_else(|e| panic!("{archive}: {e}"));
        got.retain(|_, v| v != "dir");
        assert_eq!(got, want, "{archive}");
    }
}

#[test]
fn listing_and_kinds() {
    let names = names(open(&data("rar13/WITHDIR.RAR"), None).unwrap()).unwrap();
    assert_eq!(names, ["SUBDIR", "SUBDIR/INNER.TXT"]);

    for archive in ["rar5/plain.rar", "rar5/solid.rar"] {
        let reader = open(&data(archive), None).unwrap();
        let solid = matches!(reader, ArchiveReader::Stream(_));
        assert_eq!(solid, archive.contains("solid"), "{archive}");
        let seen = read_all(reader).unwrap();
        assert_eq!(seen["tree/empty-dir"], "dir");
        assert_eq!(seen["tree/link-to-main"], "-> sub/main.rs");
    }
}

#[test]
fn listing_a_solid_archive_decodes_nothing() {
    let mut bytes = fs::read(data("rar5/solid.rar")).unwrap();
    // Somewhere inside the packed noise.bin data, well past the headers.
    let mid = bytes.len() / 2;
    bytes[mid] ^= 0xff;
    let names = names(open_bytes(bytes.clone(), None).unwrap()).unwrap();
    assert!(names.contains(&"tree/noise.bin".to_owned()));
    assert!(read_all(open_bytes(bytes, None).unwrap()).is_err());
}

#[test]
fn passwords() {
    for archive in ["rar5/encrypted.rar", "rar29/per_file_rar300_password.rar"] {
        let no_pw = open(&data(archive), None).and_then(read_all);
        assert!(no_pw.is_err(), "{archive}");
        let wrong = open(&data(archive), Some("nope")).and_then(read_all);
        assert!(wrong.is_err(), "{archive}");
    }
    // Encrypted headers cannot even be listed without the password.
    let err = open(&data("rar5/header_encrypted.rar"), None).unwrap_err();
    assert!(err.to_string().contains("password"), "{err}");
    assert!(open(&data("rar5/header_encrypted.rar"), Some("nope")).is_err());
}

#[test]
fn traversal_names_are_rejected() {
    let reader = open(&data("rar5/evil.rar"), None).unwrap();
    let ArchiveReader::Indexed(index) = reader else {
        panic!("expected an indexed archive");
    };
    let err = index.entry(0).unwrap_err();
    assert!(matches!(err, Error::UnsafePath { .. }), "{err:?}");
    let err = index
        .cursor()
        .unwrap()
        .visit(0, &mut |_, _| Ok(()))
        .unwrap_err();
    assert!(matches!(err, Error::UnsafePath { .. }), "{err:?}");
}

#[test]
fn single_volume_of_a_set_fails_cleanly() {
    let bytes = fs::read(data("rar5/multi.part1.rar")).unwrap();
    assert!(open_bytes(bytes, None).and_then(read_all).is_err());
}

#[test]
fn corrupt_and_truncated_inputs_error_without_panicking() {
    for (archive, password) in expected().into_keys() {
        if archive.contains("part") || archive.contains("CMULTIV") || archive.contains("oldnaming")
        {
            continue;
        }
        let password = (!password.is_empty()).then_some(password.as_str());
        let bytes = fs::read(data(&archive)).unwrap();
        // The big rar5 samples decode 18 MB each time; one flip below covers them.
        if bytes.len() > 32 << 10 {
            continue;
        }
        let mut failures = 0;
        let cuts = [7, 20, 40, bytes.len() / 3, bytes.len() / 2, bytes.len() - 3];
        for cut in cuts.into_iter().filter(|&c| c < bytes.len()) {
            if open_bytes(bytes[..cut].to_vec(), password)
                .and_then(read_all)
                .is_err()
            {
                failures += 1;
            }
        }
        // Truncation must never silently yield the full contents.
        assert!(failures > 0, "{archive}: truncation went unnoticed");
        // Key derivation is slow in debug builds, so encrypted samples get fewer flips.
        let flips = if password.is_some() { 6 } else { 64 };
        let step = (bytes.len() / flips).max(1);
        for at in (0..bytes.len()).step_by(step) {
            let mut b = bytes.clone();
            b[at] ^= 0x5a;
            let _ = open_bytes(b, password).and_then(read_all);
        }
    }
    // A flipped bit inside packed data is caught by the checksum.
    let mut bytes = fs::read(data("rar5/plain.rar")).unwrap();
    let mid = bytes.len() / 2;
    bytes[mid] ^= 1;
    assert!(open_bytes(bytes, None).and_then(read_all).is_err());
}

#[test]
fn partially_read_entries_do_not_break_the_stream() {
    let reader = open(&data("rar5/solid.rar"), None).unwrap();
    let ArchiveReader::Stream(stream) = reader else {
        panic!("solid archives stream");
    };
    let mut seen = Vec::new();
    stream
        .visit(&mut |e, r| {
            let mut head = [0; 3];
            if e.size >= 3 {
                r.read_exact(&mut head)?;
            }
            seen.push((e.path.to_string(), head));
            Ok(())
        })
        .unwrap();
    let readme = seen.iter().find(|(p, _)| p == "tree/README.md").unwrap();
    assert_eq!(&readme.1, b"# h");
}

#[test]
fn corrupt_rar5_streams_error_without_panicking() {
    for archive in ["rar5/solid_exe.rar", "rar5/exe.rar"] {
        let bytes = fs::read(data(archive)).unwrap();
        let step = bytes.len() / 48;
        let mut errors = 0;
        for at in (step..bytes.len()).step_by(step) {
            let mut b = bytes.clone();
            b[at] ^= 0x5a;
            errors += usize::from(open_bytes(b, None).and_then(read_all).is_err());
            errors += usize::from(
                open_bytes(bytes[..at].to_vec(), None)
                    .and_then(read_all)
                    .is_err(),
            );
        }
        assert!(errors > 48, "{archive}: only {errors} corruptions noticed");
    }
}

/// Found by fuzzing: a RAR 1.3 member claiming ~4 GiB over 1 KiB of packed data. `rars`
/// decodes zeros past the end of packed data, so it ran until the claimed size; it must be
/// refused as corrupt up front.
#[test]
fn implausible_unpacked_size_is_corrupt() {
    let mut bytes = std::fs::read(data("rar13/README.RAR")).unwrap();
    bytes[11..15].copy_from_slice(&0xffff_fff0u32.to_le_bytes());
    let started = std::time::Instant::now();
    let err = read_all(open_bytes(bytes, None).unwrap()).unwrap_err();
    assert!(matches!(err, Error::Corrupt { .. }), "{err}");
    assert!(started.elapsed().as_secs() < 30);
}

/// The same lie in a solid RAR 1.3 archive, where only the totals can be judged.
#[test]
fn implausible_solid_size_is_corrupt() {
    let mut bytes = std::fs::read(data("rar13/SOLID.RAR")).unwrap();
    bytes[11..15].copy_from_slice(&0xffff_fff0u32.to_le_bytes());
    let started = std::time::Instant::now();
    let err = read_all(open_bytes(bytes, None).unwrap()).unwrap_err();
    assert!(matches!(err, Error::Corrupt { .. }), "{err}");
    assert!(started.elapsed().as_secs() < 30);
}

/// The two RAR 1.3 lies above, decoded straight through `rars` (past baler's size-ratio
/// guard): the vendored decoder stops once its codes run past the packed data instead of
/// decoding zeros up to the 4 GiB claim.
#[test]
fn rars_fails_fast_past_the_packed_data() {
    for name in ["rar13/README.RAR", "rar13/SOLID.RAR"] {
        let mut bytes = std::fs::read(data(name)).unwrap();
        bytes[11..15].copy_from_slice(&0xffff_fff0u32.to_le_bytes());
        let started = std::time::Instant::now();
        let archive = rars::ArchiveReader::read(&bytes).unwrap();
        let rars::Archive::Rar13(a) = &archive else {
            panic!("{name}: not RAR 1.3");
        };
        let mut failed = None;
        for entry in &a.entries {
            if let Err(e) = entry.write_to(a, None, &mut std::io::sink()) {
                failed = Some(e);
                break;
            }
        }
        let err = failed.unwrap_or_else(|| panic!("{name}: decoded"));
        assert!(err.to_string().contains("ends before"), "{name}: {err}");
        assert!(started.elapsed().as_secs() < 10, "{name}");
    }
}

/// A lie the ratio guard lets through (1000x the real size) now fails as soon as the data
/// runs out, rather than after decoding garbage up to the claim.
#[test]
fn moderately_lying_size_fails_at_the_end_of_the_data() {
    let mut bytes = std::fs::read(data("rar13/README.RAR")).unwrap();
    bytes[11..15].copy_from_slice(&(2016u32 * 1000).to_le_bytes());
    let err = read_all(open_bytes(bytes, None).unwrap()).unwrap_err();
    assert!(matches!(err, Error::Corrupt { .. }), "{err}");
    assert!(err.to_string().contains("ends before"), "{err}");
}
