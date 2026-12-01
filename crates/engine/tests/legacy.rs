//! Legacy and other multi-entry archives through the engine: every fixture of the format
//! crates tests clean, nested ones are found inside other archives, packages unpack.

use std::{
    fs,
    io::Write,
    path::{Path, PathBuf},
    sync::{Arc, Mutex},
};

use baler_core::{Format, NoProgress};
use baler_engine::{Destination, Engine, ExtractOptions, Nested};
use tempfile::TempDir;

fn fixture(rel: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../formats")
        .join(rel)
}

fn none() -> Arc<dyn baler_core::Progress> {
    Arc::new(NoProgress)
}

fn recursive() -> Engine {
    Engine {
        nested: Nested {
            recurse: true,
            max_depth: 8,
            ..Nested::default()
        },
        ..Engine::default()
    }
}

fn list(engine: &Engine, path: &Path) -> (Vec<Format>, Vec<String>) {
    let names = Mutex::new(Vec::new());
    let (layers, _) = engine
        .list(path, &|l| {
            names.lock().unwrap().push(l.entry.path.to_string());
        })
        .unwrap_or_else(|e| panic!("{}: {e}", path.display()));
    let mut names = names.into_inner().unwrap();
    names.sort();
    (layers, names)
}

#[test]
fn fixtures_test_clean() {
    let engine = Engine::default();
    for (rel, format) in [
        ("lha/tests/fixtures/explzh_723-h2_lh7.lzh", Format::Lha),
        ("lha/tests/fixtures/pmarc2-pm2.pma", Format::Lha),
        ("arj/tests/fixtures/m4.arj", Format::Arj),
        ("arc/tests/fixtures/squash.arc", Format::Arc),
        ("zoo/tests/fixtures/default.zoo", Format::Zoo),
        ("ace/tests/fixtures/license2.ace", Format::Ace),
        ("cab/tests/fixtures/license_lzx21.cab", Format::Cab),
        ("chm/tests/fixtures/doc.chm", Format::Chm),
        ("alz/tests/fixtures/bzip2.alz", Format::Alz),
        ("egg/tests/fixtures/optimal5.egg", Format::Egg),
        ("ar/tests/fixtures/big.a", Format::Ar),
        ("cpio/tests/fixtures/odc.cpio", Format::Cpio),
        ("xar/tests/fixtures/xz.xar", Format::Xar),
        ("wim/tests/fixtures/longpaths.wim", Format::Wim),
        (
            "stuffit/tests/fixtures/sit5-arsenic-galax.sit",
            Format::StuffIt,
        ),
        ("amiga/tests/fixtures/multi.lzx", Format::AmigaLzx),
        ("amiga/tests/fixtures/modes.dms", Format::Dms),
    ] {
        let tested = engine
            .test(&fixture(rel), &none())
            .unwrap_or_else(|e| panic!("{rel}: {e}"));
        assert_eq!(tested.layers, [format], "{rel}");
        assert!(tested.bytes > 0, "{rel}");
    }
}

#[test]
fn rpm_unpacks_through_its_payload() {
    for c in ["gzdio", "xzdio", "zstdio"] {
        let rpm = fixture(&format!("cpio/tests/fixtures/rpm-{c}.rpm"));
        let tmp = TempDir::new().unwrap();
        Engine::default()
            .extract(
                &rpm,
                &Destination::Into(tmp.path().to_owned()),
                ExtractOptions::default(),
                &none(),
            )
            .unwrap_or_else(|e| panic!("{c}: {e}"));
        let dir = tmp.path().join("usr/share/balertest");
        assert_eq!(fs::read(dir.join("hello.txt")).unwrap(), b"hello\n");
        #[cfg(unix)]
        assert_eq!(
            fs::read_link(dir.join("link")).unwrap(),
            Path::new("hello.txt")
        );
        let (layers, _) = list(&Engine::default(), &rpm);
        assert_eq!(layers[0], Format::Cpio);
        assert_eq!(*layers.last().unwrap(), Format::Rpm);
    }
}

#[test]
fn debian_package_opens_its_members() {
    let (layers, names) = list(&recursive(), &fixture("ar/tests/fixtures/balertest.deb"));
    assert_eq!(layers, [Format::Ar]);
    assert!(
        names.contains(&"data.tar.xz/usr/share/balertest/hello.txt".to_owned()),
        "{names:?}"
    );
    assert!(
        names.contains(&"control.tar.xz/control".to_owned()),
        "{names:?}"
    );
}

#[test]
fn nested_inside_other_archives() {
    let tmp = TempDir::new().unwrap();
    let outer = tmp.path().join("bundle.zip");
    let mut zip = zip::ZipWriter::new(fs::File::create(&outer).unwrap());
    for rel in [
        "lha/tests/fixtures/explzh_723-h0_lh5.lzh",
        "cab/tests/fixtures/license_mszip.cab",
        "stuffit/tests/fixtures/sit-lzah.sit",
    ] {
        let name = Path::new(rel).file_name().unwrap().to_str().unwrap();
        zip.start_file(name, zip::write::SimpleFileOptions::default())
            .unwrap();
        zip.write_all(&fs::read(fixture(rel)).unwrap()).unwrap();
    }
    zip.finish().unwrap();
    let (_, names) = list(&recursive(), &outer);
    for want in [
        "explzh_723-h0_lh5.lzh/gpl-2",
        "license_mszip.cab/LICENSE",
        "sit-lzah.sit/Dlx 2.0 File Fixer Read Me",
    ] {
        assert!(names.contains(&want.to_owned()), "{want} not in {names:?}");
    }
    // The resource fork: a file of its own, except on macOS, where extraction puts it
    // back on its file and the listing leaves it out.
    let fork = "sit-lzah.sit/._Dlx 2.0 File Fixer Read Me".to_owned();
    assert_eq!(
        names.contains(&fork),
        !cfg!(target_os = "macos"),
        "{names:?}"
    );
    let all = Engine {
        mac_metadata: true,
        ..recursive()
    };
    assert!(list(&all, &outer).1.contains(&fork));
    let dest = tmp.path().join("out");
    recursive()
        .extract(
            &outer,
            &Destination::Into(dest.clone()),
            ExtractOptions::default(),
            &none(),
        )
        .unwrap();
    let found: Vec<_> = walkdir::WalkDir::new(&dest)
        .into_iter()
        .map(|e| e.unwrap().into_path())
        .filter(|p| p.file_name().is_some_and(|n| n == "gpl-2"))
        .collect();
    assert_eq!(found.len(), 1, "{found:?}");
    assert_eq!(fs::read(&found[0]).unwrap().len(), 18092);
    let fork = dest.join("sit-lzah/._Dlx 2.0 File Fixer Read Me");
    assert_eq!(fork.is_file(), !cfg!(target_os = "macos"));
}

#[test]
fn unsafe_names_never_escape() {
    let tmp = TempDir::new().unwrap();
    let dest = tmp.path().join("a/b");
    for rel in [
        "lha/tests/fixtures/regression-dotdot.lzh",
        "wim/tests/fixtures/dotdot.wim",
        "zoo/tests/fixtures/store.zoo",
    ] {
        let _ = Engine::default().extract(
            &fixture(rel),
            &Destination::Into(dest.clone()),
            ExtractOptions::default(),
            &none(),
        );
        let outside: Vec<_> = fs::read_dir(tmp.path().join("a"))
            .unwrap()
            .map(|e| e.unwrap().file_name())
            .filter(|n| n != "b")
            .collect();
        assert!(outside.is_empty(), "{rel}: {outside:?}");
        assert!(!tmp.path().join("evil1.txt").exists() && !tmp.path().join("license").exists());
    }
}

/// A split WIM set opens from its first part, with the others found next to it.
#[test]
fn split_wim_set_extracts_from_its_first_part() {
    let tmp = TempDir::new().unwrap();
    for name in ["split.swm", "split2.swm", "split3.swm"] {
        fs::copy(
            fixture(&format!("wim/tests/fixtures/{name}")),
            tmp.path().join(name),
        )
        .unwrap();
    }
    let first = tmp.path().join("split.swm");
    let (layers, names) = list(&Engine::default(), &first);
    assert_eq!(layers, [Format::Wim]);
    assert!(names.contains(&"sub/short.txt".to_owned()), "{names:?}");
    let out = tmp.path().join("out");
    Engine::default()
        .extract(
            &first,
            &Destination::Into(out.clone()),
            ExtractOptions::default(),
            &none(),
        )
        .unwrap();
    assert_eq!(fs::read(out.join("hello.txt")).unwrap(), b"Hello, LZMS!\n");
    assert_eq!(fs::metadata(out.join("text.txt")).unwrap().len(), 70023);
    assert_eq!(
        fs::metadata(out.join("sub/short.txt")).unwrap().len(),
        36000
    );
    // Without its last part the set does not open.
    fs::remove_file(tmp.path().join("split3.swm")).unwrap();
    let err = Engine::default()
        .list(&first, &|_| {})
        .map(|_| ())
        .unwrap_err();
    assert!(err.to_string().contains("split3.swm"), "{err}");
}

/// An encrypted ZPAQ (`zpaq -key`) has no magic number: its `.zpaq` name and a plausible
/// salt let it open, asking for the password.
#[test]
fn encrypted_zpaq_asks_for_its_password() {
    let path = fixture("zpaq/tests/fixtures/journal-key.zpaq");
    let err = Engine::default()
        .list(&path, &|_| {})
        .map(|_| ())
        .unwrap_err();
    assert!(
        matches!(err, baler_core::Error::PasswordRequired { .. }),
        "{err}"
    );
    let wrong = Engine {
        password: Some(Arc::from(&b"nope"[..])),
        ..Engine::default()
    };
    let err = wrong.list(&path, &|_| {}).map(|_| ()).unwrap_err();
    assert!(
        matches!(err, baler_core::Error::WrongPassword { .. }),
        "{err}"
    );
    let right = Engine {
        password: Some(Arc::from(&b"secret key"[..])),
        ..Engine::default()
    };
    let (layers, names) = list(&right, &path);
    assert_eq!(layers, [Format::Zpaq]);
    let (_, plain) = list(
        &Engine::default(),
        &fixture("zpaq/tests/fixtures/journal.zpaq"),
    );
    assert_eq!(names, plain);
}

/// A cabinet set extracts from its first cabinet, the rest found beside it; inside another
/// archive the files continued across cabinets fail clearly.
#[test]
fn cabinet_set_extracts_from_its_first_cabinet() {
    let tmp = TempDir::new().unwrap();
    let dir = tmp.path().join("set");
    fs::create_dir_all(&dir).unwrap();
    for name in ["span1.cab", "span2.cab", "span3.cab"] {
        fs::copy(
            fixture(&format!("cab/tests/fixtures/{name}")),
            dir.join(name),
        )
        .unwrap();
    }
    let dest = tmp.path().join("out");
    Engine::default()
        .extract(
            &dir.join("span1.cab"),
            &Destination::Into(dest.clone()),
            ExtractOptions::default(),
            &none(),
        )
        .unwrap();
    assert_eq!(fs::read(dest.join("b2.bin")).unwrap().len(), 90000);
    assert_eq!(fs::read(dest.join("sub/c2.txt")).unwrap().len(), 700);

    let outer = tmp.path().join("set.zip");
    let mut zip = zip::ZipWriter::new(fs::File::create(&outer).unwrap());
    zip.start_file("span1.cab", zip::write::SimpleFileOptions::default())
        .unwrap();
    zip.write_all(&fs::read(dir.join("span1.cab")).unwrap())
        .unwrap();
    zip.finish().unwrap();
    let err = recursive().test(&outer, &none()).unwrap_err();
    assert!(err.to_string().contains("inside an archive"), "{err}");
}

/// An MPQ patch archive extracts over its base chain (`--mpq-base`); without it the patch
/// files are listed but not extracted.
#[test]
fn mpq_patch_archive_over_its_bases() {
    let tmp = TempDir::new().unwrap();
    let fixtures = fixture("mpq/tests/fixtures");
    let engine = Engine {
        mpq_bases: vec![
            fixtures.join("patch-base.mpq"),
            fixtures.join("patch-1.mpq"),
        ],
        ..Engine::default()
    };
    let dest = tmp.path().join("out");
    engine
        .extract(
            &fixtures.join("patch-2.mpq"),
            &Destination::Into(dest.clone()),
            ExtractOptions::default(),
            &none(),
        )
        .unwrap();
    // Both patches applied (the MD5s were checked on the way).
    let c = fs::read(dest.join("data/c.txt")).unwrap();
    assert_eq!(c.len(), 4700);
    for change in [&b"first change"[..], b"second change"] {
        assert!(c.windows(change.len()).any(|w| w == change));
    }
    // Alone in a directory there is no chain to find.
    let alone = tmp.path().join("alone");
    fs::create_dir_all(&alone).unwrap();
    fs::copy(fixtures.join("patch-2.mpq"), alone.join("patch-2.mpq")).unwrap();
    let err = Engine::default()
        .test(&alone.join("patch-2.mpq"), &none())
        .unwrap_err();
    assert!(err.to_string().contains("--mpq-base"), "{err}");
}

/// Opened from a file with no `--mpq-base`, a patch archive finds its chain beside it by the
/// games' naming (checked with the patches' MD5s), and says which archives it used; inside
/// another archive it does not look.
#[test]
fn mpq_patch_chain_found_beside_the_archive() {
    let tmp = TempDir::new().unwrap();
    let fixtures = fixture("mpq/tests/fixtures");
    let data = tmp.path().join("Data");
    fs::create_dir_all(&data).unwrap();
    for (name, from) in [
        ("base-Win.MPQ", "patch-base.mpq"),
        ("wow-update-base-13164.MPQ", "patch-1.mpq"),
        ("wow-update-base-13205.MPQ", "patch-2.mpq"),
    ] {
        fs::copy(fixtures.join(from), data.join(name)).unwrap();
    }
    let newest = data.join("wow-update-base-13205.MPQ");
    let tested = Engine::default().test(&newest, &none()).unwrap();
    let said = tested.warnings.join("\n");
    assert!(
        said.contains("base-Win.MPQ, wow-update-base-13164.MPQ"),
        "{said}"
    );
    let (_, warnings) = Engine::default().list(&newest, &|_| {}).unwrap();
    assert_eq!(warnings.len(), 1, "{warnings:?}");
    let index = Engine::default()
        .open_location(&baler_engine::Location::new(&newest), &none())
        .unwrap()
        .index(&none(), &mut |_| {})
        .unwrap();
    assert_eq!(
        index.mpq_bases,
        [
            data.join("base-Win.MPQ"),
            data.join("wow-update-base-13164.MPQ")
        ]
    );
    assert!(
        index.warnings.iter().any(|w| w.contains("found")),
        "{:?}",
        index.warnings
    );

    // The given chain wins: the original alone does not fit the second patch.
    let engine = Engine {
        mpq_bases: vec![data.join("base-Win.MPQ")],
        ..Engine::default()
    };
    let err = engine.test(&newest, &none()).unwrap_err();
    assert!(err.to_string().contains("MD5"), "{err}");

    // Two originals that fit: nothing is used, and the error names what was found.
    fs::copy(fixtures.join("patch-base.mpq"), data.join("base-Mac.MPQ")).unwrap();
    let err = Engine::default().test(&newest, &none()).unwrap_err();
    let err = err.to_string();
    assert!(
        err.contains("--mpq-base") && err.contains("base-Mac.MPQ") && err.contains("base-Win.MPQ"),
        "{err}"
    );
    fs::remove_file(data.join("base-Mac.MPQ")).unwrap();

    // Inside a zip, the archives beside the zip are not looked at.
    let outer = data.join("patches.zip");
    let mut zip = zip::ZipWriter::new(fs::File::create(&outer).unwrap());
    zip.start_file(
        "wow-update-base-13205.MPQ",
        zip::write::SimpleFileOptions::default(),
    )
    .unwrap();
    zip.write_all(&fs::read(&newest).unwrap()).unwrap();
    zip.finish().unwrap();
    let err = recursive().test(&outer, &none()).unwrap_err();
    assert!(err.to_string().contains("--mpq-base"), "{err}");
}

/// An installer's external cabinet is found beside the package it was opened from.
#[test]
fn msi_external_cabinet_beside_the_package() {
    let tmp = TempDir::new().unwrap();
    let dir = tmp.path().join("pkg");
    fs::create_dir_all(&dir).unwrap();
    for name in ["test.msi", "ext.cab"] {
        fs::copy(
            fixture(&format!("msi/tests/fixtures/{name}")),
            dir.join(name),
        )
        .unwrap();
    }
    let dest = tmp.path().join("out");
    Engine::default()
        .extract(
            &dir.join("test.msi"),
            &Destination::Into(dest.clone()),
            ExtractOptions::default(),
            &none(),
        )
        .unwrap();
    assert_eq!(
        fs::read(dest.join("ProgramFilesFolder/My App/ext.bin")).unwrap(),
        b"EXT!\n"
    );
}

/// A split ALZ opens from any of its volumes, each volume's header and trailer left out;
/// an encrypted one asks for its password.
#[test]
fn alz_split_set_and_password() {
    let tmp = TempDir::new().unwrap();
    for name in ["split_store.alz", "split_store.a00", "split_store.a01"] {
        fs::copy(
            fixture(&format!("alz/tests/fixtures/{name}")),
            tmp.path().join(name),
        )
        .unwrap();
    }
    for name in ["split_store.alz", "split_store.a01"] {
        let dest = tmp.path().join(format!("out-{name}"));
        Engine::default()
            .extract(
                &tmp.path().join(name),
                &Destination::Into(dest.clone()),
                ExtractOptions::default(),
                &none(),
            )
            .unwrap_or_else(|e| panic!("{name}: {e}"));
        for part in 0..4 {
            let data = fs::read(dest.join(format!("part{part}.bin"))).unwrap();
            assert_eq!(data.len(), 40000, "{name}");
        }
    }
    let path = fixture("alz/tests/fixtures/enc_store.alz");
    let err = Engine::default().test(&path, &none()).unwrap_err();
    assert!(
        matches!(err, baler_core::Error::PasswordRequired { .. }),
        "{err}"
    );
    let right = Engine {
        password: Some(Arc::from(&b"test1234"[..])),
        ..Engine::default()
    };
    right.test(&path, &none()).unwrap();
}

/// A split EGG opens from any of its volumes, which are chained by the IDs in their
/// headers; an encrypted one asks for its password.
#[test]
fn egg_split_set_and_password() {
    let tmp = TempDir::new().unwrap();
    for name in [
        "split_store.vol1.egg",
        "split_store.vol2.egg",
        "split_store.vol3.egg",
        "store5.egg",
    ] {
        fs::copy(
            fixture(&format!("egg/tests/fixtures/{name}")),
            tmp.path().join(name),
        )
        .unwrap();
    }
    for name in ["split_store.vol1.egg", "split_store.vol3.egg"] {
        let dest = tmp.path().join(format!("out-{name}"));
        Engine::default()
            .extract(
                &tmp.path().join(name),
                &Destination::Into(dest.clone()),
                ExtractOptions::default(),
                &none(),
            )
            .unwrap_or_else(|e| panic!("{name}: {e}"));
        for part in 0..4 {
            let data = fs::read(dest.join(format!("part{part}.bin"))).unwrap();
            assert_eq!(data.len(), 40000, "{name}");
        }
    }
    let path = fixture("egg/tests/fixtures/enc_lea_bzip2.egg");
    let err = Engine::default().test(&path, &none()).unwrap_err();
    assert!(
        matches!(err, baler_core::Error::PasswordRequired { .. }),
        "{err}"
    );
    let right = Engine {
        password: Some(Arc::from(&b"test1234"[..])),
        ..Engine::default()
    };
    right.test(&path, &none()).unwrap();
}

/// Apple's block container is peeled like any compressor, then what is inside is sniffed:
/// an Apple Archive (`.aar`) or, as in installer `Payload` files, a cpio archive.
#[test]
fn apple_block_container_layers() {
    use std::io::Write as _;
    fn pbzz(plain: &[u8]) -> Vec<u8> {
        let mut z = flate2::write::ZlibEncoder::new(Vec::new(), flate2::Compression::default());
        z.write_all(plain).unwrap();
        let z = z.finish().unwrap();
        let mut c = b"pbzz".to_vec();
        c.extend_from_slice(&(1u64 << 20).to_be_bytes());
        c.extend_from_slice(&(plain.len() as u64).to_be_bytes());
        c.extend_from_slice(&(z.len() as u64).to_be_bytes());
        c.extend_from_slice(&z);
        c
    }
    // One file entry: `TYP1 F`, `PATP hello.txt`, `DATA` and its data.
    let data = b"hello from an Apple Archive\n";
    let mut h = b"TYP1F".to_vec();
    h.extend_from_slice(b"PATP");
    h.extend_from_slice(&9u16.to_le_bytes());
    h.extend_from_slice(b"hello.txt");
    h.extend_from_slice(b"DATA");
    h.extend_from_slice(&(data.len() as u16).to_le_bytes());
    let mut aar = b"AA01".to_vec();
    aar.extend_from_slice(&((h.len() + 6) as u16).to_le_bytes());
    aar.extend_from_slice(&h);
    aar.extend_from_slice(data);

    let tmp = TempDir::new().unwrap();
    let path = tmp.path().join("test.aar");
    fs::write(&path, pbzz(&aar)).unwrap();
    let (layers, names) = list(&Engine::default(), &path);
    assert_eq!(layers, [Format::AppleArchive, Format::Pbzx]);
    assert_eq!(names, ["hello.txt"]);

    let payload = tmp.path().join("Payload");
    fs::write(
        &payload,
        pbzz(&fs::read(fixture("cpio/tests/fixtures/odc.cpio")).unwrap()),
    )
    .unwrap();
    let (layers, _) = list(&Engine::default(), &payload);
    assert_eq!(layers, [Format::Cpio, Format::Pbzx]);
}

/// A multi-volume ACE set opens from any of its volumes.
#[test]
fn ace_multi_volume_set() {
    let tmp = TempDir::new().unwrap();
    for name in ["multi.ace", "multi.c00", "multi.c01"] {
        fs::copy(
            fixture(&format!("ace/tests/fixtures/{name}")),
            tmp.path().join(name),
        )
        .unwrap();
    }
    let (layers, names) = list(&Engine::default(), &tmp.path().join("multi.c00"));
    assert_eq!(layers, [Format::Ace]);
    assert_eq!(names, ["filters.bin", "solid.txt"]);
    Engine::default()
        .test(&tmp.path().join("multi.c01"), &none())
        .unwrap();
}
