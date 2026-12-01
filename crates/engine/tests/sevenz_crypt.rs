//! Encrypted 7z (AES-256, header included), typed password errors, per-level passwords for
//! nested archives, testing at a location, the index's method column and split volumes.
//! Interop is checked with the system `7z` when it is installed.

use std::{
    fs,
    path::{Path, PathBuf},
    process::Command,
    sync::Arc,
};

use baler_core::{ArchivePath, Error, Format, NoProgress, Progress};
use baler_engine::{
    CreateOptions, Destination, EditOp, EditOptions, Engine, ExtractOptions, Location, volume_path,
};
use tempfile::TempDir;

fn engine(password: Option<&str>) -> Engine {
    Engine {
        password: password.map(|p| Arc::from(p.as_bytes())),
        ..Engine::default()
    }
}

fn none() -> Arc<dyn Progress> {
    Arc::new(NoProgress)
}

#[allow(clippy::unnecessary_wraps)] // passwords are passed as options
fn pw(p: &str) -> Option<Arc<[u8]>> {
    Some(Arc::from(p.as_bytes()))
}

fn path(p: &str) -> ArchivePath {
    ArchivePath::new(p).unwrap()
}

fn sevenzip() -> bool {
    Command::new("7z").arg("i").output().is_ok()
}

fn noise(len: usize) -> Vec<u8> {
    let mut x = 0x9e37_79b9_7f4a_7c15u64;
    (0..len)
        .map(|_| {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            x as u8
        })
        .collect()
}

/// `proj/{a.txt, sub/b.txt, empty, noise.bin}`: a solid block, an empty file and an
/// incompressible file.
fn tree(root: &Path) -> PathBuf {
    let top = root.join("proj");
    fs::create_dir_all(top.join("sub")).unwrap();
    fs::write(top.join("a.txt"), "secret text\n".repeat(20_000)).unwrap();
    fs::write(top.join("sub/b.txt"), "b").unwrap();
    fs::write(top.join("empty"), "").unwrap();
    fs::write(top.join("noise.bin"), noise(300_000)).unwrap();
    top
}

fn create(out: &Path, inputs: &[PathBuf], password: Option<&str>) {
    let opts = CreateOptions {
        password: password.map(|p| Arc::from(p.as_bytes())),
        ..CreateOptions::default()
    };
    Engine::default()
        .create(out, inputs, &opts, &NoProgress)
        .unwrap();
}

fn extract(engine: &Engine, archive: &Path, dest: &Path) -> baler_core::Result<()> {
    let _ = fs::remove_dir_all(dest);
    engine
        .extract(
            archive,
            &Destination::Into(dest.to_owned()),
            ExtractOptions::default(),
            &none(),
        )
        .map(|_| ())
}

fn seven_test(archive: &Path, password: &str) -> bool {
    Command::new("7z")
        .args(["t", &format!("-p{password}")])
        .arg(archive)
        .output()
        .unwrap()
        .status
        .success()
}

fn add(engine: &Engine, archive: &Path, file: &Path) -> baler_core::Result<()> {
    engine
        .edit(
            archive,
            &[EditOp::Add {
                sources: vec![file.to_owned()],
                into: None,
            }],
            &EditOptions::default(),
            &none(),
        )
        .map(|_| ())
}

#[test]
fn encrypted_7z_round_trips_and_hides_names() {
    let tmp = TempDir::new().unwrap();
    let top = tree(tmp.path());
    let archive = tmp.path().join("secret.7z");
    create(&archive, std::slice::from_ref(&top), Some("hunter2"));

    // Names are in the encrypted header, not in the file.
    let raw = fs::read(&archive).unwrap();
    for name in ["a.txt", "noise.bin", "proj"] {
        let utf16: Vec<u8> = name.encode_utf16().flat_map(u16::to_le_bytes).collect();
        assert!(
            !raw.windows(utf16.len()).any(|w| w == utf16),
            "{name} is visible"
        );
    }

    let out = tmp.path().join("out");
    extract(&engine(Some("hunter2")), &archive, &out).unwrap();
    for f in ["a.txt", "sub/b.txt", "empty", "noise.bin"] {
        assert_eq!(
            fs::read(out.join("proj").join(f)).unwrap(),
            fs::read(top.join(f)).unwrap(),
            "{f}"
        );
    }
    assert!(matches!(
        extract(&engine(None), &archive, &out).unwrap_err(),
        Error::PasswordRequired { .. }
    ));
    assert!(matches!(
        extract(&engine(Some("wrong")), &archive, &out).unwrap_err(),
        Error::WrongPassword { .. }
    ));

    // The index says how each entry is stored.
    let open = engine(Some("hunter2"))
        .open_location(&Location::new(&archive), &none())
        .unwrap();
    let index = open.index(&none(), &mut |_| {}).unwrap();
    let a = index.get(&path("proj/a.txt")).unwrap();
    assert!(a.encrypted);
    assert_eq!(a.encryption, Some("AES-256"));
    assert_eq!(a.method.as_deref(), Some("LZMA2"));
    let dir = index.get(&path("proj/sub")).unwrap();
    assert_eq!((dir.method.as_ref(), dir.encryption), (None, None));
    let tested = open.test(&none()).unwrap();
    assert_eq!(tested.files, 4);

    if sevenzip() {
        assert!(seven_test(&archive, "hunter2"));
        assert!(!seven_test(&archive, "wrong"));
        // Listing needs the password too: the header is encrypted.
        let listed = Command::new("7z")
            .args(["l", "-p"])
            .arg(&archive)
            .output()
            .unwrap();
        assert!(!listed.status.success());
    }
}

#[test]
fn only_zip_and_7z_take_a_password() {
    let tmp = TempDir::new().unwrap();
    let top = tree(tmp.path());
    for (name, ok) in [("a.zip", true), ("a.7z", true), ("a.tar.zst", false)] {
        let opts = CreateOptions {
            password: pw("pw"),
            ..CreateOptions::default()
        };
        let made = Engine::default().create(
            &tmp.path().join(name),
            std::slice::from_ref(&top),
            &opts,
            &NoProgress,
        );
        assert_eq!(made.is_ok(), ok, "{name}");
    }
    let advised = Engine::default()
        .advise(&[top], baler_core::Level::Default)
        .unwrap();
    for a in &advised.formats {
        assert_eq!(
            a.encryption,
            matches!(a.layers[..], [Format::Zip | Format::SevenZ]),
            "{}",
            a.extension
        );
    }
}

#[test]
fn editing_an_encrypted_7z_keeps_it_encrypted() {
    let tmp = TempDir::new().unwrap();
    let top = tree(tmp.path());
    let archive = tmp.path().join("secret.7z");
    create(&archive, std::slice::from_ref(&top), Some("pw"));
    let new = tmp.path().join("new.txt");
    fs::write(&new, "added later\n".repeat(100)).unwrap();

    // A wrong password is refused before anything is written.
    let before = fs::read(&archive).unwrap();
    assert!(matches!(
        add(&engine(Some("wrong")), &archive, &new).unwrap_err(),
        Error::WrongPassword { .. }
    ));
    assert_eq!(fs::read(&archive).unwrap(), before);

    add(&engine(Some("pw")), &archive, &new).unwrap();
    // Deleting one entry of the solid block makes the rest of it be compressed again.
    engine(Some("pw"))
        .edit(
            &archive,
            &[EditOp::Delete(path("proj/sub/b.txt"))],
            &EditOptions::default(),
            &none(),
        )
        .unwrap();
    let out = tmp.path().join("out");
    extract(&engine(Some("pw")), &archive, &out).unwrap();
    assert_eq!(
        fs::read(out.join("new.txt")).unwrap(),
        fs::read(&new).unwrap()
    );
    assert_eq!(
        fs::read(out.join("proj/a.txt")).unwrap(),
        fs::read(top.join("a.txt")).unwrap()
    );
    assert!(!out.join("proj/sub/b.txt").exists());
    let index = engine(Some("pw"))
        .open_location(&Location::new(&archive), &none())
        .unwrap()
        .index(&none(), &mut |_| {})
        .unwrap();
    for e in index.entries.iter().filter(|e| e.size > 0) {
        assert_eq!(e.encryption, Some("AES-256"), "{}", e.path);
    }
    assert!(matches!(
        extract(&engine(None), &archive, &out).unwrap_err(),
        Error::PasswordRequired { .. }
    ));
    if sevenzip() {
        assert!(seven_test(&archive, "pw"));
    }
}

#[test]
fn edits_7zip_encrypted_archives() {
    if !sevenzip() {
        return;
    }
    let tmp = TempDir::new().unwrap();
    let top = tree(tmp.path());
    let new = tmp.path().join("new.txt");
    fs::write(&new, "new").unwrap();
    for header in ["-mhe=on", "-mhe=off"] {
        let archive = tmp.path().join(format!("7zip{header}.7z"));
        let made = Command::new("7z")
            .args(["a", "-pzz", header])
            .arg(&archive)
            .arg(&top)
            .output()
            .unwrap();
        assert!(made.status.success(), "{made:?}");
        add(&engine(Some("zz")), &archive, &new).unwrap();
        assert!(seven_test(&archive, "zz"), "{header}");
        let out = tmp.path().join("out");
        extract(&engine(Some("zz")), &archive, &out).unwrap();
        assert_eq!(fs::read(out.join("new.txt")).unwrap(), b"new");
        assert_eq!(
            fs::read(out.join("proj/noise.bin")).unwrap(),
            fs::read(top.join("noise.bin")).unwrap()
        );
    }
}

#[test]
fn converts_into_an_encrypted_7z() {
    let tmp = TempDir::new().unwrap();
    let top = tree(tmp.path());
    let zip = tmp.path().join("plain.zip");
    create(&zip, std::slice::from_ref(&top), None);
    let out = tmp.path().join("secret.7z");
    let opts = CreateOptions {
        password: pw("pw"),
        ..CreateOptions::default()
    };
    Engine::default()
        .convert(&zip, &out, &opts, &none())
        .unwrap();
    let dest = tmp.path().join("dest");
    assert!(matches!(
        extract(&engine(None), &out, &dest).unwrap_err(),
        Error::PasswordRequired { .. }
    ));
    extract(&engine(Some("pw")), &out, &dest).unwrap();
    assert_eq!(
        fs::read(dest.join("proj/a.txt")).unwrap(),
        fs::read(top.join("a.txt")).unwrap()
    );
    if sevenzip() {
        assert!(seven_test(&out, "pw"));
    }
}

/// `outer.zip` (AES, password `outer`) holding `inner.7z` (password `inner`).
fn nested(tmp: &Path) -> PathBuf {
    let top = tree(tmp);
    let inner_dir = tmp.join("in");
    fs::create_dir_all(&inner_dir).unwrap();
    create(&inner_dir.join("inner.7z"), &[top], Some("inner"));
    let outer = tmp.join("outer.zip");
    create(&outer, &[inner_dir.join("inner.7z")], Some("outer"));
    outer
}

#[test]
fn nested_archives_have_their_own_passwords() {
    let tmp = TempDir::new().unwrap();
    let outer = nested(tmp.path());
    let location = Location::new(&outer).join(path("inner.7z"));

    // One password for every level does not open the inner one.
    let err = engine(Some("outer"))
        .open_location(&location, &none())
        .unwrap_err();
    assert!(matches!(err, Error::WrongPassword { .. }), "{err}");
    let err = Engine::default()
        .open_location_with(&location, &[pw("outer")], &none())
        .unwrap_err();
    assert!(matches!(err, Error::PasswordRequired { .. }), "{err}");

    let open = Engine::default()
        .open_location_with(&location, &[pw("outer"), pw("inner")], &none())
        .unwrap();
    assert_eq!(open.layers(), [Format::SevenZ]);
    assert_eq!(
        open.read(&path("proj/sub/b.txt"), 10).unwrap(),
        b"b".to_vec()
    );
    // The same, a level at a time.
    let parent = engine(Some("outer"))
        .open_location(&Location::new(&outer), &none())
        .unwrap();
    let inner = parent
        .open_nested_with(&path("inner.7z"), pw("inner"), &none())
        .unwrap();
    assert_eq!(inner.location(), &location);
    assert_eq!(inner.read(&path("proj/sub/b.txt"), 10).unwrap(), b"b");
    assert!(matches!(
        parent
            .open_nested_with(&path("inner.7z"), pw("nope"), &none())
            .unwrap_err(),
        Error::WrongPassword { .. }
    ));

    // Testing at the location reads the kept bytes; nothing is extracted.
    let tested = inner.test(&none()).unwrap();
    assert_eq!(
        (tested.layers.as_slice(), tested.files),
        ([Format::SevenZ].as_slice(), 4)
    );
    assert!(matches!(
        inner.with_password(None).test(&none()).unwrap_err(),
        Error::PasswordRequired { .. }
    ));

    // Editing the inner archive keeps both levels encrypted with their own passwords.
    let new = tmp.path().join("new.txt");
    fs::write(&new, "new").unwrap();
    Engine::default()
        .edit_at_with(
            &location,
            &[pw("outer"), pw("inner")],
            &[EditOp::Add {
                sources: vec![new],
                into: None,
            }],
            &EditOptions::default(),
            &none(),
        )
        .unwrap();
    let top = engine(Some("outer"))
        .open_location(&Location::new(&outer), &none())
        .unwrap();
    let entry = top
        .index(&none(), &mut |_| {})
        .unwrap()
        .get(&path("inner.7z"))
        .cloned()
        .unwrap();
    assert_eq!(entry.encryption, Some("AES-256"));
    let inner = top
        .open_nested_with(&path("inner.7z"), pw("inner"), &none())
        .unwrap();
    assert_eq!(inner.read(&path("new.txt"), 10).unwrap(), b"new");
    assert_eq!(inner.test(&none()).unwrap().files, 5);
}

#[test]
fn test_at_a_location_finds_damage() {
    let tmp = TempDir::new().unwrap();
    let top = tree(tmp.path());
    let inner_dir = tmp.path().join("in");
    fs::create_dir_all(&inner_dir).unwrap();
    let inner = inner_dir.join("inner.zip");
    create(&inner, &[top], None);
    // Flip a byte in the middle of `a.txt`'s deflated data.
    let mut bytes = fs::read(&inner).unwrap();
    let at = bytes.len() / 3;
    bytes[at] ^= 0x55;
    fs::write(&inner, &bytes).unwrap();
    let outer = tmp.path().join("outer.tar.zst");
    create(&outer, &[inner], None);
    let open = Engine::default()
        .open_location(&Location::new(&outer).join(path("inner.zip")), &none())
        .unwrap();
    let err = open.test(&none()).unwrap_err();
    assert!(matches!(err, Error::Corrupt { .. } | Error::Io(_)), "{err}");
    // The enclosing archive itself is fine.
    let tested = Engine::default()
        .open_location(&Location::new(&outer), &none())
        .unwrap()
        .test(&none())
        .unwrap();
    assert_eq!(tested.files, 1);
}

#[test]
fn methods_in_the_index() {
    let tmp = TempDir::new().unwrap();
    let top = tree(tmp.path());
    let methods = |archive: &Path, entry: &str| {
        let index = Engine::default()
            .open_location(&Location::new(archive), &none())
            .unwrap()
            .index(&none(), &mut |_| {})
            .unwrap();
        let e = index.get(&path(entry)).unwrap();
        (e.method.as_deref().map(str::to_owned), e.encryption)
    };
    for (name, method) in [
        ("a.zip", Some("Deflate")),
        ("a.tar.zst", Some("Zstandard")),
        ("a.tar", None),
        ("a.7z", Some("LZMA2")),
    ] {
        let archive = tmp.path().join(name);
        create(&archive, std::slice::from_ref(&top), None);
        assert_eq!(
            methods(&archive, "proj/a.txt"),
            (method.map(str::to_owned), None),
            "{name}"
        );
    }
    let zip = tmp.path().join("secret.zip");
    create(&zip, std::slice::from_ref(&top), Some("pw"));
    assert_eq!(
        methods(&zip, "proj/a.txt"),
        (Some("Deflate".to_owned()), Some("AES-256"))
    );
    let single = tmp.path().join("a.txt.xz");
    create(&single, &[top.join("a.txt")], None);
    assert_eq!(methods(&single, "a.txt"), (Some("LZMA2".to_owned()), None));
    // A legacy archive names its own methods.
    let lzh = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../formats/lha/tests/fixtures/explzh_723-h0_lh5.lzh");
    assert_eq!(methods(&lzh, "gpl-2"), (Some("lh5".to_owned()), None));
}

#[test]
fn split_volumes_round_trip() {
    let tmp = TempDir::new().unwrap();
    let top = tree(tmp.path());
    for (name, password) in [("split.7z", Some("pw")), ("split.tar.zst", None)] {
        let output = tmp.path().join(name);
        let opts = CreateOptions {
            password: password.map(|p| Arc::from(p.as_bytes())),
            volume_size: Some(100_000),
            ..CreateOptions::default()
        };
        let created = Engine::default()
            .create(&output, std::slice::from_ref(&top), &opts, &NoProgress)
            .unwrap();
        assert!(created.volumes >= 3, "{name}: {}", created.volumes);
        assert_eq!(created.path, volume_path(&output, 1));
        assert!(!output.exists());
        let sizes: Vec<u64> = (1..=created.volumes)
            .map(|n| fs::metadata(volume_path(&output, n)).unwrap().len())
            .collect();
        assert!(sizes[..sizes.len() - 1].iter().all(|&s| s == 100_000));
        assert_eq!(sizes.iter().sum::<u64>(), created.bytes_out);
        assert!(!volume_path(&output, created.volumes + 1).exists());

        let out = tmp.path().join("out");
        extract(&engine(password), &created.path, &out).unwrap();
        assert_eq!(
            fs::read(out.join("proj/noise.bin")).unwrap(),
            fs::read(top.join("noise.bin")).unwrap()
        );
        let open = engine(password)
            .open_location(&Location::new(&created.path), &none())
            .unwrap();
        assert_eq!(open.location().name(), name);
        assert_eq!(open.test(&none()).unwrap().files, 4);
        // Volumes cannot be rewritten in place.
        let err = engine(password)
            .edit(
                &created.path,
                &[EditOp::Delete(path("proj/a.txt"))],
                &EditOptions::default(),
                &none(),
            )
            .unwrap_err();
        assert!(matches!(err, Error::ReadOnly(_)), "{err}");
        if sevenzip() && password.is_some() {
            assert!(seven_test(&created.path, "pw"));
        }
        // Creating again does not clobber the volumes.
        let again = Engine::default()
            .create(&output, std::slice::from_ref(&top), &opts, &NoProgress)
            .unwrap_err();
        assert!(matches!(again, Error::Exists(_)), "{again}");
    }
}

#[test]
fn dms_unpacks_to_an_adf() {
    let dms =
        Path::new(env!("CARGO_MANIFEST_DIR")).join("../formats/amiga/tests/fixtures/modes.dms");
    let tmp = TempDir::new().unwrap();
    let out = tmp.path().join("out");
    extract(&Engine::default(), &dms, &out).unwrap();
    let names: Vec<String> = fs::read_dir(&out)
        .unwrap()
        .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
        .collect();
    assert_eq!(names, ["modes.adf"]);
    let index = Engine::default()
        .open_location(&Location::new(&dms), &none())
        .unwrap()
        .index(&none(), &mut |_| {})
        .unwrap();
    assert_eq!(index.entries[0].path.as_str(), "modes.adf");
}

fn header_state(archive: &Path, password: Option<&[u8]>) -> baler_core::Result<(bool, bool)> {
    let blob = baler_core::io::Blob::from_file(fs::File::open(archive)?)?;
    let index = baler_format_sevenz::SevenZIndex::open(
        blob.reader(),
        password,
        std::num::NonZeroUsize::new(2).unwrap(),
    )?;
    Ok((index.header_encrypted(), index.is_encrypted()))
}

#[test]
fn editing_keeps_the_header_encryption_state() {
    let tmp = TempDir::new().unwrap();
    let top = tree(tmp.path());
    let new = tmp.path().join("new.txt");
    fs::write(&new, "added later\n".repeat(100)).unwrap();

    // Encrypted header (baler's default with a password): stays encrypted.
    let hidden = tmp.path().join("hidden.7z");
    create(&hidden, std::slice::from_ref(&top), Some("pw"));
    assert_eq!(header_state(&hidden, Some(b"pw")).unwrap(), (true, true));
    add(&engine(Some("pw")), &hidden, &new).unwrap();
    assert!(header_state(&hidden, None).unwrap_err().is_password());
    assert_eq!(header_state(&hidden, Some(b"pw")).unwrap(), (true, true));

    // Plain header over encrypted data (`7z -mhe=off`): names stay readable.
    let plain = tmp.path().join("plain-header.7z");
    let mut out = baler_format_sevenz::SevenZOut::with_password(
        fs::File::create(&plain).unwrap(),
        baler_core::Level::Fastest,
        std::num::NonZeroUsize::new(2).unwrap(),
        Some(b"pw"),
    )
    .unwrap();
    out.set_header_encrypted(false);
    let mut w: Box<dyn baler_core::ArchiveWriter> = Box::new(out);
    let mut entry = baler_core::Entry::file(path("a.txt"), 12);
    entry.mode = Some(0o644);
    w.add_all(
        &[baler_core::SourceEntry {
            entry,
            data: baler_core::Data::Bytes(Arc::from(&b"secret text\n"[..])),
        }],
        &NoProgress,
    )
    .unwrap();
    w.finish().unwrap();
    assert_eq!(header_state(&plain, None).unwrap(), (false, true));
    add(&engine(Some("pw")), &plain, &new).unwrap();
    assert_eq!(header_state(&plain, None).unwrap(), (false, true));
    let index = engine(None)
        .open_location(&Location::new(&plain), &none())
        .unwrap()
        .index(&none(), &mut |_| {})
        .unwrap();
    for e in index.entries.iter().filter(|e| e.size > 0) {
        assert_eq!(e.encryption, Some("AES-256"), "{}", e.path);
    }
    let out = tmp.path().join("out");
    extract(&engine(Some("pw")), &plain, &out).unwrap();
    assert_eq!(fs::read(out.join("a.txt")).unwrap(), b"secret text\n");
    assert_eq!(
        fs::read(out.join("new.txt")).unwrap(),
        fs::read(&new).unwrap()
    );
    if sevenzip() {
        assert!(seven_test(&plain, "pw"));
        let listed = Command::new("7z").arg("l").arg(&plain).output().unwrap();
        assert!(listed.status.success(), "{listed:?}");
    }
}
