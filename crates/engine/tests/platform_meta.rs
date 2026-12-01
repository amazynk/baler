//! Metadata round trips through tar: xattrs, sparse files, special bits. Skips the parts the
//! test machine's file system cannot do (no user xattrs on tmpfs before Linux 6.6, no holes).

#![cfg(any(target_os = "linux", target_os = "macos"))]

use std::{
    fs,
    io::{Seek, SeekFrom, Write},
    os::unix::fs::{MetadataExt, PermissionsExt},
    sync::Arc,
};

use baler_core::{ArchivePath, NoProgress, Progress};
use baler_engine::{
    CreateOptions, Destination, Engine, ExtractOptions, Location, MetaOptions, Selection,
};

fn progress() -> Arc<dyn Progress> {
    Arc::new(NoProgress)
}

#[test]
fn tar_keeps_xattrs_holes_and_special_bits() {
    let dir = tempfile::tempdir().unwrap();
    let src = dir.path().join("src");
    fs::create_dir(&src).unwrap();

    let plain = src.join("plain.txt");
    fs::write(&plain, b"hello").unwrap();
    let xattrs = xattr::set(&plain, "user.baler.test", b"value").is_ok();

    let sparse = src.join("sparse.img");
    let mut f = fs::File::create(&sparse).unwrap();
    f.write_all(b"start").unwrap();
    f.seek(SeekFrom::Start(16 << 20)).unwrap();
    f.write_all(b"end").unwrap();
    drop(f);
    let holes = fs::metadata(&sparse).unwrap().blocks() * 512 < 16 << 20;

    let suid = src.join("tool");
    fs::write(&suid, b"#!/bin/sh\n").unwrap();
    fs::set_permissions(&suid, fs::Permissions::from_mode(0o4755)).unwrap();

    let engine = Engine::default();
    let archive = dir.path().join("out.tar");
    let opts = CreateOptions {
        meta: MetaOptions {
            xattrs: true,
            ..MetaOptions::default()
        },
        ..CreateOptions::default()
    };
    engine
        .create(&archive, std::slice::from_ref(&src), &opts, &NoProgress)
        .unwrap();
    if holes {
        // The 16 MiB hole is not stored.
        assert!(fs::metadata(&archive).unwrap().len() < 1 << 20);
    }

    for special in [false, true] {
        let out = dir.path().join(format!("out-{special}"));
        let opts = ExtractOptions {
            special_bits: special,
            ..ExtractOptions::default()
        };
        engine
            .extract(&archive, &Destination::Into(out.clone()), opts, &progress())
            .unwrap();
        let got = out.join("src");
        assert_eq!(fs::read(got.join("plain.txt")).unwrap(), b"hello");
        if xattrs {
            assert_eq!(
                xattr::get(got.join("plain.txt"), "user.baler.test").unwrap(),
                Some(b"value".to_vec())
            );
        }
        let img = fs::read(got.join("sparse.img")).unwrap();
        assert_eq!(img.len(), (16 << 20) + 3);
        assert_eq!(&img[..5], b"start");
        assert_eq!(&img[16 << 20..], b"end");
        assert!(img[5..16 << 20].iter().all(|&b| b == 0));
        if holes {
            let blocks = fs::metadata(got.join("sparse.img")).unwrap().blocks();
            assert!(blocks * 512 < 1 << 20, "extracted file is not sparse");
        }
        let mode = fs::metadata(got.join("tool")).unwrap().permissions().mode() & 0o7777;
        assert_eq!(mode, if special { 0o4755 } else { 0o755 });
    }
}

#[test]
fn xattrs_can_be_skipped() {
    let dir = tempfile::tempdir().unwrap();
    let src = dir.path().join("a.txt");
    fs::write(&src, b"x").unwrap();
    if xattr::set(&src, "user.baler.skip", b"1").is_err() {
        return;
    }
    let engine = Engine::default();
    let archive = dir.path().join("a.tar.gz");
    let opts = CreateOptions {
        meta: MetaOptions {
            xattrs: true,
            ..MetaOptions::default()
        },
        ..CreateOptions::default()
    };
    engine.create(&archive, &[src], &opts, &NoProgress).unwrap();
    let out = dir.path().join("out");
    let opts = ExtractOptions {
        xattrs: false,
        ..ExtractOptions::default()
    };
    engine
        .extract(&archive, &Destination::Into(out.clone()), opts, &progress())
        .unwrap();
    assert_eq!(
        xattr::get(out.join("a.txt"), "user.baler.skip").unwrap(),
        None
    );
}

/// `baler add` records what `baler c` does: xattrs when asked, holes of sparse files.
#[test]
fn edit_add_records_metadata_like_create() {
    use baler_engine::{EditOp, EditOptions};
    let dir = tempfile::tempdir().unwrap();
    let first = dir.path().join("first.txt");
    fs::write(&first, b"1").unwrap();
    let engine = Engine::default();
    let archive = dir.path().join("out.tar");
    engine
        .create(&archive, &[first], &CreateOptions::default(), &NoProgress)
        .unwrap();

    let added = dir.path().join("added.txt");
    fs::write(&added, b"2").unwrap();
    let xattrs = xattr::set(&added, "user.baler.added", b"yes").is_ok();
    let sparse = dir.path().join("added.img");
    let mut f = fs::File::create(&sparse).unwrap();
    f.write_all(b"a").unwrap();
    f.seek(SeekFrom::Start(16 << 20)).unwrap();
    f.write_all(b"z").unwrap();
    drop(f);
    let holes = fs::metadata(&sparse).unwrap().blocks() * 512 < 16 << 20;

    let add = |options: &EditOptions| {
        let op = EditOp::Add {
            sources: vec![added.clone(), sparse.clone()],
            into: None,
        };
        engine.edit(&archive, &[op], options, &progress()).unwrap();
    };
    let extract = |name: &str| {
        let out = dir.path().join(name);
        engine
            .extract(
                &archive,
                &Destination::Into(out.clone()),
                ExtractOptions::default(),
                &progress(),
            )
            .unwrap();
        out
    };

    // The defaults (like `baler c`): holes kept, no xattrs.
    add(&EditOptions::default());
    if holes {
        assert!(fs::metadata(&archive).unwrap().len() < 1 << 20);
    }
    let out = extract("plain");
    assert_eq!(fs::read(out.join("added.txt")).unwrap(), b"2");
    assert_eq!(
        fs::metadata(out.join("added.img")).unwrap().len(),
        (16 << 20) + 1
    );
    if xattrs {
        assert_eq!(
            xattr::get(out.join("added.txt"), "user.baler.added").unwrap(),
            None
        );
    }

    // With xattrs asked for, as `baler add --xattrs`.
    let with_xattrs = EditOptions {
        conflict: baler_engine::Conflict::Replace,
        meta: MetaOptions {
            xattrs: true,
            ..MetaOptions::default()
        },
        ..EditOptions::default()
    };
    add(&with_xattrs);
    let out = extract("xattrs");
    if xattrs {
        assert_eq!(
            xattr::get(out.join("added.txt"), "user.baler.added").unwrap(),
            Some(b"yes".to_vec())
        );
    }
    if holes {
        let blocks = fs::metadata(out.join("added.img")).unwrap().blocks();
        assert!(blocks * 512 < 1 << 20, "added sparse file lost its holes");
    }
}

/// Listings and the index leave `__MACOSX` out and count it, and a selected file brings
/// its attributes along. `archive` is `docs.zip` or `docs.7z` of [`apple_double_in_zip_and_7z`].
fn mac_metadata_in_listings(dir: &std::path::Path, archive: &std::path::Path, name: &str) {
    let engine = Engine::default();
    let list = |engine: &Engine| {
        let names = std::sync::Mutex::new(Vec::new());
        let listing = engine
            .list_all(
                archive,
                &|l| names.lock().unwrap().push(l.entry.path.to_string()),
                None,
            )
            .unwrap();
        let mut names = names.into_inner().unwrap();
        names.sort();
        (names, listing.mac_metadata)
    };
    // Listed as extracted: without the metadata, which is counted.
    assert_eq!(
        list(&engine),
        (
            vec![
                "docs".to_owned(),
                "docs/note.txt".to_owned(),
                "docs/plain.txt".to_owned()
            ],
            1
        ),
        "{name}"
    );
    let all = Engine {
        mac_metadata: true,
        ..Engine::default()
    };
    assert_eq!(
        list(&all),
        (
            vec![
                "__MACOSX".to_owned(),
                "__MACOSX/docs".to_owned(),
                "__MACOSX/docs/._note.txt".to_owned(),
                "docs".to_owned(),
                "docs/note.txt".to_owned(),
                "docs/plain.txt".to_owned()
            ],
            0
        ),
        "{name}"
    );
    // The same in the index a window shows, and a selected file brings its
    // attributes, also when it is extracted without its folder.
    let open = |engine: &Engine| {
        engine
            .open_location(&Location::new(archive), &progress())
            .unwrap()
    };
    let index = open(&engine).index(&progress(), &mut |_| {}).unwrap();
    assert_eq!((index.entries.len(), index.mac_metadata), (3, 1), "{name}");
    assert_eq!(index.children(None).count(), 1, "{name}");
    let index = open(&all).index(&progress(), &mut |_| {}).unwrap();
    assert_eq!((index.entries.len(), index.mac_metadata), (6, 0), "{name}");
    let note = ArchivePath::new("docs/note.txt").unwrap();
    for base in [None, Some("docs")] {
        let picked = dir.join(format!("{name}-picked-{}", base.is_some()));
        let mut selection = Selection::new([note.clone()]);
        if let Some(base) = base {
            selection = selection.relative_to(ArchivePath::new(base).unwrap());
        }
        let done = open(&engine)
            .extract(
                &selection,
                &Destination::Into(picked.clone()),
                ExtractOptions::default(),
                &progress(),
            )
            .unwrap();
        assert_eq!(done.report.files, 1, "{name}");
        let file = picked.join(if base.is_some() {
            "note.txt"
        } else {
            "docs/note.txt"
        });
        assert_eq!(fs::read(&file).unwrap(), b"text");
        assert!(!picked.join("__MACOSX").exists(), "{name}");
        if cfg!(target_os = "macos") {
            assert_eq!(
                xattr::get(&file, "user.baler.ad").unwrap(),
                Some(b"kept".to_vec()),
                "{name} {base:?}"
            );
        }
    }
}

/// `--apple-double`: zip and 7z keep xattrs as `__MACOSX/._name`, which extraction hides
/// (or turns back into xattrs on macOS) unless asked to keep them.
#[test]
fn apple_double_in_zip_and_7z() {
    let dir = tempfile::tempdir().unwrap();
    let src = dir.path().join("docs");
    fs::create_dir(&src).unwrap();
    let file = src.join("note.txt");
    fs::write(&file, b"text").unwrap();
    fs::write(src.join("plain.txt"), b"no attributes").unwrap();
    if xattr::set(&file, "user.baler.ad", b"kept").is_err() {
        return;
    }
    let engine = Engine::default();
    for name in ["docs.zip", "docs.7z"] {
        let archive = dir.path().join(name);
        let opts = CreateOptions {
            meta: MetaOptions {
                apple_double: true,
                ..MetaOptions::default()
            },
            ..CreateOptions::default()
        };
        engine
            .create(&archive, std::slice::from_ref(&src), &opts, &NoProgress)
            .unwrap();
        mac_metadata_in_listings(dir.path(), &archive, name);

        let hidden = dir.path().join(format!("{name}-hidden"));
        engine
            .extract(
                &archive,
                &Destination::Into(hidden.clone()),
                ExtractOptions::default(),
                &progress(),
            )
            .unwrap();
        assert!(!hidden.join("__MACOSX").exists(), "{name}");
        assert_eq!(fs::read(hidden.join("docs/note.txt")).unwrap(), b"text");
        if cfg!(target_os = "macos") {
            assert_eq!(
                xattr::get(hidden.join("docs/note.txt"), "user.baler.ad").unwrap(),
                Some(b"kept".to_vec())
            );
        }

        let kept = dir.path().join(format!("{name}-kept"));
        let opts = ExtractOptions {
            keep_apple_double: true,
            ..ExtractOptions::default()
        };
        engine
            .extract(
                &archive,
                &Destination::Into(kept.clone()),
                opts,
                &progress(),
            )
            .unwrap();
        let sidecar = fs::read(kept.join("__MACOSX/docs/._note.txt")).unwrap();
        let attrs = baler_core::appledouble::decode(&sidecar).unwrap();
        assert!(
            attrs.contains(&("user.baler.ad".to_owned(), b"kept".to_vec())),
            "{attrs:?}"
        );
    }
}

/// A tar as macOS `tar` writes it: an `AppleDouble` `._name` entry before each entry that
/// has attributes. They are metadata, not content: a tar of one folder comes out as that
/// folder, not wrapped in another because of the `._folder` beside it.
#[test]
fn apple_double_beside_entries_in_tar() {
    let dir = tempfile::tempdir().unwrap();
    let from = dir.path().join("from");
    let docs = from.join("docs");
    fs::create_dir_all(&docs).unwrap();
    let sidecar =
        baler_core::appledouble::encode(&[("user.baler.ad".to_owned(), b"kept".to_vec())]).unwrap();
    fs::write(from.join("._docs"), &sidecar).unwrap();
    fs::write(docs.join("._note.txt"), &sidecar).unwrap();
    fs::write(docs.join("note.txt"), b"text").unwrap();
    let engine = Engine::default();
    let archive = dir.path().join("mac.tar");
    engine
        .create(
            &archive,
            &[from.join("._docs"), docs],
            &CreateOptions::default(),
            &NoProgress,
        )
        .unwrap();

    // An orphan: its file is not in the archive, so it is a file of its own.
    fs::write(from.join("._gone"), &sidecar).unwrap();
    let with_orphan = dir.path().join("orphan.tar");
    engine
        .create(
            &with_orphan,
            &[from.join("._docs"), from.join("._gone"), from.join("docs")],
            &CreateOptions::default(),
            &NoProgress,
        )
        .unwrap();
    for (archive, want, hidden) in [
        (&archive, vec!["docs", "docs/note.txt"], 2),
        // It is listed once the whole archive has gone by without its file.
        (&with_orphan, vec!["docs", "docs/note.txt", "._gone"], 2),
    ] {
        let names = std::sync::Mutex::new(Vec::new());
        let listing = engine
            .list_all(
                archive,
                &|l| names.lock().unwrap().push(l.entry.path.to_string()),
                None,
            )
            .unwrap();
        assert_eq!(names.into_inner().unwrap(), want);
        assert_eq!(listing.mac_metadata, hidden);
    }

    let out = dir.path().join("out");
    fs::create_dir(&out).unwrap();
    let got = engine
        .extract(
            &archive,
            &Destination::Smart(out.clone()),
            ExtractOptions::default(),
            &progress(),
        )
        .unwrap();
    assert_eq!(got.path, out.join("docs"));
    assert!(got.report.warnings.is_empty(), "{:?}", got.report.warnings);
    assert_eq!(got.report.files, 1);
    assert_eq!(fs::read(out.join("docs/note.txt")).unwrap(), b"text");
    assert!(!out.join("docs/._note.txt").exists());
    if cfg!(target_os = "macos") {
        for name in ["docs", "docs/note.txt"] {
            assert_eq!(
                xattr::get(out.join(name), "user.baler.ad").unwrap(),
                Some(b"kept".to_vec()),
                "{name}"
            );
        }
    }

    let kept = dir.path().join("kept");
    fs::create_dir(&kept).unwrap();
    let opts = ExtractOptions {
        keep_apple_double: true,
        ..ExtractOptions::default()
    };
    let got = engine
        .extract(
            &archive,
            &Destination::Smart(kept.clone()),
            opts,
            &progress(),
        )
        .unwrap();
    assert_eq!(got.path, kept.join("mac"));
    assert_eq!(fs::read(kept.join("mac/._docs")).unwrap(), sidecar);
    assert_eq!(fs::read(kept.join("mac/docs/._note.txt")).unwrap(), sidecar);
}
