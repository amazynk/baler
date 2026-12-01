//! Disk images and file systems through the whole engine: detection (by content, with or
//! without a telling name), list, test, extract, nesting inside other archives and the
//! browsing API the GUI uses. The fixtures belong to the format crates (see each
//! `crates/formats/*/tests/fixtures/NOTICE`).

use std::{
    fs,
    io::Read,
    path::{Path, PathBuf},
    sync::{Arc, Mutex},
};

use baler_core::{ArchivePath, Format, NoProgress};
use baler_engine::{CreateOptions, Destination, Engine, ExtractOptions, Location, Nested};
use tempfile::TempDir;

fn none() -> Arc<dyn baler_core::Progress> {
    Arc::new(NoProgress)
}

/// Unpacks `crates/formats/<rel>.gz` into `dir` as `name`.
fn fixture(rel: &str, dir: &Path, name: &str) -> PathBuf {
    let src = Path::new(env!("CARGO_MANIFEST_DIR")).join(format!("../formats/{rel}.gz"));
    let mut raw = Vec::new();
    flate2::read::GzDecoder::new(fs::File::open(&src).unwrap())
        .read_to_end(&mut raw)
        .unwrap();
    let out = dir.join(name);
    fs::write(&out, raw).unwrap();
    out
}

fn list(engine: &Engine, archive: &Path) -> (Vec<Format>, Vec<String>) {
    let names = Mutex::new(Vec::new());
    let (layers, _) = engine
        .list(archive, &|l| {
            names.lock().unwrap().push(l.entry.path.to_string());
        })
        .unwrap();
    let mut names = names.into_inner().unwrap();
    names.sort();
    (layers, names)
}

fn extract(engine: &Engine, archive: &Path, dest: &Path) {
    engine
        .extract(
            archive,
            &Destination::Into(dest.to_owned()),
            ExtractOptions::default(),
            &none(),
        )
        .unwrap();
}

#[test]
#[allow(clippy::too_many_lines)] // one flat table of fixtures
fn every_kind_lists_tests_and_extracts() {
    let tmp = TempDir::new().unwrap();
    let engine = Engine::default();
    // (fixture, file name, layers, a file inside)
    let cases: &[(&str, &str, &[Format], &str)] = &[
        (
            "iso/tests/fixtures/rr_joliet.iso",
            "cd.iso",
            &[Format::Iso],
            "dir/sub/deep.txt",
        ),
        (
            "udf/tests/fixtures/udf.iso",
            "dvd.iso",
            &[Format::Udf],
            "dir/sub/deep.txt",
        ),
        (
            "fat/tests/fixtures/fat16.img",
            "floppy.img",
            &[Format::Fat],
            "dir/sub/deep.txt",
        ),
        (
            "fat/tests/fixtures/exfat.img",
            "stick.img",
            &[Format::ExFat],
            "dir/sub/deep.txt",
        ),
        (
            "ntfs/tests/fixtures/ntfs.img",
            "c.ntfs",
            &[Format::Ntfs],
            "dir/sub/deep.txt",
        ),
        (
            "ext/tests/fixtures/ext4.img",
            "root.ext4",
            &[Format::Ext],
            "dir/sub/deep.txt",
        ),
        (
            "squashfs/tests/fixtures/zstd.sqfs",
            "root.squashfs",
            &[Format::SquashFs],
            "dir/sub/deep.txt",
        ),
        (
            "hfs/tests/fixtures/hfsx.img",
            "mac.hfs",
            &[Format::Hfs],
            "dir/sub/deep.txt",
        ),
        (
            "dmg/tests/fixtures/hfsx.dmg",
            "app.dmg",
            &[Format::Hfs, Format::Dmg],
            "dir/sub/deep.txt",
        ),
        (
            "disk/tests/fixtures/gpt.img",
            "disk.img",
            &[Format::Gpt],
            "1.linux.ext/dir/sub/deep.txt",
        ),
        (
            "apfs/tests/fixtures/apfs.img",
            "mac.apfs",
            &[Format::Apfs],
            "Plain/dir/sub/deep.txt",
        ),
        (
            "dmg/tests/fixtures/apfs_gpt.dmg",
            "apfs.dmg",
            &[Format::Apfs, Format::Gpt, Format::Dmg],
            "dir/sub/deep.txt",
        ),
        (
            "vhd/tests/fixtures/dynamic.vhd",
            "vm.vhd",
            &[Format::Mbr, Format::Vhd],
            "2.fat/dir/sub/deep.txt",
        ),
        (
            "vhd/tests/fixtures/dynamic.vhdx",
            "vm.vhdx",
            &[Format::Gpt, Format::Vhdx],
            "0.EFI.fat/dir/sub/deep.txt",
        ),
    ];
    for &(rel, name, layers, inside) in cases {
        let image = fixture(rel, tmp.path(), name);
        let (got, names) = list(&engine, &image);
        assert_eq!(got, layers, "{name}");
        assert!(names.iter().any(|n| n == inside), "{name}: {names:?}");
        engine
            .test(&image, &none())
            .unwrap_or_else(|e| panic!("{name}: {e}"));
        let out = tmp.path().join(format!("{name}.out"));
        extract(&engine, &image, &out);
        assert_eq!(
            fs::read(out.join(inside)).unwrap(),
            b"deep file\n",
            "{name}"
        );
        // Detected by content alone, too.
        let anon = tmp.path().join("anonymous");
        fs::copy(&image, &anon).unwrap();
        assert_eq!(list(&engine, &anon).0, layers, "{name} without its name");
    }
}

#[test]
fn compressed_and_nested_images() {
    let tmp = TempDir::new().unwrap();
    let engine = Engine::default();
    // `.iso.gz`: a seekable image under a compression layer.
    let gz =
        Path::new(env!("CARGO_MANIFEST_DIR")).join("../formats/iso/tests/fixtures/joliet.iso.gz");
    let (layers, names) = list(&engine, &gz);
    assert_eq!(layers, [Format::Iso, Format::Gzip]);
    assert!(
        names.iter().any(|n| n == "Long File Name with spaces.txt"),
        "{names:?}"
    );

    // Images inside a zip, opened when recursing.
    let dir = tmp.path().join("images");
    fs::create_dir_all(&dir).unwrap();
    fixture("fat/tests/fixtures/fat12.img", &dir, "floppy.img");
    fixture("iso/tests/fixtures/plain.iso", &dir, "cd.iso");
    let zip = tmp.path().join("images.zip");
    engine
        .create(&zip, &[dir], &CreateOptions::default(), &NoProgress)
        .unwrap();
    let recursing = Engine {
        nested: Nested {
            recurse: true,
            ..Nested::default()
        },
        ..Engine::default()
    };
    let out = tmp.path().join("out");
    extract(&recursing, &zip, &out);
    let floppy = fs::read_dir(out.join("images"))
        .unwrap()
        .map(|e| e.unwrap().path())
        .collect::<Vec<_>>();
    let deep: Vec<_> = floppy
        .iter()
        .filter(|p| p.is_dir())
        .filter_map(|p| {
            [p.join("dir/sub/deep.txt"), p.join("DIR/SUB/DEEP.TXT")]
                .into_iter()
                .find(|f| f.exists())
        })
        .collect();
    assert_eq!(deep.len(), 2, "{floppy:?}");
    for f in deep {
        assert_eq!(fs::read(f).unwrap(), b"deep file\n");
    }
}

#[test]
fn browsing_partitions_and_nested_images() {
    let tmp = TempDir::new().unwrap();
    let image = fixture("disk/tests/fixtures/mbr.img", tmp.path(), "disk.img");
    let engine = Engine::default();
    let top = engine
        .open_location(&Location::new(&image), &none())
        .unwrap();
    assert_eq!(top.layers(), [Format::Mbr]);
    let index = top.index(&none(), &mut |_| {}).unwrap();
    let parts: Vec<_> = index
        .children(None)
        .map(|e| e.path.as_str().to_owned())
        .collect();
    assert_eq!(parts, ["0.fat", "1.img", "2.fat", "3.fat"]);
    let p = |s: &str| ArchivePath::new(s).unwrap();
    assert_eq!(
        top.read(&p("2.fat/hello.txt"), 100).unwrap(),
        b"hello world\n"
    );
    assert_eq!(index.get(&p("3.fat/big.bin")).unwrap().size, 40000);

    // An ISO inside a tar, browsed into.
    let dir = tmp.path().join("cd");
    fs::create_dir_all(&dir).unwrap();
    fixture("iso/tests/fixtures/rr_joliet.iso", &dir, "cd.iso");
    let tar = tmp.path().join("cd.tar");
    engine
        .create(&tar, &[dir], &CreateOptions::default(), &NoProgress)
        .unwrap();
    let outer = engine.open_location(&Location::new(&tar), &none()).unwrap();
    let index = outer.index(&none(), &mut |_| {}).unwrap();
    assert_eq!(
        index.get(&p("cd/cd.iso")).unwrap().archive,
        Some(Format::Iso)
    );
    let iso = outer.open_nested(&p("cd/cd.iso"), &none()).unwrap();
    assert_eq!(iso.layers(), [Format::Iso]);
    assert_eq!(iso.read(&p("[BOOT]/Boot-NoEmul.img"), 4).unwrap(), b"BBBB");
    assert_eq!(
        iso.read(&p("dir/sub/deep.txt"), 100).unwrap(),
        b"deep file\n"
    );
}

#[test]
fn unreadable_images_say_why() {
    let tmp = TempDir::new().unwrap();
    let engine = Engine::default();
    // A differencing disk without its parent.
    let diff = fixture("vhd/tests/fixtures/child.vhd", tmp.path(), "child.vhd");
    let err = engine.list(&diff, &|_| {}).unwrap_err();
    assert!(err.to_string().contains("differencing"), "{err}");
    assert!(err.to_string().contains("dynamic.vhd"), "{err}");
    let junk = tmp.path().join("junk.iso");
    fs::write(&junk, vec![0u8; 70_000]).unwrap();
    assert!(engine.list(&junk, &|_| {}).is_err());
}

/// Differencing disks read through their parents beside them; from inside an archive
/// (no directory to look in) they fail clearly.
#[test]
fn differencing_disks_find_their_parents() {
    let tmp = TempDir::new().unwrap();
    let engine = Engine::default();
    let dir = tmp.path().join("vms");
    fs::create_dir_all(&dir).unwrap();
    for name in [
        "dynamic.vhd",
        "child.vhd",
        "grandchild.vhd",
        "dynamic.vhdx",
        "child.vhdx",
    ] {
        fixture(&format!("vhd/tests/fixtures/{name}"), &dir, name);
    }
    for name in [
        "plain.qcow2",
        "child.qcow2",
        "sparse.vmdk",
        "snap.vmdk",
        "split.vmdk",
        "split-s001.vmdk",
    ] {
        fixture(&format!("vdisk/tests/fixtures/{name}"), &dir, name);
    }
    let p = |s: &str| ArchivePath::new(s).unwrap();
    for (name, layers, file, want) in [
        (
            "child.vhd",
            [Format::Mbr, Format::Vhd],
            "0.fat/hello.txt",
            &b"HELLO WORLD\n"[..],
        ),
        (
            "grandchild.vhd",
            [Format::Mbr, Format::Vhd],
            "0.fat/dir/sub/deep.txt",
            b"DEEP FILE\n",
        ),
        (
            "child.vhdx",
            [Format::Gpt, Format::Vhdx],
            "0.EFI.fat/hello.txt",
            b"HELLO WORLD\n",
        ),
        (
            "child.qcow2",
            [Format::Mbr, Format::Qcow2],
            "0.fat/hello.txt",
            b"hello child\n",
        ),
        (
            "snap.vmdk",
            [Format::Mbr, Format::Vmdk],
            "0.fat/hello.txt",
            b"hello child\n",
        ),
        (
            "split.vmdk",
            [Format::Gpt, Format::Vmdk],
            "0.EFI.fat/hello.txt",
            b"hello world\n",
        ),
    ] {
        let image = dir.join(name);
        let top = engine
            .open_location(&Location::new(&image), &none())
            .unwrap();
        assert_eq!(top.layers(), layers, "{name}");
        assert_eq!(top.read(&p(file), 100).unwrap(), want, "{name}");
        engine
            .test(&image, &none())
            .unwrap_or_else(|e| panic!("{name}: {e}"));
    }
    // Inside a tar, with its parent right beside it: still no directory to look in.
    let tar = tmp.path().join("vms.tar");
    engine
        .create(&tar, &[dir], &CreateOptions::default(), &NoProgress)
        .unwrap();
    let outer = engine.open_location(&Location::new(&tar), &none()).unwrap();
    let err = outer
        .open_nested(&p("vms/child.vhd"), &none())
        .err()
        .unwrap();
    assert!(err.to_string().contains("inside an archive"), "{err}");
    for name in ["vms/child.qcow2", "vms/snap.vmdk", "vms/split.vmdk"] {
        let err = outer.open_nested(&p(name), &none()).err().unwrap();
        assert!(
            err.to_string().contains("inside an archive"),
            "{name}: {err}"
        );
    }
}

/// Gzips `raw` to `dir/name`, as a tool would that knows nothing about disk images.
fn gzip_to(raw: &[u8], dir: &Path, name: &str) -> PathBuf {
    use std::io::Write;
    let out = dir.join(name);
    let mut gz = flate2::write::GzEncoder::new(
        fs::File::create(&out).unwrap(),
        flate2::Compression::default(),
    );
    gz.write_all(raw).unwrap();
    gz.finish().unwrap();
    out
}

/// Finds `rel` below any directory under `root`, wherever the walk mounted the image.
fn find_below(root: &Path, rel: &str) -> Option<PathBuf> {
    let direct = root.join(rel);
    if direct.is_file() {
        return Some(direct);
    }
    fs::read_dir(root)
        .ok()?
        .filter_map(|e| e.ok().map(|e| e.path()))
        .filter(|p| p.is_dir())
        .find_map(|p| find_below(&p, rel))
}

/// ext and HFS+ keep their signatures past the 512 bytes sniffed per layer (at 1 KiB): the
/// engine takes a second look when the head is blank, so a bare image is found under a
/// compression layer whatever its name, and nested inside an archive.
#[test]
fn ext_and_hfs_under_compression_and_nested() {
    let tmp = TempDir::new().unwrap();
    let engine = Engine::default();
    let p = |s: &str| ArchivePath::new(s).unwrap();
    let cases = [
        ("ext/tests/fixtures/ext2.img", Format::Ext),
        ("ext/tests/fixtures/ext4.img", Format::Ext),
        ("hfs/tests/fixtures/hfsx.img", Format::Hfs),
    ];
    for (i, (rel, kind)) in cases.into_iter().enumerate() {
        let work = tmp.path().join(i.to_string());
        fs::create_dir_all(&work).unwrap();
        let raw = fs::read(fixture(rel, &work, "raw")).unwrap();

        // `.img.gz` and a name that tells nothing at all.
        for name in ["disk.img.gz", "blob.gz", "anonymous"] {
            let gz = gzip_to(&raw, &work, name);
            let (layers, names) = list(&engine, &gz);
            assert_eq!(layers, [kind, Format::Gzip], "{rel} as {name}");
            assert!(
                names.iter().any(|n| n == "dir/sub/deep.txt"),
                "{rel}: {names:?}"
            );
        }
        let gz = work.join("disk.img.gz");
        engine
            .test(&gz, &none())
            .unwrap_or_else(|e| panic!("{rel}: {e}"));
        let out = work.join("out");
        extract(&engine, &gz, &out);
        assert_eq!(
            fs::read(out.join("dir/sub/deep.txt")).unwrap(),
            b"deep file\n",
            "{rel}"
        );

        nested_images(&engine, &work, &raw, rel);

        // Browsing (the GUI): the raw image in the tar is marked as an archive and opens.
        let outer = engine
            .open_location(&Location::new(work.join("nest.tar")), &none())
            .unwrap();
        let index = outer.index(&none(), &mut |_| {}).unwrap();
        assert_eq!(
            index.get(&p("d/disk.img")).unwrap().archive,
            Some(kind),
            "{rel}"
        );
        let inner = outer.open_nested(&p("d/disk.img"), &none()).unwrap();
        assert_eq!(inner.layers(), [kind]);
        assert_eq!(
            inner.read(&p("dir/sub/deep.txt"), 100).unwrap(),
            b"deep file\n"
        );
    }
}

/// `raw` nested under names that say nothing: as is in a tar, gzipped in a zip; listed and
/// extracted recursively. Leaves `work/nest.tar` behind.
fn nested_images(engine: &Engine, work: &Path, raw: &[u8], rel: &str) {
    let recursing = Engine {
        nested: Nested {
            recurse: true,
            ..Nested::default()
        },
        ..Engine::default()
    };
    let dir = work.join("d");
    fs::create_dir_all(&dir).unwrap();
    fs::write(dir.join("disk.img"), raw).unwrap();
    gzip_to(raw, &dir, "disk.bin.gz");
    for outer in ["nest.tar", "nest.zip"] {
        let archive = work.join(outer);
        engine
            .create(
                &archive,
                std::slice::from_ref(&dir),
                &CreateOptions::default(),
                &NoProgress,
            )
            .unwrap();
        let names = Mutex::new(Vec::new());
        recursing
            .list(&archive, &|l| {
                names.lock().unwrap().push(l.entry.path.to_string());
            })
            .unwrap();
        let names = names.into_inner().unwrap();
        for image in ["d/disk.img", "d/disk.bin"] {
            assert!(
                names
                    .iter()
                    .any(|n| n.starts_with(image) && n.ends_with("/dir/sub/deep.txt")),
                "{rel}: {image} in {outer}: {names:?}"
            );
        }

        let out = work.join(format!("{outer}.out"));
        extract(&recursing, &archive, &out);
        let found: Vec<_> = fs::read_dir(out.join("d"))
            .unwrap()
            .map(|e| e.unwrap().path())
            .filter(|p| p.is_dir())
            .filter_map(|p| find_below(&p, "dir/sub/deep.txt"))
            .collect();
        assert_eq!(
            found.len(),
            2,
            "{rel} in {outer}: {:?}",
            fs::read_dir(out.join("d")).unwrap().collect::<Vec<_>>()
        );
        for f in found {
            assert_eq!(fs::read(f).unwrap(), b"deep file\n");
        }
    }
}

/// Encrypted DMGs ask for the password (the GUI prompts on this error); sparse images and
/// sparse bundles (a directory) open like any image.
#[test]
fn encrypted_and_sparse_dmgs() {
    let tmp = TempDir::new().unwrap();
    let engine = Engine::default();
    let p = |s: &str| ArchivePath::new(s).unwrap();
    let image = fixture("dmg/tests/fixtures/aes256.dmg", tmp.path(), "secret.dmg");
    let err = engine.list(&image, &|_| {}).unwrap_err();
    assert!(
        matches!(err, baler_core::Error::PasswordRequired { .. }),
        "{err}"
    );
    let wrong = Engine {
        password: Some(Arc::from(&b"nope"[..])),
        ..Engine::default()
    };
    assert!(wrong.list(&image, &|_| {}).unwrap_err().is_password());
    let right = Engine {
        password: Some(Arc::from(&b"baler secret"[..])),
        ..Engine::default()
    };
    let (layers, names) = list(&right, &image);
    assert_eq!(layers, [Format::Fat, Format::Dmg]);
    assert!(names.iter().any(|n| n == "dir/sub/deep.txt"), "{names:?}");
    let top = right
        .open_location(&Location::new(&image), &none())
        .unwrap();
    assert_eq!(top.read(&p("hello.txt"), 100).unwrap(), b"hello world\n");

    // As macOS 27 makes them (the key wrapped with AES): a FAT volume in a partition map.
    for name in ["hdiutil-aes128.dmg", "hdiutil-aes256.dmg"] {
        let image = fixture(&format!("dmg/tests/fixtures/{name}"), tmp.path(), name);
        assert!(wrong.list(&image, &|_| {}).unwrap_err().is_password());
        let (layers, _) = list(&right, &image);
        assert_eq!(layers, [Format::Fat, Format::Mbr, Format::Dmg], "{name}");
        let top = right
            .open_location(&Location::new(&image), &none())
            .unwrap();
        assert_eq!(
            top.read(&p("hello.txt"), 100).unwrap(),
            b"hello from an encrypted image\n",
            "{name}"
        );
    }

    let sparse = fixture("dmg/tests/fixtures/small.sparseimage", tmp.path(), "anon");
    let (layers, names) = list(&engine, &sparse);
    assert_eq!(layers, [Format::Fat, Format::Dmg]);
    assert!(names.iter().any(|n| n == "hello.txt"), "{names:?}");

    // A sparse bundle: the image's bytes in 64 KiB band files (all-zero ones missing).
    let raw = fs::read(fixture(
        "dmg/tests/fixtures/small.img",
        tmp.path(),
        "small.img",
    ))
    .unwrap();
    let bundle = tmp.path().join("disk.sparsebundle");
    fs::create_dir_all(bundle.join("bands")).unwrap();
    fs::write(
        bundle.join("Info.plist"),
        format!(
            "<plist version=\"1.0\"><dict><key>band-size</key><integer>65536</integer>\
             <key>diskimage-bundle-type</key><string>com.apple.diskimage.sparsebundle</string>\
             <key>size</key><integer>{}</integer></dict></plist>",
            raw.len()
        ),
    )
    .unwrap();
    for (i, band) in raw.chunks(65536).enumerate() {
        if band.iter().any(|&b| b != 0) {
            fs::write(bundle.join("bands").join(format!("{i:x}")), band).unwrap();
        }
    }
    assert!(baler_engine::is_disk_bundle(&bundle));
    let (layers, names) = list(&engine, &bundle);
    assert_eq!(layers, [Format::Fat, Format::Dmg]);
    assert!(names.iter().any(|n| n == "dir/sub/deep.txt"), "{names:?}");
    let out = tmp.path().join("out");
    extract(&engine, &bundle, &out);
    assert_eq!(
        fs::read(out.join("dir/sub/deep.txt")).unwrap(),
        b"deep file\n"
    );
}

/// FAT short names in an OEM code page: guessed, or as the name-charset override says.
#[test]
fn fat_short_names_follow_the_name_charset() {
    let tmp = TempDir::new().unwrap();
    let image = fixture("fat/tests/fixtures/cp866.img", tmp.path(), "ru.img");
    let (_, names) = list(&Engine::default(), &image);
    assert!(names.iter().any(|n| n == "ПАПКА/ФАЙЛ.TXT"), "{names:?}");
    let latin = Engine {
        name_charset: Some(baler_engine::Charset::CP437),
        ..Engine::default()
    };
    let (_, names) = list(&latin, &image);
    assert!(!names.iter().any(|n| n == "ПАПКА/ФАЙЛ.TXT"), "{names:?}");
    assert_eq!(names.len(), 4, "{names:?}");
}

/// An encrypted APFS volume extracts as an empty folder with a warning saying why, the
/// other volumes as usual; snapshots show below `@snapshots` of their volume.
#[test]
fn apfs_encrypted_volumes_warn_and_snapshots_extract() {
    let tmp = TempDir::new().unwrap();
    let engine = Engine::default();
    let image = fixture("apfs/tests/fixtures/apfs.img", tmp.path(), "mac.apfs");
    let out = tmp.path().join("out");
    let done = engine
        .extract(
            &image,
            &Destination::Into(out.clone()),
            ExtractOptions::default(),
            &none(),
        )
        .unwrap();
    assert!(
        done.report
            .warnings
            .iter()
            .any(|w| w.contains("`Locked`") && w.contains("encrypted APFS volumes")),
        "{:?}",
        done.report.warnings
    );
    assert_eq!(
        fs::read(out.join("Plain/dir/sub/deep.txt")).unwrap(),
        b"deep file\n"
    );
    assert_eq!(fs::read_dir(out.join("Locked")).unwrap().count(), 0);

    let image = fixture("apfs/tests/fixtures/apfs_snap.img", tmp.path(), "snap.apfs");
    let (_, names) = list(&engine, &image);
    assert!(
        names
            .iter()
            .any(|n| n == "@snapshots/before update/old/notes.txt"),
        "{names:?}"
    );
    let out = tmp.path().join("snap");
    extract(&engine, &image, &out);
    assert_eq!(
        fs::read(out.join("dir/sub/deep.txt")).unwrap(),
        b"deep file\n"
    );
    assert_eq!(
        fs::read(out.join("@snapshots/before update/hello.txt")).unwrap(),
        b"hello from the snapshot\n"
    );
}

/// Old and split DMGs through the engine: a v1-encrypted image with its password, tables
/// in a resource fork, and a segmented image opened from its first segment on disk.
#[test]
fn v1_encrypted_resource_fork_and_segmented_dmgs() {
    let tmp = TempDir::new().unwrap();
    let right = Engine {
        password: Some(Arc::from(&b"baler secret"[..])),
        ..Engine::default()
    };
    let image = fixture("dmg/tests/fixtures/v1.dmg", tmp.path(), "old.dmg");
    let (layers, names) = list(&right, &image);
    assert_eq!(layers, [Format::Fat, Format::Dmg]);
    assert!(names.iter().any(|n| n == "dir/sub/deep.txt"), "{names:?}");
    let engine = Engine::default();
    let image = fixture("dmg/tests/fixtures/rsrc.dmg", tmp.path(), "rsrc.dmg");
    let out = tmp.path().join("rsrc");
    extract(&engine, &image, &out);
    assert_eq!(
        fs::read(out.join("dir/sub/deep.txt")).unwrap(),
        b"deep file\n"
    );
    for part in ["seg.002.dmgpart", "seg.003.dmgpart"] {
        fixture(&format!("dmg/tests/fixtures/{part}"), tmp.path(), part);
    }
    let image = fixture("dmg/tests/fixtures/seg.dmg", tmp.path(), "seg.dmg");
    let out = tmp.path().join("seg");
    extract(&engine, &image, &out);
    assert_eq!(fs::read(out.join("hello.txt")).unwrap(), b"hello world\n");
    fs::remove_file(tmp.path().join("seg.002.dmgpart")).unwrap();
    let err = engine.list(&image, &|_| {}).unwrap_err();
    assert!(err.to_string().contains("segment 2 of 3"), "{err}");
}
