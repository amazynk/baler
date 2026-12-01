use std::{
    fs,
    io::Write,
    path::{Path, PathBuf},
    process::Command,
    sync::{Arc, Mutex},
};

use baler_core::NoProgress;
use baler_engine::{CreateOptions, Destination, Engine, ExtractOptions, Nested};
use tempfile::TempDir;

fn none() -> Arc<dyn baler_core::Progress> {
    Arc::new(NoProgress)
}

fn engine() -> Engine {
    Engine::default()
}

fn recursive(max_depth: usize) -> Engine {
    Engine {
        nested: Nested {
            recurse: true,
            max_depth,
            ..Nested::default()
        },
        ..Engine::default()
    }
}

fn pseudo_random(len: usize, seed: u64) -> Vec<u8> {
    let mut x = seed | 1;
    (0..len)
        .map(|_| {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            (x >> 32) as u8
        })
        .collect()
}

/// A tree with small, large (> pipeline threshold), empty and incompressible files.
fn sample_tree(root: &Path) -> PathBuf {
    let top = root.join("project");
    fs::create_dir_all(top.join("src/deep/er")).unwrap();
    fs::create_dir_all(top.join("empty-dir")).unwrap();
    fs::write(top.join("README.md"), "# hello\n".repeat(100)).unwrap();
    fs::write(top.join("src/main.rs"), "fn main() {}\n").unwrap();
    fs::write(top.join("src/deep/er/empty"), "").unwrap();
    fs::write(
        top.join("src/big.log"),
        "log line with some repetition 0123456789\n".repeat(80_000),
    )
    .unwrap();
    fs::write(top.join("noise.bin"), pseudo_random(300_000, 7)).unwrap();
    #[cfg(unix)]
    std::os::unix::fs::symlink("src/main.rs", top.join("link-to-main")).unwrap();
    top
}

fn assert_same_tree(a: &Path, b: &Path) {
    let list = |root: &Path| {
        let mut v: Vec<_> = walkdir(root)
            .into_iter()
            .map(|p| p.strip_prefix(root).unwrap().to_owned())
            .collect();
        v.sort();
        v
    };
    let (la, lb) = (list(a), list(b));
    assert_eq!(la, lb, "tree listing differs");
    for rel in la {
        let (pa, pb) = (a.join(&rel), b.join(&rel));
        let ma = fs::symlink_metadata(&pa).unwrap();
        if ma.file_type().is_symlink() {
            assert_eq!(
                fs::read_link(&pa).unwrap(),
                fs::read_link(&pb).unwrap(),
                "{}",
                rel.display()
            );
        } else if ma.is_file() {
            assert!(
                fs::read(&pa).unwrap() == fs::read(&pb).unwrap(),
                "contents differ: {}",
                rel.display()
            );
        }
    }
}

fn walkdir(root: &Path) -> Vec<PathBuf> {
    let mut out = Vec::new();
    for e in fs::read_dir(root).unwrap() {
        let p = e.unwrap().path();
        out.push(p.clone());
        if fs::symlink_metadata(&p).unwrap().is_dir() {
            out.extend(walkdir(&p));
        }
    }
    out
}

fn create(engine: &Engine, out: &Path, inputs: &[PathBuf]) {
    engine
        .create(out, inputs, &CreateOptions::default(), &NoProgress)
        .unwrap();
}

fn extract_into(engine: &Engine, archive: &Path, dest: &Path) -> baler_engine::Extracted {
    engine
        .extract(
            archive,
            &Destination::Into(dest.to_owned()),
            ExtractOptions::default(),
            &none(),
        )
        .unwrap()
}

#[test]
fn round_trips_every_writable_format() {
    let tmp = TempDir::new().unwrap();
    let tree = sample_tree(tmp.path());
    for ext in [
        "tar",
        "tar.gz",
        "tgz",
        "tar.zst",
        "tar.gz.zst",
        "tar.bz2",
        "tbz2",
        "tar.lz4",
        "tlz4",
        "tar.lz4.bz2",
        "zip",
    ] {
        let archive = tmp.path().join(format!("out.{ext}"));
        create(&engine(), &archive, std::slice::from_ref(&tree));
        let dest = tmp.path().join(format!("x-{ext}"));
        let done = extract_into(&engine(), &archive, &dest);
        assert!(
            done.report.warnings.is_empty(),
            "{ext}: {:?}",
            done.report.warnings
        );
        assert_same_tree(&tree, &dest.join("project"));
    }
}

#[test]
fn single_threaded_matches() {
    let tmp = TempDir::new().unwrap();
    let tree = sample_tree(tmp.path());
    let one = Engine {
        threads: 1.try_into().unwrap(),
        ..Engine::default()
    };
    for ext in ["tar.gz", "zip"] {
        let archive = tmp.path().join(format!("st.{ext}"));
        create(&one, &archive, std::slice::from_ref(&tree));
        let dest = tmp.path().join(format!("st-{ext}"));
        extract_into(&one, &archive, &dest);
        assert_same_tree(&tree, &dest.join("project"));
    }
}

#[test]
fn gzip_output_is_deterministic() {
    let tmp = TempDir::new().unwrap();
    let tree = sample_tree(tmp.path());
    let (a, b) = (tmp.path().join("a.tar.gz"), tmp.path().join("b.tar.gz"));
    create(&engine(), &a, std::slice::from_ref(&tree));
    create(&engine(), &b, std::slice::from_ref(&tree));
    assert!(fs::read(&a).unwrap() == fs::read(&b).unwrap());
}

#[test]
fn single_file_compression_and_smart_destination() {
    let tmp = TempDir::new().unwrap();
    let src = tmp.path().join("notes.txt");
    fs::write(&src, "remember the milk\n".repeat(1000)).unwrap();
    let gz = tmp.path().join("notes.txt.gz");
    create(&engine(), &gz, std::slice::from_ref(&src));
    let out = tmp.path().join("out");
    fs::create_dir(&out).unwrap();
    let done = engine()
        .extract(
            &gz,
            &Destination::Smart(out.clone()),
            ExtractOptions::default(),
            &none(),
        )
        .unwrap();
    assert_eq!(done.path, out.join("notes.txt"));
    assert_eq!(fs::read(&src).unwrap(), fs::read(&done.path).unwrap());
}

#[test]
fn smart_destination_never_spills_loose_files() {
    let tmp = TempDir::new().unwrap();
    let (a, b) = (tmp.path().join("a.txt"), tmp.path().join("b.txt"));
    fs::write(&a, "a").unwrap();
    fs::write(&b, "b").unwrap();
    let archive = tmp.path().join("pair.zip");
    create(&engine(), &archive, &[a, b]);
    let out = tmp.path().join("out");
    fs::create_dir(&out).unwrap();
    let smart = Destination::Smart(out.clone());
    let first = engine()
        .extract(&archive, &smart, ExtractOptions::default(), &none())
        .unwrap();
    assert_eq!(first.path, out.join("pair"));
    assert!(out.join("pair/a.txt").is_file());
    let second = engine()
        .extract(&archive, &smart, ExtractOptions::default(), &none())
        .unwrap();
    assert_eq!(second.path, out.join("pair-1"));
}

/// zip inside tar.zst inside zip, plus a gzipped log and a `.zip.gz`.
#[test]
fn nested_archives_at_depth() {
    let tmp = TempDir::new().unwrap();
    let stage = |name: &str| {
        let d = tmp.path().join(name);
        fs::create_dir_all(&d).unwrap();
        d
    };
    let l3 = stage("l3");
    fs::write(l3.join("deepest.txt"), "bottom of the stack").unwrap();
    let inner_zip = stage("l2").join("inner.zip");
    create(&engine(), &inner_zip, &[l3.join("deepest.txt")]);
    let log = stage("l2").join("app.log");
    fs::write(&log, "log ".repeat(500)).unwrap();
    create(
        &engine(),
        &stage("l2").join("app.log.gz"),
        std::slice::from_ref(&log),
    );
    fs::remove_file(&log).unwrap();
    let mid = stage("l1").join("middle.tar.zst");
    create(&engine(), &mid, &[stage("l2")]);
    create(
        &engine(),
        &stage("l1").join("zipped.zip.gz"),
        std::slice::from_ref(&inner_zip),
    );
    let outer = tmp.path().join("outer.zip");
    create(&engine(), &outer, &[stage("l1")]);

    let dest = tmp.path().join("x");
    let done = extract_into(&recursive(32), &outer, &dest);
    assert!(
        done.report.warnings.is_empty(),
        "{:?}",
        done.report.warnings
    );
    let read = |p: &str| fs::read_to_string(dest.join(p)).unwrap();
    assert_eq!(
        read("l1/middle/l2/inner/deepest.txt"),
        "bottom of the stack"
    );
    assert_eq!(read("l1/middle/l2/app.log"), "log ".repeat(500));
    assert_eq!(read("l1/zipped/inner/deepest.txt"), "bottom of the stack");
    assert!(!dest.join("l1/middle.tar.zst").exists());

    // Without recursion the nested archive is left untouched.
    let flat = tmp.path().join("flat");
    extract_into(&engine(), &outer, &flat);
    assert!(flat.join("l1/middle.tar.zst").is_file());

    // Listing shows nested paths under the archive's own name.
    let seen = Mutex::new(Vec::new());
    recursive(32)
        .list(&outer, &|l| {
            seen.lock()
                .unwrap()
                .push((l.entry.path.to_string(), l.nested.is_some()));
        })
        .unwrap();
    let seen = seen.into_inner().unwrap();
    assert!(seen.contains(&("l1/middle.tar.zst".into(), true)));
    assert!(seen.contains(&("l1/middle.tar.zst/l2/inner.zip/deepest.txt".into(), false)));
    assert!(seen.contains(&("l1/middle.tar.zst/l2/app.log.gz/app.log".into(), false)));

    let tested = recursive(32).test(&outer, &none()).unwrap();
    assert_eq!(tested.nested, 5);
}

#[test]
fn nesting_limit_keeps_archive_as_file() {
    let tmp = TempDir::new().unwrap();
    let leaf = tmp.path().join("leaf.txt");
    fs::write(&leaf, "x").unwrap();
    let mut current = leaf;
    for i in 0..4 {
        let next = tmp.path().join(format!("n{i}.zip"));
        create(&engine(), &next, &[current]);
        current = next;
    }
    let dest = tmp.path().join("x");
    let done = extract_into(&recursive(2), &current, &dest);
    assert_eq!(done.report.warnings.len(), 1, "{:?}", done.report.warnings);
    assert!(dest.join("n2/n1/n0.zip").is_file());
}

#[test]
fn fake_archives_and_documents_stay_files() {
    let tmp = TempDir::new().unwrap();
    let dir = tmp.path().join("d");
    fs::create_dir(&dir).unwrap();
    fs::write(dir.join("fake.gz"), [0x1f, 0x8b, 0xde, 0xad, 0xbe, 0xef]).unwrap();
    create(&engine(), &dir.join("report.docx"), &[dir.join("fake.gz")]);
    let archive = tmp.path().join("d.tar");
    create(&engine(), &archive, std::slice::from_ref(&dir));
    let dest = tmp.path().join("x");
    let done = extract_into(&recursive(32), &archive, &dest);
    assert!(dest.join("d/fake.gz").is_file());
    assert!(dest.join("d/report.docx").is_file());
    assert_eq!(done.report.warnings.len(), 1, "{:?}", done.report.warnings);
}

/// (name, type, link target, body), written verbatim so names bypass any sanitising.
type RawEntry<'a> = (&'a [u8], tar::EntryType, &'a [u8], &'a [u8]);

fn raw_tar(entries: &[RawEntry<'_>]) -> Vec<u8> {
    let mut b = tar::Builder::new(Vec::new());
    for (name, kind, link, body) in entries {
        let mut h = tar::Header::new_gnu();
        h.as_gnu_mut().unwrap().name[..name.len()].copy_from_slice(name);
        h.as_gnu_mut().unwrap().linkname[..link.len()].copy_from_slice(link);
        h.set_entry_type(*kind);
        h.set_size(body.len() as u64);
        h.set_mode(0o644);
        h.set_cksum();
        b.append(&h, *body).unwrap();
    }
    b.into_inner().unwrap()
}

#[test]
fn hostile_tars_cannot_escape() {
    let tmp = TempDir::new().unwrap();
    let dest = tmp.path().join("jail");
    let cases: [(&str, Vec<u8>); 3] = [
        (
            "traversal",
            raw_tar(&[
                (b"before.txt", tar::EntryType::Regular, b"", b"ok"),
                (b"../evil.txt", tar::EntryType::Regular, b"", b"pwned"),
                (b"after.txt", tar::EntryType::Regular, b"", b"ok"),
            ]),
        ),
        (
            "symlink",
            raw_tar(&[
                (b"before.txt", tar::EntryType::Regular, b"", b"ok"),
                (b"ln", tar::EntryType::Symlink, b"../../etc", b""),
                (b"after.txt", tar::EntryType::Regular, b"", b"ok"),
            ]),
        ),
        (
            "hardlink",
            raw_tar(&[
                (b"before.txt", tar::EntryType::Regular, b"", b"ok"),
                (b"hl", tar::EntryType::Link, b"../outside", b""),
                (b"after.txt", tar::EntryType::Regular, b"", b"ok"),
            ]),
        ),
    ];
    for (name, bytes) in cases {
        let archive = tmp.path().join(format!("{name}.tar"));
        fs::write(&archive, bytes).unwrap();
        let out = dest.join(name);
        // The unsafe entry is skipped and reported; everything else is extracted.
        let done = extract_into(&engine(), &archive, &out);
        assert_eq!(done.refused.len(), 1, "{name}: {:?}", done.refused);
        assert!(done.refused[0].refused);
        assert!(
            done.report.warnings.iter().any(|w| w.contains("skipped")),
            "{name}: {:?}",
            done.report.warnings
        );
        assert_eq!(fs::read(out.join("before.txt")).unwrap(), b"ok", "{name}");
        assert_eq!(fs::read(out.join("after.txt")).unwrap(), b"ok", "{name}");
        assert!(
            !out.join("ln").exists() && !out.join("hl").exists(),
            "{name}"
        );

        // Test and list go on past it too, and report it.
        let tested = engine().test(&archive, &none()).unwrap();
        assert_eq!(tested.refused.len(), 1, "{name}");
        assert_eq!(tested.files, 2, "{name}");
        let (listed, refused) = (Mutex::new(Vec::new()), Mutex::new(Vec::new()));
        engine()
            .list_all(
                &archive,
                &|l| listed.lock().unwrap().push(l.entry.path.to_string()),
                Some(&|u| refused.lock().unwrap().push(u.name)),
            )
            .unwrap();
        assert_eq!(listed.into_inner().unwrap(), ["before.txt", "after.txt"]);
        assert_eq!(refused.into_inner().unwrap().len(), 1, "{name}");
    }
    assert!(!tmp.path().join("evil.txt").exists());
    assert!(!dest.join("evil.txt").exists());

    let archive = tmp.path().join("abs.tar");
    fs::write(
        &archive,
        raw_tar(&[(b"/abs.txt", tar::EntryType::Regular, b"", b"ok")]),
    )
    .unwrap();
    let done = extract_into(&engine(), &archive, &dest);
    assert_eq!(done.refused, []);
    assert_eq!(fs::read(dest.join("abs.txt")).unwrap(), b"ok");
}

#[test]
fn hostile_zip_cannot_escape() {
    let tmp = TempDir::new().unwrap();
    let archive = tmp.path().join("evil.zip");
    let mut w = zip::ZipWriter::new(fs::File::create(&archive).unwrap());
    for name in ["a.txt", "../../evil.txt", "b.txt"] {
        w.start_file(name, zip::write::SimpleFileOptions::default())
            .unwrap();
        w.write_all(b"data").unwrap();
    }
    w.finish().unwrap();
    let jail = tmp.path().join("jail");
    let done = extract_into(&engine(), &archive, &jail);
    assert_eq!(done.refused.len(), 1);
    assert_eq!(done.refused[0].name, "../../evil.txt");
    assert_eq!(fs::read(jail.join("a.txt")).unwrap(), b"data");
    assert_eq!(fs::read(jail.join("b.txt")).unwrap(), b"data");
    assert!(!tmp.path().join("evil.txt").exists());
    let tested = engine().test(&archive, &none()).unwrap();
    assert_eq!((tested.files, tested.refused.len()), (2, 1));
    // Plain `list` leaves it out with a warning.
    let (_, warnings) = engine().list(&archive, &|_| {}).unwrap();
    assert!(
        warnings.iter().any(|w| w.contains("evil.txt")),
        "{warnings:?}"
    );
}

/// David Fifield's "better zip bomb", fully overlapping form: every central directory
/// record points at the same local header, so one compressed kernel expands once per entry
/// and every CRC checks.
#[test]
fn overlapping_zip_bomb_is_refused() {
    const ENTRIES: usize = 64;
    const KERNEL: usize = 1 << 20;
    let tmp = TempDir::new().unwrap();
    let archive = tmp.path().join("bomb.zip");
    let mut w = zip::ZipWriter::new(std::io::Cursor::new(Vec::new()));
    let opts = zip::write::SimpleFileOptions::default()
        .compression_method(zip::CompressionMethod::Deflated);
    for i in 0..ENTRIES {
        w.start_file(format!("{i}.bin"), opts).unwrap();
        w.write_all(&vec![0; KERNEL]).unwrap();
    }
    let mut data = w.finish().unwrap().into_inner();
    // Every record's local header offset (at 42) now names the first entry's.
    let mut at = 0;
    while let Some(i) = data[at..].windows(4).position(|w| w == b"PK\x01\x02") {
        at += i;
        data[at + 42..at + 46].copy_from_slice(&0u32.to_le_bytes());
        at += 46;
    }
    fs::write(&archive, &data).unwrap();
    assert!(data.len() < KERNEL / 8, "{}", data.len());

    let out = tmp.path().join("out");
    let err = engine()
        .extract(
            &archive,
            &Destination::Into(out.clone()),
            ExtractOptions::default(),
            &none(),
        )
        .unwrap_err()
        .to_string();
    assert!(err.contains("zip bomb"), "{err}");
    let written: u64 = (if out.exists() {
        walkdir(&out)
    } else {
        Vec::new()
    })
    .iter()
    .filter_map(|p| fs::metadata(p).ok())
    .filter(fs::Metadata::is_file)
    .map(|m| m.len())
    .sum();
    assert!(written <= KERNEL as u64, "{written}");
    let err = engine().test(&archive, &none()).unwrap_err().to_string();
    assert!(err.contains("zip bomb"), "{err}");
    // Listing shows what is there; only the data is refused.
    let listed = Mutex::new(0);
    engine()
        .list(&archive, &|_| *listed.lock().unwrap() += 1)
        .unwrap();
    assert_eq!(listed.into_inner().unwrap(), ENTRIES);
}

#[test]
fn hostile_7z_entries_are_skipped_inside_solid_blocks() {
    let tmp = TempDir::new().unwrap();
    let archive = tmp.path().join("evil.7z");
    let mut w = sevenz_rust2::ArchiveWriter::create(&archive).unwrap();
    let names = ["a.txt", "../escape", "b.txt"];
    w.push_archive_entries(
        names
            .iter()
            .map(|n| sevenz_rust2::ArchiveEntry::new_file(n))
            .collect(),
        names.iter().map(|_| (&b"solid data"[..]).into()).collect(),
    )
    .unwrap();
    w.finish().unwrap();
    let jail = tmp.path().join("jail");
    for threads in [1, 4] {
        let engine = Engine {
            threads: std::num::NonZeroUsize::new(threads).unwrap(),
            ..Engine::default()
        };
        let out = jail.join(threads.to_string());
        let done = extract_into(&engine, &archive, &out);
        assert_eq!(done.refused.len(), 1, "{threads} threads");
        assert_eq!(fs::read(out.join("a.txt")).unwrap(), b"solid data");
        assert_eq!(fs::read(out.join("b.txt")).unwrap(), b"solid data");
        assert_eq!(engine.test(&archive, &none()).unwrap().files, 2);
    }
    assert!(!tmp.path().join("escape").exists());
}

#[test]
fn test_detects_corruption() {
    let tmp = TempDir::new().unwrap();
    let tree = sample_tree(tmp.path());
    let archive = tmp.path().join("c.tar.gz");
    create(&engine(), &archive, &[tree]);
    engine().test(&archive, &none()).unwrap();
    let mut bytes = fs::read(&archive).unwrap();
    let mid = bytes.len() / 2;
    bytes[mid] ^= 0x55;
    fs::write(&archive, bytes).unwrap();
    assert!(engine().test(&archive, &none()).is_err());
}

fn tool(name: &str) -> bool {
    Command::new(name).arg("--version").output().is_ok()
}

#[test]
fn system_tools_read_our_output() {
    let tmp = TempDir::new().unwrap();
    let tree = sample_tree(tmp.path());
    let run = |cmd: &mut Command| assert!(cmd.status().unwrap().success(), "{cmd:?}");
    if tool("tar") {
        let archive = tmp.path().join("sys.tar.gz");
        create(&engine(), &archive, std::slice::from_ref(&tree));
        let dest = tmp.path().join("sys-tar");
        fs::create_dir(&dest).unwrap();
        run(Command::new("tar")
            .arg("-xzf")
            .arg(&archive)
            .arg("-C")
            .arg(&dest));
        assert_same_tree(&tree, &dest.join("project"));
    }
    if tool("zstd") {
        let archive = tmp.path().join("sys.tar.zst");
        create(&engine(), &archive, std::slice::from_ref(&tree));
        run(Command::new("zstd").arg("-tq").arg(&archive));
    }
    for (tool_name, ext) in [("bzip2", "tar.bz2"), ("lz4", "tar.lz4")] {
        if tool(tool_name) {
            let archive = tmp.path().join(format!("sys.{ext}"));
            create(&engine(), &archive, std::slice::from_ref(&tree));
            run(Command::new(tool_name).arg("-tq").arg(&archive));
        }
    }
    if tool("7z") {
        let archive = tmp.path().join("sys.zip");
        create(&engine(), &archive, std::slice::from_ref(&tree));
        let out = Command::new("7z").arg("t").arg(&archive).output().unwrap();
        assert!(
            out.status.success(),
            "{}",
            String::from_utf8_lossy(&out.stdout)
        );
    }
}

#[test]
fn single_stream_listing_shows_recorded_sizes() {
    let tmp = TempDir::new().unwrap();
    let input = tmp.path().join("data.txt");
    // Several frames/blocks/members for the parallel writers.
    let body = "a line of text that compresses well, 0123456789\n".repeat(200_000);
    fs::write(&input, &body).unwrap();
    let listed = |archive: &Path| {
        let seen = Mutex::new(Vec::new());
        engine()
            .list(archive, &|l| seen.lock().unwrap().push(l))
            .unwrap();
        let mut seen = seen.into_inner().unwrap();
        assert_eq!(seen.len(), 1);
        seen.pop().unwrap()
    };
    for ext in ["gz", "zst", "xz", "lz"] {
        let archive = tmp.path().join(format!("data.txt.{ext}"));
        create(&engine(), &archive, std::slice::from_ref(&input));
        let l = listed(&archive);
        assert!(l.size_known, "{ext}");
        assert_eq!(l.entry.size, body.len() as u64, "{ext}");
    }
    // bzip2 records no size; our streaming lz4 frames leave it out.
    for ext in ["bz2", "lz4"] {
        let archive = tmp.path().join(format!("data.txt.{ext}"));
        create(&engine(), &archive, std::slice::from_ref(&input));
        let l = listed(&archive);
        assert!(!l.size_known, "{ext}");
        assert_eq!(l.entry.size, 0, "{ext}");
    }
    // Stacked layers: the outer record describes compressed data, so nothing is claimed.
    let archive = tmp.path().join("data.txt.gz.xz");
    create(&engine(), &archive, std::slice::from_ref(&input));
    assert!(!listed(&archive).size_known);
    // Reference tools' output too, where installed.
    let tools: [(&str, &[&str], &str); 5] = [
        ("gzip", &["-c"], "gz"),
        ("zstd", &["-c", "-q"], "zst"),
        ("xz", &["-c", "-T2"], "xz"),
        ("lzip", &["-c"], "lz"),
        ("lz4", &["-c", "-q", "--content-size"], "lz4"),
    ];
    for (tool, args, ext) in tools {
        if !self::tool(tool) {
            continue;
        }
        let out = tmp.path().join(format!("ref.txt.{ext}"));
        let status = Command::new(tool)
            .args(args)
            .arg(&input)
            .stdout(fs::File::create(&out).unwrap())
            .status()
            .unwrap();
        assert!(status.success(), "{tool}");
        let l = listed(&out);
        assert_eq!(
            (l.size_known, l.entry.size),
            (true, body.len() as u64),
            "{tool}"
        );
    }
}

/// A small fan-out bomb: `levels` nested zips, each holding `fan` copies of the one below,
/// around a single text file; `fan^levels` files once fully expanded.
fn fan_out_bomb(dir: &Path, fan: usize, levels: usize) -> PathBuf {
    fs::create_dir_all(dir).unwrap();
    let mut inner = dir.join("leaf.txt");
    fs::write(&inner, b"boom\n").unwrap();
    for level in 0..levels {
        let staging = dir.join(format!("level{level}"));
        fs::create_dir_all(&staging).unwrap();
        for i in 0..fan {
            let ext = if level == 0 { "txt" } else { "zip" };
            fs::copy(&inner, staging.join(format!("{i}.{ext}"))).unwrap();
        }
        let zip = dir.join(format!("level{level}.zip"));
        engine()
            .create(&zip, &[staging], &CreateOptions::default(), &NoProgress)
            .unwrap();
        inner = zip;
    }
    inner
}

#[test]
fn nested_fan_out_is_capped() {
    let tmp = TempDir::new().unwrap();
    // 4^4 = 256 files, 340 entries inside nested archives (plus their directories).
    let bomb = fan_out_bomb(tmp.path(), 4, 4);
    let count = |engine: &Engine| {
        let n = Mutex::new(0usize);
        engine
            .list(&bomb, &|_| *n.lock().unwrap() += 1)
            .map(|_| n.into_inner().unwrap())
    };
    // The default limit lets it through (it is small), down to every leaf.
    let all = count(&recursive(8)).unwrap();
    assert!(all > 256, "{all}");

    let capped = Engine {
        nested: Nested {
            recurse: true,
            max_entries: 100,
            ..Nested::default()
        },
        ..Engine::default()
    };
    let err = count(&capped).unwrap_err().to_string();
    assert!(
        err.contains("more than 100 entries inside nested archives"),
        "{err}"
    );
    let err = capped.test(&bomb, &none()).unwrap_err().to_string();
    assert!(err.contains("nested archives"), "{err}");
    let out = tmp.path().join("out");
    let err = capped
        .extract(
            &bomb,
            &Destination::Into(out),
            ExtractOptions::default(),
            &none(),
        )
        .unwrap_err()
        .to_string();
    assert!(err.contains("nested archives"), "{err}");

    // Without recursion nothing nested is opened, so nothing counts.
    let flat = Engine {
        nested: Nested {
            max_entries: 1,
            ..Nested::default()
        },
        ..Engine::default()
    };
    assert_eq!(count(&flat).unwrap(), 5, "a directory and four zips");
    // The outermost archive's own entries never count.
    let wide = fan_out_bomb(&tmp.path().join("wide"), 50, 1);
    let one = Engine {
        nested: Nested {
            recurse: true,
            max_entries: 1,
            ..Nested::default()
        },
        ..Engine::default()
    };
    assert!(one.list(&wide, &|_| {}).is_ok());
}

/// Sums `written` as the GUI's meter would see it.
#[derive(Default)]
struct OutputCounter {
    written: std::sync::atomic::AtomicU64,
    calls: std::sync::atomic::AtomicU64,
}

impl baler_core::Progress for OutputCounter {
    fn written(&self, bytes: u64) {
        use std::sync::atomic::Ordering::Relaxed;
        self.written.fetch_add(bytes, Relaxed);
        self.calls.fetch_add(1, Relaxed);
    }
}

/// Sums input progress, as the GUI's bar would see it.
#[derive(Default)]
struct InputCounter {
    total: std::sync::atomic::AtomicU64,
    done: std::sync::atomic::AtomicU64,
}

impl baler_core::Progress for InputCounter {
    fn set_total(&self, bytes: u64) {
        self.total
            .store(bytes, std::sync::atomic::Ordering::Relaxed);
    }

    fn advance(&self, bytes: u64) {
        self.done
            .fetch_add(bytes, std::sync::atomic::Ordering::Relaxed);
    }
}

/// Small files all land in 7z's last solid blocks; their progress must still be
/// reported, not swallowed when the writer finishes.
#[test]
fn sevenz_small_files_report_all_progress() {
    use std::sync::atomic::Ordering::Relaxed;
    let tmp = TempDir::new().unwrap();
    let src = tmp.path().join("src");
    fs::create_dir_all(&src).unwrap();
    for i in 0..40 {
        fs::write(
            src.join(format!("f{i}.txt")),
            format!("file {i} ").repeat(500),
        )
        .unwrap();
    }
    let out = tmp.path().join("small.7z");
    let counter = InputCounter::default();
    engine()
        .create(
            &out,
            std::slice::from_ref(&src),
            &CreateOptions::default(),
            &counter,
        )
        .unwrap();
    let total = counter.total.load(Relaxed);
    assert!(total > 0);
    assert_eq!(counter.done.load(Relaxed), total);
}

#[test]
fn written_adds_up_to_the_archive_size() {
    use std::sync::atomic::Ordering::Relaxed;
    let tmp = TempDir::new().unwrap();
    let src = tmp.path().join("src");
    fs::create_dir_all(src.join("sub")).unwrap();
    fs::write(src.join("text.txt"), "hello baler ".repeat(40_000)).unwrap();
    fs::write(src.join("sub/noise.bin"), pseudo_random(600_000, 7)).unwrap();
    fs::write(src.join("sub/empty"), "").unwrap();
    // Zip and 7z seek back to patch headers; the rest stream through codecs.
    for name in [
        "a.zip",
        "a.7z",
        "a.tar",
        "a.tar.zst",
        "a.tar.gz",
        "a.zip.xz",
    ] {
        let out = tmp.path().join(name);
        let counter = OutputCounter::default();
        let created = engine()
            .create(
                &out,
                std::slice::from_ref(&src),
                &CreateOptions::default(),
                &counter,
            )
            .unwrap();
        let size = fs::metadata(&out).unwrap().len();
        assert_eq!(
            counter.written.load(Relaxed),
            size,
            "{name}: written vs size"
        );
        assert_eq!(created.bytes_out, size, "{name}: bytes_out vs size");
        // Batched under the buffers, not a call per small write.
        assert!(
            counter.calls.load(Relaxed) <= size / 1024 + 16,
            "{name}: {} calls for {size} bytes",
            counter.calls.load(Relaxed)
        );
    }
}
