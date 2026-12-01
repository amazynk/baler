//! xz, lzip and 7z through the whole engine: create, extract, list, test, nesting.

use std::{
    fs,
    path::{Path, PathBuf},
    process::{Command, Stdio},
    sync::{Arc, Mutex},
};

use baler_core::NoProgress;
use baler_engine::{CreateOptions, Destination, Engine, ExtractOptions, Nested};
use tempfile::TempDir;

fn none() -> Arc<dyn baler_core::Progress> {
    Arc::new(NoProgress)
}

fn recursive() -> Engine {
    Engine {
        nested: Nested {
            recurse: true,
            max_depth: 32,
            ..Nested::default()
        },
        ..Engine::default()
    }
}

fn noise(len: usize, seed: u64) -> Vec<u8> {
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

fn sample_tree(root: &Path) -> PathBuf {
    let top = root.join("project");
    fs::create_dir_all(top.join("src/deep")).unwrap();
    fs::create_dir_all(top.join("empty-dir")).unwrap();
    fs::write(top.join("README.md"), "# hello\n".repeat(100)).unwrap();
    fs::write(top.join("src/main.rs"), "fn main() {}\n").unwrap();
    fs::write(top.join("src/deep/empty"), "").unwrap();
    fs::write(
        top.join("src/big.log"),
        "log line with some repetition 0123456789\n".repeat(200_000),
    )
    .unwrap();
    fs::write(top.join("noise.bin"), noise(300_000, 7)).unwrap();
    #[cfg(unix)]
    std::os::unix::fs::symlink("src/main.rs", top.join("link-to-main")).unwrap();
    top
}

fn listing(root: &Path) -> Vec<(PathBuf, Option<Vec<u8>>, Option<PathBuf>)> {
    let mut out = Vec::new();
    let mut stack = vec![root.to_owned()];
    while let Some(dir) = stack.pop() {
        for e in fs::read_dir(&dir).unwrap() {
            let p = e.unwrap().path();
            let meta = fs::symlink_metadata(&p).unwrap();
            let rel = p.strip_prefix(root).unwrap().to_owned();
            if meta.is_symlink() {
                out.push((rel, None, Some(fs::read_link(&p).unwrap())));
            } else if meta.is_dir() {
                out.push((rel, None, None));
                stack.push(p);
            } else {
                out.push((rel, Some(fs::read(&p).unwrap()), None));
            }
        }
    }
    out.sort();
    out
}

fn assert_same(a: &Path, b: &Path) {
    let (la, lb) = (listing(a), listing(b));
    let differ: Vec<_> = la
        .iter()
        .filter(|x| !lb.contains(x))
        .chain(lb.iter().filter(|x| !la.contains(x)))
        .map(|x| (x.0.clone(), x.1.as_ref().map(Vec::len), x.2.clone()))
        .collect();
    assert!(
        differ.is_empty(),
        "{} vs {}: {differ:?}",
        a.display(),
        b.display()
    );
}

fn create(engine: &Engine, out: &Path, inputs: &[PathBuf]) {
    engine
        .create(out, inputs, &CreateOptions::default(), &NoProgress)
        .unwrap();
}

fn extract(engine: &Engine, archive: &Path, dest: &Path) -> baler_engine::Extracted {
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
fn round_trips_xz_lzip_and_7z() {
    let tmp = TempDir::new().unwrap();
    let tree = sample_tree(tmp.path());
    for threads in [1, 4] {
        let engine = Engine {
            threads: threads.try_into().unwrap(),
            ..Engine::default()
        };
        for ext in ["tar.xz", "txz", "tar.lz", "7z", "tar.xz.zst"] {
            let archive = tmp.path().join(format!("out{threads}.{ext}"));
            create(&engine, &archive, std::slice::from_ref(&tree));
            let dest = tmp.path().join(format!("x{threads}-{ext}"));
            let done = extract(&engine, &archive, &dest);
            assert!(
                done.report.warnings.is_empty(),
                "{ext}: {:?}",
                done.report.warnings
            );
            assert_same(&tree, &dest.join("project"));
            engine.test(&archive, &none()).unwrap();
        }
    }
    // Single-file compression.
    let log = tree.join("src/big.log");
    for ext in ["xz", "lz"] {
        let archive = tmp.path().join(format!("big.log.{ext}"));
        create(&Engine::default(), &archive, std::slice::from_ref(&log));
        let dest = tmp.path().join(format!("single-{ext}"));
        extract(&Engine::default(), &archive, &dest);
        assert_eq!(
            fs::read(dest.join("big.log")).unwrap(),
            fs::read(&log).unwrap()
        );
    }
}

#[test]
fn lists_7z_without_decoding_and_detects_corruption() {
    let tmp = TempDir::new().unwrap();
    let tree = sample_tree(tmp.path());
    let archive = tmp.path().join("a.7z");
    create(&Engine::default(), &archive, std::slice::from_ref(&tree));
    let seen = Mutex::new(Vec::new());
    Engine::default()
        .list(&archive, &|l| seen.lock().unwrap().push(l.entry))
        .unwrap();
    let seen = seen.into_inner().unwrap();
    assert!(
        seen.iter()
            .any(|e| e.path.as_str() == "project/src/big.log" && e.size == 8_200_000)
    );
    #[cfg(unix)]
    assert!(
        seen.iter()
            .any(|e| e.path.as_str() == "project/link-to-main"
                && e.kind == baler_core::EntryKind::Symlink("src/main.rs".into()))
    );

    for ext in ["7z", "tar.xz", "tar.lz"] {
        let archive = tmp.path().join(format!("c.{ext}"));
        create(&Engine::default(), &archive, std::slice::from_ref(&tree));
        let mut bytes = fs::read(&archive).unwrap();
        let mid = bytes.len() / 3;
        bytes[mid] ^= 0x55;
        fs::write(&archive, &bytes).unwrap();
        assert!(Engine::default().test(&archive, &none()).is_err(), "{ext}");
        bytes.truncate(bytes.len() * 2 / 3);
        fs::write(&archive, &bytes).unwrap();
        assert!(
            Engine::default().test(&archive, &none()).is_err(),
            "{ext} truncated"
        );
    }
}

#[test]
fn nested_7z_inside_zip_and_tar() {
    let tmp = TempDir::new().unwrap();
    let inner_dir = tmp.path().join("inner");
    fs::create_dir_all(&inner_dir).unwrap();
    fs::write(inner_dir.join("deep.txt"), "inside a 7z").unwrap();
    let stage = tmp.path().join("stage");
    fs::create_dir_all(&stage).unwrap();
    create(
        &Engine::default(),
        &stage.join("pack.7z"),
        std::slice::from_ref(&inner_dir),
    );
    fs::write(stage.join("notes.txt"), "x".repeat(10_000)).unwrap();
    create(
        &Engine::default(),
        &stage.join("notes.txt.xz"),
        &[stage.join("notes.txt")],
    );
    fs::remove_file(stage.join("notes.txt")).unwrap();
    for outer in ["outer.zip", "outer.tar.lz", "outer.7z"] {
        let archive = tmp.path().join(outer);
        create(&Engine::default(), &archive, std::slice::from_ref(&stage));
        let dest = tmp.path().join(format!("x-{outer}"));
        let done = extract(&recursive(), &archive, &dest);
        assert!(
            done.report.warnings.is_empty(),
            "{:?}",
            done.report.warnings
        );
        assert_eq!(
            fs::read_to_string(dest.join("stage/pack/inner/deep.txt")).unwrap(),
            "inside a 7z",
            "{outer}"
        );
        assert_eq!(
            fs::read_to_string(dest.join("stage/notes.txt")).unwrap(),
            "x".repeat(10_000)
        );
        assert_eq!(recursive().test(&archive, &none()).unwrap().nested, 2);
    }
}

#[test]
fn hostile_7z_cannot_escape() {
    let tmp = TempDir::new().unwrap();
    for name in ["../escape.txt", "/abs/escape.txt", "a/../../escape.txt"] {
        let archive = tmp.path().join("evil.7z");
        let mut w = sevenz_rust2::ArchiveWriter::create(&archive).unwrap();
        w.push_archive_entry(sevenz_rust2::ArchiveEntry::new_file(name), Some(&b"x"[..]))
            .unwrap();
        w.finish().unwrap();
        let dest = tmp.path().join("dest");
        let _ = Engine::default().extract(
            &archive,
            &Destination::Into(dest.clone()),
            ExtractOptions::default(),
            &none(),
        );
        assert!(!tmp.path().join("escape.txt").exists(), "{name}");
        assert!(!Path::new("/abs/escape.txt").exists());
    }
}

fn have(tool: &str) -> bool {
    Command::new(tool)
        .arg("--help")
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .is_ok()
}

#[test]
fn system_tools_interoperate() {
    let tmp = TempDir::new().unwrap();
    let tree = sample_tree(tmp.path());
    let run = |cmd: &mut Command| assert!(cmd.status().unwrap().success(), "{cmd:?}");
    if have("xz") && have("tar") {
        let archive = tmp.path().join("ours.tar.xz");
        create(&Engine::default(), &archive, std::slice::from_ref(&tree));
        run(Command::new("xz").args(["-t", "-T4"]).arg(&archive));
        let theirs = tmp.path().join("theirs.tar.xz");
        run(Command::new("tar")
            .arg("-cJf")
            .arg(&theirs)
            .arg("-C")
            .arg(tmp.path())
            .arg("project"));
        let dest = tmp.path().join("from-xz");
        extract(&Engine::default(), &theirs, &dest);
        assert_same(&tree, &dest.join("project"));
    }
    if have("lzip") {
        let archive = tmp.path().join("ours.tar.lz");
        create(&Engine::default(), &archive, std::slice::from_ref(&tree));
        run(Command::new("lzip").arg("-t").arg(&archive));
    }
    if have("7z") {
        let archive = tmp.path().join("ours.7z");
        create(&Engine::default(), &archive, std::slice::from_ref(&tree));
        let out = tmp.path().join("by-7z");
        run(Command::new("7z")
            .args(["x", "-y", "-bd"])
            .arg(format!("-o{}", out.display()))
            .arg(&archive)
            .stdout(Stdio::null()));
        assert_same(&tree, &out.join("project"));
        let theirs = tmp.path().join("theirs.7z");
        run(Command::new("7z")
            .args(["a", "-bd", "-snl", "-mmt=4"])
            .arg(&theirs)
            .arg(&tree)
            .stdout(Stdio::null()));
        let dest = tmp.path().join("from-7z");
        extract(&Engine::default(), &theirs, &dest);
        assert_same(&tree, &dest.join("project"));
    }
}
