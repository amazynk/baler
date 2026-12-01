//! Salvaging damaged archives without recovery data: archives made here, then cut short or
//! damaged; everything before the damage must come out exactly, and the loss be named.

use std::{fs, path::Path, sync::Arc};

use baler_core::NoProgress;
use baler_engine::{CreateOptions, Destination, Engine, ExtractOptions};
use tempfile::TempDir;

/// Five incompressible-ish files of 120 KiB and one in a subdirectory.
fn tree(dir: &Path) {
    let src = dir.join("src");
    fs::create_dir_all(src.join("d")).unwrap();
    let mut x = 0x9e37_79b9_7f4a_7c15u64;
    for i in 1..=5 {
        let data: Vec<u8> = (0..120 << 10)
            .map(|_| {
                x ^= x << 13;
                x ^= x >> 7;
                x ^= x << 17;
                b'a' + (x % 26) as u8
            })
            .collect();
        fs::write(src.join(format!("f{i}.txt")), data).unwrap();
    }
    fs::write(src.join("d/x.txt"), "small\n").unwrap();
}

fn make(dir: &Path, name: &str) -> std::path::PathBuf {
    let out = dir.join(name);
    Engine::default()
        .create(
            &out,
            &[dir.join("src")],
            &CreateOptions::default(),
            &NoProgress,
        )
        .unwrap();
    out
}

fn salvage(archive: &Path, dest: &Path) -> baler_engine::Salvaged {
    Engine::default()
        .salvage(
            archive,
            &Destination::Into(dest.to_owned()),
            ExtractOptions::default(),
            &(Arc::new(NoProgress) as Arc<dyn baler_core::Progress>),
        )
        .unwrap()
}

/// The files that came out, each identical to its source.
fn recovered(dir: &Path, out: &Path) -> usize {
    let mut n = 0;
    for entry in walk(out) {
        let rel = entry.strip_prefix(out).unwrap();
        let src = dir.join(rel);
        assert_eq!(
            fs::read(&entry).unwrap(),
            fs::read(&src).unwrap(),
            "{}",
            rel.display()
        );
        n += 1;
    }
    n
}

fn walk(dir: &Path) -> Vec<std::path::PathBuf> {
    let mut out = Vec::new();
    for e in fs::read_dir(dir).unwrap().flatten() {
        let p = e.path();
        if p.is_dir() {
            out.extend(walk(&p));
        } else {
            out.push(p);
        }
    }
    out
}

#[test]
fn truncated_compressed_tarballs() {
    let tmp = TempDir::new().unwrap();
    tree(tmp.path());
    for name in ["t.tar.gz", "t.tar.zst", "t.tar.xz"] {
        let full = make(tmp.path(), name);
        let data = fs::read(&full).unwrap();
        let cut = tmp.path().join(format!("cut-{name}"));
        fs::write(&cut, &data[..data.len() * 3 / 5]).unwrap();
        let out = tmp.path().join(format!("out-{name}"));
        let s = salvage(&cut, &out);
        let files = recovered(tmp.path(), &out);
        // xz decodes whole blocks, and this small archive is one block: nothing before
        // the cut is readable there, which is reported rather than refused.
        let least = usize::from(
            !Path::new(name)
                .extension()
                .is_some_and(|e| e.eq_ignore_ascii_case("xz")),
        );
        assert!(
            files >= least && files < 6,
            "{name}: {files} files, lost {:?}",
            s.lost
        );
        assert!(!s.lost.is_empty(), "{name}");
        // Undamaged, everything comes out and nothing is reported.
        let whole = tmp.path().join(format!("whole-{name}"));
        let s = salvage(&full, &whole);
        assert!(s.lost.is_empty(), "{name}: {:?}", s.lost);
        assert_eq!(recovered(tmp.path(), &whole), 6, "{name}");
    }
}

#[test]
fn zip_without_its_directory_or_with_a_damaged_member() {
    let tmp = TempDir::new().unwrap();
    tree(tmp.path());
    let zip = make(tmp.path(), "z.zip");
    let data = fs::read(&zip).unwrap();
    // The end (central directory) gone: the members before the cut come out.
    let cut = tmp.path().join("cut.zip");
    fs::write(&cut, &data[..data.len() - 2000]).unwrap();
    assert!(
        Engine::default()
            .extract(
                &cut,
                &Destination::Into(tmp.path().join("plain")),
                ExtractOptions::default(),
                &(Arc::new(NoProgress) as Arc<dyn baler_core::Progress>)
            )
            .is_err()
    );
    let s = salvage(&cut, &tmp.path().join("out-cut"));
    assert_eq!(
        recovered(tmp.path(), &tmp.path().join("out-cut")),
        s.recovered - 2,
        "{:?}",
        s.lost
    );
    // One member's data damaged: it is named, the others come out.
    let mut bad = data.clone();
    let second = bad
        .windows(4)
        .enumerate()
        .filter(|(_, w)| *w == b"PK\x03\x04")
        .nth(2)
        .unwrap()
        .0;
    bad[second + 500] ^= 0xff;
    let damaged = tmp.path().join("bad.zip");
    fs::write(&damaged, bad).unwrap();
    let s = salvage(&damaged, &tmp.path().join("out-bad"));
    assert_eq!(s.lost.len(), 1, "{:?}", s.lost);
    assert_eq!(recovered(tmp.path(), &tmp.path().join("out-bad")), 5);
}

#[test]
fn seven_zip_is_explained() {
    let tmp = TempDir::new().unwrap();
    tree(tmp.path());
    let sz = make(tmp.path(), "a.7z");
    let err = Engine::default()
        .salvage(
            &sz,
            &Destination::Into(tmp.path().join("o")),
            ExtractOptions::default(),
            &(Arc::new(NoProgress) as Arc<dyn baler_core::Progress>),
        )
        .unwrap_err();
    assert!(err.to_string().contains("index"), "{err}");
}
