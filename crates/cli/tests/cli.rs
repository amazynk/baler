//! The `baler` binary end to end: exit codes and listing output.

use std::{fs, path::Path, process::Command};

use tempfile::TempDir;

fn baler(args: &[&str], dir: &Path) -> (bool, String, String) {
    let out = Command::new(env!("CARGO_BIN_EXE_baler"))
        .args(args)
        .current_dir(dir)
        .output()
        .unwrap();
    (
        out.status.success(),
        String::from_utf8_lossy(&out.stdout).into_owned(),
        String::from_utf8_lossy(&out.stderr).into_owned(),
    )
}

/// A tar with a traversal entry between two good ones, written byte by byte.
fn hostile_tar(path: &Path) {
    let mut b = tar::Builder::new(Vec::new());
    for (name, body) in [
        (&b"good-1.txt"[..], &b"one"[..]),
        (b"../evil.txt", b"pwned"),
        (b"good-2.txt", b"two"),
    ] {
        let mut h = tar::Header::new_gnu();
        h.as_gnu_mut().unwrap().name[..name.len()].copy_from_slice(name);
        h.set_size(body.len() as u64);
        h.set_mode(0o644);
        h.set_cksum();
        b.append(&h, body).unwrap();
    }
    fs::write(path, b.into_inner().unwrap()).unwrap();
}

#[test]
fn unsafe_entries_are_skipped_then_reported_by_exit_status() {
    let tmp = TempDir::new().unwrap();
    let work = tmp.path().join("work");
    fs::create_dir(&work).unwrap();
    hostile_tar(&work.join("h.tar"));

    let (ok, stdout, stderr) = baler(&["l", "h.tar"], &work);
    assert!(!ok, "{stderr}");
    let lines: Vec<&str> = stdout.lines().collect();
    assert_eq!(lines.len(), 3, "{stdout}");
    assert_eq!(lines[0], "good-1.txt");
    assert!(lines[1].starts_with("../evil.txt  [unsafe:"), "{stdout}");
    assert_eq!(lines[2], "good-2.txt");
    assert!(stderr.contains("skipped 1 entry"), "{stderr}");

    let (ok, stdout, _) = baler(&["l", "-l", "h.tar"], &work);
    assert!(!ok);
    assert!(stdout.lines().nth(1).unwrap().starts_with("! "), "{stdout}");

    let (ok, _, stderr) = baler(&["t", "h.tar"], &work);
    assert!(!ok);
    assert!(
        stderr.contains("warning: skipped `../evil.txt`"),
        "{stderr}"
    );

    let (ok, _, stderr) = baler(&["x", "h.tar", "-o", "out"], &work);
    assert!(!ok);
    assert!(
        stderr.contains("warning: skipped `../evil.txt`"),
        "{stderr}"
    );
    assert_eq!(fs::read(work.join("out/good-1.txt")).unwrap(), b"one");
    assert_eq!(fs::read(work.join("out/good-2.txt")).unwrap(), b"two");
    assert!(!tmp.path().join("evil.txt").exists());
    assert!(!work.join("evil.txt").exists());
}

#[test]
fn long_listing_shows_single_stream_sizes() {
    let tmp = TempDir::new().unwrap();
    let body = "some text\n".repeat(5000);
    fs::write(tmp.path().join("t.txt"), &body).unwrap();
    for (ext, size) in [("zst", body.len().to_string()), ("bz2", "-".to_owned())] {
        let name = format!("t.txt.{ext}");
        let (ok, _, stderr) = baler(&["-q", "c", &name, "t.txt"], tmp.path());
        assert!(ok, "{stderr}");
        let (ok, stdout, _) = baler(&["l", "-l", &name], tmp.path());
        assert!(ok);
        assert_eq!(
            stdout.split_whitespace().collect::<Vec<_>>(),
            ["-", size.as_str(), "t.txt"],
            "{ext}"
        );
    }
}

#[test]
fn mkdir_creates_parent_entries() {
    let tmp = TempDir::new().unwrap();
    fs::write(tmp.path().join("f.txt"), "x").unwrap();
    assert!(baler(&["-q", "c", "a.zip", "f.txt"], tmp.path()).0);
    let (ok, _, stderr) = baler(&["-q", "mkdir", "a.zip", "a/b/c"], tmp.path());
    assert!(ok, "{stderr}");
    let (_, stdout, _) = baler(&["l", "a.zip"], tmp.path());
    for dir in ["a/", "a/b/", "a/b/c/"] {
        assert!(stdout.lines().any(|l| l == dir), "{stdout}");
    }
}

#[test]
fn par_create_verify_repair_and_recovery_flag() {
    let tmp = TempDir::new().unwrap();
    let dir = tmp.path();
    fs::create_dir(dir.join("src")).unwrap();
    let data: Vec<u8> = (0..120_000u32)
        .map(|i| (i.wrapping_mul(2_654_435_761) >> 13) as u8)
        .collect();
    fs::write(dir.join("src/data.bin"), &data).unwrap();

    let (ok, _, err) = baler(&["c", "-q", "--recovery", "10%", "a.7z", "src"], dir);
    assert!(ok, "{err}");
    assert!(dir.join("a.7z.par2").is_file());
    let vol = fs::read_dir(dir)
        .unwrap()
        .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
        .find(|n| n.starts_with("a.7z.vol000+"))
        .expect("a volume file");
    let (ok, out, _) = baler(&["par", "verify", "a.7z.par2"], dir);
    assert!(ok && out.contains("ok"), "{out}");

    let mut archive = fs::read(dir.join("a.7z")).unwrap();
    let mid = archive.len() / 2;
    archive[mid] ^= 1;
    fs::write(dir.join("a.7z"), &archive).unwrap();
    let (ok, out, err) = baler(&["par", "verify", &vol], dir);
    assert!(
        !ok && out.contains("DAMAGED") && err.contains("baler par repair"),
        "{out}{err}"
    );
    let (ok, _, err) = baler(&["par", "repair", "a.7z.par2"], dir);
    assert!(ok, "{err}");
    assert!(baler(&["t", "-q", "a.7z"], dir).0);

    let (ok, _, err) = baler(&["par", "create", "-r", "3", "-o", "set.par2", "a.7z"], dir);
    assert!(ok, "{err}");
    assert!(dir.join("set.vol000+03.par2").is_file());
    let (ok, _, err) = baler(&["par", "create", "-r", "3", "-o", "set.par2", "a.7z"], dir);
    assert!(!ok && err.contains("exists"), "{err}");
}

#[test]
fn comments_are_zip_only_with_a_clear_error() {
    let tmp = TempDir::new().unwrap();
    let dir = tmp.path();
    fs::write(dir.join("f.txt"), b"x").unwrap();
    assert!(baler(&["c", "-q", "a.7z", "f.txt"], dir).0);
    let (ok, _, err) = baler(&["comment", "a.7z", "hello"], dir);
    assert!(!ok);
    assert!(err.contains("comment"), "{err}");
}

/// A tar.zst of `src/{a.txt, docs/n.md, docs/sub/d.txt, build/x.o}` in `dir`.
fn tree_archive(dir: &Path) {
    let src = dir.join("src");
    fs::create_dir_all(src.join("docs/sub")).unwrap();
    fs::create_dir_all(src.join("build")).unwrap();
    fs::write(src.join("a.txt"), "hello\n").unwrap();
    fs::write(src.join("docs/n.md"), "note\n").unwrap();
    fs::write(src.join("docs/sub/d.txt"), "deep\n").unwrap();
    fs::write(src.join("build/x.o"), "obj\n").unwrap();
    let (ok, _, err) = baler(&["-q", "c", "t.tar.zst", "src"], dir);
    assert!(ok, "{err}");
}

fn files_under(root: &Path) -> Vec<String> {
    let mut out: Vec<String> = walk(root)
        .into_iter()
        .map(|p| {
            p.strip_prefix(root)
                .unwrap()
                .to_string_lossy()
                .replace('\\', "/")
        })
        .collect();
    out.sort();
    out
}

fn walk(dir: &Path) -> Vec<std::path::PathBuf> {
    let mut out = Vec::new();
    for e in fs::read_dir(dir).unwrap() {
        let p = e.unwrap().path();
        if p.is_dir() {
            out.extend(walk(&p));
        } else {
            out.push(p);
        }
    }
    out
}

#[test]
fn include_and_exclude_patterns() {
    let tmp = TempDir::new().unwrap();
    let d = tmp.path();
    tree_archive(d);
    let (ok, out, _) = baler(&["-q", "l", "t.tar.zst", "-i", "*.TXT"], d);
    assert!(ok);
    assert_eq!(out, "src/a.txt\nsrc/docs/sub/d.txt\n");
    // A folder brings its contents; exclude wins over include.
    let (ok, _, err) = baler(
        &[
            "-q",
            "x",
            "t.tar.zst",
            "-o",
            "o1",
            "-i",
            "src/docs",
            "-x",
            "d.txt",
        ],
        d,
    );
    assert!(ok, "{err}");
    assert_eq!(files_under(&d.join("o1")), ["src/docs/n.md"]);
    let (ok, _, err) = baler(&["-q", "x", "t.tar.zst", "-o", "o2", "-x", "build"], d);
    assert!(ok, "{err}");
    assert_eq!(
        files_under(&d.join("o2")),
        ["src/a.txt", "src/docs/n.md", "src/docs/sub/d.txt"]
    );
}

#[test]
fn stdout_and_json() {
    let tmp = TempDir::new().unwrap();
    let d = tmp.path();
    tree_archive(d);
    let (ok, out, _) = baler(&["x", "t.tar.zst", "--stdout", "-i", "*.txt"], d);
    assert!(ok);
    assert_eq!(out, "hello\ndeep\n");
    let (ok, out, _) = baler(&["-q", "l", "t.tar.zst", "--json", "-i", "a.txt"], d);
    assert!(ok);
    assert!(
        out.starts_with(r#"{"path":"src/a.txt","kind":"file","size":6,"mtime":"#),
        "{out}"
    );
    assert_eq!(out.lines().count(), 1);
}

#[test]
fn archive_from_standard_input() {
    let tmp = TempDir::new().unwrap();
    let d = tmp.path();
    tree_archive(d);
    let run = |args: &[&str]| {
        let out = Command::new(env!("CARGO_BIN_EXE_baler"))
            .args(args)
            .current_dir(d)
            .stdin(fs::File::open(d.join("t.tar.zst")).unwrap())
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
        String::from_utf8_lossy(&out.stdout).into_owned()
    };
    assert_eq!(run(&["-q", "l", "-", "-i", "n.md"]), "src/docs/n.md\n");
    run(&["-q", "x", "-", "-o", "o3"]);
    assert_eq!(files_under(&d.join("o3")).len(), 4);
    let (ok, _, err) = baler(&["x", "-", "-"], d);
    assert!(!ok && err.contains("only once"), "{err}");
}

#[test]
fn strict_test_fails_on_concatenated_zips() {
    let tmp = TempDir::new().unwrap();
    let d = tmp.path();
    fs::write(d.join("a.txt"), "a").unwrap();
    fs::write(d.join("b.txt"), "b").unwrap();
    assert!(baler(&["-q", "c", "one.zip", "a.txt"], d).0);
    assert!(baler(&["-q", "c", "two.zip", "b.txt"], d).0);
    let (ok, _, err) = baler(&["-q", "t", "--strict", "one.zip"], d);
    assert!(ok, "{err}");
    let mut both = fs::read(d.join("one.zip")).unwrap();
    both.extend(fs::read(d.join("two.zip")).unwrap());
    fs::write(d.join("both.zip"), both).unwrap();
    // Plain test passes (the last archive is intact); strict names the trick and fails.
    assert!(baler(&["-q", "t", "both.zip"], d).0);
    let (ok, _, err) = baler(&["-q", "t", "--strict", "both.zip"], d);
    assert!(
        !ok && err.contains("anomaly") && err.contains("concatenated"),
        "{err}"
    );
}
