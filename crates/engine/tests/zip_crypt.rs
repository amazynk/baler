//! Password-protected zips: creating, adding to and converting into them, checked with the
//! zip crate, 7-Zip and bsdtar (Info-ZIP and Python's zipfile cannot read AES).

use std::{
    fs,
    io::Read,
    path::{Path, PathBuf},
    process::Command,
    sync::Arc,
};

use baler_core::{Error, NoProgress, Progress};
use baler_engine::{CreateOptions, Destination, EditOp, EditOptions, Engine, ExtractOptions};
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

fn tool(name: &str) -> bool {
    Command::new(name).arg("--help").output().is_ok()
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

/// Small, empty, compressible-and-large (streamed, deflated) and incompressible-and-large
/// (streamed, stored) files, a directory and a symlink.
fn tree(root: &Path) -> PathBuf {
    let top = root.join("proj");
    fs::create_dir_all(top.join("sub")).unwrap();
    fs::write(top.join("a.txt"), "secret text\n".repeat(20_000)).unwrap();
    fs::write(top.join("empty"), "").unwrap();
    fs::write(top.join("sub/b.txt"), "b").unwrap();
    fs::write(
        top.join("big.txt"),
        "streamed through AES\n".repeat(500_000),
    )
    .unwrap();
    fs::write(top.join("noise.bin"), noise(9 << 20)).unwrap();
    #[cfg(unix)]
    std::os::unix::fs::symlink("a.txt", top.join("link")).unwrap();
    top
}

const FILES: [&str; 5] = ["a.txt", "empty", "sub/b.txt", "big.txt", "noise.bin"];

fn create_encrypted(out: &Path, inputs: &[PathBuf], password: &str) {
    let opts = CreateOptions {
        password: Some(Arc::from(password.as_bytes())),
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

fn same_files(src: &Path, out: &Path, names: &[&str]) {
    for name in names {
        let want = fs::read(src.join(name)).unwrap();
        let got = fs::read(out.join(name)).unwrap_or_else(|e| panic!("{name}: {e}"));
        assert!(got == want, "{name} differs");
    }
}

fn run_ok(cmd: &mut Command) {
    let out = cmd.output().unwrap();
    assert!(
        out.status.success(),
        "{cmd:?}: {}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
}

#[test]
fn encrypted_zip_round_trips_and_interoperates() {
    let tmp = TempDir::new().unwrap();
    let src = tree(tmp.path());
    let archive = tmp.path().join("enc.zip");
    create_encrypted(&archive, std::slice::from_ref(&src), "baler");

    let out = tmp.path().join("out");
    extract(&engine(Some("baler")), &archive, &out).unwrap();
    same_files(&src, &out.join("proj"), &FILES);
    #[cfg(unix)]
    assert_eq!(
        fs::read_link(out.join("proj/link")).unwrap(),
        Path::new("a.txt")
    );
    for password in [None, Some("wrong")] {
        let err = extract(&engine(password), &archive, &out).unwrap_err();
        assert!(err.to_string().contains("password"), "{password:?}: {err}");
    }

    // The zip crate's AES reader is independent of ours.
    let mut z = zip::ZipArchive::new(fs::File::open(&archive).unwrap()).unwrap();
    for name in FILES {
        let mut body = Vec::new();
        z.by_name_decrypt(&format!("proj/{name}"), b"baler")
            .unwrap()
            .read_to_end(&mut body)
            .unwrap();
        assert!(body == fs::read(src.join(name)).unwrap(), "{name}");
        assert!(
            z.by_name_raw(format!("proj/{name}").as_bytes())
                .unwrap()
                .encrypted()
        );
    }

    if tool("7z") {
        run_ok(Command::new("7z").args(["t", "-pbaler"]).arg(&archive));
        let wrong = Command::new("7z")
            .args(["t", "-pwrong"])
            .arg(&archive)
            .output()
            .unwrap();
        assert!(!wrong.status.success());
        let dest = tmp.path().join("7z");
        run_ok(
            Command::new("7z")
                .args(["x", "-y", "-pbaler"])
                .arg(format!("-o{}", dest.display()))
                .arg(&archive),
        );
        same_files(&src, &dest.join("proj"), &FILES);
    }
    if tool("bsdtar") {
        let dest = tmp.path().join("bsdtar");
        fs::create_dir_all(&dest).unwrap();
        run_ok(
            Command::new("bsdtar")
                .args(["-x", "--passphrase", "baler", "-f"])
                .arg(&archive)
                .arg("-C")
                .arg(&dest),
        );
        same_files(&src, &dest.join("proj"), &FILES);
    }
}

#[test]
fn other_formats_refuse_a_password() {
    let tmp = TempDir::new().unwrap();
    let src = tree(tmp.path());
    for (name, empty) in [
        ("x.tar.gz", false),
        ("x.7z", true),
        ("x.gz", false),
        ("x.zip", true),
    ] {
        let opts = CreateOptions {
            password: Some(Arc::from(if empty { &b""[..] } else { b"pw" })),
            ..CreateOptions::default()
        };
        let input = if name == "x.gz" {
            src.join("a.txt")
        } else {
            src.clone()
        };
        let err = Engine::default()
            .create(&tmp.path().join(name), &[input], &opts, &NoProgress)
            .unwrap_err();
        assert!(
            matches!(err, Error::Unsupported(_) | Error::Invalid(_)),
            "{name}: {err}"
        );
        assert!(!tmp.path().join(name).exists());
    }
}

fn add(engine: &Engine, archive: &Path, source: &Path) -> baler_core::Result<Vec<String>> {
    let op = EditOp::Add {
        sources: vec![source.to_owned()],
        into: None,
    };
    engine
        .edit(archive, &[op], &EditOptions::default(), &none())
        .map(|e| e.warnings)
}

#[test]
fn files_added_to_an_encrypted_zip_are_encrypted() {
    let tmp = TempDir::new().unwrap();
    let src = tmp.path().join("src");
    fs::create_dir_all(&src).unwrap();
    fs::write(src.join("old.txt"), "old secret\n".repeat(100)).unwrap();
    let archive = tmp.path().join("enc.zip");
    create_encrypted(&archive, &[src.join("old.txt")], "baler");
    let new = tmp.path().join("new.txt");
    fs::write(&new, "new secret\n".repeat(100)).unwrap();

    // A wrong password is refused before anything is written.
    let before = fs::read(&archive).unwrap();
    let err = add(&engine(Some("wrong")), &archive, &new).unwrap_err();
    assert!(err.to_string().contains("wrong password"), "{err}");
    assert_eq!(fs::read(&archive).unwrap(), before);

    let warnings = add(&engine(Some("baler")), &archive, &new).unwrap();
    assert!(warnings.is_empty(), "{warnings:?}");
    let mut z = zip::ZipArchive::new(fs::File::open(&archive).unwrap()).unwrap();
    for name in ["old.txt", "new.txt"] {
        assert!(
            z.by_name_raw(name.as_bytes()).unwrap().encrypted(),
            "{name}"
        );
        let mut body = String::new();
        z.by_name_decrypt(name, b"baler")
            .unwrap()
            .read_to_string(&mut body)
            .unwrap();
        assert!(body.ends_with("secret\n"), "{name}");
    }
    if tool("7z") {
        run_ok(Command::new("7z").args(["t", "-pbaler"]).arg(&archive));
    }

    // Without a password the addition stays readable, with a warning.
    let plain = tmp.path().join("plain.txt");
    fs::write(&plain, "not secret").unwrap();
    let warnings = add(&Engine::default(), &archive, &plain).unwrap();
    assert_eq!(warnings.len(), 1, "{warnings:?}");
    let mut z = zip::ZipArchive::new(fs::File::open(&archive).unwrap()).unwrap();
    assert!(!z.by_name_raw(b"plain.txt").unwrap().encrypted());

    // Converting into an encrypted zip.
    let out = tmp.path().join("conv.zip");
    let opts = CreateOptions {
        password: Some(Arc::from(&b"other"[..])),
        ..CreateOptions::default()
    };
    engine(Some("baler"))
        .convert(&archive, &out, &opts, &none())
        .unwrap();
    let dest = tmp.path().join("conv");
    extract(&engine(Some("other")), &out, &dest).unwrap();
    assert_eq!(
        fs::read_to_string(dest.join("new.txt")).unwrap(),
        "new secret\n".repeat(100)
    );
}
