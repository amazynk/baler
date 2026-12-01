//! Mounts a real archive through FUSE and reads it back; skipped where FUSE is unavailable
//! (no `/dev/fuse` or `fusermount3`, as in many containers and CI runners).

#![cfg(target_os = "linux")]

use std::{fs, path::Path, process::Command, time::Instant};

use baler_core::NoProgress;
use baler_engine::{CreateOptions, Engine};

fn fuse_available() -> bool {
    Path::new("/dev/fuse").exists()
        && Command::new("fusermount3")
            .arg("--version")
            .output()
            .is_ok_and(|o| o.status.success())
}

#[test]
fn mounted_archive_reads_like_its_files() {
    if !fuse_available() {
        eprintln!("skip: FUSE is not available here");
        return;
    }
    let tmp = tempfile::tempdir().unwrap();
    let src = tmp.path().join("src");
    fs::create_dir_all(src.join("dir")).unwrap();
    let big: Vec<u8> = (0..300_000u32).map(|i| (i * 31 % 251) as u8).collect();
    fs::write(src.join("big.bin"), &big).unwrap();
    fs::write(src.join("dir/small.txt"), "hello\n").unwrap();
    std::os::unix::fs::symlink("dir/small.txt", src.join("link")).unwrap();
    let archive = tmp.path().join("a.tar.zst");
    Engine::default()
        .create(
            &archive,
            std::slice::from_ref(&src),
            &CreateOptions::default(),
            &NoProgress,
        )
        .unwrap();

    let mnt = tmp.path().join("mnt");
    fs::create_dir(&mnt).unwrap();
    let (a, m) = (archive.clone(), mnt.clone());
    let serving = std::thread::spawn(move || baler_mount::mount(&Engine::default(), &a, &m, false));
    let started = Instant::now();
    while !mnt.join("src").exists() {
        assert!(started.elapsed().as_secs() < 20, "not mounted");
        assert!(!serving.is_finished(), "{:?}", serving.join());
    }
    let result = std::panic::catch_unwind(|| {
        assert_eq!(fs::read(mnt.join("src/big.bin")).unwrap(), big);
        assert_eq!(
            fs::read_to_string(mnt.join("src/dir/small.txt")).unwrap(),
            "hello\n"
        );
        assert_eq!(
            fs::read_link(mnt.join("src/link")).unwrap(),
            Path::new("dir/small.txt")
        );
        assert_eq!(fs::read_to_string(mnt.join("src/link")).unwrap(), "hello\n");
        assert!(fs::write(mnt.join("src/new"), "x").is_err(), "read-only");
    });
    let unmounted = Command::new("fusermount3")
        .arg("-u")
        .arg(&mnt)
        .status()
        .unwrap();
    assert!(unmounted.success());
    serving.join().unwrap().unwrap();
    result.unwrap();
}
