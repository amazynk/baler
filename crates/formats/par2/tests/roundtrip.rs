//! Create, damage, verify and repair; and, when par2cmdline (`par2`) is installed, that it
//! verifies and repairs our sets and that we repair its sets.

use std::{
    fs,
    path::{Path, PathBuf},
    process::Command,
};

use baler_core::{Cancel, NoProgress};
use baler_par2::{CreateOptions, FileState, Redundancy, create, repair, repair_with_limit, verify};

fn data(len: usize, seed: u64) -> Vec<u8> {
    let mut x = seed | 1;
    (0..len)
        .map(|i| {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            // Partly compressible, partly noise.
            if (i / 1000) % 3 == 0 {
                (i % 7) as u8
            } else {
                x as u8
            }
        })
        .collect()
}

fn setup(dir: &Path) -> Vec<(PathBuf, Vec<u8>)> {
    fs::create_dir_all(dir.join("sub")).unwrap();
    let files = vec![
        (dir.join("a.bin"), data(300_001, 1)),
        (dir.join("sub/b.txt"), data(5_000, 2)),
        (dir.join("c.bin"), data(70_000, 3)),
    ];
    for (p, d) in &files {
        fs::write(p, d).unwrap();
    }
    files
}

fn flip(path: &Path, at: &[usize]) {
    let mut d = fs::read(path).unwrap();
    for &i in at {
        d[i] ^= 0x5a;
    }
    fs::write(path, d).unwrap();
}

fn par2cmdline() -> bool {
    Command::new("par2")
        .arg("-V")
        .output()
        .is_ok_and(|o| o.status.success())
}

fn opts(redundancy: Redundancy, slice: Option<u64>, memory_limit: usize) -> CreateOptions {
    CreateOptions {
        redundancy,
        slice_size: slice,
        memory_limit,
        ..CreateOptions::default()
    }
}

#[test]
fn damage_and_repair() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path();
    let files = setup(dir);
    let par2 = dir.join("set.par2");
    let paths: Vec<PathBuf> = files.iter().map(|f| f.0.clone()).collect();
    let made = create(
        &par2,
        &paths,
        &CreateOptions::default(),
        &NoProgress,
        &Cancel::new(),
    )
    .unwrap();
    assert_eq!(made.slice_size, 4096);
    assert_eq!(made.source_slices, 74 + 2 + 18);
    assert_eq!(made.recovery_slices, 10);
    assert_eq!(made.volumes, [dir.join("set.vol000+10.par2")]);
    let report = verify(&par2, &NoProgress, &Cancel::new()).unwrap();
    assert!(report.is_complete());
    assert_eq!(report.recovery_slices, 10);

    // Three damaged slices in a.bin, c.bin gone, b.txt truncated (both its slices).
    flip(&files[0].0, &[0, 4096 * 7 + 3, 300_000]);
    fs::remove_file(&files[2].0).unwrap();
    // Not repairable yet: 3 + 18 + 2 > 10.
    let report = verify(&made.volumes[0], &NoProgress, &Cancel::new()).unwrap();
    assert_eq!(report.bad_slices, 3 + 18);
    assert!(!report.is_repairable());
    assert!(repair(&par2, &NoProgress, &Cancel::new()).is_err());
    // Nothing was touched by the failed repair.
    assert!(!files[2].0.exists());

    fs::write(&files[2].0, &files[2].1).unwrap();
    fs::write(&files[1].0, &files[1].1[..10]).unwrap();
    let report = verify(&par2, &NoProgress, &Cancel::new()).unwrap();
    let states: Vec<_> = report
        .files
        .iter()
        .map(|f| (f.name.as_str(), f.state, f.bad_slices))
        .collect();
    assert!(states.contains(&("a.bin", FileState::Damaged, 3)));
    assert!(states.contains(&("sub/b.txt", FileState::Damaged, 2)));
    assert!(states.contains(&("c.bin", FileState::Complete, 0)));
    assert!(report.is_repairable());
    let repaired = repair(&par2, &NoProgress, &Cancel::new()).unwrap();
    assert_eq!(
        repaired
            .files
            .iter()
            .filter(|f| f.state == FileState::Repaired)
            .count(),
        2
    );
    for (p, d) in &files {
        assert!(fs::read(p).unwrap() == *d, "{}", p.display());
    }
    assert!(
        verify(&par2, &NoProgress, &Cancel::new())
            .unwrap()
            .is_complete()
    );
}

/// Small memory limits split the work into passes; the output must not change.
#[test]
fn passes_match_single_pass() {
    let tmp = tempfile::tempdir().unwrap();
    let files = setup(tmp.path());
    let paths: Vec<PathBuf> = files.iter().map(|f| f.0.clone()).collect();
    let one = tmp.path().join("one.par2");
    let many = tmp.path().join("many.par2");
    create(
        &one,
        &paths,
        &opts(Redundancy::Blocks(7), Some(8192), 1 << 30),
        &NoProgress,
        &Cancel::new(),
    )
    .unwrap();
    create(
        &many,
        &paths,
        &opts(Redundancy::Blocks(7), Some(8192), 7 * 1000),
        &NoProgress,
        &Cancel::new(),
    )
    .unwrap();
    let a = fs::read(tmp.path().join("one.vol000+07.par2")).unwrap();
    let b = fs::read(tmp.path().join("many.vol000+07.par2")).unwrap();
    assert!(a == b);

    fs::remove_file(&files[1].0).unwrap();
    flip(&files[0].0, &[9000, 100_000, 200_000, 299_999]);
    let report = repair_with_limit(&many, 3000, &NoProgress, &Cancel::new()).unwrap();
    assert_eq!(report.bad_slices, 1 + 4);
    for (p, d) in &files {
        assert!(fs::read(p).unwrap() == *d, "{}", p.display());
    }
}

#[test]
fn par2cmdline_reads_ours() {
    if !par2cmdline() {
        eprintln!("par2cmdline not installed; skipping");
        return;
    }
    let tmp = tempfile::tempdir().unwrap();
    let files = setup(tmp.path());
    let paths: Vec<PathBuf> = files.iter().map(|f| f.0.clone()).collect();
    let par2 = tmp.path().join("ours.par2");
    create(
        &par2,
        &paths,
        &opts(Redundancy::Percent(25.0), None, 1 << 30),
        &NoProgress,
        &Cancel::new(),
    )
    .unwrap();
    let run = |cmd: &str| {
        Command::new("par2")
            .args([cmd, "-q"])
            .arg(&par2)
            .current_dir(tmp.path())
            .output()
            .unwrap()
    };
    let out = run("verify");
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stdout)
    );
    flip(&files[0].0, &[5, 50_000, 250_000]);
    fs::remove_file(&files[1].0).unwrap();
    assert!(!run("verify").status.success());
    let out = run("repair");
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stdout)
    );
    for (p, d) in &files {
        assert!(fs::read(p).unwrap() == *d, "{}", p.display());
    }
}

#[test]
fn we_repair_par2cmdline_sets() {
    if !par2cmdline() {
        eprintln!("par2cmdline not installed; skipping");
        return;
    }
    let tmp = tempfile::tempdir().unwrap();
    let files = setup(tmp.path());
    let out = Command::new("par2")
        .args([
            "create",
            "-q",
            "-r20",
            "-s8192",
            "-n3",
            "theirs.par2",
            "a.bin",
            "sub/b.txt",
            "c.bin",
        ])
        .current_dir(tmp.path())
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let par2 = tmp.path().join("theirs.par2");
    let report = verify(&par2, &NoProgress, &Cancel::new()).unwrap();
    assert!(report.is_complete());
    assert_eq!(report.files.len(), 3);
    assert!(report.recovery_slices > 0);
    flip(&files[2].0, &[1, 30_000]);
    fs::remove_file(&files[1].0).unwrap();
    let report = verify(&par2, &NoProgress, &Cancel::new()).unwrap();
    assert_eq!(report.bad_slices, 3);
    repair(&par2, &NoProgress, &Cancel::new()).unwrap();
    for (p, d) in &files {
        assert!(fs::read(p).unwrap() == *d, "{}", p.display());
    }
    // par2cmdline agrees.
    let out = Command::new("par2")
        .args(["verify", "-q", "theirs.par2"])
        .current_dir(tmp.path())
        .output()
        .unwrap();
    assert!(out.status.success());
}

/// Bytes inserted into or deleted from the middle of a file shift every later slice; those
/// are found at their new offsets (rolling CRC-32 plus MD5), so only the slice holding the
/// change needs recovery data.
#[test]
fn shifted_slices_are_found_and_moved_back() {
    for (what, edit) in [("insert", 0usize), ("delete", 1)] {
        let tmp = tempfile::tempdir().unwrap();
        let path = tmp.path().join("f.bin");
        let orig = data(200_000, 9);
        fs::write(&path, &orig).unwrap();
        let other = tmp.path().join("g.bin");
        fs::write(&other, data(9_000, 10)).unwrap();
        let par2 = tmp.path().join("f.par2");
        create(
            &par2,
            &[path.clone(), other.clone()],
            &opts(Redundancy::Blocks(2), Some(4096), 256 << 20),
            &NoProgress,
            &Cancel::new(),
        )
        .unwrap();
        let mut changed = orig.clone();
        if edit == 0 {
            changed.splice(50_000..50_000, [0xAB; 100]);
        } else {
            changed.drain(120_000..120_010);
        }
        fs::write(&path, &changed).unwrap();
        let report = verify(&par2, &NoProgress, &Cancel::new()).unwrap();
        let f = &report.files[0];
        assert_eq!(f.state, FileState::Damaged, "{what}");
        // 49 slices: the one holding the change is lost, the ones after it are found.
        let lost = if edit == 0 { 12 } else { 29 };
        assert_eq!(f.bad_slices, 1, "{what}");
        assert_eq!(f.found_slices, 48 - lost, "{what}");
        assert_eq!(report.bad_slices, 1, "{what}");
        assert_eq!(report.found_slices, 48 - lost, "{what}");
        assert!(!report.is_complete() && report.is_repairable(), "{what}");
        let repaired = repair(&par2, &NoProgress, &Cancel::new()).unwrap();
        assert_eq!(repaired.files[0].state, FileState::Repaired);
        assert!(fs::read(&path).unwrap() == orig, "{what}");
        assert!(
            verify(&par2, &NoProgress, &Cancel::new())
                .unwrap()
                .is_complete()
        );
    }
}

/// The same with par2cmdline on the other side: it counts the same available blocks in
/// our set and repairs it, and we repair its set.
#[test]
fn shifted_slices_interoperate_with_par2cmdline() {
    if !par2cmdline() {
        eprintln!("par2cmdline not installed; skipping");
        return;
    }
    for theirs in [false, true] {
        let tmp = tempfile::tempdir().unwrap();
        let path = tmp.path().join("f.bin");
        let orig = data(200_000, 11);
        fs::write(&path, &orig).unwrap();
        let par2 = tmp.path().join("f.par2");
        if theirs {
            let out = Command::new("par2")
                .args(["create", "-q", "-s4096", "-c3", "f.par2", "f.bin"])
                .current_dir(tmp.path())
                .output()
                .unwrap();
            assert!(out.status.success(), "{out:?}");
        } else {
            create(
                &par2,
                std::slice::from_ref(&path),
                &opts(Redundancy::Blocks(3), Some(4096), 256 << 20),
                &NoProgress,
                &Cancel::new(),
            )
            .unwrap();
        }
        let mut changed = orig.clone();
        changed.splice(70_000..70_000, *b"inserted bytes");
        changed.drain(150_000..150_333);
        fs::write(&path, &changed).unwrap();
        let report = verify(&par2, &NoProgress, &Cancel::new()).unwrap();
        assert_eq!(report.bad_slices, 2, "theirs: {theirs}");
        let out = Command::new("par2")
            .args(["verify", "f.par2"])
            .current_dir(tmp.path())
            .output()
            .unwrap();
        let text = String::from_utf8_lossy(&out.stdout);
        let available = report.source_slices - report.bad_slices;
        assert!(
            text.contains(&format!(
                "You have {available} out of {} data blocks available",
                report.source_slices
            )),
            "{text}"
        );
        if theirs {
            repair(&par2, &NoProgress, &Cancel::new()).unwrap();
        } else {
            let out = Command::new("par2")
                .args(["repair", "-q", "f.par2"])
                .current_dir(tmp.path())
                .output()
                .unwrap();
            assert!(out.status.success(), "{out:?}");
        }
        assert!(fs::read(&path).unwrap() == orig, "theirs: {theirs}");
    }
}
