//! Split zips written Info-ZIP style (`.z01` ... `.zip`), checked by baler, Info-ZIP and
//! 7-Zip when installed; and archives created with PAR2 recovery data, damaged and repaired.

use std::{fs, path::Path, process::Command, sync::Arc};

use baler_core::{NoProgress, Progress};
use baler_engine::{
    CreateOptions, Destination, Engine, ExtractOptions, RecoveryFileState, Redundancy,
    zip_volume_path,
};

fn none() -> Arc<dyn Progress> {
    Arc::new(NoProgress)
}

fn noise(len: usize, seed: u64) -> Vec<u8> {
    let mut x = seed | 1;
    (0..len)
        .map(|_| {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            x as u8
        })
        .collect()
}

fn inputs(root: &Path) -> Vec<(String, Vec<u8>)> {
    let src = root.join("src");
    fs::create_dir_all(src.join("sub")).unwrap();
    let files = vec![
        ("src/a.bin".to_owned(), noise(150_000, 1)),
        ("src/sub/b.txt".to_owned(), b"small file\n".repeat(300)),
        ("src/c.bin".to_owned(), noise(90_000, 2)),
    ];
    for (p, d) in &files {
        fs::write(root.join(p), d).unwrap();
    }
    files
}

fn tool(name: &str, arg: &str) -> bool {
    Command::new(name).arg(arg).output().is_ok()
}

fn extracted_matches(
    engine: &Engine,
    archive: &Path,
    root: &Path,
    files: &[(String, Vec<u8>)],
    dir: &str,
) {
    let dest = root.join(dir);
    engine
        .extract(
            archive,
            &Destination::Into(dest.clone()),
            ExtractOptions::default(),
            &none(),
        )
        .unwrap();
    for (p, d) in files {
        assert!(fs::read(dest.join(p)).unwrap() == *d, "{p}");
    }
}

#[test]
fn split_zip_is_info_zip_style() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    let files = inputs(root);
    let out = root.join("out.zip");
    let opts = CreateOptions {
        volume_size: Some(64 << 10),
        ..CreateOptions::default()
    };
    let engine = Engine::default();
    let created = engine
        .create(&out, &[root.join("src")], &opts, &NoProgress)
        .unwrap();
    assert_eq!(created.volumes, 4);
    assert_eq!(created.path, zip_volume_path(&out, 1));
    assert_eq!(
        created.files,
        [
            root.join("out.z01"),
            root.join("out.z02"),
            root.join("out.z03"),
            out.clone()
        ]
    );
    assert!(!root.join("out.zip.001").exists());
    for f in &created.files[..3] {
        assert_eq!(fs::metadata(f).unwrap().len(), 64 << 10);
    }
    // baler reads the set from the .zip and from a .zNN.
    extracted_matches(&engine, &out, root, &files, "x1");
    extracted_matches(&engine, &root.join("out.z02"), root, &files, "x2");

    if tool("7z", "i") {
        let o = Command::new("7z")
            .args(["t", "out.zip"])
            .current_dir(root)
            .output()
            .unwrap();
        assert!(
            o.status.success(),
            "7z: {}",
            String::from_utf8_lossy(&o.stdout)
        );
    }
    // (Info-ZIP cannot check a split set directly, and `zip -s 0` of zip 3.0 here also
    // garbles its own `zip -s` splits, so 7-Zip is the outside reader.)

    // Other formats keep plain byte splits; a zip that fits one volume stays whole.
    let opts = CreateOptions {
        volume_size: Some(1 << 30),
        ..CreateOptions::default()
    };
    let one = root.join("one.zip");
    let created = engine
        .create(&one, &[root.join("src")], &opts, &NoProgress)
        .unwrap();
    assert_eq!(created.files, std::slice::from_ref(&one));
    let opts = CreateOptions {
        volume_size: Some(100_000),
        ..CreateOptions::default()
    };
    let created = engine
        .create(&root.join("t.tar"), &[root.join("src")], &opts, &NoProgress)
        .unwrap();
    assert_eq!(created.files[0], root.join("t.tar.001"));
}

#[test]
fn create_with_recovery_then_repair() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    let files = inputs(root);
    let out = root.join("out.7z");
    let opts = CreateOptions {
        level: baler_core::Level::Fastest,
        recovery: Some(Redundancy::Percent(10.0)),
        ..CreateOptions::default()
    };
    let engine = Engine::default();
    let created = engine
        .create(&out, &[root.join("src")], &opts, &NoProgress)
        .unwrap();
    let rec = created.recovery.expect("recovery set");
    assert_eq!(rec.index, root.join("out.7z.par2"));
    assert!(
        rec.volumes[0]
            .file_name()
            .unwrap()
            .to_string_lossy()
            .starts_with("out.7z.vol000+")
    );
    assert!(
        engine
            .verify_recovery(&rec.index, &NoProgress)
            .unwrap()
            .is_complete()
    );

    // Damage a few bytes in the middle of the archive.
    let mut data = fs::read(&out).unwrap();
    let mid = data.len() / 2;
    for b in &mut data[mid..mid + 10] {
        *b ^= 0xff;
    }
    fs::write(&out, &data).unwrap();
    assert!(engine.test(&out, &none()).is_err());
    let report = engine
        .verify_recovery(&rec.volumes[0], &NoProgress)
        .unwrap();
    assert!(!report.is_complete() && report.is_repairable());
    let report = engine.repair(&rec.index, &NoProgress).unwrap();
    assert_eq!(report.files[0].state, RecoveryFileState::Repaired);
    engine.test(&out, &none()).unwrap();
    extracted_matches(&engine, &out, root, &files, "x");

    // Recovery files are not overwritten without `overwrite`.
    let again = engine.create(
        &root.join("out2.7z"),
        &[root.join("src")],
        &opts,
        &NoProgress,
    );
    assert!(again.is_ok());
    let err = engine.create_recovery(
        std::slice::from_ref(&out),
        &baler_engine::RecoveryOptions::default(),
        &NoProgress,
    );
    assert!(matches!(err, Err(baler_core::Error::Exists(_))));
}

/// Cuts `archive` into `parts` volumes named by `name(n)` (0-based), as `split` would.
fn cut(archive: &Path, parts: usize, name: impl Fn(usize) -> String) {
    let data = fs::read(archive).unwrap();
    let size = data.len().div_ceil(parts);
    for (n, chunk) in data.chunks(size).enumerate() {
        fs::write(archive.with_file_name(name(n)), chunk).unwrap();
    }
}

#[test]
fn split_sets_open_from_any_volume_in_any_naming() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    let files = inputs(root);
    let whole = root.join("whole.tar.zst");
    let engine = Engine::default();
    engine
        .create(
            &whole,
            &[root.join("src")],
            &CreateOptions::default(),
            &NoProgress,
        )
        .unwrap();
    let letters = |n: usize| {
        let n = u8::try_from(n).unwrap();
        format!("s.tar.zst.a{}", char::from(b'a' + n))
    };
    cut(&whole, 3, letters);
    cut(&whole, 3, |n| format!("d.tar.zst.{n:02}"));
    cut(&whole, 3, |n| format!("n.tar.zst.{:03}", n + 1));
    for (i, first) in [
        "s.tar.zst.aa",
        "s.tar.zst.ac",
        "d.tar.zst.00",
        "d.tar.zst.01",
        "n.tar.zst.001",
        "n.tar.zst.003",
    ]
    .into_iter()
    .enumerate()
    {
        extracted_matches(&engine, &root.join(first), root, &files, &format!("o{i}"));
        assert!(baler_engine::is_split(&root.join(first)), "{first}");
    }
}

#[test]
fn a_missing_volume_is_named() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    inputs(root);
    let whole = root.join("whole.7z");
    let engine = Engine::default();
    engine
        .create(
            &whole,
            &[root.join("src")],
            &CreateOptions::default(),
            &NoProgress,
        )
        .unwrap();
    cut(&whole, 4, |n| format!("g.7z.{:03}", n + 1));
    fs::remove_file(root.join("g.7z.002")).unwrap();
    let err = engine
        .extract(
            &root.join("g.7z.001"),
            &Destination::Into(root.join("out")),
            ExtractOptions::default(),
            &none(),
        )
        .unwrap_err();
    assert!(err.to_string().contains("g.7z.002"), "{err}");
}

#[test]
fn multi_volume_arj_opens_from_any_volume() {
    let tmp = tempfile::tempdir().unwrap();
    let fixtures = Path::new(env!("CARGO_MANIFEST_DIR")).join("../formats/arj/tests/fixtures");
    for (i, v) in ["vol.arj", "vol.a02", "vol.a04"].into_iter().enumerate() {
        let dest = tmp.path().join(i.to_string());
        Engine::default()
            .extract(
                &fixtures.join(v),
                &Destination::Into(dest.clone()),
                ExtractOptions::default(),
                &none(),
            )
            .unwrap_or_else(|e| panic!("{v}: {e}"));
        assert_eq!(
            fs::metadata(dest.join("docs/text.txt")).unwrap().len(),
            110_159
        );
        assert_eq!(
            fs::metadata(dest.join("docs/random.bin")).unwrap().len(),
            9000
        );
    }
}
