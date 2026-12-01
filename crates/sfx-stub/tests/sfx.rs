//! Builds 7z and zip self-extractors with the engine and the freshly built stub, runs them,
//! and checks that baler opens them too.

use std::{
    fs,
    io::Write,
    path::{Path, PathBuf},
    process::Command,
    sync::Arc,
};

use baler_core::{Format, NoProgress, Progress};
use baler_engine::{CreateOptions, Engine, SFX_MAGIC, SfxOptions};

const STUB: &str = env!("CARGO_BIN_EXE_baler-sfx");

fn tree(root: &Path) -> Vec<(PathBuf, Vec<u8>)> {
    let src = root.join("src");
    fs::create_dir_all(src.join("docs/deep")).unwrap();
    let files = vec![
        (
            PathBuf::from("src/readme.txt"),
            b"hello self-extractor\n".to_vec(),
        ),
        (
            PathBuf::from("src/docs/deep/data.bin"),
            (0..200_000u32).map(|i| (i * 7 % 251) as u8).collect(),
        ),
        (PathBuf::from("src/docs/empty"), Vec::new()),
    ];
    for (p, d) in &files {
        fs::write(root.join(p), d).unwrap();
    }
    files
}

fn make(root: &Path, name: &str, layers: Option<Vec<Format>>) -> PathBuf {
    let out = root.join(name);
    let opts = CreateOptions {
        layers,
        sfx: Some(SfxOptions {
            stub: Some(STUB.into()),
        }),
        ..CreateOptions::default()
    };
    let created = Engine::default()
        .create(&out, &[root.join("src")], &opts, &NoProgress)
        .unwrap();
    assert_eq!(created.files, std::slice::from_ref(&out));
    out
}

fn check(root: &Path, exe: &Path, files: &[(PathBuf, Vec<u8>)]) {
    let dest = root.join(format!(
        "{}-out",
        exe.file_name().unwrap().to_string_lossy()
    ));
    let out = Command::new(exe).arg("-o").arg(&dest).output().unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    for (p, d) in files {
        assert!(fs::read(dest.join(p)).unwrap() == *d, "{}", p.display());
    }
    // Nothing is replaced without -y.
    let again = Command::new(exe).arg("-o").arg(&dest).output().unwrap();
    assert!(!again.status.success());
    assert!(
        Command::new(exe)
            .args(["-y", "-o"])
            .arg(&dest)
            .status()
            .unwrap()
            .success()
    );

    let list = Command::new(exe).arg("--list").output().unwrap();
    assert!(list.status.success());
    let text = String::from_utf8_lossy(&list.stdout);
    assert!(
        text.contains("src/docs/deep/data.bin") && text.contains("200000"),
        "{text}"
    );
    assert!(Command::new(exe).arg("--test").status().unwrap().success());

    // The default destination: a folder named after the executable, in the working dir.
    let cwd = root.join(format!(
        "{}-cwd",
        exe.file_name().unwrap().to_string_lossy()
    ));
    fs::create_dir_all(&cwd).unwrap();
    assert!(
        Command::new(exe)
            .current_dir(&cwd)
            .status()
            .unwrap()
            .success()
    );
    let stem = exe.file_stem().unwrap();
    assert!(cwd.join(stem).join("src/readme.txt").is_file());

    // baler opens its own self-extractors.
    let progress: Arc<dyn Progress> = Arc::new(NoProgress);
    let tested = Engine::default().test(exe, &progress).unwrap();
    assert_eq!(tested.files, 3);
}

#[test]
fn sevenz_and_zip_self_extractors() {
    let tmp = tempfile::tempdir_in(env!("CARGO_TARGET_TMPDIR")).unwrap();
    let root = tmp.path();
    let files = tree(root);
    let exe = make(root, "seven.exe", None);
    check(root, &exe, &files);
    let exe = make(root, "zipped.exe", Some(vec![Format::Zip]));
    check(root, &exe, &files);
}

#[test]
fn refuses_unsafe_names() {
    // A zip with a name that climbs out of the destination, hand-made (stored entries).
    fn entry(name: &str, data: &[u8], out: &mut Vec<u8>, central: &mut Vec<u8>) {
        let offset = out.len() as u32;
        let crc = crc(data);
        let mut head = Vec::new();
        head.extend_from_slice(&[0x50, 0x4b, 3, 4, 20, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
        head.extend_from_slice(&crc.to_le_bytes());
        head.extend_from_slice(&(data.len() as u32).to_le_bytes());
        head.extend_from_slice(&(data.len() as u32).to_le_bytes());
        head.extend_from_slice(&(name.len() as u16).to_le_bytes());
        head.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&head);
        out.extend_from_slice(name.as_bytes());
        out.extend_from_slice(data);
        central.extend_from_slice(&[0x50, 0x4b, 1, 2, 20, 0, 20, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
        central.extend_from_slice(&crc.to_le_bytes());
        central.extend_from_slice(&(data.len() as u32).to_le_bytes());
        central.extend_from_slice(&(data.len() as u32).to_le_bytes());
        central.extend_from_slice(&(name.len() as u16).to_le_bytes());
        central.extend_from_slice(&[0; 12]);
        central.extend_from_slice(&offset.to_le_bytes());
        central.extend_from_slice(name.as_bytes());
    }
    fn crc(data: &[u8]) -> u32 {
        let mut c = !0u32;
        for &b in data {
            c ^= u32::from(b);
            for _ in 0..8 {
                c = if c & 1 != 0 {
                    (c >> 1) ^ 0xedb8_8320
                } else {
                    c >> 1
                };
            }
        }
        !c
    }
    let (mut zip, mut central) = (Vec::new(), Vec::new());
    entry("../evil.txt", b"gotcha", &mut zip, &mut central);
    entry("ok.txt", b"fine", &mut zip, &mut central);
    let cd_offset = zip.len() as u32;
    zip.extend_from_slice(&central);
    zip.extend_from_slice(&[0x50, 0x4b, 5, 6, 0, 0, 0, 0, 2, 0, 2, 0]);
    zip.extend_from_slice(&(central.len() as u32).to_le_bytes());
    zip.extend_from_slice(&cd_offset.to_le_bytes());
    zip.extend_from_slice(&[0, 0]);

    let tmp = tempfile::tempdir_in(env!("CARGO_TARGET_TMPDIR")).unwrap();
    let exe = tmp.path().join("evil.exe");
    let mut f = fs::File::create(&exe).unwrap();
    let stub = fs::read(STUB).unwrap();
    f.write_all(&stub).unwrap();
    f.write_all(&zip).unwrap();
    f.write_all(SFX_MAGIC).unwrap();
    f.write_all(&(stub.len() as u64).to_le_bytes()).unwrap();
    drop(f);
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&exe, fs::Permissions::from_mode(0o755)).unwrap();
    }
    let dest = tmp.path().join("inner/out");
    let out = Command::new(&exe).arg("-o").arg(&dest).output().unwrap();
    assert!(!out.status.success(), "unsafe entries make the run fail");
    assert!(String::from_utf8_lossy(&out.stderr).contains("evil"));
    assert_eq!(fs::read(dest.join("ok.txt")).unwrap(), b"fine");
    assert!(!tmp.path().join("inner/evil.txt").exists());
}
