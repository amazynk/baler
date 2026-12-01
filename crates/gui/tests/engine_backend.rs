//! The GUI's engine backend against small archives made in a temp dir.

use std::{
    fs,
    io::Write,
    path::{Path, PathBuf},
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, Ordering},
    },
};

use baler_gui::{
    backend::{
        Backend, BackendError, CreateRequest, EntryKind, ExtractRequest, JobContext, Location,
        Progress,
    },
    engine_backend::EngineBackend,
};
use tempfile::TempDir;

fn write(path: &Path, data: &[u8]) {
    fs::create_dir_all(path.parent().unwrap()).unwrap();
    fs::write(path, data).unwrap();
}

fn create(backend: &EngineBackend, output: &Path, format: &str, inputs: Vec<PathBuf>) {
    backend
        .create(
            &CreateRequest {
                inputs,
                output: output.to_owned(),
                format: format.into(),
                level: None,
                password: None,
                volume_size: None,
                test_after: true,
                recovery_percent: None,
                sfx: false,
            },
            &JobContext::detached(),
        )
        .unwrap();
}

/// `backup.tar.zst` holding `site.zip` (with `index.html` and `assets/`), `docs/readme.txt`
/// and `data.bin`.
struct Sample {
    _tmp: TempDir,
    root: PathBuf,
    backup: PathBuf,
}

fn sample(backend: &EngineBackend) -> Sample {
    let tmp = TempDir::new().unwrap();
    let root = tmp.path().to_owned();
    let site = root.join("src/site");
    write(
        &site.join("index.html"),
        b"<!doctype html><title>hi</title>",
    );
    write(
        &site.join("assets/app.js"),
        &b"console.log(1);\n".repeat(200),
    );
    write(&site.join("assets/manifest.json"), br#"{"name": "site"}"#);
    let outer = root.join("src/outer");
    fs::create_dir_all(&outer).unwrap();
    create(
        backend,
        &outer.join("site.zip"),
        "zip",
        vec![site.join("index.html"), site.join("assets")],
    );
    write(&outer.join("docs/readme.txt"), b"read me first\n");
    write(
        &outer.join("data.bin"),
        &(0..=255u8).cycle().take(70_000).collect::<Vec<_>>(),
    );
    let backup = root.join("backup.tar.zst");
    create(
        backend,
        &backup,
        "tar.zst",
        vec![
            outer.join("site.zip"),
            outer.join("docs"),
            outer.join("data.bin"),
        ],
    );
    Sample {
        _tmp: tmp,
        root,
        backup,
    }
}

fn names(backend: &dyn Backend, loc: &Location, dir: &str) -> Vec<String> {
    let mut v: Vec<String> = backend
        .list(loc, dir)
        .unwrap()
        .into_iter()
        .map(|e| e.name)
        .collect();
    v.sort();
    v
}

#[test]
fn opens_and_lists_nested() {
    let backend = EngineBackend::new();
    let s = sample(&backend);
    let loc = Location::new(&s.backup);
    let info = backend.open(&loc, None).unwrap();
    assert_eq!(info.format, "zstd");
    assert!(info.editable);
    assert!(info.has_checksums);
    assert_eq!(info.packed, fs::metadata(&s.backup).unwrap().len());

    let root = backend.list(&loc, "").unwrap();
    let site = root.iter().find(|e| e.name == "site.zip").unwrap();
    assert_eq!(site.kind, EntryKind::Archive);
    assert_eq!(site.format.as_deref(), Some("zip"));
    let docs = root.iter().find(|e| e.name == "docs").unwrap();
    assert_eq!(docs.kind, EntryKind::Dir);
    assert_eq!(docs.children, Some(1));
    assert_eq!(docs.size, 14);
    let data = root.iter().find(|e| e.name == "data.bin").unwrap();
    assert_eq!((data.kind, data.size), (EntryKind::File, 70_000));
    assert!(data.modified.is_some());

    let nested = loc.join("site.zip");
    let info = backend.open(&nested, None).unwrap();
    assert_eq!(info.format, "zip");
    assert!(info.editable, "zip inside tar.zst can be edited");
    assert_eq!(
        names(&backend, &nested, "assets"),
        ["app.js", "manifest.json"]
    );
    let assets = backend.list(&nested, "").unwrap();
    let assets = assets.iter().find(|e| e.name == "assets").unwrap();
    assert!(assets.packed.is_some_and(|p| p > 0), "zip entries sum up");
    assert_eq!(docs.packed, None, "tar stores no packed sizes");
    assert!(matches!(
        backend.list(&nested, "nope"),
        Err(BackendError::NotFound(_))
    ));

    // A nested location lists without any prior `open`, on a fresh backend too.
    let fresh = EngineBackend::new();
    assert_eq!(names(&fresh, &nested, ""), ["assets", "index.html"]);
}

#[test]
fn reads_heads_and_unsafe_paths() {
    let backend = EngineBackend::new();
    let s = sample(&backend);
    let loc = Location::new(&s.backup);
    assert_eq!(
        backend.read_head(&loc, "docs/readme.txt", 4).unwrap(),
        b"read"
    );
    let nested = loc.join("site.zip");
    assert_eq!(
        backend
            .read_head(&nested, "assets/manifest.json", 1000)
            .unwrap(),
        br#"{"name": "site"}"#
    );
    assert!(matches!(
        backend.read_head(&nested, "missing.txt", 10),
        Err(BackendError::NotFound(_))
    ));
    assert!(backend.unsafe_paths(&loc).unwrap().is_empty());
}

#[test]
fn extracts_a_selection_and_everything() {
    let backend = EngineBackend::new();
    let s = sample(&backend);
    let loc = Location::new(&s.backup);
    let dest = s.root.join("out1");
    let summary = backend
        .extract(
            &ExtractRequest {
                location: loc.clone(),
                paths: vec!["docs/readme.txt".into()],
                destination: dest.clone(),
            },
            &JobContext::detached(),
        )
        .unwrap();
    assert_eq!(summary.files, 1);
    assert_eq!(
        fs::read(dest.join("docs/readme.txt")).unwrap(),
        b"read me first\n"
    );
    assert!(!dest.join("data.bin").exists());

    // Everything from the nested zip, with progress.
    let reports = Arc::new(Mutex::new(Vec::<Progress>::new()));
    let seen = Arc::clone(&reports);
    let job = JobContext::new(Arc::new(AtomicBool::new(false)), move |p| {
        seen.lock().unwrap().push(p.clone());
    });
    let dest = s.root.join("out2");
    let summary = backend
        .extract(
            &ExtractRequest {
                location: loc.join("site.zip"),
                paths: Vec::new(),
                destination: dest.clone(),
            },
            &job,
        )
        .unwrap();
    assert_eq!(summary.files, 3);
    assert_eq!(
        fs::read(dest.join("assets/manifest.json")).unwrap(),
        br#"{"name": "site"}"#
    );
    let reports = reports.lock().unwrap();
    let last = reports.last().expect("progress reported");
    assert!(last.total > 0 && last.done == last.total);
}

/// An archive from a Mac: the `._name` file macOS stores beside a file is that file's
/// attributes, not something to browse. It is counted, and listed only when asked for.
#[test]
fn mac_metadata_is_hidden_unless_asked_for() {
    let backend = EngineBackend::new();
    let tmp = TempDir::new().unwrap();
    let mac = tmp.path().join("mac");
    let attributes =
        baler_core::appledouble::encode(&[("user.baler".to_owned(), b"v".to_vec())]).unwrap();
    write(&mac.join("note.txt"), b"text");
    write(&mac.join("._note.txt"), &attributes);
    let archive = tmp.path().join("mac.tar");
    create(&backend, &archive, "tar", vec![mac]);
    let loc = Location::new(&archive);

    let info = backend.open(&loc, None).unwrap();
    assert_eq!((info.entries, info.mac_metadata), (2, 1));
    assert_eq!(names(&backend, &loc, "mac"), ["note.txt"]);
    let dest = tmp.path().join("out");
    let summary = backend
        .extract(
            &ExtractRequest {
                location: loc.clone(),
                paths: Vec::new(),
                destination: dest.clone(),
            },
            &JobContext::detached(),
        )
        .unwrap();
    assert_eq!(summary.files, 1);
    assert_eq!(fs::read(dest.join("mac/note.txt")).unwrap(), b"text");
    assert!(!dest.join("mac/._note.txt").exists());

    backend.set_mac_metadata(true);
    let info = backend.open(&loc, None).unwrap();
    assert_eq!((info.entries, info.mac_metadata), (3, 0));
    assert_eq!(names(&backend, &loc, "mac"), ["._note.txt", "note.txt"]);
    backend.set_mac_metadata(false);
    backend.open(&loc, None).unwrap();
    assert_eq!(names(&backend, &loc, "mac"), ["note.txt"]);
}

#[test]
fn add_delete_rename_round_trip() {
    let backend = EngineBackend::new();
    let s = sample(&backend);
    let new_file = s.root.join("new/notes.md");
    write(&new_file, b"# notes\n");

    for loc in [
        Location::new(&s.backup),
        Location::new(&s.backup).join("site.zip"),
    ] {
        let job = JobContext::detached();
        backend
            .add(&loc, "assets", std::slice::from_ref(&new_file), &job)
            .unwrap_or_else(|e| panic!("add to {}: {e}", loc.name()));
        assert!(names(&backend, &loc, "assets").contains(&"notes.md".to_owned()));
        assert_eq!(
            backend.read_head(&loc, "assets/notes.md", 100).unwrap(),
            b"# notes\n"
        );

        backend
            .rename(&loc, "assets/notes.md", "renamed.md")
            .unwrap();
        let after = names(&backend, &loc, "assets");
        assert!(after.contains(&"renamed.md".to_owned()));
        assert!(!after.contains(&"notes.md".to_owned()));
        assert!(matches!(
            backend.rename(&loc, "assets/renamed.md", "a/b"),
            Err(BackendError::Failed(_))
        ));

        backend
            .delete(&loc, &["assets/renamed.md".into()], &job)
            .unwrap();
        // In the tar the folder existed only for the added file, so it may be gone too.
        let left = backend.list(&loc, "assets").unwrap_or_default();
        assert!(!left.iter().any(|e| e.name == "renamed.md"));
    }
    // The outer archive still holds everything, and the nested zip stays intact.
    let outer = Location::new(&s.backup);
    assert_eq!(
        names(&backend, &outer, ""),
        ["data.bin", "docs", "site.zip"]
    );
    assert_eq!(
        names(&backend, &outer.join("site.zip"), "assets"),
        ["app.js", "manifest.json"]
    );
    let report = backend
        .test(&outer.join("site.zip"), &JobContext::detached())
        .unwrap();
    assert!(report.failed.is_empty(), "{report:?}");
    assert_eq!(report.checked, 3);

    // Rename conflicts are refused.
    assert!(matches!(
        backend.rename(&outer, "data.bin", "docs"),
        Err(BackendError::Failed(_))
    ));
}

#[test]
fn compressed_single_file_is_not_editable() {
    let backend = EngineBackend::new();
    let tmp = TempDir::new().unwrap();
    let src = tmp.path().join("notes.txt");
    write(&src, &b"line\n".repeat(100));
    let out = tmp.path().join("notes.txt.zst");
    create(&backend, &out, "zst", vec![src]);
    let info = backend.open(&Location::new(&out), None).unwrap();
    assert!(!info.editable);
    assert!(matches!(
        backend.delete(
            &Location::new(&out),
            &["notes.txt".into()],
            &JobContext::detached()
        ),
        Err(BackendError::Unsupported(_))
    ));
}

#[test]
fn cancels() {
    let backend = EngineBackend::new();
    let s = sample(&backend);
    let loc = Location::new(&s.backup);
    let request = ExtractRequest {
        location: loc.clone(),
        paths: Vec::new(),
        destination: s.root.join("cancelled"),
    };
    // Cancelled before it starts.
    let job = JobContext::new(Arc::new(AtomicBool::new(true)), |_| {});
    assert_eq!(
        backend.extract(&request, &job).unwrap_err(),
        BackendError::Cancelled
    );
    assert_eq!(
        backend.test(&loc, &job).unwrap_err(),
        BackendError::Cancelled
    );

    // Cancelled from the first progress report, as the Cancel button would.
    let flag = Arc::new(AtomicBool::new(false));
    let set = Arc::clone(&flag);
    let job = JobContext::new(Arc::clone(&flag), move |_| {
        set.store(true, Ordering::Relaxed);
    });
    let big = s.root.join("big");
    write(
        &big.join("random.bin"),
        &(0..8u32 << 20)
            .map(|i| (i.wrapping_mul(2_654_435_761) >> 13) as u8)
            .collect::<Vec<_>>(),
    );
    let archive = s.root.join("big.tar");
    create(&backend, &archive, "tar", vec![big]);
    let request = ExtractRequest {
        location: Location::new(&archive),
        paths: Vec::new(),
        destination: s.root.join("cancelled2"),
    };
    assert_eq!(
        backend.extract(&request, &job).unwrap_err(),
        BackendError::Cancelled
    );
    assert!(
        !s.root.join("cancelled2/big/random.bin").exists() || {
            // A partial file may exist, but never the whole one.
            fs::metadata(s.root.join("cancelled2/big/random.bin"))
                .unwrap()
                .len()
                < 8 << 20
        }
    );
}

#[test]
fn advises() {
    let backend = EngineBackend::new();
    let s = sample(&backend);
    let inputs = vec![s.root.join("src")];
    let summary = backend.summarize(&inputs).unwrap();
    assert!(summary.files >= 6 && summary.bytes > 70_000);
    let advice = backend.advise(&inputs, &JobContext::detached()).unwrap();
    assert!(!advice.formats.is_empty());
    assert!(advice.balanced < advice.formats.len());
    assert_eq!(advice.formats[advice.anywhere].format, "zip");
    assert!(advice.sample_percent > 0.0 && advice.sample_percent <= 100.0);
    for f in &advice.formats {
        assert!(f.levels.0 <= f.level && f.level <= f.levels.1, "{f:?}");
        assert!(!f.opens_with.is_empty() && !f.detail.is_empty());
        assert_eq!(f.supports_password, f.format == "zip" || f.format == "7z");
    }
    let zst = advice
        .formats
        .iter()
        .find(|f| f.format == "tar.zst")
        .unwrap();
    assert_eq!(zst.detail, "zstd 3");
    assert_eq!(zst.levels, (1, 19));
    // Cancelled advice stops.
    let job = JobContext::new(Arc::new(AtomicBool::new(true)), |_| {});
    assert_eq!(
        backend.advise(&inputs, &job).unwrap_err(),
        BackendError::Cancelled
    );
}

#[test]
fn passwords() {
    use zip::{AesMode, CompressionMethod, write::SimpleFileOptions};
    let tmp = TempDir::new().unwrap();
    let archive = tmp.path().join("secret.zip");
    {
        let mut w = zip::ZipWriter::new(fs::File::create(&archive).unwrap());
        let opts = SimpleFileOptions::default().compression_method(CompressionMethod::Deflated);
        w.start_file("plain.txt", opts).unwrap();
        w.write_all(b"not secret").unwrap();
        w.start_file(
            "secret.txt",
            opts.with_aes_encryption(AesMode::Aes256, "hunter2"),
        )
        .unwrap();
        w.write_all(b"top secret").unwrap();
        w.finish().unwrap();
    }
    let backend = EngineBackend::new();
    let loc = Location::new(&archive);
    assert_eq!(
        backend.open(&loc, None).unwrap_err(),
        BackendError::PasswordRequired { wrong: false }
    );
    assert_eq!(
        backend.open(&loc, Some("nope")).unwrap_err(),
        BackendError::PasswordRequired { wrong: true }
    );
    assert_eq!(
        backend.list(&loc, "").unwrap_err(),
        BackendError::PasswordRequired { wrong: false }
    );
    let info = backend.open(&loc, Some("hunter2")).unwrap();
    assert_eq!(info.format, "zip");
    // The password is kept for the location.
    let entries = backend.list(&loc, "").unwrap();
    assert!(
        entries
            .iter()
            .any(|e| e.name == "secret.txt" && e.encrypted)
    );
    assert_eq!(
        backend.read_head(&loc, "secret.txt", 100).unwrap(),
        b"top secret"
    );
    let dest = tmp.path().join("out");
    backend
        .extract(
            &ExtractRequest {
                location: loc.clone(),
                paths: Vec::new(),
                destination: dest.clone(),
            },
            &JobContext::detached(),
        )
        .unwrap();
    assert_eq!(fs::read(dest.join("secret.txt")).unwrap(), b"top secret");
    let report = backend.test(&loc, &JobContext::detached()).unwrap();
    assert!(report.failed.is_empty(), "{report:?}");
}

#[test]
fn sevenz_round_trip() {
    let backend = EngineBackend::new();
    let s = sample(&backend);
    let archive = s.root.join("docs.7z");
    create(
        &backend,
        &archive,
        "7z",
        vec![s.root.join("src/outer/docs")],
    );
    let loc = Location::new(&archive);
    let info = backend.open(&loc, None).unwrap();
    assert_eq!(info.format, "7z");
    assert!(info.editable);
    assert_eq!(names(&backend, &loc, "docs"), ["readme.txt"]);
    backend
        .rename(&loc, "docs/readme.txt", "README.txt")
        .unwrap();
    assert_eq!(names(&backend, &loc, "docs"), ["README.txt"]);
}

#[test]
fn changed_files_are_reread() {
    let backend = EngineBackend::new();
    let s = sample(&backend);
    let archive = s.root.join("a.zip");
    create(
        &backend,
        &archive,
        "zip",
        vec![s.root.join("src/outer/docs")],
    );
    let loc = Location::new(&archive);
    assert_eq!(names(&backend, &loc, ""), ["docs"]);
    // Replaced behind the backend's back.
    fs::remove_file(&archive).unwrap();
    create(
        &backend,
        &archive,
        "zip",
        vec![s.root.join("src/outer/data.bin")],
    );
    assert_eq!(names(&backend, &loc, ""), ["data.bin"]);
}

fn create_with(
    backend: &EngineBackend,
    output: &Path,
    format: &str,
    inputs: Vec<PathBuf>,
    password: Option<&str>,
    volume_size: Option<u64>,
) {
    backend
        .create(
            &CreateRequest {
                inputs,
                output: output.to_owned(),
                format: format.into(),
                level: None,
                password: password.map(str::to_owned),
                volume_size,
                test_after: true,
                recovery_percent: None,
                sfx: false,
            },
            &JobContext::detached(),
        )
        .unwrap();
}

fn fixture(rel: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../formats")
        .join(rel)
}

#[test]
fn encrypted_sevenz() {
    let backend = EngineBackend::new();
    let s = sample(&backend);
    let archive = s.root.join("secret.7z");
    create_with(
        &backend,
        &archive,
        "7z",
        vec![s.root.join("src/outer/docs")],
        Some("pw"),
        None,
    );
    let loc = Location::new(&archive);
    // The header is encrypted: nothing opens without the password.
    assert_eq!(
        backend.open(&loc, None).unwrap_err(),
        BackendError::PasswordRequired { wrong: false }
    );
    assert_eq!(
        backend.open(&loc, Some("nope")).unwrap_err(),
        BackendError::PasswordRequired { wrong: true }
    );
    let info = backend.open(&loc, Some("pw")).unwrap();
    assert!(info.editable);
    let docs = backend.list(&loc, "docs").unwrap();
    assert_eq!(docs[0].method.as_deref(), Some("AES-256 · LZMA2"));
    assert!(docs[0].encrypted);
    let report = backend.test(&loc, &JobContext::detached()).unwrap();
    assert!(report.failed.is_empty(), "{report:?}");
    // Added files are encrypted with the archive's password.
    backend
        .add(
            &loc,
            "",
            &[s.root.join("src/outer/data.bin")],
            &JobContext::detached(),
        )
        .unwrap();
    let root = backend.list(&loc, "").unwrap();
    let data = root.iter().find(|e| e.name == "data.bin").unwrap();
    assert_eq!(data.method.as_deref(), Some("AES-256 · LZMA2"));
    assert_eq!(
        backend.read_head(&loc, "docs/readme.txt", 4).unwrap(),
        b"read"
    );
}

#[test]
fn nested_archives_keep_their_own_passwords() {
    let backend = EngineBackend::new();
    let s = sample(&backend);
    let inner = s.root.join("in/inner.7z");
    fs::create_dir_all(s.root.join("in")).unwrap();
    create_with(
        &backend,
        &inner,
        "7z",
        vec![s.root.join("src/outer/docs")],
        Some("inner"),
        None,
    );
    let outer = s.root.join("outer.zip");
    create_with(&backend, &outer, "zip", vec![inner], Some("outer"), None);

    let loc = Location::new(&outer);
    backend.open(&loc, Some("outer")).unwrap();
    let root = backend.list(&loc, "").unwrap();
    // The 7z inside does not compress, so it is stored (encrypted).
    assert_eq!(root[0].method.as_deref(), Some("AES-256 · Stored"));
    assert_eq!(root[0].kind, EntryKind::Archive);
    let nested = loc.join("inner.7z");
    // The outer password is tried first; it does not fit, so the user is asked.
    assert_eq!(
        backend.open(&nested, None).unwrap_err(),
        BackendError::PasswordRequired { wrong: false }
    );
    assert_eq!(
        backend.open(&nested, Some("outer")).unwrap_err(),
        BackendError::PasswordRequired { wrong: true }
    );
    backend.open(&nested, Some("inner")).unwrap();
    assert_eq!(names(&backend, &nested, "docs"), ["readme.txt"]);
    assert_eq!(
        backend.read_head(&nested, "docs/readme.txt", 100).unwrap(),
        b"read me first\n"
    );
    let report = backend.test(&nested, &JobContext::detached()).unwrap();
    assert_eq!((report.checked, report.failed.len()), (1, 0));
    // Editing the inner archive writes both levels back with their own passwords.
    backend
        .rename(&nested, "docs/readme.txt", "README.txt")
        .unwrap();
    assert_eq!(names(&backend, &nested, "docs"), ["README.txt"]);
    let fresh = EngineBackend::new();
    fresh.open(&loc, Some("outer")).unwrap();
    assert_eq!(
        fresh.list(&loc, "").unwrap()[0].method.as_deref(),
        Some("AES-256 · Stored")
    );
    fresh.open(&nested, Some("inner")).unwrap();
    assert_eq!(names(&fresh, &nested, "docs"), ["README.txt"]);
}

#[test]
fn legacy_archives_are_read_only() {
    let backend = EngineBackend::new();
    let tmp = TempDir::new().unwrap();
    let lzh = tmp.path().join("old.lzh");
    fs::copy(fixture("lha/tests/fixtures/explzh_723-h0_lh5.lzh"), &lzh).unwrap();
    let loc = Location::new(&lzh);
    let info = backend.open(&loc, None).unwrap();
    assert_eq!(info.format, "lha");
    assert!(!info.editable);
    assert!(
        info.read_only.as_deref().unwrap().contains("LHA"),
        "{info:?}"
    );
    let root = backend.list(&loc, "").unwrap();
    let gpl = root.iter().find(|e| e.name == "gpl-2").unwrap();
    assert_eq!(gpl.method.as_deref(), Some("lh5"));
    assert_eq!(backend.read_head(&loc, "gpl-2", 9).unwrap().len(), 9);
    let dest = tmp.path().join("out");
    let done = backend
        .extract(
            &ExtractRequest {
                location: loc.clone(),
                paths: Vec::new(),
                destination: dest.clone(),
            },
            &JobContext::detached(),
        )
        .unwrap();
    assert!(done.files > 0);
    assert_eq!(fs::metadata(dest.join("gpl-2")).unwrap().len(), 18092);
    let report = backend.test(&loc, &JobContext::detached()).unwrap();
    assert!(report.failed.is_empty() && report.checked > 0, "{report:?}");
    let added = backend.add(&loc, "", &[dest.join("gpl-2")], &JobContext::detached());
    assert!(
        matches!(added, Err(BackendError::Unsupported(ref why)) if why.contains("LHA")),
        "{added:?}"
    );
    assert!(
        backend
            .delete(&loc, &["gpl-2".into()], &JobContext::detached())
            .is_err()
    );
    assert!(backend.rename(&loc, "gpl-2", "x").is_err());

    // RAR too, with its own reason.
    let rar = fixture("rar/tests/data/rar5/plain.rar");
    let info = backend.open(&Location::new(&rar), None).unwrap();
    assert!(!info.editable);
    assert!(info.read_only.unwrap().contains("RAR"));
    let entries = backend.list(&Location::new(&rar), "tree").unwrap();
    assert!(
        entries
            .iter()
            .any(|e| e.method.as_deref().is_some_and(|m| m.starts_with("RAR")))
    );

    // A DMS image shows (and extracts) as an ADF.
    let dms = Location::new(fixture("amiga/tests/fixtures/modes.dms"));
    backend.open(&dms, None).unwrap();
    assert_eq!(names(&backend, &dms, ""), ["modes.adf"]);
}

#[test]
fn split_volumes() {
    let backend = EngineBackend::new();
    let s = sample(&backend);
    let output = s.root.join("big.7z");
    // Incompressible, so the archive spans several volumes.
    let mut x = 0x2545_f491_4f6c_dd1du64;
    let noise: Vec<u8> = (0..5000)
        .map(|_| {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            x as u8
        })
        .collect();
    write(&s.root.join("src/outer/noise.bin"), &noise);
    create_with(
        &backend,
        &output,
        "7z",
        vec![s.root.join("src/outer")],
        None,
        Some(1_000),
    );
    assert!(!output.exists());
    let first = s.root.join("big.7z.001");
    assert!(s.root.join("big.7z.002").exists());
    let loc = Location::new(&first);
    let info = backend.open(&loc, None).unwrap();
    assert_eq!(info.format, "7z");
    assert!(!info.editable);
    assert!(info.read_only.unwrap().contains("Split"));
    assert_eq!(names(&backend, &loc, ""), ["outer"]);
    let report = backend.test(&loc, &JobContext::detached()).unwrap();
    assert!(
        report.failed.is_empty() && report.checked == 4,
        "{report:?}"
    );
    assert!(matches!(
        backend.create(
            &CreateRequest {
                inputs: vec![s.root.join("src/outer")],
                output: s.root.join("zero.7z"),
                format: "7z".into(),
                level: None,
                password: None,
                volume_size: Some(0),
                test_after: false,
                recovery_percent: None,
                sfx: false,
            },
            &JobContext::detached(),
        ),
        Err(BackendError::Failed(_))
    ));
}

#[test]
fn advice_offers_only_writable_formats() {
    let backend = EngineBackend::new();
    let s = sample(&backend);
    let advice = backend
        .advise(&[s.root.join("src/outer")], &JobContext::detached())
        .unwrap();
    let writable: Vec<_> = baler_engine::supported()
        .into_iter()
        .filter(|(_, _, w)| *w)
        .map(|(f, ..)| f)
        .collect();
    for f in &advice.formats {
        let layers = baler_core::Format::from_file_name(&format!("x.{}", f.format));
        assert!(!layers.is_empty(), "{}", f.format);
        assert!(layers.iter().all(|l| writable.contains(l)), "{}", f.format);
        assert_eq!(
            f.supports_password,
            matches!(f.format.as_str(), "zip" | "7z"),
            "{}",
            f.format
        );
    }
}
