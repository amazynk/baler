//! Editing archives in place: round trips, raw copies, atomicity, nesting and interop.

use std::{
    collections::BTreeMap,
    fs,
    io::{Read, Write},
    path::{Path, PathBuf},
    process::Command,
    sync::{
        Arc, Mutex,
        atomic::{AtomicU64, Ordering::Relaxed},
    },
};

use baler_core::{ArchivePath, Cancel, EntryKind, Error, NoProgress, Progress};
use baler_engine::{
    Conflict, CreateOptions, Destination, EditOp, EditOptions, Edited, Engine, ExtractOptions,
    Location, Nested,
};
use tempfile::TempDir;

const FORMATS: [&str; 9] = [
    "zip", "tar", "tar.gz", "tar.zst", "tar.xz", "tar.bz2", "tar.lz4", "7z", "zip.gz",
];

fn p(s: &str) -> ArchivePath {
    ArchivePath::new(s).unwrap()
}

fn none() -> Arc<dyn Progress> {
    Arc::new(NoProgress)
}

fn tree(root: &Path) -> PathBuf {
    let top = root.join("proj");
    fs::create_dir_all(top.join("src/deep")).unwrap();
    fs::create_dir_all(top.join("docs")).unwrap();
    fs::write(top.join("README.md"), "# readme\n".repeat(200)).unwrap();
    fs::write(top.join("src/main.rs"), "fn main() {}\n").unwrap();
    fs::write(top.join("src/deep/data.txt"), "data line\n".repeat(5000)).unwrap();
    fs::write(top.join("docs/guide.md"), "guide\n").unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(top.join("src/main.rs"), fs::Permissions::from_mode(0o750)).unwrap();
        std::os::unix::fs::symlink("main.rs", top.join("src/link")).unwrap();
    }
    top
}

fn additions(root: &Path) -> PathBuf {
    let extra = root.join("extra");
    fs::create_dir_all(extra.join("sub")).unwrap();
    fs::write(extra.join("new.txt"), "brand new\n").unwrap();
    fs::write(extra.join("sub/more.bin"), vec![7u8; 100_000]).unwrap();
    extra
}

fn create(out: &Path, inputs: &[PathBuf]) {
    Engine::default()
        .create(out, inputs, &CreateOptions::default(), &NoProgress)
        .unwrap();
}

fn edit(archive: &Path, ops: &[EditOp]) -> Edited {
    Engine::default()
        .edit(archive, ops, &EditOptions::default(), &none())
        .unwrap()
}

/// Path -> kind letter and contents (link target for symlinks).
fn contents(engine: &Engine, archive: &Path, root: &Path) -> BTreeMap<String, String> {
    let dest = root.join(format!(
        "out-{}",
        archive.file_name().unwrap().to_string_lossy()
    ));
    let _ = fs::remove_dir_all(&dest);
    engine
        .extract(
            archive,
            &Destination::Into(dest.clone()),
            ExtractOptions::default(),
            &none(),
        )
        .unwrap();
    let mut out = BTreeMap::new();
    collect(&dest, &dest, &mut out);
    out
}

fn collect(root: &Path, dir: &Path, out: &mut BTreeMap<String, String>) {
    for e in fs::read_dir(dir).unwrap() {
        let path = e.unwrap().path();
        let rel = path
            .strip_prefix(root)
            .unwrap()
            .to_string_lossy()
            .into_owned();
        let meta = fs::symlink_metadata(&path).unwrap();
        if meta.is_symlink() {
            out.insert(
                rel,
                format!("l {}", fs::read_link(&path).unwrap().display()),
            );
        } else if meta.is_dir() {
            out.insert(rel, "d".into());
            collect(root, &path, out);
        } else {
            let body = String::from_utf8_lossy(&fs::read(&path).unwrap()).into_owned();
            out.insert(rel, format!("f {}", body.len()));
        }
    }
}

fn listing(archive: &Path) -> Vec<(String, EntryKind)> {
    let seen = Mutex::new(Vec::new());
    Engine::default()
        .list(archive, &|item| {
            seen.lock()
                .unwrap()
                .push((item.entry.path.to_string(), item.entry.kind));
        })
        .unwrap();
    let mut v = seen.into_inner().unwrap();
    v.sort_by(|a, b| a.0.cmp(&b.0));
    v
}

#[test]
fn round_trips_every_writable_format() {
    let tmp = TempDir::new().unwrap();
    let src = tree(tmp.path());
    let extra = additions(tmp.path());
    for format in FORMATS {
        let archive = tmp.path().join(format!("a.{format}"));
        create(&archive, std::slice::from_ref(&src));
        let before = contents(&Engine::default(), &archive, tmp.path());

        let done = edit(
            &archive,
            &[
                EditOp::Add {
                    sources: vec![extra.clone()],
                    into: Some(p("proj/docs")),
                },
                EditOp::Delete(p("proj/README.md")),
                EditOp::Rename {
                    from: p("proj/src"),
                    to: p("proj/code"),
                },
                EditOp::NewFolder(p("proj/empty")),
            ],
        );
        assert_eq!(done.added, 5, "{format}: extra/, sub/, two files, empty/");
        assert_eq!(done.removed, 1, "{format}");
        assert!(done.renamed >= 3, "{format}");

        let after = contents(&Engine::default(), &archive, tmp.path());
        let mut want = before.clone();
        want.remove("proj/README.md");
        for (k, v) in &before {
            if let Some(rest) = k.strip_prefix("proj/src") {
                want.remove(k);
                want.insert(format!("proj/code{rest}"), v.clone());
            }
        }
        want.insert("proj/empty".into(), "d".into());
        want.insert("proj/docs/extra".into(), "d".into());
        want.insert("proj/docs/extra/sub".into(), "d".into());
        want.insert("proj/docs/extra/new.txt".into(), "f 10".into());
        want.insert("proj/docs/extra/sub/more.bin".into(), "f 100000".into());
        assert_eq!(after, want, "{format}");

        // Metadata of a kept entry survives: mode and time of the renamed file.
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let out = tmp.path().join(format!("out-a.{format}"));
            let moved = fs::metadata(out.join("proj/code/main.rs")).unwrap();
            assert_eq!(moved.permissions().mode() & 0o777, 0o750, "{format}");
            let orig = fs::metadata(src.join("src/main.rs")).unwrap();
            let secs = |m: &fs::Metadata| {
                m.modified()
                    .unwrap()
                    .duration_since(std::time::UNIX_EPOCH)
                    .unwrap()
                    .as_secs()
            };
            assert!(secs(&moved).abs_diff(secs(&orig)) <= 2, "{format}");
        }
        assert!(
            Engine::default().test(&archive, &none()).is_ok(),
            "{format}"
        );
    }
}

/// Raw bytes of every entry's compressed data, by name.
fn zip_raw(archive: &Path) -> BTreeMap<String, (Vec<u8>, u32)> {
    let mut z = zip::ZipArchive::new(fs::File::open(archive).unwrap()).unwrap();
    (0..z.len())
        .map(|i| {
            let mut f = z.by_index_raw(i).unwrap();
            let mut data = Vec::new();
            f.read_to_end(&mut data).unwrap();
            (f.name().unwrap().to_string(), (data, f.crc32()))
        })
        .collect()
}

#[test]
fn zip_copies_untouched_entries_raw() {
    let tmp = TempDir::new().unwrap();
    let src = tree(tmp.path());
    let archive = tmp.path().join("raw.zip");
    create(&archive, &[src]);
    let before = zip_raw(&archive);
    let done = edit(
        &archive,
        &[
            EditOp::Delete(p("proj/docs")),
            EditOp::Rename {
                from: p("proj/src/deep/data.txt"),
                to: p("proj/data-renamed.txt"),
            },
        ],
    );
    assert_eq!(done.reencoded, 0);
    let after = zip_raw(&archive);
    for (name, raw) in &before {
        if name.starts_with("proj/docs") {
            assert!(!after.contains_key(name));
        } else if name == "proj/src/deep/data.txt" {
            assert_eq!(&after["proj/data-renamed.txt"], raw, "renamed entry");
        } else {
            assert_eq!(&after[name], raw, "{name} was recompressed");
        }
    }
}

#[test]
fn zip_keeps_encrypted_entries_and_descriptors() {
    use zip::{AesMode, CompressionMethod, write::SimpleFileOptions};
    let tmp = TempDir::new().unwrap();
    let archive = tmp.path().join("enc.zip");
    {
        // A streamed (non-seekable) writer uses data descriptors.
        let file = fs::File::create(&archive).unwrap();
        let mut w = zip::ZipWriter::new_stream(file);
        let opts = SimpleFileOptions::default().compression_method(CompressionMethod::Deflated);
        w.start_file("plain.txt", opts).unwrap();
        w.write_all(&b"plain text ".repeat(1000)).unwrap();
        w.start_file(
            "secret.txt",
            opts.with_aes_encryption(AesMode::Aes256, "pw"),
        )
        .unwrap();
        w.write_all(&b"top secret ".repeat(1000)).unwrap();
        w.start_file("gone.txt", opts).unwrap();
        w.write_all(b"bye").unwrap();
        w.finish().unwrap();
    }
    let before = zip_raw(&archive);
    edit(
        &archive,
        &[
            EditOp::Delete(p("gone.txt")),
            EditOp::Rename {
                from: p("secret.txt"),
                to: p("dir/ẞecret.txt"),
            },
        ],
    );
    let after = zip_raw(&archive);
    assert_eq!(after["plain.txt"], before["plain.txt"]);
    assert_eq!(after["dir/ẞecret.txt"], before["secret.txt"]);
    let mut z = zip::ZipArchive::new(fs::File::open(&archive).unwrap()).unwrap();
    let mut body = String::new();
    z.by_name_decrypt("dir/ẞecret.txt", b"pw")
        .unwrap()
        .read_to_string(&mut body)
        .unwrap();
    assert_eq!(body, "top secret ".repeat(1000));
    // unzip cannot do AES; 7-Zip can.
    if tool("7z") {
        let out = Command::new("7z")
            .args(["t", "-ppw"])
            .arg(&archive)
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "{}",
            String::from_utf8_lossy(&out.stdout)
        );
    }
}

#[test]
fn sevenz_copies_blocks_unless_they_lose_an_entry() {
    let tmp = TempDir::new().unwrap();
    let src = tree(tmp.path());
    let extra = additions(tmp.path());
    let archive = tmp.path().join("b.7z");
    create(&archive, &[src]);
    let done = edit(
        &archive,
        &[
            EditOp::Rename {
                from: p("proj/docs"),
                to: p("proj/manual"),
            },
            EditOp::Add {
                sources: vec![extra],
                into: None,
            },
        ],
    );
    assert_eq!(done.reencoded, 0, "rename and add copy every block");
    let done = edit(&archive, &[EditOp::Delete(p("proj/manual/guide.md"))]);
    assert!(done.reencoded > 0, "the solid block lost an entry");
    let names: Vec<_> = listing(&archive).into_iter().map(|(n, _)| n).collect();
    assert!(names.contains(&"extra/sub/more.bin".to_string()));
    assert!(names.contains(&"proj/manual".to_string()));
    assert!(!names.iter().any(|n| n.contains("guide")));
    assert!(Engine::default().test(&archive, &none()).is_ok());
}

#[test]
fn tar_renames_long_paths_and_hard_links() {
    let tmp = TempDir::new().unwrap();
    let top = tmp.path().join("t");
    let long_dir = "d".repeat(120);
    fs::create_dir_all(top.join(&long_dir)).unwrap();
    fs::write(top.join(&long_dir).join("f.txt"), "long").unwrap();
    // Walked in name order, so `a-target.txt` is stored and `b-link.txt` links to it.
    fs::write(top.join("a-target.txt"), "linked").unwrap();
    #[cfg(unix)]
    fs::hard_link(top.join("a-target.txt"), top.join("b-link.txt")).unwrap();
    for format in ["tar", "tar.gz"] {
        let archive = tmp.path().join(format!("l.{format}"));
        create(&archive, std::slice::from_ref(&top));
        let renamed_dir = format!("t/{}", "e".repeat(130));
        edit(
            &archive,
            &[
                EditOp::Rename {
                    from: p(&format!("t/{long_dir}")),
                    to: p(&renamed_dir),
                },
                EditOp::Rename {
                    from: p("t/a-target.txt"),
                    to: p(&format!("t/{}/target.txt", "x".repeat(110))),
                },
            ],
        );
        let entries = listing(&archive);
        let find = |name: &str| {
            entries
                .iter()
                .find(|(n, _)| n == name)
                .map(|(_, k)| k.clone())
        };
        assert_eq!(find(&format!("{renamed_dir}/f.txt")), Some(EntryKind::File));
        #[cfg(unix)]
        assert_eq!(
            find("t/b-link.txt"),
            Some(EntryKind::Hardlink(p(&format!(
                "t/{}/target.txt",
                "x".repeat(110)
            ))))
        );
        let out = contents(&Engine::default(), &archive, tmp.path());
        assert_eq!(out[&format!("{renamed_dir}/f.txt")], "f 4");
        #[cfg(unix)]
        assert_eq!(out["t/b-link.txt"], "f 6");
        if tool("bsdtar") {
            let out = Command::new("bsdtar")
                .arg("-tf")
                .arg(&archive)
                .output()
                .unwrap();
            assert!(out.status.success());
            let names = String::from_utf8_lossy(&out.stdout);
            assert!(names.contains(&format!("{renamed_dir}/f.txt")), "{names}");
        }
    }
}

#[test]
fn conflicts_follow_the_policy() {
    let tmp = TempDir::new().unwrap();
    let src = tree(tmp.path());
    let other = tmp.path().join("other/proj");
    fs::create_dir_all(&other).unwrap();
    fs::write(other.join("README.md"), "replaced").unwrap();
    for format in ["zip", "tar.zst", "7z"] {
        let archive = tmp.path().join(format!("c.{format}"));
        create(&archive, std::slice::from_ref(&src));
        let add = EditOp::Add {
            sources: vec![other.clone()],
            into: None,
        };
        let engine = Engine::default();
        let original = fs::read(&archive).unwrap();
        let err = engine
            .edit(
                &archive,
                std::slice::from_ref(&add),
                &EditOptions::default(),
                &none(),
            )
            .unwrap_err();
        assert!(matches!(err, Error::Exists(_)), "{format}: {err}");
        assert_eq!(fs::read(&archive).unwrap(), original);

        let skip = EditOptions {
            conflict: Conflict::Skip,
            ..EditOptions::default()
        };
        let done = engine
            .edit(&archive, std::slice::from_ref(&add), &skip, &none())
            .unwrap();
        assert_eq!(
            done.added, 0,
            "{format}: proj/ merges, README.md is skipped"
        );
        let out = contents(&engine, &archive, tmp.path());
        assert_eq!(out["proj/README.md"], "f 1800");

        let replace = EditOptions {
            conflict: Conflict::Replace,
            ..EditOptions::default()
        };
        engine.edit(&archive, &[add], &replace, &none()).unwrap();
        let out = contents(&engine, &archive, tmp.path());
        assert_eq!(out["proj/README.md"], "f 8");
        assert_eq!(out["proj/src/main.rs"], "f 13");
    }
}

/// Files in `dir` other than the given ones (leftover temp files).
fn strays(dir: &Path, keep: &[&Path]) -> Vec<PathBuf> {
    fs::read_dir(dir)
        .unwrap()
        .map(|e| e.unwrap().path())
        .filter(|p| p.is_file() && !keep.contains(&p.as_path()))
        .collect()
}

/// Cancels after a number of progress bytes.
struct CancelAfter {
    cancel: Cancel,
    after: u64,
    seen: AtomicU64,
}

impl Progress for CancelAfter {
    fn advance(&self, bytes: u64) {
        if self.seen.fetch_add(bytes, Relaxed) + bytes >= self.after {
            self.cancel.cancel();
        }
    }
}

#[test]
fn failures_and_cancel_leave_the_original_untouched() {
    let tmp = TempDir::new().unwrap();
    let src = tree(tmp.path());
    let extra = additions(tmp.path());
    for format in FORMATS {
        let dir = tmp.path().join(format!("atomic-{format}"));
        fs::create_dir(&dir).unwrap();
        let archive = dir.join(format!("x.{format}"));
        create(&archive, std::slice::from_ref(&src));
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&archive, fs::Permissions::from_mode(0o600)).unwrap();
        }
        let original = fs::read(&archive).unwrap();

        // Fails only after the whole stream was rewritten: the last op matches nothing.
        let err = Engine::default()
            .edit(
                &archive,
                &[
                    EditOp::Delete(p("proj/docs")),
                    EditOp::Delete(p("proj/missing")),
                ],
                &EditOptions::default(),
                &none(),
            )
            .unwrap_err();
        assert!(err.to_string().contains("proj/missing"), "{format}: {err}");
        assert_eq!(fs::read(&archive).unwrap(), original, "{format}");
        assert!(strays(&dir, &[&archive]).is_empty(), "{format}");

        // Cancelled midway through.
        let engine = Engine::default();
        let progress: Arc<dyn Progress> = Arc::new(CancelAfter {
            cancel: engine.cancel.clone(),
            after: 1,
            seen: AtomicU64::new(0),
        });
        let err = engine
            .edit(
                &archive,
                &[EditOp::Add {
                    sources: vec![extra.clone()],
                    into: None,
                }],
                &EditOptions::default(),
                &progress,
            )
            .unwrap_err();
        assert!(matches!(err, Error::Cancelled), "{format}: {err}");
        assert_eq!(fs::read(&archive).unwrap(), original, "{format}");
        assert!(strays(&dir, &[&archive]).is_empty(), "{format}");

        // A successful edit keeps the permissions.
        edit(&archive, &[EditOp::Delete(p("proj/docs"))]);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(&archive).unwrap().permissions().mode();
            assert_eq!(mode & 0o777, 0o600, "{format}");
        }
        assert!(strays(&dir, &[&archive]).is_empty(), "{format}");
    }
}

#[test]
fn rar_is_read_only() {
    let tmp = TempDir::new().unwrap();
    let archive = tmp.path().join("x.rar");
    fs::write(&archive, b"Rar!\x1a\x07\x01\x00rest-of-archive").unwrap();
    let err = Engine::default()
        .edit(
            &archive,
            &[EditOp::Delete(p("a"))],
            &EditOptions::default(),
            &none(),
        )
        .unwrap_err();
    assert!(err.to_string().contains("RAR"), "{err}");
}

#[test]
fn edits_archives_nested_in_archives() {
    let tmp = TempDir::new().unwrap();
    let src = tree(tmp.path());
    let site = tmp.path().join("bundle");
    fs::create_dir(&site).unwrap();
    create(&site.join("site.zip"), &[src]);
    let outer = tmp.path().join("backup.tar.zst");
    create(&outer, &[site]);

    let location = Location::new(&outer).join(p("bundle/site.zip"));
    let done = Engine::default()
        .edit_at(
            &location,
            &[EditOp::Delete(p("proj/docs/guide.md"))],
            &EditOptions::default(),
            &none(),
        )
        .unwrap();
    assert_eq!(done.removed, 1);
    assert_eq!(done.layers, [baler_core::Format::Zip]);

    let engine = Engine {
        nested: Nested {
            recurse: true,
            ..Nested::default()
        },
        ..Engine::default()
    };
    let out = contents(&engine, &outer, tmp.path());
    assert!(out.contains_key("bundle/site/proj/README.md"), "{out:?}");
    assert!(!out.contains_key("bundle/site/proj/docs/guide.md"));
}

fn tool(name: &str) -> bool {
    Command::new(name).arg("--version").output().is_ok()
}

#[test]
fn system_tools_accept_edited_archives() {
    let tmp = TempDir::new().unwrap();
    let src = tree(tmp.path());
    let extra = additions(tmp.path());
    let ok = |cmd: &mut Command| {
        let out = cmd.output().unwrap();
        assert!(
            out.status.success(),
            "{cmd:?}: {}{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
    };
    for format in FORMATS {
        let archive = tmp.path().join(format!("i.{format}"));
        create(&archive, std::slice::from_ref(&src));
        edit(
            &archive,
            &[
                EditOp::Delete(p("proj/docs/guide.md")),
                EditOp::Rename {
                    from: p("proj/src"),
                    to: p("proj/source"),
                },
                EditOp::Add {
                    sources: vec![extra.clone()],
                    into: Some(p("proj")),
                },
            ],
        );
        let tar_flag = match format {
            "tar" => Some(""),
            "tar.gz" => Some("z"),
            "tar.xz" => Some("J"),
            "tar.bz2" => Some("j"),
            "tar.zst" => Some("--zstd"),
            _ => None,
        };
        match (format, tar_flag) {
            ("zip", _) if tool("unzip") => ok(Command::new("unzip").arg("-tq").arg(&archive)),
            ("7z" | "zip", _) if tool("7z") => ok(Command::new("7z").arg("t").arg(&archive)),
            (_, Some(flag)) if tool("tar") => {
                let mut cmd = Command::new("tar");
                if flag.starts_with("--") {
                    cmd.arg(flag).arg("-tf");
                } else {
                    cmd.arg(format!("-t{flag}f"));
                }
                ok(cmd.arg(&archive));
            }
            _ => {}
        }
        if format.starts_with("tar") && tool("bsdtar") {
            ok(Command::new("bsdtar").arg("-tf").arg(&archive));
        }
        if format == "zip" && tool("7z") {
            ok(Command::new("7z").arg("t").arg(&archive));
        }
    }
}

#[test]
fn converts_between_formats() {
    let tmp = TempDir::new().unwrap();
    let src = tree(tmp.path());
    let engine = Engine::default();
    for (from, to) in [
        ("tar.gz", "tar.zst"),
        ("tar", "tar.xz"),
        ("zip", "7z"),
        ("7z", "zip"),
        ("zip", "tar.bz2"),
        ("tar.zst", "zip"),
    ] {
        let input = tmp.path().join(format!("conv-in.{from}"));
        if !input.exists() {
            create(&input, std::slice::from_ref(&src));
        }
        let output = tmp.path().join(format!("conv-out-{from}.{to}"));
        let done = engine
            .convert(&input, &output, &CreateOptions::default(), &none())
            .unwrap();
        assert!(done.entries >= 8, "{from} -> {to}");
        assert_eq!(
            contents(&engine, &input, tmp.path()),
            contents(&engine, &output, tmp.path()),
            "{from} -> {to}"
        );
        let err = engine
            .convert(&input, &output, &CreateOptions::default(), &none())
            .unwrap_err();
        assert!(matches!(err, Error::Exists(_)), "{err}");
    }
}

#[test]
fn new_folder_adds_missing_parent_entries() {
    let tmp = TempDir::new().unwrap();
    let src = tree(tmp.path());
    for format in ["zip", "tar.zst", "7z"] {
        let archive = tmp.path().join(format!("mk.{format}"));
        create(&archive, std::slice::from_ref(&src));
        edit(&archive, &[EditOp::NewFolder(p("a/b/c"))]);
        let dirs: Vec<String> = listing(&archive)
            .into_iter()
            .filter(|(_, kind)| *kind == EntryKind::Dir)
            .map(|(path, _)| path)
            .collect();
        for want in ["a", "a/b", "a/b/c"] {
            assert!(dirs.iter().any(|d| d == want), "{format}: {dirs:?}");
        }
        // Existing folders are merged, never duplicated.
        edit(&archive, &[EditOp::NewFolder(p("proj/src/new"))]);
        let all = listing(&archive);
        let count = |path: &str| all.iter().filter(|(p, _)| p == path).count();
        assert_eq!(
            (count("proj"), count("proj/src"), count("proj/src/new")),
            (1, 1, 1),
            "{format}: {all:?}"
        );
    }
}
