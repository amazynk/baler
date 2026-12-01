use std::{
    fs,
    path::{Path, PathBuf},
    sync::{Arc, Mutex},
};

use baler_core::{Error, NoProgress};
use baler_engine::{CreateOptions, Destination, Engine, ExtractOptions, Nested};
use tempfile::TempDir;

fn data(rel: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../formats/rar/tests/data")
        .join(rel)
}

fn none() -> Arc<dyn baler_core::Progress> {
    Arc::new(NoProgress)
}

fn extract(engine: &Engine, archive: &Path, dest: &Path) -> Result<(), Error> {
    engine
        .extract(
            archive,
            &Destination::Into(dest.to_owned()),
            ExtractOptions::default(),
            &none(),
        )
        .map(drop)
}

fn recursive() -> Engine {
    Engine {
        nested: Nested {
            recurse: true,
            max_depth: 8,
            ..Nested::default()
        },
        ..Engine::default()
    }
}

const README: &str = "# hello\n";

#[test]
fn extracts_plain_and_solid() {
    let tmp = TempDir::new().unwrap();
    for name in ["plain", "solid"] {
        let dest = tmp.path().join(name);
        extract(
            &Engine::default(),
            &data(&format!("rar5/{name}.rar")),
            &dest,
        )
        .unwrap();
        let tree = dest.join("tree");
        assert_eq!(
            fs::read_to_string(tree.join("README.md")).unwrap(),
            README.repeat(100)
        );
        assert_eq!(
            fs::metadata(tree.join("big.log")).unwrap().len(),
            18_450_000
        );
        assert_eq!(fs::metadata(tree.join("sub/deep/empty")).unwrap().len(), 0);
        assert!(tree.join("empty-dir").is_dir());
        #[cfg(unix)]
        assert_eq!(
            fs::read_link(tree.join("link-to-main")).unwrap(),
            Path::new("sub/main.rs")
        );
        Engine::default()
            .test(&data(&format!("rar5/{name}.rar")), &none())
            .unwrap();
    }
}

#[test]
fn single_thread_and_old_versions() {
    let tmp = TempDir::new().unwrap();
    let one = Engine {
        threads: std::num::NonZeroUsize::MIN,
        ..Engine::default()
    };
    let cases = [
        ("rar13/README.RAR", "README", 2016),
        ("rar13/WITHDIR.RAR", "SUBDIR/INNER.TXT", 16),
        ("rar15/readme_154_normal.rar", "README.md", 4198),
        ("rar20/SOLID.RAR", "SOLID2.TXT", 13800),
        ("rar29/solid_rar300.rar", "bigtext_64k.bin", 65536),
    ];
    for (i, (archive, file, size)) in cases.into_iter().enumerate() {
        let dest = tmp.path().join(i.to_string());
        extract(&one, &data(archive), &dest).unwrap();
        assert_eq!(
            fs::metadata(dest.join(file)).unwrap().len(),
            size,
            "{archive}"
        );
    }
}

#[test]
fn volume_sets() {
    let tmp = TempDir::new().unwrap();
    let cases = [
        ("rar5/multi.part1.rar", "tree/noise.bin", 60_000),
        ("rar13/CMULTIV.RAR", "CMULTI.TXT", 98_304),
        (
            "rar29/multivol_oldnaming_rar300.rar",
            "bigtext_64k.bin",
            65_536,
        ),
        (
            "rar29/multivol_newnaming_rar300.part01.rar",
            "bigtext_64k.bin",
            65_536,
        ),
        // A later volume opens the set from its first.
        ("rar5/multi.part3.rar", "tree/noise.bin", 60_000),
        (
            "rar29/multivol_oldnaming_rar300.r00",
            "bigtext_64k.bin",
            65_536,
        ),
        (
            "rar29/multivol_newnaming_rar300.part02.rar",
            "bigtext_64k.bin",
            65_536,
        ),
    ];
    for (i, (archive, file, size)) in cases.into_iter().enumerate() {
        let dest = tmp.path().join(i.to_string());
        extract(&Engine::default(), &data(archive), &dest).unwrap();
        assert_eq!(
            fs::metadata(dest.join(file)).unwrap().len(),
            size,
            "{archive}"
        );
    }
}

#[test]
fn passwords() {
    let tmp = TempDir::new().unwrap();
    for archive in ["rar5/encrypted.rar", "rar5/header_encrypted.rar"] {
        let err = extract(&Engine::default(), &data(archive), &tmp.path().join("no")).unwrap_err();
        assert!(
            matches!(err, Error::PasswordRequired { .. }),
            "{archive}: {err}"
        );
        let wrong = Engine {
            password: Some(Arc::from(&b"wrong"[..])),
            ..Engine::default()
        };
        let err = extract(&wrong, &data(archive), &tmp.path().join("wrong")).unwrap_err();
        assert!(
            matches!(err, Error::WrongPassword { .. }),
            "{archive}: {err}"
        );
        let with = Engine {
            password: Some(Arc::from(&b"secret"[..])),
            ..Engine::default()
        };
        let dest = tmp.path().join(archive.replace('/', "_"));
        extract(&with, &data(archive), &dest).unwrap();
        assert_eq!(
            fs::read_to_string(dest.join("tree/README.md")).unwrap(),
            README.repeat(100)
        );
    }
}

#[test]
fn hostile_rar_cannot_escape() {
    let tmp = TempDir::new().unwrap();
    // The traversal entry is skipped and reported; the extraction goes on without it.
    let done = Engine::default()
        .extract(
            &data("rar5/evil.rar"),
            &Destination::Into(tmp.path().join("jail")),
            ExtractOptions::default(),
            &none(),
        )
        .unwrap();
    assert_eq!(done.refused.len(), 1, "{:?}", done.refused);
    assert!(done.report.warnings.iter().any(|w| w.contains("skipped")));
    assert!(!tmp.path().join("evil.txt").exists());
}

#[test]
fn test_detects_corruption() {
    let tmp = TempDir::new().unwrap();
    for name in ["plain", "solid"] {
        let mut bytes = fs::read(data(&format!("rar5/{name}.rar"))).unwrap();
        let mid = bytes.len() / 2;
        bytes[mid] ^= 0x55;
        let bad = tmp.path().join(format!("{name}.rar"));
        fs::write(&bad, bytes).unwrap();
        assert!(Engine::default().test(&bad, &none()).is_err(), "{name}");
    }
}

#[test]
fn nested_in_zip_and_tar() {
    let tmp = TempDir::new().unwrap();
    let stage = tmp.path().join("stage");
    fs::create_dir_all(&stage).unwrap();
    fs::copy(data("rar5/solid.rar"), stage.join("solid.rar")).unwrap();
    fs::copy(data("rar5/plain.rar"), stage.join("plain.rar")).unwrap();
    fs::copy(data("rar20/SOLID.RAR"), stage.join("old.rar")).unwrap();
    for outer in ["outer.zip", "outer.tar.gz"] {
        let archive = tmp.path().join(outer);
        Engine::default()
            .create(
                &archive,
                std::slice::from_ref(&stage),
                &CreateOptions::default(),
                &NoProgress,
            )
            .unwrap();
        let dest = tmp.path().join(format!("x-{outer}"));
        extract(&recursive(), &archive, &dest).unwrap();
        for inner in ["solid", "plain"] {
            let readme = dest.join(format!("stage/{inner}/tree/README.md"));
            assert_eq!(
                fs::read_to_string(&readme).unwrap(),
                README.repeat(100),
                "{outer}"
            );
        }
        assert_eq!(
            fs::metadata(dest.join("stage/old/SOLID2.TXT"))
                .unwrap()
                .len(),
            13_800
        );

        let seen = Mutex::new(Vec::new());
        recursive()
            .list(&archive, &|l| {
                seen.lock().unwrap().push(l.entry.path.to_string());
            })
            .unwrap();
        let seen = seen.into_inner().unwrap();
        assert!(
            seen.contains(&"stage/solid.rar/tree/noise.bin".to_owned()),
            "{seen:?}"
        );
        recursive().test(&archive, &none()).unwrap();
    }
}
