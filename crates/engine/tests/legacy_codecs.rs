//! The legacy single-stream compressors (compress, pack, freeze, SZDD/KWAJ, lzop,
//! LZMA-alone, LZFSE, Snappy, Brotli, zlib) through the whole engine: extract, list, test,
//! `.tar.X` stacks and nesting.

use std::{
    fs,
    path::{Path, PathBuf},
    sync::{Arc, Mutex},
};

use baler_core::{Format, NoProgress};
use baler_engine::{CreateOptions, Destination, Engine, ExtractOptions, Nested};
use tempfile::TempDir;

fn none() -> Arc<dyn baler_core::Progress> {
    Arc::new(NoProgress)
}

fn codec_data(path: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../codecs")
        .join(path)
}

fn raw() -> Vec<u8> {
    fs::read(codec_data("compress/tests/data/test_C1.raw")).unwrap()
}

fn extract(engine: &Engine, archive: &Path, dest: &Path) -> baler_engine::Extracted {
    engine
        .extract(
            archive,
            &Destination::Into(dest.to_owned()),
            ExtractOptions::default(),
            &none(),
        )
        .unwrap()
}

/// Every regular file under `root`, with its contents.
fn files(root: &Path) -> Vec<(PathBuf, Vec<u8>)> {
    let mut out = Vec::new();
    let mut stack = vec![root.to_owned()];
    while let Some(dir) = stack.pop() {
        for e in fs::read_dir(&dir).unwrap() {
            let p = e.unwrap().path();
            if p.is_dir() {
                stack.push(p);
            } else {
                let data = fs::read(&p).unwrap();
                out.push((p.strip_prefix(root).unwrap().to_owned(), data));
            }
        }
    }
    out.sort();
    out
}

fn list(engine: &Engine, archive: &Path) -> (Vec<Format>, Vec<String>) {
    let names = Mutex::new(Vec::new());
    let (layers, _) = engine
        .list(archive, &|l| {
            names.lock().unwrap().push(l.entry.path.to_string());
        })
        .unwrap();
    (layers, names.into_inner().unwrap())
}

#[test]
fn single_streams_from_fixtures() {
    let tmp = TempDir::new().unwrap();
    let engine = Engine::default();
    let raw = raw();
    let sample = fs::read(codec_data("mscompress/tests/data/sample.txt")).unwrap();
    // (fixture, name to give it, format, expected output)
    let cases: [(&str, &str, Format, &[u8]); 9] = [
        (
            "compress/tests/data/test_C1.Z",
            "alice.txt.Z",
            Format::Compress,
            &raw,
        ),
        (
            "pack/tests/data/test_C1_pack.z",
            "alice.txt.z",
            Format::Pack,
            &raw,
        ),
        (
            "pack/tests/data/test_C1_pack_old.z",
            "old.txt.z",
            Format::Pack,
            &raw,
        ),
        (
            "freeze/tests/data/test_C1.F",
            "alice.txt.F",
            Format::Freeze,
            &raw,
        ),
        (
            "freeze/tests/data/test_C1_old.F",
            "old.F",
            Format::Freeze,
            &raw,
        ),
        (
            "mscompress/tests/data/SAMPLE.TX_",
            "SAMPLE.TX_",
            Format::Szdd,
            &sample,
        ),
        (
            "mscompress/tests/data/sample-mszip-end.kwj",
            "s.kwj",
            Format::Kwaj,
            &sample,
        ),
        (
            "lzop/tests/data/test_C1.lzo",
            "alice.txt.lzo",
            Format::Lzop,
            &raw,
        ),
        (
            "lzfse/tests/data/test_C1.lzfse",
            "alice.lzfse",
            Format::Lzfse,
            &raw,
        ),
    ];
    for (i, (fixture, name, format, expected)) in cases.into_iter().enumerate() {
        // Each in a folder of its own: `alice.txt.Z` and `alice.txt.z` are one name where
        // file names ignore case (macOS, Windows).
        let dir = tmp.path().join(i.to_string());
        fs::create_dir(&dir).unwrap();
        let archive = dir.join(name);
        fs::copy(codec_data(fixture), &archive).unwrap();
        let dest = dir.join("out");
        let done = extract(&engine, &archive, &dest);
        assert_eq!(done.layers, [format], "{name}");
        let got = files(&dest);
        assert_eq!(got.len(), 1, "{name}: {got:?}");
        assert_eq!(got[0].1, expected, "{name}");
        engine.test(&archive, &none()).unwrap();
        let (layers, names) = list(&engine, &archive);
        assert_eq!(layers, [format]);
        assert_eq!(names.len(), 1);
    }
}

#[test]
fn name_gated_formats_need_their_extension() {
    let tmp = TempDir::new().unwrap();
    let engine = Engine::default();
    let raw = raw();
    for (fixture, name, format) in [
        (
            "lzma-alone/tests/data/sample.lzma",
            "s.txt.lzma",
            Format::Lzma,
        ),
        (
            "brotli/tests/data/test_C1.q11.br",
            "alice.txt.br",
            Format::Brotli,
        ),
    ] {
        let archive = tmp.path().join(name);
        fs::copy(codec_data(fixture), &archive).unwrap();
        let done = extract(&engine, &archive, &tmp.path().join(format!("x-{name}")));
        assert_eq!(done.layers, [format]);
        // Without the extension the bytes are not recognised.
        let anonymous = tmp.path().join(format!("{name}.bin"));
        fs::copy(&archive, &anonymous).unwrap();
        assert!(
            engine
                .extract(
                    &anonymous,
                    &Destination::Into(tmp.path().join("nope")),
                    ExtractOptions::default(),
                    &none(),
                )
                .is_err()
        );
    }
    let br = tmp.path().join("x-alice.txt.br");
    assert_eq!(files(&br)[0].1, raw);
}

fn sample_tree(root: &Path) -> PathBuf {
    let top = root.join("project");
    fs::create_dir_all(top.join("src")).unwrap();
    fs::write(top.join("README.md"), "# hello\n".repeat(100)).unwrap();
    fs::write(top.join("src/main.rs"), "fn main() {}\n").unwrap();
    fs::write(top.join("alice.txt"), raw()).unwrap();
    let mut x = 0x9e37_79b9_7f4a_7c15_u64;
    let noise: Vec<u8> = (0..300_000)
        .map(|_| {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            (x >> 24) as u8
        })
        .collect();
    fs::write(top.join("noise.bin"), noise).unwrap();
    top
}

#[test]
fn writable_formats_round_trip_as_tar_stacks() {
    let tmp = TempDir::new().unwrap();
    let tree = sample_tree(tmp.path());
    for threads in [1, 4] {
        let engine = Engine {
            threads: threads.try_into().unwrap(),
            ..Engine::default()
        };
        for (ext, layers) in [
            ("tar.Z", &[Format::Tar, Format::Compress][..]),
            ("taZ", &[Format::Tar, Format::Compress]),
            ("tar.lzo", &[Format::Tar, Format::Lzop]),
            ("tar.sz", &[Format::Tar, Format::Snappy]),
            ("tar.lzma", &[Format::Tar, Format::Lzma]),
            ("tlz", &[Format::Tar, Format::Lzma]),
            ("tar.br", &[Format::Tar, Format::Brotli]),
            ("tar.zz", &[Format::Tar, Format::Zlib]),
            ("tar.lzma.gz", &[Format::Tar, Format::Lzma, Format::Gzip]),
            ("tar.gz.br", &[Format::Tar, Format::Gzip, Format::Brotli]),
            ("tar.Z.zst", &[Format::Tar, Format::Compress, Format::Zstd]),
        ] {
            let archive = tmp.path().join(format!("out{threads}.{ext}"));
            engine
                .create(
                    &archive,
                    std::slice::from_ref(&tree),
                    &CreateOptions::default(),
                    &NoProgress,
                )
                .unwrap();
            let dest = tmp.path().join(format!("x{threads}-{ext}"));
            let done = extract(&engine, &archive, &dest);
            assert_eq!(done.layers, layers, "{ext}");
            assert!(
                done.report.warnings.is_empty(),
                "{ext}: {:?}",
                done.report.warnings
            );
            assert_eq!(files(&dest.join("project")), files(&tree), "{ext}");
            engine.test(&archive, &none()).unwrap();
            let (listed, names) = list(&engine, &archive);
            assert_eq!(listed, layers);
            assert!(
                names.iter().any(|n| n.ends_with("alice.txt")),
                "{ext}: {names:?}"
            );
        }
    }
}

#[test]
fn read_only_formats_cannot_be_created() {
    let tmp = TempDir::new().unwrap();
    let tree = sample_tree(tmp.path());
    for ext in ["tar.z", "tar.F", "tar.lzfse", "TX_"] {
        let archive = tmp.path().join(format!("out.{ext}"));
        let err = Engine::default()
            .create(
                &archive,
                std::slice::from_ref(&tree),
                &CreateOptions::default(),
                &NoProgress,
            )
            .unwrap_err();
        assert!(err.to_string().contains("read-only"), "{ext}: {err}");
    }
    let supported = baler_engine::supported();
    for (format, read, write) in [
        (Format::Compress, true, true),
        (Format::Brotli, true, true),
        (Format::Pack, true, false),
        (Format::Lzfse, true, false),
    ] {
        assert!(supported.contains(&(format, read, write)), "{format}");
    }
}

#[test]
fn nested_legacy_streams_inside_a_tar() {
    let tmp = TempDir::new().unwrap();
    let inner = tmp.path().join("inner");
    fs::create_dir_all(&inner).unwrap();
    fs::copy(
        codec_data("compress/tests/data/test_C1.Z"),
        inner.join("a.txt.Z"),
    )
    .unwrap();
    fs::copy(
        codec_data("lzma-alone/tests/data/sample.lzma"),
        inner.join("b.txt.lzma"),
    )
    .unwrap();
    fs::copy(
        codec_data("freeze/tests/data/test_C1.F"),
        inner.join("c.txt.F"),
    )
    .unwrap();
    let archive = tmp.path().join("outer.tar");
    Engine::default()
        .create(
            &archive,
            std::slice::from_ref(&inner),
            &CreateOptions::default(),
            &NoProgress,
        )
        .unwrap();
    let engine = Engine {
        nested: Nested {
            recurse: true,
            max_depth: 8,
            ..Nested::default()
        },
        ..Engine::default()
    };
    let dest = tmp.path().join("x");
    let done = extract(&engine, &archive, &dest);
    assert!(
        done.report.warnings.is_empty(),
        "{:?}",
        done.report.warnings
    );
    let raw = raw();
    let sample = fs::read(codec_data("lzma-alone/tests/data/sample.txt")).unwrap();
    let got = files(&dest);
    let count = |data: &[u8]| got.iter().filter(|(_, d)| d == data).count();
    assert_eq!(
        count(&raw),
        2,
        "{:?}",
        got.iter().map(|g| &g.0).collect::<Vec<_>>()
    );
    assert_eq!(count(&sample), 1);
}
