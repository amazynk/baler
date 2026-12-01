//! Legacy name charsets, comments and split (`.z01` … `.zip`) archives.

use std::{
    collections::BTreeMap,
    fs::{self, File},
    io::Cursor,
    path::{Path, PathBuf},
};

use baler_core::{IndexedArchive, io::Blob, text::Charset};
use baler_format_zip::{RawZip, ZipIndex, ZipOut, join_volumes, split_volumes, volume_paths};

fn data(name: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/data")
        .join(name)
}

fn open(name: &str, charset: Option<Charset>) -> ZipIndex {
    let blob = Blob::from_vec(fs::read(data(name)).unwrap());
    ZipIndex::open_with(blob.reader(), None, charset).unwrap()
}

fn names(index: &ZipIndex) -> Vec<String> {
    (0..index.len())
        .map(|i| index.entry(i).unwrap().path.as_str().to_owned())
        .collect()
}

/// Path to contents of every entry.
fn contents(index: &ZipIndex) -> BTreeMap<String, Vec<u8>> {
    let mut cursor = index.cursor().unwrap();
    let mut out = BTreeMap::new();
    for i in 0..index.len() {
        cursor
            .visit(i, &mut |entry, data| {
                let mut bytes = Vec::new();
                data.read_to_end(&mut bytes)?;
                out.insert(entry.path.as_str().to_owned(), bytes);
                Ok(())
            })
            .unwrap();
    }
    out
}

#[test]
fn detects_name_charsets() {
    // Expected names as `7z l -mcp=...` and `unzip -O ...` show them.
    let cases: [(&str, &str, &[&str]); 4] = [
        (
            "names-cp437.zip",
            "CP437",
            &["Grüße.txt", "Ärger/Öl für café.txt"],
        ),
        (
            "names-sjis.zip",
            "Shift_JIS",
            &[
                "日本語のファイル.txt",
                "フォルダ/テスト資料.txt",
                "表示.txt",
            ],
        ),
        (
            "names-gbk.zip",
            "GBK",
            &["中文文件名.txt", "测试目录/报告文档.txt"],
        ),
        (
            "names-cp866.zip",
            "IBM866",
            &["Привет мир.txt", "Документы/отчёт.txt"],
        ),
    ];
    for (file, charset, want) in cases {
        let index = open(file, None);
        assert_eq!(
            index.info().name_charset.map(Charset::name),
            Some(charset),
            "{file}"
        );
        assert_eq!(names(&index), want, "{file}");
        // Reading goes by index, so decoded names do not get in the way.
        assert_eq!(contents(&index).len(), want.len());
        // The editing path decodes names the same way.
        let raw = RawZip::read(&mut Cursor::new(fs::read(data(file)).unwrap())).unwrap();
        assert_eq!(raw.names(None), want, "{file}");
    }
}

#[test]
fn forced_charset_wins() {
    let index = open("names-sjis.zip", Some(Charset::CP437));
    assert_eq!(index.info().name_charset, Some(Charset::CP437));
    assert_eq!(names(&index)[0], "ô·û{îΩé╠âtâ@âCâï.txt");
}

#[test]
fn unicode_path_extra_field() {
    let index = open("names-unicode-extra.zip", None);
    // The first name's 0x7075 field matches its CRC; the second's does not, so it is ignored.
    assert_eq!(names(&index), ["Übung ✓.txt", "Grün.txt"]);
    let raw = RawZip::read(&mut Cursor::new(
        fs::read(data("names-unicode-extra.zip")).unwrap(),
    ))
    .unwrap();
    assert_eq!(raw.names(None), ["Übung ✓.txt", "Grün.txt"]);
}

#[test]
fn comments() {
    let index = open("names-cp437.zip", None);
    assert_eq!(
        index.info().comment.as_deref(),
        Some("Archive comment: résumé")
    );
    assert_eq!(index.comment(0), None);
    assert_eq!(index.comment(1).as_deref(), Some("Entry comment: naïve"));
}

#[test]
fn writes_archive_comment() {
    let mut out = Cursor::new(Vec::new());
    let writer = ZipOut::new(
        &mut out,
        baler_core::Level::Fastest,
        std::num::NonZeroUsize::MIN,
    )
    .with_comment("Grüße ✓".as_bytes())
    .unwrap();
    baler_core::ArchiveWriter::finish(Box::new(writer)).unwrap();
    let index = ZipIndex::open(Blob::from_vec(out.into_inner()).reader(), None).unwrap();
    assert_eq!(index.info().comment.as_deref(), Some("Grüße ✓"));
    assert!(
        ZipOut::new(
            Cursor::new(Vec::new()),
            baler_core::Level::Fastest,
            std::num::NonZeroUsize::MIN
        )
        .with_comment(&vec![b'x'; 70_000])
        .is_err()
    );
}

/// Opens a split set the way the engine does.
fn open_split(last: &Path, password: Option<&str>) -> ZipIndex {
    let paths = volume_paths(last).expect("a split set");
    let files = paths.iter().map(|p| File::open(p).unwrap()).collect();
    let blob = join_volumes(files).unwrap();
    ZipIndex::open(blob.reader(), password.map(str::as_bytes)).unwrap()
}

#[test]
fn reads_info_zip_split_set() {
    // `zip -s 64k -fz -P baler` (see NOTICE): zip64 extras, ZipCrypto, data across volumes.
    let index = open_split(&data("span-zip64-zipcrypto.zip"), Some("baler"));
    let got = contents(&index);
    assert_eq!(got.len(), 4);
    assert_eq!(got["dir"], b"");
    assert_eq!(got["noise.bin"].len(), 66_000);
    assert_eq!(got["hello.txt"], b"hello split world\n".repeat(20));
    assert_eq!(got["dir/inner.txt"], b"inner file\n");
    // Opening from the first volume finds the same set.
    assert_eq!(
        volume_paths(&data("span-zip64-zipcrypto.z01")),
        volume_paths(&data("span-zip64-zipcrypto.zip"))
    );
}

#[test]
fn split_round_trips() {
    let dir = tempfile::tempdir().unwrap();
    for (fixture, password) in [
        ("aes256-7zip.zip", Some("baler")),
        ("zipcrypto-infozip-stream.zip", Some("baler")),
        ("zstd-encrypted.zip", Some("baler")),
        ("names-cp437.zip", None),
        ("span-zip64-zipcrypto.zip", None),
    ] {
        let original = if fixture.starts_with("span-") {
            // The set as one plain zip, as the reader rebuilds it.
            let blob = join_volumes(
                volume_paths(&data(fixture))
                    .unwrap()
                    .iter()
                    .map(|p| File::open(p).unwrap())
                    .collect(),
            )
            .unwrap();
            let mut bytes = vec![0; blob.len() as usize];
            blob.read_exact_at(&mut bytes, 0).unwrap();
            bytes
        } else {
            fs::read(data(fixture)).unwrap()
        };
        let password = password.or(fixture.starts_with("span-").then_some("baler"));
        let stem = dir.path().join(fixture.trim_end_matches(".zip"));
        let volume = |n: u32| stem.with_extension(format!("z{:02}", n + 1));
        let count = split_volumes(&mut Cursor::new(&original), 1024, |n| {
            File::create(volume(n))
        })
        .unwrap();
        let last = stem.with_extension("zip");
        fs::rename(volume(count - 1), &last).unwrap();
        assert!(count > 1 || original.len() < 1024, "{fixture}");
        let split = if count == 1 {
            let blob = join_volumes(vec![File::open(&last).unwrap()]).unwrap();
            ZipIndex::open(blob.reader(), password.map(str::as_bytes)).unwrap()
        } else {
            open_split(&last, password)
        };
        let whole = ZipIndex::open(
            Blob::from_vec(original).reader(),
            password.map(str::as_bytes),
        )
        .unwrap();
        assert_eq!(contents(&split), contents(&whole), "{fixture}");
        assert_eq!(split.info(), whole.info(), "{fixture}");
        if let Ok(dump) = std::env::var("BALER_SPAN_DUMP") {
            for p in volume_paths(&last).unwrap_or_else(|| vec![last.clone()]) {
                fs::copy(&p, Path::new(&dump).join(p.file_name().unwrap())).unwrap();
            }
        }
    }
}
