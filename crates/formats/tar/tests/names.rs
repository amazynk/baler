//! Names stored in a legacy charset (tar records none): detected once per archive, or the
//! given override (see `tests/data/make_names.py`).

use std::{fs::File, path::PathBuf};

use baler_core::{StreamArchive, text::Charset};
use baler_format_tar::TarReader;

fn data(name: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("tests/data")
        .join(name)
}

fn names(file: &str, charset: Option<Charset>) -> (Option<&'static str>, Vec<String>) {
    let reader = TarReader::new(File::open(data(file)).unwrap()).with_charset(charset);
    let detected = reader.info().name_charset.map(Charset::name);
    let mut out = Vec::new();
    Box::new(reader)
        .visit(&mut |entry, _| {
            out.push(entry.path.to_string());
            Ok(())
        })
        .unwrap();
    (detected, out)
}

#[test]
fn cp1251_names_are_detected_per_archive() {
    let (charset, got) = names("names-cp1251.tar", None);
    assert_eq!(charset, Some("windows-1251"));
    assert_eq!(
        got,
        [
            "Документы",
            "Документы/Отчёт за год.txt",
            "Документы/Список покупок.txt",
            "Привет мир.txt",
            "readme.txt"
        ]
    );
}

#[test]
fn shift_jis_names_are_detected_per_archive() {
    let (charset, got) = names("names-sjis.tar", None);
    assert_eq!(charset, Some("Shift_JIS"));
    assert_eq!(
        got,
        [
            "フォルダ",
            "フォルダ/テスト資料.txt",
            "日本語のファイル.txt",
            "表示.txt"
        ]
    );
}

#[test]
fn the_override_wins() {
    let latin1 = Charset::from_label("windows-1252");
    let (charset, got) = names("names-cp1251.tar", latin1);
    assert_eq!(charset, Some("windows-1252"));
    assert_eq!(got[3], "Ïðèâåò ìèð.txt");
}

#[test]
fn utf8_and_ascii_archives_need_no_charset() {
    let mut tar = tar::Builder::new(Vec::new());
    let mut h = tar::Header::new_gnu();
    h.set_size(0);
    h.set_cksum();
    tar.append_data(&mut h, "naïve.txt", &[][..]).unwrap();
    let bytes = tar.into_inner().unwrap();
    assert_eq!(baler_format_tar::detect_charset(&bytes), None);
    // Garbage and truncated headers stop the scan without a panic.
    for cut in [0, 100, 511, 513, bytes.len() - 1] {
        let _ = baler_format_tar::detect_charset(&bytes[..cut]);
    }
    let mut bad = bytes.clone();
    bad[124..136].copy_from_slice(b"77777777777\0");
    let _ = baler_format_tar::detect_charset(&bad);
}
