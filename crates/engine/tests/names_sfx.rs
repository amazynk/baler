//! Legacy name charsets, archive comments, split zips (`.z01` … `.zip`) and archives inside
//! executables (self-extractors, NSIS installers), through the engine.

use std::{
    fs,
    path::{Path, PathBuf},
    sync::Arc,
};

use baler_core::{ArchivePath, Format, NoProgress, Progress};
use baler_engine::{Charset, CreateOptions, EditOp, EditOptions, Engine, Index, Location};
use tempfile::TempDir;

fn none() -> Arc<dyn Progress> {
    Arc::new(NoProgress)
}

fn fixture(krate: &str, name: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../formats")
        .join(krate)
        .join(name)
}

fn index_with(engine: &Engine, file: &Path) -> Index {
    engine
        .open_location(&Location::new(file), &none())
        .unwrap()
        .index(&none(), &mut |_| {})
        .unwrap()
}

fn index(file: &Path) -> Index {
    index_with(&Engine::default(), file)
}

fn files(index: &Index) -> Vec<String> {
    index
        .entries
        .iter()
        .filter(|e| !e.implied && e.kind == baler_core::EntryKind::File)
        .map(|e| e.path.as_str().to_owned())
        .collect()
}

fn read(file: &Path, entry: &str) -> Vec<u8> {
    Engine::default()
        .open_location(&Location::new(file), &none())
        .unwrap()
        .read(&ArchivePath::new(entry).unwrap(), u64::MAX)
        .unwrap()
}

#[test]
fn zip_name_charsets_and_override() {
    let sjis = fixture("zip", "tests/data/names-sjis.zip");
    let found = index(&sjis);
    assert_eq!(found.name_charset.map(Charset::name), Some("Shift_JIS"));
    assert_eq!(
        files(&found),
        [
            "日本語のファイル.txt",
            "フォルダ/テスト資料.txt",
            "表示.txt"
        ]
    );
    assert_eq!(read(&sjis, "表示.txt"), b"sjis 5c trail byte\n");
    let forced = Engine {
        name_charset: Charset::from_label("cp437"),
        ..Engine::default()
    };
    let shown = index_with(&forced, &sjis);
    assert_eq!(shown.name_charset, Some(Charset::CP437));
    assert!(files(&shown)[0].starts_with("ô·û{"));
    // Extraction writes the decoded names.
    let out = TempDir::new().unwrap();
    Engine::default()
        .extract(
            &fixture("zip", "tests/data/names-gbk.zip"),
            &baler_engine::Destination::Into(out.path().to_owned()),
            baler_engine::ExtractOptions::default(),
            &none(),
        )
        .unwrap();
    assert_eq!(
        fs::read(out.path().join("测试目录/报告文档.txt")).unwrap(),
        b"gbk two\n"
    );
}

#[test]
fn zip_comments_read_and_edit() {
    let dir = TempDir::new().unwrap();
    let zip = dir.path().join("c.zip");
    fs::copy(fixture("zip", "tests/data/names-cp437.zip"), &zip).unwrap();
    let found = index(&zip);
    assert_eq!(found.comment.as_deref(), Some("Archive comment: résumé"));
    let commented = found.entries.iter().find(|e| e.comment.is_some()).unwrap();
    assert_eq!(commented.comment.as_deref(), Some("Entry comment: naïve"));

    let edit = |ops: &[EditOp]| {
        Engine::default()
            .edit(&zip, ops, &EditOptions::default(), &none())
            .unwrap()
    };
    edit(&[EditOp::SetComment(Some("new ✓ comment".into()))]);
    let found = index(&zip);
    assert_eq!(found.comment.as_deref(), Some("new ✓ comment"));
    // Entries are copied raw: legacy names and entry comments survive.
    assert_eq!(files(&found), ["Grüße.txt", "Ärger/Öl für café.txt"]);
    assert!(found.entries.iter().any(|e| e.comment.is_some()));
    // Other edits keep the comment; deleting by decoded name works.
    edit(&[EditOp::Delete(ArchivePath::new("Grüße.txt").unwrap())]);
    let found = index(&zip);
    assert_eq!(found.comment.as_deref(), Some("new ✓ comment"));
    assert_eq!(files(&found), ["Ärger/Öl für café.txt"]);
    edit(&[EditOp::SetComment(None)]);
    assert_eq!(index(&zip).comment, None);

    // Formats without archive comments refuse.
    let tar = dir.path().join("x.tar");
    Engine::default()
        .create(
            &tar,
            std::slice::from_ref(&zip),
            &CreateOptions::default(),
            &NoProgress,
        )
        .unwrap();
    assert!(
        Engine::default()
            .edit(
                &tar,
                &[EditOp::SetComment(Some("x".into()))],
                &EditOptions::default(),
                &none()
            )
            .is_err()
    );
}

#[test]
fn split_zip_opens_from_any_volume() {
    let dir = TempDir::new().unwrap();
    for ext in ["z01", "zip"] {
        fs::copy(
            fixture("zip", &format!("tests/data/span-zip64-zipcrypto.{ext}")),
            dir.path().join(format!("set.{ext}")),
        )
        .unwrap();
    }
    let engine = Engine {
        password: Some(Arc::from(&b"baler"[..])),
        ..Engine::default()
    };
    for start in ["set.zip", "set.z01"] {
        let file = dir.path().join(start);
        let found = index_with(&engine, &file);
        assert_eq!(found.layers, [Format::Zip]);
        assert_eq!(files(&found), ["noise.bin", "hello.txt", "dir/inner.txt"]);
        let tested = engine.test(&file, &none()).unwrap();
        assert_eq!(tested.files, 3);
    }
    // Editing a split set is refused rather than producing a broken archive.
    assert!(
        engine
            .edit(
                &dir.path().join("set.zip"),
                &[EditOp::SetComment(Some("x".into()))],
                &EditOptions::default(),
                &none()
            )
            .is_err()
    );
}

/// A minimal PE image (one 512-byte section) with `payload` appended as its overlay.
fn pe_with(payload: &[u8]) -> Vec<u8> {
    let mut pe = vec![0u8; 0x400];
    pe[..2].copy_from_slice(b"MZ");
    pe[0x3c..0x40].copy_from_slice(&0x40u32.to_le_bytes());
    pe[0x40..0x44].copy_from_slice(b"PE\0\0");
    pe[0x46..0x48].copy_from_slice(&1u16.to_le_bytes()); // sections
    let section = 0x40 + 24;
    pe[section..section + 8].copy_from_slice(b".text\0\0\0");
    pe[section + 16..section + 20].copy_from_slice(&0x200u32.to_le_bytes());
    pe[section + 20..section + 24].copy_from_slice(&0x200u32.to_le_bytes());
    pe.extend_from_slice(payload);
    pe
}

#[test]
fn self_extractors() {
    let dir = TempDir::new().unwrap();
    let src = dir.path().join("src");
    fs::create_dir(&src).unwrap();
    fs::write(src.join("hello.txt"), b"hello from inside an exe\n").unwrap();
    for ext in ["7z", "zip"] {
        let archive = dir.path().join(format!("a.{ext}"));
        Engine::default()
            .create(
                &archive,
                std::slice::from_ref(&src),
                &CreateOptions::default(),
                &NoProgress,
            )
            .unwrap();
        let exe = dir.path().join(format!("{ext}-sfx.exe"));
        fs::write(&exe, pe_with(&fs::read(&archive).unwrap())).unwrap();
        let found = index(&exe);
        assert_eq!(files(&found), ["src/hello.txt"], "{ext}");
        assert_eq!(read(&exe, "src/hello.txt"), b"hello from inside an exe\n");
    }
    // A Linux stub (as 7-Zip's and RAR's Linux SFX modules are): ELF64, no sections.
    let mut elf = vec![0u8; 64];
    elf[..4].copy_from_slice(b"\x7fELF");
    elf[4] = 2; // 64-bit
    elf[5] = 1; // little-endian
    elf[0x28..0x30].copy_from_slice(&64u64.to_le_bytes()); // section headers at 64, none
    elf.extend(fs::read(dir.path().join("a.7z")).unwrap());
    let exe = dir.path().join("elf-sfx");
    fs::write(&exe, elf).unwrap();
    assert_eq!(files(&index(&exe)), ["src/hello.txt"]);
    // A macOS stub: Mach-O for 64-bit Arm, one segment (as `__LINKEDIT`, the last, would
    // be) ending at 0x200, then the archive.
    let mut macho = vec![0u8; 0x200];
    macho[..4].copy_from_slice(b"\xcf\xfa\xed\xfe");
    macho[16..20].copy_from_slice(&1u32.to_le_bytes()); // load commands
    macho[20..24].copy_from_slice(&72u32.to_le_bytes()); // their size
    macho[32..36].copy_from_slice(&0x19u32.to_le_bytes()); // LC_SEGMENT_64
    macho[36..40].copy_from_slice(&72u32.to_le_bytes());
    macho[40..50].copy_from_slice(b"__LINKEDIT");
    macho[72..80].copy_from_slice(&0x100u64.to_le_bytes()); // offset in the file
    macho[80..88].copy_from_slice(&0x100u64.to_le_bytes()); // size in the file
    for ext in ["7z", "zip"] {
        let mut sfx = macho.clone();
        sfx.extend(fs::read(dir.path().join(format!("a.{ext}"))).unwrap());
        let exe = dir.path().join(format!("macho-{ext}-sfx"));
        fs::write(&exe, sfx).unwrap();
        assert_eq!(files(&index(&exe)), ["src/hello.txt"], "{ext}");
    }
    // Load commands that run past their table: not looked into.
    let mut broken = macho.clone();
    broken[36..40].copy_from_slice(&4096u32.to_le_bytes());
    broken.extend(fs::read(dir.path().join("a.7z")).unwrap());
    let exe = dir.path().join("macho-broken");
    fs::write(&exe, broken).unwrap();
    assert!(
        Engine::default()
            .open_location(&Location::new(&exe), &none())
            .is_err()
    );
    let rar = fs::read(fixture(
        "rar",
        "tests/data/rar29/compressed_text_rar300.rar",
    ))
    .unwrap();
    let exe = dir.path().join("rar-sfx.exe");
    fs::write(&exe, pe_with(&rar)).unwrap();
    assert_eq!(index(&exe).layers, [Format::Rar]);
    assert!(files(&index(&exe)).iter().any(|f| !f.is_empty()));
    // A plain executable is not an archive.
    let plain = dir.path().join("plain.exe");
    fs::write(&plain, pe_with(b"just some overlay bytes")).unwrap();
    assert!(
        Engine::default()
            .open_location(&Location::new(&plain), &none())
            .is_err()
    );
}

#[test]
fn nsis_installers() {
    // Names and contents as 7-Zip 26.02 shows them (see the nsis crate's NOTICE).
    let exe = fixture("nsis", "tests/fixtures/nsis3-lzma-solid-unicode.exe");
    let found = index(&exe);
    assert_eq!(found.layers, [Format::Nsis]);
    let names = files(&found);
    assert!(names.contains(&"sub/naïve-ü.txt".to_owned()), "{names:?}");
    assert!(names.contains(&"uninstall.exe".to_owned()), "{names:?}");
    assert!(found.solid);
    for file in [
        "nsis3-zlib.exe",
        "nsis3-bzip2.exe",
        "nsis3-lzma.exe",
        "nsis2-zlib.exe",
    ] {
        let exe = fixture("nsis", &format!("tests/fixtures/{file}"));
        let tested = Engine::default().test(&exe, &none()).unwrap();
        assert!(tested.files >= 3, "{file}");
    }
}

#[test]
fn msi_packages() {
    let msi = fixture("msi", "tests/fixtures/test.msi");
    let found = index(&msi);
    assert_eq!(found.layers, [Format::Msi]);
    let names = files(&found);
    assert!(
        names.contains(&"ProgramFilesFolder/My App/app.exe".to_owned()),
        "{names:?}"
    );
    assert_eq!(
        read(&msi, "ProgramFilesFolder/My App/docs/Read Me.txt").len(),
        27
    );
    // Other compound files show their raw streams.
    assert_eq!(
        index(&fixture("msi", "tests/fixtures/raw_v3.cfb")).layers,
        [Format::Msi]
    );
}

#[test]
fn mpq_archives() {
    // A real StarCraft II replay (see the mpq crate's NOTICE): user-data header, bzip2.
    let replay = fixture("mpq", "tests/fixtures/mpyq-test.SC2Replay");
    let found = index(&replay);
    assert_eq!(found.layers, [Format::Mpq]);
    assert!(files(&found).contains(&"replay.details".to_owned()));
    let tested = Engine::default().test(&replay, &none()).unwrap();
    assert_eq!(tested.files, 10);
    assert!(
        Engine::default()
            .test(&fixture("mpq", "tests/fixtures/v1.mpq"), &none())
            .is_ok()
    );
}

#[test]
fn wim_lzms_and_solid_esd() {
    for file in ["lzms.wim", "solid.esd", "solid_xpress.wim", "solid_lzx.wim"] {
        let wim = fixture("wim", &format!("tests/fixtures/{file}"));
        let found = index(&wim);
        assert_eq!(found.layers, [Format::Wim], "{file}");
        assert!(!files(&found).is_empty(), "{file}");
        Engine::default().test(&wim, &none()).unwrap();
    }
    assert!(index(&fixture("wim", "tests/fixtures/solid.esd")).solid);
}

#[test]
fn zpaq_archives() {
    // Written by zpaqfranz (see the zpaq crate's NOTICE): 256 files named by their SHA-256.
    let real = fixture("zpaq", "tests/fixtures/sha256.zpaq");
    let found = index(&real);
    assert_eq!(found.layers, [Format::Zpaq]);
    assert_eq!(files(&found).len(), 256);
    // Decoding its -m5 block takes minutes in a debug build (the zpaq crate has an ignored
    // test for that); the generated journal decodes quickly.
    let journal = fixture("zpaq", "tests/fixtures/journal.zpaq");
    assert!(Engine::default().test(&journal, &none()).unwrap().files > 0);
}

/// Tar names in a legacy charset: detected once per archive like zip's, the override
/// honoured, and edits find entries by the names the listing shows.
#[test]
fn tar_name_charsets_and_override() {
    let dir = TempDir::new().unwrap();
    let tar = dir.path().join("ru.tar");
    fs::copy(fixture("tar", "tests/data/names-cp1251.tar"), &tar).unwrap();
    let found = index(&tar);
    assert_eq!(found.name_charset.map(Charset::name), Some("windows-1251"));
    assert!(files(&found).contains(&"Привет мир.txt".to_owned()));
    let sjis = index(&fixture("tar", "tests/data/names-sjis.tar"));
    assert_eq!(sjis.name_charset.map(Charset::name), Some("Shift_JIS"));
    assert!(files(&sjis).contains(&"表示.txt".to_owned()));

    // Deleting by the detected name.
    Engine::default()
        .edit(
            &tar,
            &[EditOp::Delete(ArchivePath::new("Привет мир.txt").unwrap())],
            &EditOptions::default(),
            &none(),
        )
        .unwrap();
    let left = files(&index(&tar));
    assert!(!left.contains(&"Привет мир.txt".to_owned()), "{left:?}");
    assert!(left.contains(&"Документы/Отчёт за год.txt".to_owned()));

    // With an override, listing and editing both use it.
    let forced = Engine {
        name_charset: Charset::from_label("windows-1252"),
        ..Engine::default()
    };
    let shown = index_with(&forced, &tar);
    assert_eq!(shown.name_charset.map(Charset::name), Some("windows-1252"));
    let latin = "Äîêóìåíòû/Ñïèñîê ïîêóïîê.txt";
    assert!(
        files(&shown).contains(&latin.to_owned()),
        "{:?}",
        files(&shown)
    );
    forced
        .edit(
            &tar,
            &[EditOp::Delete(ArchivePath::new(latin).unwrap())],
            &EditOptions::default(),
            &none(),
        )
        .unwrap();
    let left = files(&index(&tar));
    assert!(
        !left.contains(&"Документы/Список покупок.txt".to_owned()),
        "{left:?}"
    );
    assert!(left.contains(&"Документы/Отчёт за год.txt".to_owned()));
}
