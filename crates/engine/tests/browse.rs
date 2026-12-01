//! The GUI-facing API: locations, indexing, single-entry reads, selection extract, cancel
//! and the format advisor.

use std::{
    fs,
    io::Write,
    path::{Path, PathBuf},
    sync::{
        Arc, Mutex,
        atomic::{AtomicU64, Ordering::Relaxed},
    },
    time::{Duration, Instant},
};

use baler_core::{ArchivePath, EntryKind, Error, Format, Level, NoProgress, Progress};
use baler_engine::{
    Cancel, CreateOptions, Destination, Engine, ExtractOptions, Location, OpenArchive, Selection,
};
use tempfile::TempDir;

fn none() -> Arc<dyn Progress> {
    Arc::new(NoProgress)
}

fn path(p: &str) -> ArchivePath {
    ArchivePath::new(p).unwrap()
}

fn text(len: usize) -> Vec<u8> {
    let mut out = Vec::with_capacity(len);
    let mut i = 0u64;
    while out.len() < len {
        out.extend_from_slice(format!("line {i} of some fairly repetitive text\n").as_bytes());
        i += 1;
    }
    out.truncate(len);
    out
}

fn create(out: &Path, inputs: &[PathBuf]) {
    Engine::default()
        .create(out, inputs, &CreateOptions::default(), &NoProgress)
        .unwrap();
}

fn open(location: &Location) -> OpenArchive {
    Engine::default().open_location(location, &none()).unwrap()
}

/// `project/{README.md, src/main.rs, src/big.txt, docs/a.txt}`.
fn project(root: &Path) -> PathBuf {
    let top = root.join("project");
    fs::create_dir_all(top.join("src")).unwrap();
    fs::create_dir_all(top.join("docs")).unwrap();
    fs::write(top.join("README.md"), "# hello\n").unwrap();
    fs::write(top.join("src/main.rs"), "fn main() {}\n").unwrap();
    fs::write(top.join("src/big.txt"), text(3 << 20)).unwrap();
    fs::write(top.join("docs/a.txt"), "a").unwrap();
    top
}

#[test]
fn browses_nested_locations() {
    let tmp = TempDir::new().unwrap();
    let fonts = tmp.path().join("fonts");
    fs::create_dir_all(&fonts).unwrap();
    fs::write(fonts.join("serif.ttf"), text(5000)).unwrap();
    let site = tmp.path().join("site");
    fs::create_dir_all(site.join("assets")).unwrap();
    fs::write(site.join("index.html"), "<html>").unwrap();
    create(&site.join("assets/fonts.7z"), &[fonts]);
    let backup = tmp.path().join("backup");
    fs::create_dir_all(&backup).unwrap();
    create(&backup.join("site.zip"), &[site]);
    fs::write(backup.join("readme.txt"), "backup").unwrap();
    let archive = tmp.path().join("backup.tar.zst");
    create(&archive, &[backup]);

    let top = open(&Location::new(&archive));
    assert_eq!(top.layers(), [Format::Tar, Format::Zstd]);
    let index = top.index(&none(), &mut |_| {}).unwrap();
    assert!(index.solid);
    let zip = index.get(&path("backup/site.zip")).unwrap();
    assert_eq!(zip.archive, Some(Format::Zip));
    assert!(
        index
            .get(&path("backup/readme.txt"))
            .unwrap()
            .archive
            .is_none()
    );

    let location = Location::new(&archive)
        .join(path("backup/site.zip"))
        .join(path("site/assets/fonts.7z"));
    let inner = open(&location);
    assert_eq!(inner.layers(), [Format::SevenZ]);
    assert_eq!(inner.location().name(), "fonts.7z");
    let mut streamed = 0;
    let index = inner.index(&none(), &mut |_| streamed += 1).unwrap();
    assert!(streamed >= 2);
    let font = index.get(&path("fonts/serif.ttf")).unwrap();
    assert_eq!(font.size, 5000);
    assert!(font.crc32.is_some());
    let top_level: Vec<_> = index.children(None).map(|e| e.path.as_str()).collect();
    assert_eq!(top_level, ["fonts"]);
    assert_eq!(index.children(Some(&path("fonts"))).len(), 1);
    assert_eq!(
        inner.read(&path("fonts/serif.ttf"), 5).unwrap(),
        &text(5)[..]
    );

    // The middle level, reached step by step, names the 7z by its extension.
    let middle = top.open_nested(&path("backup/site.zip"), &none()).unwrap();
    assert_eq!(middle.location().parent().unwrap(), Location::new(&archive));
    let index = middle.index(&none(), &mut |_| {}).unwrap();
    let fonts = index.get(&path("site/assets/fonts.7z")).unwrap();
    assert_eq!(fonts.archive, Some(Format::SevenZ));
    assert!(fonts.packed.is_some());
    assert!(!index.solid);
}

#[test]
fn implied_directories_appear() {
    let tmp = TempDir::new().unwrap();
    let archive = tmp.path().join("bare.zip");
    let mut w = zip::ZipWriter::new(fs::File::create(&archive).unwrap());
    let opts = zip::write::SimpleFileOptions::default();
    w.start_file("a/b/c.txt", opts).unwrap();
    w.write_all(b"c").unwrap();
    w.start_file("a/d.txt", opts).unwrap();
    w.write_all(b"d").unwrap();
    w.finish().unwrap();

    let index = open(&Location::new(&archive))
        .index(&none(), &mut |_| {})
        .unwrap();
    let a = index.get(&path("a")).unwrap();
    assert!(a.implied && a.kind == EntryKind::Dir);
    assert!(index.get(&path("a/b")).unwrap().implied);
    let in_a: Vec<_> = index
        .children(Some(&path("a")))
        .map(|e| e.path.as_str())
        .collect();
    assert_eq!(in_a, ["a/b", "a/d.txt"]);
    assert_eq!(
        index.get(&path("a/d.txt")).unwrap().crc32,
        Some(crc32(b"d"))
    );
}

fn crc32(data: &[u8]) -> u32 {
    let mut crc = !0u32;
    for &b in data {
        crc ^= u32::from(b);
        for _ in 0..8 {
            crc = (crc >> 1) ^ (0xedb8_8320 & (crc & 1).wrapping_neg());
        }
    }
    !crc
}

/// (name, type, link target, body), written verbatim so names bypass any sanitising.
type RawEntry<'a> = (&'a [u8], tar::EntryType, &'a [u8], &'a [u8]);

fn raw_tar(entries: &[RawEntry<'_>]) -> Vec<u8> {
    let mut b = tar::Builder::new(Vec::new());
    for (name, kind, link, body) in entries {
        let mut h = tar::Header::new_gnu();
        h.as_gnu_mut().unwrap().name[..name.len()].copy_from_slice(name);
        h.as_gnu_mut().unwrap().linkname[..link.len()].copy_from_slice(link);
        h.set_entry_type(*kind);
        h.set_size(body.len() as u64);
        h.set_mode(0o644);
        h.set_cksum();
        b.append(&h, *body).unwrap();
    }
    b.into_inner().unwrap()
}

#[test]
fn reports_unsafe_entries() {
    let tmp = TempDir::new().unwrap();
    let archive = tmp.path().join("hostile.tar");
    fs::write(
        &archive,
        raw_tar(&[
            (b"ok.txt", tar::EntryType::Regular, b"", b"fine"),
            (b"../evil.txt", tar::EntryType::Regular, b"", b"pwned"),
            (b"/abs.txt", tar::EntryType::Regular, b"", b"abs"),
            (b"ln", tar::EntryType::Symlink, b"../../etc", b""),
            (b"hl", tar::EntryType::Link, b"../outside", b""),
            (b"inner/ok-link", tar::EntryType::Symlink, b"../ok.txt", b""),
        ]),
    )
    .unwrap();
    let opened = open(&Location::new(&archive));
    let index = opened.index(&none(), &mut |_| {}).unwrap();
    assert!(!index.solid);
    let mut found: Vec<_> = index
        .unsafe_entries
        .iter()
        .map(|u| (u.name.as_str(), u.refused))
        .collect();
    found.sort_unstable();
    assert_eq!(
        found,
        [
            ("../evil.txt", true),
            ("../outside", true),
            ("/abs.txt", false),
            ("ln", true)
        ],
        "{:?}",
        index.unsafe_entries
    );
    assert!(index.get(&path("abs.txt")).is_some());
    assert!(index.get(&path("ok.txt")).is_some());
    assert!(index.get(&path("inner")).unwrap().implied);

    // Unsafe entries cannot be selected, so a selection extracts around them.
    let dest = tmp.path().join("out");
    opened
        .extract(
            &Selection::new([path("ok.txt"), path("abs.txt")]),
            &Destination::Into(dest.clone()),
            ExtractOptions::default(),
            &none(),
        )
        .unwrap();
    assert_eq!(fs::read(dest.join("ok.txt")).unwrap(), b"fine");
    assert_eq!(fs::read(dest.join("abs.txt")).unwrap(), b"abs");
    assert!(!tmp.path().join("evil.txt").exists());

    let zip = tmp.path().join("evil.zip");
    let mut w = zip::ZipWriter::new(fs::File::create(&zip).unwrap());
    let opts = zip::write::SimpleFileOptions::default();
    w.start_file("../../evil.txt", opts).unwrap();
    w.write_all(b"pwned").unwrap();
    w.start_file("fine.txt", opts).unwrap();
    w.write_all(b"fine").unwrap();
    w.finish().unwrap();
    let index = open(&Location::new(&zip))
        .index(&none(), &mut |_| {})
        .unwrap();
    assert_eq!(index.entries.len(), 1);
    assert_eq!(index.unsafe_entries.len(), 1);
    assert!(index.unsafe_entries[0].refused);
}

#[test]
fn reads_first_bytes_of_one_entry() {
    let tmp = TempDir::new().unwrap();
    let top = project(tmp.path());
    let big = text(3 << 20);
    for ext in ["zip", "tar.zst", "7z", "tar"] {
        let archive = tmp.path().join(format!("p.{ext}"));
        create(&archive, std::slice::from_ref(&top));
        let opened = open(&Location::new(&archive));
        let head = opened.read(&path("project/src/big.txt"), 100).unwrap();
        assert_eq!(head, &big[..100], "{ext}");
        let all = opened.read(&path("project/src/big.txt"), u64::MAX).unwrap();
        assert!(all == big, "{ext}");
        let mut streamed = Vec::new();
        let n = opened
            .read_to(&path("project/src/big.txt"), &mut streamed)
            .unwrap();
        assert!(n == big.len() as u64 && streamed == big, "{ext}");
        assert!(
            opened
                .read_to(&path("project/src"), &mut Vec::new())
                .is_err()
        );
        assert_eq!(
            baler_engine::can_set_comment(opened.layers()),
            ext == "zip",
            "{ext}"
        );
        assert_eq!(
            opened.read(&path("project/README.md"), 1 << 20).unwrap(),
            b"# hello\n"
        );
        assert!(opened.read(&path("project/src"), 10).is_err(), "{ext}");
        assert!(opened.read(&path("project/missing"), 10).is_err(), "{ext}");
    }

    let single = tmp.path().join("big.txt.xz");
    create(&single, &[top.join("src/big.txt")]);
    let opened = open(&Location::new(&single));
    let index = opened.index(&none(), &mut |_| {}).unwrap();
    assert_eq!(index.entries.len(), 1);
    assert_eq!(opened.read(&index.entries[0].path, 10).unwrap(), &big[..10]);
}

#[test]
fn extracts_a_selection() {
    let tmp = TempDir::new().unwrap();
    let top = project(tmp.path());
    for ext in ["zip", "tar.zst", "7z"] {
        let archive = tmp.path().join(format!("p.{ext}"));
        create(&archive, std::slice::from_ref(&top));
        let opened = open(&Location::new(&archive));

        let dest = tmp.path().join(format!("all-{ext}"));
        let total = Arc::new(Counter::default());
        let done = opened
            .extract(
                &Selection::new([path("project/src"), path("project/README.md")]),
                &Destination::Into(dest.clone()),
                ExtractOptions::default(),
                &(total.clone() as Arc<dyn Progress>),
            )
            .unwrap();
        assert_eq!(done.report.files, 3, "{ext}");
        assert!(dest.join("project/src/big.txt").is_file());
        assert!(dest.join("project/README.md").is_file());
        assert!(!dest.join("project/docs").exists(), "{ext}");
        assert_eq!(
            total.total.load(Relaxed),
            total.done.load(Relaxed),
            "{ext}: progress reaches its total"
        );
        assert!(!total.entries.lock().unwrap().is_empty());

        let dest = tmp.path().join(format!("rel-{ext}"));
        opened
            .extract(
                &Selection::new([path("project/src/main.rs")]).relative_to(path("project/src")),
                &Destination::Into(dest.clone()),
                ExtractOptions::default(),
                &none(),
            )
            .unwrap();
        assert_eq!(
            fs::read(dest.join("main.rs")).unwrap(),
            b"fn main() {}\n",
            "{ext}"
        );
        assert_eq!(fs::read_dir(&dest).unwrap().count(), 1, "{ext}");
    }
}

#[derive(Default)]
struct Counter {
    total: AtomicU64,
    done: AtomicU64,
    entries: Mutex<Vec<String>>,
}

impl Progress for Counter {
    fn set_total(&self, bytes: u64) {
        self.total.store(bytes, Relaxed);
    }
    fn advance(&self, bytes: u64) {
        self.done.fetch_add(bytes, Relaxed);
    }
    fn entry(&self, path: &str) {
        self.entries.lock().unwrap().push(path.to_owned());
    }
}

/// Cancels its token once `after` bytes of progress were seen.
struct CancelAfter {
    cancel: Cancel,
    after: u64,
    seen: AtomicU64,
    at: Mutex<Option<Instant>>,
}

impl CancelAfter {
    fn new(cancel: &Cancel, after: u64) -> Arc<Self> {
        Arc::new(Self {
            cancel: cancel.clone(),
            after,
            seen: AtomicU64::new(0),
            at: Mutex::new(None),
        })
    }

    /// How long the operation took to return after the cancel.
    fn latency(&self) -> Duration {
        self.at.lock().unwrap().expect("cancelled").elapsed()
    }
}

impl Progress for CancelAfter {
    fn advance(&self, bytes: u64) {
        let seen = self.seen.fetch_add(bytes, Relaxed) + bytes;
        if seen >= self.after && !self.cancel.is_cancelled() {
            *self.at.lock().unwrap() = Some(Instant::now());
            self.cancel.cancel();
        }
    }
}

#[test]
fn cancel_stops_long_operations() {
    let tmp = TempDir::new().unwrap();
    let src = tmp.path().join("data");
    fs::create_dir_all(&src).unwrap();
    for i in 0..8 {
        fs::write(src.join(format!("f{i}.txt")), text(8 << 20)).unwrap();
    }
    let archive = tmp.path().join("data.tar.gz");
    create(&archive, std::slice::from_ref(&src));

    // Extract: stops early, leaves no staging directory behind.
    let cancel = Cancel::new();
    let engine = Engine {
        cancel: cancel.clone(),
        ..Engine::default()
    };
    let progress = CancelAfter::new(&cancel, 1 << 20);
    let out = tmp.path().join("out");
    fs::create_dir_all(&out).unwrap();
    let err = engine
        .extract(
            &archive,
            &Destination::Smart(out.clone()),
            ExtractOptions::default(),
            &(progress.clone() as Arc<dyn Progress>),
        )
        .unwrap_err();
    assert!(matches!(err, Error::Cancelled), "{err:?}");
    assert!(progress.latency() < Duration::from_secs(2));
    assert_eq!(fs::read_dir(&out).unwrap().count(), 0);

    // Create with a slow codec: stops within a block, leaves no partial file.
    let cancel = Cancel::new();
    let engine = Engine {
        cancel: cancel.clone(),
        ..Engine::default()
    };
    let progress = CancelAfter::new(&cancel, 1 << 20);
    let output = tmp.path().join("slow.tar.xz");
    let err = engine
        .create(&output, &[src], &CreateOptions::default(), &*progress)
        .unwrap_err();
    assert!(matches!(err, Error::Cancelled), "{err:?}");
    assert!(progress.latency() < Duration::from_secs(2));
    assert!(!output.exists());
    assert!(!tmp.path().join(".slow.tar.xz.baler-partial").exists());

    // Index and read through an opened archive.
    let opened = open(&Location::new(&archive));
    let cancel = Cancel::new();
    let token = cancel.clone();
    let err = opened
        .with_cancel(cancel)
        .index(&none(), &mut |_| token.cancel())
        .unwrap_err();
    assert!(matches!(err, Error::Cancelled), "{err:?}");
    let cancel = Cancel::new();
    cancel.cancel();
    let err = opened
        .with_cancel(cancel)
        .read(&path("data/f7.txt"), 10)
        .unwrap_err();
    assert!(matches!(err, Error::Cancelled), "{err:?}");

    // Test and list too.
    let cancel = Cancel::new();
    let engine = Engine {
        cancel: cancel.clone(),
        ..Engine::default()
    };
    let progress = CancelAfter::new(&cancel, 1 << 20);
    let err = engine
        .test(&archive, &(progress as Arc<dyn Progress>))
        .unwrap_err();
    assert!(matches!(err, Error::Cancelled), "{err:?}");
    let err = engine.list(&archive, &|_| {}).unwrap_err();
    assert!(matches!(err, Error::Cancelled), "{err:?}");
}

#[test]
fn advisor_is_sane() {
    let tmp = TempDir::new().unwrap();
    let top = project(tmp.path());
    let engine = Engine::default();
    let advised = engine
        .advise(std::slice::from_ref(&top), Level::Default)
        .unwrap();
    assert_eq!(advised.bytes, (3 << 20) + 8 + 13 + 1);
    assert!(advised.sampled > 0 && advised.sampled <= advised.bytes);
    let find = |ext: &str| advised.formats.iter().find(|a| a.extension == ext).unwrap();
    // Text compresses well; plain tar does not compress at all.
    assert!(find("tar").size >= advised.bytes);
    assert!(find("tar.xz").size < advised.bytes / 4);
    assert!(find("tar.zst").size < find("tar.lz4").size);
    assert!(find("zip").encryption && find("7z").encryption && !find("tar.gz").encryption);
    assert!(advised.formats.iter().all(|a| a.time > Duration::ZERO));
    assert!(advised.formats.windows(2).all(|w| w[0].size <= w[1].size));
    // Bare compressors are only offered for a single file.
    assert!(advised.formats.iter().all(|a| a.extension != "xz"));
    let one = engine
        .advise(&[top.join("src/big.txt")], Level::Default)
        .unwrap();
    assert!(one.formats.iter().any(|a| a.extension == "xz"));

    // Real archive sizes are in the predicted ballpark. (On realistic inputs predictions are
    // within ~26%, see `examples/advise_calibrate.rs`; this synthetic text compresses 75:1,
    // where small absolute errors are large relative ones.)
    for ext in ["tar.zst", "tar.gz", "zip", "tar.xz", "7z"] {
        let out = tmp.path().join(format!("real.{ext}"));
        create(&out, std::slice::from_ref(&top));
        let real = fs::metadata(&out).unwrap().len() as f64;
        let predicted = find(ext).size as f64;
        assert!(
            (predicted / real - 1.0).abs() < 0.5,
            "{ext}: predicted {predicted}, real {real}"
        );
    }

    let cancel = Cancel::new();
    cancel.cancel();
    let err = Engine {
        cancel,
        ..Engine::default()
    }
    .advise(&[top], Level::Default)
    .unwrap_err();
    assert!(matches!(err, Error::Cancelled), "{err:?}");
}
