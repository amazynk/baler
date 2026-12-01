//! An in-memory backend with the mockups' data, so every screen works before
//! the engine is wired in. Long jobs are simulated with sleeps.

use std::{
    collections::{HashMap, HashSet},
    path::{Path, PathBuf},
    sync::Mutex,
    thread,
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use crate::backend::{
    Advice, ArchiveInfo, Backend, BackendError, CreateRequest, Entry, EntryKind, ExtractRequest,
    ExtractSummary, FormatAdvice, InputSummary, JobContext, Location, Progress, RecoveryCheck,
    Result, TestReport, UnsafePath,
};

const KB: u64 = 1024;
const MB: u64 = 1024 * 1024;

/// Files in the generated `photos` folder, to prove the list stays smooth.
const PHOTO_COUNT: u32 = 120_000;

const MANIFEST: &str = r#"{
  "name": "Site",
  "start_url": "/",
  "display": "standalone",
  "icons": [
    { "src": "/img/icon-192.png" },
    { "src": "/img/icon-512.png" }
  ]
}
"#;

const APP_JS: &str = "import { boot } from './boot.js';\n\nconst root = document.querySelector('#app');\n\n// Start once the page has loaded.\nwindow.addEventListener('load', () => {\n  boot(root, { offline: true });\n});\n";

const LOGO_SVG: &str = "<svg xmlns=\"http://www.w3.org/2000/svg\" viewBox=\"0 0 64 64\">\n  <rect width=\"64\" height=\"64\" rx=\"14\" fill=\"#1F6FEB\"/>\n  <circle cx=\"32\" cy=\"32\" r=\"14\" fill=\"#fff\"/>\n</svg>\n";

const JPEG_HEAD: &[u8] = &[
    0xFF, 0xD8, 0xFF, 0xE1, 0x2A, 0x9C, 0x45, 0x78, 0x69, 0x66, 0x00, 0x00, 0x4D, 0x4D, 0x00, 0x2A,
    0x00, 0x00, 0x00, 0x08, 0x00, 0x0B, 0x01, 0x0F, 0x00, 0x02, 0x00, 0x00, 0x00, 0x06, 0x00, 0x00,
    0x00, 0x92, 0x01, 0x10, 0x00, 0x02, 0x00, 0x00, 0x00, 0x0E, 0x00, 0x00, 0x00, 0x98, 0x01, 0x12,
    0x00, 0x03, 0x00, 0x00, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x01, 0x1A, 0x00, 0x05, 0x00, 0x00,
    0x00, 0x01, 0x00, 0x00, 0x00, 0xA6, 0x01, 0x1B, 0x00, 0x05, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00,
    0x00, 0xAE, 0x01, 0x28, 0x00, 0x03, 0x00, 0x00, 0x00, 0x01, 0x00, 0x02, 0x00, 0x00, 0x01, 0x31,
    0x00, 0x02, 0x00, 0x00, 0x00, 0x0B, 0x00, 0x00, 0x00, 0xB6, 0x01, 0x32, 0x00, 0x02, 0x00, 0x00,
];

#[derive(Clone, Debug)]
struct Node {
    entry: Entry,
    children: Vec<Node>,
    content: Option<Vec<u8>>,
    /// Synthetic children generated on listing (the big `photos` folder).
    generated: u32,
}

#[derive(Debug)]
struct MockArchive {
    info: ArchiveInfo,
    root: Node,
    password: Option<&'static str>,
    unsafe_paths: Vec<UnsafePath>,
}

/// The mock engine.
#[derive(Debug)]
pub struct MockBackend {
    archives: Mutex<HashMap<String, MockArchive>>,
    unlocked: Mutex<HashSet<PathBuf>>,
    /// Speeds simulated jobs up (screenshots, tests).
    fast: bool,
}

impl MockBackend {
    #[must_use]
    pub fn new() -> Self {
        Self::with_speed(false)
    }

    /// `fast` makes simulated jobs finish almost immediately.
    #[must_use]
    pub fn with_speed(fast: bool) -> Self {
        let mut archives = HashMap::new();
        archives.insert("backup-2026-11.tar.zst".to_owned(), backup_archive());
        archives.insert("photos-2019.7z".to_owned(), photos_archive());
        archives.insert("invoices.zip".to_owned(), invoices_archive());
        Self {
            archives: Mutex::new(archives),
            unlocked: Mutex::new(HashSet::new()),
            fast,
        }
    }

    /// Paths of the demo archives, for the recent list.
    #[must_use]
    pub fn demo_recent() -> Vec<PathBuf> {
        let downloads = dirs::download_dir()
            .or_else(|| dirs::home_dir().map(|h| h.join("Downloads")))
            .unwrap_or_else(|| PathBuf::from("Downloads"));
        let documents = dirs::document_dir()
            .or_else(|| dirs::home_dir().map(|h| h.join("Documents")))
            .unwrap_or_else(|| PathBuf::from("Documents"));
        vec![
            downloads.join("backup-2026-11.tar.zst"),
            downloads.join("photos-2019.7z"),
            documents.join("invoices.zip"),
        ]
    }

    fn key(location: &Location) -> String {
        location
            .archive
            .file_name()
            .map_or_default(|n| n.to_string_lossy().into_owned())
    }

    /// Runs `f` on the directory node at `dir` inside the innermost archive.
    fn with_dir<T>(
        &self,
        location: &Location,
        dir: &str,
        f: impl FnOnce(&mut Node) -> Result<T>,
    ) -> Result<T> {
        let key = Self::key(location);
        let mut archives = self.archives.lock().expect("mock lock");
        if !archives.contains_key(&key) {
            archives.insert(key.clone(), generic_archive(&location.archive));
        }
        let archive = archives.get_mut(&key).expect("just inserted");
        if archive.password.is_some()
            && !self
                .unlocked
                .lock()
                .expect("mock lock")
                .contains(&location.archive)
        {
            return Err(BackendError::PasswordRequired { wrong: false });
        }
        let mut node = &mut archive.root;
        for nested in &location.nested {
            node = walk(node, nested)?;
            if node.entry.kind != EntryKind::Archive {
                return Err(BackendError::Failed(format!("{nested} is not an archive")));
            }
        }
        if !dir.is_empty() {
            node = walk(node, dir)?;
        }
        f(node)
    }

    fn pace(
        &self,
        ctx: &JobContext,
        total: u64,
        steps: u32,
        step: Duration,
        label: impl Fn(u32) -> String,
    ) -> Result<()> {
        let steps = if self.fast { 1 } else { steps };
        for i in 1..=steps {
            ctx.check()?;
            if !self.fast {
                thread::sleep(step);
            }
            ctx.report(&Progress {
                done: total * u64::from(i) / u64::from(steps),
                total,
                item: label(i),
                written: 0,
            });
        }
        Ok(())
    }
}

impl Default for MockBackend {
    fn default() -> Self {
        Self::new()
    }
}

fn walk<'a>(mut node: &'a mut Node, path: &str) -> Result<&'a mut Node> {
    for part in path.split('/').filter(|p| !p.is_empty()) {
        node = node
            .children
            .iter_mut()
            .find(|c| c.entry.name == part)
            .ok_or_else(|| BackendError::NotFound(path.to_owned()))?;
    }
    Ok(node)
}

fn total_size(node: &Node) -> u64 {
    node.entry.size
}

impl Backend for MockBackend {
    fn open(&self, location: &Location, password: Option<&str>) -> Result<ArchiveInfo> {
        let key = Self::key(location);
        {
            let mut archives = self.archives.lock().expect("mock lock");
            let archive = archives
                .entry(key)
                .or_insert_with(|| generic_archive(&location.archive));
            if let Some(expected) = archive.password {
                let mut unlocked = self.unlocked.lock().expect("mock lock");
                if !unlocked.contains(&location.archive) {
                    match password {
                        Some(p) if p == expected => {
                            unlocked.insert(location.archive.clone());
                        }
                        Some(_) => return Err(BackendError::PasswordRequired { wrong: true }),
                        None => return Err(BackendError::PasswordRequired { wrong: false }),
                    }
                }
            }
            if location.nested.is_empty() {
                let mut info = archive.info.clone();
                // Built before the UI language is known: say it in the current one.
                if info.read_only.is_some() {
                    info.read_only = Some(crate::t!("The demo archive is read-only"));
                }
                return Ok(info);
            }
        }
        self.with_dir(location, "", |node| {
            Ok(ArchiveInfo {
                format: node.entry.format.clone().unwrap_or_default(),
                entries: count(node),
                size: node.children.iter().map(total_size).sum(),
                packed: node.entry.packed.unwrap_or(node.entry.size),
                editable: false,
                read_only: Some(crate::t!("The demo archive is read-only")),
                has_checksums: true,
                ..ArchiveInfo::default()
            })
        })
    }

    fn list(&self, location: &Location, dir: &str) -> Result<Vec<Entry>> {
        self.with_dir(location, dir, |node| {
            let mut out: Vec<Entry> = node.children.iter().map(|c| c.entry.clone()).collect();
            out.extend((1..=node.generated).map(photo));
            Ok(out)
        })
    }

    fn read_head(&self, location: &Location, path: &str, max: usize) -> Result<Vec<u8>> {
        let (dir, name) = path.rsplit_once('/').unwrap_or(("", path));
        if name.starts_with("IMG_") {
            return Ok(JPEG_HEAD[..JPEG_HEAD.len().min(max)].to_vec());
        }
        self.with_dir(location, dir, |node| {
            let child = node
                .children
                .iter()
                .find(|c| c.entry.name == name)
                .ok_or_else(|| BackendError::NotFound(path.to_owned()))?;
            let bytes = child
                .content
                .clone()
                .unwrap_or_else(|| filler(&child.entry.name, max));
            Ok(bytes[..bytes.len().min(max)].to_vec())
        })
    }

    fn unsafe_paths(&self, location: &Location) -> Result<Vec<UnsafePath>> {
        if !location.nested.is_empty() {
            return Ok(Vec::new());
        }
        let archives = self.archives.lock().expect("mock lock");
        Ok(archives
            .get(&Self::key(location))
            .map_or_default(|a| a.unsafe_paths.clone()))
    }

    fn extract(&self, request: &ExtractRequest, job: &JobContext) -> Result<ExtractSummary> {
        let (files, bytes) = self.with_dir(&request.location, "", |root| {
            if request.paths.is_empty() {
                return Ok((
                    count(root),
                    root.children.iter().map(total_size).sum::<u64>(),
                ));
            }
            let mut files = 0;
            let mut bytes = 0;
            for path in &request.paths {
                if let Ok(node) = walk(root, path) {
                    files += count(node).max(1);
                    bytes += node.entry.size;
                }
            }
            Ok((files, bytes))
        })?;
        self.pace(job, bytes.max(1), 80, Duration::from_millis(50), |i| {
            format!("file {i}")
        })?;
        let skipped = if request.paths.is_empty() {
            self.unsafe_paths(&request.location)?.len() as u64
        } else {
            0
        };
        Ok(ExtractSummary {
            files,
            bytes,
            skipped_unsafe: skipped,
        })
    }

    fn test(&self, location: &Location, job: &JobContext) -> Result<TestReport> {
        let (files, bytes) = self.with_dir(location, "", |root| {
            Ok((
                count(root),
                root.children.iter().map(total_size).sum::<u64>(),
            ))
        })?;
        self.pace(job, bytes.max(1), 40, Duration::from_millis(50), |i| {
            format!("entry {i}")
        })?;
        Ok(TestReport {
            checked: files,
            failed: Vec::new(),
        })
    }

    fn summarize(&self, inputs: &[PathBuf]) -> Result<InputSummary> {
        if inputs.is_empty() {
            return Err(BackendError::Failed(crate::t!("Nothing to compress")));
        }
        Ok(InputSummary {
            files: 21_612,
            bytes: 641 * MB,
        })
    }

    fn advise(&self, _inputs: &[PathBuf], job: &JobContext) -> Result<Advice> {
        self.pace(job, 100, 12, Duration::from_millis(50), |_| {
            "sampling".into()
        })?;
        let f = |format: &str,
                 detail: &str,
                 mb: u64,
                 secs: f64,
                 opens: &str,
                 pw: bool,
                 levels: (i32, i32),
                 level: i32| {
            FormatAdvice {
                format: format.into(),
                detail: detail.into(),
                predicted_size: mb * MB,
                predicted_secs: secs,
                opens_with: opens.into(),
                supports_password: pw,
                levels,
                level,
            }
        };
        Ok(Advice {
            inputs: InputSummary {
                files: 21_612,
                bytes: 641 * MB,
            },
            sample_percent: 4.0,
            formats: vec![
                f(
                    "tar.zst",
                    "zstd 3",
                    211,
                    0.41,
                    "baler, zstd, tar",
                    false,
                    (1, 22),
                    3,
                ),
                f("tar.lz4", "lz4", 311, 0.28, "baler, lz4", false, (1, 12), 1),
                f("zip", "deflate", 214, 0.96, "everything", true, (0, 9), 6),
                f(
                    "tar.gz",
                    "gzip 6",
                    207,
                    1.1,
                    "almost everything",
                    false,
                    (1, 9),
                    6,
                ),
                f("tar.bz2", "bzip2", 161, 5.4, "most tools", false, (1, 9), 9),
                f("tar.xz", "xz 6", 172, 49.0, "most tools", false, (0, 9), 6),
                f("7z", "LZMA2", 171, 52.0, "baler, 7-Zip", true, (0, 9), 5),
            ],
            balanced: 0,
            anywhere: 2,
        })
    }

    fn create(&self, request: &CreateRequest, job: &JobContext) -> Result<()> {
        if request.inputs.is_empty() {
            return Err(BackendError::Failed(crate::t!("Nothing to compress")));
        }
        self.pace(job, 641 * MB, 60, Duration::from_millis(50), |i| {
            format!("file {i}")
        })
    }

    fn add(
        &self,
        location: &Location,
        dir: &str,
        files: &[PathBuf],
        job: &JobContext,
    ) -> Result<()> {
        self.pace(
            job,
            files.len() as u64 * 100 * KB,
            10,
            Duration::from_millis(40),
            |_| String::new(),
        )?;
        self.with_dir(location, dir, |node| {
            for path in files {
                let name = path
                    .file_name()
                    .map_or_default(|n| n.to_string_lossy().into_owned());
                let size = std::fs::metadata(path).map_or(100 * KB, |m| m.len());
                node.children.retain(|c| c.entry.name != name);
                node.children
                    .push(file(&name, size, size * 2 / 3, now(), None));
            }
            Ok(())
        })
    }

    fn delete(&self, location: &Location, paths: &[String], job: &JobContext) -> Result<()> {
        self.pace(
            job,
            paths.len() as u64,
            6,
            Duration::from_millis(40),
            |_| String::new(),
        )?;
        for path in paths {
            let (dir, name) = path.rsplit_once('/').unwrap_or(("", path));
            self.with_dir(location, dir, |node| {
                if node.generated > 0 {
                    return Err(BackendError::Unsupported(crate::t!(
                        "editing the generated photos folder"
                    )));
                }
                node.children.retain(|c| c.entry.name != name);
                Ok(())
            })?;
        }
        Ok(())
    }

    fn rename(&self, location: &Location, path: &str, new_name: &str) -> Result<()> {
        if new_name.is_empty() || new_name.contains('/') {
            return Err(BackendError::Failed(crate::t!(
                "Names can't be empty or contain /"
            )));
        }
        let (dir, name) = path.rsplit_once('/').unwrap_or(("", path));
        self.with_dir(location, dir, |node| {
            if node.children.iter().any(|c| c.entry.name == new_name) {
                return Err(BackendError::Failed(format!("{new_name} already exists")));
            }
            let child = node
                .children
                .iter_mut()
                .find(|c| c.entry.name == name)
                .ok_or_else(|| BackendError::NotFound(path.to_owned()))?;
            new_name.clone_into(&mut child.entry.name);
            Ok(())
        })
    }

    fn search(&self, location: &Location, query: &str, limit: usize) -> Result<Vec<Entry>> {
        let Some(filter) = baler_engine::NameFilter::new(query) else {
            return Ok(Vec::new());
        };
        self.with_dir(location, "", |root| {
            let mut out = Vec::new();
            find(root, "", &filter, limit, &mut out);
            Ok(out)
        })
    }

    fn sfx_stub(&self) -> std::result::Result<PathBuf, String> {
        Ok(PathBuf::from("baler-sfx"))
    }

    /// The demo set has one damaged volume, which a repair restores.
    fn verify_recovery(&self, par2: &Path, job: &JobContext) -> Result<RecoveryCheck> {
        self.pace(job, 64 * MB, 20, Duration::from_millis(40), |_| {
            String::new()
        })?;
        let name = par2
            .file_stem()
            .map_or_default(|n| n.to_string_lossy().into_owned());
        Ok(RecoveryCheck {
            files: 1,
            damaged: vec![name],
            repairable: true,
            ..RecoveryCheck::default()
        })
    }

    fn repair_recovery(&self, par2: &Path, job: &JobContext) -> Result<RecoveryCheck> {
        let mut check = self.verify_recovery(par2, job)?;
        check.repaired = std::mem::take(&mut check.damaged);
        Ok(check)
    }

    fn set_name_charset(&self, archive: &Path, charset: Option<&str>) {
        let key = Self::key(&Location::new(archive));
        if let Some(a) = self.archives.lock().expect("mock lock").get_mut(&key) {
            a.info.name_charset = Some(charset.unwrap_or("CP437").to_owned());
        }
    }

    fn set_comment(
        &self,
        location: &Location,
        comment: Option<String>,
        job: &JobContext,
    ) -> Result<()> {
        job.check()?;
        let key = Self::key(location);
        let mut archives = self.archives.lock().expect("mock lock");
        match archives.get_mut(&key) {
            Some(a) if a.info.comment_editable && location.nested.is_empty() => {
                a.info.comment = comment.filter(|c| !c.trim().is_empty());
                Ok(())
            }
            _ => Err(BackendError::Unsupported(crate::t!(
                "Only zip archives keep a comment baler can change"
            ))),
        }
    }
}

/// Search results below `node` (whose path is `dir`), generated photos included.
fn find(
    node: &Node,
    dir: &str,
    filter: &baler_engine::NameFilter,
    limit: usize,
    out: &mut Vec<Entry>,
) {
    let join = |name: &str| {
        if dir.is_empty() {
            name.to_owned()
        } else {
            format!("{dir}/{name}")
        }
    };
    for child in &node.children {
        if out.len() >= limit {
            return;
        }
        let path = join(&child.entry.name);
        if filter.matches_path(&path) {
            out.push(Entry {
                path: Some(path.clone()),
                ..child.entry.clone()
            });
        }
        if child.entry.kind == EntryKind::Dir {
            find(child, &path, filter, limit, out);
        }
    }
    for i in 1..=node.generated {
        if out.len() >= limit {
            return;
        }
        let name = format!("IMG_{i:06}.jpg");
        if filter.matches(&name) {
            out.push(Entry {
                path: Some(join(&name)),
                ..photo(i)
            });
        }
    }
}

// ---- Demo data ----

fn now() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| i64::try_from(d.as_secs()).unwrap_or(i64::MAX))
}

/// Seconds since the epoch for a UTC date and time.
fn date(y: i64, m: i64, d: i64, hh: i64, mm: i64) -> i64 {
    // Days from civil, after Howard Hinnant.
    let y = if m <= 2 { y - 1 } else { y };
    let era = y.div_euclid(400);
    let yoe = y - era * 400;
    let mp = (m + 9) % 12;
    let doy = (153 * mp + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let days = era * 146_097 + doe - 719_468;
    days * 86_400 + hh * 3600 + mm * 60
}

fn crc_of(name: &str) -> u32 {
    name.bytes().fold(0x811C_9DC5_u32, |h, b| {
        (h ^ u32::from(b)).wrapping_mul(0x0100_0193)
    })
}

fn filler(name: &str, max: usize) -> Vec<u8> {
    let mut seed = crc_of(name);
    (0..max.min(256))
        .map(|_| {
            seed ^= seed << 13;
            seed ^= seed >> 17;
            seed ^= seed << 5;
            seed as u8
        })
        .collect()
}

fn base_entry(name: &str, kind: EntryKind, size: u64, modified: i64) -> Entry {
    Entry {
        name: name.to_owned(),
        kind,
        format: None,
        size,
        packed: None,
        method: None,
        modified: Some(modified),
        mode: Some(if kind == EntryKind::Dir { 0o755 } else { 0o644 }),
        crc32: None,
        encrypted: false,
        children: None,
        comment: None,
        path: None,
    }
}

fn file(name: &str, size: u64, packed: u64, modified: i64, content: Option<&str>) -> Node {
    let mut entry = base_entry(name, EntryKind::File, size, modified);
    entry.packed = Some(packed);
    entry.method = Some(if packed >= size { "stored" } else { "deflate" }.to_owned());
    entry.crc32 = Some(if name == "manifest.json" {
        0x3a9f_21c0
    } else {
        crc_of(name)
    });
    Node {
        entry,
        children: Vec::new(),
        content: content.map(|c| c.as_bytes().to_vec()),
        generated: 0,
    }
}

/// A file with binary content.
fn binary(name: &str, content: Vec<u8>, modified: i64) -> Node {
    let size = content.len() as u64;
    let mut node = file(name, size, size, modified, None);
    node.content = Some(content);
    node
}

/// A 256×256 PNG made on the fly for the image preview: a sky, a sun and a hill.
fn icon_png() -> Vec<u8> {
    const SIDE: u32 = 256;
    let mut pixels = Vec::with_capacity((SIDE * SIDE * 3) as usize);
    for y in 0..SIDE {
        for x in 0..SIDE {
            let (fx, fy) = (x as f32 / SIDE as f32, y as f32 / SIDE as f32);
            let sun = (fx - 0.7).powi(2) + (fy - 0.3).powi(2) < 0.012;
            let hill = fy > 0.72 - 0.12 * (fx * 4.0).sin();
            let rgb = if sun {
                [255, 236, 170]
            } else if hill {
                [(70.0 + 30.0 * fx) as u8, (140.0 - 40.0 * fy) as u8, 96]
            } else {
                [
                    (120.0 + 70.0 * fy) as u8,
                    (170.0 + 50.0 * fy) as u8,
                    (240.0 - 10.0 * fy) as u8,
                ]
            };
            pixels.extend_from_slice(&rgb);
        }
    }
    let mut out = Vec::new();
    let mut encoder = png::Encoder::new(&mut out, SIDE, SIDE);
    encoder.set_color(png::ColorType::Rgb);
    encoder.set_depth(png::BitDepth::Eight);
    if let Ok(mut writer) = encoder.write_header() {
        let _ = writer.write_image_data(&pixels);
    }
    out
}

fn dir(name: &str, modified: i64, children: Vec<Node>) -> Node {
    let mut node = Node {
        entry: base_entry(name, EntryKind::Dir, 0, modified),
        children,
        content: None,
        generated: 0,
    };
    finish(&mut node);
    node
}

fn arc(name: &str, format: &str, packed: u64, modified: i64, children: Vec<Node>) -> Node {
    let mut node = Node {
        entry: base_entry(name, EntryKind::Archive, 0, modified),
        children,
        content: None,
        generated: 0,
    };
    finish(&mut node);
    node.entry.format = Some(format.to_owned());
    node.entry.packed = Some(packed);
    node.entry.method = Some("stored".to_owned());
    node.entry.crc32 = Some(crc_of(name));
    node
}

/// Fills in a folder's size and child count from its children.
fn finish(node: &mut Node) {
    let generated_size = u64::from(node.generated) * 3 * MB;
    node.entry.size = node.children.iter().map(|c| c.entry.size).sum::<u64>() + generated_size;
    if node.entry.kind == EntryKind::Dir {
        node.entry.children = Some(node.children.len() as u64 + u64::from(node.generated));
    }
}

fn count(node: &Node) -> u64 {
    node.children
        .iter()
        .map(|c| {
            if c.children.is_empty() {
                1
            } else {
                1 + count(c)
            }
        })
        .sum::<u64>()
        + u64::from(node.generated)
}

fn photo(i: u32) -> Entry {
    let size = 2 * MB + u64::from(i.wrapping_mul(7919) % 1500) * KB;
    let mut entry = base_entry(
        &format!("IMG_{i:06}.jpg"),
        EntryKind::File,
        size,
        date(2019, 7, 1, 9, 0) + i64::from(i) * 613,
    );
    entry.packed = Some(size - size / 50);
    entry.method = Some("zstd".to_owned());
    entry.crc32 = Some(crc_of(&entry.name));
    entry
}

fn numbered(prefix: &str, ext: &str, n: u32, size: u64, modified: i64) -> Vec<Node> {
    (1..=n)
        .map(|i| {
            file(
                &format!("{prefix}{i:02}.{ext}"),
                size + u64::from(i) * 97,
                size / 3,
                modified,
                None,
            )
        })
        .collect()
}

#[allow(clippy::too_many_lines)] // demo data
fn backup_archive() -> MockArchive {
    let today = now() - 3 * 3600;
    let nov3 = date(2026, 11, 3, 14, 22);
    let assets = dir(
        "assets",
        today,
        vec![
            dir("css", today, numbered("style-", "css", 14, 18 * KB, today)),
            dir("img", today, numbered("photo-", "webp", 86, 42 * KB, today)),
            arc(
                "fonts.7z",
                "7z",
                2100 * KB,
                date(2026, 10, 28, 10, 5),
                vec![
                    file(
                        "Inter-Regular.woff2",
                        690 * KB,
                        690 * KB,
                        date(2026, 10, 28, 10, 0),
                        None,
                    ),
                    file(
                        "Inter-Bold.woff2",
                        702 * KB,
                        702 * KB,
                        date(2026, 10, 28, 10, 0),
                        None,
                    ),
                    file(
                        "JetBrainsMono.woff2",
                        740 * KB,
                        740 * KB,
                        date(2026, 10, 28, 10, 0),
                        None,
                    ),
                    file(
                        "OFL.txt",
                        4 * KB,
                        2 * KB,
                        date(2026, 10, 28, 10, 0),
                        Some(
                            "Copyright 2020 The Project Authors\n\nThis Font Software is licensed under the SIL Open Font License, Version 1.1.\n",
                        ),
                    ),
                ],
            ),
            file("app.js", 384 * KB, 96 * KB, nov3, Some(APP_JS)),
            file("app.js.map", 1229 * KB, 310 * KB, nov3, None),
            file("manifest.json", 2150, 820, nov3, Some(MANIFEST)),
            binary("icon-512.png", icon_png(), nov3),
            file(
                "logo.svg",
                12_700,
                3_990,
                date(2026, 9, 9, 11, 40),
                Some(LOGO_SVG),
            ),
            file(
                "robots.txt",
                68,
                68,
                date(2026, 6, 2, 8, 0),
                Some("User-agent: *\nAllow: /\nSitemap: https://example.org/sitemap.xml\n"),
            ),
            file(
                "service-worker.js",
                41 * KB,
                11 * KB,
                nov3,
                Some(
                    "self.addEventListener('install', (event) => {\n  event.waitUntil(caches.open('v1'));\n});\n",
                ),
            ),
        ],
    );
    let site = arc(
        "site.zip",
        "zip",
        2600 * KB,
        nov3,
        vec![
            assets,
            dir(
                "templates",
                nov3,
                numbered("page-", "html", 6, 9 * KB, nov3),
            ),
            file(
                "index.html",
                14 * KB,
                4 * KB,
                nov3,
                Some(
                    "<!doctype html>\n<html lang=\"en\">\n<head>\n  <meta charset=\"utf-8\">\n  <title>Site</title>\n</head>\n</html>\n",
                ),
            ),
        ],
    );
    let mut photos = dir("photos", date(2026, 11, 1, 9, 0), Vec::new());
    photos.generated = PHOTO_COUNT;
    finish(&mut photos);
    let root = dir(
        "",
        nov3,
        vec![
            dir(
                "db",
                nov3,
                vec![
                    file(
                        "schema.sql",
                        18 * KB,
                        4 * KB,
                        nov3,
                        Some(
                            "CREATE TABLE users (\n  id INTEGER PRIMARY KEY,\n  email TEXT NOT NULL UNIQUE\n);\n",
                        ),
                    ),
                    file("seed.sql", 220 * KB, 41 * KB, nov3, None),
                ],
            ),
            site,
            photos,
            arc(
                "db-dump.sql.gz",
                "gzip",
                38 * MB,
                nov3,
                vec![file(
                    "db-dump.sql",
                    212 * MB,
                    38 * MB,
                    nov3,
                    Some(
                        "-- dump\nBEGIN;\nINSERT INTO users VALUES (1, 'a@example.org');\nCOMMIT;\n",
                    ),
                )],
            ),
            file(
                "README.md",
                3 * KB,
                KB,
                nov3,
                Some("# Backup, November 2026\n\nSite, database and photos.\n"),
            ),
        ],
    );
    let total = root.entry.size;
    MockArchive {
        info: ArchiveInfo {
            format: "zstd".into(),
            entries: count(&root),
            size: total,
            packed: total / 3,
            editable: true,
            read_only: None,
            has_checksums: true,
            ..ArchiveInfo::default()
        },
        root,
        password: None,
        unsafe_paths: vec![
            UnsafePath {
                path: "../../.bashrc".into(),
                reason: "Leaves the destination folder".into(),
            },
            UnsafePath {
                path: "/etc/cron.d/backup".into(),
                reason: "Absolute path".into(),
            },
        ],
    }
}

fn photos_archive() -> MockArchive {
    let when = date(2019, 8, 14, 18, 30);
    let mut root = dir(
        "",
        when,
        (1..=40_u32)
            .map(|i| {
                let mut n = file(
                    &format!("IMG_{i:06}.jpg"),
                    3 * MB + u64::from(i) * KB,
                    3 * MB,
                    when,
                    None,
                );
                n.entry.encrypted = true;
                n.content = Some(JPEG_HEAD.to_vec());
                n
            })
            .collect(),
    );
    finish(&mut root);
    let size = root.entry.size;
    MockArchive {
        info: ArchiveInfo {
            format: "7z".into(),
            entries: 40,
            size,
            packed: size,
            editable: false,
            read_only: Some(crate::t!("The demo archive is read-only")),
            has_checksums: true,
            ..ArchiveInfo::default()
        },
        root,
        password: Some("baler"),
        unsafe_paths: Vec::new(),
    }
}

fn invoices_archive() -> MockArchive {
    let when = date(2026, 10, 31, 16, 0);
    let mut files = numbered("invoice-2026-", "pdf", 10, 180 * KB, when);
    files[2].entry.comment = Some("Paid on 12 November.".into());
    let root = dir("", when, files);
    let size = root.entry.size;
    MockArchive {
        info: ArchiveInfo {
            format: "zip".into(),
            entries: 10,
            size,
            packed: size * 9 / 10,
            editable: true,
            read_only: None,
            has_checksums: true,
            comment: Some("Invoices for October 2026, exported from the accounting system.".into()),
            comment_editable: true,
            name_charset: Some("CP437".into()),
            mac_metadata: 0,
        },
        root,
        password: None,
        unsafe_paths: Vec::new(),
    }
}

/// Any other file opens as a small placeholder archive.
fn generic_archive(path: &Path) -> MockArchive {
    let when = now();
    let note = format!(
        "The mock backend doesn't read real archives.\n\nThis would be the contents of\n{}\n",
        path.display()
    );
    let root = dir(
        "",
        when,
        vec![file(
            "about-the-mock.txt",
            note.len() as u64,
            note.len() as u64,
            when,
            Some(&note),
        )],
    );
    let size = root.entry.size;
    let ext = path
        .extension()
        .map_or_default(|e| e.to_string_lossy().into_owned());
    MockArchive {
        info: ArchiveInfo {
            format: ext,
            entries: 1,
            size,
            packed: size,
            editable: true,
            read_only: None,
            has_checksums: false,
            ..ArchiveInfo::default()
        },
        root,
        password: None,
        unsafe_paths: Vec::new(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lists_nested_archives() {
        let b = MockBackend::with_speed(true);
        let loc = Location::new("/x/backup-2026-11.tar.zst");
        let root = b.list(&loc, "").unwrap();
        assert!(
            root.iter()
                .any(|e| e.name == "site.zip" && e.kind == EntryKind::Archive)
        );
        let assets = b.list(&loc.join("site.zip"), "assets").unwrap();
        assert!(assets.iter().any(|e| e.name == "manifest.json"));
        let fonts = b
            .list(&loc.join("site.zip").join("assets/fonts.7z"), "")
            .unwrap();
        assert_eq!(fonts.len(), 4);
    }

    #[test]
    fn big_folder_and_password() {
        let b = MockBackend::with_speed(true);
        let loc = Location::new("backup-2026-11.tar.zst");
        assert_eq!(b.list(&loc, "photos").unwrap().len(), PHOTO_COUNT as usize);
        let locked = Location::new("photos-2019.7z");
        assert_eq!(
            b.open(&locked, None).unwrap_err(),
            BackendError::PasswordRequired { wrong: false }
        );
        assert!(b.open(&locked, Some("baler")).is_ok());
        assert_eq!(b.list(&locked, "").unwrap().len(), 40);
    }

    #[test]
    fn dates_round_trip() {
        assert_eq!(date(1970, 1, 1, 0, 0), 0);
        assert_eq!(date(2026, 11, 3, 14, 22), 1_793_715_720);
    }
}
