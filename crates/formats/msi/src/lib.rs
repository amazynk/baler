//! Compound File Binary (OLE2) containers and the Windows Installer packages built on them.
//!
//! An `.msi` is listed as the tree it installs: the `Directory`, `Component` and `File`
//! tables give each file's path (long names, `.` folded into the parent, the standard
//! folders under `TARGETDIR` such as `ProgramFilesFolder` by their property names), the
//! `Media` table its cabinet. Files in embedded cabinets (`#name` streams) are decoded with
//! `baler-format-cab`, one run per cabinet folder. External cabinets (a `Cabinet` without
//! `#`) are looked up beside the package when it was opened from a file ([`open_at`]),
//! names compared ignoring ASCII case; inside another archive, or when the cabinet is not
//! there, their files are listed but not extracted, and say why. Files stored loose next
//! to the package are listed only. The package's other streams
//! (`Binary.*`, `Icon.*`, the cabinets themselves, `[5]SummaryInformation`) are listed under
//! `[streams]`; the table streams are not.
//!
//! Any other compound file (`.doc`, `.xls`, `.msg`, `.msp`, `.mst`, `Thumbs.db`) is listed
//! as it is stored: storages as directories, streams as files, with names shown as 7-Zip
//! shows them (`[5]SummaryInformation`, MSI-packed names unpacked, `!` for table streams).

mod cfb;
mod db;

use std::{
    borrow::Cow,
    collections::{BTreeSet, HashMap},
    fs::File,
    io::{self, Read},
    ops::Range,
    path::{Path, PathBuf},
    sync::OnceLock,
    time::SystemTime,
};

use baler_core::{
    EntryKind, Error, IndexedArchive, Result,
    io::{Blob, BlobReader},
};
use baler_format_cab::Cab;
use baler_format_legacy::{
    Checked, Container, IndexVisitor, Member, MemberIndex, Sum, index::visit_one, time,
};
pub use cfb::MAGIC;

use crate::{
    cfb::{Cfb, TYPE_STORAGE, TYPE_STREAM},
    db::{Db, TABLE_PREFIX, Table, display_name},
};

const NAME: &str = "msi";
const STREAMS_DIR: &str = "[streams]";
/// Embedded cabinets are buffered in memory up to this size, beyond it in a temp file.
const SPILL: usize = 64 << 20;
/// How much of an embedded cabinet is read up front to list its files.
const MAX_PEEK: u64 = 4 << 20;
const MAX_PEEK_TOTAL: u64 = 64 << 20;
const MAX_DIR_DEPTH: usize = 256;

/// Windows Installer's system folder properties.
const STANDARD_FOLDERS: &[&str] = &[
    "AdminToolsFolder",
    "AppDataFolder",
    "CommonAppDataFolder",
    "CommonFiles64Folder",
    "CommonFiles6432Folder",
    "CommonFilesFolder",
    "DesktopFolder",
    "FavoritesFolder",
    "FontsFolder",
    "LocalAppDataFolder",
    "MyPicturesFolder",
    "NetHoodFolder",
    "PersonalFolder",
    "PrintHoodFolder",
    "ProgramFiles64Folder",
    "ProgramFiles6432Folder",
    "ProgramFilesFolder",
    "ProgramMenuFolder",
    "RecentFolder",
    "SendToFolder",
    "StartMenuFolder",
    "StartupFolder",
    "System16Folder",
    "System64Folder",
    "System6432Folder",
    "SystemFolder",
    "TempFolder",
    "TemplateFolder",
    "WindowsFolder",
    "WindowsVolume",
];

/// Whether the bytes start with the compound file signature (`D0 CF 11 E0 A1 B1 1A E1`),
/// shared by `.msi`, `.msp`, `.doc`, `.xls`, `.msg` and other OLE2 files.
#[must_use]
pub fn sniff(head: &[u8]) -> bool {
    cfb::sniff(head)
}

/// Whether the compound file parses as an installer database with a `File` table.
#[must_use]
pub fn is_msi(src: &BlobReader) -> bool {
    Cfb::open(src).is_ok_and(|cfb| matches!(msi_members(&cfb, src, None), Ok(Some(_))))
}

/// Opens a compound file: an installer package as its installed tree, anything else (or a
/// package whose tables do not parse) as its raw storages and streams.
pub fn open(src: BlobReader) -> Result<Box<dyn IndexedArchive>> {
    open_at(src, None)
}

/// Like [`open`], for a package stored at `path`: external cabinets are looked up beside it.
pub fn open_at(src: BlobReader, path: Option<&Path>) -> Result<Box<dyn IndexedArchive>> {
    let cfb = Cfb::open(&src)?;
    let (members, cabs) = match msi_members(&cfb, &src, path) {
        Ok(Some(found)) => found,
        _ => (raw_members(&cfb, None), Vec::new()),
    };
    Ok(Box::new(MemberIndex::new(
        Compound { cfb, cabs },
        members,
        src,
    )))
}

#[derive(Debug, Clone)]
pub enum Meta {
    Dir,
    /// A raw stream (directory entry index).
    Stream(u32),
    /// A file in an embedded cabinet, by its `File` key, with its place in the cabinet
    /// when the cabinet's file list could be read up front.
    Cab {
        slot: usize,
        key: String,
        folder: Option<u16>,
        start: u64,
    },
    /// A file that cannot be extracted from the package alone.
    Elsewhere(String),
    /// A file in an external cabinet that is not at hand.
    Missing(String),
    /// A file whose data the package claims to hold but does not.
    Broken(String),
}

/// What the cabinet's own headers say about one file.
#[derive(Debug, Clone, Copy)]
struct CabFile {
    folder: u16,
    start: u64,
    mtime: Option<SystemTime>,
}

struct Loaded {
    index: MemberIndex<Cab>,
    src: BlobReader,
    by_key: HashMap<String, usize>,
}

/// Where a cabinet's bytes are.
enum CabSource {
    /// An embedded stream (directory entry index).
    Stream(u32),
    /// An external cabinet file beside the package.
    File(PathBuf),
}

struct CabSlot {
    name: String,
    source: CabSource,
    /// Method per folder, from the headers.
    methods: Vec<Cow<'static, str>>,
    loaded: OnceLock<Loaded>,
}

pub struct Compound {
    cfb: Cfb,
    cabs: Vec<CabSlot>,
}

impl std::fmt::Debug for Compound {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Compound")
            .field("entries", &self.cfb.entries.len())
            .field("cabinets", &self.cabs.len())
            .finish_non_exhaustive()
    }
}

impl Compound {
    fn load(&self, src: &BlobReader, slot: usize) -> Result<&Loaded> {
        let cab = &self.cabs[slot];
        if let Some(loaded) = cab.loaded.get() {
            return Ok(loaded);
        }
        let (blob, index) = match &cab.source {
            CabSource::Stream(entry) => {
                let reader = self.cfb.reader(src, &self.cfb.entries[*entry as usize])?;
                let blob = Blob::spill(reader, SPILL)?;
                let index = baler_format_cab::open(blob.reader())?;
                (blob, index)
            }
            // An external cabinet may be the first of a set; the rest are beside it.
            CabSource::File(path) => {
                let blob = Blob::from_file(File::open(path)?)?;
                let index = baler_format_cab::open_at(blob.reader(), Some(path))?;
                (blob, index)
            }
        };
        let by_key = index
            .members
            .iter()
            .enumerate()
            .map(|(i, m)| (m.name.clone(), i))
            .collect();
        Ok(cab.loaded.get_or_init(|| Loaded {
            index,
            src: blob.reader(),
            by_key,
        }))
    }

    /// The cabinet member holding a file, checked against the `File` table's size.
    fn locate(&self, loaded: &Loaded, slot: usize, key: &str, size: u64) -> Result<usize> {
        let i = *loaded.by_key.get(key).ok_or_else(|| {
            Error::corrupt(
                NAME,
                format!(
                    "file `{key}` is missing from cabinet `{}`",
                    self.cabs[slot].name
                ),
            )
        })?;
        if loaded.index.members[i].size != size {
            return Err(Error::corrupt(
                NAME,
                format!("file `{key}` has a different size in its cabinet"),
            ));
        }
        Ok(i)
    }
}

impl Container for Compound {
    type Meta = Meta;

    fn open<'a>(
        &'a self,
        src: &BlobReader,
        member: &'a Member<Meta>,
    ) -> Result<Box<dyn Read + Send + 'a>> {
        match &member.meta {
            Meta::Dir => Ok(Box::new(io::empty())),
            Meta::Stream(id) => {
                let reader = self.cfb.reader(src, &self.cfb.entries[*id as usize])?;
                Ok(Box::new(Checked::new(reader, member.size, Sum::None, NAME)))
            }
            Meta::Cab { slot, key, .. } => {
                let loaded = self.load(src, *slot)?;
                let i = self.locate(loaded, *slot, key, member.size)?;
                loaded
                    .index
                    .container
                    .open(&loaded.src, &loaded.index.members[i])
            }
            Meta::Elsewhere(why) => Err(Error::Unsupported(why.clone())),
            Meta::Missing(why) => Err(Error::Invalid(why.clone())),
            Meta::Broken(why) => Err(Error::corrupt(NAME, why)),
        }
    }

    fn method(&self, member: &Member<Meta>) -> Option<Cow<'static, str>> {
        match &member.meta {
            Meta::Stream(_) => Some("Stored".into()),
            Meta::Cab {
                slot,
                folder: Some(f),
                ..
            } => self.cabs[*slot].methods.get(usize::from(*f)).cloned(),
            _ => None,
        }
    }

    fn runs(&self, members: &[Member<Meta>]) -> Option<Vec<Range<usize>>> {
        let folder = |m: &Member<Meta>| match &m.meta {
            Meta::Cab {
                slot,
                folder: Some(f),
                ..
            } => Some((*slot, *f)),
            _ => None,
        };
        let mut runs: Vec<Range<usize>> = Vec::new();
        for (i, m) in members.iter().enumerate() {
            match runs.last_mut() {
                Some(r) if folder(m).is_some() && folder(&members[r.start]) == folder(m) => {
                    r.end = i + 1;
                }
                _ => runs.push(i..i + 1),
            }
        }
        Some(runs)
    }

    fn visit_run(
        &self,
        src: &BlobReader,
        members: &[Member<Meta>],
        run: Range<usize>,
        visitor: &mut IndexVisitor<'_>,
    ) -> Result<()> {
        let one = |i: usize, visitor: &mut IndexVisitor<'_>| -> Result<()> {
            match visit_one(self, src, &members[i], &mut |e, r| visitor(i, e, r)) {
                // Unsafe names are skipped inside runs; readers find them through `entry`.
                Err(e) if e.is_unsafe_name() && members[i].entry().is_err() => Ok(()),
                other => other,
            }
        };
        let Meta::Cab { slot, .. } = &members[run.start].meta else {
            return run.into_iter().try_for_each(|i| one(i, visitor));
        };
        let slot = *slot;
        let loaded = self.load(src, slot)?;
        // Map the run onto the cabinet's members; they must come in the cabinet's order.
        let mut by_cab = HashMap::new();
        let mut range: Option<Range<usize>> = None;
        for i in run.clone() {
            let Meta::Cab { key, .. } = &members[i].meta else {
                return run.into_iter().try_for_each(|i| one(i, visitor));
            };
            let c = self.locate(loaded, slot, key, members[i].size)?;
            range = match range {
                None => Some(c..c + 1),
                Some(r) if c >= r.end => Some(r.start..c + 1),
                Some(_) => return run.into_iter().try_for_each(|i| one(i, visitor)),
            };
            by_cab.insert(c, i);
        }
        let Some(range) = range else { return Ok(()) };
        let mut done = vec![false; run.len()];
        loaded.index.container.visit_run(
            &loaded.src,
            &loaded.index.members,
            range,
            &mut |c, _, data| {
                let Some(&i) = by_cab.get(&c) else {
                    return Ok(());
                };
                done[i - run.start] = true;
                match members[i].entry() {
                    Ok(entry) => visitor(i, entry, data),
                    Err(e) if e.is_unsafe_name() => Ok(()),
                    Err(e) => Err(e),
                }
            },
        )?;
        // Anything the cabinet skipped (its own unsafe names) goes on its own.
        for i in run.clone() {
            if !done[i - run.start] {
                one(i, visitor)?;
            }
        }
        Ok(())
    }
}

/// Every reachable storage and stream, optionally under a prefix and without table
/// streams.
fn raw_members(cfb: &Cfb, prefix: Option<&str>) -> Vec<Member<Meta>> {
    let mut members = Vec::new();
    let mut paths: Vec<String> = Vec::with_capacity(cfb.nodes.len());
    if let Some(p) = prefix {
        members.push(Member::new(p.to_owned(), EntryKind::Dir, Meta::Dir));
    }
    for node in &cfb.nodes {
        let e = &cfb.entries[node.entry as usize];
        let base = match node.parent {
            Some(p) => Some(paths[p].as_str()),
            None => prefix,
        };
        let name = display_name(&e.name);
        let path = match base {
            Some(b) => format!("{b}/{name}"),
            None => name,
        };
        paths.push(path.clone());
        if prefix.is_some() && e.name.first() == Some(&TABLE_PREFIX) {
            continue;
        }
        match e.kind {
            TYPE_STORAGE => {
                let mut m = Member::new(path, EntryKind::Dir, Meta::Dir);
                m.mtime = e.mtime;
                members.push(m);
            }
            TYPE_STREAM => {
                let mut m = Member::new(path, EntryKind::File, Meta::Stream(node.entry));
                m.size = e.size;
                m.packed = e.size;
                m.mtime = e.mtime;
                members.push(m);
            }
            _ => {}
        }
    }
    members
}

/// `true` for the root CLSIDs of patches (`.msp`) and transforms (`.mst`), whose tables
/// are not a package's.
fn patch_or_transform(clsid: &[u8; 16]) -> bool {
    const TAIL: [u8; 12] = [0, 0, 0, 0, 0xc0, 0, 0, 0, 0, 0, 0, 0x46];
    matches!(clsid[0], 0x82 | 0x86) && clsid[1..4] == [0x10, 0x0c, 0] && clsid[4..] == TAIL
}

fn columns<const N: usize>(table: &Table, which: &str, names: [&str; N]) -> Result<[usize; N]> {
    let mut out = [0; N];
    for (o, name) in out.iter_mut().zip(names) {
        *o = table
            .col(name)
            .ok_or_else(|| Error::corrupt(NAME, format!("{which} table lacks {name}")))?;
    }
    Ok(out)
}

/// The long half of a `short|long` name.
fn long_name(name: &str) -> &str {
    name.split_once('|').map_or(name, |(_, long)| long)
}

struct Dirs<'t> {
    rows: HashMap<&'t str, (Option<&'t str>, &'t str)>,
    paths: HashMap<&'t str, String>,
}

impl<'t> Dirs<'t> {
    /// A directory's install path (empty for the root).
    fn path(&mut self, key: &'t str, depth: usize) -> String {
        if let Some(p) = self.paths.get(key) {
            return p.clone();
        }
        let path = match self.rows.get(key).copied() {
            // Standard folders are resolved by the installer; show their property names.
            Some((Some(_), _)) if STANDARD_FOLDERS.contains(&key) => key.to_owned(),
            Some((Some(parent), default)) if parent != key && depth < MAX_DIR_DEPTH => {
                let base = self.path(parent, depth + 1);
                let target = default.split_once(':').map_or(default, |(t, _)| t);
                match long_name(target) {
                    // Any other folder the installer resolves itself.
                    "." | "" if base.is_empty() => key.to_owned(),
                    "." | "" => base,
                    name if base.is_empty() => name.to_owned(),
                    name => format!("{base}/{name}"),
                }
            }
            _ => String::new(),
        };
        self.paths.insert(key, path.clone());
        path
    }
}

/// The cabinet's file list from its headers, read from the start of its stream.
fn peek_cab(cfb: &Cfb, src: &BlobReader, entry: u32, budget: &mut u64) -> Option<CabList> {
    peek_cab_from(cfb.reader(src, &cfb.entries[entry as usize]).ok()?, budget)
}

/// An external cabinet: the first file of that name beside the package, ignoring ASCII
/// case (cabinet names are often stored in upper case). Only a plain file name is
/// accepted.
fn external_cab(dir: &Path, name: &str) -> Option<PathBuf> {
    if name.is_empty() || name == "." || name == ".." || name.contains(['/', '\\']) {
        return None;
    }
    let is_file = |p: &Path| std::fs::metadata(p).is_ok_and(|m| m.is_file());
    let exact = dir.join(name);
    if is_file(&exact) {
        return Some(exact);
    }
    std::fs::read_dir(dir)
        .ok()?
        .filter_map(std::result::Result::ok)
        .map(|e| e.path())
        .find(|p| {
            p.file_name()
                .and_then(|n| n.to_str())
                .is_some_and(|n| n.eq_ignore_ascii_case(name))
                && is_file(p)
        })
}

fn peek_cab_from(mut reader: impl Read, budget: &mut u64) -> Option<CabList> {
    let mut head = Vec::new();
    (&mut reader).take(36).read_to_end(&mut head).ok()?;
    if head.len() < 36 || &head[..4] != b"MSCF" {
        return None;
    }
    // The headers end within the file list; names are at most 256 bytes.
    let files_at = u64::from(u32::from_le_bytes([head[16], head[17], head[18], head[19]]));
    let files = u64::from(u16::from_le_bytes([head[28], head[29]]));
    let need = (files_at + files * (16 + 257)).min(MAX_PEEK).min(*budget);
    *budget -= need;
    reader
        .take(need.saturating_sub(36))
        .read_to_end(&mut head)
        .ok()?;
    let u16_at = |at: usize| {
        head.get(at..at + 2)
            .map(|b| u16::from_le_bytes([b[0], b[1]]))
    };
    let u32_at = |at: usize| {
        head.get(at..at + 4)
            .map(|b| u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
    };
    let cstring = |at: &mut usize| -> Option<String> {
        let rest = head.get(*at..)?;
        let len = rest.iter().take(256).position(|&b| b == 0)?;
        *at += len + 1;
        Some(String::from_utf8_lossy(&rest[..len]).into_owned())
    };
    let files_at = u32_at(16)? as usize;
    let (folders, files, flags) = (u16_at(26)?, u16_at(28)?, u16_at(30)?);
    let mut at = 36;
    let mut folder_reserve = 0;
    if flags & 4 != 0 {
        folder_reserve = usize::from(*head.get(at + 2)?);
        at += 4 + usize::from(u16_at(at)?);
    }
    for _ in 0..(usize::from(flags & 1 != 0) + usize::from(flags & 2 != 0)) * 2 {
        cstring(&mut at)?;
    }
    let mut methods = Vec::with_capacity(usize::from(folders));
    for _ in 0..folders {
        let t = u16_at(at + 6)?;
        methods.push(match t & 0xf {
            0 => "Stored".into(),
            1 => "MSZIP".into(),
            2 => "Quantum".into(),
            3 => format!("LZX:{}", (t >> 8) & 0x1f).into(),
            _ => format!("Method {t}").into(),
        });
        at += 8 + folder_reserve;
    }
    let mut list = HashMap::with_capacity(usize::from(files));
    at = files_at;
    for _ in 0..files {
        let (start, folder) = (u32_at(at + 4)?, u16_at(at + 8)?);
        let (date, time) = (u16_at(at + 10)?, u16_at(at + 12)?);
        at += 16;
        let name = cstring(&mut at)?;
        list.insert(
            name,
            CabFile {
                folder,
                start: u64::from(start),
                mtime: time::dos_parts(date, time),
            },
        );
    }
    Some((methods, list))
}

type Parsed = (Vec<Member<Meta>>, Vec<CabSlot>);
/// Cabinet slot, folder, offset in the folder, sequence.
type Order = (usize, u16, u64, i32);
/// Methods per folder, and each file's place.
type CabList = (Vec<Cow<'static, str>>, HashMap<String, CabFile>);

#[allow(clippy::too_many_lines)] // tables to tree in one pass
fn msi_members(cfb: &Cfb, src: &BlobReader, package: Option<&Path>) -> Result<Option<Parsed>> {
    // External cabinets are looked up here, when the package is a file of its own.
    let package_dir = package.map(|p| {
        p.parent()
            .filter(|d| !d.as_os_str().is_empty())
            .unwrap_or(Path::new("."))
    });
    if patch_or_transform(&cfb.entries[0].clsid) {
        return Ok(None);
    }
    let db = Db::open(cfb, src)?;
    let (Some(files), Some(components), Some(directories)) = (
        db.table("File")?,
        db.table("Component")?,
        db.table("Directory")?,
    ) else {
        return Ok(None);
    };

    let [d_key, d_parent, d_default] = columns(
        &directories,
        "Directory",
        ["Directory", "Directory_Parent", "DefaultDir"],
    )?;
    let mut dirs = Dirs {
        rows: directories
            .rows
            .iter()
            .filter_map(|r| {
                Some((
                    r[d_key].str()?,
                    (r[d_parent].str(), r[d_default].str().unwrap_or(".")),
                ))
            })
            .collect(),
        paths: HashMap::new(),
    };
    let [c_key, c_dir] = columns(&components, "Component", ["Component", "Directory_"])?;
    let component_dir: HashMap<&str, &str> = components
        .rows
        .iter()
        .filter_map(|r| Some((r[c_key].str()?, r[c_dir].str()?)))
        .collect();

    // Media rows by last sequence: (last, cabinet).
    let mut media: Vec<(i32, Option<&str>)> = Vec::new();
    let media_table = db.table("Media")?;
    if let Some(t) = &media_table {
        let [m_last, m_cab] = columns(t, "Media", ["LastSequence", "Cabinet"])?;
        media = t
            .rows
            .iter()
            .map(|r| (r[m_last].int().unwrap_or(0), r[m_cab].str()))
            .collect();
        media.sort_by_key(|m| m.0);
    }

    let mut cabs: Vec<CabSlot> = Vec::new();
    let mut peeks: Vec<HashMap<String, CabFile>> = Vec::new();
    let mut slot_of: HashMap<(bool, &str), usize> = HashMap::new();
    let mut budget = MAX_PEEK_TOTAL;

    let [f_key, f_comp, f_name, f_size, f_seq] = columns(
        &files,
        "File",
        ["File", "Component_", "FileName", "FileSize", "Sequence"],
    )?;
    let f_attr = files.col("Attributes");
    let mut out: Vec<(Order, Member<Meta>)> = Vec::new();
    let mut dir_paths = BTreeSet::new();
    for row in &files.rows {
        let Some(key) = row[f_key].str() else {
            continue;
        };
        let dir = row[f_comp]
            .str()
            .and_then(|c| component_dir.get(c))
            .map_or_else(String::new, |d| dirs.path(d, 0));
        let name = long_name(row[f_name].str().unwrap_or(key));
        let path = if dir.is_empty() {
            name.to_owned()
        } else {
            format!("{dir}/{name}")
        };
        let seq = row[f_seq].int().unwrap_or(0);
        let attrs = f_attr.and_then(|c| row[c].int()).unwrap_or(0);
        let loose = || {
            Meta::Elsewhere(format!(
                "`{path}` is stored uncompressed next to the package"
            ))
        };
        let mut order = (usize::MAX, 0, 0, seq);
        let mut mtime = None;
        let meta = match media.iter().find(|m| m.0 >= seq) {
            _ if attrs & 0x2000 != 0 => loose(),
            None => Meta::Broken(format!("no Media row holds `{path}`")),
            Some((_, None | Some(""))) => loose(),
            Some((_, Some(cab))) => {
                let (embedded, name) = match cab.strip_prefix('#') {
                    Some(stream) => (true, stream),
                    None => (false, *cab),
                };
                let slot = slot_of.get(&(embedded, name)).copied().or_else(|| {
                    let (source, peek) = if embedded {
                        let &entry = db.streams.get(name)?;
                        (
                            CabSource::Stream(entry),
                            peek_cab(cfb, src, entry, &mut budget),
                        )
                    } else {
                        let found = external_cab(package_dir?, name)?;
                        let peek = File::open(&found)
                            .ok()
                            .and_then(|f| peek_cab_from(io::BufReader::new(f), &mut budget));
                        (CabSource::File(found), peek)
                    };
                    let (methods, list) = peek.unwrap_or_default();
                    cabs.push(CabSlot {
                        name: name.to_owned(),
                        source,
                        methods,
                        loaded: OnceLock::new(),
                    });
                    peeks.push(list);
                    slot_of.insert((embedded, name), cabs.len() - 1);
                    Some(cabs.len() - 1)
                });
                match slot {
                    None if embedded => {
                        Meta::Broken(format!("embedded cabinet `{name}` is missing"))
                    }
                    None if package_dir.is_none() => Meta::Missing(format!(
                        "`{path}` is in the external cabinet `{name}`, which cannot be \
                         looked up from inside an archive (extract the package and its \
                         cabinets, then open the package)"
                    )),
                    None => Meta::Missing(format!(
                        "`{path}` is in the external cabinet `{name}`, which was not \
                         found beside the package"
                    )),
                    Some(slot) => {
                        let found = peeks[slot].get(key);
                        mtime = found.and_then(|f| f.mtime);
                        let folder = found.map(|f| f.folder);
                        let start = found.map_or(0, |f| f.start);
                        order = (slot, folder.unwrap_or(u16::MAX), start, seq);
                        Meta::Cab {
                            slot,
                            key: key.to_owned(),
                            folder,
                            start,
                        }
                    }
                }
            }
        };
        let mut m = Member::new(path, EntryKind::File, meta);
        m.size = u64::try_from(row[f_size].int().unwrap_or(0)).unwrap_or(0);
        m.mtime = mtime;
        if !dir.is_empty() {
            dir_paths.insert(dir);
        }
        out.push((order, m));
    }
    for key in dirs.rows.keys().copied().collect::<Vec<_>>() {
        let p = dirs.path(key, 0);
        if !p.is_empty() {
            dir_paths.insert(p);
        }
    }
    // Parents of every directory, in case "." folding skipped one.
    for p in dir_paths.clone() {
        let mut at = p.as_str();
        while let Some((parent, _)) = at.rsplit_once('/') {
            dir_paths.insert(parent.to_owned());
            at = parent;
        }
    }
    out.sort_by_key(|o| o.0);
    let mut members: Vec<Member<Meta>> = dir_paths
        .into_iter()
        .map(|p| Member::new(p, EntryKind::Dir, Meta::Dir))
        .collect();
    members.extend(out.into_iter().map(|o| o.1));
    members.extend(raw_members(cfb, Some(STREAMS_DIR)));
    Ok(Some((members, cabs)))
}
