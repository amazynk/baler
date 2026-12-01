//! Mounts an archive read-only as a directory (`baler mount`), through FUSE on Linux: every
//! format baler reads, browsed with the same index the GUI uses.
//!
//! Directories and attributes come from the archive's index up front. A file is decoded
//! once, on its first read, into memory (or a temporary file when large) and served from
//! there; a few recently read files are kept, within a size budget, so tools that read in
//! small pieces or seek do not decode it again. Hard links read their target's data;
//! symbolic links show their target; nested archives appear as files. Nothing can be
//! written.

#![cfg(target_os = "linux")]

use std::{
    collections::{HashMap, VecDeque},
    ffi::{OsStr, OsString},
    fs::File,
    io::{self, Read, Seek, SeekFrom, Write},
    path::Path,
    sync::{Arc, Mutex},
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use baler_core::{ArchivePath, EntryKind, NoProgress, Progress, Result};
use baler_engine::{Engine, Index, Location, OpenArchive};
use fuser::{
    Config, Errno, FileAttr, FileHandle, FileType, Filesystem, FopenFlags, Generation, INodeNo,
    LockOwner, MountOption, OpenFlags, ReplyAttr, ReplyData, ReplyDirectory, ReplyEntry, ReplyOpen,
    Request,
};

/// How long the kernel may cache what it is told: nothing changes underneath.
const TTL: Duration = Duration::from_secs(3600);
/// Decoded files kept in memory up to this size each; larger ones go to a temporary file.
const IN_MEMORY: u64 = 64 << 20;
/// The decoded files kept, all together.
const CACHE_BUDGET: u64 = 1 << 30;

/// One inode.
struct Node {
    /// The entry whose data a file reads (a hard link's target); `None` for directories.
    data: Option<ArchivePath>,
    kind: FileType,
    size: u64,
    mtime: SystemTime,
    perm: u16,
    link: Option<String>,
    parent: u64,
    children: Vec<(OsString, u64)>,
}

/// A decoded file.
enum Decoded {
    Memory(Vec<u8>),
    Spilled(Mutex<File>, u64),
}

impl Decoded {
    fn len(&self) -> u64 {
        match self {
            Self::Memory(v) => v.len() as u64,
            Self::Spilled(_, n) => *n,
        }
    }

    fn read(&self, offset: u64, size: u32) -> io::Result<Vec<u8>> {
        let end = offset.saturating_add(u64::from(size)).min(self.len());
        if offset >= end {
            return Ok(Vec::new());
        }
        match self {
            Self::Memory(v) => Ok(v[offset as usize..end as usize].to_vec()),
            Self::Spilled(f, _) => {
                let mut f = f.lock().expect("spill");
                f.seek(SeekFrom::Start(offset))?;
                let mut out = vec![0u8; (end - offset) as usize];
                f.read_exact(&mut out)?;
                Ok(out)
            }
        }
    }
}

#[derive(Default)]
struct Cache {
    files: HashMap<u64, Arc<Decoded>>,
    order: VecDeque<u64>,
    bytes: u64,
}

impl Cache {
    fn get(&mut self, ino: u64) -> Option<Arc<Decoded>> {
        let d = self.files.get(&ino).cloned()?;
        self.order.retain(|&i| i != ino);
        self.order.push_back(ino);
        Some(d)
    }

    fn put(&mut self, ino: u64, d: Arc<Decoded>) {
        self.bytes += d.len();
        self.files.insert(ino, d);
        self.order.push_back(ino);
        while self.bytes > CACHE_BUDGET && self.order.len() > 1 {
            let old = self.order.pop_front().expect("non-empty");
            if let Some(d) = self.files.remove(&old) {
                self.bytes -= d.len();
            }
        }
    }
}

/// An archive as a read-only file system.
pub struct ArchiveFs {
    archive: OpenArchive,
    nodes: Vec<Node>,
    cache: Mutex<Cache>,
    uid: u32,
    gid: u32,
}

impl std::fmt::Debug for ArchiveFs {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ArchiveFs")
            .field("nodes", &self.nodes.len())
            .finish_non_exhaustive()
    }
}

impl ArchiveFs {
    /// Opens and indexes `archive`; files are decoded later, as they are read.
    pub fn open(engine: &Engine, archive: &Path) -> Result<Self> {
        let progress: Arc<dyn Progress> = Arc::new(NoProgress);
        let opened = engine.open_location(&Location::new(archive), &progress)?;
        let index = opened.index(&progress, &mut |_| {})?;
        let (uid, gid) = owner(archive);
        let mut fs = Self {
            archive: opened,
            nodes: Vec::new(),
            cache: Mutex::default(),
            uid,
            gid,
        };
        fs.nodes.push(Node {
            data: None,
            kind: FileType::Directory,
            size: 0,
            mtime: std::fs::metadata(archive)
                .and_then(|m| m.modified())
                .unwrap_or(UNIX_EPOCH),
            perm: 0o555,
            link: None,
            parent: 1,
            children: Vec::new(),
        });
        fs.add_children(&index, None, 1);
        Ok(fs)
    }

    /// Adds the entries in `dir` (and below) under inode `parent`.
    fn add_children(&mut self, index: &Index, dir: Option<&ArchivePath>, parent: u64) {
        let entries: Vec<_> = index.children(dir).cloned().collect();
        for e in entries {
            let Some(name) = e.path.as_str().rsplit('/').next().map(OsString::from) else {
                continue;
            };
            let (kind, data, link) = match &e.kind {
                EntryKind::Dir => (FileType::Directory, None, None),
                EntryKind::File => (FileType::RegularFile, Some(e.path.clone()), None),
                EntryKind::Hardlink(target) => (FileType::RegularFile, Some(target.clone()), None),
                EntryKind::Symlink(target) => (FileType::Symlink, None, Some(target.clone())),
                EntryKind::Special => continue,
            };
            let size = match (&e.kind, &data) {
                (EntryKind::Hardlink(_), Some(t)) => index.get(t).map_or(0, |t| t.size),
                (_, _) if kind == FileType::Symlink => link.as_ref().map_or(0, |l| l.len() as u64),
                _ => e.size,
            };
            let default = if kind == FileType::Directory {
                0o555
            } else {
                0o444
            };
            // Read-only: write bits are dropped.
            let perm = e.mode.map_or(default, |m| (m & 0o7555) as u16);
            let ino = self.nodes.len() as u64 + 1;
            self.nodes.push(Node {
                data,
                kind,
                size,
                mtime: e.mtime.unwrap_or(UNIX_EPOCH),
                perm,
                link,
                parent,
                children: Vec::new(),
            });
            self.nodes[parent as usize - 1].children.push((name, ino));
            if kind == FileType::Directory {
                self.add_children(index, Some(&e.path), ino);
            }
        }
    }

    fn node(&self, ino: INodeNo) -> Option<&Node> {
        usize::try_from(ino.0)
            .ok()
            .and_then(|i| i.checked_sub(1))
            .and_then(|i| self.nodes.get(i))
    }

    fn attr(&self, ino: u64, n: &Node) -> FileAttr {
        FileAttr {
            ino: INodeNo(ino),
            size: n.size,
            blocks: n.size.div_ceil(512),
            atime: n.mtime,
            mtime: n.mtime,
            ctime: n.mtime,
            crtime: n.mtime,
            kind: n.kind,
            perm: n.perm,
            nlink: if n.kind == FileType::Directory { 2 } else { 1 },
            uid: self.uid,
            gid: self.gid,
            rdev: 0,
            blksize: 4096,
            flags: 0,
        }
    }

    /// The decoded data of file `ino`, decoding it on first use.
    fn decoded(&self, ino: u64, path: &ArchivePath, size: u64) -> io::Result<Arc<Decoded>> {
        if let Some(d) = self.cache.lock().expect("cache").get(ino) {
            return Ok(d);
        }
        let decoded = if size <= IN_MEMORY {
            let mut v = Vec::with_capacity(size as usize);
            self.archive
                .read_to(path, &mut v)
                .map_err(io::Error::other)?;
            Decoded::Memory(v)
        } else {
            let mut f = tempfile::tempfile()?;
            let n = self
                .archive
                .read_to(path, &mut f)
                .map_err(io::Error::other)?;
            f.flush()?;
            Decoded::Spilled(Mutex::new(f), n)
        };
        let d = Arc::new(decoded);
        self.cache.lock().expect("cache").put(ino, Arc::clone(&d));
        Ok(d)
    }
}

/// The owner of the archive file, shown as the owner of everything inside.
fn owner(path: &Path) -> (u32, u32) {
    use std::os::unix::fs::MetadataExt;
    std::fs::metadata(path).map_or((0, 0), |m| (m.uid(), m.gid()))
}

impl Filesystem for ArchiveFs {
    fn lookup(&self, _req: &Request, parent: INodeNo, name: &OsStr, reply: ReplyEntry) {
        let found = self.node(parent).and_then(|p| {
            p.children
                .iter()
                .find(|(n, _)| n == name)
                .map(|&(_, ino)| ino)
        });
        match found.and_then(|ino| self.node(INodeNo(ino)).map(|n| (ino, n))) {
            Some((ino, n)) => reply.entry(&TTL, &self.attr(ino, n), Generation(0)),
            None => reply.error(Errno::ENOENT),
        }
    }

    fn getattr(&self, _req: &Request, ino: INodeNo, _fh: Option<FileHandle>, reply: ReplyAttr) {
        match self.node(ino) {
            Some(n) => reply.attr(&TTL, &self.attr(ino.0, n)),
            None => reply.error(Errno::ENOENT),
        }
    }

    fn readlink(&self, _req: &Request, ino: INodeNo, reply: ReplyData) {
        match self.node(ino).and_then(|n| n.link.as_ref()) {
            Some(l) => reply.data(l.as_bytes()),
            None => reply.error(Errno::EINVAL),
        }
    }

    fn open(
        &self,
        _req: &Request,
        ino: INodeNo,
        flags: OpenFlags,
        _kill_suid_gid: bool,
        reply: ReplyOpen,
    ) {
        if flags.0 & 3 != 0 {
            return reply.error(Errno::EROFS);
        }
        match self.node(ino) {
            Some(n) if n.kind == FileType::RegularFile => {
                reply.opened(FileHandle(0), FopenFlags::FOPEN_KEEP_CACHE);
            }
            Some(_) => reply.error(Errno::EISDIR),
            None => reply.error(Errno::ENOENT),
        }
    }

    fn read(
        &self,
        _req: &Request,
        ino: INodeNo,
        _fh: FileHandle,
        offset: u64,
        size: u32,
        _flags: OpenFlags,
        _lock_owner: Option<LockOwner>,
        reply: ReplyData,
    ) {
        let Some(n) = self.node(ino) else {
            return reply.error(Errno::ENOENT);
        };
        let Some(path) = &n.data else {
            return reply.error(Errno::EISDIR);
        };
        match self
            .decoded(ino.0, path, n.size)
            .and_then(|d| d.read(offset, size))
        {
            Ok(data) => reply.data(&data),
            Err(_) => reply.error(Errno::EIO),
        }
    }

    fn readdir(
        &self,
        _req: &Request,
        ino: INodeNo,
        _fh: FileHandle,
        offset: u64,
        mut reply: ReplyDirectory,
    ) {
        let Some(n) = self.node(ino) else {
            return reply.error(Errno::ENOENT);
        };
        let mut all: Vec<(u64, FileType, OsString)> = vec![
            (ino.0, FileType::Directory, ".".into()),
            (n.parent, FileType::Directory, "..".into()),
        ];
        for (name, child) in &n.children {
            let kind = self
                .node(INodeNo(*child))
                .map_or(FileType::RegularFile, |c| c.kind);
            all.push((*child, kind, name.clone()));
        }
        for (i, (child, kind, name)) in all.into_iter().enumerate().skip(offset as usize) {
            if reply.add(INodeNo(child), i as u64 + 1, kind, name) {
                break;
            }
        }
        reply.ok();
    }
}

/// Mounts `archive` at `mountpoint` and serves it on a background thread. With
/// `until_enter`, it is unmounted when a line (or the end) is read from standard input;
/// otherwise it stays until something unmounts it (`fusermount3 -u`).
pub fn mount(engine: &Engine, archive: &Path, mountpoint: &Path, until_enter: bool) -> Result<()> {
    let fs = ArchiveFs::open(engine, archive)?;
    let mut config = Config::default();
    config.mount_options = vec![
        MountOption::RO,
        MountOption::FSName(format!("baler:{}", archive.display())),
        MountOption::Subtype("baler".into()),
    ];
    let session = fuser::spawn_mount(fs, mountpoint, &config)?;
    if until_enter {
        let mut line = String::new();
        let _ = io::stdin().read_line(&mut line);
        // Already unmounted from outside: nothing left to do.
        let _ = session.umount_and_join();
    } else {
        session.join()?;
    }
    Ok(())
}
