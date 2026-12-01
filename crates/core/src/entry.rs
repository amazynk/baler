use std::{
    borrow::Cow,
    fs::File,
    io::{self, Read},
    path::PathBuf,
    sync::Arc,
    time::SystemTime,
};

use crate::{ArchivePath, meta::Meta};

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EntryKind {
    File,
    Dir,
    /// Raw link target as stored; validated before materialising.
    Symlink(String),
    Hardlink(ArchivePath),
    /// Devices, FIFOs and other entries baler does not materialise.
    Special,
}

#[derive(Debug, Clone)]
pub struct Entry {
    pub path: ArchivePath,
    pub kind: EntryKind,
    pub size: u64,
    pub mode: Option<u32>,
    pub mtime: Option<SystemTime>,
    /// Owner, xattrs/ACLs and sparse layout, for formats that carry them.
    pub meta: Option<Arc<Meta>>,
}

impl Entry {
    #[must_use]
    pub fn new(path: ArchivePath, kind: EntryKind) -> Self {
        Self {
            path,
            kind,
            size: 0,
            mode: None,
            mtime: None,
            meta: None,
        }
    }

    #[must_use]
    pub fn file(path: ArchivePath, size: u64) -> Self {
        Self {
            size,
            ..Self::new(path, EntryKind::File)
        }
    }

    #[must_use]
    pub fn is_file(&self) -> bool {
        self.kind == EntryKind::File
    }
}

/// Facts about a stored entry beyond [`Entry`], for browsing. Formats fill in what they
/// know; everything is optional.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct EntryDetails {
    /// Compressed size, for formats that store entries separately.
    pub packed: Option<u64>,
    pub crc32: Option<u32>,
    pub encrypted: bool,
    /// How the data is compressed, e.g. `Deflate`, `LZMA2`, `lh5`, `Stored`.
    pub method: Option<Cow<'static, str>>,
    /// How it is encrypted, e.g. `AES-256` or `ZipCrypto`, when `encrypted` and known.
    pub encryption: Option<&'static str>,
    /// The name as stored, when it differs from the normalised path (e.g. a leading `/`).
    pub raw_name: Option<String>,
}

/// Where an entry's contents come from when building an archive.
#[derive(Debug, Clone)]
pub enum Data {
    None,
    Path(PathBuf),
    Bytes(Arc<[u8]>),
}

/// Readable and seekable, for sparse files whose holes are skipped.
pub trait ReadSeek: Read + std::io::Seek + Send {}
impl<T: Read + std::io::Seek + Send> ReadSeek for T {}

impl Data {
    /// Like [`Data::open`], seekable.
    pub fn open_seekable(&self) -> io::Result<Box<dyn ReadSeek + '_>> {
        Ok(match self {
            Self::None => Box::new(io::Cursor::new(&[][..])),
            Self::Path(p) => Box::new(File::open(p)?),
            Self::Bytes(b) => Box::new(io::Cursor::new(&b[..])),
        })
    }

    pub fn open(&self) -> io::Result<Box<dyn Read + Send + '_>> {
        Ok(match self {
            Self::None => Box::new(io::empty()),
            Self::Path(p) => Box::new(File::open(p)?),
            Self::Bytes(b) => Box::new(&b[..]),
        })
    }
}

#[derive(Debug, Clone)]
pub struct SourceEntry {
    pub entry: Entry,
    pub data: Data,
}
