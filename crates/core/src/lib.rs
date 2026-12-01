//! Shared vocabulary for baler: entries, safe paths, format detection and the
//! codec/archive traits every format crate implements.

#![feature(mpmc_channel)]

pub mod appledouble;
pub mod archive;
pub mod cancel;
pub mod chunked;
pub mod codec;
pub mod entry;
pub mod error;
pub mod format;
pub mod io;
pub mod links;
pub mod meta;
pub mod ordered;
pub mod path;
pub mod progress;
pub mod sample;
pub mod text;
pub mod time;

pub use archive::{
    ArchiveInfo, ArchiveReader, ArchiveWriter, DetailedVisitor, IndexedArchive, IndexedCursor,
    StreamArchive, Visitor,
};
pub use cancel::Cancel;
pub use codec::{Codec, EncodeOptions, Encoder, Level};
pub use entry::{Data, Entry, EntryDetails, EntryKind, SourceEntry};
pub use error::{Error, Result};
pub use format::Format;
pub use meta::Meta;
pub use path::ArchivePath;
pub use progress::{NoProgress, Progress};
