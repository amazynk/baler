//! Orchestration for baler: format detection, nested archives at any depth, and the parallel
//! pipelines behind extract, list, test and create.

#![feature(mpmc_channel)]

mod advise;
mod browse;
mod create;
mod disk;
mod edit;
mod extract;
mod hints;
mod legacy;
mod open;
pub mod platform;
mod recovery;
mod salvage;
mod search;
mod sfx;
mod sfx_write;
mod split;
mod walk;

use std::{num::NonZeroUsize, sync::Arc};

pub use advise::{Advice, Advised};
pub use baler_core::{Cancel, text::Charset};
pub use baler_io::{ExtractOptions, MarkOfTheWeb, Overwrite, Report};
pub use browse::{BrowseEntry, Index, Location, OpenArchive, Selection, UnsafeEntry};
pub use create::{CreateOptions, Created, can_encrypt, volume_path, zip_volume_path};
pub use edit::{Conflict, EditOp, EditOptions, Edited, can_set_comment};
pub use extract::{Destination, Extracted, Listed, Listing, Tested};
pub use open::{can_read, supported};
pub use platform::meta::MetaOptions;
pub use recovery::{
    RecoveryCreated, RecoveryFileReport, RecoveryFileState, RecoveryOptions, RecoveryReport,
    Redundancy, par2_path_for,
};
pub use salvage::Salvaged;
pub use search::NameFilter;
pub use split::{is_split, split_stem};

/// Whether `path` is a disk image stored as a directory (a macOS `.sparsebundle`), which
/// opens like an archive file rather than being a folder of inputs.
#[must_use]
pub fn is_disk_bundle(path: &std::path::Path) -> bool {
    baler_format_disk::is_bundle(path)
}
pub use sfx_write::{SFX_MAGIC, SfxOptions, find_stub as find_sfx_stub, sfx_stub_name};

#[derive(Debug, Clone, Copy)]
pub struct Nested {
    /// Open archives found inside archives (extract, list and test).
    pub recurse: bool,
    /// Maximum container nesting, also bounding stacked compression layers.
    pub max_depth: usize,
    /// Maximum number of entries inside nested archives, all levels together, that one
    /// recursive walk visits; past it the walk fails. The depth limit alone lets a fan-out
    /// bomb (an archive of 16 archives of 16 archives ...) expand to 16^depth entries. The
    /// outermost archive's own entries do not count.
    pub max_entries: u64,
}

impl Nested {
    /// The default for [`Nested::max_entries`]: far more than real nested archives (a
    /// directory of JARs, a disk image of packages) hold, few enough to list in seconds.
    pub const MAX_ENTRIES: u64 = 1_000_000;
}

impl Default for Nested {
    fn default() -> Self {
        Self {
            recurse: false,
            max_depth: 32,
            max_entries: Self::MAX_ENTRIES,
        }
    }
}

#[derive(Debug, Clone)]
pub struct Engine {
    pub threads: NonZeroUsize,
    pub nested: Nested,
    pub password: Option<Arc<[u8]>>,
    /// Nested archives up to this size are buffered in memory; larger ones spill to a temp file.
    pub spill_limit: usize,
    /// Checked per entry and per I/O block by every operation; once fired they stop and
    /// return [`baler_core::Error::Cancelled`]. Give each cancellable job its own token.
    pub cancel: Cancel,
    /// Decodes names stored without a declared charset (zip without the UTF-8 flag, RAR 1.x-4,
    /// LHA, ARJ, tar) with this instead of the per-archive guess; see
    /// [`Charset::common`] for a picker list and [`Index::name_charset`] for what was used.
    pub name_charset: Option<Charset>,
    /// For an MPQ patch archive opened from a file: the archives it patches, oldest first
    /// (`StormLib`'s patch chain); its patch files are applied over them.
    pub mpq_bases: Vec<std::path::PathBuf>,
    /// List Mac metadata too: what is under a top-level `__MACOSX/`, and each `._name` file
    /// beside an entry called `name`. Off, [`Engine::list`] and [`OpenArchive::index`] show
    /// what extraction gives, which turns these into their files' attributes on macOS and
    /// leaves them out elsewhere. They are told by name; extraction also looks inside.
    pub mac_metadata: bool,
}

impl Default for Engine {
    fn default() -> Self {
        Self {
            threads: std::thread::available_parallelism().unwrap_or(NonZeroUsize::MIN),
            nested: Nested::default(),
            password: None,
            spill_limit: 64 << 20,
            cancel: Cancel::default(),
            name_charset: None,
            mpq_bases: Vec::new(),
            mac_metadata: false,
        }
    }
}
