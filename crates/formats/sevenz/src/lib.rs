//! 7z reading and writing for baler, on top of `sevenz-rust2` (pure Rust).
//!
//! Reading parses the header once and exposes every solid block (folder) as a run: runs decode
//! in parallel with each other, entries inside one stream out in order. Writing groups small
//! files into solid LZMA2 blocks compressed on all cores; large files get multi-threaded
//! LZMA2 of their own.

#![feature(mpmc_channel)]

mod edit;
mod read;
mod write;

pub use read::SevenZIndex;
pub use write::SevenZOut;

/// Windows attribute bit saying the high 16 bits hold a Unix mode (p7zip, 7-Zip on Unix).
const UNIX_EXTENSION: u32 = 0x8000;
const ATTR_DIRECTORY: u32 = 0x10;
const S_IFMT: u32 = 0o170_000;
const S_IFDIR: u32 = 0o040_000;
const S_IFREG: u32 = 0o100_000;
const S_IFLNK: u32 = 0o120_000;

#[cfg(test)]
mod tests;
