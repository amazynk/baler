//! Amiga archives: LZX (`.lzx`, stored and LZX-compressed members, merged groups) and DMS
//! disk images (`.dms`, unpacked to a raw ADF image by the `xdms` crate).

pub mod dms;
mod lzx;
mod lzxdec;

pub use lzx::{AmigaLzx, open};
