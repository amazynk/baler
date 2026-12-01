//! Shared plumbing for baler's readers of legacy archive formats (LHA, ARJ, ARC, ZOO, ACE,
//! CAB, `StuffIt`, ...): bit readers, canonical Huffman tables, the CRCs those formats use,
//! timestamp conversions, integrity-checking readers and a generic member index that turns
//! a parsed list of members into an [`baler_core::IndexedArchive`].

pub mod bits;
pub mod bzip2;
pub mod crc;
pub mod digest;
pub mod huffman;
pub mod index;
pub mod stream;
pub mod time;
pub mod zipcrypto;

pub use bits::{LsbBits, MsbBits};
pub use huffman::Huffman;
pub use index::{
    Container, IndexVisitor, Member, MemberIndex, packed_data, read_at, read_upto, section,
};
pub use stream::{Checked, CodecReader, Sum};
