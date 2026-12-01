//! Unix `pack` (`.z`) for baler: read-only.
//!
//! Two generations exist. The common one (`1F 1E`, also read by `gzip -d`) is a byte-wise
//! canonical Huffman code with an explicit end-of-file symbol; the older PDP-11 one
//! (`1F 1F`) stores the decoding tree as pointer pairs and reads its bits from
//! little-endian 16-bit words. Both declare the decoded size, which is checked, as is the
//! zero padding after the last code.
//!
//! The tree validation and decoding rules are adapted from binid's `unix_pack_content`
//! and `unix_pack_old_content` modules (MIT OR Apache-2.0, same author), rewritten as
//! streaming readers.

use std::io::{self, BufRead, Read};

use baler_core::{Codec, EncodeOptions, Encoder, Error, Format, Result};

mod huffman;
mod old;

pub use huffman::PackReader;
pub use old::OldPackReader;

#[derive(Debug, Clone, Copy, Default)]
pub struct Pack;

impl Codec for Pack {
    fn format(&self) -> Format {
        Format::Pack
    }

    fn decoder<'a>(
        &self,
        mut input: Box<dyn BufRead + Send + 'a>,
    ) -> Result<Box<dyn Read + Send + 'a>> {
        let head = input.fill_buf()?;
        match head.get(..2) {
            Some([0x1f, 0x1e]) => Ok(Box::new(PackReader::new(input)?)),
            Some([0x1f, 0x1f]) => Ok(Box::new(OldPackReader::new(input)?)),
            _ => Err(corrupt("bad magic").into()),
        }
    }

    fn encoder<'a>(
        &self,
        _output: Box<dyn Encoder + 'a>,
        _opts: &EncodeOptions,
    ) -> Result<Box<dyn Encoder + 'a>> {
        Err(Error::Unsupported("writing pack".into()))
    }

    fn can_encode(&self) -> bool {
        false
    }
}

pub(crate) fn corrupt(msg: &str) -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidData,
        format!("corrupt pack data: {msg}"),
    )
}

/// Reads exactly `buf.len()` bytes, reporting a short read as corruption.
pub(crate) fn read_header(input: &mut impl Read, buf: &mut [u8]) -> io::Result<()> {
    input.read_exact(buf).map_err(|e| {
        if e.kind() == io::ErrorKind::UnexpectedEof {
            corrupt("truncated header")
        } else {
            e
        }
    })
}

#[cfg(test)]
mod tests;
