//! Microsoft `COMPRESS.EXE` single-file formats for baler: read-only.
//!
//! * SZDD (`SZDD\x88\xf0'3`), the classic `expand` format: LZSS with a 4 KiB window that
//!   starts out full of spaces, and a declared output size.
//! * KWAJ (`KWAJ\x88\xf0'\xd1`), its successor: an extensible header and a choice of
//!   method — stored, XOR `0xFF`, the SZDD LZSS, LZ+Huffman (method 3: LZSS tokens coded
//!   with five canonical Huffman tables, see `lzh.rs`), or MS-ZIP (deflate blocks behind
//!   `CK` markers, sharing one 32 KiB history).
//!
//! The SZDD header and LZSS rules follow binid's `szdd_content` module, the KWAJ header
//! rules its `kwaj_content` module (both MIT OR Apache-2.0, same author); the KWAJ payload
//! decoders and the streaming structure are baler's own.

use std::io::{self, BufRead, Read};

use baler_core::{Codec, EncodeOptions, Encoder, Error, Format, Result};

mod kwaj;
mod lzh;
mod lzss;

pub use kwaj::KwajReader;
pub use lzss::LzssReader;

pub(crate) const SZDD_MAGIC: &[u8; 8] = b"SZDD\x88\xf0\x27\x33";

#[derive(Debug, Clone, Copy, Default)]
pub struct Szdd;

impl Codec for Szdd {
    fn format(&self) -> Format {
        Format::Szdd
    }

    fn decoder<'a>(
        &self,
        input: Box<dyn BufRead + Send + 'a>,
    ) -> Result<Box<dyn Read + Send + 'a>> {
        Ok(Box::new(szdd(input)?))
    }

    fn encoder<'a>(
        &self,
        _output: Box<dyn Encoder + 'a>,
        _opts: &EncodeOptions,
    ) -> Result<Box<dyn Encoder + 'a>> {
        Err(Error::Unsupported("writing SZDD".into()))
    }

    fn can_encode(&self) -> bool {
        false
    }
}

#[derive(Debug, Clone, Copy, Default)]
pub struct Kwaj;

impl Codec for Kwaj {
    fn format(&self) -> Format {
        Format::Kwaj
    }

    fn decoder<'a>(
        &self,
        input: Box<dyn BufRead + Send + 'a>,
    ) -> Result<Box<dyn Read + Send + 'a>> {
        Ok(KwajReader::open(input)?)
    }

    fn encoder<'a>(
        &self,
        _output: Box<dyn Encoder + 'a>,
        _opts: &EncodeOptions,
    ) -> Result<Box<dyn Encoder + 'a>> {
        Err(Error::Unsupported("writing KWAJ".into()))
    }

    fn can_encode(&self) -> bool {
        false
    }
}

/// Opens an SZDD stream: a 14-byte header, then LZSS data for exactly the declared size.
pub fn szdd<R: BufRead>(mut input: R) -> io::Result<LzssReader<R>> {
    let mut head = [0u8; 14];
    input
        .read_exact(&mut head)
        .map_err(|_| corrupt("SZDD", "truncated header"))?;
    if &head[..8] != SZDD_MAGIC {
        return Err(corrupt("SZDD", "bad magic"));
    }
    if head[8] != b'A' {
        return Err(io::Error::new(
            io::ErrorKind::Unsupported,
            format!("SZDD compression mode {:#04x} is not supported", head[8]),
        ));
    }
    let size = u32::from_le_bytes(head[10..14].try_into().expect("4 bytes"));
    Ok(LzssReader::new(input, Some(u64::from(size)), "SZDD"))
}

pub(crate) fn corrupt(format: &str, msg: &str) -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidData,
        format!("corrupt {format} data: {msg}"),
    )
}

#[cfg(test)]
mod tests;
