//! The lzop file header.

use std::io::{self, Read};

use crate::{F_ADLER32_C, F_ADLER32_D, F_CRC32_C, F_CRC32_D, MAGIC, adler32, corrupt, read_full};

const F_H_EXTRA_FIELD: u32 = 0x0000_0040;
const F_H_FILTER: u32 = 0x0000_0800;
const F_H_CRC32: u32 = 0x0000_1000;
const KNOWN_FLAGS: u32 = 0x0000_3fff | 0x00f0_0000 | 0xff00_0000;
/// The format version that added the "version needed", level and high-mtime fields.
const V0940: u16 = 0x0940;
const MAX_EXTRA: u32 = 1 << 20;
/// What we write: lzop 1.04 with LZO 2.10, readable by lzop 0.94 and later.
const VERSION: u16 = 0x1040;
const LIB_VERSION: u16 = 0x20a0;
const F_OS_UNIX: u32 = 0x0300_0000;

#[derive(Debug, Clone, Copy)]
pub(crate) enum Checksum {
    Adler32,
    Crc32,
}

impl Checksum {
    pub(crate) fn of(self, data: &[u8]) -> u32 {
        match self {
            Self::Adler32 => adler32(data),
            Self::Crc32 => crc32fast::hash(data),
        }
    }
}

#[derive(Debug)]
pub(crate) struct Header {
    pub(crate) flags: u32,
    pub(crate) delta_filter: bool,
}

/// Collects the bytes read so the header checksum can be verified.
struct Tee<'r, R> {
    input: &'r mut R,
    seen: Vec<u8>,
}

impl<R: Read> Tee<'_, R> {
    fn bytes(&mut self, n: usize) -> io::Result<&[u8]> {
        let at = self.seen.len();
        self.seen.resize(at + n, 0);
        read_full(self.input, &mut self.seen[at..])?;
        Ok(&self.seen[at..])
    }
    fn u8(&mut self) -> io::Result<u8> {
        Ok(self.bytes(1)?[0])
    }
    fn u16(&mut self) -> io::Result<u16> {
        Ok(u16::from_be_bytes(
            self.bytes(2)?.try_into().expect("2 bytes"),
        ))
    }
    fn u32(&mut self) -> io::Result<u32> {
        Ok(u32::from_be_bytes(
            self.bytes(4)?.try_into().expect("4 bytes"),
        ))
    }
}

impl Header {
    pub(crate) fn read(input: &mut impl Read) -> io::Result<Header> {
        let mut magic = [0u8; 9];
        read_full(input, &mut magic)?;
        if &magic != MAGIC {
            return Err(corrupt("bad magic"));
        }
        let mut t = Tee {
            input,
            seen: Vec::with_capacity(64),
        };
        let version = t.u16()?;
        if version < 0x0900 {
            return Err(corrupt("bad version"));
        }
        let _lib_version = t.u16()?;
        if version >= V0940 && t.u16()? < 0x0900 {
            return Err(corrupt("bad version"));
        }
        let method = t.u8()?;
        if version >= V0940 {
            let _level = t.u8()?;
        }
        let flags = t.u32()?;
        if flags & !KNOWN_FLAGS != 0 {
            return Err(corrupt("unknown flags"));
        }
        if flags & F_ADLER32_C != 0 && flags & F_ADLER32_D == 0
            || flags & F_CRC32_C != 0 && flags & F_CRC32_D == 0
        {
            return Err(corrupt("bad checksum flags"));
        }
        let filter = if flags & F_H_FILTER != 0 {
            Some(t.u32()?)
        } else {
            None
        };
        let _mode = t.u32()?;
        let _mtime = t.u32()?;
        if version >= V0940 {
            let _mtime_high = t.u32()?;
        }
        let name_len = t.u8()?;
        t.bytes(usize::from(name_len))?;
        let kind = if flags & F_H_CRC32 != 0 {
            Checksum::Crc32
        } else {
            Checksum::Adler32
        };
        let actual = kind.of(&t.seen);
        let mut sum = [0u8; 4];
        read_full(t.input, &mut sum)?;
        if u32::from_be_bytes(sum) != actual {
            return Err(corrupt("header checksum mismatch"));
        }
        if flags & F_H_EXTRA_FIELD != 0 {
            t.seen.clear();
            let len = t.u32()?;
            if len > MAX_EXTRA {
                return Err(corrupt("extra field too large"));
            }
            t.bytes(len as usize)?;
            let actual = kind.of(&t.seen);
            read_full(t.input, &mut sum)?;
            if u32::from_be_bytes(sum) != actual {
                return Err(corrupt("extra field checksum mismatch"));
            }
        }
        if !(1..=3).contains(&method) {
            return Err(io::Error::new(
                io::ErrorKind::Unsupported,
                format!("lzop method {method} is not supported"),
            ));
        }
        if filter.is_some_and(|f| f != 1) {
            return Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "lzop filters other than 1 are not supported",
            ));
        }
        Ok(Header {
            flags,
            delta_filter: filter == Some(1),
        })
    }
}

/// A header for LZO1X-1 data from standard input, as `lzop -c < file` writes.
pub(crate) fn write(flags: u32) -> Vec<u8> {
    let mut h = Vec::with_capacity(48);
    h.extend_from_slice(&VERSION.to_be_bytes());
    h.extend_from_slice(&LIB_VERSION.to_be_bytes());
    h.extend_from_slice(&V0940.to_be_bytes());
    h.push(1); // LZO1X-1
    h.push(5); // the level lzop records for -1..-6
    h.extend_from_slice(&(flags | F_OS_UNIX).to_be_bytes());
    h.extend_from_slice(&0o100_644u32.to_be_bytes()); // mode
    h.extend_from_slice(&0u32.to_be_bytes()); // mtime low
    h.extend_from_slice(&0u32.to_be_bytes()); // mtime high
    h.push(0); // no name
    let sum = adler32(&h);
    let mut out = MAGIC.to_vec();
    out.extend_from_slice(&h);
    out.extend_from_slice(&sum.to_be_bytes());
    out
}
