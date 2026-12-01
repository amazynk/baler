//! PAR2 packets: building them, and finding the valid ones in possibly damaged files.

use std::{
    fs::File,
    io::{self, BufReader, Read, Seek, SeekFrom},
    path::Path,
};

use md5::{Digest, Md5};

pub(crate) const MAGIC: &[u8; 8] = b"PAR2\0PKT";
pub(crate) const HEADER: usize = 64;
pub(crate) const MAIN: &[u8; 16] = b"PAR 2.0\0Main\0\0\0\0";
pub(crate) const FILE_DESC: &[u8; 16] = b"PAR 2.0\0FileDesc";
pub(crate) const IFSC: &[u8; 16] = b"PAR 2.0\0IFSC\0\0\0\0";
pub(crate) const RECOVERY: &[u8; 16] = b"PAR 2.0\0RecvSlic";
pub(crate) const CREATOR: &[u8; 16] = b"PAR 2.0\0Creator\0";

pub(crate) type Hash = [u8; 16];

pub(crate) fn md5(data: &[u8]) -> Hash {
    Md5::digest(data).into()
}

/// A whole packet: header, then `body`, which must be a multiple of four bytes long.
pub(crate) fn build(set: &Hash, kind: &[u8; 16], body: &[u8]) -> Vec<u8> {
    debug_assert_eq!(body.len() % 4, 0);
    let mut hasher = Md5::new();
    hasher.update(set);
    hasher.update(kind);
    hasher.update(body);
    let hash: Hash = hasher.finalize().into();
    let mut out = Vec::with_capacity(HEADER + body.len());
    out.extend_from_slice(MAGIC);
    out.extend_from_slice(&((HEADER + body.len()) as u64).to_le_bytes());
    out.extend_from_slice(&hash);
    out.extend_from_slice(set);
    out.extend_from_slice(kind);
    out.extend_from_slice(body);
    out
}

/// Hashes a recovery packet whose data is produced separately.
pub(crate) struct RecoveryHasher(Md5);

impl RecoveryHasher {
    pub(crate) fn new(set: &Hash, exponent: u32) -> Self {
        let mut h = Md5::new();
        h.update(set);
        h.update(RECOVERY);
        h.update(exponent.to_le_bytes());
        Self(h)
    }
    pub(crate) fn update(&mut self, data: &[u8]) {
        self.0.update(data);
    }
    pub(crate) fn header(self, set: &Hash, data_len: u64) -> [u8; HEADER + 4] {
        let hash: Hash = self.0.finalize().into();
        let mut out = [0u8; HEADER + 4];
        out[..8].copy_from_slice(MAGIC);
        out[8..16].copy_from_slice(&(HEADER as u64 + 4 + data_len).to_le_bytes());
        out[16..32].copy_from_slice(&hash);
        out[32..48].copy_from_slice(set);
        out[48..64].copy_from_slice(RECOVERY);
        out
    }
}

/// One verified packet found in a file.
#[derive(Debug)]
pub(crate) struct Found {
    pub(crate) set: Hash,
    pub(crate) kind: Hash,
    /// File offset of the body.
    pub(crate) offset: u64,
    pub(crate) len: u64,
    /// The body, except for recovery slices (read again when needed; holds the exponent).
    pub(crate) body: Vec<u8>,
}

/// Largest body read into memory; anything bigger must be a recovery slice.
const MAX_SMALL: u64 = 64 << 20;

/// Every packet in `path` whose MD5 checks out, skipping damaged stretches.
pub(crate) fn scan(path: &Path) -> io::Result<Vec<Found>> {
    let mut file = BufReader::with_capacity(1 << 20, File::open(path)?);
    let size = file.get_ref().metadata()?.len();
    let mut out = Vec::new();
    let mut pos = 0u64;
    let mut head = [0u8; HEADER];
    while pos + HEADER as u64 <= size {
        file.seek(SeekFrom::Start(pos))?;
        file.read_exact(&mut head)?;
        if &head[..8] == MAGIC
            && let Some(found) = check(&mut file, &head, pos, size)?
        {
            pos += found.len + HEADER as u64;
            out.push(found);
            continue;
        }
        // Resynchronise on the next magic.
        match next_magic(&mut file, pos + 1, size)? {
            Some(p) => pos = p,
            None => break,
        }
    }
    Ok(out)
}

fn check(
    file: &mut BufReader<File>,
    head: &[u8; HEADER],
    pos: u64,
    size: u64,
) -> io::Result<Option<Found>> {
    let len = u64::from_le_bytes(head[8..16].try_into().expect("8 bytes"));
    if len < HEADER as u64 || len % 4 != 0 || len > size - pos {
        return Ok(None);
    }
    let body_len = len - HEADER as u64;
    let kind: Hash = head[48..64].try_into().expect("16 bytes");
    let mut hasher = Md5::new();
    hasher.update(&head[32..64]);
    let keep = kind != *RECOVERY;
    if keep && body_len > MAX_SMALL {
        return Ok(None);
    }
    let mut body = Vec::new();
    let mut left = body_len;
    let mut buf = vec![0u8; 1 << 16];
    while left > 0 {
        let n = left.min(buf.len() as u64) as usize;
        file.read_exact(&mut buf[..n])?;
        hasher.update(&buf[..n]);
        if keep || body.len() < 4 {
            let take = if keep { n } else { n.min(4 - body.len()) };
            body.extend_from_slice(&buf[..take]);
        }
        left -= n as u64;
    }
    let hash: Hash = hasher.finalize().into();
    if hash[..] != head[16..32] {
        return Ok(None);
    }
    Ok(Some(Found {
        set: head[32..48].try_into().expect("16 bytes"),
        kind,
        offset: pos + HEADER as u64,
        len: body_len,
        body,
    }))
}

fn next_magic(file: &mut BufReader<File>, from: u64, size: u64) -> io::Result<Option<u64>> {
    file.seek(SeekFrom::Start(from))?;
    let mut buf = vec![0u8; 1 << 16];
    let mut base = from;
    let mut carry = 0usize;
    loop {
        let n = file.read(&mut buf[carry..])?;
        if n == 0 {
            return Ok(None);
        }
        let have = carry + n;
        if let Some(i) = buf[..have].windows(MAGIC.len()).position(|w| w == MAGIC) {
            return Ok(Some(base + i as u64));
        }
        if base + have as u64 >= size {
            return Ok(None);
        }
        // Keep the last few bytes, which may start a magic split across reads.
        carry = (MAGIC.len() - 1).min(have);
        buf.copy_within(have - carry..have, 0);
        base += (have - carry) as u64;
    }
}
