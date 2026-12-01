//! Checksums of archive entries: CRC-32, MD5, SHA-1, SHA-256 and BLAKE3 in one pass over the
//! data (`RustCrypto`, and BLAKE3 built `pure`: no C or assembly). The stored CRC-32, when the
//! format keeps one, is shown next to the computed one.

use std::{
    fmt::Write as _,
    io::{self, Write},
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering::Relaxed},
    },
};

use md5::Digest as _;

/// One pass, five digests.
pub struct Sums {
    crc: crc32fast::Hasher,
    md5: md5::Md5,
    sha1: sha1::Sha1,
    sha256: sha2::Sha256,
    blake3: blake3::Hasher,
    /// Bytes hashed so far, shared with the progress display.
    done: Arc<AtomicU64>,
}

impl std::fmt::Debug for Sums {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Sums").finish_non_exhaustive()
    }
}

/// The algorithms, in the order [`Sums::finish`] returns them.
pub const ALGORITHMS: [&str; 5] = ["CRC-32", "MD5", "SHA-1", "SHA-256", "BLAKE3"];

impl Sums {
    #[must_use]
    pub fn new(done: Arc<AtomicU64>) -> Self {
        Self {
            crc: crc32fast::Hasher::new(),
            md5: md5::Md5::new(),
            sha1: sha1::Sha1::new(),
            sha256: sha2::Sha256::new(),
            blake3: blake3::Hasher::new(),
            done,
        }
    }

    /// The digests in lowercase hex, in [`ALGORITHMS`] order; the CRC-32 also as a number.
    #[must_use]
    pub fn finish(self) -> (u32, [String; 5]) {
        let crc = self.crc.finalize();
        (
            crc,
            [
                format!("{crc:08x}"),
                hex(&self.md5.finalize()),
                hex(&self.sha1.finalize()),
                hex(&self.sha256.finalize()),
                self.blake3.finalize().to_hex().to_string(),
            ],
        )
    }
}

impl Write for Sums {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.crc.update(buf);
        self.md5.update(buf);
        self.sha1.update(buf);
        self.sha256.update(buf);
        self.blake3.update(buf);
        self.done.fetch_add(buf.len() as u64, Relaxed);
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

fn hex(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        let _ = write!(s, "{b:02x}");
    }
    s
}

/// The checksums of one entry, or why there are none.
#[derive(Clone, Debug)]
pub struct Computed {
    pub name: String,
    pub path: String,
    /// The CRC-32 the archive stores for it, if any.
    pub stored_crc: Option<u32>,
    pub result: Result<(u32, [String; 5]), String>,
}

impl Computed {
    /// Whether the computed CRC-32 matches the stored one (`None` when nothing to compare).
    #[must_use]
    pub fn crc_matches(&self) -> Option<bool> {
        let (crc, _) = self.result.as_ref().ok()?;
        self.stored_crc.map(|stored| stored == *crc)
    }
}

/// Plain text for the clipboard, one block per entry:
/// `path` then `  SHA-256  <hex>` lines.
#[must_use]
pub fn as_text(all: &[Computed]) -> String {
    let mut out = String::new();
    for c in all {
        let _ = writeln!(out, "{}", c.path);
        match &c.result {
            Ok((_, digests)) => {
                for (name, value) in ALGORITHMS.iter().zip(digests) {
                    let _ = writeln!(out, "  {name:<8} {value}");
                }
            }
            Err(e) => {
                let _ = writeln!(out, "  {e}");
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn known_digests() {
        let done = Arc::new(AtomicU64::new(0));
        let mut sums = Sums::new(Arc::clone(&done));
        sums.write_all(b"abc").unwrap();
        let (crc, d) = sums.finish();
        assert_eq!(crc, 0x3524_41c2);
        assert_eq!(d[0], "352441c2");
        assert_eq!(d[1], "900150983cd24fb0d6963f7d28e17f72");
        assert_eq!(d[2], "a9993e364706816aba3e25717850c26c9cd0d89d");
        assert_eq!(
            d[3],
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        assert_eq!(
            d[4],
            "6437b3ac38465133ffb63b75273a8db548c558465d79db03fd359c6cd5bd9d85"
        );
        assert_eq!(done.load(Relaxed), 3);
        let c = Computed {
            name: "a".into(),
            path: "d/a".into(),
            stored_crc: Some(0x3524_41c2),
            result: Ok((crc, d)),
        };
        assert_eq!(c.crc_matches(), Some(true));
        assert!(as_text(&[c]).contains("  SHA-256  ba7816bf"));
    }
}
