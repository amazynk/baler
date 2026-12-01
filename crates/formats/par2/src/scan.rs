//! Finding intact slices at other offsets: when bytes were inserted into or deleted from a
//! file, its later slices are intact but shifted. Like par2cmdline, a CRC-32 rolled one byte
//! at a time over the file finds windows whose CRC matches a wanted slice (from the IFSC
//! packets), and the slice's MD5 confirms each candidate.

use std::{
    collections::HashMap,
    fs::File,
    io::{self, Read},
    path::Path,
};

use baler_core::{Cancel, Result};

use crate::packet::{Hash, md5};

/// The reflected CRC-32 (IEEE) table.
fn table() -> [u32; 256] {
    let mut t = [0u32; 256];
    for (i, slot) in t.iter_mut().enumerate() {
        let mut c = i as u32;
        for _ in 0..8 {
            c = if c & 1 != 0 {
                0xEDB8_8320 ^ (c >> 1)
            } else {
                c >> 1
            };
        }
        *slot = c;
    }
    t
}

/// A linear map on CRC registers, as the images of the 32 unit vectors.
#[derive(Clone, Copy)]
struct Matrix([u32; 32]);

impl Matrix {
    fn apply(&self, v: u32) -> u32 {
        let mut out = 0;
        let mut v = v;
        let mut i = 0;
        while v != 0 {
            if v & 1 != 0 {
                out ^= self.0[i];
            }
            v >>= 1;
            i += 1;
        }
        out
    }

    fn then(&self, next: &Self) -> Self {
        Self(self.0.map(|col| next.apply(col)))
    }

    /// The register after `n` zero bytes, as a map of the register before.
    fn zeros(table: &[u32; 256], n: u64) -> Self {
        let one = Self(std::array::from_fn(|i| {
            let v = 1u32 << i;
            (v >> 8) ^ table[(v & 0xff) as usize]
        }));
        let mut result = Self(std::array::from_fn(|i| 1u32 << i));
        let (mut base, mut n) = (one, n);
        while n > 0 {
            if n & 1 != 0 {
                result = result.then(&base);
            }
            base = base.then(&base);
            n >>= 1;
        }
        result
    }
}

/// A CRC-32 over a window of fixed length that slides one byte at a time.
pub(crate) struct Roller {
    table: [u32; 256],
    /// What the byte leaving the window contributed to the register.
    out: [u32; 256],
    /// The initial value's contribution, which changes with the window position.
    fix: u32,
}

impl Roller {
    pub(crate) fn new(len: usize) -> Self {
        let table = table();
        let shift = Matrix::zeros(&table, len as u64);
        let out = table.map(|t| shift.apply(t));
        let init = shift.apply(!0);
        let fix = init ^ ((init >> 8) ^ table[(init & 0xff) as usize]);
        Self { table, out, fix }
    }

    fn step(&self, reg: u32, byte: u8) -> u32 {
        (reg >> 8) ^ self.table[((reg ^ u32::from(byte)) & 0xff) as usize]
    }

    /// The register over `window` (its CRC-32 is the complement).
    pub(crate) fn start(&self, window: &[u8]) -> u32 {
        window.iter().fold(!0, |reg, &b| self.step(reg, b))
    }

    /// Moves the window one byte on: `gone` leaves at the front, `new` enters at the back.
    pub(crate) fn slide(&self, reg: u32, gone: u8, new: u8) -> u32 {
        self.step(reg, new) ^ self.out[usize::from(gone)] ^ self.fix
    }
}

/// A slice wanted somewhere: its global index, MD5 and real (unpadded) length.
#[derive(Clone, Copy)]
pub(crate) struct Wanted {
    pub index: u64,
    pub md5: Hash,
    pub len: usize,
}

/// Bytes read from the file per refill.
const CHUNK: usize = 4 << 20;

/// Scans `path` for slices of length `slice` in `full` (keyed by CRC-32) and, at the end of
/// the file, for the short last slices in `tails` (CRC-32 over the zero-padded slice).
/// Calls `found(index, offset)` for each confirmed slice; a match skips the window it covers.
pub(crate) fn scan(
    path: &Path,
    slice: usize,
    full: &HashMap<u32, Vec<Wanted>>,
    tails: &[(u32, Wanted)],
    cancel: &Cancel,
    found: &mut dyn FnMut(u64, u64),
) -> Result<()> {
    let mut file = match File::open(path) {
        Ok(f) => f,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(e) => return Err(e.into()),
    };
    let total = file.metadata()?.len();
    let mut padded = vec![0u8; slice];
    // Short last slices sit at the end of the file.
    for (crc, want) in tails {
        let len = want.len as u64;
        if len == 0 || len > total {
            continue;
        }
        let at = total - len;
        let mut f = File::open(path)?;
        io::Seek::seek(&mut f, io::SeekFrom::Start(at))?;
        padded.fill(0);
        f.read_exact(&mut padded[..want.len])?;
        if crc32fast::hash(&padded) == *crc && md5(&padded) == want.md5 {
            found(want.index, at);
        }
    }
    if full.is_empty() || total < slice as u64 || slice == 0 {
        return Ok(());
    }
    // A quick filter on the low 16 bits before the hash map.
    let mut filter = vec![0u64; 1 << 10];
    for crc in full.keys() {
        let k = (crc & 0xffff) as usize;
        filter[k >> 6] |= 1 << (k & 63);
    }
    let roller = Roller::new(slice);
    let mut buf: Vec<u8> = Vec::with_capacity(slice + CHUNK);
    let mut base = 0u64; // file offset of buf[0]
    let mut eof = false;
    // Makes buf hold the bytes up to `end` (absolute), dropping those before `keep`.
    let mut refill = |buf: &mut Vec<u8>, base: &mut u64, keep: u64, end: u64| -> Result<bool> {
        while *base + buf.len() as u64 <= end {
            if eof {
                return Ok(false);
            }
            cancel.check()?;
            let drop = (keep - *base) as usize;
            buf.drain(..drop);
            *base = keep;
            let old = buf.len();
            buf.resize(old + CHUNK, 0);
            let mut n = 0;
            while n < CHUNK {
                match file.read(&mut buf[old + n..]) {
                    Ok(0) => {
                        eof = true;
                        break;
                    }
                    Ok(k) => n += k,
                    Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
                    Err(e) => return Err(e.into()),
                }
            }
            buf.truncate(old + n);
        }
        Ok(true)
    };
    let mut pos = 0u64;
    if !refill(&mut buf, &mut base, 0, slice as u64 - 1)? {
        return Ok(());
    }
    let mut reg = roller.start(&buf[..slice]);
    loop {
        let crc = !reg;
        let k = (crc & 0xffff) as usize;
        let mut matched = false;
        if filter[k >> 6] & (1 << (k & 63)) != 0
            && let Some(cands) = full.get(&crc)
        {
            let at = (pos - base) as usize;
            let digest = md5(&buf[at..at + slice]);
            for want in cands.iter().filter(|w| w.md5 == digest) {
                found(want.index, pos);
                matched = true;
            }
        }
        if matched {
            pos += slice as u64;
            if pos + slice as u64 > total
                || !refill(&mut buf, &mut base, pos, pos + slice as u64 - 1)?
            {
                return Ok(());
            }
            let at = (pos - base) as usize;
            reg = roller.start(&buf[at..at + slice]);
            continue;
        }
        let next = pos + slice as u64;
        if next >= total || !refill(&mut buf, &mut base, pos, next)? {
            return Ok(());
        }
        let at = (pos - base) as usize;
        reg = roller.slide(reg, buf[at], buf[at + slice]);
        pos += 1;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rolling_matches_direct_crc() {
        let data: Vec<u8> = (0..5000u32)
            .map(|i| (i.wrapping_mul(2_654_435_761) >> 13) as u8)
            .collect();
        for len in [1, 4, 100, 1024] {
            let r = Roller::new(len);
            let mut reg = r.start(&data[..len]);
            for pos in 0..data.len() - len {
                assert_eq!(!reg, crc32fast::hash(&data[pos..pos + len]), "{len} {pos}");
                reg = r.slide(reg, data[pos], data[pos + len]);
            }
        }
    }
}
