//! Incremental patch files (`PTCH`), applied over a base archive.
//!
//! The layout and rules follow `StormLib`'s `SFilePatchArchives.cpp` and `SBaseCommon.cpp`
//! (MIT, Ladislav Zezula); the code is baler's own:
//!
//! * A patch file's stored data starts with a `TPatchInfo` (length, flags with bit 31 set,
//!   the size of the decoded patch data and its MD5); the usual sector table or single unit
//!   follows it, holding that many bytes.
//! * The decoded data is a `PTCH` header (sizes and MD5s before and after patching), then an
//!   `XFRM` block naming the method: `COPY` (the data is the new file) or `BSD0`, Blizzard's
//!   bsdiff: a `BSDIFF40` header with little-endian 64-bit sizes, 32-bit little-endian
//!   control triples (a negative seek has bit 31 set and the magnitude below it), and the
//!   diff and extra blocks uncompressed. The whole `BSD0` payload may be run-length coded
//!   (after a 32-bit word: `0x80 | n-1` before n literal bytes, else n+1 zero bytes).
//!
//! Where `StormLib` differs: its `COPY` handler copies the old data (its comment says the
//! patch data), so here `COPY` takes the patch data, which the MD5 after patching confirms;
//! and each patch's MD5 before patching must match the data it is applied to (`StormLib`
//! uses it only to skip superseded patches), as must the MD5 after.

use baler_core::{Error, Result};
use baler_format_legacy::digest::Md5;

use crate::{bad, le32};

const HEADER: usize = 0x44;
const PTCH: u32 = u32::from_le_bytes(*b"PTCH");
const MD5_: u32 = u32::from_le_bytes(*b"MD5_");
const XFRM: u32 = u32::from_le_bytes(*b"XFRM");
const COPY: u32 = u32::from_le_bytes(*b"COPY");
const BSD0: u32 = u32::from_le_bytes(*b"BSD0");
/// `TPatchInfo` with its MD5, the smallest valid length.
pub(crate) const INFO_LEN: u32 = 0x1c;
pub(crate) const INFO_VALID: u32 = 0x8000_0000;
/// Largest patched or patch file handled (all of it is held in memory).
pub(crate) const MAX_PATCH_FILE: u64 = 512 << 20;

pub(crate) fn md5(data: &[u8]) -> [u8; 16] {
    let mut h = Md5::default();
    h.update(data);
    h.finish()
}

/// The `TPatchInfo` before a patch file's data.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Info {
    pub len: u32,
    pub data_size: u32,
    pub md5: [u8; 16],
}

pub(crate) fn info(raw: &[u8]) -> Result<Info> {
    if raw.len() < INFO_LEN as usize {
        return Err(bad("patch file is too short"));
    }
    let (len, flags) = (le32(raw, 0), le32(raw, 4));
    if flags & INFO_VALID == 0 || len < INFO_LEN {
        return Err(bad("bad patch information header"));
    }
    Ok(Info {
        len,
        data_size: le32(raw, 8),
        md5: raw[12..28].try_into().expect("16 bytes"),
    })
}

/// Applies the decoded patch data `patch` to `base`, checking the MD5s on both sides.
pub(crate) fn apply(patch: &[u8], base: &[u8]) -> Result<Vec<u8>> {
    if patch.len() < HEADER
        || le32(patch, 0) != PTCH
        || le32(patch, 16) != MD5_
        || le32(patch, 0x38) != XFRM
    {
        return Err(bad("not an incremental patch (no PTCH header)"));
    }
    let total = le32(patch, 4) as usize;
    let after = le32(patch, 12) as usize;
    let before_md5: [u8; 16] = patch[24..40].try_into().expect("16 bytes");
    let after_md5: [u8; 16] = patch[40..56].try_into().expect("16 bytes");
    let xfrm = le32(patch, 0x3c) as usize;
    let kind = le32(patch, 0x40);
    if total < HEADER || total as u64 > MAX_PATCH_FILE || after as u64 > MAX_PATCH_FILE {
        return Err(bad("bad patch sizes"));
    }
    if md5(base) != before_md5 {
        return Err(Error::corrupt(
            crate::NAME,
            "the patch does not apply to this base file (its MD5 differs)",
        ));
    }
    let body = &patch[HEADER..];
    let unpacked = total - HEADER;
    let out = match kind {
        COPY => body
            .get(..unpacked)
            .ok_or_else(|| bad("patch data is truncated"))?
            .to_vec(),
        BSD0 => {
            let stored = xfrm
                .checked_sub(12)
                .ok_or_else(|| bad("bad patch transform block"))?;
            let data = if stored < unpacked {
                rle(
                    body.get(..stored)
                        .ok_or_else(|| bad("patch data is truncated"))?,
                    unpacked,
                )
            } else {
                body.get(..unpacked)
                    .ok_or_else(|| bad("patch data is truncated"))?
                    .to_vec()
            };
            bsdiff(&data, base)?
        }
        _ => {
            return Err(Error::Unsupported(format!(
                "MPQ patch type {:?}",
                String::from_utf8_lossy(&kind.to_le_bytes())
            )));
        }
    };
    if out.len() != after || md5(&out) != after_md5 {
        return Err(bad("patched file does not match the patch's MD5"));
    }
    Ok(out)
}

/// `StormLib`'s `Decompress_RLE`.
fn rle(packed: &[u8], size: usize) -> Vec<u8> {
    let mut out = vec![0u8; size];
    let mut at = 0;
    let mut i = 4.min(packed.len());
    while i < packed.len() && at < size {
        let b = packed[i];
        i += 1;
        if b & 0x80 != 0 {
            let n = usize::from(b & 0x7f) + 1;
            let n = n.min(size - at).min(packed.len() - i);
            out[at..at + n].copy_from_slice(&packed[i..i + n]);
            at += n;
            i += n;
        } else {
            at += usize::from(b) + 1;
        }
    }
    out
}

fn le64(b: &[u8], at: usize) -> u64 {
    u64::from(le32(b, at)) | u64::from(le32(b, at + 4)) << 32
}

/// Blizzard's bsdiff (`BSD0`).
fn bsdiff(patch: &[u8], old: &[u8]) -> Result<Vec<u8>> {
    let truncated = || bad("bsdiff patch is truncated");
    if patch.len() < 32 || &patch[..8] != b"BSDIFF40" {
        return Err(bad("bad bsdiff header"));
    }
    let size = |v: u64| {
        usize::try_from(v)
            .ok()
            .filter(|&v| v as u64 <= MAX_PATCH_FILE)
    };
    let (ctrl_len, data_len, new_len) = (
        size(le64(patch, 8)).ok_or_else(truncated)?,
        size(le64(patch, 16)).ok_or_else(truncated)?,
        size(le64(patch, 24)).ok_or_else(|| bad("bsdiff output is too large"))?,
    );
    let rest = &patch[32..];
    let ctrl = rest.get(..ctrl_len).ok_or_else(truncated)?;
    let mut data = rest
        .get(ctrl_len..ctrl_len + data_len)
        .ok_or_else(truncated)?;
    let mut extra = rest.get(ctrl_len + data_len..).ok_or_else(truncated)?;
    let mut new = Vec::with_capacity(new_len);
    let mut old_at: i64 = 0;
    let mut triples = ctrl.as_chunks::<12>().0.iter();
    while new.len() < new_len {
        let t = triples.next().ok_or_else(truncated)?;
        let (add, copy, seek) = (le32(t, 0) as usize, le32(t, 4) as usize, le32(t, 8));
        if add > new_len - new.len() || add > data.len() {
            return Err(bad("bsdiff control runs past its data"));
        }
        let start = new.len();
        new.extend_from_slice(&data[..add]);
        data = &data[add..];
        // Only bytes inside the old file are added to.
        if old_at < 0 {
            return Err(bad("bsdiff seeks before the start of the old file"));
        }
        let from = usize::try_from(old_at).unwrap_or(usize::MAX);
        let combine = add.min(old.len().saturating_sub(from));
        for (n, o) in new[start..start + combine]
            .iter_mut()
            .zip(&old[from..from + combine])
        {
            *n = n.wrapping_add(*o);
        }
        old_at += i64::try_from(add).expect("bounded by the output size");
        if copy > new_len - new.len() || copy > extra.len() {
            return Err(bad("bsdiff control runs past its extra data"));
        }
        new.extend_from_slice(&extra[..copy]);
        extra = &extra[copy..];
        let seek = if seek & 0x8000_0000 != 0 {
            -i64::from(seek & 0x7fff_ffff)
        } else {
            i64::from(seek)
        };
        old_at += seek;
    }
    Ok(new)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ptch(kind: [u8; 4], body: &[u8], stored: usize, base: &[u8], after: &[u8]) -> Vec<u8> {
        let mut p = Vec::new();
        p.extend_from_slice(b"PTCH");
        p.extend_from_slice(&((HEADER + body.len()) as u32).to_le_bytes());
        p.extend_from_slice(&(base.len() as u32).to_le_bytes());
        p.extend_from_slice(&(after.len() as u32).to_le_bytes());
        p.extend_from_slice(b"MD5_");
        p.extend_from_slice(&0x28u32.to_le_bytes());
        p.extend_from_slice(&md5(base));
        p.extend_from_slice(&md5(after));
        p.extend_from_slice(b"XFRM");
        p.extend_from_slice(&((12 + stored) as u32).to_le_bytes());
        p.extend_from_slice(&kind);
        p
    }

    #[test]
    fn bsdiff_with_negative_seek_and_rle() {
        let old = b"hello world, hello moon".to_vec();
        // new = "hellO world" (add 11 over old[0..]), then extra "!!", then seek back to
        // the start and add 5 again: "hello".
        let mut diff = vec![0u8; 11];
        diff[4] = b'O'.wrapping_sub(b'o');
        diff.extend_from_slice(&[0; 5]);
        let mut bsd = b"BSDIFF40".to_vec();
        bsd.extend_from_slice(&24u64.to_le_bytes());
        bsd.extend_from_slice(&16u64.to_le_bytes());
        bsd.extend_from_slice(&18u64.to_le_bytes());
        for v in [11u32, 2, 0x8000_000b, 5, 0, 0] {
            bsd.extend_from_slice(&v.to_le_bytes());
        }
        bsd.extend_from_slice(&diff);
        bsd.extend_from_slice(b"!!");
        let new = b"hellO world!!hello".to_vec();
        assert_eq!(bsdiff(&bsd, &old).unwrap(), new);

        // Plain, then run-length coded.
        let mut p = ptch(*b"BSD0", &bsd, bsd.len(), &old, &new);
        p.extend_from_slice(&bsd);
        assert_eq!(apply(&p, &old).unwrap(), new);
        let mut packed = (bsd.len() as u32).to_le_bytes().to_vec();
        let mut i = 0;
        while i < bsd.len() {
            if bsd[i] == 0 {
                let n = bsd[i..].iter().take(128).take_while(|&&b| b == 0).count();
                packed.push((n - 1) as u8);
                i += n;
            } else {
                let n = bsd[i..].iter().take(128).take_while(|&&b| b != 0).count();
                packed.push(0x80 | (n - 1) as u8);
                packed.extend_from_slice(&bsd[i..i + n]);
                i += n;
            }
        }
        assert!(packed.len() < bsd.len());
        let mut p = ptch(*b"BSD0", &bsd, packed.len(), &old, &new);
        p.extend_from_slice(&packed);
        assert_eq!(apply(&p, &old).unwrap(), new);

        // The wrong base, a damaged result, an unknown type.
        assert!(apply(&p, b"hello world, hello mars").is_err());
        let mut q = ptch(*b"BSD0", &bsd, bsd.len(), &old, b"hellO world!!hellx");
        q.extend_from_slice(&bsd);
        assert!(apply(&q, &old).is_err());
        let mut r = ptch(*b"WHAT", &bsd, bsd.len(), &old, &new);
        r.extend_from_slice(&bsd);
        assert!(apply(&r, &old).is_err());
        // Truncated control data.
        assert!(bsdiff(&bsd[..40], &old).is_err());
    }

    #[test]
    fn copy_takes_the_patch_data() {
        let (old, new) = (b"old contents".to_vec(), b"brand new contents".to_vec());
        let mut p = ptch(*b"COPY", &new, new.len(), &old, &new);
        p.extend_from_slice(&new);
        assert_eq!(apply(&p, &old).unwrap(), new);
    }
}
