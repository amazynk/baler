//! Encrypted Apple disk images (`encrcdsa`, version 2), as `hdiutil create -encryption`
//! writes them: a header naming the data area, chunk size and one or more key blobs. A
//! password key blob is unwrapped with a key derived by PBKDF2-HMAC-SHA1, with the cipher
//! the blob names: 3DES-EDE-CBC in older images, AES-CBC with a 192-bit key in those
//! current macOS writes (seen from macOS 27's `hdiutil`; its 8-byte IV is followed by
//! zeros). Both use PKCS#7 padding: a wrong password fails the padding check. The blob
//! holds the AES key (128 or 256 bits) and an HMAC-SHA1 key. Each data chunk is AES-CBC
//! encrypted with the IV `HMAC-SHA1(hmac key, chunk number as big-endian u32)[..16]`.
//!
//! The decrypted bytes are the image inside (usually a UDIF image with its own `koly`
//! trailer, or a raw disk).
//!
//! Version 1 images (Mac OS X 10.2 and older, `FileVault` 1) keep a 1276-byte header at the
//! end of the file, ending in `cdsaencr` ([`open_v1`]): PBKDF2-HMAC-SHA1 of the password
//! (salt and rounds from the header; vfdecrypt assumes 20 bytes and 1000 rounds, which is
//! what the header holds in practice) gives a 3DES key that unwraps the AES-128 key and
//! the HMAC-SHA1 key, each wrapped as in RFC 3217 (CMS triple-DES key wrap: decrypt with
//! the fixed IV `4adda22c79e82105`, reverse, decrypt again with the first 8 bytes as IV;
//! Apple's variant pads with PKCS#7 at both steps and prefixes the key with 4 bytes). The
//! data is the file before the header, in 4096-byte chunks from offset 0, with the same
//! per-chunk IVs as version 2.
//!
//! Layout per the community documentation of the format (vfdecrypt, dmg2john and
//! libfvde's notes); no code taken.

use std::{io, sync::Arc};

use aes::{Aes128, Aes192, Aes256};
use baler_core::{Error, Result};
use baler_format_volume::{BlockCache, ReadAt, Volume, be32, be64, read_exact_at, read_vec};
use cbc::cipher::{
    BlockModeDecrypt, KeyIvInit,
    block_padding::{NoPadding, Pkcs7},
};
use des::TdesEde3;
use hmac::{Hmac, KeyInit, Mac};
use sha1::Sha1;
use zeroize::Zeroizing;

const NAME: &str = "encrypted dmg";
const WHAT: &str = "this disk image";
/// PBKDF2 rounds refused beyond this (hdiutil uses some hundred thousand).
const MAX_ITERATIONS: u32 = 50_000_000;
const MAX_CHUNK: u32 = 1 << 20;
/// The ciphers a key blob is wrapped with, by their CSSM numbers.
const ALG_3DES: u32 = 17;
const ALG_AES: u32 = 0x8000_0001;

fn bad(what: impl std::fmt::Display) -> Error {
    Error::corrupt(NAME, what)
}

/// Whether `vol` starts with an `encrcdsa` header.
#[must_use]
pub fn probe(vol: &dyn ReadAt) -> bool {
    let mut b = [0u8; 12];
    read_exact_at(vol, 0, &mut b, NAME).is_ok() && &b[..8] == b"encrcdsa"
}

/// Whether `vol` ends with a version 1 (`cdsaencr`) trailer.
#[must_use]
pub fn probe_v1(vol: &dyn ReadAt) -> bool {
    let mut b = [0u8; 8];
    vol.size()
        .checked_sub(8)
        .is_some_and(|at| read_exact_at(vol, at, &mut b, NAME).is_ok() && &b == b"cdsaencr")
}

enum Cipher {
    Aes128(Zeroizing<[u8; 16]>),
    Aes256(Zeroizing<[u8; 32]>),
}

/// The decrypted image: chunks decrypted on demand, through a small cache.
struct Decrypted {
    data: Volume,
    offset: u64,
    chunk: u64,
    size: u64,
    cipher: Cipher,
    mac: Hmac<Sha1>,
    cache: BlockCache,
}

/// The version 1 header's size, at the end of the file.
const V1_HEADER: u64 = 1276;
/// The fixed IV of the first unwrapping step (RFC 3217).
const CMS_IV: [u8; 8] = [0x4a, 0xdd, 0xa2, 0x2c, 0x79, 0xe8, 0x21, 0x05];

/// Opens a version 1 encrypted image (`cdsaencr` trailer) with `password`.
pub fn open_v1(vol: Volume, password: Option<&[u8]>) -> Result<Volume> {
    let total = vol.size();
    let start = total
        .checked_sub(V1_HEADER)
        .ok_or_else(|| bad("image shorter than its header"))?;
    let h = read_vec(&*vol, start, V1_HEADER, NAME)?;
    if &h[h.len() - 8..] != b"cdsaencr" {
        return Err(bad("no cdsaencr trailer"));
    }
    let Some(password) = password else {
        return Err(Error::password_required(WHAT));
    };
    // vfdecrypt ignores these fields and uses 1000 rounds and a 20-byte salt; take them
    // from the header when they are plausible.
    let iterations = match be32(&h, 0x30) {
        0 => 1000,
        n if n > MAX_ITERATIONS => return Err(bad("bad key derivation parameters")),
        n => n,
    };
    let salt_len = match be32(&h, 0x34) as usize {
        n @ 1..=48 => n,
        _ => 20,
    };
    let mut kek = Zeroizing::new([0u8; 24]);
    pbkdf2::pbkdf2::<Hmac<Sha1>>(password, &h[0x38..0x38 + salt_len], iterations, &mut *kek)
        .map_err(|_| bad("key derivation failed"))?;
    let wrapped = |len_at: usize, at: usize, max: usize, default: usize| {
        let len = match be32(&h, len_at) as usize {
            n if n >= 24 && n <= max && n % 8 == 0 => n,
            _ => default,
        };
        &h[at..at + len]
    };
    let aes = cms_unwrap(&kek, wrapped(0x88, 0x8c, 296, 40))?;
    let hmac_key = cms_unwrap(&kek, wrapped(0x1b4, 0x1b8, 300, 48))?;
    if aes.len() != 16 || hmac_key.len() != 20 {
        return Err(Error::wrong_password_or_corrupt(WHAT));
    }
    let mac =
        <Hmac<Sha1> as KeyInit>::new_from_slice(&hmac_key).map_err(|_| bad("bad HMAC key"))?;
    Ok(Arc::new(Decrypted {
        data: baler_format_volume::Slice::volume(vol, 0, start),
        offset: 0,
        chunk: 4096,
        size: start,
        cipher: Cipher::Aes128(Zeroizing::new(aes[..].try_into().expect("16 bytes"))),
        mac,
        cache: BlockCache::new(16),
    }))
}

/// Apple's RFC 3217 triple-DES key unwrap (PKCS#7 padding at both steps, a 4-byte prefix
/// before the key). Bad padding means a wrong password.
fn cms_unwrap(kek: &[u8; 24], wrapped: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
    let wrong = || Error::wrong_password_or_corrupt(WHAT);
    let mut temp = Zeroizing::new(wrapped.to_vec());
    let len = cbc::Decryptor::<TdesEde3>::new_from_slices(kek, &CMS_IV)
        .map_err(|_| bad("bad key"))?
        .decrypt_padded::<Pkcs7>(&mut temp)
        .map_err(|_| wrong())?
        .len();
    temp.truncate(len);
    temp.reverse();
    if temp.len() < 16 || temp.len() % 8 != 0 {
        return Err(wrong());
    }
    let (iv, body) = temp.split_at_mut(8);
    let len = cbc::Decryptor::<TdesEde3>::new_from_slices(kek, iv)
        .map_err(|_| bad("bad key"))?
        .decrypt_padded::<Pkcs7>(body)
        .map_err(|_| wrong())?
        .len();
    if len < 4 {
        return Err(wrong());
    }
    Ok(Zeroizing::new(body[4..len].to_vec()))
}

/// Opens an encrypted image whose header is at the start of `vol`, with `password`.
pub fn open(vol: Volume, password: Option<&[u8]>) -> Result<Volume> {
    open_header(&*vol.clone(), vol, false, password)
}

/// Opens an encrypted sparse bundle: `header` is its `token` file, `data` its bands,
/// encrypted chunks from the first byte. The token's data offset is not used (macOS writes
/// the token's own length there), and its data size only when it has one (macOS writes
/// zero: the bands are the disk).
pub fn open_parts(header: &dyn ReadAt, data: Volume, password: Option<&[u8]>) -> Result<Volume> {
    open_header(header, data, true, password)
}

/// Opens the image whose header is `header` and whose chunks are in `data`: where the
/// header says, or with `whole` all of `data`.
fn open_header(
    header: &dyn ReadAt,
    data: Volume,
    whole: bool,
    password: Option<&[u8]>,
) -> Result<Volume> {
    let h = read_vec(header, 0, 76, NAME)?;
    if &h[..8] != b"encrcdsa" {
        return Err(bad("no encrcdsa header"));
    }
    if be32(&h, 8) != 2 {
        return Err(Error::Unsupported(format!(
            "encrypted DMG version {}",
            be32(&h, 8)
        )));
    }
    let key_bits = be32(&h, 24);
    let chunk = be32(&h, 52);
    let (size, offset) = match (whole, be64(&h, 56)) {
        (true, 0) => (data.size(), 0),
        (true, size) => (size, 0),
        (false, size) => (size, be64(&h, 64)),
    };
    if !matches!(key_bits, 128 | 256) {
        return Err(Error::Unsupported(format!(
            "{key_bits}-bit encrypted DMG images"
        )));
    }
    if chunk == 0 || chunk % 16 != 0 || chunk > MAX_CHUNK {
        return Err(bad("bad chunk size"));
    }
    let count = be32(&h, 72).min(16);
    let mut passwords = 0;
    let mut last = None;
    for i in 0..u64::from(count) {
        let e = read_vec(header, 76 + i * 20, 20, NAME)?;
        // Type 1: a password key blob (type 2 is a certificate's).
        if be32(&e, 0) != 1 {
            continue;
        }
        passwords += 1;
        let Some(password) = password else {
            return Err(Error::password_required(WHAT));
        };
        let blob = read_vec(header, be64(&e, 4), be64(&e, 12).min(1024), NAME)?;
        match unwrap(&blob, password, key_bits) {
            Ok((cipher, mac)) => {
                return Ok(Arc::new(Decrypted {
                    data,
                    offset,
                    chunk: u64::from(chunk),
                    size,
                    cipher,
                    mac,
                    cache: BlockCache::new(16),
                }));
            }
            Err(e) => last = Some(e),
        }
    }
    if passwords == 0 {
        return Err(Error::Unsupported(
            "encrypted DMG images without a password key (certificate only)".into(),
        ));
    }
    Err(last.unwrap_or_else(|| Error::wrong_password(WHAT)))
}

/// Unwraps a password key blob: the AES key and the HMAC key for chunk IVs.
fn unwrap(b: &[u8], password: &[u8], key_bits: u32) -> Result<(Cipher, Hmac<Sha1>)> {
    if b.len() < 104 {
        return Err(bad("short key blob header"));
    }
    let iterations = be32(b, 8);
    let salt_len = be32(b, 12) as usize;
    let iv_len = be32(b, 48) as usize;
    let wrapped_len = be32(b, 100) as usize;
    if be32(b, 0) != 103 {
        return Err(Error::Unsupported(format!(
            "encrypted DMG key derivation {}",
            be32(b, 0)
        )));
    }
    if iterations == 0 || iterations > MAX_ITERATIONS || salt_len > 32 || iv_len < 8 {
        return Err(bad("bad key derivation parameters"));
    }
    let wrapped = b
        .get(104..104 + wrapped_len)
        .filter(|w| !w.is_empty() && w.len() % 8 == 0)
        .ok_or_else(|| bad("bad wrapped key"))?;
    // The cipher the blob is wrapped with, and its key size.
    let (wrap_bits, wrap_alg) = (be32(b, 84), be32(b, 88));
    if !matches!(
        (wrap_alg, wrap_bits),
        (ALG_3DES, 192) | (ALG_AES, 128 | 192 | 256)
    ) {
        return Err(Error::Unsupported(format!(
            "encrypted DMG key wrapping {wrap_alg:#x} with {wrap_bits}-bit keys"
        )));
    }
    let mut kek = Zeroizing::new([0u8; 32]);
    let kek = &mut kek[..wrap_bits as usize / 8];
    pbkdf2::pbkdf2::<Hmac<Sha1>>(password, &b[16..16 + salt_len], iterations, kek)
        .map_err(|_| bad("key derivation failed"))?;
    let mut buf = Zeroizing::new(wrapped.to_vec());
    // The IV field is 32 bytes, zero after the IV: AES takes its first 16.
    let iv = &b[52..68];
    let unpadded = match (wrap_alg, wrap_bits) {
        (ALG_3DES, _) => cbc::Decryptor::<TdesEde3>::new_from_slices(kek, &iv[..8])
            .map(|d| d.decrypt_padded::<Pkcs7>(&mut buf).map(<[u8]>::len)),
        (_, 128) => cbc::Decryptor::<Aes128>::new_from_slices(kek, iv)
            .map(|d| d.decrypt_padded::<Pkcs7>(&mut buf).map(<[u8]>::len)),
        (_, 192) => cbc::Decryptor::<Aes192>::new_from_slices(kek, iv)
            .map(|d| d.decrypt_padded::<Pkcs7>(&mut buf).map(<[u8]>::len)),
        _ => cbc::Decryptor::<Aes256>::new_from_slices(kek, iv)
            .map(|d| d.decrypt_padded::<Pkcs7>(&mut buf).map(<[u8]>::len)),
    };
    let len = unpadded
        .map_err(|_| bad("bad key"))?
        .map_err(|_| Error::wrong_password_or_corrupt(WHAT))?;
    let plain = &buf[..len];
    let aes_len = key_bits as usize / 8;
    if plain.len() < aes_len + 20 {
        return Err(Error::wrong_password_or_corrupt(WHAT));
    }
    let cipher = if aes_len == 16 {
        Cipher::Aes128(Zeroizing::new(plain[..16].try_into().expect("16 bytes")))
    } else {
        Cipher::Aes256(Zeroizing::new(plain[..32].try_into().expect("32 bytes")))
    };
    let mac = <Hmac<Sha1> as KeyInit>::new_from_slice(&plain[aes_len..aes_len + 20])
        .map_err(|_| bad("bad HMAC key"))?;
    Ok((cipher, mac))
}

impl Decrypted {
    fn decrypt(&self, index: u64) -> Result<Vec<u8>> {
        let at = index
            .checked_mul(self.chunk)
            .and_then(|o| o.checked_add(self.offset))
            .ok_or_else(|| bad("chunk out of range"))?;
        let mut buf = vec![0u8; self.chunk as usize];
        // The last chunk may be cut short by a truncated file: what is there decrypts.
        let have = usize::try_from(self.data.size().saturating_sub(at))
            .unwrap_or(usize::MAX)
            .min(buf.len());
        let have = have / 16 * 16;
        if have == 0 {
            return Err(bad("data past the end of the image"));
        }
        read_exact_at(&*self.data, at, &mut buf[..have], NAME)?;
        let mut mac = self.mac.clone();
        mac.update(
            &u32::try_from(index)
                .map_err(|_| bad("too many chunks"))?
                .to_be_bytes(),
        );
        let iv: [u8; 16] = mac.finalize().into_bytes()[..16]
            .try_into()
            .expect("16 bytes");
        let blocks = &mut buf[..have];
        let result = match &self.cipher {
            Cipher::Aes128(k) => cbc::Decryptor::<Aes128>::new_from_slices(&**k, &iv)
                .map(|d| d.decrypt_padded::<NoPadding>(blocks).map(|_| ())),
            Cipher::Aes256(k) => cbc::Decryptor::<Aes256>::new_from_slices(&**k, &iv)
                .map(|d| d.decrypt_padded::<NoPadding>(blocks).map(|_| ())),
        };
        result
            .map_err(|_| bad("bad key"))?
            .map_err(|_| bad("bad chunk"))?;
        buf.truncate(have);
        Ok(buf)
    }
}

impl ReadAt for Decrypted {
    fn read_at(&self, offset: u64, buf: &mut [u8]) -> io::Result<usize> {
        if offset >= self.size || buf.is_empty() {
            return Ok(0);
        }
        let index = offset / self.chunk;
        let within = (offset % self.chunk) as usize;
        let data = self
            .cache
            .get(index, || self.decrypt(index))
            .map_err(io::Error::other)?;
        let n = buf
            .len()
            .min(data.len().saturating_sub(within))
            .min(usize::try_from(self.size - offset).unwrap_or(usize::MAX));
        if n == 0 {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "encrypted image is truncated",
            ));
        }
        buf[..n].copy_from_slice(&data[within..within + n]);
        Ok(n)
    }

    fn size(&self) -> u64 {
        self.size
    }
}
