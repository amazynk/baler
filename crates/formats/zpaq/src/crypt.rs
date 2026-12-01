//! Encrypted archives (`zpaq -key`), after zpaq.cpp and libzpaq 7.15 (public domain): the
//! file starts with a 32-byte random salt (its first byte never `z` or `7`, so it cannot
//! pass for a plain archive); the key is scrypt (N = 16384, r = 8, p = 1, 32 bytes) of
//! `SHA-256(password)` with that salt; each byte after the salt is combined by XOR with
//! AES-256 in CTR mode, block `i` of the file (counting the salt) being
//! AES(salt[0..8] ++ BE64(i)).

use std::io::{self, Read};

use aes::cipher::{BlockCipherEncrypt, KeyInit};
use baler_core::{Error, io::BlobReader};
use sha2::{Digest, Sha256};

/// Bytes of salt at the start of an encrypted archive.
pub const SALT_LEN: usize = 32;

/// Whether `head` could start an encrypted archive (nothing else tells).
#[must_use]
pub fn plausible(head: &[u8]) -> bool {
    head.len() >= SALT_LEN + 4 && head[0] != b'z' && head[0] != b'7'
}

/// zpaq's `stretchKey(SHA-256(password), salt)`.
pub(crate) fn key(password: &[u8], salt: &[u8; SALT_LEN]) -> [u8; 32] {
    let hashed: [u8; 32] = Sha256::digest(password).into();
    let params = scrypt::Params::new(14, 8, 1).expect("valid scrypt parameters");
    let mut key = [0u8; 32];
    scrypt::scrypt(&hashed, salt, &params, &mut key).expect("32-byte output");
    key
}

/// AES-256-CTR as zpaq's `AES_CTR`: keystream byte `p` (an offset in the file) is byte
/// `p % 16` of AES(iv ++ BE64(p / 16)).
pub(crate) struct Ctr {
    cipher: aes::Aes256,
    iv: [u8; 8],
}

impl Ctr {
    pub(crate) fn new(key: &[u8; 32], salt: &[u8; SALT_LEN]) -> Self {
        Self {
            cipher: aes::Aes256::new_from_slice(key).expect("32-byte key"),
            iv: salt[..8].try_into().expect("8 bytes"),
        }
    }

    /// Keystream block `i`.
    fn block(&self, i: u64) -> aes::Block {
        let mut block = aes::Block::default();
        block[..8].copy_from_slice(&self.iv);
        block[8..].copy_from_slice(&i.to_be_bytes());
        self.cipher.encrypt_block(&mut block);
        block
    }

    /// XORs `buf`, which sits at file offset `offset`, with the keystream.
    pub(crate) fn apply(&self, buf: &mut [u8], offset: u64) {
        let mut done = 0;
        while done < buf.len() {
            let pos = offset + done as u64;
            let block = self.block(pos / 16);
            let skip = (pos % 16) as usize;
            let n = (16 - skip).min(buf.len() - done);
            for (b, k) in buf[done..done + n].iter_mut().zip(&block[skip..skip + n]) {
                *b ^= k;
            }
            done += n;
        }
    }
}

/// The decrypted archive after the salt, read front to back.
pub(crate) struct Decrypting {
    pub(crate) src: std::io::Take<BlobReader>,
    pub(crate) ctr: Ctr,
    /// File offset of the next byte.
    pub(crate) pos: u64,
}

impl Read for Decrypting {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let n = self.src.read(buf)?;
        self.ctr.apply(&mut buf[..n], self.pos);
        self.pos += n as u64;
        Ok(n)
    }
}

/// Whether decrypted data starts like an archive (zpaq's password test).
pub(crate) fn starts_right(head: &[u8]) -> bool {
    head.starts_with(b"7kSt") || (head.len() >= 4 && head.starts_with(b"zPQ") && head[3] >= 1)
}

pub(crate) fn wrong() -> Error {
    Error::wrong_password("this ZPAQ archive")
}

#[cfg(test)]
pub(crate) fn encrypt(plain: &[u8], password: &[u8], salt: [u8; SALT_LEN]) -> Vec<u8> {
    let ctr = Ctr::new(&key(password, &salt), &salt);
    let mut out = salt.to_vec();
    let mut body = plain.to_vec();
    ctr.apply(&mut body, SALT_LEN as u64);
    out.extend_from_slice(&body);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    /// FIPS-197 appendix C.3 (AES-256), as zpaq's counter block for iv 0011..77, i =
    /// 0x8899aabbccddeeff.
    #[test]
    fn aes_block_matches_fips_197() {
        let key: [u8; 32] = std::array::from_fn(|i| i as u8);
        let mut salt = [0u8; SALT_LEN];
        salt[..8].copy_from_slice(&[0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77]);
        let ctr = Ctr::new(&key, &salt);
        assert_eq!(
            ctr.block(0x8899_aabb_ccdd_eeff)[..],
            [
                0x8e, 0xa2, 0xb7, 0xca, 0x51, 0x67, 0x45, 0xbf, 0xea, 0xfc, 0x49, 0x90, 0x4b, 0x49,
                0x60, 0x89
            ]
        );
        // Unaligned pieces give the same keystream.
        let mut whole = [0u8; 40];
        ctr.apply(&mut whole, 37);
        let mut parts = [0u8; 40];
        ctr.apply(&mut parts[..5], 37);
        ctr.apply(&mut parts[5..], 42);
        assert_eq!(whole, parts);
    }
}
