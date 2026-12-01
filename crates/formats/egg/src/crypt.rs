//! EGG's encryption: traditional zip encryption, AES-128/256 in `WinZip` AE-2 style (CTR
//! with a little-endian counter from 1) and LEA-128/256 (the Korean standard block
//! cipher, KS X 3246) in CTR with a big-endian counter from 0. AES and LEA keys come from
//! PBKDF2-HMAC-SHA1 (1000 rounds) over the per-file salt, which also yields a two-byte
//! password check. CTR keystreams are addressed by byte offset, so each block of a file
//! decrypts on its own.

use aes::{
    Aes128, Aes256,
    cipher::{Array, BlockCipherEncrypt, KeyInit},
};
use baler_core::{Error, Result};
use baler_format_legacy::zipcrypto::Keys;
use hmac::Hmac;
use sha1::Sha1;
use zeroize::Zeroizing;

/// How a file is encrypted, from its Encrypt Info sub-header.
#[derive(Debug, Clone)]
pub(crate) enum Scheme {
    /// The 12-byte header and the CRC whose top byte checks the password.
    Zip { header: [u8; 12], crc: u32 },
    /// Method 1/2 (AES) or 5/6 (LEA), with the salt and password check.
    Ctr {
        lea: bool,
        key_len: usize,
        salt: Vec<u8>,
        check: [u8; 2],
    },
}

impl Scheme {
    /// Parses the Encrypt Info payload (method byte first).
    pub(crate) fn parse(data: &[u8]) -> Result<Self> {
        let bad = || Error::corrupt("egg", "bad encryption header");
        let (&method, rest) = data.split_first().ok_or_else(bad)?;
        let ctr = |lea: bool, key_len: usize| -> Result<Self> {
            let salt_len = key_len / 2;
            if rest.len() < salt_len + 2 {
                return Err(bad());
            }
            Ok(Self::Ctr {
                lea,
                key_len,
                salt: rest[..salt_len].to_vec(),
                check: [rest[salt_len], rest[salt_len + 1]],
            })
        };
        match method {
            0 if rest.len() >= 16 => Ok(Self::Zip {
                header: rest[..12].try_into().expect("12 bytes"),
                crc: u32::from_le_bytes(rest[12..16].try_into().expect("4 bytes")),
            }),
            1 => ctr(false, 16),
            2 => ctr(false, 32),
            5 => ctr(true, 16),
            6 => ctr(true, 32),
            0 => Err(bad()),
            m => Err(Error::Unsupported(format!("EGG encryption method {m}"))),
        }
    }

    pub(crate) fn name(&self) -> &'static str {
        match self {
            Self::Zip { .. } => "ZipCrypto",
            Self::Ctr {
                lea: false,
                key_len: 16,
                ..
            } => "AES-128",
            Self::Ctr { lea: false, .. } => "AES-256",
            Self::Ctr {
                lea: true,
                key_len: 16,
                ..
            } => "LEA-128",
            Self::Ctr { lea: true, .. } => "LEA-256",
        }
    }

    /// The cipher for `password`, or `None` when the password check fails.
    pub(crate) fn unlock(&self, password: &[u8]) -> Option<Cipher> {
        match self {
            Self::Zip { header, crc } => {
                let mut keys = Keys::new(password);
                (keys.header(header) == (crc >> 24) as u8).then_some(Cipher::Zip(keys))
            }
            Self::Ctr {
                lea,
                key_len,
                salt,
                check,
            } => {
                let mut out = Zeroizing::new(vec![0u8; key_len * 2 + 2]);
                pbkdf2::pbkdf2::<Hmac<Sha1>>(password, salt, 1000, &mut out).ok()?;
                if out[key_len * 2..] != check[..] {
                    return None;
                }
                let key = &out[..*key_len];
                Some(if *lea {
                    Cipher::Lea(Box::new(Lea::new(key)))
                } else if *key_len == 16 {
                    Cipher::Aes128(Box::new(Aes128::new_from_slice(key).ok()?))
                } else {
                    Cipher::Aes256(Box::new(Aes256::new_from_slice(key).ok()?))
                })
            }
        }
    }
}

/// An unlocked cipher.
#[derive(Clone)]
pub(crate) enum Cipher {
    /// The keys right after the file's header: data decrypts from here, in order.
    Zip(Keys),
    Aes128(Box<Aes128>),
    Aes256(Box<Aes256>),
    Lea(Box<Lea>),
}

impl std::fmt::Debug for Cipher {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Cipher")
    }
}

impl Cipher {
    /// The 16-byte keystream block number `n` of a CTR cipher.
    fn keystream(&self, n: u64) -> [u8; 16] {
        match self {
            Self::Aes128(c) => aes_block(&**c, n),
            Self::Aes256(c) => aes_block(&**c, n),
            Self::Lea(c) => {
                let mut counter = [0u8; 16];
                counter[8..].copy_from_slice(&n.to_be_bytes());
                c.encrypt(counter)
            }
            Self::Zip(_) => [0; 16],
        }
    }

    /// Decrypts `buf`, which starts `offset` bytes into the file's encrypted data (CTR);
    /// zip encryption ignores `offset` and continues from where it was.
    pub(crate) fn apply(&mut self, offset: u64, buf: &mut [u8]) {
        if let Self::Zip(keys) = self {
            keys.decrypt(buf);
            return;
        }
        let mut at = offset;
        let mut i = 0;
        while i < buf.len() {
            let block = self.keystream(at / 16);
            let skip = (at % 16) as usize;
            let n = (16 - skip).min(buf.len() - i);
            for (b, k) in buf[i..i + n].iter_mut().zip(&block[skip..skip + n]) {
                *b ^= k;
            }
            i += n;
            at += n as u64;
        }
    }
}

/// `WinZip`'s AES-CTR: the counter is a little-endian 128-bit number starting at 1.
fn aes_block<C>(c: &C, n: u64) -> [u8; 16]
where
    C: BlockCipherEncrypt + aes::cipher::BlockSizeUser<BlockSize = aes::cipher::consts::U16>,
{
    let mut counter = [0u8; 16];
    counter[..8].copy_from_slice(&(n + 1).to_le_bytes());
    let mut block = Array::from(counter);
    c.encrypt_block(&mut block);
    block.into()
}

const DELTA: [u32; 8] = [
    0xc3ef_e9db,
    0x4462_6b02,
    0x79e2_7c8a,
    0x78df_30ec,
    0x715e_a49e,
    0xc785_da0a,
    0xe04e_f22a,
    0xe5c4_0957,
];

/// LEA (KS X 3246) with a 128- or 256-bit key, encryption only (CTR needs no more).
#[derive(Clone)]
pub(crate) struct Lea {
    round_keys: Zeroizing<Vec<[u32; 6]>>,
}

impl Lea {
    pub(crate) fn new(key: &[u8]) -> Self {
        let mut t: Vec<u32> = key
            .as_chunks::<4>()
            .0
            .iter()
            .map(|c| u32::from_le_bytes(*c))
            .collect();
        let mut rk = Vec::new();
        if t.len() == 4 {
            for i in 0..24u32 {
                let d = DELTA[(i % 4) as usize];
                t[0] = t[0].wrapping_add(d.rotate_left(i)).rotate_left(1);
                t[1] = t[1].wrapping_add(d.rotate_left(i + 1)).rotate_left(3);
                t[2] = t[2].wrapping_add(d.rotate_left(i + 2)).rotate_left(6);
                t[3] = t[3].wrapping_add(d.rotate_left(i + 3)).rotate_left(11);
                rk.push([t[0], t[1], t[2], t[1], t[3], t[1]]);
            }
        } else {
            let rot = [1, 3, 6, 11, 13, 17];
            for i in 0..32u32 {
                let d = DELTA[(i % 8) as usize];
                let mut k = [0u32; 6];
                for (j, r) in rot.iter().enumerate() {
                    let at = (6 * i as usize + j) % 8;
                    t[at] = t[at]
                        .wrapping_add(d.rotate_left(i + j as u32))
                        .rotate_left(*r);
                    k[j] = t[at];
                }
                rk.push(k);
            }
        }
        Self {
            round_keys: Zeroizing::new(rk),
        }
    }

    pub(crate) fn encrypt(&self, block: [u8; 16]) -> [u8; 16] {
        let mut x: [u32; 4] = std::array::from_fn(|i| {
            u32::from_le_bytes(block[i * 4..i * 4 + 4].try_into().expect("4"))
        });
        for k in self.round_keys.iter() {
            x = [
                ((x[0] ^ k[0]).wrapping_add(x[1] ^ k[1])).rotate_left(9),
                ((x[1] ^ k[2]).wrapping_add(x[2] ^ k[3])).rotate_right(5),
                ((x[2] ^ k[4]).wrapping_add(x[3] ^ k[5])).rotate_right(3),
                x[0],
            ];
        }
        let mut out = [0u8; 16];
        for (i, w) in x.iter().enumerate() {
            out[i * 4..i * 4 + 4].copy_from_slice(&w.to_le_bytes());
        }
        out
    }
}

#[cfg(test)]
mod tests {
    use super::Lea;

    fn hex(s: &str) -> Vec<u8> {
        s.split_whitespace()
            .map(|b| u8::from_str_radix(b, 16).unwrap())
            .collect()
    }

    /// KS X 3246 Appendix A.
    #[test]
    fn lea_test_vectors() {
        let key = hex("0f 1e 2d 3c 4b 5a 69 78 87 96 a5 b4 c3 d2 e1 f0");
        let plain = hex("10 11 12 13 14 15 16 17 18 19 1a 1b 1c 1d 1e 1f");
        let lea = Lea::new(&key);
        assert_eq!(
            lea.encrypt(plain.try_into().unwrap()).to_vec(),
            hex("9f c8 4e 35 28 c6 c6 18 55 32 c7 a7 04 64 8b fd")
        );
        let key = hex("0f 1e 2d 3c 4b 5a 69 78 87 96 a5 b4 c3 d2 e1 f0 \
             f0 e1 d2 c3 b4 a5 96 87 78 69 5a 4b 3c 2d 1e 0f");
        let plain = hex("30 31 32 33 34 35 36 37 38 39 3a 3b 3c 3d 3e 3f");
        assert_eq!(
            Lea::new(&key).encrypt(plain.try_into().unwrap()).to_vec(),
            hex("d6 51 af f6 47 b1 89 c1 3a 89 00 ca 27 f9 e1 97")
        );
    }
}
