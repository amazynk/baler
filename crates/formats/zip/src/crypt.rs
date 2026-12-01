//! Zip encryption: traditional PKWARE encryption ("`ZipCrypto`", APPNOTE 6.1) and `WinZip` AES
//! (AE-1/AE-2, <https://www.winzip.com/en/support/aes-encryption/>).
//!
//! `WinZip` AES derives an AES key, an HMAC-SHA1 key and a 2-byte password verifier from the
//! password and a per-entry salt with PBKDF2-HMAC-SHA1 (1000 rounds). The data is AES-CTR
//! with a little-endian counter starting at 1, followed by the first 10 bytes of the
//! HMAC-SHA1 of the ciphertext. AE-1 also keeps the plaintext CRC-32; AE-2 stores 0 there.
//! [`AesCore`] is shared by reading and writing.

use std::io::{self, Cursor, Read, Write};

use aes::cipher::{BlockCipherEncrypt, KeyInit};
use baler_core::{Error, Result};
use hmac::{Hmac, Mac};
use sha1::Sha1;
use zeroize::{Zeroize, Zeroizing};

use crate::raw;

/// `WinZip` AES extra field.
pub(crate) const AES_EXTRA: u16 = 0x9901;
/// Compression method recorded for AES entries; the real one is in [`AES_EXTRA`].
pub(crate) const AES_METHOD: u16 = 99;
const ITERATIONS: u32 = 1000;
const VERIFIER_LEN: usize = 2;
pub(crate) const TAG_LEN: usize = 10;
/// AES entries with less ciphertext than this are authenticated before any byte is
/// decrypted; larger ones stream, and their tag is checked before end of data is reported.
const BUFFER_LIMIT: u64 = 8 << 20;
/// Keystream blocks generated per AES call, so the cipher can pipeline them.
const BATCH: usize = 32;

const WRONG_OR_CORRUPT: &str = "wrong password or corrupt data";

/// How one entry is encrypted.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Encryption {
    None,
    ZipCrypto,
    Aes(AesInfo),
}

/// The contents of a `WinZip` AES extra field.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct AesInfo {
    /// 1 (AE-1, CRC kept) or 2 (AE-2, CRC 0).
    pub version: u16,
    /// 1, 2, 3: AES-128, -192, -256.
    pub strength: u8,
    /// The actual compression method.
    pub method: u16,
}

impl AesInfo {
    fn key_len(self) -> usize {
        8 + 8 * usize::from(self.strength)
    }

    pub(crate) fn salt_len(self) -> usize {
        self.key_len() / 2
    }

    /// Bytes the encryption adds: salt, verifier and tag.
    pub(crate) fn overhead(self) -> u64 {
        (self.salt_len() + VERIFIER_LEN + TAG_LEN) as u64
    }
}

impl Encryption {
    /// Classifies an entry from its general purpose flags, method and extra fields.
    pub(crate) fn of(flags: u16, method: u16, extra: &[u8]) -> Result<Self> {
        if flags & 1 == 0 {
            return Ok(Self::None);
        }
        if flags & (1 << 6) != 0 {
            return Err(Error::Unsupported("PKWARE strong encryption".into()));
        }
        if flags & (1 << 13) != 0 {
            return Err(Error::Unsupported(
                "encrypted zip central directories".into(),
            ));
        }
        if method == AES_METHOD {
            return aes_extra(extra)?
                .map(Self::Aes)
                .ok_or_else(|| corrupt("AES entry without its 0x9901 extra field"));
        }
        Ok(Self::ZipCrypto)
    }
}

/// Finds and checks the `WinZip` AES extra field.
pub(crate) fn aes_extra(extra: &[u8]) -> Result<Option<AesInfo>> {
    let Some((_, body, _)) = raw::extra_fields(extra).find(|(id, ..)| *id == AES_EXTRA) else {
        return Ok(None);
    };
    if body.len() < 7 {
        return Err(corrupt("truncated AES extra field"));
    }
    let version = u16::from_le_bytes([body[0], body[1]]);
    if &body[2..4] != b"AE" {
        return Err(corrupt("AES extra field has an unknown vendor"));
    }
    let strength = body[4];
    if !(1..=3).contains(&strength) {
        return Err(corrupt(format!("AES strength {strength}")));
    }
    if !(1..=2).contains(&version) {
        return Err(Error::Unsupported(format!("WinZip AES version {version}")));
    }
    Ok(Some(AesInfo {
        version,
        strength,
        method: u16::from_le_bytes([body[5], body[6]]),
    }))
}

/// Appends an AES extra field.
pub(crate) fn put_aes_extra(extra: &mut Vec<u8>, info: AesInfo) {
    extra.extend_from_slice(&AES_EXTRA.to_le_bytes());
    extra.extend_from_slice(&7u16.to_le_bytes());
    extra.extend_from_slice(&info.version.to_le_bytes());
    extra.extend_from_slice(b"AE");
    extra.push(info.strength);
    extra.extend_from_slice(&info.method.to_le_bytes());
}

/// Constant-time equality, so timing does not reveal how much of a check value matched.
fn same(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len()
        && std::hint::black_box(a.iter().zip(b).fold(0, |d, (x, y)| d | (x ^ y))) == 0
}

fn corrupt(detail: impl std::fmt::Display) -> Error {
    Error::corrupt("zip", detail)
}

/// Named by the caller, which knows the entry (see `named`).
fn wrong_password() -> Error {
    Error::wrong_password("the zip entry")
}

// ------------------------------------------------------------------------------- `ZipCrypto`

/// The three 32-bit keys of traditional PKWARE encryption.
struct Keys([u32; 3]);

impl Keys {
    fn new(password: &[u8]) -> Self {
        let mut keys = Self([0x1234_5678, 0x2345_6789, 0x3456_7890]);
        for &b in password {
            keys.update(b);
        }
        keys
    }

    fn update(&mut self, plain: u8) {
        let k = &mut self.0;
        k[0] = crc32_byte(k[0], plain);
        k[1] = k[1]
            .wrapping_add(k[0] & 0xFF)
            .wrapping_mul(134_775_813)
            .wrapping_add(1);
        k[2] = crc32_byte(k[2], (k[1] >> 24) as u8);
    }

    fn stream_byte(&self) -> u8 {
        let t = (self.0[2] | 2) & 0xFFFF;
        ((t * (t ^ 1)) >> 8) as u8
    }

    fn decrypt(&mut self, data: &mut [u8]) {
        for b in data {
            *b ^= self.stream_byte();
            self.update(*b);
        }
    }
}

impl Drop for Keys {
    fn drop(&mut self) {
        self.0.zeroize();
    }
}

/// One byte of the reflected CRC-32 (polynomial 0xEDB88320) without final inversion.
fn crc32_byte(crc: u32, b: u8) -> u32 {
    const TABLE: [u32; 256] = {
        let mut t = [0; 256];
        let mut n = 0;
        while n < 256 {
            let mut c = n as u32;
            let mut k = 0;
            while k < 8 {
                c = if c & 1 != 0 {
                    (c >> 1) ^ 0xEDB8_8320
                } else {
                    c >> 1
                };
                k += 1;
            }
            t[n] = c;
            n += 1;
        }
        t
    };
    (crc >> 8) ^ TABLE[((crc ^ u32::from(b)) & 0xFF) as usize]
}

/// The values the last byte of a `ZipCrypto` header may take for a correct password: the high
/// byte of the CRC-32, or with a data descriptor (flag bit 3) the high byte of the DOS time
/// as Info-ZIP writes it. Both are accepted then, as `PKZIP` checks the CRC.
pub(crate) fn zipcrypto_checks(flags: u16, crc: u32, dos_time: u16) -> [u8; 2] {
    let by_crc = (crc >> 24) as u8;
    if flags & 8 != 0 {
        [by_crc, (dos_time >> 8) as u8]
    } else {
        [by_crc; 2]
    }
}

/// Decrypts traditional PKWARE encryption. Its only check is one header byte, so a wrong
/// password gets past it 1 time in 256; the entry's CRC-32 catches that.
pub(crate) struct ZipCryptoReader<R> {
    inner: R,
    keys: Keys,
}

impl<R: Read> ZipCryptoReader<R> {
    pub(crate) fn new(mut inner: R, password: &[u8], checks: [u8; 2]) -> Result<Self> {
        let mut header = [0u8; 12];
        inner
            .read_exact(&mut header)
            .map_err(|_| corrupt("truncated encryption header"))?;
        let mut keys = Keys::new(password);
        keys.decrypt(&mut header);
        if !checks.contains(&header[11]) {
            return Err(wrong_password());
        }
        Ok(Self { inner, keys })
    }
}

impl<R: Read> Read for ZipCryptoReader<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let n = self.inner.read(buf)?;
        self.keys.decrypt(&mut buf[..n]);
        Ok(n)
    }
}

/// Checks `password` against a `ZipCrypto` entry's 12-byte header.
pub(crate) fn zipcrypto_matches(header: &[u8; 12], password: &[u8], checks: [u8; 2]) -> bool {
    let mut header = *header;
    Keys::new(password).decrypt(&mut header);
    checks.contains(&header[11])
}

// ------------------------------------------------------------------------------ `WinZip` AES

enum Cipher {
    Aes128(aes::Aes128),
    Aes192(aes::Aes192),
    Aes256(aes::Aes256),
}

impl Cipher {
    fn encrypt_blocks(&self, blocks: &mut [aes::Block]) {
        match self {
            Self::Aes128(c) => c.encrypt_blocks(blocks),
            Self::Aes192(c) => c.encrypt_blocks(blocks),
            Self::Aes256(c) => c.encrypt_blocks(blocks),
        }
    }
}

/// AES-CTR as `WinZip` uses it: a 128-bit little-endian counter starting at 1.
struct Ctr {
    cipher: Cipher,
    counter: u128,
    keystream: [[u8; 16]; BATCH],
    /// Keystream bytes already used, `16 * BATCH` when it needs refilling.
    used: usize,
}

impl Ctr {
    fn new(key: &[u8]) -> Self {
        let cipher = match key.len() {
            16 => Cipher::Aes128(aes::Aes128::new_from_slice(key).expect("16-byte key")),
            24 => Cipher::Aes192(aes::Aes192::new_from_slice(key).expect("24-byte key")),
            _ => Cipher::Aes256(aes::Aes256::new_from_slice(key).expect("32-byte key")),
        };
        Self {
            cipher,
            counter: 1,
            keystream: [[0; 16]; BATCH],
            used: 16 * BATCH,
        }
    }

    fn refill(&mut self) {
        for block in &mut self.keystream {
            *block = self.counter.to_le_bytes();
            self.counter = self.counter.wrapping_add(1);
        }
        self.cipher
            .encrypt_blocks(aes::Block::cast_slice_from_core_mut(&mut self.keystream));
        self.used = 0;
    }

    fn apply(&mut self, mut data: &mut [u8]) {
        while !data.is_empty() {
            if self.used == 16 * BATCH {
                self.refill();
            }
            let keystream = self.keystream.as_flattened();
            let n = data.len().min(keystream.len() - self.used);
            let (now, rest) = data.split_at_mut(n);
            for (d, k) in now.iter_mut().zip(&keystream[self.used..]) {
                *d ^= k;
            }
            self.used += n;
            data = rest;
        }
    }
}

impl Drop for Ctr {
    fn drop(&mut self) {
        self.keystream.as_flattened_mut().zeroize();
    }
}

/// Encryption and authentication state of one AES entry.
pub(crate) struct AesCore {
    ctr: Ctr,
    mac: Hmac<Sha1>,
}

impl AesCore {
    /// Derives the keys; returns them with the password verifier.
    fn derive(password: &[u8], salt: &[u8], strength: u8) -> (Self, [u8; VERIFIER_LEN]) {
        let key_len = 8 + 8 * usize::from(strength);
        let mut derived = Zeroizing::new([0u8; 2 * 32 + VERIFIER_LEN]);
        let derived = &mut derived[..2 * key_len + VERIFIER_LEN];
        pbkdf2::pbkdf2::<Hmac<Sha1>>(password, salt, ITERATIONS, derived)
            .expect("PBKDF2 output length is valid");
        let core = Self {
            ctr: Ctr::new(&derived[..key_len]),
            mac: Hmac::new_from_slice(&derived[key_len..2 * key_len]).expect("any key length"),
        };
        (core, [derived[2 * key_len], derived[2 * key_len + 1]])
    }

    /// Reads salt and verifier from the start of an entry's data and checks the password.
    pub(crate) fn open(src: &mut impl Read, password: &[u8], info: AesInfo) -> Result<Self> {
        let mut head = [0u8; 16 + VERIFIER_LEN];
        let head = &mut head[..info.salt_len() + VERIFIER_LEN];
        src.read_exact(head)
            .map_err(|_| corrupt("truncated AES header"))?;
        let (salt, verifier) = head.split_at(info.salt_len());
        let (core, expected) = Self::derive(password, salt, info.strength);
        if !same(verifier, &expected) {
            return Err(wrong_password());
        }
        Ok(core)
    }

    /// New AES-256 keys from a random salt; returns them with the salt and verifier to
    /// write before the data.
    pub(crate) fn seal(password: &[u8]) -> io::Result<(Self, [u8; 16 + VERIFIER_LEN])> {
        let mut head = [0u8; 16 + VERIFIER_LEN];
        getrandom::fill(&mut head[..16]).map_err(io::Error::other)?;
        let (core, verifier) = Self::derive(password, &head[..16], 3);
        head[16..].copy_from_slice(&verifier);
        Ok((core, head))
    }

    pub(crate) fn encrypt(&mut self, data: &mut [u8]) {
        self.ctr.apply(data);
        self.mac.update(data);
    }

    fn decrypt(&mut self, data: &mut [u8]) {
        self.mac.update(data);
        self.ctr.apply(data);
    }

    pub(crate) fn tag(self) -> [u8; TAG_LEN] {
        let full = self.mac.finalize().into_bytes();
        let mut tag = [0; TAG_LEN];
        tag.copy_from_slice(&full[..TAG_LEN]);
        tag
    }

    fn verify(self, tag: &[u8]) -> io::Result<()> {
        check_tag(self.mac, tag)
    }
}

/// Encrypts a whole entry: salt, verifier, ciphertext and tag (AES-256).
pub(crate) fn seal_all(password: &[u8], data: &[u8]) -> io::Result<Vec<u8>> {
    let (mut core, head) = AesCore::seal(password)?;
    let mut out = Vec::with_capacity(head.len() + data.len() + TAG_LEN);
    out.extend_from_slice(&head);
    out.extend_from_slice(data);
    core.encrypt(&mut out[head.len()..]);
    out.extend_from_slice(&core.tag());
    Ok(out)
}

/// Encrypts everything written through it; [`AesWriter::finish`] appends the tag.
pub(crate) struct AesWriter<W> {
    inner: W,
    core: AesCore,
    scratch: Vec<u8>,
}

impl<W: Write> AesWriter<W> {
    pub(crate) fn new(inner: W, core: AesCore) -> Self {
        Self {
            inner,
            core,
            scratch: Vec::new(),
        }
    }

    pub(crate) fn finish(mut self) -> io::Result<W> {
        let tag = self.core.tag();
        self.inner.write_all(&tag)?;
        Ok(self.inner)
    }
}

impl<W: Write> Write for AesWriter<W> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.write_all(buf)?;
        Ok(buf.len())
    }

    fn write_all(&mut self, buf: &[u8]) -> io::Result<()> {
        self.scratch.clear();
        self.scratch.extend_from_slice(buf);
        self.core.encrypt(&mut self.scratch);
        self.inner.write_all(&self.scratch)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.inner.flush()
    }
}

/// Streams an AES entry's plaintext. The tag is checked once all ciphertext is read, before
/// end of data is reported, so a reader that reads to the end sees any tampering.
struct AesReader<R> {
    inner: R,
    core: Option<AesCore>,
    left: u64,
}

impl<R: Read> Read for AesReader<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        if self.left == 0 {
            if let Some(core) = self.core.take() {
                let mut tag = [0u8; TAG_LEN];
                self.inner.read_exact(&mut tag).map_err(truncated)?;
                core.verify(&tag)?;
            }
            return Ok(0);
        }
        let want = buf
            .len()
            .min(usize::try_from(self.left).unwrap_or(usize::MAX));
        let n = self.inner.read(&mut buf[..want])?;
        if n == 0 {
            return Err(truncated(io::ErrorKind::UnexpectedEof.into()));
        }
        let core = self.core.as_mut().expect("tag not checked yet");
        core.decrypt(&mut buf[..n]);
        self.left -= n as u64;
        Ok(n)
    }
}

fn truncated(_: io::Error) -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidData,
        "zip: AES entry data is truncated",
    )
}

/// Decrypts an AES entry whose `packed` bytes (salt to tag) `src` yields. Small entries
/// are authenticated up front; see [`BUFFER_LIMIT`].
pub(crate) fn aes_reader<R: Read + Send + 'static>(
    mut src: R,
    password: &[u8],
    info: AesInfo,
    packed: u64,
) -> Result<Box<dyn Read + Send>> {
    let left = packed
        .checked_sub(info.overhead())
        .ok_or_else(|| corrupt("AES entry is shorter than its header"))?;
    let core = AesCore::open(&mut src, password, info)?;
    if left >= BUFFER_LIMIT {
        return Ok(Box::new(AesReader {
            inner: src,
            core: Some(core),
            left,
        }));
    }
    let mut data = vec![0; left as usize + TAG_LEN];
    src.read_exact(&mut data).map_err(truncated)?;
    let tag = data.split_off(left as usize);
    Ok(Box::new(Cursor::new(authenticate_all(core, data, &tag)?)))
}

/// Checks the tag over all of `data`, then decrypts it in place.
fn authenticate_all(core: AesCore, mut data: Vec<u8>, tag: &[u8]) -> io::Result<Vec<u8>> {
    let AesCore { mut ctr, mut mac } = core;
    mac.update(&data);
    check_tag(mac, tag)?;
    ctr.apply(&mut data);
    Ok(data)
}

fn check_tag(mac: Hmac<Sha1>, tag: &[u8]) -> io::Result<()> {
    // `verify_truncated_left` compares in constant time.
    mac.verify_truncated_left(tag)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, WRONG_OR_CORRUPT))
}

/// Checks `password` against the salt and verifier an AES entry's data starts with.
pub(crate) fn aes_matches(head: &[u8], password: &[u8], info: AesInfo) -> bool {
    AesCore::open(&mut &head[..], password, info).is_ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    const INFO: AesInfo = AesInfo {
        version: 2,
        strength: 3,
        method: 0,
    };

    fn read_all(r: &mut dyn Read) -> io::Result<Vec<u8>> {
        let mut out = Vec::new();
        r.read_to_end(&mut out)?;
        Ok(out)
    }

    /// Opens and reads a sealed entry; buffered entries fail on open, streamed ones at EOF.
    fn open_and_read(sealed: Vec<u8>, password: &[u8]) -> Result<Vec<u8>> {
        let packed = sealed.len() as u64;
        let mut r = aes_reader(Cursor::new(sealed), password, INFO, packed)?;
        Ok(read_all(&mut r)?)
    }

    #[test]
    fn aes_round_trips_buffered_and_streamed() {
        for len in [0, 1, 15, 16, 17, 511, 512, 513, 5000, (8 << 20) + 3] {
            let plain: Vec<u8> = (0..len).map(|i| (i * 7 + i / 300) as u8).collect();
            let sealed = seal_all(b"pw", &plain).unwrap();
            assert_eq!(sealed.len() as u64, len as u64 + INFO.overhead());
            let packed = sealed.len() as u64;
            let mut r = aes_reader(Cursor::new(sealed.clone()), b"pw", INFO, packed).unwrap();
            assert_eq!(read_all(&mut r).unwrap(), plain, "{len}");

            // Streaming writer gives the same layout.
            let (core, head) = AesCore::seal(b"pw").unwrap();
            let mut w = AesWriter::new(head.to_vec(), core);
            for chunk in plain.chunks(1000) {
                w.write_all(chunk).unwrap();
            }
            let streamed = w.finish().unwrap();
            let mut r = aes_reader(Cursor::new(streamed), b"pw", INFO, packed).unwrap();
            assert_eq!(read_all(&mut r).unwrap(), plain, "{len}");

            if len > 0 {
                for at in [INFO.salt_len() + 2, sealed.len() - 1] {
                    let mut bad = sealed.clone();
                    bad[at] ^= 1;
                    let err = open_and_read(bad, b"pw").unwrap_err();
                    assert_eq!(err.to_string(), WRONG_OR_CORRUPT, "{len} at {at}");
                }
            }
        }
    }

    #[test]
    fn empty_aes_payload_still_checks_its_tag() {
        let mut sealed = seal_all(b"pw", b"").unwrap();
        assert_eq!(open_and_read(sealed.clone(), b"pw").unwrap(), b"");
        let last = sealed.len() - 1;
        sealed[last] ^= 0x40;
        let err = open_and_read(sealed, b"pw").unwrap_err();
        assert_eq!(err.to_string(), WRONG_OR_CORRUPT);
    }

    #[test]
    fn wrong_aes_password_is_refused_up_front() {
        let sealed = seal_all(b"right", b"data").unwrap();
        let packed = sealed.len() as u64;
        // The verifier is 2 bytes, so a fixed wrong password fails 65535 times in 65536;
        // retry with fresh salts to keep this deterministic in effect.
        let refused = (0..4).any(|_| {
            let sealed = seal_all(b"right", b"data").unwrap();
            matches!(
                aes_reader(Cursor::new(sealed), b"wrong", INFO, packed),
                Err(Error::WrongPassword { .. })
            )
        });
        assert!(refused);
        assert!(aes_matches(&sealed, b"right", INFO));
        assert!(matches!(
            aes_reader(Cursor::new(sealed[..10].to_vec()), b"right", INFO, 10),
            Err(Error::Corrupt { .. })
        ));
    }

    #[test]
    fn ctr_matches_across_odd_splits() {
        let key = [7u8; 32];
        let mut whole = vec![0u8; 3000];
        Ctr::new(&key).apply(&mut whole);
        let mut parts = vec![0u8; 3000];
        let mut ctr = Ctr::new(&key);
        let mut at = 0;
        for n in [1, 15, 16, 17, 500, 511, 1940] {
            ctr.apply(&mut parts[at..at + n]);
            at += n;
        }
        assert_eq!(at, 3000);
        assert_eq!(whole, parts);
        // Block 1 is the first counter value, little-endian.
        let mut block = aes::Block::default();
        block[0] = 1;
        let aes = aes::Aes256::new_from_slice(&key).unwrap();
        aes.encrypt_block(&mut block);
        assert_eq!(&whole[..16], &block[..]);
    }

    #[test]
    fn extra_field_parsing() {
        let mut extra = Vec::new();
        put_aes_extra(
            &mut extra,
            AesInfo {
                version: 1,
                strength: 2,
                method: 93,
            },
        );
        assert_eq!(
            Encryption::of(1, AES_METHOD, &extra).unwrap(),
            Encryption::Aes(AesInfo {
                version: 1,
                strength: 2,
                method: 93
            })
        );
        assert!(matches!(
            Encryption::of(1, AES_METHOD, &extra[..9]),
            Err(Error::Corrupt { .. })
        ));
        assert!(Encryption::of(1, AES_METHOD, &[]).is_err());
        let mut bad = extra.clone();
        bad[8] = 4;
        assert!(Encryption::of(1, AES_METHOD, &bad).is_err());
        let mut bad = extra.clone();
        bad[4] = 3;
        assert!(matches!(
            Encryption::of(1, AES_METHOD, &bad),
            Err(Error::Unsupported(_))
        ));
        assert_eq!(Encryption::of(0, 8, &[]).unwrap(), Encryption::None);
        assert_eq!(Encryption::of(1, 8, &[]).unwrap(), Encryption::ZipCrypto);
        assert!(matches!(
            Encryption::of(0x41, 8, &[]),
            Err(Error::Unsupported(_))
        ));
        assert!(matches!(
            Encryption::of(1 | (1 << 13), 8, &[]),
            Err(Error::Unsupported(_))
        ));
    }
}
