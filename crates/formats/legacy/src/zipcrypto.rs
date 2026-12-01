//! PKWARE's traditional zip encryption ("`ZipCrypto`"), as ALZip and EGG use it: three keys
//! stirred by every plaintext byte, a 12-byte header whose last byte checks the password.
//! It is weak; it is here only to read archives that use it.

use std::io::{self, Read};

/// The cipher state.
#[derive(Debug, Clone)]
pub struct Keys([u32; 3]);

fn crc_byte(crc: u32, b: u8) -> u32 {
    let mut c = (crc ^ u32::from(b)) & 0xff;
    for _ in 0..8 {
        c = if c & 1 != 0 {
            0xedb8_8320 ^ (c >> 1)
        } else {
            c >> 1
        };
    }
    c ^ (crc >> 8)
}

impl Keys {
    #[must_use]
    pub fn new(password: &[u8]) -> Self {
        let mut k = Self([0x1234_5678, 0x2345_6789, 0x3456_7890]);
        for &b in password {
            k.update(b);
        }
        k
    }

    fn update(&mut self, plain: u8) {
        let k = &mut self.0;
        k[0] = crc_byte(k[0], plain);
        k[1] = k[1]
            .wrapping_add(k[0] & 0xff)
            .wrapping_mul(134_775_813)
            .wrapping_add(1);
        k[2] = crc_byte(k[2], (k[1] >> 24) as u8);
    }

    fn stream_byte(&self) -> u8 {
        let t = (self.0[2] | 2) as u16;
        ((u32::from(t) * u32::from(t ^ 1)) >> 8) as u8
    }

    pub fn decrypt(&mut self, buf: &mut [u8]) {
        for b in buf {
            *b ^= self.stream_byte();
            self.update(*b);
        }
    }

    /// Decrypts the 12-byte header and returns its last byte, which the archive's check
    /// byte must match for the password to be right (1 in 256 wrong passwords pass too).
    pub fn header(&mut self, header: &[u8; 12]) -> u8 {
        let mut h = *header;
        self.decrypt(&mut h);
        h[11]
    }
}

/// Decrypts what `inner` reads.
#[derive(Debug)]
pub struct Decrypt<R> {
    inner: R,
    keys: Keys,
}

impl<R> Decrypt<R> {
    pub fn new(inner: R, keys: Keys) -> Self {
        Self { inner, keys }
    }
}

impl<R: Read> Read for Decrypt<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let n = self.inner.read(buf)?;
        self.keys.decrypt(&mut buf[..n]);
        Ok(n)
    }
}

#[cfg(test)]
mod tests {
    use super::Keys;

    /// Encrypting with the APPNOTE 6.1 scheme and decrypting gives the plaintext back.
    #[test]
    fn round_trips() {
        let plain = *b"hello, zipcrypto";
        // Encrypt: XOR with the stream byte, then stir with the plaintext.
        let mut k = Keys::new(b"password");
        let mut enc = plain;
        for b in &mut enc {
            let p = *b;
            *b ^= k.stream_byte();
            k.update(p);
        }
        assert_ne!(enc, plain);
        let mut dec = enc;
        Keys::new(b"password").decrypt(&mut dec);
        assert_eq!(dec, plain);
    }
}
