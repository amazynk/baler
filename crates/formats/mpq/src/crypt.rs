//! The MPQ hash and encryption functions (Storm's `crypt table`).

const fn build_table() -> [u32; 0x500] {
    let mut table = [0u32; 0x500];
    let mut seed = 0x0010_0001u32;
    let mut index = 0;
    while index < 0x100 {
        let mut i = index;
        let mut n = 0;
        while n < 5 {
            seed = (seed * 125 + 3) % 0x2a_aaab;
            let high = (seed & 0xffff) << 16;
            seed = (seed * 125 + 3) % 0x2a_aaab;
            table[i] = high | (seed & 0xffff);
            i += 0x100;
            n += 1;
        }
        index += 1;
    }
    table
}

static TABLE: [u32; 0x500] = build_table();

/// Hash kinds: the two name checks and encryption keys.
pub(crate) const HASH_NAME_A: u32 = 1;
pub(crate) const HASH_NAME_B: u32 = 2;
pub(crate) const HASH_KEY: u32 = 3;

/// Storm's string hash; case-insensitive, with `/` and `\` equal.
#[must_use]
pub(crate) fn hash(name: &[u8], kind: u32) -> u32 {
    let (mut seed1, mut seed2) = (0x7fed_7fedu32, 0xeeee_eeeeu32);
    for &byte in name {
        let byte = if byte == b'/' {
            b'\\'
        } else {
            byte.to_ascii_uppercase()
        };
        seed1 = TABLE[((kind << 8) + u32::from(byte)) as usize] ^ seed1.wrapping_add(seed2);
        seed2 = u32::from(byte)
            .wrapping_add(seed1)
            .wrapping_add(seed2)
            .wrapping_add(seed2 << 5)
            .wrapping_add(3);
    }
    seed1
}

fn next_key(key: u32) -> u32 {
    ((!key << 21).wrapping_add(0x1111_1111)) | (key >> 11)
}

/// Decrypts whole little-endian words in place; a trailing partial word is left as is.
pub(crate) fn decrypt(data: &mut [u8], mut key: u32) {
    let mut seed = 0xeeee_eeeeu32;
    for word in data.as_chunks_mut::<4>().0 {
        seed = seed.wrapping_add(TABLE[0x400 + (key & 0xff) as usize]);
        let plain = u32::from_le_bytes(*word) ^ key.wrapping_add(seed);
        *word = plain.to_le_bytes();
        seed = plain
            .wrapping_add(seed)
            .wrapping_add(seed << 5)
            .wrapping_add(3);
        key = next_key(key);
    }
}

/// The key of a file's data, from its name (the part after the last separator).
#[must_use]
pub(crate) fn file_key(name: &str, offset: u32, size: u32, fix_key: bool) -> u32 {
    let base = name.rsplit(['\\', '/']).next().unwrap_or(name);
    let key = hash(base.as_bytes(), HASH_KEY);
    if fix_key {
        key.wrapping_add(offset) ^ size
    } else {
        key
    }
}

/// Recovers the file key of an encrypted sector offset table from its first two words,
/// knowing the first must decrypt to `first` (the table's length) and the second may
/// exceed it by at most `max_step` (`StormLib`'s `DetectFileKeyBySectorSize`).
#[must_use]
pub(crate) fn detect_key(enc: [u32; 2], first: u32, max_step: u32) -> Option<u32> {
    let sum = (enc[0] ^ first).wrapping_sub(0xeeee_eeee);
    for low in 0..0x100u32 {
        let key = sum.wrapping_sub(TABLE[0x400 + low as usize]);
        if key & 0xff != low {
            continue;
        }
        let mut seed = 0xeeee_eeeeu32.wrapping_add(TABLE[0x400 + low as usize]);
        let plain0 = enc[0] ^ key.wrapping_add(seed);
        if plain0 != first {
            continue;
        }
        let key1 = next_key(key);
        seed = plain0
            .wrapping_add(seed)
            .wrapping_add(seed << 5)
            .wrapping_add(3);
        seed = seed.wrapping_add(TABLE[0x400 + (key1 & 0xff) as usize]);
        let plain1 = enc[1] ^ key1.wrapping_add(seed);
        if plain1 >= first && plain1 - first <= max_step {
            return Some(key.wrapping_add(1));
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn known_keys() {
        // Well-known values: the hash and block table keys.
        assert_eq!(hash(b"(hash table)", HASH_KEY), 0xc3af_3770);
        assert_eq!(hash(b"(block table)", HASH_KEY), 0xec83_b3a3);
    }

    fn encrypt(data: &mut [u8], mut key: u32) {
        let mut seed = 0xeeee_eeeeu32;
        for word in data.as_chunks_mut::<4>().0 {
            seed = seed.wrapping_add(TABLE[0x400 + (key & 0xff) as usize]);
            let plain = u32::from_le_bytes(*word);
            *word = (plain ^ key.wrapping_add(seed)).to_le_bytes();
            seed = plain
                .wrapping_add(seed)
                .wrapping_add(seed << 5)
                .wrapping_add(3);
            key = next_key(key);
        }
    }

    #[test]
    fn round_trip_and_key_detection() {
        let key = file_key("dir\\some file.txt", 0x1234, 999, true);
        let mut table = Vec::new();
        for v in [12u32, 300, 700] {
            table.extend_from_slice(&v.to_le_bytes());
        }
        let plain = table.clone();
        encrypt(&mut table, key.wrapping_sub(1));
        let enc = [
            u32::from_le_bytes(table[0..4].try_into().unwrap()),
            u32::from_le_bytes(table[4..8].try_into().unwrap()),
        ];
        assert_eq!(detect_key(enc, 12, 4096), Some(key));
        decrypt(&mut table, key.wrapping_sub(1));
        assert_eq!(table, plain);
    }
}
