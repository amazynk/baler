//! Every zip compression method baler reads, checked against what independent tools extract
//! (see `data/NOTICE` and `data/expected.tsv`).

use std::{
    collections::BTreeMap,
    path::{Path, PathBuf},
};

use baler_core::{IndexedArchive, Result, io::Blob};
use baler_format_zip::ZipIndex;

fn data(name: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/data")
        .join(name)
}

fn open(bytes: Vec<u8>, password: Option<&str>) -> Result<ZipIndex> {
    ZipIndex::open(Blob::from_vec(bytes).reader(), password.map(str::as_bytes))
}

/// Entry path to (size, CRC-32) of every entry, reading each to its end.
fn read_all(index: &ZipIndex) -> Result<BTreeMap<String, (u64, u32)>> {
    let mut cursor = index.cursor()?;
    let mut seen = BTreeMap::new();
    for i in 0..index.len() {
        cursor.visit(i, &mut |entry, data| {
            let mut bytes = Vec::new();
            data.read_to_end(&mut bytes)?;
            assert_eq!(entry.size, bytes.len() as u64, "{}", entry.path.as_str());
            seen.insert(
                entry.path.as_str().to_owned(),
                (bytes.len() as u64, crc32fast::hash(&bytes)),
            );
            Ok(())
        })?;
    }
    Ok(seen)
}

type Expected = BTreeMap<(String, String), BTreeMap<String, (u64, u32)>>;

fn expected() -> Expected {
    let tsv = std::fs::read_to_string(data("expected.tsv")).unwrap();
    let mut out = Expected::new();
    for line in tsv.lines().filter(|l| !l.is_empty()) {
        let f: Vec<&str> = line.split('\t').collect();
        let [archive, password, path, size, crc] = f[..] else {
            panic!("bad line {line:?}");
        };
        out.entry((archive.to_owned(), password.to_owned()))
            .or_default()
            .insert(
                path.to_owned(),
                (size.parse().unwrap(), u32::from_str_radix(crc, 16).unwrap()),
            );
    }
    out
}

#[test]
fn every_method_matches_independent_extractors() {
    let expected = expected();
    assert!(expected.len() >= 10);
    for ((archive, password), want) in &expected {
        let bytes = std::fs::read(data(archive)).unwrap();
        let password = (!password.is_empty()).then_some(password.as_str());
        let index = open(bytes, password).unwrap_or_else(|e| panic!("{archive}: {e}"));
        let got = read_all(&index).unwrap_or_else(|e| panic!("{archive}: {e}"));
        assert_eq!(&got, want, "{archive}");
    }
}

#[test]
fn wrong_or_missing_password_fails_cleanly() {
    let bytes = std::fs::read(data("zipcrypto-legacy.zip")).unwrap();
    for password in [None, Some("wrong")] {
        let index = open(bytes.clone(), password).unwrap();
        assert!(read_all(&index).is_err(), "{password:?}");
    }
}

/// Byte ranges of each entry's packed data, from the local headers.
fn packed_ranges(zip: &[u8]) -> Vec<(String, std::ops::Range<usize>)> {
    let u16_at = |i: usize| usize::from(u16::from_le_bytes([zip[i], zip[i + 1]]));
    let u32_at = |i: usize| u32::from_le_bytes(zip[i..i + 4].try_into().unwrap()) as usize;
    let mut out = Vec::new();
    let mut i = 0;
    while zip[i..].starts_with(b"PK\x03\x04") {
        let (packed, name, extra) = (u32_at(i + 18), u16_at(i + 26), u16_at(i + 28));
        let start = i + 30 + name + extra;
        let path = String::from_utf8(zip[i + 30..i + 30 + name].to_vec()).unwrap();
        out.push((path, start..start + packed));
        i = start + packed;
    }
    out
}

/// Damaged legacy streams must error (CRC, size or format), never panic or hang.
#[test]
fn damaged_legacy_streams_fail_cleanly() {
    for archive in ["shrink.zip", "implode.zip", "reduce.zip", "zstd.zip"] {
        let clean = std::fs::read(data(archive)).unwrap();
        for (path, range) in packed_ranges(&clean) {
            if range.len() < 16 {
                continue;
            }
            for (what, at) in [
                ("start", range.start + 8),
                ("middle", range.start + range.len() / 2),
            ] {
                for flip in [0x01, 0x80, 0xFF] {
                    let mut bytes = clean.clone();
                    bytes[at] ^= flip;
                    let index = open(bytes, None).unwrap();
                    let mut cursor = index.cursor().unwrap();
                    let i = (0..index.len())
                        .find(|&i| index.entry(i).unwrap().path.as_str() == path)
                        .unwrap();
                    let result = cursor.visit(i, &mut |_, data| {
                        std::io::copy(data, &mut std::io::sink())?;
                        Ok(())
                    });
                    assert!(
                        result.is_err(),
                        "{archive}/{path}: {what} ^ {flip:#x} decoded"
                    );
                }
            }
        }
    }
}

/// Truncated packed data must error too: every member's data is cut short in place.
#[test]
fn truncated_legacy_streams_fail_cleanly() {
    for archive in ["shrink.zip", "implode.zip", "reduce.zip", "zstd.zip"] {
        let clean = std::fs::read(data(archive)).unwrap();
        for (path, range) in packed_ranges(&clean) {
            if range.len() < 4 {
                continue;
            }
            // Zero the second half so the stream ends early but sizes still line up.
            let mut bytes = clean.clone();
            bytes[range.start + range.len() / 2..range.end].fill(0);
            let index = open(bytes, None).unwrap();
            let i = (0..index.len())
                .find(|&i| index.entry(i).unwrap().path.as_str() == path)
                .unwrap();
            let result = index.cursor().unwrap().visit(i, &mut |_, data| {
                std::io::copy(data, &mut std::io::sink())?;
                Ok(())
            });
            assert!(result.is_err(), "{archive}/{path} decoded");
        }
    }
}

/// A one-entry zip holding `packed` as method `method`, unpacking to `plain`.
fn single_entry_zip(method: u16, packed: &[u8], plain: &[u8]) -> Vec<u8> {
    entry_zip(method, 0, crc32fast::hash(plain), &[], packed, plain.len())
}

/// A one-entry zip (`big.bin`) with the given header fields and extra field (in both headers).
fn entry_zip(
    method: u16,
    flags: u16,
    crc: u32,
    extra: &[u8],
    packed: &[u8],
    plain_len: usize,
) -> Vec<u8> {
    let name = b"big.bin";
    let (packed_len, plain_len) = (
        u32::try_from(packed.len()).unwrap(),
        u32::try_from(plain_len).unwrap(),
    );
    let extra_len = u16::try_from(extra.len()).unwrap();
    let mut out = Vec::new();
    out.extend_from_slice(b"PK\x03\x04");
    for v in [63u16, flags, method, 0, 0x21] {
        out.extend_from_slice(&v.to_le_bytes());
    }
    for v in [crc, packed_len, plain_len] {
        out.extend_from_slice(&v.to_le_bytes());
    }
    out.extend_from_slice(&7u16.to_le_bytes());
    out.extend_from_slice(&extra_len.to_le_bytes());
    out.extend_from_slice(name);
    out.extend_from_slice(extra);
    out.extend_from_slice(packed);
    let central = out.len() as u32;
    out.extend_from_slice(b"PK\x01\x02");
    for v in [63u16, 63, flags, method, 0, 0x21] {
        out.extend_from_slice(&v.to_le_bytes());
    }
    for v in [crc, packed_len, plain_len] {
        out.extend_from_slice(&v.to_le_bytes());
    }
    out.extend_from_slice(&7u16.to_le_bytes());
    out.extend_from_slice(&extra_len.to_le_bytes());
    out.extend_from_slice(&[0; 14]);
    out.extend_from_slice(name);
    out.extend_from_slice(extra);
    let central_len = out.len() as u32 - central;
    out.extend_from_slice(b"PK\x05\x06\0\0\0\0\x01\0\x01\0");
    out.extend_from_slice(&central_len.to_le_bytes());
    out.extend_from_slice(&central.to_le_bytes());
    out.extend_from_slice(&[0, 0]);
    out
}

/// Large Zstandard entries take the multi-threaded path; their CRC is still checked.
#[test]
fn large_zstd_entries_decode_on_all_cores() {
    let plain: Vec<u8> = (0..17u32 << 20)
        .map(|i| (i % 251) as u8 ^ (i >> 16) as u8)
        .collect();
    let mut packed = Vec::new();
    for chunk in plain.chunks(4 << 20) {
        packed.extend_from_slice(&baler_codec_zstd::compress(chunk, 1));
    }
    for method in [93, 20] {
        let index = open(single_entry_zip(method, &packed, &plain), None).unwrap();
        let got = read_all(&index).unwrap();
        assert_eq!(
            got["big.bin"],
            (plain.len() as u64, crc32fast::hash(&plain))
        );
    }
    let mut wrong = plain.clone();
    wrong[5 << 20] ^= 1;
    let index = open(single_entry_zip(93, &packed, &wrong), None).unwrap();
    assert!(read_all(&index).is_err());
}

/// Reads entry `path` to its end; the error message on failure.
fn read_entry(index: &ZipIndex, path: &str) -> std::result::Result<Vec<u8>, String> {
    let i = (0..index.len())
        .find(|&i| index.entry(i).unwrap().path.as_str() == path)
        .unwrap();
    let mut out = Vec::new();
    index
        .cursor()
        .unwrap()
        .visit(i, &mut |_, data| {
            data.read_to_end(&mut out)?;
            Ok(())
        })
        .map_err(|e| e.to_string())?;
    Ok(out)
}

const AUTH_FAILED: &str = "wrong password or corrupt data";

#[test]
fn encrypted_zstd_needs_the_right_password() {
    let bytes = std::fs::read(data("zstd-encrypted.zip")).unwrap();
    let paths: Vec<String> = expected()
        .remove(&("zstd-encrypted.zip".to_owned(), "baler".to_owned()))
        .unwrap()
        .into_keys()
        .collect();
    let without = open(bytes.clone(), None).unwrap();
    let wrong = open(bytes.clone(), Some("wrong")).unwrap();
    // Passes collide.txt's 2-byte AES password verifier (found by genzip.py).
    let imposter = open(bytes, Some("imposter-48221")).unwrap();
    for path in &paths {
        let err = read_entry(&without, path).unwrap_err();
        assert!(err.contains("a password is needed"), "{path}: {err}");
        let err = read_entry(&wrong, path).unwrap_err();
        assert!(err.contains("password"), "{path}: {err}");
        let err = read_entry(&imposter, path).unwrap_err();
        if path == "collide.txt" {
            // Got past the verifier, so only the authentication tag stops it.
            assert_eq!(err, AUTH_FAILED);
        } else {
            assert!(err.contains("password"), "{path}: {err}");
        }
    }
}

/// `WinZip` AES-256 (16-byte salt), written independently of the crate's own code: salt,
/// verifier, AES-CTR with a little-endian counter from 1, then HMAC-SHA1 truncated to 10 bytes.
fn winzip_aes(plain: &[u8], password: &[u8], salt: &[u8]) -> Vec<u8> {
    use aes::cipher::{BlockCipherEncrypt, KeyInit};
    use hmac::Mac;
    let key_len = 32;
    let mut derived = vec![0u8; 2 * key_len + 2];
    pbkdf2::pbkdf2::<hmac::Hmac<sha1::Sha1>>(password, salt, 1000, &mut derived).unwrap();
    let mut ct = plain.to_vec();
    let cipher = aes::Aes256::new_from_slice(&derived[..key_len]).unwrap();
    for (i, chunk) in ct.chunks_mut(16).enumerate() {
        let mut block = aes::Block::from((i as u128 + 1).to_le_bytes());
        cipher.encrypt_block(&mut block);
        for (c, k) in chunk.iter_mut().zip(block.iter()) {
            *c ^= k;
        }
    }
    let mut mac = hmac::Hmac::<sha1::Sha1>::new_from_slice(&derived[key_len..2 * key_len]).unwrap();
    mac.update(&ct);
    let tag = mac.finalize().into_bytes();
    let mut out = salt.to_vec();
    out.extend_from_slice(&derived[2 * key_len..]);
    out.extend_from_slice(&ct);
    out.extend_from_slice(&tag[..10]);
    out
}

/// A one-entry AES-256 zip (AE-`version`) holding Zstandard `packed`, unpacking to `plain`.
fn aes_zstd_zip(version: u16, packed: &[u8], plain: &[u8]) -> Vec<u8> {
    let mut extra = vec![0x01, 0x99, 7, 0];
    extra.extend_from_slice(&version.to_le_bytes());
    extra.extend_from_slice(b"AE\x03");
    extra.extend_from_slice(&93u16.to_le_bytes());
    let crc = if version == 1 {
        crc32fast::hash(plain)
    } else {
        0
    };
    let sealed = winzip_aes(packed, b"pw", &[0x5a; 16]);
    entry_zip(99, 1, crc, &extra, &sealed, plain.len())
}

fn noisy(len: usize, seed: u64) -> Vec<u8> {
    let mut x = seed | 1;
    (0..len)
        .map(|i| {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            // Half noise, half text-like, so frames compress a little.
            if i % 4096 < 2048 {
                x as u8
            } else {
                b"abcd"[i % 4]
            }
        })
        .collect()
}

/// AES entries on every decode path: small (authenticated before decrypting, one thread),
/// over 8 MiB packed (streamed, tag checked at the end), and over 16 MiB (all cores).
#[test]
fn aes_zstd_detects_tampering_on_every_path() {
    let cases = [
        ("small", noisy(100_000, 1), 1 << 20),
        ("streamed", noisy(10 << 20, 2), 4 << 20),
        ("parallel", noisy(17 << 20, 3), 4 << 20),
    ];
    for (what, plain, frame) in cases {
        let mut packed = Vec::new();
        for chunk in plain.chunks(frame) {
            packed.extend_from_slice(&baler_codec_zstd::compress(chunk, 1));
        }
        for version in [1, 2] {
            let zip = aes_zstd_zip(version, &packed, &plain);
            let got = read_entry(&open(zip.clone(), Some("pw")).unwrap(), "big.bin");
            assert!(got.unwrap() == plain, "{what} AE-{version}");
            let start = zip.len() - 22 - (46 + 7 + 11) - 10 - packed.len();
            for (at, part) in [
                (start + packed.len() / 2, "data"),
                (start + packed.len() + 3, "tag"),
            ] {
                let mut bad = zip.clone();
                bad[at] ^= 0x10;
                let err = read_entry(&open(bad, Some("pw")).unwrap(), "big.bin").unwrap_err();
                if part == "tag" || what == "small" {
                    assert_eq!(err, AUTH_FAILED, "{what} AE-{version} {part}");
                }
            }
        }
        // AE-1 also checks the CRC; a wrong one with a valid tag is a CRC error.
        let mut wrong = plain.clone();
        wrong[plain.len() / 3] ^= 1;
        let zip = aes_zstd_zip(1, &packed, &wrong);
        let err = read_entry(&open(zip, Some("pw")).unwrap(), "big.bin").unwrap_err();
        assert!(
            err.contains("CRC mismatch") && !err.contains("password"),
            "{what}: {err}"
        );
    }
}

#[test]
fn bad_aes_extra_fields_fail_cleanly() {
    let plain = b"hello aes".repeat(10);
    let packed = baler_codec_zstd::compress(&plain, 1);
    let clean = aes_zstd_zip(2, &packed, &plain);
    assert_eq!(
        read_entry(&open(clean.clone(), Some("pw")).unwrap(), "big.bin").unwrap(),
        plain
    );
    let extras: Vec<usize> = clean
        .windows(4)
        .enumerate()
        .filter(|(_, w)| *w == [0x01, 0x99, 7, 0])
        .map(|(i, _)| i)
        .collect();
    assert_eq!(extras.len(), 2);
    // (offset in the field, new byte): vendor version, vendor id, strength, length.
    for (offset, byte) in [(4, 3), (6, b'X'), (8, 0), (8, 4), (2, 5)] {
        let mut bad = clean.clone();
        for at in &extras {
            bad[at + offset] = byte;
        }
        let result = open(bad, Some("pw")).and_then(|index| read_all(&index));
        assert!(result.is_err(), "offset {offset} = {byte}");
    }
}

/// AE-2 keeps no CRC-32 (the field holds 0): details report none rather than `00000000`.
#[test]
fn ae2_entries_have_no_stored_crc() {
    let plain = b"hello aes".repeat(10);
    let packed = baler_codec_zstd::compress(&plain, 1);
    let ae1 = open(aes_zstd_zip(1, &packed, &plain), Some("pw")).unwrap();
    assert_eq!(ae1.details(0).crc32, Some(crc32fast::hash(&plain)));
    let ae2 = open(aes_zstd_zip(2, &packed, &plain), Some("pw")).unwrap();
    let details = ae2.details(0);
    assert!(details.encrypted);
    assert_eq!(details.crc32, None);
    assert_eq!(read_entry(&ae2, "big.bin").unwrap(), plain);
}
