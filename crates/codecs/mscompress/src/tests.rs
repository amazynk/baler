use std::io::Cursor;

use super::*;

const SAMPLE: &[u8] = include_bytes!("../tests/data/sample.txt");

fn decode(codec: &dyn Codec, data: &[u8]) -> io::Result<Vec<u8>> {
    let mut out = Vec::new();
    codec
        .decoder(Box::new(Cursor::new(data.to_vec())))
        .map_err(io::Error::from)?
        .read_to_end(&mut out)?;
    Ok(out)
}

/// An SZDD stream of literals only, as in binid's tests.
fn literal_szdd(data: &[u8]) -> Vec<u8> {
    let mut bytes = SZDD_MAGIC.to_vec();
    bytes.extend_from_slice(b"AX");
    bytes.extend_from_slice(&(data.len() as u32).to_le_bytes());
    for chunk in data.chunks(8) {
        bytes.push(((1u16 << chunk.len()) - 1) as u8);
        bytes.extend_from_slice(chunk);
    }
    bytes
}

#[test]
fn szdd_from_mscompress() {
    let szdd = include_bytes!("../tests/data/SAMPLE.TX_");
    assert_eq!(decode(&Szdd, szdd).unwrap(), SAMPLE);
    assert!(decode(&Szdd, &szdd[..szdd.len() - 5]).is_err());
    assert_eq!(decode(&Szdd, &literal_szdd(b"hello")).unwrap(), b"hello");
}

#[test]
fn szdd_matches_before_the_start_read_spaces() {
    let mut s = SZDD_MAGIC.to_vec();
    s.extend_from_slice(&[b'A', 0]);
    s.extend_from_slice(&5u32.to_le_bytes());
    // One match: position 0 (all spaces still), length 3; then two literals.
    s.extend_from_slice(&[0b110, 0x00, 0x00, b'h', b'i']);
    assert_eq!(decode(&Szdd, &s).unwrap(), b"   hi");
}

#[test]
fn szdd_rejects_other_modes() {
    let mut s = literal_szdd(b"x");
    s[8] = b'B';
    assert!(decode(&Szdd, &s).is_err());
}

#[test]
fn kwaj_methods() {
    for name in [
        &include_bytes!("../tests/data/sample-lzss.kwj")[..],
        include_bytes!("../tests/data/sample-xor.kwj"),
        include_bytes!("../tests/data/sample-mszip-end.kwj"),
    ] {
        assert_eq!(decode(&Kwaj, name).unwrap(), SAMPLE);
    }
    // Three MS-ZIP blocks, each referring back into the previous one.
    assert_eq!(
        decode(&Kwaj, include_bytes!("../tests/data/sample-mszip.kwj")).unwrap(),
        SAMPLE.repeat(3)
    );
}

#[test]
fn kwaj_minimal_from_libmspack() {
    // Stored payload `FF`, no optional fields.
    assert_eq!(
        decode(&Kwaj, include_bytes!("../tests/data/f00.kwj")).unwrap(),
        [0xff]
    );
}

#[test]
fn kwaj_rejects_corruption() {
    let lzss = include_bytes!("../tests/data/sample-lzss.kwj");
    // Declared length longer than the data.
    let mut long = lzss.to_vec();
    long[14] = long[14].wrapping_add(1);
    long[15] = long[15].wrapping_add(1);
    assert!(decode(&Kwaj, &long).is_err());
    let mszip = include_bytes!("../tests/data/sample-mszip.kwj");
    assert!(decode(&Kwaj, &mszip[..mszip.len() - 100]).is_err());
    let mut bad = mszip.to_vec();
    bad[27] = b'X'; // the first `CK`, after the 25-byte header and the block length
    assert!(decode(&Kwaj, &bad).is_err());
    // Unknown method and unknown flags.
    let mut method = include_bytes!("../tests/data/f00.kwj").to_vec();
    method[8] = 5;
    assert!(decode(&Kwaj, &method).is_err());
    let mut flags = include_bytes!("../tests/data/f00.kwj").to_vec();
    flags[12] = 0x40;
    assert!(decode(&Kwaj, &flags).is_err());
}

#[test]
fn kwaj_lz_huffman() {
    // Both checked with libmspack's msexpand; see tests/data/make_lzh.py.
    assert_eq!(
        decode(&Kwaj, include_bytes!("../tests/data/sample-lzh.kwj")).unwrap(),
        SAMPLE
    );
    // No length field: the end is found where a token runs past the input.
    assert_eq!(
        decode(&Kwaj, include_bytes!("../tests/data/lzh-nolen.kwj")).unwrap(),
        include_bytes!("../tests/data/lzh-nolen.bin")
    );
}

#[test]
fn kwaj_lz_huffman_rejects_corruption() {
    let lzh = include_bytes!("../tests/data/sample-lzh.kwj");
    // Cut short: the declared length is not reached.
    assert!(decode(&Kwaj, &lzh[..lzh.len() - 50]).is_err());
    // Cut inside the tables.
    assert!(decode(&Kwaj, &lzh[..20]).is_err());
    // An unknown table encoding (types are 0..=3).
    let mut bad = lzh.to_vec();
    bad[18] = 0xf0 | (bad[18] & 0x0f);
    assert!(decode(&Kwaj, &bad).is_err());
    // An oversubscribed code: the LITERAL table all 1-bit lengths, in type 3.
    let mut table = include_bytes!("../tests/data/f00.kwj")[..14].to_vec();
    table[8] = 3;
    table.extend_from_slice(&[0x00, 0x00, 0x30]);
    table.extend(std::iter::repeat_n(0x11, 128));
    table.extend_from_slice(&[0u8; 8]);
    assert!(decode(&Kwaj, &table).is_err());
}
