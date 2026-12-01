use std::io::Cursor;

use super::*;

const RAW: &[u8] = include_bytes!("../../compress/tests/data/test_C1.raw");
const FROZEN: &[u8] = include_bytes!("../tests/data/test_C1.F");
const LEGACY: &[u8] = include_bytes!("../tests/data/test_C1_old.F");

fn decode(data: &[u8]) -> io::Result<Vec<u8>> {
    let mut out = Vec::new();
    Freeze
        .decoder(Box::new(Cursor::new(data.to_vec())))
        .map_err(io::Error::from)?
        .read_to_end(&mut out)?;
    Ok(out)
}

#[test]
fn decodes_ancient_corpus() {
    assert_eq!(decode(FROZEN).unwrap(), RAW);
    assert_eq!(decode(LEGACY).unwrap(), RAW);
}

#[test]
fn reads_in_small_pieces() {
    let mut r = FreezeReader::new(Cursor::new(FROZEN)).unwrap();
    let mut out = Vec::new();
    let mut buf = [0u8; 7];
    loop {
        let n = r.read(&mut buf).unwrap();
        if n == 0 {
            break;
        }
        out.extend_from_slice(&buf[..n]);
    }
    assert_eq!(out, RAW);
}

#[test]
fn position_table() {
    assert_eq!(
        position_counts(FROZEN[2..5].try_into().unwrap()).unwrap(),
        [0, 0, 1, 2, 6, 19, 34, 0]
    );
    let mut bad = FROZEN.to_vec();
    bad[4] |= 0x80;
    assert!(decode(&bad).is_err());
}

#[test]
fn rejects_corruption() {
    assert!(decode(&FROZEN[..FROZEN.len() / 2]).is_err());
    assert!(decode(&LEGACY[..LEGACY.len() - 1]).is_err());
    assert!(decode(b"\x1f\x9f").is_err());
    assert!(decode(b"\x1f\x9e").is_err());
    // gzip 0.5 shares the 1.x magic.
    assert!(decode(b"\x1f\x9e\x08\x00").is_err());
    let mut flipped = FROZEN.to_vec();
    flipped[1000] ^= 0x10;
    assert_ne!(decode(&flipped).ok().as_deref(), Some(RAW));
}
