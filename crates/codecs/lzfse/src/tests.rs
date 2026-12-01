use std::io::Cursor;

use super::*;

const RAW: &[u8] = include_bytes!("../../compress/tests/data/test_C1.raw");

fn decode(data: &[u8]) -> io::Result<Vec<u8>> {
    let mut out = Vec::new();
    Lzfse
        .decoder(Box::new(Cursor::new(data.to_vec())))
        .map_err(io::Error::from)?
        .read_to_end(&mut out)?;
    Ok(out)
}

/// The deterministic noise the `mixed` fixture was made with.
fn noise(len: usize) -> Vec<u8> {
    let mut x = 0x2545_f491_4f6c_dd1d_u64;
    (0..len)
        .map(|_| {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            (x >> 24) as u8
        })
        .collect()
}

#[test]
fn decodes_reference_encoder_output() {
    // Two `bvx2` blocks; the second refers back into the first.
    assert_eq!(
        decode(include_bytes!("../tests/data/test_C1.lzfse")).unwrap(),
        RAW
    );
    // A small input goes into one LZVN block.
    assert_eq!(
        decode(include_bytes!("../tests/data/small-lzvn.lzfse")).unwrap(),
        &RAW[..3000]
    );
    let mut mixed = RAW[..50_000].to_vec();
    mixed.extend(noise(60_000));
    mixed.extend_from_slice(&RAW[..50_000]);
    assert_eq!(
        decode(include_bytes!("../tests/data/mixed.lzfse")).unwrap(),
        mixed
    );
}

#[test]
fn decodes_stored_and_empty_streams() {
    assert_eq!(decode(b"bvx$").unwrap(), b"");
    let mut s = b"bvx-".to_vec();
    s.extend_from_slice(&5u32.to_le_bytes());
    s.extend_from_slice(b"hello");
    s.extend_from_slice(b"bvx$");
    assert_eq!(decode(&s).unwrap(), b"hello");
}

#[test]
fn lzvn_matches_reach_into_earlier_blocks() {
    // A stored block, then an LZVN block made of one match 5 bytes back.
    let mut s = b"bvx-".to_vec();
    s.extend_from_slice(&5u32.to_le_bytes());
    s.extend_from_slice(b"hello");
    s.extend_from_slice(b"bvxn");
    s.extend_from_slice(&5u32.to_le_bytes());
    // Small-distance op `LLMMMDDD`: L=0, M=5-3, D high bits 0; then D low; then EOS.
    let payload = [0b00_010_000, 5, 0x06, 0, 0, 0, 0, 0, 0, 0];
    s.extend_from_slice(&(payload.len() as u32).to_le_bytes());
    s.extend_from_slice(&payload);
    s.extend_from_slice(b"bvx$");
    assert_eq!(decode(&s).unwrap(), b"hellohello");
}

/// Rewrites every `bvx2` block of a stream as the equivalent `bvx1` block.
fn to_v1(stream: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    let mut at = 0;
    while &stream[at..at + 4] == b"bvx2" {
        let body = &stream[at + 4..];
        let (header_size, payload) = fse::v2_sizes(body);
        let h = fse::Header::v2(&body[..header_size - 4]).unwrap();
        let mut v1 = b"bvx1".to_vec();
        for v in [
            h.n_raw_bytes,
            h.n_literal_payload_bytes + h.n_lmd_payload_bytes,
            h.n_literals,
            h.n_matches,
            h.n_literal_payload_bytes,
            h.n_lmd_payload_bytes,
            h.literal_bits as u32,
        ] {
            v1.extend_from_slice(&v.to_le_bytes());
        }
        for s in h.literal_state {
            v1.extend_from_slice(&s.to_le_bytes());
        }
        v1.extend_from_slice(&h.lmd_bits.to_le_bytes());
        for s in [h.l_state, h.m_state, h.d_state] {
            v1.extend_from_slice(&s.to_le_bytes());
        }
        for f in [&h.l_freq[..], &h.m_freq, &h.d_freq, &h.literal_freq] {
            for &x in f {
                v1.extend_from_slice(&x.to_le_bytes());
            }
        }
        v1.extend_from_slice(&[0, 0]);
        assert_eq!(v1.len(), 4 + fse::V1_HEADER);
        assert_eq!(fse::Header::v1(&v1[4..]).unwrap(), h);
        out.extend_from_slice(&v1);
        out.extend_from_slice(&body[header_size - 4..header_size - 4 + payload]);
        at += header_size + payload;
    }
    out.extend_from_slice(&stream[at..]);
    out
}

#[test]
fn decodes_v1_headers() {
    let v1 = to_v1(include_bytes!("../tests/data/test_C1.lzfse"));
    assert_eq!(&v1[..4], b"bvx1");
    assert_eq!(decode(&v1).unwrap(), RAW);
}

#[test]
fn rejects_corruption() {
    let good = include_bytes!("../tests/data/test_C1.lzfse");
    assert!(decode(&good[..good.len() - 4]).is_err(), "no end block");
    assert!(decode(&good[..good.len() / 2]).is_err());
    let mut flipped = good.to_vec();
    flipped[5000] ^= 0x20;
    // There is no checksum, so damage shows as an error or as different output.
    assert_ne!(decode(&flipped).ok().as_deref(), Some(RAW));
    let mut sizes = good.to_vec();
    sizes[4] ^= 1; // the first block's decoded size
    assert!(decode(&sizes).is_err());
    assert!(decode(b"bvx3").is_err());
    // A stored block claiming 4 GiB fails without allocating it.
    let mut huge = b"bvx-".to_vec();
    huge.extend_from_slice(&u32::MAX.to_le_bytes());
    huge.extend_from_slice(b"tiny");
    assert!(decode(&huge).is_err());
}
