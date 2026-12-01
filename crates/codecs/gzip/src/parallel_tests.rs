//! Parallel decoding against sequential results, with small pieces.

use std::{
    io::{self, Read, Write},
    num::NonZeroUsize,
};

use baler_codec_deflate::{Framing, ParallelInflate};
use flate2::Compression;

fn text(len: usize, seed: u32) -> Vec<u8> {
    let words = [
        "baler ",
        "archive ",
        "zstd ",
        "deflate ",
        "rust\n",
        "parallel ",
        "gz ",
    ];
    let mut x = seed | 1;
    let mut out = Vec::with_capacity(len + 16);
    while out.len() < len {
        x ^= x << 13;
        x ^= x >> 17;
        x ^= x << 5;
        if x % 97 == 0 {
            // Bursts of noise force stored blocks and break long matches.
            out.extend((0..300).map(|i| (x.wrapping_mul(i + 7) >> 13) as u8));
        }
        out.extend_from_slice(words[x as usize % words.len()].as_bytes());
    }
    out.truncate(len);
    out
}

fn gz(data: &[u8], level: u32) -> Vec<u8> {
    let mut z = flate2::write::GzEncoder::new(Vec::new(), Compression::new(level));
    z.write_all(data).unwrap();
    z.finish().unwrap()
}

fn decode(gz: &[u8], threads: usize) -> io::Result<Vec<u8>> {
    let mut out = Vec::new();
    ParallelInflate::with_piece_size(
        Box::new(io::Cursor::new(gz.to_vec())),
        NonZeroUsize::new(threads).unwrap(),
        Framing::Gzip,
        64 << 10,
    )
    .read_to_end(&mut out)?;
    Ok(out)
}

#[test]
fn matches_sequential_decoding() {
    let mut noise = vec![0u8; 700_000];
    let mut x = 7u64;
    for b in &mut noise {
        x = x.wrapping_mul(6_364_136_223_846_793_005).wrapping_add(1);
        *b = (x >> 56) as u8;
    }
    let cases: Vec<(Vec<u8>, u32)> = vec![
        (text(3_000_000, 1), 6),
        (text(2_000_000, 2), 1),
        (text(2_000_000, 3), 9),
        (noise, 6),
        (vec![0; 5_000_000], 6),
        (text(10, 4), 6),
        (Vec::new(), 6),
    ];
    for (data, level) in &cases {
        let z = gz(data, *level);
        for threads in [2, 5] {
            assert!(
                decode(&z, threads).unwrap() == *data,
                "level {level} len {}",
                data.len()
            );
        }
    }
}

#[test]
fn pigz_style_and_members() {
    let a = text(1_500_000, 9);
    let b = text(400_000, 10);
    let mut z = crate::tests::compress_with(&a, 3);
    z.extend_from_slice(&gz(&b, 6));
    z.extend_from_slice(&gz(&[], 6));
    z.extend_from_slice(&gz(&a, 1));
    z.extend_from_slice(&[0; 100]);
    let mut want = a.clone();
    want.extend_from_slice(&b);
    want.extend_from_slice(&a);
    assert!(decode(&z, 4).unwrap() == want);
}

#[test]
fn corruption_is_detected() {
    let data = text(1_000_000, 5);
    let z = gz(&data, 6);
    assert!(decode(&z[..z.len() - 5], 4).is_err());
    assert!(decode(&z[..z.len() / 2], 4).is_err());
    let mut junk = z.clone();
    junk.extend_from_slice(b"junk");
    assert!(decode(&junk, 4).is_err());
    for i in 0..40 {
        let mut bad = z.clone();
        let at = 20 + (i * 7919 * 31) % (z.len() - 40);
        bad[at] ^= 1 << (i % 8);
        assert!(decode(&bad, 4).is_err(), "flip at {at} undetected");
    }
}
