use std::{
    io::{Read, Write},
    num::{NonZeroU64, NonZeroUsize},
};

use lzma_rust2::{Lzma2Options, Lzma2Writer, LzmaOptions};

use super::*;

/// Text-like data with long and short repeats, runs and some noise.
fn sample(len: usize, seed: u64) -> Vec<u8> {
    let mut x = seed | 1;
    let mut next = move || {
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        x
    };
    let words: Vec<&[u8]> = vec![b"fn ", b"let ", b"match ", b"self", b"{\n", b"}\n", b"    "];
    let mut out = Vec::with_capacity(len);
    while out.len() < len {
        match next() % 8 {
            0 => out.extend((0..next() % 40).map(|_| next() as u8)),
            1 => out.extend(std::iter::repeat_n(next() as u8, (next() % 300) as usize)),
            2 if out.len() > 100 => {
                let d = 1 + (next() as usize % out.len().min(70_000));
                let l = 2 + next() as usize % 280;
                for _ in 0..l {
                    out.push(out[out.len() - d]);
                }
            }
            _ => out.extend_from_slice(words[next() as usize % words.len()]),
        }
    }
    out.truncate(len);
    out
}

fn compress(
    data: &[u8],
    preset: u32,
    chunk: Option<u64>,
    lclppb: Option<(u32, u32, u32)>,
) -> Vec<u8> {
    let mut lzma = LzmaOptions::with_preset(preset);
    if let Some((lc, lp, pb)) = lclppb {
        (lzma.lc, lzma.lp, lzma.pb) = (lc, lp, pb);
    }
    let mut w = Lzma2Writer::new(
        Vec::new(),
        Lzma2Options {
            lzma_options: lzma,
            chunk_size: chunk.and_then(NonZeroU64::new),
        },
    );
    w.write_all(data).unwrap();
    w.finish().unwrap()
}

const DICT: u32 = 64 << 20;

#[test]
fn roundtrips_whole_streaming_and_parallel() {
    for (len, preset, chunk, props) in [
        (0, 6, None, None),
        (1, 6, None, None),
        (100_000, 0, None, None),
        (3_000_000, 6, None, None),
        (3_000_000, 9, Some(1 << 20), None),
        (700_000, 6, None, Some((0, 4, 0))),
        (700_000, 6, None, Some((4, 0, 4))),
        (700_000, 3, Some(1 << 18), Some((1, 2, 3))),
    ] {
        let data = sample(len, len as u64 + 7);
        let packed = compress(&data, preset, chunk, props);
        let (out, used) = decode(&packed, DICT, data.len()).unwrap();
        assert_eq!(used, packed.len());
        assert!(out == data, "whole {len} {preset}");

        let mut out = Vec::new();
        Lzma2Reader::new(&packed[..], DICT)
            .read_to_end(&mut out)
            .unwrap();
        assert!(out == data, "streaming {len} {preset}");

        for threads in [1, 3] {
            let mut out = Vec::new();
            ParallelReader::new(&packed[..], DICT, NonZeroUsize::new(threads).unwrap())
                .read_to_end(&mut out)
                .unwrap();
            assert!(out == data, "parallel {len} {preset} {threads}");
        }
    }
}

#[test]
fn small_reads_and_uncompressible_chunks() {
    let mut data = sample(400_000, 3);
    data.extend((0..300_000u32).map(|i| (i.wrapping_mul(2_654_435_761) >> 13) as u8));
    data.extend(sample(400_000, 4));
    let packed = compress(&data, 6, Some(300_000), None);
    let mut r = ParallelReader::new(&packed[..], DICT, NonZeroUsize::new(2).unwrap());
    let mut out = Vec::new();
    let mut buf = [0; 777];
    loop {
        let n = r.read(&mut buf).unwrap();
        if n == 0 {
            break;
        }
        out.extend_from_slice(&buf[..n]);
    }
    assert!(out == data);
}

#[test]
fn wrong_sizes_fail() {
    let data = sample(50_000, 9);
    let packed = compress(&data, 6, None, None);
    assert!(decode(&packed, DICT, data.len() - 1).is_err());
    assert!(decode(&packed, DICT, data.len() + 1).is_err());
}

#[test]
fn damage_errors_without_panicking() {
    let data = sample(200_000, 11);
    let packed = compress(&data, 6, Some(1 << 16), None);
    let mut x = 0x9e37_79b9_7f4a_7c15u64;
    for round in 0..400 {
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        let mut bad = packed.clone();
        if round % 4 == 0 {
            bad.truncate(x as usize % packed.len());
        } else {
            let at = x as usize % bad.len();
            bad[at] ^= 1 << (x >> 61);
        }
        let whole = decode(&bad, DICT, data.len());
        let mut out = Vec::new();
        let streamed = Lzma2Reader::new(&bad[..], DICT).read_to_end(&mut out);
        let mut out2 = Vec::new();
        let par = ParallelReader::new(&bad[..], DICT, NonZeroUsize::new(2).unwrap())
            .read_to_end(&mut out2);
        // Damage may go unnoticed by LZMA2 itself (containers check CRCs), but never yields
        // the original data silently through one path and something else through another.
        if let Ok((o, _)) = whole {
            assert_eq!(o.len(), data.len());
        }
        if streamed.is_ok() && par.is_ok() {
            assert!(out == out2);
        }
    }
}

#[test]
fn rejects_missing_dictionary_reset() {
    let data = sample(10_000, 5);
    let mut packed = compress(&data, 6, None, None);
    // Turn the first chunk's "reset everything" into "reset state only, new props".
    assert!(packed[0] >= 0xe0);
    packed[0] = 0xc0 | (packed[0] & 0x1f);
    assert!(decode(&packed, DICT, data.len()).is_err());
}

#[test]
fn oversized_segments_stream_on_the_reader() {
    let data = sample(2_500_000, 21);
    // Independent 1 MiB chunks, but segments over 300 KB stream through the reader's window.
    let packed = compress(&data, 6, Some(1 << 20), None);
    for threads in [1, 3] {
        let mut out = Vec::new();
        ParallelReader::new(&packed[..], DICT, NonZeroUsize::new(threads).unwrap())
            .with_segment_max(300_000)
            .read_to_end(&mut out)
            .unwrap();
        assert!(out == data, "{threads}");
    }
    let mut bad = packed.clone();
    let n = bad.len();
    bad[n / 2] ^= 0x40;
    let mut out = Vec::new();
    let r = ParallelReader::new(&bad[..], DICT, NonZeroUsize::new(2).unwrap())
        .with_segment_max(300_000)
        .read_to_end(&mut out);
    assert!(r.is_err() || out != data);
}
