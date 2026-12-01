//! Multi-frame LZX folders written by our test compressor (`lzxenc`): many 32-KiB
//! frames, block kinds mixed, trees that change between blocks (pretree code 19 over
//! unequal previous lengths), E8 translation, odd-length uncompressed blocks that
//! straddle frames, and an uncompressed header ending on a word boundary. When
//! `cabextract` is installed it decodes the same cabinets as the reference.

mod lzxenc;

use std::{io::Read, path::Path, process::Command};

use baler_core::{IndexedArchive, io::Blob};
use lzxenc::{Block, Kind};

fn decode(cab: &[u8]) -> Vec<(String, Vec<u8>)> {
    let index = baler_format_cab::open(Blob::from_vec(cab.to_vec()).reader()).unwrap();
    let mut out = Vec::new();
    let mut cursor = index.cursor().unwrap();
    for run in index.runs().unwrap() {
        cursor
            .visit_run(run, &mut |entry: baler_core::Entry, data: &mut dyn Read| {
                let mut buf = Vec::new();
                data.read_to_end(&mut buf)?;
                out.push((entry.path.to_string(), buf));
                Ok(())
            })
            .unwrap();
    }
    out
}

/// Runs cabextract on the cabinet when it is installed; `None` otherwise.
fn cabextract(cab: &[u8], name: &str, member: &str) -> Option<Vec<u8>> {
    let path = Path::new(env!("CARGO_TARGET_TMPDIR")).join(name);
    std::fs::write(&path, cab).unwrap();
    let out = Command::new("cabextract")
        .args(["-q", "-p", "-F", member])
        .arg(&path)
        .output()
        .ok()?;
    assert!(
        out.status.success(),
        "cabextract rejected {name}: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    Some(out.stdout)
}

fn build(
    window_bits: u8,
    e8: Option<u32>,
    data: &[u8],
    plan: &[Block],
) -> (Vec<u8>, lzxenc::Stream) {
    let mut packed = data.to_vec();
    if let Some(size) = e8 {
        lzxenc::e8_encode(&mut packed, size);
    }
    let stream = lzxenc::compress(&packed, window_bits, e8, plan);
    let split = data.len() / 3;
    let cab = lzxenc::cabinet(
        &[
            ("first.bin", &data[..split]),
            ("second.bin", &data[split..]),
        ],
        3 | (u16::from(window_bits) << 8),
        &stream.frames,
    );
    (cab, stream)
}

fn check(name: &str, cab: &[u8], data: &[u8]) {
    let split = data.len() / 3;
    // The reference first: it validates the test compressor itself.
    if let Some(theirs) = cabextract(cab, name, "second.bin") {
        assert!(theirs == data[split..], "{name}: cabextract disagrees");
    }
    let files = decode(cab);
    assert_eq!(files.len(), 2, "{name}");
    assert_eq!(files[0].0, "first.bin");
    assert!(files[0].1 == data[..split], "{name}: first.bin differs");
    assert!(files[1].1 == data[split..], "{name}: second.bin differs");
}

fn v(len: usize) -> Block {
    Block {
        kind: Kind::Verbatim,
        len,
    }
}
fn a(len: usize) -> Block {
    Block {
        kind: Kind::Aligned,
        len,
    }
}
fn u(len: usize) -> Block {
    Block {
        kind: Kind::Uncompressed,
        len,
    }
}

#[test]
fn lzx21_many_frames_mixed_blocks() {
    let len = 11 * lzxenc::FRAME + 1234;
    let data = lzxenc::sample(len, 0x5eed);
    // The uncompressed block starts at an odd position and its last byte of frame 3
    // is the low byte of a word; the aligned and later verbatim blocks reuse the
    // previous trees' lengths as deltas.
    let plan = [
        v(70_001),
        u(30_001),
        a(90_000),
        v(40_000),
        u(5),
        a(len - 230_007 - 20_000),
        v(20_000),
    ];
    let (cab, stream) = build(21, Some(12_000_000), &data, &plan);
    assert_eq!(stream.frames.len(), 12);
    check("lzx21_mixed.cab", &cab, &data);
    // The same data without the E8 filter.
    let (cab, _) = build(21, None, &data, &plan);
    check("lzx21_plain.cab", &cab, &data);
}

#[test]
fn lzx15_small_window() {
    let len = 7 * lzxenc::FRAME - 99;
    let data = lzxenc::sample(len, 77);
    let plan = [v(50_000), a(50_000), v(len - 100_000)];
    let (cab, _) = build(15, Some(1 << 20), &data, &plan);
    check("lzx15.cab", &cab, &data);
}

/// An uncompressed block whose header ends exactly on a 16-bit boundary is followed by
/// a whole padding word, not by nothing.
#[test]
fn uncompressed_header_on_word_boundary() {
    let data = lzxenc::sample(3 * lzxenc::FRAME, 3);
    let mut found = 0;
    for first in 3_000..3_200 {
        let plan = [v(first), u(1001), v(data.len() - first - 1001)];
        let (cab, stream) = build(16, None, &data, &plan);
        if stream.uncompressed_header_end_mod16 == [0] {
            check("lzx_aligned_header.cab", &cab, &data);
            found += 1;
            if found == 2 {
                return;
            }
        }
    }
    panic!("no plan put the uncompressed header on a word boundary");
}
