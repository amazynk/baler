//! Real compressed data inside the container: Apple's LZFSE encoder's output as a `pbze`
//! block, an LZ4 archive made by macOS, and a real LZRAVEN archive refused by name.

use std::{fmt::Write, io::Read};

use baler_codec_pbzx::PbzxReader;

#[test]
fn lzfse_block() {
    let root = concat!(env!("CARGO_MANIFEST_DIR"), "/..");
    let lzfse = std::fs::read(format!("{root}/lzfse/tests/data/test_C1.lzfse")).unwrap();
    let raw = std::fs::read(format!("{root}/compress/tests/data/test_C1.raw")).unwrap();
    let mut c = b"pbze".to_vec();
    c.extend_from_slice(&(4u64 << 20).to_be_bytes());
    c.extend_from_slice(&(raw.len() as u64).to_be_bytes());
    c.extend_from_slice(&(lzfse.len() as u64).to_be_bytes());
    c.extend_from_slice(&lzfse);
    let mut out = Vec::new();
    PbzxReader::new(&c[..])
        .unwrap()
        .read_to_end(&mut out)
        .unwrap();
    assert!(out == raw);
    // Declaring a different size fails.
    c[12..20].copy_from_slice(&(raw.len() as u64 + 1).to_be_bytes());
    assert!(
        PbzxReader::new(&c[..])
            .unwrap()
            .read_to_end(&mut Vec::new())
            .is_err()
    );
}

/// An archive `aa archive -a lz4` made (see `tests/data/NOTICE`): one block in two LZ4
/// frames, the second copying from the first.
#[test]
fn lz4_archive_from_macos() {
    let data = std::fs::read(concat!(env!("CARGO_MANIFEST_DIR"), "/tests/data/lz4.aar")).unwrap();
    let mut out = Vec::new();
    PbzxReader::new(&data[..])
        .unwrap()
        .read_to_end(&mut out)
        .unwrap();
    let mut lines = String::new();
    for i in 0..3000 {
        writeln!(lines, "line {i:05} of the LZ4 test file").unwrap();
    }
    // The Apple Archive inside holds the file's contents in one piece.
    assert!(out.windows(lines.len()).any(|w| w == lines.as_bytes()));
}

#[test]
fn lzraven_is_refused_by_name() {
    let data = std::fs::read(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/tests/data/lzraven.aar"
    ))
    .unwrap();
    let err = PbzxReader::new(&data[..]).unwrap_err();
    assert!(err.to_string().contains("LZRAVEN"), "{err}");
}
