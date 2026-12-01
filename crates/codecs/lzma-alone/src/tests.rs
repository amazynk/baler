use std::{
    io::Cursor,
    process::{Command, Stdio},
    sync::{Arc, Mutex},
};

use baler_core::Level;

use super::*;

const SAMPLE: &[u8] = include_bytes!("../tests/data/sample.txt");

struct Shared(Arc<Mutex<Vec<u8>>>);
impl Write for Shared {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(buf);
        Ok(buf.len())
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}
impl Encoder for Shared {
    fn finish(self: Box<Self>) -> io::Result<()> {
        Ok(())
    }
}

fn compress(data: &[u8]) -> Vec<u8> {
    let buf = Arc::new(Mutex::new(Vec::new()));
    let opts = EncodeOptions {
        level: Level::Fastest,
        ..EncodeOptions::default()
    };
    let mut enc = LzmaAlone
        .encoder(Box::new(Shared(buf.clone())), &opts)
        .unwrap();
    enc.write_all(data).unwrap();
    enc.finish().unwrap();
    Arc::try_unwrap(buf).unwrap().into_inner().unwrap()
}

fn decode(data: &[u8]) -> io::Result<Vec<u8>> {
    let mut out = Vec::new();
    LzmaAlone
        .decoder(Box::new(Cursor::new(data.to_vec())))
        .map_err(io::Error::from)?
        .read_to_end(&mut out)?;
    Ok(out)
}

#[test]
fn decodes_xz_utils_output() {
    for lz in [
        &include_bytes!("../tests/data/sample.lzma")[..],
        include_bytes!("../tests/data/sample-pipe.lzma"),
    ] {
        assert!(Format::Lzma.plausible_header(lz));
        assert_eq!(decode(lz).unwrap(), SAMPLE);
    }
}

#[test]
fn decodes_known_size_streams() {
    let mut out = Vec::new();
    let mut w = LzmaWriter::new_use_header(
        &mut out,
        &LzmaOptions::with_preset(1),
        Some(SAMPLE.len() as u64),
    )
    .unwrap();
    w.write_all(SAMPLE).unwrap();
    w.finish().unwrap();
    assert_eq!(u64::from_le_bytes(out[5..13].try_into().unwrap()), 50_000);
    assert_eq!(decode(&out).unwrap(), SAMPLE);
}

#[test]
fn round_trips() {
    for data in [&b""[..], b"x", SAMPLE] {
        let lz = compress(data);
        assert!(Format::Lzma.plausible_header(&lz));
        assert_eq!(decode(&lz).unwrap(), data);
    }
}

#[test]
fn rejects_corruption() {
    let lz = include_bytes!("../tests/data/sample.lzma");
    assert!(decode(&lz[..lz.len() / 2]).is_err());
    assert!(decode(&lz[..8]).is_err());
    // A 4 GiB dictionary is beyond the memory limit.
    let mut huge = lz.to_vec();
    huge[1..5].copy_from_slice(&u32::MAX.to_le_bytes());
    assert!(decode(&huge).is_err());
}

#[test]
fn xz_reads_our_output() {
    let lz = compress(SAMPLE);
    let Ok(mut child) = Command::new("xz")
        .args(["--format=lzma", "-dc"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
    else {
        return;
    };
    let mut stdin = child.stdin.take().unwrap();
    let writer = std::thread::spawn(move || stdin.write_all(&lz));
    let out = child.wait_with_output().unwrap();
    writer.join().unwrap().unwrap();
    assert!(out.status.success());
    assert_eq!(out.stdout, SAMPLE);
}
