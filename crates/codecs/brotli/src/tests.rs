use std::{
    io::Cursor,
    process::{Command, Stdio},
    sync::{Arc, Mutex},
};

use super::*;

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

fn compress(data: &[u8], level: Level) -> Vec<u8> {
    let buf = Arc::new(Mutex::new(Vec::new()));
    let opts = EncodeOptions {
        level,
        ..EncodeOptions::default()
    };
    let mut enc = Brotli
        .encoder(Box::new(Shared(buf.clone())), &opts)
        .unwrap();
    enc.write_all(data).unwrap();
    enc.finish().unwrap();
    Arc::try_unwrap(buf).unwrap().into_inner().unwrap()
}

const RAW: &[u8] = include_bytes!("../../compress/tests/data/test_C1.raw");

fn decode(data: &[u8]) -> io::Result<Vec<u8>> {
    let mut out = Vec::new();
    Brotli
        .decoder(Box::new(Cursor::new(data.to_vec())))
        .map_err(io::Error::from)?
        .read_to_end(&mut out)?;
    Ok(out)
}

#[test]
fn decodes_reference_encoder_output() {
    for br in [
        &include_bytes!("../tests/data/test_C1.q0.br")[..],
        include_bytes!("../tests/data/test_C1.q5w16.br"),
        include_bytes!("../tests/data/test_C1.q11.br"),
    ] {
        assert!(Format::Brotli.plausible_header(br));
        assert_eq!(decode(br).unwrap(), RAW);
    }
    assert_eq!(
        decode(include_bytes!("../tests/data/empty.br")).unwrap(),
        b""
    );
}

#[test]
fn rejects_corruption() {
    let br = include_bytes!("../tests/data/test_C1.q11.br");
    assert!(decode(&br[..br.len() - 3]).is_err());
    let mut flipped = br.to_vec();
    flipped[200] ^= 0x55;
    assert_ne!(decode(&flipped).ok().as_deref(), Some(RAW));
}

#[test]
fn decodes_large_window_streams_from_the_cli() {
    // Several MiB of mixed data at a 16 MiB window, when the reference CLI is around.
    let mut data = Vec::new();
    let mut x = 0x0123_4567_89ab_cdef_u64;
    for i in 0..24 {
        data.extend_from_slice(RAW);
        data.extend((0..50_000).map(|_| {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            (x >> (24 + i % 8)) as u8
        }));
    }
    let Ok(mut child) = Command::new("brotli")
        .args(["-c", "-q", "9", "-w", "24"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
    else {
        return;
    };
    let mut stdin = child.stdin.take().unwrap();
    let input = data.clone();
    let writer = std::thread::spawn(move || stdin.write_all(&input));
    let out = child.wait_with_output().unwrap();
    writer.join().unwrap().unwrap();
    assert!(out.status.success());
    assert_eq!(decode(&out.stdout).unwrap(), data);
}

#[test]
fn round_trips() {
    for data in [&b""[..], b"x", RAW] {
        for level in [Level::Fastest, Level::Default] {
            let br = compress(data, level);
            assert!(Format::Brotli.plausible_header(&br));
            assert_eq!(decode(&br).unwrap(), data);
        }
    }
}

#[test]
fn reference_cli_reads_our_output() {
    let br = compress(RAW, Level::Fastest);
    let Ok(mut child) = Command::new("brotli")
        .arg("-dc")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
    else {
        return;
    };
    let mut stdin = child.stdin.take().unwrap();
    let writer = std::thread::spawn(move || stdin.write_all(&br));
    let out = child.wait_with_output().unwrap();
    writer.join().unwrap().unwrap();
    assert!(out.status.success());
    assert_eq!(out.stdout, RAW);
}
