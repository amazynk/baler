use std::{
    io::Cursor,
    process::{Command, Stdio},
    sync::{Arc, Mutex},
};

use super::*;

const RAW: &[u8] = include_bytes!("../tests/data/test_C1.raw");

pub(crate) struct Shared(pub(crate) Arc<Mutex<Vec<u8>>>);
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
    let mut enc = Compress
        .encoder(Box::new(Shared(buf.clone())), &EncodeOptions::default())
        .unwrap();
    enc.write_all(data).unwrap();
    enc.finish().unwrap();
    Arc::try_unwrap(buf).unwrap().into_inner().unwrap()
}

fn decode(z: &[u8]) -> io::Result<Vec<u8>> {
    let mut out = Vec::new();
    Compress
        .decoder(Box::new(Cursor::new(z.to_vec())))
        .map_err(io::Error::from)?
        .read_to_end(&mut out)?;
    Ok(out)
}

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
fn decodes_ancient_corpus() {
    // Block mode, 16 bits.
    assert_eq!(
        decode(include_bytes!("../tests/data/test_C1.Z")).unwrap(),
        RAW
    );
    // No block mode (no CLEAR code), as written by early `compress`.
    assert_eq!(
        decode(include_bytes!("../tests/data/test_C1_old.Z")).unwrap(),
        RAW
    );
}

#[test]
fn decodes_every_code_width() {
    let small = include_bytes!("../tests/data/small.txt");
    for z in [
        &include_bytes!("../tests/data/small.b10.Z")[..],
        include_bytes!("../tests/data/small.b12.Z"),
        include_bytes!("../tests/data/small.b16.Z"),
    ] {
        assert_eq!(decode(z).unwrap(), small);
    }
}

#[test]
fn round_trips() {
    let mut mixed = RAW.to_vec();
    mixed.extend(noise(400_000));
    mixed.extend_from_slice(RAW);
    for data in [&b""[..], b"a", RAW, &mixed] {
        let z = compress(data);
        assert_eq!(&z[..3], b"\x1f\x9d\x90");
        assert_eq!(decode(&z).unwrap(), data);
    }
}

#[test]
fn rejects_corruption() {
    assert!(decode(b"\x1f\x9d\x91").is_err(), "17-bit codes");
    let mut z = compress(RAW);
    // A code beyond the next free one.
    z[3..13].fill(0xff);
    assert!(decode(&z).is_err());
}

fn have(tool: &str) -> bool {
    Command::new(tool)
        .arg("-V")
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .is_ok()
}

#[test]
fn interoperates_with_system_compress() {
    if !have("compress") {
        return;
    }
    let mut data = RAW.to_vec();
    data.extend(noise(200_000));
    let ours = compress(&data);
    let out = Command::new("uncompress")
        .arg("-c")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .and_then(|mut child| {
            let mut stdin = child.stdin.take().unwrap();
            let z = ours.clone();
            let writer = std::thread::spawn(move || stdin.write_all(&z));
            let out = child.wait_with_output()?;
            writer.join().unwrap()?;
            Ok(out)
        })
        .unwrap();
    assert!(out.status.success());
    assert_eq!(out.stdout, data);
}

/// Found by fuzzing: once the table is full (9-bit codes here), a code equal to the
/// next free entry is not the `KwKwK` case but an error; it indexed past the table.
#[test]
fn code_past_a_full_table_is_corrupt() {
    let err = decode(include_bytes!("../tests/data/fuzz-table-full.Z")).unwrap_err();
    assert_eq!(err.kind(), io::ErrorKind::InvalidData, "{err}");
}
