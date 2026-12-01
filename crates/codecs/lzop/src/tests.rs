use std::{
    io::Cursor,
    process::{Command, Stdio},
    sync::{Arc, Mutex},
};

use super::*;

const RAW: &[u8] = include_bytes!("../../compress/tests/data/test_C1.raw");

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
    let mut enc = Lzop
        .encoder(Box::new(Shared(buf.clone())), &EncodeOptions::default())
        .unwrap();
    enc.write_all(data).unwrap();
    enc.finish().unwrap();
    Arc::try_unwrap(buf).unwrap().into_inner().unwrap()
}

fn decode(data: &[u8]) -> io::Result<Vec<u8>> {
    let mut out = Vec::new();
    Lzop.decoder(Box::new(Cursor::new(data.to_vec())))
        .map_err(io::Error::from)?
        .read_to_end(&mut out)?;
    Ok(out)
}

fn noise(len: usize) -> Vec<u8> {
    let mut x = 0x9e37_79b9_7f4a_7c15_u64;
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
fn decodes_lzop_output() {
    for lzo in [
        &include_bytes!("../tests/data/test_C1.lzo")[..],
        include_bytes!("../tests/data/test_C1-9.lzo"),
        include_bytes!("../tests/data/test_C1-crc.lzo"),
    ] {
        assert_eq!(decode(lzo).unwrap(), RAW);
    }
}

#[test]
fn decodes_multipart_members() {
    // Two members from binid's fuzz corpus; the expected output is `lzop -dc`'s.
    assert_eq!(
        decode(include_bytes!("../tests/data/multipart.lzo")).unwrap(),
        include_bytes!("../tests/data/multipart.out")
    );
}

#[test]
fn round_trips() {
    let mut mixed = RAW.to_vec();
    mixed.extend(noise(300_000));
    mixed.extend_from_slice(RAW);
    for data in [&b""[..], b"x", RAW, &mixed] {
        assert_eq!(decode(&compress(data)).unwrap(), data);
    }
}

#[test]
fn applies_the_delta_filter() {
    // A stored block of deltas under a filter-1 header, built by hand.
    let data = b"abcdefgh";
    let mut deltas = data.to_vec();
    for i in (1..deltas.len()).rev() {
        deltas[i] = deltas[i].wrapping_sub(deltas[i - 1]);
    }
    let mut h = Vec::new();
    h.extend_from_slice(&0x1040u16.to_be_bytes());
    h.extend_from_slice(&0x20a0u16.to_be_bytes());
    h.extend_from_slice(&0x0940u16.to_be_bytes());
    h.extend_from_slice(&[1, 5]);
    h.extend_from_slice(&(0x0800 | F_ADLER32_D).to_be_bytes());
    h.extend_from_slice(&1u32.to_be_bytes()); // filter
    h.extend_from_slice(&[0; 12]); // mode, mtime
    h.push(0);
    let mut lzo = MAGIC.to_vec();
    lzo.extend_from_slice(&h);
    lzo.extend_from_slice(&adler32(&h).to_be_bytes());
    lzo.extend_from_slice(&8u32.to_be_bytes());
    lzo.extend_from_slice(&8u32.to_be_bytes());
    lzo.extend_from_slice(&adler32(data).to_be_bytes());
    lzo.extend_from_slice(&deltas);
    lzo.extend_from_slice(&[0; 4]);
    assert_eq!(decode(&lzo).unwrap(), data);
}

#[test]
fn rejects_corruption() {
    let good = include_bytes!("../tests/data/test_C1.lzo");
    assert!(decode(&good[..good.len() - 4]).is_err(), "no end marker");
    assert!(decode(&good[..good.len() / 2]).is_err());
    let mut header = good.to_vec();
    header[20] ^= 1;
    assert!(decode(&header).is_err(), "header checksum");
    let mut body = good.to_vec();
    let at = body.len() - 100;
    body[at] ^= 0x40;
    assert!(decode(&body).is_err(), "block checksum");
    let mut trailing = good.to_vec();
    trailing.extend_from_slice(b"junk");
    assert!(decode(&trailing).is_err());
}

#[test]
fn lzop_reads_our_output() {
    let mut data = RAW.to_vec();
    data.extend(noise(200_000));
    let lzo = compress(&data);
    let Ok(mut child) = Command::new("lzop")
        .arg("-dc")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
    else {
        return;
    };
    let mut stdin = child.stdin.take().unwrap();
    let writer = std::thread::spawn(move || stdin.write_all(&lzo));
    let out = child.wait_with_output().unwrap();
    writer.join().unwrap().unwrap();
    assert!(out.status.success());
    assert_eq!(out.stdout, data);
}
