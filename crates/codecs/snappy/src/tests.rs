use std::{
    io::Cursor,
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
    let mut enc = Snappy
        .encoder(Box::new(Shared(buf.clone())), &EncodeOptions::default())
        .unwrap();
    enc.write_all(data).unwrap();
    enc.finish().unwrap();
    Arc::try_unwrap(buf).unwrap().into_inner().unwrap()
}

fn decode(data: &[u8]) -> io::Result<Vec<u8>> {
    let mut out = Vec::new();
    Snappy
        .decoder(Box::new(Cursor::new(data.to_vec())))
        .map_err(io::Error::from)?
        .read_to_end(&mut out)?;
    Ok(out)
}

fn noise(len: usize) -> Vec<u8> {
    let mut x = 0x1234_5678_9abc_def1_u64;
    (0..len)
        .map(|_| {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            (x >> 24) as u8
        })
        .collect()
}

fn chunk(kind: u8, body: &[u8]) -> Vec<u8> {
    let len = body.len() as u32;
    let mut c = vec![kind, len as u8, (len >> 8) as u8, (len >> 16) as u8];
    c.extend_from_slice(body);
    c
}

#[test]
fn crc32c_check_values() {
    assert_eq!(crc32c(b"123456789"), 0xe306_9283);
    assert_eq!(crc32c(b""), 0);
    assert_eq!(crc32c(&[0u8; 32]), 0x8a91_36aa);
}

#[test]
fn raw_known_answers() {
    let mut out = Vec::new();
    decompress_raw(b"\x03\x08\xff\xff\xff", &mut out, 100).unwrap();
    assert_eq!(out, b"\xff\xff\xff");
    // A literal then an overlapping two-byte-offset copy.
    decompress_raw(b"\x09\x08abc\x16\x03\x00", &mut out, 100).unwrap();
    assert_eq!(out, b"abcabcabc");
    // A one-byte-offset copy of 4.
    decompress_raw(b"\x05\x00a\x01\x01", &mut out, 100).unwrap();
    assert_eq!(out, b"aaaaa");
    assert!(
        decompress_raw(b"\x04\x00a\x01\x02", &mut out, 100).is_err(),
        "offset"
    );
    assert!(
        decompress_raw(b"\x05\x08abc", &mut out, 100).is_err(),
        "short"
    );
    assert!(
        decompress_raw(b"\xff\xff\x03", &mut out, 1 << 16).is_err(),
        "huge"
    );
}

#[test]
fn our_raw_decoder_agrees_with_compcol() {
    for data in [&RAW[..60_000], &noise(60_000)[..], b"abababababababab"] {
        let packed = compcol::vec::compress_to_vec::<RawSnappy>(data).unwrap();
        let mut ours = Vec::new();
        decompress_raw(&packed, &mut ours, MAX_CHUNK).unwrap();
        let theirs = compcol::vec::decompress_to_vec::<RawSnappy>(&packed).unwrap();
        assert_eq!(ours, data);
        assert_eq!(theirs, data);
    }
}

#[test]
fn round_trips() {
    let mut mixed = RAW.to_vec();
    mixed.extend(noise(200_000));
    for data in [&b""[..], b"x", RAW, &mixed] {
        let sz = compress(data);
        assert_eq!(Format::sniff(&sz), Some(Format::Snappy));
        assert_eq!(decode(&sz).unwrap(), data);
    }
}

#[test]
fn handles_every_chunk_type() {
    let mut s = IDENTIFIER.to_vec();
    s.extend(chunk(PADDING, &[0; 7]));
    let mut body = masked_crc(b"hello ").to_le_bytes().to_vec();
    body.extend_from_slice(b"hello ");
    s.extend(chunk(UNCOMPRESSED, &body));
    s.extend(chunk(0x80, b"skip me"));
    s.extend_from_slice(IDENTIFIER);
    let mut body = masked_crc(b"world").to_le_bytes().to_vec();
    body.extend(compcol::vec::compress_to_vec::<RawSnappy>(b"world").unwrap());
    s.extend(chunk(COMPRESSED, &body));
    assert_eq!(decode(&s).unwrap(), b"hello world");
}

#[test]
fn rejects_corruption() {
    let good = compress(RAW);
    assert!(decode(&good[..good.len() - 1]).is_err());
    assert!(decode(&good[10..]).is_err(), "no identifier");
    let mut crc = good.clone();
    crc[14] ^= 1;
    assert!(decode(&crc).is_err(), "checksum");
    let mut reserved = IDENTIFIER.to_vec();
    reserved.extend(chunk(0x02, b"????"));
    assert!(decode(&reserved).is_err());
    assert!(decode(b"").is_err());
}
