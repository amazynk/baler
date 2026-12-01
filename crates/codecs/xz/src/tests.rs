use std::{
    process::{Command, Stdio},
    sync::Mutex,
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

fn compress(data: &[u8], level: Level, threads: usize) -> Vec<u8> {
    let buf = Arc::new(Mutex::new(Vec::new()));
    let opts = EncodeOptions {
        level,
        threads: NonZeroUsize::new(threads).unwrap(),
    };
    let mut enc = Xz.encoder(Box::new(Shared(buf.clone())), &opts).unwrap();
    enc.write_all(data).unwrap();
    enc.finish().unwrap();
    Arc::try_unwrap(buf).unwrap().into_inner().unwrap()
}

fn decode(xz: &[u8], threads: usize) -> io::Result<Vec<u8>> {
    let input: Box<dyn BufRead + Send> = Box::new(Cursor::new(xz.to_vec()));
    let mut r = Xz
        .parallel_decoder(input, NonZeroUsize::new(threads).unwrap())
        .map_err(io::Error::from)?;
    let mut out = Vec::new();
    r.read_to_end(&mut out)?;
    Ok(out)
}

/// Compressible but not trivially so: random words with some random bytes mixed in.
pub(crate) fn text(len: usize) -> Vec<u8> {
    let words = [
        "baler ",
        "archive ",
        "xz ",
        "lzma ",
        "rust\n",
        "parallel ",
        "block ",
    ];
    let mut x = 0x9e37_79b9_u32;
    let mut out = Vec::with_capacity(len + 16);
    while out.len() < len {
        x ^= x << 13;
        x ^= x >> 17;
        x ^= x << 5;
        if x % 11 == 0 {
            out.push((x >> 8) as u8);
        }
        out.extend_from_slice(words[x as usize % words.len()].as_bytes());
    }
    out.truncate(len);
    out
}

#[test]
fn round_trips() {
    // Level 0 has 3 MiB blocks, so the largest input spans several.
    for len in [0, 1, 1000, 100_000, (7 << 20) + 13] {
        let data = text(len);
        let xz = compress(&data, Level::Fastest, 4);
        for threads in [1, 4] {
            assert_eq!(decode(&xz, threads).unwrap(), data, "len {len}");
        }
    }
}

#[test]
fn large_blocks_stream() {
    let data = text((PARALLEL_BLOCK as usize) + 5000);
    // A single block bigger than what workers take whole.
    let mut lzma = LzmaOptions::with_preset(0);
    lzma.dict_size = 1 << 20;
    let codec = BlockCodec {
        lzma,
        pool: Arc::default(),
    };
    let block = codec
        .encode(&Chunk {
            seq: 0,
            data: &data,
            history: &[],
            last: true,
        })
        .unwrap();
    let buf = Arc::new(Mutex::new(Vec::new()));
    let mut sink = XzSink {
        out: Box::new(Shared(buf.clone())),
        pool: Arc::default(),
        records: Vec::new(),
        started: false,
    };
    sink.push(block).unwrap();
    sink.finish().unwrap();
    let xz = buf.lock().unwrap().clone();
    assert_eq!(decode(&xz, 4).unwrap(), data);
}

#[test]
fn concatenated_and_padded_streams() {
    let (a, b) = (text(5000), text(70_000));
    let mut xz = compress(&a, Level::Fastest, 2);
    xz.extend_from_slice(&[0; 8]);
    xz.extend(compress(&b, Level::Fastest, 2));
    let want: Vec<u8> = a.iter().chain(&b).copied().collect();
    for threads in [1, 3] {
        assert_eq!(decode(&xz, threads).unwrap(), want);
    }
    let mut bad = xz.clone();
    bad.extend_from_slice(&[0; 3]);
    assert!(decode(&bad, 3).is_err());
    bad.truncate(xz.len());
    bad.extend_from_slice(b"junk");
    assert!(decode(&bad, 3).is_err());
}

#[test]
fn corrupt_and_truncated_input_errors() {
    let data = text(4 << 20);
    let xz = compress(&data, Level::Fastest, 4);
    for threads in [1, 4] {
        for cut in [1, 12, 30, xz.len() / 2, xz.len() - 1] {
            assert!(decode(&xz[..cut], threads).is_err(), "cut {cut}");
        }
        for at in [5, 14, 40, xz.len() / 2, xz.len() - 20, xz.len() - 3] {
            let mut bad = xz.clone();
            bad[at] ^= 0x55;
            assert!(decode(&bad, threads).is_err(), "flip {at}");
        }
    }
}

fn system_xz() -> bool {
    Command::new("xz")
        .arg("--version")
        .stdout(Stdio::null())
        .status()
        .is_ok_and(|s| s.success())
}

fn run_xz(args: &[&str], input: &[u8]) -> Vec<u8> {
    let mut child = Command::new("xz")
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let mut stdin = child.stdin.take().unwrap();
    let input = input.to_vec();
    let feeder = std::thread::spawn(move || stdin.write_all(&input));
    let out = child.wait_with_output().unwrap();
    feeder.join().unwrap().unwrap();
    assert!(out.status.success(), "xz {args:?} failed");
    out.stdout
}

#[test]
fn interoperates_with_system_xz() {
    if !system_xz() {
        eprintln!("xz not installed; skipping");
        return;
    }
    let data = text(9 << 20);
    let ours = compress(&data, Level::Fastest, 4);
    assert_eq!(run_xz(&["-dc"], &ours), data);
    assert_eq!(run_xz(&["-dc", "-T4"], &ours), data);
    // Single-threaded (no sizes), multi-threaded (sizes) and single-stream concatenations.
    let plain = run_xz(&["-c", "-1", "-T1"], &data);
    let blocks = run_xz(&["-c", "-1", "-T4", "--block-size=1MiB"], &data);
    let st_blocks = run_xz(&["-c", "-1", "-T1", "--block-size=1MiB"], &data);
    let crc64 = run_xz(&["-c", "-0", "-T2", "-C", "sha256"], &data[..100_000]);
    for (name, xz, want) in [
        ("plain", plain.clone(), data.clone()),
        ("blocks", blocks.clone(), data.clone()),
        ("st blocks", st_blocks, data.clone()),
        ("sha256", crc64, data[..100_000].to_vec()),
    ] {
        for threads in [1, 4] {
            assert_eq!(decode(&xz, threads).unwrap(), want, "{name}");
        }
    }
    let mut cat = blocks;
    cat.extend_from_slice(&plain);
    cat.extend_from_slice(&ours);
    let want: Vec<u8> = [&data[..], &data, &data].concat();
    assert_eq!(decode(&cat, 4).unwrap(), want);
}

#[test]
fn crc64_is_the_xz_variant() {
    let mut d = crc64fast::Digest::new();
    d.write(b"123456789");
    assert_eq!(d.sum64(), 0x995d_c9bb_df19_39fa);
}
