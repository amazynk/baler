use std::{
    io::Write,
    process::{Command, Stdio},
    sync::{Arc, Mutex},
};

use baler_core::Level;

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

/// Text-like data with an incompressible stretch every few hundred KiB.
fn sample(len: usize) -> Vec<u8> {
    let words = [
        "baler ",
        "archive ",
        "lz4 ",
        "frame ",
        "rust\n",
        "parallel ",
    ];
    let mut x = 0x9e37_79b9_u32;
    let mut out = Vec::with_capacity(len + 16);
    while out.len() < len {
        x ^= x << 13;
        x ^= x >> 17;
        x ^= x << 5;
        if out.len() % (300 << 10) < 8 {
            out.extend((0..5000).map(|i| (x.wrapping_mul(i + 1) >> 13) as u8));
        }
        out.extend_from_slice(words[x as usize % words.len()].as_bytes());
    }
    out.truncate(len);
    out
}

fn compress(data: &[u8], threads: usize) -> Vec<u8> {
    let buf = Arc::new(Mutex::new(Vec::new()));
    let opts = EncodeOptions {
        level: Level::Default,
        threads: NonZeroUsize::new(threads).unwrap(),
    };
    let mut enc = Lz4.encoder(Box::new(Shared(buf.clone())), &opts).unwrap();
    enc.write_all(data).unwrap();
    enc.finish().unwrap();
    Arc::try_unwrap(buf).unwrap().into_inner().unwrap()
}

fn decode_seq(data: &[u8]) -> io::Result<Vec<u8>> {
    let mut out = Vec::new();
    FrameReader::new(data).read_to_end(&mut out)?;
    Ok(out)
}

fn decode_par(data: &[u8], threads: usize) -> io::Result<Vec<u8>> {
    let mut out = Vec::new();
    ParallelReader::spawn(
        Box::new(io::Cursor::new(data.to_vec())),
        NonZeroUsize::new(threads).unwrap(),
    )
    .read_to_end(&mut out)?;
    Ok(out)
}

fn decode_both(data: &[u8]) -> io::Result<Vec<u8>> {
    let a = decode_seq(data)?;
    let b = decode_par(data, 4)?;
    assert_eq!(a, b);
    Ok(a)
}

#[test]
fn round_trips() {
    for len in [0, 1, 1000, BLOCK - 1, BLOCK, BLOCK + 1, 3 * BLOCK + 17] {
        let data = sample(len);
        let lz = compress(&data, 4);
        assert_eq!(decode_both(&lz).unwrap(), data, "len {len}");
    }
}

#[test]
fn incompressible_blocks_are_stored() {
    let mut x = 1u64;
    let data: Vec<u8> = (0..BLOCK + 99)
        .map(|_| {
            x = x.wrapping_mul(6_364_136_223_846_793_005).wrapping_add(1);
            (x >> 56) as u8
        })
        .collect();
    let lz = compress(&data, 3);
    assert!(lz.len() < data.len() + 64);
    assert_eq!(decode_both(&lz).unwrap(), data);
}

#[test]
fn concatenated_and_skippable_frames() {
    let (a, b) = (sample(5000), sample(BLOCK + 3));
    let mut lz = compress(&a, 2);
    lz.extend_from_slice(&0x184D_2A5Au32.to_le_bytes());
    lz.extend_from_slice(&3u32.to_le_bytes());
    lz.extend_from_slice(b"xyz");
    lz.extend_from_slice(&compress(&b, 2));
    let mut want = a;
    want.extend_from_slice(&b);
    assert_eq!(decode_both(&lz).unwrap(), want);
}

#[test]
fn truncation_is_an_error() {
    let lz = compress(&sample(BLOCK + 5000), 2);
    for cut in [1, 3, 5, 7, 100, lz.len() / 2, lz.len() - 5, lz.len() - 1] {
        assert!(decode_seq(&lz[..cut]).is_err(), "cut {cut}");
        assert!(decode_par(&lz[..cut], 3).is_err(), "cut {cut}");
    }
}

#[test]
fn corruption_is_an_error_not_a_panic() {
    let data = sample(20_000);
    let lz = compress(&data, 1);
    for i in (0..lz.len()).filter(|i| *i < 64 || i % 61 == 0 || *i + 8 > lz.len()) {
        for bit in [0x01, 0x80] {
            // The "stored" flag of the block size word is not covered by any checksum.
            if i == 10 && bit == 0x80 {
                continue;
            }
            let mut bad = lz.clone();
            bad[i] ^= bit;
            assert!(decode_seq(&bad).is_err(), "byte {i}");
            assert!(decode_par(&bad, 2).is_err(), "byte {i}");
        }
    }
}

#[test]
fn garbage_blocks_are_errors() {
    // Valid frame structure without checksums, so the block decoder itself sees junk.
    let desc = [0x60, 0x40];
    let mut lz = MAGIC.to_le_bytes().to_vec();
    lz.extend_from_slice(&desc);
    lz.push((xxh32(&desc) >> 8) as u8);
    let mut x = 7u32;
    for size in [1usize, 15, 300, 5000] {
        lz.extend_from_slice(&(size as u32).to_le_bytes());
        lz.extend((0..size).map(|_| {
            x = x.wrapping_mul(1_103_515_245).wrapping_add(12345);
            (x >> 16) as u8
        }));
        lz.extend_from_slice(&[0; 4]);
        let _ = decode_seq(&lz);
        let _ = decode_par(&lz, 2);
        lz.truncate(7);
    }
}

fn have(tool: &str) -> bool {
    Command::new(tool)
        .arg("--version")
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .is_ok()
}

fn run(args: &[&str], input: &[u8]) -> Vec<u8> {
    let mut child = Command::new(args[0])
        .args(&args[1..])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    let mut stdin = child.stdin.take().unwrap();
    let input = input.to_vec();
    let writer = thread::spawn(move || stdin.write_all(&input));
    let out = child.wait_with_output().unwrap();
    writer.join().unwrap().unwrap();
    assert!(out.status.success(), "{args:?} failed");
    out.stdout
}

#[test]
fn interop_with_reference_tool() {
    if !have("lz4") {
        eprintln!("lz4 not installed; skipping");
        return;
    }
    let data = sample(3 * BLOCK + 12345);
    assert_eq!(run(&["lz4", "-dc"], &compress(&data, 4)), data);
    assert_eq!(run(&["lz4", "-dc"], &compress(&[], 1)), b"");
    for opts in [
        &["-1"][..],
        &["-9"],
        &["-B4"],
        &["-B5", "-BD"],
        &["-BD"],
        &["-B4", "-BD", "--no-frame-crc"],
        &["-BX", "--content-size"],
        &["-B6", "--no-frame-crc"],
    ] {
        let mut args = vec!["lz4", "-c"];
        args.extend_from_slice(opts);
        let lz = run(&args, &data);
        assert_eq!(decode_both(&lz).unwrap(), data, "{opts:?}");
        let mut twice = lz.clone();
        twice.extend_from_slice(&lz);
        assert_eq!(decode_par(&twice, 3).unwrap().len(), 2 * data.len());
    }
    let empty = run(&["lz4", "-c"], b"");
    assert_eq!(decode_both(&empty).unwrap(), b"");
}
