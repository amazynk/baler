use std::{
    io::Write,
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

fn sample(len: usize) -> Vec<u8> {
    let words = [
        "baler ",
        "archive ",
        "bzip2 ",
        "block ",
        "rust\n",
        "parallel ",
    ];
    let mut x = 0x9e37_79b9_u32;
    let mut out = Vec::with_capacity(len + 16);
    while out.len() < len {
        x ^= x << 13;
        x ^= x >> 17;
        x ^= x << 5;
        out.extend_from_slice(words[x as usize % words.len()].as_bytes());
        if x % 7 == 0 {
            out.extend_from_slice(&x.to_le_bytes());
        }
    }
    out.truncate(len);
    out
}

fn compress_with(data: &[u8], threads: usize, level: Level) -> Vec<u8> {
    let buf = Arc::new(Mutex::new(Vec::new()));
    let opts = EncodeOptions {
        level,
        threads: NonZeroUsize::new(threads).unwrap(),
    };
    let mut enc = Bzip2.encoder(Box::new(Shared(buf.clone())), &opts).unwrap();
    enc.write_all(data).unwrap();
    enc.finish().unwrap();
    Arc::try_unwrap(buf).unwrap().into_inner().unwrap()
}

fn decode_seq(data: &[u8]) -> io::Result<Vec<u8>> {
    let mut out = Vec::new();
    MultiBzDecoder::new(data).read_to_end(&mut out)?;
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

/// A single stream of many blocks, as the reference tool writes it.
fn single_stream(data: &[u8], level: u32) -> Vec<u8> {
    let mut out = Vec::new();
    compress(data, level, &mut out).unwrap();
    out
}

#[test]
fn round_trips() {
    const CHUNK: usize = 900_000;
    for len in [0, 1, 1000, CHUNK - 1, CHUNK, CHUNK + 1, 3 * CHUNK + 17] {
        let data = sample(len);
        let bz = compress_with(&data, 4, Level::Default);
        assert_eq!(decode_seq(&bz).unwrap(), data, "len {len}");
        assert_eq!(decode_par(&bz, 4).unwrap(), data, "len {len}");
    }
}

#[test]
fn multi_block_single_streams() {
    let data = sample(1_234_567);
    for level in [1, 2, 9] {
        let bz = single_stream(&data, level);
        assert_eq!(decode_par(&bz, 3).unwrap(), data, "level {level}");
    }
    // Several streams of several blocks, and an empty stream in between.
    let mut bz = single_stream(&data, 1);
    bz.extend_from_slice(&single_stream(&[], 9));
    bz.extend_from_slice(&single_stream(&data[..300_000], 2));
    let mut want = data.clone();
    want.extend_from_slice(&data[..300_000]);
    assert_eq!(decode_par(&bz, 5).unwrap(), want);
    assert_eq!(decode_par(&single_stream(&[], 9), 2).unwrap(), b"");
}

fn segments(bz: &[u8]) -> Vec<Segment> {
    let mut segs = Vec::new();
    Scanner::new()
        .run(&mut &bz[..], |s| {
            segs.push(s);
            Ok(())
        })
        .unwrap();
    segs
}

/// Cuts `seg` into two segments at bit `cut`, as a spurious magic there would.
fn split_at(seg: &Segment, cut: u64) -> [Segment; 2] {
    let part = |from: u64, bits: u64| {
        let mut w = BitWriter::with_capacity(seg.data.len());
        w.append(&seg.data, u64::from(seg.off) + from, bits);
        Segment {
            kind: Kind::Block,
            data: w.finish(),
            off: 0,
            bits,
        }
    };
    [part(0, cut), part(cut, seg.bits - cut)]
}

#[test]
fn spurious_magics_are_merged() {
    let data = sample(200_000);
    let segs = segments(&single_stream(&data, 9));
    assert_eq!(
        segs.iter().map(|s| s.kind).collect::<Vec<_>>(),
        [Kind::Head, Kind::Block, Kind::End]
    );
    let pool = Pool::default();
    assert_eq!(decode_block(&segs[1], &pool).unwrap().0, data);
    for cut in [100, 5000, segs[1].bits / 2, segs[1].bits - 3] {
        let [a, b] = split_at(&segs[1], cut);
        assert!(decode_block(&a, &pool).is_err());
        // Feed the reader the split block as the scanner would have.
        let (tx, order) = mpsc::sync_channel(8);
        let pieces = [
            (segs[0].data.clone(), Kind::Head, segs[0].off, segs[0].bits),
            (a.data, Kind::Block, 0, a.bits),
            (b.data, Kind::Block, 0, b.bits),
            (segs[2].data.clone(), Kind::End, segs[2].off, segs[2].bits),
        ];
        for (data, kind, off, bits) in pieces {
            let seg = Arc::new(Segment {
                kind,
                data,
                off,
                bits,
            });
            let promise = (kind == Kind::Block).then(|| {
                let (ptx, prx) = mpsc::sync_channel(1);
                ptx.send(decode_block(&seg, &pool)).unwrap();
                prx
            });
            tx.send(Ok((seg, promise))).unwrap();
        }
        drop(tx);
        let mut reader = ParallelReader {
            order,
            pool: Arc::default(),
            current: Vec::new(),
            pos: 0,
            state: State::Header,
        };
        let mut out = Vec::new();
        reader.read_to_end(&mut out).unwrap();
        assert_eq!(out, data, "cut {cut}");
    }
}

#[test]
fn trailing_garbage_is_ignored() {
    let data = sample(5000);
    let mut bz = compress_with(&data, 2, Level::Default);
    bz.extend_from_slice(b"\0\0\0\0garbage");
    assert_eq!(decode_par(&bz, 2).unwrap(), data);
}

#[test]
fn truncation_is_an_error() {
    let bz = compress_with(&sample(1_000_000), 2, Level::Default);
    for cut in [1, 3, 4, 10, 100, bz.len() / 2, bz.len() - 5, bz.len() - 1] {
        assert!(decode_par(&bz[..cut], 3).is_err(), "cut {cut}");
        assert!(decode_seq(&bz[..cut]).is_err(), "cut {cut}");
    }
}

#[test]
fn corruption_is_an_error_not_a_panic() {
    let data = sample(3000);
    let bz = single_stream(&data, 9);
    for i in 0..bz.len() {
        for bit in [0x01, 0x10, 0x80] {
            let mut bad = bz.clone();
            bad[i] ^= bit;
            // Padding bits and a smaller (still sufficient) level digit carry no data.
            if let Ok(out) = decode_par(&bad, 2) {
                assert!((i == 3 || i == bz.len() - 1) && out == data, "byte {i}");
            }
        }
    }
}

fn have(tool: &str) -> bool {
    Command::new("sh")
        .args(["-c", &format!("command -v {tool}")])
        .stdout(Stdio::null())
        .status()
        .is_ok_and(|s| s.success())
}

fn run(args: &[&str], input: &[u8]) -> Vec<u8> {
    let mut child = Command::new(args[0])
        .args(&args[1..])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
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
fn interop_with_reference_tools() {
    let data = sample(2_500_000);
    if have("bzip2") {
        assert_eq!(
            run(&["bzip2", "-dc"], &compress_with(&data, 4, Level::Default)),
            data
        );
        assert_eq!(
            run(&["bzip2", "-dc"], &compress_with(&[], 1, Level::Default)),
            b""
        );
        for level in ["-1", "-5", "-9"] {
            let bz = run(&["bzip2", "-c", level], &data);
            assert_eq!(decode_par(&bz, 4).unwrap(), data, "{level}");
            let mut twice = bz.clone();
            twice.extend_from_slice(&bz);
            assert_eq!(decode_par(&twice, 4).unwrap().len(), 2 * data.len());
        }
        assert_eq!(decode_par(&run(&["bzip2", "-c"], b""), 2).unwrap(), b"");
    } else {
        eprintln!("bzip2 not installed; skipping");
    }
    for tool in ["pbzip2", "lbzip2"] {
        if have(tool) {
            let bz = run(&[tool, "-c"], &data);
            assert_eq!(decode_par(&bz, 4).unwrap(), data, "{tool}");
            assert_eq!(
                run(&[tool, "-dc"], &compress_with(&data, 3, Level::Default)),
                data
            );
        } else {
            eprintln!("{tool} not installed; skipping");
        }
    }
}
