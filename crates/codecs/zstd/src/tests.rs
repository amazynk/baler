use std::{
    io::Write,
    process::{Command, Stdio},
    sync::{Arc, Mutex},
};

use super::*;

fn corpus() -> Vec<(&'static str, Vec<u8>)> {
    let mut x = 0x9e37_79b9_7f4a_7c15u64;
    let mut rnd = || {
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        x
    };
    let words = [
        "zstd ",
        "frame ",
        "block ",
        "literal ",
        "sequence ",
        "offset\n",
        "match ",
        "huffman ",
    ];
    let text: Vec<u8> = (0..120_000)
        .flat_map(|_| words[(rnd() % 8) as usize].bytes())
        .collect();
    let noise: Vec<u8> = (0..300_000).map(|_| rnd() as u8).collect();
    let mut mixed = Vec::new();
    for i in 0..20_000u32 {
        mixed.extend_from_slice(&i.to_le_bytes());
        mixed.extend_from_slice(&noise[(i as usize * 7) % 1000..][..20]);
        mixed.extend_from_slice(b"record-separator");
    }
    let binary: Vec<u8> = (0..400_000u32)
        .map(|i| (i.wrapping_mul(i) >> 7) as u8)
        .collect();
    vec![
        ("empty", Vec::new()),
        ("tiny", b"abc".to_vec()),
        ("runs", vec![7u8; 500_000]),
        ("text", text),
        ("noise", noise),
        ("mixed", mixed),
        ("binary", binary),
        (
            "short-runs",
            (0..200_000u32).map(|i| (i / 3 % 5) as u8).collect(),
        ),
        ("periodic", periodic()),
    ]
}

/// Repeats with every period from 1 to 40 and assorted lengths, so matches overlap their
/// own output at every offset the copy routines special-case, including at block ends.
fn periodic() -> Vec<u8> {
    let mut out = Vec::new();
    let mut seed = 1u32;
    while out.len() < 300_000 {
        for period in 1..=40usize {
            seed = seed.wrapping_mul(1_103_515_245).wrapping_add(12_345);
            let len = 3 + (seed >> 16) as usize % 300;
            let start = out.len();
            out.extend((0..period).map(|i| (seed >> (i % 24)) as u8 ^ i as u8));
            for i in 0..len {
                out.push(out[start + i % period]);
            }
            out.push((seed >> 8) as u8);
        }
    }
    out
}

#[test]
fn round_trips_every_level() {
    for (name, data) in corpus() {
        for level in [1, 2, 3, 4, 5, 6, 8, 12, 13, 15, 16, 17, 18, 19] {
            let packed = compress(&data, level);
            let back = decompress(&packed).unwrap_or_else(|e| panic!("{name} level {level}: {e}"));
            assert!(back == data, "{name} level {level}: mismatch");
        }
    }
}

fn have_zstd() -> bool {
    Command::new("zstd").arg("--version").output().is_ok()
}

fn zstd_cli(args: &[&str], input: &[u8]) -> Vec<u8> {
    let mut child = Command::new("zstd")
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let mut stdin = child.stdin.take().unwrap();
    let input = input.to_vec();
    let feeder = std::thread::spawn(move || stdin.write_all(&input));
    let out = child.wait_with_output().unwrap();
    feeder.join().unwrap().unwrap();
    assert!(
        out.status.success(),
        "zstd {args:?}: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    out.stdout
}

#[test]
fn reference_decodes_ours() {
    if !have_zstd() {
        return;
    }
    for (name, data) in corpus() {
        for level in [1, 3, 7, 13, 16, 18, 19] {
            let back = zstd_cli(&["-d", "-c", "-q"], &compress(&data, level));
            assert!(back == data, "{name} level {level}");
        }
    }
}

/// Inputs around the sizes where the optimal parser changes behaviour: none or one possible
/// match, the 8-byte tail every block keeps as literals, and block boundaries.
#[test]
fn optimal_parser_edge_sizes() {
    let text: Vec<u8> = corpus().swap_remove(3).1;
    for len in (0..40).chain([127, 128, 129, 1000, 131_071, 131_072, 131_073, 262_150]) {
        let data = &text[..len];
        for level in [13, 16, 18, 19] {
            let back = decompress(&compress(data, level)).unwrap();
            assert!(back == data, "len {len} level {level}");
        }
    }
}

/// btultra(2) should beat the lazy matcher everywhere. btopt (16, 17) is left out: its
/// whole-bit prices lose to level 12 on the `mixed` records, as in the reference.
#[test]
fn optimal_levels_compress_better() {
    for (name, data) in corpus() {
        let lazy = compress(&data, 12).len();
        for level in [18, 19] {
            let packed = compress(&data, level).len();
            // Slack for near ties and the incompressible inputs.
            assert!(
                packed <= lazy + lazy / 200 + 16,
                "{name}: level {level} {packed} > level 12 {lazy}"
            );
        }
    }
}

#[test]
fn we_decode_reference() {
    if !have_zstd() {
        return;
    }
    let settings: [&[&str]; 8] = [
        &["-1"],
        &["-3"],
        &["-9"],
        &["-19"],
        &["--ultra", "-22"],
        &["--fast=5"],
        &["-3", "--long=27"],
        &["-3", "--no-check"],
    ];
    for (name, data) in corpus() {
        for args in settings {
            let mut full = args.to_vec();
            full.extend(["-c", "-q"]);
            let packed = zstd_cli(&full, &data);
            let back = decompress(&packed).unwrap_or_else(|e| panic!("{name} {args:?}: {e}"));
            assert!(back == data, "{name} {args:?}");
        }
    }
}

#[test]
fn frame_sizes_around_the_padded_limit() {
    use crate::matcher::PAD_FRAME;
    // Sizes straddle the padded copy's limit, which switches the match finders to unpadded
    // reads; consecutive frames share one thread's matcher.
    let data: Vec<u8> = corpus()
        .into_iter()
        .flat_map(|(_, d)| d)
        .cycle()
        .take(PAD_FRAME + 70_000)
        .collect();
    for level in [1, 2, 3, 4] {
        for len in [
            PAD_FRAME - 1,
            PAD_FRAME,
            PAD_FRAME + 1,
            300_000,
            PAD_FRAME + 70_000,
            1000,
            PAD_FRAME,
        ] {
            let packed = compress(&data[..len], level);
            assert!(
                decompress(&packed).unwrap() == data[..len],
                "level {level} len {len}"
            );
        }
    }
}

#[test]
fn small_read_buffers_take_the_copying_path() {
    let data = &corpus()[3].1;
    let packed = compress(data, 3);
    for cap in [1, 100, 5000] {
        let mut back = Vec::new();
        FrameReader::new(io::BufReader::with_capacity(cap, &packed[..]))
            .read_to_end(&mut back)
            .unwrap();
        assert!(back == *data, "capacity {cap}");
    }
}

#[test]
fn parallel_reader_keeps_order() {
    struct Shared(Arc<Mutex<Vec<u8>>>);
    impl Write for Shared {
        fn write(&mut self, b: &[u8]) -> io::Result<usize> {
            self.0.lock().unwrap().extend_from_slice(b);
            Ok(b.len())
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
    let data: Vec<u8> = corpus()
        .into_iter()
        .flat_map(|(_, d)| d)
        .cycle()
        .take(30 << 20)
        .collect();
    let buf = Arc::new(Mutex::new(Vec::new()));
    let opts = EncodeOptions {
        level: Level::Default,
        threads: NonZeroUsize::new(8).unwrap(),
    };
    let mut enc = Zstd.encoder(Box::new(Shared(buf.clone())), &opts).unwrap();
    enc.write_all(&data).unwrap();
    enc.finish().unwrap();
    let mut packed = Arc::try_unwrap(buf).unwrap().into_inner().unwrap();
    let mut want = data.clone();
    // A size-less frame at the end exercises the streaming path.
    if have_zstd() {
        packed.extend(zstd_cli(
            &["-3", "-c", "-q"],
            b"tail without a declared size",
        ));
        want.extend_from_slice(b"tail without a declared size");
    }
    let mut back = Vec::new();
    ParallelReader::spawn(
        Box::new(io::Cursor::new(packed)),
        NonZeroUsize::new(4).unwrap(),
    )
    .read_to_end(&mut back)
    .unwrap();
    assert_eq!(back.len(), want.len());
    let first = back.iter().zip(&want).position(|(a, b)| a != b);
    assert_eq!(first, None, "first difference");
}

#[test]
fn corrupt_input_never_panics() {
    let data = &corpus()[3].1[..200_000];
    let packed = compress(data, 3);
    let mut x = 12345u64;
    for _ in 0..300 {
        let mut bad = packed.clone();
        for _ in 0..3 {
            x = x.wrapping_mul(6_364_136_223_846_793_005).wrapping_add(1);
            let i = (x >> 33) as usize % bad.len();
            bad[i] ^= (x >> 13) as u8 | 1;
        }
        let _ = decompress(&bad);
        let _ = decompress(&bad[..bad.len() / 2]);
    }
}

#[test]
fn corrupt_literals_never_panic() {
    // Literal-heavy blocks: damage lands in Huffman tables and streams.
    let mut x = 777u64;
    let text: Vec<u8> = (0..150_000)
        .map(|_| {
            x = x.wrapping_mul(6_364_136_223_846_793_005).wrapping_add(1);
            b"etaoinshrdlucmfw"[(x >> 60) as usize]
        })
        .collect();
    let packed = compress(&text, 1);
    for _ in 0..300 {
        let mut bad = packed.clone();
        x = x.wrapping_mul(6_364_136_223_846_793_005).wrapping_add(1);
        let i = 12 + (x >> 33) as usize % (bad.len() - 12);
        bad[i] ^= (x >> 13) as u8 | 1;
        let _ = decompress(&bad);
    }
}

#[test]
fn streamed_frames_pipeline() {
    if !have_zstd() {
        return;
    }
    let data: Vec<u8> = corpus()
        .into_iter()
        .flat_map(|(_, d)| d)
        .cycle()
        .take(12 << 20)
        .collect();
    // Piped input has no declared size, so it takes the two-thread streaming path.
    let packed = zstd_cli(&["-3", "-c", "-q"], &data);
    let parallel = |p: Vec<u8>| {
        let mut back = Vec::new();
        ParallelReader::spawn(Box::new(io::Cursor::new(p)), NonZeroUsize::new(4).unwrap())
            .read_to_end(&mut back)
            .map(|_| back)
    };
    let mut twice = packed.clone();
    twice.extend_from_slice(&packed);
    let back = parallel(twice).unwrap();
    assert!(back.len() == data.len() * 2 && back[..data.len()] == data[..]);
    assert!(back[data.len()..] == data[..]);

    let mut x = 99u64;
    for _ in 0..40 {
        let mut bad = packed.clone();
        x = x.wrapping_mul(6_364_136_223_846_793_005).wrapping_add(1);
        let i = (x >> 33) as usize % bad.len();
        bad[i] ^= (x >> 13) as u8 | 1;
        assert!(parallel(bad).is_err_and(|e| !e.to_string().contains("stopped")));
    }
    assert!(parallel(packed[..packed.len() - 3].to_vec()).is_err());
}

/// Streamed frames whose output spans several handed-over buffers (small window, matches
/// reaching back across each buffer switch) and ones whose window is too large for that
/// (slid in place instead).
#[test]
fn streamed_frames_across_buffers() {
    if !have_zstd() {
        return;
    }
    let data: Vec<u8> = corpus()
        .into_iter()
        .flat_map(|(_, d)| d)
        .cycle()
        .take(34 << 20)
        .collect();
    for args in [
        &["-1", "-c", "-q", "--zstd=wlog=17"][..],
        &["-3", "-c", "-q"],
        &["-1", "-c", "-q", "--long=24"],
    ] {
        let packed = zstd_cli(args, &data);
        let mut back = Vec::new();
        ParallelReader::spawn(
            Box::new(io::Cursor::new(packed)),
            NonZeroUsize::new(2).unwrap(),
        )
        .read_to_end(&mut back)
        .unwrap();
        assert!(back == data, "{args:?}");
    }
}

/// Inputs on both sides of the size classes that pick the reference's parameter tables
/// (16 KiB, 128 KiB, 256 KiB) and tiny ones whose tables shrink to the input, at every
/// level; the reference decoder must agree.
#[test]
fn small_input_size_classes() {
    let mut data = corpus().swap_remove(5).1;
    data.extend_from_slice(&corpus().swap_remove(3).1);
    let zstd = have_zstd();
    for len in [
        1, 63, 64, 65, 1000, 3072, 16_383, 16_384, 16_385, 131_072, 131_073, 262_144, 262_145,
    ] {
        let data = &data[..len];
        for level in 1..=19 {
            let packed = compress(data, level);
            let back = decompress(&packed).unwrap();
            assert!(back == data, "len {len} level {level}");
            if zstd && len % 1000 == 0 {
                assert!(
                    zstd_cli(&["-d", "-c", "-q"], &packed) == data,
                    "len {len} level {level}"
                );
            }
        }
    }
}

/// Literal section types (0 raw, 1 RLE, 2 new Huffman table, 3 repeated table) of the
/// compressed blocks of one frame.
fn literal_kinds(frame: &[u8]) -> Vec<u8> {
    let mut at = 4 + header_len(frame[4]);
    let mut kinds = Vec::new();
    loop {
        let h = u32::from_le_bytes([frame[at], frame[at + 1], frame[at + 2], 0]);
        let (last, kind, size) = (h & 1 == 1, (h >> 1) & 3, (h >> 3) as usize);
        at += 3;
        if kind == 2 {
            kinds.push(frame[at] & 3);
        }
        at += if kind == 1 { 1 } else { size };
        if last {
            return kinds;
        }
    }
}

/// Blocks of literals with the same statistics reuse the previous block's Huffman table
/// instead of describing a new one, and both decoders follow.
#[test]
fn huffman_tables_are_repeated() {
    let mut x = 0x2545_f491_4f6c_dd1du64;
    // Letters with a skewed distribution and no repeats to match: all literals.
    let data: Vec<u8> = (0..1_000_000)
        .map(|_| {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            b'a' + ((x % 7) * (x >> 8) % 11) as u8
        })
        .collect();
    for level in [1, 3, 9, 19] {
        let packed = compress(&data, level);
        let kinds = literal_kinds(&packed);
        assert!(kinds.contains(&3), "level {level}: {kinds:?}");
        assert!(decompress(&packed).unwrap() == data, "level {level}");
        if have_zstd() {
            assert!(
                zstd_cli(&["-d", "-c", "-q"], &packed) == data,
                "level {level}"
            );
        }
    }
}

#[test]
fn buffered_readers_lend_their_output() {
    let data = &corpus()[3].1;
    let packed = compress(data, 3);
    let mut frames = packed.clone();
    frames.extend_from_slice(&packed);
    let mut want = data.clone();
    want.extend_from_slice(data);
    for threads in [1, 3] {
        let (mut r, _) = Zstd
            .parallel_buf_decoder(
                Box::new(io::Cursor::new(frames.clone())),
                NonZeroUsize::new(threads).unwrap(),
            )
            .unwrap();
        let mut back = Vec::new();
        loop {
            let chunk = r.fill_buf().unwrap();
            if chunk.is_empty() {
                break;
            }
            // Take uneven bites so pieces end in the middle of a lend.
            let n = chunk.len().min(777);
            back.extend_from_slice(&chunk[..n]);
            r.consume(n);
        }
        assert!(back == want, "threads {threads}");
    }
}
