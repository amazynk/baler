//! `cargo run --release -p baler-codec-zstd --example zbench -- FILE.zst [runs]`
//! Decodes a file from memory on one thread and prints the best throughput.

use std::{io::Read, time::Instant};

fn main() {
    let mut args = std::env::args().skip(1);
    let path = args.next().expect("file");
    let runs: usize = args.next().map_or(5, |r| r.parse().expect("runs"));
    let packed = std::fs::read(path).expect("read");
    let mut buf = vec![0u8; 1 << 20];
    let mut best = f64::MAX;
    let mut total = 0;
    for _ in 0..runs {
        let start = Instant::now();
        let mut r = baler_codec_zstd::FrameReader::new(&packed[..]);
        total = 0;
        loop {
            let n = r.read(&mut buf).expect("decode");
            if n == 0 {
                break;
            }
            total += n;
        }
        best = best.min(start.elapsed().as_secs_f64());
    }
    println!(
        "{:.0} MB/s ({total} bytes, best of {runs})",
        total as f64 / best / 1e6
    );
}
