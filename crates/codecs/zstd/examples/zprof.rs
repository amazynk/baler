//! Single-threaded harness for instruction-count profiling.
//!
//! `zprof enc LEVEL IN OUT` compresses in the same 1 MiB frames as the codec at fast levels;
//! `zprof dec IN OUT` decodes any zstd stream on one thread.

use std::io::Read;

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match args.iter().map(String::as_str).collect::<Vec<_>>()[..] {
        ["enc", level, input, output] => {
            let level: i32 = level.parse().expect("level");
            let data = std::fs::read(input).expect("read");
            let chunk = if level < 10 {
                1 << 20
            } else {
                data.len().max(1)
            };
            let mut out = Vec::new();
            for c in data.chunks(chunk) {
                out.extend_from_slice(&baler_codec_zstd::compress(c, level));
            }
            std::fs::write(output, out).expect("write");
        }
        ["dec", input, output] => {
            let packed = std::fs::read(input).expect("read");
            // Read in pieces, like an extractor would; `-` discards the output.
            let mut r = baler_codec_zstd::FrameReader::new(&packed[..]);
            let mut out = (output != "-").then(Vec::new);
            let mut buf = vec![0u8; 1 << 20];
            loop {
                let n = r.read(&mut buf).expect("decode");
                if n == 0 {
                    break;
                }
                if let Some(out) = &mut out {
                    out.extend_from_slice(&buf[..n]);
                }
            }
            if let Some(out) = out {
                std::fs::write(output, out).expect("write");
            }
        }
        _ => panic!("usage: zprof enc LEVEL IN OUT | zprof dec IN OUT"),
    }
}
