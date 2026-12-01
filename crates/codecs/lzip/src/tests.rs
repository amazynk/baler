use std::{
    process::{Command, Stdio},
    sync::Mutex,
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

fn compress(data: &[u8], threads: usize) -> Vec<u8> {
    let buf = Arc::new(Mutex::new(Vec::new()));
    let opts = EncodeOptions {
        level: Level::Fastest,
        threads: NonZeroUsize::new(threads).unwrap(),
    };
    let mut enc = Lzip.encoder(Box::new(Shared(buf.clone())), &opts).unwrap();
    enc.write_all(data).unwrap();
    enc.finish().unwrap();
    Arc::try_unwrap(buf).unwrap().into_inner().unwrap()
}

fn decode(lz: &[u8], threads: usize) -> io::Result<Vec<u8>> {
    let input: Box<dyn BufRead + Send> = Box::new(Cursor::new(lz.to_vec()));
    let mut r = Lzip
        .parallel_decoder(input, NonZeroUsize::new(threads).unwrap())
        .map_err(io::Error::from)?;
    let mut out = Vec::new();
    r.read_to_end(&mut out)?;
    Ok(out)
}

fn text(len: usize) -> Vec<u8> {
    let words = [
        "baler ",
        "archive ",
        "lzip ",
        "member ",
        "rust\n",
        "parallel ",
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
    for len in [0, 1, 1000, 100_000, (5 << 20) + 7] {
        let data = text(len);
        let lz = compress(&data, 4);
        for threads in [1, 4] {
            assert_eq!(decode(&lz, threads).unwrap(), data, "len {len}");
        }
    }
}

#[test]
fn finds_member_boundaries() {
    let a = compress(&text(10_000), 1);
    let mut lz = a.clone();
    lz.extend_from_slice(&a);
    assert_eq!(boundary(&lz, 0), Some(a.len()));
    assert_eq!(boundary(&a, 0), None);
}

#[test]
fn corrupt_and_truncated_input_errors() {
    let lz = compress(&text(3 << 20), 4);
    for threads in [1, 4] {
        for cut in [1, 6, 30, lz.len() / 2, lz.len() - 1] {
            assert!(decode(&lz[..cut], threads).is_err(), "cut {cut}");
        }
        for at in [4, 40, lz.len() / 2, lz.len() - 10] {
            let mut bad = lz.clone();
            bad[at] ^= 0x55;
            assert!(decode(&bad, threads).is_err(), "flip {at}");
        }
    }
}

fn run(tool: &str, args: &[&str], input: &[u8]) -> Option<Vec<u8>> {
    let mut child = Command::new(tool)
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .ok()?;
    let mut stdin = child.stdin.take().unwrap();
    let input = input.to_vec();
    let feeder = std::thread::spawn(move || stdin.write_all(&input));
    let out = child.wait_with_output().unwrap();
    feeder.join().unwrap().unwrap();
    assert!(out.status.success(), "{tool} {args:?} failed");
    Some(out.stdout)
}

#[test]
fn interoperates_with_system_lzip() {
    let data = text(6 << 20);
    let ours = compress(&data, 4);
    let Some(back) = run("lzip", &["-dc"], &ours) else {
        eprintln!("lzip not installed; skipping");
        return;
    };
    assert_eq!(back, data);
    let single = run("lzip", &["-c", "-0"], &data).unwrap();
    for threads in [1, 4] {
        assert_eq!(decode(&single, threads).unwrap(), data);
    }
    if let Some(multi) = run("plzip", &["-c", "-0", "-n4"], &data) {
        let mut cat = multi.clone();
        cat.extend_from_slice(&single);
        let want = [&data[..], &data].concat();
        assert_eq!(decode(&cat, 4).unwrap(), want);
        assert_eq!(decode(&multi, 4).unwrap(), data);
    }
}
