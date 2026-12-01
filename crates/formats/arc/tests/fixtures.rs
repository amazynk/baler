//! Archives made with ARC 5.21q (`arc aw` crunches, `arc aqw` squashes).

use baler_core::{IndexedArchive, io::Blob};

fn list(name: &str) -> Vec<(String, u64, u32)> {
    let path = format!("{}/tests/fixtures/{name}", env!("CARGO_MANIFEST_DIR"));
    let blob = Blob::from_vec(std::fs::read(path).unwrap());
    let index = baler_format_arc::open(blob.reader()).unwrap();
    let mut cursor = index.cursor().unwrap();
    let mut out = Vec::new();
    for i in 0..index.len() {
        cursor
            .visit(i, &mut |entry, data| {
                let mut buf = Vec::new();
                data.read_to_end(&mut buf)?;
                out.push((entry.path.to_string(), entry.size, crc32fast::hash(&buf)));
                Ok(())
            })
            .unwrap_or_else(|e| panic!("{name}: entry {i}: {e}"));
    }
    out
}

fn f(p: &str, s: u64, c: u32) -> (String, u64, u32) {
    (p.to_owned(), s, c)
}

#[test]
fn stored_squeezed_crunched() {
    assert_eq!(
        list("crunch.arc"),
        [
            f("RANDOM.BIN", 3000, 0x6940_0b87),
            f("RUNS.BIN", 1355, 0xe6ff_4fe7),
            f("SQZ.TXT", 5000, 0x251e_c5b1),
            f("TEXT.TXT", 28784, 0x25f9_96c2),
            f("hello.txt", 6, 0x363a_3020),
        ]
    );
}

#[test]
fn squashed() {
    assert_eq!(
        list("squash.arc"),
        [
            f("RUNS.BIN", 1355, 0xe6ff_4fe7),
            f("SQZ.TXT", 5000, 0x251e_c5b1),
            f("TEXT.TXT", 28784, 0x25f9_96c2),
            f("hello.txt", 6, 0x363a_3020),
        ]
    );
}
