//! `gnu.a` from GNU ar, `bsd.a` from bsdtar (`--format arbsd`), `big.a` from llvm-ar
//! (`--format=bigarchive`, the AIX big format).

use baler_core::{IndexedArchive, io::Blob};

fn read(name: &str) -> Vec<(String, u64, u32, Option<u32>)> {
    let path = format!("{}/tests/fixtures/{name}", env!("CARGO_MANIFEST_DIR"));
    let blob = Blob::from_vec(std::fs::read(path).unwrap());
    let index = baler_format_ar::open(blob.reader()).unwrap();
    let mut cursor = index.cursor().unwrap();
    let mut out = Vec::new();
    for i in 0..index.len() {
        cursor
            .visit(i, &mut |entry, data| {
                let mut buf = Vec::new();
                data.read_to_end(&mut buf)?;
                out.push((
                    entry.path.to_string(),
                    entry.size,
                    crc32fast::hash(&buf),
                    entry.mode,
                ));
                Ok(())
            })
            .unwrap_or_else(|e| panic!("{name}: {e}"));
    }
    out
}

#[test]
fn variants() {
    for name in ["gnu.a", "bsd.a", "big.a"] {
        let got: Vec<_> = read(name)
            .into_iter()
            .map(|(p, s, c, _)| (p, s, c))
            .collect();
        assert_eq!(
            got,
            [
                ("hello.txt".to_owned(), 6, 0x363a_3020),
                (
                    "a_rather_long_file_name_for_gnu.txt".to_owned(),
                    3000,
                    0x8af3_0bbc
                ),
                ("odd.bin".to_owned(), 3, 0xf784_5eed),
            ],
            "{name}"
        );
    }
    assert!(read("bsd.a")[0].3.is_some());
}
