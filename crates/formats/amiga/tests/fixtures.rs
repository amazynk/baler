//! Fixtures from unarc-rs's test suite (MIT OR Apache-2.0; see THIRD-PARTY-NOTICES.md):
//! LZX archives written by the amiga-lzx encoder (one with a merged group), DMS images
//! checked by unarc-rs against xDMS 1.3.2.

use baler_core::{IndexedArchive, io::Blob};

fn read(name: &str, by_run: bool) -> Vec<(String, u64, u32)> {
    let path = format!("{}/tests/fixtures/{name}", env!("CARGO_MANIFEST_DIR"));
    let blob = Blob::from_vec(std::fs::read(path).unwrap());
    let index = baler_format_amiga::open(blob.reader()).unwrap();
    let mut out = Vec::new();
    let mut visit = |entry: baler_core::Entry, data: &mut dyn std::io::Read| {
        let mut buf = Vec::new();
        data.read_to_end(&mut buf)?;
        out.push((entry.path.to_string(), entry.size, crc32fast::hash(&buf)));
        Ok(())
    };
    let mut cursor = index.cursor().unwrap();
    match index.runs() {
        Some(runs) if by_run => runs
            .into_iter()
            .try_for_each(|r| cursor.visit_run(r, &mut visit)),
        _ => (0..index.len()).try_for_each(|i| cursor.visit(i, &mut visit)),
    }
    .unwrap_or_else(|e| panic!("{name}: {e}"));
    out
}

#[test]
fn single() {
    assert_eq!(
        read("license.lzx", true),
        [("LICENSE".into(), 11357, 0x7b5d_04bc)]
    );
}

#[test]
fn merged_group() {
    for by_run in [true, false] {
        let got = read("multi.lzx", by_run);
        let names: Vec<&str> = got.iter().map(|e| e.0.as_str()).collect();
        assert_eq!(
            names,
            [
                "README.TXT",
                "docs",
                "docs/LICENSE",
                "docs/words.txt",
                "docs/empty",
                "docs/binary.dat",
                "EMPTY",
                "caf\u{e9}.txt"
            ]
        );
        assert_eq!(got[2], ("docs/LICENSE".into(), 11357, 0x7b5d_04bc));
        assert_eq!(got[3].1, 194_526);
        assert_eq!(got[5], ("docs/binary.dat".into(), 40960, 0xc2f6_910f));
    }
}

#[test]
fn dms_images() {
    for name in ["hd.dms", "ndos.dms", "modes.dms"] {
        let path = format!("{}/tests/fixtures/{name}", env!("CARGO_MANIFEST_DIR"));
        let adf = baler_format_amiga::dms::unpack(std::fs::File::open(path).unwrap()).unwrap();
        assert!(
            adf.len() == 901_120 || adf.len() == 1_802_240,
            "{name}: {}",
            adf.len()
        );
    }
}
