//! Real `StuffIt` archives bundled with compcol's test suite (MIT; see
//! THIRD-PARTY-NOTICES.md), checked against The Unarchiver 1.10 (`unar -k visible`, whose
//! `AppleDouble` `.rsrc` files match our `._` files byte for byte).

use std::io::Read as _;

use baler_core::{EntryKind, IndexedArchive, io::Blob};

fn read(name: &str) -> Vec<(String, u64, u32)> {
    let path = format!("{}/tests/fixtures/{name}", env!("CARGO_MANIFEST_DIR"));
    let blob = Blob::from_vec(std::fs::read(path).unwrap());
    let index = baler_format_stuffit::open(blob.reader()).unwrap();
    let mut cursor = index.cursor().unwrap();
    let mut out = Vec::new();
    for i in 0..index.len() {
        cursor
            .visit(i, &mut |entry, data| {
                let mut buf = Vec::new();
                data.read_to_end(&mut buf)?;
                assert_eq!(entry.size, buf.len() as u64);
                if entry.kind == EntryKind::File {
                    out.push((entry.path.to_string(), entry.size, crc32fast::hash(&buf)));
                }
                Ok(())
            })
            .unwrap_or_else(|e| panic!("{name}: entry {i}: {e}"));
    }
    out.sort();
    out
}

fn f(p: &str, s: u64, c: u32) -> (String, u64, u32) {
    (p.to_owned(), s, c)
}

#[test]
fn classic_lzah() {
    assert_eq!(
        read("sit-lzah.sit"),
        [
            f("._Dlx 2.0 File Fixer (UnConvert)", 2676, ADF_UNCONVERT),
            f("._Dlx 2.0 File Fixer Read Me", 520, ADF_README),
            f("Dlx 2.0 File Fixer (UnConvert)", 0, 0),
            f("Dlx 2.0 File Fixer Read Me", 1405, 0x0bee_f446),
        ]
    );
}

#[test]
fn stuffit5_arsenic() {
    assert_eq!(
        read("sit5-arsenic-galax.sit"),
        [f("._Galax", 59149, ADF_GALAX), f("Galax", 0, 0)]
    );
}

/// Seven nameless method-13 forks covering every table mode (carved by compcol from a
/// real archive), each checked against its CRC-16 while decoding.
#[test]
fn classic_method13() {
    let path = format!(
        "{}/tests/fixtures/sit13-sample.sit",
        env!("CARGO_MANIFEST_DIR")
    );
    let blob = Blob::from_vec(std::fs::read(path).unwrap());
    let index = baler_format_stuffit::open(blob.reader()).unwrap();
    let mut sizes = Vec::new();
    for m in index.members.iter().filter(|m| m.size > 0) {
        let mut buf = Vec::new();
        baler_format_legacy::Container::open(&index.container, &blob.reader(), m)
            .unwrap()
            .read_to_end(&mut buf)
            .unwrap();
        sizes.push(buf.len());
    }
    assert_eq!(sizes, [80, 80, 80, 286, 323, 1666, 1284]);
}

const ADF_UNCONVERT: u32 = 0x39e6_06e8;
const ADF_README: u32 = 0x600e_622f;
const ADF_GALAX: u32 = 0xde75_ddfd;

fn crc_xmodem(data: &[u8]) -> u16 {
    baler_format_legacy::crc::crc16_xmodem(0, data)
}

/// A `PackIt` header for `name` with the given fork sizes.
fn packit_header(name: &str, data: usize, rsrc: usize) -> Vec<u8> {
    let mut h = vec![0u8; 94];
    h[0] = name.len() as u8;
    h[1..=name.len()].copy_from_slice(name.as_bytes());
    h[64..68].copy_from_slice(b"TEXT");
    h[68..72].copy_from_slice(b"ttxt");
    h[76..80].copy_from_slice(&(data as u32).to_be_bytes());
    h[80..84].copy_from_slice(&(rsrc as u32).to_be_bytes());
    h[88..92].copy_from_slice(&3_000_000_000u32.to_be_bytes());
    let crc = crc_xmodem(&h[..92]);
    h[92..94].copy_from_slice(&crc.to_be_bytes());
    h
}

/// Writes `bytes` with a complete 8-level Huffman tree, so each symbol is its own value.
fn huffman(bytes: &[u8]) -> Vec<u8> {
    fn tree(bits: &mut Vec<bool>, depth: u32, prefix: u32) {
        if depth == 8 {
            bits.push(true);
            bits.extend((0..8).rev().map(|i| prefix >> i & 1 == 1));
        } else {
            bits.push(false);
            tree(bits, depth + 1, prefix << 1);
            tree(bits, depth + 1, prefix << 1 | 1);
        }
    }
    let mut bits: Vec<bool> = Vec::new();
    tree(&mut bits, 0, 0);
    for &b in bytes {
        bits.extend((0..8).rev().map(|i| b >> i & 1 == 1));
    }
    bits.chunks(8)
        .map(|c| {
            c.iter()
                .enumerate()
                .fold(0u8, |v, (i, &b)| v | u8::from(b) << (7 - i))
        })
        .collect()
}

#[test]
fn packit_stored_and_huffman() {
    let (data, rsrc) = (b"hello packit\n".to_vec(), b"resource bytes".to_vec());
    let mut record = packit_header("Read:Me", data.len(), rsrc.len());
    record.extend_from_slice(&data);
    record.extend_from_slice(&rsrc);
    let both: Vec<u8> = data.iter().chain(&rsrc).copied().collect();
    record.extend_from_slice(&crc_xmodem(&both).to_be_bytes());
    let mut archive = b"PMag".to_vec();
    archive.extend_from_slice(&record);
    archive.extend_from_slice(b"PMa4");
    archive.extend_from_slice(&huffman(&record));
    archive.extend_from_slice(b"PEnd");
    let index = baler_format_stuffit::open(Blob::from_vec(archive).reader()).unwrap();
    let mut cursor = index.cursor().unwrap();
    let mut got = Vec::new();
    for i in 0..index.len() {
        cursor
            .visit(i, &mut |entry, r| {
                let mut buf = Vec::new();
                r.read_to_end(&mut buf)?;
                got.push((entry.path.to_string(), buf));
                Ok(())
            })
            .unwrap();
    }
    assert_eq!(got.len(), 4);
    for pair in got.chunks(2) {
        assert_eq!(pair[0], ("Read:Me".to_owned(), data.clone()));
        assert_eq!(pair[1].0, "._Read:Me");
        assert_eq!(&pair[1].1[82..], &rsrc[..]);
        assert_eq!(&pair[1].1[50..58], b"TEXTttxt");
    }
}
