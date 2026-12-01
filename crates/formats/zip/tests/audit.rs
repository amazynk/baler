//! `audit`: zips tampered with byte by byte, each anomaly found and named; clean zips, and
//! self-extractors, pass.

use std::io::{Cursor, Write};

use zip::{CompressionMethod, ZipWriter, write::SimpleFileOptions};

fn make(files: &[(&str, &[u8])]) -> Vec<u8> {
    let mut w = ZipWriter::new(Cursor::new(Vec::new()));
    let opts = SimpleFileOptions::default().compression_method(CompressionMethod::Deflated);
    for (name, body) in files {
        w.start_file(*name, opts).unwrap();
        w.write_all(body).unwrap();
    }
    w.finish().unwrap().into_inner()
}

fn audit(data: &[u8]) -> Vec<String> {
    baler_format_zip::audit(&mut Cursor::new(data)).unwrap()
}

fn two() -> Vec<u8> {
    make(&[
        ("a.txt", b"alpha alpha alpha"),
        ("b.txt", b"bravo bravo bravo"),
    ])
}

fn find(data: &[u8], sig: &[u8]) -> Vec<usize> {
    data.windows(sig.len())
        .enumerate()
        .filter(|(_, w)| *w == sig)
        .map(|(i, _)| i)
        .collect()
}

fn has(found: &[String], text: &str) -> bool {
    found.iter().any(|f| f.contains(text))
}

#[test]
fn clean_zip_and_self_extractor_pass() {
    assert_eq!(audit(&two()), Vec::<String>::new());
    let mut sfx = b"MZ\x90\x00 stub code".to_vec();
    sfx.extend(two());
    assert_eq!(audit(&sfx), Vec::<String>::new());
}

#[test]
fn concatenated_archives() {
    let mut both = make(&[("decoy.txt", b"nothing to see")]);
    both.extend(two());
    let found = audit(&both);
    assert!(has(&found, "concatenated"), "{found:?}");
    // Either way round: readers find the last end record, so the first archive is the
    // one hiding in front.
    let mut tail = two();
    tail.extend(make(&[("hidden.exe", b"MZ payload")]));
    assert!(has(&audit(&tail), "concatenated"));
    // Entries appended without a directory of their own, seen only by streaming readers.
    let extra = make(&[("hidden.exe", b"MZ payload")]);
    let cd = find(&extra, b"PK\x01\x02")[0];
    let mut tail = two();
    tail.extend(&extra[..cd]);
    let found = audit(&tail);
    assert!(
        has(&found, "after the end record hold another archive"),
        "{found:?}"
    );
}

#[test]
fn junk_before_and_after() {
    let mut data = b"junk junk junk".to_vec();
    data.extend(two());
    data.extend(b"trailer");
    let found = audit(&data);
    assert!(has(&found, "14 bytes of unknown data before"), "{found:?}");
    assert!(has(&found, "7 bytes of unknown data after"), "{found:?}");
}

#[test]
fn local_header_disagrees() {
    let mut data = two();
    let local = find(&data, b"PK\x03\x04")[1];
    // Zombie ZIP: the local header claims "stored" while the central directory says deflate.
    data[local + 8] = 0;
    // And a different name of the same length.
    data[local + 30] = b'z';
    let found = audit(&data);
    assert!(
        has(
            &found,
            "`b.txt`: the local header says compression method 0"
        ),
        "{found:?}"
    );
    assert!(
        has(&found, "the local header names it `z.txt`"),
        "{found:?}"
    );
}

#[test]
fn overlapping_and_hidden_entries() {
    let mut data = two();
    // Point the second central record at the first local header.
    let central = find(&data, b"PK\x01\x02")[1];
    data[central + 42..central + 46].copy_from_slice(&0u32.to_le_bytes());
    let found = audit(&data);
    assert!(has(&found, "overlaps"), "{found:?}");
    assert!(has(&found, "is not in the central directory"), "{found:?}");
}

#[test]
fn names_that_collide() {
    let found = audit(&make(&[("Read.me", b"1"), ("read.ME", b"2")]));
    assert!(has(&found, "differ only in case"), "{found:?}");
}
