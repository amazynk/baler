//! A real CHM (the wxWidgets help sample, see `tests/fixtures/NOTICE`): every member must
//! match what 7-Zip extracts, whether decoded in one pass or read on its own.

use std::collections::BTreeMap;

use baler_core::{EntryKind, IndexedArchive, io::Blob};

fn fixture() -> Vec<u8> {
    std::fs::read(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/tests/fixtures/doc.chm"
    ))
    .unwrap()
}

/// Path → (CRC-32, size), from 7-Zip.
fn manifest() -> BTreeMap<String, (u32, u64)> {
    let text = std::fs::read_to_string(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/tests/fixtures/doc.chm.manifest"
    ))
    .unwrap();
    text.lines()
        .map(|l| {
            let mut f = l.splitn(3, ' ');
            let crc = u32::from_str_radix(f.next().unwrap(), 16).unwrap();
            let size = f.next().unwrap().parse().unwrap();
            (f.next().unwrap().to_owned(), (crc, size))
        })
        .collect()
}

fn crc(data: &[u8]) -> u32 {
    let mut h = crc32fast::Hasher::new();
    h.update(data);
    h.finalize()
}

#[test]
fn members_match_7zip() {
    let want = manifest();
    let index = baler_format_chm::open(Blob::from_vec(fixture()).reader()).unwrap();
    let mut cursor = index.cursor().unwrap();
    let mut files = BTreeMap::new();
    let mut dirs = Vec::new();
    // In runs, as extraction reads them.
    for run in index.runs().unwrap() {
        cursor
            .visit_run(run, &mut |entry, r| {
                let mut data = Vec::new();
                r.read_to_end(&mut data)?;
                match entry.kind {
                    EntryKind::Dir => dirs.push(entry.path.to_string()),
                    _ => {
                        files.insert(entry.path.to_string(), (crc(&data), data.len() as u64));
                    }
                }
                Ok(())
            })
            .unwrap();
    }
    assert_eq!(files, want);
    dirs.sort();
    assert_eq!(dirs, ["$WWAssociativeLinks", "$WWKeywordLinks"]);
    // One at a time, as a viewer reads them.
    for i in 0..index.len() {
        cursor
            .visit(i, &mut |entry, r| {
                let mut data = Vec::new();
                r.read_to_end(&mut data)?;
                if entry.kind == EntryKind::File {
                    assert_eq!(
                        want[entry.path.as_str()],
                        (crc(&data), data.len() as u64),
                        "{}",
                        entry.path
                    );
                }
                Ok(())
            })
            .unwrap();
    }
}

/// A tiny deterministic generator for the damage below.
struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }
}

#[test]
fn damaged_files_fail_cleanly() {
    let raw = fixture();
    let mut rng = Rng(0x5851_f42d_4c95_7f2d);
    for round in 0..300 {
        let mut bad = raw.clone();
        for _ in 0..=round % 8 {
            let at = (rng.next() % bad.len() as u64) as usize;
            bad[at] = rng.next() as u8;
        }
        if round % 50 == 0 {
            bad.truncate((rng.next() % bad.len() as u64) as usize);
        }
        let Ok(index) = baler_format_chm::open(Blob::from_vec(bad).reader()) else {
            continue;
        };
        let mut cursor = index.cursor().unwrap();
        for run in index.runs().unwrap() {
            let _ = cursor.visit_run(run, &mut |_, r| {
                std::io::copy(r, &mut std::io::sink())?;
                Ok(())
            });
        }
    }
}
