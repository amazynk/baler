//! Archives made with ARJ32 3.10 (`arj a -m<N> -r -p1`) from a small tree.

use baler_core::{EntryKind, IndexedArchive, io::Blob};

fn open(name: &str, corrupt: Option<usize>) -> impl IndexedArchive + use<> {
    let path = format!("{}/tests/fixtures/{name}", env!("CARGO_MANIFEST_DIR"));
    let mut data = std::fs::read(path).unwrap();
    if let Some(back) = corrupt {
        let n = data.len();
        data[n - back] ^= 0x55;
    }
    baler_format_arj::open(Blob::from_vec(data).reader()).unwrap()
}

fn list(name: &str) -> Vec<(String, EntryKind, u64, u32)> {
    let index = open(name, None);
    let mut cursor = index.cursor().unwrap();
    let mut out = Vec::new();
    for i in 0..index.len() {
        cursor
            .visit(i, &mut |entry, data| {
                let mut buf = Vec::new();
                data.read_to_end(&mut buf)?;
                out.push((
                    entry.path.to_string(),
                    entry.kind,
                    entry.size,
                    crc32fast::hash(&buf),
                ));
                Ok(())
            })
            .unwrap_or_else(|e| panic!("{name}: entry {i}: {e}"));
    }
    out.sort_by(|a, b| a.0.cmp(&b.0));
    out
}

fn files() -> Vec<(String, EntryKind, u64, u32)> {
    let f = |p: &str, s: u64, c: u32| (p.to_owned(), EntryKind::File, s, c);
    vec![
        f("docs/sub/random.bin", 3000, 0x6940_0b87),
        f("docs/text.txt", 28784, 0x25f9_96c2),
        f("empty.txt", 0, 0),
        f("hello.txt", 6, 0x363a_3020),
    ]
}

#[test]
fn every_method() {
    for m in 0..=4 {
        assert_eq!(list(&format!("m{m}.arj")), files(), "method {m}");
    }
}

#[test]
fn directories() {
    let got = list("dir.arj");
    assert_eq!(got[0], ("docs/sub".into(), EntryKind::Dir, 0, 0));
    assert_eq!(got.len(), 3);
}

#[test]
fn corrupt_data_is_caught() {
    for m in 1..=4 {
        let index = open(&format!("m{m}.arj"), Some(700));
        let mut cursor = index.cursor().unwrap();
        let cursor = &mut cursor;
        let failed = (0..index.len()).any(|i| {
            cursor
                .visit(i, &mut |_, data| {
                    std::io::copy(data, &mut std::io::sink())?;
                    Ok(())
                })
                .is_err()
        });
        assert!(failed, "method {m}");
    }
}

/// ARJ32 for Unix (host OS 2) stores Unix timestamps, not DOS ones; read as DOS times they
/// were invalid and the entries had no mtime (found by the differential tests).
#[test]
fn unix_host_times_are_unix_time() {
    use std::time::UNIX_EPOCH;
    let index = open("m0.arj", None);
    // The fixtures were made in November 2026.
    let (from, to) = (1_790_000_000, 1_800_000_000);
    for i in 0..index.len() {
        let e = index.entry(i).unwrap();
        let t = e
            .mtime
            .unwrap_or_else(|| panic!("`{}` has no mtime", e.path));
        let secs = t.duration_since(UNIX_EPOCH).unwrap().as_secs();
        assert!(secs > from && secs < to, "`{}`: {t:?}", e.path);
    }
}

fn volumes(names: &[&str]) -> Blob {
    let dir = format!("{}/tests/fixtures", env!("CARGO_MANIFEST_DIR"));
    let data = names
        .iter()
        .flat_map(|n| std::fs::read(format!("{dir}/{n}")).unwrap())
        .collect();
    Blob::from_vec(data)
}

/// Each entry's path with its size and CRC-32, or the error reading it.
type Read = (String, Result<(u64, u32), String>);

fn read_all(index: &impl IndexedArchive) -> Vec<Read> {
    let mut cursor = index.cursor().unwrap();
    (0..index.len())
        .map(|i| {
            let mut out = None;
            let res = cursor.visit(i, &mut |entry, data| {
                let mut buf = Vec::new();
                data.read_to_end(&mut buf)?;
                out = Some((
                    entry.path.to_string(),
                    buf.len() as u64,
                    crc32fast::hash(&buf),
                ));
                Ok(())
            });
            match (res, out) {
                (Ok(()), Some((p, n, c))) => (p, Ok((n, c))),
                (Err(e), _) => (format!("#{i}"), Err(e.to_string())),
                (Ok(()), None) => unreachable!(),
            }
        })
        .collect()
}

const SET: [&str; 5] = ["vol.arj", "vol.a01", "vol.a02", "vol.a03", "vol.a04"];

#[test]
fn multi_volume_set() {
    let index = baler_format_arj::open(volumes(&SET).reader()).unwrap();
    let mut got = read_all(&index);
    got.sort_by(|a, b| a.0.cmp(&b.0));
    let ok = |p: &str, n: u64, c: u32| (p.to_owned(), Ok((n, c)));
    assert_eq!(
        got,
        [
            ok("docs/random.bin", 9000, 0x283d_217a),
            ok("docs/text.txt", 110_159, 0x12eb_e561),
            ok("hello.txt", 6, 0x363a_3020),
        ]
    );
}

#[test]
fn volume_paths_from_any_volume() {
    let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures");
    for v in SET {
        let paths = baler_format_arj::volume_paths(&dir.join(v)).unwrap();
        let names: Vec<_> = paths
            .iter()
            .map(|p| p.file_name().unwrap().to_str().unwrap())
            .collect();
        assert_eq!(names, SET, "from {v}");
    }
    assert!(baler_format_arj::volume_paths(&dir.join("m1.arj")).is_none());
}

#[test]
fn missing_volumes_are_reported() {
    // The set without its last two volumes: the text runs on into a missing one.
    let index = baler_format_arj::open(volumes(&SET[..3]).reader()).unwrap();
    let got = read_all(&index);
    let err = got.iter().find_map(|(_, r)| r.clone().err()).unwrap();
    assert!(err.contains("missing"), "{err}");
    // A later volume alone: its first member began in an earlier one.
    let index = baler_format_arj::open(volumes(&SET[3..]).reader()).unwrap();
    let got = read_all(&index);
    let err = got.iter().find_map(|(_, r)| r.clone().err()).unwrap();
    assert!(err.contains("earlier"), "{err}");
}

#[test]
fn corrupt_piece_is_caught() {
    let mut data = Vec::new();
    for (i, n) in SET.iter().enumerate() {
        let mut v =
            std::fs::read(format!("{}/tests/fixtures/{n}", env!("CARGO_MANIFEST_DIR"))).unwrap();
        if i == 2 {
            // Inside the text's third piece.
            let mid = v.len() / 2;
            v[mid] ^= 0x55;
        }
        data.extend(v);
    }
    let index = baler_format_arj::open(Blob::from_vec(data).reader()).unwrap();
    assert!(read_all(&index).iter().any(|(_, r)| r.is_err()));
}
