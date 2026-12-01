//! Apple Archives built here field by field (no `aa` runs on Linux), uncompressed and in a
//! zlib block container: names, kinds, modes, times, data and the hash check.

use std::{
    io::{Read, Write},
    time::{Duration, UNIX_EPOCH},
};

use baler_core::{EntryKind, IndexedArchive, io::Blob};
use sha2::Digest;

/// One entry: header fields, the blobs they declare (`extra`), then the `DAT` blob.
fn entry(fields: &[(&str, Vec<u8>)], extra: &[u8], data: Option<&[u8]>) -> Vec<u8> {
    let mut h = Vec::new();
    for (key, value) in fields {
        h.extend_from_slice(key.as_bytes());
        h.extend_from_slice(value);
    }
    if let Some(d) = data {
        h.extend_from_slice(b"DATB");
        h.extend_from_slice(&(d.len() as u32).to_le_bytes());
    }
    let mut out = b"AA01".to_vec();
    out.extend_from_slice(&((h.len() + 6) as u16).to_le_bytes());
    out.extend_from_slice(&h);
    out.extend_from_slice(extra);
    if let Some(d) = data {
        out.extend_from_slice(d);
    }
    out
}

fn string(s: &str) -> Vec<u8> {
    let mut v = (s.len() as u16).to_le_bytes().to_vec();
    v.extend_from_slice(s.as_bytes());
    v
}

fn archive() -> Vec<u8> {
    let hello = b"hello from an Apple Archive\n";
    let sha: Vec<u8> = sha2::Sha256::digest(hello).to_vec();
    let mut mtm = 1_700_000_000i64.to_le_bytes().to_vec();
    mtm.extend_from_slice(&5u32.to_le_bytes());
    [
        entry(&[("TYP1", b"D".to_vec()), ("PATP", string(""))], b"", None),
        entry(
            &[
                ("TYP1", b"D".to_vec()),
                ("PATP", string("dir")),
                ("MOD2", 0o755u16.to_le_bytes().to_vec()),
            ],
            b"",
            None,
        ),
        entry(
            &[
                ("TYP1", b"F".to_vec()),
                ("PATP", string("dir/hello.txt")),
                ("MOD2", 0o640u16.to_le_bytes().to_vec()),
                ("MTMT", mtm),
                ("SH2H", sha),
                // An extended-attribute blob before the data: skipped.
                ("XATA", 3u16.to_le_bytes().to_vec()),
            ],
            b"xyz",
            Some(hello),
        ),
        entry(
            &[
                ("TYP1", b"L".to_vec()),
                ("PATP", string("link")),
                ("LNKP", string("dir/hello.txt")),
            ],
            b"",
            None,
        ),
        entry(
            &[("TYP1", b"F".to_vec()), ("PATP", string("empty"))],
            b"",
            Some(b""),
        ),
    ]
    .concat()
}

/// The entries: (path, kind, data).
fn read(raw: Vec<u8>) -> baler_core::Result<Vec<(String, EntryKind, Vec<u8>)>> {
    let index = baler_format_aar::open(Blob::from_vec(raw).reader())?;
    let mut out = Vec::new();
    let mut cursor = index.cursor()?;
    for i in 0..index.len() {
        cursor.visit(i, &mut |e, r| {
            let mut d = Vec::new();
            r.read_to_end(&mut d)?;
            out.push((e.path.to_string(), e.kind.clone(), d));
            Ok(())
        })?;
    }
    Ok(out)
}

#[test]
fn entries() {
    let got = read(archive()).unwrap();
    let names: Vec<_> = got.iter().map(|g| g.0.as_str()).collect();
    assert_eq!(names, ["dir", "dir/hello.txt", "link", "empty"]);
    assert_eq!(got[2].1, EntryKind::Symlink("dir/hello.txt".into()));
    let index = baler_format_aar::open(Blob::from_vec(archive()).reader()).unwrap();
    let e = index.entry(1).unwrap();
    assert_eq!(e.mode, Some(0o640));
    assert_eq!(e.mtime, Some(UNIX_EPOCH + Duration::new(1_700_000_000, 5)));
}

#[test]
fn hash_mismatch_fails() {
    let mut raw = archive();
    let at = raw.windows(10).position(|w| w == b"hello from").unwrap();
    raw[at] = b'j';
    assert!(read(raw).is_err());
}

#[test]
fn inside_a_zlib_container() {
    let plain = archive();
    let mut z = flate2::write::ZlibEncoder::new(Vec::new(), flate2::Compression::default());
    z.write_all(&plain).unwrap();
    let z = z.finish().unwrap();
    let mut c = b"pbzz".to_vec();
    c.extend_from_slice(&(1u64 << 20).to_be_bytes());
    c.extend_from_slice(&(plain.len() as u64).to_be_bytes());
    c.extend_from_slice(&(z.len() as u64).to_be_bytes());
    c.extend_from_slice(&z);
    let mut decoded = Vec::new();
    baler_codec_pbzx::PbzxReader::new(&c[..])
        .unwrap()
        .read_to_end(&mut decoded)
        .unwrap();
    assert_eq!(read(decoded).unwrap().len(), 4);
}

#[test]
fn damaged_archives_fail_cleanly() {
    let raw = archive();
    for i in 0..raw.len() {
        for v in [0u8, 0xff, 0x41] {
            let mut bad = raw.clone();
            bad[i] = v;
            let _ = read(bad);
        }
        let _ = read(raw[..i].to_vec());
    }
}
