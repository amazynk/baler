use baler_core::{EntryKind, IndexedArchive, io::Blob};
use baler_format_legacy::digest::Sha256;

use crate::{
    encode::{ALL, File, Journal, MAX, MID, MIN, STORED, Seg, XOR_PCOMP, block},
    open,
};

fn fixture(name: &str) -> Vec<u8> {
    std::fs::read(format!(
        "{}/tests/fixtures/{name}",
        env!("CARGO_MANIFEST_DIR")
    ))
    .unwrap()
}

fn hex(b: &[u8]) -> String {
    use std::fmt::Write;
    b.iter().fold(String::new(), |mut s, x| {
        let _ = write!(s, "{x:02X}");
        s
    })
}

/// Reads every member through the cursor, in index order.
fn extract_all(ix: &dyn IndexedArchive) -> Vec<(String, Vec<u8>)> {
    let mut cur = ix.cursor().unwrap();
    let mut out = Vec::new();
    for i in 0..ix.len() {
        cur.visit(i, &mut |e, r| {
            let mut data = Vec::new();
            r.read_to_end(&mut data)?;
            out.push((e.path.as_str().to_owned(), data));
            Ok(())
        })
        .unwrap();
    }
    out
}

/// zpaqfranz's autotest archive (real zpaq -m5 output): every file is named after the
/// SHA-256 of its contents: 9 MB through the -m5 model (about 25 s in a debug build, where
/// this crate is built with `opt-level = 3`).
#[test]
fn real_sha256() {
    let ix = open(Blob::from_vec(fixture("sha256.zpaq")).reader()).unwrap();
    assert_eq!(ix.len(), 256);
    assert_eq!(ix.container.versions().len(), 1);
    assert_eq!(ix.container.versions()[0].date, 20_220_920_104_036);
    for (name, data) in extract_all(&ix) {
        let mut h = Sha256::default();
        h.update(&data);
        assert_eq!(hex(&h.finish()), name);
    }
}

/// A deterministic, somewhat compressible test payload.
fn payload(seed: u32, len: usize) -> Vec<u8> {
    let words = [
        "zpaq ",
        "journal ",
        "fragment ",
        "block ",
        "model ",
        "mix ",
        "\n",
        "0123 ",
    ];
    let mut x = seed.wrapping_mul(2_654_435_761).wrapping_add(1);
    let mut out = Vec::with_capacity(len);
    while out.len() < len {
        x ^= x << 13;
        x ^= x >> 17;
        x ^= x << 5;
        out.extend_from_slice(words[(x % 8) as usize].as_bytes());
        if x % 7 == 0 {
            out.push((x >> 8) as u8);
        }
    }
    out.truncate(len);
    out
}

fn listing(ix: &dyn IndexedArchive) -> Vec<(String, u64, EntryKind)> {
    (0..ix.len())
        .map(|i| {
            let e = ix.entry(i).unwrap();
            (e.path.as_str().to_owned(), e.size, e.kind)
        })
        .collect()
}

fn sorted(mut v: Vec<(String, Vec<u8>)>) -> Vec<(String, Vec<u8>)> {
    v.sort();
    v
}

/// The streaming archive fixture: three blocks with different models, a file continued
/// over an unnamed segment, a postprocessed block and a segment without a size comment.
fn build_stream() -> (Vec<u8>, Vec<(String, Vec<u8>)>) {
    let a1 = payload(1, 3000);
    let a2 = payload(2, 2000);
    let b = payload(3, 5000);
    let c = payload(4, 700);
    let d = payload(5, 7000);
    let mut out = Vec::new();
    // A first block without the locator tag, as zpaq 1.x wrote them.
    block(
        &mut out,
        MIN,
        None,
        &[
            Seg {
                name: "a.txt",
                comment: &a1.len().to_string(),
                coded: &a1,
                plain: &a1,
                sha1: true,
            },
            Seg {
                name: "",
                comment: &a2.len().to_string(),
                coded: &a2,
                plain: &a2,
                sha1: true,
            },
            Seg {
                name: "dir\\b.txt",
                comment: "",
                coded: &b,
                plain: &b,
                sha1: false,
            },
        ],
        false,
    );
    let cx: Vec<u8> = c.iter().map(|x| x ^ 0x55).collect();
    block(
        &mut out,
        ALL,
        Some(XOR_PCOMP),
        &[Seg {
            name: "c.bin",
            comment: &c.len().to_string(),
            coded: &cx,
            plain: &c,
            sha1: true,
        }],
        true,
    );
    block(
        &mut out,
        STORED,
        None,
        &[Seg {
            name: "d.bin",
            comment: &d.len().to_string(),
            coded: &d,
            plain: &d,
            sha1: true,
        }],
        true,
    );
    let files = vec![
        ("a.txt".to_owned(), [a1, a2].concat()),
        ("c.bin".to_owned(), c),
        ("d.bin".to_owned(), d),
        ("dir/b.txt".to_owned(), b),
    ];
    (out, files)
}

fn unix(mode: u32) -> Vec<u8> {
    let m = mode.to_le_bytes();
    vec![b'u', m[0], m[1]]
}

fn xor(data: &[u8]) -> Vec<u8> {
    data.iter().map(|b| b ^ 0x55).collect()
}

/// Expected contents of each version of the journaling fixture.
struct JournalCase {
    archive: Vec<u8>,
    v1: Vec<(String, Vec<u8>)>,
    v3: Vec<(String, Vec<u8>)>,
}

#[allow(clippy::too_many_lines)] // three versions spelled out
fn build_journal() -> JournalCase {
    let a = payload(10, 2500);
    let b1 = payload(11, 1800);
    let b2 = [&payload(11, 1000)[..], b"changed"].concat();
    let gone = payload(12, 300);
    let a3 = [&a[..], b"appended"].concat();
    let (d1, d2, d3) = (20_200_101_120_000, 20_210_615_083_000, 20_221_231_235_959);
    let mut j = Journal::default();
    let dir = unix(0o40755);
    let file = unix(0o100_644);
    j.version(
        d1,
        &[
            File {
                name: "dir/",
                data: Some(b""),
                attr: &dir,
                date: d1,
            },
            File {
                name: "dir/a.txt",
                data: Some(&a),
                attr: &file,
                date: d1,
            },
            File {
                name: "b.txt",
                data: Some(&b1),
                attr: &unix(0o100_600),
                date: d1,
            },
            File {
                name: "empty",
                data: Some(b""),
                attr: b"",
                date: d1,
            },
            File {
                name: "gone.txt",
                data: Some(&gone),
                attr: &file,
                date: d1,
            },
        ],
        MID,
        None,
        1000,
        2,
    );
    j.version(
        d2,
        &[
            File {
                name: "b.txt",
                data: Some(&b2),
                attr: &file,
                date: d2,
            },
            File {
                name: "gone.txt",
                data: None,
                attr: b"",
                date: 0,
            },
            File {
                name: "dir/sub/copy.txt",
                data: Some(&a),
                attr: &file,
                date: d2,
            },
        ],
        ALL,
        Some((XOR_PCOMP, xor)),
        1000,
        3,
    );
    j.version(
        d3,
        &[File {
            name: "dir/a.txt",
            data: Some(&a3),
            attr: &[b'w', 0x01, 0, 0, 0],
            date: d3,
        }],
        STORED,
        None,
        1000,
        8,
    );
    let v1 = vec![
        ("b.txt".to_owned(), b1),
        ("dir".to_owned(), Vec::new()),
        ("dir/a.txt".to_owned(), a.clone()),
        ("empty".to_owned(), Vec::new()),
        ("gone.txt".to_owned(), gone),
    ];
    let v3 = vec![
        ("b.txt".to_owned(), b2),
        ("dir".to_owned(), Vec::new()),
        ("dir/a.txt".to_owned(), a3),
        ("dir/sub/copy.txt".to_owned(), a),
        ("empty".to_owned(), Vec::new()),
    ];
    JournalCase {
        archive: j.out,
        v1,
        v3,
    }
}

/// Fixtures written by the test compressor are checked in; they must stay reproducible.
#[test]
fn generated_fixtures_are_current() {
    let write = std::env::var_os("ZPAQ_WRITE_FIXTURES").is_some();
    for (name, bytes) in [
        ("stream.zpaq", build_stream().0),
        ("journal.zpaq", build_journal().archive),
    ] {
        if write {
            std::fs::write(
                format!("{}/tests/fixtures/{name}", env!("CARGO_MANIFEST_DIR")),
                &bytes,
            )
            .unwrap();
        }
        assert!(fixture(name) == bytes, "{name} differs from the generator");
    }
}

#[test]
fn stream_round_trip() {
    let (archive, files) = build_stream();
    assert!(crate::sniff(&archive) || archive.starts_with(b"zPQ"));
    let ix = open(Blob::from_vec(archive).reader()).unwrap();
    let names: Vec<_> = listing(&ix).into_iter().map(|(n, s, _)| (n, s)).collect();
    let want: Vec<_> = files
        .iter()
        .map(|(n, d)| (n.clone(), d.len() as u64))
        .collect();
    let mut got = names.clone();
    got.sort();
    assert_eq!(got, want);
    assert_eq!(sorted(extract_all(&ix)), files);
    // Each member alone (not as a run) too.
    for (i, (name, _)) in names.iter().enumerate() {
        let mut data = Vec::new();
        ix.cursor()
            .unwrap()
            .visit(i, &mut |_, r| {
                r.read_to_end(&mut data)?;
                Ok(())
            })
            .unwrap();
        assert_eq!(data, files.iter().find(|f| f.0 == *name).unwrap().1);
    }
}

#[test]
fn journal_versions() {
    let case = build_journal();
    let src = Blob::from_vec(case.archive.clone());
    let ix = open(src.reader()).unwrap();
    let versions: Vec<_> = ix
        .container
        .versions()
        .iter()
        .map(|v| (v.number, v.date))
        .collect();
    assert_eq!(
        versions,
        [
            (1, 20_200_101_120_000),
            (2, 20_210_615_083_000),
            (3, 20_221_231_235_959)
        ]
    );
    assert_eq!(sorted(extract_all(&ix)), case.v3);
    let l = listing(&ix);
    assert!(l.contains(&("dir".into(), 0, EntryKind::Dir)));
    let a = (0..ix.len())
        .find(|&i| ix.entry(i).unwrap().path.as_str() == "dir/a.txt")
        .unwrap();
    assert_eq!(ix.entry(a).unwrap().mode, Some(0o444));
    assert_eq!(
        ix.entry(a).unwrap().mtime,
        std::time::UNIX_EPOCH.checked_add(std::time::Duration::from_secs(1_672_531_199))
    );
    // Its first fragments are shared with version 1, so it reports that block's model.
    assert_eq!(ix.details(a).method.as_deref(), Some("ZPAQ CM/8"));

    let v1 = crate::open_version(src.reader(), Some(1)).unwrap();
    assert_eq!(sorted(extract_all(&v1)), case.v1);
    let b = (0..v1.len())
        .find(|&i| v1.entry(i).unwrap().path.as_str() == "b.txt")
        .unwrap();
    assert_eq!(v1.entry(b).unwrap().mode, Some(0o600));
    assert_eq!(v1.details(b).method.as_deref(), Some("ZPAQ CM/8"));
    let v0 = crate::open_version(src.reader(), Some(0)).unwrap();
    assert_eq!(v0.len(), 0);
}

#[test]
fn corrupt_data_is_detected() {
    let case = build_journal();
    // Flip a byte inside the stored data block of version 3.
    let pos = case
        .archive
        .windows(8)
        .rposition(|w| w == b"appended")
        .unwrap();
    let mut bad = case.archive.clone();
    bad[pos] ^= 1;
    let ix = open(Blob::from_vec(bad).reader()).unwrap();
    let a = (0..ix.len())
        .find(|&i| ix.entry(i).unwrap().path.as_str() == "dir/a.txt")
        .unwrap();
    let err = ix.cursor().unwrap().visit(a, &mut |_, r| {
        r.read_to_end(&mut Vec::new())?;
        Ok(())
    });
    assert!(err.is_err());
}

/// Random corruption must give errors, never panics or hangs.
#[test]
fn mutations_do_not_panic() {
    let mut inputs = [build_journal().archive, build_stream().0];
    inputs[1].truncate(12_000);
    let mut x = 12345u32;
    for round in 0..120 {
        let mut data = inputs[round % 2].clone();
        for _ in 0..=round % 4 {
            x = x.wrapping_mul(1_103_515_245).wrapping_add(12345);
            let at = (x >> 8) as usize % data.len();
            data[at] = (x >> 3) as u8;
        }
        if round % 5 == 0 {
            data.truncate((x as usize) % data.len());
        }
        if let Ok(ix) = open(Blob::from_vec(data).reader())
            && let Ok(mut cur) = ix.cursor()
        {
            for i in 0..ix.len() {
                let _ = cur.visit(i, &mut |_, r| {
                    r.read_to_end(&mut Vec::new())?;
                    Ok(())
                });
            }
        }
    }
}

#[test]
fn sniffing() {
    assert!(crate::sniff(&fixture("sha256.zpaq")));
    assert!(crate::sniff(b"zPQ\x01\x01\x00"));
    assert!(!crate::sniff(b"zPQ\x09\x01\x00"));
    assert!(!crate::sniff(b"7kSt"));
}

/// zpaqfranz's self-extractor payload (real zpaq streaming output, level 1, one unnamed
/// segment with a SHA-1).
#[test]
fn real_streaming() {
    let ix = open(Blob::from_vec(fixture("zsfx32.zpaq")).reader()).unwrap();
    assert_eq!(
        listing(&ix),
        [("unnamed".to_owned(), 223_744, EntryKind::File)]
    );
    let files = extract_all(&ix);
    assert_eq!(files[0].1.len(), 223_744);
    assert_eq!(&files[0].1[..2], b"MZ");
}

#[test]
fn real_sha256_listing() {
    let ix = open(Blob::from_vec(fixture("sha256.zpaq")).reader()).unwrap();
    let l = listing(&ix);
    assert_eq!(l.len(), 256);
    assert!(
        l.iter()
            .all(|(n, s, k)| n.len() == 64 && *s == 37_000 && *k == EntryKind::File)
    );
    assert_eq!(ix.details(0).method.as_deref(), Some("ZPAQ CM/23"));
}

#[test]
fn models_round_trip() {
    let data = payload(7, 20_000);
    for (config, pcomp) in [
        (STORED, false),
        (MIN, false),
        (MID, true),
        (MAX, false),
        (ALL, true),
    ] {
        let coded = if pcomp { xor(&data) } else { data.clone() };
        let mut out = Vec::new();
        block(
            &mut out,
            config,
            pcomp.then_some(XOR_PCOMP),
            &[Seg {
                name: "x",
                comment: "",
                coded: &coded,
                plain: &data,
                sha1: true,
            }],
            true,
        );
        let ix = open(Blob::from_vec(out).reader()).unwrap();
        assert_eq!(extract_all(&ix), [("x".to_owned(), data.clone())]);
    }
}

/// The start of sha256.zpaq's -m5 data block: its first fragments must match their SHA-1s
/// from the fragment table (the full block is checked by `real_sha256`).
#[test]
fn real_sha256_first_fragments() {
    let src = Blob::from_vec(fixture("sha256.zpaq")).reader();
    let ix = open(src.clone()).unwrap();
    let z = &ix.container;
    assert_eq!(z.blocks.len(), 1);
    let block = &z.blocks[0];
    let mut dec = crate::block::BlockDecoder::open(&src, block.offset).unwrap();
    dec.next_segment().unwrap().unwrap();
    let mut buf = vec![0u8; 80_000];
    let mut got = 0;
    while got < buf.len() {
        let n = dec.read_data(&mut buf[got..]).unwrap();
        assert!(n > 0);
        got += n;
    }
    let mut checked = 0;
    for id in block.frags.clone() {
        let f = &z.frags[&id];
        if f.start + f.size > buf.len() {
            break;
        }
        let mut h = baler_format_legacy::digest::Sha1::default();
        h.update(&buf[f.start..f.start + f.size]);
        assert_eq!(h.finish(), f.sha1, "fragment {id}");
        checked += 1;
    }
    assert!(checked >= 2, "{checked}");
}

/// Every member's name and contents.
fn contents(ix: &dyn IndexedArchive) -> Vec<(String, Vec<u8>)> {
    let mut cursor = ix.cursor().unwrap();
    (0..ix.len())
        .map(|i| {
            let mut got = (String::new(), Vec::new());
            cursor
                .visit(i, &mut |e, r| {
                    got.0 = e.path.to_string();
                    r.read_to_end(&mut got.1)?;
                    Ok(())
                })
                .unwrap();
            got
        })
        .collect()
}

/// `journal-key.zpaq` is `journal.zpaq` encrypted by libzpaq 7.15 itself (`stretchKey` and
/// `AES_CTR`, as `zpaq -key "secret key"` writes; see the fixtures' NOTICE).
#[test]
fn encrypted_archive_opens_with_its_password() {
    use baler_core::Error;
    let plain = open(Blob::from_vec(fixture("journal.zpaq")).reader()).unwrap();
    let enc = fixture("journal-key.zpaq");
    assert!(!crate::sniff(&enc) && crate::plausible_encrypted(&enc));
    let open_with =
        |pw: Option<&[u8]>| crate::open_with_password(Blob::from_vec(enc.clone()).reader(), pw);
    assert!(matches!(
        open_with(None).unwrap_err(),
        Error::PasswordRequired { .. }
    ));
    assert!(matches!(
        open_with(Some(b"wrong")).unwrap_err(),
        Error::WrongPassword { .. }
    ));
    let ix = open_with(Some(b"secret key")).unwrap();
    assert_eq!(listing(&ix), listing(&plain));
    assert_eq!(contents(&ix), contents(&plain));
    // A plain archive ignores the password.
    let again =
        crate::open_with_password(Blob::from_vec(fixture("journal.zpaq")).reader(), Some(b"x"))
            .unwrap();
    assert_eq!(listing(&again), listing(&plain));
    // Our test encryptor writes the same bytes as libzpaq.
    let salt: [u8; 32] = enc[..32].try_into().unwrap();
    assert!(crate::crypt::encrypt(&fixture("journal.zpaq"), b"secret key", salt) == enc);
}

/// Profiling aid (not run by default): decodes the first `ZPAQ_BENCH_BYTES` bytes
/// (default 1 MB) of the -m5 fixture's data block.
#[test]
#[ignore = "benchmark"]
fn bench_m5_prefix() {
    let want: usize = std::env::var("ZPAQ_BENCH_BYTES")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(1 << 20);
    let src = Blob::from_vec(fixture("sha256.zpaq")).reader();
    let ix = open(src.clone()).unwrap();
    let block = &ix.container.blocks[0];
    let mut dec = crate::block::BlockDecoder::open(&src, block.offset).unwrap();
    dec.next_segment().unwrap().unwrap();
    let mut buf = vec![0u8; want];
    let mut got = 0;
    while got < buf.len() {
        let n = dec.read_data(&mut buf[got..]).unwrap();
        assert!(n > 0);
        got += n;
    }
    let mut h = baler_format_legacy::digest::Sha1::default();
    h.update(&buf);
    eprintln!("{} bytes, sha1 {}", got, hex(&h.finish()));
}

/// Pins the compressed bytes of each built-in model on mixed text and noise, so that
/// optimisations of the shared predictor and ZPAQL machine stay bit-exact (a round trip
/// alone would not notice a change made the same way on both sides).
#[test]
fn models_are_pinned() {
    let mut data = payload(11, 60_000);
    let mut x = 0x9e37_79b9u32;
    for i in 0..40_000u32 {
        x ^= x << 13;
        x ^= x >> 17;
        x ^= x << 5;
        // Noise of a few strengths: high entropy, a small alphabet, and long runs.
        data.push(match i / 10_000 {
            0 => x as u8,
            1 => b'a' + (x % 5) as u8,
            2 => (i / 300) as u8,
            _ => data[i as usize * 7 % 50_000],
        });
    }
    data.extend_from_slice(&payload(3, 40_000));
    let mut sums = Vec::new();
    for config in [MIN, MID, MAX, ALL] {
        let mut out = Vec::new();
        block(
            &mut out,
            config,
            None,
            &[Seg {
                name: "x",
                comment: "",
                coded: &data,
                plain: &data,
                sha1: true,
            }],
            true,
        );
        let mut h = baler_format_legacy::digest::Sha1::default();
        h.update(&out);
        sums.push(format!("{} {}", out.len(), hex(&h.finish())));
        let ix = open(Blob::from_vec(out).reader()).unwrap();
        assert_eq!(extract_all(&ix), [("x".to_owned(), data.clone())]);
    }
    assert_eq!(
        sums,
        [
            "34117 2EC9B57436F16F22D289FB8A808264FBEF61E067",
            "30784 3BC47E794E5135CB89778A08E23CB14422ED4033",
            "29672 9DBEB622F8009648D2DE8AA766FEF358723D42E1",
            "31760 D785A452D3144D035D76647FB88A3EED70F65BA4",
        ]
    );
}
