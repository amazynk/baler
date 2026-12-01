//! Containers built in the test, since none of these formats has checksums to get wrong.

use baler_core::{IndexedArchive, io::Blob};

fn list(index: &impl IndexedArchive) -> Vec<(String, Vec<u8>)> {
    let mut cursor = index.cursor().unwrap();
    let mut out = Vec::new();
    for i in 0..index.len() {
        cursor
            .visit(i, &mut |e, d| {
                let mut buf = Vec::new();
                d.read_to_end(&mut buf)?;
                out.push((e.path.to_string(), buf));
                Ok(())
            })
            .unwrap();
    }
    out
}

fn padded(name: &str, len: usize) -> Vec<u8> {
    let mut v = name.as_bytes().to_vec();
    v.resize(len, 0);
    v
}

#[test]
fn grp() {
    let mut f = b"KenSilverman".to_vec();
    f.extend_from_slice(&2u32.to_le_bytes());
    for (n, s) in [("A.TXT", 3u32), ("A.TXT", 2)] {
        f.extend(padded(n, 12));
        f.extend_from_slice(&s.to_le_bytes());
    }
    f.extend_from_slice(b"abcde");
    let index = baler_format_game::open_grp(Blob::from_vec(f).reader()).unwrap();
    assert_eq!(
        list(&index),
        [
            ("A.TXT".into(), b"abc".to_vec()),
            ("A.TXT.1".into(), b"de".to_vec())
        ]
    );
}

#[test]
fn pak() {
    let mut f = b"PACK".to_vec();
    f.extend_from_slice(&15u32.to_le_bytes());
    f.extend_from_slice(&64u32.to_le_bytes());
    f.extend_from_slice(b"xyz");
    f.extend(padded("maps/e1m1.bsp", 56));
    f.extend_from_slice(&12u32.to_le_bytes());
    f.extend_from_slice(&3u32.to_le_bytes());
    let index = baler_format_game::open_pak(Blob::from_vec(f).reader()).unwrap();
    assert_eq!(list(&index), [("maps/e1m1.bsp".into(), b"xyz".to_vec())]);
}

#[test]
fn wad() {
    let lumps: [(&str, &[u8]); 5] = [
        ("E1M1", b""),
        ("THINGS", b"t1"),
        ("E1M2", b""),
        ("THINGS", b"t2"),
        ("PLAYPAL", b"p"),
    ];
    let mut data = Vec::new();
    let mut dir = Vec::new();
    for (n, d) in lumps {
        dir.extend_from_slice(&(12 + data.len() as u32).to_le_bytes());
        dir.extend_from_slice(&(d.len() as u32).to_le_bytes());
        dir.extend(padded(n, 8));
        data.extend_from_slice(d);
    }
    let mut f = b"PWAD".to_vec();
    f.extend_from_slice(&5u32.to_le_bytes());
    f.extend_from_slice(&(12 + data.len() as u32).to_le_bytes());
    f.extend(data);
    f.extend(dir);
    let index = baler_format_game::open_wad(Blob::from_vec(f).reader()).unwrap();
    let names: Vec<String> = list(&index).into_iter().map(|e| e.0).collect();
    assert_eq!(
        names,
        ["E1M1", "E1M1/THINGS", "E1M2", "E1M2/THINGS", "PLAYPAL"]
    );
}
