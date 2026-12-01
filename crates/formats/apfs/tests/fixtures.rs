//! A container made by `apfs_make.py` (see `tests/fixtures/NOTICE`): three volumes,
//! cross-checked with 7-Zip.

use std::io::Read;

use baler_core::{EntryKind, IndexedArchive, io::Blob};
use baler_format_volume::{BlobVolume, DiskBuilder, Volume};

fn image() -> Vec<u8> {
    fixture("apfs.img")
}

fn fixture(name: &str) -> Vec<u8> {
    let path = format!("{}/tests/fixtures/{name}.gz", env!("CARGO_MANIFEST_DIR"));
    let mut raw = Vec::new();
    flate2::read::GzDecoder::new(std::fs::File::open(path).unwrap())
        .read_to_end(&mut raw)
        .unwrap();
    raw
}

type Contents = Vec<(
    String,
    EntryKind,
    Vec<u8>,
    Option<u32>,
    Vec<(String, Vec<u8>)>,
)>;

fn contents(raw: Vec<u8>) -> baler_core::Result<(Vec<(String, bool)>, Contents)> {
    let src = Blob::from_vec(raw).reader();
    let vol: Volume = BlobVolume::volume(src.clone())?;
    if !baler_format_apfs::probe(&*vol) {
        return Err(baler_core::Error::UnknownFormat);
    }
    let mut disk = DiskBuilder::new();
    let mut vols = Vec::new();
    for v in baler_format_apfs::open(vol)? {
        vols.push((v.name.clone(), v.encrypted));
        // The generator writes the hashes the reader recomputes.
        assert_eq!(v.hash_mismatches, 0, "{}", v.name);
        disk.mount(&v.name, v.listing)?;
        for s in v.snapshots {
            disk.mount(&format!("{}/@snapshots/{}", v.name, s.name), s.listing)?;
        }
    }
    let index = disk.finish(src);
    let mut cursor = index.cursor()?;
    let mut out = Vec::new();
    for i in 0..index.len() {
        cursor.visit(i, &mut |e, r| {
            let mut buf = Vec::new();
            r.read_to_end(&mut buf)?;
            assert_eq!(buf.len() as u64, e.size, "{}", e.path);
            let xattrs = e.meta.map_or_else(Vec::new, |m| m.xattrs.clone());
            out.push((e.path.to_string(), e.kind, buf, e.mode, xattrs));
            Ok(())
        })?;
    }
    Ok((vols, out))
}

#[test]
fn volumes_files_links_and_compression() {
    let (vols, all) = contents(image()).unwrap();
    assert_eq!(
        vols,
        [
            ("Data".to_owned(), false),
            ("Plain".to_owned(), false),
            ("Locked".to_owned(), true)
        ]
    );
    let get = |p: &str| {
        all.iter().find(|e| e.0 == p).unwrap_or_else(|| {
            panic!(
                "{p} missing: {:?}",
                all.iter().map(|e| &e.0).collect::<Vec<_>>()
            )
        })
    };
    // Hashed (case-insensitive) and plain directory records read the same.
    for v in ["Data", "Plain"] {
        let p = |s: &str| format!("{v}/{s}");
        assert_eq!(get(&p("dir/sub/deep.txt")).2, b"deep file\n");
        assert_eq!(get(&p("dir/sub/deep.txt")).3, Some(0o640));
        assert_eq!(get(&p("Ünïcødé.txt")).2, b"umlaut\n");
        assert_eq!(
            get(&p("Long File Name with spaces.txt")).2,
            b"with spaces\n"
        );
        assert_eq!(get(&p("empty.txt")).2, b"");
        assert_eq!(get(&p("empty_dir")).1, EntryKind::Dir);
        assert_eq!(get(&p("link")).1, EntryKind::Symlink("hello.txt".into()));
        assert_eq!(
            get(&p("dir/sub/uplink")).1,
            EntryKind::Symlink("../../hello.txt".into())
        );
        let big = &get(&p("big.bin")).2;
        assert_eq!((big.len(), &big[1..4]), (40000, &[31u8, 62, 93][..]));
        let sparse = &get(&p("sparse.bin")).2;
        assert_eq!(sparse.len(), 1_048_580);
        assert!(sparse[..1_048_576].iter().all(|&b| b == 0));
        assert_eq!(&sparse[1_048_576..], b"tail");
        // hello.txt and dir/hardlink.txt are one inode: the first name walked is the file.
        let (a, b) = (get(&p("dir/hardlink.txt")), get(&p("hello.txt")));
        assert_eq!(a.2, b"hello world\n");
        assert!(
            matches!(&b.1, EntryKind::Hardlink(t) if t.as_str() == p("dir/hardlink.txt")),
            "{b:?}"
        );
        let xattrs = &a.4;
        assert!(xattrs.contains(&("user.comment".into(), b"an embedded attribute".to_vec())));
        let big_attr = &xattrs.iter().find(|x| x.0 == "user.big").unwrap().1;
        assert_eq!(big_attr.len(), 6000);
        assert_eq!(big_attr[5999], (5999 * 7 % 256) as u8);
        // decmpfs: zlib inline and in the resource fork, LZVN and LZFSE stored.
        let text: Vec<u8> = (0..200)
            .flat_map(|i| format!("compressed line {i}\n").into_bytes())
            .collect();
        assert_eq!(get(&p("compressed_inline.txt")).2, text);
        let fork: Vec<u8> = (0..7000)
            .flat_map(|i| format!("resource fork line {i:06}\n").into_bytes())
            .collect();
        assert_eq!(get(&p("compressed_rsrc.txt")).2, fork);
        assert!(
            get(&p("compressed_rsrc.txt")).4.is_empty(),
            "fork shown as xattr"
        );
        assert_eq!(get(&p("lzvn_stored.txt")).2, b"stored as is\n");
        assert_eq!(get(&p("lzfse.txt")).2, b"lzfse stored block\n");
    }
    assert!(!all.iter().any(|e| e.0.starts_with("Locked/")));
}

#[test]
fn checksums_and_damage() {
    let raw = image();
    // A flipped byte inside the file-system tree fails its Fletcher-64 checksum.
    let mut bad = raw.clone();
    let nxsb = 0;
    assert_eq!(&bad[nxsb + 32..nxsb + 36], b"NXSB");
    // Corrupt every object after the superblocks' area: some B-tree node is hit.
    for block in 17..bad.len() / 4096 {
        let at = block * 4096 + 100;
        if bad[block * 4096 + 24] == 3 {
            bad[at] ^= 0xff;
        }
    }
    let err = contents(bad).err().unwrap();
    assert!(err.to_string().contains("checksum"), "{err}");
    // Truncations and random damage fail cleanly.
    let mut x = 0x2545_f491_4f6c_dd1du64;
    for round in 0..40 {
        let mut b = raw.clone();
        for _ in 0..8 {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            let at = (x as usize) % b.len().min(1 << 20);
            b[at] = (x >> 32) as u8;
        }
        let _ = contents(b);
        let _ = contents(raw[..raw.len() * round / 40].to_vec());
    }
}

/// A volume with one snapshot (`apfs_make.py ... ci+snap`): the snapshot's tree shares the
/// live tree's virtual root, mapped by the object map at an older transaction.
#[test]
fn snapshots_resolve_at_their_transaction() {
    let raw = fixture("apfs_snap.img");
    let vol: Volume = BlobVolume::volume(Blob::from_vec(raw.clone()).reader()).unwrap();
    let vols = baler_format_apfs::open(vol).unwrap();
    let [v] = vols.as_slice() else {
        panic!("{vols:?}")
    };
    let snaps: Vec<_> = v
        .snapshots
        .iter()
        .map(|s| (s.name.as_str(), s.xid))
        .collect();
    assert_eq!(snaps, [("before update", 3)]);
    let (_, all) = contents(raw).unwrap();
    let get = |p: &str| all.iter().find(|e| e.0 == p).map(|e| &e.2);
    // The live tree is at the top as before; the snapshot below @snapshots.
    assert_eq!(get("Data/dir/hardlink.txt").unwrap(), b"hello world\n");
    assert_eq!(get("Data/dir/sub/deep.txt").unwrap(), b"deep file\n");
    let s = "Data/@snapshots/before update";
    assert_eq!(
        get(&format!("{s}/hello.txt")).unwrap(),
        b"hello from the snapshot\n"
    );
    assert_eq!(
        get(&format!("{s}/removed.txt")).unwrap(),
        b"deleted after the snapshot\n"
    );
    assert_eq!(
        get(&format!("{s}/old/notes.txt")).unwrap(),
        b"kept only in the snapshot\n"
    );
    assert!(get(&format!("{s}/dir/sub/deep.txt")).is_none());
    assert!(get("Data/removed.txt").is_none());
}
