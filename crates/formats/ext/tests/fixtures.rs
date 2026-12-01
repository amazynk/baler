//! Images made by `mke2fs -d` (see `tests/fixtures/NOTICE`); contents cross-checked with
//! 7-Zip and debugfs.

use std::{io::Read, sync::Arc};

use baler_core::{EntryKind, IndexedArchive, io::Blob};
use baler_format_volume::{BlobVolume, DiskBuilder, Volume};

fn contents(name: &str) -> Vec<(String, EntryKind, Vec<u8>, Option<u32>)> {
    let path = format!("{}/tests/fixtures/{name}.gz", env!("CARGO_MANIFEST_DIR"));
    let mut raw = Vec::new();
    flate2::read::GzDecoder::new(std::fs::File::open(path).unwrap())
        .read_to_end(&mut raw)
        .unwrap();
    let src = Blob::from_vec(raw).reader();
    let vol: Volume = Arc::new(BlobVolume::new(src.clone()).unwrap());
    assert!(baler_format_ext::probe(&*vol));
    let mut disk = DiskBuilder::new();
    disk.mount("", baler_format_ext::open(vol).unwrap())
        .unwrap();
    let index = disk.finish(src);
    let mut cursor = index.cursor().unwrap();
    let mut out = Vec::new();
    for i in 0..index.len() {
        cursor
            .visit(i, &mut |e, r| {
                let mut buf = Vec::new();
                r.read_to_end(&mut buf)?;
                assert_eq!(buf.len() as u64, e.size, "{}", e.path);
                out.push((e.path.to_string(), e.kind, buf, e.mode));
                Ok(())
            })
            .unwrap();
    }
    out.sort_by(|a, b| a.0.cmp(&b.0));
    out
}

#[test]
fn ext2_ext4_and_inline_data() {
    for name in ["ext2.img", "ext4.img", "ext4_inline.img"] {
        let all = contents(name);
        let get = |p: &str| {
            all.iter().find(|e| e.0 == p).unwrap_or_else(|| {
                panic!(
                    "{name}: {p} missing: {:?}",
                    all.iter().map(|e| &e.0).collect::<Vec<_>>()
                )
            })
        };
        let hello = [get("hello.txt"), get("dir/hardlink.txt")];
        assert!(
            hello
                .iter()
                .any(|e| e.1 == EntryKind::File && e.2 == b"hello world\n")
        );
        assert_eq!(get("hello.txt").3, Some(0o755), "{name}");
        assert_eq!(get("dir/sub/deep.txt").2, b"deep file\n", "{name}");
        assert_eq!(get("dir/sub/deep.txt").3, Some(0o640), "{name}");
        assert_eq!(get("Ünïcødé.txt").2, b"umlaut\n", "{name}");
        assert_eq!(get("Long File Name with spaces.txt").2, b"with spaces\n");
        assert_eq!(get("empty.txt").2, b"");
        assert_eq!(get("empty_dir").1, EntryKind::Dir);
        assert_eq!(get("lost+found").1, EntryKind::Dir);
        assert_eq!(get("fifo").1, EntryKind::Special);
        assert_eq!(get("link").1, EntryKind::Symlink("hello.txt".into()));
        assert_eq!(
            get("dir/sub/uplink").1,
            EntryKind::Symlink("../../hello.txt".into())
        );
        let big = &get("big.bin").2;
        assert_eq!(big.len(), 40000);
        assert_eq!(&big[1..4], &[31, 62, 93]);
        let sparse = &get("sparse.bin").2;
        assert_eq!(sparse.len(), 1_048_580);
        assert!(sparse[..1_048_576].iter().all(|&b| b == 0));
        assert_eq!(&sparse[1_048_576..], b"tail");
        // One of the two names is the file, the other a hard link to it.
        let (a, b) = (get("hello.txt"), get("dir/hardlink.txt"));
        assert!(
            matches!(&b.1, EntryKind::Hardlink(t) if t.as_str() == "hello.txt")
                || matches!(&a.1, EntryKind::Hardlink(t) if t.as_str() == "dir/hardlink.txt"),
            "{name}: {a:?} {b:?}"
        );
    }
}

fn listing(raw: Vec<u8>) -> (Vec<(String, Vec<u8>)>, Option<String>) {
    let src = Blob::from_vec(raw).reader();
    let vol: Volume = Arc::new(BlobVolume::new(src.clone()).unwrap());
    let mut disk = DiskBuilder::new();
    disk.mount("", baler_format_ext::open(vol).unwrap())
        .unwrap();
    let index = disk.finish(src);
    let mut cursor = index.cursor().unwrap();
    let mut out = Vec::new();
    for i in 0..index.len() {
        cursor
            .visit(i, &mut |e, r| {
                let mut buf = Vec::new();
                r.read_to_end(&mut buf)?;
                out.push((e.path.to_string(), buf));
                Ok(())
            })
            .unwrap();
    }
    (out, index.info().comment)
}

fn raw(name: &str) -> Vec<u8> {
    let path = format!("{}/tests/fixtures/{name}.gz", env!("CARGO_MANIFEST_DIR"));
    let mut raw = Vec::new();
    flate2::read::GzDecoder::new(std::fs::File::open(path).unwrap())
        .read_to_end(&mut raw)
        .unwrap();
    raw
}

/// Volumes left with committed transactions in their journal (see `ext_journal.sh`): no
/// checksums (ext3), v3 checksums with 64-bit tags, v2 checksums.
#[test]
fn journals_are_replayed_in_memory() {
    for name in [
        "ext3_journal.img",
        "ext4_journal.img",
        "ext4_journal_v2.img",
    ] {
        let (all, note) = listing(raw(name));
        let get = |p: &str| all.iter().find(|e| e.0 == p).map(|e| e.1.as_slice());
        // Transaction 1 renamed hello.txt and rewrote its block; the block logged by
        // transaction 2 was revoked by 3; transaction 4 was never committed.
        assert_eq!(
            get("jello.txt"),
            Some(&b"JOURNALED!!\n"[..]),
            "{name}: {all:?}"
        );
        assert_eq!(get("hello.txt"), None, "{name}");
        assert_eq!(get("other.txt"), Some(&b"other file\n"[..]), "{name}");
        assert_eq!(get("deep.txt"), Some(&b"deep file\n"[..]), "{name}");
        let note = note.unwrap();
        assert!(
            note.contains("3 journal transactions replayed"),
            "{name}: {note}"
        );
    }
}

/// A transaction whose commit block fails its checksum ends the log: nothing from it on is
/// replayed.
#[test]
fn a_bad_commit_block_ends_the_log() {
    let mut img = raw("ext4_journal.img");
    let commit = (0..img.len() / 1024)
        .map(|b| b * 1024)
        .find(|&at| img[at..at + 12] == [0xc0, 0x3b, 0x39, 0x98, 0, 0, 0, 2, 0, 0, 0, 1])
        .unwrap();
    img[commit + 48] ^= 1; // the commit time
    let (all, note) = listing(img);
    let names: Vec<&str> = all.iter().map(|e| e.0.as_str()).collect();
    assert!(names.contains(&"hello.txt"), "{names:?}");
    assert!(!names.contains(&"jello.txt"), "{names:?}");
    assert_eq!(note, None);
}

/// Fast commits (`ext_fast_commit.py`): after the (empty) jbd2 log, the fast-commit area's
/// commits are applied as e2fsck applies them; the last commit, whose CRC is wrong, is
/// not. `e2fsck -fy` on a copy gives the same files (debugfs).
#[test]
fn fast_commits_are_replayed_in_memory() {
    let (all, note) = listing(raw("ext4_fast_commit.img"));
    let get = |p: &str| all.iter().find(|e| e.0 == p).map(|e| e.1.as_slice());
    assert_eq!(
        get("hello.txt"),
        Some(&b"hello fast commit\n"[..]),
        "{all:?}"
    );
    assert_eq!(get("fc_new.txt"), Some(&b"created by a fast commit\n"[..]));
    assert_eq!(get("other.txt"), None);
    assert_eq!(get("deep.txt"), Some(&b"deep file\n"[..]));
    // `deep link.txt` is a second name for deep.txt (listed as a hard link to it).
    assert!(all.iter().any(|e| e.0 == "deep link.txt"), "{all:?}");
    let two = get("two.bin").unwrap();
    assert_eq!(two.len(), 2048);
    assert!(two[..1024].iter().all(|&b| b == b'A'));
    assert!(
        two[1024..].iter().all(|&b| b == 0),
        "punched block reads as zeros"
    );
    let note = note.unwrap();
    assert!(note.contains("5 fast commits"), "{note}");
}
