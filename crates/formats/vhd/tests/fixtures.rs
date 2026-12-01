//! VHD and VHDX images made by qemu-img from the partition-table fixtures, and
//! differencing disks over them made by `vhd_diff_make.py` (see `tests/fixtures/NOTICE`):
//! each virtual disk must read back as the original (with the children's changes).

use std::{io::Read, path::Path};

use baler_core::io::Blob;
use baler_format_volume::{BlobVolume, ReadAt, Volume, read_vec};

fn gunzip(path: &str) -> Vec<u8> {
    let mut raw = Vec::new();
    flate2::read::GzDecoder::new(std::fs::File::open(path).unwrap())
        .read_to_end(&mut raw)
        .unwrap();
    raw
}

fn fixture(name: &str) -> Vec<u8> {
    gunzip(&format!(
        "{}/tests/fixtures/{name}.gz",
        env!("CARGO_MANIFEST_DIR")
    ))
}

fn volume(name: &str) -> Volume {
    BlobVolume::volume(Blob::from_vec(fixture(name)).reader()).unwrap()
}

fn original(name: &str) -> Vec<u8> {
    gunzip(&format!(
        "{}/../disk/tests/fixtures/{name}.gz",
        env!("CARGO_MANIFEST_DIR")
    ))
}

/// The disk holds `want`; qemu-img rounds VHD sizes up to whole CHS cylinders, so a VHD
/// may be a little larger, with zeros after.
fn same(disk: &dyn ReadAt, want: &[u8]) {
    assert!(disk.size() >= want.len() as u64 && disk.size() - (want.len() as u64) < 1 << 20);
    let got = read_vec(disk, 0, disk.size(), "test").unwrap();
    assert!(got[..want.len()] == *want);
    assert!(got[want.len()..].iter().all(|&b| b == 0));
}

#[test]
fn fixed_and_dynamic_vhd() {
    let want = original("mbr.img");
    for name in ["fixed.vhd", "dynamic.vhd"] {
        let vol = volume(name);
        assert!(baler_format_vhd::probe(&*vol), "{name}");
        same(&*baler_format_vhd::open(vol).unwrap(), &want);
    }
}

#[test]
fn vhdx() {
    let vol = volume("dynamic.vhdx");
    assert!(baler_format_vhd::probe_vhdx(&*vol));
    assert!(!baler_format_vhd::probe(&*vol));
    same(
        &*baler_format_vhd::open_vhdx(vol).unwrap(),
        &original("gpt.img"),
    );
}

/// `want` with the first sector holding `find` changed to `replace`.
fn changed(mut want: Vec<u8>, find: &[u8], replace: &[u8]) -> Vec<u8> {
    let at = want.windows(find.len()).position(|w| w == find).unwrap();
    want[at..at + replace.len()].copy_from_slice(replace);
    want
}

/// Unpacks fixtures into `dir` under their own names (children find parents by name).
fn unpack(dir: &Path, names: &[&str]) {
    for name in names {
        std::fs::write(dir.join(name), fixture(name)).unwrap();
    }
}

fn open_file(path: &Path) -> Volume {
    let file = std::fs::File::open(path).unwrap();
    BlobVolume::volume(Blob::from_file(file).unwrap().reader()).unwrap()
}

#[test]
fn differencing_vhd_chains() {
    let dir = tempfile::tempdir().unwrap();
    unpack(dir.path(), &["dynamic.vhd", "child.vhd", "grandchild.vhd"]);
    let base = original("mbr.img");
    let child = changed(base, b"hello world\n", b"HELLO WORLD\n");
    let grandchild = changed(child.clone(), b"deep file\n", b"DEEP FILE\n");
    for (name, want) in [("child.vhd", &child), ("grandchild.vhd", &grandchild)] {
        let path = dir.path().join(name);
        let disk = baler_format_vhd::open_at(open_file(&path), Some(&path)).unwrap();
        same(&*disk, want);
    }
    // Without a location (inside an archive), or without the parent, a clear error.
    let err = baler_format_vhd::open(volume("child.vhd")).err().unwrap();
    assert!(err.to_string().contains("inside an archive"), "{err}");
    std::fs::remove_file(dir.path().join("dynamic.vhd")).unwrap();
    let path = dir.path().join("grandchild.vhd");
    let err = baler_format_vhd::open_at(open_file(&path), Some(&path))
        .err()
        .unwrap();
    assert!(
        err.to_string().contains("`dynamic.vhd` was not found"),
        "{err}"
    );
    // A parent with another identity is refused.
    std::fs::write(dir.path().join("dynamic.vhd"), fixture("fixed.vhd")).unwrap();
    let err = baler_format_vhd::open_at(open_file(&path), Some(&path))
        .err()
        .unwrap();
    assert!(err.to_string().contains("identity"), "{err}");
}

#[test]
fn differencing_vhdx() {
    let dir = tempfile::tempdir().unwrap();
    unpack(dir.path(), &["dynamic.vhdx", "child.vhdx"]);
    let want = changed(original("gpt.img"), b"hello world\n", b"HELLO WORLD\n");
    let path = dir.path().join("child.vhdx");
    let disk = baler_format_vhd::open_vhdx_at(open_file(&path), Some(&path)).unwrap();
    same(&*disk, &want);
    let err = baler_format_vhd::open_vhdx(volume("child.vhdx"))
        .err()
        .unwrap();
    assert!(err.to_string().contains("differencing"), "{err}");
}

/// A VHDX with an unreplayed log (`vhdx_log_make.py` over dynamic.vhdx): the active
/// sequence rewrites the first `hello world` sector and zeroes a 4 KiB sector inside
/// big.bin's data; a stale entry and one with another log GUID are ignored. `qemu-img
/// check -r all` on a copy replays it to the same disk.
#[test]
fn vhdx_log_is_replayed_in_memory() {
    let mut want = changed(original("gpt.img"), b"hello world\n", b"HELLO, LOG!\n");
    let pattern: Vec<u8> = (1..7u32).map(|i| (i * 31 % 251) as u8).collect();
    let big = want.windows(6).position(|w| w == pattern).unwrap() - 1;
    let zero = (big + 16384) / 4096 * 4096;
    want[zero..zero + 4096].fill(0);
    same(
        &*baler_format_vhd::open_vhdx(volume("log.vhdx")).unwrap(),
        &want,
    );
}
