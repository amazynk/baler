//! VMDK, VDI and QCOW2 images made by qemu-img from the partition-table fixtures (see
//! `tests/fixtures/NOTICE`): each virtual disk must read back as the original, children
//! with their one changed sector.

use std::{io::Read, path::Path};

use baler_core::{Format, io::Blob};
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

fn volume(raw: Vec<u8>) -> Volume {
    BlobVolume::volume(Blob::from_vec(raw).reader()).unwrap()
}

fn original(name: &str) -> Vec<u8> {
    gunzip(&format!(
        "{}/../disk/tests/fixtures/{name}.gz",
        env!("CARGO_MANIFEST_DIR")
    ))
}

fn read_all(disk: &dyn ReadAt) -> Vec<u8> {
    read_vec(disk, 0, disk.size(), "test").unwrap()
}

/// The fixtures unpacked into a directory, for images that refer to other files.
fn unpacked(names: &[&str]) -> tempfile::TempDir {
    let dir = tempfile::tempdir().unwrap();
    for name in names {
        std::fs::write(dir.path().join(name), fixture(name)).unwrap();
    }
    dir
}

fn open_file(path: &Path) -> baler_core::Result<Volume> {
    let vol = volume(std::fs::read(path).unwrap());
    baler_format_vdisk::open_at(vol, Some(path))
}

#[test]
fn single_file_images() {
    let cases = [
        ("plain.qcow2", Format::Qcow2, "mbr.img"),
        ("v2.qcow2", Format::Qcow2, "mbr.img"),
        ("zlib.qcow2", Format::Qcow2, "gpt.img"),
        ("zstd.qcow2", Format::Qcow2, "gpt.img"),
        ("dynamic.vdi", Format::Vdi, "mbr.img"),
        ("sparse.vmdk", Format::Vmdk, "mbr.img"),
        ("stream.vmdk", Format::Vmdk, "gpt.img"),
    ];
    for (name, format, want) in cases {
        let vol = volume(fixture(name));
        assert_eq!(baler_format_vdisk::probe(&*vol), Some(format), "{name}");
        let disk = baler_format_vdisk::open_at(vol, None).unwrap();
        assert!(read_all(&*disk) == original(want), "{name}");
    }
}

/// A stream-optimized extent as VMware writes it: the header leaves the grain directory to
/// the footer, which comes before an end-of-stream marker.
#[test]
fn stream_vmdk_with_footer() {
    let mut raw = fixture("stream.vmdk");
    let header = raw[..512].to_vec();
    raw[56..64].copy_from_slice(&u64::MAX.to_le_bytes());
    let marker = |kind: u32| {
        let mut m = vec![0u8; 512];
        m[0..8].copy_from_slice(&u64::from(kind == 3).to_le_bytes());
        m[12..16].copy_from_slice(&kind.to_le_bytes());
        m
    };
    raw.extend(marker(3));
    raw.extend(header);
    raw.extend(marker(0));
    let disk = baler_format_vdisk::open_at(volume(raw.clone()), None).unwrap();
    assert!(read_all(&*disk) == original("gpt.img"));
    // Without a footer there is no grain directory.
    raw.truncate(raw.len() - 1024);
    assert!(baler_format_vdisk::open_at(volume(raw), None).is_err());
}

#[test]
fn split_vmdk() {
    let dir = unpacked(&["split.vmdk", "split-s001.vmdk"]);
    let disk = open_file(&dir.path().join("split.vmdk")).unwrap();
    assert!(read_all(&*disk) == original("gpt.img"));
    // The descriptor alone, as from inside an archive.
    let err = baler_format_vdisk::open_at(volume(fixture("split.vmdk")), None)
        .err()
        .unwrap();
    assert!(err.to_string().contains("inside an archive"), "{err}");
    // A missing extent.
    std::fs::remove_file(dir.path().join("split-s001.vmdk")).unwrap();
    let err = open_file(&dir.path().join("split.vmdk")).err().unwrap();
    assert!(err.to_string().contains("not found"), "{err}");
}

/// What the children hold: the original with the first `hello world` sector changed.
fn changed() -> Vec<u8> {
    let mut want = original("mbr.img");
    let at = want
        .windows(12)
        .position(|w| w == b"hello world\n")
        .unwrap();
    want[at..at + 12].copy_from_slice(b"hello child\n");
    want
}

#[test]
fn children_read_through_their_parents() {
    for (child, parent) in [("child.qcow2", "plain.qcow2"), ("snap.vmdk", "sparse.vmdk")] {
        let dir = unpacked(&[child, parent]);
        let disk = open_file(&dir.path().join(child)).unwrap();
        assert!(read_all(&*disk) == changed(), "{child}");
        let err = baler_format_vdisk::open_at(volume(fixture(child)), None)
            .err()
            .unwrap();
        assert!(
            err.to_string().contains("inside an archive"),
            "{child}: {err}"
        );
        std::fs::remove_file(dir.path().join(parent)).unwrap();
        let err = open_file(&dir.path().join(child)).err().unwrap();
        assert!(err.to_string().contains("not found"), "{child}: {err}");
    }
}

#[test]
fn snapshot_over_a_changed_parent_is_refused() {
    let dir = unpacked(&["snap.vmdk"]);
    // Another disk under the parent's name: its content ID differs.
    std::fs::write(dir.path().join("sparse.vmdk"), fixture("stream.vmdk")).unwrap();
    let err = open_file(&dir.path().join("snap.vmdk")).err().unwrap();
    assert!(err.to_string().contains("has changed"), "{err}");
}

#[test]
fn differencing_vdi_is_explained() {
    let mut raw = fixture("dynamic.vdi");
    raw[0x4c] = 4;
    let err = baler_format_vdisk::open_at(volume(raw), None)
        .err()
        .unwrap();
    assert!(err.to_string().contains("media registry"), "{err}");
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
fn damaged_images_fail_cleanly() {
    let mut rng = Rng(0x2545_f491_4f6c_dd1d);
    for name in [
        "plain.qcow2",
        "zstd.qcow2",
        "dynamic.vdi",
        "sparse.vmdk",
        "stream.vmdk",
    ] {
        let raw = fixture(name);
        for _ in 0..40 {
            let mut bad = raw.clone();
            for _ in 0..16 {
                // Mostly the metadata at the start, sometimes anywhere.
                let span = if rng.next() % 4 == 0 {
                    bad.len()
                } else {
                    bad.len().min(1 << 16)
                };
                let at = (rng.next() % span as u64) as usize;
                bad[at] = rng.next() as u8;
            }
            if let Ok(disk) = baler_format_vdisk::open_at(volume(bad), None) {
                // Reading may fail, but must not panic or run away.
                let mut buf = vec![0u8; 1 << 16];
                let mut at = 0;
                while at < disk.size().min(16 << 20) {
                    if disk.read_at(at, &mut buf).is_err() {
                        break;
                    }
                    at += buf.len() as u64;
                }
            }
        }
    }
}
