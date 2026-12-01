//! A DMG made by `dmg_make.py` from the HFSX fixture (see `tests/fixtures/NOTICE`): the disk
//! inside must be that image, byte for byte.

use std::io::Read;

use baler_core::io::Blob;
use baler_format_volume::{BlobVolume, read_vec};

fn gunzip(path: &str) -> Vec<u8> {
    let mut raw = Vec::new();
    flate2::read::GzDecoder::new(std::fs::File::open(path).unwrap())
        .read_to_end(&mut raw)
        .unwrap();
    raw
}

#[test]
fn every_chunk_type_decodes_to_the_disk() {
    let dir = env!("CARGO_MANIFEST_DIR");
    let dmg = gunzip(&format!("{dir}/tests/fixtures/hfsx.dmg.gz"));
    let want = gunzip(&format!("{dir}/../hfs/tests/fixtures/hfsx.img.gz"));
    let vol = BlobVolume::volume(Blob::from_vec(dmg).reader()).unwrap();
    assert!(baler_format_dmg::probe(&*vol));
    let disk = baler_format_dmg::open(vol).unwrap();
    assert_eq!(disk.size(), want.len() as u64);
    // Reads that straddle chunks and tables.
    for (at, len) in [
        (0u64, want.len()),
        (1000, 70_000),
        (32_700, 200),
        (2 << 20, 5000),
    ] {
        let got = read_vec(&*disk, at, len as u64, "test").unwrap();
        assert!(got == want[at as usize..at as usize + len], "at {at}");
    }
}

#[test]
fn not_a_dmg() {
    let vol = BlobVolume::volume(Blob::from_vec(vec![0; 4096]).reader()).unwrap();
    assert!(!baler_format_dmg::probe(&*vol));
    assert!(baler_format_dmg::open(vol).is_err());
}

fn fixture(name: &str) -> Vec<u8> {
    gunzip(&format!(
        "{}/tests/fixtures/{name}.gz",
        env!("CARGO_MANIFEST_DIR")
    ))
}

fn vol(raw: Vec<u8>) -> baler_format_volume::Volume {
    BlobVolume::volume(Blob::from_vec(raw).reader()).unwrap()
}

fn whole(v: &dyn baler_format_volume::ReadAt) -> Vec<u8> {
    read_vec(v, 0, v.size(), "test").unwrap()
}

#[test]
fn encrypted_images_need_the_password() {
    let want = fixture("small.img");
    for name in ["aes128.dmg", "aes256.dmg"] {
        let v = vol(fixture(name));
        assert!(baler_format_dmg::probe_any(&*v), "{name}");
        let err = baler_format_dmg::open_with(v.clone(), None).err().unwrap();
        assert!(
            matches!(err, baler_core::Error::PasswordRequired { .. }),
            "{name}: {err}"
        );
        let err = baler_format_dmg::open_with(v.clone(), Some(b"wrong"))
            .err()
            .unwrap();
        assert!(err.is_password(), "{name}: {err}");
        let disk = baler_format_dmg::open_with(v, Some(b"baler secret")).unwrap();
        // The encrypted payload is a UDIF image of the small FAT disk.
        assert!(whole(&*disk) == want, "{name}");
    }
}

/// Images `hdiutil create -encryption` of macOS 27.2 made (see `tests/fixtures/NOTICE`):
/// their key is wrapped with AES-192, where older images use triple DES. Each must decrypt
/// to the disk macOS itself reads from it.
#[test]
fn encrypted_images_from_hdiutil() {
    use std::fmt::Write;

    use sha1::{Digest, Sha1};
    for (name, disk_sha1) in [
        (
            "hdiutil-aes128.dmg",
            "5b03c45e4d5d3ff841249808acbfdaf29bb0c10f",
        ),
        (
            "hdiutil-aes256.dmg",
            "f1dfdff351d45ad78edb46afdbfcf98bd8bb1d0a",
        ),
    ] {
        let v = vol(fixture(name));
        assert!(baler_format_dmg::probe_any(&*v), "{name}");
        let err = baler_format_dmg::open_with(v.clone(), None).err().unwrap();
        assert!(
            matches!(err, baler_core::Error::PasswordRequired { .. }),
            "{name}: {err}"
        );
        let err = baler_format_dmg::open_with(v.clone(), Some(b"wrong"))
            .err()
            .unwrap();
        assert!(err.is_password(), "{name}: {err}");
        let disk = baler_format_dmg::open_with(v, Some(b"baler secret")).unwrap();
        let mut sha1 = String::new();
        for byte in Sha1::digest(whole(&*disk)) {
            write!(sha1, "{byte:02x}").unwrap();
        }
        assert_eq!(sha1, disk_sha1, "{name}");
    }
}

#[test]
fn sparse_image() {
    let v = vol(fixture("small.sparseimage"));
    assert!(baler_format_dmg::sparse::probe(&*v));
    let disk = baler_format_dmg::open_with(v, None).unwrap();
    assert!(whole(&*disk) == fixture("small.img"));
}

/// Writes `data` as a sparse bundle of `band`-byte bands (all-zero ones left out, the last
/// stored band cut short) with `token` as its token file.
fn bundle(dir: &std::path::Path, data: &[u8], band: usize, token: &[u8]) {
    std::fs::create_dir_all(dir.join("bands")).unwrap();
    std::fs::write(
        dir.join("Info.plist"),
        format!(
            "<?xml version=\"1.0\"?><plist version=\"1.0\"><dict>\
             <key>band-size</key><integer>{band}</integer>\
             <key>diskimage-bundle-type</key><string>com.apple.diskimage.sparsebundle</string>\
             <key>size</key><integer>{}</integer></dict></plist>",
            data.len()
        ),
    )
    .unwrap();
    std::fs::write(dir.join("token"), token).unwrap();
    for (i, chunk) in data.chunks(band).enumerate() {
        if chunk.iter().any(|&b| b != 0) {
            let end = chunk.iter().rposition(|&b| b != 0).unwrap() + 1;
            std::fs::write(dir.join("bands").join(format!("{i:x}")), &chunk[..end]).unwrap();
        }
    }
}

#[test]
fn sparse_bundles_plain_and_encrypted() {
    let tmp = tempfile::tempdir().unwrap();
    let want = fixture("small.img");
    let plain = tmp.path().join("plain.sparsebundle");
    bundle(&plain, &want, 20 << 10, b"");
    assert!(baler_format_dmg::sparse::is_bundle(&plain));
    assert!(!baler_format_dmg::sparse::is_bundle(tmp.path()));
    let disk = baler_format_dmg::sparse::open_bundle(&plain, None).unwrap();
    assert!(whole(&*disk) == want);

    // Encrypted: the header goes to the token, the chunks to the bands. The token keeps
    // its data offset, as in a bundle macOS makes (there it is the token's length).
    let enc = fixture("aes128.dmg");
    let token = enc[..4096].to_vec();
    let locked = tmp.path().join("locked.sparsebundle");
    bundle(&locked, &enc[4096..], 16 << 10, &token);
    let err = baler_format_dmg::sparse::open_bundle(&locked, None)
        .err()
        .unwrap();
    assert!(err.is_password(), "{err}");
    let disk = baler_format_dmg::sparse::open_bundle(&locked, Some(b"baler secret")).unwrap();
    let disk = baler_format_dmg::inner(disk).unwrap();
    assert!(whole(&*disk) == want);
}

/// A version 1 (`cdsaencr`) encrypted image: `dmg_encrypt.py`'s `v1` layout over the UDIF
/// image of the small disk (checked against a vfdecrypt-equivalent decryption).
#[test]
fn version_1_encrypted_images() {
    let v = vol(fixture("v1.dmg"));
    assert!(baler_format_dmg::probe_any(&*v));
    let err = baler_format_dmg::open_with(v.clone(), None).err().unwrap();
    assert!(
        matches!(err, baler_core::Error::PasswordRequired { .. }),
        "{err}"
    );
    let err = baler_format_dmg::open_with(v.clone(), Some(b"wrong"))
        .err()
        .unwrap();
    assert!(err.is_password(), "{err}");
    let disk = baler_format_dmg::open_with(v, Some(b"baler secret")).unwrap();
    assert!(whole(&*disk) == fixture("small.img"));
}

/// Pre-10.2 images: no property list, the tables are `blkx` resources in a classic
/// resource fork (7-Zip extracts the same two partitions).
#[test]
fn tables_in_a_resource_fork() {
    let disk = baler_format_dmg::open(vol(fixture("rsrc.dmg"))).unwrap();
    assert!(whole(&*disk) == fixture("small.img"));
}

/// A segmented image (`seg.dmg`, `seg.002.dmgpart`, `seg.003.dmgpart`) opens from its
/// first segment on disk; missing or foreign parts fail clearly.
#[test]
fn segmented_images() {
    let tmp = tempfile::TempDir::new().unwrap();
    let names = ["seg.dmg", "seg.002.dmgpart", "seg.003.dmgpart"];
    for n in names {
        std::fs::write(tmp.path().join(n), fixture(n)).unwrap();
    }
    let first = tmp.path().join("seg.dmg");
    let open = || {
        let v = vol(std::fs::read(&first).unwrap());
        baler_format_dmg::open_at(v, Some(&first), None)
    };
    assert!(whole(&*open().unwrap()) == fixture("small.img"));
    // Not on disk: no siblings to look for.
    let err = baler_format_dmg::open(vol(fixture("seg.dmg")))
        .err()
        .unwrap();
    assert!(err.to_string().contains("segmented"), "{err}");
    // A later segment says which one it is.
    let v = vol(fixture("seg.002.dmgpart"));
    let p = tmp.path().join("seg.002.dmgpart");
    let err = baler_format_dmg::open_at(v, Some(&p), None).err().unwrap();
    assert!(err.to_string().contains("segment 2 of 3"), "{err}");
    // A part from another set (another segment ID).
    let mut foreign = fixture("seg.003.dmgpart");
    let at = foreign.len() - 512 + 64;
    foreign[at] ^= 1;
    std::fs::write(tmp.path().join("seg.003.dmgpart"), foreign).unwrap();
    let err = open().err().unwrap();
    assert!(err.to_string().contains("another segmented DMG"), "{err}");
    // A missing part.
    std::fs::remove_file(tmp.path().join("seg.003.dmgpart")).unwrap();
    let err = open().err().unwrap();
    assert!(err.to_string().contains("segment 3 of 3"), "{err}");
}
