use std::path::{Path, PathBuf};

use baler_core::{IndexedArchive, io::Blob};

fn fixture(name: &str) -> Vec<u8> {
    std::fs::read(format!(
        "{}/tests/fixtures/{name}",
        env!("CARGO_MANIFEST_DIR")
    ))
    .unwrap()
}

/// Every member: name, size, method and contents.
fn extract(data: Vec<u8>) -> Vec<(String, u64, String, baler_core::Result<Vec<u8>>)> {
    let archive = baler_format_mpq::open(Blob::from_vec(data).reader()).unwrap();
    let mut cursor = archive.cursor().unwrap();
    (0..archive.len())
        .map(|i| {
            let entry = archive.entry(i).unwrap();
            let details = archive.details(i);
            let mut body = Vec::new();
            let result = cursor
                .visit(i, &mut |_, r| {
                    std::io::Read::read_to_end(r, &mut body)?;
                    Ok(())
                })
                .map(|()| body);
            (
                entry.path.as_str().to_string(),
                entry.size,
                details.method.unwrap_or_default().into_owned(),
                result,
            )
        })
        .collect()
}

#[test]
fn generated_archives_match_the_manifest() {
    let manifest = String::from_utf8(fixture("expected.tsv")).unwrap();
    let mut archives: Vec<&str> = manifest
        .lines()
        .map(|l| l.split('\t').next().unwrap())
        .collect();
    archives.dedup();
    for archive in archives {
        let members = extract(fixture(archive));
        let expected: Vec<Vec<&str>> = manifest
            .lines()
            .filter(|l| l.starts_with(&format!("{archive}\t")))
            .map(|l| l.split('\t').collect())
            .collect();
        assert_eq!(members.len(), expected.len(), "{archive}: member count");
        for want in expected {
            let (name, size, method, result) = members
                .iter()
                .find(|m| m.0 == want[1])
                .unwrap_or_else(|| panic!("{archive}: {} missing", want[1]));
            let body = result
                .as_ref()
                .unwrap_or_else(|e| panic!("{archive}: {name}: {e}"));
            assert_eq!(size.to_string(), want[2], "{archive}: {name}");
            assert_eq!(body.len().to_string(), want[2], "{archive}: {name}");
            assert_eq!(
                format!("{:08x}", crc32fast::hash(body)),
                want[3],
                "{archive}: {name} ({method})"
            );
        }
    }
}

#[test]
fn methods() {
    let members = extract(fixture("v1.mpq"));
    let method = |name: &str| members.iter().find(|m| m.0 == name).unwrap().2.clone();
    assert_eq!(method("readme.txt"), "Stored");
    assert_eq!(method("data/zlib.txt"), "zlib");
    assert_eq!(method("data/bzip2.bin"), "BZip2");
    assert_eq!(method("data/lzma.bin"), "LZMA");
    assert_eq!(method("data/sparse.bin"), "Sparse");
    assert_eq!(method("data/zlib-sparse.bin"), "zlib+Sparse");
    assert_eq!(method("data/huffman.txt"), "Huffman");
    assert_eq!(method("sound/mono.wav"), "PKWARE");
    assert_eq!(method("implode/lit0.txt"), "PKWARE");
    assert_eq!(method("implode/coded.txt"), "PKWARE");
    assert_eq!(method("secret/enc.txt"), "zlib, encrypted");
    assert_eq!(method("secret/plain-enc.txt"), "Stored, encrypted");
    assert_eq!(method("single-enc.txt"), "zlib, encrypted");
    assert_eq!(method("File00000024.xxx"), "zlib, encrypted");
    // Huffman with every weight table (types 0-8), and after ADPCM as in game WAVE files.
    assert_eq!(method("data/huffman-types.bin"), "Huffman");
    assert_eq!(method("data/huffman-sparse.bin"), "Huffman");
}

#[test]
fn attributes_give_times_and_checksums() {
    let archive = baler_format_mpq::open(Blob::from_vec(fixture("v1.mpq")).reader()).unwrap();
    let i = (0..archive.len())
        .find(|&i| archive.entry(i).unwrap().path.as_str() == "readme.txt")
        .unwrap();
    assert!(archive.entry(i).unwrap().mtime.is_some());
    assert_eq!(archive.details(i).crc32, Some(0x16a5_f7ab));
}

/// Flipping bytes in checked data must give errors, never wrong data or panics.
#[test]
fn damage_is_detected() {
    let clean = fixture("v1.mpq");
    for at in (0..clean.len()).step_by(41) {
        let mut data = clean.clone();
        data[at] ^= 0x5a;
        let Ok(archive) = baler_format_mpq::open(Blob::from_vec(data).reader()) else {
            continue;
        };
        let mut cursor = archive.cursor().unwrap();
        for i in 0..archive.len() {
            let _ = archive.details(i);
            let _ = cursor.visit(i, &mut |_, r| {
                std::io::copy(r, &mut std::io::sink())?;
                Ok(())
            });
        }
    }
    for len in (0..clean.len()).step_by(97) {
        let _ = baler_format_mpq::open(Blob::from_vec(clean[..len].to_vec()).reader());
    }
}

#[test]
fn sector_checksum_mismatch_fails() {
    let mut data = fixture("v1.mpq");
    let archive = baler_format_mpq::open(Blob::from_vec(data.clone()).reader()).unwrap();
    let m = archive
        .members
        .iter()
        .find(|m| m.name == "crc/checked.txt")
        .unwrap();
    // 4 sectors: a 6-word offset table, then the first sector's mask byte and zlib header.
    let at = usize::try_from(m.offset).unwrap() + 24 + 3;
    drop(archive);
    data[at] ^= 1;
    let members = extract(data);
    let (_, _, _, result) = members.iter().find(|m| m.0 == "crc/checked.txt").unwrap();
    let err = result.as_ref().unwrap_err().to_string();
    assert!(err.contains("sector checksum"), "{err}");
}

#[test]
fn sniffing() {
    assert!(baler_format_mpq::sniff(b"MPQ\x1a rest"));
    assert!(baler_format_mpq::sniff(b"MPQ\x1b rest"));
    assert!(!baler_format_mpq::sniff(b"MPQ"));
}

/// `mpyq`'s test replay (BSD-2-Clause): a real `StarCraft` II archive behind a user-data
/// header. The expected listing comes from `gen/check_replay.py`, an independent Python
/// reader whose CRC32s and MD5s agree with the archive's own `(attributes)`.
#[test]
fn starcraft_replay() {
    let manifest = String::from_utf8(fixture("mpyq-test.expected.tsv")).unwrap();
    let mut members = extract(fixture("mpyq-test.SC2Replay"));
    members.sort_by(|a, b| a.0.cmp(&b.0));
    let mut expected: Vec<Vec<&str>> = manifest.lines().map(|l| l.split('\t').collect()).collect();
    expected.sort();
    assert_eq!(members.len(), expected.len());
    for (m, want) in members.iter().zip(&expected) {
        assert_eq!(m.0, want[0]);
        let body = m.3.as_ref().unwrap_or_else(|e| panic!("{}: {e}", m.0));
        assert_eq!(body.len().to_string(), want[1], "{}", m.0);
        assert_eq!(format!("{:08x}", crc32fast::hash(body)), want[2], "{}", m.0);
    }
    let methods: Vec<&str> = members.iter().map(|m| m.2.as_str()).collect();
    assert!(methods.contains(&"BZip2"), "{methods:?}");
}

/// A member's name and its size and CRC-32, or the error reading it.
type Member = (String, Result<(u64, u32), String>);

/// Members of `archive` (opened over `bases`) as (name, size and CRC32 or the error).
fn extract_patched(archive: &str, bases: &[&str]) -> Vec<Member> {
    let bases = bases
        .iter()
        .map(|b| Blob::from_vec(fixture(b)).reader())
        .collect();
    let index = baler_format_mpq::open_with_bases(Blob::from_vec(fixture(archive)).reader(), bases)
        .unwrap();
    contents(&index)
}

/// Every member but the special files, as (name, size and CRC32 or the error).
fn contents(index: &dyn IndexedArchive) -> Vec<Member> {
    let mut cursor = index.cursor().unwrap();
    let mut out: Vec<_> = (0..index.len())
        .map(|i| {
            let name = index.entry(i).unwrap().path.to_string();
            let mut body = Vec::new();
            let r = cursor.visit(i, &mut |_, r| {
                std::io::Read::read_to_end(r, &mut body)?;
                Ok(())
            });
            (
                name,
                r.map(|()| (body.len() as u64, crc32fast::hash(&body)))
                    .map_err(|e| e.to_string()),
            )
        })
        .filter(|(n, _)| !n.starts_with('('))
        .collect();
    out.sort();
    out
}

fn patch_manifest(archive: &str) -> Vec<Member> {
    let manifest = String::from_utf8(fixture("patch-expected.tsv")).unwrap();
    let mut out: Vec<_> = manifest
        .lines()
        .map(|l| l.split('\t').collect::<Vec<_>>())
        .filter(|f| f[0] == archive)
        .map(|f| {
            (
                f[1].to_owned(),
                if f[2] == "deleted" {
                    Err("deleted".to_owned())
                } else {
                    Ok((
                        f[2].parse().unwrap(),
                        u32::from_str_radix(f[3], 16).unwrap(),
                    ))
                },
            )
        })
        .collect();
    out.sort();
    out
}

/// `patch-1.mpq` patches `patch-base.mpq` (BSD0 run-length coded and plain, COPY, a patch
/// prefix), `patch-2.mpq` patches the result again; see `gen/patchgen.py`.
#[test]
fn patch_chains_apply() {
    assert_eq!(
        extract_patched("patch-base.mpq", &[]),
        patch_manifest("patch-base.mpq")
    );
    assert_eq!(
        extract_patched("patch-1.mpq", &["patch-base.mpq"]),
        patch_manifest("patch-1.mpq")
    );
    assert_eq!(
        extract_patched("patch-2.mpq", &["patch-base.mpq", "patch-1.mpq"]),
        patch_manifest("patch-2.mpq")
    );
}

#[test]
fn patches_without_their_base() {
    // Listed, not extracted, and saying what is needed.
    let got = extract_patched("patch-1.mpq", &[]);
    let want = patch_manifest("patch-1.mpq");
    assert_eq!(got.len(), want.len());
    for ((name, r), (_, w)) in got.iter().zip(&want) {
        if name == "data/new.txt" {
            assert_eq!(r, w);
        } else {
            assert!(
                r.as_ref().unwrap_err().contains("--mpq-base"),
                "{name}: {r:?}"
            );
        }
    }
    // The second patch over the original alone: c.txt's MD5 before patching differs.
    let got = extract_patched("patch-2.mpq", &["patch-base.mpq"]);
    let (_, r) = got.iter().find(|(n, _)| n == "data/c.txt").unwrap();
    assert!(r.as_ref().unwrap_err().contains("MD5"), "{r:?}");
    // A base that lacks the file.
    let got = extract_patched("patch-2.mpq", &["v2-userdata.mpq"]);
    let (_, r) = got.iter().find(|(n, _)| n == "data/c.txt").unwrap();
    assert!(r.as_ref().unwrap_err().contains("no base archive"), "{r:?}");
}

/// `patch-3.mpq` deletes `data/keep.txt` (only the original has it) and `data/b.txt`
/// (patched by `patch-1.mpq`); `patch-4.mpq` patches the original's `data/keep.txt`. As in
/// `StormLib` (`ERROR_FILE_DELETED`), the delete marker hides the copies below it: the patch
/// does not fall through to the original's file, which it would apply to.
#[test]
fn delete_markers_hide_the_files_below() {
    // The markers are not members.
    assert_eq!(
        extract_patched(
            "patch-3.mpq",
            &["patch-base.mpq", "patch-1.mpq", "patch-2.mpq"]
        ),
        patch_manifest("patch-3.mpq")
    );
    let full = [
        "patch-base.mpq",
        "patch-1.mpq",
        "patch-2.mpq",
        "patch-3.mpq",
    ];
    let got = extract_patched("patch-4.mpq", &full);
    let want = patch_manifest("patch-4.mpq");
    assert_eq!(got.len(), want.len());
    for ((name, r), (want_name, w)) in got.iter().zip(&want) {
        assert_eq!(name, want_name);
        if w.is_ok() {
            assert_eq!(r, w, "{name}");
        } else {
            let err = r.as_ref().unwrap_err();
            assert!(err.contains("deleted"), "{name}: {err}");
        }
    }
    // Without the deleting archive the same patch applies to the original's copy (StormLib
    // reads 900 bytes, CRC32 b7cae781, there too).
    let got = extract_patched("patch-4.mpq", &full[..3]);
    let (_, r) = got.iter().find(|(n, _)| n == "data/keep.txt").unwrap();
    assert_eq!(r, &Ok((900, 0xb7ca_e781)));
}

/// A scratch directory of copies of the fixtures under other names.
fn scratch(test: &str, files: &[(&str, &str)]) -> PathBuf {
    let dir = Path::new(env!("CARGO_TARGET_TMPDIR")).join(format!("mpq-chain-{test}"));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    for (name, from) in files {
        std::fs::write(dir.join(name), fixture(from)).unwrap();
    }
    dir
}

fn open_at(path: &Path, bases: &[PathBuf]) -> baler_format_mpq::Located {
    let src = Blob::from_file(std::fs::File::open(path).unwrap())
        .unwrap()
        .reader();
    baler_format_mpq::open_at(src, path, bases).unwrap()
}

fn file_names(paths: &[PathBuf]) -> Vec<&str> {
    paths
        .iter()
        .map(|p| p.file_name().unwrap().to_str().unwrap())
        .collect()
}

/// World of Warcraft naming: `wow-update-base-<build>.MPQ` in build order over
/// `base-*.MPQ`, another archive beside them ignored.
#[test]
fn chain_found_by_update_builds() {
    let dir = scratch(
        "wow",
        &[
            ("base-Win.MPQ", "patch-base.mpq"),
            ("wow-update-base-13164.MPQ", "patch-1.mpq"),
            ("wow-update-base-13205.MPQ", "patch-2.mpq"),
            ("world.MPQ", "v1.mpq"),
            // A later build is not part of the chain of an earlier one.
            ("wow-update-base-13287.MPQ", "patch-3.mpq"),
        ],
    );
    let found = open_at(&dir.join("wow-update-base-13205.MPQ"), &[]);
    assert_eq!(
        file_names(&found.bases),
        ["base-Win.MPQ", "wow-update-base-13164.MPQ"]
    );
    let note = found.note.unwrap();
    assert!(
        note.contains("base-Win.MPQ, wow-update-base-13164.MPQ"),
        "{note}"
    );
    assert_eq!(contents(&found.index), patch_manifest("patch-2.mpq"));

    // Given bases win, and nothing is said.
    let given = [
        PathBuf::from(fixture_path("patch-base.mpq")),
        PathBuf::from(fixture_path("patch-1.mpq")),
    ];
    let explicit = open_at(&dir.join("wow-update-base-13205.MPQ"), &given);
    assert_eq!(explicit.bases, given);
    assert!(explicit.note.is_none());

    // An archive without patch files looks for nothing.
    let plain = open_at(&dir.join("base-Win.MPQ"), &[]);
    assert!(plain.bases.is_empty() && plain.note.is_none());
}

fn fixture_path(name: &str) -> String {
    format!("{}/tests/fixtures/{name}", env!("CARGO_MANIFEST_DIR"))
}

/// `patch.MPQ`, `patch-2.MPQ`: with no original named by the chain, the one archive beside
/// it that the patches fit (by their MD5s) is used; Hearthstone's build steps likewise.
#[test]
fn chain_found_by_patch_numbers_and_steps() {
    let dir = scratch(
        "numbers",
        &[
            ("common.MPQ", "v1.mpq"),
            ("expansion.MPQ", "patch-base.mpq"),
            ("patch.MPQ", "patch-1.mpq"),
            ("patch-2.MPQ", "patch-2.mpq"),
        ],
    );
    let found = open_at(&dir.join("patch-2.MPQ"), &[]);
    assert_eq!(file_names(&found.bases), ["expansion.MPQ", "patch.MPQ"]);
    assert_eq!(contents(&found.index), patch_manifest("patch-2.mpq"));

    let dir = scratch(
        "steps",
        &[
            ("base-Win.MPQ", "patch-base.mpq"),
            ("hs-0-5314-Win-final.MPQ", "patch-1.mpq"),
            ("hs-5314-5435-Win-final.MPQ", "patch-2.mpq"),
            // Another route to 5314 that does not lead to the newest.
            ("hs-0-3604-Win-final.MPQ", "v1.mpq"),
        ],
    );
    let found = open_at(&dir.join("hs-5314-5435-Win-final.MPQ"), &[]);
    assert_eq!(
        file_names(&found.bases),
        ["base-Win.MPQ", "hs-0-5314-Win-final.MPQ"]
    );
    assert_eq!(contents(&found.index), patch_manifest("patch-2.mpq"));
}

/// Opened without a chain: `note` lists what was found, and the patch files' errors still
/// ask for `--mpq-base`, naming it too.
fn unresolved(dir: &Path, newest: &str, why: &str) {
    let found = open_at(&dir.join(newest), &[]);
    assert_eq!(found.bases, Vec::<PathBuf>::new());
    let note = found.note.expect("a note");
    assert!(note.contains(why), "{note}");
    assert!(note.contains("--mpq-base"), "{note}");
    let got = contents(&found.index);
    let (_, r) = got.iter().find(|(n, _)| n == "data/c.txt").unwrap();
    let err = r.as_ref().unwrap_err();
    assert!(
        err.contains("--mpq-base") && err.contains("found beside it"),
        "{err}"
    );
}

#[test]
fn ambiguous_chains_are_not_used() {
    // Two originals the patches fit.
    let dir = scratch(
        "two-originals",
        &[
            ("common.MPQ", "patch-base.mpq"),
            ("common-copy.MPQ", "patch-base.mpq"),
            ("patch.MPQ", "patch-1.mpq"),
            ("patch-2.MPQ", "patch-2.mpq"),
        ],
    );
    unresolved(&dir, "patch-2.MPQ", "more than one original");
    // Two files for one patch level.
    let dir = scratch(
        "same-level",
        &[
            ("common.MPQ", "patch-base.mpq"),
            ("patch.MPQ", "patch-1.mpq"),
            ("patch-1.MPQ", "patch-1.mpq"),
            ("patch-2.MPQ", "patch-2.mpq"),
        ],
    );
    unresolved(&dir, "patch-2.MPQ", "same patch level");
    // A missing level: the MD5s before patching do not match.
    let dir = scratch(
        "gap",
        &[
            ("base-Win.MPQ", "patch-base.mpq"),
            ("wow-update-base-13205.MPQ", "patch-2.mpq"),
        ],
    );
    unresolved(&dir, "wow-update-base-13205.MPQ", "fit none");
    // A file named as a level that is no MPQ archive.
    let dir = scratch(
        "broken",
        &[
            ("base-Win.MPQ", "patch-base.mpq"),
            ("wow-update-base-13164.MPQ", "expected.tsv"),
            ("wow-update-base-13205.MPQ", "patch-2.mpq"),
        ],
    );
    unresolved(&dir, "wow-update-base-13205.MPQ", "not a readable MPQ");
    // A gap in Hearthstone's steps.
    let dir = scratch(
        "step-gap",
        &[
            ("base-Win.MPQ", "patch-base.mpq"),
            ("hs-5314-5435-Win-final.MPQ", "patch-2.mpq"),
        ],
    );
    unresolved(
        &dir,
        "hs-5314-5435-Win-final.MPQ",
        "no patch archive leads to build 5314",
    );
}

/// Links are not followed: only regular files beside the archive count.
#[cfg(unix)]
#[test]
fn links_beside_it_are_ignored() {
    let dir = scratch(
        "symlink",
        &[
            ("base-Win.MPQ", "patch-base.mpq"),
            ("wow-update-base-13205.MPQ", "patch-2.mpq"),
        ],
    );
    std::os::unix::fs::symlink(
        fixture_path("patch-1.mpq"),
        dir.join("wow-update-base-13164.MPQ"),
    )
    .unwrap();
    unresolved(&dir, "wow-update-base-13205.MPQ", "fit none");
}
