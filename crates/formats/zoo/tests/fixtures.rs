//! Fixtures from unarc-rs's test suite (MIT OR Apache-2.0; see THIRD-PARTY-NOTICES.md):
//! the project's 11357-byte Apache-2.0 LICENSE, LZW, LZH and stored.

use baler_core::{Error, IndexedArchive, io::Blob};

fn read(name: &str) -> Vec<(String, u64, u32)> {
    let path = format!("{}/tests/fixtures/{name}", env!("CARGO_MANIFEST_DIR"));
    let blob = Blob::from_vec(std::fs::read(path).unwrap());
    let index = baler_format_zoo::open(blob.reader()).unwrap();
    let mut out = Vec::new();
    for i in 0..index.len() {
        let path = match index.entry(i) {
            Ok(e) => e.path.to_string(),
            Err(Error::UnsafePath { path, .. }) => format!("unsafe:{path}"),
            Err(e) => panic!("{e}"),
        };
        // Unsafe names fail when visited; decode through a renamed copy instead.
        let mut member = index.members[i].clone();
        member.name = "x".into();
        let mut buf = Vec::new();
        let mut data =
            baler_format_legacy::Container::open(&index.container, &blob.reader(), &member)
                .unwrap();
        std::io::Read::read_to_end(&mut data, &mut buf).unwrap_or_else(|e| panic!("{name}: {e}"));
        out.push((path, member.size, crc32fast::hash(&buf)));
    }
    out
}

const LICENSE: (u64, u32) = (11357, 0x7b5d_04bc);

#[test]
fn methods() {
    assert_eq!(
        read("default.zoo"),
        [("license".into(), LICENSE.0, LICENSE.1)]
    );
    assert_eq!(
        read("high_per.zoo"),
        [("unsafe:../license".into(), LICENSE.0, LICENSE.1)]
    );
    assert_eq!(
        read("store.zoo"),
        [("unsafe:../license".into(), LICENSE.0, LICENSE.1)]
    );
}

/// Found by fuzzing: a member claiming ~4 GiB made the LZW decoder reserve all of it up
/// front (an abort under a memory limit). It must fail as corrupt data instead.
#[test]
fn huge_declared_size_is_not_preallocated() {
    let path = format!("{}/tests/fixtures/default.zoo", env!("CARGO_MANIFEST_DIR"));
    let mut data = std::fs::read(path).unwrap();
    data[62..66].copy_from_slice(&0xffff_fff0u32.to_le_bytes());
    let blob = Blob::from_vec(data);
    let index = baler_format_zoo::open(blob.reader()).unwrap();
    let mut cursor = index.cursor().unwrap();
    let failed = (0..index.len()).any(|i| {
        cursor
            .visit(i, &mut |_, data| {
                std::io::copy(data, &mut std::io::sink())?;
                Ok(())
            })
            .is_err()
    });
    assert!(failed);
}
