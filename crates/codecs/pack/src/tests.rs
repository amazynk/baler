use std::{
    collections::BinaryHeap,
    io::{Cursor, Write},
    process::{Command, Stdio},
};

use super::*;

const RAW: &[u8] = include_bytes!("../../compress/tests/data/test_C1.raw");

fn decode(data: &[u8]) -> io::Result<Vec<u8>> {
    let mut out = Vec::new();
    Pack.decoder(Box::new(Cursor::new(data.to_vec())))
        .map_err(io::Error::from)?
        .read_to_end(&mut out)?;
    Ok(out)
}

/// A minimal `pack` encoder: Huffman code lengths, then pack's own code numbering.
fn pack(data: &[u8]) -> Vec<u8> {
    let mut freq = [0u64; 257];
    for &b in data {
        freq[usize::from(b)] += 1;
    }
    freq[256] = 1; // end of file
    // Huffman lengths via a heap of (weight, leaves).
    let mut heap: BinaryHeap<std::cmp::Reverse<(u64, Vec<usize>)>> = (0..257)
        .filter(|&s| freq[s] > 0)
        .map(|s| std::cmp::Reverse((freq[s], vec![s])))
        .collect();
    let mut len = [0usize; 257];
    while heap.len() > 1 {
        let std::cmp::Reverse((wa, a)) = heap.pop().unwrap();
        let std::cmp::Reverse((wb, b)) = heap.pop().unwrap();
        for &s in a.iter().chain(&b) {
            len[s] += 1;
        }
        heap.push(std::cmp::Reverse((wa + wb, [a, b].concat())));
    }
    let max_len = *len.iter().max().unwrap();
    assert!(max_len <= 24);
    // The end-of-file code must be one of the deepest; swapping two leaves' depths keeps
    // the tree complete.
    if len[256] < max_len {
        let deep = (0..256).find(|&s| len[s] == max_len).unwrap();
        len.swap(deep, 256);
    }
    // Leaves by depth; the end-of-file symbol goes last at the deepest level.
    let mut order: Vec<usize> = (0..256).filter(|&s| len[s] > 0).collect();
    order.sort_by_key(|&s| len[s]);
    order.push(256);
    let mut leaves = vec![0u32; max_len + 1];
    for &s in &order {
        leaves[len[s]] += 1;
    }
    let mut first = vec![0u32; max_len + 1];
    let mut internal = 0;
    for l in (1..=max_len).rev() {
        internal >>= 1;
        first[l] = internal;
        internal += leaves[l];
    }
    let mut code = [0u32; 257];
    let mut next = first.clone();
    for &s in &order {
        code[s] = next[len[s]];
        next[len[s]] += 1;
    }
    let mut out = vec![0x1f, 0x1e];
    out.extend_from_slice(&(data.len() as u32).to_be_bytes());
    out.push(max_len as u8);
    for (l, &count) in leaves.iter().enumerate().skip(1) {
        let stored = if l == max_len { count - 2 } else { count };
        out.push(stored as u8);
    }
    out.extend(order[..order.len() - 1].iter().map(|&s| s as u8));
    let (mut acc, mut bits) = (0u64, 0);
    for s in data.iter().map(|&b| usize::from(b)).chain([256]) {
        acc = (acc << len[s]) | u64::from(code[s]);
        bits += len[s];
        while bits >= 8 {
            bits -= 8;
            out.push((acc >> bits) as u8);
        }
    }
    if bits > 0 {
        out.push((acc << (8 - bits)) as u8);
    }
    out
}

/// The hand-built old-format stream from binid's tests: `A` and `B` under one root.
fn old_pack(output: &[u8]) -> Vec<u8> {
    let mut bytes = vec![0x1f, 0x1f];
    let size = output.len() as u32;
    bytes.extend_from_slice(&((size >> 16) as u16).to_le_bytes());
    bytes.extend_from_slice(&(size as u16).to_le_bytes());
    bytes.extend_from_slice(&6u16.to_le_bytes());
    bytes.extend_from_slice(&[2, 4, 0, b'A', 0, b'B']);
    let bits: Vec<u16> = output.iter().map(|&b| u16::from(b == b'B')).collect();
    for word in bits.chunks(16) {
        let mut packed = 0u16;
        for (i, &bit) in word.iter().enumerate() {
            packed |= bit << (15 - i);
        }
        bytes.extend_from_slice(&packed.to_le_bytes());
    }
    bytes
}

#[test]
fn decodes_ancient_corpus() {
    assert_eq!(
        decode(include_bytes!("../tests/data/test_C1_pack.z")).unwrap(),
        RAW
    );
    assert_eq!(
        decode(include_bytes!("../tests/data/test_C1_pack_old.z")).unwrap(),
        RAW
    );
}

#[test]
fn round_trips_own_encoder() {
    for data in [
        &b"a"[..],
        b"aaaa",
        b"ab",
        RAW,
        &(0..=255).collect::<Vec<u8>>(),
    ] {
        assert_eq!(decode(&pack(data)).unwrap(), data);
    }
}

#[test]
fn decodes_old_format() {
    assert_eq!(decode(&old_pack(b"ABBA")).unwrap(), b"ABBA");
    assert_eq!(
        decode(&old_pack(&b"AB".repeat(40))).unwrap(),
        b"AB".repeat(40)
    );
}

#[test]
fn rejects_corruption() {
    let good = pack(RAW);
    // Truncated stream.
    assert!(decode(&good[..good.len() - 10]).is_err());
    // Trailing data.
    let mut trailing = good.clone();
    trailing.push(0);
    assert!(decode(&trailing).is_err());
    // Size mismatch.
    let mut size = good.clone();
    size[5] ^= 1;
    assert!(decode(&size).is_err());
    // Incomplete tree.
    let mut tree = good;
    tree[7] = tree[7].wrapping_add(1);
    assert!(decode(&tree).is_err());

    let mut padding = old_pack(b"AAA");
    *padding.last_mut().unwrap() = 1;
    assert!(decode(&padding).is_err());
    let mut trailing = old_pack(b"AAA");
    trailing.push(0);
    assert!(decode(&trailing).is_err());
}

#[test]
fn gzip_reads_our_test_encoder() {
    let packed = pack(RAW);
    let Ok(mut child) = Command::new("gzip")
        .arg("-dc")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
    else {
        return;
    };
    let mut stdin = child.stdin.take().unwrap();
    let writer = std::thread::spawn(move || stdin.write_all(&packed));
    let out = child.wait_with_output().unwrap();
    writer.join().unwrap().unwrap();
    assert!(out.status.success());
    assert_eq!(out.stdout, RAW);
}
