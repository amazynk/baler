//! `PackIt` archives: `PMag` records (94-byte header, data fork, resource fork, CRC-16 over
//! both forks) and `PMa4` records, the same Huffman-coded as one stream; `PEnd` ends the
//! archive. Adapted from binid's `packit_content.rs`.

use std::io::{Cursor, Read};

use baler_core::{Error, Result, io::BlobReader};
use baler_format_legacy::{
    Member,
    crc::crc16_xmodem,
    index::{blob_len, read_at, read_upto},
};

use crate::{Meta, NAME, component, finder, push_file};

const HEADER: usize = 94;
const MAX_RECORD: u64 = 256 << 20;

fn bad(what: &'static str) -> Error {
    Error::corrupt(NAME, what)
}

fn be16(b: &[u8], at: usize) -> u16 {
    u16::from_be_bytes([b[at], b[at + 1]])
}

fn be32(b: &[u8], at: usize) -> u32 {
    u32::from_be_bytes(b[at..at + 4].try_into().expect("4 bytes"))
}

pub(crate) fn parse(src: &BlobReader) -> Result<Vec<Member<Meta>>> {
    let total = blob_len(src)?;
    let mut members = Vec::new();
    let mut pos = 0u64;
    loop {
        let marker = read_upto(src, pos, 4)?;
        if marker == b"PEnd" || marker.is_empty() {
            break;
        }
        let huffman = match marker.as_slice() {
            b"PMag" => false,
            b"PMa4" => true,
            m if m.starts_with(b"PMa") => {
                return Err(Error::Unsupported(
                    "encrypted or unknown PackIt records".into(),
                ));
            }
            _ => return Err(bad("bad record marker")),
        };
        let record = pos;
        let (header, next) = if huffman {
            let packed = read_upto(
                src,
                pos + 4,
                usize::try_from((total - pos - 4).min(MAX_RECORD)).unwrap_or(0),
            )?;
            let decoded = decode(&packed, None)?;
            (decoded.header, pos + 4 + decoded.consumed as u64)
        } else {
            let h = read_at(src, pos + 4, HEADER, NAME)?;
            let (d, r) = (u64::from(be32(&h, 76)), u64::from(be32(&h, 80)));
            let start = pos + 4 + HEADER as u64;
            let end = start + d + r;
            if end + 2 > total {
                return Err(bad("record runs past the end of the archive"));
            }
            // The CRC covers both forks; check it now, as each fork is read on its own.
            let mut crc = 0u16;
            let mut at = start;
            while at < end {
                let n = (end - at).min(1 << 20) as usize;
                crc = crc16_xmodem(crc, &read_at(src, at, n, NAME)?);
                at += n as u64;
            }
            if crc != be16(&read_at(src, end, 2, NAME)?, 0) {
                return Err(bad("record CRC mismatch"));
            }
            let mut header = [0u8; HEADER];
            header.copy_from_slice(&h);
            (header, end + 2)
        };
        if crc16_xmodem(0, &header[..92]) != be16(&header, 92) {
            return Err(bad("header CRC mismatch"));
        }
        let name_len = usize::from(header[0]).min(63);
        let path = component(&header[1..=name_len]);
        let (dsize, rsize) = (u64::from(be32(&header, 76)), u64::from(be32(&header, 80)));
        let mtime = be32(&header, 88);
        let meta = |resource, finder| Meta::PackIt {
            record,
            huffman,
            resource,
            finder,
        };
        let f = finder(&header[64..68], &header[68..72], be16(&header, 72));
        push_file(
            &mut members,
            &path,
            mtime,
            meta(false, None),
            dsize,
            Some((meta(true, Some(f)), rsize)),
        )?;
        pos = next;
    }
    Ok(members)
}

/// One fork of the record at `record`.
pub(crate) fn fork(
    src: &BlobReader,
    record: u64,
    huffman: bool,
    resource: bool,
) -> Result<Box<dyn Read + Send>> {
    if huffman {
        let total = blob_len(src)?;
        let packed = read_upto(
            src,
            record + 4,
            usize::try_from((total - record - 4).min(MAX_RECORD)).unwrap_or(0),
        )?;
        let decoded = decode(&packed, Some(resource))?;
        return Ok(Box::new(Cursor::new(decoded.selected)));
    }
    let h = read_at(src, record + 4, HEADER, NAME)?;
    let (d, r) = (u64::from(be32(&h, 76)), u64::from(be32(&h, 80)));
    let start = record + 4 + HEADER as u64;
    let (offset, len) = if resource { (start + d, r) } else { (start, d) };
    Ok(Box::new(baler_format_legacy::section(src, offset, len)?))
}

struct Decoded {
    header: [u8; HEADER],
    consumed: usize,
    selected: Vec<u8>,
}

#[derive(Clone, Copy)]
enum Node {
    Leaf(u8),
    Branch(usize, usize),
}

/// Decodes a `PMa4` record: a Huffman tree, then header, forks and CRC as one stream.
fn decode(packed: &[u8], want_resource: Option<bool>) -> Result<Decoded> {
    let mut bits = baler_format_legacy::MsbBits::new(packed);
    let mut nodes: Vec<Node> = Vec::with_capacity(511);
    tree(&mut bits, &mut nodes, 0)?;
    let symbol = |bits: &mut baler_format_legacy::MsbBits<'_>| -> Result<u8> {
        let mut node = 0;
        loop {
            match nodes[node] {
                Node::Leaf(v) => return Ok(v),
                Node::Branch(zero, one) => node = if bits.bit() { one } else { zero },
            }
            if bits.overran() {
                return Err(bad("Huffman data is truncated"));
            }
        }
    };
    let mut header = [0u8; HEADER];
    for b in &mut header {
        *b = symbol(&mut bits)?;
    }
    if crc16_xmodem(0, &header[..92]) != be16(&header, 92) {
        return Err(bad("header CRC mismatch"));
    }
    let (dsize, rsize) = (be32(&header, 76), be32(&header, 80));
    if u64::from(dsize) + u64::from(rsize) > MAX_RECORD {
        return Err(bad("record too large"));
    }
    let mut selected = Vec::new();
    let mut crc = 0u16;
    for (len, is_resource) in [(dsize, false), (rsize, true)] {
        for _ in 0..len {
            let b = symbol(&mut bits)?;
            crc = crc16_xmodem(crc, &[b]);
            if want_resource == Some(is_resource) {
                selected.push(b);
            }
        }
    }
    let stored = u16::from_be_bytes([symbol(&mut bits)?, symbol(&mut bits)?]);
    if crc != stored {
        return Err(bad("record CRC mismatch"));
    }
    Ok(Decoded {
        header,
        consumed: bits.byte_pos(),
        selected,
    })
}

fn tree(
    bits: &mut baler_format_legacy::MsbBits<'_>,
    nodes: &mut Vec<Node>,
    depth: usize,
) -> Result<usize> {
    if depth > 255 || nodes.len() >= 511 || bits.overran() {
        return Err(bad("bad Huffman tree"));
    }
    let index = nodes.len();
    if bits.bit() {
        nodes.push(Node::Leaf(bits.bits(8) as u8));
    } else {
        nodes.push(Node::Leaf(0));
        let zero = tree(bits, nodes, depth + 1)?;
        let one = tree(bits, nodes, depth + 1)?;
        nodes[index] = Node::Branch(zero, one);
    }
    Ok(index)
}
