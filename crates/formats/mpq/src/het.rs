//! The HET and BET tables of MPQ v3/v4 (used when an archive lacks the classic tables).
//! Ported from binid's `mpq.rs` (same author, MIT OR Apache-2.0), after `StormLib`.

use baler_core::{Error, Result, io::BlobReader};
use baler_format_legacy::index::read_upto;

use crate::{Block, bad, crypt, decode, le32};

const MAX_BODY: u64 = 64 << 20;
const MAX_ENTRIES: u32 = 1 << 22;

/// Reads one extended table: signature, version 1, body size, then the encrypted (and
/// maybe compressed) body.
fn table(
    src: &BlobReader,
    total: u64,
    at: u64,
    disk: Option<u64>,
    sig: [u8; 4],
    key: u32,
) -> Result<Vec<u8>> {
    let head = read_upto(src, at, 12)?;
    if head.len() < 12 || head[..4] != sig || le32(&head, 4) != 1 {
        return Err(bad("bad HET/BET table header"));
    }
    let size = u64::from(le32(&head, 8));
    let stored = disk.map_or(size, |d| d.saturating_sub(12));
    if size > MAX_BODY || stored > MAX_BODY {
        return Err(Error::Unsupported("oversized MPQ HET/BET table".into()));
    }
    let stored = stored.min(total.saturating_sub(at + 12));
    let mut body = read_upto(src, at + 12, stored as usize)?;
    crypt::decrypt(&mut body, key);
    if body.len() as u64 >= size {
        body.truncate(size as usize);
        Ok(body)
    } else {
        decode::masked(&body, size as usize)
    }
}

fn bits(data: &[u8], at: u64, width: u32) -> Result<u64> {
    let end = at
        .checked_add(u64::from(width))
        .filter(|&e| width <= 64 && e <= data.len() as u64 * 8)
        .ok_or_else(|| bad("HET/BET bit field out of range"))?;
    let mut v = 0u64;
    for (i, bit) in (at..end).enumerate() {
        v |= u64::from((data[(bit / 8) as usize] >> (bit % 8)) & 1) << i;
    }
    Ok(v)
}

/// The blocks, `(name hash, block)` pairs and the name-hash width.
pub(crate) type Tables = (Vec<Block>, Vec<(u64, u32)>, u32);

pub(crate) fn read(
    src: &BlobReader,
    total: u64,
    het_at: u64,
    het_disk: Option<u64>,
    bet_at: u64,
    bet_disk: Option<u64>,
) -> Result<Tables> {
    let het = table(
        src,
        total,
        het_at,
        het_disk,
        *b"HET\x1a",
        crypt::hash(b"(hash table)", crypt::HASH_KEY),
    )?;
    let bet = table(
        src,
        total,
        bet_at,
        bet_disk,
        *b"BET\x1a",
        crypt::hash(b"(block table)", crypt::HASH_KEY),
    )?;
    if het.len() < 32 || bet.len() < 76 {
        return Err(bad("HET/BET table is truncated"));
    }
    let slots = le32(&het, 8);
    let name_bits = le32(&het, 12);
    let index_total = le32(&het, 16);
    let index_bits = le32(&het, 24);
    if slots > MAX_ENTRIES
        || !(8..=64).contains(&name_bits)
        || index_bits > 32
        || index_total < index_bits
    {
        return Err(bad("bad HET table"));
    }
    let hashes = het
        .get(32..32 + slots as usize)
        .ok_or_else(|| bad("HET table is truncated"))?;
    let indexes = &het[32 + slots as usize..];

    let v: Vec<u32> = (0..19).map(|i| le32(&bet, i * 4)).collect();
    let (entries, entry_bits) = (v[1], v[3]);
    let (at, width) = (&v[4..8], &v[9..13]);
    let (hash_total, hash_bits, flag_count) = (v[14], v[16], v[18]);
    if entries > MAX_ENTRIES
        || flag_count > MAX_ENTRIES
        || width.iter().any(|&w| w > 64)
        || hash_bits + 8 != name_bits
    {
        return Err(bad("bad BET table"));
    }
    let flags_end = 76 + flag_count as usize * 4;
    let flags: Vec<u32> = bet
        .get(76..flags_end)
        .ok_or_else(|| bad("BET table is truncated"))?
        .as_chunks::<4>()
        .0
        .iter()
        .map(|w| u32::from_le_bytes(*w))
        .collect();
    let records_len = (u64::from(entries) * u64::from(entry_bits)).div_ceil(8) as usize;
    let records = bet
        .get(flags_end..flags_end + records_len)
        .ok_or_else(|| bad("BET table is truncated"))?;
    let name_hashes = &bet[flags_end + records_len..];
    let mut blocks = Vec::with_capacity(entries as usize);
    for i in 0..u64::from(entries) {
        let base = i * u64::from(entry_bits);
        let field = |k: usize| bits(records, base + u64::from(at[k]), width[k]);
        let flag = flags
            .get(field(3)? as usize)
            .copied()
            .ok_or_else(|| bad("BET flag index out of range"))?;
        blocks.push(Block {
            offset: field(0)?,
            size: u32::try_from(field(1)?).map_err(|_| bad("BET file size out of range"))?,
            packed: u32::try_from(field(2)?).map_err(|_| bad("BET packed size out of range"))?,
            flags: flag,
        });
    }
    let mut pairs = Vec::new();
    for (slot, &h1) in hashes.iter().enumerate() {
        // 0 marks a free slot, 0x80 a deleted one.
        if h1 == 0 || h1 == 0x80 {
            continue;
        }
        let index = bits(indexes, slot as u64 * u64::from(index_total), index_bits)?;
        if index >= u64::from(entries) {
            continue;
        }
        let h2 = bits(name_hashes, index * u64::from(hash_total), hash_bits)?;
        pairs.push((u64::from(h1) << hash_bits | h2, index as u32));
    }
    Ok((blocks, pairs, name_bits))
}

/// The HET name hash of `name` for a table of `bits`-bit hashes: `StormLib`'s
/// `HashStringJenkins` (lookup3 `hashlittle2`) with the top bit set.
#[must_use]
pub(crate) fn name_hash(name: &str, bits: u32) -> u64 {
    let norm: Vec<u8> = name
        .bytes()
        .map(|b| {
            if b == b'/' {
                b'\\'
            } else {
                b.to_ascii_lowercase()
            }
        })
        .collect();
    let mut a = 0xdead_beefu32
        .wrapping_add(norm.len() as u32)
        .wrapping_add(2);
    let mut b = a;
    let mut c = a.wrapping_add(1);
    let mut rest = norm.as_slice();
    while rest.len() > 12 {
        a = a.wrapping_add(le32(rest, 0));
        b = b.wrapping_add(le32(rest, 4));
        c = c.wrapping_add(le32(rest, 8));
        mix(&mut a, &mut b, &mut c);
        rest = &rest[12..];
    }
    for (i, &byte) in rest.iter().enumerate() {
        let w = u32::from(byte) << ((i % 4) * 8);
        match i / 4 {
            0 => a = a.wrapping_add(w),
            1 => b = b.wrapping_add(w),
            _ => c = c.wrapping_add(w),
        }
    }
    if !rest.is_empty() {
        last(&mut a, &mut b, &mut c);
    }
    let h = u64::from(b) << 32 | u64::from(c);
    let mask = if bits >= 64 {
        u64::MAX
    } else {
        (1u64 << bits) - 1
    };
    (h & mask) | 1u64 << (bits - 1)
}

fn mix(a: &mut u32, b: &mut u32, c: &mut u32) {
    *a = a.wrapping_sub(*c) ^ c.rotate_left(4);
    *c = c.wrapping_add(*b);
    *b = b.wrapping_sub(*a) ^ a.rotate_left(6);
    *a = a.wrapping_add(*c);
    *c = c.wrapping_sub(*b) ^ b.rotate_left(8);
    *b = b.wrapping_add(*a);
    *a = a.wrapping_sub(*c) ^ c.rotate_left(16);
    *c = c.wrapping_add(*b);
    *b = b.wrapping_sub(*a) ^ a.rotate_left(19);
    *a = a.wrapping_add(*c);
    *c = c.wrapping_sub(*b) ^ b.rotate_left(4);
    *b = b.wrapping_add(*a);
}

fn last(a: &mut u32, b: &mut u32, c: &mut u32) {
    *c = (*c ^ *b).wrapping_sub(b.rotate_left(14));
    *a = (*a ^ *c).wrapping_sub(c.rotate_left(11));
    *b = (*b ^ *a).wrapping_sub(a.rotate_left(25));
    *c = (*c ^ *b).wrapping_sub(b.rotate_left(16));
    *a = (*a ^ *c).wrapping_sub(c.rotate_left(4));
    *b = (*b ^ *a).wrapping_sub(a.rotate_left(14));
    *c = (*c ^ *b).wrapping_sub(b.rotate_left(24));
}
