//! Structural anomalies in a zip: what makes different tools see different contents. Most
//! readers trust the central directory, some stream the local headers, and scanners differ
//! in which of several concatenated archives they look at; attackers use exactly these
//! disagreements to slip content past checks ("Zombie ZIP", concatenated-archive evasion,
//! overlapping-entry bombs). Each finding is one sentence; none of them stops extraction.

use std::{
    collections::HashMap,
    io::{Read, Seek},
};

use baler_core::Result;

use crate::raw::{
    END_SIG, LOCAL_SIG, RawEntry, RawZip, UNICODE_PATH_EXTRA, extra_fields, local, read_at, u16_at,
    u32_at, unicode_path,
};

/// Signature scans read this much at a time.
const CHUNK: u64 = 1 << 20;

/// Every anomaly found in the zip read from `source`, in archive order.
pub fn audit<R: Read + Seek>(source: &mut R) -> Result<Vec<String>> {
    let raw = RawZip::read(source)?;
    let layout = raw.layout;
    let names = raw.names(None);
    let mut found = Vec::new();

    // Each entry's span (local header, data, descriptor), checked against its local header.
    let mut spans = Vec::with_capacity(raw.entries().len());
    for (entry, name) in raw.entries().iter().zip(&names) {
        match local(source, entry) {
            Ok(l) => {
                compare(entry, &l.header, name, &mut found);
                spans.push((entry.header_start, l.data_start + l.body_len, name.as_str()));
            }
            Err(_) => found.push(format!(
                "`{name}`: the central directory points at {}, where there is no local header",
                entry.header_start
            )),
        }
    }
    spans.sort_by_key(|s| s.0);

    // Before the first entry.
    let first = spans.first().map_or(layout.cd_start, |s| s.0);
    if first > 0 {
        if let Some(at) = find(source, 0, first, END_SIG)? {
            found.push(format!(
                "another zip archive ends at {at}, before this one starts: concatenated \
                 archives, which tools disagree on"
            ));
        } else if !is_stub(&read_at(source, 0, 4.min(first) as usize)?) {
            found.push(format!(
                "{first} bytes of unknown data before the first entry"
            ));
        }
    }
    // Between entries, and up to the central directory.
    let mut end = first;
    let mut last = None::<&str>;
    for &(start, stop, name) in &spans {
        if start < end {
            found.push(format!(
                "`{name}` overlaps `{}`: entries sharing data (a zip bomb or tampering)",
                last.unwrap_or("?")
            ));
        } else if start > end {
            gap(source, end, start, &mut found)?;
        }
        if stop > end {
            end = stop;
            last = Some(name);
        }
    }
    if layout.cd_start > end {
        gap(source, end, layout.cd_start, &mut found)?;
    } else if layout.cd_start < end {
        found.push("the last entry runs into the central directory".to_owned());
    }
    // After the end record.
    if layout.end > layout.len {
        found.push("the archive comment runs past the end of the file".to_owned());
    } else if layout.end < layout.len {
        let extra = layout.len - layout.end;
        if find(source, layout.end, layout.len, LOCAL_SIG)?.is_some() {
            found.push(format!(
                "{extra} bytes after the end record hold another archive: concatenated \
                 archives, which tools disagree on"
            ));
        } else {
            found.push(format!(
                "{extra} bytes of unknown data after the end record"
            ));
        }
    }

    names_clash(&names, &mut found);
    for (entry, name) in raw.entries().iter().zip(&names) {
        if extra_fields(&entry.extra).any(|(id, ..)| id == UNICODE_PATH_EXTRA)
            && unicode_path(entry).is_none()
        {
            found.push(format!(
                "`{name}`: its Unicode path field does not match the stored name, so tools \
                 may show different names"
            ));
        }
    }
    Ok(found)
}

/// Compares a local header with the central directory's record of the same entry.
fn compare(entry: &RawEntry, header: &[u8], name: &str, found: &mut Vec<String>) {
    let local_name = &header[30..30 + usize::from(u16_at(header, 26))];
    if local_name != entry.name() {
        found.push(format!(
            "`{name}`: the local header names it `{}`",
            String::from_utf8_lossy(local_name)
        ));
    }
    let method = u16_at(header, 8);
    if method != entry.method {
        found.push(format!(
            "`{name}`: the local header says compression method {method}, the central \
             directory {} (readers that trust one decode garbage or hide content)",
            entry.method
        ));
    }
    let flags = u16_at(header, 6);
    if (flags ^ entry.flags) & 1 != 0 {
        found.push(format!(
            "`{name}`: the headers disagree on whether it is encrypted"
        ));
    }
    // With a data descriptor the local fields may be zero; 0xFFFFFFFF defers to zip64.
    if flags & 8 == 0 {
        let checks = [
            (
                "CRC-32",
                u64::from(u32_at(header, 14)),
                u64::from(entry.crc),
            ),
            (
                "compressed size",
                u64::from(u32_at(header, 18)),
                entry.compressed,
            ),
            ("size", u64::from(u32_at(header, 22)), entry.size),
        ];
        for (what, local, central) in checks {
            if local != central && local != u64::from(u32::MAX) {
                found.push(format!(
                    "`{name}`: the local header says {what} {local}, the central directory \
                     {central}"
                ));
            }
        }
    }
}

/// Reports the bytes in `from..to` that no entry accounts for.
fn gap<R: Read + Seek>(source: &mut R, from: u64, to: u64, found: &mut Vec<String>) -> Result<()> {
    if let Some(at) = find(source, from, to, LOCAL_SIG)? {
        found.push(format!(
            "an entry at {at} is not in the central directory: hidden from most tools, seen \
             by streaming ones"
        ));
    } else {
        found.push(format!("{} bytes at {from} belong to no entry", to - from));
    }
    Ok(())
}

/// Names that collide: exactly (one overwrites the other when extracted) or only in case
/// (they do on Windows and macOS).
fn names_clash(names: &[String], found: &mut Vec<String>) {
    let mut seen: HashMap<&str, usize> = HashMap::new();
    let mut folded: HashMap<String, &str> = HashMap::new();
    for name in names {
        let n = seen.entry(name).or_default();
        *n += 1;
        if *n == 2 {
            found.push(format!("`{name}` is stored more than once"));
        }
        if *n == 1
            && let Some(other) = folded.insert(name.to_lowercase(), name)
            && other != name
        {
            found.push(format!(
                "`{name}` and `{other}` differ only in case: one replaces the other on \
                 Windows and macOS"
            ));
        }
    }
}

/// A self-extractor's executable header.
fn is_stub(head: &[u8]) -> bool {
    head.starts_with(b"MZ") || head.starts_with(b"\x7fELF")
}

/// The first position of the little-endian signature `sig` in `from..to`.
fn find<R: Read + Seek>(source: &mut R, from: u64, to: u64, sig: u32) -> Result<Option<u64>> {
    let pattern = sig.to_le_bytes();
    let mut at = from;
    while at + 4 <= to {
        let len = (to - at).min(CHUNK);
        let buf = read_at(source, at, len as usize)?;
        if let Some(i) = buf.windows(4).position(|w| w == pattern) {
            return Ok(Some(at + i as u64));
        }
        if at + len >= to {
            break;
        }
        // Overlap so a signature across the chunk boundary is seen.
        at += len - 3;
    }
    Ok(None)
}
