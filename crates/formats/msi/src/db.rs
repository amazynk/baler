//! The Windows Installer database inside a compound file: stream-name encoding, the
//! string pool and the column-major tables described by `_Columns`.

use std::{collections::HashMap, sync::Arc};

use baler_core::{Error, Result, io::BlobReader};

use crate::cfb::{Cfb, TYPE_STREAM};

pub(crate) const NAME: &str = "msi";

/// Tables larger than this are refused (decoded rows take several times the space).
const MAX_TABLE: u64 = 16 << 20;

/// Table streams' names start with this character.
pub(crate) const TABLE_PREFIX: u16 = 0x4840;

const TYPE_STRING: u16 = 0x0800;
const TYPE_VALID: u16 = 0x0100;
const TYPE_NULLABLE: u16 = 0x1000;

fn bad(what: impl std::fmt::Display) -> Error {
    Error::corrupt(NAME, what)
}

fn mime(x: u16) -> u16 {
    let c = match x {
        0..10 => b'0' + x as u8,
        10..36 => b'A' + (x - 10) as u8,
        36..62 => b'a' + (x - 36) as u8,
        62 => b'.',
        _ => b'_',
    };
    u16::from(c)
}

/// Undoes the packing of two name characters into one (`0x3800..0x4840`).
#[must_use]
pub(crate) fn decode_units(raw: &[u16]) -> Vec<u16> {
    let mut out = Vec::with_capacity(raw.len() * 2);
    for &c in raw {
        match c {
            0x3800..0x4800 => {
                let v = c - 0x3800;
                out.push(mime(v & 0x3f));
                out.push(mime((v >> 6) & 0x3f));
            }
            0x4800..TABLE_PREFIX => out.push(mime(c - 0x4800)),
            _ => out.push(c),
        }
    }
    out
}

/// A stream or storage name for display, as 7-Zip shows it: MSI packing undone, the
/// table prefix as `!` and control characters as `[N]` (`[5]SummaryInformation`).
#[must_use]
pub(crate) fn display_name(raw: &[u16]) -> String {
    let units = decode_units(raw);
    let mut out = String::new();
    for c in char::decode_utf16(units.iter().copied()) {
        match c {
            Ok('\u{4840}') => out.push('!'),
            Ok(c) if u32::from(c) < 0x20 => {
                out.push('[');
                out.push_str(&u32::from(c).to_string());
                out.push(']');
            }
            Ok(c) => out.push(c),
            Err(_) => out.push(char::REPLACEMENT_CHARACTER),
        }
    }
    out
}

/// Windows-1252 for the bytes 0x80..0xa0 (others map to Latin-1).
const CP1252: [u16; 32] = [
    0x20ac, 0x81, 0x201a, 0x0192, 0x201e, 0x2026, 0x2020, 0x2021, 0x02c6, 0x2030, 0x0160, 0x2039,
    0x0152, 0x8d, 0x017d, 0x8f, 0x90, 0x2018, 0x2019, 0x201c, 0x201d, 0x2022, 0x2013, 0x2014,
    0x02dc, 0x2122, 0x0161, 0x203a, 0x0153, 0x9d, 0x017e, 0x0178,
];

fn decode_text(bytes: &[u8], codepage: u32) -> String {
    if let Ok(s) = std::str::from_utf8(bytes) {
        return s.to_owned();
    }
    if codepage == 65001 {
        return String::from_utf8_lossy(bytes).into_owned();
    }
    // Code pages other than 1252 are not mapped; their high bytes come out as 1252.
    bytes
        .iter()
        .map(|&b| match b {
            0x80..0xa0 => char::from_u32(u32::from(CP1252[usize::from(b - 0x80)]))
                .unwrap_or(char::REPLACEMENT_CHARACTER),
            _ => char::from(b),
        })
        .collect()
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Value {
    Null,
    Int(i32),
    Str(Arc<str>),
}

impl Value {
    #[must_use]
    pub(crate) fn str(&self) -> Option<&str> {
        match self {
            Self::Str(s) => Some(s),
            _ => None,
        }
    }

    #[must_use]
    pub(crate) fn int(&self) -> Option<i32> {
        match self {
            Self::Int(v) => Some(*v),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, Copy)]
enum Kind {
    Int,
    Str,
    Stream,
}

#[derive(Debug, Clone)]
struct Column {
    name: String,
    ty: u16,
}

#[derive(Debug)]
pub(crate) struct Table {
    columns: Vec<String>,
    pub(crate) rows: Vec<Vec<Value>>,
}

impl Table {
    /// The column's position, by name.
    #[must_use]
    pub(crate) fn col(&self, name: &str) -> Option<usize> {
        self.columns.iter().position(|c| c == name)
    }
}

pub(crate) struct Db<'a> {
    cfb: &'a Cfb,
    src: &'a BlobReader,
    /// Top-level streams by display name.
    pub(crate) streams: HashMap<String, u32>,
    strings: Vec<Arc<str>>,
    long_refs: bool,
    columns: HashMap<String, Vec<Column>>,
}

impl<'a> Db<'a> {
    pub(crate) fn open(cfb: &'a Cfb, src: &'a BlobReader) -> Result<Self> {
        let streams = cfb
            .nodes
            .iter()
            .filter(|n| n.parent.is_none())
            .filter_map(|n| {
                let e = &cfb.entries[n.entry as usize];
                (e.kind == TYPE_STREAM).then(|| (display_name(&e.name), n.entry))
            })
            .collect();
        let mut db = Self {
            cfb,
            src,
            streams,
            strings: Vec::new(),
            long_refs: false,
            columns: HashMap::new(),
        };
        let pool = db
            .stream("!_StringPool")?
            .ok_or_else(|| bad("no string pool"))?;
        let data = db
            .stream("!_StringData")?
            .ok_or_else(|| bad("no string data"))?;
        (db.strings, db.long_refs) = string_pool(&pool, &data)?;
        let str_col = |name: &str| Column {
            name: name.into(),
            ty: TYPE_VALID | TYPE_STRING | 64,
        };
        let int_col = |name: &str| Column {
            name: name.into(),
            ty: TYPE_VALID | 2,
        };
        let layout = [
            str_col("Table"),
            int_col("Number"),
            str_col("Name"),
            int_col("Type"),
        ];
        let cols = db
            .read_rows("!_Columns", &layout)?
            .ok_or_else(|| bad("no _Columns table"))?;
        let mut numbered: HashMap<String, Vec<(i32, Column)>> = HashMap::new();
        for row in cols {
            let (Value::Str(table), Value::Int(n), Value::Str(name), Value::Int(ty)) =
                (&row[0], &row[1], &row[2], &row[3])
            else {
                return Err(bad("malformed _Columns row"));
            };
            numbered.entry(table.to_string()).or_default().push((
                *n,
                Column {
                    name: name.to_string(),
                    ty: *ty as u16,
                },
            ));
        }
        for (table, mut cols) in numbered {
            cols.sort_by_key(|c| c.0);
            if cols.iter().zip(1..).any(|(c, n)| c.0 != n) {
                return Err(bad(format!("table {table} has misnumbered columns")));
            }
            db.columns
                .insert(table, cols.into_iter().map(|c| c.1).collect());
        }
        Ok(db)
    }

    fn stream(&self, name: &str) -> Result<Option<Vec<u8>>> {
        let Some(&id) = self.streams.get(name) else {
            return Ok(None);
        };
        self.cfb
            .read(self.src, &self.cfb.entries[id as usize])
            .map(Some)
    }

    /// A table's rows (empty if it has no data stream); `None` if it is not defined.
    pub(crate) fn table(&self, name: &str) -> Result<Option<Table>> {
        let Some(cols) = self.columns.get(name) else {
            return Ok(None);
        };
        let rows = self
            .read_rows(&format!("!{name}"), cols)?
            .unwrap_or_default();
        Ok(Some(Table {
            columns: cols.iter().map(|c| c.name.clone()).collect(),
            rows,
        }))
    }

    fn read_rows(&self, stream: &str, cols: &[Column]) -> Result<Option<Vec<Vec<Value>>>> {
        let Some(&id) = self.streams.get(stream) else {
            return Ok(None);
        };
        if self.cfb.entries[id as usize].size > MAX_TABLE {
            return Err(Error::Unsupported(format!("{stream} table over 16 MiB")));
        }
        let Some(data) = self.stream(stream)? else {
            return Ok(None);
        };
        // (width, kind) per column.
        let layout = |strref: usize| -> Vec<(usize, Kind)> {
            cols.iter()
                .map(|c| {
                    if c.ty & !TYPE_NULLABLE == TYPE_STRING | TYPE_VALID {
                        (2, Kind::Stream)
                    } else if c.ty & TYPE_STRING != 0 {
                        (strref, Kind::Str)
                    } else if c.ty & 0xff <= 2 {
                        (2, Kind::Int)
                    } else {
                        (4, Kind::Int)
                    }
                })
                .collect()
        };
        let row_size = |l: &[(usize, Kind)]| l.iter().map(|c| c.0).sum::<usize>();
        let mut l = layout(if self.long_refs { 3 } else { 2 });
        let mut row = row_size(&l);
        if row == 0 {
            return Err(bad(format!("table {stream} has no columns")));
        }
        if data.len() % row != 0 && self.long_refs {
            // Transforms can leave tables written with short string references.
            let alt = layout(2);
            if data.len().is_multiple_of(row_size(&alt)) {
                row = row_size(&alt);
                l = alt;
            }
        }
        if data.len() % row >= 4 {
            return Err(bad(format!("table {stream} has a partial row")));
        }
        let count = data.len() / row;
        let mut rows = vec![Vec::with_capacity(cols.len()); count];
        let mut base = 0;
        for &(width, kind) in &l {
            for (r, out) in rows.iter_mut().enumerate() {
                let at = base + r * width;
                let raw = data[at..at + width]
                    .iter()
                    .rev()
                    .fold(0u32, |v, &b| (v << 8) | u32::from(b));
                out.push(match kind {
                    _ if raw == 0 => Value::Null,
                    Kind::Str => Value::Str(
                        self.strings
                            .get(raw as usize)
                            .ok_or_else(|| bad("string reference out of range"))?
                            .clone(),
                    ),
                    Kind::Stream => Value::Int(1),
                    Kind::Int if width == 2 => Value::Int(raw.cast_signed() - 0x8000),
                    Kind::Int => Value::Int(raw.wrapping_sub(0x8000_0000).cast_signed()),
                });
            }
            base += width * count;
        }
        Ok(Some(rows))
    }
}

/// Parses `_StringPool`/`_StringData`: strings by id (0 is null), and whether string
/// references take three bytes.
fn string_pool(pool: &[u8], data: &[u8]) -> Result<(Vec<Arc<str>>, bool)> {
    let words: Vec<u16> = pool
        .as_chunks::<2>()
        .0
        .iter()
        .map(|w| u16::from_le_bytes(*w))
        .collect();
    if words.len() < 2 {
        return Ok((vec![Arc::from("")], false));
    }
    let long_refs = words[1] & 0x8000 != 0;
    let codepage = u32::from(words[0]) | (u32::from(words[1] & 0x7fff) << 16);
    let count = words.len() / 2;
    let mut strings = Vec::with_capacity(count);
    strings.push(Arc::from(""));
    let mut offset = 0usize;
    let mut i = 1;
    while i < count {
        let (len, refs) = (words[i * 2], words[i * 2 + 1]);
        let len = if len == 0 && refs == 0 {
            i += 1;
            strings.push(Arc::from(""));
            continue;
        } else if len == 0 {
            // Over 64 KiB: the length follows in the next entry.
            if i + 1 >= count {
                return Err(bad("string pool ends inside a long entry"));
            }
            let len = (usize::from(words[i * 2 + 3]) << 16) | usize::from(words[i * 2 + 2]);
            i += 2;
            len
        } else {
            i += 1;
            usize::from(len)
        };
        let bytes = offset
            .checked_add(len)
            .and_then(|end| data.get(offset..end))
            .ok_or_else(|| bad("string pool runs past its data"))?;
        strings.push(decode_text(bytes, codepage).into());
        offset += len;
    }
    Ok((strings, long_refs))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stream_names() {
        // "_StringPool" as stored by msi.dll.
        let raw = [0x4840, 0x3f3f, 0x4577, 0x446c, 0x3e6a, 0x44b2, 0x482f];
        assert_eq!(display_name(&raw), "!_StringPool");
        assert_eq!(
            display_name(&[5, u16::from(b'S'), u16::from(b'i')]),
            "[5]Si"
        );
    }

    #[test]
    fn long_strings_and_refs() {
        let big = vec![b'x'; 70_000];
        let mut data = b"ab".to_vec();
        data.extend_from_slice(&big);
        data.extend_from_slice(b"\xe9t\xe9");
        // Code page 1252 with the long-reference flag; "ab", then a 70000-byte string
        // (null entry, then 0x1_1170 as low and high words), an empty id, then "été" in 1252.
        let words: [u16; 12] = [1252, 0x8000, 2, 1, 0, 1, 0x1170, 1, 0, 0, 3, 1];
        let pool: Vec<u8> = words.iter().flat_map(|w| w.to_le_bytes()).collect();
        let (s, long) = string_pool(&pool, &data).unwrap();
        assert!(long);
        assert_eq!(s.len(), 5);
        assert_eq!(&*s[1], "ab");
        assert_eq!(s[2].len(), 70_000);
        assert_eq!(&*s[3], "");
        assert_eq!(&*s[4], "été");
        assert!(string_pool(&pool, &data[..10]).is_err());
    }
}
