//! Entry names and comments stored without the UTF-8 flag: one charset per archive,
//! detected from all such names (after Info-ZIP Unicode Path fields with a matching CRC
//! have replaced theirs), or forced by the caller.

use std::borrow::Cow;

use baler_core::text::{self, Charset, Origin};

/// General-purpose flag bit 11: name and comment are UTF-8.
pub(crate) const UTF8_FLAG: u16 = 1 << 11;

/// Host systems whose zips use OEM code pages: MS-DOS/FAT, OS/2 HPFS, NTFS, VFAT.
fn origin(made_by: u16) -> Origin {
    match made_by >> 8 {
        0 | 6 | 11 | 14 => Origin::Dos,
        _ => Origin::Other,
    }
}

/// One stored name, as [`choose`] needs it.
pub(crate) struct Stored<'a> {
    pub name: &'a [u8],
    pub flags: u16,
    pub made_by: u16,
}

/// The charset for names without the UTF-8 flag: `force` if given, else detected. `None`
/// when no such name needs one.
pub(crate) fn choose<'a>(
    names: impl IntoIterator<Item = Stored<'a>>,
    force: Option<Charset>,
) -> Option<Charset> {
    let mut legacy = Vec::new();
    let mut dos = 0i64;
    for stored in names {
        if stored.flags & UTF8_FLAG == 0 && !stored.name.is_ascii() {
            dos += if origin(stored.made_by) == Origin::Dos {
                1
            } else {
                -1
            };
            legacy.push(stored.name);
        }
    }
    if legacy.is_empty() {
        return None;
    }
    force.or_else(|| {
        let origin = if dos >= 0 { Origin::Dos } else { Origin::Other };
        text::detect(legacy, origin)
    })
}

/// Decodes a name or comment: UTF-8 when flagged, else with the archive's charset.
pub(crate) fn decode(raw: &[u8], flags: u16, charset: Option<Charset>) -> Cow<'_, str> {
    if flags & UTF8_FLAG != 0 {
        return String::from_utf8_lossy(raw);
    }
    match charset {
        Some(charset) => charset.decode(raw),
        None => match std::str::from_utf8(raw) {
            Ok(s) => Cow::Borrowed(s),
            Err(_) => Charset::CP437.decode(raw),
        },
    }
}
