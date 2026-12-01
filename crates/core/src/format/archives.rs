//! Recognition of legacy and other multi-entry archive formats (LHA, ARJ, ARC, ZOO, ACE,
//! CAB, CHM, ALZ, EGG, Apple Archive, ar, cpio, RPM, xar, WIM, `StuffIt`, `PackIt`, Amiga LZX/DMS, game containers).
//!
//! Several of these have weak or no magic numbers, and every file inside an archive is
//! sniffed when recursing, so the weak ones validate a whole header before saying yes.

use super::Format;

pub(super) fn sniff(head: &[u8]) -> Option<Format> {
    let at = |off: usize, magic: &[u8]| head.get(off..off + magic.len()) == Some(magic);
    Some(if at(0, b"MSCF\0\0\0\0") {
        Format::Cab
    } else if at(0, b"ALZ\x01") && head.len() >= 8 {
        Format::Alz
    } else if at(0, b"EGGA") && head.len() >= 14 {
        Format::Egg
    } else if (at(0, b"AA01") || at(0, b"YAA1"))
        && head
            .get(4..6)
            .is_some_and(|s| u16::from_le_bytes([s[0], s[1]]) >= 6)
    {
        Format::AppleArchive
    } else if at(0, b"ITSF") && matches!(head.get(4..8), Some([2 | 3, 0, 0, 0])) {
        Format::Chm
    } else if at(0, b"!<arch>\n") || at(0, b"<bigaf>\n") || at(0, b"<aiaff>\n") {
        Format::Ar
    } else if at(0, &[0xed, 0xab, 0xee, 0xdb]) {
        Format::Rpm
    } else if at(0, b"xar!") && head.len() >= 8 && u16::from_be_bytes([head[4], head[5]]) >= 28 {
        Format::Xar
    } else if at(0, b"MSWIM\0\0\0") {
        Format::Wim
    } else if at(7, b"**ACE**") {
        Format::Ace
    } else if at(20, &[0xdc, 0xa7, 0xc4, 0xfd]) {
        Format::Zoo
    } else if (at(0, b"SIT!") || at(0, b"ST")) && at(10, b"rLau") || at(0, b"StuffIt (c)1997-") {
        Format::StuffIt
    } else if at(0, b"PMag") || (at(0, b"PMa") && head.get(3).is_some_and(u8::is_ascii_digit)) {
        Format::PackIt
    } else if at(0, b"DMS!") {
        Format::Dms
    } else if at(0, b"LZX") && head.len() >= 10 && head[3] == 0 {
        Format::AmigaLzx
    } else if at(0, b"MPQ\x1a") || at(0, b"MPQ\x1b") {
        Format::Mpq
    } else if at(0, &[0xd0, 0xcf, 0x11, 0xe0, 0xa1, 0xb1, 0x1a, 0xe1]) {
        Format::Msi
    } else if at(4, &[0xef, 0xbe, 0xad, 0xde]) && at(8, b"NullsoftInst") {
        Format::Nsis
    } else if at(0, b"7kSt") || (at(0, b"zPQ") && head.get(3).is_some_and(|l| (1..=2).contains(l)))
    {
        Format::Zpaq
    } else if at(0, b"KenSilverman") {
        Format::Grp
    } else if is_cpio(head) {
        Format::Cpio
    } else if is_lha(head) {
        Format::Lha
    } else if is_arj(head) {
        Format::Arj
    } else if is_pak(head) {
        Format::Pak
    } else if is_wad(head) {
        Format::Wad
    } else if is_arc(head) {
        Format::Arc
    } else {
        return None;
    })
}

pub(super) fn extension_layers(ext: &str) -> Option<&'static [Format]> {
    use Format::{
        Ace, Alz, AmigaLzx, Ar, Arc, Arj, Cab, Chm, Cpio, Dms, Egg, Grp, Gzip, Lha, Mpq, Msi,
        PackIt, Pak, Rpm, StuffIt, Wad, Wim, Xar, Zoo, Zpaq,
    };
    Some(match ext.to_ascii_lowercase().as_str() {
        "lzh" | "lha" | "lzs" | "pma" => &[Lha],
        "arj" => &[Arj],
        "arc" | "ark" => &[Arc],
        "zoo" => &[Zoo],
        "ace" => &[Ace],
        "cab" => &[Cab],
        "alz" => &[Alz],
        "egg" => &[Egg],
        "chm" | "chi" => &[Chm],
        "a" | "ar" | "deb" | "udeb" | "ipk" => &[Ar],
        "cpio" => &[Cpio],
        "cpgz" => &[Cpio, Gzip],
        "rpm" => &[Rpm],
        "xar" => &[Xar],
        "wim" | "swm" | "esd" => &[Wim],
        "sit" | "sea" => &[StuffIt],
        "pit" => &[PackIt],
        "lzx" => &[AmigaLzx],
        "dms" => &[Dms],
        "mpq" => &[Mpq],
        "msi" | "msp" | "msm" => &[Msi],
        "zpaq" => &[Zpaq],
        "grp" => &[Grp],
        "pak" => &[Pak],
        "wad" => &[Wad],
        _ => return None,
    })
}

fn le16(b: &[u8], at: usize) -> Option<u16> {
    Some(u16::from_le_bytes(b.get(at..at + 2)?.try_into().ok()?))
}

fn le32(b: &[u8], at: usize) -> Option<u32> {
    Some(u32::from_le_bytes(b.get(at..at + 4)?.try_into().ok()?))
}

fn is_lha(head: &[u8]) -> bool {
    if head.len() < 24 || head[2] != b'-' || head[6] != b'-' {
        return false;
    }
    let method = &head[3..6];
    let known = matches!(
        method,
        b"lh0"
            | b"lh1"
            | b"lh2"
            | b"lh3"
            | b"lh4"
            | b"lh5"
            | b"lh6"
            | b"lh7"
            | b"lhx"
            | b"lhd"
            | b"lzs"
            | b"lz4"
            | b"lz5"
            | b"pm0"
            | b"pm1"
            | b"pm2"
    );
    known
        && match head[20] {
            0 | 1 => {
                let hs = usize::from(head[0]);
                hs >= 22
                    && (2 + hs > head.len()
                        || head[2..2 + hs].iter().fold(0u8, |s, &b| s.wrapping_add(b)) == head[1])
            }
            2 => le16(head, 0).is_some_and(|n| n >= 26),
            3 => head[0..2] == [4, 0],
            _ => false,
        }
}

/// ARJ main header: `60 EA`, a sane basic-header size, and header type 2.
fn is_arj(head: &[u8]) -> bool {
    head.len() >= 35
        && head[0..2] == [0x60, 0xea]
        && le16(head, 2).is_some_and(|n| (30..=2600).contains(&n))
        && head[4] >= 30
        && head[10] == 2
}

/// ARC/PAK: `1A`, a method byte, then a NUL-terminated printable name and sane sizes.
fn is_arc(head: &[u8]) -> bool {
    if head.len() < 29 || head[0] != 0x1a || !matches!(head[1], 1..=11 | 20..=22 | 30) {
        return false;
    }
    let name = &head[2..15];
    let Some(len) = name.iter().position(|&b| b == 0) else {
        return false;
    };
    len > 0
        && name[..len].iter().all(|&b| b.is_ascii_graphic())
        && le32(head, 15).is_some_and(|packed| packed < 1 << 31)
        && (head[1] == 1 || le32(head, 25).is_some_and(|size| size < 1 << 31))
}

/// cpio: ASCII `newc`/`crc`/`odc` magic, or a binary header with a sane name.
fn is_cpio(head: &[u8]) -> bool {
    if head.starts_with(b"070701") || head.starts_with(b"070702") {
        return head.len() >= 110 && head[6..110].iter().all(u8::is_ascii_hexdigit);
    }
    if head.starts_with(b"070707") {
        return head.len() >= 76 && head[6..76].iter().all(|b| (b'0'..=b'7').contains(b));
    }
    let word = |at: usize, big: bool| {
        head.get(at..at + 2).map(|b| {
            if big {
                u16::from_be_bytes([b[0], b[1]])
            } else {
                u16::from_le_bytes([b[0], b[1]])
            }
        })
    };
    for big in [false, true] {
        if word(0, big) != Some(0o070_707) {
            continue;
        }
        let Some(namesize) = word(20, big).map(usize::from) else {
            return false;
        };
        if !(2..=1024).contains(&namesize) {
            return false;
        }
        let Some(name) = head.get(26..26 + namesize) else {
            return false;
        };
        return name[namesize - 1] == 0
            && name[..namesize - 1]
                .iter()
                .all(|&b| b != 0 && !b.is_ascii_control());
    }
    false
}

/// Quake PAK: `PACK`, then a directory whose length is a whole number of 64-byte entries.
fn is_pak(head: &[u8]) -> bool {
    head.starts_with(b"PACK")
        && le32(head, 4).is_some_and(|off| off >= 12)
        && le32(head, 8).is_some_and(|len| len % 64 == 0 && len > 0)
}

/// Doom WAD: `IWAD`/`PWAD`, a lump count and a directory offset past the header.
fn is_wad(head: &[u8]) -> bool {
    (head.starts_with(b"IWAD") || head.starts_with(b"PWAD"))
        && le32(head, 4).is_some_and(|n| n < 1 << 20)
        && le32(head, 8).is_some_and(|off| off >= 12)
}

#[cfg(test)]
mod tests {
    use super::{super::Format, sniff};

    #[test]
    fn magic_numbers() {
        let mut lha = vec![0u8; 64];
        lha[0] = 22;
        lha[2..7].copy_from_slice(b"-lh5-");
        lha[1] = lha[2..24].iter().fold(0u8, |s, &b| s.wrapping_add(b));
        assert_eq!(sniff(&lha), Some(Format::Lha));
        assert_eq!(sniff(b"MSCF\0\0\0\0rest"), Some(Format::Cab));
        assert_eq!(sniff(b"ALZ\x01\x0a\0\0\0"), Some(Format::Alz));
        assert_eq!(
            sniff(b"EGGA\0\x01\x01\x02\x03\x04\0\0\0\0"),
            Some(Format::Egg)
        );
        assert_eq!(sniff(b"ITSF\x03\0\0\0\x60\0\0\0"), Some(Format::Chm));
        assert_eq!(sniff(b"ITSF\x07\0\0\0"), None);
        assert_eq!(sniff(b"!<arch>\ndebian-binary"), Some(Format::Ar));
        assert_eq!(sniff(b"MSWIM\0\0\0rest"), Some(Format::Wim));
        assert_eq!(sniff(b"PWAD\x02\0\0\0\x20\0\0\0"), Some(Format::Wad));
        let mut cpio = b"070701".to_vec();
        cpio.extend(std::iter::repeat_n(b'0', 104));
        assert_eq!(sniff(&cpio), Some(Format::Cpio));
    }

    #[test]
    fn weak_magic_needs_a_plausible_header() {
        // ARC is a single 0x1A byte: random data must not pass.
        let mut arc = vec![0x1a, 0x08];
        arc.extend_from_slice(b"HELLO.TXT\0\0\0\0");
        arc.extend_from_slice(&[0x10, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x20, 0, 0, 0]);
        assert_eq!(sniff(&arc), Some(Format::Arc));
        assert_eq!(
            sniff(&[
                0x1a, 0x08, 0xff, 0xfe, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
                0, 0, 0, 0, 0
            ]),
            None
        );
        assert_eq!(sniff(b"PACK this is just text that starts with PACK"), None);
        assert_eq!(sniff(&[0xc7, 0x71, 1, 2, 3]), None);
    }
}
