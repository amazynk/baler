use std::fmt;

mod archives;
mod disks;

/// Every format baler knows about, whether or not a backend is wired up yet.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Format {
    Tar,
    Zip,
    SevenZ,
    Rar,
    Gzip,
    Zstd,
    Xz,
    Bzip2,
    Lz4,
    Lzip,
    // Legacy and other single-stream compressors (lane A).
    /// Unix `compress` (`.Z`, LZW).
    Compress,
    /// Unix `pack` (`.z`), both the `1F 1E` Huffman and the older `1F 1F` tree streams.
    Pack,
    /// Freeze/Melt (`.F`), 2.x and 1.x.
    Freeze,
    /// Microsoft `COMPRESS.EXE` / `expand` SZDD (`FOO.EX_`).
    Szdd,
    /// Microsoft KWAJ (`COMPRESS.EXE -Z`).
    Kwaj,
    /// lzop (`.lzo`, LZO1X).
    Lzop,
    /// LZMA-alone (`.lzma`); has no magic, so it is recognised by name only.
    Lzma,
    /// Apple LZFSE/LZVN (`.lzfse`).
    Lzfse,
    /// Apple's block-compressed container (`pbzx`, `pbze` ...).
    Pbzx,
    /// Snappy framing format (`.sz`).
    Snappy,
    /// Brotli (`.br`); has no magic, so it is recognised by name only.
    Brotli,
    /// zlib (`.zz`, `.zlib`); too short a header to sniff, so recognised by name only.
    Zlib,
    // Legacy and other multi-entry archives (lane B); see `format/archives.rs`.
    /// LHA/LZH, plus `LArc` `.lzs` and `PMarc` `.pma`.
    Lha,
    Arj,
    /// SEA ARC and PKPAK/PAK.
    Arc,
    Zoo,
    Ace,
    /// Microsoft Cabinet.
    Cab,
    /// Apple Archive (`aa`, the entries inside a compressed `.aar`).
    AppleArchive,
    /// ALZip.
    Alz,
    /// EGG (ALZip's newer format).
    Egg,
    /// Microsoft Compiled HTML Help.
    Chm,
    /// Unix `ar` (GNU/BSD/AIX), including Debian packages.
    Ar,
    Cpio,
    /// RPM packages: a header in front of a compressed cpio payload.
    Rpm,
    Xar,
    /// Windows Imaging (`.wim`, `.esd`).
    Wim,
    /// `StuffIt` classic and `StuffIt` 5.
    StuffIt,
    PackIt,
    /// Amiga LZX archives.
    AmigaLzx,
    /// Amiga DMS disk images (decoded to a raw `.adf`).
    Dms,
    /// Blizzard MPQ.
    Mpq,
    /// Build engine (Duke Nukem 3D) GRP.
    Grp,
    /// Quake PAK.
    Pak,
    /// Doom WAD.
    Wad,
    /// Nullsoft installers (NSIS), usually inside a Windows executable.
    Nsis,
    /// Windows Installer packages, and other Compound File Binary (OLE) files as raw streams.
    Msi,
    /// ZPAQ journaling archives.
    Zpaq,
    // Disk images and file systems (read-only); see `format/disks.rs`.
    /// ISO 9660 (with Joliet, Rock Ridge and El Torito boot images).
    Iso,
    /// UDF (DVD, Blu-ray and Windows install images).
    Udf,
    /// Apple disk images (UDIF).
    Dmg,
    /// Microsoft Virtual PC / Hyper-V VHD.
    Vhd,
    Vhdx,
    /// VMware virtual disk.
    Vmdk,
    /// VirtualBox disk image.
    Vdi,
    /// QEMU copy-on-write disk (versions 2 and 3).
    Qcow2,
    SquashFs,
    /// A disk with an MBR partition table.
    Mbr,
    /// A disk with a GUID partition table.
    Gpt,
    /// A disk with an Apple partition map.
    Apm,
    /// FAT12, FAT16 and FAT32.
    Fat,
    ExFat,
    Ntfs,
    /// ext2, ext3 and ext4.
    Ext,
    /// HFS+ and HFSX.
    Hfs,
    /// Apple File System containers (every volume).
    Apfs,
}

/// Bytes of input needed for reliable sniffing (one tar header block).
pub const SNIFF_LEN: usize = 512;

/// How far the second look of [`Format::sniff_deep`] reads: far enough for the ext
/// superblock (magic at 1024 + 56) and the HFS+ volume header (at 1024).
pub const DEEP_SNIFF_LEN: usize = 4096;

impl Format {
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Tar => "tar",
            Self::Zip => "zip",
            Self::SevenZ => "7z",
            Self::Rar => "rar",
            Self::Gzip => "gzip",
            Self::Zstd => "zstd",
            Self::Xz => "xz",
            Self::Bzip2 => "bzip2",
            Self::Lz4 => "lz4",
            Self::Lzip => "lzip",
            Self::Compress => "compress",
            Self::Pack => "pack",
            Self::Freeze => "freeze",
            Self::Szdd => "szdd",
            Self::Kwaj => "kwaj",
            Self::Lzop => "lzop",
            Self::Lzma => "lzma",
            Self::Lzfse => "lzfse",
            Self::Pbzx => "pbzx",
            Self::Snappy => "snappy",
            Self::Brotli => "brotli",
            Self::Zlib => "zlib",
            Self::Lha => "lha",
            Self::Arj => "arj",
            Self::Arc => "arc",
            Self::Zoo => "zoo",
            Self::Ace => "ace",
            Self::Cab => "cab",
            Self::AppleArchive => "aar",
            Self::Alz => "alz",
            Self::Egg => "egg",
            Self::Chm => "chm",
            Self::Ar => "ar",
            Self::Cpio => "cpio",
            Self::Rpm => "rpm",
            Self::Xar => "xar",
            Self::Wim => "wim",
            Self::StuffIt => "stuffit",
            Self::PackIt => "packit",
            Self::AmigaLzx => "lzx",
            Self::Dms => "dms",
            Self::Mpq => "mpq",
            Self::Grp => "grp",
            Self::Pak => "pak",
            Self::Wad => "wad",
            Self::Nsis => "nsis",
            Self::Msi => "msi",
            Self::Zpaq => "zpaq",
            disk => match disks::name(disk) {
                Some(name) => name,
                None => "?",
            },
        }
    }

    /// Single-stream compressors, as opposed to multi-entry containers.
    #[must_use]
    pub const fn is_compression(self) -> bool {
        matches!(
            self,
            Self::Gzip | Self::Zstd | Self::Xz | Self::Bzip2 | Self::Lz4 | Self::Lzip
        ) || self.is_legacy_compression()
    }

    const fn is_legacy_compression(self) -> bool {
        matches!(
            self,
            Self::Compress
                | Self::Pack
                | Self::Freeze
                | Self::Szdd
                | Self::Kwaj
                | Self::Lzop
                | Self::Lzma
                | Self::Lzfse
                | Self::Pbzx
                | Self::Snappy
                | Self::Brotli
                | Self::Zlib
        )
    }

    /// Formats without a usable magic number: only recognised when the file name says so
    /// and the first bytes are a plausible header (see [`Format::sniff_named`]).
    #[must_use]
    pub const fn is_name_gated(self) -> bool {
        matches!(self, Self::Lzma | Self::Brotli | Self::Zlib | Self::Zpaq)
            || disks::name_gated(self)
    }

    /// Disk images and file systems (ISO, DMG, VHD, partition tables, FAT, NTFS, ...).
    #[must_use]
    pub const fn is_disk_image(self) -> bool {
        disks::is_disk(self)
    }

    /// Like [`Format::sniff`], but also accepts a name-gated format (LZMA-alone, Brotli,
    /// zlib) when `name`'s outermost extension calls for it and `head` looks plausible.
    #[must_use]
    pub fn sniff_named(head: &[u8], name: &str) -> Option<Self> {
        Self::sniff(head).or_else(|| {
            Self::from_file_name(name)
                .last()
                .copied()
                .filter(|f| f.plausible_header(head))
        })
    }

    /// Whether `head` could start a stream of this name-gated format.
    #[must_use]
    pub fn plausible_header(self, head: &[u8]) -> bool {
        match self {
            Self::Lzma => plausible_lzma_alone(head),
            Self::Brotli => plausible_brotli(head),
            Self::Zlib => plausible_zlib(head),
            // An encrypted ZPAQ (`zpaq -key`) is a random 32-byte salt (never starting with
            // `z` or `7`) and ciphertext; a plain one has a magic number.
            Self::Zpaq => head.len() >= 36 && head[0] != b'z' && head[0] != b'7',
            // Their signatures lie beyond the head; the engine checks the whole image.
            f => disks::name_gated(f),
        }
    }

    /// Identifies a format from its leading bytes.
    #[must_use]
    pub fn sniff(head: &[u8]) -> Option<Self> {
        let starts = |magic: &[u8]| head.starts_with(magic);
        if starts(&[0x1f, 0x8b]) {
            Some(Self::Gzip)
        } else if starts(&[0x28, 0xb5, 0x2f, 0xfd]) || is_zstd_skippable(head) {
            Some(Self::Zstd)
        } else if starts(&[0xfd, b'7', b'z', b'X', b'Z', 0]) {
            Some(Self::Xz)
        } else if starts(b"BZh") && head.get(3).is_some_and(|b| (b'1'..=b'9').contains(b)) {
            Some(Self::Bzip2)
        } else if starts(&[0x04, 0x22, 0x4d, 0x18]) {
            Some(Self::Lz4)
        } else if starts(b"LZIP") {
            Some(Self::Lzip)
        } else if starts(b"PK\x03\x04") || starts(b"PK\x05\x06") || starts(b"PK\x07\x08") {
            Some(Self::Zip)
        } else if starts(&[b'7', b'z', 0xbc, 0xaf, 0x27, 0x1c]) {
            Some(Self::SevenZ)
        } else if starts(b"Rar!\x1a\x07") || starts(b"RE~^") {
            Some(Self::Rar)
        } else if let Some(legacy) = sniff_legacy(head) {
            Some(legacy)
        } else if let Some(archive) = archives::sniff(head) {
            Some(archive)
        } else if is_tar(head) {
            Some(Self::Tar)
        } else {
            disks::sniff(head)
        }
    }

    /// Whether `head`, the first [`SNIFF_LEN`] bytes of a stream in which [`Format::sniff`]
    /// found nothing, could be the boot area of an unpartitioned file system whose
    /// signature lies further in (ext2/3/4, HFS+): all zeros, or an HFS boot block. Only
    /// then is a second look up to [`DEEP_SNIFF_LEN`] bytes with [`Format::sniff_deep`]
    /// worth taking; ordinary files fail this on their first non-zero byte.
    #[must_use]
    pub fn wants_deep_sniff(head: &[u8]) -> bool {
        disks::blank_boot_area(head)
    }

    /// The second look: ext and HFS+ by their superblocks in up to [`DEEP_SNIFF_LEN`] bytes
    /// of `head`. Only those; call [`Format::sniff`] first.
    #[must_use]
    pub fn sniff_deep(head: &[u8]) -> Option<Self> {
        disks::sniff_superblock(head)
    }

    /// Infers the layer stack from a file name, innermost first: `x.tar.gz` -> `[Tar, Gzip]`.
    #[must_use]
    pub fn from_file_name(name: &str) -> Vec<Self> {
        let mut outer_first = Vec::new();
        walk_extensions(name, |found| outer_first.push(found));
        outer_first.into_iter().rev().flatten().copied().collect()
    }

    /// Zip-based document formats that should stay intact even when recursing into archives.
    #[must_use]
    pub fn is_document(name: &str) -> bool {
        const DOCUMENTS: [&str; 20] = [
            "docx", "xlsx", "pptx", "odt", "ods", "odp", "odg", "epub", "jar", "war", "ear", "apk",
            "aab", "ipa", "xpi", "vsix", "doc", "xls", "ppt", "msg",
        ];
        name.rsplit_once('.')
            .is_some_and(|(_, ext)| DOCUMENTS.iter().any(|d| d.eq_ignore_ascii_case(ext)))
    }

    /// Strips every recognised archive extension: `x.tar.gz` -> `x`.
    #[must_use]
    pub fn strip_extensions(name: &str) -> &str {
        let stem = walk_extensions(name, |_| ());
        if stem.is_empty() { name } else { stem }
    }
}

/// Peels recognised extensions off `name` (outermost first), stopping after a container.
/// Returns the remaining stem.
fn walk_extensions(name: &str, mut on_layer: impl FnMut(&'static [Format])) -> &str {
    let mut rest = name;
    while let Some((stem, ext)) = rest.rsplit_once('.') {
        let found = extension_layers(ext);
        if found.is_empty() {
            break;
        }
        on_layer(found);
        rest = stem;
        if !found[found.len() - 1].is_compression() {
            break;
        }
    }
    rest
}

fn extension_layers(ext: &str) -> &'static [Format] {
    use Format::{Bzip2, Gzip, Lz4, Lzip, Rar, SevenZ, Tar, Xz, Zip, Zstd};
    if let Some(found) = legacy_extension_layers(ext) {
        return found;
    }
    if let Some(found) = archives::extension_layers(ext) {
        return found;
    }
    if let Some(found) = disks::extension_layers(ext) {
        return found;
    }
    match ext.to_ascii_lowercase().as_str() {
        "tar" => &[Tar],
        "tgz" | "taz" => &[Tar, Gzip],
        "tzst" | "tzstd" => &[Tar, Zstd],
        "txz" => &[Tar, Xz],
        "tbz" | "tbz2" => &[Tar, Bzip2],
        "gz" => &[Gzip],
        "zst" | "zstd" => &[Zstd],
        "xz" => &[Xz],
        "bz2" => &[Bzip2],
        "lz4" => &[Lz4],
        "tlz4" => &[Tar, Lz4],
        "lz" => &[Lzip],
        "zip" | "jar" | "apk" | "epub" | "docx" | "xlsx" | "pptx" | "odt" => &[Zip],
        "7z" => &[SevenZ],
        "rar" => &[Rar],
        _ => &[],
    }
}

impl fmt::Display for Format {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.name())
    }
}

/// Extensions of the legacy compressors. Some are case-sensitive by tradition: `.Z` is
/// `compress` while `.z` is `pack`, and `.taZ` is `tar.Z` while `.taz` stays gzip (as in
/// GNU tar).
fn legacy_extension_layers(ext: &str) -> Option<&'static [Format]> {
    use Format::{
        AppleArchive, Brotli, Compress, Freeze, Lzfse, Lzma, Lzop, Pack, Pbzx, Snappy, Szdd, Tar,
        Zlib,
    };
    let found: &'static [Format] = match ext {
        "Z" => &[Compress],
        "z" => &[Pack],
        "taZ" => &[Tar, Compress],
        "F" => &[Freeze],
        // `COMPRESS.EXE` replaces the last character of the extension with `_`.
        _ if ext.len() <= 3 && ext.ends_with('_') && ext.is_ascii() => &[Szdd],
        _ => match ext.to_ascii_lowercase().as_str() {
            "lzo" => &[Lzop],
            "tzo" => &[Tar, Lzop],
            "lzma" => &[Lzma],
            "tlz" => &[Tar, Lzma],
            "lzfse" => &[Lzfse],
            "pbzx" => &[Pbzx],
            // Usually compressed; Android's `.aar` (a zip) is told apart by its content.
            "aar" => &[AppleArchive, Pbzx],
            "yaa" => &[AppleArchive],
            "sz" => &[Snappy],
            "br" => &[Brotli],
            "zz" | "zlib" => &[Zlib],
            _ => return None,
        },
    };
    Some(found)
}

/// The legacy compressors that have a magic number.
fn sniff_legacy(head: &[u8]) -> Option<Format> {
    let starts = |magic: &[u8]| head.starts_with(magic);
    let at = |i: usize| head.get(i).copied();
    if starts(&[0x1f, 0x9d]) {
        // Third byte: block-mode flag, two reserved bits, max code width 9..=16.
        at(2)
            .is_none_or(|b| b & 0x60 == 0 && (9..=16).contains(&(b & 0x1f)))
            .then_some(Format::Compress)
    } else if starts(&[0x1f, 0x1e]) {
        // Longest code length, 1..=24, follows the 32-bit size.
        at(6)
            .is_none_or(|b| (1..=24).contains(&b))
            .then_some(Format::Pack)
    } else if starts(&[0x1f, 0x1f]) {
        // Even tree-entry count after the PDP-11-order size.
        at(6).is_none_or(|b| b % 2 == 0).then_some(Format::Pack)
    } else if starts(&[0x1f, 0x9f]) {
        at(4)
            .is_none_or(|b| b & 0xc0 == 0)
            .then_some(Format::Freeze)
    } else if starts(&[0x1f, 0x9e]) && at(2) != Some(8) {
        // gzip 0.5 used the same magic followed by its method byte 8.
        Some(Format::Freeze)
    } else if starts(b"SZDD\x88\xf0\x27\x33") {
        Some(Format::Szdd)
    } else if starts(b"KWAJ\x88\xf0\x27\xd1") {
        Some(Format::Kwaj)
    } else if starts(b"\x89LZO\0\r\n\x1a\n") {
        Some(Format::Lzop)
    } else if starts(b"bvx") && matches!(at(3), Some(b'1' | b'2' | b'n' | b'-' | b'$')) {
        Some(Format::Lzfse)
    } else if starts(b"pbz")
        && matches!(at(3), Some(b'e' | b'x' | b'z' | b'4' | b'b' | b'm'))
        && head
            .get(4..12)
            .is_none_or(|b| (1..=1 << 32).contains(&u64::from_be_bytes(b.try_into().expect("8"))))
    {
        Some(Format::Pbzx)
    } else if starts(b"\xff\x06\x00\x00sNaPpY") {
        Some(Format::Snappy)
    } else {
        None
    }
}

/// LZMA-alone: properties byte, 32-bit dictionary size, 64-bit size or "unknown". Uses
/// the same heuristics as xz-utils' `lzma_alone` detection.
fn plausible_lzma_alone(head: &[u8]) -> bool {
    if head.len() < 13 || head[0] > (4 * 5 + 4) * 9 + 8 {
        return false;
    }
    let dict = u32::from_le_bytes(head[1..5].try_into().expect("4 bytes"));
    let size = u64::from_le_bytes(head[5..13].try_into().expect("8 bytes"));
    // A power of two, or 2^n + 2^(n-1), or (from some encoders) all ones.
    let dict_ok = dict == u32::MAX || {
        let low = dict & dict.wrapping_sub(1);
        low == 0 || (low & low.wrapping_sub(1) == 0 && (dict >> 1) & dict != 0)
    };
    dict_ok && (size == u64::MAX || size < 1 << 38)
}

/// Brotli: only the window-size code can be checked (RFC 7932 section 9.1).
fn plausible_brotli(head: &[u8]) -> bool {
    let Some(&first) = head.first() else {
        return false;
    };
    if first & 1 == 0 || first & 0x0f != 0x01 {
        return true;
    }
    // 7-bit codes: 0b001_0001 is the one reserved value.
    first & 0x7f != 0b001_0001
}

/// zlib: method 8, window at most 32 KiB, header check, no preset dictionary.
fn plausible_zlib(head: &[u8]) -> bool {
    let [cmf, flg, ..] = *head else {
        return false;
    };
    cmf & 0x0f == 8
        && cmf >> 4 <= 7
        && ((u16::from(cmf) << 8) | u16::from(flg)) % 31 == 0
        && flg & 0x20 == 0
}

fn is_zstd_skippable(head: &[u8]) -> bool {
    head.len() >= 4 && head[0] & 0xf0 == 0x50 && head[1..4] == [0x2a, 0x4d, 0x18]
}

/// Accepts ustar/GNU magic or, for v7 archives, a valid header checksum.
fn is_tar(head: &[u8]) -> bool {
    if head.len() < SNIFF_LEN {
        return false;
    }
    if &head[257..262] == b"ustar" {
        return true;
    }
    let Some(stored) = parse_octal(&head[148..156]) else {
        return false;
    };
    let sum: u64 = head[..512]
        .iter()
        .enumerate()
        .map(|(i, &b)| {
            if (148..156).contains(&i) {
                u64::from(b' ')
            } else {
                u64::from(b)
            }
        })
        .sum();
    // An all-zero block "checksums" to 256 and is not a tar header.
    sum == stored && head[0] != 0
}

fn parse_octal(field: &[u8]) -> Option<u64> {
    let text = std::str::from_utf8(field).ok()?;
    let text = text.trim_matches(|c: char| c == ' ' || c == '\0');
    u64::from_str_radix(text, 8).ok()
}

#[cfg(test)]
mod tests {
    use super::{Format::*, *};

    #[test]
    fn names() {
        assert_eq!(Format::from_file_name("a.tar.gz"), [Tar, Gzip]);
        assert_eq!(Format::from_file_name("a.TGZ"), [Tar, Gzip]);
        assert_eq!(Format::from_file_name("a.tlz4"), [Tar, Lz4]);
        assert_eq!(Format::from_file_name("a.tar.bz2"), [Tar, Bzip2]);
        assert_eq!(Format::from_file_name("a.txt.gz.zst"), [Gzip, Zstd]);
        assert_eq!(Format::from_file_name("a.zip"), [Zip]);
        assert_eq!(Format::from_file_name("zip.tar"), [Tar]);
        assert_eq!(Format::from_file_name("a.txt"), Vec::<Format>::new());
    }

    #[test]
    fn strip() {
        assert_eq!(Format::strip_extensions("a.tar.gz"), "a");
        assert_eq!(Format::strip_extensions("a.b.tgz"), "a.b");
        assert_eq!(Format::strip_extensions("notes.txt.zst"), "notes.txt");
        assert_eq!(Format::strip_extensions("plain"), "plain");
        assert_eq!(Format::strip_extensions(".gz"), ".gz");
    }

    #[test]
    fn sniffing() {
        assert_eq!(Format::sniff(&[0x1f, 0x8b, 8]), Some(Gzip));
        assert_eq!(Format::sniff(b"PK\x03\x04...."), Some(Zip));
        assert_eq!(Format::sniff(&[0x5e, 0x2a, 0x4d, 0x18]), Some(Zstd));
        assert_eq!(Format::sniff(b"Rar!\x1a\x07\x01\x00"), Some(Rar));
        assert_eq!(Format::sniff(b"RE~^\x1a\x00"), Some(Rar));
        assert_eq!(Format::sniff(&[0u8; 512]), None);
        let mut tar = [0u8; 512];
        tar[..5].copy_from_slice(b"hello");
        tar[257..263].copy_from_slice(b"ustar\0");
        assert_eq!(Format::sniff(&tar), Some(Tar));
    }

    #[test]
    fn legacy_compressors() {
        assert_eq!(Format::sniff(b"\x1f\x9d\x90"), Some(Compress));
        assert_eq!(Format::sniff(b"\x1f\x9d\xf0"), None, "reserved bits");
        assert_eq!(Format::sniff(b"\x1f\x1e\0\0\0\x03\x02"), Some(Pack));
        assert_eq!(Format::sniff(b"\x1f\x1f\0\0\x03\0\x06\0"), Some(Pack));
        assert_eq!(Format::sniff(b"\x1f\x9f\x4a\x05\x1c"), Some(Freeze));
        assert_eq!(Format::sniff(b"\x1f\x9e\xcb"), Some(Freeze));
        assert_eq!(Format::sniff(b"\x1f\x9e\x08"), None, "gzip 0.5");
        assert_eq!(Format::sniff(b"SZDD\x88\xf0\x27\x33A"), Some(Szdd));
        assert_eq!(Format::sniff(b"KWAJ\x88\xf0\x27\xd1"), Some(Kwaj));
        assert_eq!(Format::sniff(b"\x89LZO\0\r\n\x1a\n\x10"), Some(Lzop));
        assert_eq!(Format::sniff(b"bvx2...."), Some(Lzfse));
        assert_eq!(Format::sniff(b"bvx$"), Some(Lzfse));
        assert_eq!(Format::sniff(b"pbze\0\0\0\0\0\x40\0\0"), Some(Format::Pbzx));
        assert_eq!(Format::sniff(b"pbzq\0\0\0\0\0\x40\0\0"), None);
        assert_eq!(Format::sniff(b"AA01\x30\0TYP1"), Some(Format::AppleArchive));
        assert_eq!(Format::sniff(b"\xff\x06\0\0sNaPpY"), Some(Snappy));
        // No magic: only with a matching name.
        let lzma = [
            0x5d, 0, 0, 0x80, 0, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        ];
        assert_eq!(Format::sniff(&lzma), None);
        assert_eq!(Format::sniff_named(&lzma, "a.lzma"), Some(Lzma));
        assert_eq!(Format::sniff_named(&lzma, "a.txt"), None);
        assert_eq!(Format::sniff_named(b"x\x9c", "a.zz"), Some(Zlib));
        assert_eq!(Format::sniff_named(&[0x0b], "a.br"), Some(Brotli));
        assert_eq!(
            Format::sniff_named(&[0x11], "a.br"),
            None,
            "reserved window"
        );
    }

    #[test]
    fn legacy_names() {
        assert_eq!(Format::from_file_name("a.tar.Z"), [Tar, Compress]);
        assert_eq!(Format::from_file_name("a.taZ"), [Tar, Compress]);
        assert_eq!(Format::from_file_name("a.taz"), [Tar, Gzip]);
        assert_eq!(Format::from_file_name("a.z"), [Pack]);
        assert_eq!(Format::from_file_name("a.F"), [Freeze]);
        assert_eq!(Format::from_file_name("SETUP.EX_"), [Szdd]);
        assert_eq!(Format::from_file_name("a.tar.lzo"), [Tar, Lzop]);
        assert_eq!(Format::from_file_name("a.tlz"), [Tar, Lzma]);
        assert_eq!(Format::from_file_name("a.lzma"), [Lzma]);
        assert_eq!(Format::from_file_name("a.lzfse"), [Lzfse]);
        assert_eq!(Format::from_file_name("a.tar.sz"), [Tar, Snappy]);
        assert_eq!(Format::from_file_name("a.html.br"), [Brotli]);
        assert_eq!(Format::from_file_name("a.zz"), [Zlib]);
        assert_eq!(Format::strip_extensions("a.tar.Z"), "a");
        assert_eq!(Format::strip_extensions("SETUP.EX_"), "SETUP");
    }
}
