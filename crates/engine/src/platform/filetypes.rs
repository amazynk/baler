//! Desktop file-type registration data: every archive type baler reads, with its MIME
//! type, file extensions and macOS UTI, derived from (and checked against) [`supported`].
//!
//! The packaging files (freedesktop shared-mime-info XML, the `.desktop` `MimeType=` line,
//! the macOS `Info.plist` document types, the Windows installer's associations) are
//! generated from this table by `cargo run -p baler-engine --example packaging`, and a test
//! fails when a committed file is out of date.
//!
//! [`supported`]: crate::supported

use std::fmt::Write as _;

use baler_core::Format;

/// One registrable file type.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FileType {
    /// Layers innermost first, as [`Format::from_file_name`] returns them.
    pub layers: &'static [Format],
    /// Canonical MIME type (the shared-mime-info name where one exists).
    pub mime: &'static str,
    /// Other MIME names the same files are known by.
    pub aliases: &'static [&'static str],
    /// Extensions without the dot, the preferred one first.
    pub extensions: &'static [&'static str],
    /// Human-readable name, e.g. `Zip archive`.
    pub description: &'static str,
    /// macOS Uniform Type Identifier: the system's where one exists, else `com.amazynk.baler.*`
    /// (declared by our `Info.plist`).
    pub uti: &'static str,
    /// Whether shared-mime-info (freedesktop) already defines `mime`; the others are
    /// declared in our own MIME package.
    pub freedesktop: bool,
    /// Whether macOS already declares `uti`; the others are imported in `Info.plist`.
    pub system_uti: bool,
    /// Writable: offered as a "Compress to" target.
    pub writable: bool,
}

macro_rules! ft {
    ($layers:expr, $mime:literal, [$($alias:literal),*], [$($ext:literal),+], $desc:literal,
     $uti:literal, fd = $fd:literal, sys = $sys:literal, w = $w:literal) => {
        FileType {
            layers: $layers,
            mime: $mime,
            aliases: &[$($alias),*],
            extensions: &[$($ext),+],
            description: $desc,
            uti: $uti,
            freedesktop: $fd,
            system_uti: $sys,
            writable: $w,
        }
    };
}

use Format::{
    Ace, Alz, AmigaLzx, AppleArchive, Ar, Arc, Arj, Brotli, Bzip2, Cab, Chm, Compress, Cpio, Dms,
    Egg, Freeze, Grp, Gzip, Lha, Lz4, Lzfse, Lzip, Lzma, Lzop, Mpq, Msi, Pack, PackIt, Pak, Pbzx,
    Rar, Rpm, SevenZ, Snappy, StuffIt, Szdd, Tar, Wad, Wim, Xar, Xz, Zip, Zlib, Zoo, Zpaq, Zstd,
};
// Disk images and file systems.
use Format::{
    Apfs, Apm, Dmg, ExFat, Ext, Fat, Gpt, Hfs, Iso, Mbr, Ntfs, Qcow2, SquashFs, Udf, Vdi, Vhd,
    Vhdx, Vmdk,
};

/// Every archive type baler registers with the desktop.
pub const FILE_TYPES: &[FileType] = &[
    ft!(
        &[Zip],
        "application/zip",
        ["application/x-zip-compressed", "application/x-zip"],
        ["zip"],
        "Zip archive",
        "public.zip-archive",
        fd = true,
        sys = true,
        w = true
    ),
    ft!(
        &[SevenZ],
        "application/x-7z-compressed",
        [],
        ["7z"],
        "7-Zip archive",
        "org.7-zip.7-zip-archive",
        fd = true,
        sys = false,
        w = true
    ),
    ft!(
        &[Rar],
        "application/vnd.rar",
        ["application/x-rar", "application/x-rar-compressed"],
        ["rar"],
        "RAR archive",
        "com.rarlab.rar-archive",
        fd = true,
        sys = false,
        w = false
    ),
    ft!(
        &[Tar],
        "application/x-tar",
        ["application/x-gtar"],
        ["tar"],
        "Tar archive",
        "public.tar-archive",
        fd = true,
        sys = true,
        w = true
    ),
    ft!(
        &[Tar, Gzip],
        "application/x-compressed-tar",
        [],
        ["tar.gz", "tgz", "taz"],
        "Tar archive (gzip)",
        "org.gnu.gnu-zip-tar-archive",
        fd = true,
        sys = true,
        w = true
    ),
    ft!(
        &[Tar, Zstd],
        "application/x-zstd-compressed-tar",
        [],
        ["tar.zst", "tzst"],
        "Tar archive (Zstandard)",
        "com.amazynk.baler.tar-zstd",
        fd = true,
        sys = false,
        w = true
    ),
    ft!(
        &[Tar, Xz],
        "application/x-xz-compressed-tar",
        [],
        ["tar.xz", "txz"],
        "Tar archive (xz)",
        "com.amazynk.baler.tar-xz",
        fd = true,
        sys = false,
        w = true
    ),
    ft!(
        &[Tar, Bzip2],
        "application/x-bzip2-compressed-tar",
        ["application/x-bzip-compressed-tar"],
        ["tar.bz2", "tbz2", "tbz"],
        "Tar archive (bzip2)",
        "com.amazynk.baler.tar-bzip2",
        fd = true,
        sys = false,
        w = true
    ),
    ft!(
        &[Tar, Lz4],
        "application/x-lz4-compressed-tar",
        [],
        ["tar.lz4", "tlz4"],
        "Tar archive (LZ4)",
        "com.amazynk.baler.tar-lz4",
        fd = true,
        sys = false,
        w = true
    ),
    ft!(
        &[Tar, Lzip],
        "application/x-lzip-compressed-tar",
        [],
        ["tar.lz"],
        "Tar archive (lzip)",
        "com.amazynk.baler.tar-lzip",
        fd = true,
        sys = false,
        w = true
    ),
    ft!(
        &[Tar, Lzma],
        "application/x-lzma-compressed-tar",
        [],
        ["tar.lzma", "tlz"],
        "Tar archive (LZMA)",
        "com.amazynk.baler.tar-lzma",
        fd = true,
        sys = false,
        w = true
    ),
    ft!(
        &[Tar, Compress],
        "application/x-tarz",
        [],
        ["tar.Z", "taZ"],
        "Tar archive (compress)",
        "com.amazynk.baler.tar-compress",
        fd = true,
        sys = false,
        w = true
    ),
    ft!(
        &[Tar, Lzop],
        "application/x-tzo",
        [],
        ["tar.lzo", "tzo"],
        "Tar archive (lzop)",
        "com.amazynk.baler.tar-lzop",
        fd = true,
        sys = false,
        w = true
    ),
    ft!(
        &[Gzip],
        "application/gzip",
        ["application/x-gzip"],
        ["gz"],
        "Gzip file",
        "org.gnu.gnu-zip-archive",
        fd = true,
        sys = true,
        w = true
    ),
    ft!(
        &[Zstd],
        "application/zstd",
        ["application/x-zstd"],
        ["zst"],
        "Zstandard file",
        "com.amazynk.baler.zstd",
        fd = true,
        sys = false,
        w = true
    ),
    ft!(
        &[Xz],
        "application/x-xz",
        [],
        ["xz"],
        "xz file",
        "org.tukaani.xz-archive",
        fd = true,
        sys = false,
        w = true
    ),
    ft!(
        &[Bzip2],
        "application/x-bzip2",
        ["application/x-bzip"],
        ["bz2"],
        "bzip2 file",
        "public.bzip2-archive",
        fd = true,
        sys = true,
        w = true
    ),
    ft!(
        &[Lz4],
        "application/x-lz4",
        [],
        ["lz4"],
        "LZ4 file",
        "com.amazynk.baler.lz4",
        fd = true,
        sys = false,
        w = true
    ),
    ft!(
        &[Lzip],
        "application/x-lzip",
        [],
        ["lz"],
        "lzip file",
        "com.amazynk.baler.lzip",
        fd = true,
        sys = false,
        w = true
    ),
    ft!(
        &[Compress],
        "application/x-compress",
        [],
        ["Z"],
        "compress file",
        "com.amazynk.baler.compress",
        fd = true,
        sys = false,
        w = true
    ),
    ft!(
        &[Pack],
        "application/x-baler-pack",
        [],
        ["z"],
        "pack file",
        "com.amazynk.baler.pack",
        fd = false,
        sys = false,
        w = false
    ),
    ft!(
        &[Freeze],
        "application/x-baler-freeze",
        [],
        ["F"],
        "freeze file",
        "com.amazynk.baler.freeze",
        fd = false,
        sys = false,
        w = false
    ),
    ft!(
        &[Szdd],
        "application/x-baler-szdd",
        [],
        ["ex_", "dl_", "sy_", "tx_"],
        "MS-DOS COMPRESS file",
        "com.amazynk.baler.szdd",
        fd = false,
        sys = false,
        w = false
    ),
    ft!(
        &[Lzop],
        "application/x-lzop",
        [],
        ["lzo"],
        "lzop file",
        "com.amazynk.baler.lzop",
        fd = true,
        sys = false,
        w = true
    ),
    ft!(
        &[Lzma],
        "application/x-lzma",
        [],
        ["lzma"],
        "LZMA file",
        "com.amazynk.baler.lzma",
        fd = true,
        sys = false,
        w = true
    ),
    ft!(
        &[Lzfse],
        "application/x-baler-lzfse",
        [],
        ["lzfse"],
        "LZFSE file",
        "com.amazynk.baler.lzfse",
        fd = false,
        sys = false,
        w = false
    ),
    ft!(
        &[Snappy],
        "application/x-snappy-framed",
        [],
        ["sz"],
        "Snappy file",
        "com.amazynk.baler.snappy",
        fd = false,
        sys = false,
        w = true
    ),
    ft!(
        &[Brotli],
        "application/x-baler-brotli",
        [],
        ["br"],
        "Brotli file",
        "com.amazynk.baler.brotli",
        fd = false,
        sys = false,
        w = true
    ),
    ft!(
        &[Zlib],
        "application/x-baler-zlib",
        [],
        ["zz", "zlib"],
        "zlib file",
        "com.amazynk.baler.zlib",
        fd = false,
        sys = false,
        w = true
    ),
    ft!(
        &[Lha],
        "application/x-lha",
        ["application/x-lzh-compressed"],
        ["lzh", "lha"],
        "LHA archive",
        "com.amazynk.baler.lha",
        fd = true,
        sys = false,
        w = false
    ),
    ft!(
        &[Arj],
        "application/x-arj",
        [],
        ["arj"],
        "ARJ archive",
        "com.amazynk.baler.arj",
        fd = true,
        sys = false,
        w = false
    ),
    ft!(
        &[Arc],
        "application/x-baler-arc",
        [],
        ["arc", "ark"],
        "ARC archive",
        "com.amazynk.baler.arc",
        fd = false,
        sys = false,
        w = false
    ),
    ft!(
        &[Zoo],
        "application/x-zoo",
        [],
        ["zoo"],
        "Zoo archive",
        "com.amazynk.baler.zoo",
        fd = true,
        sys = false,
        w = false
    ),
    ft!(
        &[Ace],
        "application/x-ace",
        [],
        ["ace"],
        "ACE archive",
        "com.amazynk.baler.ace",
        fd = true,
        sys = false,
        w = false
    ),
    ft!(
        &[Cab],
        "application/vnd.ms-cab-compressed",
        [],
        ["cab"],
        "Cabinet archive",
        "com.microsoft.cab",
        fd = true,
        sys = false,
        w = false
    ),
    ft!(
        &[Alz],
        "application/x-alz",
        [],
        ["alz"],
        "ALZip archive",
        "com.amazynk.baler.alz",
        fd = true,
        sys = false,
        w = false
    ),
    ft!(
        &[AppleArchive, Pbzx],
        "application/x-baler-apple-archive",
        [],
        ["aar"],
        "Apple Archive",
        "com.amazynk.baler.aar",
        fd = false,
        sys = false,
        w = false
    ),
    ft!(
        &[AppleArchive],
        "application/x-baler-apple-archive-raw",
        [],
        ["yaa"],
        "Apple Archive (uncompressed)",
        "com.amazynk.baler.yaa",
        fd = false,
        sys = false,
        w = false
    ),
    ft!(
        &[Pbzx],
        "application/x-baler-pbzx",
        [],
        ["pbzx"],
        "Apple compressed data",
        "com.amazynk.baler.pbzx",
        fd = false,
        sys = false,
        w = false
    ),
    ft!(
        &[Egg],
        "application/x-baler-egg",
        [],
        ["egg"],
        "EGG archive",
        "com.amazynk.baler.egg",
        fd = false,
        sys = false,
        w = false
    ),
    ft!(
        &[Chm],
        "application/vnd.ms-htmlhelp",
        [],
        ["chm"],
        "Compiled HTML Help file",
        "com.microsoft.chm",
        fd = true,
        sys = false,
        w = false
    ),
    ft!(
        &[Ar],
        "application/x-archive",
        [],
        ["a", "ar"],
        "ar archive",
        "com.amazynk.baler.ar",
        fd = true,
        sys = false,
        w = false
    ),
    ft!(
        &[Ar],
        "application/vnd.debian.binary-package",
        ["application/x-deb"],
        ["deb", "udeb"],
        "Debian package",
        "org.debian.deb-archive",
        fd = true,
        sys = false,
        w = false
    ),
    ft!(
        &[Cpio],
        "application/x-cpio",
        [],
        ["cpio"],
        "cpio archive",
        "com.amazynk.baler.cpio",
        fd = true,
        sys = false,
        w = false
    ),
    ft!(
        &[Cpio, Gzip],
        "application/x-cpio-compressed",
        [],
        ["cpgz"],
        "cpio archive (gzip)",
        "com.amazynk.baler.cpgz",
        fd = true,
        sys = false,
        w = false
    ),
    ft!(
        &[Rpm],
        "application/x-rpm",
        ["application/x-redhat-package-manager"],
        ["rpm"],
        "RPM package",
        "com.amazynk.baler.rpm",
        fd = true,
        sys = false,
        w = false
    ),
    ft!(
        &[Xar],
        "application/x-xar",
        [],
        ["xar", "pkg"],
        "xar archive",
        "com.apple.xar-archive",
        fd = true,
        sys = false,
        w = false
    ),
    ft!(
        &[Wim],
        "application/x-ms-wim",
        [],
        ["wim", "swm", "esd"],
        "Windows image",
        "com.microsoft.wim",
        fd = true,
        sys = false,
        w = false
    ),
    ft!(
        &[StuffIt],
        "application/x-stuffit",
        ["application/x-sit"],
        ["sit", "sea"],
        "StuffIt archive",
        "com.stuffit.archive.sit",
        fd = true,
        sys = false,
        w = false
    ),
    ft!(
        &[PackIt],
        "application/x-baler-packit",
        [],
        ["pit"],
        "PackIt archive",
        "com.amazynk.baler.packit",
        fd = false,
        sys = false,
        w = false
    ),
    ft!(
        &[AmigaLzx],
        "application/x-lzx",
        [],
        ["lzx"],
        "Amiga LZX archive",
        "com.amazynk.baler.lzx",
        fd = false,
        sys = false,
        w = false
    ),
    ft!(
        &[Dms],
        "application/x-baler-dms",
        [],
        ["dms"],
        "Amiga DMS disk image",
        "com.amazynk.baler.dms",
        fd = false,
        sys = false,
        w = false
    ),
    ft!(
        &[Grp],
        "application/x-baler-grp",
        [],
        ["grp"],
        "Build engine GRP",
        "com.amazynk.baler.grp",
        fd = false,
        sys = false,
        w = false
    ),
    ft!(
        &[Pak],
        "application/x-baler-pak",
        [],
        ["pak"],
        "Quake PAK",
        "com.amazynk.baler.pak",
        fd = false,
        sys = false,
        w = false
    ),
    ft!(
        &[Wad],
        "application/x-doom-wad",
        [],
        ["wad"],
        "Doom WAD",
        "com.amazynk.baler.wad",
        fd = false,
        sys = false,
        w = false
    ),
    ft!(
        &[Msi],
        "application/x-msi",
        ["application/x-ole-storage"],
        ["msi", "msp", "msm"],
        "Windows Installer package",
        "com.microsoft.windows-installer",
        fd = true,
        sys = false,
        w = false
    ),
    ft!(
        &[Mpq],
        "application/x-mpq",
        [],
        ["mpq"],
        "Blizzard MPQ archive",
        "com.amazynk.baler.mpq",
        fd = false,
        sys = false,
        w = false
    ),
    ft!(
        &[Zpaq],
        "application/x-zpaq",
        [],
        ["zpaq"],
        "ZPAQ archive",
        "com.amazynk.baler.zpaq",
        fd = false,
        sys = false,
        w = false
    ),
    ft!(
        &[Iso],
        "application/x-cd-image",
        ["application/x-iso9660-image"],
        ["iso"],
        "ISO 9660 disc image",
        "public.iso-image",
        fd = true,
        sys = true,
        w = false
    ),
    ft!(
        &[Udf],
        "application/x-baler-udf",
        [],
        ["udf"],
        "UDF disc image",
        "com.amazynk.baler.udf",
        fd = false,
        sys = false,
        w = false
    ),
    ft!(
        &[Dmg],
        "application/x-apple-diskimage",
        [],
        ["dmg"],
        "Apple disk image",
        "com.apple.disk-image-udif",
        fd = true,
        sys = true,
        w = false
    ),
    ft!(
        &[Vhd],
        "application/x-vhd-disk",
        [],
        ["vhd"],
        "Virtual PC disk image",
        "com.amazynk.baler.vhd",
        fd = true,
        sys = false,
        w = false
    ),
    ft!(
        &[Vhdx],
        "application/x-vhdx-disk",
        [],
        ["vhdx", "avhdx"],
        "Hyper-V disk image",
        "com.amazynk.baler.vhdx",
        fd = true,
        sys = false,
        w = false
    ),
    ft!(
        &[Vmdk],
        "application/x-vmdk-disk",
        [],
        ["vmdk"],
        "VMware disk image",
        "com.vmware.vmdk",
        fd = true,
        sys = false,
        w = false
    ),
    ft!(
        &[Vdi],
        "application/x-vdi-disk",
        [],
        ["vdi"],
        "VirtualBox disk image",
        "org.virtualbox.vdi",
        fd = true,
        sys = false,
        w = false
    ),
    ft!(
        &[Qcow2],
        "application/x-qemu-disk",
        [],
        ["qcow2", "qcow"],
        "QEMU disk image",
        "org.qemu.qcow2",
        fd = true,
        sys = false,
        w = false
    ),
    ft!(
        &[SquashFs],
        "application/x-baler-squashfs",
        [],
        ["squashfs", "sqfs", "sqsh"],
        "SquashFS image",
        "com.amazynk.baler.squashfs",
        fd = false,
        sys = false,
        w = false
    ),
    ft!(
        &[Mbr],
        "application/x-baler-mbr",
        [],
        ["mbr"],
        "MBR disk image",
        "com.amazynk.baler.mbr",
        fd = false,
        sys = false,
        w = false
    ),
    ft!(
        &[Gpt],
        "application/x-baler-gpt",
        [],
        ["gpt"],
        "GPT disk image",
        "com.amazynk.baler.gpt",
        fd = false,
        sys = false,
        w = false
    ),
    ft!(
        &[Apm],
        "application/x-baler-apm",
        [],
        ["apm"],
        "Apple partition map disk image",
        "com.amazynk.baler.apm",
        fd = false,
        sys = false,
        w = false
    ),
    ft!(
        &[Fat],
        "application/x-baler-fat",
        [],
        ["fat"],
        "FAT file system image",
        "com.amazynk.baler.fat",
        fd = false,
        sys = false,
        w = false
    ),
    ft!(
        &[ExFat],
        "application/x-baler-exfat",
        [],
        ["exfat"],
        "exFAT file system image",
        "com.amazynk.baler.exfat",
        fd = false,
        sys = false,
        w = false
    ),
    ft!(
        &[Ntfs],
        "application/x-baler-ntfs",
        [],
        ["ntfs"],
        "NTFS file system image",
        "com.amazynk.baler.ntfs",
        fd = false,
        sys = false,
        w = false
    ),
    ft!(
        &[Ext],
        "application/x-baler-ext",
        [],
        ["ext4", "ext3", "ext2", "ext"],
        "ext2/3/4 file system image",
        "com.amazynk.baler.ext",
        fd = false,
        sys = false,
        w = false
    ),
    ft!(
        &[Hfs],
        "application/x-baler-hfs",
        [],
        ["hfs", "hfsx"],
        "HFS+ file system image",
        "com.amazynk.baler.hfs",
        fd = false,
        sys = false,
        w = false
    ),
    ft!(
        &[Apfs],
        "application/x-baler-apfs",
        [],
        ["apfs"],
        "APFS file system image",
        "com.amazynk.baler.apfs",
        fd = false,
        sys = false,
        w = false
    ),
];

/// Kwaj has no conventional extension (`COMPRESS.EXE -Z` keeps the name), and NSIS
/// installers are `.exe` files, so both are opened by content only and not registered.
#[cfg(test)]
const UNREGISTERED: &[Format] = &[Format::Kwaj, Format::Nsis];

/// The registrable types this build can read (all of [`FILE_TYPES`] today; filtered so a
/// build without a backend never claims its files).
#[must_use]
pub fn file_types() -> Vec<FileType> {
    let readable: Vec<Format> = crate::supported()
        .into_iter()
        .filter_map(|(f, read, _)| read.then_some(f))
        .collect();
    FILE_TYPES
        .iter()
        .copied()
        .filter(|t| t.layers.iter().all(|f| readable.contains(f)))
        .collect()
}

/// Every MIME type (canonical and aliases), sorted and deduplicated: the `.desktop`
/// `MimeType=` list.
#[must_use]
pub fn mime_types() -> Vec<&'static str> {
    let mut all: Vec<&str> = file_types()
        .iter()
        .flat_map(|t| std::iter::once(t.mime).chain(t.aliases.iter().copied()))
        .collect();
    all.sort_unstable();
    all.dedup();
    all
}

/// Every extension (without dot), lower case where case does not matter, sorted.
#[must_use]
pub fn extensions() -> Vec<&'static str> {
    let mut all: Vec<&str> = file_types()
        .iter()
        .flat_map(|t| t.extensions.iter().copied())
        .collect();
    all.sort_unstable();
    all.dedup();
    all
}

fn xml_escape(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
}

/// The freedesktop shared-mime-info package declaring the types shared-mime-info lacks.
#[must_use]
pub fn freedesktop_mime_xml() -> String {
    let mut out = String::from(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n\
         <!-- Generated by the baler-engine `packaging` example; do not edit. -->\n\
         <!-- Archive types baler reads that shared-mime-info does not define. -->\n\
         <mime-info xmlns=\"http://www.freedesktop.org/standards/shared-mime-info\">\n",
    );
    for t in file_types().iter().filter(|t| !t.freedesktop) {
        let _ = writeln!(out, "  <mime-type type=\"{}\">", t.mime);
        let _ = writeln!(out, "    <comment>{}</comment>", xml_escape(t.description));
        let _ = writeln!(out, "    <sub-class-of type=\"application/octet-stream\"/>");
        for alias in t.aliases {
            let _ = writeln!(out, "    <alias type=\"{alias}\"/>");
        }
        for ext in t.extensions {
            // Case-sensitive globs for the traditional `.Z`/`.z`/`.F` distinction.
            let case = if ext.chars().any(|c| c.is_ascii_uppercase()) || *ext == "z" {
                " case-sensitive=\"true\""
            } else {
                ""
            };
            let _ = writeln!(out, "    <glob pattern=\"*.{ext}\"{case}/>");
        }
        let _ = writeln!(out, "  </mime-type>");
    }
    out.push_str("</mime-info>\n");
    out
}

/// The `MimeType=` value for `.desktop` files (`;`-terminated list).
#[must_use]
pub fn desktop_mime_line() -> String {
    let mut out = String::from("MimeType=");
    for m in mime_types() {
        out.push_str(m);
        out.push(';');
    }
    out
}

/// Tab-separated table (`extension`, `mime`, `prog-id`, `description`, `writable`) read by
/// the Windows installer scripts.
#[must_use]
pub fn windows_associations_tsv() -> String {
    let mut out = String::from(
        "# Generated by `cargo run -p baler-engine --example packaging`; do not edit.\n\
         # extension\tmime\tprogid\tdescription\twritable\n",
    );
    for t in file_types() {
        let progid = prog_id(&t);
        for ext in t.extensions {
            let _ = writeln!(
                out,
                ".{}\t{}\t{progid}\t{}\t{}",
                ext.to_ascii_lowercase(),
                t.mime,
                t.description,
                u8::from(t.writable)
            );
        }
    }
    out
}

/// The Windows `ProgID` (`Baler.<id>`); stable across releases.
#[must_use]
pub fn prog_id(t: &FileType) -> String {
    let id: String = t
        .uti
        .rsplit('.')
        .next()
        .unwrap_or("archive")
        .chars()
        .filter(char::is_ascii_alphanumeric)
        .collect();
    format!("Baler.{id}")
}

/// The `CFBundleDocumentTypes` and `UTImportedTypeDeclarations` entries of `Info.plist`,
/// indented for a top-level `<dict>`.
#[must_use]
pub fn macos_plist_types() -> String {
    let mut out = String::from("\t<key>CFBundleDocumentTypes</key>\n\t<array>\n");
    for t in file_types() {
        let _ = write!(
            out,
            "\t\t<dict>\n\
             \t\t\t<key>CFBundleTypeName</key>\n\t\t\t<string>{}</string>\n\
             \t\t\t<key>CFBundleTypeRole</key>\n\t\t\t<string>{}</string>\n\
             \t\t\t<key>LSHandlerRank</key>\n\t\t\t<string>Alternate</string>\n\
             \t\t\t<key>LSItemContentTypes</key>\n\t\t\t<array>\n\
             \t\t\t\t<string>{}</string>\n\t\t\t</array>\n\
             \t\t</dict>\n",
            xml_escape(t.description),
            if t.writable { "Editor" } else { "Viewer" },
            t.uti,
        );
    }
    out.push_str("\t</array>\n\t<key>UTImportedTypeDeclarations</key>\n\t<array>\n");
    let mut seen = Vec::new();
    for t in file_types().iter().filter(|t| !t.system_uti) {
        if seen.contains(&t.uti) {
            continue;
        }
        seen.push(t.uti);
        let _ = write!(
            out,
            "\t\t<dict>\n\
             \t\t\t<key>UTTypeIdentifier</key>\n\t\t\t<string>{}</string>\n\
             \t\t\t<key>UTTypeDescription</key>\n\t\t\t<string>{}</string>\n\
             \t\t\t<key>UTTypeConformsTo</key>\n\t\t\t<array>\n\
             \t\t\t\t<string>public.data</string>\n\
             \t\t\t\t<string>public.archive</string>\n\t\t\t</array>\n\
             \t\t\t<key>UTTypeTagSpecification</key>\n\t\t\t<dict>\n\
             \t\t\t\t<key>public.filename-extension</key>\n\t\t\t\t<array>\n",
            t.uti,
            xml_escape(t.description),
        );
        for ext in t.extensions {
            let _ = writeln!(out, "\t\t\t\t\t<string>{ext}</string>");
        }
        let _ = write!(
            out,
            "\t\t\t\t</array>\n\
             \t\t\t\t<key>public.mime-type</key>\n\t\t\t\t<array>\n\
             \t\t\t\t\t<string>{}</string>\n\
             \t\t\t\t</array>\n\t\t\t</dict>\n\t\t</dict>\n",
            t.mime
        );
    }
    out.push_str("\t</array>\n");
    out
}

/// Marker in `.in` templates replaced by generated content.
const PLIST_MARKER: &str = "\t<!-- @FILE_TYPES@ -->\n";

/// Every generated packaging file as `(path relative to the repository root, content)`.
/// Templates (`Info.plist.in`, the `.desktop` files) are read from `root`; a missing
/// template is skipped.
#[must_use]
pub fn packaging_files(root: &std::path::Path) -> Vec<(String, String)> {
    let mut out = vec![
        (
            "packaging/linux/com.amazynk.Baler.mime.xml".to_owned(),
            freedesktop_mime_xml(),
        ),
        (
            "packaging/windows/associations.tsv".to_owned(),
            windows_associations_tsv(),
        ),
    ];
    if let Ok(template) = std::fs::read_to_string(root.join("packaging/macos/Info.plist.in")) {
        out.push((
            "packaging/macos/Info.plist".to_owned(),
            template.replace(PLIST_MARKER, &macos_plist_types()),
        ));
    }
    for desktop in [
        "packaging/linux/com.amazynk.Baler.desktop",
        "packaging/linux/context-menus/dolphin/com.amazynk.Baler.extract.desktop",
    ] {
        if let Ok(current) = std::fs::read_to_string(root.join(desktop)) {
            let line = desktop_mime_line();
            let updated: Vec<&str> = current
                .lines()
                .map(|l| if l.starts_with("MimeType=") { &line } else { l })
                .collect();
            out.push((desktop.to_owned(), updated.join("\n") + "\n"));
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The committed packaging files match the table (regenerate with the `packaging`
    /// example).
    #[test]
    fn packaging_files_are_current() {
        let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
        for (rel, want) in packaging_files(&root) {
            let got = std::fs::read_to_string(root.join(&rel)).unwrap_or_default();
            assert!(
                got == want,
                "{rel} is stale: run `cargo run -p baler-engine --example packaging`"
            );
        }
    }

    #[test]
    fn extensions_resolve_to_declared_layers() {
        for t in FILE_TYPES {
            for ext in t.extensions {
                let got = Format::from_file_name(&format!("x.{ext}"));
                // `.deb`, `.pkg` and friends are containers whose extension maps to the
                // generic container format.
                if *ext == "pkg" {
                    continue;
                }
                assert_eq!(got, t.layers, ".{ext} ({})", t.description);
            }
        }
    }

    #[test]
    fn every_readable_format_is_registered() {
        for (format, read, write) in crate::supported() {
            if !read || UNREGISTERED.contains(&format) {
                continue;
            }
            let found: Vec<_> = FILE_TYPES.iter().filter(|t| t.layers == [format]).collect();
            assert!(!found.is_empty(), "{format} has no file type");
            if write && format != Format::Tar {
                assert!(found.iter().any(|t| t.writable), "{format} is writable");
            }
        }
        assert_eq!(file_types().len(), FILE_TYPES.len());
    }

    #[test]
    fn unique_mime_and_progid() {
        let mut mimes: Vec<_> = FILE_TYPES.iter().map(|t| t.mime).collect();
        mimes.sort_unstable();
        let n = mimes.len();
        mimes.dedup();
        assert_eq!(mimes.len(), n, "duplicate canonical MIME type");
        let mut ids: Vec<_> = FILE_TYPES.iter().map(prog_id).collect();
        ids.sort_unstable();
        ids.dedup();
        assert_eq!(ids.len(), n, "duplicate ProgID");
    }

    #[test]
    fn generated_xml_is_well_formed_enough() {
        let xml = freedesktop_mime_xml();
        assert_eq!(
            xml.matches("<mime-type ").count(),
            xml.matches("</mime-type>").count()
        );
        assert!(xml.contains("application/x-baler-pack"));
        assert!(!xml.contains("type=\"application/zip\""));
        let line = desktop_mime_line();
        assert!(line.contains("application/zip;") && line.ends_with(';'));
    }
}
