# Changelog

All notable changes to Baler are recorded here.

## [Unreleased]

### Changed

- The community link identifies Baler as the source of a Discord visit.

## [0.1.0] - 2026-12-01

First public release of Baler — one binary for both the desktop app (`baler --gui`) and the
command-line tool (`baler`), written in safe Rust.

### Archive engine & CLI

- **66 formats (85 registered file types):** read and write support for `tar`, `zip`, `7z`,
  `gzip`, `zstd`, `xz`, `bzip2`, `lz4`, `lzip`, `compress`, `lzop`, `lzma`, `snappy`,
  `brotli`, and `zlib`; read support for `rar` (1.3–7), `cab`, `chm`, `lha`/`lzh`, `arj`,
  `arc`/`pak`, `zoo`, `ace`, `alz`, `egg`, `aar`/`yaa`/`pbzx`, `ar`/`deb`, `cpio`, `rpm`,
  `xar`, `wim`/`esd`, `stuffit`/`packit`, Amiga `lzx`/`dms`, `grp`/`pak`/`wad`, `mpq`,
  `msi`, `nsis`, `zpaq`, `iso`/`udf`, `dmg`, `vhd`/`vhdx`, `vmdk`/`vdi`/`qcow2`,
  `squashfs`, MBR/GPT/APM partition tables, and FAT/exFAT/NTFS/ext2–4/HFS+/APFS file
  systems.
- **Parallel codecs:** all-core compression and decompression across stream codecs, including
  speculative multi-core decoding of single-stream `.gz` and two-stage pipelined `.zst`.
- **Safety by default:** path traversal and link-escape blocking, zip-bomb / overlap / quine
  protection, strict anomaly checking (`baler t --strict`), and preservation of macOS
  `com.apple.quarantine` and Windows Mark-of-the-Web (`Zone.Identifier`) flags.
- **Nested & in-place workflows:** browse, extract (`-r`), test, and edit archives inside
  archives at any depth; smart non-overwriting `Extract here`; split volumes; AES-256
  encryption; PAR2 recovery data (`baler par`) and headerless salvage (`baler salvage`);
  read-only FUSE mounting on Linux (`baler mount`); self-extracting archives (`baler c --sfx`).

### Desktop app

- Cross-platform native Slint UI on macOS, Windows, and Linux with GPU rendering (automatic
  software fallback), native macOS menu bar, and file-manager context menus (Finder Quick
  Actions, Windows Explorer, Dolphin, Nautilus, Thunar).
- Browse nested archives like folders, whole-archive glob search, inline image/text/hex
  preview, checksum calculator (CRC-32, MD5, SHA-1, SHA-256, BLAKE3), legacy filename
  encoding picker, and archive/entry comments.
- Guided Create advisor that samples your files and recommends Fastest, Balanced, Opens
  anywhere, or Smallest with AES-256 password encryption, split volumes, PAR2 recovery, and
  optional SFX stub.
- Six paired Light/Dark colour themes, six accent colours, whole-app zoom (`70%`–`200%`),
  keyboard accessibility, and ten languages (English, German, French, Spanish, Italian,
  Brazilian Portuguese, Dutch, Polish, Japanese, Simplified Chinese).
