# Third-party notices

Code vendored into this repository, with its original license. Crates pulled from crates.io
as ordinary dependencies keep their own license files.

## compcol 0.6.11 — `vendor/compcol`

- Upstream: <https://github.com/KarpelesLab/compcol>
- License: MIT, Copyright (c) 2026 Karpeles Lab Inc. (full text in `vendor/compcol/LICENSE`)
- Copied from the binid project's vendored copy (`binid/vendor/compcol`, which carries its
  own LZX patch described in `vendor/compcol/BINAL_PATCHES.md`). It is no longer built:
  baler's own RAR5 decoder (`crates/formats/rar/src/unpack5`) replaced it, following its
  RAR5 decoder for the format details and filter transforms (x86 E8/E8E9, delta, ARM).
- Local changes made while it was built, in `src/rar5/`:
  - `filters.rs`: implements the RAR5 ARM (type 3) filter instead of rejecting it.
  - `decoder.rs`: moves bytes between its internal queues with bulk slice copies instead
    of per-byte pushes and pops (same output, about 3x faster).
- Built again, unmodified, for the legacy single-stream codecs: its LZW encoder
  (`crates/codecs/compress`), LZO1X-1 block codec (`crates/codecs/lzop`) and Snappy block
  compressor (`crates/codecs/snappy`). `crates/codecs/lzfse/src/lzvn.rs` is adapted from
  its `src/lzfse/lzvn.rs` (itself a port of Apple's `lzvn_decode_base.c`, see below):
  matches may reach into earlier blocks.
- Built again for CAB and WIM LZX (`src/lzx/`), with baler's decoder fixes listed in
  `vendor/compcol/BINAL_PATCHES.md` (pretree code 19 runs, frame-boundary matches, E8
  position and per-frame filtering, uncompressed-block padding and odd lengths, short codes
  at the end of input). Their behaviour was checked against libmspack's `lzxd.c` (Stuart
  Caie, LGPL-2.1) and wimlib (GPL-3.0-or-later / LGPL); no code was copied. The test
  compressor `crates/formats/cab/tests/lzxenc` is our own, checked with cabextract.

## binid — legacy-compression code

- Same author as baler; licensed MIT OR Apache-2.0 (used here under MIT).
- Adapted into streaming readers: Unix `pack` tree validation and decoding (`1F 1E` and
  `1F 1F`, `crates/codecs/pack`), the Freeze header and position-code tables
  (`crates/codecs/freeze`), SZDD and KWAJ header rules and the `expand` LZSS
  (`crates/codecs/mscompress`), lzop header and block-checksum rules
  (`crates/codecs/lzop`) and the Snappy framing rules (`crates/codecs/snappy`).

## Apple LZFSE reference — format tables

- <https://github.com/lzfse/lzfse>, BSD-3-Clause, Copyright (c) 2015-2016 Apple Inc.
- `crates/codecs/lzfse/src/fse.rs` follows `lzfse_decode_base.c`, `lzfse_fse.h` and
  `lzfse_internal.h` (L/M/D base and extra-bit tables, frequency-table coding, v1 header
  layout); `lzvn.rs` derives from its `lzvn_decode_base.c` through compcol.

## Zstandard reference implementation — match finders and parser

- <https://github.com/facebook/zstd>, BSD-3-Clause (dual-licensed with GPL-2.0; used here
  under BSD-3-Clause), Copyright (c) Meta Platforms, Inc. and affiliates.
- `crates/codecs/zstd/src/matcher.rs` follows the per-level compression parameters of
  `lib/compress/clevels.h` (all four input-size tables) with the size adjustment of
  `ZSTD_adjustCParams_internal` (`lib/compress/zstd_compress.c`), and the structure of the
  fast, double-fast and lazy match finders.
- `crates/codecs/zstd/src/encode.rs` and `huf.rs` follow the literal-coding decisions of
  `ZSTD_compressLiterals` (`lib/compress/zstd_compress_literals.c`) and
  `HUF_compress_internal` / `HUF_optimalTableLog` (`lib/compress/huf_compress.c`): reusing
  the previous block's Huffman table, and the code-depth choice and search.
- `crates/codecs/zstd/src/matcher/opt.rs` is a port to safe Rust of the binary-tree match
  finders and the optimal parser: `ZSTD_insertBt1`, `ZSTD_insertBtAndGetAllMatches`, the
  price model (`ZSTD_rescaleFreqs`, `ZSTD_litLengthPrice`, `ZSTD_getMatchPrice`, …) and
  `ZSTD_compressBlock_opt_generic` with the btultra2 first-block pre-pass from
  `lib/compress/zstd_opt.c`, and the deferred-update tree of btlazy2
  (`ZSTD_updateDUBT`, `ZSTD_insertDUBT1`, `ZSTD_DUBT_findBestMatch`) from
  `lib/compress/zstd_lazy.c`. Prices are kept as per-code tables instead of being
  recomputed per candidate; the output is ordinary RFC 8878 data.

## sevenz-rust2 0.25.0 — `vendor/sevenz-rust2`

- Upstream: <https://github.com/hasenbanck/sevenz-rust2>
- License: Apache-2.0 (full text in `vendor/sevenz-rust2/LICENSE`)
- Copied from crates.io. Used by `crates/formats/sevenz` for 7z reading and writing.
- Local change, in `src/decoder.rs`: LZMA2 coders decode through baler's own
  `crates/codecs/lzma` (single- and multi-threaded) instead of `lzma-rust2`'s readers.
- Local change, in `Cargo.toml`, `src/decoder.rs` and `src/archive.rs`: Deflate64 coders
  decode through the `deflate64` crate (feature `deflate64`), 7-Zip ZS Zstandard coders
  through baler's `crates/codecs/zstd` (feature `baler-zstd`, instead of the C-based
  `zstd` crate), and 7-Zip's Swap2/Swap4 byte-swap filters are added.
- Local change, in `src/archive.rs`, `src/reader.rs` and `src/error.rs`: `Archive` records
  whether the header was AES-encrypted (`header_encrypted`, so edits keep it as it was), and
  decoding errors of a header or block without an AES coder are reported as corruption
  rather than "maybe a bad password", also when a password was given.

## tar 0.4.46 — `vendor/tar`

- Upstream: <https://github.com/alexcrichton/tar-rs>
- License: MIT OR Apache-2.0 (full texts in `vendor/tar/LICENSE-MIT` and
  `vendor/tar/LICENSE-APACHE`)
- Copied from crates.io (`src/`, manifest, README and licences; its tests, examples and
  dev-dependencies left out). Used by `crates/formats/tar`.
- Local change, in `src/pax.rs`: `PaxExtensions` finds records by their length prefix
  instead of splitting the data at newlines, so values that contain newlines (GNU tar
  writes `SCHILY.acl.access` as libacl's multi-line text) no longer make the whole entry
  fail with "malformed pax extension".
- Local change, in `src/archive.rs`: skipping to the next header returns at once when there
  is nothing to skip and uses a 512-byte buffer for padding, instead of zeroing a 32 KiB
  buffer for every entry.
- Local change, in `src/entry.rs`, `src/archive.rs` and `src/header.rs`: an entry keeps its
  512-byte header boxed (built zeroed on the heap and read into), so the entry structs
  moved several times per member no longer copy the header each time.

## rars 0.10.0 — `vendor/rars`

- Upstream: <https://github.com/bitplane/rars>
- License: Apache-2.0 (full text in `vendor/rars/COPYING`)
- Copied from crates.io (`src/`, manifest, README and licence; its tests and benchmarks
  left out) and used through `[patch.crates-io]`. Local change, described in
  `vendor/rars/BALER_PATCHES.md`: the RAR 1.3/1.5 decoder (`src/codec/rar13.rs`) fails
  once its codes run past the packed data instead of decoding zeros up to the stated size.

## Legacy-compression test fixtures

Provenance details sit in each directory's `NOTICE`.

- libarchive test files, <https://github.com/libarchive/libarchive> at commit
  `8bb3bbdc7b117a1e22086a2260f2087aafa90687` (`libarchive/test/*.uu`, uudecoded,
  unmodified). License: BSD-2-Clause, Copyright (c) Tim Kientzle and the libarchive
  contributors. In `crates/formats/zip/tests/data` (`zip_lzma.zipx`, `zip_zstd.zipx`,
  `zip_bzip2.zipx`, `zip_traditional_encryption_data.zip`) and
  `crates/formats/sevenz/tests/data` (`7zip_zstd.7z`, `7zip_ppmd_bcj.7z`,
  `7zip_deflate.7z`, `7zip_bzip2.7z`).
- `crates/formats/zip/tests/data/reduce.zip` wraps the Reduce streams that Hans Wennborg's
  hwzip 2.1 (public domain) produced, as carried in compcol 0.6.11's tests (MIT, see above),
  for the opening of Project Gutenberg's *Hamlet* (public domain).
- Ancient test corpus, <https://github.com/temisu/ancient> (`testing/test_files`,
  unmodified), BSD-2-Clause, Copyright (c) 2017-2026 Teemu Suutari: `test_C1.raw` (*Alice's
  Adventures in Wonderland* from the Canterbury Corpus, public domain) and its
  compressed forms `test_C1.Z`, `test_C1_old.Z` (in `crates/codecs/compress/tests/data`),
  `test_C1_pack.z`, `test_C1_pack_old.z` (`crates/codecs/pack/tests/data`) and
  `test_C1.F`, `test_C1_old.F` (`crates/codecs/freeze/tests/data`).
- libmspack's `f00.kwj`, <https://github.com/kyz/libmspack>
  (`libmspack/test/test_files/kwajd`, unmodified), LGPL-2.1, Copyright (c) Stuart Caie:
  in `crates/codecs/mscompress/tests/data`.
- KWAJ LZ+Huffman (method 3, `crates/codecs/mscompress/src/lzh.rs`): our own decoder,
  written from the format as libmspack's `kwajd.c` documents it (LGPL-2.1, Stuart Caie);
  no code copied. Its fixtures come from our own encoder (`tests/data/make_lzh.py`) and
  were checked with libmspack's `msexpand`, built for the check only (not shipped).
- RAR fixtures from the `rars` crate 0.10.0, <https://github.com/bitplane/rars>
  (`tests/fixtures/`, unmodified), Apache-2.0: `crates/formats/rar/tests/data/rar13`,
  `rar15`, `rar20` and `rar29` (except the `gen_*` archives, made for baler; `rar13/PASSWORD.RAR`
  is a renamed copy); see that directory's `NOTICE`.
- `multipart.lzo` from binid's fuzz corpus (same author), in
  `crates/codecs/lzop/tests/data`.
- The other fixtures of the legacy single-stream codecs (`crates/codecs/*/tests/data`)
  were made for baler from the texts above with `compress`, `lzop`, `mscompress`,
  `lzma`/`xz`, `brotli` and Python's `zlib`, and the LZFSE ones with `lzfse_rust` 0.2.1
  (MIT OR Apache-2.0); each directory's `NOTICE` lists the commands.

## Dependencies of the legacy single-stream codecs

- `brotli` 8.0.4 (BSD-3-Clause AND MIT) and `brotli-decompressor` 5.0.3 (BSD-3-Clause OR
  MIT), both Dropbox, with
  `alloc-no-stdlib` and `alloc-stdlib` (BSD-3-Clause): pure Rust, built without `ffi-api`,
  so their unsafe code is limited to `alloc-no-stdlib`'s calloc wrapper, which only an
  `unsafe fn` can create and baler never calls.

## Legacy multi-entry archives (`crates/formats/{legacy,lha,arj,arc,zoo,ace,cab,chm,alz,egg,ar,cpio,xar,wim,stuffit,amiga,game}`)

- binid (same author as baler, MIT OR Apache-2.0, used here under MIT): the ARC/PAK method
  decoders (`arc/src/decode.rs`, unchanged apart from visibility and RLE90 framing for
  methods 4 and 8), the ACE 1.0/2.0 decoders (`ace/src/decode.rs`, with a reworked bit
  reader), the StuffIt method-13 decoder and tables (`stuffit/src/method13*.rs`; the tables
  come from compcol, MIT), and the header layouts and integrity rules followed by the LHA,
  ARJ, ZOO, CAB, StuffIt, StuffIt 5, PackIt and Amiga LZX readers, and the CHM reader's
  layout checks and LZX reset handling (`formats/ebook/chm.rs`).
- compcol 0.6.11 (`vendor/compcol`, see above), unmodified: LHA `-lh1-`, `-lh4-`..`-lh7-`,
  `-lhx-` and LHark, ZOO LZH, CAB LZX (with the frame-alignment patch noted above) and
  Quantum, WIM LZX and XPRESS Huffman, StuffIt LZAH and Arsenic.
- delharc 0.8 (<https://github.com/royaltm/rust-delharc>, MIT OR Apache-2.0, Copyright (c)
  Rafał Michalski) and lhasa (ISC, Copyright (c) Simon Howard): `lha/src/pmarc.rs` is a
  safe-Rust port of delharc's PMarc `-pm1-`/`-pm2-` decoders (which port lhasa's).
- oxiarc-lzhuf 0.4.2 (<https://github.com/cool-japan/oxiarc>, Apache-2.0) and lhasa: format
  details of `-lh3-`, `-lzs-` and `-lz5-` (`lha/src/decode.rs` is our own code).
- unarc-rs 0.8 (<https://github.com/mkrueger/unarc-rs>, MIT OR Apache-2.0, Copyright (c)
  Mike Krüger): `amiga/src/lzxdec.rs` ports its Amiga LZX decoder (reading from any `Read`),
  and its `doc/lzx.md` describes the archive layout and dates.
- wimlib's documentation of the WIM layout (<https://wimlib.net>, GPL-3.0-or-later /
  LGPL-3.0-or-later, Eric Biggers) for `wim/src/lib.rs` (our own code); split sets
  follow the same documentation (part number, part count and GUID in each header).
- New dependency: `xdms` 0.2.0 (<https://github.com/mlund/xdms-rs>, MIT OR Apache-2.0),
  pure Rust, no dependencies, no `unsafe`, no build script; unpacks DMS disk images.
- SHA-1, SHA-256 and MD5 (`legacy/src/digest.rs`) are written from FIPS 180-4 and RFC 1321.
- acefile (<https://github.com/droe/acefile>, BSD-2-Clause, Copyright (C) 2017-2026 Daniel
  Roethlisberger): the ACE 2.0 blocked-mode handling in `ace/src/decode.rs` (mode switches,
  EXE and DELTA ranges, SOUND and PIC) is a port of its `LZ77`, `Sound`, `Pic` and
  `ACE.decompress_blocked`; `ace/tests/fixtures/make_filters.py` drives acefile's decoders
  to write `filters.ace`. The ACE algorithms are Marcel Lemke's; acefile's notice says its
  licence covers only its Python implementation.
- CAB sets (`cab/src/lib.rs`): how continued folders, split data blocks and the
  `ifoldCONTINUED_*` file entries combine follows libmspack's `cabd.c` (`cabd_merge`,
  `cabd_sys_read_block`; LGPL-2.1, Stuart Caie) as a description; the code is our own.
- Test fixtures: each `tests/fixtures/NOTICE` gives the source. Third-party ones: lhasa's
  test archives (ISC), unarc-rs's ZOO, ACE, CAB, Amiga LZX and DMS fixtures (MIT OR
  Apache-2.0), libarchive's `test_read_format_cab_{1,2,3}` (BSD-2-Clause), wimlib's
  `tests/wims` (GPL-3.0-or-later) and compcol's StuffIt fixtures (MIT). The rest were made
  for baler with `arj`, `arc`, GNU `ar`/`cpio`, `llvm-ar`, `bsdtar`, `dpkg-deb`,
  `rpmbuild` and 7-Zip.
- `crates/codecs/pbzx/tests/data/lzraven.aar`: libNeoAppleArchive's test archive
  (github.com/0xilis/libNeoAppleArchive, MIT, © 2024 Snoolie K), unchanged. The Apple
  Archive reader and the block container follow that library's handling of the format.
- libazo 0.1.1 (github.com/alkegi/libazo, MIT, © 2026 Sungjoon Moon): the AZO decoder in
  `crates/formats/egg/src/azo` is ported from it (module paths and visibility, a
  slice-to-vector entry point with a size limit, and a range decoder that cannot
  underflow on hostile input).
- `crates/formats/egg/tests/fixtures`: EGG samples from the unegg project
  (github.com/alkegi/unegg, CC0 1.0), unchanged. The EGG reader follows the CC0 format
  description in github.com/alkegi/docs (`egg.md`).
- `crates/formats/alz/tests/fixtures`: ALZ samples from the unalz project
  (github.com/alkegi/unalz, CC0 1.0), unchanged. The ALZ reader follows the CC0 format
  description in github.com/alkegi/docs (`alz.md`).
- `crates/formats/chm/tests/fixtures/doc.chm`: the wxWidgets 2.8 help sample's compiled
  help file, unchanged (wxWindows Library Licence 3.1).

## Name charsets, installers, MPQ, MSI, LZMS and ZPAQ

- New dependencies (`crates/core/src/text.rs`): `encoding_rs` 0.8 (<https://github.com/hsivonen/encoding_rs>,
  (Apache-2.0 OR MIT) AND BSD-3-Clause, the WHATWG index data) decodes Shift-JIS, GBK/GB18030,
  Big5, EUC-KR, EUC-JP, IBM866, KOI8 and Windows-125x names; `chardetng` 1.0
  (<https://github.com/hsivonen/chardetng>, Apache-2.0 OR MIT) guesses them. Both pure Rust
  (no build scripts or C); both contain `unsafe` (SIMD fast paths). The CP437/850/852 tables are
  our own, generated from Python's codec tables.
- NSIS (`crates/formats/nsis`): opcode tables, version detection, string decoding, the entry
  walk, method detection, NSIS bzip2 framing, the stored-deflate quirk and uninstaller patching
  follow 7-Zip's `CPP/7zip/Archive/Nsis/Nsis{In,Decode,Handler}.cpp`,
  `Compress/BZip2Decoder.cpp` and `Compress/DeflateDecoder.cpp` (Igor Pavlov,
  LGPL-2.1-or-later). Test fixtures were built with makensis 3.10 and 2.46 (zlib/libpng
  licence; their stubs carry the bzip2 licence and CPL-1.0 LZMA code with a linking exception),
  see `tests/fixtures/NOTICE`.
- MPQ (`crates/formats/mpq`): table layouts, the crypt table, HET/BET parsing and the Jenkins
  hash from binid's `mpq.rs` (MIT OR Apache-2.0); PKWARE DCL explode after zlib's
  `contrib/blast` (zlib licence, Mark Adler); ADPCM, sparse, key recovery
  and LZMA sector layout after StormLib (MIT, Copyright (c) 1999-2013 Ladislav Zezula,
  <https://github.com/ladislav-zezula/StormLib>); `src/huffman.rs` is a port of its
  `src/huffman/huff.cpp` (tree build, rebalancing, decoding) and `src/huffman_tables.rs`
  copies its nine `DataDistribution_*` weight tables. The test generator's Huffman encoder
  (`tests/fixtures/gen/mpqgen.py`) ports the same file's compressor; its output was checked
  byte for byte against StormLib's own (built only for that check, not shipped), and the
  unit test `decodes_stormlib_output_of_every_type` embeds streams StormLib compressed. `tests/fixtures/mpyq-test.SC2Replay`
  is mpyq's test replay (BSD-2-Clause, Copyright (c) 2010-2014 Aku Kotkavuo).
  Patch archives (`src/patch.rs`): the `TPatchInfo`, `PTCH`/`MD5_`/`XFRM` layout, the
  `COPY` and `BSD0` (Blizzard bsdiff, run-length coded) rules and the patch-chain lookup
  follow StormLib's `SFilePatchArchives.cpp`, `SFileOpenFileEx.cpp` and `SBaseCommon.cpp`
  (MIT, Ladislav Zezula); our own code. Delete markers follow `SFileOpenFileEx.cpp`'s
  `OpenPatchedFile`; the patch-chain names found beside an archive (`src/chain.rs`) are those
  of the chains in StormLib's `test/StormTest.cpp` (our own code; StormLib takes the chain
  from its caller). `tests/fixtures/gen/patchgen.py` builds the patch fixtures with the
  system `bsdiff`; StormLib (built for the check only) reads them.
- MSI / CFB (`crates/formats/msi`): our own code; stream-name packing, string pool and column
  layouts follow Wine's `dlls/msi/table.c` and `string.c` (LGPL-2.1-or-later) as format
  reference. Fixtures made with Wine's `msidb`/`cabarc` and our own generator.
- WIM LZMS and solid resources (`crates/formats/wim/src/lzms.rs`): follows wimlib's
  `lzms_decompress.c`, `lzms_common.c`, `compress_common.c` (`make_canonical_huffman_code`),
  `resource.c` and `blob_table.c` (<https://github.com/ebiggers/wimlib>, Eric Biggers,
  GPL-3.0-or-later / LGPL); the fixture encoder `tests/fixtures/make_lzms.py` follows
  `lzms_compress.c`.
- ZPAQ (`crates/formats/zpaq`): a port of libzpaq 7.15 and zpaq.cpp 7.15 by Matt Mahoney
  (public domain / Unlicense, <https://github.com/zpaq/zpaq>): the ZPAQL interpreter,
  predictor, arithmetic decoder, postprocessor, block framing and journaling layout;
  `src/tables.rs` is copied from libzpaq. Encrypted archives (`src/crypt.rs`) follow
  zpaq.cpp's `InputArchive` and libzpaq's `stretchKey`/`AES_CTR`; the key derivation and
  cipher come from RustCrypto's `scrypt` 0.12 and `sha2` 0.11 (MIT OR Apache-2.0, pure Rust;
  new dependencies of this crate) and `aes` 0.9. `tests/fixtures/journal-key.zpaq` was
  encrypted with libzpaq itself (see that directory's NOTICE). `tests/fixtures/sha256.zpaq` and `zsfx32.zpaq` come
  from zpaqfranz (<https://github.com/fcorbelli/zpaqfranz>, MIT, Copyright (c) 2022-2025
  Franco Corbelli).
- Self-extractor detection (`crates/engine/src/sfx.rs`) and split zips
  (`crates/formats/zip/src/span.rs`) are our own code from the PE/ELF and APPNOTE layouts.
- Self-extractor writing (`crates/engine/src/sfx_write.rs`) and the stub (`crates/sfx-stub`)
  are our own code.

## PAR2 recovery data (`crates/formats/par2`)

- Our own implementation of the Parity Volume Set Specification 2.0 (Michael Nahas, Peter
  Clements, Paul Nettle, Ryan Gallagher; <https://parchive.github.io/>): packets, GF(2^16)
  with generator polynomial 0x1100B, the input-slice constants and the Reed-Solomon matrix.
  Interoperability was tested against par2cmdline 1.3.0 (GPL-2.0-or-later), which is run by
  the tests only when installed; none of its code is used. The search for shifted slices
  (`src/scan.rs`: a CRC-32 rolled over the file, confirmed by MD5) follows par2cmdline's
  approach as described in its documentation; the rolling update is derived from the CRC's
  linearity, our own code.
- New dependency: `md-5` 0.11 (RustCrypto, <https://github.com/RustCrypto/hashes>,
  MIT OR Apache-2.0), pure Rust, already in the tree for the GUI.

## Disk images and file systems (`crates/formats/{volume,disk,iso,udf,dmg,vhd,squashfs,fat,ntfs,ext,hfs,apfs}`)

- Written for baler from the public specifications (ECMA-119 and Rock Ridge/SUSP/El Torito,
  ECMA-167 and OSTA UDF 2.60, Apple TN1150, the kernel's ext4 and SquashFS documentation,
  Microsoft's FAT, exFAT, VHD and [MS-VHDX] specifications, [MS-XCA] for LZNT1, the
  community UDIF/decmpfs notes, Apple's "Apple File System Reference" for APFS, the kernel's
  `journal.rst` for jbd2 replay and `fs/ext4/fast_commit.h` (tag layouts) for fast commits,
  whose replay semantics follow e2fsprogs' `e2fsck/journal.c` (GPL-2.0, read for behaviour
  only), [MS-VHDX] 2.3 for VHDX log replay (with QEMU's `block/vhdx-log.c`, GPL-2.0, read
  for behaviour only), OSTA UDF 2.01 for virtual allocation tables, libmodi's notes
  on sparse images and bundles, 7-Zip's `DmgHandler.cpp` (LGPL, read for behaviour only)
  for the pre-10.2 DMG resource-fork tables, Apple's `hfs_format.h` and fsck_hfs
  `dirhardlink.c` (APSL, read for the directory hard-link fields the generator writes),
  and the community documentation of encrypted DMGs — vfdecrypt/dmg2img, dmg2john and
  libfvde's notes, read for the format's behaviour only); no third-party code. Existing crates were evaluated and not
  used: `fatfs` (MIT, read/write API around its own I/O traits, no exFAT), `ntfs` (MIT/Apache,
  no LZNT1 compression, `zerocopy`/`binrw` dependency tree), `ext4-view` (MIT/Apache, safe and
  good, but path-based and allocating its own reads), `backhand` (MIT/Apache, `deku`
  dependency tree, C-backed compressor features), `cdfs`/`iso9660` (no UDF, unmaintained),
  `apple-dmg`/`vhdx` (small, incomplete). Owning the code keeps every reader streaming over
  baler's positioned-read `Blob` and lets them share hardening and caps.
- Decoders reused: compcol (MIT, vendored; LZO and LZ4 blocks for SquashFS, ADC for DMG),
  `baler-codec-lzfse` (LZFSE and, framed as `bvxn` blocks, raw LZVN), and baler's zlib,
  bzip2, xz, lzma-alone and zstd codecs. `unicode-normalization` (MIT/Apache, already a
  dependency of baler-core) composes HFS+ names to NFC and decomposes APFS names (NFD) to
  check directory-record hashes. APFS reuses the HFS+ decmpfs decoder.
- Encrypted DMGs use RustCrypto crates (all MIT OR Apache-2.0, pure Rust, no assembly
  features): `aes`, `hmac`, `pbkdf2`, `sha1` and `zeroize` (already in the tree for zip),
  `cbc` 0.2 (already in the tree through the GUI's keyring), and `des` 0.9 for the 3DES key
  unwrapping — new to the tree. Version 1 (`cdsaencr`) images use the same crates.
- Test fixtures are made by `crates/formats/disk/tests/make-fixtures.sh` with genisoimage,
  mksquashfs, dosfstools + mtools, exfatprogs, e2fsprogs, ntfs-3g, sfdisk/sgdisk/parted and
  qemu-img, plus baler's own `exfat_fill.py`, `hfsx_make.py`, `dmg_make.py`,
  `apfs_make.py`, `vhd_diff_make.py`, `vhdx_log_make.py`, `dmg_encrypt.py`
  (python3-cryptography), `dmg_sparse.py`, `udf_vat_make.py`, `ext_journal.sh` (debugfs)
  and `ext_fast_commit.py`; they contain only generated data (see each fixtures directory's
  NOTICE).

## Desktop-app dependencies added for previews, checksums and the keychain (`crates/gui`)

Ordinary crates.io dependencies (not vendored), listed because they are new to the GUI and
all are pure Rust (checked by `scripts/check-no-c.py`):

- `image` 0.25 (MIT OR Apache-2.0) with default features off and only the png, jpeg
  (`zune-jpeg`, MIT OR Apache-2.0 OR Zlib), gif (`gif`, MIT OR Apache-2.0), bmp, ico, webp
  (`image-webp`, MIT OR Apache-2.0) and tiff (`tiff`, MIT) decoders: no AVIF (`dav1d` is C),
  no rayon.
- `blake3` 1.8 (CC0-1.0 OR Apache-2.0 OR Apache-2.0 WITH LLVM-exception), built with
  `pure`: its build script compiles no C or assembly (on x86 it still asks a C compiler, if
  one exists, whether it accepts AVX-512 flags; nothing is linked).
- RustCrypto `md-5` 0.11 and `sha2` 0.11 (MIT OR Apache-2.0), without assembly features.
- `keyring` 4.2 with `keyring-core`, `zbus-secret-service-keyring-store` (Secret Service
  over `zbus`, MIT, with `secret-service` 5 and its RustCrypto session encryption),
  `windows-native-keyring-store` and `apple-native-keyring-store` (all MIT OR Apache-2.0).
  The macOS store calls the system's Security framework through `security-framework`; the
  Windows store calls the Credential Manager through `windows-sys`. No C is compiled.
- `sys-locale` 0.3 (MIT OR Apache-2.0), already in the tree through Slint; `chardetng` and
  `encoding_rs` as for baler-core.

## Fonts — `crates/gui/fonts`

Bundled into `baler` (its GUI) so the UI looks the same everywhere. Both are under the SIL
Open Font License 1.1; the full texts sit next to the fonts. Unmodified.

- Inter 4.1 (Regular, Medium, SemiBold, Bold), <https://github.com/rsms/inter>, release
  `Inter-4.1.zip`, `extras/ttf/`. License: `crates/gui/fonts/Inter-OFL.txt`.
- JetBrains Mono 2.304 (Regular, Medium), <https://github.com/JetBrains/JetBrainsMono>,
  release `JetBrainsMono-2.304.zip`, `fonts/ttf/`. License:
  `crates/gui/fonts/JetBrainsMono-OFL.txt`.

## Mounting (`crates/mount`, Linux)

- `fuser` 0.19 (MIT): the FUSE protocol, built without its `libfuse` feature (it mounts
  through the system's `fusermount3` helper), with its dependencies `nix`, `libc`,
  `zerocopy`, `smallvec`, `bitflags`, `memchr`, `num_enum`, `page_size`, `parking_lot`,
  `ref-cast` and `log` (MIT or Apache-2.0).
