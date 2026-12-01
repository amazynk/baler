# Baler

Fast, safe archiving for 66 archive, compression and disk-image formats (85 registered file
types). Written in safe Rust: every Baler crate forbids `unsafe` via the workspace lints
(the Slint-generated UI bindings deny it instead, since the generated code opts out locally).
No C or C++ is compiled into Baler.

Part of the [Amazynk](https://amazynk.com/baler) desktop toolset · [Releases](https://github.com/amazynk/baler/releases) · [Discord](https://amazynk.com/discord/)

```
baler c project.tar.zst project/     # format follows the extension (-l fastest|best|N)
baler c -p secret docs.7z docs/      # AES-256: 7z encrypts names too, zip only contents
baler c -v 700M big.7z big/          # split into big.7z.001, .002 ... (zip: big.z01 ... big.zip)
baler c --recovery 10% big.7z big/   # plus PAR2 recovery data: big.7z.par2, big.7z.vol000+NN.par2
baler par repair big.7z.par2         # par create | verify | repair, par2cmdline-compatible
baler salvage broken.zip             # no recovery data: get out what is still readable
baler mount big.7z /mnt/big          # browse any archive as a read-only folder (Linux, FUSE)
baler c --sfx setup.exe app/         # self-extracting 7z (needs the baler-sfx stub)
baler x project.tar.zst              # extracts into ./project (never spills loose files)
baler x -r bundle.zip                # also unpacks archives inside archives, at any depth
baler x --password secret docs.7z    # or set BALER_PASSWORD; big.7z.001 opens the whole set
baler x site.zip -i '*.html' -x old  # only matching entries (globs or names; folders bring contents)
baler x logs.tar.gz -i app.log --stdout | grep ERROR   # contents to stdout, like unzip -p
curl -sL $URL | baler x -            # `-` reads the archive from standard input
baler l --json bundle.zip            # one JSON object per entry, for scripts
baler l -r -l bundle.zip             # list, including nested contents
baler t -r bundle.zip                # verify every checksum, nested included
baler t --strict download.zip        # also flag tricks that make tools disagree (hidden data, ...)
baler add site.zip img/ --to assets  # edit in place: add, rm, mv, mkdir
baler rm bundle.tar.zst --in site.zip old/   # edit an archive inside an archive
baler convert old.rar new.tar.zst    # any readable archive to any writable one
baler info                           # CPU features and format support
```

The same `baler` program is also the desktop app (Slint): `baler --gui [ARCHIVE...]` opens
it. `baler` with no arguments in a terminal prints the help, which mentions `--gui`;
started without a terminal (double-clicked, from a desktop launcher or from Finder) it opens
the app. On Windows it ships as two files, `baler.com` for terminals and `baler.exe` for
Explorer and shortcuts (the same program without a console window); typing `baler` in a
command prompt or PowerShell runs `baler.com` (see
[docs/packaging.md](docs/packaging.md#windows-balercom-and-balerexe)).

The app browses archives and archives inside them, extracts, creates and edits, with light
and dark themes. A 70-second tour:
[docs/media/demo.mp4](docs/media/demo.mp4)
(regenerate it with `scripts/demo-video.sh`, see [docs/demo.md](docs/demo.md)). It also has:

- **Progress you can trust**: smoothed speed with a live graph and peak, a time-left
  estimate that counts down steadily and says when a job stalls, elapsed time, bytes done,
  the current file, and the size saved so far while compressing. The CLI shows percent,
  speed, elapsed time, ETA and the saving too.
- **Extract here** that never overwrites: one top-level item lands next to the archive,
  several go into a folder named after it (`foo.tar.gz` → `foo/`, or `foo (2)/`).
- **Edit in place:** open a file from an archive in its usual app; when it is saved, a bar
  offers to write it back (nested archives too, where the format can be rewritten).
- **Passwords** asked for when needed, optionally remembered in the system keychain
  (Secret Service, Windows Credential Manager, macOS Keychain).
- A **preview pane** (F3) for images, text in any legacy encoding, hex, and archives inside
  archives; **search** of the folder or the whole archive with globs (Ctrl+F or `/`);
  **checksums** (CRC-32, MD5, SHA-1, SHA-256, BLAKE3, checked against the stored CRC);
  a **name-encoding picker** for old archives; archive and entry **comments**.
- **Translations** (German, French, Spanish, Italian, Brazilian Portuguese, Dutch, Polish,
  Japanese, Simplified Chinese) following the system language, engine errors included,
  keyboard access throughout
  (see [docs/accessibility.md](docs/accessibility.md)), and an opt-in local **crash report**
  that is never sent anywhere by itself.

## Status

| format | read | write | notes |
|---|---|---|---|
| tar (ustar/GNU/pax) | ✓ | ✓ | hard links preserved; names in a legacy charset detected per archive (or `-e`), for listing and editing alike |
| zip | ✓ | ✓ | reads deflate, deflate64, lzma, xz, bzip2, ppmd, zstd (methods 93 and 20), legacy shrink/reduce/implode, WinZip AES (AE-1/AE-2; AE-2 entries show no stored CRC-32, the HMAC checks them) and ZipCrypto (zstd too, decrypted by our own code); deflate entries use our own inflater, large ones decoded on all cores; UTC times from the extended-timestamp/NTFS fields, else DOS time as local time; own writer: zip64, parallel chunked deflate for large entries, AES-256 encryption (`baler c -p`); in-place editing; names without the UTF-8 flag decoded with a per-archive charset (Info-ZIP Unicode Path fields, else UTF-8, else `chardetng` statistics weighed against the DOS code pages: CP437/850/852/866, Shift-JIS, GBK, Big5, EUC-KR, Windows-125x), or `-e/--name-encoding`; archive and entry comments (`baler comment` shows and sets the archive comment); split sets `x.z01 … x.zip` (zip64, ZipCrypto, AES) open from any volume, and `baler c -v SIZE x.zip` writes them; self-extracting `.exe` opens as its zip |
| gzip | ✓ | ✓ | own deflate both ways; parallel, pigz-compatible single-stream output; any single-stream `.gz` decoded on all cores (rapidgzip-style) |
| zstd | ✓ | ✓ | own implementation, levels 1–19, cross-checked against the reference; parallel frames both ways, single frames decoded on a two-stage pipeline |
| bzip2 | ✓ | ✓ | pure-Rust libbzip2 port; pbzip2-style parallel streams when writing; lbzip2-style parallel block decoding of any `.bz2` (bzip2, pbzip2, lbzip2, multi-stream) |
| lz4 | ✓ | ✓ | frame format via `lz4_flex`; independent 4 MiB blocks compressed and decoded on all cores; linked-block frames decode sequentially |
| xz | ✓ | ✓ | LZMA2 encoded via `lzma-rust2`, decoded by our own decoder (shared with 7z); `xz -T0`-style independent blocks with sizes in every header (so `xz -T0 -d` splits them too), decoded on all cores; single-block files, concatenated streams and padding stream sequentially |
| lzip | ✓ | ✓ | plzip-style independent members compressed on all cores; members found in the stream by their trailers and decoded in parallel |
| 7z | ✓ | ✓ | via `sevenz-rust2`: LZMA/LZMA2/PPMd/bzip2/deflate/deflate64/lz4/zstd, BCJ (x86/ARM/ARMT/ARM64/PPC/SPARC/IA64/RISC-V)/BCJ2/delta/swap, AES and encrypted headers (`--password`; a damaged archive without AES reports corruption, not a wrong password); solid blocks decode in parallel; writes solid LZMA2 blocks in parallel, multi-threaded LZMA2 for large files, Unix modes and symlinks, AES-256 with encrypted headers (`-p`); in-place editing (an encrypted archive keeps its header plain or encrypted as it was) |
| rar | ✓ | – | RAR 1.3 through 7 via `rars` (vendored with a fix: RAR 1.x–4 data that runs out before its stated size is corrupt, not zero-filled; solid, volume sets `x.part1.rar`/`x.r00`, AES and encrypted headers with `--password`); non-solid entries decode on all cores; RAR5 data goes through baler's own decoder, which entropy-decodes blocks on several threads while one thread runs the LZ stage, so solid archives decode as one linear stream; RAR 1.x–4 OEM names detected per archive (or `-e`); archive comments |
| compress (`.Z`, `.taZ`) | ✓ | ✓ | own LZW decoder with gzip/ncompress semantics (9–16-bit codes, with or without block mode); writes 16-bit block mode via compcol |
| lzop (`.lzo`, `.tzo`) | ✓ | ✓ | LZO1X methods 1–3, filter 1, multi-member files; every Adler-32/CRC-32 checked; writes LZO1X-1 |
| snappy (`.sz`) | ✓ | ✓ | framing format; masked CRC-32C of every chunk checked |
| lzma-alone (`.lzma`, `.tlz`) | ✓ | ✓ | via `lzma-rust2`; no magic, so recognised by name plus a plausible header |
| brotli (`.br`) | ✓ | ✓ | via the pure-Rust `brotli` crates; recognised by name plus a valid window code |
| zlib (`.zz`, `.zlib`) | ✓ | ✓ | via `flate2`; recognised by name plus a valid header; Adler-32 checked |
| pack (`.z`) | ✓ | – | both the `1F 1E` Huffman and the older `1F 1F` PDP-11 streams; size checked |
| freeze (`.F`) | ✓ | – | Freeze/Melt 2.x and 1.x |
| SZDD / KWAJ (`FOO.EX_`) | ✓ | – | `COMPRESS.EXE`/`expand`; KWAJ stored, XOR, LZSS, LZ+Huffman (method 3) and MS-ZIP |
| lzfse (`.lzfse`) | ✓ | – | LZFSE v1/v2 and LZVN blocks, matches across blocks |
| LHA/LZH (`.lzh`, `.lha`, `.lzs`, `.pma`) | ✓ | – | header levels 0–3; `-lh0-`, `-lh1-`, `-lh3-`…`-lh7-`, `-lhx-`, LHark, LArc `-lzs-`/`-lz4-`/`-lz5-`, PMarc `-pm0-`…`-pm2-`; CRC-16 checked; Unix modes and symlinks; non-Unicode names detected per archive (Shift-JIS, CP437 …, or `-e`); comment headers |
| ARJ | ✓ | – | methods 0–4 and 7 (ARJZ windows too); CRC-32 checked; multi-volume sets (`x.arj`, `x.a01` …) open from any volume, files cut across volumes joined; names detected per archive (or `-e`); archive and file comments |
| ARC/PAK | ✓ | – | methods 1–11 (stored, packed, squeezed, crunched, squashed, crushed, distilled); CRC-16 checked |
| ZOO | ✓ | – | stored, LZW, LZH; long names and directories |
| ACE | ✓ | – | ACE 1.0 LZ77 and ACE 2.0 blocked with every mode: EXE (16/32-bit), DELTA, SOUND (8/16/32-bit) and PIC ranges switched anywhere in a member, also in solid archives (checked against acefile); solid archives decode as one run; multi-volume sets (`.ace`, `.c00` …) open from any volume, members cut across volumes joined (a missing volume is named when a member needs it) |
| CAB | ✓ | – | stored, MSZIP (own inflater), Quantum, LZX (compcol's decoder with our fixes; multi-frame LZX:21 folders such as the 7-Zip MSI's checked byte for byte against cabextract and 7-Zip); each folder decodes as one run; CFDATA checksums checked; cabinet sets open from their first cabinet (the next ones found beside it by their stored names, ignoring case; folders and data blocks continued across cabinets), files needing a missing or unreachable cabinet are listed and say why |
| CHM (`.chm`) | ✓ | – | Compiled HTML Help: stored section and the LZX section (compcol's decoder in its CHM profile, tables reset at the reset table's points), decoded in one pass in stream order; members named as 7-Zip names them (the `::DataSpace` storage is hidden), checked against 7-Zip on three real files (29 to 620 members); CHM stores no checksums, so `t` checks sizes and the LZX stream |
| ALZ (`.alz`) | ✓ | – | ALZip: stored, raw deflate and ALZip's headerless bzip2 (`DLZ` block markers; the same decoder as NSIS's dialect), traditional zip encryption (password), CRC-32 checked; names UTF-8 or CP949 (or `--name-encoding`); archive and file comments; split sets (`.alz`, `.a00` …) open from any volume. Checked against the CC0 samples of the `unalz` project, made by real ALZip builds |
| EGG (`.egg`) | ✓ | – | ALZip's newer format: stored, raw deflate, bzip2, LZMA and AZO (ALZip's own range-coded LZ77, ported from libazo, with its x86 filter); zip encryption, AES-128/256 (`WinZip` AE-2 style) and LEA-128/256 (KS X 3246, checked against its test vectors), each per file with the password check; every block's CRC-32 checked; solid archives (one stream cut into the files by size); split sets chained by the volume IDs in their headers, opened from any volume; UTF-8 or code-page names, comments, Windows and POSIX attributes. All 30 single-volume samples of the `unegg` project (real ALZip builds) and its split sets decode |
| Apple Archive (`.aar`, `.yaa`) | ✓ | – | the format of macOS's `aa` and of OTA updates: `AA01`/`YAA1` entries (files, directories, symlinks, hard links; modes and times), extended-attribute and ACL blobs skipped, `SH1`/`SH2` hashes checked. A compressed `.aar` is peeled as Apple's block container (`pbzx`: LZFSE, LZMA, zlib, LZ4 blocks), which also opens installer `Payload` files (`pbzx` around cpio). LZBITMAP and LZRAVEN (Apple's own codecs) are refused by name; encrypted `.aea` is not read. No `aa` runs here: archives are built field by field in the tests, a real LZFSE stream from Apple's encoder is checked through the container, and libNeoAppleArchive's LZRAVEN sample is refused |
| ar (`.a`, `.deb`) | ✓ | – | GNU, BSD, AIX big and small; `.deb` members open as nested archives |
| cpio | ✓ | – | newc, crc (checksum checked), odc, binary in both byte orders; streamed (`.cpio.gz` etc.); hard links |
| RPM | ✓ | – | lead and headers skipped, payload (gzip/xz/zstd/bzip2…) unpacked as cpio, including modern stripped `07070X` payloads |
| xar | ✓ | – | zlib, bzip2, xz, stored; TOC and per-file SHA-1/SHA-256/MD5 checked; symlinks and hard links |
| WIM | ✓ | – | stored, XPRESS, LZX, LZMS (own decoder); solid resources (`.esd`), decoded once per run; every image, hard links, symlinks/junctions; SHA-1 checked; split sets (`x.swm`, `x2.swm` …) open from their first part; encrypted ESDs are refused ("key not available": Microsoft's keys come only with Windows Update metadata) |
| StuffIt / PackIt (`.sit`, `.pit`) | ✓ | – | StuffIt 1.5–4.x and 5: stored, LZAH (5), LZ+Huffman (13), Arsenic (15); PackIt stored and Huffman; resource forks become AppleDouble `._name` files (on macOS: the extracted file's own resource fork and Finder info) |
| Amiga LZX / DMS | ✓ | – | LZX stored and compressed, merged groups; DMS disk images unpacked to raw ADF via `xdms` |
| GRP / PAK / WAD | ✓ | – | Build engine, Quake and Doom containers; WAD map lumps grouped per map |
| MPQ (`.mpq`, `.SC2Replay`) | ✓ | – | Blizzard MPQ v1–v4: hash/block and HET/BET tables, user-data headers; zlib, bzip2, LZMA, PKWARE DCL implode, sparse, Huffman (all nine weight tables, ported from StormLib), ADPCM mono/stereo (with or without Huffman, as in game WAVE files); encrypted files (keys from names or recovered); `(listfile)` names, unnamed files as `FileNNNNNNNN.xxx`; sector and `(attributes)` CRC/MD5 checked; patch archives (`PTCH`: `COPY` and `BSD0` bsdiff, MD5s before and after checked) apply over their base chain given with `--mpq-base` (`baler x --mpq-base base.mpq --mpq-base patch-1.mpq patch-2.mpq`) or found beside the archive by the games' naming (`wow-update-base-NNNNN.MPQ`, `patch-N.MPQ`, Hearthstone's `hs-FROM-TO-…`) when unambiguous and confirmed by the patches' MD5s (a warning names it); delete markers hide the files below them; without a chain patch files are listed and say what is needed |
| MSI / OLE compound files | ✓ | – | Windows Installer: the installed tree (File/Component/Directory/Media tables) with contents from embedded cabinets, plus every raw stream under `[streams]`; other Compound File Binary files (`.doc`, `.xls`, `.msg`, `.msp`) as raw streams; external cabinets (and cabinet sets) are read from beside the package when it is opened from a file, otherwise listed with the reason |
| NSIS installers | ✓ | – | NSIS 2 and 3, ANSI and Unicode; zlib, bzip2, LZMA (with BCJ), solid and non-solid; `$INSTDIR`-relative names like 7-Zip, rebuilt uninstaller |
| self-extractors (`.exe`) | ✓ | ✓ | 7-Zip, RAR, zip and CAB archives in the overlay of a Windows PE, Linux ELF or macOS Mach-O stub open as that archive; `baler c --sfx out.exe` writes a 7z (or zip) behind baler's console extractor stub (`baler-sfx`: `-o DIR`, `--list`, `--test`, baler's unsafe-path rules and Mark-of-the-Web), see docs/packaging.md |
| PAR2 recovery (`.par2`) | ✓ | ✓ | `baler par create/verify/repair` and `baler c --recovery 10%`: PAR2 2.0 sets (Main, File Description, IFSC, Recovery Slice, Creator packets), Reed-Solomon over GF(2^16) on all cores, bounded memory; par2cmdline verifies and repairs ours and we repair its; slices shifted by inserted or deleted bytes (or misplaced into another file of the set) are found with a rolling CRC-32 plus MD5, as par2cmdline does, so only the damaged slice needs recovery data |
| Salvage (no recovery data) | ✓ | – | `baler salvage`: a zip whose central directory is damaged or gone is read from its local headers (stored, deflate, bzip2, zstd members; data descriptors found by their sizes; each member checked against its CRC-32); a cut-off or damaged compressed tar (`.tar.gz`, `.tar.zst`, `.tar.xz` ...) yields every entry before the damage. Each entry is read and checked in full before it is written, so a damaged one never leaves a half file or stops the rest; every loss is reported with its reason. A 7z without its header (the index at its end) cannot be salvaged this way and says so |
| Mount (Linux) | ✓ | – | `baler mount ARCHIVE DIR`: any format baler reads as a read-only directory through FUSE (pure Rust, via `fusermount3`, no libfuse): directories and attributes from the archive's index, each file decoded once on first read into a bounded cache (memory, or a temporary file when large); symlinks, hard links (read as their target), nested archives as files. Press Enter, or `fusermount3 -u DIR`, to unmount |
| ZPAQ (`.zpaq`) | ✓ | – | levels 1 and 2: journaling archives (latest version listed; older ones through the API), deduplicated fragments SHA-1 checked, streaming archives; every model component and PCOMP; ZPAQL is compiled into straight runs of resolved operations (fuel charged per run, common sequences fused) and the model components into one array per component type, scheduled once per model, with one pass per bit that trains each component and predicts the next bit (no per-component dispatch; each ICM/ISSE keeps its current hash row in hand for the nibble; mixer dot products and weight updates in 16-bit SIMD lanes) (no JIT: 9 MB of `-m5` data in about 25 s), optimised in debug builds too; encrypted archives (`zpaq -key`: scrypt and AES-256-CTR) with `--password` |
| ISO 9660 (`.iso`) | ✓ | – | Rock Ridge (POSIX names, modes, symlinks, relocated directories), Joliet, multi-extent and interleaved files; El Torito boot images under `[BOOT]` as 7-Zip names them |
| UDF (`.iso`, `.udf`) | ✓ | – | UDF 1.02–2.60 as on DVD, Blu-ray and Windows install media: physical, sparable and metadata partitions, (extended) file entries with short/long/embedded allocation descriptors and continuation extents, hard links, symlinks; virtual (VAT) partitions of CD-R/DVD-R discs, UDF 2.00+ and old-style 1.50 VATs; preferred over the ISO 9660 side of bridge discs |
| DMG (`.dmg`) | ✓ | – | UDIF: `koly` trailer, XML `blkx`/`mish` tables; raw, zero, zlib, bzip2, ADC, LZFSE and XZ chunks decoded on demand through a shared cache; the disk inside opens like any disk; encrypted images (`encrcdsa` v2: AES-128/256, and the older `cdsaencr` v1, password through `--password` or the GUI prompt); sparse images (`.sparseimage`) and sparse bundles (`.sparsebundle` directories, also encrypted ones); pre-10.2 images (tables as `blkx` resources in a resource fork); segmented images (`x.dmg` + `x.002.dmgpart` …) open from their first segment, missing or foreign parts named in the error |
| VHD / VHDX (`.vhd`, `.vhdx`) | ✓ | – | fixed, dynamic and differencing VHD, VHDX (BAT, metadata region, differencing with partial-block sector bitmaps); unallocated blocks read as zeros; a differencing disk finds its parent beside it (VHD `W2ru`/`W2ku`/`MacX` locators and parent name, VHDX `relative_path`/`absolute_win32_path`/`volume_path`), checks its identity and follows chains up to 16 deep; inside an archive it fails clearly; an unreplayed VHDX log (unclean shutdown) is replayed in memory, never written |
| VMDK / VDI / QCOW2 (`.vmdk`, `.vdi`, `.qcow2`) | ✓ | – | VMware monolithic, split (`twoGbMaxExtentSparse`), flat and stream-optimized VMDK (OVA exports; grain directory at the start or in the footer), snapshots over a parent (`parentFileNameHint`, checked against `parentCID`); VirtualBox dynamic and fixed VDI; QCOW2 v2/v3 with zlib or zstd compressed clusters, zero clusters and backing files (QCOW2, VMDK, VDI or raw). Files an image names are looked up only beside it, never at absolute paths or above its folder; inside an archive one that needs them fails clearly. Refused with the reason: encrypted QCOW2, QCOW2 external data files and subclusters, VirtualBox differencing images (their parent is only in VirtualBox's registry), ESXi `-delta`/`-sesparse` snapshots |
| SquashFS (`.squashfs`, `.sqfs`, `.snap`) | ✓ | – | version 4: gzip, LZMA, LZO, XZ, LZ4, Zstandard; fragments, sparse blocks, hard links, symlinks; extended attributes (inline and out-of-line values) as entry xattrs |
| MBR / GPT / APM disks (`.img`, `.mbr`, `.gpt`) | ✓ | – | partition tables (MBR with extended partitions, GPT, Apple partition map); a disk with one volume shows its files at the top, otherwise each partition is a folder named like 7-Zip's (`0.ntfs`, `1.EFI.fat`), unknown ones a raw `N.img` file; images nest (VHD → MBR → NTFS) |
| FAT12/16/32, exFAT | ✓ | – | VFAT long names; short names in the OEM code page guessed from them (CP437, CP850, CP866, ...) or given with `-e/--name-encoding`; cluster chains as runs; exFAT contiguous and FAT-chained files, valid-data lengths |
| NTFS | ✓ | – | whole-MFT scan like 7-Zip (attribute lists need no special case), resident/non-resident/sparse data, LZNT1 compression, alternate streams as `file:stream`, hard links, symlinks and junctions (reparse points, WSL and ntfs-3g Interix links); metafiles left out; EFS-encrypted files listed but not readable; a dirty volume is noted ($LogFile is not replayed: Windows does that at mount) |
| ext2/3/4 | ✓ | – | block maps and extent trees (uninitialized extents read as zeros), inline data, `meta_bg`, 64-bit, fast and slow symlinks, hard links, device nodes as special entries; htree directories read linearly; an unreplayed jbd2 journal is replayed in memory (revokes, 64-bit, v2/v3 checksums), then its fast commits (inodes, extent ranges, directory entries, as e2fsck applies them), never written; external journals are not read (noted) |
| HFS+ / HFSX (`.hfs`) | ✓ | – | catalog and extents-overflow B-trees, also inside an HFS wrapper; hard links, symlinks, decmpfs compression (zlib, LZVN, LZFSE, inline or in the resource fork); resource forks become AppleDouble `._name` files (on macOS: the extracted file's own resource fork and Finder info); names in NFC; directory hard links (Time Machine) shown at their first link, symlinks at the others, cycles never followed (checked on an fsck-clean volume with link chains) |
| APFS (`.apfs`, in GPT or DMG) | ✓ | – | container superblock and newest checkpoint, object maps, every volume (a folder each when there are several); file-system tree with inodes, plain and hashed (case/normalization-insensitive) directory records, extents (sparse holes), xattrs as entry xattrs, symlinks, hard links, decmpfs (zlib, LZVN, LZFSE); sealed volumes' extent tree; Fletcher-64 checked on every object; directory-record name hashes recomputed (NFD, case-folded, CRC-32C); snapshots as read-only folders `@snapshots/<name>/` beside the live tree (object map read at the snapshot's transaction); encrypted volumes listed as an empty folder marked encrypted, extracting it warns why; no Fusion drives |

Any stack works: `.tar.gz.zst`, `.zip.gz`, a zip inside a tar inside a zip. Writable
formats (tar and its compressed forms, zip, 7z) can be edited in place, also when nested; the
others convert to them. Any output can be split into `.001`, `.002` ... volumes, which baler
and 7-Zip read back; zip splits Info-ZIP style (`.z01` ... `.zip`). Split sets open from any
of their volumes: `.001` sets, `split`'s `.aa`/`.ab` and `.00`/`.01` (when the name before
is an archive's, like `x.tar.gz.aa`), split zips, RAR (`.part3.rar`, `.r05`) and ARJ; a
missing volume is named.

## How it is fast

The design is below. Measured comparisons with the reference tools are not published yet:
the benchmark suite (`scripts/bench/`, method in [docs/benchmarks.md](docs/benchmarks.md))
has not been run on a quiet machine, so read these as how baler works, not as results.

- Every stream codec compresses fixed-size chunks on all cores and reassembles them in order;
  buffers and match tables are recycled per thread instead of reallocated.
- Deflate is our own in both directions. A single gzip stream (from any tool) decodes on all
  cores: workers find block starts speculatively and decode with an unknown window whose
  references come out as markers, resolved once the preceding output is known; any chunk
  that doesn't line up is redone sequentially, so output is always exact.
- zstd decoding splits each frame into an entropy stage and an execution stage on separate
  threads, so even a single-frame `.zst` decodes on more than one core.
- Creating archives streams the directory walk into the writer while worker threads read
  small files ahead of it; extraction writes small files on worker threads, straight from
  recycled buffers.
- Zip extraction reads runs of small entries, local headers and data together, in one read
  located from the central directory; listing reads local headers in batches the same way.
- zstd's fast levels (1–9) compress on physical cores only; the slow levels (10–19), bound
  by the match finder's memory latency, also use the SMT siblings, which add 35–50% throughput.

## Safety by default

- Paths are normalised; `..`, NULs, drive prefixes (`C:`) and UNC/device paths (`\\server`,
  `\\?\`) are rejected before touching the disk; absolute paths are made relative.
- On Windows, names the file system cannot hold are renamed the way 7-Zip does: reserved
  device names get a leading `_` (`con` → `_con`), `<>:"|?*` and trailing dots or spaces
  become `_`. Names that collide on case-insensitive file systems (Windows, macOS) fall under
  the normal overwrite policy (an error unless `--overwrite`/`--skip-existing`).
- Symlinks and hard links must resolve inside the destination and are created only after all
  files are written, so an archive can never write through a link it planted.
- Replacing a file removes it first; existing symlinks are never followed.
- setuid/setgid/sticky bits are stripped unless `--preserve-special`; owners are restored
  only with `--same-owner` when running as root.
- On Windows, files extracted from a downloaded archive keep its Mark-of-the-Web
  (`Zone.Identifier`, like 7-Zip's `-snz`), so SmartScreen and Office Protected View still
  apply: `--mark-of-the-web all|risky|off` (default `all`). On macOS they, and every folder
  (apps are folders), keep its `com.apple.quarantine` attribute as Archive Utility does, so
  Gatekeeper still checks what came out of a download (`off` turns it off).
- `baler t --strict` reports what makes different tools see different contents, the stuff
  of scanner-evasion and "Zombie ZIP" attacks: in a zip, local headers that disagree with
  the central directory (name, method, sizes, CRC, encryption), entries the directory does
  not list, overlapping entries, data before or after the archive, concatenated archives
  and mismatched Unicode path fields; in any archive, names stored twice or differing only
  in case. It fails when it finds any.
- `--max-size` caps total output; nesting is depth-limited (`--max-depth`), the entries
  inside nested archives are capped (`--max-entries`, against fan-out bombs),
  self-containing (quine) archives are detected by content fingerprint, and zip entries
  that share another entry's data (overlapping "better zip bombs", which expand without
  limit while every CRC checks) are refused, as Info-ZIP's `unzip` refuses them.
- The parsers were fuzzed, and every bug found has a test (see `docs/testing.md`).
- Archives are written to a temporary name and renamed into place; edits replace the
  archive only once they are complete.

## Layout

```
crates/core          entries, safe paths, format sniffing, codec/archive traits, chunked parallel encoder
crates/cpu           runtime CPU feature detection (future home of the one audited SIMD dispatch)
crates/io            safe parallel extraction sink
crates/codecs/*      deflate (own compressor and inflater, parallel both ways), gzip, zstd (own
                     FSE, Huffman and matchers; levels 13-19 port the reference's binary-tree
                     match finders and optimal parser), bzip2, lz4, xz, lzip; legacy streams:
                     compress, pack, freeze, mscompress (SZDD/KWAJ), lzop, lzma-alone, lzfse, snappy,
                     brotli, zlib; lzma is the LZMA2 decoder behind xz and 7z
crates/formats/*     tar, zip, 7z (sevenz), rar,
                     legacy archives (lha, arj, arc, zoo, ace, cab, chm, alz, egg, ar,
                     cpio/rpm, xar, wim, stuffit, amiga, game) on shared plumbing in formats/legacy;
                     installers and game data (nsis, msi, mpq), zpaq, par2 (recovery data);
                     disk images and file systems (iso, udf, dmg, vhd, vdisk for
                     vmdk/vdi/qcow2, squashfs, fat, ntfs, ext, hfs, apfs; partition tables in disk, positioned reads in volume)
vendor/compcol       vendored pure-Rust codecs (LZW/LZO/Snappy encoders for the legacy streams)
vendor/sevenz-rust2  vendored 7z reader/writer, patched to use baler's LZMA2 and zstd and to
                     keep a 7z's header encryption state when editing
vendor/rars          vendored RAR reader, fixed to treat RAR 1.x-4 data that ends early as corrupt
vendor/tar           vendored tar crate, fixed to split PAX records by length (GNU `--acls`)
                     (all vendored crates and their patches: THIRD-PARTY-NOTICES.md)
crates/engine        detection, nested walking, pipelines, create/extract/list/test/edit/convert
crates/cli           the `baler` binary: the command line, and the GUI (`baler --gui`,
                     Cargo feature `gui`, on by default)
crates/gui           the desktop app as a library used by `baler --gui`; `ui/` holds the
                     Slint sources, `bindings/` the crate generated from them
crates/sfx-stub      `baler-sfx`, the console self-extractor stub `baler c --sfx` writes behind
crates/bench         head-to-head benchmarks against installed tools (quick)
scripts/bench/       the reproducible benchmark suite behind docs/benchmarks.md
```

## Install

Release builds per platform come from `.github/workflows/release.yml`: Linux `.tar.gz`,
`.deb`, `.rpm`, AppImage and a Flatpak manifest; a Windows installer and portable `.zip`;
a macOS `.app` in a `.dmg` (plus a Homebrew cask and winget manifest templates). Installers
register every archive type baler reads (the list is generated from the engine, see
[docs/packaging.md](docs/packaging.md)) and add context-menu actions: Explorer verbs on
Windows, Quick Actions on macOS, Dolphin service menus, a Nautilus extension and Thunar
custom actions on Linux. They all call (on Windows through `baler.exe`):

```
baler --gui --extract-here FILE...       # smart extract next to each archive
baler --gui --extract-to-folder FILE...  # into <name>/ next to each archive
baler --gui --compress zip|7z|tar.zst FILE...
baler --gui --test FILE...
baler x --here FILE...                   # the same from a terminal, without the GUI
```

## Platform notes

- **Metadata (tar).** Creating records owners and keeps sparse files' holes (PAX sparse
  1.0); `--xattrs` and `--acls` also store extended attributes (as `SCHILY.xattr.*`) and
  POSIX ACLs (as `SCHILY.acl.access`/`SCHILY.acl.default` text, which GNU tar, star and
  bsdtar read). `baler add` records the same for added files and takes the same flags.
  Extracting restores stored xattrs (`--no-xattrs` to skip), ACLs with `--acls` (text ACL
  records from other tars too; names without a stored id are looked up in
  `/etc/passwd`/`/etc/group`), and writes holes for sparse entries (`--sparse` turns every
  run of zeros into a hole). bsdtar's `LIBARCHIVE.xattr.*` records are read too.
- **Metadata (zip, 7z).** `baler c --apple-double out.zip …` stores extended attributes
  (on macOS also Finder info and resource forks) as AppleDouble `__MACOSX/._name` files,
  the way Archive Utility does. When extracting, `__MACOSX/` entries become the attributes
  of their files on macOS and are left out elsewhere; `--keep-apple-double` extracts them
  as plain files. The same goes for the `._name` files macOS `tar` and `ditto` store
  beside each file that has attributes, in any format: a `._name` file that is not
  AppleDouble data is an ordinary file, and so is one whose file was not extracted. Off
  macOS, one that holds a resource fork stays a file too (the fork is the file's own data;
  this is how the forks in StuffIt archives and HFS volumes come out), and on macOS it
  becomes the file's real resource fork.
- **Listings show what extraction gives.** `baler l`, the window and `baler mount` leave
  this Mac metadata out (`baler l` and the window say how many files that was);
  `baler l --all`, and "Show Mac metadata files" in the window's settings, list
  everything. Extracting only some
  entries (`-i`, or a selection in the window) brings their metadata along, so a file
  taken out of a Mac zip keeps its attributes.
- **Unicode.** Names are stored in NFC when creating (macOS hands out NFD names), and names
  given to `rm`/`mv` match entries up to normalisation.
- **Windows.** Long paths work without the 260-character limit (the standard library uses
  `\\?\` paths); symlinks need Developer Mode or the privilege to create them, otherwise each
  is skipped with a warning; read-only entries get the read-only attribute; there are no
  permission bits. Terminal hyperlinks are only printed in Windows Terminal.
- **Copying out of the GUI.** Slint and winit cannot start an OS drag yet, so entries cannot
  be dragged into a file manager. Instead, Ctrl+C (or "Copy to clipboard" in the `>` command
  palette) extracts the selection to a temporary folder and puts the files on the clipboard
  to paste anywhere; "Extract to…" picks a folder.
- **The window on a Mac.** The system frames it (its corners, shadow and three buttons).
  There is no title row: the buttons sit at the top of the sidebar, the bar beside them
  (back and forward, path, search, Add, Extract) also moves the window, and the commands
  are in the menu bar too (File, Archive, View, Window). On Linux and Windows baler draws
  the whole frame, with its name at the top of the sidebar and the window buttons at the
  right end of the bar, and has no menu row; the menu's shortcuts work there too.
- **Checking the window without a display.** `baler --gui --screenshot <screen> out.png`
  draws one screen to a PNG, and `--do "click 500 300; key Tab; text abc"` sends pointer
  and keyboard input first, to check hover, focus and selection. `--frame other` draws
  the Linux and Windows frame on a Mac.
- **Rendering.** The GUI draws with the GPU (femtovg on wgpu). Without a usable GPU
  (no driver, virtual machines, remote desktop) it switches to Slint's software renderer by
  itself, also when the GPU fails only once the window opens (baler then restarts itself
  with software drawing before showing anything). Settings › Advanced › Renderer picks
  Automatic, GPU or Software; `BALER_RENDERER=auto|gpu|software` overrides it for one run,
  and Slint's own `SLINT_BACKEND` (e.g. `winit-software`) overrides both.
- **Settings** live in the platform config directory: `~/.config/baler/gui.toml`,
  `~/Library/Application Support/baler/gui.toml`, `%APPDATA%\baler\gui.toml`. Crash reports
  go to the data directory (`~/.local/share/baler/crashes` and the like).
- **Translations** are `.po` files in `crates/gui/translations`, compiled into the binary
  (no gettext). `python3 scripts/i18n.py merge` picks up new strings, `check` lists gaps.

## Development

Pinned nightly in `rust-toolchain.toml`; `rustup` installs it on first use. Nothing beyond
the Rust toolchain is needed (no CMake, no system `-dev` packages): on Linux the GUI loads the
system's Wayland or X11, fontconfig and GPU libraries at runtime.

```
cargo build --release -p baler-cli                         # target/release/baler: command line and GUI
cargo build --release -p baler-cli --no-default-features   # command line only, builds fast
cargo build --release -p baler-cli --features windowed     # Windows: also baler-windowed.exe
cargo test --workspace
cargo clippy --workspace --all-targets --all-features -- -D warnings
cargo run -p baler-bench --release -- --scale 1            # needs the competing tools installed
```

Differential tests against 7-Zip and libarchive, and what fuzzing found, are described in
[docs/testing.md](docs/testing.md).

## Community

- Website: [amazynk.com/baler](https://amazynk.com/baler)
- Chat, questions and ideas: [Discord](https://amazynk.com/discord/)
- Bug reports: [GitHub Issues](https://github.com/amazynk/baler/issues)
- Security reports: see [SECURITY.md](SECURITY.md) (or email [help@amazynk.com](mailto:help@amazynk.com))
- Contributing: see [CONTRIBUTING.md](CONTRIBUTING.md) and [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md)

## License

GPL-3.0-or-later. The GUI (crates/gui) uses Slint under its GPL-3.0-only option, so the
`baler` binary as a whole (built with the default `gui` feature) is distributed under GPL-3.0. Vendored code and test fixtures from other projects are
listed in THIRD-PARTY-NOTICES.md.
