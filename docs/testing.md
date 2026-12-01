# Testing baler against hostile input and other tools

Besides the unit and integration tests (`cargo test`), baler was tested two more ways:
fuzzed with random broken input, and compared with other archivers.

## Fuzzing

baler was fuzzed with its own pure-Rust harness (`baler-fuzz`, a development tool that is
not in this tree). Its seeds were every fixture under a `tests/` directory plus archives
and codec streams baler wrote itself; it mutated them (bit flips, "interesting" integers,
lying length fields, insertions, deletions, splices, truncation), kept inputs that
produced new behaviour (new error shapes, entry kinds, output sizes), and caught panics,
hangs, runaway memory and extractions that escaped their directory. A second, deterministic
pass wrote huge 16/32/64-bit values at each of the first bytes of every fixture, which finds
allocations and loops sized from untrusted header fields even behind header checksums.

Every bug it found was fixed and has an ordinary test (see Results below), so
`cargo test` keeps checking them without the harness.

## Differential testing

`scripts/differential.sh [SOURCE_DIR] [EXTRA_ARCHIVES]` compares baler with 7-Zip and
libarchive on a large corpus: it archives SOURCE_DIR (default `crates/`) with every tool
it finds, extracts with baler, 7z and bsdtar and compares the trees (kinds, permission
bits, sizes, link targets, SHA-256; mtimes with `DIFF_MTIMES=1`), does the reverse with
archives baler creates, and compares the tools on any archives in EXTRA_ARCHIVES (e.g.
every fixture in the repository: copy them to one directory and pass it; set
`WORK=/dev/shm/...` to keep the scratch trees off the disk). Missing tools are skipped
(printed as `skip ...`). Tool disagreements that are not baler bugs are listed under
"Known tool disagreements" below.

### Real files from tools baler cannot run here

- CHM: no CHM compiler runs here, so the fixture is a real help file (the wxWidgets 2.8
  help sample, `crates/formats/chm/tests/fixtures`) with a manifest of what 7-Zip extracts
  from it (CRC-32, size and path of all 29 members); the test reads every member both in
  one pass and on its own. Two larger CHMs (149 and 620 members, not redistributable) were
  checked the same way by hand. zlib's `contrib/dotzlib/DotZLib.chm` is damaged as
  distributed: 7-Zip reports data errors in 120 members, and baler refuses it as truncated.

- ALZ: no ALZip runs here; the fixtures are real-archiver samples from the `unalz`
  project (CC0), with that project's recorded (path, length, CRC-32) for each member and
  each member's own CRC-32 checked. Its 8-volume, 10 MiB split set (not copied) was tested
  by hand from several of its volumes.

- EGG: likewise the `unegg` project's CC0 samples (real ALZip builds, one from its
  Android app): every block's own CRC-32 is checked, the members' (path, length, CRC-32)
  match that project's records, and each archive reads the same in one pass and one
  member at a time. The ignored test `external_samples` runs the whole corpus
  (`BALER_EGG_SAMPLES=<unegg>/tests/data`): all 30 single-volume samples decode. The
  8-volume split set (not copied) was tested by hand from a middle volume.

- Apple Archive: `aa` is macOS-only and no sample in a decodable codec could be found;
  the tests build archives field by field (types, modes, times, an extended-attribute
  blob before the data, a SHA-256), wrap them in a zlib block container, and run Apple's
  own LZFSE output (`test_C1.lzfse`) through a `pbze` block. libNeoAppleArchive's real
  archive is LZRAVEN, which baler refuses by name; the layout follows that library.

### Archive fixtures made without a writing tool

Where no program here writes a format, baler's generators write it from the published
description and a reference reader checks the result (each fixtures directory's NOTICE
has the details):

- KWAJ LZ+Huffman (`crates/codecs/mscompress/tests/data/make_lzh.py`): libmspack's
  `msexpand` expands both fixtures to the expected bytes.
- CAB sets (`crates/formats/cab/tests/fixtures/make_spanned.py`): cabextract 1.11 and 7-Zip
  extract the same files from `span1.cab`. cabextract needs every cabinet boundary to fall
  inside a data block (as Microsoft's writers do); baler also accepts sets split between
  blocks.
- MPQ patch chains (`crates/formats/mpq/tests/fixtures/gen/patchgen.py`): StormLib, given
  the base and patch archives, reads the same BSD0-patched files; its `COPY` handler copies
  the old data instead of the patch data, so the COPY file fails its MD5 there, and it
  leaves a `base\`-prefixed patch unapplied unless a prefix is configured.
  The delete markers of `patch-3.mpq` give `ERROR_FILE_DELETED` there for both files, as
  baler refuses them; `patch-4.mpq`'s patch of a deleted file fails to read there, and
  applies to the original's copy (same size and CRC32 as baler) once `patch-3.mpq` is left
  out. Finding the chain beside an archive is tested on copies of these fixtures under the
  games' names (`tests/fixtures.rs`, and the engine's `tests/legacy.rs`).
- ACE multi-volume sets (`crates/formats/ace/tests/fixtures/make_volumes.py`): written
  from `filters.ace` as acefile reads such sets (a member cut across three volumes, a solid
  member in the last); no ACE tool could be run on them, so the check is that the joined
  set reads exactly as the single-volume archive, which acefile does decode.
- ACE 2.0 modes (`crates/formats/ace/tests/fixtures/make_filters.py`): acefile decodes
  `filters.ace` (it drives acefile's own SOUND and PIC decoders to choose its symbols).
  The ignored test `external_sample_matches_reference` compares any archive with an
  acefile listing; on acefile-testdata's WinAce-made `winappdbg-winappdbg_v1.6_plain.ace`
  (solid, EXE and DELTA ranges) all 247 members match.

### Disk images

The disk-image fixtures (`crates/formats/disk/tests/make-fixtures.sh`; each fixtures
directory's NOTICE says how its images were made and checked) are compared with 7-Zip
where it reads the format, extracting both ways and comparing every file's bytes. Formats
no tool here can write come from baler's own generators, written from the published
layouts; they are checked with the matching tool where one exists:

- APFS (`apfs_make.py`): 7-Zip lists all volumes and extracts identical bytes, except
  where it cannot (LZFSE decmpfs, a sparse file's block-less extent, which it reads as the
  end of data, and the `../..` symlink it refuses); it names volumes `Volume1`..., baler by
  their names. Directory-record hashes follow Apple's reference (NFD, UTF-32, CRC-32C,
  complemented, low 22 bits; plus full case folding on case-insensitive volumes, which
  the reference omits but Apple's implementation, the Linux driver and apfs-fuse do): the
  reader recomputes them and the tests expect no mismatch. The snapshot fixture
  (`apfs_snap.img`, `ci+snap`) holds two versions of the tree's root in its object map,
  which 7-Zip refuses to open; it is checked against what the generator wrote.
- VHDX logs (`vhdx_log_make.py`): qemu-img refuses the image read-only; `qemu-img check -r
  all` on a copy replays the log, and `qemu-img convert` then gives exactly the disk baler
  reads. 7-Zip reports "non-empty LOG was not replayed".
- ext4 fast commits (`ext_fast_commit.py`): `e2fsck -fy` on a copy replays them (stopping
  at the commit with a bad CRC, as baler does); debugfs then shows the files baler lists.
- HFS+ directory hard links (`hfsx_make.py --dirlinks`): `fsck.hfsplus -fn` finds the
  volume clean (link chains in the links' BSD owner/group IDs per Apple's
  `hfs_format.h`, link counts, first-link attributes, flags and folder counts); the
  `--loop` variant has a link cycle, which fsck reports and baler survives.
- DMG: pre-10.2 images with resource-fork tables (`dmg_make.py --rsrc`) are extracted by
  7-Zip to the same disk bytes; v1-encrypted images (`dmg_encrypt.py ... v1`) decrypt with
  a Python transcription of vfdecrypt's v1 path to the image the generator encrypted;
  segmented images (`dmg_make.py --segments 3`) have no reader here besides baler (7-Zip
  ignores segments) and are checked against the unsegmented disk.
- VHD/VHDX differencing disks (`vhd_diff_make.py`): 7-Zip opens each child with its parent
  (`Parent = child.vhd -> dynamic.vhd`); the partitions it extracts hold the same files as
  baler's.
- VMDK, VDI and QCOW2 (qemu-img, children written with qemu-io): every image reads back
  byte for byte as the raw disk it was converted from, children as that disk with their
  one changed sector. 7-Zip extracts the same partitions from the single-file QCOW2, VDI
  and VMDK images and the split VMDK; it fails on the stream-optimized VMDK, the snapshot
  and the QCOW2 child. VMware's own stream layout (grain directory only in the footer) is
  made in the test by moving qemu-img's header to a footer.
- ext journals (`ext_journal.sh`, debugfs `journal_write`): `e2fsck -fy` on a copy gives
  the replayed state baler shows; 7-Zip does not replay journals.
- SquashFS xattrs: baler extracts the attributes `unsquashfs` restores (getfattr).
- Encrypted DMGs (`dmg_encrypt.py`), sparse images, UDF VAT images (`udf_vat_make.py`) and
  HFS+ directory hard links: 7-Zip does not read these (or lists directory links as empty
  files); the tests check the contents the generators wrote. An encrypted APFS volume
  extracts as an empty folder with a warning naming it and why. Real hdiutil images (UDZO,
  UDBZ, ULFO, ULMO, UDCO, UDRO, UFBI, a sparse image and a sparse bundle) found on the
  test machine decoded to the expected SHA-256; they are not committed.

### Known tool disagreements

- 7-Zip extracts tar/zip/7z files with the process umask applied and stores symlinks in
  zip only with `-snl`; the comparisons pass `-snl` and compare permission bits only where the
  format stores them.
- 7-Zip reports a symlink's `Size` as the length of its target; baler, like libarchive,
  reports links without a size.
- DOS-time formats (zip without extended timestamps, ARJ from DOS, LHA level 0/1, ARC, ZOO,
  CAB, ACE) store local wall-clock time with 2-second resolution; baler reads them in the
  system time zone, as libarchive does, and comparisons need 2 s slack. 7-Zip reads
  CAB times as UTC, so its listing is an hour or two off from baler's and bsdtar's.
- 7-Zip shows a xar's table of contents as a file, `[TOC].xml`.
- 7-Zip opens one layer at a time (`x.tar.gz` lists as `x.tar`, an RPM as its cpio, a
  `.img.gz` as the image), while baler peels compression layers down to the container, so
  such listings are not compared. 7-Zip has no lzip or lz4 and cannot open RAR 5 here.
- 7-Zip extracts LHA level 0-2 Unix symlinks as directories named `link|target`; baler and
  libarchive make symlinks.
- baler and libarchive extract `odd.bin` from `crates/formats/ar/tests/fixtures/bsd.a`;
  7-Zip skips it. For a `.deb`, baler extracts the payload (`data.tar`) while the tools
  show the `ar` members.
- bsdtar stops at `subdir/subdir2` of `lha_os2_208-h3_subdir.lzh` (a directory it creates
  without search permission); baler extracts `subdir/subdir2/HELLO.TXT`.
- Names in legacy code pages (zip without the UTF-8 flag in CP437/CP866/GBK/Shift-JIS,
  the `names-*.zip` fixtures, CAB names without the UTF-8 attribute): baler detects the
  code page; libarchive keeps the raw bytes and
  7-Zip assumes CP437, so the names differ. Zip's Unicode path extra field is honoured by
  baler and ignored by bsdtar.
- For a multi-volume RAR opened at `part1`, baler reads the whole set; bsdtar only the
  first volume. For an ISO with an El Torito image, baler (like 7-Zip) shows
  `[BOOT]/Boot-NoEmul.img`; bsdtar does not.
- Formats with no permission bits (CAB, ...): baler extracts files as 0644, the tools
  apply the umask (0664 here); the script does not compare modes for foreign archives.
- An SZDD file (`SAMPLE.TX_`) whose header does not record the replaced last character:
  baler names the output `SAMPLE.TX`, 7-Zip `SAMPLE`.
- 7-Zip reports a data error on the zlib-in-resource-fork decmpfs files of the HFS+ and
  APFS fixtures while extracting the same bytes as baler (the generators write a minimal
  resource map).
- A truncated `.Z` (compress) stream decodes without error in baler, gzip, uncompress and
  7-Zip alike: the format has no end marker or length.

## Results

The first campaign (about 17 CPU-hours in debug builds, some 670 million executions:
random mutation over all 51 targets at three processes, 10-20 minutes per target, plus
size-field sweeps over every fixture through `engine:test`) found and fixed:

| Where | Bug | Fix | Test |
|---|---|---|---|
| `codecs/compress` | Index out of bounds once the 9-16-bit LZW table was full: a code equal to the next free entry was taken for the `KwKwK` case | such a code is corrupt when nothing is being defined | `code_past_a_full_table_is_corrupt` |
| `formats/zoo`, `lha` (lh3, lzs, lz5, pm1, pm2), `arj`, `arc`, `wim`, `stuffit` | Output buffers reserved at the declared (untrusted) size: a 4 GiB claim aborted with an allocation failure | reserve at most 1 MiB; the buffer grows as data really decodes | `huge_declared_size_is_not_preallocated` (zoo, lha) |
| `formats/rar` (RAR 1.3, 1.5-4.0 via `rars`) | `rars` decodes zeros past the end of packed data, so a 1 KiB member claiming 4 GiB ran until the claim (a hang) | refuse members (or solid streams) claiming more than 16384x their packed size plus 1 MiB | `implausible_unpacked_size_is_corrupt`, `implausible_solid_size_is_corrupt` |
| `formats/wim` | `attempt to add/multiply with overflow` on directory offsets and stream-entry lengths near `u64::MAX` | checked arithmetic | `huge_metadata_lengths_are_errors` |
| `formats/arj` (differential) | ARJ from Unix stores Unix timestamps; baler read them as DOS dates, so every entry lost its mtime | host OS 2/8: Unix time | `unix_host_times_are_unix_time` |
| `formats/legacy` (differential) | DOS timestamps of the legacy formats were read as UTC, unlike zip in baler and every other tool | read them as local time | `dos_epoch` |

No panics, hangs or aborts were found in the codecs (other than compress), tar, cpio, zip,
7z, the engine's walk, extraction (no path ever escaped) or browsing.


Fixed since (integration pass):

- ext2/3/4 and HFS+ images under a compression layer (`x.img.gz`) or nested in an archive
  were not recognised: their superblock lies past the 512-byte sniff window (`SNIFF_LEN`).
  When the first 512 bytes are blank (all zeros, or an HFS boot block) and nothing matched,
  the engine now takes a second look at up to 4 KiB (`Format::wants_deep_sniff`,
  `Format::sniff_deep`); tests: `ext_and_hfs_under_compression_and_nested`.
- Nested fan-out bombs (an archive of 16 copies of an archive of 16 copies ...) cost time
  in proportion to the expanded entry count under `-r`. `Nested::max_entries` (CLI
  `--max-entries`, default 1 000 000) now caps the entries inside nested archives per walk;
  past it, list, test and extract fail with "more than N entries inside nested archives";
  test: `nested_fan_out_is_capped`.

- `rars` (RAR 1.x-4.x) decoded zeros past the end of packed data: only the up-front ratio
  guard stopped a lying header, and a moderate lie still produced garbage up to 16384x the
  packed size. `rars` is now vendored (`vendor/rars`, see its `BALER_PATCHES.md`) with its
  RAR 1.3/1.5 decoder failing once its codes run past the packed data; the ratio guard stays
  as defence in depth. Tests: `rars_fails_fast_past_the_packed_data` (the two
  lying RAR 1.3 headers, decoded straight through `rars`, now fail at once) and `moderately_lying_size_fails_at_the_end_of_the_data`.

Open issues the campaign surfaced but did not fix:

- In debug builds the parallel gzip decoder spends about 0.1 s setting up per stream, and
  ZPAQ decodes the 9 MB `-m5` fixture in about 24 s (debug builds of the ZPAQ crate are optimised); both matter only to fuzzing throughput.
