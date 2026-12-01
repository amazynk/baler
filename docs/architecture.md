# Architecture and performance design

## Safe Rust, zero C/C++

Every Baler workspace crate forbids `unsafe` via the workspace lints (`unsafe_code = "forbid"`). The Slint-generated UI bindings crate (`crates/gui/bindings`) denies `unsafe` instead, since Slint's generated code opts out locally.

No C or C++ code is compiled into Baler. CI enforces this with `python3 scripts/check-no-c.py --locked`, checking the dependency graph for C/C++ build scripts.

## How Baler is fast

> [!NOTE]
> Measured comparisons with reference tools are not published yet: the benchmark suite (`scripts/bench/`, method in [benchmarks.md](benchmarks.md)) has not been run on a quiet machine. Read the points below as how Baler is designed, not as published benchmark results.

- **Chunked parallel stream compression.** Every stream codec compresses fixed-size chunks across all cores and reassembles them in order; buffers and match tables are recycled per thread instead of reallocated.
- **Parallel single-stream gzip decoding.** Deflate is our own implementation in both directions. A single `.gz` stream (from any tool) decodes on all cores: workers find block starts speculatively and decode with an unknown window whose references come out as markers, resolved once the preceding output is known; any chunk that does not line up is redone sequentially, so output is always exact.
- **Pipelined zstd decoding and SMT tuning.** zstd decoding splits each frame into an entropy stage and an execution stage on separate threads, so even a single-frame `.zst` decodes across multiple cores. Fast zstd levels (1–9) compress on physical cores only; slow levels (10–19), bound by the match finder's memory latency, also use SMT siblings (which adds 35–50% throughput).
- **Overlapped I/O for small files.** Creating archives streams the directory walk into the writer while worker threads read small files ahead of it; extraction writes small files on worker threads straight from recycled buffers.
- **Batched zip reads.** Zip extraction reads runs of small entries — local headers and data together — in a single read located from the central directory; listing reads local headers in batches the same way.

## Workspace layout

```text
crates/core          entries, safe paths, format sniffing, codec/archive traits, chunked parallel encoder
crates/cpu           runtime CPU feature detection (future home of audited SIMD dispatch)
crates/io            safe parallel extraction sink
crates/codecs/*      deflate (own compressor and inflater, parallel both ways), gzip, zstd (own
                     FSE, Huffman and matchers; levels 13-19 port the reference's binary-tree
                     match finders and optimal parser), bzip2, lz4, xz, lzip; legacy streams:
                     compress, pack, freeze, mscompress (SZDD/KWAJ), lzop, lzma-alone, lzfse,
                     snappy, brotli, zlib; lzma is the LZMA2 decoder behind xz and 7z
crates/formats/*     tar, zip, 7z (sevenz), rar,
                     legacy archives (lha, arj, arc, zoo, ace, cab, chm, alz, egg, ar,
                     cpio/rpm, xar, wim, stuffit, amiga, game) on shared plumbing in formats/legacy;
                     installers and game data (nsis, msi, mpq), zpaq, par2 (recovery data);
                     disk images and file systems (iso, udf, dmg, vhd, vdisk for
                     vmdk/vdi/qcow2, squashfs, fat, ntfs, ext, hfs, apfs; partition tables in
                     disk, positioned reads in volume)
vendor/compcol       vendored pure-Rust codecs (LZW/LZO/Snappy encoders for the legacy streams)
vendor/sevenz-rust2  vendored 7z reader/writer, patched to use baler's LZMA2 and zstd and to
                     keep a 7z's header encryption state when editing
vendor/rars          vendored RAR reader, fixed to treat RAR 1.x-4 data that ends early as corrupt
vendor/tar           vendored tar crate, fixed to split PAX records by length (GNU `--acls`)
                     (all vendored crates and their patches: THIRD-PARTY-NOTICES.md)
crates/engine        detection, nested walking, pipelines, create/extract/list/test/edit/convert
crates/cli           the `baler` binary: command line and GUI (`baler --gui`, default feature `gui`)
crates/gui           the desktop app library used by `baler --gui`; `ui/` holds the Slint sources,
                     `bindings/` the crate generated from them
crates/sfx-stub      `baler-sfx`, the console self-extractor stub written by `baler c --sfx`
crates/bench         quick head-to-head benchmarks against installed tools
scripts/bench/       the reproducible benchmark suite behind docs/benchmarks.md
```
