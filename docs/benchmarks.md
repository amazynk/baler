# Benchmarks

> **Status: results pending — not yet run.** The harness below is complete. No numbers are
> published yet: the full suite will be run later on a quiet machine. Until then, no
> performance claim in the README is backed by this document.

This page compares baler with the standard tools at equal settings: the same level, the
same thread count and the same input. Every result is checked by a round-trip hash, so no
tool can win by doing less work.

## How to run

```
cargo build --release -p baler-cli            # or: CARGO_TARGET_DIR=target/shared cargo build --release -j 2 -p baler-cli
scripts/bench/run.sh                          # all groups, 5 measured runs + 1 warm-up each
python3 scripts/bench/report.py /dev/shm/baler-bench/results/results-<stamp>.jsonl > tables.md
rm -rf /dev/shm/baler-bench                   # datasets and outputs, ~4 GB plus up to ~6 GB while running
```

Useful options for `run.sh`, which are passed through to `scripts/bench/bench.py`:

- `--list` prints every group and command without running anything.
- `--only REGEX` limits the run to some groups, e.g. `--only 'single/log/zstd'` or `--only archive/small`.
- `--runs N` sets the number of measured runs (default 5), and `--threads N` the thread count (default: all logical CPUs).
- `--max-load L`, `--poll S` and `--give-up S` control the load gate (defaults 4.0, 30 s, 1200 s).

Environment: `BENCH_ROOT` sets the work directory (default `/dev/shm/baler-bench`, which
should be on tmpfs), and `BALER` sets the binary. Copy the binary somewhere stable first if
other builds may replace it during the run. You can merge a rerun of skipped groups by
passing several result files to `report.py`.

Needed tools: `zstd pigz gzip xz lz4 bzip2 7z tar bsdtar zip unzip rar unrar`, plus
Python 3.11 or newer. `lbzip2` and `pbzip2` are not used. 7-Zip's multi-threaded bzip2
(`7z -tbzip2 -mmt`) is the parallel bzip2 reference instead.

## Method

**Datasets** (`scripts/bench/make-data.py`). Files are written in sorted order with fixed
mtimes and modes, and generated content comes from a seeded PRNG.
`manifest.json` records a content digest of each dataset.

| name | content | size |
|---|---|---|
| `src/` | crates from `~/.cargo/registry/src` in name order, files ≤ 4 MiB (falls back to this repo's `crates/` + `vendor/` repeated) | ~315 MB, ~22k files |
| `small/` | 100,000 generated files of 1–6 KiB (90 % text, 10 % random), 100 dirs × 1000 | ~358 MB |
| `bin/` → `mixed.tar` | binaries and libraries from `/usr/lib/x86_64-linux-gnu`, `/usr/bin`, as a deterministic GNU tar | ~540 MB |
| `log.txt` | generated log lines (timestamps, levels, HTTP requests, ids) | 1 GiB |
| `rand.bin` | seeded PRNG bytes (incompressible) | 1 GiB |

`src/` and `bin/` depend on the machine's installed crates and packages, so compare results
only between runs that have the same dataset digests.

**Groups** (`scripts/bench/bench.py`). T is the thread count, which is all logical CPUs
unless `--threads` is given. Every multi-threaded tool gets exactly T.

- **Single-stream** (`log.txt`, `mixed.tar`; `rand.bin` for zstd-3, gzip-6 and lz4). Each
  group compresses with baler (`baler c -j T -l N -F ext`) and with the reference tools, then
  decompresses:
  - zstd -3 and -19: `zstd -T T`.
  - gzip -6: `pigz -p T` and single-threaded `gzip`.
  - xz -6: `xz -T T`.
  - lz4: `lz4 -1 -T T`; baler's lz4 has a single level.
  - bzip2 -9: single-threaded `bzip2` and `7z -tbzip2 -mmt=T`.

  Decompression input is the reference tool's output for every tool: `gzip`'s output for
  gzip and `bzip2`'s for bzip2. A "baler (own output)" row adds baler decoding its own
  file. `baler x` unpacks a tar it finds inside a stream. So for `mixed.tar`, every
  reference decoder is piped into `tar -x`, and all rows produce the same file tree.
- **Archives** (`src/`, `small/`). These groups create archives, then extract them:
  - tar.zst level 3: baler, `tar -I 'zstd -3 -T T'` and `bsdtar --zstd` with `threads=T`.
  - zip deflate 6: baler, `zip -r -6` (single-threaded) and `7z -tzip -mx5 -mmt=T`, with `unzip` for extraction.
  - 7z LZMA2: `baler -l 5` and `7z -mx5 -mmt=T`.
  - rar: extraction only, of `rar a -m3` output, by baler and `unrar x`. 7-Zip 26.02 can't
    extract RAR 7.23's default output: it reports "Unsupported Method" for method v6.

  Extraction input is the reference tool's archive for every tool, plus a "baler (own
  output)" row.
- **Listing** of the 100k-entry zip and 7z: `baler l -l`, `unzip -l` and `7z l`, to a file.
- **README claim check**: the zstd decompression rows on `zstd -T T` output, which is a
  single frame, compare `baler x` with `zstd -d`.

**Measurement.**
- **Load gate.** Before each group, the harness waits until the 1-minute load average is
  below 4, polling every 30 s. After 20 minutes it skips the group and records it as
  skipped.
- **Runs.** Within a group, tools run round-robin: one discarded warm-up round, then 5
  measured rounds. The report gives the median and the minimum.
- **Recorded per run:**
  - wall time;
  - user+sys CPU time;
  - peak RSS of the largest single process, from `wait4`;
  - output size;
  - the 1-minute load average just before the run;
  - "other cores", the average number of CPUs that other processes kept busy (`/proc/stat` busy time minus our own CPU time).
- **Verification.** The last run's output of every case is checked against the input's
  digest:
  - compressed files are decoded by the reference tool, which also checks compatibility;
  - archives are extracted by the reference extractor;
  - extracted trees are hashed file by file;
  - listings must name all 100,000 files.
- **Location.** Everything happens on tmpfs, with warm caches. This measures CPU and memory
  behaviour, not disk speed.

## Machine

*Results pending.* `run.sh` writes `machine-<stamp>.json` with the following:
- the CPU model and core and thread counts;
- memory, kernel, OS and CPU governor;
- the baler version and SHA-256;
- every tool's version;
- the dataset digests.

The intended machine has 8 physical cores, 16 threads, 53 GB of RAM and Linux 7.3. It is
shared, and other projects' builds often raise the load to 15–50. The gate guards against
this, but the per-run "load" and "other cores" columns should be read alongside every number.

## Results

*Results pending — not yet run.* The tables from `report.py` go here, with the summary
(baler against the fastest other tool, with speed-up ratios), the detailed tables per group
and the groups skipped because of load.

## Caveats

- The machine is shared. The gate only checks the load at the start of a group, so read the
  per-run load columns.
- tmpfs and warm caches mean the results show CPU-bound throughput. On a real disk, I/O
  narrows the differences for fast codecs.
- `src/` and `bin/` depend on the machine. The generated datasets (`small/`, `log.txt`,
  `rand.bin`) are identical everywhere.
- Peak RSS is the largest single process. For pipelines (`tar -I zstd`, `… | tar -x`) the
  processes' memory is not summed.
- baler's thread count is a maximum. Its zstd encoder deliberately uses physical cores only at
  levels 1–9; levels 10–19 use every logical CPU.
