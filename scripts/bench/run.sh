#!/usr/bin/env bash
# Reproducible baler benchmarks; see docs/benchmarks.md.
#
#   scripts/bench/run.sh [bench.py options]      e.g. --runs 5 --only 'single/log'
#
# Environment: BENCH_ROOT (default /dev/shm/baler-bench, should be tmpfs), BALER (default
# target/shared/release/baler, else target/release/baler). Builds the datasets on first use,
# then runs every group behind the load gate and writes
#   $BENCH_ROOT/results/results-<stamp>.jsonl   one record per run, verification and group
#   $BENCH_ROOT/results/machine-<stamp>.json    CPU, kernel, tool versions, dataset digests
# Turn them into tables with: python3 scripts/bench/report.py $BENCH_ROOT/results/results-<stamp>.jsonl
set -euo pipefail
here="$(cd "$(dirname "$0")" && pwd)"
repo="$(cd "$here/../.." && pwd)"
root="${BENCH_ROOT:-/dev/shm/baler-bench}"
baler="${BALER:-}"
if [[ -z "$baler" ]]; then
    for c in "$repo/target/shared/release/baler" "$repo/target/release/baler"; do
        [[ -x "$c" ]] && { baler="$c"; break; }
    done
fi
[[ -x "$baler" ]] || { echo "no baler binary; build with: cargo build --release -p baler-cli" >&2; exit 1; }
for t in zstd pigz gzip xz lz4 bzip2 7z tar bsdtar zip unzip rar unrar; do
    command -v "$t" >/dev/null || { echo "missing tool: $t" >&2; exit 1; }
done
mkdir -p "$root"
[[ -f "$root/data/manifest.json" ]] || python3 "$here/make-data.py" "$root/data"
exec python3 "$here/bench.py" --baler "$baler" --data "$root/data" --out "$root/work" \
    --results "$root/results" "$@"
