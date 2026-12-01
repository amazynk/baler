#!/usr/bin/env bash
# Leaves committed transactions unreplayed in an ext3/ext4 journal, with e2fsprogs' debugfs
# (journal_open/journal_write/journal_close).
#
# Usage: ext_journal.sh IMAGE SOURCE_DIR TYPE [JOURNAL_OPEN_FLAGS] [MKE2FS_FEATURES]
#
# SOURCE_DIR must hold hello.txt ("hello world\n") and other.txt ("other file\n"). The
# journal gets, in order: (1) the root directory block with `hello.txt` renamed to
# `jello.txt`, and hello.txt's data block saying "JOURNALED!!\n"; (2) other.txt's block
# saying "REVOKED!!!!\n"; (3) a revoke record for that block; (4) the hello.txt block
# saying "UNCOMMITTED\n", never committed. A reader replaying correctly sees jello.txt
# with "JOURNALED!!\n" and other.txt unchanged.
set -euo pipefail
img=$1 src=$2 type=$3 jflags=${4:-} features=${5:-}
work=$(mktemp -d)
trap 'rm -rf -- "$work"' EXIT
mke2fs -q -F -t "$type" -b 1024 -N 64 ${features:+-O "$features"} -E root_owner=0:0 -d "$src" "$img" 4M
blk() { debugfs -R "bmap $1 0" "$img" 2>/dev/null; }
hello=$(blk /hello.txt) other=$(blk /other.txt) root=$(blk /)
block() {  # text -> a 1 KiB block holding it
    python3 -c 'import sys; sys.stdout.buffer.write(sys.argv[1].encode().ljust(1024, b"\0"))' "$1"
}
block 'JOURNALED!!
' > "$work/hello"
block 'REVOKED!!!!
' > "$work/other"
block 'UNCOMMITTED
' > "$work/late"
dd if="$img" bs=1024 skip="$root" count=1 status=none \
    | python3 -c 'import sys; d = sys.stdin.buffer.read(); sys.stdout.buffer.write(d.replace(b"hello.txt", b"jello.txt", 1))' \
    > "$work/root"
cat "$work/root" "$work/hello" > "$work/t1"
debugfs -w -f - "$img" >/dev/null 2>&1 <<CMDS
jo $jflags
jw -b $root,$hello $work/t1
jw -b $other $work/other
jw -r $other
jw -b $hello -c $work/late
jc
CMDS
dumpe2fs -h "$img" 2>/dev/null | grep -q needs_recovery
