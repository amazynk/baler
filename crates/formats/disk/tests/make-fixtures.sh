#!/usr/bin/env bash
# Regenerates the disk-image test fixtures of baler's disk-image and file-system crates.
# Every image holds the same small tree (see `tree` below) and is stored gzip-compressed.
# Needs: genisoimage, xorriso, mksquashfs, mkfs.fat + mtools, mkfs.ext4 (mke2fs -d),
# mkntfs + ntfs-3g (FUSE, mounted as the current user), sfdisk, sgdisk, parted, qemu-img, qemu-io,
# python3 (with the `cryptography` package). Run from anywhere; writes into crates/formats/*/tests/fixtures.
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/../../../.." && pwd)"
WORK="$(mktemp -d)"
trap 'fusermount -u "$WORK/mnt" 2>/dev/null || true; rm -rf -- "$WORK"' EXIT
export SOURCE_DATE_EPOCH=1700000000 TZ=UTC

# The tree: text files, a 40000-byte binary, an empty file and directory, a long name with
# spaces, a non-ASCII name, symlinks, and modes.
tree() {
    local t="$1"
    mkdir -p "$t/dir/sub" "$t/empty_dir"
    printf 'hello world\n' > "$t/hello.txt"
    printf 'deep file\n' > "$t/dir/sub/deep.txt"
    python3 -c "
import random, sys
r = random.Random(1)
sys.stdout.buffer.write(bytes(r.getrandbits(8) if i % 7 == 0 else (i * 31) % 251 for i in range(40000)))
" > "$t/big.bin"
    printf 'with spaces\n' > "$t/Long File Name with spaces.txt"
    : > "$t/empty.txt"
    printf 'umlaut\n' > "$t/Ünïcødé.txt"
    chmod 640 "$t/dir/sub/deep.txt"
    chmod 755 "$t/hello.txt"
    if [ "${2:-links}" = links ]; then
        ln -s hello.txt "$t/link"
        ln -s ../../hello.txt "$t/dir/sub/uplink"
    fi
    find "$t" -exec touch -h -d @1700000000 {} +
}

out() { mkdir -p "$ROOT/crates/formats/$1/tests/fixtures"; gzip -9n -c "$2" > "$ROOT/crates/formats/$1/tests/fixtures/$3.gz"; }

# --- ISO 9660 -------------------------------------------------------------------------
tree "$WORK/iso"
head -c 2048 /dev/zero | tr '\0' 'B' > "$WORK/iso/boot.img"
genisoimage -quiet -R -J -V TESTISO -b boot.img -no-emul-boot -boot-load-size 4 -c boot.cat \
    -o "$WORK/rr_joliet.iso" "$WORK/iso"
rm "$WORK/iso/boot.img" "$WORK/iso/link" "$WORK/iso/dir/sub/uplink"
genisoimage -quiet -J -V JOLIET -o "$WORK/joliet.iso" "$WORK/iso"
genisoimage -quiet -V PLAIN -o "$WORK/plain.iso" "$WORK/iso"
for f in rr_joliet joliet plain; do out iso "$WORK/$f.iso" "$f.iso"; done

# --- FAT and exFAT ----------------------------------------------------------------------
tree "$WORK/fat" nolinks
# Code page 437 for short names (mtools defaults to 850): `ø` is not in it, so the
# non-ASCII name gets a long name, as Windows and Linux (codepage=437) would write.
printf 'default_codepage=437\n' > "$WORK/mtoolsrc"
mcopy_tree() {  # image, source dir
    MTOOLSRC="$WORK/mtoolsrc" MTOOLS_SKIP_CHECK=1 mcopy -s -m -i "$1" "$2"/* ::/
}
truncate -s 1440K "$WORK/fat12.img"
mkfs.fat -F 12 -n FAT12 -i 12345678 "$WORK/fat12.img" >/dev/null
mcopy_tree "$WORK/fat12.img" "$WORK/fat"
truncate -s 8M "$WORK/fat16.img"
mkfs.fat -F 16 -s 1 -n FAT16 -i 12345678 "$WORK/fat16.img" >/dev/null
mcopy_tree "$WORK/fat16.img" "$WORK/fat"
truncate -s 34M "$WORK/fat32.img"
mkfs.fat -F 32 -s 1 -n FAT32 -i 12345678 "$WORK/fat32.img" >/dev/null
mcopy_tree "$WORK/fat32.img" "$WORK/fat"
for f in fat12 fat16 fat32; do fsck.vfat -n "$WORK/$f.img" >/dev/null; out fat "$WORK/$f.img" "$f.img"; done
# Short names only, in code page 866 (Cyrillic names that fit 8.3 get no long name).
mkdir -p "$WORK/cp866/ПАПКА"
printf 'privet\n' > "$WORK/cp866/ПРИВЕТ.TXT"
printf 'doc\n' > "$WORK/cp866/ДОК.TXT"
printf 'inside\n' > "$WORK/cp866/ПАПКА/ФАЙЛ.TXT"
find "$WORK/cp866" -exec touch -h -d @1700000000 {} +
truncate -s 360K "$WORK/cp866.img"
mkfs.fat -F 12 -n CP866 -i 12345678 "$WORK/cp866.img" >/dev/null
printf 'default_codepage=866\n' > "$WORK/mtoolsrc866"
MTOOLSRC="$WORK/mtoolsrc866" MTOOLS_SKIP_CHECK=1 mcopy -s -m -i "$WORK/cp866.img" "$WORK/cp866"/* ::/
out fat "$WORK/cp866.img" cp866.img
truncate -s 4M "$WORK/exfat.img"
mkfs.exfat -q -c 4K -L EXFAT "$WORK/exfat.img" >/dev/null
python3 "$ROOT/crates/formats/disk/tests/exfat_fill.py" "$WORK/exfat.img" "$WORK/fat"
fsck.exfat -n "$WORK/exfat.img" >/dev/null
out fat "$WORK/exfat.img" exfat.img

# --- ext2/ext4 --------------------------------------------------------------------------
# Unix extras: a hard link, a sparse file (1 MiB hole, then data), a FIFO.
unix_extras() {
    ln "$1/hello.txt" "$1/dir/hardlink.txt"
    printf 'tail' | dd of="$1/sparse.bin" bs=1 seek=1048576 conv=notrunc status=none
    mkfifo "$1/fifo"
    find "$1" -exec touch -h -d @1700000000 {} +
}
tree "$WORK/ext"
unix_extras "$WORK/ext"
mke2fs -q -F -t ext2 -b 1024 -N 64 -E root_owner=0:0 -d "$WORK/ext" "$WORK/ext2.img" 4M
mke2fs -q -F -t ext4 -b 1024 -N 64 -E root_owner=0:0 -d "$WORK/ext" "$WORK/ext4.img" 4M
mke2fs -q -F -t ext4 -b 4096 -N 64 -O inline_data,^has_journal -E root_owner=0:0 -d "$WORK/ext" \
    "$WORK/ext4_inline.img" 4M
for f in ext2 ext4 ext4_inline; do e2fsck -fn "$WORK/$f.img" >/dev/null 2>&1; out ext "$WORK/$f.img" $f.img; done
# Unreplayed journals (ext_journal.sh, debugfs journal_write): no checksums, v3 checksums
# with 64-bit tags, v2 checksums. e2fsck -fy on a copy gives what a replay must show.
mkdir -p "$WORK/jsrc"
printf 'hello world\n' > "$WORK/jsrc/hello.txt"
printf 'other file\n' > "$WORK/jsrc/other.txt"
printf 'deep file\n' > "$WORK/jsrc/deep.txt"
find "$WORK/jsrc" -exec touch -h -d @1700000000 {} +
J="$ROOT/crates/formats/disk/tests/ext_journal.sh"
"$J" "$WORK/ext3_journal.img" "$WORK/jsrc" ext3
"$J" "$WORK/ext4_journal.img" "$WORK/jsrc" ext4 -c 64bit,metadata_csum
"$J" "$WORK/ext4_journal_v2.img" "$WORK/jsrc" ext4 "-c -v 2" metadata_csum
for f in ext3_journal ext4_journal ext4_journal_v2; do out ext "$WORK/$f.img" $f.img; done
# Unreplayed fast commits (ext_fast_commit.py): e2fsck -fy on a copy replays them.
mkdir -p "$WORK/fcsrc"
printf 'hello world\n' > "$WORK/fcsrc/hello.txt"
printf 'other file\n' > "$WORK/fcsrc/other.txt"
printf 'deep file\n' > "$WORK/fcsrc/deep.txt"
python3 -c "import sys; sys.stdout.buffer.write(b'A' * 1024 + b'B' * 1024)" > "$WORK/fcsrc/two.bin"
find "$WORK/fcsrc" -exec touch -h -d @1700000000 {} +
mke2fs -q -F -t ext4 -b 1024 -N 64 -O fast_commit,^metadata_csum -J size=2 -E root_owner=0:0 \
    -d "$WORK/fcsrc" "$WORK/ext4_fast_commit.img" 8M
python3 "$ROOT/crates/formats/disk/tests/ext_fast_commit.py" "$WORK/ext4_fast_commit.img"
out ext "$WORK/ext4_fast_commit.img" ext4_fast_commit.img

# --- NTFS -------------------------------------------------------------------------------
# mkntfs, then filled through an ntfs-3g FUSE mount: the tree (ntfs-3g writes its symlinks
# as Interix system files), an LZNT1-compressed directory, an alternate data stream, a
# hard link, a sparse file and a Windows symlink reparse point.
truncate -s 8M "$WORK/ntfs.img"
mkntfs -F -q -Q -c 4096 -L NTFS -U "$WORK/ntfs.img" >/dev/null 2>&1
mkdir -p "$WORK/mnt"
ntfs-3g -o streams_interface=windows "$WORK/ntfs.img" "$WORK/mnt"
tree "$WORK/ntfstree"
cp -a "$WORK/ntfstree/." "$WORK/mnt/"
mkdir "$WORK/mnt/comp"
setfattr -n system.ntfs_attrib_be -v 0x00000810 "$WORK/mnt/comp"
python3 - "$WORK/mnt" <<'PY'
import os, random, struct, sys
m = sys.argv[1]
r = random.Random(1)
open(f"{m}/comp/text.txt", "w").write("".join("line %d of compressible text\n" % i for i in range(5000)))
open(f"{m}/comp/mixed.bin", "wb").write(bytes(r.getrandbits(8) if i % 7 == 0 else (i * 31) % 251 for i in range(100000)))
os.link(f"{m}/hello.txt", f"{m}/dir/hardlink.txt")
open(f"{m}/hello.txt:myads", "w").write("stream data\n")
with open(f"{m}/sparse.bin", "wb") as f:
    f.seek(1048576)
    f.write(b"tail")
open(f"{m}/winlink", "w").close()
t = "hello.txt".encode("utf-16-le")
body = struct.pack("<HHHHI", 0, len(t), len(t), len(t), 1) + t + t
os.setxattr(f"{m}/winlink", "system.ntfs_reparse_data", struct.pack("<IHH", 0xA000000C, len(body), 0) + body)
PY
fusermount -u "$WORK/mnt"
ntfsfix -n "$WORK/ntfs.img" >/dev/null
out ntfs "$WORK/ntfs.img" ntfs.img

# --- SquashFS ---------------------------------------------------------------------------
# 4 KiB blocks so big.bin spans several blocks; the small files share fragments.
tree "$WORK/sq"
unix_extras "$WORK/sq"
for c in gzip lzma lzo lz4 xz zstd; do
    mksquashfs "$WORK/sq" "$WORK/$c.sqfs" -comp "$c" -b 4096 -noappend -quiet -all-root >/dev/null
    out squashfs "$WORK/$c.sqfs" "$c.sqfs"
done
# Extended attributes: user xattrs need a file system that keeps them (tmpfs does on Linux
# 6.6+; $WORK may not), so the tree is made in /dev/shm when possible.
XT="$(mktemp -d -p /dev/shm 2>/dev/null || mktemp -d -p "$WORK")"
mkdir -p "$XT/t/dir"
printf 'hello world\n' > "$XT/t/hello.txt"
printf 'twin\n' > "$XT/t/twin1.txt"
printf 'twin\n' > "$XT/t/twin2.txt"
ln -s hello.txt "$XT/t/link"
setfattr -n user.comment -v "a squashfs attribute" "$XT/t/hello.txt"
setfattr -n user.dir -v "on a directory" "$XT/t/dir"
big=$(python3 -c "print('v' * 300)")
setfattr -n user.shared -v "$big" "$XT/t/twin1.txt"
setfattr -n user.shared -v "$big" "$XT/t/twin2.txt"
setfattr -n user.bin -v 0x00ff10 "$XT/t/twin1.txt"
find "$XT/t" -exec touch -h -d @1700000000 {} +
mksquashfs "$XT/t" "$WORK/xattr.sqfs" -comp gzip -b 4096 -noappend -quiet -all-root >/dev/null
rm -rf -- "$XT"
out squashfs "$WORK/xattr.sqfs" xattr.sqfs

# --- HFSX and DMG -----------------------------------------------------------------------
# No tool here can fill an HFS+ volume without mounting it, so hfsx_make.py writes one
# (checked with fsck.hfsplus and 7-Zip); dmg_make.py wraps it in UDIF with every chunk type.
tree "$WORK/hfs"
rm "$WORK/hfs/dir/sub/uplink"
python3 "$ROOT/crates/formats/disk/tests/hfsx_make.py" "$WORK/hfsx.img" "$WORK/hfs"
fsck.hfsplus -fn "$WORK/hfsx.img" >/dev/null
out hfs "$WORK/hfsx.img" hfsx.img
# Directory hard links (Time Machine), with the link chains fsck.hfsplus checks; and a
# variant with a link cycle (which fsck rightly rejects).
python3 "$ROOT/crates/formats/disk/tests/hfsx_make.py" "$WORK/dirlinks.img" "$WORK/hfs" --dirlinks
fsck.hfsplus -fn "$WORK/dirlinks.img" >/dev/null
out hfs "$WORK/dirlinks.img" dirlinks.img
python3 "$ROOT/crates/formats/disk/tests/hfsx_make.py" "$WORK/dirlinks_loop.img" "$WORK/hfs" --loop
out hfs "$WORK/dirlinks_loop.img" dirlinks_loop.img
python3 "$ROOT/crates/formats/disk/tests/dmg_make.py" "$WORK/hfsx.img" "$WORK/hfsx.dmg" 2
out dmg "$WORK/hfsx.dmg" hfsx.dmg

# --- APFS -------------------------------------------------------------------------------
# No mkfs.apfs (or apfs-fuse) here, so apfs_make.py writes the container (checked with
# 7-Zip): three volumes (case-insensitive, case-sensitive, one flagged encrypted). A
# single-volume container also goes into a GPT partition of the APFS type, inside a DMG.
tree "$WORK/apfs"
python3 "$ROOT/crates/formats/disk/tests/apfs_make.py" "$WORK/apfs.img" "$WORK/apfs" ci,cs,enc
out apfs "$WORK/apfs.img" apfs.img
# One volume with a snapshot (older versions of objects in the object map, which 7-Zip
# refuses to open).
python3 "$ROOT/crates/formats/disk/tests/apfs_make.py" "$WORK/apfs_snap.img" "$WORK/apfs" ci+snap
out apfs "$WORK/apfs_snap.img" apfs_snap.img
python3 "$ROOT/crates/formats/disk/tests/apfs_make.py" "$WORK/apfs1.img" "$WORK/apfs" ci
apfs_sectors=$(( $(stat -c %s "$WORK/apfs1.img") / 512 ))
truncate -s $(( (apfs_sectors + 2048 + 64) * 512 )) "$WORK/apfs_gpt.img"
sgdisk -n "1:2048:$(( 2048 + apfs_sectors - 1 ))" -t 1:7C3457EF-0000-11AA-AA11-00306543ECAC \
    -c 1:Container "$WORK/apfs_gpt.img" >/dev/null
dd if="$WORK/apfs1.img" of="$WORK/apfs_gpt.img" bs=512 seek=2048 conv=notrunc status=none
python3 "$ROOT/crates/formats/disk/tests/dmg_make.py" "$WORK/apfs_gpt.img" "$WORK/apfs_gpt.dmg"
out dmg "$WORK/apfs_gpt.dmg" apfs_gpt.dmg

# --- Encrypted and sparse DMGs ------------------------------------------------------------
# No hdiutil here: a small FAT12 disk (two files) wrapped in UDIF, then encrypted the way
# `hdiutil create -encryption` does (dmg_encrypt.py, needs python3-cryptography), with
# AES-128 and AES-256; and the raw disk as a sparse image (dmg_sparse.py). The password is
# "baler secret". Sparse bundles (directories) are built by the tests themselves.
mkdir -p "$WORK/small/dir/sub"
printf 'hello world\n' > "$WORK/small/hello.txt"
printf 'deep file\n' > "$WORK/small/dir/sub/deep.txt"
find "$WORK/small" -exec touch -h -d @1700000000 {} +
truncate -s 360K "$WORK/small.img"
mkfs.fat -F 12 -n SECRET -i 12345678 "$WORK/small.img" >/dev/null
MTOOLSRC="$WORK/mtoolsrc" MTOOLS_SKIP_CHECK=1 mcopy -s -m -i "$WORK/small.img" "$WORK/small"/* ::/
python3 "$ROOT/crates/formats/disk/tests/dmg_make.py" "$WORK/small.img" "$WORK/small.dmg"
for bits in 128 256; do
    python3 "$ROOT/crates/formats/disk/tests/dmg_encrypt.py" "$WORK/small.dmg" "$WORK/aes$bits.dmg" \
        "baler secret" $bits
    out dmg "$WORK/aes$bits.dmg" "aes$bits.dmg"
done
# Version 1 (`cdsaencr`) encryption, over the UDIF image (padded before its trailer).
python3 "$ROOT/crates/formats/disk/tests/dmg_encrypt.py" "$WORK/small.dmg" "$WORK/v1.dmg" "baler secret" v1
out dmg "$WORK/v1.dmg" v1.dmg
# Pre-10.2 tables in a resource fork (7-Zip extracts the same disk), and a segmented image.
python3 "$ROOT/crates/formats/disk/tests/dmg_make.py" "$WORK/small.img" "$WORK/rsrc.dmg" 2 --rsrc
out dmg "$WORK/rsrc.dmg" rsrc.dmg
python3 "$ROOT/crates/formats/disk/tests/dmg_make.py" "$WORK/small.img" "$WORK/seg.dmg" --segments 3
for f in seg.dmg seg.002.dmgpart seg.003.dmgpart; do out dmg "$WORK/$f" "$f"; done
python3 "$ROOT/crates/formats/disk/tests/dmg_sparse.py" "$WORK/small.img" "$WORK/small.sparseimage" 64
out dmg "$WORK/small.sparseimage" small.sparseimage
out dmg "$WORK/small.img" small.img

# --- UDF --------------------------------------------------------------------------------
tree "$WORK/udf" nolinks
genisoimage -quiet -udf -R -J -V UDF -o "$WORK/udf.iso" "$WORK/udf"
out udf "$WORK/udf.iso" udf.iso
# Virtual partitions (CD-R/DVD-R): mkudffs is not installed (nor writes a VAT), so
# udf_vat_make.py writes them, with the old-style UDF 1.50 VAT and the UDF 2.01 one.
mkdir -p "$WORK/vat/dir/sub" "$WORK/vat/empty_dir"
printf 'hello world\n' > "$WORK/vat/hello.txt"
printf 'deep file\n' > "$WORK/vat/dir/sub/deep.txt"
printf 'umlaut\n' > "$WORK/vat/Ünïcødé.txt"
: > "$WORK/vat/empty.txt"
python3 -c "import sys; sys.stdout.buffer.write(bytes((i * 31) % 251 for i in range(40000)))" \
    > "$WORK/vat/big.bin"
for rev in 150 201; do
    python3 "$ROOT/crates/formats/disk/tests/udf_vat_make.py" "$WORK/vat$rev.img" "$WORK/vat" $rev
    out udf "$WORK/vat$rev.img" "vat$rev.img"
done

# --- Partition tables -------------------------------------------------------------------
tree "$WORK/part" nolinks
fat_part() {  # image, offset in sectors, size in KiB, label
    truncate -s "${3}K" "$WORK/p.img"
    mkfs.fat -F 12 -n "$4" -i 12345678 "$WORK/p.img" >/dev/null
    mcopy_tree "$WORK/p.img" "$WORK/part"
    dd if="$WORK/p.img" of="$1" bs=512 seek="$2" conv=notrunc status=none
    rm "$WORK/p.img"
}
# MBR: a FAT primary partition, an unknown one, and an extended partition with two
# logical FAT partitions.
truncate -s 8M "$WORK/mbr.img"
printf 'label: dos\nstart=2048,size=2048,type=1\nstart=4096,size=1024,type=da\nstart=6144,size=8192,type=5\nstart=8192,size=2048,type=1\nstart=12288,size=2048,type=1\n' \
    | sfdisk -q "$WORK/mbr.img"
fat_part "$WORK/mbr.img" 2048 1024 PRIMARY
fat_part "$WORK/mbr.img" 8192 1024 LOGICAL1
fat_part "$WORK/mbr.img" 12288 1024 LOGICAL2
out disk "$WORK/mbr.img" mbr.img
# GPT: a FAT partition and an ext2 one.
truncate -s 8M "$WORK/gpt.img"
sgdisk -n 1:2048:4095 -t 1:ef00 -c 1:EFI -n 2:4096:8191 -t 2:8300 -c 2:linux "$WORK/gpt.img" >/dev/null
fat_part "$WORK/gpt.img" 2048 1024 EFI
mke2fs -q -F -t ext2 -b 1024 -N 32 -E root_owner=0:0 -d "$WORK/part" "$WORK/p.img" 2M
dd if="$WORK/p.img" of="$WORK/gpt.img" bs=512 seek=4096 conv=notrunc status=none
rm "$WORK/p.img"
out disk "$WORK/gpt.img" gpt.img
# APM with one HFSX partition (a whole-disk DMG usually looks like this).
truncate -s 6M "$WORK/apm.img"
parted -s "$WORK/apm.img" mklabel mac mkpart hfs hfs+ 1MiB 5MiB
start=$(parted -s -m "$WORK/apm.img" unit s print | awk -F: '$5=="hfs" || $6=="hfs" {print $2}' | tr -d s | head -1)
start=${start:-2048}
dd if="$WORK/hfsx.img" of="$WORK/apm.img" bs=512 seek="$start" conv=notrunc status=none
out disk "$WORK/apm.img" apm.img

# --- VHD and VHDX -----------------------------------------------------------------------
qemu-img convert -q -f raw -O vpc -o subformat=fixed "$WORK/mbr.img" "$WORK/fixed.vhd"
qemu-img convert -q -f raw -O vpc -o subformat=dynamic "$WORK/mbr.img" "$WORK/dynamic.vhd"
qemu-img convert -q -f raw -O vhdx -o subformat=dynamic,block_size=1M "$WORK/gpt.img" "$WORK/dynamic.vhdx"
# Differencing disks over them (qemu-img cannot make VHD/VHDX children): child.vhd
# changes the first `hello world` sector, grandchild.vhd (a child of child.vhd) the first
# `deep file` one; child.vhdx changes `hello world` over dynamic.vhdx.
G="$ROOT/crates/formats/disk/tests/vhd_diff_make.py"
(cd "$WORK" && python3 "$G" vhd dynamic.vhd child.vhd "hello world
" "HELLO WORLD
" && python3 "$G" vhd child.vhd grandchild.vhd "deep file
" "DEEP FILE
" && python3 "$G" vhdx dynamic.vhdx child.vhdx "hello world
" "HELLO WORLD
")
# An unreplayed VHDX log (vhdx_log_make.py); qemu-img check -r all replays a copy to the
# disk baler must show.
python3 "$ROOT/crates/formats/disk/tests/vhdx_log_make.py" "$WORK/dynamic.vhdx" "$WORK/log.vhdx"
for f in fixed.vhd dynamic.vhd dynamic.vhdx child.vhd grandchild.vhd child.vhdx log.vhdx; do out vhd "$WORK/$f" "$f"; done

# --- VMDK, VDI and QCOW2 --------------------------------------------------------------
V="$WORK/vdisk"
mkdir -p "$V"
qemu-img convert -q -f raw -O qcow2 -o compat=1.1 "$WORK/mbr.img" "$V/plain.qcow2"
qemu-img convert -q -f raw -O qcow2 -o compat=0.10 "$WORK/mbr.img" "$V/v2.qcow2"
qemu-img convert -q -c -f raw -O qcow2 -o cluster_size=4096 "$WORK/gpt.img" "$V/zlib.qcow2"
qemu-img convert -q -c -f raw -O qcow2 -o cluster_size=4096,compression_type=zstd "$WORK/gpt.img" "$V/zstd.qcow2"
qemu-img convert -q -f raw -O vdi "$WORK/mbr.img" "$V/dynamic.vdi"
qemu-img convert -q -f raw -O vmdk "$WORK/mbr.img" "$V/sparse.vmdk"
qemu-img convert -q -f raw -O vmdk -o subformat=streamOptimized "$WORK/gpt.img" "$V/stream.vmdk"
qemu-img convert -q -f raw -O vmdk -o subformat=twoGbMaxExtentSparse "$WORK/gpt.img" "$V/split.vmdk"
# Children rewriting the sector of the first `hello world` with `hello child`.
python3 -c "
import sys
d = open(sys.argv[1], 'rb').read()
at = d.index(b'hello world\n')
s = bytearray(d[at:at + 512]); s[:12] = b'hello child\n'
open(sys.argv[2], 'wb').write(s)
print(at)" "$WORK/mbr.img" "$V/sector" > "$V/at"
(cd "$V" && qemu-img create -q -f qcow2 -b plain.qcow2 -F qcow2 child.qcow2 \
    && qemu-io -c "write -s sector $(cat at) 512" child.qcow2 >/dev/null \
    && qemu-img create -q -f vmdk -b sparse.vmdk -F vmdk snap.vmdk \
    && qemu-io -c "write -s sector $(cat at) 512" snap.vmdk >/dev/null)
for f in plain.qcow2 v2.qcow2 zlib.qcow2 zstd.qcow2 child.qcow2 dynamic.vdi sparse.vmdk \
    stream.vmdk split.vmdk split-s001.vmdk snap.vmdk; do out vdisk "$V/$f" "$f"; done
