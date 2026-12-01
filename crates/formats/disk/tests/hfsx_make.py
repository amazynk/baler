#!/usr/bin/env python3
"""Builds a small HFSX (case-sensitive HFS+) volume from a directory, without mounting.

Usage: hfsx_make.py IMAGE SOURCE_DIR [--dirlinks | --loop]

Writes regular files, directories and symlinks from SOURCE_DIR, then adds Mac-specific
cases baler must handle:
  - `compressed_inline.txt`: decmpfs type 3 (zlib, inline in the xattr);
  - `compressed_rsrc.txt`: decmpfs type 4 (zlib blocks in the resource fork, > 64 KiB);
  - `lzvn_stored.txt`: decmpfs type 7 with the "stored" marker;
  - `lzvn.txt`, `lzfse.txt`: decmpfs types 7 and 11 with tiny hand-made streams;
  - `withfork.txt`: a data fork plus a resource fork (Finder type TEXT/ttxt);
  - `big.bin` is split across two extents, the second in the extents-overflow B-tree
    when SPLIT_OVERFLOW is set (it is).
B-trees have one leaf node each. The result is checked with `fsck.hfsplus -fn` and 7-Zip.

With --dirlinks it also adds directory hard links as Time Machine writes them: a
directory inode `dir_<id>` in `.HFS+ Private Directory Data\r` (holding a file), and
two links to it (`fdrp`/`MACS` file records whose BSD
special field is the inode's ID): `/linkdir1` and `/dir/linkdir2`, with the bookkeeping
fsck.hfsplus checks (link chain, link count, first-link attribute, flags, folder counts);
`fsck.hfsplus -fn` finds it clean. --loop also puts a third link, `loop`, inside the
linked directory itself: a cycle, which HFS+ forbids (fsck reports it), for readers to
survive.
"""
import os
import struct
import sys
import time
import unicodedata
import zlib

BLOCK = 4096
CAT_NODE = 32768
SMALL_NODE = 4096
HFS_EPOCH = 2082844800


def be16(v):
    return struct.pack(">H", v)


def be32(v):
    return struct.pack(">I", v)


def mac_time(t):
    return int(t) + HFS_EPOCH


def hfs_name(name):
    # HFS+ stores decomposed Unicode.
    return unicodedata.normalize("NFD", name).encode("utf-16-be")


class Volume:
    def __init__(self, size):
        self.size = size
        self.blocks = size // BLOCK
        self.data = bytearray(size)
        self.next_block = 1
        self.used = set([0, self.blocks - 1])

    def alloc(self, nbytes):
        n = max(1, (nbytes + BLOCK - 1) // BLOCK)
        start = self.next_block
        self.next_block += n
        assert self.next_block < self.blocks - 1, "image too small"
        for b in range(start, start + n):
            self.used.add(b)
        return start, n

    def write(self, block, data):
        self.data[block * BLOCK : block * BLOCK + len(data)] = data

    def store(self, data):
        """Stores bytes in a contiguous extent; returns fork data (80 bytes)."""
        if not data:
            return fork(0, [])
        start, n = self.alloc(len(data))
        self.write(start, data)
        return fork(len(data), [(start, n)])


def fork(size, extents, clump=0):
    total = sum(n for _, n in extents)
    out = struct.pack(">QII", size, clump, total)
    for s, n in extents[:8]:
        out += struct.pack(">II", s, n)
    out += b"\0" * (80 - len(out))
    return out


def catalog_key(parent, name):
    n = hfs_name(name)
    return be16(6 + len(n)) + be32(parent) + be16(len(n) // 2) + n


def bsd(mode, owner_flags=0, special=0, owner=0, group=0):
    return be32(owner) + be32(group) + bytes([0, owner_flags]) + be16(mode) + be32(special)


def folder_record(fid, t, mode=0o40755, valence=0, subfolders=0, flags=0x10, owner_flags=0,
                  special=0, finder_flags=0):
    # Flag 0x10: the folder count (of subfolders) is kept in the last field.
    r = be16(1) + be16(flags) + be32(valence) + be32(fid)
    r += be32(mac_time(t)) * 5
    r += bsd(mode, owner_flags, special)
    r += b"\0" * 8 + be16(finder_flags) + b"\0" * 6 + b"\0" * 16 + be32(0) + be32(subfolders)
    assert len(r) == 88
    return r


def file_record(fid, t, mode, data_fork, rsrc_fork, ftype=b"\0" * 4, creator=b"\0" * 4,
                owner_flags=0, special=0, flags=0x2, finder_flags=0, next_link=0, prev_link=0):
    # With kHFSHasLinkChainMask (0x20) a link's BSD owner ID is the previous link's ID and
    # its group ID the next one's (hl_prevLinkID / hl_nextLinkID in Apple's hfs_format.h).
    r = be16(2) + be16(flags) + be32(0) + be32(fid)
    r += be32(mac_time(t)) * 5
    r += bsd(mode, owner_flags, special, owner=prev_link, group=next_link)
    r += ftype + creator + be16(finder_flags) + be32(0) + be16(0)
    r += b"\0" * 16
    r += be32(0) + be32(0)
    r += data_fork + rsrc_fork
    assert len(r) == 248, len(r)
    return r


def thread_record(kind, parent, name):
    n = hfs_name(name)
    return be16(kind) + be16(0) + be32(parent) + be16(len(n) // 2) + n


def node(kind, height, records, size):
    out = bytearray(size)
    out[0:14] = be32(0) + be32(0) + struct.pack(">bBHH", kind, height, len(records), 0)
    offsets = []
    p = 14
    for r in records:
        if len(r) % 2:
            r += b"\0"
        offsets.append(p)
        out[p : p + len(r)] = r
        p += len(r)
    offsets.append(p)
    assert p + 2 * len(offsets) <= size, "node overflow"
    for i, o in enumerate(offsets):
        out[size - 2 * (i + 1) : size - 2 * i] = be16(o)
    return bytes(out)


def btree(vol, records, node_size, max_key, compare, attributes):
    """A B-tree with a header node and (if there are records) one leaf; returns fork."""
    total = 2 if records else 1
    leaf = node(-1, 1, records, node_size) if records else None
    header = (
        be16(1 if records else 0)
        + be32(1 if records else 0)
        + be32(len(records))
        + be32(1 if records else 0)
        + be32(1 if records else 0)
        + be16(node_size)
        + be16(max_key)
        + be32(total)
        + be32(0)
        + be16(0)
        + be32(node_size)
        + bytes([0, compare])
        + be32(attributes)
        + b"\0" * 64
    )
    assert len(header) == 106
    map_len = node_size - 256
    bitmap = bytearray(map_len)
    bitmap[0] = 0xC0 if records else 0x80
    head = node(1, 0, [header, b"\0" * 128, bytes(bitmap)], node_size)
    data = head + (leaf or b"")
    return vol.store(data)


def main(image, source, dirlinks=False, loop=False):
    size = 4 << 20
    vol = Volume(size)
    now = 1700000000
    cat = []  # (key, data)
    attrs = []
    files = folders = 0
    next_id = [16]

    def new_id():
        next_id[0] += 1
        return next_id[0] - 1

    def add_folder(parent, name, fid, t, valence, subfolders, **kw):
        nonlocal folders
        cat.append((catalog_key(parent, name), folder_record(fid, t, valence=valence, subfolders=subfolders, **kw)))
        cat.append((catalog_key(fid, ""), thread_record(3, parent, name)))
        folders += 1

    def add_file(parent, name, rec):
        nonlocal files
        fid = struct.unpack(">I", rec[8:12])[0]
        cat.append((catalog_key(parent, name), rec))
        cat.append((catalog_key(fid, ""), thread_record(4, parent, name)))
        files += 1

    dir_ids = {}

    def walk(path, fid):
        names = sorted(os.listdir(path))
        for name in names:
            p = os.path.join(path, name)
            st = os.lstat(p)
            if os.path.islink(p):
                target = os.readlink(p).encode()
                add_file(fid, name, file_record(new_id(), st.st_mtime, 0o120755,
                                                vol.store(target), fork(0, []),
                                                b"slnk", b"rhap"))
            elif os.path.isdir(p):
                sub = new_id()
                dir_ids[name] = sub
                kids = os.listdir(p)
                dirs = sum(1 for k in kids if os.path.isdir(os.path.join(p, k)) and not os.path.islink(os.path.join(p, k)))
                # `dir` gets a directory link with --dirlinks.
                extra = 1 if dirlinks and name == "dir" and fid == 2 else 0
                add_folder(fid, name, sub, st.st_mtime, len(kids) + extra, dirs + extra,
                           flags=0x10 | (0x40 if extra else 0))
                walk(p, sub)
            else:
                data = open(p, "rb").read()
                if name == "big.bin":
                    # Two extents with a gap; the second goes to the overflow tree.
                    half = (len(data) // 2 + BLOCK - 1) // BLOCK * BLOCK
                    a, an = vol.alloc(half)
                    gap, _ = vol.alloc(BLOCK)
                    vol.used.discard(gap)
                    b, bn = vol.alloc(len(data) - half)
                    vol.write(a, data[:half])
                    vol.write(b, data[half:])
                    file_id = new_id()
                    df = fork(len(data), [(a, an)])
                    df = df[:12] + be32(an + bn) + df[16:]
                    overflow.append((file_id, an, (b, bn)))
                    add_file(fid, name, file_record(file_id, st.st_mtime, 0o100000 | (st.st_mode & 0o7777), df, fork(0, [])))
                else:
                    add_file(fid, name, file_record(new_id(), st.st_mtime,
                                                    0o100000 | (st.st_mode & 0o7777),
                                                    vol.store(data), fork(0, [])))

    overflow = []
    top = sorted(os.listdir(source))
    top_dirs = sum(1 for k in top if os.path.isdir(os.path.join(source, k)) and not os.path.islink(os.path.join(source, k)))
    # With --dirlinks the root also holds the private directory and a link (directory
    # links count as folders; their ancestors carry kHFSHasChildLinkMask, 0x40).
    add_folder(1, "HFSX", 2, now, len(top) + 6 + (2 if dirlinks else 0),
               top_dirs + (2 if dirlinks else 0), flags=0x10 | (0x40 if dirlinks else 0))
    walk(source, 2)

    # decmpfs type 3: zlib inline.
    text = b"".join(b"compressed line %d\n" % i for i in range(200))
    fid = new_id()
    attr = struct.pack("<IIQ", 0x636D7066, 3, len(text)) + zlib.compress(text, 9)
    attrs.append((fid, attr))
    add_file(2, "compressed_inline.txt", file_record(fid, now, 0o100644, fork(0, []), fork(0, []), owner_flags=0x20, flags=0x6))

    # decmpfs type 4: zlib blocks in the resource fork.
    big = b"".join(b"resource fork line %06d\n" % i for i in range(7000))
    chunks = [big[i : i + 65536] for i in range(0, len(big), 65536)]
    blobs = [zlib.compress(c, 9) for c in chunks]
    table = struct.pack("<I", len(blobs))
    off = 4 + 8 * len(blobs)
    for b in blobs:
        table += struct.pack("<II", off, len(b))
        off += len(b)
    body = table + b"".join(blobs)
    rsrc = be32(0x100) + be32(0x100 + 4 + len(body)) + be32(len(body) + 4) + be32(0x32)
    rsrc += b"\0" * (0x100 - len(rsrc)) + be32(len(body)) + body
    rsrc += b"\0" * 24 + be16(0x1C) + be16(0x32) + b"\0" * 22  # a minimal 0x32-byte resource map
    fid = new_id()
    attrs.append((fid, struct.pack("<IIQ", 0x636D7066, 4, len(big))))
    add_file(2, "compressed_rsrc.txt", file_record(fid, now, 0o100644, fork(0, []), vol.store(rsrc), owner_flags=0x20, flags=0x6))

    # decmpfs type 7 (LZVN) with the stored marker.
    plain = b"stored as is\n"
    fid = new_id()
    attrs.append((fid, struct.pack("<IIQ", 0x636D7066, 7, len(plain)) + b"\x06" + plain))
    add_file(2, "lzvn_stored.txt", file_record(fid, now, 0o100644, fork(0, []), fork(0, []), owner_flags=0x20, flags=0x6))

    # decmpfs type 7 with a real (literals-only) LZVN stream: a small-literal opcode
    # (0xE0 | n), the bytes, then the end-of-stream opcode 0x06 and its padding.
    words = b"lzvn literals\n"
    fid = new_id()
    lzvn = bytes([0xE0 | len(words)]) + words + b"\x06" + b"\0" * 7
    attrs.append((fid, struct.pack("<IIQ", 0x636D7066, 7, len(words)) + lzvn))
    add_file(2, "lzvn.txt", file_record(fid, now, 0o100644, fork(0, []), fork(0, []), owner_flags=0x20, flags=0x6))

    # decmpfs type 11: an LZFSE stream made of one stored (`bvx-`) block.
    words = b"lzfse stored block\n"
    fid = new_id()
    lzfse = b"bvx-" + struct.pack("<I", len(words)) + words + b"bvx$"
    attrs.append((fid, struct.pack("<IIQ", 0x636D7066, 11, len(words)) + lzfse))
    add_file(2, "lzfse.txt", file_record(fid, now, 0o100644, fork(0, []), fork(0, []), owner_flags=0x20, flags=0x6))

    if dirlinks:
        # Directory hard links as xnu writes them (hfs_link.c, hfs_vfsutils.c): the
        # private directory (sticky, r-x for all, immutable, invisible and name-locked),
        # the inode folder `dir_<id>` in it (kHFSHasLinkChainMask, its link count in the
        # BSD special field, its first link's ID in the `com.apple.system.hfs.firstlink`
        # attribute), and the links: alias files (`fdrp`/`MACS`, kIsAlias) chained through
        # their next/previous link IDs, the BSD special field naming the inode.
        private = new_id()
        add_folder(2, ".HFS+ Private Directory Data\r", private, now, 1, 1,
                   mode=0o41555, owner_flags=0x02, finder_flags=0x5000)
        target = new_id()
        links = [(2, "linkdir1"), (dir_ids["dir"], "linkdir2")]
        if loop:
            # The inode also holds a link to itself: a cycle HFS+ forbids (fsck.hfsplus
            # reports "Loop in directory hierarchy") and a reader must not follow.
            links.insert(0, (target, "loop"))
        link_ids = [new_id() for _ in links]
        add_folder(private, "dir_%d" % target, target, now, 1 + loop, int(loop),
                   flags=0x10 | 0x20 | 0x4 | (0x40 if loop else 0), special=len(links))
        add_file(target, "inside.txt", file_record(new_id(), now, 0o100644,
                                                   vol.store(b"inside a linked dir\n"), fork(0, [])))
        for i, ((parent, name), lid) in enumerate(zip(links, link_ids)):
            nxt = link_ids[i + 1] if i + 1 < len(links) else 0
            prev = link_ids[i - 1] if i else 0
            add_file(parent, name, file_record(lid, now, 0o100444, fork(0, []), fork(0, []),
                                               b"fdrp", b"MACS", special=target, owner_flags=0x02,
                                               flags=0x2 | 0x20, finder_flags=0x8000,
                                               next_link=nxt, prev_link=prev))
        attrs.append((target, b"%d\0" % link_ids[0], "com.apple.system.hfs.firstlink"))

    # Data and resource fork.
    fid = new_id()
    add_file(2, "withfork.txt", file_record(fid, now, 0o100644, vol.store(b"data fork\n"),
                                            vol.store(b"resource fork bytes"), b"TEXT", b"ttxt"))

    cat.sort(key=lambda r: (struct.unpack(">I", r[0][2:6])[0], r[0][8:]))
    cat_fork = btree(vol, [k + d for k, d in cat], CAT_NODE, 516, 0xBC, 6)

    attr_recs = []
    attrs = [a if len(a) == 3 else (*a, "com.apple.decmpfs") for a in attrs]
    for fid, value, aname in sorted(attrs, key=lambda a: (a[0], a[2].encode("utf-16-be"))):
        name = aname.encode("utf-16-be")
        key = be16(12 + len(name)) + be16(0) + be32(fid) + be32(0) + be16(len(name) // 2) + name
        data = be32(0x10) + be32(0) + be32(0) + be32(len(value)) + value
        attr_recs.append(key + data)
    attr_fork = btree(vol, attr_recs, SMALL_NODE, 266, 0, 6)

    ext_recs = []
    for file_id, start, (b, bn) in overflow:
        key = be16(10) + bytes([0, 0]) + be32(file_id) + be32(start)
        ext_recs.append(key + struct.pack(">II", b, bn) + b"\0" * 56)
    ext_fork = btree(vol, ext_recs, SMALL_NODE, 10, 0, 2)

    # Allocation bitmap (its own blocks included).
    bitmap_bytes = (vol.blocks + 7) // 8
    bstart, bn = vol.alloc(bitmap_bytes)
    bitmap = bytearray(bn * BLOCK)
    for b in vol.used:
        bitmap[b // 8] |= 0x80 >> (b % 8)
    vol.write(bstart, bitmap)
    alloc_fork = fork(bn * BLOCK, [(bstart, bn)])

    h = bytearray(512)
    h[0:2] = b"HX"
    h[2:4] = be16(5)
    h[4:8] = be32(0x100)
    h[8:12] = b"10.0"
    for at in (16, 20, 24, 28):
        h[at : at + 4] = be32(mac_time(now))
    h[32:36] = be32(files)
    h[36:40] = be32(folders - 1)
    h[40:44] = be32(BLOCK)
    h[44:48] = be32(vol.blocks)
    h[48:52] = be32(vol.blocks - len(vol.used))
    h[52:56] = be32(vol.next_block)
    h[56:60] = be32(BLOCK)
    h[60:64] = be32(BLOCK)
    h[64:68] = be32(next_id[0])
    h[72:80] = struct.pack(">Q", 1)
    h[112:192] = alloc_fork
    h[192:272] = ext_fork
    h[272:352] = cat_fork
    h[352:432] = attr_fork[:8] + be32(BLOCK) + attr_fork[12:]
    vol.data[1024:1536] = h
    vol.data[size - 1024 : size - 512] = h
    open(image, "wb").write(vol.data)


if __name__ == "__main__":
    main(sys.argv[1], sys.argv[2], "--dirlinks" in sys.argv[3:] or "--loop" in sys.argv[3:],
         "--loop" in sys.argv[3:])
