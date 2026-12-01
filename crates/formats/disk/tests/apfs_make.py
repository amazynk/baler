#!/usr/bin/env python3
"""Builds a small APFS container from a directory, without mounting (no mkfs.apfs here).

Usage: apfs_make.py IMAGE SOURCE_DIR [VOLUMES]

VOLUMES is a comma-separated list of volume kinds (default `ci,cs,enc`), each optionally
followed by `+snap` for a volume with one snapshot (see `Volume.write`):
  ci   case-insensitive (hashed directory records, `j_drec_hashed_key_t`), named "Data";
  cs   case-sensitive, normalization-sensitive (plain `j_drec_key_t`), named "Plain";
  enc  a volume flagged as encrypted ("Locked"); its tree is written in the clear, so
       7-Zip lists it, but a reader must report it as encrypted.

Each readable volume holds SOURCE_DIR (files, directories, symlinks) plus what an APFS
reader must handle: a hard link (`dir/hardlink.txt` to `hello.txt`, with sibling
records), a sparse file (1 MiB hole, then data), extended attributes (an embedded
`user.comment` on hello.txt and a 6000-byte `user.big` kept in a data stream), and decmpfs
compressed files (zlib inline, zlib in the resource-fork stream over several 64 KiB
blocks, LZVN stored, LZFSE stored block). big.bin is split over two extents with a gap.

Layout per Apple's "Apple File System Reference": a container superblock in block 0 and
in a checkpoint descriptor area (with an empty checkpoint map), a physical container
object map, one volume superblock per volume, a physical object map per volume and a
virtual file-system B-tree (an index root over several leaves, so lookups go through the
object map). Every object carries a Fletcher-64 checksum. Checked with 7-Zip.
"""
import os
import struct
import sys
import unicodedata
import zlib

BS = 4096
BLOCKS = 1024
XID = 5
DESC_BASE, DESC_BLOCKS = 1, 8
DATA_BASE, DATA_BLOCKS = 9, 8
NOW = 1700000000 * 10**9

OBJ_PHYSICAL = 0x40000000
T_NXSB, T_BTREE, T_NODE, T_OMAP, T_CPM, T_FS, T_FSTREE = 0x80000001, 0x2, 0x3, 0xB, 0xC, 0xD, 0xE
T_SNAPMETATREE = 0x10
J_SNAP_METADATA, J_SNAP_NAME = 1, 11
# The snapshot of a `+snap` volume: taken at this (older) transaction.
SNAP_XID, SNAP_NAME = 3, "before update"
J_INODE, J_XATTR, J_SIBLING, J_DSTREAM_ID, J_EXTENT, J_DREC, J_SIBLING_MAP = 3, 4, 5, 6, 8, 9, 12
DT_DIR, DT_REG, DT_LNK = 4, 8, 10


def fletcher64(block):
    a = b = 0
    for (w,) in struct.iter_unpack("<I", block[8:]):
        a = (a + w) % 0xFFFFFFFF
        b = (b + a) % 0xFFFFFFFF
    c1 = 0xFFFFFFFF - (a + b) % 0xFFFFFFFF
    c2 = 0xFFFFFFFF - (a + c1) % 0xFFFFFFFF
    return (c2 << 32) | c1


def obj(oid, xid, otype, subtype, body):
    """An object block: header (checksum filled in), then `body` at offset 32."""
    b = bytearray(BS)
    struct.pack_into("<QQII", b, 8, oid, xid, otype, subtype)
    b[32 : 32 + len(body)] = body
    struct.pack_into("<Q", b, 0, fletcher64(b))
    return bytes(b)


def crc32c(data):
    crc = 0xFFFFFFFF
    for byte in data:
        crc ^= byte
        for _ in range(8):
            crc = (crc >> 1) ^ (0x82F63B78 if crc & 1 else 0)
    return crc ^ 0xFFFFFFFF


def name_hash(name, case_insensitive):
    """`j_drec_hashed_key_t`'s 22-bit hash, per the APFS reference: the name in NFD as
    UTF-32 (little-endian, without the terminating NUL), CRC-32C, complemented, low 22
    bits. Case-insensitive volumes also case-fold the name (full folding) before hashing,
    as Apple's implementation does (and the Linux driver and apfs-fuse); the reference
    leaves that step out."""
    s = unicodedata.normalize("NFD", name)
    if case_insensitive:
        s = unicodedata.normalize("NFD", s.casefold())
    return ~crc32c(s.encode("utf-32-le")) & 0x3FFFFF


class Image:
    def __init__(self):
        self.data = bytearray(BS * BLOCKS)
        self.next = DATA_BASE + DATA_BLOCKS

    def alloc(self, n=1):
        start = self.next
        self.next += n
        assert self.next < BLOCKS, "image too small"
        return start

    def put(self, block, data):
        self.data[block * BS : block * BS + len(data)] = data

    def store(self, data):
        """Stores bytes in a contiguous extent; returns its first block (0 if empty)."""
        if not data:
            return 0
        n = (len(data) + BS - 1) // BS
        start = self.alloc(n)
        self.put(start, data)
        return start


def node(records, level, root, fixed, info, otype, oid, subtype, xid=XID):
    """One B-tree node; records are (key, value) pairs in key order."""
    toc = bytearray()
    keys = bytearray()
    vals = bytearray()
    val_end = BS - 32 - 56 - (40 if root else 0)  # value area size measured from the toc
    for k, v in records:
        if not fixed:
            while len(keys) % 8:
                keys.append(0)
        koff = len(keys)
        keys += k
        # Values fill the area backwards from its end: the first ends there.
        pad = 0 if fixed else (-len(v)) % 8
        vals[0:0] = v + b"\0" * pad
        voff = len(vals)
        if fixed:
            toc += struct.pack("<HH", koff, voff)
        else:
            toc += struct.pack("<HHHH", koff, len(k), voff, len(v))
    flags = (1 if root else 0) | (2 if level == 0 else 0) | (4 if fixed else 0)
    body = bytearray(BS - 32)
    free = val_end - len(toc) - len(keys) - len(vals)
    assert free >= 0, "node overflow"
    struct.pack_into("<HHIHHHHHHHH", body, 0, flags, level, len(records), 0, len(toc),
                     len(keys), free, 0xFFFF, 0, 0xFFFF, 0)
    body[24 : 24 + len(toc)] = toc
    body[24 + len(toc) : 24 + len(toc) + len(keys)] = keys
    end = BS - 32 - (40 if root else 0)
    body[end - len(vals) : end] = vals
    if root:
        body[BS - 32 - 40 :] = info
    return obj(oid, xid, (T_BTREE if root else T_NODE) | otype, subtype, bytes(body))


def btree_info(fixed_kv, nkeys, nodes, longest_k, longest_v, flags):
    ks, vs = fixed_kv or (0, 0)
    return struct.pack("<IIIIIIQQ", flags, BS, ks, vs, longest_k, longest_v, nkeys, nodes)


def omap_tree(img, entries):
    """A one-node physical omap tree: entries (oid, paddr) or (oid, paddr, xid); returns
    its block."""
    entries = [e if len(e) == 3 else (*e, XID) for e in entries]
    recs = [(struct.pack("<QQ", oid, xid), struct.pack("<IIQ", 0, BS, paddr))
            for oid, paddr, xid in sorted(entries, key=lambda e: (e[0], e[2]))]
    block = img.alloc()
    info = btree_info((16, 16), len(recs), 1, 16, 16, 0x10 | 0x2)
    img.put(block, node(recs, 0, True, True, info, OBJ_PHYSICAL, block, T_OMAP))
    omap = img.alloc()
    body = struct.pack("<IIIIQQQQQ", 0, 0, OBJ_PHYSICAL | T_BTREE, OBJ_PHYSICAL | T_BTREE,
                       block, 0, 0, 0, 0)
    img.put(omap, obj(omap, XID, OBJ_PHYSICAL | T_OMAP, 0, body))
    return omap


class Volume:
    def __init__(self, img, kind, name):
        self.img = img
        self.kind = kind
        self.name = name
        self.ci = kind == "ci"
        self.records = []
        self.next_id = 16
        self.files = self.dirs = self.links = 0

    def new_id(self):
        self.next_id += 1
        return self.next_id - 1

    def key(self, oid, rtype, rest=b""):
        return struct.pack("<Q", oid | (rtype << 60)) + rest

    def inode(self, oid, parent, mode, nlink, size=None, private=None, flags=0, bsd=0,
              uncompressed=0, t=NOW, name=None):
        v = struct.pack("<QQQQQQQiIIIIIHHQ", parent, private or oid, t, t, t, t, flags,
                        nlink, 0, 0, bsd, 99, 20, mode, 0, uncompressed)
        fields = []
        if name is not None:
            fields.append((4, 2, name.encode() + b"\0"))
        if size is not None:
            alloced = (size + BS - 1) // BS * BS
            fields.append((8, 0x20, struct.pack("<QQQQQ", size, alloced, 0, size, 0)))
        if fields:
            head = struct.pack("<HH", len(fields), 0)
            data = b""
            for ty, fl, d in fields:
                head += struct.pack("<BBH", ty, fl, len(d))
                data += d + b"\0" * ((-len(d)) % 8)
            head = head[:2] + struct.pack("<H", len(data)) + head[4:]
            v += head + data
        self.records.append((self.key(oid, J_INODE), v))

    def drec(self, parent, name, oid, dtype, sibling=None):
        raw = name.encode() + b"\0"
        if self.kind == "cs":
            k = self.key(parent, J_DREC, struct.pack("<H", len(raw)) + raw)
        else:
            h = name_hash(name, self.ci)
            k = self.key(parent, J_DREC, struct.pack("<I", (h << 10) | len(raw)) + raw)
        v = struct.pack("<QQH", oid, NOW, dtype)
        if sibling is not None:
            v += struct.pack("<HH", 1, 8) + struct.pack("<BBH", 1, 0, 8) + struct.pack("<Q", sibling)
        self.records.append((k, v))

    def stream(self, oid, data, split=False, refcount=True):
        """Stores `data` as the extents of data stream `oid` (with a refcount record for a
        file's own stream)."""
        if refcount:
            self.records.append((self.key(oid, J_DSTREAM_ID), struct.pack("<I", 1)))
        if not data:
            return
        if split:
            half = (len(data) // 2 + BS - 1) // BS * BS
            parts = [(0, data[:half]), (half, data[half:])]
            self.img.alloc()  # a gap between the extents
        else:
            parts = [(0, data)]
        for logical, chunk in parts:
            start = self.img.store(chunk)
            length = (len(chunk) + BS - 1) // BS * BS
            self.extent(oid, logical, length, start)

    def extent(self, oid, logical, length, phys):
        self.records.append((self.key(oid, J_EXTENT, struct.pack("<Q", logical)),
                             struct.pack("<QQQ", length, phys, 0)))

    def xattr(self, oid, name, value, flags=0x2):
        raw = name.encode() + b"\0"
        k = self.key(oid, J_XATTR, struct.pack("<H", len(raw)) + raw)
        self.records.append((k, struct.pack("<HH", flags, len(value)) + value))

    def stream_xattr(self, oid, name, value):
        sid = self.new_id()
        self.stream(sid, value, refcount=False)
        dstream = struct.pack("<QQQQQ", len(value), (len(value) + BS - 1) // BS * BS, 0, 0, 0)
        self.xattr(oid, name, struct.pack("<Q", sid) + dstream, flags=0x1)

    def fill(self, source):
        self.inode(3, 1, 0o40755, 0)  # the private directory
        top = self.walk(source, 2)
        hello = self.hello
        extras = self.extras()
        self.inode(2, 1, 0o40755, top + extras)
        # The hard link: a second name for hello.txt, with sibling records for both.
        oid, parent, h_sib = hello
        d_sib = self.new_id()
        self.drec(self.dir_ids["dir"], "hardlink.txt", oid, DT_REG, sibling=d_sib)
        for sib, par, nm in ((h_sib, parent, "hello.txt"), (d_sib, self.dir_ids["dir"], "hardlink.txt")):
            raw = nm.encode() + b"\0"
            self.records.append((self.key(oid, J_SIBLING, struct.pack("<Q", sib)),
                                 struct.pack("<QH", par, len(raw)) + raw))
            self.records.append((self.key(sib, J_SIBLING_MAP), struct.pack("<Q", oid)))

    def walk(self, path, parent):
        self.dir_ids = getattr(self, "dir_ids", {})
        names = sorted(os.listdir(path))
        for name in names:
            p = os.path.join(path, name)
            st = os.lstat(p)
            t = int(st.st_mtime) * 10**9
            oid = self.new_id()
            if os.path.islink(p):
                self.inode(oid, parent, 0o120755, 1, t=t)
                self.xattr(oid, "com.apple.fs.symlink", os.readlink(p).encode() + b"\0", 0x6)
                self.drec(parent, name, oid, DT_LNK)
                self.links += 1
            elif os.path.isdir(p):
                n = self.walk(p, oid) + (1 if name == "dir" and parent == 2 else 0)
                self.inode(oid, parent, 0o40000 | (st.st_mode & 0o7777), n, t=t)
                self.drec(parent, name, oid, DT_DIR)
                self.dir_ids[name] = oid
                self.dirs += 1
            else:
                data = open(p, "rb").read()
                mode = 0o100000 | (st.st_mode & 0o7777)
                if name == "hello.txt" and parent == 2:
                    sib = self.new_id()
                    self.inode(oid, parent, mode, 2, size=len(data), t=t, name=name)
                    self.drec(parent, name, oid, DT_REG, sibling=sib)
                    self.hello = (oid, parent, sib)
                    self.xattr(oid, "user.comment", b"an embedded attribute")
                    self.stream_xattr(oid, "user.big", bytes(i * 7 % 256 for i in range(6000)))
                else:
                    self.inode(oid, parent, mode, 1, size=len(data), t=t)
                    self.drec(parent, name, oid, DT_REG)
                self.stream(oid, data, split=name == "big.bin")
                self.files += 1
        return len(names)

    def compressed(self, name, kind, size, inline=b"", rsrc=None):
        oid = self.new_id()
        self.inode(oid, 2, 0o100644, 1, bsd=0x20, flags=0x40000, uncompressed=size)
        self.drec(2, name, oid, DT_REG)
        self.xattr(oid, "com.apple.decmpfs", struct.pack("<IIQ", 0x636D7066, kind, size) + inline)
        if rsrc is not None:
            self.stream_xattr(oid, "com.apple.ResourceFork", rsrc)
        self.files += 1

    def extras(self):
        # A sparse file: a 1 MiB hole, then 4 bytes.
        oid = self.new_id()
        self.inode(oid, 2, 0o100644, 1, size=1048580, flags=0x200)
        self.drec(2, "sparse.bin", oid, DT_REG)
        self.records.append((self.key(oid, J_DSTREAM_ID), struct.pack("<I", 1)))
        self.extent(oid, 0, 1048576, 0)  # the hole: an extent without blocks
        self.extent(oid, 1048576, BS, self.img.store(b"tail"))
        # decmpfs type 3: zlib inline.
        text = b"".join(b"compressed line %d\n" % i for i in range(200))
        self.compressed("compressed_inline.txt", 3, len(text), zlib.compress(text, 9))
        # decmpfs type 4: zlib blocks in the resource fork (as hfsx_make.py lays it out).
        big = b"".join(b"resource fork line %06d\n" % i for i in range(7000))
        blobs = [zlib.compress(big[i : i + 65536], 9) for i in range(0, len(big), 65536)]
        table = struct.pack("<I", len(blobs))
        off = 4 + 8 * len(blobs)
        for b in blobs:
            table += struct.pack("<II", off, len(b))
            off += len(b)
        body = table + b"".join(blobs)
        rsrc = struct.pack(">IIII", 0x100, 0x100 + 4 + len(body), len(body) + 4, 0x32)
        rsrc += b"\0" * (0x100 - len(rsrc)) + struct.pack(">I", len(body)) + body
        rsrc += b"\0" * 24 + struct.pack(">HH", 0x1C, 0x32) + b"\0" * 22
        self.compressed("compressed_rsrc.txt", 4, len(big), rsrc=rsrc)
        # decmpfs type 7 (LZVN) with the stored marker, and type 11 (LZFSE) stored block.
        plain = b"stored as is\n"
        self.compressed("lzvn_stored.txt", 7, len(plain), b"\x06" + plain)
        words = b"lzfse stored block\n"
        self.compressed("lzfse.txt", 11, len(words),
                        b"bvx-" + struct.pack("<I", len(words)) + words + b"bvx$")
        return 5

    def sort_key(self, rec):
        k = rec[0]
        hdr = struct.unpack("<Q", k[:8])[0]
        oid, rtype = hdr & 0x0FFFFFFFFFFFFFFF, hdr >> 60
        if rtype == J_DREC and self.kind != "cs":
            (lh,) = struct.unpack("<I", k[8:12])
            return (oid, rtype, lh >> 10, k[12:])
        return (oid, rtype, 0, k[8:])

    def write(self, snapshot=None):
        """Writes the file-system tree, the volume's object map and superblock; returns
        the superblock's block. `snapshot` is a volume holding the tree as it was at
        SNAP_XID: its nodes share the live tree's virtual root, mapped by the object map
        at the older transaction, and the snapshot metadata tree names it."""
        omap, root_vid = self.write_tree(XID, root_vid=None)
        snap_meta = 0
        if snapshot is not None:
            snapshot.next_id = self.next_id
            old, _ = snapshot.write_tree(SNAP_XID, root_vid=root_vid)
            omap += [(vid, block, SNAP_XID) for vid, block in old]
            vol_omap = omap_tree(self.img, omap)
            sblock, _ = snapshot.superblock(vol_omap, root_vid, xid=SNAP_XID)
            snap_meta = self.snap_meta_tree(sblock)
            self.snapshots = 1
        else:
            vol_omap = omap_tree(self.img, omap)
        return self.superblock(vol_omap, root_vid, encrypted=self.kind == "enc",
                               snap_meta=snap_meta)

    def snap_meta_tree(self, sblock):
        """The physical snapshot metadata tree: `APFS_TYPE_SNAP_METADATA` (keyed by the
        snapshot's xid; the value points at the volume superblock as it was) and
        `APFS_TYPE_SNAP_NAME` (name to xid)."""
        raw = SNAP_NAME.encode() + b"\0"
        meta = (self.key(SNAP_XID, J_SNAP_METADATA),
                struct.pack("<QQQQQIIH", 0, sblock, NOW - 10**9, NOW - 10**9, 0, 0, 0,
                            len(raw)) + raw)
        name = (self.key(0x0FFFFFFFFFFFFFFF, J_SNAP_NAME, struct.pack("<H", len(raw)) + raw),
                struct.pack("<Q", SNAP_XID))
        recs = [meta, name]
        block = self.img.alloc()
        info = btree_info(None, 2, 1, max(len(k) for k, _ in recs),
                          max(len(v) for _, v in recs), 0)
        self.img.put(block, node(recs, 0, True, False, info, OBJ_PHYSICAL, block,
                                 T_SNAPMETATREE))
        return block

    def fill_snapshot(self):
        """The volume as the snapshot keeps it: hello.txt with older contents, a file
        deleted since, and a directory."""
        self.inode(3, 1, 0o40755, 0, t=NOW - 10**9)
        self.inode(2, 1, 0o40755, 3, t=NOW - 10**9)
        for name, data in (("hello.txt", b"hello from the snapshot\n"),
                           ("removed.txt", b"deleted after the snapshot\n")):
            oid = self.new_id()
            self.inode(oid, 2, 0o100644, 1, size=len(data), t=NOW - 10**9)
            self.drec(2, name, oid, DT_REG)
            self.stream(oid, data)
            self.files += 1
        d = self.new_id()
        self.inode(d, 2, 0o40755, 1, t=NOW - 10**9)
        self.drec(2, "old", d, DT_DIR)
        f = self.new_id()
        data = b"kept only in the snapshot\n"
        self.inode(f, d, 0o100600, 1, size=len(data), t=NOW - 10**9)
        self.drec(d, "notes.txt", f, DT_REG)
        self.stream(f, data)
        self.files += 1
        self.dirs += 1

    def write_tree(self, xid, root_vid=None):
        """Writes the file-system tree's nodes at transaction `xid`; returns the object
        map entries `(vid, block)` and the root's virtual id."""
        img = self.img
        recs = sorted(self.records, key=self.sort_key)
        # Leaves of at most ~2.5 KiB of records each, so there are several.
        leaves, cur, size = [], [], 0
        for k, v in recs:
            need = 8 + len(k) + len(v) + 16
            if cur and size + need > 2500:
                leaves.append(cur)
                cur, size = [], 0
            cur.append((k, v))
            size += need
        leaves.append(cur)
        omap = []
        index = []
        longest_k = max(len(k) for k, _ in recs)
        longest_v = max(len(v) for _, v in recs)
        for leaf in leaves:
            vid = self.new_id()
            block = img.alloc()
            img.put(block, node(leaf, 0, False, False, None, 0, vid, T_FSTREE, xid))
            omap.append((vid, block))
            index.append((leaf[0][0], struct.pack("<Q", vid)))
        root_vid = root_vid or self.new_id()
        root = img.alloc()
        info = btree_info(None, len(recs), len(leaves) + 1, longest_k, longest_v, 0)
        img.put(root, node(index, 1, True, False, info, 0, root_vid, T_FSTREE, xid))
        omap.append((root_vid, root))
        return omap, root_vid

    def superblock(self, omap, root_vid, encrypted=False, snap_meta=0, xid=XID):
        b = bytearray(BS - 32)
        incompat = {"ci": 0x1 | 0x8, "cs": 0, "enc": 0x8}[self.kind]
        struct.pack_into("<4sIQQQ", b, 0, b"APSB", 0, 0, 0, incompat)
        struct.pack_into("<IIIQQQQ", b, 116 - 32, 0x2, OBJ_PHYSICAL | 0x2, OBJ_PHYSICAL | 0x2,
                         omap, root_vid, 0, snap_meta)
        struct.pack_into("<QQQQQQ", b, 176 - 32, self.next_id, self.files, self.dirs, self.links,
                         0, getattr(self, "snapshots", 0))
        b[240 - 32 : 256 - 32] = bytes(range(16))
        struct.pack_into("<QQ", b, 256 - 32, NOW, 0 if encrypted else 1)
        b[272 - 32 : 272 - 32 + 15] = b"baler apfs_make"
        b[704 - 32 : 704 - 32 + len(self.name)] = self.name.encode()
        block = self.img.alloc()
        oid = getattr(self, "oid", None) or 1024 + block
        self.oid = oid
        self.img.put(block, obj(oid, xid, T_FS, 0, bytes(b)))
        return block, oid


def main(image, source, kinds="ci,cs,enc"):
    img = Image()
    vols = []
    names = {"ci": "Data", "cs": "Plain", "enc": "Locked"}
    for kind in kinds.split(","):
        kind, _, extra = kind.partition("+")
        v = Volume(img, kind, names[kind])
        # The encrypted volume's tree is left readable (a reader must not need it).
        v.fill(source)
        snapshot = None
        if extra == "snap":
            snapshot = Volume(img, kind, names[kind])
            snapshot.fill_snapshot()
        vols.append(v.write(snapshot))
    cmap = omap_tree(img, [(oid, block) for block, oid in vols])
    # The container superblock, in block 0 and (with an empty checkpoint map before it)
    # in the checkpoint descriptor area.
    total = img.next + 2
    b = bytearray(BS - 32)
    struct.pack_into("<4sIQQQQ", b, 0, b"NXSB", BS, total, 0, 0, 0x2)
    b[72 - 32 : 88 - 32] = bytes(range(16, 32))
    struct.pack_into("<QQIIQQIIIIII", b, 88 - 32, 4096, XID + 1, DESC_BLOCKS, DATA_BLOCKS,
                     DESC_BASE, DATA_BASE, 2, 0, 0, 2, 0, 0)
    struct.pack_into("<QQQII", b, 152 - 32, 0, cmap, 0, 0, 100)
    for i, (_, oid) in enumerate(vols):
        struct.pack_into("<Q", b, 184 - 32 + 8 * i, oid)
    sb = obj(1, XID, T_NXSB, 0, bytes(b))
    img.put(0, sb)
    img.put(DESC_BASE, obj(DESC_BASE, XID, OBJ_PHYSICAL | T_CPM, 0, struct.pack("<II", 1, 0)))
    img.put(DESC_BASE + 1, sb)
    # An older checkpoint's superblock that a reader must not prefer.
    old = bytearray(b)
    struct.pack_into("<Q", old, 160 - 32, 0)
    img.put(DESC_BASE + 2, obj(1, XID - 1, T_NXSB, 0, bytes(old)))
    open(image, "wb").write(img.data[: total * BS])


if __name__ == "__main__":
    main(*sys.argv[1:])
