#!/usr/bin/env python3
"""Leaves fast commits unreplayed in an ext4 journal, as the kernel does after a crash
(fast commits are only written by a mounted file system; nothing here mounts one).

Usage: ext_fast_commit.py IMAGE

IMAGE is an ext4 volume made with `mke2fs -t ext4 -b 1024 -O fast_commit,^metadata_csum
-J size=2` from a directory holding hello.txt ("hello world\\n"), other.txt, deep.txt
and two.bin (2 KiB). This marks it as needing recovery (the ext4 `needs_recovery` flag,
the journal's FAST_COMMIT feature, `s_start` at the first log block with no transaction
there) and fills the fast-commit area (the journal's last `s_num_fc_blks` blocks, the
first at `s_maxlen - s_num_fc_blks + 1`, as e2fsck and the kernel place it) with tags in
the kernel's format (fs/ext4/fast_commit.h): HEAD (the journal's next transaction ID),
then:
  - hello.txt's block replaced (ADD_RANGE to a new block holding "hello fast commit\\n",
    INODE with the new size);
  - a new file, fc_new.txt (INODE for a free inode, ADD_RANGE, CREAT in the root);
  - other.txt unlinked (UNLINK, INODE with no links);
  - a hard link `deep link.txt` to deep.txt (LINK, INODE with two links);
  - two.bin's second block punched out (DEL_RANGE: it reads as zeros);
each group ending in a TAIL with the CRC-32C (raw, seeded 0, chained from the HEAD) of
every tag up to the TAIL's tid. Then a group whose TAIL's CRC is wrong (renaming
hello.txt's inode away): replay must stop before it. `e2fsck -fy` on a copy replays it
(e2fsprogs 1.47 implements fast-commit replay); debugfs then shows what a reader must.
"""
import struct
import sys

TAG_ADD_RANGE, TAG_DEL_RANGE, TAG_CREAT, TAG_LINK, TAG_UNLINK, TAG_INODE, TAG_PAD, TAG_TAIL, TAG_HEAD = range(1, 10)
EXTENTS_FL = 0x80000


def crc32c_raw(crc, data):
    """CRC-32C without the inversions, as the kernel's crc32c() and e2fsprogs chain it."""
    for b in data:
        crc ^= b
        for _ in range(8):
            crc = (crc >> 1) ^ (0x82F63B78 if crc & 1 else 0)
    return crc


class Fs:
    def __init__(self, path):
        self.path = path
        self.d = bytearray(open(path, "rb").read())
        sb = self.sb = 1024
        self.bs = 1024 << struct.unpack_from("<I", self.d, sb + 24)[0]
        self.ipg = struct.unpack_from("<I", self.d, sb + 40)[0]
        self.isz = struct.unpack_from("<H", self.d, sb + 88)[0]
        self.desc = struct.unpack_from("<H", self.d, sb + 254)[0] or 32
        self.first_data = struct.unpack_from("<I", self.d, sb + 20)[0]

    def block(self, n):
        return self.d[n * self.bs : (n + 1) * self.bs]

    def put(self, n, data):
        self.d[n * self.bs : n * self.bs + len(data)] = data

    def inode_at(self, ino):
        g, i = divmod(ino - 1, self.ipg)
        gd = (self.first_data + 1) * self.bs + g * self.desc
        table = struct.unpack_from("<I", self.d, gd + 8)[0]
        if self.desc >= 64:
            table |= struct.unpack_from("<I", self.d, gd + 0x28)[0] << 32
        return table * self.bs + i * self.isz

    def inode(self, ino):
        at = self.inode_at(ino)
        return bytearray(self.d[at : at + self.isz])

    def extents(self, raw):
        """(logical, length, physical) of a depth-0 extent tree."""
        assert struct.unpack_from("<HHHH", raw, 40)[0] == 0xF30A
        n, depth = struct.unpack_from("<H", raw, 42)[0], struct.unpack_from("<H", raw, 46)[0]
        assert depth == 0, "only small files"
        out = []
        for k in range(n):
            lb, ln, hi, lo = struct.unpack_from("<IHHI", raw, 52 + 12 * k)
            out.append((lb, ln, (hi << 32) | lo))
        return out

    def lookup(self, name):
        """A name in the root directory: its inode number."""
        for _, ln, pb in self.extents(self.inode(2)):
            for b in range(pb, pb + ln):
                blk = self.block(b)
                p = 0
                while p + 8 <= len(blk):
                    ino, rec, nl = struct.unpack_from("<IHB", blk, p)
                    if rec < 8:
                        break
                    if ino and blk[p + 8 : p + 8 + nl] == name.encode():
                        return ino
                    p += rec
        raise KeyError(name)

    def used_blocks(self):
        used = set()
        # Everything mkfs placed: crude but enough here, the bitmaps of group 0 and 1.
        groups = (len(self.d) // self.bs - self.first_data + 8191) // 8192
        for g in range(groups):
            gd = (self.first_data + 1) * self.bs + g * self.desc
            bitmap = struct.unpack_from("<I", self.d, gd)[0]
            bm = self.block(bitmap)
            for i in range(8192):
                if bm[i // 8] >> (i % 8) & 1:
                    used.add(self.first_data + g * 8192 + i)
        return used

    def free_inode(self):
        gd = (self.first_data + 1) * self.bs
        bitmap = struct.unpack_from("<I", self.d, gd + 4)[0]
        bm = self.block(bitmap)
        first = struct.unpack_from("<I", self.d, self.sb + 84)[0]
        for i in range(first, self.ipg):
            if not bm[i // 8] >> (i % 8) & 1:
                return i + 1
        raise RuntimeError("no free inode")


def tag(t, value):
    return struct.pack("<HH", t, len(value)) + value


def extent(lblk, length, pblk):
    return struct.pack("<IHHI", lblk, length, pblk >> 32, pblk & 0xFFFFFFFF)


def inode_tag(ino, raw):
    extra = struct.unpack_from("<H", raw, 128)[0]
    return tag(TAG_INODE, struct.pack("<I", ino) + bytes(raw[: 128 + extra]))


def dentry(t, parent, ino, name):
    return tag(t, struct.pack("<II", parent, ino) + name.encode())


def main(path):
    fs = Fs(path)
    jino = struct.unpack_from("<I", fs.d, fs.sb + 0xE0)[0]
    jext = fs.extents(fs.inode(jino))

    def jblock(n):
        for lb, ln, pb in jext:
            if lb <= n < lb + ln:
                return pb + n - lb
        raise ValueError(n)

    jsb_at = jblock(0) * fs.bs
    maxlen, first, seq = struct.unpack_from(">III", fs.d, jsb_at + 0x10)
    nfc = struct.unpack_from(">I", fs.d, jsb_at + 0x54)[0] or 256
    fc_first = maxlen - nfc + 1

    used = fs.used_blocks()
    free = (b for b in range(fs.first_data + 100, len(fs.d) // fs.bs) if b not in used)

    tags = [tag(TAG_HEAD, struct.pack("<II", 0, seq))]
    groups = []

    # hello.txt: a new block with new contents, and its new size.
    hello = fs.lookup("hello.txt")
    raw = fs.inode(hello)
    text = b"hello fast commit\n"
    nb = next(free)
    fs.put(nb, text.ljust(fs.bs, b"\0"))
    struct.pack_into("<I", raw, 4, len(text))
    groups.append([tag(TAG_ADD_RANGE, struct.pack("<I", hello) + extent(0, 1, nb)),
                   inode_tag(hello, raw)])

    # A new file in the root.
    new = fs.free_inode()
    raw = bytearray(fs.inode(hello))
    raw[40:100] = bytes(60)  # replay keeps the on-disk i_block: it starts empty
    data = b"created by a fast commit\n"
    nb = next(free)
    fs.put(nb, data.ljust(fs.bs, b"\0"))
    struct.pack_into("<HHI", raw, 0, 0o100644, 0, len(data))
    struct.pack_into("<H", raw, 26, 1)
    struct.pack_into("<I", raw, 28, fs.bs // 512)
    struct.pack_into("<I", raw, 32, EXTENTS_FL)
    groups.append([inode_tag(new, raw),
                   tag(TAG_ADD_RANGE, struct.pack("<I", new) + extent(0, 1, nb)),
                   dentry(TAG_CREAT, 2, new, "fc_new.txt")])

    # other.txt unlinked.
    other = fs.lookup("other.txt")
    raw = fs.inode(other)
    struct.pack_into("<H", raw, 26, 0)
    groups.append([dentry(TAG_UNLINK, 2, other, "other.txt"), inode_tag(other, raw)])

    # A second name for deep.txt.
    deep = fs.lookup("deep.txt")
    raw = fs.inode(deep)
    struct.pack_into("<H", raw, 26, 2)
    groups.append([dentry(TAG_LINK, 2, deep, "deep link.txt"), inode_tag(deep, raw)])

    # two.bin's second block punched out.
    two = fs.lookup("two.bin")
    groups.append([tag(TAG_DEL_RANGE, struct.pack("<III", two, 1, 1)), inode_tag(two, fs.inode(two))])

    # Lay the tags out in fast-commit blocks (a tag never crosses a block: PAD fills the
    # rest), CRC chained over each group up to its TAIL's tid.
    blocks = []
    cur = bytearray()
    crc = 0

    def emit(t):
        nonlocal cur, crc
        if len(cur) + len(t) + 8 > fs.bs:
            pad = fs.bs - len(cur) - 4
            p = tag(TAG_PAD, bytes(pad))
            crc = crc32c_raw(crc, p)
            cur += p
            blocks.append(bytes(cur))
            cur = bytearray()
        crc = crc32c_raw(crc, t)
        cur += t

    def tail(good=True):
        nonlocal cur, crc
        head = struct.pack("<HHI", TAG_TAIL, 8, seq)
        crc = crc32c_raw(crc, head)
        cur += head + struct.pack("<I", crc if good else crc ^ 1)
        crc = 0

    emit(tags[0])
    for g in groups:
        for t in g:
            emit(t)
        tail()
    # A last group with a bad CRC: hello.txt's name would be removed by it.
    emit(dentry(TAG_UNLINK, 2, hello, "hello.txt"))
    tail(good=False)
    blocks.append(bytes(cur).ljust(fs.bs, b"\0"))
    assert len(blocks) <= nfc - 1
    for i, b in enumerate(blocks):
        fs.put(jblock(fc_first + i), b)

    # The journal: FAST_COMMIT on, a log starting at s_first with nothing in it, so the
    # next transaction ID (the fast commits' tid) is s_sequence.
    incompat = struct.unpack_from(">I", fs.d, jsb_at + 0x28)[0] | 0x20
    struct.pack_into(">I", fs.d, jsb_at + 0x28, incompat)
    struct.pack_into(">I", fs.d, jsb_at + 0x1C, first)
    fs.put(jblock(first), bytes(fs.bs))
    # ext4: needs_recovery.
    incompat = struct.unpack_from("<I", fs.d, fs.sb + 96)[0] | 0x4
    struct.pack_into("<I", fs.d, fs.sb + 96, incompat)
    open(path, "wb").write(fs.d)


if __name__ == "__main__":
    main(sys.argv[1])
