#!/usr/bin/env python3
"""Adds files to an empty exFAT image made by mkfs.exfat, without mounting it.

Usage: exfat_fill.py IMAGE SOURCE_DIR

Regular files and directories only. Small files are stored contiguously (NoFatChain);
files larger than one cluster are FAT-chained and deliberately fragmented, so readers
have to follow the chain. The result passes `fsck.exfat -n`.
"""
import os
import struct
import sys


def main(image, source):
    f = open(image, "r+b")
    boot = f.read(512)
    assert boot[3:11] == b"EXFAT   "
    sector = 1 << boot[108]
    cluster = sector << boot[109]
    fat_off = struct.unpack_from("<I", boot, 80)[0] * sector
    heap = struct.unpack_from("<I", boot, 88)[0] * sector
    count = struct.unpack_from("<I", boot, 92)[0]
    root = struct.unpack_from("<I", boot, 96)[0]

    def coff(c):
        return heap + (c - 2) * cluster

    def read_fat(c):
        f.seek(fat_off + 4 * c)
        return struct.unpack("<I", f.read(4))[0]

    def write_fat(c, v):
        f.seek(fat_off + 4 * c)
        f.write(struct.pack("<I", v))

    # The allocation bitmap, from the root directory's 0x81 entry.
    f.seek(coff(root))
    rootdir = f.read(cluster)
    bitmap_cluster = bitmap_len = None
    root_end = None
    for i in range(0, cluster, 32):
        t = rootdir[i]
        if t == 0x81:
            bitmap_cluster, bitmap_len = struct.unpack_from("<IQ", rootdir, i + 20)
        if t == 0 and root_end is None:
            root_end = i
    f.seek(coff(bitmap_cluster))
    bitmap = bytearray(f.read(bitmap_len))

    def used(c):
        return bitmap[(c - 2) // 8] >> ((c - 2) % 8) & 1

    def take(c):
        bitmap[(c - 2) // 8] |= 1 << ((c - 2) % 8)

    def alloc(n, contiguous):
        """n clusters: one contiguous run, or every other free cluster (fragmented)."""
        if contiguous:
            for start in range(2, count + 2 - n + 1):
                if all(not used(c) for c in range(start, start + n)):
                    out = list(range(start, start + n))
                    break
        else:
            out, c = [], 2
            while len(out) < n:
                if not used(c):
                    out.append(c)
                    take(c)
                    c += 1  # leave a gap
                c += 1
        for c in out:
            take(c)
        return out

    upcase = lambda s: s.upper()

    def name_hash(name):
        h = 0
        for b in upcase(name).encode("utf-16-le"):
            h = (((h << 15) | (h >> 1)) & 0xFFFF) + b
            h &= 0xFFFF
        return h

    def entry_set(name, attr, first, length, contiguous, mtime):
        units = name.encode("utf-16-le")
        nlen = len(units) // 2
        names = (nlen + 14) // 15
        dos = dos_time(mtime)
        e = bytearray(32 * (2 + names))
        e[0] = 0x85
        e[1] = 1 + names
        struct.pack_into("<H", e, 4, attr)
        struct.pack_into("<III", e, 8, dos, dos, dos)
        s = 32
        e[s] = 0xC0
        e[s + 1] = 0x01 | (0x02 if contiguous else 0)
        e[s + 3] = nlen
        struct.pack_into("<H", e, s + 4, name_hash(name))
        struct.pack_into("<Q", e, s + 8, length)
        struct.pack_into("<I", e, s + 20, first)
        struct.pack_into("<Q", e, s + 24, length)
        for k in range(names):
            o = 64 + 32 * k
            e[o] = 0xC1
            chunk = units[30 * k : 30 * k + 30]
            e[o + 2 : o + 2 + len(chunk)] = chunk
        csum = 0
        for i, b in enumerate(e):
            if i in (2, 3):
                continue
            csum = ((((csum << 15) | (csum >> 1)) & 0xFFFF) + b) & 0xFFFF
        struct.pack_into("<H", e, 2, csum)
        return bytes(e)

    def store(data, fragmented):
        n = max(1, (len(data) + cluster - 1) // cluster)
        cl = alloc(n, not fragmented)
        for i, c in enumerate(cl):
            f.seek(coff(c))
            f.write(data[i * cluster : (i + 1) * cluster])
        if fragmented:
            for a, b in zip(cl, cl[1:]):
                write_fat(a, b)
            write_fat(cl[-1], 0xFFFFFFFF)
        return cl[0]

    def fill(path):
        """Returns the directory's entry sets."""
        out = b""
        for name in sorted(os.listdir(path)):
            p = os.path.join(path, name)
            st = os.lstat(p)
            if os.path.isdir(p):
                # Directories get at least one (zeroed) cluster, as Windows does.
                sub = fill(p)
                length = max(1, (len(sub) + cluster - 1) // cluster) * cluster
                first = store(sub + b"\0" * (length - len(sub)), False)
                out += entry_set(name, 0x10, first, length, True, st.st_mtime)
            elif os.path.isfile(p):
                data = open(p, "rb").read()
                if data:
                    frag = len(data) > cluster
                    first = store(data, frag)
                    out += entry_set(name, 0x20, first, len(data), not frag, st.st_mtime)
                else:
                    out += entry_set(name, 0x20, 0, 0, False, st.st_mtime)
        return out

    sets = fill(source)
    assert root_end + len(sets) <= cluster, "root directory needs more than one cluster"
    f.seek(coff(root) + root_end)
    f.write(sets)
    f.seek(coff(bitmap_cluster))
    f.write(bitmap)
    f.close()


def dos_time(t):
    import time

    tm = time.gmtime(t)
    date = ((tm.tm_year - 1980) << 9) | (tm.tm_mon << 5) | tm.tm_mday
    tod = (tm.tm_hour << 11) | (tm.tm_min << 5) | (tm.tm_sec // 2)
    return (date << 16) | tod


if __name__ == "__main__":
    main(sys.argv[1], sys.argv[2])
