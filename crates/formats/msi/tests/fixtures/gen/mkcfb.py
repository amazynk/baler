#!/usr/bin/env python3
"""Writes a small compound file (MS-CFB) for baler's tests.
usage: mkcfb.py OUT VERSION(3|4)
Tree: [5]SummaryInformation (small, mini stream), WordDocument (8000 bytes, regular sectors),
storage ObjectPool/_1234 with stream [1]Ole (small), stream big (30000 bytes), empty stream."""
import struct, sys

out, version = sys.argv[1], int(sys.argv[2])
shift = 9 if version == 3 else 12
ss = 1 << shift
FREE, END, FATSECT = 0xFFFFFFFF, 0xFFFFFFFE, 0xFFFFFFFD

def pattern(n, seed):
    x = seed; b = bytearray()
    for _ in range(n):
        x = (x * 1103515245 + 12345) & 0x7FFFFFFF
        b.append((x >> 16) & 0xFF)
    return bytes(b)

# (name, kind, data or children)
tree = [
    ("\x05SummaryInformation", 2, pattern(300, 1)),
    ("WordDocument", 2, pattern(8000, 2)),
    ("ObjectPool", 1, [("_1234", 1, [("\x01Ole", 2, pattern(20, 3)), ("CONTENTS", 2, pattern(5000, 4))])]),
    ("big", 2, pattern(30000, 5)),
    ("empty", 2, b""),
]

entries = []  # dicts
def add(name, kind, payload):
    e = dict(name=name, kind=kind, left=FREE, right=FREE, child=FREE, start=END, size=0, data=None)
    entries.append(e)
    idx = len(entries) - 1
    if kind == 2:
        e["data"] = payload; e["size"] = len(payload)
    else:
        kids = [add(*c) for c in payload]
        e["child"] = build(kids)
    return idx

def key(i):
    n = entries[i]["name"]
    return (len(n), n.upper())

def build(ids):
    ids = sorted(ids, key=key)
    if not ids: return FREE
    m = len(ids) // 2
    entries[ids[m]]["left"] = build(ids[:m])
    entries[ids[m]]["right"] = build(ids[m+1:])
    return ids[m]

entries.append(dict(name="Root Entry", kind=5, left=FREE, right=FREE, child=FREE, start=END, size=0, data=None))
kids = [add(*c) for c in tree]
entries[0]["child"] = build(kids)

sectors = []  # list of bytes
fat = {}
def alloc(data):
    if not data: return END
    n = (len(data) + ss - 1) // ss
    first = len(sectors)
    for i in range(n):
        sectors.append(data[i*ss:(i+1)*ss].ljust(ss, b"\0"))
        fat[first + i] = first + i + 1 if i < n - 1 else END
    return first

# mini stream
mini = bytearray(); minifat = []
for e in entries:
    if e["kind"] == 2 and 0 < e["size"] < 4096:
        start = len(mini) // 64
        n = (e["size"] + 63) // 64
        mini += e["data"].ljust(n * 64, b"\0")
        for i in range(n):
            minifat.append(start + i + 1 if i < n - 1 else END)
        e["start"] = start
for e in entries:
    if e["kind"] == 2 and e["size"] >= 4096:
        e["start"] = alloc(e["data"])
entries[0]["start"] = alloc(bytes(mini)); entries[0]["size"] = len(mini)
minifat_first = alloc(b"".join(struct.pack("<I", x) for x in minifat))
nminifat = (len(minifat) * 4 + ss - 1) // ss

def dirent(e):
    name = e["name"].encode("utf-16-le")
    b = name.ljust(64, b"\0")
    b += struct.pack("<HBB", len(name) + 2, e["kind"], 1)
    b += struct.pack("<III", e["left"], e["right"], e["child"])
    b += b"\0" * 16 + struct.pack("<I", 0)
    ft = 132000000000000000 if e["kind"] == 1 else 0  # 2019-04-18
    b += struct.pack("<QQ", ft, ft)
    b += struct.pack("<IQ", e["start"] if e["kind"] != 1 else 0, e["size"])
    assert len(b) == 128
    return b
dirdata = b"".join(dirent(e) for e in entries)
dirdata += b"\0" * ((-len(dirdata)) % ss)
# unused dir slots must be empty entries with FREE pointers
pad = (len(dirdata) // 128) - len(entries)
dirdata = b"".join(dirent(e) for e in entries) + (b"\0" * 64 + struct.pack("<HBB", 0, 0, 0) + struct.pack("<III", FREE, FREE, FREE) + b"\0" * 48) * pad
dir_first = alloc(dirdata)

# FAT sectors
per = ss // 4
nfat = 1
while (len(sectors) + nfat) > nfat * per: nfat += 1
fat_first = len(sectors)
for i in range(nfat): fat[fat_first + i] = FATSECT
table = [fat.get(i, FREE) for i in range(nfat * per)]
for i in range(nfat):
    sectors.append(b"".join(struct.pack("<I", x) for x in table[i*per:(i+1)*per]))
assert nfat <= 109

hdr = bytes([0xD0,0xCF,0x11,0xE0,0xA1,0xB1,0x1A,0xE1]) + b"\0"*16
hdr += struct.pack("<HHHHH", 0x3E, version, 0xFFFE, shift, 6) + b"\0"*6
hdr += struct.pack("<IIIIIIIII", (len(dirdata)//ss) if version == 4 else 0, nfat, dir_first, 0, 4096, minifat_first, nminifat, END, 0)
difat = [fat_first + i for i in range(nfat)] + [FREE] * (109 - nfat)
hdr += b"".join(struct.pack("<I", x) for x in difat)
assert len(hdr) == 512
hdr = hdr.ljust(ss, b"\0")
open(out, "wb").write(hdr + b"".join(sectors))
