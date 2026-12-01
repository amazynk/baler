#!/usr/bin/env python3
"""Writes span1.cab, span2.cab, span3.cab: one cabinet set (no gcab or lcab is installed).

    python3 make_spanned.py        # in this directory

Layout, as Microsoft's FCI writes sets (a continued folder holds only the rest of the files
continued into it; new files start a new folder):

  span1.cab  folder A (MSZIP): a1.txt, a2.txt
             folder B (MSZIP): b1.bin, then b2.bin (CONTINUED_TO_NEXT); B's data: block 0
             and the first part of block 1 (cbUncomp 0, the block goes on in span2.cab)
  span2.cab  folder B: b2.bin (CONTINUED_PREV_AND_NEXT); the rest of block 1, block 2,
             and the first 10 bytes of block 3; CFDATA blocks carry 4 reserved bytes in
             this cabinet (cbCFData = 4)
  span3.cab  folder B: b2.bin (CONTINUED_FROM_PREV), the rest of block 3
             folder C (stored): c1.txt, sub\\c2.txt

MSZIP blocks are raw deflate from Python's zlib with the previous 32 KiB as preset
dictionary, behind `CK`. The contents are deterministic (a seeded generator).
"""

import random
import struct
import zlib

FRAME = 32768
SET_ID = 0x1234


def checksum(data, seed=0):
    n = len(data) // 4 * 4
    for i in range(0, n, 4):
        seed ^= struct.unpack_from("<I", data, i)[0]
    tail = 0
    for b in data[n:]:
        tail = (tail << 8) | b
    return seed ^ tail


def cfdata(payload, uncomp, reserve=0):
    head = struct.pack("<HH", len(payload), uncomp) + b"\0" * reserve
    csum = checksum(head, checksum(payload))
    return struct.pack("<I", csum) + head + payload


def mszip_blocks(data):
    out = []
    hist = b""
    for i in range(0, len(data), FRAME):
        chunk = data[i:i + FRAME]
        if hist:
            c = zlib.compressobj(9, zlib.DEFLATED, -15, zdict=hist[-FRAME:])
        else:
            c = zlib.compressobj(9, zlib.DEFLATED, -15)
        out.append((b"CK" + c.compress(chunk) + c.flush(), len(chunk)))
        hist += chunk
    return out


def text(seed, n):
    rnd = random.Random(seed)
    words = [b"cabinet", b"folder", b"spanning", b"block", b"MSZIP", b"set", b"baler"]
    out = bytearray()
    while len(out) < n:
        out += rnd.choice(words) + (b"\n" if rnd.random() < 0.1 else b" ")
    return bytes(out[:n])


def noisy(seed, n):
    rnd = random.Random(seed)
    # Half-compressible: runs of text and random bytes.
    out = bytearray()
    while len(out) < n:
        out += text(rnd.random(), 200) if rnd.random() < 0.5 else rnd.randbytes(150)
    return bytes(out[:n])


DATE = (2024 - 1980) << 9 | 5 << 5 | 17
TIME = 12 << 11 | 34 << 5 | 56 // 2


def cabinet(index, prev, nxt, folders, files, reserve=0):
    """folders: [(type, [cfdata bytes])]; files: [(name, size, offset, ifolder)]."""
    flags = (1 if prev else 0) | (2 if nxt else 0) | (4 if reserve else 0)
    head_len = 36 + (4 if reserve else 0)
    names = b""
    if prev:
        names += prev.encode() + b"\0" + b"Disk %d\0" % index
    if nxt:
        names += nxt.encode() + b"\0" + b"Disk %d\0" % (index + 2)
    folders_at = head_len + len(names)
    files_at = folders_at + 8 * len(folders)
    file_bytes = b"".join(
        struct.pack("<IIHHHH", size, off, ifold, DATE, TIME, 0x20) + name.encode() + b"\0"
        for name, size, off, ifold in files
    )
    data_at = files_at + len(file_bytes)
    folder_bytes = b""
    data = b""
    for ctype, blocks in folders:
        folder_bytes += struct.pack("<IHH", data_at + len(data), len(blocks), ctype)
        data += b"".join(blocks)
    total = data_at + len(data)
    head = b"MSCF" + struct.pack(
        "<IIIIIBBHHHHH", 0, total, 0, files_at, 0, 3, 1, len(folders), len(files), flags,
        SET_ID, index,
    )
    if reserve:
        head += struct.pack("<HBB", 0, 0, reserve)
    return head + names + folder_bytes + file_bytes + data


def main():
    a1, a2 = text(1, 3000), text(2, 5000)
    b1, b2 = noisy(3, 20000), noisy(4, 90000)
    c1, c2 = text(5, 1000), text(6, 700)

    fa = [cfdata(p, n) for p, n in mszip_blocks(a1 + a2)]
    fb = mszip_blocks(b1 + b2)
    assert len(fb) == 4
    (p0, n0), (p1, n1), (p2, n2), (p3, n3) = fb
    cut = len(p1) // 2
    span1 = cabinet(
        0, None, "span2.cab",
        [(1, fa), (1, [cfdata(p0, n0), cfdata(p1[:cut], 0)])],
        [("a1.txt", len(a1), 0, 0), ("a2.txt", len(a2), len(a1), 0),
         ("b1.bin", len(b1), 0, 1), ("b2.bin", len(b2), len(b1), 0xFFFE)],
    )
    span2 = cabinet(
        1, "span1.cab", "span3.cab",
        [(1, [cfdata(p1[cut:], n1, 4), cfdata(p2, n2, 4), cfdata(p3[:10], 0, 4)])],
        [("b2.bin", len(b2), len(b1), 0xFFFF)],
        reserve=4,
    )
    span3 = cabinet(
        2, "span2.cab", None,
        [(1, [cfdata(p3[10:], n3)]), (0, [cfdata(c1 + c2, len(c1 + c2))])],
        [("b2.bin", len(b2), len(b1), 0xFFFD), ("c1.txt", len(c1), 0, 1),
         ("sub\\c2.txt", len(c2), len(c1), 1)],
    )
    for name, data in [("span1.cab", span1), ("span2.cab", span2), ("span3.cab", span3)]:
        open(name, "wb").write(data)
    for name, data in [("a1.txt", a1), ("a2.txt", a2), ("b1.bin", b1), ("b2.bin", b2),
                       ("c1.txt", c1), ("sub/c2.txt", c2)]:
        print(f"{name} {len(data)} {zlib.crc32(data):08x}")


if __name__ == "__main__":
    main()
