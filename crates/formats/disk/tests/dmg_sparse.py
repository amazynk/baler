#!/usr/bin/env python3
"""Writes a raw disk as a sparse image (`.sparseimage`), the way hdiutil lays one out.

Usage: dmg_sparse.py RAW OUT [SECTORS_PER_BAND]

A 4096-byte big-endian header (`sprs`, version 3, sectors per band, the disk's size in
sectors, then the band table at offset 64), followed by the stored bands. All-zero bands
are left out; the others are stored in reverse order, so the table's mapping matters.
Layout per libmodi's notes on Mac OS disk image types.
"""
import struct
import sys


def main(raw, out, per_band="64"):
    per_band = int(per_band)
    data = open(raw, "rb").read()
    band = per_band * 512
    data += bytes(-len(data) % 512)
    sectors = len(data) // 512
    bands = [i for i in range(0, (len(data) + band - 1) // band)
             if any(data[i * band : (i + 1) * band])]
    bands.reverse()
    assert len(bands) <= (4096 - 64) // 4
    head = bytearray(4096)
    struct.pack_into(">4sIIII", head, 0, b"sprs", 3, per_band, 1, sectors)
    struct.pack_into(">I", head, 32, sectors)
    body = bytearray()
    for i, b in enumerate(bands):
        struct.pack_into(">I", head, 64 + 4 * i, b + 1)
        body += data[b * band : (b + 1) * band].ljust(band, b"\0")
    open(out, "wb").write(head + body)


if __name__ == "__main__":
    main(*sys.argv[1:])
