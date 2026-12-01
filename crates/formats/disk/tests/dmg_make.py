#!/usr/bin/env python3
"""Wraps a raw disk image in a UDIF disk image (.dmg), the way hdiutil lays one out.

Usage: dmg_make.py RAW OUT [TABLES] [--rsrc] [--segments N]

The disk is split into TABLES `blkx` tables (default 1), each into chunks of 64 sectors.
All-zero chunks are stored as zero chunks; the others cycle through raw, zlib, bzip2,
ADC (literal runs only), LZFSE (one stored `bvx-` block) and XZ, so a reader has to
handle every chunk type. Checked with 7-Zip.

--rsrc stores the tables the pre-10.2 way: no XML property list (the `koly` XML length
is 0) but a classic Mac resource fork after the data fork (RsrcForkOffset/Length),
holding one `blkx` resource per table (each a `mish` table behind its 4-byte length),
with a resource map naming them, as 7-Zip's DmgHandler reads it.

--segments N writes a segmented image as `hdiutil segment` does: OUT holds the first
part of the data fork, the property list and a `koly` trailer; OUT's stem plus
`.002.dmgpart`, `.003.dmgpart` ... the rest of the data fork, each with its own trailer.
Every trailer has the segment number (1-based), the segment count, the set's segment ID
(one UUID for all parts) and RunningDataForkOffset (where its part starts in the whole
data fork); chunk offsets in the tables are offsets in that whole data fork.
"""
import base64
import bz2
import lzma
import struct
import sys
import zlib

SECTOR = 512
CHUNK = 64

COPY, ZERO, ADC, ZLIB, BZIP2, LZFSE, XZ, END = 1, 2, 0x80000004, 0x80000005, 0x80000006, 0x80000007, 0x80000008, 0xFFFFFFFF


def adc(data):
    out = bytearray()
    for i in range(0, len(data), 128):
        part = data[i : i + 128]
        out.append(0x80 | (len(part) - 1))
        out += part
    return bytes(out)


def lzfse(data):
    return b"bvx-" + struct.pack("<I", len(data)) + data + b"bvx$"


CODECS = [
    (COPY, lambda d: d),
    (ZLIB, lambda d: zlib.compress(d, 9)),
    (BZIP2, lambda d: bz2.compress(d, 9)),
    (ADC, adc),
    (LZFSE, lzfse),
    (XZ, lambda d: lzma.compress(d, format=lzma.FORMAT_XZ)),
]


def mish(first, count, chunks):
    h = b"mish" + struct.pack(">IQQQII", 1, first, count, 0, 0, len(chunks))
    h += b"\0" * 24 + struct.pack(">II", 0, 0) + b"\0" * 128
    h += struct.pack(">I", len(chunks))
    assert len(h) == 204
    for kind, sector, n, off, length in chunks:
        h += struct.pack(">IIQQQQ", kind, 0, sector, n, off, length)
    return h


def resource_fork(blkx):
    """A classic resource fork with one `blkx` resource per table: the 16-byte header,
    the data (each resource behind its length), then the map: a copy of the header,
    handle and attributes, the type list (one type) and its reference list, and names."""
    data = bytearray()
    refs = bytearray()
    names = bytearray()
    for i, m in blkx:
        refs += struct.pack(">hHI", i, len(names), (0x50 << 24) | len(data)) + b"\0" * 4
        name = b"part %d" % i
        names += bytes([len(name)]) + name
        data += struct.pack(">I", len(m)) + m
    type_list = struct.pack(">H", 0) + b"blkx" + struct.pack(">HH", len(blkx) - 1, 2 + 8)
    map_ = bytearray(16) + b"\0" * 6 + struct.pack(">HHH", 0, 0x1C, 0x1C + len(type_list) + len(refs))
    map_ += type_list + refs + names
    header = struct.pack(">IIII", 0x100, 0x100 + len(data), len(data), len(map_))
    map_[0:16] = header
    return header + b"\0" * (0x100 - 16) + bytes(data) + bytes(map_)


def koly(sectors, run=0, fork_len=0, xml=(0, 0), rsrc=(0, 0), segment=(1, 1), uuid=bytes(16)):
    k = bytearray(512)
    k[0:4] = b"koly"
    struct.pack_into(">III", k, 4, 4, 512, 1)
    struct.pack_into(">QQQ", k, 16, run, 0, fork_len)
    struct.pack_into(">QQ", k, 40, *rsrc)
    struct.pack_into(">II", k, 56, *segment)
    k[64:80] = uuid
    struct.pack_into(">QQ", k, 216, *xml)
    struct.pack_into(">II", k, 352, 0, 0)
    struct.pack_into(">IQ", k, 488, 1, sectors)
    return bytes(k)


def main(raw_path, out_path, tables=1, rsrc=False, segments=1):
    raw = open(raw_path, "rb").read()
    assert len(raw) % SECTOR == 0
    sectors = len(raw) // SECTOR
    data = bytearray()
    blkx = []
    per = (sectors + tables - 1) // tables
    turn = 0
    for t in range(tables):
        first = t * per
        count = min(per, sectors - first)
        chunks = []
        for s in range(0, count, CHUNK):
            n = min(CHUNK, count - s)
            piece = raw[(first + s) * SECTOR : (first + s + n) * SECTOR]
            if not any(piece):
                chunks.append((ZERO, s, n, len(data), 0))
                continue
            kind, enc = CODECS[turn % len(CODECS)]
            turn += 1
            blob = enc(piece)
            chunks.append((kind, s, n, len(data), len(blob)))
            data += blob
        chunks.append((END, count, 0, len(data), 0))
        blkx.append((t, mish(first, count, chunks)))
    entries = "".join(
        f"""<dict><key>Attributes</key><string>0x0050</string>
<key>CFName</key><string>part {i}</string>
<key>Data</key><data>{base64.encodebytes(m).decode()}</data>
<key>ID</key><string>{i}</string>
<key>Name</key><string>part {i}</string></dict>
"""
        for i, m in blkx
    )
    plist = f"""<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
<key>resource-fork</key>
<dict>
<key>blkx</key>
<array>
{entries}</array>
</dict>
</dict>
</plist>
""".encode()
    if rsrc:
        fork = resource_fork(blkx)
        trailer = koly(sectors, fork_len=len(data), rsrc=(len(data), len(fork)))
        open(out_path, "wb").write(bytes(data) + fork + trailer)
        return
    if segments > 1:
        uuid = bytes(range(0x40, 0x50))
        cut = [len(data) * i // segments for i in range(segments + 1)]
        stem = out_path[:-4] if out_path.endswith(".dmg") else out_path
        for n in range(segments):
            part = bytes(data[cut[n] : cut[n + 1]])
            meta = plist if n == 0 else b""
            trailer = koly(sectors, run=cut[n], fork_len=len(part),
                           xml=(len(part), len(meta)) if meta else (0, 0),
                           segment=(n + 1, segments), uuid=uuid)
            path = out_path if n == 0 else f"{stem}.{n + 1:03}.dmgpart"
            open(path, "wb").write(part + meta + trailer)
        return
    trailer = koly(sectors, fork_len=len(data), xml=(len(data), len(plist)))
    open(out_path, "wb").write(bytes(data) + plist + trailer)


if __name__ == "__main__":
    args = [a for a in sys.argv[1:] if not a.startswith("--")]
    flags = sys.argv[1:]
    segs = int(flags[flags.index("--segments") + 1]) if "--segments" in flags else 1
    if "--segments" in flags:
        args.remove(str(segs))
    main(args[0], args[1], int(args[2]) if len(args) > 2 else 1, "--rsrc" in flags, segs)
