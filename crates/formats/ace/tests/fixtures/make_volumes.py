#!/usr/bin/env python3
"""Writes a multi-volume ACE set from a single-volume archive, as WinAce lays one out (no
WinAce runs here): every volume starts with a main header carrying the multi-volume flag
and its volume number; the first member's data is cut into one piece per volume, each piece
behind a copy of the member's header with "continued from previous" / "continued in next"
flags and its own packed size; the remaining members follow in the last volume. Headers
keep the ACE CRC-16 (the low half of the inverted CRC-32 of the header body).

    python3 -I make_volumes.py SOURCE.ace OUT_BASE VOLUMES

writes OUT_BASE.ace, OUT_BASE.c00, OUT_BASE.c01 ... (VOLUMES files in all).
"""

import struct
import sys
import zlib

FLAG_ADDSIZE = 1
FLAG_MULTIVOLUME = 1 << 11
FLAG_CONTPREV = 1 << 12
FLAG_CONTNEXT = 1 << 13


def header(body):
    crc = (~zlib.crc32(body)) & 0xFFFF
    return struct.pack("<HH", crc, len(body)) + body


def records(data):
    """(body, payload) for every header of a single-volume archive."""
    pos = 0
    out = []
    while pos + 4 <= len(data):
        _, size = struct.unpack_from("<HH", data, pos)
        if size < 3:
            break
        body = data[pos + 4:pos + 4 + size]
        flags = struct.unpack_from("<H", body, 1)[0]
        add = struct.unpack_from("<I", body, 3)[0] if flags & FLAG_ADDSIZE else 0
        out.append((body, data[pos + 4 + size:pos + 4 + size + add]))
        pos += 4 + size + add
    return out


def main(source, base, count):
    recs = records(open(source, "rb").read())
    main_body, members = recs[0][0], recs[1:]
    if main_body[0] != 0 or not members:
        sys.exit("not a single-volume ACE archive with members")
    first_body, first_data = members[0]
    cut = [len(first_data) * i // count for i in range(count + 1)]
    for v in range(count):
        m = bytearray(main_body)
        flags = struct.unpack_from("<H", m, 1)[0] | FLAG_MULTIVOLUME
        struct.pack_into("<H", m, 1, flags)
        m[13] = v  # volume number
        out = header(bytes(m))
        f = bytearray(first_body)
        flags = struct.unpack_from("<H", f, 1)[0] & ~(FLAG_CONTPREV | FLAG_CONTNEXT)
        if v > 0:
            flags |= FLAG_CONTPREV
        if v < count - 1:
            flags |= FLAG_CONTNEXT
        struct.pack_into("<H", f, 1, flags)
        piece = first_data[cut[v]:cut[v + 1]]
        struct.pack_into("<I", f, 3, len(piece))  # packed size of this piece
        out += header(bytes(f)) + piece
        if v == count - 1:
            for body, payload in members[1:]:
                out += header(body) + payload
        ext = "ace" if v == 0 else "c%02d" % (v - 1)
        open("%s.%s" % (base, ext), "wb").write(out)


if __name__ == "__main__":
    if len(sys.argv) != 4:
        sys.exit(__doc__)
    main(sys.argv[1], sys.argv[2], int(sys.argv[3]))
