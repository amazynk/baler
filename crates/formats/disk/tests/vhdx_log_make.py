#!/usr/bin/env python3
"""Gives a VHDX an unreplayed log, as Hyper-V leaves one after a crash (no tool here
writes one: qemu-img replays and empties logs, never leaves them).

Usage: vhdx_log_make.py IN.vhdx OUT.vhdx

Writes log entries into IN's log region and points the current header's LogGuid at them,
per [MS-VHDX] 2.3 (and QEMU's block/vhdx-log.c):
  - at log offset 0, a stale entry (an older sequence number) whose data descriptor would
    overwrite the first `hello world` sector with garbage: not part of the active
    sequence, so it must not be replayed;
  - from 64 KiB, the active sequence of three entries (sequence numbers 1000-1002, each
    one's Tail pointing at the first): a data descriptor rewriting the sector holding the
    first `hello world\\n` as `HELLO, LOG!\\n`; a zero descriptor clearing the 4 KiB
    sector at 16 KiB into big.bin's data (so inside the file); and a data descriptor past
    the end of the file, which grows it (LastFileOffset) without touching the disk;
  - after them, an entry with the next sequence number but another LogGuid (ignored).
Every entry has its CRC-32C; descriptors and data sectors carry the entry's sequence
number. The data blocks the log rewrites stay as they were in the file, so a reader
that ignores the log shows the old contents.
"""
import struct
import sys

SECTOR = 4096


def crc32c(data):
    table = crc32c.table
    crc = 0xFFFFFFFF
    for b in data:
        crc = table[(crc ^ b) & 0xFF] ^ (crc >> 8)
    return crc ^ 0xFFFFFFFF


crc32c.table = []
for _i in range(256):
    _c = _i
    for _ in range(8):
        _c = (_c >> 1) ^ (0x82F63B78 if _c & 1 else 0)
    crc32c.table.append(_c)

LOG_GUID = bytes(range(0xA0, 0xB0))


def entry(seq, tail, descs, flushed, last, guid=LOG_GUID):
    """One log entry: descs are ("data", file_offset, 4096 bytes) or ("zero", file_offset,
    length)."""
    data_descs = [d for d in descs if d[0] == "data"]
    desc_sectors = (len(descs) + 2 + 127) // 128
    length = (desc_sectors + len(data_descs)) * SECTOR
    out = bytearray(desc_sectors * SECTOR)
    struct.pack_into("<4sIIIQII16sQQ", out, 0, b"loge", 0, length, tail, seq, len(descs), 0,
                     guid, flushed, last)
    sectors = bytearray()
    for i, d in enumerate(descs):
        at = 64 + 32 * i
        if d[0] == "zero":
            struct.pack_into("<4sIQQQ", out, at, b"zero", 0, d[2], d[1], seq)
        else:
            block = d[2]
            assert len(block) == SECTOR
            struct.pack_into("<4sIQQQ", out, at, b"desc", struct.unpack("<I", block[4092:])[0],
                             struct.unpack("<Q", block[:8])[0], d[1], seq)
            sectors += struct.pack("<4sI", b"data", seq >> 32) + block[8:4092]
            sectors += struct.pack("<I", seq & 0xFFFFFFFF)
    out += sectors
    struct.pack_into("<I", out, 4, crc32c(out))
    return bytes(out)


def main(src, dst):
    d = bytearray(open(src, "rb").read())
    heads = [64 << 10, 128 << 10]
    cur = max(heads, key=lambda at: struct.unpack_from("<Q", d, at + 8)[0])
    log_len, log_off = struct.unpack_from("<IQ", d, cur + 68)
    hello = d.find(b"hello world\n")
    sector = hello // SECTOR * SECTOR
    new = bytearray(d[sector : sector + SECTOR])
    new[hello - sector : hello - sector + 12] = b"HELLO, LOG!\n"
    # big.bin's data: its first bytes are (i * 31) % 251 except every 7th.
    big = d.find(bytes((i * 31) % 251 for i in range(1, 7))) - 1
    assert hello > 0 and big > 0
    zero_at = (big + 16384) // SECTOR * SECTOR
    end = len(d)
    log = bytearray(log_len)
    stale = entry(990, 0, [("data", sector, b"\xEE" * SECTOR)], end, end)
    log[0 : len(stale)] = stale
    base = 64 << 10
    pos = base
    active = [
        [("data", sector, bytes(new))],
        [("zero", zero_at, SECTOR)],
        [("data", end, b"grown by the log".ljust(SECTOR, b"\0"))],
    ]
    last = end
    for i, descs in enumerate(active):
        if descs[0][1] >= last:
            last = descs[0][1] + SECTOR
        e = entry(1000 + i, base, descs, end, last)
        log[pos : pos + len(e)] = e
        pos += len(e)
    other = entry(1003, base, [("data", sector, b"\xDD" * SECTOR)], end, last, bytes(16))
    log[pos : pos + len(other)] = other
    d[log_off : log_off + log_len] = log
    h = bytearray(d[cur : cur + SECTOR])
    h[48:64] = LOG_GUID
    struct.pack_into("<I", h, 4, 0)
    struct.pack_into("<I", h, 4, crc32c(h))
    d[cur : cur + SECTOR] = h
    open(dst, "wb").write(d)


if __name__ == "__main__":
    main(*sys.argv[1:])
