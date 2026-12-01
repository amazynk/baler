"""Independent listing of an MPQ (zlib/bzip2 members only), for cross-checking the
Rust reader on real archives: prints name, size, CRC32 and MD5 of every member and
checks them against `(attributes)`. Run with `python3 -I check_replay.py FILE`."""

import bz2
import hashlib
import os
import struct
import sys
import zlib

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from mpqgen import hash_string, file_key, M32, CRYPT


def decrypt(data, key):
    n = len(data) // 4
    words = list(struct.unpack('<%dI' % n, data[:n * 4]))
    seed = 0xEEEEEEEE
    for i, w in enumerate(words):
        seed = (seed + CRYPT[0x400 + (key & 0xFF)]) & M32
        plain = w ^ ((key + seed) & M32)
        words[i] = plain
        key = ((((~key) << 21) & M32) + 0x11111111 & M32) | (key >> 11)
        seed = (plain + seed + (seed << 5) + 3) & M32
    return struct.pack('<%dI' % n, *words) + data[n * 4:]


def unpack(chunk, size):
    if len(chunk) >= size:
        return chunk[:size]
    mask, body = chunk[0], chunk[1:]
    if mask == 0x10:
        return bz2.decompress(body)
    if mask == 0x02:
        return zlib.decompress(body)
    raise ValueError('mask %#x' % mask)


def main(path):
    data = open(path, 'rb').read()
    base = 0
    if data[:4] == b'MPQ\x1b':
        base = struct.unpack_from('<I', data, 8)[0]
    assert data[base:base + 4] == b'MPQ\x1a'
    _, _, _, shift, hpos, bpos, hcount, bcount = struct.unpack_from('<IIHHIIII', data, base + 4)
    sector = 512 << shift
    hashes = decrypt(data[base + hpos:base + hpos + hcount * 16], hash_string('(hash table)', 3))
    blocks = decrypt(data[base + bpos:base + bpos + bcount * 16], hash_string('(block table)', 3))
    blocks = [struct.unpack_from('<IIII', blocks, i * 16) for i in range(bcount)]
    slots = {}
    for i in range(hcount):
        a, b, _, _, block = struct.unpack_from('<IIHHI', hashes, i * 16)
        if block < 0xFFFFFFFE:
            slots[(a, b)] = block

    def read(name):
        block = slots[(hash_string(name, 1), hash_string(name, 2))]
        off, packed, size, flags = blocks[block]
        raw = data[base + off:base + off + packed]
        key = file_key(name, off, size, flags & 0x20000) if flags & 0x10000 else None
        if flags & 0x1000000:
            if key is not None:
                raw = decrypt(raw, key)
            return block, unpack(raw, size)
        n = (size + sector - 1) // sector
        if not flags & 0x200:
            return block, raw[:size]
        table = raw[:(n + 1) * 4]
        if key is not None:
            table = decrypt(table, (key - 1) & M32)
        offs = struct.unpack('<%dI' % (n + 1), table)
        out = b''
        for i in range(n):
            chunk = raw[offs[i]:offs[i + 1]]
            if key is not None:
                chunk = decrypt(chunk, (key + i) & M32)
            out += unpack(chunk, min(sector, size - i * sector))
        return block, out

    names = [n for n in read('(listfile)')[1].decode().replace('\r', '').split('\n') if n]
    _, attrs = read('(attributes)')
    version, aflags = struct.unpack_from('<II', attrs, 0)
    crcs = struct.unpack_from('<%dI' % bcount, attrs, 8) if aflags & 1 else None
    md5_at = 8 + (bcount * 4 if aflags & 1 else 0) + (bcount * 8 if aflags & 2 else 0)
    for name in names + ['(listfile)', '(attributes)']:
        block, body = read(name)
        crc, md5 = zlib.crc32(body), hashlib.md5(body).hexdigest()
        ok = ''
        if crcs and crcs[block]:
            ok += ' crc-ok' if crcs[block] == crc else ' CRC-MISMATCH'
        if aflags & 4:
            want = attrs[md5_at + block * 16:md5_at + block * 16 + 16].hex()
            if want != '0' * 32:
                ok += ' md5-ok' if want == md5 else ' MD5-MISMATCH'
        print('%s\t%d\t%08x\t%s%s' % (name.replace('\\', '/'), len(body), crc, md5, ok))


if __name__ == '__main__':
    main(sys.argv[1])
