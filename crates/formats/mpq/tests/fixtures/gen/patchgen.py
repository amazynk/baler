#!/usr/bin/env python3
"""Writes the MPQ patch-chain fixtures: patch-base.mpq, patch-1.mpq, patch-2.mpq, patch-3.mpq,
patch-4.mpq and patch-expected.tsv.

    cd crates/formats/mpq/tests/fixtures/gen
    python3 -I -B patchgen.py ..

BSD0 patches start from the system `bsdiff` (BSDIFF40 with bzip2 blocks), converted to
Blizzard's layout as StormLib's SFilePatchArchives.cpp reads it: little-endian 64-bit header
sizes, 32-bit little-endian control triples (negative seeks as bit 31 plus magnitude),
uncompressed diff and extra blocks; optionally run-length coded. Each patch is checked here
by applying it with `apply()` (a direct transcription of the format rules) and comparing
with the target; the bsdiff output itself is checked with the system `bspatch`.

patch-3.mpq holds delete markers (MPQ_FILE_DELETE_MARKER: an empty block flagged as deleted)
for data/keep.txt and data/b.txt, and patch-4.mpq a patch of data/keep.txt made from the
original's copy: over the chain up to patch-3 the file is gone, so the patch has nothing to
apply to; over the chain up to patch-2 it applies. In the manifest, `deleted` marks a file
that has no contents over its full chain.
"""

import bz2
import hashlib
import os
import struct
import subprocess
import sys
import tempfile
import zlib

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from mpqgen import COMPRESS, DELETE_MARKER, PATCH_FILE, SINGLE_UNIT, File, build, text


def offtin(b):
    v = struct.unpack('<Q', b)[0]
    return -(v & ~(1 << 63)) if v >> 63 else v


def bsdiff(old, new):
    """BSDIFF40 from the system bsdiff, checked with bspatch; returns (ctrl, diff, extra)."""
    with tempfile.TemporaryDirectory() as d:
        o, n, p, back = (os.path.join(d, x) for x in ('old', 'new', 'patch', 'back'))
        open(o, 'wb').write(old)
        open(n, 'wb').write(new)
        subprocess.run(['bsdiff', o, n, p], check=True)
        subprocess.run(['bspatch', o, back, p], check=True)
        assert open(back, 'rb').read() == new
        raw = open(p, 'rb').read()
    assert raw[:8] == b'BSDIFF40'
    clen, dlen = offtin(raw[8:16]), offtin(raw[16:24])
    assert offtin(raw[24:32]) == len(new)
    ctrl = bz2.decompress(raw[32:32 + clen])
    diff = bz2.decompress(raw[32 + clen:32 + clen + dlen])
    extra = bz2.decompress(raw[32 + clen + dlen:])
    triples = [tuple(offtin(ctrl[i + 8 * k:i + 8 * k + 8]) for k in range(3))
               for i in range(0, len(ctrl), 24)]
    return triples, diff, extra


def bsd0(old, new):
    triples, diff, extra = bsdiff(old, new)
    ctrl = b''.join(struct.pack('<III', a, c, s if s >= 0 else 0x80000000 | -s)
                    for a, c, s in triples)
    return (b'BSDIFF40' + struct.pack('<QQQ', len(ctrl), len(diff), len(new)) +
            ctrl + diff + extra)


def rle(data):
    out = bytearray(struct.pack('<I', len(data)))
    i = 0
    while i < len(data):
        if data[i] == 0:
            n = 1
            while n < 128 and i + n < len(data) and data[i + n] == 0:
                n += 1
            out.append(n - 1)
        else:
            n = 1
            while n < 128 and i + n < len(data) and data[i + n] != 0:
                n += 1
            out.append(0x80 | (n - 1))
            out += data[i:i + n]
        i += n
    return bytes(out)


def ptch(kind, old, new, packed=False):
    if kind == b'COPY':
        body = stored = new
    else:
        body = bsd0(old, new)
        stored = rle(body) if packed else body
        assert not packed or len(stored) < len(body)
    head = b'PTCH' + struct.pack('<III', 0x44 + len(body), len(old), len(new))
    head += b'MD5_' + struct.pack('<I', 0x28) + hashlib.md5(old).digest() + \
        hashlib.md5(new).digest()
    head += b'XFRM' + struct.pack('<I', 12 + len(stored)) + kind
    data = head + stored
    assert apply(data, old) == new
    return data


def apply(p, old):
    """The format's rules, written out plainly (see the module docstring)."""
    total, before, after = struct.unpack_from('<III', p, 4)
    assert hashlib.md5(old).digest() == p[24:40]
    xfrm, kind = struct.unpack_from('<I', p, 0x3c)[0], p[0x40:0x44]
    body = p[0x44:]
    if kind == b'COPY':
        out = body[:total - 0x44]
    else:
        n = total - 0x44
        if xfrm - 12 < n:
            src, out_b, i = body[4:xfrm - 12], bytearray(n), 0
            at = 0
            while at < len(src) and i < n:
                b = src[at]
                at += 1
                if b & 0x80:
                    k = (b & 0x7f) + 1
                    out_b[i:i + k] = src[at:at + k]
                    at += k
                    i += k
                else:
                    i += b + 1
            body = bytes(out_b)
        clen, dlen, nlen = struct.unpack_from('<QQQ', body, 8)
        ctrl = body[32:32 + clen]
        diff = body[32 + clen:32 + clen + dlen]
        extra = body[32 + clen + dlen:]
        out, o, di, ei = bytearray(), 0, 0, 0
        for t in range(0, len(ctrl), 12):
            a, c, s = struct.unpack_from('<III', ctrl, t)
            for k in range(a):
                x = diff[di + k]
                if 0 <= o + k < len(old):
                    x = (x + old[o + k]) & 0xff
                out.append(x)
            di += a
            o += a
            out += extra[ei:ei + c]
            ei += c
            o += -(s & 0x7fffffff) if s & 0x80000000 else s
        out = bytes(out[:nlen])
    assert len(out) == after and hashlib.md5(out).digest() == p[40:56]
    return out


def edit(data, at, new):
    return data[:at] + new + data[at + len(new):]


def main(outdir):
    a0 = text(6000, 41)
    a1 = edit(a0, 1000, b'PATCHED IN THE FIRST PATCH') + b'appended tail\n' * 20
    b0 = text(3000, 42)
    b1 = text(3500, 43)                     # replaced wholesale: COPY
    c0 = text(5000, 44)
    c1 = edit(c0, 200, b'first change')
    c2 = edit(c1[:4000], 3000, b'second change') + text(700, 45)
    d0 = text(1500, 46)
    d1 = edit(d0, 10, b'patched through a prefix')
    keep = text(900, 47)
    new = text(1200, 48)

    base = [
        File('data\\a.txt', a0, COMPRESS, masks=0x02),
        File('data\\b.txt', b0, COMPRESS, masks=0x02),
        File('data\\c.txt', c0),
        File('d.txt', d0, COMPRESS, masks=0x02),
        File('data\\keep.txt', keep, COMPRESS, masks=0x02),
    ]
    p1 = [
        # BSD0, run-length coded, sectored zlib.
        File('data\\a.txt', ptch(b'BSD0', a0, a1, packed=True), COMPRESS | PATCH_FILE,
             masks=0x02, expected=a1),
        # COPY, single unit.
        File('data\\b.txt', ptch(b'COPY', b0, b1), COMPRESS | SINGLE_UNIT | PATCH_FILE,
             masks=0x02, expected=b1),
        # BSD0, stored plainly.
        File('data\\c.txt', ptch(b'BSD0', c0, c1), PATCH_FILE, expected=c1),
        # A patch prefix: base\d.txt patches d.txt.
        File('base\\d.txt', ptch(b'BSD0', d0, d1), COMPRESS | PATCH_FILE, masks=0x02,
             expected=d1),
        File('data\\new.txt', new, COMPRESS, masks=0x02),
    ]
    p2 = [
        # Applies to the first patch's c.txt, so needs both archives below it.
        File('data\\c.txt', ptch(b'BSD0', c1, c2, packed=True), COMPRESS | PATCH_FILE,
             masks=0x02, expected=c2),
    ]
    keep4 = edit(keep, 100, b'patched after its deletion')
    new4 = edit(new, 50, b'fourth patch')
    p3 = [
        # Delete markers: one for a file only the original has, one for a patched file.
        File('data\\keep.txt', b'', DELETE_MARKER),
        File('data\\b.txt', b'', DELETE_MARKER),
        File('data\\after.txt', text(800, 49), COMPRESS, masks=0x02),
    ]
    p4 = [
        # Made from the original's keep.txt, which patch-3 deleted.
        File('data\\keep.txt', ptch(b'BSD0', keep, keep4), COMPRESS | PATCH_FILE, masks=0x02,
             expected=keep4),
        File('data\\new.txt', ptch(b'BSD0', new, new4), COMPRESS | PATCH_FILE, masks=0x02,
             expected=new4),
    ]
    deleted = {'patch-4.mpq': {'data\\keep.txt'}}
    manifest = []
    for name, files in [('patch-base.mpq', base), ('patch-1.mpq', p1), ('patch-2.mpq', p2),
                        ('patch-3.mpq', p3), ('patch-4.mpq', p4)]:
        # 4 KiB sectors: StormLib refuses sector shift 0.
        archive, entries, order = build(files, sector_shift=3, attributes=True)
        with open(os.path.join(outdir, name), 'wb') as fh:
            fh.write(archive)
        markers = {f.name for f in files if f.flags & DELETE_MARKER}
        for fname, expected, _ in entries:
            if fname.startswith('(') or fname in markers:
                continue
            if fname in deleted.get(name, ()):
                manifest.append('%s\t%s\tdeleted\t-' % (name, fname.replace('\\', '/')))
                continue
            manifest.append('%s\t%s\t%d\t%08x' % (name, fname.replace('\\', '/'),
                                                   len(expected), zlib.crc32(expected)))
    with open(os.path.join(outdir, 'patch-expected.tsv'), 'w') as fh:
        fh.write('\n'.join(manifest) + '\n')


if __name__ == '__main__':
    main(sys.argv[1])
