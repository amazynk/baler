#!/usr/bin/env python3
"""Builds a UDF image with a virtual partition, as packet-writing software leaves a CD-R
or DVD-R (mkudffs is not installed here, and it does not write VAT images either).

Usage: udf_vat_make.py IMAGE SOURCE_DIR {150|201}

150: UDF 1.50, NSR02, the old-style VAT: a file (type 0) of 32-bit entries followed by the
     `*UDF Virtual Alloc Tbl` identifier and the previous VAT's location.
201: UDF 2.01, NSR03, the VAT file type 248 with its header before the entries.

The logical volume has a physical partition map (0) and a virtual one (1). The file set
descriptor, every file entry and directory live in the virtual partition, at virtual
blocks mapped (out of order) to physical ones by the VAT; directories are embedded in
their file entries. Regular files keep their data in the physical partition (long_ad),
except deep.txt, whose data block is virtual too (short_ad). The VAT's file entry is
the last block of the image, its data the blocks before it. An older VAT, with a wrong
mapping, sits a few blocks earlier, as on a disc written twice. Layout per ECMA-167 and
the OSTA UDF specification (2.01, 2.2.10 and 6.10).
"""
import os
import struct
import sys
import time

B = 2048
PART_START = 272


def crc_itu(data):
    crc = 0
    for byte in data:
        crc ^= byte << 8
        for _ in range(8):
            crc = ((crc << 1) ^ 0x1021) & 0xFFFF if crc & 0x8000 else (crc << 1) & 0xFFFF
    return crc


def tag(ident, body, location, version):
    """A descriptor: the 16-byte tag (checksum and CRC filled in) and `body`."""
    crc = crc_itu(body)
    t = bytearray(struct.pack("<HHBBHHHI", ident, version, 0, 0, 1, crc, len(body), location))
    t[4] = sum(t[i] for i in range(16) if i != 4) & 0xFF
    return bytes(t) + body


def regid(ident, suffix=b""):
    return bytes([0]) + ident.ljust(23, b"\0")[:23] + suffix.ljust(8, b"\0")[:8]


def dstring(text, size):
    raw = cs0(text)
    return raw.ljust(size - 1, b"\0") + bytes([len(raw)])


def cs0(text):
    """OSTA compressed Unicode: 8 bits per character when possible, else 16 (big-endian)."""
    if all(ord(c) < 256 for c in text):
        return b"\x08" + text.encode("latin-1")
    return b"\x10" + text.encode("utf-16-be")


def timestamp(t):
    tm = time.gmtime(t)
    return struct.pack("<HhBBBBBBBBB", 0x1000, tm.tm_year, tm.tm_mon, tm.tm_mday, tm.tm_hour,
                       tm.tm_min, tm.tm_sec, 0, 0, 0, 0)[:12]


def long_ad(length, lb, part):
    return struct.pack("<IIH", length, lb, part) + b"\0" * 6


class Image:
    def __init__(self, rev):
        self.rev = rev
        self.version = 3 if rev >= 0x200 else 2
        self.blocks = {}
        self.next_phys = 0  # partition-relative
        self.vat = []  # virtual block -> physical lb
        self.unique = 16

    def phys(self, data):
        """Stores data in the physical partition; returns its first lb."""
        lb = self.next_phys
        n = max(1, (len(data) + B - 1) // B)
        for i in range(n):
            self.blocks[PART_START + lb + i] = data[i * B : (i + 1) * B]
        self.next_phys += n
        return lb

    def virtual(self, make):
        """Allocates a virtual block, then stores `make(vblock)` in a fresh physical one."""
        v = len(self.vat)
        self.vat.append(None)
        # Leave a hole now and then, so the mapping is not the identity.
        if v % 3 == 1:
            self.next_phys += 1
        lb = self.phys(make(v))
        self.vat[v] = lb
        return v

    def file_entry(self, v, ftype, size, ads, ad_kind, perms, links, t):
        icb = struct.pack("<IHHHBB", 0, 4, 0, 1, 0, ftype) + b"\0" * 6 + struct.pack("<H", ad_kind)
        body = icb + struct.pack("<IIIHBBIQQ", 0, 0, perms, links, 0, 0, 0, size,
                                 (size + B - 1) // B)
        body += timestamp(t) * 3 + struct.pack("<I", 1) + long_ad(0, 0, 0)
        body += regid(b"*baler udf_vat_make") + struct.pack("<QII", self.unique, 0, len(ads))
        self.unique += 1
        return tag(261, body + ads, v, self.version)


def fid(name, v, part, chars, version):
    ident = cs0(name) if name is not None else b""
    body = struct.pack("<HBB", 1, chars, len(ident)) + long_ad(B, v, part) + struct.pack("<H", 0)
    body += ident
    out = tag(257, body, 0, version)
    return out + b"\0" * ((-len(out)) % 4)


PERMS_DIR = 0x1CE7  # rwx for owner, r-x for others (UDF bit layout), plus delete
PERMS_FILE = 0x14A5


def main(image, source, rev="201"):
    rev = int(rev, 16) if rev.startswith("0x") else {"150": 0x150, "201": 0x201}[rev]
    img = Image(rev)
    t = 1700000000

    def directory(path, parent_v):
        """Writes a directory's children, then the directory; returns its virtual block."""
        entries = []
        for name in sorted(os.listdir(path)):
            p = os.path.join(path, name)
            if os.path.isdir(p):
                entries.append((name, 0x02, None))
            else:
                entries.append((name, 0, open(p, "rb").read()))
        # The directory's own block first, so children can name it as their parent.
        me = img.virtual(lambda v: b"")
        fids = fid(None, parent_v if parent_v is not None else me, 1, 0x0A, img.version)
        for name, chars, data in entries:
            p = os.path.join(path, name)
            if chars & 0x02:
                child = directory(p, me)
            elif name == "deep.txt":
                # Data in a virtual block too: a short_ad in the file entry's partition.
                dv = img.virtual(lambda v, d=data: d)
                ad = struct.pack("<II", len(data), dv)
                child = img.virtual(lambda v, d=data, a=ad: img.file_entry(
                    v, 5, len(d), a, 0, PERMS_FILE, 1, t))
            elif data:
                lb = img.phys(data)
                ad = long_ad(len(data), lb, 0)
                child = img.virtual(lambda v, d=data, a=ad: img.file_entry(
                    v, 5, len(d), a, 1, PERMS_FILE, 1, t))
            else:
                child = img.virtual(lambda v: img.file_entry(v, 5, 0, b"", 1, PERMS_FILE, 1, t))
            fids += fid(name, child, 1, chars, img.version)
        links = 1 + sum(1 for e in entries if e[1] & 0x02)
        fe = img.file_entry(me, 4, len(fids), fids, 3, PERMS_DIR, links, t)
        assert len(fe) <= B, "directory too large to embed"
        img.blocks[PART_START + img.vat[me]] = fe
        return me

    # The file set descriptor is virtual block 0; the root directory follows.
    fsd_v = img.virtual(lambda v: b"")
    root = directory(source, None)
    domain = regid(b"*OSTA UDF Compliant", struct.pack("<H", rev) + b"\x03")
    fsd = timestamp(t) + struct.pack("<HHIIII", 3, 3, 1, 1, 0, 0)
    fsd += b"\0" + b"OSTA Compressed Unicode".ljust(63, b"\0")
    fsd += dstring("VAT", 128)
    fsd += b"\0" + b"OSTA Compressed Unicode".ljust(63, b"\0")
    fsd += dstring("VAT", 32) + b"\0" * 64 + long_ad(B, root, 1) + domain + b"\0" * 32
    img.blocks[PART_START + img.vat[fsd_v]] = tag(256, fsd.ljust(496, b"\0"), fsd_v, img.version)

    # An older, superseded VAT (every entry pointing at block 0), then the real one.
    def write_vat(table):
        entries = b"".join(struct.pack("<I", x) for x in table)
        if rev >= 0x200:
            header = struct.pack("<HH", 152, 0) + dstring("VAT", 128)
            header += struct.pack("<IIIHHHH", 0xFFFFFFFF, 3, 3, rev, rev, rev, 0)
            data, ftype = header + entries, 248
        else:
            data = entries + regid(b"*UDF Virtual Alloc Tbl", struct.pack("<H", rev))
            data += struct.pack("<I", 0xFFFFFFFF)
            ftype = 0
        lb = img.phys(data)
        fe_lb = img.next_phys
        fe = img.file_entry(fe_lb, ftype, len(data), struct.pack("<II", len(data), lb), 0,
                            PERMS_FILE, 1, t)
        img.blocks[PART_START + fe_lb] = fe
        img.next_phys += 1

    write_vat([0] * len(img.vat))
    img.next_phys += 2
    write_vat(img.vat)
    part_len = img.next_phys
    total = PART_START + part_len

    nsr = b"NSR03" if rev >= 0x200 else b"NSR02"
    for i, ident in enumerate((b"BEA01", nsr, b"TEA01")):
        img.blocks[16 + i] = b"\0" + ident + b"\x01"

    def vds(base):
        pvd = struct.pack("<II", 1, 0) + dstring("VAT", 32) + struct.pack("<HHHHII", 1, 1, 2, 3, 1, 1)
        pvd += dstring("VAT set", 128) + b"\0" + b"OSTA Compressed Unicode".ljust(63, b"\0")
        pvd += b"\0" + b"OSTA Compressed Unicode".ljust(63, b"\0")
        pvd += b"\0" * 16 + timestamp(t) + regid(b"*baler udf_vat_make")
        pd = struct.pack("<IHH", 2, 1, 0) + regid(b"+" + nsr) + b"\0" * 128
        pd += struct.pack("<III", 2, PART_START, part_len) + regid(b"*baler udf_vat_make")
        maps = struct.pack("<BBHH", 1, 6, 1, 0)
        maps += struct.pack("<BBH", 2, 64, 0) + regid(b"*UDF Virtual Partition",
                                                     struct.pack("<H", rev))
        maps += struct.pack("<HH", 1, 0) + b"\0" * 24
        lvd = struct.pack("<I", 3) + b"\0" + b"OSTA Compressed Unicode".ljust(63, b"\0")
        lvd += dstring("VAT", 128) + struct.pack("<I", B) + domain
        lvd += long_ad(B, fsd_v, 1) + struct.pack("<II", len(maps), 2)
        lvd += regid(b"*baler udf_vat_make") + b"\0" * 128 + struct.pack("<II", 0, 0) + maps
        usd = struct.pack("<II", 4, 0)
        out = {
            base: tag(1, pvd.ljust(496, b"\0"), base, img.version),
            base + 1: tag(5, pd.ljust(496, b"\0"), base + 1, img.version),
            base + 2: tag(6, lvd, base + 2, img.version),
            base + 3: tag(7, usd.ljust(496, b"\0"), base + 3, img.version),
            base + 4: tag(8, b"\0" * 496, base + 4, img.version),
        }
        img.blocks.update(out)

    vds(32)
    vds(48)
    avdp = struct.pack("<IIII", 16 * B, 32, 16 * B, 48)
    img.blocks[256] = tag(2, avdp.ljust(496, b"\0"), 256, img.version)
    data = bytearray(total * B)
    for n, blk in img.blocks.items():
        data[n * B : n * B + len(blk)] = blk
    open(image, "wb").write(data)


if __name__ == "__main__":
    main(*sys.argv[1:])
