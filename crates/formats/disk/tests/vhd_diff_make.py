#!/usr/bin/env python3
"""Writes differencing disks over existing VHD/VHDX parents (qemu-img cannot: its vpc and
vhdx drivers have no backing-file support).

Usage: vhd_diff_make.py vhd PARENT.vhd CHILD.vhd FIND REPLACE
       vhd_diff_make.py vhdx PARENT.vhdx CHILD.vhdx FIND REPLACE

The child changes the first 512-byte sector of the parent's virtual disk that contains
FIND, writing REPLACE over it (same length): that sector's block is stored with a sector
bitmap naming only that sector, so every other sector still comes from the parent. A VHD
child records its parent by unique ID and by `W2ru` (`.\\NAME`), `W2ku`
(`C:\\VMs\\NAME`) and `MacX` locators plus the parent's name; a VHDX child by
`parent_linkage` (the parent's data-write GUID) and `relative_path`,
`absolute_win32_path` and `volume_path`. The VHDX child also stores one block fully
(a copy of the parent's last block). Layouts per Microsoft's VHD specification and
[MS-VHDX]; checked with 7-Zip, which opens the parents beside the children.
"""
import os
import struct
import sys
import uuid

SECTOR = 512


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


def vhd_checksum(b, at):
    b[at : at + 4] = b"\0\0\0\0"
    struct.pack_into(">I", b, at, ~sum(b) & 0xFFFFFFFF)


# --- VHD ----------------------------------------------------------------------------------

def vhd_read(path):
    """The parent's footer and virtual disk (a differencing parent over its own parent,
    found beside it by name)."""
    d = open(path, "rb").read()
    f = bytearray(d[-512:])
    size = struct.unpack(">Q", f[48:56])[0]
    h = d[512:1536]
    table, entries, block = struct.unpack(">Q", h[16:24])[0], *struct.unpack(">II", h[28:36])
    bitmap = ((block // SECTOR + 7) // 8 + 511) // 512 * 512
    diff = struct.unpack(">I", f[60:64])[0] == 4
    if diff:
        up = h[64:576].decode("utf-16-be").rstrip("\0")
        disk = bytearray(vhd_read(os.path.join(os.path.dirname(path), up))[1])
    else:
        disk = bytearray(size)
    for i in range(entries):
        (s,) = struct.unpack(">I", d[table + 4 * i : table + 4 * i + 4])
        if s == 0xFFFFFFFF or i * block >= size:
            continue
        for j in range(min(block, size - i * block) // SECTOR):
            if not diff or d[s * 512 + j // 8] & (0x80 >> (j % 8)):
                at = s * 512 + bitmap + j * SECTOR
                disk[i * block + j * SECTOR : i * block + (j + 1) * SECTOR] = d[at : at + SECTOR]
    return f, bytes(disk), block


def make_vhd(parent, child, find, replace):
    pf, disk, block = vhd_read(parent)
    size = struct.unpack(">Q", pf[48:56])[0]
    at = disk.index(find)
    sector = at // SECTOR
    data = bytearray(disk[sector * SECTOR : sector * SECTOR + SECTOR])
    data[at % SECTOR : at % SECTOR + len(replace)] = replace
    entries = (size + block - 1) // block
    name = os.path.basename(parent)
    locators = [
        (b"W2ru", ("." + "\\" + name).encode("utf-16-le")),
        (b"W2ku", ("C:\\VMs\\" + name).encode("utf-16-le")),
        (b"MacX", ("file://localhost/Volumes/VMs/" + name.replace(" ", "%20")).encode()),
    ]
    # Layout: footer copy, dynamic header, BAT, locator data, one block, footer.
    bat_at = 512 + 1024
    bat_len = (entries * 4 + 511) // 512 * 512
    loc_at = bat_at + bat_len
    out = bytearray(loc_at + 512 * len(locators))
    bitmap = ((block // SECTOR + 7) // 8 + 511) // 512 * 512
    block_at = len(out)
    out += bytes(bitmap + block)
    footer = bytearray(pf)
    struct.pack_into(">Q", footer, 16, 512)
    struct.pack_into(">I", footer, 60, 4)
    footer[68:84] = uuid.UUID(int=0x62616C65722D646966662D6368696C64).bytes
    vhd_checksum(footer, 64)
    h = bytearray(1024)
    h[0:8] = b"cxsparse"
    struct.pack_into(">QQIII", h, 8, 0xFFFFFFFFFFFFFFFF, bat_at, 0x00010000, entries, block)
    h[40:56] = pf[68:84]  # the parent's unique ID
    struct.pack_into(">I", h, 56, struct.unpack(">I", pf[24:28])[0])
    nm = name.encode("utf-16-be")
    h[64 : 64 + len(nm)] = nm
    for i, (code, raw) in enumerate(locators):
        struct.pack_into(">4sIIIQ", h, 576 + 24 * i, code, 512, len(raw), 0, loc_at + 512 * i)
        out[loc_at + 512 * i : loc_at + 512 * i + len(raw)] = raw
    vhd_checksum(h, 36)
    bat = bytearray(b"\xff" * bat_len)
    index = sector * SECTOR // block
    struct.pack_into(">I", bat, 4 * index, block_at // 512)
    out[bat_at : bat_at + bat_len] = bat
    within = sector - index * (block // SECTOR)
    out[block_at + within // 8] |= 0x80 >> (within % 8)
    data_at = block_at + bitmap + within * SECTOR
    out[data_at : data_at + SECTOR] = data
    out[0:512] = footer
    out[512:1536] = h
    out += footer
    open(child, "wb").write(out)


# --- VHDX ---------------------------------------------------------------------------------

def g(text):
    return uuid.UUID(text).bytes_le


BAT_ID = g("2DC27766-F623-4200-9D64-115E9BFD4A08")
META_ID = g("8B7CA206-4790-4B9A-B8FE-575F050F886E")
PARAMS = g("CAA16737-FA36-4D43-B3B6-33F0AA44E76B")
SIZE = g("2FA54224-CD1B-4876-B211-5DBED83BF4B8")
LOGICAL = g("8141BF1D-A96F-4709-BA47-F233A8FAAB5F")
PHYSICAL = g("CDA348C7-445D-4471-9CC9-E9885251C556")
PAGE83 = g("BECA12AB-B2E6-4523-93EF-C309E000C746")
LOCATOR = g("A8D35F2D-B30B-454D-ABF7-D3D84834AB0C")
LOCATOR_TYPE = g("B04AEFB7-D19E-4A81-B789-25B8E9445913")
MB = 1 << 20


def vhdx_read(path):
    """The parent's data-write GUID, block size, sector size and virtual disk."""
    d = open(path, "rb").read()
    heads = [d[at : at + 4096] for at in (64 << 10, 128 << 10) if d[at : at + 4] == b"head"]
    head = max(heads, key=lambda h: struct.unpack("<Q", h[8:16])[0])
    r = d[192 << 10 : (192 << 10) + (64 << 10)]
    regions = {}
    for i in range(struct.unpack("<I", r[8:12])[0]):
        e = r[16 + 32 * i : 48 + 32 * i]
        regions[e[:16]] = struct.unpack("<QI", e[16:28])
    mo, ml = regions[META_ID]
    m = d[mo : mo + ml]
    items = {}
    for i in range(struct.unpack("<H", m[10:12])[0]):
        e = m[32 + 32 * i : 64 + 32 * i]
        off, ln = struct.unpack("<II", e[16:24])
        items[e[:16]] = m[off : off + ln]
    block = struct.unpack("<I", items[PARAMS][:4])[0]
    size = struct.unpack("<Q", items[SIZE][:8])[0]
    sector = struct.unpack("<I", items[LOGICAL][:4])[0]
    ratio = (1 << 23) * sector // block
    bo, _ = regions[BAT_ID]
    disk = bytearray(size)
    for i in range((size + block - 1) // block):
        (e,) = struct.unpack("<Q", d[bo + 8 * (i + i // ratio) : bo + 8 * (i + i // ratio) + 8])
        if e & 7 in (6, 7):
            at = (e >> 20) << 20
            n = min(block, size - i * block)
            disk[i * block : i * block + n] = d[at : at + n]
    return head[32:48], block, sector, bytes(disk)


def make_vhdx(parent, child, find, replace):
    dwg, block, sector, disk = vhdx_read(parent)
    size = len(disk)
    ratio = (1 << 23) * sector // block
    payload = (size + block - 1) // block
    at = disk.index(find)
    sec = at // sector
    data = bytearray(disk[sec * sector : sec * sector + sector])
    data[at % sector : at % sector + len(replace)] = replace
    name = os.path.basename(parent)
    # Regions: header area, log, metadata, BAT, then the stored blocks.
    log_at, meta_at, bat_at, blocks_at = MB, 2 * MB, 3 * MB, 4 * MB
    partial = sec * sector // block
    full = payload - 1 if payload - 1 != partial else 0
    out = bytearray(blocks_at + 3 * block)
    out[0:8] = b"vhdxfile"
    creator = "baler vhd_diff_make".encode("utf-16-le")
    out[8 : 8 + len(creator)] = creator
    for seq, at in ((1, 64 << 10), (2, 128 << 10)):
        h = bytearray(4096)
        h[0:4] = b"head"
        struct.pack_into("<Q", h, 8, seq)
        h[16:32] = uuid.UUID(int=seq).bytes_le
        h[32:48] = uuid.UUID(int=0xD1FF).bytes_le
        struct.pack_into("<HHIQ", h, 64, 0, 1, MB, log_at)
        struct.pack_into("<I", h, 4, crc32c(h))
        out[at : at + 4096] = h
    rt = bytearray(64 << 10)
    rt[0:4] = b"regi"
    struct.pack_into("<I", rt, 8, 2)
    rt[16:32] = BAT_ID
    struct.pack_into("<QII", rt, 32, bat_at, MB, 1)
    rt[48:64] = META_ID
    struct.pack_into("<QII", rt, 64, meta_at, MB, 1)
    struct.pack_into("<I", rt, 4, crc32c(rt))
    out[192 << 10 : 256 << 10] = rt
    out[256 << 10 : 320 << 10] = rt
    # Metadata.
    text = lambda s: s.encode("utf-16-le")
    linkage = "{" + str(uuid.UUID(bytes_le=bytes(dwg))) + "}"
    pairs = [
        ("parent_linkage", linkage),
        ("relative_path", ".\\" + name),
        ("absolute_win32_path", "C:\\VMs\\" + name),
        ("volume_path", "\\\\?\\Volume{00000000-0000-0000-0000-000000000000}\\VMs\\" + name),
    ]
    loc = bytearray(LOCATOR_TYPE + struct.pack("<HH", 0, len(pairs)))
    body = bytearray()
    entries = bytearray()
    base = 20 + 12 * len(pairs)
    for k, v in pairs:
        kb, vb = text(k), text(v)
        entries += struct.pack("<IIHH", base + len(body), base + len(body) + len(kb), len(kb), len(vb))
        body += kb + vb
    loc += entries + body
    items = [
        (PARAMS, struct.pack("<II", block, 2), 0b100),
        (SIZE, struct.pack("<Q", size), 0b110),
        (PAGE83, uuid.UUID(int=0x83).bytes_le, 0b110),
        (LOGICAL, struct.pack("<I", sector), 0b110),
        (PHYSICAL, struct.pack("<I", 4096), 0b110),
        (LOCATOR, bytes(loc), 0b100),
    ]
    meta = bytearray(MB)
    meta[0:8] = b"metadata"
    struct.pack_into("<H", meta, 10, len(items))
    off = 64 << 10
    for i, (iid, value, flags) in enumerate(items):
        meta[32 + 32 * i : 48 + 32 * i] = iid
        struct.pack_into("<III", meta, 48 + 32 * i, off, len(value), flags)
        meta[off : off + len(value)] = value
        off += (len(value) + 7) // 8 * 8
    out[meta_at : meta_at + MB] = meta
    # The BAT: a partially present block with its chunk's sector bitmap, and a fully
    # present one; the rest is not present (read from the parent).
    bat = bytearray(MB)
    bitmap_at = blocks_at + 2 * block
    data_block_at = blocks_at

    def entry(i, state, at):
        struct.pack_into("<Q", bat, 8 * i, state | at)

    entry(partial + partial // ratio, 7, data_block_at)
    entry(full + full // ratio, 6, blocks_at + block)
    entry((partial // ratio) * (ratio + 1) + ratio, 6, bitmap_at)
    out[bat_at : bat_at + MB] = bat
    within = sec - partial * (block // sector)
    out[data_block_at + within * sector : data_block_at + within * sector + sector] = data
    first = partial * (block // sector) - (partial // ratio) * ratio * (block // sector)
    bit = first + within
    out[bitmap_at + bit // 8] |= 1 << (bit % 8)
    out[blocks_at + block : blocks_at + 2 * block] = disk[full * block : full * block + block].ljust(block, b"\0")
    open(child, "wb").write(out)


if __name__ == "__main__":
    kind, parent, child, find, replace = sys.argv[1:]
    find, replace = find.encode(), replace.encode()
    assert len(find) == len(replace)
    (make_vhd if kind == "vhd" else make_vhdx)(parent, child, find, replace)
