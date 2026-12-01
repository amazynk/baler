#!/usr/bin/env python3
"""Builds the LZMS and solid WIM fixtures (see NOTICE).

    python3 -I make_lzms.py tree DIR            # the input files (then 7z a -twim ...)
    python3 -I make_lzms.py lzms IN.wim OUT     # every resource LZMS-compressed
    python3 -I make_lzms.py esd IN.wim OUT      # file data in two solid LZMS resources
    python3 -I make_lzms.py xpress IN.wim OUT   # the same with XPRESS (literals only)
    python3 -I make_lzms.py lzx IN.wim OUT      # the same with LZX (literals only)

The LZMS encoder follows the format as wimlib describes it (wimlib's lzms_compress.c,
lzms_common.c and compress_common.c, Eric Biggers, LGPL-2.1+): a range coder writing
forwards, Huffman codes and verbatim bits written backwards, adaptive Huffman codes rebuilt
from symbol counts, LZ and delta matches with repeat queues, and the x86 filter. The
parsing is a simple greedy one.
"""

import hashlib
import os
import struct
import sys

# ---------------------------------------------------------------- LZMS tables


def slot_table(runs):
    base, extra, b = [], [], 1
    for bits, count in runs:
        for _ in range(count):
            base.append(b)
            extra.append(bits)
            b += 1 << bits
    base.append(b)
    return base, extra


OFFSET_BASE, OFFSET_EXTRA = slot_table(
    [(0, 8), (2, 9), (3, 7), (4, 10), (5, 15), (6, 15), (7, 20), (8, 20), (9, 30),
     (10, 33), (11, 40), (12, 42), (13, 45), (14, 60), (15, 73), (16, 80), (17, 85),
     (18, 95), (19, 105), (20, 6), (30, 1)])
LENGTH_BASE, LENGTH_EXTRA = slot_table(
    [(0, 26), (1, 4), (2, 6), (3, 4), (4, 5), (5, 2), (6, 1), (7, 1), (8, 1), (9, 1),
     (10, 1), (16, 1), (30, 1)])


def slot_of(value, base):
    lo, hi = 0, len(base) - 2
    while lo < hi:
        mid = (lo + hi + 1) // 2
        if base[mid] <= value:
            lo = mid
        else:
            hi = mid - 1
    return lo


def num_offset_slots(size):
    return 0 if size < 2 else 1 + slot_of(size - 1, OFFSET_BASE)


# ---------------------------------------------------------------- coders


class RangeEncoder:
    def __init__(self):
        self.low, self.range, self.cache, self.cache_size = 0, 0xFFFFFFFF, 0, 1
        self.words, self.skip = [], True

    def shift_low(self):
        if (self.low & 0xFFFFFFFF) < 0xFFFF0000 or (self.low >> 32) != 0:
            carry = self.low >> 32
            while True:
                if self.skip:
                    self.skip = False
                else:
                    self.words.append((self.cache + carry) & 0xFFFF)
                self.cache = 0xFFFF
                self.cache_size -= 1
                if self.cache_size == 0:
                    break
            self.cache = (self.low >> 16) & 0xFFFF
        self.cache_size += 1
        self.low = (self.low & 0xFFFF) << 16

    def encode(self, bit, prob):
        if self.range <= 0xFFFF:
            self.range <<= 16
            self.shift_low()
        bound = (self.range >> 6) * prob
        if bit == 0:
            self.range = bound
        else:
            self.low += bound
            self.range -= bound

    def flush(self):
        for _ in range(4):
            self.shift_low()


class BitWriter:
    """Bits high-to-low into 16-bit units; the units end up in reverse at the end."""

    def __init__(self):
        self.buf, self.count, self.words = 0, 0, []

    def write(self, bits, n):
        self.buf = ((self.buf << n) | bits) & ((1 << 64) - 1)
        self.count += n
        while self.count >= 16:
            self.count -= 16
            self.words.append((self.buf >> self.count) & 0xFFFF)

    def flush(self):
        if self.count:
            self.words.append((self.buf << (16 - self.count)) & 0xFFFF)
            self.count = 0


class Class:
    def __init__(self, n, rc):
        self.n, self.state, self.rc = n, 0, rc
        self.zeros = [48] * n
        self.recent = [0x55555555] * n

    def bit(self, bit):
        s = self.state
        prob = min(max(self.zeros[s], 1), 63)
        self.zeros[s] += (self.recent[s] >> 63) - bit
        self.recent[s] = ((self.recent[s] << 1) | bit) & ((1 << 64) - 1)
        self.state = ((s << 1) | bit) & (self.n - 1)
        self.rc.encode(bit, prob)


def make_lengths(freqs):
    """wimlib's make_canonical_huffman_code, lengths only (all freqs nonzero)."""
    n = len(freqs)
    lens = [0] * n
    if n == 0:
        return lens
    if n == 1:
        lens[0] = 1
        return lens
    SB, SM = 10, (1 << 10) - 1
    FM = ~SM & 0xFFFFFFFF
    a = sorted((f << SB) | s for s, f in enumerate(freqs))
    last = n - 1
    i = b = e = 0
    while True:
        if i + 1 <= last and (b == e or (a[i + 1] & FM) <= (a[b] & FM)):
            nf = (a[i] & FM) + (a[i + 1] & FM)
            i += 2
        elif b + 2 <= e and (i > last or (a[b + 1] & FM) < (a[i] & FM)):
            nf = (a[b] & FM) + (a[b + 1] & FM)
            a[b] = (e << SB) | (a[b] & SM)
            a[b + 1] = (e << SB) | (a[b + 1] & SM)
            b += 2
        else:
            nf = (a[i] & FM) + (a[b] & FM)
            a[b] = (e << SB) | (a[b] & SM)
            i += 1
            b += 1
        a[e] = nf | (a[e] & SM)
        e += 1
        if e >= last:
            break
    counts = [0] * 16
    counts[1] = 2
    root = n - 2
    a[root] &= SM
    for node in range(root - 1, -1, -1):
        parent = a[node] >> SB
        depth = (a[parent] >> SB) + 1
        a[node] = (a[node] & SM) | (depth << SB)
        ln = depth
        if ln >= 15:
            ln = 15
            while True:
                ln -= 1
                if counts[ln]:
                    break
        counts[ln] -= 1
        counts[ln + 1] += 2
    at = 0
    for ln in range(15, 0, -1):
        for _ in range(counts[ln]):
            lens[a[at] & SM] = ln
            at += 1
    return lens


class Code:
    def __init__(self, n, period, bw):
        self.freqs, self.period, self.bw = [1] * n, period, bw
        self.build()

    def build(self):
        self.lens = make_lengths(self.freqs)
        counts = [0] * 16
        for ln in self.lens:
            counts[ln] += 1
        counts[0] = 0
        nxt, code = [0] * 16, 0
        for ln in range(1, 16):
            nxt[ln] = code
            code = (code + counts[ln]) << 1
        self.codes = [0] * len(self.lens)
        for s, ln in enumerate(self.lens):
            self.codes[s] = nxt[ln]
            nxt[ln] += 1
        self.until = self.period

    def encode(self, sym):
        self.bw.write(self.codes[sym], self.lens[sym])
        self.freqs[sym] += 1
        self.until -= 1
        if self.until == 0:
            self.build()
            self.freqs = [(f >> 1) + 1 for f in self.freqs]


# ---------------------------------------------------------------- x86 filter


def x86_filter(data):
    """The compressor's direction of wimlib's lzms_x86_filter (relative to absolute)."""
    size = len(data)
    if size <= 17:
        return
    last_target = [-65535 - 1] * 65536
    last_x86 = -1023 - 1
    tail = size - 16
    p = 1
    while p < tail:
        op, b1, b2 = data[p], data[p + 1], data[p + 2]
        max_off = 1023
        if op == 0xFF and b1 == 0x15:
            n = 2
        elif op == 0xF0 and b1 == 0x83 and b2 == 0x05:
            n = 3
        elif op in (0x48, 0x4C) and (b2 & 7) == 5 and (
                b1 == 0x8D or (b1 == 0x8B and not op & 4 and not b2 & 0xF0)):
            n = 3
        elif op == 0xE8:
            n, max_off = 1, 1023 >> 1
        elif op == 0xE9:
            p += 5
            continue
        else:
            p += 1
            continue
        i = p
        at = p + n
        target = (i + struct.unpack_from("<H", data, at)[0]) & 0xFFFF
        if i - last_x86 <= max_off:
            v = struct.unpack_from("<I", data, at)[0]
            struct.pack_into("<I", data, at, (v + i) & 0xFFFFFFFF)
        end = i + n + 3
        if end - last_target[target] <= 65535:
            last_x86 = end
        last_target[target] = end
        p = at + 4


# ---------------------------------------------------------------- compressor


def lzms_compress(raw):
    data = bytearray(raw)
    x86_filter(data)
    size = len(data)
    rc, bw = RangeEncoder(), BitWriter()
    main, match, lz, delta = Class(16, rc), Class(32, rc), Class(64, rc), Class(64, rc)
    lz_rep = [Class(64, rc), Class(64, rc)]
    delta_rep = [Class(64, rc), Class(64, rc)]
    slots = num_offset_slots(size)
    literal = Code(256, 1024, bw)
    lz_offset = Code(slots, 1024, bw)
    length = Code(54, 512, bw)
    delta_offset = Code(slots, 1024, bw)
    delta_power = Code(8, 512, bw)
    lz_q = [1, 2, 3, 4]
    delta_q = [(0, 1), (0, 2), (0, 3), (0, 4)]
    prev = 0
    chains = {}
    stats = {"lit": 0, "lz": 0, "lzrep": 0, "delta": 0, "deltarep": 0}

    def put_length(n):
        s = slot_of(n, LENGTH_BASE)
        length.encode(s)
        bw.write(n - LENGTH_BASE[s], LENGTH_EXTRA[s])

    def put_offset(code, off):
        s = slot_of(off, OFFSET_BASE)
        code.encode(s)
        bw.write(off - OFFSET_BASE[s], OFFSET_EXTRA[s])

    def lz_len(i, off, limit):
        n = 0
        while n < limit and data[i + n] == data[i + n - off]:
            n += 1
        return n

    def delta_len(i, power, raw, limit):
        span, off = 1 << power, raw << power
        if off + span > i:
            return 0
        n = 0
        while n < limit and data[i + n] == (
                data[i + n - off] + data[i + n - span] - data[i + n - off - span]) & 0xFF:
            n += 1
        return n

    def insert(i):
        if i + 3 <= size:
            chains.setdefault(bytes(data[i:i + 3]), []).append(i)

    i = 0
    while i < size:
        limit = min(size - i, 1 << 16)
        best = (1, None)
        # Repeat LZ offsets, as the decoder will see the queue.
        for k in range(3):
            off = lz_q[k + (prev & 1)]
            if off <= i:
                n = lz_len(i, off, limit)
                if n >= 2 and n > best[0]:
                    best = (n, ("lzrep", k))
        # Explicit LZ offsets.
        if i + 3 <= size:
            for j in reversed(chains.get(bytes(data[i:i + 3]), [])[-24:]):
                n = lz_len(i, i - j, limit)
                if n >= 3 and n > best[0] + 1:
                    best = (n, ("lz", i - j))
        # Delta matches, repeat and explicit.
        for k in range(3):
            power, raw = delta_q[k + (prev >> 1)]
            n = delta_len(i, power, raw, limit)
            if n >= 4 and n > best[0]:
                best = (n, ("deltarep", k))
        for power in range(4):
            for raw in (1, 2, 4):
                n = delta_len(i, power, raw, limit)
                if n >= 8 and n > best[0] + 2:
                    best = (n, ("delta", (power, raw)))
        n, item = best
        if item is None:
            main.bit(0)
            literal.encode(data[i])
            prev = 0
            stats["lit"] += 1
        elif item[0] in ("lz", "lzrep"):
            main.bit(1)
            match.bit(0)
            if item[0] == "lz":
                lz.bit(0)
                put_offset(lz_offset, item[1])
                lz_q[1:4] = lz_q[0:3]
                off = item[1]
            else:
                lz.bit(1)
                k, q, s = item[1], lz_q, prev & 1
                for d in range(k):
                    lz_rep[d].bit(1)
                if k < 2:
                    lz_rep[k].bit(0)
                off = q[k + s]
                q[k + s] = q[k]
                for d in range(k, 0, -1):
                    q[d] = q[d - 1]
            lz_q[0] = off
            prev = 1
            put_length(n)
            stats[item[0]] += 1
        else:
            main.bit(1)
            match.bit(1)
            if item[0] == "delta":
                delta.bit(0)
                power, raw = item[1]
                delta_power.encode(power)
                put_offset(delta_offset, raw)
                delta_q[1:4] = delta_q[0:3]
                pair = item[1]
            else:
                delta.bit(1)
                k, q, s = item[1], delta_q, prev >> 1
                for d in range(k):
                    delta_rep[d].bit(1)
                if k < 2:
                    delta_rep[k].bit(0)
                pair = q[k + s]
                q[k + s] = q[k]
                for d in range(k, 0, -1):
                    q[d] = q[d - 1]
            delta_q[0] = pair
            prev = 2
            put_length(n)
            stats[item[0]] += 1
        for j in range(i, i + n):
            insert(j)
        i += n
    rc.flush()
    bw.flush()
    out = b"".join(struct.pack("<H", w) for w in rc.words)
    out += b"".join(struct.pack("<H", w) for w in reversed(bw.words))
    return out, stats


TOTALS = {}


def compress_chunk(raw):
    """LZMS data for one chunk, or the chunk itself when that is no smaller."""
    if len(raw) < 4:
        return raw
    out, stats = lzms_compress(raw)
    for k, v in stats.items():
        TOTALS[k] = TOTALS.get(k, 0) + v
    return out if len(out) < len(raw) else raw


# ---------------------------------------------------------------- WIM files

CHUNK = 32768
FLAG_METADATA, FLAG_COMPRESSED, FLAG_SOLID = 0x02, 0x04, 0x10
SOLID_MAGIC = 0x100000000


def reshdr(stored, flags, offset, size):
    return struct.pack("<Q", stored)[:7] + bytes([flags]) + struct.pack("<QQ", offset, size)


def parse_reshdr(b):
    stored = int.from_bytes(b[0:7], "little")
    return stored, b[7], struct.unpack_from("<Q", b, 8)[0], struct.unpack_from("<Q", b, 16)[0]


class Wim:
    def __init__(self, path):
        self.data = open(path, "rb").read()
        h = self.data[:208]
        assert h[:8] == b"MSWIM\0\0\0"
        self.flags, self.chunk = struct.unpack_from("<II", h, 16)
        self.chunk = self.chunk or 32768
        self.header = bytearray(h)
        stored, flags, off, size = parse_reshdr(h[48:72])
        assert flags & FLAG_COMPRESSED == 0
        table = self.data[off:off + size]
        self.entries = []
        for k in range(0, len(table), 50):
            e = table[k:k + 50]
            stored, flags, off, size = parse_reshdr(e[:24])
            part, refcnt = struct.unpack_from("<HI", e, 24)
            self.entries.append(dict(stored=stored, flags=flags, offset=off, size=size,
                                     part=part, refcnt=refcnt, hash=e[30:50]))
        stored, flags, off, size = parse_reshdr(h[72:96])
        self.xml = self.data[off:off + stored]

    def raw(self, e):
        assert e["flags"] & FLAG_COMPRESSED == 0
        return self.data[e["offset"]:e["offset"] + e["size"]]


def chunks_of(data, chunk):
    return [data[k:k + chunk] for k in range(0, len(data), chunk)] or [b""]


def plain_resource(data, compress=compress_chunk):
    """A non-solid resource: chunk offsets (none for chunk 0), then the chunks."""
    parts = [compress(c) for c in chunks_of(data, CHUNK)]
    offsets, at = [], 0
    for p in parts[:-1]:
        at += len(p)
        offsets.append(at)
    return b"".join(struct.pack("<I", o) for o in offsets) + b"".join(parts)


def solid_resource(data, chunk_parts, fmt, chunk):
    """A solid resource: header, compressed size of every chunk, the chunks."""
    head = struct.pack("<QII", len(data), chunk, fmt)
    return head + b"".join(struct.pack("<I", len(p)) for p in chunk_parts) + b"".join(chunk_parts)


def finish(w, out, body, table, version, flags, chunk):
    """Header + body (resources, starting at 208) + blob table + XML."""
    table_off = 208 + len(body)
    xml_off = table_off + len(table)
    h = bytearray(w.header)
    struct.pack_into("<III", h, 12, version, flags, chunk)
    h[48:72] = reshdr(len(table), 0, table_off, len(table))
    h[72:96] = reshdr(len(w.xml), 0, xml_off, len(w.xml))
    h[96:120] = bytes(24)
    h[124:148] = bytes(24)
    open(out, "wb").write(bytes(h) + body + table + w.xml)


def entry(stored, flags, offset, size, part, refcnt, digest):
    return reshdr(stored, flags, offset, size) + struct.pack("<HI", part, refcnt) + digest


def make_lzms(src, out):
    w = Wim(src)
    body, table = bytearray(), bytearray()
    for e in w.entries:
        data = w.raw(e)
        res = plain_resource(data)
        table += entry(len(res), e["flags"] | FLAG_COMPRESSED, 208 + len(body), len(data),
                       e["part"], e["refcnt"], e["hash"])
        body += res
    finish(w, out, bytes(body), bytes(table), 0x10D00, 0x2 | 0x80000, CHUNK)


def canonical(lens):
    """Canonical codes: shorter first, then by symbol."""
    codes, code = [0] * len(lens), 0
    for ln in range(1, 17):
        for s, l in enumerate(lens):
            if l == ln:
                codes[s] = code
                code += 1
        code <<= 1
    return codes


def literal_lengths(raw, n, extra=()):
    """Huffman lengths over `n` symbols for the bytes of `raw` (plus `extra` symbols once)."""
    freqs = [0] * n
    for b in raw:
        freqs[b] += 1
    for s in extra:
        freqs[s] += 1
    used = [s for s in range(n) if freqs[s]]
    if len(used) == 1:
        used.append(0 if used[0] else 1)
        freqs[used[-1]] = 1
        used.sort()
    lens = [0] * n
    for s, ln in zip(used, make_lengths([freqs[s] for s in used])):
        lens[s] = ln
    return lens


def xpress_chunk(raw):
    """XPRESS Huffman with literals only: 256 bytes of 4-bit code lengths for 512 symbols,
    then the codes and the end-of-data symbol 256, then one more (zero) 16-bit unit, as
    Microsoft's decoder (and 7-Zip's) expects."""
    lens = literal_lengths(raw, 512, extra=(256,))
    codes = canonical(lens)
    out = bytearray(lens[2 * k] | lens[2 * k + 1] << 4 for k in range(256))
    bw = BitWriter()
    for b in raw:
        bw.write(codes[b], lens[b])
    bw.write(codes[256], lens[256])
    bw.flush()
    bw.words.append(0)
    out += b"".join(struct.pack("<H", w) for w in bw.words)
    return bytes(out) if len(out) < len(raw) else raw


def lzx_lengths(bw, lens):
    """Code lengths through a pretree (deltas from all-zero previous lengths)."""
    items, i = [], 0
    while i < len(lens):
        if lens[i] == 0:
            run = 0
            while i + run < len(lens) and lens[i + run] == 0:
                run += 1
            if run >= 20:
                r = min(run, 51)
                items.append((18, r - 20, 5))
                i += r
                continue
            if run >= 4:
                r = min(run, 19)
                items.append((17, r - 4, 4))
                i += r
                continue
        items.append(((17 - lens[i]) % 17, 0, 0))
        i += 1
    plens = literal_lengths([p for p, _, _ in items], 20)
    for ln in plens:
        bw.write(ln, 4)
    pcodes = canonical(plens)
    for p, x, n in items:
        bw.write(pcodes[p], plens[p])
        if n:
            bw.write(x, n)


def lzx_chunk(raw):
    """One LZX verbatim block of literals (text only: no x86 call translation applies).
    496 main symbols for a 32 KiB window; a dummy two-symbol length code."""
    main = literal_lengths(raw, 256) + [0] * 240
    codes = canonical(main)
    bw = BitWriter()
    bw.write(1, 3)
    if len(raw) == 32768:
        bw.write(1, 1)
    else:
        bw.write(0, 1)
        bw.write(len(raw), 16)
    lzx_lengths(bw, main[:256])
    lzx_lengths(bw, main[256:])
    lzx_lengths(bw, [1, 1] + [0] * 247)
    for b in raw:
        bw.write(codes[b], main[b])
    bw.flush()
    out = b"".join(struct.pack("<H", w) for w in bw.words)
    return out if len(out) < len(raw) else raw


CODECS = {1: (0x20000, xpress_chunk), 2: (0x40000, lzx_chunk), 3: (0x80000, compress_chunk)}


def make_solid(src, out, fmt=3):
    """Metadata as plain resources (LZMS or XPRESS; stored for LZX, whose x86 filter would
    need the matching preprocessing); file data in two solid resources forming one run:
    the two largest blobs (one if there are only two), then the rest."""
    flag, compress = CODECS[fmt]
    w = Wim(src)
    body, table = bytearray(), bytearray()
    blobs = []
    for e in w.entries:
        data = w.raw(e)
        assert hashlib.sha1(data).digest() == e["hash"]
        if e["flags"] & FLAG_METADATA:
            if fmt == 2:
                res, fl = data, e["flags"]
            else:
                res = plain_resource(data, compress)
                fl = e["flags"] | FLAG_COMPRESSED
            table += entry(len(res), fl, 208 + len(body), len(data), e["part"], e["refcnt"],
                           e["hash"])
            body += res
        else:
            blobs.append((e, data))
    blobs.sort(key=lambda b: -len(b[1]))
    split = 2 if len(blobs) > 2 else 1
    groups = [blobs[:split], blobs[split:]]
    base = 0
    for group in groups:
        data = b"".join(d for _, d in group)
        parts = [compress(c) for c in chunks_of(data, CHUNK)]
        res = solid_resource(data, parts, fmt, CHUNK)
        table += entry(len(res), FLAG_SOLID, 208 + len(body), SOLID_MAGIC, 1, 1, bytes(20))
        body += res
        at = 0
        for e, d in group:
            # Blob entries: size in the stored-size field, 0 as the uncompressed size.
            table += entry(len(d), FLAG_SOLID, base + at, 0, e["part"], e["refcnt"],
                           e["hash"])
            at += len(d)
        base += len(data)
    finish(w, out, bytes(body), bytes(table), 0xE00, 0x2 | flag, CHUNK)


def make_tree(root):
    """The files packed into the base WIM (deterministic)."""
    words = ("the quick brown fox jumps over lazy dog image file resource chunk stream "
             "solid archive window compression decoder encoder table header offset length "
             "literal match delta repeat").split()
    seed = [12345]

    def rnd():
        seed[0] = (seed[0] * 1103515245 + 12345) & 0x7FFFFFFF
        return seed[0] >> 8

    os.makedirs(os.path.join(root, "sub"), exist_ok=True)
    lines, total = [], 0
    while total < 70000:
        n = 5 + rnd() % 9
        line = " ".join(words[rnd() % len(words)] for _ in range(n)).capitalize() + ".\n"
        lines.append(line)
        total += len(line)
    text = "".join(lines)
    open(os.path.join(root, "text.txt"), "w").write(text)
    open(os.path.join(root, "sub", "short.txt"), "w").write(text[:36000])
    open(os.path.join(root, "hello.txt"), "w").write("Hello, LZMS!\n")
    open(os.path.join(root, "sub", "dup.txt"), "w").write("Hello, LZMS!\n")
    open(os.path.join(root, "empty.txt"), "w").write("")
    code, targets = bytearray(), [0x1000, 0x1840, 0x2200, 0x3010]
    while len(code) < 14000:
        r, pos = rnd() % 6, len(code)
        t = targets[rnd() % len(targets)]
        if r == 0:
            code += b"\xe8" + struct.pack("<i", t - (pos + 5))
        elif r == 1:
            code += b"\x48\x8d\x05" + struct.pack("<i", t - (pos + 7))
        elif r == 2:
            code += b"\xff\x15" + struct.pack("<i", t - (pos + 6))
        elif r == 3:
            code += b"\x55\x48\x89\xe5\x48\x83\xec\x20"
        elif r == 4:
            code += b"\x8b\x45\xfc\x83\xc0\x01\x89\x45\xfc"
        else:
            code += b"\xc9\xc3\x90\x90"
    open(os.path.join(root, "x86.bin"), "wb").write(bytes(code))
    d = b"".join(struct.pack("<H", (1000 + 7 * i) & 0xFFFF) for i in range(3000))
    d += b"".join(struct.pack("<I", 100000 + 1234 * i) for i in range(1500))
    d += bytes((3 * i) & 0xFF for i in range(2000))
    open(os.path.join(root, "delta.bin"), "wb").write(d)
    os.symlink("../hello.txt", os.path.join(root, "sub", "link.txt"))
    os.link(os.path.join(root, "text.txt"), os.path.join(root, "sub", "hard.txt"))


FLAG_HDR_SPANNED = 0x8


def make_split(src, out, nparts):
    """A split set (`out`.swm, `out`2.swm ...) of LZMS resources: every part has a header
    with the set's GUID, its part number and the part count; part 1 holds the metadata
    resources and a blob table listing every blob with the number of the part it is in,
    the other parts hold the remaining blobs and a table of their own."""
    w = Wim(src)
    nparts = int(nparts)
    metas = [e for e in w.entries if e["flags"] & FLAG_METADATA]
    blobs = [e for e in w.entries if not e["flags"] & FLAG_METADATA]
    groups = [[] for _ in range(nparts)]
    for k, e in enumerate(blobs):
        groups[min(k * nparts // max(len(blobs), 1), nparts - 1)].append(e)
    groups[0] = metas + groups[0]
    bodies, tables = [], []
    for n, group in enumerate(groups, 1):
        body, table = bytearray(), bytearray()
        for e in group:
            data = w.raw(e)
            res = plain_resource(data)
            table += entry(len(res), e["flags"] | FLAG_COMPRESSED, 208 + len(body), len(data),
                           n, e["refcnt"], e["hash"])
            body += res
        bodies.append(bytes(body))
        tables.append(bytes(table))
    # The first part's table lists the blobs of every part.
    tables[0] = b"".join(tables)
    guid = bytes(range(0x40, 0x50))
    for n in range(1, nparts + 1):
        body, table = bodies[n - 1], tables[n - 1]
        table_off = 208 + len(body)
        xml_off = table_off + len(table)
        h = bytearray(w.header)
        struct.pack_into("<III", h, 12, 0x10D00, 0x2 | 0x80000 | FLAG_HDR_SPANNED, CHUNK)
        h[24:40] = guid
        struct.pack_into("<HH", h, 40, n, nparts)
        h[48:72] = reshdr(len(table), 0, table_off, len(table))
        h[72:96] = reshdr(len(w.xml), 0, xml_off, len(w.xml))
        h[96:120] = bytes(24)
        h[124:148] = bytes(24)
        name = out + (".swm" if n == 1 else "%d.swm" % n)
        open(name, "wb").write(bytes(h) + body + table + w.xml)


if __name__ == "__main__":
    cmd = sys.argv[1]
    if cmd == "tree":
        make_tree(sys.argv[2])
    elif cmd == "split":
        make_split(*sys.argv[2:5])
    else:
        fmt = {"lzms": 0, "esd": 3, "xpress": 1, "lzx": 2}[cmd]
        if fmt:
            make_solid(*sys.argv[2:4], fmt)
        else:
            make_lzms(*sys.argv[2:4])
        print(TOTALS)
