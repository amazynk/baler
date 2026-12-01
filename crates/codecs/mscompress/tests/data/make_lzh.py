#!/usr/bin/env python3
"""Writes the KWAJ method 3 (LZ+Huffman) fixtures; no KWAJ LZH writer is installed.

    python3 make_lzh.py            # in this directory: sample-lzh.kwj, lzh-nolen.kwj

The format follows libmspack's kwajd.c description (see ../../src/lzh.rs). Bits are written
MSB first; five canonical Huffman tables (MATCHLEN1/2, LITLEN, OFFSET, LITERAL) whose code
lengths are sent with whichever of the encodings 0-3 is shortest; greedy LZSS matching over a
4 KiB window that starts out full of spaces. The last byte is padded with the start of a
match token so a decoder cannot mistake the padding for one more token. The script decodes
its own output to check it; the files were also checked with libmspack's msexpand.
"""

import heapq
import struct

WINDOW = 4096
SIZES = [16, 16, 32, 64, 256]  # MATCHLEN1, MATCHLEN2, LITLEN, OFFSET, LITERAL
FIXED = {16: 4, 32: 5, 64: 6, 256: 8}


class Bits:
    def __init__(self):
        self.out = bytearray()
        self.acc = 0
        self.n = 0

    def put(self, value, n):
        for i in range(n - 1, -1, -1):
            self.acc = self.acc << 1 | (value >> i & 1)
            self.n += 1
            if self.n == 8:
                self.out.append(self.acc)
                self.acc = self.n = 0


def tokens(data):
    """Greedy LZSS: ('m', length, distance) and ('l', byte) over a space-filled window."""
    hist = bytearray(b" " * WINDOW) + data
    base = WINDOW
    index = {}
    for i in range(WINDOW - 2):
        index.setdefault(bytes(hist[i:i + 3]), []).append(i)
    out = []
    i = 0
    while i < len(data):
        p = base + i
        best_len, best_dist = 0, 0
        for c in reversed(index.get(bytes(hist[p:p + 3]), [])[-64:]):
            d = p - c
            if d >= WINDOW:
                continue
            ln = 0
            while ln < 17 and p + ln < len(hist) and hist[c + ln] == hist[p + ln]:
                ln += 1
            if ln > best_len:
                best_len, best_dist = ln, d
        step = best_len if best_len >= 3 else 1
        if best_len >= 3:
            out.append(("m", best_len, best_dist))
        else:
            out.append(("l", data[i]))
        for k in range(step):
            q = p + k
            if q + 3 <= len(hist):
                index.setdefault(bytes(hist[q:q + 3]), []).append(q)
        i += step
    return out


def group(toks):
    """Turns tokens into (table, symbol, extra) codes with literal runs of at most 32."""
    codes = []
    lit_run = False
    i = 0
    while i < len(toks):
        t = toks[i]
        table = 1 if lit_run else 0
        if t[0] == "m":
            _, ln, d = t
            codes.append((table, ln - 2, None))
            codes.append((3, d >> 6, ("raw", d & 63, 6)))
            lit_run = False
            i += 1
        else:
            run = []
            while i < len(toks) and toks[i][0] == "l" and len(run) < 32:
                run.append(toks[i][1])
                i += 1
            codes.append((table, 0, None))
            codes.append((2, len(run) - 1, None))
            for b in run:
                codes.append((4, b, None))
            lit_run = len(run) != 32
    return codes


def huff_lengths(freq, limit=15):
    used = [s for s, f in enumerate(freq) if f]
    if len(used) < 2:
        return None  # use the fixed lengths
    heap = [(freq[s], [s]) for s in used]
    heapq.heapify(heap)
    lens = [0] * len(freq)
    while len(heap) > 1:
        a = heapq.heappop(heap)
        b = heapq.heappop(heap)
        for s in a[1] + b[1]:
            lens[s] += 1
        heapq.heappush(heap, (a[0] + b[0], a[1] + b[1]))
    # Length-limit: clamp, then lengthen the shortest codes until the Kraft sum fits.
    lens = [min(l, limit) for l in lens]
    while sum(2.0 ** -l for l in lens if l) > 1:
        s = max((s for s in used if lens[s] < limit), key=lambda s: (lens[s], -freq[s]))
        lens[s] += 1
    while True:  # fill any slack so the code is complete
        kraft = sum(2.0 ** -l for l in lens if l)
        if kraft == 1:
            break
        s = next(s for s in sorted(used, key=lambda s: -freq[s])
                 if lens[s] > 1 and kraft + 2.0 ** -lens[s] <= 1)
        lens[s] -= 1
    return lens


def canonical(lens):
    codes = {}
    code = 0
    for ln in range(1, 17):
        for s, l in enumerate(lens):
            if l == ln:
                codes[s] = (code, ln)
                code += 1
        code <<= 1
    return codes


def encode_lens(kind, lens, bits):
    if kind == 3:
        for l in lens:
            bits.put(l, 4)
        return
    c = lens[0]
    bits.put(c, 4)
    for l in lens[1:]:
        if kind == 1:
            if l == c:
                bits.put(0, 1)
            elif l == c + 1:
                bits.put(2, 2)
            else:
                bits.put(3, 2)
                bits.put(l, 4)
        else:
            if c - 1 <= l <= c + 1:
                bits.put(l - c + 1, 2)
            else:
                bits.put(3, 2)
                bits.put(l, 4)
        c = l


def cost(kind, lens):
    b = Bits()
    encode_lens(kind, lens, b)
    return len(b.out) * 8 + b.n


def kwaj_lzh(data, with_length, forced_types=None):
    codes = group(tokens(data))
    freq = [[0] * n for n in SIZES]
    for t, s, _ in codes:
        freq[t][s] += 1
    types, all_lens = [], []
    for i, n in enumerate(SIZES):
        lens = huff_lengths(freq[i])
        if lens is None:
            types.append(0)
            all_lens.append([FIXED[n]] * n)
            continue
        if forced_types:
            kind = forced_types[i]
        else:
            kind = min((1, 2, 3), key=lambda k: cost(k, lens))
        types.append(kind)
        all_lens.append(lens)
    bits = Bits()
    for t in types + [0]:
        bits.put(t, 4)
    for kind, lens in zip(types, all_lens):
        if kind:
            encode_lens(kind, lens, bits)
    tables = [canonical(l) for l in all_lens]
    for t, s, extra in codes:
        code, ln = tables[t][s]
        bits.put(code, ln)
        if extra:
            bits.put(extra[1], extra[2])
    # Pad with the start of a match token from the table the next token would use.
    if bits.n:
        last_lit_run = False
        for t, s, _ in codes:
            if t == 2:
                last_lit_run = s != 31
            elif t in (0, 1) and s:
                last_lit_run = False
        table = tables[1 if last_lit_run else 0]
        sym = min(s for s in table if s)
        code, ln = table[sym]
        pad = (code << 16 | 0xFFFF) >> max(0, ln + 16 - (8 - bits.n))
        bits.put(pad, 8 - bits.n)
    payload = bytes(bits.out)
    assert decode(payload)[: len(data)] == data
    assert decode(payload) == data, "padding decoded as a token"
    flags = 1 if with_length else 0
    head = b"KWAJ\x88\xf0\x27\xd1" + struct.pack("<HHH", 3, 14 + 4 * with_length, flags)
    if with_length:
        head += struct.pack("<I", len(data))
    return head + payload


def decode(payload):
    """A straightforward decoder after kwajd.c's description, to check the encoder."""
    pos_bits = [0]
    total = len(payload) * 8

    def get(n):
        v = 0
        for _ in range(n):
            p = pos_bits[0]
            bit = payload[p >> 3] >> (7 - (p & 7)) & 1 if p < total else 0
            v = v << 1 | bit
            pos_bits[0] += 1
        return v

    def over():
        return pos_bits[0] > total

    types = [get(4) for _ in range(6)]
    tabs = []
    for i, n in enumerate(SIZES):
        kind = types[i]
        if kind == 0:
            lens = [FIXED[n]] * n
        elif kind == 3:
            lens = [get(4) for _ in range(n)]
        else:
            c = get(4)
            lens = [c]
            for _ in range(n - 1):
                if kind == 1:
                    if get(1):
                        c = c + 1 if get(1) == 0 else get(4)
                else:
                    sel = get(2)
                    c = get(4) if sel == 3 else c + sel - 1
                lens.append(c)
        tabs.append({v: s for s, v in canonical(lens).items()})

    def sym(t):
        code, ln = 0, 0
        while (code, ln) not in tabs[t]:
            code = code << 1 | get(1)
            ln += 1
        return tabs[t][(code, ln)]

    win = bytearray(b" " * WINDOW)
    pos = 0
    out = bytearray()
    lit_run = False
    while True:
        ln = sym(1 if lit_run else 0)
        if over():
            break
        if ln:
            d = sym(3) << 6 | get(6)
            if over():
                break
            lit_run = False
            for _ in range(ln + 2):
                win[pos] = win[(pos - d) % WINDOW]
                out.append(win[pos])
                pos = (pos + 1) % WINDOW
        else:
            run = sym(2) + 1
            if over():
                break
            lit_run = run != 32
            for _ in range(run):
                b = sym(4)
                if over():
                    return bytes(out)
                win[pos] = b
                out.append(b)
                pos = (pos + 1) % WINDOW
    return bytes(out)


def main():
    sample = open("sample.txt", "rb").read()
    open("sample-lzh.kwj", "wb").write(kwaj_lzh(sample, True))
    # Short input, no length field: the decoder must find the end by itself; table
    # encodings forced to types 1, 2, 3, 1, 2 so every encoding is exercised.
    small = b"KWAJ LZ+Huffman " * 3 + bytes(range(256)) + b"   spaces   " + b"x" * 40
    open("lzh-nolen.bin", "wb").write(small)
    open("lzh-nolen.kwj", "wb").write(kwaj_lzh(small, False, [1, 2, 3, 1, 2]))


if __name__ == "__main__":
    main()
