#!/usr/bin/env python3
"""Writes filters.ace (and prints its members' sizes and CRC-32s): ACE 2.0 blocked members
that switch between every mode (no WinAce is available to make them).

    python3 -I make_filters.py /path/to/acefile.py   # in this directory

acefile (https://github.com/droe/acefile, BSD-2-Clause) is the reference: its own SOUND
channel and PIC row decoders are driven with a recording bit source, so the symbols chosen
here are written exactly where its decoder reads them, and the script then decodes the
archive with acefile and checks the CRC-32s it prints. LZ77 is written as literals and
explicit-distance matches; EXE and DELTA ranges are the forward transforms of chosen data;
SOUND and PIC ranges are random symbol streams (their output is whatever acefile decodes).

Member 1 (non-solid): text with matches, EXE rel32 code, EXE rel16 code, DELTA (twice, the
byte differences running on), SOUND 8, SOUND 16, SOUND 32A, SOUND 32B, PIC (1 plane), text,
PIC again (3 planes, decoders 0-2, width not a multiple of the planes), text.
Member 2 (solid): starts with a match into member 1's last text, then text.
"""

import importlib.util
import random
import struct
import sys
import zlib

spec = importlib.util.spec_from_file_location('acefile', sys.argv[1])
acefile = importlib.util.module_from_spec(spec)
spec.loader.exec_module(acefile)
ACE, Huffman, Sound, Pic = acefile.ACE, acefile.Huffman, acefile.Sound, acefile.Pic

rnd = random.Random(2026)

# The encoder runs acefile's decoders without a bit stream; a mode switch they read is
# written here instead.
_read_mode = acefile.AceMode.read_from.__func__
acefile.AceMode.read_from = classmethod(
    lambda cls, bs: 'switch' if bs is None else _read_mode(cls, bs))


class Writer:
    """acefile's BitStream in reverse: bits MSB first in little-endian 32-bit words."""

    def __init__(self):
        self.words = []
        self.acc = 0
        self.n = 0

    def put(self, value, bits):
        for i in range(bits - 1, -1, -1):
            self.acc = (self.acc << 1) | ((value >> i) & 1)
            self.n += 1
            if self.n == 32:
                self.words.append(self.acc)
                self.acc = self.n = 0

    def golomb(self, value, r_bits):
        self.put(value & ((1 << r_bits) - 1), r_bits)
        for _ in range(value >> r_bits):
            self.put(1, 1)
        self.put(0, 1)

    def data(self):
        words = list(self.words)
        if self.n:
            words.append(self.acc << (32 - self.n))
        words += [0, 0]  # room for the decoder's peeks
        return b''.join(struct.pack('<I', w) for w in words)


def bits_for(n):
    return max(1, (n - 1).bit_length())


class Code:
    """A Huffman code with the given widths, as acefile builds it from them."""

    def __init__(self, widths, max_width):
        self.widths, self.max_width = list(widths), max_width
        tree = Huffman._make_tree(list(widths), max_width)
        self.codes = {}
        for index, sym in enumerate(tree.codes):
            if sym not in self.codes:
                self.codes[sym] = index >> (max_width - tree.widths[sym])

    def put(self, w, sym):
        w.put(self.codes[sym], self.widths[sym])

    def write_tree(self, w):
        """Huffman.read_tree in reverse (widths delta-coded, zero runs)."""
        widths = self.widths
        while widths and widths[-1] == 0:
            widths = widths[:-1]
        used = [x for x in widths if x]
        lower = min(used) - 1
        rel = [x - lower if x else 0 for x in widths]
        upper = max(rel) + 1
        stored = [rel[0]] + [(rel[i] - rel[i - 1]) % upper for i in range(1, len(rel))]
        width_code = Code([bits_for(upper + 1)] * (upper + 1), 7)
        w.put(len(widths) - 1, 9)
        w.put(lower, 4)
        w.put(upper, 4)
        for x in width_code.widths:
            w.put(x, 3)
        i = 0
        while i < len(stored):
            run = 0
            while i + run < len(stored) and stored[i + run] == 0 and run < 19:
                run += 1
            if run >= 4:
                width_code.put(w, upper)
                w.put(run - 4, 4)
                i += run
            else:
                width_code.put(w, stored[i])
                i += 1


def lz_widths():
    widths = []
    for s in range(LZ_CODES):
        if s < 128 and (chr(s).islower() or s == 32):
            widths.append(6)
        elif 33 <= s < 127:
            widths.append(9)
        else:
            widths.append(10)
    return widths


LZ_CODES = 260 + 22 + 2
TYPECODE = 260 + 22 + 1
LZ_MAIN = Code(lz_widths(), 11)
LZ_LEN = Code([8] * 255, 11)
SOUND_CODE = Code([9] * Sound.NUMCODES, 10)


class Member:
    def __init__(self):
        self.w = Writer()
        self.lz_left = 0
        self.out = bytearray()       # what the member decodes to

    def lz_symbol(self, sym):
        if self.lz_left == 0:
            LZ_MAIN.write_tree(self.w)
            LZ_LEN.write_tree(self.w)
            self.lz_left = 32767
            self.w.put(self.lz_left, 15)
        self.lz_left -= 1
        LZ_MAIN.put(self.w, sym)

    def literals(self, data):
        for b in data:
            self.lz_symbol(b)

    def match(self, dist, length):
        """An explicit-distance match (distance and length as decoded)."""
        d = dist - 1
        width = d.bit_length()
        self.lz_symbol(260 + width)
        if width >= 2:
            self.w.put(d - (1 << (width - 1)), width - 1)
        bias = 2 if d <= 255 else 3 if d <= 8191 else 4
        LZ_LEN.put(self.w, length - bias)

    def text(self, data, history=b''):
        """Literals and greedy matches within `history + data` (LZ77 mode)."""
        buf = history + data
        i = len(history)
        while i < len(buf):
            best = (0, 0)
            for d in range(1, min(i, 2000) + 1):
                n = 0
                while i + n < len(buf) and n < 200 and buf[i + n - d] == buf[i + n]:
                    n += 1
                if n > best[0]:
                    best = (n, d)
            n, d = best
            if n >= 5:
                self.match(d, n)
                i += n
            else:
                self.lz_symbol(buf[i])
                i += 1
        self.out += data

    def mode(self, sym_writer, mode, *params):
        sym_writer(TYPECODE)
        self.w.put(mode, 8)
        if mode == ACE.MODE_LZ77_DELTA:
            self.w.put(params[0], 8)
            self.w.put(params[1], 17)
        elif mode == ACE.MODE_LZ77_EXE:
            self.w.put(params[0], 8)

    def lz_mode(self, mode, *params):
        self.mode(self.lz_symbol, mode, *params)


def x86(n, rel32):
    """Code-like bytes with calls and jumps, none in the last 8 bytes."""
    out = bytearray()
    while len(out) < n - 8:
        r = rnd.random()
        if r < 0.15:
            out += b'\xe8' + rnd.randbytes(4 if rel32 else 2)
        elif r < 0.25:
            out += b'\xe9' + rnd.randbytes(2)
        else:
            out.append(rnd.choice(b'\x55\x89\xe5\x83\xec\x8b\x45\x08\x5d\xc3\x90'))
    out += b'\x90' * (n - len(out))
    return bytes(out)


def exe_forward(data, base, rel32):
    """The inverse of acefile's EXE pass over one range (no opcode in the last bytes)."""
    out = bytearray(data)
    i = 0
    while i + 4 < len(out):
        pos = base + i
        if out[i] == 0xE8 and rel32:
            v = struct.unpack_from('<I', out, i + 1)[0]
            struct.pack_into('<I', out, i + 1, (v + pos) & 0xFFFFFFFF)
            i += 5
        elif out[i] in (0xE8, 0xE9):
            v = struct.unpack_from('<H', out, i + 1)[0]
            struct.pack_into('<H', out, i + 1, (v + pos) & 0xFFFF)
            i += 3
        else:
            i += 1
    return bytes(out)


class Recorder:
    """A bit source for acefile's decoders that chooses values and writes them."""

    def __init__(self, member, choose):
        self.m, self.choose = member, choose

    def read_bits(self, bits):
        v = self.choose('bits', bits)
        self.m.w.put(v, bits)
        return v

    def read_golomb_rice(self, r_bits, signed=False):
        v = self.choose('golomb', r_bits)
        enc = v if not signed else (2 * v if v >= 0 else -2 * v - 1)
        self.m.w.golomb(enc, r_bits)
        return v


class SoundSymbols:
    """acefile's Sound.SymbolReader in reverse, choosing each symbol."""

    def __init__(self, member, models):
        self.m, self.models, self.left = member, models, 0
        self.forced = None
        self.no_runs = False

    def read_symbol(self, bs, model):
        if self.left == 0:
            for _ in range(self.models):
                SOUND_CODE.write_tree(self.m.w)
            self.left = 32767
            self.m.w.put(self.left, 15)
        self.left -= 1
        if self.forced is not None:
            sym, self.forced = self.forced, None
        elif not self.no_runs and rnd.random() < 0.05:
            sym = rnd.randrange(0, 8)                       # a run of zeros
        else:
            v = min(int(abs(rnd.gauss(0, 6))), 255)         # a small residual
            sym = 32 + v
        SOUND_CODE.put(self.m.w, sym)
        return sym


def sound(member, mode, n):
    """n samples in SOUND mode `mode`, then a switch back to LZ77."""
    sub = mode - ACE.MODE_SOUND_8
    channels = Sound.NUMCHANNELS[sub]
    reader = SoundSymbols(member, channels * 3)
    chans = [Sound.Channel(reader, i) for i in range(channels)]
    for i in range(n):
        reader.no_runs = i >= n - 64
        ch = chans[Sound.USECHANNELS[sub][i % 4]]
        value = ch.get(None)
        sample = acefile.c_uchar(value + ch.rar_predict())
        member.out.append(sample)
        ch.rar_adjust(acefile.c_schar(sample))
    # The next sample's channel reads the switch (no run is pending: see no_runs).
    reader.forced = Sound.TYPECODE
    v = chans[Sound.USECHANNELS[sub][0]].get(None)
    assert v == 'switch'
    member.w.put(ACE.MODE_LZ77, 8)


def pic(member, width, planes, rows):
    def choose(kind, arg):
        if kind == 'bits' and arg == 2:
            return rnd.randrange(0, 3)            # pixel decoder of planes 1..
        if kind == 'golomb':
            return int(rnd.gauss(0, 3))           # a prediction error
        raise AssertionError((kind, arg))
    rec = Recorder(member, choose)
    member.w.golomb(width, 12)
    member.w.golomb(planes, 2)
    p = Pic()

    class Dims:
        def read_golomb_rice(self, r_bits, signed=False):
            return dims.pop(0)
    dims = [width, planes]
    p.reinit(Dims())
    for _ in range(rows):
        member.w.put(1, 1)
        member.out += bytes(p._row(rec))
    member.w.put(0, 1)
    member.w.put(ACE.MODE_LZ77, 8)


def words(n, seed):
    r = random.Random(seed)
    vocab = [b'ace', b'sound', b'picture', b'delta', b'exe', b'block', b'mode', b'filter']
    out = bytearray()
    while len(out) < n:
        out += r.choice(vocab) + b' '
    return bytes(out[:n])


def member1():
    m = Member()
    m.text(words(600, 1))
    # EXE, rel32 calls.
    code = x86(700, True)
    m.lz_mode(ACE.MODE_LZ77_EXE, 1)
    m.literals(exe_forward(code, len(m.out), True))
    m.out += code
    # EXE, rel16 calls.
    code = x86(500, False)
    m.lz_mode(ACE.MODE_LZ77_EXE, 0)
    m.literals(exe_forward(code, len(m.out), False))
    m.out += code
    # DELTA twice: 3 planes of 64, then 4 planes of 50; the running byte sum carries on.
    last = 0
    for dist, length in [(3, 192), (4, 200)]:
        data = bytes((i * 7 + (i % dist) * 40 + (i // 9)) & 0xFF for i in range(length))
        plane = length // dist
        pre = bytearray(length)
        for pos in range(plane):
            for k in range(dist):
                pre[k * plane + pos] = data[pos * dist + k]
        stored = bytearray()
        for b in pre:
            stored.append((b - last) & 0xFF)
            last = b
        m.lz_mode(ACE.MODE_LZ77_DELTA, dist, length)
        m.literals(stored)
        m.out += data
    for mode, n in [(ACE.MODE_SOUND_8, 800), (ACE.MODE_SOUND_16, 1200),
                    (ACE.MODE_SOUND_32A, 1000), (ACE.MODE_SOUND_32B, 1000)]:
        m.lz_mode(mode)
        sound(m, mode, n)
    m.lz_mode(ACE.MODE_PIC)
    pic(m, 40, 1, 12)
    m.text(words(200, 2))
    m.lz_mode(ACE.MODE_PIC)
    pic(m, 50, 3, 10)
    tail = words(300, 3)
    m.text(tail)
    return m, tail


def member2(tail):
    m = Member()
    # A match reaching into member 1's last text (the dictionary carries over).
    m.match(len(tail), 40)
    m.out += tail[:40]
    m.text(words(400, 4))
    return m


def ace_crc16(body):
    return (zlib.crc32(body) ^ 0xFFFFFFFF) & 0xFFFF


def hdr(body):
    return struct.pack('<HH', ace_crc16(body), len(body)) + body


def file_header(name, data, packed, solid):
    flags = 0x0001 | (0x8000 if solid else 0)
    crc = zlib.crc32(data) ^ 0xFFFFFFFF
    body = struct.pack('<BHLL', 1, flags, len(packed), len(data))
    body += struct.pack('<LLLBBHHH', 0x5B8B8985, 0x20, crc, 2, 3, 0x000A, 0, len(name))
    return hdr(body + name) + packed


def main():
    m1, tail = member1()
    m2 = member2(tail)
    main_body = struct.pack('<BH', 0, 0) + b'**ACE**' + struct.pack('<BBBBL', 20, 20, 2, 0,
                                                                    0x5B8B8985)
    main_body += b'\0' * 8 + b'\0'
    archive = hdr(main_body)
    archive += file_header(b'filters.bin', bytes(m1.out), m1.w.data(), False)
    archive += file_header(b'solid.txt', bytes(m2.out), m2.w.data(), True)
    open('filters.ace', 'wb').write(archive)
    expected = {b'filters.bin': bytes(m1.out), b'solid.txt': bytes(m2.out)}
    with acefile.open('filters.ace') as f:
        for member in f:
            data = f.read(member)
            assert data == expected[member.filename.encode()], member.filename
            print('%s\t%d\t%08x' % (member.filename, len(data), zlib.crc32(data)))


if __name__ == '__main__':
    main()
