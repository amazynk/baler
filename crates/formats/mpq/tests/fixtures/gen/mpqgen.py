"""Writes small MPQ archives for baler's MPQ reader tests.

Run with `python3 -I mpqgen.py OUTDIR`. Everything here is written from scratch for
the tests: the archive writer, a PKWARE DCL implode encoder (blast.c's code tables),
a port of StormLib's adaptive Huffman compressor (huff.cpp, MIT), an IMA ADPCM
encoder and the sparse encoder. zlib, bz2 and lzma come from Python's standard library.
"""

import bz2
import hashlib
import lzma
import os
import struct
import sys
import zlib

# ---------------------------------------------------------------- crypto

def _crypt_table():
    table = [0] * 0x500
    seed = 0x00100001
    for index in range(0x100):
        i = index
        for _ in range(5):
            seed = (seed * 125 + 3) % 0x2AAAAB
            high = (seed & 0xFFFF) << 16
            seed = (seed * 125 + 3) % 0x2AAAAB
            table[i] = high | (seed & 0xFFFF)
            i += 0x100
    return table


CRYPT = _crypt_table()
M32 = 0xFFFFFFFF


def hash_string(name, kind):
    seed1, seed2 = 0x7FED7FED, 0xEEEEEEEE
    for ch in name.encode():
        if ch == ord('/'):
            ch = ord('\\')
        if ord('a') <= ch <= ord('z'):
            ch -= 32
        seed1 = (CRYPT[(kind << 8) + ch] ^ ((seed1 + seed2) & M32)) & M32
        seed2 = (ch + seed1 + seed2 + (seed2 << 5) + 3) & M32
    return seed1


def encrypt(data, key):
    n = len(data) // 4
    words = list(struct.unpack('<%dI' % n, data[:n * 4]))
    seed = 0xEEEEEEEE
    for i, plain in enumerate(words):
        seed = (seed + CRYPT[0x400 + (key & 0xFF)]) & M32
        words[i] = plain ^ ((key + seed) & M32)
        key = ((((~key) << 21) & M32) + 0x11111111 & M32) | (key >> 11)
        seed = (plain + seed + (seed << 5) + 3) & M32
    return struct.pack('<%dI' % n, *words) + data[n * 4:]


def file_key(name, offset, size, fix):
    base = name.replace('/', '\\').split('\\')[-1]
    key = hash_string(base, 3)
    if fix:
        key = ((key + offset) & M32) ^ size
    return key

def _rot(x, k):
    return ((x << k) | (x >> (32 - k))) & M32


def jenkins(name):
    """lookup3 hashlittle2 with seeds 2 and 1 over the lowercased name (HET names)."""
    data = name.replace('/', '\\').lower().encode()
    a = b = (0xDEADBEEF + len(data) + 2) & M32
    c = (a + 1) & M32

    def mix(a, b, c):
        a = (a - c) & M32; a ^= _rot(c, 4); c = (c + b) & M32
        b = (b - a) & M32; b ^= _rot(a, 6); a = (a + c) & M32
        c = (c - b) & M32; c ^= _rot(b, 8); b = (b + a) & M32
        a = (a - c) & M32; a ^= _rot(c, 16); c = (c + b) & M32
        b = (b - a) & M32; b ^= _rot(a, 19); a = (a + c) & M32
        c = (c - b) & M32; c ^= _rot(b, 4); b = (b + a) & M32
        return a, b, c

    def final(a, b, c):
        c ^= b; c = (c - _rot(b, 14)) & M32
        a ^= c; a = (a - _rot(c, 11)) & M32
        b ^= a; b = (b - _rot(a, 25)) & M32
        c ^= b; c = (c - _rot(b, 16)) & M32
        a ^= c; a = (a - _rot(c, 4)) & M32
        b ^= a; b = (b - _rot(a, 14)) & M32
        c ^= b; c = (c - _rot(b, 24)) & M32
        return a, b, c

    while len(data) > 12:
        x, y, z = struct.unpack_from('<III', data)
        a, b, c = mix((a + x) & M32, (b + y) & M32, (c + z) & M32)
        data = data[12:]
    if data:
        tail = data + b'\0' * (12 - len(data))
        x, y, z = struct.unpack('<III', tail)
        a, b, c = final((a + x) & M32, (b + y) & M32, (c + z) & M32)
    return (b << 32) | c


def pack_bits(values, width):
    acc = 0
    for i, v in enumerate(values):
        acc |= v << (i * width)
    return acc.to_bytes((len(values) * width + 7) // 8, 'little')


def het_bet(names, blocks):
    """HET and BET tables (with their 12-byte headers) for `names[i]` -> `blocks[i]`."""
    n = len(names)
    hashes = [(jenkins(nm) & (2 ** 64 - 1)) | (1 << 63) for nm in names]
    total = n * 4 // 3 + 1
    index_bits = max(1, (n - 1).bit_length())
    slots = [0] * total
    index = [0] * total
    for i, h in enumerate(hashes):
        slot = h % total
        while slots[slot]:
            slot = (slot + 1) % total
        slots[slot] = h >> 56
        index[slot] = i
    idx = pack_bits(index, index_bits)
    het = struct.pack('<8I', 32 + total + len(idx), n, total, 64, index_bits, 0, index_bits, len(idx))
    het += bytes(slots) + idx
    flags = sorted(set(b[3] for b in blocks))
    widths = [32, 32, 32, 8]
    rec = 0
    for i, b in enumerate(blocks):
        fields = [b[0], b[2], b[1], flags.index(b[3])]
        at = 0
        for v, w in zip(fields, widths):
            rec |= v << (i * 104 + at)
            at += w
    rec = rec.to_bytes((n * 104 + 7) // 8, 'little')
    names2 = pack_bits([h & (2 ** 56 - 1) for h in hashes], 56)
    bet_head = [0, n, 0x10, 104, 0, 32, 64, 96, 104, 32, 32, 32, 8, 0, 56, 0, 56, len(names2), len(flags)]
    body = struct.pack('<%dI' % len(flags), *flags) + rec + names2
    bet_head[0] = 76 + len(body)
    bet = struct.pack('<19I', *bet_head) + body
    het = b'HET\x1a' + struct.pack('<II', 1, len(het)) + encrypt(het, hash_string('(hash table)', 3))
    bet = b'BET\x1a' + struct.pack('<II', 1, len(bet)) + encrypt(bet, hash_string('(block table)', 3))
    return het, bet

# ---------------------------------------------------------------- bit writer (LSB first)

class Bits:
    def __init__(self):
        self.out = bytearray()
        self.acc = 0
        self.n = 0

    def put(self, value, count):
        self.acc |= value << self.n
        self.n += count
        while self.n >= 8:
            self.out.append(self.acc & 0xFF)
            self.acc >>= 8
            self.n -= 8

    def bytes(self):
        if self.n:
            return bytes(self.out) + bytes([self.acc & 0xFF])
        return bytes(self.out)

# ---------------------------------------------------------------- PKWARE DCL implode

LITLEN = [11, 124, 8, 7, 28, 7, 188, 13, 76, 4, 10, 8, 12, 10, 12, 10, 8, 23, 8, 9, 7, 6, 7, 8,
          7, 6, 55, 8, 23, 24, 12, 11, 7, 9, 11, 12, 6, 7, 22, 5, 7, 24, 6, 11, 9, 6, 7, 22,
          7, 11, 38, 7, 9, 8, 25, 11, 8, 11, 9, 12, 8, 12, 5, 38, 5, 38, 5, 11, 7, 5, 6, 21,
          6, 10, 53, 8, 7, 24, 10, 27, 44, 253, 253, 253, 252, 252, 252, 13, 12, 45, 12,
          45, 12, 61, 12, 45, 44, 173]
LENLEN = [2, 35, 36, 53, 38, 23]
DISTLEN = [2, 20, 53, 230, 247, 151, 248]
BASE = [3, 2, 4, 5, 6, 7, 8, 9, 10, 12, 16, 24, 40, 72, 136, 264]
EXTRA = [0, 0, 0, 0, 0, 0, 0, 0, 1, 2, 3, 4, 5, 6, 7, 8]


def canonical(rep):
    lengths = []
    for r in rep:
        lengths += [r & 15] * ((r >> 4) + 1)
    codes = {}
    code = 0
    for length in range(1, 14):
        for sym, l in enumerate(lengths):
            if l == length:
                codes[sym] = (code, length)
                code += 1
        code <<= 1
    return codes


LITC, LENC, DISTC = canonical(LITLEN), canonical(LENLEN), canonical(DISTLEN)


def put_code(bits, code):
    value, length = code
    for i in range(length - 1, -1, -1):
        bits.put(((value >> i) & 1) ^ 1, 1)


def put_length(bits, length):
    for sym in range(16):
        if BASE[sym] <= length < BASE[sym] + (1 << EXTRA[sym]):
            put_code(bits, LENC[sym])
            bits.put(length - BASE[sym], EXTRA[sym])
            return
    raise ValueError(length)


def implode(data, coded_literals=False, dict_bits=6):
    bits = Bits()
    bits.put(1 if coded_literals else 0, 8)
    bits.put(dict_bits, 8)
    window = 1 << (dict_bits + 6)
    i = 0
    while i < len(data):
        best_len, best_dist = 0, 0
        for dist in range(1, min(i, window) + 1):
            length = 0
            while length < 518 and i + length < len(data) and data[i + length - dist] == data[i + length]:
                length += 1
            if length == 2 and dist > 256:
                continue
            if length > best_len:
                best_len, best_dist = length, dist
                if length == 518:
                    break
        if best_len >= 2:
            bits.put(1, 1)
            put_length(bits, best_len)
            shift = 2 if best_len == 2 else dict_bits
            d = best_dist - 1
            put_code(bits, DISTC[d >> shift])
            bits.put(d & ((1 << shift) - 1), shift)
            i += best_len
        else:
            bits.put(0, 1)
            if coded_literals:
                put_code(bits, LITC[data[i]])
            else:
                bits.put(data[i], 8)
            i += 1
    bits.put(1, 1)
    put_length(bits, 519)
    return bits.bytes()

# ---------------------------------------------------------------- Storm Huffman

# StormLib's DataDistribution_* weight tables (src/huffman/huff.cpp, MIT, Copyright (c)
# 1999-2013 Ladislav Zezula) as {byte: weight}, for compression types 0-8.
WEIGHTS = [
    # 0: sparse
    {0: 0x0A, 255: 0x02},
    # 1: binary
    {0: 0x54, 1: 0x16, 2: 0x16, 3: 0x0D, 4: 0x0C, 5: 0x08, 6: 0x06, 7: 0x05, 8: 0x06, 9: 0x05, 10: 0x06, 11: 0x03, 12: 0x04, 13: 0x04, 14: 0x03, 15: 0x05, 16: 0x0E, 17: 0x0B, 18: 0x14, 19: 0x13, 20: 0x13, 21: 0x09, 22: 0x0B, 23: 0x06, 24: 0x05, 25: 0x04, 26: 0x03, 27: 0x02, 28: 0x03, 29: 0x02, 30: 0x02, 31: 0x02, 32: 0x0D, 33: 0x07, 34: 0x09, 35: 0x06, 36: 0x06, 37: 0x04, 38: 0x03, 39: 0x02, 40: 0x04, 41: 0x03, 42: 0x03, 43: 0x03, 44: 0x03, 45: 0x03, 46: 0x02, 47: 0x02, 48: 0x09, 49: 0x06, 50: 0x04, 51: 0x04, 52: 0x04, 53: 0x04, 54: 0x03, 55: 0x02, 56: 0x03, 57: 0x02, 58: 0x02, 59: 0x02, 60: 0x02, 61: 0x03, 62: 0x02, 63: 0x04, 64: 0x08, 65: 0x03, 66: 0x04, 67: 0x07, 68: 0x09, 69: 0x05, 70: 0x03, 71: 0x03, 72: 0x03, 73: 0x03, 74: 0x02, 75: 0x02, 76: 0x02, 77: 0x03, 78: 0x02, 79: 0x02, 80: 0x03, 81: 0x02, 82: 0x02, 83: 0x02, 84: 0x02, 85: 0x02, 86: 0x02, 87: 0x02, 88: 0x02, 89: 0x01, 90: 0x01, 91: 0x01, 92: 0x02, 93: 0x01, 94: 0x02, 95: 0x02, 96: 0x06, 97: 0x0A, 98: 0x08, 99: 0x08, 100: 0x06, 101: 0x07, 102: 0x04, 103: 0x03, 104: 0x04, 105: 0x04, 106: 0x02, 107: 0x02, 108: 0x04, 109: 0x02, 110: 0x03, 111: 0x03, 112: 0x04, 113: 0x03, 114: 0x07, 115: 0x07, 116: 0x09, 117: 0x06, 118: 0x04, 119: 0x03, 120: 0x03, 121: 0x02, 122: 0x01, 123: 0x02, 124: 0x02, 125: 0x02, 126: 0x02, 127: 0x02, 128: 0x0A, 129: 0x02, 130: 0x02, 131: 0x03, 132: 0x02, 133: 0x02, 134: 0x01, 135: 0x01, 136: 0x02, 137: 0x02, 138: 0x02, 139: 0x06, 140: 0x03, 141: 0x05, 142: 0x02, 143: 0x03, 144: 0x02, 145: 0x01, 146: 0x01, 147: 0x01, 148: 0x01, 149: 0x01, 150: 0x01, 151: 0x01, 152: 0x01, 153: 0x01, 154: 0x01, 155: 0x02, 156: 0x03, 157: 0x01, 158: 0x01, 159: 0x01, 160: 0x02, 161: 0x01, 162: 0x01, 163: 0x01, 164: 0x01, 165: 0x01, 166: 0x01, 167: 0x02, 168: 0x04, 169: 0x04, 170: 0x04, 171: 0x07, 172: 0x09, 173: 0x08, 174: 0x0C, 175: 0x02, 176: 0x01, 177: 0x01, 178: 0x01, 179: 0x01, 180: 0x01, 181: 0x01, 182: 0x01, 183: 0x01, 184: 0x01, 185: 0x01, 186: 0x01, 187: 0x01, 188: 0x02, 189: 0x01, 190: 0x01, 191: 0x03, 192: 0x04, 193: 0x01, 194: 0x02, 195: 0x04, 196: 0x05, 197: 0x01, 198: 0x01, 199: 0x01, 200: 0x01, 201: 0x01, 202: 0x01, 203: 0x01, 204: 0x02, 205: 0x01, 206: 0x01, 207: 0x01, 208: 0x04, 209: 0x01, 210: 0x01, 211: 0x01, 212: 0x01, 213: 0x01, 214: 0x02, 215: 0x01, 216: 0x01, 217: 0x01, 218: 0x01, 219: 0x01, 220: 0x01, 221: 0x01, 222: 0x01, 223: 0x01, 224: 0x02, 225: 0x01, 226: 0x01, 227: 0x01, 228: 0x01, 229: 0x01, 230: 0x01, 231: 0x01, 232: 0x03, 233: 0x01, 234: 0x01, 235: 0x01, 236: 0x01, 237: 0x01, 238: 0x01, 239: 0x01, 240: 0x02, 241: 0x01, 242: 0x01, 243: 0x01, 244: 0x01, 245: 0x01, 246: 0x01, 247: 0x02, 248: 0x02, 249: 0x01, 250: 0x01, 251: 0x02, 252: 0x02, 253: 0x02, 254: 0x06, 255: 0x4B},
    # 2: text
    {9: 0x03, 10: 0x27, 13: 0x23, 32: 0xFF, 33: 0x01, 34: 0x01, 35: 0x01, 36: 0x01, 37: 0x01, 38: 0x01, 39: 0x01, 40: 0x02, 41: 0x02, 42: 0x01, 43: 0x01, 44: 0x06, 45: 0x0E, 46: 0x10, 47: 0x04, 48: 0x06, 49: 0x08, 50: 0x05, 51: 0x04, 52: 0x04, 53: 0x03, 54: 0x03, 55: 0x02, 56: 0x02, 57: 0x03, 58: 0x03, 59: 0x01, 60: 0x01, 61: 0x02, 62: 0x01, 63: 0x01, 64: 0x01, 65: 0x04, 66: 0x02, 67: 0x04, 68: 0x02, 69: 0x02, 70: 0x02, 71: 0x01, 72: 0x01, 73: 0x04, 74: 0x01, 75: 0x01, 76: 0x02, 77: 0x03, 78: 0x03, 79: 0x02, 80: 0x03, 81: 0x01, 82: 0x03, 83: 0x06, 84: 0x04, 85: 0x01, 86: 0x01, 87: 0x01, 88: 0x01, 89: 0x01, 90: 0x01, 91: 0x02, 92: 0x01, 93: 0x02, 94: 0x01, 95: 0x01, 96: 0x01, 97: 0x29, 98: 0x07, 99: 0x16, 100: 0x12, 101: 0x40, 102: 0x0A, 103: 0x0A, 104: 0x11, 105: 0x25, 106: 0x01, 107: 0x03, 108: 0x17, 109: 0x10, 110: 0x26, 111: 0x2A, 112: 0x10, 113: 0x01, 114: 0x23, 115: 0x23, 116: 0x2F, 117: 0x10, 118: 0x06, 119: 0x07, 120: 0x02, 121: 0x09, 122: 0x01, 123: 0x01, 124: 0x01, 125: 0x01, 126: 0x01},
    # 3: general
    {0: 0xFF, 1: 0x0B, 2: 0x07, 3: 0x05, 4: 0x0B, 5: 0x02, 6: 0x02, 7: 0x02, 8: 0x06, 9: 0x02, 10: 0x02, 11: 0x01, 12: 0x04, 13: 0x02, 14: 0x01, 15: 0x03, 16: 0x09, 17: 0x01, 18: 0x01, 19: 0x01, 20: 0x03, 21: 0x04, 22: 0x01, 23: 0x01, 24: 0x02, 25: 0x01, 26: 0x01, 27: 0x01, 28: 0x02, 29: 0x01, 30: 0x01, 31: 0x01, 32: 0x05, 33: 0x01, 34: 0x01, 35: 0x01, 36: 0x0D, 37: 0x01, 38: 0x01, 39: 0x01, 40: 0x01, 41: 0x01, 42: 0x01, 43: 0x01, 44: 0x01, 45: 0x01, 46: 0x01, 47: 0x01, 48: 0x02, 49: 0x01, 50: 0x01, 51: 0x03, 52: 0x01, 53: 0x01, 54: 0x01, 55: 0x01, 56: 0x01, 57: 0x01, 58: 0x01, 59: 0x02, 60: 0x01, 61: 0x01, 62: 0x01, 63: 0x01, 64: 0x0A, 65: 0x04, 66: 0x02, 67: 0x01, 68: 0x06, 69: 0x03, 70: 0x02, 71: 0x01, 72: 0x01, 73: 0x01, 74: 0x01, 75: 0x01, 76: 0x03, 77: 0x01, 78: 0x01, 79: 0x01, 80: 0x05, 81: 0x02, 82: 0x03, 83: 0x04, 84: 0x03, 85: 0x03, 86: 0x03, 87: 0x02, 88: 0x01, 89: 0x01, 90: 0x01, 91: 0x02, 92: 0x01, 93: 0x02, 94: 0x03, 95: 0x03, 96: 0x01, 97: 0x03, 98: 0x01, 99: 0x01, 100: 0x02, 101: 0x05, 102: 0x01, 103: 0x01, 104: 0x04, 105: 0x03, 106: 0x05, 107: 0x01, 108: 0x03, 109: 0x01, 110: 0x03, 111: 0x03, 112: 0x02, 113: 0x01, 114: 0x04, 115: 0x03, 116: 0x0A, 117: 0x06, 118: 0x01, 119: 0x01, 120: 0x01, 121: 0x01, 122: 0x01, 123: 0x01, 124: 0x01, 125: 0x01, 126: 0x01, 127: 0x01, 128: 0x02, 129: 0x02, 130: 0x01, 131: 0x0A, 132: 0x02, 133: 0x05, 134: 0x01, 135: 0x01, 136: 0x02, 137: 0x07, 138: 0x02, 139: 0x17, 140: 0x01, 141: 0x05, 142: 0x01, 143: 0x01, 144: 0x0E, 145: 0x01, 146: 0x01, 147: 0x01, 148: 0x01, 149: 0x01, 150: 0x01, 151: 0x01, 152: 0x01, 153: 0x01, 154: 0x01, 155: 0x01, 156: 0x01, 157: 0x01, 158: 0x01, 159: 0x01, 160: 0x01, 161: 0x01, 162: 0x01, 163: 0x01, 164: 0x01, 165: 0x01, 166: 0x01, 167: 0x01, 168: 0x01, 169: 0x01, 170: 0x01, 171: 0x01, 172: 0x01, 173: 0x01, 174: 0x01, 175: 0x01, 176: 0x01, 177: 0x01, 178: 0x01, 179: 0x01, 180: 0x01, 181: 0x01, 182: 0x01, 183: 0x01, 184: 0x01, 185: 0x01, 186: 0x01, 187: 0x01, 188: 0x01, 189: 0x01, 190: 0x01, 191: 0x01, 192: 0x06, 193: 0x02, 194: 0x01, 195: 0x04, 196: 0x05, 197: 0x01, 198: 0x01, 199: 0x02, 200: 0x01, 201: 0x01, 202: 0x01, 203: 0x01, 204: 0x02, 205: 0x01, 206: 0x01, 207: 0x01, 208: 0x01, 209: 0x01, 210: 0x01, 211: 0x01, 212: 0x01, 213: 0x01, 214: 0x01, 215: 0x01, 216: 0x01, 217: 0x01, 218: 0x01, 219: 0x01, 220: 0x01, 221: 0x01, 222: 0x01, 223: 0x01, 224: 0x01, 225: 0x01, 226: 0x01, 227: 0x01, 228: 0x01, 229: 0x01, 230: 0x01, 231: 0x01, 232: 0x07, 233: 0x01, 234: 0x01, 235: 0x02, 236: 0x01, 237: 0x01, 238: 0x01, 239: 0x01, 240: 0x02, 241: 0x01, 242: 0x01, 243: 0x01, 244: 0x01, 245: 0x01, 246: 0x01, 247: 0x01, 248: 0x02, 249: 0x01, 250: 0x01, 251: 0x01, 252: 0x01, 253: 0x01, 254: 0x01, 255: 0x11},
    # 4: adpcm 4-bit
    {0: 0xFF, 1: 0xFB, 2: 0x98, 3: 0x9A, 4: 0x84, 5: 0x85, 6: 0x63, 7: 0x64, 8: 0x3E, 9: 0x3E, 10: 0x22, 11: 0x22, 12: 0x13, 13: 0x13, 14: 0x18, 15: 0x17},
    # 5: adpcm 6-bit
    {0: 0xFF, 1: 0xF1, 2: 0x9D, 3: 0x9E, 4: 0x9A, 5: 0x9B, 6: 0x9A, 7: 0x97, 8: 0x93, 9: 0x93, 10: 0x8C, 11: 0x8E, 12: 0x86, 13: 0x88, 14: 0x80, 15: 0x82, 16: 0x7C, 17: 0x7C, 18: 0x72, 19: 0x73, 20: 0x69, 21: 0x6B, 22: 0x5F, 23: 0x60, 24: 0x55, 25: 0x56, 26: 0x4A, 27: 0x4B, 28: 0x40, 29: 0x41, 30: 0x37, 31: 0x37, 32: 0x2F, 33: 0x2F, 34: 0x27, 35: 0x27, 36: 0x21, 37: 0x21, 38: 0x1B, 39: 0x1C, 40: 0x17, 41: 0x17, 42: 0x13, 43: 0x13, 44: 0x10, 45: 0x10, 46: 0x0D, 47: 0x0D, 48: 0x0B, 49: 0x0B, 50: 0x09, 51: 0x09, 52: 0x08, 53: 0x08, 54: 0x07, 55: 0x07, 56: 0x06, 57: 0x05, 58: 0x05, 59: 0x04, 60: 0x04, 61: 0x04, 62: 0x19, 63: 0x18},
    # 6: stereo 3-bit
    {0: 0xC3, 1: 0xCB, 2: 0xF5, 3: 0x41, 4: 0xFF, 5: 0x7B, 6: 0xF7, 7: 0x21, 64: 0xBF, 65: 0xCC, 66: 0xF2, 67: 0x40, 68: 0xFD, 69: 0x7C, 70: 0xF7, 71: 0x22, 128: 0x7A, 129: 0x46},
    # 7: stereo 4-bit
    {0: 0xC3, 1: 0xD9, 2: 0xEF, 3: 0x3D, 4: 0xF9, 5: 0x7C, 6: 0xE9, 7: 0x1E, 8: 0xFD, 9: 0xAB, 10: 0xF1, 11: 0x2C, 12: 0xFC, 13: 0x5B, 14: 0xFE, 15: 0x17, 64: 0xBD, 65: 0xD9, 66: 0xEC, 67: 0x3D, 68: 0xF5, 69: 0x7D, 70: 0xE8, 71: 0x1D, 72: 0xFB, 73: 0xAE, 74: 0xF0, 75: 0x2C, 76: 0xFB, 77: 0x5C, 78: 0xFF, 79: 0x18, 128: 0x70, 129: 0x6C},
    # 8: stereo 5-bit
    {0: 0xBA, 1: 0xC5, 2: 0xDA, 3: 0x33, 4: 0xE3, 5: 0x6D, 6: 0xD8, 7: 0x18, 8: 0xE5, 9: 0x94, 10: 0xDA, 11: 0x23, 12: 0xDF, 13: 0x4A, 14: 0xD1, 15: 0x10, 16: 0xEE, 17: 0xAF, 18: 0xE4, 19: 0x2C, 20: 0xEA, 21: 0x5A, 22: 0xDE, 23: 0x15, 24: 0xF4, 25: 0x87, 26: 0xE9, 27: 0x21, 28: 0xF6, 29: 0x43, 30: 0xFC, 31: 0x12, 64: 0xB0, 65: 0xC7, 66: 0xD8, 67: 0x33, 68: 0xE3, 69: 0x6B, 70: 0xD6, 71: 0x18, 72: 0xE7, 73: 0x95, 74: 0xD8, 75: 0x23, 76: 0xDB, 77: 0x49, 78: 0xD0, 79: 0x11, 80: 0xE9, 81: 0xB2, 82: 0xE2, 83: 0x2B, 84: 0xE8, 85: 0x5C, 86: 0xDD, 87: 0x15, 88: 0xF1, 89: 0x87, 90: 0xE7, 91: 0x20, 92: 0xF7, 93: 0x44, 94: 0xFF, 95: 0x13, 128: 0x5F, 129: 0x9E},
]

NONE = -1
HEAD = 0


class Tree:
    """A line-by-line port of StormLib's THuffmannTree (huff.cpp) on the encoding side:
    one list, heaviest first; index 0 is the list head."""

    def __init__(self, dtype):
        self.w, self.val, self.par, self.lo, self.prev, self.next = [0], [0], [NONE], [NONE], [0], [0]
        self.by = [NONE] * 0x102
        weights = WEIGHTS[dtype & 0x0F]
        mx = 0
        for v in range(256):
            if weights.get(v, 0):
                n = self.create(v, weights[v], before=False)
                self.by[v] = n
                mx = self.fixup(n, mx)
        for v in (0x100, 0x101):
            self.by[v] = self.create(v, 1, before=True)
        lo = self.prev[HEAD]
        while lo != HEAD:
            hi = self.prev[lo]
            if hi == HEAD:
                break
            n = self.create(0, self.w[hi] + self.w[lo], before=False)
            self.par[lo] = n
            self.par[hi] = n
            self.lo[n] = lo
            mx = self.fixup(n, mx)
            lo = self.prev[hi]

    def link_after(self, a, b):  # LinkTwoItems
        nx = self.next[a]
        self.next[b] = nx
        self.prev[b] = self.prev[nx]
        self.prev[nx] = b
        self.next[a] = b

    def remove(self, n):
        if self.next[n] != NONE:
            self.next[self.prev[n]] = self.next[n]
            self.prev[self.next[n]] = self.prev[n]
            self.next[n] = self.prev[n] = NONE

    def create(self, v, wt, before):
        assert len(self.w) < 516
        for arr, x in ((self.w, wt), (self.val, v), (self.par, NONE), (self.lo, NONE),
                       (self.prev, NONE), (self.next, NONE)):
            arr.append(x)
        n = len(self.w) - 1
        self.link_after(self.prev[HEAD] if before else HEAD, n)
        return n

    def find(self, frm, wt):  # FindHigherOrEqualItem
        while frm != HEAD:
            if self.w[frm] >= wt:
                return frm
            frm = self.prev[frm]
        return HEAD

    def fixup(self, n, mx):  # FixupItemPosByWeight
        if self.w[n] < mx:
            higher = self.find(self.prev[HEAD], self.w[n])
            self.remove(n)
            self.link_after(higher, n)
            return mx
        return self.w[n]

    def inc(self, item):  # IncWeightsAndRebalance
        while item != NONE:
            self.w[item] += 1
            higher = self.find(self.prev[item], self.w[item])
            hi = self.next[higher]
            if hi != item:
                self.remove(hi)
                self.link_after(item, hi)
                self.remove(item)
                self.link_after(higher, item)
                lo = self.lo[self.par[hi]]
                parent = self.par[item]
                if self.lo[parent] == item:
                    self.lo[parent] = hi
                if lo == hi:
                    self.lo[self.par[hi]] = item
                parent = self.par[item]
                self.par[item] = self.par[hi]
                self.par[hi] = parent
            item = self.par[item]

    def add(self, v1, v2):  # InsertNewBranchAndRebalance
        last = self.prev[HEAD]
        hi = self.create(v1, self.w[last], before=True)
        self.par[hi] = last
        self.by[v1] = hi
        lo = self.create(v2, 0, before=True)
        self.par[lo] = last
        self.lo[last] = lo
        self.by[v2] = lo
        self.inc(lo)

    def code(self, n):  # EncodeOneByte: bits from the root down
        out = []
        while self.par[n] != NONE:
            p = self.par[n]
            out.append(0 if self.lo[p] == n else 1)
            n = p
        return out[::-1]


def huffman(data, dtype=0):
    """StormLib's THuffmannTree::Compress for compression type `dtype`."""
    t = Tree(dtype)
    sparse = dtype == 0
    bits = Bits()
    bits.put(dtype, 8)
    for b in data:
        if t.by[b] == NONE:
            for bit in t.code(t.by[0x101]):
                bits.put(bit, 1)
            bits.put(b, 8)
            t.add(t.val[t.prev[HEAD]], b)
            t.inc(t.by[b])
            continue
        for bit in t.code(t.by[b]):
            bits.put(bit, 1)
        if sparse:
            t.inc(t.by[b])
    for bit in t.code(t.by[0x100]):
        bits.put(bit, 1)
    return bits.bytes()

# ---------------------------------------------------------------- IMA ADPCM

NEXT_STEP = [-1, 0, -1, 4, -1, 2, -1, 6, -1, 1, -1, 5, -1, 3, -1, 7,
             -1, 1, -1, 5, -1, 3, -1, 7, -1, 2, -1, 4, -1, 6, -1, 8]
STEP = [7, 8, 9, 10, 11, 12, 13, 14, 16, 17, 19, 21, 23, 25, 28, 31, 34, 37, 41, 45, 50, 55,
        60, 66, 73, 80, 88, 97, 107, 118, 130, 143, 157, 173, 190, 209, 230, 253, 279, 307,
        337, 371, 408, 449, 494, 544, 598, 658, 724, 796, 876, 963, 1060, 1166, 1282, 1411,
        1552, 1707, 1878, 2066, 2272, 2499, 2749, 3024, 3327, 3660, 4026, 4428, 4871, 5358,
        5894, 6484, 7132, 7845, 8630, 9493, 10442, 11487, 12635, 13899, 15289, 16818, 18500,
        20350, 22385, 24623, 27086, 29794, 32767]


def adpcm_sample(pred, enc, step, shift):
    diff = step >> shift if shift < 32 else 0
    for b in range(6):
        if enc & (1 << b):
            diff += step >> b
    if enc & 0x40:
        return max(pred - diff, -32768)
    return min(pred + diff, 32767)


def adpcm_encode(pcm, channels, shift=4):
    """Returns the stream and what it decodes to."""
    samples = list(struct.unpack('<%dh' % (len(pcm) // 2), pcm))
    out = bytearray([0, shift])
    dec = []
    pred, idx = [0, 0], [0x2C, 0x2C]
    for c in range(channels):
        pred[c] = samples[c]
        out += struct.pack('<h', samples[c])
        dec.append(samples[c])
    k = 0
    for i in range(channels, len(samples)):
        c = i % channels
        k += 1
        if k % 97 == 0:
            # Exercise the step-index commands now and then.
            out.append(0x81)
            idx[c] = min(idx[c] + 8, 88)
        if k % 131 == 0:
            out.append(0x80)
            idx[c] = max(idx[c] - 1, 0)
            dec.append(pred[c])
            continue
        step = STEP[idx[c]]
        d = samples[i] - pred[c]
        enc = 0x40 if d < 0 else 0
        rest = abs(d) - (step >> shift)
        for b in range(6):
            if rest >= (step >> b) and (step >> b) > 0:
                enc |= 1 << b
                rest -= step >> b
        pred[c] = adpcm_sample(pred[c], enc, step, shift)
        dec.append(pred[c])
        idx[c] = min(max(idx[c] + NEXT_STEP[enc & 0x1F], 0), 88)
        out.append(enc)
    return bytes(out), struct.pack('<%dh' % len(dec), *dec)

# ---------------------------------------------------------------- sparse

def sparse(data):
    out = bytearray(struct.pack('>I', len(data)))
    i = 0
    while i < len(data):
        z = 0
        while i + z < len(data) and data[i + z] == 0 and z < 130:
            z += 1
        if z >= 3:
            out.append(z - 3)
            i += z
            continue
        j = i
        while j < len(data) and j - i < 128:
            if data[j:j + 3] == b'\0\0\0':
                break
            j += 1
        out.append(0x80 | (j - i - 1))
        out += data[i:j]
        i = j
    return bytes(out)

# ---------------------------------------------------------------- codecs by mask

def lzma_storm(data):
    alone = lzma.compress(data, format=lzma.FORMAT_ALONE,
                          filters=[{'id': lzma.FILTER_LZMA1, 'dict_size': 1 << 16}])
    return b'\0' + alone[:5] + struct.pack('<Q', len(data)) + alone[13:]


def compress_mask(data, mask, htype=0):
    """Applies `mask`'s compressions in Storm's compression order; `htype` is the Huffman
    compression type (0-8)."""
    if mask == 0x12:
        return lzma_storm(data)
    if mask & 0xC0:
        data = adpcm_encode(data, 2 if mask & 0x80 else 1)[0]
    if mask & 0x20:
        data = sparse(data)
    if mask & 0x08:
        data = implode(data, coded_literals=True, dict_bits=4)
    if mask & 0x01:
        data = huffman(data, htype)
    if mask & 0x02:
        data = zlib.compress(data, 9)
    if mask & 0x10:
        data = bz2.compress(data, 9)
    return data

# ---------------------------------------------------------------- archive writer

IMPLODE, COMPRESS, ENCRYPTED, FIX_KEY = 0x100, 0x200, 0x10000, 0x20000
SINGLE_UNIT, DELETE_MARKER, SECTOR_CRC, EXISTS = 0x1000000, 0x2000000, 0x4000000, 0x80000000


PATCH_FILE = 0x100000


class File:
    def __init__(self, name, data, flags=EXISTS, masks=None, listed=True, expected=None):
        self.name, self.data, self.flags = name, data, flags | EXISTS
        self.masks = masks          # one compression mask per sector (or one for all)
        self.listed = listed
        self.expected = data if expected is None else expected
        # A patch file (PATCH_FILE): `data` is the PTCH data, stored behind a TPatchInfo;
        # the block's size is that of the patched file (`expected`).


def build(files, sector_shift=0, version=0, attributes=False, prefix=b'', user_data=None,
          compress_tables=False, encrypt_listfile=False, het=False):
    sector = 512 << sector_shift
    files = list(files)
    names = [f.name for f in files if f.listed and not f.name.startswith('(')]
    files.append(File('(listfile)', ('\r\n'.join(names) + '\r\n').encode(),
                      COMPRESS | (ENCRYPTED if encrypt_listfile else 0), masks=0x02))
    if attributes:
        files.append(File('(attributes)', b'', COMPRESS, masks=0x02))
    header_size = {0: 32, 1: 44, 3: 208}[version]
    body = bytearray()
    blocks = []

    def place(f):
        offset = header_size + len(body)
        size = len(f.data)
        if f.flags & PATCH_FILE:
            info = struct.pack('<III', 0x1C, 0x80000000, size) + hashlib.md5(f.data).digest()
            body.extend(info)
        key = file_key(f.name, offset, size, f.flags & FIX_KEY) if f.flags & ENCRYPTED else None
        if size == 0:
            blob = b''
        elif f.flags & SINGLE_UNIT:
            blob = f.data
            if f.flags & COMPRESS:
                mask, htype = f.masks if isinstance(f.masks, tuple) else (f.masks, 0)
                packed = bytes([mask]) + compress_mask(f.data, mask, htype)
                if len(packed) < size:
                    blob = packed
            if key is not None:
                blob = encrypt(blob, key)
        else:
            chunks = [f.data[i:i + sector] for i in range(0, size, sector)]
            sectors = []
            for i, chunk in enumerate(chunks):
                if f.flags & IMPLODE:
                    packed = implode(chunk)
                elif f.flags & COMPRESS:
                    mask = f.masks[i] if isinstance(f.masks, list) else f.masks
                    mask, htype = mask if isinstance(mask, tuple) else (mask, 0)
                    packed = bytes([mask]) + compress_mask(chunk, mask, htype)
                else:
                    packed = chunk
                sectors.append(packed if len(packed) < len(chunk) else chunk)
            if f.flags & (IMPLODE | COMPRESS):
                crc = f.flags & SECTOR_CRC
                table_len = (len(chunks) + 1 + (1 if crc else 0)) * 4
                offsets = [table_len]
                for s in sectors:
                    offsets.append(offsets[-1] + len(s))
                tail = b''
                if crc:
                    tail = b''.join(struct.pack('<I', zlib.adler32(s, 0)) for s in sectors)
                    offsets.append(offsets[-1] + len(tail))
                table = struct.pack('<%dI' % len(offsets), *offsets)
                if key is not None:
                    table = encrypt(table, (key - 1) & M32)
                    sectors = [encrypt(s, (key + i) & M32) for i, s in enumerate(sectors)]
                blob = table + b''.join(sectors) + tail
            else:
                if key is not None:
                    sectors = [encrypt(s, (key + i) & M32) for i, s in enumerate(sectors)]
                blob = b''.join(sectors)
        body.extend(blob)
        if f.flags & PATCH_FILE:
            return [offset, len(blob) + 0x1C, len(f.expected), f.flags]
        return [offset, len(blob), size, f.flags]

    attr_index = None
    for i, f in enumerate(files):
        if f.name == '(attributes)':
            attr_index = i
            continue
        blocks.append(place(f))
    if attributes:
        n = len(files)
        crcs, times, md5s = [], [], []
        for i in [j for j in range(n) if j != attr_index] + [attr_index]:
            f = files[i]
            real = f.expected if i != attr_index else None
            crcs.append(zlib.crc32(real) if real is not None else 0)
            times.append(0x01D9_0000_0000_0000 + i * 10_000_000 if real is not None else 0)
            md5s.append(hashlib.md5(real).digest() if real is not None else b'\0' * 16)
        data = struct.pack('<II', 100, 7) + struct.pack('<%dI' % n, *crcs) + \
            struct.pack('<%dQ' % n, *times) + b''.join(md5s)
        files[attr_index].data = files[attr_index].expected = data
        blocks.append(place(files[attr_index]))
    # Blocks are in file order; the (attributes) block was placed last.
    order = [i for i in range(len(files)) if i != attr_index] + ([attr_index] if attributes else [])

    hash_size = 1
    while hash_size < len(files) * 2:
        hash_size *= 2
    table = [(M32, M32, 0xFFFF, 0, M32)] * hash_size
    for block_index, fi in enumerate(order):
        f = files[fi]
        slot = hash_string(f.name, 0) & (hash_size - 1)
        while table[slot][4] != M32:
            slot = (slot + 1) & (hash_size - 1)
        table[slot] = (hash_string(f.name, 1), hash_string(f.name, 2), 0, 0, block_index)
    hash_raw = b''.join(struct.pack('<IIHHI', *e) for e in table)
    block_raw = b''.join(struct.pack('<IIII', *b) for b in blocks)
    hash_disk, block_disk = len(hash_raw), len(block_raw)
    if compress_tables:
        hash_raw = b'\x02' + zlib.compress(hash_raw, 9)
        block_raw = b'\x02' + zlib.compress(block_raw, 9)
        hash_disk, block_disk = len(hash_raw), len(block_raw)
    hash_enc = encrypt(hash_raw, hash_string('(hash table)', 3))
    block_enc = encrypt(block_raw, hash_string('(block table)', 3))
    hi = b'\0\0' * len(blocks) if version >= 1 else b''
    het_raw = bet_raw = b''
    if het:
        het_raw, bet_raw = het_bet([files[fi].name for fi in order], blocks)
        hash_enc = block_enc = hi = b''
        hash_size = hash_disk = block_disk = 0
    het_pos = header_size + len(body)
    bet_pos = het_pos + len(het_raw)
    hash_pos = bet_pos + len(bet_raw)
    block_pos = hash_pos + len(hash_enc)
    hi_pos = block_pos + len(block_enc)
    archive_size = hi_pos + len(hi)
    head = b'MPQ\x1a' + struct.pack('<IIHHIIII', header_size, archive_size, version, sector_shift,
                                    hash_pos if hash_size else 0, block_pos if hash_size else 0,
                                    hash_size, len(blocks) if hash_size else 0)
    if version >= 1:
        head += struct.pack('<QHH', hi_pos if hi else 0, 0, 0)
    if version >= 3:
        head += struct.pack('<QQQ', archive_size, het_pos if het else 0, bet_pos if het else 0)
        head += struct.pack('<QQQQQ', hash_disk, block_disk, len(hi), len(het_raw), len(bet_raw))
        head += struct.pack('<I', 0x4000) + b'\0' * 16 * 6
    assert len(head) == header_size, (len(head), header_size)
    archive = head + bytes(body) + het_raw + bet_raw + hash_enc + block_enc + hi
    if user_data is not None:
        ud_head_size = 16
        offset = 512
        ud = b'MPQ\x1b' + struct.pack('<III', len(user_data), offset, len(user_data))
        ud += user_data
        archive = ud + b'\0' * (offset - len(ud)) + archive
    return prefix + archive, [(f.name, f.expected, f.listed) for f in files], order


# ---------------------------------------------------------------- content

def text(n, seed):
    words = [b'alpha', b'beta', b'gamma', b'delta', b'mpq', b'storm', b'sector', b'hash',
             b'block', b'zlib', b'implode', b'explode', b'huffman', b'adpcm', b'\r\n']
    out = bytearray()
    x = seed
    while len(out) < n:
        x = (x * 1103515245 + 12345) & 0x7FFFFFFF
        out += words[(x >> 16) % len(words)] + b' '
    return bytes(out[:n])


def noise(n, seed):
    out = bytearray()
    x = seed
    for _ in range(n):
        x = (x * 6364136223846793005 + 1442695040888963407) & (2 ** 64 - 1)
        out.append(x >> 56)
    return bytes(out)


def wave(n_samples, channels, seed):
    import math
    samples = []
    for i in range(n_samples):
        for c in range(channels):
            v = 9000 * math.sin(i * (0.05 + 0.03 * c) + seed) + 3000 * math.sin(i * 0.31)
            samples.append(int(v))
    return struct.pack('<%dh' % len(samples), *samples)


def huffman_sectors(sector):
    """One sector per Huffman type 0-8, each drawn from the bytes its weight table knows
    (heavier ones more often), plus a few it does not, so every table is used and the
    sectors compress."""
    out = bytearray()
    x = 12345
    for k in range(9):
        alphabet = sorted(WEIGHTS[k], key=lambda v: -WEIGHTS[k][v])[:24] or [0]
        for i in range(sector):
            x = (x * 1103515245 + 12345) & 0x7FFFFFFF
            r = x >> 16
            if r % 61 == 0:
                out.append(r & 0xFF)
            else:
                out.append(alphabet[min(int((r % 1000) ** 2 / 1000 / 1000 * len(alphabet)), len(alphabet) - 1)])
    return bytes(out)


def adpcm_file(name, pcm, channels, sector, first_mask, mask):
    """First sector (the WAVE header in real files) packed with `first_mask`, the rest as
    ADPCM; the expected content is what ADPCM decodes to."""
    header = b'RIFF' + struct.pack('<I', len(pcm) + 36) + b'WAVEfmt ' + text(sector - 16, 5)
    chunks = [pcm[i:i + sector] for i in range(0, len(pcm), sector)]
    expected = bytearray(header)
    m, htype = mask if isinstance(mask, tuple) else (mask, 0)
    for c in chunks:
        # A sector that would not shrink is stored as is (see `build`).
        if 1 + len(compress_mask(c, m, htype)) < len(c):
            expected += adpcm_encode(c, channels)[1]
        else:
            expected += c
    masks = [first_mask] + [mask] * len(chunks)
    return File(name, header + pcm, COMPRESS, masks=masks, expected=bytes(expected))


def main(outdir):
    os.makedirs(outdir, exist_ok=True)
    manifest = []

    def write(name, built):
        archive, entries, order = built
        with open(os.path.join(outdir, name), 'wb') as fh:
            fh.write(archive)
        for block, fi in enumerate(order):
            fname, expected, listed = entries[fi]
            if fname == 'gone.txt':
                continue
            shown = fname.replace('\\', '/') if listed or fname.startswith('(') else 'File%08d.xxx' % block
            manifest.append('%s\t%s\t%d\t%08x' % (name, shown, len(expected), zlib.crc32(expected)))

    sector = 512
    # ADPCM is lossy: the expected content is what the encoder's output decodes to.
    # Huffman after ADPCM uses type 7 (Storm's default level), 6 or 8, as StormLib picks.
    mono = adpcm_file('sound\\mono.wav', wave(1300, 1, 0.5), 1, sector, 0x08, (0x41, 7))
    stereo = adpcm_file('sound\\stereo.wav', wave(700, 2, 1.5), 2, sector, 0x02, 0x80)
    stereo_huff = adpcm_file('sound\\stereo-huff.wav', wave(900, 2, 2.5), 2, sector, 0x02,
                             (0x81, 6))
    mono_huff = adpcm_file('sound\\mono-huff8.wav', wave(1100, 1, 3.5), 1, sector, 0x01,
                           (0x41, 8))

    sparse_data = (b'\0' * 700 + text(100, 3) + b'\0' * 300 + noise(40, 4) + b'\0' * 500)
    files = [
        File('readme.txt', text(1500, 1)),
        File('empty.txt', b''),
        File('data\\zlib.txt', text(3000, 2), COMPRESS, masks=0x02),
        File('data\\bzip2.bin', text(2000, 3) + noise(100, 1), COMPRESS, masks=0x10),
        File('data\\lzma.bin', text(2500, 4), COMPRESS, masks=0x12),
        File('data\\sparse.bin', sparse_data, COMPRESS, masks=0x20),
        File('data\\zlib-sparse.bin', sparse_data, COMPRESS, masks=0x22),
        File('data\\huffman.txt', text(1200, 6), COMPRESS, masks=(0x01, 2)),
        File('data\\huffman-sparse.bin', sparse_data, COMPRESS, masks=0x01),
        # One sector per Huffman type 0-8.
        File('data\\huffman-types.bin', huffman_sectors(sector), COMPRESS,
             masks=[(0x01, k) for k in range(9)]),
        File('data\\mixed.bin', text(1800, 7) + noise(600, 2), COMPRESS,
             masks=[0x02, 0x10, 0x12, 0x08, (0x01, 3)]),
        mono,
        stereo,
        stereo_huff,
        mono_huff,
        File('implode\\lit0.txt', text(1700, 8), IMPLODE),
        File('implode\\coded.txt', text(1100, 9), COMPRESS, masks=0x08),
        File('crc\\checked.txt', text(1600, 10), COMPRESS | SECTOR_CRC, masks=0x02),
        File('secret\\enc.txt', text(1400, 11), COMPRESS | ENCRYPTED, masks=0x02),
        File('secret\\fixkey.bin', text(1300, 12), COMPRESS | ENCRYPTED | FIX_KEY, masks=0x10),
        File('secret\\plain-enc.txt', text(1100, 13), ENCRYPTED),
        File('single.txt', text(2000, 14), SINGLE_UNIT | COMPRESS, masks=0x02),
        File('single-enc.txt', text(900, 15), SINGLE_UNIT | COMPRESS | ENCRYPTED | FIX_KEY, masks=0x02),
        File('hidden\\unlisted.txt', text(800, 16), COMPRESS, masks=0x02, listed=False),
        File('hidden\\unlisted-enc.bin', text(1500, 17), COMPRESS | ENCRYPTED | FIX_KEY,
             masks=0x02, listed=False),
        File('gone.txt', b'', DELETE_MARKER, listed=False),
    ]
    write('v1.mpq', build(files, attributes=True, encrypt_listfile=True))

    small = [
        File('a.txt', text(1200, 21), COMPRESS, masks=0x02),
        File('dir/b.txt', text(700, 22)),
        File('c.bin', text(900, 23), COMPRESS | ENCRYPTED, masks=0x10),
    ]
    write('v2-userdata.mpq', build(small, sector_shift=1, version=1, user_data=b'user data block'))
    write('v4-packed-tables.mpq', build(small, version=3, compress_tables=True))
    write('v4-het-bet.mpq', build(small, version=3, het=True))
    write('offset-1024.mpq', build(small[:2], prefix=b'MZ' + text(1022, 30)))

    with open(os.path.join(outdir, 'expected.tsv'), 'w') as fh:
        fh.write('\n'.join(manifest) + '\n')


if __name__ == '__main__':
    main(sys.argv[1])
