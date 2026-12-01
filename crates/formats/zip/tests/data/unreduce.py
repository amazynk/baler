# Independent APPNOTE 5.2 "Expanding" check for reduce.zip.
import struct, sys, zlib
def B(n):
    for b, lim in ((1,2),(2,4),(3,8),(4,16),(5,32)):
        if n <= lim: return b if n else 0
    return 6 if n else 0
def bw(n): return 0 if n == 0 else (1 if n<=2 else 2 if n<=4 else 3 if n<=8 else 4 if n<=16 else 5)
def expand(comp, n, factor):
    bits = int.from_bytes(comp, 'little'); pos = 0
    def rd(k):
        nonlocal pos
        v = (bits >> pos) & ((1<<k)-1); pos += k; return v
    sets = [None]*256
    for j in range(255, -1, -1):
        cnt = rd(6); sets[j] = [rd(8) for _ in range(cnt)]
    out = bytearray(); last = 0; state = 0; V = Len = 0
    mask = {1:0x7f,2:0x3f,3:0x1f,4:0x0f}[factor]
    while len(out) < n:
        s = sets[last]
        if not s: c = rd(8)
        elif rd(1): c = rd(8)
        else: c = s[rd(bw(len(s)))]
        last = c
        if state == 0:
            if c != 144: out.append(c)
            else: state = 1
        elif state == 1:
            if c: V = c; Len = V & mask; state = 2 if Len == mask else 3
            else: out.append(144); state = 0
        elif state == 2:
            Len += c; state = 3
        else:
            d = ((V >> (8 - factor)) << 8) + c + 1
            for _ in range(Len + 3):
                out.append(out[-d] if d <= len(out) else 0)
            state = 0
    return bytes(out[:n])
b = open(sys.argv[1], 'rb').read(); i = 0
while (i := b.find(b'PK\x03\x04', i)) >= 0:
    fl, m, _, _, crc, cs, us, nl, el = struct.unpack_from('<HHHHIIIHH', b, i+6)
    data = b[i+30+nl+el:i+30+nl+el+cs]
    r = expand(data, us, m-1)
    print(b[i+30:i+30+nl].decode(), zlib.crc32(r) == crc); i += 4
