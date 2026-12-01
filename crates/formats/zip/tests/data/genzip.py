"""Builds legacy-method zip fixtures for baler (Shrink, Implode, Reduce, Zstandard) and
encrypted Zstandard ones (ZipCrypto and WinZip AES).

Usage: python3 -I genzip.py OUT_DIR COMPCOL_REDUCE_FIXTURES_IN
Shrink and Implode streams come from the small encoders below; Reduce streams are hwzip's
(public domain) Hamlet fixtures as carried in compcol's tests; Zstandard frames come from the
`zstd` CLI; WinZip AES uses the `cryptography` package's AES and hashlib's PBKDF2/HMAC.
Every archive is then checked with Info-ZIP unzip and/or 7-Zip (and Python's zipfile).
"""
import hashlib, hmac, os, re, struct, subprocess, sys, zlib, random

OUT = sys.argv[1]
REDUCE_IN = sys.argv[2]


def text(n, seed):
    r = random.Random(seed)
    words = ("the quick brown fox jumps over lazy dog archive legacy shrink implode reduce "
             "zip stream window match literal tree pkware method dictionary 1989 code").split()
    out = []
    size = 0
    while size < n:
        w = r.choice(words)
        if r.random() < 0.08:
            w = w.upper()
        if r.random() < 0.05:
            w += "\n"
        out.append(w)
        size += len(w) + 1
    return (" ".join(out))[:n].encode()


def noise(n, seed):
    r = random.Random(seed)
    return bytes(r.getrandbits(8) for _ in range(n))


class Bits:
    def __init__(self):
        self.out = bytearray()
        self.acc = 0
        self.n = 0

    def put(self, v, n):
        self.acc |= (v & ((1 << n) - 1)) << self.n
        self.n += n
        while self.n >= 8:
            self.out.append(self.acc & 0xFF)
            self.acc >>= 8
            self.n -= 8

    def done(self):
        if self.n:
            self.out.append(self.acc & 0xFF)
        return bytes(self.out)


# ---------------------------------------------------------------- Shrink (method 1)

def shrink(data, clear_every=None, max_clears=None):
    """LZW as PKZIP 1.x: 9..13-bit codes, 256,1 widens, 256,2 partially clears."""
    HSIZE = 8192
    parent = {}  # code -> (prefix code, byte)
    lookup = {}  # (prefix code, byte) -> code
    free = list(range(257, HSIZE))
    width = 9
    b = Bits()
    clears = 0

    def emit(code):
        nonlocal width
        while code >= (1 << width):
            b.put(256, width)
            b.put(1, width)
            width += 1
        b.put(code, width)

    def partial_clear():
        nonlocal free
        has_child = {p for (p, _) in parent.values()}
        for code in list(parent):
            if code not in has_child:
                del parent[code]
        lookup.clear()
        lookup.update({v: k for k, v in parent.items()})
        free = [c for c in range(257, HSIZE) if c not in parent]

    i = 0
    prev = None  # last emitted code; its pending entry is (prev, first byte of next)
    while i < len(data):
        # PKZIP clears before the table fills (Info-ZIP rejects a full table). Clear right
        # after a literal so the pending entry's parent cannot be freed.
        clearing = (clear_every and len(free) < clear_every and i + 1 < len(data)
                    and (max_clears is None or clears < max_clears))
        w = data[i]
        j = i + 1
        while not clearing and j < len(data) and (w, data[j]) in lookup:
            w = lookup[(w, data[j])]
            j += 1
        emit(w)
        if prev is not None and free:
            code = free.pop(0)
            parent[code] = (prev, data[i])
            lookup[(prev, data[i])] = code
        prev = w
        i = j
        if clearing:
            b.put(256, width)
            b.put(2, width)
            # The decoder adds (prev, next first byte) after the clear, at the lowest free code.
            partial_clear()
            clears += 1
    return b.done(), clears


# The encoder above adds an entry for (previous code, first byte of the current string) only
# after emitting the current code, exactly when the decoder does, so it never emits KwKwK.
# A classic eager encoder does, which exercises the decoder's special case.
def shrink_eager(data):
    lookup = {}
    nxt = 257
    width = 9
    b = Bits()

    def emit(code):
        nonlocal width
        while code >= (1 << width):
            b.put(256, width)
            b.put(1, width)
            width += 1
        b.put(code, width)

    w = data[0]
    for k in data[1:]:
        if (w, k) in lookup:
            w = lookup[(w, k)]
            continue
        emit(w)
        if nxt < 8192:
            lookup[(w, k)] = nxt
            nxt += 1
        w = k
    emit(w)
    return b.done()


# ---------------------------------------------------------------- Implode (method 6)

def huffman_lengths(freqs, limit):
    import heapq
    n = len(freqs)
    heap = [(f + 1, i, (i,)) for i, f in enumerate(freqs)]
    heapq.heapify(heap)
    lens = [0] * n
    uid = n
    while len(heap) > 1:
        a = heapq.heappop(heap)
        c = heapq.heappop(heap)
        for s in a[2] + c[2]:
            lens[s] += 1
        heapq.heappush(heap, (a[0] + c[0], uid, a[2] + c[2]))
        uid += 1
    # Length-limit with a Kraft fix-up.
    lens = [min(l, limit) for l in lens]
    while sum(2.0 ** -l for l in lens) > 1:
        i = max((l, i) for i, l in enumerate(lens) if l < limit)[1]
        lens[i] += 1
    # Fill any slack so the code is complete (explode rejects incomplete trees).
    while sum(2.0 ** -l for l in lens) < 1:
        i = max((l, i) for i, l in enumerate(lens) if l > 1)[1]
        lens[i] -= 1
        if sum(2.0 ** -l for l in lens) > 1:
            lens[i] += 1
            break
    assert abs(sum(2.0 ** -l for l in lens) - 1) < 1e-12, lens
    return lens


def rev(v, n):
    o = 0
    for _ in range(n):
        o = (o << 1) | (v & 1)
        v >>= 1
    return o


def implode_codes(lens):
    """Shannon-Fano codes as APPNOTE 'Imploding': assigned from the longest end, inverted."""
    n = len(lens)
    order = sorted(range(n), key=lambda s: (lens[s], s))
    codes = [0] * n
    code = 0
    inc = 0
    last = 0
    for s in reversed(order):
        code += inc
        if lens[s] != last:
            last = lens[s]
            inc = 1 << (16 - last)
        codes[s] = code
    out = []
    for s in range(n):
        c = codes[s] >> (16 - lens[s])
        out.append((rev(c, lens[s]), lens[s]))
    return out


def tree_desc(lens):
    runs = []
    i = 0
    while i < len(lens):
        j = i
        while j < len(lens) and lens[j] == lens[i] and j - i < 16:
            j += 1
        runs.append(((j - i - 1) << 4) | (lens[i] - 1))
        i = j
    return bytes([len(runs) - 1] + runs)


def implode(data, big, lit_tree):
    bdl = 7 if big else 6
    window = 8192 if big else 4096
    minl = 3 if lit_tree else 2
    maxl = minl + 63 + 255
    toks = []
    heads = {}
    i = 0
    while i < len(data):
        best = (0, 0)
        key = data[i:i + minl]
        if len(key) == minl:
            for p in reversed(heads.get(key, [])[-48:]):
                if i - p > window:
                    break
                l = 0
                while i + l < len(data) and l < maxl and data[p + l] == data[i + l]:
                    l += 1
                if l > best[0]:
                    best = (l, i - p)
        step = best[0] if best[0] >= minl else 1
        if best[0] >= minl:
            toks.append(("m", best[1], best[0]))
        else:
            toks.append(("l", data[i]))
        for k in range(i, i + step):
            heads.setdefault(data[k:k + minl], []).append(k)
        i += step
    lf = [0] * 256
    nf = [0] * 64
    df = [0] * 64
    for t in toks:
        if t[0] == "l":
            lf[t[1]] += 1
        else:
            df[(t[1] - 1) >> bdl] += 1
            nf[min(t[2] - minl, 63)] += 1
    lit_l = huffman_lengths(lf, 13) if lit_tree else None
    len_l = huffman_lengths(nf, 13)
    dist_l = huffman_lengths(df, 13)
    out = bytearray()
    if lit_tree:
        out += tree_desc(lit_l)
    out += tree_desc(len_l)
    out += tree_desc(dist_l)
    lc = implode_codes(lit_l) if lit_tree else None
    nc = implode_codes(len_l)
    dc = implode_codes(dist_l)
    b = Bits()
    for t in toks:
        if t[0] == "l":
            b.put(1, 1)
            if lit_tree:
                b.put(*lc[t[1]])
            else:
                b.put(t[1], 8)
        else:
            _, dist, length = t
            b.put(0, 1)
            d = dist - 1
            b.put(d & ((1 << bdl) - 1), bdl)
            b.put(*dc[d >> bdl])
            e = length - minl
            b.put(*nc[min(e, 63)])
            if e >= 63:
                b.put(e - 63, 8)
    return bytes(out) + b.done()


# ---------------------------------------------------------------- zip container

def zipfile(members):
    """members: (name, method, flags, compressed, plain)."""
    out = bytearray()
    central = bytearray()
    for name, method, flags, comp, plain in members:
        name = name.encode()
        crc = zlib.crc32(plain)
        ver = 63 if method in (14, 20, 93, 95, 98) else 10
        off = len(out)
        out += struct.pack("<IHHHHHIIIHH", 0x04034B50, ver, flags, method, 0x6000, 0x5A21,
                           crc, len(comp), len(plain), len(name), 0) + name + comp
        central += struct.pack("<IHHHHHHIIIHHHHHII", 0x02014B50, 0x0300 | 63, ver, flags,
                               method, 0x6000, 0x5A21, crc, len(comp), len(plain), len(name),
                               0, 0, 0, 0, 0o100644 << 16, off) + name
    cd = len(out)
    out += central
    out += struct.pack("<IHHHHIIH", 0x06054B50, 0, 0, len(members), len(members), len(central),
                       cd, 0)
    return bytes(out)


def zipcrypto(data, password, check_crc, seed):
    """Traditional PKWARE encryption; the check byte is check_crc's top byte (pass
    dos_time << 16 for Info-ZIP's time check)."""
    table = []
    for n in range(256):
        c = n
        for _ in range(8):
            c = (c >> 1) ^ 0xEDB88320 if c & 1 else c >> 1
        table.append(c)
    k = [0x12345678, 0x23456789, 0x34567890]

    def crc(c, b):
        return (c >> 8) ^ table[(c ^ b) & 0xFF]

    def update(b):
        k[0] = crc(k[0], b)
        k[1] = (k[1] + (k[0] & 0xFF)) & 0xFFFFFFFF
        k[1] = (k[1] * 134775813 + 1) & 0xFFFFFFFF
        k[2] = crc(k[2], k[1] >> 24)

    for b in password:
        update(b)
    out = bytearray()
    rng = random.Random(seed)
    header = bytes(rng.getrandbits(8) for _ in range(11)) + bytes([check_crc >> 24])
    for b in header + data:
        t = (k[2] | 2) & 0xFFFF
        out.append(b ^ (((t * (t ^ 1)) >> 8) & 0xFF))
        update(b)
    return bytes(out)


def zipentries(members):
    """Like zipfile(), for dicts with name, method, flags, comp, plain and optionally extra,
    crc (header CRC-32), dos (time, date). Flag bit 3 moves CRC and sizes to a descriptor."""
    out = bytearray()
    central = bytearray()
    for m in members:
        name = m["name"].encode()
        comp, plain, flags, method = m["comp"], m["plain"], m["flags"], m["method"]
        crc = m.get("crc", zlib.crc32(plain))
        t, d = m.get("dos", (0x6000, 0x5A21))
        extra = m.get("extra", b"")
        ver = 51 if method == 99 else 63
        off = len(out)
        local = (0, 0, 0) if flags & 8 else (crc, len(comp), len(plain))
        out += struct.pack("<IHHHHHIIIHH", 0x04034B50, ver, flags, method, t, d, *local,
                           len(name), len(extra)) + name + extra + comp
        if flags & 8:
            out += struct.pack("<IIII", 0x08074B50, crc, len(comp), len(plain))
        central += struct.pack("<IHHHHHHIIIHHHHHII", 0x02014B50, 0x0300 | 63, ver, flags,
                               method, t, d, crc, len(comp), len(plain), len(name),
                               len(extra), 0, 0, 0, 0o100644 << 16, off) + name + extra
    cd = len(out)
    out += central
    out += struct.pack("<IHHHHIIH", 0x06054B50, 0, 0, len(members), len(members), len(central),
                       cd, 0)
    return bytes(out)


def aes_keys(password, salt, strength):
    klen = 8 + 8 * strength
    dk = hashlib.pbkdf2_hmac("sha1", password, salt, 1000, 2 * klen + 2)
    return dk[:klen], dk[klen:2 * klen], dk[2 * klen:]


def winzip_aes(data, password, strength, salt):
    """WinZip AES: salt, verifier, AES-CTR (little-endian counter from 1), HMAC-SHA1/80."""
    from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
    assert len(salt) == 4 + 4 * strength
    key, mac_key, verifier = aes_keys(password, salt, strength)
    ecb = Cipher(algorithms.AES(key), modes.ECB()).encryptor()
    blocks = (len(data) + 15) // 16
    stream = ecb.update(b"".join(i.to_bytes(16, "little") for i in range(1, blocks + 1)))
    ct = bytes(a ^ b for a, b in zip(data, stream))
    return salt + verifier + ct + hmac.new(mac_key, ct, "sha1").digest()[:10]


def aes_extra(version, strength, method):
    return struct.pack("<HHH2sBH", 0x9901, 7, version, b"AE", strength, method)


def colliding_password(password, salt, strength):
    """A wrong password whose 2-byte verifier matches password's for this salt."""
    want = aes_keys(password, salt, strength)[2]
    n = 0
    while aes_keys(b"imposter-%d" % n, salt, strength)[2] != want:
        n += 1
    return b"imposter-%d" % n


def write(name, members):
    path = os.path.join(OUT, name)
    with open(path, "wb") as f:
        f.write(zipfile(members))
    return path


def zstd(data, level):
    return subprocess.run(["zstd", "-q", "-c", f"-{level}", "--content-size"], input=data,
                          capture_output=True, check=True).stdout


def reduce_fixtures():
    src = open(REDUCE_IN).read()
    out = {}
    for m in re.finditer(r"const (\w+): &\[u8\] = &\[(.*?)\];", src, re.S):
        out[m.group(1)] = bytes(int(x, 16) for x in re.findall(r"0x([0-9a-fA-F]{2})", m.group(2)))
    return out


def main():
    os.makedirs(OUT, exist_ok=True)
    t = text(40000, 1)
    big = text(400000, 2)
    small = b"hello, shrink"
    rep = b"ABCABCABCABC" * 300
    sh_big, clears = shrink(big, clear_every=300)
    assert clears >= 2, clears
    write("shrink.zip", [
        ("text.txt", 1, 0, shrink(t)[0], t),
        ("cleared.txt", 1, 0, sh_big, big),
        ("kwkwk.txt", 1, 0, shrink_eager(rep), rep),
        ("noise.bin", 1, 0, shrink(noise(3000, 3))[0], noise(3000, 3)),
        ("small.txt", 1, 0, shrink(small)[0], small),
    ])
    n = noise(2000, 4)
    members = []
    for big_w in (False, True):
        for lit in (False, True):
            flags = (2 if big_w else 0) | (4 if lit else 0)
            tag = f"{'8k' if big_w else '4k'}-{'3' if lit else '2'}trees"
            members.append((f"{tag}.txt", 6, flags, implode(t, big_w, lit), t))
            members.append((f"{tag}.bin", 6, flags, implode(n + t[:3000] + n, big_w, lit),
                            n + t[:3000] + n))
    write("implode.zip", members)
    rf = reduce_fixtures()
    plain = rf["HAMLET2K_PLAIN"]
    pw = b"baler"
    small_t = t[:5000]
    enc = [("stored.txt", 0, small_t), ("shrink.txt", 1, shrink(small_t)[0]),
           ("implode.txt", 6, implode(small_t, True, True))]
    write("zipcrypto-legacy.zip", [
        (name, method, 1 | (6 if method == 6 else 0),
         zipcrypto(comp, pw, zlib.crc32(small_t), i), small_t)
        for i, (name, method, comp) in enumerate(enc)])
    members = []
    for k in (1, 2, 3, 4):
        framed = rf[f"HAMLET2K_R{k}"]
        # compcol frames each stream as factor byte + u32 LE output size.
        assert framed[0] == k and int.from_bytes(framed[1:5], "little") == len(plain)
        members.append((f"hamlet-{k}.txt", 1 + k, 0, framed[5:], plain))
    write("reduce.zip", members)
    write("zstd.zip", [
        ("method93.txt", 93, 0, zstd(t, 3), t),
        ("method20.txt", 20, 0, zstd(t, 19), t),
        ("two-frames.bin", 93, 0, zstd(n, 1) + zstd(t, 1), n + t),
        ("empty.txt", 93, 0, zstd(b"", 1), b""),
    ])
    encrypted_zstd(t, n)


# Found with colliding_password(b"baler", COLLIDE_SALT, 1); re-checked below.
COLLIDE_SALT = bytes(range(0x40, 0x48))
COLLIDE_PASSWORD = b"imposter-48221"


def encrypted_zstd(t, n):
    """zstd-encrypted.zip, password "baler": Zstandard entries under every encryption."""
    pw = b"baler"
    rng = random.Random(9)
    salt = lambda strength: bytes(rng.getrandbits(8) for _ in range(4 + 4 * strength))
    small = t[:3000]
    members = []

    def zc(name, method, comp, plain, flags=1, dos=(0x6000, 0x5A21), seed=0):
        # With a data descriptor (bit 3) the check byte is the DOS time's high byte.
        check = dos[0] << 16 if flags & 8 else zlib.crc32(plain)
        members.append(dict(name=name, method=method, flags=flags, dos=dos, plain=plain,
                            comp=zipcrypto(comp, pw, check, seed)))

    def aes(name, version, strength, method, comp, plain, salt_bytes=None):
        members.append(dict(name=name, method=99, flags=1, plain=plain,
                            crc=zlib.crc32(plain) if version == 1 else 0,
                            extra=aes_extra(version, strength, method),
                            comp=winzip_aes(comp, pw, strength, salt_bytes or salt(strength))))

    zc("zc-crc.txt", 93, zstd(small, 3), small, seed=1)
    zc("zc-time.txt", 93, zstd(small, 3), small, flags=1 | 8, seed=2)
    zc("zc-method20.txt", 20, zstd(small, 19), small, seed=3)
    for strength in (1, 2, 3):
        for version in (1, 2):
            method = 20 if (strength, version) == (2, 2) else 93
            aes(f"aes{64 + 64 * strength}-ae{version}.txt", version, strength, method,
                zstd(small, 3), small)
    aes("aes-empty.txt", 2, 3, 93, zstd(b"", 1), b"")
    aes("aes-empty-stored.txt", 2, 3, 0, b"", b"")
    aes("aes-two-frames.bin", 1, 3, 93, zstd(n, 1) + zstd(small, 1), n + small)
    deflate = zlib.compressobj(9, zlib.DEFLATED, -15)
    aes("aes-deflate.txt", 1, 3, 8, deflate.compress(small) + deflate.flush(), small)
    # Invalid DOS date (month 0) with a time check byte: the time field is still valid.
    zc("bad-date.txt", 93, zstd(small, 3), small, flags=1 | 8, dos=(0x6000, 0), seed=4)
    deflate = zlib.compressobj(9, zlib.DEFLATED, -15)
    zc("bad-date-deflate.txt", 8, deflate.compress(small) + deflate.flush(), small,
       flags=1 | 8, dos=(0x6000, 0), seed=5)
    collide = COLLIDE_PASSWORD or colliding_password(pw, COLLIDE_SALT, 1)
    assert aes_keys(collide, COLLIDE_SALT, 1)[2] == aes_keys(pw, COLLIDE_SALT, 1)[2]
    print("colliding password:", collide.decode())
    aes("collide.txt", 2, 1, 93, zstd(small, 3), small, COLLIDE_SALT)
    with open(os.path.join(OUT, "zstd-encrypted.zip"), "wb") as f:
        f.write(zipentries(members))


main()
