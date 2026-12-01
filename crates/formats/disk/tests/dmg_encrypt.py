#!/usr/bin/env python3
"""Encrypts a disk image the way `hdiutil create -encryption` does (no hdiutil here).

Usage: dmg_encrypt.py IN OUT PASSWORD [KEY_BITS | v1]

Writes an `encrcdsa` version 2 image: the header, one password key blob, then IN in
4096-byte chunks, each AES-CBC encrypted (128 or 256-bit key, default 128) with the IV
HMAC-SHA1(hmac key, chunk number as big-endian u32)[:16]. The key blob holds the AES key
and the 20-byte HMAC key, PKCS#7-padded and encrypted with 3DES-EDE-CBC under a key
derived from PASSWORD by PBKDF2-HMAC-SHA1 (1000 rounds here, to keep tests fast; hdiutil
uses far more). Layout per the community documentation of the format (vfdecrypt,
dmg2john, libfvde's notes). Needs the `cryptography` package.

With `v1` it writes the older `cdsaencr` (version 1) layout instead, as vfdecrypt reads
it: IN in 4096-byte AES-128-CBC chunks from offset 0 (same IVs), then a 1276-byte header
at the end of the file, its last 8 bytes `cdsaencr`. The header holds the PBKDF2 rounds
(1000) and a 20-byte salt, the AES key wrapped in 40 bytes and the HMAC-SHA1 key in 48,
each with Apple's RFC 3217 triple-DES key wrap: 4 prefix bytes + key, PKCS#7-padded,
3DES-CBC with a random IV; that IV and the result, byte-reversed, PKCS#7-padded and
3DES-CBC encrypted again with the IV 4adda22c79e82105. The decrypted image is every chunk
before the header, so IN should be a whole number of chunks; a UDIF IN is padded before
its `koly` trailer to make it one.
"""
import hashlib
import hmac
import struct
import sys

from cryptography.hazmat.decrepit.ciphers.algorithms import TripleDES
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

CHUNK = 4096
ITERATIONS = 1000
DATA_OFFSET = 4096


def pkcs7(b):
    n = 8 - len(b) % 8
    return b + bytes([n]) * n


def cms_wrap(kek, key, iv):
    """Apple's RFC 3217 triple-DES key wrap, as vfdecrypt's unwrap undoes it."""
    inner = pkcs7(struct.pack(">I", len(key)) + key)
    enc = Cipher(TripleDES(kek), modes.CBC(iv)).encryptor()
    temp2 = iv + enc.update(inner) + enc.finalize()
    enc = Cipher(TripleDES(kek), modes.CBC(bytes.fromhex("4adda22c79e82105"))).encryptor()
    return enc.update(pkcs7(temp2[::-1])) + enc.finalize()


def chunks(plain, aes_key, hmac_key):
    data = bytearray()
    padded = plain + bytes(-len(plain) % CHUNK)
    for i in range(0, len(padded), CHUNK):
        iv = hmac.new(hmac_key, struct.pack(">I", i // CHUNK), hashlib.sha1).digest()[:16]
        e = Cipher(algorithms.AES(aes_key), modes.CBC(iv)).encryptor()
        data += e.update(padded[i : i + CHUNK]) + e.finalize()
    return bytes(data)


def v1(src, out, password):
    plain = open(src, "rb").read()
    if plain[-512:-508] == b"koly" and len(plain) % CHUNK:
        # A UDIF image: zeros before its trailer (whose offsets are absolute) make it a
        # whole number of chunks, so the trailer stays last once decrypted.
        plain = plain[:-512] + bytes(-len(plain) % CHUNK) + plain[-512:]
    aes_key = bytes(range(16))
    hmac_key = bytes(range(100, 120))
    salt = bytes(range(200, 220))
    kek = hashlib.pbkdf2_hmac("sha1", password.encode(), salt, ITERATIONS, 24)
    wrapped_aes = cms_wrap(kek, aes_key, bytes(range(8, 16)))
    wrapped_hmac = cms_wrap(kek, hmac_key, bytes(range(16, 24)))
    assert (len(wrapped_aes), len(wrapped_hmac)) == (40, 48)
    h = bytearray(1276)
    struct.pack_into(">II", h, 0x30, ITERATIONS, len(salt))
    h[0x38 : 0x38 + len(salt)] = salt
    struct.pack_into(">I", h, 0x88, len(wrapped_aes))
    h[0x8C : 0x8C + 40] = wrapped_aes
    struct.pack_into(">I", h, 0x1B4, len(wrapped_hmac))
    h[0x1B8 : 0x1B8 + 48] = wrapped_hmac
    h[-8:] = b"cdsaencr"
    open(out, "wb").write(chunks(plain, aes_key, hmac_key) + bytes(h))


def main(src, out, password, key_bits="128"):
    if key_bits == "v1":
        return v1(src, out, password)
    key_bits = int(key_bits)
    plain = open(src, "rb").read()
    # Fixed "random" material, so the fixture is reproducible.
    aes_key = bytes(range(key_bits // 8))
    hmac_key = bytes(range(100, 120))
    salt = bytes(range(200, 220))
    blob_iv = bytes(range(8))
    kek = hashlib.pbkdf2_hmac("sha1", password.encode(), salt, ITERATIONS, 24)
    secret = aes_key + hmac_key
    pad = 8 - len(secret) % 8
    secret += bytes([pad]) * pad
    enc = Cipher(TripleDES(kek), modes.CBC(blob_iv)).encryptor()
    wrapped = enc.update(secret) + enc.finalize()

    key = struct.pack(">IIII", 103, 0, ITERATIONS, len(salt)) + salt.ljust(32, b"\0")
    key += struct.pack(">I", 8) + blob_iv.ljust(32, b"\0")
    key += struct.pack(">IIIII", 192, 17, 7, 6, len(wrapped)) + wrapped
    head = b"encrcdsa" + struct.pack(">IIIIIII", 2, 16, 0x80000001, 0x80000001, key_bits,
                                     0x80000001, 160)
    head += bytes(range(16))  # UUID
    head += struct.pack(">IQQ", CHUNK, len(plain), DATA_OFFSET)
    head += struct.pack(">I", 1) + struct.pack(">IQQ", 1, 96, len(key))
    assert len(head) == 96
    head += key
    head = head.ljust(DATA_OFFSET, b"\0")

    open(out, "wb").write(head + chunks(plain, aes_key, hmac_key))


if __name__ == "__main__":
    main(*sys.argv[1:])
