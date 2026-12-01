"""Writes zips whose names are stored in legacy code pages (no UTF-8 flag)."""
import struct, sys, zipfile, zlib

out = sys.argv[1]

class RawInfo(zipfile.ZipInfo):
    def __init__(self, raw, **kw):
        super().__init__("x", date_time=(2020, 1, 2, 3, 4, 6))
        self.raw = raw
        self.create_system = kw.get("system", 0)
        self.compress_type = zipfile.ZIP_DEFLATED
        self.extra = kw.get("extra", b"")
        self.comment = kw.get("comment", b"")
        self.filename = raw.decode("latin-1")  # only used by Python's bookkeeping
    def _encodeFilenameFlags(self):
        return self.raw, self.flag_bits & ~0x800

def make(path, files, comment=b"", system=0):
    with zipfile.ZipFile(path, "w") as z:
        for raw, data, kw in files:
            z.writestr(RawInfo(raw, system=system, **kw), data)
        z.comment = comment

def unicode_path(raw, utf8):
    body = b"\x01" + struct.pack("<I", zlib.crc32(raw)) + utf8
    return struct.pack("<HH", 0x7075, len(body)) + body

make(f"{out}/names-cp437.zip", [
    ("Grüße.txt".encode("cp437"), b"cp437 one\n", {}),
    ("Ärger/Öl für café.txt".encode("cp437"), b"cp437 two\n", {"comment": "Entry comment: naïve".encode("cp437")}),
], comment="Archive comment: résumé".encode("cp437"))
make(f"{out}/names-sjis.zip", [
    ("日本語のファイル.txt".encode("cp932"), b"sjis one\n", {}),
    ("フォルダ/テスト資料.txt".encode("cp932"), b"sjis two\n", {}),
    ("表示.txt".encode("cp932"), b"sjis 5c trail byte\n", {}),
])
make(f"{out}/names-gbk.zip", [
    ("中文文件名.txt".encode("gbk"), b"gbk one\n", {}),
    ("测试目录/报告文档.txt".encode("gbk"), b"gbk two\n", {}),
])
make(f"{out}/names-cp866.zip", [
    ("Привет мир.txt".encode("cp866"), b"cp866 one\n", {}),
    ("Документы/отчёт.txt".encode("cp866"), b"cp866 two\n", {}),
])
raw = "Ubung.txt".encode("cp437")
make(f"{out}/names-unicode-extra.zip", [
    (raw, b"unicode path\n", {"extra": unicode_path(raw, "Übung ✓.txt".encode())}),
    ("Grün.txt".encode("cp437"), b"bad crc\n", {"extra": unicode_path(b"other", "Wrong.txt".encode())}),
])
