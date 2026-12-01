"""Writes the legacy-charset tar fixtures: GNU-format tars whose names are stored in
CP1251 and Shift-JIS (no pax records, so nothing says which). Run with
`python3 -I make_names.py` in this directory; the output is deterministic."""

import io
import tarfile

ARCHIVES = {
    "names-cp1251.tar": ("cp1251", [
        ("Документы/", None),
        ("Документы/Отчёт за год.txt", b"cp1251 one\n"),
        ("Документы/Список покупок.txt", b"cp1251 two\n"),
        ("Привет мир.txt", b"cp1251 three\n"),
        ("readme.txt", b"ascii\n"),
    ]),
    "names-sjis.tar": ("shift_jis", [
        ("フォルダ/", None),
        ("フォルダ/テスト資料.txt", b"sjis one\n"),
        ("日本語のファイル.txt", b"sjis two\n"),
        ("表示.txt", b"sjis 5c trail byte\n"),
    ]),
}

for name, (encoding, members) in ARCHIVES.items():
    out = io.BytesIO()
    with tarfile.open(fileobj=out, mode="w", format=tarfile.GNU_FORMAT,
                      encoding=encoding) as tar:
        for path, data in members:
            info = tarfile.TarInfo(path.rstrip("/"))
            info.mtime = 1_700_000_000
            info.uname = info.gname = "baler"
            if data is None:
                info.type = tarfile.DIRTYPE
                info.mode = 0o755
                tar.addfile(info)
            else:
                info.size = len(data)
                info.mode = 0o644
                tar.addfile(info, io.BytesIO(data))
    with open(name, "wb") as f:
        f.write(out.getvalue())
