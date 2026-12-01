#!/usr/bin/env python3
"""Render the baler icon set from packaging/icons/baler.svg.

    python3 packaging/icons/build-icons.py [--out packaging/build/icons] [--resvg resvg]

Needs the `resvg` CLI (pure Rust: `cargo install --locked resvg`) on PATH or via --resvg /
$RESVG. Everything else is the Python standard library, so it runs the same on Linux,
macOS and Windows runners. Writes:

    hicolor/<N>x<N>/apps/com.amazynk.Baler.png   N in 16 24 32 48 64 128 256 512
    hicolor/scalable/apps/com.amazynk.Baler.svg
    baler.ico    (PNG-compressed entries 16..256; Windows Vista+)
    baler.icns   (PNG-based entries 16..1024; macOS 10.7+)
    baler-1024.png

Generated files are build output (packaging/build/ is git-ignored); never commit them.
"""

import argparse
import os
import shutil
import struct
import subprocess
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
APP_ID = "com.amazynk.Baler"
HICOLOR = [16, 24, 32, 48, 64, 128, 256, 512]
ICO = [16, 24, 32, 48, 64, 128, 256]
# (OSType, pixel size) for PNG-payload icns entries.
ICNS = [
    (b"icp4", 16), (b"icp5", 32), (b"icp6", 64), (b"ic07", 128), (b"ic08", 256),
    (b"ic09", 512), (b"ic10", 1024), (b"ic11", 32), (b"ic12", 64), (b"ic13", 256),
    (b"ic14", 512),
]


def render(resvg: str, svg: Path, size: int, out: Path) -> bytes:
    out.parent.mkdir(parents=True, exist_ok=True)
    subprocess.run([resvg, "-w", str(size), "-h", str(size), str(svg), str(out)], check=True)
    return out.read_bytes()


def write_ico(pngs: dict, path: Path) -> None:
    sizes = sorted(pngs)
    header = struct.pack("<HHH", 0, 1, len(sizes))
    offset = 6 + 16 * len(sizes)
    entries, data = b"", b""
    for s in sizes:
        png = pngs[s]
        dim = 0 if s >= 256 else s  # 0 means 256 in the ICO directory
        entries += struct.pack("<BBBBHHII", dim, dim, 0, 0, 1, 32, len(png), offset + len(data))
        data += png
    path.write_bytes(header + entries + data)


def write_icns(pngs: dict, path: Path) -> None:
    body = b""
    for ostype, s in ICNS:
        png = pngs[s]
        body += ostype + struct.pack(">I", 8 + len(png)) + png
    path.write_bytes(b"icns" + struct.pack(">I", 8 + len(body)) + body)


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--svg", type=Path, default=HERE / "baler.svg")
    ap.add_argument("--out", type=Path, default=HERE.parent / "build" / "icons")
    ap.add_argument("--resvg", default=os.environ.get("RESVG", "resvg"))
    args = ap.parse_args()
    if shutil.which(args.resvg) is None and not Path(args.resvg).is_file():
        print(f"build-icons: `{args.resvg}` not found; `cargo install --locked resvg`",
              file=sys.stderr)
        return 1
    out: Path = args.out
    tmp = out / "tmp"
    pngs = {}
    for s in sorted(set(HICOLOR) | set(ICO) | {s for _, s in ICNS}):
        pngs[s] = render(args.resvg, args.svg, s, tmp / f"{s}.png")
    for s in HICOLOR:
        dest = out / "hicolor" / f"{s}x{s}" / "apps" / f"{APP_ID}.png"
        dest.parent.mkdir(parents=True, exist_ok=True)
        dest.write_bytes(pngs[s])
    scalable = out / "hicolor" / "scalable" / "apps" / f"{APP_ID}.svg"
    scalable.parent.mkdir(parents=True, exist_ok=True)
    shutil.copyfile(args.svg, scalable)
    write_ico({s: pngs[s] for s in ICO}, out / "baler.ico")
    write_icns(pngs, out / "baler.icns")
    (out / "baler-1024.png").write_bytes(pngs[1024])
    shutil.rmtree(tmp)
    print(f"build-icons: wrote {out}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
