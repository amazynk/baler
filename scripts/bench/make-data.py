#!/usr/bin/env python3
"""Build the deterministic benchmark datasets for scripts/bench/run.sh.

Usage: python3 scripts/bench/make-data.py [DATA_DIR]   (default /dev/shm/baler-bench/data)

Datasets (all mtimes fixed, files written in sorted order, generated content from a seeded PRNG):
  src/        ~300 MB source tree: crates from ~/.cargo/registry/src in name order
              (falls back to this repository's crates/ and vendor/ repeated if the registry is absent)
  small/      100,000 files of 1-6 KiB generated text (100 dirs x 1000 files)
  bin/        ~500 MB of binaries and libraries copied from /usr/lib and /usr/bin, name order
  mixed.tar   bin/ as one deterministic GNU tar (the "mixed binaries" single stream)
  log.txt     1 GiB generated log-like text
  rand.bin    1 GiB incompressible bytes from a seeded PRNG

src/ and bin/ depend on what is installed on the machine; manifest.json records a content
digest of every dataset so results can be tied to the exact input.
"""

import hashlib
import json
import os
import random
import shutil
import subprocess
import sys
from pathlib import Path

MTIME = 1704067200  # 2024-01-01T00:00:00Z
SEED = 20261112
SRC_TARGET = 300 << 20
BIN_TARGET = 500 << 20
BIG = 1 << 30
REPO = Path(__file__).resolve().parents[2]


def fix_tree(root: Path) -> None:
    """Fixed mtimes and modes, deepest first so directory times stick."""
    for dirpath, dirnames, filenames in os.walk(root, topdown=False):
        for f in filenames:
            p = os.path.join(dirpath, f)
            mode = os.lstat(p).st_mode
            os.chmod(p, 0o755 if mode & 0o111 else 0o644)
            os.utime(p, (MTIME, MTIME))
        os.chmod(dirpath, 0o755)
        os.utime(dirpath, (MTIME, MTIME))


def copy_sorted(sources, dest: Path, target: int, max_file: int) -> int:
    """Copy regular files from (root, prefix) pairs in sorted order until `target` bytes."""
    total = 0
    for root, prefix in sources:
        for dirpath, dirnames, filenames in os.walk(root):
            dirnames.sort()
            for f in sorted(filenames):
                s = os.path.join(dirpath, f)
                try:
                    st = os.lstat(s)
                except OSError:
                    continue
                if not os.path.isfile(s) or os.path.islink(s) or st.st_size > max_file:
                    continue
                if not os.access(s, os.R_OK):
                    continue
                d = dest / prefix / os.path.relpath(s, root)
                d.parent.mkdir(parents=True, exist_ok=True)
                try:
                    shutil.copyfile(s, d)
                except OSError:
                    continue
                if st.st_mode & 0o111:
                    os.chmod(d, 0o755)
                total += st.st_size
                if total >= target:
                    return total
    return total


def make_src(dest: Path) -> None:
    reg = Path.home() / ".cargo/registry/src"
    roots = sorted(p for p in reg.glob("*/*") if p.is_dir()) if reg.is_dir() else []
    if roots:
        sources = [(r, r.name) for r in roots]
    else:
        sources = [(REPO / d, f"copy{i:02}/{d}") for i in range(40) for d in ("crates", "vendor")]
    copy_sorted(sources, dest, SRC_TARGET, 4 << 20)


def make_bin(dest: Path) -> None:
    sources = [(Path("/usr/lib/x86_64-linux-gnu"), "lib"), (Path("/usr/bin"), "bin"), (Path("/usr/lib"), "usrlib")]
    copy_sorted(sources, dest, BIN_TARGET, 64 << 20)


def make_small(dest: Path) -> None:
    rng = random.Random(SEED + 1)
    letters = "abcdefghijklmnopqrstuvwxyz"
    vocab = ["".join(rng.choices(letters, k=rng.randint(2, 10))) for _ in range(4096)]
    for d in range(100):
        sub = dest / f"d{d:03}"
        sub.mkdir(parents=True)
        for i in range(1000):
            size = rng.randint(1024, 6144)
            if rng.random() < 0.1:
                data = rng.randbytes(size)
            else:
                words = rng.choices(vocab, k=size // 5 + 8)
                lines = [" ".join(words[j : j + 12]) for j in range(0, len(words), 12)]
                data = "\n".join(lines).encode()[:size]
            (sub / f"f{i:04}.txt").write_bytes(data)


def make_log(path: Path) -> None:
    rng = random.Random(SEED + 2)
    levels = ["INFO"] * 14 + ["DEBUG"] * 4 + ["WARN"] * 2 + ["ERROR"]
    comps = [f"{n}-{i:02}" for n in ("worker", "http", "db", "cache", "auth", "sched") for i in range(16)]
    methods = ["GET"] * 6 + ["POST"] * 2 + ["PUT", "DELETE"]
    paths = ["/api/v1/items", "/api/v1/users", "/api/v2/orders", "/static/app.js", "/healthz", "/api/v1/search", "/login"]
    msgs = [
        "cache miss for key user:{a}",
        "slow query took {a}ms on table orders",
        "retrying upstream connection attempt {b}",
        "session {h} expired",
        "flushed {a} dirty pages",
        "job {h} finished in {b}s",
    ]
    ts = 1767225600_000  # ms
    written = 0
    with open(path, "wb") as f:
        while written < BIG:
            out = []
            for _ in range(20000):
                ts += rng.randint(0, 40)
                s, ms = divmod(ts, 1000)
                lvl = rng.choice(levels)
                comp = rng.choice(comps)
                if rng.random() < 0.7:
                    line = (
                        f"{s}.{ms:03} {lvl} [{comp}] {rng.choice(methods)} {rng.choice(paths)}/{rng.randint(1, 99999)} "
                        f"status={rng.choice((200, 200, 200, 201, 204, 304, 404, 500))} dur={rng.randint(1, 900)}ms "
                        f"bytes={rng.randint(0, 65535)} rid={rng.getrandbits(64):016x}\n"
                    )
                else:
                    msg = rng.choice(msgs).format(a=rng.randint(1, 100000), b=rng.randint(1, 60), h=f"{rng.getrandbits(48):012x}")
                    line = f"{s}.{ms:03} {lvl} [{comp}] {msg}\n"
                out.append(line)
            chunk = "".join(out).encode()
            chunk = chunk[: BIG - written]
            f.write(chunk)
            written += len(chunk)


def make_rand(path: Path) -> None:
    rng = random.Random(SEED + 3)
    with open(path, "wb") as f:
        for _ in range(BIG >> 24):
            f.write(rng.randbytes(1 << 24))


def tree_digest(root: Path) -> dict:
    h = hashlib.blake2b(digest_size=16)
    files = size = 0
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames.sort()
        for f in sorted(filenames):
            p = os.path.join(dirpath, f)
            h.update(os.path.relpath(p, root).encode() + b"\0")
            with open(p, "rb") as fh:
                h.update(hashlib.file_digest(fh, "blake2b").digest())
            files += 1
            size += os.path.getsize(p)
    return {"files": files, "bytes": size, "digest": h.hexdigest()}


def file_digest(p: Path) -> dict:
    with open(p, "rb") as fh:
        d = hashlib.file_digest(fh, "blake2b").hexdigest()[:32]
    return {"files": 1, "bytes": p.stat().st_size, "digest": d}


def main() -> None:
    data = Path(sys.argv[1] if len(sys.argv) > 1 else "/dev/shm/baler-bench/data")
    data.mkdir(parents=True, exist_ok=True)
    steps = [
        ("src", make_src, True),
        ("small", make_small, True),
        ("bin", make_bin, True),
        ("log.txt", make_log, False),
        ("rand.bin", make_rand, False),
    ]
    for name, fn, is_dir in steps:
        p = data / name
        if p.exists():
            print(f"{name}: exists, kept")
            continue
        print(f"{name}: building", flush=True)
        tmp = data / (name + ".partial")
        shutil.rmtree(tmp, ignore_errors=True) if is_dir else tmp.unlink(missing_ok=True)
        if is_dir:
            tmp.mkdir()
            fn(tmp)
            fix_tree(tmp)
        else:
            fn(tmp)
            os.utime(tmp, (MTIME, MTIME))
        tmp.rename(p)
    tar = data / "mixed.tar"
    if not tar.exists():
        print("mixed.tar: building", flush=True)
        subprocess.run(
            ["tar", "--sort=name", f"--mtime=@{MTIME}", "--owner=0", "--group=0", "--numeric-owner",
             "--format=gnu", "-C", str(data), "-cf", str(tar) + ".partial", "bin"],
            check=True,
        )
        os.rename(str(tar) + ".partial", tar)
        os.utime(tar, (MTIME, MTIME))
    manifest = {}
    for name in ("src", "small", "bin"):
        manifest[name] = tree_digest(data / name)
    for name in ("mixed.tar", "log.txt", "rand.bin"):
        manifest[name] = file_digest(data / name)
    (data / "manifest.json").write_text(json.dumps(manifest, indent=1) + "\n")
    print(json.dumps(manifest, indent=1))


if __name__ == "__main__":
    main()
