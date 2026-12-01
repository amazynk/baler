#!/usr/bin/env python3
"""Benchmark harness behind scripts/bench/run.sh (see docs/benchmarks.md).

Every benchmark group waits for a quiet machine (1-minute load average below --max-load,
polled every 30 s, skipped after 20 minutes). Inside a group, the tools run round-robin:
one warm-up round that is discarded, then --runs measured rounds, so slow drifts in machine
load hit every tool alike. Each run records wall time, user+sys CPU, peak RSS of the largest
process (wait4), output size, the load average just before it, and how many cores other
processes kept busy during it (/proc/stat busy time minus our own CPU time). The output of
the last run of every case is checked against the input by content hash: compressed outputs
are decoded with the reference tool, extracted trees are hashed file by file.
"""

import argparse
import hashlib
import json
import os
import platform
import re
import shlex
import shutil
import signal
import subprocess
import sys
import threading
import time
from pathlib import Path

HZ = os.sysconf("SC_CLK_TCK")


# ---------------------------------------------------------------- hashing

def file_digest(p: Path) -> str:
    with open(p, "rb") as fh:
        return hashlib.file_digest(fh, "blake2b").hexdigest()[:32]


def tree_digest(root: Path) -> str:
    h = hashlib.blake2b(digest_size=16)
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames.sort()
        for f in sorted(filenames):
            p = os.path.join(dirpath, f)
            h.update(os.path.relpath(p, root).encode() + b"\0")
            with open(p, "rb") as fh:
                h.update(hashlib.file_digest(fh, "blake2b").digest())
    return h.hexdigest()


def rm(p: Path) -> None:
    if p.is_dir() and not p.is_symlink():
        shutil.rmtree(p)
    elif p.exists() or p.is_symlink():
        p.unlink()


# ---------------------------------------------------------------- machine state

def loadavg() -> float:
    return float(Path("/proc/loadavg").read_text().split()[0])


def busy_jiffies() -> int:
    f = [int(x) for x in Path("/proc/stat").read_text().split("\n", 1)[0].split()[1:]]
    return sum(f) - f[3] - f[4]  # minus idle and iowait


def dir_bytes(p: Path) -> int:
    out = subprocess.run(["du", "-sb", str(p)], capture_output=True, text=True).stdout
    return int(out.split()[0]) if out else 0


def wait_for_quiet(max_load: float, poll: float, give_up: float, log) -> tuple[bool, float, float]:
    start = time.monotonic()
    while True:
        la = loadavg()
        if la < max_load:
            return True, la, time.monotonic() - start
        if time.monotonic() - start >= give_up:
            return False, la, time.monotonic() - start
        log(f"  load {la:.2f} >= {max_load}, waiting")
        time.sleep(poll)


# ---------------------------------------------------------------- one timed run

def timed(cmd: str, cwd: Path, stdout: Path | None, timeout: float) -> dict:
    out = open(stdout, "wb") if stdout else subprocess.DEVNULL
    errf = open(cwd / ".stderr", "wb+")
    la = loadavg()
    j0 = busy_jiffies()
    t0 = time.perf_counter()
    p = subprocess.Popen(["bash", "-c", cmd], cwd=cwd, stdout=out, stderr=errf, start_new_session=True)
    killed = []

    def kill():
        killed.append(True)
        try:
            os.killpg(p.pid, signal.SIGKILL)
        except ProcessLookupError:
            pass

    timer = threading.Timer(timeout, kill)
    timer.start()
    _, status, ru = os.wait4(p.pid, 0)
    wall = time.perf_counter() - t0
    j1 = busy_jiffies()
    timer.cancel()
    p.returncode = os.waitstatus_to_exitcode(status)
    if stdout:
        out.close()
    errf.seek(0)
    err = errf.read()[-2000:].decode(errors="replace")
    errf.close()
    cpu = ru.ru_utime + ru.ru_stime
    return {
        "wall": wall,
        "user": ru.ru_utime,
        "sys": ru.ru_stime,
        "maxrss_kb": ru.ru_maxrss,
        "exit": -9 if killed else p.returncode,
        "stderr": err if p.returncode else "",
        "load1": la,
        "other_cores": max(0.0, ((j1 - j0) / HZ - cpu) / wall) if wall > 0 else 0.0,
    }


# ---------------------------------------------------------------- benchmark definitions

class Case:
    def __init__(self, tool, cmd, out, verify=None, prep=(), stdout=None, note=""):
        self.tool = tool  # display name
        self.cmd = cmd  # bash command, run in the output dir
        self.out = out  # output path (file or dir) deleted before every run
        self.verify = verify  # callable(case) -> (ok, detail)
        self.prep = prep  # dirs to create before every run
        self.stdout = stdout
        self.note = note


class Phase:
    def __init__(self, name, op, cases, keep=()):
        self.name = name
        self.op = op  # compress | decompress | create | extract | list
        self.cases = cases
        self.keep = set(keep)  # outputs left in place for later phases of the group


class Group:
    def __init__(self, name, dataset, phases, setup=None):
        self.name = name
        self.dataset = dataset
        self.phases = phases
        self.setup = setup  # untimed commands before the first phase


def build_groups(a) -> list:
    D, O, T, B = a.data, a.out, a.threads, shlex.quote(str(a.baler))
    manifest = json.loads((D / "manifest.json").read_text())
    groups = []

    def want_file(digest):
        def check(path: Path):
            p = path
            if p.is_dir():  # baler x -o DIR writes DIR/<name>
                files = [x for x in p.rglob("*") if x.is_file()]
                if len(files) != 1:
                    return False, f"{len(files)} files in {p}"
                p = files[0]
            got = file_digest(p)
            return got == digest, got
        return check

    def want_tree(root_name, digest):
        def check(path: Path):
            got = tree_digest(path / root_name)
            return got == digest, got
        return check

    def decoded_by(decode_cmd, digest):
        """Verify a compressed file by decoding it with a reference tool."""
        def check(path: Path):
            tmp = O / "verify.tmp"
            rm(tmp)
            r = subprocess.run(["bash", "-c", decode_cmd.format(i=shlex.quote(str(path)), o=shlex.quote(str(tmp)))],
                               cwd=O, capture_output=True)
            if r.returncode:
                return False, "decode failed: " + r.stderr.decode(errors="replace")[-300:]
            got = file_digest(tmp)
            rm(tmp)
            return got == digest, got
        return check

    def extracted_by(extract_cmd, root_name, digest):
        def check(path: Path):
            tmp = O / "verify.dir"
            rm(tmp)
            tmp.mkdir()
            r = subprocess.run(["bash", "-c", extract_cmd.format(i=shlex.quote(str(path)), o=shlex.quote(str(tmp)))],
                               cwd=O, capture_output=True)
            if r.returncode:
                return False, "extract failed: " + r.stderr.decode(errors="replace")[-300:]
            got = tree_digest(tmp / root_name)
            rm(tmp)
            return got == digest, got
        return check

    # ---- single-stream codecs
    # (key, ext, baler level, [(tool, compress cmd)], [(tool, decompress cmd)], reference decoder, ref input tool)
    # (key, ext, baler level, [(tool, compress cmd)], [(tool, decoder writing to stdout)],
    #  reference decoder for verification, tool whose output is the decompression input)
    codecs = [
        ("zstd-3", "zst", 3,
         [("zstd -T%d" % T, f"exec zstd -q -3 -T{T} -c {{i}} > {{o}}")],
         [("zstd", "zstd -q -d -c {i}")],
         "zstd -q -d -c {i} > {o}", "zstd -T%d" % T),
        ("zstd-19", "zst", 19,
         [("zstd -T%d" % T, f"exec zstd -q -19 -T{T} -c {{i}} > {{o}}")],
         [("zstd", "zstd -q -d -c {i}")],
         "zstd -q -d -c {i} > {o}", "zstd -T%d" % T),
        ("gzip-6", "gz", 6,
         [("pigz -p%d" % T, f"exec pigz -6 -p {T} -c {{i}} > {{o}}"), ("gzip", "exec gzip -6 -c {i} > {o}")],
         [("pigz", f"pigz -d -p {T} -c {{i}}"), ("gzip", "gzip -d -c {i}")],
         "gzip -d -c {i} > {o}", "gzip"),
        ("xz-6", "xz", 6,
         [("xz -T%d" % T, f"exec xz -6 -T{T} -c {{i}} > {{o}}")],
         [("xz -T%d" % T, f"xz -d -T{T} -c {{i}}")],
         "xz -d -c {i} > {o}", "xz -T%d" % T),
        ("lz4", "lz4", 1,
         [("lz4 -T%d" % T, f"exec lz4 -q -1 -T{T} -c {{i}} > {{o}}")],
         [("lz4", "lz4 -q -d -c {i}")],
         "lz4 -q -d -c {i} > {o}", "lz4 -T%d" % T),
        ("bzip2-9", "bz2", 9,
         [("bzip2", "exec bzip2 -9 -c {i} > {o}"),
          ("7z -tbzip2 -mmt%d" % T, f"exec 7z a -tbzip2 -mx9 -mmt={T} -bso0 -bsp0 {{o}} {{i}}")],
         [("bzip2", "bzip2 -d -c {i}"),
          ("7z e -mmt%d" % T, f"7z e -so -mmt={T} -bsp0 {{i}}")],
         "bzip2 -d -c {i} > {o}", "bzip2"),
    ]
    # The mixed set is a tar: baler x unpacks the tar it finds inside, so for that dataset every
    # decompressor's output is piped into `tar -x` to do the same work.
    single = [("log", "log.txt", None), ("mixed", "mixed.tar", None),
              ("rand", "rand.bin", {"zstd-3", "gzip-6", "lz4"})]
    for ds, fname, only in single:
        src = D / fname
        digest = manifest[fname]["digest"]
        untar = ds == "mixed"
        for key, ext, lvl, comps, decomps, refdec, refin in codecs:
            if only is not None and key not in only:
                continue
            q = lambda p: shlex.quote(str(p))
            cases, outs = [], {}
            bout = O / f"baler.{fname}.{ext}"
            outs["baler"] = bout
            cases.append(Case("baler", f"exec {B} -q c -j {T} -l {lvl} -F {ext} {q(bout)} {q(src)}", bout,
                              decoded_by(refdec, digest)))
            for i, (tool, tmpl) in enumerate(comps):
                o = O / f"ref{i}.{fname}.{ext}"
                outs[tool] = o
                cases.append(Case(tool, tmpl.format(i=q(src), o=q(o)), o, decoded_by(refdec, digest)))
            p1 = Phase("compress", "compress", cases, keep=outs.values())
            ref = outs[refin]
            dout = O / "dec.out"
            check = want_tree("bin", manifest["bin"]["digest"]) if untar else want_file(digest)
            dcases = [Case("baler", f"exec {B} -q x -j {T} {q(ref)} -o {q(dout)}", dout, check,
                           note=f"input from {refin}")]
            for tool, tmpl in decomps:
                dec = tmpl.format(i=q(ref))
                if untar:
                    dcases.append(Case(tool + " | tar -x", f"set -o pipefail; {dec} | tar -xf - -C {q(dout)}", dout,
                                       check, prep=[dout], note=f"input from {refin}"))
                else:
                    dcases.append(Case(tool, f"exec {dec} > {q(dout)}", dout, check, note=f"input from {refin}"))
            dcases.append(Case("baler (own output)", f"exec {B} -q x -j {T} {q(bout)} -o {q(dout)}", dout,
                               check, note="input from baler"))
            p2 = Phase("decompress", "decompress", dcases)
            groups.append(Group(f"single/{ds}/{key}", fname, [p1, p2]))

    # ---- archives
    for ds in ("src", "small"):
        digest = manifest[ds]["digest"]
        q = lambda p: shlex.quote(str(p))
        x = O / "x"
        tree = want_tree(ds, digest)
        cd = f"cd {q(D)} && "

        # tar.zst
        b, g, s = O / "b.tar.zst", O / "g.tar.zst", O / "s.tar.zst"
        ver = extracted_by("tar -I zstd -xf {i} -C {o}", ds, digest)
        create = Phase("create", "create", [
            Case("baler", cd + f"exec {B} -q c -j {T} -l 3 {q(b)} {ds}", b, ver),
            Case(f"tar -I 'zstd -3 -T{T}'", cd + f"exec tar -I 'zstd -3 -T{T}' -cf {q(g)} {ds}", g, ver),
            Case(f"bsdtar (zstd threads={T})",
                 cd + f"exec bsdtar --zstd --options zstd:compression-level=3,zstd:threads={T} -cf {q(s)} {ds}", s, ver),
        ], keep=[b, g])
        extract = Phase("extract", "extract", [
            Case("baler", f"exec {B} -q x -j {T} {q(g)} -o {q(x)}", x, tree, note="input from GNU tar"),
            Case(f"tar -I 'zstd -d -T{T}'", f"exec tar -I 'zstd -d -T{T}' -xf {q(g)} -C {q(x)}", x, tree,
                 prep=[x], note="input from GNU tar"),
            Case("bsdtar", f"exec bsdtar -xf {q(g)} -C {q(x)}", x, tree, prep=[x], note="input from GNU tar"),
            Case("baler (own output)", f"exec {B} -q x -j {T} {q(b)} -o {q(x)}", x, tree, note="input from baler"),
        ])
        groups.append(Group(f"archive/{ds}/tar.zst", ds, [create, extract]))

        # zip
        b, z, s7 = O / "b.zip", O / "z.zip", O / "7.zip"
        ver = extracted_by("unzip -q {i} -d {o}", ds, digest)
        create = Phase("create", "create", [
            Case("baler", cd + f"exec {B} -q c -j {T} -l 6 {q(b)} {ds}", b, ver),
            Case("zip -r -6", cd + f"exec zip -q -r -6 {q(z)} {ds}", z, ver),
            Case(f"7z -tzip -mx5 -mmt{T}", cd + f"exec 7z a -tzip -mx5 -mmt={T} -bso0 -bsp0 {q(s7)} {ds}", s7, ver),
        ], keep=[b, z])
        extract = Phase("extract", "extract", [
            Case("baler", f"exec {B} -q x -j {T} {q(z)} -o {q(x)}", x, tree, note="input from zip"),
            Case("unzip", f"exec unzip -q {q(z)} -d {q(x)}", x, tree, note="input from zip"),
            Case(f"7z x -mmt{T}", f"exec 7z x -mmt={T} -bso0 -bsp0 -o{q(x)} {q(z)}", x, tree, note="input from zip"),
            Case("baler (own output)", f"exec {B} -q x -j {T} {q(b)} -o {q(x)}", x, tree, note="input from baler"),
        ])
        phases = [create, extract]
        if ds == "small":
            lst = O / "list.txt"
            check = list_check(100)
            phases.append(Phase("list", "list", [
                Case("baler l -l", f"exec {B} -q l -l {q(z)}", lst, check, stdout=lst),
                Case("unzip -l", f"exec unzip -l {q(z)}", lst, check, stdout=lst),
                Case("7z l", f"exec 7z l {q(z)}", lst, check, stdout=lst),
            ]))
        groups.append(Group(f"archive/{ds}/zip", ds, phases))

        # 7z
        b, s7 = O / "b.7z", O / "7.7z"
        ver = extracted_by("7z x -bso0 -bsp0 -o{o} {i}", ds, digest)
        create = Phase("create", "create", [
            Case("baler -l 5", cd + f"exec {B} -q c -j {T} -l 5 {q(b)} {ds}", b, ver),
            Case(f"7z -mx5 -mmt{T}", cd + f"exec 7z a -t7z -mx5 -mmt={T} -bso0 -bsp0 {q(s7)} {ds}", s7, ver),
        ], keep=[b, s7])
        extract = Phase("extract", "extract", [
            Case("baler", f"exec {B} -q x -j {T} {q(s7)} -o {q(x)}", x, tree, note="input from 7z"),
            Case(f"7z x -mmt{T}", f"exec 7z x -mmt={T} -bso0 -bsp0 -o{q(x)} {q(s7)}", x, tree, note="input from 7z"),
            Case("baler (own output)", f"exec {B} -q x -j {T} {q(b)} -o {q(x)}", x, tree, note="input from baler"),
        ])
        phases = [create, extract]
        if ds == "small":
            lst = O / "list.txt"
            check = list_check(100)
            phases.append(Phase("list", "list", [
                Case("baler l -l", f"exec {B} -q l -l {q(s7)}", lst, check, stdout=lst),
                Case("7z l", f"exec 7z l {q(s7)}", lst, check, stdout=lst),
            ]))
        groups.append(Group(f"archive/{ds}/7z", ds, phases))

        # rar (extraction only; baler does not write rar)
        r = O / "r.rar"
        setup = cd + f"rar a -m3 -r -idq {q(r)} {ds}"
        extract = Phase("extract", "extract", [
            Case("baler", f"exec {B} -q x -j {T} {q(r)} -o {q(x)}", x, tree, note="rar a -m3"),
            Case("unrar x", f"exec unrar x -idq -o+ {q(r)} {q(str(x) + '/')}", x, tree, prep=[x], note="rar a -m3"),
        ])
        groups.append(Group(f"archive/{ds}/rar", ds, [extract], setup=setup))
    return groups


def list_check(dirs: int):
    def check(path: Path):
        n = sum(1 for line in path.read_text(errors="replace").splitlines() if line.rstrip().endswith("f0999.txt"))
        total = sum(1 for line in path.read_text(errors="replace").splitlines() if re.search(r"f\d{4}\.txt\s*$", line))
        return n == dirs and total == dirs * 1000, f"{total} entries listed"
    return check


# ---------------------------------------------------------------- machine info

def sh(cmd: str) -> str:
    r = subprocess.run(["bash", "-c", cmd], capture_output=True, text=True)
    return (r.stdout + r.stderr).strip()


def machine_info(a) -> dict:
    cpu = sh("lscpu | grep -E 'Model name|^CPU\\(s\\)|Thread\\(s\\) per core|Core\\(s\\) per socket|L3'")
    return {
        "date": time.strftime("%Y-%m-%dT%H:%M:%S%z"),
        "cpu": cpu,
        "cores_online": os.cpu_count(),
        "threads_used": a.threads,
        "mem": sh("free -g | sed -n 2p"),
        "kernel": platform.release(),
        "os": sh(". /etc/os-release && echo $PRETTY_NAME"),
        "governor": sh("cat /sys/devices/system/cpu/cpu0/cpufreq/scaling_governor 2>/dev/null"),
        "data_fs": sh(f"df -hT {shlex.quote(str(a.data))} | tail -1"),
        "baler": {
            "version": sh(f"{shlex.quote(str(a.baler))} --version"),
            "path": str(a.baler),
            "sha256": hashlib.sha256(Path(a.baler).read_bytes()).hexdigest(),
            "mtime": time.strftime("%Y-%m-%dT%H:%M:%S", time.localtime(Path(a.baler).stat().st_mtime)),
        },
        "tools": {
            "zstd": sh("zstd --version"),
            "pigz": sh("pigz --version"),
            "gzip": sh("gzip --version | head -1"),
            "xz": sh("xz --version | head -1"),
            "lz4": sh("lz4 --version"),
            "bzip2": sh("bzip2 --help 2>&1 | head -1"),
            "7z": sh("7z i | head -3 | tail -2"),
            "tar": sh("tar --version | head -1"),
            "bsdtar": sh("bsdtar --version"),
            "zip": sh("zip -v | sed -n 2p"),
            "unzip": sh("unzip -v | head -1"),
            "rar": sh("rar | sed -n 2p"),
            "unrar": sh("unrar | sed -n 2p"),
            "lbzip2": sh("command -v lbzip2 || echo 'not installed'"),
            "pbzip2": sh("command -v pbzip2 || echo 'not installed'"),
        },
        "datasets": json.loads((a.data / "manifest.json").read_text()),
    }


# ---------------------------------------------------------------- driver

def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--data", type=Path, default=Path("/dev/shm/baler-bench/data"))
    ap.add_argument("--out", type=Path, default=Path("/dev/shm/baler-bench/work"))
    ap.add_argument("--results", type=Path, default=Path("/dev/shm/baler-bench/results"))
    ap.add_argument("--baler", type=Path, required=True)
    ap.add_argument("--threads", type=int, default=os.cpu_count())
    ap.add_argument("--runs", type=int, default=5)
    ap.add_argument("--warmup", type=int, default=1)
    ap.add_argument("--max-load", type=float, default=4.0)
    ap.add_argument("--poll", type=float, default=30.0)
    ap.add_argument("--give-up", type=float, default=1200.0)
    ap.add_argument("--timeout", type=float, default=1800.0)
    ap.add_argument("--max-bytes", type=float, default=15e9, help="abort if the bench dir grows beyond this")
    ap.add_argument("--only", default="", help="regex on group names")
    ap.add_argument("--list", action="store_true")
    a = ap.parse_args()
    a.baler = a.baler.resolve()
    a.out.mkdir(parents=True, exist_ok=True)
    a.results.mkdir(parents=True, exist_ok=True)
    groups = [g for g in build_groups(a) if re.search(a.only, g.name)]
    if a.list:
        for g in groups:
            print(g.name)
            for p in g.phases:
                for c in p.cases:
                    print(f"  {p.name:10} {c.tool:28} {c.cmd}")
        return

    stamp = time.strftime("%Y%m%d-%H%M%S")
    res = open(a.results / f"results-{stamp}.jsonl", "a")
    (a.results / f"machine-{stamp}.json").write_text(json.dumps(machine_info(a), indent=1) + "\n")
    bench_root = a.out.parent

    def log(msg):
        print(time.strftime("%H:%M:%S"), msg, flush=True)

    def emit(rec):
        res.write(json.dumps(rec) + "\n")
        res.flush()

    for g in groups:
        log(f"group {g.name}")
        ok, la, waited = wait_for_quiet(a.max_load, a.poll, a.give_up, log)
        emit({"kind": "group", "group": g.name, "dataset": g.dataset, "gate_load1": la,
              "waited_s": round(waited), "skipped": not ok, "time": time.strftime("%H:%M:%S")})
        if not ok:
            log(f"  SKIPPED: load {la:.2f} after {waited:.0f}s")
            continue
        for leftover in a.out.iterdir():
            rm(leftover)
        if g.setup:
            subprocess.run(["bash", "-c", g.setup], cwd=a.out, check=True)
        for ph in g.phases:
            used = dir_bytes(bench_root)
            if used > a.max_bytes:
                sys.exit(f"bench dir uses {used / 1e9:.1f} GB > limit, stopping")
            rounds = a.warmup + a.runs
            for r in range(rounds):
                for c in ph.cases:
                    rm(c.out)
                    for d in c.prep:
                        d.mkdir(parents=True, exist_ok=True)
                    m = timed(c.cmd, a.out, c.stdout, a.timeout)
                    m["out_bytes"] = (dir_bytes(c.out) if c.out.is_dir() else c.out.stat().st_size) if c.out.exists() else None
                    rec = {"kind": "run", "group": g.name, "phase": ph.name, "op": ph.op, "tool": c.tool,
                           "note": c.note, "run": r, "warmup": r < a.warmup, **m}
                    emit(rec)
                    tag = "warm" if r < a.warmup else f"run{r - a.warmup + 1}"
                    log(f"  {ph.name:10} {c.tool:28} {tag:5} {m['wall']:8.3f}s rss={m['maxrss_kb'] // 1024}M "
                        f"load={m['load1']:.1f} other={m['other_cores']:.1f} exit={m['exit']}")
                    if m["exit"] != 0:
                        log(f"    stderr: {m['stderr'][-400:]}")
                    if r == rounds - 1:
                        try:
                            vok, detail = c.verify(c.out) if (c.verify and m["exit"] == 0) else (m["exit"] == 0, "exit")
                        except Exception as e:  # noqa: BLE001
                            vok, detail = False, f"verify error: {e}"
                        emit({"kind": "verify", "group": g.name, "phase": ph.name, "tool": c.tool, "ok": vok,
                              "detail": detail, "cmd": c.cmd})
                        log(f"    verify {'OK' if vok else 'FAILED'} {detail}")
                        if c.out not in ph.keep:
                            rm(c.out)
        for leftover in a.out.iterdir():
            rm(leftover)
    log(f"done: {res.name}")


if __name__ == "__main__":
    main()
