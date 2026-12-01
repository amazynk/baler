#!/usr/bin/env python3
"""Turn scripts/bench results into markdown tables.

Usage: python3 scripts/bench/report.py RESULTS.jsonl [MORE.jsonl ...] > tables.md

Several result files can be merged (e.g. a rerun of groups that were skipped); for a group
present in more than one file the last complete run wins. The machine-<stamp>.json next to the
first file supplies dataset sizes.
"""

import json
import statistics
import sys
from collections import OrderedDict
from pathlib import Path


def load(paths):
    groups = OrderedDict()  # name -> {"meta": rec, "runs": [], "verify": {}}
    for p in paths:
        cur = {}
        for line in open(p):
            r = json.loads(line)
            if r["kind"] == "group":
                g = {"meta": r, "runs": [], "verify": {}}
                cur[r["group"]] = g
                if not r["skipped"] or r["group"] not in groups:
                    groups[r["group"]] = g
            elif r["kind"] == "run":
                cur[r["group"]]["runs"].append(r)
            elif r["kind"] == "verify":
                cur[r["group"]]["verify"][(r["phase"], r["tool"])] = r
    return groups


def mb(n):
    return f"{n / 1e6:,.0f}" if n >= 1e7 else f"{n / 1e6:,.1f}"


def fmt_t(s):
    return f"{s:.2f}" if s < 100 else f"{s:.0f}"


def main():
    paths = [Path(p) for p in sys.argv[1:]]
    if not paths:
        sys.exit(__doc__)
    machine = json.loads((paths[0].parent / paths[0].name.replace("results-", "machine-").replace(".jsonl", ".json")).read_text())
    sizes = {k: v["bytes"] for k, v in machine["datasets"].items()}
    groups = load(paths)
    out = []
    summary = []
    skipped = []
    for name, g in groups.items():
        meta = g["meta"]
        if meta["skipped"]:
            skipped.append(f"- `{name}`: skipped, load {meta['gate_load1']:.2f} after waiting {meta['waited_s']} s")
            continue
        kind, ds, fmt = name.split("/")
        in_bytes = sizes[meta["dataset"]]
        out.append(f"#### {name}\n")
        out.append(f"Input: `{meta['dataset']}`, {mb(in_bytes)} MB. Load before the group: {meta['gate_load1']:.2f}.\n")
        phases = OrderedDict()
        for r in g["runs"]:
            if not r["warmup"]:
                phases.setdefault(r["phase"], OrderedDict()).setdefault(r["tool"], []).append(r)
        for ph, tools in phases.items():
            size_col = "output MB (ratio)" if ph in ("compress", "create") else "output MB"
            out.append(f"**{ph}**\n")
            out.append(f"| tool | median s | min s | MB/s | ÷ baler | CPU s | peak RSS MB | {size_col} | load 1m | other cores | ok |")
            out.append("|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|:-:|")
            meds = {t: statistics.median(x["wall"] for x in rs) for t, rs in tools.items()}
            base = meds.get("baler")
            for t, rs in tools.items():
                walls = [x["wall"] for x in rs]
                med = meds[t]
                cpu = statistics.median(x["user"] + x["sys"] for x in rs)
                rss = max(x["maxrss_kb"] for x in rs) / 1024
                ob = rs[-1]["out_bytes"]
                if ph in ("compress", "create") and ob:
                    size = f"{mb(ob)} ({in_bytes / ob:.2f})"
                elif ob is not None:
                    size = mb(ob)
                else:
                    size = "-"
                loads = [x["load1"] for x in rs]
                other = statistics.median(x["other_cores"] for x in rs)
                v = g["verify"].get((ph, t))
                ok = "✓" if v and v["ok"] else "✗"
                rel = "1.00" if t == "baler" or base is None else f"{med / base:.2f}×"
                if t == "baler":
                    rel = "—"
                rate = "" if ph == "list" else f"{in_bytes / med / 1e6:,.0f}"
                note = rs[0].get("note", "")
                label = f"`{t}`" + (f" <sub>{note}</sub>" if note and ph not in ("compress", "create") else "")
                out.append(
                    f"| {label} | {fmt_t(med)} | {fmt_t(min(walls))} | {rate} | {rel} | {fmt_t(cpu)} | {rss:,.0f} | {size} | "
                    f"{min(loads):.1f}–{max(loads):.1f} | {other:.1f} | {ok} |"
                )
            out.append("")
            if base is not None:
                others = {t: m for t, m in meds.items() if not t.startswith("baler")}
                if others:
                    bt, bm = min(others.items(), key=lambda kv: kv[1])
                    summary.append((name, ph, base, bt, bm))
        out.append("")
    print("### Summary: baler vs the fastest other tool\n")
    print("`speed-up` is the other tool's median time divided by baler's: above 1 baler is faster.\n")
    print("| group | phase | baler s | fastest other | its s | speed-up |")
    print("|---|---|---:|---|---:|---:|")
    for name, ph, b, t, m in summary:
        sp = m / b
        mark = f"**{sp:.2f}×**" if sp >= 1 else f"{sp:.2f}×"
        print(f"| {name} | {ph} | {fmt_t(b)} | `{t}` | {fmt_t(m)} | {mark} |")
    print()
    if skipped:
        print("Skipped because of load:\n")
        print("\n".join(skipped))
        print()
    print("### Detailed results\n")
    print("\n".join(out))


if __name__ == "__main__":
    main()
