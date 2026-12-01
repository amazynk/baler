#!/usr/bin/env python3
"""Fail if any dependency could compile C/C++ (or link a C library at build time) for a
shipped target, except the documented allowlist below.

    python3 scripts/check-no-c.py [--locked] [--verbose]

Uses only `cargo tree` (no build). For every release target it lists the crates that
depend on a native-build tool crate (`cc`, `cmake`, `bindgen`, `cxx-build`, `pkg-config`,
...) and requires each (tool, crate) pair to be allowlisted with a reason, then verifies
the feature conditions that make the allowlisted build scripts harmless. See
docs/packaging.md ("No C/C++") for the rationale of every entry.
"""

import subprocess
import sys

# Targets we ship (release.yml). `--target all` additionally shows iOS (skia-bindings via
# Slint's iOS-only Skia renderer), Android (android-activity) and Haiku
# (iana-time-zone-haiku); none of those is a baler target.
TARGETS = [
    "x86_64-unknown-linux-gnu",
    "aarch64-unknown-linux-gnu",
    "x86_64-pc-windows-msvc",
    "aarch64-pc-windows-msvc",
    "x86_64-apple-darwin",
    "aarch64-apple-darwin",
]

# Crates whose presence as a dependency means "this build script may compile or link C".
TOOLS = [
    "cc", "cmake", "bindgen", "cxx", "cxx-build", "pkg-config", "vcpkg", "clang-sys",
    "autotools", "nasm-rs", "cc-version", "metadeps", "system-deps",
]

# (tool, dependent crate) -> why it is harmless. Keep in sync with docs/packaging.md.
ALLOW = {
    ("cc", "wayland-backend"):
        "cc compiles log_shim.c only with feature `log`; checked below that it is off",
    ("pkg-config", "wayland-sys"):
        "with feature `dlopen` (checked) the build script returns before probing",
    ("pkg-config", "tiny-xlib"):
        "with feature `dlopen` (checked) it only asks pkg-config for libdir hints",
    ("pkg-config", "x11-dl"):
        "only asks pkg-config for libdir hints for dlopen; never links or compiles",
    ("cc", "blake3"):
        "with feature `pure` (checked below) the build script compiles no C or assembly and "
        "uses the Rust SIMD code; on x86 it still asks the C compiler, if any, whether it "
        "takes -mavx512f (an empty probe; nothing is linked, and no compiler is fine)",
    ("pkg-config", "fuser"):
        "Linux only (baler-mount); without its `libfuse*` features (checked below) the build "
        "script picks the pure-Rust mount and never runs pkg-config",
    ("pkg-config", "yeslogic-fontconfig-sys"):
        "feature `dlopen` (checked below; the GUI, crates/gui, enables fontique's "
        "`fontconfig-dlopen`): the build script returns before probing and fontconfig is "
        "dlopened at run time",
}

# (target prefix, crate, required features, forbidden features)
FEATURES = [
    *[(linux, crate, need, forbid)
      for linux in ("x86_64-unknown-linux", "aarch64-unknown-linux")
      for crate, need, forbid in [
          ("wayland-backend", [], ["log"]),
          ("wayland-sys", ["dlopen"], []),
          ("fuser", [], ["libfuse", "libfuse2", "libfuse3"]),
          ("tiny-xlib", ["dlopen"], []),
          # The GUI (crates/gui) enables fontique's `fontconfig-dlopen`: nothing links
          # libfontconfig.
          ("yeslogic-fontconfig-sys", ["dlopen"], []),
      ]],
    # Every target: blake3 (the GUI's checksums, crates/gui) must be the pure-Rust build.
    ("", "blake3", ["pure"], ["neon", "prefer_intrinsics"]),
]


def cargo_tree(args, locked):
    cmd = ["cargo", "tree", "--workspace", "--prefix", "none"] + (["--locked"] if locked else []) + args
    res = subprocess.run(cmd, capture_output=True, text=True)
    if res.returncode != 0:
        print(f"check-no-c: `{' '.join(cmd)}` failed:\n{res.stderr.strip()}", file=sys.stderr)
        sys.exit(2)
    return res.returncode, res.stdout, res.stderr


def names(output):
    out = []
    for line in output.splitlines():
        line = line.strip()
        if not line or line.startswith("["):
            continue
        out.append(line.split()[0])
    return out


def main():
    locked = "--locked" in sys.argv
    verbose = "--verbose" in sys.argv
    errors = []
    code, out, err = cargo_tree(["--target", "all", "-e", "normal,build", "--format", "{p}"], locked)
    present = set(names(out))
    tools = [t for t in TOOLS if t in present]
    seen = set()
    for target in TARGETS:
        for tool in tools:
            code, out, err = cargo_tree(
                ["--target", target, "-e", "normal,build", "-i", tool, "--depth", "1"], locked)
            for dep in names(out)[1:]:
                seen.add((tool, dep))
                if (tool, dep) not in ALLOW:
                    errors.append(f"{target}: `{dep}` depends on `{tool}` and is not allowlisted")
                elif verbose:
                    print(f"ok  {target}: {dep} -> {tool}: {ALLOW[(tool, dep)]}")
    for target in TARGETS:
        for prefix, crate, need, forbid in FEATURES:
            if not target.startswith(prefix) or crate not in present:
                continue
            code, out, err = cargo_tree(
                ["--target", target, "-e", "normal,build,features", "-i", crate, "--depth", "1"],
                locked)
            feats = {l.split('feature "')[1].rstrip('"') for l in out.splitlines() if 'feature "' in l}
            for f in need:
                if f not in feats:
                    errors.append(f"{target}: {crate} lacks feature `{f}` (would link/compile C)")
            for f in forbid:
                if f in feats:
                    errors.append(f"{target}: {crate} has feature `{f}` (compiles C)")
    for stale in sorted(set(ALLOW) - seen):
        print(f"note: allowlist entry {stale} no longer needed; remove it")
    if errors:
        print("check-no-c: FAILED", file=sys.stderr)
        for e in errors:
            print("  " + e, file=sys.stderr)
        return 1
    print(f"check-no-c: ok ({len(seen)} allowlisted build-script dependencies, "
          f"{len(TARGETS)} targets)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
