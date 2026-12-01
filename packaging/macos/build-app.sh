#!/usr/bin/env bash
# Assemble baler.app from the built baler binary (thin or universal), then sign it.
#
#   packaging/macos/build-app.sh --bin target/universal/baler \
#       --version 0.1.0 [--build 42] [--icns packaging/build/icons/baler.icns] [--out dist]
#
# Layout: baler.app/Contents/{Info.plist, PkgInfo, MacOS/baler,
# MacOS/baler-sfx-<arch>-macos (with --sfx-stubs), Resources/baler.icns}. MacOS/baler is
# both the bundle executable and the command-line tool: started from Finder it has no
# terminal and no arguments, so it opens the GUI; run from a terminal it is the CLI
# (`baler --gui` opens the GUI). Homebrew links it onto PATH (`binary`), and it is covered
# by the app's signature and notarization.
#
# Signing: with APPLE_SIGNING_IDENTITY set (a "Developer ID Application: ..." identity in
# an unlocked keychain), signs with the hardened runtime and a secure timestamp, as
# notarization requires. Without it, signs ad hoc (`-`), which Apple Silicon needs to run
# at all; such a build opens only after the user allows it (right-click > Open, or
# System Settings > Privacy & Security). No entitlements are needed: no JIT, no unsigned
# executable memory, no plug-ins, and no protected resources beyond user-chosen files.
set -euo pipefail

root=$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)
bin="" stubs="" version="" build="" icns="$root/packaging/build/icons/baler.icns" out="$root/dist"
while [ $# -gt 0 ]; do
    case "$1" in
        --bin) bin=$2; shift 2 ;;
        --sfx-stubs) stubs=$2; shift 2 ;;
        --version) version=$2; shift 2 ;;
        --build) build=$2; shift 2 ;;
        --icns) icns=$2; shift 2 ;;
        --out) out=$2; shift 2 ;;
        *) echo "build-app.sh: unknown argument $1" >&2; exit 2 ;;
    esac
done
[ -n "$bin" ] && [ -n "$version" ] || {
    echo "usage: build-app.sh --bin BIN --version V [--sfx-stubs DIR] [--build N] [--icns F] [--out DIR]" >&2; exit 2; }
build=${build:-$version}
plist="$root/packaging/macos/Info.plist"
[ -f "$plist" ] || { echo "build-app.sh: $plist missing; run cargo run -p baler-engine --example packaging" >&2; exit 1; }
[ -f "$icns" ] || { echo "build-app.sh: $icns missing; run packaging/icons/build-icons.py" >&2; exit 1; }

app="$out/Baler.app"
rm -rf "$app"
mkdir -p "$app/Contents/MacOS" "$app/Contents/Resources"
install -m755 "$bin" "$app/Contents/MacOS/baler"
# Self-extractor stubs (baler-sfx-<arch>-macos) next to baler, where `baler c --sfx` looks.
sfx=()
if [ -n "$stubs" ]; then
    for stub in "$stubs"/baler-sfx-*; do
        [ -f "$stub" ] || continue
        install -m755 "$stub" "$app/Contents/MacOS/$(basename "$stub")"
        sfx+=("$app/Contents/MacOS/$(basename "$stub")")
    done
fi
install -m644 "$icns" "$app/Contents/Resources/baler.icns"
sed -e "s/@VERSION@/$version/g" -e "s/@BUILD@/$build/g" "$plist" > "$app/Contents/Info.plist"
printf 'APPL????' > "$app/Contents/PkgInfo"
plutil -lint "$app/Contents/Info.plist"

identity=${APPLE_SIGNING_IDENTITY:-}
if [ -n "$identity" ]; then
    flags=(--force --options runtime --timestamp --sign "$identity")
else
    echo "build-app.sh: APPLE_SIGNING_IDENTITY not set; signing ad hoc"
    flags=(--force --sign -)
fi
# Inside-out: nested executables first, then the bundle (no --deep, which Apple discourages).
for stub in ${sfx[@]+"${sfx[@]}"}; do
    codesign "${flags[@]}" "$stub"
done
codesign "${flags[@]}" "$app/Contents/MacOS/baler"
codesign "${flags[@]}" "$app"
codesign --verify --strict --verbose=2 "$app"
echo "build-app.sh: wrote $app"
