#!/usr/bin/env bash
# Build baler-VERSION-ARCH.AppImage from already-built release binaries.
#
#   packaging/appimage/build-appimage.sh --bin-dir target/release --version 0.1.0 \
#       [--arch x86_64|aarch64] [--icons packaging/build/icons] [--out dist]
#
# Needs appimagetool (https://github.com/AppImage/appimagetool, static runtime: users need
# no libfuse2). Downloaded automatically if not on PATH (set APPIMAGETOOL to override).
#
# Nothing is bundled besides baler itself (and the SFX stub): it loads Wayland, X11,
# xkbcommon, fontconfig (built with RUST_FONTCONFIG_DLOPEN=1), Vulkan/EGL and GPU drivers
# via dlopen at runtime and must use the host's copies (bundling GPU/display libraries breaks on other
# distributions). The only hard dependency is glibc, so build on the oldest supported
# distribution (release.yml uses Ubuntu 22.04, glibc 2.35).
set -euo pipefail

root=$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)
bin_dir="" version="" arch=$(uname -m) icons="" out="$root/dist"
while [ $# -gt 0 ]; do
    case "$1" in
        --bin-dir) bin_dir=$2; shift 2 ;;
        --version) version=$2; shift 2 ;;
        --arch) arch=$2; shift 2 ;;
        --icons) icons=$2; shift 2 ;;
        --out) out=$2; shift 2 ;;
        *) echo "build-appimage.sh: unknown argument $1" >&2; exit 2 ;;
    esac
done
[ -n "$bin_dir" ] && [ -n "$version" ] || { echo "usage: build-appimage.sh --bin-dir DIR --version V [--arch A] [--icons DIR] [--out DIR]" >&2; exit 2; }

work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
appdir="$work/baler.AppDir"
icon_args=()
[ -n "$icons" ] && icon_args=(--icons "$icons")
# No context menus: they would point file managers at a path inside the AppImage mount.
"$root/packaging/linux/stage.sh" --bin-dir "$bin_dir" --dest "$appdir" --prefix /usr \
    "${icon_args[@]}" --no-context-menus
install -m755 "$root/packaging/appimage/AppRun" "$appdir/AppRun"
cp "$root/packaging/linux/com.amazynk.Baler.desktop" "$appdir/com.amazynk.Baler.desktop"
cp "$root/packaging/icons/baler.svg" "$appdir/com.amazynk.Baler.svg"
ln -s com.amazynk.Baler.svg "$appdir/.DirIcon"

tool=${APPIMAGETOOL:-$(command -v appimagetool || true)}
if [ -z "$tool" ]; then
    tool="$work/appimagetool"
    curl -fsSL -o "$tool" \
        "https://github.com/AppImage/appimagetool/releases/download/continuous/appimagetool-$(uname -m).AppImage"
    chmod +x "$tool"
fi
mkdir -p "$out"
target="$out/baler-$version-linux-$arch.AppImage"
# CI runners have no FUSE; extract-and-run avoids needing it for appimagetool itself.
APPIMAGE_EXTRACT_AND_RUN=1 ARCH="$arch" "$tool" --no-appstream "$appdir" "$target"
echo "build-appimage.sh: wrote $target"
