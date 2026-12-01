#!/usr/bin/env bash
# Stage baler's Linux files into an FHS tree: DEST/PREFIX/{bin,share/...}.
# Used by the release tarball, the AppImage (PREFIX=/usr) and the Flatpak (PREFIX=/app).
# .deb/.rpm list the same files in crates/cli/Cargo.toml ([package.metadata.deb] and
# [package.metadata.generate-rpm]); keep them in sync.
#
#   packaging/linux/stage.sh --bin-dir target/release --dest out [--prefix /usr]
#                            [--icons packaging/build/icons] [--no-context-menus]
set -euo pipefail

root=$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)
bin_dir="" dest="" prefix="/usr" icons="" menus=1
while [ $# -gt 0 ]; do
    case "$1" in
        --bin-dir) bin_dir=$2; shift 2 ;;
        --dest) dest=$2; shift 2 ;;
        --prefix) prefix=$2; shift 2 ;;
        --icons) icons=$2; shift 2 ;;
        --no-context-menus) menus=0; shift ;;
        *) echo "stage.sh: unknown argument $1" >&2; exit 2 ;;
    esac
done
[ -n "$bin_dir" ] && [ -n "$dest" ] || { echo "usage: stage.sh --bin-dir DIR --dest DIR [--prefix P] [--icons DIR] [--no-context-menus]" >&2; exit 2; }

out="$dest$prefix"
share="$out/share"
lx="$root/packaging/linux"
cm="$lx/context-menus"

# One binary: the command-line tool and the GUI (`baler --gui`).
install -Dm755 "$bin_dir/baler" "$out/bin/baler"
# The self-extractor stub(s), when built (`baler c --sfx` finds them next to baler).
for stub in "$bin_dir"/baler-sfx "$bin_dir"/baler-sfx-*; do
    [ -f "$stub" ] && install -Dm755 "$stub" "$out/bin/$(basename "$stub")"
done
install -Dm644 "$lx/com.amazynk.Baler.desktop" "$share/applications/com.amazynk.Baler.desktop"
install -Dm644 "$lx/com.amazynk.Baler.metainfo.xml" "$share/metainfo/com.amazynk.Baler.metainfo.xml"
install -Dm644 "$lx/com.amazynk.Baler.mime.xml" "$share/mime/packages/com.amazynk.Baler.xml"
install -Dm644 "$root/packaging/icons/baler.svg" "$share/icons/hicolor/scalable/apps/com.amazynk.Baler.svg"
if [ -n "$icons" ]; then
    for png in "$icons"/hicolor/*/apps/com.amazynk.Baler.png; do
        size=$(basename "$(dirname "$(dirname "$png")")")
        install -Dm644 "$png" "$share/icons/hicolor/$size/apps/com.amazynk.Baler.png"
    done
fi
install -Dm644 "$root/LICENSE" "$share/licenses/baler/LICENSE"
install -Dm644 "$root/THIRD-PARTY-NOTICES.md" "$share/doc/baler/THIRD-PARTY-NOTICES.md"

if [ "$menus" = 1 ]; then
    for f in "$cm"/dolphin/*.desktop; do
        install -Dm644 "$f" "$share/kio/servicemenus/$(basename "$f")"
    done
    install -Dm644 "$cm/nautilus/baler-nautilus.py" "$share/nautilus-python/extensions/baler-nautilus.py"
    for f in "$cm"/nautilus/scripts/*; do
        install -Dm755 "$f" "$share/doc/baler/nautilus-scripts/$(basename "$f")"
    done
    install -Dm644 "$cm/thunar/uca.xml" "$share/doc/baler/thunar-uca.xml"
fi
echo "stage.sh: staged into $out"
