#!/usr/bin/env bash
# Install (or uninstall) the baler release tarball, including desktop integration:
# launcher, MIME types, icons and file-manager context menus.
#
#   ./install.sh                      # per user, into ~/.local
#   sudo ./install.sh --prefix /usr/local
#   ./install.sh --uninstall [--prefix DIR]
#
# Run from the unpacked tarball (the directory holding bin/ and share/).
set -euo pipefail

here=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
prefix="$HOME/.local"
uninstall=0
while [ $# -gt 0 ]; do
    case "$1" in
        --prefix) prefix=$2; shift 2 ;;
        --uninstall) uninstall=1; shift ;;
        -h|--help) sed -n '2,9p' "$0"; exit 0 ;;
        *) echo "install.sh: unknown argument $1" >&2; exit 2 ;;
    esac
done
manifest="$prefix/share/baler/install-manifest.txt"

refresh() {
    command -v update-mime-database >/dev/null && update-mime-database "$prefix/share/mime" || true
    command -v update-desktop-database >/dev/null && update-desktop-database "$prefix/share/applications" || true
    command -v gtk-update-icon-cache >/dev/null && gtk-update-icon-cache -qtf "$prefix/share/icons/hicolor" || true
}

if [ "$uninstall" = 1 ]; then
    [ -f "$manifest" ] || { echo "install.sh: no manifest at $manifest" >&2; exit 1; }
    while IFS= read -r f; do rm -f -- "$prefix/$f"; done < "$manifest"
    rm -f -- "$manifest"
    refresh
    echo "baler uninstalled from $prefix"
    exit 0
fi

mkdir -p "$prefix/share/baler"
: > "$manifest"
(cd "$here" && find bin share -type f -o -type l) | while IFS= read -r f; do
    mode=644
    case "$f" in bin/*|*/nautilus-scripts/*) mode=755 ;; esac
    # KF6 only loads per-user service menus that are executable.
    case "$f" in share/kio/servicemenus/*) [ "$prefix" = "$HOME/.local" ] && mode=755 ;; esac
    install -Dm"$mode" "$here/$f" "$prefix/$f"
    echo "$f" >> "$manifest"
done
refresh
echo "baler installed into $prefix"
case ":$PATH:" in *":$prefix/bin:"*) ;; *) echo "note: add $prefix/bin to PATH" ;; esac
echo "GNOME Files: install nautilus-python for the context menu, or copy"
echo "  $prefix/share/doc/baler/nautilus-scripts/* to ~/.local/share/nautilus/scripts/"
echo "Thunar: merge $prefix/share/doc/baler/thunar-uca.xml into ~/.config/Thunar/uca.xml"
