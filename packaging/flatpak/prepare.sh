#!/usr/bin/env bash
# Prepare an offline Flatpak build: pins the Rust toolchain tarball from
# rust-toolchain.toml and vendors all crates with flatpak-cargo-generator.
# Writes packaging/build/flatpak/{com.amazynk.Baler.yml,cargo-sources.json}.
#
# Needs: curl, python3 with aiohttp + tomlkit (for flatpak-cargo-generator), and either
# FLATPAK_CARGO_GENERATOR=/path/to/flatpak-cargo-generator.py or network access to fetch it.
set -euo pipefail

root=$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)
out="$root/packaging/build/flatpak"
mkdir -p "$out"

channel=$(sed -n 's/^channel *= *"\(.*\)".*/\1/p' "$root/rust-toolchain.toml")
case "$channel" in
    nightly-????-??-??) date=${channel#nightly-} ;;
    *) echo "prepare.sh: expected a dated nightly channel, got '$channel'" >&2; exit 1 ;;
esac
arch=${FLATPAK_ARCH:-$(uname -m)}
url="https://static.rust-lang.org/dist/$date/rust-nightly-$arch-unknown-linux-gnu.tar.xz"
sha=$(curl -fsSL "$url.sha256" | cut -d' ' -f1)
[ ${#sha} -eq 64 ] || { echo "prepare.sh: no checksum for $url" >&2; exit 1; }

sed -e "s|@SOURCE_DIR@|$root|" -e "s|@RUST_DATE@|$date|" -e "s|@RUST_ARCH@|$arch|g" \
    -e "s|@RUST_SHA256@|$sha|" "$root/packaging/flatpak/com.amazynk.Baler.yml" \
    > "$out/com.amazynk.Baler.yml"

gen=${FLATPAK_CARGO_GENERATOR:-}
if [ -z "$gen" ]; then
    gen="$out/flatpak-cargo-generator.py"
    curl -fsSL -o "$gen" \
        https://raw.githubusercontent.com/flatpak/flatpak-builder-tools/master/cargo/flatpak-cargo-generator.py
fi
python3 "$gen" "$root/Cargo.lock" -o "$out/cargo-sources.json"
echo "prepare.sh: wrote $out/com.amazynk.Baler.yml and cargo-sources.json"
echo "next: flatpak-builder --user --install --force-clean build-flatpak $out/com.amazynk.Baler.yml"
