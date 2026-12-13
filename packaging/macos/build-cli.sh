#!/usr/bin/env bash
# Package the baler binary on its own (the command line, and `baler --gui`) as a .tar.gz,
# for people who do not want the app bundle; sign and notarize when credentials are present.
#
#   packaging/macos/build-cli.sh --bin target/universal/baler --version 0.1.0 \
#       [--sfx-stubs target/universal-stubs] [--arch universal] [--out dist]
#
# The files are fresh copies of the build, signed as plain executables. Do not take them
# out of Baler.app: there baler is signed as the bundle's main executable, so its signature
# covers the bundle's Info.plist and resources, and macOS kills it when it is started from
# anywhere else.
#
# Env (all optional), as for build-app.sh and build-dmg.sh:
#   APPLE_SIGNING_IDENTITY        Developer ID Application identity; ad hoc without it
#   APPLE_API_KEY_PATH, APPLE_API_KEY_ID, APPLE_API_ISSUER
#   or APPLE_ID, APPLE_TEAM_ID, APPLE_APP_PASSWORD
set -euo pipefail

bin="" stubs="" version="" arch="universal" out="dist"
while [ $# -gt 0 ]; do
    case "$1" in
        --bin) bin=$2; shift 2 ;;
        --sfx-stubs) stubs=$2; shift 2 ;;
        --version) version=$2; shift 2 ;;
        --arch) arch=$2; shift 2 ;;
        --out) out=$2; shift 2 ;;
        *) echo "build-cli.sh: unknown argument $1" >&2; exit 2 ;;
    esac
done
[ -f "$bin" ] && [ -n "$version" ] || {
    echo "usage: build-cli.sh --bin BIN --version V [--sfx-stubs DIR] [--arch A] [--out DIR]" >&2; exit 2; }

stage=$(mktemp -d)
trap 'rm -rf "$stage"' EXIT
install -m755 "$bin" "$stage/baler"
names=(baler)
if [ -n "$stubs" ]; then
    for stub in "$stubs"/baler-sfx-*; do
        [ -f "$stub" ] || continue
        install -m755 "$stub" "$stage/$(basename "$stub")"
        names+=("$(basename "$stub")")
    done
fi

identity=${APPLE_SIGNING_IDENTITY:-}
if [ -n "$identity" ]; then
    flags=(--force --options runtime --timestamp --sign "$identity")
else
    echo "build-cli.sh: APPLE_SIGNING_IDENTITY not set; signing ad hoc"
    flags=(--force --sign -)
fi
for name in "${names[@]}"; do
    # The same identifier as the app's executable, which takes it from the bundle.
    id=()
    [ "$name" = baler ] && id=(--identifier com.amazynk.Baler)
    codesign "${flags[@]}" ${id[@]+"${id[@]}"} "$stage/$name"
    codesign --verify --strict --verbose=2 "$stage/$name"
done
# The signature must hold where the file is, outside any bundle.
"$stage/baler" --version

mkdir -p "$out"
tarball="$out/baler-$version-macos-$arch-cli.tar.gz"
pack() { tar -C "$stage" -czf "$tarball" "${names[@]}"; }

if [ -z "$identity" ]; then
    pack
    echo "build-cli.sh: wrote $tarball (ad hoc)"
    exit 0
fi
if [ -n "${APPLE_API_KEY_PATH:-}" ]; then
    auth=(--key "$APPLE_API_KEY_PATH" --key-id "$APPLE_API_KEY_ID" --issuer "$APPLE_API_ISSUER")
elif [ -n "${APPLE_ID:-}" ]; then
    auth=(--apple-id "$APPLE_ID" --team-id "$APPLE_TEAM_ID" --password "$APPLE_APP_PASSWORD")
else
    pack
    echo "build-cli.sh: no notarization credentials; $tarball signed but not notarized"
    exit 0
fi
# A plain executable cannot carry a stapled ticket: notarizing records it with Apple, and
# Gatekeeper looks it up when a downloaded copy is first run. notarytool takes a zip.
(cd "$stage" && zip -q "$stage/cli.zip" "${names[@]}")
xcrun notarytool submit "$stage/cli.zip" "${auth[@]}" --wait --timeout 1h
pack
echo "build-cli.sh: wrote $tarball (signed, notarized)"
