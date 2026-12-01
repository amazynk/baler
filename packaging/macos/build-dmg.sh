#!/usr/bin/env bash
# Package baler.app (from build-app.sh) as a compressed .dmg with an /Applications link and
# the Quick Actions, using only hdiutil; then sign, notarize and staple when credentials
# are present.
#
#   packaging/macos/build-dmg.sh --app dist/baler.app --version 0.1.0 [--arch universal] [--out dist]
#
# Env (all optional; each step is skipped without its secrets):
#   APPLE_SIGNING_IDENTITY        Developer ID Application identity: signs the .dmg
#   Notarization, either an App Store Connect API key (preferred in CI):
#   APPLE_API_KEY_PATH            path to AuthKey_XXXX.p8
#   APPLE_API_KEY_ID, APPLE_API_ISSUER
#   or an Apple ID with an app-specific password:
#   APPLE_ID, APPLE_TEAM_ID, APPLE_APP_PASSWORD
set -euo pipefail

root=$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)
app="" version="" arch="universal" out="$root/dist"
while [ $# -gt 0 ]; do
    case "$1" in
        --app) app=$2; shift 2 ;;
        --version) version=$2; shift 2 ;;
        --arch) arch=$2; shift 2 ;;
        --out) out=$2; shift 2 ;;
        *) echo "build-dmg.sh: unknown argument $1" >&2; exit 2 ;;
    esac
done
[ -d "$app" ] && [ -n "$version" ] || { echo "usage: build-dmg.sh --app baler.app --version V [--arch A] [--out DIR]" >&2; exit 2; }

stage=$(mktemp -d)
trap 'rm -rf "$stage"' EXIT
ditto "$app" "$stage/Baler.app"
ln -s /Applications "$stage/Applications"
"$root/packaging/macos/quick-actions/make-quick-actions.sh" --out "$stage/Quick Actions"
cp "$root/packaging/macos/quick-actions/README.txt" "$stage/Quick Actions/README.txt"

mkdir -p "$out"
dmg="$out/baler-$version-macos-$arch.dmg"
rm -f "$dmg"
hdiutil create -volname "Baler $version" -srcfolder "$stage" -fs HFS+ -format UDZO \
    -imagekey zlib-level=9 -ov "$dmg"

if [ -n "${APPLE_SIGNING_IDENTITY:-}" ]; then
    codesign --force --timestamp --sign "$APPLE_SIGNING_IDENTITY" "$dmg"
else
    echo "build-dmg.sh: APPLE_SIGNING_IDENTITY not set; dmg left unsigned, not notarized"
    echo "build-dmg.sh: wrote $dmg"
    exit 0
fi

if [ -n "${APPLE_API_KEY_PATH:-}" ]; then
    auth=(--key "$APPLE_API_KEY_PATH" --key-id "$APPLE_API_KEY_ID" --issuer "$APPLE_API_ISSUER")
elif [ -n "${APPLE_ID:-}" ]; then
    auth=(--apple-id "$APPLE_ID" --team-id "$APPLE_TEAM_ID" --password "$APPLE_APP_PASSWORD")
else
    echo "build-dmg.sh: no notarization credentials; dmg signed but not notarized"
    echo "build-dmg.sh: wrote $dmg"
    exit 0
fi
# Notarizing the dmg covers the app inside it; stapling lets Gatekeeper check offline.
xcrun notarytool submit "$dmg" "${auth[@]}" --wait --timeout 1h
xcrun stapler staple "$dmg"
xcrun stapler validate "$dmg"
spctl --assess --type open --context context:primary-signature --verbose=2 "$dmg" || true
echo "build-dmg.sh: wrote $dmg (signed, notarized, stapled)"
