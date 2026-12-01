#!/usr/bin/env bash
# Regenerates docs/media/demo.mp4 and docs/media/demo-poster.png: a scripted tour of
# the baler GUI, rendered offscreen (software renderer, virtual clock, no display) by the
# `demo-video` example and encoded with ffmpeg. See docs/demo.md.
#
#   scripts/demo-video.sh [OUT_DIR]          (default: docs/media)
#
# Environment: FFMPEG (default /usr/bin/ffmpeg), CARGO_TARGET_DIR (default target/shared),
# JOBS (cargo -j, default 2), SCRATCH (parent of the work dir, default /dev/shm).
set -euo pipefail

ROOT=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
OUT=${1:-$ROOT/docs/media}
FFMPEG=${FFMPEG:-/usr/bin/ffmpeg}
JOBS=${JOBS:-2}
export CARGO_TARGET_DIR=${CARGO_TARGET_DIR:-$ROOT/target/shared}
SCRATCH=${SCRATCH:-/dev/shm}
# Dates in the archives and the UI do not depend on where this runs.
export TZ=UTC
[ -d "$SCRATCH" ] || SCRATCH=${TMPDIR:-/tmp}

# Video geometry: the window, plus a caption band below it.
WIN_W=1280 WIN_H=720 BAND=80 FPS=30

command -v "$FFMPEG" >/dev/null || { echo "demo-video: no ffmpeg at $FFMPEG" >&2; exit 1; }

W=$(mktemp -d "$SCRATCH/baler-demo.XXXXXX")
cleanup() {
    [ -n "${FFPID:-}" ] && kill "$FFPID" 2>/dev/null || true
    rm -rf "$W"
}
trap cleanup EXIT

echo "== building (target dir $CARGO_TARGET_DIR)"
cd "$ROOT"
cargo build -q -j "$JOBS" -p baler-cli --bin baler
cargo build -q -j "$JOBS" -p baler-gui --example demo-video --features demo
BALER=$CARGO_TARGET_DIR/debug/baler
DEMO=$CARGO_TARGET_DIR/debug/examples/demo-video

echo "== fixtures in $W"
HOME_DIR=$W/home
mkdir -p "$HOME_DIR/Downloads" "$HOME_DIR/Documents" "$W/site/css" "$W/site/img" \
    "$W/site/drafts" "$W/bundle"
(
    cd "$W/site"
    cat >README.md <<'EOF'
# Lighthouse Café — website

Static site for the café, rebuilt every spring.

## Layout

- `index.html` – the landing page
- `css/style.css` – one stylesheet, no build step
- `img/` – photos and the banner
- `drafts/` – posts that never went live

## Publishing

    rsync -av site/ web:/srv/lighthouse/

Opening hours live in `index.html`; update them in March.
EOF
    cat >index.html <<'EOF'
<!doctype html>
<html lang="en">
<head><meta charset="utf-8"><title>Lighthouse Café</title>
<link rel="stylesheet" href="css/style.css"></head>
<body>
  <img src="img/banner.png" alt="">
  <h1>Lighthouse Café</h1>
  <p>Open daily 8–18, Sundays 9–16.</p>
</body>
</html>
EOF
    cat >css/style.css <<'EOF'
body { font: 16px/1.5 system-ui, sans-serif; margin: 0 auto; max-width: 42rem; }
h1 { color: #3651d4; }
img { width: 100%; border-radius: 12px; }
EOF
    printf 'Menu for spring\n\n- espresso  2.40\n- flat white  3.60\n- cardamom bun  3.20\n' >menu.txt
    printf 'TODO\n\n- new photos of the terrace\n- update opening hours\n- ask Sam about the logo\n' >todo.txt
    printf '# Winter hours (draft)\n\nWe close at 16:00 from November.\n' >drafts/winter-hours.md
    printf '# Old menu\n\nNot used since 2018.\n' >drafts/old-menu.md
    # Images drawn by ffmpeg's generators (deterministic).
    "$FFMPEG" -nostdin -hide_banner -loglevel error -f lavfi \
        -i "mandelbrot=size=960x540:end_pts=1:start_scale=2.4:inner=mincol" \
        -frames:v 1 -y img/banner.png
    "$FFMPEG" -nostdin -hide_banner -loglevel error -f lavfi \
        -i "gradients=size=640x400:seed=7:n=4" -frames:v 1 -y img/terrace.png
    find . -exec touch -h -d '2019-06-14 10:30:00' {} +
    "$BALER" c "$W/bundle/site-2019.tar.zst" README.md index.html menu.txt todo.txt css img drafts >/dev/null
)
(
    cd "$W/bundle"
    printf 'Backup of the café website and the 2019 photos.\nRestore with any archiver.\n' >READ-ME-FIRST.txt
    cp "$W/site/img/terrace.png" terrace-2019.png
    touch -d '2019-06-15 09:00:00' ./*
    "$BALER" c "$HOME_DIR/Downloads/website-backup.zip" site-2019.tar.zst READ-ME-FIRST.txt \
        terrace-2019.png >/dev/null
)
# Legacy archives from the format crates' test fixtures.
cp "$ROOT/crates/formats/arj/tests/fixtures/dir.arj" "$HOME_DIR/Downloads/old-docs.arj"
cp "$ROOT/crates/formats/rar/tests/data/rar15/readme_154_normal.rar" \
    "$HOME_DIR/Downloads/readme-rar154.rar"
# Something to compress: the GUI's own sources.
mkdir -p "$HOME_DIR/Documents/gui-sources"
cp -r "$ROOT/crates/gui/src" "$ROOT/crates/gui/ui" "$ROOT/crates/gui/translations" \
    "$HOME_DIR/Documents/gui-sources/"
find "$HOME_DIR" -exec touch -h -d '2019-06-15 09:00:00' {} +

echo "== rendering frames"
mkfifo "$W/frames.rgb"
"$FFMPEG" -nostdin -hide_banner -loglevel error -f rawvideo -pix_fmt rgb24 \
    -s "${WIN_W}x${WIN_H}" -r "$FPS" -i "$W/frames.rgb" \
    -c:v libx264rgb -preset veryfast -qp 0 -y "$W/raw.mkv" &
FFPID=$!
# Offscreen: no display, no session bus, English, settings never saved.
env -u DISPLAY -u WAYLAND_DISPLAY -u DBUS_SESSION_BUS_ADDRESS -u XDG_CONFIG_HOME \
    -u XDG_DATA_HOME -u XDG_CACHE_HOME -u XDG_RUNTIME_DIR \
    HOME="$HOME_DIR" LANG=C.UTF-8 LC_ALL=C.UTF-8 \
    "$DEMO" "$HOME_DIR" "$W/frames.rgb" "$W/captions.txt" "$W/poster-window.png" \
    --size "${WIN_W}x${WIN_H}" --fps "$FPS"
wait "$FFPID"
FFPID=

echo "== encoding"
cp "$ROOT/crates/gui/fonts/Inter-SemiBold.ttf" "$W/caption.ttf"
VIDEO_H=$((WIN_H + BAND))
# The window on top, a dark band with the caption below (each caption fades in and out).
band="pad=${WIN_W}:${VIDEO_H}:0:0:color=0x15171A,drawbox=x=0:y=${WIN_H}:w=${WIN_W}:h=3:color=0x3651D4:t=fill"
caption() { # text-file start end -> one drawtext filter
    local fade="if(lt(t,$2+0.3),(t-$2)/0.3,if(gt(t,$3-0.3),($3-t)/0.3,1))"
    printf ",drawtext=fontfile=%s:textfile=%s:expansion=none:fontsize=27:fontcolor=0xE8EAED:x=(w-text_w)/2:y=%d+(%d-text_h)/2:enable='between(t,%s,%s)':alpha='%s'" \
        "$W/caption.ttf" "$1" "$WIN_H" "$BAND" "$2" "$3" "$fade"
}
filter=$band
n=0
while IFS=$'\t' read -r start end text; do
    n=$((n + 1))
    printf '%s' "$text" >"$W/caption-$n.txt"
    filter+=$(caption "$W/caption-$n.txt" "$start" "$end")
done <"$W/captions.txt"
printf '%s,format=yuv420p' "$filter" >"$W/filter.txt"

mkdir -p "$OUT"
"$FFMPEG" -nostdin -hide_banner -loglevel error -i "$W/raw.mkv" -/vf "$W/filter.txt" \
    -c:v libx264 -preset slow -tune animation -crf 23 -profile:v high -pix_fmt yuv420p \
    -movflags +faststart -an -y "$OUT/demo.mp4"

# The poster: the hero frame (nested archive, image preview) with the title in the band.
printf '%s' "baler: browse, preview, extract, edit and create archives in 60+ formats" \
    >"$W/poster.txt"
"$FFMPEG" -nostdin -hide_banner -loglevel error -i "$W/poster-window.png" \
    -vf "$band$(caption "$W/poster.txt" 0 1e9 | sed "s/:alpha='[^']*'//")" \
    -frames:v 1 -y "$OUT/demo-poster.png"

"$FFMPEG" -nostdin -hide_banner -i "$OUT/demo.mp4" -f null - 2>&1 | grep -E "Duration|Video: h264" || true
ls -l "$OUT/demo.mp4" "$OUT/demo-poster.png"
