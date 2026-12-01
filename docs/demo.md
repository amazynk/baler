# The demo video

`docs/media/demo.mp4` (about 70 s, 1280×800, H.264) and its poster
`docs/media/demo-poster.png` are generated, not recorded:

```sh
scripts/demo-video.sh            # writes docs/media/demo.mp4 and demo-poster.png
scripts/demo-video.sh /tmp/out   # somewhere else
```

It needs `/usr/bin/ffmpeg` (or `FFMPEG=...`) built with libx264 and libfreetype
(`drawtext`), and takes a few minutes. Nothing touches a display, the settings file or the
keychain; everything temporary lives in one folder under `/dev/shm` (`SCRATCH=...` to move
it) that is removed at the end. `CARGO_TARGET_DIR` defaults to `target/shared` and `JOBS`
(cargo `-j`) to 2.

## How it works

1. **Fixtures.** The script builds a fake home folder: `Downloads/website-backup.zip`,
   a zip holding `site-2019.tar.zst` (text files, two images drawn by ffmpeg's `mandelbrot`
   and `gradients` generators) made with the freshly built `baler` CLI; `old-docs.arj` and
   `readme-rar154.rar` copied from the ARJ and RAR test fixtures; and
   `Documents/gui-sources/` (a copy of the GUI's sources) to compress. File times are
   fixed and `TZ=UTC`, so the listings look the same everywhere.
2. **Frames.** The `demo-video` example (`crates/gui/examples/demo-video.rs`, which needs
   the `demo` feature, so the shipped `baler` contains none of it) runs the tour in
   `crates/gui/src/demo.rs`. It is the real UI on the real engine, drawn by Slint's
   software renderer into an offscreen window, driven through the same callbacks the
   widgets invoke (`row-pressed`, `extract`, `rename-accepted`, `theme-picked`, ...) and
   `WindowCtl::files_dropped` for drops. Jobs run inline, as in `--screenshot` mode. The
   platform clock is virtual and moves 1/30 s per frame, so Slint's own animations play at
   real speed whatever the load, and screen changes are cross-faded. The tour stops with an
   error if the UI reports one, so a broken step never ends up in the video. Raw RGB frames
   go through a FIFO to ffmpeg (lossless intermediate in the scratch folder).
3. **Captions.** The tour writes each caption's start and end time; ffmpeg pads the
   1280×720 window with an 80 px band and draws the captions there with `drawtext`
   (Inter SemiBold from `crates/gui/fonts`), fading each in and out. The final encode is
   H.264 High, yuv420p, CRF 23, `+faststart`, well under 8 MB.
4. **Poster.** The frame showing the image preview inside the nested archive, with the
   same band and a title.

## The storyboard

| step | what is shown |
|---|---|
| intro | the start screen (light theme) |
| 1 | the drop zone lights up, `website-backup.zip` is dropped and opens; activating `site-2019.tar.zst` browses into the nested archive |
| 2 | the preview pane: `README.md` as text, then `img/banner.png` and `img/terrace.png` |
| 3 | three items selected with Ctrl and extracted with "Extract here" (status: "Extracted 3 items to site-2019") |
| 4 | `todo.txt` renamed to `done.txt` (typed into the rename dialog), `drafts/` deleted after the confirmation; the tar.zst is rewritten inside the zip |
| 5 | the create screen for `gui-sources/`: the advisor's goal cards and format table, "Smallest" picked, compressed; the new archive opens in a tab |
| 6 | back to the first tab, the theme switched from light to dark (cross-faded) |
| 7 | `old-docs.arj` dropped (a text file previewed inside its `docs/` folder), then `readme-rar154.rar` (RAR 1.5) with its README previewed |
| outro | the start screen with the recent archives, dark |

What is not literal: there is no mouse pointer or drag image (the drop is the drop zone's
hover state, then the same call a real drop makes). Jobs run inline and finish within a
frame, so before extracting and compressing the tour plays the job meter for the real
input size over a few seconds of staged time; the speed figures are left out, since they
would be made up, and the format table is folded before compressing so the meter is in
view. The advisor's predicted times are measured on the machine that renders the video, so
they differ slightly between runs.

To change the tour, edit `tour()` in `crates/gui/src/demo.rs`; check the result by
pulling a few frames, e.g.
`ffmpeg -i docs/media/demo.mp4 -vf fps=1/3,scale=640:-1,tile=3x3 sheet%02d.png`.
