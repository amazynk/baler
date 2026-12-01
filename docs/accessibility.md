# Accessibility in the baler GUI

This page records what was checked in the desktop app and the gaps that remain. The UI is
Slint 1.18 with its AccessKit integration (`accessibility` feature): screen readers see
what the `.slint` files declare with `accessible-role` and `accessible-label`.

## What was checked

### Roles and labels
- Every clickable element has a role and a label: `Button`, `IconButton`, `LinkButton`,
  `NavPair`, `Segmented`, `Switch`, `Checkbox` and `Focus` in `ui/widgets.slint`, plus the
  crumbs, recent items, tree rows, sort headers, the search scope ("Search in"), the
  name-encoding link and the accent swatches. A `Segmented` choice (theme, list density,
  settings page, search scope) is a named group of checkable buttons. Icon-only buttons
  are labelled with what they do ("Show the preview (F3)", "Close tab"), and the same
  label is their tooltip; Add keeps its label when a narrow window leaves only its icon.
- The file list is exposed as a `table` whose rows are `list-item`s, with index,
  selectable and selected state, and a description (type, size, date) next to the name.
- Dialogs are `groupbox`es labelled with their title. The inspector and preview are
  `complementary` regions, and the status bar is `content-info`. Progress bars are
  `progress-indicator`s with a percentage value; a job's meter (`JobMeter` in
  `ui/meter.slint`) reads out its percentage and time left ("64%, 2 s left"), or the
  amount done while the total is unknown.
- Labels and descriptions go through `@tr`, so they are translated along with the text.

### Keyboard
- Tab and Shift+Tab move through every button, toggle, checkbox, crumb, recent item, tree
  row, sort header and list, in reading order: sidebar, the bar (back and forward, path,
  search, preview, Add, Extract), list, details, status bar. Enter or Space activates the focused element (the `Focus`
  component). Clicking an element does not focus it, so the focus ring shows only for
  keyboard users.
- Focus rings are 2 px of the accent colour. They are at least 3:1 against every surface,
  in both themes and both accents (`tests/contrast.rs`).
- All actions are reachable without a mouse:
  - Ctrl+O opens an archive and Ctrl+N starts a new one. Ctrl+, opens Settings. Ctrl+W
    closes the open archive (returning to the start screen) or closes the window from the
    start screen.
  - Ctrl+F, Ctrl+K or `/` jumps to search. Typing in the list filters it, and `>` lists
    commands.
  - F3 toggles the preview. Ctrl+Shift+H opens checksums. Ctrl+C copies, F2 renames and
    Delete deletes.
  - Backspace or Alt+Up goes up a level. Left and Right arrows navigate back/up and into
    folders (or forward in history); Alt+Left and Alt+Right always step back and forward.
  - The Menu key or Shift+F10 opens the context menu, which offers Extract here, Extract
    to, Checksums, Edit comment and Test. So does a right-click on a row.
  - On a Mac the same commands are in the menu bar (File, Archive, View, Window), and the
    shortcuts use Command where the list above says Ctrl.
  - In the tree, Right and Left expand and collapse.
  - Escape closes dialogs.

### Contrast (WCAG 2.1 AA)
- `crates/gui/tests/contrast.rs` reads the colour tokens from `ui/theme.slint`. It checks
  every text token against every surface in the light and dark themes at 4.5:1, checks the
  status colours on their tinted badges, and checks the accent pairs (button text, selected
  rows) and the focus ring.
- This audit fixed one failure. `faint` (2.4:1 light, 3.0:1 dark) was used for placeholder
  and hint text. Text now uses a new `hint` token (at least 4.6:1). `faint` is kept for
  non-text marks such as separators, disabled icons and scrollbars, and was raised to at
  least 3:1.

### Motion
- All transitions use `Theme.anim`, which is 0 when "Animations" is off in Settings, or
  when the system asks for reduced motion.
- The system setting is read off the UI thread after the first frame, so it never delays
  start-up:
  - **Linux:** GNOME's `org.gnome.desktop.interface enable-animations` (and the GTK
    desktops that honour it), through `gsettings`.
  - **Windows:** the registry, through the `winreg` crate (a safe API over `windows-sys`,
    no build script, no C): `HKCU\Control Panel\Desktop\WindowMetrics\MinAnimate` is
    `0` when *Settings › Accessibility › Visual effects › Animation effects* is off, and
    bit 1 of byte 4 of `HKCU\Control Panel\Desktop\UserPreferencesMask` is clear when
    *Animate controls and elements inside windows* is off (also "Adjust for best
    performance"). Either one turns animations off.
  - **macOS:** `defaults read com.apple.universalaccess reduceMotion` (*System Settings ›
    Accessibility › Display › Reduce motion*), as a subprocess.
- `BALER_REDUCE_MOTION=1` forces it on on any platform (`0` forces it off). No animation is
  longer than 120 ms, and the only loop is the sweep of a progress bar whose total is not
  known yet; with reduced motion it stands still in the middle of the track. The
  context-menu progress window honours the same setting and system preference.

### Text size and languages
- German strings were checked in screenshots (`--lang de`) for truncation in the toolbar,
  status bar, dialogs and settings. Labels that can grow elide instead of overflowing.
- CJK text is drawn with the system's fonts: Slint falls back to fontconfig (Linux), DirectWrite
  (Windows) or Core Text (macOS) for glyphs the bundled Inter lacks. A Linux system without
  any CJK font (e.g. no Noto CJK) shows boxes; installing `fonts-noto-cjk` fixes it.

## Known gaps
- **Reduced motion on Windows and macOS** is read from where the settings are stored
  (registry, `defaults`), not through the APIs (`SPI_GETCLIENTAREAANIMATION`,
  `NSWorkspace.accessibilityDisplayShouldReduceMotion`), which would need `unsafe`. It is
  read once per start; changing the system setting while baler runs takes effect at the
  next start. Not yet checked on real Windows or macOS machines.
- **High-contrast mode** is not followed. The two themes are fixed palettes.
- **Font scaling** follows the system scale factor (DPI), but not a separate "larger text"
  setting.
- **Table semantics** are approximate. Rows are list items in a table, without separate
  column cells for size and date, so a screen reader reads the name plus a description.
- **Context menu position** after the Menu key is next to the cursor row's estimated spot,
  not exactly on it.
- **Drag and drop out of the window** is not possible (a winit limitation). Copy (Ctrl+C)
  is the keyboard-friendly alternative.
- The **create screen's format comparison** rows are radio buttons, but the size and time
  bars are not announced as values.
- **Not yet tested with a real screen reader** (Orca, NVDA, VoiceOver); see the AT-SPI
  check below. Nothing was listened to.

## Screen-reader check (AT-SPI, Linux)

This check was made on the window as it was before its redesign of 2026-11-27 and has not
been repeated since (the redesign was made on a Mac). What changed in the tree it
describes: there is no *Settings* button in the window any more (Settings is in the menu
and on Ctrl+,), the theme and density switches moved to Settings as groups named *Theme*
and *List density*, *All folders* became the group *Search in* with the folder and *Whole
archive*, and *Extract here* has a second button beside it, *Choose where to extract*.

Orca and Accerciser are not installed on the test machine, and nothing was installed for
this. The AT-SPI stack is (`at-spi-bus-launcher`, `at-spi2-registryd`, and the GObject
`Atspi` bindings for Python; `pyatspi` itself is missing). So the GUI was run under Xvfb
with a private session bus, the a11y bus told that a screen reader is on
(`org.a11y.Status.IsEnabled` and `ScreenReaderEnabled`), and the tree that AccessKit
publishes was dumped through `Atspi` the way Orca would walk it (role, name, description,
states). Result, on the start screen and on a zip being browsed:

- The window is a `frame` named after the archive (`sample.zip — baler`); every button
  is a `button` with its label (*Settings*, *Minimise*, *Close window*, *Open…*, *Add*,
  *Extract here*, *Show the preview (F3)*, the recent archives as *Open invoices.zip*).
- The theme and density switches are `toggle button`s inside named `panel`s (*Theme*,
  *Row density*), and the selected one reports `pressed`. *All folders* is a `check box`
  named *Search the whole archive*. The filter is an `entry` named
  *Filter this folder, or type > for a command*.
- The file list is a `table` named *Files*. Its rows are `list item`s, focusable and
  selectable, named after the entry, with the type, size and date as description
  (`photo.jpg`: *Image · stored as is, 0.1 KB, Today*). Folders used to read
  *Folder · 2 items, , *; empty parts are now left out.
- The sort headers are buttons (*Sort by Name*), the column splitter a `slider`
  (*Width of the details column*), the inspector a `landmark` named *Details*.
- The folder tree is a `list box` named *Folders in this archive*, its rows `list item`s
  named after the folder; the status bar is a `landmark` named *Status* holding the counts
  (*2 items · 3 KB, packed to 1.3 KB*). Both names were missing in the first dump and were
  added since. They are translated: with `LANG=de_DE.UTF-8` the dump reads
  *Ordner in diesem Archiv* and *Status*.

To repeat it: start `Xvfb :99`, then inside `dbus-run-session` start
`/usr/libexec/at-spi-bus-launcher --launch-immediately` and `/usr/libexec/at-spi2-registryd`,
set `IsEnabled` with `dbus-send --session --dest=org.a11y.Bus /org/a11y/bus
org.freedesktop.DBus.Properties.Set string:org.a11y.Status string:IsEnabled
variant:boolean:true`, run `DISPLAY=:99 baler --gui archive.zip`, and walk
`Atspi.get_desktop(0)` from Python (`gi.require_version("Atspi", "2.0")`). Slint has no
API to dump its AccessKit tree inside a test, so this is not part of `cargo test`.

If the a11y bus address comes back as `unix:abstract=` (the launcher's dbus-broker path
failing, as on the test machine in a later run), let the launcher fall back to
`dbus-daemon`: run the whole check inside `unshare -rm` with
`mount --bind /dev/null /usr/bin/dbus-broker-launch`, start nothing by hand, and let the
first `dbus-send` to `org.a11y.Bus` activate the launcher. Set `IsEnabled` again once the
GUI runs. Portal services the GUI activates (`xdg-desktop-portal-kde`, `ksecretd`) outlive
the session bus; kill them afterwards.
