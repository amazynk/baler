# Platform notes

## Launching the desktop app and CLI

The same `baler` program is both the CLI and the desktop app:

- `baler --gui [ARCHIVE...]` opens the desktop window.
- `baler` with no arguments in a terminal prints help; started without a terminal (double-clicked, from a desktop launcher or from Finder) it opens the desktop app.
- On Windows, Baler ships as two files: `baler.com` for terminals and `baler.exe` for Explorer and shortcuts (the same program without a console window). Typing `baler` in Command Prompt or PowerShell runs `baler.com`. See [packaging.md](packaging.md#windows-balercom-and-balerexe).

Context-menu actions across all platforms (Explorer verbs on Windows, Finder Quick Actions on macOS, Dolphin service menus, Nautilus extension and Thunar custom actions on Linux) call:

```sh
baler --gui --extract-here FILE...       # smart extract next to each archive
baler --gui --extract-to-folder FILE...  # into <name>/ next to each archive
baler --gui --compress zip|7z|tar.zst FILE...
baler --gui --test FILE...
baler x --here FILE...                   # the same from a terminal, without the GUI
```

## Metadata and file attributes

- **tar.** Creating records owners and preserves sparse files' holes (PAX sparse 1.0); `--xattrs` and `--acls` also store extended attributes (`SCHILY.xattr.*`) and POSIX ACLs (`SCHILY.acl.access`/`SCHILY.acl.default` text, readable by GNU tar, star and bsdtar). `baler add` records the same for added files and accepts the same flags. Extracting restores stored xattrs (`--no-xattrs` to skip), ACLs with `--acls` (including text ACL records from other tars; names without a stored id are looked up in `/etc/passwd` and `/etc/group`), and writes holes for sparse entries (`--sparse` turns any run of zeros into a hole). bsdtar's `LIBARCHIVE.xattr.*` records are read too.
- **zip and 7z (AppleDouble).** `baler c --apple-double out.zip …` stores extended attributes (and on macOS, Finder info and resource forks) as AppleDouble `__MACOSX/._name` files, the way Archive Utility does. When extracting, `__MACOSX/` entries become the attributes of their files on macOS and are left out elsewhere; `--keep-apple-double` extracts them as plain files. The same applies to `._name` files written by macOS `tar` and `ditto` in any format: a `._name` file that is not AppleDouble data is treated as an ordinary file, and so is one whose parent file was not extracted. Off macOS, one holding a resource fork stays a plain file (this is how forks in StuffIt archives and HFS volumes come out); on macOS it becomes the file's real resource fork.
- **Clean listings.** `baler l`, the desktop window and `baler mount` hide Mac metadata clutter by default (reporting how many files were hidden); `baler l --all` and **Settings › Show Mac metadata files** show everything. Extracting a subset of entries (`-i`, or a selection in the window) brings their metadata along so a file taken out of a Mac zip keeps its attributes.
- **Unicode.** Names are stored in NFC when creating (macOS hands out NFD names), and names given to `rm` and `mv` match entries up to Unicode normalisation.

## Windows

- Long paths work without the 260-character limit (the standard library uses `\\?\` paths).
- Reserved device names get a leading `_` (`con` → `_con`), and `<>:"|?*` or trailing dots/spaces become `_` (matching 7-Zip).
- Case-insensitive collisions (Windows and macOS) follow the normal overwrite policy (an error unless `--overwrite` or `--skip-existing`).
- Symlinks require Developer Mode or the privilege to create them; otherwise each symlink is skipped with a warning.
- Read-only entries receive the read-only attribute; POSIX permission bits are ignored.
- Terminal hyperlinks are printed in Windows Terminal.

## Desktop window, clipboard and rendering

- **Copying out of the GUI.** Slint and winit cannot start an OS drag-out yet, so entries cannot be dragged into a file manager. Instead, <kbd>Ctrl</kbd>+<kbd>C</kbd> / <kbd>⌘</kbd><kbd>C</kbd> (or **Copy to clipboard** in the `>` command palette) extracts the selection to a temporary folder and puts the files on the clipboard to paste anywhere; **Extract to…** picks a destination folder.
- **Window chrome.** On macOS the system frames the window (corners, shadow and traffic lights); there is no separate title row, commands live in the native menu bar (File, Archive, View, Window), and the toolbar drags the window. On Linux and Windows Baler draws the full frame with window buttons at the right end of the bar; all keyboard shortcuts match.
- **GPU and software rendering.** The GUI draws with the GPU (femtovg on wgpu). Without a usable GPU (no driver, VMs, remote desktop), Baler switches to Slint's software renderer automatically — including if the GPU fails after the window opens (restarting cleanly with software rendering before showing anything). **Settings › Advanced › Renderer** picks Automatic, GPU or Software; `BALER_RENDERER=auto|gpu|software` overrides it for one run, and Slint's `SLINT_BACKEND` (e.g. `winit-software`) overrides both.
- **Headless screenshot testing.** `baler --gui --screenshot <screen> out.png` renders any screen without a display, and `--do "click 500 300; key Tab; text abc"` drives pointer and keyboard input first. `--frame other` draws the Linux/Windows frame on macOS.

## Settings, crash reports and translations

- **Settings:** `~/.config/baler/gui.toml` (Linux), `~/Library/Application Support/baler/gui.toml` (macOS), `%APPDATA%\baler\gui.toml` (Windows).
- **Crash reports:** opt-in local reports saved in the platform data directory (`~/.local/share/baler/crashes` and equivalents), never transmitted automatically.
- **Translations:** `.po` catalogues live in `crates/gui/translations` and are compiled directly into the binary (no `gettext` runtime). Run `python3 scripts/i18n.py merge` to pick up new strings and `python3 scripts/i18n.py check` to list gaps.
