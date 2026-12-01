# baler context-menu extension for GNOME Files (Nautilus 43+, nautilus-python API 4.0).
#
# Install (needs the nautilus-python / python3-nautilus package):
#   system:   /usr/share/nautilus-python/extensions/baler-nautilus.py
#   per user: ~/.local/share/nautilus-python/extensions/baler-nautilus.py
# then `nautilus -q`. Adds a "baler" submenu: Extract here / Extract to folder / Test for
# archives, Compress to .zip / .7z / .tar.zst for any selection. It only launches
# `baler --gui` (or the Flatpak) as a separate process; nothing is linked into Nautilus.
#
# The archive MIME types are read at runtime from the installed com.amazynk.Baler.desktop,
# so this file never needs updating when baler learns a format.
#
# SPDX-License-Identifier: GPL-3.0-or-later

import shutil
import subprocess

import gi

gi.require_version("Nautilus", "4.0")
from gi.repository import GObject, Gio, Nautilus  # noqa: E402

APP_ID = "com.amazynk.Baler"


def _command():
    exe = shutil.which("baler")
    if exe:
        return [exe, "--gui"]
    if shutil.which("flatpak"):
        return ["flatpak", "run", APP_ID, "--gui"]
    return None


def _archive_types():
    try:
        info = Gio.DesktopAppInfo.new(APP_ID + ".desktop")
    except TypeError:
        info = None
    return set(info.get_supported_types() or []) if info else set()


class BalerMenuProvider(GObject.GObject, Nautilus.MenuProvider):
    def __init__(self):
        super().__init__()
        self._types = None

    def _is_archive(self, f):
        if self._types is None:
            self._types = _archive_types()
        return f.get_mime_type() in self._types or any(
            f.is_mime_type(t) for t in self._types
        )

    @staticmethod
    def _run(args, files):
        cmd = _command()
        if cmd is None:
            return
        paths = [f.get_location().get_path() for f in files]
        subprocess.Popen(cmd + args + paths, start_new_session=True,
                         stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                         stderr=subprocess.DEVNULL)

    def _item(self, name, label, args, files):
        item = Nautilus.MenuItem(name="Baler::" + name, label=label)
        item.connect("activate", lambda _item: self._run(args, files))
        return item

    def get_file_items(self, files):
        if not files or _command() is None:
            return []
        if any(f.get_location().get_path() is None for f in files):
            return []  # remote (gvfs) locations: baler needs real paths
        top = Nautilus.MenuItem(name="Baler::Menu", label="baler")
        sub = Nautilus.Menu()
        top.set_submenu(sub)
        if all(not f.is_directory() and self._is_archive(f) for f in files):
            sub.append_item(self._item("ExtractHere", "Extract here", ["--extract-here"], files))
            sub.append_item(self._item("ExtractToFolder", "Extract to folder",
                                       ["--extract-to-folder"], files))
            sub.append_item(self._item("Test", "Test archive", ["--test"], files))
        for fmt in ("zip", "7z", "tar.zst"):
            sub.append_item(self._item("Compress-" + fmt, f"Compress to .{fmt}",
                                       ["--compress", fmt], files))
        return [top]
