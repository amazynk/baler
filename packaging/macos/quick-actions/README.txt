baler Quick Actions for Finder
==============================

Double-click a .workflow file and choose Install (or copy them to ~/Library/Services).
They appear when you right-click files in Finder, under Quick Actions (enable or reorder
them in System Settings > Privacy & Security > Extensions > Finder, or
System Settings > Keyboard > Keyboard Shortcuts > Services on older macOS):

  Extract Here with baler        smart extract next to each archive
  Extract to Folder with baler   extract each archive into a folder named after it
  Test Archive with baler        verify archives
  Compress to zip with baler     one .zip next to the selected items
  Compress to 7z with baler      one .7z next to the selected items

They run Baler.app (installed anywhere; found by its bundle id com.amazynk.Baler).

Making them by hand instead (Automator > New > Quick Action):
  Workflow receives current "files or folders" in "Finder";
  add "Run Shell Script", Shell /bin/bash, Pass input "as arguments", script:
      open -n -b com.amazynk.Baler --args --gui --extract-here "$@"
  (or --extract-to-folder, --test, --compress zip, --compress 7z), then save.

Remove: delete the files from ~/Library/Services.
