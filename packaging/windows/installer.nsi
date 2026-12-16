; baler Windows installer (NSIS 3.08+, Unicode). Per-user install (no admin prompt) into
; %LOCALAPPDATA%\Programs\baler; registry writes go to HKCU only.
;
; Built by packaging/windows/build-installer.ps1, which first generates associations.nsh
; from associations.tsv (shell-integration.ps1 -Action Nsis). Manual build:
;   makensis /DVERSION=0.1.0 /DSRC=<dir with baler.com, baler.exe, baler.ico> ^
;            /DOUTFILE=baler-0.1.0-windows-x86_64-setup.exe [/DSIGN] installer.nsi
;
;
; baler.com is the console build (a command prompt resolves `baler` to it first, since
; PATHEXT lists .COM before .EXE); baler.exe is the same program built for the windowed
; subsystem, used by shortcuts and Explorer, which pass --gui (docs/packaging.md).
;
Unicode true
ManifestDPIAware true
RequestExecutionLevel user
SetCompressor /SOLID lzma

!ifndef VERSION
  !error "pass /DVERSION=x.y.z"
!endif
!ifndef SRC
  !error "pass /DSRC=<directory with the built files>"
!endif
!ifndef OUTFILE
  !define OUTFILE "baler-${VERSION}-setup.exe"
!endif
!define HOMEPAGE "https://amazynk.com/baler"
!define CONTACT "https://amazynk.com/discord/?source=baler"
!define UNINST_KEY "Software\Microsoft\Windows\CurrentVersion\Uninstall\baler"

!ifdef SIGN
  ; sign.ps1 is a no-op unless the signing secrets are present.
  !finalize 'powershell -NoProfile -ExecutionPolicy Bypass -File "${__FILEDIR__}\sign.ps1" "%1"'
  !uninstfinalize 'powershell -NoProfile -ExecutionPolicy Bypass -File "${__FILEDIR__}\sign.ps1" "%1"'
!endif

!include "MUI2.nsh"
!include "WinMessages.nsh"
!include "StrFunc.nsh"
!ifndef ASSOC_NSH
  !define ASSOC_NSH "associations.nsh" ; generated: shell-integration.ps1 -Action Nsis
!endif
!include "${ASSOC_NSH}"
${StrLoc}
${UnStrRep}

Name "Baler"
OutFile "${OUTFILE}"
InstallDir "$LOCALAPPDATA\Programs\baler"
InstallDirRegKey HKCU "${UNINST_KEY}" "InstallLocation"
!ifndef VIVERSION
  !define VIVERSION "${VERSION}.0" ; must be a.b.c.d; build-installer.ps1 passes it
!endif
VIProductVersion "${VIVERSION}"
VIAddVersionKey "ProductName" "Baler"
VIAddVersionKey "FileDescription" "Baler installer"
VIAddVersionKey "FileVersion" "${VERSION}"
VIAddVersionKey "ProductVersion" "${VERSION}"
VIAddVersionKey "LegalCopyright" "Baler contributors, GPL-3.0-or-later"

!define MUI_ICON "${SRC}\baler.ico"
!define MUI_UNICON "${SRC}\baler.ico"
!define MUI_ABORTWARNING
!define MUI_COMPONENTSPAGE_SMALLDESC
!define MUI_FINISHPAGE_RUN "$INSTDIR\baler.exe"
!define MUI_FINISHPAGE_RUN_PARAMETERS "--gui"
!define MUI_FINISHPAGE_LINK "Community (Discord)"
!define MUI_FINISHPAGE_LINK_LOCATION "${CONTACT}"
!insertmacro MUI_PAGE_LICENSE "${SRC}\LICENSE.txt"
!insertmacro MUI_PAGE_COMPONENTS
!insertmacro MUI_PAGE_DIRECTORY
!insertmacro MUI_PAGE_INSTFILES
!insertmacro MUI_PAGE_FINISH
!insertmacro MUI_UNPAGE_CONFIRM
!insertmacro MUI_UNPAGE_INSTFILES
!insertmacro MUI_LANGUAGE "English"

Section "Baler (required)" SecCore
  SectionIn RO
  SetShellVarContext current
  SetOutPath "$INSTDIR"
  File "${SRC}\baler.com"
  File "${SRC}\baler.exe"
  File /nonfatal "${SRC}\baler-sfx-*.exe"
  File "${SRC}\baler.ico"
  File "${SRC}\LICENSE.txt"
  File "${SRC}\THIRD-PARTY-NOTICES.md"
  File "${SRC}\associations.tsv"
  File "${SRC}\shell-integration.ps1"
  WriteUninstaller "$INSTDIR\uninstall.exe"
  CreateShortcut "$SMPROGRAMS\Baler.lnk" "$INSTDIR\baler.exe" "--gui" "$INSTDIR\baler.ico"
  WriteRegStr HKCU "Software\Microsoft\Windows\CurrentVersion\App Paths\baler.exe" "" "$INSTDIR\baler.exe"
  WriteRegStr HKCU "${UNINST_KEY}" "DisplayName" "Baler"
  WriteRegStr HKCU "${UNINST_KEY}" "DisplayVersion" "${VERSION}"
  WriteRegStr HKCU "${UNINST_KEY}" "Publisher" "Baler contributors"
  WriteRegStr HKCU "${UNINST_KEY}" "DisplayIcon" "$INSTDIR\baler.ico"
  WriteRegStr HKCU "${UNINST_KEY}" "InstallLocation" "$INSTDIR"
  WriteRegStr HKCU "${UNINST_KEY}" "URLInfoAbout" "${HOMEPAGE}"
  WriteRegStr HKCU "${UNINST_KEY}" "HelpLink" "${CONTACT}"
  WriteRegStr HKCU "${UNINST_KEY}" "UninstallString" '"$INSTDIR\uninstall.exe"'
  WriteRegStr HKCU "${UNINST_KEY}" "QuietUninstallString" '"$INSTDIR\uninstall.exe" /S'
  WriteRegDWORD HKCU "${UNINST_KEY}" "NoModify" 1
  WriteRegDWORD HKCU "${UNINST_KEY}" "NoRepair" 1
SectionEnd

Section "File associations and context menus" SecShell
  !insertmacro BALER_REGISTER
  ; SHCNE_ASSOCCHANGED: refresh Explorer's menus and icons.
  System::Call 'shell32::SHChangeNotify(i 0x08000000, i 0, p 0, p 0)'
SectionEnd

Section "Send To shortcuts (compress many files into one archive)" SecSendTo
  !insertmacro BALER_SENDTO_CREATE
SectionEnd

Section "Add the baler command to PATH" SecPath
  ReadRegStr $0 HKCU "Environment" "Path"
  ${StrLoc} $1 "$0" "$INSTDIR" ">"
  StrCmp $1 "" 0 path_done
  StrCmp $0 "" 0 +3
    WriteRegExpandStr HKCU "Environment" "Path" "$INSTDIR"
    Goto path_notify
  WriteRegExpandStr HKCU "Environment" "Path" "$0;$INSTDIR"
  path_notify:
  SendMessage ${HWND_BROADCAST} ${WM_SETTINGCHANGE} 0 "STR:Environment" /TIMEOUT=500
  path_done:
SectionEnd

Section /o "Desktop shortcut" SecDesktop
  CreateShortcut "$DESKTOP\Baler.lnk" "$INSTDIR\baler.exe" "--gui" "$INSTDIR\baler.ico"
SectionEnd

LangString DESC_Core ${LANG_ENGLISH} "Baler: the app (baler.exe) and the same program for terminals (baler.com)."
LangString DESC_Shell ${LANG_ENGLISH} "Offer Baler in Open with for archive types (never changes your defaults) and add a Baler menu to Explorer's context menu (Windows 11: under Show more options)."
LangString DESC_SendTo ${LANG_ENGLISH} "Send To > Compress to zip/7z (Baler): one archive from any number of selected files."
LangString DESC_Path ${LANG_ENGLISH} "Lets you run baler from any terminal."
LangString DESC_Desktop ${LANG_ENGLISH} "A Baler shortcut on the desktop."
!insertmacro MUI_FUNCTION_DESCRIPTION_BEGIN
  !insertmacro MUI_DESCRIPTION_TEXT ${SecCore} $(DESC_Core)
  !insertmacro MUI_DESCRIPTION_TEXT ${SecShell} $(DESC_Shell)
  !insertmacro MUI_DESCRIPTION_TEXT ${SecSendTo} $(DESC_SendTo)
  !insertmacro MUI_DESCRIPTION_TEXT ${SecPath} $(DESC_Path)
  !insertmacro MUI_DESCRIPTION_TEXT ${SecDesktop} $(DESC_Desktop)
!insertmacro MUI_FUNCTION_DESCRIPTION_END

Section "Uninstall"
  SetShellVarContext current
  !insertmacro BALER_UNREGISTER
  !insertmacro BALER_SENDTO_DELETE
  System::Call 'shell32::SHChangeNotify(i 0x08000000, i 0, p 0, p 0)'
  ; Remove ";$INSTDIR" (or a lone "$INSTDIR") from the user PATH.
  ReadRegStr $0 HKCU "Environment" "Path"
  ${UnStrRep} $1 "$0" ";$INSTDIR" ""
  ${UnStrRep} $1 "$1" "$INSTDIR" ""
  StrCmp $0 $1 +3
    WriteRegExpandStr HKCU "Environment" "Path" "$1"
    SendMessage ${HWND_BROADCAST} ${WM_SETTINGCHANGE} 0 "STR:Environment" /TIMEOUT=500
  Delete "$SMPROGRAMS\Baler.lnk"
  Delete "$DESKTOP\Baler.lnk"
  DeleteRegKey HKCU "Software\Microsoft\Windows\CurrentVersion\App Paths\baler.exe"
  DeleteRegKey HKCU "${UNINST_KEY}"
  Delete "$INSTDIR\baler.com"
  Delete "$INSTDIR\baler.exe"
  Delete "$INSTDIR\baler-sfx-*.exe"
  Delete "$INSTDIR\baler.ico"
  Delete "$INSTDIR\LICENSE.txt"
  Delete "$INSTDIR\THIRD-PARTY-NOTICES.md"
  Delete "$INSTDIR\associations.tsv"
  Delete "$INSTDIR\shell-integration.ps1"
  Delete "$INSTDIR\uninstall.exe"
  RMDir "$INSTDIR"
  ; The settings file (%APPDATA%\baler\gui.toml) is kept on purpose.
SectionEnd
