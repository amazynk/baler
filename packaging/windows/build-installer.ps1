<#
.SYNOPSIS
  Build the Windows installer and the portable zip from already-built release binaries.

.EXAMPLE
  cargo build --release --locked -p baler-cli --features windowed
  python packaging/icons/build-icons.py             # makes packaging/build/icons/baler.ico
  packaging/windows/build-installer.ps1 -Version 0.1.0 -BinDir target/release

  Needs NSIS 3.08+ (makensis on PATH or in Program Files; `choco install nsis`). Writes
  dist/baler-VERSION-windows-ARCH-setup.exe and dist/baler-VERSION-windows-ARCH-portable.zip.
  Set -Sign to sign the installer and uninstaller via sign.ps1 (sign baler.exe and
  baler-windowed.exe themselves before calling this).

  The console build baler.exe is staged as baler.com and the windowed build
  baler-windowed.exe as baler.exe: a command prompt resolves `baler` to baler.com first
  (PATHEXT lists .COM before .EXE), while Explorer and shortcuts use baler.exe --gui
  (docs/packaging.md, "Windows: baler.com and baler.exe").
#>
param(
    [Parameter(Mandatory)] [string] $Version,
    [string] $BinDir = 'target/release',
    [string] $Arch = 'x86_64',
    [string] $Icon = 'packaging/build/icons/baler.ico',
    [string] $OutDir = 'dist',
    [switch] $Sign
)
$ErrorActionPreference = 'Stop'
$root = Resolve-Path (Join-Path $PSScriptRoot '../..')
Set-Location $root
$win = Join-Path $root 'packaging/windows'
$stage = Join-Path $root 'packaging/build/windows'
Remove-Item -Recurse -Force $stage -ErrorAction SilentlyContinue
New-Item -ItemType Directory -Force $stage, $OutDir | Out-Null

Copy-Item (Join-Path $BinDir 'baler.exe') (Join-Path $stage 'baler.com')
Copy-Item (Join-Path $BinDir 'baler-windowed.exe') (Join-Path $stage 'baler.exe')
# The self-extractor stub for `baler c --sfx`, when built (release.yml builds it).
Get-ChildItem (Join-Path $BinDir 'baler-sfx-*.exe') -ErrorAction SilentlyContinue | Copy-Item -Destination $stage
Copy-Item $Icon (Join-Path $stage 'baler.ico')
Copy-Item 'LICENSE' (Join-Path $stage 'LICENSE.txt')
Copy-Item 'THIRD-PARTY-NOTICES.md', "$win/associations.tsv", "$win/shell-integration.ps1" $stage
@"
baler $Version (portable)

baler.exe   the app (no console window)
baler.com   the same program for terminals: typing baler in a command prompt or
            PowerShell runs this one (baler --help; baler --gui opens the app)

Optional Explorer integration for the current user (Open with, context menu, Send To):
  powershell -ExecutionPolicy Bypass -File shell-integration.ps1 -Action Install
Undo it before deleting this folder:
  powershell -ExecutionPolicy Bypass -File shell-integration.ps1 -Action Uninstall

Community: https://amazynk.com/discord/?source=baler
"@ | Set-Content -Encoding UTF8 (Join-Path $stage 'README.txt')

# Portable zip (everything staged so far).
$zip = Join-Path $OutDir "baler-$Version-windows-$Arch-portable.zip"
Remove-Item $zip -ErrorAction SilentlyContinue
Compress-Archive -Path (Join-Path $stage '*') -DestinationPath $zip

# NSIS include from associations.tsv, then the installer.
$nsh = Join-Path $root 'packaging/build/associations.nsh'
& "$win/shell-integration.ps1" -Action Nsis -Tsv "$win/associations.tsv" -Out $nsh
$makensis = (Get-Command makensis -ErrorAction SilentlyContinue).Source
if (-not $makensis) { $makensis = "${env:ProgramFiles(x86)}\NSIS\makensis.exe" }
if (-not (Test-Path $makensis)) { throw 'makensis not found; install NSIS 3.08+' }
$num = ($Version -replace '[-+].*$', '')
$out = Join-Path (Resolve-Path $OutDir) "baler-$Version-windows-$Arch-setup.exe"
$nsisArgs = @("/DVERSION=$Version", "/DVIVERSION=$num.0", "/DSRC=$stage", "/DOUTFILE=$out", "/DASSOC_NSH=$nsh")
if ($Sign) { $nsisArgs += '/DSIGN' }
& $makensis @nsisArgs "$win/installer.nsi"
if ($LASTEXITCODE -ne 0) { throw 'makensis failed' }
Write-Host "build-installer: wrote $out and $zip"
