<#
.SYNOPSIS
  Authenticode-sign files with signtool when a PFX certificate is configured; otherwise
  print a notice and succeed (unsigned builds stay possible).

  Env: WINDOWS_CERT_PFX_BASE64 (base64 of the .pfx), WINDOWS_CERT_PASSWORD,
       optional WINDOWS_TIMESTAMP_URL (default http://timestamp.digicert.com).
  Certificates issued since June 2023 live on hardware tokens/HSMs and cannot be exported
  as PFX; use Azure Trusted Signing instead (release.yml has that path).
#>
param([Parameter(Mandatory, ValueFromRemainingArguments)] [string[]] $Files)
$ErrorActionPreference = 'Stop'
if (-not $env:WINDOWS_CERT_PFX_BASE64) {
    Write-Host "sign.ps1: WINDOWS_CERT_PFX_BASE64 not set; leaving unsigned: $($Files -join ', ')"
    exit 0
}
$signtool = Get-ChildItem "${env:ProgramFiles(x86)}\Windows Kits\10\bin\*\x64\signtool.exe" |
    Sort-Object FullName | Select-Object -Last 1
if (-not $signtool) { throw 'signtool.exe not found (Windows 10/11 SDK)' }
$pfx = Join-Path ([IO.Path]::GetTempPath()) "baler-sign-$PID.pfx"
try {
    [IO.File]::WriteAllBytes($pfx, [Convert]::FromBase64String($env:WINDOWS_CERT_PFX_BASE64))
    $ts = if ($env:WINDOWS_TIMESTAMP_URL) { $env:WINDOWS_TIMESTAMP_URL } else { 'http://timestamp.digicert.com' }
    foreach ($f in $Files) {
        & $signtool.FullName sign /f $pfx /p $env:WINDOWS_CERT_PASSWORD /fd SHA256 /tr $ts /td SHA256 /d baler $f
        if ($LASTEXITCODE -ne 0) { throw "signtool failed on $f" }
    }
} finally {
    Remove-Item -LiteralPath $pfx -Force -ErrorAction SilentlyContinue
}
