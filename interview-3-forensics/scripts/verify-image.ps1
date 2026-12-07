<#
.SYNOPSIS
    Re-hash the evidence copy and compare it with the hash recorded at acquisition.

.DESCRIPTION
    Run this any time before analysis (and live in the interview). If the new SHA-256
    matches the recorded one, the evidence has not changed by even one bit since it was
    acquired. The check is appended to the chain-of-custody log either way.

.EXAMPLE
    powershell -ExecutionPolicy Bypass -File .\verify-image.ps1
#>
param(
    [string]$CaseId   = "IR-001-F",
    [string]$CaseDir  = (Join-Path $env:USERPROFILE "Forensics\IR-001-F"),
    [string]$Examiner = "David Lunceford"
)
$ErrorActionPreference = "Stop"
$image    = Join-Path $CaseDir "$CaseId`_wsl-disk.vhdx"
$hashFile = "$image.sha256"
$custody  = Join-Path $CaseDir "chain_of_custody.txt"
if (-not (Test-Path $image) -or -not (Test-Path $hashFile)) { throw "Evidence or hash file missing in $CaseDir. Run acquire-wsl-disk.ps1 first." }

$recorded = ((Get-Content $hashFile -First 1) -split '\s+')[0].ToLower()
Write-Host "Recorded at acquisition : $recorded"
Write-Host "Hashing the evidence now (SHA-256)..."
$now = (Get-FileHash -Path $image -Algorithm SHA256).Hash.ToLower()
Write-Host "Hash right now          : $now"

$ok   = $now -eq $recorded
$time = (Get-Date).ToUniversalTime().ToString("yyyy-MM-dd HH:mm:ss 'UTC'")
"$time | Integrity check before analysis ($(if ($ok) {'MATCH'} else {'MISMATCH'})) | $Examiner | $now" |
    Out-File -FilePath $custody -Append -Encoding utf8

if ($ok) { Write-Host "MATCH - the evidence is unchanged since acquisition." -ForegroundColor Green }
else     { Write-Host "MISMATCH - the evidence changed. Stop and document it." -ForegroundColor Red; exit 2 }
