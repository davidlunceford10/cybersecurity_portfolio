<#
.SYNOPSIS
    Forensically acquire the virtual disk of a WSL 2 Linux distro: copy it, hash it, prove the copy is exact.

.DESCRIPTION
    Case IR-001-F (forensic examination of incident IR-001).

    WSL 2 keeps the whole Linux filesystem inside ONE file on Windows: ext4.vhdx.
    That file is the lab server's hard drive. This script:
      1. Finds ext4.vhdx for the distro (from the WSL registry entries).
      2. Shuts WSL down so the disk stops changing. (Like powering off a server before imaging it.)
      3. Hashes the ORIGINAL with SHA-256.
      4. Copies it into the case folder (never overwrites existing evidence).
      5. Hashes the COPY. Matching hashes = bit-for-bit identical copy.
      6. Marks the copy read-only (a software stand-in for a write blocker).
      7. Writes a .sha256 file and appends a chain-of-custody entry.

    Nothing inside the Linux disk is changed. Autopsy then analyzes the COPY, never the original.

.EXAMPLE
    powershell -ExecutionPolicy Bypass -File .\acquire-wsl-disk.ps1
    powershell -ExecutionPolicy Bypass -File .\acquire-wsl-disk.ps1 -Distro Ubuntu-24.04
#>
param(
    [string]$Distro   = "Ubuntu",
    [string]$CaseId   = "IR-001-F",
    [string]$CaseDir  = (Join-Path $env:USERPROFILE "Forensics\IR-001-F"),
    [string]$Examiner = "David Lunceford"
)

$ErrorActionPreference = "Stop"
function Step($msg) { Write-Host "`n==> $msg" -ForegroundColor Cyan }
function UtcNow    { (Get-Date).ToUniversalTime().ToString("yyyy-MM-dd HH:mm:ss 'UTC'") }
function Test-Locked($path) {
    try   { $s = [IO.File]::Open($path, 'Open', 'Read', 'None'); $s.Close(); return $false }
    catch { return $true }
}

# ---------------------------------------------------------------- 1. find the disk
Step "Finding the virtual disk for WSL distro '$Distro'"
$entry = Get-ChildItem "HKCU:\Software\Microsoft\Windows\CurrentVersion\Lxss" -ErrorAction SilentlyContinue |
         ForEach-Object { Get-ItemProperty $_.PSPath } |
         Where-Object { $_.DistributionName -eq $Distro }
if (-not $entry) {
    Write-Host "No WSL distro named '$Distro'. Installed distros:" -ForegroundColor Yellow
    Get-ChildItem "HKCU:\Software\Microsoft\Windows\CurrentVersion\Lxss" |
        ForEach-Object { "  " + (Get-ItemProperty $_.PSPath).DistributionName }
    Write-Host "Re-run with -Distro <name>." ; exit 1
}
$base   = $entry.BasePath -replace '^\\\\\?\\', ''
$source = Join-Path $base "ext4.vhdx"
if (-not (Test-Path $source)) { throw "Disk file not found at $source" }
$size = (Get-Item $source).Length
Write-Host ("    Source : {0}" -f $source)
Write-Host ("    Size   : {0:N2} GB" -f ($size / 1GB))

# ---------------------------------------------------------------- 2. case folder + space check
New-Item -ItemType Directory -Force -Path $CaseDir | Out-Null
$dest     = Join-Path $CaseDir "$CaseId`_wsl-disk.vhdx"
$hashFile = "$dest.sha256"
$custody  = Join-Path $CaseDir "chain_of_custody.txt"
if (Test-Path $dest) { throw "$dest already exists. Evidence is never overwritten. Use a new -CaseDir." }
$free = (Get-Item $CaseDir).PSDrive.Free
if ($free -lt ($size * 1.1)) {
    throw ("Not enough free space: need {0:N1} GB, have {1:N1} GB on {2}:" -f ($size*1.1/1GB), ($free/1GB), (Get-Item $CaseDir).PSDrive.Name)
}

# ---------------------------------------------------------------- 3. stop the disk from changing
Step "Shutting down WSL so the disk stops changing (close Ubuntu terminals and VS Code WSL windows first)"
wsl --shutdown
$waited = 0
while ((Test-Locked $source) -and $waited -lt 60) { Start-Sleep -Seconds 2; $waited += 2 }
if (Test-Locked $source) { throw "The disk is still in use after 60 s. Close every WSL window, run 'wsl --shutdown', retry." }
Write-Host "    WSL is stopped and the disk file is no longer in use."

# ---------------------------------------------------------------- 4. hash, copy, hash
$started = UtcNow
Step "Hashing the ORIGINAL disk (SHA-256). This can take a minute."
$hOrig = (Get-FileHash -Path $source -Algorithm SHA256).Hash.ToLower()
Write-Host "    original : $hOrig"

Step "Copying the disk into the case folder"
Copy-Item -Path $source -Destination $dest

Step "Hashing the COPY (SHA-256)"
$hCopy = (Get-FileHash -Path $dest -Algorithm SHA256).Hash.ToLower()
Write-Host "    copy     : $hCopy"

# ---------------------------------------------------------------- 5. protect + document
Set-ItemProperty -Path $dest -Name IsReadOnly -Value $true
"$hCopy  $(Split-Path $dest -Leaf)" | Out-File -FilePath $hashFile -Encoding ascii
$finished = UtcNow
$result   = if ($hOrig -eq $hCopy) { "MATCH - the copy is bit-for-bit identical to the original" } else { "MISMATCH - DO NOT USE THIS COPY" }

if (-not (Test-Path $custody)) {
@"
CHAIN OF CUSTODY - CASE $CaseId (forensic examination of incident IR-001)
System     : WSL 2 Ubuntu lab '$Distro' on Windows host $env:COMPUTERNAME (owned by $Examiner)
Authority  : Examiner owns the system; analysis is for CYBER 201 coursework.
Storage    : $CaseDir (lab - would be write-protected external media in production)

Date/Time (UTC)          | Action                                   | By                | Item / SHA-256
-------------------------+------------------------------------------+-------------------+----------------------------------
"@ | Out-File -FilePath $custody -Encoding utf8
}
@(
  "$started | Acquisition started (wsl --shutdown, hashed original) | $Examiner | $source",
  "$started | SHA-256 of original                     | $Examiner | $hOrig",
  "$finished | Copied to evidence folder, set read-only | $Examiner | $(Split-Path $dest -Leaf) ($size bytes)",
  "$finished | SHA-256 of copy ($($result.Split(' ')[0]))           | $Examiner | $hCopy"
) | Out-File -FilePath $custody -Append -Encoding utf8

# ---------------------------------------------------------------- 6. summary
Step "Result"
$color = if ($hOrig -eq $hCopy) { "Green" } else { "Red" }
Write-Host "    $result" -ForegroundColor $color
Write-Host "    Evidence : $dest (read-only)"
Write-Host "    Hash file: $hashFile"
Write-Host "    Custody  : $custody"
Write-Host "`nNext: open Autopsy and add $dest as a 'Disk Image or VM File' (paste the SHA-256 above into the hash box)."
if ($hOrig -ne $hCopy) { exit 2 }
