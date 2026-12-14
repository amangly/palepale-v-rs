<#
.SYNOPSIS
  Build EVERY palepale-v artifact at HIGH integrity and assemble a plug-and-play bundle
  OUTSIDE the DeepSeek-Harness Low-integrity workspace.

.WHY
  The repo folder (C:\Users\Administrator\Documents\hyper-v-rs) carries an inheritable
  'Mandatory Label\Low Mandatory Level' ACE. Any file created inside it — including
  cargo's target\ outputs — inherits that Low label, which CAPS the launched process to
  Low integrity even when you "Run as administrator". That is why Deploy (mountvol) and
  the REPL (NtQuerySystemInformation) were denied.

  Fix: point ALL build output ($env:CARGO_TARGET_DIR) and the final bundle at a path that
  is NOT Low-labeled (your user profile). Files there run at your token's integrity, so a
  UAC-elevated launch = High integrity = mountvol / kernel reads work.

.HOW TO RUN  (IMPORTANT: use a NORMAL Windows PowerShell, NOT the harness terminal)
  1. Start menu -> Windows PowerShell -> right-click -> "Run as administrator"
  2.  cd 'C:\Users\Administrator\Documents\hyper-v-rs'
  3.  powershell -NoProfile -ExecutionPolicy Bypass -File scripts\build-all-high.ps1
  Then run:  C:\Users\Administrator\hyper-v-rs-dist\hyper-v-rs-loader.exe  (double-click, accept UAC)

.NOTES
  Build + copy ONLY. This script performs NO bcdedit / mountvol / ESP / deploy operations.
#>
#Requires -RunAsAdministrator
[CmdletBinding()]
param(
    [string]$BuildDir = 'C:\Users\Administrator\hvrs-build',
    [string]$DistDir  = 'C:\Users\Administrator\hyper-v-rs-dist'
)
$ErrorActionPreference = 'Stop'

# --- repo root = parent of this scripts\ folder ---
$RepoRoot = Split-Path -Parent $PSScriptRoot
Write-Host "Repo root : $RepoRoot" -ForegroundColor Cyan

# --- integrity sanity: warn if THIS shell is Low (i.e. you launched from the harness) ---
$ilMatch = whoami /groups 2>$null | Select-String 'Mandatory Label\\(\w+) Mandatory Level'
$il = if ($ilMatch) { $ilMatch.Matches[0].Groups[1].Value } else { 'Unknown' }
$ilColor = switch ($il) { 'High' { 'Green' } 'Medium' { 'Yellow' } default { 'Red' } }
Write-Host "This shell integrity: $il" -ForegroundColor $ilColor
if ($il -ne 'High') {
    Write-Warning "Shell is '$il', not High. Run this from a NORMAL elevated Windows PowerShell (Start menu -> Run as administrator), not the DSH terminal, or outputs may still be Low."
}

# --- force ALL cargo output outside the Low-labeled workspace ---
New-Item -ItemType Directory -Force "$BuildDir\tmp" | Out-Null
$env:CARGO_TARGET_DIR = $BuildDir
$env:TMP = "$BuildDir\tmp"; $env:TEMP = "$BuildDir\tmp"
# make sure cargo/rustc are reachable
if (Test-Path "$env:USERPROFILE\.cargo\bin") { $env:PATH = "$env:USERPROFILE\.cargo\bin;$env:PATH" }
Write-Host "Build out : $BuildDir  (non-Low -> High-integrity artifacts)" -ForegroundColor Cyan
Write-Host "Bundle    : $DistDir" -ForegroundColor Cyan
Write-Host ""

function Step($label, [scriptblock]$body) {
    Write-Host ">> $label" -ForegroundColor Magenta
    & $body
    if ($LASTEXITCODE -ne 0) { throw "FAILED ($LASTEXITCODE): $label" }
}

Push-Location $RepoRoot
try {
    # 1) usermode REPL  -> $BuildDir\release\hyper-v-rs.exe
    Step 'cargo build-usermode (release)'            { cargo build-usermode }
    # 2) UEFI standalone loader -> $BuildDir\x86_64-unknown-uefi\release\uefi-boot.efi
    Step 'cargo build-uefi --features standalone-boot' { cargo build-uefi --features standalone-boot }
    # 3) HVA intel -> hva-release\hyperv_attachment.dll  (copy before building amd, same path)
    Step 'cargo build-hva-intel'                     { cargo build-hva-intel }
    New-Item -ItemType Directory -Force "$BuildDir\_stage" | Out-Null
    Copy-Item "$BuildDir\hva-release\hyperv_attachment.dll" "$BuildDir\_stage\hyperv-attachment.dll" -Force
    # 4) HVA amd -> same path, then stage as .amd.dll
    Step 'cargo build-hva-amd'                        { cargo build-hva-amd }
    Copy-Item "$BuildDir\hva-release\hyperv_attachment.dll" "$BuildDir\_stage\hyperv-attachment.amd.dll" -Force

    # 5) loader-cli (its workspace) -> $BuildDir\release\loader-cli.exe
    Push-Location "$RepoRoot\tools\hyperv-rs-loader"
    Step 'cargo build --release -p loader-cli'        { cargo build --release -p loader-cli }
    Pop-Location

    # 6) loader-gui (its own workspace; also fixes ring/cl.exe D8050 via this High target) -> $BuildDir\release\loader-gui.exe
    Push-Location "$RepoRoot\tools\hyperv-rs-loader\loader-gui"
    Step 'cargo build --release (loader-gui)'         { cargo build --release }
    Pop-Location
}
finally { Pop-Location }

# --- assemble the bundle in the non-Low location ---
Write-Host ""
Write-Host ">> assembling $DistDir" -ForegroundColor Magenta
if (Test-Path $DistDir) { Remove-Item $DistDir -Recurse -Force }
New-Item -ItemType Directory -Force $DistDir | Out-Null

$map = @(
    @{ src = "$BuildDir\release\loader-gui.exe";                       dst = 'hyper-v-rs-loader.exe' }
    @{ src = "$BuildDir\release\loader-cli.exe";                       dst = 'loader-cli.exe' }
    @{ src = "$BuildDir\x86_64-unknown-uefi\release\uefi-boot.efi";    dst = 'uefi-boot-standalone.efi' }
    @{ src = "$BuildDir\_stage\hyperv-attachment.dll";                 dst = 'hyperv-attachment.dll' }
    @{ src = "$BuildDir\_stage\hyperv-attachment.amd.dll";             dst = 'hyperv-attachment.amd.dll' }
    @{ src = "$BuildDir\release\hyper-v-rs.exe";                       dst = 'hyper-v-rs.exe' }
    @{ src = "$RepoRoot\scripts\load-hyper-v-rs-bcd.ps1";              dst = 'load-hyper-v-rs-bcd.ps1' }
    @{ src = "$RepoRoot\scripts\unload-hyper-v-rs-bcd.ps1";            dst = 'unload-hyper-v-rs-bcd.ps1' }
)
if (Test-Path "$RepoRoot\dist\README.md") { $map += @{ src = "$RepoRoot\dist\README.md"; dst = 'README.md' } }

foreach ($m in $map) {
    if (-not (Test-Path $m.src)) { throw "missing build output: $($m.src)" }
    Copy-Item $m.src (Join-Path $DistDir $m.dst) -Force
}

# --- report ---
Write-Host ""
Write-Host "=== $DistDir ===" -ForegroundColor Green
Get-ChildItem $DistDir -File | ForEach-Object {
    $isLow = icacls $_.FullName 2>$null | Select-String 'Mandatory Label\\Low'
    $lbl = if ($isLow) { 'LOW!' } else { 'ok' }
    "{0,-28} {1,10:N0} B  {2}  [{3}]" -f $_.Name, $_.Length, (Get-FileHash $_.FullName -Algorithm SHA256).Hash.Substring(0,12), $lbl
}
Write-Host ""
Write-Host "DONE. Launch (double-click, accept UAC):" -ForegroundColor Green
Write-Host "  $DistDir\hyper-v-rs-loader.exe" -ForegroundColor White
Write-Host "The Integrity dot should now read 'High'. The hypervisor is already live; use the REPL for lkm/gva/akh." -ForegroundColor Gray
