<#
.SYNOPSIS
  Build all palepale-v Phase H secure-chain Rust artifacts at HIGH integrity and
  assemble an unsigned staged bundle folder outside the Low-integrity workspace.

.WHY
  The repository directory (C:\Users\Administrator\Documents\hyper-v-rs) may carry
  an inheritable 'Mandatory Label\Low Mandatory Level' ACE under the harness.
  Directing CARGO_TARGET_DIR and TMP/TEMP to an external non-Low path ensures the
  uACPI C compile (clang / llvm-ar / libclang) and host MSVC builds succeed and
  produce High-integrity artifacts.

.HOW TO RUN
  From Windows PowerShell 5.1:
    cd 'C:\Users\Administrator\Documents\hyper-v-rs'
    powershell -NoProfile -ExecutionPolicy Bypass -File scripts\build-securechain-high.ps1

.NOTES
  Build + file copy + STAGING-README.md generation ONLY.
  This script performs NO signing, NO ESP access, NO MOK enrollment, NO NVRAM
  writes, and NO boot-configuration operations.
#>
[CmdletBinding()]
param(
    [string]$BuildDir = 'C:\Users\Administrator\hvrs-build-sc',
    [string]$DistDir  = 'C:\Users\Administrator\hyper-v-rs-securechain-dist',
    [string]$LlvmBin  = 'C:\Program Files\LLVM\bin',
    [string]$LogDir   = ''
)

$ErrorActionPreference = 'Stop'

# --- Repo root = parent of this scripts\ folder ---
$RepoRoot = Split-Path -Parent $PSScriptRoot
Write-Host "Repo root : $RepoRoot" -ForegroundColor Cyan

# --- Shell integrity sanity check (PS 5.1 compatible) ---
$ilMatch = whoami /groups 2>$null | Select-String 'Mandatory Label\\(\w+) Mandatory Level'
if ($ilMatch) {
    $il = $ilMatch.Matches[0].Groups[1].Value
} else {
    $il = 'Unknown'
}
$ilColor = switch ($il) {
    'High'   { 'Green' }
    'Medium' { 'Yellow' }
    default  { 'Red' }
}
Write-Host "This shell integrity: $il" -ForegroundColor $ilColor
if ($il -eq 'Low') {
    Write-Warning "Shell is Low integrity. Run from a normal Windows PowerShell outside a Low-IL sandbox so outputs do not inherit a Low label."
}

# --- External target dir + LLVM toolchain setup ---
if (-not (Test-Path $LlvmBin)) {
    throw "LLVM bin directory not found: $LlvmBin (required for uacpi-sys clang/libclang)"
}
$tmpDir   = Join-Path $BuildDir 'tmp'
$stageDir = Join-Path $BuildDir '_stage'
New-Item -ItemType Directory -Force $tmpDir   | Out-Null
New-Item -ItemType Directory -Force $stageDir | Out-Null

$env:CARGO_TARGET_DIR = $BuildDir
$env:TMP              = $tmpDir
$env:TEMP             = $tmpDir
$env:LIBCLANG_PATH    = $LlvmBin
$env:PATH             = "$LlvmBin;$env:PATH"
$cargoBin = Join-Path $env:USERPROFILE '.cargo\bin'
if (Test-Path $cargoBin) {
    $env:PATH = "$cargoBin;$env:PATH"
}

if ($LogDir -ne '') {
    New-Item -ItemType Directory -Force $LogDir | Out-Null
}

Write-Host "Build out : $BuildDir" -ForegroundColor Cyan
Write-Host "Bundle    : $DistDir" -ForegroundColor Cyan
Write-Host "LLVM bin  : $LlvmBin" -ForegroundColor Cyan
Write-Host ""

$utf8NoBom = New-Object System.Text.UTF8Encoding $false

function Invoke-BuildStep {
    param(
        [string]$Label,
        [string]$WorkDir,
        [string]$LogName,
        [string[]]$CargoArgs
    )
    Write-Host ">> $Label" -ForegroundColor Magenta
    $psi = New-Object System.Diagnostics.ProcessStartInfo
    $psi.FileName               = 'cargo'
    $psi.Arguments              = ($CargoArgs -join ' ')
    $psi.WorkingDirectory       = $WorkDir
    $psi.UseShellExecute        = $false
    $psi.RedirectStandardOutput = $true
    $psi.RedirectStandardError  = $true
    $psi.StandardOutputEncoding = $utf8NoBom
    $psi.StandardErrorEncoding  = $utf8NoBom

    $proc = New-Object System.Diagnostics.Process
    $proc.StartInfo = $psi

    $outBuf = New-Object System.Text.StringBuilder
    $errBuf = New-Object System.Text.StringBuilder

    $sw = [System.Diagnostics.Stopwatch]::StartNew()
    [void]$proc.Start()
    $outTask = $proc.StandardOutput.ReadToEndAsync()
    $errTask = $proc.StandardError.ReadToEndAsync()
    $proc.WaitForExit()
    $sw.Stop()

    [void]$outBuf.Append($outTask.GetAwaiter().GetResult())
    [void]$errBuf.Append($errTask.GetAwaiter().GetResult())
    $rc = $proc.ExitCode
    $proc.Dispose()

    $combined = ''
    if ($outBuf.Length -gt 0) {
        $combined = $outBuf.ToString()
    }
    if ($errBuf.Length -gt 0) {
        if ($combined.Length -gt 0 -and -not $combined.EndsWith("`n")) {
            $combined = $combined + "`n"
        }
        $combined = $combined + $errBuf.ToString()
    }

    if ($LogDir -ne '' -and $LogName -ne '') {
        $logPath = Join-Path $LogDir "$LogName.log"
        [System.IO.File]::WriteAllText($logPath, $combined, $utf8NoBom)
    }

    if ($combined.Length -gt 0) {
        Write-Host $combined.TrimEnd()
    }
    Write-Host ("   exit={0} elapsed={1:F2}s" -f $rc, $sw.Elapsed.TotalSeconds) -ForegroundColor Gray
    if ($rc -ne 0) {
        throw "FAILED (exit $rc): $Label"
    }
}

# --- 1. Root workspace builds ---
Invoke-BuildStep `
    -Label 'uefi-boot (--release --target x86_64-unknown-uefi --features ib-payload)' `
    -WorkDir $RepoRoot `
    -LogName '01-uefi-boot-ib-payload' `
    -CargoArgs @('build', '-p', 'uefi-boot', '--release', '--target', 'x86_64-unknown-uefi', '--features', 'ib-payload')

$uefiBootSrc = Join-Path $BuildDir 'x86_64-unknown-uefi\release\uefi-boot.efi'
if (-not (Test-Path $uefiBootSrc)) { throw "Missing build output: $uefiBootSrc" }
Copy-Item $uefiBootSrc (Join-Path $stageDir 'uefi-boot-ib-payload.efi') -Force

# Intel and AMD HVA share hva-release\hyperv_attachment.dll: build Intel, copy immediately, then AMD, copy.
Invoke-BuildStep `
    -Label 'hyperv-attachment Intel (cargo build-hva-intel)' `
    -WorkDir $RepoRoot `
    -LogName '02-hva-intel' `
    -CargoArgs @('build-hva-intel')

$hvaOut = Join-Path $BuildDir 'hva-release\hyperv_attachment.dll'
if (-not (Test-Path $hvaOut)) { throw "Missing build output: $hvaOut" }
Copy-Item $hvaOut (Join-Path $stageDir 'hyperv-attachment.dll') -Force

Invoke-BuildStep `
    -Label 'hyperv-attachment AMD (cargo build-hva-amd)' `
    -WorkDir $RepoRoot `
    -LogName '03-hva-amd' `
    -CargoArgs @('build-hva-amd')

if (-not (Test-Path $hvaOut)) { throw "Missing build output: $hvaOut" }
Copy-Item $hvaOut (Join-Path $stageDir 'hyperv-attachment.amd.dll') -Force

# --- 2. Outer loader (secure-chain) ---
$secureChainDir = Join-Path $RepoRoot 'secure-chain'
Invoke-BuildStep `
    -Label 'ib-loader (secure-chain --release --features resident-payload)' `
    -WorkDir $secureChainDir `
    -LogName '04-ib-loader' `
    -CargoArgs @('build', '--release', '--features', 'resident-payload')

# --- 3. Host tools (secure-chain\host) ---
$secureChainHostDir = Join-Path $RepoRoot 'secure-chain\host'
Invoke-BuildStep `
    -Label 'secure-chain host tools (--release --target x86_64-pc-windows-msvc)' `
    -WorkDir $secureChainHostDir `
    -LogName '05-secure-chain-host' `
    -CargoArgs @('build', '--release', '--target', 'x86_64-pc-windows-msvc')

# --- 4. Clean and assemble staged bundle folder ---
Write-Host ""
Write-Host ">> Assembling $DistDir" -ForegroundColor Magenta
if (Test-Path $DistDir) {
    Remove-Item $DistDir -Recurse -Force
}
New-Item -ItemType Directory -Force $DistDir | Out-Null

$artifactMap = @(
    @{ src = (Join-Path $BuildDir 'x86_64-unknown-uefi\release\ib-loader.efi');            dst = 'ib-loader.efi' }
    @{ src = (Join-Path $stageDir 'uefi-boot-ib-payload.efi');                             dst = 'uefi-boot-ib-payload.efi' }
    @{ src = (Join-Path $stageDir 'hyperv-attachment.dll');                                dst = 'hyperv-attachment.dll' }
    @{ src = (Join-Path $stageDir 'hyperv-attachment.amd.dll');                            dst = 'hyperv-attachment.amd.dll' }
    @{ src = (Join-Path $BuildDir 'x86_64-pc-windows-msvc\release\ib-install.exe');        dst = 'ib-install.exe' }
    @{ src = (Join-Path $BuildDir 'x86_64-pc-windows-msvc\release\ib-tcg-dump.exe');       dst = 'ib-tcg-dump.exe' }
)

foreach ($item in $artifactMap) {
    if (-not (Test-Path $item.src)) {
        throw "Missing expected build output: $($item.src)"
    }
    Copy-Item $item.src (Join-Path $DistDir $item.dst) -Force
}

# --- 5. Write STAGING-README.md ---
$stagingReadme = @'
# `palepale-v` Secure-Chain Staged Build Bundle (Phase H)

> **BUILD ARTIFACTS ONLY — NOT DEPLOYED OR SIGNED**
>
> This folder contains **unsigned compiled build artifacts only**. Nothing in this
> bundle has been Authenticode-signed, staged to the EFI System Partition (ESP),
> enrolled into MOK/NVRAM, or registered in BCD/firmware boot entries.
> Actual signing, MOK enrollment, and ESP staging are a **separate, explicit,
> consent-gated user step**.

---

## 1. File Roles

| File | Built From | Role |
|---|---|---|
| `ib-loader.efi` | `secure-chain` (`--release --features resident-payload`) | Outer UEFI loader (embeds `.sbat` for shim 16+). Drives the two-boot TCG 2.0 -> 1.2 transition, restores the backed-up `bootmgfw.efi`, wipes staged files, replays the recorded TCG event log into zeroed SHA-256 PCR0-PCR7 via TPM 2.0 CRB, installs a fake `EFI_TCG2_PROTOCOL`, clears MOK/SBAT/SSP NVRAM residue and restores TCG 2.0, hand-maps and runs `uefi-boot-ib-payload.efi` (keeping its pages resident on `EFI_SUCCESS`), then chain-loads `bootmgfw.efi`. |
| `uefi-boot-ib-payload.efi` | `crates/uefi-boot` (`--release --target x86_64-unknown-uefi --features ib-payload`) | `palepale-v` UEFI payload launched by `ib-loader.efi` (staged as `\ib-load.efi` at deploy time). Locates the ESP volume, initializes the runtime bump heap and identity page tables, loads and relocates `\ib-hva.dll` (and deletes `\ib-hva.dll` from the ESP immediately after reading), arms a one-shot Boot Services `StartImage` detour so `winload.efi` / `hvloader.dll` / Hyper-V hooks attach when `ib-loader.efi` starts `bootmgfw.efi`, and returns `EFI_SUCCESS` to `ib-loader.efi`. |
| `hyperv-attachment.dll` | `crates/hyperv-attachment` (`cargo build-hva-intel`, `hva-release`) | Ring -1 Intel VT-x (VMX) Hyper-V attachment payload for Intel CPUs (stage on the ESP root as `\ib-hva.dll` at deploy time; self-deleted by `uefi-boot-ib-payload.efi` after read). |
| `hyperv-attachment.amd.dll` | `crates/hyperv-attachment` (`cargo build-hva-amd`, `hva-release`) | Ring -1 AMD-V (SVM) Hyper-V attachment payload for AMD CPUs (stage on the ESP root as `\ib-hva.dll` at deploy time for AMD hosts; self-deleted by `uefi-boot-ib-payload.efi` after read). |
| `ib-install.exe` | `secure-chain/host/ib-install` (`--release --target x86_64-pc-windows-msvc`) | Host Windows CLI tool for the separate consent-gated deploy step: probes AMI `Setup` NVRAM writability, loads/generates an RSA-2048 MOK keypair, Authenticode-signs `ib-loader.efi` in pure Rust, writes `MokNew`/`MokAuth`, backs up `bootmgfw.efi`, and stages the chain on the ESP. |
| `ib-tcg-dump.exe` | `secure-chain/host/ib-tcg-dump` (`--release --target x86_64-pc-windows-msvc`) | Host Windows CLI TCG event-log recorder: reads the genuine platform TCG event log on a clean TCG 2.0 Windows boot (`Tbsi_Get_TCG_Log_Ex`), folds and self-verifies PCR0-PCR7, and writes `tcglog.ib`. |
| `STAGING-README.md` | Generated by `scripts/build-securechain-high.ps1` | Bundle inventory, combined boot sequence, required external inputs, and non-deployment notice. |

---

## 2. Combined Boot Order

```text
shim (MS-signed)
  -> MokManager (one-time consent)
  -> ib-loader.efi (MOK-signed)
  -> [boot1: TCG2.0->1.2 + reset;
      boot2: restore bootmgfw, replay recorded tcglog into zeroed SHA-256 PCRs,
             install fake EFI_TCG2_PROTOCOL]
  -> uefi-boot-ib-payload.efi (payload: arms winload/hvloader/Hyper-V hooks, returns)
  -> bootmgfw.efi
  -> Windows
```

- **Boot 1 (one-time physical-presence consent + TCG spec flip):** Microsoft-signed `shim` launches `MokManager` (`mmx64.efi`) for one-time MOK enrollment consent, then executes MOK-signed `ib-loader.efi`. `ib-loader.efi` reads `ib-config.bin`, sees the firmware TPM UEFI Spec Version set to TCG 2.0, flips it to TCG 1.2, and performs a cold reset while preserving staged files.
- **Boot 2 (replay, payload arming, and hooked Windows boot):** With TPM UEFI Spec Version at TCG 1.2, firmware leaves SHA-256 PCR0-PCR7 zeroed. `shim` runs MOK-signed `ib-loader.efi`, which restores genuine `bootmgfw.efi` (with timestamps), wipes staged artifacts, brings up uACPI + TPM 2.0 CRB, replays the recorded `tcglog.ib` into SHA-256 PCR0-PCR7, installs a fake `EFI_TCG2_PROTOCOL`, clears MOK/SBAT/SSP NVRAM residue and restores TCG 2.0, then hand-maps and invokes `uefi-boot-ib-payload.efi`. `uefi-boot-ib-payload.efi` initializes runtime memory, reads and deletes `\ib-hva.dll` (the ESP-staged `hyperv-attachment.dll` / `hyperv-attachment.amd.dll`), arms the one-shot `StartImage` hook, and returns `EFI_SUCCESS` (staying resident). `ib-loader.efi` then calls `LoadImage`/`StartImage` on the restored `bootmgfw.efi`, triggering the `bootmgfw` -> `winload` -> `hvloader` -> Hyper-V hook chain as Windows boots.

---

## 3. External Inputs Required Before Any Real Deploy

Per `docs/ARCHITECTURE.md` (Path C) and `docs/CONTRIBUTOR.md`, this build bundle does **not** include the following external / machine-specific inputs, which the user must supply separately before any real deployment:

1. **Red Hat `shim` + `MokManager` binaries (`shimx64.efi` and `mmx64.efi`):**
   - Obtain Microsoft-UEFI-CA-signed binaries from `https://github.com/rhboot/shim` releases (must be **shim 16+** matching `SHIM_LOCK` GUID `{605DAB50-E046-4300-ABB6-3DD810DD8B23}`).
2. **`ib-config.bin` (from `ib-config`):**
   - 14-byte configuration blob specifying the byte offset of the TPM UEFI Spec Version field inside the firmware `Setup` NVRAM variable (AMI Aptio default `0x1B`). Firmware UEFI Variable Runtime Protection must also be disabled in UEFI Setup.
3. **Recorded genuine TCG event log (`tcglog.ib`):**
   - Captured on the target machine during a clean, genuine TCG 2.0 Windows boot using `ib-tcg-dump.exe` from an elevated Administrator shell.

---

## 4. Safety & Deployment Boundary

- This bundle is **build artifacts only**: all binaries are unsigned, untouched by `ib-install.exe`, and reside outside the ESP.
- Rebuilding this folder (`scripts/build-securechain-high.ps1`) only compiles the Rust workspaces and copies outputs here; it never signs files, mounts the ESP, modifies BCD, writes NVRAM, or enrolls MOK keys.
- Performing an actual deployment requires an explicit, consent-gated user action once all external inputs in Section 3 are prepared and verified.
'@

$readmePath = Join-Path $DistDir 'STAGING-README.md'
[System.IO.File]::WriteAllText($readmePath, $stagingReadme + "`n", $utf8NoBom)

# --- 6. Print bundle manifest ---
Write-Host ""
Write-Host "=== Manifest: $DistDir ===" -ForegroundColor Green
Get-ChildItem $DistDir -File | Sort-Object Name | ForEach-Object {
    $hash = (Get-FileHash $_.FullName -Algorithm SHA256).Hash
    $isLow = icacls $_.FullName 2>$null | Select-String 'Mandatory Label\\Low'
    if ($isLow) {
        $lbl = 'LOW!'
    } else {
        $lbl = 'ok'
    }
    "{0,-28} {1,10:N0} B  {2}  [{3}]" -f $_.Name, $_.Length, $hash, $lbl
}
Write-Host ""
Write-Host "DONE (build + stage only; no signing, ESP, MOK, or boot changes performed)." -ForegroundColor Green
