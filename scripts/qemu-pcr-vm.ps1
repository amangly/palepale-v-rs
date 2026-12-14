<#
.SYNOPSIS
  Isolated WSL2 + swtpm 2.0 + QEMU (tpm-crb) + OVMF measured-boot PCR 0-7
  replay comparison harness for palepale-v Phase H.

.DESCRIPTION
  Runs strictly inside isolated QEMU VMs hosted inside WSL2 Ubuntu (distro:
  hvrs-pcr-ubuntu) with an emulated swtpm 2.0 CRB TPM device attached:
    - BASELINE (clean boot, direct swtpm):
        Boots OVMF (edk2-x86_64-code.fd, Tcg2Pei/Tcg2Dxe active) + mock-bootmgfw-pcr.efi
        with zero ib-loader / zero replay; captures live SHA-256 PCR 0-7 (both in-guest
        via EFI_TCG2_PROTOCOL.SubmitCommand(TPM2_PCR_Read) and externally via host
        tpm2_pcrread against swtpm volatile state) and dumps the real OVMF crypto-agile
        TCG2 event log (\captured-tcglog.bin -> baseline-tcglog.bin).
    - IB-TCG-DUMP:
        Runs production ib-tcg-dump.exe --log baseline-tcglog.bin tcglog-from-baseline.ib
        and verifies folded SHA-256 PCR 0-7 == BASELINE PCR 0-7.
    - REPLAY A (Phase H Boot 1 -> Boot 2, AMI TCG-1.2-equivalent Boot 2):
        Seeds synthetic AMI Setup[0x1b]=2 + MokListRT + SbatLevelRT into VM vars.fd,
        runs Boot 1 (Setup[0x1b]: 2->1 + cold reset), then runs Boot 2 with
        tcg12_boot2_bridge.py emulating AMI firmware's TCG 1.2 SHA-1-only Boot-2
        measurements (leaving SHA-256 PCR 0-7 zeroed before ib-loader.efi runs, while
        passing 100% of ib-loader.efi's CRB commands verbatim to real swtpm).
        Executes full ib-loader.efi -> CRB replay -> EFI_TCG2_PROTOCOL displacement ->
        uefi-boot-ib-payload.efi -> \ib-hva.dll -> StartImage detour -> mock-bootmgfw-pcr.efi,
        captures PCR 0-7 (in-guest + host tpm2_pcrread) and served TCG2 event log, and
        verifies byte-exact equality with BASELINE.
    - REPLAY B (Phase H Boot 1 -> Boot 2, direct stock OVMF, NO bridge):
        Honest negative/divergence control connecting QEMU directly to swtpm on Boot 2.
        Demonstrates real EFI_TCG2_PROTOCOL displacement (1 of 1) and measures exact
        SHA-256 PCR 0-7 divergence when firmware ignores AMI Setup[0x1b]=1.

  SAFETY: 100% VM-ONLY. Never modifies host firmware, real TPM, NVRAM, MOK,
  Secure Boot, real ESP, or BCD. Never reboots the host.

.NOTES
  Windows PowerShell 5.1 compatible.
  Prerequisites:
    - WSL2 distro `hvrs-pcr-ubuntu` with `swtpm`, `swtpm-tools`, `qemu-system-x86`,
      `ovmf`, `tpm2-tools`, `python3` installed.
    - Production Phase H bundle in `-DistDir` (default: C:\Users\Administrator\hyper-v-rs-securechain-dist).
    - VM work scripts in `-WorkDir` (default: C:\Users\Administrator\hvrs-pcr-vm).
#>
[CmdletBinding()]
param(
    [string]$DistDir = 'C:\Users\Administrator\hyper-v-rs-securechain-dist',
    [string]$WorkDir = 'C:\Users\Administrator\hvrs-pcr-vm',
    [string]$EvidenceDir = '',
    [string]$WslDistro = 'hvrs-pcr-ubuntu',
    [switch]$SkipHelperBuild
)

$ErrorActionPreference = 'Stop'

if ([string]::IsNullOrWhiteSpace($EvidenceDir)) {
    $repoRoot = Split-Path -Parent $PSScriptRoot
    $EvidenceDir = Join-Path $repoRoot 'target\neon-pcr-vm'
}

$wslExe = 'C:\Program Files\WSL\wsl.exe'
if (-not (Test-Path -LiteralPath $wslExe)) {
    $cmd = Get-Command wsl.exe -ErrorAction SilentlyContinue
    if ($null -eq $cmd) { throw "wsl.exe not found; install WSL2 first." }
    $wslExe = $cmd.Source
}

if (-not (Test-Path -LiteralPath $DistDir)) {
    throw "Securechain dist directory not found: $DistDir"
}

$runPy = Join-Path $WorkDir 'run_pcr_comparison.py'
$bridgePy = Join-Path $WorkDir 'tcg12_boot2_bridge.py'
if (-not (Test-Path -LiteralPath $runPy) -or -not (Test-Path -LiteralPath $bridgePy)) {
    throw "Expected harness scripts under $WorkDir (run_pcr_comparison.py, tcg12_boot2_bridge.py, fat32_esp.py)."
}

$artDir = Join-Path $WorkDir 'artifacts'
$runsDir = Join-Path $WorkDir 'runs'
New-Item -ItemType Directory -Force -Path $artDir, $runsDir, $EvidenceDir | Out-Null

Write-Host "WSL      : $wslExe (distro=$WslDistro)" -ForegroundColor Cyan
Write-Host "DistDir  : $DistDir" -ForegroundColor Cyan
Write-Host "WorkDir  : $WorkDir" -ForegroundColor Cyan
Write-Host "Evidence : $EvidenceDir" -ForegroundColor Cyan

# Stage fresh copies of production binaries + 14-byte synthetic ib-config.bin
foreach ($f in @('ib-loader.efi', 'uefi-boot-ib-payload.efi', 'hyperv-attachment.dll', 'hyperv-attachment.amd.dll', 'ib-tcg-dump.exe')) {
    Copy-Item -LiteralPath (Join-Path $DistDir $f) -Destination (Join-Path $artDir $f) -Force
}
$cfgBytes = [byte[]](0x49,0x42,0x43,0x4F,0x4E,0x46,0x49,0x47, 0x01,0x00,0x00,0x00, 0x1B,0x00)
[System.IO.File]::WriteAllBytes((Join-Path $artDir 'ib-config.bin'), $cfgBytes)

if (-not $SkipHelperBuild) {
    Write-Host "`n[1/2] Compiling VM-only UEFI helpers (mock-bootmgfw-pcr, nvram-seeder, nvram-inspector)..." -ForegroundColor Green
    $helpers = @(
        @('mock_bootmgfw_pcr.rs', 'mock-bootmgfw-pcr.efi'),
        @('nvram_seeder.rs',      'nvram-seeder.efi'),
        @('nvram_inspector.rs',   'nvram-inspector.efi')
    )
    foreach ($h in $helpers) {
        $src = Join-Path $WorkDir $h[0]
        $dst = Join-Path $artDir $h[1]
        & rustc --edition 2024 --target x86_64-unknown-uefi -C opt-level=s -C panic=abort $src -o $dst
        if ($LASTEXITCODE -ne 0) { throw "rustc failed for $src (exit $LASTEXITCODE)" }
    }
}

Write-Host "`n[2/2] Running WSL2 + swtpm + QEMU (tpm-crb) + OVMF PCR 0-7 replay comparison..." -ForegroundColor Green
$runLog = Join-Path $EvidenceDir '10-pcr-comparison-run.log'
$wslPyPath = '/mnt/' + $WorkDir.Substring(0, 1).ToLower() + ($WorkDir.Substring(2) -replace '\\', '/') + '/run_pcr_comparison.py'

$prevEap = $ErrorActionPreference
$ErrorActionPreference = 'Continue'
$out = & $wslExe -d $WslDistro -u root -- python3 $wslPyPath 2>&1
$rc = $LASTEXITCODE
$ErrorActionPreference = $prevEap

$lines = New-Object System.Collections.Generic.List[string]
$lines.Add("EXIT_CODE: $rc")
foreach ($l in $out) { $lines.Add($l.ToString()) }
[System.IO.File]::WriteAllLines($runLog, $lines, (New-Object System.Text.UTF8Encoding($false)))

if ($rc -ne 0) {
    throw "WSL2 PCR comparison failed with exit code $rc (see $runLog)"
}

# Archive captured serial logs, tpm2_pcrread dumps, event logs, bridge stats, and comparison JSON
foreach ($pat in @('serial-*.log', 'tpm2-pcrread-*.log', 'ib-tcg-dump-baseline.log', 'bridge-stats-*.json', 'pcr-comparison-result.json', 'baseline-tcglog.bin', 'replay-a-tcglog.bin', 'replay-a-tcg12-tcglog.bin', 'replay-b-tcglog.bin', 'tcglog-from-baseline.ib')) {
    Get-ChildItem -Path (Join-Path $runsDir $pat) -ErrorAction SilentlyContinue | ForEach-Object {
        Copy-Item -LiteralPath $_.FullName -Destination (Join-Path $EvidenceDir $_.Name) -Force
    }
}

Write-Host "`nDone. Archived PCR comparison evidence in $EvidenceDir" -ForegroundColor Green
Get-Content -LiteralPath $runLog | Select-Object -Last 20
