<#
.SYNOPSIS
  Isolated QEMU + OVMF Phase H P5 VM validation harness for the palepale-v
  insecure-boot chain (ib-loader.efi -> uefi-boot-ib-payload.efi -> HVA -> bootmgfw).

.DESCRIPTION
  Builds isolated FAT32 EFI System Partition raw disk images and OVMF NVRAM
  copies inside -WorkDir (default: C:\Users\Administrator\hvrs-p5-vm), stages:
    - \EFI\BOOT\BOOTX64.EFI            (ib-loader.efi)
    - \ib-config.bin                   (14-byte IBCONFIG v1, Setup offset 0x1b)
    - \ib-load.efi                     (uefi-boot-ib-payload.efi)
    - \ib-hva.dll                      (hyperv-attachment.dll or .amd.dll)
    - \tcglog.ib                       (generated via ib-tcg-dump.exe --log on a synthetic raw TCG2 log)
    - \ib-bootmgfw.efi                 (synthetic mock-bootmgfw.efi verifying CRC32 + live inline hook)
    - \EFI\Microsoft\Boot\{bootmgfw,mmx64,grubx64}.efi (synthetic placeholders)

  Executes three isolated VM scenarios (Secure Boot OFF, zero host mutation):
    1. Default OVMF NVRAM + ib-config.bin (verifies Config::parse and stock OVMF NoSetupVariable boundary).
    2. Full two-boot cycle (Intel HVA):
       - Pre-seeds synthetic AMI Setup[0x1b]=2 + MokListRT + SbatLevelRT into VM vars.fd
       - Boot 1: verifies Setup[0x1b] flip 2->1 + cold reset with staged ESP files preserved
       - Boot 2: verifies bootmgfw restore, 7 staged files wiped/deleted (incl. \ib-hva.dll),
         tcglog.ib Dump::parse, NVRAM residue deletion & Setup[0x1b] restore 1->2,
         hand-mapped uefi-boot-ib-payload.efi (resident-payload), live StartImage detour,
         valid EFI_BOOT_SERVICES CRC32, and live 14-byte Hook::create patch on mock-bootmgfw.efi.
    3. Full two-boot cycle (AMD HVA: hyperv-attachment.amd.dll).

  SAFETY: VM-ONLY. Never mounts/writes the host ESP, never runs bcdedit/mountvol,
  never touches host NVRAM/TPM/MOK/Secure Boot.

.NOTES
  Windows PowerShell 5.1 compatible.

  TPM 2.0 CRB + PCR-replay path (requires Linux or WSL2 with swtpm + TPM-enabled QEMU):
    Native Windows QEMU 11.1.0 (weilnetz.de) omits -tpmdev / tpm-crb because
    QEMU's tpm-emulator backend requires POSIX unixio SCM_RIGHTS sockets.
    To validate clean-vs-replayed PCR0-PCR7 identity under Linux/WSL2:

      # 1. Start swtpm 2.0 emulator
      mkdir -p tpmstate
      swtpm socket --tpm2 \
        --tpmstate dir=tpmstate \
        --ctrl type=unixio,path=swtpm.sock \
        --flags not-need-init,startup-clear --daemon

      # 2. Boot QEMU + OVMF with TPM 2.0 CRB attached (add to QEMU args):
      qemu-system-x86_64 -machine q35 -m 512 \
        -drive if=pflash,format=raw,readonly=on,file=/usr/share/OVMF/OVMF_CODE_4M.fd \
        -drive if=pflash,format=raw,file=vars.fd \
        -drive format=raw,file=esp-s2-intel.img \
        -chardev socket,id=chrtpm,path=swtpm.sock \
        -tpmdev emulator,id=tpm0,chardev=chrtpm \
        -device tpm-crb,tpmdev=tpm0 \
        -display none -net none -serial stdio -no-reboot

      # 3. Read resulting SHA-256 PCR0-PCR7 from swtpm (e.g. via swtpm_ioctl / tpm2-tools):
      #    Inside a booted Linux guest or against swtpm tcp/unix TCTI:
      #      tpm2_pcrread sha256:0,1,2,3,4,5,6,7
      #    Compare against the folded expected PCR0-PCR7 printed by ib-tcg-dump.
#>
[CmdletBinding()]
param(
    [string]$DistDir = 'C:\Users\Administrator\hyper-v-rs-securechain-dist',
    [string]$WorkDir = 'C:\Users\Administrator\hvrs-p5-vm',
    [string]$EvidenceDir = '',
    [ValidateSet('intel', 'amd', 'both')]
    [string]$HvaArch = 'both',
    [int]$TimeoutSeconds = 35,
    [string]$QemuPath = '',
    [string]$OvmfCode = '',
    [string]$OvmfVars = '',
    [switch]$SkipHelperBuild
)

$ErrorActionPreference = 'Stop'

if ([string]::IsNullOrWhiteSpace($EvidenceDir)) {
    $repoRoot = Split-Path -Parent $PSScriptRoot
    $EvidenceDir = Join-Path $repoRoot 'target\neon-p5-vm'
}

if (-not (Test-Path -LiteralPath $DistDir)) {
    throw "Securechain dist directory not found: $DistDir"
}

if ([string]::IsNullOrWhiteSpace($QemuPath)) {
    $defaultQemu = 'C:\Program Files\qemu\qemu-system-x86_64.exe'
    if (Test-Path -LiteralPath $defaultQemu) {
        $QemuPath = $defaultQemu
    } else {
        $cmd = Get-Command qemu-system-x86_64.exe -ErrorAction SilentlyContinue
        if ($null -ne $cmd) { $QemuPath = $cmd.Source }
    }
}
if ([string]::IsNullOrWhiteSpace($QemuPath) -or -not (Test-Path -LiteralPath $QemuPath)) {
    throw "Mainline qemu-system-x86_64.exe not found at C:\Program Files\qemu\qemu-system-x86_64.exe"
}

$shareDir = Join-Path (Split-Path -Parent $QemuPath) 'share'
if ([string]::IsNullOrWhiteSpace($OvmfCode)) {
    $OvmfCode = Join-Path $shareDir 'edk2-x86_64-code.fd'
}
if ([string]::IsNullOrWhiteSpace($OvmfVars)) {
    $OvmfVars = Join-Path $shareDir 'edk2-i386-vars.fd'
}
if (-not (Test-Path -LiteralPath $OvmfCode)) { throw "OVMF code image not found: $OvmfCode" }
if (-not (Test-Path -LiteralPath $OvmfVars)) { throw "OVMF vars image not found: $OvmfVars" }

$python = (Get-Command python -ErrorAction SilentlyContinue | Select-Object -ExpandProperty Source)
if ([string]::IsNullOrWhiteSpace($python)) {
    throw "python not found on PATH (required for FAT32 ESP builder and VM harness)"
}

New-Item -ItemType Directory -Force -Path $WorkDir, $EvidenceDir | Out-Null

Write-Host "QEMU     : $QemuPath" -ForegroundColor Cyan
Write-Host "OVMFCode : $OvmfCode" -ForegroundColor Cyan
Write-Host "OVMFVars : $OvmfVars" -ForegroundColor Cyan
Write-Host "DistDir  : $DistDir" -ForegroundColor Cyan
Write-Host "WorkDir  : $WorkDir" -ForegroundColor Cyan
Write-Host "Evidence : $EvidenceDir" -ForegroundColor Cyan
Write-Host "HvaArch  : $HvaArch" -ForegroundColor Cyan

# Check TPM backend availability (expected unavailable on native Windows QEMU)
$tpmProbe = & $QemuPath -tpmdev help 2>&1
if ($LASTEXITCODE -ne 0) {
    Write-Host "TPM Probe: native Windows QEMU lacks -tpmdev/tpm-crb ($($tpmProbe -join ' ')); running non-TPM Phase H VM validation." -ForegroundColor Yellow
}

$genScript = Join-Path $WorkDir 'gen_inputs.py'
$runScript = Join-Path $WorkDir 'run_vm_suite.py'
if (-not (Test-Path -LiteralPath $genScript) -or -not (Test-Path -LiteralPath $runScript)) {
    throw "Expected harness scripts under $WorkDir (gen_inputs.py, fat32_esp.py, run_vm_suite.py)."
}

if (-not $SkipHelperBuild) {
    Write-Host "`n[1/3] Generating synthetic ib-config.bin + tcglog.ib (via ib-tcg-dump.exe --log)..." -ForegroundColor Green
    & $python $genScript
    if ($LASTEXITCODE -ne 0) { throw "gen_inputs.py failed with exit code $LASTEXITCODE" }

    Write-Host "`n[2/3] Compiling VM-only UEFI helpers (mock-bootmgfw, nvram-seeder, nvram-inspector)..." -ForegroundColor Green
    $artDir = Join-Path $WorkDir 'artifacts'
    $helpers = @(
        @('mock_bootmgfw.rs',   'mock-bootmgfw.efi'),
        @('nvram_seeder.rs',    'nvram-seeder.efi'),
        @('nvram_inspector.rs', 'nvram-inspector.efi')
    )
    foreach ($h in $helpers) {
        $src = Join-Path $WorkDir $h[0]
        $dst = Join-Path $artDir $h[1]
        & rustc --edition 2024 --target x86_64-unknown-uefi -C opt-level=s -C panic=abort $src -o $dst
        if ($LASTEXITCODE -ne 0) { throw "rustc failed for $src (exit $LASTEXITCODE)" }
    }
}

Write-Host "`n[3/3] Running isolated QEMU + OVMF VM suite..." -ForegroundColor Green
$env:HVRS_P5_QEMU = $QemuPath
$env:HVRS_P5_OVMF_CODE = $OvmfCode
$env:HVRS_P5_OVMF_VARS = $OvmfVars
$env:HVRS_P5_DIST_DIR = $DistDir
$env:HVRS_P5_WORK_DIR = $WorkDir
$env:HVRS_P5_HVA_ARCH = $HvaArch
$env:HVRS_P5_TIMEOUT = [string]$TimeoutSeconds

& $python $runScript
if ($LASTEXITCODE -ne 0) { throw "run_vm_suite.py failed with exit code $LASTEXITCODE" }

# Copy captured serial/debugcon logs and summary into EvidenceDir
$runsDir = Join-Path $WorkDir 'runs'
$artDir  = Join-Path $WorkDir 'artifacts'
Copy-Item -Path (Join-Path $runsDir 'serial-*.log') -Destination $EvidenceDir -Force
Copy-Item -Path (Join-Path $runsDir 'debugcon-*.log') -Destination $EvidenceDir -Force
Copy-Item -Path (Join-Path $runsDir 'run-summary.json') -Destination $EvidenceDir -Force
Copy-Item -Path (Join-Path $artDir 'ib-tcg-dump.log') -Destination $EvidenceDir -Force

Write-Host "`nDone. Captured logs archived in $EvidenceDir" -ForegroundColor Green
