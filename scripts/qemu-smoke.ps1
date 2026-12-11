<#
.SYNOPSIS
  Headless QEMU + OVMF smoke test for compiled x86_64 UEFI (.efi) images.

.DESCRIPTION
  Stages a chosen .efi image as \EFI\BOOT\BOOTX64.EFI inside an isolated
  virtual FAT ESP directory (default: C:\Users\Administrator\hvrs-qemu\esp),
  copies the OVMF variable store template to a writable scratch file, boots
  qemu-system-x86_64 headless under OVMF with serial and isa-debugcon capture,
  enforces a hard watchdog timeout, and prints the captured serial log.

  This script NEVER touches the host ESP, BCD, TPM, or MOK state.

.PARAMETER EfiPath
  Path to the compiled .efi binary to smoke-test.
  Defaults to C:\Users\Administrator\hyper-v-rs-dist\uefi-boot-standalone.efi.

.PARAMETER WorkDir
  Isolated scratch directory outside the Low-integrity repo workspace.
  Defaults to C:\Users\Administrator\hvrs-qemu.

.PARAMETER TimeoutSeconds
  Hard watchdog timeout in seconds before terminating QEMU. Defaults to 40.

.PARAMETER QemuPath
  Explicit path to qemu-system-x86_64.exe. Auto-detected from
  C:\Program Files\qemu\qemu-system-x86_64.exe when omitted.

.PARAMETER OvmfCode
  Explicit path to OVMF code pflash image (e.g. edk2-x86_64-code.fd).
  Auto-detected from QEMU's share\ directory when omitted.

.PARAMETER OvmfVars
  Explicit path to OVMF vars pflash template (e.g. edk2-i386-vars.fd).
  Auto-detected from QEMU's share\ directory when omitted.

.PARAMETER LogPrefix
  Prefix used for output files (<WorkDir>\serial-<LogPrefix>.log, etc.).
  Defaults to the .efi file's base name.

.PARAMETER ShowDebugConTail
  Number of trailing lines of the OVMF isa-debugcon log to display (default 0;
  set e.g. 40 to inspect firmware image-load diagnostics).

.EXAMPLE
  powershell -NoProfile -ExecutionPolicy Bypass -File scripts\qemu-smoke.ps1

.EXAMPLE
  powershell -NoProfile -ExecutionPolicy Bypass -File scripts\qemu-smoke.ps1 `
      -EfiPath C:\Users\Administrator\hyper-v-rs-securechain-dist\ib-loader.efi `
      -LogPrefix ibloader -TimeoutSeconds 40

.NOTES
  Windows PowerShell 5.1 compatible.
  For the TPM 2.0 CRB measured-boot path (swtpm + -tpmdev emulator), run under
  Linux or WSL2 where swtpm and TPM-enabled qemu-system-x86_64 are available:
    swtpm socket --tpm2 --tpmstate dir=tpmstate \
      --ctrl type=unixio,path=swtpm.sock \
      --flags not-need-init,startup-clear --daemon
    qemu-system-x86_64 ... \
      -chardev socket,id=chrtpm,path=swtpm.sock \
      -tpmdev emulator,id=tpm0,chardev=chrtpm \
      -device tpm-crb,tpmdev=tpm0
#>
[CmdletBinding()]
param(
    [string]$EfiPath = 'C:\Users\Administrator\hyper-v-rs-dist\uefi-boot-standalone.efi',
    [string]$WorkDir = 'C:\Users\Administrator\hvrs-qemu',
    [int]$TimeoutSeconds = 40,
    [string]$QemuPath = '',
    [string]$OvmfCode = '',
    [string]$OvmfVars = '',
    [string]$LogPrefix = '',
    [int]$ShowDebugConTail = 0
)

$ErrorActionPreference = 'Stop'

if (-not (Test-Path -LiteralPath $EfiPath)) {
    throw "EFI image not found: $EfiPath"
}
if ($TimeoutSeconds -lt 5) {
    throw "TimeoutSeconds must be at least 5 (got $TimeoutSeconds)"
}

# Resolve QEMU executable (prefer native C:\Program Files\qemu over Android SDK)
if ([string]::IsNullOrWhiteSpace($QemuPath)) {
    $defaultQemu = 'C:\Program Files\qemu\qemu-system-x86_64.exe'
    if (Test-Path -LiteralPath $defaultQemu) {
        $QemuPath = $defaultQemu
    } else {
        $cmd = Get-Command qemu-system-x86_64.exe -ErrorAction SilentlyContinue
        if ($null -ne $cmd) {
            $QemuPath = $cmd.Source
        }
    }
}
if ([string]::IsNullOrWhiteSpace($QemuPath) -or -not (Test-Path -LiteralPath $QemuPath)) {
    throw "qemu-system-x86_64.exe not found. Install via: winget install --id SoftwareFreedomConservancy.QEMU -e"
}

$qemuDir = Split-Path -Parent $QemuPath
$shareDir = Join-Path $qemuDir 'share'

if ([string]::IsNullOrWhiteSpace($OvmfCode)) {
    $codeCandidates = @(
        (Join-Path $shareDir 'edk2-x86_64-code.fd'),
        (Join-Path $shareDir 'OVMF_CODE.fd')
    )
    foreach ($cand in $codeCandidates) {
        if (Test-Path -LiteralPath $cand) {
            $OvmfCode = $cand
            break
        }
    }
}
if ([string]::IsNullOrWhiteSpace($OvmfVars)) {
    $varsCandidates = @(
        (Join-Path $shareDir 'edk2-i386-vars.fd'),
        (Join-Path $shareDir 'OVMF_VARS.fd')
    )
    foreach ($cand in $varsCandidates) {
        if (Test-Path -LiteralPath $cand) {
            $OvmfVars = $cand
            break
        }
    }
}

if ([string]::IsNullOrWhiteSpace($OvmfCode) -or -not (Test-Path -LiteralPath $OvmfCode)) {
    throw "OVMF code firmware not found (checked $shareDir). Pass -OvmfCode explicitly."
}
if ([string]::IsNullOrWhiteSpace($OvmfVars) -or -not (Test-Path -LiteralPath $OvmfVars)) {
    throw "OVMF vars template not found (checked $shareDir). Pass -OvmfVars explicitly."
}

if ([string]::IsNullOrWhiteSpace($LogPrefix)) {
    $LogPrefix = [System.IO.Path]::GetFileNameWithoutExtension($EfiPath)
}

$espDir    = Join-Path $WorkDir 'esp'
$espBoot   = Join-Path $espDir 'EFI\BOOT'
$bootEfi   = Join-Path $espBoot 'BOOTX64.EFI'
$varsCopy  = Join-Path $WorkDir ("vars-{0}.fd" -f $LogPrefix)
$serialLog = Join-Path $WorkDir ("serial-{0}.log" -f $LogPrefix)
$debugLog  = Join-Path $WorkDir ("debugcon-{0}.log" -f $LogPrefix)
$stderrLog = Join-Path $WorkDir ("qemu-{0}-stderr.log" -f $LogPrefix)

New-Item -ItemType Directory -Force -Path $espBoot | Out-Null
Copy-Item -LiteralPath $EfiPath -Destination $bootEfi -Force
Copy-Item -LiteralPath $OvmfVars -Destination $varsCopy -Force
Remove-Item -LiteralPath $serialLog, $debugLog, $stderrLog -ErrorAction SilentlyContinue

Write-Host "QEMU     : $QemuPath" -ForegroundColor Cyan
Write-Host "OVMFCode : $OvmfCode" -ForegroundColor Cyan
Write-Host "OVMFVars : $varsCopy (from $OvmfVars)" -ForegroundColor Cyan
Write-Host "EFI      : $EfiPath -> $bootEfi" -ForegroundColor Cyan
Write-Host "Serial   : $serialLog" -ForegroundColor Cyan
Write-Host "DebugCon : $debugLog" -ForegroundColor Cyan
Write-Host "Watchdog : ${TimeoutSeconds}s" -ForegroundColor Cyan

# Build a single properly quoted argument string for PS 5.1 Start-Process compatibility.
$argStr = ('-machine q35 -m 512 ' +
    '-drive "if=pflash,format=raw,readonly=on,file={0}" ' +
    '-drive "if=pflash,format=raw,file={1}" ' +
    '-drive "format=raw,file=fat:rw:{2}" ' +
    '-display none -net none ' +
    '-serial "file:{3}" ' +
    '-debugcon "file:{4}" -global isa-debugcon.iobase=0x402 ' +
    '-no-reboot') -f $OvmfCode, $varsCopy, $espDir, $serialLog, $debugLog

$proc = Start-Process -FilePath $QemuPath `
    -ArgumentList $argStr `
    -NoNewWindow `
    -PassThru `
    -RedirectStandardError $stderrLog

$exited = $proc.WaitForExit($TimeoutSeconds * 1000)
if (-not $exited) {
    Write-Host "Watchdog (${TimeoutSeconds}s) reached; stopping QEMU PID $($proc.Id)." -ForegroundColor Yellow
    try {
        $proc.Kill()
    } catch {
        # Process may have exited between WaitForExit and Kill
    }
    $proc.WaitForExit(5000) | Out-Null
} else {
    Write-Host "QEMU exited with code $($proc.ExitCode)." -ForegroundColor Green
}

if (Test-Path -LiteralPath $stderrLog) {
    $errText = Get-Content -LiteralPath $stderrLog -Raw
    if (-not [string]::IsNullOrWhiteSpace($errText)) {
        Write-Host "--- QEMU STDERR ---" -ForegroundColor Red
        Write-Output $errText
    }
}

Write-Host "--- SERIAL LOG ($serialLog) ---" -ForegroundColor Green
if (Test-Path -LiteralPath $serialLog) {
    $serialBytes = (Get-Item -LiteralPath $serialLog).Length
    Write-Host "($serialBytes bytes)" -ForegroundColor DarkGray
    Get-Content -LiteralPath $serialLog -Raw
} else {
    Write-Warning "Serial log was not created."
}

if ($ShowDebugConTail -gt 0 -and (Test-Path -LiteralPath $debugLog)) {
    Write-Host "--- DEBUGCON TAIL (last $ShowDebugConTail lines) ---" -ForegroundColor Green
    Get-Content -LiteralPath $debugLog | Select-Object -Last $ShowDebugConTail
}
