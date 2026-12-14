#Requires -RunAsAdministrator
<#
.SYNOPSIS
    Clean-BCD installer for the palepale-v standalone UEFI boot chain.

.DESCRIPTION
    Installs uefi-boot.efi (as \EFI\hyper-reV\uefi-boot-standalone.efi) and
    hyperv-attachment.dll into <ESP>\EFI\hyper-reV\, reuses any existing firmware
    BCD entry whose path already points to \EFI\hyper-reV\uefi-boot-standalone.efi
    (only falling back to creating "palepale-v (clean)" when none exists), and
    ensures hypervisorlaunchtype is auto. Microsoft's \EFI\Microsoft\Boot\bootmgfw.efi
    is NEVER modified or renamed.

.PARAMETER EfiPath
    Path to uefi-boot.efi (built with `cargo build-uefi --features standalone-boot`).

.PARAMETER HvaPath
    Path to hyperv_attachment.dll (or hyperv-attachment.dll).

.PARAMETER EspLetter
    Unused drive letter for temporarily mounting the EFI System Partition (e.g. "Z:").
    Automatically chooses the highest unused letter (Z:..D:) if omitted.

.PARAMETER BootOnce
    Also set `{fwbootmgr} bootsequence {guid}` so the next boot uses palepale-v
    once and automatically reverts to Windows Boot Manager on subsequent boots.

.PARAMETER DryRun
    Print the exact commands without touching the ESP or BCD store.
#>
[CmdletBinding()]
param(
    [string]$EfiPath = "",
    [string]$HvaPath = "",
    [string]$EspLetter = "",
    [switch]$BootOnce,
    [switch]$DryRun
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

$BcdDescription = "palepale-v (clean)"
$LoaderRelPath  = "\EFI\hyper-reV\uefi-boot-standalone.efi"
$HvaRelPath     = "\EFI\hyper-reV\hyperv-attachment.dll"

function Test-IsAdministrator {
    $id = [Security.Principal.WindowsIdentity]::GetCurrent()
    $pr = New-Object Security.Principal.WindowsPrincipal($id)
    return $pr.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
}

function Get-UnusedDriveLetter {
    $used = [System.Collections.Generic.HashSet[char]]::new()
    foreach ($d in [System.IO.DriveInfo]::GetDrives()) {
        [void]$used.Add([char]::ToUpperInvariant($d.Name[0]))
    }
    for ($code = [int][char]'Z'; $code -ge [int][char]'D'; $code--) {
        $ch = [char]$code
        if (-not $used.Contains($ch)) {
            return "${ch}:"
        }
    }
    throw "No unused drive letter available in D:..Z:."
}

function Find-ExistingBcdGuidsByPath {
    param([string]$TargetPath)
    $raw = (& bcdedit /enum all 2>&1 | Out-String)
    if ($LASTEXITCODE -ne 0) {
        throw "bcdedit /enum all failed (exit $LASTEXITCODE): $raw"
    }
    $guids = New-Object System.Collections.Generic.List[string]
    $currentGuid = $null
    $matched = $false

    foreach ($rawLine in ($raw -split "`r?`n")) {
        $line = $rawLine.Trim()
        if ([string]::IsNullOrWhiteSpace($line) -or ($line -match '^-+$')) {
            if ($matched -and $currentGuid -and -not $guids.Contains($currentGuid)) {
                $guids.Add($currentGuid)
            }
            $currentGuid = $null
            $matched = $false
            continue
        }
        $parts = $line -split '\s+', 2
        $key = $parts[0].Trim()
        $val = if ($parts.Count -eq 2) { $parts[1].Trim() } else { "" }
        if ($key -ieq 'identifier' -or ($null -eq $currentGuid -and $val -match '^\{[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}\}$')) {
            if ($matched -and $currentGuid -and -not $guids.Contains($currentGuid)) {
                $guids.Add($currentGuid)
            }
            $currentGuid = if ($val -match '^\{[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}\}$') { $val } else { $null }
            $matched = $false
            continue
        }
        if ($val -ieq $TargetPath) {
            $matched = $true
        }
    }
    if ($matched -and $currentGuid -and -not $guids.Contains($currentGuid)) {
        $guids.Add($currentGuid)
    }
    return $guids
}

function Find-ExistingCleanBcdGuids {
    $raw = (& bcdedit /enum all 2>&1 | Out-String)
    if ($LASTEXITCODE -ne 0) {
        throw "bcdedit /enum all failed (exit $LASTEXITCODE): $raw"
    }
    $guids = New-Object System.Collections.Generic.List[string]
    $currentGuid = $null
    $matched = $false

    foreach ($rawLine in ($raw -split "`r?`n")) {
        $line = $rawLine.Trim()
        if ([string]::IsNullOrWhiteSpace($line) -or ($line -match '^-+$')) {
            if ($matched -and $currentGuid -and -not $guids.Contains($currentGuid)) {
                $guids.Add($currentGuid)
            }
            $currentGuid = $null
            $matched = $false
            continue
        }
        if ($line -match '(\{[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}\})$') {
            if ($null -eq $currentGuid) {
                $currentGuid = $Matches[1]
            }
        }
        $parts = $line -split '\s+', 2
        if ($parts.Count -eq 2 -and $parts[1].Trim() -eq $BcdDescription) {
            $matched = $true
        }
    }
    if ($matched -and $currentGuid -and -not $guids.Contains($currentGuid)) {
        $guids.Add($currentGuid)
    }
    return $guids
}

if (-not $DryRun -and -not (Test-IsAdministrator)) {
    throw "Administrator privileges are required. Re-run from an elevated PowerShell prompt (or pass -DryRun)."
}

$scriptDir = Split-Path -Parent $MyInvocation.MyCommand.Path
$repoRoot  = Split-Path -Parent $scriptDir

if ([string]::IsNullOrWhiteSpace($EfiPath)) {
    $candidates = @(
        (Join-Path $repoRoot "target\x86_64-unknown-uefi\release\uefi-boot.efi"),
        (Join-Path $scriptDir "uefi-boot.efi")
    )
    $EfiPath = ($candidates | Where-Object { Test-Path $_ } | Select-Object -First 1)
    if (-not $EfiPath) { $EfiPath = $candidates[0] }
}

if ([string]::IsNullOrWhiteSpace($HvaPath)) {
    $candidates = @(
        (Join-Path $repoRoot "target\hva-release\hyperv_attachment.dll"),
        (Join-Path $scriptDir "hyperv-attachment.dll"),
        (Join-Path $scriptDir "hyperv_attachment.dll")
    )
    $HvaPath = ($candidates | Where-Object { Test-Path $_ } | Select-Object -First 1)
    if (-not $HvaPath) { $HvaPath = $candidates[0] }
}

if ([string]::IsNullOrWhiteSpace($EspLetter)) {
    $EspLetter = Get-UnusedDriveLetter
} elseif ($EspLetter -notmatch '^[A-Za-z]:$') {
    throw "Invalid -EspLetter '$EspLetter'. Expected format like 'Z:'."
}

$EspDir     = "$EspLetter\EFI\hyper-reV"
$LoaderDest = "$EspLetter$LoaderRelPath"
$HvaDest    = "$EspLetter$HvaRelPath"

# Read-only Secure Boot advisory
try {
    if (Confirm-SecureBootUEFI) {
        Write-Warning "Secure Boot is ENABLED on this host. An unsigned uefi-boot-standalone.efi will be rejected by UEFI firmware until Secure Boot is disabled or uefi-boot-standalone.efi is signed."
    }
} catch {
    # Ignore on non-UEFI or restricted environments
}

if ($DryRun) {
    Write-Host "=== DRY-RUN: Clean-BCD Install Plan (no mutations performed) ==="
    Write-Host "  1. mountvol $EspLetter /S"
    Write-Host "  2. mkdir $EspDir"
    Write-Host "  3. copy /Y `"$EfiPath`" `"$LoaderDest`""
    Write-Host "  4. copy /Y `"$HvaPath`" `"$HvaDest`""
    Write-Host "  5. [Reuse existing BCD entry matching $LoaderRelPath; fallback only:] bcdedit /copy {bootmgr} /d `"$BcdDescription`""
    Write-Host "  6. bcdedit /set {guid} path $LoaderRelPath"
    Write-Host "  7. bcdedit /set hypervisorlaunchtype auto"
    Write-Host "  8. mountvol $EspLetter /D"
    if ($BootOnce) {
        Write-Host "  9. bcdedit /set {fwbootmgr} bootsequence {guid}"
    }
    Write-Host ""
    Write-Host "Microsoft \EFI\Microsoft\Boot\bootmgfw.efi stays UNTOUCHED."
    Write-Host ""
    Write-Host "Rollback commands:"
    Write-Host "  bcdedit /delete {guid}"
    Write-Host "  mountvol $EspLetter /S"
    Write-Host "  rmdir /S /Q $EspDir"
    Write-Host "  mountvol $EspLetter /D"
    Write-Host "  (or run: .\scripts\unload-hyper-v-rs-bcd.ps1)"
    exit 0
}

if (-not (Test-Path -LiteralPath $EfiPath -PathType Leaf)) {
    throw "UEFI loader image not found: $EfiPath (run: cargo build-uefi --features standalone-boot)"
}
if (-not (Test-Path -LiteralPath $HvaPath -PathType Leaf)) {
    throw "HVA attachment DLL not found: $HvaPath (run: cargo build-hva-intel or cargo build-hva-amd)"
}

# Step 1-4: Mount ESP, stage standalone binaries under \EFI\hyper-reV\, always unmount.
$mounted = $false
try {
    & mountvol $EspLetter /S
    if ($LASTEXITCODE -ne 0) {
        throw "mountvol $EspLetter /S failed (exit $LASTEXITCODE)"
    }
    $mounted = $true

    if (-not (Test-Path -LiteralPath $EspDir)) {
        New-Item -ItemType Directory -Path $EspDir -Force | Out-Null
    }

    Copy-Item -LiteralPath $EfiPath -Destination $LoaderDest -Force
    Copy-Item -LiteralPath $HvaPath -Destination $HvaDest -Force
    Write-Host "Staged standalone binaries into $EspDir (bootmgfw.efi untouched)."
} finally {
    if ($mounted) {
        & mountvol $EspLetter /D | Out-Null
    }
}

# Step 5-7: Reuse existing BCD entry matching $LoaderRelPath first; secondary fallback by description; /copy only if none found.
$existingByPath = Find-ExistingBcdGuidsByPath -TargetPath $LoaderRelPath
if ($existingByPath.Count -gt 0) {
    $guid = $existingByPath[0]
    Write-Host "Reusing existing BCD entry matching '$LoaderRelPath': $guid"
} else {
    $existing = Find-ExistingCleanBcdGuids
    if ($existing.Count -gt 0) {
        $guid = $existing[0]
        Write-Host "Reusing existing fallback BCD entry '$BcdDescription': $guid"
    } else {
        $copyOut = (& bcdedit /copy '{bootmgr}' /d $BcdDescription 2>&1 | Out-String)
        if ($LASTEXITCODE -ne 0) {
            throw "bcdedit /copy {bootmgr} failed (exit $LASTEXITCODE): $copyOut"
        }
        if ($copyOut -notmatch '(\{[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}\})') {
            throw "Could not parse GUID from bcdedit /copy output: $copyOut"
        }
        $guid = $Matches[1]
        Write-Host "Created fallback BCD entry '$BcdDescription': $guid"
    }
}

& bcdedit /set $guid path $LoaderRelPath
if ($LASTEXITCODE -ne 0) {
    throw "bcdedit /set $guid path $LoaderRelPath failed (exit $LASTEXITCODE)"
}

& bcdedit /set hypervisorlaunchtype auto
if ($LASTEXITCODE -ne 0) {
    throw "bcdedit /set hypervisorlaunchtype auto failed (exit $LASTEXITCODE)"
}

if ($BootOnce) {
    & bcdedit /set '{fwbootmgr}' bootsequence $guid
    if ($LASTEXITCODE -ne 0) {
        throw "bcdedit /set {fwbootmgr} bootsequence $guid failed (exit $LASTEXITCODE)"
    }
    Write-Host "Scheduled one-shot next boot to $guid (auto-reverts after one boot)."
}

Write-Host ""
Write-Host "=== Clean-BCD Installation Complete ==="
Write-Host "BCD Entry GUID     : $guid"
Write-Host "Loader Path (ESP)  : $LoaderRelPath"
Write-Host "HVA Path (ESP)     : $HvaRelPath"
Write-Host "Microsoft bootmgfw : UNTOUCHED (\EFI\Microsoft\Boot\bootmgfw.efi)"
if (-not $BootOnce) {
    Write-Host ""
    Write-Host "To test on next boot only (auto-reverts):"
    Write-Host "  bcdedit /set {fwbootmgr} bootsequence $guid"
}
Write-Host ""
Write-Host "Rollback commands:"
Write-Host "  bcdedit /delete $guid"
Write-Host "  mountvol $EspLetter /S"
Write-Host "  rmdir /S /Q $EspDir"
Write-Host "  mountvol $EspLetter /D"
Write-Host "  (or run: .\scripts\unload-hyper-v-rs-bcd.ps1)"
