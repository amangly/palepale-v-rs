#Requires -RunAsAdministrator
<#
.SYNOPSIS
    Clean-BCD uninstaller for the hyper-v-rs standalone UEFI boot chain.

.DESCRIPTION
    Idempotently removes any fallback BCD entry described as "hyper-v-rs (clean)"
    (or an explicitly supplied -Guid, e.g. for a reused \EFI\hyper-reV\uefi-boot-standalone.efi
    entry) and deletes <ESP>\EFI\hyper-reV\ (uefi-boot-standalone.efi and
    hyperv-attachment.dll). Microsoft's \EFI\Microsoft\Boot\bootmgfw.efi is NEVER modified.

.PARAMETER Guid
    Optional explicit BCD entry GUID (e.g. "{xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx}")
    to delete instead of auto-discovering fallback entries named "hyper-v-rs (clean)".

.PARAMETER EspLetter
    Unused drive letter for temporarily mounting the EFI System Partition (e.g. "Z:").
    Automatically chooses the highest unused letter (Z:..D:) if omitted.

.PARAMETER DryRun
    Print the exact commands without touching the ESP or BCD store.
#>
[CmdletBinding()]
param(
    [string]$Guid = "",
    [string]$EspLetter = "",
    [switch]$DryRun
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

$BcdDescription = "hyper-v-rs (clean)"
$LoaderRelPath  = "\EFI\hyper-reV\uefi-boot-standalone.efi"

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

if ([string]::IsNullOrWhiteSpace($EspLetter)) {
    $EspLetter = Get-UnusedDriveLetter
} elseif ($EspLetter -notmatch '^[A-Za-z]:$') {
    throw "Invalid -EspLetter '$EspLetter'. Expected format like 'Z:'."
}

$EspDir = "$EspLetter\EFI\hyper-reV"

if ($DryRun) {
    $displayGuid = if ([string]::IsNullOrWhiteSpace($Guid)) { "{guid}" } else { $Guid }
    Write-Host "=== DRY-RUN: Clean-BCD Uninstall Plan (no mutations performed) ==="
    Write-Host "  1. bcdedit /delete $displayGuid"
    Write-Host "  2. mountvol $EspLetter /S"
    Write-Host "  3. rmdir /S /Q $EspDir  (removes $LoaderRelPath and hyperv-attachment.dll)"
    Write-Host "  4. mountvol $EspLetter /D"
    Write-Host ""
    Write-Host "Note: Pre-existing firmware entries pointing to $LoaderRelPath are preserved unless passed via -Guid."
    Write-Host "Microsoft \EFI\Microsoft\Boot\bootmgfw.efi stays UNTOUCHED."
    exit 0
}

# Step 1: Delete matching BCD entry (idempotent if none present).
$targetGuids = New-Object System.Collections.Generic.List[string]
if (-not [string]::IsNullOrWhiteSpace($Guid)) {
    if ($Guid -notmatch '^\{[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}\}$') {
        throw "Invalid -Guid format '$Guid'."
    }
    $targetGuids.Add($Guid)
} else {
    foreach ($g in (Find-ExistingCleanBcdGuids)) {
        $targetGuids.Add($g)
    }
}

if ($targetGuids.Count -eq 0) {
    Write-Host "No BCD entries named '$BcdDescription' found (already clean)."
} else {
    foreach ($g in $targetGuids) {
        & bcdedit /delete $g
        if ($LASTEXITCODE -ne 0) {
            throw "bcdedit /delete $g failed (exit $LASTEXITCODE)"
        }
        Write-Host "Deleted BCD entry: $g"
    }
}

# Step 2-4: Mount ESP, remove \EFI\hyper-reV\, always unmount.
$mounted = $false
try {
    & mountvol $EspLetter /S
    if ($LASTEXITCODE -ne 0) {
        throw "mountvol $EspLetter /S failed (exit $LASTEXITCODE)"
    }
    $mounted = $true

    if (Test-Path -LiteralPath $EspDir) {
        Remove-Item -LiteralPath $EspDir -Recurse -Force
        Write-Host "Removed $EspDir from ESP."
    } else {
        Write-Host "$EspDir does not exist on ESP (already clean)."
    }
} finally {
    if ($mounted) {
        & mountvol $EspLetter /D | Out-Null
    }
}

Write-Host ""
Write-Host "=== Clean-BCD Uninstall Complete ==="
Write-Host "Microsoft bootmgfw : UNTOUCHED (\EFI\Microsoft\Boot\bootmgfw.efi)"
Write-Host "Verification command (read-only): bcdedit /enum firmware"
