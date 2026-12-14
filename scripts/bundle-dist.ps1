<#
.SYNOPSIS
    Builds and assembles the plug-and-play palepale-v dist/ bundle.

.DESCRIPTION
    Reproducibly cleans dist/, builds all pure-Rust release artifacts (usermode,
    UEFI standalone loader, Intel HVA, AMD HVA, and loader-cli), copies the
    pre-built loader-gui.exe (never rebuilt here), copies the clean-BCD scripts,
    generates dist/README.md, and prints a SHA-256 manifest.

    SAFETY: Build and file-copy ONLY. This script NEVER runs install, deploy,
    boot_once, bcdedit, mountvol, or any EFI System Partition (ESP) operation.

.PARAMETER GuiExePath
    Path to the pre-built release loader-gui.exe. Defaults to
    C:\Users\Administrator\hvrs-gui-target\release\loader-gui.exe.

.PARAMETER LogDir
    Optional directory in which to save UTF-8 build logs per step.
#>
[CmdletBinding()]
param(
    [string]$GuiExePath = "C:\Users\Administrator\hvrs-gui-target\release\loader-gui.exe",
    [string]$LogDir = ""
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

$utf8NoBom = New-Object System.Text.UTF8Encoding($false)
try {
    [Console]::OutputEncoding = $utf8NoBom
} catch {
    # Non-interactive host without console handle
}

$scriptDir = Split-Path -Parent $MyInvocation.MyCommand.Path
$repoRoot  = Split-Path -Parent $scriptDir
$distDir   = Join-Path $repoRoot "dist"
$loaderWs  = Join-Path $repoRoot "tools\hyperv-rs-loader"

if (-not (Test-Path -LiteralPath $GuiExePath -PathType Leaf)) {
    throw "Pre-built GUI binary not found at '$GuiExePath'. Build it separately in the High-IL target before running bundle-dist.ps1."
}

if (-not [string]::IsNullOrWhiteSpace($LogDir)) {
    if (-not [System.IO.Path]::IsPathRooted($LogDir)) {
        $LogDir = Join-Path $repoRoot $LogDir
    }
    if (-not (Test-Path -LiteralPath $LogDir)) {
        New-Item -ItemType Directory -Path $LogDir -Force | Out-Null
    }
}

function Invoke-BuildStep {
    param(
        [Parameter(Mandatory = $true)][string]$StepName,
        [Parameter(Mandatory = $true)][string]$WorkingDirectory,
        [Parameter(Mandatory = $true)][string[]]$CargoArgs
    )

    $cmdDisplay = "cargo " + ($CargoArgs -join " ")
    Write-Host "==> [$StepName] ($WorkingDirectory): $cmdDisplay"

    $startUtc = [DateTime]::UtcNow
    $prevLocation = Get-Location
    $prevEap = $ErrorActionPreference
    $lines = New-Object System.Collections.Generic.List[string]
    $exitCode = -1

    try {
        Set-Location -LiteralPath $WorkingDirectory
        $ErrorActionPreference = "Continue"
        $rawOut = & cargo @CargoArgs 2>&1
        $exitCode = $LASTEXITCODE
        foreach ($item in $rawOut) {
            if ($null -ne $item) {
                $text = if ($item -is [System.Management.Automation.ErrorRecord]) {
                    $item.Exception.Message
                } else {
                    $item.ToString()
                }
                $lines.Add($text)
                Write-Host $text
            }
        }
    } finally {
        $ErrorActionPreference = $prevEap
        Set-Location -LiteralPath $prevLocation
    }

    $endUtc = [DateTime]::UtcNow

    if (-not [string]::IsNullOrWhiteSpace($LogDir)) {
        $logPath = Join-Path $LogDir "$StepName.log"
        $header = @(
            "step: $StepName"
            "cwd: $WorkingDirectory"
            "command: $cmdDisplay"
            "started_utc: $($startUtc.ToString('o'))"
            "finished_utc: $($endUtc.ToString('o'))"
            "exit_code: $exitCode"
            "--- output ---"
        )
        $content = (($header + $lines.ToArray()) -join "`n") + "`n"
        [System.IO.File]::WriteAllText($logPath, $content, $utf8NoBom)
    }

    if ($exitCode -ne 0) {
        throw "Build step '$StepName' failed with exit code $exitCode ($cmdDisplay)"
    }
}

function Copy-RequiredFile {
    param(
        [Parameter(Mandatory = $true)][string]$Source,
        [Parameter(Mandatory = $true)][string]$Destination
    )
    if (-not (Test-Path -LiteralPath $Source -PathType Leaf)) {
        throw "Expected artifact not found: $Source"
    }
    Copy-Item -LiteralPath $Source -Destination $Destination -Force
    Write-Host "    copied -> $Destination"
}

# 0. Clean dist/ first
Write-Host "==> Cleaning $distDir"
if (Test-Path -LiteralPath $distDir) {
    Remove-Item -LiteralPath $distDir -Recurse -Force
}
New-Item -ItemType Directory -Path $distDir -Force | Out-Null

# 1. Build usermode (release)
Invoke-BuildStep -StepName "01-build-usermode" -WorkingDirectory $repoRoot -CargoArgs @("build-usermode")
Copy-RequiredFile `
    -Source (Join-Path $repoRoot "target\release\hyper-v-rs.exe") `
    -Destination (Join-Path $distDir "hyper-v-rs.exe")

# 2. Build UEFI standalone loader (release)
Invoke-BuildStep -StepName "02-build-uefi-standalone" -WorkingDirectory $repoRoot -CargoArgs @("build-uefi", "--features", "standalone-boot")
Copy-RequiredFile `
    -Source (Join-Path $repoRoot "target\x86_64-unknown-uefi\release\uefi-boot.efi") `
    -Destination (Join-Path $distDir "uefi-boot-standalone.efi")

# 3. Build HVA Intel (release) -> capture BEFORE building AMD (same output path)
Invoke-BuildStep -StepName "03-build-hva-intel" -WorkingDirectory $repoRoot -CargoArgs @("build-hva-intel")
Copy-RequiredFile `
    -Source (Join-Path $repoRoot "target\hva-release\hyperv_attachment.dll") `
    -Destination (Join-Path $distDir "hyperv-attachment.dll")

# 4. Build HVA AMD (release) -> capture to hyperv-attachment.amd.dll
Invoke-BuildStep -StepName "04-build-hva-amd" -WorkingDirectory $repoRoot -CargoArgs @("build-hva-amd")
Copy-RequiredFile `
    -Source (Join-Path $repoRoot "target\hva-release\hyperv_attachment.dll") `
    -Destination (Join-Path $distDir "hyperv-attachment.amd.dll")

# 5. Build loader-cli (release)
Invoke-BuildStep -StepName "05-build-loader-cli" -WorkingDirectory $loaderWs -CargoArgs @("build", "--release", "-p", "loader-cli")
Copy-RequiredFile `
    -Source (Join-Path $loaderWs "target\release\loader-cli.exe") `
    -Destination (Join-Path $distDir "loader-cli.exe")

# 6. Copy pre-built GUI binary (never rebuilt by this script)
Write-Host "==> Copying pre-built GUI binary"
Copy-RequiredFile `
    -Source $GuiExePath `
    -Destination (Join-Path $distDir "hyper-v-rs-loader.exe")

# 7. Copy clean-BCD PowerShell scripts
Write-Host "==> Copying clean-BCD PowerShell scripts"
Copy-RequiredFile `
    -Source (Join-Path $scriptDir "load-hyper-v-rs-bcd.ps1") `
    -Destination (Join-Path $distDir "load-hyper-v-rs-bcd.ps1")
Copy-RequiredFile `
    -Source (Join-Path $scriptDir "unload-hyper-v-rs-bcd.ps1") `
    -Destination (Join-Path $distDir "unload-hyper-v-rs-bcd.ps1")

# 8. Write dist/README.md
Write-Host "==> Writing dist/README.md"
$readmeContent = @'
# palepale-v Clean-BCD Distribution Bundle

Plug-and-play release bundle for the `palepale-v` standalone UEFI loader, Ring -1 Hyper-V attachment, clean-BCD installer/CLI/GUI, and usermode REPL.

> **Research notice:** This is an authorized self-research tool intended solely for use on the user's own machine. It has not been hardware-validated beyond this host.

## Bundle Contents

| File | Description |
| --- | --- |
| `hyper-v-rs-loader.exe` | Glassmorphism GUI control panel (status light, Deploy & Reboot, Revert, embedded usermode REPL) |
| `loader-cli.exe` | Non-interactive clean-BCD detection, signature verification, and dry-run/plan CLI |
| `uefi-boot-standalone.efi` | Release standalone UEFI loader (`uefi-boot` built with `--features standalone-boot`) |
| `hyperv-attachment.dll` | Release Intel VMX Ring -1 Hyper-V attachment (default filename read by the standalone loader) |
| `hyperv-attachment.amd.dll` | Release AMD SVM Ring -1 Hyper-V attachment (for AMD hosts; stage as `hyperv-attachment.dll` on the ESP) |
| `hyper-v-rs.exe` | Release usermode CLI / REPL and hypercall probe (`--check`) |
| `load-hyper-v-rs-bcd.ps1` | PowerShell clean-BCD installer script (supports `-DryRun` and `-BootOnce`) |
| `unload-hyper-v-rs-bcd.ps1` | PowerShell clean-BCD uninstaller / rollback script (supports `-DryRun`) |
| `README.md` | This quick-start guide |

## Quick Start (GUI)

1. Ensure **Secure Boot is OFF** in UEFI firmware (required for the unsigned `uefi-boot-standalone.efi`).
2. Run **`hyper-v-rs-loader.exe` as Administrator (Elevated)**.
3. Review the host status light and signature checks in the GUI:
   - **Deploy & Reboot** — previews the exact clean-BCD plan, stages `\EFI\hyper-reV\uefi-boot-standalone.efi` + `hyperv-attachment.dll`, sets a one-shot `{fwbootmgr} bootsequence`, and reboots after explicit confirmation.
   - **Revert** — removes the fallback clean-BCD entry and `\EFI\hyper-reV\` from the ESP without touching Windows Boot Manager.
   - **Embedded Usermode REPL** — probes attachment status and runs `hyper-v-rs.exe` commands directly inside the window.

## Clean 2-Entry BCD Model

- Keeps a clean 2-entry firmware boot layout: **`palepale-v (clean)`** (pointing to `\EFI\hyper-reV\uefi-boot-standalone.efi`) alongside your untouched, safe **Windows Boot Manager** (`\EFI\Microsoft\Boot\bootmgfw.efi` is never modified or renamed).
- Automatically **reuses an existing firmware BCD entry** whose path is already `\EFI\hyper-reV\uefi-boot-standalone.efi` if present (only creating a fallback entry if none exists).
- Uses one-shot `{fwbootmgr} bootsequence` so the machine boots through the standalone loader **once** and **auto-reverts** to normal Windows on subsequent boots.
- **Secure Boot must be disabled** while booting the unsigned standalone EFI loader.

## Verify Live Attachment

After booting through the standalone loader, confirm the Ring -1 attachment is live from an elevated prompt:

```powershell
.\hyper-v-rs.exe --check
```

A live attachment responds to the presence hypercall with **`0x1337`** (exit code `0`).

## CLI Alternative (`loader-cli.exe`)

Read-only inspection and dry-run planning (add `--json` for machine-readable output, `--amd` on AMD hosts):

```powershell
.\loader-cli.exe detect
.\loader-cli.exe verify
.\loader-cli.exe plan-install
.\loader-cli.exe plan-uninstall
```

## PowerShell Scripts Alternative

Preview without modifying the ESP or BCD store:

```powershell
.\load-hyper-v-rs-bcd.ps1 -EfiPath .\uefi-boot-standalone.efi -HvaPath .\hyperv-attachment.dll -BootOnce -DryRun
.\unload-hyper-v-rs-bcd.ps1 -DryRun
```

To execute from an elevated PowerShell prompt (use `.\hyperv-attachment.amd.dll` on AMD hosts):

```powershell
.\load-hyper-v-rs-bcd.ps1 -EfiPath .\uefi-boot-standalone.efi -HvaPath .\hyperv-attachment.dll -BootOnce
```

To roll back:

```powershell
.\unload-hyper-v-rs-bcd.ps1
```
'@

$readmePath = Join-Path $distDir "README.md"
[System.IO.File]::WriteAllText($readmePath, ($readmeContent.TrimEnd("`r", "`n") + "`n"), $utf8NoBom)
Write-Host "    wrote -> $readmePath"

# 9. Print SHA-256 manifest
Write-Host ""
Write-Host "=== dist/ SHA-256 Manifest ==="
$files = Get-ChildItem -LiteralPath $distDir -File | Sort-Object Name
foreach ($f in $files) {
    $hash = (Get-FileHash -LiteralPath $f.FullName -Algorithm SHA256).Hash.ToLowerInvariant()
    Write-Host ("{0}  {1,12}  {2}" -f $hash, $f.Length, $f.Name)
}
Write-Host ("Total files: {0}" -f $files.Count)
