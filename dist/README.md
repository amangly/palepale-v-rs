# hyper-v-rs Single-Executable Distribution (`dist/`)

Self-contained Windows release bundle for `hyper-v-rs`: **one executable** (`hyper-v-rs-loader.exe`) with both the desktop GUI and full CLI front-end merged, carrying all verified companion binaries and scripts inside the executable itself.

> **Research notice:** This is an authorized self-research tool intended solely for use on the user's own machine. All embedded companion binaries are unsigned local build outputs.

## Bundle Contents

| File | Description |
| --- | --- |
| `hyper-v-rs-loader.exe` | Self-contained GUI + CLI executable (embeds standalone UEFI loader, Intel/AMD HVA DLLs, `hyper-v-rs.exe` usermode probe/REPL, clean-BCD PowerShell scripts, and Phase H Secure-Chain companion binaries) |
| `README.md` | This quick-start guide |

No sibling `.efi`, `.dll`, `.exe`, or `.ps1` files are required alongside `hyper-v-rs-loader.exe`.

## Quick Start (GUI Mode — No Arguments)

1. Ensure **Secure Boot is OFF** in UEFI firmware for the unsigned standalone loader.
2. Launch **`hyper-v-rs-loader.exe`** with no arguments.
   - If the process starts at **High** integrity with Administrator elevation, it proceeds immediately.
   - If the process starts at **Low** or **Medium** integrity (for example, because `dist\` carries an inherited `Mandatory Label\Low Mandatory Level:(OI)(CI)` NTFS label), `hyper-v-rs-loader.exe` automatically stages a SHA-256-verified copy to `%LOCALAPPDATA%\hyper-v-rs-loader\hyper-v-rs-loader.exe` (shedding the Low label) and relaunches it elevated via UAC (`runas`, guarded by `HVRS_ELEVATED=1` / `--hvrs-elevated`).
   - Optional in-place one-liner (run in an elevated Administrator shell to strip the Low label on the current file): `icacls .\hyper-v-rs-loader.exe /setintegritylevel High`. Note that the `dist\` directory keeps `(OI)(CI)` Low mandatory inheritance, so rebuilt binaries re-inherit Low; built-in self-elevation is the durable fix.
3. Inside the GUI:
   - **Deploy & Reboot** — previews the exact clean-BCD plan from the embedded verified binaries, stages `\EFI\hyper-reV\uefi-boot-standalone.efi` + `hyperv-attachment.dll`, sets a one-shot `{fwbootmgr} bootsequence`, and reboots after explicit confirmation. Microsoft's `\EFI\Microsoft\Boot\bootmgfw.efi` is never modified. **Requires Secure Boot OFF** (standalone loader is unsigned).
   - **Deploy Secure-Chain & Reboot** — the Secure-Boot-**ON** insecure-boot chain (shim → MOK → `ib-loader` → `uefi-boot-ib-payload` → restored `bootmgfw`, with TPM PCR0–7 replay). Runs a mandatory dry-run preview + prerequisite panel, requires typing **`DEPLOY`** to confirm, then drives the embedded `ib-tcg-dump.exe` (captures this machine's `tcglog.ib`) + `ib-install.exe` (MOK-signs `ib-loader`, stages the chain onto the ESP), copies the HVA to `\ib-hva.dll`, sets a one-shot next boot, and reboots. **Prerequisites (preview panel must be all-green): elevated/High, Secure Boot ON, TPM 2.0, AMI `Setup` offset, a `tcglog.ib` captured on this machine, Microsoft-signed `shimx64.efi` + `mmx64.efi` present in the dist dir (not embedded — supply shim 15.8), and the companion binaries.** On the reboot you must physically enroll the MOK at the MokManager screen (password `1234`). On any staging failure it restores `bootmgfw` and, when it cannot, tells you to run revert — keep recovery media ready. CLI exposes read-only `sc-detect` / `sc-plan-install` / `sc-plan-revert` only; armed execution is GUI-gated.
   - **Revert** — removes the fallback clean-BCD entry and `\EFI\hyper-reV\` from the ESP.
   - **Probe (--check) / Usermode REPL** — stages the embedded `hyper-v-rs.exe` to a hash-verified temporary path and runs presence probing (`0x1337`) or interactive REPL commands directly in the window.

## CLI Mode (With Arguments)

Pass any subcommand to run in CLI mode (add `--json` for machine-readable output, `--amd` on AMD hosts):

```powershell
.\hyper-v-rs-loader.exe --help
.\hyper-v-rs-loader.exe self-check
.\hyper-v-rs-loader.exe detect
.\hyper-v-rs-loader.exe verify
.\hyper-v-rs-loader.exe status
.\hyper-v-rs-loader.exe plan-install
.\hyper-v-rs-loader.exe plan-uninstall
.\hyper-v-rs-loader.exe sc-detect
.\hyper-v-rs-loader.exe sc-plan-install
.\hyper-v-rs-loader.exe sc-plan-revert
```

To inspect the embedded clean-BCD PowerShell script text (read-only):

```powershell
.\hyper-v-rs-loader.exe print-script load
.\hyper-v-rs-loader.exe print-script unload
```
