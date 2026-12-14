# hyper-v-rs Distribution (`dist/`)

## What the App Does

`loader-gui.exe` is the self-contained Windows desktop GUI and CLI control panel for `hyper-v-rs`. It embeds all 8 verified companion artifacts (`jonas_dxe_rust.efi`, `uefi-boot-standalone.efi`, Intel/AMD `hyperv-attachment` DLLs, `palepale-v-rs.exe`, `FPTW64.exe`, and the clean-BCD PowerShell scripts), provides a one-click firmware + ESP setup flow, and includes an embedded usermode probe (`--check`) and interactive REPL. The standalone builds and scripts are also shipped alongside `loader-gui.exe` in this folder and verified in `SHA256SUMS.txt`.

## One-Click Flow

1. Run **`loader-gui.exe`** with no arguments to open the control panel.
2. Click **Setup**, review the dry-run preview in the confirmation modal, and confirm **Confirm Setup All**.
3. The app runs five ordered steps and stops immediately if any step fails:
   1. Verify embedded artifacts, SHA-256 checksums, and PE32+ headers.
   2. Dump the live BIOS region (saving an untouched backup) and patch the target DXE Firmware Volume in-process to insert `jonas_dxe_rust.efi`.
   3. Write the patched BIOS region with the embedded `FPTW64.exe`, read it back, and verify byte-for-byte equality.
   4. Stage the UEFI payload (`\EFI\BOOT\jonas.efi`) and hypervisor attachment onto the EFI System Partition, removing any stale `\EFI\BOOT\jonas.cnt` (leaving `\EFI\Microsoft\Boot\bootmgfw.efi` untouched).
   5. Reboot the system.

Use **Undo** in the GUI to remove staged ESP/BCD files (`bootmgfw.efi` stays untouched), or run CLI subcommands such as `.\loader-gui.exe self-check` and `.\loader-gui.exe --help`.

## Required State

- **Elevated Administrator (High integrity):** `loader-gui.exe` must run elevated as Administrator at High integrity to dump/write the BIOS region, mount and stage files on the EFI System Partition, query firmware/BCD state, and initiate reboot. If launched without High-integrity elevation, it attempts to stage a SHA-256-verified copy to `%LOCALAPPDATA%\hyper-v-rs-loader\` and relaunch elevated via UAC (`runas`).

## Firmware Writeability Note

- Step 3 (writing the BIOS region with `FPTW64.exe`) **only succeeds when the SPI BIOS region is writable on this board** (not locked by Intel Flash Descriptor permissions, `BIOS_CNTL`/`BLE`/`SMM_BWP`, or PRx protected-range registers). If the BIOS region is write-protected on the target motherboard, Step 3 aborts cleanly and neither ESP staging nor reboot is performed.
