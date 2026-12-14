# palepale-v-rs

`palepale-v-rs` is a Windows Hyper-V memory introspection stack ported to Rust from [noahware/hyper-reV](https://github.com/noahware/hyper-reV). Its self-contained desktop app (`dist/loader-gui.exe`, displayed as `palepale-v`) embeds all required payloads.

## How to Run

1. Run `.\dist\loader-gui.exe` and accept the UAC prompt if asked (if already live, click **`‹ Setup`** to open **Setup**).
2. Click **SETUP** to run a dry-run preview in **OUTPUT**.
3. Review the preview, then click **RUN** within 15 seconds to apply setup.
4. To remove staged ESP and BCD files later, click **UNDO**, review **OUTPUT**, then click **RUN** (SPI BIOS rollback is manual using the `%TEMP%` backup).

## What One-Click Setup Does

- Verifies embedded payload SHA-256 checksums and PE32+ headers.
- Dumps the live SPI BIOS region, saves an untouched backup in `%TEMP%`, and patches the DXE firmware volume.
- Writes the patched BIOS region to SPI flash and verifies a byte-for-byte readback match.
- Stages the UEFI loader and Hyper-V attachment on the EFI System Partition without modifying Windows Boot Manager.
- Schedules a Windows reboot; any failed step aborts immediately before later steps run.

## Requirements

- 64-bit UEFI Windows (`x86_64`) with Hyper-V enabled and an accessible EFI System Partition.
- Elevated Administrator (High integrity) privileges.
- A writable Intel SPI BIOS region (if write-protected, setup stops before ESP staging or reboot).

## Licence and Attribution

MIT ([`Cargo.toml`](Cargo.toml) and [`tools/hyperv-rs-loader/`](tools/hyperv-rs-loader/)); third-party and font notices live in [`dist/NOTICE.txt`](dist/NOTICE.txt), [`dist/Outfit-OFL.txt`](dist/Outfit-OFL.txt), and [`dist/Oxanium-OFL.txt`](dist/Oxanium-OFL.txt); vendored licences live in [`secure-chain/LICENSE-MIT`](secure-chain/LICENSE-MIT), [`secure-chain/LICENSE-APACHE`](secure-chain/LICENSE-APACHE), and [`secure-chain/third-party/uacpi/LICENSE`](secure-chain/third-party/uacpi/LICENSE).
