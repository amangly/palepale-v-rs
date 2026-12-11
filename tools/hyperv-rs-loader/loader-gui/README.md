# `loader-gui` — Glassmorphism Control Panel & Usermode REPL for `hyper-v-rs`

Standalone Rust 2024 desktop app built with [`gpui`](https://crates.io/crates/gpui) (`0.2.2`) over [`../loader-core`](../loader-core).

## Launch Requirement (Automatic High-Integrity Self-Elevation)

> **Self-elevating startup:** `hyper-v-rs-loader.exe` declares `requireAdministrator` in its embedded Windows manifest **and** performs an automatic integrity-level bootstrap at startup (GUI mode and privileged CLI subcommands such as `detect`, `status`, `plan-install`, `sc-detect`, `sc-plan-install`, `sc-plan-revert`).
>
> When the binary lives under a Low-integrity NTFS directory (such as `dist\` with `Mandatory Label\Low Mandatory Level:(OI)(CI)`), Windows pins the process to Low integrity even if run as Administrator. On detecting integrity below High (or non-elevated status), the loader stages a SHA-256-verified copy to `%LOCALAPPDATA%\hyper-v-rs-loader\hyper-v-rs-loader.exe` (inheriting Medium integrity and shedding Low), relaunches it elevated via `runas` with an anti-loop sentinel (`HVRS_ELEVATED=1` / `--hvrs-elevated`), and proceeds normally once at High integrity.
>
> To strip the Low label from a single file in place from an elevated shell: `icacls <path-to-exe> /setintegritylevel High` (note `dist\` keeps `(OI)(CI)` Low inheritance, so rebuilt binaries re-inherit Low; built-in self-elevation is the durable fix).

## Layout & Features

Single resizable window (`900×640`, minimum `760×540`) styled with a calm translucent glassmorphism theme (layered semi-transparent fills over a soft vertical gradient, 1px translucent borders, rounded 12–16px corners, soft drop shadows, single cyan accent; note `gpui 0.2.2` does not provide CSS `backdrop-filter` / real Gaussian blur):

1. **Top Status Indicator** — glass pill/light displaying live attachment state from `hyper-v-rs.exe --check`:
   - Green `● LIVE — hypervisor attached` (probe returned `0x1337`) with short subline (e.g. `Guest CR3: 0x…`)
   - Amber `○ Not loaded` otherwise
   - Grey `— unknown` before the first probe
2. **Compact Dot-Indicator Strip** — single row sourced from `loader_core::detect()` + `loader_core::verify_signatures()`:
   - `CPU` (`intel` / `amd`, auto-selected for builds), `Hyper-V`, `Secure Boot` (**red dot** if ON = blocked), `Signatures` (`N/7`), `Admin` (`elevated` / `standard`).
3. **Deploy & Reboot / Revert** — one prominent **Deploy & Reboot** glass button plus a small secondary **Revert** button:
   - Always defaults to `ExecMode::DryRun`.
   - Clicking **Deploy & Reboot** opens a single confirmation modal showing the `DryRun` command preview (`build` + `install_clean` + `boot_once` + `shutdown /r`), the physical-boot + one-shot auto-revert warning, and the UEFI Secure Boot check. Checking the risk acknowledgement and clicking **Confirm & Reboot** runs `build(arch) -> install_clean(Execute) -> boot_once(Execute) -> reboot`.
   - Clicking **Revert** opens its own `DryRun` preview modal for `uninstall_clean(Execute)`.
4. **Embedded Usermode REPL** — glass console panel with scrollback, single-line command input (Enter to send, Up/Down history, Ctrl+V paste, Ctrl+U clear input, Ctrl+L clear console), **Probe (`--check`)**, and **Start / Stop**:
   - **Start** spawns a persistent `<port_root>\target\release\hyper-v-rs.exe` child (interactive REPL, piped `stdin`/`stdout`/`stderr`) and streams output live into the scrollback so you can run `lkm`, `gva`, `gvat`, `akh`, etc. directly in-app.
   - **Stop** sends `exit\n` + closes stdin so `AppState::drop` can disarm any active SLAT hooks before force-terminating on timeout.

## Build Commands (Windows)

`loader-gui` defines its own standalone `[workspace]` in [`Cargo.toml`](Cargo.toml).

### External Target Directory (Sandboxed / Low-Integrity Workspace)

If the repository lives under a Low-IL directory (where `ring`'s `cl.exe` fails with `D8050`), build with an external target directory:

```powershell
$env:CARGO_TARGET_DIR = "C:\Users\Administrator\hvrs-gui-target"
$env:TMP = "$env:CARGO_TARGET_DIR\tmp"
$env:TEMP = $env:TMP
New-Item -ItemType Directory -Force "$env:TMP" | Out-Null

# Debug build
cargo build --manifest-path tools/hyperv-rs-loader/loader-gui/Cargo.toml

# Release build
cargo build --release --manifest-path tools/hyperv-rs-loader/loader-gui/Cargo.toml
```

Outside a Low-IL workspace, `cargo build` / `cargo build --release` works directly inside `tools/hyperv-rs-loader/loader-gui/`.

## Architecture

- [`src/theme.rs`](src/theme.rs): Glassmorphism palette, vertical gradient canvas, translucent panels/borders, cyan accent, shadows, and typography constants.
- [`src/bridge.rs`](src/bridge.rs): Isolated adapter for all `loader_core` calls (`detect`, `verify_signatures`, `detect_existing_entries`, `build`, `install_clean`, `boot_once`, `uninstall_clean`) and `hyper-v-rs.exe` (`--check` probe and persistent `ReplSession`).
- [`src/app.rs`](src/app.rs): Single-window GPUI view, confirmation modals, and REPL input/scrollback wiring.
- [`src/main.rs`](src/main.rs): Window setup (`900×640`, resizable) and global keybindings (`Escape`, `Ctrl+Q`).
