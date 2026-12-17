# Contributor Guide: Build, Verification & Licensing

## 1. Toolchain & Environment

- **Rust (`rust-toolchain.toml`):** `stable` channel with targets `x86_64-pc-windows-msvc` and `x86_64-unknown-uefi`, plus components `clippy`, `rustfmt`, `rust-src`.
- **Miri (Tier 3):** `nightly` toolchain with the `miri` component.
- **LLVM (only required for `secure-chain/` `uacpi-sys`):** `clang.exe`, `llvm-ar.exe`, and `libclang.dll` (e.g. `C:\Program Files\LLVM\bin` in `PATH` and `LIBCLANG_PATH`). Root `palepale-v-rs` crates require **zero** C/LLVM/EDK2/NASM tooling.
- **Low-IL workspace / `dist\` handling:** If the checkout carries an inherited NTFS `Mandatory Label\Low Mandatory Level:(OI)(CI)` ACE, building inside the workspace caps output binaries to Low integrity (breaking `cl.exe`/`clang.exe` or runtime `bcdedit`/`mountvol`/TPM calls). Build from a normal elevated PowerShell with an external `CARGO_TARGET_DIR`, `TMP`, and `TEMP` (see `scripts/build-all-high.ps1` and `scripts/build-securechain-high.ps1`), or strip a single EXE's label with `icacls <exe> /setintegritylevel High`. `loader-gui.exe` also self-elevates by staging a SHA-256-verified copy into `%LOCALAPPDATA%\hyper-v-rs-loader\`.
- **Minimal Windows CRT note:** `palepale-v-rs.exe` (`crates/usermode/.cargo/config.toml`) and `loader-gui.exe` (`tools/hyperv-rs-loader/loader-gui/.cargo/config.toml`) link the MSVC CRT statically (`+crt-static`). `secure-chain/host` EXEs (`ib-install.exe`, `ib-tcg-dump.exe`) still dynamically link `vcruntime140.dll` unless built with `+crt-static`.

---

## 2. Build Commands

### Root Workspace (`palepale-v-rs`)

```powershell
# Compile checks
cargo check-host
cargo check-hva-intel
cargo check-hva-amd
cargo check-uefi
cargo check-uefi --features standalone-boot
cargo check-uefi --features ib-payload
cargo check-uefi --features ib-payload,bs-startimage-hook
cargo check -p dxe-loader --target x86_64-unknown-uefi

# Release builds
cargo build-usermode                                                        # target/release/palepale-v-rs.exe (+crt-static)
cargo build-uefi --features standalone-boot                                 # stage as uefi-boot-standalone.efi
cargo build-uefi --features ib-payload                                      # stage as uefi-boot-ib-payload.efi (add ,bs-startimage-hook for dxe-loader)
cargo build --release -p dxe-loader --target x86_64-unknown-uefi            # target/x86_64-unknown-uefi/release/jonas_dxe_rust.efi
cargo build-hva-intel                                                       # target/hva-release/hyperv_attachment.dll -> copy BEFORE building AMD
cargo build-hva-amd                                                         # target/hva-release/hyperv_attachment.dll -> stage as hyperv-attachment.amd.dll
```

> **Filename & dependency note:** Cargo outputs `hyperv_attachment.dll` (underscore). UEFI loaders read hyphenated names (`\EFI\hyper-reV\hyperv-attachment.dll` for `standalone-boot`, `\ib-hva.dll` for `ib-payload`, `\efi\microsoft\boot\hyperv-attachment.dll` for default mode). The boot-key handoff and session/lifecycle modules (`hypercall`, `nt/{launch,sync,process,thread,remote_alloc}`, `sys/{process,session,lifecycle}`, `cmd/{session,lifecycle}`) require the extra `windows-sys 0.101` features in `crates/usermode/Cargo.toml` (`ToolHelp`, `Debug`, `Kernel`, `JobObjects`, `WindowsProgramming`). When rebuilding `uefi-boot*.efi`, `hyperv-attachment*.dll`, or `palepale-v-rs.exe`, stage updated copies into `dist/` **before** rebuilding `loader-gui.exe` so `loader-gui/build.rs` embeds and SHA-256-pins the matching payloads.

### Host Loader & GUI (`tools/hyperv-rs-loader/`)

```powershell
# loader-cli
cargo build --release -p loader-cli --manifest-path tools/hyperv-rs-loader/Cargo.toml

# loader-gui (standalone workspace; set external CARGO_TARGET_DIR/TMP/TEMP if workspace is Low-IL)
# Optional build.rs overrides: $env:HVRS_DXE_DRIVER_PATH, $env:HVRS_FPT_DIR
cargo build --release --manifest-path tools/hyperv-rs-loader/loader-gui/Cargo.toml --config tools/hyperv-rs-loader/loader-gui/.cargo/config.toml

# Build + copy-only bundling scripts (no ESP, BCD, NVRAM, or flash mutation)
powershell -NoProfile -ExecutionPolicy Bypass -File scripts/build-all-high.ps1
powershell -NoProfile -ExecutionPolicy Bypass -File scripts/bundle-dist.ps1
```

### Secure-Chain Workspaces (`secure-chain/` & `secure-chain/host/`)

```powershell
# Requires LLVM bin directory in PATH and LIBCLANG_PATH (outside Low-IL target dir)
$env:LIBCLANG_PATH = 'C:\Program Files\LLVM\bin'
$env:PATH = "C:\Program Files\LLVM\bin;$env:PATH"

# Firmware loader (from secure-chain\; add ,tcg2-self-test only for PCR16 diagnostics)
cargo build --release --features resident-payload

# Host tools (from secure-chain\host\)
cargo build --release --target x86_64-pc-windows-msvc

# Combined High-IL build + unsigned stage script (no signing/ESP/MOK/NVRAM writes)
powershell -NoProfile -ExecutionPolicy Bypass -File scripts/build-securechain-high.ps1
```

---

## 3. Test & Verification Steps

### Tiers 1 & 2 — ABI Layout & Host Unit Suites

Usermode tests (`tests/util_file.rs`, `sys::lifecycle`, `cmd::`) create temporary files. Inside a Low-integrity workspace/sandbox where Medium-IL `%TEMP%` is denied, create a Low-integrity temp directory under `target\user-test-tmp` and point `$env:TMP`/`$env:TEMP` to it before running `cargo test`:

```powershell
# One-time Low-integrity temp dir setup for usermode tests
New-Item -ItemType Directory -Force target\user-test-tmp | Out-Null
icacls target\user-test-tmp /setintegritylevel "(OI)(CI)L"
$env:TMP = (Resolve-Path target\user-test-tmp).Path
$env:TEMP = $env:TMP

# Full workspace & crate suites (verified counts from latest runs in comments)
cargo test-host                                                             # 520 (shared 17, ia32 8, usermode 379 lib / 16 bin / 10 hook_encode / 16 util_file, apic 25+22 doc, pe 27)
cargo test -p pe --features alloc                                           # 28
cargo test-hva-intel                                                        # 321
cargo test-hva-amd                                                          # 320
cargo test -p uefi-boot --lib                                               # 176
cargo test -p uefi-boot --lib --features standalone-boot
cargo test -p uefi-boot --lib --features ib-payload
cargo test -p dxe-loader --lib                                              # 9
cargo test --manifest-path tools/hyperv-rs-loader/Cargo.toml                # loader-core 53
cargo test --manifest-path tools/hyperv-rs-loader/loader-gui/Cargo.toml     # 102
cargo test --manifest-path secure-chain/host/Cargo.toml

# Targeted runs for per-boot auth, KVA Shadow split-CR3, hidden-heap shadows, SLAT/TLB/shootdown, dual-backing experiment, lock/NMI hardening, multi-hook, PE/in-process image loader, session, lifecycle & GUI Session page
cargo test -p shared
cargo test -p pe --features alloc
cargo test -p uefi-boot --lib -- efi::boot:: efi::boot_key:: mem::ram_map:: hyperv::
cargo test -p hyperv-attachment --lib --no-default-features --features intel -- mem::guest:: vmexit:: slat:: arch:: vcpu:: logs:: sync::rw_spin_lock:: intr::nmi::
cargo test -p hyperv-attachment --lib --no-default-features --features amd -- mem::guest:: vmexit:: slat:: arch:: vcpu:: logs:: sync::rw_spin_lock:: intr::nmi::
cargo test -p usermode --lib -- hypercall:: hook:: nt:: sys:: cmd::
cargo test -p usermode --bin palepale-v-rs
cargo test -p usermode --test hook_encode
```

### Tier 3 — Miri Undefined-Behavior Audit

```powershell
cargo +nightly miri test -p shared -p ia32 -p apic -p pe
cargo +nightly miri test -p hyperv-attachment --lib --no-default-features --features intel
cargo +nightly miri test -p hyperv-attachment --lib --no-default-features --features amd

# Targeted Miri checks for freeze-hardened HVA modules (latest verified: vmexit 10, cache 18, rw_spin_lock 13)
cargo +nightly miri test -p hyperv-attachment --lib --no-default-features --features intel -- vmexit::
cargo +nightly miri test -p hyperv-attachment --lib --no-default-features --features intel -- slat::hook::cache::
cargo +nightly miri test -p hyperv-attachment --lib --no-default-features --features intel -- sync::rw_spin_lock::

# Usermode hook encoder (Tree Borrows; retains upstream iced-x86 1.22.0 Stacked Borrows diagnostic rather than skipping tests)
$env:MIRI_AUTO_SETUP = '1'
$env:MIRIFLAGS = '-Zmiri-tree-borrows'
cargo +nightly miri test --locked -p usermode --test hook_encode
```

### Tier 4 — Binary PE Artifact & Bundle Checks

Verify after release builds:

1. **`hyperv_attachment.dll` (Intel & AMD):** PE32+ (`0x020B`, `0x8664`), executable `AddressOfEntryPoint`, zero imports, zero `.CRT$XCU`/`.init_array`/TLS callbacks, zero `__chkstk`/`_fltused`, zero disallowed reloc types (empty `BaseReloc` is accepted on RIP-relative builds). Intel `nmi_entry`/`nmi_standalone_entry` save 15 GPR + 16 XMM (`movdqu`), execute `cld`, align stack (`sub rsp, 0x198`), and end in `jmp [rip+...]` / `iretq`.
2. **`uefi-boot*.efi`:** PE32+ `0x8664`, EFI application subsystem `10`, valid `Absolute`/`Dir64` relocations, zero imports/CRT/TLS.
3. **`jonas_dxe_rust.efi`:** PE32+ `0x8664`, EFI boot-service driver subsystem `11`, non-empty `Dir64` relocation (`SELF_RELOC_ANCHOR`), zero imports.
4. **`palepale-v-rs.exe`:** Static MSVC CRT (`+crt-static`); embedded single `requireAdministrator` manifest; `--help` exits `64`; `--check` fails closed with exit `1` when volatile UEFI variable `PalePaleHcKey` is absent (no static-key fallback), or exits `2` on `BindSession`/probe failure without `#UD` or clobbering `rbx` when no attachment is loaded.
5. **`dist/` bundle (`v0.1.0`) & `loader-gui.exe` self-check:** Verify every staged file hash against `dist\SHA256SUMS.txt` (`13/13`) and run the embedded bundle self-check (expecting `Summary: 9/9 embedded artifacts verified`, exit `0`; redirect stdout when invoking GUI-subsystem `loader-gui.exe` non-interactively):

```powershell
# Rebuilt v0.1.0 dist artifacts (SHA-256 prefixes verified from dist\SHA256SUMS.txt 13/13;
# latest rebuild with PE extensions, in-process image loader, and dual-backing experiment is
# host-tested only, hardware deployment pending;
# previous freeze-fix Intel non-KVA build b500e8b2... was hardware-verified via neon295):
#   uefi-boot-ib-payload.efi   56,832 B   7bff406d3948...
#   uefi-boot-standalone.efi   54,784 B   a2e4340b6574...
#   hyperv-attachment.dll      54,784 B   de59231404b6...
#   hyperv-attachment.amd.dll  54,272 B   83fdbb37d35f...
#   palepale-v-rs.exe       2,120,192 B   2d2e3d96833c...
#   loader-gui.exe         18,733,056 B   d23fc9090c2b... (v0.1.0; 102 tests; embeds all 9 companions matching dist/)
#   jonas_dxe_rust.efi         37,376 B   2fe142c48ebd... (unchanged)

.\dist\loader-gui.exe self-check          # add --json for structured output
# Non-interactive / piped capture (GUI subsystem):
Start-Process -FilePath .\dist\loader-gui.exe -ArgumentList 'self-check' -NoNewWindow -Wait -RedirectStandardOutput target\user-test-tmp\self-check.txt
Get-Content target\user-test-tmp\self-check.txt
```

Preview plans read-only before any mutating step (`.\dist\loader-gui.exe detect`, `plan-install`, `plan-setup-all`, or `.\dist\load-hyper-v-rs-bcd.ps1 ... -DryRun`).

### Tier 5 — Isolated VM & End-to-End Verification

- **Headless OVMF smoke (no host mutation):** `scripts/qemu-smoke.ps1 -EfiPath <path-to-efi>`
- **Non-TPM Phase H chain under OVMF:** `scripts/qemu-p5-vm.ps1`
- **WSL2 + `swtpm` + OVMF PCR0–7 replay comparison:** `scripts/qemu-pcr-vm.ps1`
- **Real-Windows VM acceptance checkpoints (`CP-0`..`CP-6`):** Clean Secure-Boot-ON baseline (`--check` fails closed with exit `1` on missing `PalePaleHcKey` or `2` on probe failure), MOK enroll + TCG flip, Windows + Hyper-V desktop (`HypervisorPresent=True`, `SecureBoot=True`, `TpmReady=True`), live sequential controller probe (read-only volatile `PalePaleHcKey` + `BindSession` + `--check == 0x1337` + `UnbindSession` -> `--diagnose` reporting `user CR3`, `KvaShadowEnabled` via `NtQuerySystemInformation(196)`, and `kernel CR3` via `HcType::KernelCr3 = 17`; split-CR3 capture still `NOT RUN` on KVA-Shadow-enabled hardware), restore/cleanup + dedicated Boot-3, and baseline-identical PCR0–7 replay.
- **Physical-hardware smoke checklist & operational caveat:** After deploying via `Setup` + reboot (the previous freeze-fix Intel non-KVA build `b500e8b2...` / `8cd17588...` / `2897a375...` with `uefi-boot-ib-payload.efi` `2aa6dcea...` was hardware-verified via `neon295`, following the earlier pre-freeze-fix baseline `0775cb25...` / `dda9a1a4...`, with a one-off `cr3_resolve_failed` not reproduced across `0/20` `--diagnose` and `0/15` `lclaunch`; the current `dist/` build `de592314...` / `83fdbb37...` / `2d2e3d96...` / `7bff406d...` / `a2e4340b...` / `d23fc909...` carrying transient kernel-read reliability fixes, the in-process image loader `smap`/`sunmap`, and the `DualMapSet`/`DualMapRemove` second-level translation dual-backing experiment is host-tested only and pending hardware deployment, AMD hardware and KVA-Shadow-enabled systems remain `NOT RUN` on physical hardware, and the interactive GPUI Session page in `loader-gui.exe` requires manual check), verify: (1) `\ib-hva.dll` deleted after boot, (2) consecutive `.\dist\palepale-v-rs.exe --check` runs (exit `0`, `0x1337`), (3) `--diagnose`, (4) `notepad` session (`sopen`/`smod`/`sread`/`salloc`/`swrite`/`sfree`/`smap`/`sunmap`/`slist mapped`/`sclose`), (5) lifecycle (`lcprocs`, `--dry-run`, `lclaunch`, `lcload --ready-timeout` / `--no-ready-wait`, `lcevents`, `lcteardown`), and (6) `akh`/`rkh` smoke on a target with `gva` offset `<= 0xFF0` (`>= 16` bytes from page end, checking `hfpc` recovery; interactive startup leaves `HookArena` uninitialized until the first `akh`, which requires a genuine discardable uninitialized executable `Pad` section such as `Pad2` on current `ntoskrnl.exe`). Always exit `palepale-v-rs.exe` gracefully; killing a helper with `TerminateProcess` after hooks are installed bypasses `SetConsoleCtrlHandler` and leaves active Ring -1 shadow hooks orphaned until cleared via a raw `HookRemove` hypercall or reboot.

---

## 4. Engineering Rules for Contributors

- Treat upstream `reference-hyper-reV` as strictly read-only.
- Never stub out failing code (`todo!()` / dummy returns) and never weaken, `#[ignore]`, or delete locked tests.
- Follow Rust 2024 `stable` conventions: `#[unsafe(no_mangle)]`, `unsafe extern`, no `static mut` references (use `Atomic*`, `SpinLock`, `RwSpinLock`, or `SyncCell`), `// SAFETY:` comments on every `unsafe` block, and compile-time `size_of` / `offset_of!` assertions on every external-ABI struct.
- Preserve the shared-host-IDT single-shot invariant (`hvix64.exe`/`hvax64.exe` `10.0.26100.9168` disassembly): `intr::idt::hook_nmi` is non-idempotent (a second call overwrites `ORIGINAL_NMI_HANDLER` with `nmi_entry` and self-loops) and must run strictly once on BSP under `FIRST_ONCE`; re-verify the single shared host IDT and AMD `hvax64` `stgi` host-NMI behavior on newer Hyper-V builds.
- Never run destructive git commands (`git reset --hard`, `git stash`, `git checkout -- .`, `git clean -fd`, `git add -A`).
- Record command logs as UTF-8 and bind every verification claim strictly to exact artifact SHA-256 digests and execution scope (host vs VM vs physical hardware).

---

## 5. Licences & Attribution Notices for Shipped Assets

Every release bundle or redistributed binary **must** preserve the licence and notice files corresponding to the assets it ships:

| Asset / Component | Licence & Rights Holder | Required Accompanying Files & Obligations |
|---|---|---|
| `palepale-v-rs` / `palepale-v` Rust crates (`Cargo.toml`, `tools/hyperv-rs-loader/`) | **MIT License** (`license = "MIT"`). Structurally derived from [`noahware/hyper-reV`](https://github.com/noahware/hyper-reV) (commit `73e865da4e9d67eb773cc2c334ce5c8aca8a4aa0`). | Retain MIT licence terms and upstream `noahware/hyper-reV` attribution. |
| **Outfit font** (`Outfit.ttf`, embedded in `loader-gui.exe`) | **SIL Open Font License 1.1** — `Copyright 2021 The Outfit Project Authors` (`https://github.com/Outfitio/Outfit-Fonts`). | **Must ship `Outfit-OFL.txt`** alongside `loader-gui.exe` (mirrored in `dist/Outfit-OFL.txt`, `tools/hyperv-rs-loader/loader-gui/assets/fonts/Outfit-OFL.txt`, and embedded in `loader-gui/src/assets.rs`). Fonts may not be sold standalone; derivatives must remain under OFL 1.1. |
| **Oxanium font** (`Oxanium.ttf`, embedded in `loader-gui.exe`) | **SIL Open Font License 1.1** — `Copyright 2019 The Oxanium Project Authors` (`https://github.com/sevmeyer/oxanium`). | **Must ship `Oxanium-OFL.txt`** alongside `loader-gui.exe` (mirrored in `dist/Oxanium-OFL.txt`, `tools/hyperv-rs-loader/loader-gui/assets/fonts/Oxanium-OFL.txt`, and embedded in `loader-gui/src/assets.rs`). Same OFL 1.1 conditions. |
| **Static Games Catalogue** (embedded read-only reference list in `loader-gui.exe`) | Nominative trademark notice (`palepale-v` is independent and unaffiliated; typographic monograms only, zero third-party logos/artwork, zero runtime inspection). Covers 9 titles: Apex Legends (Electronic Arts Inc. / Respawn Entertainment), Delta Force (TiMi Studio Group / Tencent), Arknights: Endfield (GRYPHLINE / Hypergryph), Fortnite (Epic Games, Inc.), Counter-Strike 2 (Valve Corporation), PUBG: BATTLEGROUNDS (KRAFTON, Inc.), Valorant Global (Riot Games, Inc.), Valorant CN (Riot Games, Inc. / Tencent), THE FINALS (Embark Studios AB). | **Must ship `NOTICE.txt`** alongside `loader-gui.exe` (mirrored in `dist/NOTICE.txt`, `tools/hyperv-rs-loader/loader-gui/assets/catalogue/NOTICE.txt`, and embedded in `loader-gui/src/assets.rs`). |
| **`secure-chain/` (`insecure-boot`)** (`ib-loader.efi`, `ib-install.exe`, `ib-tcg-dump.exe`) | **MIT OR Apache-2.0** — `Copyright (c) 2026 The insecure-boot contributors`, vendored from [`qwnd-real/insecure-boot`](https://github.com/qwnd-real/insecure-boot) @ `5563884aa470c849d988e8b248794bb982445e31` (`ib-tpm-crb` ported from Linux `tpm_crb.c`). | **Must retain `secure-chain/LICENSE-MIT` and `secure-chain/LICENSE-APACHE`** whenever distributing `secure-chain` binaries or sources. |
| **Vendored `uACPI` v6.0.1** (`secure-chain/third-party/uacpi`, statically linked into `ib-loader.efi`) | **MIT License** — `Copyright (c) 2022-2026 Daniil Tatianin` (`https://github.com/uACPI/uACPI`, commit `45f2505e7f8c38c0c4429a28234b00cd1f0ae300`). | **Must retain `secure-chain/third-party/uacpi/LICENSE`** whenever distributing `ib-loader.efi` or `secure-chain` sources. |
| **Proprietary / External Binaries** (`FPTW64.exe`, user-supplied `shimx64.efi` / `mmx64.efi`, optional `vcruntime140.dll`) | Proprietary vendor or separate upstream licences (**not** covered by this repository's MIT licence). | `FPTW64.exe` (Intel Flash Programming Tool, embedded via `HVRS_FPT_DIR`) is proprietary; verify redistribution rights before external distribution. `shimx64.efi`/`mmx64.efi` (`rhboot/shim` 16+) are **never bundled** and remain user-supplied. Any staged `vcruntime140.dll` is subject to Microsoft Visual C++ Redistributable terms. |
