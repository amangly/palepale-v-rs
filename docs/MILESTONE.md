# Milestones & Verification Status

This document separates **verified** results from **unproven / remaining** work. Three evidence rules apply throughout:

1. Matching file size or PE section `vsize` does **not** establish byte-for-byte equality.
2. Recorded logs under `target/` bind strictly to their recorded source snapshots and SHA-256 digests, not automatically to later rebuilds.
3. Emulated VM results (`OVMF` + `swtpm` + Boot-2 bridge) do **not** establish physical-hardware TPM, board NVRAM, SPI writeability, or real-silicon boot behavior.

---

## 1. Completed & Verified

### A. Core `hyper-reV` Rust Port (`crates/{shared,ia32,apic,pe,hyperv-attachment,uefi-boot,usermode}`)
- **Source & review ledger (141 upstream files):** All 141 reference files are ported and adversarially reviewed (**22 `tested` / 119 `reviewed` / 0 `ported` / 0 `pending`**). Round 44 closed the final 61 `ported` rows and fixed 4 confirmed defects, including atomic 16-byte `core::arch::x86_64::cmpxchg16b` live IDT[2] publication, `VirtualLock`/prefault in `shadow.rs`, `arena.rs` init-once safety, and deterministic alias handling.
- **Compilation & host/ABI unit suites (recorded snapshots):** Zero errors and zero warnings across `check-host`, `check-uefi`, `check-hva-intel`, and `check-hva-amd`; passing suites on recorded snapshots: `test-host` (338), `uefi-boot --lib` (161–162 across default / `standalone-boot` / `ib-payload`), `test-hva-intel` (236), `test-hva-amd` (236).
- **Tier-3 Miri:** Passed on `shared`, `ia32`, `apic`, `pe`, and `hyperv-attachment` under both `intel` and `amd` (233/233 on the Round 37 snapshot). `usermode` `hook_encode` passes under `-Zmiri-tree-borrows` (retaining an upstream `iced-x86 1.22.0` Stacked Borrows retag diagnostic at `decoder/handlers/legacy.rs:2785` without gating tests out).
- **Tier-4 Binary PE Artifact Gate (recorded Round 36/37 snapshot):** 23 checks = 20 PASS + 2 accepted empty-`BaseReloc` on RIP-relative HVA DLLs (`T4`) + 1 usermode absence-path check verified separately (`hyper-v-rs.exe --check` returned CPUID leaf `0x20` cleanly on physical Alder Lake without `#UD` or `rbx` clobber). Confirmed zero imports, zero `.CRT$XCU`/TLS callbacks, zero `__chkstk`/`_fltused`, valid Intel NMI ASM, EFI subsystem 10, and single `requireAdministrator` manifest.
- **Static boot-hook signatures on Windows 11 24H2/25H2 (`10.0.26100.9168` / `26200.9168`):** All 5 unique IDA signatures (`LOAD_PE_IMG` in `bootmgfw.efi` & `winload.efi`, `HVLOADER_LAUNCH_HV` in `hvloader.dll`, `INTEL_VMEXIT_HANDLER` & `CURR_CPU_ID_GS_OFF` in `hvix64.exe`, `AMD_VMEXIT_HANDLER` & `CURR_CPU_ID_GS_OFF` in `hvax64.exe`) match **exactly once (`= 1`)**. `CODE_CAVE_16` and `AMD_VMCB_GADGET` multi-match by design.

### B. DXE Loader & Self-Contained Control Panel (`crates/dxe-loader`, `tools/hyperv-rs-loader`, `dist/`)
- **Pure-Rust DXE driver (`jonas_dxe_rust.efi`):** Implemented (`crates/dxe-loader`, EFI boot-service driver subsystem `11`) with FAT32 BPB validation, `\EFI\BOOT\jonas.off` disable sentinel, custom PE32+ mapper with `DIR64` relocations and W^X attributes, deterministic pre-transfer handle/buffer cleanup, and host unit tests.
- **Control panel & `Setup All` (`loader-core`, `loader-cli`, `loader-gui` / `palepale-v`):** Implemented in-process pure-Rust Firmware Volume/FFS patching (`fv.rs`), 5-step `Setup All` (`setup_all.rs`), clean-BCD flow (`bcd.rs`), High-IL self-elevation (`elevate.rs`), embedded SHA-256 verification (`embedded.rs`), read-only 3-state Secure Boot detection (`detect.rs`), static Games catalogue (`NOTICE.txt`), and bundled OFL fonts (`Outfit`, `Oxanium`), staged in `dist/` with `SHA256SUMS.txt`.
- **Prior-session local report (unreverified here):** A prior session (`LOADER_STATUS_HANDOFF.md`) reported fixing a stale installer argument mismatch and passing a `10/10` bundle self-check. That is local self-check evidence only — not E2E or physical-hardware proof.

### C. Phase H Secure-Chain Integration (`secure-chain/` — VM-Validated)
- **Workspace & hardening:** All 10 `insecure-boot` crates + vendored `uACPI 6.0.1` compile cleanly via LLVM/clang (`ib-loader.efi`) and MSVC (`ib-install.exe`, `ib-tcg-dump.exe`). Added `resident-payload`, shim-16 `SHIM_LOCK` GUID alignment, multi-bank active TPM PCR0–7 replay (`SHA-1`/`256`/`384`/`512`), default-off `tcg2-self-test` (PCR16 clean, byte-identical 5,991-byte OVMF event log), anti-boot-loop fail-safe (`failsafe.rs` + `\ib-flip.flg` + `bootmgfw::restore` before `ib_uacpi::init()`), and lite compatibility sentinel (`0xFFFF`).
- **Emulated-TPM PCR replay (WSL2 QEMU 8.2.2 + `swtpm 0.7.3` + OVMF):** Matched **32/32** PCR0–7 across all 4 active banks under the all-banks-zero bridge (`24/24` on SHA-256/384/512 under `tcg12-sha1` bridge; `0/32` negative control with no bridge).
- **Real-Windows VM E2E (R1 + `verify-run/`, Win11 IoT Enterprise 25H2 build `26200.9168` + Hyper-V under `OVMF.ms` + `swtpm` + `tcg12_boot2_bridge.py`):** All checkpoints **PASS (VM-scoped)**:
  - `CP-0`: Clean Secure-Boot-ON baseline + negative control (`--check = 0x1c`).
  - `CP-1`: `shim 15.8` -> MokManager enrollment -> `ib-loader` TCG `2.0 -> 1.2` flip + reset.
  - `CP-2` / `CP-3`: Full chain -> genuine `bootmgfw.efi` -> Windows desktop (`HypervisorPresent=True`, `SecureBoot=True`, `TpmReady=True`, clean ACPI shutdown).
  - `CP-4`: **Resolved & PASS** after replacing the bypassed `gBS->StartImage` detour with `IbBootmgfwHookProtocol` (GUID `4a8b3e12-7c94-4d5f-9a21-6e0f8b4c3d72`, isolated-reviewed APPROVE): `--check` returned `0x1337` (exit `0`), guest CR3 `0x1310b0000`, `--diagnose` live (`bytes_match=true`, 164 kernel modules, `ntoskrnl.exe` `MZ=true`, 3,353 exports).
  - `CP-5`: Genuine `bootmgfw.efi` restored, 7 staged files wiped, `Setup` restored, MOK/SBAT cleared **within Boot-2** (dedicated Boot-3 pending).
  - `CP-6`: SHA-256 PCR0–7 matched baseline **8/8** via Windows MeasuredBoot (`HardwarePcrReplayHresult=0`). SHA-1/384/512 diverged because Windows WBCL produced a SHA-256-only `tcglog.ib`; direct `tpm2_pcrread` capture pending.
- **Read-only board IFR extraction (Gigabyte B660 GAMING X DDR4, AMI F35):** Confirmed `TPM 2.0 UEFI Spec Version` lives in `Setup` (`{EC87D643-EBA4-4BB5-A1E5-3F3E36B20DA9}`, 4,438 B) at offset **`0x1F`** (`TCG_2 = 0x02`, `TCG_1_2 = 0x01`; secondary lever `SHA256 PCR Bank` at `0x2C`), not AMI default `0x1B`.

---

## 2. Unproven / Remaining Work

### Physical Hardware (Not Proven for Current Binaries)
- **DXE-loader (`jonas_dxe_rust.efi` / `Setup All`):** **Unproven on real hardware.** Repeated `WRITE_PROTECTED` reports and conflicting firmware/SMI hypotheses have **no confirmed root cause** and no verified physical-hardware boot; SPI flashing aborts cleanly whenever the board locks the BIOS region.
- **Secure-Chain (`ib-loader` + `uefi-boot-ib-payload`):** **Unproven on real hardware.** All Round 47 physical-host attempts stopped cleanly at prerequisite guards before boot (`ERROR_WRITE_PROTECT` on legacy `Setup` probe, Fast Startup `TBS_E_NO_EVENT_LOG`, wrong offset `0x1B`). Whether the board permits boot-time `Setup[0x1F]` writes and leaves active TPM banks zeroed on Boot 2 remains untested on real silicon.
- **Clean-BCD standalone (Intel):** Round 39 reported a physical-host boot returning `0x1337`, **but no raw Round 39 transcript is archived in the repo** and `dist/` binaries have since been rebuilt. Current on-disk binaries lack archived physical-hardware proof.
- **AMD-V (`hyperv-attachment --features amd`):** **Unproven on real hardware and real Windows VM.** Only host unit tests, Miri, and P5 non-TPM OVMF mock-`bootmgfw` smoke tests have run for AMD.

### Verification & Automation Gaps
- **Dedicated Boot-3 run (`CP-5`):** Confirm a subsequent clean boot after Boot-2 restore/cleanup.
- **Direct `swtpm` PCR snapshot (`CP-6`):** Replace the fragile VNC PNG-size desktop-ready heuristic with an explicit in-guest ready signal so host `tpm2_pcrread` captures post-boot PCRs directly.
- **Reproducible real-Windows Tier-5 script & command soak:** Promote the ad-hoc `hvrs-win-e2e` pipeline into `scripts/qemu-securechain-e2e.ps1` and validate the full usermode REPL/hook matrix (`rgpm`/`wgpm`/`gvat`/`akh`/`fl`/`rkh`/`dkm` + clean teardown).
- **Fresh Tier-4 gate & remaining Miri/test promotions:** Re-run Tier-4 PE artifact checks against current rebuilt `dist/` digests; add crate-wide Miri coverage for `uefi-boot` and `usermode` (and close the open real stdout/empty-stderr subprocess witness for `usermode::nt::priv_guard`) before promoting the remaining 119 `reviewed` units to `tested`.

### Code & Packaging Follow-Ups
- **Stale comments:** Update outdated `StartImage`-detour comment wording in `crates/uefi-boot/src/lib.rs` and `crates/uefi-boot/Cargo.toml` where `ib-payload` now uses `IbBootmgfwHookProtocol`.
- **Multi-bank `tcglog.ib` capture:** Reconcile `ib-tcg-dump` / Windows WBCL behavior when non-SHA-256 banks are active on target hardware.
- **Host CRT packaging:** Decide whether to build `hyper-v-rs.exe`, `ib-install.exe`, and `ib-tcg-dump.exe` with `+crt-static` or document/bundle `vcruntime140.dll` for minimal Windows SKUs.
- **Read-only Secure Boot UI visibility:** Ensure all user-facing UI surfaces clearly render the 3 read-only states (`ON` / `OFF` / `Unknown / Unavailable`) without conflating `Unknown` with `OFF` or with attestation.
- **Deferred hardenings (`H1`–`H3`):** Decide explicitly if any post-parity hardening beyond upstream `hyper-reV` behavior is desired.
