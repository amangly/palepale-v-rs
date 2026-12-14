# Architecture

`palepale-v-rs` (shipped in the desktop control panel as `palepale-v`) is a Rust 2024 rewrite of `noahware/hyper-reV`, extended with a pure-Rust DXE loader (`dxe-loader`), a self-contained Windows control panel (`tools/hyperv-rs-loader`), and an isolated vendored `insecure-boot` chain (`secure-chain`).

## 1. Workspaces & Components

### Root Workspace (`Cargo.toml` — 8 crates, acyclic DAG, Rust 2024 `stable`)

| Crate | Target / Type | Role & Dependencies |
|---|---|---|
| `crates/shared` | `no_std`, zero deps | Cross-component ABI: `PhysRange` (16 B), `BootInfo` (72 B), `GuestRegs` (128 B), `HcType`/`HcInfo`/`HcParams` (48 B), `LogEntry` (184 B), constants (`HVA_HEAP_PAGE_COUNT = 8192` / 32 MiB, `HVA_IDENTITY_MAP_PML4E = 255` -> `0x0000_7F80_0000_0000`, `ALLOWED_KEY = 0x8A3B_55C7_927`, `RING_CAPACITY = 800`). |
| `crates/ia32` | `no_std`, zero deps | Verified subset of 35 x86-64 items (`Cr0`, `Cr3`, 4-level paging, Intel EPT, VMCS/VMX constants/enums, `InveptDescriptor`, `SegmentDescriptorRegister64`, `SegmentDescriptorInterruptGate64`, `SegmentSelector`). |
| `crates/apic` | `no_std`, zero deps | xAPIC MMIO / x2APIC MSR controller (`enum Controller { XApic, X2Apic }`, no vtable/heap). |
| `crates/pe` | `no_std` (optional `alloc`) | Unaligned-safe PE32+ parser/mutator (`ImageRef`/`ImageMut`), named UTF-8 + exact-byte export iterators, strict relocation iterator (`Result<RelocInfo, RelocError>`), `const fn` IDA signature scanner. |
| `crates/hyperv-attachment` | `no_std` `cdylib` (`x86_64-pc-windows-msvc`, `panic = "abort"`) | Ring -1 Hyper-V VMEXIT attachment (`intel` or `amd`, mutually exclusive). Depends on `shared`, `ia32`, `apic`. Bare-metal PE DLL (`/NODEFAULTLIB`, `/SUBSYSTEM:WINDOWS`, `/ENTRY:entry_point`, `/DYNAMICBASE`, `/FIXED:NO`). |
| `crates/uefi-boot` | `no_std` + BootServices `alloc` (`x86_64-unknown-uefi`, `panic = "abort"`) | UEFI boot driver/payload. Depends ONLY on `shared`, `ia32`, `pe` (hand-rolled `efi/raw.rs`, zero `uefi`/`uefi-raw` crates). Features: default (legacy restore-`bootmgfw`), `standalone-boot`, `ib-payload` (mutually exclusive with `standalone-boot`), `bs-startimage-hook`, plus diagnostic flags (`stage1-only`, `no-hva`, `no-launch-detour`, `no-attach-start`, `no-hyperv-hooks`, `debug-markers`). |
| `crates/dxe-loader` | `no_std` UEFI DXE driver (`jonas_dxe_rust.efi`, `/subsystem:efi_boot_service_driver`) | Pure-Rust DXE boot-service driver replacing C `JonasDxe`. Depends on `pe`, `uefi-boot`. Optional features: `delete-payload`, `simple`. |
| `crates/usermode` | `std` Windows CLI/REPL (`hyper-v-rs.exe`) | Depends on `shared`, `pe`, `iced-x86 1.22` (`code_asm`), `windows-sys 0.101`. Implements 16 REPL subcommands, framed bridge protocol, `iced-x86` RIP-relative relocation and pure-Rust `limp` + Intel-syntax script assembler, owned `AppState`, and embedded UAC `requireAdministrator` manifest. |

### Isolated Sibling Workspaces (excluded from root `Cargo.toml`)

- **`tools/hyperv-rs-loader/` (`loader-core`, `loader-cli`) & `tools/hyperv-rs-loader/loader-gui/`:**
  - `loader-core`: read-only system/Secure Boot 3-state probe (`detect.rs`), IDA signature preflight (`sig.rs`), clean-BCD planner/installer (`bcd.rs`), in-process pure-Rust Firmware Volume/FFS patching (`fv.rs`), 5-step `Setup All` orchestration (`setup_all.rs`), High-IL self-elevation (`elevate.rs`), embedded SHA-256 verification (`embedded.rs`), shared CLI dispatcher (`cli.rs`).
  - `loader-gui` (`dist/loader-gui.exe`, GPUI `0.2.2`): single-executable desktop control panel + merged CLI (`self-check`, `detect`, `verify`, `status`, `plan-install`, `plan-uninstall`, `plan-setup-all`, `print-script`). Embeds companion binaries (`uefi-boot-ib-payload.efi`, `uefi-boot-standalone.efi`, Intel/AMD `hyperv-attachment*.dll`, `hyper-v-rs.exe`, `jonas_dxe_rust.efi`, `FPTW64.exe`, clean-BCD scripts), bundled OFL fonts (`Outfit`, `Oxanium`), and a static read-only Games catalogue (typographic monograms only; zero process, filesystem, or network inspection).
- **`secure-chain/` & `secure-chain/host/` (vendored from `qwnd-real/insecure-boot` @ `5563884`):**
  - 8 `no_std` `x86_64-unknown-uefi` firmware crates (`ib-loader`, `ib-config`, `ib-tcg2`, `ib-tcglog`, `ib-tpm-crb`, `ib-tpm2`, `ib-uacpi`, `uacpi-sys` over vendored `uACPI 6.0.1` C sources) using `uefi 0.40` / `uefi-raw 0.16`, plus 2 native Windows host CLIs (`ib-install`, `ib-tcg-dump`).
  - Shares **zero** Rust types or Cargo edges with root `crates/uefi-boot`; meets strictly at the compiled PE32+ `extern "efiapi"` entry ABI (`Handle`/`*mut c_void`, `*const c_void`/`*mut c_void`, `Status`/`usize`).

## 2. Boot & Load Orders

### Path A — Firmware-First DXE (`Setup All` / `jonas_dxe_rust.efi`)

1. **Host setup (`loader-gui.exe` / `loader-core::setup_all`, `DryRun` default):** 5 ordered, fail-fast steps:
   1. Verify embedded artifacts, SHA-256 digests, and PE32+ headers.
   2. Dump live BIOS region (preserving untouched backup) and patch target uncompressed DXE Firmware Volume in-process (`fv.rs`) with `jonas_dxe_rust.efi` (`EFI_SECTION_DXE_DEPEX` on `EFI_SIMPLE_FILE_SYSTEM_PROTOCOL` + `EFI_SECTION_PE32`), recomputing FFS/FV checksums and splicing back.
   3. Flash patched BIOS region with embedded `FPTW64.exe`, read back, and compare byte-for-byte (only succeeds when the motherboard's SPI BIOS region is unlocked/writable; aborts cleanly before ESP staging or reboot if write-protected).
   4. Stage hook-mode `uefi-boot-ib-payload.efi` as `\EFI\BOOT\jonas.efi` and attachment as `\ib-hva.dll`, deleting stale `\EFI\BOOT\jonas.cnt` (leaving `\EFI\Microsoft\Boot\bootmgfw.efi` untouched).
   5. Reboot.
2. **Firmware & OS boot:**
   - DXE Core dispatches `jonas_dxe_rust.efi` -> registers one-shot `EFI_EVENT_GROUP_READY_TO_BOOT` callback (fallback: immediate) -> returns `EFI_SUCCESS` (resident).
   - Callback enumerates FAT32 SFS volumes (`CountofClusters >= 65525`), aborts on `\EFI\BOOT\jonas.off`, reads `\EFI\BOOT\jonas.efi`, maps PE32+ into `EfiBootServicesCode` with `DIR64` relocations and W^X via `EFI_MEMORY_ATTRIBUTE_PROTOCOL` (bypassing firmware `LoadImage`/`StartImage`), closes file handles and frees the raw buffer, installs a fresh `EFI_LOADED_IMAGE_PROTOCOL` on a child handle, and calls its entry point.
   - `uefi-boot` (`ib-payload` + `bs-startimage-hook`) initializes the 32 MiB `EfiRuntimeServicesData` bump heap and `PML4[255]` identity tables, loads/relocates and deletes `\ib-hva.dll`, installs the one-shot Boot Services `StartImage` detour and `IbBootmgfwHookProtocol`, and returns `EFI_SUCCESS` (resident).
   - BDS loads/starts genuine `bootmgfw.efi` -> `bootmgfw::place_hooks` (`ImgpLoadPeImage`) -> `winload.efi` -> `hvloader.dll` (`LaunchHv`) -> post-`ExitBootServices` `hyperv::place_hooks` (maps `PML4[255]` into Hyper-V CR3, calls HVA `entry_point(&BootInfo)`, hooks VMEXIT call site via `CODE_CAVE_16`) -> Windows + Hyper-V live.

### Path B — Clean-BCD Standalone (`uefi-boot --features standalone-boot`, Secure Boot OFF)

- Stages persistent `\EFI\hyper-reV\uefi-boot-standalone.efi` and `\EFI\hyper-reV\hyperv-attachment.dll` (not deleted on read), reuses or creates a second firmware BCD entry with one-shot `{fwbootmgr} bootsequence` auto-revert, and never modifies `bootmgfw.efi`.
- `uefi-boot` initializes runtime memory, loads HVA, and directly loads, hooks, and starts `\efi\microsoft\boot\bootmgfw.efi` -> `winload` -> `hvloader` -> Hyper-V -> Windows.

### Path C — Secure-Boot-ON / TPM-Replay Chain (`secure-chain/` + `uefi-boot --features ib-payload`)

- Requires user-supplied MS-signed `shim 16+` (`shimx64.efi`, `mmx64.efi`, `SHIM_LOCK` GUID `{605DAB50-E046-4300-ABB6-3DD810DD8B23}`), target-recorded `tcglog.ib`, and board-specific AMI `Setup` NVRAM offset (`{EC87D643-EBA4-4BB5-A1E5-3F3E36B20DA9}`: AMI default `0x1B`, Gigabyte B660 GAMING X DDR4 F35 IFR-confirmed `0x1F` [`TCG_2 = 0x02`, `TCG_1_2 = 0x01`]; `0xFFFF` = lite sentinel skipping flip/replay, leaving PCR4/PCR7 dirty).
- **Boot 1:** Firmware (Secure Boot ON) -> `shim` -> `MokManager` (one-time physical-presence enrollment) -> MOK-signed `ib-loader.efi` -> flips `Setup[offset]` `TCG 2.0 -> 1.2` guarded by `failsafe.rs` + `\ib-flip.flg` (never returns to shim while shim occupies `bootmgfw.efi`) -> cold reset.
- **Boot 2:** Firmware leaves SHA-256 PCR0–7 zeroed -> `shim` -> `ib-loader.efi` restores genuine `bootmgfw.efi` **before** `ib_uacpi::init()`, wipes staged ESP files, initializes uACPI + TPM 2.0 CRB, replays `tcglog.ib` across matched active banks (hard error if active SHA-256 is missing; PCR16 self-test gated behind default-off `tcg2-self-test`), installs fake `EFI_TCG2_PROTOCOL` (drops PCR0–7 extends), clears MOK/SBAT/SSP residue and restores `Setup[offset] -> 2`, then hand-maps `\ib-load.efi` (`uefi-boot-ib-payload.efi`) keeping pages resident on `Status::SUCCESS` (`resident-payload`).
- **Protocol hand-off (replaces bypassed `gBS->StartImage` detour):** Because `LoadImage` of genuine signed `bootmgfw.efi` rewrites the CRC-validated Boot Services table, `uefi-boot` (`ib-payload`) installs **`IbBootmgfwHookProtocol`** (GUID `4a8b3e12-7c94-4d5f-9a21-6e0f8b4c3d72`) on its image handle and returns. `ib-loader` (`#[cfg(feature = "resident-payload")]`) loads `bootmgfw.efi`, opens the protocol, calls `hook_bootmgfw(image)` -> `bootmgfw::place_hooks`, uninstalls the protocol, and calls `StartImage(bootmgfw.efi)` -> `winload` -> `hvloader` -> Hyper-V -> Windows.

### Path D — Legacy Replace-`bootmgfw` (default `uefi-boot`)

- Restores `\efi\microsoft\boot\bootmgfw.original.efi` -> `bootmgfw.efi` preserving timestamps, reads and deletes `\efi\microsoft\boot\hyperv-attachment.dll`, then hooks and starts `bootmgfw.efi`.

## 3. Core Runtime Interfaces & Lifetimes

- **`hyperv-attachment` init & VMEXIT:** `entry_point(bi)` executes `mem::alloc::page::init` -> `vcpu::init` -> `arch::init` -> `vmexit::init` (publishes `ORIG_HANDLER` and `first::init(bi)`) -> `slat::hook::init` -> `logs::init` and returns `vmexit::detour`. On VMEXIT, `detour` runs `first::handle()` / `first::handle_non_bsp()`, snapshots `GuestRegs` **before** `orig_handler`, runs `orig_handler`, dispatches `Cpuid` (`hypercall::handle`) / `SlatViolation` / `Nmi`, and writes modified `regs` back if handled.
- **AMD SVM `Vmcb` layout:** `VmcbControl = 0x400`, `VmcbSaveState = 0x200`, `Vmcb = 0x600`, `tlb_control @ 0x5C` (verified against MSVC `offsetof` on upstream C++).
- **Hypercall ABI:** `cpuid` with `rcx = HcInfo` (`[15:0]` = `HcType 0..=10`, `[63:16]` = 48-bit `ALLOWED_KEY`), `rdx/r8/r9/r10/r11` = args. Usermode inline `asm!` preserves `rbx` without mutating `rsp`.
- **Usermode `AppState` drop order (CRITICAL):** Host profiles keep unwinding enabled (`[profile.dev]`/`[profile.release]`) plus `SetConsoleCtrlHandler`. `AppState` fields MUST remain declared in exact order: (1) `hooks: HookManager`, (2) `arena: HookArena`, (3) `kernel: KernelState`. Rust drops top-to-bottom, ensuring every `Shadow` calls `hc::hook_remove(gpa)` strictly before `VirtualFree` and before the `ntoskrnl` Pad arena drops.

## 4. Invariants & Active Constraints

### `hyperv-attachment` (Ring -1)
- **Strict lock hierarchy:** `1. SHADOW_MTX` (`SpinLock`) -> `2. HOOKS` (`RwSpinLock<HookState>`; never upgrade read to write in place) -> `3. logs::STATE` (`SpinLock`, disjoint from 1–2) -> `4. slab::BUCKETS[0..8]` -> `5. page::PAGE_MTX` (leaf).
- **NMI invariant:** `intr::nmi::process` -> `slat::hook::cache::handle` is 100% lock-free and allocation-free (`vcpus[id].flush_needed.swap(false, AcqRel)` + SLAT flush). Intel `nmi_entry`/`nmi_standalone_entry` save 15 GPR + 16 XMM (`movdqu`), execute `cld`, maintain 16-byte stack alignment (`sub rsp, 0x198`), and chain via `ORIGINAL_NMI_HANDLER`; live IDT[2] installation commits atomically via `core::arch::x86_64::cmpxchg16b`.
- **Bare-metal PE constraints:** Zero `__chkstk` (stack frames `< 4096 B`), zero `_fltused`, zero `.CRT$XCU`/TLS initializers, zero imports; `#[cfg(not(test))]` CRT memory ops live in `global_asm!`.
- **Memory & SLAT soundness:**
  - `FIRST_ONCE` 3-state `AtomicU8` (`Acquire`/`Release`) blocks secondary vCPUs until BSP finishes `wipe_boot_img`, `slat::init`, and `intr::nmi::init`.
  - `slab::PAGE_TABLE` is `[AtomicU8; 8192]`; `page::alloc` always zeroes returned pages; raw slab allocations cap at 63 pages.
  - `slat::cr3::{HYPERV, SHADOW}` use `AtomicU64` (`Release`/`Acquire`); live page tables and xAPIC MMIO use `volatile` or `AtomicU64` (`ICR_HIGH +0x310` strictly before `ICR_LOW +0x300`).
  - Intel EPT presence checks `(read | write | execute) != 0` (not bit 0 alone); `HookAdd` translates `shadow_gpa` via `translate_slat`.
  - `slat::cr3::merge` checks all 3 inventories (`list`, hidden heap range, `hidden_pages`) before collapsing a 2 MiB PDE and **conservatively retains retired PT pages** (no `page::free` after the unacknowledged async NMI flush broadcast).

### `uefi-boot`, `dxe-loader` & `pe`
- **Boot-stage separation:** Zero Boot Services calls, zero `ConOut` logging, and zero `alloc` after `ExitBootServices`.
- **Write protection:** Every hook/patch write to read-only code in `uefi-boot` routes through `arch::write_protected` (`WpGuard` clearing/restoring `CR0.WP`).
- **Unaligned PE safety:** `crates/pe` reads headers by value via `read_unaligned` and mutates via byte slices (never casts `&[u8]` to `&NtHeaders` or `&[SectionHeader]`).
- **`dxe-loader` cleanup:** Closes all file handles and frees raw file buffers strictly before transferring control to `\EFI\BOOT\jonas.efi`.

### Host Loader & Deployment Constraints
- **3-state Secure Boot detection:** Read-only Secure Boot status must distinguish `Enabled`, `Disabled`, and `Unknown / Unavailable`. Never treat `Unknown` as `OFF`, and never treat a read-only Secure Boot indicator as platform attestation.
- **Safety defaults:** All mutating loader APIs default to `ExecMode::DryRun`; `Setup All` halts immediately on any step failure; SPI BIOS write fails closed on locked boards without staging ESP files or rebooting.
- **Low-IL NTFS inheritance:** When built or stored under a Low-IL directory (such as a harness-labeled `dist\`), Windows caps elevated processes to Low integrity, blocking `bcdedit`/`mountvol`/BIOS/TPM APIs. Use external High-IL `CARGO_TARGET_DIR`, `loader-core::elevate` self-elevation (`%LOCALAPPDATA%\hyper-v-rs-loader\`), or `icacls <exe> /setintegritylevel High`.
- **Host CRT dependency:** Dynamically linked host EXEs (`hyper-v-rs.exe`, `ib-install.exe`, `ib-tcg-dump.exe`) require release `vcruntime140.dll` on minimal Windows SKUs (e.g. IoT COMPACT) unless built with `+crt-static`.
- **Usermode hypercall buffers:** Hypervisor cannot service guest page faults; usermode zeroes/touches buffers before hypercalls, locks shadow pages (`VirtualLock`), and keeps `rgpm`/`wgpm` stack scalars 8-byte aligned.

### Intentional Reference-Parity Deferrals (Not Port Defects)
- **`H1` (`slat::hook::ensure_shadow`):** Holds only `SHADOW_MTX` across `init_shadow()`/`deep_copy` (matching upstream `hook.cpp`/`hide.cpp`).
- **`H2` (hypercall R/W bounds):** Key-gated arbitrary physical/virtual R/W without a 512 GiB ceiling or heap-overlap guard (matches `hyper-reV` design).
- **`H3` (`HcType::HidePage`):** Performs no `cache::flush_all()` (matches `hide.cpp`).
- **`T4` (HVA `.reloc`):** Fully RIP-relative `hyperv_attachment.dll` builds legitimately emit an empty `BaseReloc` directory (0 disallowed relocations; accepted).
