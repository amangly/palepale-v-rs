# `insecure-boot` Integration Architecture & Build Specification (Phase H)

**Scope:** Read-only source-integration, ABI, and build-engineering analysis for vendoring [`insecure-boot`](https://github.com/qwnd-real/insecure-boot) (local reference checkout `C:\Users\Administrator\Documents\insecure-boot`, commit `5563884aa470c849d988e8b248794bb982445e31`, dual `MIT OR Apache-2.0`, Rust 2024 `no_std`) into `hyper-v-rs` (`C:\Users\Administrator\Documents\hyper-v-rs`) so `uefi-boot` executes as `ib-loader`'s manually mapped payload while Secure Boot remains enabled and TPM 2.0 SHA-256 PCR0–PCR7 + TCG event logs remain consistent with a genuine boot.

**Feasibility Verdict:** **FEASIBLE (with two mandatory ABI/lifecycle fixes identified in §2–§3).**
- Binary entry ABI between `ib-loader/src/payload.rs` and `uefi-boot/src/main.rs` is **100% compatible** (`extern "efiapi"`, `Handle`/`*mut c_void`, `*const c_void`/`*mut c_void`, `uefi::Status`/`usize`).
- All required build tools — including `clang 23.1.6`, `llvm-ar 23.1.6`, and `libclang.dll` — are **already installed** on this host at `C:\Program Files\LLVM\bin` (merely absent from default `PATH` / `LIBCLANG_PATH`). Both host tools (`ib-install`, `ib-tcg-dump`) are 100% pure Rust + `windows-sys` and build natively for `x86_64-pc-windows-msvc`.
- **Critical source-inspection finding (§3):** Merely suppressing `bootmgfw::start_hooked()` in `uefi-boot` and returning `EfiStatus::SUCCESS` would (1) leave `bootmgfw.efi` unhooked (so `winload`/`hvloader`/`Hyper-V` hooks never fire), and (2) trigger an immediate use-after-free because `ib-loader/src/payload.rs:121` calls `boot::free_pages(base, image.pages)` on payload return. Both are cleanly resolved via `uefi-boot`'s `ib-payload` one-shot `gBS->StartImage` hook plus a keep-resident toggle in vendored `ib-loader/src/payload.rs`.

---

## 1. Crate Inventory (`insecure-boot`)

Source checkout: `C:\Users\Administrator\Documents\insecure-boot` (commit `5563884aa470c849d988e8b248794bb982445e31`; `third-party/uacpi` submodule pinned at `45f2505e7f8c38c0c4429a28234b00cd1f0ae300`, tag `6.0.1`). Total: **10 crates**, **52 source files** (`.rs`/`.h`), **11,467 physical LOC** (`8,553` firmware + `2,914` host).

| Crate | Target | Purpose (from crate/module docs) | Key Source Files | Physical LOC | Direct Dependencies | Uses `uefi` Crate? | Pulls uACPI C (`uacpi-sys`)? |
|---|---|---|---|---:|---|---|---|
| `ib-loader` | `x86_64-unknown-uefi` (`bin`) | UEFI application entry point (`main.rs:1-22`): reads `ib-config.bin`, ensures TCG 1.2 (resetting if TCG 2.0), restores `bootmgfw.efi`, wipes staged artifacts, brings up uACPI, replays `tcglog.ib` into PCR0–PCR7 via TPM CRB, installs `EFI_TCG2_PROTOCOL`, clears MOK/SBAT/SSP residue + restores TCG 2.0, hand-maps/runs unsigned payload (`\ib-load.efi`), chain-loads `bootmgfw.efi`. Embeds `.sbat` section (`sbat.rs:25-35`). | `src/main.rs` (187), `src/payload.rs` (396), `src/nvram.rs` (284), `src/fs.rs` (279), `src/tcg2.rs` (144), `src/error.rs` (126), `src/replay.rs` (121), `src/bootmgfw.rs` (74), `src/sbat.rs` (35) | 1,646 | `ib-config`, `ib-tcg2`, `ib-tcglog`, `ib-tpm-crb`, `ib-tpm2`, `ib-uacpi`, `thiserror`, `uefi` | **Yes (direct)** | **Yes** (direct via `ib-uacpi`; transitive via `ib-tpm-crb`, `ib-tcg2`) |
| `ib-config` | `x86_64-unknown-uefi` + host (`no_std` lib) | Wire format for `ib-config.bin` (`src/lib.rs:1-18`): 14-byte little-endian struct (`"IBCONFIG"` magic, version `1`, `u16` byte offset of TPM UEFI Spec Version inside firmware `Setup` NVRAM variable). | `src/lib.rs` (190) | 190 | `thiserror` | No | No |
| `ib-tcg2` | `x86_64-unknown-uefi` (`no_std`+`alloc` lib) | `EFI_TCG2_PROTOCOL` (rev 1.1) implementation over a CRB TPM 2.0 (`src/lib.rs:1-17`): displaces firmware's `EFI_TCG_PROTOCOL` and `EFI_TCG2_PROTOCOL` (`lib.rs:239-294`), serves replayed event log + `EFI_TCG2_FINAL_EVENTS_TABLE` in `RUNTIME_SERVICES_DATA` (`final_events.rs:54`), drops PCR0–PCR7 extends to keep replayed banks intact. | `src/instance.rs` (671), `src/lib.rs` (314), `src/log.rs` (259), `src/pecoff.rs` (226), `src/hash.rs` (194), `src/final_events.rs` (151) | 1,815 | `ib-tcglog`, `ib-tpm-crb`, `ib-tpm2`, `digest`, `sha1` (`force-soft`), `sha2` (`force-soft`), `thiserror`, `uefi`, `uefi-raw` | **Yes (direct: `uefi` + `uefi-raw`)** | **Yes** (transitive via `ib-tpm-crb` → `ib-uacpi`) |
| `ib-tcglog` | `x86_64-unknown-uefi` + host (`no_std` lib) | Flat, allocator-free `tcglog.ib` replay-dump format (`src/lib.rs:1-28`): fixed header, bank table with expected PCR0–PCR7 digests, event table in log order, startup locality, and string/digest heap. | `src/layout.rs` (399), `src/dump.rs` (396), `src/lib.rs` (110), `src/algorithm.rs` (66) | 971 | `bitflags`, `thiserror` | No | No |
| `ib-tpm-crb` | `x86_64-unknown-uefi` (`no_std` lib) | TPM 2.0 Command Response Buffer (CRB) driver ported from Linux `tpm_crb.c` (`src/lib.rs:1-20`): locates ACPI `TPM2` table & `MSFT0101` `_CRS` via `ib-uacpi`, drives CRB MMIO directly under UEFI identity map, invokes ACPI `_DSM` start method when required. | `src/crb.rs` (653), `src/regs.rs` (252), `src/table.rs` (222), `src/mmio.rs` (160), `src/lib.rs` (140) | 1,427 | `bitflags`, `ib-uacpi`, `thiserror` | Transitive (via `ib-uacpi`) | **Yes** (transitive via `ib-uacpi`) |
| `ib-tpm2` | `x86_64-unknown-uefi` (`no_std` lib) | Allocation-free big-endian TPM 2.0 command/reply marshalling (`src/lib.rs:1-9`): `TPM2_GetCapability`, `TPM2_PCR_Read`, `TPM2_PCR_Extend`, and response-code validation. | `src/capability.rs` (180), `src/pcr.rs` (159), `src/lib.rs` (83), `src/codec.rs` (54) | 476 | `ib-tcglog`, `thiserror` | No | No |
| `ib-uacpi` | `x86_64-unknown-uefi` (`no_std`+`alloc` lib) | Supplies all `uacpi_kernel_*` C-ABI host primitives on UEFI Boot Services (`src/lib.rs:1-22`: identity-mapped memory, single-core BSP sync, boot-service timers, PCI/port I/O, console) and safe wrappers (`init`, `find_table`, `find_device`, `Resources`). | `src/io.rs` (459), `src/resources.rs` (248), `src/namespace.rs` (236), `src/sync.rs` (231), `src/platform.rs` (144), `src/time.rs` (111), `src/memory.rs` (106), `src/error.rs` (83), `src/lib.rs` (70), `src/tables.rs` (67), `src/console.rs` (48) | 1,803 | `uacpi-sys`, `uefi`, `x86_64` | **Yes (direct)** | **Yes (direct)** |
| `uacpi-sys` | `x86_64-unknown-uefi` (`no_std` lib, `links = "uacpi"`) | Compiles 19 uACPI C translation units (`build.rs:8-28`) with `UACPI_REDUCED_HARDWARE` for the UEFI ABI via `clang` + `llvm-ar`, and runs `bindgen` over `wrapper.h` (`build.rs:137-169`, `src/lib.rs:1-26`). | `build.rs` (170), `wrapper.h` (29), `src/lib.rs` (26) | 225 | Build-deps: `bindgen` (`0.72.1`, `runtime`), `cc` (`1.4.4`) | No | **Yes (origin — invokes `clang`, `llvm-ar`, `libclang`)** |
| `ib-install` | Host (`x86_64-pc-windows-msvc` / `gnu`, `bin`) | Windows staging CLI (`host/ib-install/src/main.rs:1-10`): preflights working-dir artifacts, loads/generates RSA-2048 MOK (`mok.key`/`mok.der`), Authenticode-signs `ib-loader.efi` in pure Rust, probes `Setup` writability, writes `MokNew`/`MokAuth`, mounts ESP via `mountvol`, backs up `bootmgfw.efi` → `\ib-bootmgfw.efi`, stages shim chain + payload + `tcglog.ib` + `ib-config.bin`. | `src/sign.rs` (576), `src/mok.rs` (451), `src/esp.rs` (234), `src/main.rs` (223), `src/firmware.rs` (209), `src/error.rs` (175) | 1,868 | `ib-config`, `ib-tcglog`, `clap`, `der`, `rand`, `rsa`, `thiserror`, `x509-cert`; Windows-only: `windows-sys` (`0.61.2`) | No | No |
| `ib-tcg-dump` | Host (`x86_64-pc-windows-msvc` / `gnu` / Linux, `bin`) | Captures the platform's genuine TCG event log (Windows `Tbsi_Get_TCG_Log_Ex` via `tbs.dll`, `source.rs:124-211`; Linux securityfs; or `--log PATH`), parses crypto-agile / legacy records, folds PCR0–PCR7, self-verifies replay, and writes `tcglog.ib`. | `src/tcg.rs` (313), `src/source.rs` (230), `src/main.rs` (210), `src/encode.rs` (113), `src/fold.rs` (105), `src/error.rs` (75) | 1,046 | `ib-tcglog`, `clap`, `digest`, `sha1`, `sha2`, `thiserror`; Windows-only: `windows-sys` (`0.61.2`) | No | No |

**Workspace dependency isolation highlights:**
- `uefi = 0.40.0` (with `alloc`, `global_allocator`, `panic_handler`) and `uefi-raw = 0.16.0` live strictly inside `ib-loader`, `ib-tcg2`, and `ib-uacpi` (`Cargo.toml:20-28`).
- `hyper-v-rs/crates/uefi-boot` uses **zero** `uefi` / `uefi-raw` crates (hand-rolled `crates/uefi-boot/src/efi/` depending only on `shared`, `ia32`, `pe`, `crates/uefi-boot/Cargo.toml:16-19`). The two firmware trees share **no Rust types or Cargo dependency edges** — they meet solely at the compiled PE32+ UEFI entry-point ABI.
- `sha1` and `sha2` in the firmware workspace enable `features = ["force-soft"]` (`Cargo.toml:41-46`) because `x86_64-unknown-uefi` compiles without SSE.

---

## 2. Image-Invocation ABI (`ib-loader` → `uefi-boot`)

### 2.1 Hand-Rolled PE32+ Loader in `ib-loader` (`crates/ib-loader/src/payload.rs`)

Because the payload is unsigned, UEFI Secure Boot `BootServices::LoadImage` would reject it (`SECURITY_VIOLATION`). `ib-loader` therefore maps and executes `\ib-load.efi` itself in `payload::run(pe: &[u8])` (`crates/ib-loader/src/payload.rs:107-125`):

1. **Header & section parsing (`parse`, `payload.rs:162-249`):**
   - Verifies DOS magic `"MZ"` (`0x00..0x02`), reads `e_lfanew` (`u32` at `0x3c`), verifies `"PE\0\0"`, and requires PE32+ optional header magic `0x020b` (`payload.rs:163-177`).
   - Extracts `AddressOfEntryPoint` (`opt + 16`), `ImageBase` (`opt + 24`), `SizeOfImage` (`opt + 56`), `SizeOfHeaders` (`opt + 60`), validating `size > 0`, `headers <= size`, `headers <= pe.len()`, and `entry < size` (`payload.rs:179-186`).
   - Reads Data Directory index `5` (`BASERELOC`) if `NumberOfRvaAndSizes > 5`, validating `address + len <= size` (`payload.rs:188-203`).
   - Walks all `NumberOfSections` 40-byte section headers, validating every non-empty section's raw file range (`PointerToRawData..+SizeOfRawData`) and virtual extent (`VirtualAddress..+mapped_len <= size`) (`payload.rs:205-238`).
   - Computes `pages = size.div_ceil(PAGE_SIZE)` (`PAGE_SIZE = 4096`, `payload.rs:247`).
2. **Page allocation (`allocate`, `payload.rs:256-259`):**
   - Calls `uefi::boot::allocate_pages(AllocateType::AnyPages, MemoryType::LOADER_CODE, image.pages)`.
3. **Header & section copy (`copy`, `payload.rs:267-287`):**
   - Zero-fills the entire `[base, base + image.size)` allocation (`memory.fill(0)`), copies `image.headers` bytes to offset `0`, and copies `min(raw_len, mapped_len)` bytes for each non-empty section to `section.mapped`.
4. **Base relocation (`relocate`, `payload.rs:295-345`):**
   - Computes `delta = (base.as_ptr() as u64).wrapping_sub(image.base)`. If `delta == 0` or the relocation directory is empty, skips relocation (`payload.rs:296-299`).
   - Copies the mapped relocation directory into a temporary `Vec<u8>` (`payload.rs:308`) and processes each relocation block (`page_rva`, `block_size`).
   - Supports `IMAGE_REL_BASED_ABSOLUTE` (`0`, skipped) and `IMAGE_REL_BASED_DIR64` (`10`, patches 64-bit little-endian pointer at `page + (word & 0x0fff)` with `held + delta`); rejects any other type with `Error::UnsupportedRelocation` (`payload.rs:321-338`).
   - *Debug-build caveat:* `payload.rs:337` uses `held + delta` (unchecked `+` rather than `wrapping_add`). Because `delta` is formed via `wrapping_sub` (L296), relocating downward (`base < image.base`) produces a high-bit `delta` that overflows `held + delta` in debug builds with overflow checks enabled. Release builds wrap identically to `wrapping_add`; changing L337 to `held.wrapping_add(delta)` during P1/P2 eliminates the debug panic.
5. **Entry invocation (`call`, `payload.rs:96, 348-358`):**
   ```rust
   // crates/ib-loader/src/payload.rs:96
   type Entry = unsafe extern "efiapi" fn(Handle, *const c_void) -> Status;

   // crates/ib-loader/src/payload.rs:348-358
   fn call(base: NonNull<u8>, image: &Image) -> Status {
       let table = system_table_raw()
           .map_or(core::ptr::null(), |table| table.as_ptr().cast::<c_void>());
       unsafe {
           let entry: Entry = core::mem::transmute(entry(base, image));
           entry(boot::image_handle(), table)
       }
   }
   ```
6. **Post-return cleanup (`run`, `payload.rs:117-125`):**
   - Immediately frees the mapped image pages (`unsafe { boot::free_pages(base, image.pages) }`), logs `returned`, and returns `Ok(())` even if `returned` was an error status (`payload.rs:100-101, 121-124`).

### 2.2 Target Entry Signature in `hyper-v-rs` (`crates/uefi-boot/src/main.rs`)

```rust
// crates/uefi-boot/src/main.rs:10-20
#[unsafe(no_mangle)]
pub extern "efiapi" fn efi_main(image_handle: *mut c_void, system_table: *mut c_void) -> usize {
    unsafe {
        uefi_boot::efi::init_tables(image_handle, system_table.cast());
        uefi_boot::run_uefi_main().value()
    }
}
```

### 2.3 ABI-Level Reconciliation Table

| Boundary Element | `ib-loader` Caller (`payload.rs:96, 355-356`) | `uefi-boot` Callee (`main.rs:11`) | Machine ABI (`x86_64-unknown-uefi`) | Verdict & Reconciliation |
|---|---|---|---|---|
| **Calling Convention** | `extern "efiapi"` | `extern "efiapi"` | MS x64 ABI: arg1=`rcx`, arg2=`rdx`, 32-byte shadow space, 16-byte stack alignment at `call`, return=`rax`, `rbx`/`rbp`/`rdi`/`rsi`/`r12-r15` callee-saved | **EXACT MATCH.** |
| **Arg 1 (`image_handle`)** | `uefi::Handle` (`#[repr(transparent)]` non-null `*mut c_void`, 8 B) | `*mut c_void` (8 B) | 64-bit pointer in `rcx` | **ABI-IDENTICAL.** Semantic note below (`LoadedImage` points to `ib-loader`). |
| **Arg 2 (`system_table`)** | `*const c_void` (from `system_table_raw()`, 8 B) | `*mut c_void` (8 B) | 64-bit pointer in `rdx` | **ABI-IDENTICAL.** Constness is erased at ABI; firmware `EFI_SYSTEM_TABLE` is live & mutable, and `efi::init_tables` (`crates/uefi-boot/src/efi/mod.rs:233-255`) only reads `boot_services` and `con_out`. |
| **Return Value** | `uefi::Status` (`uefi_raw::Status`, `#[repr(transparent)]` newtype over `usize`, 8 B; `SUCCESS = 0`, `ERROR_BIT = 1 << 63`) | `usize` (`EfiStatus::value()`, `crates/uefi-boot/src/efi/status.rs:21, 52`, `#[repr(transparent)] struct EfiStatus(pub usize)`, 8 B; `SUCCESS = 0`, `ERROR_BIT = 1 << 63`) | 64-bit unsigned integer in `rax` | **BINARY ABI IDENTICAL — ZERO MISMATCH.** `uefi_raw::Status` has no niche and accepts all `usize` bit patterns; both encode `EFI_SUCCESS` as `0` and UEFI errors with bit 63 set. No shim or wrapper needed. |
| **PE32+ Format & Relocs** | Requires PE32+ (`0x020b`), in-bounds `AddressOfEntryPoint`, only `DIR64`/`ABSOLUTE` relocs | `uefi-boot.efi` is PE32+ EFI app (subsystem 10), entry=`efi_main`, only `DIR64`/`ABSOLUTE` relocs (verified in Phase E/F Tier-4 gate, `docs/PLAN.md:11`) | Standard PE32+ image | **COMPATIBLE.** |

### 2.4 Semantic Differences Across the Hand-Mapped Boundary (Must Handle in P2)

1. **`LoadedImage` identity (`payload.rs:9-12` vs `crates/uefi-boot/src/efi/boot.rs:185-234`):**
   `ib-loader` passes its own `boot::image_handle()`. When `uefi-boot`'s `efi::boot::find_boot_info()` queries `EFI_LOADED_IMAGE_PROTOCOL` on that handle:
   - `device_handle` is the **ESP boot volume** (desirable — `uefi-boot` finds `hyperv-attachment.dll` and `\efi\microsoft\boot\bootmgfw.efi` on the same volume).
   - `image_base` and `image_size` (`CURR_PHYS_BASE`, `CURR_IMG_SIZE`, `crates/uefi-boot/src/efi/boot.rs:232-233`) report **`ib-loader.efi`'s physical range**, NOT `uefi-boot`'s manually mapped allocation.
   - Later, `hyperv-attachment`'s first-VMEXIT handler (`crates/hyperv-attachment/src/vmexit/first/mod.rs:71-111`) zeroes `[BootInfo.boot_img.base .. +size)`. Zeroing `ib-loader.efi` post-`ExitBootServices` is safe for Windows attestation (the `EFI_TCG2_FINAL_EVENTS_TABLE` lives in a separate `RUNTIME_SERVICES_DATA` pool allocation, `crates/ib-tcg2/src/final_events.rs:54`, not inside `ib-loader`'s PE image), but leaves `uefi-boot`'s own mapped pages unwiped unless `uefi-boot` computes its own image range (or sets `CURR_IMG_SIZE = 0` under `ib-payload` if wiping `ib-loader` is undesired). Recommended for P2: under `ib-payload`, either keep `ib-loader` wipe or set `boot_img.size = 0` (explicitly documented; `wipe_boot_img_with` has an explicit `size == 0` no-op contract at `first/mod.rs:63, 78-80`).
2. **Global allocator & console:** `uefi-boot`'s `deps/alloc.rs` calls `gBS->AllocatePool` / `FreePool`, and `uefi_log!` writes to `gST->ConOut`. Both remain live and valid inside `payload::run` because `ib-loader` runs pre-`ExitBootServices` (`crates/ib-loader/src/main.rs:19-22`).
3. **Payload page lifetime on return:** Addressed directly in §3 below.

---

## 3. Chainload Reconciliation (`bootmgfw.efi` Ownership)

### 3.1 The Conflict in Current Code

Both codebases independently launch `\EFI\Microsoft\Boot\bootmgfw.efi`:

- **Codebase A (`crates/ib-loader`):**
  1. `main.rs:99`: `bootmgfw::restore(&mut volume)?` restores `\ib-bootmgfw.efi` → `\EFI\Microsoft\Boot\bootmgfw.efi` with original timestamps/attributes.
  2. `main.rs:110-117`: securely wipes `\ib-load.efi`, `\tcglog.ib`, `\ib-bootmgfw.efi`, `mmx64.efi`, `grubx64.efi`, and `\ib-config.bin`.
  3. `main.rs:121-136`: replays PCR0–PCR7, installs `EFI_TCG2_PROTOCOL`, clears MOK/SBAT/SSP residue and restores `Setup[offset]` to TCG 2.0.
  4. `main.rs:138` → `main.rs:153-156` (`tail`):
     ```rust
     fn tail(payload: &[u8]) -> Result<()> {
         payload::run(payload)?;
         bootmgfw::start()
     }
     ```
     where `bootmgfw::start()` (`crates/ib-loader/src/bootmgfw.rs:60-74`) calls `boot::load_image(\EFI\Microsoft\Boot\bootmgfw.efi)` and `boot::start_image(image)`.
- **Codebase B (`crates/uefi-boot`):**
  - `crates/uefi-boot/src/lib.rs:158-208` (`run_uefi_main_with`) and `lib.rs:229-258` (`run_uefi_main`):
    1. `efi::boot::find_boot_info()` (`lib.rs:163, 233`)
    2. `mem::init_with(efi::boot::alloc_runtime_pages)` (`lib.rs:174, 238`)
    3. `hva::load_from_disk()` (`lib.rs:185, 243`)
    4. **Chainload step (`lib.rs:196-200, 245-256`):**
       - If `standalone-boot`: calls `bootmgfw::start_hooked()` (`crates/uefi-boot/src/bootmgfw/mod.rs:604-615`), which builds the device path for `\efi\microsoft\boot\bootmgfw.efi`, calls `Image::load_from_device_path_bytes`, calls `place_hooks(&boot_img)` (patching `bootmgfw.efi`'s `ImgpLoadPeImage` to `load_pe_image_detour`), and calls `Image::start(&boot_img)`.
       - If default (no `standalone-boot`): calls `bootmgfw::restore_and_start_hooked()` (`bootmgfw/mod.rs:668-673`), which first tries to restore `\efi\microsoft\boot\bootmgfw.original.efi` (which does **not** exist under `ib-install`, causing immediate `NOT_FOUND`!) and then calls `start_hooked()`.

Having both images call `StartImage(bootmgfw.efi)` is broken: if `uefi-boot` ran default mode it fails with `NOT_FOUND` on `bootmgfw.original.efi`; if it ran `standalone-boot` and `bootmgfw` ever returned (e.g. boot error/menu exit), `ib-loader::tail` would launch `bootmgfw.efi` a second time.

### 3.2 Recommended Resolution: `ib-payload` Feature + One-Shot `gBS->StartImage` Hook + Resident Payload

**Primary decision:** Add a build-time Cargo feature **`ib-payload`** in `crates/uefi-boot/Cargo.toml` (mutually exclusive with `standalone-boot` via `compile_error!`) so that `uefi-boot` prepares the runtime heap, loads `hyperv-attachment.dll`, arms the `bootmgfw` hook interception, and **returns `EfiStatus::SUCCESS` to `ib-loader`** — leaving **`ib-loader::bootmgfw::start()`** as the sole caller of `BootServices::StartImage` on `bootmgfw.efi`.

#### Exact Suppression Site in `crates/uefi-boot/src/lib.rs`
Under `#[cfg(feature = "ib-payload")]`:
- **Suppressed calls:** `bootmgfw::start_hooked()` (`crates/uefi-boot/src/lib.rs:197, 249`) and `bootmgfw::restore_and_start_hooked()` (`crates/uefi-boot/src/lib.rs:199, 255`) are **NOT called**. `uefi-boot` never calls `Image::load_from_device_path_bytes` or `Image::start` on `bootmgfw.efi`, and never touches `ORIG_BOOTMGFW_PATH`.
- **Replaced step 5 in `run_uefi_main` (`lib.rs:255-281`):** Instead of starting `bootmgfw.efi`, `run_uefi_main` dispatches through `run_uefi_main_with` to call `bootmgfw::arm_ib_chainload_hook()` (described below) and returns `EfiStatus::SUCCESS` (or the hook-arm error status) to `efi_main` → `ib-loader::payload::run`.

#### Critical Companion Requirements (Uncovered by Source Inspection)

Merely skipping `bootmgfw::start_hooked()` and returning `EfiStatus::SUCCESS` would silently break the hypervisor chain for two concrete reasons proven by the source code:

1. **Why a hook-arm step is mandatory before returning:**
   During `efi_main`, neither `bootmgfw.efi`, `winload.efi`, `hvloader.dll`, nor `hvix64.exe`/`hvax64.exe` is loaded in memory yet. In `hyper-v-rs`, `winload::place_hooks` (`crates/uefi-boot/src/winload/mod.rs`) is triggered only from `bootmgfw::load_pe_image_detour` (`crates/uefi-boot/src/bootmgfw/mod.rs:369-384`), which is installed by `bootmgfw::place_hooks(&boot_img)` (`bootmgfw/mod.rs:527-553`) **after** `LoadImage(bootmgfw.efi)` and **before** `StartImage(bootmgfw.efi)`.
   - **Solution (`bootmgfw::arm_ib_chainload_hook()`):** Replace `(*gBS).start_image` (in `EFI_BOOT_SERVICES`, recomputing `EFI_TABLE_HEADER.crc32` per UEFI Spec §4.2, and saving the original function pointer in a `SyncCell`) with a one-shot `extern "efiapi"` trampoline `ib_start_image_detour(image_handle, exit_data_size, exit_data)`.
   - When `ib-loader::bootmgfw::start()` (`crates/ib-loader/src/bootmgfw.rs:63-71`) calls `boot::load_image(\EFI\Microsoft\Boot\bootmgfw.efi)` and then `boot::start_image(image)`:
     1. `ib_start_image_detour` immediately restores the original `(*gBS).start_image` pointer (and header CRC32).
     2. Calls existing `bootmgfw::place_hooks(&Image::from_handle(image_handle))` (`bootmgfw/mod.rs:527-553`) — which reads `LoadedImageProtocol` on `image_handle`, scans for `sig::LOAD_PE_IMG`, and installs `load_pe_image_detour` into `bootmgfw.efi`.
     3. Tail-calls original `StartImage(image_handle, exit_data_size, exit_data)`.
   - From that point onward, the exact battle-tested `bootmgfw` → `winload` → `hvloader` → `hyperv` → `hyperv-attachment.dll` hook chain executes identically to standalone mode!

2. **Why `ib-loader/src/payload.rs:121` MUST keep payload pages resident on `Status::SUCCESS`:**
   Look at `crates/ib-loader/src/payload.rs:117-124`:
   ```rust
   let returned = call(base, &image);
   let freed = unsafe { boot::free_pages(base, image.pages) };
   ```
   Because `ib_start_image_detour`, `load_pe_image_detour`, `winload::*`, `hvloader::*`, `hyperv::*`, and all `uefi-boot` statics (`LOAD_PE_IMAGE_HK`, `HVA_ENTRY_POINT`, `MEM_HEAP`, etc.) reside inside `uefi-boot`'s mapped `LOADER_CODE` pages, calling `boot::free_pages(base, image.pages)` upon return would **immediately cause a Use-After-Free** when `ib-loader::bootmgfw::start()` calls `LoadImage`/`StartImage`!
   - **Solution (surgical 4-line guard in vendored `secure-chain/crates/ib-loader/src/payload.rs:117-125`):** Add a Cargo feature `resident-payload` (enabled in our `ib-loader` build for `hyper-v-rs`): when `returned == Status::SUCCESS`, skip `boot::free_pages(base, image.pages)` so `uefi-boot`'s `MemoryType::LOADER_CODE` allocation stays live through `bootmgfw` → `winload` → `hvloader` (matching normal firmware `LoadImage` lifetime); if `returned != Status::SUCCESS`, still free the pages cleanly.

3. **`hyperv-attachment.dll` path under `ib-payload` (`crates/uefi-boot/src/hva/mod.rs`):**
   - Under `standalone-boot`, `HVA_PATH` is `\EFI\hyper-reV\hyperv-attachment.dll` with `should_delete = false` (leaves persistent ESP files).
   - Under `ib-payload`, to match `insecure-boot`'s one-shot self-erasing design and `loader-core::secure_chain` (`\ib-hva.dll`), `HVA_PATH` selects `HVA_PATH_IB_PAYLOAD = "\\ib-hva.dll\0"` with `FileMode::ALL` and `should_delete = true` (read into the `EfiRuntimeServicesData` bump heap and immediately deleted via `File::delete`), leaving **zero staged files on the ESP** before `ib-loader` starts `bootmgfw.efi`. (Default non-standalone, non-`ib-payload` builds continue to use `HVA_PATH_STANDARD = "\\efi\\microsoft\\boot\\hyperv-attachment.dll\0"`.)

### 3.3 Comparison with Alternative (Passthrough Direct-Chainload)

| Criterion | Recommended: `ib-payload` + `gBS->StartImage` Hook + `resident-payload` | Alternative: `uefi-boot --features standalone-boot` Direct Chainload |
|---|---|---|
| Single `bootmgfw.efi` starter | **Yes** (`ib-loader::bootmgfw::start()` only) | Only if `StartImage` never returns; double-starts on menu exit / error fallback |
| `ib-loader` changes required | 1 gated `if` around `boot::free_pages` (`payload.rs:121`) + `wrapping_add` (`payload.rs:337`) | Zero (on happy path only) |
| `uefi-boot` changes required | `ib-payload` feature, suppress `start_hooked`/`restore_and_start_hooked` in `run_uefi_main`, one-shot `gBS->StartImage` hook, self-deleting HVA path | Zero (except leaves `\EFI\hyper-reV\hyperv-attachment.dll` on ESP) |
| `ib-tcg2` lifecycle on error | Clean: if `uefi-boot` fails before `StartImage`, `ib-loader` cleanly frees pages & uninstalls `EFI_TCG2_PROTOCOL` (`main.rs:144-147`) | Ambiguous if `uefi-boot` partially hooks then returns |
| Self-erasing ESP parity | **Full** (`\ib-hva.dll` deleted by `uefi-boot` before returning) | Leaves `\EFI\hyper-reV\` on ESP |

---

## 4. Workspace Placement & File Map

### 4.1 Recommended Layout: Isolated `secure-chain/` Sibling Workspaces

Vendor Codebase A into `C:\Users\Administrator\Documents\hyper-v-rs\secure-chain\` as **its own isolated Cargo workspace pair** (preserving upstream's clean firmware/host split):

- `hyper-v-rs/Cargo.toml`: add `exclude = ["secure-chain"]` (alongside existing `members` / `default-members`).
- `hyper-v-rs/secure-chain/Cargo.toml`: standalone `[workspace]` (`resolver = "3"`, `edition = "2024"`) containing the 8 `x86_64-unknown-uefi` firmware crates, paired with `secure-chain/.cargo/config.toml` (`target = "x86_64-unknown-uefi"`).
- `hyper-v-rs/secure-chain/host/Cargo.toml`: standalone `[workspace]` (`resolver = "3"`, `edition = "2024"`) containing `ib-install` and `ib-tcg-dump` (which depend on `../crates/ib-config` and `../crates/ib-tcglog`).

**Why this isolation is essential:**
1. Keeps `uefi 0.40.0` / `uefi-raw 0.16.0` / `bindgen 0.72.1` / `cc 1.4.4` / uACPI C sources completely out of `hyper-v-rs`'s root `Cargo.lock` and hand-rolled `crates/uefi-boot`.
2. Leaves every existing `hyper-v-rs` alias (`cargo check-host`, `cargo check-uefi`, `cargo check-hva-intel`, `cargo check-hva-amd`, `cargo test-host`, `cargo test-hva-*`) **100% untouched** and fast (zero `clang`/`libclang` requirement for normal `hyper-v-rs` builds).
3. Avoids resolver mismatch (`hyper-v-rs/Cargo.toml:2` uses `resolver = "2"`, while `insecure-boot/Cargo.toml:12` uses `resolver = "3"`).
4. Matches the existing repository convention already used by `tools/hyperv-rs-loader/` (which is also an isolated nested workspace).

### 4.2 Source Path Mapping (Codebase A → `hyper-v-rs/secure-chain/`)

| Source Path in `C:\Users\Administrator\Documents\insecure-boot` | Target Path in `C:\Users\Administrator\Documents\hyper-v-rs` | Notes |
|---|---|---|
| `Cargo.toml`, `Cargo.lock`, `rust-toolchain.toml`, `rustfmt.toml`, `.cargo/config.toml` | `secure-chain/Cargo.toml`, `Cargo.lock`, `rust-toolchain.toml`, `rustfmt.toml`, `.cargo/config.toml` | Preserves firmware workspace + `x86_64-unknown-uefi` default target + strict clippy lints |
| `LICENSE-MIT`, `LICENSE-APACHE`, `README.md` | `secure-chain/LICENSE-MIT`, `LICENSE-APACHE`, `README.md` | Retains dual MIT/Apache-2.0 attribution |
| `crates/ib-loader/**` | `secure-chain/crates/ib-loader/**` | P2 adds `resident-payload` feature (`payload.rs:121`) + `wrapping_add` (`payload.rs:337`) |
| `crates/ib-config/**` | `secure-chain/crates/ib-config/**` | Unmodified |
| `crates/ib-tcg2/**` | `secure-chain/crates/ib-tcg2/**` | Unmodified |
| `crates/ib-tcglog/**` | `secure-chain/crates/ib-tcglog/**` | Unmodified |
| `crates/ib-tpm-crb/**` | `secure-chain/crates/ib-tpm-crb/**` | Unmodified |
| `crates/ib-tpm2/**` | `secure-chain/crates/ib-tpm2/**` | Unmodified |
| `crates/ib-uacpi/**` | `secure-chain/crates/ib-uacpi/**` | Unmodified |
| `crates/uacpi-sys/**` | `secure-chain/crates/uacpi-sys/**` | `build.rs:86-91` resolves `../../third-party/uacpi` → `secure-chain/third-party/uacpi` verbatim |
| `host/Cargo.toml`, `host/Cargo.lock` | `secure-chain/host/Cargo.toml`, `host/Cargo.lock` | Host workspace; path deps `../crates/ib-config`, `../crates/ib-tcglog` remain valid verbatim |
| `host/ib-install/**` | `secure-chain/host/ib-install/**` | P5 optionally extracts reusable `lib.rs` (or invokes compiled `ib-install.exe`) |
| `host/ib-tcg-dump/**` | `secure-chain/host/ib-tcg-dump/**` | P5 optionally extracts reusable `lib.rs` (or invokes compiled `ib-tcg-dump.exe`) |
| `third-party/uacpi` (git submodule `45f2505e`, tag `6.0.1`) | `secure-chain/third-party/uacpi` | See §4.3 below |
| *(not vendored)* `CLAUDE.md`, `assets/comparison.png`, `.git*` | *(omit)* | Keep workspace clean; `hyper-v-rs/AGENTS.md` governs |

### 4.3 `third-party/uacpi` Submodule Handling

`crates/uacpi-sys/build.rs:85-100` resolves `CARGO_MANIFEST_DIR/../../third-party/uacpi/source/uacpi.c` — which maps directly to `secure-chain/third-party/uacpi/source/uacpi.c` with **zero edits to `build.rs`**.

- **Option A — Git submodule (Recommended):** Register `secure-chain/third-party/uacpi` in `hyper-v-rs/.gitmodules` pointing to `https://github.com/uACPI/uACPI.git` pinned to exact commit `45f2505e7f8c38c0c4429a28234b00cd1f0ae300` (v6.0.1). Keeps `hyper-v-rs` git history lean and mirrors upstream's exact `build.rs:95` error message (`run git submodule update --init`).
- **Option B — Vendored copy:** Copy the 19 C sources + `include/` from `insecure-boot/third-party/uacpi` directly into `secure-chain/third-party/uacpi/` (preserving uACPI's MIT license). Eliminates submodule-init friction for air-gapped clones at the cost of ~40k LOC of third-party C in git.

**`docs/FILE_MAP.tsv` tracking:** Per `AGENTS.md` §2.4, only the Coordinator updates `docs/FILE_MAP.tsv`. Track vendored `secure-chain/` crates in a separate Phase H section (or separate `docs/SECURE_CHAIN_MAP.tsv`) so the 141 `hyper-reV` C++→Rust port rows remain cleanly accounted.

---

## 5. Build Strategy

### 5.1 Host Toolchain & LLVM/Clang Detection (Verified Live)

| Component | Status on This Host | Exact Observed Path / Version |
|---|---|---|
| `rustc` / `cargo` | **Installed (active)** | `rustc 1.100.1 (20ddd0171 2026-11-25)`, `cargo 1.100.1 (3acc79c0c 2026-11-05)` (`stable-x86_64-pc-windows-msvc`) |
| Rust targets | **Installed** | `x86_64-pc-windows-msvc`, `x86_64-unknown-uefi`, `x86_64-unknown-linux-musl` |
| Rust components | **Installed** | `clippy`, `rustfmt`, `rust-src` (matches `insecure-boot/rust-toolchain.toml` verbatim) |
| `clang.exe` | **Installed (not in default `PATH`)** | `C:\Program Files\LLVM\bin\clang.exe` — `clang version 23.1.6` (`Target: x86_64-pc-windows-msvc`) |
| `llvm-ar.exe` | **Installed (not in default `PATH`)** | `C:\Program Files\LLVM\bin\llvm-ar.exe` — `LLVM version 23.1.6` |
| `libclang.dll` | **Installed (`LIBCLANG_PATH` unset)** | `C:\Program Files\LLVM\bin\libclang.dll` (`88,066,048` bytes) |
| `cargo metadata` (firmware & host) | **PASS (exit 0)** | Both `insecure-boot/Cargo.toml` and `insecure-boot/host/Cargo.toml` resolve cleanly with `--no-deps` |
| `qemu-system-x86_64` | Partial (Android emulator copy only) | `C:\Android\Sdk\emulator\qemu\windows-x86_64\qemu-system-x86_64.exe` (not mainline QEMU+OVMF) |
| `swtpm` | **Not installed** | `NOT_FOUND` in `PATH` (use WSL2/Linux or install `swtpm` + mainline QEMU + OVMF for P6) |

### 5.2 High-IL External `CARGO_TARGET_DIR` Build Pattern

Per `scripts/build-all-high.ps1:6-55`, `C:\Users\Administrator\Documents\hyper-v-rs` carries an inheritable `Mandatory Label\Low Mandatory Level` ACE. Any build output written inside the repo inherits Low-IL — causing spawned `cl.exe`/`clang.exe` to fail with `D8050` and capping produced host binaries to Low integrity (which blocks `mountvol`, `SeSystemEnvironmentPrivilege`, and `Tbsi_Get_TCG_Log_Ex`).

**Required environment wrapper (elevated Windows PowerShell, outside DSH Low-IL terminal):**

```powershell
$BuildDir = 'C:\Users\Administrator\hvrs-build-ib'
New-Item -ItemType Directory -Force "$BuildDir\tmp" | Out-Null
$env:CARGO_TARGET_DIR = $BuildDir
$env:TMP              = "$BuildDir\tmp"
$env:TEMP             = "$BuildDir\tmp"
$env:LIBCLANG_PATH    = 'C:\Program Files\LLVM\bin'
$env:PATH             = "C:\Program Files\LLVM\bin;$env:USERPROFILE\.cargo\bin;$env:PATH"
```

1. **Firmware build (`x86_64-unknown-uefi`):**
   - `uacpi-sys/build.rs:52-60, 107-169` invokes `clang --target=x86_64-unknown-windows-gnu -ffreestanding -fshort-wchar -mno-red-zone -fno-stack-protector -fno-stack-check -DUACPI_REDUCED_HARDWARE`, archives with `llvm-ar`, and runs `bindgen` against `libclang.dll` (`wrapper.h` asserts `_Static_assert(sizeof(unsigned long) == 4)`).
   - Command (from `secure-chain/`):
     `cargo build --release --features resident-payload` → `$BuildDir\x86_64-unknown-uefi\release\ib-loader.efi`
   - Command (from `hyper-v-rs/`):
     `cargo build-uefi --features ib-payload` → `$BuildDir\x86_64-unknown-uefi\release\uefi-boot.efi` (staged as `uefi-boot-ib-payload.efi` / `\ib-load.efi`)
   - Command (from `hyper-v-rs/`):
     `cargo build-hva-intel` / `cargo build-hva-amd` → `$BuildDir\hva-release\hyperv_attachment.dll` (staged as `hyperv-attachment.dll` / `\ib-hva.dll`)
2. **Host tools build (`x86_64-pc-windows-msvc`):**
   - Command (from `secure-chain/host/`):
     `cargo build --release --target x86_64-pc-windows-msvc` → `$BuildDir\x86_64-pc-windows-msvc\release\{ib-install.exe, ib-tcg-dump.exe}`

### 5.3 Native Windows MSVC Assessment (`ib-install` & `ib-tcg-dump`)

Upstream `README.md:166-172` cross-compiles `ib-install.exe` from Linux via `x86_64-pc-windows-gnu`. Source audit confirms **zero GNU/Linux-only assumptions** in either host crate when targeting `x86_64-pc-windows-msvc`:

- **`host/ib-install/src/sign.rs` (576 LOC):** 100% pure Rust (`der 0.8.0`, `rsa 0.10.0-rc.18`, `sha2 0.10.9`). Computes the Authenticode PE digest (excluding PE checksum and Certificate Table entry, sorting sections by raw offset), constructs DER PKCS#7 `SignedData` + `SpcIndirectData` + `WIN_CERTIFICATE`, and verifies the `.sbat` section exists (`sign.rs:319-337`). Requires **no** `osslsigncode`, `sbsign`, `signtool`, or OpenSSL.
- **`host/ib-install/src/mok.rs` (451 LOC):** 100% pure Rust (`rsa`, `x509-cert 0.3.0-rc.4`, `rand 0.10.2`) for RSA-2048 key generation and self-signed X.509 DER cert (`mok.key` / `mok.der`); uses `windows-sys 0.61.2` (`GetFirmwareEnvironmentVariableW`, `SetFirmwareEnvironmentVariableExW`, `GetLastError`) under `#[cfg(windows)]`. Uses `Duration::from_hours` (`mok.rs:42`, stable since Rust 1.91; host has `1.100.1`).
- **`host/ib-install/src/{firmware,esp}.rs`:** Uses standard Win32 APIs via `windows-sys` (`OpenProcessToken`, `LookupPrivilegeValueW`, `AdjustTokenPrivileges`, `GetFirmwareEnvironmentVariableExW`, `SetFirmwareEnvironmentVariableExW`, `GetLogicalDrives`, `GetFileTime`, `SetFileTime`) + `mountvol`.
- **`host/ib-tcg-dump/src/source.rs:124-211`:** Uses `Tbsi_Get_TCG_Log_Ex` via `windows-sys` (`Win32_System_TpmBaseServices` → `tbs.dll`), with `windows-targets` providing MSVC import libs automatically.
- **Note on upstream `SHIM_LOCK` GUID mismatch (resolved in vendored `secure-chain`):** Upstream `host/ib-install/src/mok.rs:263` writes `MokNew`/`MokAuth` under shim 16's GUID `{605DAB50-E046-4300-ABB6-3DD810DD8B23}`, whereas upstream `crates/ib-loader/src/nvram.rs:31` defined `SHIM_LOCK` as `{605DAB50-E046-4670-8A0C-6F9ABA2D42D7}` (relying on fallback `nvram::sweep()`). Vendored `secure-chain/crates/ib-loader/src/nvram.rs:31` is aligned to shim 16's `{605DAB50-E046-4300-ABB6-3DD810DD8B23}` so the direct wipe pass and `ib-install` agree.

---

## 6. Host-Tool Fusion (`loader-core` + `loader-cli` + `loader-gui`)

### 6.1 Current Architecture vs. Additive Deploy Profile

Currently `tools/hyperv-rs-loader/loader-core` (`lib.rs`, `detect.rs`, `sig.rs`, `build.rs`, `bcd.rs`) and `loader-gui` (`bridge.rs`, `app.rs`) implement a single deploy flow (**Clean-BCD**): copies `uefi-boot-standalone.efi` + `hyperv-attachment.dll` to `\EFI\hyper-reV\`, creates/reuses a BCD entry, schedules one-shot `{fwbootmgr} bootsequence`, never modifies `bootmgfw.efi`, and requires Secure Boot **OFF**. All mutating calls default to `ExecMode::DryRun` and are gated behind `ConfirmModal` (`loader-gui/src/bridge.rs:28-72`).

**Proposed fusion:** Add a `DeployProfile` enum to `loader-core` (and a profile selector toggle in `loader-gui` + `--profile clean-bcd|secure-chain` in `loader-cli`):

| Capability | `DeployProfile::CleanBcd` (existing, unchanged) | `DeployProfile::SecureChain` (new, Phase H) |
|---|---|---|
| Target Secure Boot state | OFF | **ON** (`SecureBoot == TRUE`) |
| `uefi-boot` variant | `uefi-boot-standalone.efi` (`--features standalone-boot`) | `uefi-boot-ib-payload.efi` (`--features ib-payload`) staged as `\ib-load.efi` |
| HVA artifact | `\EFI\hyper-reV\hyperv-attachment.dll` (persistent) | `\ib-hva.dll` (self-deleted on read by `uefi-boot`) |
| Step 1 — Capture TCG log | N/A | Invokes `ib-tcg-dump.exe` (or library API) on a genuine TCG 2.0 boot → saves & verifies `tcglog.ib` |
| Step 2 — Preflight & Probe | High-IL + `verify_signatures()` | High-IL + `SeSystemEnvironmentPrivilege` + `verify_signatures()` + `firmware::probe()` (`Setup` zero-change write-back) + verify user-supplied `shimx64.efi`/`mmx64.efi` + verify `tcglog.ib` + verify `ib-loader.efi` has `.sbat` |
| Step 3 — MOK & Signing | N/A | Persistent `mok.key`/`mok.der` in `$DistDir\mok\`; pure-Rust Authenticode-signs `ib-loader.efi` (never signs `uefi-boot`); checks `MokListRT`, writes `MokNew`/`MokAuth` if not yet enrolled, displays MokManager password (`"1234"` or user-chosen) |
| Step 4 — ESP Staging (`DryRun` first!) | `mountvol` → `\EFI\hyper-reV\` + BCD `bootsequence` | `mountvol` → backs up `bootmgfw.efi` → `\ib-bootmgfw.efi` (preserving `FILETIME`s), writes `\tcglog.ib`, `\ib-load.efi`, `\ib-hva.dll`, `\ib-config.bin`, stages `shimx64.efi` as `bootmgfw.efi`, `mmx64.efi`, signed `grubx64.efi`; `bcdedit /set hypervisorlaunchtype auto`; atomic rollback on copy failure |
| Revert action | Removes BCD entry + `\EFI\hyper-reV\` | **Pre-reboot revert:** restores `\ib-bootmgfw.efi` → `bootmgfw.efi`, removes staged `\ib-*`/`\tcglog.ib`/`mmx64.efi`/`grubx64.efi`, deletes pending `MokNew`/`MokAuth`. **Post-boot:** already self-erased by `ib-loader` |

**Implementation choice for P5:** Either (a) invoke the High-IL `ib-tcg-dump.exe` and `ib-install.exe` binaries from `loader-core` (after adding non-interactive CLI flags `--setup-offset 0x1b --workdir <dir>` to `ib-install` so stdin prompting at `host/ib-install/src/main.rs:119-140` is bypassed), or (b) add thin `lib.rs` exports to `ib-install`/`ib-tcg-dump` and call them directly from `loader-core`. Subprocess invocation with `--setup-offset` keeps `loader-core`'s dependency graph minimal (`serde` only, `tools/hyperv-rs-loader/loader-core/Cargo.toml:8-9`) and isolates `rsa`/`x509-cert`/`windows-sys` inside `secure-chain/host/`.

### 6.2 Required User-Supplied External Inputs

`loader-core` / `loader-gui` must validate and surface clear setup instructions for two external prerequisites that cannot be auto-generated:

1. **Signed Red Hat `shimx64.efi` + `mmx64.efi` (`MokManager`):**
   - Obtained by the user from Microsoft-UEFI-CA-signed distro releases of [`rhboot/shim`](https://github.com/rhboot/shim) (must be **shim 16+** matching `SHIM_LOCK` GUID `{605DAB50-E046-4300-ABB6-3DD810DD8B23}` in `host/ib-install/src/mok.rs:259-263`; shim 15.x uses a different GUID and will not see `MokNew`).
   - Placed in a user-selected directory (e.g. `C:\Users\Administrator\hyper-v-rs-dist\shim\{shimx64.efi, mmx64.efi}`).
2. **Firmware Setup Configuration & `Setup` Variable Offset:**
   - **UEFI Variable Runtime Protection** ("Password Protection of Runtime Variables") must be **disabled** in UEFI Setup (probed upfront by `firmware::probe()`, `host/ib-install/src/firmware.rs:53-77`).
   - **TPM UEFI Spec Version byte offset inside AMI `Setup` (`{EC87D643-EBA4-4BB5-A1E5-3F3E36B20DA9}`):** user-configurable hex/decimal input defaulting to **`0x1B`** (AMI Aptio default per `crates/ib-config/src/lib.rs:150` and `host/ib-install/src/main.rs:40`), written into 14-byte `ib-config.bin`.
   - *(Optional firmware recommendation from upstream `README.md:45-46`):* disabling the SHA-1 PCR bank in UEFI Setup prevents legacy TCG 1.2 measurements from populating SHA-1 banks while SHA-256 banks stay zeroed.

---

## 7. Combined End-to-End Flow & Phased Task Breakdown

### 7.1 Combined Install / Boot / Revert Sequence

```text
[0. GENUINE WINDOWS BOOT — Secure Boot ON, TPM UEFI Spec = TCG 2.0]
    loader-gui / ib-tcg-dump.exe (High-IL Admin)
      └─ Tbsi_Get_TCG_Log_Ex() → fold & self-verify → tcglog.ib

[1. STAGING — High-IL Admin, DryRun preview → ConfirmModal → Execute]
    loader-gui / ib-install (non-interactive --setup-offset 0x1B)
      ├─ firmware::probe() verifies AMI Setup is writable
      ├─ loads/generates mok.key + mok.der (RSA-2048); Authenticode-signs ib-loader.efi
      ├─ writes MokNew + MokAuth (if not already in MokListRT)
      ├─ backs up \EFI\Microsoft\Boot\bootmgfw.efi → \ib-bootmgfw.efi
      ├─ stages \tcglog.ib, \ib-config.bin, \ib-load.efi (= uefi-boot --features ib-payload),
      │         \ib-hva.dll (= hyperv-attachment.dll)
      ├─ stages shimx64.efi → \EFI\Microsoft\Boot\bootmgfw.efi, mmx64.efi, signed grubx64.efi
      └─ ensures bcdedit /set hypervisorlaunchtype auto

[2. BOOT 1 — Physical-Presence Consent + TCG Spec Flip]
    Firmware (Secure Boot ON, db verifies shim)
      └─▶ shimx64.efi (as bootmgfw.efi)
            └─▶ mmx64.efi (MokManager: user enters password & confirms MOK enrollment once)
                  └─▶ grubx64.efi (= MOK-signed ib-loader.efi)
                        └─ reads \ib-config.bin → checks Setup[offset]:
                           if TCG 2.0 (2) → writes TCG 1.2 (1) → COLD RESET (staged files kept)

[3. BOOT 2 — Replay, Impersonate, Payload, Hooked Windows Boot]
    Firmware (Secure Boot ON; TPM UEFI Spec = TCG 1.2 → SHA-256 PCR0–PCR7 stay ZERO)
      └─▶ shimx64.efi ─▶ grubx64.efi (ib-loader.efi)
            ├─ Setup[offset] == TCG 1.2 ✓
            ├─ restores \ib-bootmgfw.efi → \EFI\Microsoft\Boot\bootmgfw.efi (+ timestamps)
            ├─ reads \ib-load.efi + \tcglog.ib; securely zeroes & deletes all staged ib-* / shim files
            ├─ brings up uACPI → probes TPM 2.0 CRB → replays tcglog.ib into SHA-256 PCR0–PCR7
            ├─ installs fake EFI_TCG2_PROTOCOL (displacing firmware TCG/TCG2; drops PCR0–PCR7 extends)
            ├─ wipes Mok*/Sbat*/SSP* NVRAM residue & restores Setup[offset] → TCG 2.0
            ├─ payload::run(\ib-load.efi) [resident-payload enabled]:
            │     maps & relocates uefi-boot (ib-payload) into LOADER_CODE, calls efi_main(h, st)
            │       ├─ find_boot_info() (ESP device handle from ib-loader LoadedImage)
            │       ├─ mem::init_with(alloc_runtime_pages) (EfiRuntimeServicesData heap + PML4[255])
            │       ├─ hva::load_from_disk() (reads & deletes \ib-hva.dll, maps + relocates HVA)
            │       ├─ bootmgfw::arm_ib_chainload_hook() (one-shot gBS->StartImage wrapper)
            │       └─ returns EFI_SUCCESS (0) → ib-loader keeps uefi-boot pages resident
            └─ ib-loader::bootmgfw::start():
                  ├─ BootServices::LoadImage(\EFI\Microsoft\Boot\bootmgfw.efi) (Microsoft-signed ✓)
                  └─ BootServices::StartImage(bootmgfw_handle)
                        ├─ intercepted once by uefi-boot's StartImage wrapper:
                        │    restores gBS->StartImage, calls bootmgfw::place_hooks() (ImgpLoadPeImage)
                        └─▶ bootmgfw.efi ─▶ winload.efi (hooked) ─▶ hvloader.dll (hooked)
                              └─▶ ExitBootServices ─▶ launch_hv_detour ─▶ hyperv::place_hooks
                                    └─▶ hvix64/hvax64 + hyperv-attachment.dll LIVE ─▶ Windows!
                                          (SecureBoot=TRUE, PCR0–7 & TCG log = clean boot)

[4. REVERT]
    - Post-Boot-2: automatic (bootmgfw restored, all ESP staged files wiped, Setup=TCG 2.0, MOK vars cleared).
    - Pre-Reboot Abort: loader-gui "Revert Secure Chain" restores \ib-bootmgfw.efi → bootmgfw.efi,
      deletes \ib-* / \tcglog.ib / mmx64.efi / grubx64.efi, clears pending MokNew/MokAuth.
```

### 7.2 Phased, Disjoint Implementation Wave Breakdown

| Phase | Disjoint Ownership Scope | Concrete Deliverables | Verification Gate |
|---|---|---|---|
| **P1 — Vendor & Submodule Wiring** | `secure-chain/**`, `.gitmodules`, root `Cargo.toml` (`exclude = ["secure-chain"]`), Coordinator `docs/FILE_MAP.tsv` | Copy the 10 crates + workspace manifests from `insecure-boot` into `secure-chain/`; add `secure-chain/third-party/uacpi` submodule pinned at `45f2505e`; fix `payload.rs:337` (`wrapping_add`) and optionally align `nvram.rs:31` GUID. | `cargo metadata --no-deps` passes for root, `secure-chain/`, and `secure-chain/host/`; existing `cargo check-host` / `check-uefi` / `check-hva-*` unchanged. |
| **P2 — `uefi-boot` `ib-payload` + `ib-loader` Resident Mode** | `crates/uefi-boot/Cargo.toml`, `crates/uefi-boot/src/{lib.rs, bootmgfw/mod.rs, hva/mod.rs, efi/raw.rs}`; `secure-chain/crates/ib-loader/{Cargo.toml, src/payload.rs}` | Add `ib-payload` feature (mutually exclusive with `standalone-boot`); suppress `start_hooked`/`restore_and_start_hooked` in `run_uefi_main`; implement one-shot `gBS->StartImage` hook (`bootmgfw::arm_ib_chainload_hook`) + CRC32 update + self-deleting `\ib-hva.dll` path + explicit `boot_img` handling; add `resident-payload` feature to `ib-loader` skipping `boot::free_pages` on `Status::SUCCESS`; add locked host/Miri unit tests for `ib-payload` dispatch and one-shot `StartImage` wrapper. | `cargo test -p uefi-boot` (default, `--features standalone-boot`, `--features ib-payload`) + `cargo check-uefi --features ib-payload` green with zero warnings; compile-error verified when both features enabled. |
| **P3 — Firmware High-IL Build** | `scripts/build-secure-chain-high.ps1` (or additive flag in `scripts/build-all-high.ps1`) | Script configuring external High-IL `CARGO_TARGET_DIR`, `TMP`/`TEMP`, `PATH += C:\Program Files\LLVM\bin`, `LIBCLANG_PATH = C:\Program Files\LLVM\bin`; builds `ib-loader.efi` (`--features resident-payload`), `uefi-boot.efi` (`--features ib-payload`), and `hyperv_attachment.dll`. | Clean release build of `ib-loader.efi` (verify `.sbat` section present, PE32+ subsystem 10) and `uefi-boot-ib-payload.efi` (verify Tier-4 PE checks: `DIR64`-only relocs, zero imports, `efi_main` entry). |
| **P4 — Host Tools Native MSVC Build & Unit Tests** | `secure-chain/host/ib-install/src/main.rs` (add non-interactive `--setup-offset` / `--workdir` / `--payload` CLI flags) | Build `ib-install.exe` and `ib-tcg-dump.exe` natively for `x86_64-pc-windows-msvc` at High-IL external target; verify High-IL label (`icacls` has no Low label). | `cargo test` green in `secure-chain/host/` (`ib-config` round-trip tests, `mok::already_enrolled` tests, offline `ib-tcg-dump --log` test); `ib-install` signs `ib-loader.efi` cleanly in a temp dir. |
| **P5 — `loader-core` / CLI / GUI Deploy-Profile Fusion** | `tools/hyperv-rs-loader/{loader-core, loader-cli, loader-gui}/src/**` | Add `DeployProfile::{CleanBcd, SecureChain}`, TCG-log capture button, `Setup` offset + shim path inputs, `firmware::probe()` status badge, `DryRun` preview + `ConfirmModal` for Secure-Chain staging, and pre-reboot Revert action. | `cargo test` in `tools/hyperv-rs-loader`; `DryRun` verified to emit exact commands with zero ESP/NVRAM/BCD mutation; `CleanBcd` tests unchanged. |
| **P6 — QEMU + OVMF + `swtpm` Smoke Test** | Test harness / evidence under `target/ib-smoke/` (zero host ESP/NVRAM mutation) | Boot `ib-loader.efi` + `uefi-boot-ib-payload.efi` + dummy/synthetic `tcglog.ib` + `ib-config.bin` under OVMF + `swtpm` (CRB TPM 2.0) and without TPM (per `insecure-boot/README.md:174-195`); verify uACPI init, TPM CRB probe, PCR0–7 replay, `EFI_TCG2_PROTOCOL` displacement, hand-mapped `uefi-boot` entry, `StartImage` hook arming, and `Status::SUCCESS` resident return. | Serial transcript confirms every stage up to `bootmgfw::start()` without crash/UAF, plus clean no-TPM fallback path. |

---

## 8. Post-VM Measurement-Completeness Fixes (`ib-loader`)

A WSL2 + `swtpm 0.7.3` + QEMU 8.2.2 (`tpm-crb`) + OVMF comparison (`target/neon-pcr-vm/`) surfaced two source-level gaps in vendored `secure-chain/crates/ib-loader/`, both closed and re-verified in the emulated-TPM VM (`target/neon-pcr-fix/`):

1. **Multi-bank active TPM replay (`secure-chain/crates/ib-loader/src/replay.rs`):**
   - Previously `replay::run()` hardcoded `Algorithm::SHA256`, leaving all other active TPM banks (`SHA-1`, `SHA-384`, `SHA-512`, etc.) un-replayed.
   - `replay::run()` now queries `TPM2_GetCapability(TPM_CAP_PCRS)` via `ib_tpm2::capability::{pcrs, banks}`, intersects the TPM's active banks with `dump` (retaining a hard `MissingBank(SHA256)` error when SHA-256 is active on the TPM but absent from `dump`, so prior SHA-256 behavior is preserved verbatim), surveys PCR 0–7 per bank, and issues multi-bank `TPM2_PCR_Extend` commands covering every matched active bank in log order.
   - **VM result (`target/neon-pcr-fix/`):**
     - Under **REPLAY-A (`all-banks-zero` Boot-2 bridge):** all 4 active `swtpm` banks (`SHA-1`, `SHA-256`, `SHA-384`, `SHA-512`) reproduce **8/8 byte-identical** on PCR 0–7 (`32/32`, confirmed by both host `tpm2_pcrread` and in-guest `EFI_TCG2_PROTOCOL.SubmitCommand`).
     - Under **REPLAY-A-TCG12 (`tcg12-sha1` Boot-2 bridge, where Boot-2 firmware still extends SHA-1):** `SHA-256` (`8/8`), `SHA-384` (`8/8`), and `SHA-512` (`8/8`) reproduce byte-identically (`24/24`, up from `8/24` before the fix), while `SHA-1` diverges (`0/8`) because Boot-2 firmware already extended SHA-1 PCR 0–7 before `ib-loader.efi` executed and TPM 2.0 forbids resetting PCR 0–7 at Locality 0 (confirming that SHA-1 parity on real AMI hardware still requires firmware not to extend SHA-1 on Boot 2, e.g., disabling the SHA-1 bank in UEFI Setup).
     - Under **REPLAY-B (stock OVMF direct `swtpm`, no bridge — negative control):** all 4 active banks still diverge on all 8 PCRs (`0/32`).
2. **Default-off PCR 16 self-test (`secure-chain/crates/ib-loader/{Cargo.toml, src/main.rs, src/tcg2.rs}`):**
   - Previously `ib-loader` unconditionally called `tcg2::exercise(&instance)`, which called `GetEventLog` (flipping `log_taken = true` prematurely) and `HashLogExtendEvent` on PCR 16 (`EV_EFI_ACTION`, `"insecure-boot self test"`), polluting PCR 16 across all active banks and appending a 211-byte record to both the event log and `EFI_TCG2_FINAL_EVENTS_TABLE`.
   - `tcg2::exercise()` is now gated behind an explicit opt-in Cargo feature `tcg2-self-test` (default-off; not enabled by `resident-payload`). Default production builds leave PCR 16 all-zeros across all active banks (`SHA-1`, `SHA-256`, `SHA-384`, `SHA-512`), leave `final_events` at `0` records until the OS loader collects the log, and serve a `5,991`-byte (`27`-record) TCG2 event log **100% byte-for-byte identical** to clean OVMF baseline (identical SHA-256). Enabling `--features resident-payload,tcg2-self-test` retains the diagnostic verbatim.
