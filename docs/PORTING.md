# hyper-v-rs — C++ to Rust Porting Specification (`PORTING.md`)

Authoritative translation specification for porting `reference-hyper-reV` (C++20/C++23 + MASM) to `hyper-v-rs` (Rust 2024 edition). Every Implementer, Reviewer, and Fixer MUST treat this file and `docs/LIFETIMES.tsv` as the single source of truth.

---

## 1. Rust 2024 Edition & Toolchain Conventions

- **Edition:** `2024` across all 7 workspace crates.
- **Channel:** `stable` (`rust-toolchain.toml` pins `channel = "stable"`). Do NOT use unstable `core`/`std` features (such as `core::cell::SyncUnsafeCell`).
- **Targets:**
  - Host & Windows crates (`shared`, `ia32`, `apic`, `pe`, `usermode`, `hyperv-attachment`): `x86_64-pc-windows-msvc`
  - UEFI crate (`uefi-boot`): `x86_64-unknown-uefi`
- **Panic Profiles:**
  - `[profile.dev]` and `[profile.release]` keep default unwinding so `usermode`'s `AppState::drop()` runs on panic and removes active SLAT shadow hooks.
  - `hyperv-attachment` uses `[profile.hva-dev]` and `[profile.hva-release]` (`panic = "abort"`).
  - `uefi-boot` inherits `panic = "abort"` automatically from the `x86_64-unknown-uefi` target spec.
- **Rust 2024 mandatory syntax:**
  - Export attributes: `#[unsafe(no_mangle)]` (never `#[no_mangle]`).
  - Foreign blocks: `unsafe extern "C" { ... }`, `unsafe extern "system" { ... }`, `unsafe extern "win64" { ... }`.
  - No references to `static mut` (`static_mut_refs` hard error in 2024): wrap global state in `Atomic*`, `SpinLock<T>`, `RwSpinLock<T>`, or a local stable wrapper:
    ```rust
    #[repr(transparent)]
    pub struct SyncCell<T>(core::cell::UnsafeCell<T>);
    // SAFETY: Caller upholds single-core / write-once / external synchronization invariants.
    unsafe impl<T> Sync for SyncCell<T> {}
    impl<T> SyncCell<T> {
        pub const fn new(val: T) -> Self { Self(core::cell::UnsafeCell::new(val)) }
        pub const fn get(&self) -> *mut T { self.0.get() }
    }
    ```
    Access `SyncCell<T>` exclusively through `.get() -> *mut T` (and prefer `AtomicU64`/`AtomicUsize` for write-once scalars or function pointers).
  - Every `unsafe` block carries a concise `// SAFETY:` comment explaining the hardware, ABI, or synchronization invariant.

---

## 2. General C++ to Rust Language Mappings

| C++ Construct in `hyper-reV` | Rust 2024 Mapping in `hyper-v-rs` | Notes |
|---|---|---|
| `struct` / `union` with external ABI | `#[repr(C)]` struct or `#[repr(transparent)]` integer wrapper | Add `const _: () = assert!(size_of::<T>() == N);` and `offset_of!` checks |
| `#pragma pack(push, 1)` struct (e.g. IDTR) | `#[repr(C, packed)]` | Never take references to packed fields; copy by value |
| MSVC bitfields (`struct { u64 a : 12; ... }`) | `#[repr(transparent)] pub struct T(pub u64);` with explicit LSB-first bitmask/shift getters & setters | MSVC packs bitfields LSB-first (`bit 0` = first field). Never rely on C compiler layout |
| `enum class Foo : uint64_t` | `#[repr(u64)]` enum + `TryFrom<u64>` | Never `transmute` untrusted integers into Rust enums |
| C++20 `concept arch_backend<T>` | Rust `pub trait ArchBackend` + `#[cfg(feature = "...")] pub type Arch = ...;` | Zero-cost static dispatch via ZST (`Intel` or `Amd`) |
| `cstd::expected<T, E>` | `Result<T, E>` | Idiomatic `core::result::Result` |
| `cstd::optional<T>` | `Option<T>` | Idiomatic `core::option::Option` |
| `cstd::span<T>` / `cstd::string_view` | `&[T]` / `&mut [T]` / `&str` / `&[u16]` | Bounds-checked slices |
| `cstd::array<T, N>` | `[T; N]` | Stack/inline fixed arrays |
| `cstd::bitset<8192>` | `pub struct Bitset<const WORDS: usize>([u64; WORDS])` | `WORDS = 128` (`1024` bytes) for 8,192 pages |
| `cstd::mutex` (TTAS spinlock) | `SpinLock<T>` (`AtomicBool` + `core::hint::spin_loop()`) | Acquire on lock, Release on unlock |
| `cstd::shared_mutex` (RW spinlock) | `RwSpinLock<T>` (`AtomicU32`, bit 31 = exclusive writer, low 31 bits = readers) | Acquire/Release ordering; NEVER upgrade read guard to write lock in place |
| `cstd::vector<T>` in `hyperv-attachment` | Fixed-capacity slab-backed `SlabVec<T>` / `&'static [T]` | Avoids accidental growth beyond 63-page raw slab cap |
| `cstd::single_linked_list<T>` in `hyperv-attachment` | `const fn new()` slab-backed list or `SlabVec<T>` | Eliminates uninitialized `.bss` sentinel/tail bug |
| C++ RAII guard (`wp_guard`, `privilege`, `alloc`, `shadow`) | Rust struct implementing `Drop` (non-`Copy`) | Check field drop order: Rust drops fields **top-to-bottom**, C++ destroys **bottom-to-top** |
| Virtual base class `apic::controller` + placement `new` | `pub enum Controller { XApic(XApic), X2Apic(X2Apic) }` | Zero heap allocation, zero vtable |
| `pe::fixed_string` template pattern | `const fn parse_sig<const N: usize>(&str) -> [Option<u8>; N]` | Zero heap allocation in `uefi-boot` |
| MASM `.asm` files | `core::arch::asm!` and `core::arch::global_asm!` | Zero `ml64`/`nasm` dependency |

---

## 3. Crate-by-Crate Specifications

### 3.1 `crates/shared` (`#![no_std]`, zero dependencies)
Exact cross-component ABI shared by `uefi-boot`, `hyperv-attachment`, and `usermode`:
- `shared::boot_info::PhysRange` (`#[repr(C)]`, size 16, align 8): `base: usize`, `size: usize`.
- `shared::boot_info::BootInfo` (`#[repr(C)]`, size 72, align 8):
  - `+0x00` `orig_vmexit_handler: *mut u8`
  - `+0x08` `vmcb_gadget: *mut u8`
  - `+0x10` `boot_img: PhysRange`
  - `+0x20` `heap_range: PhysRange`
  - `+0x30` `usable_heap_base: usize`
  - `+0x38` `curr_cpu_id_gs_off: u32` (+ 4 bytes implicit alignment padding)
  - `+0x40` `cpu_count: usize`
- `shared::guest_regs::GuestRegs` (`#[repr(C)]`, size 128, align 8): exact register order `rax, rcx, rdx, rbx, rsp, rbp, rsi, rdi, r8, r9, r10, r11, r12, r13, r14, r15: u64`.
- `shared::heap::HVA_HEAP_PAGE_COUNT: usize = 8192` (32 MiB).
- `shared::identity_map::HVA_IDENTITY_MAP_PML4E: usize = 255`; `pub const fn hva_identity_map_base() -> usize { HVA_IDENTITY_MAP_PML4E << 39 }` (`0x0000_7F80_0000_0000`).
- `shared::hypercall::ALLOWED_KEY: u64 = 0x8A3B_55C7_927` (48-bit key).
- `shared::hypercall::HcType` (`#[repr(u64)]`): `Test = 0`, `CurrCr3 = 1`, `PhysMemOp = 2`, `VirtMemOp = 3`, `TranslateVa = 4`, `HookAdd = 5`, `HookRemove = 6`, `HidePage = 7`, `RemHeapSize = 8`, `AddLog = 9`, `FlushLogs = 10`.
- `shared::hypercall::HcInfo` (`#[repr(transparent)] pub struct HcInfo(pub u64)`): bits `[15:0]` = `hc_type`, bits `[63:16]` = `key`.
- `shared::hypercall::HcParams` (`#[repr(C)]`, size 48, align 8): `info: HcInfo`, `args: [u64; 5]`.
- `shared::log::RING_CAPACITY: usize = 800`.
- `shared::log::LogEntry` (`#[repr(C)]`, size 184, align 8): `regs: GuestRegs` (`+0x00`), `rip: u64` (`+0x80`), `cr3: u64` (`+0x88`), `stack_data: [u64; 5]` (`+0x90..+0xB8`).

### 3.2 `crates/ia32` (`#![no_std]`, zero dependencies)
Minimal verified subset covering all **35 referenced items** from `vendor/ia32-doc/out/ia32.hpp`:
- **13 Constants:** `SEGMENT_DESCRIPTOR_TYPE_INTERRUPT_GATE` (`0x0E`), `VMCS_CTRL_EPT_POINTER` (`0x201A`), `VMCS_GUEST_PHYSICAL_ADDRESS` (`0x2400`), `VMCS_EXIT_REASON` (`0x4402`), `VMCS_VMEXIT_INTERRUPTION_INFORMATION` (`0x4404`), `VMCS_VMEXIT_INSTRUCTION_LENGTH` (`0x440C`), `VMCS_EXIT_QUALIFICATION` (`0x6400`), `VMCS_GUEST_CR3` (`0x6802`), `VMCS_GUEST_RSP` (`0x681C`), `VMCS_GUEST_RIP` (`0x681E`), `VMX_EXIT_REASON_EXCEPTION_OR_NMI` (`0x00`), `VMX_EXIT_REASON_EXECUTE_CPUID` (`0x0A`), `VMX_EXIT_REASON_EPT_VIOLATION` (`0x30`).
- **2 Enums (`#[repr(u32)]`):** `InveptType` (`SingleContext = 1`, `AllContext = 2`), `InterruptionType` (`ExternalInterrupt = 0`, `NonMaskableInterrupt = 2`, `HardwareException = 3`, `SoftwareInterrupt = 4`, `PrivilegedSoftwareException = 5`, `SoftwareException = 6`, `OtherEvent = 7`).
- **20 Types (all `Copy + Clone`, compile-time `size_of` checked):**
  - Control registers (`u64`): `Cr0`, `Cr3` (bits `[47:12]` = 36-bit PFN; also carries EPTP/nCR3).
  - 4-level paging (`u64`): `Pml4e64`, `Pdpte64`, `Pdpte1Gb64`, `Pde64`, `Pde2Mb64`, `Pte64`.
  - Intel EPT (`u64`): `EptPml4e`, `EptPdpte`, `EptPdpte1Gb`, `EptPde`, `EptPde2Mb`, `EptPte`. Note: non-leaf `EptPdpte`/`EptPde` expose `large_page` via bit 7 (`(flags >> 7) & 1`).
  - VMX & IDT structs: `InveptDescriptor` (`#[repr(C)]`, 16B), `VmxExitQualificationEptViolation` (`u64`), `VmexitInterruptInformation` (`u32`), `SegmentDescriptorRegister64` (`#[repr(C, packed)]`, **10B**: `limit: u16`, `base_address: u64`), `SegmentDescriptorInterruptGate64` (`#[repr(C)]`, **16B**), `SegmentSelector` (`u16`).

### 3.3 `crates/apic` (`#![no_std]`, zero dependencies)
Pure-Rust port of `vendor/apic/src/`:
- **Controller enum:** `pub enum Controller { XApic(XApic), X2Apic(X2Apic) }` with `XApic { mapped_base: *mut u8 }` and `X2Apic`.
- **Platform mapping callback:** `Controller::create(map_phys: impl FnOnce(u64) -> *mut u8) -> Self` replaces C++ `extern apic_lib_map_physical_address`.
- **MSRs & MMIO constants:** `BASE_MSR = 0x1B`, `DEFAULT_APIC_PFN = 0xFEE00`, `SVR_ENABLE_BIT = 1 << 8`; x2APIC MSR formula `0x800 + (xapic_offset as u32 / 0x10)`.
- **Mandatory MMIO rules:**
  - Every xAPIC 32-bit MMIO access MUST use `core::ptr::read_volatile` / `core::ptr::write_volatile`.
  - `XApic::write_icr(cmd)` MUST write `ICR_HIGH` (`+0x310`) strictly BEFORE `ICR_LOW` (`+0x300`) because writing `ICR_LOW` triggers IPI/NMI delivery on hardware.
  - `X2Apic::write_icr(cmd)` executes a single 64-bit `wrmsr(0x830, cmd.raw())`.

### 3.4 `crates/pe` (`#![no_std]`, optional `alloc` feature)
Pure-Rust port of the used surface of `vendor/pe/include/pe/`:
- `#[repr(C)]` headers with compile-time `size_of` checks: `DosHeader` (`0x40`), `FileHeader` (`0x14`), `DataDirectory` (`0x08`), `DataDirectories` (`0x80`), `OptionalHeader64` (`0xF0`), `NtHeaders` (`0x108`), `SectionHeader` (`0x28`), `ExportDirectory` (`0x28`), `RelocBlock` (`0x08`), `RelocEntry` (`u16`).
- **Unaligned-safe zero-copy views (`ImageRef<'a>(&'a [u8])`, `ImageMut<'a>(&'a mut [u8])`):**
  - Real MSVC PE32+ binaries (including `bootmgfw.efi`, `winload.efi`, and `ntoskrnl.exe`) routinely have 4-byte-aligned `lfanew` (`4 mod 8`), and `&[u8]` has alignment 1.
  - **NEVER cast `&[u8]`/`&mut [u8]` to `&NtHeaders` or `&[SectionHeader]`** (alignment UB + debug panics).
  - Return all parsed PE headers (`DosHeader`, `NtHeaders`, `SectionHeader`, `ExportDirectory`, `RelocBlock`) **by value** using `core::ptr::read_unaligned` after explicit bounds checks.
  - `sections()` returns a `SectionIter<'a>` yielding `SectionHeader` by value; `sections_mut()` returns a `SectionMutIter<'a>` yielding `SectionMut<'a>(&'a mut [u8; 40])` with safe unaligned getter/setter methods (e.g., `set_pointer_to_raw_data`, `set_size_of_raw_data`).
- `exports()` yields `ExportInfo<'a>` (named exports only, setting `forwarded = rva >= dir.va && rva < dir.va + dir.size`, reading `u32`/`u16` tables via unaligned/LE slice helpers).
- `relocs()` walks variable-length `RelocBlock`s via unaligned reads, skipping `RelocType::Absolute` and stopping if `size_of_block < 8`.
- `sig`: `const fn` IDA-style hex pattern parser (`' '` skipped, `'?'` / `"??"` wildcard, two hex nibbles -> byte) producing `SigPattern<N>` (`[Option<u8>; N]`); linear `scan_range` guarding `haystack.len() < pattern.len()` and `scan_image` supporting `skip_data` (`cnt_code`) and `skip_pageable` (`mem_not_paged`).

### 3.5 `crates/hyperv-attachment` (`#![no_std]`, `cdylib`, host unit-testable via `cargo test --lib`)
- **Crate type:** `crate-type = ["cdylib"]`, `doctest = false` (host unit tests run via `cargo test-hva-intel` / `cargo test-hva-amd` with `#[cfg(test)]`).
- **Feature gate:** mutually exclusive `intel` (default) vs `amd`.
- **Entrypoint & VMEXIT ABI:**
  - `#[unsafe(no_mangle)] pub unsafe extern "win64" fn entry_point(bi: *const BootInfo) -> *mut c_void`
  - `pub unsafe extern "win64" fn detour(a1: u64, a2: u64, a3: u64, a4: u64) -> u64`
  - Exact init sequence in `entry_point`: `mem::alloc::page::init(bi)` -> `vcpu::init(bi)` -> `arch::init(bi)` -> `vmexit::init(bi)` -> `slat::hook::init(bi)` -> `logs::init()`.
  - Exact VMEXIT ordering in `detour`: snapshot `GuestRegs` BEFORE invoking `orig_handler(a1, a2, a3, a4)`; call `orig_handler`; then run `handle_vmexit(&mut regs)`; if handled (`true`), write modified pre-exit `regs` back via `arch::set_guest_regs` (preserving Hyper-V's RIP advance).
- **Bare-metal CRT & Linker:**
  - `build.rs` emits `cargo:rerun-if-changed=build.rs` and sets `rustc-cdylib-link-arg` to `/NODEFAULTLIB`, `/SUBSYSTEM:WINDOWS`, `/ENTRY:entry_point`, `/DYNAMICBASE`, `/FIXED:NO` (preserving `DIR64` base relocations).
  - Gate bare-metal CRT routines (`memcpy`, `memmove`, `memset`, `memcmp`) behind `#[cfg(not(test))]` (preventing `LNK2005` collisions with host `vcruntime.lib` during `cargo test-hva-*`) AND implement them in `core::arch::global_asm!` (outside LLVM IR so `lto = "fat"` cannot dead-strip or self-recurse them and they are not unnecessarily exported via Rust `#[unsafe(no_mangle)]`).
  - **Zero `__chkstk`, zero `_fltused`, and zero `.CRT$XCU`**: keep all stack frames `< 4096` bytes, annotate large-frame cold paths (`Vmcb`/`LogEntry` helpers) with `#[inline(never)]`, emit no floating-point code, and verify zero references in Tier 4 (`docs/TESTING.md` §3).
- **Inline Assembly & Intrinsics:**
  - `vmread` / `vmwrite` / `invept` (pass `invept_type as u64` zero-extended in full 64-bit register!), `sidt`, `rdmsr`, `wrmsr`, `gs:[offset]` 32-bit read (`mov {out:e}, dword ptr gs:[{off:r}]`).
  - Gate hardware `asm!` behind `#[cfg(not(miri))]` where pure-Rust test doubles run under Miri.
  - Intel NMI entry (`intr/nmi_entry.rs`, `global_asm!`): saves all 15 GP registers (`rax..r15` excluding `rsp`) + `xmm0..xmm15` (`movdqu`), **executes `cld`** before calling `extern "win64" fn nmi_process()`, aligns stack (`RSP % 16 == 0` with `0x20` shadow space before `call`), restores all registers, and either executes `iretq` (`nmi_standalone_entry`) or tail-jumps via RIP-relative `jmp qword ptr [rip + {orig}]` (`nmi_entry`). **Pass both symbols via `global_asm!` operands (`orig = sym ORIGINAL_NMI_HANDLER`, `process = sym nmi_process`)** — avoiding COFF symbol case mismatches and unneeded DLL exports.
- **AMD `VMCB_GADGET`:** wrapped in `#[repr(C)] pub struct VmcbGadgetBuf(SyncCell<[u8; 27]>);` in an executable-capable static (identity-mapped heap is RWX; copy 23 bytes + `48 8B 00 C3` if byte `[25] == 0x08` else `C3`).

### 3.6 `crates/uefi-boot` (`#![no_std]`, `x86_64-unknown-uefi`)
- Pure Rust over `uefi-raw` (`0.18`) + `alloc` (custom BootServices `AllocatePool`/`FreePool` global allocator in `deps/alloc.rs`; **ZERO heap allocations after `ExitBootServices`**).
- Entry: `#[unsafe(no_mangle)] pub extern "efiapi" fn efi_main(image_handle: Handle, system_table: *mut SystemTable) -> Status`.
- Stores global `EFI_HANDLE` and `*mut BootServices` in `SyncCell` statics during `efi_main` (single-core BSP).
- **On-disk attachment filename:** `hva/mod.rs` loads `\efi\microsoft\boot\hyperv-attachment.dll` (hyphen, matching upstream `hyper-reV`). Cargo builds `hyperv-attachment` as `target/hva-release/hyperv_attachment.dll` (underscore); `scripts/load-hyper-v-rs.bat` / packaging copies `hyperv_attachment.dll` -> `Z:\EFI\Microsoft\Boot\hyperv-attachment.dll`.
- **CRITICAL Boot-Stage Separation:**
  - Pre-`ExitBootServices` (`efi_main`, `bootmgfw`, `winload`, `hva::load_from_disk`): UEFI Boot Services, `alloc`, and `SimpleFileSystem` / `MpServices` / `LoadedImage` protocols are valid.
  - Post-`ExitBootServices` (`hvloader::launch_hv_detour`, `hyperv::place_hooks`, `mem::page_tables::*`, `hva::call_entry_point`): **NEVER call Boot Services, NEVER print via `ConOut`, NEVER allocate with `alloc`**; operate solely on `EfiRuntimeServicesData` heap, identity page tables, and static globals.
- Exact `#[repr(C)]` Windows Boot Library `BlFileInfo` (`pad: [u8; 24]`, `raw_file_name: *mut u16`) and 15-argument `extern "efiapi"` `LoadPeImgFn` / 4-argument `extern "win64"` `LaunchHvFn`.

### 3.7 `crates/usermode` (`std`, `x86_64-pc-windows-msvc`)
- **Owned state (`AppState`)**: replaces all file-static globals (`hook::list`, `arena::pad`, `arena::holes`, `kern::curr_cr3`, `kern::modules_list`) so `Drop` deterministically removes every SLAT shadow hook BEFORE freeing the Pad arena and BEFORE `VirtualFree` / process exit. Declare fields in exact order:
  1. `hooks: HookManager` (dropped **1st** — restores/removes every target & overflow shadow hook and releases arena slots)
  2. `arena: HookArena` (dropped **2nd** — removes `ntoskrnl` Pad shadow hook & frees its locked page)
  3. `kernel: KernelState` (dropped **3rd** — plain metadata)
  Register a `SetConsoleCtrlHandler` to cleanly drop on Ctrl+C / console close where possible.
- **Disassembly & RIP-relative relocation (`hook/orig_bytes.rs`)**: `iced-x86` (`1.22`) replaces Zydis 100%:
  - Decode at `target_va` until `consumed >= 14` (reading `14 + 15 = 29` bytes).
  - Reject `Jcxz | Jecxz | Jrcxz | Loop | Loope | Loopne`.
  - Widen short relative branches (`< 32` bits) to `rel32` and collect `Fixup { at, end, target }` via `Encoder::get_constant_offsets()`.
  - Patch little-endian `i32` displacement after arena slot VA is known, rejecting deltas outside `i32::MIN..=i32::MAX`.
- **Hypercall stub (`hypercall/mod.rs`)**: `core::arch::asm!` wrapping `cpuid` MUST preserve `rbx` (`push rbx; cpuid; pop rbx` or `xchg rbx, {tmp}`) because LLVM reserves `rbx` and executing `cpuid` without the hypervisor loaded would otherwise corrupt `rbx`.
- **REPL & CLI (`cmd/`)**: `clap` (`4.6`) + custom quote-aware REPL splitter and case-insensitive alias transformer covering all 16 subcommands (`rgpm`, `wgpm`, `cgpm`, `gvat`, `rgvm`, `wgvm`, `cgvm`, `akh`, `rkh`, `gva`, `hgpp`, `fl`, `hfpc`, `lkm`, `kme`, `dkm`).
- **Script compiler (`script/mod.rs`)**:
  - Line-by-line `limp <reg>, <symbol>` preprocessor (case-insensitive `"limp"`, **case-sensitive** alias map lookup -> `mov <reg>, 0x<hex>`).
  - Default pure-Rust Intel-syntax x86-64 assembler built on `iced-x86::code_asm::CodeAssembler` / `BlockEncoder` (supporting GPR/XMM moves, arithmetic/logic, stack ops, memory operands `[base + idx*scale + disp]`, size qualifiers, labels, jumps/calls, `cpuid`/`nop`/`ret`/`int3`, `.byte`).
  - Optional Cargo feature `keystone-ffi` for users who explicitly want C++ `keystone-engine` 100% LLVM-MC directive parity.
- **Win32 / `ntdll` + Manifest:** `VirtualAlloc`, `VirtualLock`, `VirtualFree`, `RtlAdjustPrivilege(20, ...)`, `NtQuerySystemInformation(11, ...)`, and `build.rs` embedding a `requireAdministrator` UAC manifest + segment heap configuration.

---

## 4. Concurrency & Lock Hierarchy (`hyperv-attachment`)

All locks in `hyperv-attachment` MUST obey this strict partial order (never acquire a lower-numbered lock while holding a higher-numbered lock):

1. `slat::hook::SHADOW_MTX` (`SpinLock<()>`) — serializes one-time lazy deep-copy of `slat::cr3::SHADOW`.
2. `slat::hook::HOOKS` (`RwSpinLock<HookState>`) — protects `HookState { list: HookList, zero_page_hpa: u64, heap_gpa: u64, heap_pages: usize, hidden_pages: SlabVec<u64> }` and SLAT hook/hide/split/merge mutations.
3. `logs::STATE` (`SpinLock<LogRing>`) — protects the pre-reserved 800-entry log ring (disjoint from `SHADOW_MTX` / `HOOKS`; both sit above allocators).
4. `mem::alloc::slab::BUCKETS[i]` (`SpinLock<Option<NonNull<Slot>>>`, `i in 0..8`) — protects per-size-class intrusive free list.
5. `mem::alloc::page::PAGE_MTX` (`SpinLock<Bitset<128>>`) — protects the 8,192-bit free-page bitmap (leaf lock).

**Hard NMI Invariant:**
- `intr::nmi::process` -> `slat::hook::cache::handle` executes from host NMI IDT vector 2 AND guest NMI VMEXIT. It MUST **NEVER** acquire locks 1–5 and **NEVER** allocate or free memory. It touches only `vcpus[curr_id()].flush_needed.swap(false, Ordering::AcqRel)` and `Arch::flush_slat_cache()`.

---

## 5. Mandatory Semantic Traps & Reference-C++ Bug Fixes

Every single item below was identified by static audit of `reference-hyper-reV` and MUST be enforced during implementation and adversarial review:

1. **`uefi-boot` `CR0.WP` Write Protection Trap (CRITICAL):**
   - In `reference-hyper-reV/uefi-boot/src/deps/cstd_crt.cpp`, `cstd::crt::memcpy` and `memset` instantiate `arch::wp_guard` (clearing `CR0.WP` and restoring it on scope exit).
   - Never replace hook/patch writes in `uefi-boot` with plain `ptr::copy_nonoverlapping`; use an explicit `arch::write_protected(dst, src)` helper wrapping `WpGuard`.
2. **`usermode` Rust `static` Non-Drop & `panic = "abort"` BSOD Trap (CRITICAL):**
   - C++ file-static `hook::list` and `arena::pad` run destructors on normal exit, calling `hc::hook_remove` before `VirtualFree`. Rust `static` items NEVER run `Drop` on exit, and `panic = "abort"` skips `Drop` on panic.
   - Store all hook, arena, and kernel state in an owned `AppState` inside `main()` and keep host profiles unwinding (`[profile.dev]`/`[profile.release]`).
3. **No `.CRT$XCU` Static Constructors in `hyperv-attachment` (CRITICAL):**
   - `uefi-boot` jumps directly to `entry_point` without running CRT initializers. Every static in `hyperv-attachment` MUST be valid when `const`-initialized (fixing reference C++'s uninitialized `slat::hook::list.tail_ == nullptr`).
4. **First-VMEXIT Initialization Race (`first.cpp`) (CRITICAL):**
   - Reference C++ sets `handled = true` before `slat::init()` / `intr::nmi::init()`, allowing non-BSP cores to observe `slat::cr3::hyperv == 0` in `handle_non_bsp()`.
   - Use a global 3-state spinning `FIRST_ONCE: AtomicU8` (`UNINIT = 0`, `INITING = 1`, `DONE = 2`) with `Acquire`/`Release` ordering so secondary vCPUs spin until `first::handle()` completes. `NON_BSP_ONCE: AtomicBool` remains a single global once (matching `first.cpp:46-61`), triggered on the first non-BSP VMEXIT after `FIRST_ONCE == DONE` to execute `slat::hook::hide_heap()` globally once.
5. **Unlocked `slat::violation::handle` -> `handle_page_split` Race & RwSpinLock Upgrade Trap (CRITICAL):**
   - Reference C++ reads `hook::list` and mutates `cr3::shadow` without holding `hook::mtx`.
   - Acquire `slat::hook::HOOKS` properly in `slat::violation::handle`. Because `RwSpinLock` **cannot upgrade a read guard to a write guard in place** (doing so deadlocks), either drop any read guard before acquiring `.write()` or acquire `.write()` directly when `grant_page_execute` may split/mutate `slat::cr3::SHADOW`.
6. **`slat::cr3::{HYPERV, SHADOW}` Visibility Ordering (HIGH):**
   - Store `slat::cr3::HYPERV` and `slat::cr3::SHADOW` as `AtomicU64` (`Release` publish after init/deep copy, `Acquire` read in `hide()` and `violation::handle()`).
7. **Dead `#ifdef ARCH_INTEL` in Reference `nmi.cpp` & COFF Symbol Binding (HIGH):**
   - Reference `nmi.cpp` forgot to include `arch/current.hpp`, silently omitting `idt::hook_nmi()` in default builds. Rust's crate-level `#[cfg(feature = "intel")]` actually compiles it, so `nmi_entry` ASM (`cld`, 16-byte stack alignment, 15 GPR + 16 XMM save/restore, `AtomicU64` `ORIGINAL_NMI_HANDLER` Release-store-before-IDT-patch, and `sym ORIGINAL_NMI_HANDLER` / `sym nmi_process` `global_asm!` operands) MUST be verified thoroughly.
8. **`mem::alloc::slab::PAGE_TABLE` Concurrent Aliasing (HIGH):**
   - Reference `slab.cpp` writes `page_table[idx]` outside any global lock assuming disjoint page ownership. In Rust, `PAGE_TABLE` MUST be `[AtomicU8; 8192]` to prevent `&mut` aliasing UB. Also use `checked_add` / `div_ceil` for page counts and enforce `pages <= 63`.
9. **`mem::alloc::page::alloc` Zeroing Invariant (HIGH):**
   - Callers (`ensure_zero_page_hpa`, `split`, `deep_copy`) assume `mem::alloc::page::alloc` returns zeroed 4 KiB pages. Preserve zeroing on allocation; `mem::alloc::slab::alloc` does NOT zero reused slots.
10. **`slat::cr3::merge` Safety Hazards (HIGH):**
    - Bounds-check `pt_phys` against `[heap_base, heap_base + heap_size)` before freeing (Hyper-V-owned PTs must NOT be passed to `mem::alloc::page::free`).
    - Flush SLAT caches across all vCPUs (`slat::hook::cache::flush_all()`) BEFORE freeing the old PT page to close the cross-vCPU UAF window.
    - Check both `HookState.heap_gpa..heap_end` AND `HookState.hidden_pages` (arbitrary GPAs hidden via `HcType::HidePage`) in addition to `HookState.list` before merging a 2 MiB PDE so unhooking a page never un-hides a sibling hidden page in the same 2 MiB region.
11. **Live Page Tables & xAPIC MMIO Volatility (HIGH):**
    - Use raw pointers with `read_volatile`/`write_volatile` or `AtomicU64` on all live page-table entries and xAPIC MMIO registers. Never form `&mut` to hardware-walked tables.
    - Perform single 64-bit atomic store when swapping large-page PDE/PDPTE entries.
12. **Intel EPT Execute-Only Translation Edge Case (`mem::translate_va`) (MEDIUM):**
    - Preserve exact EPT presence semantics: an EPT entry is present if `(read | write | execute) != 0`, not only bit 0 (`read`).
13. **`usermode` Hypercall Page Residency & Alignment (HIGH):**
    - Hypervisor cannot service guest page faults: zero/touch all usermode buffers before passing them to `hc::virt_copy` / `hc::flush_logs` (never `MaybeUninit`).
    - Preserve 8-byte alignment for `rgpm`/`wgpm` stack `u64` values so `<= 8`-byte transfers never cross a 4 KiB page boundary.
14. **`usermode` CLI Asymmetric Case Sensitivity, Radix, & Exact Formatting (MEDIUM):**
    - Case-insensitive: all 16 subcommand names and `TREQ` alias lookups.
    - Case-sensitive: `script` `limp` symbol lookup, `kme`/`dkm` `module_name`, `arena` `"Pad"` section substring, and REPL `"exit"` (untrimmed).
    - Radix parser for `u64`/`u8`: accept `0x`/`0X`, `0b`/`0B`, `0o`/`0O`, and decimal.
    - `size` range `0..=8` is inclusive of `0`.
    - `cgpm`/`cgvm` CLI order is `(dst, src, ...)` whereas `hc::phys_copy`/`hc::virt_copy` parameter order is `(src, dst, ...)`.
    - Exact stdout logging (NOT stderr), explicit `stdout().flush()` on `"> "`, and exact hex case/padding (`rgpm`/`rgvm`/`gvat` lowercase `0x{:x}`; `gva`/`lkm`/`kme` uppercase `0x{:X}`; `fl` 16-digit uppercase `0x{:016X}` with `rcx = stack_data[0]` and `stack_data[1..=4]`).
15. **`RTL_PROCESS_MODULES` Struct Padding (MEDIUM):**
    - `RawModulesHeader` has 4 bytes of natural padding between `count: u32` and `modules: [RawKernelModule; 1]` on x64 (`#[repr(C)]`, NEVER `packed`; allocate 8-byte aligned `Vec<u64>` buffer or use `read_unaligned`).
16. **Rust Field Drop Order vs C++ Destruction Order (MEDIUM):**
    - Rust drops struct fields in **declaration order** (top-to-bottom), opposite to C++ (bottom-to-top).
    - On `AppState`, declare `hooks: HookManager` BEFORE `arena: HookArena` (and `kernel: KernelState` last) so every target/overflow hook is unhooked before the `ntoskrnl` Pad arena shadow is torn down.
    - On `Shadow`, implement explicit `Drop` calling `hc::hook_remove(self.gpa)` strictly BEFORE `VirtualFree` (when `self.mem` drops afterward).
17. **Unaligned PE Buffer Access (`crates/pe`) (HIGH):**
    - Never cast `&[u8]`/`&mut [u8]` to `&NtHeaders` or `&[SectionHeader]`; always use `core::ptr::read_unaligned` / byte-slice accessors.
