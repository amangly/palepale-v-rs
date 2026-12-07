# hyper-v-rs — Locked Testing & Verification Strategy (`TESTING.md`)

Because `noahware/hyper-reV` ships without an automated test suite (aside from `vendor/pe/tests/main.cpp`), **all test specifications below are locked before Phase A implementation begins**. Per `AGENTS.md` §1.5, no implementer or fixer may weaken, skip, or delete a locked test to pass CI. Reviewer B audits locked-test adherence on every unit.

---

## 1. Test Tiers Overview

| Tier | Scope | Runs On | Command |
|---|---|---|---|
| **Tier 1: ABI & Layout Parity** | Exact `size_of`, `offset_of!`, enum discriminants, and LSB-first bitfield vectors across all external-ABI types | Host (`x86_64-pc-windows-msvc`) | `cargo test-host` + `cargo test-hva-intel` + `cargo test-hva-amd` |
| **Tier 2: Deterministic Unit & Simulation Tests** | Pure-Rust tests for `apic`, `pe`, `hyperv-attachment` allocators/SLAT/logs/hypercalls, `uefi-boot` pure helpers, `usermode` relocation/CLI/script | Host (`x86_64-pc-windows-msvc`) | `cargo test-host` + `cargo test-hva-intel` + `cargo test-hva-amd` |
| **Tier 3: Miri Undefined-Behavior Audit** | Provenance, aliasing, unaligned-PE safety, and drop-order checks on pointer-heavy pure-Rust crates (`asm!` paths gated via `#[cfg(not(miri))]`) | Host (`nightly` + `miri`) | `cargo +nightly miri test -p shared -p ia32 -p apic -p pe` + `cargo +nightly miri test -p hyperv-attachment --lib --no-default-features --features intel` + `--features amd` |
| **Tier 4: Binary PE Artifact Gates** | Inspect compiled `hyperv_attachment.dll` (Intel & AMD), `uefi-boot.efi`, and `hyper-v-rs.exe` headers, relocs, entry points, imports, `.CRT$XCU`/TLS, banned symbols, and NMI ASM | Host (automated verifier) | `cargo build-*` + artifact verifier |
| **Tier 5: Live Boot & VM Validation** | OVMF/QEMU UEFI boot smoke test + Windows 10/11 Hyper-V VM end-to-end validation (Intel VT-x & AMD-V) | Target VM / Hardware | Manual / VM checklist |

---

## 2. Locked Tier 1 & Tier 2 Test Specifications (Per Crate)

### 2.1 `crates/shared`
- `size_of` and `offset_of!` exact assertions:
  - `PhysRange == 16` (`base @ 0`, `size @ 8`)
  - `BootInfo == 72` (`orig_vmexit_handler @ 0`, `vmcb_gadget @ 8`, `boot_img @ 16`, `heap_range @ 32`, `usable_heap_base @ 48`, `curr_cpu_id_gs_off @ 56`, `cpu_count @ 64`)
  - `GuestRegs == 128` (16 `u64` fields in exact `rax, rcx, rdx, rbx, rsp, rbp, rsi, rdi, r8..r15` order)
  - `HcInfo == 8`; packing `(ALLOWED_KEY << 16) | (HcType::FlushLogs as u64)` round-trips `hc_type()` and `key()`
  - `HcParams == 48` (`info @ 0`, `args @ 8`)
  - `LogEntry == 184` (`regs @ 0`, `rip @ 128`, `cr3 @ 136`, `stack_data @ 144`)
- Constants: `HVA_HEAP_PAGE_COUNT == 8192`, `HVA_IDENTITY_MAP_PML4E == 255`, `hva_identity_map_base() == 0x0000_7F80_0000_0000`, `ALLOWED_KEY == 0x8A3B_55C7_927`, `RING_CAPACITY == 800`.

### 2.2 `crates/ia32`
- Exact `size_of` assertions for all 20 structs/unions (specifically `SegmentDescriptorRegister64 == 10`, `SegmentDescriptorInterruptGate64 == 16`, `InveptDescriptor == 16`, `VmexitInterruptInformation == 4`, `SegmentSelector == 2`, all control/paging/EPT entries `== 8`).
- Bitfield round-trip golden vectors for:
  - `Cr0::write_protect` (bit 16 = `0x1_0000`), `Cr3::address_of_page_directory` (`[47:12]`).
  - `Pml4e64`, `Pdpte64`, `Pdpte1Gb64` (`pfn` `[47:30]`), `Pde2Mb64` (`pfn` `[47:21]`), `Pte64` (`execute_disable` bit 63).
  - `EptPml4e..EptPte` (`read` bit 0, `write` bit 1, `execute` bit 2, `memory_type` `[5:3]`, `large_page` bit 7, `user_mode_execute` bit 10, `suppress_ve` bit 63).
  - `VmxExitQualificationEptViolation` (`read/write/exec` bits 0..2, `caused_by_translation` bit 8).
  - `VmexitInterruptInformation` (`vector` `[7:0]`, `interruption_type` `[10:8]`, `valid` bit 31).
  - `SegmentSelector` (`index = 1` -> `0x0008`).
  - `SegmentDescriptorInterruptGate64` splitting a 64-bit handler address across `offset_low`, `offset_middle`, `offset_high` and reassembling it identically.
- Exact hex values of all 13 VMCS / VMX / IDT constants.

### 2.3 `crates/apic`
- Bitfield golden tests for `IcrLow`, `IcrHigh` (xAPIC `[31:24]` vs x2APIC `[31:0]`), `Icr`, `LvtTimer`, `LvtLint`, `DivideConfig`, `Base` (`IA32_APIC_BASE`), `Cpuid01`.
- Verify `Field::x2apic()` maps every register (`0x020 -> 0x802`, `0x0B0 -> 0x80B`, `0x0F0 -> 0x80F`, `0x300 -> 0x830`, `0x3E0 -> 0x83E`).
- Verify `make_base_icr` for `send_nmi(AllButSelf)` produces exact `low == 0x000C_4400`, `high == 0`.
- Verify xAPIC MMIO mock buffer tests: `write_icr` writes offset `0x310` strictly BEFORE offset `0x300` (using an ordered mock bus/recorder).
- Verify x2APIC `write_icr_to_mask` splits 64-bit APIC mask across 16-bit clusters (`0..4`) and skips empty clusters.

### 2.4 `crates/pe`
- Exact `size_of` assertions for all PE headers (`DosHeader == 0x40`, `FileHeader == 0x14`, `OptionalHeader64 == 0xF0`, `NtHeaders == 0x108`, `SectionHeader == 0x28`, `ExportDirectory == 0x28`, `RelocBlock == 0x08`, `RelocEntry == 0x02`).
- **Unaligned buffer safety test (Miri-checked):** parse and mutate a synthetic PE32+ image inside a 1-byte-offset `&[u8]` / `&mut [u8]` buffer AND with `lfanew % 8 == 4` (verifying zero alignment panics or UB).
- Synthetic PE32+ image builder in test fixtures covering:
  - Header validation (valid MZ/PE/0x20B vs truncated/corrupt magic/negative `lfanew`).
  - Section iteration (`name()` with embedded NUL and full 8-byte non-NUL names, `characteristics` bit flags, mutable `SectionMut` updates).
  - Named export iteration (including forwarded export detection when `rva` lies inside `[export_dir.va, export_dir.va + export_dir.size)` and skipping ordinal-only exports).
  - Base relocation iteration (multiple variable-length blocks, skipping `RelocType::Absolute`, stopping cleanly on malformed `size_of_block < 8`).
  - IDA signature parser & scanner: single `?`, double `??`, tight hex `"E8FF"`, uppercase/lowercase hex, haystack shorter than pattern (no underflow!), match at final valid offset (`haystack.len() - pattern.len()`), `skip_data` and `skip_pageable` section filtering.

### 2.5 `crates/hyperv-attachment` (Host-Testable Unit & Simulation Suite)
- **Page Allocator (`mem::alloc::page`):**
  - Exhaustive 8,192-page allocation, contiguous multi-page runs, fragmentation/coalescing on free, out-of-memory returning `None`, verifying every allocated page is zero-filled even after previous owner wrote `0xAA` bytes.
- **Slab Allocator (`mem::alloc::slab`):**
  - All 8 size classes (`16..=2048`), interior-pointer `PAGE_TABLE` lookup, raw page allocations (`1..=63` pages, verifying `logs::ring` `800 * 184 = 36` pages succeeds and `64` pages fails safely), `checked_add` overflow guard on `usize::MAX`.
  - **Multi-threaded slab stress test:** concurrent threads allocating and freeing across all 8 size classes + raw pages simultaneously, asserting zero data races on `[AtomicU8; 8192]` `PAGE_TABLE` and intact free lists.
- **Synchronization (`sync`):**
  - Multi-threaded stress tests for `SpinLock`, `RwSpinLock` (concurrent readers + exclusive writers), and 3-state `Once` (verifying secondary threads spin until initializer publishes state with `Release`/`Acquire`).
- **Interrupts & Lock-Free Cache Flush (`intr::idt`, `vcpu`, `slat::hook::cache`):**
  - `intr::idt::hook_nmi` over a synthetic IDT buffer: verifies `ORIGINAL_NMI_HANDLER` is written strictly BEFORE patching IDT[2], selects `nmi_entry` when original gate `present == 1` and `nmi_standalone_entry` when `present == 0`, and preserves exact 16-byte interrupt gate bit layout.
  - `slat::hook::cache::handle`: verifies lock-free `vcpus[id].flush_needed.swap(false, AcqRel)` triggers `flush_slat_cache()` if and only if previously `true`.
- **Synthetic 4-Level Guest Page Tables & SLAT (both `intel` and `amd` features):**
  - Allocate a synthetic physical RAM arena in host memory and remap `identity_map_base` in tests to the arena base.
  - Test `mem::translate_va` across 4 KiB, 2 MiB, and 1 GiB leaves, non-present pages, AND **Intel execute-only EPT leaf (`read=0, write=0, execute=1`)** (`PORTING.md` §5 #12).
  - Test `slat::cr3::deep_copy` produces an independent tree with identical mappings.
  - Test `slat::cr3::split` (1 GiB -> 512×2 MiB -> 512×4 KiB) preserving memory type / permissions / attributes.
  - Test `slat::cr3::merge`:
    - Collapses 4 KiB pages back to 2 MiB ONLY when no sibling hooks AND no sibling hidden pages (heap OR `HcType::HidePage` entries) exist in that 2 MiB region.
    - Refuses to free `pt_phys` outside `[heap_base, heap_base + heap_size)`.
    - **Ordering assertion (event log):** asserts `slat::hook::cache::flush_all()` executes strictly BEFORE `mem::alloc::page::free(old_pt)`!
  - Test `slat::hook::{add, remove, hide}` + `slat::violation::handle` (switching between `HYPERV` and `SHADOW` SLAT CR3 on execute violations and restoring on non-hooked execution, including adjacent split-instruction pages).
  - **Multi-threaded SLAT concurrency test:** concurrent `hook::add`/`remove` threads vs `slat::violation::handle` threads confirming `HOOKS` (`RwSpinLock<HookState>`) prevents races and never deadlocks (no in-place read-to-write upgrade).
- **Log Ring (`logs`) & Hypercall Dispatch (`vmexit::hypercall`):**
  - Ring capacity cap (`800`), flush drains and resets count, invalid `ALLOWED_KEY` rejected without mutating guest registers.
- **AMD `Vmcb` Layout:**
  - Exact `size_of` (`VmcbControl == 0x400`, `VmcbSaveState == 0x200`, `Vmcb == 0x600`) and `offset_of!` (`intercept_misc_vector_3 @ 0x0C`, `tlb_control @ 0x58`, `vmexit_reason @ 0x70`, `first_exit_info @ 0x78`, `second_exit_info @ 0x80`, `nested_cr3 @ 0xB0`, `clean @ 0xC0`, `next_rip @ 0xC8`, `save_state.cr3 @ 0x550`, `rip @ 0x578`, `rsp @ 0x5D8`, `rax @ 0x5F8`).

### 2.6 `crates/uefi-boot`
- Pure logic tests (via host-runnable helper unit tests or `shared`/`pe` tests):
  - `BlFileInfo` `offset_of!(raw_file_name) == 0x18`.
  - `EfiLoadedImageProtocol` / `EfiFileInfo` layout checks against UEFI 2.10 spec.
  - **`WpGuard` / `CR0.WP` logic (`PORTING.md` §5 #1):** unit test verifying `WpGuard` clears bit 16 (`0x1_0000`) while preserving all other `Cr0` bits and restores original `Cr0` on `Drop`; verify `Hook::enable`/`disable` and `util::patch_rel` route writes through `arch::write_protected`.
  - `Hook` 14-byte jump thunk encoding (`68 <lo32> C7 44 24 04 <hi32> C3`) + `enable`/`disable` byte restoration.
  - `util::resolve_rel` and `util::patch_rel` signed 32-bit RIP-relative displacement math (positive and negative deltas).
  - Compile check for `x86_64-unknown-uefi` with zero warnings and zero `std` references.

### 2.7 `crates/usermode`
- **Windows Native ABI Layout (`nt::kernel_module`):**
  - Compile-time `size_of` & `offset_of!` assertions: `size_of::<RawKernelModule>() == 296`, `align_of::<RawKernelModule>() == 8`, `offset_of!(RawModulesHeader, count) == 0`, `offset_of!(RawModulesHeader, modules) == 8` (verifying 4-byte padding, NOT packed).
- **Encodings (`hook::encode`):** exact 14-byte `abs_jmp` and 14-byte `monitor_stub` byte vectors (verifying `mov rcx, (ALLOWED_KEY << 16) | 9`).
- **RIP-Relative Relocation (`hook::orig_bytes`) using `iced-x86`:**
  - Non-relative instructions copied verbatim until `consumed >= 14`.
  - RIP-relative memory loads (`mov rax, [rip + disp32]`, `cmp dword ptr [rip + disp32], 0`) relocated accurately to new arena VA.
  - Short `rel8` conditional/unconditional jumps (`je +0x10`, `jmp -0x08`) widened to `rel32` and patched cleanly.
  - Blacklisted instructions (`jrcxz`, `loop`, `loope`, `loopne`) rejected cleanly.
  - Out-of-`i32`-range relocation delta rejected cleanly.
- **Detour Arena (`hook::arena`):** first-fit allocation, free + bidirectional hole coalescing, exhaustion handling, and case-sensitive `"Pad"` section matching (`"Pad0"` matches, `"pad0"` rejected).
- **Hypercall Buffer Residency & Alignment (`PORTING.md` §5 #13):**
  - Verify `rgpm`/`wgpm`/`rgvm`/`wgvm` buffers are 8-byte aligned (`align_of_val(&val) >= 8`) and `flush_logs`/`virt_copy` receive explicitly zero-initialized buffers (no `MaybeUninit`).
- **Script Preprocessor & Assembler (`script`):**
  - `limp rax, ntoskrnl.exe!NtClose` -> `mov rax, 0x...` (case-insensitive `LIMP`, case-sensitive alias lookup, unresolved alias error).
  - Assembling common hook snippets (`nop`, `mov`, `xor`, `cmp`, `je`/`jmp` with labels, `push`/`pop`, memory operands, `.byte`) and verifying decoded output via `iced-x86`.
- **CLI & Golden Output Tests (`cmd`):**
  - All 16 subcommands parsed case-insensitively (`RGPM`, `Akh`, `fl`, etc.).
  - Radix parsing (`0x10`, `0X10`, `0b1010`, `0o77`, `42`) for `u64` and `u8` byte lists.
  - `size` range `0..=8` accepts `0` and `8`, rejects `9`.
  - `TREQ` alias transformation case-insensitivity vs non-`TREQ` raw arguments.
  - **Case-sensitive CLI/REPL edges (`PORTING.md` §5 #14):** `kme`/`dkm` `module_name` lookup is case-sensitive; REPL termination matches exact untrimmed `"exit"` (rejects `"EXIT"` and `" exit "`); all logs write to stdout (not stderr) and prompt `"> "` flushes explicitly.
  - `cgpm`/`cgvm` argument order (`dst` before `src` on CLI -> `src` before `dst` to hypercall).
  - Exact stdout format golden comparisons (`rgpm`, `gvat`, `gva`, `lkm`, `kme`, `fl` including `rcx = stack_data[0]` recovery, `dkm` output path).
- **Drop Order Test (`AppState` / `HookManager` / `HookArena` / `Shadow`):**
  - Mock hypercall + memory backend recording drop event order, verifying on BOTH normal scope exit AND caught panic unwind (`std::panic::catch_unwind`):
    1. Every `HookRecord` (both `target` and `overflow` shadows) calls `hc::hook_remove(gpa)` strictly BEFORE `VirtualFree`.
    2. `AppState.hooks` (`HookManager`) drops strictly BEFORE `AppState.arena` (`HookArena` Pad shadow).

---

## 3. Tier 4: Automated Binary PE Artifact Verification Gate

Before Phase E is marked complete, an automated verification script parses the compiled release artifacts (note: Cargo outputs `target/hva-release/hyperv_attachment.dll`, which packaging/`load-hyper-v-rs.bat` renames to `hyperv-attachment.dll` on the EFI partition) and asserts:

1. **`hyperv_attachment.dll` (both `intel` and `amd` builds):**
   - Valid PE32+ (`magic == 0x020B`, `machine == 0x8664`).
   - `AddressOfEntryPoint != 0` and points into an executable section.
   - `DataDirectories[5]` (`BaseReloc`) is non-empty and contains only `Absolute` / `Dir64` entries.
   - `DataDirectories[1]` (`Import`) is **empty** (zero external DLL dependencies).
   - **Zero static initializers (`PORTING.md` §5 #3):** zero `.CRT$XCU` / `.init_array` sections or symbols, and empty TLS directory (`DataDirectories[9].size == 0`).
   - Disassembly/symbol scan confirms **zero** calls to `__chkstk` and **zero** references to `_fltused`.
   - **Intel build NMI ASM verification:** disassembly of `nmi_entry` and `nmi_standalone_entry` confirms all 15 GPR + 16 XMM (`movdqu`) saves/restores, `cld` before `call`, 16-byte stack alignment (`sub rsp, 0x198`), and `jmp qword ptr [rip + ...]` / `iretq`.
2. **`uefi-boot.efi`:**
   - Valid PE32+ with `machine == 0x8664` and EFI subsystem (`10` or `11`).
   - `DataDirectories[1]` (`Import`) is **empty**.
   - Zero `.CRT$XCU` / `.init_array` entries and empty TLS directory (`DataDirectories[9].size == 0`).
3. **`hyper-v-rs.exe`:**
   - Valid PE32+ console executable with embedded `requireAdministrator` manifest.
   - Running `hyper-v-rs.exe` without the hypervisor loaded fails `hc::test()` cleanly without crashing or corrupting `rbx`.

---

## 4. Tier 5: Hardware / VM Validation Checklist (Phase G)

- [ ] Boot `uefi-boot.efi` in QEMU + OVMF smoke test (verify `efi_main`, protocol discovery, heap allocation, page table init).
- [ ] Windows 11 24H2 Hyper-V VM (Intel VT-x): boot via `scripts/load-hyper-v-rs.bat` (deploying `uefi-boot.efi` as `bootmgfw.efi` and `hyperv_attachment.dll` as `hyperv-attachment.dll`), verify `bootmgfw.efi` restoration + timestamp preservation + `hyperv-attachment.dll` deletion.
- [ ] Run usermode `hyper-v-rs.exe` elevated: verify `hfpc`, `lkm`, `kme ntoskrnl.exe`, `gva current_cr3`, `gvat`, `rgvm`/`rgpm`, `akh --monitor`, `fl`, `rkh`, `dkm`, and clean `exit` with zero BSOD.
- [ ] Repeat full end-to-end validation on AMD-V Hyper-V host/VM with `--features amd` build.
