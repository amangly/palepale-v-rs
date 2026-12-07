# hyper-v-rs — Master Bun-Style Rewrite Plan

This document adapts the **Bun-in-Rust** playbook ([bun.com/blog/bun-in-rust](https://bun.com/blog/bun-in-rust)) to rewrite all **124 source files (6,918 LOC)** plus **4 vendored C++ libraries (`apic`, `pe`, `ia32-doc`, `cstd`)** of [noahware/hyper-reV](https://github.com/noahware/hyper-reV) into pure Rust.

---

## 1. Upfront Strategic Decisions

### 1.1 All-at-Once Mechanical Port First, Idiomatic Rust Later
- **No incremental C++/Rust FFI bridge** between old and new components: temporary FFI shims between bare-metal C++ and Rust (especially across `/NODEFAULTLIB` Hyper-V attachment and EDK2 VisualUEFI) cost more complexity than a direct port and linger indefinitely.
- **File-for-file structural parity first:** Every module in `crates/` preserves the file hierarchy, control flow, and naming of `hyper-reV` (tracked in `docs/FILE_MAP.tsv`) so anyone familiar with `hyper-reV` can audit and maintain it immediately.
- **`unsafe` reduction deferred to Phase G:** During Phases A–F, correctness, exact ABI layout, concurrency safety, and 100% test parity come first. Tightening safe wrappers happens only after the full test suite and binary checks are green.

### 1.2 Dependency Strategy (Pure Rust vs. FFI)

| Upstream C++ Dependency | Upstream Consumer | `hyper-v-rs` Replacement | Rationale |
|---|---|---|---|
| `vendor/ia32-doc` (7,073 symbols) | `hyperv-attachment`, `uefi-boot` | Workspace crate `crates/ia32` (exact 35 used items) | Zero C header bloat; 100% `size_of`/`offset_of!` verified |
| `vendor/apic` (964 LOC) | `hyperv-attachment` | Workspace crate `crates/apic` (`enum Controller`) | Zero vtable/placement-new; fixes missing `volatile` MMIO |
| `vendor/pe` (1,700 LOC) | `uefi-boot`, `usermode` | Workspace crate `crates/pe` (`no_std` + const IDA sigs) | Unaligned-safe bounds-checked views; replaces C++20 `fixed_string` |
| `vendor/cstd` (header-only STL) | `hyperv-attachment`, `uefi-boot` | `core` + custom `no_std` `SpinLock`/`RwSpinLock`/`Once`/`SyncCell`/`Bitset`/`SlabVec` | Eliminates uninitialized `.bss` C++ ctor hazards |
| `vendor/visual-uefi` (EDK2 + NASM + OpenSSL) | `uefi-boot` | Rust `x86_64-unknown-uefi` target + `uefi-raw` (`0.18`) | Completely removes NASM, EDK2 build, and Windows path-length failures |
| `Zydis` (vcpkg) | `usermode` (`orig_bytes.hpp`) | `iced-x86` (`1.22`, pure Rust) | 100% drop-in decode + `rel8->rel32` widen + `ConstantOffsets` |
| `CLI11` (vcpkg) | `usermode` (`cmd.cpp`, `alias.cpp`) | `clap` (`4.6`) + custom REPL tokenizer/alias transformer | Matches CLI11 case-insensitivity, radix parsing, and `VAR_LOPT` |
| `Keystone` (vcpkg) | `usermode` (`script.cpp` only) | **Primary:** Pure-Rust Intel-syntax assembler over `iced-x86::code_asm`/`Encoder` covering kernel hook scripts (`limp`, GPR/XMM, memory, branches, labels, `.byte`). **Optional feature `keystone-ffi`:** `keystone-engine` crate if full LLVM-MC directive parity is needed. | Keeps default build 100% pure Rust (zero CMake/C++), with an opt-in escape hatch if exotic assembler syntax is required |
| Win32 + `ntdll.lib` | `usermode` (`nt/*`) | `windows-sys` (Win32 memory) + direct `#[link(name = "ntdll")]` FFI for `RtlAdjustPrivilege` & `NtQuerySystemInformation` | Exact 5-function surface; zero bloat |
| MASM (`intel_invept.asm`, `nmi_entry.asm`, `hc_stub.asm`) | `hyperv-attachment`, `usermode` | Rust `core::arch::asm!` / `global_asm!` | Zero external assembler (`ml64`/`nasm`) required |

### 1.3 C++ → Rust Critical Prerequisite: Language-Independent / Locked Test Suite
Unlike Bun (which already had 60k TypeScript integration tests), `hyper-reV` ships with **zero automated tests** (only `vendor/pe/tests/main.cpp` with 154 LOC). Therefore, **before porting implementation logic**, we lock a comprehensive, specification-driven test suite (`docs/TESTING.md`) covering:
1. **Binary ABI & layout parity tests** (`size_of`, `offset_of!`, bitfield bit-position vectors verified directly against C++ headers & Intel/AMD manuals).
2. **Deterministic pure-Rust subsystem tests** (PE/reloc/export/IDA sigs, xAPIC/x2APIC ICR bit encodings, page & slab allocator stress + Miri, synthetic 4-level guest/EPT/NPT page-table walking, 1GB/2MB split/merge, hide, shadow deep-copy, log ring buffer, hypercall dispatch, `iced-x86` RIP-relative relocation & monitor stubs, CLI REPL tokenizer/alias/radix/format golden tests).
3. **PE Artifact Verification tests** (parse compiled `hyperv_attachment.dll` — packaged/renamed to `hyperv-attachment.dll` for EFI deployment — and `uefi-boot.efi` with our own `pe` crate / `llvm-objdump` to verify `AddressOfEntryPoint`, `DIR64` relocations, zero external imports, zero `.CRT$XCU`/TLS callbacks, zero `__chkstk`, zero `_fltused`).
4. **Boot & VM Validation Checklist** (OVMF/QEMU UEFI boot smoke test + Windows 10/11 Hyper-V VM end-to-end validation for Intel & AMD).

---

## 2. Phased Execution Roadmap

### Phase 0 — Prep, Specs & 3-File Trial Run (CURRENT PHASE)
- [x] Clone & statically audit all 124 files + 4 vendored libs of `reference-hyper-reV`.
- [x] Initialize `hyper-v-rs` workspace in `C:\Users\Administrator\Documents\hyper-v-rs` with upfront 7-crate DAG.
- [x] Author `README.md`, `AGENTS.md`, `docs/PLAN.md`, `docs/WORKFLOW.md`, `docs/PORTING.md`, `docs/LIFETIMES.tsv`, `docs/FILE_MAP.tsv`, and `docs/TESTING.md`.
- [x] **Phase 0 Gate 1:** Run **2 independent adversarial review subagents** (`antigravity_fe745ce7/gemini-4-neon`) over `README.md`, `AGENTS.md`, `docs/PLAN.md`, `docs/WORKFLOW.md`, `docs/PORTING.md`, `docs/TESTING.md`, `docs/LIFETIMES.tsv`, `docs/FILE_MAP.tsv`, and Cargo workspace configs together to eliminate contradictions, missing symbols, or ABI/build errors, and apply all fixes.
- [ ] **Phase 0 Gate 2 (Bun 3-File Self-Contained Trial Port):** Port **3 representative, self-contained files** end-to-end through the full `Implementer -> 2x Adversarial Review -> Fixer -> Re-Review (if needed) -> Locked Unit Tests` pipeline before scaling (zero stubs required):
  1. `shared/hypercall.hpp` -> `crates/shared/src/hypercall.rs` (bitfield ABI + `#[repr(C)]` + layout tests)
  2. `vendor/pe/include/pe/sig.hpp` -> `crates/pe/src/sig.rs` (`no_std` const-parsed IDA signature scanner + edge-case tests)
  3. `usermode/src/hook/encode.hpp` -> `crates/usermode/src/hook/encode.rs` (x64 jump & monitor stub encoding using `shared::hypercall` + golden byte tests)
- [ ] Refine `AGENTS.md` / `docs/WORKFLOW.md` / `docs/PORTING.md` based on any friction observed during the 3-file trial.

### Phase A — Mechanical File-by-File Port (Bottom-Up DAG Waves)
Port every remaining file in `docs/FILE_MAP.tsv` in parallel waves across clean, non-overlapping crate slices using the 4-agent loop (`docs/WORKFLOW.md`). No slow cross-crate builds during bulk translation; commit explicit file paths per unit. Coordinator updates `docs/FILE_MAP.tsv` sequentially after each unit completes.

- **Wave A1 — Foundation Crates (100% host-testable `no_std`, zero cycles):**
  1. `crates/shared` (6 reference files, 103 LOC: `boot_info`, `guest_regs`, `heap`, `hypercall`, `identity_map`, `log`) + locked ABI layout tests.
  2. `crates/ia32` (35 reference symbols: `cr`, `paging`, `ept`, `vmx`, `idt`) + locked layout & bitfield tests.
  3. `crates/apic` (`regs`, `intrin`, `controller`, `lib`) + locked ICR/register/MMIO-order tests.
  4. `crates/pe` (`headers`, `section`, `export`, `reloc`, `image`, `sig`) + locked PE/reloc/export/IDA-sig tests (porting `vendor/pe/tests/main.cpp` too!).

- **Wave A2 — `crates/hyperv-attachment` (53 reference files, 2,672 LOC + `sync/` replacing `vendor/cstd`):**
  - Slice 1: `deps/crt.rs` (`global_asm!` `memcpy`/`memset`/`memmove`/`memcmp` gated `#[cfg(not(test))]`), `sync/` (`SpinLock`, `RwSpinLock`, 3-state `Once`, `SyncCell`, `Bitset`, `SlabVec`), `mem/alloc/{page.rs, slab.rs}`, `mem/{map.rs, mod.rs, guest.rs}`.
  - Slice 2: `arch/{defs.rs, exit_reason.rs, mod.rs, intel.rs, amd_def.rs, amd.rs}` (including `intel_invept` inline asm, `VmcbGadgetBuf` RWX execution).
  - Slice 3: `vcpu/mod.rs`, `intr/{idt.rs, nmi.rs, nmi_entry.rs}` (with `global_asm!` NMI wrapper + `cld` + `sym ORIGINAL_NMI_HANDLER` / `sym nmi_process`), `logs/mod.rs`.
  - Slice 4: `slat/{mod.rs, cr3/mod.rs, cr3/deep_copy.rs, cr3/split.rs, hook/info.rs, hook/cache.rs, hook/hide.rs, hook/mod.rs, hook/page_split.rs, violation/mod.rs}`.
  - Slice 5: `vmexit/{first/mod.rs, hypercall/mod.rs, mod.rs}`, `lib.rs` (`entry_point`).

- **Wave A3 — `crates/uefi-boot` (32 reference files, 1,967 LOC):**
  - Slice 1: `deps/alloc.rs` (BootServices UEFI `GlobalAlloc`), `arch/cpu.rs` (`WpGuard`, `cr0`/`cr3`, `arch::write_protected`), `efi/{status.rs, mod.rs, file.rs, image.rs, boot.rs}` over `uefi-raw` (zero EDK2/NASM).
  - Slice 2: `mem/{heap.rs, page_tables.rs, range.rs, mod.rs}`, `util/{log.rs, scan.rs}`, `sig/mod.rs`, `hook/{mod.rs, load_pe_img.rs}`.
  - Slice 3: `hva/mod.rs`, `hyperv/mod.rs`, `hvloader/mod.rs`, `winload/mod.rs`, `bootmgfw/mod.rs`, `main.rs` (`efi_main`).

- **Wave A4 — `crates/usermode` (33 reference files, 2,176 LOC):**
  - Slice 1: `arch.rs`, `util/{log.rs, file.rs}`, `nt/{priv_guard.rs, query.rs, alloc.rs, kernel_module.rs}`, `hypercall/mod.rs` (with `rbx`-safe `cpuid` inline `asm!`).
  - Slice 2: `sys/{dump.rs, kernel.rs, mod.rs}`, `hook/{encode.rs, shadow.rs, arena.rs, orig_bytes.rs, mod.rs}` (`iced-x86` decoder/widener/fixups, owned `AppState` drop safety).
  - Slice 3: `script/mod.rs` (pure-Rust `limp` + Intel-syntax assembler via `iced-x86`, plus optional `keystone-ffi` feature), `cmd/{alias.rs, mod.rs}` (exact 16 subcommands, case rules, radix parsing, exact stdout hex formatting), `main.rs` + UAC `requireAdministrator` manifest (`build.rs` resource embedding).

### Phase B — Crate Graph & Dependency Hygiene Audit
- Verify `cargo metadata` / `cargo tree` confirms a strict acyclic DAG.
- Confirm `shared`, `ia32`, `apic`, `pe`, `hyperv-attachment`, and `uefi-boot` (`no_std` + `alloc`) remain strictly `#![no_std]` with zero `std` leakage and zero unexpected transitive crates.
- Confirm `hyperv-attachment` compiles cleanly under both `--features intel` and `--features amd` and fails fast when both or neither are enabled.

### Phase C/D — Compiler Errors as a Work Queue
- Run targeted checks per crate & target:
  1. `cargo check-host`
  2. `cargo check-hva-intel`
  3. `cargo check-hva-amd`
  4. `cargo check-uefi`
- Group diagnostics by crate/file into a work queue and run `Fix -> 2x Adversarial Review -> Apply` per crate until all 4 check targets pass with zero errors and zero dead-code/ABI warnings.

### Phase E — Linker & Binary Artifact Smoke Verification
- Build release artifacts:
  - `cargo build-hva-intel` -> produces `target/hva-release/hyperv_attachment.dll` (Intel)
  - `cargo build-hva-amd` -> produces `target/hva-release/hyperv_attachment.dll` (AMD)
  - `cargo build-uefi` -> produces `target/x86_64-unknown-uefi/release/uefi-boot.efi`
  - `cargo build-usermode` -> produces `target/release/hyper-v-rs.exe`
- **Packaging / EFI filename convention:** Cargo emits `hyperv_attachment.dll` (underscore), while `uefi-boot`'s `HVA_PATH` (`\efi\microsoft\boot\hyperv-attachment.dll`) uses a hyphen to match upstream `hyper-reV`. Packaging / `scripts/load-hyper-v-rs.bat` copies `hyperv_attachment.dll` to `Z:\EFI\Microsoft\Boot\hyperv-attachment.dll`.
- Automated artifact gate (`docs/TESTING.md` §3):
  - Verify `hyperv_attachment.dll` (both `intel` and `amd`) has valid PE32+ headers, `AddressOfEntryPoint` resolves to `entry_point`, `BaseReloc` directory contains only `Absolute`/`Dir64` relocations, **zero** import directory entries, **zero** `.CRT$XCU`/`.init_array`/TLS callbacks, **zero** `__chkstk` references, **zero** `_fltused` references, and (for Intel) valid `nmi_entry`/`nmi_standalone_entry` prologue/epilogue disassembly.
  - Verify `uefi-boot.efi` has PE32+ EFI subsystem (`10` or `11`), valid `efi_main` entry, zero host DLL imports, zero `.CRT$XCU`/TLS callbacks.
  - Verify `hyper-v-rs.exe` embeds UAC `requireAdministrator` manifest and `--help` / REPL startup & clean `exit` work without hypervisor present (graceful `hc::test()` failure without clobbering `rbx`).

### Phase F — Locked Test Suite & Miri Loop
- Run all host unit & ABI suites:
  - `cargo test-host`
  - `cargo test-hva-intel`
  - `cargo test-hva-amd`
- Run Miri (`docs/TESTING.md` §1 Tier 3) on `shared`, `ia32`, `apic`, `pe`, and pure-Rust host-testable modules of `hyperv-attachment` (`page`/`slab` allocators, `sync`, synthetic page-table/SLAT logic — with inline `asm!` paths gated via `#[cfg(not(miri))]`).
- Feed every failure into the `Fix -> 2x Adversarial Review -> Apply` loop until 100% green.

### Phase G — Final Audit, `unsafe` Hardening & Hardware/VM Validation
1. **Manual Test Integrity Audit:** Diff all tests against locked `docs/TESTING.md` specs to verify zero tests were skipped, weakened, or deleted.
2. **Audit Every `unsafe` Block:** Require a `// SAFETY:` comment citing exact hardware/ABI/lock invariants on every `unsafe` block; eliminate unnecessary `unsafe` without breaking 1:1 readability.
3. **Concurrency & Security Pass:** Dedicated adversarial review of NMI entry/exit, lock ordering, `slat::cr3::merge` TLB flush ordering, `usermode` `AppState` cleanup on exit/panic/Ctrl+C, and hypercall input validation.
4. **Live Environment Validation:** OVMF/QEMU UEFI load test + Hyper-V Windows 10/11 VM test (Intel VT-x and AMD-V).
