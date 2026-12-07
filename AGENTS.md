# AGENTS.md — Mandatory Rules for `hyper-v-rs`

Every agent (Coordinator, Implementer, Adversarial Reviewer, Fixer) working in this repository MUST follow these rules without exception. These rules are adapted directly from the Bun-in-Rust methodology and hardened for bare-metal x86-64 / UEFI / Windows C++ → Rust porting.

---

## 1. Core Methodology Rules

1. **Mechanical port first; idiomatic refactoring later.**
   - Translate reference C++ file-for-file according to `docs/FILE_MAP.tsv`, `docs/PORTING.md`, and `docs/LIFETIMES.tsv`.
   - Do NOT invent new abstractions, rename protocol concepts, or opportunistically refactor architecture during Phases A–F.
   - Exception: **soundness and data-race bugs in the reference C++ explicitly cataloged in `docs/PORTING.md` §5** MUST be fixed as specified (e.g., `static` `Drop` BSOD hazard in `usermode`, `first::handle` 3-state `Once`, `slat::violation::handle` lock acquisition, `AtomicU8` slab `page_table`, `volatile` xAPIC MMIO, `CR0.WP` write helper in `uefi-boot`, `pt_phys` bounds check & TLB flush before free).
2. **Never stub out failing code to make it compile.**
   - `todo!()`, `unimplemented!()`, returning dummy `0`/`false`/`Ok(())`, or commenting out functionality to clear compiler errors is strictly forbidden.
3. **The paragraph-comment rule (Bun rule).**
   - *If you need a paragraph-long comment to justify why a workaround is OK, the code is wrong — fix the code.*
4. **Fix the process, not just the code.**
   - Whenever reviewers catch a recurring defect pattern (e.g., forgetting `#[repr(C)]`, missing `read_volatile`, wrong bitfield LSB order, breaking Rust 2024 edition attributes), update `docs/PORTING.md` and `AGENTS.md` in the same cycle so future agents cannot repeat it.
5. **Never weaken, skip, or delete tests.**
   - Once a test is locked in `docs/TESTING.md` / `tests/`, no implementer or fixer may `#[ignore]`, loosen assertions, or delete it to go green. Every failure must be diagnosed against the reference C++ and fixed in implementation code (or explicitly documented as a deliberate bug-fix over reference C++ with coordinator sign-off).

---

## 2. Split-Context Review Rules

1. **Implementer** reads only:
   - Assigned reference C++ file(s),
   - `AGENTS.md`, `docs/PORTING.md`, `docs/LIFETIMES.tsv`, `docs/FILE_MAP.tsv` (read-only), and the relevant crate section of `docs/TESTING.md`,
   - Existing Rust files in the target crate and its direct workspace dependencies.
2. **Adversarial Reviewers (minimum 2 per unit of work)** run in **fresh, isolated context windows**:
   - Reviewers see ONLY the git diff (or newly created files), the corresponding reference C++ file(s), `AGENTS.md`, `docs/PORTING.md`, `docs/LIFETIMES.tsv`, and (for Reviewer B when tests are touched) the relevant crate section of `docs/TESTING.md`.
   - Reviewers MUST NEVER see the Implementer's reasoning, chat history, or justifications.
   - Reviewers MUST NEVER edit repository files — report findings only with exact file/line references and concrete reproduction/failure scenarios.
   - Reviewers are instructed to **assume the code is buggy** and actively hunt for ABI mismatches, bitfield inversions, missing `volatile`, lock-order inversions, UB/aliasing, silent semantic drift, incomplete ports, and weakened/missing locked tests.
3. **Fixer** applies all valid findings from both reviewers and adds targeted regression tests.
   - Any unit with fixed `CRITICAL`/`HIGH` findings, or any reviewer finding contested as a false positive, requires an isolated re-review of the fix diff (and Coordinator sign-off on any dismissal) before `docs/FILE_MAP.tsv` transitions to `reviewed`.
4. **Ledger ownership:** ONLY the Coordinator updates `docs/FILE_MAP.tsv` (between waves / after convergence) so parallel agents never collide on the shared TSV file.

---

## 3. Git & Workspace Discipline

1. **Forbidden destructive git commands:**
   - NEVER run `git reset --hard`, `git stash`, `git checkout -- .`, `git clean -fd`, or force-push.
2. **Scoped commits only:**
   - Stage and commit ONLY the exact files you modified (`git add <explicit-paths>`). Never `git add -A` or `git add .` when parallel worktrees or scratch files may exist.
3. **Phase A build discipline:**
   - During bulk mechanical translation (Phase A), do NOT block parallel file translation waiting on full cross-crate `cargo build` cycles. Run fast targeted checks only at crate completion or Phase C.
4. **Reference repo is read-only:**
   - Never edit files inside `reference-hyper-reV`.

---

## 4. Technical Non-Negotiables (Bare-Metal & Rust 2024)

1. **Rust 2024 edition syntax (on `channel = "stable"`):**
   - Use `#[unsafe(no_mangle)]` (not `#[no_mangle]`).
   - Use `unsafe extern "C" { ... }` / `unsafe extern "system" { ... }` / `unsafe extern "win64" { ... }`.
   - Never take `&` or `&mut` references to `static mut` (`static_mut_refs` error); use `Atomic*`, `SpinLock<T>`, `RwSpinLock<T>`, or a local `SyncCell<T>` (`#[repr(transparent)] struct SyncCell<T>(UnsafeCell<T>)` accessed via `.get() -> *mut T`; never unstable `core::cell::SyncUnsafeCell`).
2. **Every external-ABI struct must have compile-time `size_of` and `offset_of!` assertions.**
   - Applies to `shared`, `ia32`, `pe`, `apic`, AMD `Vmcb*`, UEFI protocols (`EFI_FILE_INFO`, `EFI_LOADED_IMAGE_PROTOCOL`, `BlFileInfo`), and Windows `RawKernelModule` / `RawModulesHeader`.
3. **No Rust `static` with `Drop` expectations in `usermode` (and keep unwinding enabled for host crates).**
   - Rust `static` items never run `Drop` on process exit. All active SLAT shadow hooks (`hooks`) and the `ntoskrnl` Pad arena (`arena`) MUST live in an owned `AppState` inside `main()` with `hooks` declared BEFORE `arena` so `Drop` removes every SLAT hook before freeing the Pad arena and before `VirtualFree` / process termination. Keep `[profile.dev]` and `[profile.release]` unwinding (`panic = "abort"` belongs ONLY in `[profile.hva-dev]` / `[profile.hva-release]` and `x86_64-unknown-uefi`).
4. **No locks or allocations in NMI context (`hyperv-attachment`).**
   - `intr::nmi::process` -> `slat::hook::cache::handle` MUST remain 100% lock-free and allocation-free.
5. **No `__chkstk`, no `_fltused`, and no `.CRT$XCU` in `hyperv-attachment`.**
   - Ring -1 VMX root / SVM host has no Windows stack guard page and no CRT startup. Keep stack frames `< 4096` bytes, emit no floating-point instructions, and implement `#[cfg(not(test))]` CRT memory routines via `global_asm!` so fat LTO cannot dead-strip or self-recurse them.
6. **Explicit `CR0.WP` guard for RO code patching in `uefi-boot`.**
   - Never replace `uefi-boot`'s `cstd::crt::memcpy`/`memset` with bare `ptr::copy_nonoverlapping` when writing hooks or relative-call patches into `bootmgfw.efi`, `winload.efi`, `hvloader.dll`, or Hyper-V `.text`. Always use the explicit `arch::write_protected` helper wrapping `WpGuard`.
7. **Hardware MMIO & live page tables require `volatile` or `AtomicU64`.**
   - Never create Rust `&mut` references to live SLAT/guest page-table entries or xAPIC MMIO registers. For xAPIC ICR, always write `ICR_HIGH` (`+0x310`) strictly BEFORE `ICR_LOW` (`+0x300`).
8. **Zero unaligned reference UB in `crates/pe`.**
   - Never cast arbitrary `&[u8]` / `&mut [u8]` PE buffers into `&NtHeaders` or `&[SectionHeader]` (real PE32+ binaries can have 4-byte aligned `lfanew`). Read headers by value via `core::ptr::read_unaligned` and mutate via byte-slice views.

---

## 5. Subagent Model Standard

When spawning subagents for `hyper-v-rs` tasks (analysis, implementation, adversarial review, fixing), use the project-configured provider/model (`antigravity_fe745ce7/gemini-4-neon`) via `delegate_task` unless the user specifies otherwise.
