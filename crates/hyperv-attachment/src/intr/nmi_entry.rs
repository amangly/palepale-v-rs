//! x86-64 host NMI IDT\[2\] entry trampolines (`nmi_standalone_entry` and `nmi_entry`).
//!
//! Reference source:
//! - `reference-hyper-reV/hyperv-attachment/src/intr/nmi_entry.asm`
//!
//! # Stack Alignment & Register Preservation Contract
//!
//! When x86-64 hardware delivers an NMI (vector 2, no error code), the CPU aligns `RSP` down
//! to a 16-byte boundary and pushes 5 quadwords (`SS`, `RSP`, `RFLAGS`, `CS`, `RIP` = `0x28`
//! bytes), so entry `RSP % 16 == 8`.
//!
//! Each entry stub allocates a single `0x198`-byte frame (`sub rsp, {frame}`, giving
//! `RSP % 16 == 0` and staying strictly below the 4096-byte `__chkstk` threshold):
//! - `[rsp + 0x00 .. rsp + 0x20)`: 32-byte Win64 home/shadow space for `call {process}`.
//! - `[rsp + 0x20 .. rsp + 0x120)`: 16 XMM registers (`xmm0..xmm15`, `movdqu`, `0x100` bytes).
//! - `[rsp + 0x120 .. rsp + 0x198)`: 15 GP registers (`rax..r15` excluding `rsp`, `0x78` bytes).
//!
//! All frame and register-slot offsets are bound directly into `global_asm!` via `const` operands
//! from [`FRAME_SIZE`], [`XMM_SAVE_OFFSET`], and [`GPR_SAVE_OFFSET`].
//!
//! The stub executes `cld` strictly before `call {process}` so Win64 ABI's `RFLAGS.DF == 0`
//! precondition holds regardless of the interrupted context's direction flag. After `process`
//! returns, all 16 XMM and 15 GP registers and `RSP` (`add rsp, {frame}`) are restored verbatim,
//! and control exits via:
//! - `iretq` in `nmi_standalone_entry` (when the original IDT\[2\] gate was not present), or
//! - RIP-relative indirect tail-jump `jmp qword ptr [rip + {orig}]` in `nmi_entry` (loading the
//!   original handler address from `super::idt::ORIGINAL_NMI_HANDLER` without clobbering any
//!   register or stack slot).
//!
//! Both external symbols (`process` and `orig`) are bound through `global_asm!` `sym` operands,
//! avoiding COFF symbol case mismatches and unneeded DLL exports.

/// Size in bytes of the hardware-pushed x86-64 interrupt frame without an error code
/// (`RIP`, `CS`, `RFLAGS`, `RSP`, `SS`).
pub const CPU_INTR_FRAME_SIZE: usize = 0x28;

/// Win64 home/shadow space reserved at `[rsp + 0x00 .. rsp + 0x20)` before `call {process}`.
pub const SHADOW_SPACE_SIZE: usize = 0x20;

/// Byte offset and size of the 16-register XMM save area (`xmm0..xmm15`, `movdqu`).
pub const XMM_SAVE_OFFSET: usize = SHADOW_SPACE_SIZE;
pub const XMM_SAVE_SIZE: usize = 16 * 16;

/// Byte offset and size of the 15-register GPR save area (`rax..r15` excluding `rsp`).
pub const GPR_SAVE_OFFSET: usize = XMM_SAVE_OFFSET + XMM_SAVE_SIZE;
pub const GPR_SAVE_SIZE: usize = 15 * 8;

/// Total stack frame size subtracted by `sub rsp, {frame}` (`0x20 + 0x100 + 0x78 = 0x198`).
pub const FRAME_SIZE: usize = SHADOW_SPACE_SIZE + XMM_SAVE_SIZE + GPR_SAVE_SIZE;

const _: () = {
    assert!(CPU_INTR_FRAME_SIZE == 0x28);
    assert!(SHADOW_SPACE_SIZE == 0x20);
    assert!(XMM_SAVE_OFFSET == 0x20);
    assert!(XMM_SAVE_SIZE == 0x100);
    assert!(GPR_SAVE_OFFSET == 0x120);
    assert!(GPR_SAVE_SIZE == 0x78);
    assert!(FRAME_SIZE == 0x198);
    // Entry RSP % 16 == 8 (after 0x28-byte CPU frame), so subtracting 0x198 leaves RSP % 16 == 0.
    assert!((CPU_INTR_FRAME_SIZE + FRAME_SIZE).is_multiple_of(16));
    // Must remain strictly below the 4 KiB stack-probe threshold (zero __chkstk).
    assert!(FRAME_SIZE < 4096);
    assert!(core::mem::size_of::<usize>() == 8);
    assert!(core::mem::size_of::<unsafe extern "C" fn()>() == 8);
};

/// Emits the exact production NMI save/call/restore assembly body and structured exit instruction
/// (`standalone` -> `iretq`, `chained` -> `jmp qword ptr [rip + {orig}]`), with all frame and
/// register offsets coupled via `const` operands to [`FRAME_SIZE`], [`XMM_SAVE_OFFSET`], and
/// [`GPR_SAVE_OFFSET`].
///
/// Using structured `standalone` and `chained` arms couples both the save/call/restore body and
/// the actual exit instruction between production (`nmi_standalone_entry`, `nmi_entry`) and the
/// native host handoff probe (`__hva_test_nmi_entry_prod_body` under
/// `#[cfg(all(test, target_arch = "x86_64", not(miri)))]`), with no duplicated freeform tail
/// literal at call sites.
#[cfg(all(target_arch = "x86_64", not(miri)))]
macro_rules! define_nmi_entry_stub {
    (
        standalone,
        symbol = $sym:literal,
        process = $process:path $(,)?
    ) => {
        define_nmi_entry_stub!(
            @emit
            symbol = $sym,
            tail = "    iretq",
            process = $process
        );
    };
    (
        chained,
        symbol = $sym:literal,
        process = $process:path,
        orig = $orig:path $(,)?
    ) => {
        define_nmi_entry_stub!(
            @emit
            symbol = $sym,
            tail = "    jmp qword ptr [rip + {orig}]",
            process = $process,
            orig = $orig
        );
    };
    (
        @emit
        symbol = $sym:literal,
        tail = $tail:literal,
        process = $process:path
        $(, orig = $orig:path)?
    ) => {
        core::arch::global_asm!(
            ".text",
            ".p2align 4",
            concat!(".globl ", $sym),
            concat!($sym, ":"),
            "    sub rsp, {frame}",
            "    mov [rsp + {gpr_rax}], rax",
            "    mov [rsp + {gpr_rcx}], rcx",
            "    mov [rsp + {gpr_rdx}], rdx",
            "    mov [rsp + {gpr_rbx}], rbx",
            "    mov [rsp + {gpr_rbp}], rbp",
            "    mov [rsp + {gpr_rsi}], rsi",
            "    mov [rsp + {gpr_rdi}], rdi",
            "    mov [rsp + {gpr_r8}],  r8",
            "    mov [rsp + {gpr_r9}],  r9",
            "    mov [rsp + {gpr_r10}], r10",
            "    mov [rsp + {gpr_r11}], r11",
            "    mov [rsp + {gpr_r12}], r12",
            "    mov [rsp + {gpr_r13}], r13",
            "    mov [rsp + {gpr_r14}], r14",
            "    mov [rsp + {gpr_r15}], r15",
            "    movdqu [rsp + {xmm0}],  xmm0",
            "    movdqu [rsp + {xmm1}],  xmm1",
            "    movdqu [rsp + {xmm2}],  xmm2",
            "    movdqu [rsp + {xmm3}],  xmm3",
            "    movdqu [rsp + {xmm4}],  xmm4",
            "    movdqu [rsp + {xmm5}],  xmm5",
            "    movdqu [rsp + {xmm6}],  xmm6",
            "    movdqu [rsp + {xmm7}],  xmm7",
            "    movdqu [rsp + {xmm8}],  xmm8",
            "    movdqu [rsp + {xmm9}],  xmm9",
            "    movdqu [rsp + {xmm10}], xmm10",
            "    movdqu [rsp + {xmm11}], xmm11",
            "    movdqu [rsp + {xmm12}], xmm12",
            "    movdqu [rsp + {xmm13}], xmm13",
            "    movdqu [rsp + {xmm14}], xmm14",
            "    movdqu [rsp + {xmm15}], xmm15",
            "    cld",
            "    call {process}",
            "    movdqu xmm15, [rsp + {xmm15}]",
            "    movdqu xmm14, [rsp + {xmm14}]",
            "    movdqu xmm13, [rsp + {xmm13}]",
            "    movdqu xmm12, [rsp + {xmm12}]",
            "    movdqu xmm11, [rsp + {xmm11}]",
            "    movdqu xmm10, [rsp + {xmm10}]",
            "    movdqu xmm9,  [rsp + {xmm9}]",
            "    movdqu xmm8,  [rsp + {xmm8}]",
            "    movdqu xmm7,  [rsp + {xmm7}]",
            "    movdqu xmm6,  [rsp + {xmm6}]",
            "    movdqu xmm5,  [rsp + {xmm5}]",
            "    movdqu xmm4,  [rsp + {xmm4}]",
            "    movdqu xmm3,  [rsp + {xmm3}]",
            "    movdqu xmm2,  [rsp + {xmm2}]",
            "    movdqu xmm1,  [rsp + {xmm1}]",
            "    movdqu xmm0,  [rsp + {xmm0}]",
            "    mov rax, [rsp + {gpr_rax}]",
            "    mov rcx, [rsp + {gpr_rcx}]",
            "    mov rdx, [rsp + {gpr_rdx}]",
            "    mov rbx, [rsp + {gpr_rbx}]",
            "    mov rbp, [rsp + {gpr_rbp}]",
            "    mov rsi, [rsp + {gpr_rsi}]",
            "    mov rdi, [rsp + {gpr_rdi}]",
            "    mov r8,  [rsp + {gpr_r8}]",
            "    mov r9,  [rsp + {gpr_r9}]",
            "    mov r10, [rsp + {gpr_r10}]",
            "    mov r11, [rsp + {gpr_r11}]",
            "    mov r12, [rsp + {gpr_r12}]",
            "    mov r13, [rsp + {gpr_r13}]",
            "    mov r14, [rsp + {gpr_r14}]",
            "    mov r15, [rsp + {gpr_r15}]",
            "    add rsp, {frame}",
            $tail,
            frame = const FRAME_SIZE,
            gpr_rax = const (GPR_SAVE_OFFSET),
            gpr_rcx = const (GPR_SAVE_OFFSET + 0x08),
            gpr_rdx = const (GPR_SAVE_OFFSET + 0x10),
            gpr_rbx = const (GPR_SAVE_OFFSET + 0x18),
            gpr_rbp = const (GPR_SAVE_OFFSET + 0x20),
            gpr_rsi = const (GPR_SAVE_OFFSET + 0x28),
            gpr_rdi = const (GPR_SAVE_OFFSET + 0x30),
            gpr_r8  = const (GPR_SAVE_OFFSET + 0x38),
            gpr_r9  = const (GPR_SAVE_OFFSET + 0x40),
            gpr_r10 = const (GPR_SAVE_OFFSET + 0x48),
            gpr_r11 = const (GPR_SAVE_OFFSET + 0x50),
            gpr_r12 = const (GPR_SAVE_OFFSET + 0x58),
            gpr_r13 = const (GPR_SAVE_OFFSET + 0x60),
            gpr_r14 = const (GPR_SAVE_OFFSET + 0x68),
            gpr_r15 = const (GPR_SAVE_OFFSET + 0x70),
            xmm0  = const (XMM_SAVE_OFFSET),
            xmm1  = const (XMM_SAVE_OFFSET + 0x10),
            xmm2  = const (XMM_SAVE_OFFSET + 0x20),
            xmm3  = const (XMM_SAVE_OFFSET + 0x30),
            xmm4  = const (XMM_SAVE_OFFSET + 0x40),
            xmm5  = const (XMM_SAVE_OFFSET + 0x50),
            xmm6  = const (XMM_SAVE_OFFSET + 0x60),
            xmm7  = const (XMM_SAVE_OFFSET + 0x70),
            xmm8  = const (XMM_SAVE_OFFSET + 0x80),
            xmm9  = const (XMM_SAVE_OFFSET + 0x90),
            xmm10 = const (XMM_SAVE_OFFSET + 0xA0),
            xmm11 = const (XMM_SAVE_OFFSET + 0xB0),
            xmm12 = const (XMM_SAVE_OFFSET + 0xC0),
            xmm13 = const (XMM_SAVE_OFFSET + 0xD0),
            xmm14 = const (XMM_SAVE_OFFSET + 0xE0),
            xmm15 = const (XMM_SAVE_OFFSET + 0xF0),
            process = sym $process,
            $(orig = sym $orig,)?
        );
    };
}

#[cfg(all(target_arch = "x86_64", not(miri)))]
define_nmi_entry_stub!(
    standalone,
    symbol = "nmi_standalone_entry",
    process = super::nmi::nmi_process,
);

#[cfg(all(target_arch = "x86_64", not(miri)))]
define_nmi_entry_stub!(
    chained,
    symbol = "nmi_entry",
    process = super::nmi::nmi_process,
    orig = super::idt::ORIGINAL_NMI_HANDLER,
);

#[cfg(all(target_arch = "x86_64", not(miri)))]
unsafe extern "C" {
    /// Host NMI IDT\[2\] entry point used when the original gate was not present (`iretq`).
    ///
    /// # Safety
    /// Raw x86-64 hardware interrupt entry point — **never** invoke directly as a Rust/C/Win64
    /// function. Must be entered solely via x86-64 hardware NMI vectoring with a live 5-qword
    /// (`0x28`-byte) CPU interrupt frame (`RSP % 16 == 8`), sufficient writable stack headroom,
    /// SSE/XMM enabled (`CR0.EM == 0`, `CR0.TS == 0`, `CR4.OSFXSR == 1`), and all
    /// [`super::nmi::process`] prerequisites satisfied (`vcpu::init`, `arch::init`, valid `GS`
    /// CPU ID, and `arch::flush_slat_cache` hardware preconditions).
    pub fn nmi_standalone_entry();

    /// Host NMI IDT\[2\] entry point used when the original gate was present (tail-jumps to
    /// `super::idt::ORIGINAL_NMI_HANDLER`).
    ///
    /// # Safety
    /// Raw x86-64 hardware interrupt entry point — **never** invoke directly as a Rust/C/Win64
    /// function. Must satisfy every entry prerequisite of [`nmi_standalone_entry`], plus
    /// `super::idt::ORIGINAL_NMI_HANDLER` must already hold a published, valid, distinct Ring 0 /
    /// Ring -1 NMI handler entry address accepting the unmodified interrupt frame, registers, and
    /// `RSP`.
    pub fn nmi_entry();
}

/// Fail-closed stand-in symbol for Miri / non-`x86_64` builds where `global_asm!` is unsupported.
///
/// Only its address is taken during synthetic IDT descriptor tests; invoking it always traps.
///
/// # Safety
/// Hardware interrupt entry point; calling directly is invalid and traps fail-closed.
#[cfg(not(all(target_arch = "x86_64", not(miri))))]
pub unsafe extern "C" fn nmi_standalone_entry() {
    unreachable!(
        "intr::nmi_entry::nmi_standalone_entry requires x86_64 hardware and is unavailable under Miri"
    )
}

/// Fail-closed stand-in symbol for Miri / non-`x86_64` builds where `global_asm!` is unsupported.
///
/// Only its address is taken during synthetic IDT descriptor tests; invoking it always traps.
///
/// # Safety
/// Hardware interrupt entry point; calling directly is invalid and traps fail-closed.
#[cfg(not(all(target_arch = "x86_64", not(miri))))]
pub unsafe extern "C" fn nmi_entry() {
    unreachable!(
        "intr::nmi_entry::nmi_entry requires x86_64 hardware and is unavailable under Miri"
    )
}

/// Single const-initialized function-pointer identity for [`nmi_entry`].
///
/// Retains one entry-target identity across call sites instead of reifying the `fn` item per call
/// (points directly to the `global_asm!` `nmi_entry` symbol on native `x86_64`, and to the
/// fail-closed stand-in under Miri / non-`x86_64`).
static NMI_ENTRY_TARGET: unsafe extern "C" fn() = nmi_entry;

/// Single const-initialized function-pointer identity for [`nmi_standalone_entry`].
///
/// Retains one entry-target identity across call sites instead of reifying the `fn` item per call
/// (points directly to the `global_asm!` `nmi_standalone_entry` symbol on native `x86_64`, and to
/// the fail-closed stand-in under Miri / non-`x86_64`).
static NMI_STANDALONE_ENTRY_TARGET: unsafe extern "C" fn() = nmi_standalone_entry;

/// Returns the 64-bit virtual address of [`nmi_entry`] for installation in IDT\[2\].
#[inline]
pub fn nmi_entry_addr() -> u64 {
    (NMI_ENTRY_TARGET as *const ()).addr() as u64
}

/// Returns the 64-bit virtual address of [`nmi_standalone_entry`] for installation in IDT\[2\].
#[inline]
pub fn nmi_standalone_entry_addr() -> u64 {
    (NMI_STANDALONE_ENTRY_TARGET as *const ()).addr() as u64
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Address-only sanity witness (non-zero, distinct target addresses for IDT descriptor tests).
    ///
    /// Does **not** verify native instruction sequences, register preservation, or hardware NMI
    /// delivery; native save/call/restore/chaining instructions are probed separately by
    /// `native_nmi_entry_body_preserves_state_abi_and_chaining_with_failing_controls`.
    #[test]
    fn entry_addresses_are_nonzero_and_distinct() {
        let chained = nmi_entry_addr();
        let standalone = nmi_standalone_entry_addr();
        assert_ne!(chained, 0, "nmi_entry address must be non-zero");
        assert_ne!(
            standalone, 0,
            "nmi_standalone_entry address must be non-zero"
        );
        assert_ne!(
            chained, standalone,
            "nmi_entry and nmi_standalone_entry must have distinct addresses"
        );
    }

    /// Regression for repeated, distinct-call-site, and opaque cross-module getter stability
    /// (`nmi_entry_addr` and `nmi_standalone_entry_addr` must return one stable, non-zero,
    /// mutually distinct address across local and sibling `intr::idt` opaque calls without
    /// invoking either entry symbol).
    ///
    /// Covers retained-pointer identity under both Miri and native builds without claiming
    /// cross-CGU partitioning proof; independent native symbol-binding identity is checked by
    /// `native_probe::native_entry_getters_match_actual_asm_symbols_and_reject_swapped_or_unrelated_targets`.
    #[test]
    fn entry_address_getters_are_stable_across_repeated_and_distinct_call_sites() {
        #[inline(never)]
        fn chained_call_site_a() -> u64 {
            nmi_entry_addr()
        }

        #[inline(never)]
        fn chained_call_site_b() -> u64 {
            nmi_entry_addr()
        }

        #[inline(never)]
        fn standalone_call_site_a() -> u64 {
            nmi_standalone_entry_addr()
        }

        #[inline(never)]
        fn standalone_call_site_b() -> u64 {
            nmi_standalone_entry_addr()
        }

        let chained_first = nmi_entry_addr();
        let chained_second = nmi_entry_addr();
        let chained_site_a = chained_call_site_a();
        let chained_site_b = chained_call_site_b();
        let opaque_chained_getter: fn() -> u64 =
            core::hint::black_box(nmi_entry_addr as fn() -> u64);
        let chained_opaque_local = core::hint::black_box(opaque_chained_getter());
        let opaque_chained_idt: fn() -> u64 = core::hint::black_box(
            crate::intr::idt::test_observer::observe_nmi_entry_addr_opaque as fn() -> u64,
        );
        let chained_idt_first = core::hint::black_box(opaque_chained_idt());
        let chained_idt_second = crate::intr::idt::test_observer::observe_nmi_entry_addr_opaque();
        let chained_target = (NMI_ENTRY_TARGET as *const ()).addr() as u64;

        let standalone_first = nmi_standalone_entry_addr();
        let standalone_second = nmi_standalone_entry_addr();
        let standalone_site_a = standalone_call_site_a();
        let standalone_site_b = standalone_call_site_b();
        let opaque_standalone_getter: fn() -> u64 =
            core::hint::black_box(nmi_standalone_entry_addr as fn() -> u64);
        let standalone_opaque_local = core::hint::black_box(opaque_standalone_getter());
        let opaque_standalone_idt: fn() -> u64 = core::hint::black_box(
            crate::intr::idt::test_observer::observe_nmi_standalone_entry_addr_opaque
                as fn() -> u64,
        );
        let standalone_idt_first = core::hint::black_box(opaque_standalone_idt());
        let standalone_idt_second =
            crate::intr::idt::test_observer::observe_nmi_standalone_entry_addr_opaque();
        let standalone_target = (NMI_STANDALONE_ENTRY_TARGET as *const ()).addr() as u64;

        assert_ne!(chained_first, 0, "nmi_entry address must be non-zero");
        assert_eq!(
            chained_second, chained_first,
            "repeated nmi_entry_addr() calls must return the same address"
        );
        assert_eq!(
            chained_site_a, chained_first,
            "distinct call site A must observe the same nmi_entry address"
        );
        assert_eq!(
            chained_site_b, chained_first,
            "distinct call site B must observe the same nmi_entry address"
        );
        assert_eq!(
            chained_opaque_local, chained_first,
            "local opaque fn-pointer getter call must observe the same nmi_entry address"
        );
        assert_eq!(
            chained_idt_first, chained_first,
            "sibling intr::idt opaque observer must observe the same nmi_entry address"
        );
        assert_eq!(
            chained_idt_second, chained_first,
            "repeated sibling intr::idt opaque observer call must observe the same nmi_entry address"
        );
        assert_eq!(
            chained_target, chained_first,
            "nmi_entry_addr() must match the single retained NMI_ENTRY_TARGET identity"
        );

        assert_ne!(
            standalone_first, 0,
            "nmi_standalone_entry address must be non-zero"
        );
        assert_eq!(
            standalone_second, standalone_first,
            "repeated nmi_standalone_entry_addr() calls must return the same address"
        );
        assert_eq!(
            standalone_site_a, standalone_first,
            "distinct call site A must observe the same nmi_standalone_entry address"
        );
        assert_eq!(
            standalone_site_b, standalone_first,
            "distinct call site B must observe the same nmi_standalone_entry address"
        );
        assert_eq!(
            standalone_opaque_local, standalone_first,
            "local opaque fn-pointer getter call must observe the same nmi_standalone_entry address"
        );
        assert_eq!(
            standalone_idt_first, standalone_first,
            "sibling intr::idt opaque observer must observe the same nmi_standalone_entry address"
        );
        assert_eq!(
            standalone_idt_second, standalone_first,
            "repeated sibling intr::idt opaque observer call must observe the same nmi_standalone_entry address"
        );
        assert_eq!(
            standalone_target, standalone_first,
            "nmi_standalone_entry_addr() must match the single retained NMI_STANDALONE_ENTRY_TARGET identity"
        );

        assert_ne!(
            chained_first, standalone_first,
            "nmi_entry and nmi_standalone_entry must retain distinct target addresses"
        );
    }

    /// Layout arithmetic witness for the constants bound into `define_nmi_entry_stub!`.
    ///
    /// Does **not** substitute for native execution of the emitted assembly body.
    #[test]
    fn stack_frame_constants_match_win64_and_hardware_alignment() {
        assert_eq!(CPU_INTR_FRAME_SIZE, 0x28);
        assert_eq!(SHADOW_SPACE_SIZE, 0x20);
        assert_eq!(XMM_SAVE_OFFSET, 0x20);
        assert_eq!(XMM_SAVE_SIZE, 0x100);
        assert_eq!(GPR_SAVE_OFFSET, 0x120);
        assert_eq!(GPR_SAVE_SIZE, 0x78);
        assert_eq!(FRAME_SIZE, 0x198);
        assert_eq!((CPU_INTR_FRAME_SIZE + FRAME_SIZE) % 16, 0);
        assert!(FRAME_SIZE < 4096);
    }

    /// Native x86-64 handoff probe instantiating the exact production `define_nmi_entry_stub!`
    /// body plus test-only known-failing control stubs (`docs/PORTING.md` §5 #28,
    /// `docs/TESTING.md` §2.5).
    ///
    /// Scope boundary:
    /// - Under Miri, `global_asm!` cannot execute so native instruction coverage is unobserved
    ///   (retained distinctly from Miri semantic/descriptor coverage).
    /// - On host `x86_64`, this unprivileged mock callback/tail handoff verifies the exact
    ///   production save/call/restore/chaining instruction sequence (15 GPRs, 16 XMMs, `cld`/DF,
    ///   16-byte stack alignment, usable 32-byte Win64 shadow space, restored `RSP`, intact
    ///   simulated `0x28`-byte CPU frame, and dynamic RIP-relative indirect tail chaining), but
    ///   does **not** establish privileged hardware NMI vectoring or `iretq` (Tier 5).
    #[cfg(all(target_arch = "x86_64", not(miri)))]
    mod native_probe {
        use super::*;
        use core::mem::{align_of, offset_of, size_of};
        use core::sync::atomic::{AtomicPtr, AtomicU64, Ordering};
        use std::sync::{Mutex, MutexGuard};

        const DF_BIT: u64 = 1 << 10;

        const EXPECTED_CPU_FRAME: [u64; 5] = [
            0xF001_1111_2222_3333,
            0xF002_4444_5555_6666,
            0xF003_7777_8888_9999,
            0xF004_AAAA_BBBB_CCCC,
            0xF005_DDDD_EEEE_FFFF,
        ];

        #[repr(C, align(16))]
        struct ProbeState {
            init_xmms: [[u8; 16]; 16],
            tail_xmms: [[u8; 16]; 16],
            init_gprs: [u64; 15],
            tail_gprs: [u64; 15],
            tail_cpu_frame: [u64; 5],
            harness_saved_rsp: u64,
            expected_entry_rsp: u64,
            process_entry_rsp: u64,
            process_entry_rflags: u64,
            process_called: u64,
            tail_rsp: u64,
            tail_called: u64,
            tail_tag: u64,
            set_df_before_entry: u64,
            exercise_shadow_space: u64,
            shadow_space_mismatch: u64,
        }

        impl ProbeState {
            fn with_sentinels(set_df: bool, exercise_shadow: bool) -> Self {
                let mut init_xmms = [[0u8; 16]; 16];
                for (reg, slot) in init_xmms.iter_mut().enumerate() {
                    let lo = 0x1000_0000_0000_0001u64
                        .wrapping_add((reg as u64).wrapping_mul(0x0101_0203_0405_0607));
                    let hi = 0x9000_0000_0000_0001u64
                        .wrapping_add((reg as u64).wrapping_mul(0x0706_0504_0302_0101));
                    slot[0..8].copy_from_slice(&lo.to_le_bytes());
                    slot[8..16].copy_from_slice(&hi.to_le_bytes());
                }

                let mut init_gprs = [0u64; 15];
                for (idx, slot) in init_gprs.iter_mut().enumerate() {
                    *slot = 0xA100_0000_0000_0055u64
                        .wrapping_add(((idx + 1) as u64).wrapping_mul(0x0011_2233_4455_6677));
                }

                Self {
                    init_xmms,
                    tail_xmms: [[0u8; 16]; 16],
                    init_gprs,
                    tail_gprs: [0u64; 15],
                    tail_cpu_frame: [0u64; 5],
                    harness_saved_rsp: 0,
                    expected_entry_rsp: 0,
                    process_entry_rsp: 0,
                    process_entry_rflags: 0,
                    process_called: 0,
                    tail_rsp: 0,
                    tail_called: 0,
                    tail_tag: 0,
                    set_df_before_entry: u64::from(set_df),
                    exercise_shadow_space: u64::from(exercise_shadow),
                    shadow_space_mismatch: u64::MAX,
                }
            }
        }

        const _: () = {
            assert!(align_of::<ProbeState>() == 16);
            assert!(offset_of!(ProbeState, init_xmms) == 0x000);
            assert!(offset_of!(ProbeState, tail_xmms) == 0x100);
            assert!(offset_of!(ProbeState, init_gprs) == 0x200);
            assert!(offset_of!(ProbeState, tail_gprs) == 0x278);
            assert!(offset_of!(ProbeState, tail_cpu_frame) == 0x2F0);
            assert!(offset_of!(ProbeState, harness_saved_rsp) == 0x318);
            assert!(offset_of!(ProbeState, expected_entry_rsp) == 0x320);
            assert!(offset_of!(ProbeState, process_entry_rsp) == 0x328);
            assert!(offset_of!(ProbeState, process_entry_rflags) == 0x330);
            assert!(offset_of!(ProbeState, process_called) == 0x338);
            assert!(offset_of!(ProbeState, tail_rsp) == 0x340);
            assert!(offset_of!(ProbeState, tail_called) == 0x348);
            assert!(offset_of!(ProbeState, tail_tag) == 0x350);
            assert!(offset_of!(ProbeState, set_df_before_entry) == 0x358);
            assert!(offset_of!(ProbeState, exercise_shadow_space) == 0x360);
            assert!(offset_of!(ProbeState, shadow_space_mismatch) == 0x368);
            assert!(size_of::<ProbeState>() == 0x370);

            // Indirect jump/pointer slots accessed via RIP-relative `qword ptr` in `global_asm!`.
            assert!(size_of::<AtomicPtr<()>>() == 8);
            assert!(align_of::<AtomicPtr<()>>() == 8);
            assert!(size_of::<AtomicPtr<ProbeState>>() == 8);
            assert!(align_of::<AtomicPtr<ProbeState>>() == 8);
        };

        static PROBE_TEST_LOCK: Mutex<()> = Mutex::new(());
        static TEST_PROBE_STATE_PTR: AtomicPtr<ProbeState> = AtomicPtr::new(core::ptr::null_mut());
        static TEST_NMI_TAIL_TARGET: AtomicPtr<()> = AtomicPtr::new(core::ptr::null_mut());
        static TEST_HARNESS_STUB_TARGET: AtomicPtr<()> = AtomicPtr::new(core::ptr::null_mut());
        static TEST_TAIL_SCRATCH_RAX: AtomicU64 = AtomicU64::new(0);

        struct ProbeFixtureGuard {
            _lock: MutexGuard<'static, ()>,
        }

        impl ProbeFixtureGuard {
            fn acquire() -> Self {
                let lock = PROBE_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
                assert!(TEST_PROBE_STATE_PTR.load(Ordering::Acquire).is_null());
                assert!(TEST_NMI_TAIL_TARGET.load(Ordering::Acquire).is_null());
                assert!(TEST_HARNESS_STUB_TARGET.load(Ordering::Acquire).is_null());
                assert_eq!(TEST_TAIL_SCRATCH_RAX.load(Ordering::Acquire), 0);
                Self { _lock: lock }
            }
        }

        impl Drop for ProbeFixtureGuard {
            fn drop(&mut self) {
                TEST_PROBE_STATE_PTR.store(core::ptr::null_mut(), Ordering::Release);
                TEST_NMI_TAIL_TARGET.store(core::ptr::null_mut(), Ordering::Release);
                TEST_HARNESS_STUB_TARGET.store(core::ptr::null_mut(), Ordering::Release);
                TEST_TAIL_SCRATCH_RAX.store(0, Ordering::Release);
            }
        }

        // Exact production save/call/restore + indirect tail-jump body instantiated via the same
        // structured `chained` arm of `define_nmi_entry_stub!` used for `nmi_entry`.
        define_nmi_entry_stub!(
            chained,
            symbol = "__hva_test_nmi_entry_prod_body",
            process = __hva_test_nmi_process_cb,
            orig = TEST_NMI_TAIL_TARGET,
        );

        // Test-only harness, clobbering callback, dual tail targets, and known-failing controls
        // (never emitted in production builds).
        macro_rules! define_nmi_ctrl_stub {
            (
                symbol = $sym:literal,
                frame = $frame:expr,
                xmm_base = $xmm_base:expr,
                gpr_base = $gpr_base:expr,
                pre_call = $pre_call:literal,
                post_restore = $post_restore:literal,
                epilogue_frame = $epilogue_frame:expr $(,)?
            ) => {
                core::arch::global_asm!(
                    ".text",
                    ".p2align 4",
                    concat!(".globl ", $sym),
                    concat!($sym, ":"),
                    "    sub rsp, {frame}",
                    "    mov [rsp + {gpr_rax}], rax",
                    "    mov [rsp + {gpr_rcx}], rcx",
                    "    mov [rsp + {gpr_rdx}], rdx",
                    "    mov [rsp + {gpr_rbx}], rbx",
                    "    mov [rsp + {gpr_rbp}], rbp",
                    "    mov [rsp + {gpr_rsi}], rsi",
                    "    mov [rsp + {gpr_rdi}], rdi",
                    "    mov [rsp + {gpr_r8}],  r8",
                    "    mov [rsp + {gpr_r9}],  r9",
                    "    mov [rsp + {gpr_r10}], r10",
                    "    mov [rsp + {gpr_r11}], r11",
                    "    mov [rsp + {gpr_r12}], r12",
                    "    mov [rsp + {gpr_r13}], r13",
                    "    mov [rsp + {gpr_r14}], r14",
                    "    mov [rsp + {gpr_r15}], r15",
                    "    movdqu [rsp + {xmm0}],  xmm0",
                    "    movdqu [rsp + {xmm1}],  xmm1",
                    "    movdqu [rsp + {xmm2}],  xmm2",
                    "    movdqu [rsp + {xmm3}],  xmm3",
                    "    movdqu [rsp + {xmm4}],  xmm4",
                    "    movdqu [rsp + {xmm5}],  xmm5",
                    "    movdqu [rsp + {xmm6}],  xmm6",
                    "    movdqu [rsp + {xmm7}],  xmm7",
                    "    movdqu [rsp + {xmm8}],  xmm8",
                    "    movdqu [rsp + {xmm9}],  xmm9",
                    "    movdqu [rsp + {xmm10}], xmm10",
                    "    movdqu [rsp + {xmm11}], xmm11",
                    "    movdqu [rsp + {xmm12}], xmm12",
                    "    movdqu [rsp + {xmm13}], xmm13",
                    "    movdqu [rsp + {xmm14}], xmm14",
                    "    movdqu [rsp + {xmm15}], xmm15",
                    $pre_call,
                    "    call {process}",
                    "    movdqu xmm15, [rsp + {xmm15}]",
                    "    movdqu xmm14, [rsp + {xmm14}]",
                    "    movdqu xmm13, [rsp + {xmm13}]",
                    "    movdqu xmm12, [rsp + {xmm12}]",
                    "    movdqu xmm11, [rsp + {xmm11}]",
                    "    movdqu xmm10, [rsp + {xmm10}]",
                    "    movdqu xmm9,  [rsp + {xmm9}]",
                    "    movdqu xmm8,  [rsp + {xmm8}]",
                    "    movdqu xmm7,  [rsp + {xmm7}]",
                    "    movdqu xmm6,  [rsp + {xmm6}]",
                    "    movdqu xmm5,  [rsp + {xmm5}]",
                    "    movdqu xmm4,  [rsp + {xmm4}]",
                    "    movdqu xmm3,  [rsp + {xmm3}]",
                    "    movdqu xmm2,  [rsp + {xmm2}]",
                    "    movdqu xmm1,  [rsp + {xmm1}]",
                    "    movdqu xmm0,  [rsp + {xmm0}]",
                    "    mov rax, [rsp + {gpr_rax}]",
                    "    mov rcx, [rsp + {gpr_rcx}]",
                    "    mov rdx, [rsp + {gpr_rdx}]",
                    "    mov rbx, [rsp + {gpr_rbx}]",
                    "    mov rbp, [rsp + {gpr_rbp}]",
                    "    mov rsi, [rsp + {gpr_rsi}]",
                    "    mov rdi, [rsp + {gpr_rdi}]",
                    "    mov r8,  [rsp + {gpr_r8}]",
                    "    mov r9,  [rsp + {gpr_r9}]",
                    "    mov r10, [rsp + {gpr_r10}]",
                    "    mov r11, [rsp + {gpr_r11}]",
                    "    mov r12, [rsp + {gpr_r12}]",
                    "    mov r13, [rsp + {gpr_r13}]",
                    "    mov r14, [rsp + {gpr_r14}]",
                    "    mov r15, [rsp + {gpr_r15}]",
                    "    add rsp, {epilogue_frame}",
                    $post_restore,
                    "    jmp qword ptr [rip + {orig}]",
                    frame = const ($frame),
                    epilogue_frame = const ($epilogue_frame),
                    gpr_rax = const ($gpr_base),
                    gpr_rcx = const ($gpr_base + 0x08),
                    gpr_rdx = const ($gpr_base + 0x10),
                    gpr_rbx = const ($gpr_base + 0x18),
                    gpr_rbp = const ($gpr_base + 0x20),
                    gpr_rsi = const ($gpr_base + 0x28),
                    gpr_rdi = const ($gpr_base + 0x30),
                    gpr_r8  = const ($gpr_base + 0x38),
                    gpr_r9  = const ($gpr_base + 0x40),
                    gpr_r10 = const ($gpr_base + 0x48),
                    gpr_r11 = const ($gpr_base + 0x50),
                    gpr_r12 = const ($gpr_base + 0x58),
                    gpr_r13 = const ($gpr_base + 0x60),
                    gpr_r14 = const ($gpr_base + 0x68),
                    gpr_r15 = const ($gpr_base + 0x70),
                    xmm0  = const ($xmm_base),
                    xmm1  = const ($xmm_base + 0x10),
                    xmm2  = const ($xmm_base + 0x20),
                    xmm3  = const ($xmm_base + 0x30),
                    xmm4  = const ($xmm_base + 0x40),
                    xmm5  = const ($xmm_base + 0x50),
                    xmm6  = const ($xmm_base + 0x60),
                    xmm7  = const ($xmm_base + 0x70),
                    xmm8  = const ($xmm_base + 0x80),
                    xmm9  = const ($xmm_base + 0x90),
                    xmm10 = const ($xmm_base + 0xA0),
                    xmm11 = const ($xmm_base + 0xB0),
                    xmm12 = const ($xmm_base + 0xC0),
                    xmm13 = const ($xmm_base + 0xD0),
                    xmm14 = const ($xmm_base + 0xE0),
                    xmm15 = const ($xmm_base + 0xF0),
                    process = sym __hva_test_nmi_process_cb,
                    orig = sym TEST_NMI_TAIL_TARGET,
                );
            };
        }

        // Known-failing control 1: omits `cld` before `call {process}`.
        define_nmi_ctrl_stub!(
            symbol = "__hva_test_nmi_ctrl_missing_cld",
            frame = FRAME_SIZE,
            xmm_base = XMM_SAVE_OFFSET,
            gpr_base = GPR_SAVE_OFFSET,
            pre_call = "    nop",
            post_restore = "    nop",
            epilogue_frame = FRAME_SIZE,
        );

        // Known-failing control 2: corrupts restored non-volatile GPR `r13`.
        define_nmi_ctrl_stub!(
            symbol = "__hva_test_nmi_ctrl_clobber_r13",
            frame = FRAME_SIZE,
            xmm_base = XMM_SAVE_OFFSET,
            gpr_base = GPR_SAVE_OFFSET,
            pre_call = "    cld",
            post_restore = "    xor r13, 1",
            epilogue_frame = FRAME_SIZE,
        );

        // Known-failing control 3: corrupts restored non-volatile XMM `xmm11`.
        define_nmi_ctrl_stub!(
            symbol = "__hva_test_nmi_ctrl_clobber_xmm11",
            frame = FRAME_SIZE,
            xmm_base = XMM_SAVE_OFFSET,
            gpr_base = GPR_SAVE_OFFSET,
            pre_call = "    cld",
            post_restore = "    pcmpeqd xmm11, xmm11",
            epilogue_frame = FRAME_SIZE,
        );

        // Known-failing control 4: misaligns RSP before `call {process}` (`FRAME_SIZE + 8`).
        define_nmi_ctrl_stub!(
            symbol = "__hva_test_nmi_ctrl_misaligned_rsp",
            frame = FRAME_SIZE + 8,
            xmm_base = XMM_SAVE_OFFSET,
            gpr_base = GPR_SAVE_OFFSET,
            pre_call = "    cld",
            post_restore = "    nop",
            epilogue_frame = FRAME_SIZE + 8,
        );

        // Known-failing control 5: omits 32-byte Win64 shadow space (`xmm0`/`xmm1` overlap home).
        define_nmi_ctrl_stub!(
            symbol = "__hva_test_nmi_ctrl_shadow_overlap",
            frame = FRAME_SIZE - SHADOW_SPACE_SIZE,
            xmm_base = 0,
            gpr_base = XMM_SAVE_SIZE,
            pre_call = "    cld",
            post_restore = "    nop",
            epilogue_frame = FRAME_SIZE - SHADOW_SPACE_SIZE,
        );

        // Known-failing control 6: fails to restore full `FRAME_SIZE` to `RSP` before tail-jump.
        define_nmi_ctrl_stub!(
            symbol = "__hva_test_nmi_ctrl_bad_restored_rsp",
            frame = FRAME_SIZE,
            xmm_base = XMM_SAVE_OFFSET,
            gpr_base = GPR_SAVE_OFFSET,
            pre_call = "    cld",
            post_restore = "    nop",
            epilogue_frame = FRAME_SIZE - 8,
        );

        core::arch::global_asm!(
            ".text",
            // Win64 harness: `rcx = stub: *const ()`, `rdx = state: *mut ProbeState`.
            ".p2align 4",
            ".globl __hva_test_nmi_harness",
            "__hva_test_nmi_harness:",
            "    push rbx",
            "    push rbp",
            "    push rdi",
            "    push rsi",
            "    push r12",
            "    push r13",
            "    push r14",
            "    push r15",
            "    sub rsp, 0xA8",
            "    movdqu [rsp + 0x00], xmm6",
            "    movdqu [rsp + 0x10], xmm7",
            "    movdqu [rsp + 0x20], xmm8",
            "    movdqu [rsp + 0x30], xmm9",
            "    movdqu [rsp + 0x40], xmm10",
            "    movdqu [rsp + 0x50], xmm11",
            "    movdqu [rsp + 0x60], xmm12",
            "    movdqu [rsp + 0x70], xmm13",
            "    movdqu [rsp + 0x80], xmm14",
            "    movdqu [rsp + 0x90], xmm15",
            "    mov qword ptr [rdx + {off_harness_rsp}], rsp",
            "    mov qword ptr [rip + {state_ptr}], rdx",
            "    mov qword ptr [rip + {stub_target}], rcx",
            // Simulate hardware 5-qword interrupt frame (`0x28` bytes -> entry `RSP % 16 == 8`).
            "    sub rsp, {cpu_frame_size}",
            "    mov qword ptr [rdx + {off_expected_rsp}], rsp",
            "    mov rax, 0xF001111122223333",
            "    mov qword ptr [rsp + 0x00], rax",
            "    mov rax, 0xF002444455556666",
            "    mov qword ptr [rsp + 0x08], rax",
            "    mov rax, 0xF003777788889999",
            "    mov qword ptr [rsp + 0x10], rax",
            "    mov rax, 0xF004AAAABBBBCCCC",
            "    mov qword ptr [rsp + 0x18], rax",
            "    mov rax, 0xF005DDDDEEEEFFFF",
            "    mov qword ptr [rsp + 0x20], rax",
            // Load `set_df` flag, all 16 XMM sentinels, set DF if requested, then all 15 GPRs.
            "    mov r8, qword ptr [rdx + {off_set_df}]",
            "    lea rax, [rdx + {off_init_xmms}]",
            "    movdqu xmm0,  [rax + 0x00]",
            "    movdqu xmm1,  [rax + 0x10]",
            "    movdqu xmm2,  [rax + 0x20]",
            "    movdqu xmm3,  [rax + 0x30]",
            "    movdqu xmm4,  [rax + 0x40]",
            "    movdqu xmm5,  [rax + 0x50]",
            "    movdqu xmm6,  [rax + 0x60]",
            "    movdqu xmm7,  [rax + 0x70]",
            "    movdqu xmm8,  [rax + 0x80]",
            "    movdqu xmm9,  [rax + 0x90]",
            "    movdqu xmm10, [rax + 0xA0]",
            "    movdqu xmm11, [rax + 0xB0]",
            "    movdqu xmm12, [rax + 0xC0]",
            "    movdqu xmm13, [rax + 0xD0]",
            "    movdqu xmm14, [rax + 0xE0]",
            "    movdqu xmm15, [rax + 0xF0]",
            "    lea rdx, [rdx + {off_init_gprs}]",
            "    cld",
            "    test r8, r8",
            "    jz 60f",
            "    std",
            "60:",
            "    mov rax, qword ptr [rdx + 0x00]",
            "    mov rcx, qword ptr [rdx + 0x08]",
            "    mov rbx, qword ptr [rdx + 0x18]",
            "    mov rbp, qword ptr [rdx + 0x20]",
            "    mov rsi, qword ptr [rdx + 0x28]",
            "    mov rdi, qword ptr [rdx + 0x30]",
            "    mov r8,  qword ptr [rdx + 0x38]",
            "    mov r9,  qword ptr [rdx + 0x40]",
            "    mov r10, qword ptr [rdx + 0x48]",
            "    mov r11, qword ptr [rdx + 0x50]",
            "    mov r12, qword ptr [rdx + 0x58]",
            "    mov r13, qword ptr [rdx + 0x60]",
            "    mov r14, qword ptr [rdx + 0x68]",
            "    mov r15, qword ptr [rdx + 0x70]",
            "    mov rdx, qword ptr [rdx + 0x10]",
            "    jmp qword ptr [rip + {stub_target}]",
            "",
            // Mock `process` callback: captures entry RFLAGS/RSP, exercises 32-byte Win64 shadow
            // space at `[rsp + 8 .. rsp + 40)`, then poisons ALL 15 GPRs and ALL 16 XMMs.
            ".p2align 4",
            ".globl __hva_test_nmi_process_cb",
            "__hva_test_nmi_process_cb:",
            "    pushfq",
            "    pop rax",
            "    cld",
            "    mov rcx, qword ptr [rip + {state_ptr}]",
            "    mov qword ptr [rcx + {off_proc_rflags}], rax",
            "    mov qword ptr [rcx + {off_proc_rsp}], rsp",
            "    inc qword ptr [rcx + {off_proc_called}]",
            "    mov rax, qword ptr [rcx + {off_exercise_shadow}]",
            "    test rax, rax",
            "    jz 61f",
            "    mov r8,  0x5AD0000111112222",
            "    mov r9,  0x5AD0000233334444",
            "    mov r10, 0x5AD0000355556666",
            "    mov r11, 0x5AD0000477778888",
            "    mov qword ptr [rsp + 0x08], r8",
            "    mov qword ptr [rsp + 0x10], r9",
            "    mov qword ptr [rsp + 0x18], r10",
            "    mov qword ptr [rsp + 0x20], r11",
            "    xor rax, rax",
            "    mov rdx, qword ptr [rsp + 0x08]",
            "    xor rdx, r8",
            "    or  rax, rdx",
            "    mov rdx, qword ptr [rsp + 0x10]",
            "    xor rdx, r9",
            "    or  rax, rdx",
            "    mov rdx, qword ptr [rsp + 0x18]",
            "    xor rdx, r10",
            "    or  rax, rdx",
            "    mov rdx, qword ptr [rsp + 0x20]",
            "    xor rdx, r11",
            "    or  rax, rdx",
            "    mov qword ptr [rcx + {off_shadow_mismatch}], rax",
            "61:",
            "    mov rax, 0xBAD00000BAD00000",
            "    mov rdx, 0x0001000200030004",
            "    movq xmm0, rax",
            "    punpcklqdq xmm0, xmm0",
            "    add rax, rdx",
            "    movq xmm1, rax",
            "    punpcklqdq xmm1, xmm1",
            "    add rax, rdx",
            "    movq xmm2, rax",
            "    punpcklqdq xmm2, xmm2",
            "    add rax, rdx",
            "    movq xmm3, rax",
            "    punpcklqdq xmm3, xmm3",
            "    add rax, rdx",
            "    movq xmm4, rax",
            "    punpcklqdq xmm4, xmm4",
            "    add rax, rdx",
            "    movq xmm5, rax",
            "    punpcklqdq xmm5, xmm5",
            "    add rax, rdx",
            "    movq xmm6, rax",
            "    punpcklqdq xmm6, xmm6",
            "    add rax, rdx",
            "    movq xmm7, rax",
            "    punpcklqdq xmm7, xmm7",
            "    add rax, rdx",
            "    movq xmm8, rax",
            "    punpcklqdq xmm8, xmm8",
            "    add rax, rdx",
            "    movq xmm9, rax",
            "    punpcklqdq xmm9, xmm9",
            "    add rax, rdx",
            "    movq xmm10, rax",
            "    punpcklqdq xmm10, xmm10",
            "    add rax, rdx",
            "    movq xmm11, rax",
            "    punpcklqdq xmm11, xmm11",
            "    add rax, rdx",
            "    movq xmm12, rax",
            "    punpcklqdq xmm12, xmm12",
            "    add rax, rdx",
            "    movq xmm13, rax",
            "    punpcklqdq xmm13, xmm13",
            "    add rax, rdx",
            "    movq xmm14, rax",
            "    punpcklqdq xmm14, xmm14",
            "    add rax, rdx",
            "    movq xmm15, rax",
            "    punpcklqdq xmm15, xmm15",
            "    mov rax, 0xDEAD000100000001",
            "    mov rcx, 0xDEAD000200000002",
            "    mov rdx, 0xDEAD000300000003",
            "    mov rbx, 0xDEAD000400000004",
            "    mov rbp, 0xDEAD000500000005",
            "    mov rsi, 0xDEAD000600000006",
            "    mov rdi, 0xDEAD000700000007",
            "    mov r8,  0xDEAD000800000008",
            "    mov r9,  0xDEAD000900000009",
            "    mov r10, 0xDEAD000A0000000A",
            "    mov r11, 0xDEAD000B0000000B",
            "    mov r12, 0xDEAD000C0000000C",
            "    mov r13, 0xDEAD000D0000000D",
            "    mov r14, 0xDEAD000E0000000E",
            "    mov r15, 0xDEAD000F0000000F",
            "    ret",
            "",
            // Primary indirect tail target (`tail_tag = 1`).
            ".p2align 4",
            ".globl __hva_test_nmi_tail_target",
            "__hva_test_nmi_tail_target:",
            "    mov qword ptr [rip + {scratch_rax}], rax",
            "    mov rax, qword ptr [rip + {state_ptr}]",
            "    mov qword ptr [rax + {off_tail_tag}], 1",
            "    jmp 69f",
            "",
            // Alternate indirect tail target (`tail_tag = 2`) proving dynamic `TEST_NMI_TAIL_TARGET`
            // load via `jmp qword ptr [rip + {orig}]`.
            ".p2align 4",
            ".globl __hva_test_nmi_tail_target_alt",
            "__hva_test_nmi_tail_target_alt:",
            "    mov qword ptr [rip + {scratch_rax}], rax",
            "    mov rax, qword ptr [rip + {state_ptr}]",
            "    mov qword ptr [rax + {off_tail_tag}], 2",
            "69:",
            "    mov qword ptr [rax + {off_tail_rsp}], rsp",
            "    add rax, {off_tail_gprs}",
            "    mov qword ptr [rax + 0x08], rcx",
            "    mov qword ptr [rax + 0x10], rdx",
            "    mov qword ptr [rax + 0x18], rbx",
            "    mov qword ptr [rax + 0x20], rbp",
            "    mov qword ptr [rax + 0x28], rsi",
            "    mov qword ptr [rax + 0x30], rdi",
            "    mov qword ptr [rax + 0x38], r8",
            "    mov qword ptr [rax + 0x40], r9",
            "    mov qword ptr [rax + 0x48], r10",
            "    mov qword ptr [rax + 0x50], r11",
            "    mov qword ptr [rax + 0x58], r12",
            "    mov qword ptr [rax + 0x60], r13",
            "    mov qword ptr [rax + 0x68], r14",
            "    mov qword ptr [rax + 0x70], r15",
            "    mov rcx, qword ptr [rip + {scratch_rax}]",
            "    mov qword ptr [rax + 0x00], rcx",
            "    mov rax, qword ptr [rip + {state_ptr}]",
            "    add rax, {off_tail_xmms}",
            "    movdqu [rax + 0x00], xmm0",
            "    movdqu [rax + 0x10], xmm1",
            "    movdqu [rax + 0x20], xmm2",
            "    movdqu [rax + 0x30], xmm3",
            "    movdqu [rax + 0x40], xmm4",
            "    movdqu [rax + 0x50], xmm5",
            "    movdqu [rax + 0x60], xmm6",
            "    movdqu [rax + 0x70], xmm7",
            "    movdqu [rax + 0x80], xmm8",
            "    movdqu [rax + 0x90], xmm9",
            "    movdqu [rax + 0xA0], xmm10",
            "    movdqu [rax + 0xB0], xmm11",
            "    movdqu [rax + 0xC0], xmm12",
            "    movdqu [rax + 0xD0], xmm13",
            "    movdqu [rax + 0xE0], xmm14",
            "    movdqu [rax + 0xF0], xmm15",
            "    mov rax, qword ptr [rip + {state_ptr}]",
            "    add rax, {off_tail_frame}",
            "    mov rcx, qword ptr [rsp + 0x00]",
            "    mov qword ptr [rax + 0x00], rcx",
            "    mov rcx, qword ptr [rsp + 0x08]",
            "    mov qword ptr [rax + 0x08], rcx",
            "    mov rcx, qword ptr [rsp + 0x10]",
            "    mov qword ptr [rax + 0x10], rcx",
            "    mov rcx, qword ptr [rsp + 0x18]",
            "    mov qword ptr [rax + 0x18], rcx",
            "    mov rcx, qword ptr [rsp + 0x20]",
            "    mov qword ptr [rax + 0x20], rcx",
            "    mov rax, qword ptr [rip + {state_ptr}]",
            "    inc qword ptr [rax + {off_tail_called}]",
            "    xor ecx, ecx",
            "    mov qword ptr [rip + {state_ptr}], rcx",
            "    cld",
            "    mov rsp, qword ptr [rax + {off_harness_rsp}]",
            "    movdqu xmm6,  [rsp + 0x00]",
            "    movdqu xmm7,  [rsp + 0x10]",
            "    movdqu xmm8,  [rsp + 0x20]",
            "    movdqu xmm9,  [rsp + 0x30]",
            "    movdqu xmm10, [rsp + 0x40]",
            "    movdqu xmm11, [rsp + 0x50]",
            "    movdqu xmm12, [rsp + 0x60]",
            "    movdqu xmm13, [rsp + 0x70]",
            "    movdqu xmm14, [rsp + 0x80]",
            "    movdqu xmm15, [rsp + 0x90]",
            "    add rsp, 0xA8",
            "    pop r15",
            "    pop r14",
            "    pop r13",
            "    pop r12",
            "    pop rsi",
            "    pop rdi",
            "    pop rbp",
            "    pop rbx",
            "    ret",
            cpu_frame_size = const CPU_INTR_FRAME_SIZE,
            off_init_xmms = const offset_of!(ProbeState, init_xmms),
            off_tail_xmms = const offset_of!(ProbeState, tail_xmms),
            off_init_gprs = const offset_of!(ProbeState, init_gprs),
            off_tail_gprs = const offset_of!(ProbeState, tail_gprs),
            off_tail_frame = const offset_of!(ProbeState, tail_cpu_frame),
            off_harness_rsp = const offset_of!(ProbeState, harness_saved_rsp),
            off_expected_rsp = const offset_of!(ProbeState, expected_entry_rsp),
            off_proc_rsp = const offset_of!(ProbeState, process_entry_rsp),
            off_proc_rflags = const offset_of!(ProbeState, process_entry_rflags),
            off_proc_called = const offset_of!(ProbeState, process_called),
            off_tail_rsp = const offset_of!(ProbeState, tail_rsp),
            off_tail_called = const offset_of!(ProbeState, tail_called),
            off_tail_tag = const offset_of!(ProbeState, tail_tag),
            off_set_df = const offset_of!(ProbeState, set_df_before_entry),
            off_exercise_shadow = const offset_of!(ProbeState, exercise_shadow_space),
            off_shadow_mismatch = const offset_of!(ProbeState, shadow_space_mismatch),
            state_ptr = sym TEST_PROBE_STATE_PTR,
            stub_target = sym TEST_HARNESS_STUB_TARGET,
            scratch_rax = sym TEST_TAIL_SCRATCH_RAX,
        );

        // Test-only unrelated symbol (never invoked) used as a negative control for the native
        // actual-symbol-address oracle.
        core::arch::global_asm!(
            ".text",
            ".p2align 4",
            ".globl __hva_test_nmi_unrelated_dummy",
            "__hva_test_nmi_unrelated_dummy:",
            "    ud2",
        );

        unsafe extern "win64" {
            fn __hva_test_nmi_harness(stub: *const (), state: *mut ProbeState);
        }

        unsafe extern "C" {
            fn __hva_test_nmi_entry_prod_body();
            fn __hva_test_nmi_process_cb();
            fn __hva_test_nmi_tail_target();
            fn __hva_test_nmi_tail_target_alt();
            fn __hva_test_nmi_ctrl_missing_cld();
            fn __hva_test_nmi_ctrl_clobber_r13();
            fn __hva_test_nmi_ctrl_clobber_xmm11();
            fn __hva_test_nmi_ctrl_misaligned_rsp();
            fn __hva_test_nmi_ctrl_shadow_overlap();
            fn __hva_test_nmi_ctrl_bad_restored_rsp();
            fn __hva_test_nmi_unrelated_dummy();
        }

        /// Independently observes the linked virtual address of the `global_asm!` `nmi_entry`
        /// symbol via a non-privileged RIP-relative `lea` (bypassing `NMI_ENTRY_TARGET`, never
        /// invoking the entry or reading code bytes).
        #[inline(never)]
        fn observe_native_nmi_entry_symbol_addr() -> u64 {
            let addr: u64;
            // SAFETY: Non-privileged RIP-relative `lea` against `sym nmi_entry`; performs no
            // memory access and never invokes the hardware interrupt entry point.
            unsafe {
                core::arch::asm!(
                    "lea {addr}, [rip + {target}]",
                    addr = out(reg) addr,
                    target = sym crate::intr::nmi_entry::nmi_entry,
                    options(nomem, nostack, preserves_flags),
                );
            }
            addr
        }

        /// Independently observes the linked virtual address of the `global_asm!`
        /// `nmi_standalone_entry` symbol via a non-privileged RIP-relative `lea` (bypassing
        /// `NMI_STANDALONE_ENTRY_TARGET`, never invoking the entry or reading code bytes).
        #[inline(never)]
        fn observe_native_nmi_standalone_entry_symbol_addr() -> u64 {
            let addr: u64;
            // SAFETY: Non-privileged RIP-relative `lea` against `sym nmi_standalone_entry`;
            // performs no memory access and never invokes the hardware interrupt entry point.
            unsafe {
                core::arch::asm!(
                    "lea {addr}, [rip + {target}]",
                    addr = out(reg) addr,
                    target = sym crate::intr::nmi_entry::nmi_standalone_entry,
                    options(nomem, nostack, preserves_flags),
                );
            }
            addr
        }

        /// Independently observes the linked virtual address of `__hva_test_nmi_unrelated_dummy`
        /// via a non-privileged RIP-relative `lea` (never invoked).
        #[inline(never)]
        fn observe_unrelated_dummy_symbol_addr() -> u64 {
            let addr: u64;
            // SAFETY: Non-privileged RIP-relative `lea` against the test-only unrelated dummy
            // symbol; performs no memory access and never invokes it.
            unsafe {
                core::arch::asm!(
                    "lea {addr}, [rip + {target}]",
                    addr = out(reg) addr,
                    target = sym __hva_test_nmi_unrelated_dummy,
                    options(nomem, nostack, preserves_flags),
                );
            }
            addr
        }

        fn matches_expected_native_entry_binding(
            observed_chained: u64,
            observed_standalone: u64,
            oracle_chained: u64,
            oracle_standalone: u64,
        ) -> bool {
            observed_chained != 0
                && observed_standalone != 0
                && observed_chained != observed_standalone
                && observed_chained == oracle_chained
                && observed_standalone == oracle_standalone
        }

        /// Independent native actual-symbol-address oracle verifying that opaque local and
        /// sibling-module (`intr::idt`) getter results match the linked `global_asm!` `nmi_entry`
        /// and `nmi_standalone_entry` symbols directly via RIP-relative `lea`, and rejecting
        /// swapped, unrelated-dummy, and duplicate target bindings without invoking any entry
        /// symbol or decoding code bytes (`docs/PORTING.md` §5 #38, `docs/TESTING.md` §2.5).
        #[test]
        fn native_entry_getters_match_actual_asm_symbols_and_reject_swapped_or_unrelated_targets() {
            static UNRELATED_DUMMY_TARGET: unsafe extern "C" fn() = __hva_test_nmi_unrelated_dummy;

            let oracle_chained = observe_native_nmi_entry_symbol_addr();
            let oracle_chained_repeat = observe_native_nmi_entry_symbol_addr();
            let oracle_standalone = observe_native_nmi_standalone_entry_symbol_addr();
            let oracle_standalone_repeat = observe_native_nmi_standalone_entry_symbol_addr();
            let oracle_unrelated = observe_unrelated_dummy_symbol_addr();

            assert_ne!(
                oracle_chained, 0,
                "native nmi_entry symbol address must be non-zero"
            );
            assert_eq!(oracle_chained_repeat, oracle_chained);
            assert_ne!(
                oracle_standalone, 0,
                "native nmi_standalone_entry symbol address must be non-zero"
            );
            assert_eq!(oracle_standalone_repeat, oracle_standalone);
            assert_ne!(
                oracle_unrelated, 0,
                "unrelated dummy symbol address must be non-zero"
            );
            assert_ne!(
                oracle_chained, oracle_standalone,
                "native nmi_entry and nmi_standalone_entry symbols must have distinct addresses"
            );
            assert_ne!(oracle_chained, oracle_unrelated);
            assert_ne!(oracle_standalone, oracle_unrelated);

            let opaque_chained_local = core::hint::black_box(nmi_entry_addr as fn() -> u64)();
            let opaque_standalone_local =
                core::hint::black_box(nmi_standalone_entry_addr as fn() -> u64)();
            let opaque_chained_idt = core::hint::black_box(
                crate::intr::idt::test_observer::observe_nmi_entry_addr_opaque as fn() -> u64,
            )();
            let opaque_standalone_idt = core::hint::black_box(
                crate::intr::idt::test_observer::observe_nmi_standalone_entry_addr_opaque
                    as fn() -> u64,
            )();

            // Positive binding checks: opaque getter outputs match actual `global_asm!` symbols.
            assert_eq!(
                opaque_chained_local, oracle_chained,
                "local opaque nmi_entry_addr() must match actual global_asm! nmi_entry symbol"
            );
            assert_eq!(
                opaque_chained_idt, oracle_chained,
                "sibling idt opaque nmi_entry_addr() must match actual global_asm! nmi_entry symbol"
            );
            assert_eq!(
                opaque_standalone_local, oracle_standalone,
                "local opaque nmi_standalone_entry_addr() must match actual global_asm! nmi_standalone_entry symbol"
            );
            assert_eq!(
                opaque_standalone_idt, oracle_standalone,
                "sibling idt opaque nmi_standalone_entry_addr() must match actual global_asm! nmi_standalone_entry symbol"
            );
            assert!(matches_expected_native_entry_binding(
                opaque_chained_local,
                opaque_standalone_local,
                oracle_chained,
                oracle_standalone,
            ));
            assert!(matches_expected_native_entry_binding(
                opaque_chained_idt,
                opaque_standalone_idt,
                oracle_chained,
                oracle_standalone,
            ));

            // Negative control 1: swapped targets (chained <-> standalone) are rejected.
            assert_ne!(opaque_standalone_idt, oracle_chained);
            assert_ne!(opaque_chained_idt, oracle_standalone);
            assert!(!matches_expected_native_entry_binding(
                opaque_standalone_idt,
                opaque_chained_idt,
                oracle_chained,
                oracle_standalone,
            ));

            // Negative control 2: unrelated dummy target is rejected in either or both slots.
            let unrelated_candidate = (UNRELATED_DUMMY_TARGET as *const ()).addr() as u64;
            assert_eq!(unrelated_candidate, oracle_unrelated);
            assert_ne!(unrelated_candidate, oracle_chained);
            assert_ne!(unrelated_candidate, oracle_standalone);
            assert!(!matches_expected_native_entry_binding(
                unrelated_candidate,
                opaque_standalone_idt,
                oracle_chained,
                oracle_standalone,
            ));
            assert!(!matches_expected_native_entry_binding(
                opaque_chained_idt,
                unrelated_candidate,
                oracle_chained,
                oracle_standalone,
            ));
            assert!(!matches_expected_native_entry_binding(
                unrelated_candidate,
                oracle_unrelated,
                oracle_chained,
                oracle_standalone,
            ));

            // Negative control 3: duplicate single-target bindings are rejected.
            assert!(!matches_expected_native_entry_binding(
                opaque_chained_idt,
                opaque_chained_idt,
                oracle_chained,
                oracle_standalone,
            ));
            assert!(!matches_expected_native_entry_binding(
                opaque_standalone_idt,
                opaque_standalone_idt,
                oracle_chained,
                oracle_standalone,
            ));
        }

        fn run_stub(
            stub: unsafe extern "C" fn(),
            tail_target: unsafe extern "C" fn(),
            set_df: bool,
            exercise_shadow: bool,
        ) -> ProbeState {
            let _guard = ProbeFixtureGuard::acquire();
            TEST_NMI_TAIL_TARGET.store((tail_target as *const ()).cast_mut(), Ordering::Release);
            let mut state = ProbeState::with_sentinels(set_df, exercise_shadow);
            // SAFETY: `stub` is a valid test NMI stub matching `__hva_test_nmi_harness`'s
            // simulated interrupt entry contract, `tail_target` returns cleanly to the harness,
            // and `&mut state` is a live 16-byte-aligned `ProbeState` passed with provenance.
            unsafe {
                __hva_test_nmi_harness(stub as *const (), &mut state as *mut ProbeState);
            }
            state
        }

        #[test]
        fn native_nmi_entry_body_preserves_state_abi_and_chaining_with_failing_controls() {
            // 1. Exact production save/call/restore + indirect tail-jump body across both
            //    `DF == 0` and `DF == 1` entry states and two distinct dynamic tail targets.
            for (set_df, tail_fn, expected_tag) in [
                (
                    false,
                    __hva_test_nmi_tail_target as unsafe extern "C" fn(),
                    1u64,
                ),
                (
                    true,
                    __hva_test_nmi_tail_target as unsafe extern "C" fn(),
                    1u64,
                ),
                (
                    true,
                    __hva_test_nmi_tail_target_alt as unsafe extern "C" fn(),
                    2u64,
                ),
            ] {
                let state = run_stub(__hva_test_nmi_entry_prod_body, tail_fn, set_df, true);

                assert_eq!(state.process_called, 1);
                assert_eq!(state.tail_called, 1);
                assert_eq!(state.tail_tag, expected_tag);
                assert_eq!(
                    state.expected_entry_rsp % 16,
                    8,
                    "simulated hardware interrupt entry RSP must satisfy RSP % 16 == 8"
                );
                assert_eq!(
                    state.process_entry_rsp + 8,
                    state.expected_entry_rsp - (FRAME_SIZE as u64),
                    "call {{process}} must execute at expected_entry_rsp - FRAME_SIZE"
                );
                assert_eq!(
                    (state.process_entry_rsp + 8) % 16,
                    0,
                    "Win64 ABI requires 16-byte stack alignment immediately before call"
                );
                assert_eq!(
                    state.process_entry_rflags & DF_BIT,
                    0,
                    "cld must clear RFLAGS.DF before call {{process}} (set_df={set_df})"
                );
                assert_eq!(
                    state.shadow_space_mismatch, 0,
                    "32-byte Win64 shadow space must be writable and readable without corruption"
                );
                assert_eq!(
                    state.tail_rsp, state.expected_entry_rsp,
                    "RSP must be restored verbatim before indirect tail jump"
                );
                assert_eq!(
                    state.tail_cpu_frame, EXPECTED_CPU_FRAME,
                    "simulated 0x28-byte CPU interrupt frame must remain untouched"
                );
                assert_eq!(
                    state.tail_gprs, state.init_gprs,
                    "all 15 GPRs must be restored verbatim after callback clobber"
                );
                assert_eq!(
                    state.tail_xmms, state.init_xmms,
                    "all 16 XMM registers must be restored verbatim after callback clobber"
                );
            }

            // 2. Known-failing control 1: missing `cld` leaves `DF == 1` visible at callback.
            let missing_cld_df1 = run_stub(
                __hva_test_nmi_ctrl_missing_cld,
                __hva_test_nmi_tail_target,
                true,
                true,
            );
            assert_eq!(missing_cld_df1.process_entry_rflags & DF_BIT, DF_BIT);
            let missing_cld_df0 = run_stub(
                __hva_test_nmi_ctrl_missing_cld,
                __hva_test_nmi_tail_target,
                false,
                true,
            );
            assert_eq!(missing_cld_df0.process_entry_rflags & DF_BIT, 0);

            // 3. Known-failing control 2: clobbered non-volatile GPR (`r13`, index 12) is detected.
            let bad_r13 = run_stub(
                __hva_test_nmi_ctrl_clobber_r13,
                __hva_test_nmi_tail_target,
                true,
                true,
            );
            assert_eq!(bad_r13.tail_gprs[12], bad_r13.init_gprs[12] ^ 1);
            for idx in 0..15 {
                if idx != 12 {
                    assert_eq!(bad_r13.tail_gprs[idx], bad_r13.init_gprs[idx]);
                }
            }
            assert_eq!(bad_r13.tail_xmms, bad_r13.init_xmms);

            // 4. Known-failing control 3: clobbered non-volatile XMM (`xmm11`) is detected.
            let bad_xmm11 = run_stub(
                __hva_test_nmi_ctrl_clobber_xmm11,
                __hva_test_nmi_tail_target,
                true,
                true,
            );
            assert_eq!(bad_xmm11.tail_xmms[11], [0xFFu8; 16]);
            assert_ne!(bad_xmm11.tail_xmms[11], bad_xmm11.init_xmms[11]);
            for reg in 0..16 {
                if reg != 11 {
                    assert_eq!(bad_xmm11.tail_xmms[reg], bad_xmm11.init_xmms[reg]);
                }
            }
            assert_eq!(bad_xmm11.tail_gprs, bad_xmm11.init_gprs);

            // 5. Known-failing control 4: misaligned call stack (`RSP % 16 == 8` before `call`).
            let misaligned = run_stub(
                __hva_test_nmi_ctrl_misaligned_rsp,
                __hva_test_nmi_tail_target,
                true,
                true,
            );
            assert_eq!((misaligned.process_entry_rsp + 8) % 16, 8);
            assert_eq!(misaligned.process_entry_rflags & DF_BIT, 0);
            assert_eq!(misaligned.tail_gprs, misaligned.init_gprs);
            assert_eq!(misaligned.tail_xmms, misaligned.init_xmms);

            // 6. Known-failing control 5: omitted 32-byte shadow space causes callback home writes
            //    to corrupt saved `xmm0` and `xmm1`.
            let no_shadow = run_stub(
                __hva_test_nmi_ctrl_shadow_overlap,
                __hva_test_nmi_tail_target,
                true,
                true,
            );
            assert_eq!((no_shadow.process_entry_rsp + 8) % 16, 0);
            assert_ne!(no_shadow.tail_xmms[0], no_shadow.init_xmms[0]);
            assert_ne!(no_shadow.tail_xmms[1], no_shadow.init_xmms[1]);
            for reg in 2..16 {
                assert_eq!(no_shadow.tail_xmms[reg], no_shadow.init_xmms[reg]);
            }
            assert_eq!(no_shadow.tail_gprs, no_shadow.init_gprs);

            // 7. Known-failing control 6: incorrect epilogue `RSP` restoration is detected.
            let bad_rsp = run_stub(
                __hva_test_nmi_ctrl_bad_restored_rsp,
                __hva_test_nmi_tail_target,
                true,
                true,
            );
            assert_eq!(bad_rsp.tail_rsp, bad_rsp.expected_entry_rsp - 8);
            assert_ne!(bad_rsp.tail_rsp, bad_rsp.expected_entry_rsp);
        }
    }
}
