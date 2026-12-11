//! Freestanding x86-64 Win64 CRT primitives (`memcpy`, `memmove`, `memset`, `memcmp`)
//! and slab-backed `malloc`/`free` wrappers for `hyperv-attachment`.
//!
//! Reference sources:
//! - `reference-hyper-reV/hyperv-attachment/src/deps/crt.cpp`
//! - `reference-hyper-reV/vendor/cstd/src/crt.hpp`
//!
//! # Build & Verification Model
//!
//! - **Production (`#[cfg(all(not(test), not(miri)))]`):** emits `memcpy`, `memmove`, `memset`,
//!   and `memcmp` via `core::arch::global_asm!` outside LLVM IR so fat LTO cannot dead-strip them
//!   or turn their bodies into recursive calls to themselves, and without exporting them from the
//!   DLL's PE export table. No dummy `atexit` or entrypoint is emitted, and no `global_asm!` is
//!   emitted under Miri (test or non-test).
//! - **Host tests (`#[cfg(all(test, not(miri)))]`):** invokes the exact same `define_crt_asm!`
//!   macro to emit identical assembly bodies under prefixed symbols (`__hva_crt_*`), avoiding
//!   `LNK2005` collisions with host `vcruntime.lib`, and verifies Win64 non-volatile register
//!   preservation, `RAX` initialization on fast-zero paths, and `RFLAGS.DF == 0` via a test-only
//!   assembly ABI probe with self-control stubs.
//! - **Miri (`#[cfg(all(test, miri))]`):** Miri cannot execute x86-64 `global_asm!`, so every
//!   behavioral test assertion runs against intrinsic-backed Rust implementations
//!   (`core::ptr::copy_nonoverlapping`, `core::ptr::copy`, `core::ptr::write_bytes`, and
//!   unsigned `u8` slice comparison). Miri checks pointer provenance, aliasing, test-harness
//!   soundness, and `malloc`/`free` slab delegation; native machine-instruction, register, `DF`,
//!   and probe self-controls are explicitly unobserved under Miri (they are verified by the host
//!   `not(miri)` test run) while all behavioral assertions remain active.

use core::ptr::NonNull;

#[cfg(all(not(miri), not(all(target_arch = "x86_64", target_os = "windows"))))]
compile_error!("hyperv-attachment CRT assembly requires x86_64 Windows (Win64 ABI).");

/// Allocate `size` bytes from the attachment slab allocator.
///
/// Mirrors `cstd::crt::malloc` in `hyperv-attachment/src/deps/crt.cpp`.
/// Returns `None` if `size == 0`, exceeds the slab raw-page limit, or the heap is exhausted.
/// Not NMI-safe.
#[inline]
pub fn malloc(size: usize) -> Option<NonNull<u8>> {
    crate::mem::alloc::slab::alloc(size)
}

/// Free a buffer previously returned by [`malloc`] or [`crate::mem::alloc::slab::alloc`].
///
/// A null pointer is a no-op, matching `cstd::crt::free` and `slab::free`.
///
/// # Safety
/// `buffer` must be either null or the exact live pointer previously returned by [`malloc`] or
/// [`crate::mem::alloc::slab::alloc`], exclusively owned, freed at most once, and free of any
/// remaining references or hardware accesses. Not NMI-safe.
#[inline]
pub unsafe fn free(buffer: *mut u8) {
    // SAFETY: Caller upholds the slab allocator's free preconditions.
    unsafe {
        crate::mem::alloc::slab::free(buffer);
    }
}

/// Emits the exact x86-64 Win64 assembly bodies for `memcpy`, `memmove`, `memset`, and `memcmp`
/// under the supplied COFF symbol names.
///
/// Win64 ABI invariants upheld by every routine:
/// - Arguments in `rcx`, `rdx`, `r8`; return value in `rax` (`eax` for `memcmp`).
/// - Non-volatile registers (`rbx`, `rbp`, `rdi`, `rsi`, `r12`..`r15`) preserved across all paths.
/// - Direction flag (`DF`) unconditionally cleared (`cld`) before string operations and on exit;
///   `memmove`'s backward loop never sets `DF = 1`.
/// - Zero-length (`r8 == 0`) returns immediately without dereferencing memory.
/// - `memset` truncates `c_int` to its low 8 bits (`movzx eax, dl`), ignoring bits `[63:8]`.
/// - `memcmp` compares bytes as unsigned `u8` (`movzx`), returning `(a[i] as i32) - (b[i] as i32)`.
/// - Pure machine instructions: zero recursion into compiler/libc helpers, zero FP instructions,
///   and stack usage <= 16 bytes (zero `__chkstk`).
#[cfg(not(miri))]
macro_rules! define_crt_asm {
    (
        memcpy = $memcpy:literal,
        memmove = $memmove:literal,
        memset = $memset:literal,
        memcmp = $memcmp:literal $(,)?
    ) => {
        core::arch::global_asm!(concat!(
            ".text\n",
            ".p2align 4\n",
            ".globl ",
            $memcpy,
            "\n",
            $memcpy,
            ":\n",
            "    cld\n",
            "    mov rax, rcx\n",
            "    test r8, r8\n",
            "    jz 10f\n",
            "    push rdi\n",
            "    push rsi\n",
            "    mov rdi, rcx\n",
            "    mov rsi, rdx\n",
            "    mov rcx, r8\n",
            "    rep movsb\n",
            "    pop rsi\n",
            "    pop rdi\n",
            "10:\n",
            "    ret\n",
            "\n",
            ".p2align 4\n",
            ".globl ",
            $memmove,
            "\n",
            $memmove,
            ":\n",
            "    cld\n",
            "    mov rax, rcx\n",
            "    test r8, r8\n",
            "    jz 22f\n",
            "    cmp rcx, rdx\n",
            "    je 22f\n",
            "    jb 20f\n",
            "    mov r9, rcx\n",
            "    sub r9, rdx\n",
            "    cmp r9, r8\n",
            "    jb 21f\n",
            "20:\n",
            "    push rdi\n",
            "    push rsi\n",
            "    mov rdi, rcx\n",
            "    mov rsi, rdx\n",
            "    mov rcx, r8\n",
            "    rep movsb\n",
            "    pop rsi\n",
            "    pop rdi\n",
            "    ret\n",
            "21:\n",
            "    dec r8\n",
            "    mov r10b, byte ptr [rdx + r8]\n",
            "    mov byte ptr [rcx + r8], r10b\n",
            "    test r8, r8\n",
            "    jnz 21b\n",
            "22:\n",
            "    ret\n",
            "\n",
            ".p2align 4\n",
            ".globl ",
            $memset,
            "\n",
            $memset,
            ":\n",
            "    cld\n",
            "    mov r9, rcx\n",
            "    test r8, r8\n",
            "    jz 30f\n",
            "    push rdi\n",
            "    mov rdi, rcx\n",
            "    movzx eax, dl\n",
            "    mov rcx, r8\n",
            "    rep stosb\n",
            "    pop rdi\n",
            "30:\n",
            "    mov rax, r9\n",
            "    ret\n",
            "\n",
            ".p2align 4\n",
            ".globl ",
            $memcmp,
            "\n",
            $memcmp,
            ":\n",
            "    cld\n",
            "    xor eax, eax\n",
            "    test r8, r8\n",
            "    jz 41f\n",
            "    cmp rcx, rdx\n",
            "    je 41f\n",
            "    xor r9d, r9d\n",
            "40:\n",
            "    movzx eax, byte ptr [rcx + r9]\n",
            "    movzx r10d, byte ptr [rdx + r9]\n",
            "    sub eax, r10d\n",
            "    jnz 41f\n",
            "    inc r9\n",
            "    cmp r9, r8\n",
            "    jb 40b\n",
            "41:\n",
            "    ret\n",
        ));
    };
}

#[cfg(all(not(test), not(miri)))]
define_crt_asm!(
    memcpy = "memcpy",
    memmove = "memmove",
    memset = "memset",
    memcmp = "memcmp",
);

#[cfg(test)]
mod tests {
    use super::*;
    use crate::mem::alloc::page;
    use core::{ffi::c_int, ptr};

    #[repr(align(16))]
    struct AlignedBuf<const N: usize>([u8; N]);

    impl<const N: usize> AlignedBuf<N> {
        fn filled(byte: u8) -> Self {
            Self([byte; N])
        }
    }

    #[cfg(not(miri))]
    define_crt_asm!(
        memcpy = "__hva_crt_memcpy",
        memmove = "__hva_crt_memmove",
        memset = "__hva_crt_memset",
        memcmp = "__hva_crt_memcmp",
    );

    #[cfg(not(miri))]
    const DF_BIT: u64 = 1 << 10;

    #[cfg(not(miri))]
    const RAX_POISON: u64 = 0x5A5A_5A5A_A5A5_A5A5;

    #[cfg(not(miri))]
    const CLOBBER_RDI_BIT: u64 = 1 << 2;

    /// Pointer-carrying 8-byte argument slot for `__hva_crt_abi_probe`.
    ///
    /// Preserves live pointer provenance and escape/aliasing semantics across the foreign
    /// assembly boundary instead of laundering pointers through `.addr() as u64`, while
    /// keeping numeric arguments distinct.
    #[cfg(not(miri))]
    #[repr(C)]
    #[derive(Clone, Copy)]
    union AbiArg {
        mut_ptr: *mut u8,
        const_ptr: *const u8,
        val: u64,
    }

    #[cfg(not(miri))]
    impl AbiArg {
        const fn mut_ptr(mut_ptr: *mut u8) -> Self {
            Self { mut_ptr }
        }

        const fn const_ptr(const_ptr: *const u8) -> Self {
            Self { const_ptr }
        }

        const fn num(val: u64) -> Self {
            Self { val }
        }
    }

    #[cfg(not(miri))]
    #[repr(C)]
    #[derive(Clone, Copy, Debug, Default)]
    struct AbiProbeResult {
        ret_val: u64,
        rflags: u64,
        clobber_mask: u64,
    }

    #[cfg(not(miri))]
    const _: () = {
        assert!(core::mem::size_of::<AbiArg>() == 8);
        assert!(core::mem::align_of::<AbiArg>() == 8);
        assert!(core::mem::size_of::<[AbiArg; 3]>() == 24);
        assert!(core::mem::size_of::<AbiProbeResult>() == 24);
        assert!(core::mem::offset_of!(AbiProbeResult, ret_val) == 0);
        assert!(core::mem::offset_of!(AbiProbeResult, rflags) == 8);
        assert!(core::mem::offset_of!(AbiProbeResult, clobber_mask) == 16);
    };

    #[cfg(not(miri))]
    core::arch::global_asm!(
        ".text",
        ".p2align 4",
        ".globl __hva_crt_abi_probe",
        "__hva_crt_abi_probe:",
        "    push rbx",
        "    push rbp",
        "    push rdi",
        "    push rsi",
        "    push r12",
        "    push r13",
        "    push r14",
        "    push r15",
        "    push r9",
        "    sub rsp, 0x20",
        "    mov r11, rcx",
        "    mov r10, r8",
        "    mov rcx, qword ptr [rdx]",
        "    mov r8, qword ptr [rdx + 16]",
        "    mov rdx, qword ptr [rdx + 8]",
        "    mov rbx, 0x1111222233334444",
        "    mov rbp, 0x2222333344445555",
        "    mov rdi, 0x3333444455556666",
        "    mov rsi, 0x4444555566667777",
        "    mov r12, 0x5555666677778888",
        "    mov r13, 0x6666777788889999",
        "    mov r14, 0x777788889999AAAA",
        "    mov r15, 0x08889999AAAABBBB",
        "    mov rax, 0x5A5A5A5AA5A5A5A5",
        "    cld",
        "    test r10, r10",
        "    jz 50f",
        "    std",
        "50:",
        "    call r11",
        "    pushfq",
        "    pop r10",
        "    cld",
        "    add rsp, 0x20",
        "    pop r9",
        "    mov qword ptr [r9], rax",
        "    mov qword ptr [r9 + 8], r10",
        "    xor eax, eax",
        "    mov r11, 0x1111222233334444",
        "    cmp rbx, r11",
        "    je 51f",
        "    or eax, 1",
        "51:",
        "    mov r11, 0x2222333344445555",
        "    cmp rbp, r11",
        "    je 52f",
        "    or eax, 2",
        "52:",
        "    mov r11, 0x3333444455556666",
        "    cmp rdi, r11",
        "    je 53f",
        "    or eax, 4",
        "53:",
        "    mov r11, 0x4444555566667777",
        "    cmp rsi, r11",
        "    je 54f",
        "    or eax, 8",
        "54:",
        "    mov r11, 0x5555666677778888",
        "    cmp r12, r11",
        "    je 55f",
        "    or eax, 16",
        "55:",
        "    mov r11, 0x6666777788889999",
        "    cmp r13, r11",
        "    je 56f",
        "    or eax, 32",
        "56:",
        "    mov r11, 0x777788889999AAAA",
        "    cmp r14, r11",
        "    je 57f",
        "    or eax, 64",
        "57:",
        "    mov r11, 0x08889999AAAABBBB",
        "    cmp r15, r11",
        "    je 58f",
        "    or eax, 128",
        "58:",
        "    mov qword ptr [r9 + 16], rax",
        "    pop r15",
        "    pop r14",
        "    pop r13",
        "    pop r12",
        "    pop rsi",
        "    pop rdi",
        "    pop rbp",
        "    pop rbx",
        "    ret",
        "",
        // Test-only probe self-control stubs (never emitted in production builds).
        ".p2align 4",
        ".globl __hva_crt_test_probe_noop_ret",
        "__hva_crt_test_probe_noop_ret:",
        "    ret",
        "",
        ".p2align 4",
        ".globl __hva_crt_test_probe_clobber_rdi",
        "__hva_crt_test_probe_clobber_rdi:",
        "    xor rdi, 1",
        "    ret",
    );

    #[cfg(not(miri))]
    unsafe extern "C" {
        fn __hva_crt_memcpy(dst: *mut u8, src: *const u8, n: usize) -> *mut u8;
        fn __hva_crt_memmove(dst: *mut u8, src: *const u8, n: usize) -> *mut u8;
        fn __hva_crt_memset(dst: *mut u8, val: c_int, n: usize) -> *mut u8;
        fn __hva_crt_memcmp(a: *const u8, b: *const u8, n: usize) -> c_int;
        fn __hva_crt_abi_probe(
            func: *const (),
            args: *const [AbiArg; 3],
            set_df: u64,
            out: *mut AbiProbeResult,
        );
        fn __hva_crt_test_probe_noop_ret();
        fn __hva_crt_test_probe_clobber_rdi();
    }

    #[cfg(not(miri))]
    unsafe fn crt_memcpy(dst: *mut u8, src: *const u8, n: usize) -> *mut u8 {
        // SAFETY: Caller guarantees valid non-overlapping `n`-byte spans (or `n == 0`).
        unsafe { __hva_crt_memcpy(dst, src, n) }
    }

    #[cfg(not(miri))]
    unsafe fn crt_memmove(dst: *mut u8, src: *const u8, n: usize) -> *mut u8 {
        // SAFETY: Caller guarantees valid `n`-byte spans (overlapping permitted, or `n == 0`).
        unsafe { __hva_crt_memmove(dst, src, n) }
    }

    #[cfg(not(miri))]
    unsafe fn crt_memset(dst: *mut u8, val: c_int, n: usize) -> *mut u8 {
        // SAFETY: Caller guarantees valid writable `n`-byte span (or `n == 0`).
        unsafe { __hva_crt_memset(dst, val, n) }
    }

    #[cfg(not(miri))]
    unsafe fn crt_memcmp(a: *const u8, b: *const u8, n: usize) -> c_int {
        // SAFETY: Caller guarantees valid readable `n`-byte spans (or `n == 0`).
        unsafe { __hva_crt_memcmp(a, b, n) }
    }

    // Miri intrinsic-backed equivalents: exercise the exact same test assertions for pointer
    // provenance, aliasing, and behavioral contracts without executing x86-64 `global_asm!`.
    #[cfg(miri)]
    unsafe fn crt_memcpy(dst: *mut u8, src: *const u8, n: usize) -> *mut u8 {
        if n != 0 {
            // SAFETY: Caller guarantees valid non-overlapping `n`-byte spans.
            unsafe {
                ptr::copy_nonoverlapping(src, dst, n);
            }
        }
        dst
    }

    #[cfg(miri)]
    unsafe fn crt_memmove(dst: *mut u8, src: *const u8, n: usize) -> *mut u8 {
        if n != 0 {
            // SAFETY: Caller guarantees valid `n`-byte spans (may overlap).
            unsafe {
                ptr::copy(src, dst, n);
            }
        }
        dst
    }

    #[cfg(miri)]
    unsafe fn crt_memset(dst: *mut u8, val: c_int, n: usize) -> *mut u8 {
        if n != 0 {
            // SAFETY: Caller guarantees valid writable `n`-byte span.
            unsafe {
                ptr::write_bytes(dst, val as u8, n);
            }
        }
        dst
    }

    #[cfg(miri)]
    unsafe fn crt_memcmp(a: *const u8, b: *const u8, n: usize) -> c_int {
        if n == 0 {
            return 0;
        }
        // SAFETY: Caller guarantees valid readable `n`-byte spans.
        let lhs = unsafe { core::slice::from_raw_parts(a, n) };
        // SAFETY: Caller guarantees valid readable `n`-byte spans.
        let rhs = unsafe { core::slice::from_raw_parts(b, n) };
        for (&x, &y) in lhs.iter().zip(rhs.iter()) {
            if x != y {
                return i32::from(x) - i32::from(y);
            }
        }
        0
    }

    fn pattern_byte(i: usize) -> u8 {
        ((i.wrapping_mul(37).wrapping_add(13)) & 0xFF) as u8
    }

    #[test]
    fn zero_length_operations_preserve_guards_and_return_contract() {
        let mut dst = AlignedBuf::<32>::filled(0xCC);
        let src = AlignedBuf::<32>::filled(0x55);
        let dst_ptr = dst.0.as_mut_ptr();
        let src_ptr = src.0.as_ptr();

        // SAFETY: Zero-length operations do not dereference memory; pointers are valid.
        unsafe {
            assert_eq!(
                crt_memcpy(dst_ptr.add(3), src_ptr.add(5), 0),
                dst_ptr.add(3)
            );
            assert_eq!(
                crt_memcpy(dst_ptr.add(3), dst_ptr.add(3), 0),
                dst_ptr.add(3)
            );
            assert_eq!(
                crt_memmove(dst_ptr.add(3), src_ptr.add(5), 0),
                dst_ptr.add(3)
            );
            assert_eq!(
                crt_memmove(dst_ptr.add(3), dst_ptr.add(3), 0),
                dst_ptr.add(3)
            );
            assert_eq!(crt_memset(dst_ptr.add(3), 0xAB, 0), dst_ptr.add(3));
            assert_eq!(crt_memcmp(dst_ptr, src_ptr, 0), 0);

            let dangling_mut = NonNull::<u8>::dangling().as_ptr();
            let dangling_const = dangling_mut.cast_const();
            assert_eq!(crt_memcpy(dangling_mut, dangling_const, 0), dangling_mut);
            assert_eq!(crt_memmove(dangling_mut, dangling_const, 0), dangling_mut);
            assert_eq!(crt_memset(dangling_mut, 0xFF, 0), dangling_mut);
            assert_eq!(crt_memcmp(dangling_const, dangling_const, 0), 0);

            assert_eq!(crt_memcpy(ptr::null_mut(), ptr::null(), 0), ptr::null_mut());
            assert_eq!(
                crt_memmove(ptr::null_mut(), ptr::null(), 0),
                ptr::null_mut()
            );
            assert_eq!(crt_memset(ptr::null_mut(), -1, 0), ptr::null_mut());
            assert_eq!(crt_memcmp(ptr::null(), ptr::null(), 0), 0);
        }

        assert!(dst.0.iter().all(|&b| b == 0xCC));
        assert!(src.0.iter().all(|&b| b == 0x55));
    }

    #[test]
    fn memcpy_unaligned_and_page_crossing() {
        const GUARD: u8 = 0xDE;
        let mut src = AlignedBuf::<128>::filled(0);
        for (i, byte) in src.0.iter_mut().enumerate() {
            *byte = pattern_byte(i);
        }

        let offsets = [0usize, 1, 2, 3, 4, 5, 6, 7, 9, 13, 15];
        let lengths = [1usize, 2, 3, 4, 7, 8, 9, 15, 16, 17, 31, 32, 33, 65];

        for &dst_off in &offsets {
            for &src_off in &offsets {
                for &len in &lengths {
                    let mut dst = AlignedBuf::<128>::filled(GUARD);
                    let dst_base = dst.0.as_mut_ptr();
                    let src_base = src.0.as_ptr();
                    assert_eq!(dst_base.addr() % 16, 0);
                    assert_eq!(src_base.addr() % 16, 0);

                    // SAFETY: Distinct stack buffers; offsets + len <= 15 + 65 = 80 < 128.
                    let ret = unsafe {
                        let d = dst_base.add(dst_off);
                        let s = src_base.add(src_off);
                        assert_eq!(d.addr() % 16, dst_off);
                        assert_eq!(s.addr() % 16, src_off);
                        crt_memcpy(d, s, len)
                    };
                    assert_eq!(ret, dst_base.wrapping_add(dst_off));
                    assert!(dst.0[..dst_off].iter().all(|&b| b == GUARD));
                    assert_eq!(
                        &dst.0[dst_off..dst_off + len],
                        &src.0[src_off..src_off + len]
                    );
                    assert!(dst.0[dst_off + len..].iter().all(|&b| b == GUARD));
                }
            }
        }

        // Large unaligned copy crossing a 4 KiB boundary.
        let mut large_src = AlignedBuf::<4128>::filled(0);
        for (i, byte) in large_src.0.iter_mut().enumerate() {
            *byte = pattern_byte(i);
        }
        let mut large_dst = AlignedBuf::<4128>::filled(GUARD);
        let len = 4097;
        let dst_off = 3;
        let src_off = 7;
        let dst_ptr = large_dst.0.as_mut_ptr();
        let src_ptr = large_src.0.as_ptr();
        // SAFETY: Distinct buffers with 3 + 4097 = 4100 <= 4128 and 7 + 4097 = 4104 <= 4128.
        let ret = unsafe { crt_memcpy(dst_ptr.add(dst_off), src_ptr.add(src_off), len) };
        assert_eq!(ret, dst_ptr.wrapping_add(dst_off));
        assert!(large_dst.0[..dst_off].iter().all(|&b| b == GUARD));
        assert_eq!(
            &large_dst.0[dst_off..dst_off + len],
            &large_src.0[src_off..src_off + len]
        );
        assert!(large_dst.0[dst_off + len..].iter().all(|&b| b == GUARD));
    }

    #[test]
    fn memmove_exact_overlap_self_forward_backward_and_adjacent() {
        const CAP: usize = 320;
        let mut init = [0u8; CAP];
        for (i, byte) in init.iter_mut().enumerate() {
            *byte = pattern_byte(i);
        }

        let check_case = |dst_off: usize, src_off: usize, len: usize| {
            let mut buf = AlignedBuf::<CAP>(init);
            let mut expected = init;
            expected.copy_within(src_off..src_off + len, dst_off);

            // Derive both raw pointers from one mutable base to preserve Miri provenance.
            let base = buf.0.as_mut_ptr();
            // SAFETY: Both `[src_off..src_off+len]` and `[dst_off..dst_off+len]` lie in `buf`.
            let ret = unsafe {
                let d = base.add(dst_off);
                let s = base.add(src_off).cast_const();
                crt_memmove(d, s, len)
            };
            assert_eq!(ret, base.wrapping_add(dst_off));
            assert_eq!(
                buf.0, expected,
                "memmove mismatch for dst_off={dst_off}, src_off={src_off}, len={len}"
            );
        };

        // Exact self-overlap (`dst == src`).
        for len in [0usize, 1, 2, 7, 8, 15, 16, 17, 64, 129] {
            check_case(17, 17, len);
        }

        // Backward overlap (`src < dst < src + len`), exact adjacency (`dst == src + len`),
        // and disjoint (`dst > src + len`), plus forward overlap (`dst < src < dst + len`),
        // exact adjacency (`src == dst + len`), and disjoint (`src > dst + len`).
        let lengths = [1usize, 2, 3, 7, 8, 9, 15, 16, 17, 31, 32, 33, 64, 129];
        for &len in &lengths {
            let deltas = [
                1usize,
                2,
                3,
                5,
                7,
                8,
                15,
                16,
                len.saturating_sub(1),
                len,
                len + 1,
            ];
            for delta in deltas {
                if delta == 0 {
                    continue;
                }
                // Backward overlap / right shift (`dst > src`), with 16-byte guard margins.
                let src_off = 19;
                let dst_off = src_off + delta;
                if dst_off + len + 16 <= CAP {
                    check_case(dst_off, src_off, len);
                }
                // Forward overlap / left shift (`dst < src`), with 16-byte guard margins.
                let dst_off_l = 19;
                let src_off_l = dst_off_l + delta;
                if src_off_l + len + 16 <= CAP {
                    check_case(dst_off_l, src_off_l, len);
                }
            }
        }

        // Base offsets 1..=8 (covering all mod-8 alignments while keeping byte 0 as a guard)
        // for 1-byte right shift and 1-byte left shift.
        for base_off in 1..=8usize {
            check_case(base_off + 1, base_off, 65);
            check_case(base_off, base_off + 1, 65);
        }

        // Large 4 KiB+ overlapping moves (both backward +1 and forward -1).
        const LARGE: usize = 4128;
        let mut large_init = [0u8; LARGE];
        for (i, byte) in large_init.iter_mut().enumerate() {
            *byte = pattern_byte(i);
        }
        for (dst_off, src_off) in [(8usize, 7usize), (7usize, 8usize)] {
            let len = 4097;
            let mut buf = AlignedBuf::<LARGE>(large_init);
            let mut expected = large_init;
            expected.copy_within(src_off..src_off + len, dst_off);
            let base = buf.0.as_mut_ptr();
            // SAFETY: Both ranges fit inside `buf` (`8 + 4097 = 4105 <= 4128`).
            let ret =
                unsafe { crt_memmove(base.add(dst_off), base.add(src_off).cast_const(), len) };
            assert_eq!(ret, base.wrapping_add(dst_off));
            assert_eq!(buf.0, expected);
        }
    }

    #[test]
    fn memset_truncation_and_unaligned() {
        const GUARD: u8 = 0xEE;
        let cases: &[(c_int, u8)] = &[
            (0x00, 0x00),
            (0x5A, 0x5A),
            (0xFF, 0xFF),
            (0x0000_0100, 0x00),
            (-1, 0xFF),
            (-2, 0xFE),
            (-128, 0x80),
            (0x1234_56AB, 0xAB),
            (0x7FFF_FF00, 0x00),
            (i32::MIN, 0x00),
            (i32::MAX, 0xFF),
            (0x00FF_FF42, 0x42),
        ];

        for &(raw_val, expected_byte) in cases {
            let mut buf = AlignedBuf::<96>::filled(GUARD);
            let base = buf.0.as_mut_ptr();
            let off = 5;
            let len = 37;
            // SAFETY: `[5..42]` lies strictly within `buf`.
            let ret = unsafe { crt_memset(base.add(off), raw_val, len) };
            assert_eq!(ret, base.wrapping_add(off));
            assert!(buf.0[..off].iter().all(|&b| b == GUARD));
            assert!(buf.0[off..off + len].iter().all(|&b| b == expected_byte));
            assert!(buf.0[off + len..].iter().all(|&b| b == GUARD));
        }

        for off in 0..=15usize {
            for len in [1usize, 2, 3, 7, 8, 9, 15, 16, 17, 33, 65] {
                let mut buf = AlignedBuf::<96>::filled(GUARD);
                let base = buf.0.as_mut_ptr();
                assert_eq!(base.addr() % 16, 0);
                // SAFETY: `off + len <= 15 + 65 = 80 < 96`.
                let ret = unsafe {
                    let d = base.add(off);
                    assert_eq!(d.addr() % 16, off);
                    crt_memset(d, 0x0102_03A5, len)
                };
                assert_eq!(ret, base.wrapping_add(off));
                assert!(buf.0[..off].iter().all(|&b| b == GUARD));
                assert!(buf.0[off..off + len].iter().all(|&b| b == 0xA5));
                assert!(buf.0[off + len..].iter().all(|&b| b == GUARD));
            }
        }

        // Large unaligned page-crossing fill.
        let mut large = AlignedBuf::<4128>::filled(GUARD);
        let base = large.0.as_mut_ptr();
        // SAFETY: `[1..4098]` lies strictly within `large`.
        let ret = unsafe { crt_memset(base.add(1), 0x7654_323C, 4097) };
        assert_eq!(ret, base.wrapping_add(1));
        assert_eq!(large.0[0], GUARD);
        assert!(large.0[1..4098].iter().all(|&b| b == 0x3C));
        assert!(large.0[4098..].iter().all(|&b| b == GUARD));
    }

    #[test]
    fn memcmp_unsigned_byte_ordering_and_unaligned() {
        // Explicit unsigned byte comparisons that fail if sign-extended.
        let pairs: &[(u8, u8, c_int)] = &[
            (0x80, 0x7F, 1),
            (0x7F, 0x80, -1),
            (0xFF, 0x00, 255),
            (0x00, 0xFF, -255),
            (0xFF, 0x01, 254),
            (0x01, 0xFF, -254),
            (0xFE, 0xFF, -1),
            (0xFF, 0xFE, 1),
            (0x80, 0x80, 0),
        ];
        for &(lhs_byte, rhs_byte, expected) in pairs {
            let a = [lhs_byte];
            let b = [rhs_byte];
            // SAFETY: Both 1-byte arrays are valid.
            let got = unsafe { crt_memcmp(a.as_ptr(), b.as_ptr(), 1) };
            assert_eq!(got, expected, "memcmp({lhs_byte:#x}, {rhs_byte:#x})");
            assert_eq!(got.signum(), expected.signum());
        }

        // All 256 byte values equal, including identical pointer.
        let mut full = AlignedBuf::<256>::filled(0);
        for (i, byte) in full.0.iter_mut().enumerate() {
            *byte = i as u8;
        }
        let full_copy = AlignedBuf::<256>(full.0);
        // SAFETY: Both 256-byte buffers are valid.
        unsafe {
            assert_eq!(crt_memcmp(full.0.as_ptr(), full_copy.0.as_ptr(), 256), 0);
            assert_eq!(crt_memcmp(full.0.as_ptr(), full.0.as_ptr(), 256), 0);
        }

        // First differing byte wins even when subsequent bytes differ in the opposite direction,
        // and bytes at index `len` (past the end) are never compared.
        let a = [0x10, 0x20, 0x7F, 0xFF, 0x00];
        let b = [0x10, 0x20, 0x80, 0x00, 0xFF];
        // SAFETY: Slices are 5 bytes long; all lengths `0..=5` are in bounds.
        unsafe {
            assert_eq!(crt_memcmp(a.as_ptr(), b.as_ptr(), 2), 0);
            assert_eq!(crt_memcmp(a.as_ptr(), b.as_ptr(), 3), -1);
            assert_eq!(crt_memcmp(a.as_ptr(), b.as_ptr(), 5), -1);
            assert_eq!(crt_memcmp(b.as_ptr(), a.as_ptr(), 5), 1);
        }

        // Unaligned offsets 0..=15 with trailing differing guard byte at `off + len`.
        for off_a in 0..=15usize {
            for off_b in [0usize, 1, 3, 7, 15] {
                let len = 33;
                let mut buf_a = AlignedBuf::<64>::filled(0x11);
                let mut buf_b = AlignedBuf::<64>::filled(0xEE);
                for i in 0..len {
                    let v = pattern_byte(i);
                    buf_a.0[off_a + i] = v;
                    buf_b.0[off_b + i] = v;
                }
                // Trailing byte at index `len` differs (`0x11` vs `0xEE`), must not affect `len`.
                // SAFETY: `off + len <= 15 + 33 = 48 < 64`.
                unsafe {
                    let pa = buf_a.0.as_ptr().add(off_a);
                    let pb = buf_b.0.as_ptr().add(off_b);
                    assert_eq!(pa.addr() % 16, off_a);
                    assert_eq!(pb.addr() % 16, off_b);
                    assert_eq!(crt_memcmp(pa, pb, len), 0);
                }

                // Flip final compared byte to `0x80` vs `0x7F`.
                buf_a.0[off_a + len - 1] = 0x80;
                buf_b.0[off_b + len - 1] = 0x7F;
                // SAFETY: Same in-bounds unaligned spans.
                unsafe {
                    assert_eq!(
                        crt_memcmp(
                            buf_a.0.as_ptr().add(off_a),
                            buf_b.0.as_ptr().add(off_b),
                            len
                        ),
                        1
                    );
                    assert_eq!(
                        crt_memcmp(
                            buf_b.0.as_ptr().add(off_b),
                            buf_a.0.as_ptr().add(off_a),
                            len
                        ),
                        -1
                    );
                }
            }
        }

        // Large 4 KiB+ unaligned compare differing only on final byte 4096.
        let mut large_a = AlignedBuf::<4128>::filled(0xAA);
        let mut large_b = AlignedBuf::<4128>::filled(0xAA);
        large_a.0[1 + 4096] = 0x00;
        large_b.0[3 + 4096] = 0xFF;
        // SAFETY: `1 + 4097 <= 4128` and `3 + 4097 <= 4128`.
        unsafe {
            assert_eq!(
                crt_memcmp(large_a.0.as_ptr().add(1), large_b.0.as_ptr().add(3), 4096),
                0
            );
            assert_eq!(
                crt_memcmp(large_a.0.as_ptr().add(1), large_b.0.as_ptr().add(3), 4097),
                -255
            );
        }
    }

    /// Host (`not(miri)`): first validates the ABI probe itself with test-only self-control stubs
    /// (bare `ret` proving entry `DF == 0`/`DF == 1` and nonzero `RAX` poison, and a single-known
    /// `rdi` clobber stub proving non-volatile clobber detection), then probes the `global_asm!`
    /// `__hva_crt_*` symbols across all control-flow paths with both `DF == 0` and `DF == 1` on
    /// entry, asserting all 8 Win64 non-volatile GP registers (`rbx, rbp, rdi, rsi, r12..r15`)
    /// are preserved, `DF == 0` on exit, `RAX` is set even on fast-zero paths, and dirty upper
    /// 32 bits of `rdx` in `memset` are ignored.
    ///
    /// Miri (`miri`): native instruction, register, `DF`, `RAX`-poison, and probe self-controls
    /// are explicitly unobserved because Miri cannot execute `global_asm!`; all behavioral CRT
    /// scenarios and assertions are retained and executed via the intrinsic-backed helpers.
    #[test]
    fn abi_nonvolatile_registers_and_direction_flag_cleared() {
        #[cfg(not(miri))]
        let raw_probe = |func: *const (), args: [AbiArg; 3], set_df: bool| -> AbiProbeResult {
            let mut res = AbiProbeResult::default();
            // SAFETY: `func` is a valid Win64 test probe target (`__hva_crt_*` or test-only
            // self-control stub) and `args` carries valid pointer provenance / numeric values
            // matching `func`'s contract.
            unsafe {
                __hva_crt_abi_probe(func, &args, u64::from(set_df), &mut res);
            }
            res
        };

        #[cfg(not(miri))]
        {
            // Probe self-controls (test-only stubs, never emitted in production):
            // 1. Bare `ret` proves entry `DF == 0` vs `DF == 1`, `RAX` nonzero poisoning, and
            //    zero false-positive clobber bits.
            let noop = (__hva_crt_test_probe_noop_ret as unsafe extern "C" fn()) as *const ();
            let zero_args = [AbiArg::num(0), AbiArg::num(0), AbiArg::num(0)];

            let noop_df0 = raw_probe(noop, zero_args, false);
            assert_eq!(noop_df0.clobber_mask, 0);
            assert_eq!(noop_df0.rflags & DF_BIT, 0);
            assert_eq!(noop_df0.ret_val, RAX_POISON);

            let noop_df1 = raw_probe(noop, zero_args, true);
            assert_eq!(noop_df1.clobber_mask, 0);
            assert_eq!(noop_df1.rflags & DF_BIT, DF_BIT);
            assert_eq!(noop_df1.ret_val, RAX_POISON);

            // 2. Single-known non-volatile clobber (`rdi`, bit 2) proves clobber detection.
            let clobber_rdi =
                (__hva_crt_test_probe_clobber_rdi as unsafe extern "C" fn()) as *const ();
            for set_df in [false, true] {
                let res = raw_probe(clobber_rdi, zero_args, set_df);
                assert_eq!(res.clobber_mask, CLOBBER_RDI_BIT);
                assert_eq!(res.rflags & DF_BIT, if set_df { DF_BIT } else { 0 });
                assert_eq!(res.ret_val, RAX_POISON);
            }
        }

        #[cfg(miri)]
        {
            // Under Miri, native machine-instruction/register/DF/RAX-poison self-controls are
            // unobserved; all behavioral assertions below still execute against the
            // intrinsic-backed helpers.
        }

        #[cfg(not(miri))]
        let run_probe = |func: *const (), args: [AbiArg; 3], set_df: bool| -> u64 {
            let res = raw_probe(func, args, set_df);
            assert_eq!(
                res.clobber_mask, 0,
                "Win64 non-volatile register clobbered (mask={:#x}, set_df={set_df})",
                res.clobber_mask
            );
            assert_eq!(
                res.rflags & DF_BIT,
                0,
                "Direction flag DF was not cleared on return (rflags={:#x}, set_df={set_df})",
                res.rflags
            );
            res.ret_val
        };

        for set_df in [false, true] {
            // 1. memcpy (zero-length and non-zero)
            let src = AlignedBuf::<64>::filled(0x5B);
            let mut dst = AlignedBuf::<64>::filled(0x11);
            #[cfg(not(miri))]
            {
                let f = (__hva_crt_memcpy
                    as unsafe extern "C" fn(*mut u8, *const u8, usize) -> *mut u8)
                    as *const ();
                let d0 = dst.0.as_mut_ptr();
                let s0 = src.0.as_ptr();
                let r0 = run_probe(
                    f,
                    [AbiArg::mut_ptr(d0), AbiArg::const_ptr(s0), AbiArg::num(0)],
                    set_df,
                );
                assert_eq!(r0, d0.addr() as u64);
                assert!(dst.0.iter().all(|&b| b == 0x11));

                // SAFETY: Distinct buffers with `1 + 31 <= 64` and `3 + 31 <= 64`.
                let (d1, s1) = unsafe { (dst.0.as_mut_ptr().add(1), src.0.as_ptr().add(3)) };
                let r1 = run_probe(
                    f,
                    [AbiArg::mut_ptr(d1), AbiArg::const_ptr(s1), AbiArg::num(31)],
                    set_df,
                );
                assert_eq!(r1, d1.addr() as u64);
            }
            #[cfg(miri)]
            {
                let _ = set_df;
                let d0 = dst.0.as_mut_ptr();
                let s0 = src.0.as_ptr();
                // SAFETY: Valid distinct buffers; zero-length does not touch memory.
                unsafe {
                    assert_eq!(crt_memcpy(d0, s0, 0), d0);
                }
                assert!(dst.0.iter().all(|&b| b == 0x11));
                let d1 = dst.0.as_mut_ptr();
                let s1 = src.0.as_ptr();
                // SAFETY: Distinct buffers with `1 + 31 <= 64` and `3 + 31 <= 64`.
                unsafe {
                    assert_eq!(crt_memcpy(d1.add(1), s1.add(3), 31), d1.add(1));
                }
            }
            assert_eq!(dst.0[0], 0x11);
            assert!(dst.0[1..32].iter().all(|&b| b == 0x5B));
            assert!(dst.0[32..].iter().all(|&b| b == 0x11));

            // 2. memmove (zero-length, self-overlap, backward overlap, forward overlap,
            //    right-adjacent `dst == src + len`, and right-disjoint `dst > src + len`)
            let mut mv_init = [0u8; 64];
            for (i, byte) in mv_init.iter_mut().enumerate() {
                *byte = i as u8;
            }
            for &(dst_off, src_off, len) in &[
                (4usize, 4usize, 0usize),
                (4, 4, 25),
                (5, 4, 25),  // backward overlap (+1)
                (4, 5, 25),  // forward overlap (-1)
                (29, 4, 25), // right-adjacent (`dst == src + len`)
                (33, 4, 25), // right-disjoint (`dst > src + len`)
            ] {
                let mut buf = AlignedBuf::<64>(mv_init);
                let mut expected = mv_init;
                expected.copy_within(src_off..src_off + len, dst_off);
                let base = buf.0.as_mut_ptr();
                #[cfg(not(miri))]
                {
                    let f = (__hva_crt_memmove
                        as unsafe extern "C" fn(*mut u8, *const u8, usize) -> *mut u8)
                        as *const ();
                    // SAFETY: Both ranges are within `buf` and derived from one mutable `base`.
                    let (d, s) = unsafe { (base.add(dst_off), base.add(src_off).cast_const()) };
                    let r = run_probe(
                        f,
                        [
                            AbiArg::mut_ptr(d),
                            AbiArg::const_ptr(s),
                            AbiArg::num(len as u64),
                        ],
                        set_df,
                    );
                    assert_eq!(r, d.addr() as u64);
                }
                #[cfg(miri)]
                {
                    // SAFETY: Both ranges are within `buf` and derived from `base`.
                    unsafe {
                        assert_eq!(
                            crt_memmove(base.add(dst_off), base.add(src_off).cast_const(), len),
                            base.add(dst_off)
                        );
                    }
                }
                assert_eq!(buf.0, expected);
            }

            // 3. memset (zero-length and non-zero with dirty upper bits)
            let mut ms = AlignedBuf::<64>::filled(0x22);
            #[cfg(not(miri))]
            {
                let f = (__hva_crt_memset as unsafe extern "C" fn(*mut u8, c_int, usize) -> *mut u8)
                    as *const ();
                let p0 = ms.0.as_mut_ptr();
                let r0 = run_probe(
                    f,
                    [
                        AbiArg::mut_ptr(p0),
                        AbiArg::num(0xDEAD_BEEF_0000_0100),
                        AbiArg::num(0),
                    ],
                    set_df,
                );
                assert_eq!(r0, p0.addr() as u64);
                assert!(ms.0.iter().all(|&b| b == 0x22));

                // SAFETY: Valid buffer with `2 + 29 <= 64`.
                let p1 = unsafe { ms.0.as_mut_ptr().add(2) };
                let r1 = run_probe(
                    f,
                    [
                        AbiArg::mut_ptr(p1),
                        AbiArg::num(0xDEAD_BEEF_1234_56AB),
                        AbiArg::num(29),
                    ],
                    set_df,
                );
                assert_eq!(r1, p1.addr() as u64);
            }
            #[cfg(miri)]
            {
                let p0 = ms.0.as_mut_ptr();
                // SAFETY: Valid buffer; zero-length does not touch memory.
                unsafe {
                    assert_eq!(crt_memset(p0, 0x0000_0100, 0), p0);
                }
                assert!(ms.0.iter().all(|&b| b == 0x22));
                let p1 = ms.0.as_mut_ptr();
                // SAFETY: Valid buffer with `2 + 29 <= 64`.
                unsafe {
                    assert_eq!(crt_memset(p1.add(2), 0x1234_56AB, 29), p1.add(2));
                }
            }
            assert!(ms.0[..2].iter().all(|&b| b == 0x22));
            assert!(ms.0[2..31].iter().all(|&b| b == 0xAB));
            assert!(ms.0[31..].iter().all(|&b| b == 0x22));

            // 4. memcmp (zero-length, same-pointer, equal, unsigned unequal)
            let a = AlignedBuf::<16>([0x10, 0x20, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
            let b = AlignedBuf::<16>([0x10, 0x20, 0x7F, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
            #[cfg(not(miri))]
            {
                let f = (__hva_crt_memcmp
                    as unsafe extern "C" fn(*const u8, *const u8, usize) -> c_int)
                    as *const ();
                let pa = a.0.as_ptr();
                let pb = b.0.as_ptr();
                let r0 = run_probe(
                    f,
                    [AbiArg::const_ptr(pa), AbiArg::const_ptr(pb), AbiArg::num(0)],
                    set_df,
                );
                assert_eq!(r0 as u32 as c_int, 0);
                let rs = run_probe(
                    f,
                    [
                        AbiArg::const_ptr(pa),
                        AbiArg::const_ptr(pa),
                        AbiArg::num(16),
                    ],
                    set_df,
                );
                assert_eq!(rs as u32 as c_int, 0);
                let re = run_probe(
                    f,
                    [AbiArg::const_ptr(pa), AbiArg::const_ptr(pb), AbiArg::num(2)],
                    set_df,
                );
                assert_eq!(re as u32 as c_int, 0);
                let rg = run_probe(
                    f,
                    [AbiArg::const_ptr(pa), AbiArg::const_ptr(pb), AbiArg::num(3)],
                    set_df,
                );
                assert_eq!(rg as u32 as c_int, 1);
                let rl = run_probe(
                    f,
                    [AbiArg::const_ptr(pb), AbiArg::const_ptr(pa), AbiArg::num(3)],
                    set_df,
                );
                assert_eq!(rl as u32 as c_int, -1);
            }
            #[cfg(miri)]
            {
                // SAFETY: Valid 16-byte arrays.
                unsafe {
                    assert_eq!(crt_memcmp(a.0.as_ptr(), b.0.as_ptr(), 0), 0);
                    assert_eq!(crt_memcmp(a.0.as_ptr(), a.0.as_ptr(), 16), 0);
                    assert_eq!(crt_memcmp(a.0.as_ptr(), b.0.as_ptr(), 2), 0);
                    assert_eq!(crt_memcmp(a.0.as_ptr(), b.0.as_ptr(), 3), 1);
                    assert_eq!(crt_memcmp(b.0.as_ptr(), a.0.as_ptr(), 3), -1);
                }
            }
        }
    }

    #[test]
    fn malloc_and_free_delegate_to_slab() {
        struct OwnedAlloc(NonNull<u8>);

        impl OwnedAlloc {
            fn alloc(size: usize) -> Option<Self> {
                malloc(size).map(Self)
            }

            fn as_ptr(&self) -> *mut u8 {
                self.0.as_ptr()
            }

            fn raw(&self) -> NonNull<u8> {
                self.0
            }
        }

        impl Drop for OwnedAlloc {
            fn drop(&mut self) {
                // SAFETY: `self.0` is an exclusively owned live allocation returned by `malloc`,
                // freed once with no remaining references or concurrent accesses.
                unsafe {
                    free(self.0.as_ptr());
                }
            }
        }

        let run = || {
            assert!(malloc(0).is_none());
            // SAFETY: Null pointer is a guaranteed no-op.
            unsafe {
                free(ptr::null_mut());
            }

            let initial_free = page::free_count();

            // 64-byte slab class: explicit 0x7A verification on both spans + LIFO reuse.
            let a = OwnedAlloc::alloc(64).expect("64-byte slab alloc");
            let b = OwnedAlloc::alloc(64).expect("second 64-byte slab alloc");
            let a_raw = a.raw();
            let b_raw = b.raw();
            assert_ne!(a_raw, b_raw);
            assert_eq!(a_raw.as_ptr().addr() % 64, 0);
            assert_eq!(b_raw.as_ptr().addr() % 64, 0);
            // SAFETY: Exclusively owned 64-byte slab allocations.
            unsafe {
                crt_memset(a.as_ptr(), 0x1234_567A, 64);
                crt_memcpy(b.as_ptr(), a.as_ptr().cast_const(), 64);
                assert_eq!(
                    core::slice::from_raw_parts(a.as_ptr().cast_const(), 64),
                    &[0x7Au8; 64]
                );
                assert_eq!(
                    core::slice::from_raw_parts(b.as_ptr().cast_const(), 64),
                    &[0x7Au8; 64]
                );
                assert_eq!(
                    crt_memcmp(a.as_ptr().cast_const(), b.as_ptr().cast_const(), 64),
                    0
                );
            }
            drop(a);
            drop(b);

            let b_reused = OwnedAlloc::alloc(64).expect("LIFO reuse of second 64-byte slot");
            let a_reused = OwnedAlloc::alloc(64).expect("LIFO reuse of first 64-byte slot");
            assert_eq!(b_reused.raw(), b_raw);
            assert_eq!(a_reused.raw(), a_raw);
            drop(a_reused);
            drop(b_reused);

            // Additional slab size classes (16-byte min and 2048-byte max) + LIFO reuse.
            for (class_size, fill_word, fill_byte) in [
                (16usize, 0x0102_033C as c_int, 0x3Cu8),
                (2048usize, 0x7654_32C3 as c_int, 0xC3u8),
            ] {
                let p1 = OwnedAlloc::alloc(class_size).expect("first slab class alloc");
                let p2 = OwnedAlloc::alloc(class_size).expect("second slab class alloc");
                let p1_raw = p1.raw();
                let p2_raw = p2.raw();
                assert_ne!(p1_raw, p2_raw);
                assert_eq!(p1_raw.as_ptr().addr() % class_size, 0);
                assert_eq!(p2_raw.as_ptr().addr() % class_size, 0);
                // SAFETY: Exclusively owned `class_size`-byte slab allocations.
                unsafe {
                    crt_memset(p1.as_ptr(), fill_word, class_size);
                    crt_memcpy(p2.as_ptr(), p1.as_ptr().cast_const(), class_size);
                    assert!(
                        core::slice::from_raw_parts(p1.as_ptr().cast_const(), class_size)
                            .iter()
                            .all(|&byte| byte == fill_byte)
                    );
                    assert!(
                        core::slice::from_raw_parts(p2.as_ptr().cast_const(), class_size)
                            .iter()
                            .all(|&byte| byte == fill_byte)
                    );
                    assert_eq!(
                        crt_memcmp(
                            p1.as_ptr().cast_const(),
                            p2.as_ptr().cast_const(),
                            class_size,
                        ),
                        0
                    );
                }
                drop(p1);
                drop(p2);

                let r1 = OwnedAlloc::alloc(class_size).expect("LIFO reuse of second slot");
                let r2 = OwnedAlloc::alloc(class_size).expect("LIFO reuse of first slot");
                assert_eq!(r1.raw(), p2_raw);
                assert_eq!(r2.raw(), p1_raw);
                drop(r2);
                drop(r1);
            }

            // Raw-page allocation (36 pages for 800 * 184 log ring).
            let raw_size = 800 * 184;
            let raw = OwnedAlloc::alloc(raw_size).expect("36-page raw slab alloc");
            let before_raw_free = page::free_count();
            assert!(before_raw_free <= initial_free - 36);
            // SAFETY: Exclusively owned raw-page allocation; page allocator zeros raw runs.
            unsafe {
                let probe = [0u8; 64];
                assert_eq!(crt_memcmp(raw.as_ptr().cast_const(), probe.as_ptr(), 64), 0);
                crt_memset(raw.as_ptr(), 0x5E, raw_size);
                assert_eq!(*raw.as_ptr(), 0x5E);
                assert_eq!(*raw.as_ptr().add(raw_size - 1), 0x5E);
            }
            drop(raw);
            assert_eq!(page::free_count(), before_raw_free + 36);

            // Oversized requests fail cleanly.
            assert!(malloc(64 * 4096).is_none());
            assert!(malloc(usize::MAX).is_none());
        };

        // SAFETY: `run` executes synchronously on the current thread with no global allocator
        // users outside the fixture; every allocation owner stays local in `OwnedAlloc` without
        // escaping the callback and is freed and dropped before `run` exits or unwinds.
        unsafe {
            page::test_support::with_heap(run);
        }
    }
}
