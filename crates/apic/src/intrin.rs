//! Low-level x86-64 MSR and CPUID intrinsics for the APIC controller.
//!
//! Reference source: `reference-hyper-reV/vendor/apic/src/apic_intrin.h`.

use crate::regs::Cpuid01;

/// Reads a 64-bit Model-Specific Register (`rdmsr`).
///
/// # Safety
/// Caller must execute at Ring 0 / VMX root where `msr` is a valid, readable
/// architectural MSR for the current CPU and APIC operating mode (avoiding `#GP`).
///
/// ```compile_fail,E0133
/// let _ = apic::intrin::rdmsr(apic::BASE_MSR);
/// ```
#[inline]
pub unsafe fn rdmsr(msr: u32) -> u64 {
    #[cfg(all(target_arch = "x86_64", not(miri)))]
    {
        let low: u32;
        let high: u32;
        // SAFETY: Caller guarantees Ring 0 / VMX-root privilege and a valid readable MSR index.
        unsafe {
            core::arch::asm!(
                "rdmsr",
                in("ecx") msr,
                out("eax") low,
                out("edx") high,
                options(nostack, preserves_flags),
            );
        }
        ((high as u64) << 32) | (low as u64)
    }
    #[cfg(not(all(target_arch = "x86_64", not(miri))))]
    {
        let _ = msr;
        unreachable!("rdmsr requires x86_64 hardware and is unavailable under Miri")
    }
}

/// Writes a 64-bit Model-Specific Register (`wrmsr`).
///
/// # Safety
/// Caller must execute at Ring 0 / VMX root where `msr` is a valid, writable
/// architectural MSR for the current CPU and APIC operating mode, `value` is
/// architecturally legal (no reserved-bit or illegal mode-transition `#GP`), and
/// any hardware side effect is sound in the caller's execution context.
///
/// ```compile_fail,E0133
/// apic::intrin::wrmsr(apic::BASE_MSR, 0);
/// ```
#[inline]
pub unsafe fn wrmsr(msr: u32, value: u64) {
    #[cfg(all(target_arch = "x86_64", not(miri)))]
    {
        let low = value as u32;
        let high = (value >> 32) as u32;
        // SAFETY: Caller guarantees Ring 0 / VMX-root privilege and a valid MSR index/value.
        unsafe {
            core::arch::asm!(
                "wrmsr",
                in("ecx") msr,
                in("eax") low,
                in("edx") high,
                options(nostack, preserves_flags),
            );
        }
    }
    #[cfg(not(all(target_arch = "x86_64", not(miri))))]
    {
        let _ = (msr, value);
        unreachable!("wrmsr requires x86_64 hardware and is unavailable under Miri")
    }
}

/// Executes `CPUID` leaf `0x01` and returns the four 32-bit register results.
#[inline]
pub fn cpuid_01() -> Cpuid01 {
    #[cfg(all(target_arch = "x86_64", not(miri)))]
    {
        let res = core::arch::x86_64::__cpuid(1);
        Cpuid01 {
            eax: res.eax,
            ebx: res.ebx,
            ecx: res.ecx,
            edx: res.edx,
        }
    }
    #[cfg(not(all(target_arch = "x86_64", not(miri))))]
    {
        unreachable!("cpuid_01 requires x86_64 hardware and is unavailable under Miri")
    }
}
