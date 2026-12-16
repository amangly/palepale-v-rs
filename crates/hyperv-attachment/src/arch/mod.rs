//! Architecture backend contract (`arch.hpp`), active target selection (`current.hpp`),
//! architecture-independent bit layouts, and Intel VT-x / AMD-V implementations.
//!
//! Reference sources:
//! - `reference-hyper-reV/hyperv-attachment/src/arch/arch.hpp`
//! - `reference-hyper-reV/hyperv-attachment/src/arch/current.hpp`
//! - `reference-hyper-reV/hyperv-attachment/src/arch/intel.hpp`
//! - `reference-hyper-reV/hyperv-attachment/src/arch/intel_invept.asm`
//! - `reference-hyper-reV/hyperv-attachment/src/arch/amd.hpp`
//! - `reference-hyper-reV/hyperv-attachment/src/arch/amd.cpp`

pub mod amd;
pub mod amd_def;
pub mod defs;
pub mod exit_reason;
pub mod intel;

#[cfg(test)]
mod backend_tests;

use crate::arch::defs::{PagePerm, SlatViolation};
use crate::arch::exit_reason::ExitReason;
use core::fmt::Debug;
use ia32::cr::Cr3;
use shared::boot_info::BootInfo;
use shared::guest_regs::GuestRegs;

/// Per-backend presence and permission operations over SLAT paging entries
/// (`slat_is_present`, `slat_perm`, `slat_set_perm` in `arch.hpp`).
pub trait SlatEntry<B: ArchBackend>: Copy {
    fn is_present(self) -> bool;
    fn perm(self) -> PagePerm;
    fn set_perm(&mut self, perm: PagePerm);
}

/// Per-backend large-page predicate over SLAT PDE/PDPTE entries
/// (`slat_is_large` in `arch.hpp`).
pub trait SlatLargeEntry<B: ArchBackend>: Copy {
    fn is_large(self) -> bool;
}

/// Compile-time architecture backend contract mirroring C++20 `concept arch_backend<T>`.
///
/// Implemented by zero-sized [`Intel`] and [`Amd`] types for zero-cost static dispatch.
/// Pure SLAT entry helpers are safe; all privileged VMX/SVM and raw-pointer operations are
/// `unsafe` with explicit hardware, privilege, and ABI preconditions.
pub trait ArchBackend: Sized {
    type SlatPte: Copy + Clone + Default + Eq + Debug + From<u64> + Into<u64> + SlatEntry<Self>;
    type SlatPde: Copy
        + Clone
        + Default
        + Eq
        + Debug
        + From<u64>
        + Into<u64>
        + SlatEntry<Self>
        + SlatLargeEntry<Self>;
    type SlatPde2Mb: Copy
        + Clone
        + Default
        + Eq
        + Debug
        + From<u64>
        + Into<u64>
        + SlatEntry<Self>
        + SlatLargeEntry<Self>;
    type SlatPdpte: Copy
        + Clone
        + Default
        + Eq
        + Debug
        + From<u64>
        + Into<u64>
        + SlatEntry<Self>
        + SlatLargeEntry<Self>;
    type SlatPdpte1Gb: Copy
        + Clone
        + Default
        + Eq
        + Debug
        + From<u64>
        + Into<u64>
        + SlatEntry<Self>
        + SlatLargeEntry<Self>;
    type SlatPml4e: Copy + Clone + Default + Eq + Debug + From<u64> + Into<u64> + SlatEntry<Self>;

    /// Performs one-time backend initialization from `bi` before any VMEXIT executes.
    ///
    /// # Safety
    /// - Write-once initialization: must execute at most once during single-threaded attachment
    ///   initialization strictly before any VMEXIT or concurrent access invokes backend operations
    ///   (no concurrent reads, executions, or writes).
    /// - On Intel, caller must execute on `x86_64` hardware at Ring 0 / VMX root where VMX
    ///   capability MSRs (`0x482`, `0x48B`, `0x48C`) are readable when advertised by
    ///   `CPUID.01H:ECX[5]`.
    /// - On AMD, caller must execute on `x86_64` hardware (for `CPUID` `FlushByAsid` probing) and
    ///   `bi.vmcb_gadget` must be non-null and valid for reading bytes `0..23` and byte `25` within
    ///   a single live allocation of at least 26 bytes without data races, containing Hyper-V's
    ///   valid x86-64 Win64-ABI VMCB-lookup instruction sequence; the initialized gadget bytes
    ///   must remain stable and executable thereafter.
    unsafe fn init(bi: &BootInfo);

    /// Captures the current vCPU's guest register snapshot from the detour arguments and VMCS/VMCB.
    ///
    /// # Safety
    /// - Caller must execute in Ring -1 VMX root / SVM host VMEXIT context strictly after
    ///   [`Self::init`] has completed.
    /// - `a1` (Intel) or `a2` (AMD) must be a non-null, 8-byte-aligned, live, initialized,
    ///   readable pointer to a valid `*const GuestRegs` (Hyper-V's `GuestRegs**` context slot)
    ///   that remains race-free (no concurrent writes or conflicting live `&mut` references) and
    ///   stable for the duration of the call.
    /// - The inner `*const GuestRegs` must be non-null, 8-byte-aligned, live, initialized, and
    ///   readable without data races (no concurrent writes or conflicting live `&mut` references)
    ///   for the duration of the call.
    unsafe fn guest_regs(a1: u64, a2: u64) -> GuestRegs;

    /// Writes modified guest registers back to Hyper-V's context slot and VMCS/VMCB.
    ///
    /// # Safety
    /// - Caller must execute in Ring -1 VMX root / SVM host VMEXIT context strictly after
    ///   [`Self::init`] has completed.
    /// - `a1` (Intel) or `a2` (AMD) must be a non-null, 8-byte-aligned, live, initialized,
    ///   readable pointer to a valid `*mut GuestRegs` (Hyper-V's `GuestRegs**` context slot) that
    ///   remains race-free (no concurrent writes or conflicting live `&mut` references) and stable
    ///   for the duration of the call.
    /// - The inner `*mut GuestRegs` must be non-null, 8-byte-aligned, live, writable, and
    ///   exclusively accessible on the current vCPU (no concurrent reads or writes and no
    ///   conflicting live Rust `&`/`&mut` references) for the duration of the call.
    /// - `regs` must not alias or overlap (even on the same thread) with either the written inner
    ///   `*mut GuestRegs` storage or (on AMD) the active vCPU's `Vmcb` / written `Vmcb` fields
    ///   (`save_state.rax`, `save_state.rsp`).
    unsafe fn set_guest_regs(a1: u64, a2: u64, regs: &GuestRegs);

    /// Reads the current guest `CR3`.
    ///
    /// # Safety
    /// Caller must execute in Ring -1 VMX root / SVM host VMEXIT context after [`Self::init`].
    unsafe fn guest_cr3() -> Cr3;

    /// Reads the current guest privilege level (`CPL`, `0..=3`).
    ///
    /// - **Intel VT-x:** `(VMCS_GUEST_SS_ACCESS_RIGHTS >> 5) & 0x3` (`SS.DPL`, encoding `0x4818`).
    /// - **AMD-V / SVM:** `VMCB.save_state.cpl & 0x3`.
    ///
    /// # Safety
    /// Caller must execute in Ring -1 VMX root / SVM host VMEXIT context after [`Self::init`].
    unsafe fn guest_cpl() -> u8;

    /// Reads the current guest `RIP`.
    ///
    /// # Safety
    /// Caller must execute in Ring -1 VMX root / SVM host VMEXIT context after [`Self::init`].
    unsafe fn rip() -> u64;

    /// Writes the current guest `RIP`.
    ///
    /// # Safety
    /// Caller must execute in Ring -1 VMX root / SVM host VMEXIT context after [`Self::init`].
    unsafe fn set_rip(val: u64);

    /// Advances guest `RIP` past the exiting instruction.
    ///
    /// # Safety
    /// - Caller must execute in Ring -1 VMX root / SVM host VMEXIT context strictly after
    ///   [`Self::init`] has completed (must not be called before [`Self::init`], as AMD jumps
    ///   through the initialized VMCB-lookup gadget).
    /// - The architectural instruction-length / `next_rip` field must be valid for the current
    ///   VMEXIT.
    unsafe fn advance_rip();

    /// Reads and normalizes the current VMEXIT reason.
    ///
    /// # Safety
    /// Caller must execute in Ring -1 VMX root / SVM host VMEXIT context after [`Self::init`].
    unsafe fn exit_reason() -> ExitReason;

    /// Tests whether a SLAT entry is present under this architecture's semantics.
    #[inline]
    fn slat_is_present<E: SlatEntry<Self>>(entry: E) -> bool {
        E::is_present(entry)
    }

    /// Reads the normalized [`PagePerm`] permissions from a SLAT entry.
    #[inline]
    fn slat_perm<E: SlatEntry<Self>>(entry: E) -> PagePerm {
        E::perm(entry)
    }

    /// Updates only the permission bits of a SLAT entry.
    #[inline]
    fn slat_set_perm<E: SlatEntry<Self>>(entry: &mut E, perm: PagePerm) {
        E::set_perm(entry, perm);
    }

    /// Tests whether a SLAT PDE/PDPTE maps a large page.
    #[inline]
    fn slat_is_large<E: SlatLargeEntry<Self>>(entry: E) -> bool {
        E::is_large(entry)
    }

    /// Initializes a 4 KiB SLAT PTE at sub-index `idx` when splitting a 2 MiB PDE.
    fn slat_init_split_pte(pte: &mut Self::SlatPte, large: Self::SlatPde2Mb, idx: u64);

    /// Initializes a 2 MiB SLAT PDE at sub-index `idx` when splitting a 1 GiB PDPTE.
    fn slat_init_split_pde(pde: &mut Self::SlatPde2Mb, large: Self::SlatPdpte1Gb, idx: u64);

    /// Configures a SLAT PDE as a non-leaf table pointer to `child_pfn`.
    fn slat_set_table_pde(entry: &mut Self::SlatPde, child_pfn: u64);

    /// Configures a SLAT PDPTE as a non-leaf table pointer to `child_pfn`.
    fn slat_set_table_pdpte(entry: &mut Self::SlatPdpte, child_pfn: u64);

    /// Initializes a 2 MiB SLAT PDE when merging a 4 KiB page table.
    fn slat_init_merge_pde(large: &mut Self::SlatPde2Mb, pte: Self::SlatPte);

    /// Reads the active SLAT root pointer (EPTP on Intel, `nested_cr3` on AMD).
    ///
    /// # Safety
    /// Caller must execute in Ring -1 VMX root / SVM host VMEXIT context after [`Self::init`].
    unsafe fn slat_cr3() -> Cr3;

    /// Switches the active SLAT root pointer (and invalidates cached NPT clean bit on AMD).
    ///
    /// # Safety
    /// - Caller must execute in Ring -1 VMX root / SVM host VMEXIT context after [`Self::init`].
    /// - `cr3` must encode a valid, live SLAT root pointer for the current architecture.
    unsafe fn set_slat_cr3(cr3: Cr3);

    /// Invalidates cached SLAT translations required on a pure SLAT root switch between two
    /// unmodified roots (e.g., `HYPERV -> SHADOW` entry or `SHADOW -> HYPERV` return).
    ///
    /// - **Intel VT-x / EPT:** No-op. EPT translations and paging-structure caches are tagged by
    ///   `EPTP[51:12]` (`EP4TA`), so switching `VMCS_CTRL_EPT_POINTER` between two unmodified
    ///   roots with distinct PML4 physical frames requires zero `INVEPT` instructions.
    /// - **AMD-V / SVM / NPT:** Requests a guest TLB flush (`FLUSH_GUEST_TLB_ENTRIES` `0x03` when
    ///   `FlushByAsid` is supported, else `FLUSH_ENTIRE_TLB` `0x01`, without downgrading an
    ///   already-pending `0x01`), because AMD SVM TLB entries are tagged by `ASID` rather than
    ///   `nested_cr3`.
    ///
    /// Lock-free and allocation-free.
    ///
    /// # Safety
    /// - Caller must execute in Ring -1 VMX root / SVM host VMEXIT context strictly after
    ///   [`Self::init`].
    /// - Must only be used on a pure switch between distinct, unmodified SLAT roots (never after
    ///   mutating live SLAT page tables).
    unsafe fn flush_slat_on_root_switch();

    /// Invalidates cached SLAT translations for a single mutated SLAT root (`root`) on the
    /// current logical processor (e.g., `SHADOW` after a `stay_in_shadow` page-split execute
    /// grant).
    ///
    /// - **Intel VT-x / EPT:** Issues `INVEPT SingleContext(root)` when
    ///   `IA32_VMX_EPT_VPID_CAP[25]` is supported and `root.raw() != 0`, falling back to
    ///   `INVEPT AllContext` (all-zero descriptor) otherwise.
    /// - **AMD-V / SVM / NPT:** Requests a guest TLB flush (`0x03` with `0x01` fallback, without
    ///   downgrading an already-pending `0x01`), because AMD SVM invalidates by `ASID` rather than
    ///   `nested_cr3`.
    ///
    /// Lock-free and allocation-free (NMI-safe when hardware preconditions hold).
    ///
    /// # Safety
    /// - Caller must execute in Ring -1 VMX root / SVM host context strictly after [`Self::init`].
    /// - On Intel, when `root.raw() != 0`, `root` must encode a valid hardware EPTP for
    ///   single-context `INVEPT`.
    unsafe fn flush_slat_single(root: Cr3);

    /// Invalidates cached SLAT translations for both `HYPERV` and `SHADOW` roots on the current
    /// logical processor (used after SLAT table mutations such as hook add/remove/swap/hide and
    /// on cross-CPU NMI shootdowns).
    ///
    /// - **Intel VT-x / EPT:** Issues single-context `INVEPT` for `HYPERV` and (when published and
    ///   distinct) `SHADOW`, falling back to `INVEPT AllContext` when single-context `INVEPT` is
    ///   unsupported or `HYPERV` is unpublished.
    /// - **AMD-V / SVM / NPT:** Requests a guest TLB flush (`0x03` with `0x01` fallback, without
    ///   downgrading an already-pending `0x01`).
    ///
    /// Lock-free and allocation-free (NMI-safe when hardware preconditions hold).
    ///
    /// # Safety
    /// Caller must execute in Ring -1 VMX root / SVM host context strictly after [`Self::init`].
    unsafe fn flush_slat_both();

    /// Invalidates cached SLAT translations on the current logical processor across both roots.
    ///
    /// Zero-argument compatibility entry point delegating to [`Self::flush_slat_both`] (used by
    /// hook add/remove/swap/hide paths and NMI shootdowns).
    ///
    /// Lock-free and allocation-free (NMI-safe when hardware preconditions hold).
    ///
    /// # Safety
    /// Uphold [`Self::flush_slat_both`] preconditions.
    #[inline]
    unsafe fn flush_slat_cache() {
        // SAFETY: Preconditions match `Self::flush_slat_both`.
        unsafe { Self::flush_slat_both() };
    }

    /// Reads and decodes the current SLAT violation (EPT violation / AMD NPF).
    ///
    /// # Safety
    /// - Caller must execute in Ring -1 VMX root / SVM host VMEXIT context strictly after
    ///   [`Self::init`] has completed (must not be called before [`Self::init`], as AMD jumps
    ///   through the initialized VMCB-lookup gadget).
    /// - Must execute on a SLAT-violation VMEXIT (EPT violation on Intel, NPF on AMD) where the
    ///   architectural qualification / exit-info and guest physical address fields are valid.
    unsafe fn slat_violation() -> SlatViolation;
}

/// Active target architecture selection mirroring `arch/current.hpp`.
pub mod current {
    use super::ArchBackend;

    #[cfg(feature = "intel")]
    pub type Arch = super::intel::Intel;

    #[cfg(feature = "amd")]
    pub type Arch = super::amd::Amd;

    pub type SlatPte = <Arch as ArchBackend>::SlatPte;
    pub type SlatPde = <Arch as ArchBackend>::SlatPde;
    pub type SlatPde2Mb = <Arch as ArchBackend>::SlatPde2Mb;
    pub type SlatPdpte = <Arch as ArchBackend>::SlatPdpte;
    pub type SlatPdpte1Gb = <Arch as ArchBackend>::SlatPdpte1Gb;
    pub type SlatPml4e = <Arch as ArchBackend>::SlatPml4e;
}

pub use amd::Amd;
pub use current::{Arch, SlatPde, SlatPde2Mb, SlatPdpte, SlatPdpte1Gb, SlatPml4e, SlatPte};
pub use intel::Intel;

const _: () = {
    const fn assert_arch_backend<T: ArchBackend>() {}
    assert_arch_backend::<Intel>();
    assert_arch_backend::<Amd>();
    assert_arch_backend::<Arch>();
};

/// Forwards to [`ArchBackend::init`] on the active [`Arch`].
///
/// # Safety
/// Uphold [`ArchBackend::init`] preconditions.
#[inline]
pub unsafe fn init(bi: &BootInfo) {
    // SAFETY: Preconditions match `ArchBackend::init`.
    unsafe { <Arch as ArchBackend>::init(bi) };
}

/// Forwards to [`ArchBackend::guest_regs`] on the active [`Arch`].
///
/// # Safety
/// Uphold [`ArchBackend::guest_regs`] preconditions, including executing in Ring -1 VMX root /
/// SVM host VMEXIT context strictly after [`init`] has completed (never before [`init`]) with
/// valid, initialized, stable outer `a1`/`a2` slot and initialized inner `GuestRegs`.
#[inline]
pub unsafe fn guest_regs(a1: u64, a2: u64) -> GuestRegs {
    // SAFETY: Preconditions match `ArchBackend::guest_regs`.
    unsafe { <Arch as ArchBackend>::guest_regs(a1, a2) }
}

/// Forwards to [`ArchBackend::set_guest_regs`] on the active [`Arch`].
///
/// # Safety
/// Uphold [`ArchBackend::set_guest_regs`] preconditions, including executing strictly after
/// [`init`] and ensuring `regs` does not alias or overlap (even on the same thread) with the
/// written inner `*mut GuestRegs` or (on AMD) the active vCPU's written `Vmcb` fields.
#[inline]
pub unsafe fn set_guest_regs(a1: u64, a2: u64, regs: &GuestRegs) {
    // SAFETY: Preconditions match `ArchBackend::set_guest_regs`.
    unsafe { <Arch as ArchBackend>::set_guest_regs(a1, a2, regs) };
}

/// Forwards to [`ArchBackend::guest_cr3`] on the active [`Arch`].
///
/// # Safety
/// Uphold [`ArchBackend::guest_cr3`] preconditions, including executing in Ring -1 VMX root /
/// SVM host VMEXIT context strictly after [`init`] has completed (never before [`init`]).
#[inline]
pub unsafe fn guest_cr3() -> Cr3 {
    // SAFETY: Preconditions match `ArchBackend::guest_cr3`.
    unsafe { <Arch as ArchBackend>::guest_cr3() }
}

/// Forwards to [`ArchBackend::guest_cpl`] on the active [`Arch`].
///
/// # Safety
/// Uphold [`ArchBackend::guest_cpl`] preconditions, including executing in Ring -1 VMX root /
/// SVM host VMEXIT context strictly after [`init`] has completed (never before [`init`]).
#[inline]
pub unsafe fn guest_cpl() -> u8 {
    // SAFETY: Preconditions match `ArchBackend::guest_cpl`.
    unsafe { <Arch as ArchBackend>::guest_cpl() }
}

/// Forwards to [`ArchBackend::rip`] on the active [`Arch`].
///
/// # Safety
/// Uphold [`ArchBackend::rip`] preconditions, including executing in Ring -1 VMX root / SVM host
/// VMEXIT context strictly after [`init`] has completed (never before [`init`]).
#[inline]
pub unsafe fn rip() -> u64 {
    // SAFETY: Preconditions match `ArchBackend::rip`.
    unsafe { <Arch as ArchBackend>::rip() }
}

/// Forwards to [`ArchBackend::set_rip`] on the active [`Arch`].
///
/// # Safety
/// Uphold [`ArchBackend::set_rip`] preconditions, including executing in Ring -1 VMX root / SVM
/// host VMEXIT context strictly after [`init`] has completed (never before [`init`]).
#[inline]
pub unsafe fn set_rip(val: u64) {
    // SAFETY: Preconditions match `ArchBackend::set_rip`.
    unsafe { <Arch as ArchBackend>::set_rip(val) };
}

/// Forwards to [`ArchBackend::advance_rip`] on the active [`Arch`].
///
/// # Safety
/// Uphold [`ArchBackend::advance_rip`] preconditions: caller must execute in Ring -1 VMX root /
/// SVM host VMEXIT context strictly after [`init`] has completed (must not be called before
/// [`init`], as AMD jumps through the initialized VMCB-lookup gadget) on a VMEXIT with a valid
/// instruction-length / `next_rip` field.
#[inline]
pub unsafe fn advance_rip() {
    // SAFETY: Preconditions match `ArchBackend::advance_rip`.
    unsafe { <Arch as ArchBackend>::advance_rip() };
}

/// Forwards to [`ArchBackend::exit_reason`] on the active [`Arch`].
///
/// # Safety
/// Uphold [`ArchBackend::exit_reason`] preconditions, including executing in Ring -1 VMX root /
/// SVM host VMEXIT context strictly after [`init`] has completed (never before [`init`]).
#[inline]
pub unsafe fn exit_reason() -> ExitReason {
    // SAFETY: Preconditions match `ArchBackend::exit_reason`.
    unsafe { <Arch as ArchBackend>::exit_reason() }
}

/// Forwards to [`ArchBackend::slat_is_present`] on the active [`Arch`].
#[inline]
pub fn slat_is_present<E: SlatEntry<Arch>>(entry: E) -> bool {
    <Arch as ArchBackend>::slat_is_present(entry)
}

/// Forwards to [`ArchBackend::slat_perm`] on the active [`Arch`].
#[inline]
pub fn slat_perm<E: SlatEntry<Arch>>(entry: E) -> PagePerm {
    <Arch as ArchBackend>::slat_perm(entry)
}

/// Forwards to [`ArchBackend::slat_set_perm`] on the active [`Arch`].
#[inline]
pub fn slat_set_perm<E: SlatEntry<Arch>>(entry: &mut E, perm: PagePerm) {
    <Arch as ArchBackend>::slat_set_perm(entry, perm);
}

/// Forwards to [`ArchBackend::slat_is_large`] on the active [`Arch`].
#[inline]
pub fn slat_is_large<E: SlatLargeEntry<Arch>>(entry: E) -> bool {
    <Arch as ArchBackend>::slat_is_large(entry)
}

/// Forwards to [`ArchBackend::slat_init_split_pte`] on the active [`Arch`].
#[inline]
pub fn slat_init_split_pte(pte: &mut SlatPte, large: SlatPde2Mb, idx: u64) {
    <Arch as ArchBackend>::slat_init_split_pte(pte, large, idx);
}

/// Forwards to [`ArchBackend::slat_init_split_pde`] on the active [`Arch`].
#[inline]
pub fn slat_init_split_pde(pde: &mut SlatPde2Mb, large: SlatPdpte1Gb, idx: u64) {
    <Arch as ArchBackend>::slat_init_split_pde(pde, large, idx);
}

/// Forwards to [`ArchBackend::slat_set_table_pde`] on the active [`Arch`].
#[inline]
pub fn slat_set_table_pde(entry: &mut SlatPde, child_pfn: u64) {
    <Arch as ArchBackend>::slat_set_table_pde(entry, child_pfn);
}

/// Forwards to [`ArchBackend::slat_set_table_pdpte`] on the active [`Arch`].
#[inline]
pub fn slat_set_table_pdpte(entry: &mut SlatPdpte, child_pfn: u64) {
    <Arch as ArchBackend>::slat_set_table_pdpte(entry, child_pfn);
}

/// Forwards to [`ArchBackend::slat_init_merge_pde`] on the active [`Arch`].
#[inline]
pub fn slat_init_merge_pde(large: &mut SlatPde2Mb, pte: SlatPte) {
    <Arch as ArchBackend>::slat_init_merge_pde(large, pte);
}

/// Forwards to [`ArchBackend::slat_cr3`] on the active [`Arch`].
///
/// # Safety
/// Uphold [`ArchBackend::slat_cr3`] preconditions, including executing in Ring -1 VMX root / SVM
/// host VMEXIT context strictly after [`init`] has completed (never before [`init`]).
#[inline]
pub unsafe fn slat_cr3() -> Cr3 {
    // SAFETY: Preconditions match `ArchBackend::slat_cr3`.
    unsafe { <Arch as ArchBackend>::slat_cr3() }
}

/// Forwards to [`ArchBackend::set_slat_cr3`] on the active [`Arch`].
///
/// # Safety
/// Uphold [`ArchBackend::set_slat_cr3`] preconditions, including executing in Ring -1 VMX root /
/// SVM host VMEXIT context strictly after [`init`] has completed (never before [`init`]) with a
/// valid, live SLAT root pointer `cr3`.
#[inline]
pub unsafe fn set_slat_cr3(cr3: Cr3) {
    // SAFETY: Preconditions match `ArchBackend::set_slat_cr3`.
    unsafe { <Arch as ArchBackend>::set_slat_cr3(cr3) };
}

/// Forwards to [`ArchBackend::flush_slat_on_root_switch`] on the active [`Arch`].
///
/// # Safety
/// Uphold [`ArchBackend::flush_slat_on_root_switch`] preconditions, including executing in Ring -1
/// VMX root / SVM host VMEXIT context strictly after [`init`] has completed (never before [`init`])
/// for a pure switch between distinct unmodified SLAT roots.
#[inline]
pub unsafe fn flush_slat_on_root_switch() {
    // SAFETY: Preconditions match `ArchBackend::flush_slat_on_root_switch`.
    unsafe { <Arch as ArchBackend>::flush_slat_on_root_switch() };
}

/// Forwards to [`ArchBackend::flush_slat_single`] on the active [`Arch`].
///
/// # Safety
/// Uphold [`ArchBackend::flush_slat_single`] preconditions, including executing in Ring -1 VMX root
/// / SVM host context strictly after [`init`] has completed (never before [`init`]) with a valid
/// hardware EPTP `root` when non-zero on Intel.
#[inline]
pub unsafe fn flush_slat_single(root: Cr3) {
    // SAFETY: Preconditions match `ArchBackend::flush_slat_single`.
    unsafe { <Arch as ArchBackend>::flush_slat_single(root) };
}

/// Forwards to [`ArchBackend::flush_slat_both`] on the active [`Arch`].
///
/// # Safety
/// Uphold [`ArchBackend::flush_slat_both`] preconditions, including executing in Ring -1 VMX root /
/// SVM host context strictly after [`init`] has completed (never before [`init`]).
#[inline]
pub unsafe fn flush_slat_both() {
    // SAFETY: Preconditions match `ArchBackend::flush_slat_both`.
    unsafe { <Arch as ArchBackend>::flush_slat_both() };
}

/// Forwards to [`ArchBackend::flush_slat_cache`] on the active [`Arch`].
///
/// Zero-argument compatibility entry point for both-root mutation flushes and NMI shootdowns.
///
/// # Safety
/// Uphold [`ArchBackend::flush_slat_cache`] preconditions, including executing in Ring -1 VMX root
/// / SVM host context strictly after [`init`] has completed (never before [`init`]).
#[inline]
pub unsafe fn flush_slat_cache() {
    // SAFETY: Preconditions match `ArchBackend::flush_slat_cache`.
    unsafe { <Arch as ArchBackend>::flush_slat_cache() };
}

/// Forwards to [`ArchBackend::slat_violation`] on the active [`Arch`].
///
/// # Safety
/// Uphold [`ArchBackend::slat_violation`] preconditions: caller must execute in Ring -1 VMX root /
/// SVM host VMEXIT context strictly after [`init`] has completed (must not be called before
/// [`init`], as AMD jumps through the initialized VMCB-lookup gadget) on a SLAT-violation VMEXIT.
#[inline]
pub unsafe fn slat_violation() -> SlatViolation {
    // SAFETY: Preconditions match `ArchBackend::slat_violation`.
    unsafe { <Arch as ArchBackend>::slat_violation() }
}
