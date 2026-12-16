//! Intel VT-x / EPT architecture backend.
//!
//! Reference sources:
//! - `reference-hyper-reV/hyperv-attachment/src/arch/intel.hpp`
//! - `reference-hyper-reV/hyperv-attachment/src/arch/intel_invept.asm`

use crate::arch::defs::{PagePerm, PhysAddr, SlatViolation};
use crate::arch::exit_reason::ExitReason;
use crate::arch::{ArchBackend, SlatEntry, SlatLargeEntry};
use core::sync::atomic::{AtomicBool, Ordering};
use ia32::cr::Cr3;
use ia32::ept::{EptPde, EptPde2Mb, EptPdpte, EptPdpte1Gb, EptPml4e, EptPte};
use ia32::vmx::{
    InterruptionType, InveptDescriptor, InveptType, VMCS_CTRL_EPT_POINTER, VMCS_EXIT_QUALIFICATION,
    VMCS_EXIT_REASON, VMCS_GUEST_CR3, VMCS_GUEST_PHYSICAL_ADDRESS, VMCS_GUEST_RIP, VMCS_GUEST_RSP,
    VMCS_GUEST_SS_ACCESS_RIGHTS, VMCS_VMEXIT_INSTRUCTION_LENGTH,
    VMCS_VMEXIT_INTERRUPTION_INFORMATION, VMX_EXIT_REASON_EPT_VIOLATION,
    VMX_EXIT_REASON_EXCEPTION_OR_NMI, VMX_EXIT_REASON_EXECUTE_CPUID, VmexitInterruptInformation,
    VmxExitQualificationEptViolation,
};
use shared::boot_info::BootInfo;
use shared::guest_regs::GuestRegs;

/// `CPUID.01H:ECX[5]`: Virtual Machine Extensions (`VMX`) support bit.
pub const CPUID_01_ECX_VMX: u32 = 1u32 << 5;

/// Intel `IA32_VMX_PROCBASED_CTLS` MSR index (`0x482`, Intel SDM Vol. 3 App. A.3.2).
pub const IA32_VMX_PROCBASED_CTLS: u32 = 0x0000_0482;

/// Allowed 1-setting of "activate secondary controls" (`IA32_VMX_PROCBASED_CTLS` bit 63).
pub const IA32_VMX_PROCBASED_CTLS_SECONDARY_CONTROLS: u64 = 1u64 << 63;

/// Intel `IA32_VMX_PROCBASED_CTLS2` MSR index (`0x48B`, Intel SDM Vol. 3 App. A.3.3).
pub const IA32_VMX_PROCBASED_CTLS2: u32 = 0x0000_048B;

/// Allowed 1-setting of "enable EPT" (`IA32_VMX_PROCBASED_CTLS2` bit 33).
pub const IA32_VMX_PROCBASED_CTLS2_ENABLE_EPT: u64 = 1u64 << 33;

/// Allowed 1-setting of "enable VPID" (`IA32_VMX_PROCBASED_CTLS2` bit 37).
pub const IA32_VMX_PROCBASED_CTLS2_ENABLE_VPID: u64 = 1u64 << 37;

/// Intel `IA32_VMX_EPT_VPID_CAP` MSR index (`0x48C`, Intel SDM Vol. 3 App. A.10).
pub const IA32_VMX_EPT_VPID_CAP: u32 = 0x0000_048C;

/// Single-context `INVEPT` support bit (`IA32_VMX_EPT_VPID_CAP` bit 25).
pub const IA32_VMX_EPT_VPID_CAP_SINGLE_CONTEXT_INVEPT: u64 = 1u64 << 25;

const _: () = {
    assert!(CPUID_01_ECX_VMX == 0x0000_0020);
    assert!(IA32_VMX_PROCBASED_CTLS == 0x482);
    assert!(IA32_VMX_PROCBASED_CTLS_SECONDARY_CONTROLS == (1u64 << 63));
    assert!(IA32_VMX_PROCBASED_CTLS2 == 0x48B);
    assert!(IA32_VMX_PROCBASED_CTLS2_ENABLE_EPT == (1u64 << 33));
    assert!(IA32_VMX_PROCBASED_CTLS2_ENABLE_VPID == (1u64 << 37));
    assert!(IA32_VMX_EPT_VPID_CAP == 0x48C);
    assert!(IA32_VMX_EPT_VPID_CAP_SINGLE_CONTEXT_INVEPT == 0x0200_0000);
};

/// Cached `IA32_VMX_EPT_VPID_CAP[25]` (single-context `INVEPT`) capability probed once during
/// [`Intel::init`].
///
/// Defaults to `false` so any flush before [`Intel::init`] or without single-context `INVEPT`
/// support falls back conservatively to [`InveptType::AllContext`]. Published with
/// `Ordering::Release` in [`Intel::init`] and read lock-free/NMI-safe with `Ordering::Acquire`.
static SINGLE_CONTEXT_INVEPT: AtomicBool = AtomicBool::new(false);

/// Planned local `INVEPT` invalidation sequence for Intel EPT cache flushes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum InveptPlan {
    /// No `INVEPT` required (pure `EPTP` switch between two unmodified EPT roots tagged by
    /// distinct `EPTP[51:12]` values).
    None,
    /// All-context `INVEPT` fallback (single-context unsupported or target root unpublished).
    AllContext(InveptDescriptor),
    /// Single-context `INVEPT` for one EPT root (`SHADOW` after page-split, `HYPERV` only, or
    /// deduplicated root).
    Single(InveptDescriptor),
    /// Single-context `INVEPT` for both distinct `HYPERV` and `SHADOW` EPT roots.
    Both(InveptDescriptor, InveptDescriptor),
}

/// Zero-sized Intel VT-x / EPT backend implementing [`ArchBackend`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Intel;

/// Value types convertible to/from a 64-bit VMCS field (`template <has_flags T>` in `intel.hpp`).
pub trait VmcsFieldValue: Copy {
    fn from_vmcs_raw(raw: u64) -> Self;
    fn to_vmcs_raw(self) -> u64;
}

impl VmcsFieldValue for u64 {
    #[inline]
    fn from_vmcs_raw(raw: u64) -> Self {
        raw
    }

    #[inline]
    fn to_vmcs_raw(self) -> u64 {
        self
    }
}

impl VmcsFieldValue for u32 {
    #[inline]
    fn from_vmcs_raw(raw: u64) -> Self {
        raw as u32
    }

    #[inline]
    fn to_vmcs_raw(self) -> u64 {
        u64::from(self)
    }
}

impl VmcsFieldValue for Cr3 {
    #[inline]
    fn from_vmcs_raw(raw: u64) -> Self {
        Self::from_raw(raw)
    }

    #[inline]
    fn to_vmcs_raw(self) -> u64 {
        self.raw()
    }
}

impl VmcsFieldValue for VmxExitQualificationEptViolation {
    #[inline]
    fn from_vmcs_raw(raw: u64) -> Self {
        Self::from_raw(raw)
    }

    #[inline]
    fn to_vmcs_raw(self) -> u64 {
        self.raw()
    }
}

impl VmcsFieldValue for VmexitInterruptInformation {
    #[inline]
    fn from_vmcs_raw(raw: u64) -> Self {
        Self::from_raw(raw as u32)
    }

    #[inline]
    fn to_vmcs_raw(self) -> u64 {
        u64::from(self.raw())
    }
}

macro_rules! impl_intel_slat_entry {
    ($($ty:ty),+ $(,)?) => {
        $(
            impl SlatEntry<Intel> for $ty {
                #[inline]
                fn is_present(self) -> bool {
                    self.read_access() || self.write_access() || self.execute_access()
                }

                #[inline]
                fn perm(self) -> PagePerm {
                    let mut perm = PagePerm::NONE;
                    if self.read_access() {
                        perm |= PagePerm::READ;
                    }
                    if self.write_access() {
                        perm |= PagePerm::WRITE;
                    }
                    if self.execute_access() {
                        perm |= PagePerm::EXECUTE;
                    }
                    perm
                }

                #[inline]
                fn set_perm(&mut self, perm: PagePerm) {
                    let execute = (perm & PagePerm::EXECUTE) != PagePerm::NONE;
                    self.set_read_access((perm & PagePerm::READ) != PagePerm::NONE);
                    self.set_write_access((perm & PagePerm::WRITE) != PagePerm::NONE);
                    self.set_execute_access(execute);
                    // Keep MBEC user-mode-execute (bit 10) consistent with supervisor execute
                    // (bit 2). Ignored by hardware when MBEC is disabled; prevents user-mode
                    // execute bypasses or fault loops when MBEC is enabled (VBS/HVCI).
                    self.set_user_mode_execute(execute);
                }
            }
        )+
    };
}

macro_rules! impl_intel_slat_large {
    ($($ty:ty),+ $(,)?) => {
        $(
            impl SlatLargeEntry<Intel> for $ty {
                #[inline]
                fn is_large(self) -> bool {
                    self.large_page()
                }
            }
        )+
    };
}

impl_intel_slat_entry!(EptPte, EptPde, EptPde2Mb, EptPdpte, EptPdpte1Gb, EptPml4e,);

impl_intel_slat_large!(EptPde, EptPde2Mb, EptPdpte, EptPdpte1Gb);

impl Intel {
    /// Returns `true` if any of EPT read, write, or execute access bits is set.
    #[inline]
    pub fn slat_is_present<E: SlatEntry<Self>>(entry: E) -> bool {
        E::is_present(entry)
    }

    /// Updates the EPT read/write/execute permission bits on `entry`, keeping MBEC
    /// `user_mode_execute` (bit 10) consistent with `execute_access` (bit 2).
    #[inline]
    pub fn slat_set_perm<E: SlatEntry<Self>>(entry: &mut E, perm: PagePerm) {
        E::set_perm(entry, perm);
    }

    /// Decodes the EPT read/write/execute permission bits into [`PagePerm`].
    #[inline]
    pub fn slat_perm<E: SlatEntry<Self>>(entry: E) -> PagePerm {
        E::perm(entry)
    }

    /// Returns `true` when bit 7 (`large_page`) is set on an EPT PDE/PDPTE.
    #[inline]
    pub fn slat_is_large<E: SlatLargeEntry<Self>>(entry: E) -> bool {
        E::is_large(entry)
    }

    /// Initializes a 4 KiB EPT PTE at sub-index `idx` when splitting a 2 MiB EPT PDE.
    #[inline]
    pub const fn slat_init_split_pte(pte: &mut EptPte, large: EptPde2Mb, idx: u64) {
        let mut out = EptPte::new();
        out.set_read_access(large.read_access());
        out.set_write_access(large.write_access());
        out.set_execute_access(large.execute_access());
        out.set_memory_type(large.memory_type());
        out.set_ignore_pat(large.ignore_pat());
        out.set_user_mode_execute(large.user_mode_execute());
        out.set_verify_guest_paging(large.verify_guest_paging());
        out.set_paging_write_access(large.paging_write_access());
        out.set_supervisor_shadow_stack(large.supervisor_shadow_stack());
        out.set_suppress_ve(large.suppress_ve());
        out.set_accessed(large.accessed());
        out.set_dirty(large.dirty());
        out.set_page_frame_number((large.page_frame_number() << 9).wrapping_add(idx));
        *pte = out;
    }

    /// Initializes a 2 MiB EPT PDE at sub-index `idx` when splitting a 1 GiB EPT PDPTE.
    #[inline]
    pub const fn slat_init_split_pde(pde: &mut EptPde2Mb, large: EptPdpte1Gb, idx: u64) {
        let mut out = EptPde2Mb::new();
        out.set_read_access(large.read_access());
        out.set_write_access(large.write_access());
        out.set_execute_access(large.execute_access());
        out.set_memory_type(large.memory_type());
        out.set_ignore_pat(large.ignore_pat());
        out.set_user_mode_execute(large.user_mode_execute());
        out.set_verify_guest_paging(large.verify_guest_paging());
        out.set_paging_write_access(large.paging_write_access());
        out.set_supervisor_shadow_stack(large.supervisor_shadow_stack());
        out.set_suppress_ve(large.suppress_ve());
        out.set_accessed(large.accessed());
        out.set_dirty(large.dirty());
        out.set_page_frame_number((large.page_frame_number() << 9).wrapping_add(idx));
        out.set_large_page(true);
        *pde = out;
    }

    /// Rewrites `entry` as a non-leaf EPT PDE pointing to `child_pfn`.
    #[inline]
    pub const fn slat_set_table_pde(entry: &mut EptPde, child_pfn: u64) {
        let mut tmp = EptPde::new();
        tmp.set_read_access(true);
        tmp.set_write_access(true);
        tmp.set_execute_access(true);
        tmp.set_user_mode_execute(true);
        tmp.set_page_frame_number(child_pfn);
        *entry = tmp;
    }

    /// Rewrites `entry` as a non-leaf EPT PDPTE pointing to `child_pfn`.
    #[inline]
    pub const fn slat_set_table_pdpte(entry: &mut EptPdpte, child_pfn: u64) {
        let mut tmp = EptPdpte::new();
        tmp.set_read_access(true);
        tmp.set_write_access(true);
        tmp.set_execute_access(true);
        tmp.set_user_mode_execute(true);
        tmp.set_page_frame_number(child_pfn);
        *entry = tmp;
    }

    /// Initializes a 2 MiB EPT PDE when merging a contiguous 4 KiB EPT page table.
    ///
    /// Matches `intel.hpp`: `accessed`, `dirty`, and `sub_page_write_permissions` are cleared.
    #[inline]
    pub const fn slat_init_merge_pde(large: &mut EptPde2Mb, pte: EptPte) {
        let mut tmp = EptPde2Mb::new();
        tmp.set_read_access(pte.read_access());
        tmp.set_write_access(pte.write_access());
        tmp.set_execute_access(pte.execute_access());
        tmp.set_memory_type(pte.memory_type());
        tmp.set_ignore_pat(pte.ignore_pat());
        tmp.set_user_mode_execute(pte.user_mode_execute());
        tmp.set_verify_guest_paging(pte.verify_guest_paging());
        tmp.set_paging_write_access(pte.paging_write_access());
        tmp.set_supervisor_shadow_stack(pte.supervisor_shadow_stack());
        tmp.set_suppress_ve(pte.suppress_ve());
        tmp.set_page_frame_number(pte.page_frame_number() >> 9);
        tmp.set_large_page(true);
        *large = tmp;
    }

    /// Pure decoder for an Intel EPT violation qualification and guest physical address.
    #[inline]
    pub const fn decode_slat_violation(
        gpa: PhysAddr,
        qual: VmxExitQualificationEptViolation,
    ) -> SlatViolation {
        let mut access_bits = PagePerm::NONE.0;
        if qual.read_access() {
            access_bits |= PagePerm::READ.0;
        }
        if qual.write_access() {
            access_bits |= PagePerm::WRITE.0;
        }
        if qual.execute_access() {
            access_bits |= PagePerm::EXECUTE.0;
        }

        SlatViolation {
            gpa,
            access: PagePerm(access_bits),
            caused_by_translation: qual.caused_by_translation(),
        }
    }

    /// Pure decoder for VMX exit reason with lazy VM-exit interruption-information lookup.
    ///
    /// Preserves `intel.hpp`'s control flow: `read_interrupt_info` is invoked only when the
    /// basic exit reason (`raw_exit_reason & 0xFFFF`) is `VMX_EXIT_REASON_EXCEPTION_OR_NMI`.
    #[inline]
    pub fn decode_exit_reason_with<F>(raw_exit_reason: u64, read_interrupt_info: F) -> ExitReason
    where
        F: FnOnce() -> VmexitInterruptInformation,
    {
        match raw_exit_reason & 0xFFFF {
            VMX_EXIT_REASON_EXECUTE_CPUID => ExitReason::Cpuid,
            VMX_EXIT_REASON_EPT_VIOLATION => ExitReason::SlatViolation,
            VMX_EXIT_REASON_EXCEPTION_OR_NMI => {
                let info = read_interrupt_info();
                if matches!(
                    info.interruption_type(),
                    Some(InterruptionType::NonMaskableInterrupt)
                ) {
                    ExitReason::Nmi
                } else {
                    ExitReason::Unknown
                }
            }
            _ => ExitReason::Unknown,
        }
    }

    /// Pure `const` decoder for VMX exit reason and VM-exit interruption information.
    #[inline]
    pub const fn decode_exit_reason(
        raw_exit_reason: u64,
        info: VmexitInterruptInformation,
    ) -> ExitReason {
        match raw_exit_reason & 0xFFFF {
            VMX_EXIT_REASON_EXECUTE_CPUID => ExitReason::Cpuid,
            VMX_EXIT_REASON_EPT_VIOLATION => ExitReason::SlatViolation,
            VMX_EXIT_REASON_EXCEPTION_OR_NMI => {
                if matches!(
                    info.interruption_type(),
                    Some(InterruptionType::NonMaskableInterrupt)
                ) {
                    ExitReason::Nmi
                } else {
                    ExitReason::Unknown
                }
            }
            _ => ExitReason::Unknown,
        }
    }

    /// Reads the saved guest GPR snapshot from Hyper-V's double-indirected register slot
    /// and substitutes `guest_rsp`.
    ///
    /// # Safety
    /// - `a1` must be non-null, 8-byte-aligned, and point to a live, initialized `*const GuestRegs`
    ///   slot that is readable, race-free (no concurrent writes or conflicting live `&mut`
    ///   references), and stable for the duration of the call.
    /// - The inner `*const GuestRegs` must be non-null, 8-byte-aligned, live, initialized, and
    ///   readable without data races (no concurrent writes or conflicting live `&mut` references)
    ///   for the duration of the call.
    #[inline]
    pub unsafe fn read_guest_regs_with(a1: *const *const GuestRegs, guest_rsp: u64) -> GuestRegs {
        // SAFETY: Caller guarantees both pointer levels are live, aligned, initialized, and race-free.
        let inner = unsafe { a1.read_volatile() };
        // SAFETY: Caller guarantees `*a1` points to a live, initialized, aligned, race-free `GuestRegs`.
        let mut regs = unsafe { inner.read_volatile() };
        regs.rsp = guest_rsp;
        regs
    }

    /// Writes a guest GPR snapshot back through Hyper-V's double-indirected register slot.
    ///
    /// # Safety
    /// - `a1` must be non-null, 8-byte-aligned, and point to a live, initialized `*mut GuestRegs`
    ///   slot that is readable, race-free (no concurrent writes or conflicting live `&mut`
    ///   references), and stable for the duration of the call.
    /// - The inner `*mut GuestRegs` must be non-null, 8-byte-aligned, live, writable, and
    ///   exclusively accessible on the current vCPU (no concurrent reads or writes and no
    ///   conflicting live Rust `&`/`&mut` references) for the duration of the call.
    /// - `regs` must not alias or overlap (even on the same thread) with the written inner
    ///   `*mut GuestRegs` storage.
    #[inline]
    pub unsafe fn write_guest_regs_to(a1: *const *mut GuestRegs, regs: &GuestRegs) {
        // SAFETY: Caller guarantees `a1` points to a live, initialized, aligned, race-free slot.
        let inner = unsafe { a1.read_volatile() };
        // SAFETY: Caller guarantees `*a1` is live, aligned, writable, exclusively accessible, and
        // does not alias `regs`.
        unsafe { inner.write_volatile(*regs) };
    }

    /// Pure decoder for `IA32_VMX_EPT_VPID_CAP[25]` (single-context `INVEPT` support).
    #[inline]
    pub const fn decode_single_context_invept(ept_vpid_cap: u64) -> bool {
        (ept_vpid_cap & IA32_VMX_EPT_VPID_CAP_SINGLE_CONTEXT_INVEPT) != 0
    }

    /// Probes `IA32_VMX_EPT_VPID_CAP` (`0x48C`) safely through injectable `CPUID.01H:ECX` and
    /// `RDMSR` callbacks, verifying Intel SDM Vol. 3 Appendix A.10 MSR-existence preconditions
    /// (`CPUID.01H:ECX[VMX] == 1`, `IA32_VMX_PROCBASED_CTLS[63] == 1`, and
    /// `IA32_VMX_PROCBASED_CTLS2[33 | 37] != 0`) before reading `0x48C`.
    #[inline]
    pub fn probe_ept_vpid_cap_with<FCpuid, FMsr>(
        read_cpuid_01_ecx: FCpuid,
        mut read_msr: FMsr,
    ) -> u64
    where
        FCpuid: FnOnce() -> u32,
        FMsr: FnMut(u32) -> u64,
    {
        if (read_cpuid_01_ecx() & CPUID_01_ECX_VMX) == 0 {
            return 0;
        }
        if (read_msr(IA32_VMX_PROCBASED_CTLS) & IA32_VMX_PROCBASED_CTLS_SECONDARY_CONTROLS) == 0 {
            return 0;
        }
        let ctls2 = read_msr(IA32_VMX_PROCBASED_CTLS2);
        if (ctls2 & (IA32_VMX_PROCBASED_CTLS2_ENABLE_EPT | IA32_VMX_PROCBASED_CTLS2_ENABLE_VPID))
            == 0
        {
            return 0;
        }
        read_msr(IA32_VMX_EPT_VPID_CAP)
    }

    /// Selects the `INVEPT` invalidation type from cached single-context capability.
    #[inline]
    pub const fn select_invept_type(single_context: bool) -> InveptType {
        if single_context {
            InveptType::SingleContext
        } else {
            InveptType::AllContext
        }
    }

    /// Builds an [`InveptDescriptor`] for `invept_type` and `root`:
    /// - [`InveptType::SingleContext`]: `{ ept_pointer: root.raw(), reserved: 0 }`
    /// - [`InveptType::AllContext`]: `{ ept_pointer: 0, reserved: 0 }`
    #[inline]
    pub const fn build_invept_descriptor(invept_type: InveptType, root: Cr3) -> InveptDescriptor {
        match invept_type {
            InveptType::SingleContext => InveptDescriptor::new(root.raw()),
            InveptType::AllContext => InveptDescriptor::new(0),
        }
    }

    /// Plans the local `INVEPT` operation for a pure EPT root switch (`HYPERV <-> SHADOW`).
    ///
    /// Intel EPT translations and paging-structure caches are tagged by `EPTP[51:12]` (`EP4TA`),
    /// so switching `VMCS_CTRL_EPT_POINTER` between two unmodified EPT roots with distinct PML4
    /// physical frames requires zero `INVEPT` invalidations.
    #[inline]
    pub const fn plan_slat_root_switch() -> InveptPlan {
        InveptPlan::None
    }

    /// Plans the local `INVEPT` operation required to flush a single mutated EPT root (`root`).
    ///
    /// Issues [`InveptPlan::Single`] with `root` when `single_context` is `true` and
    /// `root.raw() != 0`, falling back to [`InveptPlan::AllContext`] with an all-zero descriptor
    /// when single-context `INVEPT` is unsupported or `root.raw() == 0` (passing `ept_pointer == 0`
    /// to single-context `INVEPT` fails with VMfailValid because page-walk length 0 is illegal).
    #[inline]
    pub const fn plan_slat_single_flush(single_context: bool, root: Cr3) -> InveptPlan {
        if !single_context || root.raw() == 0 {
            return InveptPlan::AllContext(Self::build_invept_descriptor(
                InveptType::AllContext,
                Cr3::new(),
            ));
        }

        InveptPlan::Single(Self::build_invept_descriptor(
            InveptType::SingleContext,
            root,
        ))
    }

    /// Plans the local `INVEPT` operation(s) required to flush `hyperv` and (when published and
    /// distinct) `shadow`.
    ///
    /// Falls back to [`InveptPlan::AllContext`] with an all-zero descriptor when `single_context`
    /// is `false` or when `hyperv.raw() == 0` (unpublished root — passing `ept_pointer == 0` to
    /// single-context `INVEPT` fails with VMfailValid because page-walk length 0 is illegal).
    #[inline]
    pub const fn plan_slat_flush(single_context: bool, hyperv: Cr3, shadow: Cr3) -> InveptPlan {
        if !single_context || hyperv.raw() == 0 {
            return InveptPlan::AllContext(Self::build_invept_descriptor(
                InveptType::AllContext,
                Cr3::new(),
            ));
        }

        let hv_desc = Self::build_invept_descriptor(InveptType::SingleContext, hyperv);
        if shadow.raw() == 0 || shadow.raw() == hyperv.raw() {
            InveptPlan::Single(hv_desc)
        } else {
            let sh_desc = Self::build_invept_descriptor(InveptType::SingleContext, shadow);
            InveptPlan::Both(hv_desc, sh_desc)
        }
    }

    /// Executes an [`InveptPlan`] through an injectable `INVEPT` sink.
    #[inline]
    pub fn execute_invept_plan_with<F>(plan: InveptPlan, mut do_invept: F)
    where
        F: FnMut(InveptType, &InveptDescriptor),
    {
        match plan {
            InveptPlan::None => {}
            InveptPlan::AllContext(desc) => do_invept(InveptType::AllContext, &desc),
            InveptPlan::Single(desc) => do_invept(InveptType::SingleContext, &desc),
            InveptPlan::Both(first, second) => {
                do_invept(InveptType::SingleContext, &first);
                do_invept(InveptType::SingleContext, &second);
            }
        }
    }

    /// Returns the cached `IA32_VMX_EPT_VPID_CAP[25]` (single-context `INVEPT`) capability probed
    /// once during [`Self::init`].
    ///
    /// Lock-free and allocation-free (NMI-safe).
    #[inline]
    pub fn single_context_invept_supported() -> bool {
        SINGLE_CONTEXT_INVEPT.load(Ordering::Acquire)
    }

    /// Injectable core of [`Self::init`]: probes `IA32_VMX_EPT_VPID_CAP` (`0x48C`) bit 25 via
    /// `read_cpuid_01_ecx` and `read_msr` and publishes the cached capability.
    #[inline]
    pub fn init_with<FCpuid, FMsr>(_bi: &BootInfo, read_cpuid_01_ecx: FCpuid, read_msr: FMsr)
    where
        FCpuid: FnOnce() -> u32,
        FMsr: FnMut(u32) -> u64,
    {
        let cap = Self::probe_ept_vpid_cap_with(read_cpuid_01_ecx, read_msr);
        SINGLE_CONTEXT_INVEPT.store(Self::decode_single_context_invept(cap), Ordering::Release);
    }

    /// Injectable core of [`Self::flush_slat_on_root_switch`]: executes [`Self::plan_slat_root_switch`]
    /// (`InveptPlan::None`), performing zero `do_invept` invocations.
    #[inline]
    pub fn flush_slat_on_root_switch_with<F>(do_invept: F)
    where
        F: FnMut(InveptType, &InveptDescriptor),
    {
        Self::execute_invept_plan_with(Self::plan_slat_root_switch(), do_invept);
    }

    /// Injectable core of [`Self::flush_slat_single`]: reads the cached single-context capability
    /// and `root`, plans a single-root flush (with `AllContext` fallback), and invokes `do_invept`.
    #[inline]
    pub fn flush_slat_single_with<F>(root: Cr3, do_invept: F)
    where
        F: FnMut(InveptType, &InveptDescriptor),
    {
        let plan = Self::plan_slat_single_flush(Self::single_context_invept_supported(), root);
        Self::execute_invept_plan_with(plan, do_invept);
    }

    /// Injectable core of [`Self::flush_slat_both`]: reads the cached single-context capability
    /// and the supplied `hyperv`/`shadow` roots, plans the flush, and invokes `do_invept`.
    #[inline]
    pub fn flush_slat_both_with<F>(hyperv: Cr3, shadow: Cr3, do_invept: F)
    where
        F: FnMut(InveptType, &InveptDescriptor),
    {
        let plan = Self::plan_slat_flush(Self::single_context_invept_supported(), hyperv, shadow);
        Self::execute_invept_plan_with(plan, do_invept);
    }

    /// Compatibility alias for [`Self::flush_slat_both_with`].
    #[inline]
    pub fn flush_slat_cache_with<F>(hyperv: Cr3, shadow: Cr3, do_invept: F)
    where
        F: FnMut(InveptType, &InveptDescriptor),
    {
        Self::flush_slat_both_with(hyperv, shadow, do_invept);
    }

    /// Probes `IA32_VMX_EPT_VPID_CAP` MSR (`0x48C`) bit 25 (single-context `INVEPT`) once during
    /// single-threaded initialization and caches the result for subsequent SLAT cache flushes.
    ///
    /// # Safety
    /// - Write-once attachment initialization contract: call at most once during single-threaded
    ///   initialization strictly before VMEXIT handling begins.
    /// - Caller must execute on `x86_64` hardware (unavailable under Miri) at Ring 0 / VMX root
    ///   where `RDMSR` on `IA32_VMX_PROCBASED_CTLS` (`0x482`), `IA32_VMX_PROCBASED_CTLS2`
    ///   (`0x48B`), and `IA32_VMX_EPT_VPID_CAP` (`0x48C`) is permitted when advertised by
    ///   `CPUID.01H:ECX[5]`.
    #[inline]
    pub unsafe fn init(bi: &BootInfo) {
        Self::init_with(
            bi,
            || apic::intrin::cpuid_01().ecx,
            |msr| {
                // SAFETY: Caller guarantees Ring 0 / VMX-root privilege; `probe_ept_vpid_cap_with`
                // verifies architectural existence preconditions before each VMX capability MSR read.
                unsafe { apic::intrin::rdmsr(msr) }
            },
        );
    }

    /// Executes `VMREAD` on the current active VMCS and returns the 64-bit value (or `0` on VMfail).
    ///
    /// # Safety
    /// - Caller must execute in Intel VMX root operation at CPL 0 with a valid current VMCS
    ///   loaded on the current logical processor (`VMPTRLD`).
    /// - `field` must be a valid readable VMCS field encoding for the current processor.
    #[inline]
    pub unsafe fn vmread(field: u64) -> u64 {
        #[cfg(all(target_arch = "x86_64", not(miri)))]
        {
            let mut val: u64 = 0;
            // SAFETY: Caller guarantees VMX root operation with an active current VMCS.
            // `val` is initialized to 0 so VMfail leaves it defined, matching `__vmx_vmread`.
            unsafe {
                core::arch::asm!(
                    "vmread {val}, {field}",
                    val = inout(reg) val,
                    field = in(reg) field,
                    options(nostack),
                );
            }
            val
        }
        #[cfg(not(all(target_arch = "x86_64", not(miri))))]
        {
            let _ = field;
            unreachable!(
                "Intel::vmread requires x86_64 VMX root hardware and is unavailable under Miri"
            )
        }
    }

    /// Executes `VMWRITE` on the current active VMCS.
    ///
    /// # Safety
    /// - Caller must execute in Intel VMX root operation at CPL 0 with a valid current VMCS
    ///   loaded on the current logical processor.
    /// - `field` must be a valid writable VMCS field encoding and `val` must preserve host/guest
    ///   VM-entry validity.
    #[inline]
    pub unsafe fn vmwrite(field: u64, val: u64) {
        #[cfg(all(target_arch = "x86_64", not(miri)))]
        {
            // SAFETY: Caller guarantees VMX root operation, an active VMCS, and a legal field/value.
            unsafe {
                core::arch::asm!(
                    "vmwrite {field}, {val}",
                    field = in(reg) field,
                    val = in(reg) val,
                    options(nostack),
                );
            }
        }
        #[cfg(not(all(target_arch = "x86_64", not(miri))))]
        {
            let _ = (field, val);
            unreachable!(
                "Intel::vmwrite requires x86_64 VMX root hardware and is unavailable under Miri"
            )
        }
    }

    /// Typed `VMREAD` mirroring `template <has_flags T> intel::vmread(field)`.
    ///
    /// # Safety
    /// Same preconditions as [`Self::vmread`].
    #[inline]
    pub unsafe fn vmread_as<T: VmcsFieldValue>(field: u64) -> T {
        // SAFETY: Forwarded to `Self::vmread` under identical caller preconditions.
        T::from_vmcs_raw(unsafe { Self::vmread(field) })
    }

    /// Typed `VMWRITE` mirroring `template <has_flags T> intel::vmwrite(field, val)`.
    ///
    /// # Safety
    /// Same preconditions as [`Self::vmwrite`].
    #[inline]
    pub unsafe fn vmwrite_as<T: VmcsFieldValue>(field: u64, val: T) {
        // SAFETY: Forwarded to `Self::vmwrite` under identical caller preconditions.
        unsafe { Self::vmwrite(field, val.to_vmcs_raw()) };
    }

    /// Executes `INVEPT` with a zero-extended 64-bit `invept_type` register operand and
    /// 128-bit memory `descriptor`, mirroring `intel_invept.asm`.
    ///
    /// # Safety
    /// - Caller must execute in Intel VMX root operation at CPL 0 on a CPU supporting `INVEPT`
    ///   and the requested `invept_type`.
    /// - `descriptor` must be valid for the chosen `invept_type` (all-zero for `AllContext`,
    ///   valid EPTP with `reserved == 0` for `SingleContext`).
    #[inline]
    pub unsafe fn invept(invept_type: InveptType, descriptor: &InveptDescriptor) {
        #[cfg(all(target_arch = "x86_64", not(miri)))]
        {
            let ty = u64::from(invept_type as u32);
            let desc_ptr: *const InveptDescriptor = descriptor;
            // SAFETY: Caller guarantees VMX root operation and a supported INVEPT type/descriptor.
            // `ty` is zero-extended to 64 bits and `desc_ptr` carries valid provenance to 16 bytes.
            unsafe {
                core::arch::asm!(
                    "invept {ty}, xmmword ptr [{desc}]",
                    ty = in(reg) ty,
                    desc = in(reg) desc_ptr,
                    options(nostack),
                );
            }
        }
        #[cfg(not(all(target_arch = "x86_64", not(miri))))]
        {
            let _ = (invept_type, descriptor);
            unreachable!(
                "Intel::invept requires x86_64 VMX root hardware and is unavailable under Miri"
            )
        }
    }

    /// Reads the current vCPU's guest register snapshot (`a1` -> `**GuestRegs` + `VMCS_GUEST_RSP`).
    ///
    /// # Safety
    /// - Caller must execute in Intel VMX root VMEXIT context with an active current VMCS.
    /// - `a1` must hold the host virtual address of a non-null, 8-byte-aligned, live, initialized,
    ///   readable `*const GuestRegs` slot (Hyper-V's `GuestRegs**`) that remains race-free (no
    ///   concurrent writes or conflicting live `&mut` references) and stable for the duration of
    ///   the call.
    /// - The inner `*const GuestRegs` must be non-null, 8-byte-aligned, live, initialized, and
    ///   readable without data races (no concurrent writes or conflicting live `&mut` references)
    ///   for the duration of the call.
    #[inline]
    pub unsafe fn guest_regs(a1: u64, _a2: u64) -> GuestRegs {
        let outer: *const *const GuestRegs = core::ptr::with_exposed_provenance(a1 as usize);
        // SAFETY: Caller guarantees VMX root context with an active VMCS.
        let guest_rsp = unsafe { Self::vmread(VMCS_GUEST_RSP) };
        // SAFETY: Caller guarantees `a1` addresses Hyper-V's live, initialized, race-free `GuestRegs**` slot.
        unsafe { Self::read_guest_regs_with(outer, guest_rsp) }
    }

    /// Writes `regs` back to Hyper-V's saved guest register slot (`a1`) and `VMCS_GUEST_RSP`.
    ///
    /// # Safety
    /// - Caller must execute in Intel VMX root VMEXIT context with an active current VMCS.
    /// - `a1` must hold the host virtual address of a non-null, 8-byte-aligned, live, initialized,
    ///   readable `*mut GuestRegs` slot (Hyper-V's `GuestRegs**`) that remains race-free (no
    ///   concurrent writes or conflicting live `&mut` references) and stable for the duration of
    ///   the call.
    /// - The inner `*mut GuestRegs` must be non-null, 8-byte-aligned, live, writable, and
    ///   exclusively accessible on the current vCPU (no concurrent reads or writes and no
    ///   conflicting live Rust `&`/`&mut` references) for the duration of the call.
    /// - `regs` must not alias or overlap (even on the same thread) with the written inner
    ///   `*mut GuestRegs` storage.
    #[inline]
    pub unsafe fn set_guest_regs(a1: u64, _a2: u64, regs: &GuestRegs) {
        let outer: *const *mut GuestRegs = core::ptr::with_exposed_provenance(a1 as usize);
        // SAFETY: Caller guarantees `a1` addresses Hyper-V's live writable `GuestRegs**` slot and
        // does not alias `regs`.
        unsafe { Self::write_guest_regs_to(outer, regs) };
        // SAFETY: Caller guarantees VMX root context with an active VMCS.
        unsafe { Self::vmwrite(VMCS_GUEST_RSP, regs.rsp) };
    }

    /// Decodes the guest current privilege level (`CPL`, `0..=3`) from
    /// `VMCS_GUEST_SS_ACCESS_RIGHTS` (`0x4818`, bits `[6:5]` = `SS.DPL`).
    ///
    /// Per Intel SDM Vol. 3, architectural CPL in VMX non-root operation is `SS.DPL`,
    /// not `CS_SELECTOR & 3` (which can be `0` while CPL is `3` for conforming code
    /// segments or virtual-8086 mode).
    #[inline]
    pub const fn decode_guest_cpl(ss_access_rights: u64) -> u8 {
        ((ss_access_rights >> 5) & 0x3) as u8
    }

    /// Reads `VMCS_GUEST_CR3`.
    ///
    /// # Safety
    /// Caller must execute in Intel VMX root operation with an active current VMCS.
    #[inline]
    pub unsafe fn guest_cr3() -> Cr3 {
        // SAFETY: Caller guarantees VMX root operation with an active current VMCS.
        unsafe { Self::vmread_as::<Cr3>(VMCS_GUEST_CR3) }
    }

    /// Reads the current guest privilege level (`CPL`, `0..=3`) from
    /// `VMCS_GUEST_SS_ACCESS_RIGHTS` (`0x4818`, bits `[6:5]` = `SS.DPL`).
    ///
    /// # Safety
    /// Caller must execute in Intel VMX root operation with an active current VMCS.
    #[inline]
    pub unsafe fn guest_cpl() -> u8 {
        // SAFETY: Caller guarantees VMX root operation with an active current VMCS.
        Self::decode_guest_cpl(unsafe { Self::vmread(VMCS_GUEST_SS_ACCESS_RIGHTS) })
    }

    /// Reads `VMCS_GUEST_RIP`.
    ///
    /// # Safety
    /// Caller must execute in Intel VMX root operation with an active current VMCS.
    #[inline]
    pub unsafe fn rip() -> u64 {
        // SAFETY: Caller guarantees VMX root operation with an active current VMCS.
        unsafe { Self::vmread(VMCS_GUEST_RIP) }
    }

    /// Writes `VMCS_GUEST_RIP`.
    ///
    /// # Safety
    /// Caller must execute in Intel VMX root operation with an active current VMCS and valid `val`.
    #[inline]
    pub unsafe fn set_rip(val: u64) {
        // SAFETY: Caller guarantees VMX root operation with an active current VMCS.
        unsafe { Self::vmwrite(VMCS_GUEST_RIP, val) };
    }

    /// Advances `VMCS_GUEST_RIP` by `VMCS_VMEXIT_INSTRUCTION_LENGTH`.
    ///
    /// # Safety
    /// Caller must execute in Intel VMX root operation on a VMEXIT whose instruction length field
    /// is architecturally valid.
    #[inline]
    pub unsafe fn advance_rip() {
        // SAFETY: Caller guarantees VMX root VMEXIT context with valid RIP and instruction length.
        let next_rip =
            unsafe { Self::rip().wrapping_add(Self::vmread(VMCS_VMEXIT_INSTRUCTION_LENGTH)) };
        // SAFETY: Caller guarantees VMX root context with an active current VMCS.
        unsafe { Self::set_rip(next_rip) };
    }

    /// Reads `VMCS_CTRL_EPT_POINTER` as a [`Cr3`].
    ///
    /// # Safety
    /// Caller must execute in Intel VMX root operation with an active current VMCS.
    #[inline]
    pub unsafe fn slat_cr3() -> Cr3 {
        // SAFETY: Caller guarantees VMX root operation with an active current VMCS.
        unsafe { Self::vmread_as::<Cr3>(VMCS_CTRL_EPT_POINTER) }
    }

    /// Writes `VMCS_CTRL_EPT_POINTER`.
    ///
    /// # Safety
    /// Caller must execute in Intel VMX root operation with an active current VMCS, and `cr3` must
    /// encode a valid EPT pointer referencing live, properly aligned EPT tables.
    #[inline]
    pub unsafe fn set_slat_cr3(cr3: Cr3) {
        // SAFETY: Caller guarantees VMX root operation and a valid EPTP value.
        unsafe { Self::vmwrite_as(VMCS_CTRL_EPT_POINTER, cr3) };
    }

    /// No-op on Intel VT-x for a pure EPT root switch (`HYPERV <-> SHADOW`).
    ///
    /// Intel EPT guest-physical translations, combined mappings, and paging-structure caches are
    /// tagged by `EPTP[51:12]` (`EP4TA`, Intel SDM Vol. 3C §29.3.2), so switching
    /// `VMCS_CTRL_EPT_POINTER` between two unmodified EPT hierarchies with distinct PML4 physical
    /// frames requires zero `INVEPT` instructions.
    ///
    /// Lock-free and allocation-free (issues zero VMX instructions).
    ///
    /// # Safety
    /// Caller must only omit `INVEPT` on a pure switch between distinct, unmodified EPT roots
    /// (any prior mutation to `HYPERV` or `SHADOW` must have already been flushed).
    #[inline]
    pub unsafe fn flush_slat_on_root_switch() {
        let _ = Self::plan_slat_root_switch();
    }

    /// Flushes cached EPT translations for a single mutated EPT root (`root`) on the current
    /// logical processor (e.g., `SHADOW` after a `stay_in_shadow` page-split execute grant).
    ///
    /// Uses `INVEPT SingleContext(root)` when `IA32_VMX_EPT_VPID_CAP` (`0x48C`) bit 25 was
    /// advertised during [`Self::init`] and `root.raw() != 0`, falling back to `INVEPT AllContext`
    /// (all-zero descriptor) otherwise.
    ///
    /// Lock-free and allocation-free (never executes `VMREAD`); safe to call from host IDT\[2\]
    /// NMI context when hardware preconditions hold.
    ///
    /// # Safety
    /// - Caller must execute in Intel VMX root operation at CPL 0 strictly after [`Self::init`]
    ///   on a CPU supporting the selected `INVEPT` invalidation type (single-context when bit 25
    ///   is set and `root.raw() != 0`, all-context fallback otherwise).
    /// - When `root.raw() != 0`, `root` must encode a valid hardware EPTP for single-context
    ///   `INVEPT`.
    #[inline]
    pub unsafe fn flush_slat_single(root: Cr3) {
        Self::flush_slat_single_with(root, |invept_type, desc| {
            // SAFETY: Caller guarantees Intel VMX root operation at CPL 0 with INVEPT support
            // matching the probed `IA32_VMX_EPT_VPID_CAP` capability and a valid EPTP descriptor.
            unsafe { Self::invept(invept_type, desc) };
        });
    }

    /// Flushes cached EPT translations across both `HYPERV` and `SHADOW` roots on the current
    /// logical processor (used after SLAT table mutations and on cross-CPU NMI shootdowns).
    ///
    /// Uses single-context `INVEPT` for `slat::cr3::hyperv()` and (when published and distinct)
    /// `slat::cr3::shadow()` when `IA32_VMX_EPT_VPID_CAP` (`0x48C`) bit 25 was advertised during
    /// [`Self::init`], falling back to all-context `INVEPT` when unsupported or before
    /// `slat::cr3::HYPERV` is published.
    ///
    /// Lock-free and allocation-free (never executes `VMREAD`); safe to call from host IDT\[2\]
    /// NMI context when hardware preconditions hold.
    ///
    /// # Safety
    /// - Caller must execute in Intel VMX root operation at CPL 0 strictly after [`Self::init`]
    ///   on a CPU supporting the selected `INVEPT` invalidation type (single-context when bit 25
    ///   is set, all-context fallback otherwise).
    /// - When `slat::cr3::hyperv()` (and optionally `slat::cr3::shadow()`) is non-zero, it must
    ///   encode a valid hardware EPTP for single-context `INVEPT`.
    #[inline]
    pub unsafe fn flush_slat_both() {
        Self::flush_slat_both_with(
            crate::slat::cr3::hyperv(),
            crate::slat::cr3::shadow(),
            |invept_type, desc| {
                // SAFETY: Caller guarantees Intel VMX root operation at CPL 0 with INVEPT support
                // matching the probed `IA32_VMX_EPT_VPID_CAP` capability and valid EPTP descriptors.
                unsafe { Self::invept(invept_type, desc) };
            },
        );
    }

    /// Zero-argument compatibility alias for [`Self::flush_slat_both`].
    ///
    /// # Safety
    /// Uphold [`Self::flush_slat_both`] preconditions.
    #[inline]
    pub unsafe fn flush_slat_cache() {
        // SAFETY: Preconditions match `Self::flush_slat_both`.
        unsafe { Self::flush_slat_both() };
    }

    /// Reads and decodes the current EPT violation from `VMCS_EXIT_QUALIFICATION` and
    /// `VMCS_GUEST_PHYSICAL_ADDRESS`.
    ///
    /// # Safety
    /// Caller must execute in Intel VMX root operation on an EPT-violation VMEXIT.
    #[inline]
    pub unsafe fn slat_violation() -> SlatViolation {
        // SAFETY: Caller guarantees VMX root context on an EPT-violation VMEXIT.
        let qual =
            unsafe { Self::vmread_as::<VmxExitQualificationEptViolation>(VMCS_EXIT_QUALIFICATION) };
        // SAFETY: Caller guarantees VMX root context on an EPT-violation VMEXIT.
        let gpa = unsafe { Self::vmread(VMCS_GUEST_PHYSICAL_ADDRESS) };
        Self::decode_slat_violation(gpa, qual)
    }

    /// Reads `VMCS_EXIT_REASON` (and conditionally `VMCS_VMEXIT_INTERRUPTION_INFORMATION`)
    /// and classifies the normalized [`ExitReason`].
    ///
    /// # Safety
    /// Caller must execute in Intel VMX root operation on an active VMEXIT.
    #[inline]
    pub unsafe fn exit_reason() -> ExitReason {
        // SAFETY: Caller guarantees VMX root VMEXIT context with an active current VMCS.
        let raw_reason = unsafe { Self::vmread(VMCS_EXIT_REASON) };
        Self::decode_exit_reason_with(raw_reason, || {
            // SAFETY: Caller guarantees VMX root VMEXIT context with an active current VMCS.
            unsafe {
                Self::vmread_as::<VmexitInterruptInformation>(VMCS_VMEXIT_INTERRUPTION_INFORMATION)
            }
        })
    }
}

impl ArchBackend for Intel {
    type SlatPte = EptPte;
    type SlatPde = EptPde;
    type SlatPde2Mb = EptPde2Mb;
    type SlatPdpte = EptPdpte;
    type SlatPdpte1Gb = EptPdpte1Gb;
    type SlatPml4e = EptPml4e;

    #[inline]
    unsafe fn init(bi: &BootInfo) {
        // SAFETY: Preconditions match `ArchBackend::init`.
        unsafe { Intel::init(bi) };
    }

    #[inline]
    unsafe fn guest_regs(a1: u64, a2: u64) -> GuestRegs {
        // SAFETY: Preconditions match `ArchBackend::guest_regs`.
        unsafe { Intel::guest_regs(a1, a2) }
    }

    #[inline]
    unsafe fn set_guest_regs(a1: u64, a2: u64, regs: &GuestRegs) {
        // SAFETY: Preconditions match `ArchBackend::set_guest_regs`.
        unsafe { Intel::set_guest_regs(a1, a2, regs) };
    }

    #[inline]
    unsafe fn guest_cr3() -> Cr3 {
        // SAFETY: Preconditions match `ArchBackend::guest_cr3`.
        unsafe { Intel::guest_cr3() }
    }

    #[inline]
    unsafe fn guest_cpl() -> u8 {
        // SAFETY: Preconditions match `ArchBackend::guest_cpl`.
        unsafe { Intel::guest_cpl() }
    }

    #[inline]
    unsafe fn rip() -> u64 {
        // SAFETY: Preconditions match `ArchBackend::rip`.
        unsafe { Intel::rip() }
    }

    #[inline]
    unsafe fn set_rip(val: u64) {
        // SAFETY: Preconditions match `ArchBackend::set_rip`.
        unsafe { Intel::set_rip(val) };
    }

    #[inline]
    unsafe fn advance_rip() {
        // SAFETY: Preconditions match `ArchBackend::advance_rip`.
        unsafe { Intel::advance_rip() };
    }

    #[inline]
    unsafe fn exit_reason() -> ExitReason {
        // SAFETY: Preconditions match `ArchBackend::exit_reason`.
        unsafe { Intel::exit_reason() }
    }

    #[inline]
    fn slat_init_split_pte(pte: &mut Self::SlatPte, large: Self::SlatPde2Mb, idx: u64) {
        Intel::slat_init_split_pte(pte, large, idx);
    }

    #[inline]
    fn slat_init_split_pde(pde: &mut Self::SlatPde2Mb, large: Self::SlatPdpte1Gb, idx: u64) {
        Intel::slat_init_split_pde(pde, large, idx);
    }

    #[inline]
    fn slat_set_table_pde(entry: &mut Self::SlatPde, child_pfn: u64) {
        Intel::slat_set_table_pde(entry, child_pfn);
    }

    #[inline]
    fn slat_set_table_pdpte(entry: &mut Self::SlatPdpte, child_pfn: u64) {
        Intel::slat_set_table_pdpte(entry, child_pfn);
    }

    #[inline]
    fn slat_init_merge_pde(large: &mut Self::SlatPde2Mb, pte: Self::SlatPte) {
        Intel::slat_init_merge_pde(large, pte);
    }

    #[inline]
    unsafe fn slat_cr3() -> Cr3 {
        // SAFETY: Preconditions match `ArchBackend::slat_cr3`.
        unsafe { Intel::slat_cr3() }
    }

    #[inline]
    unsafe fn set_slat_cr3(cr3: Cr3) {
        // SAFETY: Preconditions match `ArchBackend::set_slat_cr3`.
        unsafe { Intel::set_slat_cr3(cr3) };
    }

    #[inline]
    unsafe fn flush_slat_on_root_switch() {
        // SAFETY: Preconditions match `ArchBackend::flush_slat_on_root_switch`.
        unsafe { Intel::flush_slat_on_root_switch() };
    }

    #[inline]
    unsafe fn flush_slat_single(root: Cr3) {
        // SAFETY: Preconditions match `ArchBackend::flush_slat_single`.
        unsafe { Intel::flush_slat_single(root) };
    }

    #[inline]
    unsafe fn flush_slat_both() {
        // SAFETY: Preconditions match `ArchBackend::flush_slat_both`.
        unsafe { Intel::flush_slat_both() };
    }

    #[inline]
    unsafe fn flush_slat_cache() {
        // SAFETY: Preconditions match `ArchBackend::flush_slat_cache`.
        unsafe { Intel::flush_slat_cache() };
    }

    #[inline]
    unsafe fn slat_violation() -> SlatViolation {
        // SAFETY: Preconditions match `ArchBackend::slat_violation`.
        unsafe { Intel::slat_violation() }
    }
}

#[cfg(test)]
pub(crate) mod test_support {
    use super::*;
    use std::sync::{Mutex, MutexGuard};

    static INTEL_GLOBALS_TEST_LOCK: Mutex<()> = Mutex::new(());

    pub(crate) struct IntelGlobalsGuard {
        _lock: MutexGuard<'static, ()>,
    }

    impl IntelGlobalsGuard {
        pub(crate) fn acquire() -> Self {
            let lock = INTEL_GLOBALS_TEST_LOCK
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            assert!(
                !read_single_context_invept(),
                "SINGLE_CONTEXT_INVEPT must be false on fixture entry"
            );
            Self { _lock: lock }
        }
    }

    impl Drop for IntelGlobalsGuard {
        fn drop(&mut self) {
            // `Drop::drop` runs before `_lock` drops, keeping `SINGLE_CONTEXT_INVEPT` serialized
            // across normal exit and panic unwind.
            reset_single_context_invept();
        }
    }

    pub(in crate::arch) fn read_single_context_invept() -> bool {
        SINGLE_CONTEXT_INVEPT.load(Ordering::Acquire)
    }

    pub(in crate::arch) fn reset_single_context_invept() {
        SINGLE_CONTEXT_INVEPT.store(false, Ordering::Release);
    }
}
