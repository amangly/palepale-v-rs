//! Intel VT-x / EPT architecture backend.
//!
//! Reference sources:
//! - `reference-hyper-reV/hyperv-attachment/src/arch/intel.hpp`
//! - `reference-hyper-reV/hyperv-attachment/src/arch/intel_invept.asm`

use crate::arch::defs::{PagePerm, PhysAddr, SlatViolation};
use crate::arch::exit_reason::ExitReason;
use crate::arch::{ArchBackend, SlatEntry, SlatLargeEntry};
use ia32::cr::Cr3;
use ia32::ept::{EptPde, EptPde2Mb, EptPdpte, EptPdpte1Gb, EptPml4e, EptPte};
use ia32::vmx::{
    InterruptionType, InveptDescriptor, InveptType, VMCS_CTRL_EPT_POINTER, VMCS_EXIT_QUALIFICATION,
    VMCS_EXIT_REASON, VMCS_GUEST_CR3, VMCS_GUEST_PHYSICAL_ADDRESS, VMCS_GUEST_RIP, VMCS_GUEST_RSP,
    VMCS_VMEXIT_INSTRUCTION_LENGTH, VMCS_VMEXIT_INTERRUPTION_INFORMATION,
    VMX_EXIT_REASON_EPT_VIOLATION, VMX_EXIT_REASON_EXCEPTION_OR_NMI, VMX_EXIT_REASON_EXECUTE_CPUID,
    VmexitInterruptInformation, VmxExitQualificationEptViolation,
};
use shared::boot_info::BootInfo;
use shared::guest_regs::GuestRegs;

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
                    self.set_read_access((perm & PagePerm::READ) != PagePerm::NONE);
                    self.set_write_access((perm & PagePerm::WRITE) != PagePerm::NONE);
                    self.set_execute_access((perm & PagePerm::EXECUTE) != PagePerm::NONE);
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

    /// Updates only the EPT read/write/execute permission bits on `entry`.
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

    /// No-op on Intel VT-x (`intel.hpp:131`).
    ///
    /// # Safety
    /// Write-once attachment initialization contract: call during single-threaded initialization
    /// before VMEXIT handling begins.
    #[inline]
    pub unsafe fn init(_bi: &BootInfo) {}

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

    /// Reads `VMCS_GUEST_CR3`.
    ///
    /// # Safety
    /// Caller must execute in Intel VMX root operation with an active current VMCS.
    #[inline]
    pub unsafe fn guest_cr3() -> Cr3 {
        // SAFETY: Caller guarantees VMX root operation with an active current VMCS.
        unsafe { Self::vmread_as::<Cr3>(VMCS_GUEST_CR3) }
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

    /// Flushes all EPT-derived translations on the current logical processor (`INVEPT` all-context).
    ///
    /// Lock-free and allocation-free; safe to call from NMI context when preconditions hold.
    ///
    /// # Safety
    /// Caller must execute in Intel VMX root operation at CPL 0 on a CPU supporting all-context
    /// `INVEPT`.
    #[inline]
    pub unsafe fn flush_slat_cache() {
        let desc = InveptDescriptor::default();
        // SAFETY: Caller guarantees VMX root operation with all-context INVEPT support.
        unsafe { Self::invept(InveptType::AllContext, &desc) };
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
