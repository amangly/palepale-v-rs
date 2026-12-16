//! AMD-V / SVM / NPT architecture backend.
//!
//! Reference sources:
//! - `reference-hyper-reV/hyperv-attachment/src/arch/amd.hpp`
//! - `reference-hyper-reV/hyperv-attachment/src/arch/amd.cpp`

use crate::arch::amd_def::{
    NpfExitInfo, SVM_EXIT_REASON_CPUID, SVM_EXIT_REASON_NPF, SVM_EXIT_REASON_PHYSICAL_NMI,
    TlbControl, Vmcb,
};
use crate::arch::defs::{PagePerm, PhysAddr, SlatViolation};
use crate::arch::exit_reason::ExitReason;
use crate::arch::{ArchBackend, SlatEntry, SlatLargeEntry};
use crate::sync::SyncCell;
use core::mem::{align_of, size_of};
use core::ptr::{addr_of, addr_of_mut};
use core::sync::atomic::{AtomicBool, Ordering};
use ia32::cr::Cr3;
use ia32::paging::{Pde2Mb64, Pde64, Pdpte1Gb64, Pdpte64, Pml4e64, Pte64};
use shared::boot_info::BootInfo;
use shared::guest_regs::GuestRegs;

/// Total size of the executable VMCB-lookup gadget buffer (`amd.cpp:8`).
pub const VMCB_GADGET_SIZE: usize = 27;

/// Number of leading machine-code bytes copied verbatim from Hyper-V's VMEXIT handler (`amd.cpp:14`).
pub const VMCB_GADGET_PREFIX_LEN: usize = 23;

/// Offset inspected in Hyper-V's source snippet to determine if `rax` must be dereferenced (`amd.cpp:20`).
pub const VMCB_GADGET_DEREF_CHECK_OFFSET: usize = 25;

/// Minimum readable byte length required at `BootInfo::vmcb_gadget`.
pub const VMCB_GADGET_SRC_LEN: usize = VMCB_GADGET_DEREF_CHECK_OFFSET + 1;

/// Byte value at offset 25 indicating the gadget requires `mov rax, [rax]; ret`.
pub const VMCB_GADGET_DEREF_MARKER: u8 = 0x08;

/// Tail bytes emitted when `gadget[25] == 0x08`: `mov rax, [rax]; ret`.
pub const VMCB_GADGET_DEREF_RET: [u8; 4] = [0x48, 0x8B, 0x00, 0xC3];

/// Single-byte `ret` opcode emitted at offset 23 when `gadget[25] != 0x08`.
pub const VMCB_GADGET_PLAIN_RET: u8 = 0xC3;

/// Extended CPUID leaf reporting the maximum supported extended leaf in `EAX`.
pub const CPUID_EXT_MAX_LEAF: u32 = 0x8000_0000;

/// Extended CPUID feature-identifiers leaf (`ECX[2]` = `SVM`).
pub const CPUID_EXT_FEATURES_LEAF: u32 = 0x8000_0001;

/// AMD SVM feature-identification CPUID leaf (`EDX[6]` = `FlushByAsid`).
pub const CPUID_SVM_FEATURES_LEAF: u32 = 0x8000_000A;

/// `CPUID Fn8000_0001_ECX[2]`: Secure Virtual Machine (`SVM`) support bit.
pub const CPUID_EXT_FEATURES_ECX_SVM: u32 = 1u32 << 2;

/// `CPUID Fn8000_000A_EDX[6]`: `FlushByAsid` (TLB flush selectable by ASID) support bit.
pub const CPUID_SVM_FEATURES_EDX_FLUSH_BY_ASID: u32 = 1u32 << 6;

/// Register snapshot returned by a `CPUID` query (`EAX = leaf, ECX = 0`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct CpuidRegs {
    pub eax: u32,
    pub ebx: u32,
    pub ecx: u32,
    pub edx: u32,
}

/// Private executable-capable static wrapper holding the copied VMCB-lookup machine-code gadget
/// (mirrors the file-private `vmcb_gadget` array in `amd.cpp:10`).
///
/// Write-once contract: populated once during [`Amd::init`] before any VMEXIT executes;
/// thereafter its initialized executable bytes remain stable in the attachment's RWX
/// identity-mapped heap with no concurrent or subsequent writes.
#[repr(C)]
struct VmcbGadgetBuf(SyncCell<[u8; VMCB_GADGET_SIZE]>);

impl VmcbGadgetBuf {
    /// Creates a zero-initialized gadget buffer suitable for `const` static storage.
    const fn new() -> Self {
        Self(SyncCell::new([0u8; VMCB_GADGET_SIZE]))
    }

    /// Returns the raw pointer to the underlying 27-byte array (module-private).
    #[inline]
    const fn get(&self) -> *mut [u8; VMCB_GADGET_SIZE] {
        self.0.get()
    }
}

const _: () = {
    assert!(size_of::<VmcbGadgetBuf>() == VMCB_GADGET_SIZE);
    assert!(align_of::<VmcbGadgetBuf>() == 1);
    assert!(CPUID_EXT_MAX_LEAF == 0x8000_0000);
    assert!(CPUID_EXT_FEATURES_LEAF == 0x8000_0001);
    assert!(CPUID_SVM_FEATURES_LEAF == 0x8000_000A);
    assert!(CPUID_EXT_FEATURES_ECX_SVM == 0x0000_0004);
    assert!(CPUID_SVM_FEATURES_EDX_FLUSH_BY_ASID == 0x0000_0040);
    assert!(TlbControl::FLUSH_ENTIRE_TLB.0 == 0x01);
    assert!(TlbControl::FLUSH_GUEST_TLB_ENTRIES.0 == 0x03);
    assert!(TlbControl::FLUSH_GUEST_NON_GLOBAL_TLB_ENTRIES.0 == 0x07);
};

/// File-private AMD VMCB-lookup machine-code gadget populated once by [`Amd::init`] and
/// executed read-only by [`Amd::vmcb`].
static VMCB_GADGET: VmcbGadgetBuf = VmcbGadgetBuf::new();

/// Cached `CPUID Fn8000_000A_EDX[6]` (`FlushByAsid`) capability probed once during [`Amd::init`].
///
/// Defaults to `false` so any flush before [`Amd::init`] or on CPUs without `FlushByAsid` falls
/// back conservatively to [`TlbControl::FLUSH_ENTIRE_TLB`] (`0x01`). Published with
/// `Ordering::Release` during [`Amd::init`] and read lock-free/NMI-safe with `Ordering::Acquire`.
static FLUSH_BY_ASID: AtomicBool = AtomicBool::new(false);

/// Zero-sized AMD-V / SVM / NPT backend implementing [`ArchBackend`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Amd;

macro_rules! impl_amd_slat_entry {
    ($($ty:ty),+ $(,)?) => {
        $(
            impl SlatEntry<Amd> for $ty {
                #[inline]
                fn is_present(self) -> bool {
                    self.present()
                }

                #[inline]
                fn perm(self) -> PagePerm {
                    let mut perm = PagePerm::NONE;
                    if self.present() {
                        perm |= PagePerm::READ;
                    }
                    if self.write() {
                        perm |= PagePerm::WRITE;
                    }
                    if !self.execute_disable() {
                        perm |= PagePerm::EXECUTE;
                    }
                    perm
                }

                #[inline]
                fn set_perm(&mut self, perm: PagePerm) {
                    self.set_present((perm & PagePerm::READ) != PagePerm::NONE);
                    self.set_write((perm & PagePerm::WRITE) != PagePerm::NONE);
                    self.set_execute_disable((perm & PagePerm::EXECUTE) == PagePerm::NONE);
                }
            }
        )+
    };
}

macro_rules! impl_amd_slat_large {
    ($($ty:ty),+ $(,)?) => {
        $(
            impl SlatLargeEntry<Amd> for $ty {
                #[inline]
                fn is_large(self) -> bool {
                    self.large_page()
                }
            }
        )+
    };
}

impl_amd_slat_entry!(Pte64, Pde64, Pde2Mb64, Pdpte64, Pdpte1Gb64, Pml4e64,);

impl_amd_slat_large!(Pde64, Pde2Mb64, Pdpte64, Pdpte1Gb64);

impl Amd {
    /// Returns `true` when bit 0 (`present`) is set on an AMD NPT entry.
    #[inline]
    pub fn slat_is_present<E: SlatEntry<Self>>(entry: E) -> bool {
        E::is_present(entry)
    }

    /// Updates `present`, `write`, and inverted `execute_disable` bits on an AMD NPT entry.
    #[inline]
    pub fn slat_set_perm<E: SlatEntry<Self>>(entry: &mut E, perm: PagePerm) {
        E::set_perm(entry, perm);
    }

    /// Decodes `present`, `write`, and `!execute_disable` into [`PagePerm`].
    #[inline]
    pub fn slat_perm<E: SlatEntry<Self>>(entry: E) -> PagePerm {
        E::perm(entry)
    }

    /// Returns `true` when bit 7 (`large_page`) is set on an AMD NPT PDE/PDPTE.
    #[inline]
    pub fn slat_is_large<E: SlatLargeEntry<Self>>(entry: E) -> bool {
        E::is_large(entry)
    }

    /// Initializes a 4 KiB NPT PTE at sub-index `idx` when splitting a 2 MiB NPT PDE.
    ///
    /// Translates `pat` from `Pde2Mb64` bit 12 to `Pte64` bit 7.
    #[inline]
    pub const fn slat_init_split_pte(pte: &mut Pte64, large: Pde2Mb64, idx: u64) {
        let mut out = Pte64::new();
        out.set_execute_disable(large.execute_disable());
        out.set_present(large.present());
        out.set_write(large.write());
        out.set_supervisor(large.supervisor());
        out.set_page_level_write_through(large.page_level_write_through());
        out.set_page_level_cache_disable(large.page_level_cache_disable());
        out.set_global(large.global());
        out.set_pat(large.pat());
        out.set_protection_key(large.protection_key());
        out.set_accessed(large.accessed());
        out.set_dirty(large.dirty());
        out.set_page_frame_number((large.page_frame_number() << 9).wrapping_add(idx));
        *pte = out;
    }

    /// Initializes a 2 MiB NPT PDE at sub-index `idx` when splitting a 1 GiB NPT PDPTE.
    #[inline]
    pub const fn slat_init_split_pde(pde: &mut Pde2Mb64, large: Pdpte1Gb64, idx: u64) {
        let mut out = Pde2Mb64::new();
        out.set_execute_disable(large.execute_disable());
        out.set_present(large.present());
        out.set_write(large.write());
        out.set_supervisor(large.supervisor());
        out.set_page_level_write_through(large.page_level_write_through());
        out.set_page_level_cache_disable(large.page_level_cache_disable());
        out.set_global(large.global());
        out.set_pat(large.pat());
        out.set_protection_key(large.protection_key());
        out.set_accessed(large.accessed());
        out.set_dirty(large.dirty());
        out.set_page_frame_number((large.page_frame_number() << 9).wrapping_add(idx));
        out.set_large_page(true);
        *pde = out;
    }

    /// Rewrites `entry` as a non-leaf NPT PDE (`present | write | supervisor`) pointing to `child_pfn`.
    #[inline]
    pub const fn slat_set_table_pde(entry: &mut Pde64, child_pfn: u64) {
        let mut tmp = Pde64::new();
        tmp.set_present(true);
        tmp.set_write(true);
        tmp.set_supervisor(true);
        tmp.set_page_frame_number(child_pfn);
        *entry = tmp;
    }

    /// Rewrites `entry` as a non-leaf NPT PDPTE (`present | write | supervisor`) pointing to `child_pfn`.
    #[inline]
    pub const fn slat_set_table_pdpte(entry: &mut Pdpte64, child_pfn: u64) {
        let mut tmp = Pdpte64::new();
        tmp.set_present(true);
        tmp.set_write(true);
        tmp.set_supervisor(true);
        tmp.set_page_frame_number(child_pfn);
        *entry = tmp;
    }

    /// Initializes a 2 MiB NPT PDE when merging a contiguous 4 KiB NPT page table.
    ///
    /// Matches `amd.hpp`: `accessed` and `dirty` are cleared, and `pat` is translated from
    /// `Pte64` bit 7 to `Pde2Mb64` bit 12.
    #[inline]
    pub const fn slat_init_merge_pde(large: &mut Pde2Mb64, pte: Pte64) {
        let mut tmp = Pde2Mb64::new();
        tmp.set_execute_disable(pte.execute_disable());
        tmp.set_present(pte.present());
        tmp.set_write(pte.write());
        tmp.set_supervisor(pte.supervisor());
        tmp.set_page_level_write_through(pte.page_level_write_through());
        tmp.set_page_level_cache_disable(pte.page_level_cache_disable());
        tmp.set_global(pte.global());
        tmp.set_pat(pte.pat());
        tmp.set_protection_key(pte.protection_key());
        tmp.set_page_frame_number(pte.page_frame_number() >> 9);
        tmp.set_large_page(true);
        *large = tmp;
    }

    /// Pure builder for the 27-byte VMCB gadget buffer (`amd.cpp:12-33`).
    #[inline]
    pub const fn build_vmcb_gadget(src: &[u8; VMCB_GADGET_SRC_LEN]) -> [u8; VMCB_GADGET_SIZE] {
        let mut buf = [0u8; VMCB_GADGET_SIZE];
        let mut i = 0;
        while i < VMCB_GADGET_PREFIX_LEN {
            buf[i] = src[i];
            i += 1;
        }

        if src[VMCB_GADGET_DEREF_CHECK_OFFSET] == VMCB_GADGET_DEREF_MARKER {
            buf[23] = VMCB_GADGET_DEREF_RET[0];
            buf[24] = VMCB_GADGET_DEREF_RET[1];
            buf[25] = VMCB_GADGET_DEREF_RET[2];
            buf[26] = VMCB_GADGET_DEREF_RET[3];
        } else {
            buf[23] = VMCB_GADGET_PLAIN_RET;
        }

        buf
    }

    /// Reads prefix bytes `0..23` and marker byte `[25]` from `gadget` and writes the
    /// constructed 27-byte executable gadget into `dst`.
    ///
    /// # Safety
    /// - `gadget` must be non-null and valid for reading bytes `0..23` and byte `25`
    ///   (all within a single live allocation of at least [`VMCB_GADGET_SRC_LEN`] bytes)
    ///   without data races.
    /// - `dst` must be non-null, valid for writing [`VMCB_GADGET_SIZE`] (27) bytes, and
    ///   exclusively accessible for the duration of the write (no concurrent reads, writes, or
    ///   instruction fetches from `dst`).
    #[inline]
    pub unsafe fn write_vmcb_gadget(dst: *mut [u8; VMCB_GADGET_SIZE], gadget: *const u8) {
        let mut src = [0u8; VMCB_GADGET_SRC_LEN];
        // SAFETY: Caller guarantees `gadget` is valid for reading prefix `0..23` and byte `25`.
        unsafe {
            core::ptr::copy_nonoverlapping(gadget, src.as_mut_ptr(), VMCB_GADGET_PREFIX_LEN);
            src[VMCB_GADGET_DEREF_CHECK_OFFSET] = gadget.add(VMCB_GADGET_DEREF_CHECK_OFFSET).read();
        }
        let built = Self::build_vmcb_gadget(&src);
        // SAFETY: Caller guarantees `dst` is exclusively writable for 27 bytes.
        unsafe { dst.write_volatile(built) };
    }

    /// Pure decoder for AMD Nested Page Fault (`NPF`) exit info (`amd.hpp:159-173`, hardened).
    ///
    /// Classifies `caused_by_translation` as `true` only when `EXITINFO1` indicates a nested
    /// page-level protection fault on the final guest-physical address translation without
    /// guest-page-table-walk or reserved-NPTE errors:
    /// - `present` (bit 0) == 1
    /// - `final_gpa_translation` (bit 32) == 1
    /// - `gpt_translation` (bit 33) == 0
    /// - `npte_reserved_set` (bit 3) == 0
    #[inline]
    pub const fn decode_slat_violation(gpa: PhysAddr, info: NpfExitInfo) -> SlatViolation {
        let mut access_bits = PagePerm::NONE.0;
        if info.present() {
            access_bits |= PagePerm::READ.0;
        }
        if info.write_access() {
            access_bits |= PagePerm::WRITE.0;
        }
        if info.execute_access() {
            access_bits |= PagePerm::EXECUTE.0;
        }

        let caused_by_translation = info.present()
            && info.final_gpa_translation()
            && !info.gpt_translation()
            && !info.npte_reserved_set();

        SlatViolation {
            gpa,
            access: PagePerm(access_bits),
            caused_by_translation,
        }
    }

    /// Executes `CPUID` with `EAX = leaf` and `ECX = 0` on `x86_64` hardware.
    #[inline]
    pub fn cpuid(leaf: u32) -> CpuidRegs {
        #[cfg(all(target_arch = "x86_64", not(miri)))]
        {
            let res = core::arch::x86_64::__cpuid(leaf);
            CpuidRegs {
                eax: res.eax,
                ebx: res.ebx,
                ecx: res.ecx,
                edx: res.edx,
            }
        }
        #[cfg(not(all(target_arch = "x86_64", not(miri))))]
        {
            let _ = leaf;
            unreachable!("Amd::cpuid requires x86_64 hardware and is unavailable under Miri")
        }
    }

    /// Pure decoder for `CPUID Fn8000_000A_EDX[6]` (`FlushByAsid`).
    #[inline]
    pub const fn decode_flush_by_asid(svm_features_edx: u32) -> bool {
        (svm_features_edx & CPUID_SVM_FEATURES_EDX_FLUSH_BY_ASID) != 0
    }

    /// Probes `CPUID Fn8000_000A_EDX[6]` (`FlushByAsid`) through an injectable CPUID callback.
    ///
    /// Verifies `CPUID Fn8000_0000_EAX >= 0x8000_000A` and `CPUID Fn8000_0001_ECX[2]` (`SVM`)
    /// before reading `Fn8000_000A` (per AMD APM Vol. 3 Appendix E.4.17, `Fn8000_000A` is
    /// reserved when SVM is unsupported).
    #[inline]
    pub fn probe_flush_by_asid_with<F>(mut read_cpuid: F) -> bool
    where
        F: FnMut(u32) -> CpuidRegs,
    {
        if read_cpuid(CPUID_EXT_MAX_LEAF).eax < CPUID_SVM_FEATURES_LEAF {
            return false;
        }
        if (read_cpuid(CPUID_EXT_FEATURES_LEAF).ecx & CPUID_EXT_FEATURES_ECX_SVM) == 0 {
            return false;
        }
        Self::decode_flush_by_asid(read_cpuid(CPUID_SVM_FEATURES_LEAF).edx)
    }

    /// Selects the VMCB `TLB_CONTROL` value for SLAT invalidation from `FlushByAsid` support.
    ///
    /// Uses [`TlbControl::FLUSH_GUEST_TLB_ENTRIES`] (`0x03`, flushes this guest's ASID including
    /// global entries) when supported, falling back to [`TlbControl::FLUSH_ENTIRE_TLB`] (`0x01`).
    /// Never uses [`TlbControl::FLUSH_GUEST_NON_GLOBAL_TLB_ENTRIES`] (`0x07`), which would retain
    /// stale global guest kernel TLB entries.
    #[inline]
    pub const fn select_tlb_control(flush_by_asid: bool) -> TlbControl {
        if flush_by_asid {
            TlbControl::FLUSH_GUEST_TLB_ENTRIES
        } else {
            TlbControl::FLUSH_ENTIRE_TLB
        }
    }

    /// Returns the cached `FlushByAsid` capability probed once by [`Self::init`].
    ///
    /// Lock-free and allocation-free (NMI-safe).
    #[inline]
    pub fn flush_by_asid_supported() -> bool {
        FLUSH_BY_ASID.load(Ordering::Acquire)
    }

    /// Returns the active VMCB `TLB_CONTROL` value selected from the cached `FlushByAsid` probe.
    ///
    /// Lock-free and allocation-free (NMI-safe).
    #[inline]
    pub fn tlb_flush_control() -> TlbControl {
        Self::select_tlb_control(Self::flush_by_asid_supported())
    }

    /// Pure decoder for AMD SVM `vmexit_reason` (`amd.hpp:175-184`).
    #[inline]
    pub const fn decode_exit_reason(vmexit_reason: u64) -> ExitReason {
        match vmexit_reason {
            SVM_EXIT_REASON_CPUID => ExitReason::Cpuid,
            SVM_EXIT_REASON_NPF => ExitReason::SlatViolation,
            SVM_EXIT_REASON_PHYSICAL_NMI => ExitReason::Nmi,
            _ => ExitReason::Unknown,
        }
    }

    /// Reads guest GPRs from Hyper-V's `a2` slot and overlays `rax`/`rsp` from `vmcb`.
    ///
    /// # Safety
    /// - `vmcb` must be non-null, 8-byte-aligned, and point to a live [`Vmcb`] allocation whose
    ///   `save_state.rax` and `save_state.rsp` fields are initialized and readable without data
    ///   races (no concurrent writes and no conflicting live `&mut` references) for the duration
    ///   of the call.
    /// - `a2` must be non-null, 8-byte-aligned, and point to a live, initialized `*const GuestRegs`
    ///   slot that is readable, race-free (no concurrent writes or conflicting live `&mut`
    ///   references), and stable for the duration of the call.
    /// - The inner `*const GuestRegs` must be non-null, 8-byte-aligned, live, initialized, and
    ///   readable without data races (no concurrent writes or conflicting live `&mut` references)
    ///   for the duration of the call.
    #[inline]
    pub unsafe fn guest_regs_from_vmcb(
        vmcb: *const Vmcb,
        a2: *const *const GuestRegs,
    ) -> GuestRegs {
        // SAFETY: Caller guarantees both pointer levels in `a2` are live, aligned, initialized, and race-free.
        let inner = unsafe { a2.read_volatile() };
        // SAFETY: Caller guarantees `*a2` points to a live, initialized, aligned, race-free `GuestRegs`.
        let mut regs = unsafe { inner.read_volatile() };
        // SAFETY: Caller guarantees `vmcb` points to a live, aligned `Vmcb` with initialized `save_state.rax`.
        regs.rax = unsafe { addr_of!((*vmcb).save_state.rax).read_volatile() };
        // SAFETY: Caller guarantees `vmcb` points to a live, aligned `Vmcb` with initialized `save_state.rsp`.
        regs.rsp = unsafe { addr_of!((*vmcb).save_state.rsp).read_volatile() };
        regs
    }

    /// Writes `regs` to Hyper-V's `a2` slot and updates `save_state.rax` and `save_state.rsp` in `vmcb`.
    ///
    /// # Safety
    /// - `vmcb` must be non-null, 8-byte-aligned, and point to a live [`Vmcb`] allocation whose
    ///   `save_state.rax` and `save_state.rsp` fields are writable and exclusively accessible on
    ///   the current vCPU (no concurrent reads or writes and no conflicting live Rust `&`/`&mut`
    ///   references) for the duration of the call.
    /// - `a2` must be non-null, 8-byte-aligned, and point to a live, initialized `*mut GuestRegs`
    ///   slot that is readable, race-free (no concurrent writes or conflicting live `&mut`
    ///   references), and stable for the duration of the call.
    /// - The inner `*mut GuestRegs` must be non-null, 8-byte-aligned, live, writable, and
    ///   exclusively accessible on the current vCPU (no concurrent reads or writes and no
    ///   conflicting live Rust `&`/`&mut` references) for the duration of the call.
    /// - `regs` must not alias or overlap (even on the same thread) with either the written inner
    ///   `*mut GuestRegs` storage or `vmcb`'s written fields (`save_state.rax`, `save_state.rsp`).
    #[inline]
    pub unsafe fn set_guest_regs_in_vmcb(
        vmcb: *mut Vmcb,
        a2: *const *mut GuestRegs,
        regs: &GuestRegs,
    ) {
        // SAFETY: Caller guarantees `a2` points to a live, initialized, aligned, race-free slot.
        let inner = unsafe { a2.read_volatile() };
        // SAFETY: Caller guarantees `*a2` is live, aligned, writable, exclusively accessible, and
        // does not alias `regs`.
        unsafe { inner.write_volatile(*regs) };
        // SAFETY: Caller guarantees `vmcb` is live, aligned, exclusively writable at `save_state.rax`,
        // and does not alias `regs`.
        unsafe { addr_of_mut!((*vmcb).save_state.rax).write_volatile(regs.rax) };
        // SAFETY: Caller guarantees `vmcb` is live, aligned, exclusively writable at `save_state.rsp`,
        // and does not alias `regs`.
        unsafe { addr_of_mut!((*vmcb).save_state.rsp).write_volatile(regs.rsp) };
    }

    /// Reads `save_state.rip` from `vmcb` via raw volatile access.
    ///
    /// # Safety
    /// `vmcb` must be non-null, 8-byte-aligned, and point to a live [`Vmcb`] allocation whose
    /// `save_state.rip` field is initialized and readable without data races (no concurrent writes
    /// and no conflicting live `&mut` references) for the duration of the call.
    #[inline]
    pub unsafe fn rip_from_vmcb(vmcb: *const Vmcb) -> u64 {
        // SAFETY: Caller guarantees `vmcb` is live, aligned, and initialized/race-free at `save_state.rip`.
        unsafe { addr_of!((*vmcb).save_state.rip).read_volatile() }
    }

    /// Writes `save_state.rip` in `vmcb` via raw volatile access.
    ///
    /// # Safety
    /// `vmcb` must be non-null, 8-byte-aligned, and point to a live [`Vmcb`] allocation whose
    /// `save_state.rip` field is writable and exclusively accessible on the current vCPU (no
    /// concurrent reads or writes and no conflicting live Rust `&`/`&mut` references) for the
    /// duration of the call.
    #[inline]
    pub unsafe fn set_rip_in_vmcb(vmcb: *mut Vmcb, val: u64) {
        // SAFETY: Caller guarantees `vmcb` is live, aligned, and exclusively writable at `save_state.rip`.
        unsafe { addr_of_mut!((*vmcb).save_state.rip).write_volatile(val) };
    }

    /// Copies `control.next_rip` to `save_state.rip` in `vmcb` via raw volatile accesses.
    ///
    /// # Safety
    /// - `vmcb` must be non-null, 8-byte-aligned, and point to a live [`Vmcb`] allocation for the
    ///   duration of the call.
    /// - `control.next_rip` must be initialized and readable without data races (no concurrent
    ///   writes and no conflicting live `&mut` references).
    /// - `save_state.rip` must be writable and exclusively accessible on the current vCPU (no
    ///   concurrent reads or writes and no conflicting live Rust `&`/`&mut` references).
    #[inline]
    pub unsafe fn advance_rip_in_vmcb(vmcb: *mut Vmcb) {
        // SAFETY: Caller guarantees `vmcb` is live, aligned, and initialized/race-free at `control.next_rip`.
        let next_rip = unsafe { addr_of!((*vmcb).control.next_rip).read_volatile() };
        // SAFETY: Caller guarantees `vmcb` is live, aligned, and exclusively writable at `save_state.rip`.
        unsafe { addr_of_mut!((*vmcb).save_state.rip).write_volatile(next_rip) };
    }

    /// Reads `save_state.cr3` from `vmcb` as a [`Cr3`].
    ///
    /// # Safety
    /// `vmcb` must be non-null, 8-byte-aligned, and point to a live [`Vmcb`] allocation whose
    /// `save_state.cr3` field is initialized and readable without data races (no concurrent writes
    /// and no conflicting live `&mut` references) for the duration of the call.
    #[inline]
    pub unsafe fn guest_cr3_from_vmcb(vmcb: *const Vmcb) -> Cr3 {
        // SAFETY: Caller guarantees `vmcb` is live, aligned, and initialized/race-free at `save_state.cr3`.
        Cr3::from_raw(unsafe { addr_of!((*vmcb).save_state.cr3).read_volatile() })
    }

    /// Reads `save_state.cpl` (`0..=3`) from `vmcb` via raw volatile access.
    ///
    /// # Safety
    /// `vmcb` must be non-null, 8-byte-aligned, and point to a live [`Vmcb`] allocation whose
    /// `save_state.cpl` field is initialized and readable without data races (no concurrent writes
    /// and no conflicting live `&mut` references) for the duration of the call.
    #[inline]
    pub unsafe fn guest_cpl_from_vmcb(vmcb: *const Vmcb) -> u8 {
        // SAFETY: Caller guarantees `vmcb` is live, aligned, and initialized/race-free at `save_state.cpl`.
        (unsafe { addr_of!((*vmcb).save_state.cpl).read_volatile() }) & 0x3
    }

    /// Reads `control.nested_cr3` from `vmcb`.
    ///
    /// # Safety
    /// `vmcb` must be non-null, 8-byte-aligned, and point to a live [`Vmcb`] allocation whose
    /// `control.nested_cr3` field is initialized and readable without data races (no concurrent
    /// writes and no conflicting live `&mut` references) for the duration of the call.
    #[inline]
    pub unsafe fn slat_cr3_from_vmcb(vmcb: *const Vmcb) -> Cr3 {
        // SAFETY: Caller guarantees `vmcb` is live, aligned, and initialized/race-free at `control.nested_cr3`.
        unsafe { addr_of!((*vmcb).control.nested_cr3).read_volatile() }
    }

    /// Writes `control.nested_cr3` and clears `control.clean.nested_paging` (bit 4) in `vmcb`.
    ///
    /// # Safety
    /// - `vmcb` must be non-null, 8-byte-aligned, and point to a live [`Vmcb`] allocation for the
    ///   duration of the call.
    /// - `control.clean` must be initialized (this function performs a volatile read-modify-write
    ///   of `control.clean`), and both `control.nested_cr3` and `control.clean` must be
    ///   readable/writable and exclusively accessible on the current vCPU (no concurrent reads or
    ///   writes and no conflicting live Rust `&`/`&mut` references).
    /// - For hardware SVM execution, `cr3` must reference valid, live NPT tables.
    #[inline]
    pub unsafe fn set_slat_cr3_in_vmcb(vmcb: *mut Vmcb, cr3: Cr3) {
        // SAFETY: Caller guarantees `vmcb` is live, aligned, and exclusively writable at `control.nested_cr3`.
        unsafe { addr_of_mut!((*vmcb).control.nested_cr3).write_volatile(cr3) };
        // SAFETY: `vmcb` points to a live, aligned `Vmcb`, so projecting `control.clean` is in bounds.
        let clean_ptr = unsafe { addr_of_mut!((*vmcb).control.clean) };
        // SAFETY: Caller guarantees `control.clean` is initialized and exclusively accessible.
        let mut clean = unsafe { clean_ptr.read_volatile() };
        clean.set_nested_paging(false);
        // SAFETY: Caller guarantees `control.clean` is exclusively writable.
        unsafe { clean_ptr.write_volatile(clean) };
    }

    /// Writes `tlb_control` to `vmcb.control.tlb_control` without downgrading an already-pending
    /// [`TlbControl::FLUSH_ENTIRE_TLB`] (`0x01`).
    ///
    /// Lock-free and allocation-free.
    ///
    /// # Safety
    /// `vmcb` must be non-null, 8-byte-aligned, and point to a live [`Vmcb`] allocation whose
    /// `control.tlb_control` field is initialized, readable/writable, and exclusively accessible
    /// on the current vCPU (no concurrent reads or writes and no conflicting live Rust `&`/`&mut`
    /// references) for the duration of the call.
    #[inline]
    pub unsafe fn flush_slat_cache_in_vmcb_with(vmcb: *mut Vmcb, tlb_control: TlbControl) {
        // SAFETY: `vmcb` points to a live, aligned `Vmcb`, so projecting `control.tlb_control` is in bounds.
        let tlb_ptr = unsafe { addr_of_mut!((*vmcb).control.tlb_control) };
        // SAFETY: Caller guarantees `control.tlb_control` is initialized and exclusively accessible.
        let current = unsafe { tlb_ptr.read_volatile() };
        if current != TlbControl::FLUSH_ENTIRE_TLB {
            // SAFETY: Caller guarantees `control.tlb_control` is exclusively writable.
            unsafe { tlb_ptr.write_volatile(tlb_control) };
        }
    }

    /// Requests a SLAT/TLB flush in `vmcb` using [`Self::tlb_flush_control`]
    /// (`FLUSH_GUEST_TLB_ENTRIES` `0x03` when `FlushByAsid` is supported, else
    /// `FLUSH_ENTIRE_TLB` `0x01`), without downgrading an already-pending `FLUSH_ENTIRE_TLB`.
    ///
    /// Lock-free and allocation-free.
    ///
    /// # Safety
    /// Same preconditions as [`Self::flush_slat_cache_in_vmcb_with`].
    #[inline]
    pub unsafe fn flush_slat_cache_in_vmcb(vmcb: *mut Vmcb) {
        // SAFETY: Caller guarantees `vmcb` is live, aligned, initialized, and exclusively accessible
        // at `control.tlb_control`.
        unsafe { Self::flush_slat_cache_in_vmcb_with(vmcb, Self::tlb_flush_control()) };
    }

    /// Requests a guest TLB flush in `vmcb` for a pure `nested_cr3` switch (`HYPERV <-> SHADOW`).
    ///
    /// AMD SVM TLB entries are tagged by `ASID` rather than `nested_cr3`, so switching `nested_cr3`
    /// must still flush the guest's TLB (`0x03` when `FlushByAsid` is supported, else `0x01`,
    /// preserving any already-pending `0x01`).
    ///
    /// # Safety
    /// Same preconditions as [`Self::flush_slat_cache_in_vmcb`].
    #[inline]
    pub unsafe fn flush_slat_on_root_switch_in_vmcb(vmcb: *mut Vmcb) {
        // SAFETY: Preconditions match `Self::flush_slat_cache_in_vmcb`.
        unsafe { Self::flush_slat_cache_in_vmcb(vmcb) };
    }

    /// Requests a guest TLB flush in `vmcb` after mutating a single NPT root (`_root`).
    ///
    /// AMD SVM `TLB_CONTROL` invalidates by guest `ASID` rather than `nested_cr3`, so single-root
    /// invalidation performs the same `0x03` / `0x01`-fallback guest TLB flush.
    ///
    /// # Safety
    /// Same preconditions as [`Self::flush_slat_cache_in_vmcb`].
    #[inline]
    pub unsafe fn flush_slat_single_in_vmcb(vmcb: *mut Vmcb, _root: Cr3) {
        // SAFETY: Preconditions match `Self::flush_slat_cache_in_vmcb`.
        unsafe { Self::flush_slat_cache_in_vmcb(vmcb) };
    }

    /// Requests a guest TLB flush in `vmcb` across both NPT roots (mutations and NMI shootdowns).
    ///
    /// # Safety
    /// Same preconditions as [`Self::flush_slat_cache_in_vmcb`].
    #[inline]
    pub unsafe fn flush_slat_both_in_vmcb(vmcb: *mut Vmcb) {
        // SAFETY: Preconditions match `Self::flush_slat_cache_in_vmcb`.
        unsafe { Self::flush_slat_cache_in_vmcb(vmcb) };
    }

    /// Reads `control.first_exit_info` and `control.second_exit_info` from `vmcb` and decodes NPF.
    ///
    /// # Safety
    /// `vmcb` must be non-null, 8-byte-aligned, and point to a live [`Vmcb`] allocation whose
    /// `control.first_exit_info` and `control.second_exit_info` fields are initialized and
    /// readable without data races (no concurrent writes and no conflicting live `&mut`
    /// references) for the duration of the call.
    #[inline]
    pub unsafe fn slat_violation_from_vmcb(vmcb: *const Vmcb) -> SlatViolation {
        // SAFETY: Caller guarantees `vmcb` is live, aligned, and initialized/race-free at `control.first_exit_info`.
        let info =
            NpfExitInfo(unsafe { addr_of!((*vmcb).control.first_exit_info).read_volatile() });
        // SAFETY: Caller guarantees `vmcb` is live, aligned, and initialized/race-free at `control.second_exit_info`.
        let gpa = unsafe { addr_of!((*vmcb).control.second_exit_info).read_volatile() };
        Self::decode_slat_violation(gpa, info)
    }

    /// Reads `control.vmexit_reason` from `vmcb` and classifies the normalized [`ExitReason`].
    ///
    /// # Safety
    /// `vmcb` must be non-null, 8-byte-aligned, and point to a live [`Vmcb`] allocation whose
    /// `control.vmexit_reason` field is initialized and readable without data races (no concurrent
    /// writes and no conflicting live `&mut` references) for the duration of the call.
    #[inline]
    pub unsafe fn exit_reason_from_vmcb(vmcb: *const Vmcb) -> ExitReason {
        // SAFETY: Caller guarantees `vmcb` is live, aligned, and initialized/race-free at `control.vmexit_reason`.
        let reason = unsafe { addr_of!((*vmcb).control.vmexit_reason).read_volatile() };
        Self::decode_exit_reason(reason)
    }

    /// Injectable core of [`Self::init`]: copies and terminates Hyper-V's VMCB-lookup gadget from
    /// `bi.vmcb_gadget` into `VMCB_GADGET` and probes/caches `CPUID Fn8000_000A_EDX[6]`
    /// (`FlushByAsid`) via `read_cpuid`.
    ///
    /// # Safety
    /// Same write-once initialization and `bi.vmcb_gadget` preconditions as [`Self::init`].
    #[inline]
    pub unsafe fn init_with<F>(bi: &BootInfo, read_cpuid: F)
    where
        F: FnMut(u32) -> CpuidRegs,
    {
        // SAFETY: Caller guarantees write-once single-threaded init and readable source bytes at
        // `bi.vmcb_gadget`.
        unsafe { Self::write_vmcb_gadget(VMCB_GADGET.get(), bi.vmcb_gadget.cast_const()) };
        let flush_by_asid = Self::probe_flush_by_asid_with(read_cpuid);
        FLUSH_BY_ASID.store(flush_by_asid, Ordering::Release);
    }

    /// Copies and terminates Hyper-V's VMCB-lookup gadget from `bi.vmcb_gadget` into the
    /// file-private `VMCB_GADGET` buffer and probes/caches `CPUID Fn8000_000A_EDX[6]`
    /// (`FlushByAsid`) once for subsequent TLB flushes.
    ///
    /// # Safety
    /// - Write-once initialization: must be called at most once during single-threaded attachment
    ///   initialization, strictly before any VMEXIT or concurrent access invokes [`Self::vmcb`]
    ///   or [`Self::flush_slat_cache`] (no concurrent reads, executions, or writes to
    ///   `VMCB_GADGET` or `FLUSH_BY_ASID`).
    /// - Caller must execute on `x86_64` hardware (unavailable under Miri) for `CPUID`.
    /// - `bi.vmcb_gadget` must be non-null and valid for reading bytes `0..23` and byte `25`
    ///   within a single live allocation of at least [`VMCB_GADGET_SRC_LEN`] (26) bytes, with no
    ///   concurrent writes racing with the copy.
    /// - For subsequent [`Self::vmcb`] calls to be sound, those bytes must encode Hyper-V's valid
    ///   x86-64 Win64-ABI VMCB-lookup instruction sequence.
    #[inline]
    pub unsafe fn init(bi: &BootInfo) {
        // SAFETY: Caller guarantees write-once single-threaded init, `x86_64` hardware for
        // `CPUID`, and readable source bytes at `bi.vmcb_gadget`.
        unsafe { Self::init_with(bi, Self::cpuid) };
    }

    /// Invokes the copied machine-code gadget in the file-private `VMCB_GADGET` buffer to locate
    /// the current vCPU's [`Vmcb`].
    ///
    /// # Safety
    /// - [`Self::init`] must have completed once (happens-before this call), leaving `VMCB_GADGET`
    ///   with stable, initialized, executable Win64-ABI machine-code bytes and no concurrent or
    ///   subsequent writes racing with execution.
    /// - `VMCB_GADGET` must reside in executable memory (the attachment's RWX identity-mapped
    ///   heap) with instruction-cache coherency established after initialization.
    /// - Caller must execute on x86-64 hardware (unavailable under Miri) in AMD SVM host VMEXIT
    ///   context where Hyper-V's `GS`/register state expected by the gadget holds and the gadget
    ///   returns a valid pointer to the current vCPU's live [`Vmcb`].
    #[inline]
    pub unsafe fn vmcb() -> *mut Vmcb {
        #[cfg(all(target_arch = "x86_64", not(miri)))]
        {
            type VmcbGadgetFn = unsafe extern "win64" fn() -> *mut Vmcb;
            let fn_ptr = VMCB_GADGET.get().cast::<()>().cast_const();
            // SAFETY: Caller guarantees `VMCB_GADGET` holds stable, initialized, executable Win64
            // code with no concurrent writes.
            let gadget: VmcbGadgetFn = unsafe { core::mem::transmute(fn_ptr) };
            // SAFETY: Caller guarantees SVM host VMEXIT context matching the gadget's ABI.
            unsafe { gadget() }
        }
        #[cfg(not(all(target_arch = "x86_64", not(miri))))]
        {
            unreachable!("Amd::vmcb executes machine-code gadget and is unavailable under Miri")
        }
    }

    /// Reads the current vCPU's guest register snapshot (`a2` -> `**GuestRegs` + VMCB `rax`/`rsp`).
    ///
    /// # Safety
    /// - Uphold [`Self::vmcb`] preconditions.
    /// - `a2` must hold the host virtual address of a non-null, 8-byte-aligned, live, initialized,
    ///   readable `*const GuestRegs` slot (Hyper-V's `GuestRegs**`) that remains race-free (no
    ///   concurrent writes or conflicting live `&mut` references) and stable for the duration of
    ///   the call.
    /// - The inner `*const GuestRegs` must be non-null, 8-byte-aligned, live, initialized, and
    ///   readable without data races (no concurrent writes or conflicting live `&mut` references)
    ///   for the duration of the call.
    #[inline]
    pub unsafe fn guest_regs(_a1: u64, a2: u64) -> GuestRegs {
        let outer: *const *const GuestRegs = core::ptr::with_exposed_provenance(a2 as usize);
        // SAFETY: Caller guarantees SVM host VMEXIT context and initialized `VMCB_GADGET`.
        let vmcb = unsafe { Self::vmcb() };
        // SAFETY: Caller guarantees `vmcb` and both pointer levels of `a2` are live, initialized, and race-free.
        unsafe { Self::guest_regs_from_vmcb(vmcb.cast_const(), outer) }
    }

    /// Writes `regs` back to Hyper-V's saved guest register slot (`a2`) and VMCB `rax`/`rsp`.
    ///
    /// # Safety
    /// - Uphold [`Self::vmcb`] preconditions.
    /// - `a2` must hold the host virtual address of a non-null, 8-byte-aligned, live, initialized,
    ///   readable `*mut GuestRegs` slot (Hyper-V's `GuestRegs**`) that remains race-free (no
    ///   concurrent writes or conflicting live `&mut` references) and stable for the duration of
    ///   the call.
    /// - The inner `*mut GuestRegs` must be non-null, 8-byte-aligned, live, writable, and
    ///   exclusively accessible on the current vCPU (no concurrent reads or writes and no
    ///   conflicting live Rust `&`/`&mut` references) for the duration of the call.
    /// - `regs` must not alias or overlap (even on the same thread) with either the written inner
    ///   `*mut GuestRegs` storage or the current vCPU's `Vmcb` / written `Vmcb` fields
    ///   (`save_state.rax`, `save_state.rsp`).
    #[inline]
    pub unsafe fn set_guest_regs(_a1: u64, a2: u64, regs: &GuestRegs) {
        let outer: *const *mut GuestRegs = core::ptr::with_exposed_provenance(a2 as usize);
        // SAFETY: Caller guarantees SVM host VMEXIT context and initialized `VMCB_GADGET`.
        let vmcb = unsafe { Self::vmcb() };
        // SAFETY: Caller guarantees `vmcb` and `a2` are live, exclusively writable on this vCPU,
        // and do not alias `regs`.
        unsafe { Self::set_guest_regs_in_vmcb(vmcb, outer, regs) };
    }

    /// Reads `save_state.cr3` from the current vCPU's VMCB.
    ///
    /// # Safety
    /// Uphold [`Self::vmcb`] preconditions.
    #[inline]
    pub unsafe fn guest_cr3() -> Cr3 {
        // SAFETY: Caller guarantees SVM host VMEXIT context and initialized `VMCB_GADGET`.
        let vmcb = unsafe { Self::vmcb() };
        // SAFETY: `vmcb` points to the current vCPU's live VMCB.
        unsafe { Self::guest_cr3_from_vmcb(vmcb.cast_const()) }
    }

    /// Reads `save_state.cpl` (`0..=3`) from the current vCPU's VMCB.
    ///
    /// # Safety
    /// Uphold [`Self::vmcb`] preconditions.
    #[inline]
    pub unsafe fn guest_cpl() -> u8 {
        // SAFETY: Caller guarantees SVM host VMEXIT context and initialized `VMCB_GADGET`.
        let vmcb = unsafe { Self::vmcb() };
        // SAFETY: `vmcb` points to the current vCPU's live VMCB.
        unsafe { Self::guest_cpl_from_vmcb(vmcb.cast_const()) }
    }

    /// Reads `save_state.rip` from the current vCPU's VMCB.
    ///
    /// # Safety
    /// Uphold [`Self::vmcb`] preconditions.
    #[inline]
    pub unsafe fn rip() -> u64 {
        // SAFETY: Caller guarantees SVM host VMEXIT context and initialized `VMCB_GADGET`.
        let vmcb = unsafe { Self::vmcb() };
        // SAFETY: `vmcb` points to the current vCPU's live VMCB.
        unsafe { Self::rip_from_vmcb(vmcb.cast_const()) }
    }

    /// Writes `save_state.rip` in the current vCPU's VMCB.
    ///
    /// # Safety
    /// Uphold [`Self::vmcb`] preconditions.
    #[inline]
    pub unsafe fn set_rip(val: u64) {
        // SAFETY: Caller guarantees SVM host VMEXIT context and initialized `VMCB_GADGET`.
        let vmcb = unsafe { Self::vmcb() };
        // SAFETY: `vmcb` points to the current vCPU's live writable VMCB.
        unsafe { Self::set_rip_in_vmcb(vmcb, val) };
    }

    /// Advances `save_state.rip` to `control.next_rip` in the current vCPU's VMCB.
    ///
    /// # Safety
    /// Uphold [`Self::vmcb`] preconditions on a VMEXIT with valid `control.next_rip`.
    #[inline]
    pub unsafe fn advance_rip() {
        // SAFETY: Caller guarantees SVM host VMEXIT context and initialized `VMCB_GADGET`.
        let vmcb = unsafe { Self::vmcb() };
        // SAFETY: `vmcb` points to the current vCPU's live writable VMCB.
        unsafe { Self::advance_rip_in_vmcb(vmcb) };
    }

    /// Reads `control.nested_cr3` from the current vCPU's VMCB.
    ///
    /// # Safety
    /// Uphold [`Self::vmcb`] preconditions.
    #[inline]
    pub unsafe fn slat_cr3() -> Cr3 {
        // SAFETY: Caller guarantees SVM host VMEXIT context and initialized `VMCB_GADGET`.
        let vmcb = unsafe { Self::vmcb() };
        // SAFETY: `vmcb` points to the current vCPU's live VMCB.
        unsafe { Self::slat_cr3_from_vmcb(vmcb.cast_const()) }
    }

    /// Writes `control.nested_cr3` and clears `control.clean.nested_paging` in the current VMCB.
    ///
    /// # Safety
    /// Uphold [`Self::vmcb`] preconditions; `cr3` must point to valid NPT tables.
    #[inline]
    pub unsafe fn set_slat_cr3(cr3: Cr3) {
        // SAFETY: Caller guarantees SVM host VMEXIT context and valid NPT `cr3`.
        let vmcb = unsafe { Self::vmcb() };
        // SAFETY: `vmcb` points to the current vCPU's live writable VMCB.
        unsafe { Self::set_slat_cr3_in_vmcb(vmcb, cr3) };
    }

    /// Requests a guest TLB flush in the current vCPU's VMCB on a pure `nested_cr3` switch
    /// (`FLUSH_GUEST_TLB_ENTRIES` `0x03` when `FlushByAsid` was probed during [`Self::init`],
    /// else `FLUSH_ENTIRE_TLB` `0x01`, preserving any already-pending `0x01`).
    ///
    /// Unlike Intel EPT (`EPTP[51:12]` tagging), AMD SVM TLBs are tagged by `ASID`, so a pure
    /// `nested_cr3` switch must still flush the guest TLB on `VMRUN`.
    ///
    /// Lock-free and allocation-free.
    ///
    /// # Safety
    /// Uphold [`Self::vmcb`] and [`Self::flush_slat_on_root_switch_in_vmcb`] preconditions.
    #[inline]
    pub unsafe fn flush_slat_on_root_switch() {
        // SAFETY: Caller guarantees SVM host VMEXIT context and initialized `VMCB_GADGET`.
        let vmcb = unsafe { Self::vmcb() };
        // SAFETY: `vmcb` points to the current vCPU's live writable VMCB.
        unsafe { Self::flush_slat_on_root_switch_in_vmcb(vmcb) };
    }

    /// Requests a guest TLB flush in the current vCPU's VMCB after mutating a single NPT root
    /// (`root`).
    ///
    /// Lock-free and allocation-free; safe to call from NMI context when preconditions hold.
    ///
    /// # Safety
    /// Uphold [`Self::vmcb`] and [`Self::flush_slat_single_in_vmcb`] preconditions.
    #[inline]
    pub unsafe fn flush_slat_single(root: Cr3) {
        // SAFETY: Caller guarantees SVM host VMEXIT context and initialized `VMCB_GADGET`.
        let vmcb = unsafe { Self::vmcb() };
        // SAFETY: `vmcb` points to the current vCPU's live writable VMCB.
        unsafe { Self::flush_slat_single_in_vmcb(vmcb, root) };
    }

    /// Requests a SLAT/TLB flush in the current vCPU's VMCB across both NPT roots
    /// (`FLUSH_GUEST_TLB_ENTRIES` `0x03` when `FlushByAsid` was probed during [`Self::init`],
    /// else `FLUSH_ENTIRE_TLB` `0x01`), without downgrading an already-pending `FLUSH_ENTIRE_TLB`.
    ///
    /// Lock-free and allocation-free; safe to call from NMI context when preconditions hold.
    ///
    /// # Safety
    /// Uphold [`Self::vmcb`] and [`Self::flush_slat_both_in_vmcb`] preconditions.
    #[inline]
    pub unsafe fn flush_slat_both() {
        // SAFETY: Caller guarantees SVM host VMEXIT context and initialized `VMCB_GADGET`.
        let vmcb = unsafe { Self::vmcb() };
        // SAFETY: `vmcb` points to the current vCPU's live writable VMCB.
        unsafe { Self::flush_slat_both_in_vmcb(vmcb) };
    }

    /// Zero-argument compatibility alias for [`Self::flush_slat_both`].
    ///
    /// Lock-free and allocation-free; safe to call from NMI context when preconditions hold.
    ///
    /// # Safety
    /// Uphold [`Self::flush_slat_both`] preconditions.
    #[inline]
    pub unsafe fn flush_slat_cache() {
        // SAFETY: Preconditions match `Self::flush_slat_both`.
        unsafe { Self::flush_slat_both() };
    }

    /// Reads and decodes the current Nested Page Fault from `first_exit_info`/`second_exit_info`.
    ///
    /// # Safety
    /// Uphold [`Self::vmcb`] preconditions on an NPF VMEXIT.
    #[inline]
    pub unsafe fn slat_violation() -> SlatViolation {
        // SAFETY: Caller guarantees SVM host VMEXIT context on an NPF VMEXIT.
        let vmcb = unsafe { Self::vmcb() };
        // SAFETY: `vmcb` points to the current vCPU's live VMCB.
        unsafe { Self::slat_violation_from_vmcb(vmcb.cast_const()) }
    }

    /// Reads `control.vmexit_reason` from the current vCPU's VMCB and normalizes it.
    ///
    /// # Safety
    /// Uphold [`Self::vmcb`] preconditions on an active VMEXIT.
    #[inline]
    pub unsafe fn exit_reason() -> ExitReason {
        // SAFETY: Caller guarantees SVM host VMEXIT context and initialized `VMCB_GADGET`.
        let vmcb = unsafe { Self::vmcb() };
        // SAFETY: `vmcb` points to the current vCPU's live VMCB.
        unsafe { Self::exit_reason_from_vmcb(vmcb.cast_const()) }
    }
}

impl ArchBackend for Amd {
    type SlatPte = Pte64;
    type SlatPde = Pde64;
    type SlatPde2Mb = Pde2Mb64;
    type SlatPdpte = Pdpte64;
    type SlatPdpte1Gb = Pdpte1Gb64;
    type SlatPml4e = Pml4e64;

    #[inline]
    unsafe fn init(bi: &BootInfo) {
        // SAFETY: Preconditions match `ArchBackend::init`.
        unsafe { Amd::init(bi) };
    }

    #[inline]
    unsafe fn guest_regs(a1: u64, a2: u64) -> GuestRegs {
        // SAFETY: Preconditions match `ArchBackend::guest_regs`.
        unsafe { Amd::guest_regs(a1, a2) }
    }

    #[inline]
    unsafe fn set_guest_regs(a1: u64, a2: u64, regs: &GuestRegs) {
        // SAFETY: Preconditions match `ArchBackend::set_guest_regs`.
        unsafe { Amd::set_guest_regs(a1, a2, regs) };
    }

    #[inline]
    unsafe fn guest_cr3() -> Cr3 {
        // SAFETY: Preconditions match `ArchBackend::guest_cr3`.
        unsafe { Amd::guest_cr3() }
    }

    #[inline]
    unsafe fn guest_cpl() -> u8 {
        // SAFETY: Preconditions match `ArchBackend::guest_cpl`.
        unsafe { Amd::guest_cpl() }
    }

    #[inline]
    unsafe fn rip() -> u64 {
        // SAFETY: Preconditions match `ArchBackend::rip`.
        unsafe { Amd::rip() }
    }

    #[inline]
    unsafe fn set_rip(val: u64) {
        // SAFETY: Preconditions match `ArchBackend::set_rip`.
        unsafe { Amd::set_rip(val) };
    }

    #[inline]
    unsafe fn advance_rip() {
        // SAFETY: Preconditions match `ArchBackend::advance_rip`.
        unsafe { Amd::advance_rip() };
    }

    #[inline]
    unsafe fn exit_reason() -> ExitReason {
        // SAFETY: Preconditions match `ArchBackend::exit_reason`.
        unsafe { Amd::exit_reason() }
    }

    #[inline]
    fn slat_init_split_pte(pte: &mut Self::SlatPte, large: Self::SlatPde2Mb, idx: u64) {
        Amd::slat_init_split_pte(pte, large, idx);
    }

    #[inline]
    fn slat_init_split_pde(pde: &mut Self::SlatPde2Mb, large: Self::SlatPdpte1Gb, idx: u64) {
        Amd::slat_init_split_pde(pde, large, idx);
    }

    #[inline]
    fn slat_set_table_pde(entry: &mut Self::SlatPde, child_pfn: u64) {
        Amd::slat_set_table_pde(entry, child_pfn);
    }

    #[inline]
    fn slat_set_table_pdpte(entry: &mut Self::SlatPdpte, child_pfn: u64) {
        Amd::slat_set_table_pdpte(entry, child_pfn);
    }

    #[inline]
    fn slat_init_merge_pde(large: &mut Self::SlatPde2Mb, pte: Self::SlatPte) {
        Amd::slat_init_merge_pde(large, pte);
    }

    #[inline]
    unsafe fn slat_cr3() -> Cr3 {
        // SAFETY: Preconditions match `ArchBackend::slat_cr3`.
        unsafe { Amd::slat_cr3() }
    }

    #[inline]
    unsafe fn set_slat_cr3(cr3: Cr3) {
        // SAFETY: Preconditions match `ArchBackend::set_slat_cr3`.
        unsafe { Amd::set_slat_cr3(cr3) };
    }

    #[inline]
    unsafe fn flush_slat_on_root_switch() {
        // SAFETY: Preconditions match `ArchBackend::flush_slat_on_root_switch`.
        unsafe { Amd::flush_slat_on_root_switch() };
    }

    #[inline]
    unsafe fn flush_slat_single(root: Cr3) {
        // SAFETY: Preconditions match `ArchBackend::flush_slat_single`.
        unsafe { Amd::flush_slat_single(root) };
    }

    #[inline]
    unsafe fn flush_slat_both() {
        // SAFETY: Preconditions match `ArchBackend::flush_slat_both`.
        unsafe { Amd::flush_slat_both() };
    }

    #[inline]
    unsafe fn flush_slat_cache() {
        // SAFETY: Preconditions match `ArchBackend::flush_slat_cache`.
        unsafe { Amd::flush_slat_cache() };
    }

    #[inline]
    unsafe fn slat_violation() -> SlatViolation {
        // SAFETY: Preconditions match `ArchBackend::slat_violation`.
        unsafe { Amd::slat_violation() }
    }
}

#[cfg(test)]
pub(crate) mod test_support {
    use super::*;
    use std::sync::{Mutex, MutexGuard};

    static AMD_GLOBALS_TEST_LOCK: Mutex<()> = Mutex::new(());

    pub(crate) struct AmdGlobalsGuard {
        _lock: MutexGuard<'static, ()>,
    }

    impl AmdGlobalsGuard {
        pub(crate) fn acquire() -> Self {
            let lock = AMD_GLOBALS_TEST_LOCK
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            // Assert clean zero-initialized entry state BEFORE installing the teardown guard so
            // leaked global state is never silently masked before failing.
            // SAFETY: `lock` serializes all host-test access to `VMCB_GADGET` and `FLUSH_BY_ASID`.
            assert_eq!(
                unsafe { read_gadget() },
                [0u8; VMCB_GADGET_SIZE],
                "VMCB_GADGET must be clean/zeroed on fixture entry"
            );
            assert!(
                !read_flush_by_asid(),
                "FLUSH_BY_ASID must be false on fixture entry"
            );
            Self { _lock: lock }
        }
    }

    impl Drop for AmdGlobalsGuard {
        fn drop(&mut self) {
            // SAFETY: Rust runs `Drop::drop` strictly before dropping struct fields, so `self._lock`
            // remains held across this teardown write (including during unwind) and is released only
            // after `VMCB_GADGET` and `FLUSH_BY_ASID` are restored to their clean defaults.
            unsafe { reset_gadget() };
            reset_flush_by_asid();
        }
    }

    pub(in crate::arch) const fn gadget_buf_size() -> usize {
        size_of::<VmcbGadgetBuf>()
    }

    pub(in crate::arch) const fn gadget_buf_align() -> usize {
        align_of::<VmcbGadgetBuf>()
    }

    pub(in crate::arch) fn gadget_ptr_is_non_null() -> bool {
        !VMCB_GADGET.get().cast::<u8>().cast_const().is_null()
    }

    /// Reads a snapshot of the file-private `VMCB_GADGET` buffer during serialized host tests.
    ///
    /// # Safety
    /// Caller must serialize access to `VMCB_GADGET` so no concurrent `Amd::init`, `Amd::vmcb`,
    /// or [`reset_gadget`] executes during this read.
    pub(in crate::arch) unsafe fn read_gadget() -> [u8; VMCB_GADGET_SIZE] {
        // SAFETY: Caller guarantees serialized access with no concurrent writes.
        unsafe { VMCB_GADGET.get().cast_const().read_volatile() }
    }

    /// Zeroes the file-private `VMCB_GADGET` buffer during serialized host tests.
    ///
    /// # Safety
    /// Caller must guarantee exclusive serialized access to `VMCB_GADGET` with no concurrent
    /// `Amd::init`, `Amd::vmcb`, [`read_gadget`], or other [`reset_gadget`] calls.
    pub(in crate::arch) unsafe fn reset_gadget() {
        // SAFETY: Caller guarantees exclusive serialized access to `VMCB_GADGET`.
        unsafe { VMCB_GADGET.get().write_volatile([0u8; VMCB_GADGET_SIZE]) };
    }

    pub(in crate::arch) fn read_flush_by_asid() -> bool {
        FLUSH_BY_ASID.load(Ordering::Acquire)
    }

    pub(in crate::arch) fn reset_flush_by_asid() {
        FLUSH_BY_ASID.store(false, Ordering::Release);
    }
}
