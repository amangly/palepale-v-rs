//! Hypercall dispatch over `CPUID` VMEXITs (`vmexit/hypercall/hypercall.{hpp,cpp}`).
//!
//! Reference sources:
//! - `reference-hyper-reV/hyperv-attachment/src/vmexit/hypercall/hypercall.hpp`
//! - `reference-hyper-reV/hyperv-attachment/src/vmexit/hypercall/hypercall.cpp`
//!
//! # Protocol, §5 #12 Fix, & Lock Hierarchy (`docs/PORTING.md` §4, §5 #12, #65)
//!
//! - Every hypercall arrives via a `CPUID` VMEXIT with [`HcInfo`] packed in `regs.rcx`
//!   (bits `[15:0]` = [`HcType`], bits `[63:16]` = 48-bit key). Calls with an invalid key
//!   (`!info.is_valid_key()`) or unknown hypercall type (`info.hc_type().is_none()`) return
//!   `false` immediately without mutating `regs` or invoking any subsystem.
//! - **`docs/PORTING.md` §5 #12 fix on [`HcType::HookAdd`]:** translates `shadow_gpa` (`regs.r8`)
//!   through [`crate::mem::translate_slat`] (using [`crate::slat::cr3::hyperv`]) rather than
//!   ordinary-paging `mem::translate_va`, so Intel EPT execute-only mappings (`R=0, W=0, X=1`)
//!   translate cleanly. If `shadow_hpa == 0`, sets `regs.rax = 0` and returns `true` without
//!   calling [`crate::slat::hook::add`].
//! - [`HcType::AddLog`] appends to the log ring and intentionally does **not** overwrite
//!   `regs.rax`, preserving the guest's pre-exit register snapshot verbatim.
//! - [`HcType::FlushLogs`] truncates the requested count in `regs.r8` to `u16`
//!   (`static_cast<std::uint16_t>(regs.r8)`).
//! - [`HcType::HidePage`] forwards `(regs.rdx, 1)` to [`crate::slat::hook::hide`], matching C++'s
//!   default argument `page_count = 1` in `slat/hook/hide.hpp:14`.
//! - [`HcType::MemRead`] (`11`) and [`HcType::MemWrite`] (`12`) decode `[rdx, r8, r9, r10, r11]`
//!   into [`MemOpRequest`], run [`crate::mem::guest::validate_mem_op_request`] upfront with zero
//!   backend calls on invalid input, execute the bounds-checked 2D transfer core when valid,
//!   store [`MemOpResponse::raw`] in `regs.rax`, and return `true` so `vmexit::detour` writes it
//!   back.
//! - **Not NMI-safe:** hypercall arms may acquire Lock Levels 1–5 (`SHADOW_MTX`, `HOOKS`,
//!   `logs::STATE`, `slab::BUCKETS`, `page::PAGE_MTX`). Caller must hold **no** attachment locks.

use crate::arch;
use crate::arch::defs::{PAGE_MASK, PAGE_SHIFT, PAGE_SIZE, PhysAddr};
use crate::logs;
use crate::mem;
use crate::slat;
use core::mem::{align_of, offset_of, size_of};
use ia32::cr::Cr3;
use shared::guest_regs::GuestRegs;
use shared::hypercall::{
    ALLOWED_KEY, HcInfo, HcMemStatus, HcType, MAX_MEM_OP_LEN, MEM_OP_FLAG_MASK,
    MEM_OP_FLAG_PHYSICAL, MEM_OP_RESP_ACK_BIT, MEM_OP_RESP_BYTES_SHIFT, MEM_OP_RESP_STATUS_MASK,
    MemOpRequest, MemOpResponse,
};

/// Return sentinel written to `regs.rax` by [`HcType::Test`] (`hypercall.cpp:21`).
pub const TEST_MAGIC: u64 = 0x1337;

/// Bitmask clearing the 12-bit 4 KiB page offset (`~page_mask`, `0xFFFF_FFFF_FFFF_F000`).
const PAGE_ALIGN_MASK: u64 = !(PAGE_MASK as u64);

const _: () = {
    assert!(size_of::<usize>() == 8);
    assert!(size_of::<PhysAddr>() == 8);
    assert!(PAGE_SHIFT == 12);
    assert!(PAGE_SIZE == 0x1000);
    assert!(PAGE_MASK == 0x0FFF);
    assert!(PAGE_SIZE == (1usize << PAGE_SHIFT));
    assert!(PAGE_ALIGN_MASK == 0xFFFF_FFFF_FFFF_F000);
    assert!(TEST_MAGIC == 0x1337);
    assert!(ALLOWED_KEY == 0x08A3_B55C_7927);
    assert!((8192u64 << PAGE_SHIFT) == (8192usize * PAGE_SIZE) as u64);

    assert!(size_of::<HcType>() == 8);
    assert!(align_of::<HcType>() == 8);
    assert!(size_of::<HcInfo>() == 8);
    assert!(align_of::<HcInfo>() == 8);
    assert!(size_of::<GuestRegs>() == 128);
    assert!(align_of::<GuestRegs>() == 8);
    assert!(size_of::<Cr3>() == 8);
    assert!(align_of::<Cr3>() == 8);

    assert!(HcType::Test as u64 == 0);
    assert!(HcType::CurrCr3 as u64 == 1);
    assert!(HcType::PhysMemOp as u64 == 2);
    assert!(HcType::VirtMemOp as u64 == 3);
    assert!(HcType::TranslateVa as u64 == 4);
    assert!(HcType::HookAdd as u64 == 5);
    assert!(HcType::HookRemove as u64 == 6);
    assert!(HcType::HidePage as u64 == 7);
    assert!(HcType::RemHeapSize as u64 == 8);
    assert!(HcType::AddLog as u64 == 9);
    assert!(HcType::FlushLogs as u64 == 10);
    assert!(HcType::MemRead as u64 == 11);
    assert!(HcType::MemWrite as u64 == 12);

    assert!(size_of::<MemOpRequest>() == 40);
    assert!(align_of::<MemOpRequest>() == 8);
    assert!(offset_of!(MemOpRequest, target_cr3) == 0);
    assert!(offset_of!(MemOpRequest, target_addr) == 8);
    assert!(offset_of!(MemOpRequest, buf_va) == 16);
    assert!(offset_of!(MemOpRequest, len) == 24);
    assert!(offset_of!(MemOpRequest, flags) == 32);

    assert!(size_of::<HcMemStatus>() == 2);
    assert!(align_of::<HcMemStatus>() == 2);
    assert!(HcMemStatus::Ok as u16 == 0);
    assert!(HcMemStatus::InvalidAddress as u16 == 1);
    assert!(HcMemStatus::InvalidLength as u16 == 2);
    assert!(HcMemStatus::TargetTranslationFailed as u16 == 3);
    assert!(HcMemStatus::BufferTranslationFailed as u16 == 4);
    assert!(HcMemStatus::InvalidFlags as u16 == 5);

    assert!(size_of::<MemOpResponse>() == 8);
    assert!(align_of::<MemOpResponse>() == 8);
    assert!(MAX_MEM_OP_LEN == 64 * 1024);
    assert!(MEM_OP_FLAG_PHYSICAL == 1);
    assert!(MEM_OP_FLAG_MASK == MEM_OP_FLAG_PHYSICAL);
    assert!(MEM_OP_RESP_STATUS_MASK == 0xFFFF);
    assert!(MEM_OP_RESP_ACK_BIT == (1u64 << 31));
    assert!(MEM_OP_RESP_BYTES_SHIFT == 32);
    assert!(mem::guest::IDENTITY_MAP_LIMIT == (1u64 << 39));

    let probe = HcInfo::new(HcType::FlushLogs, ALLOWED_KEY);
    assert!(probe.is_valid_key());
    assert!(matches!(probe.hc_type(), Some(HcType::FlushLogs)));
    let probe_r = HcInfo::new(HcType::MemRead, ALLOWED_KEY);
    assert!(probe_r.is_valid_key());
    assert!(matches!(probe_r.hc_type(), Some(HcType::MemRead)));
    let probe_w = HcInfo::new(HcType::MemWrite, ALLOWED_KEY);
    assert!(probe_w.is_valid_key());
    assert!(matches!(probe_w.hc_type(), Some(HcType::MemWrite)));
    assert!(
        HcInfo::from_raw((ALLOWED_KEY << 16) | 13)
            .hc_type()
            .is_none()
    );
    assert!(!HcInfo::new(HcType::Test, ALLOWED_KEY ^ 1).is_valid_key());
};

/// Internal dependency seam for [`handle_with`], mirroring the exact subsystem operations invoked
/// by `hc::handle` in `hypercall.cpp:11-126` (plus the §5 #12 SLAT translation fix).
pub(super) trait HypercallBackend {
    fn guest_cr3(&mut self) -> Cr3;
    fn copy_phys(&mut self, src: usize, dest: usize, size: u64) -> bool;
    fn copy_virt(
        &mut self,
        src_cr3: Cr3,
        src_va: usize,
        dest_cr3: Cr3,
        dest_va: usize,
        size: u64,
    ) -> bool;
    fn translate_guest_va(&mut self, target_cr3: Cr3, va: usize) -> PhysAddr;
    fn hyperv_slat_cr3(&mut self) -> Cr3;
    fn translate_slat(&mut self, slat_cr3: Cr3, gpa: usize) -> PhysAddr;
    fn hook_add(&mut self, target_gpa: PhysAddr, shadow_hpa: PhysAddr) -> bool;
    fn hook_remove(&mut self, target_gpa: PhysAddr) -> bool;
    fn hide_page(&mut self, target_gpa: PhysAddr, page_count: usize) -> bool;
    fn free_page_count(&mut self) -> usize;
    fn add_log(&mut self, regs: &GuestRegs);
    fn flush_logs(&mut self, guest_cr3: Cr3, guest_va: usize, count: u16) -> usize;
    fn mem_read(&mut self, req: MemOpRequest) -> MemOpResponse;
    fn mem_write(&mut self, req: MemOpRequest) -> MemOpResponse;
}

/// Injectable core of [`handle`] (`hypercall.cpp:11-126`, `docs/PORTING.md` §5 #12, #65).
///
/// Validates the 48-bit key and 16-bit [`HcType`] packed in `regs.rcx` before invoking any
/// backend operation; returns `false` with `regs` completely untouched on key mismatch or unknown
/// hypercall type.
#[must_use]
#[inline]
pub(super) fn handle_with<B: HypercallBackend>(regs: &mut GuestRegs, backend: &mut B) -> bool {
    let info = HcInfo::from_raw(regs.rcx);
    if !info.is_valid_key() {
        return false;
    }

    let Some(hc_type) = info.hc_type() else {
        return false;
    };

    match hc_type {
        HcType::Test => {
            regs.rax = TEST_MAGIC;
            true
        }

        HcType::CurrCr3 => {
            regs.rax = backend.guest_cr3().raw();
            true
        }

        HcType::PhysMemOp => {
            let src = regs.rdx as usize;
            let dest = regs.r8 as usize;
            let size = regs.r9;

            regs.rax = u64::from(backend.copy_phys(src, dest, size));
            true
        }

        HcType::VirtMemOp => {
            let src_cr3 = Cr3::from_raw(regs.rdx);
            let src_va = regs.r8 as usize;
            let dest_cr3 = Cr3::from_raw(regs.r9);
            let dest_va = regs.r10 as usize;
            let size = regs.r11;

            regs.rax = u64::from(backend.copy_virt(src_cr3, src_va, dest_cr3, dest_va, size));
            true
        }

        HcType::TranslateVa => {
            let target_cr3 = Cr3::from_raw(regs.rdx);
            let va = regs.r8 as usize;

            regs.rax = backend.translate_guest_va(target_cr3, va);
            true
        }

        HcType::HookAdd => {
            let target_gpa = regs.rdx;
            let shadow_gpa = regs.r8;

            // §5 #12 fix: translate `shadow_gpa` using platform SLAT presence semantics
            // (`translate_slat` checks EPT `R|W|X` on Intel rather than ordinary Present bit 0).
            let hyperv_cr3 = backend.hyperv_slat_cr3();
            let shadow_hpa = backend.translate_slat(hyperv_cr3, shadow_gpa as usize);
            if shadow_hpa == 0 {
                regs.rax = 0;
                return true;
            }

            regs.rax = u64::from(
                backend.hook_add(target_gpa & PAGE_ALIGN_MASK, shadow_hpa & PAGE_ALIGN_MASK),
            );
            true
        }

        HcType::HookRemove => {
            let target_gpa = regs.rdx;

            regs.rax = u64::from(backend.hook_remove(target_gpa & PAGE_ALIGN_MASK));
            true
        }

        HcType::HidePage => {
            let target_gpa = regs.rdx;

            regs.rax = u64::from(backend.hide_page(target_gpa, 1));
            true
        }

        HcType::RemHeapSize => {
            regs.rax = (backend.free_page_count() as u64) << PAGE_SHIFT;
            true
        }

        HcType::AddLog => {
            backend.add_log(regs);
            true
        }

        HcType::FlushLogs => {
            let guest_cr3 = backend.guest_cr3();
            let guest_va = regs.rdx as usize;
            let count = regs.r8 as u16;

            regs.rax = backend.flush_logs(guest_cr3, guest_va, count) as u64;
            true
        }

        HcType::MemRead => {
            let req = MemOpRequest::from_args([regs.rdx, regs.r8, regs.r9, regs.r10, regs.r11]);
            let resp = match mem::guest::validate_mem_op_request(req) {
                Ok(()) => backend.mem_read(req),
                Err(status) => MemOpResponse::new(status, 0),
            };
            regs.rax = resp.raw();
            true
        }

        HcType::MemWrite => {
            let req = MemOpRequest::from_args([regs.rdx, regs.r8, regs.r9, regs.r10, regs.r11]);
            let resp = match mem::guest::validate_mem_op_request(req) {
                Ok(()) => backend.mem_write(req),
                Err(status) => MemOpResponse::new(status, 0),
            };
            regs.rax = resp.raw();
            true
        }
    }
}

/// Zero-sized production backend constructed exclusively inside `unsafe fn handle`.
struct RealHypercallBackend;

impl HypercallBackend for RealHypercallBackend {
    #[inline]
    fn guest_cr3(&mut self) -> Cr3 {
        // SAFETY: Caller of `handle` guarantees Ring -1 VMEXIT context after `arch::init`.
        unsafe { arch::guest_cr3() }
    }

    #[inline]
    fn copy_phys(&mut self, src: usize, dest: usize, size: u64) -> bool {
        // SAFETY: Caller of `handle` guarantees identity-map and per-chunk copy validity for
        // `mem::guest::copy_phys`.
        unsafe { mem::guest::copy_phys(src, dest, size) }
    }

    #[inline]
    fn copy_virt(
        &mut self,
        src_cr3: Cr3,
        src_va: usize,
        dest_cr3: Cr3,
        dest_va: usize,
        size: u64,
    ) -> bool {
        // SAFETY: Caller of `handle` guarantees Ring -1 VMEXIT context and active-SLAT / guest
        // table / buffer validity for `mem::guest::copy_virt`.
        unsafe { mem::guest::copy_virt(src_cr3, src_va, dest_cr3, dest_va, size) }
    }

    #[inline]
    fn translate_guest_va(&mut self, target_cr3: Cr3, va: usize) -> PhysAddr {
        // SAFETY: Caller of `handle` guarantees Ring -1 VMEXIT context and live active-SLAT /
        // guest tables for `mem::guest::translate_va`.
        unsafe { mem::guest::translate_va(target_cr3, va) }
    }

    #[inline]
    fn hyperv_slat_cr3(&mut self) -> Cr3 {
        slat::cr3::hyperv()
    }

    #[inline]
    fn translate_slat(&mut self, slat_cr3: Cr3, gpa: usize) -> PhysAddr {
        // SAFETY: Caller of `handle` guarantees `slat::cr3::init()` happened-before and live
        // identity-mapped SLAT tables for `mem::translate_slat`.
        unsafe { mem::translate_slat(slat_cr3, gpa) }
    }

    #[inline]
    fn hook_add(&mut self, target_gpa: PhysAddr, shadow_hpa: PhysAddr) -> bool {
        // SAFETY: Caller of `handle` guarantees non-NMI context, lock-order cleanliness, and all
        // `slat::hook::add` preconditions.
        unsafe { slat::hook::add(target_gpa, shadow_hpa) }
    }

    #[inline]
    fn hook_remove(&mut self, target_gpa: PhysAddr) -> bool {
        // SAFETY: Caller of `handle` guarantees non-NMI context, lock-order cleanliness, and all
        // `slat::hook::remove` preconditions.
        unsafe { slat::hook::remove(target_gpa) }
    }

    #[inline]
    fn hide_page(&mut self, target_gpa: PhysAddr, page_count: usize) -> bool {
        // SAFETY: Caller of `handle` guarantees non-NMI context, lock-order cleanliness, and all
        // `slat::hook::hide` preconditions.
        unsafe { slat::hook::hide(target_gpa, page_count) }
    }

    #[inline]
    fn free_page_count(&mut self) -> usize {
        mem::alloc::page::free_count()
    }

    #[inline]
    fn add_log(&mut self, regs: &GuestRegs) {
        // SAFETY: Caller of `handle` guarantees non-NMI Ring -1 VMEXIT context and all
        // `logs::add` preconditions.
        unsafe { logs::add(regs) };
    }

    #[inline]
    fn flush_logs(&mut self, guest_cr3: Cr3, guest_va: usize, count: u16) -> usize {
        // SAFETY: Caller of `handle` guarantees non-NMI Ring -1 VMEXIT context and all
        // `logs::flush` preconditions.
        unsafe { logs::flush(guest_cr3, guest_va, count) }
    }

    #[inline]
    fn mem_read(&mut self, req: MemOpRequest) -> MemOpResponse {
        // SAFETY: Caller of `handle` guarantees Ring -1 VMEXIT context after `arch::init` and
        // live active-SLAT / guest page tables / target & caller buffers for `mem::guest::mem_read`.
        unsafe { mem::guest::mem_read(req) }
    }

    #[inline]
    fn mem_write(&mut self, req: MemOpRequest) -> MemOpResponse {
        // SAFETY: Caller of `handle` guarantees Ring -1 VMEXIT context after `arch::init` and
        // live active-SLAT / guest page tables / target & caller buffers for
        // `mem::guest::mem_write`.
        unsafe { mem::guest::mem_write(req) }
    }
}

/// Dispatches an authenticated guest hypercall carried in `regs` during a `CPUID` VMEXIT.
///
/// Mirrors `hc::handle` in `reference-hyper-reV/hyperv-attachment/src/vmexit/hypercall/hypercall.cpp`,
/// incorporating the `docs/PORTING.md` §5 #12 fix (`mem::translate_slat` for `HookAdd`).
///
/// Returns `true` if `regs.rcx` carried a valid [`ALLOWED_KEY`] and known [`HcType`] (with any
/// result written to `regs.rax`, except [`HcType::AddLog`] which preserves `regs.rax`), or `false`
/// leaving `regs` unmodified if the key or type is unrecognized.
///
/// # Concurrency & Lock Order (`docs/PORTING.md` §4)
/// - Must **never** be called from NMI context.
/// - Caller must hold **no** attachment locks (`SHADOW_MTX`, `HOOKS`, `logs::STATE`,
///   `slab::BUCKETS`, `page::PAGE_MTX`).
///
/// # Safety
/// - Must execute on x86-64 hardware (unavailable under Miri) in Ring -1 VMX root / SVM host
///   VMEXIT context strictly after `entry_point` and `vmexit::first::handle()` have completed and
///   published `mem::alloc::page`, `vcpu`, `arch`, `slat::cr3::HYPERV`, `slat::hook`, `logs`, and
///   `intr::nmi`.
/// - Whenever `regs.rcx` authenticates a valid hypercall, caller must uphold every forwarded
///   memory, SLAT, allocator, APIC, and non-overlapping host-integrity precondition of the
///   dispatched subsystem (`arch::guest_cr3`,
///   `mem::guest::{copy_phys, copy_virt, translate_va, mem_read, mem_write}`,
///   `mem::translate_slat`, `slat::hook::{add, remove, hide}`, `logs::{add, flush}`).
#[must_use]
pub unsafe fn handle(regs: &mut GuestRegs) -> bool {
    let mut backend = RealHypercallBackend;
    handle_with(regs, &mut backend)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::mem::translate_slat_with;
    #[cfg(feature = "intel")]
    use crate::mem::translate_va_with;
    use std::alloc::{Layout, alloc_zeroed, dealloc};
    use std::vec::Vec;

    #[derive(Clone, Debug, PartialEq, Eq)]
    enum Call {
        GuestCr3,
        CopyPhys {
            src: usize,
            dest: usize,
            size: u64,
        },
        CopyVirt {
            src_cr3: u64,
            src_va: usize,
            dest_cr3: u64,
            dest_va: usize,
            size: u64,
        },
        TranslateGuestVa {
            target_cr3: u64,
            va: usize,
        },
        HypervSlatCr3,
        TranslateSlat {
            slat_cr3: u64,
            gpa: usize,
        },
        HookAdd {
            target_gpa: PhysAddr,
            shadow_hpa: PhysAddr,
        },
        HookRemove {
            target_gpa: PhysAddr,
        },
        HidePage {
            target_gpa: PhysAddr,
            page_count: usize,
        },
        FreePageCount,
        AddLog(GuestRegs),
        FlushLogs {
            guest_cr3: u64,
            guest_va: usize,
            count: u16,
        },
        MemRead(MemOpRequest),
        MemWrite(MemOpRequest),
    }

    struct MockBackend {
        calls: Vec<Call>,
        guest_cr3_val: Cr3,
        copy_phys_ret: bool,
        copy_virt_ret: bool,
        translate_guest_va_ret: PhysAddr,
        hyperv_slat_cr3_val: Cr3,
        translate_slat_ret: PhysAddr,
        hook_add_ret: bool,
        hook_remove_ret: bool,
        hide_page_ret: bool,
        free_page_count_val: usize,
        flush_logs_ret: usize,
        mem_read_ret: MemOpResponse,
        mem_write_ret: MemOpResponse,
    }

    impl MockBackend {
        fn new() -> Self {
            Self {
                calls: Vec::new(),
                guest_cr3_val: Cr3::from_raw(0x0000_0001_ABCD_E018),
                copy_phys_ret: true,
                copy_virt_ret: true,
                translate_guest_va_ret: 0x0000_000A_BCDE_F345,
                hyperv_slat_cr3_val: Cr3::from_raw(0x0000_0000_1234_501E),
                translate_slat_ret: 0x0000_0004_5678_9ABC,
                hook_add_ret: true,
                hook_remove_ret: true,
                hide_page_ret: true,
                free_page_count_val: 42,
                flush_logs_ret: 7,
                mem_read_ret: MemOpResponse::new(HcMemStatus::Ok, 64),
                mem_write_ret: MemOpResponse::new(HcMemStatus::Ok, 64),
            }
        }
    }

    impl HypercallBackend for MockBackend {
        fn guest_cr3(&mut self) -> Cr3 {
            self.calls.push(Call::GuestCr3);
            self.guest_cr3_val
        }

        fn copy_phys(&mut self, src: usize, dest: usize, size: u64) -> bool {
            self.calls.push(Call::CopyPhys { src, dest, size });
            self.copy_phys_ret
        }

        fn copy_virt(
            &mut self,
            src_cr3: Cr3,
            src_va: usize,
            dest_cr3: Cr3,
            dest_va: usize,
            size: u64,
        ) -> bool {
            self.calls.push(Call::CopyVirt {
                src_cr3: src_cr3.raw(),
                src_va,
                dest_cr3: dest_cr3.raw(),
                dest_va,
                size,
            });
            self.copy_virt_ret
        }

        fn translate_guest_va(&mut self, target_cr3: Cr3, va: usize) -> PhysAddr {
            self.calls.push(Call::TranslateGuestVa {
                target_cr3: target_cr3.raw(),
                va,
            });
            self.translate_guest_va_ret
        }

        fn hyperv_slat_cr3(&mut self) -> Cr3 {
            self.calls.push(Call::HypervSlatCr3);
            self.hyperv_slat_cr3_val
        }

        fn translate_slat(&mut self, slat_cr3: Cr3, gpa: usize) -> PhysAddr {
            self.calls.push(Call::TranslateSlat {
                slat_cr3: slat_cr3.raw(),
                gpa,
            });
            self.translate_slat_ret
        }

        fn hook_add(&mut self, target_gpa: PhysAddr, shadow_hpa: PhysAddr) -> bool {
            self.calls.push(Call::HookAdd {
                target_gpa,
                shadow_hpa,
            });
            self.hook_add_ret
        }

        fn hook_remove(&mut self, target_gpa: PhysAddr) -> bool {
            self.calls.push(Call::HookRemove { target_gpa });
            self.hook_remove_ret
        }

        fn hide_page(&mut self, target_gpa: PhysAddr, page_count: usize) -> bool {
            self.calls.push(Call::HidePage {
                target_gpa,
                page_count,
            });
            self.hide_page_ret
        }

        fn free_page_count(&mut self) -> usize {
            self.calls.push(Call::FreePageCount);
            self.free_page_count_val
        }

        fn add_log(&mut self, regs: &GuestRegs) {
            self.calls.push(Call::AddLog(*regs));
        }

        fn flush_logs(&mut self, guest_cr3: Cr3, guest_va: usize, count: u16) -> usize {
            self.calls.push(Call::FlushLogs {
                guest_cr3: guest_cr3.raw(),
                guest_va,
                count,
            });
            self.flush_logs_ret
        }

        fn mem_read(&mut self, req: MemOpRequest) -> MemOpResponse {
            self.calls.push(Call::MemRead(req));
            self.mem_read_ret
        }

        fn mem_write(&mut self, req: MemOpRequest) -> MemOpResponse {
            self.calls.push(Call::MemWrite(req));
            self.mem_write_ret
        }
    }

    fn seeded_regs(rcx: u64) -> GuestRegs {
        GuestRegs {
            rax: 0xDEAD_BEEF_CAFE_0000,
            rcx,
            rdx: 0x1111_2222_3333_4444,
            rbx: 0x2222_3333_4444_5555,
            rsp: 0x3333_4444_5555_6666,
            rbp: 0x4444_5555_6666_7777,
            rsi: 0x5555_6666_7777_8888,
            rdi: 0x6666_7777_8888_9999,
            r8: 0x7777_8888_9999_AAAA,
            r9: 0x8888_9999_AAAA_BBBB,
            r10: 0x9999_AAAA_BBBB_CCCC,
            r11: 0xAAAA_BBBB_CCCC_DDDD,
            r12: 0xBBBB_CCCC_DDDD_EEEE,
            r13: 0xCCCC_DDDD_EEEE_FFFF,
            r14: 0xDDDD_EEEE_FFFF_0001,
            r15: 0xEEEE_FFFF_0001_0002,
        }
    }

    fn assert_only_rax_changed(before: &GuestRegs, after: &GuestRegs, expected_rax: u64) {
        let mut expected = *before;
        expected.rax = expected_rax;
        assert_eq!(*after, expected);
    }

    struct AlignedPages {
        ptr: *mut u8,
        layout: Layout,
        pages: usize,
    }

    impl AlignedPages {
        fn new(pages: usize) -> Self {
            let layout =
                Layout::from_size_align(pages * PAGE_SIZE, PAGE_SIZE).expect("valid page layout");
            // SAFETY: Non-zero 4 KiB-aligned layout.
            let ptr = unsafe { alloc_zeroed(layout) };
            assert!(
                !ptr.is_null(),
                "synthetic page-table allocation must succeed"
            );
            Self { ptr, layout, pages }
        }

        fn set_entry(&self, page: usize, idx: usize, val: u64) {
            assert!(page < self.pages && idx < 512);
            // SAFETY: In-bounds 8-byte-aligned slot inside exclusively owned `self.ptr`.
            unsafe {
                self.ptr
                    .add(page * PAGE_SIZE + idx * 8)
                    .cast::<u64>()
                    .write(val);
            }
        }

        fn map_pa(&self, pa: usize) -> *const u64 {
            assert!(pa.is_multiple_of(PAGE_SIZE));
            let page = pa / PAGE_SIZE;
            if page == 0 || page >= self.pages {
                return core::ptr::null();
            }
            // SAFETY: `page * PAGE_SIZE` lies strictly inside `self.ptr` and is 4 KiB-aligned.
            unsafe { self.ptr.add(page * PAGE_SIZE).cast::<u64>().cast_const() }
        }
    }

    impl Drop for AlignedPages {
        fn drop(&mut self) {
            // SAFETY: Exact pointer and layout allocated via `alloc_zeroed`.
            unsafe { dealloc(self.ptr, self.layout) };
        }
    }

    struct RealSlatWalkBackend<'a> {
        tables: &'a AlignedPages,
        hyperv_root: Cr3,
        recorded_hook_add: Option<(PhysAddr, PhysAddr)>,
    }

    impl HypercallBackend for RealSlatWalkBackend<'_> {
        fn guest_cr3(&mut self) -> Cr3 {
            unreachable!("unexpected guest_cr3")
        }
        fn copy_phys(&mut self, _: usize, _: usize, _: u64) -> bool {
            unreachable!("unexpected copy_phys")
        }
        fn copy_virt(&mut self, _: Cr3, _: usize, _: Cr3, _: usize, _: u64) -> bool {
            unreachable!("unexpected copy_virt")
        }
        fn translate_guest_va(&mut self, _: Cr3, _: usize) -> PhysAddr {
            unreachable!("unexpected translate_guest_va")
        }
        fn hyperv_slat_cr3(&mut self) -> Cr3 {
            self.hyperv_root
        }
        fn translate_slat(&mut self, slat_cr3: Cr3, gpa: usize) -> PhysAddr {
            // SAFETY: `self.tables` owns live, zeroed, 4 KiB-aligned 512-entry tables.
            unsafe { translate_slat_with(slat_cr3, gpa, |pa| self.tables.map_pa(pa)) }
        }
        fn hook_add(&mut self, target_gpa: PhysAddr, shadow_hpa: PhysAddr) -> bool {
            self.recorded_hook_add = Some((target_gpa, shadow_hpa));
            true
        }
        fn hook_remove(&mut self, _: PhysAddr) -> bool {
            unreachable!("unexpected hook_remove")
        }
        fn hide_page(&mut self, _: PhysAddr, _: usize) -> bool {
            unreachable!("unexpected hide_page")
        }
        fn free_page_count(&mut self) -> usize {
            unreachable!("unexpected free_page_count")
        }
        fn add_log(&mut self, _: &GuestRegs) {
            unreachable!("unexpected add_log")
        }
        fn flush_logs(&mut self, _: Cr3, _: usize, _: u16) -> usize {
            unreachable!("unexpected flush_logs")
        }
        fn mem_read(&mut self, _: MemOpRequest) -> MemOpResponse {
            unreachable!("unexpected mem_read")
        }
        fn mem_write(&mut self, _: MemOpRequest) -> MemOpResponse {
            unreachable!("unexpected mem_write")
        }
    }

    #[test]
    fn rejects_invalid_key_and_unknown_type_without_mutating_regs_or_calling_backend() {
        let all_valid_types = [
            HcType::Test,
            HcType::CurrCr3,
            HcType::PhysMemOp,
            HcType::VirtMemOp,
            HcType::TranslateVa,
            HcType::HookAdd,
            HcType::HookRemove,
            HcType::HidePage,
            HcType::RemHeapSize,
            HcType::AddLog,
            HcType::FlushLogs,
            HcType::MemRead,
            HcType::MemWrite,
        ];

        for bad_key in [
            0u64,
            1,
            ALLOWED_KEY ^ 1,
            ALLOWED_KEY ^ (1u64 << 47),
            0x0000_FFFF_FFFF_FFFF,
        ] {
            for hc_type in all_valid_types {
                let mut backend = MockBackend::new();
                let before = seeded_regs(HcInfo::new(hc_type, bad_key).raw());
                let mut regs = before;
                assert!(!handle_with(&mut regs, &mut backend));
                assert_eq!(regs, before);
                assert!(backend.calls.is_empty());
            }
        }

        // Valid ALLOWED_KEY paired with unknown HcType discriminants must also return false
        // without mutating `regs` or invoking any backend method.
        for unknown_type in [13u64, 14, 0x00FF, 0x1234, 0xFFFE, 0xFFFF] {
            let mut backend = MockBackend::new();
            let before = seeded_regs((ALLOWED_KEY << 16) | unknown_type);
            let mut regs = before;
            assert!(!handle_with(&mut regs, &mut backend));
            assert_eq!(regs, before);
            assert!(backend.calls.is_empty());
        }

        for raw_rcx in [0u64, u64::MAX] {
            let mut backend = MockBackend::new();
            let before = seeded_regs(raw_rcx);
            let mut regs = before;
            assert!(!handle_with(&mut regs, &mut backend));
            assert_eq!(regs, before);
            assert!(backend.calls.is_empty());
        }

        // Bounded native-only non-invoked function-pointer retention block for `handle`.
        #[cfg(not(miri))]
        {
            let public_handle: unsafe fn(&mut GuestRegs) -> bool = handle;
            let retained: *const () = core::hint::black_box(public_handle as *const ());
            assert!(!retained.is_null());
        }
    }

    #[test]
    fn dispatches_test_curr_cr3_and_rem_heap_size_preserving_other_regs() {
        // HcType::Test -> rax = 0x1337, zero backend calls.
        {
            let mut backend = MockBackend::new();
            let before = seeded_regs(HcInfo::new(HcType::Test, ALLOWED_KEY).raw());
            let mut regs = before;
            assert!(handle_with(&mut regs, &mut backend));
            assert_only_rax_changed(&before, &regs, 0x1337);
            assert!(backend.calls.is_empty());
        }

        // HcType::CurrCr3 -> rax = guest_cr3().raw().
        {
            let mut backend = MockBackend::new();
            backend.guest_cr3_val = Cr3::from_raw(0x0000_0002_CAFE_B018);
            let before = seeded_regs(HcInfo::new(HcType::CurrCr3, ALLOWED_KEY).raw());
            let mut regs = before;
            assert!(handle_with(&mut regs, &mut backend));
            assert_only_rax_changed(&before, &regs, 0x0000_0002_CAFE_B018);
            assert_eq!(backend.calls, std::vec![Call::GuestCr3]);
        }

        // HcType::RemHeapSize -> rax = free_count() << PAGE_SHIFT (bytes).
        for (pages, expected_bytes) in [
            (0usize, 0u64),
            (1, 0x1000),
            (42, 42 * 0x1000),
            (8192, 0x0200_0000),
        ] {
            let mut backend = MockBackend::new();
            backend.free_page_count_val = pages;
            let before = seeded_regs(HcInfo::new(HcType::RemHeapSize, ALLOWED_KEY).raw());
            let mut regs = before;
            assert!(handle_with(&mut regs, &mut backend));
            assert_only_rax_changed(&before, &regs, expected_bytes);
            assert_eq!(backend.calls, std::vec![Call::FreePageCount]);
        }
    }

    #[test]
    fn dispatches_phys_mem_op_virt_mem_op_and_translate_va() {
        // HcType::PhysMemOp: true -> 1, false -> 0.
        for (ret, expected_rax) in [(true, 1u64), (false, 0u64)] {
            let mut backend = MockBackend::new();
            backend.copy_phys_ret = ret;
            let mut before = seeded_regs(HcInfo::new(HcType::PhysMemOp, ALLOWED_KEY).raw());
            before.rdx = 0x0000_0000_2000_0123;
            before.r8 = 0x0000_0000_3000_0456;
            before.r9 = 0x1234;
            let mut regs = before;
            assert!(handle_with(&mut regs, &mut backend));
            assert_only_rax_changed(&before, &regs, expected_rax);
            assert_eq!(
                backend.calls,
                std::vec![Call::CopyPhys {
                    src: 0x2000_0123,
                    dest: 0x3000_0456,
                    size: 0x1234,
                }]
            );
        }

        // HcType::VirtMemOp: true -> 1, false -> 0.
        for (ret, expected_rax) in [(true, 1u64), (false, 0u64)] {
            let mut backend = MockBackend::new();
            backend.copy_virt_ret = ret;
            let mut before = seeded_regs(HcInfo::new(HcType::VirtMemOp, ALLOWED_KEY).raw());
            before.rdx = 0x0000_0001_0010_0000;
            before.r8 = 0xFFFF_F800_0100_0040;
            before.r9 = 0x0000_0002_0020_0008;
            before.r10 = 0x0000_7FF6_1234_5678;
            before.r11 = 0x4000;
            let mut regs = before;
            assert!(handle_with(&mut regs, &mut backend));
            assert_only_rax_changed(&before, &regs, expected_rax);
            assert_eq!(
                backend.calls,
                std::vec![Call::CopyVirt {
                    src_cr3: 0x0000_0001_0010_0000,
                    src_va: 0xFFFF_F800_0100_0040,
                    dest_cr3: 0x0000_0002_0020_0008,
                    dest_va: 0x0000_7FF6_1234_5678,
                    size: 0x4000,
                }]
            );
        }

        // HcType::TranslateVa: forwards non-zero HPA and unmapped 0 verbatim.
        for hpa in [0x0000_000A_BCDE_F345u64, 0u64] {
            let mut backend = MockBackend::new();
            backend.translate_guest_va_ret = hpa;
            let mut before = seeded_regs(HcInfo::new(HcType::TranslateVa, ALLOWED_KEY).raw());
            before.rdx = 0x0000_0003_0030_0000;
            before.r8 = 0xFFFF_F801_2345_6789;
            let mut regs = before;
            assert!(handle_with(&mut regs, &mut backend));
            assert_only_rax_changed(&before, &regs, hpa);
            assert_eq!(
                backend.calls,
                std::vec![Call::TranslateGuestVa {
                    target_cr3: 0x0000_0003_0030_0000,
                    va: 0xFFFF_F801_2345_6789,
                }]
            );
        }
    }

    #[test]
    fn dispatches_hook_add_via_translate_slat_masks_pages_and_handles_zero_shadow_hpa() {
        // 1. Mapped shadow page (unaligned inputs -> page-masked hook_add arguments).
        for (hook_ret, expected_rax) in [(true, 1u64), (false, 0u64)] {
            let mut backend = MockBackend::new();
            backend.hyperv_slat_cr3_val = Cr3::from_raw(0x0000_0000_0055_001E);
            backend.translate_slat_ret = 0x0000_0004_5678_9ABC;
            backend.hook_add_ret = hook_ret;

            let mut before = seeded_regs(HcInfo::new(HcType::HookAdd, ALLOWED_KEY).raw());
            before.rdx = 0x0000_0001_2345_6789;
            before.r8 = 0x0000_0009_8765_4321;
            let mut regs = before;

            assert!(handle_with(&mut regs, &mut backend));
            assert_only_rax_changed(&before, &regs, expected_rax);
            assert_eq!(
                backend.calls,
                std::vec![
                    Call::HypervSlatCr3,
                    Call::TranslateSlat {
                        slat_cr3: 0x0000_0000_0055_001E,
                        gpa: 0x0000_0009_8765_4321,
                    },
                    Call::HookAdd {
                        target_gpa: 0x0000_0001_2345_6000,
                        shadow_hpa: 0x0000_0004_5678_9000,
                    },
                ]
            );
        }

        // 2. Unmapped shadow GPA (`translate_slat == 0`) sets `rax = 0`, returns `true`, and
        //    must NOT invoke `hook_add`.
        {
            let mut backend = MockBackend::new();
            backend.hyperv_slat_cr3_val = Cr3::from_raw(0x0000_0000_0055_001E);
            backend.translate_slat_ret = 0;

            let mut before = seeded_regs(HcInfo::new(HcType::HookAdd, ALLOWED_KEY).raw());
            before.rax = 0xDEAD_BEEF_1234_5678;
            before.rdx = 0x0000_0001_2345_6789;
            before.r8 = 0x0000_0009_8765_4321;
            let mut regs = before;

            assert!(handle_with(&mut regs, &mut backend));
            assert_only_rax_changed(&before, &regs, 0);
            assert_eq!(
                backend.calls,
                std::vec![
                    Call::HypervSlatCr3,
                    Call::TranslateSlat {
                        slat_cr3: 0x0000_0000_0055_001E,
                        gpa: 0x0000_0009_8765_4321,
                    },
                ]
            );
        }

        // 3. Nonzero low-offset `shadow_hpa` (frame 0 + offset 0x123) passes `shadow_hpa != 0`
        //    and forwards masked `0` to `hook_add` (`hypercall.cpp:71,77`).
        {
            let mut backend = MockBackend::new();
            backend.translate_slat_ret = 0x0123;
            backend.hook_add_ret = true;

            let mut before = seeded_regs(HcInfo::new(HcType::HookAdd, ALLOWED_KEY).raw());
            before.rdx = 0x0000_0000_0008_0ABC;
            before.r8 = 0x0000_0000_0009_0123;
            let mut regs = before;

            assert!(handle_with(&mut regs, &mut backend));
            assert_only_rax_changed(&before, &regs, 1);
            assert_eq!(
                backend.calls,
                std::vec![
                    Call::HypervSlatCr3,
                    Call::TranslateSlat {
                        slat_cr3: backend.hyperv_slat_cr3_val.raw(),
                        gpa: 0x0000_0000_0009_0123,
                    },
                    Call::HookAdd {
                        target_gpa: 0x0000_0000_0008_0000,
                        shadow_hpa: 0,
                    },
                ]
            );
        }

        // 4. Real `crate::mem::translate_slat_with` §5 #12 witness on a 4-level synthetic SLAT
        //    hierarchy with an execute-only EPT leaf (`0x4`: R=0, W=0, X=1).
        // Pages: 1=PML4, 2=PDPT, 3=PD, 4=PT. Target shadow GPA has indices (0, 0, 0, 5) + 0x234.
        let tables = AlignedPages::new(6);
        let shadow_gpa: u64 = (5 * PAGE_SIZE + 0x234) as u64;
        let shadow_leaf_hpa: u64 = 0x0000_0000_0077_0000;
        let hyperv_root = Cr3::from_raw((PAGE_SIZE as u64) | 0x1E);

        tables.set_entry(1, 0, (2 * PAGE_SIZE) as u64 | 0x7);
        tables.set_entry(2, 0, (3 * PAGE_SIZE) as u64 | 0x7);
        tables.set_entry(3, 0, (4 * PAGE_SIZE) as u64 | 0x7);
        // Execute-only leaf: bit 2 = 1, bit 0 = 0, bit 1 = 0.
        tables.set_entry(4, 5, shadow_leaf_hpa | 0x4);

        #[cfg(feature = "intel")]
        {
            // Prove ordinary `translate_va_with` fails (`0`) on execute-only leaf while
            // `translate_slat_with` succeeds (§5 #12).
            // SAFETY: `tables` owns live, 4 KiB-aligned 512-entry tables.
            let ordinary = unsafe {
                translate_va_with(hyperv_root, shadow_gpa as usize, |pa| tables.map_pa(pa))
            };
            assert_eq!(ordinary, 0);

            let mut backend = RealSlatWalkBackend {
                tables: &tables,
                hyperv_root,
                recorded_hook_add: None,
            };
            let mut before = seeded_regs(HcInfo::new(HcType::HookAdd, ALLOWED_KEY).raw());
            before.rdx = 0x0000_0000_0040_0555;
            before.r8 = shadow_gpa;
            let mut regs = before;

            assert!(handle_with(&mut regs, &mut backend));
            assert_only_rax_changed(&before, &regs, 1);
            assert_eq!(
                backend.recorded_hook_add,
                Some((0x0000_0000_0040_0000, shadow_leaf_hpa))
            );
        }

        #[cfg(feature = "amd")]
        {
            // On AMD NPT, Present is bit 0, so `0x4` is non-present -> rax = 0, no hook_add.
            let mut backend = RealSlatWalkBackend {
                tables: &tables,
                hyperv_root,
                recorded_hook_add: None,
            };
            let mut before = seeded_regs(HcInfo::new(HcType::HookAdd, ALLOWED_KEY).raw());
            before.rdx = 0x0000_0000_0040_0555;
            before.r8 = shadow_gpa;
            let mut regs = before;

            assert!(handle_with(&mut regs, &mut backend));
            assert_only_rax_changed(&before, &regs, 0);
            assert_eq!(backend.recorded_hook_add, None);

            // Setting NPT Present (bit 0) + NX (bit 63) makes the leaf valid on AMD.
            tables.set_entry(4, 5, shadow_leaf_hpa | (1u64 << 63) | 0x1);
            let mut regs2 = before;
            assert!(handle_with(&mut regs2, &mut backend));
            assert_only_rax_changed(&before, &regs2, 1);
            assert_eq!(
                backend.recorded_hook_add,
                Some((0x0000_0000_0040_0000, shadow_leaf_hpa))
            );
        }
    }

    #[test]
    fn dispatches_hook_remove_page_masked_and_hide_page_with_single_page_count() {
        // HcType::HookRemove page-masks `regs.rdx & !PAGE_MASK`.
        for (ret, expected_rax) in [(true, 1u64), (false, 0u64)] {
            let mut backend = MockBackend::new();
            backend.hook_remove_ret = ret;
            let mut before = seeded_regs(HcInfo::new(HcType::HookRemove, ALLOWED_KEY).raw());
            before.rdx = 0x0000_0002_CAFE_BFFF;
            let mut regs = before;

            assert!(handle_with(&mut regs, &mut backend));
            assert_only_rax_changed(&before, &regs, expected_rax);
            assert_eq!(
                backend.calls,
                std::vec![Call::HookRemove {
                    target_gpa: 0x0000_0002_CAFE_B000,
                }]
            );
        }

        // HcType::HidePage forwards raw `regs.rdx` and `page_count = 1`.
        for (ret, expected_rax) in [(true, 1u64), (false, 0u64)] {
            let mut backend = MockBackend::new();
            backend.hide_page_ret = ret;
            let mut before = seeded_regs(HcInfo::new(HcType::HidePage, ALLOWED_KEY).raw());
            before.rdx = 0x0000_0003_DEAD_BEEF;
            let mut regs = before;

            assert!(handle_with(&mut regs, &mut backend));
            assert_only_rax_changed(&before, &regs, expected_rax);
            assert_eq!(
                backend.calls,
                std::vec![Call::HidePage {
                    target_gpa: 0x0000_0003_DEAD_BEEF,
                    page_count: 1,
                }]
            );
        }
    }

    #[test]
    fn dispatches_add_log_preserving_rax_and_flush_logs_truncating_count_u16() {
        // HcType::AddLog must NOT overwrite `regs.rax` or any other register.
        {
            let mut backend = MockBackend::new();
            let mut before = seeded_regs(HcInfo::new(HcType::AddLog, ALLOWED_KEY).raw());
            before.rax = 0x1122_3344_5566_7788;
            let mut regs = before;

            assert!(handle_with(&mut regs, &mut backend));
            assert_eq!(regs, before);
            assert_eq!(backend.calls, std::vec![Call::AddLog(before)]);
        }

        // HcType::FlushLogs truncates `regs.r8` to `u16` and reads `guest_cr3()` before flushing.
        for (raw_r8, expected_u16, flushed) in [
            (0xABCD_EF01_2345_002Au64, 0x002Au16, 17usize),
            (0x0000_0000_0001_0000u64, 0u16, 0usize),
            (0xFFFF_FFFF_FFFF_FFFFu64, u16::MAX, 800usize),
        ] {
            let mut backend = MockBackend::new();
            backend.guest_cr3_val = Cr3::from_raw(0x0000_0007_7777_0000);
            backend.flush_logs_ret = flushed;

            let mut before = seeded_regs(HcInfo::new(HcType::FlushLogs, ALLOWED_KEY).raw());
            before.rdx = 0x0000_0123_4567_89A0;
            before.r8 = raw_r8;
            let mut regs = before;

            assert!(handle_with(&mut regs, &mut backend));
            assert_only_rax_changed(&before, &regs, flushed as u64);
            assert_eq!(
                backend.calls,
                std::vec![
                    Call::GuestCr3,
                    Call::FlushLogs {
                        guest_cr3: 0x0000_0007_7777_0000,
                        guest_va: 0x0000_0123_4567_89A0,
                        count: expected_u16,
                    },
                ]
            );
        }
    }

    #[test]
    fn mem_op_layout_and_constants_pins() {
        assert_eq!(HcType::MemRead as u64, 11);
        assert_eq!(HcType::MemWrite as u64, 12);
        assert_eq!(size_of::<MemOpRequest>(), 40);
        assert_eq!(align_of::<MemOpRequest>(), 8);
        assert_eq!(offset_of!(MemOpRequest, target_cr3), 0);
        assert_eq!(offset_of!(MemOpRequest, target_addr), 8);
        assert_eq!(offset_of!(MemOpRequest, buf_va), 16);
        assert_eq!(offset_of!(MemOpRequest, len), 24);
        assert_eq!(offset_of!(MemOpRequest, flags), 32);
        assert_eq!(size_of::<HcMemStatus>(), 2);
        assert_eq!(align_of::<HcMemStatus>(), 2);
        assert_eq!(size_of::<MemOpResponse>(), 8);
        assert_eq!(align_of::<MemOpResponse>(), 8);
        assert_eq!(MAX_MEM_OP_LEN, 64 * 1024);
        assert_eq!(MEM_OP_FLAG_PHYSICAL, 1);
        assert_eq!(MEM_OP_FLAG_MASK, 1);
        assert_eq!(MEM_OP_RESP_STATUS_MASK, 0xFFFF);
        assert_eq!(MEM_OP_RESP_ACK_BIT, 1 << 31);
        assert_eq!(MEM_OP_RESP_BYTES_SHIFT, 32);
        assert_eq!(mem::guest::IDENTITY_MAP_LIMIT, 1u64 << 39);
    }

    #[test]
    fn mem_op_rejects_invalid_inputs_with_zero_backend_calls_and_preserves_other_regs() {
        let valid_virt = MemOpRequest {
            target_cr3: 0x0000_0001_0020_0000,
            target_addr: 0xFFFF_F800_1234_5000,
            buf_va: 0x0000_7FF6_0001_0000,
            len: 256,
            flags: 0,
        };
        let valid_phys = MemOpRequest {
            target_cr3: 0,
            target_addr: 0x0000_0000_1000_0000,
            buf_va: 0x0000_7FF6_0001_0000,
            len: 256,
            flags: MEM_OP_FLAG_PHYSICAL,
        };

        let cases: &[(MemOpRequest, HcMemStatus)] = &[
            // Bad flags (checked before length/address).
            (
                MemOpRequest {
                    flags: 1 << 1,
                    len: 0,
                    target_addr: 0x0000_8000_0000_0000,
                    ..valid_virt
                },
                HcMemStatus::InvalidFlags,
            ),
            (
                MemOpRequest {
                    flags: MEM_OP_FLAG_PHYSICAL | (1 << 1),
                    ..valid_phys
                },
                HcMemStatus::InvalidFlags,
            ),
            (
                MemOpRequest {
                    flags: 1 << 63,
                    ..valid_virt
                },
                HcMemStatus::InvalidFlags,
            ),
            (
                MemOpRequest {
                    flags: u64::MAX,
                    ..valid_virt
                },
                HcMemStatus::InvalidFlags,
            ),
            // Zero length & > MAX_MEM_OP_LEN (checked before address).
            (
                MemOpRequest {
                    len: 0,
                    target_addr: 0x0000_8000_0000_0000,
                    ..valid_virt
                },
                HcMemStatus::InvalidLength,
            ),
            (
                MemOpRequest {
                    len: 0,
                    ..valid_phys
                },
                HcMemStatus::InvalidLength,
            ),
            (
                MemOpRequest {
                    len: MAX_MEM_OP_LEN + 1,
                    ..valid_virt
                },
                HcMemStatus::InvalidLength,
            ),
            (
                MemOpRequest {
                    len: MAX_MEM_OP_LEN + 1,
                    ..valid_phys
                },
                HcMemStatus::InvalidLength,
            ),
            (
                MemOpRequest {
                    len: u64::MAX,
                    ..valid_virt
                },
                HcMemStatus::InvalidLength,
            ),
            // Non-canonical target VA (virtual mode) and non-canonical buf_va (virtual & physical).
            (
                MemOpRequest {
                    target_addr: 0x0000_8000_0000_0000,
                    ..valid_virt
                },
                HcMemStatus::InvalidAddress,
            ),
            (
                MemOpRequest {
                    target_addr: 0xFFFF_7FFF_FFFF_FFFF,
                    ..valid_virt
                },
                HcMemStatus::InvalidAddress,
            ),
            (
                MemOpRequest {
                    target_addr: 0x0001_0000_0000_0000,
                    ..valid_virt
                },
                HcMemStatus::InvalidAddress,
            ),
            (
                MemOpRequest {
                    buf_va: 0x0000_8000_0000_0000,
                    ..valid_virt
                },
                HcMemStatus::InvalidAddress,
            ),
            (
                MemOpRequest {
                    buf_va: 0xFFFF_7FFF_FFFF_FFFF,
                    ..valid_phys
                },
                HcMemStatus::InvalidAddress,
            ),
            // Canonical hole crossing on target_addr and buf_va.
            (
                MemOpRequest {
                    target_addr: 0x0000_7FFF_FFFF_FFFF,
                    len: 2,
                    ..valid_virt
                },
                HcMemStatus::InvalidAddress,
            ),
            (
                MemOpRequest {
                    target_addr: 0x0000_7FFF_FFFF_F800,
                    len: 0x1000,
                    ..valid_virt
                },
                HcMemStatus::InvalidAddress,
            ),
            (
                MemOpRequest {
                    buf_va: 0x0000_7FFF_FFFF_FFFF,
                    len: 2,
                    ..valid_virt
                },
                HcMemStatus::InvalidAddress,
            ),
            (
                MemOpRequest {
                    buf_va: 0x0000_7FFF_FFFF_F000,
                    len: 0x1001,
                    ..valid_phys
                },
                HcMemStatus::InvalidAddress,
            ),
            // u64 wrapping overflow on target_addr and buf_va.
            (
                MemOpRequest {
                    target_addr: u64::MAX,
                    len: 2,
                    ..valid_virt
                },
                HcMemStatus::InvalidAddress,
            ),
            (
                MemOpRequest {
                    target_addr: 0xFFFF_FFFF_FFFF_F000,
                    len: 0x1001,
                    ..valid_virt
                },
                HcMemStatus::InvalidAddress,
            ),
            (
                MemOpRequest {
                    buf_va: u64::MAX,
                    len: 2,
                    ..valid_virt
                },
                HcMemStatus::InvalidAddress,
            ),
            (
                MemOpRequest {
                    buf_va: 0xFFFF_FFFF_FFFF_F800,
                    len: 0x1000,
                    ..valid_phys
                },
                HcMemStatus::InvalidAddress,
            ),
            // Physical GPA >= 512 GiB, crossing 512 GiB, and physical u64 overflow.
            (
                MemOpRequest {
                    target_addr: mem::guest::IDENTITY_MAP_LIMIT,
                    len: 1,
                    ..valid_phys
                },
                HcMemStatus::InvalidAddress,
            ),
            (
                MemOpRequest {
                    target_addr: mem::guest::IDENTITY_MAP_LIMIT + 0x1000,
                    len: 16,
                    ..valid_phys
                },
                HcMemStatus::InvalidAddress,
            ),
            (
                MemOpRequest {
                    target_addr: mem::guest::IDENTITY_MAP_LIMIT - 1,
                    len: 2,
                    ..valid_phys
                },
                HcMemStatus::InvalidAddress,
            ),
            (
                MemOpRequest {
                    target_addr: mem::guest::IDENTITY_MAP_LIMIT - 0x800,
                    len: 0x1000,
                    ..valid_phys
                },
                HcMemStatus::InvalidAddress,
            ),
            (
                MemOpRequest {
                    target_addr: u64::MAX,
                    len: 1,
                    ..valid_phys
                },
                HcMemStatus::InvalidAddress,
            ),
        ];

        for hc_type in [HcType::MemRead, HcType::MemWrite] {
            for &(req, expected_status) in cases {
                let mut backend = MockBackend::new();
                let mut before = seeded_regs(HcInfo::new(hc_type, ALLOWED_KEY).raw());
                let args = req.to_args();
                before.rdx = args[0];
                before.r8 = args[1];
                before.r9 = args[2];
                before.r10 = args[3];
                before.r11 = args[4];
                let mut regs = before;

                assert!(handle_with(&mut regs, &mut backend));
                assert!(
                    backend.calls.is_empty(),
                    "invalid input must make zero backend calls: {req:?}"
                );

                let expected_resp = MemOpResponse::new(expected_status, 0);
                assert_only_rax_changed(&before, &regs, expected_resp.raw());
                let decoded = MemOpResponse::from_raw(regs.rax);
                assert!(decoded.is_acknowledged());
                assert_eq!(decoded.status(), Some(expected_status));
                assert_eq!(decoded.bytes_transferred(), 0);
            }
        }
    }

    #[test]
    fn dispatches_mem_read_and_mem_write_forwarding_decoded_request_and_response() {
        let requests = [
            MemOpRequest {
                target_cr3: 0x0000_0001_2345_0018,
                target_addr: 0xFFFF_F800_0100_0040,
                buf_va: 0x0000_7FF6_1234_5678,
                len: 1,
                flags: 0,
            },
            MemOpRequest {
                target_cr3: 0x0000_0002_CAFE_0000,
                target_addr: 0x0000_7FFF_FFFF_F000,
                buf_va: 0xFFFF_FFFF_FFFF_F000,
                len: 0x1000,
                flags: 0,
            },
            MemOpRequest {
                target_cr3: 0,
                target_addr: mem::guest::IDENTITY_MAP_LIMIT - MAX_MEM_OP_LEN,
                buf_va: 0x0000_0000_0010_0000,
                len: MAX_MEM_OP_LEN,
                flags: MEM_OP_FLAG_PHYSICAL,
            },
        ];

        let responses = [
            MemOpResponse::new(HcMemStatus::Ok, 1),
            MemOpResponse::new(HcMemStatus::TargetTranslationFailed, 0x0ABC),
            MemOpResponse::new(HcMemStatus::BufferTranslationFailed, 0x1234),
        ];

        for (req, resp) in requests.into_iter().zip(responses) {
            let args = req.to_args();

            // HcType::MemRead
            {
                let mut backend = MockBackend::new();
                backend.mem_read_ret = resp;
                let mut before = seeded_regs(HcInfo::new(HcType::MemRead, ALLOWED_KEY).raw());
                before.rdx = args[0];
                before.r8 = args[1];
                before.r9 = args[2];
                before.r10 = args[3];
                before.r11 = args[4];
                let mut regs = before;

                assert!(handle_with(&mut regs, &mut backend));
                assert_only_rax_changed(&before, &regs, resp.raw());
                assert_eq!(backend.calls, std::vec![Call::MemRead(req)]);
            }

            // HcType::MemWrite
            {
                let mut backend = MockBackend::new();
                backend.mem_write_ret = resp;
                let mut before = seeded_regs(HcInfo::new(HcType::MemWrite, ALLOWED_KEY).raw());
                before.rdx = args[0];
                before.r8 = args[1];
                before.r9 = args[2];
                before.r10 = args[3];
                before.r11 = args[4];
                let mut regs = before;

                assert!(handle_with(&mut regs, &mut backend));
                assert_only_rax_changed(&before, &regs, resp.raw());
                assert_eq!(backend.calls, std::vec![Call::MemWrite(req)]);
            }
        }
    }

    #[test]
    fn handle_with_mem_read_and_mem_write_end_to_end_synthetic_2d_paging() {
        use crate::arch::defs::VirtAddr;
        use crate::mem::map::test_override::with_identity_map;

        struct RealMemOpBackend {
            caller_cr3: Cr3,
            slat_cr3: Cr3,
        }

        impl HypercallBackend for RealMemOpBackend {
            fn guest_cr3(&mut self) -> Cr3 {
                unreachable!("unexpected guest_cr3")
            }
            fn copy_phys(&mut self, _: usize, _: usize, _: u64) -> bool {
                unreachable!("unexpected copy_phys")
            }
            fn copy_virt(&mut self, _: Cr3, _: usize, _: Cr3, _: usize, _: u64) -> bool {
                unreachable!("unexpected copy_virt")
            }
            fn translate_guest_va(&mut self, _: Cr3, _: usize) -> PhysAddr {
                unreachable!("unexpected translate_guest_va")
            }
            fn hyperv_slat_cr3(&mut self) -> Cr3 {
                unreachable!("unexpected hyperv_slat_cr3")
            }
            fn translate_slat(&mut self, _: Cr3, _: usize) -> PhysAddr {
                unreachable!("unexpected translate_slat")
            }
            fn hook_add(&mut self, _: PhysAddr, _: PhysAddr) -> bool {
                unreachable!("unexpected hook_add")
            }
            fn hook_remove(&mut self, _: PhysAddr) -> bool {
                unreachable!("unexpected hook_remove")
            }
            fn hide_page(&mut self, _: PhysAddr, _: usize) -> bool {
                unreachable!("unexpected hide_page")
            }
            fn free_page_count(&mut self) -> usize {
                unreachable!("unexpected free_page_count")
            }
            fn add_log(&mut self, _: &GuestRegs) {
                unreachable!("unexpected add_log")
            }
            fn flush_logs(&mut self, _: Cr3, _: usize, _: u16) -> usize {
                unreachable!("unexpected flush_logs")
            }
            fn mem_read(&mut self, req: MemOpRequest) -> MemOpResponse {
                // SAFETY: Active `with_identity_map` arena owns all SLAT/guest tables and pages.
                unsafe { mem::guest::mem_read_with_slat(self.caller_cr3, self.slat_cr3, req) }
            }
            fn mem_write(&mut self, req: MemOpRequest) -> MemOpResponse {
                // SAFETY: Active `with_identity_map` arena owns all SLAT/guest tables and pages.
                unsafe { mem::guest::mem_write_with_slat(self.caller_cr3, self.slat_cr3, req) }
            }
        }

        // Build a minimal 4-level SLAT + 2 guest address spaces inside `AlignedPages`.
        let arena = AlignedPages::new(40);
        let mut next_page = 1usize;
        let mut alloc_p = || {
            let p = next_page;
            next_page += 1;
            p
        };

        let slat_pml4 = alloc_p();
        let map_slat_4k = |alloc_p: &mut dyn FnMut() -> usize, gpa: u64, hpa_page: usize| {
            let v = VirtAddr(gpa);
            let ensure = |table: usize, idx: usize, alloc_p: &mut dyn FnMut() -> usize| -> usize {
                // SAFETY: In-bounds 8-byte-aligned slot inside `arena.ptr`.
                let cur = unsafe {
                    arena
                        .ptr
                        .add(table * PAGE_SIZE + idx * 8)
                        .cast::<u64>()
                        .read()
                };
                if cur != 0 {
                    ((cur & 0x0000_FFFF_FFFF_F000) as usize) / PAGE_SIZE
                } else {
                    let child = alloc_p();
                    arena.set_entry(table, idx, ((child * PAGE_SIZE) as u64) | 0x7);
                    child
                }
            };
            let pdpt = ensure(slat_pml4, v.pml4e(), alloc_p);
            let pd = ensure(pdpt, v.pdpte(), alloc_p);
            let pt = ensure(pd, v.pde(), alloc_p);
            arena.set_entry(pt, v.pte(), ((hpa_page * PAGE_SIZE) as u64) | 0x7);
            (pt, v.pte())
        };

        // Guest tables (target and caller) at distinct non-identity GPAs.
        let t_pml4_hpa = alloc_p();
        let t_pdpt_hpa = alloc_p();
        let t_pd_hpa = alloc_p();
        let t_pt_hpa = alloc_p();
        let t_pml4_gpa = 0x0010_0000u64;
        let t_pdpt_gpa = 0x0010_1000u64;
        let t_pd_gpa = 0x0010_2000u64;
        let t_pt_gpa = 0x0010_3000u64;

        let c_pml4_hpa = alloc_p();
        let c_pdpt_hpa = alloc_p();
        let c_pd_hpa = alloc_p();
        let c_pt_hpa = alloc_p();
        let c_pml4_gpa = 0x0020_0000u64;
        let c_pdpt_gpa = 0x0020_1000u64;
        let c_pd_gpa = 0x0020_2000u64;
        let c_pt_gpa = 0x0020_3000u64;

        let t_data0_hpa = alloc_p();
        let t_data1_hpa = alloc_p();
        let c_data0_hpa = alloc_p();
        let c_data1_hpa = alloc_p();
        let t_data0_gpa = 0x0030_0000u64;
        let t_data1_gpa = 0x0030_1000u64;
        let c_data0_gpa = 0x0040_0000u64;
        let c_data1_gpa = 0x0040_1000u64;

        for (gpa, hpa) in [
            (t_pml4_gpa, t_pml4_hpa),
            (t_pdpt_gpa, t_pdpt_hpa),
            (t_pd_gpa, t_pd_hpa),
            (t_pt_gpa, t_pt_hpa),
            (c_pml4_gpa, c_pml4_hpa),
            (c_pdpt_gpa, c_pdpt_hpa),
            (c_pd_gpa, c_pd_hpa),
            (c_pt_gpa, c_pt_hpa),
            (t_data0_gpa, t_data0_hpa),
            (t_data1_gpa, t_data1_hpa),
            (c_data0_gpa, c_data0_hpa),
            (c_data1_gpa, c_data1_hpa),
        ] {
            map_slat_4k(&mut alloc_p, gpa, hpa);
        }

        let target_va: u64 = 0xFFFF_F800_0000_0000;
        let caller_va: u64 = 0x0000_0000_0040_0000;
        let tv = VirtAddr(target_va);
        let cv = VirtAddr(caller_va);

        arena.set_entry(t_pml4_hpa, tv.pml4e(), t_pdpt_gpa | 0x3);
        arena.set_entry(t_pdpt_hpa, tv.pdpte(), t_pd_gpa | 0x3);
        arena.set_entry(t_pd_hpa, tv.pde(), t_pt_gpa | 0x3);
        arena.set_entry(t_pt_hpa, tv.pte(), t_data0_gpa | 0x3);
        arena.set_entry(t_pt_hpa, tv.pte() + 1, t_data1_gpa | 0x3);

        arena.set_entry(c_pml4_hpa, cv.pml4e(), c_pdpt_gpa | 0x3);
        arena.set_entry(c_pdpt_hpa, cv.pdpte(), c_pd_gpa | 0x3);
        arena.set_entry(c_pd_hpa, cv.pde(), c_pt_gpa | 0x3);
        arena.set_entry(c_pt_hpa, cv.pte(), c_data0_gpa | 0x3);
        arena.set_entry(c_pt_hpa, cv.pte() + 1, c_data1_gpa | 0x3);

        // Seed 64 bytes straddling target page 0 (+0xFE0..+0x1000) and page 1 (+0x0..+0x20).
        let read_payload: [u8; 64] =
            core::array::from_fn(|i| (i as u8).wrapping_mul(7).wrapping_add(1));
        // SAFETY: Ranges lie strictly within owned `arena.ptr`.
        unsafe {
            core::ptr::copy_nonoverlapping(
                read_payload.as_ptr(),
                arena.ptr.add(t_data0_hpa * PAGE_SIZE + 0xFE0),
                32,
            );
            core::ptr::copy_nonoverlapping(
                read_payload.as_ptr().add(32),
                arena.ptr.add(t_data1_hpa * PAGE_SIZE),
                32,
            );
        }

        let mut backend = RealMemOpBackend {
            caller_cr3: Cr3::from_raw(c_pml4_gpa),
            slat_cr3: Cr3::from_raw((slat_pml4 * PAGE_SIZE) as u64),
        };

        // 1. Cross-page virtual MemRead through `handle_with`.
        let req_read = MemOpRequest {
            target_cr3: t_pml4_gpa,
            target_addr: target_va + 0xFE0,
            buf_va: caller_va + 0xFF0,
            len: 64,
            flags: 0,
        };
        let mut before = seeded_regs(HcInfo::new(HcType::MemRead, ALLOWED_KEY).raw());
        let args = req_read.to_args();
        before.rdx = args[0];
        before.r8 = args[1];
        before.r9 = args[2];
        before.r10 = args[3];
        before.r11 = args[4];
        let mut regs = before;

        // SAFETY: `arena.ptr` is 4 KiB-aligned and live for the closure.
        let handled =
            unsafe { with_identity_map(arena.ptr, || handle_with(&mut regs, &mut backend)) };
        assert!(handled);
        assert_only_rax_changed(
            &before,
            &regs,
            MemOpResponse::new(HcMemStatus::Ok, 64).raw(),
        );

        let mut copied_out = [0u8; 64];
        // SAFETY: Ranges lie strictly within owned `arena.ptr`.
        unsafe {
            core::ptr::copy_nonoverlapping(
                arena.ptr.add(c_data0_hpa * PAGE_SIZE + 0xFF0),
                copied_out.as_mut_ptr(),
                16,
            );
            core::ptr::copy_nonoverlapping(
                arena.ptr.add(c_data1_hpa * PAGE_SIZE),
                copied_out.as_mut_ptr().add(16),
                48,
            );
        }
        assert_eq!(copied_out, read_payload);

        // 2. Unmap target page 1 -> MemWrite across boundary writes exact 32-byte prefix and
        //    returns `TargetTranslationFailed` with `bytes_transferred == 32` in `regs.rax`.
        arena.set_entry(t_pt_hpa, tv.pte() + 1, 0);
        let write_payload: [u8; 64] = core::array::from_fn(|i| 0xA0u8.wrapping_add(i as u8));
        // SAFETY: Ranges lie strictly within owned `arena.ptr`.
        unsafe {
            core::ptr::copy_nonoverlapping(
                write_payload.as_ptr(),
                arena.ptr.add(c_data0_hpa * PAGE_SIZE + 0xFF0),
                16,
            );
            core::ptr::copy_nonoverlapping(
                write_payload.as_ptr().add(16),
                arena.ptr.add(c_data1_hpa * PAGE_SIZE),
                48,
            );
        }

        let mut before_w = seeded_regs(HcInfo::new(HcType::MemWrite, ALLOWED_KEY).raw());
        before_w.rdx = args[0];
        before_w.r8 = args[1];
        before_w.r9 = args[2];
        before_w.r10 = args[3];
        before_w.r11 = args[4];
        let mut regs_w = before_w;

        // SAFETY: `arena.ptr` is 4 KiB-aligned and live for the closure.
        let handled_w =
            unsafe { with_identity_map(arena.ptr, || handle_with(&mut regs_w, &mut backend)) };
        assert!(handled_w);
        assert_only_rax_changed(
            &before_w,
            &regs_w,
            MemOpResponse::new(HcMemStatus::TargetTranslationFailed, 32).raw(),
        );

        let mut target_prefix = [0u8; 32];
        // SAFETY: Range lies strictly within owned `arena.ptr`.
        unsafe {
            core::ptr::copy_nonoverlapping(
                arena.ptr.add(t_data0_hpa * PAGE_SIZE + 0xFE0),
                target_prefix.as_mut_ptr(),
                32,
            );
        }
        assert_eq!(target_prefix, write_payload[..32]);
    }
}
