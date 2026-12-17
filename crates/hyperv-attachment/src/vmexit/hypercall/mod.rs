//! Hypercall dispatch over `CPUID` VMEXITs (`vmexit/hypercall/hypercall.{hpp,cpp}`).
//!
//! Reference sources:
//! - `reference-hyper-reV/hyperv-attachment/src/vmexit/hypercall/hypercall.hpp`
//! - `reference-hyper-reV/hyperv-attachment/src/vmexit/hypercall/hypercall.cpp`
//!
//! # Protocol, §5 #12 Fix, & Lock Hierarchy (`docs/PORTING.md` §4, §5 #12, #65)
//!
//! - Every hypercall arrives via a `CPUID` VMEXIT with [`HcInfo`] packed in `regs.rcx`
//!   (bits `[15:0]` = [`HcType`], bits `[63:16]` = 48-bit per-boot key cached from
//!   `BootInfo::hypercall_key` during [`init`]). Calls with a key mismatch
//!   (`!info.matches_key(boot_key)`) or unknown hypercall type (`info.hc_type().is_none()`) return
//!   `false` silently without mutating `regs` or invoking any subsystem.
//! - **[`HcType::AddLog`] (`9`)**: permitted from any guest CR3 when the per-boot key matches
//!   **and** `arch::guest_cpl() == 0` (kernel monitor stubs). Non-zero CPL fails silently
//!   (`return false`, `regs` untouched). Appends to the log ring and intentionally does **not**
//!   overwrite `regs.rax`, preserving the guest's pre-exit register snapshot verbatim.
//! - **[`HcType::BindSession`] (`15`)**: authenticates with the per-boot key, clears any stale
//!   kernel CR3 capture state (`CAPTURE_PROBE_VA` and `CAPTURED_KERNEL_CR3`), sets `BOUND_CR3`
//!   to the calling vCPU's normalized guest `CR3` (`normalize_cr3(guest_cr3)`, allowing
//!   authenticated (re)binding across sequential controller launches or after abrupt exit; rejects
//!   mismatched non-zero `regs.rdx` or zero normalized caller CR3 silently) and writes
//!   [`BIND_SESSION_ACK`] to `regs.rax`.
//! - **[`HcType::UnbindSession`] (`16`)**: authenticates with the per-boot key, atomically
//!   clears `BOUND_CR3` to `0` iff `BOUND_CR3 == normalize_cr3(guest_cr3)`, clears both
//!   `CAPTURE_PROBE_VA` and `CAPTURED_KERNEL_CR3`, and writes [`UNBIND_SESSION_ACK`] to
//!   `regs.rax`; unbound or mismatched-CR3 callers fail silently.
//! - **[`HcType::KernelCr3`] (`17`)**: requires a valid per-boot key and matching bound CR3; takes
//!   canonical upper-half kernel `probe_va` in `regs.rdx` and flags in `regs.r8` (only bit 0,
//!   [`KERNEL_CR3_FLAG_REFRESH`], is defined; invalid flags or non-kernel VAs return `0` without
//!   arming). When `!refresh`, returns normalized caller CR3 immediately if it translates
//!   `probe_va` to a valid guarded page (non-KVA fast path, no arming), else returns cached
//!   `CAPTURED_KERNEL_CR3` if still valid for `probe_va`; otherwise clears cached CR3, arms
//!   `CAPTURE_PROBE_VA = probe_va` (`Release`) for on-demand CPL-0 observation via
//!   [`observe_cpl0_cr3_if_armed`], and returns `0`.
//! - **All other hypercalls**: require a bound controller session whose pinned normalized `CR3`
//!   matches the calling vCPU's normalized `arch::guest_cr3()`; unbound or mismatched callers fail
//!   silently (`return false`, `regs` untouched).
//! - **[`HcType::PhysMemOp`] (`2`) and [`HcType::VirtMemOp`] (`3`)**: legacy unguarded memory-copy
//!   opcodes are **disabled** (for authenticated, CR3-bound callers they set `regs.rax = 0` and
//!   return `true` without invoking any copy path; callers must use guarded `MemRead`/`MemWrite`).
//! - **`HcType::HookAdd` (`5`), `HcType::HookSwap` (`13`), and `HcType::HookSwapPair` (`14`)**:
//!   decode `[rdx, r8, r9, r10, r11]` into [`HookShadowRequest`] / [`HookSwapPairRequest`],
//!   validate the transient 4 KiB staging VA range and flags upfront via
//!   [`crate::mem::guest::validate_hook_shadow_request`] /
//!   [`crate::mem::guest::validate_hook_swap_pair_request`] (setting `regs.rax = 0` with zero
//!   hook backend calls on invalid input), and forward the caller's `guest_cr3` to
//!   [`crate::slat::hook::add`] / [`crate::slat::hook::swap`] / [`crate::slat::hook::swap_pair`]
//!   so Ring -1 copies the staging bytes into a Ring -1 hidden-heap shadow page.
//! - [`HcType::FlushLogs`] truncates the requested count in `regs.r8` to `u16`
//!   (`static_cast<std::uint16_t>(regs.r8)`), rejects null / non-canonical / hole-crossing /
//!   wrapping `regs.rdx` upfront when `count > 0` (`regs.rax = 0`, zero `logs::flush` call), and
//!   routes the copy through guarded `logs::flush` (`mem::guest::write_virt_guarded`:
//!   `is_valid_va_range`, `< 512 GiB` bounded walks, `PhysMemGuard`, all-or-nothing validation
//!   with zero partial write/leak on invalid or unmapped ranges).
//! - [`HcType::HidePage`] forwards `(regs.rdx, 1)` to [`crate::slat::hook::hide`] (matching C++'s
//!   default argument `page_count = 1` in `slat/hook/hide.hpp:14`), invokes
//!   [`crate::slat::hook::cache::flush_all`] strictly after the mapping update completes whenever
//!   any SLAT PTE changed (including partial failures where `HYPERV` changed before `SHADOW`
//!   failed), and reports `outcome.ok` (`1` or `0`) in `regs.rax`.
//! - [`HcType::MemRead`] (`11`) and [`HcType::MemWrite`] (`12`) decode `[rdx, r8, r9, r10, r11]`
//!   into [`MemOpRequest`], run [`crate::mem::guest::validate_mem_op_request`] upfront with zero
//!   memory-op backend calls on invalid input, execute the bounds-checked 2D transfer core when
//!   valid, store [`MemOpResponse::raw`] in `regs.rax`, and return `true` so `vmexit::detour`
//!   writes it back.
//! - **Not NMI-safe:** hypercall arms may acquire Lock Levels 1–5 (`SHADOW_MTX`, `HOOKS`,
//!   `logs::STATE`, `slab::BUCKETS`, `page::PAGE_MTX`). Caller must hold **no** attachment locks.

use crate::arch;
use crate::arch::defs::{PAGE_MASK, PAGE_SHIFT, PAGE_SIZE, PhysAddr};
use crate::logs;
use crate::mem;
use crate::slat;
use core::mem::{align_of, offset_of, size_of};
use core::sync::atomic::{AtomicU64, Ordering};
use ia32::cr::Cr3;
use shared::boot_info::BootInfo;
use shared::guest_regs::GuestRegs;
use shared::hypercall::{
    BIND_SESSION_ACK, CR3_PAGE_TABLE_MASK, DUAL_MAP_FLAG_ALLOW_A_EQ_ORIG,
    DUAL_MAP_FLAG_BACKING_VA, DUAL_MAP_FLAG_MASK, DUAL_MAP_FLAG_SHADOW_RX,
    DUAL_MAP_RESP_ACK_BIT, DUAL_MAP_RESP_EPOCH_SHIFT, DUAL_MAP_RESP_QUIESCED_BIT,
    DUAL_MAP_RESP_STATUS_MASK, DualMapRequest, DualMapResponse, DualMapStatus,
    HOOK_SHADOW_FLAG_MASK, HOOK_SHADOW_PAGE_SIZE, HYPERCALL_KEY_MASK, HcInfo, HcMemStatus, HcType,
    HookShadowRequest, HookSwapPairRequest, KERNEL_CR3_FLAG_MASK, KERNEL_CR3_FLAG_REFRESH,
    MAX_MEM_OP_LEN, MEM_OP_FLAG_MASK, MEM_OP_FLAG_PHYSICAL, MEM_OP_RESP_ACK_BIT,
    MEM_OP_RESP_BYTES_SHIFT, MEM_OP_RESP_STATUS_MASK, MemOpRequest, MemOpResponse,
    UNBIND_SESSION_ACK, is_valid_key_value, normalize_cr3,
};

/// Return sentinel written to `regs.rax` by [`HcType::Test`] (`hypercall.cpp:21`).
pub const TEST_MAGIC: u64 = 0x1337;

/// Bitmask clearing the 12-bit 4 KiB page offset (`~page_mask`, `0xFFFF_FFFF_FFFF_F000`).
const PAGE_ALIGN_MASK: u64 = !(PAGE_MASK as u64);

/// Per-boot 48-bit authentication key cached from `BootInfo::hypercall_key` during [`init`].
///
/// `0` means uninitialized or invalid key (fail-closed: `HcInfo::matches_key(0)` is always `false`).
static BOOT_KEY: AtomicU64 = AtomicU64::new(0);

/// Active normalized controller `CR3` (`normalize_cr3(raw)`) set via `HcType::BindSession`
/// and cleared to `0` via `HcType::UnbindSession`.
///
/// `0` means no controller session is bound (all non-`AddLog`/non-`BindSession` hypercalls fail
/// silently).
static BOUND_CR3: AtomicU64 = AtomicU64::new(0);

/// Last validated normalized CPL-0 kernel `CR3` captured on demand for KVA-Shadow (KPTI)
/// guests via [`observe_cpl0_cr3_if_armed`].
///
/// Lock-free and allocation-free; cleared on `init`, `BindSession`, `UnbindSession`, and
/// `HcType::KernelCr3` refresh/stale-rearm paths.
static CAPTURED_KERNEL_CR3: AtomicU64 = AtomicU64::new(0);

/// Armed canonical upper-half kernel probe VA (`0` when disarmed) watched by
/// [`observe_cpl0_cr3_if_armed`] on non-NMI VMEXITs.
///
/// Lock-free and allocation-free; when `0`, the VMEXIT fast path returns after a single
/// `Ordering::Acquire` load without touching VMCS/VMCB or page tables. Cleared on `init`,
/// `BindSession`, `UnbindSession`, and immediately upon capturing a valid CPL-0 kernel `CR3`.
static CAPTURE_PROBE_VA: AtomicU64 = AtomicU64::new(0);

/// Caches the per-boot 48-bit hypercall key from `bi.hypercall_key` and clears any bound session
/// and on-demand kernel CR3 capture state.
///
/// Invalid keys (`0` or non-zero upper 16 bits) store `0` (fail-closed). Called once during
/// single-threaded `vmexit::init` strictly before any VMEXIT executes.
#[inline]
pub fn init(bi: &BootInfo) {
    let key = if is_valid_key_value(bi.hypercall_key) {
        bi.hypercall_key
    } else {
        0
    };
    BOOT_KEY.store(key, Ordering::Release);
    BOUND_CR3.store(0, Ordering::Release);
    CAPTURE_PROBE_VA.store(0, Ordering::Release);
    CAPTURED_KERNEL_CR3.store(0, Ordering::Release);
}

/// Returns the cached per-boot 48-bit hypercall key (`0` when uninitialized/invalid).
#[must_use]
#[inline]
pub fn boot_key() -> u64 {
    BOOT_KEY.load(Ordering::Acquire)
}

/// Returns the currently bound normalized controller `CR3` (`0` when unbound).
#[must_use]
#[inline]
pub fn bound_cr3() -> u64 {
    BOUND_CR3.load(Ordering::Acquire)
}

/// Returns the last captured normalized CPL-0 kernel `CR3` (`0` when empty).
#[must_use]
#[inline]
pub fn captured_kernel_cr3() -> u64 {
    CAPTURED_KERNEL_CR3.load(Ordering::Acquire)
}

/// Returns the currently armed kernel capture probe VA (`0` when disarmed).
#[must_use]
#[inline]
pub fn capture_probe_va() -> u64 {
    CAPTURE_PROBE_VA.load(Ordering::Acquire)
}

/// Atomically clears any stale captured kernel CR3 and arms CPL-0 capture for `probe_va`.
#[inline]
fn arm_kernel_cr3_capture_global(probe_va: u64) {
    CAPTURE_PROBE_VA.store(0, Ordering::Release);
    CAPTURED_KERNEL_CR3.store(0, Ordering::Release);
    CAPTURE_PROBE_VA.store(probe_va, Ordering::Release);
}

/// Atomically binds (or re-binds) [`BOUND_CR3`] to `normalized_cr3`, returning `true` for any
/// non-zero normalized 48-bit page-table root and `false` if `normalized_cr3 == 0`.
///
/// Clears both [`CAPTURE_PROBE_VA`] and [`CAPTURED_KERNEL_CR3`] so a newly bound controller
/// session never inherits stale capture state from a prior session.
#[inline]
fn try_bind_cr3_global(normalized_cr3: u64) -> bool {
    if normalized_cr3 == 0 {
        return false;
    }
    CAPTURE_PROBE_VA.store(0, Ordering::Release);
    CAPTURED_KERNEL_CR3.store(0, Ordering::Release);
    BOUND_CR3.store(normalized_cr3, Ordering::Release);
    true
}

/// Atomically clears [`BOUND_CR3`] from `normalized_cr3` back to `0`, returning `true` iff
/// `normalized_cr3 != 0` and `BOUND_CR3` currently matched `normalized_cr3`.
///
/// On successful unbind, disarms [`CAPTURE_PROBE_VA`] and clears [`CAPTURED_KERNEL_CR3`].
#[inline]
fn try_unbind_cr3_global(normalized_cr3: u64) -> bool {
    if normalized_cr3 == 0 {
        return false;
    }
    let ok = BOUND_CR3
        .compare_exchange(normalized_cr3, 0, Ordering::AcqRel, Ordering::Acquire)
        .is_ok();
    if ok {
        CAPTURE_PROBE_VA.store(0, Ordering::Release);
        CAPTURED_KERNEL_CR3.store(0, Ordering::Release);
    }
    ok
}

/// Resets [`BOOT_KEY`], [`BOUND_CR3`], [`CAPTURED_KERNEL_CR3`], and [`CAPTURE_PROBE_VA`] to `0`
/// for host/Miri unit tests.
#[cfg(test)]
pub(crate) fn reset_for_test() {
    BOOT_KEY.store(0, Ordering::Release);
    BOUND_CR3.store(0, Ordering::Release);
    CAPTURE_PROBE_VA.store(0, Ordering::Release);
    CAPTURED_KERNEL_CR3.store(0, Ordering::Release);
}

const _: () = {
    assert!(size_of::<usize>() == 8);
    assert!(size_of::<PhysAddr>() == 8);
    assert!(PAGE_SHIFT == 12);
    assert!(PAGE_SIZE == 0x1000);
    assert!(PAGE_MASK == 0x0FFF);
    assert!(PAGE_SIZE == (1usize << PAGE_SHIFT));
    assert!(PAGE_ALIGN_MASK == 0xFFFF_FFFF_FFFF_F000);
    assert!(TEST_MAGIC == 0x1337);
    assert!(HYPERCALL_KEY_MASK == 0x0000_FFFF_FFFF_FFFF);
    assert!(BIND_SESSION_ACK == 0x4856_4249_4E44_0001);
    assert!(UNBIND_SESSION_ACK == 0x4856_554E_4244_0001);
    assert!(UNBIND_SESSION_ACK != BIND_SESSION_ACK);
    assert!(CR3_PAGE_TABLE_MASK == 0x0000_FFFF_FFFF_F000);
    assert!(CR3_PAGE_TABLE_MASK == Cr3::PAGE_DIRECTORY_MASK);
    assert!(
        normalize_cr3(u64::MAX) == (Cr3::from_raw(u64::MAX).address_of_page_directory() << PAGE_SHIFT)
    );
    assert!(normalize_cr3(0x000F_0000_0000_0018) == 0);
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
    assert!(HcType::HookSwap as u64 == 13);
    assert!(HcType::HookSwapPair as u64 == 14);
    assert!(HcType::BindSession as u64 == 15);
    assert!(HcType::UnbindSession as u64 == 16);
    assert!(HcType::KernelCr3 as u64 == 17);
    assert!(HcType::DualMapSet as u64 == 18);
    assert!(HcType::DualMapRemove as u64 == 19);
    assert!(KERNEL_CR3_FLAG_REFRESH == 1);
    assert!(KERNEL_CR3_FLAG_MASK == KERNEL_CR3_FLAG_REFRESH);
    assert!(DUAL_MAP_FLAG_BACKING_VA == 1);
    assert!(DUAL_MAP_FLAG_ALLOW_A_EQ_ORIG == 2);
    assert!(DUAL_MAP_FLAG_SHADOW_RX == 4);
    assert!(DUAL_MAP_FLAG_MASK == 7);
    assert!(DUAL_MAP_RESP_STATUS_MASK == 0xFFFF);
    assert!(DUAL_MAP_RESP_QUIESCED_BIT == (1u64 << 16));
    assert!(DUAL_MAP_RESP_ACK_BIT == (1u64 << 31));
    assert!(DUAL_MAP_RESP_EPOCH_SHIFT == 32);
    assert!(size_of::<DualMapRequest>() == 40);
    assert!(align_of::<DualMapRequest>() == 8);
    assert!(offset_of!(DualMapRequest, target_gpa) == 0);
    assert!(offset_of!(DualMapRequest, backing_a) == 8);
    assert!(offset_of!(DualMapRequest, backing_b) == 16);
    assert!(offset_of!(DualMapRequest, flags) == 24);
    assert!(offset_of!(DualMapRequest, reserved) == 32);
    assert!(size_of::<DualMapStatus>() == 2);
    assert!(align_of::<DualMapStatus>() == 2);
    assert!(size_of::<DualMapResponse>() == 8);
    assert!(align_of::<DualMapResponse>() == 8);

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
    assert!(HOOK_SHADOW_PAGE_SIZE == PAGE_SIZE as u64);
    assert!(HOOK_SHADOW_FLAG_MASK == 0);
    assert!(size_of::<HookShadowRequest>() == 40);
    assert!(align_of::<HookShadowRequest>() == 8);
    assert!(offset_of!(HookShadowRequest, target_gpa) == 0);
    assert!(offset_of!(HookShadowRequest, staging_va) == 8);
    assert!(offset_of!(HookShadowRequest, staging_len) == 16);
    assert!(offset_of!(HookShadowRequest, flags) == 24);
    assert!(offset_of!(HookShadowRequest, reserved) == 32);
    assert!(size_of::<HookSwapPairRequest>() == 40);
    assert!(align_of::<HookSwapPairRequest>() == 8);
    assert!(offset_of!(HookSwapPairRequest, target0_gpa) == 0);
    assert!(offset_of!(HookSwapPairRequest, staging0_va) == 8);
    assert!(offset_of!(HookSwapPairRequest, target1_gpa) == 16);
    assert!(offset_of!(HookSwapPairRequest, staging1_va) == 24);
    assert!(offset_of!(HookSwapPairRequest, staging_len) == 32);
    assert!(mem::guest::IDENTITY_MAP_LIMIT == (1u64 << 39));

    const SAMPLE_KEY: u64 = 0xA1B2_C3D4_E5F6;
    let probe = HcInfo::new(HcType::FlushLogs, SAMPLE_KEY);
    assert!(probe.matches_key(SAMPLE_KEY));
    assert!(matches!(probe.hc_type(), Some(HcType::FlushLogs)));
    let probe_r = HcInfo::new(HcType::MemRead, SAMPLE_KEY);
    assert!(probe_r.matches_key(SAMPLE_KEY));
    assert!(matches!(probe_r.hc_type(), Some(HcType::MemRead)));
    let probe_w = HcInfo::new(HcType::MemWrite, SAMPLE_KEY);
    assert!(probe_w.matches_key(SAMPLE_KEY));
    assert!(matches!(probe_w.hc_type(), Some(HcType::MemWrite)));
    let probe_swap = HcInfo::new(HcType::HookSwap, SAMPLE_KEY);
    assert!(probe_swap.matches_key(SAMPLE_KEY));
    assert!(matches!(probe_swap.hc_type(), Some(HcType::HookSwap)));
    let probe_swap_pair = HcInfo::new(HcType::HookSwapPair, SAMPLE_KEY);
    assert!(probe_swap_pair.matches_key(SAMPLE_KEY));
    assert!(matches!(
        probe_swap_pair.hc_type(),
        Some(HcType::HookSwapPair)
    ));
    let probe_bind = HcInfo::new(HcType::BindSession, SAMPLE_KEY);
    assert!(probe_bind.matches_key(SAMPLE_KEY));
    assert!(matches!(probe_bind.hc_type(), Some(HcType::BindSession)));
    let probe_unbind = HcInfo::new(HcType::UnbindSession, SAMPLE_KEY);
    assert!(probe_unbind.matches_key(SAMPLE_KEY));
    assert!(matches!(probe_unbind.hc_type(), Some(HcType::UnbindSession)));
    let probe_kcr3 = HcInfo::new(HcType::KernelCr3, SAMPLE_KEY);
    assert!(probe_kcr3.matches_key(SAMPLE_KEY));
    assert!(matches!(probe_kcr3.hc_type(), Some(HcType::KernelCr3)));
    let probe_dm_set = HcInfo::new(HcType::DualMapSet, SAMPLE_KEY);
    assert!(probe_dm_set.matches_key(SAMPLE_KEY));
    assert!(matches!(probe_dm_set.hc_type(), Some(HcType::DualMapSet)));
    let probe_dm_rm = HcInfo::new(HcType::DualMapRemove, SAMPLE_KEY);
    assert!(probe_dm_rm.matches_key(SAMPLE_KEY));
    assert!(matches!(probe_dm_rm.hc_type(), Some(HcType::DualMapRemove)));
    assert!(
        HcInfo::from_raw((SAMPLE_KEY << 16) | 20)
            .hc_type()
            .is_none()
    );
    assert!(!HcInfo::new(HcType::Test, SAMPLE_KEY ^ 1).matches_key(SAMPLE_KEY));
    assert!(!HcInfo::new(HcType::Test, 0).matches_key(0));
};

/// Internal dependency seam for [`handle_with`], mirroring the authenticated subsystem operations
/// invoked by `hc::handle` (with legacy unguarded `copy_phys`/`copy_virt` retired).
pub(super) trait HypercallBackend {
    fn boot_key(&self) -> u64;
    fn bound_cr3(&self) -> u64;
    fn try_bind_cr3(&mut self, normalized_cr3: u64) -> bool;
    fn try_unbind_cr3(&mut self, normalized_cr3: u64) -> bool;
    fn guest_cpl(&mut self) -> u8;
    fn guest_cr3(&mut self) -> Cr3;
    fn translate_guest_va(&mut self, target_cr3: Cr3, va: usize) -> PhysAddr;
    fn hook_add(
        &mut self,
        target_gpa: PhysAddr,
        caller_cr3: Cr3,
        staging_va: u64,
        staging_len: u64,
    ) -> bool;
    fn hook_remove(&mut self, target_gpa: PhysAddr) -> bool;
    fn hook_swap(
        &mut self,
        target_gpa: PhysAddr,
        caller_cr3: Cr3,
        staging_va: u64,
        staging_len: u64,
    ) -> bool;
    fn hook_swap_pair(
        &mut self,
        target0_gpa: PhysAddr,
        staging0_va: u64,
        target1_gpa: PhysAddr,
        staging1_va: u64,
        caller_cr3: Cr3,
        staging_len: u64,
    ) -> bool;
    fn hide_page(&mut self, target_gpa: PhysAddr, page_count: usize) -> slat::hook::HideOutcome;
    fn flush_slat_all(&mut self);
    fn free_page_count(&mut self) -> usize;
    fn add_log(&mut self, regs: &GuestRegs);
    fn flush_logs(&mut self, guest_cr3: Cr3, guest_va: usize, count: u16) -> usize;
    fn mem_read(&mut self, req: MemOpRequest) -> MemOpResponse;
    fn mem_write(&mut self, req: MemOpRequest) -> MemOpResponse;
    fn probe_kernel_va(&mut self, candidate_cr3: Cr3, probe_va: u64) -> bool;
    fn captured_kernel_cr3(&self) -> u64;
    fn arm_kernel_cr3_capture(&mut self, probe_va: u64);
    fn dual_map_set(&mut self, caller_cr3: Cr3, req: DualMapRequest) -> DualMapResponse;
    fn dual_map_remove(&mut self, target_gpa: PhysAddr) -> DualMapResponse;
}

/// Injectable core of [`handle`] (`hypercall.cpp:11-126`, hardened with per-boot key, CPL-0
/// `AddLog` gate, CR3 session pinning, and retired legacy `PhysMemOp`/`VirtMemOp`).
///
/// Validates the 48-bit per-boot key, known [`HcType`], CPL-0 gate (for `AddLog`), or bound
/// controller CR3 (for all other opcodes) before invoking any subsystem; returns `false` silently
/// with `regs` completely untouched on any authentication or authorization failure.
#[must_use]
#[inline]
pub(super) fn handle_with<B: HypercallBackend>(regs: &mut GuestRegs, backend: &mut B) -> bool {
    let info = HcInfo::from_raw(regs.rcx);
    if !info.matches_key(backend.boot_key()) {
        return false;
    }

    let Some(hc_type) = info.hc_type() else {
        return false;
    };

    // Kernel monitor stub logging: permitted under arbitrary guest CR3, strictly gated on CPL == 0.
    if matches!(hc_type, HcType::AddLog) {
        if backend.guest_cpl() != 0 {
            return false;
        }
        backend.add_log(regs);
        return true;
    }

    // All non-AddLog hypercalls inspect the calling vCPU's hardware guest CR3.
    let caller_cr3 = backend.guest_cr3();
    let normalized_caller_cr3 = normalize_cr3(caller_cr3.raw());
    if normalized_caller_cr3 == 0 {
        return false;
    }

    // Authenticated controller CR3 (re-)binding whenever the valid per-boot key is presented.
    if matches!(hc_type, HcType::BindSession) {
        if regs.rdx != 0 && normalize_cr3(regs.rdx) != normalized_caller_cr3 {
            return false;
        }
        if !backend.try_bind_cr3(normalized_caller_cr3) {
            return false;
        }
        regs.rax = BIND_SESSION_ACK;
        return true;
    }

    // Authenticated controller session unbind: clears `BOUND_CR3` to 0 iff caller holds it.
    if matches!(hc_type, HcType::UnbindSession) {
        if !backend.try_unbind_cr3(normalized_caller_cr3) {
            return false;
        }
        regs.rax = UNBIND_SESSION_ACK;
        return true;
    }

    // All remaining hypercalls require an active CR3-bound controller session.
    let bound = backend.bound_cr3();
    if bound == 0 || bound != normalized_caller_cr3 {
        return false;
    }

    match hc_type {
        HcType::Test => {
            regs.rax = TEST_MAGIC;
            true
        }

        HcType::CurrCr3 => {
            regs.rax = caller_cr3.raw();
            true
        }

        // Retired legacy unguarded memory-copy opcodes: explicitly fail closed (`rax = 0`)
        // without touching unguarded `copy_phys`/`copy_virt`. Callers must use `MemRead`/`MemWrite`.
        HcType::PhysMemOp | HcType::VirtMemOp => {
            regs.rax = 0;
            true
        }

        HcType::TranslateVa => {
            let target_cr3 = Cr3::from_raw(regs.rdx);
            let va = regs.r8 as usize;

            regs.rax = backend.translate_guest_va(target_cr3, va);
            true
        }

        HcType::HookAdd => {
            let req = HookShadowRequest::from_args([regs.rdx, regs.r8, regs.r9, regs.r10, regs.r11]);
            if !mem::guest::validate_hook_shadow_request(req) {
                regs.rax = 0;
                return true;
            }
            regs.rax = u64::from(backend.hook_add(
                req.target_gpa & PAGE_ALIGN_MASK,
                caller_cr3,
                req.staging_va,
                req.staging_len,
            ));
            true
        }

        HcType::HookRemove => {
            let target_gpa = regs.rdx;

            regs.rax = u64::from(backend.hook_remove(target_gpa & PAGE_ALIGN_MASK));
            true
        }

        HcType::HidePage => {
            let target_gpa = regs.rdx;

            let outcome = backend.hide_page(target_gpa, 1);
            if outcome.ok || outcome.mutated {
                backend.flush_slat_all();
            }
            regs.rax = u64::from(outcome.ok);
            true
        }

        HcType::RemHeapSize => {
            regs.rax = (backend.free_page_count() as u64) << PAGE_SHIFT;
            true
        }

        HcType::FlushLogs => {
            let guest_va = regs.rdx as usize;
            let count = regs.r8 as u16;
            if count > 0
                && (regs.rdx == 0
                    || !mem::guest::is_valid_va_range(
                        regs.rdx,
                        size_of::<shared::log::LogEntry>() as u64,
                    ))
            {
                regs.rax = 0;
                return true;
            }

            regs.rax = backend.flush_logs(caller_cr3, guest_va, count) as u64;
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

        HcType::HookSwap => {
            let req = HookShadowRequest::from_args([regs.rdx, regs.r8, regs.r9, regs.r10, regs.r11]);
            if !mem::guest::validate_hook_shadow_request(req) {
                regs.rax = 0;
                return true;
            }
            regs.rax = u64::from(backend.hook_swap(
                req.target_gpa & PAGE_ALIGN_MASK,
                caller_cr3,
                req.staging_va,
                req.staging_len,
            ));
            true
        }

        HcType::HookSwapPair => {
            let req =
                HookSwapPairRequest::from_args([regs.rdx, regs.r8, regs.r9, regs.r10, regs.r11]);
            if !mem::guest::validate_hook_swap_pair_request(req) {
                regs.rax = 0;
                return true;
            }
            regs.rax = u64::from(backend.hook_swap_pair(
                req.target0_gpa & PAGE_ALIGN_MASK,
                req.staging0_va,
                req.target1_gpa & PAGE_ALIGN_MASK,
                req.staging1_va,
                caller_cr3,
                req.staging_len,
            ));
            true
        }

        HcType::KernelCr3 => {
            let probe_va = regs.rdx;
            let flags = regs.r8;
            if (flags & !KERNEL_CR3_FLAG_MASK) != 0 || !mem::guest::is_kernel_va(probe_va) {
                regs.rax = 0;
                return true;
            }

            let refresh = (flags & KERNEL_CR3_FLAG_REFRESH) != 0;
            if !refresh {
                // Fast path for non-KVA systems: if the calling process's own CR3 already
                // translates `probe_va` to a guarded RAM leaf, return it immediately without
                // arming CPL-0 capture.
                if backend.probe_kernel_va(Cr3::from_raw(normalized_caller_cr3), probe_va) {
                    regs.rax = normalized_caller_cr3;
                    return true;
                }

                // Return previously captured CPL-0 kernel CR3 if still valid for `probe_va`.
                let cached = normalize_cr3(backend.captured_kernel_cr3());
                if cached != 0 && backend.probe_kernel_va(Cr3::from_raw(cached), probe_va) {
                    regs.rax = cached;
                    return true;
                }
            }

            // Refresh requested, no capture yet, or cached CR3 went stale: clear captured CR3
            // and arm on-demand CPL-0 capture for `probe_va`.
            backend.arm_kernel_cr3_capture(probe_va);
            regs.rax = 0;
            true
        }

        HcType::DualMapSet => {
            let req = DualMapRequest::from_args([regs.rdx, regs.r8, regs.r9, regs.r10, regs.r11]);
            let resp = match mem::guest::validate_dual_map_request(req) {
                Ok(()) => backend.dual_map_set(caller_cr3, req),
                Err(status) => DualMapResponse::err(status),
            };
            regs.rax = resp.raw();
            true
        }

        HcType::DualMapRemove => {
            let target_gpa = regs.rdx;
            let resp = match mem::guest::validate_dual_map_remove_gpa(target_gpa) {
                Ok(()) => backend.dual_map_remove(target_gpa),
                Err(status) => DualMapResponse::err(status),
            };
            regs.rax = resp.raw();
            true
        }

        HcType::AddLog | HcType::BindSession | HcType::UnbindSession => unreachable!(),
    }
}

/// Zero-sized production backend constructed exclusively inside `unsafe fn handle`.
struct RealHypercallBackend;

impl HypercallBackend for RealHypercallBackend {
    #[inline]
    fn boot_key(&self) -> u64 {
        boot_key()
    }

    #[inline]
    fn bound_cr3(&self) -> u64 {
        bound_cr3()
    }

    #[inline]
    fn try_bind_cr3(&mut self, normalized_cr3: u64) -> bool {
        try_bind_cr3_global(normalized_cr3)
    }

    #[inline]
    fn try_unbind_cr3(&mut self, normalized_cr3: u64) -> bool {
        try_unbind_cr3_global(normalized_cr3)
    }

    #[inline]
    fn guest_cpl(&mut self) -> u8 {
        // SAFETY: Caller of `handle` guarantees Ring -1 VMEXIT context after `arch::init`.
        unsafe { arch::guest_cpl() }
    }

    #[inline]
    fn guest_cr3(&mut self) -> Cr3 {
        // SAFETY: Caller of `handle` guarantees Ring -1 VMEXIT context after `arch::init`.
        unsafe { arch::guest_cr3() }
    }

    #[inline]
    fn translate_guest_va(&mut self, target_cr3: Cr3, va: usize) -> PhysAddr {
        // SAFETY: Caller of `handle` guarantees Ring -1 VMEXIT context and live active-SLAT /
        // guest tables for `mem::guest::translate_va`.
        unsafe { mem::guest::translate_va(target_cr3, va) }
    }

    #[inline]
    fn hook_add(
        &mut self,
        target_gpa: PhysAddr,
        caller_cr3: Cr3,
        staging_va: u64,
        staging_len: u64,
    ) -> bool {
        // SAFETY: Caller of `handle` guarantees non-NMI context, lock-order cleanliness, and all
        // `slat::hook::add` preconditions.
        unsafe { slat::hook::add(target_gpa, caller_cr3, staging_va, staging_len) }
    }

    #[inline]
    fn hook_remove(&mut self, target_gpa: PhysAddr) -> bool {
        // SAFETY: Caller of `handle` guarantees non-NMI context, lock-order cleanliness, and all
        // `slat::hook::remove` preconditions.
        unsafe { slat::hook::remove(target_gpa) }
    }

    #[inline]
    fn hook_swap(
        &mut self,
        target_gpa: PhysAddr,
        caller_cr3: Cr3,
        staging_va: u64,
        staging_len: u64,
    ) -> bool {
        // SAFETY: Caller of `handle` guarantees non-NMI context, lock-order cleanliness, and all
        // `slat::hook::swap` preconditions.
        unsafe { slat::hook::swap(target_gpa, caller_cr3, staging_va, staging_len) }
    }

    #[inline]
    fn hook_swap_pair(
        &mut self,
        target0_gpa: PhysAddr,
        staging0_va: u64,
        target1_gpa: PhysAddr,
        staging1_va: u64,
        caller_cr3: Cr3,
        staging_len: u64,
    ) -> bool {
        // SAFETY: Caller of `handle` guarantees non-NMI context, lock-order cleanliness, and all
        // `slat::hook::swap_pair` preconditions.
        unsafe {
            slat::hook::swap_pair(
                target0_gpa,
                staging0_va,
                target1_gpa,
                staging1_va,
                caller_cr3,
                staging_len,
            )
        }
    }

    #[inline]
    fn hide_page(&mut self, target_gpa: PhysAddr, page_count: usize) -> slat::hook::HideOutcome {
        // SAFETY: Caller of `handle` guarantees non-NMI context, lock-order cleanliness, and all
        // `slat::hook::hide` preconditions.
        unsafe { slat::hook::hide(target_gpa, page_count) }
    }

    #[inline]
    fn flush_slat_all(&mut self) {
        // SAFETY: `slat::hook::hide` released `HOOKS.write()` before returning; caller of `handle`
        // guarantees non-NMI Ring -1 VMEXIT context, lock-order cleanliness, and all
        // `slat::hook::cache::flush_all` preconditions.
        let _ = unsafe { slat::hook::cache::flush_all() };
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

    #[inline]
    fn probe_kernel_va(&mut self, candidate_cr3: Cr3, probe_va: u64) -> bool {
        // SAFETY: Caller of `handle` guarantees Ring -1 VMEXIT context after `arch::init` and
        // live active-SLAT / guest page tables within `(0, IDENTITY_MAP_LIMIT)`.
        unsafe { mem::guest::probe_kernel_va_guarded(candidate_cr3, probe_va) }
    }

    #[inline]
    fn captured_kernel_cr3(&self) -> u64 {
        captured_kernel_cr3()
    }

    #[inline]
    fn arm_kernel_cr3_capture(&mut self, probe_va: u64) {
        arm_kernel_cr3_capture_global(probe_va);
    }

    #[inline]
    fn dual_map_set(&mut self, caller_cr3: Cr3, req: DualMapRequest) -> DualMapResponse {
        // SAFETY: Caller of `handle` guarantees non-NMI context, lock-order cleanliness, and all
        // `slat::hook::dual_map_set` preconditions.
        unsafe { slat::hook::dual_map_set(caller_cr3, req) }
    }

    #[inline]
    fn dual_map_remove(&mut self, target_gpa: PhysAddr) -> DualMapResponse {
        // SAFETY: Caller of `handle` guarantees non-NMI context, lock-order cleanliness, and all
        // `slat::hook::dual_map_remove` preconditions.
        unsafe { slat::hook::dual_map_remove(target_gpa) }
    }
}

/// Injectable cold slow path for on-demand CPL-0 kernel CR3 observation on non-NMI VMEXITs.
///
/// Lock-free and allocation-free. Guard order:
/// 1. Loads the armed `probe_va`; returns `false` immediately if `0` or not a canonical kernel VA
///    without touching SLAT, CPL, guest CR3, or page tables.
/// 2. Verifies the current vCPU's active SLAT matches our root partition (`HYPERV` or published
///    `SHADOW`); ignores foreign partitions / VTL1 roots.
/// 3. Verifies `guest_cpl() == 0`; ignores CPL 1–3 exits without reading guest CR3 or walking
///    page tables.
/// 4. Normalizes `guest_cr3()` and validates it translates `probe_va` to a guarded RAM leaf
///    (filtering out CPL-0 KVA-Shadow entry/exit trampolines still executing on user CR3).
/// 5. Publishes the captured normalized CR3 (`Release`) strictly BEFORE disarming `probe_va`
///    (`Release`) and returns `true`.
#[cold]
#[inline(never)]
#[allow(clippy::too_many_arguments)]
pub(super) fn observe_cpl0_cr3_if_armed_with<
    FReadProbe,
    FActiveSlat,
    FHypervSlat,
    FShadowSlat,
    FGuestCpl,
    FGuestCr3,
    FProbeVa,
    FStoreCaptured,
    FDisarm,
>(
    read_probe_va: FReadProbe,
    read_active_slat: FActiveSlat,
    read_hyperv_slat: FHypervSlat,
    read_shadow_slat: FShadowSlat,
    read_guest_cpl: FGuestCpl,
    read_guest_cr3: FGuestCr3,
    probe_kernel_va: FProbeVa,
    store_captured: FStoreCaptured,
    disarm_probe: FDisarm,
) -> bool
where
    FReadProbe: FnOnce() -> u64,
    FActiveSlat: FnOnce() -> Cr3,
    FHypervSlat: FnOnce() -> Cr3,
    FShadowSlat: FnOnce() -> Cr3,
    FGuestCpl: FnOnce() -> u8,
    FGuestCr3: FnOnce() -> Cr3,
    FProbeVa: FnOnce(Cr3, Cr3, u64) -> bool,
    FStoreCaptured: FnOnce(u64),
    FDisarm: FnOnce(u64),
{
    let probe_va = read_probe_va();
    if probe_va == 0 || !mem::guest::is_kernel_va(probe_va) {
        return false;
    }

    let active_slat = read_active_slat();
    let hyperv_slat = read_hyperv_slat();
    let is_root_slat = if active_slat.raw() == hyperv_slat.raw() {
        true
    } else {
        let shadow_slat = read_shadow_slat();
        shadow_slat.raw() != 0 && active_slat.raw() == shadow_slat.raw()
    };
    if !is_root_slat {
        return false;
    }

    if read_guest_cpl() != 0 {
        return false;
    }

    let candidate_cr3 = normalize_cr3(read_guest_cr3().raw());
    if candidate_cr3 == 0 {
        return false;
    }

    if !probe_kernel_va(Cr3::from_raw(candidate_cr3), active_slat, probe_va) {
        return false;
    }

    store_captured(candidate_cr3);
    disarm_probe(probe_va);
    true
}

#[cold]
#[inline(never)]
unsafe fn observe_cpl0_cr3_if_armed_slow() {
    let _ = observe_cpl0_cr3_if_armed_with(
        || CAPTURE_PROBE_VA.load(Ordering::Acquire),
        || {
            // SAFETY: Caller guarantees non-NMI Ring -1 VMEXIT context after `arch::init`.
            unsafe { arch::slat_cr3() }
        },
        slat::cr3::hyperv,
        slat::cr3::shadow,
        || {
            // SAFETY: Caller guarantees non-NMI Ring -1 VMEXIT context after `arch::init`.
            unsafe { arch::guest_cpl() }
        },
        || {
            // SAFETY: Caller guarantees non-NMI Ring -1 VMEXIT context after `arch::init`.
            unsafe { arch::guest_cr3() }
        },
        |candidate_cr3, active_slat, probe_va| {
            #[cfg(test)]
            let _guard_read = mem::guest::test_guard_sync::read_guard();
            let guard = mem::guest::active_phys_mem_guard();
            // SAFETY: Caller guarantees live SLAT and guest tables within `(0, IDENTITY_MAP_LIMIT)`.
            unsafe {
                mem::guest::probe_kernel_va_with_slat_and_guard(
                    candidate_cr3,
                    active_slat,
                    probe_va,
                    guard,
                )
            }
        },
        |captured_cr3| {
            CAPTURED_KERNEL_CR3.store(captured_cr3, Ordering::Release);
        },
        |expected_probe_va| {
            let _ = CAPTURE_PROBE_VA.compare_exchange(
                expected_probe_va,
                0,
                Ordering::Release,
                Ordering::Relaxed,
            );
        },
    );
}

/// Fast-path inline gate for on-demand CPL-0 kernel CR3 capture on non-NMI VMEXITs.
///
/// Performs a single lock-free `Ordering::Acquire` load of [`CAPTURE_PROBE_VA`]; when disarmed
/// (`0`, the steady-state hot path), returns immediately without calling into the `#[cold]`
/// slow path or performing any VMCS/VMCB reads.
///
/// Must **never** be called on `ExitReason::Nmi`.
///
/// # Safety
/// - Must execute on x86-64 hardware (unavailable under Miri) in non-NMI Ring -1 VMX root /
///   SVM host VMEXIT context strictly after `arch::init` and `slat::cr3::init` have completed.
/// - Whenever capture is armed, active SLAT and guest page tables within `(0, IDENTITY_MAP_LIMIT)`
///   must uphold [`mem::guest::probe_kernel_va_with_slat_and_guard`] preconditions.
#[inline]
pub unsafe fn observe_cpl0_cr3_if_armed() {
    if CAPTURE_PROBE_VA.load(Ordering::Acquire) == 0 {
        return;
    }
    // SAFETY: Caller upholds all non-NMI Ring -1 VMEXIT, post-init, and page-table preconditions.
    unsafe { observe_cpl0_cr3_if_armed_slow() };
}

/// Dispatches an authenticated guest hypercall carried in `regs` during a `CPUID` VMEXIT.
///
/// Mirrors `hc::handle` in `reference-hyper-reV/hyperv-attachment/src/vmexit/hypercall/hypercall.cpp`,
/// extended with `MemRead`/`MemWrite` and Ring -1 hidden-heap shadow backing for
/// `HookAdd`/`HookSwap`/`HookSwapPair`.
///
/// Returns `true` if `regs.rcx` carried the valid per-boot key, known [`HcType`], and satisfied
/// the operation's authorization gate (`CPL == 0` for [`HcType::AddLog`], authenticated CR3
/// (re-)bind for [`HcType::BindSession`], matching bound CR3 clear for [`HcType::UnbindSession`],
/// or matching bound controller `CR3` for all other opcodes), writing any result to `regs.rax`
/// (except [`HcType::AddLog`] which preserves `regs.rax`), or `false` leaving `regs` unmodified
/// if authentication or authorization fails.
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
///   dispatched subsystem (`arch::{guest_cr3, guest_cpl}`,
///   `mem::guest::{translate_va, mem_read, mem_write}`,
///   `mem::translate_slat`, `slat::hook::{add, remove, swap, swap_pair, hide}`, `logs::{add, flush}`).
#[must_use]
pub unsafe fn handle(regs: &mut GuestRegs) -> bool {
    let mut backend = RealHypercallBackend;
    handle_with(regs, &mut backend)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::alloc::{Layout, alloc_zeroed, dealloc};
    use std::vec::Vec;

    const TEST_KEY: u64 = 0x0000_B4E1_92D3_47A5;
    const DEFAULT_CR3: u64 = 0x0000_0001_ABCD_E018;

    #[derive(Clone, Debug, PartialEq, Eq)]
    enum Call {
        GuestCpl,
        GuestCr3,
        TryBindCr3(u64),
        TryUnbindCr3(u64),
        TranslateGuestVa {
            target_cr3: u64,
            va: usize,
        },
        HookAdd {
            target_gpa: PhysAddr,
            caller_cr3: u64,
            staging_va: u64,
            staging_len: u64,
        },
        HookRemove {
            target_gpa: PhysAddr,
        },
        HookSwap {
            target_gpa: PhysAddr,
            caller_cr3: u64,
            staging_va: u64,
            staging_len: u64,
        },
        HookSwapPair {
            target0_gpa: PhysAddr,
            staging0_va: u64,
            target1_gpa: PhysAddr,
            staging1_va: u64,
            caller_cr3: u64,
            staging_len: u64,
        },
        HidePage {
            target_gpa: PhysAddr,
            page_count: usize,
        },
        FlushSlatAll,
        FreePageCount,
        AddLog(GuestRegs),
        FlushLogs {
            guest_cr3: u64,
            guest_va: usize,
            count: u16,
        },
        MemRead(MemOpRequest),
        MemWrite(MemOpRequest),
        ProbeKernelVa {
            candidate_cr3: u64,
            probe_va: u64,
        },
        ArmKernelCr3Capture(u64),
        DualMapSet {
            caller_cr3: u64,
            req: DualMapRequest,
        },
        DualMapRemove {
            target_gpa: PhysAddr,
        },
    }

    struct MockBackend {
        calls: Vec<Call>,
        boot_key_val: u64,
        bound_cr3_val: u64,
        captured_kernel_cr3_val: u64,
        capture_probe_va_val: u64,
        valid_probe_cr3s: Vec<u64>,
        guest_cpl_val: u8,
        guest_cr3_val: Cr3,
        translate_guest_va_ret: PhysAddr,
        hook_add_ret: bool,
        hook_remove_ret: bool,
        hook_swap_ret: bool,
        hook_swap_pair_ret: bool,
        hide_page_ret: slat::hook::HideOutcome,
        free_page_count_val: usize,
        flush_logs_ret: usize,
        mem_read_ret: MemOpResponse,
        mem_write_ret: MemOpResponse,
        dual_map_set_ret: DualMapResponse,
        dual_map_remove_ret: DualMapResponse,
    }

    impl MockBackend {
        /// Constructs a pre-bound mock backend whose `bound_cr3_val` matches `guest_cr3_val`
        /// (for testing post-bind opcode dispatch behavior).
        fn new() -> Self {
            Self {
                calls: Vec::new(),
                boot_key_val: TEST_KEY,
                bound_cr3_val: normalize_cr3(DEFAULT_CR3),
                captured_kernel_cr3_val: 0,
                capture_probe_va_val: 0,
                valid_probe_cr3s: Vec::new(),
                guest_cpl_val: 3,
                guest_cr3_val: Cr3::from_raw(DEFAULT_CR3),
                translate_guest_va_ret: 0x0000_000A_BCDE_F345,
                hook_add_ret: true,
                hook_remove_ret: true,
                hook_swap_ret: true,
                hook_swap_pair_ret: true,
                hide_page_ret: slat::hook::HideOutcome {
                    ok: true,
                    mutated: true,
                },
                free_page_count_val: 42,
                flush_logs_ret: 7,
                mem_read_ret: MemOpResponse::new(HcMemStatus::Ok, 64),
                mem_write_ret: MemOpResponse::new(HcMemStatus::Ok, 64),
                dual_map_set_ret: DualMapResponse::ok(true, 11),
                dual_map_remove_ret: DualMapResponse::ok(true, 12),
            }
        }

        /// Constructs an unbound mock backend (`bound_cr3_val == 0`).
        fn new_unbound() -> Self {
            let mut b = Self::new();
            b.bound_cr3_val = 0;
            b
        }

        /// Sets both `guest_cr3_val` and `bound_cr3_val` to `raw_cr3` (normalized for binding).
        fn set_bound_guest_cr3(&mut self, raw_cr3: u64) {
            self.guest_cr3_val = Cr3::from_raw(raw_cr3);
            self.bound_cr3_val = normalize_cr3(raw_cr3);
        }
    }

    impl HypercallBackend for MockBackend {
        fn boot_key(&self) -> u64 {
            self.boot_key_val
        }

        fn bound_cr3(&self) -> u64 {
            self.bound_cr3_val
        }

        fn try_bind_cr3(&mut self, normalized_cr3: u64) -> bool {
            self.calls.push(Call::TryBindCr3(normalized_cr3));
            if normalized_cr3 == 0 {
                return false;
            }
            self.capture_probe_va_val = 0;
            self.captured_kernel_cr3_val = 0;
            self.bound_cr3_val = normalized_cr3;
            true
        }

        fn try_unbind_cr3(&mut self, normalized_cr3: u64) -> bool {
            self.calls.push(Call::TryUnbindCr3(normalized_cr3));
            if normalized_cr3 == 0 || self.bound_cr3_val != normalized_cr3 {
                return false;
            }
            self.bound_cr3_val = 0;
            self.capture_probe_va_val = 0;
            self.captured_kernel_cr3_val = 0;
            true
        }

        fn guest_cpl(&mut self) -> u8 {
            self.calls.push(Call::GuestCpl);
            self.guest_cpl_val
        }

        fn guest_cr3(&mut self) -> Cr3 {
            self.calls.push(Call::GuestCr3);
            self.guest_cr3_val
        }

        fn translate_guest_va(&mut self, target_cr3: Cr3, va: usize) -> PhysAddr {
            self.calls.push(Call::TranslateGuestVa {
                target_cr3: target_cr3.raw(),
                va,
            });
            self.translate_guest_va_ret
        }

        fn hook_add(
            &mut self,
            target_gpa: PhysAddr,
            caller_cr3: Cr3,
            staging_va: u64,
            staging_len: u64,
        ) -> bool {
            self.calls.push(Call::HookAdd {
                target_gpa,
                caller_cr3: caller_cr3.raw(),
                staging_va,
                staging_len,
            });
            self.hook_add_ret
        }

        fn hook_remove(&mut self, target_gpa: PhysAddr) -> bool {
            self.calls.push(Call::HookRemove { target_gpa });
            self.hook_remove_ret
        }

        fn hook_swap(
            &mut self,
            target_gpa: PhysAddr,
            caller_cr3: Cr3,
            staging_va: u64,
            staging_len: u64,
        ) -> bool {
            self.calls.push(Call::HookSwap {
                target_gpa,
                caller_cr3: caller_cr3.raw(),
                staging_va,
                staging_len,
            });
            self.hook_swap_ret
        }

        fn hook_swap_pair(
            &mut self,
            target0_gpa: PhysAddr,
            staging0_va: u64,
            target1_gpa: PhysAddr,
            staging1_va: u64,
            caller_cr3: Cr3,
            staging_len: u64,
        ) -> bool {
            self.calls.push(Call::HookSwapPair {
                target0_gpa,
                staging0_va,
                target1_gpa,
                staging1_va,
                caller_cr3: caller_cr3.raw(),
                staging_len,
            });
            self.hook_swap_pair_ret
        }

        fn hide_page(
            &mut self,
            target_gpa: PhysAddr,
            page_count: usize,
        ) -> slat::hook::HideOutcome {
            self.calls.push(Call::HidePage {
                target_gpa,
                page_count,
            });
            self.hide_page_ret
        }

        fn flush_slat_all(&mut self) {
            self.calls.push(Call::FlushSlatAll);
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

        fn probe_kernel_va(&mut self, candidate_cr3: Cr3, probe_va: u64) -> bool {
            let norm = normalize_cr3(candidate_cr3.raw());
            self.calls.push(Call::ProbeKernelVa {
                candidate_cr3: norm,
                probe_va,
            });
            self.valid_probe_cr3s.contains(&norm)
        }

        fn captured_kernel_cr3(&self) -> u64 {
            self.captured_kernel_cr3_val
        }

        fn arm_kernel_cr3_capture(&mut self, probe_va: u64) {
            self.calls.push(Call::ArmKernelCr3Capture(probe_va));
            self.captured_kernel_cr3_val = 0;
            self.capture_probe_va_val = probe_va;
        }

        fn dual_map_set(&mut self, caller_cr3: Cr3, req: DualMapRequest) -> DualMapResponse {
            self.calls.push(Call::DualMapSet {
                caller_cr3: caller_cr3.raw(),
                req,
            });
            self.dual_map_set_ret
        }

        fn dual_map_remove(&mut self, target_gpa: PhysAddr) -> DualMapResponse {
            self.calls.push(Call::DualMapRemove { target_gpa });
            self.dual_map_remove_ret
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
    }

    impl Drop for AlignedPages {
        fn drop(&mut self) {
            // SAFETY: Exact pointer and layout allocated via `alloc_zeroed`.
            unsafe { dealloc(self.ptr, self.layout) };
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
            HcType::HookSwap,
            HcType::HookSwapPair,
            HcType::BindSession,
            HcType::UnbindSession,
            HcType::KernelCr3,
            HcType::DualMapSet,
            HcType::DualMapRemove,
        ];

        for bad_key in [
            0u64,
            1,
            0x08A3_B55C_7927, // retired legacy static key must be rejected
            TEST_KEY ^ 1,
            TEST_KEY ^ (1u64 << 47),
            0x0000_FFFF_FFFF_FFFF,
        ] {
            for hc_type in all_valid_types {
                let mut backend = MockBackend::new();
                backend.guest_cpl_val = 0;
                let before = seeded_regs(HcInfo::new(hc_type, bad_key).raw());
                let mut regs = before;
                assert!(!handle_with(&mut regs, &mut backend));
                assert_eq!(regs, before);
                assert!(backend.calls.is_empty());
            }
        }

        // Uninitialized (`boot_key == 0`) or out-of-range `boot_key` must fail closed silently
        // even if caller supplies `key == 0` or `TEST_KEY`.
        for bad_boot_key in [0u64, (1u64 << 48) | TEST_KEY, u64::MAX] {
            for caller_key in [0u64, TEST_KEY] {
                for hc_type in all_valid_types {
                    let mut backend = MockBackend::new();
                    backend.boot_key_val = bad_boot_key;
                    backend.guest_cpl_val = 0;
                    let before = seeded_regs(HcInfo::new(hc_type, caller_key).raw());
                    let mut regs = before;
                    assert!(!handle_with(&mut regs, &mut backend));
                    assert_eq!(regs, before);
                    assert!(backend.calls.is_empty());
                }
            }
        }

        // Valid per-boot key paired with unknown HcType discriminants must also return false
        // without mutating `regs` or invoking any backend method.
        for unknown_type in [20u64, 21, 0x00FF, 0x1234, 0xFFFE, 0xFFFF] {
            let mut backend = MockBackend::new();
            let before = seeded_regs((TEST_KEY << 16) | unknown_type);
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
    fn add_log_requires_cpl_zero_and_works_without_bound_cr3() {
        // CPL 0 succeeds even when session is unbound (or caller CR3 differs from bound CR3),
        // and preserves `regs.rax` and every other GPR verbatim.
        for bound_cr3 in [0u64, 0x0000_0009_9999_0000] {
            let mut backend = MockBackend::new_unbound();
            backend.bound_cr3_val = bound_cr3;
            backend.guest_cr3_val = Cr3::from_raw(0x0000_0004_4444_0018);
            backend.guest_cpl_val = 0;

            let mut before = seeded_regs(HcInfo::new(HcType::AddLog, TEST_KEY).raw());
            before.rax = 0x1122_3344_5566_7788;
            let mut regs = before;

            assert!(handle_with(&mut regs, &mut backend));
            assert_eq!(regs, before);
            assert_eq!(
                backend.calls,
                std::vec![Call::GuestCpl, Call::AddLog(before)]
            );
        }

        // Non-zero CPL (1, 2, 3) fails silently even with the right key and matching bound CR3.
        for cpl in [1u8, 2, 3] {
            let mut backend = MockBackend::new();
            backend.guest_cpl_val = cpl;

            let before = seeded_regs(HcInfo::new(HcType::AddLog, TEST_KEY).raw());
            let mut regs = before;

            assert!(!handle_with(&mut regs, &mut backend));
            assert_eq!(regs, before);
            assert_eq!(backend.calls, std::vec![Call::GuestCpl]);
        }
    }

    #[test]
    fn bind_session_and_bound_cr3_enforcement() {
        let controller_cr3_raw = 0x0000_0005_1234_5018u64; // PCID/flags = 0x018
        let controller_cr3_other_pcid = 0x000F_0005_1234_5002u64; // different PCID + upper [51:48] stripped
        let controller_cr3_norm = normalize_cr3(controller_cr3_raw);
        let second_controller_cr3_raw = 0x0000_0006_ABCD_E018u64;
        let second_controller_cr3_norm = normalize_cr3(second_controller_cr3_raw);

        assert_eq!(
            normalize_cr3(controller_cr3_other_pcid),
            controller_cr3_norm,
            "normalize_cr3 must strip bits [51:48] and [11:0] identically to ia32::Cr3"
        );
        assert_eq!(
            controller_cr3_norm,
            Cr3::from_raw(controller_cr3_other_pcid).page_directory_phys()
        );

        let bound_gated_types = [
            HcType::Test,
            HcType::CurrCr3,
            HcType::PhysMemOp,
            HcType::VirtMemOp,
            HcType::TranslateVa,
            HcType::HookAdd,
            HcType::HookRemove,
            HcType::HidePage,
            HcType::RemHeapSize,
            HcType::FlushLogs,
            HcType::MemRead,
            HcType::MemWrite,
            HcType::HookSwap,
            HcType::HookSwapPair,
            HcType::KernelCr3,
            HcType::DualMapSet,
            HcType::DualMapRemove,
        ];

        // 1. Before BindSession, every non-AddLog/non-BindSession hypercall (including UnbindSession)
        //    fails silently.
        for hc_type in bound_gated_types {
            let mut backend = MockBackend::new_unbound();
            backend.guest_cr3_val = Cr3::from_raw(controller_cr3_raw);
            let before = seeded_regs(HcInfo::new(hc_type, TEST_KEY).raw());
            let mut regs = before;
            assert!(!handle_with(&mut regs, &mut backend));
            assert_eq!(regs, before);
            assert_eq!(backend.calls, std::vec![Call::GuestCr3]);
        }
        {
            let mut backend = MockBackend::new_unbound();
            backend.guest_cr3_val = Cr3::from_raw(controller_cr3_raw);
            let before = seeded_regs(HcInfo::new(HcType::UnbindSession, TEST_KEY).raw());
            let mut regs = before;
            assert!(!handle_with(&mut regs, &mut backend));
            assert_eq!(regs, before);
            assert_eq!(backend.bound_cr3_val, 0);
            assert_eq!(
                backend.calls,
                std::vec![Call::GuestCr3, Call::TryUnbindCr3(controller_cr3_norm)]
            );
        }

        // 2. BindSession with zero normalized hardware guest CR3 (including non-zero bits [51:48]
        //    and [11:0] only) fails silently.
        for zero_cr3 in [0x0000_0000_0000_0018u64, 0x000F_0000_0000_0018u64] {
            let mut backend = MockBackend::new_unbound();
            backend.guest_cr3_val = Cr3::from_raw(zero_cr3);
            let mut before = seeded_regs(HcInfo::new(HcType::BindSession, TEST_KEY).raw());
            before.rdx = 0;
            let mut regs = before;
            assert!(!handle_with(&mut regs, &mut backend));
            assert_eq!(regs, before);
            assert_eq!(backend.bound_cr3_val, 0);
        }

        // 3. BindSession with mismatched non-zero `rdx` fails silently and leaves unbound.
        {
            let mut backend = MockBackend::new_unbound();
            backend.guest_cr3_val = Cr3::from_raw(controller_cr3_raw);
            let mut before = seeded_regs(HcInfo::new(HcType::BindSession, TEST_KEY).raw());
            before.rdx = second_controller_cr3_raw;
            let mut regs = before;
            assert!(!handle_with(&mut regs, &mut backend));
            assert_eq!(regs, before);
            assert_eq!(backend.bound_cr3_val, 0);
            assert_eq!(backend.calls, std::vec![Call::GuestCr3]);
        }

        // 4. First valid BindSession (`rdx == 0`) binds normalized CR3 and returns BIND_SESSION_ACK.
        let mut backend = MockBackend::new_unbound();
        backend.guest_cr3_val = Cr3::from_raw(controller_cr3_raw);
        {
            let mut before = seeded_regs(HcInfo::new(HcType::BindSession, TEST_KEY).raw());
            before.rdx = 0;
            let mut regs = before;
            assert!(handle_with(&mut regs, &mut backend));
            assert_only_rax_changed(&before, &regs, BIND_SESSION_ACK);
            assert_eq!(backend.bound_cr3_val, controller_cr3_norm);
            assert_eq!(
                backend.calls,
                std::vec![Call::GuestCr3, Call::TryBindCr3(controller_cr3_norm)]
            );
        }

        // 5. Idempotent re-bind from same normalized CR3 (with different PCID bits + upper [51:48]
        //    + explicit rdx) succeeds with BIND_SESSION_ACK.
        backend.calls.clear();
        backend.guest_cr3_val = Cr3::from_raw(controller_cr3_other_pcid);
        {
            let mut before = seeded_regs(HcInfo::new(HcType::BindSession, TEST_KEY).raw());
            before.rdx = controller_cr3_raw;
            let mut regs = before;
            assert!(handle_with(&mut regs, &mut backend));
            assert_only_rax_changed(&before, &regs, BIND_SESSION_ACK);
            assert_eq!(backend.bound_cr3_val, controller_cr3_norm);
        }

        // 6. Bound controller succeeds on `HcType::Test` even when PCID / [51:48] bits differ.
        backend.calls.clear();
        {
            let before = seeded_regs(HcInfo::new(HcType::Test, TEST_KEY).raw());
            let mut regs = before;
            assert!(handle_with(&mut regs, &mut backend));
            assert_only_rax_changed(&before, &regs, TEST_MAGIC);
        }

        // 7. Second process with a different CR3 cannot call gated hypercalls nor unbind the first
        //    controller, and wrong-key BindSession / UnbindSession fail without mutating BOUND_CR3.
        backend.guest_cr3_val = Cr3::from_raw(second_controller_cr3_raw);
        for hc_type in bound_gated_types {
            backend.calls.clear();
            let before = seeded_regs(HcInfo::new(hc_type, TEST_KEY).raw());
            let mut regs = before;
            assert!(!handle_with(&mut regs, &mut backend));
            assert_eq!(regs, before);
            assert_eq!(backend.calls, std::vec![Call::GuestCr3]);
        }
        {
            backend.calls.clear();
            let before = seeded_regs(HcInfo::new(HcType::UnbindSession, TEST_KEY).raw());
            let mut regs = before;
            assert!(!handle_with(&mut regs, &mut backend));
            assert_eq!(regs, before);
            assert_eq!(backend.bound_cr3_val, controller_cr3_norm);
        }
        for bad_op in [HcType::BindSession, HcType::UnbindSession] {
            backend.calls.clear();
            let before = seeded_regs(HcInfo::new(bad_op, TEST_KEY ^ 1).raw());
            let mut regs = before;
            assert!(!handle_with(&mut regs, &mut backend));
            assert_eq!(regs, before);
            assert!(backend.calls.is_empty());
            assert_eq!(backend.bound_cr3_val, controller_cr3_norm);
        }

        // 8. Authenticated BindSession from a new CR3 re-binds BOUND_CR3 cleanly (e.g., new
        //    controller process after prior process exited abruptly or handed off).
        {
            backend.calls.clear();
            let mut before = seeded_regs(HcInfo::new(HcType::BindSession, TEST_KEY).raw());
            before.rdx = 0;
            let mut regs = before;
            assert!(handle_with(&mut regs, &mut backend));
            assert_only_rax_changed(&before, &regs, BIND_SESSION_ACK);
            assert_eq!(backend.bound_cr3_val, second_controller_cr3_norm);
            assert_eq!(
                backend.calls,
                std::vec![Call::GuestCr3, Call::TryBindCr3(second_controller_cr3_norm)]
            );
        }
        // New controller succeeds on gated hypercalls, while the old controller CR3 is now rejected.
        {
            backend.calls.clear();
            let before = seeded_regs(HcInfo::new(HcType::Test, TEST_KEY).raw());
            let mut regs = before;
            assert!(handle_with(&mut regs, &mut backend));
            assert_only_rax_changed(&before, &regs, TEST_MAGIC);
        }
        {
            backend.guest_cr3_val = Cr3::from_raw(controller_cr3_raw);
            backend.calls.clear();
            let before = seeded_regs(HcInfo::new(HcType::Test, TEST_KEY).raw());
            let mut regs = before;
            assert!(!handle_with(&mut regs, &mut backend));
            assert_eq!(regs, before);
        }

        // 9. Authenticated UnbindSession from the currently bound CR3 clears BOUND_CR3 to 0 and
        //    returns UNBIND_SESSION_ACK; subsequent gated calls and repeat unbinds fail silently.
        backend.guest_cr3_val = Cr3::from_raw(second_controller_cr3_raw);
        {
            backend.calls.clear();
            let before = seeded_regs(HcInfo::new(HcType::UnbindSession, TEST_KEY).raw());
            let mut regs = before;
            assert!(handle_with(&mut regs, &mut backend));
            assert_only_rax_changed(&before, &regs, UNBIND_SESSION_ACK);
            assert_eq!(backend.bound_cr3_val, 0);
            assert_eq!(
                backend.calls,
                std::vec![
                    Call::GuestCr3,
                    Call::TryUnbindCr3(second_controller_cr3_norm)
                ]
            );
        }
        {
            backend.calls.clear();
            let before = seeded_regs(HcInfo::new(HcType::UnbindSession, TEST_KEY).raw());
            let mut regs = before;
            assert!(!handle_with(&mut regs, &mut backend));
            assert_eq!(regs, before);
            assert_eq!(backend.bound_cr3_val, 0);
        }
        for hc_type in bound_gated_types {
            backend.calls.clear();
            let before = seeded_regs(HcInfo::new(hc_type, TEST_KEY).raw());
            let mut regs = before;
            assert!(!handle_with(&mut regs, &mut backend));
            assert_eq!(regs, before);
            assert_eq!(backend.calls, std::vec![Call::GuestCr3]);
        }

        // 10. Subsequent authenticated BindSession after clean unbind works again (check -> exit -> check).
        backend.guest_cr3_val = Cr3::from_raw(controller_cr3_raw);
        {
            backend.calls.clear();
            let mut before = seeded_regs(HcInfo::new(HcType::BindSession, TEST_KEY).raw());
            before.rdx = 0;
            let mut regs = before;
            assert!(handle_with(&mut regs, &mut backend));
            assert_only_rax_changed(&before, &regs, BIND_SESSION_ACK);
            assert_eq!(backend.bound_cr3_val, controller_cr3_norm);
        }
        {
            let before = seeded_regs(HcInfo::new(HcType::Test, TEST_KEY).raw());
            let mut regs = before;
            assert!(handle_with(&mut regs, &mut backend));
            assert_only_rax_changed(&before, &regs, TEST_MAGIC);
        }
    }

    #[test]
    fn global_init_bind_rebind_and_unbind_cr3_lifecycle() {
        // SAFETY: Serialized with `vmexit::test_support::with_clean_vmexit_globals`.
        unsafe {
            crate::vmexit::test_support::with_clean_vmexit_globals(|| {
                // Invalid keys store 0 (fail-closed).
                for bad in [0u64, 1u64 << 48, u64::MAX] {
                    init(&BootInfo {
                        hypercall_key: bad,
                        ..BootInfo::default()
                    });
                    assert_eq!(boot_key(), 0);
                    assert_eq!(bound_cr3(), 0);
                }

                // Valid key publishes key and clears bound_cr3.
                init(&BootInfo {
                    hypercall_key: TEST_KEY,
                    ..BootInfo::default()
                });
                assert_eq!(boot_key(), TEST_KEY);
                assert_eq!(bound_cr3(), 0);

                // Zero CR3 cannot bind or unbind; unbind when unbound fails.
                let cr3_a = 0x0000_0001_AAAA_0000u64;
                let cr3_b = 0x0000_0002_BBBB_0000u64;
                assert!(!try_bind_cr3_global(0));
                assert!(!try_unbind_cr3_global(0));
                assert!(!try_unbind_cr3_global(cr3_a));
                assert_eq!(bound_cr3(), 0);

                // Bind A -> idempotent A -> unbind from B fails -> re-bind to B succeeds.
                assert!(try_bind_cr3_global(cr3_a));
                assert_eq!(bound_cr3(), cr3_a);
                assert!(try_bind_cr3_global(cr3_a));
                assert!(!try_unbind_cr3_global(cr3_b));
                assert_eq!(bound_cr3(), cr3_a);

                assert!(try_bind_cr3_global(cr3_b));
                assert_eq!(bound_cr3(), cr3_b);
                // Old A cannot unbind B; B cleanly unbinds to 0; repeat unbind fails.
                assert!(!try_unbind_cr3_global(cr3_a));
                assert_eq!(bound_cr3(), cr3_b);
                assert!(try_unbind_cr3_global(cr3_b));
                assert_eq!(bound_cr3(), 0);
                assert!(!try_unbind_cr3_global(cr3_b));

                // Re-bind A after clean unbind succeeds.
                assert!(try_bind_cr3_global(cr3_a));
                assert_eq!(bound_cr3(), cr3_a);
            });
        }
    }

    #[test]
    fn dispatches_test_curr_cr3_and_rem_heap_size_preserving_other_regs() {
        // HcType::Test -> rax = 0x1337 (reads guest_cr3 once for bound-CR3 check).
        {
            let mut backend = MockBackend::new();
            let before = seeded_regs(HcInfo::new(HcType::Test, TEST_KEY).raw());
            let mut regs = before;
            assert!(handle_with(&mut regs, &mut backend));
            assert_only_rax_changed(&before, &regs, 0x1337);
            assert_eq!(backend.calls, std::vec![Call::GuestCr3]);
        }

        // HcType::CurrCr3 -> rax = guest_cr3().raw() (reusing the single CR3 read).
        {
            let mut backend = MockBackend::new();
            backend.set_bound_guest_cr3(0x0000_0002_CAFE_B018);
            let before = seeded_regs(HcInfo::new(HcType::CurrCr3, TEST_KEY).raw());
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
            let before = seeded_regs(HcInfo::new(HcType::RemHeapSize, TEST_KEY).raw());
            let mut regs = before;
            assert!(handle_with(&mut regs, &mut backend));
            assert_only_rax_changed(&before, &regs, expected_bytes);
            assert_eq!(
                backend.calls,
                std::vec![Call::GuestCr3, Call::FreePageCount]
            );
        }
    }

    #[test]
    fn legacy_phys_mem_op_and_virt_mem_op_are_disabled_and_translate_va_dispatches() {
        // Retired HcType::PhysMemOp: authenticated + bound caller receives `rax = 0` (`false`)
        // with zero copy/memory backend calls.
        {
            let mut backend = MockBackend::new();
            let mut before = seeded_regs(HcInfo::new(HcType::PhysMemOp, TEST_KEY).raw());
            before.rdx = 0x0000_0000_2000_0123;
            before.r8 = 0x0000_0000_3000_0456;
            before.r9 = 0x1234;
            let mut regs = before;
            assert!(handle_with(&mut regs, &mut backend));
            assert_only_rax_changed(&before, &regs, 0);
            assert_eq!(backend.calls, std::vec![Call::GuestCr3]);
        }

        // Retired HcType::VirtMemOp: authenticated + bound caller receives `rax = 0` (`false`)
        // with zero copy/memory backend calls.
        {
            let mut backend = MockBackend::new();
            let mut before = seeded_regs(HcInfo::new(HcType::VirtMemOp, TEST_KEY).raw());
            before.rdx = 0x0000_0001_0010_0000;
            before.r8 = 0xFFFF_F800_0100_0040;
            before.r9 = 0x0000_0002_0020_0008;
            before.r10 = 0x0000_7FF6_1234_5678;
            before.r11 = 0x4000;
            let mut regs = before;
            assert!(handle_with(&mut regs, &mut backend));
            assert_only_rax_changed(&before, &regs, 0);
            assert_eq!(backend.calls, std::vec![Call::GuestCr3]);
        }

        // HcType::TranslateVa: forwards non-zero HPA and unmapped 0 verbatim.
        for hpa in [0x0000_000A_BCDE_F345u64, 0u64] {
            let mut backend = MockBackend::new();
            backend.translate_guest_va_ret = hpa;
            let mut before = seeded_regs(HcInfo::new(HcType::TranslateVa, TEST_KEY).raw());
            before.rdx = 0x0000_0003_0030_0000;
            before.r8 = 0xFFFF_F801_2345_6789;
            let mut regs = before;
            assert!(handle_with(&mut regs, &mut backend));
            assert_only_rax_changed(&before, &regs, hpa);
            assert_eq!(
                backend.calls,
                std::vec![
                    Call::GuestCr3,
                    Call::TranslateGuestVa {
                        target_cr3: 0x0000_0003_0030_0000,
                        va: 0xFFFF_F801_2345_6789,
                    },
                ]
            );
        }
    }

    #[test]
    fn dispatches_hook_add_validates_staging_request_and_rejects_invalid_without_backend_calls() {
        // 1. Valid HookShadowRequest forwards page-masked target_gpa, caller guest_cr3, and
        //    staging VA/len verbatim.
        for (hook_ret, expected_rax) in [(true, 1u64), (false, 0u64)] {
            let mut backend = MockBackend::new();
            backend.set_bound_guest_cr3(0x0000_0001_CAFE_B018);
            backend.hook_add_ret = hook_ret;

            let req = HookShadowRequest {
                target_gpa: 0x0000_0001_2345_6789,
                staging_va: 0x0000_7FF6_1234_5000,
                staging_len: HOOK_SHADOW_PAGE_SIZE,
                flags: 0,
                reserved: 0,
            };
            let args = req.to_args();
            let mut before = seeded_regs(HcInfo::new(HcType::HookAdd, TEST_KEY).raw());
            before.rdx = args[0];
            before.r8 = args[1];
            before.r9 = args[2];
            before.r10 = args[3];
            before.r11 = args[4];
            let mut regs = before;

            assert!(handle_with(&mut regs, &mut backend));
            assert_only_rax_changed(&before, &regs, expected_rax);
            assert_eq!(
                backend.calls,
                std::vec![
                    Call::GuestCr3,
                    Call::HookAdd {
                        target_gpa: 0x0000_0001_2345_6000,
                        caller_cr3: 0x0000_0001_CAFE_B018,
                        staging_va: 0x0000_7FF6_1234_5000,
                        staging_len: HOOK_SHADOW_PAGE_SIZE,
                    },
                ]
            );
        }

        // 2. Invalid requests set `rax = 0`, return `true`, and invoke ZERO hook backend calls
        //    (only the auth `GuestCr3` check runs).
        let invalid_reqs = [
            HookShadowRequest {
                target_gpa: 0x0000_0001_2345_6000,
                staging_va: 0x0000_0009_8765_4000,
                staging_len: 0, // legacy ABI caller
                flags: 0,
                reserved: 0,
            },
            HookShadowRequest {
                target_gpa: 0x0000_0001_2345_6000,
                staging_va: 0x0000_7FF6_1234_5000,
                staging_len: 4095,
                flags: 0,
                reserved: 0,
            },
            HookShadowRequest {
                target_gpa: 0x0000_0001_2345_6000,
                staging_va: 0x0000_8000_0000_0000, // non-canonical VA
                staging_len: HOOK_SHADOW_PAGE_SIZE,
                flags: 0,
                reserved: 0,
            },
            HookShadowRequest {
                target_gpa: 1u64 << 48, // >= 48-bit physical address
                staging_va: 0x0000_7FF6_1234_5000,
                staging_len: HOOK_SHADOW_PAGE_SIZE,
                flags: 0,
                reserved: 0,
            },
            HookShadowRequest {
                target_gpa: 0x0000_0001_2345_6000,
                staging_va: 0x0000_7FF6_1234_5000,
                staging_len: HOOK_SHADOW_PAGE_SIZE,
                flags: 1, // unknown flag bit
                reserved: 0,
            },
            HookShadowRequest {
                target_gpa: 0x0000_0001_2345_6000,
                staging_va: 0x0000_7FF6_1234_5000,
                staging_len: HOOK_SHADOW_PAGE_SIZE,
                flags: 0,
                reserved: 1, // non-zero reserved
            },
        ];
        for bad in invalid_reqs {
            let mut backend = MockBackend::new();
            let args = bad.to_args();
            let mut before = seeded_regs(HcInfo::new(HcType::HookAdd, TEST_KEY).raw());
            before.rdx = args[0];
            before.r8 = args[1];
            before.r9 = args[2];
            before.r10 = args[3];
            before.r11 = args[4];
            let mut regs = before;

            assert!(handle_with(&mut regs, &mut backend));
            assert_only_rax_changed(&before, &regs, 0);
            assert_eq!(
                backend.calls,
                std::vec![Call::GuestCr3],
                "invalid HookAdd {bad:?} must invoke zero hook backend calls"
            );
        }
    }

    #[test]
    fn dispatches_hook_remove_page_masked_and_hide_page_with_single_page_count() {
        // HcType::HookRemove page-masks `regs.rdx & !PAGE_MASK`.
        for (ret, expected_rax) in [(true, 1u64), (false, 0u64)] {
            let mut backend = MockBackend::new();
            backend.hook_remove_ret = ret;
            let mut before = seeded_regs(HcInfo::new(HcType::HookRemove, TEST_KEY).raw());
            before.rdx = 0x0000_0002_CAFE_BFFF;
            let mut regs = before;

            assert!(handle_with(&mut regs, &mut backend));
            assert_only_rax_changed(&before, &regs, expected_rax);
            assert_eq!(
                backend.calls,
                std::vec![
                    Call::GuestCr3,
                    Call::HookRemove {
                        target_gpa: 0x0000_0002_CAFE_B000,
                    },
                ]
            );
        }

        // HcType::HidePage forwards raw `regs.rdx` and `page_count = 1`, and triggers a full
        // SLAT shootdown (`FlushSlatAll`) strictly after any mapping mutation (both full success
        // and partial failure), skipping the flush only when zero PTEs were mutated.
        for (outcome, expected_rax, expect_flush) in [
            (
                slat::hook::HideOutcome {
                    ok: true,
                    mutated: true,
                },
                1u64,
                true,
            ),
            (
                slat::hook::HideOutcome {
                    ok: false,
                    mutated: true,
                },
                0u64,
                true,
            ),
            (
                slat::hook::HideOutcome {
                    ok: false,
                    mutated: false,
                },
                0u64,
                false,
            ),
        ] {
            let mut backend = MockBackend::new();
            backend.hide_page_ret = outcome;
            let mut before = seeded_regs(HcInfo::new(HcType::HidePage, TEST_KEY).raw());
            before.rdx = 0x0000_0003_DEAD_BEEF;
            let mut regs = before;

            assert!(handle_with(&mut regs, &mut backend));
            assert_only_rax_changed(&before, &regs, expected_rax);
            let mut expected_calls = std::vec![
                Call::GuestCr3,
                Call::HidePage {
                    target_gpa: 0x0000_0003_DEAD_BEEF,
                    page_count: 1,
                },
            ];
            if expect_flush {
                expected_calls.push(Call::FlushSlatAll);
            }
            assert_eq!(backend.calls, expected_calls);
        }
    }

    #[test]
    fn hide_page_invokes_flush_all_strictly_after_mapping_change() {
        // 1. Full success: flushes SLAT and reports rax = 1.
        let mut backend = MockBackend::new();
        backend.hide_page_ret = slat::hook::HideOutcome {
            ok: true,
            mutated: true,
        };
        let mut before = seeded_regs(HcInfo::new(HcType::HidePage, TEST_KEY).raw());
        before.rdx = 0x0000_0001_2345_6000;
        let mut regs = before;

        assert!(handle_with(&mut regs, &mut backend));
        assert_only_rax_changed(&before, &regs, 1);
        assert_eq!(
            backend.calls,
            std::vec![
                Call::GuestCr3,
                Call::HidePage {
                    target_gpa: 0x0000_0001_2345_6000,
                    page_count: 1,
                },
                Call::FlushSlatAll,
            ]
        );

        // 2. Partial failure (`ok: false, mutated: true`, e.g., HYPERV PTE modified before SHADOW
        //    failed): MUST STILL flush SLAT to prevent stale TLB entries while reporting rax = 0.
        let mut partial_backend = MockBackend::new();
        partial_backend.hide_page_ret = slat::hook::HideOutcome {
            ok: false,
            mutated: true,
        };
        let mut regs_partial = before;
        assert!(handle_with(&mut regs_partial, &mut partial_backend));
        assert_only_rax_changed(&before, &regs_partial, 0);
        assert_eq!(
            partial_backend.calls,
            std::vec![
                Call::GuestCr3,
                Call::HidePage {
                    target_gpa: 0x0000_0001_2345_6000,
                    page_count: 1,
                },
                Call::FlushSlatAll,
            ]
        );

        // 3. Clean failure before any PTE mutation (`ok: false, mutated: false`): skips flush and
        //    reports rax = 0.
        let mut fail_backend = MockBackend::new();
        fail_backend.hide_page_ret = slat::hook::HideOutcome {
            ok: false,
            mutated: false,
        };
        let mut regs_fail = before;
        assert!(handle_with(&mut regs_fail, &mut fail_backend));
        assert_only_rax_changed(&before, &regs_fail, 0);
        assert_eq!(
            fail_backend.calls,
            std::vec![
                Call::GuestCr3,
                Call::HidePage {
                    target_gpa: 0x0000_0001_2345_6000,
                    page_count: 1,
                },
            ]
        );
    }

    #[test]
    fn dispatches_add_log_preserving_rax_and_flush_logs_truncating_count_u16() {
        // HcType::AddLog (CPL 0) must NOT overwrite `regs.rax` or any other register.
        {
            let mut backend = MockBackend::new();
            backend.guest_cpl_val = 0;
            let mut before = seeded_regs(HcInfo::new(HcType::AddLog, TEST_KEY).raw());
            before.rax = 0x1122_3344_5566_7788;
            let mut regs = before;

            assert!(handle_with(&mut regs, &mut backend));
            assert_eq!(regs, before);
            assert_eq!(
                backend.calls,
                std::vec![Call::GuestCpl, Call::AddLog(before)]
            );
        }

        // HcType::FlushLogs truncates `regs.r8` to `u16` and forwards `guest_cr3()` to flush.
        for (raw_r8, expected_u16, flushed) in [
            (0xABCD_EF01_2345_002Au64, 0x002Au16, 17usize),
            (0x0000_0000_0001_0000u64, 0u16, 0usize),
            (0xFFFF_FFFF_FFFF_FFFFu64, u16::MAX, 800usize),
        ] {
            let mut backend = MockBackend::new();
            backend.set_bound_guest_cr3(0x0000_0007_7777_0000);
            backend.flush_logs_ret = flushed;

            let mut before = seeded_regs(HcInfo::new(HcType::FlushLogs, TEST_KEY).raw());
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

        // HcType::FlushLogs with `count > 0` rejects null, non-canonical, hole-crossing, and
        // wrapping `guest_va` upfront (`regs.rax = 0`, zero `flush_logs` backend calls).
        for bad_va in [
            0u64,
            0x0000_8000_0000_0000,
            0xFFFF_7FFF_FFFF_FFFF,
            0x0000_7FFF_FFFF_FF80, // crosses canonical hole within 1 LogEntry (184 bytes)
            u64::MAX - 16,         // wraps u64 within 1 LogEntry
        ] {
            let mut backend = MockBackend::new();
            backend.set_bound_guest_cr3(0x0000_0007_7777_0000);
            backend.flush_logs_ret = 99;

            let mut before = seeded_regs(HcInfo::new(HcType::FlushLogs, TEST_KEY).raw());
            before.rdx = bad_va;
            before.r8 = 800;
            let mut regs = before;

            assert!(handle_with(&mut regs, &mut backend));
            assert_only_rax_changed(&before, &regs, 0);
            assert_eq!(backend.calls, std::vec![Call::GuestCr3]);
        }

        // `count == 0` with null `guest_va == 0` remains permitted (forwards count 0).
        {
            let mut backend = MockBackend::new();
            backend.set_bound_guest_cr3(0x0000_0007_7777_0000);
            backend.flush_logs_ret = 0;

            let mut before = seeded_regs(HcInfo::new(HcType::FlushLogs, TEST_KEY).raw());
            before.rdx = 0;
            before.r8 = 0;
            let mut regs = before;

            assert!(handle_with(&mut regs, &mut backend));
            assert_only_rax_changed(&before, &regs, 0);
            assert_eq!(
                backend.calls,
                std::vec![
                    Call::GuestCr3,
                    Call::FlushLogs {
                        guest_cr3: 0x0000_0007_7777_0000,
                        guest_va: 0,
                        count: 0,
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
                let mut before = seeded_regs(HcInfo::new(hc_type, TEST_KEY).raw());
                let args = req.to_args();
                before.rdx = args[0];
                before.r8 = args[1];
                before.r9 = args[2];
                before.r10 = args[3];
                before.r11 = args[4];
                let mut regs = before;

                assert!(handle_with(&mut regs, &mut backend));
                assert_eq!(
                    backend.calls,
                    std::vec![Call::GuestCr3],
                    "invalid input must make zero memory-op backend calls: {req:?}"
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
                let mut before = seeded_regs(HcInfo::new(HcType::MemRead, TEST_KEY).raw());
                before.rdx = args[0];
                before.r8 = args[1];
                before.r9 = args[2];
                before.r10 = args[3];
                before.r11 = args[4];
                let mut regs = before;

                assert!(handle_with(&mut regs, &mut backend));
                assert_only_rax_changed(&before, &regs, resp.raw());
                assert_eq!(backend.calls, std::vec![Call::GuestCr3, Call::MemRead(req)]);
            }

            // HcType::MemWrite
            {
                let mut backend = MockBackend::new();
                backend.mem_write_ret = resp;
                let mut before = seeded_regs(HcInfo::new(HcType::MemWrite, TEST_KEY).raw());
                before.rdx = args[0];
                before.r8 = args[1];
                before.r9 = args[2];
                before.r10 = args[3];
                before.r11 = args[4];
                let mut regs = before;

                assert!(handle_with(&mut regs, &mut backend));
                assert_only_rax_changed(&before, &regs, resp.raw());
                assert_eq!(
                    backend.calls,
                    std::vec![Call::GuestCr3, Call::MemWrite(req)]
                );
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
            fn boot_key(&self) -> u64 {
                TEST_KEY
            }
            fn bound_cr3(&self) -> u64 {
                normalize_cr3(self.caller_cr3.raw())
            }
            fn try_bind_cr3(&mut self, _: u64) -> bool {
                unreachable!("unexpected try_bind_cr3")
            }
            fn try_unbind_cr3(&mut self, _: u64) -> bool {
                unreachable!("unexpected try_unbind_cr3")
            }
            fn guest_cpl(&mut self) -> u8 {
                unreachable!("unexpected guest_cpl")
            }
            fn guest_cr3(&mut self) -> Cr3 {
                self.caller_cr3
            }
            fn translate_guest_va(&mut self, _: Cr3, _: usize) -> PhysAddr {
                unreachable!("unexpected translate_guest_va")
            }
            fn hook_add(&mut self, _: PhysAddr, _: Cr3, _: u64, _: u64) -> bool {
                unreachable!("unexpected hook_add")
            }
            fn hook_remove(&mut self, _: PhysAddr) -> bool {
                unreachable!("unexpected hook_remove")
            }
            fn hook_swap(&mut self, _: PhysAddr, _: Cr3, _: u64, _: u64) -> bool {
                unreachable!("unexpected hook_swap")
            }
            fn hook_swap_pair(
                &mut self,
                _: PhysAddr,
                _: u64,
                _: PhysAddr,
                _: u64,
                _: Cr3,
                _: u64,
            ) -> bool {
                unreachable!("unexpected hook_swap_pair")
            }
            fn hide_page(&mut self, _: PhysAddr, _: usize) -> slat::hook::HideOutcome {
                unreachable!("unexpected hide_page")
            }
            fn flush_slat_all(&mut self) {
                unreachable!("unexpected flush_slat_all")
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
            fn probe_kernel_va(&mut self, _: Cr3, _: u64) -> bool {
                unreachable!("unexpected probe_kernel_va")
            }
            fn captured_kernel_cr3(&self) -> u64 {
                unreachable!("unexpected captured_kernel_cr3")
            }
            fn arm_kernel_cr3_capture(&mut self, _: u64) {
                unreachable!("unexpected arm_kernel_cr3_capture")
            }
            fn dual_map_set(&mut self, _: Cr3, _: DualMapRequest) -> DualMapResponse {
                unreachable!("unexpected dual_map_set")
            }
            fn dual_map_remove(&mut self, _: PhysAddr) -> DualMapResponse {
                unreachable!("unexpected dual_map_remove")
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
        let mut before = seeded_regs(HcInfo::new(HcType::MemRead, TEST_KEY).raw());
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

        let mut before_w = seeded_regs(HcInfo::new(HcType::MemWrite, TEST_KEY).raw());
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

    #[test]
    fn dispatches_hook_swap_and_hook_swap_pair_validating_staging_and_preserving_other_regs() {
        for (ret, expected_rax) in [(true, 1u64), (false, 0u64)] {
            let mut backend = MockBackend::new();
            backend.set_bound_guest_cr3(0x0000_0002_1111_2018);
            backend.hook_swap_ret = ret;
            let req = HookShadowRequest {
                target_gpa: 0x0000_0001_2345_6789,
                staging_va: 0x0000_7FF6_8765_4321,
                staging_len: HOOK_SHADOW_PAGE_SIZE,
                flags: 0,
                reserved: 0,
            };
            let args = req.to_args();
            let mut before = seeded_regs(HcInfo::new(HcType::HookSwap, TEST_KEY).raw());
            before.rdx = args[0];
            before.r8 = args[1];
            before.r9 = args[2];
            before.r10 = args[3];
            before.r11 = args[4];
            let mut regs = before;

            assert!(handle_with(&mut regs, &mut backend));
            assert_only_rax_changed(&before, &regs, expected_rax);
            assert_eq!(
                backend.calls,
                std::vec![
                    Call::GuestCr3,
                    Call::HookSwap {
                        target_gpa: 0x0000_0001_2345_6000,
                        caller_cr3: 0x0000_0002_1111_2018,
                        staging_va: 0x0000_7FF6_8765_4321,
                        staging_len: HOOK_SHADOW_PAGE_SIZE,
                    },
                ]
            );
        }

        // Invalid HookSwap (e.g., bad staging_len or non-zero flags) rejects with zero hook calls.
        {
            let mut backend = MockBackend::new();
            let req = HookShadowRequest {
                target_gpa: 0x0000_0001_2345_6000,
                staging_va: 0x0000_7FF6_8765_4000,
                staging_len: 0,
                flags: 0,
                reserved: 0,
            };
            let args = req.to_args();
            let mut before = seeded_regs(HcInfo::new(HcType::HookSwap, TEST_KEY).raw());
            before.rdx = args[0];
            before.r8 = args[1];
            before.r9 = args[2];
            before.r10 = args[3];
            before.r11 = args[4];
            let mut regs = before;

            assert!(handle_with(&mut regs, &mut backend));
            assert_only_rax_changed(&before, &regs, 0);
            assert_eq!(backend.calls, std::vec![Call::GuestCr3]);
        }

        for (ret, expected_rax) in [(true, 1u64), (false, 0u64)] {
            let mut backend = MockBackend::new();
            backend.set_bound_guest_cr3(0x0000_0003_2222_3018);
            backend.hook_swap_pair_ret = ret;
            let req = HookSwapPairRequest {
                target0_gpa: 0x0000_0001_1111_1234,
                staging0_va: 0x0000_7FF6_2222_2567,
                target1_gpa: 0x0000_0003_3333_389A,
                staging1_va: 0x0000_7FF6_4444_4BCD,
                staging_len: HOOK_SHADOW_PAGE_SIZE,
            };
            let args = req.to_args();
            let mut before = seeded_regs(HcInfo::new(HcType::HookSwapPair, TEST_KEY).raw());
            before.rdx = args[0];
            before.r8 = args[1];
            before.r9 = args[2];
            before.r10 = args[3];
            before.r11 = args[4];
            let mut regs = before;

            assert!(handle_with(&mut regs, &mut backend));
            assert_only_rax_changed(&before, &regs, expected_rax);
            assert_eq!(
                backend.calls,
                std::vec![
                    Call::GuestCr3,
                    Call::HookSwapPair {
                        target0_gpa: 0x0000_0001_1111_1000,
                        staging0_va: 0x0000_7FF6_2222_2567,
                        target1_gpa: 0x0000_0003_3333_3000,
                        staging1_va: 0x0000_7FF6_4444_4BCD,
                        caller_cr3: 0x0000_0003_2222_3018,
                        staging_len: HOOK_SHADOW_PAGE_SIZE,
                    },
                ]
            );
        }

        // Invalid HookSwapPair (duplicate target page or wrong staging_len) rejects with zero hook calls.
        for bad in [
            HookSwapPairRequest {
                target0_gpa: 0x0000_0001_1111_1000,
                staging0_va: 0x0000_7FF6_2222_2000,
                target1_gpa: 0x0000_0001_1111_1FFF, // same 4 KiB page as target0
                staging1_va: 0x0000_7FF6_4444_4000,
                staging_len: HOOK_SHADOW_PAGE_SIZE,
            },
            HookSwapPairRequest {
                target0_gpa: 0x0000_0001_1111_1000,
                staging0_va: 0x0000_7FF6_2222_2000,
                target1_gpa: 0x0000_0003_3333_3000,
                staging1_va: 0x0000_7FF6_4444_4000,
                staging_len: 0,
            },
        ] {
            let mut backend = MockBackend::new();
            let args = bad.to_args();
            let mut before = seeded_regs(HcInfo::new(HcType::HookSwapPair, TEST_KEY).raw());
            before.rdx = args[0];
            before.r8 = args[1];
            before.r9 = args[2];
            before.r10 = args[3];
            before.r11 = args[4];
            let mut regs = before;

            assert!(handle_with(&mut regs, &mut backend));
            assert_only_rax_changed(&before, &regs, 0);
            assert_eq!(backend.calls, std::vec![Call::GuestCr3]);
        }
    }

    #[test]
    fn kernel_cr3_hypercall_fast_path_arm_cache_stale_refresh_and_validation() {
        const USER_CR3_RAW: u64 = 0x0000_0001_1111_0018;
        const USER_CR3_NORM: u64 = 0x0000_0001_1111_0000;
        const KERNEL_CR3_NORM: u64 = 0x0000_0002_2222_0000;
        const STALE_CR3_NORM: u64 = 0x0000_0003_3333_0000;
        const PROBE_VA: u64 = 0xFFFF_F800_1234_0000;

        // 1. Invalid flags or invalid probe_va (0, user-half, non-canonical) fail closed
        //    (`rax = 0`, `handled = true`) without probing or arming.
        for (bad_va, bad_flags) in [
            (PROBE_VA, 2u64),
            (PROBE_VA, KERNEL_CR3_FLAG_REFRESH | (1u64 << 1)),
            (PROBE_VA, u64::MAX),
            (0u64, 0u64),
            (0x0000_7FF6_0000_0000u64, 0u64), // user-half canonical VA
            (0x0000_8000_0000_0000u64, 0u64), // non-canonical hole
            (0xFFFF_7FFF_FFFF_F000u64, 0u64), // non-canonical hole
        ] {
            let mut backend = MockBackend::new();
            backend.set_bound_guest_cr3(USER_CR3_RAW);
            backend.captured_kernel_cr3_val = KERNEL_CR3_NORM;
            backend.capture_probe_va_val = 0;
            backend.valid_probe_cr3s = std::vec![USER_CR3_NORM, KERNEL_CR3_NORM];

            let mut before = seeded_regs(HcInfo::new(HcType::KernelCr3, TEST_KEY).raw());
            before.rdx = bad_va;
            before.r8 = bad_flags;
            let mut regs = before;

            assert!(handle_with(&mut regs, &mut backend));
            assert_only_rax_changed(&before, &regs, 0);
            assert_eq!(backend.calls, std::vec![Call::GuestCr3]);
            assert_eq!(backend.captured_kernel_cr3_val, KERNEL_CR3_NORM);
            assert_eq!(backend.capture_probe_va_val, 0);
        }

        // 2. Non-KVA fast path: `refresh == 0` and caller CR3 translates `probe_va` ->
        //    returns normalized caller CR3 immediately with zero arming.
        {
            let mut backend = MockBackend::new();
            backend.set_bound_guest_cr3(USER_CR3_RAW);
            backend.valid_probe_cr3s = std::vec![USER_CR3_NORM];

            let mut before = seeded_regs(HcInfo::new(HcType::KernelCr3, TEST_KEY).raw());
            before.rdx = PROBE_VA;
            before.r8 = 0;
            let mut regs = before;

            assert!(handle_with(&mut regs, &mut backend));
            assert_only_rax_changed(&before, &regs, USER_CR3_NORM);
            assert_eq!(
                backend.calls,
                std::vec![
                    Call::GuestCr3,
                    Call::ProbeKernelVa {
                        candidate_cr3: USER_CR3_NORM,
                        probe_va: PROBE_VA,
                    },
                ]
            );
            assert_eq!(backend.capture_probe_va_val, 0);
        }

        // 3. KVA cold path: caller CR3 fails to translate `probe_va`, captured == 0 ->
        //    arms `CAPTURE_PROBE_VA = probe_va` and returns 0.
        {
            let mut backend = MockBackend::new();
            backend.set_bound_guest_cr3(USER_CR3_RAW);
            backend.valid_probe_cr3s = std::vec![KERNEL_CR3_NORM];

            let mut before = seeded_regs(HcInfo::new(HcType::KernelCr3, TEST_KEY).raw());
            before.rdx = PROBE_VA;
            before.r8 = 0;
            let mut regs = before;

            assert!(handle_with(&mut regs, &mut backend));
            assert_only_rax_changed(&before, &regs, 0);
            assert_eq!(
                backend.calls,
                std::vec![
                    Call::GuestCr3,
                    Call::ProbeKernelVa {
                        candidate_cr3: USER_CR3_NORM,
                        probe_va: PROBE_VA,
                    },
                    Call::ArmKernelCr3Capture(PROBE_VA),
                ]
            );
            assert_eq!(backend.capture_probe_va_val, PROBE_VA);
            assert_eq!(backend.captured_kernel_cr3_val, 0);
        }

        // 4. KVA cached-hit path: caller CR3 fails, cached CR3 is non-zero and validates ->
        //    returns cached normalized CR3 without re-arming.
        {
            let mut backend = MockBackend::new();
            backend.set_bound_guest_cr3(USER_CR3_RAW);
            backend.captured_kernel_cr3_val = KERNEL_CR3_NORM | 0x18; // normalized before probe
            backend.valid_probe_cr3s = std::vec![KERNEL_CR3_NORM];

            let mut before = seeded_regs(HcInfo::new(HcType::KernelCr3, TEST_KEY).raw());
            before.rdx = PROBE_VA;
            before.r8 = 0;
            let mut regs = before;

            assert!(handle_with(&mut regs, &mut backend));
            assert_only_rax_changed(&before, &regs, KERNEL_CR3_NORM);
            assert_eq!(
                backend.calls,
                std::vec![
                    Call::GuestCr3,
                    Call::ProbeKernelVa {
                        candidate_cr3: USER_CR3_NORM,
                        probe_va: PROBE_VA,
                    },
                    Call::ProbeKernelVa {
                        candidate_cr3: KERNEL_CR3_NORM,
                        probe_va: PROBE_VA,
                    },
                ]
            );
            assert_eq!(backend.capture_probe_va_val, 0);
        }

        // 5. Stale cached CR3: caller fails, cached CR3 fails validation -> clears captured,
        //    re-arms `CAPTURE_PROBE_VA = probe_va`, returns 0.
        {
            let mut backend = MockBackend::new();
            backend.set_bound_guest_cr3(USER_CR3_RAW);
            backend.captured_kernel_cr3_val = STALE_CR3_NORM;
            backend.valid_probe_cr3s = std::vec![KERNEL_CR3_NORM];

            let mut before = seeded_regs(HcInfo::new(HcType::KernelCr3, TEST_KEY).raw());
            before.rdx = PROBE_VA;
            before.r8 = 0;
            let mut regs = before;

            assert!(handle_with(&mut regs, &mut backend));
            assert_only_rax_changed(&before, &regs, 0);
            assert_eq!(
                backend.calls,
                std::vec![
                    Call::GuestCr3,
                    Call::ProbeKernelVa {
                        candidate_cr3: USER_CR3_NORM,
                        probe_va: PROBE_VA,
                    },
                    Call::ProbeKernelVa {
                        candidate_cr3: STALE_CR3_NORM,
                        probe_va: PROBE_VA,
                    },
                    Call::ArmKernelCr3Capture(PROBE_VA),
                ]
            );
            assert_eq!(backend.captured_kernel_cr3_val, 0);
            assert_eq!(backend.capture_probe_va_val, PROBE_VA);
        }

        // 6. Explicit refresh flag (`KERNEL_CR3_FLAG_REFRESH`): skips both caller fast path and
        //    cached CR3, clears captured, arms `CAPTURE_PROBE_VA = probe_va`, returns 0.
        {
            let mut backend = MockBackend::new();
            backend.set_bound_guest_cr3(USER_CR3_RAW);
            backend.captured_kernel_cr3_val = KERNEL_CR3_NORM;
            backend.valid_probe_cr3s = std::vec![USER_CR3_NORM, KERNEL_CR3_NORM];

            let mut before = seeded_regs(HcInfo::new(HcType::KernelCr3, TEST_KEY).raw());
            before.rdx = PROBE_VA;
            before.r8 = KERNEL_CR3_FLAG_REFRESH;
            let mut regs = before;

            assert!(handle_with(&mut regs, &mut backend));
            assert_only_rax_changed(&before, &regs, 0);
            assert_eq!(
                backend.calls,
                std::vec![Call::GuestCr3, Call::ArmKernelCr3Capture(PROBE_VA)]
            );
            assert_eq!(backend.captured_kernel_cr3_val, 0);
            assert_eq!(backend.capture_probe_va_val, PROBE_VA);
        }
    }

    #[test]
    fn observe_cpl0_cr3_if_armed_filters_and_accepts_valid_cpl0_kernel_cr3() {
        const PROBE_VA: u64 = 0xFFFF_F800_1000_0000;
        const HV_SLAT: Cr3 = Cr3::from_raw(0x0000_0000_0010_001E);
        const SH_SLAT: Cr3 = Cr3::from_raw(0x0000_0000_0020_001E);
        const FOREIGN_SLAT: Cr3 = Cr3::from_raw(0x0000_0000_0099_001E);
        const USER_CR3: Cr3 = Cr3::from_raw(0x0000_0001_1000_0001);
        const KERNEL_CR3_RAW: Cr3 = Cr3::from_raw(0x000F_0002_2000_0018);
        const KERNEL_CR3_NORM: u64 = 0x0000_0002_2000_0000;

        // 1. Disarmed (`probe_va == 0`) or non-kernel probe VA returns false without touching
        //    SLAT, CPL, guest CR3, or page tables.
        for bad_probe in [0u64, 0x0000_7FF6_0000_0000, 0x0000_8000_0000_0000] {
            let captured = observe_cpl0_cr3_if_armed_with(
                || bad_probe,
                || panic!("slat_cr3 must not run when disarmed/invalid"),
                || panic!("hyperv slat must not run"),
                || panic!("shadow slat must not run"),
                || panic!("guest_cpl must not run"),
                || panic!("guest_cr3 must not run"),
                |_, _, _| panic!("probe must not run"),
                |_| panic!("store must not run"),
                |_| panic!("disarm must not run"),
            );
            assert!(!captured);
        }

        // 2. Foreign SLAT (neither HYPERV nor published SHADOW, including SHADOW == 0) is ignored
        //    before reading CPL or guest CR3.
        for shadow in [Cr3::from_raw(0), SH_SLAT] {
            let captured = observe_cpl0_cr3_if_armed_with(
                || PROBE_VA,
                || FOREIGN_SLAT,
                || HV_SLAT,
                || shadow,
                || panic!("guest_cpl must not run on foreign SLAT"),
                || panic!("guest_cr3 must not run on foreign SLAT"),
                |_, _, _| panic!("probe must not run on foreign SLAT"),
                |_| panic!("store must not run on foreign SLAT"),
                |_| panic!("disarm must not run on foreign SLAT"),
            );
            assert!(!captured);
        }

        // 3. CPL != 0 (CPL 1, 2, 3) is ignored before reading guest CR3 or probing.
        for cpl in [1u8, 2, 3] {
            let captured = observe_cpl0_cr3_if_armed_with(
                || PROBE_VA,
                || HV_SLAT,
                || HV_SLAT,
                || SH_SLAT,
                || cpl,
                || panic!("guest_cr3 must not run on non-zero CPL"),
                |_, _, _| panic!("probe must not run on non-zero CPL"),
                |_| panic!("store must not run on non-zero CPL"),
                |_| panic!("disarm must not run on non-zero CPL"),
            );
            assert!(!captured);
        }

        // 4. CPL 0 trampoline still running on user CR3 (fails `probe_kernel_va`) or zero
        //    normalized CR3 leaves capture armed without storing.
        for wrong_cr3 in [Cr3::from_raw(0x000F_0000_0000_0018), USER_CR3] {
            let mut probe_called = false;
            let captured = observe_cpl0_cr3_if_armed_with(
                || PROBE_VA,
                || HV_SLAT,
                || HV_SLAT,
                || SH_SLAT,
                || 0,
                || wrong_cr3,
                |cand, slat, va| {
                    probe_called = true;
                    assert_eq!(cand.raw(), normalize_cr3(wrong_cr3.raw()));
                    assert_eq!(slat, HV_SLAT);
                    assert_eq!(va, PROBE_VA);
                    false
                },
                |_| panic!("store must not run when probe fails"),
                |_| panic!("disarm must not run when probe fails"),
            );
            assert!(!captured);
            assert_eq!(probe_called, normalize_cr3(wrong_cr3.raw()) != 0);
        }

        // 5. Valid CPL 0 kernel CR3 under either HYPERV or published SHADOW SLAT stores
        //    normalized CR3 strictly BEFORE disarming probe_va and returns true.
        for active_slat in [HV_SLAT, SH_SLAT] {
            let events: core::cell::RefCell<Vec<&'static str>> = core::cell::RefCell::new(Vec::new());
            let mut stored_cr3 = 0u64;
            let mut disarmed_va = 0u64;

            let captured = observe_cpl0_cr3_if_armed_with(
                || PROBE_VA,
                || active_slat,
                || HV_SLAT,
                || SH_SLAT,
                || 0,
                || KERNEL_CR3_RAW,
                |cand, slat, va| {
                    events.borrow_mut().push("probe");
                    assert_eq!(cand.raw(), KERNEL_CR3_NORM);
                    assert_eq!(slat, active_slat);
                    assert_eq!(va, PROBE_VA);
                    true
                },
                |cr3| {
                    events.borrow_mut().push("store_captured");
                    stored_cr3 = cr3;
                },
                |va| {
                    events.borrow_mut().push("disarm");
                    disarmed_va = va;
                },
            );

            assert!(captured);
            assert_eq!(stored_cr3, KERNEL_CR3_NORM);
            assert_eq!(disarmed_va, PROBE_VA);
            assert_eq!(
                events.borrow().as_slice(),
                &["probe", "store_captured", "disarm"]
            );
        }
    }

    #[test]
    fn bind_and_unbind_globals_clear_captured_kernel_cr3_and_probe_va() {
        // SAFETY: Serialized global VMEXIT test guard asserts clean entry and resets on unwind.
        unsafe {
            crate::vmexit::test_support::with_clean_vmexit_globals(|| {
                let bi = BootInfo {
                    hypercall_key: TEST_KEY,
                    ..BootInfo::default()
                };
                init(&bi);
                assert_eq!(captured_kernel_cr3(), 0);
                assert_eq!(capture_probe_va(), 0);

                // Bind initial session A and arm + populate capture globals.
                let cr3_a = 0x0000_0001_AAAA_0000u64;
                let cr3_b = 0x0000_0002_BBBB_0000u64;
                let kcr3 = 0x0000_0003_CCCC_0000u64;
                let probe_va = 0xFFFF_F800_1234_0000u64;

                assert!(try_bind_cr3_global(cr3_a));
                arm_kernel_cr3_capture_global(probe_va);
                assert_eq!(capture_probe_va(), probe_va);
                assert_eq!(captured_kernel_cr3(), 0);

                CAPTURED_KERNEL_CR3.store(kcr3, Ordering::Release);
                assert_eq!(captured_kernel_cr3(), kcr3);

                // Re-binding to session B clears both capture globals.
                assert!(try_bind_cr3_global(cr3_b));
                assert_eq!(bound_cr3(), cr3_b);
                assert_eq!(captured_kernel_cr3(), 0);
                assert_eq!(capture_probe_va(), 0);

                // Arm and capture again under session B.
                arm_kernel_cr3_capture_global(probe_va);
                CAPTURED_KERNEL_CR3.store(kcr3, Ordering::Release);
                assert_eq!(capture_probe_va(), probe_va);
                assert_eq!(captured_kernel_cr3(), kcr3);

                // Failed UnbindSession from wrong CR3 must NOT disturb capture state.
                assert!(!try_unbind_cr3_global(cr3_a));
                assert_eq!(bound_cr3(), cr3_b);
                assert_eq!(capture_probe_va(), probe_va);
                assert_eq!(captured_kernel_cr3(), kcr3);

                // Matching UnbindSession clears BOUND_CR3, CAPTURED_KERNEL_CR3, and CAPTURE_PROBE_VA.
                assert!(try_unbind_cr3_global(cr3_b));
                assert_eq!(bound_cr3(), 0);
                assert_eq!(captured_kernel_cr3(), 0);
                assert_eq!(capture_probe_va(), 0);
            });
        }
    }

    #[test]
    fn probe_kernel_va_with_slat_and_guard_validates_paging_and_phys_mem_guard() {
        use crate::arch::defs::VirtAddr;
        use crate::mem::guest::{
            PhysGuardRange, PhysMemGuard, probe_kernel_va_with_slat_and_guard,
        };
        use crate::mem::map::test_override::with_identity_map;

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
                    return ((cur >> 12) & 0x000F_FFFF_FFFF) as usize;
                }
                let child = alloc_p();
                let flags = if cfg!(feature = "intel") { 0x7u64 } else { 0x3u64 };
                let entry = ((child as u64) << 12) | flags;
                // SAFETY: In-bounds 8-byte-aligned slot inside `arena.ptr`.
                unsafe {
                    arena
                        .ptr
                        .add(table * PAGE_SIZE + idx * 8)
                        .cast::<u64>()
                        .write(entry);
                }
                child
            };
            let pdpt = ensure(slat_pml4, v.pml4e(), alloc_p);
            let pd = ensure(pdpt, v.pdpte(), alloc_p);
            let pt = ensure(pd, v.pde(), alloc_p);
            let leaf_flags = if cfg!(feature = "intel") { 0x7u64 } else { 0x3u64 };
            let leaf = ((hpa_page as u64) << 12) | leaf_flags;
            // SAFETY: In-bounds 8-byte-aligned slot inside `arena.ptr`.
            unsafe {
                arena
                    .ptr
                    .add(pt * PAGE_SIZE + v.pte() * 8)
                    .cast::<u64>()
                    .write(leaf);
            }
        };

        let map_guest_4k = |alloc_p: &mut dyn FnMut() -> usize,
                            guest_pml4_page: usize,
                            va: u64,
                            leaf_gpa_page: usize| {
            let v = VirtAddr(va);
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
                    return ((cur >> 12) & 0x000F_FFFF_FFFF) as usize;
                }
                let child = alloc_p();
                map_slat_4k(alloc_p, (child * PAGE_SIZE) as u64, child);
                let entry = ((child as u64) << 12) | 0x3u64;
                // SAFETY: In-bounds 8-byte-aligned slot inside `arena.ptr`.
                unsafe {
                    arena
                        .ptr
                        .add(table * PAGE_SIZE + idx * 8)
                        .cast::<u64>()
                        .write(entry);
                }
                child
            };
            map_slat_4k(alloc_p, (guest_pml4_page * PAGE_SIZE) as u64, guest_pml4_page);
            let pdpt = ensure(guest_pml4_page, v.pml4e(), alloc_p);
            let pd = ensure(pdpt, v.pdpte(), alloc_p);
            let pt = ensure(pd, v.pde(), alloc_p);
            let leaf = ((leaf_gpa_page as u64) << 12) | 0x3u64;
            // SAFETY: In-bounds 8-byte-aligned slot inside `arena.ptr`.
            unsafe {
                arena
                    .ptr
                    .add(pt * PAGE_SIZE + v.pte() * 8)
                    .cast::<u64>()
                    .write(leaf);
            }
        };

        let kernel_pml4 = alloc_p();
        let user_pml4 = alloc_p();
        let nt_leaf_page = alloc_p();
        let heap_leaf_page = alloc_p();
        let mmio_leaf_page = alloc_p();

        map_slat_4k(&mut alloc_p, (nt_leaf_page * PAGE_SIZE) as u64, nt_leaf_page);
        map_slat_4k(&mut alloc_p, (heap_leaf_page * PAGE_SIZE) as u64, heap_leaf_page);
        map_slat_4k(&mut alloc_p, (mmio_leaf_page * PAGE_SIZE) as u64, mmio_leaf_page);
        map_slat_4k(&mut alloc_p, (user_pml4 * PAGE_SIZE) as u64, user_pml4);

        let nt_va: u64 = 0xFFFF_F800_1000_0000;
        let heap_va: u64 = 0xFFFF_F800_1000_1000;
        let mmio_va: u64 = 0xFFFF_F800_1000_2000;
        let user_va: u64 = 0x0000_7FF6_1000_0000;

        map_guest_4k(&mut alloc_p, kernel_pml4, nt_va, nt_leaf_page);
        map_guest_4k(&mut alloc_p, kernel_pml4, heap_va, heap_leaf_page);
        map_guest_4k(&mut alloc_p, kernel_pml4, mmio_va, mmio_leaf_page);
        map_guest_4k(&mut alloc_p, user_pml4, user_va, nt_leaf_page);

        let slat_cr3 = Cr3::from_raw((slat_pml4 * PAGE_SIZE) as u64);
        let kernel_cr3 = Cr3::from_raw((kernel_pml4 * PAGE_SIZE) as u64);
        let user_cr3 = Cr3::from_raw((user_pml4 * PAGE_SIZE) as u64);

        let ram = [
            PhysGuardRange::from_start_end(
                (nt_leaf_page * PAGE_SIZE) as u64,
                ((nt_leaf_page + 1) * PAGE_SIZE) as u64,
            ),
            PhysGuardRange::from_start_end(
                (heap_leaf_page * PAGE_SIZE) as u64,
                ((heap_leaf_page + 1) * PAGE_SIZE) as u64,
            ),
        ];
        let guard = PhysMemGuard {
            heap_range: PhysGuardRange::from_start_end(
                (heap_leaf_page * PAGE_SIZE) as u64,
                ((heap_leaf_page + 1) * PAGE_SIZE) as u64,
            ),
            boot_img: PhysGuardRange::EMPTY,
            ram_ranges: Some(&ram),
        };

        // SAFETY: `arena.ptr` is 4 KiB-aligned and live for the entire closure.
        unsafe {
            with_identity_map(arena.ptr, || {
                // Valid kernel VA mapped into usable non-protected RAM succeeds under kernel_cr3.
                assert!(probe_kernel_va_with_slat_and_guard(
                    kernel_cr3, slat_cr3, nt_va, guard
                ));
                // KVA-Shadow user CR3 does not map `nt_va` -> fails.
                assert!(!probe_kernel_va_with_slat_and_guard(
                    user_cr3, slat_cr3, nt_va, guard
                ));
                // User-half VA is rejected even when mapped under user_cr3.
                assert!(!probe_kernel_va_with_slat_and_guard(
                    user_cr3, slat_cr3, user_va, guard
                ));
                // Leaf overlapping protected `heap_range` is rejected by PhysMemGuard.
                assert!(!probe_kernel_va_with_slat_and_guard(
                    kernel_cr3, slat_cr3, heap_va, guard
                ));
                // Leaf outside usable RAM map (MMIO) is rejected by PhysMemGuard.
                assert!(!probe_kernel_va_with_slat_and_guard(
                    kernel_cr3, slat_cr3, mmio_va, guard
                ));
                // Empty configured RAM map fails closed.
                let empty_guard = PhysMemGuard {
                    heap_range: PhysGuardRange::EMPTY,
                    boot_img: PhysGuardRange::EMPTY,
                    ram_ranges: Some(&[]),
                };
                assert!(!probe_kernel_va_with_slat_and_guard(
                    kernel_cr3,
                    slat_cr3,
                    nt_va,
                    empty_guard
                ));
            });
        }
    }

    #[test]
    fn kernel_cr3_end_to_end_arm_observe_capture_refresh_and_bind_unbind_flow() {
        use crate::arch::defs::VirtAddr;
        use crate::mem::guest::{
            PhysGuardRange, PhysMemGuard, probe_kernel_va_with_slat_and_guard,
        };
        use crate::mem::map::test_override::with_identity_map;

        // End-to-end synthetic 2D paging + real lock-free globals (`BOOT_KEY`, `BOUND_CR3`,
        // `CAPTURED_KERNEL_CR3`, `CAPTURE_PROBE_VA`) covering both 4 KiB and 2 MiB large-page
        // kernel mappings (matching Windows `ntoskrnl.exe`), CPL3/foreign-SLAT/split-transition
        // filtering, HYPERV & SHADOW SLAT capture, refresh re-arm, CAS preservation on concurrent
        // probe change, and BindSession/UnbindSession clearing through `handle_with`.
        struct GlobalPagingBackend<'a> {
            guest_cr3: Cr3,
            slat_cr3: Cr3,
            guard: PhysMemGuard<'a>,
        }

        impl HypercallBackend for GlobalPagingBackend<'_> {
            fn boot_key(&self) -> u64 {
                boot_key()
            }
            fn bound_cr3(&self) -> u64 {
                bound_cr3()
            }
            fn try_bind_cr3(&mut self, normalized_cr3: u64) -> bool {
                try_bind_cr3_global(normalized_cr3)
            }
            fn try_unbind_cr3(&mut self, normalized_cr3: u64) -> bool {
                try_unbind_cr3_global(normalized_cr3)
            }
            fn guest_cpl(&mut self) -> u8 {
                3
            }
            fn guest_cr3(&mut self) -> Cr3 {
                self.guest_cr3
            }
            fn translate_guest_va(&mut self, _: Cr3, _: usize) -> PhysAddr {
                unreachable!("unexpected translate_guest_va")
            }
            fn hook_add(&mut self, _: PhysAddr, _: Cr3, _: u64, _: u64) -> bool {
                unreachable!("unexpected hook_add")
            }
            fn hook_remove(&mut self, _: PhysAddr) -> bool {
                unreachable!("unexpected hook_remove")
            }
            fn hook_swap(&mut self, _: PhysAddr, _: Cr3, _: u64, _: u64) -> bool {
                unreachable!("unexpected hook_swap")
            }
            fn hook_swap_pair(
                &mut self,
                _: PhysAddr,
                _: u64,
                _: PhysAddr,
                _: u64,
                _: Cr3,
                _: u64,
            ) -> bool {
                unreachable!("unexpected hook_swap_pair")
            }
            fn hide_page(&mut self, _: PhysAddr, _: usize) -> slat::hook::HideOutcome {
                unreachable!("unexpected hide_page")
            }
            fn flush_slat_all(&mut self) {
                unreachable!("unexpected flush_slat_all")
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
            fn probe_kernel_va(&mut self, candidate_cr3: Cr3, probe_va: u64) -> bool {
                // SAFETY: Active `with_identity_map` arena backs all synthetic tables.
                unsafe {
                    probe_kernel_va_with_slat_and_guard(
                        candidate_cr3,
                        self.slat_cr3,
                        probe_va,
                        self.guard,
                    )
                }
            }
            fn captured_kernel_cr3(&self) -> u64 {
                captured_kernel_cr3()
            }
            fn arm_kernel_cr3_capture(&mut self, probe_va: u64) {
                arm_kernel_cr3_capture_global(probe_va);
            }
            fn dual_map_set(&mut self, _: Cr3, _: DualMapRequest) -> DualMapResponse {
                unreachable!("unexpected dual_map_set")
            }
            fn dual_map_remove(&mut self, _: PhysAddr) -> DualMapResponse {
                unreachable!("unexpected dual_map_remove")
            }
        }

        let arena = AlignedPages::new(48);
        let mut next_page = 1usize;
        let mut alloc_p = || {
            let p = next_page;
            next_page += 1;
            p
        };

        let hv_slat_pml4 = alloc_p();
        let sh_slat_pml4 = alloc_p();
        let map_slat_4k =
            |alloc_p: &mut dyn FnMut() -> usize, root_page: usize, gpa: u64, hpa_page: usize| {
                let v = VirtAddr(gpa);
                let ensure =
                    |table: usize, idx: usize, alloc_p: &mut dyn FnMut() -> usize| -> usize {
                        // SAFETY: In-bounds 8-byte-aligned slot inside `arena.ptr`.
                        let cur = unsafe {
                            arena
                                .ptr
                                .add(table * PAGE_SIZE + idx * 8)
                                .cast::<u64>()
                                .read()
                        };
                        if cur != 0 {
                            return ((cur >> 12) & 0x000F_FFFF_FFFF) as usize;
                        }
                        let child = alloc_p();
                        let flags = if cfg!(feature = "intel") { 0x7u64 } else { 0x3u64 };
                        arena.set_entry(table, idx, ((child as u64) << 12) | flags);
                        child
                    };
                let pdpt = ensure(root_page, v.pml4e(), alloc_p);
                let pd = ensure(pdpt, v.pdpte(), alloc_p);
                let pt = ensure(pd, v.pde(), alloc_p);
                let leaf_flags = if cfg!(feature = "intel") { 0x7u64 } else { 0x3u64 };
                arena.set_entry(pt, v.pte(), ((hpa_page as u64) << 12) | leaf_flags);
            };

        let map_both_slats = |alloc_p: &mut dyn FnMut() -> usize, gpa: u64, hpa_page: usize| {
            map_slat_4k(alloc_p, hv_slat_pml4, gpa, hpa_page);
            map_slat_4k(alloc_p, sh_slat_pml4, gpa, hpa_page);
        };

        let user_pml4 = alloc_p();
        let kernel_pml4 = alloc_p();
        let kernel_pdpt = alloc_p();
        let kernel_pd = alloc_p();
        let kernel_pt = alloc_p();
        let nt_leaf_4k_page = alloc_p();
        let nt_leaf_2m_page = alloc_p();
        let foreign_slat_cr3 = Cr3::from_raw(0x0000_0000_0099_001E);

        for p in [
            user_pml4,
            kernel_pml4,
            kernel_pdpt,
            kernel_pd,
            kernel_pt,
            nt_leaf_4k_page,
            nt_leaf_2m_page,
        ] {
            map_both_slats(&mut alloc_p, (p * PAGE_SIZE) as u64, p);
        }

        // Probe VA 1: 4 KiB mapped kernel page under `kernel_pml4` only (unmapped in `user_pml4`).
        let probe_va_4k: u64 = 0xFFFF_F800_0020_0000;
        let v4k = VirtAddr(probe_va_4k);
        arena.set_entry(kernel_pml4, v4k.pml4e(), ((kernel_pdpt as u64) << 12) | 0x3);
        arena.set_entry(kernel_pdpt, v4k.pdpte(), ((kernel_pd as u64) << 12) | 0x3);
        arena.set_entry(kernel_pd, v4k.pde(), ((kernel_pt as u64) << 12) | 0x3);
        arena.set_entry(kernel_pt, v4k.pte(), ((nt_leaf_4k_page as u64) << 12) | 0x3);

        // Probe VA 2: 2 MiB large-page mapped kernel VA (`PDE.PS == 1`, `pfn_2m == 0`,
        // `pte_index == nt_leaf_2m_page` -> GPA == `nt_leaf_2m_page * PAGE_SIZE`).
        let probe_va_2m: u64 = 0xFFFF_F800_0000_0000 | ((nt_leaf_2m_page as u64) << 12);
        let v2m = VirtAddr(probe_va_2m);
        assert_eq!(v2m.pml4e(), v4k.pml4e());
        assert_eq!(v2m.pdpte(), v4k.pdpte());
        assert_ne!(v2m.pde(), v4k.pde());
        arena.set_entry(kernel_pd, v2m.pde(), 0x83u64); // Present | RW | PS (2 MiB, pfn_2m = 0)

        let hv_slat_cr3 = Cr3::from_raw(((hv_slat_pml4 * PAGE_SIZE) as u64) | 0x1E);
        let sh_slat_cr3 = Cr3::from_raw(((sh_slat_pml4 * PAGE_SIZE) as u64) | 0x1E);
        let user_cr3_raw = ((user_pml4 * PAGE_SIZE) as u64) | 0x018;
        let kernel_cr3_raw = ((kernel_pml4 * PAGE_SIZE) as u64) | 0x001;
        let kernel_cr3_norm = (kernel_pml4 * PAGE_SIZE) as u64;

        let ram = [
            PhysGuardRange::from_start_end(
                (nt_leaf_4k_page * PAGE_SIZE) as u64,
                ((nt_leaf_4k_page + 1) * PAGE_SIZE) as u64,
            ),
            PhysGuardRange::from_start_end(
                (nt_leaf_2m_page * PAGE_SIZE) as u64,
                ((nt_leaf_2m_page + 1) * PAGE_SIZE) as u64,
            ),
        ];
        let guard = PhysMemGuard {
            heap_range: PhysGuardRange::EMPTY,
            boot_img: PhysGuardRange::EMPTY,
            ram_ranges: Some(&ram),
        };

        // SAFETY: Serialized global VMEXIT test fixture + live aligned synthetic arena.
        unsafe {
            crate::vmexit::test_support::with_clean_vmexit_globals(|| {
                with_identity_map(arena.ptr, || {
                    init(&BootInfo {
                        hypercall_key: TEST_KEY,
                        ..BootInfo::default()
                    });

                    let mut backend = GlobalPagingBackend {
                        guest_cr3: Cr3::from_raw(user_cr3_raw),
                        slat_cr3: hv_slat_cr3,
                        guard,
                    };

                    // 1. Unbound `KernelCr3` fails silently without arming.
                    let mut regs = seeded_regs(HcInfo::new(HcType::KernelCr3, TEST_KEY).raw());
                    regs.rdx = probe_va_4k;
                    regs.r8 = 0;
                    let before_unbound = regs;
                    assert!(!handle_with(&mut regs, &mut backend));
                    assert_eq!(regs, before_unbound);
                    assert_eq!(capture_probe_va(), 0);

                    // 2. Bind controller session under split `user_cr3_raw`.
                    let mut bind_regs =
                        seeded_regs(HcInfo::new(HcType::BindSession, TEST_KEY).raw());
                    bind_regs.rdx = 0;
                    assert!(handle_with(&mut bind_regs, &mut backend));
                    assert_eq!(bind_regs.rax, BIND_SESSION_ACK);

                    // 3. Cold KVA `KernelCr3` returns 0 and arms global `CAPTURE_PROBE_VA`.
                    let mut q1 = seeded_regs(HcInfo::new(HcType::KernelCr3, TEST_KEY).raw());
                    q1.rdx = probe_va_4k;
                    q1.r8 = 0;
                    assert!(handle_with(&mut q1, &mut backend));
                    assert_eq!(q1.rax, 0);
                    assert_eq!(capture_probe_va(), probe_va_4k);
                    assert_eq!(captured_kernel_cr3(), 0);

                    let run_observe = |active_slat: Cr3, cpl: u8, guest_cr3: Cr3| -> bool {
                        observe_cpl0_cr3_if_armed_with(
                            || CAPTURE_PROBE_VA.load(Ordering::Acquire),
                            || active_slat,
                            || hv_slat_cr3,
                            || sh_slat_cr3,
                            || cpl,
                            || guest_cr3,
                            |cand, slat, va| {
                                probe_kernel_va_with_slat_and_guard(cand, slat, va, guard)
                            },
                            |cr3| CAPTURED_KERNEL_CR3.store(cr3, Ordering::Release),
                            |expected_va| {
                                let _ = CAPTURE_PROBE_VA.compare_exchange(
                                    expected_va,
                                    0,
                                    Ordering::Release,
                                    Ordering::Relaxed,
                                );
                            },
                        )
                    };

                    // 4. Observe rejects CPL 3, foreign SLAT, and CPL 0 split-transition user CR3,
                    //    keeping capture armed and `CAPTURED_KERNEL_CR3 == 0`.
                    assert!(!run_observe(hv_slat_cr3, 3, Cr3::from_raw(kernel_cr3_raw)));
                    assert!(!run_observe(
                        foreign_slat_cr3,
                        0,
                        Cr3::from_raw(kernel_cr3_raw)
                    ));
                    assert!(!run_observe(hv_slat_cr3, 0, Cr3::from_raw(user_cr3_raw)));
                    assert_eq!(capture_probe_va(), probe_va_4k);
                    assert_eq!(captured_kernel_cr3(), 0);

                    // 5. Valid CPL 0 kernel CR3 under HYPERV SLAT is accepted and disarms probe.
                    assert!(run_observe(hv_slat_cr3, 0, Cr3::from_raw(kernel_cr3_raw)));
                    assert_eq!(captured_kernel_cr3(), kernel_cr3_norm);
                    assert_eq!(capture_probe_va(), 0);

                    // 6. Second `KernelCr3` returns cached normalized kernel CR3 without re-arming.
                    let mut q2 = seeded_regs(HcInfo::new(HcType::KernelCr3, TEST_KEY).raw());
                    q2.rdx = probe_va_4k;
                    q2.r8 = 0;
                    assert!(handle_with(&mut q2, &mut backend));
                    assert_eq!(q2.rax, kernel_cr3_norm);
                    assert_eq!(capture_probe_va(), 0);

                    // 7. Refresh flag clears `CAPTURED_KERNEL_CR3`, re-arms for 2 MiB `probe_va_2m`,
                    //    and returns 0.
                    let mut q3 = seeded_regs(HcInfo::new(HcType::KernelCr3, TEST_KEY).raw());
                    q3.rdx = probe_va_2m;
                    q3.r8 = KERNEL_CR3_FLAG_REFRESH;
                    assert!(handle_with(&mut q3, &mut backend));
                    assert_eq!(q3.rax, 0);
                    assert_eq!(captured_kernel_cr3(), 0);
                    assert_eq!(capture_probe_va(), probe_va_2m);

                    // 8. Valid CPL 0 kernel CR3 under SHADOW SLAT validates the 2 MiB large page
                    //    and disarms `CAPTURE_PROBE_VA`.
                    assert!(run_observe(sh_slat_cr3, 0, Cr3::from_raw(kernel_cr3_raw)));
                    assert_eq!(captured_kernel_cr3(), kernel_cr3_norm);
                    assert_eq!(capture_probe_va(), 0);

                    // 9. Querying `probe_va_2m` now hits the captured kernel CR3 cache.
                    let mut q4 = seeded_regs(HcInfo::new(HcType::KernelCr3, TEST_KEY).raw());
                    q4.rdx = probe_va_2m;
                    q4.r8 = 0;
                    assert!(handle_with(&mut q4, &mut backend));
                    assert_eq!(q4.rax, kernel_cr3_norm);

                    // 10. `BindSession` re-bind clears both capture globals; re-arming and calling
                    //     `UnbindSession` clears both again.
                    arm_kernel_cr3_capture_global(probe_va_4k);
                    CAPTURED_KERNEL_CR3.store(kernel_cr3_norm, Ordering::Release);
                    let mut rebind_regs =
                        seeded_regs(HcInfo::new(HcType::BindSession, TEST_KEY).raw());
                    rebind_regs.rdx = 0;
                    assert!(handle_with(&mut rebind_regs, &mut backend));
                    assert_eq!(rebind_regs.rax, BIND_SESSION_ACK);
                    assert_eq!(capture_probe_va(), 0);
                    assert_eq!(captured_kernel_cr3(), 0);

                    arm_kernel_cr3_capture_global(probe_va_4k);
                    CAPTURED_KERNEL_CR3.store(kernel_cr3_norm, Ordering::Release);
                    let mut unbind_regs =
                        seeded_regs(HcInfo::new(HcType::UnbindSession, TEST_KEY).raw());
                    assert!(handle_with(&mut unbind_regs, &mut backend));
                    assert_eq!(unbind_regs.rax, UNBIND_SESSION_ACK);
                    assert_eq!(bound_cr3(), 0);
                    assert_eq!(capture_probe_va(), 0);
                    assert_eq!(captured_kernel_cr3(), 0);
                });
            });
        }
    }

    #[test]
    fn dual_map_set_and_remove_dispatch_and_upfront_validation() {
        // 1. Valid DualMapSet forwards exact (caller_cr3, DualMapRequest) and writes response to rax.
        let req = DualMapRequest {
            target_gpa: 0x0000_0001_0000_0000,
            backing_a: 0x0000_0002_0000_0000,
            backing_b: 0x0000_0003_0000_0000,
            flags: DUAL_MAP_FLAG_ALLOW_A_EQ_ORIG | DUAL_MAP_FLAG_SHADOW_RX,
            reserved: 0,
        };
        {
            let mut backend = MockBackend::new();
            backend.dual_map_set_ret = DualMapResponse::ok(true, 99);
            let mut before = seeded_regs(HcInfo::new(HcType::DualMapSet, TEST_KEY).raw());
            [before.rdx, before.r8, before.r9, before.r10, before.r11] = req.to_args();
            let mut regs = before;
            assert!(handle_with(&mut regs, &mut backend));
            assert_only_rax_changed(&before, &regs, DualMapResponse::ok(true, 99).raw());
            assert_eq!(
                backend.calls,
                std::vec![
                    Call::GuestCr3,
                    Call::DualMapSet {
                        caller_cr3: DEFAULT_CR3,
                        req,
                    }
                ]
            );
        }

        // 2. Invalid flags/reserved/address fail upfront in `handle_with` with zero backend call.
        for (bad_req, expected_status) in [
            (
                DualMapRequest {
                    flags: 1 << 3,
                    ..req
                },
                DualMapStatus::InvalidFlags,
            ),
            (
                DualMapRequest {
                    reserved: 1,
                    ..req
                },
                DualMapStatus::InvalidFlags,
            ),
            (
                DualMapRequest {
                    target_gpa: 0x1001,
                    ..req
                },
                DualMapStatus::InvalidAddress,
            ),
            (
                DualMapRequest {
                    backing_a: 0x0000_8000_0000_0000,
                    backing_b: 0x0000_7FF6_0001_0000,
                    flags: DUAL_MAP_FLAG_BACKING_VA,
                    ..req
                },
                DualMapStatus::InvalidAddress,
            ),
        ] {
            let mut backend = MockBackend::new();
            let mut before = seeded_regs(HcInfo::new(HcType::DualMapSet, TEST_KEY).raw());
            [before.rdx, before.r8, before.r9, before.r10, before.r11] = bad_req.to_args();
            let mut regs = before;
            assert!(handle_with(&mut regs, &mut backend));
            assert_only_rax_changed(
                &before,
                &regs,
                DualMapResponse::err(expected_status).raw(),
            );
            assert_eq!(backend.calls, std::vec![Call::GuestCr3]);
        }

        // 3. Valid DualMapRemove forwards exact 4 KiB-aligned target_gpa and writes response to rax.
        {
            let mut backend = MockBackend::new();
            backend.dual_map_remove_ret = DualMapResponse::ok(false, 100);
            let mut before = seeded_regs(HcInfo::new(HcType::DualMapRemove, TEST_KEY).raw());
            before.rdx = 0x0000_0001_0000_0000;
            let mut regs = before;
            assert!(handle_with(&mut regs, &mut backend));
            assert_only_rax_changed(&before, &regs, DualMapResponse::ok(false, 100).raw());
            assert_eq!(
                backend.calls,
                std::vec![
                    Call::GuestCr3,
                    Call::DualMapRemove {
                        target_gpa: 0x0000_0001_0000_0000,
                    }
                ]
            );
        }

        // 4. Unaligned / >= 2^48 DualMapRemove fails upfront without calling backend.
        for bad_gpa in [0x0000_0001_0000_0001u64, 1u64 << 48] {
            let mut backend = MockBackend::new();
            let mut before = seeded_regs(HcInfo::new(HcType::DualMapRemove, TEST_KEY).raw());
            before.rdx = bad_gpa;
            let mut regs = before;
            assert!(handle_with(&mut regs, &mut backend));
            assert_only_rax_changed(
                &before,
                &regs,
                DualMapResponse::err(DualMapStatus::InvalidAddress).raw(),
            );
            assert_eq!(backend.calls, std::vec![Call::GuestCr3]);
        }
    }
}
