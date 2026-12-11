//! SLAT violation (Intel EPT violation / AMD NPF) VMEXIT handler.
//!
//! Reference sources:
//! - `reference-hyper-reV/hyperv-attachment/src/slat/violation/violation.hpp`
//! - `reference-hyper-reV/hyperv-attachment/src/slat/violation/violation.cpp`
//!
//! # Locking, Soundness, & Hardware Boundaries (`docs/PORTING.md` §4, §5 #5, #6, #11, #36, #37)
//!
//! - Fixes the reference C++ data race (`docs/PORTING.md` §5 #5): on the non-`HYPERV` branch,
//!   [`handle`] acquires `slat::hook::HOOKS.write()` (Lock Level 2) directly and passes
//!   `&mut HookState` to [`crate::slat::hook::page_split::handle_page_split`] (never performing an
//!   in-place read-to-write lock upgrade, which would deadlock `RwSpinLock`).
//! - On the `HYPERV` branch (`active_cr3.raw() == hyperv_cr3.raw()`), [`handle`] acquires
//!   `slat::hook::HOOKS.read()` (Lock Level 2) for the page-masked hook-list scan, switches to
//!   `slat::cr3::shadow()` and flushes the local SLAT cache on match, and returns `false` without
//!   switching or flushing on miss.
//! - Acquiring `HOOKS` proves **only** attachment-level software serialization of `HookState` and
//!   attachment SLAT mutations; it does **not** quiesce Hyper-V, peer processors, external
//!   software writers, or hardware page-table walkers / Accessed-Dirty updaters.

use crate::arch::{
    self,
    defs::{PAGE_MASK, PagePerm, PhysAddr, SlatViolation},
};
use crate::slat::{
    cr3,
    hook::{self, HookState},
};
use crate::sync::RwSpinLock;
use core::mem::size_of;
use ia32::cr::Cr3;

/// Bitmask clearing the 12-bit 4 KiB page offset (`~page_mask`, `0xFFFF_FFFF_FFFF_F000`).
const PAGE_ALIGN_MASK: u64 = !(PAGE_MASK as u64);

const _: () = {
    assert!(size_of::<usize>() == 8);
    assert!(size_of::<PhysAddr>() == 8);
    assert!(PAGE_MASK == 0x0FFF);
    assert!(PAGE_ALIGN_MASK == 0xFFFF_FFFF_FFFF_F000);
};

/// Core SLAT violation state machine parameterized only over lock reference, root loads,
/// page-split helper dispatch, and privileged VMCS/VMCB operations (`violation.cpp:7-41`).
///
/// Preserves exact reference guard and branch order:
/// 1. Reads the violation first; returns `false` immediately if `!caused_by_translation` or
///    `(access & PagePerm::EXECUTE) == PagePerm::NONE` without querying `slat_cr3`, `cr3::hyperv`,
///    `cr3::shadow`, or acquiring `hooks`.
/// 2. Page-aligns `violation.gpa` (`& !PAGE_MASK`) and compares the full 64-bit active
///    `slat_cr3.raw()` (including flags) against `hyperv_cr3.raw()`.
/// 3. Non-`HYPERV` branch: acquires `hooks.write()`, invokes `on_page_split(page_gpa, &mut state)`,
///    releases the write guard, then unconditionally switches to `hyperv_cr3`, flushes the local
///    SLAT cache, and returns `true` (even when `on_page_split` is a no-op or hits split OOM).
/// 4. `HYPERV` branch: acquires `hooks.read()`, scans `state.list` matching
///    `(hook.gpa & !PAGE_MASK) == page_gpa`; on match loads `shadow_cr3`, switches to
///    `shadow_cr3`, flushes the local SLAT cache, and returns `true`; otherwise returns `false`.
#[allow(clippy::too_many_arguments)]
fn handle_with<FViolation, FActiveCr3, FHypervCr3, FShadowCr3, FPageSplit, FSetCr3, FFlush>(
    hooks: &RwSpinLock<HookState>,
    read_violation: FViolation,
    read_active_cr3: FActiveCr3,
    read_hyperv_cr3: FHypervCr3,
    read_shadow_cr3: FShadowCr3,
    on_page_split: FPageSplit,
    set_slat_cr3: FSetCr3,
    flush_slat_cache: FFlush,
) -> bool
where
    FViolation: FnOnce() -> SlatViolation,
    FActiveCr3: FnOnce() -> Cr3,
    FHypervCr3: FnOnce() -> Cr3,
    FShadowCr3: FnOnce() -> Cr3,
    FPageSplit: FnOnce(PhysAddr, &mut HookState),
    FSetCr3: FnOnce(Cr3),
    FFlush: FnOnce(),
{
    let violation = read_violation();

    if !violation.caused_by_translation {
        return false;
    }

    if (violation.access & PagePerm::EXECUTE) == PagePerm::NONE {
        return false;
    }

    let page_gpa = violation.gpa & PAGE_ALIGN_MASK;

    let active_cr3 = read_active_cr3();
    let hyperv_cr3 = read_hyperv_cr3();

    if active_cr3.raw() != hyperv_cr3.raw() {
        {
            let mut state = hooks.write();
            on_page_split(page_gpa, &mut state);
        }

        set_slat_cr3(hyperv_cr3);
        flush_slat_cache();
        return true;
    }

    let state = hooks.read();

    for hook in &state.list {
        if (hook.gpa & PAGE_ALIGN_MASK) != page_gpa {
            continue;
        }

        let shadow_cr3 = read_shadow_cr3();
        set_slat_cr3(shadow_cr3);
        flush_slat_cache();
        return true;
    }

    false
}

/// Handles a SLAT violation VMEXIT (Intel EPT violation or AMD NPF), switching between
/// `slat::cr3::HYPERV` and `slat::cr3::SHADOW` on hooked execute transitions and handling
/// cross-page split instructions (`violation.cpp:7-41`).
///
/// Returns `true` if the attachment handled the violation (restoring `HYPERV` from a non-`HYPERV`
/// SLAT root, or entering `SHADOW` on a hooked page), or `false` if the violation should be left
/// to Hyper-V.
///
/// # Concurrency & Lock Order (`docs/PORTING.md` §4, §5 #5)
/// - Must **never** be called from NMI context (acquires `slat::hook::HOOKS` at Lock Level 2 and,
///   on the non-`HYPERV` branch, may reach `page::PAGE_MTX` at Lock Level 5 via
///   `handle_page_split` -> `find_split_leaf`).
/// - Caller must **not** already hold `slat::hook::HOOKS` (Lock Level 2) or any lock at level
///   `>= 2` (`HOOKS`, `logs::STATE`, `slab::BUCKETS`, `page::PAGE_MTX`).
/// - Acquiring `HOOKS` establishes **only** attachment-level software serialization; it does
///   **not** quiesce Hyper-V, peer processors, external software writers, or hardware page-table
///   walkers / A/D updaters.
/// - Local SLAT cache invalidation (`arch::flush_slat_cache`) invalidates only the current
///   logical processor's SLAT/TLB cache; it does not perform cross-vCPU remote flushes.
///
/// # Safety
/// - **Hardware, VMEXIT, & architecture initialization:** Must execute on x86-64 hardware
///   (unavailable under Miri) in Ring -1 VMX root (Intel: CPL 0 with an active current VMCS
///   loaded via `VMPTRLD` on a CPU supporting `INVEPT AllContext`) or SVM host VMEXIT context
///   (AMD: strictly after [`crate::arch::init`] has completed with `VMCB_GADGET` stable,
///   executable, and instruction-cache-coherent with no concurrent writes, under Hyper-V's
///   expected VMEXIT `GS`/register state yielding a live, 8-byte-aligned current-vCPU `Vmcb` with
///   initialized, readable, race-free `control.first_exit_info` / `control.second_exit_info` /
///   `control.nested_cr3` / `save_state.rip` / `save_state.cr3`, initialized, readable, and
///   exclusively writable `control.clean` (volatile read-modify-written by AMD `set_slat_cr3`),
///   and exclusively writable `control.nested_cr3` / `control.tlb_control`, with no concurrent
///   reads/writes or conflicting live Rust `&`/`&mut` references). Must
///   execute on an actual SLAT-violation VMEXIT (Intel EPT violation / AMD NPF) where the
///   architectural qualification / exit-info and guest physical address fields are valid.
/// - **Published SLAT roots:** `slat::cr3::init()` must have completed (happens-before this call)
///   so `slat::cr3::hyperv()` holds the valid, live Hyper-V SLAT root pointer (raw `0` can be a
///   valid AMD `nested_cr3`). Whenever `active_cr3.raw() != hyperv_cr3.raw()` or `HOOKS.list` is
///   non-empty, `slat::cr3::init_shadow()` must also have completed so `slat::cr3::shadow()` holds
///   a valid, live, identity-mapped shadow SLAT root matching the compiled architecture.
/// - **Non-`HYPERV` split & PTE-update boundaries:** When `active_cr3.raw() != hyperv_cr3.raw()`,
///   caller must uphold every [`hook::page_split::handle_page_split`] precondition: live
///   identity-mapped 4 KiB-aligned 512-entry `SHADOW` and guest page tables with compatible raw
///   provenance, initialized/disjoint/round-trip-mapped `mem::alloc::page` when splitting is
///   needed, exclusive software ownership on overwritten large parent entries and the leaf
///   `SlatPte`, and the separate `docs/PORTING.md` §5 #36 (read-only snapshots) vs §5 #11/#37
///   (live in-place atomic entry publication and hardware-walker/A/D/cache synchronization)
///   boundaries.
#[must_use]
pub unsafe fn handle() -> bool {
    handle_with(
        &hook::HOOKS,
        || {
            // SAFETY: Caller upholds `arch::slat_violation` Ring -1 SLAT-violation VMEXIT and
            // post-`arch::init` preconditions.
            unsafe { arch::slat_violation() }
        },
        || {
            // SAFETY: Caller upholds `arch::slat_cr3` Ring -1 VMEXIT and post-`arch::init`
            // preconditions.
            unsafe { arch::slat_cr3() }
        },
        cr3::hyperv,
        cr3::shadow,
        |page_gpa, state| {
            // SAFETY: `HOOKS.write()` is held exclusively (Lock Level 2); caller upholds all
            // `handle_page_split` Ring -1, published-`SHADOW`, table-mapping, allocator, non-NMI,
            // and §5 #11 / #36 / #37 preconditions.
            unsafe { hook::page_split::handle_page_split(page_gpa, state) };
        },
        |new_cr3| {
            // SAFETY: Caller upholds `arch::set_slat_cr3` Ring -1 VMEXIT, post-`arch::init`, and
            // valid live `HYPERV`/`SHADOW` SLAT root preconditions.
            unsafe { arch::set_slat_cr3(new_cr3) };
        },
        || {
            // SAFETY: Caller upholds `arch::flush_slat_cache` Ring -1 VMEXIT and post-`arch::init`
            // preconditions.
            unsafe { arch::flush_slat_cache() };
        },
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::arch::defs::{PAGE_SHIFT, PAGE_SIZE, PAGING_ENTRY_COUNT};
    use crate::mem::alloc::page::{self, test_support::with_reserved};
    use crate::mem::map::test_override;
    use crate::mem::{map_phys, pfn_for_map};
    use crate::slat::hook::{HOOKS, HookInfo, page_split};
    use core::cell::RefCell;
    use core::ptr::NonNull;
    use core::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    use shared::heap::HVA_HEAP_PAGE_COUNT;
    use std::alloc::{Layout, alloc_zeroed, dealloc};
    use std::vec::Vec;

    #[cfg(miri)]
    const MAX_WAIT_YIELDS: usize = 20_000;
    #[cfg(not(miri))]
    const MAX_WAIT_YIELDS: usize = 10_000_000;
    const POST_FINISH_GRACE_YIELDS: usize = 1024;

    const MASK_4K_PFN_IN_RAW: u64 = 0x0000_FFFF_FFFF_F000;
    const BIT_LARGE_PAGE: u64 = 1u64 << 7;

    #[cfg(feature = "intel")]
    const NONLEAF_SLAT_FLAGS: u64 = 0x0000_0000_0000_0407; // R | W | X | UME
    #[cfg(feature = "amd")]
    const NONLEAF_SLAT_FLAGS: u64 = 0x0000_0000_0000_0007; // Present | Write | Supervisor

    #[cfg(feature = "intel")]
    const INTEL_SPLIT_ATTR_MASK: u64 = 0x9600_0000_0000_077F;
    #[cfg(feature = "amd")]
    const AMD_SPLIT_2MB_ATTR_MASK: u64 = 0xF800_0000_0000_017F;

    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    enum Event {
        ReadViolation,
        ReadActiveCr3,
        ReadHypervCr3,
        ReadShadowCr3,
        PageSplit {
            page_gpa: PhysAddr,
            hooks_write_locked: bool,
        },
        SetSlatCr3 {
            cr3_raw: u64,
            hooks_read_locked: bool,
            hooks_unlocked: bool,
        },
        FlushSlatCache {
            hooks_read_locked: bool,
            hooks_unlocked: bool,
        },
    }

    struct Trace(RefCell<Vec<Event>>);

    impl Trace {
        fn new() -> Self {
            Self(RefCell::new(Vec::new()))
        }

        fn push(&self, ev: Event) {
            self.0.borrow_mut().push(ev);
        }

        fn take(&self) -> Vec<Event> {
            core::mem::take(&mut *self.0.borrow_mut())
        }
    }

    struct HooksResetGuard;

    impl Drop for HooksResetGuard {
        fn drop(&mut self) {
            let mut state = HOOKS.write();
            let old = core::mem::replace(&mut *state, HookState::new());
            drop(old);
        }
    }

    fn assert_hooks_clean() {
        let state = HOOKS.read();
        assert!(state.list.is_empty());
        assert_eq!(state.list.len(), 0);
        assert!(state.list.iter().next().is_none());
        assert_eq!(state.zero_page_hpa, 0);
        assert_eq!(state.heap_gpa, 0);
        assert_eq!(state.heap_pages, 0);
        assert!(state.hidden_pages.is_empty());
        assert_eq!(state.hidden_pages.capacity(), 0);
    }

    fn is_write_locked(hooks: &RwSpinLock<HookState>) -> bool {
        let can_read = hooks.try_read().is_some();
        let can_write = hooks.try_write().is_some();
        !can_read && !can_write
    }

    fn is_read_locked(hooks: &RwSpinLock<HookState>) -> bool {
        let can_read = hooks.try_read().is_some();
        let can_write = hooks.try_write().is_some();
        can_read && !can_write
    }

    fn is_unlocked(hooks: &RwSpinLock<HookState>) -> bool {
        hooks.try_write().is_some()
    }

    struct TempRunGuard {
        ptr: NonNull<u8>,
        pages: usize,
        active: bool,
    }

    impl TempRunGuard {
        fn alloc(pages: usize) -> Self {
            let ptr = page::alloc(pages).expect("temp run allocation must succeed");
            Self {
                ptr,
                pages,
                active: true,
            }
        }
    }

    impl Drop for TempRunGuard {
        fn drop(&mut self) {
            if self.active {
                self.active = false;
                // SAFETY: Exclusively owned contiguous allocation from `page::alloc(self.pages)`.
                unsafe { page::free(self.ptr.as_ptr(), self.pages) };
            }
        }
    }

    struct AbortFlagOnDrop<'a> {
        aborted: &'a AtomicBool,
        armed: bool,
    }

    impl<'a> AbortFlagOnDrop<'a> {
        fn new(aborted: &'a AtomicBool) -> Self {
            Self {
                aborted,
                armed: true,
            }
        }

        fn disarm(&mut self) {
            self.armed = false;
        }
    }

    impl Drop for AbortFlagOnDrop<'_> {
        fn drop(&mut self) {
            if self.armed {
                // Relaxed-only abort signaling wakes peers on unwind without introducing any
                // Release/Acquire happens-before edge for `HOOKS` payloads.
                self.aborted.store(true, Ordering::Relaxed);
            }
        }
    }

    fn wait_until_bounded(aborted: &AtomicBool, mut cond: impl FnMut() -> bool, timeout_msg: &str) {
        let mut yields = 0usize;
        while !cond() {
            assert!(
                !aborted.load(Ordering::Relaxed),
                "peer aborted while waiting: {timeout_msg}"
            );
            yields += 1;
            assert!(yields < MAX_WAIT_YIELDS, "timed out waiting: {timeout_msg}");
            std::thread::yield_now();
        }
    }

    struct AlignedRam {
        ptr: *mut u8,
        layout: Layout,
        num_pages: usize,
    }

    impl AlignedRam {
        fn new(num_pages: usize) -> Self {
            assert!(num_pages >= 8);
            let layout = Layout::from_size_align(num_pages * PAGE_SIZE, PAGE_SIZE)
                .expect("valid aligned RAM layout");
            // SAFETY: Non-zero size and 4 KiB power-of-two alignment.
            let ptr = unsafe { alloc_zeroed(layout) };
            assert!(!ptr.is_null(), "aligned RAM allocation failed");
            Self {
                ptr,
                layout,
                num_pages,
            }
        }

        fn base(&self) -> *mut u8 {
            self.ptr
        }

        fn read_word(&self, frame: usize, idx: usize) -> u64 {
            assert!(frame < self.num_pages && idx < PAGING_ENTRY_COUNT);
            // SAFETY: In-bounds 8-byte-aligned entry inside `self.ptr`.
            unsafe {
                self.ptr
                    .add(frame * PAGE_SIZE)
                    .cast::<u64>()
                    .add(idx)
                    .read_volatile()
            }
        }

        fn write_word(&self, frame: usize, idx: usize, val: u64) {
            assert!(frame < self.num_pages && idx < PAGING_ENTRY_COUNT);
            // SAFETY: In-bounds 8-byte-aligned entry inside `self.ptr` with no conflicting borrows.
            unsafe {
                self.ptr
                    .add(frame * PAGE_SIZE)
                    .cast::<u64>()
                    .add(idx)
                    .write_volatile(val);
            }
        }
    }

    impl Drop for AlignedRam {
        fn drop(&mut self) {
            // SAFETY: `self.ptr` was allocated with `self.layout` via `alloc_zeroed`.
            unsafe { dealloc(self.ptr, self.layout) };
        }
    }

    const fn expected_grant_exec(raw: u64) -> u64 {
        #[cfg(feature = "intel")]
        {
            raw | (1u64 << 2)
        }
        #[cfg(feature = "amd")]
        {
            raw & !(1u64 << 63)
        }
    }

    const fn expected_table_slat_entry(child_pfn: u64) -> u64 {
        ((child_pfn & 0x000F_FFFF_FFFF) << 12) | NONLEAF_SLAT_FLAGS
    }

    #[cfg(feature = "intel")]
    const fn expected_split_pte(large_2mb_raw: u64, idx: u64) -> u64 {
        (large_2mb_raw & INTEL_SPLIT_ATTR_MASK)
            | (large_2mb_raw & 0x0000_FFFF_FFE0_0000)
            | (idx << 12)
    }

    #[cfg(feature = "amd")]
    const fn expected_split_pte(large_2mb_raw: u64, idx: u64) -> u64 {
        let pat_bit7 = ((large_2mb_raw >> 12) & 1) << 7;
        (large_2mb_raw & AMD_SPLIT_2MB_ATTR_MASK)
            | pat_bit7
            | (large_2mb_raw & 0x0000_FFFF_FFE0_0000)
            | (idx << 12)
    }

    #[cfg(feature = "intel")]
    const fn rich_nx_4k_leaf(pfn: u64) -> u64 {
        ((pfn & 0x000F_FFFF_FFFF) << 12) | 0x0000_0000_0000_0F73 | 0xB600_0000_0000_0000
    }

    #[cfg(feature = "amd")]
    const fn rich_nx_4k_leaf(pfn: u64) -> u64 {
        ((pfn & 0x000F_FFFF_FFFF) << 12) | 0x0000_0000_0000_0BFF | 0xD550_0000_0000_0000
    }

    #[cfg(feature = "intel")]
    const fn rich_nx_2m_leaf(pfn_2m: u64) -> u64 {
        ((pfn_2m & 0x07FF_FFFF) << 21)
            | BIT_LARGE_PAGE
            | 0x0000_0000_0000_0773
            | 0x9600_0000_0000_0000
    }

    #[cfg(feature = "amd")]
    const fn rich_nx_2m_leaf(pfn_2m: u64) -> u64 {
        ((pfn_2m & 0x07FF_FFFF) << 21)
            | BIT_LARGE_PAGE
            | 0x0000_0000_0000_117F
            | 0xD000_0000_0000_0000
    }

    const fn make_va(pml4e: usize, pdpte: usize, pde: usize, pte: usize, off: usize) -> u64 {
        let low = (((pml4e & 0x1FF) as u64) << 39)
            | (((pdpte & 0x1FF) as u64) << 30)
            | (((pde & 0x1FF) as u64) << 21)
            | (((pte & 0x1FF) as u64) << 12)
            | ((off & 0xFFF) as u64);
        if (pml4e & 0x100) != 0 {
            low | 0xFFFF_0000_0000_0000
        } else {
            low
        }
    }

    const fn make_gpa(pml4e: usize, pdpte: usize, pde: usize, pte: usize, off: usize) -> PhysAddr {
        (((pml4e & 0x1FF) as u64) << 39)
            | (((pdpte & 0x1FF) as u64) << 30)
            | (((pde & 0x1FF) as u64) << 21)
            | (((pte & 0x1FF) as u64) << 12)
            | ((off & 0xFFF) as u64)
    }

    const fn make_cr3(root_frame: usize, non_pfn_bits: u64) -> Cr3 {
        Cr3((((root_frame as u64) & 0x000F_FFFF_FFFF) << 12) | (non_pfn_bits & !MASK_4K_PFN_IN_RAW))
    }

    /// Runs `f(arena_base, reserved_pages)` inside a serialized 32 MiB page-allocator arena
    /// with clean `HOOKS` entry/unwind reset and thread-local identity-map override.
    ///
    /// # Safety
    /// - **Serialized exclusive access to global `HOOKS` and allocators:** No code outside this
    ///   serialized fixture may concurrently access, lock, or mutate global `HOOKS` or the page /
    ///   slab allocators across the entire execution of `with_violation_arena` (entry check,
    ///   closure `f`, and teardown reset/deallocation). `HOOKS` must be clean and unlocked on
    ///   entry, and no `HOOKS` read/write guard may remain held when `f` exits or unwinds.
    /// - **No escape & worker quiescence before backing teardown:** Every worker thread spawned
    ///   by `f` that accesses `HOOKS`, the allocators, or `arena_base` must be joined strictly
    ///   before `f` exits or unwinds (e.g., via `std::thread::scope`), and no allocation,
    ///   `HookState`/list node, `SlabVec`, raw pointer, or reference derived from `arena_base` or
    ///   the allocators may escape `f` or be accessed after `f` returns/unwinds so
    ///   `HooksResetGuard` releases all `HOOKS` backing strictly before `with_reserved` tears
    ///   down the page/slab arena.
    /// - **Identity-map override:** Forwards `page::test_support::with_reserved` and
    ///   `test_override::with_identity_map` preconditions across normal return and panic unwind:
    ///   all dereferences through `map_phys` on this thread must stay within the live 32 MiB
    ///   `arena_base` with consistent raw provenance, and no derived pointer may escape or
    ///   outlive the backing allocation.
    unsafe fn with_violation_arena(usable_pages: usize, f: impl FnOnce(*mut u8, usize)) {
        assert!(
            (1..=HVA_HEAP_PAGE_COUNT).contains(&usable_pages),
            "usable_pages must be in 1..={HVA_HEAP_PAGE_COUNT}"
        );
        assert!(
            test_override::base().is_none(),
            "identity-map override must be clean before installing teardown guards"
        );
        let reserved = HVA_HEAP_PAGE_COUNT - usable_pages;
        let run = || {
            assert!(
                test_override::base().is_none(),
                "identity-map override must be clean on entry"
            );
            assert_eq!(page::free_count(), usable_pages);
            assert_hooks_clean();
            let _hooks_guard = HooksResetGuard;

            let probe = page::alloc(1).expect("probe allocation must succeed");
            assert_eq!(page::index_of(probe.as_ptr()), Some(reserved));
            // SAFETY: `probe` came from the contiguous 32 MiB arena at frame `reserved`.
            let arena_base = unsafe { probe.as_ptr().sub(reserved * PAGE_SIZE) };
            // SAFETY: `probe` is the exact 1-page allocation acquired above with no live aliases.
            unsafe { page::free(probe.as_ptr(), 1) };
            assert_eq!(page::free_count(), usable_pages);

            // SAFETY: `arena_base` is non-null, 4 KiB-aligned, covers 32 MiB for the closure,
            // and caller upholds no-escape, quiescence, thread-join, and mapping contracts.
            unsafe {
                test_override::with_identity_map(arena_base, || {
                    assert_eq!(pfn_for_map(arena_base), 0);
                    f(arena_base, reserved);
                });
            }
            assert!(
                test_override::base().is_none(),
                "identity-map override must be restored on exit"
            );
        };
        // SAFETY: Caller upholds the serialized no-escape, quiescence, and thread-join contract.
        unsafe { with_reserved(reserved, run) };
    }

    fn read_arena_word(frame: usize, idx: usize) -> u64 {
        assert!(frame < HVA_HEAP_PAGE_COUNT && idx < PAGING_ENTRY_COUNT);
        // SAFETY: In-bounds 8-byte-aligned entry inside the active synthetic RAM arena.
        unsafe { map_phys::<u64>(frame * PAGE_SIZE).add(idx).read_volatile() }
    }

    fn write_arena_word(frame: usize, idx: usize, val: u64) {
        assert!(frame < HVA_HEAP_PAGE_COUNT && idx < PAGING_ENTRY_COUNT);
        // SAFETY: In-bounds 8-byte-aligned entry inside the active synthetic RAM arena.
        unsafe {
            map_phys::<u64>(frame * PAGE_SIZE)
                .add(idx)
                .write_volatile(val);
        }
    }

    #[test]
    fn early_guards_reject_without_later_arch_queries_or_locks() {
        let local_hooks = RwSpinLock::new(HookState::new());
        // Hold write lock on the SAME thread: any attempt by early-rejected paths to acquire
        // `local_hooks` (read or write) would immediately deadlock.
        let _held_write = local_hooks.write();

        // 1. `caused_by_translation == false` rejects immediately even with execute access.
        for access in [
            PagePerm::NONE,
            PagePerm::READ,
            PagePerm::WRITE,
            PagePerm::EXECUTE,
            PagePerm::RWX,
        ] {
            let trace = Trace::new();
            let handled = handle_with(
                &local_hooks,
                || {
                    trace.push(Event::ReadViolation);
                    SlatViolation {
                        gpa: 0x5000,
                        access,
                        caused_by_translation: false,
                    }
                },
                || {
                    trace.push(Event::ReadActiveCr3);
                    Cr3(0x1000)
                },
                || {
                    trace.push(Event::ReadHypervCr3);
                    Cr3(0x2000)
                },
                || {
                    trace.push(Event::ReadShadowCr3);
                    Cr3(0x3000)
                },
                |page_gpa, _state| {
                    trace.push(Event::PageSplit {
                        page_gpa,
                        hooks_write_locked: true,
                    });
                },
                |cr3| {
                    trace.push(Event::SetSlatCr3 {
                        cr3_raw: cr3.raw(),
                        hooks_read_locked: false,
                        hooks_unlocked: false,
                    });
                },
                || {
                    trace.push(Event::FlushSlatCache {
                        hooks_read_locked: false,
                        hooks_unlocked: false,
                    });
                },
            );
            assert!(!handled);
            assert_eq!(trace.take(), [Event::ReadViolation]);
        }

        // 2. Missing execute bit rejects immediately even when `caused_by_translation == true`.
        for access in [
            PagePerm::NONE,
            PagePerm::READ,
            PagePerm::WRITE,
            PagePerm::RW,
            PagePerm(0xFB), // all bits set except EXECUTE (bit 2)
        ] {
            let trace = Trace::new();
            let handled = handle_with(
                &local_hooks,
                || {
                    trace.push(Event::ReadViolation);
                    SlatViolation {
                        gpa: 0x5000,
                        access,
                        caused_by_translation: true,
                    }
                },
                || {
                    trace.push(Event::ReadActiveCr3);
                    Cr3(0x1000)
                },
                || {
                    trace.push(Event::ReadHypervCr3);
                    Cr3(0x2000)
                },
                || {
                    trace.push(Event::ReadShadowCr3);
                    Cr3(0x3000)
                },
                |page_gpa, _state| {
                    trace.push(Event::PageSplit {
                        page_gpa,
                        hooks_write_locked: true,
                    });
                },
                |cr3| {
                    trace.push(Event::SetSlatCr3 {
                        cr3_raw: cr3.raw(),
                        hooks_read_locked: false,
                        hooks_unlocked: false,
                    });
                },
                || {
                    trace.push(Event::FlushSlatCache {
                        hooks_read_locked: false,
                        hooks_unlocked: false,
                    });
                },
            );
            assert!(!handled);
            assert_eq!(trace.take(), [Event::ReadViolation]);
        }

        drop(_held_write);

        // 3. Positive controls: any access mask containing bit 2 (`EXECUTE`) passes both guards.
        for access in [
            PagePerm::EXECUTE,
            PagePerm::RX,
            PagePerm::WRITE | PagePerm::EXECUTE,
            PagePerm::RWX,
            PagePerm(0xFC),
        ] {
            let trace = Trace::new();
            let handled = handle_with(
                &local_hooks,
                || {
                    trace.push(Event::ReadViolation);
                    SlatViolation {
                        gpa: 0x5000,
                        access,
                        caused_by_translation: true,
                    }
                },
                || {
                    trace.push(Event::ReadActiveCr3);
                    Cr3(0x105E)
                },
                || {
                    trace.push(Event::ReadHypervCr3);
                    Cr3(0x105E)
                },
                || {
                    trace.push(Event::ReadShadowCr3);
                    Cr3(0x205E)
                },
                |page_gpa, _state| {
                    trace.push(Event::PageSplit {
                        page_gpa,
                        hooks_write_locked: true,
                    });
                },
                |cr3| {
                    trace.push(Event::SetSlatCr3 {
                        cr3_raw: cr3.raw(),
                        hooks_read_locked: false,
                        hooks_unlocked: false,
                    });
                },
                || {
                    trace.push(Event::FlushSlatCache {
                        hooks_read_locked: false,
                        hooks_unlocked: false,
                    });
                },
            );
            assert!(!handled);
            assert_eq!(
                trace.take(),
                [
                    Event::ReadViolation,
                    Event::ReadActiveCr3,
                    Event::ReadHypervCr3
                ]
            );
        }
    }

    #[test]
    fn raw_root_flag_equality_compares_all_64_bits() {
        let local_hooks = RwSpinLock::new(HookState::new());
        let base_pfn = 0x0000_0001_2345_6000u64;

        // Same PFN [47:12], differing in low flags [11:0] or high bits [63:48] -> non-HYPERV.
        let mismatch_pairs = [
            (Cr3(base_pfn | 0x005E), Cr3(base_pfn | 0x001E)),
            (Cr3(base_pfn | 0x0001), Cr3(base_pfn)),
            (
                Cr3(base_pfn | 0x0001_0000_0000_005E),
                Cr3(base_pfn | 0x005E),
            ),
            (Cr3(0x8000_0000_0000_0000), Cr3(0)),
        ];

        for (active_cr3, hyperv_cr3) in mismatch_pairs {
            assert_eq!(
                active_cr3.address_of_page_directory(),
                hyperv_cr3.address_of_page_directory()
            );
            assert_ne!(active_cr3.raw(), hyperv_cr3.raw());

            let trace = Trace::new();
            let handled = handle_with(
                &local_hooks,
                || {
                    trace.push(Event::ReadViolation);
                    SlatViolation {
                        gpa: 0x9ABC,
                        access: PagePerm::EXECUTE,
                        caused_by_translation: true,
                    }
                },
                || {
                    trace.push(Event::ReadActiveCr3);
                    active_cr3
                },
                || {
                    trace.push(Event::ReadHypervCr3);
                    hyperv_cr3
                },
                || {
                    trace.push(Event::ReadShadowCr3);
                    Cr3(0x7000)
                },
                |page_gpa, _state| {
                    trace.push(Event::PageSplit {
                        page_gpa,
                        hooks_write_locked: is_write_locked(&local_hooks),
                    });
                },
                |cr3| {
                    trace.push(Event::SetSlatCr3 {
                        cr3_raw: cr3.raw(),
                        hooks_read_locked: is_read_locked(&local_hooks),
                        hooks_unlocked: is_unlocked(&local_hooks),
                    });
                },
                || {
                    trace.push(Event::FlushSlatCache {
                        hooks_read_locked: is_read_locked(&local_hooks),
                        hooks_unlocked: is_unlocked(&local_hooks),
                    });
                },
            );
            assert!(handled);
            assert_eq!(
                trace.take(),
                [
                    Event::ReadViolation,
                    Event::ReadActiveCr3,
                    Event::ReadHypervCr3,
                    Event::PageSplit {
                        page_gpa: 0x9000,
                        hooks_write_locked: true,
                    },
                    Event::SetSlatCr3 {
                        cr3_raw: hyperv_cr3.raw(),
                        hooks_read_locked: false,
                        hooks_unlocked: true,
                    },
                    Event::FlushSlatCache {
                        hooks_read_locked: false,
                        hooks_unlocked: true,
                    },
                ]
            );
            assert!(is_unlocked(&local_hooks));
        }

        // Exact 64-bit equality (including AMD raw-zero `Cr3(0) == Cr3(0)`) -> HYPERV branch
        // miss on empty `local_hooks`.
        for equal_cr3 in [Cr3(base_pfn | 0xA55A_0000_0000_005E), Cr3(0)] {
            let trace = Trace::new();
            let handled = handle_with(
                &local_hooks,
                || {
                    trace.push(Event::ReadViolation);
                    SlatViolation {
                        gpa: 0x9ABC,
                        access: PagePerm::EXECUTE,
                        caused_by_translation: true,
                    }
                },
                || {
                    trace.push(Event::ReadActiveCr3);
                    equal_cr3
                },
                || {
                    trace.push(Event::ReadHypervCr3);
                    equal_cr3
                },
                || {
                    trace.push(Event::ReadShadowCr3);
                    Cr3(0x7000)
                },
                |page_gpa, _state| {
                    trace.push(Event::PageSplit {
                        page_gpa,
                        hooks_write_locked: true,
                    });
                },
                |cr3| {
                    trace.push(Event::SetSlatCr3 {
                        cr3_raw: cr3.raw(),
                        hooks_read_locked: false,
                        hooks_unlocked: false,
                    });
                },
                || {
                    trace.push(Event::FlushSlatCache {
                        hooks_read_locked: false,
                        hooks_unlocked: false,
                    });
                },
            );
            assert!(!handled);
            assert_eq!(
                trace.take(),
                [
                    Event::ReadViolation,
                    Event::ReadActiveCr3,
                    Event::ReadHypervCr3,
                ]
            );
        }

        // Positive hooked match when `active == HYPERV`, explicitly including AMD valid raw-zero
        // `Cr3(0) == Cr3(0)`: must return `true` with exact SHADOW switch, flush, and held read
        // lock across both `SetSlatCr3` and `FlushSlatCache`.
        // SAFETY: Serialized single-threaded test with exclusive access to global `HOOKS` and
        // allocators; no `HOOKS` guard remains held on exit/unwind, no workers are spawned, and
        // no pointers or allocations escape before `HooksResetGuard` and backing teardown.
        unsafe {
            with_violation_arena(16, |_base, _reserved| {
                let shadow_cr3 = Cr3(0x0000_0000_0000_705E);
                {
                    let mut state = HOOKS.write();
                    assert_eq!(
                        state.list.push_front(HookInfo {
                            gpa: 0x9000 | 0x321,
                            original_hpa: 0x10_0000,
                            shadow_hpa: 0x20_0000,
                        }),
                        Ok(())
                    );
                }

                for equal_cr3 in [Cr3(base_pfn | 0xA55A_0000_0000_005E), Cr3(0)] {
                    let trace = Trace::new();
                    let handled = handle_with(
                        &HOOKS,
                        || {
                            trace.push(Event::ReadViolation);
                            SlatViolation {
                                gpa: 0x9ABC,
                                access: PagePerm::EXECUTE,
                                caused_by_translation: true,
                            }
                        },
                        || {
                            trace.push(Event::ReadActiveCr3);
                            equal_cr3
                        },
                        || {
                            trace.push(Event::ReadHypervCr3);
                            equal_cr3
                        },
                        || {
                            trace.push(Event::ReadShadowCr3);
                            shadow_cr3
                        },
                        |page_gpa, _state| {
                            trace.push(Event::PageSplit {
                                page_gpa,
                                hooks_write_locked: true,
                            });
                        },
                        |cr3| {
                            trace.push(Event::SetSlatCr3 {
                                cr3_raw: cr3.raw(),
                                hooks_read_locked: is_read_locked(&HOOKS),
                                hooks_unlocked: is_unlocked(&HOOKS),
                            });
                        },
                        || {
                            trace.push(Event::FlushSlatCache {
                                hooks_read_locked: is_read_locked(&HOOKS),
                                hooks_unlocked: is_unlocked(&HOOKS),
                            });
                        },
                    );
                    assert!(handled);
                    assert_eq!(
                        trace.take(),
                        [
                            Event::ReadViolation,
                            Event::ReadActiveCr3,
                            Event::ReadHypervCr3,
                            Event::ReadShadowCr3,
                            Event::SetSlatCr3 {
                                cr3_raw: shadow_cr3.raw(),
                                hooks_read_locked: true,
                                hooks_unlocked: false,
                            },
                            Event::FlushSlatCache {
                                hooks_read_locked: true,
                                hooks_unlocked: false,
                            },
                        ]
                    );
                    assert!(is_unlocked(&HOOKS));
                }

                // Non-empty miss control when `active == HYPERV == Cr3(0)` for an unhooked GPA.
                let trace = Trace::new();
                let handled = handle_with(
                    &HOOKS,
                    || {
                        trace.push(Event::ReadViolation);
                        SlatViolation {
                            gpa: 0xAABC,
                            access: PagePerm::EXECUTE,
                            caused_by_translation: true,
                        }
                    },
                    || {
                        trace.push(Event::ReadActiveCr3);
                        Cr3(0)
                    },
                    || {
                        trace.push(Event::ReadHypervCr3);
                        Cr3(0)
                    },
                    || {
                        trace.push(Event::ReadShadowCr3);
                        shadow_cr3
                    },
                    |page_gpa, _state| {
                        trace.push(Event::PageSplit {
                            page_gpa,
                            hooks_write_locked: true,
                        });
                    },
                    |cr3| {
                        trace.push(Event::SetSlatCr3 {
                            cr3_raw: cr3.raw(),
                            hooks_read_locked: is_read_locked(&HOOKS),
                            hooks_unlocked: is_unlocked(&HOOKS),
                        });
                    },
                    || {
                        trace.push(Event::FlushSlatCache {
                            hooks_read_locked: is_read_locked(&HOOKS),
                            hooks_unlocked: is_unlocked(&HOOKS),
                        });
                    },
                );
                assert!(!handled);
                assert_eq!(
                    trace.take(),
                    [
                        Event::ReadViolation,
                        Event::ReadActiveCr3,
                        Event::ReadHypervCr3,
                    ]
                );
                assert!(is_unlocked(&HOOKS));
            });
        }
    }

    #[test]
    fn hyperv_branch_page_mask_lookup_duplicates_unaligned_match_and_miss() {
        // SAFETY: Serialized single-threaded test with exclusive access to global `HOOKS` and
        // allocators; no `HOOKS` guard remains held on exit/unwind, no workers are spawned, and
        // no pointers or allocations escape before `HooksResetGuard` and backing teardown.
        unsafe {
            with_violation_arena(16, |_base, _reserved| {
                let hv_cr3 = Cr3(0x0000_0000_0010_005E);
                let sh_cr3 = Cr3(0x0000_0000_0020_005E);

                // Empty list -> miss.
                let trace = Trace::new();
                let handled = handle_with(
                    &HOOKS,
                    || {
                        trace.push(Event::ReadViolation);
                        SlatViolation {
                            gpa: 0x5123,
                            access: PagePerm::EXECUTE,
                            caused_by_translation: true,
                        }
                    },
                    || {
                        trace.push(Event::ReadActiveCr3);
                        hv_cr3
                    },
                    || {
                        trace.push(Event::ReadHypervCr3);
                        hv_cr3
                    },
                    || {
                        trace.push(Event::ReadShadowCr3);
                        sh_cr3
                    },
                    |page_gpa, _state| {
                        trace.push(Event::PageSplit {
                            page_gpa,
                            hooks_write_locked: true,
                        });
                    },
                    |cr3| {
                        trace.push(Event::SetSlatCr3 {
                            cr3_raw: cr3.raw(),
                            hooks_read_locked: false,
                            hooks_unlocked: false,
                        });
                    },
                    || {
                        trace.push(Event::FlushSlatCache {
                            hooks_read_locked: false,
                            hooks_unlocked: false,
                        });
                    },
                );
                assert!(!handled);
                assert_eq!(
                    trace.take(),
                    [
                        Event::ReadViolation,
                        Event::ReadActiveCr3,
                        Event::ReadHypervCr3,
                    ]
                );

                // Populate unaligned, duplicate, and page-0 hooks in `HOOKS`.
                let entries = [
                    HookInfo {
                        gpa: 0x0000 | 0x055,
                        original_hpa: 0x1000,
                        shadow_hpa: 0x2000,
                    },
                    HookInfo {
                        gpa: 0x5000 | 0x321,
                        original_hpa: 0x3000,
                        shadow_hpa: 0x4000,
                    },
                    HookInfo {
                        gpa: 0x5000 | 0xFFF,
                        original_hpa: 0x5000,
                        shadow_hpa: 0x6000,
                    },
                    HookInfo {
                        gpa: 0x8000 | 0x001,
                        original_hpa: 0x7000,
                        shadow_hpa: 0x8000,
                    },
                ];
                let expected_list = {
                    let mut state = HOOKS.write();
                    for entry in entries {
                        assert_eq!(state.list.push_front(entry), Ok(()));
                    }
                    state.list.iter().copied().collect::<Vec<_>>()
                };

                // Match unaligned violation GPAs (including page 0 and duplicated page 0x5000).
                for gpa in [0x5000 | 0xABC, 0x0000 | 0x999, 0x8000] {
                    let trace = Trace::new();
                    let handled = handle_with(
                        &HOOKS,
                        || {
                            trace.push(Event::ReadViolation);
                            SlatViolation {
                                gpa,
                                access: PagePerm::RX,
                                caused_by_translation: true,
                            }
                        },
                        || {
                            trace.push(Event::ReadActiveCr3);
                            hv_cr3
                        },
                        || {
                            trace.push(Event::ReadHypervCr3);
                            hv_cr3
                        },
                        || {
                            trace.push(Event::ReadShadowCr3);
                            sh_cr3
                        },
                        |page_gpa, _state| {
                            trace.push(Event::PageSplit {
                                page_gpa,
                                hooks_write_locked: true,
                            });
                        },
                        |cr3| {
                            // `HOOKS.read()` must be held across both `SetSlatCr3` and
                            // `FlushSlatCache` (another reader succeeds, writer fails).
                            trace.push(Event::SetSlatCr3 {
                                cr3_raw: cr3.raw(),
                                hooks_read_locked: is_read_locked(&HOOKS),
                                hooks_unlocked: is_unlocked(&HOOKS),
                            });
                        },
                        || {
                            trace.push(Event::FlushSlatCache {
                                hooks_read_locked: is_read_locked(&HOOKS),
                                hooks_unlocked: is_unlocked(&HOOKS),
                            });
                        },
                    );
                    assert!(handled);
                    assert_eq!(
                        trace.take(),
                        [
                            Event::ReadViolation,
                            Event::ReadActiveCr3,
                            Event::ReadHypervCr3,
                            Event::ReadShadowCr3,
                            Event::SetSlatCr3 {
                                cr3_raw: sh_cr3.raw(),
                                hooks_read_locked: true,
                                hooks_unlocked: false,
                            },
                            Event::FlushSlatCache {
                                hooks_read_locked: true,
                                hooks_unlocked: false,
                            },
                        ]
                    );
                    assert!(is_unlocked(&HOOKS));
                }

                // Adjacent non-hooked page misses cleanly without reading shadow or flushing.
                let trace = Trace::new();
                let handled = handle_with(
                    &HOOKS,
                    || {
                        trace.push(Event::ReadViolation);
                        SlatViolation {
                            gpa: 0x6000 | 0x321,
                            access: PagePerm::EXECUTE,
                            caused_by_translation: true,
                        }
                    },
                    || {
                        trace.push(Event::ReadActiveCr3);
                        hv_cr3
                    },
                    || {
                        trace.push(Event::ReadHypervCr3);
                        hv_cr3
                    },
                    || {
                        trace.push(Event::ReadShadowCr3);
                        sh_cr3
                    },
                    |page_gpa, _state| {
                        trace.push(Event::PageSplit {
                            page_gpa,
                            hooks_write_locked: true,
                        });
                    },
                    |cr3| {
                        trace.push(Event::SetSlatCr3 {
                            cr3_raw: cr3.raw(),
                            hooks_read_locked: false,
                            hooks_unlocked: false,
                        });
                    },
                    || {
                        trace.push(Event::FlushSlatCache {
                            hooks_read_locked: false,
                            hooks_unlocked: false,
                        });
                    },
                );
                assert!(!handled);
                assert_eq!(
                    trace.take(),
                    [
                        Event::ReadViolation,
                        Event::ReadActiveCr3,
                        Event::ReadHypervCr3,
                    ]
                );

                // Verify hook list (including duplicates) was never modified.
                let after_list = HOOKS.read().list.iter().copied().collect::<Vec<_>>();
                assert_eq!(after_list, expected_list);
            });
        }
    }

    #[test]
    fn non_hyperv_branch_order_helper_then_set_hyperv_then_flush_including_noop_and_split_oom() {
        // SAFETY: Serialized single-threaded test with exclusive access to global `HOOKS` and
        // allocators; no `HOOKS` guard remains held on exit/unwind, no workers are spawned, and
        // no pointers or allocations escape before `HooksResetGuard` and backing teardown.
        unsafe {
            with_violation_arena(16, |_base, _reserved| {
                // Build a real synthetic shadow SLAT + non-identity guest page tables in reserved
                // frames 1..32.
                let hv_cr3 = make_cr3(1, 0x005E);
                let shadow_pml4 = 2usize;
                let shadow_pdpt = 3usize;
                let shadow_pd = 4usize;
                let shadow_guest_pt_slat = 5usize;
                let guest_pml4_frame = 6usize;
                let guest_pdpt_frame = 7usize;
                let guest_pd_frame = 8usize;
                let guest_pt_frame = 9usize;

                let shadow_cr3 = make_cr3(shadow_pml4, 0x005E);
                let guest_pml4_gpa = make_gpa(0, 0, 1, 0, 0);
                let guest_pdpt_gpa = make_gpa(0, 0, 1, 1, 0);
                let guest_pd_gpa = make_gpa(0, 0, 1, 2, 0);
                let guest_pt_gpa = make_gpa(0, 0, 1, 3, 0);
                let guest_cr3 = Cr3(guest_pml4_gpa);

                // Wire shadow SLAT non-leaf chain for pml4=0, pdpt=0.
                write_arena_word(
                    shadow_pml4,
                    0,
                    expected_table_slat_entry(shadow_pdpt as u64),
                );
                write_arena_word(shadow_pdpt, 0, expected_table_slat_entry(shadow_pd as u64));
                // Map guest page tables at pd=1, pt=0..3 through shadow SLAT.
                write_arena_word(
                    shadow_pd,
                    1,
                    expected_table_slat_entry(shadow_guest_pt_slat as u64),
                );
                write_arena_word(
                    shadow_guest_pt_slat,
                    0,
                    expected_table_slat_entry(guest_pml4_frame as u64),
                );
                write_arena_word(
                    shadow_guest_pt_slat,
                    1,
                    expected_table_slat_entry(guest_pdpt_frame as u64),
                );
                write_arena_word(
                    shadow_guest_pt_slat,
                    2,
                    expected_table_slat_entry(guest_pd_frame as u64),
                );
                write_arena_word(
                    shadow_guest_pt_slat,
                    3,
                    expected_table_slat_entry(guest_pt_frame as u64),
                );

                // Wire guest VA `rip_page_va` -> `hooked_gpa`.
                let rip_page_va = make_va(0, 0, 0, 4, 0);
                let hooked_gpa = make_gpa(0, 0, 2, 0, 0);
                write_arena_word(guest_pml4_frame, 0, guest_pdpt_gpa | 0x3);
                write_arena_word(guest_pdpt_frame, 0, guest_pd_gpa | 0x3);
                write_arena_word(guest_pd_frame, 0, guest_pt_gpa | 0x3);
                write_arena_word(guest_pt_frame, 4, hooked_gpa | 0x3);

                // Map two 2 MiB NX leaves in `shadow_pd` at indices 3 and 4.
                let target_split_gpa = make_gpa(0, 0, 3, 15, 0);
                let large_2m_split = rich_nx_2m_leaf(0x0000_0123);
                write_arena_word(shadow_pd, 3, large_2m_split);

                let target_oom_gpa = make_gpa(0, 0, 4, 27, 0);
                let large_2m_oom = rich_nx_2m_leaf(0x0000_0456);
                write_arena_word(shadow_pd, 4, large_2m_oom);

                {
                    let mut state = HOOKS.write();
                    assert_eq!(
                        state.list.push_front(HookInfo {
                            gpa: hooked_gpa,
                            original_hpa: 0x10_0000,
                            shadow_hpa: 0x20_0000,
                        }),
                        Ok(())
                    );
                }
                let free_after_hook = page::free_count();
                assert_eq!(free_after_hook, 15);

                // Case A: Split-instruction match -> real `handle_page_split_with_shadow` splits
                // 2 MiB leaf and grants execute on page 15 -> switches to HYPERV -> flushes -> true.
                let trace = Trace::new();
                let handled = handle_with(
                    &HOOKS,
                    || {
                        trace.push(Event::ReadViolation);
                        SlatViolation {
                            gpa: target_split_gpa | 0x789,
                            access: PagePerm::EXECUTE,
                            caused_by_translation: true,
                        }
                    },
                    || {
                        trace.push(Event::ReadActiveCr3);
                        shadow_cr3
                    },
                    || {
                        trace.push(Event::ReadHypervCr3);
                        hv_cr3
                    },
                    || {
                        trace.push(Event::ReadShadowCr3);
                        shadow_cr3
                    },
                    |page_gpa, state| {
                        trace.push(Event::PageSplit {
                            page_gpa,
                            hooks_write_locked: is_write_locked(&HOOKS),
                        });
                        // SAFETY: Valid synthetic tables under active `with_identity_map`.
                        page_split::handle_page_split_with_shadow(
                            shadow_cr3,
                            page_gpa,
                            state,
                            || rip_page_va | 0xFF1,
                            || guest_cr3,
                        );
                    },
                    |cr3| {
                        trace.push(Event::SetSlatCr3 {
                            cr3_raw: cr3.raw(),
                            hooks_read_locked: is_read_locked(&HOOKS),
                            hooks_unlocked: is_unlocked(&HOOKS),
                        });
                    },
                    || {
                        trace.push(Event::FlushSlatCache {
                            hooks_read_locked: is_read_locked(&HOOKS),
                            hooks_unlocked: is_unlocked(&HOOKS),
                        });
                    },
                );
                assert!(handled);
                assert_eq!(
                    trace.take(),
                    [
                        Event::ReadViolation,
                        Event::ReadActiveCr3,
                        Event::ReadHypervCr3,
                        Event::PageSplit {
                            page_gpa: target_split_gpa,
                            hooks_write_locked: true,
                        },
                        Event::SetSlatCr3 {
                            cr3_raw: hv_cr3.raw(),
                            hooks_read_locked: false,
                            hooks_unlocked: true,
                        },
                        Event::FlushSlatCache {
                            hooks_read_locked: false,
                            hooks_unlocked: true,
                        },
                    ]
                );
                assert_eq!(page::free_count(), free_after_hook - 1);
                let split_pde = read_arena_word(shadow_pd, 3);
                let split_pt_frame = ((split_pde & MASK_4K_PFN_IN_RAW) >> PAGE_SHIFT) as usize;
                assert_eq!(split_pde, expected_table_slat_entry(split_pt_frame as u64));
                assert_eq!(
                    read_arena_word(split_pt_frame, 15),
                    expected_grant_exec(expected_split_pte(large_2m_split, 15))
                );
                assert_eq!(
                    read_arena_word(split_pt_frame, 14),
                    expected_split_pte(large_2m_split, 14)
                );

                // Case B: Helper is a no-op (`rip` offset 4080 < 4081) -> STILL sets HYPERV,
                // flushes local SLAT cache, and returns `true`, without allocating or splitting.
                let free_before_noop = page::free_count();
                let trace = Trace::new();
                let handled = handle_with(
                    &HOOKS,
                    || {
                        trace.push(Event::ReadViolation);
                        SlatViolation {
                            gpa: target_oom_gpa | 0x333,
                            access: PagePerm::EXECUTE,
                            caused_by_translation: true,
                        }
                    },
                    || {
                        trace.push(Event::ReadActiveCr3);
                        shadow_cr3
                    },
                    || {
                        trace.push(Event::ReadHypervCr3);
                        hv_cr3
                    },
                    || {
                        trace.push(Event::ReadShadowCr3);
                        shadow_cr3
                    },
                    |page_gpa, state| {
                        trace.push(Event::PageSplit {
                            page_gpa,
                            hooks_write_locked: is_write_locked(&HOOKS),
                        });
                        // SAFETY: Valid synthetic tables under active `with_identity_map`.
                        page_split::handle_page_split_with_shadow(
                            shadow_cr3,
                            page_gpa,
                            state,
                            || rip_page_va | 0xFF0,
                            || guest_cr3,
                        );
                    },
                    |cr3| {
                        trace.push(Event::SetSlatCr3 {
                            cr3_raw: cr3.raw(),
                            hooks_read_locked: is_read_locked(&HOOKS),
                            hooks_unlocked: is_unlocked(&HOOKS),
                        });
                    },
                    || {
                        trace.push(Event::FlushSlatCache {
                            hooks_read_locked: is_read_locked(&HOOKS),
                            hooks_unlocked: is_unlocked(&HOOKS),
                        });
                    },
                );
                assert!(handled);
                assert_eq!(page::free_count(), free_before_noop);
                assert_eq!(read_arena_word(shadow_pd, 4), large_2m_oom);
                assert_eq!(
                    trace.take(),
                    [
                        Event::ReadViolation,
                        Event::ReadActiveCr3,
                        Event::ReadHypervCr3,
                        Event::PageSplit {
                            page_gpa: target_oom_gpa,
                            hooks_write_locked: true,
                        },
                        Event::SetSlatCr3 {
                            cr3_raw: hv_cr3.raw(),
                            hooks_read_locked: false,
                            hooks_unlocked: true,
                        },
                        Event::FlushSlatCache {
                            hooks_read_locked: false,
                            hooks_unlocked: true,
                        },
                    ]
                );

                // Case C: Helper hits real split OOM (0 free pages) -> 2 MiB PDE stays untouched,
                // yet `handle_with` STILL sets HYPERV, flushes local SLAT cache, and returns `true`.
                let _drain = TempRunGuard::alloc(page::free_count());
                assert_eq!(page::free_count(), 0);
                let trace = Trace::new();
                let handled = handle_with(
                    &HOOKS,
                    || {
                        trace.push(Event::ReadViolation);
                        SlatViolation {
                            gpa: target_oom_gpa | 0xFFF,
                            access: PagePerm::EXECUTE,
                            caused_by_translation: true,
                        }
                    },
                    || {
                        trace.push(Event::ReadActiveCr3);
                        shadow_cr3
                    },
                    || {
                        trace.push(Event::ReadHypervCr3);
                        hv_cr3
                    },
                    || {
                        trace.push(Event::ReadShadowCr3);
                        shadow_cr3
                    },
                    |page_gpa, state| {
                        trace.push(Event::PageSplit {
                            page_gpa,
                            hooks_write_locked: is_write_locked(&HOOKS),
                        });
                        // SAFETY: Valid synthetic tables; allocator cleanly returns None on OOM.
                        page_split::handle_page_split_with_shadow(
                            shadow_cr3,
                            page_gpa,
                            state,
                            || rip_page_va | 0xFFF,
                            || guest_cr3,
                        );
                    },
                    |cr3| {
                        trace.push(Event::SetSlatCr3 {
                            cr3_raw: cr3.raw(),
                            hooks_read_locked: is_read_locked(&HOOKS),
                            hooks_unlocked: is_unlocked(&HOOKS),
                        });
                    },
                    || {
                        trace.push(Event::FlushSlatCache {
                            hooks_read_locked: is_read_locked(&HOOKS),
                            hooks_unlocked: is_unlocked(&HOOKS),
                        });
                    },
                );
                assert!(handled);
                assert_eq!(read_arena_word(shadow_pd, 4), large_2m_oom);
                assert_eq!(
                    trace.take(),
                    [
                        Event::ReadViolation,
                        Event::ReadActiveCr3,
                        Event::ReadHypervCr3,
                        Event::PageSplit {
                            page_gpa: target_oom_gpa,
                            hooks_write_locked: true,
                        },
                        Event::SetSlatCr3 {
                            cr3_raw: hv_cr3.raw(),
                            hooks_read_locked: false,
                            hooks_unlocked: true,
                        },
                        Event::FlushSlatCache {
                            hooks_read_locked: false,
                            hooks_unlocked: true,
                        },
                    ]
                );
            });
        }
    }

    #[test]
    fn concurrent_hooks_readers_writers_and_violation_handlers_never_race_or_deadlock() {
        const ITERS: usize = 24;
        const READER_COUNT: usize = 2;
        const WORKER_COUNT: usize = READER_COUNT + 2;

        let hv_cr3 = Cr3(0x0000_0000_0010_005E);
        let sh_cr3 = Cr3(0x0000_0000_0020_005E);
        let hooked_gpa = make_gpa(0, 0, 2, 0, 0);
        let unhooked_gpa = make_gpa(0, 0, 2, 1, 0);
        let post_start_hook_gpa = make_gpa(0, 0, 2, 2, 0);
        let target_gpa = make_gpa(0, 0, 3, 5, 0);
        let post_start_target_gpa = make_gpa(0, 0, 3, 6, 0);

        // SAFETY: Serialized test with exclusive access to global `HOOKS` and allocators;
        // `std::thread::scope` joins every worker thread (even on unwind) strictly before
        // `HooksResetGuard` resets `HOOKS` and before `with_violation_arena` tears down the
        // backing page/slab arena, no `HOOKS` guard remains held on exit/unwind, and no
        // allocations or pointers escape.
        unsafe {
            with_violation_arena(32, |_base, _reserved| {
                // Keep `HOOKS` empty before spawning so thread creation publishes no hook payload.
                assert_hooks_clean();

                let aborted = AtomicBool::new(false);
                let start_arrived = AtomicUsize::new(0);
                let writer_holding_phase1 = AtomicBool::new(false);
                let workers_saw_phase1_write_contention = AtomicUsize::new(0);
                let phase1_validated = AtomicUsize::new(0);
                let readers_holding_phase2 = AtomicUsize::new(0);
                let writer_saw_read_contention = AtomicBool::new(false);
                let post_start_reader_validated = AtomicUsize::new(0);
                let post_start_non_hv_validated = AtomicUsize::new(0);
                let post_start_non_hv_polls = AtomicUsize::new(0);
                let worker_observed_write_lock = AtomicUsize::new(0);
                let phase3_start = AtomicBool::new(false);
                let writer_finished = AtomicBool::new(false);

                let reader_matches = AtomicUsize::new(0);
                let reader_misses = AtomicUsize::new(0);
                let non_hv_runs = AtomicUsize::new(0);
                let non_hv_grants = AtomicUsize::new(0);

                let aborted_ref = &aborted;
                let start_arrived_ref = &start_arrived;
                let writer_holding_phase1_ref = &writer_holding_phase1;
                let workers_saw_phase1_write_contention_ref = &workers_saw_phase1_write_contention;
                let phase1_validated_ref = &phase1_validated;
                let readers_holding_phase2_ref = &readers_holding_phase2;
                let writer_saw_read_contention_ref = &writer_saw_read_contention;
                let post_start_reader_validated_ref = &post_start_reader_validated;
                let post_start_non_hv_validated_ref = &post_start_non_hv_validated;
                let post_start_non_hv_polls_ref = &post_start_non_hv_polls;
                let worker_observed_write_lock_ref = &worker_observed_write_lock;
                let phase3_start_ref = &phase3_start;
                let writer_finished_ref = &writer_finished;
                let reader_matches_ref = &reader_matches;
                let reader_misses_ref = &reader_misses;
                let non_hv_runs_ref = &non_hv_runs;
                let non_hv_grants_ref = &non_hv_grants;

                std::thread::scope(|scope| {
                    // Keep `writer_abort` armed through thread spawns, all producer writes and
                    // assertions, and every worker join so any unwind immediately releases peers.
                    let mut writer_abort = AbortFlagOnDrop::new(aborted_ref);
                    let mut reader_handles = Vec::with_capacity(READER_COUNT);

                    // Workers 1 & 2: Concurrent HYPERV-branch violation readers (`HOOKS.read()`).
                    for _ in 0..READER_COUNT {
                        reader_handles.push(scope.spawn(move || {
                            let mut reader_abort = AbortFlagOnDrop::new(aborted_ref);

                            start_arrived_ref.fetch_add(1, Ordering::Relaxed);
                            wait_until_bounded(
                                aborted_ref,
                                || start_arrived_ref.load(Ordering::Relaxed) >= WORKER_COUNT,
                                "all participants to reach start",
                            );

                            // Phase 1: Observe explicit `HOOKS` write contention while mutator
                            // holds `HOOKS.write()`, then poll `handle_with` directly with `HOOKS`
                            // as the sole payload-publication edge for baseline `hooked_gpa`.
                            wait_until_bounded(
                                aborted_ref,
                                || writer_holding_phase1_ref.load(Ordering::Relaxed),
                                "writer to hold HOOKS.write() for Phase 1 baseline",
                            );
                            assert!(
                                HOOKS.try_read().is_none(),
                                "try_read must fail while writer holds HOOKS.write()"
                            );
                            assert!(
                                HOOKS.try_write().is_none(),
                                "try_write must fail while writer holds HOOKS.write()"
                            );
                            workers_saw_phase1_write_contention_ref.fetch_add(1, Ordering::Relaxed);

                            let mut saw_baseline = false;
                            let mut wait_yields = 0usize;
                            let mut post_finish_yields = 0usize;
                            while !saw_baseline {
                                assert!(
                                    !aborted_ref.load(Ordering::Relaxed),
                                    "peer aborted while waiting for Phase 1 baseline hook"
                                );
                                let mut switched_to: Option<u64> = None;
                                let mut flushed = false;
                                let hit = handle_with(
                                    &HOOKS,
                                    || SlatViolation {
                                        gpa: hooked_gpa | 0x456,
                                        access: PagePerm::EXECUTE,
                                        caused_by_translation: true,
                                    },
                                    || hv_cr3,
                                    || hv_cr3,
                                    || sh_cr3,
                                    |_, _| panic!("HYPERV branch must not call page_split"),
                                    |c| {
                                        assert!(is_read_locked(&HOOKS));
                                        switched_to = Some(c.raw());
                                    },
                                    || {
                                        assert!(is_read_locked(&HOOKS));
                                        flushed = true;
                                    },
                                );
                                assert!(
                                    !aborted_ref.load(Ordering::Relaxed),
                                    "peer aborted during Phase 1 baseline read"
                                );
                                if hit {
                                    assert_eq!(switched_to, Some(sh_cr3.raw()));
                                    assert!(flushed);
                                    assert!(
                                        !writer_finished_ref.load(Ordering::Relaxed),
                                        "reader must observe baseline hook while writer is active"
                                    );
                                    saw_baseline = true;
                                } else {
                                    assert_eq!(switched_to, None);
                                    assert!(!flushed);
                                    if writer_finished_ref.load(Ordering::Relaxed) {
                                        post_finish_yields += 1;
                                        assert!(
                                            post_finish_yields < POST_FINISH_GRACE_YIELDS,
                                            "writer finished without publishing Phase 1 baseline hook"
                                        );
                                    }
                                    wait_yields += 1;
                                    assert!(
                                        wait_yields < MAX_WAIT_YIELDS,
                                        "timed out waiting for Phase 1 baseline hook"
                                    );
                                    std::thread::yield_now();
                                }
                            }
                            reader_matches_ref.fetch_add(1, Ordering::Relaxed);

                            // Negative baseline controls: both `unhooked_gpa` and the distinct
                            // future `post_start_hook_gpa` must miss cleanly while only baseline
                            // is installed.
                            for absent_gpa in [unhooked_gpa | 0x456, post_start_hook_gpa | 0x456] {
                                let miss = handle_with(
                                    &HOOKS,
                                    || SlatViolation {
                                        gpa: absent_gpa,
                                        access: PagePerm::EXECUTE,
                                        caused_by_translation: true,
                                    },
                                    || hv_cr3,
                                    || hv_cr3,
                                    || sh_cr3,
                                    |_, _| panic!("HYPERV branch must not call page_split"),
                                    |_| panic!("miss must not switch SLAT CR3"),
                                    || panic!("miss must not flush SLAT cache"),
                                );
                                assert!(!miss);
                            }
                            reader_misses_ref.fetch_add(1, Ordering::Relaxed);
                            phase1_validated_ref.fetch_add(1, Ordering::Relaxed);

                            // Phase 2a: Wait until all workers finish Phase 1 (so the non-HYPERV
                            // writer is not blocked), then hold `HOOKS.read()` simultaneously
                            // inside `handle_with` so the mutator observes explicit read->write
                            // contention.
                            wait_until_bounded(
                                aborted_ref,
                                || phase1_validated_ref.load(Ordering::Relaxed) == READER_COUNT + 1,
                                "all workers to complete Phase 1 baseline validation",
                            );
                            {
                                let mut switched_to: Option<u64> = None;
                                let mut flushed = false;
                                let hit = handle_with(
                                    &HOOKS,
                                    || SlatViolation {
                                        gpa: hooked_gpa | 0x456,
                                        access: PagePerm::EXECUTE,
                                        caused_by_translation: true,
                                    },
                                    || hv_cr3,
                                    || hv_cr3,
                                    || sh_cr3,
                                    |_, _| panic!("HYPERV branch must not call page_split"),
                                    |c| {
                                        assert!(is_read_locked(&HOOKS));
                                        switched_to = Some(c.raw());
                                        readers_holding_phase2_ref.fetch_add(1, Ordering::Relaxed);
                                        wait_until_bounded(
                                            aborted_ref,
                                            || writer_saw_read_contention_ref.load(Ordering::Relaxed),
                                            "writer to observe reader contention inside handle_with",
                                        );
                                        assert!(is_read_locked(&HOOKS));
                                    },
                                    || {
                                        assert!(is_read_locked(&HOOKS));
                                        flushed = true;
                                    },
                                );
                                assert!(hit);
                                assert_eq!(switched_to, Some(sh_cr3.raw()));
                                assert!(flushed);
                            }

                            // Phase 2b: Poll `handle_with` directly with NO post-publication
                            // atomic flag; `HOOKS` WriteGuard Release -> ReadGuard Acquire is the
                            // sole edge publishing the distinct `post_start_hook_gpa`. Validate
                            // the new hook before join while the writer remains active.
                            let mut saw_post_start = false;
                            let mut wait_yields = 0usize;
                            let mut post_finish_yields = 0usize;
                            while !saw_post_start {
                                assert!(
                                    !aborted_ref.load(Ordering::Relaxed),
                                    "peer aborted while waiting for post-start hook publication"
                                );
                                let mut switched_to: Option<u64> = None;
                                let mut flushed = false;
                                let hit = handle_with(
                                    &HOOKS,
                                    || SlatViolation {
                                        gpa: post_start_hook_gpa | 0x89A,
                                        access: PagePerm::EXECUTE,
                                        caused_by_translation: true,
                                    },
                                    || hv_cr3,
                                    || hv_cr3,
                                    || sh_cr3,
                                    |_, _| panic!("HYPERV branch must not call page_split"),
                                    |c| {
                                        assert!(is_read_locked(&HOOKS));
                                        switched_to = Some(c.raw());
                                    },
                                    || {
                                        assert!(is_read_locked(&HOOKS));
                                        flushed = true;
                                    },
                                );
                                assert!(
                                    !aborted_ref.load(Ordering::Relaxed),
                                    "peer aborted during post-start hook read"
                                );
                                if hit {
                                    assert_eq!(switched_to, Some(sh_cr3.raw()));
                                    assert!(flushed);
                                    assert!(
                                        !writer_finished_ref.load(Ordering::Relaxed),
                                        "reader must validate post-start hook while writer is active"
                                    );
                                    saw_post_start = true;
                                } else {
                                    assert_eq!(switched_to, None);
                                    assert!(!flushed);
                                    if writer_finished_ref.load(Ordering::Relaxed) {
                                        post_finish_yields += 1;
                                        assert!(
                                            post_finish_yields < POST_FINISH_GRACE_YIELDS,
                                            "writer finished without publishing post-start hook"
                                        );
                                    }
                                    wait_yields += 1;
                                    assert!(
                                        wait_yields < MAX_WAIT_YIELDS,
                                        "timed out waiting for post-start hook publication"
                                    );
                                    std::thread::yield_now();
                                }
                            }
                            let miss = handle_with(
                                &HOOKS,
                                || SlatViolation {
                                    gpa: unhooked_gpa | 0x89A,
                                    access: PagePerm::EXECUTE,
                                    caused_by_translation: true,
                                },
                                || hv_cr3,
                                || hv_cr3,
                                || sh_cr3,
                                |_, _| panic!("HYPERV branch must not call page_split"),
                                |_| panic!("miss must not switch SLAT CR3"),
                                || panic!("miss must not flush SLAT cache"),
                            );
                            assert!(!miss);
                            post_start_reader_validated_ref.fetch_add(1, Ordering::Relaxed);

                            // Phase 3: Concurrent stress loop while mutator removes/re-adds
                            // baseline `hooked_gpa`.
                            wait_until_bounded(
                                aborted_ref,
                                || phase3_start_ref.load(Ordering::Relaxed),
                                "writer to start Phase 3 concurrent stress",
                            );
                            for iter in 0..(ITERS * 2) {
                                assert!(
                                    !aborted_ref.load(Ordering::Relaxed),
                                    "peer aborted during Phase 3 reader stress"
                                );
                                let query_gpa = if iter % 2 == 0 {
                                    hooked_gpa | 0x777
                                } else {
                                    unhooked_gpa | 0x777
                                };
                                let mut set_raw = None;
                                let mut did_flush = false;
                                let handled = handle_with(
                                    &HOOKS,
                                    || SlatViolation {
                                        gpa: query_gpa,
                                        access: PagePerm::EXECUTE,
                                        caused_by_translation: true,
                                    },
                                    || hv_cr3,
                                    || hv_cr3,
                                    || sh_cr3,
                                    |_, _| panic!("HYPERV branch must not call page_split"),
                                    |c| {
                                        assert!(is_read_locked(&HOOKS));
                                        set_raw = Some(c.raw());
                                    },
                                    || {
                                        assert!(is_read_locked(&HOOKS));
                                        did_flush = true;
                                    },
                                );
                                if iter % 2 == 1 {
                                    assert!(!handled);
                                    assert_eq!(set_raw, None);
                                    assert!(!did_flush);
                                    reader_misses_ref.fetch_add(1, Ordering::Relaxed);
                                } else if handled {
                                    assert_eq!(set_raw, Some(sh_cr3.raw()));
                                    assert!(did_flush);
                                    reader_matches_ref.fetch_add(1, Ordering::Relaxed);
                                } else {
                                    assert_eq!(set_raw, None);
                                    assert!(!did_flush);
                                    reader_misses_ref.fetch_add(1, Ordering::Relaxed);
                                }
                                std::thread::yield_now();
                            }

                            reader_abort.disarm();
                        }));
                    }

                    // Worker 3: Non-HYPERV violation writer (`HOOKS.write()`) exercising real
                    // `page_split::handle_page_split_with_shadow` over a private quiescent 4 KiB
                    // shadow/guest RAM fixture (zero `page::alloc` calls).
                    let non_hv_handle = scope.spawn(move || {
                        let mut worker_abort = AbortFlagOnDrop::new(aborted_ref);

                        assert!(test_override::base().is_none());
                        let ram = AlignedRam::new(16);
                        let worker_shadow_pml4 = 1usize;
                        let worker_shadow_pdpt = 2usize;
                        let worker_shadow_pd = 3usize;
                        let worker_guest_slat_pt = 4usize;
                        let worker_target_pt = 5usize;
                        let worker_guest_pml4 = 6usize;
                        let worker_guest_pdpt = 7usize;
                        let worker_guest_pd = 8usize;
                        let worker_guest_pt = 9usize;

                        let worker_shadow_cr3 = make_cr3(worker_shadow_pml4, 0x005E);
                        let guest_pml4_gpa = make_gpa(0, 0, 1, 0, 0);
                        let guest_pdpt_gpa = make_gpa(0, 0, 1, 1, 0);
                        let guest_pd_gpa = make_gpa(0, 0, 1, 2, 0);
                        let guest_pt_gpa = make_gpa(0, 0, 1, 3, 0);
                        let guest_cr3 = Cr3(guest_pml4_gpa);
                        let rip_va = make_va(0, 0, 0, 2, 0xFF1);
                        let post_start_rip_va = make_va(0, 0, 0, 6, 0xFF1);
                        let nx_leaf = rich_nx_4k_leaf(0x0001_2345);
                        let post_start_nx_leaf = rich_nx_4k_leaf(0x0006_789A);
                        assert_ne!(nx_leaf, expected_grant_exec(nx_leaf));
                        assert_ne!(post_start_nx_leaf, expected_grant_exec(post_start_nx_leaf));

                        ram.write_word(
                            worker_shadow_pml4,
                            0,
                            expected_table_slat_entry(worker_shadow_pdpt as u64),
                        );
                        ram.write_word(
                            worker_shadow_pdpt,
                            0,
                            expected_table_slat_entry(worker_shadow_pd as u64),
                        );
                        ram.write_word(
                            worker_shadow_pd,
                            1,
                            expected_table_slat_entry(worker_guest_slat_pt as u64),
                        );
                        ram.write_word(
                            worker_shadow_pd,
                            3,
                            expected_table_slat_entry(worker_target_pt as u64),
                        );
                        ram.write_word(
                            worker_guest_slat_pt,
                            0,
                            expected_table_slat_entry(worker_guest_pml4 as u64),
                        );
                        ram.write_word(
                            worker_guest_slat_pt,
                            1,
                            expected_table_slat_entry(worker_guest_pdpt as u64),
                        );
                        ram.write_word(
                            worker_guest_slat_pt,
                            2,
                            expected_table_slat_entry(worker_guest_pd as u64),
                        );
                        ram.write_word(
                            worker_guest_slat_pt,
                            3,
                            expected_table_slat_entry(worker_guest_pt as u64),
                        );
                        ram.write_word(worker_guest_pml4, 0, guest_pdpt_gpa | 0x3);
                        ram.write_word(worker_guest_pdpt, 0, guest_pd_gpa | 0x3);
                        ram.write_word(worker_guest_pd, 0, guest_pt_gpa | 0x3);
                        ram.write_word(worker_guest_pt, 2, hooked_gpa | 0x3);
                        ram.write_word(worker_guest_pt, 6, post_start_hook_gpa | 0x3);
                        ram.write_word(worker_target_pt, 5, nx_leaf);
                        ram.write_word(worker_target_pt, 6, post_start_nx_leaf);

                        // SAFETY: `ram` is a private 4 KiB-aligned allocation live for the full
                        // closure on this worker thread only; no derived pointers escape.
                        {
                            test_override::with_identity_map(ram.base(), || {
                                start_arrived_ref.fetch_add(1, Ordering::Relaxed);
                                wait_until_bounded(
                                    aborted_ref,
                                    || start_arrived_ref.load(Ordering::Relaxed) >= WORKER_COUNT,
                                    "all participants to reach start",
                                );

                                // Phase 1: Observe explicit `HOOKS` write contention while mutator
                                // holds `HOOKS.write()`, then validate baseline grant via real
                                // `handle_page_split_with_shadow` with `HOOKS` as the sole edge.
                                wait_until_bounded(
                                    aborted_ref,
                                    || writer_holding_phase1_ref.load(Ordering::Relaxed),
                                    "writer to hold HOOKS.write() for Phase 1 baseline",
                                );
                                assert!(
                                    HOOKS.try_read().is_none(),
                                    "try_read must fail while writer holds HOOKS.write()"
                                );
                                assert!(
                                    HOOKS.try_write().is_none(),
                                    "try_write must fail while writer holds HOOKS.write()"
                                );
                                workers_saw_phase1_write_contention_ref
                                    .fetch_add(1, Ordering::Relaxed);

                                {
                                    let mut saw_baseline_grant = false;
                                    let mut wait_yields = 0usize;
                                    let mut post_finish_yields = 0usize;
                                    while !saw_baseline_grant {
                                        assert!(
                                            !aborted_ref.load(Ordering::Relaxed),
                                            "peer aborted while waiting for Phase 1 baseline grant"
                                        );
                                        let mut restored = None;
                                        let mut flushed = false;
                                        let handled = handle_with(
                                            &HOOKS,
                                            || SlatViolation {
                                                gpa: target_gpa | 0x555,
                                                access: PagePerm::EXECUTE,
                                                caused_by_translation: true,
                                            },
                                            || worker_shadow_cr3,
                                            || hv_cr3,
                                            || worker_shadow_cr3,
                                            |page_gpa, state| {
                                                assert!(is_write_locked(&HOOKS));
                                                worker_observed_write_lock_ref
                                                    .fetch_add(1, Ordering::Relaxed);
                                                // SAFETY: Private quiescent 4 KiB tables inside `ram`.
                                                page_split::handle_page_split_with_shadow(
                                                    worker_shadow_cr3,
                                                    page_gpa,
                                                    state,
                                                    || rip_va,
                                                    || guest_cr3,
                                                );
                                            },
                                            |c| restored = Some(c.raw()),
                                            || flushed = true,
                                        );
                                        assert!(
                                            !aborted_ref.load(Ordering::Relaxed),
                                            "peer aborted during Phase 1 baseline page_split"
                                        );
                                        assert!(handled);
                                        assert_eq!(restored, Some(hv_cr3.raw()));
                                        assert!(flushed);
                                        let after = ram.read_word(worker_target_pt, 5);
                                        assert!(
                                            after == nx_leaf
                                                || after == expected_grant_exec(nx_leaf),
                                            "baseline PTE must be unchanged NX or exact granted-exec word"
                                        );
                                        if after == expected_grant_exec(nx_leaf) {
                                            assert!(
                                                !writer_finished_ref.load(Ordering::Relaxed),
                                                "non-HYPERV worker must validate baseline grant while writer is active"
                                            );
                                            saw_baseline_grant = true;
                                        } else {
                                            if writer_finished_ref.load(Ordering::Relaxed) {
                                                post_finish_yields += 1;
                                                assert!(
                                                    post_finish_yields < POST_FINISH_GRACE_YIELDS,
                                                    "writer finished without publishing Phase 1 baseline hook"
                                                );
                                            }
                                            wait_yields += 1;
                                            assert!(
                                                wait_yields < MAX_WAIT_YIELDS,
                                                "timed out waiting for Phase 1 baseline page_split grant"
                                            );
                                            std::thread::yield_now();
                                        }
                                    }
                                }

                                // Negative baseline control: `post_start_hook_gpa` is absent from
                                // baseline, so `worker_target_pt[6]` must stay unchanged NX.
                                {
                                    let mut restored = None;
                                    let mut flushed = false;
                                    let handled = handle_with(
                                        &HOOKS,
                                        || SlatViolation {
                                            gpa: post_start_target_gpa | 0x555,
                                            access: PagePerm::EXECUTE,
                                            caused_by_translation: true,
                                        },
                                        || worker_shadow_cr3,
                                        || hv_cr3,
                                        || worker_shadow_cr3,
                                        |page_gpa, state| {
                                            assert!(is_write_locked(&HOOKS));
                                            worker_observed_write_lock_ref
                                                .fetch_add(1, Ordering::Relaxed);
                                            // SAFETY: Private quiescent 4 KiB tables inside `ram`.
                                            page_split::handle_page_split_with_shadow(
                                                worker_shadow_cr3,
                                                page_gpa,
                                                state,
                                                || post_start_rip_va,
                                                || guest_cr3,
                                            );
                                        },
                                        |c| restored = Some(c.raw()),
                                        || flushed = true,
                                    );
                                    assert!(handled);
                                    assert_eq!(restored, Some(hv_cr3.raw()));
                                    assert!(flushed);
                                    assert_eq!(
                                        ram.read_word(worker_target_pt, 6),
                                        post_start_nx_leaf,
                                        "post-start hook GPA must be absent from baseline"
                                    );
                                }
                                non_hv_runs_ref.fetch_add(1, Ordering::Relaxed);
                                non_hv_grants_ref.fetch_add(1, Ordering::Relaxed);
                                phase1_validated_ref.fetch_add(1, Ordering::Relaxed);

                                // Phase 2: Wait for pre-publication read-contention gate, then
                                // poll `handle_with` directly with NO post-publication atomic flag
                                // so `HOOKS` is the sole edge publishing `post_start_hook_gpa`.
                                // Validate exact execute grant on `worker_target_pt[6]` in the
                                // worker before join while the writer remains active.
                                wait_until_bounded(
                                    aborted_ref,
                                    || writer_saw_read_contention_ref.load(Ordering::Relaxed),
                                    "writer to finish observing Phase 2 reader contention",
                                );
                                {
                                    let mut saw_post_start_grant = false;
                                    let mut wait_yields = 0usize;
                                    let mut post_finish_yields = 0usize;
                                    while !saw_post_start_grant {
                                        assert!(
                                            !aborted_ref.load(Ordering::Relaxed),
                                            "peer aborted while waiting for post-start page_split grant"
                                        );
                                        let mut restored = None;
                                        let mut flushed = false;
                                        let handled = handle_with(
                                            &HOOKS,
                                            || SlatViolation {
                                                gpa: post_start_target_gpa | 0x678,
                                                access: PagePerm::EXECUTE,
                                                caused_by_translation: true,
                                            },
                                            || worker_shadow_cr3,
                                            || hv_cr3,
                                            || worker_shadow_cr3,
                                            |page_gpa, state| {
                                                assert!(is_write_locked(&HOOKS));
                                                worker_observed_write_lock_ref
                                                    .fetch_add(1, Ordering::Relaxed);
                                                // SAFETY: Private quiescent 4 KiB tables inside `ram`.
                                                page_split::handle_page_split_with_shadow(
                                                    worker_shadow_cr3,
                                                    page_gpa,
                                                    state,
                                                    || post_start_rip_va,
                                                    || guest_cr3,
                                                );
                                            },
                                            |c| restored = Some(c.raw()),
                                            || flushed = true,
                                        );
                                        assert!(
                                            !aborted_ref.load(Ordering::Relaxed),
                                            "peer aborted during post-start page_split poll"
                                        );
                                        assert!(handled);
                                        assert_eq!(restored, Some(hv_cr3.raw()));
                                        assert!(flushed);
                                        post_start_non_hv_polls_ref
                                            .fetch_add(1, Ordering::Relaxed);

                                        let after = ram.read_word(worker_target_pt, 6);
                                        assert!(
                                            after == post_start_nx_leaf
                                                || after == expected_grant_exec(post_start_nx_leaf),
                                            "post-start PTE must be unchanged NX or exact granted-exec word"
                                        );
                                        if after == expected_grant_exec(post_start_nx_leaf) {
                                            assert!(
                                                !writer_finished_ref.load(Ordering::Relaxed),
                                                "non-HYPERV worker must validate post-start grant while writer is active"
                                            );
                                            saw_post_start_grant = true;
                                        } else {
                                            if writer_finished_ref.load(Ordering::Relaxed) {
                                                post_finish_yields += 1;
                                                assert!(
                                                    post_finish_yields < POST_FINISH_GRACE_YIELDS,
                                                    "writer finished without publishing post-start hook for page_split"
                                                );
                                            }
                                            wait_yields += 1;
                                            assert!(
                                                wait_yields < MAX_WAIT_YIELDS,
                                                "timed out waiting for post-start hook in non-HYPERV page_split"
                                            );
                                            std::thread::yield_now();
                                        }
                                    }
                                }
                                post_start_non_hv_validated_ref.fetch_add(1, Ordering::Relaxed);

                                // Phase 3: Concurrent stress loop while mutator removes/re-adds
                                // baseline `hooked_gpa`.
                                wait_until_bounded(
                                    aborted_ref,
                                    || phase3_start_ref.load(Ordering::Relaxed),
                                    "writer to start Phase 3 concurrent stress",
                                );
                                for _ in 0..ITERS {
                                    assert!(
                                        !aborted_ref.load(Ordering::Relaxed),
                                        "peer aborted during Phase 3 non-HYPERV stress"
                                    );
                                    ram.write_word(worker_target_pt, 5, nx_leaf);
                                    let mut restored = None;
                                    let mut flushed = false;
                                    let handled = handle_with(
                                        &HOOKS,
                                        || SlatViolation {
                                            gpa: target_gpa | 0xABC,
                                            access: PagePerm::EXECUTE,
                                            caused_by_translation: true,
                                        },
                                        || worker_shadow_cr3,
                                        || hv_cr3,
                                        || worker_shadow_cr3,
                                        |page_gpa, state| {
                                            assert!(is_write_locked(&HOOKS));
                                            worker_observed_write_lock_ref
                                                .fetch_add(1, Ordering::Relaxed);
                                            // SAFETY: Private quiescent 4 KiB tables inside `ram`.
                                            page_split::handle_page_split_with_shadow(
                                                worker_shadow_cr3,
                                                page_gpa,
                                                state,
                                                || rip_va,
                                                || guest_cr3,
                                            );
                                        },
                                        |c| restored = Some(c.raw()),
                                        || flushed = true,
                                    );
                                    assert!(handled);
                                    assert_eq!(restored, Some(hv_cr3.raw()));
                                    assert!(flushed);
                                    let after = ram.read_word(worker_target_pt, 5);
                                    assert!(
                                        after == nx_leaf || after == expected_grant_exec(nx_leaf),
                                        "PTE must be either unchanged NX or exact granted-exec word"
                                    );
                                    if after == expected_grant_exec(nx_leaf) {
                                        non_hv_grants_ref.fetch_add(1, Ordering::Relaxed);
                                    }
                                    non_hv_runs_ref.fetch_add(1, Ordering::Relaxed);
                                    std::thread::yield_now();
                                }
                            });
                        }
                        assert!(test_override::base().is_none());
                        worker_abort.disarm();
                    });

                    // Mutator (main thread inside scope): simulates concurrent `hook::add` /
                    // `hook::remove` while driving explicit contention and post-start publication.
                    start_arrived_ref.fetch_add(1, Ordering::Relaxed);
                    wait_until_bounded(
                        aborted_ref,
                        || start_arrived_ref.load(Ordering::Relaxed) >= WORKER_COUNT,
                        "workers to reach start",
                    );

                    // Phase 1: Acquire `HOOKS.write()`, let all 3 workers observe explicit
                    // write contention, then publish baseline `hooked_gpa` solely via `HOOKS`.
                    {
                        let mut state = HOOKS.write();
                        assert!(state.list.is_empty());
                        writer_holding_phase1_ref.store(true, Ordering::Relaxed);
                        wait_until_bounded(
                            aborted_ref,
                            || {
                                workers_saw_phase1_write_contention_ref.load(Ordering::Relaxed)
                                    == READER_COUNT + 1
                            },
                            "workers to observe Phase 1 write contention",
                        );
                        assert!(HOOKS.try_read().is_none());
                        assert!(HOOKS.try_write().is_none());
                        assert_eq!(
                            state.list.push_front(HookInfo {
                                gpa: hooked_gpa | 0x123,
                                original_hpa: 0x10_0000,
                                shadow_hpa: 0x20_0000,
                            }),
                            Ok(())
                        );
                    }
                    wait_until_bounded(
                        aborted_ref,
                        || phase1_validated_ref.load(Ordering::Relaxed) == READER_COUNT + 1,
                        "workers to validate Phase 1 baseline and post-start absence",
                    );

                    // Phase 2: Observe explicit `HOOKS` read->write contention while both HYPERV
                    // readers hold `HOOKS.read()` inside `handle_with`, then publish the new
                    // distinct `post_start_hook_gpa` solely via `HOOKS` and remain active until
                    // both readers and the non-HYPERV page_split worker validate it before join.
                    wait_until_bounded(
                        aborted_ref,
                        || readers_holding_phase2_ref.load(Ordering::Relaxed) == READER_COUNT,
                        "readers to hold HOOKS.read() inside handle_with",
                    );
                    assert!(
                        HOOKS.try_write().is_none(),
                        "try_write must fail while HYPERV readers hold HOOKS.read()"
                    );
                    {
                        let probe = HOOKS
                            .try_read()
                            .expect("try_read must succeed alongside active handle_with readers");
                        assert_eq!(probe.list.len(), 1);
                        assert!(
                            probe
                                .list
                                .iter()
                                .all(|h| (h.gpa & PAGE_ALIGN_MASK) == hooked_gpa)
                        );
                    }
                    writer_saw_read_contention_ref.store(true, Ordering::Relaxed);

                    {
                        let mut state = HOOKS.write();
                        assert_eq!(
                            state.list.push_front(HookInfo {
                                gpa: post_start_hook_gpa | 0x345,
                                original_hpa: 0x50_0000,
                                shadow_hpa: 0x60_0000,
                            }),
                            Ok(())
                        );
                        assert_eq!(state.list.len(), 2);
                    }
                    wait_until_bounded(
                        aborted_ref,
                        || {
                            post_start_reader_validated_ref.load(Ordering::Relaxed) == READER_COUNT
                                && post_start_non_hv_validated_ref.load(Ordering::Relaxed) == 1
                        },
                        "readers and non-HYPERV worker to validate live post-start hook",
                    );
                    {
                        let mut state = HOOKS.write();
                        assert_eq!(
                            state
                                .list
                                .remove_if(|h| (h.gpa & PAGE_ALIGN_MASK) == post_start_hook_gpa),
                            1
                        );
                        assert_eq!(state.list.len(), 1);
                    }
                    phase3_start_ref.store(true, Ordering::Relaxed);

                    // Phase 3: Concurrent add/remove stress on baseline `hooked_gpa`.
                    for i in 0..ITERS {
                        assert!(
                            !aborted_ref.load(Ordering::Relaxed),
                            "peer aborted during Phase 3 mutator stress"
                        );
                        {
                            let mut state = HOOKS.write();
                            assert_eq!(
                                state
                                    .list
                                    .remove_if(|h| (h.gpa & PAGE_ALIGN_MASK) == hooked_gpa),
                                if i == 0 { 1 } else { 2 }
                            );
                        }
                        std::thread::yield_now();
                        {
                            let mut state = HOOKS.write();
                            assert_eq!(
                                state.list.push_front(HookInfo {
                                    gpa: hooked_gpa | ((i as u64) & 0xFFF),
                                    original_hpa: 0x10_0000,
                                    shadow_hpa: 0x20_0000,
                                }),
                                Ok(())
                            );
                            assert_eq!(
                                state.list.push_front(HookInfo {
                                    gpa: hooked_gpa,
                                    original_hpa: 0x30_0000,
                                    shadow_hpa: 0x40_0000,
                                }),
                                Ok(())
                            );
                        }
                        std::thread::yield_now();
                    }
                    {
                        let mut state = HOOKS.write();
                        assert_eq!(
                            state
                                .list
                                .remove_if(|h| (h.gpa & PAGE_ALIGN_MASK) == hooked_gpa),
                            2
                        );
                        assert!(state.list.is_empty());
                    }
                    writer_finished_ref.store(true, Ordering::Relaxed);

                    for handle in reader_handles {
                        handle.join().expect("reader thread should not panic");
                    }
                    non_hv_handle
                        .join()
                        .expect("non-HYPERV worker thread should not panic");

                    assert_eq!(
                        workers_saw_phase1_write_contention_ref.load(Ordering::Relaxed),
                        READER_COUNT + 1
                    );
                    assert_eq!(
                        phase1_validated_ref.load(Ordering::Relaxed),
                        READER_COUNT + 1
                    );
                    assert_eq!(
                        readers_holding_phase2_ref.load(Ordering::Relaxed),
                        READER_COUNT
                    );
                    assert!(writer_saw_read_contention_ref.load(Ordering::Relaxed));
                    assert_eq!(
                        post_start_reader_validated_ref.load(Ordering::Relaxed),
                        READER_COUNT
                    );
                    assert_eq!(post_start_non_hv_validated_ref.load(Ordering::Relaxed), 1);
                    assert!(post_start_non_hv_polls_ref.load(Ordering::Relaxed) >= 1);
                    assert!(worker_observed_write_lock_ref.load(Ordering::Relaxed) >= 3 + ITERS);

                    writer_abort.disarm();
                });

                assert!(is_unlocked(&HOOKS));
                assert!(HOOKS.read().list.is_empty());
                assert!(reader_matches.load(Ordering::Relaxed) >= 2);
                assert!(reader_misses.load(Ordering::Relaxed) >= 2 + ITERS * 2);
                assert_eq!(non_hv_runs.load(Ordering::Relaxed), 1 + ITERS);
                assert!(non_hv_grants.load(Ordering::Relaxed) >= 1);
            });
        }
    }
}
